//! 目录索引：`DirEntry` / `ScanCursor` / `DirIndex` 与二进制编解码。
//!
//! 设计约束（见 `docs/design/log-file-discovery-incremental-scan.md` §5、§9）：
//! - **不存** `child_count` / `newest_file_mtime` / `strategy`：算法里没有「布局」概念；
//! - 目录按路径排序，便于 `upsert` / `get` / 差分；
//! - 文件格式自带 magic / schema / crc32，损坏时可由上层回退到 `.prev` 或兜底扫；
//! - 路径按 UTF-8 存储（与采集路径现有的 `display().to_string()` 同口径）。
//!
//! 这一层**不碰文件系统**：读写与原子性在 [`super::persist`]。

use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::path::{Path, PathBuf};

const MAGIC: [u8; 4] = *b"WADI";
/// 文件格式版本。新增字段必须递增，并保证旧版本能被识别成
/// [`IndexError::UnsupportedSchema`]（而不是崩溃）。
pub const SCHEMA_VERSION: u16 = 1;

/// 单文件条目数上限（防御性：损坏的计数不能让 `Vec::with_capacity` 吃掉内存）。
const MAX_ENTRIES: u32 = 5_000_000;

/// WAL 记录类型。
const WAL_DIR_UPSERT: u8 = 1;
const WAL_DIR_REMOVE: u8 = 2;
const WAL_CURSOR: u8 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IndexError {
    /// 结构损坏（截断 / magic 不符 / crc 不符 / 索引越界）。
    Corrupt(&'static str),
    /// 文件格式版本不认识。调用方应视为 `Missing`（转兜底扫），不要当成永久失败。
    UnsupportedSchema(u16),
}

impl IndexError {
    /// 给上层日志用的稳定短描述。
    pub fn reason(&self) -> &'static str {
        match self {
            Self::Corrupt(reason) => reason,
            Self::UnsupportedSchema(_) => "unsupported schema",
        }
    }
}

impl fmt::Display for IndexError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Corrupt(reason) => write!(f, "dir index corrupted: {reason}"),
            Self::UnsupportedSchema(version) => {
                write!(f, "dir index schema {version} is not supported")
            }
        }
    }
}

impl std::error::Error for IndexError {}

/// 一个目录的调度状态。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntry {
    pub path: PathBuf,
    /// 上次 `readdir` 时观测到的目录 mtime（I1 的判据）。
    pub dir_mtime_ns: i64,
    pub last_scan_at_ms: i64,
    /// 时间轮：下次到期时间。
    pub next_scan_at_ms: i64,
    pub backoff_level: u8,
    /// 见 [`super::DIR_FLAG_ROOT`] 等。
    pub flags: u8,
}

impl DirEntry {
    pub fn new(path: PathBuf, dir_mtime_ns: i64, now_ms: i64, next_scan_at_ms: i64) -> Self {
        Self {
            path,
            dir_mtime_ns,
            last_scan_at_ms: now_ms,
            next_scan_at_ms,
            backoff_level: 0,
            flags: 0,
        }
    }
}

/// 兜底扫的游标：`stack` 是「目录 + 该目录已读到第几个条目」。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScanCursor {
    pub stack: Vec<(PathBuf, u32)>,
    pub started_at_ms: i64,
    pub epoch: u64,
}

impl ScanCursor {
    // 目前只作为持久化载荷；P2 的引擎用 `stack` 直接做游标。
}

/// 一个 input 的目录索引。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DirIndex {
    pub epoch: u64,
    /// 按 `path` 升序。
    pub dirs: Vec<DirEntry>,
    pub cursor: ScanCursor,
}

impl DirIndex {
    pub fn new(epoch: u64) -> Self {
        Self {
            epoch,
            dirs: Vec::new(),
            cursor: ScanCursor {
                epoch,
                ..ScanCursor::default()
            },
        }
    }

    pub fn len(&self) -> usize {
        self.dirs.len()
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.dirs.is_empty()
    }

    /// 插入或替换，保持按路径排序。
    pub fn upsert(&mut self, entry: DirEntry) {
        match self
            .dirs
            .binary_search_by(|existing| existing.path.cmp(&entry.path))
        {
            Ok(position) => self.dirs[position] = entry,
            Err(position) => self.dirs.insert(position, entry),
        }
    }

    pub fn get(&self, path: &Path) -> Option<&DirEntry> {
        self.dirs
            .binary_search_by(|existing| existing.path.as_path().cmp(path))
            .ok()
            .map(|position| &self.dirs[position])
    }

    pub fn remove(&mut self, path: &Path) -> bool {
        match self
            .dirs
            .binary_search_by(|existing| existing.path.as_path().cmp(path))
        {
            Ok(position) => {
                self.dirs.remove(position);
                true
            }
            Err(_) => false,
        }
    }

    /// 到期的目录（`next_scan_at_ms <= now`）。
    #[cfg(test)]
    pub fn due<'a>(&'a self, now_ms: i64) -> impl Iterator<Item = &'a DirEntry> + 'a {
        self.dirs
            .iter()
            .filter(move |entry| entry.next_scan_at_ms <= now_ms)
    }

    #[cfg(test)]
    pub fn due_count(&self, now_ms: i64) -> usize {
        self.due(now_ms).count()
    }

    /// 目录数超上限时按「最久没扫」淘汰，返回淘汰数。
    ///
    /// 被淘汰的目录由兜底扫重新发现，不会漏采；这里的目的是让索引体积有界。
    pub fn enforce_capacity(&mut self, max_entries: usize) -> usize {
        if self.dirs.len() <= max_entries {
            return 0;
        }
        let mut order: Vec<usize> = (0..self.dirs.len()).collect();
        // 非根优先淘汰：`false < true`，所以根目录排在后面、最后才被考虑；
        // 目标根被淘汰会让 `ensure_root` 每轮重新加回来（抖动）。
        order.sort_by_key(|&index| {
            (
                self.dirs[index].flags & super::DIR_FLAG_ROOT != 0,
                self.dirs[index].last_scan_at_ms,
            )
        });
        let excess = self.dirs.len() - max_entries;
        let mut drop = vec![false; self.dirs.len()];
        for &index in order.iter().take(excess) {
            drop[index] = true;
        }
        let mut index = 0;
        self.dirs.retain(|_| {
            let keep = !drop[index];
            index += 1;
            keep
        });
        excess
    }
}

// ---------------------------------------------------------------------------
// 编码
// ---------------------------------------------------------------------------

/// 序列化为字节（含 magic / schema / crc32）。
pub fn encode(index: &DirIndex) -> Vec<u8> {
    let mut strings: BTreeSet<String> = BTreeSet::new();
    for dir in &index.dirs {
        strings.insert(path_text(&dir.path));
    }
    for (path, _) in &index.cursor.stack {
        strings.insert(path_text(path));
    }
    let strings: Vec<String> = strings.into_iter().collect();
    let lookup: HashMap<&str, u32> = strings
        .iter()
        .enumerate()
        .map(|(position, value)| (value.as_str(), position as u32))
        .collect();

    let mut out = Vec::with_capacity(32 + strings.len() * 24 + index.dirs.len() * 36);
    out.extend_from_slice(&MAGIC);
    put_u16(&mut out, SCHEMA_VERSION);
    put_u16(&mut out, 0);
    put_u64(&mut out, index.epoch);

    put_u32(&mut out, strings.len() as u32);
    for value in &strings {
        put_str(&mut out, value);
    }

    put_u32(&mut out, index.dirs.len() as u32);
    for dir in &index.dirs {
        let index_of = *lookup
            .get(path_text(&dir.path).as_str())
            .expect("string table contains every dir path");
        put_u32(&mut out, index_of);
        put_i64(&mut out, dir.dir_mtime_ns);
        put_i64(&mut out, dir.last_scan_at_ms);
        put_i64(&mut out, dir.next_scan_at_ms);
        put_u8(&mut out, dir.backoff_level);
        put_u8(&mut out, dir.flags);
    }

    put_i64(&mut out, index.cursor.started_at_ms);
    put_u32(&mut out, index.cursor.stack.len() as u32);
    for (path, entry_index) in &index.cursor.stack {
        let index_of = *lookup
            .get(path_text(path).as_str())
            .expect("string table contains every cursor path");
        put_u32(&mut out, index_of);
        put_u32(&mut out, *entry_index);
    }

    let checksum = crc32(&out);
    put_u32(&mut out, checksum);
    out
}

/// 反序列化。任何结构问题都返回 [`IndexError`]，**不 panic**。
pub fn decode(bytes: &[u8]) -> Result<DirIndex, IndexError> {
    const MIN_LEN: usize = 4 + 2 + 2 + 8 + 4 + 8 + 4 + 4;
    if bytes.len() < MIN_LEN {
        return Err(IndexError::Corrupt("too short"));
    }
    let (body, checksum_bytes) = bytes.split_at(bytes.len() - 4);
    let expected = u32::from_le_bytes(
        checksum_bytes
            .try_into()
            .map_err(|_| IndexError::Corrupt("bad checksum tail"))?,
    );
    if crc32(body) != expected {
        return Err(IndexError::Corrupt("crc mismatch"));
    }

    let mut reader = Reader::new(body);
    if reader.take(4)? != MAGIC {
        return Err(IndexError::Corrupt("bad magic"));
    }
    let schema = reader.u16()?;
    if schema != SCHEMA_VERSION {
        return Err(IndexError::UnsupportedSchema(schema));
    }
    let _flags = reader.u16()?;
    let epoch = reader.u64()?;

    let string_count = reader.u32()?;
    if string_count > MAX_ENTRIES {
        return Err(IndexError::Corrupt("string table too large"));
    }
    let mut strings: Vec<String> = Vec::with_capacity(string_count.min(1 << 16) as usize);
    for _ in 0..string_count {
        strings.push(reader.string()?);
    }

    let dir_count = reader.u32()?;
    if dir_count > MAX_ENTRIES {
        return Err(IndexError::Corrupt("dir table too large"));
    }
    let mut dirs = Vec::with_capacity(dir_count.min(1 << 16) as usize);
    for _ in 0..dir_count {
        let string_index = reader.u32()? as usize;
        let path = strings
            .get(string_index)
            .ok_or(IndexError::Corrupt("dir string index out of range"))?;
        let dir_mtime_ns = reader.i64()?;
        let last_scan_at_ms = reader.i64()?;
        let next_scan_at_ms = reader.i64()?;
        let backoff_level = reader.u8()?;
        let flags = reader.u8()?;
        dirs.push(DirEntry {
            path: PathBuf::from(path),
            dir_mtime_ns,
            last_scan_at_ms,
            next_scan_at_ms,
            backoff_level,
            flags,
        });
    }

    let started_at_ms = reader.i64()?;
    let cursor_count = reader.u32()?;
    if cursor_count > MAX_ENTRIES {
        return Err(IndexError::Corrupt("cursor too large"));
    }
    let mut stack = Vec::with_capacity(cursor_count.min(1 << 12) as usize);
    for _ in 0..cursor_count {
        let string_index = reader.u32()? as usize;
        let path = strings
            .get(string_index)
            .ok_or(IndexError::Corrupt("cursor string index out of range"))?;
        let entry_index = reader.u32()?;
        stack.push((PathBuf::from(path), entry_index));
    }

    debug_assert!(
        dirs.windows(2)
            .all(|window| window[0].path <= window[1].path),
        "decoded dir index must stay sorted by path"
    );

    Ok(DirIndex {
        epoch,
        dirs,
        cursor: ScanCursor {
            stack,
            started_at_ms,
            epoch,
        },
    })
}

// ---------------------------------------------------------------------------
// WAL payload（只做「一条记录」的编解码，分帧在 persist）
// ---------------------------------------------------------------------------

pub fn wal_record_upsert(entry: &DirEntry) -> Vec<u8> {
    let mut out = vec![WAL_DIR_UPSERT];
    put_str(&mut out, &path_text(&entry.path));
    put_i64(&mut out, entry.dir_mtime_ns);
    put_i64(&mut out, entry.last_scan_at_ms);
    put_i64(&mut out, entry.next_scan_at_ms);
    put_u8(&mut out, entry.backoff_level);
    put_u8(&mut out, entry.flags);
    out
}

pub fn wal_record_remove(path: &Path) -> Vec<u8> {
    let mut out = vec![WAL_DIR_REMOVE];
    put_str(&mut out, &path_text(path));
    out
}

pub fn wal_record_cursor(cursor: &ScanCursor) -> Vec<u8> {
    let mut out = vec![WAL_CURSOR];
    put_i64(&mut out, cursor.started_at_ms);
    put_u32(&mut out, cursor.stack.len() as u32);
    for (path, entry_index) in &cursor.stack {
        put_str(&mut out, &path_text(path));
        put_u32(&mut out, *entry_index);
    }
    out
}

/// 应用一条 WAL 记录；返回 `false` 表示记录不可解析（调用方应停止重放）。
pub fn apply_wal_record(index: &mut DirIndex, payload: &[u8]) -> bool {
    let mut reader = Reader::new(payload);
    let Ok(kind) = reader.u8() else {
        return false;
    };
    match kind {
        WAL_DIR_UPSERT => {
            let Ok(path) = reader.string() else {
                return false;
            };
            let (
                Ok(dir_mtime_ns),
                Ok(last_scan_at_ms),
                Ok(next_scan_at_ms),
                Ok(backoff_level),
                Ok(flags),
            ) = (
                reader.i64(),
                reader.i64(),
                reader.i64(),
                reader.u8(),
                reader.u8(),
            )
            else {
                return false;
            };
            index.upsert(DirEntry {
                path: PathBuf::from(path),
                dir_mtime_ns,
                last_scan_at_ms,
                next_scan_at_ms,
                backoff_level,
                flags,
            });
            true
        }
        WAL_DIR_REMOVE => {
            let Ok(path) = reader.string() else {
                return false;
            };
            index.remove(Path::new(&path));
            true
        }
        WAL_CURSOR => {
            let Ok(started_at_ms) = reader.i64() else {
                return false;
            };
            let Ok(count) = reader.u32() else {
                return false;
            };
            if count > MAX_ENTRIES {
                return false;
            }
            let mut stack = Vec::with_capacity(count.min(1 << 12) as usize);
            for _ in 0..count {
                let (Ok(path), Ok(entry_index)) = (reader.string(), reader.u32()) else {
                    return false;
                };
                stack.push((PathBuf::from(path), entry_index));
            }
            index.cursor = ScanCursor {
                stack,
                started_at_ms,
                epoch: index.epoch,
            };
            true
        }
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// CRC32（IEEE）+ 基础读写
// ---------------------------------------------------------------------------

const fn crc32_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut index = 0;
    while index < 256 {
        let mut value = index as u32;
        let mut bit = 0;
        while bit < 8 {
            value = if value & 1 != 0 {
                (value >> 1) ^ 0xEDB8_8320
            } else {
                value >> 1
            };
            bit += 1;
        }
        table[index] = value;
        index += 1;
    }
    table
}

static CRC32_TABLE: [u32; 256] = crc32_table();

pub fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in bytes {
        let index = ((crc ^ u32::from(byte)) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32_TABLE[index];
    }
    !crc
}

fn path_text(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

fn put_u8(buf: &mut Vec<u8>, value: u8) {
    buf.push(value);
}

fn put_u16(buf: &mut Vec<u8>, value: u16) {
    buf.extend_from_slice(&value.to_le_bytes());
}

fn put_u32(buf: &mut Vec<u8>, value: u32) {
    buf.extend_from_slice(&value.to_le_bytes());
}

fn put_u64(buf: &mut Vec<u8>, value: u64) {
    buf.extend_from_slice(&value.to_le_bytes());
}

fn put_i64(buf: &mut Vec<u8>, value: i64) {
    buf.extend_from_slice(&value.to_le_bytes());
}

fn put_str(buf: &mut Vec<u8>, value: &str) {
    put_u32(buf, value.len() as u32);
    buf.extend_from_slice(value.as_bytes());
}

struct Reader<'a> {
    buf: &'a [u8],
    position: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, position: 0 }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], IndexError> {
        let end = self
            .position
            .checked_add(len)
            .ok_or(IndexError::Corrupt("length overflow"))?;
        if end > self.buf.len() {
            return Err(IndexError::Corrupt("truncated"));
        }
        let slice = &self.buf[self.position..end];
        self.position = end;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8, IndexError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, IndexError> {
        Ok(u16::from_le_bytes(
            self.take(2)?
                .try_into()
                .map_err(|_| IndexError::Corrupt("u16"))?,
        ))
    }

    fn u32(&mut self) -> Result<u32, IndexError> {
        Ok(u32::from_le_bytes(
            self.take(4)?
                .try_into()
                .map_err(|_| IndexError::Corrupt("u32"))?,
        ))
    }

    fn u64(&mut self) -> Result<u64, IndexError> {
        Ok(u64::from_le_bytes(
            self.take(8)?
                .try_into()
                .map_err(|_| IndexError::Corrupt("u64"))?,
        ))
    }

    fn i64(&mut self) -> Result<i64, IndexError> {
        Ok(i64::from_le_bytes(
            self.take(8)?
                .try_into()
                .map_err(|_| IndexError::Corrupt("i64"))?,
        ))
    }

    fn string(&mut self) -> Result<String, IndexError> {
        let len = self.u32()? as usize;
        if len > 1 << 20 {
            return Err(IndexError::Corrupt("string too long"));
        }
        let raw = self.take(len)?;
        std::str::from_utf8(raw)
            .map(str::to_owned)
            .map_err(|_| IndexError::Corrupt("non-utf8 string"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(path: &str, mtime: i64, next: i64) -> DirEntry {
        DirEntry {
            path: PathBuf::from(path),
            dir_mtime_ns: mtime,
            last_scan_at_ms: 1_700_000_000_000,
            next_scan_at_ms: next,
            backoff_level: 3,
            flags: super::super::DIR_FLAG_DIRTY,
        }
    }

    #[test]
    fn encode_decode_round_trip() {
        let mut index = DirIndex::new(42);
        index.upsert(entry("/data/nginx/a/2026/12/03", 111, 222));
        index.upsert(entry("/data/nginx/b/2026/12/03", 333, 444));
        index.cursor = ScanCursor {
            stack: vec![
                (PathBuf::from("/data/nginx/a"), 7),
                (PathBuf::from("/data/nginx/a/2026"), 0),
            ],
            started_at_ms: 999,
            epoch: 42,
        };

        let bytes = encode(&index);
        let decoded = decode(&bytes).expect("decode");

        assert_eq!(decoded, index);
        assert_eq!(decoded.len(), 2);
        assert!(!decoded.cursor.stack.is_empty());
    }

    #[test]
    fn upsert_keeps_paths_sorted() {
        let mut index = DirIndex::new(1);
        index.upsert(entry("/b", 0, 0));
        index.upsert(entry("/a", 0, 0));
        index.upsert(entry("/c", 0, 0));
        index.upsert(entry("/b", 9, 9));

        let paths: Vec<_> = index
            .dirs
            .iter()
            .map(|dir| dir.path.display().to_string())
            .collect();
        assert_eq!(paths, vec!["/a", "/b", "/c"]);
        assert_eq!(
            index.get(Path::new("/b")).map(|dir| dir.dir_mtime_ns),
            Some(9)
        );
        assert!(index.remove(Path::new("/b")));
        assert!(!index.remove(Path::new("/b")));
    }

    #[test]
    fn due_filters_by_next_scan_time() {
        let mut index = DirIndex::new(1);
        index.upsert(entry("/a", 0, 100));
        index.upsert(entry("/b", 0, 200));
        assert_eq!(index.due_count(99), 0);
        assert_eq!(index.due_count(150), 1);
        assert_eq!(index.due_count(200), 2);
    }

    #[test]
    fn capacity_drops_the_least_recently_scanned() {
        let mut index = DirIndex::new(1);
        let mut oldest = entry("/old", 0, 0);
        oldest.last_scan_at_ms = 1;
        let mut newest = entry("/new", 0, 0);
        newest.last_scan_at_ms = 3;
        let mut middle = entry("/mid", 0, 0);
        middle.last_scan_at_ms = 2;
        index.upsert(oldest);
        index.upsert(newest);
        index.upsert(middle);

        assert_eq!(index.enforce_capacity(2), 1);
        assert_eq!(index.len(), 2);
        assert!(index.get(Path::new("/old")).is_none());
    }

    #[test]
    fn crc_mismatch_is_corruption() {
        let mut index = DirIndex::new(7);
        index.upsert(entry("/a", 1, 2));
        let mut bytes = encode(&index);
        let middle = bytes.len() / 2;
        bytes[middle] ^= 0xFF;

        assert_eq!(decode(&bytes), Err(IndexError::Corrupt("crc mismatch")));
    }

    #[test]
    fn unknown_schema_is_reported_not_panicking() {
        let mut index = DirIndex::new(7);
        index.upsert(entry("/a", 1, 2));
        let mut bytes = encode(&index);
        // schema 在 magic 之后（byte 4..6）。改完必须**重算 crc**，否则先撞上 crc 校验。
        bytes[4] = 0xEE;
        bytes[5] = 0xEE;
        let body_len = bytes.len() - 4;
        let checksum = crc32(&bytes[..body_len]);
        bytes[body_len..].copy_from_slice(&checksum.to_le_bytes());

        assert_eq!(decode(&bytes), Err(IndexError::UnsupportedSchema(0xEEEE)));
    }

    #[test]
    fn truncated_input_is_corruption() {
        let bytes = encode(&DirIndex::new(1));
        assert_eq!(decode(&bytes[..10]), Err(IndexError::Corrupt("too short")));
    }

    #[test]
    fn wal_upsert_remove_and_cursor_apply() {
        let mut index = DirIndex::new(5);
        assert!(apply_wal_record(
            &mut index,
            &wal_record_upsert(&entry("/a", 1, 2))
        ));
        assert!(apply_wal_record(
            &mut index,
            &wal_record_upsert(&entry("/b", 3, 4))
        ));
        assert_eq!(index.len(), 2);

        assert!(apply_wal_record(
            &mut index,
            &wal_record_remove(Path::new("/a"))
        ));
        assert_eq!(index.len(), 1);

        let cursor = ScanCursor {
            stack: vec![(PathBuf::from("/b"), 3)],
            started_at_ms: 77,
            epoch: 5,
        };
        assert!(apply_wal_record(&mut index, &wal_record_cursor(&cursor)));
        assert_eq!(index.cursor.stack, cursor.stack);
        assert_eq!(index.cursor.started_at_ms, 77);
    }

    #[test]
    fn unknown_wal_record_is_rejected() {
        let mut index = DirIndex::new(5);
        assert!(!apply_wal_record(&mut index, &[0xFF]));
        assert!(!apply_wal_record(&mut index, &[]));
        assert!(index.is_empty());
    }

    #[test]
    fn scale_67k_dirs_stays_within_budget() {
        let mut index = DirIndex::new(1);
        for domain in 0..32 {
            for day in 0..31 {
                for hour in 0..68 {
                    index.upsert(entry(
                        &format!("/data/nginx/d{domain:02}/2026/12/{day:02}/h{hour:02}"),
                        day as i64,
                        hour as i64,
                    ));
                }
            }
        }
        assert_eq!(index.len(), 32 * 31 * 68);

        let bytes = encode(&index);
        assert!(
            bytes.len() < 8 * 1024 * 1024,
            "index too large: {} bytes",
            bytes.len()
        );

        let decoded = decode(&bytes).expect("decode");
        assert_eq!(decoded.len(), index.len());
        assert_eq!(decoded.dirs.first(), index.dirs.first());
        assert_eq!(decoded.dirs.last(), index.dirs.last());
    }

    #[test]
    fn crc32_matches_the_known_vector() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn decode_never_panics_on_any_truncation() {
        let mut index = DirIndex::new(7);
        index.upsert(entry("/a/b", 1, 2));
        index.cursor.stack.push((PathBuf::from("/a"), 1));
        let bytes = encode(&index);

        for len in 0..bytes.len() {
            assert!(
                decode(&bytes[..len]).is_err(),
                "截断到 {len} 字节必须报错（不得 panic / 成功）"
            );
        }
    }

    #[test]
    fn decode_rejects_absurd_string_count() {
        let bytes = encode(&DirIndex::new(1));
        let mut bytes = bytes;
        // mock：str_count 位于 magic(4)+schema(2)+flags(2)+epoch(8) = 16。
        bytes[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
        let body = bytes.len() - 4;
        let checksum = crc32(&bytes[..body]);
        bytes[body..].copy_from_slice(&checksum.to_le_bytes());

        assert_eq!(
            decode(&bytes),
            Err(IndexError::Corrupt("string table too large"))
        );
    }

    #[test]
    fn unicode_paths_round_trip() {
        let mut index = DirIndex::new(1);
        index.upsert(entry("/数据/日志/2026/12/03", 1, 2));
        let decoded = decode(&encode(&index)).expect("decode");
        assert_eq!(decoded, index);
    }

    #[test]
    fn capacity_never_drops_the_root_entry() {
        let mut index = DirIndex::new(1);
        let mut root = entry("/root", 0, 0);
        root.flags = super::super::DIR_FLAG_ROOT;
        root.last_scan_at_ms = 0; // 最老：不保护的话第一个被淘汰
        index.upsert(root);
        let mut child = entry("/root/a", 0, 0);
        child.last_scan_at_ms = 10;
        index.upsert(child);

        assert_eq!(index.enforce_capacity(1), 1);
        assert!(index.get(Path::new("/root")).is_some(), "目标根不得被淘汰");
        assert!(index.get(Path::new("/root/a")).is_none());
    }
}

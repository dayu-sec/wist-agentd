//! Reading complete lines from a tracked log file.

use std::fs;
use std::io::{self, SeekFrom};
use std::path::{Path, PathBuf};

use tokio::fs::File;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncSeekExt, BufReader};

#[cfg(windows)]
use super::fs_ident::identity_from_file;
use super::fs_ident::identity_from_path;

pub const CHECKPOINT_PROBE_BYTES: usize = 16;

/// 单次读取限制：长行保护 + 大文件回放分块（见 log-file-input-spec §7.3/§12）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadLimits {
    /// 单行最大字节数：超过即截断提交，并计入 `truncated_lines`。
    pub max_line_bytes: usize,
    /// 单次最多消费的字节数（在行边界处停止，保证下次从行首继续）。
    pub max_bytes: usize,
    /// 单次最多提交的行数。
    pub max_lines: usize,
}

impl ReadLimits {
    pub fn new(max_line_bytes: usize, max_bytes: usize, max_lines: usize) -> Self {
        Self {
            max_line_bytes: max_line_bytes.max(1),
            max_bytes: max_bytes.max(1),
            max_lines: max_lines.max(1),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Observed", module = "Observed.Entity")]
pub struct ObservedFileIdentity {
    pub device_id: Option<u64>,
    pub inode: Option<u64>,
    pub fingerprint: Option<String>,
    pub file_len: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Discovery", module = "Discovery.Collect")]
pub struct RawFileLine {
    pub text: String,
    pub start_offset: u64,
    pub end_offset: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Discovery", module = "Discovery.Collect")]
pub struct ReadFromOffset {
    pub identity: ObservedFileIdentity,
    pub lines: Vec<RawFileLine>,
    pub committed_end_offset: u64,
    /// 本次读取中被截断的超长行数（每条截断行已作为一条记录提交）。
    pub truncated_lines: usize,
}

pub async fn stable_file_id_async(path: &Path, identity: &ObservedFileIdentity) -> String {
    match (identity.device_id, identity.inode) {
        (Some(device_id), Some(inode)) => format!("dev:{device_id}:ino:{inode}"),
        _ => {
            let canonical = canonical_key_path_async(path).await;
            identity
                .fingerprint
                .as_ref()
                .map(|fingerprint| {
                    format!("path:{}:fingerprint:{fingerprint}", canonical.display())
                })
                .unwrap_or_else(|| format!("path:{}", canonical.display()))
        }
    }
}

async fn canonical_key_path_async(path: &Path) -> PathBuf {
    tokio::fs::canonicalize(path)
        .await
        .unwrap_or_else(|_| path.to_path_buf())
}

#[cfg(test)]
pub fn stable_file_id(path: &Path, identity: &ObservedFileIdentity) -> String {
    block_on(stable_file_id_async(path, identity))
}

/// 一个**已经打开**的日志文件句柄。
///
/// 为什么要有这一层：`open()` 是能被审计规则看见的动作（`-w <file> -p r`）。采集器若每次读都
/// `open()` 一次，在「审计日志自身也被审计」的主机上就会形成
/// 「读 audit.log → 产生审计记录 → 再读」的反馈环：实测一台机被打到 ~50 次 open/秒，
/// 十个钟头几十万条记录全是采集器自己踩出来的。持句柄跟尾把这个环断掉 —— 稳态 0 次 open，
/// 只有首次接入、轮转、文件被重建时才重开。
///
/// 句柄自带打开时的 `(device, inode)`：判断「这个句柄还对不对得上路径」不需要再 open。
pub struct OpenLogFile {
    file: File,
    device_id: Option<u64>,
    inode: Option<u64>,
}

impl OpenLogFile {
    pub async fn open(path: &Path) -> io::Result<Self> {
        #[cfg(windows)]
        {
            // Windows 的文件身份必须从**句柄**取（卷序列号 + 文件索引）。
            // 用 std 打开、取完身份再交给 tokio，避免这里开两次句柄。
            // 保留原始错误：路径由失败记录携带；包一层会丢掉 Win32 错误码，
            // 让 permission / sharing_violation 分不出来。
            let std_file = std::fs::File::open(path)?;
            let (device_id, inode) = identity_from_file(&std_file);
            return Ok(Self {
                file: File::from_std(std_file),
                device_id,
                inode,
            });
        }
        #[cfg(not(windows))]
        {
            let file = File::open(path).await?;
            let metadata = file.metadata().await?;
            let (device_id, inode) = super::fs_ident::identity_from_metadata(&metadata);
            Ok(Self {
                file,
                device_id,
                inode,
            })
        }
    }

    /// 句柄指的文件是不是观测到的那个。任一侧拿不到 `(device, inode)` 一律当「不是」——
    /// 判不了就重开一次，宁可多一次 open，也不要拿错文件的句柄去读。
    pub fn points_at(&self, device_id: Option<u64>, inode: Option<u64>) -> bool {
        match (self.device_id, self.inode, device_id, inode) {
            (Some(held_device), Some(held_inode), Some(wanted_device), Some(wanted_inode)) => {
                held_device == wanted_device && held_inode == wanted_inode
            }
            _ => false,
        }
    }

    /// 只给测试用：证明确实复用了同一个 fd（而不是又开了一次）。
    #[cfg(all(test, unix))]
    pub(super) fn raw_fd(&self) -> std::os::unix::io::RawFd {
        use std::os::unix::io::AsRawFd;
        self.file.as_raw_fd()
    }
}

pub async fn inspect_path_async(path: &Path) -> io::Result<ObservedFileIdentity> {
    let mut file = OpenLogFile::open(path).await?;
    inspect_open_async(&mut file).await
}

#[cfg(test)]
pub fn inspect_path(path: &Path) -> io::Result<ObservedFileIdentity> {
    block_on(inspect_path_async(path))
}

/// 从**已打开**的句柄观测 identity：`fstat` + 头部 32 字节指纹，不 `open`。
pub async fn inspect_open_async(file: &mut OpenLogFile) -> io::Result<ObservedFileIdentity> {
    Ok(inspect_open_full_async(file).await?.0)
}

/// 一次读头部同时拿到 identity 与“首字节是否像二进制”。
///
/// 拆成两次（二进制探测 + inspect）会把同一段 32 字节读两遍，而调用点本来两者都要；
/// 合并后每文件每批少一次 `seek + read`。二进制判定失败时**向上报错**，而不是静默当文本：
/// fd 级读错误应由调用方摘句柄重开（与 `inspect` 的失败处理同一条路径）。
pub async fn inspect_open_full_async(
    file: &mut OpenLogFile,
) -> io::Result<(ObservedFileIdentity, bool)> {
    let metadata = file.file.metadata().await?;
    let prefix = read_prefix_async(&mut file.file).await?;
    let looks_binary = prefix_looks_binary(&prefix);
    let _encoding = crate::telemetry::logs::files::decoding::detect(&prefix);
    let mut identity = identity_from_metadata(&metadata, prefix);
    // Windows 的 `metadata()` 拿不到卷序列号/文件索引，但**句柄**拿得到。
    // 轮转识别完全依赖这对值：没有它只能退化成内容指纹，而"旧文件被追加一段"
    // 恰好会改变指纹 —— 于是旧文件认不出来，尾巴就丢了。
    if identity.device_id.is_none() || identity.inode.is_none() {
        identity.device_id = file.device_id;
        identity.inode = file.inode;
    }
    Ok((identity, looks_binary))
}

/// 路径现在指向的 `(device, inode)`（只 `stat`，不 `open`）。
pub async fn path_identity_async(path: &Path) -> io::Result<(Option<u64>, Option<u64>)> {
    identity_from_path(path)
}

/// 只 `stat`（不 `open`）：`(device, inode, len)`，供“还是同一个文件”的快速判定。
pub async fn path_signature_async(path: &Path) -> io::Result<(Option<u64>, Option<u64>, u64)> {
    let metadata = tokio::fs::metadata(path).await?;
    let (device_id, inode) = identity_from_path(path)?;
    Ok((device_id, inode, metadata.len()))
}

/// 从 `start_offset` 起读取完整行。
///
/// - 只提交完整行（文件尾部的半行不提交，下次继续）；
/// - 单行超过 `max_line_bytes`：截断提交（内容保留前 `max_line_bytes`），
///   跳过该行剩余到行尾后原子提交，并计入 `truncated_lines`；
/// - 达到 `max_lines` / `max_bytes` 时在行边界停止，保证下次从行首继续；
///   行内不因预算中断——单行可能超过 `max_bytes`，但不会被切成两半。
#[cfg(test)]
pub async fn read_from_offset_async(
    path: &Path,
    start_offset: u64,
    limits: ReadLimits,
) -> io::Result<ReadFromOffset> {
    let mut file = OpenLogFile::open(path).await?;
    read_from_open_async(&mut file, start_offset, limits).await
}

/// 从**已打开**的句柄读：只 `seek` + `read`，不 `open`。
pub async fn read_from_open_async(
    file: &mut OpenLogFile,
    start_offset: u64,
    limits: ReadLimits,
) -> io::Result<ReadFromOffset> {
    let metadata = file.file.metadata().await?;
    let prefix = read_prefix_async(&mut file.file).await?;
    let encoding = crate::telemetry::logs::files::decoding::detect(&prefix);
    let mut identity = identity_from_metadata(&metadata, prefix);
    // 同 `inspect_open_full_async`：Windows 的 metadata 拿不到卷序列号/文件索引，
    // 而轮转识别靠的正是这对值 —— 必须从句柄补上。
    if identity.device_id.is_none() || identity.inode.is_none() {
        identity.device_id = file.device_id;
        identity.inode = file.inode;
    }
    let bounded_offset = start_offset.min(identity.file_len);
    file.file.seek(SeekFrom::Start(bounded_offset)).await?;

    let mut reader = BufReader::new(&mut file.file);
    let mut lines = Vec::new();
    let mut truncated_lines = 0usize;
    let mut committed_end_offset = bounded_offset;
    let mut line_start = bounded_offset;
    let mut line_consumed: u64 = 0;
    let mut consumed_total: u64 = 0;
    let mut line_buf: Vec<u8> = Vec::new();

    loop {
        if lines.len() >= limits.max_lines {
            break;
        }
        // 字节预算只在行边界结算：行内不因预算中断，否则长行（长度 > 预算）
        // 会每轮从行首重读、永不推进。
        if line_consumed == 0 && consumed_total >= limits.max_bytes as u64 {
            break;
        }

        let Some(chunk) = read_chunk_async(&mut reader, encoding).await? else {
            break;
        };

        // 行边界处若下一行会越过 `max_bytes`，停在当前行首，下次从行首继续。
        if line_consumed == 0
            && consumed_total > 0
            && consumed_total + chunk.take as u64 > limits.max_bytes as u64
        {
            break;
        }

        let truncated = append_bounded(&mut line_buf, &chunk.bytes, limits.max_line_bytes);
        reader.consume(chunk.take);
        line_consumed += chunk.take as u64;
        consumed_total += chunk.take as u64;

        if !chunk.has_newline {
            if !truncated {
                continue;
            }
            // 超长行：跳过剩余字节到行尾，再原子提交截断行。
            let skipped = skip_to_line_end_async(&mut reader).await?;
            line_consumed += skipped;
            consumed_total += skipped;
        }

        let end = line_start + line_consumed;
        lines.push(RawFileLine {
            text: crate::telemetry::logs::files::decoding::decode_line(&line_buf, encoding),
            start_offset: line_start,
            end_offset: end,
        });
        if truncated {
            truncated_lines += 1;
        }
        committed_end_offset = end;
        line_start = end;
        line_consumed = 0;
        line_buf.clear();
    }

    Ok(ReadFromOffset {
        identity,
        lines,
        committed_end_offset,
        truncated_lines,
    })
}

#[cfg(test)]
pub fn read_from_offset(
    path: &Path,
    start_offset: u64,
    limits: ReadLimits,
) -> io::Result<ReadFromOffset> {
    block_on(read_from_offset_async(path, start_offset, limits))
}

struct ReadChunk {
    take: usize,
    has_newline: bool,
    bytes: Vec<u8>,
}

/// 读取至行尾或缓冲区末尾；`None` 表示已到文件末尾。
async fn read_chunk_async(
    reader: &mut (impl AsyncBufRead + Unpin),
    encoding: crate::telemetry::logs::files::decoding::LogEncoding,
) -> io::Result<Option<ReadChunk>> {
    let available = reader.fill_buf().await?;
    if available.is_empty() {
        return Ok(None);
    }
    if let Some(pos) = available.iter().position(|byte| *byte == b'\n') {
        let mut take = pos + 1;
        // UTF-16LE 的换行是 `0A 00`：只切到 0A 会把高字节漏给下一行，
        // 那一行就变成以 NUL 开头。BE 的 `00 0A` 切在 0A 之后正好完整。
        if encoding.is_utf16() && available.get(pos + 1) == Some(&0) {
            take += 1;
        }
        Ok(Some(ReadChunk {
            take,
            has_newline: true,
            bytes: available[..take].to_vec(),
        }))
    } else {
        let take = available.len();
        Ok(Some(ReadChunk {
            take,
            has_newline: false,
            bytes: available.to_vec(),
        }))
    }
}

/// 跳过当前行剩余字节到行尾（或文件末尾），返回跳过的字节数。
async fn skip_to_line_end_async(reader: &mut (impl AsyncBufRead + Unpin)) -> io::Result<u64> {
    let mut skipped = 0u64;
    loop {
        let (take, found_newline) = {
            let rest = reader.fill_buf().await?;
            if rest.is_empty() {
                return Ok(skipped);
            }
            match rest.iter().position(|byte| *byte == b'\n') {
                Some(pos) => (pos + 1, true),
                None => (rest.len(), false),
            }
        };
        reader.consume(take);
        skipped += take as u64;
        if found_newline {
            return Ok(skipped);
        }
    }
}

/// 追加字节但不超过 `max`；返回是否发生了截断。
fn append_bounded(buf: &mut Vec<u8>, chunk: &[u8], max: usize) -> bool {
    if buf.len() >= max {
        return true;
    }
    let room = max - buf.len();
    if chunk.len() > room {
        buf.extend_from_slice(&chunk[..room]);
        true
    } else {
        buf.extend_from_slice(chunk);
        false
    }
}

#[cfg(test)]
pub async fn checkpoint_probe_async(
    path: &Path,
    checkpoint_offset: u64,
) -> io::Result<Option<String>> {
    if checkpoint_offset == 0 {
        return Ok(None);
    }

    let mut file = OpenLogFile::open(path).await?;
    checkpoint_probe_on(&mut file, checkpoint_offset).await
}

/// checkpoint 处的 16 字节探针，从**已打开**的句柄读（不 `open`）。
pub async fn checkpoint_probe_on(
    file: &mut OpenLogFile,
    checkpoint_offset: u64,
) -> io::Result<Option<String>> {
    if checkpoint_offset == 0 {
        return Ok(None);
    }

    let probe_len = (checkpoint_offset as usize).min(CHECKPOINT_PROBE_BYTES);
    let probe_start = checkpoint_offset - probe_len as u64;
    file.file.seek(SeekFrom::Start(probe_start)).await?;
    let mut buf = vec![0u8; probe_len];
    file.file.read_exact(&mut buf).await?;
    Ok(Some(fingerprint(&buf)))
}

#[cfg(test)]
pub fn checkpoint_probe(path: &Path, checkpoint_offset: u64) -> io::Result<Option<String>> {
    block_on(checkpoint_probe_async(path, checkpoint_offset))
}

fn identity_from_metadata(metadata: &fs::Metadata, prefix: Vec<u8>) -> ObservedFileIdentity {
    let (device_id, inode) = super::fs_ident::identity_from_metadata(metadata);
    ObservedFileIdentity {
        device_id,
        inode,
        fingerprint: Some(fingerprint(&prefix)),
        file_len: metadata.len(),
    }
}

async fn read_prefix_async(file: &mut File) -> io::Result<Vec<u8>> {
    file.seek(SeekFrom::Start(0)).await?;
    // 32 字节：**这个长度同时是 checkpoint 探针（copytruncate 识别）的口径**，
    // 改它会改变所有已有探针的指纹、让"同前缀不重启"的判定失效。
    // 编码判定在这个长度上仍然够用（BOM 4 字节；UTF-16 门槛按码元数算）。
    let mut prefix = vec![0u8; 32];
    let size = file.read(&mut prefix).await?;
    prefix.truncate(size);
    Ok(prefix)
}

/// 首字节是否像**二进制**（NUL 字节 / 已知魔数）。
///
/// 为什么不能只靠扩展名：`core`、`dump` 这类可能不带后缀；反过来 `.log` 也可能被轮转脚本
/// 直接写成 gzip。32 字节就够判 NUL 与常见魔数，代价可忽略。
pub fn prefix_looks_binary(prefix: &[u8]) -> bool {
    if prefix.is_empty() {
        return false;
    }
    const MAGICS: &[&[u8]] = &[
        b"\x1f\x8b",            // gzip
        b"BZh",                 // bzip2
        b"\xfd7zXZ\x00",        // xz
        b"\x28\xb5\x2f\xfd",    // zstd
        b"PK\x03\x04",          // zip
        b"7z\xbc\xaf\x27\x1c",  // 7z
        b"\x04\x22\x4d\x18",    // lz4
        b"\x7fELF",             // ELF
        b"\xcf\xfa\xed\xfe",    // Mach-O 64
        b"\xca\xfe\xba\xbe",    // Mach-O fat / Java class
        b"\x89PNG",             // PNG
        b"SQLite format 3\x00", // SQLite
        b"%PDF",                // PDF
    ];
    // **先认魔数**，再谈 UTF-16：`1F 8B 08 00`（gzip）这种头部恰好也"NUL 在奇位"，
    // 按 UTF-16 启发式放行就会把压缩包当文本读。
    if MAGICS.iter().any(|magic| prefix.starts_with(magic)) {
        return true;
    }
    // UTF-16 文本**必然**含 NUL（ASCII 的高字节），不能按"含 NUL = 二进制"跳过，
    // 否则 PowerShell 一类程序写的日志在 Windows 上会一条都采不到。
    if crate::telemetry::logs::files::decoding::detect(prefix).is_utf16() {
        return false;
    }
    prefix.contains(&0)
}

fn fingerprint(bytes: &[u8]) -> String {
    let mut out = String::new();
    for byte in bytes {
        out.push(nibble_to_hex(byte >> 4));
        out.push(nibble_to_hex(byte & 0x0f));
    }
    out
}

fn nibble_to_hex(value: u8) -> char {
    match value {
        0..=9 => (b'0' + value) as char,
        _ => (b'a' + (value - 10)) as char,
    }
}

#[cfg(test)]
fn block_on<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build tokio runtime")
        .block_on(future)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::{
        ObservedFileIdentity, ReadLimits, checkpoint_probe, inspect_path, prefix_looks_binary,
        read_from_offset, stable_file_id,
    };

    fn temp_file(name: &str) -> PathBuf {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("duration")
            .as_nanos();
        std::env::temp_dir().join(format!("wist-agentd-file-reader-{name}-{suffix}.log"))
    }

    fn default_limits() -> ReadLimits {
        ReadLimits::new(1_048_576, 4_194_304, 4096)
    }

    #[test]
    fn reads_only_complete_lines_and_keeps_partial_tail_uncommitted() {
        let path = temp_file("complete-lines");
        fs::write(&path, "first\nsecond\nthird").expect("write file");

        let read = read_from_offset(&path, 0, default_limits()).expect("read");

        assert_eq!(read.lines.len(), 2);
        assert_eq!(read.lines[0].text, "first\n");
        assert_eq!(read.lines[1].text, "second\n");
        assert_eq!(read.committed_end_offset, "first\nsecond\n".len() as u64);
        assert_eq!(read.truncated_lines, 0);
        fs::remove_file(path).ok();
    }

    #[test]
    fn inspect_path_reads_only_prefix_for_fingerprint() {
        let path = temp_file("inspect");
        fs::write(&path, "abcdefghijklmnopqrstuvwxyz1234567890").expect("write file");

        let identity = inspect_path(&path).expect("inspect");

        assert_eq!(identity.file_len, 36);
        assert_eq!(
            identity.fingerprint.as_deref(),
            Some("6162636465666768696a6b6c6d6e6f707172737475767778797a313233343536")
        );
        fs::remove_file(path).ok();
    }

    #[test]
    fn stable_file_id_ignores_path_when_device_and_inode_are_available() {
        let identity = ObservedFileIdentity {
            device_id: Some(11),
            inode: Some(22),
            fingerprint: Some("616263".to_string()),
            file_len: 3,
        };

        let first = stable_file_id(PathBuf::from("/tmp/app.log").as_path(), &identity);
        let second = stable_file_id(PathBuf::from("/tmp/app.log.1").as_path(), &identity);

        assert_eq!(first, second);
        assert_eq!(first, "dev:11:ino:22");
    }

    #[test]
    fn stable_file_id_includes_path_when_device_and_inode_are_unavailable() {
        let identity = ObservedFileIdentity {
            device_id: None,
            inode: None,
            fingerprint: Some("616263".to_string()),
            file_len: 3,
        };

        let first = stable_file_id(Path::new("/tmp/app.log"), &identity);
        let second = stable_file_id(Path::new("/tmp/other.log"), &identity);

        assert_ne!(first, second);
        assert!(first.contains("path:"));
        assert!(first.contains("fingerprint:616263"));
    }

    #[test]
    fn checkpoint_probe_uses_trailing_bytes_before_offset() {
        let path = temp_file("probe");
        fs::write(&path, "first\nsecond\nthird\n").expect("write file");

        let probe = checkpoint_probe(&path, "first\nsecond\n".len() as u64).expect("probe");

        assert_eq!(probe.as_deref(), Some("66697273740a7365636f6e640a"));
        fs::remove_file(path).ok();
    }

    #[test]
    fn truncates_over_long_line_and_counts_it() {
        let path = temp_file("long-line");
        fs::write(&path, "a".repeat(3000)).expect("write file");
        let limits = ReadLimits::new(1024, 1_048_576, 64);

        let read = read_from_offset(&path, 0, limits).expect("read");

        assert_eq!(read.lines.len(), 1);
        assert_eq!(read.truncated_lines, 1);
        assert_eq!(read.lines[0].text.len(), 1024);
        assert_eq!(read.lines[0].start_offset, 0);
        // 截断行的 end_offset 指向真实行尾（文件尾），checkpoint 不会卡住。
        assert_eq!(read.lines[0].end_offset, 3000);
        assert_eq!(read.committed_end_offset, 3000);
        fs::remove_file(path).ok();
    }

    #[test]
    fn long_line_truncation_keeps_following_line() {
        let path = temp_file("long-line-then-normal");
        let mut content = "b".repeat(2048);
        content.push('\n');
        content.push_str("next\n");
        fs::write(&path, &content).expect("write file");
        let limits = ReadLimits::new(1024, 1_048_576, 64);

        let read = read_from_offset(&path, 0, limits).expect("read");

        assert_eq!(read.lines.len(), 2);
        assert_eq!(read.truncated_lines, 1);
        assert_eq!(read.lines[0].text.len(), 1024);
        assert_eq!(read.lines[0].end_offset, 2049);
        assert_eq!(read.lines[1].text, "next\n");
        assert_eq!(read.lines[1].start_offset, 2049);
        assert_eq!(read.committed_end_offset, content.len() as u64);
        fs::remove_file(path).ok();
    }

    #[test]
    fn chunks_reads_by_max_lines_and_resumes_at_line_boundary() {
        let path = temp_file("chunked-lines");
        fs::write(&path, "l1\nl2\nl3\nl4\nl5\n").expect("write file");
        let limits = ReadLimits::new(1024, 1_048_576, 2);

        let first = read_from_offset(&path, 0, limits).expect("first read");
        assert_eq!(first.lines.len(), 2);
        assert_eq!(first.committed_end_offset, "l1\nl2\n".len() as u64);

        let second = read_from_offset(&path, first.committed_end_offset, limits).expect("second");
        assert_eq!(second.lines.len(), 2);
        assert_eq!(second.lines[0].text, "l3\n");
        assert_eq!(second.committed_end_offset, "l1\nl2\nl3\nl4\n".len() as u64);

        let third = read_from_offset(&path, second.committed_end_offset, limits).expect("third");
        assert_eq!(third.lines.len(), 1);
        assert_eq!(third.lines[0].text, "l5\n");
        fs::remove_file(path).ok();
    }

    #[test]
    fn stops_at_line_boundary_when_max_bytes_is_reached() {
        let path = temp_file("chunked-bytes");
        fs::write(&path, "aaaa\nbbbb\ncccc\n").expect("write file");
        // 每行 5 字节；上限 6 字节 → 一轮最多提交 1 行（第二行会越过上限）。
        let limits = ReadLimits::new(1024, 6, 64);

        let read = read_from_offset(&path, 0, limits).expect("read");

        assert_eq!(read.lines.len(), 1);
        assert_eq!(read.lines[0].text, "aaaa\n");
        assert_eq!(read.committed_end_offset, 5);
        fs::remove_file(path).ok();
    }

    #[test]
    fn resumes_from_line_start_after_byte_budget_stop() {
        let path = temp_file("byte-budget-resume");
        fs::write(&path, "aaaa\nbbbb\n").expect("write file");
        let limits = ReadLimits::new(1024, 6, 64);

        let first = read_from_offset(&path, 0, limits).expect("first read");
        assert_eq!(first.lines.len(), 1);
        assert_eq!(first.committed_end_offset, 5);

        let second = read_from_offset(&path, first.committed_end_offset, limits).expect("second");
        assert_eq!(second.lines.len(), 1);
        assert_eq!(second.lines[0].text, "bbbb\n");
        assert_eq!(second.lines[0].start_offset, 5);
        assert_eq!(second.committed_end_offset, 10);
        fs::remove_file(path).ok();
    }

    // Review 1：行长 > 预算但 < 单行上限，且跨多个缓冲块——必须能推进，不能卡死。
    #[test]
    fn long_line_larger_than_read_budget_still_completes() {
        let path = temp_file("line-over-budget");
        let mut content = "a".repeat(20_000);
        content.push('\n');
        content.push_str("tail\n");
        fs::write(&path, &content).expect("write file");
        // 预算 16 字节 << 行长 20001 字节，但单行上限 64KiB 不截断。
        let limits = ReadLimits::new(65_536, 16, 64);

        let read = read_from_offset(&path, 0, limits).expect("read");

        assert_eq!(read.lines.len(), 1);
        assert_eq!(read.lines[0].text.len(), 20_001);
        assert_eq!(read.truncated_lines, 0);
        assert_eq!(read.committed_end_offset, 20_001);

        let next = read_from_offset(&path, read.committed_end_offset, limits).expect("next");
        assert_eq!(next.lines.len(), 1);
        assert_eq!(next.lines[0].text, "tail\n");
        fs::remove_file(path).ok();
    }

    // Review 3：恰好等于上限不截断；超出 1 字节（含被丢弃的换行）即截断并计数。
    #[test]
    fn line_exactly_at_max_line_bytes_is_not_truncated() {
        let path = temp_file("line-at-limit");
        fs::write(&path, "abc\n").expect("write file");
        let limits = ReadLimits::new(4, 1_048_576, 64);

        let read = read_from_offset(&path, 0, limits).expect("read");

        assert_eq!(read.lines.len(), 1);
        assert_eq!(read.lines[0].text, "abc\n");
        assert_eq!(read.truncated_lines, 0);
        assert_eq!(read.committed_end_offset, 4);
        fs::remove_file(path).ok();
    }

    #[test]
    fn line_one_byte_over_max_line_bytes_is_truncated_and_counted() {
        let path = temp_file("line-over-limit-by-one");
        fs::write(&path, "abc\n").expect("write file");
        let limits = ReadLimits::new(3, 1_048_576, 64);

        let read = read_from_offset(&path, 0, limits).expect("read");

        assert_eq!(read.lines.len(), 1);
        assert_eq!(read.lines[0].text, "abc");
        assert_eq!(read.truncated_lines, 1);
        assert_eq!(read.committed_end_offset, 4);
        fs::remove_file(path).ok();
    }

    #[test]
    fn truncated_line_without_trailing_newline_is_committed_at_eof() {
        let path = temp_file("truncated-eof");
        fs::write(&path, "a".repeat(2000)).expect("write file");
        let limits = ReadLimits::new(1024, 1_048_576, 64);

        let read = read_from_offset(&path, 0, limits).expect("read");

        assert_eq!(read.lines.len(), 1);
        assert_eq!(read.truncated_lines, 1);
        assert_eq!(read.lines[0].text.len(), 1024);
        assert_eq!(read.committed_end_offset, 2000);
        fs::remove_file(path).ok();
    }

    #[test]
    fn multiple_truncated_lines_are_each_counted() {
        let path = temp_file("multiple-truncated");
        let mut content = "x".repeat(1500);
        content.push('\n');
        content.push_str("ok\n");
        content.push_str(&"y".repeat(1500));
        content.push('\n');
        fs::write(&path, &content).expect("write file");
        let limits = ReadLimits::new(1024, 1_048_576, 64);

        let read = read_from_offset(&path, 0, limits).expect("read");

        assert_eq!(read.lines.len(), 3);
        assert_eq!(read.truncated_lines, 2);
        assert_eq!(read.lines[1].text, "ok\n");
        assert_eq!(read.committed_end_offset, content.len() as u64);
        fs::remove_file(path).ok();
    }

    #[test]
    fn truncated_long_line_with_small_budget_still_completes() {
        let path = temp_file("truncated-over-budget");
        let mut content = "a".repeat(20_000);
        content.push('\n');
        content.push_str("tail\n");
        fs::write(&path, &content).expect("write file");
        // 预算 16 字节 + 单行上限 1024：分块截断必须在同一轮内跳完行尾并提交。
        let limits = ReadLimits::new(1024, 16, 64);

        let read = read_from_offset(&path, 0, limits).expect("read");

        assert_eq!(read.lines.len(), 1);
        assert_eq!(read.truncated_lines, 1);
        assert_eq!(read.lines[0].text.len(), 1024);
        assert_eq!(read.lines[0].end_offset, 20_001);
        assert_eq!(read.committed_end_offset, 20_001);

        let next = read_from_offset(&path, read.committed_end_offset, limits).expect("next");
        assert_eq!(next.lines.len(), 1);
        assert_eq!(next.lines[0].text, "tail\n");
        fs::remove_file(path).ok();
    }

    #[test]
    fn read_limits_clamp_zero_to_one_and_still_make_progress() {
        let limits = ReadLimits::new(0, 0, 0);
        assert_eq!(limits.max_line_bytes, 1);
        assert_eq!(limits.max_bytes, 1);
        assert_eq!(limits.max_lines, 1);

        let path = temp_file("zero-limits");
        fs::write(&path, "ab\nc\n").expect("write file");

        let read = read_from_offset(&path, 0, limits).expect("read");

        assert_eq!(read.lines.len(), 1);
        assert_eq!(read.truncated_lines, 1);
        assert_eq!(read.committed_end_offset, 3);
        fs::remove_file(path).ok();
    }

    #[test]
    fn binary_prefixes_are_detected() {
        // 常见魔数：gzip / ELF / SQLite / xz / zip。
        assert!(prefix_looks_binary(&[0x1f, 0x8b, 0x08, 0x00]));
        assert!(prefix_looks_binary(b"\x7fELF\x02\x01"));
        assert!(prefix_looks_binary(b"SQLite format 3\x00"));
        assert!(prefix_looks_binary(b"\xfd7zXZ\x00"));
        assert!(prefix_looks_binary(b"PK\x03\x04"));
        // 前缀里出现 NUL（无头二进制的常见特征）。
        assert!(prefix_looks_binary(b"abc\0def"));
        // 文本（含 UTF-8 中文、JSON）不能被误判。
        assert!(!prefix_looks_binary(b"2026-12-01T02:00:00Z INFO hello\n"));
        assert!(!prefix_looks_binary("应用启动完成\n".as_bytes()));
        assert!(!prefix_looks_binary(b"{\"level\":\"info\"}\n"));
        assert!(!prefix_looks_binary(b""));
    }
}

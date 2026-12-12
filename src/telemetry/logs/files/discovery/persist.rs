//! 目录索引的落盘：快照原子写 + `.prev` 回退 + WAL 追加/重放/compact。
//!
//! 纪律（见 `docs/design/log-file-discovery-incremental-scan.md` §9/§11）：
//! - 快照先写 `tmp` → `fsync` → `rename` → `fsync(dir)`；旧快照轮换成 `.prev`；
//! - WAL 分帧 `[len u32][payload][crc32 u32]`，尾部半条记录在重放时**直接丢弃**；
//! - 索引是**缓存不是真值**：任何损坏都应回退（`.prev` → 兜底扫），
//!   **不得**冒泡成采集失败。
//!
//! 与 `checkpoints.json` 解耦：这里丢了只影响「下一轮多扫一点」。

use std::io;
use std::path::{Path, PathBuf};

use tokio::io::AsyncWriteExt;

use super::dir_index::{DirIndex, IndexError, apply_wal_record, crc32, decode, encode};

/// 一个 input 的索引文件路径集合。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirIndexPaths {
    pub snapshot: PathBuf,
    pub prev: PathBuf,
    pub wal: PathBuf,
}

/// 与 `log_checkpoints::path_for` 同目录，避免与 execution state 混写。
pub fn paths_for(state_dir: &Path, input_id: &str) -> DirIndexPaths {
    let root = state_dir.join("logs").join("file_inputs").join(input_id);
    DirIndexPaths {
        snapshot: root.join("dir_index.bin"),
        prev: root.join("dir_index.bin.prev"),
        wal: root.join("dir_index.wal"),
    }
}

/// 加载结果。
#[derive(Debug)]
pub enum LoadOutcome {
    Loaded(DirIndex),
    /// 没有索引（首次运行 / 已被清理）：调用方转兜底扫。
    Missing,
    /// 快照与 `.prev` 都不可用：调用方转兜底扫，并打一次 warn。
    Corrupt(&'static str),
}

/// 加载「快照 + `.prev` 回退 + WAL 重放」。
pub async fn load(paths: &DirIndexPaths) -> io::Result<LoadOutcome> {
    let mut last_error: Option<IndexError> = None;

    let mut index = match read_optional(&paths.snapshot).await? {
        Some(bytes) => match decode(&bytes) {
            Ok(index) => Some(index),
            Err(err) => {
                last_error = Some(err);
                None
            }
        },
        None => None,
    };

    if index.is_none() {
        let fallback = read_optional(&paths.prev).await?;
        if let Some(bytes) = fallback {
            match decode(&bytes) {
                Ok(loaded) => index = Some(loaded),
                Err(err) => {
                    if last_error.is_none() {
                        last_error = Some(err);
                    }
                }
            }
        }
    }

    let Some(mut index) = index else {
        // 没有快照时，**WAL 仍可能有效**：首次运行只写 WAL、还没 compact，
        // 或者快照被外部删了。从空索引重放即可（索引只是缓存）。
        if last_error.is_none()
            && let Some(wal) = read_optional(&paths.wal).await?
        {
            let mut fresh = DirIndex::new(0);
            replay(&mut fresh, &wal);
            return Ok(LoadOutcome::Loaded(fresh));
        }
        return Ok(match last_error {
            Some(err) => LoadOutcome::Corrupt(err.reason()),
            None => LoadOutcome::Missing,
        });
    };

    if let Some(wal) = read_optional(&paths.wal).await? {
        replay(&mut index, &wal);
    }
    Ok(LoadOutcome::Loaded(index))
}

/// 写入快照（原子 + `.prev` 轮换）。
///
/// 引擎走 [`compact`]（快照 + 清 WAL）；这个入口留给 P3/P5 的“只快照不截断”场景。
#[allow(dead_code)]
pub async fn save_snapshot(paths: &DirIndexPaths, index: &DirIndex) -> io::Result<()> {
    write_snapshot(paths, &encode(index)).await
}

/// 追加 WAL 记录（一个 tick 一批，一次 `sync_data`）。
pub async fn append_wal(paths: &DirIndexPaths, records: &[Vec<u8>]) -> io::Result<()> {
    if records.is_empty() {
        return Ok(());
    }
    if let Some(parent) = paths.wal.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    let mut frame = Vec::new();
    for payload in records {
        frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        frame.extend_from_slice(payload);
        frame.extend_from_slice(&crc32(payload).to_le_bytes());
    }
    let mut file = tokio::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&paths.wal)
        .await?;
    file.write_all(&frame).await?;
    file.sync_data().await?;
    Ok(())
}

/// 快照 + 清空 WAL（周期或体积阈值触发）。
pub async fn compact(paths: &DirIndexPaths, index: &DirIndex) -> io::Result<()> {
    write_snapshot(paths, &encode(index)).await?;
    let file = tokio::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&paths.wal)
        .await?;
    file.sync_all().await?;
    Ok(())
}

/// 重放 WAL；返回成功应用的记录数。遇到半条 / 校验失败 / 未知类型即停。
pub fn replay(index: &mut DirIndex, bytes: &[u8]) -> usize {
    let mut position = 0usize;
    let mut applied = 0usize;
    while position + 8 <= bytes.len() {
        let len = u32::from_le_bytes(
            bytes[position..position + 4]
                .try_into()
                .expect("4 bytes checked above"),
        ) as usize;
        let payload_start = position + 4;
        let Some(payload_end) = payload_start.checked_add(len) else {
            break;
        };
        let Some(frame_end) = payload_end.checked_add(4) else {
            break;
        };
        if frame_end > bytes.len() {
            break;
        }
        let payload = &bytes[payload_start..payload_end];
        let expected = u32::from_le_bytes(
            bytes[payload_end..frame_end]
                .try_into()
                .expect("4 bytes checked above"),
        );
        if crc32(payload) != expected {
            break;
        }
        if !apply_wal_record(index, payload) {
            break;
        }
        applied += 1;
        position = frame_end;
    }
    applied
}

/// WAL 当前字节数（不存在 = 0）。用于判断是否该 compact。
pub async fn wal_len(paths: &DirIndexPaths) -> io::Result<u64> {
    match tokio::fs::metadata(&paths.wal).await {
        Ok(meta) => Ok(meta.len()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(0),
        Err(err) => Err(err),
    }
}

async fn read_optional(path: &Path) -> io::Result<Option<Vec<u8>>> {
    match tokio::fs::read(path).await {
        Ok(bytes) => Ok(Some(bytes)),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

/// 二进制快照**不追加换行**（`fs_async::write_bytes_atomic_async` 会追加 `\n`，
/// 那会把末尾的 crc 变成 5 字节）。
async fn write_snapshot(paths: &DirIndexPaths, bytes: &[u8]) -> io::Result<()> {
    if let Some(parent) = paths.snapshot.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    let tmp = paths.snapshot.with_extension("bin.tmp");
    {
        let mut file = tokio::fs::File::create(&tmp).await?;
        file.write_all(bytes).await?;
        file.sync_all().await?;
    }
    if tokio::fs::try_exists(&paths.snapshot)
        .await
        .unwrap_or(false)
    {
        tokio::fs::rename(&paths.snapshot, &paths.prev).await?;
    }
    tokio::fs::rename(&tmp, &paths.snapshot).await?;
    // 目录 fsync 只有 unix 有意义：Windows 上 `File::open(目录)` 直接失败
    // （拒绝访问 / os error 5），NTFS 也没有"目录项落盘"这个可等待动作。
    // 与 `fs_async.rs::sync_parent_dir_async` 同一条纪律。
    #[cfg(unix)]
    if let Some(parent) = paths.snapshot.parent() {
        tokio::fs::File::open(parent).await?.sync_all().await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::telemetry::logs::files::discovery::dir_index::{
        DirEntry, ScanCursor, wal_record_cursor, wal_record_remove, wal_record_upsert,
    };
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(name: &str) -> PathBuf {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("duration")
            .as_nanos();
        std::env::temp_dir().join(format!("wist-agentd-dir-index-{name}-{suffix}"))
    }

    fn entry(path: &str) -> DirEntry {
        DirEntry {
            path: PathBuf::from(path),
            dir_mtime_ns: 1,
            last_scan_at_ms: 2,
            next_scan_at_ms: 3,
            backoff_level: 0,
            flags: 0,
        }
    }

    fn index_with(paths: &[&str]) -> DirIndex {
        let mut index = DirIndex::new(1);
        for path in paths {
            index.upsert(entry(path));
        }
        index
    }

    #[tokio::test]
    async fn save_then_load_round_trip() {
        let root = temp_dir("round-trip");
        let paths = paths_for(&root, "app");
        let index = index_with(&["/data/a", "/data/b"]);

        save_snapshot(&paths, &index).await.expect("save");
        let outcome = load(&paths).await.expect("load");

        match outcome {
            LoadOutcome::Loaded(loaded) => assert_eq!(loaded, index),
            other => panic!("expected loaded, got {other:?}"),
        }
        let _ = tokio::fs::remove_dir_all(&root).await;
    }

    #[tokio::test]
    async fn missing_index_is_reported_as_missing() {
        let root = temp_dir("missing");
        let paths = paths_for(&root, "app");

        let outcome = load(&paths).await.expect("load");
        assert!(matches!(outcome, LoadOutcome::Missing));
        let _ = tokio::fs::remove_dir_all(&root).await;
    }

    #[tokio::test]
    async fn wal_only_without_snapshot_is_loaded() {
        // P2 修过的真 bug：首轮只写 WAL、还没 compact，若 load 只看快照就会
        // 返回 Missing，于是**每个 tick 都把索引丢掉**，子目录永远发现不了。
        let root = temp_dir("wal-only");
        let paths = paths_for(&root, "app");
        append_wal(&paths, &[wal_record_upsert(&entry("/data/a"))])
            .await
            .expect("wal");
        assert!(!tokio::fs::try_exists(&paths.snapshot).await.unwrap());

        match load(&paths).await.expect("load") {
            LoadOutcome::Loaded(loaded) => {
                assert_eq!(loaded.len(), 1);
                assert!(loaded.get(Path::new("/data/a")).is_some());
            }
            other => panic!("expected WAL-only load, got {other:?}"),
        }
        let _ = tokio::fs::remove_dir_all(&root).await;
    }

    #[tokio::test]
    async fn corrupt_snapshot_falls_back_to_prev() {
        let root = temp_dir("prev-fallback");
        let paths = paths_for(&root, "app");
        let first = index_with(&["/data/a"]);
        let second = index_with(&["/data/a", "/data/b"]);

        save_snapshot(&paths, &first).await.expect("save first");
        save_snapshot(&paths, &second).await.expect("save second");
        assert!(tokio::fs::try_exists(&paths.prev).await.unwrap());

        // 破坏当前快照（翻中间一个字节）。
        let mut bytes = tokio::fs::read(&paths.snapshot).await.expect("read");
        let middle = bytes.len() / 2;
        bytes[middle] ^= 0xFF;
        tokio::fs::write(&paths.snapshot, &bytes)
            .await
            .expect("corrupt");

        match load(&paths).await.expect("load") {
            LoadOutcome::Loaded(loaded) => {
                assert_eq!(loaded.len(), 1, "应回退到上一代快照");
                assert!(loaded.get(Path::new("/data/b")).is_none());
            }
            other => panic!("expected prev fallback, got {other:?}"),
        }
        let _ = tokio::fs::remove_dir_all(&root).await;
    }

    #[tokio::test]
    async fn both_generations_corrupt_reports_corruption() {
        let root = temp_dir("both-corrupt");
        let paths = paths_for(&root, "app");
        save_snapshot(&paths, &index_with(&["/data/a"]))
            .await
            .expect("save first");
        save_snapshot(&paths, &index_with(&["/data/a", "/data/b"]))
            .await
            .expect("save second");

        for path in [&paths.snapshot, &paths.prev] {
            let mut bytes = tokio::fs::read(path).await.expect("read");
            let middle = bytes.len() / 2;
            bytes[middle] ^= 0xFF;
            tokio::fs::write(path, &bytes).await.expect("corrupt");
        }

        match load(&paths).await.expect("load") {
            LoadOutcome::Corrupt(reason) => assert_eq!(reason, "crc mismatch"),
            other => panic!("expected corruption, got {other:?}"),
        }
        let _ = tokio::fs::remove_dir_all(&root).await;
    }

    #[tokio::test]
    async fn wal_records_are_applied_on_load() {
        let root = temp_dir("wal-replay");
        let paths = paths_for(&root, "app");
        save_snapshot(&paths, &index_with(&["/data/a"]))
            .await
            .expect("save");

        let cursor = ScanCursor {
            stack: vec![(PathBuf::from("/data/a"), 4)],
            started_at_ms: 9,
            epoch: 1,
        };
        append_wal(
            &paths,
            &[
                wal_record_upsert(&entry("/data/b")),
                wal_record_remove(Path::new("/data/a")),
                wal_record_cursor(&cursor),
            ],
        )
        .await
        .expect("wal");

        match load(&paths).await.expect("load") {
            LoadOutcome::Loaded(loaded) => {
                assert_eq!(loaded.len(), 1);
                assert!(loaded.get(Path::new("/data/b")).is_some());
                assert!(loaded.get(Path::new("/data/a")).is_none());
                assert_eq!(loaded.cursor.stack, cursor.stack);
            }
            other => panic!("expected loaded, got {other:?}"),
        }
        let _ = tokio::fs::remove_dir_all(&root).await;
    }

    #[tokio::test]
    async fn partial_wal_tail_is_discarded() {
        let root = temp_dir("wal-partial");
        let paths = paths_for(&root, "app");
        save_snapshot(&paths, &index_with(&["/data/a"]))
            .await
            .expect("save");
        append_wal(&paths, &[wal_record_upsert(&entry("/data/b"))])
            .await
            .expect("wal");

        // 模拟写到一半：追加一个长度头但没有 payload。
        {
            use tokio::io::AsyncWriteExt;
            let mut file = tokio::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&paths.wal)
                .await
                .expect("open wal");
            file.write_all(&[0x40, 0x00, 0x00, 0x00])
                .await
                .expect("partial frame");
            file.sync_all().await.expect("sync");
        }

        match load(&paths).await.expect("load") {
            LoadOutcome::Loaded(loaded) => {
                assert_eq!(loaded.len(), 2, "完整记录必须生效，半条必须丢弃");
                assert!(loaded.get(Path::new("/data/b")).is_some());
            }
            other => panic!("expected loaded, got {other:?}"),
        }
        let _ = tokio::fs::remove_dir_all(&root).await;
    }

    #[tokio::test]
    async fn compact_clears_the_wal() {
        let root = temp_dir("compact");
        let paths = paths_for(&root, "app");
        save_snapshot(&paths, &index_with(&["/data/a"]))
            .await
            .expect("save");
        append_wal(&paths, &[wal_record_upsert(&entry("/data/b"))])
            .await
            .expect("wal");
        let index = index_with(&["/data/a", "/data/b"]);

        compact(&paths, &index).await.expect("compact");
        let wal_len = tokio::fs::metadata(&paths.wal)
            .await
            .expect("wal metadata")
            .len();
        assert_eq!(wal_len, 0);

        match load(&paths).await.expect("load") {
            LoadOutcome::Loaded(loaded) => assert_eq!(loaded.len(), 2),
            other => panic!("expected loaded, got {other:?}"),
        }
        let _ = tokio::fs::remove_dir_all(&root).await;
    }

    #[tokio::test]
    async fn unwritable_parent_is_an_error_not_a_panic() {
        let root = temp_dir("unwritable");
        tokio::fs::create_dir_all(&root).await.expect("mkdir");
        let blocker = root.join("blocker");
        tokio::fs::write(&blocker, b"not a directory")
            .await
            .expect("write blocker");

        // 把 blocker 当成 state_dir：其下无法建目录。
        let paths = paths_for(&blocker, "app");
        let result = save_snapshot(&paths, &index_with(&["/data/a"])).await;
        assert!(result.is_err(), "父路径不可创建时必须返回错误");
        let _ = tokio::fs::remove_dir_all(&root).await;
    }

    #[tokio::test]
    async fn replay_stops_at_unknown_record() {
        let mut index = DirIndex::new(1);
        let mut frame = Vec::new();
        let payload = wal_record_upsert(&entry("/data/a"));
        frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        frame.extend_from_slice(&payload);
        frame.extend_from_slice(&crc32(&payload).to_le_bytes());
        // 未知记录类型 + 正确帧。
        let unknown = vec![0xEE_u8];
        frame.extend_from_slice(&(unknown.len() as u32).to_le_bytes());
        frame.extend_from_slice(&unknown);
        frame.extend_from_slice(&crc32(&unknown).to_le_bytes());

        assert_eq!(replay(&mut index, &frame), 1);
        assert_eq!(index.len(), 1);
    }

    #[tokio::test]
    async fn replaying_the_same_wal_twice_is_idempotent() {
        let root = temp_dir("wal-idempotent");
        let paths = paths_for(&root, "app");
        save_snapshot(&paths, &index_with(&["/data/a"]))
            .await
            .expect("save");
        append_wal(
            &paths,
            &[
                wal_record_upsert(&entry("/data/b")),
                wal_record_remove(Path::new("/data/a")),
            ],
        )
        .await
        .expect("wal");

        let first = match load(&paths).await.expect("load 1") {
            LoadOutcome::Loaded(index) => index,
            other => panic!("{other:?}"),
        };
        let second = match load(&paths).await.expect("load 2") {
            LoadOutcome::Loaded(index) => index,
            other => panic!("{other:?}"),
        };
        assert_eq!(first, second, "重放必须幂等");
        assert!(first.get(Path::new("/data/b")).is_some());
        assert!(first.get(Path::new("/data/a")).is_none());
        let _ = tokio::fs::remove_dir_all(&root).await;
    }

    #[tokio::test]
    async fn garbage_wal_prefix_stops_replay() {
        let root = temp_dir("wal-garbage");
        let paths = paths_for(&root, "app");
        save_snapshot(&paths, &index_with(&["/data/a"]))
            .await
            .expect("save");
        // 4 字节长度头 + 没有 payload：半条记录，重放必须停在这里。
        {
            use tokio::io::AsyncWriteExt;
            let mut file = tokio::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&paths.wal)
                .await
                .expect("open wal");
            file.write_all(&[0xDE, 0xAD, 0xBE, 0xEF])
                .await
                .expect("garbage");
            file.sync_all().await.expect("sync");
        }
        append_wal(&paths, &[wal_record_upsert(&entry("/data/b"))])
            .await
            .expect("wal");

        match load(&paths).await.expect("load") {
            LoadOutcome::Loaded(loaded) => {
                assert!(loaded.get(Path::new("/data/a")).is_some());
                assert!(
                    loaded.get(Path::new("/data/b")).is_none(),
                    "垃圾帧之后的记录不得生效"
                );
            }
            other => panic!("{other:?}"),
        }
        let _ = tokio::fs::remove_dir_all(&root).await;
    }

    #[tokio::test]
    async fn missing_snapshot_but_prev_is_loaded() {
        let root = temp_dir("prev-only");
        let paths = paths_for(&root, "app");
        save_snapshot(&paths, &index_with(&["/data/a"]))
            .await
            .expect("first");
        save_snapshot(&paths, &index_with(&["/data/a", "/data/b"]))
            .await
            .expect("second");
        // 模拟「旧快照已改名为 .prev、新快照还没 rename」时崩溃。
        tokio::fs::remove_file(&paths.snapshot)
            .await
            .expect("remove snapshot");

        match load(&paths).await.expect("load") {
            LoadOutcome::Loaded(loaded) => {
                assert_eq!(loaded.len(), 1);
                assert!(loaded.get(Path::new("/data/a")).is_some());
            }
            other => panic!("{other:?}"),
        }
        let _ = tokio::fs::remove_dir_all(&root).await;
    }
}

//! Sysmon 流采集的游标（`state/flows/sysmon/<run_id>.json`）。
//!
//! 与 `windows-evtlog-sysmon` 日志导出器的游标（`state/exporters/<input_id>.cursor`）分开：
//! 两个产品读同一个通道，但各自记录读到的 `EventRecordID`，互不覆盖。
//!
//! 游标值只在**记录已经交付上送**之后前进（由 daemon 决定何时调用 [`save_async`]），
//! 落盘用原子替换——进程在写一半时被杀，不会留下半截游标。

#![cfg_attr(not(windows), allow(dead_code))]

use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::fs_async::write_json_atomic_async;

/// 游标文件格式版本。格式变了要升它；读到不认识的版本按错误处理（不猜、不静默覆盖）。
pub(crate) const SCHEMA_VERSION: &str = "agentd.sysmon_flow_cursor/v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CursorFile {
    schema_version: String,
    event_record_id: u64,
}

pub(crate) fn path_for(state_dir: &Path, run_id: &str) -> PathBuf {
    state_dir
        .join("flows")
        .join("sysmon")
        .join(format!("{run_id}.json"))
}

/// 读游标；文件不存在 = 还没交付过（返回 `Ok(None)`，调用方按首轮处理）。
///
/// 文件坏了 / schema 不认识返回 `Err`：调用方会把它报成采集失败，而不是假装“没有游标”
/// 悄悄从最新事件开始（那会把中间一段静默跳过）。
pub(crate) async fn load_async(state_dir: &Path, run_id: &str) -> io::Result<Option<u64>> {
    let path = path_for(state_dir, run_id);
    let bytes = match tokio::fs::read(&path).await {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err),
    };
    let cursor: CursorFile = serde_json::from_slice(&bytes).map_err(|err| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{}: {err}", path.display()),
        )
    })?;
    if cursor.schema_version != SCHEMA_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "{}: unsupported cursor schema {:?}",
                path.display(),
                cursor.schema_version
            ),
        ));
    }
    Ok(Some(cursor.event_record_id))
}

/// 原子写游标（tmp + fsync + rename）。
pub(crate) async fn save_async(
    state_dir: &Path,
    run_id: &str,
    event_record_id: u64,
) -> io::Result<()> {
    let cursor = CursorFile {
        schema_version: SCHEMA_VERSION.to_string(),
        event_record_id,
    };
    write_json_atomic_async(&path_for(state_dir, run_id), &cursor).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "wist-agentd-sysmon-cursor-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ))
    }

    #[tokio::test]
    async fn missing_cursor_is_none_and_saved_cursor_round_trips() {
        let dir = temp_dir("round-trip");
        assert_eq!(
            load_async(&dir, "work-a-unit-sysmon")
                .await
                .expect("load missing"),
            None
        );
        save_async(&dir, "work-a-unit-sysmon", 987_654)
            .await
            .expect("save");
        assert_eq!(
            load_async(&dir, "work-a-unit-sysmon")
                .await
                .expect("load")
                .expect("present"),
            987_654
        );
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[tokio::test]
    async fn cursors_are_isolated_per_run_id() {
        let dir = temp_dir("isolated");
        save_async(&dir, "run-a", 10).await.expect("save a");
        save_async(&dir, "run-b", 20).await.expect("save b");
        assert_eq!(load_async(&dir, "run-a").await.expect("a"), Some(10));
        assert_eq!(load_async(&dir, "run-b").await.expect("b"), Some(20));
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[tokio::test]
    async fn corrupt_or_unknown_schema_cursor_is_an_error_not_a_silent_reset() {
        let dir = temp_dir("corrupt");
        std::fs::create_dir_all(dir.join("flows").join("sysmon")).expect("mkdir");
        let path = path_for(&dir, "run-a");
        std::fs::write(&path, b"{not json").expect("write");
        assert!(load_async(&dir, "run-a").await.is_err());
        std::fs::write(
            &path,
            br#"{"schema_version":"agentd.sysmon_flow_cursor/v0","event_record_id":1}"#,
        )
        .expect("write");
        assert!(load_async(&dir, "run-a").await.is_err());
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }
}

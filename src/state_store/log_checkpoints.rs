//! `state/logs/file_inputs/*/checkpoints.json` store.

use std::io;
use std::path::{Path, PathBuf};

use crate::fs_async::{read_json_async, write_json_atomic_async};
use wist_shared::time::now_rfc3339;

use crate::state_store::log_checkpoint_state::{LogCheckpointState, WRITE_SCHEMA_VERSION};

pub(crate) fn load_or_default(input_id: &str) -> LogCheckpointState {
    LogCheckpointState::new(input_id.to_string(), now_rfc3339())
}

pub fn path_for(state_dir: &Path, input_id: &str) -> PathBuf {
    state_dir
        .join("logs")
        .join("file_inputs")
        .join(input_id)
        .join("checkpoints.json")
}

pub(crate) async fn load_or_default_from_path_async(
    path: &Path,
    input_id: &str,
) -> io::Result<LogCheckpointState> {
    match tokio::fs::metadata(path).await {
        Ok(_) => {
            let state: LogCheckpointState = read_json_async(path).await?;
            // 不认识的 schema 当“读不动”处理：调用方会按 `startup_position` 重新定位，
            // 而不是带着一知半解的字段继续跑。
            state.ensure_supported_schema()?;
            Ok(state)
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(load_or_default(input_id)),
        Err(err) => Err(err),
    }
}

pub(crate) async fn store_async(path: &Path, state: &LogCheckpointState) -> io::Result<()> {
    // P5 起落盘一律写 v2（带 `tier` / `last_growth_at` / `next_stat_at`）。
    // 读侧从 P3 起就能读 v1/v2，所以滚动升级期间新旧二进制都能读这份文件；
    // 但**回滚到 P3 之前的二进制**会因 `deny_unknown_fields` 读不动整份 checkpoint ——
    // 回滚前必须先确认机队版本下限，见 `docs/design/log-file-state-schema.md`。
    if state.schema_version == WRITE_SCHEMA_VERSION {
        return write_json_atomic_async(path, state).await;
    }
    let mut normalized = state.clone();
    normalized.schema_version = WRITE_SCHEMA_VERSION.to_string();
    write_json_atomic_async(path, &normalized).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(name: &str) -> PathBuf {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("duration")
            .as_nanos();
        std::env::temp_dir().join(format!("wist-agentd-log-checkpoints-{name}-{suffix}"))
    }

    #[tokio::test]
    async fn store_and_load_async_round_trip() {
        let root = temp_dir("round-trip");
        let path = path_for(&root, "app");
        let state = LogCheckpointState::new("app".to_string(), "2026-04-13T00:00:00Z".to_string());

        store_async(&path, &state).await.expect("store");
        let loaded = load_or_default_from_path_async(&path, "app")
            .await
            .expect("load");

        assert_eq!(loaded, state);
        let _ = tokio::fs::remove_dir_all(&root).await;
    }

    #[tokio::test]
    async fn load_async_defaults_when_missing() {
        let root = temp_dir("default");
        let path = path_for(&root, "app");

        let loaded = load_or_default_from_path_async(&path, "app")
            .await
            .expect("load");

        assert_eq!(loaded.input_id, "app");
        assert!(loaded.files.is_empty());
    }

    #[tokio::test]
    async fn storing_preserves_v2_discovery_fields() {
        let root = temp_dir("v2-fields");
        let path = path_for(&root, "app");
        let json = r#"{
            "schema_version": "v2",
            "input_id": "app",
            "updated_at": "2026-12-03T00:00:00Z",
            "files": [{
                "file_id": "dev:1:ino:2",
                "path": "/a.log",
                "checkpoint_offset": 4,
                "tier": "warm",
                "last_growth_at": "2026-12-03T00:00:01Z",
                "next_stat_at": "2026-12-03T00:00:11Z"
            }]
        }"#;
        let state: LogCheckpointState = serde_json::from_str(json).expect("parse v2");

        store_async(&path, &state).await.expect("store");

        let raw = tokio::fs::read_to_string(&path).await.expect("read raw");
        assert!(
            raw.contains("\"schema_version\": \"v2\""),
            "落盘必须是 v2: {raw}"
        );
        assert!(raw.contains("\"tier\": \"warm\""), "tier 必须保留: {raw}");
        assert!(
            raw.contains("\"next_stat_at\": \"2026-12-03T00:00:11Z\""),
            "next_stat_at 必须保留: {raw}"
        );

        let loaded = load_or_default_from_path_async(&path, "app")
            .await
            .expect("load");
        assert_eq!(loaded.schema_version, "v2");
        assert_eq!(loaded.files.len(), 1);
        assert_eq!(loaded.files[0].tier.as_deref(), Some("warm"));
        let _ = tokio::fs::remove_dir_all(&root).await;
    }

    #[tokio::test]
    async fn storing_a_v2_state_twice_is_byte_identical() {
        let root = temp_dir("v2-idempotent");
        let path = path_for(&root, "app");
        let json = r#"{
            "schema_version": "v2",
            "input_id": "app",
            "updated_at": "2026-12-03T00:00:00Z",
            "files": [{
                "file_id": "dev:1:ino:2",
                "path": "/a.log",
                "checkpoint_offset": 4,
                "tier": "cool",
                "last_growth_at": "2026-12-03T00:00:01Z",
                "next_stat_at": "2026-12-03T00:00:11Z"
            }]
        }"#;
        let state: LogCheckpointState = serde_json::from_str(json).expect("parse v2");

        store_async(&path, &state).await.expect("first store");
        let first = tokio::fs::read(&path).await.expect("read first");
        store_async(&path, &state).await.expect("second store");
        let second = tokio::fs::read(&path).await.expect("read second");

        assert_eq!(first, second, "同样的状态重复落盘必须字节一致");
        let _ = tokio::fs::remove_dir_all(&root).await;
    }

    #[tokio::test]
    async fn storing_a_v1_state_upgrades_the_header_to_v2() {
        let root = temp_dir("upgrade-header");
        let path = path_for(&root, "app");
        let json = r#"{
            "schema_version": "v1",
            "input_id": "app",
            "updated_at": "2026-12-03T00:00:00Z",
            "files": [{"file_id": "dev:1:ino:2", "path": "/a.log", "checkpoint_offset": 4}]
        }"#;
        let state: LogCheckpointState = serde_json::from_str(json).expect("parse v1");

        store_async(&path, &state).await.expect("store");

        let raw = tokio::fs::read_to_string(&path).await.expect("read raw");
        assert!(
            raw.contains("\"schema_version\": \"v2\""),
            "落盘必须升级成 v2: {raw}"
        );
        let _ = tokio::fs::remove_dir_all(&root).await;
    }

    #[tokio::test]
    async fn loading_an_unsupported_schema_errors() {
        let root = temp_dir("bad-schema");
        let path = path_for(&root, "app");
        tokio::fs::create_dir_all(path.parent().expect("parent"))
            .await
            .expect("mkdir");
        tokio::fs::write(
            &path,
            r#"{"schema_version":"v9","input_id":"app","updated_at":"x","files":[]}"#,
        )
        .await
        .expect("write");

        let err = load_or_default_from_path_async(&path, "app")
            .await
            .expect_err("v9 must be rejected");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        let _ = tokio::fs::remove_dir_all(&root).await;
    }
}

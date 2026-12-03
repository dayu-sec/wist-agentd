//! Private file-input checkpoint state persisted by `wist-agentd`.

use std::io;

use serde::{Deserialize, Serialize};
use wist_shared::records::Record;

/// 读盘接受的 checkpoint schema 版本。
///
/// 演进顺序（见 `docs/design/log-file-discovery-implementation-plan.md`）：
/// P3 只**读** v2（仍写 v1），P5 起读写都用 v2。
pub(crate) const CHECKPOINT_SCHEMA_V1: &str = "v1";
pub(crate) const CHECKPOINT_SCHEMA_V2: &str = "v2";

/// 当前版本**写盘**用的 schema。
///
/// P5 起写 v2（带 `tier` / `last_growth_at` / `next_stat_at`）。
/// 升级前必须确认机队所有二进制都能读 v2（P3 起已支持）。
pub(crate) const WRITE_SCHEMA_VERSION: &str = CHECKPOINT_SCHEMA_V2;

/// serde 用：`false` 时不序列化这个字段（旧状态里没有它是常态）。
fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ::jumo_derive::Jumo)]
#[serde(deny_unknown_fields)]
#[jumo(kind = "struct", domain = "Discovery", module = "Discovery.Collect")]
pub(crate) struct LogCheckpointState {
    pub schema_version: String,
    pub input_id: String,
    pub updated_at: String,
    /// 【已废弃，保留兼容】历史遗留的 per-input `seq` 字段，仅用于兼容旧 checkpoint 反序列化
    /// （`deny_unknown_fields`）；全局 `seq` 高水位已迁移到独立文件 `state/logs/seq.json`
    /// （见 `state_store::log_seq_state`），本字段不再读写。
    #[serde(default)]
    pub next_seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_scan_ms: Option<i64>,
    /// 首次扫描时间（epoch ms）：只作“首扫已经做过”的标记与排障用。
    ///
    /// 纳管位置**不直接比它**：文件 `mtime` 来自文件系统的粗粒度时钟，与墙钟毫秒
    /// 有 1–10ms 偏差（Linux 上“首扫之后立刻创建的文件”会看起来比扫描时间更早）。
    /// 判定基准是下面的 `first_scan_watermark_ms`。
    ///
    /// 首次扫描时写入，重启保留（停机期间新出现的文件因此仍按 head 读）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_scan_at: Option<i64>,
    /// 首扫水位：首次扫描时**现存文件里最新的 `mtime`**（epoch ms）。
    ///
    /// - `mtime > 水位` → 首扫之后才出现 → 从文件头读（head）；
    /// - `mtime <= 水位` → 首扫时就存在 → 按 `startup_position`（默认 tail）；
    /// - `None` = 首扫时目录为空（或 mtime 全读不到）→ 之后出现的都算新文件。
    ///
    /// 水位与待判文件的 `mtime` 同源（都是文件系统时钟），不存在墙钟偏差。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_scan_watermark_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_multiline: Option<PendingMultilineState>,
    pub files: Vec<TrackedFileCheckpoint>,
}

impl LogCheckpointState {
    pub(crate) fn new(input_id: String, updated_at: String) -> Self {
        Self {
            schema_version: WRITE_SCHEMA_VERSION.to_string(),
            input_id,
            updated_at,
            next_seq: 0,
            last_scan_ms: None,
            first_scan_at: None,
            first_scan_watermark_ms: None,
            pending_multiline: None,
            files: Vec::new(),
        }
    }

    /// 只接受本版本认识的 schema。
    ///
    /// 调用方（`log_checkpoints::load_or_default_from_path_async`）把错误当成
    /// “读不动”处理 → 按 `startup_position` 重新定位（`tail` 安全，`head` 可能重放）。
    /// 拒绝未知版本的目的是**不静默丢字段**：未来版本加的非空字段会被
    /// `deny_unknown_fields` 拒绝，这里给一个可读的错误。
    pub(crate) fn ensure_supported_schema(&self) -> io::Result<()> {
        match self.schema_version.as_str() {
            CHECKPOINT_SCHEMA_V1 | CHECKPOINT_SCHEMA_V2 => Ok(()),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported checkpoint schema `{other}`"),
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ::jumo_derive::Jumo)]
#[serde(deny_unknown_fields)]
#[jumo(kind = "struct", domain = "Discovery", module = "Discovery.Collect")]
pub(crate) struct PendingMultilineState {
    pub source_path: String,
    /// 上次**喂进**这条记录的时间（用于"空闲多久算到头"）。没有新行时不动它 ——
    /// 否则手里那条永远显得刚更新过，到期封口再也等不到。
    pub last_updated_at: String,
    /// 手里那条未封口的记录（正文 + 来源区间 + 行数），由
    /// `wist_shared::records::Delimiter` 界定出来，跨 tick / 跨重启接着算。
    /// 它的 `completion` 此刻还没定（只在封口那一刻有意义）。
    pub record: Record,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ::jumo_derive::Jumo)]
#[serde(deny_unknown_fields)]
#[jumo(kind = "struct", domain = "Discovery", module = "Discovery.Collect")]
pub(crate) struct TrackedFileCheckpoint {
    pub file_id: String,
    pub path: String,
    pub device_id: Option<u64>,
    pub inode: Option<u64>,
    pub fingerprint: Option<String>,
    pub checkpoint_offset: u64,
    pub checkpoint_probe: Option<String>,
    pub last_size: Option<u64>,
    pub last_read_at: Option<String>,
    pub last_commit_point_at: Option<String>,
    pub rotated_from_path: Option<String>,
    /// 符号链接解析后的真实路径；空 = 与 `path` 相同（旧状态 / 普通文件）。
    ///
    /// 用途：容器日志的 `path` 是 `/var/log/containers/...` 的 symlink，而轮转发生在
    /// `/var/log/pods/...` 的真实目录里 —— 按 `path` 的父目录找旧文件永远找不到。
    #[serde(default)]
    pub real_path: String,
    /// 这个文件自己的未封口多行块。多文件 input 不能共用 input 级的一份，
    /// 否则两个文件交错写入时会把块粘错。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_multiline: Option<PendingMultilineState>,
    /// 首字节已判定为**非文本**（无扩展名 `core` / 被轮转脚本写成 gzip 的 `.log` 等）。
    ///
    /// 为 true 时 `read_one_file` 直接跳过，**不再 `open` / 读首字节**，也不再占 fd ——
    /// 直到文件的 `(device, inode, size)` 变化（轮转 / 截断 / 被改写）才重新探测。
    /// 发现期已按扩展名挡过一层（`.gz` 等），这里是**无扩展名二进制**的兜底。
    #[serde(default, skip_serializing_if = "is_false")]
    pub skip_non_text: bool,
    /// v2 起：活跃度分级（`hot` / `warm` / `cool` / `cold`）。
    ///
    /// 纯粹是落盘的可读标签（排障 / 自观测）；调度**不**消费它，而是按
    /// `last_growth_at` 重新算（避免同一份数据两处口径）。v1 状态里没有它。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier: Option<String>,
    /// v2 起：最近一次观测到文件增长的时间（RFC3339）。P5 起由采集端写入。
    ///
    /// 含义是“多久没长了”，不是“上次读过”。文件只有 offset 前进才更新它，
    /// 所以冷文件即使被轮询也不会重新变热。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_growth_at: Option<String>,
    /// v2 起：下次 `stat` 时间（RFC3339）。P5 起由采集端写入。
    ///
    /// 采集端只在 `now >= next_stat_at`（或文件有积压 / 待封口块）时才去读这个文件；
    /// 早到的轮次直接跳过，不 acquire fd。粒度随分级：hot 1s / warm 3s / cool·cold = SLO。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_stat_at: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    const V1: &str = r#"{
        "schema_version": "v1",
        "input_id": "app",
        "updated_at": "2026-12-03T00:00:00Z",
        "files": [{"file_id": "dev:1:ino:2", "path": "/a.log", "checkpoint_offset": 4}]
    }"#;

    const V2: &str = r#"{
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

    #[test]
    fn reads_a_v1_checkpoint_without_v2_fields() {
        let state: LogCheckpointState = serde_json::from_str(V1).expect("decode v1");
        state.ensure_supported_schema().expect("v1 accepted");
        assert_eq!(state.files[0].tier, None);
        assert_eq!(state.files[0].last_growth_at, None);
        assert_eq!(state.files[0].next_stat_at, None);
    }

    #[test]
    fn reads_a_v2_checkpoint_with_discovery_fields() {
        let state: LogCheckpointState = serde_json::from_str(V2).expect("decode v2");
        state.ensure_supported_schema().expect("v2 accepted");
        assert_eq!(state.files[0].tier.as_deref(), Some("warm"));
        assert_eq!(
            state.files[0].last_growth_at.as_deref(),
            Some("2026-12-03T00:00:01Z")
        );
        assert_eq!(
            state.files[0].next_stat_at.as_deref(),
            Some("2026-12-03T00:00:11Z")
        );
    }

    #[test]
    fn new_state_writes_v2() {
        let state = LogCheckpointState::new("app".to_string(), "2026-12-03T00:00:00Z".to_string());
        assert_eq!(state.schema_version, CHECKPOINT_SCHEMA_V2);
    }

    #[test]
    fn rejects_an_unknown_schema_version() {
        let mut state =
            LogCheckpointState::new("app".to_string(), "2026-12-03T00:00:00Z".to_string());
        state.schema_version = "v9".to_string();
        let err = state
            .ensure_supported_schema()
            .expect_err("v9 must be rejected");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn unknown_fields_are_still_rejected() {
        let json = r#"{
            "schema_version": "v1",
            "input_id": "app",
            "updated_at": "x",
            "files": [],
            "nope": 1
        }"#;
        assert!(serde_json::from_str::<LogCheckpointState>(json).is_err());
    }
}

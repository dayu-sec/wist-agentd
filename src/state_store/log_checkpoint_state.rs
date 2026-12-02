//! Private file-input checkpoint state persisted by `wist-agentd`.

use serde::{Deserialize, Serialize};
use wist_contracts::SCHEMA_VERSION_V1;
use wist_shared::records::Record;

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
            schema_version: SCHEMA_VERSION_V1.to_string(),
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
}

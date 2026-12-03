//! 文件发现（增量扫描）的骨架：模式、默认参数、目录索引与自观测。
//!
//! 设计：`docs/design/log-file-discovery-incremental-scan.md`
//! 实施：`docs/design/log-file-discovery-implementation-plan.md`（P0 / P1）
//!
//! 这一层只提供**与现有采集路径无关**的原语，不改变任何现网行为：
//! - [`metrics`]：扫描自观测（改造前基线也靠它）
//! - [`dir_index`]：目录索引状态与二进制编解码
//! - [`persist`]：索引快照 / WAL 的原子落盘与恢复
//!
//! 真正把 `resolve_family_paths` 换掉是 P2（`discovery_mode` 开关），不在这里。

pub mod dir_index;
pub mod engine;
pub mod fileset;
pub mod metrics;
pub mod persist;

/// 发现模式：`legacy` = 现有整树重扫；`indexed` = 目录索引 + 增量扫描。
pub const DISCOVERY_MODE_LEGACY: &str = "legacy";
pub const DISCOVERY_MODE_INDEXED: &str = "indexed";

/// 目录条目标志位（与 `DirEntry::flags` 对应）。
///
/// 只用两个状态：目标根（容量淘汰永不丢）与「本目录内容待确认」。
#[allow(dead_code)]
pub const DIR_FLAG_ROOT: u8 = 0b0000_0001;
/// 「本轮必须 readdir」：目录刚建立 / 刚发现子目录 / 索引刚恢复。
pub const DIR_FLAG_DIRTY: u8 = 0b0000_0010;

/// 发现时延 SLO：新文件创建 → 开始读取的最大时延。
///
/// 只对**活跃目录**（下面有正在增长的文件）成立。静默目录按
/// [`DEFAULT_QUIET_INTERVAL_MS`] 退避 —— 否则 6.7 万个目录每 10 秒轮一遍，
/// 引擎永远追不上，新文件反而几小时发现不了（现场事故 2026-12-03）。
pub const DEFAULT_DISCOVERY_SLO_MS: u64 = 10_000;
/// 静默目录（近期没有文件增长）的退避上限：30 分钟。
///
/// 取值依据：按天/按小时切分的日志树里，超过 30 分钟没写过的目录，下一小时出现
/// 新文件的概率极低；真出现时最坏晚 30 分钟被发现，代价可接受。
pub const DEFAULT_QUIET_INTERVAL_MS: u64 = 1_800_000;
/// 活跃目录**祖先链**的上限：60 秒。
///
/// 新的一天 / 一个月 / 一台主机的目录出现时，父目录的 `mtime` 会变；祖先链按 60s
/// 重列，保证「新目录 → 新文件」这条链路最坏晚一分钟被发现，而不是等 30 分钟。
pub const DEFAULT_WARM_INTERVAL_MS: i64 = 60_000;
/// 静默目录上限的硬上界（一天）：配置写错也不该退避到比一天还久。
pub const MAX_QUIET_INTERVAL_MS: u64 = 86_400_000;
/// 每个 tick 里留给扫描的时间预算。
///
/// 它只决定「一轮能扫几个目录」，**不决定谁先扫** —— 后者由活跃度分层（§6.1）
/// 与目录 `mtime` 排序决定。分层之后需要高频重列的只有一两千个目录
/// （活跃 10s / 温 60s），50ms 绰绰有余。
///
/// 反面教材（2026-12-03 事故）：曾经让 `D` 个目录**全部**按 SLO 到期，
/// 靠这个预算兜住。那个模型下 67k 目录需要 ≈6,740 stat/s，任何合理预算
/// 都填不上，结果是新文件几小时发现不了 —— 所以现在用分层而不是加预算。
pub const DEFAULT_SCAN_TICK_BUDGET_MS: u64 = 50;
/// `stat` 速率硬上限：树大到反推值超过它时按它限速并计破线。
pub const DEFAULT_STAT_RATE_CEILING: u64 = 50_000;
/// checkpointed set 上限（含已让位但保留 offset 的文件）。
///
/// 取 8192（与休眠集名额同量级）：现场活跃文件 < 1000，留 8 倍余量；
/// 再大就会让单个 `checkpoints.json` 涨到几十 MB、每次变更全量重写。
pub const DEFAULT_MAX_TRACKED_FILES: usize = 8_192;
/// 并发读文件上限（fd 预算）。
pub const DEFAULT_MAX_WORKING_SET: usize = 2_048;
/// 休眠集名额：决定「恢复追加」的 SLO 覆盖范围。
pub const DEFAULT_MAX_DORMANT_FILES: usize = 8_192;
/// 目录扫描的基础间隔（退避的起点）。
pub const DEFAULT_BASE_INTERVAL_MS: u64 = 1_000;
/// 目录索引条目上限（超出按最久未扫淘汰）。
pub const DEFAULT_DIR_INDEX_MAX_ENTRIES: usize = 500_000;
/// WAL 超过该字节数就 compact 成快照（避免索引无限增量）。
pub const DEFAULT_WAL_COMPACT_BYTES: u64 = 1 << 20;
/// 目录 mtime 的**保守**粒度：racy 守卫用它（见设计 §6.3）。
pub const DIR_MTIME_GRANULARITY_MS: i64 = 1_000;

/// 配置里的发现模式（字符串 → 枚举）。
///
/// 未知取值**回退到 `Legacy`**：宁可多扫一遍，也不要因为一个拼写错误
/// 把整个采集切到未验证的路径上。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DiscoveryMode {
    #[default]
    Legacy,
    Indexed,
}

impl DiscoveryMode {
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            DISCOVERY_MODE_INDEXED => Self::Indexed,
            DISCOVERY_MODE_LEGACY => Self::Legacy,
            _ => Self::Legacy,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_discovery_mode_falls_back_to_legacy() {
        assert_eq!(DiscoveryMode::parse("indexed"), DiscoveryMode::Indexed);
        assert_eq!(DiscoveryMode::parse(" INDEXED "), DiscoveryMode::Indexed);
        assert_eq!(DiscoveryMode::parse("legacy"), DiscoveryMode::Legacy);
        assert_eq!(DiscoveryMode::parse("idx"), DiscoveryMode::Legacy);
        assert_eq!(DiscoveryMode::parse(""), DiscoveryMode::Legacy);
    }
}

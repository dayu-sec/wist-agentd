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
pub const DEFAULT_DISCOVERY_SLO_MS: u64 = 10_000;
/// 每个 tick 里留给扫描的时间预算。
///
/// 取值不是随意的：`D` 个目录要在 `slo` 内轮一遍，每个 tick（`tick_ms`）至少要
/// `D * tick_ms / slo` 次 `stat`。按 2–5µs/次估算，67k 目录 @ 10s SLO、3s tick
/// ≈ 20k 次 ≈ 40–100ms。默认取 50ms；更小的值会把实际扫描周期拉长到 SLO 之外
/// （引擎不会报错，只是发现变慢）。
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

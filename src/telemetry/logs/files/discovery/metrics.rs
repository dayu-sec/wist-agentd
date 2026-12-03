//! 扫描自观测：改造前后都用同一组计数器，才能对比。
//!
//! 计数器只做**聚合**，不在热路径上逐条目打点（`walk_dir` 已经在
//! [`super::super::glob_match::DirWalkStats`] 里累计，这里一次记账）。

use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};

/// 进程级扫描计数器。
#[derive(Debug)]
pub struct DiscoveryMetrics {
    scan_rounds: AtomicU64,
    readdir_calls: AtomicU64,
    readdir_entries: AtomicU64,
    scan_ms_total: AtomicU64,
    slo_breach_total: AtomicU64,
    /// 因 `next_stat_at` 未到期而本轮没去 `stat` 的已跟踪文件数。
    deferred_total: AtomicU64,
}

impl DiscoveryMetrics {
    pub const fn new() -> Self {
        Self {
            scan_rounds: AtomicU64::new(0),
            readdir_calls: AtomicU64::new(0),
            readdir_entries: AtomicU64::new(0),
            scan_ms_total: AtomicU64::new(0),
            slo_breach_total: AtomicU64::new(0),
            deferred_total: AtomicU64::new(0),
        }
    }

    /// 记账一次扫描：`dirs_read` = 成功 `read_dir` 的目录数，
    /// `entries` = 访问过的目录项数（含被筛掉的）。
    pub fn record_scan(&self, dirs_read: u64, entries: u64, elapsed_ms: u64) {
        self.readdir_calls.fetch_add(dirs_read, Ordering::Relaxed);
        self.readdir_entries.fetch_add(entries, Ordering::Relaxed);
        self.record_scan_round(elapsed_ms);
    }

    /// 一轮扫描的耗时（与「打开几个目录」解耦：增量引擎一轮会扫多个目录）。
    pub fn record_scan_round(&self, elapsed_ms: u64) {
        self.scan_rounds.fetch_add(1, Ordering::Relaxed);
        self.scan_ms_total.fetch_add(elapsed_ms, Ordering::Relaxed);
    }

    /// 增量引擎逐目录记账（与 `record_scan` 二选一）。
    pub fn record_readdir(&self, entries: u64) {
        self.readdir_calls.fetch_add(1, Ordering::Relaxed);
        self.readdir_entries.fetch_add(entries, Ordering::Relaxed);
    }

    /// 树大到「轮询无法满足 SLO」的次数（对策：收窄来源或按站点拆 input）。
    pub fn record_slo_breach(&self) {
        self.slo_breach_total.fetch_add(1, Ordering::Relaxed);
    }

    /// 分级调度：本轮因为 `next_stat_at` 还没到期而跳过的已跟踪文件数。
    pub fn record_deferred(&self, count: u64) {
        self.deferred_total.fetch_add(count, Ordering::Relaxed);
    }

    /// glob 路径只记目录打开次数（逐条目打点太贵）。
    pub fn record_dir_opened(&self) {
        self.readdir_calls.fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> DiscoveryMetricsSnapshot {
        DiscoveryMetricsSnapshot {
            scan_rounds: self.scan_rounds.load(Ordering::Relaxed),
            readdir_calls: self.readdir_calls.load(Ordering::Relaxed),
            readdir_entries: self.readdir_entries.load(Ordering::Relaxed),
            scan_ms_total: self.scan_ms_total.load(Ordering::Relaxed),
            slo_breach_total: self.slo_breach_total.load(Ordering::Relaxed),
            deferred_total: self.deferred_total.load(Ordering::Relaxed),
        }
    }
}

impl Default for DiscoveryMetrics {
    fn default() -> Self {
        Self::new()
    }
}

/// 计数器快照（日志 / 测试用）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DiscoveryMetricsSnapshot {
    pub scan_rounds: u64,
    pub readdir_calls: u64,
    pub readdir_entries: u64,
    pub scan_ms_total: u64,
    pub slo_breach_total: u64,
    pub deferred_total: u64,
}

impl DiscoveryMetricsSnapshot {
    pub fn avg_entries_per_readdir(&self) -> u64 {
        self.readdir_entries
            .checked_div(self.readdir_calls)
            .unwrap_or(0)
    }

    pub fn avg_round_ms(&self) -> u64 {
        self.scan_ms_total
            .checked_div(self.scan_rounds)
            .unwrap_or(0)
    }
}

static GLOBAL: DiscoveryMetrics = DiscoveryMetrics::new();

/// 每分钟最多打一行聚合日志（改造前后的对比基线）。
static LAST_REPORT_MS: AtomicI64 = AtomicI64::new(0);

pub fn global() -> &'static DiscoveryMetrics {
    &GLOBAL
}

/// 至多每秒/每分钟打一行 `discovery_metrics`，避免每 tick 刷屏。
///
/// `now_ms` 由调用方给（采集路径里已有同一个时间源），便于测试注入。
pub fn maybe_log(now_ms: i64) {
    const INTERVAL_MS: i64 = 60_000;
    let last = LAST_REPORT_MS.load(Ordering::Relaxed);
    if now_ms.saturating_sub(last) < INTERVAL_MS {
        return;
    }
    if LAST_REPORT_MS
        .compare_exchange(last, now_ms, Ordering::Relaxed, Ordering::Relaxed)
        .is_err()
    {
        return;
    }
    let snapshot = global().snapshot();
    log::info!(
        "discovery_metrics rounds={} readdir_calls={} readdir_entries={} avg_entries_per_readdir={} avg_round_ms={} slo_breach={} deferred={}",
        snapshot.scan_rounds,
        snapshot.readdir_calls,
        snapshot.readdir_entries,
        snapshot.avg_entries_per_readdir(),
        snapshot.avg_round_ms(),
        snapshot.slo_breach_total,
        snapshot.deferred_total,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_aggregate() {
        let metrics = DiscoveryMetrics::new();
        metrics.record_scan(3, 120, 7);
        metrics.record_scan(1, 30, 3);
        metrics.record_dir_opened();

        let snapshot = metrics.snapshot();
        assert_eq!(snapshot.scan_rounds, 2);
        assert_eq!(snapshot.readdir_calls, 5);
        assert_eq!(snapshot.readdir_entries, 150);
        assert_eq!(snapshot.scan_ms_total, 10);
        assert_eq!(snapshot.avg_entries_per_readdir(), 30);
        assert_eq!(snapshot.avg_round_ms(), 5);
    }

    #[test]
    fn averages_are_zero_when_nothing_recorded() {
        let snapshot = DiscoveryMetrics::new().snapshot();
        assert_eq!(snapshot.avg_entries_per_readdir(), 0);
        assert_eq!(snapshot.avg_round_ms(), 0);
    }

    #[test]
    fn slo_breach_and_round_counters_are_separate() {
        let metrics = DiscoveryMetrics::new();
        metrics.record_scan_round(4);
        metrics.record_readdir(10);
        metrics.record_slo_breach();

        let snapshot = metrics.snapshot();
        assert_eq!(snapshot.scan_rounds, 1);
        assert_eq!(snapshot.readdir_calls, 1);
        assert_eq!(snapshot.readdir_entries, 10);
        assert_eq!(snapshot.slo_breach_total, 1);
        assert_eq!(snapshot.avg_round_ms(), 4);
    }

    #[test]
    fn deferred_counts_feed_the_snapshot() {
        let metrics = DiscoveryMetrics::new();
        metrics.record_deferred(3);
        metrics.record_deferred(5);
        assert_eq!(metrics.snapshot().deferred_total, 8);
    }
}

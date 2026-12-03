//! 文件分级与工作集容量（P4）。
//!
//! 设计：`docs/design/log-file-discovery-incremental-scan.md` §5.4 / §8
//! 实施：`docs/design/log-file-discovery-implementation-plan.md` P4
//!
//! 核心口径：
//! - **checkpointed set** 可以很大（冷文件保留 offset 以便续读）；
//! - **working set** 是「这一轮真的去读」的文件，受 fd / 读预算约束；
//! - 工作集满了，**让最冷的让位**（保留 checkpoint），绝不因为“历史文件占着名额”
//!   拒绝新文件；
//! - 只有**受保护**的候选（本轮新匹配 / 有积压 / 有待封口块）挤不下时，才算容量触顶。

use std::collections::BTreeSet;

/// 最近读过 → hot；再往上按年龄降级。
pub const HOT_WINDOW_MS: i64 = 60_000;
pub const WARM_WINDOW_MS: i64 = 10 * 60_000;
pub const COOL_WINDOW_MS: i64 = 60 * 60_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Tier {
    Hot,
    Warm,
    Cool,
    Cold,
}

impl Tier {
    /// 落盘 `tier` 文本（自观测 / 排障用；调度不消费）。
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Hot => "hot",
            Self::Warm => "warm",
            Self::Cool => "cool",
            Self::Cold => "cold",
        }
    }
}

/// `None`（从没读到过）按最老处理。
pub fn tier_for_age_ms(age_ms: Option<i64>) -> Tier {
    match age_ms {
        Some(age) if age < HOT_WINDOW_MS => Tier::Hot,
        Some(age) if age < WARM_WINDOW_MS => Tier::Warm,
        Some(age) if age < COOL_WINDOW_MS => Tier::Cool,
        _ => Tier::Cold,
    }
}

/// 只有 cool / cold 可以被让位；hot / warm 永远有资格读。
pub fn is_evictable(tier: Tier) -> bool {
    matches!(tier, Tier::Cool | Tier::Cold)
}

/// 分级对应的「下次再看看」间隔（毫秒）。
///
/// - hot：**每 tick 都看**（`0`）。主循环 tick ≥ 1s，所以这已经是能做到的最快频率；
///   写成固定 1s 反而会在 sub-second tick（单测）下把热文件莫名其妙地跳过。
/// - warm：3s（tick 已是 3s 时等同于每 tick）。
/// - cool / cold：`slo_ms`（发现时延 SLO），`0` 或未配置时用 10s。
pub fn tier_interval_ms(tier: Tier, slo_ms: u64) -> i64 {
    match tier {
        Tier::Hot => 0,
        Tier::Warm => 3_000,
        Tier::Cool | Tier::Cold => slo_ms.max(1_000) as i64,
    }
}

/// RFC3339 → epoch 毫秒。
pub fn parse_rfc3339_ms(text: &str) -> Option<i64> {
    let parsed =
        time::OffsetDateTime::parse(text, &time::format_description::well_known::Rfc3339).ok()?;
    i64::try_from(parsed.unix_timestamp_nanos() / 1_000_000).ok()
}

/// `base`（RFC3339）+ `delta_ms` → RFC3339。
pub fn rfc3339_after_ms(base: &str, delta_ms: i64) -> Option<String> {
    let start =
        time::OffsetDateTime::parse(base, &time::format_description::well_known::Rfc3339).ok()?;
    let later = start.checked_add(time::Duration::milliseconds(delta_ms))?;
    later
        .format(&time::format_description::well_known::Rfc3339)
        .ok()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub key: String,
    pub tier: Tier,
    /// 本轮新匹配 / 有积压（offset 落后 size）/ 有待封口块：必须读，不可让位。
    pub protected: bool,
    /// 本轮**新匹配**（还没有 checkpoint）。
    pub new_file: bool,
    /// 距上次读取的毫秒；`None` = 从没读到过（按最老处理）。
    pub age_ms: Option<i64>,
    /// 本轮是否到期该去看。`false` = 还没到 `next_stat_at`，不读、也不占工作集名额外；
    /// 但它仍然计入 checkpointed set（影响 `drop_tracked`）。
    pub due: bool,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Admission {
    /// 这一轮要读的文件（保持稳定顺序：key 升序）。
    pub keep: Vec<String>,
    /// 本轮让位的文件（保留 checkpoint，下轮再来）。
    pub deferred: Vec<String>,
    /// 受保护候选挤不下工作集的个数 —— 这才是真正的 `CapacityExceeded`。
    pub refused: usize,
    /// checkpointed set 超上限时应当丢弃的条目（最老的冷文件）。
    pub drop_tracked: Vec<String>,
}

/// 选出本轮的工作集。
///
/// 顺序：**已跟踪的活跃文件 → 本轮新文件 → 冷文件**。
/// - 已跟踪的活跃文件挤不下时只会“让位”（不报错）；
/// - 冷文件在工作集满时让位（保留 checkpoint），所以**新文件不会被历史文件挡住**；
/// - 只有新文件自己都挤不下时才算 `CapacityExceeded`。
pub fn admit(mut candidates: Vec<Candidate>, working_cap: usize, tracked_cap: usize) -> Admission {
    // 稳定顺序：同一批候选在每轮里的分配结果可复现。
    candidates.sort_by(|a, b| a.key.cmp(&b.key));
    let cap = working_cap.max(1);

    // checkpointed set 超限：先决定丢哪些。只丢可让位、非 protected、非新文件的冷条目。
    let mut drop_tracked = Vec::new();
    if candidates.len() > tracked_cap {
        let mut evictable: Vec<&Candidate> = candidates
            .iter()
            .filter(|candidate| {
                !candidate.protected && !candidate.new_file && is_evictable(candidate.tier)
            })
            .collect();
        evictable.sort_by_key(|candidate| std::cmp::Reverse(candidate.age_ms.unwrap_or(i64::MAX)));
        let excess = candidates.len() - tracked_cap;
        for candidate in evictable.into_iter().take(excess) {
            drop_tracked.push(candidate.key.clone());
        }
    }
    let dropped: BTreeSet<&str> = drop_tracked.iter().map(String::as_str).collect();

    let mut active_tracked: Vec<&Candidate> = Vec::new();
    let mut new_files: Vec<&Candidate> = Vec::new();
    let mut cold_tracked: Vec<&Candidate> = Vec::new();
    for candidate in &candidates {
        if dropped.contains(candidate.key.as_str()) {
            continue;
        }
        if candidate.new_file {
            new_files.push(candidate);
        } else if !candidate.due {
            // 还没到期：不读、也不占工作集名额（但它已经在上面算进 tracked_cap 了）。
        } else if candidate.protected || !is_evictable(candidate.tier) {
            active_tracked.push(candidate);
        } else {
            cold_tracked.push(candidate);
        }
    }
    // 年轻的优先留下（最老的先让位）。
    active_tracked.sort_by_key(|candidate| candidate.age_ms.unwrap_or(i64::MAX));
    cold_tracked.sort_by_key(|candidate| candidate.age_ms.unwrap_or(i64::MAX));

    let mut keep = Vec::new();
    let mut deferred = Vec::new();
    let mut refused = 0usize;

    // 1) 已在跟踪的活跃文件：挤不下只是让位。
    for candidate in active_tracked {
        if keep.len() < cap {
            keep.push(candidate.key.clone());
        } else {
            deferred.push(candidate.key.clone());
        }
    }
    // 2) 本轮新文件：只有它们自己挤不下才算容量触顶。
    for candidate in new_files {
        if keep.len() < cap {
            keep.push(candidate.key.clone());
        } else {
            refused += 1;
        }
    }
    // 3) 冷文件：最后填剩余名额；填不上就下轮再来。
    for candidate in cold_tracked {
        if keep.len() < cap {
            keep.push(candidate.key.clone());
        } else {
            deferred.push(candidate.key.clone());
        }
    }

    Admission {
        keep,
        deferred,
        refused,
        drop_tracked,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn candidate(key: &str, tier: Tier, protected: bool, age_ms: Option<i64>) -> Candidate {
        Candidate {
            key: key.to_string(),
            tier,
            protected,
            new_file: false,
            age_ms,
            due: true,
        }
    }

    fn new_file(key: &str) -> Candidate {
        Candidate {
            key: key.to_string(),
            tier: Tier::Hot,
            protected: true,
            new_file: true,
            age_ms: Some(0),
            due: true,
        }
    }

    fn not_due(key: &str, tier: Tier, age_ms: Option<i64>) -> Candidate {
        Candidate {
            key: key.to_string(),
            tier,
            protected: false,
            new_file: false,
            age_ms,
            due: false,
        }
    }

    #[test]
    fn not_due_candidates_do_not_take_working_set_slots() {
        let candidates = vec![
            candidate("/due-hot", Tier::Hot, false, Some(0)),
            not_due("/sleeping", Tier::Cold, Some(COOL_WINDOW_MS * 2)),
        ];

        let admission = admit(candidates, 1, 100_000);

        assert_eq!(admission.keep, vec!["/due-hot".to_string()]);
        assert!(admission.deferred.is_empty(), "没到期不算让位");
        assert_eq!(admission.refused, 0);
    }

    #[test]
    fn not_due_entries_still_count_against_the_tracked_cap() {
        // 1 个活跃 + 3 个没到期的冷条目，tracked_cap = 2 → 必须丢掉最老的冷条目。
        let candidates = vec![
            candidate("/hot", Tier::Hot, false, Some(0)),
            not_due("/cold-old", Tier::Cold, Some(COOL_WINDOW_MS * 9)),
            not_due("/cold-mid", Tier::Cold, Some(COOL_WINDOW_MS * 5)),
            not_due("/cold-new", Tier::Cold, Some(COOL_WINDOW_MS * 2)),
        ];

        let admission = admit(candidates, 10, 2);

        assert_eq!(
            admission.drop_tracked,
            vec!["/cold-old".to_string(), "/cold-mid".to_string()]
        );
        assert_eq!(admission.keep, vec!["/hot".to_string()]);
    }

    #[test]
    fn tier_boundaries() {
        assert_eq!(tier_for_age_ms(Some(0)), Tier::Hot);
        assert_eq!(tier_for_age_ms(Some(HOT_WINDOW_MS - 1)), Tier::Hot);
        assert_eq!(tier_for_age_ms(Some(HOT_WINDOW_MS)), Tier::Warm);
        assert_eq!(tier_for_age_ms(Some(WARM_WINDOW_MS)), Tier::Cool);
        assert_eq!(tier_for_age_ms(Some(COOL_WINDOW_MS)), Tier::Cold);
        assert_eq!(tier_for_age_ms(None), Tier::Cold);
    }

    #[test]
    fn cold_tracked_yields_to_a_new_file() {
        let mut candidates = vec![
            candidate("/old-1", Tier::Cold, false, Some(COOL_WINDOW_MS * 2)),
            candidate("/old-2", Tier::Cold, false, Some(COOL_WINDOW_MS * 3)),
            candidate("/old-3", Tier::Cold, false, Some(COOL_WINDOW_MS * 4)),
        ];
        candidates.push(new_file("/new"));

        let admission = admit(candidates, 3, 100_000);

        assert!(admission.keep.contains(&"/new".to_string()));
        assert_eq!(admission.keep.len(), 3);
        assert_eq!(admission.deferred.len(), 1, "最老的冷文件应让位");
        assert_eq!(admission.deferred[0], "/old-3");
        assert_eq!(admission.refused, 0, "冷文件占名额不得拒绝新文件");
    }

    #[test]
    fn capacity_counts_only_protected_overflow() {
        let candidates = vec![
            new_file("/a"),
            new_file("/b"),
            new_file("/c"),
            new_file("/d"),
        ];
        let admission = admit(candidates, 3, 100_000);
        assert_eq!(admission.keep.len(), 3);
        assert_eq!(admission.refused, 1);
        assert!(admission.deferred.is_empty());
    }

    #[test]
    fn hot_tracked_overflow_is_deferred_not_refused() {
        let candidates = vec![
            candidate("/a", Tier::Hot, false, Some(0)),
            candidate("/b", Tier::Warm, false, Some(HOT_WINDOW_MS)),
            candidate("/c", Tier::Hot, false, Some(1)),
        ];
        let admission = admit(candidates, 2, 100_000);
        assert_eq!(admission.refused, 0, "已在跟踪的活跃文件挤不下只是让位");
        assert_eq!(admission.deferred.len(), 1);
        // 年轻的先留下：/a 与 /c 留下，/b（warm）让位。
        assert!(admission.keep.contains(&"/a".to_string()));
        assert!(admission.keep.contains(&"/c".to_string()));
        assert_eq!(admission.deferred[0], "/b");
    }

    #[test]
    fn tracked_cap_drops_the_oldest_cold_checkpoints_only() {
        let candidates = vec![
            candidate("/cold-old", Tier::Cold, false, Some(COOL_WINDOW_MS * 9)),
            candidate("/cold-new", Tier::Cold, false, Some(COOL_WINDOW_MS * 2)),
            candidate("/hot", Tier::Hot, false, Some(0)),
            candidate("/must", Tier::Hot, true, Some(0)),
        ];
        let admission = admit(candidates, 10, 3);

        assert_eq!(admission.drop_tracked, vec!["/cold-old".to_string()]);
        assert!(!admission.drop_tracked.contains(&"/must".to_string()));
        assert!(!admission.drop_tracked.contains(&"/hot".to_string()));
    }

    #[test]
    fn no_drops_when_under_tracked_cap() {
        let candidates = vec![candidate("/a", Tier::Cold, false, Some(1))];
        let admission = admit(candidates, 10, 3);
        assert!(admission.drop_tracked.is_empty());
    }

    #[test]
    fn tier_intervals_follow_the_slo_for_cold_tiers() {
        assert_eq!(tier_interval_ms(Tier::Hot, 10_000), 0, "hot 每 tick 都看");
        assert_eq!(tier_interval_ms(Tier::Warm, 10_000), 3_000);
        assert_eq!(tier_interval_ms(Tier::Cool, 10_000), 10_000);
        assert_eq!(tier_interval_ms(Tier::Cold, 30_000), 30_000);
        assert_eq!(tier_interval_ms(Tier::Cold, 0), 1_000);
    }

    #[test]
    fn rfc3339_helpers_round_trip() {
        let base = "2026-12-03T00:00:00Z";
        let later = rfc3339_after_ms(base, 10_000).expect("format");
        assert_eq!(later, "2026-12-03T00:00:10Z");
        assert_eq!(parse_rfc3339_ms(base), Some(1_796_256_000_000));
        assert_eq!(parse_rfc3339_ms("not-a-time"), None);
    }

    #[test]
    fn a_hot_not_due_entry_is_never_dropped_by_the_tracked_cap() {
        // 未到期 + hot：不占工作集、也不可让位；宁可稍微超出 tracked_cap，也不踢活跃文件。
        let candidates = vec![
            not_due("/h1", Tier::Hot, Some(0)),
            not_due("/h2", Tier::Hot, Some(0)),
            not_due("/h3", Tier::Hot, Some(0)),
        ];

        let admission = admit(candidates, 10, 1);

        assert!(admission.drop_tracked.is_empty(), "hot 不可被淘汰");
        assert!(admission.keep.is_empty(), "未到期的不进工作集");
        assert!(admission.deferred.is_empty());
        assert_eq!(admission.refused, 0);
    }

    #[test]
    fn a_new_file_still_wins_a_slot_over_not_due_cold_entries() {
        // 4 个未到期的冷条目 + 1 个新文件、工作集 2：新文件必须进，冷条目继续睡。
        let candidates = vec![
            not_due("/c1", Tier::Cold, Some(COOL_WINDOW_MS * 2)),
            not_due("/c2", Tier::Cold, Some(COOL_WINDOW_MS * 3)),
            new_file("/new"),
        ];

        let admission = admit(candidates, 2, 100_000);

        assert!(admission.keep.contains(&"/new".to_string()));
        assert_eq!(admission.refused, 0);
        assert!(admission.deferred.is_empty(), "没到期的不算让位");
    }
}

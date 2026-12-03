//! 增量发现引擎：目录索引 + 按目录 `readdir`。
//!
//! 设计：`docs/design/log-file-discovery-incremental-scan.md` §6
//! 实施：`docs/design/log-file-discovery-implementation-plan.md` P2
//!
//! 只处理**目录目标**（`path` 是目录）。glob 目标仍走 `resolve_family_paths`：
//! 它没有「一棵可枚举的树」，索引在这里帮不上忙。

use std::collections::BTreeSet;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, UNIX_EPOCH};

use super::dir_index::{
    DirEntry, DirIndex, wal_record_cursor, wal_record_remove, wal_record_upsert,
};
use super::persist::{self, DirIndexPaths, LoadOutcome};
use super::{
    DEFAULT_BASE_INTERVAL_MS, DEFAULT_DIR_INDEX_MAX_ENTRIES, DEFAULT_WAL_COMPACT_BYTES,
    DIR_FLAG_DIRTY, DIR_FLAG_ROOT, DIR_MTIME_GRANULARITY_MS,
};
use crate::telemetry::logs::files::glob_match::{
    self, DEFAULT_MAX_DIR_DEPTH, DEFAULT_MAX_SCAN_ENTRIES, FamilySelection, SelectionGate,
};

/// 一次增量扫描需要的全部输入。
///
/// 由 `FileInputConfig` 构造（见 `files/file.rs`），不直接读全局配置。
#[derive(Debug, Clone)]
pub struct DiscoveryConfig {
    pub root: PathBuf,
    pub input_id: String,
    pub exclude_globs: Vec<String>,
    pub suffixes: Vec<String>,
    pub filters: wist_contracts::work::ContainerFilters,
    pub state_dir: PathBuf,
    /// 发现时延 SLO（毫秒）：目录退避的上限。
    pub slo_ms: u64,
    /// 每轮扫描的时间预算（毫秒）。
    pub tick_budget_ms: u64,
    /// `stat` 速率硬上限（次/秒）。
    pub stat_rate_ceiling: u64,
    /// 本轮最多收集多少个候选文件（与 legacy 的扫描上限同口径）。
    pub max_selected: usize,
}

/// 一轮扫描的产物。
#[derive(Debug)]
pub struct ScanRound {
    pub selection: FamilySelection,
    /// 本轮真正 `readdir` 过的目录（含被删除的目录）—— **剪枝作用域**。
    pub scanned_dirs: BTreeSet<String>,
    /// 本轮是否真的枚举了文件（决定 `first_scan_at` 与剪枝是否生效）。
    pub scanned_any: bool,
}

/// 增量发现引擎。**每个 tick 新建一个**，状态从 `dir_index.bin` + WAL 恢复。
pub struct DiscoveryEngine<'a> {
    config: &'a DiscoveryConfig,
    gate: SelectionGate<'a>,
    paths: DirIndexPaths,
    /// 绝对化的状态目录：相对路径与 readdir 得到的绝对路径不可直接比较，
    /// 比较失败会把自己的 WAL 当成日志采上来。
    state_root: PathBuf,
    index: DirIndex,
    selected: BTreeSet<PathBuf>,
    scanned_dirs: BTreeSet<String>,
    dirty: Vec<PathBuf>,
    removed: Vec<PathBuf>,
    max_interval_ms: i64,
}

/// 同一台机器上只提示一次「树太大、轮询满足不了 SLO」。
static SLO_BREACH_LOGGED: AtomicBool = AtomicBool::new(false);
/// 时钟回拨的容差：`last_scan_at_ms` 超过 `now + 这个值` 就认为时钟往回走了。
const CLOCK_ROLLBACK_MARGIN_MS: i64 = 1_000;
/// 索引落盘失败不必每 tick 刷屏，但也不能静默。
static PERSIST_ERROR_LOGGED: AtomicBool = AtomicBool::new(false);
/// 目标根不在了：提示一次，之后按退避安静重试。
static ROOT_MISSING_LOGGED: AtomicBool = AtomicBool::new(false);
/// 单个目录条目过多：提示一次。
static ENTRY_BUDGET_LOGGED: AtomicBool = AtomicBool::new(false);

impl<'a> DiscoveryEngine<'a> {
    pub async fn open(config: &'a DiscoveryConfig, now_ms: i64) -> io::Result<Self> {
        let paths = persist::paths_for(&config.state_dir, &config.input_id);
        // 索引只是缓存：读不动（权限 / EIO）也不能让整个输入停摆。
        let index = match persist::load(&paths).await {
            Ok(LoadOutcome::Loaded(index)) => index,
            Ok(LoadOutcome::Missing) => DirIndex::new(now_ms as u64),
            Ok(LoadOutcome::Corrupt(reason)) => {
                log::warn!(
                    "log source: dir index unusable ({reason}); falling back to a full re-scan under {}",
                    config.root.display()
                );
                DirIndex::new(now_ms as u64)
            }
            Err(err) => {
                log_warn_once(
                    &PERSIST_ERROR_LOGGED,
                    &format!(
                        "log source: cannot read dir index under {}: {err}; starting from a full re-scan",
                        paths.snapshot.display()
                    ),
                );
                DirIndex::new(now_ms as u64)
            }
        };
        let gate = SelectionGate::new(&config.exclude_globs, &config.suffixes, &config.filters)?;
        let state_root =
            std::path::absolute(&config.state_dir).unwrap_or_else(|_| config.state_dir.clone());
        let mut engine = Self {
            config,
            gate,
            paths,
            state_root,
            index,
            selected: BTreeSet::new(),
            scanned_dirs: BTreeSet::new(),
            dirty: Vec::new(),
            removed: Vec::new(),
            max_interval_ms: config.slo_ms.max(DEFAULT_BASE_INTERVAL_MS) as i64,
        };
        engine.ensure_root();
        Ok(engine)
    }

    /// 扫描「到期的目录」，受 `tick_budget_ms` 约束。返回本轮的选择结果。
    pub async fn scan_round(mut self, now_ms: i64) -> io::Result<ScanRound> {
        let started = Instant::now();
        let deadline = started + Duration::from_millis(self.config.tick_budget_ms.max(1));
        self.max_interval_ms = self.max_interval();

        // 先取到期集合（O(D)）：处理过程中新发现的子目录留到下一轮。
        // 时钟回拨时 `next_scan_at` 落在“未来”，必须当作到期处理，否则要等时钟追回来。
        let due: Vec<PathBuf> = self
            .index
            .dirs
            .iter()
            .filter(|dir| {
                dir.next_scan_at_ms <= now_ms
                    || dir.last_scan_at_ms > now_ms.saturating_add(CLOCK_ROLLBACK_MARGIN_MS)
            })
            .map(|dir| dir.path.clone())
            .collect();

        for (processed, path) in due.into_iter().enumerate() {
            if processed > 0 && Instant::now() >= deadline {
                break;
            }
            self.scan_one(&path, now_ms).await?;
        }

        let dropped = self.index.enforce_capacity(DEFAULT_DIR_INDEX_MAX_ENTRIES);
        if dropped > 0 {
            log::warn!(
                "log source: dir index reached {DEFAULT_DIR_INDEX_MAX_ENTRIES} entries under {}; \
                 dropped {dropped} least-recently-scanned directories (they will be rediscovered)",
                self.config.root.display()
            );
        }

        super::metrics::global().record_scan_round(started.elapsed().as_millis() as u64);
        // 落盘失败只影响“下次重启多扫一点”，不影响本轮采集。
        if let Err(err) = self.persist().await {
            log_warn_once(
                &PERSIST_ERROR_LOGGED,
                &format!(
                    "log source: cannot persist dir index under {}: {err}",
                    self.paths.snapshot.display()
                ),
            );
        }

        let scanned_any = !self.scanned_dirs.is_empty();
        let selection = self
            .gate
            .finish_ref(self.selected.iter().cloned().collect::<Vec<_>>());
        Ok(ScanRound {
            selection,
            scanned_dirs: self.scanned_dirs,
            scanned_any,
        })
    }

    fn ensure_root(&mut self) {
        if self.index.get(&self.config.root).is_some() {
            return;
        }
        self.index.upsert(DirEntry {
            path: self.config.root.clone(),
            // `-1` 保证首轮一定 `readdir`（没有“看起来没变”的初始值）。
            dir_mtime_ns: -1,
            last_scan_at_ms: 0,
            next_scan_at_ms: 0,
            backoff_level: 0,
            // ROOT 标记让容量淘汰永不丢掉目标根（否则索引触顶后根会消失）。
            flags: DIR_FLAG_DIRTY | DIR_FLAG_ROOT,
        });
    }

    /// 采集状态目录（索引 / WAL / checkpoint）永不被当成日志源。
    fn is_internal_state(&self, path: &Path) -> bool {
        path.starts_with(&self.state_root)
    }

    async fn scan_one(&mut self, path: &Path, now_ms: i64) -> io::Result<()> {
        // 采集状态目录可能在源根下面（默认 `state_dir` 由部署决定）：
        // 把索引写进自己正在扫的树里，会把 WAL / 快照当成日志采上来。
        if self.is_internal_state(path) {
            self.index.remove(path);
            return Ok(());
        }
        let metadata = match tokio::fs::metadata(path).await {
            Ok(metadata) => metadata,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                if path == self.config.root.as_path() {
                    // 不要 `forget` 目标根：`ensure_root` 下一轮会把它加回来，
                    // 变成 forget/add 抖动 + 每轮写 WAL。保留条目、按退避重试。
                    log_warn_once(
                        &ROOT_MISSING_LOGGED,
                        &format!(
                            "log source: {} is missing; will keep retrying",
                            self.config.root.display()
                        ),
                    );
                    self.reschedule_silently(path, now_ms);
                    return Ok(());
                }
                self.forget(path);
                return Ok(());
            }
            // 目标根读不了 = 配置 / 权限问题，必须报出来（与 legacy 一致）。
            Err(err) if path == self.config.root.as_path() => return Err(err),
            Err(err) => {
                log::debug!(
                    "log source: skipping unreadable dir {}: {err}",
                    path.display()
                );
                self.reschedule(path, now_ms);
                return Ok(());
            }
        };
        if !metadata.is_dir() {
            // 目录被换成了文件（或 symlink 指向文件）：不再按目录跟踪。
            self.forget(path);
            return Ok(());
        }

        let mtime_ns = mtime_ns(&metadata);
        let previous = self.index.get(path).cloned();
        // 时钟回拨：上次扫描时间在“未来”时，不能相信“mtime 没变”的结论。
        let rolled_back = previous.as_ref().is_some_and(|prev| {
            prev.last_scan_at_ms > now_ms.saturating_add(CLOCK_ROLLBACK_MARGIN_MS)
        });
        let unchanged = !rolled_back
            && previous.as_ref().is_some_and(|prev| {
                prev.dir_mtime_ns == mtime_ns
                    && prev.flags & DIR_FLAG_DIRTY == 0
                    && !is_racy(mtime_ns, prev.last_scan_at_ms)
            });
        let mut entry =
            previous.unwrap_or_else(|| DirEntry::new(path.to_path_buf(), -1, now_ms, now_ms));

        if unchanged {
            // 只在**退避级别变化**时落 WAL：`next_scan_at` 每轮都会前移，
            // 把它也写下去等于每 tick 重写全树调度（67k 目录 × 每 10s），
            // 而重启后“下次扫描时间已在过去”只会引发一次可接受的补扫。
            let previous_level = entry.backoff_level;
            entry.backoff_level = entry.backoff_level.saturating_add(1).min(16);
            entry.last_scan_at_ms = now_ms;
            entry.next_scan_at_ms = now_ms.saturating_add(self.interval_ms(entry.backoff_level));
            if entry.backoff_level != previous_level {
                self.upsert_dirty(entry);
            } else {
                self.index.upsert(entry);
            }
            return Ok(());
        }

        let mut entries = match tokio::fs::read_dir(path).await {
            Ok(entries) => entries,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                if path == self.config.root.as_path() {
                    self.reschedule_silently(path, now_ms);
                    return Ok(());
                }
                self.forget(path);
                return Ok(());
            }
            Err(err) if path == self.config.root.as_path() => return Err(err),
            Err(err) => {
                log::debug!(
                    "log source: skipping unreadable dir {}: {err}",
                    path.display()
                );
                self.reschedule(path, now_ms);
                return Ok(());
            }
        };

        let depth = relative_depth(&self.config.root, path);
        let mut selected_in_dir = BTreeSet::new();
        let mut seen = 0u64;
        let mut capped = false;
        loop {
            if self.selected.len() + selected_in_dir.len() >= self.config.max_selected {
                break;
            }
            if seen >= DEFAULT_MAX_SCAN_ENTRIES as u64 {
                // 单个目录装下太多条目：本轮到此为止，**不推进 mtime**、
                // 也不把它放进剪枝作用域，下一轮重试（与 legacy 的 5 万条目预算同口径；
                // 单个巨型目录仍可能只看到前缀，per-dir 游标留给 P4）。
                log_warn_once(
                    &ENTRY_BUDGET_LOGGED,
                    &format!(
                        "log source: directory {} exceeded {DEFAULT_MAX_SCAN_ENTRIES} entries; \
                         remaining entries are retried next round",
                        path.display()
                    ),
                );
                capped = true;
                break;
            }
            let child = match entries.next_entry().await {
                Ok(Some(child)) => child,
                Ok(None) => break,
                Err(err) => {
                    // 子目录读到一半出错：本轮到此为止，不影响其它目录。
                    log::debug!("log source: stopping read of {}: {err}", path.display());
                    break;
                }
            };
            seen += 1;
            let child_path = child.path();
            let Ok(file_type) = child.file_type().await else {
                continue;
            };
            if file_type.is_dir() {
                if depth + 1 > DEFAULT_MAX_DIR_DEPTH {
                    continue;
                }
                if glob_match::sensitive_path_reason(&child_path).is_some() {
                    // 凭据目录 / 伪文件系统 / 容器运行时数据：整棵不进去。
                    continue;
                }
                self.upsert_child_dir(&child_path, now_ms);
                continue;
            }
            // 文件与文件 symlink 都交给选择层（目录 symlink 在 `metadata` 里自然被挡下）。
            glob_match::collect_file(&child_path, &mut selected_in_dir, &self.gate).await;
        }
        self.selected.extend(selected_in_dir);
        super::metrics::global().record_readdir(seen);

        if capped {
            // 没读完：不更新 mtime（下一轮要重新 readdir），也不进剪枝作用域。
            entry.last_scan_at_ms = now_ms;
            entry.next_scan_at_ms = now_ms.saturating_add(self.interval_ms(0));
            self.index.upsert(entry);
            return Ok(());
        }

        // 只有**完整** readdir 过的目录才进作用域：剪枝据此决定「哪些文件可以消失」。
        self.scanned_dirs.insert(path.display().to_string());
        entry.dir_mtime_ns = mtime_ns;
        entry.last_scan_at_ms = now_ms;
        entry.next_scan_at_ms = now_ms.saturating_add(self.interval_ms(0));
        entry.backoff_level = 0;
        entry.flags &= !DIR_FLAG_DIRTY;
        self.upsert_dirty(entry);
        Ok(())
    }

    fn forget(&mut self, path: &Path) {
        self.index.remove(path);
        self.removed.push(path.to_path_buf());
        // 目录消失也是「扫过」：它下面的文件必须能被剪掉。
        self.scanned_dirs.insert(path.display().to_string());
    }

    fn reschedule(&mut self, path: &Path, now_ms: i64) {
        if let Some(mut entry) = self.index.get(path).cloned() {
            entry.backoff_level = entry.backoff_level.saturating_add(1);
            entry.last_scan_at_ms = now_ms;
            entry.next_scan_at_ms = now_ms.saturating_add(self.interval_ms(entry.backoff_level));
            self.upsert_dirty(entry);
        }
    }

    /// 不写 WAL 的重排：用于目标根暂时不在这种“预期内”的空转。
    fn reschedule_silently(&mut self, path: &Path, now_ms: i64) {
        if let Some(mut entry) = self.index.get(path).cloned() {
            entry.backoff_level = entry.backoff_level.saturating_add(1).min(16);
            entry.last_scan_at_ms = now_ms;
            entry.next_scan_at_ms = now_ms.saturating_add(self.interval_ms(entry.backoff_level));
            self.index.upsert(entry);
        }
    }

    fn upsert_child_dir(&mut self, path: &Path, now_ms: i64) {
        if self.is_internal_state(path) {
            return;
        }
        if self.index.get(path).is_some() {
            return;
        }
        self.upsert_dirty(DirEntry {
            path: path.to_path_buf(),
            dir_mtime_ns: -1,
            last_scan_at_ms: 0,
            // 下一轮立即扫：目录刚出现，它的文件需要按 SLO 被看到。
            next_scan_at_ms: now_ms,
            backoff_level: 0,
            flags: DIR_FLAG_DIRTY,
        });
    }

    fn upsert_dirty(&mut self, entry: DirEntry) {
        self.dirty.push(entry.path.clone());
        self.index.upsert(entry);
    }

    /// 退避上限：SLO 与 `stat` 速率上限共同决定。
    fn max_interval(&self) -> i64 {
        let slo = self.config.slo_ms.max(DEFAULT_BASE_INTERVAL_MS) as i64;
        let dirs = self.index.len().max(1) as i64;
        let ceiling = self.config.stat_rate_ceiling.max(1) as i64;
        let by_rate = dirs.saturating_mul(1_000) / ceiling;
        if by_rate > slo {
            super::metrics::global().record_slo_breach();
            if !SLO_BREACH_LOGGED.swap(true, Ordering::Relaxed) {
                log::warn!(
                    "log source: {dirs} directories exceed the stat budget for a {slo}ms discovery SLO; \
                     scans will be slower (enable inotify or narrow the source)"
                );
            }
        }
        slo.max(by_rate)
    }

    fn interval_ms(&self, backoff: u8) -> i64 {
        let base = DEFAULT_BASE_INTERVAL_MS as i64;
        let shift = u32::from(backoff.min(16));
        base.saturating_mul(1i64 << shift)
            .min(self.max_interval_ms.max(1))
    }

    async fn persist(&self) -> io::Result<()> {
        if self.dirty.is_empty() && self.removed.is_empty() {
            return Ok(());
        }
        let mut records = Vec::with_capacity(self.dirty.len() + self.removed.len() + 1);
        for path in &self.dirty {
            if let Some(entry) = self.index.get(path) {
                records.push(wal_record_upsert(entry));
            }
        }
        for path in &self.removed {
            records.push(wal_record_remove(path));
        }
        records.push(wal_record_cursor(&self.index.cursor));
        persist::append_wal(&self.paths, &records).await?;
        if persist::wal_len(&self.paths).await? >= DEFAULT_WAL_COMPACT_BYTES {
            persist::compact(&self.paths, &self.index).await?;
        }
        Ok(())
    }
}

fn mtime_ns(metadata: &std::fs::Metadata) -> i64 {
    metadata
        .modified()
        .ok()
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .and_then(|elapsed| i64::try_from(elapsed.as_nanos()).ok())
        .unwrap_or(-1)
}

/// 目录 mtime 落在上次扫描的同一时间粒度内 → 不能相信「没变」。
fn is_racy(mtime_ns: i64, last_scan_at_ms: i64) -> bool {
    let mtime_ms = mtime_ns.div_euclid(1_000_000);
    mtime_ms >= last_scan_at_ms.saturating_sub(DIR_MTIME_GRANULARITY_MS)
}

fn relative_depth(root: &Path, path: &Path) -> usize {
    path.strip_prefix(root)
        .map(|rest| rest.components().count())
        .unwrap_or(0)
}

fn log_warn_once(flag: &AtomicBool, message: &str) {
    if !flag.swap(true, Ordering::Relaxed) {
        log::warn!("{message}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(name: &str) -> PathBuf {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("duration")
            .as_nanos();
        std::env::temp_dir().join(format!("wist-agentd-discovery-engine-{name}-{suffix}"))
    }

    fn config(root: &Path) -> DiscoveryConfig {
        DiscoveryConfig {
            root: root.to_path_buf(),
            input_id: "input-app".to_string(),
            exclude_globs: Vec::new(),
            suffixes: Vec::new(),
            filters: Default::default(),
            state_dir: root.join("state"),
            slo_ms: 10_000,
            tick_budget_ms: 100,
            stat_rate_ceiling: 50_000,
            max_selected: 1024,
        }
    }

    /// 反复开引擎 + 扫一轮（生产就是每 tick 新建一次），直到跑满 `rounds` 轮。
    async fn run_rounds(cfg: &DiscoveryConfig, start_now: i64, rounds: usize) -> BTreeSet<PathBuf> {
        let mut selected = BTreeSet::new();
        for step in 0..rounds {
            let now = start_now + (step as i64) * 1_000;
            let round = DiscoveryEngine::open(cfg, now)
                .await
                .expect("open")
                .scan_round(now)
                .await
                .expect("scan");
            selected.extend(round.selection.selected);
        }
        selected
    }

    /// 用真实时钟做基准：目录 mtime 是真实时间，racy 守卫才有意义。
    fn start_now() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_millis() as i64
    }

    #[tokio::test]
    async fn discovers_nested_files_and_stops_rescanning_stable_dirs() {
        let root = temp_dir("nested");
        let day = root.join("a").join("2026").join("12").join("03");
        fs::create_dir_all(&day).expect("mkdir");
        fs::write(day.join("access_09.log"), "line\n").expect("write");
        let cfg = config(&root);
        let base = start_now();

        let selected = run_rounds(&cfg, base, 16).await;
        assert_eq!(selected.len(), 1, "selected={selected:?}");
        assert!(selected.iter().next().unwrap().ends_with("access_09.log"));

        // 紧接着（远小于 base interval）：稳定目录不应重扫。
        let reopen_at = base + 15_000 + 10;
        let round = DiscoveryEngine::open(&cfg, reopen_at)
            .await
            .expect("open")
            .scan_round(reopen_at)
            .await
            .expect("scan");
        assert!(
            !round.scanned_any,
            "稳定目录不应被重新扫描：{:?}",
            round.scanned_dirs
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn a_new_file_in_a_known_directory_is_discovered() {
        let root = temp_dir("new-file");
        let dir = root.join("a");
        fs::create_dir_all(&dir).expect("mkdir");
        fs::write(dir.join("access_09.log"), "one\n").expect("write");
        let cfg = config(&root);
        let base = start_now();

        let first = run_rounds(&cfg, base, 8).await;
        assert_eq!(first.len(), 1);

        // 目录 mtime 变化 → 下一轮重新 readdir。
        fs::write(dir.join("access_10.log"), "two\n").expect("write new");
        let second = run_rounds(&cfg, base + 8_000, 4).await;
        let names: Vec<String> = second
            .iter()
            .map(|path| path.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert!(names.contains(&"access_09.log".to_string()));
        assert!(names.contains(&"access_10.log".to_string()));

        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn a_removed_directory_is_reported_in_the_scan_scope() {
        let root = temp_dir("removed-dir");
        let dir = root.join("gone");
        fs::create_dir_all(&dir).expect("mkdir");
        fs::write(dir.join("access.log"), "x\n").expect("write");
        let cfg = config(&root);
        let base = start_now();

        // 先让目录进索引。
        let _ = run_rounds(&cfg, base, 6).await;
        fs::remove_dir_all(&dir).expect("remove");

        let now = base + 30_000;
        let round = DiscoveryEngine::open(&cfg, now)
            .await
            .expect("open")
            .scan_round(now)
            .await
            .expect("scan");
        assert!(
            round.scanned_dirs.contains(&dir.display().to_string()),
            "被删除的目录必须进扫描作用域，否则它下面的 checkpoint 永远清不掉"
        );

        let reopened = DiscoveryEngine::open(&cfg, now).await.expect("open");
        assert!(reopened.index.get(&dir).is_none(), "目录应从索引移除");

        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn stable_directories_back_off() {
        let root = temp_dir("backoff");
        let dir = root.join("a");
        fs::create_dir_all(&dir).expect("mkdir");
        fs::write(dir.join("x.log"), "x\n").expect("write");
        let cfg = config(&root);
        let base = start_now();

        let _ = run_rounds(&cfg, base, 10).await;
        let now = base + 9_010;
        let engine = DiscoveryEngine::open(&cfg, now).await.expect("open");
        let max_backoff = engine
            .index
            .dirs
            .iter()
            .map(|entry| entry.backoff_level)
            .max()
            .unwrap_or(0);
        assert!(max_backoff > 0, "稳定目录应产生退避");

        let _ = fs::remove_dir_all(&root);
    }

    /// 差分：同一棵树，legacy 与 indexed 必须选出**同一集合**。
    #[tokio::test]
    async fn indexed_selection_matches_legacy_on_mixed_layouts() {
        let root = temp_dir("differential");
        for (path, body) in [
            ("time/2026/12/03/access_09.log", "a\n"),
            ("hash/ab/cd/feed.log", "b\n"),
            ("random/whatever/notes.log", "c\n"),
            ("top.log", "d\n"),
            ("skip/archive.log.gz", "not text\n"),
        ] {
            let full = root.join(path);
            fs::create_dir_all(full.parent().unwrap()).expect("mkdir");
            fs::write(&full, body).expect("write");
        }

        let legacy = glob_match::resolve_family_paths(&root, &[], &[], &Default::default(), 10_000)
            .await
            .expect("legacy scan");
        let mut legacy_selected: Vec<PathBuf> = legacy.selected;
        legacy_selected.sort();

        let cfg = config(&root);
        let indexed: Vec<PathBuf> = run_rounds(&cfg, start_now(), 12)
            .await
            .into_iter()
            .collect();

        assert_eq!(
            indexed, legacy_selected,
            "indexed 与 legacy 的选择集合必须一致"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn reopening_does_not_rescan_directories_that_are_not_due() {
        let root = temp_dir("reopen");
        let dir = root.join("a");
        fs::create_dir_all(&dir).expect("mkdir");
        fs::write(dir.join("x.log"), "x\n").expect("write");
        let cfg = config(&root);
        let base = start_now();

        let _ = run_rounds(&cfg, base, 8).await;

        // 紧接着（远小于 base interval）再开一轮：没有目录到期。
        let now = base + 7_000 + 10;
        let round = DiscoveryEngine::open(&cfg, now)
            .await
            .expect("open")
            .scan_round(now)
            .await
            .expect("scan");
        assert!(!round.scanned_any, "不应重新扫描未到期的目录");
        assert!(round.selection.selected.is_empty());

        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn clock_rollback_forces_a_rescan_instead_of_waiting_hours() {
        let root = temp_dir("clock-rollback");
        let dir = root.join("a");
        fs::create_dir_all(&dir).expect("mkdir");
        fs::write(dir.join("x.log"), "x\n").expect("write");
        let cfg = config(&root);
        let base = start_now();
        let _ = run_rounds(&cfg, base, 8).await;

        // 时钟往回跳 1 小时：所有 next_scan_at 都落在“未来”。
        let earlier = base - 3_600_000;
        let round = DiscoveryEngine::open(&cfg, earlier)
            .await
            .expect("open")
            .scan_round(earlier)
            .await
            .expect("scan");
        assert!(
            round.scanned_any,
            "时钟回拨后必须重新扫描，而不是等时钟追回来"
        );
        assert!(!round.selection.selected.is_empty());

        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn losing_the_index_rediscovers_everything() {
        let root = temp_dir("index-loss");
        let dir = root.join("a").join("2026").join("12").join("03");
        fs::create_dir_all(&dir).expect("mkdir");
        fs::write(dir.join("access.log"), "x\n").expect("write");
        let cfg = config(&root);

        let first = run_rounds(&cfg, start_now(), 8).await;
        assert_eq!(first.len(), 1, "前置：先让文件被发现");

        // 索引是缓存：三个文件全删了也应能重新发现（不能降级成“不采”）。
        let paths = persist::paths_for(&cfg.state_dir, &cfg.input_id);
        for path in [&paths.snapshot, &paths.prev, &paths.wal] {
            let _ = fs::remove_file(path);
        }

        let again = run_rounds(&cfg, start_now() + 60_000, 12).await;
        assert_eq!(again.len(), 1, "索引丢失后必须能重新发现");

        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn sensitive_directories_are_not_descended() {
        let root = temp_dir("sensitive-dir");
        let ssh = root.join(".ssh");
        fs::create_dir_all(&ssh).expect("mkdir ssh");
        fs::write(ssh.join("id_rsa"), "PRIVATE\n").expect("write key");
        let logs = root.join("app");
        fs::create_dir_all(&logs).expect("mkdir logs");
        fs::write(logs.join("app.log"), "line\n").expect("write log");
        let cfg = config(&root);

        let selected = run_rounds(&cfg, start_now(), 10).await;
        let names: Vec<String> = selected
            .iter()
            .map(|path| path.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert!(names.contains(&"app.log".to_string()));
        assert!(!names.contains(&"id_rsa".to_string()), "凭据目录不得被采集");

        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn depth_cap_matches_legacy() {
        let root = temp_dir("depth-parity");
        // 目录深度 8（文件路径深度 9）：legacy 能采；引擎必须一致。
        let mut edge_dir = root.clone();
        for level in 0..8 {
            edge_dir = edge_dir.join(format!("l{level}"));
        }
        fs::create_dir_all(&edge_dir).expect("mkdir edge");
        fs::write(edge_dir.join("edge.log"), "edge\n").expect("write edge");
        // 目录深度 9：两者都应剪掉。
        let too_deep = edge_dir.join("deeper");
        fs::create_dir_all(&too_deep).expect("mkdir deep");
        fs::write(too_deep.join("too-deep.log"), "deep\n").expect("write deep");
        fs::write(root.join("shallow.log"), "shallow\n").expect("write shallow");

        let mut legacy =
            glob_match::resolve_family_paths(&root, &[], &[], &Default::default(), 10_000)
                .await
                .expect("legacy")
                .selected;
        legacy.sort();

        let cfg = config(&root);
        let indexed: Vec<PathBuf> = run_rounds(&cfg, start_now(), 40)
            .await
            .into_iter()
            .collect();
        assert_eq!(indexed, legacy, "深度上限必须与 legacy 逐字一致");
        assert!(indexed.iter().any(|path| path.ends_with("edge.log")));
        assert!(!indexed.iter().any(|path| path.ends_with("too-deep.log")));

        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn a_directory_replaced_by_a_file_is_forgotten() {
        let root = temp_dir("dir-to-file");
        let dir = root.join("sub");
        fs::create_dir_all(&dir).expect("mkdir");
        fs::write(dir.join("x.log"), "x\n").expect("write");
        let cfg = config(&root);
        let base = start_now();
        let _ = run_rounds(&cfg, base, 6).await;

        fs::remove_dir_all(&dir).expect("remove dir");
        fs::write(&dir, "now a file\n").expect("replace with file");

        let now = base + 30_000;
        let round = DiscoveryEngine::open(&cfg, now)
            .await
            .expect("open")
            .scan_round(now)
            .await
            .expect("scan");
        assert!(round.scanned_dirs.contains(&dir.display().to_string()));

        let reopened = DiscoveryEngine::open(&cfg, now).await.expect("open");
        assert!(reopened.index.get(&dir).is_none(), "目录条目必须移除");

        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn selection_respects_the_scan_cap() {
        let root = temp_dir("scan-cap");
        fs::create_dir_all(&root).expect("mkdir");
        for index in 0..5 {
            fs::write(root.join(format!("f{index}.log")), "x\n").expect("write");
        }
        let mut cfg = config(&root);
        cfg.max_selected = 2;

        let now = start_now();
        let round = DiscoveryEngine::open(&cfg, now)
            .await
            .expect("open")
            .scan_round(now)
            .await
            .expect("scan");
        assert_eq!(round.selection.selected.len(), 2);

        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn multiple_inputs_sharing_a_root_do_not_interfere() {
        let root = temp_dir("multi-input");
        let dir = root.join("a");
        fs::create_dir_all(&dir).expect("mkdir");
        fs::write(dir.join("x.log"), "x\n").expect("write");

        let mut first = config(&root);
        first.input_id = "input-a".to_string();
        let mut second = config(&root);
        second.input_id = "input-b".to_string();

        let base = start_now();
        let mut found_first = false;
        let mut found_second = false;
        for step in 0..10 {
            let now = base + step * 1_000;
            let a = DiscoveryEngine::open(&first, now)
                .await
                .expect("open a")
                .scan_round(now)
                .await
                .expect("scan a");
            let b = DiscoveryEngine::open(&second, now)
                .await
                .expect("open b")
                .scan_round(now)
                .await
                .expect("scan b");
            found_first |= !a.selection.selected.is_empty();
            found_second |= !b.selection.selected.is_empty();
        }
        assert!(found_first && found_second, "两个 input 必须各自独立发现");

        // 索引文件按 input_id 分目录，互不覆盖。
        let a_paths = persist::paths_for(&first.state_dir, &first.input_id);
        let b_paths = persist::paths_for(&second.state_dir, &second.input_id);
        assert_ne!(a_paths.snapshot, b_paths.snapshot);
        assert!(tokio::fs::try_exists(&a_paths.wal).await.unwrap());
        assert!(tokio::fs::try_exists(&b_paths.wal).await.unwrap());

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn directory_symlinks_are_not_followed_but_file_symlinks_are() {
        use std::os::unix::fs::symlink;

        let root = temp_dir("symlinks");
        let real = root.join("real");
        fs::create_dir_all(&real).expect("mkdir");
        fs::write(real.join("x.log"), "x\n").expect("write");
        symlink(&real, root.join("linked-dir")).expect("dir symlink");
        symlink(real.join("x.log"), root.join("linked-file.log")).expect("file symlink");
        let cfg = config(&root);

        let selected = run_rounds(&cfg, start_now(), 12).await;
        let names: Vec<String> = selected
            .iter()
            .map(|path| path.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert!(names.contains(&"x.log".to_string()));
        assert!(
            names.contains(&"linked-file.log".to_string()),
            "文件 symlink 必须跟随"
        );
        assert!(
            !selected
                .iter()
                .any(|path| path.to_string_lossy().contains("linked-dir")),
            "目录 symlink 不得下探"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn suffix_filter_applies_in_indexed_mode() {
        let root = temp_dir("suffix-filter");
        fs::create_dir_all(&root).expect("mkdir");
        fs::write(root.join("keep.log"), "k\n").expect("write");
        fs::write(root.join("skip.txt"), "s\n").expect("write");
        let mut cfg = config(&root);
        cfg.suffixes = vec!["log".to_string()];

        let selected = run_rounds(&cfg, start_now(), 6).await;
        let names: Vec<String> = selected
            .iter()
            .map(|path| path.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec!["keep.log"]);

        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn tiny_budget_still_converges_on_many_directories() {
        let root = temp_dir("tiny-budget");
        for index in 0..12 {
            let dir = root.join(format!("d{index:02}"));
            fs::create_dir_all(&dir).expect("mkdir");
            fs::write(dir.join("x.log"), "x\n").expect("write");
        }
        let mut cfg = config(&root);
        cfg.tick_budget_ms = 1;

        let selected = run_rounds(&cfg, start_now(), 120).await;
        assert_eq!(
            selected.len(),
            12,
            "预算再小也必须收敛（每轮至少推进一个目录）"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn stat_ceiling_widens_the_scan_interval() {
        let root = temp_dir("stat-ceiling");
        fs::create_dir_all(&root).expect("mkdir");
        fs::write(root.join("x.log"), "x\n").expect("write");
        let mut cfg = config(&root);
        cfg.slo_ms = 500;
        cfg.stat_rate_ceiling = 1;

        let now = start_now();
        let engine = DiscoveryEngine::open(&cfg, now).await.expect("open");
        // D=1：by_rate = 1000ms/s ÷ 1 次/s = 1000ms > 500ms SLO。
        assert!(
            engine.max_interval() > cfg.slo_ms as i64,
            "速率上限必须能拉宽实际扫描间隔，而不是静默破 SLO"
        );

        let _ = fs::remove_dir_all(&root);
    }
}

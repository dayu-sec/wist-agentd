//! End-to-end standalone file-input processing.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Path, PathBuf};

use wist_contracts::telemetry_record::TelemetryRecord;
use wist_shared::time::{now_rfc3339, now_ts_ms};

use crate::state_store::log_checkpoint_state::{
    LogCheckpointState, PendingMultilineState, TrackedFileCheckpoint,
};
use crate::state_store::log_checkpoints;
use crate::state_store::log_seq_state;
use crate::telemetry::logs::InputOrigin;
use crate::telemetry::logs::files::file_handles::LogFileHandles;
use crate::telemetry::logs::files::file_reader::{
    ObservedFileIdentity, ReadFromOffset, ReadLimits, checkpoint_probe_on, inspect_open_async,
    inspect_open_full_async, path_signature_async, read_from_open_async,
};
use crate::telemetry::logs::files::file_watcher::{StartupPosition, decide_resume_on_async};
use crate::telemetry::logs::gate::{UplinkGate, Withheld};
use crate::telemetry::logs::multiline::MultilineMode;
use crate::telemetry::spool;
use crate::telemetry::warp_parse::RecordSink;

#[path = "checkpoint_support.rs"]
mod checkpoint_support;
#[path = "delivery_support.rs"]
mod delivery_support;
#[path = "multiline_support.rs"]
mod multiline_support;
#[path = "state_support.rs"]
mod state_support;

use checkpoint_support::{
    CheckpointUpdate, checkpoint_for_path, checkpoint_real_path, find_rotated_path_async,
    mark_non_text_async, relocate_checkpoint_path, upsert_checkpoint_async,
};

#[cfg(test)]
use checkpoint_support::upsert_checkpoint;
use delivery_support::{deliver_records, replay_spool_if_present};
use multiline_support::{
    flush_pending_if_source_changes, pending_should_flush, rebind_pending_source_on_rotate,
    records_from_pending, records_from_read,
};
use state_support::{CollectedReadBatch, DeliveryOutcome, PendingCheckpoint, RuntimeState};

use super::discovery::DiscoveryMode;
use super::discovery::engine::{DiscoveryConfig, DiscoveryEngine};
use super::discovery::fileset::{self, Candidate};
use super::glob_match::{FamilySelection, has_glob, resolve_family_paths};

const SPOOL_REPLAY_BATCH_SIZE: usize = 128;

/// 默认工作集上限（每 tick 同时读多少个文件）。
///
/// 生产配置用 `telemetry.logs.max_working_set`；这个常量是单测与本机默认值的基准。
pub const DEFAULT_MAX_FILES_PER_INPUT: usize = 512;
/// 每 tick 最多接入多少个**新**文件（避免一个大目录把一轮 tick 拖死）。
pub const DEFAULT_MAX_NEW_FILES_PER_TICK: usize = 32;
/// 目录/glob 重扫间隔：3s tick 下不必每轮都扫（与 `daemon.rs::TICK_INTERVAL` 解耦）。
pub const DEFAULT_RESCAN_INTERVAL_MS: i64 = 15_000;

/** 首扫存量的 `mtime` 截止：超过 30 天没更新的文件视为历史存量，**不采**（不纳入跟踪、不 open）。 */
pub const HISTORICAL_CUTOFF_MS: i64 = 30 * 24 * 60 * 60 * 1000;

/// 「活跃目录」的窗口：文件在这么多毫秒内长过，它的父目录就按 SLO 重列。
///
/// 取 1 小时：按小时切分的日志里，本小时目录会一直写到下一小时的开头；
/// 窗口跨过一个整点，新小时文件才能在 10 秒内被发现。真的闲下来超过一小时后，
/// 目录改成 60s 的「温」周期（见 [`hot_and_warm_dirs_from_state`]）。
pub const HOT_DIR_WINDOW_MS: i64 = 3_600_000;

#[derive(Debug, Clone, PartialEq, Eq, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Discovery", module = "Discovery.Collect")]
pub struct FileInputConfig {
    pub agent_id: String,
    pub input_id: String,
    /// 这台机器的名字（节点的 `node_name`）：随 k8s 容器日志的身份进帧。
    pub node_name: String,
    /// 来源身份（面 + 目录单元）：随记录进帧。空 = 本机运维手工配置的输入。
    pub origin: InputOrigin,
    pub source_path: PathBuf,
    /// 文件族排除的路径（glob）；只对 glob/目录目标生效。
    pub exclude_globs: Vec<String>,
    /// 只采文件名命中这些后缀的文件（空 = 不按后缀筛）；只对 glob/目录目标生效。
    pub suffixes: Vec<String>,
    /// 容器选源的结构化过滤器（默认空）；在**发现阶段**求值，只影响“哪些文件进工作集”。
    pub filters: wist_contracts::work::ContainerFilters,
    /// 含这些**子串**的记录整条丢弃（默认空 = 不丢）；在**进闸门之前**求值。
    pub drop_if_contains: Vec<String>,
    /// 工作集上限：这一轮最多同时读多少个文件（fd / 读预算）。
    ///
    /// checkpoint 仍可保留更多（见 `max_tracked_files`）；工作集满了让最冷的让位。
    pub max_files: usize,
    /// 每 tick 最多接入多少个新文件。
    pub max_new_files: usize,
    /// checkpointed set 上限（含已让位但保留 offset 的文件）。
    pub max_tracked_files: usize,
    /// 目录/glob 重扫间隔（毫秒）。
    pub rescan_interval_ms: i64,
    pub state_dir: PathBuf,
    pub spool_path: PathBuf,
    pub startup_position: StartupPosition,
    pub multiline_mode: MultilineMode,
    pub in_memory_budget_bytes: usize,
    /// 单次读取限制（长行截断 + 大文件分块回放）。
    pub read_limits: ReadLimits,
    /// spool 上限（字节），用于超限保护。
    pub spool_max_bytes: u64,
    /// 文件发现模式：`legacy`（默认）| `indexed`（目录索引 + 增量扫描）。
    ///
    /// 用字符串而不是枚举：`FileInputConfig` 带 `Jumo` 派生，字段类型保持简单。
    pub discovery_mode: String,
    /// 发现时延 SLO（毫秒）。
    pub discovery_slo_ms: u64,
    /// 静默目录（近期没有文件增长）的退避上限（毫秒）。
    pub discovery_max_interval_ms: u64,
    /// 每 tick 扫描时间预算（毫秒）。
    pub scan_tick_budget_ms: u64,
    /// `stat` 速率硬上限（次/秒）。
    pub stat_rate_ceiling: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProcessOutcomeKind {
    SourceBatch,
    SpoolReplayOnly,
    /// spool 已达上限且无法回放：暂停读源，保完整不丢数据。
    SpoolPaused,
}

#[derive(Debug, Clone, PartialEq, Eq, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Discovery", module = "Discovery.Collect")]
pub struct ProcessOutcome {
    pub kind: ProcessOutcomeKind,
    pub records_processed: usize,
    pub emitted_directly: usize,
    pub spooled: usize,
    /// **上送**这一步的失败原因（已含目标地址）；记录已安全进 spool。`None` = 没失败过。
    pub sink_error: Option<String>,
    pub checkpoint_offset: u64,
    pub replayed_spool: usize,
    pub truncated: bool,
    /// 本次因超长被截断提交的行数（每行已作为一条记录提交）。
    pub truncated_lines: usize,
    /// 本批真正读进来的行数（不管最后变成记录、被 `drop_if_contains` 丢掉、
    /// 还是进了未封口的多行块）。
    ///
    /// 它是 tick 内**追平循环**的唯一进度信号：为 0 = 已经追到文件尾（或本轮压跟不读）。
    /// 不能用 `records_processed` 代替：一行可能只是丢噪音或进未封口块；
    /// 也不能用 `checkpoint_offset`：未封口块下它不前进，文件族里它又是跨文件最大值。
    pub read_lines: usize,
    /// 本次因**内容不全**被挡下（不转发、不取号）的记录。
    /// 不是 0 就说明边界判据在这个文件上没起作用（例如某个块永不结束），必须说出来。
    pub withheld: Withheld,
    /// 本次按 `drop_if_contains` 丢掉的噪音记录数（配置的正常结果，不是失败）。
    pub dropped_noise: usize,
    /// 因“没有头”、又没等到起始行而被丢掉的行数（读法 / `startup_position` 的后果）。
    ///
    /// 为什么要它：多行读法下这可能是**整台机器一条数据都采不到**的唯一线索
    /// （容器的应用日志格式不在起始行表里），而以前这个数只活在界定器里、从不上报。
    pub headless_lines: usize,
    /// 本轮被**配置**剔除的现存路径数（后缀筛 + 容器过滤器；`exclude_globs` 不算）。
    /// 非 0 = 配置的选择层真的在起作用；用于回答“为什么这个 input 少了很多文件”。
    pub selection_filtered: usize,
    /// 本轮命中**硬黑名单**（凭据 / 系统敏感路径）而剔除的现存路径数。
    /// 与 `selection_filtered` 分开：那是配置主动剔，这是安全兜底。
    pub selection_sensitive: usize,
    /// 本轮因**非文本**（`.gz` / 二进制）自动跳过的现存路径数。
    /// 分开计数，“正常跳过”与“配置剔错”才分得清。
    pub selection_non_text: usize,
    /// 本轮因**首扫存量且 >30 天没更新**（`mtime` 过期）而不采的现存路径数。
    /// 单独的计数 / 日志，用于回答“目录里明明有文件，为什么一条没采”。
    pub selection_historical: usize,
    /// 其中因为**取不到容器身份**而作判定的条数（包含式不命中 / 排除式保留）。
    /// 非 0 说明 `config.v2.json` 读不到（权限 / 非 json-file 驱动 / 容器创建中）。
    pub identity_unknown: usize,
    pub rotated: bool,
    /// 是否因 spool 超限而暂停采集。
    pub paused: bool,
    /// 暂停时的 spool 字节数。
    pub spool_bytes: u64,
    /// 文件族触顶（`max_files`）：本轮有匹配文件被拒绝跟踪。`None` = 没这回事。
    pub capacity: Option<FamilyCapacity>,
}

/// 文件族触顶的事实：匹配数超过跟踪上限，新文件不再纳入。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FamilyCapacity {
    /// 当前跟踪的文件数。
    pub tracked: usize,
    /// 上限。
    pub max_files: usize,
    /// 本轮因上限被拒绝的新文件数。
    pub refused: usize,
}

impl ProcessOutcome {
    // 参数全是 `ProcessOutcome` 的字段，拆成结构体只会把同一个字面重复两遍；
    // 与 `read_one_file` / `process_exporters` 同一取舍。
    #[allow(clippy::too_many_arguments)]
    fn from_delivery(
        delivery: DeliveryOutcome,
        checkpoint_offset: u64,
        replayed_spool: usize,
        truncated: bool,
        truncated_lines: usize,
        withheld: Withheld,
        rotated: bool,
        read_lines: usize,
    ) -> Self {
        Self {
            kind: ProcessOutcomeKind::SourceBatch,
            records_processed: delivery.records_processed,
            emitted_directly: delivery.emitted_directly,
            spooled: delivery.spooled,
            sink_error: delivery.sink_error,
            checkpoint_offset,
            replayed_spool,
            truncated,
            truncated_lines,
            read_lines,
            withheld,
            rotated,
            paused: false,
            spool_bytes: 0,
            capacity: None,
            dropped_noise: 0,
            headless_lines: 0,
            selection_filtered: 0,
            selection_sensitive: 0,
            selection_non_text: 0,
            selection_historical: 0,
            identity_unknown: 0,
        }
    }

    /// 带上本批按 `drop_if_contains` 丢掉的条数（自观测用）。
    fn with_dropped_noise(mut self, dropped_noise: usize) -> Self {
        self.dropped_noise = dropped_noise;
        self
    }

    /// 带上本批“没有头”被丢掉的行数（自观测用）。
    fn with_headless_lines(mut self, headless_lines: usize) -> Self {
        self.headless_lines = headless_lines;
        self
    }

    pub(crate) fn spool_replay_only(replayed_spool: usize) -> Self {
        Self {
            kind: ProcessOutcomeKind::SpoolReplayOnly,
            records_processed: 0,
            emitted_directly: 0,
            spooled: 0,
            sink_error: None,
            checkpoint_offset: 0,
            replayed_spool,
            truncated: false,
            truncated_lines: 0,
            read_lines: 0,
            withheld: Withheld::default(),
            dropped_noise: 0,
            headless_lines: 0,
            selection_filtered: 0,
            selection_sensitive: 0,
            selection_non_text: 0,
            selection_historical: 0,
            identity_unknown: 0,
            rotated: false,
            paused: false,
            spool_bytes: 0,
            capacity: None,
        }
    }

    /// spool 超限暂停结果。
    ///
    /// `sink_error` 要跟着一起留下来：spool 涨满**不是**根因的消失 —— 根因通常是出口写不出去。
    /// 这里若把它丢掉，日志就从「目标连不上」退化成「spool 超限」，而目标地址恰恰是运维要的。
    pub(crate) fn paused(spool_bytes: u64, sink_error: Option<String>) -> Self {
        Self {
            kind: ProcessOutcomeKind::SpoolPaused,
            records_processed: 0,
            emitted_directly: 0,
            spooled: 0,
            sink_error,
            checkpoint_offset: 0,
            replayed_spool: 0,
            truncated: false,
            truncated_lines: 0,
            read_lines: 0,
            withheld: Withheld::default(),
            dropped_noise: 0,
            headless_lines: 0,
            selection_filtered: 0,
            selection_sensitive: 0,
            selection_non_text: 0,
            selection_historical: 0,
            identity_unknown: 0,
            rotated: false,
            paused: true,
            spool_bytes,
            capacity: None,
        }
    }
}

#[derive(::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Discovery", module = "Discovery.Collect")]
pub struct FileInputProcessor<S> {
    config: FileInputConfig,
    sink: S,
}

impl<S> FileInputProcessor<S>
where
    S: RecordSink,
{
    pub fn new(config: FileInputConfig, sink: S) -> Self {
        Self { config, sink }
    }

    pub async fn process_once_with_handles_async(
        &mut self,
        next_seq: &mut u64,
        handles: &mut LogFileHandles,
    ) -> io::Result<ProcessOutcome> {
        let mut runtime = self.load_runtime_state_async().await?;
        match replay_spool_if_present(
            &mut self.sink,
            &self.config.spool_path,
            SPOOL_REPLAY_BATCH_SIZE,
        )
        .await
        {
            Ok(replayed) => runtime.replayed_spool = replayed,
            Err(err) => {
                // 回放失败：若 spool 已达上限则进入暂停（保完整、不丢数据），
                // 否则维持原有错误语义。
                return match self.paused_outcome_async(Some(&err)).await? {
                    Some(paused) => Ok(paused),
                    None => Err(err),
                };
            }
        }
        let batch = self
            .collect_read_batch(&mut runtime, next_seq, handles)
            .await?;
        let CollectedReadBatch {
            records,
            pending_multiline,
            checkpoints,
            checkpoint_offset,
            truncated_lines,
            read_lines,
            dropped_noise,
            headless_lines,
            withheld,
            resume,
        } = batch;
        let delivery = self.deliver_records_async(records).await?;
        if delivery.records_processed > 0 {
            // 全局 `seq` 前移：写入独立文件（先于 checkpoint 提交、原子写）。
            // 前移一位保证崩溃只会造成「重复」（重读拿到新号），绝不回退撞号丢数据。
            let global_seq_path = log_seq_state::path_for(&self.config.state_dir);
            log_seq_state::store_async(&global_seq_path, *next_seq).await?;
        }
        self.commit_log_state(&mut runtime, checkpoints, pending_multiline)
            .await?;

        Ok(ProcessOutcome::from_delivery(
            delivery,
            checkpoint_offset,
            runtime.replayed_spool,
            resume.truncated,
            truncated_lines,
            withheld,
            resume.rotated,
            read_lines,
        )
        .with_dropped_noise(dropped_noise)
        .with_headless_lines(headless_lines))
    }

    #[cfg(test)]
    pub fn process_once(&mut self) -> io::Result<ProcessOutcome> {
        // 单 input 单测：从全局 `seq` 文件读取高水位作为起点（独立于 checkpoint）。
        let global_seq_path = log_seq_state::path_for(&self.config.state_dir);
        let mut next_seq =
            block_on_io(async { log_seq_state::load_or_default_async(&global_seq_path).await })?;
        // 单测里没有跨 tick 的句柄表：本批用完即关（与旧行为一致）。
        let mut handles = LogFileHandles::new();
        block_on_io(self.process_once_with_handles_async(&mut next_seq, &mut handles))
    }

    async fn load_runtime_state_async(&mut self) -> io::Result<RuntimeState> {
        load_runtime_state_async(&self.config).await
    }

    /// spool 达到上限时返回暂停结果（不读源、不推进 checkpoint）。
    ///
    /// `spool_over_limit` 校验收敛为仅 `pause`（保完整、不丢数据）；`drop_oldest`
    /// 留待后续按 input 优先级丢弃落地。
    async fn paused_outcome_async(
        &self,
        replay_error: Option<&io::Error>,
    ) -> io::Result<Option<ProcessOutcome>> {
        paused_outcome_async(
            &self.config.spool_path,
            self.config.spool_max_bytes,
            replay_error,
        )
        .await
    }

    async fn collect_read_batch(
        &self,
        runtime: &mut RuntimeState,
        next_seq: &mut u64,
        handles: &mut LogFileHandles,
    ) -> io::Result<CollectedReadBatch> {
        // 观测与「从哪续读」的判定都走**持有句柄**：每批再 open 一次的行为去掉了
        // （理由见 `file_handles` 模块注释：审计规则盯读的主机上那一次 open 就是一条审计记录）。
        let tracked = checkpoint_for_path(&runtime.log_state, &self.config.source_path);
        let resume = {
            let file = handles.acquire(&self.config.source_path).await?;
            let current = match inspect_open_async(file).await {
                Ok(current) => current,
                Err(err) => {
                    // `fstat` / 读头部失败也可能是 fd 级的：摘掉句柄，下批重开。
                    handles.invalidate(&self.config.source_path);
                    return Err(err);
                }
            };
            decide_resume_on_async(
                file,
                &self.config.source_path,
                &current,
                tracked.as_ref(),
                self.config.startup_position,
            )
            .await
        };
        let mut batch = CollectedReadBatch::new(resume);
        batch.pending_multiline = runtime.log_state.pending_multiline.take();
        // 记录出口的闸门：本次采集的所有记录都过它（内容不全的在它那里被挡下）。
        // 时间戳取一份：闸门会一直持有它，而 `runtime` 后面还要可变借用。
        let observed_at = runtime.observed_at.clone();
        let mut gate = UplinkGate::new(
            &self.config.agent_id,
            &observed_at,
            &self.config.input_id,
            &self.config.node_name,
            self.config.origin.clone(),
        );
        let mut saw_new_lines = self
            .collect_rotated_tail(
                runtime,
                tracked.as_ref(),
                &mut batch,
                &mut gate,
                next_seq,
                handles,
            )
            .await?;

        if batch.resume.rotated || batch.resume.truncated {
            let admitted = records_from_pending(
                self.config.multiline_mode,
                &mut gate,
                &self.config.drop_if_contains,
                batch.pending_multiline.take(),
                next_seq,
            );
            batch.records.extend(admitted.records);
            batch.dropped_noise += admitted.dropped_noise;
        } else {
            let admitted = flush_pending_if_source_changes(
                self.config.multiline_mode,
                &mut gate,
                &self.config.drop_if_contains,
                &mut batch.pending_multiline,
                &self.config.source_path,
                next_seq,
            );
            batch.records.extend(admitted.records);
            batch.dropped_noise += admitted.dropped_noise;
        }

        let (active_read, checkpoint_probe) = read_segment(
            handles,
            &self.config.source_path,
            batch.resume.start_offset,
            self.config.read_limits,
        )
        .await?;
        saw_new_lines |= !active_read.lines.is_empty();
        batch.read_lines += active_read.lines.len();
        batch.truncated_lines += active_read.truncated_lines;
        let folded = records_from_read(
            &mut gate,
            self.config.multiline_mode,
            &self.config.drop_if_contains,
            &observed_at,
            &self.config.source_path,
            active_read.lines,
            batch.pending_multiline,
            next_seq,
        );
        batch.records.extend(folded.records);
        batch.dropped_noise += folded.dropped_noise;
        batch.headless_lines += folded.headless_lines;
        batch.pending_multiline = folded.pending;
        batch.checkpoint_offset = active_read.committed_end_offset;
        batch.checkpoints.push(PendingCheckpoint {
            source_path: self.config.source_path.clone(),
            identity: active_read.identity,
            checkpoint_offset: batch.checkpoint_offset,
            rotated_from_path: batch.resume.rotated_from_path.clone(),
            checkpoint_probe,
        });

        if !saw_new_lines
            && pending_should_flush(
                self.config.multiline_mode,
                batch.pending_multiline.as_ref(),
                &observed_at,
            )
        {
            let admitted = records_from_pending(
                self.config.multiline_mode,
                &mut gate,
                &self.config.drop_if_contains,
                batch.pending_multiline.take(),
                next_seq,
            );
            batch.records.extend(admitted.records);
            batch.dropped_noise += admitted.dropped_noise;
        }

        batch.withheld = gate.withheld();
        Ok(batch)
    }

    async fn collect_rotated_tail(
        &self,
        runtime: &mut RuntimeState,
        tracked: Option<&TrackedFileCheckpoint>,
        batch: &mut CollectedReadBatch,
        gate: &mut UplinkGate<'_>,
        next_seq: &mut u64,
        handles: &mut LogFileHandles,
    ) -> io::Result<bool> {
        if !batch.resume.rotated {
            return Ok(false);
        }
        let Some(previous) = tracked else {
            return Ok(false);
        };
        let Some(rotated_path) =
            find_rotated_path_async(&self.config.source_path, previous).await?
        else {
            return Ok(false);
        };

        relocate_checkpoint_path(&mut runtime.log_state, previous, &rotated_path);
        rebind_pending_source_on_rotate(
            &mut batch.pending_multiline,
            &self.config.source_path,
            &rotated_path,
        );
        let (rotated_read, checkpoint_probe) = read_segment(
            handles,
            &rotated_path,
            previous.checkpoint_offset,
            self.config.read_limits,
        )
        .await?;
        let saw_new_lines = !rotated_read.lines.is_empty();
        batch.read_lines += rotated_read.lines.len();
        batch.truncated_lines += rotated_read.truncated_lines;
        let folded = records_from_read(
            gate,
            self.config.multiline_mode,
            &self.config.drop_if_contains,
            &runtime.observed_at,
            &rotated_path,
            rotated_read.lines,
            batch.pending_multiline.take(),
            next_seq,
        );
        batch.records.extend(folded.records);
        batch.dropped_noise += folded.dropped_noise;
        batch.headless_lines += folded.headless_lines;
        batch.pending_multiline = folded.pending;
        batch.checkpoints.push(PendingCheckpoint {
            source_path: rotated_path,
            identity: rotated_read.identity,
            checkpoint_offset: rotated_read.committed_end_offset,
            rotated_from_path: None,
            checkpoint_probe,
        });
        Ok(saw_new_lines)
    }

    async fn deliver_records_async(
        &mut self,
        records: Vec<TelemetryRecord>,
    ) -> io::Result<DeliveryOutcome> {
        deliver_records(
            &mut self.sink,
            &self.config.spool_path,
            self.config.in_memory_budget_bytes,
            records,
        )
        .await
    }

    async fn commit_log_state(
        &self,
        runtime: &mut RuntimeState,
        checkpoints: Vec<PendingCheckpoint>,
        pending_multiline: Option<PendingMultilineState>,
    ) -> io::Result<()> {
        for checkpoint in checkpoints {
            upsert_checkpoint_async(
                &mut runtime.log_state,
                &checkpoint.source_path,
                &checkpoint.identity,
                CheckpointUpdate {
                    checkpoint_offset: checkpoint.checkpoint_offset,
                    observed_at: &runtime.observed_at,
                    real_path: "",
                    pending_multiline: None,
                    rotated_from_path: checkpoint.rotated_from_path,
                    checkpoint_probe: checkpoint.checkpoint_probe,
                    discovery_slo_ms: self.config.discovery_slo_ms,
                },
            )
            .await;
        }
        runtime.log_state.pending_multiline = pending_multiline;
        runtime.log_state.updated_at = runtime.observed_at.clone();
        log_checkpoints::store_async(&runtime.checkpoint_path, &runtime.log_state).await
    }
}

/// 从**持有句柄**读一段，并把提交位置的 checkpoint 探针一并取好。
///
/// 为什么要合成一个函数：读、探针两步又得用同一个句柄（探针再按路径读 = 多一次 `open()`），
/// 而那一次 `open()` 在审计规则盯读的主机上就是一条审计记录（见 `file_handles` 模块注释）。
async fn read_segment(
    handles: &mut LogFileHandles,
    path: &Path,
    start_offset: u64,
    limits: ReadLimits,
) -> io::Result<(ReadFromOffset, Option<String>)> {
    let file = handles.acquire(path).await?;
    let read = match read_from_open_async(file, start_offset, limits).await {
        Ok(read) => read,
        Err(err) => {
            // 读不动可能是 **fd 级**的（`EIO` / 磁盘掉线）：旧实现每批重开，这类错误不会
            // “粘”在这个文件上；持句柄后必须显式摘掉，否则这条输入会永远读不动。
            handles.invalidate(path);
            return Err(err);
        }
    };
    let probe = checkpoint_probe_on(file, read.committed_end_offset)
        .await
        .ok()
        .flatten();
    Ok((read, probe))
}

/// 读取/加载一个 input 的本地状态（单文件与文件族共用）。
async fn load_runtime_state_async(config: &FileInputConfig) -> io::Result<RuntimeState> {
    let checkpoint_path = log_checkpoints::path_for(&config.state_dir, &config.input_id);
    // 读不动就**当没有**：一份 checkpoint 不该有让采集停下的权力。
    //
    // 不这么做的话，读不动的 checkpoint 会让这个输入**每 tick 都失败**（而且 daemon
    // 的失败去重让它只打印一次），变成"这个文件永远不进数据"的一个静默停摆；
    // 换 schema 时尤其容易踩到。
    //
    // 代价要说清：当没有 = 按 `startup_position` 重新定位 —— `tail` 跳过历史（安全），
    // `head` 会重放一遍（可能重复）。重复看得见且一次性，停摆看不见且持续。
    let log_state = match log_checkpoints::load_or_default_from_path_async(
        &checkpoint_path,
        &config.input_id,
    )
    .await
    {
        Ok(state) => state,
        Err(err) => {
            log::warn!(
                "event=LogCheckpointUnreadable input_id={} path={} err={err} action=\"按没有 checkpoint 处理，按 startup_position={} 重新定位\"",
                config.input_id,
                checkpoint_path.display(),
                match config.startup_position {
                    StartupPosition::Head => "head",
                    StartupPosition::Tail => "tail",
                },
            );
            log_checkpoints::load_or_default(&config.input_id)
        }
    };
    Ok(RuntimeState {
        log_state,
        checkpoint_path,
        observed_at: now_rfc3339(),
        replayed_spool: 0,
    })
}

/// spool 达到上限时返回暂停结果（单文件与文件族共用）。
async fn paused_outcome_async(
    spool_path: &Path,
    spool_max_bytes: u64,
    replay_error: Option<&io::Error>,
) -> io::Result<Option<ProcessOutcome>> {
    let spool_bytes = spool::size_async(spool_path).await?;
    if spool_bytes >= spool_max_bytes {
        // 只把**出口写失败**带进暂停结果（读/解析错误不算出口失败，别张冠李戴）。
        let sink_error = replay_error
            .and_then(crate::telemetry::warp_parse::uplink_write_detail)
            .map(str::to_string);
        Ok(Some(ProcessOutcome::paused(spool_bytes, sink_error)))
    } else {
        Ok(None)
    }
}

/// 文件族（glob / 目录）输入处理器：**一个 input，多个文件**。
///
/// 与 [`FileInputProcessor`] 的分工：显式单路径走后者（行为与既有测试逐字不变）；
/// 通配 / 目录走这里。两者共用读取、折叠、spool、checkpoint 的底层函数。
///
/// 关键语义（见 W1 方案 D4 / D5 / D10）：
/// - 首次见到这个 pattern：`startup_position`（默认 tail）；
/// - 运行中 / 重启后新出现的文件：**head**（checkpoint 里没有它 = 没见过）；
/// - symlink 走 `real_path` 读与找轮转（容器日志的 `/var/log/pods/...` 才是真实目录）；
/// - 每文件自己的 `pending_multiline`，不共用一个块。
pub struct FileFamilyProcessor<S> {
    config: FileInputConfig,
    sink: S,
}

impl<S> FileFamilyProcessor<S>
where
    S: RecordSink,
{
    pub fn new(config: FileInputConfig, sink: S) -> Self {
        Self { config, sink }
    }

    #[cfg(test)]
    pub fn process_once(&mut self) -> io::Result<ProcessOutcome> {
        let global_seq_path = log_seq_state::path_for(&self.config.state_dir);
        let mut next_seq =
            block_on_io(async { log_seq_state::load_or_default_async(&global_seq_path).await })?;
        let mut handles = LogFileHandles::new();
        block_on_io(self.process_once_with_handles_async(&mut next_seq, &mut handles))
    }

    /// 一批采集，每个文件的句柄从 `handles` 里拿：**稳态下不再 `open()`**。
    pub async fn process_once_with_handles_async(
        &mut self,
        next_seq: &mut u64,
        handles: &mut LogFileHandles,
    ) -> io::Result<ProcessOutcome> {
        let mut runtime = load_runtime_state_async(&self.config).await?;
        // 提交时用来判断「状态真的变了吗」：没变就不重写状态盘。
        // 必须在 `migrate` **之前**拍快照 —— 迁移本身也是状态变更（否则孤儿块会被反复迁、反复发）。
        let before = runtime.log_state.clone();
        // 旧状态（单文件 input）的 input 级未封口块：能对上文件的迁过去，对不上的交给本轮封口 ——
        // 不交出去就会被下面的 `commit_family_state` 清空，那块内容就无声消失了。
        let orphan_pending = migrate_input_pending_to_files(&mut runtime.log_state);
        match replay_spool_if_present(
            &mut self.sink,
            &self.config.spool_path,
            SPOOL_REPLAY_BATCH_SIZE,
        )
        .await
        {
            Ok(replayed) => runtime.replayed_spool = replayed,
            Err(err) => {
                return match paused_outcome_async(
                    &self.config.spool_path,
                    self.config.spool_max_bytes,
                    Some(&err),
                )
                .await?
                {
                    Some(paused) => Ok(paused),
                    None => Err(err),
                };
            }
        }
        let batch = self
            .collect_family_batch(&mut runtime, next_seq, orphan_pending, handles)
            .await?;
        let FamilyBatch {
            records,
            checkpoints,
            checkpoint_offset,
            truncated_lines,
            read_lines,
            dropped_noise,
            headless_lines,
            selection_filtered,
            selection_sensitive,
            selection_non_text,
            historical_skipped,
            identity_unknown,
            rotated,
            truncated,
            withheld,
            failure,
            capacity,
        } = batch;
        let delivery = deliver_records(
            &mut self.sink,
            &self.config.spool_path,
            self.config.in_memory_budget_bytes,
            records,
        )
        .await?;
        if delivery.records_processed > 0 {
            let global_seq_path = log_seq_state::path_for(&self.config.state_dir);
            log_seq_state::store_async(&global_seq_path, *next_seq).await?;
        }
        self.commit_family_state(&mut runtime, checkpoints, &before)
            .await?;
        // 先交付/提交能读到的，再把单文件读失败报给上层：不交出去的话，
        // 同目录其它文件每轮都白读一遍（记录已上送，checkpoint 却没前进）。
        //
        // 取舍：`Err` 这一轮不会产出 `ProcessOutcome`，所以 `dropped_noise` / `withheld`
        // 不会进这一轮的自观测（与既有 `withheld` 同一行为）。失败持续时它们每轮都被丢 ——
        // 可接受：失败本身已经有一行 error，噪声计数不是排障的第一现场。
        if let Some(err) = failure {
            return Err(err);
        }
        let mut outcome = ProcessOutcome::from_delivery(
            delivery,
            checkpoint_offset,
            runtime.replayed_spool,
            truncated,
            truncated_lines,
            withheld,
            rotated,
            read_lines,
        );
        outcome.capacity = capacity;
        outcome.dropped_noise = dropped_noise;
        outcome.headless_lines = headless_lines;
        outcome.selection_filtered = selection_filtered;
        outcome.selection_sensitive = selection_sensitive;
        outcome.selection_non_text = selection_non_text;
        outcome.selection_historical = historical_skipped;
        outcome.identity_unknown = identity_unknown;
        Ok(outcome)
    }

    async fn collect_family_batch(
        &self,
        runtime: &mut RuntimeState,
        next_seq: &mut u64,
        orphan_pending: Option<PendingMultilineState>,
        handles: &mut LogFileHandles,
    ) -> io::Result<FamilyBatch> {
        let observed_at = runtime.observed_at.clone();
        let mut gate = UplinkGate::new(
            &self.config.agent_id,
            &observed_at,
            &self.config.input_id,
            &self.config.node_name,
            self.config.origin.clone(),
        );
        let mut batch = FamilyBatch::new();
        // 迁移不上任何文件的旧块：没有文件可等，按到期封口直接交出去。
        let orphan = records_from_pending(
            self.config.multiline_mode,
            &mut gate,
            &self.config.drop_if_contains,
            orphan_pending,
            next_seq,
        );
        batch.records.extend(orphan.records);
        batch.dropped_noise += orphan.dropped_noise;
        // 「首次扫描」由 `first_scan_at`（持久化）表达：首扫存量的位置（tail/head）按
        // `mtime × first_scan_at` 逐个判定，不再依赖「第几轮被纳入」。
        let target_text = self.config.source_path.display().to_string();
        let is_family = has_glob(&target_text) || self.config.source_path.is_dir();
        let now_ms = now_ts_ms();
        // 剪枝作用域：legacy 的匹配集是全量；indexed 一轮只覆盖部分目录，
        // **不能**把没扫到的目录下的 checkpoint 当成“不再匹配”。
        let mut prune = FamilyPrune::Skip;
        let selection = if is_family
            && self.config.source_path.is_dir()
            && DiscoveryMode::parse(&self.config.discovery_mode) == DiscoveryMode::Indexed
        {
            if runtime.log_state.first_scan_at.is_none() {
                // 首扫必须用**全量枚举**定水位：第一轮引擎只看得见根目录，
                // 用它算水位会得到 `None`，之后发现的全部历史文件都会被当成“首扫后新出现”
                // 从 0 读（几十 GB 历史被整段回放）。一次 legacy 扫的代价只在首轮付。
                let selection = resolve_family_paths(
                    &self.config.source_path,
                    &self.config.exclude_globs,
                    &self.config.suffixes,
                    &self.config.filters,
                    self.config.max_files.saturating_mul(4).max(1024),
                )
                .await?;
                runtime.log_state.first_scan_at = Some(now_ms);
                runtime.log_state.first_scan_watermark_ms =
                    newest_mtime_ms(&selection.selected).await;
                runtime.log_state.last_scan_ms = Some(now_ms);
                prune = FamilyPrune::All;
                selection
            } else {
                // 增量发现：一轮只 `stat` 到期目录，目录变了才 `readdir`。
                let discovery_config = DiscoveryConfig {
                    root: self.config.source_path.clone(),
                    input_id: self.config.input_id.clone(),
                    exclude_globs: self.config.exclude_globs.clone(),
                    suffixes: self.config.suffixes.clone(),
                    filters: self.config.filters.clone(),
                    state_dir: self.config.state_dir.clone(),
                    slo_ms: self.config.discovery_slo_ms,
                    quiet_interval_ms: self.config.discovery_max_interval_ms,
                    tick_budget_ms: self.config.scan_tick_budget_ms,
                    stat_rate_ceiling: self.config.stat_rate_ceiling,
                    max_selected: self.config.max_files.saturating_mul(4).max(1024),
                };
                let (hot_dirs, warm_dirs) =
                    hot_and_warm_dirs_from_state(&runtime.log_state, now_ms, HOT_DIR_WINDOW_MS);
                let round = DiscoveryEngine::open(&discovery_config, now_ms)
                    .await?
                    .with_hot_dirs(&hot_dirs)
                    .with_warm_dirs(&warm_dirs)
                    .scan_round(now_ms)
                    .await?;
                if round.scanned_any {
                    runtime.log_state.last_scan_ms = Some(now_ms);
                    prune = FamilyPrune::OnlyScanned(round.scanned_dirs);
                }
                round.selection
            }
        } else {
            let should_scan = !is_family
                || runtime.log_state.last_scan_ms.is_none_or(|last| {
                    now_ms.saturating_sub(last) >= self.config.rescan_interval_ms
                });
            if should_scan {
                let selection = resolve_family_paths(
                    &self.config.source_path,
                    &self.config.exclude_globs,
                    &self.config.suffixes,
                    &self.config.filters,
                    // 扫描上限 ≠ 跟踪上限：匹配集要足够全，否则「超过 max_files 的已跟踪文件」
                    // 会被当作“不再匹配”错误清理。
                    self.config.max_files.saturating_mul(4).max(1024),
                )
                .await?;
                // 首扫：落一次「首扫时刻」与「首扫水位」（现存文件里最新的 `mtime`）。
                //
                // 水位用**文件自己的时钟**当基准，而不是墙钟毫秒：Linux 的 `mtime` 由粗粒度
                // 时钟按 tick（常见 1–10ms）刷新，和墙钟有偏差。用墙钟比，首扫之后立刻创建的
                // 文件会看起来比扫描时间还早，被误判成存量 tail 掉（新文件内容整段丢）。
                if runtime.log_state.first_scan_at.is_none() {
                    runtime.log_state.first_scan_at = Some(now_ms);
                    runtime.log_state.first_scan_watermark_ms =
                        newest_mtime_ms(&selection.selected).await;
                }
                // 只在**扫描成功**后推进时钟：扫描失败（目录不可读）时每轮都重试，
                // 否则错误只每 15s 报一次，中间那些 tick 看着「一切正常」。
                runtime.log_state.last_scan_ms = Some(now_ms);
                prune = FamilyPrune::All;
                selection
            } else {
                FamilySelection::none()
            }
        };
        // 自观测：至多每分钟一行，作为改造前后的对比基线。
        //
        // **无条件调用**：indexed 模式下稳定目录只 `stat` 不 `readdir`，`prune` 会是
        // `Skip`；如果跟着它走，一棵“稳定但在动”的树反而再也看不到这条指标。
        super::discovery::metrics::maybe_log(now_ms);
        let first_scan_at = runtime.log_state.first_scan_at;
        let first_scan_watermark_ms = runtime.log_state.first_scan_watermark_ms;
        let matched = &selection.selected;
        let deselected = &selection.deselected;
        // 选择层的自观测（只在真扫了的那一轮取值）：被 filters 剔了多少、
        // 其中多少是因为容器身份读不到而作的判定。
        batch.selection_filtered = selection.filtered;
        batch.selection_sensitive = selection.sensitive;
        batch.selection_non_text = selection.non_text;
        batch.identity_unknown = selection.identity_unknown;
        let matched_keys: BTreeSet<String> = matched
            .iter()
            .map(|path| path.display().to_string())
            .collect();

        // ---- P4：文件分级 + 工作集容量 -------------------------------------
        //
        // checkpoint 可以留很多（冷文件保留 offset 以便续读），但**这一轮同时读**的
        // 只有工作集那么大。工作集满了就让最冷的让位 —— 绝不因为“历史文件占着名额”
        // 拒绝新文件。
        //
        // P5：分级还决定“这一轮去不去看”。每个已跟踪文件有 `next_stat_at`，没到期就
        // 直接跳过（不占工作集、不 acquire fd）。这是 1.69M 文件下把 CPU 降下来的关键：
        // 真正活跃的只有几百个，其余的是每 10s 才看一眼的冷文件。
        let mut candidates: Vec<Candidate> = Vec::new();
        let mut paths: BTreeMap<String, PathBuf> = BTreeMap::new();
        // 所有已跟踪的 key（含本轮跳过不读的）：防止它们掉进下面“新文件”循环
        // 被当成新文件重新按 startup_position 定位（会丢 checkpoint / 重放）。
        let mut tracked_keys: BTreeSet<String> = BTreeSet::new();
        let mut skipped_not_due = 0usize;
        for entry in &runtime.log_state.files {
            // 策展人本轮刚取消选择的：**这一轮就停**，不再多读一 tick。
            if deselected.contains(&entry.path) {
                continue;
            }
            tracked_keys.insert(entry.path.clone());
            // 年龄口径是“多久没长”，不是“多久没读”：冷文件即使被轮询也不会因此变热。
            // v1 checkpoint 没有 `last_growth_at`，退回 `last_read_at`。
            let age_ms = entry
                .last_growth_at
                .as_deref()
                .or(entry.last_read_at.as_deref())
                .and_then(fileset::parse_rfc3339_ms)
                .map(|last| now_ms.saturating_sub(last));
            let tier = fileset::tier_for_age_ms(age_ms);
            // 有积压（offset 落后 size）或未封口块：必须读，不能当冷数据让位，也不受 `next_stat_at` 约束。
            // 非文本占位不算积压（offset 永远是 0，`last_size` 只是身份签名），否则它会永远
            // 抢工作集名额。
            let backlog = !entry.skip_non_text
                && entry
                    .last_size
                    .is_some_and(|size| entry.checkpoint_offset < size);
            let protected = backlog || entry.pending_multiline.is_some();
            // 没到期：跳过。`None`（v1 checkpoint / 非文本占位）视为立即到期 ——
            // 读一次就会写成带 `next_stat_at` 的 v2 条目。
            let due = protected
                || entry
                    .next_stat_at
                    .as_deref()
                    .and_then(fileset::parse_rfc3339_ms)
                    .is_none_or(|at| at <= now_ms);
            if !due {
                skipped_not_due += 1;
            }
            // 未到期的条目也放进候选：它不占工作集名额，但必须计入
            // checkpointed set 上限（否则 `max_tracked_files` 名存实亡）。
            candidates.push(Candidate {
                key: entry.path.clone(),
                tier,
                protected,
                new_file: false,
                age_ms,
                due,
            });
            if due {
                paths.insert(entry.path.clone(), PathBuf::from(&entry.path));
            }
        }
        if skipped_not_due > 0 {
            // 自观测：冷文件本轮被跳过多少个（分级调度真的在减负）。
            super::discovery::metrics::global().record_deferred(skipped_not_due as u64);
        }
        // 同一个真实文件只能读一次：目录里可能同时有 `link.log` 和它的真实文件
        // （或两条指向同一 inode 的 symlink），它们是同一批字节 ——
        // 各读一遍就是重复上送（不变量 2）。按真实路径去重，已跟踪的那条优先保留。
        let mut taken_real: BTreeSet<String> = runtime
            .log_state
            .files
            .iter()
            .map(|entry| checkpoint_real_path(entry).to_string())
            .collect();
        // 本轮新纳入文件的位置（tail/head）。已跟踪的文件不需要（从 checkpoint 续读）。
        let mut startup_for: BTreeMap<String, StartupPosition> = BTreeMap::new();
        let mut historical_skipped = 0usize;
        let mut new_count = 0usize;
        for path in matched.iter() {
            let key = path.display().to_string();
            // 已跟踪（含本轮没到期而跳过的）：绝不能当新文件重定位。
            if tracked_keys.contains(&key) {
                continue;
            }
            // `max_new_files` 只是每轮节奏：被它挡住的下一轮自然会进来。
            if new_count >= self.config.max_new_files {
                break;
            }
            // 首扫存量按 mtime 过滤（放在 canonicalize 之前：历史文件不必再做 realpath）。
            // 首扫之后新出现的文件无论 mtime 多老都要读（见 `new_file_admission`）。
            let mtime_ms = tokio::fs::metadata(path)
                .await
                .ok()
                .and_then(|meta| meta.modified().ok())
                .and_then(system_time_to_epoch_ms);
            let Some(startup) = new_file_admission(
                self.config.startup_position,
                mtime_ms,
                first_scan_at,
                first_scan_watermark_ms,
                now_ms,
            ) else {
                historical_skipped += 1;
                continue;
            };
            let real = tokio::fs::canonicalize(path)
                .await
                .map(|resolved| resolved.display().to_string())
                .unwrap_or_else(|_| key.clone());
            if !taken_real.insert(real) {
                // 已经有一条在盯这个真实文件（symlink 别名 / 真实文件本身）。
                continue;
            }
            // 新文件一律受保护：工作集满时让冷文件让位，而不是把它挡在门外。
            candidates.push(Candidate {
                key: key.clone(),
                tier: fileset::Tier::Hot,
                protected: true,
                new_file: true,
                age_ms: Some(0),
                due: true,
            });
            paths.insert(key.clone(), path.clone());
            startup_for.insert(key, startup);
            new_count += 1;
        }
        batch.historical_skipped = historical_skipped;

        let admission = fileset::admit(
            candidates,
            self.config.max_files,
            self.config.max_tracked_files,
        );
        // checkpointed set 超上限：丢掉最老的冷条目（目录扫描会重新发现它们）。
        if !admission.drop_tracked.is_empty() {
            let dropped: BTreeSet<&str> =
                admission.drop_tracked.iter().map(String::as_str).collect();
            runtime
                .log_state
                .files
                .retain(|entry| !dropped.contains(entry.path.as_str()));
            for key in &admission.drop_tracked {
                paths.remove(key);
                startup_for.remove(key);
            }
        }
        let refused = admission.refused;
        let working: BTreeMap<String, PathBuf> = admission
            .keep
            .iter()
            .filter_map(|key| paths.get(key).map(|path| (key.clone(), path.clone())))
            .collect();

        if refused > 0 {
            batch.capacity = Some(FamilyCapacity {
                tracked: working.len(),
                max_files: self.config.max_files,
                refused,
            });
        }

        let mut budget = self.config.read_limits;
        for (key, display) in &working {
            if budget.max_lines == 0 || budget.max_bytes == 0 {
                break;
            }
            match self
                .read_one_file(
                    runtime,
                    display,
                    startup_for.get(key).copied(),
                    &mut gate,
                    &mut budget,
                    next_seq,
                    &mut batch,
                    handles,
                )
                .await
            {
                Ok(()) => {}
                // 文件在本轮中途消失（读到一半被删 / 父目录被回收）：本机没有它了，
                // 不是采集故障 —— 没尾巴可读，也没法报“读不了”。摘掉条目继续下一个。
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    self.forget_vanished_file(runtime, display, &mut gate, next_seq, &mut batch);
                }
                // 一个文件读不了不该拖垮整个文件族：跳过后面的文件继续读，
                // 本轮先把读得到的那些交付 / 提交，再把错误报给上层（下一轮重试这个文件）。
                // 否则一个 000 权限的旧文件会让同目录其它文件永远读不动。
                //
                // 面级失败只有一个名额（`get_or_insert`），所以把**具体文件**带上：
                // 否则 detail 只剩 `Permission denied`，现场无从知道是哪个文件。
                Err(err) => {
                    batch.failure.get_or_insert(io::Error::new(
                        err.kind(),
                        format!("{}: {err}", display.display()),
                    ));
                }
            }
        }
        if !matches!(&prune, FamilyPrune::Skip) {
            prune_family_state(
                &mut runtime.log_state,
                &matched_keys,
                deselected,
                &observed_at,
                &prune,
            );
        }
        batch.withheld = gate.withheld();
        Ok(batch)
    }

    #[allow(clippy::too_many_arguments)]
    async fn read_one_file(
        &self,
        runtime: &mut RuntimeState,
        display: &Path,
        startup_override: Option<StartupPosition>,
        gate: &mut UplinkGate<'_>,
        budget: &mut ReadLimits,
        next_seq: &mut u64,
        batch: &mut FamilyBatch,
        handles: &mut LogFileHandles,
    ) -> io::Result<()> {
        let tracked = checkpoint_for_path(&runtime.log_state, display);
        // 已判定为非文本、且文件没变（同 `(device, inode, size)`）：直接跳过 ——
        // 不 `open`、不读首字节、不占 fd。轮转 / 截断 / 被改写才会重新探测。
        if let Some(entry) = tracked.as_ref()
            && entry.skip_non_text
            && still_skippable(display, entry).await
        {
            return Ok(());
        }
        // 观测走持有句柄（只 `stat` 判身份，不 `open`）。
        let current = match handles.acquire(display).await {
            Ok(file) => {
                // 一次读头部同时拿到 identity 与「是否像二进制」：扩展名在发现阶段已挡一层
                // （`.gz` 等），这里按**首字节**兜底 `core` 这类无后缀、或被轮转脚本直接写成
                // gzip 的 `.log`。命中二进制直接跳过：不进账、不占 spool。
                let (current, looks_binary) = match inspect_open_full_async(file).await {
                    Ok(pair) => pair,
                    Err(err) => {
                        // `fstat` / 读头部失败也可能是 fd 级的：摘掉句柄，下批重开。
                        handles.invalidate(display);
                        return Err(err);
                    }
                };
                if looks_binary {
                    log::debug!("log source: skipping non-text file: {}", display.display());
                    // 记住这个判定：下次靠 checkpoint 直接跳过，不再 open / 读首字节。
                    mark_non_text_async(&mut runtime.log_state, display, &current).await;
                    // 判过就不再需要这个句柄：不放着 fd。
                    handles.invalidate(display);
                    return Ok(());
                }
                current
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                if let Some(previous) = tracked.as_ref() {
                    let drained = self
                        .drain_rotated(runtime, previous, gate, budget, next_seq, batch, handles)
                        .await?;
                    // 找不到轮转目标（被删 / 被压缩搬走）：这个文件在本机确实没了。
                    // 手里那条未封口块按到期封口交出去，并**摘掉整条 checkpoint** ——
                    // 只清 pending 不够：条目还带着「有积压 / 有未封口块」的标记，下一轮
                    // 又会进工作集，对着一个已经不存在的路径白读一次；而父目录又一起
                    // 被回收时，那一次读就是一条 `ENOENT`（现场容器日志的红卡）。
                    if !drained {
                        self.forget_vanished_file(runtime, display, gate, next_seq, batch);
                    }
                }
                return Ok(());
            }
            Err(err) => return Err(err),
        };
        let real_path = tokio::fs::canonicalize(display)
            .await
            .map(|path| path.display().to_string())
            .unwrap_or_else(|_| display.display().to_string());
        // 位置在**纳入时**按 `mtime × first_scan_at` 判定（见 `new_file_admission`）：
        // 首扫存量 → 配置值（默认 tail）；首扫之后新出现 → head。
        // 已跟踪的文件用 checkpoint 续读，这个值不参与。
        let startup = startup_override.unwrap_or(self.config.startup_position);
        // `decide_resume` 用 `path` 字符串判定“同一个文件”。symlink 输入下显示路径
        // （`/var/log/containers/...`）与真实路径（`/var/log/pods/...`）不同，必须把比较基准
        // 换成真实路径，否则每一轮都会被误判成“轮转了”。
        let resume_base = tracked
            .as_ref()
            .map(|previous| PathBuf::from(checkpoint_real_path(previous)))
            .unwrap_or_else(|| PathBuf::from(&real_path));
        let previous_for_resume = tracked.as_ref().map(|previous| {
            let mut clone = previous.clone();
            clone.path = checkpoint_real_path(previous).to_string();
            clone
        });
        let resume = {
            // 探针也走持有句柄：每批一次 16 字节的 `read`（不 `open`）。
            let file = handles.acquire(Path::new(&real_path)).await?;
            decide_resume_on_async(
                file,
                &resume_base,
                &current,
                previous_for_resume.as_ref(),
                startup,
            )
            .await
        };
        let mut pending = tracked
            .as_ref()
            .and_then(|entry| entry.pending_multiline.clone());
        if resume.truncated {
            // 截断：旧内容先封口，再从 0 读新内容。
            let admitted = records_from_pending(
                self.config.multiline_mode,
                gate,
                &self.config.drop_if_contains,
                pending.take(),
                next_seq,
            );
            batch.records.extend(admitted.records);
            batch.dropped_noise += admitted.dropped_noise;
            batch.truncated = true;
        }
        if resume.rotated {
            let drained = if let Some(previous) = tracked.as_ref() {
                self.drain_rotated(runtime, previous, gate, budget, next_seq, batch, handles)
                    .await?
            } else {
                false
            };
            // 旧文件找不到（已删 / 已被搬走）：手里那条未封口块按到期封口交出去，
            // 不能因为“轮转了”就跟着丢。同时把旧条目的 checkpoint 摘掉 —— 它的 identity
            // 已经不成立，留着会让新文件以同一个 `path` 再插一条，同一个文件两份
            // checkpoint 会互相打架（`checkpoint_for_path` 只取第一条）。
            if !drained {
                let display_path = display.display().to_string();
                runtime
                    .log_state
                    .files
                    .retain(|entry| entry.path != display_path);
                let admitted = records_from_pending(
                    self.config.multiline_mode,
                    gate,
                    &self.config.drop_if_contains,
                    pending.take(),
                    next_seq,
                );
                batch.records.extend(admitted.records);
                batch.dropped_noise += admitted.dropped_noise;
            }
            // 旧块已随轮转文件 rebind / 封口；当前文件重新开始。
            pending = None;
            batch.rotated = true;
        }
        // 排空旧文件可能已经吃满本轮预算：把当前文件留到下一轮。
        // 但轮转 / 截断时当前文件的起点已经确定是 0，必须把它记下来 —— 否则下一轮它
        // 没有 checkpoint，会被当成「新出现的文件」从 head 读，这中间写入的内容就整段丢了。
        if budget.max_lines == 0 || budget.max_bytes == 0 {
            if resume.rotated || resume.truncated {
                batch.checkpoints.push(FamilyCheckpoint {
                    display_path: display.to_path_buf(),
                    real_path,
                    identity: current,
                    checkpoint_offset: 0,
                    pending_multiline: None,
                    // 起点是 0：没有可比的提交位置，也就没有探针。
                    checkpoint_probe: None,
                });
            }
            return Ok(());
        }

        let limits = ReadLimits {
            max_line_bytes: budget.max_line_bytes,
            max_bytes: budget.max_bytes,
            max_lines: budget.max_lines,
        };
        let (read, checkpoint_probe) =
            read_segment(handles, Path::new(&real_path), resume.start_offset, limits).await?;
        let consumed_lines = read.lines.len();
        let consumed_bytes = read
            .committed_end_offset
            .saturating_sub(resume.start_offset);
        batch.read_lines += consumed_lines;
        batch.truncated_lines += read.truncated_lines;
        let folded = records_from_read(
            gate,
            self.config.multiline_mode,
            &self.config.drop_if_contains,
            &runtime.observed_at,
            display,
            read.lines,
            pending,
            next_seq,
        );
        batch.records.extend(folded.records);
        batch.dropped_noise += folded.dropped_noise;
        batch.headless_lines += folded.headless_lines;
        let mut pending = folded.pending;
        if consumed_lines == 0
            && pending_should_flush(
                self.config.multiline_mode,
                pending.as_ref(),
                &runtime.observed_at,
            )
        {
            let admitted = records_from_pending(
                self.config.multiline_mode,
                gate,
                &self.config.drop_if_contains,
                pending.take(),
                next_seq,
            );
            batch.records.extend(admitted.records);
            batch.dropped_noise += admitted.dropped_noise;
        }
        batch.checkpoint_offset = batch.checkpoint_offset.max(read.committed_end_offset);
        // 只有**真变了**才写 checkpoint：未变化的位置每 15s 已经有一次全量状态写，
        // 每个 tick 再重写一次 512 条（~200KB / 3s）是纯写放大。
        // `real_path` 变了（symlink 重指）也要写，否则排空会用旧真实路径。
        let unchanged = tracked.as_ref().is_some_and(|previous| {
            previous.checkpoint_offset == read.committed_end_offset
                && previous.pending_multiline == pending
                && checkpoint_real_path(previous) == real_path
        });
        // 冷文件到点看了一眼、发现没增长：必须把 `next_stat_at` 往后推，否则它永远
        // “已到期” → 每 tick 都被读一遍，分级调度等于没生效。hot/warm 不推（它们本来就
        // 每 tick 看），也避免了空闲热文件每 tick 重写状态盘。
        let reschedule_cold = unchanged
            && tracked
                .as_ref()
                .is_some_and(|previous| idle_reschedule_due(previous, &runtime.observed_at));
        if !unchanged || reschedule_cold {
            batch.checkpoints.push(FamilyCheckpoint {
                display_path: display.to_path_buf(),
                real_path,
                identity: read.identity,
                checkpoint_offset: read.committed_end_offset,
                pending_multiline: pending,
                checkpoint_probe,
            });
        }
        budget.max_lines = budget.max_lines.saturating_sub(consumed_lines);
        budget.max_bytes = budget.max_bytes.saturating_sub(consumed_bytes as usize);
        Ok(())
    }

    /// 当前路径被换掉（轮转）或已消失：按旧 checkpoint 的 `real_path` 在**真实目录**里
    /// 找到被改名的旧文件，把它剩下的尾巴读完，并把旧块跟着改名。
    ///
    /// 返回「是否真的找到了旧文件」：找不到时调用方要处理手里的未封口块。
    // 与 `read_one_file` 同一取舍：每个参数都是不同来源，拆结构体只会把调用点弄长。
    #[allow(clippy::too_many_arguments)]
    async fn drain_rotated(
        &self,
        runtime: &mut RuntimeState,
        previous: &TrackedFileCheckpoint,
        gate: &mut UplinkGate<'_>,
        budget: &mut ReadLimits,
        next_seq: &mut u64,
        batch: &mut FamilyBatch,
        handles: &mut LogFileHandles,
    ) -> io::Result<bool> {
        let base = PathBuf::from(checkpoint_real_path(previous));
        let Some(rotated_path) = find_rotated_path_async(&base, previous).await? else {
            return Ok(false);
        };
        let mut pending = previous.pending_multiline.clone();
        rebind_pending_source_on_rotate(&mut pending, Path::new(&previous.path), &rotated_path);
        let limits = ReadLimits {
            max_line_bytes: budget.max_line_bytes,
            max_bytes: budget.max_bytes,
            max_lines: budget.max_lines,
        };
        let (read, checkpoint_probe) =
            match read_segment(handles, &rotated_path, previous.checkpoint_offset, limits).await {
                Ok(pair) => pair,
                // 刚找到旧文件、还没读就没（logrotate 压缩/删除、pod 目录被回收）：
                // 没有尾巴可排空，交给调用方按“旧文件不见了”处理。
                Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
                Err(err) => return Err(err),
            };
        // 读完才改 checkpoint 的 path：读失败时条目还留在原位，
        // 调用方才能按**显示路径**把它摘掉（否则它会换个名字变成一个死条目）。
        relocate_checkpoint_path(&mut runtime.log_state, previous, &rotated_path);
        let consumed_lines = read.lines.len();
        let consumed_bytes = read
            .committed_end_offset
            .saturating_sub(previous.checkpoint_offset);
        batch.read_lines += consumed_lines;
        batch.truncated_lines += read.truncated_lines;
        let folded = records_from_read(
            gate,
            self.config.multiline_mode,
            &self.config.drop_if_contains,
            &runtime.observed_at,
            &rotated_path,
            read.lines,
            pending,
            next_seq,
        );
        batch.records.extend(folded.records);
        batch.dropped_noise += folded.dropped_noise;
        batch.headless_lines += folded.headless_lines;
        let mut pending = folded.pending;
        if consumed_lines == 0
            && pending_should_flush(
                self.config.multiline_mode,
                pending.as_ref(),
                &runtime.observed_at,
            )
        {
            let admitted = records_from_pending(
                self.config.multiline_mode,
                gate,
                &self.config.drop_if_contains,
                pending.take(),
                next_seq,
            );
            batch.records.extend(admitted.records);
            batch.dropped_noise += admitted.dropped_noise;
        }
        let rotated_real = tokio::fs::canonicalize(&rotated_path)
            .await
            .map(|path| path.display().to_string())
            .unwrap_or_else(|_| rotated_path.display().to_string());
        batch.checkpoint_offset = batch.checkpoint_offset.max(read.committed_end_offset);
        batch.checkpoints.push(FamilyCheckpoint {
            display_path: rotated_path,
            real_path: rotated_real,
            identity: read.identity,
            checkpoint_offset: read.committed_end_offset,
            pending_multiline: pending,
            checkpoint_probe,
        });
        budget.max_lines = budget.max_lines.saturating_sub(consumed_lines);
        budget.max_bytes = budget.max_bytes.saturating_sub(consumed_bytes as usize);
        Ok(true)
    }

    /// 文件在本机已经不在了：交出手里的未封口块，再摘掉这条 checkpoint。
    ///
    /// 与「读不了」（`EACCES` / I/O 错误）严格区分：那个是**真故障**，要报出来；
    /// 这个是「本机根本没有这个文件」（pod 被回收、轮转文件被压缩删掉、目录被清），
    /// 不算采集故障，更不该把整个文件族拖成失败。
    ///
    /// 必须摘掉整条条目，而不只是清 `pending`：条目只要还带着「有积压 / 有未封口块」
    /// 就会一直进工作集，每轮对着一个不存在的路径白读一次；父目录一起消失时，
    /// 那一读就是一条 `ENOENT`，而 `prune_family_state` 对「有未封口块」的条目永不清理。
    fn forget_vanished_file(
        &self,
        runtime: &mut RuntimeState,
        display: &Path,
        gate: &mut UplinkGate<'_>,
        next_seq: &mut u64,
        batch: &mut FamilyBatch,
    ) {
        let display_path = display.display().to_string();
        let pending = runtime
            .log_state
            .files
            .iter_mut()
            .find(|entry| entry.path == display_path)
            .and_then(|entry| entry.pending_multiline.take());
        // 文件没了，手里那条块再也不可能被写完：按到期封口交出去，不能跟着丢。
        let admitted = records_from_pending(
            self.config.multiline_mode,
            gate,
            &self.config.drop_if_contains,
            pending,
            next_seq,
        );
        batch.records.extend(admitted.records);
        batch.dropped_noise += admitted.dropped_noise;
        runtime
            .log_state
            .files
            .retain(|entry| entry.path != display_path);
    }

    async fn commit_family_state(
        &self,
        runtime: &mut RuntimeState,
        checkpoints: Vec<FamilyCheckpoint>,
        before: &LogCheckpointState,
    ) -> io::Result<()> {
        for checkpoint in checkpoints {
            upsert_checkpoint_async(
                &mut runtime.log_state,
                &checkpoint.display_path,
                &checkpoint.identity,
                CheckpointUpdate {
                    checkpoint_offset: checkpoint.checkpoint_offset,
                    observed_at: &runtime.observed_at,
                    real_path: &checkpoint.real_path,
                    pending_multiline: checkpoint.pending_multiline.as_ref(),
                    rotated_from_path: None,
                    checkpoint_probe: checkpoint.checkpoint_probe,
                    discovery_slo_ms: self.config.discovery_slo_ms,
                },
            )
            .await;
        }
        // 文件族不使用 input 级 pending（每文件一份）。
        runtime.log_state.pending_multiline = None;
        if &runtime.log_state == before {
            // 位置没动、集合也没变：不重写状态盘。
            // （不这么做时，512 个文件的全量状态每 3s 重写一次 = 数 GB/天的写放大。）
            return Ok(());
        }
        runtime.log_state.updated_at = runtime.observed_at.clone();
        log_checkpoints::store_async(&runtime.checkpoint_path, &runtime.log_state).await
    }
}

struct FamilyCheckpoint {
    display_path: PathBuf,
    real_path: String,
    identity: ObservedFileIdentity,
    checkpoint_offset: u64,
    pending_multiline: Option<PendingMultilineState>,
    /// 提交位置前的 16 字节探针：读的时候从同一个句柄取好，提交时不再 open。
    checkpoint_probe: Option<String>,
}

struct FamilyBatch {
    records: Vec<TelemetryRecord>,
    checkpoints: Vec<FamilyCheckpoint>,
    checkpoint_offset: u64,
    truncated_lines: usize,
    /// 本批真正读进来的行数（跨文件累计）。追平循环的进度信号，理由见 [`ProcessOutcome::read_lines`]。
    read_lines: usize,
    /// 本批按 `drop_if_contains` 丢掉的记录数（噪音行，进自观测）。
    dropped_noise: usize,
    /// 本批因“没有头”被丢掉的行数（跨文件累计，进自观测）。
    headless_lines: usize,
    /// 本轮被**配置**剔掉的现存路径数（不含 `exclude_globs`）。
    selection_filtered: usize,
    /// 本轮命中硬黑名单而剔掉的现存路径数。
    selection_sensitive: usize,
    /// 本轮因非文本自动跳过的现存路径数。
    selection_non_text: usize,
    /// 本轮因首扫存量且 >30 天没更新而不采的现存路径数。
    historical_skipped: usize,
    /// 其中因为“取不到容器身份”而作判定的条数（进自观测）。
    identity_unknown: usize,
    rotated: bool,
    truncated: bool,
    withheld: Withheld,
    /// 本轮某个文件读失败（其余文件照常交付 / 提交），由调用方在提交之后抛出。
    failure: Option<io::Error>,
    /// 本轮因 `max_files` 拒绝的新文件（触顶事实）。
    capacity: Option<FamilyCapacity>,
}

impl FamilyBatch {
    fn new() -> Self {
        Self {
            records: Vec::new(),
            checkpoints: Vec::new(),
            checkpoint_offset: 0,
            truncated_lines: 0,
            read_lines: 0,
            dropped_noise: 0,
            headless_lines: 0,
            selection_filtered: 0,
            selection_sensitive: 0,
            selection_non_text: 0,
            historical_skipped: 0,
            identity_unknown: 0,
            rotated: false,
            truncated: false,
            withheld: Withheld::default(),
            failure: None,
            capacity: None,
        }
    }
}

/// 旧状态（单文件 input）的 input 级 pending → 迁移到对应文件的 checkpoint。
///
/// 返回**迁移不了**的那一块（对应的文件条目已不存在）：调用方要把它交出去封口，
/// 而不是让它随着本轮 `commit_family_state` 的 `pending_multiline = None` 无声消失。
fn migrate_input_pending_to_files(state: &mut LogCheckpointState) -> Option<PendingMultilineState> {
    let pending = state.pending_multiline.take()?;
    let target = state
        .files
        .iter_mut()
        .find(|entry| entry.path == pending.source_path);
    match target {
        Some(entry) if entry.pending_multiline.is_none() => {
            entry.pending_multiline = Some(pending);
            None
        }
        Some(_) => Some(pending),
        None => Some(pending),
    }
}

/// 非文本跳过是否仍然成立：文件还是同一份（`(device, inode, size)` 一致）。
/// 路径没了 / 读不了 → `false`，交给常规流程（会走 404 排空 / 重探）。
async fn still_skippable(display: &Path, entry: &TrackedFileCheckpoint) -> bool {
    match path_signature_async(display).await {
        Ok((device, inode, len)) => {
            device == entry.device_id && inode == entry.inode && Some(len) == entry.last_size
        }
        Err(_) => false,
    }
}

/// 冷文件「没变化也要续期」：只有 cool/cold 需要推 `next_stat_at`。
///
/// hot/warm 本来就是每 tick 都看；给它们也推只会把「空闲热文件」变成每 tick 重写状态盘。
fn idle_reschedule_due(previous: &TrackedFileCheckpoint, observed_at: &str) -> bool {
    let Some(now_ms) = fileset::parse_rfc3339_ms(observed_at) else {
        return false;
    };
    let age_ms = previous
        .last_growth_at
        .as_deref()
        .or(previous.last_read_at.as_deref())
        .and_then(fileset::parse_rfc3339_ms)
        .map(|last| now_ms.saturating_sub(last));
    fileset::is_evictable(fileset::tier_for_age_ms(age_ms))
}

/// 一个**未跟踪**文件的纳管位置；`None` = 不采（首扫存量里超过 30 天没更新的历史文件）。
///
/// - `mtime` 晚于**首扫水位**（首扫时现存文件里最新的 `mtime`）→ 首扫之后才出现
///   → 无论 mtime 多老都 `head`（读全过程）；首扫时目录为空（没有水位）→ 都算新文件；
/// - 否则（首扫存量 / 读不到 mtime）→ 超过 30 天不采，否则 `configured`（默认 `tail`）。
///
/// 水位和待判文件的 `mtime` 都来自文件系统自己的时钟，所以不存在“墙钟 vs 粗粒度
/// mtime”的偏差 —— 这是不用 `first_scan_at` 直接比 `mtime` 的原因（见 `collect_family_batch`）。
fn new_file_admission(
    configured: StartupPosition,
    mtime_ms: Option<i64>,
    first_scan_at: Option<i64>,
    first_scan_watermark_ms: Option<i64>,
    now_ms: i64,
) -> Option<StartupPosition> {
    let appeared_after_first_scan = match (first_scan_at, mtime_ms) {
        // 首扫时目录为空（水位缺失）→ 之后出现的都算新文件。
        (Some(_), Some(mtime)) => first_scan_watermark_ms.is_none_or(|watermark| mtime > watermark),
        // 首扫还没完成，或读不到 mtime → 无法判定“新”，按存量走 30 天规则。
        _ => false,
    };
    if appeared_after_first_scan {
        return Some(StartupPosition::Head);
    }
    if let Some(mtime) = mtime_ms
        && now_ms.saturating_sub(mtime) > HISTORICAL_CUTOFF_MS
    {
        return None;
    }
    Some(configured)
}

/// 活跃目录 / 温目录：把「哪些文件还活着」翻译成「哪些目录要多久看一次」。
///
/// 发现层只认目录，所以这里分两层：
/// - **hot**（按 SLO）：下面有正在增长的文件、或有积压、或有未封口块；
/// - **warm**（按 60s）：里面有已跟踪文件，但近期没在长 —— 上一小时的目录就落在
///   这一层，所以**下一个整点文件**最坏晚一分钟被发现，而不是等 30 分钟的静默退避。
fn hot_and_warm_dirs_from_state(
    state: &LogCheckpointState,
    now_ms: i64,
    window_ms: i64,
) -> (BTreeSet<PathBuf>, BTreeSet<PathBuf>) {
    let mut hot = BTreeSet::new();
    let mut warm = BTreeSet::new();
    for entry in &state.files {
        let Some(parent) = Path::new(&entry.path).parent() else {
            continue;
        };
        warm.insert(parent.to_path_buf());
        let backlog = entry
            .last_size
            .is_some_and(|size| size > entry.checkpoint_offset);
        let pending = entry.pending_multiline.is_some();
        let recent = entry
            .last_growth_at
            .as_deref()
            .and_then(fileset::parse_rfc3339_ms)
            .is_some_and(|growth| now_ms.saturating_sub(growth) <= window_ms);
        if backlog || pending || recent {
            hot.insert(parent.to_path_buf());
        }
    }
    (hot, warm)
}

/// 一组现存文件里最新的 `mtime`（epoch ms）；一个都读不到就是 `None`。
///
/// 只在首扫算一次，写成持久化水位：之后 `mtime > 水位` 的文件就是“首扫之后出现”。
/// 用文件自己的时钟（`mtime`）做基准，避开墙钟与粗粒度 `mtime` 时钟的偏差。
async fn newest_mtime_ms(paths: &[PathBuf]) -> Option<i64> {
    let mut newest: Option<i64> = None;
    for path in paths {
        let mtime_ms = tokio::fs::metadata(path)
            .await
            .ok()
            .and_then(|meta| meta.modified().ok())
            .and_then(system_time_to_epoch_ms);
        if let Some(mtime) = mtime_ms {
            newest = Some(newest.map_or(mtime, |current| current.max(mtime)));
        }
    }
    newest
}

/// `SystemTime` → epoch 毫秒；1970 之前 / 溢出一律 `None`。
fn system_time_to_epoch_ms(time: std::time::SystemTime) -> Option<i64> {
    time.duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_millis()).ok())
}

/// 剪枝作用域。
///
/// legacy 一轮列出**全部**匹配文件，所以“没出现在匹配集里”就等于“不采了”；
/// indexed 一轮只覆盖部分目录，必须把「没扫到」与「真的没了」区分开。
enum FamilyPrune {
    /// legacy：本轮匹配集是全量。
    All,
    /// indexed：只清理「本轮真正 `readdir` 过的目录」下的条目。
    OnlyScanned(BTreeSet<String>),
    /// 本轮没扫描：不动任何 checkpoint。
    Skip,
}

/// 清理不再匹配、且已经读完的 checkpoint；未读完的保留 7 天（可能还在等轮转排空）。
fn prune_family_state(
    state: &mut LogCheckpointState,
    matched: &BTreeSet<String>,
    deselected: &BTreeSet<String>,
    observed_at: &str,
    prune: &FamilyPrune,
) {
    state.files.retain(|entry| {
        if matched.contains(&entry.path) {
            return true;
        }
        // **策展人取消选择**（filters / exclude_globs / target 改了）：立刻停，不排空。
        //
        // 容器日志是持续增长的：靠“排空到 EOF”永远排不完，现场表现就是
        // 「把 namespace 从 filters 里去掉后，那条流还在往里进」。
        // 轮转 / 删除后的旧名字根本不在枚举结果里（不在 deselected 中），
        // 所以它们仍走下面的排空逻辑，W1 的行为不变。
        if deselected.contains(&entry.path) {
            return false;
        }
        match prune {
            FamilyPrune::Skip => return true,
            FamilyPrune::All => {}
            FamilyPrune::OnlyScanned(scanned) => {
                // 只处理“所在目录本轮确实被我扫过”的条目；
                // 没扫到的目录里留着 95% 的历史文件，绝不能当成“不再匹配”。
                let parent = Path::new(&entry.path)
                    .parent()
                    .map(|parent| parent.display().to_string());
                if !parent.is_some_and(|parent| scanned.contains(&parent)) {
                    return true;
                }
            }
        }
        // 还有未封口块：它在等空闲封口，不能现在丢。
        if entry.pending_multiline.is_some() {
            return true;
        }
        let fully_read = entry
            .last_size
            .is_some_and(|size| entry.checkpoint_offset >= size);
        if fully_read {
            // rename 轮转后写入者已跟到新文件；旧文件读完即可释放。
            return false;
        }
        !checkpoint_is_stale(entry, observed_at)
    });
}

fn checkpoint_is_stale(entry: &TrackedFileCheckpoint, observed_at: &str) -> bool {
    let Some(last) = entry.last_commit_point_at.as_deref() else {
        return true;
    };
    let Ok(last) =
        time::OffsetDateTime::parse(last, &time::format_description::well_known::Rfc3339)
    else {
        return false;
    };
    let Ok(now) =
        time::OffsetDateTime::parse(observed_at, &time::format_description::well_known::Rfc3339)
    else {
        return false;
    };
    now - last >= time::Duration::days(7)
}

#[cfg(test)]
fn block_on_io<T>(future: impl std::future::Future<Output = io::Result<T>>) -> io::Result<T> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(future)
}

#[cfg(test)]
#[path = "tests/mod.rs"]
mod tests;

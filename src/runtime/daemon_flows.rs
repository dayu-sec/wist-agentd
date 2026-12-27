//! 主机流记录（` FLOW: ` 帧）的 daemon 接线：授权 → 能力探测 → 采集器启停 → 窗口上送。
//!
//! 设计见 `docs/design/host-ebpf-flow-collection.md`。这一层只做**编排**，三条边界：
//! 1. 采不采由**工作授权**决定（`AppliedWorkGrant::flow_grants` / `interface_flow_grants`）：
//!    撤授权就卸掉 tc filter，不留常驻采集；两个授权面折成「按网卡」的采集计划
//!    （[`plan_captures`]），同一个 `ifindex` 只 attach 一次；
//! 2. 能不能采由**本机事实**决定（`flows::probe` / `Collector::start` / 网卡选择）：
//!    采不了必须进采集状态（[`FlowReport::failures`]），**不静默** —— 那正是设计 §11 要防的
//!    「授权了、没数据、也不报错」；
//! 3. 记录的构造只有一处（`record::record_from_window`），这里只填上下文：
//!    `host_id`/`host_name` 与 `OBSFACT` 同源（事实摘要），云侧身份一律不碰。

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io;
use std::path::Path;
use std::time::{Duration, Instant};

use wist_contracts::host_flow::HostFlowV2Record;
use wist_contracts::internal_flow::InternalFlowRecord;
use wist_contracts::local_work::collection_reason_kind;
use wist_contracts::telemetry_record::DataFrame;
use wist_contracts::work::WatchFlowTarget;
use wist_shared::time::{now_rfc3339, now_ts_ms};

use crate::config::agent_config::FlowsSection;
use crate::control::work::{AppliedWorkGrant, UnitOriginMeta};
use crate::state_store::flows as flows_state;
use crate::state_store::log_seq_state;
use crate::state_store::sysmon_flow as sysmon_flow_state;
use crate::telemetry::flows::iface::{
    IfaceSnapshot, is_flow_addr, select_internal_ifaces, select_observed, select_target,
};
use crate::telemetry::flows::internal::{
    self, INTERNAL_PLANE_BIT, InternalPartialReason, InternalRule, MAX_INTERNAL_RULES,
    MAX_RESIDENT_INTERNAL_RULES, MAX_TEMP_WATCH_RULES,
};
use crate::telemetry::flows::origin::{
    InitiatorEvidence, classify_traffic_role, resolve_v2_origin,
};
use crate::telemetry::flows::record::{
    Direction, FlowKey, MAX_FLOWS_PER_FLUSH, PartialReason, WINDOW_SECONDS, WindowCtx, bucket_at,
    is_flushable, record_from_window, window_of_bucket,
};
use crate::telemetry::flows::scope::FlowScope;
use crate::telemetry::flows::support::{FlowSupport, Unavailable};
use crate::telemetry::flows::{self, CaptureIface, Collector, FlowPlane, WatchedIface};
use crate::telemetry::metrics::self_obs;
use crate::telemetry::warp_parse::{FlowFrameWrite, TelemetryRecordSink};

/// 采集器起不来之后的重试间隔。
///
/// 3s 一拍重试没有意义（权限没补上之前必然失败，只会把日志刷满），但**永不重试**也不行：
/// 现场补上 CAP 或清掉冲突的 qdisc 之后就应当自愈，而不是等有人重启 agent。
const START_RETRY: Duration = Duration::from_secs(60);

/// 网卡集合的复查间隔。热插拔 / ifindex 复用只在这个节奏上被发现。
const IFACE_RECHECK: Duration = Duration::from_secs(30);

/// 墙钟与单调时钟的偏差超过这个值就当成**跳变**（NTP 步进 / 手改时间）。
///
/// 取半个窗口：慢速纠偏（每分钟几十毫秒）碰不到它，而真正的跳变至少差一个整分。
/// 注意基准必须是**单调秒**而不是窗口桶 —— 桶是 60s 量化，用它外推会自带 0~60s 误差，
/// 每跨一次桶边界都会误报一次跳变。
const CLOCK_JUMP_SECS: i64 = (WINDOW_SECONDS / 2) as i64;

/// 运行态快照（`state/flows/status.json`）的落盘节流。
///
/// 稳态每 3s 一拍，每拍都写盘等于白付 fsync；但失败面变化必须**立刻**可见 ——
/// 所以「到期」或「签名变了」任一成立就写。
const STATUS_INTERVAL: Duration = Duration::from_secs(30);

/// 一条被**人为截断**的窗口：从哪个桶、哪个墙钟秒开始，以及为什么。
#[derive(Debug, Clone, Copy)]
struct WindowCut {
    bucket: u64,
    from_secs: u64,
    reason: PartialReason,
}

/// 待发队列的边界（来自本机配置 `[telemetry.flows]`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct FlowUplinkLimits {
    pub(super) max_bytes: usize,
    pub(super) max_records: usize,
    pub(super) max_age: Duration,
}

impl From<&FlowsSection> for FlowUplinkLimits {
    fn from(section: &FlowsSection) -> Self {
        Self {
            // `usize` 在 32 位目标上只有 4 GiB：饱和而不是回绕（否则上限会变成「几乎不攒」）。
            max_bytes: usize::try_from(section.uplink_max_bytes).unwrap_or(usize::MAX),
            max_records: usize::try_from(section.uplink_max_records).unwrap_or(usize::MAX),
            max_age: Duration::from_secs(section.uplink_max_age_secs),
        }
    }
}

/// 一帧**已取号、已序列化**的流记录，在待发队列里等上送。
///
/// 存最终字节而不存 `HostFlowRecord`：重发必须是**同一个帧** —— 重新取号会让下游
/// 把它当成第二条流（`(agent, seq)` 是去重键），重新算 `observed_at` 会把窗口时间搞错。
struct PendingFrame {
    envelope: DataFrame,
    body: Vec<u8>,
    /// 入队时刻（单调时钟）：存活时间按它算。
    enqueued_at: Instant,
    /// 这一帧在队列里占的字节数（正文 + 信封粗估，见 [`FRAME_ENVELOPE_BYTES`]）。
    bytes: usize,
    /// 已经失败过几次写出。> 0 表示最终送达时算「重发救回」（否则是首发送达）。
    failed_attempts: u32,
    /// Sysmon 记录的游标归属 `(run_id, event_record_id)`：只有这一帧真的写出去之后，
    /// 才允许把该单元的 `EventRecordID` 游标高水位推进到它（至少一次）。
    sysmon_cursor: Option<(String, u64)>,
}

/// 一拍最多重发多少帧（与 `MAX_FLOWS_PER_FLUSH` 同量级）。
///
/// 不设上限时，一次长时间断链恢复会让**一拍**顺序写几万帧，把主循环（心跳 / 命令认领 /
/// 日志采集）钉住几秒。剩下的留到下一拍 —— 队列不会因此丢数据，只是发得慢一点。
const MAX_RETRY_FRAMES_PER_TICK: usize = 4_096;

/// 一帧的信封与分帧前缀的粗估开销（`agent` / `observed_at` / `seq` / `FLOW:` 标记 / 换行）。
///
/// 只用于队列上限判定，不需要精确到字节；宁可估大（早一点丢最旧），不要估小（把内存上限突破）。
const FRAME_ENVELOPE_BYTES: usize = 128;

/// 拿旧锚点外推「与锚点相隔 `elapsed` 秒的那一刻，墙钟应该是几点」。饱和运算：
/// 单调时钟倒退（读数异常）不会 panic。
fn extrapolate(anchor_wall: u64, anchor_mono: u64, now_mono: u64) -> u64 {
    anchor_wall.saturating_add(now_mono.saturating_sub(anchor_mono))
}

/// 一条流采集失败（`kind` 已映射到 `collection-status.md` 的原因闭集）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct FlowFailure {
    /// `collection_reason_kind::*` 中的一项；采集健康据此决定严重度。
    pub(super) kind: &'static str,
    pub(super) subject: String,
    pub(super) detail: String,
    /// 这条失败属于哪个面。`None` = **两个面共有**：
    /// 物理失败（qdisc / verifier / 权限 / 内核 / 输出载体）与上送失败都不属于某个面。
    pub(super) plane: Option<FlowPlane>,
}

impl FlowFailure {
    /// 面无关的失败（物理失败 / 上送失败）→ 两个面都要看到。
    fn shared(kind: &'static str, subject: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            kind,
            subject: subject.into(),
            detail: detail.into(),
            plane: None,
        }
    }

    /// 只影响一个面的失败（指定的网卡不存在、那个面自己丢记录…）。
    fn capture(
        plane: FlowPlane,
        kind: &'static str,
        subject: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            kind,
            subject: subject.into(),
            detail: detail.into(),
            plane: Some(plane),
        }
    }

    fn from_unavailable(reason: &Unavailable) -> Self {
        Self::shared(reason.reason_kind(), reason.subject(), reason.detail())
    }

    fn from_unavailable_for(plane: FlowPlane, reason: &Unavailable) -> Self {
        Self::capture(
            plane,
            reason.reason_kind(),
            reason.subject(),
            reason.detail(),
        )
    }
}

/// 一个面本拍的证据（采集侧）。
///
/// 上送相关的计数**不分面**：待发队列是 agent 级的（两种 schema 混在同一条 TCP 上），
/// 按面拆开只能是估算。
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(super) struct PlaneFlowStats {
    pub(super) collecting: bool,
    pub(super) flushed: usize,
    pub(super) truncated_windows: usize,
    pub(super) flush_capped: bool,
    pub(super) lost_records: usize,
    pub(super) late_dropped: u64,
    pub(super) filtered: u64,
    pub(super) kernel_dropped_packets: u64,
}

/// 一拍流采集的结论（进采集健康 + 日志）。
#[derive(Debug, Default)]
pub(super) struct FlowReport {
    /// 本拍采集器是否在跑。
    pub(super) collecting: bool,
    /// 本拍 flush 出的窗口记录数（上送前；取号失败的也在里面，由 `unretryable_dropped` 对冲）。
    pub(super) flushed: usize,
    /// 本拍真的交出去的数量（直发 + 从队列里重发成功；上送失败时小于 `flushed`）。
    pub(super) delivered: usize,
    /// 本拍 `delivered` 里有多少是**重发**救回来的（之前至少失败过一次；只用于观测）。
    pub(super) retried: usize,
    /// 本拍**最终丢弃**的记录数 = `overflow` + `expired` + `unretryable`。
    pub(super) uplink_dropped_records: usize,
    /// 本拍因待发队列达上限而丢掉**最旧**记录的条数。
    pub(super) overflow_dropped: usize,
    /// 本拍因超过存活时间（或主动放弃）丢弃的条数。
    pub(super) expired_dropped: usize,
    /// 本拍因无法安全重发（写了一半 / 编不出帧）丢弃的条数。
    pub(super) unretryable_dropped: usize,
    /// 拍末待发队列深度。
    pub(super) pending_records: usize,
    /// 拍末待发队列字节数。
    pub(super) pending_bytes: usize,
    /// 拍末队列里最老一帧的年龄（秒）。
    pub(super) pending_oldest_age_secs: u64,
    /// 本拍内核侧丢弃的包数（BPF `drops` 增量：噪声地址 / 不支持协议 / 聚合表更新失败）。
    pub(super) kernel_dropped_packets: u64,
    /// 本拍有多少条记录带着 `truncated`（状态级的软问题）。
    pub(super) truncated_windows: usize,
    /// 本拍因为**批量上限**没取完（剩下的留在表里，下一拍继续）。
    pub(super) flush_capped: bool,
    /// 本拍因观测上下文丢失（网卡在窗口结束前消失）而丢掉的记录数。
    pub(super) lost_records: usize,
    /// 本拍累计的迟到丢弃：可见，但**不补发**（补发会破坏幂等键）。
    pub(super) late_dropped: u64,
    /// 本拍被采集范围（见 [`FlowScope`]）过滤掉的包数增量。
    pub(super) filtered: u64,
    /// 硬失败：采不了 / 发不出去。一条一条进采集状态。
    pub(super) failures: Vec<FlowFailure>,
    /// 面级证据（索引 = [`FlowPlane::index`]）：采集状态按面折叠。
    /// 上面的汇总量照旧（总览与既有测试都用它），这里只多一份**按面**的。
    pub(super) planes: [PlaneFlowStats; 2],
    /// Sysmon 网络连接面（Windows）的独立证据：不与 eBPF 的两个 `FlowPlane` 混用。
    pub(super) sysmon: SysmonFlowStats,
}

/// Sysmon 网络连接面的一拍证据。
///
/// 游标 / 通道失败不混进 `FlowReport::failures`：那里是 eBPF 面与共享上送失败，
/// 采集健康按 `plane` 折叠；Sysmon 是独立面，单独一份失败列表才能各报各的。
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(super) struct SysmonFlowStats {
    /// 本拍 Sysmon 通道读成功（通道可读 = 这条采集面在跑，即便没有新事件）。
    pub(super) collecting: bool,
    /// 本拍从通道读到的事件数（含被过滤的非 ID3 / 映射失败的）。
    pub(super) events: usize,
    /// 本拍映射成功并交给上送队列的记录数。
    pub(super) records: usize,
    /// Sysmon 专属失败（通道 / 权限 / 游标 / 非 Windows）。
    pub(super) failures: Vec<FlowFailure>,
}

/// 本拍填记录所需的上下文（本机事实；`host_*` 与 `OBSFACT` 同源）。
pub(super) struct FlowHostContext<'a> {
    /// `agent_id`：既是帧信封的 `agent`，也是 `collector_instance_id` 的来源 ——
    /// 一台主机只有一个采集实例，agent 身份本身就是重启不变的稳定标识。
    pub agent_id: &'a str,
    /// 事实摘要的 `host.id`；空（事实还没产出）时退回 `agent_id`。
    pub host_id: &'a str,
    pub host_name: Option<&'a str>,
}

/// 一次限时流量观测（调查题目 `flow-watch`）的采集会话。
///
/// 与常驻工作授权分开：`temp_watch` 只活在内存里，到期即移除（重启不恢复成无限采集）；
/// 规则并入 WatchFlow 采集计划，但记录仍带自己的 `rule_id`（与调查命令 id 对应）。
struct TempWatchFlow {
    command_id: String,
    rule_id: String,
    rule: WatchFlowTarget,
    /// 是否真的启动过采集（用于报告里区分「授权了」与「采到了」）。
    capture_started: bool,
    expires_at: Instant,
}

/// 到期被移除的观测会话摘要（主循环据此生成结束报告）。
pub(super) struct ExpiredTempWatch {
    pub(super) command_id: String,
    pub(super) rule_id: String,
    pub(super) capture_started: bool,
}

/// 跨 tick 的流采集运行态。
pub(super) struct FlowRuntime {
    /// `auto` 选出的网卡进哪个面（生产恒为 [`FlowScope::Internet`]）。
    /// 平台显式指定的网卡（`InterfaceFlow`）总是进全流量面，不受它影响。
    scope: FlowScope,
    collector: Option<Collector>,
    /// 最近一次起不来的原因：冷却期内不重试，但**每拍照报** —— 只报第一拍等于事后看不见。
    unavailable: Option<Unavailable>,
    last_start_attempt: Option<Instant>,
    last_iface_check: Option<Instant>,
    /// 正在观测的网卡（`(ifindex, name, planes)`，升序）：集合或面变了就要切窗重挂。
    watched: Vec<(u32, String, u32)>,
    /// 指定了但当前不存在的网卡（`InterfaceFlow`）。
    ///
    /// 存在运行时里而不是“启动那一拍报一次”：采集器一旦跑起来，后续每拍
    /// `start_if_needed` 都直接返回 —— 只报一次就再也看不见了，而那个面其实一直没采。
    missing_ifaces: Vec<String>,
    /// 内网关注规则指定了但当前不存在的网卡（同样每拍上报，不影响其它网卡）。
    internal_missing_ifaces: Vec<String>,
    /// 有一窗被**人为截断**（采集器启动 / 墙钟跳变）：那个窗口的 `window_seconds` 不足 60。
    /// `None` = 没有待处理的截断。
    cut: Option<WindowCut>,
    /// 上一拍的 `(墙钟秒, 单调秒)`：用来发现墙钟跳变（见 [`FlowRuntime::clock_jump`]）。
    /// 单调侧必须是**秒**，不能是窗口桶 —— 桶的 60s 量化会让每跨一次桶边界都误报跳变。
    anchor: Option<(u64, u64)>,
    /// 自观测计数器（累计到这次运行结束）。
    counters: flows_state::FlowCounters,
    /// 同一批计数的**采集侧**部分，按面（索引 = `FlowPlane::index()`）。
    counters_by_plane: [flows_state::PlaneFlowCounters; 2],
    /// 上送失败后等重发的帧（FIFO：最老的先走；满了丢最旧）。
    ///
    /// 为什么不用日志那套 256 MiB 盘上 spool：日志 spool 满了会 `pause` 读源，
    /// 而 flow 停采会让 BPF 的 LRU 聚合表被新流量挤爆（内核侧静默丢流），反而更糟。
    /// 流记录可以接受「有界地丢最旧 + 明账」，不能接受「停下来」。
    pending: VecDeque<PendingFrame>,
    /// `pending` 的字节数（与队列同步维护，避免每拍 O(n) 求和）。
    pending_bytes: usize,
    /// Sysmon 读者的内存读位置（`run_id` → 已从通道取到的最大 EventRecordID）。
    ///
    /// 与已交付游标分开：先取到（内存前进），真正写出去了才落盘（见
    /// [`Self::sysmon_delivered_cursors`]）。进程崩溃后内存丢失，从磁盘的已交付游标重读
    /// → 至少一次，不静默丢事件。
    sysmon_read_cursors: BTreeMap<String, u64>,
    /// 本拍已经交付、待落盘的 Sysmon 游标推进（`run_id` → 最大已交付 EventRecordID）。
    sysmon_delivered_cursors: BTreeMap<String, u64>,
    /// 队列边界（本机配置）。
    uplink: FlowUplinkLimits,
    /// 本拍已经用掉多少重发配额（每拍清零）。
    ///
    /// 为什么是字段而不是局部变量：一拍里 `drain_pending` 会被调用两次
    /// （先补发旧队列、再发新采的），局部计数会让上限变成 2 倍。
    retry_budget_used: usize,
    /// 本拍上送已经失败过：后面的写尝试直接跳过。
    ///
    /// sink 失败后会自己进退避，同一拍里再试只是白拿一个 `in backoff` 错误，
    /// 还会把「写失败」的计数与失败原因多记一遍。
    uplink_blocked: bool,
    /// 上次写状态快照的时刻 / 签名（节流用）。
    last_status_at: Option<Instant>,
    last_status_sig: Option<String>,
    /// 运行内核版本（`partial`/排障时进记录）。
    kernel: String,
    /// 上一拍的本机身份（`host_id`/`host_name` 来自事实摘要）。
    /// 停机时没有外部上下文可用，靠这份快照把在途窗口发出去。
    host: Option<HostFacts>,
    /// 当前内网关注规则（与采集器 BPF 表里的 `rule_idx` 一一对应）。
    internal_rules: Vec<InternalRule>,
    /// file 输出只提醒一次（每 3s 一行会把日志刷满）。
    warned_file_output: bool,
    /// 限时观测会话（调查 `flow-watch`）：与常驻授权并列但只活到 `expires_at`。
    temp_watch: Vec<TempWatchFlow>,
    /// 每条临时规则已上送的内网会话记录数（按 rule_id 累计；结束时取走写进报告）。
    watch_record_counts: BTreeMap<String, u64>,
    /// 已到期临时规则的 `rule_id`：下一次 flush 给这些规则的会话标 `partial_reason=expired`，
    /// 与宿主常驻 WatchFlow 的 `paused` / `interface_changed` 区分开。
    expired_watch_rules: BTreeSet<String>,
}

/// 本机身份快照（与 `OBSFACT` 同源）。
#[derive(Debug, Clone)]
struct HostFacts {
    agent_id: String,
    host_id: String,
    host_name: Option<String>,
}

impl FlowRuntime {
    pub(super) fn new(scope: FlowScope, uplink: FlowUplinkLimits) -> Self {
        Self {
            scope,
            collector: None,
            unavailable: None,
            last_start_attempt: None,
            last_iface_check: None,
            watched: Vec::new(),
            missing_ifaces: Vec::new(),
            internal_missing_ifaces: Vec::new(),
            cut: None,
            anchor: None,
            counters: flows_state::FlowCounters::default(),
            counters_by_plane: [
                flows_state::PlaneFlowCounters::default(),
                flows_state::PlaneFlowCounters::default(),
            ],
            pending: VecDeque::new(),
            pending_bytes: 0,
            sysmon_read_cursors: BTreeMap::new(),
            sysmon_delivered_cursors: BTreeMap::new(),
            uplink,
            retry_budget_used: 0,
            uplink_blocked: false,
            last_status_at: None,
            last_status_sig: None,
            kernel: "unknown".to_string(),
            host: None,
            internal_rules: Vec::new(),
            warned_file_output: false,
            temp_watch: Vec::new(),
            watch_record_counts: BTreeMap::new(),
            expired_watch_rules: BTreeSet::new(),
        }
    }

    /// 登记一次限时观测会话（同 `command_id` 幂等）。
    pub(super) fn start_temp_watch(
        &mut self,
        command_id: String,
        rule_id: String,
        rule: WatchFlowTarget,
        duration: Duration,
    ) -> Result<(), String> {
        if self
            .temp_watch
            .iter()
            .any(|item| item.command_id == command_id)
        {
            return Ok(());
        }
        if self.temp_watch.len() >= MAX_TEMP_WATCH_RULES as usize {
            return Err(format!(
                "限时观测规则已达预留上限 {MAX_TEMP_WATCH_RULES}（总上限 {MAX_INTERNAL_RULES}），无法再启动"
            ));
        }
        let now = Instant::now();
        self.temp_watch.push(TempWatchFlow {
            command_id,
            rule_id,
            rule,
            capture_started: false,
            expires_at: now + duration,
        });
        // 新规则立即进入下一拍采集计划（别被 `capture_plan_changed` 的 30s 节流拖住）。
        self.last_iface_check = None;
        Ok(())
    }

    /// 某个限时观测是否还在跑（网关每 3s 重发命令时据此回 `accepted`）。
    #[cfg(test)]
    pub(super) fn temp_watch_remaining(&self, command_id: &str) -> Option<Duration> {
        self.temp_watch
            .iter()
            .find(|item| item.command_id == command_id)
            .map(|item| item.expires_at.saturating_duration_since(Instant::now()))
    }

    /// 移除已到期的观测会话，返回摘要；下一拍采集计划不再包含它们（自动停采并 flush）。
    pub(super) fn expire_temp_watches(&mut self, now: Instant) -> Vec<ExpiredTempWatch> {
        let mut expired = Vec::new();
        self.temp_watch.retain(|item| {
            if item.expires_at <= now {
                self.expired_watch_rules.insert(item.rule_id.clone());
                expired.push(ExpiredTempWatch {
                    command_id: item.command_id.clone(),
                    rule_id: item.rule_id.clone(),
                    capture_started: item.capture_started,
                });
                false
            } else {
                true
            }
        });
        if !expired.is_empty() {
            // 下一拍必须立刻重算采集计划：`capture_plan_changed` 有 30s 检查节流，
            // 不强制这一拍重算就可能到期后仍继续采（且 flush 拖到后面，`expired` 标记已被清掉）。
            self.last_iface_check = None;
        }
        expired
    }

    /// 结束一次到期收尾：清掉“标 expired”的规则标记。
    pub(super) fn clear_expired_watch_marks(&mut self) {
        self.expired_watch_rules.clear();
    }

    /// 取走某条临时规则的会话记录计数（结束时写进报告）。
    pub(super) fn take_temp_watch_records(&mut self, rule_id: &str) -> u64 {
        self.watch_record_counts.remove(rule_id).unwrap_or(0)
    }

    /// 跑一拍：启停采集器、flush 窗口、上送记录。
    ///
    /// **不返回错误**：流采集失败不该让整个 tick 失败（它是补充来源，不是主链路）。
    /// 失败一律进 [`FlowReport::failures`]，由采集状态如实上送。
    pub(super) async fn tick(
        &mut self,
        work: &AppliedWorkGrant,
        host: &FlowHostContext<'_>,
        sink: &mut TelemetryRecordSink,
        next_seq: &mut u64,
        state_dir: &Path,
    ) -> FlowReport {
        let global_seq_path = log_seq_state::path_for(state_dir);
        let mut report = self
            .run_tick(work, host, sink, next_seq, &global_seq_path, state_dir)
            .await;
        // Sysmon 游标只在本拍真正交付出去之后前进；写盘失败留到下一拍重试（至少一次）。
        self.persist_sysmon_cursors(state_dir).await;
        // 「最终丢弃」是三个丢因之和：重发救回的不算丢，还在队列里等发的也不算。
        report.uplink_dropped_records = report
            .overflow_dropped
            .saturating_add(report.expired_dropped)
            .saturating_add(report.unretryable_dropped);
        report.pending_records = self.pending.len();
        report.pending_bytes = self.pending_bytes;
        report.pending_oldest_age_secs = self.pending_oldest_age_secs();
        // 指标只在采集真的在跑时导出：否则冻结的计数器会被 `rate()` 读成 0 带宽。
        flows::traffic::set_collecting(report.collecting);
        // 「丢了多少」进 agent 自观测（`agent_flow_*`）；本机 counters 与它同源同量。
        self_obs::record_flow_kernel_dropped(report.kernel_dropped_packets);
        self_obs::record_flow_uplink_dropped(report.uplink_dropped_records as u64);
        self_obs::record_flow_collected(report.flushed as u64);
        self_obs::record_flow_sent(report.delivered as u64);
        self_obs::record_flow_retried(report.retried as u64);
        self_obs::record_flow_overflow_dropped(report.overflow_dropped as u64);
        self_obs::record_flow_expired_dropped(report.expired_dropped as u64);
        self_obs::record_flow_unretryable_dropped(report.unretryable_dropped as u64);
        self.sync_pending_gauges();
        self.absorb(&report);
        self.persist_status(state_dir, &report).await;
        report
    }

    /// 一拍的实际工作（不含计数与落盘：那两件事对所有退出路径都要做）。
    async fn run_tick(
        &mut self,
        work: &AppliedWorkGrant,
        host: &FlowHostContext<'_>,
        sink: &mut TelemetryRecordSink,
        next_seq: &mut u64,
        global_seq_path: &Path,
        state_dir: &Path,
    ) -> FlowReport {
        let mut report = FlowReport::default();
        // 每拍重置重发配额与「本拍已失败」标记。
        self.retry_budget_used = 0;
        self.uplink_blocked = false;
        // 记住这一拍的本机身份：停机时没有外部上下文，要靠它把在途窗口发出去。
        self.host = Some(HostFacts {
            agent_id: host.agent_id.to_string(),
            host_id: if host.host_id.is_empty() {
                host.agent_id.to_string()
            } else {
                host.host_id.to_string()
            },
            host_name: host.host_name.map(str::to_string),
        });
        let bpf_grants = !work.flow_grants().is_empty()
            || !work.interface_flow_grants().is_empty()
            || !work.watch_flow_grants().is_empty()
            || !self.temp_watch.is_empty();
        let sysmon_grants = !work.sysmon_flow_grants().is_empty();
        if !bpf_grants && !sysmon_grants {
            // 撤授权 / 工作暂停：授权期内采到的在途窗口照发（标 `partial=paused`），再卸 filter。
            self.stop(
                PartialReason::Paused,
                host,
                sink,
                next_seq,
                global_seq_path,
                &mut report,
                Some(work),
            )
            .await;
            // 队列里已经采到的记录不因为撤授权就作废：数据面通常还活着，尽力送出去。
            self.flush_pending(sink, &mut report).await;
            return report;
        }
        if !sink.carries_flow_frames() {
            // 本地 file 输出只承载日志：采了也没处送。不采（省掉整条 BPF 路径），
            // 但**必须让采集面看得见** —— 否则就是「授权了、没数据、也不报错」。
            self.teardown();
            // 队列里那些只能放弃了：没有出口能承载 FLOW 帧，留着只会把内存占住。
            let abandoned = self.abandon_pending();
            report.expired_dropped = report.expired_dropped.saturating_add(abandoned);
            if !self.warned_file_output {
                self.warned_file_output = true;
                log::warn!(
                    "event=HostFlowUplinkUnavailable detail=\"FLOW 帧只能走数据面 tcp 上行；当前输出是本地 file，本机不采集流记录\""
                );
            }
            report.failures.push(FlowFailure {
                kind: collection_reason_kind::TARGET_NOT_READY,
                subject: "flow_output".to_string(),
                detail: "FLOW frames need the data-plane TCP uplink; the current output is a \
                         local file sink, so nothing would be sent"
                    .to_string(),
                plane: None,
            });
            return report;
        }
        self.warned_file_output = false;

        // 先把上一拍没送出去的记录补发掉，再采新窗口：队列是有界的，
        // 拖到下一拍照样得发，先发老的更容易落在下游聚合窗口里。
        self.flush_pending(sink, &mut report).await;

        // 观测计划变了（网卡集合 / 哪个面 / 授权变化）：先把在途窗口切开发出去，再重挂。
        if self.collector.is_some() && self.capture_plan_changed(work) {
            self.counters.interface_changes = self.counters.interface_changes.saturating_add(1);
            log::info!(
                "event=HostFlowPlanChanged detail=\"观测计划变化（网卡集合 / 面 / 授权）：切窗后整体重挂 tc filter\""
            );
            self.stop(
                PartialReason::InterfaceChanged,
                host,
                sink,
                next_seq,
                global_seq_path,
                &mut report,
                Some(work),
            )
            .await;
        }

        if bpf_grants {
            self.start_if_needed(work, &mut report);
        }

        // “指定了但不存在”的网卡**每拍都报**：这一类失败不属于某一次启动，
        // 而是“这个面现在没在采”的持续事实。
        report
            .failures
            .extend(missing_iface_failures(&self.missing_ifaces));
        report.failures.extend(internal_missing_iface_failures(
            &self.internal_missing_ifaces,
        ));
        let resident_count = work.watch_flow_grants().len();
        let temp_count = self.temp_watch.len();
        if resident_count > MAX_RESIDENT_INTERNAL_RULES as usize
            || temp_count > MAX_TEMP_WATCH_RULES as usize
            || resident_count + temp_count > MAX_INTERNAL_RULES as usize
        {
            report.failures.push(FlowFailure::shared(
                collection_reason_kind::UNSUPPORTED,
                "internal_flow",
                format!(
                    "内网关注规则超预算：常驻 {resident_count}/{MAX_RESIDENT_INTERNAL_RULES}，\
                     限时 {temp_count}/{MAX_TEMP_WATCH_RULES}（总上限 {MAX_INTERNAL_RULES}）：\
                     仅前 {MAX_RESIDENT_INTERNAL_RULES} 条常驻与预留 {MAX_TEMP_WATCH_RULES} 条限时生效"
                ),
            ));
        }

        let now_secs = now_secs();
        let now_mono = flows::monotonic_secs();
        // 桶号 = 当前时刻的 UTC 整分序号（BPF 侧的 `window_id` 是同一个坐标系）。
        let now_bucket = bucket_at(now_secs);
        // 墙钟跳变：判据是「单调秒差 + 当前墙钟」，跳了就不能当成正常时间在走。
        if self.collector.is_some()
            && let Some(drift) = self.clock_jump(now_secs, now_mono)
        {
            self.counters.clock_jumps = self.counters.clock_jumps.saturating_add(1);
            log::warn!(
                "event=HostFlowClockJump drift_secs={drift} detail=\"墙钟跳变：本轮按旧时间线把在途窗口发出去并标 partial=clock_changed，之后重新对齐\""
            );
            // 旧时间线的「现在」：表里的桶号是按**跳变前**的墙钟算出来的，截断窗口的
            // `window_seconds` 必须按那一刻算（用新墙钟会虚增/下溢）。
            let old_now = self.extrapolated_wall(now_secs, now_mono);
            self.collect_and_upload_with(
                Some(PartialReason::ClockChanged),
                Some(old_now),
                host,
                sink,
                next_seq,
                global_seq_path,
                &mut report,
                Some(work),
            )
            .await;
            // 新锚点当「窗中启动」：跳变后的这一窗也是截断的。
            self.cut = Some(WindowCut {
                bucket: now_bucket,
                from_secs: now_secs,
                reason: PartialReason::ClockChanged,
            });
        } else if self.collector.is_some() {
            self.collect_and_upload(
                host,
                sink,
                next_seq,
                global_seq_path,
                &mut report,
                Some(work),
            )
            .await;
        }
        // Sysmon 网络连接面（Windows）：与 eBPF 采集器独立，sysmon-only 授权也能跑。
        self.collect_sysmon(
            work,
            host,
            sink,
            next_seq,
            global_seq_path,
            state_dir,
            &mut report,
        )
        .await;
        // 刷新 BPF 侧的墙钟偏移：**必须在 flush 之后** —— 跳变那一拍表里还是旧时间线的桶，
        // 新偏移要等它们发完才生效（否则这批桶会按新墙钟重新对齐一遍）。
        if let Some(collector) = self.collector.as_mut() {
            collector.sync_clock();
        }
        // 锚点每拍都更新（采集器没在跑也更新）：否则停一段再起来会被当成跳变。
        self.anchor = Some((now_secs, now_mono));
        report.collecting = self.collector.is_some();
        // 面级 `collecting` **每拍都写**（不能只在 start 那一刻写）：采集器一旦跑起来，
        // 后续每拍 `start_if_needed` 都直接返回，只在 start 里设会让状态从第二拍起
        // 变成「已授权、未启动」。
        if let Some(collector) = self.collector.as_ref() {
            let running = collector.planes();
            for plane in FlowPlane::ALL {
                if running & plane.bit() != 0 {
                    report.planes[plane.index() as usize].collecting = true;
                }
            }
        }
        report
    }

    /// 墙钟与单调时钟对不上多少秒（`None` = 没跳 / 无法判定）。
    ///
    /// 判据：拿上一拍的 `(墙钟, 单调秒)` 加上两拍之间的**单调秒差**外推出「现在应该是几点」，
    /// 与真实墙钟比。慢速 NTP 纠偏（每分钟几十毫秒）不会触发；只有**跳**（回拨/手改时间）会。
    ///
    /// 单调侧必须用秒而不是窗口桶：桶是 60s 量化，跨桶那一拍会凭空多出 60s 的「预期增量」，
    /// 在每一分钟边界上都误报成跳变（旧实现的 bug：频率高到 100% 的帧都被标 `clock_changed`）。
    fn clock_jump(&self, now_wall: u64, now_mono: u64) -> Option<i64> {
        let (anchor_wall, anchor_mono) = self.anchor?;
        if anchor_mono == 0 || now_mono == 0 {
            // 单调时钟读失败：没基准可比，不妄下结论（与 `monotonic_secs` 的 0 兜底同口径）。
            return None;
        }
        let expected = extrapolate(anchor_wall, anchor_mono, now_mono);
        let drift = now_wall as i64 - expected as i64;
        (drift.abs() >= CLOCK_JUMP_SECS).then_some(drift)
    }

    /// 按**旧锚点**外推的墙钟：跳变那一拍用它当「现在」。
    ///
    /// 表里的桶号是按跳变**前**的墙钟算出来的，所以截断窗口的 `window_seconds` 与
    /// flush 水位都得以那一刻为准（用新墙钟算会虚增或下溢）。
    fn extrapolated_wall(&self, now_wall: u64, now_mono: u64) -> u64 {
        match self.anchor {
            Some((anchor_wall, anchor_mono)) => extrapolate(anchor_wall, anchor_mono, now_mono),
            None => now_wall,
        }
    }

    /// 把本拍的增量并进累计计数器。
    fn absorb(&mut self, report: &FlowReport) {
        let counters = &mut self.counters;
        counters.windows_sent = counters
            .windows_sent
            .saturating_add(report.delivered as u64);
        counters.records_flushed = counters
            .records_flushed
            .saturating_add(report.flushed as u64);
        counters.uplink_retried_records = counters
            .uplink_retried_records
            .saturating_add(report.retried as u64);
        counters.overflow_dropped_records = counters
            .overflow_dropped_records
            .saturating_add(report.overflow_dropped as u64);
        counters.expired_dropped_records = counters
            .expired_dropped_records
            .saturating_add(report.expired_dropped as u64);
        counters.unretryable_dropped_records = counters
            .unretryable_dropped_records
            .saturating_add(report.unretryable_dropped as u64);
        counters.uplink_dropped_records = counters
            .uplink_dropped_records
            .saturating_add(report.uplink_dropped_records as u64);
        // 状态量：直接覆盖，不累加（它们描述「此刻」。）
        counters.records_pending = report.pending_records as u64;
        counters.pending_bytes = report.pending_bytes as u64;
        counters.pending_oldest_age_secs = report.pending_oldest_age_secs;
        counters.kernel_dropped_packets = counters
            .kernel_dropped_packets
            .saturating_add(report.kernel_dropped_packets);
        counters.flush_capped = counters
            .flush_capped
            .saturating_add(u64::from(report.flush_capped));
        counters.late_dropped = counters.late_dropped.saturating_add(report.late_dropped);
        counters.filtered = counters.filtered.saturating_add(report.filtered);
        counters.truncated_windows = counters
            .truncated_windows
            .saturating_add(report.truncated_windows as u64);
        counters.lost_records = counters
            .lost_records
            .saturating_add(report.lost_records as u64);
        // 采集侧计数按面累积（总览仍用上面的 `counters`）。
        for plane in FlowPlane::ALL {
            let idx = plane.index() as usize;
            let stats = &report.planes[idx];
            let slot = &mut self.counters_by_plane[idx];
            slot.records_flushed = slot.records_flushed.saturating_add(stats.flushed as u64);
            slot.truncated_windows = slot
                .truncated_windows
                .saturating_add(stats.truncated_windows as u64);
            slot.late_dropped = slot.late_dropped.saturating_add(stats.late_dropped);
            slot.filtered = slot.filtered.saturating_add(stats.filtered);
            slot.kernel_dropped_packets = slot
                .kernel_dropped_packets
                .saturating_add(stats.kernel_dropped_packets);
            slot.lost_records = slot.lost_records.saturating_add(stats.lost_records as u64);
            slot.flush_capped = slot
                .flush_capped
                .saturating_add(u64::from(stats.flush_capped));
        }
    }

    /// 队列里最老一帧等了多久（秒；空队列 = 0）。
    fn pending_oldest_age_secs(&self) -> u64 {
        self.pending
            .front()
            .map(|frame| frame.enqueued_at.elapsed().as_secs())
            .unwrap_or(0)
    }

    /// 把队列深度/字节/最老年龄刷进自观测（状态量，**0 也要写**）。
    fn sync_pending_gauges(&self) {
        self_obs::set_flow_pending(
            self.pending.len() as u64,
            self.pending_bytes as u64,
            self.pending_oldest_age_secs(),
        );
    }

    /// 把本拍「已交付」的 Sysmon 游标原子落盘；失败的重试留到下一拍（不静默丢）。
    async fn persist_sysmon_cursors(&mut self, state_dir: &Path) {
        if self.sysmon_delivered_cursors.is_empty() {
            return;
        }
        let delivered = std::mem::take(&mut self.sysmon_delivered_cursors);
        for (run_id, record_id) in delivered {
            match sysmon_flow_state::save_async(state_dir, &run_id, record_id).await {
                Ok(()) => {}
                Err(err) => {
                    log::warn!(
                        "event=SysmonFlowCursorPersistFailed run_id={run_id} record_id={record_id} detail=\"{err}\""
                    );
                    let entry = self
                        .sysmon_delivered_cursors
                        .entry(run_id)
                        .or_insert(record_id);
                    *entry = (*entry).max(record_id);
                }
            }
        }
    }

    /// 跑一拍 Sysmon 网络连接面。与 eBPF 采集器独立：只看 `sysmon_flow_grants()`，
    /// 所以只有 Sysmon 授权时也能采集；没有授权时什么也不做。
    #[allow(clippy::too_many_arguments)]
    async fn collect_sysmon(
        &mut self,
        work: &AppliedWorkGrant,
        host: &FlowHostContext<'_>,
        sink: &mut TelemetryRecordSink,
        next_seq: &mut u64,
        global_seq_path: &Path,
        state_dir: &Path,
        report: &mut FlowReport,
    ) {
        let grants = work.sysmon_flow_grants();
        if grants.is_empty() {
            return;
        }
        #[cfg(windows)]
        self.collect_sysmon_windows(
            work,
            &grants,
            host,
            sink,
            next_seq,
            global_seq_path,
            state_dir,
            report,
        )
        .await;
        #[cfg(not(windows))]
        {
            let _ = (work, host, sink, next_seq, global_seq_path, state_dir);
            for _grant in &grants {
                report.sysmon.failures.push(FlowFailure::shared(
                    collection_reason_kind::UNSUPPORTED,
                    "sysmon_flow",
                    "SysmonFlow is only available on Windows (Sysmon event log channel)"
                        .to_string(),
                ));
            }
        }
    }

    /// Windows：逐个单元读 Sysmon 通道 → 映射 → 复用既有 FLOW 帧 / seq / 待发队列。
    ///
    /// 失败只进 `report.sysmon.failures`；共享上送失败走既有 `report.failures`。
    #[cfg(windows)]
    #[allow(clippy::too_many_arguments)]
    async fn collect_sysmon_windows(
        &mut self,
        work: &AppliedWorkGrant,
        grants: &[crate::control::work::WorkSysmonFlowGrant],
        host: &FlowHostContext<'_>,
        sink: &mut TelemetryRecordSink,
        next_seq: &mut u64,
        global_seq_path: &Path,
        state_dir: &Path,
        report: &mut FlowReport,
    ) {
        use crate::telemetry::flows::sysmon::{SysmonFlowCtx, record_from_event};

        let ctx = SysmonFlowCtx {
            collector_instance_id: host.agent_id,
            host_id: if host.host_id.is_empty() {
                host.agent_id
            } else {
                host.host_id
            },
            host_name: host.host_name,
        };
        let origin = work.sysmon_origin();
        let mut frames = Vec::new();
        for grant in grants {
            let after = match self.sysmon_read_cursors.get(&grant.run_id).copied() {
                Some(record_id) => Some(record_id),
                None => match sysmon_flow_state::load_async(state_dir, &grant.run_id).await {
                    Ok(record_id) => {
                        if let Some(record_id) = record_id {
                            self.sysmon_read_cursors
                                .insert(grant.run_id.clone(), record_id);
                        }
                        record_id
                    }
                    Err(err) => {
                        report.sysmon.failures.push(FlowFailure::shared(
                            collection_reason_kind::RUN_FAILED,
                            "sysmon_flow",
                            format!("Sysmon 游标读取失败（{}）：{err}", grant.run_id),
                        ));
                        continue;
                    }
                },
            };
            let batch = match read_sysmon_batch(after) {
                Ok(batch) => batch,
                Err(failure) => {
                    report.sysmon.failures.push(failure);
                    continue;
                }
            };
            report.sysmon.collecting = true;
            if let Some(next) = batch.next {
                self.sysmon_read_cursors.insert(grant.run_id.clone(), next);
            }
            report.sysmon.events = report.sysmon.events.saturating_add(batch.events.len());
            let mut records = Vec::new();
            for event in &batch.events {
                if let Some(record) = record_from_event(event, &ctx) {
                    records.push(record);
                }
            }
            if records.is_empty() {
                continue;
            }
            report.flushed += records.len();
            let origins = vec![origin.clone(); records.len()];
            match encode_flow_frames(
                host.agent_id,
                &records,
                Some(&origins),
                next_seq,
                global_seq_path,
            )
            .await
            {
                Ok(mut encoded) => {
                    report.sysmon.records = report.sysmon.records.saturating_add(records.len());
                    for (frame, record) in encoded.iter_mut().zip(records.iter()) {
                        frame.sysmon_cursor = Some((grant.run_id.clone(), record.event_record_id));
                    }
                    frames.extend(encoded);
                }
                Err(err) => {
                    report.unretryable_dropped =
                        report.unretryable_dropped.saturating_add(records.len());
                    self.counters.uplink_failures = self.counters.uplink_failures.saturating_add(1);
                    log::warn!(
                        "wist-agentd sysmon flow frame encode failed: {err} (records={} dropped)",
                        records.len()
                    );
                    report.sysmon.failures.push(FlowFailure::shared(
                        collection_reason_kind::RUN_FAILED,
                        "sysmon_flow",
                        format!(
                            "Sysmon FLOW 帧生成/取号失败：{err}（本批 {} 条无法重发）",
                            records.len()
                        ),
                    ));
                }
            }
        }
        if frames.is_empty() {
            return;
        }
        let record_count = frames.len();
        self.push_pending(frames, report);
        self.flush_pending(sink, report).await;
        log::info!(
            "event=SysmonFlowUplink records={record_count} delivered={} pending={}",
            report.delivered,
            self.pending.len()
        );
    }

    /// 尽力把待发队列送出去（最老的先走）。
    async fn flush_pending(&mut self, sink: &mut TelemetryRecordSink, report: &mut FlowReport) {
        if sink.carries_flow_frames() {
            self.drain_pending(sink, report).await;
        } else {
            // 没有能承载 FLOW 帧的出口：留着只会占内存，如实计入「过期丢弃」。
            let abandoned = self.abandon_pending();
            report.expired_dropped = report.expired_dropped.saturating_add(abandoned);
        }
    }

    /// 逐帧重发，直到遇到第一个发不出去的就停（后面的拍再试）。
    async fn drain_pending(&mut self, sink: &mut TelemetryRecordSink, report: &mut FlowReport) {
        // 先淘汰过期帧：即使本拍发不出去，年龄也得往前走。
        self.expire_pending(report);
        if self.uplink_blocked {
            return;
        }
        loop {
            if self.retry_budget_used >= MAX_RETRY_FRAMES_PER_TICK {
                log::info!(
                    "event=HostFlowRetryCapped limit={MAX_RETRY_FRAMES_PER_TICK} pending={} detail=\"本拍重发达上限，剩余留到下一拍\"",
                    self.pending.len()
                );
                return;
            }
            let Some(frame) = self.pending.front_mut() else {
                return;
            };
            let outcome = sink.write_flow_measured(&frame.envelope, &frame.body).await;
            match outcome {
                FlowFrameWrite::Complete => {
                    let frame = self.pending.pop_front().expect("just checked");
                    self.pending_bytes = self.pending_bytes.saturating_sub(frame.bytes);
                    self.retry_budget_used += 1;
                    report.delivered += 1;
                    if frame.failed_attempts > 0 {
                        report.retried += 1;
                    }
                    // Sysmon 游标只在帧真正写出去后前进；落盘在 tick 末尾统一做。
                    if let Some((run_id, record_id)) = frame.sysmon_cursor {
                        let entry = self
                            .sysmon_delivered_cursors
                            .entry(run_id)
                            .or_insert(record_id);
                        *entry = (*entry).max(record_id);
                    }
                }
                FlowFrameWrite::NotSent(err) => {
                    // 一个字节都没出去：整帧原样留着，下一拍再试（退避由 sink 自己节流）。
                    if let Some(frame) = self.pending.front_mut() {
                        frame.failed_attempts = frame.failed_attempts.saturating_add(1);
                    }
                    self.uplink_blocked = true;
                    self.note_uplink_failure(report, err, "一个字节都没出去，留在待发队列等重发");
                    return;
                }
                FlowFrameWrite::Partial(err) => {
                    // 线上可能已有半帧：重发会让下游 `COUNT(*)` 重复计数，只能丢这一帧。
                    let frame = self.pending.pop_front().expect("just checked");
                    self.pending_bytes = self.pending_bytes.saturating_sub(frame.bytes);
                    report.unretryable_dropped += 1;
                    self.uplink_blocked = true;
                    self.note_uplink_failure(report, err, "可能已写出半帧，丢弃（重发会重复计数）");
                    // 连接已坏且已进退避：后面的必然也发不出去，下一拍再试。
                    return;
                }
            }
        }
    }

    /// 丢掉已经过了存活时间的帧（FIFO：队头最老，遇到年轻的就停）。
    fn expire_pending(&mut self, report: &mut FlowReport) {
        let max_age = self.uplink.max_age;
        let mut expired = 0usize;
        while let Some(frame) = self.pending.front() {
            if frame.enqueued_at.elapsed() < max_age {
                break;
            }
            let frame = self.pending.pop_front().expect("just checked");
            self.pending_bytes = self.pending_bytes.saturating_sub(frame.bytes);
            expired += 1;
        }
        if expired > 0 {
            // 一次一条会把日志刷满：按拍聚合成一行，但必须留痕（这是真的丢数据）。
            log::warn!(
                "event=HostFlowPendingExpired records={expired} max_age_secs={} pending={} detail=\"待发队列超存活时间，已丢弃（下游回看窗口更短，再发也不会被聚合）\"",
                max_age.as_secs(),
                self.pending.len()
            );
            report.expired_dropped = report.expired_dropped.saturating_add(expired);
        }
    }

    /// 入队。超上限时丢**最旧**的：越新的记录越可能落在下游聚合窗口里。
    fn push_pending(&mut self, frames: Vec<PendingFrame>, report: &mut FlowReport) {
        let mut overflowed = 0usize;
        for frame in frames {
            while self.pending.len() >= self.uplink.max_records
                || self.pending_bytes.saturating_add(frame.bytes) > self.uplink.max_bytes
            {
                let Some(oldest) = self.pending.pop_front() else {
                    break;
                };
                self.pending_bytes = self.pending_bytes.saturating_sub(oldest.bytes);
                overflowed += 1;
            }
            self.pending_bytes = self.pending_bytes.saturating_add(frame.bytes);
            self.pending.push_back(frame);
        }
        if overflowed > 0 {
            log::warn!(
                "event=HostFlowPendingOverflow dropped={overflowed} max_records={} max_bytes={} pending={} detail=\"待发队列达上限，已丢弃最旧的记录\"",
                self.uplink.max_records,
                self.uplink.max_bytes,
                self.pending.len()
            );
            report.overflow_dropped = report.overflow_dropped.saturating_add(overflowed);
        }
    }

    /// 清空队列，返回丢掉的条数（由调用方决定怎么记账）。
    ///
    /// **不在报告路径上自行记账**：`FlowReport` 的归属方（`tick`）会把它并进
    /// counters 与自观测，两边都记就是双计。只有不产出 report 的路径
    /// （`release_for_idle` / `shutdown`）才调 [`Self::record_abandoned`]。
    fn abandon_pending(&mut self) -> usize {
        let dropped = self.pending.len();
        self.pending.clear();
        self.pending_bytes = 0;
        // 队列里的 Sysmon 帧被丢掉了：内存读位置不能再越过磁盘的已交付游标，
        // 否则同一进程恢复上送后会从更后面读、把这些事件永久跳过。清掉内存位置，
        // 下一轮从磁盘游标重读（至少一次）。
        self.sysmon_read_cursors.clear();
        if dropped > 0 {
            log::warn!(
                "event=HostFlowPendingAbandoned records={dropped} detail=\"采集/上送已停，待发队列丢弃\""
            );
        }
        dropped
    }

    /// 记账「主动放弃」（仅用于不产出 `FlowReport` 的路径）。
    fn record_abandoned(&mut self, dropped: usize) {
        // 状态量无论如何归零：队列真的空了，否则 `status.json` 会一直显示「还欠着 N 条」。
        self.counters.records_pending = 0;
        self.counters.pending_bytes = 0;
        self.counters.pending_oldest_age_secs = 0;
        if dropped == 0 {
            return;
        }
        let dropped = dropped as u64;
        self.counters.expired_dropped_records = self
            .counters
            .expired_dropped_records
            .saturating_add(dropped);
        self.counters.uplink_dropped_records =
            self.counters.uplink_dropped_records.saturating_add(dropped);
        self_obs::record_flow_expired_dropped(dropped);
        self_obs::record_flow_uplink_dropped(dropped);
    }

    /// 记一次「写失败」，并让采集面看得见。
    ///
    /// **不计入指标上送失败计数器**：那条序列是 `agent_uplink_metrics_failed_total`，
    /// 页面把它读作「指标帧上送失败」。流量帧失败有自己的 `uplink_failures` 计数，
    /// 两件事不能挤进同一个数字。
    fn note_uplink_failure(&mut self, report: &mut FlowReport, err: io::Error, detail: &str) {
        self.counters.uplink_failures = self.counters.uplink_failures.saturating_add(1);
        log::warn!("wist-agentd flow uplink write failed: {err} ({detail})");
        report.failures.push(FlowFailure {
            kind: collection_reason_kind::RUN_FAILED,
            subject: "uplink".to_string(),
            detail: format!("FLOW 帧上送失败：{err}（{detail}）"),
            plane: None,
        });
    }

    /// 落一份运行态快照（节流）。
    ///
    /// 失败只告警：诊断信息不该反过来影响采集。
    async fn persist_status(&mut self, state_dir: &Path, report: &FlowReport) {
        let signature = status_signature(self.collector.is_some(), report);
        let due = self
            .last_status_at
            .is_none_or(|at| at.elapsed() >= STATUS_INTERVAL);
        if !due && self.last_status_sig.as_deref() == Some(signature.as_str()) {
            return;
        }
        let running = self.collector.as_ref().map(Collector::planes).unwrap_or(0);
        let status = flows_state::FlowStatus {
            schema_version: flows_state::SCHEMA_VERSION.to_string(),
            updated_at: now_rfc3339(),
            collecting: self.collector.is_some(),
            planes: FlowPlane::ALL
                .into_iter()
                .filter(|plane| running & plane.bit() != 0)
                .map(|plane| plane.as_str().to_string())
                .collect(),
            attach_path: flows::attach_path().to_string(),
            kernel: self.kernel.clone(),
            ifaces: self
                .watched
                .iter()
                .map(|(_, name, _)| name.clone())
                .collect(),
            counters: self.counters.clone(),
            counters_by_plane: FlowPlane::ALL
                .into_iter()
                .map(|plane| {
                    (
                        plane.as_str().to_string(),
                        self.counters_by_plane[plane.index() as usize].clone(),
                    )
                })
                .collect(),
            last_error: report
                .failures
                .last()
                .map(|failure| format!("{}: {} {}", failure.kind, failure.subject, failure.detail)),
        };
        match flows_state::store_async(&flows_state::path_for(state_dir), &status).await {
            Ok(()) => {
                self.last_status_at = Some(Instant::now());
                self.last_status_sig = Some(signature);
            }
            Err(err) => log::warn!("event=HostFlowStatusStoreFailed detail=\"{err}\""),
        }
    }

    /// 停采：把**所有**桶（含在途窗口）取出上送并标记截断原因，然后卸掉 filter。
    #[allow(clippy::too_many_arguments)]
    async fn stop(
        &mut self,
        reason: PartialReason,
        host: &FlowHostContext<'_>,
        sink: &mut TelemetryRecordSink,
        next_seq: &mut u64,
        global_seq_path: &Path,
        report: &mut FlowReport,
        work: Option<&AppliedWorkGrant>,
    ) {
        if self.collector.is_none() {
            return;
        }
        self.collect_and_upload_with(
            Some(reason),
            None,
            host,
            sink,
            next_seq,
            global_seq_path,
            report,
            work,
        )
        .await;
        let names: Vec<&str> = self
            .watched
            .iter()
            .map(|(_, name, _)| name.as_str())
            .collect();
        log::info!(
            "event=HostFlowStopped reason={} ifaces={}",
            reason.as_str(),
            names.join(",")
        );
        self.teardown();
    }

    /// 起采集器（带冷却）：探不到能力 / 没网卡 / 挂不上，都如实进 `report`。
    ///
    /// 冷却期内**不重试但每拍照报** —— 只报第一拍等于事后看不见；反之每拍都重试只会
    /// 白烧 CPU（权限没补上之前必然失败）。
    fn start_if_needed(&mut self, work: &AppliedWorkGrant, report: &mut FlowReport) {
        if self.collector.is_some() {
            return;
        }
        if let Some(reason) = self.unavailable.clone() {
            report.failures.push(FlowFailure::from_unavailable(&reason));
            let cooled = self
                .last_start_attempt
                .is_none_or(|at| at.elapsed() >= START_RETRY);
            if !cooled {
                return;
            }
            self.unavailable = None;
        }

        // 三步都可能失败（能力 → 选卡 → 挂载），走同一个出口上报。
        let extra_rules = temp_watch_rules(&self.temp_watch);
        let internal_rules = combined_internal_rules(work, &self.temp_watch);
        let attempt = match flows::probe() {
            FlowSupport::Unavailable(reason) => Err(reason),
            FlowSupport::Available => {
                let snapshot = flows::interfaces();
                let plan = plan_captures_with(self.scope, work, &snapshot, &extra_rules);
                // 先记下“指定了但不存在”的网卡：后面每拍都要报（见 `missing_ifaces` 字段）。
                self.missing_ifaces = plan.missing.clone();
                self.internal_missing_ifaces = plan.internal_missing.clone();
                if plan.captures.is_empty() {
                    Err(Unavailable::NoObservedInterface {
                        detail: format!("{} interfaces present", snapshot.len()),
                    })
                } else {
                    Collector::start(&plan.captures, &internal_rules)
                }
            }
        };

        match attempt {
            Ok(collector) => {
                let now_secs = now_secs();
                // 起采落在 UTC 整分中间 → 这一窗只盖了后半段（标 agent_start）。
                let start_bucket = bucket_at(now_secs);
                self.cut = (!now_secs.is_multiple_of(WINDOW_SECONDS)).then_some(WindowCut {
                    bucket: start_bucket,
                    from_secs: now_secs,
                    reason: PartialReason::AgentStart,
                });
                self.kernel = flows::kernel_release();
                self.internal_rules = internal_rules;
                for item in &mut self.temp_watch {
                    if self
                        .internal_rules
                        .iter()
                        .any(|rule| rule.rule_id == item.rule_id)
                    {
                        item.capture_started = true;
                    }
                }
                self.watched = collector
                    .watched()
                    .iter()
                    .map(|iface| (iface.ifindex, iface.name.clone(), iface.planes))
                    .collect();
                self.last_start_attempt = Some(Instant::now());
                self.last_iface_check = Some(Instant::now());
                let names: Vec<&str> = self
                    .watched
                    .iter()
                    .map(|(_, name, _)| name.as_str())
                    .collect();
                // 网卡集合变了：旧网卡的累计不再导出（否则会被 `rate()` 读成 0 带宽）。
                flows::traffic::retain(&names);
                log::info!(
                    "event=HostFlowCollecting ifaces={} kernel={}",
                    names.join(","),
                    self.kernel
                );
                self.collector = Some(collector);
                // 指标层从这里开始可以读累计量（teardown 会关掉）。
                flows::traffic::set_collecting(true);
            }
            Err(reason) => {
                // 只在原因**变化**时打一行：冷却期内每 3s 重复同一句只会把日志刷满。
                if self.unavailable.as_ref() != Some(&reason) {
                    self.counters.load_failures = self.counters.load_failures.saturating_add(1);
                    log::warn!(
                        "event=HostFlowStartFailed kind={} subject={} detail=\"{}\"",
                        reason.reason_kind(),
                        reason.subject(),
                        reason.detail()
                    );
                }
                report.failures.push(FlowFailure::from_unavailable(&reason));
                self.unavailable = Some(reason);
                self.last_start_attempt = Some(Instant::now());
            }
        }
    }

    /// 观测计划变了？（网卡集合、每张卡的面、或者授权变了）
    ///
    /// 节流到 [`IFACE_RECHECK`]。**面变了也算变化**：`iface_cfg` 只在 attach 前写，
    /// 在位掩码上打补丁会让那个面缺一段时间 → 直接整体重挂（设计上选择了这种简化）。
    fn capture_plan_changed(&mut self, work: &AppliedWorkGrant) -> bool {
        if self
            .last_iface_check
            .is_some_and(|at| at.elapsed() < IFACE_RECHECK)
        {
            return false;
        }
        self.last_iface_check = Some(Instant::now());
        let snapshot = flows::interfaces();
        let extra_rules = temp_watch_rules(&self.temp_watch);
        let plan = plan_captures_with(self.scope, work, &snapshot, &extra_rules);
        let current: Vec<(u32, String, u32)> = plan
            .captures
            .iter()
            .map(|capture| {
                (
                    capture.iface.ifindex,
                    capture.iface.name.clone(),
                    capture.planes,
                )
            })
            .collect();
        current != self.watched
            || combined_internal_rules(work, &self.temp_watch) != self.internal_rules
    }

    fn teardown(&mut self) {
        // aya 的 `Ebpf::drop` 负责摘掉自己挂上去的 tc filter（不动宿主已有的 qdisc）。
        self.collector = None;
        self.watched.clear();
        self.internal_rules.clear();
        self.missing_ifaces.clear();
        self.internal_missing_ifaces.clear();
        self.cut = None;
        // 停采后不再导出流量指标：冻结的计数器被 `rate()` 读成 0 带宽会误导现场。
        flows::traffic::set_collecting(false);
    }

    /// 收到停机信号（SIGTERM/SIGINT）：把在途窗口按 `partial_reason=shutdown` 发出去
    /// （最尽力），然后卸掉 filter。
    ///
    /// 顺序不能反：先卸 filter 就等于把这一分钟丢掉。发不出去（没 sink / 上送失败）也要
    /// 卸 —— 留下的 filter 会一直烧 CPU。
    pub(super) async fn shutdown(
        &mut self,
        sink: Option<&mut TelemetryRecordSink>,
        next_seq: &mut u64,
        state_dir: &Path,
    ) {
        if self.collector.is_none() {
            // 采集器已经卸了，但队列里可能还剩上一拍没发完的记录：停机前如实记账。
            let abandoned = self.abandon_pending();
            self.record_abandoned(abandoned);
            self.sync_pending_gauges();
            self.persist_status(state_dir, &FlowReport::default()).await;
            return;
        }
        let global_seq_path = log_seq_state::path_for(state_dir);
        let Some(facts) = self.host.clone() else {
            log::info!(
                "event=HostFlowStopped reason=shutdown flushed=0 detail=\"没有本机身份快照，在途窗口丢弃\""
            );
            let abandoned = self.abandon_pending();
            self.record_abandoned(abandoned);
            self.sync_pending_gauges();
            self.teardown();
            self.persist_status(state_dir, &FlowReport::default()).await;
            return;
        };
        let ctx = FlowHostContext {
            agent_id: &facts.agent_id,
            host_id: &facts.host_id,
            host_name: facts.host_name.as_deref(),
        };
        let mut report = FlowReport::default();
        // 停机不走 tick：自己重置「本拍已失败」与重发配额，否则上一拍用光的配额会让
        // 停机时一条都发不出去（这是最后一次机会）。
        self.retry_budget_used = 0;
        self.uplink_blocked = false;
        let has_sink = sink.is_some();
        if let Some(sink) = sink {
            self.collect_and_upload_with(
                Some(PartialReason::Shutdown),
                None,
                &ctx,
                sink,
                next_seq,
                &global_seq_path,
                &mut report,
                None,
            )
            .await;
        }
        self.persist_sysmon_cursors(state_dir).await;
        log::info!(
            "event=HostFlowStopped reason=shutdown flushed={} delivered={} pending={} sink={}",
            report.flushed,
            report.delivered,
            self.pending.len(),
            has_sink
        );
        // 停机了就不再有下一拍：剩下发不出去的一律计「过期丢弃」。
        let abandoned = self.abandon_pending();
        self.record_abandoned(abandoned);
        self.sync_pending_gauges();
        self.teardown();
        // 停机后再落一份（`collecting=false`）：否则 diagnose 会一直读到上一次的“在跑”。
        self.persist_status(state_dir, &FlowReport::default()).await;
    }

    /// 待命 / 终态时把采集器卸掉。
    ///
    /// 与 `LogInputRuntime::release_for_idle` 同一取向：**不采就不该占着资源** ——
    /// 关闸期数据面不收，继续 attach 只是白烧 CPU（聚合表还会被 LRU 淘汰）。
    /// 在途窗口没有可交付的出口，只能丢弃，但丢一整个窗口这件事要留一行日志。
    pub(super) fn release_for_idle(&mut self) {
        // 待命/终态没人收帧：队列里的东西不会再发出去，现在就把账结清（不能挂着非零 pending）。
        let abandoned = self.abandon_pending();
        self.record_abandoned(abandoned);
        self.sync_pending_gauges();
        if self.collector.is_none() {
            return;
        }
        let names: Vec<&str> = self
            .watched
            .iter()
            .map(|(_, name, _)| name.as_str())
            .collect();
        log::info!(
            "event=HostFlowStopped reason=idle ifaces={} detail=\"待命/终态：不采流记录，在途窗口丢弃\"",
            names.join(",")
        );
        self.teardown();
    }

    /// 常规 flush：只取已经 settle 的桶。
    async fn collect_and_upload(
        &mut self,
        host: &FlowHostContext<'_>,
        sink: &mut TelemetryRecordSink,
        next_seq: &mut u64,
        global_seq_path: &Path,
        report: &mut FlowReport,
        work: Option<&AppliedWorkGrant>,
    ) {
        self.collect_and_upload_with(
            None,
            None,
            host,
            sink,
            next_seq,
            global_seq_path,
            report,
            work,
        )
        .await;
    }

    /// `force = Some(reason)` 表示停采：把在途窗口也取出来，并标记截断原因。
    ///
    /// `as_of` 是**当作「现在」的墙钟**（`None` = 真实当前时间）。窗口起点由桶号直接决定
    /// （`bucket * 60`），这个参数只用于「截断窗口盖了多少秒」与 `flush` 的水位 ——
    /// 墙钟跳变那一拍要传**旧时间线**的现在：表里的桶是按跳变前的墙钟归的。
    #[allow(clippy::too_many_arguments)]
    async fn collect_and_upload_with(
        &mut self,
        force: Option<PartialReason>,
        as_of: Option<u64>,
        host: &FlowHostContext<'_>,
        sink: &mut TelemetryRecordSink,
        next_seq: &mut u64,
        global_seq_path: &Path,
        report: &mut FlowReport,
        work: Option<&AppliedWorkGrant>,
    ) {
        let now_secs = as_of.unwrap_or_else(now_secs);
        // 水位用同一坐标系的桶号：否则跳变那一拍会按新墙钟判「已 settle」。
        let now_bucket = bucket_at(now_secs);
        let (
            flushed,
            metered_traffic,
            deferred,
            deferred_by_plane,
            kernel_dropped,
            kernel_by_plane,
            watched,
            late,
            filtered,
            conn_dropped,
            internal_batch,
            local_addrs,
        ) = {
            let Some(collector) = self.collector.as_mut() else {
                return;
            };
            // 停采：一次取完（采集器马上要被 drop，剩下的就真丢了）。
            let batch = match force {
                Some(_) => collector.flush_all(now_bucket),
                None => collector.flush(now_bucket, MAX_FLOWS_PER_FLUSH),
            };
            let filtered = collector.take_filtered();
            let late = collector.take_late_dropped();
            let local_addrs = collector.local_addrs().to_vec();
            let internal_batch =
                collector.flush_internal(now_secs, force.and_then(internal_partial_reason));
            (
                batch.flows,
                batch.traffic,
                batch.deferred,
                batch.deferred_by_plane,
                batch.dropped,
                batch.dropped_by_plane,
                collector.watched().to_vec(),
                late,
                filtered,
                batch.conn_dropped,
                internal_batch,
                local_addrs,
            )
        };
        // 面级证据先落盘：即使这一拍没有任何记录，`capped` / `kernel_dropped` 也要能看见。
        for plane in FlowPlane::ALL {
            let idx = plane.index() as usize;
            let stats = &mut report.planes[idx];
            stats.flush_capped |= deferred_by_plane[idx];
            stats.kernel_dropped_packets = stats
                .kernel_dropped_packets
                .saturating_add(kernel_by_plane[idx]);
            stats.late_dropped = stats.late_dropped.saturating_add(late[idx]);
            if plane == FlowPlane::Internet {
                stats.filtered = stats.filtered.saturating_add(filtered);
            }
        }
        report.late_dropped = report.late_dropped.saturating_add(late.iter().sum::<u64>());
        report.filtered = report.filtered.saturating_add(filtered);
        // 内核侧 `drops` 是「这批窗口处理期间」的增量，不是某个窗口的逐条计数；
        // 与窗口级 `truncated` 同源（`dropped > 0` 即该批标 truncated）。
        report.kernel_dropped_packets =
            report.kernel_dropped_packets.saturating_add(kernel_dropped);
        if conn_dropped > 0 {
            report.kernel_dropped_packets =
                report.kernel_dropped_packets.saturating_add(conn_dropped);
            log::warn!(
                "event=HostFlowConnStateDropped count={conn_dropped} detail=\"conn_state 表满/更新失败，部分连接的发起方退化为 unknown\""
            );
        }
        if deferred {
            // 不是丢数据：桶留在 BPF 表里，下一拍照着取（最老的先走）。但现场应当能看见“跟不上”。
            report.flush_capped = true;
            log::info!(
                "event=HostFlowFlushCapped limit={MAX_FLOWS_PER_FLUSH} detail=\"本拍到达批量上限，剩余窗口留在 BPF 表里下拍照着取\""
            );
        }
        // 主机指标流量**不依赖五元组记录**：BPF 侧按 (窗口, 网卡, 方向, 面) 单独累计，
        // 五元组 LRU 淘汰 / 批量上限 / 协议闭集都不影响它。即使这一拍没有可取出的 FLOW 记录，
        // 也要先把到水位的字节并进指标计数器。
        //
        // 两个面各进自己的序列：公网面 → `host.net.internet_*`，全流量面 →
        // `host.net.interface_*`。绝不在 `internet` 名下混入东西向字节。
        for plane in FlowPlane::ALL {
            let windows: Vec<flows::traffic::WindowTraffic> = metered_traffic
                .iter()
                .filter(|entry| entry.plane == plane)
                .map(|entry| (entry.ifindex, entry.direction, entry.bytes))
                .collect();
            if !windows.is_empty() {
                flows::traffic::record(plane, &flows::traffic::sum_windows(&windows, &watched));
            }
        }

        if internal_batch.dropped > 0 {
            report.kernel_dropped_packets = report
                .kernel_dropped_packets
                .saturating_add(internal_batch.dropped);
            log::warn!(
                "event=WatchFlowDropped count={} detail=\"内网关注会话表满/更新失败，部分包未计入会话\"",
                internal_batch.dropped
            );
        }
        let mut internal_records: Vec<InternalFlowRecord> = Vec::new();
        let mut internal_lost = 0usize;
        let internal_partial = force.and_then(internal_partial_reason);
        for session in &internal_batch.sessions {
            let Some(iface) = watched
                .iter()
                .find(|iface| iface.ifindex == session.ifindex)
            else {
                internal_lost += 1;
                continue;
            };
            let Some(rule_id) = self
                .internal_rules
                .iter()
                .find(|rule| rule.index == session.rule_idx)
                .map(|rule| rule.rule_id.as_str())
            else {
                internal_lost += 1;
                continue;
            };
            let ctx = window_ctx(host, iface, &self.kernel);
            let session_partial = if self.expired_watch_rules.contains(rule_id) {
                Some(InternalPartialReason::Expired)
            } else {
                internal_partial
            };
            for direction in [Direction::Out, Direction::In] {
                if let Some(record) = internal::record_from_session(
                    &ctx,
                    rule_id,
                    session,
                    direction,
                    &local_addrs,
                    session_partial,
                ) {
                    internal_records.push(record);
                }
            }
        }
        if internal_lost > 0 {
            report.lost_records += internal_lost;
            log::warn!(
                "event=WatchFlowRecordsLost count={internal_lost} detail=\"会话记录找不到网卡/规则上下文，已丢弃\""
            );
        }
        for record in &internal_records {
            *self
                .watch_record_counts
                .entry(record.rule_id.clone())
                .or_default() += 1;
            if let Some(item) = self
                .temp_watch
                .iter_mut()
                .find(|item| item.rule_id == record.rule_id)
            {
                item.capture_started = true;
            }
        }
        if !internal_records.is_empty() {
            report.flushed += internal_records.len();
            let origins: Vec<Option<UnitOriginMeta>> = internal_records
                .iter()
                .map(|record| {
                    work.and_then(|work| work.watch_origin(std::slice::from_ref(&record.rule_id)))
                })
                .collect();
            match encode_flow_frames(
                host.agent_id,
                &internal_records,
                Some(&origins),
                next_seq,
                global_seq_path,
            )
            .await
            {
                Ok(frames) => self.push_pending(frames, report),
                Err(err) => {
                    report.unretryable_dropped = report
                        .unretryable_dropped
                        .saturating_add(internal_records.len());
                    report.failures.push(FlowFailure {
                        kind: collection_reason_kind::RUN_FAILED,
                        subject: "uplink".to_string(),
                        detail: format!(
                            "内网关注 FLOW 帧生成/取号失败：{err}（本批 {} 条无法重发）",
                            internal_records.len()
                        ),
                        plane: None,
                    });
                }
            }
            self.flush_pending(sink, report).await;
            log::info!(
                "event=WatchFlowUplink records={} delivered={} pending={}",
                internal_records.len(),
                report.delivered,
                self.pending.len()
            );
        }

        if flushed.is_empty() {
            return;
        }
        // 本批覆盖了哪些面：现场看到“只出 internet、不出 full”时，这一行就能区分
        // 「没下发全流量面」与「下发了但一条没采到」。
        let planes = planes_label(&flushed);

        let mut v2_records = Vec::with_capacity(flushed.len());
        let mut v2_origins: Vec<Option<UnitOriginMeta>> = Vec::with_capacity(flushed.len());
        let mut lost = [0usize; 2];
        let mut truncated = [0usize; 2];
        let mut kept = [0usize; 2];
        for flow in &flushed {
            let idx = flow.plane.index() as usize;
            // 观测上下文按 `ifindex` 取：接口在 start 之后不会再变（变了就重挂）。
            let Some(iface) = watched.iter().find(|iface| iface.ifindex == flow.ifindex) else {
                // 网卡在窗口结束前消失：没有 ifname/MAC 就组不出一条合法记录，只能丢 ——
                // 但**必须留痕迹**，静默丢一整个窗口是这条链路最糟糕的失败形状。
                lost[idx] += 1;
                continue;
            };
            // 窗口起点**只由桶号决定**：BPF 已经把墙钟写进桶号（UTC 整分对齐），
            // 这里拿当前墙钟去「回推」只会把时间搞错。
            let start = window_of_bucket(flow.window_bucket);
            let (partial, seconds) = self.window_shape(flow.window_bucket, start, now_secs, force);
            if flow.agg.truncated {
                truncated[idx] += 1;
            }
            kept[idx] += 1;
            let ctx = window_ctx(host, iface, &self.kernel);
            v2_records.push(v2_record_from_window(
                &ctx,
                &flow.key,
                start,
                seconds,
                &flow.agg,
                partial,
                flow.plane,
                flow.initiator,
                &local_addrs,
            ));
            v2_origins.push(work.and_then(|work| work.plane_origin(flow.plane)));
        }
        for plane in FlowPlane::ALL {
            let idx = plane.index() as usize;
            report.planes[idx].lost_records += lost[idx];
            report.planes[idx].truncated_windows += truncated[idx];
            report.planes[idx].flushed += kept[idx];
        }
        let lost_total: usize = lost.iter().sum();
        report.truncated_windows += truncated.iter().sum::<usize>();
        if lost_total > 0 {
            report.lost_records += lost_total;
            log::warn!(
                "event=HostFlowRecordsLost count={lost_total} detail=\"窗口里有记录找不到对应网卡（网卡在窗口结束前消失），已丢弃\""
            );
            // 按面各报一条：丢的是一整个窗口，哪个面少了得说清。
            for plane in FlowPlane::ALL {
                let count = lost[plane.index() as usize];
                if count == 0 {
                    continue;
                }
                report.failures.push(FlowFailure::capture(
                    plane,
                    collection_reason_kind::INCOMPLETE_DATA,
                    "flow_iface",
                    format!("丢弃 {count} 条窗口记录：找不到对应网卡（网卡在窗口结束前消失）"),
                ));
            }
        }
        let record_count = v2_records.len();
        if record_count == 0 {
            return;
        }
        report.flushed += record_count;
        // 取号 + 序列化 + 入队，然后**立刻尝试送出**：多数情况下这一拍就能直发完，
        // 队列只在出口出问题时才真正攒起来。
        let encoded = encode_flow_frames(
            host.agent_id,
            &v2_records,
            Some(&v2_origins),
            next_seq,
            global_seq_path,
        )
        .await;
        match encoded {
            Ok(frames) => self.push_pending(frames, report),
            Err(err) => {
                // 编不出帧 / 取号高水位落不了盘：这一批既不能发也不能退号重发（会砸号），
                // 只能整批丢，并如实记账。
                report.unretryable_dropped =
                    report.unretryable_dropped.saturating_add(record_count);
                self.counters.uplink_failures = self.counters.uplink_failures.saturating_add(1);
                log::warn!(
                    "wist-agentd flow frame encode failed: {err} (records={record_count} dropped)"
                );
                report.failures.push(FlowFailure {
                    kind: collection_reason_kind::RUN_FAILED,
                    subject: "uplink".to_string(),
                    detail: format!(
                        "FLOW 帧生成/取号失败：{err}（本批 {record_count} 条无法重发）"
                    ),
                    plane: None,
                });
                return;
            }
        }
        // 没有能承载 FLOW 帧的出口时 `flush_pending` 会直接算账，不会先尝试写。
        self.flush_pending(sink, report).await;
        let (delivered, pending) = (report.delivered, self.pending.len());
        log::info!(
            "event=HostFlowUplink records={} delivered={} pending={} ifaces={} planes={} late_dropped={}",
            record_count,
            delivered,
            pending,
            watched.len(),
            planes,
            report.late_dropped
        );
    }

    /// 这个窗口是否被截断、实际覆盖了多少秒。
    fn window_shape(
        &self,
        bucket: u64,
        window: u64,
        now_secs: u64,
        force: Option<PartialReason>,
    ) -> (Option<PartialReason>, u32) {
        if let Some(cut) = self.cut
            && cut.bucket == bucket
        {
            // 采集器在窗口中间才起来：覆盖 `[started_at, min(窗口结束, 现在))`。
            // 取 `min` 是因为这个窗口也可能被**停采**强制切走：那时它既短于整窗口，
            // 也确实只覆盖到停采那一刻。
            let covered = now_secs
                .min(window + WINDOW_SECONDS)
                .saturating_sub(cut.from_secs);
            return (Some(cut.reason), covered.clamp(1, WINDOW_SECONDS) as u32);
        }
        if !is_flushable(window, now_secs) {
            // 只有停采时的强制 flush 才会取到在途窗口；常规路径不会走到这里。
            let Some(reason) = force else {
                return (None, WINDOW_SECONDS as u32);
            };
            // 覆盖 `[窗口开始, 现在)`。
            let covered = now_secs.saturating_sub(window);
            return (Some(reason), covered.clamp(1, WINDOW_SECONDS) as u32);
        }
        (None, WINDOW_SECONDS as u32)
    }
}

/// Sysmon 通道一次查询的结果（只在 Windows 上构造）。
#[cfg(windows)]
struct SysmonBatch {
    events: Vec<crate::telemetry::eventlog::RawEvent>,
    next: Option<u64>,
}

/// 读一批 Sysmon 事件：`after=None` 取最新一批（首轮不回放历史），否则向后读。
#[cfg(windows)]
fn read_sysmon_batch(after: Option<u64>) -> Result<SysmonBatch, FlowFailure> {
    use wist_contracts::sysmon_flow::CHANNEL_SYSMON_OPERATIONAL;

    match crate::telemetry::eventlog_windows::collect(CHANNEL_SYSMON_OPERATIONAL, after, 500) {
        Ok(batch) => Ok(SysmonBatch {
            events: batch.events,
            next: batch.next,
        }),
        Err(err) => Err(sysmon_read_failure(err)),
    }
}

/// `EvtFailure` → 采集状态原因闭集。三类通道失败必须分开（提权 / 装角色 / 打开通道）。
#[cfg(windows)]
fn sysmon_read_failure(err: crate::telemetry::eventlog_windows::EvtFailure) -> FlowFailure {
    use crate::telemetry::eventlog_windows::EvtFailure;

    let kind = match &err {
        EvtFailure::Permission(_) => collection_reason_kind::PERMISSION,
        EvtFailure::ChannelMissing(_) => collection_reason_kind::CHANNEL_MISSING,
        EvtFailure::ChannelDisabled(_) => collection_reason_kind::CHANNEL_DISABLED,
        EvtFailure::AuditPolicyOff(_) => collection_reason_kind::AUDIT_POLICY_OFF,
        EvtFailure::Other(_) => collection_reason_kind::RUN_FAILED,
    };
    FlowFailure::shared(kind, "sysmon_flow", err.into_io().to_string())
}

/// 本拍要采哪些网卡、每张卡出哪几个面（纯计算，单测直接盖）。
struct CapturePlan {
    captures: Vec<CaptureIface>,
    /// 下发方指定了、但本机现在不存在的网卡（去重、保持下发顺序）——
    /// 它们只影响自己那一面，不拖整个采集下水。
    missing: Vec<String>,
    /// 内网关注规则里指定了但不存在的网卡（单独一份：那个面是 WatchFlow，不是全流量面）。
    internal_missing: Vec<String>,
}

/// 把常驻工作授权里的内网关注规则展开成 BPF 规则列表（`rule_idx` = 列表下标）。
///
/// 常驻规则消费 **常驻预算**（[`MAX_RESIDENT_INTERNAL_RULES`]，为限时观测预留槽位）；
/// 超过预算的条目暂不接入（采集层面容量上限），超限在状态/失败上报里可见。
fn internal_rules_from(work: &AppliedWorkGrant) -> Vec<InternalRule> {
    work.watch_flow_grants()
        .into_iter()
        .take(MAX_RESIDENT_INTERNAL_RULES as usize)
        .enumerate()
        .map(|(index, grant)| InternalRule {
            index: index as u32,
            rule_id: grant.rule.rule_id,
            cidrs: grant.rule.cidrs,
            ports: grant.rule.ports,
            ifname: grant.rule.ifname,
        })
        .collect()
}

/// 临时观测会话折成内部规则（不含索引；由 [`combined_internal_rules`] 统一编号）。
fn temp_watch_rules(temp: &[TempWatchFlow]) -> Vec<InternalRule> {
    temp.iter()
        .map(|item| InternalRule {
            index: 0,
            rule_id: item.rule_id.clone(),
            cidrs: item.rule.cidrs.clone(),
            ports: item.rule.ports.clone(),
            ifname: item.rule.ifname.clone(),
        })
        .collect()
}

/// 常驻工作里的 WatchFlow 规则（常驻预算） + 限时观测规则（限时预算，\
/// 总上限 `MAX_INTERNAL_RULES`）。
fn combined_internal_rules(work: &AppliedWorkGrant, temp: &[TempWatchFlow]) -> Vec<InternalRule> {
    let mut rules = internal_rules_from(work);
    for (added_temp, item) in temp.iter().enumerate() {
        if rules.len() >= MAX_INTERNAL_RULES as usize || added_temp >= MAX_TEMP_WATCH_RULES as usize
        {
            break;
        }
        let index = rules.len() as u32;
        rules.push(InternalRule {
            index,
            rule_id: item.rule_id.clone(),
            cidrs: item.rule.cidrs.clone(),
            ports: item.rule.ports.clone(),
            ifname: item.rule.ifname.clone(),
        });
    }
    rules
}

/// 把三路授权折成「按网卡」的采集计划。
///
/// - `HostFlow:auto` → 本机选出的对外网卡，出 [`FlowScope::plane`]（生产 = internet 面）；
/// - `InterfaceFlow:iface:<name>` → 指名的那张卡出 Full 面；
/// - `WatchFlow:rule:...` → 规则指定网卡或全部物理网卡出 `INTERNAL_PLANE_BIT`；
/// - 同一张卡两边都要 → **一个采集单元、多个面**：每个包只解析一次，记录逐字同源。
///
/// 按 `ifindex` 归并（不是名字）：`ifindex` 才是内核侧的身份。
#[cfg(test)]
fn plan_captures(
    scope: FlowScope,
    work: &AppliedWorkGrant,
    snapshot: &[IfaceSnapshot],
) -> CapturePlan {
    plan_captures_with(scope, work, snapshot, &[])
}

fn plan_captures_with(
    scope: FlowScope,
    work: &AppliedWorkGrant,
    snapshot: &[IfaceSnapshot],
    extra_rules: &[InternalRule],
) -> CapturePlan {
    let mut by_index: BTreeMap<u32, CaptureIface> = BTreeMap::new();
    if !work.flow_grants().is_empty() {
        for iface in select_observed(snapshot) {
            by_index.insert(
                iface.ifindex,
                CaptureIface {
                    iface: iface.clone(),
                    planes: scope.plane().bit(),
                },
            );
        }
    }
    let mut missing: Vec<String> = Vec::new();
    let mut internal_missing: Vec<String> = Vec::new();
    for grant in work.interface_flow_grants() {
        let Some(iface) = select_target(snapshot, &grant.ifname) else {
            if !missing.contains(&grant.ifname) {
                missing.push(grant.ifname);
            }
            continue;
        };
        by_index
            .entry(iface.ifindex)
            .and_modify(|capture| capture.planes |= FlowPlane::Full.bit())
            .or_insert(CaptureIface {
                iface: iface.clone(),
                planes: FlowPlane::Full.bit(),
            });
    }
    let work_rules: Vec<Option<String>> = work
        .watch_flow_grants()
        .into_iter()
        .map(|grant| grant.rule.ifname)
        .collect();
    let extra_ifnames: Vec<Option<String>> =
        extra_rules.iter().map(|rule| rule.ifname.clone()).collect();
    for ifname in work_rules.into_iter().chain(extra_ifnames) {
        let targets: Vec<&IfaceSnapshot> = match ifname.as_deref() {
            Some(name) => match select_target(snapshot, name) {
                Some(iface) => vec![iface],
                None => {
                    if !internal_missing.contains(&name.to_string()) {
                        internal_missing.push(name.to_string());
                    }
                    continue;
                }
            },
            None => select_internal_ifaces(snapshot),
        };
        for iface in targets {
            by_index
                .entry(iface.ifindex)
                .and_modify(|capture| capture.planes |= INTERNAL_PLANE_BIT)
                .or_insert(CaptureIface {
                    iface: iface.clone(),
                    planes: INTERNAL_PLANE_BIT,
                });
        }
    }
    CapturePlan {
        captures: by_index.into_values().collect(),
        missing,
        internal_missing,
    }
}

/// 指定了但不存在的网卡 → 每个面一条 `source_not_ready`（subject 带网卡名）。
///
/// 拆成自由函数便于单测：这条路径每拍都跑，不能被“启动那一拍才报”的写法绕过去。
fn missing_iface_failures(missing: &[String]) -> Vec<FlowFailure> {
    missing
        .iter()
        .map(|ifname| {
            FlowFailure::from_unavailable_for(
                FlowPlane::Full,
                &Unavailable::RequestedInterfaceMissing {
                    ifname: ifname.clone(),
                },
            )
        })
        .collect()
}

/// 内网关注规则指定的网卡不存在：面无关（`plane=None`）上报，不污染全流量面。
///
/// 为什么不是 `FlowPlane::Full`：内网关注是独立采集面；而在只有 `WatchFlow` 授权的
/// 工作里，把失败挂在 Full 面上会被采集健康的“按授权面过滤”直接滤掉 → 现场看不见。
fn internal_missing_iface_failures(missing: &[String]) -> Vec<FlowFailure> {
    missing
        .iter()
        .map(|ifname| {
            FlowFailure::from_unavailable(&Unavailable::RequestedInterfaceMissing {
                ifname: ifname.clone(),
            })
        })
        .collect()
}

/// 本批记录覆盖了哪些面（稳定顺序、去重）：`internet` / `full` / `internet,full`。
///
/// 只给日志用：**分流口径是记录正文的 `record_schema`**，不是这里拼的字符串。
fn planes_label(flows: &[flows::FlushedFlow]) -> String {
    let mut seen: Vec<flows::FlowPlane> = flows.iter().map(|flow| flow.plane).collect();
    // 按枚举顺序（`internet` 在前），不是按字面量排序 —— 日志里要和状态快照一个顺序。
    seen.sort_unstable_by_key(|plane| plane.index());
    seen.dedup();
    seen.into_iter()
        .map(flows::FlowPlane::as_str)
        .collect::<Vec<_>>()
        .join(",")
}

/// 构造一条 v2 窗口记录：v1 字段 + 来源/发起方判定。
///
/// 与 `record_from_window` 同为构造点；来源判定全部来自纯逻辑（`origin.rs`），
/// 便于在非 Linux 平台单测覆盖。
#[allow(clippy::too_many_arguments)]
fn v2_record_from_window(
    ctx: &WindowCtx,
    key: &FlowKey,
    start: u64,
    seconds: u32,
    agg: &flows::record::WindowAgg,
    partial: Option<PartialReason>,
    plane: FlowPlane,
    initiator: Option<InitiatorEvidence>,
    local_addrs: &[std::net::IpAddr],
) -> HostFlowV2Record {
    let record = record_from_window(ctx, key, start, seconds, agg, partial, plane);
    let traffic_role = classify_traffic_role(key.src, key.dst, local_addrs);
    let origin = resolve_v2_origin(
        traffic_role,
        key.protocol,
        key.direction,
        key.src,
        key.src_port,
        key.dst,
        key.dst_port,
        initiator,
        local_addrs,
    );
    let mut record = HostFlowV2Record::from_v1(
        record,
        origin.traffic_role.as_str(),
        origin.instigated_by.as_str(),
        origin.initiated_direction.as_str(),
        origin.tcp_flags,
    );
    record.record_schema = plane.schema().to_string();
    record
}

fn window_ctx(host: &FlowHostContext<'_>, iface: &WatchedIface, kernel: &str) -> WindowCtx {
    WindowCtx {
        collector_instance_id: host.agent_id.to_string(),
        host_id: if host.host_id.is_empty() {
            host.agent_id.to_string()
        } else {
            host.host_id.to_string()
        },
        host_name: host.host_name.map(str::to_string),
        kernel: kernel.to_string(),
        ifname: iface.name.clone(),
        ifindex: iface.ifindex,
        if_mac: iface.mac.clone(),
        // 只留可在网络上路由的地址：`fe80::` / 回环进 `local_addrs` 只会让下游 join 变噪音。
        local_addrs: iface
            .addrs
            .iter()
            .copied()
            .filter(|addr| is_flow_addr(*addr))
            .collect(),
    }
}

/// 逐条取号并序列化，得到可以直接写出去的帧（**不发送**）。
///
/// 与指标帧同一套号（agent 级全局 `seq`）：先取号、再持久化高水位、最后才入队发送 ——
/// 崩溃只会浪费号，绝不回退撞号（`(agent, seq)` 是数据面的去重键）。
///
/// 一旦返回 `Err`，这批记录既没入队也没送出；因为高水位可能已经落盘，不能退号重取，
/// 调用方只能整批计丢（`unretryable_dropped`）。
async fn encode_flow_frames<T: serde::Serialize>(
    agent_id: &str,
    records: &[T],
    origins: Option<&[Option<UnitOriginMeta>]>,
    next_seq: &mut u64,
    global_seq_path: &Path,
) -> io::Result<Vec<PendingFrame>> {
    if records.is_empty() {
        return Ok(Vec::new());
    }
    let observed_at = now_rfc3339();
    let mut frames = Vec::with_capacity(records.len());
    for (index, record) in records.iter().enumerate() {
        let body = serde_json::to_vec(record)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        let body = redact_flow_body(body)?;
        let seq = *next_seq;
        *next_seq += 1;
        let mut envelope = DataFrame::new(agent_id, observed_at.clone(), seq);
        if let Some(origin) = origins
            .and_then(|origins| origins.get(index))
            .and_then(Option::as_ref)
        {
            envelope = envelope.with_origin(
                origin.family.clone(),
                origin.unit_id.clone(),
                origin.sensitivity.clone(),
            );
        }
        frames.push(PendingFrame {
            envelope,
            bytes: body.len().saturating_add(FRAME_ENVELOPE_BYTES),
            body,
            enqueued_at: Instant::now(),
            failed_attempts: 0,
            sysmon_cursor: None,
        });
    }
    // 前移一位持久化：崩溃只会浪费号，绝不回退撞号。
    log_seq_state::store_async(global_seq_path, *next_seq).await?;
    Ok(frames)
}

/// 密钥禁采（D9/P6）：流记录是结构化字段，正常情况下不会带凭据；这里仍对序列化后的
/// 字符串做一次廉价判定，命中才整值替换（无命中直接返回原字节，不额外分配）。
fn redact_flow_body(body: Vec<u8>) -> io::Result<Vec<u8>> {
    let Ok(text) = std::str::from_utf8(&body) else {
        return Ok(body);
    };
    if !crate::telemetry::secret_guard::contains_secret(text) {
        return Ok(body);
    }
    let mut value: serde_json::Value = serde_json::from_slice(&body)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    fn walk(value: &mut serde_json::Value) {
        match value {
            serde_json::Value::String(text) => {
                *text = crate::telemetry::secret_guard::redact_owned(std::mem::take(text));
            }
            serde_json::Value::Array(items) => {
                for item in items {
                    walk(item);
                }
            }
            serde_json::Value::Object(map) => {
                for child in map.values_mut() {
                    walk(child);
                }
            }
            _ => {}
        }
    }
    walk(&mut value);
    serde_json::to_vec(&value).map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
}

/// 失败面 + 采集态的签名：变了就立刻落盘（不等 [`STATUS_INTERVAL`]）。
///
/// 失败面变**两侧**都要看：`kind`/`subject` 区分两个面（`iface:wt0` vs `iface:eth0`），
/// `plane` 在快照里以 `planes=` 体现 —— 只换了面而失败面同样时也要重写。
fn status_signature(collecting: bool, report: &FlowReport) -> String {
    let mut signature = format!("c={collecting}");
    for plane in FlowPlane::ALL {
        if report.planes[plane.index() as usize].collecting {
            signature.push('+');
            signature.push_str(plane.as_str());
        }
    }
    for failure in &report.failures {
        signature.push('|');
        signature.push_str(failure.kind);
        signature.push(':');
        signature.push_str(&failure.subject);
        if let Some(plane) = failure.plane {
            signature.push('@');
            signature.push_str(plane.as_str());
        }
    }
    signature
}

fn now_secs() -> u64 {
    u64::try_from(now_ts_ms()).unwrap_or(0) / 1000
}

/// 停采原因 → 内网会话的 `partial_reason`（新 schema 的闭集）。
///
/// `AgentStart` / `ClockChanged` 是窗口时间线语义，不对应“会话不完整”，这里不硬塞。
fn internal_partial_reason(reason: PartialReason) -> Option<InternalPartialReason> {
    match reason {
        PartialReason::Paused => Some(InternalPartialReason::Paused),
        PartialReason::InterfaceChanged => Some(InternalPartialReason::InterfaceChanged),
        PartialReason::Shutdown => Some(InternalPartialReason::Shutdown),
        PartialReason::AgentStart | PartialReason::ClockChanged => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state_store::work::{SCHEMA_VERSION_V1, StandingWorkRecord, WorkRecord};
    use crate::telemetry::flows::record::{Direction, FlowKey, PROTO_TCP, WindowAgg};
    use crate::telemetry::flows::{FlowPlane, FlushedFlow};
    use crate::telemetry::warp_parse::{FileRecordSink, TcpFraming, TcpRecordSink};
    use std::net::{IpAddr, Ipv4Addr};
    use std::path::PathBuf;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;
    use wist_contracts::work::{WorkSpecSource, WorkSpecUnit};

    /// 测试用的队列边界：默认配置（16 MiB / 5 万条 / 30 分钟）。
    fn test_limits() -> FlowUplinkLimits {
        FlowUplinkLimits::from(&FlowsSection::default())
    }

    /// 日志里的 `planes=`：现场用它区分「没下发全流量面」与「下发了但没采到」。
    ///
    /// 只给日志用 —— 分流口径是正文 `record_schema`，不是这个字符串。
    #[test]
    fn planes_label_lists_each_plane_once_in_a_stable_order() {
        let flushed = |plane: FlowPlane| FlushedFlow {
            ifindex: 2,
            key: FlowKey {
                direction: Direction::Out,
                protocol: PROTO_TCP,
                src: "10.0.0.1".parse().expect("src"),
                dst: "10.0.0.2".parse().expect("dst"),
                src_port: 50123,
                dst_port: 443,
                icmp_type: None,
                icmp_code: None,
                port_unavailable: false,
            },
            window_bucket: 29_824_496,
            agg: WindowAgg::default(),
            plane,
            initiator: None,
        };

        assert_eq!(planes_label(&[]), "");
        assert_eq!(planes_label(&[flushed(FlowPlane::Full)]), "full");
        assert_eq!(planes_label(&[flushed(FlowPlane::Internet)]), "internet");
        // 两个面同时出现时顺序稳定（与 `FlowPlane::ALL` 一致），且去重。
        assert_eq!(
            planes_label(&[
                flushed(FlowPlane::Full),
                flushed(FlowPlane::Internet),
                flushed(FlowPlane::Full),
            ]),
            "internet,full"
        );
    }

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "wist-agentd-{name}-{}-{:?}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    /// 一份只含 `HostFlow:auto` 的授权（与网关实际下发的最小形状一致）。
    fn flow_grant() -> AppliedWorkGrant {
        grant_with(&[("HostFlow", "auto")])
    }

    /// 任意来源组合的授权（`(kind, target)`）。
    fn grant_with(sources: &[(&str, &str)]) -> AppliedWorkGrant {
        let record = WorkRecord {
            schema_version: SCHEMA_VERSION_V1.to_string(),
            recorded_at: "2026-11-27T00:00:00Z".to_string(),
            gateway_sequence: 1,
            standing: vec![StandingWorkRecord {
                work_id: "w-flow".to_string(),
                family: "NetworkFlow".to_string(),
                status: "active".to_string(),
                plan_version: 1,
                acknowledged_version: Some(1),
                effective_from: "2026-11-27T00:00:00Z".to_string(),
                units: vec![WorkSpecUnit {
                    unit_id: "flow".to_string(),
                    capability: "collect_logs".to_string(),
                    rule_ref: "r".to_string(),
                    requires_privilege: "root".to_string(),
                    sources: sources
                        .iter()
                        .map(|(kind, target)| WorkSpecSource {
                            file_metrics: None,
                            event_filter: None,
                            kind: kind.to_string(),
                            target: target.to_string(),
                            multiline: "none".to_string(),
                            exclude_globs: Vec::new(),
                            suffixes: Vec::new(),
                            filters: Default::default(),
                            drop_if_contains: Vec::new(),
                        })
                        .collect(),
                    sensitivity: None,
                }],
                tasks: Vec::new(),
            }],
            one_shot: Vec::new(),
            metrics_interval_seconds: None,
        };
        AppliedWorkGrant::restore(&record)
    }

    fn iface_snapshot(name: &str, ifindex: u32, addr: &str, default_egress: bool) -> IfaceSnapshot {
        IfaceSnapshot {
            name: name.to_string(),
            ifindex,
            mac: None,
            addrs: vec![addr.parse().expect("addr")],
            is_default_egress: default_egress,
        }
    }

    /// 两路授权折成**按网卡**的计划：默认出口走 `auto` 面，`iface:` 指名的那张走全流量面，
    /// 同一张卡两边都要时**归并成一个采集单元、两个面**。
    #[test]
    fn capture_plan_merges_both_grants_by_ifindex() {
        let snapshot = [
            iface_snapshot("eth0", 2, "10.0.0.5", true),
            iface_snapshot("wt0", 7, "100.92.7.4", false),
        ];
        let internet = FlowPlane::Internet.bit();
        let full = FlowPlane::Full.bit();

        // 只有 `HostFlow`：默认出口，走 internet 面。
        let plan = plan_captures(FlowScope::Internet, &flow_grant(), &snapshot);
        assert_eq!(plan.captures.len(), 1);
        assert_eq!(plan.captures[0].iface.ifindex, 2);
        assert_eq!(plan.captures[0].planes, internet);
        assert!(plan.missing.is_empty());

        // 只有 `InterfaceFlow`：指名的那张卡，走全流量面（不看默认路由）。
        let plan = plan_captures(
            FlowScope::Internet,
            &grant_with(&[("InterfaceFlow", "iface:wt0")]),
            &snapshot,
        );
        assert_eq!(plan.captures.len(), 1);
        assert_eq!(plan.captures[0].iface.ifindex, 7);
        assert_eq!(plan.captures[0].planes, full);

        // 同一张卡两个面都要 → 一个单元、两个位（不是两个单元）。
        let plan = plan_captures(
            FlowScope::Internet,
            &grant_with(&[("HostFlow", "auto"), ("InterfaceFlow", "iface:eth0")]),
            &snapshot,
        );
        assert_eq!(plan.captures.len(), 1, "同一张卡只能 attach 一次");
        assert_eq!(plan.captures[0].planes, internet | full);

        // 两张不同卡：各自一个单元。
        let plan = plan_captures(
            FlowScope::Internet,
            &grant_with(&[("HostFlow", "auto"), ("InterfaceFlow", "iface:wt0")]),
            &snapshot,
        );
        assert_eq!(plan.captures.len(), 2);
        assert_eq!(plan.captures[0].iface.ifindex, 2);
        assert_eq!(plan.captures[0].planes, internet);
        assert_eq!(plan.captures[1].iface.ifindex, 7);
        assert_eq!(plan.captures[1].planes, full);
    }

    /// 内网关注规则：限定网卡的只采那张卡，不加公网/全流量位；不限网卡的覆盖所有物理网卡。
    #[test]
    fn watch_flow_grants_add_the_internal_plane_and_keep_rule_order() {
        let snapshot = [
            iface_snapshot("eth0", 2, "10.0.0.5", true),
            iface_snapshot("eth1", 3, "192.168.1.5", false),
            iface_snapshot("wt0", 7, "100.92.7.4", false),
        ];

        let scoped = grant_with(&[("WatchFlow", "rule:watch|cidr:10.0.0.0/8|port:22|iface:eth1")]);
        let plan = plan_captures(FlowScope::Internet, &scoped, &snapshot);
        assert_eq!(plan.captures.len(), 1);
        assert_eq!(plan.captures[0].iface.name, "eth1");
        assert_eq!(plan.captures[0].planes, INTERNAL_PLANE_BIT);
        let rules = internal_rules_from(&scoped);
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].index, 0);
        assert_eq!(rules[0].rule_id, "watch");
        assert_eq!(rules[0].ifname.as_deref(), Some("eth1"));

        // 不限网卡：所有带可路由地址的物理接口都挂上内部面。
        let unscoped = grant_with(&[("WatchFlow", "rule:all|cidr:10.0.0.0/8")]);
        let plan = plan_captures(FlowScope::Internet, &unscoped, &snapshot);
        let names: Vec<&str> = plan
            .captures
            .iter()
            .map(|capture| capture.iface.name.as_str())
            .collect();
        assert_eq!(names, vec!["eth0", "eth1", "wt0"]);
        assert!(
            plan.captures
                .iter()
                .all(|capture| capture.planes == INTERNAL_PLANE_BIT)
        );

        // 指定了不存在的网卡：进 missing，不默默退化成「不限网卡」。
        let missing = grant_with(&[("WatchFlow", "rule:gone|cidr:10.0.0.0/8|iface:eth9")]);
        let plan = plan_captures(FlowScope::Internet, &missing, &snapshot);
        assert!(plan.captures.is_empty());
        assert!(
            plan.missing.is_empty(),
            "内网关注网卡不能混进 InterfaceFlow 的 missing"
        );
        assert_eq!(plan.internal_missing, vec!["eth9".to_string()]);
    }

    /// 多条内网规则保持授权顺序（`rule_idx` 与采集器 BPF 表下标一致），常驻预算截断并给限时预留槽位。
    #[test]
    fn internal_rules_preserve_order_and_cap_at_the_resident_budget() {
        let targets: Vec<String> = (0..(MAX_RESIDENT_INTERNAL_RULES as usize + 3))
            .map(|index| format!("rule:r{index}|cidr:10.0.0.0/8"))
            .collect();
        let refs: Vec<(&str, &str)> = targets
            .iter()
            .map(|target| ("WatchFlow", target.as_str()))
            .collect();
        let work = grant_with(&refs);
        let rules = internal_rules_from(&work);
        assert_eq!(rules.len(), MAX_RESIDENT_INTERNAL_RULES as usize);
        const { assert!(MAX_RESIDENT_INTERNAL_RULES + MAX_TEMP_WATCH_RULES == MAX_INTERNAL_RULES) };
        for (index, rule) in rules.iter().enumerate() {
            assert_eq!(rule.index, index as u32);
            assert_eq!(rule.rule_id, format!("r{index}"));
        }
        // 超限是可见失败，不静默丢弃。
        let grants = work.watch_flow_grants();
        assert!(grants.len() > MAX_RESIDENT_INTERNAL_RULES as usize);
    }

    #[test]
    fn temp_watch_session_joins_the_internal_plan_and_expires() {
        let mut runtime = FlowRuntime::new(FlowScope::All, test_limits());
        let rule = wist_contracts::work::parse_watch_flow_target(
            "rule:cmd-flow-watch|cidr:10.0.0.0/8|port:22",
        )
        .expect("rule");
        runtime
            .start_temp_watch(
                "cmd-flow-watch".to_string(),
                "cmd-flow-watch".to_string(),
                rule,
                Duration::from_secs(10),
            )
            .expect("start temp watch");
        assert!(runtime.temp_watch_remaining("cmd-flow-watch").is_some());
        let snapshot = [iface_snapshot("eth0", 2, "10.0.0.5", false)];
        let extra = temp_watch_rules(&runtime.temp_watch);
        let plan = plan_captures_with(
            FlowScope::Internet,
            &AppliedWorkGrant::default(),
            &snapshot,
            &extra,
        );
        assert_eq!(plan.captures.len(), 1);
        assert_eq!(plan.captures[0].planes, INTERNAL_PLANE_BIT);
        assert_eq!(
            combined_internal_rules(&AppliedWorkGrant::default(), &runtime.temp_watch).len(),
            1
        );

        runtime.last_iface_check = Some(Instant::now());
        let expired = runtime.expire_temp_watches(Instant::now() + Duration::from_secs(11));
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].command_id, "cmd-flow-watch");
        assert_eq!(expired[0].rule_id, "cmd-flow-watch");
        assert!(runtime.expired_watch_rules.contains("cmd-flow-watch"));
        assert!(
            runtime.last_iface_check.is_none(),
            "到期必须强制下一拍重算采集计划，不能受 30s 节流拖住"
        );
        runtime.clear_expired_watch_marks();
        assert!(runtime.expired_watch_rules.is_empty());
        // 到期移除后计划里不再有 WatchFlow（常驻授权为空 → 不采集）。
        let extra = temp_watch_rules(&runtime.temp_watch);
        let plan = plan_captures_with(
            FlowScope::Internet,
            &AppliedWorkGrant::default(),
            &snapshot,
            &extra,
        );
        assert!(plan.captures.is_empty());
    }

    #[test]
    fn stop_reasons_map_to_the_internal_session_partial_set() {
        assert_eq!(
            internal_partial_reason(PartialReason::Paused),
            Some(InternalPartialReason::Paused)
        );
        assert_eq!(
            internal_partial_reason(PartialReason::InterfaceChanged),
            Some(InternalPartialReason::InterfaceChanged)
        );
        assert_eq!(
            internal_partial_reason(PartialReason::Shutdown),
            Some(InternalPartialReason::Shutdown)
        );
        // 窗口时间线语义不硬塞进会话原因闭集。
        assert_eq!(internal_partial_reason(PartialReason::AgentStart), None);
        assert_eq!(internal_partial_reason(PartialReason::ClockChanged), None);
    }

    /// 指定的网卡不在本机：只报那一面，不拖累其它网卡（覆盖网网卡比 agentd 起得晚是常态）。
    #[test]
    fn a_missing_explicit_interface_is_reported_without_blocking_the_rest() {
        let snapshot = [iface_snapshot("eth0", 2, "10.0.0.5", true)];
        let plan = plan_captures(
            FlowScope::Internet,
            &grant_with(&[
                ("HostFlow", "auto"),
                ("InterfaceFlow", "iface:wt0"),
                ("InterfaceFlow", "iface:wt0"),
            ]),
            &snapshot,
        );
        assert_eq!(plan.captures.len(), 1, "eth0 照采");
        assert_eq!(plan.missing, ["wt0".to_string()], "重复的缺失项只报一次");
    }

    /// 测试用的 `All` 口径把 `auto` 选出的网卡放进**全流量面**（生产恒为 `Internet`）。
    #[test]
    fn the_all_scope_puts_auto_ifaces_into_the_full_plane() {
        let snapshot = [iface_snapshot("eth0", 2, "10.0.0.5", true)];
        let plan = plan_captures(FlowScope::All, &flow_grant(), &snapshot);
        assert_eq!(plan.captures[0].planes, FlowPlane::Full.bit());
    }

    /// 面级采集侧计数逐面累积（总览的 `counters` 同时也要长）。
    #[test]
    fn absorb_keeps_plane_counters_apart() {
        let mut runtime = FlowRuntime::new(FlowScope::All, test_limits());
        let mut report = FlowReport::default();
        report.planes[FlowPlane::Internet.index() as usize].flushed = 2;
        report.planes[FlowPlane::Internet.index() as usize].late_dropped = 5;
        report.planes[FlowPlane::Full.index() as usize].flushed = 3;
        report.planes[FlowPlane::Full.index() as usize].truncated_windows = 1;
        // 汇总量与面级值独立：既有路径继续看 total。
        report.flushed = 5;
        report.late_dropped = 5;
        report.truncated_windows = 1;

        runtime.absorb(&report);

        assert_eq!(runtime.counters_by_plane[0].records_flushed, 2);
        assert_eq!(runtime.counters_by_plane[0].late_dropped, 5);
        assert_eq!(runtime.counters_by_plane[1].records_flushed, 3);
        assert_eq!(runtime.counters_by_plane[1].truncated_windows, 1);
        assert_eq!(
            runtime.counters_by_plane[1].late_dropped, 0,
            "公网面的迟到不能算到全流量面上"
        );
        assert_eq!(runtime.counters.records_flushed, 5);
    }

    /// 指定了但不存在的网卡：每个面一条、带网卡名、都是 `source_not_ready`。
    #[test]
    fn missing_interfaces_are_reported_per_iface() {
        let failures = missing_iface_failures(&["wt0".to_string(), "wt1".to_string()]);
        assert_eq!(failures.len(), 2);
        assert_eq!(failures[0].subject, "iface:wt0");
        assert_eq!(failures[0].kind, collection_reason_kind::SOURCE_NOT_READY);
        assert_eq!(failures[0].plane, Some(FlowPlane::Full));
        assert_eq!(failures[1].subject, "iface:wt1");
        assert!(missing_iface_failures(&[]).is_empty());
    }

    /// 内网关注缺失网卡必须是面无关失败：挂 Full 面会在 WatchFlow-only 授权下被滤掉。
    #[test]
    fn internal_missing_interfaces_are_reported_plane_agnostic() {
        let failures = internal_missing_iface_failures(&["eth9".to_string()]);
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].subject, "iface:eth9");
        assert_eq!(failures[0].kind, collection_reason_kind::SOURCE_NOT_READY);
        assert_eq!(failures[0].plane, None);
        assert!(internal_missing_iface_failures(&[]).is_empty());
    }

    /// 快照签名要看面：只换了“哪个面在采”也要立刻重写状态文件。
    #[test]
    fn the_status_signature_tracks_which_planes_are_collecting() {
        let mut internet_only = FlowReport::default();
        internet_only.planes[FlowPlane::Internet.index() as usize].collecting = true;
        let mut both = FlowReport::default();
        both.planes[FlowPlane::Internet.index() as usize].collecting = true;
        both.planes[FlowPlane::Full.index() as usize].collecting = true;
        assert_ne!(
            status_signature(true, &internet_only),
            status_signature(true, &both)
        );
        // 同一组面：签名稳定（否则会每拍重写）。
        assert_eq!(
            status_signature(true, &internet_only),
            status_signature(true, &internet_only)
        );
    }

    fn host_ctx<'a>(host_id: &'a str, host_name: &'a str) -> FlowHostContext<'a> {
        FlowHostContext {
            agent_id: "agent-1",
            host_id,
            host_name: Some(host_name),
        }
    }

    fn record(start: u64) -> HostFlowV2Record {
        let ctx = WindowCtx {
            collector_instance_id: "agent-1".to_string(),
            host_id: "host-1".to_string(),
            host_name: Some("vm-1".to_string()),
            kernel: "5.15.0".to_string(),
            ifname: "eth0".to_string(),
            ifindex: 2,
            if_mac: Some("52:54:00:00:00:02".to_string()),
            local_addrs: vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))],
        };
        let key = FlowKey {
            direction: Direction::Out,
            protocol: PROTO_TCP,
            src: "10.0.0.1".parse().expect("src"),
            dst: "10.0.0.2".parse().expect("dst"),
            src_port: 50123,
            dst_port: 443,
            icmp_type: None,
            icmp_code: None,
            port_unavailable: false,
        };
        let agg = WindowAgg {
            packets: 13,
            bytes: 1460,
            wire_bytes: None,
            skb_count: 4,
            gso_skb_count: 1,
            dropped: 0,
            truncated: false,
        };
        let local = vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))];
        v2_record_from_window(
            &ctx,
            &key,
            start,
            WINDOW_SECONDS as u32,
            &agg,
            None,
            FlowPlane::Internet,
            None,
            &local,
        )
    }

    /// v2 构造点：schema 闸门 + 来源判定（endpoint/forwarded/无证据）。
    #[test]
    fn v2_record_from_window_adds_origin_and_picks_the_v2_schema_per_plane() {
        use crate::telemetry::flows::origin::{
            CanonicalEndpoint, HandshakePacket, InitiatorEvidence,
        };

        let ctx = WindowCtx {
            collector_instance_id: "agent-1".to_string(),
            host_id: "host-1".to_string(),
            host_name: Some("vm-1".to_string()),
            kernel: "5.15.0".to_string(),
            ifname: "eth0".to_string(),
            ifindex: 2,
            if_mac: Some("52:54:00:00:00:02".to_string()),
            local_addrs: vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))],
        };
        let key = FlowKey {
            direction: Direction::Out,
            protocol: PROTO_TCP,
            src: "10.0.0.1".parse().expect("src"),
            dst: "10.0.0.2".parse().expect("dst"),
            src_port: 50123,
            dst_port: 443,
            icmp_type: None,
            icmp_code: None,
            port_unavailable: false,
        };
        let agg = WindowAgg {
            packets: 13,
            bytes: 1460,
            wire_bytes: None,
            skb_count: 4,
            gso_skb_count: 1,
            dropped: 0,
            truncated: false,
        };
        let local = vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))];
        let evidence = Some(InitiatorEvidence {
            initiator: CanonicalEndpoint {
                addr: "10.0.0.1".parse().expect("initiator"),
                port: 50123,
            },
            packet: HandshakePacket::Syn,
        });

        let internet = v2_record_from_window(
            &ctx,
            &key,
            1_789_469_760,
            WINDOW_SECONDS as u32,
            &agg,
            None,
            FlowPlane::Internet,
            evidence,
            &local,
        );
        assert_eq!(internet.record_schema, "wist.host_flow/v2");
        assert_eq!(internet.validate(), Ok(()));
        assert_eq!(internet.traffic_role, "endpoint");
        assert_eq!(internet.instigated_by, "local");
        assert_eq!(internet.initiated_direction, "out");
        assert_eq!(internet.tcp_flags.as_deref(), Some("syn"));

        let full = v2_record_from_window(
            &ctx,
            &key,
            1_789_469_760,
            WINDOW_SECONDS as u32,
            &agg,
            None,
            FlowPlane::Full,
            evidence,
            &local,
        );
        assert_eq!(full.record_schema, "wist.nic_flow/v2");
        assert_eq!(full.validate(), Ok(()));

        // 两端都不是本机（转发）+ 无证据：instigated 恒 unknown。
        let other_local = vec![IpAddr::V4(Ipv4Addr::new(192, 168, 99, 1))];
        let forwarded = v2_record_from_window(
            &ctx,
            &key,
            1_789_469_760,
            WINDOW_SECONDS as u32,
            &agg,
            None,
            FlowPlane::Internet,
            evidence,
            &other_local,
        );
        assert_eq!(forwarded.traffic_role, "forwarded");
        assert_eq!(forwarded.instigated_by, "unknown");
        assert_eq!(forwarded.initiated_direction, "out");
    }

    async fn tcp_listener() -> Option<(TcpListener, u16)> {
        match TcpListener::bind("127.0.0.1:0").await {
            Ok(listener) => {
                let port = listener.local_addr().expect("addr").port();
                Some((listener, port))
            }
            // 沙箱里不允许监听：跳过（与既有上行测试同一处理）。
            Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => None,
            Err(err) => panic!("bind listener: {err}"),
        }
    }

    fn drain(listener: TcpListener) -> tokio::task::JoinHandle<String> {
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let mut body = Vec::new();
            let mut buf = vec![0u8; 4096];
            loop {
                let n = socket.read(&mut buf).await.expect("read");
                if n == 0 {
                    break;
                }
                body.extend_from_slice(&buf[..n]);
            }
            String::from_utf8_lossy(&body).into_owned()
        })
    }

    /// 等采集层把帧交过来：**必须有上限**。
    ///
    /// 真机验收里「环境不满足」应当是失败/跳过，而不是把整个 CI 挂住 —— 实测过：
    /// netlink 路径在某些 runner 上一条帧都拿不到，没有上限的 `server.await`
    /// 会一直等下去（20 分钟才被人工取消）。
    /// 失败信息里带 `attach_path`，现场一眼能看出走的是哪条路径。
    #[cfg(all(target_os = "linux", have_flow_bpf))]
    async fn await_frames(server: tokio::task::JoinHandle<String>) -> String {
        match tokio::time::timeout(std::time::Duration::from_secs(30), server).await {
            Ok(Ok(body)) => body,
            Ok(Err(err)) => panic!("收帧任务失败：{err}"),
            Err(_) => panic!(
                "30s 内一条帧都没收到（attach_path={}）：采集器可能没挂上，\
                 或挂上了但没看到这条流量",
                crate::telemetry::flows::attach_path()
            ),
        }
    }

    /// 一帧人工构造的待发记录（用于队列机制的单测，不需要真跑完那条链路）。
    fn queued(seq: u64, bytes: usize) -> PendingFrame {
        PendingFrame {
            envelope: DataFrame::new("agent-1", "2026-12-09T00:00:00Z", seq),
            body: vec![b'x'; bytes.saturating_sub(FRAME_ENVELOPE_BYTES)],
            enqueued_at: Instant::now(),
            bytes,
            failed_attempts: 0,
            sysmon_cursor: None,
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn every_collected_record_becomes_one_flow_frame() {
        let Some((listener, port)) = tcp_listener().await else {
            return;
        };
        let server = drain(listener);
        let mut sink = TelemetryRecordSink::Tcp(TcpRecordSink::new(
            "127.0.0.1".to_string(),
            port,
            TcpFraming::Line,
        ));
        let state_dir = temp_dir("flow-uplink");
        let seq_path = log_seq_state::path_for(&state_dir);
        let mut next_seq = 0u64;
        let frames = encode_flow_frames(
            "agent-1",
            &[record(1_700_000_040), record(1_700_000_100)],
            None,
            &mut next_seq,
            &seq_path,
        )
        .await
        .expect("encode");

        let mut runtime = FlowRuntime::new(FlowScope::All, test_limits());
        let mut report = FlowReport::default();
        runtime.push_pending(frames, &mut report);
        runtime.drain_pending(&mut sink, &mut report).await;

        assert_eq!(report.delivered, 2);
        assert_eq!(report.retried, 0, "首发送达不算「重发救回」");
        assert_eq!(report.overflow_dropped, 0);
        assert!(runtime.pending.is_empty());
        drop(sink);

        let body = server.await.expect("join");
        assert_eq!(body.lines().count(), 2, "一条记录一帧：{body}");
        // 信封只有 schema/agent/ts/seq（设计 §5.1），正文才是记录。
        assert!(body.contains("\"schema\":\"v1\""), "{body}");
        assert!(body.contains("\"agent\":\"agent-1\""), "{body}");
        assert!(body.contains("\"seq\":0"), "{body}");
        assert!(body.contains("\"seq\":1"), "{body}");
        assert_eq!(body.matches(" FLOW: ").count(), 2, "{body}");
        for marker in [" LOGRAW: ", " METRICS: ", " OBSFACT: ", " DSNAP: "] {
            assert!(!body.contains(marker), "不能蹭 {marker}：{body}");
        }
        assert!(
            body.contains("\"record_schema\":\"wist.host_flow/v2\""),
            "{body}"
        );
        assert!(body.contains("\"direction\":\"out\""), "{body}");
        assert!(body.contains("\"srcport\":\"50123\""), "{body}");
    }

    /// Sysmon 记录复用同一套 FLOW 帧 / origin / seq / 待发队列；游标只在真的写出去后记到
    /// 「待落盘」里，再由 tick 末尾原子落盘（本测试直接调落盘入口）。
    #[tokio::test(flavor = "current_thread")]
    async fn sysmon_records_reuse_flow_frames_and_advance_the_cursor_after_delivery() {
        use crate::telemetry::eventlog::RawEvent;
        use crate::telemetry::flows::sysmon::{SysmonFlowCtx, record_from_event};

        let Some((listener, port)) = tcp_listener().await else {
            return;
        };
        let server = drain(listener);
        let mut sink = TelemetryRecordSink::Tcp(TcpRecordSink::new(
            "127.0.0.1".to_string(),
            port,
            TcpFraming::Line,
        ));
        let state_dir = temp_dir("sysmon-flow-uplink");
        let seq_path = log_seq_state::path_for(&state_dir);
        let mut next_seq = 0u64;

        let ctx = SysmonFlowCtx {
            collector_instance_id: "agent-1",
            host_id: "host-1",
            host_name: Some("WIN-OFFICE-01"),
        };
        let raw_event = |record_id: u64| RawEvent {
            channel: wist_contracts::sysmon_flow::CHANNEL_SYSMON_OPERATIONAL.to_string(),
            record_id,
            provider: "Microsoft-Windows-Sysmon".to_string(),
            event_id: wist_contracts::sysmon_flow::EVENT_ID_NETWORK_CONNECTION,
            data_fields: BTreeMap::from([
                ("UtcTime".to_string(), "2026-12-20 07:00:00.123".to_string()),
                ("Protocol".to_string(), "tcp".to_string()),
                ("Initiated".to_string(), "true".to_string()),
                ("SourceIp".to_string(), "10.0.0.5".to_string()),
                ("SourcePort".to_string(), "50123".to_string()),
                ("DestinationIp".to_string(), "93.184.216.34".to_string()),
                ("DestinationPort".to_string(), "443".to_string()),
            ]),
            ..RawEvent::default()
        };
        let records: Vec<wist_contracts::sysmon_flow::SysmonFlowRecord> = [1_000u64, 1_001]
            .iter()
            .filter_map(|record_id| record_from_event(&raw_event(*record_id), &ctx))
            .collect();
        assert_eq!(records.len(), 2);

        let origin = UnitOriginMeta {
            family: "NetworkFlow".to_string(),
            unit_id: "windows-sysmon-flow".to_string(),
            sensitivity: None,
        };
        let origins = vec![Some(origin); records.len()];
        let mut frames = encode_flow_frames(
            "agent-1",
            &records,
            Some(&origins),
            &mut next_seq,
            &seq_path,
        )
        .await
        .expect("encode");
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].envelope.family, "NetworkFlow");
        assert_eq!(frames[0].envelope.unit, "windows-sysmon-flow");
        let body: wist_contracts::sysmon_flow::SysmonFlowRecord =
            serde_json::from_slice(&frames[0].body).expect("body");
        assert_eq!(body.validate(), Ok(()));
        assert_eq!(body.event_record_id, 1_000);

        let run_id = "work-NetworkFlow-windows-sysmon-flow-sysmon";
        for (frame, record) in frames.iter_mut().zip(records.iter()) {
            frame.sysmon_cursor = Some((run_id.to_string(), record.event_record_id));
        }
        let mut runtime = FlowRuntime::new(FlowScope::All, test_limits());
        let mut report = FlowReport::default();
        runtime.push_pending(frames, &mut report);
        assert!(
            runtime.sysmon_delivered_cursors.is_empty(),
            "入队不等于交付，游标不能提前前进"
        );
        runtime.drain_pending(&mut sink, &mut report).await;
        assert_eq!(report.delivered, 2);
        assert_eq!(
            runtime.sysmon_delivered_cursors.get(run_id),
            Some(&1_001),
            "只记最高已交付 EventRecordID"
        );
        runtime.persist_sysmon_cursors(&state_dir).await;
        assert_eq!(
            sysmon_flow_state::load_async(&state_dir, run_id)
                .await
                .expect("load")
                .expect("cursor"),
            1_001
        );
        drop(sink);

        let body = server.await.expect("join");
        assert_eq!(body.lines().count(), 2, "一条记录一帧：{body}");
        assert_eq!(body.matches(" FLOW: ").count(), 2, "{body}");
        assert!(
            body.contains("\"record_schema\":\"wist.sysmon_flow/v1\""),
            "{body}"
        );
        assert!(body.contains("\"event_record_id\":1000"), "{body}");
        assert!(body.contains("\"family\":\"NetworkFlow\""), "{body}");
        assert!(body.contains("\"unit\":\"windows-sysmon-flow\""), "{body}");
    }

    /// 通道/权限失败必须落到采集状态闭集的对应原因，不能都塌成 run_failed。
    #[cfg(windows)]
    #[test]
    fn sysmon_eventlog_failures_map_to_the_closed_reason_set() {
        use crate::telemetry::eventlog_windows::EvtFailure;

        let cases: Vec<(EvtFailure, &'static str)> = vec![
            (
                EvtFailure::Permission("denied".into()),
                collection_reason_kind::PERMISSION,
            ),
            (
                EvtFailure::ChannelMissing("missing".into()),
                collection_reason_kind::CHANNEL_MISSING,
            ),
            (
                EvtFailure::ChannelDisabled("disabled".into()),
                collection_reason_kind::CHANNEL_DISABLED,
            ),
            (
                EvtFailure::AuditPolicyOff("off".into()),
                collection_reason_kind::AUDIT_POLICY_OFF,
            ),
            (
                EvtFailure::Other(std::io::Error::other("boom")),
                collection_reason_kind::RUN_FAILED,
            ),
        ];
        for (err, expected) in cases {
            let failure = sysmon_read_failure(err);
            assert_eq!(failure.kind, expected);
            assert_eq!(failure.subject, "sysmon_flow");
            assert!(failure.plane.is_none());
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn flow_frames_carry_origin_sensitivity_and_mask_secret_fields() {
        let state_dir = temp_dir("flow-origin");
        let seq_path = log_seq_state::path_for(&state_dir);
        let mut next_seq = 0u64;
        let sensitivity = wist_contracts::work::UnitSensitivity {
            impact_scope: "organization".to_string(),
            exploitability: "high_cost".to_string(),
            policy_tier: "restricted".to_string(),
            redaction_groups: vec!["secrets_strict".to_string()],
        };
        let origin = UnitOriginMeta {
            family: "NetworkFlow".to_string(),
            unit_id: "linux-host-flow".to_string(),
            sensitivity: Some(sensitivity.clone()),
        };
        let mut record = record(1_700_000_040);
        record.host_name = Some("sk-0123456789abcdefghijklmnop".to_string());
        let frames = encode_flow_frames(
            "agent-1",
            &[record],
            Some(&[Some(origin)]),
            &mut next_seq,
            &seq_path,
        )
        .await
        .expect("encode");
        assert_eq!(frames.len(), 1);
        let frame = &frames[0];
        assert_eq!(frame.envelope.family, "NetworkFlow");
        assert_eq!(frame.envelope.unit, "linux-host-flow");
        assert_eq!(frame.envelope.sensitivity, Some(sensitivity));
        let body = String::from_utf8_lossy(&frame.body);
        assert!(
            body.contains("\"host_name\":\"[redacted:token.openai]\""),
            "{body}"
        );
        assert!(!body.contains("sk-0123456789"), "{body}");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn encoding_persists_the_seq_high_water_mark_before_sending() {
        let state_dir = temp_dir("flow-seq");
        let seq_path = log_seq_state::path_for(&state_dir);
        let mut next_seq = 7u64;

        let frames = encode_flow_frames(
            "agent-1",
            &[record(1_700_000_040)],
            None,
            &mut next_seq,
            &seq_path,
        )
        .await
        .expect("encode");

        assert_eq!(next_seq, 8);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].envelope.seq, 7);
        let persisted = log_seq_state::load_or_default_async(&seq_path)
            .await
            .expect("load seq");
        assert_eq!(persisted, 8, "先落盘高水位再发送：崩溃只浪费号，不回退");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_zero_byte_failure_keeps_every_frame_queued() {
        // 拿一个「刚释放、确定没人监听」的端口：connect 会立刻被拒，不依赖 5s 超时。
        let port = match TcpListener::bind("127.0.0.1:0").await {
            Ok(listener) => {
                let port = listener.local_addr().expect("addr").port();
                drop(listener);
                port
            }
            Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => return,
            Err(err) => panic!("bind listener: {err}"),
        };
        let mut sink = TelemetryRecordSink::Tcp(TcpRecordSink::new(
            "127.0.0.1".to_string(),
            port,
            TcpFraming::Line,
        ));
        let state_dir = temp_dir("flow-uplink-down");
        let seq_path = log_seq_state::path_for(&state_dir);
        let mut next_seq = 0u64;
        let frames = encode_flow_frames(
            "agent-1",
            &[record(1_700_000_040), record(1_700_000_100)],
            None,
            &mut next_seq,
            &seq_path,
        )
        .await
        .expect("encode");

        let mut runtime = FlowRuntime::new(FlowScope::All, test_limits());
        let mut report = FlowReport::default();
        runtime.push_pending(frames, &mut report);
        runtime.drain_pending(&mut sink, &mut report).await;

        // 关键：零字节失败**一条都不能丢** —— 它们还等着重发。
        assert_eq!(report.delivered, 0, "连不上时一帧都没送出去");
        assert_eq!(
            report.unretryable_dropped, 0,
            "零字节失败不属于「不能重发」"
        );
        assert_eq!(report.expired_dropped, 0);
        assert_eq!(runtime.pending.len(), 2, "两帧都留在队列里等重发");
        assert!(!report.failures.is_empty(), "写失败必须让采集面看得见");
        assert_eq!(
            runtime.counters.uplink_failures, 1,
            "一次写失败算一次失败（不是每帧一条）"
        );

        // 取号照旧前移并落盘：崩溃只浪费号，不会回退撞号。
        assert_eq!(next_seq, 2);
        let persisted = log_seq_state::load_or_default_async(&seq_path)
            .await
            .expect("load seq");
        assert_eq!(persisted, 2);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_frame_that_failed_before_counts_as_retried_when_it_lands() {
        let Some((listener, port)) = tcp_listener().await else {
            return;
        };
        let server = drain(listener);
        let mut sink = TelemetryRecordSink::Tcp(TcpRecordSink::new(
            "127.0.0.1".to_string(),
            port,
            TcpFraming::Line,
        ));
        let state_dir = temp_dir("flow-retried");
        let seq_path = log_seq_state::path_for(&state_dir);
        let mut next_seq = 0u64;
        let mut frames = encode_flow_frames(
            "agent-1",
            &[record(1_700_000_040)],
            None,
            &mut next_seq,
            &seq_path,
        )
        .await
        .expect("encode");
        // 模拟上一拍写失败过：重发成功后应当记成「救回」，而不是新采集。
        frames[0].failed_attempts = 1;

        let mut runtime = FlowRuntime::new(FlowScope::All, test_limits());
        let mut report = FlowReport::default();
        runtime.push_pending(frames, &mut report);
        runtime.drain_pending(&mut sink, &mut report).await;

        assert_eq!(report.delivered, 1);
        assert_eq!(report.retried, 1, "失败过的帧送达才算「重发救回」");
        assert_eq!(report.flushed, 0, "重发不进采集量");
        drop(sink);
        let body = server.await.expect("join");
        assert!(body.contains("\"seq\":0"), "重发用原号：{body}");
    }

    /// 队列满了丢**最旧**的：越新的记录越可能落在下游聚合窗口里。
    #[test]
    fn overflow_drops_the_oldest_and_keeps_the_newest() {
        let mut runtime = FlowRuntime::new(FlowScope::All, test_limits());
        runtime.uplink.max_records = 2;
        let mut report = FlowReport::default();

        runtime.push_pending(vec![queued(0, 512), queued(1, 512)], &mut report);
        assert_eq!(report.overflow_dropped, 0);
        runtime.push_pending(vec![queued(2, 512)], &mut report);

        assert_eq!(report.overflow_dropped, 1, "只丢一条（最旧的）");
        let seqs: Vec<u64> = runtime.pending.iter().map(|f| f.envelope.seq).collect();
        assert_eq!(seqs, vec![1, 2], "留下的是更新的两帧");
        assert_eq!(runtime.pending_bytes, 1024, "被丢的那条也要从字节数里扣掉");
    }

    /// 字节上限与条数上限是两道闸：任何一道超了都要开始丢最旧。
    #[test]
    fn overflow_also_respects_the_byte_cap() {
        let mut runtime = FlowRuntime::new(FlowScope::All, test_limits());
        runtime.uplink.max_bytes = 1024;
        let mut report = FlowReport::default();

        runtime.push_pending(vec![queued(0, 512), queued(1, 512)], &mut report);
        runtime.push_pending(vec![queued(2, 512)], &mut report);

        assert_eq!(report.overflow_dropped, 1);
        assert_eq!(runtime.pending.len(), 2);
        assert!(runtime.pending_bytes <= 1024, "{}", runtime.pending_bytes);
    }

    /// 超过存活时间的记录直接丢：发出去也不会被下游聚合（回看窗口更短）。
    #[test]
    fn expired_frames_are_dropped_from_the_front() {
        let mut runtime = FlowRuntime::new(FlowScope::All, test_limits());
        // `Duration::ZERO` = 入队即过期（比伪造一个 30 分钟前的 `Instant` 更稳）。
        runtime.uplink.max_age = Duration::ZERO;
        let mut report = FlowReport::default();
        runtime.push_pending(vec![queued(0, 512), queued(1, 512)], &mut report);

        runtime.expire_pending(&mut report);

        assert_eq!(report.expired_dropped, 2);
        assert!(runtime.pending.is_empty());
        assert_eq!(runtime.pending_bytes, 0);
    }

    /// 一拍最多重发多少帧是**硬上限**：不设限时一次断链恢复会把主循环钉住。
    ///
    /// （其余帧留在队里，不丢——只是下一拍继续。）
    #[tokio::test(flavor = "current_thread")]
    async fn one_tick_retries_at_most_the_per_tick_cap() {
        let Some((listener, port)) = tcp_listener().await else {
            return;
        };
        let server = drain(listener);
        let mut sink = TelemetryRecordSink::Tcp(TcpRecordSink::new(
            "127.0.0.1".to_string(),
            port,
            TcpFraming::Line,
        ));
        let mut runtime = FlowRuntime::new(FlowScope::All, test_limits());
        let mut report = FlowReport::default();
        let overflow = 2u64;
        let frames: Vec<PendingFrame> = (0..MAX_RETRY_FRAMES_PER_TICK as u64 + overflow)
            .map(|seq| queued(seq, 512))
            .collect();
        runtime.push_pending(frames, &mut report);

        runtime.drain_pending(&mut sink, &mut report).await;

        assert_eq!(report.delivered, MAX_RETRY_FRAMES_PER_TICK);
        assert_eq!(runtime.pending.len(), overflow as usize, "剩下的留到下一拍");
        assert!(runtime.pending_bytes > 0);
        drop(sink);
        let _ = server.await;
    }

    /// 待命 / 终态时队列被清空，`status.json` 里的 pending 也必须归零：
    /// 否则诊断会永远显示「还欠着 N 条」，而它们其实已经被计过丢弃了。
    #[test]
    fn going_idle_zeroes_a_stale_pending_snapshot() {
        let mut runtime = FlowRuntime::new(FlowScope::All, test_limits());
        // 模拟上一拍落盘的值（此刻队列已排空）。
        runtime.counters.records_pending = 7;
        runtime.counters.pending_bytes = 4_096;
        runtime.counters.pending_oldest_age_secs = 900;

        runtime.release_for_idle();

        assert_eq!(runtime.counters.records_pending, 0);
        assert_eq!(runtime.counters.pending_bytes, 0);
        assert_eq!(runtime.counters.pending_oldest_age_secs, 0);
        // 没有真的丢东西：不能凭空多出丢弃计数。
        assert_eq!(runtime.counters.uplink_dropped_records, 0);
        assert_eq!(runtime.counters.expired_dropped_records, 0);
    }

    /// 不变量：采集量 = 送达 + 在途 + 最终丢弃（同一拍末读才成立）。
    #[test]
    fn the_four_way_invariant_holds_across_a_failed_batch() {
        let mut runtime = FlowRuntime::new(FlowScope::All, test_limits());
        runtime.uplink.max_records = 2;
        let mut report = FlowReport {
            flushed: 5,
            delivered: 2,
            retried: 1,
            overflow_dropped: 1,
            expired_dropped: 0,
            unretryable_dropped: 0,
            pending_records: 2,
            ..Default::default()
        };
        report.uplink_dropped_records =
            report.overflow_dropped + report.expired_dropped + report.unretryable_dropped;
        runtime.absorb(&report);

        let c = &runtime.counters;
        assert_eq!(c.records_flushed, 5);
        assert_eq!(c.windows_sent, 2);
        assert_eq!(c.uplink_retried_records, 1);
        assert_eq!(c.uplink_dropped_records, 1);
        assert_eq!(c.records_pending, 2);
        assert_eq!(
            c.records_flushed,
            c.windows_sent + c.records_pending + c.uplink_dropped_records
        );
    }

    #[test]
    fn window_shape_reports_truncated_start_and_forced_windows() {
        let mut runtime = FlowRuntime::new(FlowScope::All, test_limits());
        // 桶号就是 UTC 整分序号：窗口起点 = 桶号 × 60（两者必须自洽）。
        let bucket = 1_700_000_040u64 / WINDOW_SECONDS;
        let window = window_of_bucket(bucket);
        assert_eq!(window, 1_700_000_040);
        // 采集器在 `:30` 才起来 → 那个窗口只覆盖后 30 秒。
        runtime.cut = Some(WindowCut {
            bucket,
            from_secs: 1_700_000_070,
            reason: PartialReason::AgentStart,
        });
        assert_eq!(
            runtime.window_shape(bucket, window, 1_700_000_300, None),
            (Some(PartialReason::AgentStart), 30)
        );
        // 同一个窗口若被**停采**切走：只覆盖到停采那一刻（不能声称采到了窗口结束）。
        assert_eq!(
            runtime.window_shape(bucket, window, 1_700_000_080, Some(PartialReason::Paused)),
            (Some(PartialReason::AgentStart), 10)
        );

        // 已经 settle 的窗口：完整 60 秒，不带 partial（即使这拍是强制 flush）。
        assert_eq!(
            runtime.window_shape(bucket + 2, window + 120, 1_700_000_300, None),
            (None, 60)
        );
        assert_eq!(
            runtime.window_shape(
                bucket + 2,
                window + 120,
                1_700_000_300,
                Some(PartialReason::Paused)
            ),
            (None, 60)
        );

        // 停采时被强制取出的在途窗口：覆盖 [窗口开始, 现在)。
        let in_flight = window_of_bucket(bucket + 3);
        assert_eq!(in_flight, 1_700_000_220);
        assert_eq!(
            runtime.window_shape(
                bucket + 3,
                in_flight,
                1_700_000_250,
                Some(PartialReason::Paused)
            ),
            (Some(PartialReason::Paused), 30)
        );
    }

    /// 墙钟跳变：用**旧锚点**的单调秒外推的时间判断，单调没动、墙钟回拨也不能当成正常。
    #[test]
    fn a_wall_clock_jump_is_detected_against_the_monotonic_clock() {
        let mut runtime = FlowRuntime::new(FlowScope::All, test_limits());
        // 锚点：(墙钟 1_700_000_100, 单调 600s)。
        runtime.anchor = Some((1_700_000_100, 600));
        // 单调走 3s、墙钟走 3s：正常（慢速纠偏在这个量级）。
        assert_eq!(runtime.clock_jump(1_700_000_103, 603), None);
        // 单调走 63s（跨了一个窗口桶）、墙钟也走 63s：仍正常。
        // 旧实现拿桶差外推会算出 expected=+60，把这里误报成 -57。
        assert_eq!(runtime.clock_jump(1_700_000_163, 663), None);
        // 单调走 63s，墙钟却走了 103s：+40s → 跳变。
        assert_eq!(runtime.clock_jump(1_700_000_203, 663), Some(40));
        // 回拨 210s：负数也要认出来。
        assert_eq!(runtime.clock_jump(1_699_999_953, 663), Some(-210));
        // 没有锚点（刚启动）：无从判定，不报跳变。
        let fresh = FlowRuntime::new(FlowScope::All, test_limits());
        assert_eq!(fresh.clock_jump(1_700_000_010, 663), None);
    }

    /// 回归（issue #51）：跨单调桶边界不得误报跳变（3s 一拍、连续 10 分钟）。
    ///
    /// 旧实现拿窗口桶外推（bucket+1 ⇒ expected+60），而实际只走了 3s，
    /// drift≈-57 命中阈值 —— 每 60s 误报一次，那一拍会把在途桶按「+1 分钟」提前 flush，
    /// 只带出桶刚开始那几秒的增量，并给帧标上 `partial_reason=clock_changed`。
    #[test]
    fn crossing_a_monotonic_bucket_is_not_a_clock_jump() {
        let mut runtime = FlowRuntime::new(FlowScope::All, test_limits());
        // 锚点落在桶边界前 1s（单调 599s ⇒ 桶 9），之后每 3s 一拍。
        runtime.anchor = Some((1_700_000_040, 599));
        // 200 拍 = 600s：期间跨过 9 次单调桶边界、也跨过 9 次 UTC 整分。
        for step in 1..=200u64 {
            let mono = 599 + step * 3;
            let wall = 1_700_000_040 + step * 3;
            assert_eq!(runtime.clock_jump(wall, mono), None, "mono={mono}");
        }
    }

    /// 跳变那一拍照旧时间线给窗口定形：起点由桶号直接决定，但「盖了多少秒」要用
    /// 跳变**前**的现在 —— 用新墙钟会因为前移/回拨而虚增或下溢。
    #[test]
    fn a_jump_shapes_the_window_on_the_old_timeline() {
        let mut runtime = FlowRuntime::new(FlowScope::All, test_limits());
        runtime.anchor = Some((1_700_000_100, 600));
        let jumped_wall = 1_700_000_010; // 回拨 90s
        let old_now = runtime.extrapolated_wall(jumped_wall, 603); // 单调只走了 3s
        assert_eq!(old_now, 1_700_000_103);

        // 窗口起点只看桶号，与「现在」无关。
        let bucket = 1_700_000_040u64 / WINDOW_SECONDS;
        let window = window_of_bucket(bucket);
        assert_eq!(window, 1_700_000_040);

        runtime.cut = Some(WindowCut {
            bucket,
            from_secs: 1_700_000_060,
            reason: PartialReason::ClockChanged,
        });
        // 覆盖到窗口结束（:100）为止：40 秒；按回拨后的墙钟（1_699_999_9xx）算会下溢成 1。
        assert_eq!(
            runtime.window_shape(bucket, window, old_now, Some(PartialReason::ClockChanged)),
            (Some(PartialReason::ClockChanged), 40)
        );
    }

    /// 跳变后的这一窗同样是“截断”的：原因要写成 `clock_changed` 而不是 `agent_start`。
    #[test]
    fn a_clock_changed_window_says_so() {
        let mut runtime = FlowRuntime::new(FlowScope::All, test_limits());
        let bucket = 1_700_000_040u64 / WINDOW_SECONDS;
        let window = window_of_bucket(bucket);
        runtime.cut = Some(WindowCut {
            bucket,
            from_secs: 1_700_000_070,
            reason: PartialReason::ClockChanged,
        });
        assert_eq!(
            runtime.window_shape(bucket, window, 1_700_000_300, None),
            (Some(PartialReason::ClockChanged), 30)
        );
    }

    /// 计数器是**累计**的（每拍增量并进去），diagnose 读的就是它们。
    #[test]
    fn counters_accumulate_from_each_report() {
        let mut runtime = FlowRuntime::new(FlowScope::All, test_limits());
        runtime.absorb(&FlowReport {
            delivered: 5,
            flushed: 8,
            uplink_dropped_records: 3,
            kernel_dropped_packets: 13,
            flush_capped: true,
            late_dropped: 2,
            truncated_windows: 1,
            lost_records: 3,
            ..Default::default()
        });
        runtime.absorb(&FlowReport {
            delivered: 1,
            flushed: 2,
            uplink_dropped_records: 1,
            ..Default::default()
        });
        assert_eq!(runtime.counters.windows_sent, 6);
        assert_eq!(runtime.counters.records_flushed, 10);
        assert_eq!(runtime.counters.uplink_dropped_records, 4);
        assert_eq!(runtime.counters.kernel_dropped_packets, 13);
        assert_eq!(runtime.counters.flush_capped, 1);
        assert_eq!(runtime.counters.late_dropped, 2);
        assert_eq!(runtime.counters.truncated_windows, 1);
        assert_eq!(runtime.counters.lost_records, 3);
        // 不变量：切出的记录 = 送达 + 在途 + 最终丢弃（三个量同一拍末读）。
        assert_eq!(
            runtime.counters.records_flushed,
            runtime.counters.windows_sent
                + runtime.counters.records_pending
                + runtime.counters.uplink_dropped_records
        );
    }

    /// `state/flows/status.json` 是 `agentd diagnose` 的唯一数据源：失败面要写进去，
    /// 而且**签名没变就不重复落盘**（否则每 3s 一次 fsync）。
    #[tokio::test(flavor = "current_thread")]
    async fn the_status_file_records_failures_without_rewriting_every_tick() {
        let state_dir = temp_dir("flow-status");
        let mut sink =
            TelemetryRecordSink::File(FileRecordSink::new(state_dir.join("records.jsonl")));
        let mut runtime = FlowRuntime::new(FlowScope::All, test_limits());
        let mut next_seq = 0u64;
        let work = flow_grant();

        let _ = runtime
            .tick(
                &work,
                &host_ctx("host-1", "vm-1"),
                &mut sink,
                &mut next_seq,
                &state_dir,
            )
            .await;

        let path = flows_state::path_for(&state_dir);
        let status = flows_state::load(&path).expect("load").expect("status");
        assert!(!status.collecting, "file 输出下不采");
        assert!(
            status
                .last_error
                .as_deref()
                .is_some_and(|error| error.contains("target_not_ready")),
            "{status:?}"
        );

        // 同一失败面再跑一拍：签名没变 → 不重写。
        let written_at = runtime.last_status_at.expect("first write");
        let _ = runtime
            .tick(
                &work,
                &host_ctx("host-1", "vm-1"),
                &mut sink,
                &mut next_seq,
                &state_dir,
            )
            .await;
        assert_eq!(
            runtime.last_status_at,
            Some(written_at),
            "签名没变就不该重复落盘"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_file_output_is_reported_instead_of_collecting_silently() {
        let state_dir = temp_dir("flow-file-output");
        let mut sink =
            TelemetryRecordSink::File(FileRecordSink::new(state_dir.join("records.jsonl")));
        let mut runtime = FlowRuntime::new(FlowScope::All, test_limits());
        let mut next_seq = 0u64;
        let work = flow_grant();

        let report = runtime
            .tick(
                &work,
                &host_ctx("host-1", "vm-1"),
                &mut sink,
                &mut next_seq,
                &state_dir,
            )
            .await;

        assert!(!report.collecting, "file 输出下不采（采了也没处送）");
        assert_eq!(report.delivered, 0);
        assert_eq!(report.failures.len(), 1, "{report:?}");
        assert_eq!(
            report.failures[0].kind,
            collection_reason_kind::TARGET_NOT_READY,
            "要如实说清「无处可送」，不能静默：{report:?}"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn no_grant_means_no_collector_and_no_failure() {
        let state_dir = temp_dir("flow-no-grant");
        let mut sink =
            TelemetryRecordSink::File(FileRecordSink::new(state_dir.join("records.jsonl")));
        let mut runtime = FlowRuntime::new(FlowScope::All, test_limits());
        let mut next_seq = 0u64;

        let report = runtime
            .tick(
                &AppliedWorkGrant::default(),
                &host_ctx("host-1", "vm-1"),
                &mut sink,
                &mut next_seq,
                &state_dir,
            )
            .await;

        assert!(!report.collecting);
        assert!(report.failures.is_empty(), "没授权不是失败：{report:?}");
        assert_eq!(report.flushed, 0);
    }

    /// 没有采集器的平台（macOS / 没 clang 的构建）必须报 `unsupported`，不能静默。
    #[cfg(not(all(target_os = "linux", have_flow_bpf)))]
    #[tokio::test(flavor = "current_thread")]
    async fn a_platform_without_the_collector_reports_unsupported() {
        let Some((listener, port)) = tcp_listener().await else {
            return;
        };
        // 起不来就不会写连接：把 listener 留着，测试结束随作用域关闭。
        let _listener = listener;
        let mut sink = TelemetryRecordSink::Tcp(TcpRecordSink::new(
            "127.0.0.1".to_string(),
            port,
            TcpFraming::Line,
        ));
        let state_dir = temp_dir("flow-not-built");
        let mut runtime = FlowRuntime::new(FlowScope::All, test_limits());
        let mut next_seq = 0u64;

        let report = runtime
            .tick(
                &flow_grant(),
                &host_ctx("host-1", "vm-1"),
                &mut sink,
                &mut next_seq,
                &state_dir,
            )
            .await;

        assert!(!report.collecting);
        assert_eq!(report.failures.len(), 1, "{report:?}");
        assert_eq!(report.failures[0].kind, "unsupported", "{report:?}");
    }

    /// 真机端到端（需 root + 默认路由 + clang）：起采集器 → 真发一个 UDP → 停采 → 收到 ` FLOW: ` 帧。
    ///
    /// 为什么在**停采**时才取：常规 flush 要等窗口结束 2 窗（≥120s）；`flush_all`（停采）能把
    /// 在途窗口立即取出并标 `partial` —— 这正好同时验证了「授权一撤就把窗口切开交出去」。
    ///
    /// 与既有的真机冒烟测试一样标 `#[ignore]`：它要求 root、会 attach 到**真网卡**，
    /// 不能进并行测试集（多个 attach 会互相干扰）。
    #[cfg(all(target_os = "linux", have_flow_bpf))]
    #[ignore = "needs root + a default route + a real NIC; run with --ignored on a Linux host"]
    #[tokio::test(flavor = "current_thread")]
    // 持锁跨 `.await` 是故意的：这把锁就是用来把两个 attach 真网卡的测试串起来的；
    // 同一个 runtime 里没有别的任务会去抢它，不会自锁。
    #[allow(clippy::await_holding_lock)]
    async fn a_real_udp_becomes_a_partial_flow_frame_when_the_grant_is_revoked() {
        let _exclusive = flows::REAL_NIC_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(gateway) = default_gateway() else {
            eprintln!("skip: 本机没有默认路由（无对外网卡，采集器也起不来）");
            return;
        };
        let Some((listener, port)) = tcp_listener().await else {
            eprintln!("skip: 不允许监听本地端口");
            return;
        };
        let server = drain(listener);
        let mut sink = TelemetryRecordSink::Tcp(TcpRecordSink::new(
            "127.0.0.1".to_string(),
            port,
            TcpFraming::Line,
        ));
        let state_dir = temp_dir("flow-real");
        let mut next_seq = 0u64;
        let mut runtime = FlowRuntime::new(FlowScope::All, test_limits());
        let work = flow_grant();

        let started = runtime
            .tick(
                &work,
                &host_ctx("host-real", "vm-real"),
                &mut sink,
                &mut next_seq,
                &state_dir,
            )
            .await;
        if !started.collecting {
            eprintln!("skip: 采集器没起来（需要 root/CAP 与可用内核）：{started:?}");
            return;
        }

        let socket = std::net::UdpSocket::bind("0.0.0.0:0").expect("bind udp");
        let src_port = socket.local_addr().expect("udp local addr").port();
        // 发往默认网关（它一定经被观测网卡出去）；不关心有没有回应。
        for _ in 0..3 {
            socket
                .send_to(b"wist-flow-probe", (gateway, 9))
                .expect("send udp");
        }

        // 撤授权 → 停采（flush_all + 标 partial）→ 上送。
        let stopped = runtime
            .tick(
                &AppliedWorkGrant::default(),
                &host_ctx("host-real", "vm-real"),
                &mut sink,
                &mut next_seq,
                &state_dir,
            )
            .await;
        assert!(!stopped.collecting, "撤授权后必须卸掉采集器");
        drop(sink);

        let body = await_frames(server).await;
        assert!(!body.is_empty(), "停采时应该把在途窗口发出来");
        assert!(body.contains("\"schema\":\"v1\""), "{body}");
        let udp = body
            .lines()
            .filter(|line| line.contains(" FLOW: "))
            .find(|line| {
                line.contains(&format!("\"srcport\":\"{src_port}\""))
                    && line.contains("\"protocol\":\"17\"")
            })
            .unwrap_or_else(|| panic!("没找到这条 UDP 流：{body}"));
        assert!(udp.contains("\"direction\":\"out\""), "{udp}");
        assert!(
            udp.contains("\"partial\":true"),
            "在途窗口要标 partial：{udp}"
        );
        assert!(
            udp.contains("\"partial_reason\":\"agent_start\"")
                || udp.contains("\"partial_reason\":\"paused\""),
            "{udp}"
        );
        assert!(udp.contains("\"window_seconds\":"), "{udp}");
        assert!(udp.contains("\"host_id\":\"host-real\""), "{udp}");
    }

    /// 真机端到端（需 root + 默认路由 + clang）：**同一张卡上的两个面**都要把真流量变成帧。
    ///
    /// 发往**公网**地址（TEST-NET-2，不要求回应）：公网面与全流量面都得留下这条流，
    /// 且两个面的 `packets` / `bytes` 必须逐字段相同 —— 这是「一次解析、按面入账」的直接后果。
    /// 取帧的时机与上一条一样（停采 `flush_all` 把在途窗口取出来），区别只在授权多了
    /// `InterfaceFlow:iface:<网卡>`。
    #[cfg(all(target_os = "linux", have_flow_bpf))]
    #[ignore = "needs root + a default route + a real NIC; run with --ignored on a Linux host"]
    #[tokio::test(flavor = "current_thread")]
    #[allow(clippy::await_holding_lock)]
    async fn a_real_udp_lands_in_both_planes_with_one_shared_parse() {
        let _exclusive = flows::REAL_NIC_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // 观测网卡就是 `HostFlow:auto` 会选的那张（默认可路由出口），拿它的名字构造 `iface:<name>`。
        let Some(ifname) = flows::interfaces()
            .into_iter()
            .find(|iface| iface.is_default_egress && !iface.addrs.is_empty())
            .map(|iface| iface.name)
        else {
            eprintln!("skip: 本机没有默认出口网卡");
            return;
        };
        let Some((listener, port)) = tcp_listener().await else {
            eprintln!("skip: 不允许监听本地端口");
            return;
        };
        let server = drain(listener);
        let mut sink = TelemetryRecordSink::Tcp(TcpRecordSink::new(
            "127.0.0.1".to_string(),
            port,
            TcpFraming::Line,
        ));
        let state_dir = temp_dir("flow-two-planes");
        let mut next_seq = 0u64;
        // 生产口径是 `Internet`（`All` 只给真机调试用，它会把 `auto` 选中的网卡也扔进全流量面 ——
        // 那样就看不出两个面各出一份了）。
        let mut runtime = FlowRuntime::new(FlowScope::Internet, test_limits());
        let target = format!("iface:{ifname}");
        let work = grant_with(&[("HostFlow", "auto"), ("InterfaceFlow", target.as_str())]);

        let started = runtime
            .tick(
                &work,
                &host_ctx("host-real", "vm-real"),
                &mut sink,
                &mut next_seq,
                &state_dir,
            )
            .await;
        if !started.collecting {
            eprintln!("skip: 采集器没起来（需要 root/CAP 与可用内核）：{started:?}");
            return;
        }

        let socket = std::net::UdpSocket::bind("0.0.0.0:0").expect("bind udp");
        let src_port = socket.local_addr().expect("udp local addr").port();
        // 公网对端：网段不可达不影响断言，包一定要经这张卡出去（两端都不是私网 = 公网面也留）。
        let peer: Ipv4Addr = "198.51.100.7".parse().expect("peer ip");
        for _ in 0..3 {
            socket
                .send_to(b"wist-flow-probe", (peer, 9))
                .expect("send udp");
            std::thread::sleep(std::time::Duration::from_millis(20));
        }

        let stopped = runtime
            .tick(
                &AppliedWorkGrant::default(),
                &host_ctx("host-real", "vm-real"),
                &mut sink,
                &mut next_seq,
                &state_dir,
            )
            .await;
        assert!(!stopped.collecting, "撤授权后必须卸掉采集器");
        drop(sink);

        let body = await_frames(server).await;
        let mine: Vec<&str> = body
            .lines()
            .filter(|line| line.contains(" FLOW: "))
            .filter(|line| line.contains(&format!("\"srcport\":\"{src_port}\"")))
            .collect();
        let frame_for = |schema: &str| -> &str {
            mine.iter()
                .copied()
                .find(|line| line.contains(&format!("\"record_schema\":\"{schema}\"")))
                .unwrap_or_else(|| panic!("{schema} 没出现（同一个五元组）：{body}"))
        };
        let internet = frame_for("wist.host_flow/v2");
        let full = frame_for("wist.nic_flow/v2");
        for line in [internet, full] {
            assert!(line.contains(&format!("\"ifname\":\"{ifname}\"")), "{line}");
            assert!(line.contains("\"direction\":\"out\""), "{line}");
            assert!(line.contains("\"protocol\":\"17\""), "{line}");
        }

        // 共享解析的判据：两面的报文数与字节数逐字段相同（差一个字节就说明有面重复扣/重复算）。
        let json = |line: &str| -> serde_json::Value {
            let (_, flow_body) = line.split_once(" FLOW: ").expect("frame");
            serde_json::from_str(flow_body).expect("flow body json")
        };
        let (a, b) = (json(internet), json(full));
        assert_eq!(a["srcaddr"], b["srcaddr"]);
        assert_eq!(a["dstaddr"], b["dstaddr"]);
        assert_eq!(a["packets"], b["packets"], "{internet}\n{full}");
        assert_eq!(a["bytes"], b["bytes"], "{internet}\n{full}");
        // `--nocapture` 时把两条记录打出来：现场核对「同一批包、两个面」最直接。
        eprintln!("two-plane frames:\n{internet}\n{full}");
    }

    /// 真机端到端（需 root + 默认路由 + clang）：停机收尾要把在途窗口标 `shutdown` 发出去。
    ///
    /// 这是 SIGTERM 路径下半段（信号本身由 `ShutdownSignal` 负责，不好在单测里自杀）。
    #[cfg(all(target_os = "linux", have_flow_bpf))]
    #[ignore = "needs root + a default route + a real NIC; run with --ignored on a Linux host"]
    #[tokio::test(flavor = "current_thread")]
    #[allow(clippy::await_holding_lock)]
    async fn a_graceful_shutdown_flushes_the_in_flight_window() {
        let _exclusive = flows::REAL_NIC_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(gateway) = default_gateway() else {
            eprintln!("skip: 本机没有默认路由");
            return;
        };
        let Some((listener, port)) = tcp_listener().await else {
            eprintln!("skip: 不允许监听本地端口");
            return;
        };
        let server = drain(listener);
        let mut sink = TelemetryRecordSink::Tcp(TcpRecordSink::new(
            "127.0.0.1".to_string(),
            port,
            TcpFraming::Line,
        ));
        let state_dir = temp_dir("flow-shutdown");
        let mut next_seq = 0u64;
        let mut runtime = FlowRuntime::new(FlowScope::All, test_limits());

        let started = runtime
            .tick(
                &flow_grant(),
                &host_ctx("host-real", "vm-real"),
                &mut sink,
                &mut next_seq,
                &state_dir,
            )
            .await;
        if !started.collecting {
            eprintln!("skip: 采集器没起来（需要 root/CAP 与可用内核）：{started:?}");
            return;
        }

        let socket = std::net::UdpSocket::bind("0.0.0.0:0").expect("bind udp");
        let src_port = socket.local_addr().expect("udp local addr").port();
        for _ in 0..3 {
            socket
                .send_to(b"wist-flow-probe", (gateway, 9))
                .expect("send udp");
        }

        runtime
            .shutdown(Some(&mut sink), &mut next_seq, &state_dir)
            .await;
        drop(sink);

        let body = await_frames(server).await;
        let udp = body
            .lines()
            .filter(|line| line.contains(" FLOW: "))
            .find(|line| line.contains(&format!("\"srcport\":\"{src_port}\"")))
            .unwrap_or_else(|| panic!("停机时应该把在途窗口发出来：{body}"));
        assert!(udp.contains("\"partial\":true"), "{udp}");
        assert!(
            udp.contains("\"partial_reason\":\"shutdown\"")
                || udp.contains("\"partial_reason\":\"agent_start\""),
            "{udp}"
        );
    }

    /// 默认网关（v4）：`/proc/net/route` 里 dest=0 且带 RTF_UP 的那条。
    ///
    /// `/proc/net/route` 里的地址是「按小端打印的 32 位值」，要 `u32::from_be`。
    #[cfg(all(target_os = "linux", have_flow_bpf))]
    fn default_gateway() -> Option<Ipv4Addr> {
        let text = std::fs::read_to_string("/proc/net/route").ok()?;
        for line in text.lines().skip(1) {
            let mut fields = line.split_whitespace();
            let _iface = fields.next()?;
            let dest = fields.next()?;
            let gateway = fields.next()?;
            if dest == "00000000" {
                let raw = u32::from_str_radix(gateway, 16).ok()?;
                let addr = Ipv4Addr::from(raw.to_be());
                return (!addr.is_unspecified()).then_some(addr);
            }
        }
        None
    }
}

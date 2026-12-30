//! 网关授权的工作（agentd 侧的**应用视图**）与折算。
//!
//! 与 `discovery::policy::AppliedDiscoveryPolicy` 同一路子：网关给的是**期望状态**
//! （一份授权快照），这里把它折算成 agentd 真能执行的东西 —— 日志采集任务、
//! 指标上送的开关与周期。HTTP 拉取/确认在 `runtime::daemon` 里（与发现策略一致）。
//!
//! 三条规矩：
//!   1. **默认不做**：没有授权就没有采集任务，也不往数据面上送指标。
//!      一个不做任务工作的 Agent 不该有"顺手的默认采集"。
//!   2. **暂停 ≠ 撤回**：`paused` 的工作仍被持有（记得版本、保留确认），但折算不出任务；
//!      恢复沿用同一版本，不重新审定。
//!   3. **折算不了就说**：`UnifiedLogPredicate` 这类来源 agentd 现在接不了，`Exporter` 里
//!      **未知 ID**、以及目标不是「可采绝对路径」的（`**` / `~` / 相对路径）同样接不了 ——
//!      都如实记进 `unsupported`，绝不当成"没这回事"，也不造一条永远报错的采集任务。
//!
//! 关于确认（ack）：只对**真正应用了**的工作回报版本。工作参数解析不了就**不回报** ——
//! 网关那边「期望版本一直没被确认」正是漂移的可见形态，回一个确认反而把问题盖住。

use std::collections::BTreeMap;
use std::time::Duration;

use crate::config::agent_config::{AgentConfig, LogFileInputSection};
use crate::telemetry::flows::FlowPlane;
use crate::telemetry::metrics::key_process::OwnedSignature;
use wist_api::work::{
    ACK_WORK_KIND, AckWork, POLL_WORK_KIND, PollWork, REPORT_WORK_RESULT_KIND, ReportWorkResult,
    WorkAccepted, WorkGrant, WorkResultAccepted,
};
use wist_contracts::work::{
    CollectionSourceKind, ExporterEventFilter, OneShotWork, StandingWork, UnitSensitivity,
    WorkSpec, WorkSpecSource, is_known_exporter, parse_exporter_target, parse_key_process_target,
};
use wist_shared::time::now_rfc3339;

use crate::control::enrollment::enrollment_http_client;

/// 「这条来源是不是允许在本机采关键进程指标」。
///
/// 与四个自探域**不是同一条判定**：它们的 `target` 只认 `auto`，
/// 而这里的 `target` 是**签名列表**（`unit:` / `exe:` / `port:` / `cmdline:`）。
pub(crate) fn is_key_process_source(kind: &str, target: &str) -> bool {
    kind == CollectionSourceKind::KeyProcessMetrics.as_str()
        && CollectionSourceKind::KeyProcessMetrics.accepts_target(target)
}

/// 主机流记录来源的 `kind`（与 `wist-contracts` 同一份定义，不再各写一个字符串）。
///
/// 这个 kind 从 `wist-contracts 0.15` 起在契约里算「可执行」，agentd 自本版起也真的接了
/// 采集器（`crate::telemetry::flows`）。所以它**不再**在 [`AppliedWorkGrant::unsupported_units`]
/// 里被静态拦下来 —— 授权就采，采不了由采集层如实报（内核/权限/qdisc/网卡），
/// 见设计 `docs/design/host-ebpf-flow-collection.md` §11。
///
/// 「能不能采」不在这里判：那是**本机能力探测**的事，只有采集层看得到。
pub(crate) const HOST_FLOW_SOURCE_KIND: &str = CollectionSourceKind::HostFlow.as_str();

/// 这条来源是不是「主机流记录」（只看 kind）。
///
/// 不看 `target`：写错目标（如 `eth0`）也要报出来，只是原因不同（见 `unsupported_reason`）。
pub(crate) fn is_host_flow_source(kind: &str) -> bool {
    kind == HOST_FLOW_SOURCE_KIND
}

/// 流记录的 `target` 是不是「由本机自选网卡」（空或 `auto`）。
///
/// 这个判定有**两个**消费者（[`AppliedWorkGrant::flow_grants`] 与
/// [`AppliedWorkGrant::unsupported_units`]），写两份就会漂移成「授权了但判成 unsupported」。
/// 口径本身在契约里（`accepts_target`）—— 这里只给它一个本地的意图名字。
fn is_flow_target_auto(target: &str) -> bool {
    CollectionSourceKind::HostFlow.accepts_target(target)
}

/// 网卡全流量来源的 `kind`（与 `wist-contracts` 同一份定义）。
///
/// 与 [`HOST_FLOW_SOURCE_KIND`] 是两个**采集面**：`HostFlow` 只留「一端是公网」，
/// 这个采指定网卡上的全部 TCP/UDP/ICMP。记录靠 `record_schema` 分流。
pub(crate) const INTERFACE_FLOW_SOURCE_KIND: &str = CollectionSourceKind::InterfaceFlow.as_str();

/// 这条来源是不是「网卡全流量」（只看 kind）。
pub(crate) fn is_interface_flow_source(kind: &str) -> bool {
    kind == INTERFACE_FLOW_SOURCE_KIND
}

/// 从 `InterfaceFlow` 的 target 里取网卡名（`iface:<name>`）；不合法返回 `None`。
///
/// 口径在契约里（[`CollectionSourceKind::accepts_target`] / `parse_interface_flow_target`），
/// 这里只把结果露给调用方 —— 再写一份解析就会与网关漂移。
fn interface_flow_ifname(target: &str) -> Option<&str> {
    wist_contracts::work::parse_interface_flow_target(target).ok()
}

/// 内网关注流量来源的 `kind`（与 `wist-contracts` 同一份定义）。
///
/// 第三个采集面：按平台下发的规则（CIDR/端口）采内网到内网的会话级记录，
/// 记录 schema 为 `wist.internal_flow/v1`。
///
/// 与 `InterfaceFlow` 的差别：
/// - 必须带**规则**（`rule:<id>|cidr:<cidr>...`）：没有规则的「全量内网」等于把整台主机的
///   东西向流量放大上来，而且没有稳定 `rule_id` 可审计；
/// - 记录是**会话级**（`first_seen`/`last_seen`）且携带来源判定，不复用窗口记录。
pub(crate) const WATCH_FLOW_SOURCE_KIND: &str = CollectionSourceKind::WatchFlow.as_str();

/// 这条来源是不是「内网关注流量」（只看 kind）。
pub(crate) fn is_watch_flow_source(kind: &str) -> bool {
    kind == WATCH_FLOW_SOURCE_KIND
}

/// 解析 `WatchFlow` 的 target（非法返回 `None`，由 [`unsupported_reason`] 报出来）。
fn watch_flow_rule(target: &str) -> Option<wist_contracts::work::WatchFlowTarget> {
    wist_contracts::work::parse_watch_flow_target(target).ok()
}

/// Sysmon 网络连接来源的 `kind`（与 `wist-contracts` 同一份定义）。
///
/// 第四个流采集面，只在 Windows 上可采：读 Sysmon Operational 通道的 Event ID 3，
/// 产出 `wist.sysmon_flow/v1` 连接事件记录（不是窗口聚合，没有网卡 / 字节数）。
/// 与 Windows 事件日志导出器是两个独立的采集单元、两套独立游标。
pub(crate) const SYSMON_FLOW_SOURCE_KIND: &str = CollectionSourceKind::SysmonFlow.as_str();

/// 这条来源是不是「Sysmon 网络连接」（只看 kind）。
pub(crate) fn is_sysmon_flow_source(kind: &str) -> bool {
    kind == SYSMON_FLOW_SOURCE_KIND
}

/// 关键进程指标的授权：按哪些签名认。
///
/// 不携带周期：采多密由 [`AppliedWorkGrant::metrics_interval`] 统一算（这个来源也是一个
/// `collect_metrics` 单元），再存一份只会成为两份真相。
#[derive(Debug, Clone)]
pub(crate) struct KeyProcessGrant {
    pub(crate) signatures: Vec<OwnedSignature>,
}

/// 单次拉取/确认请求的超时。
///
/// 两条路径都在主循环里排在采集之前，必须自己封顶 —— 否则网关卡住会连采集一起停。
const WORK_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// Kafka 采集来源的 `kind`（与 `wist-contracts` 同一份定义，不再各写一个字符串）。
pub(crate) const KAFKA_CLUSTER_SOURCE_KIND: &str = CollectionSourceKind::KafkaCluster.as_str();
/// 「这条来源是不是某个自探域」：`kind` 严格相等 + `target` 只认 `auto`。
///
/// 只认 `auto`：端点/协议/机制全部由 agentd 自探。允许工作里写具体地址会把
/// 「猜地址」的活搬回控制面，也会给探针开一个「连网关指定地址」的口子。
fn is_self_discovered_source(expected: CollectionSourceKind, kind: &str, target: &str) -> bool {
    kind == expected.as_str() && expected.accepts_target(target)
}

/// 这条来源是不是「允许在本机采集 Kafka」。
pub(crate) fn is_kafka_cluster_source(kind: &str, target: &str) -> bool {
    is_self_discovered_source(CollectionSourceKind::KafkaCluster, kind, target)
}

/// MySQL / TiDB 采集来源的 `kind`。
pub(crate) const MYSQL_INSTANCE_SOURCE_KIND: &str = CollectionSourceKind::MysqlInstance.as_str();
/// 这条来源是不是「允许在本机采集 MySQL / TiDB」。
pub(crate) fn is_mysql_instance_source(kind: &str, target: &str) -> bool {
    is_self_discovered_source(CollectionSourceKind::MysqlInstance, kind, target)
}

/// PostgreSQL 采集来源的 `kind`。
pub(crate) const PG_INSTANCE_SOURCE_KIND: &str = CollectionSourceKind::PostgresInstance.as_str();
pub(crate) fn is_pg_instance_source(kind: &str, target: &str) -> bool {
    is_self_discovered_source(CollectionSourceKind::PostgresInstance, kind, target)
}

/// Doris 采集来源的 `kind`。
pub(crate) const DORIS_CLUSTER_SOURCE_KIND: &str = CollectionSourceKind::DorisCluster.as_str();
pub(crate) fn is_doris_cluster_source(kind: &str, target: &str) -> bool {
    is_self_discovered_source(CollectionSourceKind::DorisCluster, kind, target)
}

/// 容器指标来源的 `kind`。
///
/// `target` 只认 `auto`：采哪些容器来自本机发现（运行时根目录 / Docker socket），
/// 平台指定不出来。
pub(crate) const CONTAINER_METRICS_SOURCE_KIND: &str =
    CollectionSourceKind::ContainerMetrics.as_str();
pub(crate) fn is_container_metrics_source(kind: &str, target: &str) -> bool {
    is_self_discovered_source(CollectionSourceKind::ContainerMetrics, kind, target)
}

/// 工作里没写清指标周期时的上送间隔（与采集目录里 `MetricInterval` 的策展值同值）。
///
/// 为什么要有默认：`collect_metrics` 单元理论上都带一条 `MetricInterval` 来源，
/// 但"理论上"不该是**必须**——一份缺了周期的授权不该让指标彻底不上送，
/// 该做的是用一个保守的默认值继续上送，并把这件事写进日志。
pub const DEFAULT_METRICS_UPLINK_SECONDS: u64 = 15;

/// 采集面授予的 Kafka 采集权限。
///
/// 只有“允许采”这一个结论：端点/协议/机制全部由 agentd 自探，凭据走本机 Secret。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KafkaGrant {
    /// 授权里的采集周期（取 `MetricInterval` 的最小值）；没写 = 用本机默认。
    pub interval: Option<Duration>,
}

/// MySQL / TiDB 采集授权（与 [`KafkaGrant`] 同形）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MysqlGrant {
    pub interval: Option<Duration>,
}

/// PostgreSQL 采集授权（与 [`MysqlGrant`] 同形）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgGrant {
    pub interval: Option<Duration>,
}

/// Doris 采集授权。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DorisGrant {
    pub interval: Option<Duration>,
}

/// 从工作折算出来的一份**流记录授权**（`HostFlow` 来源）。
///
/// 与 [`WorkLogInput`] / 导出器运行平行：流记录既不是 tail 一个文件，也不是周期跑一条命令，
/// 而是常驻的 tc/eBPF 观测。网卡由 agentd 按**本机事实**选，所以 `target` 只认空/`auto`。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WorkFlowGrant {
    pub(crate) work_id: String,
    pub(crate) family: String,
    pub(crate) unit_id: String,
    /// 这个授权属于哪个采集面：`HostFlow` → internet，`InterfaceFlow` → full。
    pub(crate) plane: FlowPlane,
    pub(crate) sensitivity: Option<UnitSensitivity>,
}

/// 从工作折算出来的一条**网卡全流量**授权（`InterfaceFlow:iface:<name>`）。
///
/// 按网卡展开：一个单元里可以写多条 `iface:` 来源（与多条 `FileGlob` 同构），
/// 所以这里一行就是一个网卡名。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WorkInterfaceFlowGrant {
    pub(crate) work_id: String,
    pub(crate) family: String,
    pub(crate) unit_id: String,
    pub(crate) ifname: String,
    pub(crate) sensitivity: Option<UnitSensitivity>,
}

/// 从工作折算出来的一条**内网关注规则**授权（`WatchFlow` 来源）。
///
/// 一条来源 = 一条规则：`rule_id` 是记录里用于区分命中规则的稳定标识。
/// 同一台主机可以有多条规则（多条来源 / 多个工作单元），规则如何选由采集侧按
/// 「关注网段具体度」确定性地决定（见 `telemetry::flows::internal`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WorkWatchFlowGrant {
    pub(crate) work_id: String,
    pub(crate) family: String,
    pub(crate) unit_id: String,
    pub(crate) rule: wist_contracts::work::WatchFlowTarget,
    pub(crate) sensitivity: Option<UnitSensitivity>,
}

/// 从工作折算出来的一条 **Sysmon 网络连接**授权（`SysmonFlow` 来源，Windows）。
///
/// 目标只认固定的 Sysmon Operational 通道（由契约校验），所以授权只需要回答
/// 「哪个工作 / 单元要采」；每个单元一条独立游标（`run_id`），互不共享。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WorkSysmonFlowGrant {
    pub(crate) work_id: String,
    pub(crate) family: String,
    pub(crate) unit_id: String,
    /// 每单元独立的运行 / 游标标识（`state/flows/sysmon/<run_id>.json`）。
    pub(crate) run_id: String,
    pub(crate) sensitivity: Option<UnitSensitivity>,
}

/// 从工作折算出来的一条日志采集任务。
///
/// 带上 `work_id`/`family`/`unit_id` 是为了审计：日志里出现某个采集任务的异常时，
/// 要能立刻回答"这是谁派的活"。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkLogInput {
    pub work_id: String,
    pub family: String,
    pub unit_id: String,
    pub input: LogFileInputSection,
    pub sensitivity: Option<UnitSensitivity>,
}

/// 从工作折算出来的一次导出器运行（`Exporter` 来源）。
///
/// 与 [`WorkLogInput`] 平行：日志来源变成「盯一个文件」，导出器来源变成「周期跑一条固定命令」。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkExporterRun {
    pub work_id: String,
    pub family: String,
    pub unit_id: String,
    pub sensitivity: Option<UnitSensitivity>,
    /// 归一后的导出器 ID（`dmesg:panic` 的 `dmesg`）。
    pub exporter_id: String,
    /// 归一后的 `arg`（`dmesg:panic` 的 `panic`）。
    pub arg: Option<String>,
    /// Windows 事件日志的 Event ID 白名单/黑名单（其余导出器为 `None`）。
    pub event_filter: Option<ExporterEventFilter>,
    /// 原始 `target`（记录与审计用）。
    pub target: String,
    /// 任务 id：导出器记录与调度的键（前缀与文件任务区分开）。
    pub input_id: String,
}

/// 产物上携带的来源/策略元数据（给指标与流共用）：归属哪个面/单元 + 有效敏感度。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UnitOriginMeta {
    pub(crate) family: String,
    pub(crate) unit_id: String,
    pub(crate) sensitivity: Option<UnitSensitivity>,
}

fn sensitivity_strictness(sensitivity: &Option<UnitSensitivity>) -> (u8, u8, u8) {
    use wist_contracts::sensitivity::{exploitability, impact_scope, policy_tier};
    match sensitivity {
        Some(sensitivity) => (
            policy_tier::rank(&sensitivity.policy_tier),
            impact_scope::rank(&sensitivity.impact_scope),
            exploitability::rank(&sensitivity.exploitability),
        ),
        // 缺元数据按保守默认 `(organization, high_cost)` → `restricted`。
        None => (
            policy_tier::rank(policy_tier::RESTRICTED),
            impact_scope::rank(impact_scope::ORGANIZATION),
            exploitability::rank(exploitability::HIGH_COST),
        ),
    }
}

fn stricter_origin(a: UnitOriginMeta, b: UnitOriginMeta) -> UnitOriginMeta {
    if sensitivity_strictness(&b.sensitivity) > sensitivity_strictness(&a.sensitivity) {
        b
    } else {
        a
    }
}

/// 折算不了的单元（来源类型 agentd 现在接不了）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsupportedUnit {
    pub work_id: String,
    pub unit_id: String,
    /// 具体接不了什么（写清 kind，别让人去猜）。
    pub detail: String,
}

/// 一份被持有的工作。
#[derive(Debug, Clone, PartialEq, Eq)]
struct AppliedWork {
    family: String,
    plan_version: i64,
    /// `active` | `paused` | …
    status: String,
    /// 网关发这份工作时声明的生效时间（落盘时原样记）。
    effective_from: String,
    /// 解析成功的工作参数；`None` = 参数坏了（`spec_detail` 说明哪里坏）。
    spec: Option<WorkSpec>,
    spec_detail: Option<String>,
    /// 已经回报给网关的版本；`None` = 还没确认过。
    acked_plan_version: Option<i64>,
}

impl AppliedWork {
    /// 本工作现在**该不该干活**（期望状态是"做"，且参数能读懂）。
    fn is_working(&self) -> bool {
        self.status == "active" && self.spec.is_some()
    }
}

/// `apply` 的结论：调用方据此决定要回报哪些确认、要打哪些日志。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApplyOutcome {
    /// 授权序号变了（哪怕是撤回/暂停也算）。
    pub changed: bool,
    /// 需要回报确认的 `(work_id, plan_version)`。
    pub to_ack: Vec<(String, i64)>,
    /// 刚开始工作的（新授权、恢复、或参数从坏变好）。
    pub started: Vec<String>,
    /// 刚停止工作的（撤回、暂停、或参数变坏）。
    pub stopped: Vec<String>,
    /// 折算不了的单元。
    pub unsupported: Vec<UnsupportedUnit>,
    /// 参数坏了的工作 `(work_id, detail)`。
    pub broken: Vec<(String, String)>,
    /// 新收到的**未执行**的一次性工作（agentd 侧还没实现执行）。
    ///
    /// 为什么要单独列出来而不是直接忽略：收下却不说，运维在网关页面上看到的就是
    /// “派了活但一直没确认”，而具体原因（agent 还不支持）无处可查。
    pub unexecutable_one_shot: Vec<String>,
    /// 本机**能执行**、且还没派出去的一次性工作（今天只有 `upgrade`）。
    ///
    /// 与 `unexecutable_one_shot` 分开列：一个是「我不会做」，一个是「我该做但还没动手」，
    /// 调用方的动作完全不同（前者只能记日志，后者要真去起进程）。
    pub one_shot_to_dispatch: Vec<OneShotWork>,
}

/// 一次性工作的本机执行状态：还没派出去。
pub const ONE_SHOT_UNEXECUTED: &str = "unexecuted";

/// 本机执行状态是否「**还在做**」：已派出去、结果还没回来。
///
/// 两处共用这一个口径：互斥判断（`has_upgrade_in_flight`）与「快照里消失但本机还在做」
/// 的保留规则（`apply`）—— 分开写迟早会漂移，而漂移的代价是并起两个升级器。
fn is_one_shot_execution_in_flight(execution: &str) -> bool {
    matches!(execution, "dispatched" | "running")
}

/// agentd 今天**真的能执行**的一次性工作动作（其余如实报成 `unexecutable`）。
///
/// 只列 `upgrade`：它由 `wist-upgrader`（agentd crate 内的独立二进制、分离进程）执行。
/// 动作目录就位前不猜别的动作 —— 报成「不支持」让运维看得见，而不是假装在做。
pub const EXECUTABLE_ONE_SHOT_ACTIONS: &[&str] = &["upgrade"];

pub fn is_executable_one_shot_action(action: &str) -> bool {
    EXECUTABLE_ONE_SHOT_ACTIONS.contains(&action.trim())
}

/// 当前持有与在执行的工作（跨 tick 活着）。
#[derive(Debug, Clone, Default)]
pub struct AppliedWorkGrant {
    sequence: i64,
    works: BTreeMap<String, AppliedWork>,
    /// 未了结的一次性工作（网关侧状态 + 内容）。本机还没执行，但要记下来：
    /// 「我手里有这件活」本身是工作内容的一部分。
    one_shot_works: BTreeMap<String, OneShotWork>,
    /// 收到但**未执行**的一次性工作 id（已排序）：留在这里是为了每轮只报一次新增的。
    unexecutable_one_shot: Vec<String>,
    /// 一次性工作的**本机执行状态**（`work_id` → 状态）：`unexecuted` / `dispatched` /
    /// `running` / `succeeded` / `failed` / `rolled_back` / `rejected`。
    ///
    /// 为什么必须跨 tick 留着：快照每 30s 重复一次，只有它能把「已经派出去/正在做」
    /// 与「刚收到」区分开 —— 否则每轮都会重新起一个升级进程。
    /// 它也是**互斥**的依据：升级期间不许再派第二件。
    one_shot_execution: BTreeMap<String, String>,
}

impl AppliedWorkGrant {
    /// 容器指标是否被授权（任何一个在干活的 `collect_metrics` 单元带 `ContainerMetrics/auto`）。
    ///
    /// 与 [`Self::key_process_grant`] 同一个形状：**授权只说“采不采”**，
    /// 采哪些容器仍由本机发现（运行时根目录 / Docker socket）判定。
    ///
    /// 为什么要它：在这之前容器目标是无条件产出的 —— 一台从没授过这个面的机器也会
    /// “顺手”上送容器序列，违反「没有授权就没有采集」。
    pub fn container_metrics_authorized(&self) -> bool {
        self.works.values().any(|work| {
            work.is_working()
                && work.spec.as_ref().is_some_and(|spec| {
                    spec.units
                        .iter()
                        .filter(|unit| unit.capability == "collect_metrics")
                        .flat_map(|unit| unit.sources.iter())
                        .any(|source| is_container_metrics_source(&source.kind, &source.target))
                })
        })
    }

    pub fn sequence(&self) -> i64 {
        self.sequence
    }

    pub fn is_empty(&self) -> bool {
        self.works.is_empty()
    }

    /// 应用一份授权快照（幂等：同一份快照重复应用不产生变化）。
    ///
    /// 全量替换而不是增量合并：快照就是**期望状态**，它没提到的就不该继续做。
    /// 增量合并会让「网关撤回了某份工作」永远生效不了。
    pub fn apply(&mut self, grant: &WorkGrant) -> ApplyOutcome {
        let mut outcome = ApplyOutcome {
            changed: grant.sequence != self.sequence,
            ..Default::default()
        };
        let mut next: BTreeMap<String, AppliedWork> = BTreeMap::new();
        for work in &grant.standing {
            // 兼容 v1（平铺）与 v2（kind-tagged）：统一成内部旧形状执行（D5）。
            let (spec, spec_detail) = match WorkSpec::parse_any(&work.spec) {
                Ok(spec) => (Some(spec), None),
                Err(err) => (None, Some(format!("unparsable work spec: {err}"))),
            };
            let previous_ack = self
                .works
                .get(&work.work_id)
                .filter(|previous| previous.plan_version == work.plan_version)
                .and_then(|previous| previous.acked_plan_version);
            if let Some(detail) = spec_detail.clone() {
                outcome.broken.push((work.work_id.clone(), detail));
            }
            next.insert(
                work.work_id.clone(),
                AppliedWork {
                    family: work.family.clone(),
                    plan_version: work.plan_version,
                    status: work.status.clone(),
                    effective_from: work.effective_from.clone(),
                    spec,
                    spec_detail,
                    acked_plan_version: previous_ack,
                },
            );
        }

        // 「开始/停止」按**是否在干活**判定，而不是按有没有这条记录：
        // 暂停（或参数变坏）后不干活了，对采集而言就是停；恢复就是开始。
        for (work_id, work) in &next {
            let was = self.works.get(work_id).is_some_and(AppliedWork::is_working);
            if work.is_working() && !was {
                outcome.started.push(work_id.clone());
            }
        }
        for (work_id, work) in &self.works {
            let is = next.get(work_id).is_some_and(AppliedWork::is_working);
            if work.is_working() && !is {
                outcome.stopped.push(work_id.clone());
            }
        }
        outcome.started.sort();
        outcome.stopped.sort();

        for (work_id, work) in &next {
            // 参数读不懂就不回报（网关会看到漂移，那正是我们要它看见的）。
            if work.spec.is_none() {
                continue;
            }
            if work.acked_plan_version != Some(work.plan_version) {
                outcome.to_ack.push((work_id.clone(), work.plan_version));
            }
        }

        // 一次性工作分两路：
        //   * 本机**能执行**的动作（今天只有 upgrade）：交给执行体，而且只派一次 ——
        //     靠 execution 状态防重复派发（快照每 30s 会重复送到）；
        //   * 其余动作：如实报成「收到了但不会执行」，既不确认也不装看不见 ——
        //     否则网关页面上只剩一个无法解释的「派了没确认」。
        let one_shot_now: Vec<OneShotWork> = grant
            .one_shot
            .iter()
            .filter(|work| work.is_outstanding())
            .cloned()
            .collect();
        let mut unexecutable_now: Vec<String> = Vec::new();
        // 状态表跟着快照重建，且**每件持有的活都占一格**（`unexecuted` 也写进去）：
        // 这样「我有这件活但还没派」与「我不认识这件活」才分得开 —— 后者是别人落盘的记录，
        // 不该被当成我的活去更新视图。
        let mut next_execution: BTreeMap<String, String> = BTreeMap::new();
        for work in &one_shot_now {
            let execution = self
                .one_shot_execution
                .get(&work.work_id)
                .cloned()
                .unwrap_or_else(|| ONE_SHOT_UNEXECUTED.to_string());
            if is_executable_one_shot_action(&work.action) {
                if execution == ONE_SHOT_UNEXECUTED {
                    outcome.one_shot_to_dispatch.push(work.clone());
                }
                next_execution.insert(work.work_id.clone(), execution);
                continue;
            }
            unexecutable_now.push(work.work_id.clone());
            if !self.unexecutable_one_shot.contains(&work.work_id) {
                outcome.unexecutable_one_shot.push(work.work_id.clone());
            }
            next_execution.insert(work.work_id.clone(), execution);
        }
        self.unexecutable_one_shot = unexecutable_now;
        // 快照里已经消失、但本机**还在做**的活不能跟着丢（撤回，或网关判定到期，都走这条）。
        // 丢了有两个后果：升级做完了没人上报（「它成了」永远到不了网关），
        // 且「有升级在飞」这把互斥锁失效 —— 那会并起第二个升级器去换同一个二进制。
        // 保留范围就是「还在做」那两档：还没派的（快照没了就是没了）与已有终态的（已上报过）都放手。
        for (work_id, execution) in &self.one_shot_execution {
            if next_execution.contains_key(work_id) || !is_one_shot_execution_in_flight(execution) {
                continue;
            }
            next_execution.insert(work_id.clone(), execution.clone());
        }

        self.sequence = grant.sequence;
        self.works = next;
        // 「我手里有哪些一次性工作」跟快照走（快照只带**未了结**的活）。全量替换：
        // 了结的活不该继续留在本机工作视图里 —— 那会让人以为还在等它做什么。
        // （唯一例外见下：**还在做**的活即使快照不再下发，也要留。）
        let mut next_works: BTreeMap<String, OneShotWork> = one_shot_now
            .into_iter()
            .map(|work| (work.work_id.clone(), work))
            .collect();
        // 上面那批「快照没了但还在做」的活，工作内容也要留一份：本机视图（`state/work.json`）
        // 是它跨重启的唯一凭据 —— 不留，一次重启就把在飞的升级记录丢了，结果永远报不回去。
        for work_id in next_execution.keys() {
            if next_works.contains_key(work_id) {
                continue;
            }
            if let Some(previous) = self.one_shot_works.get(work_id) {
                next_works.insert(work_id.clone(), previous.clone());
            }
        }
        self.one_shot_works = next_works;
        self.one_shot_execution = next_execution;
        outcome
    }

    /// 记下某件一次性工作的本机执行状态（派发时 / 从升级器记录同步时调）。
    pub fn mark_one_shot_execution(&mut self, work_id: &str, execution: &str) {
        self.one_shot_execution
            .insert(work_id.to_string(), execution.to_string());
    }

    /// 读某件一次性工作的本机执行状态；不认识这件活则返回 `None`。
    pub fn one_shot_execution(&self, work_id: &str) -> Option<String> {
        self.one_shot_execution.get(work_id).cloned()
    }

    /// 有没有一件升级正在做（已派出去、还没到终态）—— 升级之间必须互斥。
    pub fn has_upgrade_in_flight(&self) -> bool {
        self.one_shot_execution
            .values()
            .any(|state| is_one_shot_execution_in_flight(state))
    }

    /// 记下某份工作已回报的版本（HTTP 确认成功之后调）。
    pub fn mark_acked(&mut self, work_id: &str, plan_version: i64) {
        if let Some(work) = self.works.get_mut(work_id) {
            work.acked_plan_version = Some(plan_version);
        }
    }

    /// 生成**本机工作视图**（`state/work.json`）：我手里有哪些工作、各自在采什么、
    /// 跑成了哪些任务、哪一版确认过了。
    ///
    /// 从来没收到过任何快照（网关序号还是初始的 0）时返回 `None`：
    /// 那时“没有工作”是一个**未知**而不是事实，不该凭空写一份空清单让人以为“确实没活干”。
    pub fn device_view(&self, recorded_at: &str) -> Option<crate::state_store::work::WorkRecord> {
        if self.sequence == 0 {
            return None;
        }
        let standing = self
            .works
            .iter()
            .map(
                |(work_id, work)| crate::state_store::work::StandingWorkRecord {
                    work_id: work_id.clone(),
                    family: work.family.clone(),
                    status: work.status.clone(),
                    plan_version: work.plan_version,
                    acknowledged_version: work.acked_plan_version,
                    effective_from: work.effective_from.clone(),
                    // 工作内容：直接就是折算时用的那份单元清单。
                    units: work
                        .spec
                        .as_ref()
                        .map(|spec| spec.units.clone())
                        .unwrap_or_default(),
                    // 本机跑起来的采集任务（指标类工作没有任务）。
                    tasks: self
                        .log_inputs()
                        .into_iter()
                        .filter(|entry| &entry.work_id == work_id)
                        .map(|entry| crate::state_store::work::WorkTaskRecord {
                            input_id: entry.input.input_id,
                            path: entry.input.path,
                            startup_position: entry.input.startup_position,
                        })
                        .collect(),
                },
            )
            .collect();
        let one_shot = self
            .one_shot_works
            .values()
            .map(|work| crate::state_store::work::OneShotWorkRecord {
                work_id: work.work_id.clone(),
                action: work.action.clone(),
                spec: work.spec.clone(),
                status: work.status.clone(),
                // 本机执行状态：默认“还没做”，派出去/做完之后由 agentd 更新（跨 tick 活着）。
                execution: self
                    .one_shot_execution
                    .get(&work.work_id)
                    .cloned()
                    .unwrap_or_else(|| ONE_SHOT_UNEXECUTED.to_string()),
                scheduled_at: work.scheduled_at.clone(),
                deadline_at: work.deadline_at.clone(),
                timeout_seconds: work.timeout_seconds,
            })
            .collect();
        Some(crate::state_store::work::WorkRecord {
            schema_version: crate::state_store::work::SCHEMA_VERSION_V1.to_string(),
            recorded_at: recorded_at.to_string(),
            gateway_sequence: self.sequence,
            standing,
            one_shot,
            metrics_interval_seconds: self
                .metrics_interval()
                .map(|interval| interval.as_secs() as i64),
        })
    }

    /// 从本机工作视图恢复（重启时用）。
    ///
    /// 恢复走的就是 [`apply`](Self::apply) + [`mark_acked`](Self::mark_acked) 这两条既有路径 ——
    /// 不另写一套「从文件推状态」的逻辑，否则那份逻辑迟早与主路不一致。
    /// 效果：重启后**立刻**就按最后已知的工作干活（不再等下一次拉取，网关不可达也能干），
    /// 且已回报的版本被承认、不会把每个版本再点头一遍。
    pub fn restore(record: &crate::state_store::work::WorkRecord) -> Self {
        // 把「本机工作视图」反推成一份等价快照，再走主路应用 —— 两条路算出来的结论必须一样，
        // 这也顺便让「落盘/恢复」这对操作自带一致性检查（单测里锁的正是这一点）。
        let standing = record
            .standing
            .iter()
            .map(|entry| StandingWork {
                work_id: entry.work_id.clone(),
                agent_id: String::new(),
                family: entry.family.clone(),
                spec: WorkSpec {
                    units: entry.units.clone(),
                }
                .encode()
                // 单元清单由本机自己写的，编不回去说明文件被改坏了：
                // 用空清单让它**报出参数坏**（与网关发了坏参数同一处置），不静默当没工作。
                .unwrap_or_else(|_| "unparsable".to_string()),
                catalog_version: 0,
                plan_version: entry.plan_version,
                effective_from: entry.effective_from.clone(),
                status: entry.status.clone(),
                grant_origin: String::new(),
                spec_origin: String::new(),
                updated_by: String::new(),
                updated_at: String::new(),
            })
            .collect();
        let mut runtime = Self {
            sequence: record.gateway_sequence,
            ..Default::default()
        };
        let _ = runtime.apply(&WorkGrant {
            agent_id: String::new(),
            standing,
            one_shot: Vec::new(),
            sequence: record.gateway_sequence,
            granted_at: record.recorded_at.clone(),
        });
        for entry in &record.standing {
            if let Some(version) = entry.acknowledged_version {
                runtime.mark_acked(&entry.work_id, version);
            }
        }
        // 一次性工作也要回到「我手里有哪些」里（页面/日志看得到），而不仅是 `unexecutable` 名单。
        for entry in &record.one_shot {
            runtime.one_shot_works.insert(
                entry.work_id.clone(),
                OneShotWork {
                    work_id: entry.work_id.clone(),
                    agent_id: String::new(),
                    action: entry.action.clone(),
                    spec: entry.spec.clone(),
                    scheduled_at: entry.scheduled_at.clone(),
                    deadline_at: entry.deadline_at.clone(),
                    timeout_seconds: entry.timeout_seconds,
                    interruptible: false,
                    status: entry.status.clone(),
                    paused_at: None,
                    paused_total_seconds: 0,
                    current_step: None,
                    completed_steps: Vec::new(),
                    attempt: 0,
                    issued_by: String::new(),
                    issued_at: String::new(),
                },
            );
            runtime
                .one_shot_execution
                .insert(entry.work_id.clone(), entry.execution.clone());
            // 不支持的动件才进「收到但不执行」名单；支持的动作靠 execution 状态防重复派发。
            if !is_executable_one_shot_action(&entry.action)
                && !runtime.unexecutable_one_shot.contains(&entry.work_id)
            {
                runtime.unexecutable_one_shot.push(entry.work_id.clone());
            }
        }
        runtime.unexecutable_one_shot.sort();
        runtime
    }

    /// 折算出的日志采集任务（只来自**正在干活**的单元）。
    pub fn log_inputs(&self) -> Vec<WorkLogInput> {
        let mut inputs = Vec::new();
        for (work_id, work) in &self.works {
            if !work.is_working() {
                continue;
            }
            let Some(spec) = work.spec.as_ref() else {
                continue;
            };
            for unit in &spec.units {
                if unit.capability != "collect_logs" {
                    continue;
                }
                // 只折算**今天真能采**的来源：`**` / `~` / 相对路径等形态会被
                // `unsupported_units()` 如实报出来，而不是在这里造一条永远报错的输入。
                let globs: Vec<&WorkSpecSource> = unit
                    .file_sources()
                    .into_iter()
                    .filter(|source| {
                        wist_contracts::work::is_executable_source(&source.kind, &source.target)
                    })
                    .collect();
                for (index, source) in globs.iter().enumerate() {
                    // 一个单元可能有多条路径通配，任务 id 必须各不相同（它是落盘文件名的一部分）。
                    let suffix = if globs.len() > 1 {
                        format!("-{}", index + 1)
                    } else {
                        String::new()
                    };
                    inputs.push(WorkLogInput {
                        work_id: work_id.clone(),
                        family: work.family.clone(),
                        unit_id: unit.unit_id.clone(),
                        sensitivity: unit.sensitivity.clone(),
                        input: LogFileInputSection {
                            input_id: format!(
                                "work-{}-{}{}",
                                safe_token(&work.family),
                                safe_token(&unit.unit_id),
                                suffix
                            ),
                            path: if cfg!(windows)
                                && crate::telemetry::logs::files::glob_match::is_windows_file_target(
                                    &source.target,
                                )
                            {
                                crate::telemetry::logs::files::glob_match::normalize_windows_file_target(
                                    &source.target,
                                )
                            } else {
                                source.target.clone()
                            },
                            // 授权采集不重放历史：平台派活时若从文件头读，一台机器上
                            // 几百 MB 的历史日志会在派活瞬间灌进数据面。要回放历史是
                            // **运维的一次性动作**，不该由"授权"顺带触发。
                            startup_position: "tail".to_string(),
                            // 怎么读这个文件由**策展在目录里声明**（跟着单元走），
                            // agentd 不自己猜：猜错会把多行记录拆散、或把独立记录粘成一条。
                            multiline_mode: source.multiline.clone(),
                            // 选源排除项也跟单元走：它们是这份采集面的「不该采什么」，
                            // 不是本机偏好。结构化过滤器（W2）同理：namespace / pod 的选择
                            // 是**策展结论**，不是 agent 本地调整。
                            exclude_globs: source.exclude_globs.clone(),
                            // 后缀筛也是策展结论（“这个目录里哪些算日志”），跟单元一起走。
                            suffixes: source.suffixes.clone(),
                            filters: source.filters.clone(),
                            // W4 的噪音行子串：也是**策展结论**（哪些行对这条面没信息量），
                            // 跟单元一起发下去；agentd 不自己维护一份“噪音词典”。
                            drop_if_contains: source.drop_if_contains.clone(),
                        },
                    });
                }
            }
        }
        inputs
    }

    /// 折算出的导出器运行（只来自**正在干活**的单元）。
    ///
    /// 与 [`Self::log_inputs`] 平行：`Exporter` 来源不是 tail 一个文件，而是**周期跑一条固定命令**
    /// （实现见 `crate::telemetry::exporters`）。只折算**已知 ID**；未知 ID 走 `unsupported_units()`。
    pub fn exporter_runs(&self) -> Vec<WorkExporterRun> {
        let mut runs = Vec::new();
        for (work_id, work) in &self.works {
            if !work.is_working() {
                continue;
            }
            let Some(spec) = work.spec.as_ref() else {
                continue;
            };
            for unit in &spec.units {
                if unit.capability != "collect_logs" {
                    continue;
                }
                let exporters: Vec<&WorkSpecSource> = unit
                    .sources
                    .iter()
                    .filter(|source| source.kind == "Exporter" && is_known_exporter(&source.target))
                    .collect();
                for (index, source) in exporters.iter().enumerate() {
                    let Some((id, arg)) = parse_exporter_target(&source.target) else {
                        continue;
                    };
                    let suffix = if exporters.len() > 1 {
                        format!("-{}", index + 1)
                    } else {
                        String::new()
                    };
                    runs.push(WorkExporterRun {
                        work_id: work_id.clone(),
                        family: work.family.clone(),
                        unit_id: unit.unit_id.clone(),
                        sensitivity: unit.sensitivity.clone(),
                        exporter_id: id.to_string(),
                        arg: arg.map(|value| value.to_string()),
                        event_filter: source.event_filter.clone(),
                        target: source.target.clone(),
                        input_id: format!(
                            "work-{}-{}-exporter{}",
                            safe_token(&work.family),
                            safe_token(&unit.unit_id),
                            suffix
                        ),
                    });
                }
            }
        }
        runs
    }

    /// 折算出的流记录授权（只来自**正在干活**且本机能采的单元）。
    ///
    /// `target` 只认空 / `auto`：观测哪张网卡是本机事实，工作里写死接口名（`eth0`）
    /// 一律不算授权 —— 它会进 [`Self::unsupported_units`] 并被如实报出来。
    ///
    /// 本方法只回答「**授权**要不要流记录」，不回答「本机现在能不能采」：后者是能力探测
    /// （内核/权限/qdisc），由采集层负责报 `unsupported`/`permission`/`run_failed`。
    pub(crate) fn flow_grants(&self) -> Vec<WorkFlowGrant> {
        let mut grants = Vec::new();
        for (work_id, work) in &self.works {
            if !work.is_working() {
                continue;
            }
            let Some(spec) = work.spec.as_ref() else {
                continue;
            };
            for unit in &spec.units {
                if !is_flow_capability(&unit.capability) {
                    continue;
                }
                let granted = unit.sources.iter().any(|source| {
                    is_host_flow_source(&source.kind) && is_flow_target_auto(&source.target)
                });
                if granted {
                    grants.push(WorkFlowGrant {
                        work_id: work_id.clone(),
                        family: work.family.clone(),
                        unit_id: unit.unit_id.clone(),
                        plane: FlowPlane::Internet,
                        sensitivity: unit.sensitivity.clone(),
                    });
                }
            }
        }
        grants
    }

    /// 折算出的网卡全流量授权（只来自**正在干活**的 `collect_logs` 单元）。
    ///
    /// 与 [`Self::flow_grants`] 并列而不是合在一起：两个采集面的口径、记录 schema、
    /// 状态条目都不一样，合起来就分不出“到底哪一个面在采”。
    ///
    /// `target` 不合法的条目**不在这里**过滤掉：它们会进
    /// [`Self::unsupported_units`] 被如实报出来（`unsupported_reason` 给具体原因）。
    pub(crate) fn interface_flow_grants(&self) -> Vec<WorkInterfaceFlowGrant> {
        let mut grants = Vec::new();
        for (work_id, work) in &self.works {
            if !work.is_working() {
                continue;
            }
            let Some(spec) = work.spec.as_ref() else {
                continue;
            };
            for unit in &spec.units {
                if !is_flow_capability(&unit.capability) {
                    continue;
                }
                for source in &unit.sources {
                    if !is_interface_flow_source(&source.kind) {
                        continue;
                    }
                    let Some(ifname) = interface_flow_ifname(&source.target) else {
                        continue;
                    };
                    grants.push(WorkInterfaceFlowGrant {
                        work_id: work_id.clone(),
                        family: work.family.clone(),
                        unit_id: unit.unit_id.clone(),
                        ifname: ifname.to_string(),
                        sensitivity: unit.sensitivity.clone(),
                    });
                }
            }
        }
        grants
    }

    /// 折算出的内网关注规则授权（只来自**正在干活**的 `collect_logs` 单元）。
    ///
    /// 与 `flow_grants` / `interface_flow_grants` 并列：内网关注是一个独立采集面，
    /// 没授权就不采（与 #68 的「默认关闭」一致）。target 解析失败的条目会进
    /// [`Self::unsupported_units`] 被如实报出来。
    pub(crate) fn watch_flow_grants(&self) -> Vec<WorkWatchFlowGrant> {
        let mut grants = Vec::new();
        for (work_id, work) in &self.works {
            if !work.is_working() {
                continue;
            }
            let Some(spec) = work.spec.as_ref() else {
                continue;
            };
            for unit in &spec.units {
                if !is_flow_capability(&unit.capability) {
                    continue;
                }
                for source in &unit.sources {
                    if !is_watch_flow_source(&source.kind) {
                        continue;
                    }
                    let Some(rule) = watch_flow_rule(&source.target) else {
                        continue;
                    };
                    grants.push(WorkWatchFlowGrant {
                        work_id: work_id.clone(),
                        family: work.family.clone(),
                        unit_id: unit.unit_id.clone(),
                        rule,
                        sensitivity: unit.sensitivity.clone(),
                    });
                }
            }
        }
        grants
    }

    /// 折算出的 Sysmon 网络连接授权（只来自**正在干活**的流能力单元）。
    ///
    /// 一个采集单元只算一条授权：通道是固定的，同一单元里写多条同 kind 来源没有额外含义。
    /// target 不合法的来源不在这里过滤报错，而是进 [`Self::unsupported_units`]。
    pub(crate) fn sysmon_flow_grants(&self) -> Vec<WorkSysmonFlowGrant> {
        let mut grants = Vec::new();
        for (work_id, work) in &self.works {
            if !work.is_working() {
                continue;
            }
            let Some(spec) = work.spec.as_ref() else {
                continue;
            };
            for unit in &spec.units {
                if !is_flow_capability(&unit.capability) {
                    continue;
                }
                let granted = unit.sources.iter().any(|source| {
                    is_sysmon_flow_source(&source.kind)
                        && CollectionSourceKind::SysmonFlow.accepts_target(&source.target)
                });
                if !granted {
                    continue;
                }
                grants.push(WorkSysmonFlowGrant {
                    work_id: work_id.clone(),
                    family: work.family.clone(),
                    unit_id: unit.unit_id.clone(),
                    run_id: format!(
                        "work-{}-{}-sysmon",
                        safe_token(&work.family),
                        safe_token(&unit.unit_id)
                    ),
                    sensitivity: unit.sensitivity.clone(),
                });
            }
        }
        grants
    }

    /// 两路流授权**合成一份带面标签**的列表（采集状态按面折叠用）。
    ///
    /// 采集器那边仍分开用（两个面要各建自己的采集计划），这里只给“某个 work 到底要哪个面”
    /// 提供一个出口，避免调用方自己写两遍过滤。
    /// Sysmon 网络连接（`SysmonFlow`）不属于这两个 eBPF 面，单独走 [`Self::sysmon_flow_grants`]。
    pub(crate) fn all_flow_grants(&self) -> Vec<WorkFlowGrant> {
        let mut grants = self.flow_grants();
        grants.extend(
            self.interface_flow_grants()
                .into_iter()
                .map(|grant| WorkFlowGrant {
                    work_id: grant.work_id,
                    family: grant.family,
                    unit_id: grant.unit_id,
                    plane: FlowPlane::Full,
                    sensitivity: grant.sensitivity,
                }),
        );
        grants
    }

    /// 网关下发的文件指标来源（`FileMetrics`）：每个来源独立采集，
    /// 语义完全来自来源配置（agentd 不做 wparse 特判）。
    pub fn file_metrics_grants(
        &self,
    ) -> Vec<crate::telemetry::metrics::file_metrics::FileMetricsTarget> {
        let mut grants = Vec::new();
        for work in self.works.values() {
            if !work.is_working() {
                continue;
            }
            let Some(spec) = work.spec.as_ref() else {
                continue;
            };
            for unit in &spec.units {
                if unit.capability != "collect_metrics" {
                    continue;
                }
                for source in &unit.sources {
                    if source.kind != CollectionSourceKind::FileMetrics.as_str() {
                        continue;
                    }
                    let Some(config) = source.file_metrics.clone() else {
                        continue;
                    };
                    grants.push(crate::telemetry::metrics::file_metrics::FileMetricsTarget {
                        source: config,
                        family: work.family.clone(),
                        unit_id: unit.unit_id.clone(),
                        sensitivity: unit.sensitivity.clone(),
                    });
                }
            }
        }
        grants
    }

    /// 指标某采集域的有效来源/策略元数据（多个单元贡献同一流时取最严档）。
    pub(crate) fn metrics_origin(&self, collection_kind: &str) -> Option<UnitOriginMeta> {
        let matches: fn(&str, &str) -> bool = match collection_kind {
            "file_metrics" => |kind, _| kind == CollectionSourceKind::FileMetrics.as_str(),
            "host_metrics" => |kind, _| kind == CollectionSourceKind::MetricInterval.as_str(),
            "container_metrics" => is_container_metrics_source,
            "process_metrics" => is_key_process_source,
            "kafka_broker_metrics" => is_kafka_cluster_source,
            "mysql_metrics" => is_mysql_instance_source,
            "pg_metrics" => is_pg_instance_source,
            "doris_metrics" => is_doris_cluster_source,
            _ => return None,
        };
        let mut chosen: Option<UnitOriginMeta> = None;
        for work in self.works.values() {
            if !work.is_working() {
                continue;
            }
            let Some(spec) = work.spec.as_ref() else {
                continue;
            };
            for unit in &spec.units {
                if unit.capability != "collect_metrics" {
                    continue;
                }
                if !unit
                    .sources
                    .iter()
                    .any(|source| matches(&source.kind, &source.target))
                {
                    continue;
                }
                let candidate = UnitOriginMeta {
                    family: work.family.clone(),
                    unit_id: unit.unit_id.clone(),
                    sensitivity: unit.sensitivity.clone(),
                };
                chosen = Some(match chosen {
                    Some(current) => stricter_origin(current, candidate),
                    None => candidate,
                });
            }
        }
        chosen
    }

    /// 某个流采集面的有效来源/策略元数据（多个单元/网卡贡献同面时取最严档）。
    pub(crate) fn plane_origin(&self, plane: FlowPlane) -> Option<UnitOriginMeta> {
        let grants = match plane {
            FlowPlane::Internet => self.flow_grants(),
            FlowPlane::Full => self
                .interface_flow_grants()
                .into_iter()
                .map(|grant| WorkFlowGrant {
                    work_id: grant.work_id,
                    family: grant.family,
                    unit_id: grant.unit_id,
                    plane: FlowPlane::Full,
                    sensitivity: grant.sensitivity,
                })
                .collect(),
        };
        let mut chosen: Option<UnitOriginMeta> = None;
        for grant in grants {
            let candidate = UnitOriginMeta {
                family: grant.family,
                unit_id: grant.unit_id,
                sensitivity: grant.sensitivity,
            };
            chosen = Some(match chosen {
                Some(current) => stricter_origin(current, candidate),
                None => candidate,
            });
        }
        chosen
    }

    /// 内网关注规则的有效来源/策略元数据（只取本批命中的规则；多条取最严档）。
    pub(crate) fn watch_origin(&self, rule_ids: &[String]) -> Option<UnitOriginMeta> {
        if rule_ids.is_empty() {
            return None;
        }
        let mut chosen: Option<UnitOriginMeta> = None;
        for grant in self.watch_flow_grants() {
            if !rule_ids
                .iter()
                .any(|rule_id| rule_id == &grant.rule.rule_id)
            {
                continue;
            }
            let candidate = UnitOriginMeta {
                family: grant.family,
                unit_id: grant.unit_id,
                sensitivity: grant.sensitivity,
            };
            chosen = Some(match chosen {
                Some(current) => stricter_origin(current, candidate),
                None => candidate,
            });
        }
        chosen
    }

    /// Sysmon 网络连接面的有效来源/策略元数据（多个单元贡献同一面时取最严档）。
    #[cfg_attr(not(windows), allow(dead_code))]
    pub(crate) fn sysmon_origin(&self) -> Option<UnitOriginMeta> {
        let mut chosen: Option<UnitOriginMeta> = None;
        for grant in self.sysmon_flow_grants() {
            let candidate = UnitOriginMeta {
                family: grant.family,
                unit_id: grant.unit_id,
                sensitivity: grant.sensitivity,
            };
            chosen = Some(match chosen {
                Some(current) => stricter_origin(current, candidate),
                None => candidate,
            });
        }
        chosen
    }

    /// 指标上送的周期；`None` = 现在不该上送（没有授权的指标工作）。
    ///
    /// 取所有在干活的指标工作里**最密**的那个周期：要得最急的需求是上送频率的下界。
    ///
    /// 单元没写 `MetricInterval` 时用 [`DEFAULT_METRICS_UPLINK_SECONDS`]（不是“不上送”）：
    /// 一份缺了周期的授权不该让指标彻底看不见。到底用了没那个默认值，由
    /// [`Self::metrics_interval_detail`] 说出来 —— 两者必须能分清，否则“周期 15s”
    /// 到底来自策展还是来自兜底，现场无法判断。
    pub fn metrics_interval(&self) -> Option<Duration> {
        self.metrics_interval_detail().map(|(interval, _)| interval)
    }

    /// 指标周期 + 是否用了内建默认值（日志 / 诊断用）。
    fn metrics_interval_detail(&self) -> Option<(Duration, bool)> {
        let mut chosen: Option<(i64, bool)> = None;
        for work in self.works.values() {
            if !work.is_working() {
                continue;
            }
            let Some(spec) = work.spec.as_ref() else {
                continue;
            };
            if !spec
                .units
                .iter()
                .any(|unit| unit.capability == "collect_metrics")
            {
                continue;
            }
            let declared = spec.metric_interval_seconds();
            let interval = declared.unwrap_or(DEFAULT_METRICS_UPLINK_SECONDS as i64);
            chosen = Some(match chosen {
                // 取最密的那个：默认值也参与比较，否则一份 15s 的显式授权
                // 会盖过另一份缺周期的授权（两者实际都按 15s 跑）。
                Some((current, defaulted)) if current <= interval => (current, defaulted),
                _ => (interval, declared.is_none()),
            });
        }
        chosen.map(|(seconds, defaulted)| (Duration::from_secs(seconds.max(1) as u64), defaulted))
    }

    /// Kafka 采集授权（采集面）。
    ///
    /// 判据是「有一份在干活的工作，它的 `collect_metrics` 单元里带了一条
    /// `KafkaCluster/auto` 来源」。端点不在这里 —— 那是 agentd 自探的事。
    pub fn kafka_grant(&self) -> Option<KafkaGrant> {
        let mut interval: Option<Duration> = None;
        let mut granted = false;
        for work in self.works.values() {
            if !work.is_working() {
                continue;
            }
            let Some(spec) = work.spec.as_ref() else {
                continue;
            };
            let authorized = spec.units.iter().any(|unit| {
                unit.capability == "collect_metrics"
                    && unit
                        .sources
                        .iter()
                        .any(|source| is_kafka_cluster_source(&source.kind, &source.target))
            });
            if !authorized {
                continue;
            }
            granted = true;
            if let Some(secs) = spec.metric_interval_seconds() {
                let current = Duration::from_secs(secs.max(1) as u64);
                interval = Some(interval.map_or(current, |existing| existing.min(current)));
            }
        }
        granted.then_some(KafkaGrant { interval })
    }

    /// MySQL / TiDB 采集授权（采集面）。
    ///
    /// 判据是「有一份在干活的工作，它的 `collect_metrics` 单元里带了一条
    /// `MysqlInstance/auto` 来源」。端点与端口不在这里 —— 那是 agentd 自探的事。
    pub fn mysql_grant(&self) -> Option<MysqlGrant> {
        let mut interval: Option<Duration> = None;
        let mut granted = false;
        for work in self.works.values() {
            if !work.is_working() {
                continue;
            }
            let Some(spec) = work.spec.as_ref() else {
                continue;
            };
            let authorized = spec.units.iter().any(|unit| {
                unit.capability == "collect_metrics"
                    && unit
                        .sources
                        .iter()
                        .any(|source| is_mysql_instance_source(&source.kind, &source.target))
            });
            if !authorized {
                continue;
            }
            granted = true;
            if let Some(secs) = spec.metric_interval_seconds() {
                let current = Duration::from_secs(secs.max(1) as u64);
                interval = Some(interval.map_or(current, |existing| existing.min(current)));
            }
        }
        granted.then_some(MysqlGrant { interval })
    }

    /// PostgreSQL 采集授权：`collect_metrics` + `PostgresInstance/auto`。
    pub fn pg_grant(&self) -> Option<PgGrant> {
        let mut interval: Option<Duration> = None;
        let mut granted = false;
        for work in self.works.values() {
            if !work.is_working() {
                continue;
            }
            let Some(spec) = work.spec.as_ref() else {
                continue;
            };
            let authorized = spec.units.iter().any(|unit| {
                unit.capability == "collect_metrics"
                    && unit
                        .sources
                        .iter()
                        .any(|source| is_pg_instance_source(&source.kind, &source.target))
            });
            if !authorized {
                continue;
            }
            granted = true;
            if let Some(secs) = spec.metric_interval_seconds() {
                let current = Duration::from_secs(secs.max(1) as u64);
                interval = Some(interval.map_or(current, |existing| existing.min(current)));
            }
        }
        granted.then_some(PgGrant { interval })
    }

    /// Doris 采集授权：`collect_metrics` + `DorisCluster/auto`。
    pub fn doris_grant(&self) -> Option<DorisGrant> {
        let mut interval: Option<Duration> = None;
        let mut granted = false;
        for work in self.works.values() {
            if !work.is_working() {
                continue;
            }
            let Some(spec) = work.spec.as_ref() else {
                continue;
            };
            let authorized = spec.units.iter().any(|unit| {
                unit.capability == "collect_metrics"
                    && unit
                        .sources
                        .iter()
                        .any(|source| is_doris_cluster_source(&source.kind, &source.target))
            });
            if !authorized {
                continue;
            }
            granted = true;
            if let Some(secs) = spec.metric_interval_seconds() {
                let current = Duration::from_secs(secs.max(1) as u64);
                interval = Some(interval.map_or(current, |existing| existing.min(current)));
            }
        }
        granted.then_some(DorisGrant { interval })
    }

    /// 关键进程指标的授权（采集面）。
    ///
    /// 判据：有一份在干活的工作，它的 `collect_metrics` 单元带了一条
    /// `KeyProcessMetrics/<签名列表>` 来源。**采哪些进程仍由本机判定**
    /// （见 `telemetry::metrics::key_process`）—— 授权只说“要不要采、按哪些签名认”。
    ///
    /// 多份工作叠加时签名取**并集**、间隔取**最密**：与 `metric_interval()` 的口径一致。
    pub(crate) fn key_process_grant(&self) -> Option<KeyProcessGrant> {
        let mut signatures: Vec<OwnedSignature> = Vec::new();
        for work in self.works.values() {
            if !work.is_working() {
                continue;
            }
            let Some(spec) = work.spec.as_ref() else {
                continue;
            };
            for unit in &spec.units {
                if unit.capability != "collect_metrics" {
                    continue;
                }
                for source in &unit.sources {
                    if !is_key_process_source(&source.kind, &source.target) {
                        continue;
                    }
                    // 能走到这里说明 `accepts_target` 已经通过，解析不会失败；
                    // 真失败也不报错采全部，只是这条来源不贡献签名。
                    if let Ok(parsed) = parse_key_process_target(&source.target) {
                        for signature in parsed {
                            let owned = OwnedSignature::from_borrowed(signature);
                            if !signatures.contains(&owned) {
                                signatures.push(owned);
                            }
                        }
                    }
                }
            }
        }
        // 授权了但一条签名都没有（target 被改坏）不能退化成“采全部”。
        (!signatures.is_empty()).then_some(KeyProcessGrant { signatures })
    }

    /// 折算不了的单元（`Exporter` / `UnifiedLogPredicate` …）。
    pub fn unsupported_units(&self) -> Vec<UnsupportedUnit> {
        let mut unsupported = Vec::new();
        for (work_id, work) in &self.works {
            if !work.is_working() {
                continue;
            }
            let Some(spec) = work.spec.as_ref() else {
                continue;
            };
            for unit in &spec.units {
                for source in &unit.sources {
                    // 先看 contracts 的口径（`FileGlob` / `MetricInterval` / `Exporter` /
                    // `HostFlow`），再补上契约不吃的那几类自探域与关键进程指标（它们由上面的
                    // `is_*_source` 统一判，不在这里各写一份）。
                    if wist_contracts::work::is_executable_source(&source.kind, &source.target)
                        || is_kafka_cluster_source(&source.kind, &source.target)
                        || is_mysql_instance_source(&source.kind, &source.target)
                        || is_pg_instance_source(&source.kind, &source.target)
                        || is_doris_cluster_source(&source.kind, &source.target)
                        || is_container_metrics_source(&source.kind, &source.target)
                        || is_key_process_source(&source.kind, &source.target)
                    {
                        continue;
                    }
                    unsupported.push(UnsupportedUnit {
                        work_id: work_id.clone(),
                        unit_id: unit.unit_id.clone(),
                        detail: unsupported_reason(source),
                    });
                }
            }
        }
        unsupported
    }

    /// 参数解析失败的工作（`work_id` → 原因）。
    ///
    /// 与 [`Self::unsupported_units`] 分开：那个是「来源类型接不了」，这个是「工作参数本身
    /// 就坏了」。两者在管理面上都表现为“这个面一条也采不到”，但下一步动作不同。
    pub fn spec_failures(&self) -> Vec<(String, String)> {
        self.works
            .iter()
            .filter_map(|(work_id, work)| {
                work.spec_detail
                    .clone()
                    .map(|detail| (work_id.clone(), detail))
            })
            .collect()
    }

    /// 一行可读状态（日志用）。刻意包含"几份在干活、几条任务、指标开没开"，
    /// 因为运维问的第一个问题就是这些，不该逼人从别处的数字反推。
    pub fn summary(&self) -> String {
        let working = self.works.values().filter(|work| work.is_working()).count();
        let log_inputs = self.log_inputs().len();
        let exporters = self.exporter_runs().len();
        let flows = self.flow_grants().len();
        let metrics = match self.metrics_interval_detail() {
            // 兜底值要能看出来：`on(15s)` 说明策展写了，`on(15s default)` 说明单元缺
            // `MetricInterval` 来源、走了内建默认值。两者处置不同（后者该补知识库）。
            Some((interval, true)) => format!("on({}s default)", interval.as_secs()),
            Some((interval, false)) => format!("on({}s)", interval.as_secs()),
            None => "off".to_string(),
        };
        let kafka = match self.kafka_grant() {
            Some(grant) => match grant.interval {
                Some(interval) => format!("on({}s)", interval.as_secs()),
                None => "on".to_string(),
            },
            None => "off".to_string(),
        };
        let mysql = match self.mysql_grant() {
            Some(grant) => match grant.interval {
                Some(interval) => format!("on({}s)", interval.as_secs()),
                None => "on".to_string(),
            },
            None => "off".to_string(),
        };
        let pg = match self.pg_grant() {
            Some(grant) => match grant.interval {
                Some(interval) => format!("on({}s)", interval.as_secs()),
                None => "on".to_string(),
            },
            None => "off".to_string(),
        };
        let unsupported = self.unsupported_units().len();
        format!(
            "held={} working={} log_inputs={} exporters={} flows={} metrics={} kafka={} mysql={} postgres={} unsupported_units={} one_shot_pending={}",
            self.works.len(),
            working,
            log_inputs,
            exporters,
            flows,
            metrics,
            kafka,
            mysql,
            pg,
            unsupported,
            self.unexecutable_one_shot.len()
        )
    }

    /// 收到但未执行的一次性工作（agentd 侧未实现执行）。
    pub fn unexecutable_one_shot(&self) -> &[String] {
        &self.unexecutable_one_shot
    }
}

/// 一条流记录单元的能力名：D3 新能力 `collect_flows`，旧单元用 `collect_logs` 过渡兼容。
pub(crate) fn is_flow_capability(capability: &str) -> bool {
    capability == wist_contracts::work::capability::COLLECT_FLOWS
        || capability == wist_contracts::work::capability::COLLECT_LOGS
}

/// 一条来源接不了的原因 —— 说清是**类型**没实现，还是**目标形态**没实现。
///
/// 两种情况给运维的下一步完全不同：前者等实现，后者把目标改成显式绝对路径就行。
/// 合成笼统一句就会把人引向错误的下一步。
fn unsupported_reason(source: &WorkSpecSource) -> String {
    match source.kind.as_str() {
        // 认识 kind，目标形态不对：改成绝对路径（显式或单层 glob）就行。
        "FileGlob" => format!(
            "source target {:?} is not a collectable absolute path \
             (recursive `**`, `~` and relative paths are not supported)",
            source.target
        ),
        // 认识 kind，ID 不认识：旧网关发了新 ID，或写错了。
        "Exporter" => format!(
            "Exporter target {:?} is not a known exporter id (see \
             wist_contracts::work::EXPORTER_IDS)",
            source.target
        ),
        // Kafka：端点必须由 agentd 自探，工作里只能写 `auto`。
        KAFKA_CLUSTER_SOURCE_KIND => format!(
            "KafkaCluster target {:?} is not supported on this agent \
             (only `auto`: endpoints are self-discovered on the broker host)",
            source.target
        ),
        // MySQL / TiDB 同口径。
        MYSQL_INSTANCE_SOURCE_KIND => format!(
            "MysqlInstance target {:?} is not supported on this agent \
             (only `auto`: endpoints are self-discovered on the database host)",
            source.target
        ),
        PG_INSTANCE_SOURCE_KIND => format!(
            "PostgresInstance target {:?} is not supported on this agent \
             (only `auto`: endpoints are self-discovered on the database host)",
            source.target
        ),
        DORIS_CLUSTER_SOURCE_KIND => format!(
            "DorisCluster target {:?} is not supported on this agent \
             (only `auto`: the FE is self-discovered on this host)",
            source.target
        ),
        // 容器指标：同上，采哪些容器是本机发现的事实。
        CONTAINER_METRICS_SOURCE_KIND => format!(
            "ContainerMetrics target {:?} is not supported on this agent \
             (only `auto`: containers are discovered on this host)",
            source.target
        ),
        // 主机流记录：`auto` 已在上面的可执行判定里放过，走到这里只能是写死了网卡名。
        HOST_FLOW_SOURCE_KIND => format!(
            "HostFlow target {:?} is not supported \
             (only `auto`: the watched NIC is a local fact, not a platform setting)",
            source.target
        ),
        // 网卡全流量：与 `HostFlow` 相反 —— 必须写明网卡。
        INTERFACE_FLOW_SOURCE_KIND
            if wist_contracts::work::is_platform_interface_flow_target(&source.target) =>
        {
            // 目录里写 `platform` 是「网卡由平台按主机指定」的声明。它本应在网关派活前
            // 被替换成 `iface:<name>` —— 收到这个值就是网关漏了那一步，必须响亮地报出来，
            // **不能**自己猜一张网卡（猜错了只有静默的错数据）。
            format!(
                "InterfaceFlow target {:?} was not resolved: the gateway must replace \
                 the platform-assigned placeholder with `iface:<name>` before dispatching \
                 (this machine has no configured interface for the full-traffic plane)",
                source.target
            )
        }
        INTERFACE_FLOW_SOURCE_KIND => format!(
            "InterfaceFlow target {:?} is not supported \
             (expected `iface:<name>`, e.g. `iface:wt0`; `auto` is not a name)",
            source.target
        ),
        WATCH_FLOW_SOURCE_KIND => format!(
            "WatchFlow target {:?} is not supported \
             (expected `rule:<id>|cidr:<cidr>[|port:<n>][|iface:<name>]`)",
            source.target
        ),
        SYSMON_FLOW_SOURCE_KIND => format!(
            "SysmonFlow target {:?} is not supported (expected `{}`)",
            source.target,
            wist_contracts::sysmon_flow::CHANNEL_SYSMON_OPERATIONAL
        ),
        _ => format!(
            "source kind {} is not collectable on this agent",
            source.kind
        ),
    }
}

/// 让 id 能安全地当**文件名**用（spool 与 checkpoint 都拿 input_id 拼路径）。
///
/// 目录里的 unit_id 是策展数据、由人手写，没有一个字符集校验兜着；
/// 一个带 `/` 的 id 会让落盘路径跑到别处去 —— 这里做一次收敛，而不是指望上游。
fn safe_token(raw: &str) -> String {
    raw.chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
                ch
            } else {
                '-'
            }
        })
        .collect()
}

/// 拉取工作授权快照。
///
/// 返回 `None` 表示“这次没拿到”（未入网 / 网关出错 / 响应看不懂），
/// 调用方应**保留上次应用的工作** —— 拉不到不等于没授权。
/// 这条路径在主循环里，所以单次请求超时由调用方封顶（见 `WORK_FETCH_TIMEOUT`）。
pub(crate) async fn fetch_work_grant(
    config: &AgentConfig,
    last_seen_sequence: i64,
) -> Option<WorkGrant> {
    let endpoint = config.control_plane.endpoint.as_deref()?;
    let agent_id = config.agent.agent_id.as_deref()?;
    let instance_id = config.agent.instance_name.as_deref().unwrap_or_default();

    let request = PollWork {
        api_version: wist_contracts::API_VERSION_V1.to_string(),
        kind: POLL_WORK_KIND.to_string(),
        agent_id: agent_id.to_string(),
        instance_id: instance_id.to_string(),
        last_seen_sequence,
        // 不带长轮询：快照是幂等的，拉一次就够；带 wait 会让主循环被网关牵着走。
        wait_ms: 0,
        requested_at: now_rfc3339(),
    };
    let client = match enrollment_http_client(config) {
        Ok(client) => client,
        Err(err) => {
            log::warn!("wist-agentd work grant fetch: failed to build client: {err}");
            return None;
        }
    };
    let url = format!("{}/api/v1/agent/work:poll", endpoint.trim_end_matches('/'));
    match client
        .post(&url)
        .timeout(WORK_REQUEST_TIMEOUT)
        .json(&request)
        .send()
        .await
    {
        Ok(response) if response.status().is_success() => {
            match response.json::<WorkGrant>().await {
                Ok(grant) => Some(grant),
                Err(err) => {
                    log::warn!(
                        "wist-agentd work grant fetch failed: invalid response from {endpoint}: {err}"
                    );
                    None
                }
            }
        }
        Ok(response) => {
            log::warn!(
                "wist-agentd work grant fetch failed: HTTP {} from {endpoint}",
                response.status()
            );
            None
        }
        Err(err) => {
            log::warn!("wist-agentd work grant fetch failed: {err}");
            None
        }
    }
}

/// 回报收到某份工作（含生效版本）。
///
/// 返回是否**真的回报成功**：失败就不算确认，下一轮还会再报（而不是当已经报过了）。
/// 三种结果（`accepted` / `stale` / `unknown`）里只有 `accepted` 才算成功：
/// `stale` 说明网关已经改过版（下一轮会拉到新版本），`unknown` 说明这份工作已经没了。
pub(crate) async fn ack_work(config: &AgentConfig, work_id: &str, plan_version: i64) -> bool {
    let Some(endpoint) = config.control_plane.endpoint.as_deref() else {
        return false;
    };
    let Some(agent_id) = config.agent.agent_id.as_deref() else {
        return false;
    };
    let request = AckWork {
        api_version: wist_contracts::API_VERSION_V1.to_string(),
        kind: ACK_WORK_KIND.to_string(),
        agent_id: agent_id.to_string(),
        instance_id: config
            .agent
            .instance_name
            .as_deref()
            .unwrap_or_default()
            .to_string(),
        work_id: work_id.to_string(),
        plan_version,
        acknowledged_at: now_rfc3339(),
    };
    let client = match enrollment_http_client(config) {
        Ok(client) => client,
        Err(err) => {
            log::warn!("wist-agentd work ack: failed to build client: {err}");
            return false;
        }
    };
    let url = format!("{}/api/v1/agent/work:ack", endpoint.trim_end_matches('/'));
    match client
        .post(&url)
        .timeout(WORK_REQUEST_TIMEOUT)
        .json(&request)
        .send()
        .await
    {
        Ok(response) if response.status().is_success() => {
            match response.json::<WorkAccepted>().await {
                Ok(accepted) => accepted.status == "accepted",
                Err(err) => {
                    log::warn!("wist-agentd work ack failed: invalid response: {err}");
                    false
                }
            }
        }
        Ok(response) => {
            log::warn!(
                "wist-agentd work ack failed: HTTP {} from {endpoint}",
                response.status()
            );
            false
        }
        Err(err) => {
            log::warn!("wist-agentd work ack failed: {err}");
            false
        }
    }
}

/// 把一次性工作的**执行结果**（进度/终态）报给网关。
///
/// 与 [`ack_work`] 的分工：确认回答「我收到了」，这里回答「我做得怎么样了」。
/// 分开的理由是失效代价不同 —— 确认丢了只是页面晚一拍，结果丢了则意味着
/// 「一件改变机器状态的活做完了，而控制面永远不知道它成没成」。
///
/// 返回值与业务状态无关：`accepted` / `stale` / `unknown` 都算**报出去了**
/// （`stale` = 网关那边已经了结，`unknown` = 这件活不归它管）—— 重发改变不了结论，
/// 只会白跑一趟。只有「根本没送到」才返回 `false`，交给下一轮重试。
pub(crate) async fn report_work_result(
    config: &AgentConfig,
    work_id: &str,
    status: &str,
    detail: &str,
) -> bool {
    let Some(endpoint) = config.control_plane.endpoint.as_deref() else {
        return false;
    };
    let Some(agent_id) = config.agent.agent_id.as_deref() else {
        return false;
    };
    let request = ReportWorkResult {
        api_version: wist_contracts::API_VERSION_V1.to_string(),
        kind: REPORT_WORK_RESULT_KIND.to_string(),
        agent_id: agent_id.to_string(),
        instance_id: config
            .agent
            .instance_name
            .as_deref()
            .unwrap_or_default()
            .to_string(),
        work_id: work_id.to_string(),
        status: status.to_string(),
        detail: detail.to_string(),
        reported_at: now_rfc3339(),
    };
    let client = match enrollment_http_client(config) {
        Ok(client) => client,
        Err(err) => {
            log::warn!("wist-agentd work result: failed to build client: {err}");
            return false;
        }
    };
    let url = format!(
        "{}/api/v1/agent/work:result",
        endpoint.trim_end_matches('/')
    );
    match client
        .post(&url)
        .timeout(WORK_REQUEST_TIMEOUT)
        .json(&request)
        .send()
        .await
    {
        Ok(response) if response.status().is_success() => {
            match response.json::<WorkResultAccepted>().await {
                Ok(_) => true,
                Err(err) => {
                    log::warn!("wist-agentd work result failed: invalid response: {err}");
                    false
                }
            }
        }
        Ok(response) => {
            log::warn!(
                "wist-agentd work result failed: HTTP {} from {endpoint}",
                response.status()
            );
            false
        }
        Err(err) => {
            log::warn!("wist-agentd work result failed: {err}");
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state_store::work::SCHEMA_VERSION_V1;

    fn spec(units: &[(&str, &str, &str)]) -> String {
        // (unit_id, capability, source) —— source 形如 `FileGlob:/a/b.log`，
        // 可加 `@<multiline>` 后缀声明读法（如 `FileGlob:/a/b.log@indented`）。
        let units: Vec<String> = units
            .iter()
            .map(|(unit_id, capability, source)| {
                let (source, multiline) = match source.split_once('@') {
                    Some((source, multiline)) => (source, multiline),
                    None => (*source, "none"),
                };
                let (kind, target) = source.split_once(':').expect("source kind:target");
                format!(
                    r#"{{"unit_id":"{unit_id}","capability":"{capability}","rule_ref":"r","requires_privilege":"none","sources":[{{"kind":"{kind}","target":"{target}","multiline":"{multiline}"}}]}}"#
                )
            })
            .collect();
        format!(r#"{{"units":[{}]}}"#, units.join(","))
    }

    fn v3_spec(unit_id: &str, capability: &str, source_json: &str, sensitivity: &str) -> String {
        format!(
            r#"{{"schema_version":"v3","units":[{{"unit_id":"{unit_id}","capability":"{capability}","rule_ref":"r","requires_privilege":"none","sources":[{source_json}],"sensitivity":{sensitivity}}}]}}"#
        )
    }

    fn standing(
        work_id: &str,
        family: &str,
        plan_version: i64,
        status: &str,
        spec: &str,
    ) -> StandingWork {
        StandingWork {
            work_id: work_id.to_string(),
            agent_id: "agent-1".to_string(),
            family: family.to_string(),
            spec: spec.to_string(),
            catalog_version: 1,
            plan_version,
            effective_from: "2026-09-23T00:00:00Z".to_string(),
            status: status.to_string(),
            grant_origin: "admin".to_string(),
            spec_origin: "curated".to_string(),
            updated_by: "admin".to_string(),
            updated_at: "2026-09-23T00:00:00Z".to_string(),
        }
    }

    fn grant(sequence: i64, standing: Vec<StandingWork>) -> WorkGrant {
        WorkGrant {
            agent_id: "agent-1".to_string(),
            standing,
            one_shot: Vec::new(),
            sequence,
            granted_at: "2026-09-23T00:00:00Z".to_string(),
        }
    }

    #[test]
    fn v3_spec_sensitivity_is_carried_into_log_flow_and_metric_origins() {
        let sensitivity = r#"{"impact_scope":"individual","exploitability":"low_cost","policy_tier":"strict","redaction_groups":["secrets_strict","identity_hash"]}"#;
        let mut applied = AppliedWorkGrant::default();
        applied.apply(&grant(
            1,
            vec![
                standing(
                    "w-log",
                    "LoginSession",
                    1,
                    "active",
                    &v3_spec(
                        "linux-auth-session",
                        "collect_logs",
                        r#"{"kind":"FileGlob","target":"/var/log/auth.log"}"#,
                        sensitivity,
                    ),
                ),
                standing(
                    "w-flow",
                    "NetworkFlow",
                    1,
                    "active",
                    &v3_spec(
                        "linux-host-flow",
                        "collect_flows",
                        r#"{"kind":"HostFlow"}"#,
                        sensitivity,
                    ),
                ),
                standing(
                    "w-metrics",
                    "HostMetrics",
                    1,
                    "active",
                    &v3_spec(
                        "linux-host-metrics",
                        "collect_metrics",
                        r#"{"kind":"MetricInterval","interval":"15s"}"#,
                        sensitivity,
                    ),
                ),
            ],
        ));
        let expected = serde_json::from_str::<UnitSensitivity>(sensitivity).expect("sensitivity");
        let inputs = applied.log_inputs();
        assert_eq!(inputs.len(), 1);
        assert_eq!(inputs[0].sensitivity.as_ref(), Some(&expected));
        let flow_grants = applied.flow_grants();
        assert_eq!(flow_grants.len(), 1);
        assert_eq!(flow_grants[0].sensitivity.as_ref(), Some(&expected));
        let origin = applied
            .metrics_origin("host_metrics")
            .expect("metrics origin");
        assert_eq!(origin.family, "HostMetrics");
        assert_eq!(origin.unit_id, "linux-host-metrics");
        assert_eq!(origin.sensitivity.as_ref(), Some(&expected));
    }

    #[test]
    fn nothing_is_granted_means_nothing_gets_done() {
        // 一个不做任务工作的 Agent：没有授权就没有日志任务，也不上送指标。
        let applied = AppliedWorkGrant::default();
        assert!(applied.log_inputs().is_empty());
        assert_eq!(applied.metrics_interval(), None);
        assert!(applied.is_empty());
    }

    #[test]
    fn mysql_collection_requires_a_mysql_instance_source() {
        let mut applied = AppliedWorkGrant::default();
        applied.apply(&grant(
            1,
            vec![standing(
                "w-mysql",
                "MysqlHealth",
                1,
                "active",
                &spec(&[
                    ("mysql", "collect_metrics", "MysqlInstance:auto"),
                    ("interval", "collect_metrics", "MetricInterval:30s"),
                ]),
            )],
        ));

        assert_eq!(
            applied.mysql_grant(),
            Some(MysqlGrant {
                interval: Some(Duration::from_secs(30))
            })
        );
        assert!(
            applied.unsupported_units().is_empty(),
            "能接的 SQL 来源不该报 unsupported：{:?}",
            applied.unsupported_units()
        );
    }

    /// 关键进程指标：授权只带**签名**，周期仍由 `metrics_interval()` 统一算。
    #[test]
    fn key_process_grant_collects_signatures_from_the_authorised_units() {
        let mut applied = AppliedWorkGrant::default();
        applied.apply(&grant(
            1,
            vec![standing(
                "w-proc",
                "ProcessMetrics",
                1,
                "active",
                &spec(&[
                    (
                        "proc",
                        "collect_metrics",
                        "KeyProcessMetrics:unit:kafka|port:9092",
                    ),
                    ("interval", "collect_metrics", "MetricInterval:30s"),
                ]),
            )],
        ));

        let granted = applied.key_process_grant().expect("grant");
        assert_eq!(granted.signatures.len(), 2);
        assert_eq!(granted.signatures[0].label(), "unit:kafka");
        assert_eq!(granted.signatures[1].label(), "port:9092");
        // 认得这个来源，不该报 unsupported（否则会被当成“采集端接不了”）。
        assert!(
            applied.unsupported_units().is_empty(),
            "{:?}",
            applied.unsupported_units()
        );
        // 采多密只有一个真相：`metrics_interval()`。
        assert_eq!(applied.metrics_interval(), Some(Duration::from_secs(30)));
    }

    /// 容器指标：**只看授权**（`ContainerMetrics` 单元）。没授权就不该产容器目标 ——
    /// 否则一台从没授过这个面的机器会“顺手”上送容器序列。
    #[test]
    fn container_metrics_are_collected_only_when_the_face_is_granted() {
        let mut applied = AppliedWorkGrant::default();
        applied.apply(&grant(
            1,
            vec![
                standing(
                    "w-host",
                    "HostMetrics",
                    1,
                    "active",
                    &spec(&[("host", "collect_metrics", "MetricInterval:15s")]),
                ),
                standing(
                    "w-container",
                    "ContainerMetrics",
                    1,
                    "paused",
                    &spec(&[
                        ("ctr", "collect_metrics", "ContainerMetrics:auto"),
                        ("interval", "collect_metrics", "MetricInterval:15s"),
                    ]),
                ),
            ],
        ));
        // 只有主机指标在工作：暂停的容器面不授权采集。
        assert!(!applied.container_metrics_authorized());

        // 容器面真正在干活时才授权。
        let mut applied = AppliedWorkGrant::default();
        applied.apply(&grant(
            2,
            vec![standing(
                "w-container",
                "ContainerMetrics",
                1,
                "active",
                &spec(&[
                    ("ctr", "collect_metrics", "ContainerMetrics:auto"),
                    ("interval", "collect_metrics", "MetricInterval:15s"),
                ]),
            )],
        ));
        assert!(applied.container_metrics_authorized());
        // 认得这个来源，不该报 unsupported（否则会被当成“采集端接不了”）。
        assert!(
            applied.unsupported_units().is_empty(),
            "{:?}",
            applied.unsupported_units()
        );
    }

    /// 主机指标面**不**授权容器采集：容器域只属于 `ContainerMetrics` 面的单元。
    ///
    /// 这条钉住 Phase 3 的分面：`HostMetrics` 的单元只带 `MetricInterval`，拿它推不出任何
    /// 域声明，更不可能是容器 —— 以前容器目标是无条件产出的，现在只看这个面。
    #[test]
    fn a_host_metrics_grant_does_not_authorize_containers() {
        let mut applied = AppliedWorkGrant::default();
        applied.apply(&grant(
            1,
            vec![standing(
                "w-host",
                "HostMetrics",
                1,
                "active",
                &spec(&[("host", "collect_metrics", "MetricInterval:15s")]),
            )],
        ));
        assert!(!applied.container_metrics_authorized());
        // 也不能凭空声明一个容器域（agentd 侧记账同样只看来源）。
        assert!(applied.key_process_grant().is_none());
    }

    /// 写死了容器 id / 路径的授权不算数：采哪些容器只有本机能定。
    #[test]
    fn container_metrics_with_a_hand_written_target_is_not_a_grant() {
        let mut applied = AppliedWorkGrant::default();
        applied.apply(&grant(
            1,
            vec![standing(
                "w-container",
                "ContainerMetrics",
                1,
                "active",
                &spec(&[("ctr", "collect_metrics", "ContainerMetrics:abc123")]),
            )],
        ));

        assert!(!applied.container_metrics_authorized());
        // 但要如实报出来，不能当没看见。
        assert_eq!(
            applied.unsupported_units().len(),
            1,
            "{:?}",
            applied.unsupported_units()
        );
    }

    /// **单元只带签名、没有 `MetricInterval`** 时仍然上送（走内建默认 15s），
    /// 但“用了兜底值”必须能看出来（`summary` 里的 `default` 字样）。
    ///
    /// 这是设计 §2 第 5 条的边界：授权了就不能静默无数据；缺周期是**策展缺口**，
    /// 不是“不上送”的理由。
    #[test]
    fn a_key_process_unit_without_an_interval_still_uploads_at_the_default() {
        let mut applied = AppliedWorkGrant::default();
        applied.apply(&grant(
            1,
            vec![standing(
                "w-proc",
                "ProcessMetrics",
                1,
                "active",
                &spec(&[("proc", "collect_metrics", "KeyProcessMetrics:unit:kafka")]),
            )],
        ));

        // 选目标不受影响。
        assert_eq!(
            applied.key_process_grant().expect("grant").signatures.len(),
            1
        );
        // 也不会因为缺周期就不上送。
        assert_eq!(
            applied.metrics_interval(),
            Some(Duration::from_secs(DEFAULT_METRICS_UPLINK_SECONDS))
        );
        assert_eq!(
            applied.metrics_interval_detail(),
            Some((Duration::from_secs(DEFAULT_METRICS_UPLINK_SECONDS), true)),
            "必须能区分“策展写的 15s”和“兜底的 15s”"
        );
        let summary = applied.summary();
        assert!(summary.contains("metrics=on(15s default)"), "{summary}");
        // 来源本身是合法的（它只是缺了个周期），不能报 unsupported。
        assert!(applied.unsupported_units().is_empty());
    }

    /// 两份指标工作：一份显式周期、一份缺周期 —— 取**最密**，并如实标注不是兜底。
    #[test]
    fn the_tightest_interval_wins_across_works() {
        let mut applied = AppliedWorkGrant::default();
        applied.apply(&grant(
            1,
            vec![
                standing(
                    "w-a",
                    "ProcessMetrics",
                    1,
                    "active",
                    &spec(&[("p", "collect_metrics", "KeyProcessMetrics:unit:kafka")]),
                ),
                standing(
                    "w-b",
                    "HostMetrics",
                    1,
                    "active",
                    &spec(&[("h", "collect_metrics", "MetricInterval:5s")]),
                ),
            ],
        ));

        assert_eq!(
            applied.metrics_interval_detail(),
            Some((Duration::from_secs(5), false)),
            "显式 5s 比兜底 15s 密，且结论不来自兜底"
        );
    }

    /// `auto` 不是签名列表：拿不到授权，而且必须**报 unsupported** ——
    /// 静默当成“没这个来源”会让现场以为是没授权。
    #[test]
    fn key_process_metrics_with_auto_is_unsupported_not_silently_ignored() {
        let mut applied = AppliedWorkGrant::default();
        applied.apply(&grant(
            1,
            vec![standing(
                "w-proc",
                "ProcessMetrics",
                1,
                "active",
                &spec(&[("proc", "collect_metrics", "KeyProcessMetrics:auto")]),
            )],
        ));

        assert!(applied.key_process_grant().is_none());
        assert_eq!(applied.unsupported_units().len(), 1);
    }

    /// `HostFlow` 自本版起真的接了采集器：授权就是授权，**不再**进 unsupported ——
    /// 采不了由采集层报（内核/权限/qdisc/网卡），两件事不能混在一起判。
    /// 同时它仍然**不能**变成文件输入（`log_inputs()` 只吃 `FileGlob`）。
    #[test]
    fn host_flow_is_now_a_grant_and_not_an_unsupported_unit() {
        let mut applied = AppliedWorkGrant::default();
        applied.apply(&grant(
            1,
            vec![standing(
                "w-flow",
                "NetworkFlow",
                1,
                "active",
                &spec(&[("flow", "collect_logs", "HostFlow:auto")]),
            )],
        ));

        assert!(applied.log_inputs().is_empty(), "流记录不能变成文件输入");
        assert!(
            applied.unsupported_units().is_empty(),
            "接线后不能再报 unsupported：{:?}",
            applied.unsupported_units()
        );
        let grants = applied.flow_grants();
        assert_eq!(grants.len(), 1);
        assert_eq!(grants[0].work_id, "w-flow");
        assert!(
            applied.summary().contains("flows=1"),
            "{}",
            applied.summary()
        );
    }

    /// Sysmon 网络连接是第四个流采集面：有授权、有独立 origin，但不是 `FlowPlane` 的
    /// 两个 eBPF 面，也不进日志文件任务。
    #[test]
    fn sysmon_flow_is_a_grant_with_its_own_origin_and_not_an_unsupported_unit() {
        let mut applied = AppliedWorkGrant::default();
        applied.apply(&grant(
            1,
            vec![standing(
                "w-sysmon",
                "NetworkFlow",
                1,
                "active",
                &spec(&[(
                    "sysmon",
                    "collect_flows",
                    "SysmonFlow:Microsoft-Windows-Sysmon/Operational",
                )]),
            )],
        ));

        assert!(applied.log_inputs().is_empty());
        assert!(
            applied.unsupported_units().is_empty(),
            "SysmonFlow valid target must not be unsupported: {:?}",
            applied.unsupported_units()
        );
        assert!(
            applied.flow_grants().is_empty(),
            "SysmonFlow is not a FlowPlane eBPF face"
        );
        assert!(applied.interface_flow_grants().is_empty());
        assert!(applied.watch_flow_grants().is_empty());

        let grants = applied.sysmon_flow_grants();
        assert_eq!(grants.len(), 1);
        assert_eq!(grants[0].work_id, "w-sysmon");
        assert_eq!(grants[0].family, "NetworkFlow");
        assert_eq!(grants[0].unit_id, "sysmon");
        assert_eq!(grants[0].run_id, "work-NetworkFlow-sysmon-sysmon");

        let origin = applied.sysmon_origin().expect("sysmon origin");
        assert_eq!(origin.family, "NetworkFlow");
        assert_eq!(origin.unit_id, "sysmon");
    }

    /// 授权必须同时满足「流能力」与「合法 target」；老的 `collect_logs` 仍兼容。
    #[test]
    fn sysmon_flow_grants_need_flow_capability_and_a_valid_target() {
        let target = "SysmonFlow:Microsoft-Windows-Sysmon/Operational";

        // collect_metrics 单元带 SysmonFlow 来源：不是流采集单元，不折算授权。
        let mut applied = AppliedWorkGrant::default();
        applied.apply(&grant(
            1,
            vec![standing(
                "w-metrics",
                "NetworkFlow",
                1,
                "active",
                &spec(&[("m", "collect_metrics", target)]),
            )],
        ));
        assert!(applied.sysmon_flow_grants().is_empty());
        assert!(applied.sysmon_origin().is_none());

        // target 写错：不折算授权，并如实进 unsupported（带预期目标）。
        let mut applied = AppliedWorkGrant::default();
        applied.apply(&grant(
            1,
            vec![standing(
                "w-bad-target",
                "NetworkFlow",
                1,
                "active",
                &spec(&[("sysmon", "collect_flows", "SysmonFlow:Security")]),
            )],
        ));
        assert!(applied.sysmon_flow_grants().is_empty());
        let unsupported = applied.unsupported_units();
        assert_eq!(unsupported.len(), 1);
        assert!(
            unsupported[0].detail.contains("SysmonFlow target"),
            "{unsupported:?}"
        );

        // 暂停的工作不算授权。
        let mut applied = AppliedWorkGrant::default();
        applied.apply(&grant(
            1,
            vec![standing(
                "w-paused",
                "NetworkFlow",
                1,
                "paused",
                &spec(&[("sysmon", "collect_flows", target)]),
            )],
        ));
        assert!(applied.sysmon_flow_grants().is_empty());

        // 旧单元 capability=collect_logs 仍然兼容。
        let mut applied = AppliedWorkGrant::default();
        applied.apply(&grant(
            1,
            vec![standing(
                "w-legacy",
                "NetworkFlow",
                1,
                "active",
                &spec(&[("sysmon", "collect_logs", target)]),
            )],
        ));
        assert_eq!(applied.sysmon_flow_grants().len(), 1);
        assert!(applied.unsupported_units().is_empty());
    }

    /// `flow_grants()` 只认「在干活 + HostFlow + auto」：暂停的不算，写死网卡的不算。
    #[test]
    fn flow_grants_need_an_active_work_and_an_auto_target() {
        let mut applied = AppliedWorkGrant::default();
        applied.apply(&grant(
            1,
            vec![
                standing(
                    "w-flow",
                    "NetworkFlow",
                    1,
                    "active",
                    &spec(&[("flow", "collect_logs", "HostFlow:auto")]),
                ),
                standing(
                    "w-flow-paused",
                    "NetworkFlow",
                    1,
                    "paused",
                    &spec(&[("flow2", "collect_logs", "HostFlow:auto")]),
                ),
                standing(
                    "w-flow-pinned",
                    "NetworkFlow",
                    1,
                    "active",
                    &spec(&[("flow3", "collect_logs", "HostFlow:eth0")]),
                ),
            ],
        ));

        let grants = applied.flow_grants();
        assert_eq!(grants.len(), 1, "{grants:?}");
        assert_eq!(grants[0].work_id, "w-flow");
        assert_eq!(grants[0].unit_id, "flow");
        assert_eq!(grants[0].family, "NetworkFlow");
    }

    /// 写死网卡名要给出**另一条**可操作的原因（只认 `auto`）。
    #[test]
    fn host_flow_with_a_pinned_interface_says_only_auto() {
        let mut applied = AppliedWorkGrant::default();
        applied.apply(&grant(
            1,
            vec![standing(
                "w-flow",
                "NetworkFlow",
                1,
                "active",
                &spec(&[("flow", "collect_logs", "HostFlow:eth0")]),
            )],
        ));

        assert!(applied.log_inputs().is_empty());
        let unsupported = applied.unsupported_units();
        assert_eq!(unsupported.len(), 1);
        assert!(
            unsupported[0].detail.contains("only `auto`"),
            "{}",
            unsupported[0].detail
        );
    }

    /// 网卡全流量授权按**网卡名**展开：一个单元里写几条 `iface:` 就出几条。
    #[test]
    fn interface_flow_grants_expand_per_interface_name() {
        let mut applied = AppliedWorkGrant::default();
        applied.apply(&grant(
            1,
            vec![
                standing(
                    "w-nic",
                    "NetworkTraffic",
                    1,
                    "active",
                    &spec(&[("nic", "collect_logs", "InterfaceFlow:iface:wt0")]),
                ),
                standing(
                    "w-nic2",
                    "NetworkTraffic",
                    1,
                    "active",
                    &spec(&[("nic2", "collect_logs", "InterfaceFlow:iface:eth0.100")]),
                ),
                // 不是 `collect_logs` → 不采流。
                standing(
                    "w-metrics",
                    "NetworkTraffic",
                    1,
                    "active",
                    &spec(&[("m", "collect_metrics", "InterfaceFlow:iface:eth1")]),
                ),
                // 暂停的工作不算授权。
                standing(
                    "w-paused",
                    "NetworkTraffic",
                    1,
                    "paused",
                    &spec(&[("p", "collect_logs", "InterfaceFlow:iface:eth2")]),
                ),
                // 另一个采集面：不会出现在全流量授权里。
                standing(
                    "w-host",
                    "NetworkFlow",
                    1,
                    "active",
                    &spec(&[("f", "collect_logs", "HostFlow:auto")]),
                ),
            ],
        ));

        let mut names: Vec<String> = applied
            .interface_flow_grants()
            .into_iter()
            .map(|grant| grant.ifname)
            .collect();
        names.sort();
        assert_eq!(names, ["eth0.100", "wt0"]);
    }

    #[test]
    fn watch_flow_grants_parse_rules_and_report_bad_targets() {
        let mut applied = AppliedWorkGrant::default();
        applied.apply(&grant(
            1,
            vec![
                standing(
                    "w-int",
                    "InternalWatch",
                    1,
                    "active",
                    &spec(&[(
                        "watch",
                        "collect_logs",
                        "WatchFlow:rule:internal-watch|cidr:10.0.0.0/8|port:22|iface:eth0",
                    )]),
                ),
                // 坏 target：不产授权，必须进 unsupported。
                standing(
                    "w-bad",
                    "InternalWatch",
                    1,
                    "active",
                    &spec(&[("watch", "collect_logs", "WatchFlow:rule:only-rule")]),
                ),
                // 暂停的不算。
                standing(
                    "w-paused",
                    "InternalWatch",
                    1,
                    "paused",
                    &spec(&[(
                        "watch",
                        "collect_logs",
                        "WatchFlow:rule:r2|cidr:192.168.0.0/16",
                    )]),
                ),
            ],
        ));

        let grants = applied.watch_flow_grants();
        assert_eq!(grants.len(), 1, "{grants:?}");
        assert_eq!(grants[0].work_id, "w-int");
        assert_eq!(grants[0].rule.rule_id, "internal-watch");
        assert_eq!(grants[0].rule.ports, vec![22]);
        assert_eq!(grants[0].rule.ifname.as_deref(), Some("eth0"));
        assert!(
            applied
                .flow_grants()
                .iter()
                .all(|grant| grant.work_id != "w-int"),
            "内网关注不能出现在公网面授权里"
        );
        let unsupported = applied.unsupported_units();
        assert_eq!(unsupported.len(), 1, "{unsupported:?}");
        assert!(
            unsupported[0].detail.contains("WatchFlow target"),
            "{}",
            unsupported[0].detail
        );
    }

    /// `iface:auto` 不是网卡名 —— 不能变成授权，且要报出可操作的原因。
    #[test]
    fn interface_flow_without_a_concrete_interface_is_reported() {
        let mut applied = AppliedWorkGrant::default();
        applied.apply(&grant(
            1,
            vec![standing(
                "w-nic",
                "NetworkTraffic",
                1,
                "active",
                &spec(&[("nic", "collect_logs", "InterfaceFlow:auto")]),
            )],
        ));

        assert!(applied.interface_flow_grants().is_empty());
        let unsupported = applied.unsupported_units();
        assert_eq!(unsupported.len(), 1, "{unsupported:?}");
        assert!(
            unsupported[0].detail.contains("iface:<name>"),
            "{}",
            unsupported[0].detail
        );
    }

    /// 目录里的 `platform` 如果**未经网关替换**就落到本机，必须报成「网关漏了那一步」。
    ///
    /// 这条不是“参数写法不对”，而是派发链路的 bug 信号；文案要指向网关，
    /// 不能让人去查网卡名，更不能自己猜一张卡采下去。
    #[test]
    fn an_unresolved_platform_target_points_at_the_gateway() {
        let mut applied = AppliedWorkGrant::default();
        applied.apply(&grant(
            1,
            vec![standing(
                "w-nic",
                "NetworkTraffic",
                1,
                "active",
                &spec(&[("nic", "collect_logs", "InterfaceFlow:platform")]),
            )],
        ));

        assert!(applied.interface_flow_grants().is_empty());
        let unsupported = applied.unsupported_units();
        assert_eq!(unsupported.len(), 1, "{unsupported:?}");
        let detail = &unsupported[0].detail;
        assert!(detail.contains("gateway"), "{detail}");
        assert!(detail.contains("iface:<name>"), "{detail}");
    }

    /// 两个面合起来才是「这个 work 要哪几个面」：同一个 work 里两种来源各写一条，
    /// 内部授权必须分成两条、各带自己的面（采集状态按面折叠就靠它）。
    #[test]
    fn all_flow_grants_keeps_one_entry_per_plane() {
        let mut applied = AppliedWorkGrant::default();
        applied.apply(&grant(
            1,
            vec![standing(
                "w-both",
                "NetworkFlow",
                1,
                "active",
                &spec(&[
                    ("internet", "collect_logs", "HostFlow:auto"),
                    ("nic", "collect_logs", "InterfaceFlow:iface:wt0"),
                ]),
            )],
        ));

        let mut planes: Vec<(String, FlowPlane)> = applied
            .all_flow_grants()
            .into_iter()
            .map(|grant| (grant.unit_id, grant.plane))
            .collect();
        planes.sort();
        assert_eq!(
            planes,
            [
                ("internet".to_string(), FlowPlane::Internet),
                ("nic".to_string(), FlowPlane::Full),
            ]
        );
        // 两个导出面各自的授权仍然分得开（谁也不能被对方“补”出来）。
        assert_eq!(applied.flow_grants().len(), 1);
        assert_eq!(applied.interface_flow_grants().len(), 1);
    }

    /// 日志单元里出现 `KeyProcessMetrics` 不能变成指标授权。
    #[test]
    fn key_process_metrics_under_collect_logs_is_not_a_metrics_grant() {
        let mut applied = AppliedWorkGrant::default();
        applied.apply(&grant(
            1,
            vec![standing(
                "w-proc",
                "ProcessMetrics",
                1,
                "active",
                &spec(&[("proc", "collect_logs", "KeyProcessMetrics:unit:kafka")]),
            )],
        ));

        assert!(applied.key_process_grant().is_none());
    }

    #[test]
    fn a_kafka_grant_is_not_a_mysql_grant() {
        // 两个域各自判据：Kafka 授权不能把 MySQL 也拉起来。
        let mut applied = AppliedWorkGrant::default();
        applied.apply(&grant(
            1,
            vec![standing(
                "w-kafka",
                "KafkaBrokerHealth",
                1,
                "active",
                &spec(&[("kafka", "collect_metrics", "KafkaCluster:auto")]),
            )],
        ));

        assert!(applied.kafka_grant().is_some());
        assert!(applied.mysql_grant().is_none());
    }

    #[test]
    fn a_mysql_source_with_a_concrete_target_is_unsupported() {
        let mut applied = AppliedWorkGrant::default();
        applied.apply(&grant(
            1,
            vec![standing(
                "w-mysql",
                "MysqlHealth",
                1,
                "active",
                &spec(&[("mysql", "collect_metrics", "MysqlInstance:10.0.0.1:3306")]),
            )],
        ));

        assert!(applied.mysql_grant().is_none(), "端点只来自自探");
    }

    #[test]
    fn kafka_collection_requires_a_kafka_cluster_source() {
        let mut applied = AppliedWorkGrant::default();
        applied.apply(&grant(
            1,
            vec![standing(
                "w-kafka",
                "KafkaBrokerHealth",
                1,
                "active",
                &spec(&[
                    ("kafka", "collect_metrics", "KafkaCluster:auto"),
                    ("interval", "collect_metrics", "MetricInterval:30s"),
                ]),
            )],
        ));

        assert_eq!(
            applied.kafka_grant(),
            Some(KafkaGrant {
                interval: Some(Duration::from_secs(30))
            })
        );
        assert!(
            applied.unsupported_units().is_empty(),
            "agentd 能接的 Kafka 来源不该报 unsupported：{:?}",
            applied.unsupported_units()
        );
    }

    #[test]
    fn collect_metrics_without_kafka_is_not_a_kafka_grant() {
        let mut applied = AppliedWorkGrant::default();
        applied.apply(&grant(
            1,
            vec![standing(
                "w-host",
                "HostMetrics",
                1,
                "active",
                &spec(&[("host", "collect_metrics", "MetricInterval:15s")]),
            )],
        ));
        assert!(applied.kafka_grant().is_none());
        assert_eq!(
            applied.metrics_interval(),
            Some(Duration::from_secs(15)),
            "主机指标仍照常上送"
        );
    }

    #[test]
    fn a_kafka_source_with_a_concrete_target_is_unsupported() {
        // 端点必须自探：工作里写地址一定会被拒，而且要能说清原因。
        let mut applied = AppliedWorkGrant::default();
        applied.apply(&grant(
            1,
            vec![standing(
                "w-kafka",
                "KafkaBrokerHealth",
                1,
                "active",
                &spec(&[("kafka", "collect_metrics", "KafkaCluster:10.0.0.1:9092")]),
            )],
        ));

        assert!(applied.kafka_grant().is_none());
        let unsupported = applied.unsupported_units();
        assert_eq!(unsupported.len(), 1, "{unsupported:?}");
        assert!(
            unsupported[0].detail.contains("only `auto`"),
            "{} ",
            unsupported[0].detail
        );
    }

    #[test]
    fn a_paused_kafka_work_is_not_a_grant() {
        let mut applied = AppliedWorkGrant::default();
        applied.apply(&grant(
            1,
            vec![standing(
                "w-kafka",
                "KafkaBrokerHealth",
                1,
                "paused",
                &spec(&[("kafka", "collect_metrics", "KafkaCluster:auto")]),
            )],
        ));
        assert!(applied.kafka_grant().is_none(), "暂停不等于撤回，但不采");
    }

    #[test]
    fn a_granted_log_family_becomes_a_local_collection_task() {
        let mut applied = AppliedWorkGrant::default();
        let outcome = applied.apply(&grant(
            1,
            vec![standing(
                "work-1",
                "CrashPanic",
                1,
                "active",
                &spec(&[
                    (
                        "linux-crash-panic",
                        "collect_logs",
                        "FileGlob:/var/lib/systemd/coredump/core.1",
                    ),
                    (
                        "linux-crash-panic-dmesg",
                        "collect_logs",
                        "FileGlob:/var/crash/app.crash",
                    ),
                ]),
            )],
        ));

        assert!(outcome.changed);
        assert_eq!(outcome.started, vec!["work-1"]);
        assert_eq!(outcome.to_ack, vec![("work-1".to_string(), 1)]);

        let inputs = applied.log_inputs();
        assert_eq!(inputs.len(), 2);
        assert_eq!(
            inputs[0].input.input_id,
            "work-CrashPanic-linux-crash-panic"
        );
        assert_eq!(inputs[0].input.path, "/var/lib/systemd/coredump/core.1");
        assert_eq!(
            inputs[1].input.input_id,
            "work-CrashPanic-linux-crash-panic-dmesg"
        );
        assert_eq!(inputs[1].input.path, "/var/crash/app.crash");
        // 授权采集不重放历史（否则派活瞬间会灌进几百 MB）。
        assert_eq!(inputs[0].input.startup_position, "tail");
        assert_eq!(inputs[0].family, "CrashPanic");
        // 指标面无授权 → 不上送。
        assert_eq!(applied.metrics_interval(), None);
    }

    #[test]
    fn a_granted_exporter_source_becomes_a_scheduled_run() {
        let mut applied = AppliedWorkGrant::default();
        applied.apply(&grant(
            1,
            vec![standing(
                "work-1",
                "KernelSystem",
                1,
                "active",
                &spec(&[(
                    "linux-kernel-system",
                    "collect_logs",
                    "Exporter:journalctl-kernel",
                )]),
            )],
        ));
        let runs = applied.exporter_runs();
        assert_eq!(runs.len(), 1);
        assert_eq!(runs[0].exporter_id, "journalctl-kernel");
        assert_eq!(runs[0].arg, None);
        assert_eq!(runs[0].family, "KernelSystem");
        assert_eq!(runs[0].unit_id, "linux-kernel-system");
        // 导出器不是文件输入：不产生 log_inputs，也不算“接不了”。
        assert!(applied.log_inputs().is_empty());
        assert!(applied.unsupported_units().is_empty());
    }

    #[test]
    fn a_windows_event_exporter_keeps_its_event_filter() {
        let source = r#"{"kind":"Exporter","id":"win-evtx-channel","arg":"Security","event_filter":{"include_event_ids":[4624,4625],"exclude_event_ids":[4688]}}"#;
        let spec = format!(
            r#"{{"schema_version":"v2","units":[{{"unit_id":"windows-evtlog-logon","capability":"collect_logs","rule_ref":"","requires_privilege":"root","sources":[{source}]}}]}}"#
        );
        let mut applied = AppliedWorkGrant::default();
        applied.apply(&grant(
            1,
            vec![standing("work-1", "LoginSession", 1, "active", &spec)],
        ));
        let runs = applied.exporter_runs();
        assert_eq!(runs.len(), 1);
        let filter = runs[0]
            .event_filter
            .as_ref()
            .expect("event_filter must be preserved");
        assert_eq!(filter.include_event_ids, vec![4624, 4625]);
        assert_eq!(filter.exclude_event_ids, vec![4688]);
        assert_eq!(runs[0].exporter_id, "win-evtx-channel");
        assert_eq!(runs[0].arg.as_deref(), Some("Security"));
    }

    #[test]
    fn a_v1_windows_event_exporter_keeps_its_event_filter() {
        // gateway 实际下发的 v1 spec 也必须保留 event_filter（v2/v3 只在上层协议里）。
        let unit = r#"{"unit_id":"windows-evtlog-logon","capability":"collect_logs","rule_ref":"","requires_privilege":"root","sources":[{"kind":"Exporter","target":"win-evtx-channel:Security","event_filter":{"include_event_ids":[4624,4625]}}]}"#;
        let spec = format!(r#"{{"units":[{unit}]}}"#);
        let mut applied = AppliedWorkGrant::default();
        applied.apply(&grant(
            1,
            vec![standing("work-v1", "LoginSession", 1, "active", &spec)],
        ));
        let runs = applied.exporter_runs();
        assert_eq!(runs.len(), 1);
        assert_eq!(
            runs[0]
                .event_filter
                .as_ref()
                .expect("v1 event_filter")
                .include_event_ids,
            vec![4624, 4625]
        );
    }

    #[test]
    fn the_kernel_log_unit_becomes_a_scheduled_export_run() {
        // W3：目录里 `linux-kernel-system` 的唯一来源就是它。这条验的是“只有契约认识的 ID
        // 才能折算成任务”—— 词表漏了这个 ID，整台机器的内核日志会安静地变成 unsupported。
        let mut applied = AppliedWorkGrant::default();
        applied.apply(&grant(
            1,
            vec![standing(
                "work-1",
                "KernelSystem",
                1,
                "active",
                &spec(&[(
                    "linux-kernel-system",
                    "collect_logs",
                    "Exporter:journalctl-kernel",
                )]),
            )],
        ));
        let runs = applied.exporter_runs();
        assert_eq!(runs.len(), 1);
        assert_eq!(runs[0].exporter_id, "journalctl-kernel");
        assert_eq!(runs[0].target, "journalctl-kernel");
        assert_eq!(
            runs[0].input_id,
            "work-KernelSystem-linux-kernel-system-exporter"
        );
        assert!(applied.unsupported_units().is_empty());
        // 也不是文件输入。
        assert!(applied.log_inputs().is_empty());
    }

    #[test]
    fn an_exporter_argument_is_kept_out_of_the_id() {
        let mut applied = AppliedWorkGrant::default();
        applied.apply(&grant(
            1,
            vec![standing(
                "work-1",
                "CrashPanic",
                1,
                "active",
                &spec(&[("linux-crash-panic", "collect_logs", "Exporter:dmesg:panic")]),
            )],
        ));
        let runs = applied.exporter_runs();
        assert_eq!(runs.len(), 1);
        assert_eq!(runs[0].exporter_id, "dmesg");
        assert_eq!(runs[0].arg.as_deref(), Some("panic"));
    }

    #[test]
    fn an_unknown_exporter_id_is_reported_not_scheduled() {
        // 还没实现的 ID（如 `praudit`）：不排期，但如实报出来。
        let mut applied = AppliedWorkGrant::default();
        applied.apply(&grant(
            1,
            vec![standing(
                "work-1",
                "PrivilegeExecution",
                1,
                "active",
                &spec(&[(
                    "linux-audit-log",
                    "collect_logs",
                    "Exporter:praudit(/var/audit)",
                )]),
            )],
        ));
        assert!(applied.exporter_runs().is_empty());
        let unsupported = applied.unsupported_units();
        assert_eq!(unsupported.len(), 1);
        assert!(unsupported[0].detail.contains("Exporter"));
    }

    #[test]
    fn metrics_follow_the_granted_interval_and_the_tightest_one_wins() {
        let mut applied = AppliedWorkGrant::default();
        applied.apply(&grant(
            1,
            vec![
                standing(
                    "work-m",
                    "HostMetrics",
                    1,
                    "active",
                    &spec(&[("h-metrics", "collect_metrics", "MetricInterval:15s")]),
                ),
                standing(
                    "work-x",
                    "ProcessMetrics",
                    1,
                    "active",
                    &spec(&[("c-metrics", "collect_metrics", "MetricInterval:60s")]),
                ),
            ],
        ));
        assert_eq!(applied.metrics_interval(), Some(Duration::from_secs(15)));

        // 没写周期的指标工作用默认值继续上送，而不是彻底不上送。
        let mut missing = AppliedWorkGrant::default();
        missing.apply(&grant(
            1,
            vec![standing(
                "work-m",
                "HostMetrics",
                1,
                "active",
                &spec(&[("h-metrics", "collect_metrics", "FileGlob:/x")]),
            )],
        ));
        assert_eq!(
            missing.metrics_interval(),
            Some(Duration::from_secs(DEFAULT_METRICS_UPLINK_SECONDS))
        );
    }

    #[test]
    fn a_paused_work_is_held_but_produces_no_tasks() {
        let mut applied = AppliedWorkGrant::default();
        let applied_once = applied.apply(&grant(
            1,
            vec![standing(
                "work-m",
                "HostMetrics",
                3,
                "active",
                &spec(&[("h-metrics", "collect_metrics", "MetricInterval:15s")]),
            )],
        ));
        assert_eq!(applied_once.to_ack, vec![("work-m".to_string(), 3)]);
        applied.mark_acked("work-m", 3);
        assert!(applied.metrics_interval().is_some());

        let outcome = applied.apply(&grant(
            2,
            vec![standing(
                "work-m",
                "HostMetrics",
                3,
                "paused",
                &spec(&[("h-metrics", "collect_metrics", "MetricInterval:15s")]),
            )],
        ));
        assert_eq!(outcome.stopped, vec!["work-m"]);
        // 暂停是期望状态的一部分：没在做不算漂移，所以不产生"要确认"。
        assert!(outcome.to_ack.is_empty());
        assert_eq!(applied.metrics_interval(), None);
        // 但工作仍被持有，恢复也不重新审定（版本还是 3，直接开始干活）。
        assert!(!applied.is_empty());
        let resumed = applied.apply(&grant(
            3,
            vec![standing(
                "work-m",
                "HostMetrics",
                3,
                "active",
                &spec(&[("h-metrics", "collect_metrics", "MetricInterval:15s")]),
            )],
        ));
        assert_eq!(resumed.started, vec!["work-m"]);
        assert!(resumed.to_ack.is_empty(), "版本没变就不重复确认");
    }

    #[test]
    fn a_bumped_plan_version_is_re_acked_and_re_applied() {
        let mut applied = AppliedWorkGrant::default();
        applied.apply(&grant(
            1,
            vec![standing(
                "work-1",
                "HostMetrics",
                1,
                "active",
                &spec(&[("h-metrics", "collect_metrics", "MetricInterval:15s")]),
            )],
        ));
        applied.mark_acked("work-1", 1);
        // 幂等：同一份快照再来一次，不产生任何变化。
        let repeat = applied.apply(&grant(
            1,
            vec![standing(
                "work-1",
                "HostMetrics",
                1,
                "active",
                &spec(&[("h-metrics", "collect_metrics", "MetricInterval:15s")]),
            )],
        ));
        assert!(!repeat.changed);
        assert!(repeat.to_ack.is_empty());
        assert!(repeat.started.is_empty());

        // 版本 +1（网关改过内容）→ 重新应用、重新确认。
        let bumped = applied.apply(&grant(
            2,
            vec![standing(
                "work-1",
                "HostMetrics",
                2,
                "active",
                &spec(&[("h-metrics", "collect_metrics", "MetricInterval:60s")]),
            )],
        ));
        assert!(bumped.changed);
        assert_eq!(bumped.to_ack, vec![("work-1".to_string(), 2)]);
        assert_eq!(applied.metrics_interval(), Some(Duration::from_secs(60)));
        // 还没回报之前，下一次 apply 仍会要求确认（不会"就地当已确认"）。
        assert_eq!(
            applied
                .apply(&grant(
                    2,
                    vec![standing(
                        "work-1",
                        "HostMetrics",
                        2,
                        "active",
                        &spec(&[("h-metrics", "collect_metrics", "MetricInterval:60s")])
                    )],
                ))
                .to_ack,
            vec![("work-1".to_string(), 2)]
        );
        applied.mark_acked("work-1", 2);
        assert!(
            applied
                .apply(&grant(
                    2,
                    vec![standing(
                        "work-1",
                        "HostMetrics",
                        2,
                        "active",
                        &spec(&[("h-metrics", "collect_metrics", "MetricInterval:60s")])
                    )],
                ))
                .to_ack
                .is_empty()
        );
    }

    #[test]
    fn a_revoked_work_stops_and_an_empty_grant_clears_everything() {
        let mut applied = AppliedWorkGrant::default();
        applied.apply(&grant(
            1,
            vec![standing(
                "work-1",
                "HostMetrics",
                1,
                "active",
                &spec(&[("h-metrics", "collect_metrics", "MetricInterval:15s")]),
            )],
        ));
        // 撤回 = 快照里不再有这条（网关侧状态是 revoked，不再下发）。
        let outcome = applied.apply(&grant(2, Vec::new()));
        assert!(outcome.changed);
        assert_eq!(outcome.stopped, vec!["work-1"]);
        assert_eq!(applied.metrics_interval(), None);
        assert!(applied.is_empty());
    }

    /// 一件一次性工作（默认字段跟实测一致；只改关心的那几个）。
    fn one_shot(work_id: &str, action: &str, spec: &str) -> wist_contracts::work::OneShotWork {
        wist_contracts::work::OneShotWork {
            work_id: work_id.to_string(),
            agent_id: "agent-1".to_string(),
            action: action.to_string(),
            spec: spec.to_string(),
            scheduled_at: "2026-09-23T00:00:00Z".to_string(),
            deadline_at: "2026-09-24T00:00:00Z".to_string(),
            timeout_seconds: 600,
            interruptible: false,
            status: "dispatched".to_string(),
            paused_at: None,
            paused_total_seconds: 0,
            current_step: None,
            completed_steps: Vec::new(),
            attempt: 0,
            issued_by: "admin".to_string(),
            issued_at: "2026-09-23T00:00:00Z".to_string(),
        }
    }

    #[test]
    fn an_unsupported_one_shot_action_is_reported_but_not_dispatched() {
        // 不支持的动作：收到了就**说出来**（不确认、也不装看不见）。
        let mut applied = AppliedWorkGrant::default();
        let mut snapshot = grant(1, Vec::new());
        snapshot.one_shot = vec![one_shot("work-snapshot", "snapshot", "{}")];

        let outcome = applied.apply(&snapshot);
        assert_eq!(outcome.unexecutable_one_shot, vec!["work-snapshot"]);
        assert!(outcome.one_shot_to_dispatch.is_empty());
        assert!(outcome.to_ack.is_empty(), "不确认没执行的活");
        assert!(applied.summary().contains("one_shot_pending=1"));

        // 同一份快照重复应用不重复报（幂等）。
        assert!(applied.apply(&snapshot).unexecutable_one_shot.is_empty());

        // 了结了就不再挂着（快照里不再带它）。
        let outcome = applied.apply(&grant(2, Vec::new()));
        assert!(!outcome.changed || outcome.unexecutable_one_shot.is_empty());
        assert!(applied.summary().contains("one_shot_pending=0"));
    }

    #[test]
    fn an_upgrade_one_shot_is_dispatched_once_and_only_once() {
        // 快照每 30s 重复送到：防重复派发靠的是**执行状态**，不是「这条是新来的」——
        // 后者在 agentd 重启后会重新起一个升级进程。
        let mut applied = AppliedWorkGrant::default();
        let mut snapshot = grant(1, Vec::new());
        snapshot.one_shot = vec![one_shot("work-upgrade", "upgrade", "0.1.4")];

        let outcome = applied.apply(&snapshot);
        assert_eq!(outcome.one_shot_to_dispatch.len(), 1);
        assert_eq!(outcome.one_shot_to_dispatch[0].work_id, "work-upgrade");
        assert!(outcome.unexecutable_one_shot.is_empty());
        assert!(outcome.to_ack.is_empty(), "确认由派发方在真起了进程之后发");

        // 派出去之后（daemon 会 mark）就不再重复派；到了终态同理。
        applied.mark_one_shot_execution("work-upgrade", "dispatched");
        assert!(applied.apply(&snapshot).one_shot_to_dispatch.is_empty());
        applied.mark_one_shot_execution("work-upgrade", "succeeded");
        assert!(applied.apply(&snapshot).one_shot_to_dispatch.is_empty());

        // 派发失败（rejected）也不重试：重试会把「参数坏了」变成「每 30s 再试一次」。
        applied.mark_one_shot_execution("work-upgrade", "rejected");
        assert!(applied.apply(&snapshot).one_shot_to_dispatch.is_empty());
    }

    #[test]
    fn the_local_execution_state_drives_the_view_and_mutual_exclusion() {
        let mut applied = AppliedWorkGrant::default();
        let mut snapshot = grant(1, Vec::new());
        snapshot.one_shot = vec![one_shot("work-upgrade", "upgrade", "0.1.4")];
        applied.apply(&snapshot);
        assert!(!applied.has_upgrade_in_flight(), "还没派出去就不算在做");
        assert_eq!(
            applied.one_shot_execution("work-upgrade").as_deref(),
            Some("unexecuted")
        );
        assert_eq!(applied.one_shot_execution("work-nope"), None);

        applied.mark_one_shot_execution("work-upgrade", "running");
        assert!(applied.has_upgrade_in_flight(), "在做 = 不许再派第二件");
        let view = applied.device_view("t0").expect("view");
        assert_eq!(view.one_shot[0].execution, "running");

        applied.mark_one_shot_execution("work-upgrade", "rolled_back");
        assert!(
            !applied.has_upgrade_in_flight(),
            "回了回滚后的终态就不再占着"
        );
        assert_eq!(
            applied.device_view("t1").expect("view").one_shot[0].execution,
            "rolled_back"
        );
    }

    #[test]
    fn an_in_flight_upgrade_survives_its_work_leaving_the_snapshot() {
        // 撤回、或网关判定到期，都会让这件活从快照里消失 —— 但本机的升级进程还在跑。
        // 丢了执行状态有两个后果：升级做完了没人上报（「它成了」永远到不了网关），
        // 且「有升级在飞」这把互斥锁失效（会并起第二个升级器换同一个二进制）。
        let mut applied = AppliedWorkGrant::default();
        let mut snapshot = grant(1, Vec::new());
        snapshot.one_shot = vec![one_shot("work-upgrade", "upgrade", "0.1.4")];
        applied.apply(&snapshot);
        applied.mark_one_shot_execution("work-upgrade", "dispatched");

        applied.apply(&grant(2, Vec::new()));
        assert_eq!(
            applied.one_shot_execution("work-upgrade").as_deref(),
            Some("dispatched"),
            "在飞的升级不能因为工作离开快照就丢掉"
        );
        assert!(applied.has_upgrade_in_flight(), "互斥锁必须继续有效");

        // 本机视图（落盘）也要留着它 —— 那是跨重启的唯一凭据，丢了结果就永远报不回去。
        let view = applied.device_view("t1").expect("view");
        assert_eq!(view.one_shot.len(), 1);
        assert_eq!(view.one_shot[0].work_id, "work-upgrade");
        assert_eq!(view.one_shot[0].execution, "dispatched");
        let mut restored = AppliedWorkGrant::restore(&view);
        assert_eq!(
            restored.one_shot_execution("work-upgrade").as_deref(),
            Some("dispatched")
        );
        // 重启后再收到一份「没有这件活」的快照，它仍然在飞。
        restored.apply(&grant(3, Vec::new()));
        assert!(restored.has_upgrade_in_flight());

        // 结果回来、也报出去了（终态）才放手。
        applied.mark_one_shot_execution("work-upgrade", "succeeded");
        applied.apply(&grant(4, Vec::new()));
        assert_eq!(applied.one_shot_execution("work-upgrade"), None);
        assert!(applied.device_view("t2").expect("view").one_shot.is_empty());

        // 还没派出去的活跟着快照走：快照没了就是没这回事。
        let mut idle = AppliedWorkGrant::default();
        idle.apply(&snapshot);
        assert_eq!(
            idle.one_shot_execution("work-upgrade").as_deref(),
            Some("unexecuted")
        );
        idle.apply(&grant(2, Vec::new()));
        assert_eq!(idle.one_shot_execution("work-upgrade"), None);
    }

    #[test]
    fn restore_keeps_the_execution_state_so_a_finished_upgrade_is_not_redispatched() {
        // 重启后靠落盘的工作视图恢复：一件已成功的升级不能被当成「刚收到」再派一次。
        let record = crate::state_store::work::WorkRecord {
            schema_version: SCHEMA_VERSION_V1.to_string(),
            recorded_at: "t".to_string(),
            gateway_sequence: 3,
            standing: Vec::new(),
            one_shot: vec![crate::state_store::work::OneShotWorkRecord {
                work_id: "work-upgrade".to_string(),
                action: "upgrade".to_string(),
                spec: "0.1.4".to_string(),
                status: "accepted".to_string(),
                execution: "succeeded".to_string(),
                scheduled_at: "2026-09-23T00:00:00Z".to_string(),
                deadline_at: "2026-09-24T00:00:00Z".to_string(),
                timeout_seconds: 600,
            }],
            metrics_interval_seconds: None,
        };

        let mut restored = AppliedWorkGrant::restore(&record);
        assert_eq!(
            restored.one_shot_execution("work-upgrade").as_deref(),
            Some("succeeded")
        );
        assert!(
            restored.unexecutable_one_shot().is_empty(),
            "能执行的动作不该进「收到但不执行」名单"
        );
        assert!(!restored.has_upgrade_in_flight(), "终态 = 没有在做");

        let mut snapshot = grant(4, Vec::new());
        snapshot.one_shot = vec![one_shot("work-upgrade", "upgrade", "0.1.4")];
        assert!(
            restored.apply(&snapshot).one_shot_to_dispatch.is_empty(),
            "已成功的升级不该在重启后再派一次"
        );
    }

    #[test]
    fn a_broken_spec_is_reported_and_not_acked() {
        let mut applied = AppliedWorkGrant::default();
        let outcome = applied.apply(&grant(
            1,
            vec![standing("work-1", "HostMetrics", 1, "active", "not-json")],
        ));
        // 不确认：网关看到「期望版本没被确认」才是这条坏参数真被看见的形态。
        assert!(outcome.to_ack.is_empty());
        assert_eq!(outcome.broken.len(), 1);
        assert_eq!(outcome.broken[0].0, "work-1");
        assert!(outcome.started.is_empty());
        assert_eq!(applied.metrics_interval(), None);

        // 参数从坏变好 → 开始干活并确认。
        let fixed = applied.apply(&grant(
            2,
            vec![standing(
                "work-1",
                "HostMetrics",
                1,
                "active",
                &spec(&[("h-metrics", "collect_metrics", "MetricInterval:15s")]),
            )],
        ));
        assert_eq!(fixed.started, vec!["work-1"]);
        assert_eq!(fixed.to_ack, vec![("work-1".to_string(), 1)]);
    }

    #[test]
    fn unsupported_sources_are_reported_not_swallowed() {
        let mut applied = AppliedWorkGrant::default();
        applied.apply(&grant(
            1,
            vec![standing(
                "work-1",
                "PrivilegeExecution",
                1,
                "active",
                &spec(&[
                    (
                        "linux-audit-log",
                        "collect_logs",
                        "Exporter:praudit(/var/audit)",
                    ),
                    (
                        "linux-sudo-log",
                        "collect_logs",
                        "FileGlob:/var/log/sudo.log",
                    ),
                ]),
            )],
        ));
        // 能接的接了（一条 FileGlob），接不了的如实报出来。
        assert_eq!(applied.log_inputs().len(), 1);
        let unsupported = applied.unsupported_units();
        assert_eq!(unsupported.len(), 1);
        assert_eq!(unsupported[0].unit_id, "linux-audit-log");
        assert!(unsupported[0].detail.contains("Exporter"));
    }

    #[test]
    fn a_glob_source_becomes_an_input_and_recursive_globs_are_reported() {
        // W1：`FileGlob` 的单层通配是可采的来源（容器日志就靠它）。
        let mut applied = AppliedWorkGrant::default();
        applied.apply(&grant(
            1,
            vec![standing(
                "work-1",
                "ContainerWorkload",
                1,
                "active",
                &spec(&[(
                    "linux-container-stdout",
                    "collect_logs",
                    "FileGlob:/var/log/containers/*.log",
                )]),
            )],
        ));
        let inputs = applied.log_inputs();
        assert_eq!(inputs.len(), 1, "glob 目标应变成采集任务");
        assert_eq!(inputs[0].input.path, "/var/log/containers/*.log");
        assert!(applied.unsupported_units().is_empty());

        // `**` 仍不可执行：递归展开没实现 —— 既不能造一条永远报错的任务，也不能当没看见。
        let mut applied = AppliedWorkGrant::default();
        applied.apply(&grant(
            1,
            vec![standing(
                "work-1",
                "TrafficInspection",
                1,
                "active",
                &spec(&[(
                    "linux-suricata-eve",
                    "collect_logs",
                    "FileGlob:/var/log/**/*.log",
                )]),
            )],
        ));
        assert!(applied.log_inputs().is_empty(), "递归通配不应变成采集任务");
        let unsupported = applied.unsupported_units();
        assert_eq!(unsupported.len(), 1);
        assert!(
            unsupported[0].detail.contains("absolute path"),
            "{}",
            unsupported[0].detail
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_absolute_file_globs_become_agentd_inputs() {
        // 契约 0.24.2 与 agentd 共用同一个 Windows 文件目标判定：覆盖盘符、UNC 与
        // 扩展长度前缀；递归 `**` 仍然拒绝。
        let spec_text = r#"{"units":[
          {"unit_id":"windows-iis-log","capability":"collect_logs","rule_ref":"r","requires_privilege":"none","sources":[{"kind":"FileGlob","target":"C:/inetpub/logs/LogFiles/W3SVC1/*.log","multiline":"none"}]},
          {"unit_id":"windows-unc-log","capability":"collect_logs","rule_ref":"r","requires_privilege":"none","sources":[{"kind":"FileGlob","target":"\\\\fileserver\\share\\logs\\*.log","multiline":"none"}]},
          {"unit_id":"windows-long-log","capability":"collect_logs","rule_ref":"r","requires_privilege":"none","sources":[{"kind":"FileGlob","target":"\\\\?\\C:\\very\\long\\logs\\*.log","multiline":"none"}]},
          {"unit_id":"windows-recursive-log","capability":"collect_logs","rule_ref":"r","requires_privilege":"none","sources":[{"kind":"FileGlob","target":"C:\\logs\\**\\*.log","multiline":"none"}]}
        ]}"#;
        let mut applied = AppliedWorkGrant::default();
        applied.apply(&grant(
            1,
            vec![standing(
                "work-win-logs",
                "ApplicationLogs",
                1,
                "active",
                spec_text,
            )],
        ));
        let paths: Vec<_> = applied
            .log_inputs()
            .into_iter()
            .map(|input| input.input.path)
            .collect();
        assert_eq!(
            paths,
            vec![
                r"C:\inetpub\logs\LogFiles\W3SVC1\*.log".to_string(),
                r"\\fileserver\share\logs\*.log".to_string(),
                r"\\?\C:\very\long\logs\*.log".to_string(),
            ]
        );
        // 0.24.2 起契约与 agentd 对同一组 Windows 绝对路径给出相同结论。
        for target in [
            r"C:\inetpub\logs\LogFiles\W3SVC1\*.log",
            r"\\fileserver\share\logs\*.log",
            r"\\?\C:\very\long\logs\*.log",
        ] {
            assert!(
                wist_contracts::work::is_executable_source("FileGlob", target),
                "contract must accept {target}"
            );
        }
        assert!(!wist_contracts::work::is_executable_source(
            "FileGlob",
            r"C:\logs\**\*.log"
        ));
        let unsupported = applied.unsupported_units();
        assert_eq!(unsupported.len(), 1);
        assert_eq!(unsupported[0].unit_id, "windows-recursive-log");
        assert!(unsupported[0].detail.contains("absolute path"));
    }

    #[test]
    fn exclude_globs_travel_from_the_spec_into_the_input() {
        // 选源排除项是「这份采集面不该采什么」，属于单元而不是本机偏好 ——
        // 不多带一层就等于把容器日志又退回成「把业务名写进 pattern」。
        let spec_text = r#"{"units":[{"unit_id":"linux-container-stdout","capability":"collect_logs","rule_ref":"r","requires_privilege":"root","sources":[{"kind":"FileGlob","target":"/var/log/containers/*.log","multiline":"none","exclude_globs":["/var/log/containers/*_kube-system_*.log"]}]}]}"#;
        let mut applied = AppliedWorkGrant::default();
        applied.apply(&grant(
            1,
            vec![standing(
                "work-1",
                "ContainerWorkload",
                1,
                "active",
                spec_text,
            )],
        ));
        let inputs = applied.log_inputs();
        assert_eq!(inputs.len(), 1);
        assert_eq!(
            inputs[0].input.exclude_globs,
            vec!["/var/log/containers/*_kube-system_*.log".to_string()]
        );
    }

    #[test]
    fn suffixes_travel_from_the_spec_into_the_input() {
        // 自定义采集目录：目录 + 可选后缀是**工作内容**，agentd 不自己猜“哪些算日志”。
        let spec_text = r#"{"units":[{"unit_id":"application-log","capability":"collect_logs","rule_ref":"agent_uplink","requires_privilege":"none","sources":[{"kind":"FileGlob","target":"/data/logs/myproj","multiline":"none","suffixes":["log",".txt"]}]}]}"#;
        let mut applied = AppliedWorkGrant::default();
        applied.apply(&grant(
            1,
            vec![standing("work-1", "ApplicationLog", 1, "active", spec_text)],
        ));
        let inputs = applied.log_inputs();
        assert_eq!(inputs.len(), 1);
        assert_eq!(inputs[0].input.path, "/data/logs/myproj");
        assert_eq!(
            inputs[0].input.suffixes,
            vec!["log".to_string(), ".txt".to_string()]
        );
    }

    #[test]
    fn container_filters_travel_from_the_spec_into_the_input() {
        // W2：结构化过滤器同样是**单元的选择结论**，不多带一层就等于把 namespace
        // 白名单又退回成“写 N 条 path pattern”。
        let spec_text = r#"{"units":[{"unit_id":"linux-container-stdout","capability":"collect_logs","rule_ref":"r","requires_privilege":"root","sources":[{"kind":"FileGlob","target":"/var/log/containers/*.log","multiline":"none","filters":{"namespace_in":["prod","kube-system"],"pod_not_in":["debug-pod"]}}]}]}"#;
        let mut applied = AppliedWorkGrant::default();
        applied.apply(&grant(
            1,
            vec![standing(
                "work-1",
                "ContainerWorkload",
                1,
                "active",
                spec_text,
            )],
        ));
        let inputs = applied.log_inputs();
        assert_eq!(inputs.len(), 1);
        assert_eq!(
            inputs[0].input.filters.namespace_in,
            vec!["prod".to_string(), "kube-system".to_string()]
        );
        assert_eq!(
            inputs[0].input.filters.pod_not_in,
            vec!["debug-pod".to_string()]
        );
    }

    #[test]
    fn noise_needles_travel_from_the_spec_into_the_input() {
        // W4：丢哪些噪音行也是**策展结论**（跟着单元走），agentd 不自己维护一份字典。
        let spec_text = r#"{"units":[{"unit_id":"linux-auth-session","capability":"collect_logs","rule_ref":"r","requires_privilege":"root","sources":[{"kind":"FileGlob","target":"/var/log/auth.log","multiline":"none","drop_if_contains":["pam_unix(cron:session)","systemd-logind"]}]}]}"#;
        let mut applied = AppliedWorkGrant::default();
        applied.apply(&grant(
            1,
            vec![standing("work-1", "LoginSession", 1, "active", spec_text)],
        ));
        let inputs = applied.log_inputs();
        assert_eq!(inputs.len(), 1);
        assert_eq!(
            inputs[0].input.drop_if_contains,
            vec![
                "pam_unix(cron:session)".to_string(),
                "systemd-logind".to_string()
            ]
        );
    }

    #[test]
    fn task_ids_are_filename_safe() {
        // 目录是策展数据，unit_id 由一个没有字符集校验的上游手写。
        let mut applied = AppliedWorkGrant::default();
        applied.apply(&grant(
            1,
            vec![standing(
                "work-1",
                "SoftwareChange",
                1,
                "active",
                &spec(&[("weird/../id", "collect_logs", "FileGlob:/var/log/app.log")]),
            )],
        ));
        let inputs = applied.log_inputs();
        assert_eq!(inputs[0].input.input_id, "work-SoftwareChange-weird----id");
        assert!(!inputs[0].input.input_id.contains('/'));
    }

    #[test]
    fn the_declared_read_mode_reaches_the_file_input() {
        // 「怎么读这条来源」是策展声明的，agentd 只负责照搬（它不该自己猜文件格式）。
        let mut applied = AppliedWorkGrant::default();
        applied.apply(&grant(
            1,
            vec![
                standing(
                    "work-folded",
                    "SoftwareChange",
                    1,
                    "active",
                    &spec(&[(
                        "mac-software-change",
                        "collect_logs",
                        "FileGlob:/var/log/install.log@indented",
                    )]),
                ),
                standing(
                    "work-single",
                    "CrashPanic",
                    1,
                    "active",
                    &spec(&[(
                        "linux-crash-panic",
                        "collect_logs",
                        "FileGlob:/var/lib/systemd/coredump/core.1",
                    )]),
                ),
            ],
        ));
        let by_id: BTreeMap<String, String> = applied
            .log_inputs()
            .into_iter()
            .map(|entry| (entry.input.input_id, entry.input.multiline_mode))
            .collect();
        assert_eq!(
            by_id.get("work-SoftwareChange-mac-software-change"),
            Some(&"indented".to_string())
        );
        // 没声明的来源默认一行一条。
        assert_eq!(
            by_id.get("work-CrashPanic-linux-crash-panic"),
            Some(&"none".to_string())
        );
    }

    // ── 本机工作视图（state/work.json）──

    #[test]
    fn a_work_view_needs_a_received_grant_and_carries_what_we_are_doing() {
        // 还没收到任何快照（序号仍是初始的 0）："没有工作"此刻是个**未知**而不是事实，
        // 不该凭空写一份空清单让人以为"确实没活干"。
        assert!(AppliedWorkGrant::default().device_view("t0").is_none());

        let mut applied = AppliedWorkGrant::default();
        applied.apply(&grant(
            4,
            vec![
                standing(
                    "work-m",
                    "HostMetrics",
                    2,
                    "active",
                    &spec(&[("h-metrics", "collect_metrics", "MetricInterval:15s")]),
                ),
                standing(
                    "work-l",
                    "CrashPanic",
                    1,
                    "active",
                    &spec(&[(
                        "linux-crash-panic",
                        "collect_logs",
                        "FileGlob:/var/lib/systemd/coredump/core.1",
                    )]),
                ),
            ],
        ));
        applied.mark_acked("work-m", 2);

        let view = applied.device_view("t-recorded").expect("view");
        assert_eq!(view.schema_version, SCHEMA_VERSION_V1);
        assert_eq!(view.recorded_at, "t-recorded");
        // 只留最小溯源，不是授权副本：想知道网关当时发了什么，答案在网关。
        assert_eq!(view.gateway_sequence, 4);
        assert_eq!(view.metrics_interval_seconds, Some(15));
        assert!(view.one_shot.is_empty());

        let metrics = view
            .standing
            .iter()
            .find(|work| work.work_id == "work-m")
            .expect("work-m");
        assert_eq!(metrics.family, "HostMetrics");
        assert_eq!(metrics.status, "active");
        assert_eq!(metrics.plan_version, 2);
        assert_eq!(metrics.acknowledged_version, Some(2));
        // 工作内容：真在采什么。
        assert_eq!(metrics.units.len(), 1);
        assert_eq!(metrics.units[0].unit_id, "h-metrics");
        assert!(metrics.tasks.is_empty(), "指标类工作没有采集任务");

        let logs = view
            .standing
            .iter()
            .find(|work| work.work_id == "work-l")
            .expect("work-l");
        // 没确认的就不该写成已确认。
        assert_eq!(logs.acknowledged_version, None);
        assert_eq!(logs.units.len(), 1);
        assert_eq!(logs.units[0].sources[0].kind, "FileGlob");
        // 本机跑起来的采集任务：任务 id 同时是落盘目录名。
        assert_eq!(logs.tasks.len(), 1);
        assert_eq!(logs.tasks[0].input_id, "work-CrashPanic-linux-crash-panic");
        assert_eq!(logs.tasks[0].path, "/var/lib/systemd/coredump/core.1");
        assert_eq!(logs.tasks[0].startup_position, "tail");
    }

    #[test]
    fn the_work_view_holds_the_one_shot_work_we_have_not_executed() {
        let mut applied = AppliedWorkGrant::default();
        let mut snapshot = grant(1, Vec::new());
        snapshot.one_shot = vec![wist_contracts::work::OneShotWork {
            work_id: "work-upgrade".to_string(),
            agent_id: "agent-1".to_string(),
            action: "upgrade".to_string(),
            spec: "0.1.4".to_string(),
            scheduled_at: "2026-09-23T00:00:00Z".to_string(),
            deadline_at: "2026-09-24T00:00:00Z".to_string(),
            timeout_seconds: 600,
            interruptible: false,
            status: "dispatched".to_string(),
            paused_at: None,
            paused_total_seconds: 0,
            current_step: None,
            completed_steps: Vec::new(),
            attempt: 0,
            issued_by: "admin".to_string(),
            issued_at: "2026-09-23T00:00:00Z".to_string(),
        }];
        applied.apply(&snapshot);

        let view = applied.device_view("t0").expect("view");
        assert_eq!(view.one_shot.len(), 1);
        let work = &view.one_shot[0];
        assert_eq!(work.work_id, "work-upgrade");
        assert_eq!(work.action, "upgrade");
        assert_eq!(work.spec, "0.1.4");
        // 两个轴分开记：`status` 是网关侧的派发状态，`execution` 是本机执行状态。
        assert_eq!(work.status, "dispatched");
        assert_eq!(work.execution, "unexecuted");
        assert_eq!(work.deadline_at, "2026-09-24T00:00:00Z");
        assert_eq!(work.timeout_seconds, 600);

        // 了结了就不该继续挂在"我手里的活"里。
        applied.apply(&grant(2, Vec::new()));
        assert!(applied.device_view("t1").expect("view").one_shot.is_empty());
    }

    #[test]
    fn restore_brings_back_the_confirmed_versions_so_nothing_is_re_acked() {
        let mut applied = AppliedWorkGrant::default();
        applied.apply(&grant(
            4,
            vec![standing(
                "work-m",
                "HostMetrics",
                2,
                "active",
                &spec(&[("h-metrics", "collect_metrics", "MetricInterval:15s")]),
            )],
        ));
        applied.mark_acked("work-m", 2);
        let view = applied.device_view("t0").expect("view");

        // 重启：从本机工作视图恢复（照的就是 apply + mark_acked 这条主路）。
        let mut restored = AppliedWorkGrant::restore(&view);
        assert_eq!(restored.sequence(), 4);
        assert_eq!(restored.metrics_interval(), Some(Duration::from_secs(15)));
        assert!(restored.summary().contains("working=1"));

        // 关键：同一份快照再来一次**不会**重复确认，也不会在页面上闪一次漂移。
        let repeat = restored.apply(&applied_grant_repeat());
        assert!(!repeat.changed);
        assert!(repeat.to_ack.is_empty());
        assert!(restored.apply(&applied_grant_repeat()).to_ack.is_empty());

        // 但真涨了版本还是要重新应用并重新确认。
        let bumped = restored.apply(&grant(
            5,
            vec![standing(
                "work-m",
                "HostMetrics",
                3,
                "active",
                &spec(&[("h-metrics", "collect_metrics", "MetricInterval:60s")]),
            )],
        ));
        assert_eq!(bumped.to_ack, vec![("work-m".to_string(), 3)]);
        assert_eq!(restored.metrics_interval(), Some(Duration::from_secs(60)));
    }

    #[test]
    fn restore_writes_back_an_identical_view() {
        // 落盘 → 恢复 → 再落盘：两份视图必须一样。这条往返把"视图"与"恢复"
        // 锁在一起，否则恢复漏掉的字段会一直安静地退化。
        let mut applied = AppliedWorkGrant::default();
        let mut snapshot = grant(
            7,
            vec![standing(
                "work-l",
                "CrashPanic",
                1,
                "active",
                &spec(&[(
                    "linux-crash-panic",
                    "collect_logs",
                    "FileGlob:/var/lib/systemd/coredump/core.1",
                )]),
            )],
        );
        snapshot.one_shot = vec![wist_contracts::work::OneShotWork {
            work_id: "work-exec".to_string(),
            agent_id: "agent-1".to_string(),
            action: "exec".to_string(),
            spec: "id".to_string(),
            scheduled_at: "2026-09-23T00:00:00Z".to_string(),
            deadline_at: "2026-09-24T00:00:00Z".to_string(),
            timeout_seconds: 60,
            interruptible: true,
            status: "dispatched".to_string(),
            paused_at: None,
            paused_total_seconds: 0,
            current_step: None,
            completed_steps: Vec::new(),
            attempt: 0,
            issued_by: "admin".to_string(),
            issued_at: "2026-09-23T00:00:00Z".to_string(),
        }];
        applied.apply(&snapshot);
        let first = applied.device_view("t-recorded").expect("view");

        let back = AppliedWorkGrant::restore(&first)
            .device_view("t-recorded")
            .expect("view");
        assert_eq!(first, back);
    }

    fn applied_grant_repeat() -> WorkGrant {
        grant(
            4,
            vec![standing(
                "work-m",
                "HostMetrics",
                2,
                "active",
                &spec(&[("h-metrics", "collect_metrics", "MetricInterval:15s")]),
            )],
        )
    }

    #[test]
    fn summary_answers_what_is_going_on_at_a_glance() {
        let mut applied = AppliedWorkGrant::default();
        applied.apply(&grant(
            1,
            vec![
                standing(
                    "work-m",
                    "HostMetrics",
                    1,
                    "active",
                    &spec(&[("h-metrics", "collect_metrics", "MetricInterval:15s")]),
                ),
                standing(
                    "work-l",
                    "CrashPanic",
                    1,
                    "active",
                    &spec(&[(
                        "linux-crash-panic",
                        "collect_logs",
                        "FileGlob:/var/lib/systemd/coredump/core.1",
                    )]),
                ),
                standing(
                    "work-p",
                    "LoginSession",
                    1,
                    "paused",
                    &spec(&[(
                        "linux-auth-session",
                        "collect_logs",
                        "FileGlob:/var/log/auth.log",
                    )]),
                ),
            ],
        ));
        let summary = applied.summary();
        assert!(summary.contains("held=3"), "{summary}");
        assert!(summary.contains("working=2"), "{summary}");
        assert!(summary.contains("log_inputs=1"), "{summary}");
        assert!(summary.contains("metrics=on(15s)"), "{summary}");
    }

    // ── 与网关的往返（拉快照 / 回报确认） ──

    use std::io::{Read, Write as _};
    use std::net::TcpListener;

    use crate::config::agent_config::{
        AgentSection, ControlPlaneSection, ExecutionSection, PathsSection,
    };

    fn test_config(endpoint: String) -> AgentConfig {
        AgentConfig::new(
            AgentSection {
                agent_id: Some("agent-x".to_string()),
                environment_id: None,
                instance_name: Some("instance-x".to_string()),
            },
            ControlPlaneSection {
                enabled: true,
                endpoint: Some(endpoint),
                enrollment_token: None,
                credential_request: None,
                credential_id: None,
                credential_expires_at: None,
                tls_mode: None,
                trust_bundle: None,
                auth_mode: None,
            },
            PathsSection {
                root_dir: ".".to_string(),
                run_dir: "run".to_string(),
                state_dir: "state".to_string(),
                log_dir: "log".to_string(),
            },
            ExecutionSection::default(),
        )
    }

    /// 收一个完整请求（含 body）。
    fn read_http_request(socket: &mut std::net::TcpStream) -> String {
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("set read timeout");
        let mut bytes = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            let read = socket.read(&mut chunk).expect("read request");
            if read == 0 {
                break;
            }
            bytes.extend_from_slice(&chunk[..read]);
            let Some(header_end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") else {
                continue;
            };
            let headers = String::from_utf8_lossy(&bytes[..header_end]).to_string();
            let content_length = headers
                .lines()
                .find_map(|line| {
                    let (key, value) = line.split_once(':')?;
                    if key.trim().eq_ignore_ascii_case("content-length") {
                        value.trim().parse::<usize>().ok()
                    } else {
                        None
                    }
                })
                .unwrap_or(0);
            if bytes.len() >= header_end + 4 + content_length {
                break;
            }
        }
        String::from_utf8_lossy(&bytes).into_owned()
    }

    fn serve_once(listener: TcpListener, body: &'static str) -> std::thread::JoinHandle<String> {
        std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().expect("accept");
            let request = read_http_request(&mut socket);
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            socket
                .write_all(response.as_bytes())
                .expect("write response");
            request
        })
    }

    #[tokio::test]
    async fn fetch_work_grant_posts_poll_and_parses_the_snapshot() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let endpoint = format!("http://{}", listener.local_addr().expect("addr"));
        let body = r#"{"agent_id":"agent-x","standing":[{"work_id":"w1","agent_id":"agent-x","family":"HostMetrics","spec":"{\"units\":[]}","catalog_version":1,"plan_version":2,"effective_from":"t","status":"active","updated_by":"admin","updated_at":"t"}],"one_shot":[],"sequence":7,"granted_at":"t"}"#;
        let server = serve_once(listener, body);

        let grant = fetch_work_grant(&test_config(endpoint), 3)
            .await
            .expect("grant returned");
        let request = server.join().expect("join server");

        assert!(request.contains("/api/v1/agent/work:poll"));
        // 凭据走客户端证书（mTLS）：请求里不再带 Authorization 头。
        assert!(!request.to_lowercase().contains("authorization:"));
        assert!(request.contains("\"kind\":\"poll_work\""));
        assert!(request.contains("\"api_version\":\"v1\""));
        assert!(request.contains("\"agent_id\":\"agent-x\""));
        assert!(request.contains("\"instance_id\":\"instance-x\""));
        // 带上手上那份的授权序号：网关可以据此在没变化时短路。
        assert!(request.contains("\"last_seen_sequence\":3"));
        assert_eq!(grant.sequence, 7);
        assert_eq!(grant.standing[0].plan_version, 2);
    }

    #[tokio::test]
    async fn fetch_work_grant_returns_none_when_the_gateway_is_unreachable() {
        // 拉不到 ≠ 没授权：返回 None，调用方保留上次应用的工作。
        let config = test_config("http://127.0.0.1:1".to_string());
        assert!(fetch_work_grant(&config, 0).await.is_none());
        // 没入网（没有端点/凭据）时同样安静地返回 None，而不是报错。
        let mut offline = test_config("http://127.0.0.1:1".to_string());
        offline.control_plane.endpoint = None;
        assert!(fetch_work_grant(&offline, 0).await.is_none());
    }

    #[tokio::test]
    async fn ack_work_reports_the_version_and_only_accepted_counts() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let endpoint = format!("http://{}", listener.local_addr().expect("addr"));
        let body = r#"{"work_id":"w1","status":"accepted","accepted_at":"t"}"#;
        let server = serve_once(listener, body);
        assert!(ack_work(&test_config(endpoint), "w1", 2).await);
        let request = server.join().expect("join server");
        assert!(request.contains("/api/v1/agent/work:ack"));
        assert!(request.contains("\"kind\":\"ack_work\""));
        // 与其它控制面调用同口径：明文 http 也无条件带 agent 凭据。
        // 凭据走客户端证书（mTLS）：请求里不再带 Authorization 头。
        assert!(!request.to_lowercase().contains("authorization:"));
        assert!(request.contains("\"work_id\":\"w1\""));
        assert!(request.contains("\"plan_version\":2"));

        // `stale`（网关已改版）不算确认：下一轮拉新版本再报。
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let endpoint = format!("http://{}", listener.local_addr().expect("addr"));
        let server = serve_once(
            listener,
            r#"{"work_id":"w1","status":"stale","accepted_at":"t"}"#,
        );
        assert!(!ack_work(&test_config(endpoint), "w1", 2).await);
        server.join().expect("join server");
    }

    #[tokio::test]
    async fn report_work_result_posts_the_status_and_detail() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let endpoint = format!("http://{}", listener.local_addr().expect("addr"));
        let body = r#"{"work_id":"w1","status":"accepted","accepted_at":"t"}"#;
        let server = serve_once(listener, body);
        assert!(report_work_result(&test_config(endpoint), "w1", "failed", "已回滚到 0.1.3").await);
        let request = server.join().expect("join server");
        assert!(request.contains("/api/v1/agent/work:result"));
        assert!(request.contains("\"kind\":\"report_work_result\""));
        // 与其它控制面调用同口径：明文 http 也无条件带 agent 凭据。
        // 凭据走客户端证书（mTLS）：请求里不再带 Authorization 头。
        assert!(!request.to_lowercase().contains("authorization:"));
        assert!(request.contains("\"work_id\":\"w1\""));
        assert!(request.contains("\"status\":\"failed\""));
        assert!(request.contains("已回滚到 0.1.3"));

        // `stale` 也算「报出去了」：一件活只能有一个终态，重发改变不了结论，只会白跑一趟。
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let endpoint = format!("http://{}", listener.local_addr().expect("addr"));
        let server = serve_once(
            listener,
            r#"{"work_id":"w1","status":"stale","accepted_at":"t"}"#,
        );
        assert!(report_work_result(&test_config(endpoint), "w1", "succeeded", "").await);
        server.join().expect("join server");
    }

    #[test]
    fn self_discovered_source_predicates_stay_in_sync_with_the_contracts_crate() {
        use wist_contracts::work::CollectionSourceKind;

        // kind 字符串只有契约一份：agentd 这边的常量必须是它的别名。
        assert_eq!(
            KAFKA_CLUSTER_SOURCE_KIND,
            CollectionSourceKind::KafkaCluster.as_str()
        );
        assert_eq!(
            MYSQL_INSTANCE_SOURCE_KIND,
            CollectionSourceKind::MysqlInstance.as_str()
        );
        assert_eq!(
            PG_INSTANCE_SOURCE_KIND,
            CollectionSourceKind::PostgresInstance.as_str()
        );
        assert_eq!(
            DORIS_CLUSTER_SOURCE_KIND,
            CollectionSourceKind::DorisCluster.as_str()
        );

        // 四个域：只认 auto（空串兼容旧网关），写具体地址一律拒绝。
        type Predicate = fn(&str, &str) -> bool;
        let predicates: [(&str, Predicate); 4] = [
            (KAFKA_CLUSTER_SOURCE_KIND, is_kafka_cluster_source),
            (MYSQL_INSTANCE_SOURCE_KIND, is_mysql_instance_source),
            (PG_INSTANCE_SOURCE_KIND, is_pg_instance_source),
            (DORIS_CLUSTER_SOURCE_KIND, is_doris_cluster_source),
        ];
        for (kind, accepted) in predicates {
            for target in ["", "auto", "AUTO", " Auto "] {
                assert!(accepted(kind, target), "{kind} / {target:?}");
            }
            for target in ["10.0.0.5:5432", "db.intra:9092", "auto "] {
                let expected = target == "auto ";
                assert_eq!(accepted(kind, target), expected, "{kind} / {target:?}");
            }
            // 别的域不能交叉命中。
            for other in [
                CollectionSourceKind::FileGlob,
                CollectionSourceKind::Exporter,
                CollectionSourceKind::MetricInterval,
            ] {
                assert!(!accepted(other.as_str(), "auto"), "{kind} vs {other:?}");
            }
        }
    }

    #[test]
    fn file_metrics_source_is_carried_from_v2_spec_into_grants() {
        let spec = r#"{"schema_version":"v2","units":[{"unit_id":"file-metrics-wparse","capability":"collect_metrics","rule_ref":"","requires_privilege":"none","sources":[{"kind":"FileMetrics","path":"/var/lib/wparse/data/out_dat/monitor.jsonl","interval":"15s","format":"jsonl","name_field":"__name__","value_field":"values","timestamp_field":"ts","label_fields":["sink_group","sink_name"],"startup_position":"tail"}]}]}"#;
        let mut applied = AppliedWorkGrant::default();
        applied.apply(&grant(
            1,
            vec![standing(
                "w-file-metrics",
                "ApplicationMetrics",
                1,
                "active",
                spec,
            )],
        ));
        let grants = applied.file_metrics_grants();
        assert_eq!(grants.len(), 1);
        assert_eq!(grants[0].family, "ApplicationMetrics");
        assert_eq!(grants[0].unit_id, "file-metrics-wparse");
        assert_eq!(
            grants[0].source.path,
            "/var/lib/wparse/data/out_dat/monitor.jsonl"
        );
        assert_eq!(grants[0].source.interval, "15s");
        assert_eq!(grants[0].source.name_field, "__name__");
        assert_eq!(grants[0].source.value_field, "values");
        assert_eq!(grants[0].source.timestamp_field.as_deref(), Some("ts"));
        assert_eq!(
            grants[0].source.label_fields,
            vec!["sink_group", "sink_name"]
        );
        assert!(applied.unsupported_units().is_empty());
        assert_eq!(applied.metrics_interval(), Some(Duration::from_secs(15)));
    }
}

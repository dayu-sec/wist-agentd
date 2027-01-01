//! `wist-agentd` runtime loop and recovery helpers.

use std::collections::BTreeSet;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::config::agent_config::AgentConfig;
use crate::telemetry::warp_parse::TelemetryRecordSink;
use wist_api::discovery_policies::{
    DiscoveryPoliciesReturned, POLL_DISCOVERY_POLICIES_KIND, PollDiscoveryPolicies,
};
use wist_api::facts::ReportAgentFactSummary;
use wist_api::status::{
    AgentCommand, AgentCommandAck, AgentStatusAck, AgentStatusReport, AgentWorkState,
    AgentWorkStateChange, command_kind, command_outcome, refresh_what,
};
use wist_contracts::action_plan::ActionPlan;
use wist_contracts::agent_uplink::AgentUplinkState;
use wist_contracts::capability_report::LogsCapabilities;
use wist_contracts::discovery::DiscoverySnapshot;
use wist_contracts::discovery_policy::DiscoveryAspectPolicySet;
use wist_contracts::ingest::{DiscoveryReport, DiscoveryReportMode};
use wist_contracts::local_work::{
    AgentLocalOneShotWork, AgentLocalStandingWork, AgentLocalTask, AgentLocalWork,
};
use wist_contracts::telemetry_record::DataFrame;
use wist_contracts::work::{
    CONTAINER_FILTERS, DROP_IF_CONTAINS_MODES, FILE_INPUT_ABSOLUTE_PATH, FILE_INPUT_GLOB,
    MULTILINE_MODES, SUFFIX_MODES,
};
use wist_shared::time::{now_rfc3339, now_ts_ms};

use crate::enrollment::enrollment_http_client;

use crate::error::RuntimeResult;

use crate::control::discovery_snapshot::{
    AppliedSnapshotPolicy, SnapshotEvent, effective_policy, fetch_discovery_snapshot,
};
use crate::control::enrollment::terminal_auth_advice;
use crate::control::metrics_labels::{self as labels_runtime, CachedMetricsLabels, RefreshOutcome};
use crate::control::uplink::{AppliedUplink, UplinkFetch, fetch_uplink_grant};
use crate::control::work::{AppliedWorkGrant, ack_work, fetch_work_grant, report_work_result};
use crate::discovery::DiscoveryProbe;
#[cfg(target_os = "linux")]
use crate::discovery::container::ContainerDiscoveryProbe;
use crate::discovery::endpoint::EndpointDiscoveryProbe;
use crate::discovery::host::HostDiscoveryProbe;
use crate::discovery::network::NetworkDiscoveryProbe;
use crate::discovery::process::ProcessDiscoveryProbe;
use crate::discovery::runtime::{DiscoveryRefreshResult, DiscoveryRuntime};
use wist_contracts::exporter::ExporterSource;

use crate::exporter;
use crate::planner_bridge;
use crate::reporting::fact_summary;
use crate::scheduler;
use crate::self_observability::{
    DaemonWorkState, DiscoveryHealthSnapshot, DiscoveryProbeHealth, DiscoveryReadiness,
    RuntimeHealthSnapshot, emit,
};
use crate::state_store::{
    agent_runtime, auth_terminal, commands, execution_queue, fact_report, log_seq_state,
    planner_candidates, work,
};
use crate::telemetry::flows::scope::FlowScope;
use crate::telemetry::metrics::key_process;
use crate::telemetry::metrics::target_view;

#[path = "collection_health.rs"]
mod collection_health;
#[path = "daemon_flows.rs"]
mod flows_support;
#[path = "daemon_metrics.rs"]
mod metrics_support;
#[path = "daemon_recovery.rs"]
mod recovery_support;
#[path = "daemon_runtime_state.rs"]
mod runtime_state_support;
#[path = "shutdown.rs"]
mod shutdown_signal;
#[path = "daemon_telemetry.rs"]
pub(crate) mod telemetry_support;

/// How often the daemon reports its own status (memory / CPU / admin latency)
/// to the control plane.
const STATUS_REPORT_INTERVAL: Duration = Duration::from_secs(3);

/// 主循环空闲节拍。
///
/// 每轮都要重算/落盘派生状态（指标快照、`state/export/*.jsonl`、`agent_runtime`）并扫描
/// `state/`，所以这个值直接等于“稳态每秒多少次磁盘动作”。250ms（4Hz）在空闲主机上也
/// 会持续写盘，属于白付的代价；3s 把稳态开销降到 1/12，同时：
/// - file 输入最坏延迟 3s（采集类负载可接受，仍远优于 scan 周期）；
/// - `drain` 每轮只处理一个队列项且**等它跑完**，因此这个值是空闲轮询间隔，不是执行吞吐上限。
const TICK_INTERVAL: Duration = Duration::from_secs(3);
/// Kafka 自探的最小重算间隔。
///
/// 自探要读进程/配置并做有界探测；快照 revision 变化会提前触发，
/// 这里只是“快照一直不变”时的保底刷新。
const KAFKA_SCAN_INTERVAL: Duration = Duration::from_secs(300);

/// 数据库实例自探的节流（MySQL / PostgreSQL / Doris 共用）：与 Kafka 同一个量级。
///
/// 实例上线的节奏是分钟级（重启、扩缩容），扫得太频只会白白吃 `/proc` 与握手。
const DB_SCAN_INTERVAL: Duration = Duration::from_secs(300);

/// 凭据续期的检查周期：没必要每 3s 都查，1 小时足够，而续期窗是 30 天。
const RENEWAL_CHECK_INTERVAL: Duration = Duration::from_secs(60 * 60);

/// 终态（§5.4）下的**低频重试**间隔。
///
/// 终态原先只按「网关明确拒了」判定、判完就不再问，于是网关侧后来恢复了它也不知道
/// （`docs/design/agent-uplink-enablement.md` §4.2）。这里每隔这么久发**一次**状态上报 ——
/// 就是当初判终态的那条请求 —— 成功即自愈。
///
/// 为什么不是 3s：终态的初衷之一就是「不每 tick 刷失败日志」。取与事实摘要同一尺度
/// （分钟级），既让恢复最多滞后一个尺度，又不把日志刷满。
const TERMINAL_RETRY_INTERVAL: Duration = Duration::from_secs(300);

/// 终态重试间隔的环境覆盖（秒）。
///
/// 为什么留一个口子：真实值是 5 分钟，而「网关恢复后 agentd **自动**清除终态并回到常规上报」
/// 只有跨进程、真计时的 e2e 能验（`tests/agent_certificate_revoked_e2e.rs`）；不能为了可测性
/// 把生产值调小。与日志心跳的环境覆盖同一模式（`steady_log::HEARTBEAT_ENV`）。
pub const TERMINAL_RETRY_ENV: &str = "WIST_AGENTD_TERMINAL_RETRY_SECS";

/// 生效的终态重试间隔：未设置 / 非法值 → 默认 `TERMINAL_RETRY_INTERVAL`。
pub(crate) fn terminal_retry_interval() -> Duration {
    match std::env::var(TERMINAL_RETRY_ENV)
        .ok()
        .as_deref()
        .map(str::trim)
    {
        None | Some("") => TERMINAL_RETRY_INTERVAL,
        Some(text) => text
            .parse::<u64>()
            .map(Duration::from_secs)
            .unwrap_or(TERMINAL_RETRY_INTERVAL),
    }
}

/// 事实上送的最小间隔。
///
/// 为什么需要它：探针目前是**每 tick 全刷**（3s）—— 各探针声明的 `refresh_interval()`
/// 还没被调度器用上，而进程集合在忙机器上会持续微变。没有下限的话，事实链路的节拍
/// 会跟着采集同频，与「发现是慢变量（分钟级）」的设计相反。
/// 等批次 2 把探针周期改成按策略调度后，这个下限就可以去掉（那时 tick 本身就是慢的）。
const FACT_REPORT_MIN_INTERVAL_MS: i64 = 300_000;

/// 拉取发现方向**策略表**的最小间隔。
///
/// 与事实摘要同理，记的是「上次**尝试**」而不是「上次成功」—— 失败也要被节流，
/// 否则网关宕机时会每 tick（3s）重试一次。策略表是**慢变量**（平台按版本策展发布），
/// 5 分钟一次足够及时；而 agentd 的内建默认周期与表同值，所以拿不到也不影响采集。
const DISCOVERY_POLICY_FETCH_MIN_INTERVAL_MS: i64 = 300_000;

/// 原文发现快照（`DSNAP:` 帧）上送周期的**下限**（秒）。
///
/// 一帧是一台机器的全量快照（实测 macOS ~800 KB）。配成 1s 不是「更快拿到资产」，
/// 而是把数据面按 Gbps 打满；这里直接夹住而不是让配置校验失败 —— 现场改小是手滑。
const DISCOVERY_SNAPSHOT_MIN_INTERVAL_SECS: u64 = 60;

/// 策略表拉取的到期判定用 `Duration`；值只有一个来源（上面的毫秒常量）。
const DISCOVERY_POLICY_FETCH_MIN_INTERVAL: Duration =
    Duration::from_millis(DISCOVERY_POLICY_FETCH_MIN_INTERVAL_MS as u64);

/// 选择类 label 的拉取间隔（5 分钟）。
///
/// 与策略表同一档：label 是**部署期稳定**的值（变更会断开指标序列，规范 §3.4），
/// 5 分钟足够让一次手工调整在“感觉不到等”的时间里生效；手工刷新（`refresh`）另有强拉口。
const METRICS_LABELS_FETCH_INTERVAL: Duration = Duration::from_secs(300);

/// 策略表拉取单次请求的超时。
///
/// 与事实摘要同理：它在主循环里排在采集之前，必须自己封顶，不能吃掉 tick。
const DISCOVERY_POLICY_FETCH_TIMEOUT: Duration = Duration::from_secs(5);

/// 「重采 + 重报」命令的最小间隔。
///
/// 触发会跑一遍**全量**发现（进程枚举 / 端口 / 容器 / k8s），比常驻节拍（逐项 300~900s）贵得多。
/// 60s 足够挡住手滑连点，又不至于让运维觉得「点了没反应」。
const REFRESH_FACTS_MIN_INTERVAL: Duration = Duration::from_secs(60);

/// 重采命令最小间隔的环境覆盖（秒）。
///
/// 与 `TERMINAL_RETRY_ENV` 同一模式：生产值是 60s，而「连点被节流」这类路径要能测。
pub const FACT_REFRESH_ENV: &str = "WIST_AGENTD_FACT_REFRESH_SECS";

/// 命令的**过期**窗口（毫秒）：网关下发后很久才被拿到（守护进程没跑 / 被阻塞）就不执行。
///
/// 对所有 kind 生效：命令是“立刻做一次”的，隔了 10 分钟再做已经没意义了。
const COMMAND_STALE_MS: i64 = 10 * 60 * 1000;

/// 生效的重采最小间隔：未设置 / 非法值 → 默认 `REFRESH_FACTS_MIN_INTERVAL`。
pub(crate) fn refresh_facts_min_interval() -> Duration {
    match std::env::var(FACT_REFRESH_ENV)
        .ok()
        .as_deref()
        .map(str::trim)
    {
        None | Some("") => REFRESH_FACTS_MIN_INTERVAL,
        Some(text) => text
            .parse::<u64>()
            .map(Duration::from_secs)
            .unwrap_or(REFRESH_FACTS_MIN_INTERVAL),
    }
}

/// 一次强制事实上报的落地结果（只在手动「重采 + 重报」时产出）。
#[derive(Debug, Default)]
pub(crate) struct FactReportAttempt {
    /// 事实帧有没有被**尝试**发出（本机是 `file` 输出时为 `false`）。
    attempted: bool,
    /// 真正写进数据面成功。
    reported: bool,
    /// 尝试过但失败了。
    error: Option<String>,
}

/// 一次事实摘要发送的结果。
enum FactSendOutcome {
    /// 没发：`file` 输出承载不了事实帧，或还在节流窗口内。
    Skipped,
    Reported,
    Failed(String),
}

/// 拉取**工作授权快照**的最小间隔。
///
/// 比策略表密得多：策略是平台级策展（版本级慢变量），而工作授权是运维对**这一台机器**
/// 的动作 —— 派活、暂停、撤回都期望“立刻生效”。30s 是在“够快”与“别把网关当心跳打”
/// 之间的取值（真正的推送要 agentd 有入站监听，那是另一条路）。
const WORK_FETCH_MIN_INTERVAL_MS: i64 = 30_000;

/// A sampled CPU-time reading used to compute a percentage across the report interval.
use crate::telemetry::metrics::self_obs::{
    self as self_obs, CpuSample, cpu_percent_since, cpu_ticks, current_memory_bytes,
    local_cpu_cores, ticks_per_sec,
};

/// 构造上报用的**本机工作内容视图**：`state/work.json` 的同形子集 + 本机配置里手工加的日志输入。
///
/// 两处数据缺一不可 —— 网关要回答「这台机器到底在采哪些文件」，一半是本机授权折算出的采集
/// 任务（`device_view`），另一半是配置里手工加的输入（`telemetry.logs.file_inputs`）—— 后者
/// **已废弃**（0.18.5 起不再采集），保留只是为了旧配置还能启动，所以这里恒报空。
///
/// 没收到过任何授权快照时（`device_view` 返回 `None`）也要上报：授权那半为空
/// （空 standing/one_shot、序号 0）—— 这本身就是一条信息。
/// 这里没有可错的输入，构造**不会失败**，所以直接返回 `AgentLocalWork`。
fn build_local_work(
    work: &AppliedWorkGrant,
    recorded_at: &str,
    collection_health: Option<&CollectionHealth>,
) -> AgentLocalWork {
    let view = work.device_view(recorded_at);
    let standing = view
        .as_ref()
        .map(|view| {
            view.standing
                .iter()
                .map(|work| AgentLocalStandingWork {
                    work_id: work.work_id.clone(),
                    family: work.family.clone(),
                    status: work.status.clone(),
                    plan_version: work.plan_version,
                    acknowledged_version: work.acknowledged_version,
                    effective_from: work.effective_from.clone(),
                    // `units`（工作内容）刻意不带：那是网关发下去的，网关自己有。
                    tasks: work
                        .tasks
                        .iter()
                        .map(|task| AgentLocalTask {
                            input_id: task.input_id.clone(),
                            path: task.path.clone(),
                            startup_position: task.startup_position.clone(),
                        })
                        .collect(),
                    collection: collection_health
                        .and_then(|health| health.get(&work.work_id))
                        .cloned(),
                })
                .collect()
        })
        .unwrap_or_default();
    let one_shot = view
        .as_ref()
        .map(|view| {
            view.one_shot
                .iter()
                .map(|work| AgentLocalOneShotWork {
                    work_id: work.work_id.clone(),
                    action: work.action.clone(),
                    status: work.status.clone(),
                    execution: work.execution.clone(),
                    scheduled_at: work.scheduled_at.clone(),
                    deadline_at: work.deadline_at.clone(),
                    timeout_seconds: work.timeout_seconds,
                })
                .collect()
        })
        .unwrap_or_default();
    AgentLocalWork {
        recorded_at: recorded_at.to_string(),
        gateway_sequence: view.as_ref().map_or(0, |view| view.gateway_sequence),
        standing,
        one_shot,
        // 本机手工源**已废弃**（0.18.5）：采集只认网关派活的采集面。
        //
        // 字段留着是为了网关侧报文的形状不变（旧网关还能正常解析）；恒为空后，
        // 管理面也不会再把这台机器当成“在采本机配的那几条”。
        local_inputs: Vec::new(),
        metrics_interval_seconds: view.and_then(|view| view.metrics_interval_seconds),
    }
}

/// 构造上报用的**本机实际生效的上送状态**：`AgentUplinkGrant` 与本机配置合流后的结论。
///
/// 为什么必须由 agent 自报、且必须复用 [`effective_output`]：网关知道自己**下发**了
/// 「启用 + 目标」，但不知道 agent **生效**成了什么 —— grant 可能还没拉到、可能被本机总闸
/// 拦住、可能是「enabled 但没带目标」而回落本机 kind。这里刻意**不**自己重算覆盖规则，
/// 只把真正出效果的那份解析结果翻译成上报字段；否则平台看到的是一份与实际行为不符的假状态。
/// 与 [`build_local_work`] 同风格：纯函数、无 IO、不会失败。
fn build_uplink_state(
    config: &AgentConfig,
    uplink: &AppliedUplink,
    health: &UplinkHealth,
) -> AgentUplinkState {
    let grant = uplink.grant();
    let effective = effective_output(config, grant);
    AgentUplinkState {
        enabled: effective.enabled,
        kind: effective.kind.clone(),
        // 目标只在 tcp 下有：file 输出没有 `host:port`，tcp 无目标时也无可报的目标。
        target: (effective.kind == "tcp")
            .then(|| format!("{}:{}", effective.tcp.addr, effective.tcp.port)),
        // 来源只看 grant **在不在**（而不是它是否启用）：`grant` + `enabled = false` 是
        // 「控制面明确关掉」，与「本机配置关掉」是两种事实，平台要靠它区分。
        source: if grant.is_some() { "grant" } else { "local" }.to_string(),
        output_write_failing: health.is_failing(),
    }
}

/// 本机客户端证书状态（mTLS）。
///
/// 只有本机能判：服务端在**握手期**就验完了证书，过期证书根本进不来，
/// 所以「证书还剩多久 / 是不是该续了」只能由 agent 自己读 `notAfter` 上报。
/// 读不出来就 `None` —— 不影响上报本身。
/// 证书状态缓存：读盘 + 解 X.509 + 读续签台账，而状态上报**每 3 秒一次**。
/// 证书到期/续签是「分钟」级事件（续期提前 30 天），60s 的滞后不影响任何判定。
type CertStatusCache = std::sync::Mutex<
    Option<(
        String,
        std::time::Instant,
        Option<wist_api::status::AgentCertificateStatus>,
    )>,
>;

static CERT_STATUS_CACHE: std::sync::OnceLock<CertStatusCache> = std::sync::OnceLock::new();

const CERT_STATUS_TTL: std::time::Duration = std::time::Duration::from_secs(60);

fn local_certificate_status(
    config: &AgentConfig,
) -> Option<wist_api::status::AgentCertificateStatus> {
    let key = certificate_status_cache_key(config);
    let cache = CERT_STATUS_CACHE.get_or_init(|| std::sync::Mutex::new(None));
    if let Ok(guard) = cache.lock()
        && let Some((cached_key, at, status)) = guard.as_ref()
        && *cached_key == key
        && at.elapsed() < CERT_STATUS_TTL
    {
        return status.clone();
    }
    let status = read_local_certificate_status(config);
    if let Ok(mut guard) = cache.lock() {
        *guard = Some((key, std::time::Instant::now(), status.clone()));
    }
    status
}

/// 证书换了（轮换）或续签台账更新了就立刻失效；否则靠 TTL。只 stat，不解析 PEM。
///
/// 两个输入都要进 key：`local_certificate_status` 读的就是「证书 + 续签台账」。
/// 只盯证书会让「刚续签完」这一分钟内看不到新的 `last_renewal`（续签本身不改证书）。
fn certificate_status_cache_key(config: &AgentConfig) -> String {
    let state_dir = Path::new(&config.paths.state_dir);
    let paths = crate::state_store::client_identity::ClientIdentityPaths::under(state_dir);
    // mtime 在 ext4 上只有毫秒精度：同一毫秒内重写（续签、连续写）它一模一样，
    // 所以**必须**再带上写入代数（agentd 自己写证书/台账时 +1）与文件大小。
    let stamp = |path: &Path| {
        std::fs::metadata(path)
            .ok()
            .map(|meta| {
                let modified = meta.modified().ok();
                format!("{modified:?}:{}", meta.len())
            })
            .unwrap_or_else(|| "-".to_string())
    };
    format!(
        "{}|{}|{}|g{}",
        state_dir.display(),
        stamp(&paths.cert_file),
        stamp(&paths.renewal_file),
        crate::state_store::client_identity::identity_generation()
    )
}

fn read_local_certificate_status(
    config: &AgentConfig,
) -> Option<wist_api::status::AgentCertificateStatus> {
    use crate::state_store::client_identity::{CertificateValidity, ClientIdentityPaths};

    let paths = ClientIdentityPaths::under(Path::new(&config.paths.state_dir));
    let status = crate::state_store::client_identity::client_certificate_status(&paths)
        .ok()
        .flatten()?;
    Some(wist_api::status::AgentCertificateStatus {
        not_after: status.not_after,
        remaining_seconds: status.remaining_seconds,
        state: match status.validity {
            CertificateValidity::Valid => "valid",
            CertificateValidity::RenewDue => "renew_due",
            CertificateValidity::Expired => "expired",
        }
        .to_string(),
        last_renewal: local_renewal_report(&paths),
    })
}

/// 最近一次续签判定（§5.5）：把本地台账（`identity/renewal.json`）**原样**带上去。
///
/// 续签是后台动作，不记录就等于静默 —— 失败原因 / 何时续到、何时该重装，都靠它。
/// 读不出来就 `None`（不影响上报本身）。
fn local_renewal_report(
    paths: &crate::state_store::client_identity::ClientIdentityPaths,
) -> Option<wist_api::status::AgentCredentialRenewal> {
    let ledger = crate::state_store::client_identity::read_renewal_ledger(paths)
        .ok()
        .flatten()?;
    Some(wist_api::status::AgentCredentialRenewal {
        outcome: ledger.outcome,
        checked_at: ledger.checked_at,
        detail: ledger.detail,
        not_after: ledger.not_after,
    })
}

/// 一次状态上报的结果：成功时的往返延迟 + **终态 code**（§5.4，`None` = 非终态）。
///
/// 为什么要单独带：状态上报是 agentd 与网关最频繁的一次交互（每 3s，`STATUS_REPORT_INTERVAL`），
/// 也是「凭据被拒」最快的发现点 —— 认出终态才能让守护循环**停下**，而不是每 3s 刷一行失败日志。
struct StatusReportOutcome {
    latency_ms: Option<u64>,
    /// 需要运维介入时网关给的稳定 code（`unknown_credential` / `certificate_revoked` …）。
    terminal: Option<&'static str>,
    /// 网关在回执里下发的一次性命令（没有则为空）。
    commands: Vec<AgentCommand>,
}

impl StatusReportOutcome {
    /// 发了但失败（网络 / 5xx…），或本来就没东西可报（缺端点 / 凭据 / 身份）。
    fn failed() -> Self {
        Self {
            latency_ms: None,
            terminal: None,
            commands: Vec::new(),
        }
    }

    fn terminal(code: &'static str) -> Self {
        Self {
            latency_ms: None,
            terminal: Some(code),
            commands: Vec::new(),
        }
    }
}

/// Best-effort status heartbeat to the admin control plane. Returns the measured
/// round-trip latency in milliseconds when the report succeeded.
///
/// `discovery_policy_version` 是**本机实际生效**的发现方向策略版本：
/// 网关知道自己发布了哪一版，但不知道哪台机器拉到了、应用了 ——
/// 而「我改了策略，哪些机器还没生效」只能由 agent 回答。
///
/// `cpu_cores` 是**本机逻辑核数**：`cpu_percent` 是单核口径（100% = 占满一个核），
/// 网关要用核数才能把它换算成「整台机器的百分之几」。换算**不在 agent 做** ——
/// agent 只交原始事实（自己的 CPU 时间、自己的核数），派生值只留一处实现。
///
/// `work` 用来构造上报里的本机工作内容视图（[`build_local_work`]）。
///
/// `uplink` / `uplink_health` 用来构造**本机实际生效的上送状态**（[`build_uplink_state`]）：
/// 同样是「网关不知道我生效成了什么」的那类事实，与 `discovery_policy_version` 同口径。
// 参数多但每一个来源不同（采样值 / 差量 / 策略版本 / 两份期望状态），
/// 本版 agentd **声明的日志能力**（D7）。
///
/// 不从配置/环境读：能力是**版本属性**，写死在代码里；从契约常量派生，
/// 新增一种导出器或 multiline 模式时自动跟上（避免手抄一份名单然后漂）。
///
/// 为什么不声明 `parsers` / `watcher_modes`：解析不在 agent 侧（agentd 只搬原文），
/// 监视器首版也没有 —— 声明一个本版真没有的能力，比不报更糟。
fn declared_logs_capabilities() -> LogsCapabilities {
    LogsCapabilities {
        file_inputs: vec![
            FILE_INPUT_ABSOLUTE_PATH.to_string(),
            FILE_INPUT_GLOB.to_string(),
        ],
        multiline_modes: MULTILINE_MODES
            .iter()
            .map(|mode| mode.to_string())
            .collect(),
        // 来自**本平台实现表**，不是契约的跨平台词表：Linux/macOS 不得声称能跑
        // Windows 事件日志导出器（那正是「上报说会、下发就失败」的来源）。
        exporters: crate::telemetry::exporters::EXPORTERS
            .iter()
            .map(|def| def.id.to_string())
            .collect(),
        // 容器过滤器（W2）：agentd 在发现阶段真的会求值这两个维度。
        // 与 `ContainerFilters::used_dimensions` 同源：新增维度时这里自动跟上。
        filters: CONTAINER_FILTERS.iter().map(|di| di.to_string()).collect(),
        // 噪音行丢弃（W4）：目前只有 `substring` 一种求值方式。
        drop_if_contains: DROP_IF_CONTAINS_MODES
            .iter()
            .map(|mode| mode.to_string())
            .collect(),
        // 文件名后缀筛选：目前只有字面后缀一种求值方式。
        suffixes: SUFFIX_MODES.iter().map(|mode| mode.to_string()).collect(),
        // 采集协商（D3/D5）：本机支持的形态与 WorkSpec schema 版本，
        // 从契约常量派生，不在 agentd 手抄一份。
        content_kinds: wist_contracts::work::content_kind::ALL
            .iter()
            .map(|kind| kind.to_string())
            .collect(),
        work_spec_schema_versions: wist_contracts::work::WORK_SPEC_SCHEMA_VERSIONS
            .iter()
            .map(|version| version.to_string())
            .collect(),
        ..LogsCapabilities::default()
    }
}

// 打包成结构体只会把构造点与调用点都弄长 —— 与 `run_once_with_failure_cache` 同一取舍。
#[allow(clippy::too_many_arguments)]
async fn report_status_to_control_plane(
    config: &AgentConfig,
    cpu_percent: Option<f64>,
    last_latency_ms: Option<u64>,
    work_state_changes: Option<Vec<AgentWorkStateChange>>,
    discovery_policy_version: Option<i64>,
    work: &AppliedWorkGrant,
    uplink: &AppliedUplink,
    uplink_health: &UplinkHealth,
    // 本机对每个采集面的采集结果：`None` = 这条路径（终态重试）没有新鲜观测。
    collection_health: Option<&CollectionHealth>,
    // 本次要回传的一次性命令结果（空 = 没有要确认的命令）。
    command_acks: &[AgentCommandAck],
    // 终态下的低频重试传 `true`：那次调用只为问一句「还认我吗」，失败**不打印**
    // （§4.2 的「失败静默」）——否则一台被拒的机器在网关宕机期间会每 5 分钟刷一行，
    // 而终态的初衷之一就是「不刷日志」。
    quiet: bool,
) -> StatusReportOutcome {
    let Some(endpoint) = config.control_plane.endpoint.as_deref() else {
        return StatusReportOutcome::failed();
    };
    let Some(agent_id) = config.agent.agent_id.as_deref() else {
        return StatusReportOutcome::failed();
    };
    let instance_id = config.agent.instance_name.as_deref().unwrap_or_default();
    // 本机工作视图是 best-effort：它只决定页面能不能看见「在采哪些文件」，
    // 构造不出来也不该影响状态上报本身，所以始终送 `Some(...)`（没快照时授权那半为空）。
    let local_work = Some(build_local_work(work, &now_rfc3339(), collection_health));
    // 生效上送状态同样是 best-effort 的**声明**：没有可错的输入，所以始终送 `Some(...)`
    // （`None` 的语义是「本次没带」，与本机工作视图同口径，留给旧版本 agent）。
    let uplink_state = Some(build_uplink_state(config, uplink, uplink_health));
    // 客户端证书状态（mTLS）：只有本机能判（服务端在握手期就验完了，
    // 而过期证书根本进不来）。读不出来就是 `None` —— 不影响上报本身。
    let certificate_status = local_certificate_status(config);
    let report = AgentStatusReport {
        agent_id: agent_id.to_string(),
        instance_id: instance_id.to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        memory_bytes: current_memory_bytes(),
        cpu_percent,
        cpu_cores: local_cpu_cores(),
        admin_latency_ms: last_latency_ms,
        work_state_changes,
        discovery_policy_version,
        local_work,
        uplink_state,
        certificate_status,
        // 机器画像：注册表里「这是哪台机器」的展示依据（机器名 / node_id / 网卡地址）。
        // 凭证书首触重建登记时机器画像是空的，靠每次状态上报带上、由网关回填。
        machine_profile: Some(crate::enrollment::build_host_profile(config)),
        // D7 能力清单：**契约说能执行的，本版就都实现了**（两边同源：
        // `EXPORTER_IDS` 与 `telemetry::exporters::EXPORTERS` 的一致性由单测钉住）。
        // 硬写一份名单会漂；从这里取，新增一种能力时自动跟上。
        logs_capabilities: Some(declared_logs_capabilities()),
        // 调查能力：网关据此在**入队前**判断“这台机器会不会这道题”（`None` = 旧 agentd）。
        // 与采集能力同源：从 `investigate::TOPICS` 取，不另写一份名单。
        investigation_capabilities: Some(crate::investigate::capabilities()),
        // 迁出通道：事实抽取能力（`extract_fact` → `fact_kind=process`）。
        fact_extraction_capabilities: Some(crate::extract_fact::capabilities()),
        // 迁出通道：自检能力（`diagnose` → `command_kind=diagnose`）。
        self_check_capabilities: Some(crate::self_check::capabilities()),
        // 迁出通道：限时观测能力（`watch_flow` → 临时 WatchFlow 会话）。
        watch_flow_capabilities: Some(crate::watch_flow::capabilities()),
        // 执行能力：注册表里真实存在的 opcode（`None` = 旧 agentd）。
        exec_capabilities: Some(crate::exec::opcode::capabilities()),
        command_acks: command_acks.to_vec(),
    };
    let client = match enrollment_http_client(config) {
        Ok(client) => client,
        Err(err) => {
            if !quiet {
                log::error!("wist-agentd status report: failed to build client: {err}");
            }
            return StatusReportOutcome::failed();
        }
    };
    let url = format!("{}/api/v1/agent/status", endpoint.trim_end_matches('/'));
    post_status_report(&client, &url, endpoint, &report, quiet).await
}

/// 采集状态里**只有新模型才有的字段**。旧网关的 v1 报文是 `deny_unknown_fields`，
/// 见到任何一个就**整份拒收**（见 [`legacy_status_body`]）。
const COLLECTION_NEW_FIELDS: [&str; 4] = ["prerequisites", "result", "reasons", "targets"];

/// 这份上报正文里**有没有**旧网关认不出的东西（有才值得降级重发）。
fn has_new_collection_fields(body: &serde_json::Value) -> bool {
    body.get("local_work")
        .and_then(|work| work.get("standing"))
        .and_then(|standing| standing.as_array())
        .is_some_and(|entries| {
            entries.iter().any(|entry| {
                entry
                    .get("collection")
                    .and_then(|collection| collection.as_object())
                    .is_some_and(|collection| {
                        COLLECTION_NEW_FIELDS
                            .iter()
                            .any(|key| collection.contains_key(*key))
                    })
            })
        })
}

/// 把上报正文降级成**旧网关认得**的形状：摘掉采集状态的新字段，并用新模型合成旧 `status` / `detail`。
///
/// 为什么需要：滚动升级时 agentd 往往**先于网关**发到机器上（制品先发、网关按站点排期）。
/// 新字段撞上旧网关会在网关的 `Json` 提取器里直接 422 —— 那里不打业务日志，
/// `last_seen_at` 也不再前进：机器在管理面上变「离线」，而两边都查不到原因。
/// 新契约已删除 `status` / `detail` 字段，降级时从 `(prerequisites, result, reasons)` 派生。
fn legacy_status_body(body: &serde_json::Value) -> Option<serde_json::Value> {
    if !has_new_collection_fields(body) {
        return None;
    }
    let mut legacy = body.clone();
    if let Some(entries) = legacy
        .get_mut("local_work")
        .and_then(|work| work.get_mut("standing"))
        .and_then(|standing| standing.as_array_mut())
    {
        for entry in entries {
            let Some(collection) = entry
                .get_mut("collection")
                .and_then(|value| value.as_object_mut())
            else {
                continue;
            };
            let status = legacy_status_from_collection(collection);
            let detail = legacy_detail_from_collection(collection);
            for key in COLLECTION_NEW_FIELDS {
                collection.remove(key);
            }
            collection.insert("status".to_string(), serde_json::Value::String(status));
            collection.insert("detail".to_string(), serde_json::Value::String(detail));
        }
    }
    Some(legacy)
}

fn legacy_status_from_collection(
    collection: &serde_json::Map<String, serde_json::Value>,
) -> String {
    let result = collection
        .get("result")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default();
    let prerequisites = collection
        .get("prerequisites")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default();
    let status = match result {
        "success" => "ok",
        "partial" => "degraded",
        "failure" => "failed",
        "cancelled" if prerequisites == "blocked" => "unknown",
        "cancelled" => "paused",
        _ => "unknown",
    };
    status.to_string()
}

fn legacy_detail_from_collection(
    collection: &serde_json::Map<String, serde_json::Value>,
) -> String {
    collection
        .get("reasons")
        .and_then(serde_json::Value::as_array)
        .map(|reasons| {
            reasons
                .iter()
                .filter_map(|reason| {
                    let subject = reason
                        .get("subject")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or_default();
                    let detail = reason
                        .get("detail")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or_default();
                    if subject.is_empty() {
                        (!detail.is_empty()).then(|| detail.to_string())
                    } else if detail.is_empty() {
                        Some(subject.to_string())
                    } else {
                        Some(format!("{subject}: {detail}"))
                    }
                })
                .collect::<Vec<_>>()
                .join("；")
        })
        .unwrap_or_default()
}

/// 「报文形状不被这个网关接受」的状态码：只有这一类降级重发才可能有用。
///
/// 401/403 不在内 —— 那是身份问题，换个报文形状也过不去。
fn is_contract_rejection(status: reqwest::StatusCode) -> bool {
    matches!(status.as_u16(), 400 | 413 | 415 | 422)
}

/// 降级重发只提醒一次：网关旧是**环境状态**，不能每分钟刷一行。
static DOWNGRADE_WARNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// POST 一次状态上报；被旧网关按「报文形状」拒时，改发**降级副本**再试一次。
///
/// 正常路径**直出结构体**（字段顺序与契约一致，抓包与契约测试都按那个顺序读），
/// 只有真的被拒时才把它转成 JSON、摘掉新字段。
///
/// 为什么**每次都先试完整正文**（而不是把“这个网关要降级”缓存下来）：网关一升完，
/// 下一次上报就自动回到新模型——缓存会让新字段一直到 agentd 重启才出现。
/// 代价是旧网关存续期间每拍多一次被拒的请求（上报周期是分钟级，可接受），
/// 换的是“不需要重启就能自愈”。
async fn post_status_report(
    client: &reqwest::Client,
    url: &str,
    endpoint: &str,
    report: &AgentStatusReport,
    quiet: bool,
) -> StatusReportOutcome {
    let mut downgraded = false;
    let mut legacy: Option<serde_json::Value> = None;
    loop {
        let request = match legacy.as_ref() {
            Some(body) if downgraded => client.post(url).json(body),
            _ => client.post(url).json(report),
        };
        let started = Instant::now();
        match request.send().await {
            Ok(response) if response.status().is_success() => {
                let latency_ms = Some(started.elapsed().as_millis() as u64);
                // 回执里可能带一条「重采 + 重报」命令。解析失败不算上报失败（延迟已采到）：
                // 下一轮还会重新下发同一条（网关只在 agent 确认后才清）。
                let commands = response
                    .json::<AgentStatusAck>()
                    .await
                    .ok()
                    .map(|ack| ack.commands)
                    .unwrap_or_default();
                return StatusReportOutcome {
                    latency_ms,
                    terminal: None,
                    commands,
                };
            }
            Ok(response) => {
                let status = response.status();
                // 读正文才能把「需要停下的终态」从其它 401 里认出来（§5.4）。
                let text = response.text().await.unwrap_or_default();
                if let crate::enrollment::AuthRejection::Terminal(code) =
                    crate::enrollment::classify_auth_rejection(status, &text)
                {
                    return StatusReportOutcome::terminal(code);
                }
                if !downgraded && is_contract_rejection(status) {
                    let candidate = serde_json::to_value(report)
                        .ok()
                        .and_then(|body| legacy_status_body(&body));
                    if let Some(body) = candidate {
                        if !quiet
                            && !DOWNGRADE_WARNED.swap(true, std::sync::atomic::Ordering::Relaxed)
                        {
                            log::warn!(
                                "wist-agentd status report body rejected by {endpoint} (HTTP {status}): \
                                 retried with the legacy body, which this gateway accepts — \
                                 a gateway older than this agentd is the likely cause; \
                                 the machine stays online, but collection detail is coarser \
                                 until the gateway is upgraded"
                            );
                        }
                        legacy = Some(body);
                        downgraded = true;
                        continue;
                    }
                }
                if !quiet {
                    // 契约类拒绝且**没有可降的**（例如以后又往报文里加了新字段）：
                    // 这里必须把“网关可能比 agentd 旧”说出来，否则又回到
                    // 「机器看着离线、两边都查不到原因」。
                    if is_contract_rejection(status) {
                        log::warn!(
                            "wist-agentd status report failed: HTTP {status} from {endpoint} \
                             (request body rejected, and there was nothing to downgrade — \
                             if this gateway predates this agentd, upgrade the gateway)"
                        );
                    } else {
                        log::warn!(
                            "wist-agentd status report failed: HTTP {status} from {endpoint}"
                        );
                    }
                }
                return StatusReportOutcome::failed();
            }
            Err(err) => {
                if !quiet {
                    log::warn!("wist-agentd status report failed: {err}");
                }
                return StatusReportOutcome::failed();
            }
        }
    }
}

/// 进终态后把数据面上送压成待命（§5.6）：即使本轮还在按旧 grant 外发，也立刻停。
fn force_standby(uplink: &mut AppliedUplink, code: &str) {
    if let Some(line) = uplink.observe(UplinkFetch::CredentialRejected(code.to_string())) {
        log::warn!("{line}");
    }
}

/// 终态时给运维看的一句话：按 code 说清**该做什么**，别让人猜。
///
/// 处置文案取自 `control::enrollment` 的同一张表（与 `diagnose` 的提示词同源）——
/// 两边各写一份就是会漂。
fn terminal_auth_message(code: &str, source: &str) -> String {
    let detail = terminal_auth_advice(code).unwrap_or(
        "this agent's credential is not accepted and will not recover on its own; \
                    re-enroll with a one-time token",
    );
    format!("event=AgentAuthTerminal code={code} source={source} detail=\"{detail}\"")
}

/// 进终态：**先把台账落盘**，再交给调用方（内存标志）。
///
/// 落盘放在内存之前，是为了不让「写盘失败」变成「继续外发」——正好相反：
/// 写不动台账时**照样进终态**（安全方向不变），只多打一行告知台账没落成。
/// 反之若因为写不动就不进终态，一台凭据已被拒的机器会继续每 3s 打扰网关。
async fn enter_terminal(path: &Path, code: &str, source: &str) -> auth_terminal::AuthTerminal {
    let state = auth_terminal::AuthTerminal {
        code: code.to_string(),
        source: source.to_string(),
        detected_at: now_rfc3339(),
        attempts: 0,
    };
    if let Err(err) = auth_terminal::store_async(path, &state).await {
        log::error!(
            "wist-agentd auth terminal state: failed to record {}: {err}（仍按终态执行）",
            path.display()
        );
    }
    state
}

/// 终态下的低频重试（§4.2）：唯一允许的控制面请求是**状态上报** —— 它就是当初判终态的那条
/// 请求（`report_status_to_control_plane`），语义一致，不存在「探测说通、进程做不通」。
///
/// 返回 `true` = 网关已经重新接受这台 agent（调用方据此清终态）。
/// **仍被拒、网络不通、服务端 5xx 都不外报**（`quiet = true`）：终态是正常态，不是每次重试
/// 都要留一行。只有「进入终态」与「恢复」各一行。
///
/// 仍被拒时，若网关**换了个终态 code**（例：先 `certificate_revoked`，取消后又
/// `certificate_mismatch`），就把台账改过来 —— 否则 `diagnose` 会一直照着旧 code 给处理，
/// 而那两个 code 的处置完全不同（一个要去网关解除名单，一个要重注册）。
async fn retry_terminal_probe(
    config: &AgentConfig,
    state: &mut auth_terminal::AuthTerminal,
    work: &AppliedWorkGrant,
    uplink: &AppliedUplink,
    uplink_health: &UplinkHealth,
    discovery_policy_version: Option<i64>,
) -> bool {
    state.attempts = state.attempts.saturating_add(1);
    let report = report_status_to_control_plane(
        config,
        // CPU / 延迟 / 工作状态变化都是**可观测性**：重试只为问一句「还认我吗」，
        // 这些字段给 `None` 即可（网关都接受 null，与「还没采到」同一形状）。
        None,
        None,
        None,
        discovery_policy_version,
        work,
        uplink,
        uplink_health,
        // 终态重试没有新鲜的本轮采集观测：不编造采集结论（字段缺省）。
        None,
        // 终态重试只为问「还认我吗」，不回传任何命令结果。
        &[],
        // 终态的「失败静默」：这条路径上所有非成功结果都不打日志。
        true,
    )
    .await;
    // 只有**成功**才算恢复。`report.terminal` = 仍被拒；两者都 `None` = 网络/服务端问题
    // —— 都不足以说明网关重新接受了这台 agent（例如 401 `certificate_required` 就不是恢复）。
    if let Some(code) = report.terminal
        && code != state.code
    {
        log::info!(
            "event=AuthTerminalReasonChanged from={} to={} action=\"台账已更新；处理方式按新 code\"",
            state.code,
            code
        );
        state.code = code.to_string();
        // `since` 跟着走：它说的是「**这个** code 从什么时候起」。
        state.detected_at = now_rfc3339();
        state.source = auth_terminal::SOURCE_STATUS_REPORT.to_string();
    }
    report.latency_ms.is_some()
}

/// 读回终态台账（启动时一次）。
///
/// 三种结果都不应该把机器卡死：
///   * 有台账 → 按终态起步（把上一份的 code / since / attempts 带出来）；
///   * 没有 → 正常起步；
///   * **读不动** → 按「没有终态」继续，**并把那份坏文件清掉**（宁可多发几次请求，也不要凭空
///     造出一个不可自愈的静默）。清掉这一步不是顺手：留着它只会让 `diagnose` 每次 WARN，
///     而守护进程永远走不到「清台账」那条路（它只在恢复时清，而此刻它认为没有终态）。
async fn load_terminal_ledger(path: &Path, retry: Duration) -> Option<auth_terminal::AuthTerminal> {
    match auth_terminal::load_async(path).await {
        Ok(Some(state)) => {
            log::warn!(
                "event=AuthTerminalRestored code={} source={} since={} attempts={} note=\"仍在终态；每 {}s 重试一次状态上报，网关恢复接受即自动清除\"",
                state.code,
                state.source,
                state.detected_at,
                state.attempts,
                retry.as_secs()
            );
            Some(state)
        }
        Ok(None) => None,
        Err(err) => {
            log::warn!(
                "wist-agentd auth terminal state: ignoring unreadable {}: {err}（已清除，按无终态继续）",
                path.display()
            );
            let _ = auth_terminal::clear_async(path).await;
            None
        }
    }
}

/// 恢复那一轮没清掉台账时的补偿：下轮再试，直到清掉。
///
/// 为什么不能「算了」：那台机器已经恢复、在正常上报，`diagnose` 却会一直报
/// `[FAIL] 凭据终态：已停发常规控制面请求` —— 一个会撒谎的信号比没有信号更糟。
async fn clear_terminal_ledger_if_pending(path: &Path, pending: &mut bool) {
    if !*pending {
        return;
    }
    // 失败不重复刷（恢复那轮已报过一次），下轮继续试。
    if auth_terminal::clear_async(path).await.is_ok() {
        *pending = false;
    }
}

/// 进终态（**若还没进**）。
///
/// 幂等是必要的：同一轮里续期与状态上报都可能认出终态（续期那条不复位就落到后面的常规 tick），
/// 没这一道就会出现两次落盘 + 两行 `AgentAuthTerminal`，而且台账的 `source` 变成「后写者赢」
/// —— 那是个没有意义的偶然事实，`diagnose` 却要拿它说清「从哪条路径进来的」。
async fn enter_terminal_if_absent(
    terminal: &mut Option<auth_terminal::AuthTerminal>,
    path: &Path,
    code: &str,
    source: &str,
) -> bool {
    if terminal.is_some() {
        return false;
    }
    *terminal = Some(enter_terminal(path, code, source).await);
    true
}

/// 把事实摘要上送数据面（走 TCP uplink，与日志/指标同一条连接）。
///
/// 返回 `Ok(true)` = 这次真发出去了；`Ok(false)` = 还在最小间隔内，或缺 `agent_id`。
///
/// **为什么不再走控制面 HTTP**：事实只有**一条上行通道** —— agentd → 数据面（`OBSFACT:` 帧），
/// 网关与中心各自订阅。控制面那条直报端点（`POST /api/v1/agent/facts`）已废弃，见
/// `doc/design/center/agent-work-delivery-plan.md` §4.1。两套通道就是两套连接、两套节流、
/// 两套失败模式。
///
/// **不做本地判重**：判重归网关（它从收到的内容自己重算摘要，判定 `accepted`/`duplicate`）。
/// 这里只按最小间隔节流 —— agentd 必须**无条件周期全量**上送，否则本地算法或状态一退化
/// 就会静默停报，而且没有任何一层能发现。多发一次的代价是流量，停报的代价是视图停滞。
///
/// 这个包装仅供测试（生产路径走 [`report_fact_summary_with`]）。
#[cfg(test)]
async fn report_fact_summary(
    sink: &mut TelemetryRecordSink,
    config: &AgentConfig,
    state_dir: &Path,
    summary: &fact_summary::FactSummaryDraft,
    next_seq: &mut u64,
    global_seq_path: &Path,
) -> RuntimeResult<bool> {
    report_fact_summary_with(
        sink,
        config,
        state_dir,
        summary,
        next_seq,
        global_seq_path,
        false,
    )
    .await
}

/// `force = true` 用于手动「重采 + 重报」：只绕过节流，**仍然照常记录本次尝试** —— 下一次
/// 周期上报依旧从此刻起算 5 分钟，不会因为按了一次按钮就退化成每 tick 重发。
async fn report_fact_summary_with(
    sink: &mut TelemetryRecordSink,
    config: &AgentConfig,
    state_dir: &Path,
    summary: &fact_summary::FactSummaryDraft,
    next_seq: &mut u64,
    global_seq_path: &Path,
    force: bool,
) -> RuntimeResult<bool> {
    // 这里**不**再检查控制面端点与凭据：帧走的是数据面，身份校验尚未落地
    // （见计划 §9 风险行）。缺 agent_id 时仍然跳过 —— 它是信封里的自称。
    let Some(agent_id) = config.agent.agent_id.as_deref() else {
        return Ok(false);
    };

    let state_path = fact_report::path_for(state_dir);
    // 读到坏 JSON 时 fail-open —— 当作「没有历史状态」继续（`None`）。
    // 否则 load 每次都 Err，摘要永远发不出去，且文件也永远不会被重写修复；
    // 成功送达后会重写该文件，自愈。
    let previous = match fact_report::load_async(&state_path).await {
        Ok(state) => state,
        Err(err) => {
            log::warn!(
                "wist-agentd fact summary report: ignoring unreadable state {}: {err}",
                state_path.display()
            );
            None
        }
    };
    let now_ms = now_ts_ms();
    if !force
        && previous
            .as_ref()
            .is_some_and(|state| within_fact_report_min_interval(state.last_attempt_at_ms, now_ms))
    {
        return Ok(false);
    }

    let instance_id = config.agent.instance_name.as_deref().unwrap_or_default();
    let reported_at = now_rfc3339();
    // 摘要只作**声明**：网关会自己重算一遍并比对，不一致时记告警。
    // 带它出去的价值是当版本金丝雀 —— 两侧实现同源，所以正常永远一致。
    let digest = summary.content_digest();
    let report = ReportAgentFactSummary::new_agent_facts(
        format!("fact_{agent_id}_{now_ms}"),
        agent_id.to_string(),
        instance_id.to_string(),
        digest,
        summary.revision,
        summary.observed_at.clone(),
        summary.os.clone(),
        summary.arch.clone(),
        summary.process_count,
        summary.process_executables.clone(),
        summary.packages.clone(),
        summary.listen_ports.clone(),
        reported_at.clone(),
    )
    // 路径探测结果：参与内容摘要（它决定 `path_exists` 求值）。
    .with_probe_paths(summary.probed_paths.clone(), summary.present_paths.clone())
    // 推断证据（服务管理器单元 / 容器名）：**参与内容摘要** —— 它决定指标带不带 `app`。
    .with_evidence(
        summary.service_units.clone(),
        summary.container_names.clone(),
    )
    // 主机标识与网卡地址：**留痕/展示**，不进内容摘要（见 `ReportAgentFactSummary` 的注释）。
    .with_display(
        summary.host_id.clone(),
        summary.host_name.clone(),
        summary.network_addresses.clone(),
    );
    // 节流键用「上次尝试」而不是「上次成功」。真正发送前先落一次盘，
    // 这样即使这次失败，下一个 tick 也在下限内，不会每 3s 重试一次（数据面宕机时尤其重要）。
    // 发起前的写入失败只记日志、**不阻止发送** —— 至多退化成不节流，好过不发。
    // 取舍：下限本身 ≥5 分钟，所以最坏只是「每 5 分钟多一次写盘」，完全可接受。
    let attempt_state = fact_report::FactReportState {
        last_attempt_at_ms: now_ms,
    };
    if let Err(err) = fact_report::store_async(&state_path, &attempt_state).await {
        log::error!("wist-agentd fact summary report: failed to record attempt: {err}");
    }

    // 正文是**契约对象原样**（`ReportAgentFactSummary`）：订阅端按 `wist-contracts` 解析，
    // 不做字段建模。
    let body = serde_json::to_vec(&report)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    // 取号 → 先持久化高水位 → 再发送（与日志/指标同一个 seq 空间；
    // `(agent, seq)` 是数据面的去重键，跳号可以、撞号不行）。
    let seq = *next_seq;
    *next_seq += 1;
    log_seq_state::store_async(global_seq_path, *next_seq).await?;
    let envelope = DataFrame::new(agent_id, reported_at, seq);
    sink.write_fact(&envelope, &body).await?;
    Ok(true)
}

/// 发一次事实摘要，并把它该打的那一行打出来（成功 / 失败各一行；`Ok(false)` = 还在最小间隔内，静默）。
///
/// 抽出来是因为两条路都要发它：**启用**时（与指标/日志同一轮）和**待命**时（只有它）——
/// 「这台机器是什么」不需要授权就能决定该派什么活，见 `run_once_with_failure_cache`。
#[allow(clippy::too_many_arguments)]
async fn send_fact_summary(
    sink: &mut TelemetryRecordSink,
    config: &AgentConfig,
    state_dir: &Path,
    summary: &fact_summary::FactSummaryDraft,
    next_seq: &mut u64,
    global_seq_path: &Path,
    force: bool,
) -> FactSendOutcome {
    match report_fact_summary_with(
        sink,
        config,
        state_dir,
        summary,
        next_seq,
        global_seq_path,
        force,
    )
    .await
    {
        Ok(true) => {
            log::info!(
                "event=FactSummaryReported digest={} processes={} executables={} ports={}",
                summary.content_digest(),
                summary.process_count,
                summary.process_executables.len(),
                summary.listen_ports.len()
            );
            FactSendOutcome::Reported
        }
        Ok(false) => FactSendOutcome::Skipped,
        Err(err) => {
            log::warn!("wist-agentd fact summary uplink failed: {err}");
            FactSendOutcome::Failed(err.to_string())
        }
    }
}

/// 取一次**本机**命令（`refresh-facts` CLI 写的）；不存在返回 `None`。
///
/// 先删请求再处理：慢 tick、坏文件都不该让同一个请求被反复拾取。
async fn take_local_command(state_dir: &Path) -> Option<AgentCommand> {
    let command = match commands::read_request_async(state_dir).await {
        Ok(Some(command)) => command,
        Ok(None) => return None,
        Err(err) => {
            log::warn!("event=CommandRequestUnreadable detail=\"{err}\"");
            if let Err(err) = commands::remove_request_async(state_dir).await {
                log::warn!("event=CommandRequestCleanupFailed detail=\"{err}\"");
            }
            return None;
        }
    };
    if let Err(err) = commands::remove_request_async(state_dir).await {
        log::warn!("event=CommandRequestCleanupFailed detail=\"{err}\"");
    }
    Some(command)
}

/// 命令的来源：决定结果要不要回传给网关。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CommandSource {
    Local,
    Remote,
}

impl CommandSource {
    /// 日志字段用的稳定取值（`gateway` / `local`）。
    fn as_str(self) -> &'static str {
        match self {
            Self::Remote => "gateway",
            Self::Local => "local",
        }
    }
}

/// 一次正在后台跑的一次性命令任务（调查 / 事实抽取 / 自检共用）。
///
/// 为什么不在任务里一口气做完：数据面的 `seq` 只由主循环取号（见
/// [`deliver_investigation`]）；任务跑多久都不影响取号，但回传必须回到主循环。
struct InflightTask<T> {
    command: AgentCommand,
    source: CommandSource,
    task: tokio::task::JoinHandle<Result<T, String>>,
}

type InflightInvestigation = InflightTask<crate::investigate::InvestigationOutcome>;
type InflightExtractFact = InflightTask<crate::extract_fact::ExtractFactOutcome>;
type InflightSelfCheck = InflightTask<crate::self_check::SelfCheckReport>;

/// 一次正在进行中的限时流量观测（`command_kind=watch_flow`）。
///
/// 它不是独立扫描任务：采集由主循环的 `FlowRuntime` 驱动，到期由主循环收尾
/// （flush → 生成报告 → IVSREP → 终态 ack）。这里只记住命令与截止时刻。
struct ActiveFlowWatch {
    command: AgentCommand,
    source: CommandSource,
    request: crate::watch_flow::WatchFlowParams,
    rule_id: String,
    deadline: Instant,
}

/// 登记一次限时观测会话：派生 `rule_id`、按命令年龄扣掉已消耗时长、启动临时 WatchFlow。
///
/// 网关重发（或 agentd 中途重启后重发）时不重新给满时长；已过期则拒绝，不恢复成新会话。
fn start_watch_flow_session(
    command: &AgentCommand,
    request: &crate::watch_flow::WatchFlowParams,
    flow_runtime: Option<&mut FlowRuntime>,
    now_ms: i64,
) -> Result<(String, Duration), String> {
    let Some(runtime) = flow_runtime else {
        return Err("watch_flow 需要守护进程的流采集器".to_string());
    };
    let rule_id = crate::watch_flow::rule_id_for_command(&command.command_id);
    let target = request.target(&rule_id)?;
    let elapsed_secs =
        u64::try_from(now_ms.saturating_sub(command.requested_at_ms).max(0)).unwrap_or(0) / 1000;
    let remaining_secs = request.duration_seconds.saturating_sub(elapsed_secs);
    if remaining_secs == 0 {
        return Err(format!(
            "watch_flow 命令已超过观测时长（{}s）",
            request.duration_seconds
        ));
    }
    let duration = Duration::from_secs(remaining_secs);
    runtime.start_temp_watch(
        command.command_id.clone(),
        rule_id.clone(),
        target,
        duration,
    )?;
    Ok((rule_id, duration))
}

/// 这条调查是否**已经在跑**。
///
/// 网关在收到 ack 之前每 3s 都会重发同一条（回执里 `acked_at` 还是 null）：正在跑就不再起第二个，
/// 也不再回一个“假完成”的 ack —— 结果只能有一份，由那个任务完成时统一回。
fn investigation_already_running(inflight: &[InflightInvestigation], command_id: &str) -> bool {
    inflight
        .iter()
        .any(|entry| entry.command.command_id == command_id)
}

/// 一条命令的判定：执行，或直接回一个结果（不执行）。
#[derive(Debug)]
enum CommandVerdict {
    /// 未知 kind：立刻回 `unsupported`（旧 agent 收到新命令不能把回执解析失败）。
    Unsupported,
    /// 过了 10 分钟窗口。
    Stale,
    /// 本 tick 已接受过一条重采，或距上次重采不足最小间隔。
    Throttled,
    /// 执行一次重采。
    AcceptRefresh,
    /// 只探这几条路径并回传（采集预检）。
    ///
    /// **不受重采节流**：探十几条路径是纯读、毫秒级，卡它与卡整轮采集不是一回事；
    /// 重复点击在网关侧已经被「同 kind 覆盖」拦住了。
    AcceptProbe(Vec<String>),
    /// 执行一次一次性调查（见 [`crate::investigate`]）。
    ///
    /// 与重采同样**不受节流**：它只读、有界（disk 默认 120s，`--max-seconds` 封顶 300s），
    /// 而且网关侧同 kind 的命令会被覆盖。
    ///
    /// 参数看不懂时回 `failed`（由 `BadInvestigateParams` 分支处理）——
    /// **不要**猜一个题目去扫盘。
    AcceptInvestigate(crate::investigate::InvestigateRequest),
    /// 调查参数读不懂：立刻回 `failed`，而不是猜一个题目去扫盘。
    BadInvestigateParams(String),
    /// 执行一次事实抽取（迁出通道：`process` → `extract_fact`）。
    AcceptExtractFact(crate::extract_fact::FactExtractParams),
    /// 事实抽取参数读不懂：立刻回 `failed`。
    BadExtractFactParams(String),
    /// 执行一次自检（迁出通道：`diagnose` → `command_kind=diagnose`）。
    AcceptSelfCheck,
    /// 自检参数读不懂：立刻回 `failed`。
    BadSelfCheckParams(String),
    /// 开始一次限时观测（迁出通道：`flow-watch` → `command_kind=watch_flow`）。
    AcceptWatchFlow(crate::watch_flow::WatchFlowParams),
    /// 限时观测参数读不懂：立刻回 `failed`。
    BadWatchFlowParams(String),
    /// 手工刷新一组来源（`kind = refresh`）。不在这里执行：主循环拿到来源清单后，
    /// 把对应节流计时清掉，让本拍**常规拉取**立即跑一遍 —— 拉取逻辑只有一处。
    AcceptRefreshSources(Vec<String>),
    /// `refresh` 的参数读不懂（空表 / 未知来源 / 把 `uplink` 塞进 `--all` 之类的越权组合）。
    BadRefreshParams(String),
    /// 下发了一条 `ActionPlan`：本地终审 + 入队（执行由调度器在后续 tick 负责）。
    ///
    /// 装箱：`ActionPlan` 比其它变体大得多，不装箱会让整个 verdict 变胖。
    AcceptActionPlan(Box<ActionPlan>),
    /// 计划解析失败（JSON 不合法）。终审的拒绝走处理分支，不在这里。
    BadActionPlanParams(String),
}

/// `refresh` 命令可接受的来源词表（与 [`refresh_what`] 同值）。
///
/// `uplink` **不在 `--all` 里**：它直接决定“发不发、发到哪”，静默改这个等于让一台
/// 本该上送的机器停下来。所以它只能被**显式**点名。
fn parse_refresh_sources(params: &str) -> Result<Vec<String>, String> {
    let parsed: wist_api::status::RefreshParams = if params.trim().is_empty() {
        return Err("refresh 命令缺少参数".to_string());
    } else {
        serde_json::from_str(params).map_err(|err| format!("refresh 参数不是合法 JSON：{err}"))?
    };
    let mut sources: Vec<String> = Vec::new();
    for source in parsed.what {
        if sources.contains(&source) {
            continue;
        }
        if !refresh_what::ALL.contains(&source.as_str()) {
            return Err(format!(
                "未知的刷新来源 {source:?}（可用：{}）",
                refresh_what::ALL.join(" / ")
            ));
        }
        sources.push(source);
    }
    if sources.is_empty() {
        return Err("refresh 命令没有指定任何来源".to_string());
    }
    Ok(sources)
}

fn evaluate_command(
    command: &AgentCommand,
    refresh_accepted_this_tick: bool,
    last_refresh: Option<Instant>,
    min_interval: Duration,
    now_ms: i64,
) -> CommandVerdict {
    // 调查是另一条 kind（不是 `refresh_facts` 的参数）：旧 agentd 会如实回 `unsupported`。
    if command.kind == crate::investigate::COMMAND_KIND {
        if now_ms.saturating_sub(command.requested_at_ms) > COMMAND_STALE_MS {
            return CommandVerdict::Stale;
        }
        return match crate::investigate::InvestigateRequest::from_params(&command.params) {
            Ok(request) => CommandVerdict::AcceptInvestigate(request),
            Err(detail) => CommandVerdict::BadInvestigateParams(detail),
        };
    }
    if command.kind == crate::extract_fact::COMMAND_KIND {
        if now_ms.saturating_sub(command.requested_at_ms) > COMMAND_STALE_MS {
            return CommandVerdict::Stale;
        }
        return match crate::extract_fact::FactExtractParams::from_json(&command.params) {
            Ok(request) => CommandVerdict::AcceptExtractFact(request),
            Err(detail) => CommandVerdict::BadExtractFactParams(detail),
        };
    }
    if command.kind == crate::self_check::COMMAND_KIND {
        if now_ms.saturating_sub(command.requested_at_ms) > COMMAND_STALE_MS {
            return CommandVerdict::Stale;
        }
        return match crate::self_check::parse_params(&command.params) {
            Ok(()) => CommandVerdict::AcceptSelfCheck,
            Err(detail) => CommandVerdict::BadSelfCheckParams(detail),
        };
    }
    if command.kind == crate::watch_flow::COMMAND_KIND {
        if now_ms.saturating_sub(command.requested_at_ms) > COMMAND_STALE_MS {
            return CommandVerdict::Stale;
        }
        return match crate::watch_flow::WatchFlowParams::from_json(&command.params) {
            Ok(request) => CommandVerdict::AcceptWatchFlow(request),
            Err(detail) => CommandVerdict::BadWatchFlowParams(detail),
        };
    }
    if command.kind == command_kind::ACTION_PLAN {
        if now_ms.saturating_sub(command.requested_at_ms) > COMMAND_STALE_MS {
            return CommandVerdict::Stale;
        }
        return match serde_json::from_str::<ActionPlan>(&command.params) {
            Ok(plan) => CommandVerdict::AcceptActionPlan(Box::new(plan)),
            Err(err) => {
                CommandVerdict::BadActionPlanParams(format!("计划不是合法 ActionPlan JSON：{err}"))
            }
        };
    }
    if command.kind == command_kind::REFRESH {
        if now_ms.saturating_sub(command.requested_at_ms) > COMMAND_STALE_MS {
            return CommandVerdict::Stale;
        }
        return match parse_refresh_sources(&command.params) {
            Ok(sources) => CommandVerdict::AcceptRefreshSources(sources),
            Err(detail) => CommandVerdict::BadRefreshParams(detail),
        };
    }
    if command.kind != command_kind::REFRESH_FACTS {
        return CommandVerdict::Unsupported;
    }
    if now_ms.saturating_sub(command.requested_at_ms) > COMMAND_STALE_MS {
        return CommandVerdict::Stale;
    }
    // 路径探测请求优先于“整轮重采”：它便宜、幂等，而且正是网关在等的那件事。
    if let Some(request) = crate::control::preflight::parse_probe_request(&command.params) {
        return CommandVerdict::AcceptProbe(request.paths);
    }
    if refresh_accepted_this_tick || last_refresh.is_some_and(|at| at.elapsed() < min_interval) {
        return CommandVerdict::Throttled;
    }
    CommandVerdict::AcceptRefresh
}

/// 把逐来源结果折成一条命令结论 + 一行台账文案。
///
/// 结论口径：**只要有来源失败就整体 `failed`**（运维点的是“刷新”，缺了一项就不是刷新成功）；
/// 全部成功则 `succeeded`，即使其中几项是 `unchanged`（那不是失败）。
fn source_refresh_verdict(
    requested: &[String],
    results: &[(&'static str, SourceRefresh)],
) -> (&'static str, String) {
    let mut parts = Vec::new();
    let mut any_failed = false;
    for source in requested {
        match results
            .iter()
            .find(|(name, _)| name == source)
            .map(|(_, result)| *result)
        {
            Some(result) => {
                any_failed |= result == SourceRefresh::Failed;
                parts.push(format!("{source}={}", result.as_str()));
            }
            // 点了名却没跑：只可能是节流（`refresh` 会清计时，正常不会发生）或
            // 该来源在本进程里没有拉取路径。如实写出来，不要假装成功。
            None => {
                any_failed = true;
                parts.push(format!("{source}=skipped"));
            }
        }
    }
    let outcome = if any_failed {
        command_outcome::FAILED
    } else {
        command_outcome::SUCCEEDED
    };
    (outcome, parts.join(" "))
}

fn ack_from_record(record: &commands::CommandRecord) -> AgentCommandAck {
    AgentCommandAck {
        command_id: record.command_id.clone(),
        outcome: record.outcome.clone(),
        detail: record.detail.clone(),
    }
}

/// 记录一条命令结果，并返回要回传给网关的 ack。
fn record_command(
    history: &mut commands::CommandHistory,
    command: &AgentCommand,
    outcome: &str,
    detail: String,
    now_ms: i64,
) -> AgentCommandAck {
    let record = commands::CommandRecord {
        command_id: command.command_id.clone(),
        kind: command.kind.clone(),
        outcome: outcome.to_string(),
        detail,
        completed_at_ms: now_ms,
    };
    history.record(record.clone());
    log::info!(
        "event=CommandHandled command_id={} kind={} outcome={} detail=\"{}\"",
        record.command_id,
        record.kind,
        record.outcome,
        record.detail
    );
    ack_from_record(&record)
}

/// 调查的**收尾**：把跑出来的报告送到它能去的地方，返回要回传的 `(outcome, detail)`。
///
/// 为什么收尾留在主循环、扫描却要独立跑：数据面 `seq` 只有**一处**分配者（这里用的是
/// 主循环持有的 `state/logs/seq.json` 高水位，`(agent, seq)` 是数据面的去重键）。
/// 如果报告帧由后台任务自己取号，就会和日志/指标帧在同一段里撞号，撞号的那一帧
/// 会被数据面当重复丢掉。所以：
///
/// * **扫描**（[`crate::investigate::run_for_command`]）丢进独立任务 —— disk 题默认要 120s，
///   钉在主循环里等于让心跳 / 命令认领 / 采集一起停两分钟（现场表现就是「一直等认领」）；
/// * **收尾**留在这里（主循环），`seq` 仍然只有一处分配。
///
/// 收尾做两件事：
///
/// 1. **回传**：走**数据面通用通道**，帧标记 ` IVSREP: `（与 `OBSFACT` / `DSNAP` 同协议、同 `seq` 空间；
///    连接是本次临时建的 —— 一次性命令不值得为它养一条常连接）。
///    闸跟事实帧一致：**只有 tcp 能承载控制类帧**；待命（`enabled = false`）也发 ——
///    调查是诊断元数据，不是主机内容（见 `wist-agentd/docs/design/agentd-investigation.md` §4）。
/// 2. **ack**：`outcome` 只表达「调查做成了没有」；报告去了哪里写在 `detail` 里
///    （回传失败也是 `succeeded`：查清了就是查清了，通道问题单独说）。
async fn deliver_investigation(
    config: &AgentConfig,
    command: &AgentCommand,
    outcome: &crate::investigate::InvestigationOutcome,
    uplink: &AppliedUplink,
    state_dir: &Path,
) -> (&'static str, String) {
    let report = &outcome.report;
    let path = &outcome.path;
    let mut detail = report.summary();
    let body = report.to_uplink_body(&command.command_id);
    let delivery = deliver_report_uplink(
        config,
        &command.command_id,
        &report.observed_at,
        &body,
        uplink,
        state_dir,
        "InvestigationReportUplinkFailed",
    )
    .await;
    detail.push_str(&delivery);
    // 暴露面调查同时产出扩展事实（主机监听 + 网络可达性）→ Atlas；不影响报告结论。
    if let Some(draft) = outcome.extended_fact.as_ref() {
        let fact_delivery = deliver_exposure_extended_fact_uplink(
            config,
            &command.command_id,
            &report.observed_at,
            draft,
            uplink,
            state_dir,
        )
        .await;
        detail.push_str(&fact_delivery);
    }
    detail.push_str(&format!("；完整报告：{}", path.display()));
    // ack 是 3s 一次的状态上报里的一段文本：给它一个硬上限，不靠“各段都自觉”。
    (
        command_outcome::SUCCEEDED,
        crate::investigate::truncate_chars(detail, 900),
    )
}

/// 扫描 + 收尾，顺序执行。
///
/// 生产路径把扫描丢进独立任务、只调 [`deliver_investigation`] 收尾（见 `run_forever_async`
/// 的命令处理）；这个组合留给单测 —— 它钉的是「报告走数据面、ack 只带结论」这条端到端形状。
#[cfg(test)]
async fn run_investigation(
    config: &AgentConfig,
    command: &AgentCommand,
    request: &crate::investigate::InvestigateRequest,
    uplink: &AppliedUplink,
    state_dir: &Path,
) -> (&'static str, String) {
    match crate::investigate::run_for_command(config, request).await {
        Ok(outcome) => deliver_investigation(config, command, &outcome, uplink, state_dir).await,
        Err(detail) => (command_outcome::FAILED, detail),
    }
}

/// 收尾时各通道 deliver 共用的借用上下文。
struct FinishedDeliveryContext<'a> {
    config: &'a AgentConfig,
    uplink: &'a AppliedUplink,
    state_dir: &'a Path,
}

/// 后台任务产出 → 收尾（回传 + ack detail）的统一接口。
trait FinishedOutput {
    async fn deliver(
        self,
        ctx: &FinishedDeliveryContext<'_>,
        command: &AgentCommand,
    ) -> (&'static str, String);
}

impl FinishedOutput for crate::investigate::InvestigationOutcome {
    async fn deliver(
        self,
        ctx: &FinishedDeliveryContext<'_>,
        command: &AgentCommand,
    ) -> (&'static str, String) {
        deliver_investigation(ctx.config, command, &self, ctx.uplink, ctx.state_dir).await
    }
}

impl FinishedOutput for crate::extract_fact::ExtractFactOutcome {
    async fn deliver(
        self,
        ctx: &FinishedDeliveryContext<'_>,
        command: &AgentCommand,
    ) -> (&'static str, String) {
        deliver_extract_fact(ctx.config, command, &self, ctx.uplink, ctx.state_dir).await
    }
}

impl FinishedOutput for crate::self_check::SelfCheckReport {
    async fn deliver(
        self,
        ctx: &FinishedDeliveryContext<'_>,
        command: &AgentCommand,
    ) -> (&'static str, String) {
        deliver_self_check(ctx.config, command, &self, ctx.uplink, ctx.state_dir).await
    }
}

/// 收走已经跑完的后台任务：await 结果 → 按通道收尾 → 记账 → 收集 remote ack。
///
/// 只在这里 `await`，而且只 await `is_finished()` 的句柄 —— 主循环**不能等**扫描，
/// 否则就又回到「一次调查把心跳停 120s」。`interrupted` 是任务被 abort / panic 时
/// 的失败前缀；台账变了调用方就要落盘。
async fn drain_finished<T: FinishedOutput>(
    inflight: &mut Vec<InflightTask<T>>,
    config: &AgentConfig,
    uplink: &AppliedUplink,
    state_dir: &Path,
    history: &mut commands::CommandHistory,
    interrupted: &str,
) -> (Vec<AgentCommandAck>, bool) {
    let ctx = FinishedDeliveryContext {
        config,
        uplink,
        state_dir,
    };
    let mut acks = Vec::new();
    let mut recorded = false;
    let mut index = 0;
    while index < inflight.len() {
        if !inflight[index].task.is_finished() {
            index += 1;
            continue;
        }
        let done = inflight.remove(index);
        let (outcome, detail) = match done.task.await {
            Ok(Ok(output)) => output.deliver(&ctx, &done.command).await,
            Ok(Err(detail)) => (command_outcome::FAILED, detail),
            // 任务被 abort / panic：如实回一条失败，而不是让网关等到 1h TTL 的
            // `expired`（那个终态对“为什么没结果”毫无解释力）。
            Err(err) => (command_outcome::FAILED, format!("{interrupted}：{err}")),
        };
        let ack = record_command(history, &done.command, outcome, detail, now_ts_ms());
        recorded = true;
        if done.source == CommandSource::Remote {
            acks.push(ack);
        }
    }
    (acks, recorded)
}

/// 收走**已经跑完**的调查：收尾（回传 + 记账）并产出要回传的 ack。
async fn drain_finished_investigations(
    inflight: &mut Vec<InflightInvestigation>,
    config: &AgentConfig,
    uplink: &AppliedUplink,
    state_dir: &Path,
    history: &mut commands::CommandHistory,
) -> (Vec<AgentCommandAck>, bool) {
    drain_finished(inflight, config, uplink, state_dir, history, "调查任务中断").await
}

/// 事实抽取的收尾：回传扩展事实（` DSNAP: `，`schema=atlas.in.extfact.v1`）并给出 ack。
///
/// 与调查报告不同：事实没有本机报告兜底，只走数据面上行；无 tcp 通道时如实回 `no_uplink`。
async fn deliver_extract_fact(
    config: &AgentConfig,
    command: &AgentCommand,
    outcome: &crate::extract_fact::ExtractFactOutcome,
    uplink: &AppliedUplink,
    state_dir: &Path,
) -> (&'static str, String) {
    let mut summary = format!(
        "进程事实 {} 条（采到 {}，{}）",
        outcome.returned,
        outcome.total,
        if outcome.truncated {
            "已截断"
        } else {
            "未截断"
        }
    );
    if let Some(max) = outcome.max_entries {
        summary.push_str(&format!(" max_entries={max}"));
    }
    let (outcome_status, detail) = match open_frame_channel(config, uplink, state_dir, |sink| {
        sink.carries_discovery_frames()
    })
    .await
    {
        Ok(Some(mut channel)) => {
            let sent = send_extended_fact_frame(
                &mut channel.sink,
                config,
                &command.command_id,
                &outcome.draft,
                &mut channel.next_seq,
                &channel.seq_path,
            )
            .await;
            channel.sink.close_gracefully().await;
            match sent {
                Ok(()) => (
                    command_outcome::SUCCEEDED,
                    format!(
                        "{summary}；扩展事实已回传（DSNAP，seq={}）",
                        channel.next_seq.saturating_sub(1)
                    ),
                ),
                Err(err) => {
                    log::warn!(
                        "event=ExtractFactUplinkFailed command_id={} detail=\"{err}\"",
                        command.command_id
                    );
                    (
                        command_outcome::FAILED,
                        format!("{summary}；扩展事实回传失败：{err}"),
                    )
                }
            }
        }
        Ok(None) => (
            command_outcome::NO_UPLINK,
            format!("{summary}；无数据面上送通道（output kind ≠ tcp），扩展事实未回传"),
        ),
        Err(err) => (
            command_outcome::FAILED,
            format!("{summary}；出口配置不可用（{err}）"),
        ),
    };
    (
        outcome_status,
        crate::investigate::truncate_chars(detail, 900),
    )
}

/// 收走已经跑完的事实抽取任务：回传 + 记账 + 产出 ack。
async fn drain_finished_extract_facts(
    inflight: &mut Vec<InflightExtractFact>,
    config: &AgentConfig,
    uplink: &AppliedUplink,
    state_dir: &Path,
    history: &mut commands::CommandHistory,
) -> (Vec<AgentCommandAck>, bool) {
    drain_finished(
        inflight,
        config,
        uplink,
        state_dir,
        history,
        "事实抽取任务中断",
    )
    .await
}

/// 自检收尾：落本机报告 + 回传数据面 + 给出 ack。
async fn deliver_self_check(
    config: &AgentConfig,
    command: &AgentCommand,
    report: &crate::self_check::SelfCheckReport,
    uplink: &AppliedUplink,
    state_dir: &Path,
) -> (&'static str, String) {
    let path = state_dir.join("selfcheck").join("latest.json");
    store_report_json(&path, &report.to_json(), "SelfCheckReportStoreFailed").await;
    let mut detail = report.summary();
    detail.push_str(&format!("；完整报告：{}", path.display()));
    let body = report.to_uplink_body(&command.command_id);
    let delivery = deliver_report_uplink(
        config,
        &command.command_id,
        &report.observed_at,
        &body,
        uplink,
        state_dir,
        "SelfCheckReportUplinkFailed",
    )
    .await;
    detail.push_str(&delivery);
    (
        command_outcome::SUCCEEDED,
        crate::investigate::truncate_chars(detail, 900),
    )
}

/// 收走已经跑完的自检任务：落盘/回传 + 记账 + 产出 ack。
async fn drain_finished_self_checks(
    inflight: &mut Vec<InflightSelfCheck>,
    config: &AgentConfig,
    uplink: &AppliedUplink,
    state_dir: &Path,
    history: &mut commands::CommandHistory,
) -> (Vec<AgentCommandAck>, bool) {
    drain_finished(inflight, config, uplink, state_dir, history, "自检任务中断").await
}

/// 限时观测收尾：落本机报告 + 回传数据面 + 给出 ack。
async fn deliver_watch_flow(
    config: &AgentConfig,
    command: &AgentCommand,
    report: &crate::watch_flow::WatchFlowReport,
    uplink: &AppliedUplink,
    state_dir: &Path,
) -> (&'static str, String) {
    let path = state_dir
        .join("watchflow")
        .join(crate::watch_flow::report_file_name(&command.command_id));
    store_report_json(&path, &report.to_json(), "WatchFlowReportStoreFailed").await;
    let mut detail = report.summary();
    detail.push_str(&format!("；完整报告：{}", path.display()));
    let body = report.to_uplink_body(&command.command_id);
    let delivery = deliver_report_uplink(
        config,
        &command.command_id,
        report.observed_at(),
        &body,
        uplink,
        state_dir,
        "WatchFlowReportUplinkFailed",
    )
    .await;
    detail.push_str(&delivery);
    (
        command_outcome::SUCCEEDED,
        crate::investigate::truncate_chars(detail, 900),
    )
}

/// 一个来源的刷新结果（命令台账逐项记账用）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SourceRefresh {
    /// 拉到了，且与上一份不同。
    Updated,
    /// 拉到了，但与上一份相同。
    Unchanged,
    /// 没拉到（网络 / 旧网关 / 响应非法）。已有状态原样保留。
    Failed,
}

impl SourceRefresh {
    fn as_str(self) -> &'static str {
        match self {
            SourceRefresh::Updated => "updated",
            SourceRefresh::Unchanged => "unchanged",
            SourceRefresh::Failed => "failed",
        }
    }
}

impl From<&RefreshOutcome> for SourceRefresh {
    fn from(outcome: &RefreshOutcome) -> Self {
        match outcome {
            RefreshOutcome::Updated => SourceRefresh::Updated,
            RefreshOutcome::Unchanged => SourceRefresh::Unchanged,
            RefreshOutcome::Failed(_) => SourceRefresh::Failed,
        }
    }
}

/// 一条待执行的 `refresh` 命令 + 它点名的来源。
struct SourceRefreshRequest {
    command: AgentCommand,
    source: CommandSource,
    what: Vec<String>,
}

/// 一轮命令处理的结果：调用方要接住的三样东西。
struct CommandTurn {
    /// 本轮接受的重采（`run_once` 要用它强制全量刷新，结果在 tick 之后才回）。
    accepted_refresh: Option<(AgentCommand, CommandSource)>,
    /// 本轮的 `refresh` 请求：主循环清掉对应节流计时，并在 tick 之后按来源记账。
    refresh: Option<SourceRefreshRequest>,
    /// 要回传给网关的 ack（本机命令不进这里：结果从台账读）。
    acks: Vec<AgentCommandAck>,
    /// 台账有没有变（变了调用方要落盘）。
    history_dirty: bool,
}

/// 处理本轮的待执行命令。
///
/// **抽成函数是为了可测**：这里最容易犯的错就是把调查的扫描 `await` 回来 ——
/// 一次 `disk` 调查默认 120s，等于让心跳、命令认领、采集一起停两分钟（现场表现正是
/// 「一直等认领」）。单测只要断言「这一轮立刻返回、没有 ack、扫描被交给独立任务」，
/// 这个错就再也改不回来。
/// 测试入口：不带网关同步目录（只验证命令处理本身）。
#[cfg(test)]
async fn handle_command_queue(
    queue: Vec<(AgentCommand, CommandSource)>,
    config: &AgentConfig,
    inflight: &mut Vec<InflightInvestigation>,
    history: &mut commands::CommandHistory,
    last_refresh_facts: &mut Option<Instant>,
    refresh_facts_interval: Duration,
    now_ms: i64,
) -> CommandTurn {
    handle_command_queue_with_keys(
        queue,
        config,
        None,
        None,
        inflight,
        &mut Vec::new(),
        &mut Vec::new(),
        &mut Vec::new(),
        None,
        history,
        last_refresh_facts,
        refresh_facts_interval,
        now_ms,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn handle_command_queue_with_keys(
    queue: Vec<(AgentCommand, CommandSource)>,
    config: &AgentConfig,
    // 网关同步下来的信任锚目录（`<config-dir>/attestation/keys`）。
    managed_keys_dir: Option<&Path>,
    // 配置目录本身：`diagnose` 题要看服务定义与信任锚。拿不到就传 `None`
    // （那两项会如实报「跳过」，而不是静默消失）。
    config_dir: Option<&Path>,
    inflight: &mut Vec<InflightInvestigation>,
    inflight_extract_facts: &mut Vec<InflightExtractFact>,
    inflight_self_checks: &mut Vec<InflightSelfCheck>,
    active_flow_watches: &mut Vec<ActiveFlowWatch>,
    mut flow_runtime: Option<&mut FlowRuntime>,
    history: &mut commands::CommandHistory,
    last_refresh_facts: &mut Option<Instant>,
    refresh_facts_interval: Duration,
    now_ms: i64,
) -> CommandTurn {
    let mut turn = CommandTurn {
        accepted_refresh: None,
        refresh: None,
        acks: Vec::new(),
        history_dirty: false,
    };
    for (command, source) in queue {
        // 已处理过（网关重发 / 重启后重发）：只补结果，不再执行。
        if let Some(record) = history.find(&command.command_id) {
            log::info!(
                "event=CommandDuplicate command_id={} outcome={} detail=\"已处理过，只补结果\"",
                record.command_id,
                record.outcome
            );
            if source == CommandSource::Remote {
                turn.acks.push(ack_from_record(record));
            }
            continue;
        }
        // 限时观测在飞时网关每 3s 会重发同一条（终态 ack 没到）：不重起第二个会话，
        // 也不让它被 10 分钟 `COMMAND_STALE_MS` 判成 stale（观测本身可长达 30 分钟）。
        if (command.kind == crate::investigate::COMMAND_KIND
            || command.kind == crate::watch_flow::COMMAND_KIND)
            && let Some(active) = active_flow_watches
                .iter()
                .find(|item| item.command.command_id == command.command_id)
        {
            if source == CommandSource::Remote {
                let remaining = active
                    .deadline
                    .saturating_duration_since(Instant::now())
                    .as_secs();
                turn.acks.push(AgentCommandAck {
                    command_id: command.command_id.clone(),
                    outcome: command_outcome::ACCEPTED.to_string(),
                    detail: format!(
                        "已取走，内网流量观测中（剩余 {remaining}s，duration={}s）",
                        active.request.duration_seconds
                    ),
                });
            }
            continue;
        }
        let verdict = evaluate_command(
            &command,
            turn.accepted_refresh.is_some(),
            *last_refresh_facts,
            refresh_facts_interval,
            now_ms,
        );
        let (outcome, detail) = match verdict {
            CommandVerdict::AcceptRefresh => {
                *last_refresh_facts = Some(Instant::now());
                log::info!(
                    "event=CommandAccepted command_id={} kind={} source={}",
                    command.command_id,
                    command.kind,
                    source.as_str()
                );
                turn.accepted_refresh = Some((command, source));
                continue;
            }
            CommandVerdict::AcceptProbe(paths) => {
                // 只探路径并把实测回传网关 —— 不跑整轮采集。
                // 这一步失败不该阻塞后续 tick：结果记进台账，网关那一侧会看到一个
                // `failed` 并保持 `probe.pending`，页面重试即可。
                let (outcome, detail) =
                    crate::control::preflight::report_path_probe(config, &paths).await;
                let ack = record_command(history, &command, outcome, detail, now_ts_ms());
                turn.history_dirty = true;
                if source == CommandSource::Remote {
                    turn.acks.push(ack);
                }
                continue;
            }
            CommandVerdict::AcceptActionPlan(plan) => {
                // 本地终审（结构 / 过期 / 目标 / 能力 / 审批）过了才入队；
                // 执行交给调度器（下一次 drain），这里只回 ack。
                let plan = *plan;
                let action_id = plan.meta.action_id.clone();
                let review_outcome = crate::exec::plan_review::review_with_keys(
                    &plan,
                    config,
                    managed_keys_dir,
                    now_ms,
                );
                // 本机还不认识这把签发钥匙：可能是网关刚登记 / 刚轮换了审批公钥。
                // 现场拉一次再验，避免「必须等下一个同步周期才能执行」的坑。
                let review_outcome = match review_outcome {
                    Err(rejection)
                        if rejection.code == crate::exec::opcode::codes::UNKNOWN_SIGNING_KEY =>
                    {
                        match managed_keys_dir {
                            Some(dir)
                                if crate::control::attestation_keys::refresh(config, dir)
                                    .await
                                    .is_some() =>
                            {
                                crate::exec::plan_review::review_with_keys(
                                    &plan,
                                    config,
                                    Some(dir),
                                    now_ms,
                                )
                            }
                            _ => Err(rejection),
                        }
                    }
                    other => other,
                };
                let (outcome, detail) = match review_outcome {
                    Ok(review) => {
                        // 签发证明的结论必须留痕：验签强制，被拒的会直接走下面的失败分支。
                        let attestation_note = review
                            .attestation
                            .summary()
                            .map(|summary| format!("；{summary}"))
                            .unwrap_or_default();
                        if review.attestation.checked && !review.attestation.verified {
                            log::warn!(
                                "event=ActionPlanAttestationNotVerified command_id={} action_id={action_id} enforced={} detail=\"{}\"",
                                command.command_id,
                                review.attestation.enforced,
                                review
                                    .attestation
                                    .failure
                                    .as_ref()
                                    .map(|failure| failure.detail.as_str())
                                    .unwrap_or("")
                            );
                        }
                        let submitted = crate::scheduler::submit_local_plan(
                            &crate::scheduler::SchedulerRequest {
                                run_dir: PathBuf::from(&config.paths.run_dir),
                                state_dir: PathBuf::from(&config.paths.state_dir),
                                plan,
                            },
                        );
                        match submitted {
                            Ok(outcome) => {
                                log::info!(
                                    "event=ActionPlanAccepted command_id={} action_id={} execution_id={}",
                                    command.command_id,
                                    action_id,
                                    outcome.execution_id
                                );
                                (
                                    command_outcome::ACCEPTED,
                                    format!(
                                        "计划已入队 action_id={action_id} execution_id={}{attestation_note}",
                                        outcome.execution_id
                                    ),
                                )
                            }
                            Err(err) => {
                                let text = err.to_string();
                                // 重发 / 重放：已跟踪过的计划不再执行，但对网关仍算「已受理」。
                                if text.contains(crate::scheduler::DUPLICATE_PLAN_MARKER) {
                                    log::info!(
                                        "event=ActionPlanDuplicate command_id={} action_id={action_id}",
                                        command.command_id
                                    );
                                    (
                                        command_outcome::ACCEPTED,
                                        format!(
                                            "计划已在本地（action_id={action_id}），未重复执行{attestation_note}"
                                        ),
                                    )
                                } else {
                                    log::warn!(
                                        "event=ActionPlanEnqueueFailed command_id={} action_id={action_id} detail=\"{text}\"",
                                        command.command_id
                                    );
                                    (command_outcome::FAILED, format!("计划入队失败：{text}"))
                                }
                            }
                        }
                    }
                    Err(rejection) => {
                        log::warn!(
                            "event=ActionPlanRejected command_id={} action_id={action_id} code={} detail=\"{}\"",
                            command.command_id,
                            rejection.code,
                            rejection.detail
                        );
                        (
                            command_outcome::FAILED,
                            format!("plan_rejected:{}:{}", rejection.code, rejection.detail),
                        )
                    }
                };
                let ack = record_command(history, &command, outcome, detail, now_ts_ms());
                turn.history_dirty = true;
                if source == CommandSource::Remote {
                    turn.acks.push(ack);
                }
                continue;
            }
            CommandVerdict::BadActionPlanParams(detail) => {
                let ack = record_command(
                    history,
                    &command,
                    command_outcome::FAILED,
                    detail,
                    now_ts_ms(),
                );
                turn.history_dirty = true;
                if source == CommandSource::Remote {
                    turn.acks.push(ack);
                }
                continue;
            }
            CommandVerdict::AcceptExtractFact(request) => {
                // 与调查一样交给独立任务；快照在 blocking 池里跑，不钉住心跳。
                if inflight_extract_facts
                    .iter()
                    .any(|entry| entry.command.command_id == command.command_id)
                {
                    if source == CommandSource::Remote {
                        turn.acks.push(AgentCommandAck {
                            command_id: command.command_id.clone(),
                            outcome: command_outcome::ACCEPTED.to_string(),
                            detail: "已取走，正在抽取进程事实".to_string(),
                        });
                    }
                    continue;
                }
                log::info!(
                    "event=CommandAccepted command_id={} kind={} source={} fact_kind={}",
                    command.command_id,
                    command.kind,
                    source.as_str(),
                    request.fact_kind
                );
                if source == CommandSource::Remote {
                    turn.acks.push(AgentCommandAck {
                        command_id: command.command_id.clone(),
                        outcome: command_outcome::ACCEPTED.to_string(),
                        detail: "已取走，正在抽取进程事实".to_string(),
                    });
                }
                let config_for_task = AgentConfig::clone(config);
                let task = tokio::task::spawn_blocking(move || {
                    crate::extract_fact::extract(&request, Some(&config_for_task))
                });
                inflight_extract_facts.push(InflightExtractFact {
                    command,
                    source,
                    task,
                });
                continue;
            }
            CommandVerdict::AcceptSelfCheck => {
                if inflight_self_checks
                    .iter()
                    .any(|entry| entry.command.command_id == command.command_id)
                {
                    if source == CommandSource::Remote {
                        turn.acks.push(AgentCommandAck {
                            command_id: command.command_id.clone(),
                            outcome: command_outcome::ACCEPTED.to_string(),
                            detail: "已取走，正在自检".to_string(),
                        });
                    }
                    continue;
                }
                log::info!(
                    "event=CommandAccepted command_id={} kind={} source={}",
                    command.command_id,
                    command.kind,
                    source.as_str()
                );
                if source == CommandSource::Remote {
                    turn.acks.push(AgentCommandAck {
                        command_id: command.command_id.clone(),
                        outcome: command_outcome::ACCEPTED.to_string(),
                        detail: "已取走，正在自检".to_string(),
                    });
                }
                let config_for_task = AgentConfig::clone(config);
                let config_dir_for_task = config_dir.map(Path::to_path_buf);
                let task = tokio::spawn(async move {
                    crate::self_check::execute(&config_for_task, config_dir_for_task.as_deref())
                        .await
                });
                inflight_self_checks.push(InflightSelfCheck {
                    command,
                    source,
                    task,
                });
                continue;
            }
            CommandVerdict::AcceptWatchFlow(request) => {
                match start_watch_flow_session(
                    &command,
                    &request,
                    flow_runtime.as_deref_mut(),
                    now_ms,
                ) {
                    Ok((rule_id, duration)) => {
                        log::info!(
                            "event=CommandAccepted command_id={} kind={} source={} duration={}s remaining={}s",
                            command.command_id,
                            command.kind,
                            source.as_str(),
                            request.duration_seconds,
                            duration.as_secs()
                        );
                        if source == CommandSource::Remote {
                            turn.acks.push(AgentCommandAck {
                                command_id: command.command_id.clone(),
                                outcome: command_outcome::ACCEPTED.to_string(),
                                detail: format!(
                                    "已取走，内网流量观测中（{}s）",
                                    duration.as_secs()
                                ),
                            });
                        }
                        active_flow_watches.push(ActiveFlowWatch {
                            command,
                            source,
                            deadline: Instant::now() + duration,
                            request,
                            rule_id,
                        });
                    }
                    Err(detail) => {
                        let ack = record_command(
                            history,
                            &command,
                            command_outcome::FAILED,
                            detail,
                            now_ms,
                        );
                        turn.history_dirty = true;
                        if source == CommandSource::Remote {
                            turn.acks.push(ack);
                        }
                    }
                }
                continue;
            }
            CommandVerdict::AcceptInvestigate(request) => {
                // 调查**独立跑**：扫描（目录遍历）交给一个自己的任务，这里不 `await` 它。
                // 为什么：disk 题默认 120s、封顶 300s —— 钉在主循环里会让心跳（3s）与
                // 命令认领一起停两分钟，页面上就是「一直等认领」，别人排队的命令也全跟着抵迟。
                // 扫描跑完后由主循环的 drain 收尾（落盘 / 回传 / ack）。
                if investigation_already_running(inflight, &command.command_id) {
                    // 网关在收到 ack 之前每 3s 都会重发同一条：正在跑就不再起第二个。
                    // 阶段回报照旧再推一条 —— 上一条 `accepted` 万一丢了，页面会一直
                    // 卡在「等待认领」；网关侧认领时刻只认第一次，重复不会把计时归零。
                    // 终态 ack 只能有一份，仍由那个任务完成时统一回。
                    if source == CommandSource::Remote {
                        turn.acks.push(AgentCommandAck {
                            command_id: command.command_id.clone(),
                            outcome: command_outcome::ACCEPTED.to_string(),
                            detail: format!("已取走，扫描中（最长 {}s）", request.max_seconds),
                        });
                    }
                    continue;
                }
                log::info!(
                    "event=CommandAccepted command_id={} kind={} source={}",
                    command.command_id,
                    command.kind,
                    source.as_str()
                );
                // 取走就先回一条 `accepted`（阶段回报）：网关据此把页面从「等待认领」
                // 切到「调查中」。它**不是**终态 —— 网关不会写 `acked_at`，结果仍由
                // 扫描结束后的那条终态 ack 给。
                if source == CommandSource::Remote {
                    turn.acks.push(AgentCommandAck {
                        command_id: command.command_id.clone(),
                        outcome: command_outcome::ACCEPTED.to_string(),
                        detail: format!("已取走，扫描中（最长 {}s）", request.max_seconds),
                    });
                }
                let config_for_task = AgentConfig::clone(config);
                let task = tokio::spawn(async move {
                    crate::investigate::run_for_command(&config_for_task, &request).await
                });
                inflight.push(InflightInvestigation {
                    command,
                    source,
                    task,
                });
                continue;
            }
            CommandVerdict::AcceptRefreshSources(what) => {
                // 同一 tick 只执行一条 `refresh`：两条各自持有一半来源会让「刷新了什么」
                // 在台账里分成两行，而运维刚才只点了一次。后到的那条如实回 `throttled`。
                if turn.refresh.is_some() {
                    (
                        command_outcome::THROTTLED,
                        "本拍已接受一条刷新命令".to_string(),
                    )
                } else {
                    log::info!(
                        "event=CommandAccepted command_id={} kind={} source={}",
                        command.command_id,
                        command.kind,
                        source.as_str()
                    );
                    turn.refresh = Some(SourceRefreshRequest {
                        command: command.clone(),
                        source,
                        what,
                    });
                    continue;
                }
            }
            CommandVerdict::BadRefreshParams(detail) => (command_outcome::FAILED, detail),
            CommandVerdict::BadInvestigateParams(detail) => (command_outcome::FAILED, detail),
            CommandVerdict::BadExtractFactParams(detail) => (command_outcome::FAILED, detail),
            CommandVerdict::BadSelfCheckParams(detail) => (command_outcome::FAILED, detail),
            CommandVerdict::BadWatchFlowParams(detail) => (command_outcome::FAILED, detail),
            CommandVerdict::Unsupported => (
                command_outcome::UNSUPPORTED,
                format!("agentd 尚未实现命令 kind={}", command.kind),
            ),
            CommandVerdict::Stale => (
                command_outcome::STALE,
                format!(
                    "命令超过 {} 分钟未被处理（守护进程当时没在跑 / 被阻塞）",
                    COMMAND_STALE_MS / 60_000
                ),
            ),
            CommandVerdict::Throttled => (
                command_outcome::THROTTLED,
                format!(
                    "距上一次重采不足最小间隔（{}s）或本 tick 已接受一条",
                    refresh_facts_interval.as_secs()
                ),
            ),
        };
        let ack = record_command(history, &command, outcome, detail, now_ms);
        turn.history_dirty = true;
        if source == CommandSource::Remote {
            turn.acks.push(ack);
        }
    }
    turn
}

/// 信封的 `agent` 是自称：没有注册身份就不发（与事实帧同一条理由）。
fn enrolled_agent_id(config: &AgentConfig) -> Result<&str, String> {
    config
        .agent
        .agent_id
        .as_deref()
        .ok_or_else(|| "not enrolled (agent.agent_id is empty)".to_string())
}

/// 预留一个数据面 `seq` 并先持久化高水位：跳号可以，撞号不行。
async fn reserve_frame_seq(seq_path: &Path, next_seq: &mut u64) -> Result<u64, String> {
    let seq = *next_seq;
    *next_seq += 1;
    log_seq_state::store_async(seq_path, *next_seq)
        .await
        .map_err(|err| err.to_string())?;
    Ok(seq)
}

/// 发一帧报告类正文（` IVSREP: `）：调查 / 自检 / 限时观测共用同一套信封与 seq 语义。
async fn send_report_frame(
    sink: &mut TelemetryRecordSink,
    config: &AgentConfig,
    command_id: &str,
    observed_at: &str,
    body: &[u8],
    next_seq: &mut u64,
    seq_path: &Path,
) -> Result<(), String> {
    let agent_id = enrolled_agent_id(config)?;
    let seq = reserve_frame_seq(seq_path, next_seq).await?;
    let envelope = DataFrame::new(agent_id, observed_at.to_string(), seq)
        // 命令 id 进**帧信封**：ack 走控制面、正文走数据面，两边靠它 join；计算区
        // 证据服务也拿它当恒等键。不能指望数据面从 `body` 里取 —— 正文是原样字符串，
        // WPL/OML 要解 JSON 就得先把 `body` 原文拆掉，而网关读报告用的正是 `body`。
        .with_command_id(command_id);
    sink.write_investigation(&envelope, body)
        .await
        .map_err(|err| err.to_string())
}

/// 已打开的数据面上送 sink 与已加载的 seq 高水位（报告类与事实帧共用）。
struct UplinkFrameChannel {
    sink: TelemetryRecordSink,
    seq_path: PathBuf,
    next_seq: u64,
}

/// 打开数据面 sink 并准备 seq 高水位；`carries_frames` 返回 false 表示该输出
/// 不能承载要发的帧类型（返回 `Ok(None)`，不算配置错误）。
async fn open_frame_channel<F>(
    config: &AgentConfig,
    uplink: &AppliedUplink,
    state_dir: &Path,
    carries_frames: F,
) -> Result<Option<UplinkFrameChannel>, String>
where
    F: FnOnce(&TelemetryRecordSink) -> bool,
{
    let output = effective_output(config, uplink.grant());
    let sink = build_telemetry_sink(&output, Some(config)).map_err(|err| err.to_string())?;
    if !carries_frames(&sink) {
        return Ok(None);
    }
    let seq_path = log_seq_state::path_for(state_dir);
    // 与日志/指标/事实共用同一个 seq 空间（`(agent, seq)` 是数据面的去重键）。
    let next_seq = log_seq_state::load_or_default_async(&seq_path)
        .await
        .unwrap_or(0);
    Ok(Some(UplinkFrameChannel {
        sink,
        seq_path,
        next_seq,
    }))
}

/// 报告类通道的回传收尾：送往数据面并返回可拼进 ack `detail` 的说明。
async fn deliver_report_uplink(
    config: &AgentConfig,
    command_id: &str,
    observed_at: &str,
    body: &[u8],
    uplink: &AppliedUplink,
    state_dir: &Path,
    uplink_event: &str,
) -> String {
    match open_frame_channel(config, uplink, state_dir, |sink| {
        sink.carries_investigation_frames() && sink.carries_discovery_frames()
    })
    .await
    {
        Ok(Some(mut channel)) => {
            let sent = send_report_frame(
                &mut channel.sink,
                config,
                command_id,
                observed_at,
                body,
                &mut channel.next_seq,
                &channel.seq_path,
            )
            .await;
            channel.sink.close_gracefully().await;
            match sent {
                Ok(()) => format!(
                    "；报告已回传（IVSREP，seq={}）",
                    channel.next_seq.saturating_sub(1)
                ),
                Err(err) => {
                    log::warn!("event={uplink_event} command_id={command_id} detail=\"{err}\"");
                    format!("；报告回传失败：{err}")
                }
            }
        }
        Ok(None) => "；无数据面上送通道（output kind ≠ tcp），报告只在本机".to_string(),
        Err(err) => format!("；出口配置不可用（{err}），报告只在本机"),
    }
}

/// 报告落盘：写失败只告警，不把报告本身判失败。
async fn store_report_json(path: &Path, value: &serde_json::Value, event: &str) {
    if let Err(err) = crate::fs_async::write_json_atomic_async(path, value).await {
        log::warn!("event={event} path={} detail=\"{err}\"", path.display());
    }
}

/// 扩展事实帧（` DSNAP: `）的信封 schema。
///
/// 数据面 OML 会把信封 `schema` 原样抄进 sink 记录，Atlas ingest 按它分发到
/// extfact 适配器（`atlas-wist-ingest`）；沿用 DSNAP 帧标记是为了不新增帧路由。
const EXTENDED_FACT_FRAME_SCHEMA: &str = "atlas.in.extfact.v1";

/// 发一帧进程扩展事实（` DSNAP: ` + `wist.extfact.process/v1` 正文）。
///
/// 与调查报告共用 sink / `seq` 空间；信封 `schema` 必须改成 Atlas 的输入 schema
/// （不是默认的 `v1`）—— 数据面就是靠它把这条 DSNAP 记录分给扩展事实适配器的。
async fn send_extended_fact_frame(
    sink: &mut TelemetryRecordSink,
    config: &AgentConfig,
    command_id: &str,
    draft: &crate::investigate_process::ProcessExtendedFactDraft,
    next_seq: &mut u64,
    seq_path: &Path,
) -> Result<(), String> {
    let fact = draft.clone().into_fact(command_id);
    fact.validate()?;
    let body = serde_json::to_vec(&fact).map_err(|err| format!("扩展事实序列化失败：{err}"))?;
    write_extended_fact_frame(
        sink,
        config,
        command_id,
        &fact.observed_at,
        &body,
        next_seq,
        seq_path,
    )
    .await
}

/// 发一帧暴露面扩展事实（` DSNAP: ` + `wist.extfact.exposure/v4` 正文）。
async fn send_exposure_extended_fact_frame(
    sink: &mut TelemetryRecordSink,
    config: &AgentConfig,
    command_id: &str,
    observed_at: &str,
    draft: &crate::exposure_extended_fact::ExposureExtendedFactDraft,
    next_seq: &mut u64,
    seq_path: &Path,
) -> Result<(), String> {
    let fact = draft.clone().into_fact(command_id, observed_at);
    fact.validate()?;
    let body = serde_json::to_vec(&fact).map_err(|err| format!("扩展事实序列化失败：{err}"))?;
    write_extended_fact_frame(
        sink,
        config,
        command_id,
        observed_at,
        &body,
        next_seq,
        seq_path,
    )
    .await
}

/// 写一帧 ` DSNAP: ` 扩展事实：信封 `schema=atlas.in.extfact.v1`，正文是具体事实 JSON。
async fn write_extended_fact_frame(
    sink: &mut TelemetryRecordSink,
    config: &AgentConfig,
    command_id: &str,
    observed_at: &str,
    body: &[u8],
    next_seq: &mut u64,
    seq_path: &Path,
) -> Result<(), String> {
    let agent_id = enrolled_agent_id(config)?;
    let seq = reserve_frame_seq(seq_path, next_seq).await?;
    let mut envelope =
        DataFrame::new(agent_id, observed_at.to_string(), seq).with_command_id(command_id);
    envelope.schema_version = EXTENDED_FACT_FRAME_SCHEMA.to_string();
    sink.write_discovery(&envelope, body)
        .await
        .map_err(|err| err.to_string())
}

/// 暴露面扩展事实的回传收尾（与报告共用数据面上行，单独开一次通道）。
async fn deliver_exposure_extended_fact_uplink(
    config: &AgentConfig,
    command_id: &str,
    observed_at: &str,
    draft: &crate::exposure_extended_fact::ExposureExtendedFactDraft,
    uplink: &AppliedUplink,
    state_dir: &Path,
) -> String {
    match open_frame_channel(config, uplink, state_dir, |sink| {
        sink.carries_discovery_frames()
    })
    .await
    {
        Ok(Some(mut channel)) => {
            let sent = send_exposure_extended_fact_frame(
                &mut channel.sink,
                config,
                command_id,
                observed_at,
                draft,
                &mut channel.next_seq,
                &channel.seq_path,
            )
            .await;
            channel.sink.close_gracefully().await;
            match sent {
                Ok(()) => format!(
                    "；暴露面扩展事实已回传（DSNAP，seq={}）",
                    channel.next_seq.saturating_sub(1)
                ),
                Err(err) => {
                    log::warn!(
                        "event=ExposureExtendedFactUplinkFailed command_id={command_id} detail=\"{err}\""
                    );
                    format!("；暴露面扩展事实回传失败：{err}")
                }
            }
        }
        Ok(None) => "；无数据面上送通道（output kind ≠ tcp），暴露面扩展事实未回传".to_string(),
        Err(err) => format!("；出口配置不可用（{err}），暴露面扩展事实未回传"),
    }
}

/// 一次重采的结果（`refresh_facts` 的判定细节，不属于命令队列本身）。
fn refresh_facts_outcome(
    snapshot: &RuntimeHealthSnapshot,
    attempt: &FactReportAttempt,
) -> (&'static str, String) {
    let probe_failures: Vec<String> = snapshot
        .discovery
        .probes
        .iter()
        .filter(|probe| probe.status == "failed")
        .map(|probe| match probe.error.as_deref() {
            Some(detail) if !detail.is_empty() => format!("{}: {detail}", probe.probe),
            _ => probe.probe.clone(),
        })
        .collect();
    let outcome = if attempt.reported {
        command_outcome::SUCCEEDED
    } else if attempt.attempted || attempt.error.is_some() {
        command_outcome::FAILED
    } else {
        // 重采做了，但本机输出承载不了事实帧（`file`）。这不是“重报成功”。
        command_outcome::NO_UPLINK
    };
    let detail = if let Some(error) = attempt.error.as_ref() {
        error.clone()
    } else if probe_failures.is_empty() {
        format!(
            "probes={} failed={}",
            snapshot.discovery.probes.len(),
            snapshot.discovery.failure_count
        )
    } else {
        format!(
            "{} 个探针失败（沿用上次成功输出）：{}",
            probe_failures.len(),
            probe_failures.join("; ")
        )
    };
    log::info!(
        "event=FactRefreshCompleted outcome={outcome} probes={} failed={} detail=\"{detail}\"",
        snapshot.discovery.probes.len(),
        snapshot.discovery.failure_count
    );
    (outcome, detail)
}

/// 把强制上报的落地记录到调用方的槽位（常规 tick 传 `None`）。
fn record_forced_fact_report(
    target: &mut Option<&mut FactReportAttempt>,
    outcome: FactSendOutcome,
) {
    let Some(slot) = target.as_mut() else {
        return;
    };
    match outcome {
        FactSendOutcome::Skipped => {}
        FactSendOutcome::Reported => {
            slot.attempted = true;
            slot.reported = true;
        }
        FactSendOutcome::Failed(detail) => {
            slot.attempted = true;
            slot.error = Some(detail);
        }
    }
}

/// 发一帧原文发现快照并打一行结果（成功/失败各一行；没有快照或缺 agent_id 时静默）。
///
/// 注意调用方**已经**把本轮记为一次尝试（与事实摘要同一取舍：失败也要被周期节流，
/// 否则数据面坏掉时会每 tick（3s）重试一帧几百 KB）。所以这里的两种静默返回都会占用
/// 一个完整周期：`None` 快照 = 首轮探针全挂 / 缓存为空，`None` 的 `agent_id` = 未入网。
/// 两者都是慢变量（发现刷新在秒级、入网是一次性动作），等一个周期比每 tick 空转划算。
async fn send_discovery_snapshot_report(
    sink: &mut TelemetryRecordSink,
    config: &AgentConfig,
    snapshot: Option<&DiscoverySnapshot>,
    next_seq: &mut u64,
    global_seq_path: &Path,
) {
    let Some(snapshot) = snapshot else {
        return;
    };
    let Some(agent_id) = config.agent.agent_id.as_deref() else {
        return;
    };
    match report_discovery_snapshot(sink, config, snapshot, next_seq, global_seq_path).await {
        Ok(()) => log::info!(
            "event=DiscoverySnapshotSent agent_id={agent_id} snapshot_id={} revision={} resources={} targets={} software={}",
            snapshot.snapshot_id,
            snapshot.revision,
            snapshot.resources.len(),
            snapshot.targets.len(),
            snapshot.governed_software.len()
        ),
        Err(err) => log::warn!("wist-agentd discovery snapshot uplink failed: {err}"),
    }
}

/// 把最新发现快照包成 `ReportDiscoverySnapshot`，以 ` DSNAP: ` 帧发到数据面。
///
/// 与事实摘要共用同一条连接与全局 `seq`，只是帧标记不同。快照体积大，调用方负责
/// 按独立周期节流（见 `send_discovery_snapshot` 的计算）。
async fn report_discovery_snapshot(
    sink: &mut TelemetryRecordSink,
    config: &AgentConfig,
    snapshot: &DiscoverySnapshot,
    next_seq: &mut u64,
    global_seq_path: &Path,
) -> RuntimeResult<()> {
    let agent_id = config.agent.agent_id.as_deref().unwrap_or("unknown");
    let instance_id = config.agent.instance_name.as_deref().unwrap_or_default();
    let reported_at = now_rfc3339();
    // 治理软件是**派生结论**：每次发帧前从当前快照算一遍（包索引有 30 分钟缓存），
    // 不落本地缓存（缓存只存采集原料）。
    let governed = crate::discovery::governed::build(snapshot);
    let mut snapshot = snapshot.clone();
    snapshot.governed_software = governed;
    let report = DiscoveryReport::new(
        format!("disc_{agent_id}_{}", now_ts_ms()),
        agent_id.to_string(),
        instance_id.to_string(),
        1,
        DiscoveryReportMode::FullSnapshot,
        reported_at.clone(),
        snapshot,
    );
    let body = serde_json::to_vec(&report)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    // 取号 → 先持久化高水位 → 再发送（与日志/指标/事实同一个 seq 空间）。
    let seq = *next_seq;
    *next_seq += 1;
    log_seq_state::store_async(global_seq_path, *next_seq).await?;
    let envelope = DataFrame::new(agent_id, reported_at, seq);
    sink.write_discovery(&envelope, &body).await?;
    Ok(())
}

/// 启动时打一行「原文快照上送」的本机配置（开关 + 生效周期）。
///
/// 为什么必须有：这个能力默认开，而 `snapshot_uplink_enabled = false` 时**完全不发也不告警** ——
/// 0.9.11 现场就是「日志里一切正常、数据面一帧都没有」，因为日志里连这个键的存在都看不到。
/// 这里只报本机事实；输出是否生效取决于控制面 grant，留给循环里的 `Inactive` 告警。
fn log_discovery_snapshot_config(config: &AgentConfig) {
    let configured = config.discovery.snapshot_uplink_interval_seconds;
    let effective = discovery_snapshot_interval(configured);
    if config.discovery.snapshot_uplink_enabled {
        log::info!(
            "event=DiscoverySnapshotUplinkConfigured enabled=true interval_seconds={} configured_seconds={} clamped={} source=local_config detail=\"控制面有下发时以下发为准\"",
            effective.as_secs(),
            configured,
            effective.as_secs() != configured
        );
    } else {
        log::info!(
            "event=DiscoverySnapshotUplinkConfigured enabled=false reason=\"snapshot_uplink_enabled = false\" detail=\"不发原文快照：中心拿不到资产清单（进程 / 端口 / 容器明细）\""
        );
    }
}

/// 配置里的周期（秒）→ 实际使用的周期，夹到不低于 [`DISCOVERY_SNAPSHOT_MIN_INTERVAL_SECS`]。
pub(crate) fn discovery_snapshot_interval(configured_secs: u64) -> Duration {
    Duration::from_secs(configured_secs.max(DISCOVERY_SNAPSHOT_MIN_INTERVAL_SECS))
}

/// 这一次 tick 要不要发一帧 DSNAP：开关生效前提下，强制重采（`refresh_facts`）
/// 立刻发一帧（事件发现要马上看到新清单），否则按周期节流。
fn discovery_snapshot_should_send(
    uplink_active: bool,
    force: bool,
    last: Option<Instant>,
    interval: Duration,
) -> bool {
    uplink_active && (force || discovery_snapshot_due(last, interval))
}

/// 本轮是否该发一帧原文快照。
///
/// `None`（进程刚起来 / 从没发过）立即放行：重启后的第一件事就该是补一份当前快照，
/// 而不是先等满一个周期。代价是节流是**进程内**的（`Instant`），重启即清零 ——
/// 对 5 分钟级的慢变量，这个取舍比「重启后五分钟没有资产」划算。
fn discovery_snapshot_due(last: Option<Instant>, interval: Duration) -> bool {
    match last {
        None => true,
        Some(at) => at.elapsed() >= interval,
    }
}

/// 是否还在事实摘要上送的最小间隔内（即应当跳过）。
///
/// 节流必须 **fail-open**：宁可多发一次，不可因为时钟问题永远不发。
/// 因此时间戳为 0（没有历史尝试）或晚于 `now_ms`（墙钟回拨 / 状态损坏）
/// 都判为**已到期**（放行）；只有真正落在下限窗口内的才拦截。
fn within_fact_report_min_interval(last_attempt_at_ms: i64, now_ms: i64) -> bool {
    last_attempt_at_ms != 0
        && last_attempt_at_ms <= now_ms
        && now_ms.saturating_sub(last_attempt_at_ms) < FACT_REPORT_MIN_INTERVAL_MS
}

/// 拉取平台发布的发现方向**策略表**（尽力而为，失败只进日志）。
///
/// 返回 `None` = 这次没拿到表，且**全部**情况都归结为同一种处理：
///   - 没配端点 / 没配 agent_id（未入网，同 `report_fact_summary` 的早退）；
///   - 网关回 503（契约里的「网关未配表」语义，不是错误）；
///   - 传输失败或响应体坏 JSON。
///
/// 为什么返回 `Option` 而不是 `RuntimeResult`（紧邻的 `report_fact_summary` 是后者）：
/// 它真的没有失败路径 —— 每一条错都归到「没拿到表」并只进日志。用一个带 `Err` 的签名，
/// 会让调用方写下一个永远走不到的 `Err` 分支，并让读代码的人以为存在 fatal 情形。
///
/// 关键取舍：**这些都不是致命错误**。agentd 必须继续采集 —— 拉不到表就用自己的内建默认周期
/// （与策展值同值），行为与策略表没引入之前一致。把拉取失败变成 fatal 会让「网关没配表」
/// 直接等于「agent 不干活」。
async fn fetch_discovery_policies(config: &AgentConfig) -> Option<DiscoveryAspectPolicySet> {
    // 返回 `Option` 后这三行可以写成 `?`：语义与之前的 `let ... else { return None }` 一致，
    // 且不用为每一步重复一遍早退。
    let endpoint = config.control_plane.endpoint.as_deref()?;
    let agent_id = config.agent.agent_id.as_deref()?;

    let instance_id = config.agent.instance_name.as_deref().unwrap_or_default();
    let request = PollDiscoveryPolicies {
        api_version: wist_contracts::API_VERSION_V1.to_string(),
        kind: POLL_DISCOVERY_POLICIES_KIND.to_string(),
        agent_id: agent_id.to_string(),
        instance_id: instance_id.to_string(),
        requested_at: now_rfc3339(),
    };
    let client = match enrollment_http_client(config) {
        Ok(client) => client,
        Err(err) => {
            log::error!("wist-agentd discovery policy fetch: failed to build client: {err}");
            return None;
        }
    };
    let url = format!(
        "{}/api/v1/agent/discovery-policies:poll",
        endpoint.trim_end_matches('/')
    );

    match client
        .post(&url)
        // 这条路径在主循环里，必须自己封顶，不能吃掉 tick。
        .timeout(DISCOVERY_POLICY_FETCH_TIMEOUT)
        .json(&request)
        .send()
        .await
    {
        Ok(response) if response.status().is_success() => {
            match response.json::<DiscoveryPoliciesReturned>().await {
                Ok(returned) => Some(DiscoveryAspectPolicySet::from(returned)),
                Err(err) => {
                    log::warn!(
                        "wist-agentd discovery policy fetch failed: invalid response from {endpoint}: {err}"
                    );
                    None
                }
            }
        }
        Ok(response) => {
            log::warn!(
                "wist-agentd discovery policy fetch failed: HTTP {} from {}",
                response.status(),
                endpoint
            );
            None
        }
        Err(err) => {
            log::warn!("wist-agentd discovery policy fetch failed: {err}");
            None
        }
    }
}

use collection_health::CollectionHealth;
use flows_support::{FlowHostContext, FlowRuntime, FlowUplinkLimits};
use metrics_support::{
    emit_metrics_failure, emit_metrics_failures, emit_metrics_tick,
    failure_signatures as metrics_failure_signatures,
    filter_new_failures as filter_new_metrics_failures, process_metrics_tick,
    write_metrics_uplink_with_work,
};
use recovery_support::recover_incomplete_executions_impl_async;
use runtime_state_support::{
    count_reporting_entries_async, count_running_entries_async, emit_telemetry_failure,
    emit_telemetry_failures, emit_work_state_notification, emit_work_state_notifications,
    failure_signatures, filter_new_failures, instance_id, paused_input_signatures,
    work_state_changes,
};
use shutdown_signal::ShutdownSignal;
use telemetry_support::{
    ExporterReport, LogInputRuntime, TelemetryFailureKind, TelemetrySinkSlot, TelemetryTick,
    TelemetryWorkState, UplinkHealth, WorkState, build_telemetry_sink, effective_output,
    invalid_output_tick, process_exporters, process_telemetry_inputs,
};

fn to_agent_work_state_changes(changes: &[TelemetryWorkState]) -> Vec<AgentWorkStateChange> {
    changes
        .iter()
        .map(|change| AgentWorkStateChange {
            input_id: change.input_id.clone(),
            state: match change.state {
                WorkState::Paused => AgentWorkState::Paused,
                WorkState::Resumed => AgentWorkState::Resumed,
            },
            reason: change.reason.clone(),
            at: change.at.clone(),
        })
        .collect()
}

#[derive(::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Reporting", module = "Reporting.Pipeline")]
pub struct DaemonLoop<'a> {
    pub config: &'a AgentConfig,
    pub exec_bin: &'a Path,
    /// 升级器（同 crate 的另一个二进制）：一次性工作 `upgrade` 由它执行。
    pub upgrader_bin: &'a Path,
    /// 配置目录：交给升级器读取（它要用同一份端点与信任锚去取包）。
    pub config_dir: &'a Path,
}

pub async fn run_forever_async(loop_ctx: DaemonLoop<'_>) -> RuntimeResult<()> {
    // 指标里的 `host_ip` 要选「到平台的源地址」：启动时把控制面 endpoint 交给采集侧。
    // 只取第一次；控制面地址变更本来就要求重启。
    crate::telemetry::metrics::runtime::init_platform_endpoint(
        loop_ctx.config.control_plane.endpoint.clone(),
    );
    // 运行时**跨 tick 活着**：观测频率的调度记忆就在它里面（内存态，不落盘）。
    let mut discovery_runtime = DiscoveryRuntime::new(discovery_probes());
    // Kafka 采集不再由本机配置决定：授权来自采集面（`collect_metrics` + `KafkaCluster/auto`），
    // 端点来自本机自探。`[kafka]` 里只剩调优旋钮与兼容字段。
    //
    // 旧版连通性字段（地址 / 协议 / 凭据）**能加载但不生效**：启动时把它们点名打一行，
    // 免得有人改了 `security_protocol` 却发现行为没变（一处配置两处真相）。
    {
        let mut ignored = loop_ctx.config.kafka.ignored_legacy_fields();
        if loop_ctx.config.kafka.enabled {
            ignored.insert(0, "enabled");
        }
        if !ignored.is_empty() {
            log::info!(
                "event=KafkaProbeConfigIgnored detail=\"这些键不再决定采集（采集由采集面授权 + 本机自探驱动）：{}\"",
                ignored.join(",")
            );
        }
    }
    // L3 搜索范围：启动时先用**上次落盘**的那份（重启后不必等一次拉取才能搜），
    // 之后在循环里按最小间隔刷新。空 = 不搜（默认，也是旧网关下的唯一状态）。
    let mut last_source_search_fetch: Option<Instant> = None;
    // 导出器运行参数（搜索目录 / 周期）：启动时先用**上次落盘**的那份（重启后不必等一次拉取），
    // 之后在循环里按最小间隔刷新。拿不到 = 内置表（`BIN_DIRS` + 默认周期）。
    let mut last_exporter_policy_fetch: Option<Instant> = None;
    // agent 面向知识库模式表（server-software / security-libraries / governed-software）：
    // 启动时先用上次落盘的那份，之后与导出器策略同一节奏**一次**拉取。拿不到 = 内置最小集。
    let mut last_pattern_tables_fetch: Option<Instant> = None;
    // 审批人签发公钥（信任锚）：锚变化极少，按独立的长间隔拉；首次启动立刻拉一次。
    let mut last_attestation_keys_fetch: Option<Instant> = None;
    {
        let state_dir = std::path::Path::new(&loop_ctx.config.paths.state_dir);
        apply_exporter_policy(crate::control::exporter_policy::load(state_dir).as_ref());
        for spec in crate::control::pattern_table::ALL_TABLES {
            let table = crate::control::pattern_table::load(spec, state_dir);
            crate::control::pattern_table::apply(spec, table.as_ref());
        }
    }
    {
        let policy = crate::control::source_search_policy::load(std::path::Path::new(
            &loop_ctx.config.paths.state_dir,
        ));
        log::info!(
            "event=SourceSearchPolicyRestored catalog_version={} roots=\"{}\"",
            policy.catalog_version,
            policy.describe()
        );
    }
    // 「原文快照上送」是默认开、1 小时一帧的隐性行为：关掉时不发、输出不是 tcp 时也不发，
    // 两种情况**都很安静**。启动时先把本机配置这一半说清（另一半取决于控制面 grant，
    // 见循环里的 `DiscoverySnapshotUplinkInactive`）。
    log_discovery_snapshot_config(loop_ctx.config);
    // 工作授权跨 tick 活着：`acked_plan_version` 就在里面，它决定
    // “这一版我确认过了，不用每 30s 重复确认”。
    //
    // 启动时先用**上次落盘的本机工作视图**恢复（`state/work.json`）：它记的是「我最后
    // 已知在干什么」。好处是重启后立刻接着干（网关不可达也能干），且确认记忆一起带回来 ——
    // 不会重复确认，页面也不会先闪一次「从未确认」。代价：**断网期间撤回会晚一步生效**。
    let work_record_path = work::path_for(Path::new(&loop_ctx.config.paths.state_dir));
    let mut work_runtime = match work::load_async(&work_record_path).await {
        Ok(Some(record)) => {
            let restored = AppliedWorkGrant::restore(&record);
            log::info!(
                "event=WorkRestored path={} sequence={} recorded_at={} {} note=\"以网关为准；仅在拉不到快照时用这份\"",
                work_record_path.display(),
                restored.sequence(),
                record.recorded_at,
                restored.summary()
            );
            restored
        }
        Ok(None) => AppliedWorkGrant::default(),
        Err(err) => {
            // 一份工作视图不该有让采集停下的权力：读不动就记一行、当没有。
            log::warn!(
                "wist-agentd work view state: ignoring unreadable {}: {err}",
                work_record_path.display()
            );
            AppliedWorkGrant::default()
        }
    };
    let mut last_work_fetch: Option<Instant> = None;
    // Kafka：自探端点集合的上次扫描时间 / 上次快照 revision / 上一轮是否已授权。
    let mut last_kafka_scan: Option<Instant> = None;
    let mut last_kafka_revision: Option<i64> = None;
    let mut kafka_authorized = false;
    let mut last_sql_scan: Option<Instant> = None;
    let mut last_sql_revision: Option<i64> = None;
    let mut sql_authorized = false;
    let mut last_pg_scan: Option<Instant> = None;
    let mut last_pg_revision: Option<i64> = None;
    let mut pg_authorized = false;
    let mut last_doris_scan: Option<Instant> = None;
    let mut last_doris_revision: Option<i64> = None;
    let mut doris_authorized = false;
    // 数据面上送启用同样跨 tick 活着：上一次已应用的 grant 就在里面（拉取失败保留它）。
    let mut uplink_runtime = AppliedUplink::default();
    let mut last_uplink_fetch: Option<Instant> = None;
    // 原文快照上送周期同理：网关下发优先，没下发用本机 `[discovery]`。
    let mut snapshot_policy = AppliedSnapshotPolicy::default();
    let mut last_snapshot_fetch: Option<Instant> = None;
    // 一次性命令：本机 `refresh-facts` 与网关回执里的命令共用同一份台账与同一条执行路径。
    // `last_refresh_facts` 只是重采这一种 kind 的节流计时（重启即清零是刻意的）。
    let command_state_dir = PathBuf::from(&loop_ctx.config.paths.state_dir);
    // 旧配置里还写着手工采集源：如实提醒一句，否则“配了却没采”会当成采集故障去查。
    // 只提示一次（启动时），不每个 tick 刷屏；不阻断启动（旧 toml 必须还能用）。
    let deprecated_local_inputs = loop_ctx.config.telemetry.logs.file_inputs.len();
    if deprecated_local_inputs > 0 || loop_ctx.config.telemetry.logs.file_inputs_file.is_some() {
        log::warn!(
            "event=DeprecatedConfigIgnored section=telemetry.logs.file_inputs count={deprecated_local_inputs} \
             detail=\"本机手工采集源已废弃：采集面由网关派活下发，这段配置不会被读取\""
        );
    }
    let refresh_facts_interval = refresh_facts_min_interval();
    let mut last_refresh_facts: Option<Instant> = None;
    let mut command_history = commands::load_history_async(&command_state_dir)
        .await
        .unwrap_or_else(|err| {
            log::warn!(
                "event=CommandHistoryUnreadable detail=\"{err}\"（当作空台账，下一条命令会重建）"
            );
            commands::CommandHistory::default()
        });
    // 下一个 tick 要处理的（来自网关回执）与待回传的结果（下一次上报带上）。
    let mut pending_commands: Vec<AgentCommand> = Vec::new();
    let mut pending_command_acks: Vec<AgentCommandAck> = Vec::new();
    // 正在跑的调查（扫描在自己的任务里）。主循环每轮收一次结果，
    // 所以扫描跑 120s 也不会把心跳 / 命令认领 / 采集钉住。
    let mut inflight_investigations: Vec<InflightInvestigation> = Vec::new();
    let mut inflight_extract_facts: Vec<InflightExtractFact> = Vec::new();
    let mut inflight_self_checks: Vec<InflightSelfCheck> = Vec::new();
    let mut active_flow_watches: Vec<ActiveFlowWatch> = Vec::new();
    // 出口健康的跨 tick 记忆（只在「失败 → 恢复」时补一行）。
    let mut uplink_health = UplinkHealth::default();
    // 每个采集面最近一轮的采集结果：随状态上报给网关，页面据此回答「这个面到底采成没采成」。
    let mut collection_health = CollectionHealth::default();
    // 遥测 sink 跨 tick 复用：连接与指数退避都活在里面（每 tick 重建会让退避失效）。
    let mut telemetry_sink = TelemetrySinkSlot::default();
    // 日志输入的跨 tick 运行态：句柄复用（稳态不再 `open()` 源文件）+ 「连续追不平」计数。
    //
    // 句柄部分不仅是省一次系统调用 —— 在「审计日志自身也被审计」的主机上，每批一次
    // `open()` 就会把 audit.log 打成「读 → 产生审计记录 → 再读」的反馈环
    // （见 `files::file_handles` 模块注释）。
    let mut log_runtime = LogInputRuntime::new();
    // 主机流记录的跨 tick 运行态：tc/eBPF 采集器与已观测网卡都在里面（授权撤了就卸）。
    //
    // 采集范围**暂时固定**为「只留一端是公网的流量」（出站与入站都算）：内置 agentd 没有本机配置面 —— 上千台机器没人会去改
    // 每台的 toml，加了也只会永远停在默认值（把「范围」交给平台下发是后续项，见设计 §10.2 / §13）。
    //
    // 上送失败时的重发边界来自本机配置（`[telemetry.flows]`）：采不采由授权决定，
    // 但「失败后能攒多久、攒多少」是资源约束，只能落在本机。
    let mut flow_runtime = FlowRuntime::new(
        FlowScope::Internet,
        FlowUplinkLimits::from(&loop_ctx.config.telemetry.flows),
    );
    let mut last_metrics_uplink: Option<Instant> = None;
    let mut last_discovery_uplink: Option<Instant> = None;
    // 只提醒一次：`snapshot_uplink_enabled = true` 搭配非 tcp 输出时，行为是
    // 「不发、不报错」—— 完全静默。现场只会问「为什么没有数据」，所以启动后第一次
    // 判定不生效时就把原因打出来，不每 tick 刷屏。
    let mut warned_discovery_uplink_ineffective = false;
    let mut previous_telemetry_failures = BTreeSet::new();
    let mut previous_metrics_failures = BTreeSet::new();
    let mut previous_telemetry_paused = BTreeSet::new();
    let mut last_report_at = Instant::now();
    let mut last_cpu_sample = cpu_ticks().map(|ticks| CpuSample {
        ticks,
        at: Instant::now(),
    });
    let mut last_latency_ms: Option<u64> = None;
    let mut pending_work_state_changes: Vec<TelemetryWorkState> = Vec::new();
    // 凭据会在**本进程运行期间**到期，所以这里持有一份**可变**副本：续期成功后替换它，
    // 本轮往后的调用立刻用上新凭据（`loop_ctx.config` 只是启动时的快照）。
    // 续期判定本身只读一个文件，但对不上就是“静默卡死”——issue #15。
    let exec_bin = loop_ctx.exec_bin;
    let upgrader_bin = loop_ctx.upgrader_bin;
    let config_dir = loop_ctx.config_dir;
    // 网关同步下来的信任锚目录：验签时从这里读，拉取（`control::attestation_keys`）往里写。
    let attestation_keys_dir = crate::control::attestation_keys::keys_dir(config_dir);
    let mut runtime_config: AgentConfig = loop_ctx.config.clone();
    // 选择类 label：本机 `[metrics.labels]`（若有）已废弃 —— 仍可解析（旧 toml 必须还能启动），
    // 但**不再生效**：值一律来自网关。启动时如实提醒一次，否则现场会以为“我配了却没贴上”。
    let deprecated_labels = runtime_config.metrics.labels.len();
    if deprecated_labels > 0 {
        log::warn!(
            "event=DeprecatedConfigIgnored section=metrics.labels count={deprecated_labels} \
             detail=\"[metrics.labels] 已废弃：选择类 label 改由网关下发，本机配置不再生效\""
        );
    }
    // 缓存是“上次网关给的那份”。重启时先用它，断网也照样贴标（值没变，序列不断）。
    let mut labels_cache =
        labels_runtime::load(std::path::Path::new(&runtime_config.paths.state_dir));
    labels_runtime::apply(&mut runtime_config, &labels_cache);
    let mut last_labels_fetch: Option<Instant> = None;
    let mut last_renewal_check: Option<Instant> = None;
    // 终态（§5.4）：一旦认出网关的终态 code（被吊销 / 证书身份对不上），就不再向控制面
    // 发任何请求。
    //
    // 为什么是 `Option<台账>` 而不是一个 bool：终态要**跨重启保留**且**外部可见**，
    // 台账（`state/auth_terminal.json`）就是那份事实（§4.2）。进程重启后先读回它 ——
    // 不读回就会「重启即遗忘」，而「重启一下也许就好了」正是我们想去掉的运维动作。
    let auth_terminal_path = auth_terminal::path_for(Path::new(&loop_ctx.config.paths.state_dir));
    // 生效值读一次就够（环境覆盖不指望运行中变化）。
    let terminal_retry = terminal_retry_interval();
    let mut terminal = load_terminal_ledger(&auth_terminal_path, terminal_retry).await;
    let mut last_terminal_retry: Option<Instant> = None;
    // 恢复那一轮没清掉台账时置位，下一轮再试（见 `clear_terminal_ledger_if_pending`）。
    let mut terminal_clear_pending = false;
    // 停机信号（SIGTERM/SIGINT）：主循环要**有序**停下 —— 尤其是流记录，
    // 否则在途窗口丢、老内核上还会把 tc filter 留在网卡上（见 `shutdown.rs`）。
    let mut shutdown = ShutdownSignal::new();
    loop {
        clear_terminal_ledger_if_pending(&auth_terminal_path, &mut terminal_clear_pending).await;
        // 终态：网关明确拒了这台 agent（`certificate_revoked` / `certificate_mismatch`）。
        // 常规上报全部停（状态 / 工作 / 上送 / 续期），也不再每 tick 刷失败日志。
        // **本机采集也一起停** —— 此刻数据面 ingest 同样会拒（同一套鉴权），采了也没人收。
        // **进程留着不退出**：launchd/systemd 的 KeepAlive 会把「退出」变成重启风暴。
        //
        // **唯一例外**是低频重试：`terminal_retry_interval()` 间隔发一次状态上报，成功即恢复
        // （§4.2）。不重试的代价就是「网关侧改好了，这台却静默到下次人工重启」。
        // 注意**首次重试是进入终态后的下一个 tick 就发生**（`last_terminal_retry` 初值为 `None`）
        // —— 这是有意的：重启后读回台账的那台机器应当**一个 tick 内**就知道自己是否已恢复，
        // 而不是白等 5 分钟。之后的节奏才是 `terminal_retry_interval()`。
        if let Some(state) = terminal.as_mut() {
            // 终态：采集也停（下面两条分支都是 `continue`），那就把源文件句柄全放掉 ——
            // 一个被轮转走的旧 inode 被句柄钉住时，它的磁盘块也不会归还，而终态可能停很久。
            log_runtime.release_for_idle();
            // 流记录采集器一并卸掉（同一理由：终端状态下没人收我们的帧）。
            flow_runtime.release_for_idle();
            if last_terminal_retry.is_none_or(|at| at.elapsed() >= terminal_retry) {
                last_terminal_retry = Some(Instant::now());
                let recovered = retry_terminal_probe(
                    &runtime_config,
                    state,
                    &work_runtime,
                    &uplink_runtime,
                    &uplink_health,
                    discovery_runtime.policy_version(),
                )
                .await;
                // 失败静默；但 `attempts`（以及可能的 code）变了要对着盘说一声，
                // 否则「重试过多少次、还是不是因为同一个原因」只能看内存。
                if let Err(err) = auth_terminal::store_async(&auth_terminal_path, state).await {
                    log::error!(
                        "wist-agentd auth terminal state: failed to update {}: {err}",
                        auth_terminal_path.display()
                    );
                }
                if recovered {
                    // **先清后报**：关掉这一行就意味着台账已经不在了（或下方明说了没清掉）。
                    // 反过来的话，读到「已恢复」的人可能会先看到一个仍然存在的终态台账。
                    let cleared = match auth_terminal::clear_async(&auth_terminal_path).await {
                        Ok(()) => true,
                        Err(err) => {
                            log::error!(
                                "wist-agentd auth terminal state: failed to clear {}: {err}（下轮再试）",
                                auth_terminal_path.display()
                            );
                            false
                        }
                    };
                    log::info!(
                        "event=AuthTerminalCleared code={} source={} since={} attempts={} cleared={} detail=\"控制面重新接受本机凭据，已恢复常规上报\"",
                        state.code,
                        state.source,
                        state.detected_at,
                        state.attempts,
                        cleared
                    );
                    terminal = None;
                    terminal_clear_pending = !cleared;
                    last_terminal_retry = None;
                    // 不 `continue`：本轮直接落下去跑常规 tick（凭据刚被接受，正好抖上去）。
                } else {
                    if shutdown.idle(TICK_INTERVAL).await {
                        break;
                    }
                    continue;
                }
            } else {
                if shutdown.idle(TICK_INTERVAL).await {
                    break;
                }
                continue;
            }
        }
        // 一次性命令：先把本机请求并入队列，再统一判定。
        //   放在策略拉取之前：重采命令要连**探测白名单**一起刷新，否则新路径根本不在列表里；
        //   放在续期检查与建 loop_ctx **之前**：`refresh` 命令可能点名 `credentials` 与
        //   `metrics-labels`，两者都要可变借用 `runtime_config`。
        let mut queue: Vec<(AgentCommand, CommandSource)> = pending_commands
            .drain(..)
            .map(|command| (command, CommandSource::Remote))
            .collect();
        if let Some(local) = take_local_command(&command_state_dir).await {
            queue.push((local, CommandSource::Local));
        }
        let now_ms = now_ts_ms();
        // 调查：扫描是独立任务，跑完了在这里收尾（落盘 / 回传 / ack）。
        // 放在命令队列与 tick 之前 —— 本轮就能把 ack 搭上本轮的状态上报，
        // 也不用等到下一个 3s 节拍。
        let (investigation_acks, investigation_recorded) = drain_finished_investigations(
            &mut inflight_investigations,
            &runtime_config,
            &uplink_runtime,
            &command_state_dir,
            &mut command_history,
        )
        .await;
        pending_command_acks.extend(investigation_acks);
        let (extract_acks, extract_recorded) = drain_finished_extract_facts(
            &mut inflight_extract_facts,
            &runtime_config,
            &uplink_runtime,
            &command_state_dir,
            &mut command_history,
        )
        .await;
        pending_command_acks.extend(extract_acks);
        let (self_check_acks, self_check_recorded) = drain_finished_self_checks(
            &mut inflight_self_checks,
            &runtime_config,
            &uplink_runtime,
            &command_state_dir,
            &mut command_history,
        )
        .await;
        pending_command_acks.extend(self_check_acks);
        let mut history_dirty = investigation_recorded | extract_recorded | self_check_recorded;
        // 命令队列在 `handle_command_queue` 里单独一层：它不允许 `await` 扫描（见那个函数的注释）。
        let turn = handle_command_queue_with_keys(
            queue,
            &runtime_config,
            Some(&attestation_keys_dir),
            Some(config_dir),
            &mut inflight_investigations,
            &mut inflight_extract_facts,
            &mut inflight_self_checks,
            &mut active_flow_watches,
            Some(&mut flow_runtime),
            &mut command_history,
            &mut last_refresh_facts,
            refresh_facts_interval,
            now_ms,
        )
        .await;
        pending_command_acks.extend(turn.acks);
        history_dirty |= turn.history_dirty;
        let mut accepted_refresh = turn.accepted_refresh;
        // ── `refresh` 命令：只打「强制位」，真正的拉取仍在下面各自的常规路径上跑 ──
        //
        // 为什么不在命令处理里直接拉：节流 / 落盘 / 应用 / 日志只有一处实现，
        // 两套必然漂移；命令只负责说「这一次别等节流」。
        let mut source_refresh = turn.refresh;
        let mut source_results: Vec<(&'static str, SourceRefresh)> = Vec::new();
        let mut force_policies = false;
        let mut force_credentials = false;
        let mut force_facts = false;
        if let Some(request) = source_refresh.as_ref() {
            for source in &request.what {
                match source.as_str() {
                    refresh_what::FACTS => force_facts = true,
                    refresh_what::POLICIES => force_policies = true,
                    refresh_what::WORK => last_work_fetch = None,
                    refresh_what::UPLINK => last_uplink_fetch = None,
                    refresh_what::METRICS_LABELS => last_labels_fetch = None,
                    refresh_what::CREDENTIALS => force_credentials = true,
                    // 词表外的值在 `parse_refresh_sources` 里已经拒了。
                    _ => {}
                }
            }
        }
        // 续期检查**放在建本轮 loop_ctx 之前**：要可变借用 `runtime_config`。
        // 常规周期检查按续期窗判定；`refresh --only credentials` 是排障动作，
        // **不看剩余有效期，立即续期**（`renew_credential_now`），便于网关管理面
        // 批量给存量 agent 补链（旧证书只有 leaf，共享灯塔 mTLS 会 UnknownCA）。
        let mut credential_refresh: Option<SourceRefresh> = None;
        if force_credentials
            || last_renewal_check.is_none_or(|at| at.elapsed() >= RENEWAL_CHECK_INTERVAL)
        {
            last_renewal_check = Some(Instant::now());
            let state_dir = std::path::PathBuf::from(&runtime_config.paths.state_dir);
            let decision = if force_credentials {
                crate::enrollment::renew_credential_now(&mut runtime_config, &state_dir).await
            } else {
                crate::enrollment::renew_credential_if_due(&mut runtime_config, &state_dir).await
            };
            match &decision {
                crate::enrollment::RenewalDecision::NotDue => {}
                crate::enrollment::RenewalDecision::Renewed => {
                    log::info!("event=CredentialRenewed detail=\"credential rotated\"");
                }
                crate::enrollment::RenewalDecision::Failed(detail) => {
                    log::warn!("event=CredentialRenewalFailed detail=\"{detail}\"");
                }
                crate::enrollment::RenewalDecision::NeedsReinstall => {
                    // 与台账**同源**的文案（`ledger_detail_text`），不再各写一份。
                    log::warn!(
                        "event=CredentialNeedsReinstall detail=\"{}\"",
                        decision.ledger_detail_text()
                    );
                }
                crate::enrollment::RenewalDecision::Revoked => {
                    // 续期这条路径也认得出「终态」（`renew_now` 已打印 `event=AgentAuthTerminal`）。
                    // 这里只需进终态：下一轮起不再打扰控制面（只看低频重试）。
                    // 幂等：同一轮后面还可能由状态上报再认一次（见 `enter_terminal_if_absent`）。
                    enter_terminal_if_absent(
                        &mut terminal,
                        &auth_terminal_path,
                        "certificate_revoked",
                        auth_terminal::SOURCE_RENEWAL,
                    )
                    .await;
                    force_standby(&mut uplink_runtime, "certificate_revoked");
                }
            }
            if force_credentials {
                credential_refresh = Some(match &decision {
                    crate::enrollment::RenewalDecision::NotDue => SourceRefresh::Unchanged,
                    crate::enrollment::RenewalDecision::Renewed => SourceRefresh::Updated,
                    _ => SourceRefresh::Failed,
                });
            }
        }
        if let Some(result) = credential_refresh {
            source_results.push((refresh_what::CREDENTIALS, result));
        }
        // 选择类 label：同样要在建 loop_ctx 之前应用 —— 采集与上送读的都是
        // `config.metrics.labels`（运行时快照，配置文件一个字节都不改）。
        if let Some(result) = refresh_metrics_labels(
            &mut runtime_config,
            &mut labels_cache,
            &mut last_labels_fetch,
        )
        .await
        {
            source_results.push((refresh_what::METRICS_LABELS, result));
        }
        let loop_ctx = DaemonLoop {
            config: &runtime_config,
            exec_bin,
            upgrader_bin,
            config_dir,
        };
        // 睡眠/唤醒：wall clock 与 monotonic 的偏差超过阈值就判定"刚睡醒"，
        // 这一拍强制刷新一次（否则醒来后还要等满一个采集周期）。
        let resumed = crate::runtime::resume::take_resume();
        if let Some(slept) = resumed {
            log::info!(
                "event=HostResumed slept_seconds={} (强制刷新一轮采集)",
                slept.as_secs()
            );
        }
        // 强制重采（`refresh_facts` 或 `refresh` 点名 facts）：事件发现要求马上看到新清单，
        // 这一拍除了重采还要立刻发一帧 DSNAP（仍受开关/授权/输出为 tcp 的前提约束）。
        let force_fact_refresh = accepted_refresh.is_some() || force_facts;
        let force_refresh = force_fact_refresh || resumed.is_some();
        // 到达拉取间隔就拉一次策略表并应用（启动首轮即拉）。必须在 refresh_due 之前，
        // 这样本轮采集就用上新周期。
        if let Some(result) = refresh_discovery_policy(
            loop_ctx.config,
            &mut discovery_runtime,
            force_refresh || force_policies,
        )
        .await
        {
            source_results.push((refresh_what::POLICIES, result));
        }
        // L3 搜索范围：与发现策略同一节奏拉（知识库 ∩ 网关 roots 的交集，本机无配置）。
        // 拿不到就沿用落盘那份 —— 断网不该让已定位的日志突然消失。
        refresh_source_search_policy(
            loop_ctx.config,
            &mut last_source_search_fetch,
            force_refresh,
        )
        .await;
        // 导出器运行参数（二进制搜索目录 / 周期 / 超时）：与 L3 搜索同一节奏拉。
        // 拿不到就沿用落盘那份（或内置表）—— 环境参数不该让采集停摆。
        refresh_exporter_policy(
            loop_ctx.config,
            &mut last_exporter_policy_fetch,
            force_refresh,
        )
        .await;
        // agent 面向知识库模式表（server-software / security-libraries / governed-software）：
        // 与导出器策略同一节奏，一次拉取三张表。拿不到就沿用落盘那份（或内置最小集）。
        refresh_pattern_tables(
            loop_ctx.config,
            &mut last_pattern_tables_fetch,
            force_refresh,
        )
        .await;
        // 审批人签发公钥（信任锚）：网关登记一次，这里自动铺到本机目录。
        // 拿不到（旧网关 / 断网）就保留本地已有锚。
        refresh_attestation_keys(
            loop_ctx.config,
            &attestation_keys_dir,
            &mut last_attestation_keys_fetch,
            force_refresh || force_policies,
        )
        .await;
        // 上送启用要**先于**工作授权与采集：否则会出现「工作已应用、上送还关着」的一个 tick
        // —— 派活后第一轮采到了却发不出去。上送开关是采集的前置条件。
        if let Some(result) =
            refresh_uplink_grant(loop_ctx.config, &mut uplink_runtime, &mut last_uplink_fetch).await
        {
            source_results.push((refresh_what::UPLINK, result));
        }
        // 快照周期紧跟在上送授权之后（它比采集更"慢"，排在任何采集与计算之前）。
        refresh_discovery_snapshot_policy(
            loop_ctx.config,
            &mut snapshot_policy,
            &mut last_snapshot_fetch,
        )
        .await;
        // 工作授权同样在采集之前应用：本轮就按新的授权采（或停）。
        if let Some(result) = refresh_work_grant(
            &loop_ctx,
            &mut work_runtime,
            &mut last_work_fetch,
            &work_record_path,
        )
        .await
        {
            source_results.push((refresh_what::WORK, result));
        }
        // 文件指标：来源完全由工作授权下发（本机不配），这里只把最新来源集合
        // 应用到采集模块；撤授权后集合变空，模块立即停读。
        crate::telemetry::metrics::file_metrics::apply(
            work_runtime.file_metrics_grants(),
            Path::new(&loop_ctx.config.paths.state_dir),
        );
        // Kafka：授权来自采集面，端点来自本机自探（不经过网关）。
        //
        // 自探要读 `/proc` 并做有界 TCP 探测（每端点 ≤300ms），所以**不在这里做**：
        // 主循环只决定何时需要重算（快照 revision 变了，或距上次扫描超过
        // `KAFKA_SCAN_INTERVAL`），把快照投递给探测线程，3s 节奏不被网络拖住。
        // 撤销授权则**立即**生效（不进节流），且会作废在途扫描 —— 否则晚一步回来的
        // 扫描结果会把集群又加回去。
        match work_runtime.kafka_grant() {
            Some(grant) => {
                kafka_authorized = true;
                let snapshot = discovery_runtime.latest_snapshot();
                let snapshot_key = snapshot.map(|snapshot| snapshot.revision);
                let changed = snapshot_key != last_kafka_revision;
                let due = last_kafka_scan.is_none_or(|at| at.elapsed() >= KAFKA_SCAN_INTERVAL);
                if changed || due {
                    let settings = crate::telemetry::metrics::kafka::KafkaTargetSettings {
                        client_id: "wist-agentd".to_string(),
                        timeout: Duration::from_millis(loop_ctx.config.kafka.timeout_ms),
                        interval: grant
                            .interval
                            .unwrap_or(Duration::from_millis(loop_ctx.config.kafka.interval_ms)),
                        group_interval: Duration::from_millis(
                            loop_ctx.config.kafka.lag_interval_ms,
                        ),
                        groups: crate::telemetry::metrics::kafka_groups::GroupPolicy {
                            allowlist: loop_ctx.config.kafka.lag_group_allowlist.clone(),
                            max_groups: loop_ctx.config.kafka.max_groups,
                            lag_threshold: loop_ctx.config.kafka.lag_threshold,
                        },
                    };
                    crate::telemetry::metrics::scheduler::request_scan(snapshot.cloned(), settings);
                    last_kafka_scan = Some(Instant::now());
                    last_kafka_revision = snapshot_key;
                }
            }
            None => {
                if kafka_authorized {
                    // 撤授权：停采、序列消失（不保留陈旧数据）。
                    crate::telemetry::metrics::scheduler::revoke();
                    kafka_authorized = false;
                    last_kafka_scan = None;
                    last_kafka_revision = None;
                }
            }
        }
        // MySQL / TiDB：与 Kafka 同一套——授权来自采集面（`MysqlInstance/auto`），
        // 端口与凭据来自本机自探。扫描同样不在这里做。
        match work_runtime.mysql_grant() {
            Some(grant) => {
                sql_authorized = true;
                let snapshot = discovery_runtime.latest_snapshot();
                let snapshot_key = snapshot.map(|snapshot| snapshot.revision);
                let changed = snapshot_key != last_sql_revision;
                let due = last_sql_scan.is_none_or(|at| at.elapsed() >= DB_SCAN_INTERVAL);
                if changed || due {
                    let settings = crate::telemetry::metrics::mysql::MysqlTargetSettings {
                        timeout: Duration::from_millis(loop_ctx.config.mysql.timeout_ms),
                        interval: grant
                            .interval
                            .unwrap_or(Duration::from_millis(loop_ctx.config.mysql.interval_ms)),
                    };
                    crate::telemetry::metrics::scheduler::request_sql_scan(
                        snapshot.cloned(),
                        settings,
                    );
                    last_sql_scan = Some(Instant::now());
                    last_sql_revision = snapshot_key;
                }
            }
            None => {
                if sql_authorized {
                    crate::telemetry::metrics::scheduler::revoke_sql();
                    sql_authorized = false;
                    last_sql_scan = None;
                    last_sql_revision = None;
                }
            }
        }
        // PostgreSQL：与 MySQL 同一套（授权 + 自探 + 撤授权即停）。
        match work_runtime.pg_grant() {
            Some(grant) => {
                pg_authorized = true;
                let snapshot = discovery_runtime.latest_snapshot();
                let snapshot_key = snapshot.map(|snapshot| snapshot.revision);
                let changed = snapshot_key != last_pg_revision;
                let due = last_pg_scan.is_none_or(|at| at.elapsed() >= DB_SCAN_INTERVAL);
                if changed || due {
                    let settings = crate::telemetry::metrics::postgres::PgTargetSettings {
                        timeout: Duration::from_millis(loop_ctx.config.postgres.timeout_ms),
                        interval: grant
                            .interval
                            .unwrap_or(Duration::from_millis(loop_ctx.config.postgres.interval_ms)),
                    };
                    crate::telemetry::metrics::scheduler::request_pg_scan(
                        snapshot.cloned(),
                        settings,
                    );
                    last_pg_scan = Some(Instant::now());
                    last_pg_revision = snapshot_key;
                }
            }
            None => {
                if pg_authorized {
                    crate::telemetry::metrics::scheduler::revoke_pg();
                    pg_authorized = false;
                    last_pg_scan = None;
                    last_pg_revision = None;
                }
            }
        }
        // Doris：授权 + 本机 FE 自探（没有 FE 的机器不出指标）。
        match work_runtime.doris_grant() {
            Some(grant) => {
                doris_authorized = true;
                let snapshot = discovery_runtime.latest_snapshot();
                let snapshot_key = snapshot.map(|snapshot| snapshot.revision);
                let changed = snapshot_key != last_doris_revision;
                let due = last_doris_scan.is_none_or(|at| at.elapsed() >= DB_SCAN_INTERVAL);
                if changed || due {
                    let settings = crate::telemetry::metrics::doris::DorisTargetSettings {
                        timeout: Duration::from_millis(loop_ctx.config.doris.timeout_ms),
                        interval: grant
                            .interval
                            .unwrap_or(Duration::from_millis(loop_ctx.config.doris.interval_ms)),
                    };
                    crate::telemetry::metrics::scheduler::request_doris_scan(
                        snapshot.cloned(),
                        settings,
                    );
                    last_doris_scan = Some(Instant::now());
                    last_doris_revision = snapshot_key;
                }
            }
            None => {
                if doris_authorized {
                    crate::telemetry::metrics::scheduler::revoke_doris();
                    doris_authorized = false;
                    last_doris_scan = None;
                    last_doris_revision = None;
                }
            }
        }
        // 指标上送要不要发生在**这里**决定（而不是深入采集内部）：
        //   没授权 = 不上送（不做任务工作的 Agent 不该顺手送指标）；
        //   授权了但没到周期 = 本轮跳过，不算失败。
        let send_metrics = match work_runtime.metrics_interval() {
            None => false,
            Some(interval) => match last_metrics_uplink {
                None => true,
                Some(at) => at.elapsed() >= interval,
            },
        };
        if send_metrics {
            // 记“尝试”而不是“成功”：与策略表拉取同一取舍 —— 失败也要被周期节流，
            // 否则输出端坏掉时会每 tick（3s）重试并刷满日志。
            last_metrics_uplink = Some(Instant::now());
        }
        // 原文快照体积大，按独立周期发送（默认 1 小时），不跟 3s tick。
        // 周期与开关取**生效值**：控制面下发优先，没下发用本机 `[discovery]`。
        // 只在「上送确实生效且是 tcp」时记尝试：待命/file 输出下不应消耗周期，
        // 否则重新启用后要等满一个周期才发第一帧。
        let snapshot_policy_now = effective_policy(loop_ctx.config, snapshot_policy.grant());
        let discovery_output = effective_output(loop_ctx.config, uplink_runtime.grant());
        let discovery_uplink_active = snapshot_policy_now.enabled
            && discovery_output.enabled
            && discovery_output.kind == "tcp";
        if snapshot_policy_now.enabled
            && !discovery_uplink_active
            && !warned_discovery_uplink_ineffective
        {
            warned_discovery_uplink_ineffective = true;
            log::warn!(
                "event=DiscoverySnapshotUplinkInactive snapshot_uplink_enabled=true (source={}) but the output is not an enabled tcp sink (enabled={} kind={}); full snapshots will not be sent",
                snapshot_policy_now.source,
                discovery_output.enabled,
                discovery_output.kind
            );
        }
        let send_discovery_snapshot = discovery_snapshot_should_send(
            discovery_uplink_active,
            force_fact_refresh,
            last_discovery_uplink,
            discovery_snapshot_interval(snapshot_policy_now.interval_seconds),
        );
        if send_discovery_snapshot {
            last_discovery_uplink = Some(Instant::now());
        }
        let mut fact_attempt = FactReportAttempt::default();
        let forced_fact_report = if force_refresh {
            Some(&mut fact_attempt)
        } else {
            None
        };
        // 到期的限时观测先摘掉规则：下面这一拍 FlowRuntime 会停采并 flush 在途会话。
        let expired_flow_watches = flow_runtime.expire_temp_watches(Instant::now());
        let tick = run_once_with_failure_cache(
            &loop_ctx,
            Some(&mut previous_telemetry_failures),
            Some(&mut previous_metrics_failures),
            Some(&mut previous_telemetry_paused),
            &mut discovery_runtime,
            &work_runtime,
            &uplink_runtime,
            Some(&mut uplink_health),
            Some(&mut collection_health),
            &mut telemetry_sink,
            Some(&mut log_runtime),
            Some(&mut flow_runtime),
            send_metrics,
            send_discovery_snapshot,
            force_refresh,
            forced_fact_report,
        )
        .await;
        let (snapshot, changes) = match tick {
            Ok(pair) => pair,
            Err(err) => {
                // 命令已经被取走：给台账一个明确结果（若已接受执行），再返回。
                if let Some((command, source)) = accepted_refresh.as_ref() {
                    let ack = record_command(
                        &mut command_history,
                        command,
                        command_outcome::FAILED,
                        format!("守护循环失败：{err}"),
                        now_ts_ms(),
                    );
                    if *source == CommandSource::Remote {
                        pending_command_acks.push(ack);
                    }
                    history_dirty = true;
                }
                if history_dirty
                    && let Err(err) =
                        commands::store_history_async(&command_state_dir, &command_history).await
                {
                    log::warn!("event=CommandHistoryStoreFailed detail=\"{err}\"");
                }
                flow_runtime.clear_expired_watch_marks();
                return Err(err);
            }
        };
        // 限时观测到期：flush 已在上面这一拍完成，这里生成报告 + IVSREP + 终态 ack。
        for expired in expired_flow_watches {
            let Some(index) = active_flow_watches
                .iter()
                .position(|item| item.command.command_id == expired.command_id)
            else {
                continue;
            };
            let active = active_flow_watches.remove(index);
            let records = flow_runtime.take_temp_watch_records(&expired.rule_id);
            let report = crate::watch_flow::WatchFlowReport::new(
                &active.request,
                &active.rule_id,
                expired.capture_started,
                records,
                "duration_elapsed",
            );
            let (outcome_status, detail) = deliver_watch_flow(
                &runtime_config,
                &active.command,
                &report,
                &uplink_runtime,
                &command_state_dir,
            )
            .await;
            let ack = record_command(
                &mut command_history,
                &active.command,
                outcome_status,
                detail,
                now_ts_ms(),
            );
            history_dirty = true;
            if active.source == CommandSource::Remote {
                pending_command_acks.push(ack);
            }
            log::info!(
                "event=FlowWatchFinished command_id={} rule_id={} records={} capture_started={}",
                active.command.command_id,
                active.rule_id,
                records,
                expired.capture_started
            );
        }
        flow_runtime.clear_expired_watch_marks();
        if let Some((command, source)) = accepted_refresh.take() {
            let (outcome, detail) = refresh_facts_outcome(&snapshot, &fact_attempt);
            let ack = record_command(&mut command_history, &command, outcome, detail, now_ts_ms());
            history_dirty = true;
            // 只有网关下发的命令需要回传；本机命令从台账读结果。
            if source == CommandSource::Remote {
                pending_command_acks.push(ack);
            }
        }
        // `refresh` 命令的台账结果：各来源在**这一拍**里跑完了，现在才有话可说。
        // 放在落盘之前 —— 否则这条命令要等到下一秒的下一批命令才被记下来。
        if let Some(request) = source_refresh.take() {
            // 事实只有跑完这一拍才知道结果。
            if request.what.iter().any(|what| what == refresh_what::FACTS) {
                let (outcome, _) = refresh_facts_outcome(&snapshot, &fact_attempt);
                let result = if outcome == command_outcome::SUCCEEDED {
                    SourceRefresh::Updated
                } else {
                    SourceRefresh::Failed
                };
                source_results.push((refresh_what::FACTS, result));
            }
            let (outcome, detail) = source_refresh_verdict(&request.what, &source_results);
            let ack = record_command(
                &mut command_history,
                &request.command,
                outcome,
                detail,
                now_ts_ms(),
            );
            history_dirty = true;
            if request.source == CommandSource::Remote {
                pending_command_acks.push(ack);
            }
        }
        if history_dirty
            && let Err(err) =
                commands::store_history_async(&command_state_dir, &command_history).await
        {
            log::warn!("event=CommandHistoryStoreFailed detail=\"{err}\"");
        }
        pending_work_state_changes.extend(changes);
        emit(&snapshot);
        if last_report_at.elapsed() >= STATUS_REPORT_INTERVAL {
            last_report_at = Instant::now();
            let now = Instant::now();
            let cpu_percent = last_cpu_sample
                .as_ref()
                .and_then(|sample| cpu_percent_since(sample, now, ticks_per_sec()));
            if let Some(ticks) = cpu_ticks() {
                last_cpu_sample = Some(CpuSample { ticks, at: now });
            }
            let changes = std::mem::take(&mut pending_work_state_changes);
            let changes = if changes.is_empty() {
                None
            } else {
                Some(to_agent_work_state_changes(&changes))
            };
            let report = report_status_to_control_plane(
                loop_ctx.config,
                cpu_percent,
                last_latency_ms,
                changes,
                // 还没拿到策略表时为 None（网关据此区分「在用内建默认周期」）。
                {
                    let version = discovery_runtime.policy_version();
                    // 同一个值也进 agent 自观测（无策略时不发）。
                    if let Some(version) = version {
                        self_obs::record_policy_version(version);
                    }
                    version
                },
                // 本机工作视图的来源：授权折算 + 配置里手工加的输入（见 `build_local_work`）。
                &work_runtime,
                // 上送状态的来源：已应用 grant + 本机配置合流（见 `build_uplink_state`）。
                // `uplink_health` 上面的 `run_once_with_failure_cache` 只借用它一轮（`&mut`），
                // 到这里那次可变借用早已结束，所以这里用 `&` 不会冲突。
                &uplink_runtime,
                &uplink_health,
                // 最近一轮采集的健康结论：由 `run_once_with_failure_cache` 在每 tick 更新。
                Some(&collection_health),
                &pending_command_acks,
                // 常规上报：失败要看得见（只有终态下的低频重试才静默）。
                false,
            )
            .await;
            if report.latency_ms.is_some() {
                // 上报成功：结果已送达；同时接住网关可能新下发的命令（下一个 tick 处理）。
                pending_command_acks.clear();
                pending_commands = report.commands;
            }
            if let Some(code) = report.terminal {
                // 一行日志、一次落盘，**首个认出终态者为准**（续期那条已经进过的话这里不再重复）。
                if terminal.is_none() {
                    log::error!("{}", terminal_auth_message(code, "status_report"));
                }
                enter_terminal_if_absent(
                    &mut terminal,
                    &auth_terminal_path,
                    code,
                    auth_terminal::SOURCE_STATUS_REPORT,
                )
                .await;
                force_standby(&mut uplink_runtime, code);
            } else if let Some(latency) = report.latency_ms {
                last_latency_ms = Some(latency);
                // 同一个读数既上报网关，也作为 agent 自观测指标。
                self_obs::record_admin_latency(latency);
            }
        }
        // 一轮工作做完：Windows 把用不到的工作集页面还给系统（节流 60s，见 `win_mem`）。
        #[cfg(windows)]
        crate::win_mem::release_idle_working_set();
        if shutdown.idle(TICK_INTERVAL).await {
            break;
        }
    }

    // ── 有序停机 ────────────────────────────────────────────────────────────
    //
    // 只有走到这里才算是“收到了信号并有机会收尾”：把流记录的**在途窗口**按
    // `partial_reason=shutdown` 发出去（最尽力），然后卸掉 tc filter。
    // 不做的代价：那一分钟凭空少一段，且老内核上 filter 会留在网卡上逐包执行到下次启动。
    shutdown_flows(
        &mut flow_runtime,
        &runtime_config,
        &uplink_runtime,
        &mut telemetry_sink,
    )
    .await;
    Ok(())
}

/// 停机收尾：flush 流记录（最尽力上送）+ 卸 filter。
///
/// 单独一个函数是因为它必须在「循环变量都还在作用域里」时调用，而且失败不改变退出码：
/// 停机过程中任何一步失败都只能记日志 —— 进程已经要走了。
async fn shutdown_flows(
    flow_runtime: &mut FlowRuntime,
    config: &AgentConfig,
    uplink: &AppliedUplink,
    telemetry_sink: &mut TelemetrySinkSlot,
) {
    let state_dir = Path::new(&config.paths.state_dir);
    let global_seq_path = log_seq_state::path_for(state_dir);
    let mut next_seq = log_seq_state::load_or_default_async(&global_seq_path)
        .await
        .unwrap_or(0);
    let effective = effective_output(config, uplink.grant());
    // 关闸时不发：数据面此刻不收，硬发只会把一次停机变成一串失败日志。
    let sink = if effective.enabled {
        telemetry_sink.get_or_build(&effective, Some(config)).ok()
    } else {
        None
    };
    flow_runtime
        .shutdown(sink, &mut next_seq, &global_seq_path)
        .await;
}

pub async fn run_once_async(loop_ctx: &DaemonLoop<'_>) -> RuntimeResult<RuntimeHealthSnapshot> {
    run_once_with_work_async(loop_ctx, &AppliedWorkGrant::default()).await
}

// 这个函数把「跨 tick 的失败/暂停去重缓存」与「本轮两份期望状态」都收在参数里；
// 参数虽多但每一个都是不同来源，打包成结构体只会把调用点弄得更长。
#[allow(clippy::too_many_arguments)]
async fn run_once_with_failure_cache(
    loop_ctx: &DaemonLoop<'_>,
    previous_telemetry_failures: Option<&mut BTreeSet<String>>,
    previous_metrics_failures: Option<&mut BTreeSet<String>>,
    previous_telemetry_paused: Option<&mut BTreeSet<String>>,
    discovery_runtime: &mut DiscoveryRuntime,
    // 当前持有的工作授权：日志任务由它折算而来，指标上送由它开关。
    work: &AppliedWorkGrant,
    // 当前已应用的数据面上送 grant：它与本机配置合流出「本轮该用哪个输出」。
    uplink: &AppliedUplink,
    // 出口健康的跨 tick 记忆（只在「失败 → 恢复」时补一行）；一次性路径传 `None`。
    uplink_health: Option<&mut UplinkHealth>,
    // 每个采集面最近一轮的采集结果（随状态上报）；一次性路径传 `None`。
    collection_health: Option<&mut CollectionHealth>,
    // 跨 tick 复用的遥测 sink：连接与退避状态都在里面，每 tick 重建会让二者都失效。
    telemetry_sink: &mut TelemetrySinkSlot,
    // 跨 tick 复用的日志输入运行态（句柄 + 追平计数）；`None` = 一次性路径。
    mut log_runtime: Option<&mut LogInputRuntime>,
    // 跨 tick 复用的主机流记录运行态（采集器 + 观测网卡）；`None` = 一次性路径。
    mut flow_runtime: Option<&mut FlowRuntime>,
    // 本轮要不要上送指标（由调用方按授权与周期定；一次性路径按授权定）。
    send_metrics: bool,
    // 本轮要不要上送原文发现快照（由调用方按配置与周期定；一次性路径不发）。
    send_discovery_snapshot: bool,
    // 手动「重采 + 重报」：强制全量重采，并绕过事实摘要的一次节流。
    force_refresh: bool,
    // 强制上报的落地结果（`None` = 常规 tick 不产出）。
    mut forced_fact_report: Option<&mut FactReportAttempt>,
) -> RuntimeResult<(RuntimeHealthSnapshot, Vec<TelemetryWorkState>)> {
    let run_dir = Path::new(&loop_ctx.config.paths.run_dir);
    let state_dir = Path::new(&loop_ctx.config.paths.state_dir);
    let instance_id = instance_id(loop_ctx.config);
    let agent_id = loop_ctx
        .config
        .agent
        .agent_id
        .as_deref()
        .unwrap_or("unknown");
    let key_process_grant = work.key_process_grant();
    // 容器指标也由**面**决定采不采（`ContainerMetrics` 工作单元）：没授权就不去扫容器目标，
    // 也就不会“顺手”把容器序列上送 —— 与关键进程、四个自探域同一条纪律。
    let container_metrics_authorized = work.container_metrics_authorized();
    let (discovery, fact_summary) = refresh_discovery_snapshot(
        state_dir,
        discovery_runtime,
        force_refresh,
        key_process_grant.as_ref(),
        container_metrics_authorized,
    )
    .await;
    let metrics_tick = process_metrics_tick(state_dir).await;
    emit_metrics_tick(&metrics_tick);
    if let Some(previous) = previous_metrics_failures {
        for failure in filter_new_metrics_failures(&metrics_tick.failures, previous) {
            emit_metrics_failure(failure);
        }
        *previous = metrics_failure_signatures(&metrics_tick.failures);
    } else {
        emit_metrics_failures(&metrics_tick.failures);
    }
    let global_seq_path = log_seq_state::path_for(state_dir);
    let mut next_seq = log_seq_state::load_or_default_async(&global_seq_path)
        .await
        .unwrap_or(0);
    let effective = effective_output(loop_ctx.config, uplink.grant());
    // 日志源候选跟着**事实摘要**上送（同一拍、同一份快照，见 `control::log_sources`）：
    // 摘要真发出去了才跟着发，不另造一套节流。
    let mut facts_reported = false;
    // 本轮导出器失败（工作 id 仍会出现在健康汇总里）——
    // 在 enabled 分支里填空；待命/构建失败时保持空。
    let mut exporter_report = ExporterReport::default();
    // 本轮流记录结论（同上：只在 enabled 分支里填）。
    let mut flow_report = flows_support::FlowReport::default();
    let telemetry_tick = match telemetry_sink.get_or_build(&effective, Some(loop_ctx.config)) {
        Ok(sink) => {
            if !effective.enabled {
                // 待命（本机 `enabled = false`，或控制面 grant 明确 `enabled = false`）：
                // 不读源、不写本地采集输出、不发指标/日志帧、不推进 log checkpoint。
                // 关键在**位置**：这一切排在读任何源文件之前，否则待命期会推进 log
                // checkpoint，重新启用后就从新 offset 续读，把待命期间写入的行永久丢掉。
                //
                // 待命期间也把已经持着的源文件句柄放掉：不读源就不该占着 fd ——
                // 一个被轮转走的旧 inode 被句柄钉住时，它的磁盘块也不会归还。
                if let Some(runtime) = log_runtime.as_mut() {
                    runtime.release_for_idle();
                }
                // 流记录同理：关闸期数据面不收，继续 attach 只是白烧 CPU。
                if let Some(runtime) = flow_runtime.as_mut() {
                    runtime.release_for_idle();
                }

                // 但**事实摘要照发** —— 它不是主机内容，而是让平台能推断“这台机器是什么”的
                // 最小元数据（进程列表 / 监听端口 / os / arch）。没有它，新装机器在网关侧一片
                // 空白，连「该派什么活」都定不下来 —— 这正是“新装了什么也干不了”的死锁。
                //
                // 只有 tcp 能承载事实帧：本机 file 输出（未设上送地址）时事实无处可去，
                // 静默跳过 —— 否则会走 `write_fact` 的 `Err` 分支，把正常状态报成故障
                // （旧实现每 5 分钟一行 `fact summary uplink failed` 的毛病，别再引回）。
                if sink.carries_fact_frames() {
                    let outcome = send_fact_summary(
                        &mut *sink,
                        loop_ctx.config,
                        state_dir,
                        &fact_summary,
                        &mut next_seq,
                        &global_seq_path,
                        force_refresh,
                    )
                    .await;
                    facts_reported = matches!(outcome, FactSendOutcome::Reported);
                    record_forced_fact_report(&mut forced_fact_report, outcome);
                }
                TelemetryTick::silent()
            } else {
                // 指标优先：先上送指标帧（与日志共用同一 sink/连接 + 同一个全局 seq），再处理日志。
                //
                // 但只在**授权允许且到了周期**时才发：没有指标工作就没有指标上送，
                // 这是“不做任务工作的 Agent”在数据面上的具体含义。
                if let Some(snapshot) = metrics_tick.snapshot.as_ref()
                    && send_metrics
                {
                    let outcome = write_metrics_uplink_with_work(
                        &mut *sink,
                        agent_id,
                        snapshot,
                        &loop_ctx.config.metrics.labels,
                        &mut next_seq,
                        &global_seq_path,
                        Some(work),
                    )
                    .await;
                    // 失败时把「没送出去的采样条数」如实报出去：只记「中断轮次」无法回答
                    // 「这次到底丢了多少数据」。
                    let dropped = outcome.dropped();
                    let frames = outcome.frames;
                    let delivered = outcome.delivered;
                    match outcome.error {
                        // 成功也记一行：否则“指标到底发没发”只能靠间接迹象去猜，
                        // 而运维问的第一个问题往往是这个（尤其是刚授权完）。
                        None => {
                            self_obs::record_uplink_success();
                            log::info!(
                                "event=MetricsUplinkSent agent_id={agent_id} targets={} frames={} delivered={}",
                                snapshot.total_targets,
                                frames,
                                delivered
                            )
                        }
                        Some(err) => {
                            // 至多一次：本批丢弃，下个周期重采；失败必须可观测。
                            //
                            // 但**一轮中断只计一次**（`record_uplink_failure` 返回是否新的一轮）：
                            // 网关 / 数据面重启时每 15s 重试一次，按批次计数会把一次中断
                            // 放大成十几条，页面「近 1 小时失败 N 次」因此虚高。
                            self_obs::record_uplink_dropped_samples(dropped as u64);
                            if self_obs::record_uplink_failure() {
                                log::warn!(
                                    "wist-agentd metrics uplink failed: {err} (frames={frames} delivered={delivered} dropped={dropped})"
                                )
                            } else {
                                log::debug!(
                                    "wist-agentd metrics uplink still failing: {err} (frames={frames} delivered={delivered} dropped={dropped})"
                                )
                            }
                        }
                    }
                }
                // 事实摘要在**指标之后**发：同样共用这条连接与全局 `seq`，只是帧标记不同。
                if sink.carries_fact_frames() {
                    let outcome = send_fact_summary(
                        &mut *sink,
                        loop_ctx.config,
                        state_dir,
                        &fact_summary,
                        &mut next_seq,
                        &global_seq_path,
                        force_refresh,
                    )
                    .await;
                    facts_reported = matches!(outcome, FactSendOutcome::Reported);
                    record_forced_fact_report(&mut forced_fact_report, outcome);
                }
                if send_discovery_snapshot && sink.carries_discovery_frames() {
                    send_discovery_snapshot_report(
                        &mut *sink,
                        loop_ctx.config,
                        discovery_runtime.latest_snapshot(),
                        &mut next_seq,
                        &global_seq_path,
                    )
                    .await;
                }
                let telemetry_tick = {
                    let mut scratch_runtime = LogInputRuntime::new();
                    let runtime: &mut LogInputRuntime = log_runtime.unwrap_or(&mut scratch_runtime);
                    process_telemetry_inputs(
                        loop_ctx.config,
                        work,
                        &mut *sink,
                        &mut next_seq,
                        runtime,
                    )
                    .await
                };
                // 导出器（`Exporter` 来源）与文件输入平行：到点的跑一条固定命令，输出当记录上送。
                exporter_report = process_exporters(
                    work,
                    state_dir,
                    agent_id,
                    &global_seq_path,
                    &mut *sink,
                    &mut next_seq,
                )
                .await;
                // 主机流记录（`FLOW:` 帧）：常驻 tc/eBPF 观测，与文件输入/导出器平行。
                // 排在最后：它是云流日志的**补充来源**，不该抢主链路这份时间预算。
                // `host_id`/`host_name` 取事实摘要（与 `OBSFACT` 同源），云侧身份不在这里产生。
                if let Some(runtime) = flow_runtime.as_mut() {
                    flow_report = runtime
                        .tick(
                            work,
                            &FlowHostContext {
                                agent_id,
                                host_id: &fact_summary.host_id,
                                host_name: Some(fact_summary.host_name.as_str())
                                    .filter(|name| !name.is_empty()),
                            },
                            &mut *sink,
                            &mut next_seq,
                            state_dir,
                        )
                        .await;
                }
                telemetry_tick
            }
        }
        Err(err) => {
            // 手动重采时要把「输出配置坏掉」写进结果：否则 CLI 只会看到一个笼统的超时/失败。
            if let Some(slot) = forced_fact_report.as_mut() {
                slot.error = Some(format!("构建遥测输出失败：{err}"));
            }
            // 待命时 sink 建不起来（例如本机 `kind` 非法）也只是“没有可发的目标”，静默即可 ——
            // 不能报成故障（待命本就是正常态）。只有启用后才把输出配置错误报出来。
            if effective.enabled {
                invalid_output_tick(work, err.to_string())
            } else {
                TelemetryTick::silent()
            }
        }
    };
    // 本轮采集结果：用「工作视图 + 日志失败面 + 指标失败面 + 导出器失败」全量重算。
    // 放在失败日志之后、状态上报之前 —— 上报读的是这一轮的结论，不隔一拍。
    if let Some(health) = collection_health {
        health.observe(
            work,
            &telemetry_tick,
            &metrics_tick,
            &exporter_report,
            &flow_report,
            effective.enabled,
            &now_rfc3339(),
        );
    }
    // 日志源候选：与事实摘要同拍。失败只进日志 —— 它是一条辅助信息，
    // 不该把发现 tick 变成故障（也不该让 `RuntimeHealthSnapshot` 多出一种失败）。
    if facts_reported {
        match crate::control::log_sources::report_log_sources(
            loop_ctx.config,
            discovery_runtime.latest_snapshot(),
            &instance_id,
        )
        .await
        {
            Ok(0) => {}
            Ok(accepted) => {
                log::info!("event=LogSourcesReported agent_id={agent_id} accepted={accepted}")
            }
            Err(err) => {
                log::warn!("event=LogSourcesReportFailed agent_id={agent_id} detail=\"{err}\"")
            }
        }
    }
    // 出口恢复：上一轮报过出口写失败、这一轮真的发出去了 → 补一行（见 `UplinkHealth`）。
    // 位置在失败行之后：先报错、再报好，读日志时顺序与因果一致。
    if let Some(health) = uplink_health {
        let failed = telemetry_tick
            .failures
            .iter()
            .any(|failure| failure.kind == TelemetryFailureKind::OutputWriteFailed);
        let sent_something = telemetry_tick
            .outcomes
            .iter()
            .any(|outcome| outcome.emitted_directly > 0 || outcome.replayed_spool > 0);
        if let Some(line) = health.note_tick(failed, sent_something) {
            log::info!("{line}");
        }
    }
    if let Some(previous) = previous_telemetry_failures {
        for failure in filter_new_failures(&telemetry_tick.failures, previous) {
            emit_telemetry_failure(failure);
        }
        *previous = failure_signatures(&telemetry_tick.failures);
    } else {
        emit_telemetry_failures(&telemetry_tick.failures);
    }
    // 关闸（`enabled = false`）那一轮的 tick 是**静默**的（零通知）。此时照常做暂停差量是错的：
    // 静默 tick 没有通知，差量会把「上次因 spool 超限暂停」的输入全判成「已恢复」并回报给控制面
    // （reason 还会写成 `spool replay recovered`）—— 那是把「被关闸」误报成「恢复正常」。
    // 所以关闸期两条都不动：不产生通知，也不推进 `previous_telemetry_paused`。
    let current_paused = if effective.enabled {
        paused_input_signatures(&telemetry_tick.notifications)
    } else {
        previous_telemetry_paused
            .as_deref()
            .cloned()
            .unwrap_or_default()
    };
    let tick_changes = if !effective.enabled {
        Vec::new()
    } else if let Some(previous) = previous_telemetry_paused {
        let changes = work_state_changes(previous, &telemetry_tick.notifications, &current_paused);
        for change in &changes {
            emit_work_state_notification(change);
        }
        *previous = current_paused.clone();
        changes
    } else {
        emit_work_state_notifications(&telemetry_tick.notifications);
        Vec::new()
    };
    let telemetry_active = telemetry_tick.is_active();
    let metrics_active = metrics_tick.is_active();

    recover_incomplete_executions_impl_async(state_dir, &instance_id).await?;

    // Step 0: export unified-envelope output alongside existing cache files
    let export_source = ExporterSource::new(agent_id, &instance_id);
    // 指标导出用**内存里这份快照**，不用磁盘上那份：磁盘快照是节流写过的缓存，
    // 拿它导会让 `export/metrics.jsonl` 跟着变旧。
    //
    // 节流那一拍（`snapshot_persisted = false`）干脆不导：导出是**本地调试/离线产物**，
    // 它跟着缓存同频就够（最多滞后 60s，见 `daemon_metrics::RUNTIME_SNAPSHOT_MIN_INTERVAL`），
    // 上送用的是内存快照、不受影响。不这么卡的话，值抖动会把 `metrics.jsonl` 拉回每 3s 一次写盘。
    let metrics_export = metrics_tick
        .snapshot
        .as_ref()
        .filter(|_| metrics_tick.snapshot_persisted);
    exporter::export_all_async(
        state_dir,
        &export_source,
        &loop_ctx.config.metrics.labels,
        metrics_export,
    )
    .await;

    let drained = scheduler::drain_next_async(&scheduler::DrainRequest {
        run_dir: run_dir.to_path_buf(),
        state_dir: state_dir.to_path_buf(),
        exec_bin: loop_ctx.exec_bin.to_path_buf(),
        instance_id,
        cancel_grace_ms: loop_ctx.config.execution.cancel_grace_ms,
        stdout_limit_bytes: loop_ctx.config.execution.default_stdout_limit_bytes,
        stderr_limit_bytes: loop_ctx.config.execution.default_stderr_limit_bytes,
    })
    .await?;

    // 把本地已产出、还没送出去的执行结果发掉。
    //
    // `drain_next_async` 只告诉我们「这一拍有没有跑完一份」，它**不负责上报**：
    // 结果信封已经落在 `state/reporting/`，以磁盘为准发送（daemon 重启 / 网关宕机都能续）。
    crate::control::action_results::send_pending_action_reports(loop_ctx.config, state_dir).await;

    let queue =
        execution_queue::load_or_default_async(&execution_queue::path_for(state_dir)).await?;
    let running_count = count_running_entries_async(state_dir).await?;
    let reporting_count = count_reporting_entries_async(state_dir).await?;
    let metrics = metrics_tick.health_snapshot();
    let health = RuntimeHealthSnapshot {
        state: if telemetry_active
            || metrics_active
            || drained
            || running_count > 0
            || reporting_count > 0
            || !queue.items.is_empty()
        {
            DaemonWorkState::Active
        } else {
            DaemonWorkState::Idle
        },
        queue_depth: queue.items.len(),
        running_count,
        reporting_count,
        paused_inputs: current_paused.into_iter().collect(),
        discovery: discovery.snapshot,
        metrics,
        updated_at: now_rfc3339(),
    };

    // `agent_runtime.json` 只在缺失时补一份（见 [`agent_runtime::ensure_exists_async`]）。
    //
    // 原来每拍都把 `updated_at` 刷成当前时间再整份重写（tmp + fsync + rename，每 3s 一次），
    // 但 `updated_at` 没有任何读者：控制面拿的是 `AgentStatusReport`，`diagnose` 用的是
    // `agent_id` / 凭据 / `mode`，而 `mode` 只在 enroll / upgrade 时由那两处自己写盘。
    // 于是这个字段按「内容最后真变化的时间」解释，与 `metrics_runtime_snapshot.generated_at`
    // 同一约定：内容不变就不碰文件。
    agent_runtime::ensure_exists_async(&agent_runtime::path_for(state_dir), &health.updated_at)
        .await?;

    Ok((health, tick_changes))
}

#[derive(::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Reporting", module = "Reporting.Pipeline")]
struct DiscoveryHealth {
    snapshot: DiscoveryHealthSnapshot,
}

/// 若到了拉取间隔，拉取并应用发现方向策略表。
///
/// 为什么放在主循环而不是 `refresh_discovery_snapshot`：后者一次性路径（`run_once`）也会走，
/// 而一次性路径是 `refresh_all`（全量、**忽略周期**），策略表对它没有意义 —— 在那儿拉
/// 等于白付一次网络往返（最坏 `DISCOVERY_POLICY_FETCH_TIMEOUT`）。常驻循环才有「下一 tick」，
/// 策略也才有落点。计时状态随 `DiscoveryRuntime` 跨 tick（见该字段的注释）。
///
/// `force = true`（手动重采）时**忽略**最小间隔：新加进目录的 `path_exists:` 路径只有随策略表
/// 下发后才会被探测，等 5 分钟正是手动触发要绕开的那一段。
/// 拉一次 L3 搜索范围（知识库 ∩ 网关 roots 的交集）。
///
/// 失败什么都不改（沿用落盘那份）：搜索范围是“允许去哪儿找”，不是数据 ——
/// 断网期间清空会让本已定位到的日志突然消失，而它并没有变。与发现策略表同一姿态。
/// 把一份策略映射成 `exporters` 要的两样东西（**纯函数**，便于单测）。
///
/// 空目录列表 → `None`（用内置表）：下发了一份“没有目录”的表不能让解析退化成不搜任何目录。
fn policy_to_apply(
    policy: Option<&crate::control::exporter_policy::ExporterPolicy>,
) -> (
    Option<Vec<String>>,
    Vec<crate::telemetry::exporters::LimitOverride>,
) {
    let Some(policy) = policy else {
        return (None, Vec::new());
    };
    let dirs = (!policy.bin_dirs.is_empty()).then(|| policy.bin_dirs.clone());
    let overrides = policy
        .exporters
        .iter()
        .map(|row| (row.id.clone(), row.period_secs, row.timeout_secs))
        .collect();
    (dirs, overrides)
}

/// 把一份策略应用到导出器解析上（`None` = 用内置表）。
fn apply_exporter_policy(policy: Option<&crate::control::exporter_policy::ExporterPolicy>) {
    let (dirs, overrides) = policy_to_apply(policy);
    crate::telemetry::exporters::apply_policy(dirs, overrides);
}

/// 拉一次导出器运行参数（知识库 `exporters.toml` 经网关校验后下发）。
///
/// 失败什么都不改（沿用落盘那份 / 内置表）：环境参数不是权限，断网期间清空只会让
/// 已能采的面突然报“工具缺失”。
async fn refresh_exporter_policy(
    config: &AgentConfig,
    last_fetch: &mut Option<Instant>,
    force: bool,
) {
    let now = Instant::now();
    if !force
        && let Some(at) = *last_fetch
        && at.elapsed() < DISCOVERY_POLICY_FETCH_MIN_INTERVAL
    {
        return;
    }
    *last_fetch = Some(now);
    let state_dir = std::path::Path::new(&config.paths.state_dir);
    if let Some(policy) = crate::control::exporter_policy::refresh(config, state_dir).await {
        apply_exporter_policy(Some(&policy));
    }
}

/// 拉一次 agent 面向知识库模式表（`/api/v1/agent/knowledge-tables:poll`，一次三张表）。
///
/// 失败什么都不改（沿用落盘那份 / 内置最小集）：筛选口径不是权限，断网期间清空只会让
/// 已能识别的软件突然变「无名」。
async fn refresh_pattern_tables(
    config: &AgentConfig,
    last_fetch: &mut Option<Instant>,
    force: bool,
) {
    let now = Instant::now();
    if !force
        && let Some(at) = *last_fetch
        && at.elapsed() < DISCOVERY_POLICY_FETCH_MIN_INTERVAL
    {
        return;
    }
    *last_fetch = Some(now);
    let state_dir = std::path::Path::new(&config.paths.state_dir);
    for (spec, table) in crate::control::pattern_table::refresh_all(config, state_dir).await {
        crate::control::pattern_table::apply(spec, Some(&table));
    }
}

async fn refresh_source_search_policy(
    config: &AgentConfig,
    last_fetch: &mut Option<Instant>,
    force: bool,
) {
    let now = Instant::now();
    if !force
        && let Some(at) = *last_fetch
        && at.elapsed() < DISCOVERY_POLICY_FETCH_MIN_INTERVAL
    {
        return;
    }
    *last_fetch = Some(now);
    // 成功时 `refresh` 自己落盘并打一行 `SourceSearchPolicyApplied`；失败只留日志。
    let state_dir = std::path::Path::new(&config.paths.state_dir);
    let _ = crate::control::source_search_policy::refresh(config, state_dir).await;
}

/// 信任锚的拉取间隔：锚只在登记 / 轮换时变，按独立的长间隔拉即可。
const ATTESTATION_KEYS_REFRESH_INTERVAL: Duration = Duration::from_secs(300);

/// 拉一次审批人签发公钥（信任锚）并落到本机目录。
///
/// 失败什么都不改（沿用本地已有的锚）：旧网关 404 / 断网 / 坏响应都不该把「本机能验的计划」
/// 变成验不了。首次启动即拉一次（`last_fetch = None`）。
async fn refresh_attestation_keys(
    config: &AgentConfig,
    keys_dir: &Path,
    last_fetch: &mut Option<Instant>,
    force: bool,
) {
    let now = Instant::now();
    if !force
        && let Some(at) = *last_fetch
        && at.elapsed() < ATTESTATION_KEYS_REFRESH_INTERVAL
    {
        return;
    }
    *last_fetch = Some(now);
    let _ = crate::control::attestation_keys::refresh(config, keys_dir).await;
}

/// 拉取并应用选择类 label（`env` / `cluster` / `app` / …）。
///
/// 值只在**运行时快照**里生效：`config.metrics.labels` 是采集与上送唯一读取点，
/// 而配置文件（`agentd.toml`）一个字节都不动 —— `[metrics.labels]` 已废弃，不再生效。
///
/// 返回 `None` = 这一拍没到间隔（被节流），不是失败。
async fn refresh_metrics_labels(
    config: &mut AgentConfig,
    cached: &mut CachedMetricsLabels,
    last_fetch: &mut Option<Instant>,
) -> Option<SourceRefresh> {
    let now = Instant::now();
    if let Some(at) = *last_fetch
        && at.elapsed() < METRICS_LABELS_FETCH_INTERVAL
    {
        return None;
    }
    // 先记「尝试」再发：失败也要被节流，否则网关宕机时会每 tick（3s）重试并刷日志。
    *last_fetch = Some(now);
    let state_dir = PathBuf::from(&config.paths.state_dir);
    let outcome = labels_runtime::refresh(config, &state_dir, cached).await;
    match &outcome {
        RefreshOutcome::Updated => {
            // `refresh` 自己落盘；把内存这份也对齐（下次比较的基线）。
            *cached = labels_runtime::load(&state_dir);
            labels_runtime::apply(config, cached);
        }
        RefreshOutcome::Unchanged => {}
        RefreshOutcome::Failed(detail) => {
            // 沿用上一份：清空会让这台机器的指标序列在时间轴上凭空断成两段。
            log::warn!("event=MetricsLabelsFetchFailed detail=\"{detail}\"（沿用上一份）");
        }
    }
    Some(SourceRefresh::from(&outcome))
}

async fn refresh_discovery_policy(
    config: &AgentConfig,
    runtime: &mut DiscoveryRuntime,
    force: bool,
) -> Option<SourceRefresh> {
    let now = Instant::now();
    if !force && !runtime.policy_fetch_due(now, DISCOVERY_POLICY_FETCH_MIN_INTERVAL) {
        return None;
    }
    // 先记「尝试」再发：失败也要被最小间隔节流，否则网关宕机时会每 tick（3s）重试。
    // 与事实摘要同一取舍（记尝试，不记成功）。
    runtime.record_policy_fetch_attempt(now);
    // 拿到就应用；没拿到（未入网 / 网关联 503 / 出错）则**保留上次应用的表**，什么都不改 ——
    // 失败清空已应用表会让 agent 从「有策略」倒退成「无策略」，与「失败不致命」相悖。
    let Some(set) = fetch_discovery_policies(config).await else {
        return Some(SourceRefresh::Failed);
    };
    {
        let policy_version = set.policy_version;
        let aspects = set.policies.len();
        // 版本没变就不吭声：策略是慢变量，每 5 分钟都会重新拉到同一版，
        // 每次都打日志就是每 5 分钟一行噪声。
        let changed = runtime.apply_discovery_policy(set);
        if changed {
            // 夹取/弃用过的周期一并带出来：这不是错误，但静默夹取会把
            // 「网关发布了一份坏表」伪装成一切正常。
            let adjustments = runtime.policy_adjustments_summary();
            let adjustments = if adjustments.is_empty() {
                String::new()
            } else {
                format!(" adjustments=[{adjustments}]")
            };
            log::info!(
                "event=DiscoveryPolicyApplied policy_version={policy_version} aspects={aspects}{adjustments}"
            );
        }
        Some(if changed {
            SourceRefresh::Updated
        } else {
            SourceRefresh::Unchanged
        })
    }
}

/// 拉取并应用数据面上送启用（启动首轮即拉，之后按最小间隔节流）。
///
/// 用与工作授权相同的 30s 节流：它同样是一个**期望状态**（派活 / 撤回都期望尽快生效），
/// 但也不该把网关当心跳打。先记「尝试」再发，失败保留上次已应用的 grant。
async fn refresh_uplink_grant(
    config: &AgentConfig,
    runtime: &mut AppliedUplink,
    last_fetch: &mut Option<Instant>,
) -> Option<SourceRefresh> {
    let now = Instant::now();
    if let Some(at) = *last_fetch
        && at.elapsed() < Duration::from_millis(WORK_FETCH_MIN_INTERVAL_MS as u64)
    {
        return None;
    }
    // 先记“尝试”再发：失败也要被节流，否则网关宕机时会每 tick（3s）重试。
    *last_fetch = Some(now);
    // 拿不到（未入网 / 旧网关 404 / 网络失败）就**保留上次已应用的 grant**：
    // 与工作授权同一取舍 —— 失败清空会把一次网络抖动放大成采集中断。
    // 「该不该打日志」交给 `observe`：预期内（未入网 / 404）静默，异常按签名去重。
    // 「这次拉取有没有改变什么」用生效状态的指纹判断：`observe` 只在**需要人看**的时候
    // 返回一行日志（失败 / 被拒 / 应用了新 grant），不能拿它当“变没变”的判据。
    let before = runtime.effective_fingerprint();
    let line = runtime.observe(fetch_uplink_grant(config).await);
    let changed = before != runtime.effective_fingerprint();
    if let Some(line) = line {
        log::warn!("{line}");
    }
    Some(if changed {
        SourceRefresh::Updated
    } else {
        SourceRefresh::Unchanged
    })
}

/// 拉取并应用原文快照上送设置（启动首轮即拉，之后按与工作授权相同的 30s 节流）。
///
/// 请求里带上**当前实际生效**的值：网关据此在管理面显示「配置 vs 生效」的分叉
/// （典型现场：页面配了 1 小时，机器实际还在 300s)。
///
/// 与 uplink 同一取舍：先记「尝试」再发（失败也节流），失败**保留**已应用的设置；
/// 而「网关没有设置 / 旧网关 404」由 `observe` 负责清掉已应用的设置并回落本机配置。
async fn refresh_discovery_snapshot_policy(
    config: &AgentConfig,
    runtime: &mut AppliedSnapshotPolicy,
    last_fetch: &mut Option<Instant>,
) {
    let now = Instant::now();
    if let Some(at) = *last_fetch
        && at.elapsed() < Duration::from_millis(WORK_FETCH_MIN_INTERVAL_MS as u64)
    {
        return;
    }
    *last_fetch = Some(now);
    let applied = effective_policy(config, runtime.grant()).applied();
    match runtime.observe(fetch_discovery_snapshot(config, Some(applied)).await) {
        Some(SnapshotEvent::Applied(line)) => log::info!("{line}"),
        Some(SnapshotEvent::Failed(line)) => log::warn!("{line}"),
        None => {}
    }
}

/// 拉取并应用工作授权（启动首轮即拉，之后按最小间隔节流）。
///
/// 与发现策略表的差别：这里**会**回报确认。确认只对“真正应用了的工作”发（见
/// `AppliedWorkGrant::apply`），回报成功才记下版本 —— 否则下一轮会重复回报。
async fn refresh_work_grant(
    loop_ctx: &DaemonLoop<'_>,
    runtime: &mut AppliedWorkGrant,
    last_fetch: &mut Option<Instant>,
    record_path: &Path,
) -> Option<SourceRefresh> {
    let config = loop_ctx.config;
    let now = Instant::now();
    if let Some(at) = *last_fetch
        && at.elapsed() < Duration::from_millis(WORK_FETCH_MIN_INTERVAL_MS as u64)
    {
        return None;
    }
    // 先记“尝试”再发：失败也要被节流，否则网关宕机时会每 tick（3s）重试。
    *last_fetch = Some(now);
    let Some(grant) = fetch_work_grant(config, runtime.sequence()).await else {
        // 拿不到就**保留上次应用的工作**：与策略表同理，失败清空会让 agent 从
        // 「有活干」倒退成「什么都没授权」—— 那是把网络抖动放大成采集中断。
        return Some(SourceRefresh::Failed);
    };
    let outcome = runtime.apply(&grant);
    let changed = outcome.changed;
    if outcome.changed {
        log::info!(
            "event=WorkGrantApplied sequence={} {}",
            runtime.sequence(),
            runtime.summary()
        );
    }
    for (work_id, detail) in &outcome.broken {
        // 参数读不懂就不确认：网关那边“期望版本一直没被确认”正是这条坏参数真被看见的形态。
        log::warn!("event=WorkSpecUnparsable work_id={work_id} detail={detail}");
    }
    for unit in &outcome.unsupported {
        log::warn!(
            "event=WorkUnitUnsupported work_id={} unit_id={} detail={}",
            unit.work_id,
            unit.unit_id,
            unit.detail
        );
    }
    for work_id in &outcome.stopped {
        log::info!("event=WorkStopped work_id={work_id}");
    }
    for work_id in &outcome.started {
        log::info!("event=WorkStarted work_id={work_id}");
    }
    for work_id in &outcome.unexecutable_one_shot {
        // 收到了但不执行：说清楚，否则网关页面上只剩一个无法解释的“派了没确认”。
        log::warn!(
            "event=OneShotWorkNotExecuted work_id={work_id} detail=\"agentd 尚未实现这个动作的执行\""
        );
    }
    // 能做的动作：交给升级器（分离进程），并把它的进度/结果同步回本机视图。
    let mut dispatched_anything = false;
    for work in &outcome.one_shot_to_dispatch {
        if runtime.has_upgrade_in_flight() {
            // 互斥：升级会换掉 agentd 自己，同时跑两件只会两败俱伤。
            log::warn!(
                "event=UpgradeBusy work_id={} detail=\"已有一件升级在进行，本轮不派\"",
                work.work_id
            );
            continue;
        }
        match dispatch_upgrade(loop_ctx, work) {
            Ok(handle) => {
                runtime.mark_one_shot_execution(&work.work_id, "dispatched");
                log::info!(
                    "event=UpgradeDispatched work_id={} handle={handle}",
                    work.work_id
                );
                // 确认只对“真派出去的活”发：起不了进程就不确认，网关页面上「一直没确认」
                // 正是这种情况该有的样子（与常驻工作“参数读不懂就不确认”同一取舍）。
                if ack_work(config, &work.work_id, 0).await {
                    dispatched_anything = true;
                } else {
                    log::warn!(
                        "event=WorkAckFailed work_id={} plan_version=0",
                        work.work_id
                    );
                }
            }
            Err(err) => {
                // 起不了进程 = 这次活**做不成**：报结果说清楚。确认依旧不发（我们并没有真的在
                // 执行它），但「没成」必须到网关 —— 否则页面上只剩一个无法解释的「派了没确认」，
                // 运维要等到期判定才能知道它没做成，而原因（参数坏了 / 升级器不在）完全看不到。
                runtime.mark_one_shot_execution(&work.work_id, "rejected");
                let detail = format!("agentd 未能启动升级器：{err}");
                if !report_work_result(config, &work.work_id, "failed", &detail).await {
                    log::warn!(
                        "event=WorkResultReportFailed work_id={} status=failed",
                        work.work_id
                    );
                }
                log::error!(
                    "event=UpgradeDispatchFailed work_id={} detail={err}",
                    work.work_id
                );
            }
        }
    }
    let progressed =
        reconcile_upgrade_record(config, runtime, Path::new(&loop_ctx.config.paths.state_dir))
            .await;
    let mut acked_anything = false;
    for (work_id, plan_version) in outcome.to_ack {
        if ack_work(config, &work_id, plan_version).await {
            runtime.mark_acked(&work_id, plan_version);
            acked_anything = true;
        } else {
            log::warn!("event=WorkAckFailed work_id={work_id} plan_version={plan_version}");
        }
    }
    // 有变化（含“确认了某个版本”）才落盘：这份视图是给人看的，不必每 30s 重写一遍。
    // 写失败只记一行日志：一份工作视图不该影响采集本身。
    if (outcome.changed || acked_anything || dispatched_anything || progressed)
        && let Some(record) = runtime.device_view(&now_rfc3339())
        && let Err(err) = work::store_async(record_path, &record).await
    {
        log::error!(
            "wist-agentd work view state: failed to write {}: {err}",
            record_path.display()
        );
    }
    Some(if changed {
        SourceRefresh::Updated
    } else {
        SourceRefresh::Unchanged
    })
}

/// 把一件升级的**工作参数**（`entry.spec`）加上本机现状凑成一次升级请求。
///
/// 单独抽成纯函数，是为了给「`spec` → 请求」这一跳一个**可直接单测**的缝：它是派发链上
/// 唯一一处「把网关的话翻译成本机动作」的地方（取哪个包、目标版本是哪一版、允不允许降级），
/// 翻译错了的表现是「派了一件错的活」，靠集成测试兜太贵、覆盖太窄。
///
/// `agentd_bin` 由调用方注入（真机上是 `current_exe`），当前版本取编译期写死的
/// `CARGO_PKG_VERSION`：要换的是**正在跑的这一份**，不是从文件名猜的。
fn upgrade_request_for(
    agentd_bin: PathBuf,
    entry: &wist_contracts::work::OneShotWork,
) -> Result<crate::upgrade::UpgradeRequest, String> {
    // 参数读不懂就返回 Err（调用方据此不派、也不确认）：网关那边「期望一直没被确认」
    // 正是坏参数真被看见的形态。
    let spec = crate::upgrade::parse_spec(&entry.spec).map_err(|err| err.to_string())?;
    Ok(crate::upgrade::UpgradeRequest {
        work_id: entry.work_id.clone(),
        target_version: spec.target_version,
        current_version: env!("CARGO_PKG_VERSION").to_string(),
        agentd_bin,
        package_url: spec.package_url,
        package_sha256: spec.package_sha256,
        allow_downgrade: spec.allow_downgrade,
    })
}

/// 把一件升级交给升级器执行（分离进程），返回其句柄（systemd 瞬态 unit 名，或 pid）。
///
/// 参数全部从工作参数里取，**不做任何默认**：取哪个包必须写在 `spec` 里 ——
/// 让「升级」这件事只有一个证据来源（网关派下来的那份），而不是 agent 自己的猜测。
/// 目标版本例外：它可以不写（那就以**包内 agentd 自报的版本**为准）。
fn dispatch_upgrade(
    loop_ctx: &DaemonLoop<'_>,
    entry: &wist_contracts::work::OneShotWork,
) -> Result<String, String> {
    let agentd_bin =
        std::env::current_exe().map_err(|err| format!("resolve current exe: {err}"))?;
    let request = upgrade_request_for(agentd_bin, entry)?;
    let target_label = request
        .target_version
        .clone()
        .unwrap_or_else(|| "(由包内自报)".to_string());
    let launch = crate::upgrade::build_launch(loop_ctx.upgrader_bin, loop_ctx.config_dir, &request);
    let log_path = Path::new(&loop_ctx.config.paths.log_dir).join("wist-upgrader.log");
    log::info!(
        "event=UpgradeLaunching work_id={} target={} program={} log={}",
        entry.work_id,
        target_label,
        launch.program.display(),
        log_path.display()
    );
    // 瞬态 unit 不继承 agentd 的进程环境，把同一份长期环境变量文件交给它。
    let env_file = loop_ctx.config_dir.join(crate::service::ENV_FILE_NAME);
    crate::upgrade::spawn_upgrader(&launch, &log_path, &entry.work_id, &env_file)
}

/// 从升级器落盘的记录里同步进度/结果，返回「本机视图是否因此变了」。
///
/// 为什么以它为唯一来源：升级器是**跨过 agentd 重启**的那个进程，而 agentd 重启后没有任何
/// 内存记忆（`one_shot_execution` 就是从 `state/work.json` 恢复的）。所以「这件活做到哪一步了」
/// 只能读它落盘的那份记录 —— 拿网关侧的状态当进度会差一个网络往返，而且恰好在这条链上失真。
async fn reconcile_upgrade_record(
    config: &AgentConfig,
    runtime: &mut AppliedWorkGrant,
    state_dir: &Path,
) -> bool {
    let path = state_dir.join(crate::upgrade::UPGRADE_RECORD_FILE);
    let Ok(record) = wist_shared::fs::read_json::<crate::upgrade::UpgradeRecord>(&path) else {
        return false;
    };
    let Some(current) = runtime.one_shot_execution(&record.work_id) else {
        // 本机没有这件活的执行状态：不认它（比如升级器留下了一份不属于本机工作视图的记录）。
        // 不动本机视图，也不报一行无主的日志。
        return false;
    };
    // 升级器是**分离进程**，agentd 有调度权、没有生命周期权。记录停在 `running` 而心跳已经旧了，
    // 说明那个进程没了（被 kill / 崩溃 / 卡死）—— 这件事不会自己往前走。
    // 不在这里结掉，它就会永久占着「有升级在飞」那把互斥锁：之后再派升级都不做。
    let dead = record.status == "running"
        && !crate::upgrade::heartbeat_is_fresh(state_dir, std::time::SystemTime::now());
    // 本机视图记的档位（与报给控制面的取值可能不同：回滚本地记 `rolled_back`，报出去是 `failed`）。
    let local_status = if dead {
        "failed"
    } else {
        record.status.as_str()
    };
    if current == local_status {
        return false;
    }
    log::info!(
        "event=UpgradeProgress work_id={} step={} status={} detail=\"{}\"",
        record.work_id,
        record.step,
        record.status,
        record.detail
    );
    let mapped = if dead {
        // 要报成 failed；说明里必须写清“是被判死的”，否则页面上只是一个无法解释的失败。
        log::warn!(
            "event=UpgradeDeclaredDead work_id={} step={}",
            record.work_id,
            record.step
        );
        Some((
            "failed",
            format!(
                "升级器 {}s 没有心跳，判定已死（步骤 {}）；机器可能停在中间态",
                crate::upgrade::UPGRADER_DEAD_AFTER.as_secs(),
                record.step
            ),
        ))
    } else {
        work_result_of(&record)
    };
    let Some((status, detail)) = mapped else {
        // 升级器写了本机视图认得、控制面却不认的状态：不动视图也不报，
        // 免得编一个网关会拒的取值，把“状态闭集不一致”变成一个无限重试。
        log::warn!(
            "event=UpgradeResultUnmappable work_id={} status={}",
            record.work_id,
            record.status
        );
        return false;
    };
    // 先报控制面、再推进本机视图：报不出去就**不推进**，下一 tick 读到同一份记录会重试。
    // 反过来（先推进）会让一次网络抖动把“升级做完了”永久留在机器上，而控制面永远停在“已接受”。
    if !report_work_result(config, &record.work_id, status, &detail).await {
        log::warn!(
            "event=WorkResultReportFailed work_id={} status={status}",
            record.work_id
        );
        return false;
    }
    runtime.mark_one_shot_execution(&record.work_id, local_status);
    true
}

/// 把升级记录折算成**控制面认得的**工作状态与说明。
///
/// 关键映射是回滚：升级器把 “换件后又退回去” 记为 `rolled_back`，但网关的一次性工作状态闭集里
/// 没有这个取值（那是**授权**状态，agent 无权新增）。回滚 = 这次升级没成、机器已回到原样，
/// 在控制面上它就是 `failed`；但说明必须写清 “已回滚到哪一版”—— 否则页面上只剩一个无法解释的失败。
fn work_result_of(record: &crate::upgrade::UpgradeRecord) -> Option<(&'static str, String)> {
    match record.status.as_str() {
        "running" => Some(("running", format!("正在 {}", record.step))),
        // 成功也要带一句「从哪一版升到哪一版」：`target_version` 现在可以不写（由包里自报决定），
        // 这个值只有升级器知道 —— 不报回去，页面上就看不到到底升到了哪一版。
        "succeeded" => Some((
            "succeeded",
            format!("{} -> {}", record.from_version, record.to_version),
        )),
        "failed" => Some(("failed", record.detail.clone())),
        "rolled_back" => Some((
            "failed",
            format!("已回滚到 {}：{}", record.from_version, record.detail),
        )),
        _ => None,
    }
}

/// 策展候选文件（进程 / 容器）本拍该做什么。
///
/// 纯函数（不碰磁盘），因为这是**最容易悄悄错的一层**：候选文件是指标 tick 的唯一依据，
/// 只在发现拍清理会让“撤授权”最长 300s 不生效，只在文件缺失时重建又会让重启后最长 300s 没指标。
/// 两个方向都必须有钉子。两个域（关键进程 / 容器）共用同一套规则。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PlannerCandidatesAction {
    /// 不动：没授权且本来就没文件，或授权了且文件与发现快照都还有效。
    Keep,
    /// 删掉：撤授权后必须**立即**停采（不能等到下一次探测）。
    Remove,
    /// 重建：授权了但文件不在（重启 / 上次被清），或发现快照则刚刷新过。
    Rebuild,
}

fn planner_candidates_action(
    authorized: bool,
    discovery_changed: bool,
    file_exists: bool,
) -> PlannerCandidatesAction {
    // 没授权：留着就是继续采。删一次（文件不在时 `remove_file` 只剩 NotFound）。
    if !authorized {
        return if file_exists {
            PlannerCandidatesAction::Remove
        } else {
            PlannerCandidatesAction::Keep
        };
    }
    // 授权了：快照变了重建；文件不在也重建（否则重启后一段空窗）。
    if discovery_changed || !file_exists {
        PlannerCandidatesAction::Rebuild
    } else {
        PlannerCandidatesAction::Keep
    }
}

/// 从发现刷新结果里挑出「看见了容器运行时，但读不了」那一条，折成管理面文案。
///
/// 为什么不原样转发 `detail`：管理面的读者是运维，`detail` 可能是
/// 「Permission denied」这类底层描述。带上 `location` 才能告诉他们该看哪里
/// （补权限 / 换 socket / 装运行时）。本机说不出原因（无运行时、真的没容器）时
/// 返回 `None` —— 那一路是空集，不该报警。
fn container_scan_error_from(unobserved: &[crate::discovery::UnobservedSource]) -> Option<String> {
    unobserved
        .iter()
        .find(|item| item.subject == crate::discovery::container::UNOBSERVED_SUBJECT)
        .map(|item| format!("容器运行时看不见（{}）：{}", item.location, item.detail))
}

/// `force = true`（手动「重采」）时走**全量刷新**并落盘：各探针的周期在这里不参与调度。
/// 全量刷新会保留失败项的上次成功输出（见 `DiscoveryRuntime::refresh_inner`），
/// 所以紧接着的重报不会把「没采到」写成「采到了空的」。
async fn refresh_discovery_snapshot(
    state_dir: &Path,
    runtime: &mut DiscoveryRuntime,
    force: bool,
    // 关键进程指标的授权（`None` = 没授权）：要采哪些进程只在**发现拍**才算，
    // 因为 `cmdline` 要读 `/proc`，不能放到 3s 的指标 tick 上。
    key_process: Option<&crate::control::work::KeyProcessGrant>,
    // 容器指标是否被授权（`ContainerMetrics` 单元）。没授权就不写容器候选，
    // 否则一台从没授过这个面的机器会“顺手”上送容器序列。
    containers_authorized: bool,
) -> (DiscoveryHealth, fact_summary::FactSummaryDraft) {
    // 已经在内存里有快照就不必再读一遍磁盘（那是 1 MB JSON + 解析）：只有首拍（含重启）才恢复。
    // 这里只要一个“有没有”，不要 clone 快照 —— 那叉会变成每拍 1 MB 的内存抖动。
    let mut cache_load_failure = None;
    if runtime.snapshot().is_none() {
        let (_, failure) = runtime.load_from_state_dir_async(state_dir).await;
        cache_load_failure = failure;
    }
    let cached_snapshot_loaded = runtime.snapshot().is_some();
    let (cached_meta, meta_load_failure) = runtime.load_meta_from_state_dir_async(state_dir).await;
    // 按各探针的 `refresh_interval()` 调度：只刷到期的，未到期的沿用上次输出。
    // 这是“基础观测频率”真的生效的地方 —— 在此之前各探针声明的周期是死代码，
    // 运行时每 tick（3s）把所有探针全刷一遍（含 906 个进程的枚举）。
    let mut result = if force {
        runtime.refresh_and_store_async(state_dir).await
    } else {
        runtime
            .refresh_due_and_store_async(state_dir, Instant::now())
            .await
    };
    // 进程 / 容器候选的生命周期**独立于发现刷新**（否则撤授权不生效）：
    //   * 没授权 → **每拍**清掉。候选文件是指标 tick 的唯一依据，若只在发现拍清理，
    //     撤授权后还会继续采到下一次探测（最长 300s）—— 违反「撤授权 / 暂停 = 立即停采」；
    //   * 有授权但文件不在（重启、上次停采被清）→ 立刻重建，否则最坏 300s 没有指标。
    //
    // 注意：只删文件还不够 —— `metrics_target_view.json` 里还列着那批目标，指标 tick
    // 读的是视图。所以“候选变了”必须同一拍把视图也重建掉。
    let process_candidates_path = planner_candidates::process_metrics_path_for(state_dir);
    let process_candidates_changed = match planner_candidates_action(
        key_process.is_some(),
        result.changed,
        process_candidates_path.exists(),
    ) {
        PlannerCandidatesAction::Keep => false,
        PlannerCandidatesAction::Remove => {
            let _ = tokio::fs::remove_file(&process_candidates_path).await;
            // 视图里还列着那批进程目标，必须同拍重建（否则删了文件也照旧采）。
            true
        }
        PlannerCandidatesAction::Rebuild => true,
    };
    // 容器候选同一套规则：没授权就不该有“顺手采到的容器指标”。
    let container_candidates_path = planner_candidates::container_metrics_path_for(state_dir);
    let container_candidates_changed = match planner_candidates_action(
        containers_authorized,
        result.changed,
        container_candidates_path.exists(),
    ) {
        PlannerCandidatesAction::Keep => false,
        PlannerCandidatesAction::Remove => {
            let _ = tokio::fs::remove_file(&container_candidates_path).await;
            true
        }
        PlannerCandidatesAction::Rebuild => true,
    };

    // 没有探针跑过、且进程候选没变的那一拍：planner 候选与指标目标视图都是快照的纯函数，
    // 不可能变 —— 不再重算、不再重写（之前这里是 1.5 MB/3s）。
    // 关键进程的“为什么没目标”要随视图传给指标 tick（采集记账在那里）。
    let mut process_selection_error: Option<String> = None;
    if result.changed || process_candidates_changed || container_candidates_changed {
        let candidates = planner_bridge::build_collection_candidates(&result.persisted_snapshot);
        let host_candidates: Vec<_> = candidates
            .iter()
            .filter(|candidate| candidate.collection_kind == "host_metrics")
            .cloned()
            .collect();
        // 关键进程指标：**只看授权**。按签名从发现快照里选代表进程。
        let process_candidates: Vec<_> = match key_process {
            Some(grant) => {
                let selection = key_process::select_key_process_candidates(
                    &result.persisted_snapshot,
                    &grant.signatures,
                    &key_process::cmdline_text,
                    key_process::KEY_PROCESS_TARGET_LIMIT,
                );
                match selection.reason.as_deref() {
                    // 「授权了但一个都没命中」必须看得见：现场最常见的困惑就是
                    // “授权了、没数据”，日志要能区分没装 / 签名配错。
                    Some(reason) => {
                        log::warn!("event=KeyProcessNoMatch detail={reason}");
                        process_selection_error = Some(reason.to_string());
                    }
                    None if selection.dropped > 0 => log::warn!(
                        "event=KeyProcessDropped groups={} dropped={} limit={}",
                        selection.groups,
                        selection.dropped,
                        key_process::KEY_PROCESS_TARGET_LIMIT
                    ),
                    None => {}
                }
                selection.candidates
            }
            None => Vec::new(),
        };
        // 容器指标：**只看授权**（`ContainerMetrics` 单元）。没授权就不产出候选，
        // 与关键进程同一条纪律（默认不做）。
        let container_candidates: Vec<_> = if containers_authorized {
            candidates
                .iter()
                .filter(|candidate| candidate.collection_kind == "container_metrics")
                .cloned()
                .collect()
        } else {
            Vec::new()
        };
        // 「看见了容器运行时，但读不了」：同一形状的第二条链路（见 `process_selection_error`）。
        // 本机说不出原因 = 本来就没容器（空集），那时不写（`None`）。
        let container_scan_error = container_scan_error_from(&result.unobserved);
        let planner_store_result: io::Result<()> = async {
            planner_candidates::store_async(
                &planner_candidates::host_metrics_path_for(state_dir),
                &host_candidates,
            )
            .await?;
            if key_process.is_some() {
                planner_candidates::store_async(&process_candidates_path, &process_candidates)
                    .await?;
            }
            if containers_authorized {
                planner_candidates::store_async(
                    &planner_candidates::container_metrics_path_for(state_dir),
                    &container_candidates,
                )
                .await?;
            }
            Ok(())
        }
        .await;
        if let Err(err) = planner_store_result {
            result.last_error = Some(format!("planner candidate store failed: {err}"));
            result.store_failure = Some(crate::discovery::runtime::DiscoveryStoreFailure {
                phase: "planner_store",
                detail: format!("planner candidate store failed: {err}"),
            });
        } else {
            let target_view_result: io::Result<()> = async {
                let mut view = target_view::build_metrics_target_view_async(
                    state_dir,
                    &result.persisted_snapshot.generated_at,
                )
                .await?;
                // 把“为什么没有进程目标”带下去（授权了但一条签名都没命中）。
                // 采集记账在指标 tick，它只看这个文件能拿到结论。
                view.process_selection_error = process_selection_error.clone();
                // 容器域同理：零目标 + 本机说得出原因 = 「该采而采不了」。
                view.container_scan_error = container_scan_error.clone();
                target_view::store_async(&target_view::path_for(state_dir), &view).await
            }
            .await;
            if let Err(err) = target_view_result {
                result.last_error = Some(format!("metrics target view store failed: {err}"));
                result.store_failure = Some(crate::discovery::runtime::DiscoveryStoreFailure {
                    phase: "metrics_target_view_store",
                    detail: format!("metrics target view store failed: {err}"),
                });
            }
        }
    }
    let probes = build_probe_health(
        &result,
        cache_load_failure.as_ref(),
        meta_load_failure.as_ref(),
    );
    emit_discovery_refresh(&result, &probes);

    // 事实摘要**在这里压缩，不在这里上送**：摘要要从快照算（快照就在手上，不必再读一遍
    // discovery 缓存再解析一次），但上行走 TCP uplink，而 sink 在调用方（主 tick）才建。
    // 所以带回主 tick，与指标一起发 —— 同一条连接、同一个全局 `seq`。
    let fact_summary =
        fact_summary::build_summary(&result.persisted_snapshot, &runtime.probe_paths());

    let readiness = if result.used_cached_snapshot {
        DiscoveryReadiness::ReadyWithStaleSnapshot
    } else if result.had_successful_refresh {
        DiscoveryReadiness::Ready
    } else if cached_snapshot_loaded {
        DiscoveryReadiness::ReadyWithStaleSnapshot
    } else {
        DiscoveryReadiness::NotReady
    };

    let health = DiscoveryHealth {
        snapshot: DiscoveryHealthSnapshot {
            readiness,
            cached_snapshot_loaded,
            used_cached_snapshot: result.used_cached_snapshot,
            resource_count: result.persisted_snapshot.resources.len(),
            target_count: result.persisted_snapshot.targets.len(),
            failure_count: probes
                .iter()
                .filter(|probe| probe.status == "failed")
                .count(),
            last_success_at: result
                .last_success_at
                .clone()
                .or_else(|| cached_meta.and_then(|meta| meta.last_success_at)),
            updated_at: result.refreshed_snapshot.generated_at.clone(),
            probes,
        },
    };
    (health, fact_summary)
}

/// 五个发现探针**恒开**：发现是产品本体，「要不要发现」不该由部署方决定。
///
/// 之前在 `[discovery]` 里放了 `host/network/endpoint/process/container_enabled`，
/// 结果就是「默认关着 → 页面什么都没有」以及「关了容器发现 → 凭据身份退成容器 ID」。
/// 现在只剩下上送（egress）与周期的调优旋钮。
fn discovery_probes() -> Vec<Box<dyn DiscoveryProbe + Send + Sync>> {
    vec![
        Box::new(HostDiscoveryProbe),
        Box::new(NetworkDiscoveryProbe),
        Box::new(EndpointDiscoveryProbe),
        Box::new(ProcessDiscoveryProbe),
        // 容器面只在 Linux 注册：办公终端（Windows/macOS）不跑容器编排，
        // 在它们上面扫 `/run/containerd` 之类只会产出"看不见容器运行时"的噪声，
        // 那容易被读成"这台机器有问题"。不是"未实现"，是**本平台不适用**。
        #[cfg(target_os = "linux")]
        Box::new(ContainerDiscoveryProbe),
        // 服务清单只在 Windows 上注册：unix 的 systemd 单元已经挂在 process.service_unit 上。
        #[cfg(windows)]
        Box::new(crate::discovery::service::ServiceDiscoveryProbe),
        // 会话面：Windows 已实现（WTS）；macOS/Linux 也注册，由探针显式报 `unobserved`
        // （而不是让“这个面不存在”）；这样工作终端的探针清单在各平台一致。
        Box::new(crate::discovery::session::SessionDiscoveryProbe),
        // 软件清单：契约里早就有这个面，agentd 一直没实现；Windows 现在真采
        // （Uninstall 注册表 + 系统 build/UBR），其它平台明确报未实现。
        Box::new(crate::discovery::package::PackageDiscoveryProbe),
        // 自启动与外设面：Windows 真采（注册表/任务/服务、USBSTOR+SetupAPI），
        // 其它平台显式报 `unobserved`，让"未实现 / 读不到 / 确实没有"三种结论可区分。
        Box::new(crate::discovery::autostart::AutostartDiscoveryProbe),
        Box::new(crate::discovery::device::DeviceDiscoveryProbe),
    ]
}

fn build_probe_health(
    result: &DiscoveryRefreshResult,
    cache_load_failure: Option<&crate::discovery::cache::DiscoveryCacheLoadFailure>,
    meta_load_failure: Option<&crate::discovery::cache::DiscoveryCacheLoadFailure>,
) -> Vec<DiscoveryProbeHealth> {
    let mut probes = Vec::new();
    let mut seen_failures = std::collections::BTreeSet::new();

    for successful in &result.successful_probes {
        probes.push(DiscoveryProbeHealth {
            source: successful.source.as_str().to_string(),
            probe: successful.probe.clone(),
            phase: "refresh".to_string(),
            status: "ok".to_string(),
            resource_count: successful.resource_count,
            target_count: successful.target_count,
            error: None,
        });
    }

    for error in &result.errors {
        let source = error
            .context_metadata()
            .get_str("source")
            .unwrap_or("unknown")
            .to_string();
        let probe = error
            .context_metadata()
            .get_str("probe")
            .unwrap_or("unknown")
            .to_string();
        let phase = "refresh".to_string();
        let detail = error.detail().clone().unwrap_or_else(|| error.to_string());
        if seen_failures.insert((source.clone(), probe.clone(), phase.clone(), detail.clone())) {
            probes.push(DiscoveryProbeHealth {
                source,
                probe,
                phase,
                status: "failed".to_string(),
                resource_count: 0,
                target_count: 0,
                error: Some(detail),
            });
        }
    }

    if let Some(store_failure) = &result.store_failure {
        let source = "cache".to_string();
        let probe = "discovery".to_string();
        let phase = store_failure.phase.to_string();
        let detail = store_failure.detail.clone();
        if seen_failures.insert((source.clone(), probe.clone(), phase.clone(), detail.clone())) {
            probes.push(DiscoveryProbeHealth {
                source,
                probe,
                phase,
                status: "failed".to_string(),
                resource_count: 0,
                target_count: 0,
                error: Some(detail),
            });
        }
    }

    for load_failure in [cache_load_failure, meta_load_failure]
        .into_iter()
        .flatten()
    {
        let source = "cache".to_string();
        let probe = "discovery".to_string();
        let phase = load_failure.phase.to_string();
        let detail = load_failure.detail.clone();
        if seen_failures.insert((source.clone(), probe.clone(), phase.clone(), detail.clone())) {
            probes.push(DiscoveryProbeHealth {
                source,
                probe,
                phase,
                status: "failed".to_string(),
                resource_count: 0,
                target_count: 0,
                error: Some(detail),
            });
        }
    }

    probes
}

fn emit_discovery_refresh(result: &DiscoveryRefreshResult, probes: &[DiscoveryProbeHealth]) {
    // 只在真的跑过探针时打这一行：没有采集的拍打一条一模一样的 revision 只是噪声。
    if result.changed {
        log::info!(
            "event=DiscoveryRefreshed revision={} persisted_revision={} resources={} targets={} failures={} used_cached_snapshot={} last_success_at={}",
            result.refreshed_snapshot.revision,
            result.persisted_snapshot.revision,
            result.persisted_snapshot.resources.len(),
            result.persisted_snapshot.targets.len(),
            result.errors.len(),
            result.used_cached_snapshot,
            result.last_success_at.as_deref().unwrap_or("-"),
        );
    }

    for probe in probes {
        if probe.status == "failed" {
            log::error!(
                "event=DiscoveryRefreshFailed source={} probe={} phase={} error={}",
                probe.source,
                probe.probe,
                probe.phase,
                probe.error.as_deref().unwrap_or("-"),
            );
        }
    }
}

pub fn run_once(loop_ctx: &DaemonLoop<'_>) -> RuntimeResult<RuntimeHealthSnapshot> {
    run_once_with_work(loop_ctx, &AppliedWorkGrant::default())
}

/// 跑一次，并指定当前持有的工作授权。
///
/// 存在的理由：工作授权决定了采集任务与指标上送，而一次性路径**不拉工作** ——
/// 要把“有授权时应该发生什么”测出来（或将来做只跑一轮的 `--once`），就得能把它传进来。
/// `run_once` 传的是“没有授权”，也就是一个不做任务工作的 Agent。
pub fn run_once_with_work(
    loop_ctx: &DaemonLoop<'_>,
    work: &AppliedWorkGrant,
) -> RuntimeResult<RuntimeHealthSnapshot> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(run_once_with_work_async(loop_ctx, work))
}

async fn run_once_with_work_async(
    loop_ctx: &DaemonLoop<'_>,
    work: &AppliedWorkGrant,
) -> RuntimeResult<RuntimeHealthSnapshot> {
    // 一次性路径：运行时只活这一次，所以每个探针都是“没过” → 全量刷新（与旧语义一致）。
    let mut discovery_runtime = DiscoveryRuntime::new(discovery_probes());
    // 只跑一轮，所以“到没到周期”没有意义：授权允许就发。
    let send_metrics = work.metrics_interval().is_some();
    // 一次性路径不拉 grant：按「未下发」处理，输出完全由本机配置决定。
    let uplink = AppliedUplink::default();
    // 一次性路径没有下一个 tick，但也要给 sink 一个槽位——它随本次调用一起丢弃，
    // 语义与从前的「每次新建 sink」完全一致。
    let mut telemetry_sink = TelemetrySinkSlot::default();
    run_once_with_failure_cache(
        loop_ctx,
        None,
        None,
        None,
        &mut discovery_runtime,
        work,
        &uplink,
        None,
        None,
        &mut telemetry_sink,
        None,
        None,
        send_metrics,
        false,
        false,
        None,
    )
    .await
    .map(|(snapshot, _)| snapshot)
}

pub fn recover_incomplete_executions(state_dir: &Path, instance_id: &str) -> RuntimeResult<()> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(recover_incomplete_executions_impl_async(
            state_dir,
            instance_id,
        ))
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;
    use crate::config::agent_config::{
        AgentSection, ControlPlaneSection, ExecutionSection, PathsSection,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use crate::control::uplink::UplinkFetch;
    use crate::telemetry::warp_parse::{FileRecordSink, TcpFraming, TcpRecordSink};
    use wist_api::uplink::AgentUplinkGrant;

    /// 策展候选文件（进程 / 容器）的生命周期：五个组合都要钉住
    /// （这是“撤授权 / 重启”两个方向的正确性，两个域共用同一套规则）。
    #[test]
    fn planner_candidates_lifecycle_covers_revoke_and_restart() {
        use PlannerCandidatesAction::{Keep, Rebuild, Remove};
        // 没授权：文件在就必须删 —— 候选是指标 tick 的唯一依据，不删就是撤授权后继续采。
        assert_eq!(planner_candidates_action(false, false, true), Remove);
        // 没授权且本来就没文件：不动（免得每拍一次无谓的 remove）。
        assert_eq!(planner_candidates_action(false, false, false), Keep);
        // 授权了 + 发现快照刚刷新：重建。
        assert_eq!(planner_candidates_action(true, true, true), Rebuild);
        // 授权了但文件不在（重启 / 上次停采被清）：立刻重建，不等下一次探测。
        assert_eq!(planner_candidates_action(true, false, false), Rebuild);
        // 授权了、快照没变、文件还在：不动。
        assert_eq!(planner_candidates_action(true, false, true), Keep);
    }

    /// 「容器运行时看不见」的文案：要带 location（该去查哪里），不是一句笼统的失败。
    ///
    /// 这条是**用户可见的那句话** —— 发现拍算出来的结论只在 agent 日志里，
    /// 管理面看到的就是它折出来的这个字符串。
    #[test]
    fn a_container_scan_error_names_the_location_and_the_reason() {
        let unobserved = vec![crate::discovery::UnobservedSource {
            subject: crate::discovery::container::UNOBSERVED_SUBJECT.to_string(),
            location: "/run/containerd".to_string(),
            detail: "权限不足".to_string(),
        }];
        let message = container_scan_error_from(&unobserved).expect("应折出一条原因");
        assert!(message.contains("/run/containerd"), "{message}");
        assert!(message.contains("权限不足"), "{message}");
    }

    /// 别的「看不见」不能冒充容器原因；什么都没报 = 空集（本机没容器），不是故障。
    #[test]
    fn only_the_container_subject_becomes_a_container_scan_error() {
        assert!(container_scan_error_from(&[]).is_none());

        let unrelated = vec![crate::discovery::UnobservedSource {
            subject: "network".to_string(),
            location: "/sys/class/net".to_string(),
            detail: "读不到".to_string(),
        }];
        assert!(
            container_scan_error_from(&unrelated).is_none(),
            "非容器主体的看不见记录不能被当成容器原因"
        );
    }

    /// 策略 → `exporters` 的映射：空目录表要变成 `None`（用内置表）。
    ///
    /// 这条钉住一个容易写错的边界：下发了一份“没有目录”的表，解析不能退化成不搜任何目录。
    #[test]
    fn an_empty_exporter_policy_means_the_builtin_table() {
        use crate::control::exporter_policy::{ExporterOverride, ExporterPolicy};

        let (dirs, overrides) = policy_to_apply(None);
        assert!(dirs.is_none() && overrides.is_empty());

        let empty_dirs = ExporterPolicy {
            exporters_version: 1,
            platform: "linux".to_string(),
            bin_dirs: Vec::new(),
            exporters: vec![ExporterOverride {
                id: "dmesg".to_string(),
                period_secs: Some(120),
                timeout_secs: None,
            }],
            fetched_at: String::new(),
        };
        let (dirs, overrides) = policy_to_apply(Some(&empty_dirs));
        assert!(dirs.is_none(), "空目录表 = 内置表");
        // 目录为空不代表覆盖也丢了：两者是独立的。
        assert_eq!(overrides.len(), 1);
        assert_eq!(overrides[0].0, "dmesg");

        let with_dirs = ExporterPolicy {
            bin_dirs: vec!["/bin".to_string()],
            exporters: Vec::new(),
            ..empty_dirs
        };
        let (dirs, overrides) = policy_to_apply(Some(&with_dirs));
        assert_eq!(dirs, Some(vec!["/bin".to_string()]));
        assert!(overrides.is_empty());
    }

    #[test]
    fn declared_logs_capabilities_cover_the_whole_contract_vocabulary() {
        // 能力清单是 agentd 对网关的承诺：契约里“可执行”的每一种形态（文件输入 / 读法 /
        // 容器过滤维度 / 导出器）都必须声明一遍。漏一个，网关就会保守地裁掉对应来源
        // ——表面上看像“这台机器采不了”，实际是本版忘了报。
        let caps = declared_logs_capabilities();
        for need in [FILE_INPUT_ABSOLUTE_PATH, FILE_INPUT_GLOB] {
            assert!(caps.file_inputs.iter().any(|value| value == need), "{need}");
        }
        for mode in MULTILINE_MODES {
            assert!(
                caps.multiline_modes.iter().any(|value| value == mode),
                "{mode}"
            );
        }
        for dimension in CONTAINER_FILTERS {
            assert!(
                caps.filters.iter().any(|value| value == dimension),
                "{dimension}"
            );
        }
        for mode in DROP_IF_CONTAINS_MODES {
            assert!(
                caps.drop_if_contains.iter().any(|value| value == mode),
                "{mode}"
            );
        }
        for mode in SUFFIX_MODES {
            assert!(caps.suffixes.iter().any(|value| value == mode), "{mode}");
        }
        // 能力上报来自**本平台实现表**，不是跨平台词表：Windows 上是 win-evtx-*，
        // unix 上是 journalctl/dmesg/...。词表里的另一半不该出现在这里
        // （否则 Linux agent 会声称能跑 Windows 事件日志导出器）。
        let implemented: Vec<String> = crate::telemetry::exporters::EXPORTERS
            .iter()
            .map(|def| def.id.to_string())
            .collect();
        assert_eq!(caps.exporters, implemented);
    }

    fn test_config() -> AgentConfig {
        AgentConfig::new(
            AgentSection {
                agent_id: Some("agent-x".to_string()),
                environment_id: None,
                instance_name: Some("instance-x".to_string()),
            },
            ControlPlaneSection {
                enabled: true,
                endpoint: Some("http://127.0.0.1:1".to_string()),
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
            ExecutionSection {
                max_running_actions: 1,
                cancel_grace_ms: 5_000,
                default_stdout_limit_bytes: 1,
                default_stderr_limit_bytes: 1,
            },
        )
    }

    /// 状态上报里的证书状态：有证书时报 `valid` / `renew_due` / `expired`，无证书时报 `None`。
    ///
    /// 这是页面区分「没证书」与「证书还剩多久」的唯一来源（服务端握手期就验完了，拿不到这些）。
    #[test]
    fn local_certificate_status_reports_validity_and_absence() {
        let state_dir = local_state_dir("certificate-status");
        let mut config = test_config();
        config.paths.state_dir = state_dir.display().to_string();
        let paths = crate::state_store::client_identity::ClientIdentityPaths::under(&state_dir);

        // 没有证书（尚未签发）→ `None`，不是空 state。
        assert!(
            super::local_certificate_status(&config).is_none(),
            "no certificate must report None"
        );

        // 37 天（续期窗 30 天之外）→ `valid`，且剩余秒数在窗外。
        store_identity(&paths, 37);
        let fresh = super::local_certificate_status(&config).expect("fresh status");
        assert_eq!(fresh.state, "valid");
        assert!(
            fresh.remaining_seconds > 30 * 24 * 60 * 60,
            "a 37-day certificate must sit outside the 30-day renewal window"
        );
        // 还没写过续签台账 → 不报（而不是编一份空记录）。
        assert!(fresh.last_renewal.is_none(), "no ledger yet → no renewal");

        // 剩 10 天（落在续期窗内）→ `renew_due`。
        store_identity(&paths, 10);
        assert_eq!(
            super::local_certificate_status(&config)
                .expect("due status")
                .state,
            "renew_due"
        );

        // 已过期 → `expired`（服务端握手期就会拒，这里只是把事实报上去）。
        store_identity(&paths, -1);
        assert_eq!(
            super::local_certificate_status(&config)
                .expect("expired status")
                .state,
            "expired"
        );

        // 续签台账（§5.5）：原样带上去 —— 「上次续签什么时候、结果如何」靠它。
        crate::state_store::client_identity::store_renewal_ledger(
            &paths,
            &crate::state_store::client_identity::RenewalLedger {
                checked_at: "2026-10-08T00:00:00Z".to_string(),
                outcome: "renewed".to_string(),
                detail: "credential renewed".to_string(),
                not_after: "2026-11-04T00:00:00Z".to_string(),
                leaf_only_repair_not_after: None,
                leaf_only_repair_at: None,
            },
        )
        .expect("store renewal ledger");
        let renewal = super::local_certificate_status(&config)
            .expect("status with renewal")
            .last_renewal
            .expect("renewal must be carried through");
        assert_eq!(renewal.outcome, "renewed");
        assert_eq!(renewal.checked_at, "2026-10-08T00:00:00Z");

        let _ = std::fs::remove_dir_all(state_dir);
    }

    /// 同一个 state_dir 重写证书，缓存 key **必须**变。
    ///
    /// 回归位：key 曾经只含 mtime，而 ext4 的 mtime 只有毫秒精度 —— 同一毫秒内重写两次
    /// 时间戳完全一样，缓存会把旧证书的状态一直返回（现场表现：续签后仍显示"未到期"，
    /// 直到 60s TTL 过期）。
    #[test]
    fn rewriting_the_certificate_invalidates_the_status_cache_key() {
        let state_dir = local_state_dir("cache-key-probe");
        let mut config = test_config();
        config.paths.state_dir = state_dir.display().to_string();
        let paths = crate::state_store::client_identity::ClientIdentityPaths::under(&state_dir);

        let mut keys = Vec::new();
        for days in [37, 10, -1, 30] {
            store_identity(&paths, days);
            keys.push(super::certificate_status_cache_key(&config));
        }
        let unique: std::collections::BTreeSet<_> = keys.iter().collect();
        assert_eq!(unique.len(), keys.len(), "重写后 key 重复：{keys:?}");

        // 状态必须与最新写入一致（这正是原来偶发失败的路径）。
        store_identity(&paths, 10);
        assert_eq!(
            super::local_certificate_status(&config)
                .expect("due status")
                .state,
            "renew_due"
        );
        let _ = std::fs::remove_dir_all(state_dir);
    }

    /// 写入一对自签证书/私钥（`not_after` = 现在 + `days`），覆盖已有身份材料。
    fn store_identity(paths: &crate::state_store::client_identity::ClientIdentityPaths, days: i64) {
        let key = rcgen::KeyPair::generate().expect("client key");
        let mut params = rcgen::CertificateParams::default();
        params.not_before = time::OffsetDateTime::now_utc() - time::Duration::days(1);
        params.not_after = time::OffsetDateTime::now_utc() + time::Duration::days(days);
        let certificate = params.self_signed(&key).expect("self signed");

        std::fs::create_dir_all(paths.key_file.parent().expect("parent")).expect("key dir");
        std::fs::write(&paths.key_file, key.serialize_pem()).expect("write key");
        crate::state_store::client_identity::store_client_certificate(paths, &certificate.pem())
            .expect("store certificate");
    }

    /// 关闸轮（`enabled = false`）**不参与暂停差量**：静默 tick 没有通知，若照常做差量，
    /// 上次因 spool 超限暂停的输入会被判成「已恢复」并回报给控制面 —— 把「被关闸」误报成
    /// 「恢复正常」。这一层决策是私有的，只有同文件测试能直接碰。
    #[tokio::test]
    async fn a_gated_tick_neither_reports_resumed_inputs_nor_drops_the_paused_set() {
        let root = local_state_dir("gated-paused-diff");
        let mut config = test_config();
        config.paths.root_dir = root.display().to_string();
        config.paths.run_dir = root.join("run").display().to_string();
        config.paths.state_dir = root.join("state").display().to_string();
        config.paths.log_dir = root.join("log").display().to_string();
        config.telemetry.logs.output.enabled = false;

        let loop_ctx = DaemonLoop {
            config: &config,
            exec_bin: ::std::path::Path::new(""),
            upgrader_bin: ::std::path::Path::new(""),
            config_dir: ::std::path::Path::new(""),
        };
        let mut discovery_runtime = DiscoveryRuntime::new(discovery_probes());
        let mut telemetry_failures = BTreeSet::new();
        let mut metrics_failures = BTreeSet::new();
        let mut paused = BTreeSet::from(["app".to_string()]);

        let (_health, changes) = run_once_with_failure_cache(
            &loop_ctx,
            Some(&mut telemetry_failures),
            Some(&mut metrics_failures),
            Some(&mut paused),
            &mut discovery_runtime,
            &AppliedWorkGrant::default(),
            &AppliedUplink::default(),
            None,
            None,
            &mut TelemetrySinkSlot::default(),
            None,
            None,
            false,
            false,
            false,
            None,
        )
        .await
        .expect("gated tick");

        assert!(
            changes.is_empty(),
            "关闸轮不该产生任何 work-state 变更（更不该报 Resumed）"
        );
        assert_eq!(
            paused,
            BTreeSet::from(["app".to_string()]),
            "关闸轮不该推进暂停集合：留着上次已知的暂停事实，而不是报成空"
        );
    }

    /// 给上面这个测试用的临时 state 目录（别写进仓目录）。
    fn local_state_dir(name: &str) -> PathBuf {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("duration")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("warp-insight-{name}-{suffix}"));
        std::fs::create_dir_all(&dir).expect("create state dir");
        dir
    }

    async fn read_http_request(socket: &mut tokio::net::TcpStream) -> String {
        let mut request_bytes = Vec::new();
        loop {
            let mut chunk = [0u8; 1024];
            let read = socket.read(&mut chunk).await.expect("read");
            if read == 0 {
                break;
            }
            request_bytes.extend_from_slice(&chunk[..read]);
            let Some(header_end) = request_bytes.windows(4).position(|w| w == b"\r\n\r\n") else {
                continue;
            };
            let headers = String::from_utf8_lossy(&request_bytes[..header_end]);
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
            if request_bytes.len() >= header_end + 4 + content_length {
                break;
            }
        }
        String::from_utf8_lossy(&request_bytes).into_owned()
    }

    #[tokio::test]
    async fn report_status_posts_agent_status_report_with_metrics() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let endpoint = format!("http://{}", listener.local_addr().expect("addr"));
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let request = read_http_request(&mut socket).await;
            assert!(request.contains("/api/v1/agent/status"));
            // 凭据走客户端证书（mTLS）：请求里不再带 Authorization 头。
            assert!(!request.to_lowercase().contains("authorization:"));
            assert!(request.contains("\"agent_id\":\"agent-x\""));
            assert!(request.contains("\"memory_bytes\":"));
            assert!(request.contains("\"cpu_percent\":"));
            // 核数必须**是实测的那个**，不能是写死的常量：网关要靠它把单核占比
            // 换算成整机占比，写死等于把换算整体带偏。
            let expected_cores = std::thread::available_parallelism()
                .expect("available_parallelism")
                .get();
            assert!(
                request.contains(&format!("\"cpu_cores\":{expected_cores}")),
                "cpu_cores must be the measured core count, got {request}"
            );
            assert!(request.contains("\"admin_latency_ms\":"));
            assert!(request.contains("\"work_state_changes\":null"));
            // 本机实际生效的策略版本随状态上报一起上去（`null` = 还没拉到策略表）。
            assert!(request.contains("\"discovery_policy_version\":7"));
            // 机器画像随上报带上：注册表里「这是哪台机器」靠它补齐（凭证书重建登记时是空的）。
            assert!(
                request.contains("\"machine_profile\":{"),
                "machine_profile must be reported: {request}"
            );
            assert!(
                request.contains("\"hostname\":"),
                "hostname must be reported"
            );
            assert!(request.contains("\"node_id\":"), "node_id must be reported");
            let response =
                "HTTP/1.1 202 Accepted\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";
            socket.write_all(response.as_bytes()).await.expect("write");
        });

        let mut config = test_config();
        config.control_plane.endpoint = Some(endpoint);
        let outcome = report_status_to_control_plane(
            &config,
            Some(12.5),
            Some(3),
            None,
            Some(7),
            &AppliedWorkGrant::default(),
            &AppliedUplink::default(),
            &UplinkHealth::default(),
            None,
            &[],
            false,
        )
        .await;
        server.await.expect("server task");
        assert!(outcome.latency_ms.is_some());
    }

    /// 一份带**新模型**采集状态的上报正文（旧网关会因此整份拒收）。
    fn status_body_with_new_collection_fields() -> serde_json::Value {
        serde_json::json!({
            "agent_id": "agent-x",
            "instance_id": "instance-x",
            "version": "0.0.0",
            "local_work": {
                "recorded_at": "2026-11-10T00:00:00Z",
                "gateway_sequence": 3,
                "standing": [{
                    "work_id": "work-1",
                    "family": "StorageHealth",
                    "status": "active",
                    "plan_version": 1,
                    "acknowledged_version": 1,
                    "effective_from": "2026-11-10T00:00:00Z",
                    "tasks": [],
                    "collection": {
                        "prerequisites": "blocked",
                        "result": "cancelled",
                        "reasons": [{
                            "kind": "missing_tool",
                            "subject": "smartctl",
                            "detail": "工具缺失：/usr/sbin/smartctl（装上后自动恢复）"
                        }],
                        "targets": [{
                            "target_ref": "postgres:127.0.0.1:55432",
                            "resource_ref": "postgres:127.0.0.1:55432",
                            "status": "failed",
                            "last_error": "connection refused"
                        }],
                        "observed_at": "2026-11-10T00:00:00Z"
                    }
                }],
                "one_shot": [],
                "local_inputs": []
            },
            // 一次性命令回执：降级只能摘采集字段，**回执必须原样保留**。
            "command_acks": [{"command_id": "cmd-1", "outcome": "succeeded"}]
        })
    }

    /// 降级副本：只摘新字段，旧字段（`status` / `detail`）与其余报文原样保留。
    #[test]
    fn the_legacy_body_only_drops_the_new_collection_fields() {
        let body = status_body_with_new_collection_fields();
        let legacy = legacy_status_body(&body).expect("must produce a legacy body");
        let collection = &legacy["local_work"]["standing"][0]["collection"];
        for key in COLLECTION_NEW_FIELDS {
            assert!(collection.get(key).is_none(), "{key} must be dropped");
        }
        assert_eq!(collection["status"], "unknown");
        assert!(collection["detail"].as_str().unwrap().contains("工具缺失"));
        assert_eq!(collection["observed_at"], "2026-11-10T00:00:00Z");
        // 新字段之外的报文一字不改（身份 / 工作清单都不能被动到）。
        assert_eq!(legacy["agent_id"], "agent-x");
        assert_eq!(legacy["local_work"]["gateway_sequence"], 3);
        assert_eq!(legacy["local_work"]["standing"][0]["work_id"], "work-1");
        assert_eq!(
            legacy["local_work"]["standing"][0]["tasks"],
            serde_json::json!([])
        );
    }

    /// 探针表必须包含服务面（Windows），且每个探针名都是契约里的方向。
    ///
    /// 这条防的是"探针写好了、忘了注册"——那种漏法在页面上表现为"这个面永远没数据"，
    /// 而且不会有任何报错。
    /// 办公终端（Windows/macOS）**不注册容器面**：它们不跑容器编排，
    /// 扫 `/run/containerd` 只会产出"看不见容器运行时"的噪声，容易被读成"机器有问题"。
    /// 不是"未实现"，是**本平台不适用**。
    #[cfg(not(target_os = "linux"))]
    #[test]
    fn container_face_is_not_registered_on_work_endpoints() {
        let probes = discovery_probes();
        assert!(
            !probes.iter().any(|probe| probe.name() == "container"),
            "办公终端不该注册容器面：{:?}",
            probes.iter().map(|probe| probe.name()).collect::<Vec<_>>()
        );
        // 工作终端该有的面必须在（防止"顺手删多了"）
        for expected in ["host", "session", "autostart", "device", "package"] {
            assert!(
                probes.iter().any(|probe| probe.name() == expected),
                "缺面 {expected}"
            );
        }
    }

    #[test]
    fn the_probe_list_registers_the_service_face_on_windows() {
        let names: Vec<&str> = super::discovery_probes()
            .iter()
            .map(|probe| probe.name())
            .collect();
        #[cfg(windows)]
        assert!(
            names.contains(&"service"),
            "Windows 上必须注册服务面：{names:?}"
        );
        #[cfg(not(windows))]
        assert!(
            !names.contains(&"service"),
            "非 Windows 不该注册服务面：{names:?}"
        );
        // 已在本仓实现、但契约里还没发的方向：**显式记债**，不静默放过。
        // 契约 0.18.0（`feat/work-endpoint-aspects`）发了这三个面之后，这个列表必须清空，
        // 否则 CI 会一直替我们"容忍"一个不存在于闭集里的名字。
        // 契约 0.18.0 已发布（三面进闭集），清单清空；下次再有"先实现后发布"的面，
        // 往这里加名字，发布后必须删掉。
        const PENDING_CONTRACT_ASPECTS: &[&str] = &[];
        for name in &names {
            let in_contract = wist_contracts::discovery_policy::DISCOVERY_ASPECTS.contains(name);
            let pending = PENDING_CONTRACT_ASPECTS.contains(name);
            assert!(
                in_contract || pending,
                "探针 {name} 既不在契约方向里，也不在待发布清单里"
            );
            if in_contract {
                assert!(
                    !pending,
                    "{name} 契约里已经有了：请把它从 PENDING_CONTRACT_ASPECTS 删掉"
                );
            }
        }
    }

    /// 旧形状本来就能过：不降级（避免无意义的第二次请求）。
    #[test]
    fn a_legacy_shaped_body_is_not_downgraded() {
        let mut body = status_body_with_new_collection_fields();
        let collection = body["local_work"]["standing"][0]["collection"]
            .as_object_mut()
            .expect("collection");
        for key in COLLECTION_NEW_FIELDS {
            collection.remove(key);
        }
        assert!(legacy_status_body(&body).is_none());
        // 完全没有本机工作视图（旧 agent 的形状）也不降级。
        assert!(legacy_status_body(&serde_json::json!({"agent_id": "a"})).is_none());
    }

    /// 假控制面：按顺序回状态码，并把收到的**每一份**正文收下来（用来数请求次数）。
    async fn spawn_status_server(
        responses: Vec<&'static str>,
    ) -> (String, Arc<Mutex<Vec<String>>>, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let endpoint = format!("http://{}", listener.local_addr().expect("addr"));
        let hits: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&hits);
        let handle = tokio::spawn(async move {
            let mut index = 0usize;
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let request = read_http_request(&mut socket).await;
                let response = responses
                    .get(index)
                    .copied()
                    .or_else(|| responses.last().copied())
                    .unwrap_or("HTTP/1.1 500 Internal Server Error\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
                index += 1;
                seen.lock().expect("hits").push(request);
                let _ = socket.write_all(response.as_bytes()).await;
            }
        });
        (endpoint, hits, handle)
    }

    const STATUS_ACCEPTED: &str =
        "HTTP/1.1 202 Accepted\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";
    const STATUS_UNPROCESSABLE: &str =
        "HTTP/1.1 422 Unprocessable Entity\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";
    const STATUS_BAD_REQUEST: &str =
        "HTTP/1.1 400 Bad Request\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";
    const STATUS_TOO_LARGE: &str =
        "HTTP/1.1 413 Payload Too Large\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";
    const STATUS_UNAUTHORIZED: &str =
        "HTTP/1.1 401 Unauthorized\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";

    fn status_report_with_new_fields() -> AgentStatusReport {
        serde_json::from_value(status_body_with_new_collection_fields()).expect("decode report")
    }

    async fn post_report_with_server(
        report: &AgentStatusReport,
        responses: Vec<&'static str>,
    ) -> (StatusReportOutcome, Vec<String>) {
        let (endpoint, hits, server) = spawn_status_server(responses).await;
        let outcome = post_status_report(
            &reqwest::Client::new(),
            &format!("{endpoint}/api/v1/agent/status"),
            &endpoint,
            report,
            false,
        )
        .await;
        server.abort();
        let hits = hits.lock().expect("hits").clone();
        (outcome, hits)
    }

    async fn post_with_server(responses: Vec<&'static str>) -> (StatusReportOutcome, Vec<String>) {
        post_report_with_server(&status_report_with_new_fields(), responses).await
    }

    /// 漂移守卫：`AgentLocalCollection` 一旦新增字段，`COLLECTION_NEW_FIELDS` 必须跟着长，
    /// 否则降级副本里会留着旧网关认不出的字段 —— 等于没降级（机器又“离线”）。
    #[test]
    fn the_downgrade_covers_every_field_the_old_contract_lacks() {
        use std::collections::BTreeSet;
        use wist_contracts::local_work::{
            AgentLocalCollection, CollectionReason, collection_prerequisites,
            collection_reason_kind, collection_result,
        };

        let full = AgentLocalCollection {
            prerequisites: collection_prerequisites::BLOCKED.to_string(),
            result: collection_result::CANCELLED.to_string(),
            reasons: vec![CollectionReason {
                kind: collection_reason_kind::MISSING_TOOL.to_string(),
                subject: "smartctl".to_string(),
                detail: "工具缺失".to_string(),
            }],
            observed_at: "2026-11-10T00:00:00Z".to_string(),
            // 必须非空：`targets` 空时 `skip_serializing_if` 会把它省掉，覆盖度断言就看不见了。
            targets: vec![wist_contracts::local_work::AgentLocalCollectionTarget {
                target_ref: "postgres:127.0.0.1:55432".to_string(),
                resource_ref: "postgres:127.0.0.1:55432".to_string(),
                status: "failed".to_string(),
                last_error: Some("connection refused".to_string()),
            }],
        };
        let serialized = serde_json::to_value(&full).expect("serialize");
        let keys: BTreeSet<&str> = serialized
            .as_object()
            .expect("object")
            .keys()
            .map(String::as_str)
            .collect();

        // 新契约：新字段 + 旧契约本来就有的 `observed_at`；旧 `status` / `detail` 已由
        // 反序列化兼容读取，不再出现在新类型/序列化结果里。
        let legacy_keys: BTreeSet<&str> = ["status", "observed_at", "detail"].into_iter().collect();
        let new_keys: BTreeSet<&str> = COLLECTION_NEW_FIELDS.iter().copied().collect();
        assert!(
            legacy_keys.is_disjoint(&new_keys),
            "新旧字段不能重叠：{new_keys:?}"
        );
        assert_eq!(
            keys,
            new_keys
                .union(&["observed_at"].into_iter().collect::<BTreeSet<_>>())
                .copied()
                .collect::<BTreeSet<_>>(),
            "AgentLocalCollection 的字段变了：请把新增字段补进 COLLECTION_NEW_FIELDS"
        );
        // 降级副本必须重新产出旧契约要求的 `status` / `detail` / `observed_at`。
        let body = serde_json::json!({
            "local_work": { "standing": [{ "collection": serialized }] }
        });
        let downgraded = legacy_status_body(&body).expect("downgrade");
        let downgraded_collection = downgraded["local_work"]["standing"][0]["collection"]
            .as_object()
            .expect("collection");
        let downgraded_keys: BTreeSet<&str> =
            downgraded_collection.keys().map(String::as_str).collect();
        assert_eq!(downgraded_keys, legacy_keys);
        assert_eq!(downgraded_collection["status"], "unknown");
    }

    /// 只有「报文形状」类拒绝才值得降级；身份问题（401/403）与瞬时故障（429/5xx）不重发。
    #[test]
    fn contract_rejections_are_only_the_body_shape_codes() {
        for code in [400, 413, 415, 422] {
            let status = reqwest::StatusCode::from_u16(code).expect("status");
            assert!(is_contract_rejection(status), "{code} 应触发降级");
        }
        for code in [401, 403, 404, 409, 429, 500, 503] {
            let status = reqwest::StatusCode::from_u16(code).expect("status");
            assert!(!is_contract_rejection(status), "{code} 不应触发降级");
        }
    }

    /// 降级只重试**一次**：两份都被拒就是真失败，不能循环。
    #[tokio::test]
    async fn a_repeated_rejection_is_retried_exactly_once() {
        let (outcome, hits) = post_with_server(vec![STATUS_UNPROCESSABLE]).await;
        assert_eq!(hits.len(), 2, "完整正文 + 降级副本，各一次");
        for key in COLLECTION_NEW_FIELDS {
            let needle = format!("\"{key}\":");
            assert!(!hits[1].contains(&needle), "{key} 必须已摘掉：{}", hits[1]);
        }
        assert!(
            outcome.latency_ms.is_none(),
            "两份都被拒，不能算送达（否则 last_seen 会假前进）"
        );
    }

    /// 413（体积）同样属于形状类：降级后体积变小，重发一次。
    #[tokio::test]
    async fn a_payload_too_large_is_downgraded_too() {
        let (outcome, hits) = post_with_server(vec![STATUS_TOO_LARGE, STATUS_ACCEPTED]).await;
        assert_eq!(hits.len(), 2);
        assert!(outcome.latency_ms.is_some(), "降级后的上报要算送达");
    }

    /// 没有可降的内容时不发第二份（旧形状本来就没这些东西）。
    #[tokio::test]
    async fn nothing_to_downgrade_means_no_retry() {
        // 没有本机工作视图（旧 agent 的形状）：400 时`legacy_status_body` 回 `None`，
        // 不能无意义地再发一次。
        let mut value = status_body_with_new_collection_fields();
        value.as_object_mut().expect("object").remove("local_work");
        let report: AgentStatusReport = serde_json::from_value(value).expect("decode");
        let (outcome, hits) = post_report_with_server(&report, vec![STATUS_BAD_REQUEST]).await;
        assert_eq!(hits.len(), 1, "无可降内容时不重发");
        assert!(outcome.latency_ms.is_none());
    }

    /// 凭据问题（401）不能靠换报文形状解决：**不许**把降级当成创可贴。
    #[tokio::test]
    async fn an_auth_rejection_is_not_downgraded() {
        let (outcome, hits) = post_with_server(vec![STATUS_UNAUTHORIZED]).await;
        assert_eq!(hits.len(), 1, "401 只发一次");
        assert!(outcome.latency_ms.is_none());
        assert!(outcome.terminal.is_none(), "无终态码的 401 不进门禁");
    }

    /// 回执不能丢：降级只摘采集字段，`command_acks` 必须原样带给网关。
    #[tokio::test]
    async fn command_acks_survive_the_downgrade() {
        let (_outcome, hits) = post_with_server(vec![STATUS_UNPROCESSABLE, STATUS_ACCEPTED]).await;
        assert_eq!(hits.len(), 2);
        assert!(
            hits[1].contains("\"command_id\":\"cmd-1\""),
            "降级副本必须保留命令回执：{}",
            hits[1]
        );
    }

    /// 滚动升级的常态是「agentd 先发、网关还旧」：降级重发必须把机器留在线。
    #[tokio::test]
    async fn a_rejected_status_report_is_retried_with_the_legacy_body() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let endpoint = format!("http://{}", listener.local_addr().expect("addr"));
        let server = tokio::spawn(async move {
            // 第一份：新形状，旧网关按 `deny_unknown_fields` 拒。
            let (mut socket, _) = listener.accept().await.expect("accept 1");
            let first = read_http_request(&mut socket).await;
            assert!(first.contains("\"prerequisites\""), "{first}");
            assert!(first.contains("\"reasons\""), "{first}");
            socket
                .write_all(
                    b"HTTP/1.1 422 Unprocessable Entity\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
                )
                .await
                .expect("write 1");
            // 第二份：降级形状，网关接受。
            let (mut socket, _) = listener.accept().await.expect("accept 2");
            let second = read_http_request(&mut socket).await;
            for key in ["prerequisites", "result", "reasons"] {
                assert!(!second.contains(key), "{key} must be gone: {second}");
            }
            assert!(
                second.contains("\"status\":\"unknown\""),
                "legacy status must survive the downgrade: {second}"
            );
            socket
                .write_all(
                    b"HTTP/1.1 202 Accepted\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
                )
                .await
                .expect("write 2");
        });

        let report: AgentStatusReport =
            serde_json::from_value(status_body_with_new_collection_fields())
                .expect("decode status report");
        let outcome = post_status_report(
            &reqwest::Client::new(),
            &format!("{endpoint}/api/v1/agent/status"),
            &endpoint,
            &report,
            false,
        )
        .await;
        server.await.expect("server task");
        assert!(
            outcome.latency_ms.is_some(),
            "降级后的上报必须算送达（否则机器会变离线）"
        );
    }

    #[tokio::test]
    async fn report_status_ack_carries_commands() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let endpoint = format!("http://{}", listener.local_addr().expect("addr"));
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let _ = read_http_request(&mut socket).await;
            let body = r#"{"agent_id":"agent-x","instance_id":"instance-x","acknowledged_at":"t","commands":[{"command_id":"c-1","requested_at_ms":1700000000000,"kind":"refresh_facts"}]}"#;
            let response = format!(
                "HTTP/1.1 202 Accepted\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            socket.write_all(response.as_bytes()).await.expect("write");
        });

        let mut config = test_config();
        config.control_plane.endpoint = Some(endpoint);
        let outcome = report_status_to_control_plane(
            &config,
            None,
            None,
            None,
            None,
            &AppliedWorkGrant::default(),
            &AppliedUplink::default(),
            &UplinkHealth::default(),
            None,
            &[],
            false,
        )
        .await;
        server.await.expect("server task");

        assert!(outcome.latency_ms.is_some());
        assert_eq!(
            outcome.commands,
            vec![AgentCommand {
                command_id: "c-1".to_string(),
                requested_at_ms: 1_700_000_000_000,
                kind: command_kind::REFRESH_FACTS.to_string(),
                params: String::new(),
            }]
        );
    }

    #[tokio::test]
    async fn report_status_sends_command_acks() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let endpoint = format!("http://{}", listener.local_addr().expect("addr"));
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let request = read_http_request(&mut socket).await;
            assert!(
                request.contains("\"command_acks\":[")
                    && request.contains("\"command_id\":\"c-1\"")
                    && request.contains("\"outcome\":\"succeeded\""),
                "{request}"
            );
            let response =
                "HTTP/1.1 202 Accepted\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";
            socket.write_all(response.as_bytes()).await.expect("write");
        });

        let mut config = test_config();
        config.control_plane.endpoint = Some(endpoint);
        let acks = [AgentCommandAck {
            command_id: "c-1".to_string(),
            outcome: command_outcome::SUCCEEDED.to_string(),
            detail: String::new(),
        }];
        let outcome = report_status_to_control_plane(
            &config,
            None,
            None,
            None,
            None,
            &AppliedWorkGrant::default(),
            &AppliedUplink::default(),
            &UplinkHealth::default(),
            None,
            &acks,
            false,
        )
        .await;
        server.await.expect("server task");
        assert!(outcome.latency_ms.is_some());
    }

    #[tokio::test]
    async fn report_status_omits_command_acks_when_empty() {
        // 兼容旧网关（`deny_unknown_fields`）：没有结果时字段必须不出现。
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let endpoint = format!("http://{}", listener.local_addr().expect("addr"));
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let request = read_http_request(&mut socket).await;
            assert!(
                !request.contains("command_acks"),
                "没有结果时必须省略该字段（旧网关会整份拒收）: {request}"
            );
            let response =
                "HTTP/1.1 202 Accepted\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";
            socket.write_all(response.as_bytes()).await.expect("write");
        });

        let mut config = test_config();
        config.control_plane.endpoint = Some(endpoint);
        let outcome = report_status_to_control_plane(
            &config,
            None,
            None,
            None,
            None,
            &AppliedWorkGrant::default(),
            &AppliedUplink::default(),
            &UplinkHealth::default(),
            None,
            &[],
            false,
        )
        .await;
        server.await.expect("server task");
        assert!(outcome.latency_ms.is_some());
    }

    #[tokio::test]
    async fn report_status_sends_a_null_policy_version_before_any_policy_arrives() {
        // 没拿到策略表时必须显式送 null，而不是省略字段更不能送 0：
        // 网关那边 0 是「确实生效了第 0 版」，混同会让「谁还没生效」看错。
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let endpoint = format!("http://{}", listener.local_addr().expect("addr"));
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let request = read_http_request(&mut socket).await;
            assert!(
                request.contains("\"discovery_policy_version\":null"),
                "{request}"
            );
            let response =
                "HTTP/1.1 202 Accepted\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";
            socket.write_all(response.as_bytes()).await.expect("write");
        });

        let mut config = test_config();
        config.control_plane.endpoint = Some(endpoint);
        let outcome = report_status_to_control_plane(
            &config,
            None,
            None,
            None,
            None,
            &AppliedWorkGrant::default(),
            &AppliedUplink::default(),
            &UplinkHealth::default(),
            None,
            &[],
            false,
        )
        .await;
        server.await.expect("server task");
        assert!(outcome.latency_ms.is_some());
    }

    // ── 实际生效的上送状态上报 ───────────────────────────────────────

    /// 造一份「已应用了某个 grant」的运行时（同 `control/uplink.rs` 里测试的用法）。
    fn applied_uplink(grant: AgentUplinkGrant) -> AppliedUplink {
        let mut applied = AppliedUplink::default();
        applied.observe(UplinkFetch::Granted(grant));
        applied
    }

    /// 控制面**明确待命**（`enabled = false`）：生效总闸关，且来源是 `grant`（而不是 `local`）。
    /// 平台要靠这个来源区分「控制面没启用」与「启用了但 agent 没听从」（后者才是故障）。
    #[test]
    fn a_standby_grant_reports_source_grant_and_no_target() {
        let config = test_config();
        let uplink = applied_uplink(AgentUplinkGrant::standby(
            "2026-09-26T00:00:00Z".to_string(),
        ));
        let state = build_uplink_state(&config, &uplink, &UplinkHealth::default());
        assert!(!state.enabled);
        assert_eq!(state.source, "grant");
        assert_eq!(state.target, None);
    }

    /// 授权带目标时**强制 tcp**：即使本机 `kind = "file"`，生效的也是 tcp，目标就是 grant 给的
    /// `host:port`。这与 `effective_output` 的覆盖规则必须是同一份，否则平台看到的是假状态。
    #[test]
    fn an_enabled_grant_forces_tcp_over_a_local_file_output() {
        let mut config = test_config();
        config.telemetry.logs.output.kind = "file".to_string();
        let uplink = applied_uplink(AgentUplinkGrant::enabled_at(
            "10.0.1.9".to_string(),
            9000,
            "2026-09-26T00:00:00Z".to_string(),
        ));
        let state = build_uplink_state(&config, &uplink, &UplinkHealth::default());
        assert!(state.enabled);
        assert_eq!(state.source, "grant");
        assert_eq!(state.kind, "tcp");
        assert_eq!(state.target.as_deref(), Some("10.0.1.9:9000"));
    }

    /// 未下发（`AppliedUplink::default()`）：来源是 `local`，输出完全由本机配置决定 ——
    /// 本机 `file` 时没有 tcp 目标可报。
    #[test]
    fn without_a_grant_the_local_config_is_the_source() {
        let mut config = test_config();
        config.telemetry.logs.output.kind = "file".to_string();
        let state =
            build_uplink_state(&config, &AppliedUplink::default(), &UplinkHealth::default());
        assert_eq!(state.source, "local");
        assert_eq!(state.kind, "file");
        assert_eq!(state.target, None);
    }

    /// 出口写失败是否**尚未恢复**随状态上报：记过失败 → true；真的又发出去了 → false。
    #[test]
    fn the_uplink_state_reflects_an_unrecovered_write_failure() {
        let config = test_config();
        let uplink = AppliedUplink::default();

        let mut health = UplinkHealth::default();
        health.note_tick(true, false);
        let failing = build_uplink_state(&config, &uplink, &health);
        assert!(failing.output_write_failing);

        // 只有「真的发出去了」才算恢复（`note_tick(false, true)`），与 `UplinkHealth` 的语义一致。
        health.note_tick(false, true);
        let recovered = build_uplink_state(&config, &uplink, &health);
        assert!(!recovered.output_write_failing);
    }

    /// 生效上送状态必须**真的进入**上送的报告体（不是构造了却忘了接上 `AgentStatusReport`）。
    #[tokio::test]
    async fn report_status_carries_the_effective_uplink_state() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let endpoint = format!("http://{}", listener.local_addr().expect("addr"));
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let request = read_http_request(&mut socket).await;
            assert!(
                request.contains(
                    "\"uplink_state\":{\"enabled\":true,\"kind\":\"tcp\",\"target\":\"10.0.1.9:9000\",\"source\":\"grant\",\"output_write_failing\":false}"
                ),
                "{request}"
            );
            let response =
                "HTTP/1.1 202 Accepted\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";
            socket.write_all(response.as_bytes()).await.expect("write");
        });

        let mut config = test_config();
        config.control_plane.endpoint = Some(endpoint);
        let uplink = applied_uplink(AgentUplinkGrant::enabled_at(
            "10.0.1.9".to_string(),
            9000,
            "2026-09-26T00:00:00Z".to_string(),
        ));
        let outcome = report_status_to_control_plane(
            &config,
            None,
            None,
            None,
            None,
            &AppliedWorkGrant::default(),
            &uplink,
            &UplinkHealth::default(),
            None,
            &[],
            false,
        )
        .await;
        server.await.expect("server task");
        assert!(outcome.latency_ms.is_some());
    }

    /// D7：能力清单必须**真的进**上送报文（不是构造了却忘了接上 `AgentStatusReport`）。
    #[tokio::test]
    async fn report_status_carries_the_logs_capabilities() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let endpoint = format!("http://{}", listener.local_addr().expect("addr"));
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let request = read_http_request(&mut socket).await;
            // 不光看字串：把报文体**真解一遍**，确认能回到 `AgentStatusReport` 且
            // 清单与契约常量逐项相等（少一项就会让某个面在派活时被静默裁掉）。
            let body = request
                .split_once("\r\n\r\n")
                .map(|(_, body)| body)
                .expect("status report has a body");
            let report: AgentStatusReport =
                serde_json::from_str(body).expect("status report decodes");
            let logs = report.logs_capabilities.expect("logs_capabilities present");
            assert_eq!(
                logs.file_inputs,
                vec![
                    FILE_INPUT_ABSOLUTE_PATH.to_string(),
                    FILE_INPUT_GLOB.to_string()
                ]
            );
            assert_eq!(
                logs.multiline_modes,
                MULTILINE_MODES
                    .iter()
                    .map(|mode| mode.to_string())
                    .collect::<Vec<_>>()
            );
            assert_eq!(
                logs.exporters,
                crate::telemetry::exporters::EXPORTERS
                    .iter()
                    .map(|def| def.id.to_string())
                    .collect::<Vec<_>>()
            );
            // 本版真没有的能力不报（多报比漏报更糟：网关会据此派活）。
            assert!(logs.parsers.is_empty() && logs.watcher_modes.is_empty());
            // 调查能力同一份报文里带上：网关必须在**入队前**就知道这台机器会不会这道题。
            let capabilities = report
                .investigation_capabilities
                .expect("investigation_capabilities present");
            assert_eq!(
                capabilities.surfaces,
                crate::investigate::TOPICS
                    .iter()
                    .filter(|topic| crate::investigate::topic_supported_here(topic))
                    .map(|topic| topic.to_string())
                    .collect::<Vec<_>>()
            );
            let response =
                "HTTP/1.1 202 Accepted\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";
            socket.write_all(response.as_bytes()).await.expect("write");
        });

        let mut config = test_config();
        config.control_plane.endpoint = Some(endpoint);
        let uplink = applied_uplink(AgentUplinkGrant::enabled_at(
            "10.0.1.9".to_string(),
            9000,
            "2026-09-26T00:00:00Z".to_string(),
        ));
        let outcome = report_status_to_control_plane(
            &config,
            None,
            None,
            None,
            None,
            &AppliedWorkGrant::default(),
            &uplink,
            &UplinkHealth::default(),
            None,
            &[],
            false,
        )
        .await;
        server.await.expect("server task");
        assert!(outcome.latency_ms.is_some());
    }

    // ── 事实摘要上送 ─────────────────────────────────────────────────

    fn fact_summary_state_dir(name: &str) -> std::path::PathBuf {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("duration")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("warp-insight-fact-summary-{name}-{suffix}"));
        std::fs::create_dir_all(&dir).expect("create state dir");
        dir
    }

    fn draft(executables: &[&str]) -> fact_summary::FactSummaryDraft {
        fact_summary::FactSummaryDraft {
            revision: 7,
            observed_at: "2026-09-22T00:00:00Z".to_string(),
            os: "macos".to_string(),
            arch: "arm64".to_string(),
            process_count: executables.len() as i64,
            process_executables: executables.iter().map(|value| value.to_string()).collect(),
            packages: Vec::new(),
            listen_ports: Vec::new(),
            probed_paths: Vec::new(),
            present_paths: Vec::new(),
            host_id: "machine-id".to_string(),
            host_name: "demo-host".to_string(),
            network_addresses: vec!["en0 192.168.1.5/24".to_string()],
            service_units: Vec::new(),
            container_names: Vec::new(),
        }
    }

    /// 种一份「上次尝试在 `last_attempt_at_ms`」的节流状态。
    async fn seeded_attempt(state_dir: &Path, last_attempt_at_ms: i64) {
        fact_report::store_async(
            &fact_report::path_for(state_dir),
            &fact_report::FactReportState { last_attempt_at_ms },
        )
        .await
        .expect("seed state");
    }

    async fn loaded_attempt(state_dir: &Path) -> i64 {
        fact_report::load_async(&fact_report::path_for(state_dir))
            .await
            .expect("load state")
            .expect("state recorded")
            .last_attempt_at_ms
    }

    /// 断言短窗口内没有任何连接进来。loopback 上真发了就会立刻排队，
    /// 而调用方是 await 到底的，所以这个断言不靠“抢时间”。
    async fn assert_no_request(listener: &TcpListener) {
        match tokio::time::timeout(Duration::from_millis(200), listener.accept()).await {
            Err(_elapsed) => {}
            Ok(Ok(_)) => panic!("unexpected fact summary request was sent"),
            Ok(Err(err)) => panic!("accept failed: {err}"),
        }
    }

    /// 把 `len` 分帧的拼接文本拆成单帧（`{len} {frame}{len} {frame}`）。
    fn split_len_frames(body: &str) -> Vec<&str> {
        let mut frames = Vec::new();
        let mut rest = body;
        while !rest.is_empty() {
            let Some((len, tail)) = rest.split_once(' ') else {
                break;
            };
            let Ok(len) = len.parse::<usize>() else {
                break;
            };
            if len == 0 || tail.len() < len {
                break;
            }
            frames.push(&tail[..len]);
            rest = &tail[len..];
        }
        frames
    }

    /// 收**一帧**后返回文本（正文自带的 `\n` 会原样出现在 `len` 前缀之后）。
    ///
    /// 不读到 EOF：sink 会把连接留着复用，读 EOF 会挂到测试结束。
    fn frame_server(listener: TcpListener) -> tokio::task::JoinHandle<String> {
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
                if body.contains(&b'\n') {
                    break;
                }
            }
            String::from_utf8_lossy(&body).into_owned()
        })
    }

    fn tcp_sink(port: u16) -> TelemetryRecordSink {
        TelemetryRecordSink::Tcp(TcpRecordSink::new(
            "127.0.0.1".to_string(),
            port,
            TcpFraming::Line,
        ))
    }

    /// 一个确定没人监听的端口：`bind` 后立刻 drop，端口即被释放。
    async fn closed_port() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        listener.local_addr().expect("addr").port()
    }

    /// 走共用的 `test_config()` + 自己的 seq 状态，把六个参数收成一个调用。
    async fn report_fact(
        sink: &mut TelemetryRecordSink,
        state_dir: &Path,
        summary: &fact_summary::FactSummaryDraft,
    ) -> RuntimeResult<bool> {
        let seq_path = log_seq_state::path_for(state_dir);
        let mut next_seq = log_seq_state::load_or_default_async(&seq_path)
            .await
            .unwrap_or(0);
        report_fact_summary(
            sink,
            &test_config(),
            state_dir,
            summary,
            &mut next_seq,
            &seq_path,
        )
        .await
    }

    #[tokio::test]
    async fn fact_summary_sends_an_obsfact_frame_over_the_uplink() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let server = frame_server(listener);

        let state_dir = fact_summary_state_dir("periodic");
        let mut sink = tcp_sink(port);
        let summary = draft(&["/usr/bin/xcodebuild"]);
        let reported = report_fact(&mut sink, &state_dir, &summary)
            .await
            .expect("report");
        let frame = server.await.expect("server task");

        assert!(reported);
        // 帧标记 + 信封：身份在信封里（`agent`），正文里也有一份用于交叉核对。
        assert!(
            frame.contains(" OBSFACT: "),
            "frame missing marker: {frame}"
        );
        assert!(frame.contains("\"agent\":\"agent-x\""));
        assert!(frame.contains("\"seq\":0"));
        // 正文是契约对象**原样透传**（订阅端按 wist-contracts 解析）。
        assert!(frame.contains("\"agent_id\":\"agent-x\""));
        assert!(frame.contains("\"instance_id\":\"instance-x\""));
        assert!(frame.contains("\"kind\":\"report_agent_fact_summary\""));
        // 声明用的是与网关同源的实现（版本前缀 fact-v3）。
        assert!(frame.contains("\"content_digest\":\"fact-v4:sha256:"));
        assert!(frame.contains("\"process_executables\":[\"/usr/bin/xcodebuild\"]"));
        assert!(frame.contains("\"process_count\":1"));
        // 路径探测结果随摘要上送（参与内容摘要，与「没探测」区分开）。
        assert!(frame.contains("\"probed_paths\":[]"));
        assert!(frame.contains("\"present_paths\":[]"));
        // 主机标识与网卡地址随摘要一起上去（留痕/展示，不进内容摘要）。
        assert!(frame.contains("\"host_id\":\"machine-id\""));
        assert!(frame.contains("\"host_name\":\"demo-host\""));
        assert!(frame.contains("\"network_addresses\":[\"en0 192.168.1.5/24\"]"));
        assert!(frame.contains("\"revision\":7"));
        assert!(frame.contains("\"observed_at\":\"2026-09-22T00:00:00Z\""));
        // 走数据面就不应该再出现控制面那条路的东西（端点/凭据）。
        assert!(!frame.to_lowercase().contains("authorization"));
        assert!(!frame.contains("/api/v1/agent/facts"));

        assert!(loaded_attempt(&state_dir).await > 0);
        assert!(summary.content_digest().starts_with("fact-v4:sha256:"));
    }

    #[tokio::test]
    async fn fact_summary_fails_loudly_when_the_uplink_is_not_tcp() {
        // 文件输出只承载日志（本地调试）：事实发不出去必须**报错**，不能像指标那样静默跳过 ——
        // “数据面上行没开”会让网关永远拿不到事实（推断与清单全空），而这种故障两侧都不显形。
        let state_dir = fact_summary_state_dir("file-only");
        let mut sink = TelemetryRecordSink::File(FileRecordSink::new(PathBuf::from(
            "fact-should-not-be-written.ndjson",
        )));
        let result = report_fact(&mut sink, &state_dir, &draft(&["/usr/bin/xcodebuild"])).await;
        let err = result.expect_err("file sink must reject fact frames");
        assert!(
            err.to_string().contains("kind = \"tcp\""),
            "error should point at the config knob: {err}"
        );
        // 这次尝试仍然被记下：配置错也不会变成每 3s 一条日志。
        assert!(loaded_attempt(&state_dir).await > 0);
    }

    /// 待命（`enabled = false`）**也要推进程列表**。
    ///
    /// 为什么必须钉住：新装的机器在被派活之前，网关只能靠事实摘要推断「这台机器是什么」，
    /// 否则连「该派什么活」都定不下来 —— 实测就是「新装了什么也干不了」的死锁。
    /// 上送目标（tcp）在安装时就已设好，所以待命期也能把它发出去。
    #[tokio::test]
    async fn a_standby_tick_still_reports_the_fact_summary() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let server = frame_server(listener);

        let root = local_state_dir("standby-fact");
        let mut config = test_config();
        config.paths.root_dir = root.display().to_string();
        config.paths.run_dir = root.join("run").display().to_string();
        config.paths.state_dir = root.join("state").display().to_string();
        config.paths.log_dir = root.join("log").display().to_string();
        // 待命：本机总闸关掉（安装模板就是这个），且控制面没派活。
        config.telemetry.logs.output.enabled = false;
        // 但上送地址已在（安装时管理面已设），事实帧就得靠它出去。
        // 这里用本机明文测试服务：关闭托管模式（否则托管模式会自动上数据面 mTLS）。
        config.control_plane.enabled = false;
        config.telemetry.logs.output.kind = "tcp".to_string();
        config.telemetry.logs.output.tcp.addr = "127.0.0.1".to_string();
        config.telemetry.logs.output.tcp.port = port;

        let loop_ctx = DaemonLoop {
            config: &config,
            exec_bin: ::std::path::Path::new(""),
            upgrader_bin: ::std::path::Path::new(""),
            config_dir: ::std::path::Path::new(""),
        };
        let mut discovery_runtime = DiscoveryRuntime::new(discovery_probes());
        run_once_with_failure_cache(
            &loop_ctx,
            None,
            None,
            None,
            &mut discovery_runtime,
            &AppliedWorkGrant::default(),
            &AppliedUplink::default(),
            None,
            None,
            &mut TelemetrySinkSlot::default(),
            None,
            None,
            false,
            false,
            false,
            None,
        )
        .await
        .expect("standby tick");

        let frame = server.await.expect("server task");
        assert!(
            frame.contains(" OBSFACT: "),
            "待命必须仍把进程列表推出去: {frame}"
        );
        assert!(frame.contains("\"agent_id\":\"agent-x\""));
    }

    /// 待命 + 本机 `file` 输出（连上送地址都没设）：事实无处可去，**静默跳过**而不是报错 ——
    /// 旧实现正是这里每 5 分钟一行 `fact summary uplink failed`（把正常待命报成故障）。
    #[tokio::test]
    async fn a_standby_tick_with_a_file_output_sends_nothing() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");

        let root = local_state_dir("standby-file");
        let mut config = test_config();
        config.paths.root_dir = root.display().to_string();
        config.paths.run_dir = root.join("run").display().to_string();
        config.paths.state_dir = root.join("state").display().to_string();
        config.paths.log_dir = root.join("log").display().to_string();
        config.telemetry.logs.output.enabled = false;
        // `test_config()` 默认 kind = "file"：没有可发的目标。
        assert_eq!(config.telemetry.logs.output.kind, "file");

        let loop_ctx = DaemonLoop {
            config: &config,
            exec_bin: ::std::path::Path::new(""),
            upgrader_bin: ::std::path::Path::new(""),
            config_dir: ::std::path::Path::new(""),
        };
        let mut discovery_runtime = DiscoveryRuntime::new(discovery_probes());
        run_once_with_failure_cache(
            &loop_ctx,
            None,
            None,
            None,
            &mut discovery_runtime,
            &AppliedWorkGrant::default(),
            &AppliedUplink::default(),
            None,
            None,
            &mut TelemetrySinkSlot::default(),
            None,
            None,
            false,
            false,
            false,
            None,
        )
        .await
        .expect("standby tick");

        assert_no_request(&listener).await;
    }

    #[tokio::test]
    async fn fact_summary_reports_even_when_the_content_is_unchanged() {
        // agentd 不做本地判重：只要过了下限，内容一模一样也照发。
        // （以前的实现会因「摘要没变」静默跳过；一旦本地算法或状态退化那就是永久漏报。）
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let state_dir = fact_summary_state_dir("unchanged");
        seeded_attempt(&state_dir, now_ts_ms() - FACT_REPORT_MIN_INTERVAL_MS - 1).await;

        let mut sink = tcp_sink(port);
        let summary = draft(&["/usr/bin/xcodebuild"]);

        let (reported, frame) = tokio::join!(
            report_fact(&mut sink, &state_dir, &summary),
            frame_server(listener)
        );
        assert!(reported.expect("report ok"));
        assert!(frame.expect("server task").contains(" OBSFACT: "));
        let after_first = loaded_attempt(&state_dir).await;

        // 第二次立刻再调：刚写过尝试时刻 → 这次才被下限拦住，且**不改写**状态
        // （改写了会把重试窗口往后推，变成“越重试越晚”）。
        let second = report_fact(&mut sink, &state_dir, &summary)
            .await
            .expect("second report");
        assert!(!second);
        assert_eq!(loaded_attempt(&state_dir).await, after_first);
    }

    #[tokio::test]
    async fn fact_summary_respects_the_minimum_interval() {
        // 刚刚才送过：这次不发，且不能改写状态（否则重试窗口会被推后）。
        let state_dir = fact_summary_state_dir("interval");
        let seeded = now_ts_ms() - 1_000;
        seeded_attempt(&state_dir, seeded).await;

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let mut sink = tcp_sink(port);
        let reported = report_fact(&mut sink, &state_dir, &draft(&["/usr/bin/xcodebuild"]))
            .await
            .expect("report");

        assert!(!reported);
        assert_no_request(&listener).await;
        assert_eq!(loaded_attempt(&state_dir).await, seeded);
    }

    #[tokio::test]
    async fn fact_summary_records_the_attempt_even_when_the_send_fails() {
        // 数据面不在：发不出去也要记下这次尝试 —— 否则服务宕机时会每 tick（3s）重试。
        // 与旧版“网关回 500”同一个不变式，只是失败形式换成 TCP 连不上。
        let state_dir = fact_summary_state_dir("failed");
        let mut sink = tcp_sink(closed_port().await);
        let result = report_fact(&mut sink, &state_dir, &draft(&["/usr/bin/xcodebuild"])).await;
        assert!(
            result.is_err(),
            "send to a closed port must surface as an error"
        );
        assert!(loaded_attempt(&state_dir).await > 0);
    }

    #[tokio::test]
    async fn fact_summary_respects_a_rolled_back_clock() {
        // 状态里的尝试时刻在未来（墙钟回拨 / 状态损坏）→ 放行，不能被节流按死。
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let state_dir = fact_summary_state_dir("rolled-back");
        let future_ms = now_ts_ms() + 10 * FACT_REPORT_MIN_INTERVAL_MS;
        seeded_attempt(&state_dir, future_ms).await;

        let mut sink = tcp_sink(port);
        let summary = draft(&["/usr/bin/xcodebuild"]);

        let (reported, frame) = tokio::join!(
            report_fact(&mut sink, &state_dir, &summary),
            frame_server(listener)
        );
        assert!(reported.expect("report ok"));
        assert!(frame.expect("server task").contains(" OBSFACT: "));
    }

    #[tokio::test]
    async fn fact_summary_recovers_from_a_corrupt_state_file() {
        // 状态文件坏掉不能永久停摆：fail-open，照常发送并成功重写状态（自愈）。
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let state_dir = fact_summary_state_dir("corrupt");
        let state_path = fact_report::path_for(&state_dir);
        tokio::fs::write(&state_path, b"{ this is not json")
            .await
            .expect("write corrupt state");

        let mut sink = tcp_sink(port);
        let summary = draft(&["/usr/bin/xcodebuild"]);

        let (reported, frame) = tokio::join!(
            report_fact(&mut sink, &state_dir, &summary),
            frame_server(listener)
        );
        assert!(reported.expect("report ok (fail-open)"));
        assert!(frame.expect("server task").contains(" OBSFACT: "));

        assert!(loaded_attempt(&state_dir).await > 0);
    }

    #[tokio::test]
    async fn fact_summary_state_ignores_superseded_fields() {
        // 老版本的状态文件带 content_digest / reported_at；反序列化必须兼容（不报错），
        // 因为读到坏 JSON 会 fail-open，但那会把下限让出去、每次 tick 都发。
        let state_dir = fact_summary_state_dir("legacy-fields");
        let state_path = fact_report::path_for(&state_dir);
        tokio::fs::write(
            &state_path,
            br#"{"content_digest":"sha256:old","reported_at":"2026-09-01T00:00:00Z","reported_at_ms":1000,"last_attempt_at_ms":1234}"#,
        )
        .await
        .expect("write legacy state");

        assert_eq!(loaded_attempt(&state_dir).await, 1234);
    }

    #[tokio::test]
    async fn fact_summary_is_skipped_without_an_agent_id() {
        // 信封里的身份是自称的，但它仍然必需：没有 agent_id 就无从表达「这是谁的观测」。
        // （控制面凭据**不再**是前提 —— 帧走数据面，身份校验尚未落地，见计划 §9 风险行。）
        let state_dir = fact_summary_state_dir("unenrolled");
        let seq_path = log_seq_state::path_for(&state_dir);
        let mut next_seq = 0;
        let mut config = test_config();
        config.agent.agent_id = None;
        let mut sink = tcp_sink(closed_port().await);
        let reported = report_fact_summary(
            &mut sink,
            &config,
            &state_dir,
            &draft(&["/usr/bin/xcodebuild"]),
            &mut next_seq,
            &seq_path,
        )
        .await
        .expect("report");
        assert!(!reported);
        assert!(
            fact_report::load_async(&fact_report::path_for(&state_dir))
                .await
                .expect("load state")
                .is_none(),
            "缺少 agent_id 时不应记录尝试"
        );
    }

    // ── 原文发现快照（DSNAP）上送 ──────────────────────────

    /// 一份最小但真实的快照：一个 host 资源，足够验证信封与正文契约。
    fn draft_snapshot(revision: i64) -> DiscoverySnapshot {
        let mut snapshot = DiscoverySnapshot::new(
            format!("discovery:{revision}:2026-10-25T00:00:00Z"),
            revision,
            "2026-10-25T00:00:00Z".to_string(),
        );
        snapshot
            .resources
            .push(wist_contracts::discovery::DiscoveredResource {
                resource_id: "hostname:node-1".to_string(),
                kind: "host".to_string(),
                origin_idx: 0,
                attributes: std::collections::BTreeMap::from([(
                    "host.name".to_string(),
                    "node-1".to_string(),
                )]),
                discovered_at: "2026-10-25T00:00:00Z".to_string(),
                last_seen_at: "2026-10-25T00:00:00Z".to_string(),
                health: "healthy".to_string(),
                source: "host".to_string(),
            });
        snapshot
    }

    #[test]
    fn discovery_snapshot_interval_clamps_to_the_floor() {
        // 配 0 / 1 / 59 都按 60s 走：一块 800 KB 的帧不能因手滑配置打到秒级。
        for configured in [0u64, 1, 59] {
            assert_eq!(
                discovery_snapshot_interval(configured),
                Duration::from_secs(60),
                "configured={configured}"
            );
        }
        assert_eq!(discovery_snapshot_interval(60), Duration::from_secs(60));
        assert_eq!(discovery_snapshot_interval(300), Duration::from_secs(300));
    }

    #[test]
    fn discovery_snapshot_is_due_on_the_first_tick() {
        // 进程刚起来：先补一份当前快照，不让首帧白等一个周期。
        assert!(discovery_snapshot_due(None, Duration::from_secs(300)));
    }

    #[test]
    fn discovery_snapshot_is_not_due_inside_the_interval() {
        let interval = Duration::from_secs(300);
        assert!(!discovery_snapshot_due(Some(Instant::now()), interval));
        // 机器刚启动 / 沙箱里单调时钟很年轻时 `checked_sub` 会是 `None`：跳过而不是 panic。
        let Some(recent) = Instant::now().checked_sub(Duration::from_secs(10)) else {
            return;
        };
        assert!(!discovery_snapshot_due(Some(recent), interval));
    }

    #[test]
    fn forced_fact_refresh_sends_an_immediate_snapshot_but_respects_the_uplink_gate() {
        let interval = Duration::from_secs(300);
        let recent = Some(Instant::now());
        // 刚发过也强制发（事件发现要马上看到重采后的清单）。
        assert!(discovery_snapshot_should_send(true, true, recent, interval));
        // 没有强制时仍然按周期节流。
        assert!(!discovery_snapshot_should_send(
            true, false, recent, interval
        ));
        // 上送开关/授权/输出不生效时，强制也不能绕过。
        assert!(!discovery_snapshot_should_send(
            false, true, recent, interval
        ));
        assert!(!discovery_snapshot_should_send(
            false, false, None, interval
        ));
        // 未强制但已到周期（或首拍）仍然放行。
        assert!(discovery_snapshot_should_send(true, false, None, interval));
        let Some(past) = Instant::now().checked_sub(interval + Duration::from_secs(1)) else {
            return;
        };
        assert!(discovery_snapshot_should_send(
            true,
            false,
            Some(past),
            interval
        ));
    }

    #[test]
    fn discovery_snapshot_is_due_once_the_interval_elapses() {
        let interval = Duration::from_secs(300);
        let Some(boundary) = Instant::now().checked_sub(interval) else {
            return;
        };
        // 边界本身放行：`>=` 而不是 `>`。
        assert!(discovery_snapshot_due(Some(boundary), interval));
        let Some(past) = Instant::now().checked_sub(interval + Duration::from_secs(1)) else {
            return;
        };
        assert!(discovery_snapshot_due(Some(past), interval));
    }

    #[tokio::test]
    async fn discovery_snapshot_report_sends_a_dsnap_frame_parsable_as_the_contract() {
        // 这一帧的消费者是 wist-atlas 适配器，它按 `wist-contracts` 解析正文而不猜形状。
        // 所以断言必须回放到 `DiscoveryReport` 本体上，而不是只看有没有 `kind` 字段。
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let state_dir = fact_summary_state_dir("dsnap-frame");
        let seq_path = log_seq_state::path_for(&state_dir);
        let mut next_seq = 3u64;
        let mut sink = tcp_sink(port);
        let config = test_config();
        let snapshot = draft_snapshot(9);

        let (result, frame) = tokio::join!(
            report_discovery_snapshot(&mut sink, &config, &snapshot, &mut next_seq, &seq_path),
            frame_server(listener)
        );
        result.expect("report ok");

        let frame = frame.expect("server task");
        assert!(frame.ends_with('\n'), "line framing must terminate once");
        assert_eq!(frame.matches(" DSNAP: ").count(), 1);
        let (envelope, body) = frame.split_once(" DSNAP: ").expect("DSNAP marker");
        let envelope: serde_json::Value = serde_json::from_str(envelope).expect("envelope json");
        assert_eq!(envelope["agent"], "agent-x");
        assert_eq!(envelope["seq"], 3);
        assert_eq!(envelope["schema"], "v1");

        let report: DiscoveryReport =
            serde_json::from_str(body.trim_end()).expect("body must be the contract object");
        assert_eq!(report.api_version, "v1");
        assert_eq!(report.kind, "report_discovery_snapshot");
        assert_eq!(report.report_mode, DiscoveryReportMode::FullSnapshot);
        assert!(report.report_id.starts_with("disc_agent-x_"));
        assert_eq!(report.agent_id, "agent-x");
        assert_eq!(report.instance_id, "instance-x");
        assert_eq!(report.snapshot_id, "discovery:9:2026-10-25T00:00:00Z");
        assert_eq!(report.revision, 9);
        assert_eq!(report.generated_at, "2026-10-25T00:00:00Z");
        assert_eq!(report.snapshot.resources.len(), 1);
    }

    #[tokio::test]
    async fn discovery_snapshot_report_consumes_one_seq_and_persists_the_high_water() {
        // 原文快照与日志/指标/事实共用同一个 `seq` 空间：取号、先落盘高水位、再发送。
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let state_dir = fact_summary_state_dir("dsnap-seq");
        let seq_path = log_seq_state::path_for(&state_dir);
        let mut next_seq = 7u64;
        let mut sink = tcp_sink(port);
        let config = test_config();
        let snapshot = draft_snapshot(1);

        let (result, _frame) = tokio::join!(
            report_discovery_snapshot(&mut sink, &config, &snapshot, &mut next_seq, &seq_path),
            frame_server(listener)
        );
        result.expect("report ok");

        assert_eq!(next_seq, 8, "一帧只吃一个号");
        assert_eq!(
            log_seq_state::load_or_default_async(&seq_path)
                .await
                .expect("load seq"),
            8,
            "高水位必须先于发送落盘"
        );
    }

    #[tokio::test]
    async fn discovery_snapshot_report_is_skipped_without_an_agent_id() {
        // 信封里的身份是自称的，但它仍然必需：没有 agent_id 就无从表达「这是谁的快照」。
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let state_dir = fact_summary_state_dir("dsnap-unenrolled");
        let seq_path = log_seq_state::path_for(&state_dir);
        let mut next_seq = 0u64;
        let mut config = test_config();
        config.agent.agent_id = None;
        let mut sink = tcp_sink(port);
        let snapshot = draft_snapshot(1);

        send_discovery_snapshot_report(
            &mut sink,
            &config,
            Some(&snapshot),
            &mut next_seq,
            &seq_path,
        )
        .await;

        assert_eq!(next_seq, 0, "缺 agent_id 时不应消耗 seq");
        assert!(!seq_path.exists(), "缺 agent_id 时不应写 seq 高水位");
        assert_no_request(&listener).await;
    }

    #[tokio::test]
    async fn discovery_snapshot_report_is_skipped_without_a_snapshot() {
        // 首个 tick 可能还没跑出发现结果（探针全挂 / 缓存为空）：静默跳过，且不消耗号。
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let state_dir = fact_summary_state_dir("dsnap-no-snapshot");
        let seq_path = log_seq_state::path_for(&state_dir);
        let mut next_seq = 0u64;
        let mut sink = tcp_sink(port);

        send_discovery_snapshot_report(&mut sink, &test_config(), None, &mut next_seq, &seq_path)
            .await;

        assert_eq!(next_seq, 0);
        assert!(!seq_path.exists());
        assert_no_request(&listener).await;
    }

    #[tokio::test]
    async fn discovery_snapshot_report_failure_still_burns_the_seq() {
        // 与事实摘要同一取舍：号先落盘再发，失败了留一个**可见的空洞**。
        // 反过来（失败就退号）会让同一个号被两帧复用，下游按 (agent, seq) 去重时会误删。
        let state_dir = fact_summary_state_dir("dsnap-dead-plane");
        let seq_path = log_seq_state::path_for(&state_dir);
        let mut next_seq = 0u64;
        let mut sink = tcp_sink(closed_port().await);

        let result = report_discovery_snapshot(
            &mut sink,
            &test_config(),
            &draft_snapshot(1),
            &mut next_seq,
            &seq_path,
        )
        .await;

        assert!(result.is_err(), "发到关闭的端口必须表现为错误");
        assert_eq!(next_seq, 1);
        assert_eq!(
            log_seq_state::load_or_default_async(&seq_path)
                .await
                .expect("load seq"),
            1
        );
    }

    // ── 发现方向策略表拉取 ────────────────────────────────────

    #[tokio::test]
    async fn fetch_discovery_policies_posts_poll_and_parses_the_table() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let endpoint = format!("http://{}", listener.local_addr().expect("addr"));
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let request = read_http_request(&mut socket).await;
            assert!(request.contains("/api/v1/agent/discovery-policies:poll"));
            // 凭据走客户端证书（mTLS）：请求里不再带 Authorization 头。
            assert!(!request.to_lowercase().contains("authorization:"));
            assert!(request.contains("\"kind\":\"poll_discovery_policies\""));
            assert!(request.contains("\"api_version\":\"v1\""));
            assert!(request.contains("\"agent_id\":\"agent-x\""));
            assert!(request.contains("\"instance_id\":\"instance-x\""));
            assert!(request.contains("\"requested_at\":\""));
            let body = r#"{"policy_version":4,"published_at":"2026-09-22T00:00:00Z","policies":[{"aspect":"host","default_interval_seconds":900,"min_interval_seconds":300,"max_interval_seconds":3600,"baseline":true,"enabled_by_default":true,"platforms":["macos","linux"],"yields":"os/arch"}],"probe_paths":["/var/log/postgresql","/var/log/auth.log"],"returned_at":"2026-09-22T00:00:00Z"}"#;
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            socket.write_all(response.as_bytes()).await.expect("write");
        });

        let mut config = test_config();
        config.control_plane.endpoint = Some(endpoint);
        let set = fetch_discovery_policies(&config)
            .await
            .expect("table returned");
        server.await.expect("server task");

        assert_eq!(set.policy_version, 4);
        assert_eq!(set.interval_seconds_for("host"), Some(900));
        // 白名单必须完整带过来：丢了它，`path_exists:` 类的面（数据库 / 容器 stdout）
        // 会因为「从未探测」而永远无法授权。
        assert_eq!(
            set.probe_paths,
            vec![
                "/var/log/postgresql".to_string(),
                "/var/log/auth.log".to_string()
            ]
        );
    }

    #[tokio::test]
    async fn fetch_discovery_policies_returns_none_on_503() {
        // 网关没配策略表就回 503：这是「未配置」而非错误，agentd 必须静默回退到内建周期。
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let endpoint = format!("http://{}", listener.local_addr().expect("addr"));
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let _ = read_http_request(&mut socket).await;
            let response = "HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";
            socket.write_all(response.as_bytes()).await.expect("write");
        });

        let mut config = test_config();
        config.control_plane.endpoint = Some(endpoint);
        let result = fetch_discovery_policies(&config).await;
        server.await.expect("server task");

        assert!(result.is_none());
    }

    #[tokio::test]
    async fn fetch_discovery_policies_returns_none_on_a_malformed_body() {
        // 坏 JSON 既不能 panic，也不能是致命错误 —— 回 None，继续用内建周期采集。
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let endpoint = format!("http://{}", listener.local_addr().expect("addr"));
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let _ = read_http_request(&mut socket).await;
            let body = "{ this is not json";
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            socket.write_all(response.as_bytes()).await.expect("write");
        });

        let mut config = test_config();
        config.control_plane.endpoint = Some(endpoint);
        let result = fetch_discovery_policies(&config).await;
        server.await.expect("server task");

        assert!(result.is_none());
    }

    #[tokio::test]
    async fn fetch_discovery_policies_is_skipped_without_an_endpoint() {
        let mut config = test_config();
        config.control_plane.endpoint = None;
        let result = fetch_discovery_policies(&config).await;
        assert!(result.is_none());
    }

    #[tokio::test]
    async fn report_status_posts_work_state_changes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let endpoint = format!("http://{}", listener.local_addr().expect("addr"));
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let request = read_http_request(&mut socket).await;
            assert!(request.contains("\"work_state_changes\":["));
            assert!(request.contains("\"input_id\":\"app\""));
            assert!(request.contains("\"state\":\"paused\""));
            let response =
                "HTTP/1.1 202 Accepted\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";
            socket.write_all(response.as_bytes()).await.expect("write");
        });

        let mut config = test_config();
        config.control_plane.endpoint = Some(endpoint);
        let changes = Some(vec![wist_api::status::AgentWorkStateChange {
            input_id: "app".to_string(),
            state: wist_api::status::AgentWorkState::Paused,
            reason: "spool over limit".to_string(),
            at: "now".to_string(),
        }]);
        let outcome = report_status_to_control_plane(
            &config,
            Some(12.5),
            Some(3),
            changes,
            None,
            &AppliedWorkGrant::default(),
            &AppliedUplink::default(),
            &UplinkHealth::default(),
            None,
            &[],
            false,
        )
        .await;
        server.await.expect("server task");
        assert!(outcome.latency_ms.is_some());
    }

    /// 一份「手里在采一份日志工作」的本机工作视图（授权折算出一条采集任务）。
    fn grant_with_a_log_task() -> AppliedWorkGrant {
        use wist_contracts::work::{WorkSpecSource, WorkSpecUnit};

        let record = crate::state_store::work::WorkRecord {
            schema_version: crate::state_store::work::SCHEMA_VERSION_V1.to_string(),
            recorded_at: "2026-09-24T00:00:00Z".to_string(),
            gateway_sequence: 9,
            standing: vec![crate::state_store::work::StandingWorkRecord {
                work_id: "work-l".to_string(),
                family: "CrashPanic".to_string(),
                status: "active".to_string(),
                plan_version: 1,
                acknowledged_version: Some(1),
                effective_from: "2026-09-23T00:00:00Z".to_string(),
                units: vec![WorkSpecUnit {
                    unit_id: "linux-crash-panic".to_string(),
                    capability: "collect_logs".to_string(),
                    rule_ref: "r".to_string(),
                    requires_privilege: "root".to_string(),
                    sources: vec![WorkSpecSource {
                        file_metrics: None,
                        event_filter: None,
                        kind: "FileGlob".to_string(),
                        target: "/var/lib/systemd/coredump/core.1".to_string(),
                        multiline: "none".to_string(),
                        exclude_globs: Vec::new(),
                        suffixes: Vec::new(),
                        filters: Default::default(),
                        drop_if_contains: Vec::new(),
                    }],
                    sensitivity: None,
                }],
                tasks: Vec::new(),
            }],
            one_shot: Vec::new(),
            metrics_interval_seconds: Some(15),
        };
        AppliedWorkGrant::restore(&record)
    }

    #[test]
    fn build_local_work_attaches_collection_health_only_when_known() {
        let grant = grant_with_a_log_task();
        let without = build_local_work(&grant, "2026-11-08T00:00:00Z", None);
        assert!(
            without.standing[0].collection.is_none(),
            "没观测就别编一个结论"
        );

        let mut health = collection_health::CollectionHealth::default();
        health.insert_for_test(
            "work-l",
            wist_contracts::local_work::AgentLocalCollection {
                prerequisites: wist_contracts::local_work::collection_prerequisites::READY
                    .to_string(),
                result: wist_contracts::local_work::collection_result::PARTIAL.to_string(),
                reasons: Vec::new(),
                observed_at: "2026-11-08T00:00:00Z".to_string(),
                targets: Vec::new(),
            },
        );
        let with = build_local_work(&grant, "2026-11-08T00:00:00Z", Some(&health));
        let collection = with.standing[0].collection.as_ref().expect("collection");
        assert_eq!(
            collection.result,
            wist_contracts::local_work::collection_result::PARTIAL
        );
    }

    /// 状态上报必须带上**本机工作内容视图**（授权折算出的采集任务），
    /// 而本机 `file_inputs` 已废弃 —— 即使配置里写了，`local_inputs` 也必须恒为空。
    #[tokio::test]
    async fn report_status_carries_the_local_work_view_and_ignores_deprecated_inputs() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let endpoint = format!("http://{}", listener.local_addr().expect("addr"));
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let request = read_http_request(&mut socket).await;
            assert!(request.contains("\"local_work\":{"), "{request}");
            // 授权那半：工作折算出的采集任务（任务 id + 盯的路径）。
            assert!(
                request.contains(
                    "\"tasks\":[{\"input_id\":\"work-CrashPanic-linux-crash-panic\",\"path\":\"/var/lib/systemd/coredump/core.1\""
                ),
                "{request}"
            );
            // 已废弃的本机手工源不得再出现在上报里：写了也不生效，报上去只会让人以为在采。
            assert!(
                request.contains("\"local_inputs\":[]"),
                "file_inputs 已废弃，local_inputs 必须恒空：{request}"
            );
            // 采集结果：和任务清单一起上报，页面才能回答「到底采成没采成」。
            // 新模型字段都在；旧的 `status` / `detail` 已不在新类型里。
            assert!(
                request.contains("\"collection\":{\"prerequisites\":\"ready\""),
                "{request}"
            );
            assert!(request.contains("\"result\":\"failure\""), "{request}");
            assert!(
                request.contains("\"reasons\":[{\"kind\":\"missing_input\""),
                "{request}"
            );
            assert!(
                request.contains("\"detail\":\"source path does not exist\""),
                "{request}"
            );
            let response =
                "HTTP/1.1 202 Accepted\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";
            socket.write_all(response.as_bytes()).await.expect("write");
        });

        let mut config = test_config();
        config.control_plane.endpoint = Some(endpoint);
        config.telemetry.logs.file_inputs =
            vec![crate::config::agent_config::LogFileInputSection {
                input_id: "manual-app".to_string(),
                path: "/var/log/manual.log".to_string(),
                startup_position: "tail".to_string(),
                multiline_mode: "none".to_string(),
                exclude_globs: Vec::new(),
                suffixes: Vec::new(),
                filters: Default::default(),
                drop_if_contains: Vec::new(),
            }];
        let grant = grant_with_a_log_task();
        let mut collection_health = CollectionHealth::default();
        collection_health.insert_for_test(
            "work-l",
            wist_contracts::local_work::AgentLocalCollection {
                prerequisites: wist_contracts::local_work::collection_prerequisites::READY
                    .to_string(),
                result: wist_contracts::local_work::collection_result::FAILURE.to_string(),
                reasons: vec![wist_contracts::local_work::CollectionReason {
                    kind: wist_contracts::local_work::collection_reason_kind::MISSING_INPUT
                        .to_string(),
                    subject: "/var/log/app.log".to_string(),
                    detail: "source path does not exist".to_string(),
                }],
                observed_at: "2026-11-08T00:00:00Z".to_string(),
                targets: Vec::new(),
            },
        );
        let outcome = report_status_to_control_plane(
            &config,
            Some(12.5),
            Some(3),
            None,
            None,
            &grant,
            &AppliedUplink::default(),
            &UplinkHealth::default(),
            Some(&collection_health),
            &[],
            false,
        )
        .await;
        server.await.expect("server task");
        assert!(outcome.latency_ms.is_some());
    }

    #[tokio::test]
    async fn report_status_skips_when_not_enrolled() {
        let mut config = test_config();
        // 未入网：没有正式身份（未注册）→ 不上报。
        config.agent.agent_id = None;
        let outcome = report_status_to_control_plane(
            &config,
            None,
            None,
            None,
            None,
            &AppliedWorkGrant::default(),
            &AppliedUplink::default(),
            &UplinkHealth::default(),
            None,
            &[],
            false,
        )
        .await;
        assert!(outcome.latency_ms.is_none());
    }

    /// 网关回 401 `certificate_revoked` → 上报结果带终态 code（守护循环据此进终态，不每 3s 刷日志）。
    #[tokio::test]
    async fn report_status_flags_revocation_from_the_gateway() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let endpoint = format!("http://{}", listener.local_addr().expect("addr"));
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let _ = read_http_request(&mut socket).await;
            let body = "agent identity rejected: certificate_revoked";
            let response = format!(
                "HTTP/1.1 401 Unauthorized\r\ncontent-type: text/plain\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            socket.write_all(response.as_bytes()).await.expect("write");
        });

        let mut config = test_config();
        config.control_plane.endpoint = Some(endpoint);
        let outcome = report_status_to_control_plane(
            &config,
            None,
            None,
            None,
            None,
            &AppliedWorkGrant::default(),
            &AppliedUplink::default(),
            &UplinkHealth::default(),
            None,
            &[],
            false,
        )
        .await;
        server.await.expect("server task");
        assert_eq!(
            outcome.terminal,
            Some("certificate_revoked"),
            "a 401 certificate_revoked must be terminal"
        );
        assert!(outcome.latency_ms.is_none());
    }

    /// 网关回 401 `unknown_credential`（库里没有这条凭据）→ 同样是**终态**（只能重新注册）。
    #[tokio::test]
    async fn report_status_flags_certificate_mismatch_as_terminal() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let endpoint = format!("http://{}", listener.local_addr().expect("addr"));
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let _ = read_http_request(&mut socket).await;
            let body = "agent identity rejected: certificate_mismatch";
            let response = format!(
                "HTTP/1.1 401 Unauthorized\r\ncontent-type: text/plain\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            socket.write_all(response.as_bytes()).await.expect("write");
        });

        let mut config = test_config();
        config.control_plane.endpoint = Some(endpoint);
        let outcome = report_status_to_control_plane(
            &config,
            None,
            None,
            None,
            None,
            &AppliedWorkGrant::default(),
            &AppliedUplink::default(),
            &UplinkHealth::default(),
            None,
            &[],
            false,
        )
        .await;
        server.await.expect("server task");
        assert_eq!(outcome.terminal, Some("certificate_mismatch"));
        assert!(outcome.latency_ms.is_none());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_resource_measurements_return_values() {
        let memory = current_memory_bytes().expect("current_memory_bytes on macos");
        assert!(
            memory > 0,
            "memory footprint should be positive, got {memory}"
        );
        let first = cpu_ticks().expect("cpu_ticks on macos");
        let second = cpu_ticks().expect("cpu_ticks on macos");
        assert!(second >= first, "cpu time should not decrease");
        assert_eq!(ticks_per_sec(), 1_000_000);
    }

    #[cfg(windows)]
    #[test]
    fn windows_resource_measurements_return_values() {
        let memory = current_memory_bytes().expect("current_memory_bytes on windows");
        assert!(memory > 0, "working set should be positive, got {memory}");
        let first = cpu_ticks().expect("cpu_ticks on windows");
        let second = cpu_ticks().expect("cpu_ticks on windows");
        assert!(second >= first, "cpu time should not decrease");
        assert_eq!(ticks_per_sec(), 10_000_000);
    }

    // ── 一次性工作的执行结果上报 ──────────────────────────────────────

    fn upgrade_record_at(status: &str, step: &str, detail: &str) -> crate::upgrade::UpgradeRecord {
        crate::upgrade::UpgradeRecord {
            work_id: "work-upgrade".to_string(),
            from_version: "0.1.3".to_string(),
            to_version: "0.1.4".to_string(),
            step: step.to_string(),
            status: status.to_string(),
            detail: detail.to_string(),
            agentd_bin: "/opt/bin/wist-agentd".to_string(),
            updated_at: "2026-09-24T00:00:00Z".to_string(),
        }
    }

    /// 一份「手里正拿着一件升级、已派出去还没回来了」的本机工作视图。
    fn grant_holding_the_upgrade() -> AppliedWorkGrant {
        let record = crate::state_store::work::WorkRecord {
            schema_version: crate::state_store::work::SCHEMA_VERSION_V1.to_string(),
            recorded_at: "t".to_string(),
            gateway_sequence: 1,
            standing: Vec::new(),
            one_shot: vec![crate::state_store::work::OneShotWorkRecord {
                work_id: "work-upgrade".to_string(),
                action: "upgrade".to_string(),
                spec: "0.1.4".to_string(),
                status: "accepted".to_string(),
                execution: "dispatched".to_string(),
                scheduled_at: "t".to_string(),
                deadline_at: "2026-09-25T00:00:00Z".to_string(),
                timeout_seconds: 600,
            }],
            metrics_interval_seconds: None,
        };
        AppliedWorkGrant::restore(&record)
    }

    fn write_upgrade_record(state_dir: &std::path::Path, record: &crate::upgrade::UpgradeRecord) {
        std::fs::write(
            state_dir.join(crate::upgrade::UPGRADE_RECORD_FILE),
            serde_json::to_vec(record).expect("serialize record"),
        )
        .expect("write record");
    }

    /// 收一次 POST 后回一份 JSON，返回收到的请求原文。
    fn json_server_once(
        listener: TcpListener,
        body: &'static str,
    ) -> tokio::task::JoinHandle<String> {
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let request = read_http_request(&mut socket).await;
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            socket
                .write_all(response.as_bytes())
                .await
                .expect("write response");
            request
        })
    }

    /// 回滚在控制面上就是「失败」，但说明必须写清回到哪一版 —— 否则页面上只剩一个无法解释的失败。
    #[test]
    fn work_result_of_maps_upgrade_statuses_onto_the_control_plane_closed_set() {
        let (status, detail) = work_result_of(&upgrade_record_at(
            "rolled_back",
            "wait_ready",
            "new version did not report 0.1.4",
        ))
        .expect("rolled_back 是能映射的");
        assert_eq!(status, "failed");
        assert!(detail.starts_with("已回滚到 0.1.3"), "{detail}");

        assert_eq!(
            work_result_of(&upgrade_record_at("running", "fetch", ""))
                .unwrap()
                .0,
            "running"
        );
        let (status, detail) = work_result_of(&upgrade_record_at("succeeded", "done", ""))
            .expect("succeeded 是能映射的");
        assert_eq!(status, "succeeded");
        // 目标版本由包里决定，所以成功时必须把「从哪一版到哪一版」带回去。
        assert_eq!(detail, "0.1.3 -> 0.1.4");
        assert_eq!(
            work_result_of(&upgrade_record_at("failed", "install", "boom"))
                .unwrap()
                .0,
            "failed"
        );
        // 控制面不认的状态不编：宁可不动也不发一个会被 400 掉的取值。
        assert!(work_result_of(&upgrade_record_at("bogus", "?", "")).is_none());
    }

    #[tokio::test]
    async fn a_terminal_upgrade_is_reported_before_the_local_view_moves() {
        let state_dir = fact_summary_state_dir("upgrade-report-ok");
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let endpoint = format!("http://{}", listener.local_addr().expect("addr"));
        let mut config = test_config();
        config.control_plane.endpoint = Some(endpoint);
        let server = json_server_once(
            listener,
            r#"{"work_id":"work-upgrade","status":"accepted","accepted_at":"t"}"#,
        );
        write_upgrade_record(
            &state_dir,
            &upgrade_record_at(
                "rolled_back",
                "wait_ready",
                "new version did not report 0.1.4",
            ),
        );

        let mut runtime = grant_holding_the_upgrade();
        assert!(reconcile_upgrade_record(&config, &mut runtime, &state_dir).await);

        let request = server.await.expect("server");
        assert!(request.contains("/api/v1/agent/work:result"));
        assert!(request.contains("\"status\":\"failed\""));
        assert!(request.contains("已回滚到 0.1.3"));
        // 报出去之后才推进本机视图（存的是升级器原样的终态，视图仍看得出“这是回滚”）。
        assert_eq!(
            runtime.one_shot_execution("work-upgrade").as_deref(),
            Some("rolled_back")
        );
    }

    #[tokio::test]
    async fn an_undeliverable_upgrade_result_is_retried_and_does_not_move_the_local_view() {
        let state_dir = fact_summary_state_dir("upgrade-report-retry");
        // test_config 的 endpoint 是个没人监听的地址：这一轮必然报不出去。
        let config = test_config();
        write_upgrade_record(&state_dir, &upgrade_record_at("succeeded", "done", ""));

        let mut runtime = grant_holding_the_upgrade();
        assert!(!reconcile_upgrade_record(&config, &mut runtime, &state_dir).await);
        // 本机视图停在旧状态：下一 tick 读到同一份记录会重投，而不是「报过就忘」。
        assert_eq!(
            runtime.one_shot_execution("work-upgrade").as_deref(),
            Some("dispatched")
        );
    }

    /// 心跳停了 = 升级器进程没了（被 kill / 卡死）：当它死了报 `failed`，把互斥锁解开。
    #[tokio::test]
    async fn a_silent_upgrader_is_declared_dead_and_reported_as_failed() {
        let state_dir = fact_summary_state_dir("upgrade-dead");
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let endpoint = format!("http://{}", listener.local_addr().expect("addr"));
        let mut config = test_config();
        config.control_plane.endpoint = Some(endpoint);
        let server = json_server_once(
            listener,
            r#"{"work_id":"work-upgrade","status":"accepted","accepted_at":"t"}"#,
        );
        write_upgrade_record(&state_dir, &upgrade_record_at("running", "wait_ready", ""));
        // 故意不写心跳文件（= 心跳早就停了）。

        let mut runtime = grant_holding_the_upgrade();
        assert!(reconcile_upgrade_record(&config, &mut runtime, &state_dir).await);

        let request = server.await.expect("server");
        assert!(request.contains("\"status\":\"failed\""), "{request}");
        assert!(request.contains("判定已死"), "{request}");
        assert!(!request.contains("已回滚"), "判死不该被当成回滚：{request}");
        // 本机记的是 `failed`（不是升级器那个 `running`），互斥锁由此解开。
        assert_eq!(
            runtime.one_shot_execution("work-upgrade").as_deref(),
            Some("failed")
        );
        assert!(!runtime.has_upgrade_in_flight());
    }

    /// 心跳还在跳就不该判死：`wait_ready` 这类**合法静默**（默认整整 60s）不能当死亡。
    #[tokio::test]
    async fn a_heartbeating_upgrader_is_not_declared_dead() {
        let state_dir = fact_summary_state_dir("upgrade-alive");
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let endpoint = format!("http://{}", listener.local_addr().expect("addr"));
        let mut config = test_config();
        config.control_plane.endpoint = Some(endpoint);
        let server = json_server_once(
            listener,
            r#"{"work_id":"work-upgrade","status":"accepted","accepted_at":"t"}"#,
        );
        write_upgrade_record(&state_dir, &upgrade_record_at("running", "wait_ready", ""));
        crate::upgrade::touch_heartbeat(&state_dir).expect("touch heartbeat");

        let mut runtime = grant_holding_the_upgrade();
        assert!(reconcile_upgrade_record(&config, &mut runtime, &state_dir).await);

        let request = server.await.expect("server");
        assert!(request.contains("\"status\":\"running\""), "{request}");
        assert_eq!(
            runtime.one_shot_execution("work-upgrade").as_deref(),
            Some("running")
        );
        assert!(runtime.has_upgrade_in_flight(), "还在做，互斥照旧");
    }

    /// 升级器落盘的记录若是本机工作视图里没有的活（不属于这台机的视图）：不认它、也不报 ——
    /// 既不编一个网关会拒的取值，也不动本机视图。
    #[tokio::test]
    async fn an_upgrade_record_for_a_work_outside_the_view_is_ignored() {
        let state_dir = fact_summary_state_dir("upgrade-unknown");
        // endpoint 是没人监听的地址：真要报也报不出去；这里断言的是它**根本不去报**。
        let config = test_config();
        let mut record = upgrade_record_at("succeeded", "done", "");
        record.work_id = "someone-elses-work".to_string();
        write_upgrade_record(&state_dir, &record);

        let mut runtime = grant_holding_the_upgrade();
        assert!(!reconcile_upgrade_record(&config, &mut runtime, &state_dir).await);
        // 本机视图一点没动：那件活仍停在 dispatched，互斥照旧。
        assert_eq!(
            runtime.one_shot_execution("work-upgrade").as_deref(),
            Some("dispatched")
        );
        assert!(runtime.has_upgrade_in_flight());
    }

    /// 一件 `action = upgrade` 的一次性工作：这一跳只读 `work_id` 与 `spec`，其余字段不参与。
    fn upgrade_work(spec: &str) -> wist_contracts::work::OneShotWork {
        wist_contracts::work::OneShotWork {
            work_id: "work-upgrade-1".to_string(),
            agent_id: "agent-1".to_string(),
            action: "upgrade".to_string(),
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

    /// 派发链上唯一一处「把网关的话翻译成本机动作」：逐字段钉住 `spec → UpgradeRequest`。
    ///
    /// 这一段以前只能靠 `dispatch_upgrade` 整体兜（要真起进程），现在抽成纯函数后直接单测。
    #[test]
    fn upgrade_request_for_carries_the_spec_and_the_build_identity() {
        let bin = PathBuf::from("/opt/wist/wist-agentd");
        let sha = "a".repeat(64);
        // allow_downgrade 显式声明 → true，从 spec 原样带出。
        let spec = format!(
            r#"{{"target_version":"0.1.4","package_url":"https://gw/api/v1/agent/packages/current","package_sha256":"{sha}","allow_downgrade":true}}"#
        );
        let request = upgrade_request_for(bin.clone(), &upgrade_work(&spec)).expect("build");

        assert_eq!(request.work_id, "work-upgrade-1", "work_id 从工作取");
        assert_eq!(request.target_version.as_deref(), Some("0.1.4"));
        assert_eq!(
            request.current_version,
            env!("CARGO_PKG_VERSION"),
            "当前版本取正在跑的这一份（编译期写死），不是从文件名猜的"
        );
        assert_eq!(request.agentd_bin, bin, "要换的路径由调用方注入");
        assert_eq!(
            request.package_url,
            "https://gw/api/v1/agent/packages/current"
        );
        assert_eq!(request.package_sha256, sha);
        assert!(request.allow_downgrade, "spec 声明了降级就要带出来");

        // 缺字段：默认只前进（false），且没给目标版本就交给包内自报。
        let spec = format!(r#"{{"package_url":"https://gw/x","package_sha256":"{sha}"}}"#);
        let request = upgrade_request_for(bin.clone(), &upgrade_work(&spec)).expect("build");
        assert!(!request.allow_downgrade, "缺字段必须是「只前进」");
        assert_eq!(request.target_version, None, "没给目标版本就交给包内自报");

        // 显式 `false` 与缺省等价。
        let spec = format!(
            r#"{{"package_url":"https://gw/x","package_sha256":"{sha}","allow_downgrade":false}}"#
        );
        let request = upgrade_request_for(bin, &upgrade_work(&spec)).expect("build");
        assert!(!request.allow_downgrade);
    }

    /// spec 坏（不是 JSON / 缺包地址）→ `Err`，调用方据此**不派发**（也不确认）。
    #[test]
    fn upgrade_request_for_refuses_a_broken_spec() {
        let bin = PathBuf::from("/opt/wist/wist-agentd");

        // 不是 JSON。
        let err = upgrade_request_for(bin.clone(), &upgrade_work("not json"))
            .expect_err("unparseable spec must not build a request");
        assert!(err.contains("spec_invalid"), "{err}");

        // 形状对但包地址为空 —— 同样是坏 spec。
        let err = upgrade_request_for(
            bin.clone(),
            &upgrade_work(r#"{"package_url":"   ","package_sha256":"x"}"#),
        )
        .expect_err("empty package_url must not build a request");
        assert!(err.contains("spec_invalid"), "{err}");

        // 缺必填字段。
        let err = upgrade_request_for(bin, &upgrade_work(r#"{"package_url":"https://gw/x"}"#))
            .expect_err("missing sha must not build a request");
        assert!(err.contains("spec_invalid"), "{err}");
    }

    /// 进终态必须**落台账**（§4.2）：不然重启即遗忘，而「重启一下试试」正是要去掉的运维动作。
    #[tokio::test]
    async fn entering_terminal_writes_the_ledger_with_code_and_source() {
        let path = auth_terminal::path_for(&local_state_dir("enter-terminal"));
        let state =
            enter_terminal(&path, "certificate_mismatch", auth_terminal::SOURCE_RENEWAL).await;

        assert_eq!(state.code, "certificate_mismatch");
        assert_eq!(state.source, auth_terminal::SOURCE_RENEWAL);
        assert_eq!(state.attempts, 0);
        // 写盘失败只多打一行（见 `enter_terminal`），所以这里能读回来是**函数契约**的一部分。
        assert_eq!(
            auth_terminal::load_async(&path).await.expect("load"),
            Some(state)
        );
    }

    /// 终态下重试**成功** = 网关重新接受 → 调用方清除（返回 `true`），且请求确实发到了
    /// 状态上报端点（不是别的探针）。
    #[tokio::test]
    async fn a_successful_terminal_retry_reports_recovery() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let endpoint = format!("http://{}", listener.local_addr().expect("addr"));
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let request = read_http_request(&mut socket).await;
            // 重试走的就是常规状态上报：同一个端点、同一套凭据口径。
            assert!(request.contains("/api/v1/agent/status"), "{request}");
            let response =
                "HTTP/1.1 202 Accepted\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";
            socket.write_all(response.as_bytes()).await.expect("write");
        });

        let mut config = test_config();
        config.control_plane.endpoint = Some(endpoint);
        let mut state = auth_terminal::AuthTerminal {
            code: "certificate_mismatch".to_string(),
            source: auth_terminal::SOURCE_STATUS_REPORT.to_string(),
            detected_at: "2026-09-30T13:02:23Z".to_string(),
            attempts: 0,
        };
        let recovered = retry_terminal_probe(
            &config,
            &mut state,
            &AppliedWorkGrant::default(),
            &AppliedUplink::default(),
            &UplinkHealth::default(),
            None,
        )
        .await;
        server.await.expect("server task");

        assert!(recovered, "a 202 must clear the terminal state");
        assert_eq!(state.attempts, 1, "每次尝试都要计数");
    }

    /// 仍被终态拒绝（401 `certificate_mismatch`）→ **不算恢复**，且不打印（静默是终态的设计）。
    #[tokio::test]
    async fn a_still_rejected_terminal_retry_keeps_the_terminal_state() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let endpoint = format!("http://{}", listener.local_addr().expect("addr"));
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let _ = read_http_request(&mut socket).await;
            let body = "agent identity rejected: certificate_mismatch";
            let response = format!(
                "HTTP/1.1 401 Unauthorized\r\ncontent-type: text/plain\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            socket.write_all(response.as_bytes()).await.expect("write");
        });

        let mut config = test_config();
        config.control_plane.endpoint = Some(endpoint);
        let mut state = auth_terminal::AuthTerminal {
            code: "certificate_mismatch".to_string(),
            source: auth_terminal::SOURCE_STATUS_REPORT.to_string(),
            detected_at: "2026-09-30T13:02:23Z".to_string(),
            attempts: 4,
        };
        let recovered = retry_terminal_probe(
            &config,
            &mut state,
            &AppliedWorkGrant::default(),
            &AppliedUplink::default(),
            &UplinkHealth::default(),
            None,
        )
        .await;
        server.await.expect("server task");

        assert!(
            !recovered,
            "still rejected must not clear the terminal state"
        );
        assert_eq!(state.attempts, 5);
    }

    /// 网络不通（连不上）同样是「不是恢复」：只有网关**成功应答**才算。
    #[tokio::test]
    async fn a_transport_failure_during_a_terminal_retry_is_not_a_recovery() {
        // 1399 的低端口段：先占一个端口再放掉，保证这个端口没人听。
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        drop(listener);

        let mut config = test_config();
        config.control_plane.endpoint = Some(format!("http://{addr}"));
        let mut state = auth_terminal::AuthTerminal {
            code: "certificate_revoked".to_string(),
            source: auth_terminal::SOURCE_RENEWAL.to_string(),
            detected_at: "2026-09-30T13:02:23Z".to_string(),
            attempts: 0,
        };
        let recovered = retry_terminal_probe(
            &config,
            &mut state,
            &AppliedWorkGrant::default(),
            &AppliedUplink::default(),
            &UplinkHealth::default(),
            None,
        )
        .await;

        assert!(
            !recovered,
            "a transport failure must not clear the terminal state"
        );
    }

    /// 台账**读不动**时：按无终态继续，**并把坏文件清掉**。
    ///
    /// 不清掉的话，那份文件会一直躺在那儿 —— 每次 `diagnose` 报一条 WARN，每次重启多一行
    /// 日志，而守护进程永远走不到「清台账」那条路（它只在恢复时清，而此刻它认为没进过终态）。
    #[tokio::test]
    async fn an_unreadable_terminal_ledger_is_cleared_not_kept() {
        let dir = local_state_dir("terminal-unreadable");
        let path = auth_terminal::path_for(&dir);
        std::fs::write(&path, "not json").expect("write bad ledger");

        let restored = load_terminal_ledger(&path, TERMINAL_RETRY_INTERVAL).await;

        assert!(restored.is_none(), "读不动就不能当成终态（否则机器被卡死）");
        assert!(
            !path.exists(),
            "坏台账要被清掉，否则 diagnose 每次都 WARN 而没人会去处理"
        );
    }

    /// 台账好着的时候要**真读回**（启动即认账），而不是被当没进过。
    #[tokio::test]
    async fn a_readable_terminal_ledger_is_restored_verbatim() {
        let dir = local_state_dir("terminal-restore");
        let path = auth_terminal::path_for(&dir);
        let stored = auth_terminal::AuthTerminal {
            code: "certificate_revoked".to_string(),
            source: auth_terminal::SOURCE_RENEWAL.to_string(),
            detected_at: "2026-09-30T13:02:23Z".to_string(),
            attempts: 4,
        };
        auth_terminal::store_async(&path, &stored)
            .await
            .expect("seed");

        assert_eq!(
            load_terminal_ledger(&path, TERMINAL_RETRY_INTERVAL).await,
            Some(stored)
        );
        assert!(path.exists(), "读得动就不该被当成坏文件清掉");
    }

    /// 恢复那轮没清掉的台账：**下轮接着清，直到清掉为止**。
    ///
    /// 这条路径的失败模式很阴：机器已经恢复、在正常上报，而 `diagnose` 会一直报
    /// `[FAIL] 凭据终态：已停发常规控制面请求` —— 一个会撒谎的信号比没有信号更糟。
    #[tokio::test]
    async fn a_pending_terminal_clear_keeps_retrying_until_it_succeeds() {
        let dir = local_state_dir("terminal-clear-pending");
        let path = auth_terminal::path_for(&dir);

        // 没置位时是空操作（不闯任何文件）。
        let mut pending = false;
        clear_terminal_ledger_if_pending(&path, &mut pending).await;
        assert!(!pending);

        // 置位且清得掉 → 文件没了、标志复位。
        auth_terminal::store_async(&path, &sample_terminal())
            .await
            .expect("seed");
        let mut pending = true;
        clear_terminal_ledger_if_pending(&path, &mut pending).await;
        assert!(!pending, "清掉之后不应该再惦记");
        assert!(!path.exists());

        // 置位但**清不掉**（拿一个目录扮文件：`remove_file` 必然失败）→ 标志留着，下轮再试。
        let blocked = dir.join("blocked.json");
        std::fs::create_dir_all(&blocked).expect("make a directory in the file's place");
        let mut pending = true;
        clear_terminal_ledger_if_pending(&blocked, &mut pending).await;
        assert!(
            pending,
            "清不掉就要留着标志，否则台账会一直对 diagnose 撒谎"
        );

        // 障碍消失后（对应现实里的权限/挂载恢复）下一轮就清掉了。
        std::fs::remove_dir_all(&blocked).expect("clear the obstacle");
        auth_terminal::store_async(&blocked, &sample_terminal())
            .await
            .expect("seed again");
        clear_terminal_ledger_if_pending(&blocked, &mut pending).await;
        assert!(!pending);
        assert!(!blocked.exists());
    }

    fn sample_terminal() -> auth_terminal::AuthTerminal {
        auth_terminal::AuthTerminal {
            code: "certificate_revoked".to_string(),
            source: auth_terminal::SOURCE_RENEWAL.to_string(),
            detected_at: "2026-09-30T13:02:23Z".to_string(),
            attempts: 1,
        }
    }

    /// 进终态是**幂等**的：同一轮里续期与状态上报都可能认出终态，两次落盘会让台账的
    /// `source` 变成「后写者赢」——那是个没意义的偶然事实，而 `diagnose` 要拿它说清来路。
    #[tokio::test]
    async fn entering_terminal_is_idempotent_within_a_tick() {
        let path = auth_terminal::path_for(&local_state_dir("terminal-idempotent"));
        let mut terminal: Option<auth_terminal::AuthTerminal> = None;

        assert!(
            enter_terminal_if_absent(
                &mut terminal,
                &path,
                "certificate_revoked",
                auth_terminal::SOURCE_RENEWAL,
            )
            .await,
            "第一次必须真的进"
        );
        // 同一轮里状态上报又认了一次（哪怕 code 不同）：**首个认出的为准**。
        assert!(
            !enter_terminal_if_absent(
                &mut terminal,
                &path,
                "certificate_mismatch",
                auth_terminal::SOURCE_STATUS_REPORT,
            )
            .await,
            "已经在终态里就不该再进一次"
        );

        let state = terminal.expect("terminal must be set");
        assert_eq!(state.code, "certificate_revoked");
        assert_eq!(state.source, auth_terminal::SOURCE_RENEWAL);
        // 盘上那份也不能被后一次覆盖（doctor 读的就是它）。
        assert_eq!(
            auth_terminal::load_async(&path)
                .await
                .expect("load")
                .expect("ledger"),
            state
        );
    }

    /// 网关把拒绝理由**换了**（先被吊销，后又变成证书身份对不上）：台账要跟着改。
    ///
    /// 两个 code 的处置完全不同（一个要去网关解除名单，一个要重注册），沿用旧 code 就是
    /// 让 `diagnose` 给出一个错的行动建议。
    #[tokio::test]
    async fn a_terminal_retry_records_a_changed_rejection_code() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let endpoint = format!("http://{}", listener.local_addr().expect("addr"));
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let _ = read_http_request(&mut socket).await;
            let body = "agent identity rejected: certificate_mismatch";
            let response = format!(
                "HTTP/1.1 401 Unauthorized\r\ncontent-type: text/plain\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            socket.write_all(response.as_bytes()).await.expect("write");
        });

        let mut config = test_config();
        config.control_plane.endpoint = Some(endpoint);
        let mut state = auth_terminal::AuthTerminal {
            code: "certificate_revoked".to_string(),
            source: auth_terminal::SOURCE_RENEWAL.to_string(),
            detected_at: "2026-09-30T13:02:23Z".to_string(),
            attempts: 0,
        };
        let recovered = retry_terminal_probe(
            &config,
            &mut state,
            &AppliedWorkGrant::default(),
            &AppliedUplink::default(),
            &UplinkHealth::default(),
            None,
        )
        .await;
        server.await.expect("server task");

        assert!(!recovered, "仍被拒就不是恢复");
        assert_eq!(state.code, "certificate_mismatch", "换了 code 就要记下来");
        assert_eq!(state.source, auth_terminal::SOURCE_STATUS_REPORT);
        assert_eq!(state.attempts, 1);
    }

    /// 重试计数不能绕回负数（`saturating_add` 的护栏：台账是可手编的文件）。
    #[tokio::test]
    async fn terminal_attempts_saturate_instead_of_wrapping() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let endpoint = format!("http://{}", listener.local_addr().expect("addr"));
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let _ = read_http_request(&mut socket).await;
            socket
                .write_all(
                    b"HTTP/1.1 500 Internal Server Error\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
                )
                .await
                .expect("write");
        });

        let mut config = test_config();
        config.control_plane.endpoint = Some(endpoint);
        let mut state = auth_terminal::AuthTerminal {
            code: "certificate_revoked".to_string(),
            source: auth_terminal::SOURCE_RENEWAL.to_string(),
            detected_at: "t".to_string(),
            attempts: i64::MAX,
        };
        let recovered = retry_terminal_probe(
            &config,
            &mut state,
            &AppliedWorkGrant::default(),
            &AppliedUplink::default(),
            &UplinkHealth::default(),
            None,
        )
        .await;
        server.await.expect("server task");

        assert!(!recovered);
        assert_eq!(state.attempts, i64::MAX, "不能绕回负数");
    }

    // ── 手动「重采 + 重报」 ────────────────────────────────────

    /// 强制重采必须**绕过** 5 分钟事实节流，并把落地结果写回调用方。
    #[tokio::test]
    async fn a_forced_tick_reports_facts_inside_the_throttle_window() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let server = frame_server(listener);

        let root = local_state_dir("forced-fact");
        let mut config = test_config();
        config.paths.root_dir = root.display().to_string();
        config.paths.run_dir = root.join("run").display().to_string();
        config.paths.state_dir = root.join("state").display().to_string();
        config.paths.log_dir = root.join("log").display().to_string();
        config.telemetry.logs.output.enabled = false;
        config.control_plane.enabled = false;
        config.telemetry.logs.output.kind = "tcp".to_string();
        config.telemetry.logs.output.tcp.addr = "127.0.0.1".to_string();
        config.telemetry.logs.output.tcp.port = port;

        // 刚报过：普通 tick 会被最小间隔挡住。
        let state_dir = Path::new(&config.paths.state_dir);
        seeded_attempt(state_dir, now_ts_ms()).await;

        let loop_ctx = DaemonLoop {
            config: &config,
            exec_bin: ::std::path::Path::new(""),
            upgrader_bin: ::std::path::Path::new(""),
            config_dir: ::std::path::Path::new(""),
        };
        let mut discovery_runtime = DiscoveryRuntime::new(discovery_probes());
        let mut attempt = FactReportAttempt::default();
        run_once_with_failure_cache(
            &loop_ctx,
            None,
            None,
            None,
            &mut discovery_runtime,
            &AppliedWorkGrant::default(),
            &AppliedUplink::default(),
            None,
            None,
            &mut TelemetrySinkSlot::default(),
            None,
            None,
            false,
            false,
            true,
            Some(&mut attempt),
        )
        .await
        .expect("forced tick");

        let frame = server.await.expect("server task");
        assert!(frame.contains(" OBSFACT: "), "强制重报必须发帧: {frame}");
        assert!(
            attempt.attempted && attempt.reported,
            "落地结果要写回调用方"
        );
        assert!(attempt.error.is_none());
    }

    #[tokio::test]
    async fn a_local_command_is_taken_once() {
        let state_dir = fact_summary_state_dir("command-local");
        let command = sample_command("local-1", command_kind::REFRESH_FACTS, now_ts_ms());
        commands::submit_request_async(&state_dir, &command)
            .await
            .expect("submit");

        assert_eq!(take_local_command(&state_dir).await, Some(command));
        assert!(
            commands::read_request_async(&state_dir)
                .await
                .expect("read")
                .is_none()
        );
        assert!(take_local_command(&state_dir).await.is_none());
    }

    fn sample_command(id: &str, kind: &str, requested_at_ms: i64) -> AgentCommand {
        AgentCommand {
            command_id: id.to_string(),
            requested_at_ms,
            kind: kind.to_string(),
            params: String::new(),
        }
    }

    #[test]
    fn evaluate_command_covers_accept_unsupported_stale_and_throttled() {
        let now = now_ts_ms();
        let interval = Duration::from_secs(60);

        assert!(matches!(
            evaluate_command(
                &sample_command("c-future", "future_command", now),
                false,
                None,
                interval,
                now
            ),
            CommandVerdict::Unsupported
        ));
        assert!(matches!(
            evaluate_command(
                &sample_command(
                    "c-stale",
                    command_kind::REFRESH_FACTS,
                    now - COMMAND_STALE_MS - 1
                ),
                false,
                None,
                interval,
                now
            ),
            CommandVerdict::Stale
        ));
        assert!(matches!(
            evaluate_command(
                &sample_command("c-throttled", command_kind::REFRESH_FACTS, now),
                false,
                Some(Instant::now()),
                interval,
                now
            ),
            CommandVerdict::Throttled
        ));
        // 本 tick 已经接受过一条：同批第二条走节流，不在一轮里跑两次全量。
        assert!(matches!(
            evaluate_command(
                &sample_command("c-second", command_kind::REFRESH_FACTS, now),
                true,
                None,
                interval,
                now
            ),
            CommandVerdict::Throttled
        ));
        assert!(matches!(
            evaluate_command(
                &sample_command("c-ok", command_kind::REFRESH_FACTS, now),
                false,
                None,
                interval,
                now
            ),
            CommandVerdict::AcceptRefresh
        ));
    }

    #[test]
    fn a_path_scoped_refresh_facts_becomes_a_probe_and_skips_the_throttle() {
        // 采集预检复用 `refresh_facts`：带 `scope=paths` 时只探路径。
        // **不受重采节流** —— 探十几条路径是纯读、毫秒级，卡它与卡整轮采集不是一回事；
        // 同一 tick 里已经跑过一次全量，也不影响再探一次路径（网关正等着这个结果）。
        let now = now_ts_ms();
        let interval = Duration::from_secs(60);
        let mut command = sample_command("c-probe", command_kind::REFRESH_FACTS, now);
        command.params =
            r#"{"scope":"paths","paths":["/var/log/containers","/var/lib/docker/containers"]}"#
                .to_string();

        match evaluate_command(&command, true, Some(Instant::now()), interval, now) {
            CommandVerdict::AcceptProbe(paths) => assert_eq!(
                paths,
                vec![
                    "/var/log/containers".to_string(),
                    "/var/lib/docker/containers".to_string()
                ]
            ),
            other => panic!("expected AcceptProbe, got {other:?}"),
        }
    }

    #[test]
    fn an_investigate_command_is_accepted_and_parses_its_params() {
        let now = now_ts_ms();
        let interval = Duration::from_secs(60);
        let mut command = sample_command("c-investigate", crate::investigate::COMMAND_KIND, now);
        command.params = r#"{"topic":"disk","path":"/var","top":3}"#.to_string();

        // 调查**不受重采节流**（同一 tick 已经跑过重采也能做）。
        match evaluate_command(&command, true, Some(Instant::now()), interval, now) {
            CommandVerdict::AcceptInvestigate(request) => {
                assert_eq!(request.path, Some(std::path::PathBuf::from("/var")));
                assert_eq!(request.top, 3);
            }
            other => panic!("expected AcceptInvestigate, got {other:?}"),
        }
    }

    #[test]
    fn an_extract_fact_command_is_accepted_and_parses_its_params() {
        let now = now_ts_ms();
        let interval = Duration::from_secs(60);
        let mut command = sample_command("c-extract", crate::extract_fact::COMMAND_KIND, now);
        command.params = r#"{"fact_kind":"process","max_entries":7}"#.to_string();

        match evaluate_command(&command, true, Some(Instant::now()), interval, now) {
            CommandVerdict::AcceptExtractFact(request) => {
                assert_eq!(request.fact_kind, crate::extract_fact::FACT_KIND_PROCESS);
                assert_eq!(request.max_entries, Some(7));
            }
            other => panic!("expected AcceptExtractFact, got {other:?}"),
        }
    }

    #[test]
    fn a_diagnose_command_is_accepted_only_with_empty_params() {
        let now = now_ts_ms();
        let interval = Duration::from_secs(60);
        let mut command = sample_command("c-self-check", crate::self_check::COMMAND_KIND, now);
        command.params = "{}".to_string();
        match evaluate_command(&command, true, Some(Instant::now()), interval, now) {
            CommandVerdict::AcceptSelfCheck => {}
            other => panic!("expected AcceptSelfCheck, got {other:?}"),
        }

        command.params = r#"{"profile":"x"}"#.to_string();
        match evaluate_command(&command, false, None, interval, now) {
            CommandVerdict::BadSelfCheckParams(detail) => {
                assert!(detail.contains("profile"), "{detail}")
            }
            other => panic!("expected BadSelfCheckParams, got {other:?}"),
        }
    }

    #[test]
    fn an_extract_fact_command_with_bad_params_is_rejected() {
        let now = now_ts_ms();
        let interval = Duration::from_secs(60);
        let mut command = sample_command("c-extract-bad", crate::extract_fact::COMMAND_KIND, now);
        command.params = r#"{"fact_kind":"net"}"#.to_string();

        match evaluate_command(&command, false, None, interval, now) {
            CommandVerdict::BadExtractFactParams(detail) => {
                assert!(detail.contains("net"), "{detail}")
            }
            other => panic!("expected BadExtractFactParams, got {other:?}"),
        }
    }

    #[test]
    fn an_investigate_command_with_bad_params_fails_instead_of_guessing() {
        let now = now_ts_ms();
        let interval = Duration::from_secs(60);
        let mut command = sample_command("c-bad", crate::investigate::COMMAND_KIND, now);
        command.params = r#"{"topic":"memory"}"#.to_string();

        match evaluate_command(&command, false, None, interval, now) {
            CommandVerdict::BadInvestigateParams(detail) => {
                assert!(detail.contains("memory"), "{detail}")
            }
            other => panic!("expected BadInvestigateParams, got {other:?}"),
        }
    }

    #[test]
    fn an_investigate_command_goes_stale_like_any_other_command() {
        let now = now_ts_ms();
        let interval = Duration::from_secs(60);
        let command = sample_command(
            "c-stale-investigate",
            crate::investigate::COMMAND_KIND,
            now - COMMAND_STALE_MS - 1,
        );

        assert!(matches!(
            evaluate_command(&command, false, None, interval, now),
            CommandVerdict::Stale
        ));
    }

    /// 调查报告走**数据面通用通道**（` IVSREP: ` 帧），ack 只带结论与落点。
    ///
    /// 为什么钉住端到端：报告与 ack 走两条路（数据面 / 控制面），`command_id` 是唯一关联键；
    /// 任何一侧改了形状，网关就再也拼不回「这是哪次调查的结果」。
    #[cfg(unix)]
    #[tokio::test]
    async fn an_investigate_command_returns_the_report_over_the_data_plane() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let server = frame_server(listener);

        let root = local_state_dir("investigate-uplink");
        let mut config = test_config();
        config.paths.root_dir = root.display().to_string();
        config.paths.run_dir = root.join("run").display().to_string();
        config.paths.state_dir = root.join("state").display().to_string();
        config.paths.log_dir = root.join("log").display().to_string();
        config.control_plane.enabled = false;
        config.telemetry.logs.output.kind = "tcp".to_string();
        config.telemetry.logs.output.tcp.addr = "127.0.0.1".to_string();
        config.telemetry.logs.output.tcp.port = port;

        let command = sample_command("cmd-inv", crate::investigate::COMMAND_KIND, now_ts_ms());
        let request = crate::investigate::InvestigateRequest {
            // 扫仓库自己：目录小、不依赖现场，但走的是同一条代码路径。
            path: Some(std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))),
            top: 2,
            max_seconds: 2,
            ..crate::investigate::InvestigateRequest::default()
        };
        let (outcome, detail) = run_investigation(
            &config,
            &command,
            &request,
            &AppliedUplink::default(),
            std::path::Path::new(&config.paths.state_dir),
        )
        .await;

        // 调查做成了 = succeeded；结论与回传去向都在 detail 里。
        assert_eq!(outcome, command_outcome::SUCCEEDED);
        assert!(detail.starts_with("disk 调查："), "{detail}");
        assert!(detail.contains("IVSREP"), "{detail}");
        assert!(detail.contains("完整报告"), "{detail}");

        let frame = server.await.expect("server task");
        // 上送固定 `len` 分帧：先剥掉 `{字节长度} `，再按帧内容断言。
        let (len, frame) = frame.split_once(' ').expect("length prefix");
        let len: usize = len.parse().expect("numeric length");
        let frame = &frame[..len];
        assert_eq!(frame.matches(" IVSREP: ").count(), 1, "{frame}");
        let (envelope, body) = frame.split_once(" IVSREP: ").expect("IVSREP marker");
        let envelope: serde_json::Value = serde_json::from_str(envelope).expect("envelope");
        assert_eq!(envelope["agent"], "agent-x");
        // 信封里也必须带 `command_id`：数据面（WPL/OML）解不了正文里的 JSON，
        // 证据服务的幂等键只能从这里取；只写在 body 里等于没给数据面。
        assert_eq!(envelope["command_id"], "cmd-inv");
        let body: serde_json::Value = serde_json::from_str(body).expect("report body");
        // `command_id` 是把数据面报告接回控制面 ack 的唯一关联键。
        assert_eq!(body["command_id"], "cmd-inv");
        assert_eq!(body["report_schema"], "wist.investigation.disk/v1");

        let _ = std::fs::remove_dir_all(root);
    }

    /// 暴露面调查完成时：报告走 IVSREP，同时额外回传一帧 ` DSNAP: ` 扩展事实（`wist.extfact.exposure/v4`）。
    #[cfg(unix)]
    #[tokio::test]
    async fn exposure_investigation_also_sends_extended_fact_frame() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let server = tokio::spawn(async move {
            let mut collected = String::new();
            for _ in 0..2 {
                let (mut socket, _) = listener.accept().await.expect("accept");
                let mut body = Vec::new();
                let mut buf = vec![0u8; 4096];
                loop {
                    let n = socket.read(&mut buf).await.expect("read");
                    if n == 0 {
                        break;
                    }
                    body.extend_from_slice(&buf[..n]);
                    if body.contains(&b'\n') {
                        break;
                    }
                }
                collected.push_str(&String::from_utf8_lossy(&body));
            }
            collected
        });

        let root = local_state_dir("investigate-exposure-extfact");
        let mut config = test_config();
        config.paths.root_dir = root.display().to_string();
        config.paths.run_dir = root.join("run").display().to_string();
        config.paths.state_dir = root.join("state").display().to_string();
        config.paths.log_dir = root.join("log").display().to_string();
        config.control_plane.enabled = false;
        config.telemetry.logs.output.kind = "tcp".to_string();
        config.telemetry.logs.output.tcp.addr = "127.0.0.1".to_string();
        config.telemetry.logs.output.tcp.port = port;

        let report = crate::investigate::Report {
            topic: crate::investigate::TOPIC_EXPOSURE.to_string(),
            observed_at: "2026-12-26T06:13:37Z".to_string(),
            findings: vec![crate::investigate::Finding::new(
                "exposure.listeners",
                crate::doctor::Status::Ok,
                "监听端口已列出",
                "监听套接字 1 个",
            )],
        };
        let draft = crate::exposure_extended_fact::ExposureExtendedFactDraft {
            host: wist_contracts::extended_fact::ExtendedFactHost {
                host_name: "node-02".to_string(),
                machine_id: None,
            },
            network_exposure_level: Some(1),
            threat_level: "medium".to_string(),
            listeners: vec![wist_contracts::extended_fact::ExposureListenerFact {
                proto: "tcp".to_string(),
                address: "0.0.0.0".to_string(),
                port: 443,
                bind_scope: "all".to_string(),
                uid: Some(0),
                pids: vec![1234],
                process_names: vec!["nginx".to_string()],
            }],
            reachability: Vec::new(),
            reachability_directions: Vec::new(),
            external_reachability: Vec::new(),
            external_probes: Vec::new(),
            external_targets: Vec::new(),
            external_claims: Vec::new(),
        };
        let outcome = crate::investigate::InvestigationOutcome {
            report,
            path: root.join("state/investigations/exposure.json"),
            extended_fact: Some(draft),
        };
        let command = sample_command("cmd-exp", crate::investigate::COMMAND_KIND, now_ts_ms());
        let (status, detail) = deliver_investigation(
            &config,
            &command,
            &outcome,
            &AppliedUplink::default(),
            std::path::Path::new(&config.paths.state_dir),
        )
        .await;
        assert_eq!(status, command_outcome::SUCCEEDED);
        assert!(detail.contains("IVSREP"), "{detail}");
        assert!(detail.contains("暴露面扩展事实已回传"), "{detail}");

        let text = server.await.expect("server task");
        let frames = split_len_frames(&text);
        assert_eq!(frames.len(), 2, "should send report + extfact: {text}");
        let report_frame = frames
            .iter()
            .find(|frame| frame.contains(" IVSREP: "))
            .expect("report frame");
        let (envelope, _) = report_frame.split_once(" IVSREP: ").expect("IVSREP");
        let envelope: serde_json::Value = serde_json::from_str(envelope).expect("envelope");
        assert_eq!(envelope["command_id"], "cmd-exp");

        let fact_frame = frames
            .iter()
            .find(|frame| frame.contains(" DSNAP: "))
            .expect("extfact frame");
        let (envelope, body) = fact_frame.split_once(" DSNAP: ").expect("DSNAP");
        let envelope: serde_json::Value = serde_json::from_str(envelope).expect("envelope");
        assert_eq!(envelope["schema"], "atlas.in.extfact.v1");
        assert_eq!(envelope["command_id"], "cmd-exp");
        let fact: wist_contracts::extended_fact::ExposureExtendedFact =
            serde_json::from_str(body).expect("exposure extfact body");
        fact.validate()
            .expect("extended fact must be contract-valid");
        assert_eq!(fact.schema, "wist.extfact.exposure/v4");
        assert_eq!(fact.topic, "exposure");
        assert_eq!(fact.command_id, "cmd-exp");
        assert_eq!(fact.observed_at, "2026-12-26T06:13:37Z");
        assert_eq!(fact.network_exposure_level, Some(1));
        assert_eq!(fact.threat_level, "medium");
        assert_eq!(fact.listeners.len(), 1);

        let _ = std::fs::remove_dir_all(root);
    }

    /// `extract_fact` 通道完成时：扩展事实（DSNAP）经数据面回传一帧。
    ///
    /// 钉住三件事：
    /// * 信封 `schema` 必须是 `atlas.in.extfact.v1`（数据面靠它分发）；
    /// * 正文是 `wist.extfact.process/v1`，能反序列化并通过契约 `validate()`；
    /// * `seq` 高水位随这一帧向前推进。
    #[tokio::test]
    async fn an_extract_fact_command_returns_the_extended_fact_over_the_data_plane() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let server = frame_server(listener);

        let root = local_state_dir("extract-fact-uplink");
        let mut config = test_config();
        config.paths.root_dir = root.display().to_string();
        config.paths.run_dir = root.join("run").display().to_string();
        config.paths.state_dir = root.join("state").display().to_string();
        config.paths.log_dir = root.join("log").display().to_string();
        config.control_plane.enabled = false;
        config.telemetry.logs.output.kind = "tcp".to_string();
        config.telemetry.logs.output.tcp.addr = "127.0.0.1".to_string();
        config.telemetry.logs.output.tcp.port = port;

        let command = sample_command("cmd-proc", crate::extract_fact::COMMAND_KIND, now_ts_ms());
        let request =
            crate::extract_fact::FactExtractParams::from_json(r#"{"fact_kind":"process"}"#)
                .expect("extract params");
        let extracted =
            crate::extract_fact::extract(&request, Some(&config)).expect("extract fact");
        let (outcome, detail) = deliver_extract_fact(
            &config,
            &command,
            &extracted,
            &AppliedUplink::default(),
            std::path::Path::new(&config.paths.state_dir),
        )
        .await;

        assert_eq!(outcome, command_outcome::SUCCEEDED);
        assert!(detail.contains("扩展事实已回传（DSNAP"), "{detail}");

        let text = server.await.expect("server task");
        let frames = split_len_frames(&text);
        assert_eq!(frames.len(), 1, "应只回传扩展事实一帧: {text}");
        let fact_frame = &frames[0];
        let (fact_envelope, fact_body) = fact_frame.split_once(" DSNAP: ").expect("DSNAP marker");
        let fact_envelope: serde_json::Value =
            serde_json::from_str(fact_envelope).expect("fact envelope");
        assert_eq!(fact_envelope["schema"], "atlas.in.extfact.v1");
        assert_eq!(fact_envelope["agent"], "agent-x");
        assert_eq!(fact_envelope["command_id"], "cmd-proc");
        let fact: wist_contracts::extended_fact::ProcessExtendedFact =
            serde_json::from_str(fact_body).expect("extfact body");
        fact.validate().expect("扩展事实必须通过契约校验");
        assert_eq!(fact.command_id, "cmd-proc");
        assert_eq!(fact.topic, "process");
        assert!(
            fact.processes
                .iter()
                .any(|process| process.pid == std::process::id() as i32),
            "当前测试进程应出现在扩展事实里"
        );
        let seq_path = log_seq_state::path_for(std::path::Path::new(&config.paths.state_dir));
        assert_eq!(
            log_seq_state::load_or_default_async(&seq_path)
                .await
                .expect("load seq high water"),
            1,
            "扩展事实这一帧要推进 seq 高水位"
        );

        let _ = std::fs::remove_dir_all(root);
    }

    /// 校验不过的扩展事实不能上线，也不能消耗 `seq` 或写高水位。
    #[tokio::test]
    async fn an_invalid_extended_fact_is_not_sent_and_does_not_consume_a_seq() {
        let root = local_state_dir("investigate-extfact-invalid");
        let seq_path = log_seq_state::path_for(&root.join("state"));
        let mut next_seq = 7u64;
        let draft = crate::investigate_process::ProcessExtendedFactDraft {
            observed_at: String::new(),
            host: wist_contracts::extended_fact::ExtendedFactHost {
                host_name: "node-02".to_string(),
                machine_id: None,
            },
            processes: Vec::new(),
        };
        let mut sink = tcp_sink(closed_port().await);

        let err = send_extended_fact_frame(
            &mut sink,
            &test_config(),
            "cmd-invalid",
            &draft,
            &mut next_seq,
            &seq_path,
        )
        .await
        .expect_err("空 observed_at 必须被契约校验拦下");
        assert!(err.contains("observed_at"), "{err}");
        assert_eq!(next_seq, 7, "校验失败不能消耗 seq");
        assert!(!seq_path.exists(), "校验失败不能写高水位");
        let _ = std::fs::remove_dir_all(root);
    }

    /// `extract_fact` 在无 TCP 通道时：明确回 `no_uplink`，不谎称回传成功。
    #[tokio::test]
    async fn an_extract_fact_command_without_a_tcp_uplink_reports_no_uplink() {
        let root = local_state_dir("extract-fact-file-output");
        let mut config = test_config();
        config.paths.root_dir = root.display().to_string();
        config.paths.state_dir = root.join("state").display().to_string();
        config.paths.log_dir = root.join("log").display().to_string();
        config.telemetry.logs.output.kind = "file".to_string();

        let command = sample_command(
            "cmd-proc-local",
            crate::extract_fact::COMMAND_KIND,
            now_ts_ms(),
        );
        let request =
            crate::extract_fact::FactExtractParams::from_json(r#"{"fact_kind":"process"}"#)
                .expect("extract params");
        let extracted =
            crate::extract_fact::extract(&request, Some(&config)).expect("extract fact");
        let (outcome, detail) = deliver_extract_fact(
            &config,
            &command,
            &extracted,
            &AppliedUplink::default(),
            std::path::Path::new(&config.paths.state_dir),
        )
        .await;

        assert_eq!(outcome, command_outcome::NO_UPLINK);
        assert!(detail.contains("无数据面上送通道"), "{detail}");
        assert!(!detail.contains("扩展事实已回传"), "{detail}");
        let _ = std::fs::remove_dir_all(root);
    }

    /// 无数据面上送通道（`kind = file`）：调查报告只在本机，但**仍算查成了**。
    ///
    /// 为什么必须钉住：本机调试 / standalone 就是这个形态 —— 把“没通道”当成调查失败，
    /// 会让人以为调查本身坏了。
    #[cfg(unix)]
    #[tokio::test]
    async fn an_investigate_command_without_a_tcp_uplink_keeps_the_report_local() {
        let root = local_state_dir("investigate-file-output");
        let mut config = test_config();
        config.paths.root_dir = root.display().to_string();
        config.paths.state_dir = root.join("state").display().to_string();
        config.paths.log_dir = root.join("log").display().to_string();
        // 默认就是 file；显式写一遍，免得将来默认值改了这条测试白过。
        config.telemetry.logs.output.kind = "file".to_string();

        let command = sample_command(
            "cmd-inv-local",
            crate::investigate::COMMAND_KIND,
            now_ts_ms(),
        );
        let request = crate::investigate::InvestigateRequest {
            path: Some(std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))),
            top: 2,
            max_seconds: 2,
            ..crate::investigate::InvestigateRequest::default()
        };
        let (outcome, detail) = run_investigation(
            &config,
            &command,
            &request,
            &AppliedUplink::default(),
            std::path::Path::new(&config.paths.state_dir),
        )
        .await;

        assert_eq!(outcome, command_outcome::SUCCEEDED);
        assert!(detail.contains("无数据面上送通道"), "{detail}");
        assert!(detail.contains("完整报告"), "{detail}");
        assert!(
            !detail.contains("扩展事实回传"),
            "无 TCP 时不该声称回传了扩展事实: {detail}"
        );
        assert!(
            std::path::Path::new(&config.paths.state_dir)
                .join("investigations")
                .join("disk.json")
                .exists(),
            "报告仍要落本机"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    /// 未注册（没有 `agent.agent_id`）：回传失败写在 detail 里，但调查仍是 `succeeded`。
    #[cfg(unix)]
    #[tokio::test]
    async fn an_investigate_command_without_an_identity_reports_the_delivery_failure() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        // 不接连接：发送会在“取信封身份”这一步就失败，不需要服务端。
        drop(listener);

        let root = local_state_dir("investigate-no-agent");
        let mut config = test_config();
        config.agent.agent_id = None;
        config.paths.state_dir = root.join("state").display().to_string();
        config.control_plane.enabled = false;
        config.telemetry.logs.output.kind = "tcp".to_string();
        config.telemetry.logs.output.tcp.addr = "127.0.0.1".to_string();
        config.telemetry.logs.output.tcp.port = port;

        let command = sample_command(
            "cmd-inv-anon",
            crate::investigate::COMMAND_KIND,
            now_ts_ms(),
        );
        let request = crate::investigate::InvestigateRequest {
            path: Some(std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))),
            top: 1,
            max_seconds: 2,
            ..crate::investigate::InvestigateRequest::default()
        };
        let (outcome, detail) = run_investigation(
            &config,
            &command,
            &request,
            &AppliedUplink::default(),
            std::path::Path::new(&config.paths.state_dir),
        )
        .await;

        assert_eq!(outcome, command_outcome::SUCCEEDED, "调查本身做完了");
        assert!(detail.contains("报告回传失败"), "{detail}");
        assert!(detail.contains("not enrolled"), "{detail}");
        let _ = std::fs::remove_dir_all(root);
    }

    /// 未注册身份时 `extract_fact`：明确回传失败，不谎称成功。
    #[tokio::test]
    async fn an_extract_fact_command_without_an_identity_reports_the_delivery_failure() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        drop(listener);

        let root = local_state_dir("extract-fact-no-agent");
        let mut config = test_config();
        config.agent.agent_id = None;
        config.paths.state_dir = root.join("state").display().to_string();
        config.control_plane.enabled = false;
        config.telemetry.logs.output.kind = "tcp".to_string();
        config.telemetry.logs.output.tcp.addr = "127.0.0.1".to_string();
        config.telemetry.logs.output.tcp.port = port;

        let command = sample_command(
            "cmd-proc-anon",
            crate::extract_fact::COMMAND_KIND,
            now_ts_ms(),
        );
        let request =
            crate::extract_fact::FactExtractParams::from_json(r#"{"fact_kind":"process"}"#)
                .expect("extract params");
        let extracted =
            crate::extract_fact::extract(&request, Some(&config)).expect("extract fact");
        let (outcome, detail) = deliver_extract_fact(
            &config,
            &command,
            &extracted,
            &AppliedUplink::default(),
            std::path::Path::new(&config.paths.state_dir),
        )
        .await;

        assert_eq!(outcome, command_outcome::FAILED, "事实发不出去就算失败");
        assert!(detail.contains("扩展事实回传失败"), "{detail}");
        assert!(detail.contains("not enrolled"), "{detail}");
        let _ = std::fs::remove_dir_all(root);
    }

    /// 两个调查**各自独立跑**：互不等待，报告也各落各的题目文件（`<topic>.json`）。
    ///
    /// 为什么钉住：磁盘题默认要扫 120s，之前它是在主循环里 `.await` 的 —— 一次调查
    /// 就能把心跳（3s）与命令认领一起停两分钟。现在扫描交给了独立任务，这条测试
    /// 钉住“两个题可以同时在跑、结果不互相覆盖”。
    #[cfg(unix)]
    #[tokio::test]
    async fn two_investigations_run_independently_and_keep_their_own_reports() {
        let root = local_state_dir("investigate-parallel");
        let mut config = test_config();
        config.paths.state_dir = root.join("state").display().to_string();
        // 扫一个**小目录**（而不是仓库根）：用例要钉的是「两个题各自独立跑、各落各的文件」，
        // 不该把仓库体积涨成用例的运行时，也不该靠 `max_seconds` 兜底。
        let scan_root = root.join("scan");
        std::fs::create_dir_all(&scan_root).expect("create scan dir");
        std::fs::write(scan_root.join("sample.log"), b"line\n").expect("write sample");

        let disk = crate::investigate::InvestigateRequest {
            path: Some(scan_root),
            top: 2,
            max_seconds: 2,
            ..crate::investigate::InvestigateRequest::default()
        };
        let load =
            crate::investigate::InvestigateRequest::for_topic(crate::investigate::TOPIC_LOAD)
                .expect("load topic");

        let (disk_done, load_done) = tokio::join!(
            tokio::spawn({
                let config = config.clone();
                async move { crate::investigate::run_for_command(&config, &disk).await }
            }),
            tokio::spawn({
                let config = config.clone();
                async move { crate::investigate::run_for_command(&config, &load).await }
            }),
        );
        let disk = disk_done.expect("disk join").expect("disk scan");
        let load = load_done.expect("load join").expect("load scan");

        assert_eq!(disk.report.topic, crate::investigate::TOPIC_DISK);
        assert_eq!(load.report.topic, crate::investigate::TOPIC_LOAD);
        assert_ne!(disk.path, load.path, "每个题目一份报告，不能互相覆盖");
        assert!(disk.path.exists(), "disk 报告要落盘");
        assert!(load.path.exists(), "load 报告要落盘");
        let _ = std::fs::remove_dir_all(root);
    }

    /// 跑完的调查只收一次：已完成的那条被收走并回 ack，还在跑的**不能被动**。
    ///
    /// 为什么钉住：收尾发生在主循环，如果把未完成的任务也 `await` 了，就等于又把心跳
    /// 交给扫描时长（就是这次要修的毛病）。同时要确认「完成 → 记账 → 回 ack」只有一次。
    #[tokio::test]
    async fn a_finished_investigation_is_drained_once_and_a_running_one_is_left_alone() {
        let root = local_state_dir("investigate-drain");
        let mut config = test_config();
        config.paths.state_dir = root.join("state").display().to_string();
        let mut history = commands::CommandHistory::default();
        let mut inflight = Vec::new();

        // ① 已完成 + 网关来源：要产出 ack。
        inflight.push(InflightInvestigation {
            command: sample_command("cmd-done", crate::investigate::COMMAND_KIND, now_ts_ms()),
            source: CommandSource::Remote,
            task: tokio::spawn(async {
                Err::<crate::investigate::InvestigationOutcome, String>("scan failed".to_string())
            }),
        });
        // ② 已完成 + 本机来源：只进台账，**不能**回 ack（否则本机请求会被当网关命令回传）。
        inflight.push(InflightInvestigation {
            command: sample_command("cmd-local", crate::investigate::COMMAND_KIND, now_ts_ms()),
            source: CommandSource::Local,
            task: tokio::spawn(async {
                Err::<crate::investigate::InvestigationOutcome, String>(
                    "local scan failed".to_string(),
                )
            }),
        });
        // ③ 任务被 abort（等价于 panic / 外部取消）：要如实回 failed，不能沉默。
        let aborted = tokio::spawn(async {
            std::future::pending::<Result<crate::investigate::InvestigationOutcome, String>>().await
        });
        aborted.abort();
        inflight.push(InflightInvestigation {
            command: sample_command("cmd-aborted", crate::investigate::COMMAND_KIND, now_ts_ms()),
            source: CommandSource::Remote,
            task: aborted,
        });
        // ④ 还在跑：任务挂在 oneshot 上，永远不完成。
        let (release, wait) = tokio::sync::oneshot::channel::<()>();
        inflight.push(InflightInvestigation {
            command: sample_command("cmd-running", crate::investigate::COMMAND_KIND, now_ts_ms()),
            source: CommandSource::Remote,
            task: tokio::spawn(async move {
                let _ = wait.await;
                Err::<crate::investigate::InvestigationOutcome, String>("never".to_string())
            }),
        });

        // spawn / abort 之后要等 runtime 真的 poll 过，`is_finished()` 才会为真。
        for _ in 0..100 {
            if inflight[..3].iter().all(|entry| entry.task.is_finished()) {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(
            inflight[..3].iter().all(|entry| entry.task.is_finished()),
            "测试前提：前三条应已结束"
        );

        // 收尾**不能等**还没跑完的扫描：等下去就是又让心跳被扫描按住（这次要修的毛病）。
        let (acks, recorded) = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            drain_finished_investigations(
                &mut inflight,
                &config,
                &AppliedUplink::default(),
                Path::new(&config.paths.state_dir),
                &mut history,
            ),
        )
        .await
        .expect("收尾不能阻塞在未完成的扫描上");

        assert!(recorded, "台账要因为这些结果而变脏");
        assert_eq!(acks.len(), 2, "只有「已完成 + 网关来源」的两条能产出 ack");
        let done = acks
            .iter()
            .find(|ack| ack.command_id == "cmd-done")
            .expect("cmd-done 的 ack");
        assert_eq!(done.outcome, command_outcome::FAILED, "扫描失败如实回报");
        let aborted_ack = acks
            .iter()
            .find(|ack| ack.command_id == "cmd-aborted")
            .expect("cmd-aborted 的 ack");
        assert_eq!(
            aborted_ack.outcome,
            command_outcome::FAILED,
            "中断也要回终态"
        );
        assert!(
            aborted_ack.detail.contains("调查任务中断"),
            "{}",
            aborted_ack.detail
        );
        assert!(
            acks.iter().all(|ack| ack.command_id != "cmd-local"),
            "本机命令不回 ack"
        );
        assert!(history.find("cmd-done").is_some(), "完成的那条要进台账");
        assert!(
            history.find("cmd-local").is_some(),
            "本机命令也要进台账（CLI 从台账读结果）"
        );
        assert!(history.find("cmd-aborted").is_some());
        assert_eq!(inflight.len(), 1, "还在跑的任务不能被收走");
        assert_eq!(inflight[0].command.command_id, "cmd-running");

        // 再收一次：同一条结果不能产出第二条 ack（结果只有一份）。
        let (again, recorded_again) = drain_finished_investigations(
            &mut inflight,
            &config,
            &AppliedUplink::default(),
            Path::new(&config.paths.state_dir),
            &mut history,
        )
        .await;
        assert!(again.is_empty(), "收过的结果不能再产出 ack");
        assert!(!recorded_again, "收过的结果不该再把台账弄脏");

        drop(release);
        let _ = std::fs::remove_dir_all(root);
    }

    /// 网关在 ack 之前每 3s 重发同一条：正在跑就不能起第二个，也不能回终态 ack
    /// （阶段回报 `accepted` 会补发，见 `a_redelivered_running_scan_re_acks_accepted_without_a_second_task`）。
    #[tokio::test]
    async fn a_redelivered_investigation_is_not_started_twice() {
        let (release, wait) = tokio::sync::oneshot::channel::<()>();
        let running = InflightInvestigation {
            command: sample_command("cmd-1", crate::investigate::COMMAND_KIND, now_ts_ms()),
            source: CommandSource::Remote,
            task: tokio::spawn(async move {
                let _ = wait.await;
                Err::<crate::investigate::InvestigationOutcome, String>("never".to_string())
            }),
        };
        let inflight = vec![running];

        assert!(
            investigation_already_running(&inflight, "cmd-1"),
            "同一条重发应被认成「已在跑」"
        );
        assert!(
            !investigation_already_running(&inflight, "cmd-2"),
            "另一条命令应照常起任务（不同题目可以并存）"
        );

        drop(release);
    }

    /// **命令处理不能等扫描。**
    ///
    /// 这是本次修复的核心约束：如果哪天有人把 `run_investigation(...).await` 再写回命令循环，
    /// 这一轮就会变成「扫描多久、这一轮就多久」（disk 默认 120s），心跳/命令认领/采集全停。
    /// 断言是结构性的（不靠计时）：
    ///   * `inflight` 里必须有那一条 —— 说明是 **spawn** 出去的；
    ///   * 本轮 `acks` 恰好一条 `accepted` —— 取走就回报，别让页面一直等认领；
    ///   * 台账**不能**动 —— `accepted` 是阶段回报，不是终态，落台账只能等扫描结果。
    #[tokio::test]
    async fn the_command_turn_hands_the_scan_to_a_task_instead_of_waiting() {
        let root = local_state_dir("investigate-turn");
        let mut config = test_config();
        config.paths.state_dir = root.join("state").display().to_string();
        let scan_root = root.join("scan");
        std::fs::create_dir_all(&scan_root).expect("create scan dir");
        std::fs::write(scan_root.join("sample.log"), b"line\n").expect("write sample");

        let command = AgentCommand {
            command_id: "cmd-turn".to_string(),
            requested_at_ms: now_ts_ms(),
            kind: crate::investigate::COMMAND_KIND.to_string(),
            params: serde_json::json!({
                "topic": "disk",
                "path": scan_root.display().to_string(),
                "max_seconds": 1,
            })
            .to_string(),
        };
        let mut history = commands::CommandHistory::default();
        let mut inflight = Vec::new();
        let mut last_refresh: Option<Instant> = None;

        let turn = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            handle_command_queue(
                vec![(command, CommandSource::Remote)],
                &config,
                &mut inflight,
                &mut history,
                &mut last_refresh,
                std::time::Duration::from_secs(60),
                now_ts_ms(),
            ),
        )
        .await
        .expect("命令处理不能被扫描按住");

        assert!(turn.accepted_refresh.is_none(), "调查不是重采");
        assert_eq!(turn.acks.len(), 1, "取走就要回一条阶段 ack");
        assert_eq!(turn.acks[0].command_id, "cmd-turn");
        assert_eq!(
            turn.acks[0].outcome,
            command_outcome::ACCEPTED,
            "阶段 ack 必须是 accepted（不是终态，结果由扫描结束那条给）"
        );
        assert!(!turn.history_dirty, "扫描没跑完不该改台账");
        assert_eq!(
            inflight.len(),
            1,
            "调查要交给独立任务（inline 执行会没有 inflight）"
        );
        assert_eq!(inflight[0].command.command_id, "cmd-turn");

        for entry in inflight.drain(..) {
            entry.task.abort();
        }
        let _ = std::fs::remove_dir_all(root);
    }

    /// 本机命令行发起的调查不需要阶段回报 —— 没有网关在等这条 ack。
    ///
    /// 回归点：`accepted` 是给管理面看的，如果哪天无差别地对 Local 也回，
    /// 日志/台账会出现没人消费的 `accepted`。
    #[tokio::test]
    async fn a_local_command_reports_no_accepted() {
        let root = local_state_dir("investigate-local-turn");
        let mut config = test_config();
        config.paths.state_dir = root.join("state").display().to_string();
        let scan_root = root.join("scan");
        std::fs::create_dir_all(&scan_root).expect("create scan dir");
        std::fs::write(scan_root.join("sample.log"), b"line\n").expect("write sample");

        let command = AgentCommand {
            command_id: "cmd-local-turn".to_string(),
            requested_at_ms: now_ts_ms(),
            kind: crate::investigate::COMMAND_KIND.to_string(),
            params: serde_json::json!({
                "topic": "disk",
                "path": scan_root.display().to_string(),
                "max_seconds": 1,
            })
            .to_string(),
        };
        let mut history = commands::CommandHistory::default();
        let mut inflight = Vec::new();
        let mut last_refresh: Option<Instant> = None;

        let turn = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            handle_command_queue(
                vec![(command, CommandSource::Local)],
                &config,
                &mut inflight,
                &mut history,
                &mut last_refresh,
                std::time::Duration::from_secs(60),
                now_ts_ms(),
            ),
        )
        .await
        .expect("本机调查也不能按住命令循环");

        assert!(
            turn.acks.is_empty(),
            "本机命令没有对端在等 ack，不该回 accepted"
        );
        assert!(!turn.history_dirty, "扫描没跑完不该改台账");
        assert_eq!(inflight.len(), 1, "本机调查同样要 spawn 到独立任务");

        for entry in inflight.drain(..) {
            entry.task.abort();
        }
        let _ = std::fs::remove_dir_all(root);
    }

    /// 网关没收到 `accepted` 会一直重发同一条：正在跑时**补发**阶段回报，但不起第二个任务。
    ///
    /// 这是 `accepted` 丢掉后的自愈路径：只靠第一次那条，丢包就会让页面永久停在
    /// 「等待认领」（旧的 ack 丢失就是这么表现的）。
    #[tokio::test]
    async fn a_redelivered_running_scan_re_acks_accepted_without_a_second_task() {
        let root = local_state_dir("investigate-redeliver");
        let mut config = test_config();
        config.paths.state_dir = root.join("state").display().to_string();
        let scan_root = root.join("scan");
        std::fs::create_dir_all(&scan_root).expect("create scan dir");
        std::fs::write(scan_root.join("sample.log"), b"line\n").expect("write sample");

        let command = AgentCommand {
            command_id: "cmd-redeliver".to_string(),
            requested_at_ms: now_ts_ms(),
            kind: crate::investigate::COMMAND_KIND.to_string(),
            params: serde_json::json!({
                "topic": "disk",
                "path": scan_root.display().to_string(),
                "max_seconds": 30,
            })
            .to_string(),
        };

        let (release, wait) = tokio::sync::oneshot::channel::<()>();
        let mut inflight = vec![InflightInvestigation {
            command: command.clone(),
            source: CommandSource::Remote,
            task: tokio::spawn(async move {
                let _ = wait.await;
                Err::<crate::investigate::InvestigationOutcome, String>("never".to_string())
            }),
        }];
        let mut history = commands::CommandHistory::default();
        let mut last_refresh: Option<Instant> = None;

        let turn = handle_command_queue(
            vec![(command, CommandSource::Remote)],
            &config,
            &mut inflight,
            &mut history,
            &mut last_refresh,
            std::time::Duration::from_secs(60),
            now_ts_ms(),
        )
        .await;

        assert_eq!(turn.acks.len(), 1, "重发时要补一条阶段 ack");
        assert_eq!(turn.acks[0].command_id, "cmd-redeliver");
        assert_eq!(
            turn.acks[0].outcome,
            command_outcome::ACCEPTED,
            "补发的是阶段回报，不是终态"
        );
        assert!(
            turn.acks[0].detail.contains("30"),
            "细节里带上扫描上限：{}",
            turn.acks[0].detail
        );
        assert_eq!(inflight.len(), 1, "不能起第二个任务");
        assert!(!turn.history_dirty, "阶段回报不进台账");

        drop(release);
        for entry in inflight.drain(..) {
            entry.task.abort();
        }
        let _ = std::fs::remove_dir_all(root);
    }

    /// 网关重发一条**已处理过**的命令：只从台账补发 ack，不重跑、不改台账。
    #[tokio::test]
    async fn a_redelivered_command_only_re_acks_from_the_ledger() {
        let config = test_config();
        let mut history = commands::CommandHistory::default();
        history.record(commands::CommandRecord {
            command_id: "cmd-dup".to_string(),
            kind: crate::investigate::COMMAND_KIND.to_string(),
            outcome: command_outcome::SUCCEEDED.to_string(),
            detail: "已经查过".to_string(),
            completed_at_ms: 1,
        });
        let mut inflight = Vec::new();
        let mut last_refresh: Option<Instant> = None;

        let turn = handle_command_queue(
            vec![(
                sample_command("cmd-dup", crate::investigate::COMMAND_KIND, now_ts_ms()),
                CommandSource::Remote,
            )],
            &config,
            &mut inflight,
            &mut history,
            &mut last_refresh,
            std::time::Duration::from_secs(60),
            now_ts_ms(),
        )
        .await;

        assert_eq!(turn.acks.len(), 1, "重发要补 ack，否则网关会一直等");
        assert_eq!(turn.acks[0].command_id, "cmd-dup");
        assert_eq!(turn.acks[0].outcome, command_outcome::SUCCEEDED);
        assert!(!turn.history_dirty, "重发不该再动台账");
        assert!(inflight.is_empty(), "已处理过的命令不能再起扫描");
    }

    /// 不认识的 kind：立刻回 `unsupported`，不猜、不执行。
    #[tokio::test]
    async fn an_unknown_command_kind_is_acked_unsupported() {
        let config = test_config();
        let mut history = commands::CommandHistory::default();
        let mut inflight = Vec::new();
        let mut last_refresh: Option<Instant> = None;

        let turn = handle_command_queue(
            vec![(
                sample_command("cmd-new", "some-future-kind", now_ts_ms()),
                CommandSource::Remote,
            )],
            &config,
            &mut inflight,
            &mut history,
            &mut last_refresh,
            std::time::Duration::from_secs(60),
            now_ts_ms(),
        )
        .await;

        assert_eq!(turn.acks.len(), 1);
        assert_eq!(turn.acks[0].outcome, command_outcome::UNSUPPORTED);
        assert!(
            turn.history_dirty,
            "未知 kind 也要记账（否则重发会再回一遍）"
        );
        assert!(inflight.is_empty());
    }

    /// 收尾的结果要能**跨重启**读回：网关重发靠的就是这份台账。
    #[tokio::test]
    async fn a_drained_result_survives_a_restart() {
        let root = local_state_dir("investigate-ledger");
        let mut config = test_config();
        config.paths.state_dir = root.join("state").display().to_string();
        let state_dir = PathBuf::from(&config.paths.state_dir);
        std::fs::create_dir_all(&state_dir).expect("create state dir");

        let mut history = commands::CommandHistory::default();
        let mut inflight = vec![InflightInvestigation {
            command: sample_command("cmd-persist", crate::investigate::COMMAND_KIND, now_ts_ms()),
            source: CommandSource::Remote,
            task: tokio::spawn(async {
                Err::<crate::investigate::InvestigationOutcome, String>("scan failed".to_string())
            }),
        }];
        for _ in 0..100 {
            if inflight[0].task.is_finished() {
                break;
            }
            tokio::task::yield_now().await;
        }

        let (acks, recorded) = drain_finished_investigations(
            &mut inflight,
            &config,
            &AppliedUplink::default(),
            &state_dir,
            &mut history,
        )
        .await;
        assert_eq!(acks.len(), 1);
        assert!(recorded);

        commands::store_history_async(&state_dir, &history)
            .await
            .expect("store history");
        let reloaded = commands::load_history_async(&state_dir)
            .await
            .expect("reload history");
        let record = reloaded.find("cmd-persist").expect("结果要能从台账读回");
        assert_eq!(record.outcome, command_outcome::FAILED);
        assert!(!record.detail.is_empty());

        let _ = std::fs::remove_dir_all(root);
    }

    /// **心跳不会因为调查在扫而停** —— 本次修复真正要保住的性质。
    ///
    /// 这是仓里唯一一条**跑真实主循环**的用例：假控制面在第一次状态上报的回执里下发一条
    /// `investigate`，之后只数上报。断言的是**顺序**：
    ///
    /// * 阶段 ack（`accepted`）**必须**紧接在下一份上报上 —— 页面靠它从「等待认领」
    ///   切到「调查中」；
    /// * 终态 ack（`succeeded`）**不能**搭在紧接着的下一份上报上 —— 那正是「主循环在这一轮里
    ///   把扫描 `await` 完了」的形状（老实现，一次 disk 调查 120s 就是 120s 没有心跳）；
    /// * 扫描期间必须至少有一次“只有阶段 ack”的上报。
    ///
    /// 这条断言不依赖扫描真实耗时（扫描跑完再快，ack 也得等到下一轮 drain），所以不会因为
    /// 机器快慢而抖。把 spawn 换回 inline `await` 会稳定报「交付 #0，ack 却在 #1」。
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_heartbeat_keeps_beating_while_an_investigation_scans() {
        use std::sync::{Arc, Mutex};

        const COMMAND_ID: &str = "cmd-heartbeat";

        #[derive(Clone)]
        struct StatusHit {
            /// 这次上报回传的 `(command_id, outcome)`。
            acks: Vec<(String, String)>,
        }

        /// 宽容版请求读取器：假服务器**不能**因为一次连接重置就死掉（否则用例会变成超时）。
        async fn read_request(socket: &mut tokio::net::TcpStream) -> Option<String> {
            let mut buffer = Vec::new();
            loop {
                let mut chunk = [0u8; 1024];
                let read = socket.read(&mut chunk).await.ok()?;
                if read == 0 {
                    return None;
                }
                buffer.extend_from_slice(&chunk[..read]);
                let Some(end) = buffer.windows(4).position(|window| window == b"\r\n\r\n") else {
                    continue;
                };
                let headers = String::from_utf8_lossy(&buffer[..end]).to_string();
                let content_length = headers
                    .lines()
                    .find_map(|line| {
                        let (key, value) = line.split_once(':')?;
                        key.trim()
                            .eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse::<usize>().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                if buffer.len() >= end + 4 + content_length {
                    return Some(String::from_utf8_lossy(&buffer).into_owned());
                }
            }
        }

        fn http_response(status: &str, body: &str) -> String {
            format!(
                "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            )
        }

        let root = local_state_dir("investigate-heartbeat");
        let mut config = test_config();
        config.paths.root_dir = root.display().to_string();
        config.paths.run_dir = root.join("run").display().to_string();
        config.paths.state_dir = root.join("state").display().to_string();
        config.paths.log_dir = root.join("log").display().to_string();
        // 文件出口：报告回传会写“无数据面上送通道”，调查本身仍算查成了，不依赖数据面。
        config.telemetry.logs.output.kind = "file".to_string();
        let scan_root = root.join("scan");
        std::fs::create_dir_all(&scan_root).expect("create scan dir");
        std::fs::write(scan_root.join("sample.log"), b"line\n").expect("write sample");

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        config.control_plane.endpoint = Some(format!("http://127.0.0.1:{port}"));
        config.control_plane.tls_mode = Some("http".to_string());

        let params = serde_json::json!({
            "topic": "disk",
            "path": scan_root.display().to_string(),
            "max_seconds": 6,
        })
        .to_string();
        let hits: Arc<Mutex<Vec<StatusHit>>> = Arc::new(Mutex::new(Vec::new()));
        let server_hits = Arc::clone(&hits);
        // 假控制面：只认状态上报（第一条回执带调查命令），其余路径一律 404（循环容忍）。
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let Some(request) = read_request(&mut socket).await else {
                    continue;
                };
                let response = if request.starts_with("POST /api/v1/agent/status") {
                    let body = request.split("\r\n\r\n").nth(1).unwrap_or_default();
                    let reported: Vec<(String, String)> =
                        serde_json::from_str::<serde_json::Value>(body)
                            .ok()
                            .and_then(|value| value.get("command_acks").cloned())
                            .and_then(|acks| acks.as_array().cloned())
                            .map(|acks| {
                                acks.iter()
                                    .map(|ack| {
                                        (
                                            ack.get("command_id")
                                                .and_then(|id| id.as_str())
                                                .unwrap_or_default()
                                                .to_string(),
                                            ack.get("outcome")
                                                .and_then(|outcome| outcome.as_str())
                                                .unwrap_or_default()
                                                .to_string(),
                                        )
                                    })
                                    .collect()
                            })
                            .unwrap_or_default();
                    let deliver = {
                        let mut hits = server_hits.lock().expect("hits");
                        hits.push(StatusHit { acks: reported });
                        hits.len() == 1
                    };
                    let ack = serde_json::json!({
                        "agent_id": "agent-x",
                        "instance_id": "instance-x",
                        "acknowledged_at": "2026-11-01T00:00:00Z",
                        "commands": if deliver {
                            vec![serde_json::json!({
                                "command_id": COMMAND_ID,
                                "requested_at_ms": now_ts_ms(),
                                "kind": crate::investigate::COMMAND_KIND,
                                "params": params,
                            })]
                        } else {
                            Vec::new()
                        },
                    })
                    .to_string();
                    http_response("202 Accepted", &ack)
                } else {
                    http_response("404 Not Found", "{}")
                };
                let _ = socket.write_all(response.as_bytes()).await;
            }
        });

        let runner = {
            let config = config.clone();
            tokio::spawn(async move {
                let loop_ctx = DaemonLoop {
                    config: &config,
                    exec_bin: ::std::path::Path::new(""),
                    upgrader_bin: ::std::path::Path::new(""),
                    config_dir: ::std::path::Path::new(""),
                };
                run_forever_async(loop_ctx).await
            })
        };

        let deadline = Instant::now() + Duration::from_secs(90);
        let (claimed_index, ack_index) = loop {
            if runner.is_finished() {
                panic!("主循环提前退出：{:?}", runner.await);
            }
            let snapshot = hits.lock().expect("hits").clone();
            let find = |want_stage: bool| {
                snapshot.iter().position(|hit| {
                    hit.acks.iter().any(|(id, outcome)| {
                        id == COMMAND_ID && (outcome == command_outcome::ACCEPTED) == want_stage
                    })
                })
            };
            if let (Some(claimed), Some(ack)) = (find(true), find(false)) {
                break (claimed, ack);
            }
            assert!(
                Instant::now() < deadline,
                "等不到调查的 ack；已收到 {} 次状态上报",
                snapshot.len()
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        };

        let snapshot = hits.lock().expect("hits").clone();
        // 交付在第 0 次上报里。若主循环在等扫描，终态 ack 会紧接在第 1 次 —— 那正是要防的回归。
        assert!(
            ack_index >= 2,
            "扫描期间必须还有心跳：交付 #0，终态 ack 却在 #{ack_index}"
        );
        assert!(
            claimed_index < ack_index,
            "阶段 ack 要先到：已认领 #{claimed_index}，终态 #{ack_index}"
        );
        assert!(snapshot[0].acks.is_empty(), "交付那次还没有结果");
        let outcome_at = |index: usize| {
            snapshot[index]
                .acks
                .iter()
                .find(|(id, _)| id == COMMAND_ID)
                .map(|(_, outcome)| outcome.clone())
                .expect("调查的 ack")
        };
        assert_eq!(
            outcome_at(claimed_index),
            command_outcome::ACCEPTED,
            "先到的那条是阶段回报（页面显示「调查中」）"
        );
        assert_eq!(
            outcome_at(ack_index),
            command_outcome::SUCCEEDED,
            "文件出口下也算查成了（回传失败不影响 outcome）"
        );

        runner.abort();
        server.abort();
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn flow_watch_rule_id_sanitizes_and_fits_the_contract_limit() {
        assert_eq!(
            crate::watch_flow::rule_id_for_command("cmd:host:1"),
            "cmd_host_1"
        );
        let long = format!("cmd_{}_investigate_1799999999999999", "a".repeat(80));
        let id = crate::watch_flow::rule_id_for_command(&long);
        assert_eq!(id.len(), 64);
        assert!(id.ends_with("1799999999999999"));
        assert!(
            id.chars()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.'))
        );
    }

    #[tokio::test]
    async fn flow_watch_remaining_time_comes_from_the_command_age() {
        let config = test_config();
        let mut flow_runtime = FlowRuntime::new(
            FlowScope::All,
            FlowUplinkLimits::from(&config.telemetry.flows),
        );
        let mut active = Vec::new();
        let mut inflight = Vec::new();
        let mut history = commands::CommandHistory::default();
        let mut last_refresh = None;
        let now = now_ts_ms();
        let mut command = sample_command(
            "cmd-remaining",
            crate::watch_flow::COMMAND_KIND,
            now - 4_000,
        );
        command.params = r#"{"duration_seconds":10}"#.to_string();
        let turn = handle_command_queue_with_keys(
            vec![(command, CommandSource::Remote)],
            &config,
            None,
            None,
            &mut inflight,
            &mut Vec::new(),
            &mut Vec::new(),
            &mut active,
            Some(&mut flow_runtime),
            &mut history,
            &mut last_refresh,
            Duration::from_secs(30),
            now,
        )
        .await;
        assert_eq!(turn.acks[0].outcome, command_outcome::ACCEPTED);
        assert!(
            turn.acks[0].detail.contains("（6s）"),
            "{}",
            turn.acks[0].detail
        );
        assert!(
            active[0].deadline.saturating_duration_since(Instant::now()) <= Duration::from_secs(6)
        );

        // 已超过请求时长的重发命令：明确失败，不新起观测会话。
        let mut stale =
            sample_command("cmd-expired", crate::watch_flow::COMMAND_KIND, now - 11_000);
        stale.params = r#"{"duration_seconds":10}"#.to_string();
        let expired = handle_command_queue_with_keys(
            vec![(stale, CommandSource::Remote)],
            &config,
            None,
            None,
            &mut inflight,
            &mut Vec::new(),
            &mut Vec::new(),
            &mut active,
            Some(&mut flow_runtime),
            &mut history,
            &mut last_refresh,
            Duration::from_secs(30),
            now,
        )
        .await;
        assert_eq!(expired.acks[0].outcome, command_outcome::FAILED);
        assert!(expired.acks[0].detail.contains("超过观测时长"));
        assert_eq!(active.len(), 1);
    }

    #[tokio::test]
    async fn flow_watch_command_registers_a_temp_session_and_duplicates_are_idempotent() {
        let config = test_config();
        let mut flow_runtime = FlowRuntime::new(
            FlowScope::All,
            FlowUplinkLimits::from(&config.telemetry.flows),
        );
        let mut active = Vec::new();
        let mut inflight = Vec::new();
        let mut history = commands::CommandHistory::default();
        let mut last_refresh = None;
        let mut command = sample_command(
            "cmd-flow-watch",
            crate::watch_flow::COMMAND_KIND,
            now_ts_ms(),
        );
        command.params =
            r#"{"duration_seconds":10,"cidrs":["10.0.0.0/8"],"ports":[22]}"#.to_string();

        let turn = handle_command_queue_with_keys(
            vec![(command.clone(), CommandSource::Remote)],
            &config,
            None,
            None,
            &mut inflight,
            &mut Vec::new(),
            &mut Vec::new(),
            &mut active,
            Some(&mut flow_runtime),
            &mut history,
            &mut last_refresh,
            Duration::from_secs(30),
            now_ts_ms(),
        )
        .await;
        assert_eq!(turn.acks.len(), 1);
        assert_eq!(turn.acks[0].outcome, command_outcome::ACCEPTED);
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].rule_id, "cmd-flow-watch");
        assert!(inflight.is_empty(), "flow-watch 不起扫描任务，由主循环驱动");
        assert!(
            flow_runtime
                .temp_watch_remaining("cmd-flow-watch")
                .is_some()
        );

        // 网关重发同一条（终态 ack 未到）：只补 accepted，不重起会话。
        let duplicate = handle_command_queue_with_keys(
            vec![(command, CommandSource::Remote)],
            &config,
            None,
            None,
            &mut inflight,
            &mut Vec::new(),
            &mut Vec::new(),
            &mut active,
            Some(&mut flow_runtime),
            &mut history,
            &mut last_refresh,
            Duration::from_secs(30),
            now_ts_ms(),
        )
        .await;
        assert_eq!(duplicate.acks.len(), 1);
        assert_eq!(duplicate.acks[0].outcome, command_outcome::ACCEPTED);
        assert!(duplicate.acks[0].detail.contains("内网流量观测中"));
        assert_eq!(active.len(), 1, "重复命令不能多起一个观测会话");
    }

    #[test]
    fn a_watch_flow_command_with_bad_params_is_rejected() {
        let now = now_ts_ms();
        let mut command = sample_command("c-watch-flow-bad", crate::watch_flow::COMMAND_KIND, now);
        command.params = r#"{"duration_seconds":9999}"#.to_string();
        match evaluate_command(&command, false, None, Duration::from_secs(30), now) {
            CommandVerdict::BadWatchFlowParams(detail) => {
                assert!(detail.contains("duration_seconds"), "{detail}");
            }
            other => panic!("expected BadWatchFlowParams, got {other:?}"),
        }
    }

    #[test]
    fn record_command_writes_the_ledger_and_returns_an_ack() {
        let mut history = commands::CommandHistory::default();
        let command = sample_command("c-1", command_kind::REFRESH_FACTS, 1);

        let ack = record_command(
            &mut history,
            &command,
            command_outcome::SUCCEEDED,
            "probes=6 failed=0".to_string(),
            2,
        );
        assert_eq!(ack.command_id, "c-1");
        assert_eq!(ack.outcome, command_outcome::SUCCEEDED);
        assert_eq!(ack.detail, "probes=6 failed=0");
        assert_eq!(
            history.find("c-1").map(|record| record.detail.as_str()),
            Some("probes=6 failed=0")
        );

        // 同一 id 再记一次覆盖，不新增 —— 这是“网关重发只补结果”的去重依据。
        let ack = record_command(
            &mut history,
            &command,
            command_outcome::FAILED,
            "retry".to_string(),
            3,
        );
        assert_eq!(ack.outcome, command_outcome::FAILED);
        assert_eq!(history.entries.len(), 1);
        assert_eq!(
            history.find("c-1").map(|record| record.outcome.as_str()),
            Some(command_outcome::FAILED)
        );
    }
    fn sample_plan_for_agent(agent_id: &str) -> wist_contracts::action_plan::ActionPlan {
        use wist_contracts::action_plan::{
            ActionPlan, ActionPlanConstraints, ActionPlanMeta, ActionPlanProgram, ActionPlanStep,
            ActionPlanTarget, ApprovalMode, RiskLevel,
        };
        ActionPlan::new(
            ActionPlanMeta {
                action_id: "act-plan-1".to_string(),
                request_id: "req-plan-1".to_string(),
                template_id: None,
                tenant_id: "tenant".to_string(),
                environment_id: "dev".to_string(),
                plan_version: 1,
                compiled_at: "2026-01-01T00:00:00Z".to_string(),
                expires_at: "2031-01-01T00:00:00Z".to_string(),
            },
            ActionPlanTarget {
                agent_id: agent_id.to_string(),
                instance_id: None,
                node_id: "node".to_string(),
                host_name: None,
                platform: "linux".to_string(),
                arch: "x86_64".to_string(),
                selectors: Default::default(),
            },
            ActionPlanConstraints {
                risk_level: RiskLevel::R0,
                approval_ref: None,
                approval_mode: ApprovalMode::NotRequired,
                requested_by: "tester".to_string(),
                reason: None,
                max_total_duration_ms: 30_000,
                step_timeout_default_ms: 10_000,
                execution_profile: "agent_exec_v1".to_string(),
                required_capabilities: vec!["disk.cleanup.preview".to_string()],
                allow: None,
            },
            ActionPlanProgram {
                entry: "s1".to_string(),
                steps: vec![ActionPlanStep {
                    id: "s1".to_string(),
                    kind: "invoke".to_string(),
                    op: Some("disk.cleanup.preview".to_string()),
                    args: Some(serde_json::json!({ "target": "tmp" })),
                }],
            },
        )
    }

    #[test]
    fn an_action_plan_command_is_parsed_into_a_plan() {
        let now = now_ts_ms();
        let plan = sample_plan_for_agent("agent-x");
        let mut command = sample_command("c-plan", command_kind::ACTION_PLAN, now);
        command.params = serde_json::to_string(&plan).expect("encode plan");

        match evaluate_command(&command, false, None, Duration::from_secs(60), now) {
            CommandVerdict::AcceptActionPlan(parsed) => {
                assert_eq!(parsed.meta.action_id, "act-plan-1");
                assert_eq!(parsed.target.agent_id, "agent-x");
            }
            other => panic!("unexpected verdict: {other:?}"),
        }
    }

    #[test]
    fn a_broken_action_plan_is_reported_not_guessed() {
        let now = now_ts_ms();
        let mut command = sample_command("c-bad-plan", command_kind::ACTION_PLAN, now);
        command.params = "{nope".to_string();
        match evaluate_command(&command, false, None, Duration::from_secs(60), now) {
            CommandVerdict::BadActionPlanParams(detail) => {
                assert!(detail.contains("ActionPlan"), "{detail}");
            }
            other => panic!("unexpected verdict: {other:?}"),
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn an_action_plan_command_is_reviewed_and_queued() {
        let root = local_state_dir("plan-queue");
        let mut config = test_config();
        config.paths.run_dir = root.join("run").display().to_string();
        config.paths.state_dir = root.join("state").display().to_string();
        config.paths.log_dir = root.join("log").display().to_string();
        std::fs::create_dir_all(root.join("run")).expect("run dir");
        std::fs::create_dir_all(root.join("state")).expect("state dir");

        let now = now_ts_ms();
        let plan = sample_plan_for_agent("agent-x");
        let mut command = sample_command("c-plan-queue", command_kind::ACTION_PLAN, now);
        command.params = serde_json::to_string(&plan).expect("encode plan");

        let mut inflight = Vec::new();
        let mut history = commands::CommandHistory::default();
        let mut last_refresh: Option<Instant> = None;
        let turn = handle_command_queue(
            vec![(command, CommandSource::Remote)],
            &config,
            &mut inflight,
            &mut history,
            &mut last_refresh,
            Duration::from_secs(60),
            now,
        )
        .await;

        assert_eq!(turn.acks.len(), 1);
        assert_eq!(turn.acks[0].outcome, command_outcome::ACCEPTED);
        let queue_path =
            crate::state_store::execution_queue::path_for(Path::new(&config.paths.state_dir));
        let queue =
            crate::state_store::execution_queue::load_or_default(&queue_path).expect("queue");
        assert_eq!(queue.items.len(), 1, "plan must be enqueued once");

        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn a_plan_for_another_agent_is_rejected_with_a_stable_code() {
        let root = local_state_dir("plan-wrong-agent");
        let mut config = test_config();
        config.paths.run_dir = root.join("run").display().to_string();
        config.paths.state_dir = root.join("state").display().to_string();
        std::fs::create_dir_all(root.join("run")).expect("run dir");
        std::fs::create_dir_all(root.join("state")).expect("state dir");

        let now = now_ts_ms();
        let plan = sample_plan_for_agent("some-other-agent");
        let mut command = sample_command("c-plan-wrong", command_kind::ACTION_PLAN, now);
        command.params = serde_json::to_string(&plan).expect("encode plan");

        let mut inflight = Vec::new();
        let mut history = commands::CommandHistory::default();
        let mut last_refresh: Option<Instant> = None;
        let turn = handle_command_queue(
            vec![(command, CommandSource::Remote)],
            &config,
            &mut inflight,
            &mut history,
            &mut last_refresh,
            Duration::from_secs(60),
            now,
        )
        .await;

        assert_eq!(turn.acks.len(), 1);
        assert_eq!(turn.acks[0].outcome, command_outcome::FAILED);
        assert!(
            turn.acks[0].detail.contains("target_mismatch"),
            "{}",
            turn.acks[0].detail
        );
        let queue_path =
            crate::state_store::execution_queue::path_for(Path::new(&config.paths.state_dir));
        let queue =
            crate::state_store::execution_queue::load_or_default(&queue_path).expect("queue");
        assert!(queue.items.is_empty());

        let _ = std::fs::remove_dir_all(root);
    }
}

#[cfg(test)]
mod source_refresh_tests {
    use super::*;

    fn sample(id: &str, kind: &str, params: &str, at: i64) -> AgentCommand {
        AgentCommand {
            command_id: id.to_string(),
            requested_at_ms: at,
            kind: kind.to_string(),
            params: params.to_string(),
        }
    }

    #[test]
    fn parse_refresh_sources_accepts_the_documented_vocabulary() {
        let params = r#"{"what":["work","metrics-labels","work"]}"#;
        assert_eq!(
            parse_refresh_sources(params).expect("valid"),
            vec!["work".to_string(), "metrics-labels".to_string()],
            "重复的来源只出现一次（同一来源刷两遍没有意义）"
        );
    }

    #[test]
    fn parse_refresh_sources_rejects_empty_unknown_and_garbage() {
        for (params, needle) in [
            ("", "缺少参数"),
            ("{}", "不是合法 JSON"),
            (r#"{"what":[]}"#, "没有指定任何来源"),
            (r#"{"what":["everything"]}"#, "未知的刷新来源"),
        ] {
            let err = parse_refresh_sources(params).expect_err("must be rejected");
            assert!(err.contains(needle), "{params}: {err}");
        }
    }

    #[test]
    fn evaluate_command_routes_refresh_to_the_source_list() {
        let now = now_ts_ms();
        let interval = Duration::from_secs(60);
        match evaluate_command(
            &sample(
                "c-refresh",
                command_kind::REFRESH,
                r#"{"what":["policies"]}"#,
                now,
            ),
            false,
            None,
            interval,
            now,
        ) {
            CommandVerdict::AcceptRefreshSources(what) => {
                assert_eq!(what, vec!["policies".to_string()])
            }
            other => panic!("expected AcceptRefreshSources, got {other:?}"),
        }

        // 参数坏了如实回 failed（而不是猜一个来源去刷）。
        assert!(matches!(
            evaluate_command(
                &sample("c-bad", command_kind::REFRESH, "{}", now),
                false,
                None,
                interval,
                now
            ),
            CommandVerdict::BadRefreshParams(_)
        ));

        // 过了命令窗口同样不执行。
        assert!(matches!(
            evaluate_command(
                &sample(
                    "c-stale",
                    command_kind::REFRESH,
                    r#"{"what":["work"]}"#,
                    now - COMMAND_STALE_MS - 1
                ),
                false,
                None,
                interval,
                now
            ),
            CommandVerdict::Stale
        ));
    }

    #[test]
    fn the_two_explicit_only_sources_are_accepted_by_the_daemon() {
        // `uplink` / `credentials` 不进 `--all`，但被点名时**必须执行** ——
        // 否则「只能显式指定」就变成了「永远刷不了」。
        let now = now_ts_ms();
        let interval = Duration::from_secs(60);
        for what in ["uplink", "credentials"] {
            let params = format!(r#"{{"what":["{what}"]}}"#);
            match evaluate_command(
                &sample("c-explicit", command_kind::REFRESH, &params, now),
                false,
                None,
                interval,
                now,
            ) {
                CommandVerdict::AcceptRefreshSources(sources) => {
                    assert_eq!(sources, vec![what.to_string()])
                }
                other => panic!("{what}: expected AcceptRefreshSources, got {other:?}"),
            }
        }
    }

    #[test]
    fn source_refresh_verdict_fails_the_whole_command_when_one_source_fails() {
        let requested = vec!["work".to_string(), "policies".to_string()];
        let (outcome, detail) = source_refresh_verdict(
            &requested,
            &[
                ("work", SourceRefresh::Unchanged),
                ("policies", SourceRefresh::Updated),
            ],
        );
        assert_eq!(outcome, command_outcome::SUCCEEDED);
        assert_eq!(detail, "work=unchanged policies=updated");

        let (outcome, detail) = source_refresh_verdict(
            &requested,
            &[
                ("work", SourceRefresh::Updated),
                ("policies", SourceRefresh::Failed),
            ],
        );
        assert_eq!(
            outcome,
            command_outcome::FAILED,
            "点了三项只成两项不是“刷新成功”"
        );
        assert_eq!(detail, "work=updated policies=failed");
    }

    #[test]
    fn source_refresh_verdict_reports_a_source_that_never_ran() {
        // 点了名却没有结果：如实写 skipped 并整体失败，不假装成功。
        let (outcome, detail) = source_refresh_verdict(
            &["metrics-labels".to_string()],
            &[("work", SourceRefresh::Updated)],
        );
        assert_eq!(outcome, command_outcome::FAILED);
        assert_eq!(detail, "metrics-labels=skipped");
    }

    #[test]
    fn a_refresh_command_does_not_take_the_refresh_facts_throttle() {
        // `refresh` 与 `refresh_facts` 是两条独立的通道：前者不该被后者 60s 的节流挡住，
        // 否则「刚点过重采、想再刷一次 label」要白等一分钟。
        let now = now_ts_ms();
        let verdict = evaluate_command(
            &sample(
                "c-labels",
                command_kind::REFRESH,
                r#"{"what":["metrics-labels"]}"#,
                now,
            ),
            true,
            Some(Instant::now()),
            Duration::from_secs(60),
            now,
        );
        assert!(matches!(verdict, CommandVerdict::AcceptRefreshSources(_)));
    }
}

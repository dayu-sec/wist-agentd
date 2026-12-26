//! 每个采集面的**采集结果**（本机观测）：到底采成没采成。
//!
//! 为什么单独一份：`AgentLocalStandingWork` 的 `status` / `acknowledged_version` / `tasks`
//! 只说「工作收到没、准备采哪些文件」，都是**期望**侧的事实。文件不存在、权限不够、
//! 导出器没装、指标目标全部失败，都不改变它们 —— 管理面于是看到一张“看起来正常”的卡。
//! 这里把本 tick 的失败面折算成每个面的结论，随状态上报带给网关。
//!
//! 诚实性边界（与 `telemetry::logs::gate::Withheld` / `UplinkHealth` 同一取向）：
//!   * `ok` 只代表**没观测到失败**，不代表这 tick 有新数据 —— 安静的日志文件是正常态；
//!   * 没有可判定观测时给 `unknown`，不臆造健康；
//!   * 被暂停 / 输出关闸给 `paused`，不报成失败。
//!
//! 覆盖面：日志文件任务、导出器运行、指标采集域，以及签发时就折算不了的单元
//! （`unsupported`）和工作参数解析失败。只做**汇总**，不替代 gateway 侧的就绪度判断。

use std::collections::{BTreeMap, BTreeSet};

use wist_contracts::local_work::{
    AgentLocalCollection, AgentLocalCollectionTarget, CollectionReason, collection_prerequisites,
    collection_reason_kind, collection_result,
};
use wist_metrics::provider::{MetricsCollectionOutcome, outcome_status};

use super::flows_support::FlowReport;
use super::metrics_support::MetricsTick;
use super::telemetry_support::{
    ExporterFailure, ExporterFailureKind, ExporterReport, TelemetryFailure, TelemetryFailureKind,
    TelemetryTick,
};
use crate::control::work::{
    AppliedWorkGrant, UnsupportedUnit, WorkExporterRun, WorkFlowGrant, is_flow_capability,
};
use crate::runtime::daemon::flows_support::FlowFailure;
use crate::state_store::work::StandingWorkRecord;
use crate::telemetry::flows::FlowPlane;
use wist_contracts::work::{CollectionSourceKind, WorkSpecUnit};

/// 每个常驻工作（采集面）最近一轮的采集结果。
#[derive(Debug, Clone, Default)]
pub(super) struct CollectionHealth {
    entries: BTreeMap<String, AgentLocalCollection>,
    /// 导出器失败跨 tick 记忆（`input_id` → 失败）：下一次**成功运行**才清。
    ///
    /// 为什么需要：导出器是周期任务（如 60s），失败后中间每个 tick 都没有新证据 ——
    /// 只看当前 tick 会把 59 秒内的状态错报成 `ok`。
    exporter_failures: BTreeMap<String, ExporterFailure>,
}

impl CollectionHealth {
    /// 某个面的采集结果；`None` = 还没有观测（旧版 seq=0 / 尚未跑过一轮）。
    pub(super) fn get(&self, work_id: &str) -> Option<&AgentLocalCollection> {
        self.entries.get(work_id)
    }

    #[cfg(test)]
    pub(super) fn insert_for_test(&mut self, work_id: &str, collection: AgentLocalCollection) {
        self.entries.insert(work_id.to_string(), collection);
    }

    /// 用本 tick 的证据重算所有面的结论。
    ///
    /// 每 tick 全量重算而不是增量累积：状态要能**恢复**（上一轮失败、这一轮好了就该回到
    /// `ok`），增量记账很容易忘了清。
    ///
    /// 参数多是因为每个都是**不同来源**的一手证据（日志/指标/导出器/流记录 + 关闸态），
    /// 打包成结构体只会把这份清单搬到另一个地方。
    #[allow(clippy::too_many_arguments)]
    pub(super) fn observe(
        &mut self,
        work: &AppliedWorkGrant,
        telemetry: &TelemetryTick,
        metrics: &MetricsTick,
        exporter_report: &ExporterReport,
        flow: &FlowReport,
        uplink_enabled: bool,
        now: &str,
    ) {
        let Some(view) = work.device_view(now) else {
            self.entries.clear();
            self.exporter_failures.clear();
            return;
        };
        let spec_failures: BTreeMap<String, String> = work.spec_failures().into_iter().collect();
        let unsupported = work.unsupported_units();
        let exporters = work.exporter_runs();
        // 两个采集面都算「这个工作在采流记录」，且各自带面标签。
        let flow_grants = work.all_flow_grants();
        // 导出器失败按「下次成功运行」清，不按 tick 清（见字段说明）。
        for failure in &exporter_report.failures {
            self.exporter_failures
                .insert(failure.input_id.clone(), failure.clone());
        }
        for input_id in &exporter_report.succeeded {
            self.exporter_failures.remove(input_id);
        }
        let active_inputs: BTreeSet<&str> =
            exporters.iter().map(|run| run.input_id.as_str()).collect();
        self.exporter_failures
            .retain(|input_id, _| active_inputs.contains(input_id.as_str()));
        let effective_exporter_failures: Vec<ExporterFailure> =
            self.exporter_failures.values().cloned().collect();
        let outcomes = metrics
            .snapshot
            .as_ref()
            .map(|snapshot| snapshot.outcomes.as_slice())
            .unwrap_or(&[]);
        // spool 暂停只走 notifications（工作状态），不进 failures —— 但它确实意味着
        // 「这条输入现在没在读」。合成一条 ProcessingFailed 证据，否则健康面会错报 ok。
        let mut failures = telemetry.failures.clone();
        for notification in &telemetry.notifications {
            if notification.state == super::telemetry_support::WorkState::Paused {
                failures.push(TelemetryFailure {
                    kind: TelemetryFailureKind::ProcessingFailed,
                    input_id: notification.input_id.clone(),
                    path: "-".to_string(),
                    detail: notification.reason.clone(),
                    magnitude: None,
                });
            }
        }
        let mut entries = BTreeMap::new();
        for standing in &view.standing {
            entries.insert(
                standing.work_id.clone(),
                assess(
                    standing,
                    spec_failures.get(&standing.work_id).map(String::as_str),
                    &unsupported,
                    &exporters,
                    &effective_exporter_failures,
                    &failures,
                    &metrics.failures,
                    outcomes,
                    &flow_grants,
                    flow,
                    uplink_enabled,
                    now,
                ),
            );
        }
        self.entries = entries;
    }
}

/// 失败的严重度。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Severity {
    /// 不是故障，也不是配置的正常结果：**本机没这个东西**（跨发行版清单 / 未安装）。
    /// 只当一条原因上报，不影响面级结论。
    NotApplicable,
    /// 不是故障，或只是配置的正常结果（噪音行 / 选源过滤）。
    Ignore,
    /// 采到了，但少了一部分（截断 / 挡下 / 容量触顶）。
    Warn,
    /// 这一项**没有采成**。
    Hard,
}

fn severity(kind: &TelemetryFailureKind) -> Severity {
    match kind {
        // 「本机根本没有这个路径」不算采不到：采集目录里的来源是跨发行版的，
        // 一套清单要在 RHEL / Debian / macOS 上通用，就必然有几条在任意一台机上不存在。
        // 把它算成 hard，等于每台 Ubuntu 永久 4 个黄灯，运维会把黄色当背景。
        TelemetryFailureKind::SourceAbsent => Severity::NotApplicable,
        TelemetryFailureKind::NoiseDropped | TelemetryFailureKind::SelectionFiltered => {
            Severity::Ignore
        }
        TelemetryFailureKind::RecordWithheld
        | TelemetryFailureKind::TruncatedLine
        | TelemetryFailureKind::CapacityExceeded
        | TelemetryFailureKind::CatchupStalled
        | TelemetryFailureKind::HeadlessLinesDropped => Severity::Warn,
        // `MissingInput` 在这里只剩「目标形态不合法」（`~` / 相对路径 / `**`）：
        // 那是**配置错误**（本机肯定采不到），仍然算硬失败。
        TelemetryFailureKind::MissingInput
        | TelemetryFailureKind::Permission
        | TelemetryFailureKind::SharingViolation
        | TelemetryFailureKind::ProcessingFailed
        | TelemetryFailureKind::InvalidOutput
        | TelemetryFailureKind::OutputWriteFailed => Severity::Hard,
    }
}

/// 「无域声明的纯周期指标单元 = 主机指标」时用的域。
///
/// 为什么只有它走特例：主机指标是唯一**纯定时、没有目标选择**的域（`MetricInterval` 就是
/// 它的全部采集输入）；别的域都必须用自己的来源 kind 声明（`KeyProcessMetrics` /
/// `ContainerMetrics` / 各外部系统）。把 `MetricInterval` 直接映成 `host_metrics` 不行 ——
/// 它出现在每个指标单元里（进程/容器的单元同时带它），那会把同一个面推出好几个域。
const PERIODIC_ONLY_DOMAIN: &str = "host_metrics";

/// 一个指标单元声明了哪些采集域（见 [`CollectionSourceKind::metric_domain`]）。
///
/// **域只看来源，不看面名**：面名是策展概念，拿它查表会让“面里藏着一个域”这种错
/// 在运行时被放大成假失败（零目标 → 待就绪），也会让面名写错时域信号静默消失。
fn unit_metric_domains(unit: &WorkSpecUnit) -> Vec<&'static str> {
    let mut declared: Vec<&'static str> = unit
        .sources
        .iter()
        .filter_map(|source| CollectionSourceKind::parse(&source.kind)?.metric_domain())
        .collect();
    // 没有任何域声明、只有周期来源：那就是主机指标的采集单元。
    if declared.is_empty()
        && unit
            .sources
            .iter()
            .any(|source| source.kind == CollectionSourceKind::MetricInterval.as_str())
    {
        declared.push(PERIODIC_ONLY_DOMAIN);
    }
    declared
}

/// 采集面级结果 + **逐目标**结果（指标类才有）。
///
/// 为什么包一层：`assess_inner` 的判定是「面」级聚合，而实例列表要的是「这个 target
/// 采没采上」。`metric_outcomes.sample_targets` 本来就有逐目标结果，这里原样带出去。
#[allow(clippy::too_many_arguments)]
fn assess(
    standing: &StandingWorkRecord,
    spec_failure: Option<&str>,
    unsupported: &[UnsupportedUnit],
    exporters: &[WorkExporterRun],
    exporter_failures: &[ExporterFailure],
    telemetry_failures: &[TelemetryFailure],
    metrics_failures: &[super::metrics_support::MetricsFailure],
    metric_outcomes: &[MetricsCollectionOutcome],
    flow_grants: &[WorkFlowGrant],
    flow: &FlowReport,
    uplink_enabled: bool,
    now: &str,
) -> AgentLocalCollection {
    let mut collection = assess_inner(
        standing,
        spec_failure,
        unsupported,
        exporters,
        exporter_failures,
        telemetry_failures,
        metrics_failures,
        metric_outcomes,
        flow_grants,
        flow,
        uplink_enabled,
        now,
    );
    // 关闸时不采，旧 tick 的结果也不能冒充「这个实例现在采着」。
    if uplink_enabled {
        collection.targets = metric_targets(standing, metric_outcomes);
    }
    collection
}

#[allow(clippy::too_many_arguments)]
fn assess_inner(
    standing: &StandingWorkRecord,
    spec_failure: Option<&str>,
    unsupported: &[UnsupportedUnit],
    exporters: &[WorkExporterRun],
    exporter_failures: &[ExporterFailure],
    telemetry_failures: &[TelemetryFailure],
    metrics_failures: &[super::metrics_support::MetricsFailure],
    metric_outcomes: &[MetricsCollectionOutcome],
    flow_grants: &[WorkFlowGrant],
    flow: &FlowReport,
    uplink_enabled: bool,
    now: &str,
) -> AgentLocalCollection {
    // 关闸与暂停都不是失败：本就不该采，报成故障只会制造噪音。
    if !uplink_enabled {
        return build_collection(
            collection_prerequisites::READY,
            collection_result::CANCELLED,
            vec![reason(
                collection_reason_kind::STANDBY,
                "",
                "数据面上送已关闸（待命）：本机未采集",
            )],
            now,
        );
    }
    if standing.status != "active" {
        return build_collection(
            collection_prerequisites::READY,
            collection_result::CANCELLED,
            vec![reason(
                collection_reason_kind::PAUSED,
                "",
                "工作已暂停（不是采集失败）",
            )],
            now,
        );
    }
    if let Some(detail) = spec_failure {
        return build_collection(
            collection_prerequisites::READY,
            collection_result::FAILURE,
            vec![reason(
                collection_reason_kind::INVALID_SPEC,
                "",
                format!("工作参数无法解析：{detail}"),
            )],
            now,
        );
    }
    // active 但零单元：网关不会下发这种工作；能走到这里通常是恢复时参数丢了/被改坏。
    if standing.units.is_empty() {
        return build_collection(
            collection_prerequisites::READY,
            collection_result::FAILURE,
            vec![reason(
                collection_reason_kind::NO_UNITS,
                "",
                "工作没有可执行单元（参数为空或解析失败）",
            )],
            now,
        );
    }

    let unsupported: Vec<&UnsupportedUnit> = unsupported
        .iter()
        .filter(|unit| unit.work_id == standing.work_id)
        .collect();
    let runs: Vec<&WorkExporterRun> = exporters
        .iter()
        .filter(|run| run.work_id == standing.work_id)
        .collect();

    let task_ids: BTreeSet<&str> = standing
        .tasks
        .iter()
        .map(|task| task.input_id.as_str())
        .collect();

    let mut reasons: Vec<CollectionReason> = Vec::new();
    let mut hard_inputs: BTreeSet<&str> = BTreeSet::new();
    // 本机没有这个路径的来源：不算失败，也不能算“健康”（它根本没在采）。
    let mut absent_inputs: BTreeSet<&str> = BTreeSet::new();
    let mut absent_reasons: Vec<CollectionReason> = Vec::new();
    let mut hard = 0usize;
    let mut soft = 0usize;
    let mut blocked_tool = 0usize;
    let mut blocked_input = 0usize;

    for failure in telemetry_failures {
        if !task_ids.contains(failure.input_id.as_str()) {
            continue;
        }
        let reason = reason(
            reason_kind_for_telemetry(&failure.kind),
            failure.path.clone(),
            failure.detail.clone(),
        );
        match severity(&failure.kind) {
            Severity::Ignore => {}
            // 本机没有这个路径：作为**信息**留在原因里（现场要能回答“这一个到底采不采”），
            // 但不进 hard / soft / blocked，也不拉黄色。排在真实问题之后。
            Severity::NotApplicable => {
                absent_inputs.insert(failure.input_id.as_str());
                push_reason(&mut absent_reasons, reason);
            }
            Severity::Warn => {
                soft += 1;
                push_reason(&mut reasons, reason);
            }
            Severity::Hard => {
                hard_inputs.insert(failure.input_id.as_str());
                push_reason(&mut reasons, reason);
            }
        }
    }
    for item in absent_reasons {
        push_reason(&mut reasons, item);
    }

    // 签发时就折算不了的单元：不是本 tick 的偶发，但同样意味着「这个面采不全」。
    for unit in &unsupported {
        hard += 1;
        push_reason(
            &mut reasons,
            reason(
                collection_reason_kind::UNSUPPORTED,
                unit.unit_id.clone(),
                unit.detail.clone(),
            ),
        );
    }

    // 导出器：失败按运行记（同一个导出器可能被多个单元各跑一份）。
    //
    // 关键区分：**缺工具是前置条件，不是采集错误**。报成 hard failure 会让一个只含
    // 导出器的工作整面变 `failed`（页面红）；这里只当警告 —— 有其它健康的采集内容就
    // `degraded`，没有就 `unknown`（「还采不成」），装上工具后自动回到 `ok`。
    let mut exporter_failed_ids: BTreeSet<&str> = BTreeSet::new();
    let mut exporter_blocked_ids: BTreeSet<&str> = BTreeSet::new();
    for failure in exporter_failures
        .iter()
        .filter(|failure| failure.work_id == standing.work_id)
    {
        match failure.kind {
            ExporterFailureKind::Precondition => {
                exporter_blocked_ids.insert(failure.input_id.as_str());
                blocked_tool += 1;
                push_reason(
                    &mut reasons,
                    reason(
                        collection_reason_kind::MISSING_TOOL,
                        failure.exporter_id.clone(),
                        failure.detail.clone(),
                    ),
                );
            }
            ExporterFailureKind::Run => {
                exporter_failed_ids.insert(failure.input_id.as_str());
                hard += 1;
                push_reason(
                    &mut reasons,
                    reason(
                        collection_reason_kind::RUN_FAILED,
                        failure.exporter_id.clone(),
                        failure.detail.clone(),
                    ),
                );
            }
            // 这三类各有各的处理方向：提权 / 装角色 / 打开通道。
            // 并成 run_failed 会让现场三件事都试一遍，然后都不知道该做哪件。
            ExporterFailureKind::Permission => {
                exporter_failed_ids.insert(failure.input_id.as_str());
                hard += 1;
                push_reason(
                    &mut reasons,
                    reason(
                        collection_reason_kind::PERMISSION,
                        failure.exporter_id.clone(),
                        failure.detail.clone(),
                    ),
                );
            }
            ExporterFailureKind::ChannelMissing => {
                exporter_failed_ids.insert(failure.input_id.as_str());
                hard += 1;
                push_reason(
                    &mut reasons,
                    reason(
                        collection_reason_kind::CHANNEL_MISSING,
                        failure.exporter_id.clone(),
                        failure.detail.clone(),
                    ),
                );
            }
            ExporterFailureKind::AuditPolicyOff => {
                exporter_failed_ids.insert(failure.input_id.as_str());
                hard += 1;
                push_reason(
                    &mut reasons,
                    reason(
                        collection_reason_kind::AUDIT_POLICY_OFF,
                        failure.exporter_id.clone(),
                        failure.detail.clone(),
                    ),
                );
            }
            ExporterFailureKind::ChannelDisabled => {
                exporter_failed_ids.insert(failure.input_id.as_str());
                hard += 1;
                push_reason(
                    &mut reasons,
                    reason(
                        collection_reason_kind::CHANNEL_DISABLED,
                        failure.exporter_id.clone(),
                        failure.detail.clone(),
                    ),
                );
            }
            ExporterFailureKind::InvalidSpec => {
                exporter_failed_ids.insert(failure.input_id.as_str());
                hard += 1;
                push_reason(
                    &mut reasons,
                    reason(
                        collection_reason_kind::INVALID_SPEC,
                        failure.exporter_id.clone(),
                        failure.detail.clone(),
                    ),
                );
            }
        }
    }
    let exporter_healthy = runs
        .len()
        .saturating_sub(exporter_failed_ids.len() + exporter_blocked_ids.len());

    // 指标：只看这些单元**声明**了的域（面名不参与）。
    let has_metrics_units = standing
        .units
        .iter()
        .any(|unit| unit.capability == "collect_metrics");
    let domains: BTreeSet<&'static str> = standing
        .units
        .iter()
        .filter(|unit| unit.capability == "collect_metrics")
        .flat_map(unit_metric_domains)
        .collect();
    let mut metric_healthy = 0usize;
    if has_metrics_units {
        // tick 级失败（目标视图读不到 / 快照落盘失败）不是“采集失败”：快照可能还在用缓存，
        // 指标也可能已经发出去了 —— 只算软问题。
        for failure in metrics_failures {
            soft += 1;
            push_reason(
                &mut reasons,
                reason(
                    collection_reason_kind::RUN_FAILED,
                    failure.phase.clone(),
                    failure.detail.clone(),
                ),
            );
        }
        for domain in &domains {
            let Some(outcome) = metric_outcomes
                .iter()
                .find(|outcome| outcome.collection_kind == *domain)
            else {
                continue;
            };
            match outcome.status.as_str() {
                outcome_status::SUCCEEDED => metric_healthy += 1,
                outcome_status::PARTIAL => {
                    // 部分目标成功：算“有内容在采”，但带上软问题。
                    metric_healthy += 1;
                    soft += 1;
                    push_reason(
                        &mut reasons,
                        reason(
                            collection_reason_kind::METRIC_PARTIAL,
                            *domain,
                            format!(
                                "{} 个目标失败（{} 个成功）",
                                outcome.failed_targets, outcome.succeeded_targets
                            ),
                        ),
                    );
                }
                outcome_status::FAILED => {
                    hard += 1;
                    push_reason(
                        &mut reasons,
                        reason(
                            collection_reason_kind::RUN_FAILED,
                            *domain,
                            outcome
                                .last_error
                                .clone()
                                .unwrap_or_else(|| "全部目标采集失败".to_string()),
                        ),
                    );
                }
                // `idle` = 这个域**本轮一个目标都没有**（host / process / container 的 provider
                // 在目标列表为空时给的就是它）。空集不是故障，也不该算「待就绪」：一台没跑容器
                // 的机器并不缺什么，把它记成阻塞项只会把整个面降级成「部分失败」。
                //
                // 但「没有目标」和「不知道为什么没有目标」是两件事：`last_error` 带着本机算
                // 出来的原因（关键进程签名一条没命中 / 容器载体读不到）时，那是真问题，
                // 落到下面那个分支照旧算阻塞项。
                outcome_status::IDLE if outcome.last_error.is_none() => {
                    push_reason(
                        &mut reasons,
                        reason(
                            collection_reason_kind::NO_TARGETS,
                            *domain,
                            "本机当前没有这一类采集目标（不是采集失败）",
                        ),
                    );
                }
                // pending / 带原因的 idle：授权了但还没有可判定的一轮 —— 目标/来源未就绪。
                // `last_error` 带上了“为什么没目标”（如关键进程签名一条都没命中），
                // 这比一句笼统的“首轮未完成”能让现场直接定位。
                _ => {
                    blocked_input += 1;
                    push_reason(
                        &mut reasons,
                        reason(
                            collection_reason_kind::TARGET_NOT_READY,
                            *domain,
                            outcome.last_error.clone().unwrap_or_else(|| {
                                "已授权，尚未观测到采集结果（首轮未完成 / 目标未就绪）".to_string()
                            }),
                        ),
                    );
                }
            }
        }
    }
    let task_hard = hard_inputs.len();
    hard += task_hard;
    // 不存在的来源既不算失败，也不算健康：分母里扣掉，否则“全部不适用”会冒充成功。
    //
    // 用**并集**而不是相加：同一条输入可能同时出现在两边（来源不存在 → 还会尝试回放
    // spool，回放再失败就是一条 `ProcessingFailed`），相加会把健康数多扣一次，
    // 把“还有文件在采”的面误判成 `failure`。
    let unhealthy: BTreeSet<&str> = hard_inputs
        .iter()
        .chain(absent_inputs.iter())
        .copied()
        .collect();
    let task_healthy = task_ids.len().saturating_sub(unhealthy.len());
    // 主机流记录（两个采集面）：常驻 tc/eBPF 观测，与文件任务/导出器/指标并列。
    //
    // 按**面**折叠：授权了哪个面，就只看那个面的证据。两个面共有的失败（qdisc / verifier /
    // 权限 / 内核 / 上送）属于整条采集，不管哪个面在采都算一次 —— 但**不能**因为一个面
    // 的问题就说另一个面也坏了。
    let granted_planes: Vec<FlowPlane> = FlowPlane::ALL
        .into_iter()
        .filter(|plane| {
            flow_grants
                .iter()
                .any(|grant| grant.work_id == standing.work_id && grant.plane == *plane)
        })
        .collect();
    // 内网关注（WatchFlow）是一个独立采集面，不在 `FlowPlane` 的两值枚举里；
    // 直接按该工作的来源判定（只认可执行 target，坏 target 已进 unsupported）。
    let internal_granted = standing.units.iter().any(|unit| {
        unit.sources.iter().any(|source| {
            source.kind == CollectionSourceKind::WatchFlow.as_str()
                && wist_contracts::work::is_executable_source(&source.kind, &source.target)
        })
    });
    // Sysmon 网络连接（Windows）是独立采集面：与 eBPF 的两个 FlowPlane 互不折叠。
    let sysmon_granted = standing.units.iter().any(|unit| {
        is_flow_capability(&unit.capability)
            && unit.sources.iter().any(|source| {
                source.kind == CollectionSourceKind::SysmonFlow.as_str()
                    && CollectionSourceKind::SysmonFlow.accepts_target(&source.target)
            })
    });
    let flow_granted = !granted_planes.is_empty() || internal_granted;
    let mut flow_healthy = 0usize;
    if flow_granted {
        // 面无关的失败只算一次；面自己的失败只算给那个面（每个 failure 只出现一次，天然去重）。
        let flow_failures: Vec<&FlowFailure> = flow
            .failures
            .iter()
            .filter(|failure| {
                failure
                    .plane
                    .is_none_or(|plane| granted_planes.contains(&plane))
            })
            .collect();
        for failure in &flow_failures {
            match failure.kind {
                collection_reason_kind::UNSUPPORTED | collection_reason_kind::PERMISSION => {
                    blocked_tool += 1;
                }
                collection_reason_kind::SOURCE_NOT_READY
                | collection_reason_kind::TARGET_NOT_READY => {
                    blocked_input += 1;
                }
                // 采到了但少了一部分（网卡在窗口结束前消失、聚合表淘汰）：软问题，不当失败。
                collection_reason_kind::INCOMPLETE_DATA | collection_reason_kind::TRUNCATED => {
                    soft += 1;
                }
                _ => hard += 1,
            }
            push_reason(
                &mut reasons,
                reason(
                    failure.kind,
                    failure.subject.clone(),
                    failure.detail.clone(),
                ),
            );
        }
        for plane in &granted_planes {
            let stats = &flow.planes[plane.index() as usize];
            // 窗口级的 `truncated` 是软问题（早就进记录里了）；这里只把它提升成「整体持续被截断」。
            // 只用「有窗口记录被标 truncated」判 partial：BPF `drops` 里还包含链路本地/组播/
            // ICMPv6 ND 这类**预期噪声**，仅凭它判 partial 会让纯 v6 噪声主机常亮。丢包数
            // 仍然进 `kernel_dropped_packets` 计数与指标，供对账，不改变采集面结论。
            if stats.truncated_windows > 0 {
                soft += 1;
                let subject = match plane {
                    FlowPlane::Internet => "flow_map",
                    FlowPlane::Full => "flow_map_full",
                };
                push_reason(
                    &mut reasons,
                    reason(
                        collection_reason_kind::TRUNCATED,
                        subject,
                        format!(
                            "[{}] {} 条窗口记录带着聚合表淘汰（truncated=true，本面内核丢 {} 包，量级不可解释）",
                            plane.as_str(),
                            stats.truncated_windows,
                            stats.kernel_dropped_packets
                        ),
                    ),
                );
            }
            if stats.collecting {
                flow_healthy += 1;
            } else if flow_failures.is_empty() {
                // 授权了、采集器没在跑、也没给出原因：本拍才刚授权（下一拍就有了）。
                blocked_input += 1;
                push_reason(
                    &mut reasons,
                    reason(
                        collection_reason_kind::TARGET_NOT_READY,
                        "flow_ebpf",
                        format!(
                            "{} 面已授权，采集器尚未启动（本拍刚开始或正在等重试冷却）",
                            plane.as_str()
                        ),
                    ),
                );
            }
        }
        if internal_granted {
            if flow.collecting {
                flow_healthy += 1;
            } else if flow_failures.is_empty() {
                blocked_input += 1;
                push_reason(
                    &mut reasons,
                    reason(
                        collection_reason_kind::TARGET_NOT_READY,
                        "flow_ebpf",
                        "内网关注面已授权，采集器尚未启动（本拍刚开始或正在等重试冷却）",
                    ),
                );
            }
        }
    }
    // Sysmon 网络连接面：授权了就看 Sysmon 自己的采集证据与失败（共享失败也影响它）。
    // 它与 eBPF 面分开计数、分开上报，不让一个面的状态冒充另一个面。
    let mut sysmon_healthy = 0usize;
    if sysmon_granted {
        let sysmon_failures: Vec<&FlowFailure> = flow
            .failures
            .iter()
            // 只吃真正与 Sysmon 共享的上送/出口失败；eBPF 专属的物理失败（qdisc /
            // 内核 / 权限 / BPF 加载）虽然 `plane=None`，但和 Sysmon 无关，不能污染它。
            .filter(|failure| {
                failure.plane.is_none()
                    && matches!(failure.subject.as_str(), "uplink" | "flow_output")
            })
            .chain(flow.sysmon.failures.iter())
            .collect();
        for failure in &sysmon_failures {
            match failure.kind {
                collection_reason_kind::UNSUPPORTED | collection_reason_kind::PERMISSION => {
                    blocked_tool += 1;
                }
                collection_reason_kind::SOURCE_NOT_READY
                | collection_reason_kind::TARGET_NOT_READY => {
                    blocked_input += 1;
                }
                collection_reason_kind::INCOMPLETE_DATA | collection_reason_kind::TRUNCATED => {
                    soft += 1;
                }
                _ => hard += 1,
            }
            push_reason(
                &mut reasons,
                reason(
                    failure.kind,
                    failure.subject.clone(),
                    failure.detail.clone(),
                ),
            );
        }
        if flow.sysmon.collecting {
            sysmon_healthy += 1;
        } else if sysmon_failures.is_empty() {
            blocked_input += 1;
            push_reason(
                &mut reasons,
                reason(
                    collection_reason_kind::TARGET_NOT_READY,
                    "sysmon_flow",
                    "Sysmon 网络连接面已授权，采集器尚未启动（本拍刚开始或正在等待通道/游标就绪）",
                ),
            );
        }
    }
    let healthy = task_healthy + exporter_healthy + metric_healthy + flow_healthy + sysmon_healthy;
    let has_content = !task_ids.is_empty()
        || !runs.is_empty()
        || has_metrics_units
        || flow_granted
        || sysmon_granted;
    let has_unsupported = !unsupported.is_empty();

    if !has_content && !has_unsupported {
        push_reason(
            &mut reasons,
            reason(
                collection_reason_kind::NO_CONTENT,
                "",
                "这份授权里没有可执行的采集内容",
            ),
        );
        return build_collection(
            collection_prerequisites::READY,
            collection_result::PENDING,
            reasons,
            now,
        );
    }

    let prerequisites = if blocked_tool + blocked_input > 0 {
        collection_prerequisites::BLOCKED
    } else {
        collection_prerequisites::READY
    };
    let result = if hard > 0 {
        if healthy > 0 {
            collection_result::PARTIAL
        } else {
            collection_result::FAILURE
        }
    } else if blocked_tool > 0 {
        // 缺工具：没执行。没有其它内容就是取消，不是失败。
        if healthy > 0 {
            collection_result::PARTIAL
        } else {
            collection_result::CANCELLED
        }
    } else if blocked_input > 0 {
        // 目标/来源未就绪：还没有可判定的观测。
        if healthy > 0 {
            collection_result::PARTIAL
        } else {
            collection_result::PENDING
        }
    } else if soft > 0 {
        if healthy > 0 {
            collection_result::PARTIAL
        } else {
            // 只有软问题、也没有任何健康信号：不冒充失败。
            collection_result::PENDING
        }
    } else if healthy > 0 {
        collection_result::SUCCESS
    } else {
        collection_result::PENDING
    };

    build_collection(prerequisites, result, reasons, now)
}

/// 结构化原因上限：报告要小，页面扫一眼；完整原因在 agent 日志里。
const MAX_REASON_ITEMS: usize = 5;

/// 逐目标结果上限：常驻面最多几百个目标，带前 N 个即可；超出不影响面级结论。
const MAX_TARGET_ITEMS: usize = 200;

/// 把本 tick 的指标结果折成**逐目标**结果（网关按 `target_ref` join 回实例）。
///
/// 只取**这个采集面自己声明的域**：一台机同时跑着主机 / 进程 / 容器 / 数据库指标，
/// 每个面只该报自己那些目标的成败 —— 否则任何一面的报文都会带上其它域的实例，
/// 实例列表就会拿不相干的结果去对号。
fn metric_targets(
    standing: &StandingWorkRecord,
    outcomes: &[MetricsCollectionOutcome],
) -> Vec<AgentLocalCollectionTarget> {
    let domains: BTreeSet<&'static str> = standing
        .units
        .iter()
        .filter(|unit| unit.capability == "collect_metrics")
        .flat_map(unit_metric_domains)
        .collect();
    if domains.is_empty() {
        return Vec::new();
    }
    let mut targets: Vec<AgentLocalCollectionTarget> = Vec::new();
    for outcome in outcomes {
        if !domains.contains(outcome.collection_kind.as_str()) {
            continue;
        }
        for sample in &outcome.sample_targets {
            if targets.len() >= MAX_TARGET_ITEMS {
                return targets;
            }
            // 空身份 join 不回去，只会让报文里多一条谁也对不上的记录。
            if sample.target_ref.trim().is_empty() {
                continue;
            }
            // 同一个目标出现在多个域里时只留第一条（面级结论已经回答了整体状态）。
            if targets
                .iter()
                .any(|known| known.target_ref == sample.target_ref)
            {
                continue;
            }
            targets.push(AgentLocalCollectionTarget {
                target_ref: sample.target_ref.clone(),
                resource_ref: sample.resource_ref.clone(),
                status: sample.status.clone(),
                last_error: sample.last_error.clone(),
            });
        }
    }
    targets
}

fn reason(kind: &str, subject: impl Into<String>, detail: impl Into<String>) -> CollectionReason {
    CollectionReason {
        kind: kind.to_string(),
        subject: subject.into(),
        detail: detail.into(),
    }
}

fn push_reason(reasons: &mut Vec<CollectionReason>, reason: CollectionReason) {
    if !reasons.iter().any(|existing| {
        existing.kind == reason.kind
            && existing.subject == reason.subject
            && existing.detail == reason.detail
    }) {
        reasons.push(reason);
    }
}

fn build_collection(
    prerequisites: &str,
    result: &str,
    mut reasons: Vec<CollectionReason>,
    now: &str,
) -> AgentLocalCollection {
    reasons.truncate(MAX_REASON_ITEMS);
    AgentLocalCollection {
        prerequisites: prerequisites.to_string(),
        result: result.to_string(),
        reasons,
        observed_at: now.to_string(),
        targets: Vec::new(),
    }
}

fn reason_kind_for_telemetry(kind: &TelemetryFailureKind) -> &'static str {
    use TelemetryFailureKind::*;
    match kind {
        // 「本机没有这个路径」与「形态不合法」在管理面上是同一列（采集结果里的输入问题），
        // 区别由 severity 决定：前者不拉黄/红，后者算硬失败。
        SourceAbsent | MissingInput => collection_reason_kind::MISSING_INPUT,
        // 两条都是"打不开文件"，但动作不同：提权 vs 请对方放开共享。
        Permission => collection_reason_kind::PERMISSION,
        SharingViolation => collection_reason_kind::SHARING_VIOLATION,
        ProcessingFailed | InvalidOutput | OutputWriteFailed => collection_reason_kind::RUN_FAILED,
        TruncatedLine => collection_reason_kind::TRUNCATED,
        // 持续追不平 = 这一面没读全（落后），与“挡下 / 触顶”同档：软缺陷，不判 failure。
        RecordWithheld | CapacityExceeded | HeadlessLinesDropped | CatchupStalled => {
            collection_reason_kind::INCOMPLETE_DATA
        }
        // Ignore 类不会走到这里（调用方先按 severity 过滤）。
        NoiseDropped | SelectionFiltered => "",
    }
}

#[cfg(test)]
mod tests {

    /// Windows 采集面用到的原因码必须都在契约闭集里。
    ///
    /// 编译期能保证常量存在；这里再钉一次 `ALL`（网关/页面按闭集渲染，
    /// 加了常量却漏登记等于白加）。
    /// 打不开文件是**硬失败**（本图这个输入今天采不到），不是"不适用"也不是"软问题"。
    #[test]
    fn file_open_failures_are_hard_failures() {
        use super::super::telemetry_support::TelemetryFailureKind;
        for kind in [
            TelemetryFailureKind::Permission,
            TelemetryFailureKind::SharingViolation,
        ] {
            assert_eq!(severity(&kind), Severity::Hard, "{kind:?}");
        }
    }

    /// "打不开文件"的两条必须落到不同原因码：提权 vs 请对方放开共享。
    #[test]
    fn file_open_failures_map_to_distinct_reason_kinds() {
        use super::super::telemetry_support::TelemetryFailureKind;
        assert_eq!(
            reason_kind_for_telemetry(&TelemetryFailureKind::Permission),
            collection_reason_kind::PERMISSION
        );
        assert_eq!(
            reason_kind_for_telemetry(&TelemetryFailureKind::SharingViolation),
            collection_reason_kind::SHARING_VIOLATION
        );
        assert_eq!(
            reason_kind_for_telemetry(&TelemetryFailureKind::ProcessingFailed),
            collection_reason_kind::RUN_FAILED
        );
    }

    #[test]
    fn windows_collection_reason_kinds_are_in_the_contract_vocabulary() {
        for kind in [
            collection_reason_kind::AUDIT_POLICY_OFF,
            collection_reason_kind::CHANNEL_MISSING,
            collection_reason_kind::CHANNEL_DISABLED,
            collection_reason_kind::PROTECTED_PROCESS,
            collection_reason_kind::SHARING_VIOLATION,
            collection_reason_kind::PERMISSION,
            collection_reason_kind::INVALID_SPEC,
        ] {
            assert!(
                collection_reason_kind::ALL.contains(&kind),
                "{kind} 不在契约闭集里"
            );
        }
    }

    use super::super::flows_support::{FlowFailure, PlaneFlowStats};
    use super::*;

    fn detail_text(collection: &AgentLocalCollection) -> String {
        collection
            .reasons
            .iter()
            .map(|reason| {
                if reason.subject.is_empty() {
                    reason.detail.clone()
                } else {
                    format!("{}: {}", reason.subject, reason.detail)
                }
            })
            .collect::<Vec<_>>()
            .join("；")
    }
    use crate::control::work::UnsupportedUnit;
    use crate::state_store::work::{StandingWorkRecord, WorkTaskRecord};
    use wist_contracts::work::{WorkSpecSource, WorkSpecUnit};

    fn task(input_id: &str, path: &str) -> WorkTaskRecord {
        WorkTaskRecord {
            input_id: input_id.to_string(),
            path: path.to_string(),
            startup_position: "tail".to_string(),
        }
    }

    fn standing(tasks: Vec<WorkTaskRecord>) -> StandingWorkRecord {
        StandingWorkRecord {
            work_id: "work-1".to_string(),
            family: "LoginSession".to_string(),
            status: "active".to_string(),
            plan_version: 1,
            acknowledged_version: Some(1),
            effective_from: "2026-11-08T00:00:00Z".to_string(),
            // 真实工作总是带单元；任务是由单元折算出来的。需要零单元的用例自己清空。
            units: vec![WorkSpecUnit {
                unit_id: "unit-1".to_string(),
                capability: "collect_logs".to_string(),
                rule_ref: "r".to_string(),
                requires_privilege: "none".to_string(),
                sources: Vec::new(),
                sensitivity: None,
            }],
            tasks,
        }
    }

    fn failure(
        kind: TelemetryFailureKind,
        input_id: &str,
        path: &str,
        detail: &str,
    ) -> TelemetryFailure {
        TelemetryFailure {
            kind,
            input_id: input_id.to_string(),
            path: path.to_string(),
            detail: detail.to_string(),
            magnitude: None,
        }
    }

    fn assess_simple(
        standing: &StandingWorkRecord,
        failures: &[TelemetryFailure],
    ) -> AgentLocalCollection {
        assess(
            standing,
            None,
            &[],
            &[],
            &[],
            failures,
            &[],
            &[],
            &[],
            &FlowReport::default(),
            true,
            "2026-11-08T00:00:00Z",
        )
    }

    fn quiet_metrics() -> MetricsTick {
        MetricsTick {
            snapshot: None,
            snapshot_persisted: false,
            failures: Vec::new(),
            target_view_loaded: false,
            used_cached_snapshot: false,
        }
    }

    fn exporter_grant() -> AppliedWorkGrant {
        AppliedWorkGrant::restore(&exporter_record())
    }

    fn exporter_record() -> crate::state_store::work::WorkRecord {
        use wist_contracts::work::WorkSpecSource;
        crate::state_store::work::WorkRecord {
            schema_version: crate::state_store::work::SCHEMA_VERSION_V1.to_string(),
            recorded_at: "2026-11-08T00:00:00Z".to_string(),
            gateway_sequence: 1,
            standing: vec![StandingWorkRecord {
                work_id: "work-x".to_string(),
                family: "StorageHealth".to_string(),
                status: "active".to_string(),
                plan_version: 1,
                acknowledged_version: Some(1),
                effective_from: "2026-11-08T00:00:00Z".to_string(),
                units: vec![WorkSpecUnit {
                    unit_id: "smart".to_string(),
                    capability: "collect_logs".to_string(),
                    rule_ref: "r".to_string(),
                    requires_privilege: "root".to_string(),
                    sources: vec![WorkSpecSource {
                        file_metrics: None,
                        event_filter: None,
                        kind: "Exporter".to_string(),
                        target: "smartctl".to_string(),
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
            metrics_interval_seconds: None,
        }
    }

    /// 同一份授权里既有缺工具的导出器，也有正常的日志采集单元。
    fn exporter_grant_with_healthy_task() -> AppliedWorkGrant {
        use wist_contracts::work::WorkSpecSource;
        let mut record = exporter_record();
        record.standing[0].units.push(WorkSpecUnit {
            unit_id: "auth".to_string(),
            capability: "collect_logs".to_string(),
            rule_ref: "r".to_string(),
            requires_privilege: "root".to_string(),
            sources: vec![WorkSpecSource {
                file_metrics: None,
                event_filter: None,
                kind: "FileGlob".to_string(),
                target: "/var/log/auth.log".to_string(),
                multiline: "none".to_string(),
                exclude_globs: Vec::new(),
                suffixes: Vec::new(),
                filters: Default::default(),
                drop_if_contains: Vec::new(),
            }],
            sensitivity: None,
        });
        AppliedWorkGrant::restore(&record)
    }

    fn log_grant() -> AppliedWorkGrant {
        use wist_contracts::work::WorkSpecSource;
        let record = crate::state_store::work::WorkRecord {
            schema_version: crate::state_store::work::SCHEMA_VERSION_V1.to_string(),
            recorded_at: "2026-11-08T00:00:00Z".to_string(),
            gateway_sequence: 1,
            standing: vec![StandingWorkRecord {
                work_id: "work-l".to_string(),
                family: "LoginSession".to_string(),
                status: "active".to_string(),
                plan_version: 1,
                acknowledged_version: Some(1),
                effective_from: "2026-11-08T00:00:00Z".to_string(),
                units: vec![WorkSpecUnit {
                    unit_id: "auth".to_string(),
                    capability: "collect_logs".to_string(),
                    rule_ref: "r".to_string(),
                    requires_privilege: "root".to_string(),
                    sources: vec![WorkSpecSource {
                        file_metrics: None,
                        event_filter: None,
                        kind: "FileGlob".to_string(),
                        target: "/var/log/auth.log".to_string(),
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
            metrics_interval_seconds: None,
        };
        AppliedWorkGrant::restore(&record)
    }

    fn metric_source(kind: &str, target: &str) -> WorkSpecSource {
        WorkSpecSource {
            file_metrics: None,
            event_filter: None,
            kind: kind.to_string(),
            target: target.to_string(),
            multiline: "none".to_string(),
            exclude_globs: Vec::new(),
            suffixes: Vec::new(),
            filters: Default::default(),
            drop_if_contains: Vec::new(),
        }
    }

    /// 指标工作：**来源就是域的声明**（见 `CollectionSourceKind::metric_domain`），
    /// 所以单元必须带真实的来源，不能空着 —— 空来源的指标单元一个域也不声明。
    fn metrics_work_with(family: &str, sources: Vec<WorkSpecSource>) -> StandingWorkRecord {
        let mut work = standing(Vec::new());
        work.family = family.to_string();
        work.units = vec![WorkSpecUnit {
            unit_id: "metrics".to_string(),
            capability: "collect_metrics".to_string(),
            rule_ref: String::new(),
            requires_privilege: "root".to_string(),
            sources,
            sensitivity: None,
        }];
        work
    }

    /// 给一份指标工作再挂一个**声明容器域**的单元（周期 + `ContainerMetrics/auto`）。
    ///
    /// 真实目录里容器指标已经是独立的面（`ContainerMetrics`）；这里造“同一份工作里两个单元”
    /// 是为了直接钩记账规则，不靠具体面名。
    fn with_container_unit(mut work: StandingWorkRecord) -> StandingWorkRecord {
        work.units.push(WorkSpecUnit {
            unit_id: "containers".to_string(),
            capability: "collect_metrics".to_string(),
            rule_ref: String::new(),
            requires_privilege: "root".to_string(),
            sources: vec![
                metric_source("MetricInterval", "15s"),
                metric_source("ContainerMetrics", "auto"),
            ],
            sensitivity: None,
        });
        work
    }

    /// 按面的**真实策展形状**造一份指标工作：
    /// 主机 = 纯周期；关键进程 = 周期 + 签名；容器 = 周期 + auto；外部系统 = 自探域 auto。
    fn metrics_work(family: &str) -> StandingWorkRecord {
        let periodic = metric_source("MetricInterval", "15s");
        let sources = match family {
            "HostMetrics" => vec![periodic],
            "ProcessMetrics" => vec![
                periodic,
                metric_source("KeyProcessMetrics", "unit:kafka|port:9092"),
            ],
            "ContainerMetrics" => vec![periodic, metric_source("ContainerMetrics", "auto")],
            "DatabaseMetrics" => vec![
                metric_source("PostgresInstance", "auto"),
                metric_source("MysqlInstance", "auto"),
                metric_source("DorisCluster", "auto"),
            ],
            "MessageQueueMetrics" => vec![metric_source("KafkaCluster", "auto")],
            // 未知的面（或测试里只关心“有没有指标单元”）：纯周期，即主机指标。
            _ => vec![periodic],
        };
        metrics_work_with(family, sources)
    }

    fn outcome(
        kind: &str,
        status: &str,
        attempted: usize,
        succeeded: usize,
        failed: usize,
        last_error: Option<&str>,
    ) -> MetricsCollectionOutcome {
        MetricsCollectionOutcome {
            collection_kind: kind.to_string(),
            status: status.to_string(),
            attempted_targets: attempted,
            succeeded_targets: succeeded,
            failed_targets: failed,
            dropped_targets: 0,
            last_error: last_error.map(str::to_string),
            runtime_facts: Vec::new(),
            labeled_facts: Vec::new(),
            sample_targets: Vec::new(),
        }
    }

    fn target(
        target_ref: &str,
        status: &str,
        last_error: Option<&str>,
    ) -> wist_metrics::provider::MetricsCollectionTargetSample {
        wist_metrics::provider::MetricsCollectionTargetSample {
            candidate_id: target_ref.to_string(),
            target_ref: target_ref.to_string(),
            status: status.to_string(),
            last_error: last_error.map(str::to_string),
            resource_ref: target_ref.to_string(),
            execution_hints: Vec::new(),
            runtime_facts: Vec::new(),
            labeled_facts: Vec::new(),
        }
    }

    fn outcome_with_targets(
        kind: &str,
        samples: Vec<wist_metrics::provider::MetricsCollectionTargetSample>,
    ) -> MetricsCollectionOutcome {
        let mut outcome = outcome(kind, "partial", samples.len(), 0, samples.len(), None);
        outcome.sample_targets = samples;
        outcome
    }

    /// 每个实例的成败各自带走 —— 实例页要的就是“这一个采没采上”。
    #[test]
    fn each_database_instance_carries_its_own_result() {
        let work = metrics_work("DatabaseMetrics");
        let result = assess(
            &work,
            None,
            &[],
            &[],
            &[],
            &[],
            &[],
            &[outcome_with_targets(
                "pg_metrics",
                vec![
                    target("postgres:127.0.0.1:55432", "succeeded", None),
                    target(
                        "postgres:127.0.0.1:55433",
                        "failed",
                        Some("connection refused"),
                    ),
                ],
            )],
            &[],
            &FlowReport::default(),
            true,
            "2026-11-08T00:00:00Z",
        );
        assert_eq!(result.targets.len(), 2, "{:?}", result.targets);
        assert_eq!(result.targets[0].target_ref, "postgres:127.0.0.1:55432");
        assert_eq!(result.targets[0].status, "succeeded");
        assert_eq!(result.targets[0].last_error, None);
        assert_eq!(result.targets[1].status, "failed");
        assert_eq!(
            result.targets[1].last_error.as_deref(),
            Some("connection refused")
        );
    }

    /// 别的域的目标不进这一面：否则实例列表会拿不相干的结果去对号。
    #[test]
    fn targets_from_domains_the_face_does_not_declare_are_not_reported() {
        let work = metrics_work("DatabaseMetrics");
        let result = assess(
            &work,
            None,
            &[],
            &[],
            &[],
            &[],
            &[],
            &[outcome_with_targets(
                "host_metrics",
                vec![target("host-1:host", "succeeded", None)],
            )],
            &[],
            &FlowReport::default(),
            true,
            "2026-11-08T00:00:00Z",
        );
        assert!(
            result.targets.is_empty(),
            "主机指标不属于数据库面：{:?}",
            result.targets
        );
    }

    /// 空身份 join 不回去；同名目标只留一条。
    #[test]
    fn empty_and_duplicate_targets_are_skipped() {
        let work = metrics_work("DatabaseMetrics");
        let result = assess(
            &work,
            None,
            &[],
            &[],
            &[],
            &[],
            &[],
            &[outcome_with_targets(
                "pg_metrics",
                vec![
                    target("   ", "succeeded", None),
                    target("postgres:127.0.0.1:55432", "succeeded", None),
                    target("postgres:127.0.0.1:55432", "failed", Some("late")),
                ],
            )],
            &[],
            &FlowReport::default(),
            true,
            "2026-11-08T00:00:00Z",
        );
        assert_eq!(result.targets.len(), 1, "{:?}", result.targets);
        assert_eq!(result.targets[0].status, "succeeded");
    }

    /// 上报上限：超出的目标不把报文撑大（面级结论不受影响）。
    #[test]
    fn target_results_are_capped() {
        let work = metrics_work("DatabaseMetrics");
        let samples = (0..MAX_TARGET_ITEMS + 30)
            .map(|index| target(&format!("postgres:127.0.0.1:{index}"), "succeeded", None))
            .collect();
        let result = assess(
            &work,
            None,
            &[],
            &[],
            &[],
            &[],
            &[],
            &[outcome_with_targets("pg_metrics", samples)],
            &[],
            &FlowReport::default(),
            true,
            "2026-11-08T00:00:00Z",
        );
        assert_eq!(result.targets.len(), MAX_TARGET_ITEMS);
    }

    /// 关闸时不采：上一轮的结果不能冒充“现在采着”。
    #[test]
    fn a_closed_uplink_reports_no_targets() {
        let work = metrics_work("DatabaseMetrics");
        let result = assess(
            &work,
            None,
            &[],
            &[],
            &[],
            &[],
            &[],
            &[outcome_with_targets(
                "pg_metrics",
                vec![target("postgres:127.0.0.1:55432", "succeeded", None)],
            )],
            &[],
            &FlowReport::default(),
            false,
            "2026-11-08T00:00:00Z",
        );
        assert_eq!(result.result, collection_result::CANCELLED);
        assert!(result.targets.is_empty(), "{:?}", result.targets);
    }

    #[test]
    fn a_quiet_file_with_no_failure_is_ok() {
        let result = assess_simple(&standing(vec![task("a", "/var/log/a.log")]), &[]);
        assert_eq!(result.result, collection_result::SUCCESS);
        assert!(detail_text(&result).is_empty());
        assert_eq!(result.prerequisites, collection_prerequisites::READY);
        assert_eq!(result.result, collection_result::SUCCESS);
    }

    /// 采集目录是跳发行版的：Ubuntu 上没有 `/var/log/secure`。**缺一条来源不是故障** ——
    /// 面级仍然 ok，但那一条要作为原因留下来（现场得能回答“这个面到底采了哪些文件”）。
    #[test]
    fn a_path_that_is_not_present_is_not_a_failure() {
        let result = assess_simple(
            &standing(vec![
                task("auth", "/var/log/auth.log"),
                task("secure", "/var/log/secure"),
            ]),
            &[failure(
                TelemetryFailureKind::SourceAbsent,
                "secure",
                "/var/log/secure",
                "本机没有这个路径（不适用；不是采集故障）",
            )],
        );
        assert_eq!(result.result, collection_result::SUCCESS);
        assert_eq!(result.result, collection_result::SUCCESS);
        assert_eq!(result.prerequisites, collection_prerequisites::READY);
        assert!(
            result.reasons.iter().any(|reason| {
                reason.kind == collection_reason_kind::MISSING_INPUT
                    && reason.subject == "/var/log/secure"
            }),
            "缺的路径要作为信息留下：{:?}",
            result.reasons
        );
    }

    /// 全部来源本机都不存在：「尚未观测」，不是失败，也不能冒充成功。
    #[test]
    fn every_source_absent_is_pending_not_failed() {
        let result = assess_simple(
            &standing(vec![task("messages", "/var/log/messages")]),
            &[failure(
                TelemetryFailureKind::SourceAbsent,
                "messages",
                "/var/log/messages",
                "本机没有这个路径（不适用；不是采集故障）",
            )],
        );
        assert_eq!(result.result, collection_result::PENDING);
        assert_eq!(result.result, collection_result::PENDING);
        assert_ne!(result.result, collection_result::FAILURE);
    }

    /// 形态不合法（`**` / `~` / 相对路径）仍然是**配置错误**，算硬失败。
    #[test]
    fn an_invalid_target_is_still_a_failure() {
        let result = assess_simple(
            &standing(vec![task("bad", "/var/log/**/*.log")]),
            &[failure(
                TelemetryFailureKind::MissingInput,
                "bad",
                "/var/log/**/*.log",
                "target must be an absolute path without `**`",
            )],
        );
        assert_eq!(result.result, collection_result::FAILURE);
        assert_eq!(result.result, collection_result::FAILURE);
    }

    /// 缺路径不能把同面的真实失败盖掉：有内容在采 + 一条读失败 → 仍然是部分失败。
    #[test]
    fn an_absent_source_does_not_mask_a_real_failure() {
        let result = assess_simple(
            &standing(vec![
                task("kern", "/var/log/kern.log"),
                task("messages", "/var/log/messages"),
                task("audit", "/var/log/audit/audit.log"),
            ]),
            &[
                failure(
                    TelemetryFailureKind::SourceAbsent,
                    "messages",
                    "/var/log/messages",
                    "本机没有这个路径（不适用；不是采集故障）",
                ),
                failure(
                    TelemetryFailureKind::ProcessingFailed,
                    "audit",
                    "/var/log/audit/audit.log",
                    "Permission denied (os error 13)",
                ),
            ],
        );
        assert_eq!(result.result, collection_result::PARTIAL);
        assert_eq!(result.result, collection_result::PARTIAL);
    }

    /// 两条来源本机都不存在：仍在「尚未观测」，且**两条都要留下**。
    ///
    /// 这条同时钉住健康数的分母：不把不存在的来源扣掉，`healthy` 就会是 2 → 冒充成功。
    #[test]
    fn two_absent_sources_are_both_counted_and_stay_pending() {
        let result = assess_simple(
            &standing(vec![
                task("messages", "/var/log/messages"),
                task("secure", "/var/log/secure"),
            ]),
            &[
                failure(
                    TelemetryFailureKind::SourceAbsent,
                    "messages",
                    "/var/log/messages",
                    "本机没有这个路径（不适用；不是采集故障）",
                ),
                failure(
                    TelemetryFailureKind::SourceAbsent,
                    "secure",
                    "/var/log/secure",
                    "本机没有这个路径（不适用；不是采集故障）",
                ),
            ],
        );
        assert_eq!(result.result, collection_result::PENDING);
        assert_eq!(result.result, collection_result::PENDING);
        let missing = result
            .reasons
            .iter()
            .filter(|reason| reason.kind == collection_reason_kind::MISSING_INPUT)
            .count();
        assert_eq!(missing, 2, "{:?}", result.reasons);
    }

    /// 真实问题排在「本机没有这个路径」之前。
    ///
    /// 原因最多留 `MAX_REASON_ITEMS` 条；如果信息项排在前面，真问题会被截掉，
    /// 运维就会看到一张“只有不适用提示、没有失败原因”的卡。
    #[test]
    fn real_problems_come_before_the_absent_paths() {
        let result = assess_simple(
            &standing(vec![
                task("messages", "/var/log/messages"),
                task("audit", "/var/log/audit/audit.log"),
            ]),
            &[
                failure(
                    TelemetryFailureKind::SourceAbsent,
                    "messages",
                    "/var/log/messages",
                    "本机没有这个路径（不适用；不是采集故障）",
                ),
                failure(
                    TelemetryFailureKind::ProcessingFailed,
                    "audit",
                    "/var/log/audit/audit.log",
                    "Permission denied (os error 13)",
                ),
            ],
        );
        let kinds: Vec<&str> = result.reasons.iter().map(|r| r.kind.as_str()).collect();
        assert_eq!(
            kinds.first(),
            Some(&collection_reason_kind::RUN_FAILED),
            "{kinds:?}"
        );
        assert!(
            kinds[1..]
                .iter()
                .all(|kind| *kind == collection_reason_kind::MISSING_INPUT),
            "{kinds:?}"
        );
    }

    /// 同一条输入既「本机没有」又「回放 spool 失败」时，只能占一个不健康名额：
    /// 多扣一次会把“还有其它文件在采”的面从 `partial` 误判成 `failure`。
    #[test]
    fn an_absent_input_that_also_fails_counts_once() {
        let result = assess_simple(
            &standing(vec![
                task("kern", "/var/log/kern.log"),
                task("messages", "/var/log/messages"),
            ]),
            &[
                failure(
                    TelemetryFailureKind::SourceAbsent,
                    "messages",
                    "/var/log/messages",
                    "本机没有这个路径（不适用；不是采集故障）",
                ),
                failure(
                    TelemetryFailureKind::ProcessingFailed,
                    "messages",
                    "/var/log/messages",
                    "failed to replay spool: No such file or directory (os error 2)",
                ),
            ],
        );
        assert_eq!(result.result, collection_result::PARTIAL);
        assert_eq!(result.result, collection_result::PARTIAL);
    }

    /// 软问题（截断 / 触顶）+ 本机没有的路径 = 部分失败：软问题本身不能被降成成功。
    #[test]
    fn an_absent_source_beside_a_soft_problem_is_partial() {
        let result = assess_simple(
            &standing(vec![
                task("kern", "/var/log/kern.log"),
                task("messages", "/var/log/messages"),
            ]),
            &[
                failure(
                    TelemetryFailureKind::SourceAbsent,
                    "messages",
                    "/var/log/messages",
                    "本机没有这个路径（不适用；不是采集故障）",
                ),
                failure(
                    TelemetryFailureKind::TruncatedLine,
                    "kern",
                    "/var/log/kern.log",
                    "line truncated",
                ),
            ],
        );
        assert_eq!(result.result, collection_result::PARTIAL);
        assert_eq!(result.result, collection_result::PARTIAL);
    }

    #[test]
    fn noise_and_selection_filters_do_not_count_as_failures() {
        let result = assess_simple(
            &standing(vec![task("a", "/var/log/a.log")]),
            &[
                failure(
                    TelemetryFailureKind::NoiseDropped,
                    "a",
                    "/var/log/a.log",
                    "drop_if_contains matched",
                ),
                failure(
                    TelemetryFailureKind::SelectionFiltered,
                    "a",
                    "/var/log/a.log",
                    "filters excluded files",
                ),
            ],
        );
        assert_eq!(result.result, collection_result::SUCCESS);
    }

    #[test]
    fn a_soft_problem_alone_does_not_fake_success() {
        let result = assess_simple(
            &standing(vec![task("a", "/var/log/a.log")]),
            &[failure(
                TelemetryFailureKind::TruncatedLine,
                "a",
                "/var/log/a.log",
                "line exceeded max_line_bytes; submitted truncated",
            )],
        );
        assert_eq!(result.result, collection_result::PARTIAL);
        assert_eq!(result.result, collection_result::PARTIAL);
        assert!(
            result
                .reasons
                .iter()
                .any(|reason| reason.kind == collection_reason_kind::TRUNCATED),
            "{:?}",
            result.reasons
        );
        assert!(
            detail_text(&result).contains("truncated"),
            "{}",
            detail_text(&result)
        );
    }

    #[test]
    fn standby_is_paused_not_failed() {
        let result = assess(
            &standing(vec![task("a", "/var/log/a.log")]),
            None,
            &[],
            &[],
            &[],
            &[failure(
                TelemetryFailureKind::MissingInput,
                "a",
                "/var/log/a.log",
                "source path does not exist",
            )],
            &[],
            &[],
            &[],
            &FlowReport::default(),
            false,
            "2026-11-08T00:00:00Z",
        );
        assert_eq!(result.result, collection_result::CANCELLED);
        assert_eq!(result.prerequisites, collection_prerequisites::READY);
        assert_eq!(result.result, collection_result::CANCELLED);
        assert!(
            result
                .reasons
                .iter()
                .any(|reason| reason.kind == collection_reason_kind::STANDBY),
            "{:?}",
            result.reasons
        );
    }

    #[test]
    fn a_paused_work_is_paused_not_failed() {
        let mut work = standing(vec![task("a", "/var/log/a.log")]);
        work.status = "paused".to_string();
        let result = assess_simple(&work, &[]);
        assert_eq!(result.result, collection_result::CANCELLED);
        assert_eq!(result.result, collection_result::CANCELLED);
        assert!(
            result
                .reasons
                .iter()
                .any(|reason| reason.kind == collection_reason_kind::PAUSED),
            "{:?}",
            result.reasons
        );
    }

    #[test]
    fn unsupported_units_make_an_otherwise_healthy_family_degraded() {
        let result = assess(
            &standing(vec![task("a", "/var/log/a.log")]),
            None,
            &[UnsupportedUnit {
                work_id: "work-1".to_string(),
                unit_id: "unit-2".to_string(),
                detail: "UnifiedLogPredicate is not supported".to_string(),
            }],
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
            &FlowReport::default(),
            true,
            "2026-11-08T00:00:00Z",
        );
        assert_eq!(result.result, collection_result::PARTIAL);
        assert!(
            detail_text(&result).contains("unit-2"),
            "{}",
            detail_text(&result)
        );
    }

    #[test]
    fn a_metrics_domain_waiting_for_the_first_round_stays_not_ready() {
        let work = metrics_work("DatabaseMetrics");
        let outcome = MetricsCollectionOutcome {
            collection_kind: "mysql_metrics".to_string(),
            status: "pending".to_string(),
            attempted_targets: 0,
            succeeded_targets: 0,
            failed_targets: 0,
            dropped_targets: 0,
            last_error: None,
            runtime_facts: Vec::new(),
            labeled_facts: Vec::new(),
            sample_targets: Vec::new(),
        };
        let result = assess(
            &work,
            None,
            &[],
            &[],
            &[],
            &[],
            &[],
            &[outcome],
            &[],
            &FlowReport::default(),
            true,
            "2026-11-08T00:00:00Z",
        );
        assert_eq!(result.result, collection_result::PENDING);
        assert_eq!(result.prerequisites, collection_prerequisites::BLOCKED);
        assert_eq!(result.result, collection_result::PENDING);
        // 与「空集」的分界：`pending` 是**目标已配置、但这一轮还没有可判定结果**，
        // 所以它仍然是「待就绪」，不能被归成 `no_targets`。
        assert!(
            result.reasons.iter().any(|reason| reason.kind
                == collection_reason_kind::TARGET_NOT_READY
                && reason.subject == "mysql_metrics"),
            "{:?}",
            result.reasons
        );
        assert!(
            !result
                .reasons
                .iter()
                .any(|reason| reason.kind == collection_reason_kind::NO_TARGETS),
            "{:?}",
            result.reasons
        );
    }

    /// 策展错配（指标单元一个域也没声明）**不在数据面上撑谎**：
    /// 不编一个“目标未就绪”的原因，而是保持静默 `pending`。
    ///
    /// 为什么钉住这个行为：真实目录里每个指标单元都带真来源（`MetricInterval` 兜 host，
    /// 其余自探域），所以「零域」只可能是策展写错。运行期编一个原因会把人引去查
    /// 一个根本没配过的东西；这类错该在策展侧校验里暴露，不在采集结果里伪造。
    #[test]
    fn a_metrics_unit_that_declares_no_domain_stays_silently_pending() {
        // 带 `collect_metrics` 能力，但一条来源也不给 → 一个域也声明不了。
        let work = metrics_work_with("MysteryMetrics", Vec::new());
        let result = assess(
            &work,
            None,
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
            &FlowReport::default(),
            true,
            "2026-11-08T00:00:00Z",
        );

        assert_eq!(result.result, collection_result::PENDING);
        assert_eq!(result.prerequisites, collection_prerequisites::READY);
        assert!(
            result.reasons.is_empty(),
            "零域不该编原因（策展错配不在数据面上撑谎）: {:?}",
            result.reasons
        );
        assert_eq!(detail_text(&result), "");
    }

    /// 关键进程指标：授权了但本机没匹配到进程 → 面的采集结果带**具体原因**，
    /// 而不是笼统的“首轮未完成”。
    ///
    /// 原因链路：发现拍写进 `MetricsTargetView.process_selection_error` →
    /// `build_snapshot` 填到 idle 的 process outcome → 这里进 `target_not_ready` 的明细。
    #[test]
    fn a_process_metrics_face_reports_the_selection_reason() {
        let work = metrics_work("ProcessMetrics");
        let outcome = outcome(
            "process_metrics",
            "idle",
            0,
            0,
            0,
            Some("no process matched unit:kafka|port:9092"),
        );
        let result = assess(
            &work,
            None,
            &[],
            &[],
            &[],
            &[],
            &[],
            &[outcome],
            &[],
            &FlowReport::default(),
            true,
            "2026-11-08T00:00:00Z",
        );
        assert_eq!(result.prerequisites, collection_prerequisites::BLOCKED);
        assert!(
            result.reasons.iter().any(|reason| reason.kind
                == collection_reason_kind::TARGET_NOT_READY
                && reason.subject == "process_metrics"
                && reason.detail.contains("unit:kafka")),
            "{:?}",
            result.reasons
        );
    }

    /// 域只看**来源**，不看面名：把 `KeyProcessMetrics` 单元挂在别的面下（错误策展），
    /// 进程域的信号也不能静默消失。
    ///
    /// 以前靠“面名查表 + 按来源再兜一次”；现在域就诞生于来源，面名根本不参与。
    #[test]
    fn a_key_process_unit_under_another_family_still_observes_process_metrics() {
        let mut work = standing(Vec::new());
        // 故意的错误策展：面写成 HostMetrics，来源却是 KeyProcessMetrics。
        work.family = "HostMetrics".to_string();
        work.units = vec![WorkSpecUnit {
            unit_id: "misplaced".to_string(),
            capability: "collect_metrics".to_string(),
            rule_ref: String::new(),
            requires_privilege: "root".to_string(),
            sources: vec![WorkSpecSource {
                file_metrics: None,
                event_filter: None,
                kind: "KeyProcessMetrics".to_string(),
                target: "unit:kafka".to_string(),
                multiline: "none".to_string(),
                exclude_globs: Vec::new(),
                suffixes: Vec::new(),
                filters: Default::default(),
                drop_if_contains: Vec::new(),
            }],
            sensitivity: None,
        }];
        let process = outcome(
            "process_metrics",
            "idle",
            0,
            0,
            0,
            Some("no process matched unit:kafka"),
        );
        let result = assess(
            &work,
            None,
            &[],
            &[],
            &[],
            &[],
            &[],
            &[process],
            &[],
            &FlowReport::default(),
            true,
            "2026-11-08T00:00:00Z",
        );
        assert!(
            result.reasons.iter().any(|reason| reason.kind
                == collection_reason_kind::TARGET_NOT_READY
                && reason.subject == "process_metrics"),
            "进程域不能因为面名写错就静默消失：{:?}",
            result.reasons
        );
        // 面名不再补域：这个单元没带周期来源，所以不得凭空报一个 host_metrics。
        assert!(
            !result
                .reasons
                .iter()
                .any(|reason| reason.subject == "host_metrics"),
            "{:?}",
            result.reasons
        );
    }

    /// 面名不再是域的来源：主机指标面只产出 `host_metrics`（容器域跟着它自己的面走），
    /// 关键进程面只产出 `process_metrics`。
    #[test]
    fn a_family_only_covers_the_domains_its_units_declare() {
        assert_eq!(
            unit_metric_domains(&metrics_work("HostMetrics").units[0]),
            vec!["host_metrics"]
        );
        assert_eq!(
            unit_metric_domains(&metrics_work("ProcessMetrics").units[0]),
            vec!["process_metrics"]
        );
        assert_eq!(
            unit_metric_domains(&metrics_work("ContainerMetrics").units[0]),
            vec!["container_metrics"]
        );
        // 空来源的指标单元一个域也不声明（不拿面名猜）。
        let empty = WorkSpecUnit {
            unit_id: "empty".to_string(),
            capability: "collect_metrics".to_string(),
            rule_ref: String::new(),
            requires_privilege: "none".to_string(),
            sources: Vec::new(),
            sensitivity: None,
        };
        assert!(unit_metric_domains(&empty).is_empty());
        // 只有非指标来源（如导出器）的指标单元也一样：它是策展错配，但不能凭空冒出一个域。
        let mislabelled = WorkSpecUnit {
            unit_id: "bad".to_string(),
            capability: "collect_metrics".to_string(),
            rule_ref: String::new(),
            requires_privilege: "none".to_string(),
            sources: vec![metric_source("Exporter", "dmesg:panic")],
            sensitivity: None,
        };
        assert!(unit_metric_domains(&mislabelled).is_empty());
    }

    #[test]
    fn a_failed_metrics_domain_is_failed() {
        let work = metrics_work("MessageQueueMetrics");
        let outcome = MetricsCollectionOutcome {
            collection_kind: "kafka_broker_metrics".to_string(),
            status: "failed".to_string(),
            attempted_targets: 1,
            succeeded_targets: 0,
            failed_targets: 1,
            dropped_targets: 0,
            last_error: Some("connection refused".to_string()),
            runtime_facts: Vec::new(),
            labeled_facts: Vec::new(),
            sample_targets: Vec::new(),
        };
        let result = assess(
            &work,
            None,
            &[],
            &[],
            &[],
            &[],
            &[],
            &[outcome],
            &[],
            &FlowReport::default(),
            true,
            "2026-11-08T00:00:00Z",
        );
        assert_eq!(result.result, collection_result::FAILURE);
        assert!(
            detail_text(&result).contains("connection refused"),
            "{}",
            detail_text(&result)
        );
    }

    /// 失败的目标必须以 `targets[]` 上报（带 `target_ref` + 原因）：
    /// 网关按 `target_ref` 把结果 join 回关键服务实例，缺了它页面只能显示
    /// 一句采集面级的聚合错误，看不出是哪个实例没采上。
    #[test]
    fn a_failed_metrics_target_reaches_the_uplink_with_its_reason() {
        let work = metrics_work("DatabaseMetrics");
        let outcome = MetricsCollectionOutcome {
            collection_kind: "pg_metrics".to_string(),
            status: "failed".to_string(),
            attempted_targets: 1,
            succeeded_targets: 0,
            failed_targets: 1,
            dropped_targets: 0,
            last_error: Some("读不到密码文件".to_string()),
            runtime_facts: Vec::new(),
            labeled_facts: Vec::new(),
            sample_targets: vec![wist_metrics::provider::MetricsCollectionTargetSample {
                candidate_id: "postgres:container-warp-hub-dev-pg".to_string(),
                target_ref: "postgres:container-warp-hub-dev-pg".to_string(),
                status: "failed".to_string(),
                last_error: Some("读不到密码文件 /etc/…/password".to_string()),
                resource_ref: "postgres:container-warp-hub-dev-pg".to_string(),
                execution_hints: Vec::new(),
                runtime_facts: Vec::new(),
                labeled_facts: Vec::new(),
            }],
        };
        let result = assess(
            &work,
            None,
            &[],
            &[],
            &[],
            &[],
            &[],
            &[outcome],
            &[],
            &FlowReport::default(),
            true,
            "2026-11-08T00:00:00Z",
        );

        assert_eq!(result.result, collection_result::FAILURE);
        assert_eq!(
            result.targets.len(),
            1,
            "失败目标必须上报，否则网关无法定位到实例"
        );
        assert_eq!(
            result.targets[0].target_ref,
            "postgres:container-warp-hub-dev-pg"
        );
        assert_eq!(result.targets[0].status, "failed");
        assert!(
            result.targets[0]
                .last_error
                .as_deref()
                .unwrap_or_default()
                .contains("读不到密码文件")
        );
    }

    /// 关闸（数据面上送暂停）时本机不采：**不能**把上一轮的失败当成「现在的事实」报上去。
    ///
    /// 逐目标结果一旦无条件上报，暂停期就会持续向网关扔一条永远不更新的失败，
    /// 页面既看不出「已暂停」，也看不出「旧数据」。
    #[test]
    fn a_failed_target_is_not_reported_while_the_uplink_is_gated_off() {
        let work = metrics_work("DatabaseMetrics");
        let outcome = MetricsCollectionOutcome {
            collection_kind: "pg_metrics".to_string(),
            status: "failed".to_string(),
            attempted_targets: 1,
            succeeded_targets: 0,
            failed_targets: 1,
            dropped_targets: 0,
            last_error: Some("读不到密码文件".to_string()),
            runtime_facts: Vec::new(),
            labeled_facts: Vec::new(),
            sample_targets: vec![wist_metrics::provider::MetricsCollectionTargetSample {
                candidate_id: "postgres:container-warp-hub-dev-pg".to_string(),
                target_ref: "postgres:container-warp-hub-dev-pg".to_string(),
                status: "failed".to_string(),
                last_error: Some("读不到密码文件".to_string()),
                resource_ref: "postgres:container-warp-hub-dev-pg".to_string(),
                execution_hints: Vec::new(),
                runtime_facts: Vec::new(),
                labeled_facts: Vec::new(),
            }],
        };
        let result = assess(
            &work,
            None,
            &[],
            &[],
            &[],
            &[],
            &[],
            &[outcome],
            &[],
            &FlowReport::default(),
            false,
            "2026-11-08T00:00:00Z",
        );

        assert_eq!(result.result, collection_result::CANCELLED);
        assert!(
            result.targets.is_empty(),
            "关闸时不能上报逐目标结果（会变成一条永不更新的旧失败）"
        );
    }

    #[test]
    fn a_spec_failure_is_failed() {
        let result = assess(
            &standing(vec![task("a", "/var/log/a.log")]),
            Some("work spec is not json"),
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
            &FlowReport::default(),
            true,
            "2026-11-08T00:00:00Z",
        );
        assert_eq!(result.result, collection_result::FAILURE);
        assert!(
            detail_text(&result).contains("work spec is not json"),
            "{}",
            detail_text(&result)
        );
    }

    #[test]
    fn an_active_work_without_units_is_failed() {
        let mut work = standing(Vec::new());
        work.units.clear();
        let result = assess_simple(&work, &[]);
        assert_eq!(result.result, collection_result::FAILURE);
        assert!(
            detail_text(&result).contains("没有可执行单元"),
            "{}",
            detail_text(&result)
        );
    }

    #[test]
    fn every_unit_unsupported_without_tasks_is_failed() {
        let work = standing(Vec::new());
        let result = assess(
            &work,
            None,
            &[UnsupportedUnit {
                work_id: "work-1".to_string(),
                unit_id: "u1".to_string(),
                detail: "UnifiedLogPredicate is not supported".to_string(),
            }],
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
            &FlowReport::default(),
            true,
            "2026-11-08T00:00:00Z",
        );
        assert_eq!(result.result, collection_result::FAILURE);
        assert!(
            detail_text(&result).contains("u1"),
            "{}",
            detail_text(&result)
        );
    }

    #[test]
    fn failures_and_unsupported_units_from_other_works_do_not_leak() {
        let result = assess(
            &standing(vec![task("a", "/var/log/a.log")]),
            None,
            &[UnsupportedUnit {
                work_id: "work-2".to_string(),
                unit_id: "other".to_string(),
                detail: "not supported".to_string(),
            }],
            &[],
            &[],
            &[failure(
                TelemetryFailureKind::MissingInput,
                "other-input",
                "/var/log/other.log",
                "source path does not exist",
            )],
            &[],
            &[],
            &[],
            &FlowReport::default(),
            true,
            "2026-11-08T00:00:00Z",
        );
        assert_eq!(result.result, collection_result::SUCCESS);
    }

    #[test]
    fn an_output_write_failure_marks_the_task_failed() {
        let result = assess_simple(
            &standing(vec![task("a", "/var/log/a.log")]),
            &[failure(
                TelemetryFailureKind::OutputWriteFailed,
                "a",
                "/var/log/a.log",
                "output write failed; records buffered to spool",
            )],
        );
        assert_eq!(result.result, collection_result::FAILURE);
    }

    #[test]
    fn a_partial_metrics_domain_with_a_healthy_one_is_degraded() {
        let work = metrics_work("DatabaseMetrics");
        let outcomes = vec![
            outcome("mysql_metrics", "succeeded", 1, 1, 0, None),
            outcome("pg_metrics", "partial", 2, 1, 1, Some("role missing")),
        ];
        let result = assess(
            &work,
            None,
            &[],
            &[],
            &[],
            &[],
            &[],
            &outcomes,
            &[],
            &FlowReport::default(),
            true,
            "2026-11-08T00:00:00Z",
        );
        assert_eq!(result.result, collection_result::PARTIAL);
        assert!(
            detail_text(&result).contains("pg_metrics"),
            "{}",
            detail_text(&result)
        );
    }

    #[test]
    fn a_lone_partial_metrics_domain_is_still_degraded() {
        // 部分目标成功 = 有内容在采：不能因为“不是全部成功”就报 unknown。
        let work = metrics_work("DatabaseMetrics");
        let outcomes = vec![outcome(
            "mysql_metrics",
            "partial",
            2,
            1,
            1,
            Some("role missing"),
        )];
        let result = assess(
            &work,
            None,
            &[],
            &[],
            &[],
            &[],
            &[],
            &outcomes,
            &[],
            &FlowReport::default(),
            true,
            "2026-11-08T00:00:00Z",
        );
        assert_eq!(result.result, collection_result::PARTIAL);
        assert!(
            detail_text(&result).contains("pg_metrics")
                || detail_text(&result).contains("mysql_metrics")
        );
    }

    #[test]
    fn an_unauthorized_metric_domain_is_not_counted_as_unknown() {
        // 只有 MySQL 被授权：快照里没有 pg/doris 是正常的，不能因此把整个面报成 unknown。
        let work = metrics_work("DatabaseMetrics");
        let outcomes = vec![outcome("mysql_metrics", "succeeded", 1, 1, 0, None)];
        let result = assess(
            &work,
            None,
            &[],
            &[],
            &[],
            &[],
            &[],
            &outcomes,
            &[],
            &FlowReport::default(),
            true,
            "2026-11-08T00:00:00Z",
        );
        assert_eq!(result.result, collection_result::SUCCESS);
    }

    /// 这台机器没有容器：`container_metrics` 是 `idle`（0 目标，而且本机说不出原因）。
    ///
    /// 空集不是故障：有健康内容时照旧「采集正常」，只留一条信息级原因说明为什么没容器指标。
    /// 以前这里会把整个面拉成 `partial`（= 页面上的「部分失败」），红字写着
    /// 「首轮未完成 / 目标未就绪」 —— 那是把「本来就没有」当成「该采而采不了」。
    #[test]
    fn a_metrics_domain_with_no_targets_is_not_a_failure() {
        // 一份工作里两个单元，各声明一个域（主机 + 容器）：钩的是记账规则本身 ——
        // 不管空集出现在哪个面上，它都不能变阻塞。
        let work = metrics_work_with("HostMetrics", vec![metric_source("MetricInterval", "15s")]);
        let work = with_container_unit(work);
        let outcomes = vec![
            outcome("host_metrics", "succeeded", 1, 1, 0, None),
            outcome("container_metrics", "idle", 0, 0, 0, None),
        ];
        let result = assess(
            &work,
            None,
            &[],
            &[],
            &[],
            &[],
            &[],
            &outcomes,
            &[],
            &FlowReport::default(),
            true,
            "2026-11-28T00:00:00Z",
        );
        assert_eq!(result.prerequisites, collection_prerequisites::READY);
        assert_eq!(result.result, collection_result::SUCCESS);
        assert_eq!(
            result.result,
            collection_result::SUCCESS,
            "空集不得把面拉成「部分失败」"
        );
        assert!(
            result
                .reasons
                .iter()
                .any(|reason| reason.kind == collection_reason_kind::NO_TARGETS
                    && reason.subject == "container_metrics"),
            "空集要给一条信息级原因，{:?}",
            result.reasons
        );
        // 旧消费者看的是 `detail`：它必须能看懂“为什么没有”，而不是一句笼统的“待就绪”。
        assert!(
            detail_text(&result).contains("没有这一类采集目标"),
            "{}",
            detail_text(&result)
        );
        assert!(
            !result
                .reasons
                .iter()
                .any(|reason| reason.kind == collection_reason_kind::TARGET_NOT_READY),
            "空集不是「待就绪」，{:?}",
            result.reasons
        );
    }

    /// 「没有目标」与「不知道为什么没有目标」是两件事：
    /// 载体读不到（权限 / socket 不可用）属于后者 —— 必须报出来，不能被当成空集放过。
    #[test]
    fn a_metrics_domain_without_targets_but_with_a_reason_is_blocked() {
        let work = with_container_unit(metrics_work("HostMetrics"));
        let outcomes = vec![
            outcome("host_metrics", "succeeded", 1, 1, 0, None),
            outcome(
                "container_metrics",
                "idle",
                0,
                0,
                0,
                Some("读不到 /run/containerd/io.containerd.runtime.v2.task/k8s.io（权限不足）"),
            ),
        ];
        let result = assess(
            &work,
            None,
            &[],
            &[],
            &[],
            &[],
            &[],
            &outcomes,
            &[],
            &FlowReport::default(),
            true,
            "2026-11-28T00:00:00Z",
        );
        assert_eq!(result.prerequisites, collection_prerequisites::BLOCKED);
        assert_eq!(result.result, collection_result::PARTIAL);
        assert!(
            result.reasons.iter().any(|reason| reason.kind
                == collection_reason_kind::TARGET_NOT_READY
                && reason.subject == "container_metrics"
                && reason.detail.contains("/run/containerd")),
            "本机说得出原因就必须报，{:?}",
            result.reasons
        );
        assert!(
            !result
                .reasons
                .iter()
                .any(|reason| reason.kind == collection_reason_kind::NO_TARGETS),
            "有原因就不是空集，{:?}",
            result.reasons
        );
    }

    /// 集合级不变量：一个指标面报 `blocked`，必须有「该采而采不了」的依据 ——
    /// 要么有目标（`pending` 首轮），要么本机说出了原因。反过来，干净的 `idle`
    /// 永远不能变成阻塞项。
    #[test]
    fn a_blocked_metrics_face_always_has_a_cause() {
        let cases = [
            // (status, attempted, last_error, 期望 blocked)
            ("idle", 0, None, false),
            ("idle", 0, Some("载体不可读"), true),
            ("pending", 0, None, true),
            ("pending", 3, None, true),
            ("succeeded", 1, None, false),
        ];
        for (status, attempted, last_error, expect_blocked) in cases {
            let work = metrics_work("HostMetrics");
            let outcomes = vec![outcome(
                "host_metrics",
                status,
                attempted,
                attempted,
                0,
                last_error,
            )];
            let result = assess(
                &work,
                None,
                &[],
                &[],
                &[],
                &[],
                &[],
                &outcomes,
                &[],
                &FlowReport::default(),
                true,
                "2026-11-28T00:00:00Z",
            );
            assert_eq!(
                result.prerequisites == collection_prerequisites::BLOCKED,
                expect_blocked,
                "status={status} attempted={attempted} last_error={last_error:?}: {:?}",
                result.reasons
            );
            let says_no_targets = result
                .reasons
                .iter()
                .any(|reason| reason.kind == collection_reason_kind::NO_TARGETS);
            assert_eq!(
                says_no_targets,
                status == "idle" && last_error.is_none(),
                "status={status}: {:?}",
                result.reasons
            );
        }
    }

    #[test]
    fn a_metrics_tick_failure_without_any_outcome_stays_unknown() {
        use super::super::metrics_support::{MetricsFailure, MetricsFailureKind};
        let work = metrics_work("DatabaseMetrics");
        let failures = vec![MetricsFailure {
            kind: MetricsFailureKind::TargetViewLoad,
            phase: "target_view_load".to_string(),
            collection: "-".to_string(),
            target: "-".to_string(),
            status: String::new(),
            path: "/tmp/target_view.json".to_string(),
            detail: "no such file".to_string(),
        }];
        let result = assess(
            &work,
            None,
            &[],
            &[],
            &[],
            &[],
            &failures,
            &[],
            &[],
            &FlowReport::default(),
            true,
            "2026-11-08T00:00:00Z",
        );
        // 没有成功证据：不冒充 failed，也不冒充 ok —— 给出原因。
        assert_eq!(result.result, collection_result::PENDING);
        assert!(
            detail_text(&result).contains("target_view_load"),
            "{}",
            detail_text(&result)
        );
    }

    /// 缺工具是**前置条件**，不是错误：只含导出器的工作不得报 failed。
    #[test]
    fn a_missing_exporter_tool_blocks_prerequisites_instead_of_failing() {
        let work = exporter_grant();
        let run = work
            .exporter_runs()
            .into_iter()
            .next()
            .expect("exporter run");
        let mut health = CollectionHealth::default();
        health.observe(
            &work,
            &TelemetryTick::silent(),
            &quiet_metrics(),
            &ExporterReport {
                failures: vec![ExporterFailure {
                    work_id: run.work_id,
                    input_id: run.input_id,
                    exporter_id: run.exporter_id,
                    kind: ExporterFailureKind::Precondition,
                    detail: "工具缺失：/usr/sbin/smartctl（装上后自动恢复）".to_string(),
                }],
                succeeded: Vec::new(),
            },
            &FlowReport::default(),
            true,
            "2026-11-08T00:00:00Z",
        );
        let entry = health.get("work-x").expect("entry");
        assert_eq!(entry.prerequisites, collection_prerequisites::BLOCKED);
        assert_eq!(entry.result, collection_result::CANCELLED);
        assert!(
            entry
                .reasons
                .iter()
                .any(|reason| reason.kind == collection_reason_kind::MISSING_TOOL
                    && reason.subject == "smartctl"),
            "{:?}",
            entry.reasons
        );
        assert!(
            detail_text(entry).contains("工具缺失"),
            "原因必须留给页面：{}",
            detail_text(entry)
        );
    }

    /// 缺工具但又握有其它健康采集单元：整面是「降级」（部分采到），不是取消。
    #[test]
    fn a_missing_exporter_tool_beside_healthy_content_is_partial() {
        let work = exporter_grant_with_healthy_task();
        let run = work
            .exporter_runs()
            .into_iter()
            .next()
            .expect("exporter run");
        let mut health = CollectionHealth::default();
        health.observe(
            &work,
            &TelemetryTick::silent(),
            &quiet_metrics(),
            &ExporterReport {
                failures: vec![ExporterFailure {
                    work_id: run.work_id,
                    input_id: run.input_id,
                    exporter_id: run.exporter_id,
                    kind: ExporterFailureKind::Precondition,
                    detail: "工具缺失：/usr/sbin/smartctl（装上后自动恢复）".to_string(),
                }],
                succeeded: Vec::new(),
            },
            &FlowReport::default(),
            true,
            "2026-11-08T00:00:00Z",
        );
        let entry = health.get("work-x").expect("entry");
        // 前置条件不满足（工具缺失），但日志单元仍在采：结果是部分成功。
        assert_eq!(entry.prerequisites, collection_prerequisites::BLOCKED);
        assert_eq!(entry.result, collection_result::PARTIAL);
        assert_eq!(entry.result, collection_result::PARTIAL);
        assert!(
            entry
                .reasons
                .iter()
                .any(|reason| reason.kind == collection_reason_kind::MISSING_TOOL
                    && reason.subject == "smartctl"),
            "{:?}",
            entry.reasons
        );
    }

    /// 真跑失败（参数/命令/上送）仍然是硬失败：没有其它内容就该报 failed。
    #[test]
    fn an_exporter_run_failure_is_failed() {
        let work = exporter_grant();
        let run = work
            .exporter_runs()
            .into_iter()
            .next()
            .expect("exporter run");
        let mut health = CollectionHealth::default();
        health.observe(
            &work,
            &TelemetryTick::silent(),
            &quiet_metrics(),
            &ExporterReport {
                failures: vec![ExporterFailure {
                    work_id: run.work_id,
                    input_id: run.input_id,
                    exporter_id: run.exporter_id,
                    kind: ExporterFailureKind::Run,
                    detail: "参数无法解析：bad arg".to_string(),
                }],
                succeeded: Vec::new(),
            },
            &FlowReport::default(),
            true,
            "2026-11-08T00:00:00Z",
        );
        let entry = health.get("work-x").expect("entry");
        assert_eq!(entry.result, collection_result::FAILURE);
        assert_eq!(entry.prerequisites, collection_prerequisites::READY);
        assert_eq!(entry.result, collection_result::FAILURE);
        assert!(
            entry
                .reasons
                .iter()
                .any(|reason| reason.kind == collection_reason_kind::RUN_FAILED),
            "{:?}",
            entry.reasons
        );
    }

    #[test]
    fn an_exporter_failure_persists_until_a_successful_run() {
        let work = exporter_grant();
        let run = work
            .exporter_runs()
            .into_iter()
            .next()
            .expect("exporter run");
        let mut health = CollectionHealth::default();
        let failure = ExporterFailure {
            work_id: run.work_id.clone(),
            input_id: run.input_id.clone(),
            exporter_id: run.exporter_id.clone(),
            kind: ExporterFailureKind::Precondition,
            detail: "工具缺失：smartctl".to_string(),
        };

        health.observe(
            &work,
            &TelemetryTick::silent(),
            &quiet_metrics(),
            &ExporterReport {
                failures: vec![failure],
                succeeded: Vec::new(),
            },
            &FlowReport::default(),
            true,
            "2026-11-08T00:00:00Z",
        );
        assert_eq!(
            health.get("work-x").expect("entry").result,
            collection_result::CANCELLED
        );

        // 导出器没到点（本轮没有新证据）：不能因为“这轮没报错”就假装好了。
        health.observe(
            &work,
            &TelemetryTick::silent(),
            &quiet_metrics(),
            &ExporterReport::default(),
            &FlowReport::default(),
            true,
            "2026-11-08T00:00:03Z",
        );
        assert_eq!(
            health.get("work-x").expect("entry").result,
            collection_result::CANCELLED
        );

        // 下一次真跑成功才清掉失败记忆。
        health.observe(
            &work,
            &TelemetryTick::silent(),
            &quiet_metrics(),
            &ExporterReport {
                failures: Vec::new(),
                succeeded: vec![run.input_id.clone()],
            },
            &FlowReport::default(),
            true,
            "2026-11-08T00:00:06Z",
        );
        assert_eq!(
            health.get("work-x").expect("entry").result,
            collection_result::SUCCESS
        );
    }

    #[test]
    fn losing_the_grant_snapshot_clears_health_and_exporter_memory() {
        let work = exporter_grant();
        let run = work
            .exporter_runs()
            .into_iter()
            .next()
            .expect("exporter run");
        let mut health = CollectionHealth::default();
        health.observe(
            &work,
            &TelemetryTick::silent(),
            &quiet_metrics(),
            &ExporterReport {
                failures: vec![ExporterFailure {
                    work_id: run.work_id,
                    input_id: run.input_id,
                    exporter_id: run.exporter_id,
                    kind: ExporterFailureKind::Run,
                    detail: "boom".to_string(),
                }],
                succeeded: Vec::new(),
            },
            &FlowReport::default(),
            true,
            "2026-11-08T00:00:00Z",
        );
        assert!(health.get("work-x").is_some());

        // 没有授权快照（seq=0）：不再声称任何采集结论，也不留旧失败记忆。
        health.observe(
            &AppliedWorkGrant::default(),
            &TelemetryTick::silent(),
            &quiet_metrics(),
            &ExporterReport::default(),
            &FlowReport::default(),
            true,
            "2026-11-08T00:00:03Z",
        );
        assert!(health.get("work-x").is_none());
        health.observe(
            &work,
            &TelemetryTick::silent(),
            &quiet_metrics(),
            &ExporterReport::default(),
            &FlowReport::default(),
            true,
            "2026-11-08T00:00:06Z",
        );
        assert_eq!(
            health.get("work-x").expect("entry").result,
            collection_result::SUCCESS,
            "清掉的失败记忆不能复活"
        );
    }

    #[test]
    fn a_spool_paused_input_is_not_reported_as_ok() {
        use super::super::telemetry_support::{TelemetryWorkState, WorkState};
        let work = log_grant();
        let input_id = work.log_inputs()[0].input.input_id.clone();
        let mut health = CollectionHealth::default();
        let paused = TelemetryTick {
            outcomes: Vec::new(),
            failures: Vec::new(),
            notifications: vec![TelemetryWorkState {
                input_id: input_id.clone(),
                state: WorkState::Paused,
                reason: "spool over limit; source read paused".to_string(),
                at: "2026-11-08T00:00:00Z".to_string(),
            }],
        };
        health.observe(
            &work,
            &paused,
            &quiet_metrics(),
            &ExporterReport::default(),
            &FlowReport::default(),
            true,
            "2026-11-08T00:00:00Z",
        );
        let entry = health.get("work-l").expect("entry");
        assert_eq!(entry.result, collection_result::FAILURE);
        assert!(
            detail_text(entry).contains("spool"),
            "{}",
            detail_text(entry)
        );

        // 下一轮不再暂停（但没有新数据）：应回到 ok —— 状态要能恢复。
        health.observe(
            &work,
            &TelemetryTick::silent(),
            &quiet_metrics(),
            &ExporterReport::default(),
            &FlowReport::default(),
            true,
            "2026-11-08T00:00:03Z",
        );
        assert_eq!(
            health.get("work-l").expect("entry").result,
            collection_result::SUCCESS
        );
    }

    // ── 主机流记录（HostFlow）────────────────────────────────────────────────

    /// 一份只含 `HostFlow:auto` 的面（与网关实际下发的最小形状一致）。
    fn flow_grant_record() -> crate::state_store::work::WorkRecord {
        flow_grant_record_with(&[("flow", "collect_logs", "HostFlow:auto")])
    }

    /// 任意来源组合的流工作（`(unit_id, capability, kind:target)`）。
    fn flow_grant_record_with(
        units: &[(&str, &str, &str)],
    ) -> crate::state_store::work::WorkRecord {
        use wist_contracts::work::WorkSpecSource;
        let units: Vec<WorkSpecUnit> = units
            .iter()
            .map(|(unit_id, capability, source)| {
                let (kind, target) = source.split_once(':').expect("kind:target");
                WorkSpecUnit {
                    unit_id: unit_id.to_string(),
                    capability: capability.to_string(),
                    rule_ref: "r".to_string(),
                    requires_privilege: "root".to_string(),
                    sources: vec![WorkSpecSource {
                        file_metrics: None,
                        event_filter: None,
                        kind: kind.to_string(),
                        target: target.to_string(),
                        multiline: "none".to_string(),
                        exclude_globs: Vec::new(),
                        suffixes: Vec::new(),
                        filters: Default::default(),
                        drop_if_contains: Vec::new(),
                    }],
                    sensitivity: None,
                }
            })
            .collect();
        crate::state_store::work::WorkRecord {
            schema_version: crate::state_store::work::SCHEMA_VERSION_V1.to_string(),
            recorded_at: "2026-11-27T00:00:00Z".to_string(),
            gateway_sequence: 1,
            standing: vec![StandingWorkRecord {
                work_id: "w-flow".to_string(),
                family: "NetworkFlow".to_string(),
                status: "active".to_string(),
                plan_version: 1,
                acknowledged_version: Some(1),
                effective_from: "2026-11-27T00:00:00Z".to_string(),
                units,
                tasks: Vec::new(),
            }],
            one_shot: Vec::new(),
            metrics_interval_seconds: None,
        }
    }

    fn observe_flow_with(work: &AppliedWorkGrant, flow: &FlowReport) -> CollectionHealth {
        let mut health = CollectionHealth::default();
        health.observe(
            work,
            &TelemetryTick::silent(),
            &quiet_metrics(),
            &ExporterReport::default(),
            flow,
            true,
            "2026-11-27T00:00:00Z",
        );
        health
    }

    fn observe_flow(flow: &FlowReport) -> CollectionHealth {
        observe_flow_with(&AppliedWorkGrant::restore(&flow_grant_record()), flow)
    }

    /// 内网关注只有 WatchFlow 授权时也是可执行采集面：不能报 NO_CONTENT，
    /// 且面无关失败（缺失网卡）必须可见。
    #[test]
    fn internal_flow_only_work_is_collecting_and_sees_shared_failures() {
        let work = AppliedWorkGrant::restore(&flow_grant_record_with(&[(
            "watch",
            "collect_logs",
            "WatchFlow:rule:r|cidr:10.0.0.0/8",
        )]));

        let mut report = FlowReport {
            collecting: true,
            ..FlowReport::default()
        };
        let health = observe_flow_with(&work, &report);
        let entry = health.get("w-flow").expect("flow entry");
        assert_eq!(
            entry.result,
            collection_result::SUCCESS,
            "{:?}",
            entry.reasons
        );
        assert!(
            entry
                .reasons
                .iter()
                .all(|reason| reason.kind != collection_reason_kind::NO_CONTENT),
            "WatchFlow-only 工作不能报 NO_CONTENT：{:?}",
            entry.reasons
        );

        report.failures.push(FlowFailure {
            plane: None,
            kind: collection_reason_kind::SOURCE_NOT_READY,
            subject: "iface:eth9".to_string(),
            detail: "eth9 不存在".to_string(),
        });
        let health = observe_flow_with(&work, &report);
        let entry = health.get("w-flow").expect("flow entry");
        assert!(
            entry
                .reasons
                .iter()
                .any(|reason| reason.subject == "iface:eth9"),
            "面无关失败要出现在内网关注面上：{:?}",
            entry.reasons
        );
    }

    /// 只有 SysmonFlow（Windows）授权的工作：不能报 NO_CONTENT；通道可读即 SUCCESS。
    #[test]
    fn sysmon_flow_only_work_is_collecting_and_is_not_no_content() {
        let work = AppliedWorkGrant::restore(&flow_grant_record_with(&[(
            "sysmon",
            "collect_flows",
            "SysmonFlow:Microsoft-Windows-Sysmon/Operational",
        )]));
        let mut report = FlowReport::default();
        report.sysmon.collecting = true;
        let health = observe_flow_with(&work, &report);
        let entry = health.get("w-flow").expect("flow entry");
        assert_eq!(
            entry.result,
            collection_result::SUCCESS,
            "{:?}",
            entry.reasons
        );
        assert!(
            entry
                .reasons
                .iter()
                .all(|reason| reason.kind != collection_reason_kind::NO_CONTENT),
            "SysmonFlow-only 工作不能报 NO_CONTENT：{:?}",
            entry.reasons
        );
    }

    /// Sysmon 专属失败进采集状态（原因码原样透传），不是 `unknown` 也不是静默。
    #[test]
    fn sysmon_flow_failures_are_reported_with_their_reason_kind() {
        let work = AppliedWorkGrant::restore(&flow_grant_record_with(&[(
            "sysmon",
            "collect_flows",
            "SysmonFlow:Microsoft-Windows-Sysmon/Operational",
        )]));
        let mut report = FlowReport::default();
        report.sysmon.failures.push(FlowFailure {
            plane: None,
            kind: collection_reason_kind::CHANNEL_MISSING,
            subject: "sysmon_flow".to_string(),
            detail: "Microsoft-Windows-Sysmon/Operational: 通道不存在".to_string(),
        });
        let health = observe_flow_with(&work, &report);
        let entry = health.get("w-flow").expect("flow entry");
        assert_eq!(
            entry.result,
            collection_result::FAILURE,
            "{:?}",
            entry.reasons
        );
        assert!(
            entry.reasons.iter().any(|reason| reason.kind
                == collection_reason_kind::CHANNEL_MISSING
                && reason.subject == "sysmon_flow"),
            "{:?}",
            entry.reasons
        );
    }

    /// 已授权但 Sysmon 采集器还没跑起来：pending（target_not_ready），不是 failure。
    #[test]
    fn authorized_sysmon_flow_face_that_has_not_started_is_pending() {
        let work = AppliedWorkGrant::restore(&flow_grant_record_with(&[(
            "sysmon",
            "collect_flows",
            "SysmonFlow:Microsoft-Windows-Sysmon/Operational",
        )]));
        let health = observe_flow_with(&work, &FlowReport::default());
        let entry = health.get("w-flow").expect("flow entry");
        assert_eq!(
            entry.result,
            collection_result::PENDING,
            "{:?}",
            entry.reasons
        );
        assert!(
            entry.reasons.iter().any(|reason| reason.kind
                == collection_reason_kind::TARGET_NOT_READY
                && reason.subject == "sysmon_flow"),
            "{:?}",
            entry.reasons
        );
    }

    /// 面级折叠：**full 面自己的失败不能把只授了 `HostFlow` 的工作拉成失败**。
    #[test]
    fn a_full_plane_failure_does_not_touch_an_internet_only_work() {
        let mut report = collecting_report();
        report.planes[FlowPlane::Full.index() as usize].collecting = false;
        report.failures.push(FlowFailure {
            plane: Some(FlowPlane::Full),
            kind: collection_reason_kind::SOURCE_NOT_READY,
            subject: "iface:wt0".to_string(),
            detail: "wt0 不存在".to_string(),
        });

        let health = observe_flow(&report);
        let entry = health.get("w-flow").expect("flow entry");
        assert_eq!(
            entry.result,
            collection_result::SUCCESS,
            "{:?}",
            entry.reasons
        );
        assert!(
            entry
                .reasons
                .iter()
                .all(|reason| reason.subject != "iface:wt0"),
            "别的面的失败不该出现在这个面上：{:?}",
            entry.reasons
        );
    }

    /// 反过来：只授了全流量面的工作，看到且**只**看到自己那个面的证据。
    #[test]
    fn an_interface_flow_work_sees_only_its_own_plane() {
        let mut report = collecting_report();
        report.planes[FlowPlane::Full.index() as usize].collecting = false;
        report.failures.push(FlowFailure {
            plane: Some(FlowPlane::Full),
            kind: collection_reason_kind::SOURCE_NOT_READY,
            subject: "iface:wt0".to_string(),
            detail: "wt0 不存在".to_string(),
        });

        let work = AppliedWorkGrant::restore(&flow_grant_record_with(&[(
            "nic",
            "collect_logs",
            "InterfaceFlow:iface:wt0",
        )]));
        let health = observe_flow_with(&work, &report);
        let entry = health.get("w-flow").expect("flow entry");
        assert_eq!(entry.prerequisites, collection_prerequisites::BLOCKED);
        assert!(
            entry
                .reasons
                .iter()
                .any(|reason| reason.subject == "iface:wt0"),
            "{:?}",
            entry.reasons
        );
    }

    /// 两个面共有的失败（qdisc / verifier / 权限）在每个授权面上都要看得见。
    #[test]
    fn shared_failures_reach_every_granted_plane() {
        let mut report = FlowReport::default();
        report.failures.push(flow_failure(
            collection_reason_kind::RUN_FAILED,
            "qdisc:eth0",
        ));
        let entry = observe_flow(&report)
            .get("w-flow")
            .cloned()
            .expect("flow entry");
        assert_eq!(entry.result, collection_result::FAILURE);
        assert!(
            entry
                .reasons
                .iter()
                .any(|reason| reason.subject == "qdisc:eth0")
        );
    }

    fn flow_failure(kind: &'static str, subject: &str) -> FlowFailure {
        FlowFailure {
            kind,
            subject: subject.to_string(),
            detail: format!("{subject} 采不了"),
            plane: None,
        }
    }

    /// 一份「采集器在跑、每个授权面都在采」的报告（大多数用例的起点）。
    fn collecting_report() -> FlowReport {
        let mut report = FlowReport::default();
        for plane in FlowPlane::ALL {
            report.planes[plane.index() as usize].collecting = true;
        }
        report
    }

    /// 只含流记录的面、采集器在跑：这是 `success` —— 「本拍没新记录」不等于没采成。
    #[test]
    fn a_flow_only_work_that_is_collecting_succeeds() {
        let health = observe_flow(&FlowReport {
            flushed: 3,
            delivered: 0,
            ..collecting_report()
        });
        let entry = health.get("w-flow").expect("flow entry");
        assert_eq!(entry.result, collection_result::SUCCESS);
        assert_eq!(entry.prerequisites, collection_prerequisites::READY);
        assert!(entry.reasons.is_empty(), "{:?}", entry.reasons);
    }

    /// 缺 CAP / 内核太老：**没执行**，所以是 `blocked + cancelled`，不是 failure
    /// （设计 §11 的映射表；报成红点会让人去查数据面，而实际该去补权限）。
    #[test]
    fn a_missing_capability_blocks_the_flow_face_instead_of_failing_it() {
        let health = observe_flow(&FlowReport {
            failures: vec![flow_failure(collection_reason_kind::PERMISSION, "cap_bpf")],
            ..Default::default()
        });
        let entry = health.get("w-flow").expect("flow entry");
        assert_eq!(entry.prerequisites, collection_prerequisites::BLOCKED);
        assert_eq!(entry.result, collection_result::CANCELLED);
        assert!(
            entry
                .reasons
                .iter()
                .any(|reason| reason.kind == collection_reason_kind::PERMISSION
                    && reason.subject == "cap_bpf"),
            "{:?}",
            entry.reasons
        );
    }

    /// qdisc 装不上 / verifier 拒绝：真的没采成 —— `ready + failure`。
    #[test]
    fn a_qdisc_conflict_is_a_flow_failure() {
        let health = observe_flow(&FlowReport {
            failures: vec![flow_failure(
                collection_reason_kind::RUN_FAILED,
                "qdisc:eth0",
            )],
            ..Default::default()
        });
        let entry = health.get("w-flow").expect("flow entry");
        assert_eq!(entry.prerequisites, collection_prerequisites::READY);
        assert_eq!(entry.result, collection_result::FAILURE);
        assert!(
            detail_text(entry).contains("qdisc:eth0"),
            "原因要能定位到哪张网卡：{}",
            detail_text(entry)
        );
    }

    /// 授权了但采集器还没起来（且没有原因）：`pending`，不是 failure。
    #[test]
    fn an_authorized_flow_face_that_has_not_started_is_pending() {
        let health = observe_flow(&FlowReport::default());
        let entry = health.get("w-flow").expect("flow entry");
        assert_eq!(entry.prerequisites, collection_prerequisites::BLOCKED);
        assert_eq!(entry.result, collection_result::PENDING);
        assert!(
            entry
                .reasons
                .iter()
                .any(|reason| reason.kind == collection_reason_kind::TARGET_NOT_READY),
            "{:?}",
            entry.reasons
        );
    }

    /// 聚合表淘汰：`partial` + `truncated` 原因 —— 「采到了但少了一部分」不能报成 ok。
    #[test]
    fn flow_map_truncation_is_partial() {
        let health = observe_flow(&FlowReport {
            planes: [
                PlaneFlowStats {
                    collecting: true,
                    truncated_windows: 2,
                    kernel_dropped_packets: 5,
                    ..Default::default()
                },
                PlaneFlowStats {
                    collecting: true,
                    ..Default::default()
                },
            ],
            ..Default::default()
        });
        let entry = health.get("w-flow").expect("flow entry");
        assert_eq!(entry.result, collection_result::PARTIAL);
        let reason = entry
            .reasons
            .iter()
            .find(|reason| reason.kind == collection_reason_kind::TRUNCATED)
            .unwrap_or_else(|| panic!("{:?}", entry.reasons));
        assert_eq!(reason.subject, "flow_map");
        // 原因里要能看到本拍丢包数，便于对账。
        assert!(reason.detail.contains("5"), "{}", reason.detail);
    }

    /// 丢了几条记录（网卡在窗口结束前消失）：软问题 —— 采集器还在跑，面不该变红。
    #[test]
    fn lost_window_records_are_partial_not_failed() {
        let health = observe_flow(&FlowReport {
            lost_records: 3,
            failures: vec![FlowFailure {
                kind: collection_reason_kind::INCOMPLETE_DATA,
                subject: "flow_iface".to_string(),
                detail: "丢弃 3 条窗口记录：找不到对应网卡".to_string(),
                plane: None,
            }],
            ..collecting_report()
        });
        let entry = health.get("w-flow").expect("flow entry");
        assert_eq!(entry.result, collection_result::PARTIAL);
        assert_eq!(entry.prerequisites, collection_prerequisites::READY);
        assert!(
            entry
                .reasons
                .iter()
                .any(|reason| reason.kind == collection_reason_kind::INCOMPLETE_DATA),
            "{:?}",
            entry.reasons
        );
    }
}

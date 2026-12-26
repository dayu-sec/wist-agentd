//! 指标运行时：把目标视图变成一批 `MetricsCollectionOutcome`。
//!
//! 采集按域拆在 [`host`] / [`process`] / [`container`]；本模块只负责
//! 共享类型、provider 注册、批次记账与快照持久化。

mod container;
mod host;
mod process;

use super::scheduler;

use std::io;
use std::path::Path;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use wist_contracts::discovery::StringKeyValue;
use wist_shared::fs::write_json_atomic;
use wist_shared::time::now_rfc3339;

// `investigate disk` 与指标采集共用同一套文件系统过滤/去重规则。
pub(crate) use host::local_filesystems;

pub use wist_metrics::provider::{
    MetricProvider, MetricsCollectionOutcome, MetricsCollectionTargetSample, MetricsLabeledFact,
};

#[cfg(test)]
use super::target_view::path_for as target_view_path_for;
use super::target_view::{MetricsTargetView, MetricsTargetViewEntry};

/// 控制面（平台）endpoint：`system_host_info` 的 `host_ip` 用它选「到平台的源地址」。
///
/// 为什么是进程级配置而不是参数：`MetricProvider` 是 `wist-metrics` 里的 trait，签名不带
/// 采集上下文，为它改 trait 会牵动一个独立发版的 crate。与 `kafka` 探针同一个做法
/// （`kafka::init` 也是启动时写一次配置）。由 `run_forever_async` 写入；控制面地址变了
/// 本来就要求重启。
static PLATFORM_ENDPOINT: OnceLock<String> = OnceLock::new();

/// 由 daemon 启动时调用一次；`None` / 空串 = 未配置（选 IP 时按默认路由兜底）。
pub fn init_platform_endpoint(endpoint: Option<String>) {
    if let Some(endpoint) = endpoint.filter(|value| !value.trim().is_empty()) {
        let _ = PLATFORM_ENDPOINT.set(endpoint);
    }
}

/// 供 `host_ip` 选源地址用；未初始化时返回 `None`。
pub(crate) fn platform_endpoint() -> Option<&'static str> {
    PLATFORM_ENDPOINT.get().map(String::as_str)
}

/// 日志/流信封用的主机 IPv4：与 `system_host_info` 的 `host_ip` 同一口径
/// （优先到平台的源地址），未初始化时走默认路由/网卡兜底。
pub(crate) fn primary_host_ip() -> Option<String> {
    host::primary_host_ip()
}
#[cfg(test)]
use wist_shared::fs::read_json;

#[cfg(test)]
use host::*;
#[cfg(test)]
use process::*;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ::jumo_derive::Jumo)]
#[serde(deny_unknown_fields)]
#[jumo(kind = "struct", domain = "Discovery", module = "Discovery.Collect")]
pub struct MetricsRuntimeSnapshot {
    pub generated_at: String,
    pub total_targets: usize,
    pub host_targets: usize,
    pub process_targets: usize,
    pub container_targets: usize,
    #[serde(default)]
    pub outcomes: Vec<MetricsCollectionOutcome>,
}

#[cfg(test)]
pub fn build_runtime_snapshot(state_dir: &Path) -> io::Result<MetricsRuntimeSnapshot> {
    let view: MetricsTargetView = read_json(&target_view_path_for(state_dir))?;
    Ok(build_runtime_snapshot_from_view(&view))
}

/// 构建快照（**同步**采一轮主机三域，不碰 Kafka）。
///
/// 测试与离线工具用这一个；守护进程走 [`build_runtime_snapshot_live`]。
#[cfg(test)]
pub fn build_runtime_snapshot_from_view(view: &MetricsTargetView) -> MetricsRuntimeSnapshot {
    let outcomes = super::collection::host_outcomes(view);
    build_snapshot(view, outcomes)
}

/// 守护进程的路：主机三域与 Kafka 都读**调度器最近一次完成的结果**。
///
/// 采集不在主循环里发生（见 `scheduler.rs`）；目标集合变了时调度器会同步补一轮主机采集，
/// 所以这里不会读到上一份目标的数据。
pub fn build_runtime_snapshot_live(view: &MetricsTargetView) -> MetricsRuntimeSnapshot {
    scheduler::apply_host_view(view);
    let outcomes = scheduler::collect_all(view);
    build_snapshot(view, outcomes)
}

fn build_snapshot(
    view: &MetricsTargetView,
    mut outcomes: Vec<MetricsCollectionOutcome>,
) -> MetricsRuntimeSnapshot {
    let mut host_targets = 0;
    let mut process_targets = 0;
    let mut container_targets = 0;

    for target in &view.targets {
        match target.collection_kind.as_str() {
            "host_metrics" => host_targets += 1,
            "process_metrics" => process_targets += 1,
            "container_metrics" => container_targets += 1,
            _ => {}
        }
    }

    // 关键进程指标：授权了但本机一个都没匹配到 → 把原因写进 outcome。
    // 采集记账（`collection_health`）把 `idle + last_error` 报成 `target_not_ready`
    // 并把这句话带到管理面，于是“授权了为什么没数据”能直接看到。
    if let Some(reason) = view.process_selection_error.as_deref()
        && let Some(outcome) = outcomes
            .iter_mut()
            .find(|outcome| outcome.collection_kind == "process_metrics")
        && outcome.attempted_targets == 0
    {
        outcome.last_error = Some(reason.to_string());
    }

    // 容器域同理，但区分的是另一件事：本机**看见了**容器运行时却读不了（权限 / socket
    // 不可达）→ 「该采而采不了」；根本没有运行时 → 零目标且无原因（空集，不算阻塞）。
    if let Some(reason) = view.container_scan_error.as_deref()
        && let Some(outcome) = outcomes
            .iter_mut()
            .find(|outcome| outcome.collection_kind == "container_metrics")
        && outcome.attempted_targets == 0
    {
        outcome.last_error = Some(reason.to_string());
    }

    if let Some(outcome) = file_metrics_outcome() {
        outcomes.push(outcome);
    }

    MetricsRuntimeSnapshot {
        generated_at: now_rfc3339(),
        total_targets: host_targets + process_targets + container_targets,
        host_targets,
        process_targets,
        container_targets,
        outcomes,
    }
}

/// 文件指标源的采集结果（来源由工作授权下发，不走主机目标视图）。
///
/// 没有带样本事实（`runtime_facts` 为空），所以不会重复产出样本组（样本由
/// `file_metrics::snapshot_groups()` 追加）；这条 outcome 只用于采集健康度。
fn file_metrics_outcome() -> Option<MetricsCollectionOutcome> {
    let health = super::file_metrics::health();
    if health.active_sources == 0 {
        return None;
    }
    let succeeded = health.active_sources.saturating_sub(health.failed_sources);
    let status = if health.failed_sources == 0 {
        wist_metrics::provider::outcome_status::SUCCEEDED
    } else if succeeded == 0 {
        wist_metrics::provider::outcome_status::FAILED
    } else {
        wist_metrics::provider::outcome_status::PARTIAL
    };
    Some(MetricsCollectionOutcome {
        collection_kind: "file_metrics".to_string(),
        status: status.to_string(),
        attempted_targets: health.active_sources,
        succeeded_targets: succeeded,
        failed_targets: health.failed_sources,
        dropped_targets: 0,
        last_error: health.last_error,
        runtime_facts: Vec::new(),
        labeled_facts: Vec::new(),
        sample_targets: Vec::new(),
    })
}

pub fn path_for(state_dir: &Path) -> std::path::PathBuf {
    state_dir
        .join("telemetry")
        .join("metrics_runtime_snapshot.json")
}

pub fn store(path: &Path, snapshot: &MetricsRuntimeSnapshot) -> io::Result<()> {
    write_json_atomic(path, snapshot)
}

fn build_host_outcome(
    attempted_targets: usize,
    mut sample_targets: Vec<MetricsCollectionTargetSample>,
) -> MetricsCollectionOutcome {
    if attempted_targets == 0 {
        return MetricsCollectionOutcome {
            collection_kind: "host_metrics".to_string(),
            status: "idle".to_string(),
            attempted_targets: 0,
            succeeded_targets: 0,
            failed_targets: 0,
            dropped_targets: 0,
            last_error: None,
            runtime_facts: Vec::new(),
            labeled_facts: Vec::new(),
            sample_targets,
        };
    }

    let collected = host::collect_host_runtime_facts(&sample_targets);
    let runtime_facts = collected.facts;
    let labeled_facts = collected.labeled_facts;
    if runtime_facts.is_empty() && labeled_facts.is_empty() {
        for sample in &mut sample_targets {
            sample.status = "failed".to_string();
            sample.last_error = Some("host metrics probe produced no runtime facts".to_string());
        }
        MetricsCollectionOutcome {
            collection_kind: "host_metrics".to_string(),
            status: "failed".to_string(),
            attempted_targets,
            succeeded_targets: 0,
            failed_targets: attempted_targets,
            dropped_targets: 0,
            last_error: Some("host metrics probe produced no runtime facts".to_string()),
            runtime_facts: Vec::new(),
            labeled_facts: Vec::new(),
            sample_targets,
        }
    } else {
        // 主机级指标每批只上送一次：只挂到第一个目标上，避免按目标复制出重复序列。
        for (index, sample) in sample_targets.iter_mut().enumerate() {
            sample.status = "succeeded".to_string();
            if index == 0 {
                sample.runtime_facts = runtime_facts.clone();
                sample.labeled_facts = labeled_facts.clone();
            }
        }
        let dropped_targets = attempted_targets.saturating_sub(sample_targets.len());
        MetricsCollectionOutcome {
            collection_kind: "host_metrics".to_string(),
            status: "succeeded".to_string(),
            attempted_targets,
            succeeded_targets: attempted_targets,
            failed_targets: 0,
            dropped_targets,
            last_error: None,
            runtime_facts,
            labeled_facts,
            sample_targets,
        }
    }
}

fn build_process_outcome(targets: Vec<&MetricsTargetViewEntry>) -> MetricsCollectionOutcome {
    if targets.is_empty() {
        return MetricsCollectionOutcome {
            collection_kind: "process_metrics".to_string(),
            status: "idle".to_string(),
            attempted_targets: 0,
            succeeded_targets: 0,
            failed_targets: 0,
            dropped_targets: 0,
            last_error: None,
            runtime_facts: Vec::new(),
            labeled_facts: Vec::new(),
            sample_targets: Vec::new(),
        };
    }

    let mut succeeded_targets = 0usize;
    let mut failed_targets = 0usize;
    let mut sample_targets = Vec::new();
    let mut last_error = None;

    // 一轮一张表：macOS 一次 `ps -axo`，Linux 一次 `/proc` 遍历。
    // 以前是每个目标一次 `ps -p <pid>`，900 个进程的机器上一轮 900 次 fork。
    let table = crate::sys_proc::snapshot();

    for target in &targets {
        let probed = process::probe_from_table(target, &table);
        if probed.status == "succeeded" {
            succeeded_targets += 1;
        } else {
            failed_targets += 1;
            if last_error.is_none() {
                last_error = probed.last_error.clone();
            }
        }
        // **进程域不按采样上限截断**：这里的每个目标都是授权面按签名选出来的
        // 代表进程（上限 `KEY_PROCESS_TARGET_LIMIT` = 50 已在选目标那一层卡过），
        // 少报一个就是“授权了某个服务却没有它的序列”。以前这里是 `SAMPLE_LIMIT = 3`，
        // 结果是 950 个目标只上送 3 条随机样本、其余记 `dropped` —— 那正是 0.35 停采的原因。
        sample_targets.push(probed);
    }

    let status = if failed_targets == 0 {
        "succeeded"
    } else if succeeded_targets == 0 {
        "failed"
    } else {
        "partial"
    };

    MetricsCollectionOutcome {
        collection_kind: "process_metrics".to_string(),
        status: status.to_string(),
        attempted_targets: targets.len(),
        succeeded_targets,
        failed_targets,
        // 没被丢的目标：截断发生在**选目标**那一层（按组算，见 `key_process::select_key_process_candidates`），
        // 这里再记一遍只会和 `attempted = succeeded + failed` 打架。
        dropped_targets: 0,
        last_error,
        runtime_facts: vec![
            StringKeyValue::new("process.probe.mode", process::process_probe_mode()),
            StringKeyValue::new("process.probe.success_count", succeeded_targets.to_string()),
            StringKeyValue::new("process.probe.failed_count", failed_targets.to_string()),
        ],
        labeled_facts: Vec::new(),
        sample_targets,
    }
}

fn build_container_outcome(targets: Vec<&MetricsTargetViewEntry>) -> MetricsCollectionOutcome {
    if targets.is_empty() {
        return MetricsCollectionOutcome {
            collection_kind: "container_metrics".to_string(),
            status: "idle".to_string(),
            attempted_targets: 0,
            succeeded_targets: 0,
            failed_targets: 0,
            dropped_targets: 0,
            last_error: None,
            runtime_facts: Vec::new(),
            labeled_facts: Vec::new(),
            sample_targets: Vec::new(),
        };
    }

    let mut succeeded_targets = 0usize;
    let mut failed_targets = 0usize;
    let mut probed = Vec::with_capacity(targets.len());
    let mut facts_total = 0usize;
    let mut last_error = None;

    // 容器域读的是同一个 pid 的进程事实，所以同样一轮取一次表。
    let table = crate::sys_proc::snapshot();

    for target in &targets {
        let sample = container::probe_container_target(target, &table);
        if sample.status == "failed" {
            failed_targets += 1;
            if last_error.is_none() {
                last_error = sample.last_error.clone();
            }
        } else {
            succeeded_targets += 1;
        }
        facts_total += sample.runtime_facts.len();
        probed.push(sample);
    }

    // 上送多少条由**规则**算出（序列预算 ÷ 本轮实测的每样本 facts 数），不是拍脑袋的常量。
    let round = CONTAINER_SAMPLE_ROUND.fetch_add(1, Ordering::Relaxed);
    let attempted_targets = probed.len();
    let sample_targets = select_container_samples(probed, facts_total, round);
    if sample_targets.len() < attempted_targets {
        // 只有“容器数失控”的节点会走到这里：上面预算定得比现实机队高一档。
        // 日志里必须留一行 —— 这时指标是“分轮发”，不是“不发”。
        log::warn!(
            "event=ContainerSamplingCap attempted={attempted_targets} sent={} round={round} series_budget={CONTAINER_SERIES_BUDGET_PER_ROUND}",
            sample_targets.len()
        );
    }

    let status = if failed_targets == 0 {
        "succeeded"
    } else if succeeded_targets == 0 {
        "failed"
    } else {
        "partial"
    };

    MetricsCollectionOutcome {
        collection_kind: "container_metrics".to_string(),
        status: status.to_string(),
        attempted_targets,
        succeeded_targets,
        failed_targets,
        // 采集端的 `dropped` **只**表示「探针停摆」；采样上限不是丢数据 ——
        // 按轮次轮转会逐个覆盖到，只是不是同一拍而已。
        dropped_targets: 0,
        last_error,
        runtime_facts: vec![
            StringKeyValue::new("container.probe.mode", container::container_probe_mode()),
            StringKeyValue::new(
                "container.probe.success_count",
                succeeded_targets.to_string(),
            ),
            StringKeyValue::new("container.probe.failed_count", failed_targets.to_string()),
        ],
        labeled_facts: Vec::new(),
        sample_targets,
    }
}

/// 编译期注册的 provider 列表；新增一类指标 = 加一个 provider 并在这里登记。
pub(crate) fn providers() -> &'static [&'static dyn MetricProvider] {
    &[
        &HostMetricsProvider,
        &ProcessMetricsProvider,
        &ContainerMetricsProvider,
    ]
}

pub struct HostMetricsProvider;
pub struct ProcessMetricsProvider;
pub struct ContainerMetricsProvider;

impl MetricProvider for HostMetricsProvider {
    fn collection_kind(&self) -> &'static str {
        "host_metrics"
    }

    fn collect(&self, targets: Vec<&MetricsTargetViewEntry>) -> MetricsCollectionOutcome {
        let mut sample_targets = Vec::new();
        for target in &targets {
            push_host_sample(&mut sample_targets, target);
        }
        build_host_outcome(targets.len(), sample_targets)
    }
}

impl MetricProvider for ProcessMetricsProvider {
    fn collection_kind(&self) -> &'static str {
        "process_metrics"
    }

    fn collect(&self, targets: Vec<&MetricsTargetViewEntry>) -> MetricsCollectionOutcome {
        build_process_outcome(targets)
    }
}

impl MetricProvider for ContainerMetricsProvider {
    fn collection_kind(&self) -> &'static str {
        "container_metrics"
    }

    fn collect(&self, targets: Vec<&MetricsTargetViewEntry>) -> MetricsCollectionOutcome {
        build_container_outcome(targets)
    }
}

pub(super) fn push_fact_if_absent(facts: &mut Vec<StringKeyValue>, candidate: StringKeyValue) {
    if facts.iter().any(|fact| fact.key == candidate.key) {
        return;
    }
    facts.push(candidate);
}

/// 每轮容器域允许上送的**序列**预算。
///
/// 为什么是这个量级（不是拍脑袋）：单容器样本实测 10 条 facts；一台**很密**的 k8s
/// 节点也就 1000~2000 个容器。20_000 条序列 ≈ 2000 容器，比现实机队高一档 ——
/// 所以正常节点永远撞不到它，它只在“容器数失控”（Job / sidecar 堆积）时梯一下。
const CONTAINER_SERIES_BUDGET_PER_ROUND: usize = 20_000;

/// 容器采样轮次：上限触发时按它环形轮转，保证每个容器最终都能被上送。
///
/// 不做持久化：重启从 0 开始最多晚一轮覆盖，为此多写一份 state 不划算。
static CONTAINER_SAMPLE_ROUND: AtomicU64 = AtomicU64::new(0);

/// 由**预算**算出本轮能上送多少条容器样本（不设配置项）。
///
/// 规则：`序列预算 ÷ 本轮实测的每样本 facts 数`。facts 变多自动收紧、变少自动放开；
/// 结果被夹到 `1..=targets`：
/// - 低于目标数 = 超额，由 [`rotate_container_samples`] 分轮覆盖；
/// - 等于目标数 = 全量上送（正常机队的情况）。
fn container_sample_limit(targets: usize, facts_total: usize) -> usize {
    if targets == 0 {
        return 0;
    }
    let per_sample = (facts_total / targets).max(1);
    (CONTAINER_SERIES_BUDGET_PER_ROUND / per_sample).clamp(1, targets)
}

/// 本轮真正要上送的容器样本：按 `target_ref` 稳定排序后做**环形切片**。
///
/// 为什么不是“取前 N”：那样每轮都是同一批，剩下的容器永远没数据。环形切片保证
/// `ceil(n / limit)` 轮覆盖全部，且不靠随机数（测试可重）。
/// 本轮真正要上送的容器样本：先按规则算上限，再按轮次环形切片。
///
/// `facts_total` 单独传参是为了**可测**：单测能直接给一个“每样本 facts 很多”的合成值，
/// 不必真的造 2000 个容器目标去触发上限。
fn select_container_samples(
    samples: Vec<MetricsCollectionTargetSample>,
    facts_total: usize,
    round: u64,
) -> Vec<MetricsCollectionTargetSample> {
    let limit = container_sample_limit(samples.len(), facts_total);
    rotate_container_samples(samples, limit, round)
}

fn rotate_container_samples(
    mut samples: Vec<MetricsCollectionTargetSample>,
    limit: usize,
    round: u64,
) -> Vec<MetricsCollectionTargetSample> {
    if limit == 0 || samples.len() <= limit {
        return samples;
    }
    samples.sort_by(|left, right| left.target_ref.cmp(&right.target_ref));
    let start = (round as usize).saturating_mul(limit) % samples.len();
    samples.rotate_left(start);
    samples.truncate(limit);
    samples
}

fn push_host_sample(
    samples: &mut Vec<MetricsCollectionTargetSample>,
    target: &MetricsTargetViewEntry,
) {
    // 主机域只有**一个**目标（本机），没有截断的必要：再设上限只会静默少报。
    samples.push(MetricsCollectionTargetSample {
        candidate_id: target.candidate_id.clone(),
        target_ref: target.target_ref.clone(),
        status: "pending".to_string(),
        last_error: None,
        resource_ref: target.resource_ref.clone(),
        execution_hints: target.execution_hints.clone(),
        runtime_facts: Vec::new(),
        labeled_facts: Vec::new(),
    });
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::{
        HostMetricsProvider, MetricProvider, MetricsCollectionOutcome,
        MetricsCollectionTargetSample, MetricsRuntimeSnapshot, build_container_outcome,
        build_process_outcome, build_runtime_snapshot, build_snapshot, container_sample_limit,
        path_for, rotate_container_samples, select_container_samples, store,
    };
    use crate::telemetry::metrics::target_view::{MetricsTargetView, MetricsTargetViewEntry};
    use wist_contracts::discovery::StringKeyValue;

    fn temp_dir(name: &str) -> PathBuf {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("duration")
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("warp-insight-metrics-runtime-{name}-{suffix}"));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    /// 关键进程指标：授权了但一个都没匹配到 → 原因进 idle 的 process outcome。
    ///
    /// 采集记账（`collection_health`）把 `idle + last_error` 报成 `target_not_ready`，
    /// 所以这里带上了，管理面的「采集结果」才能回答“授权了为什么没数据”。
    #[test]
    fn an_idle_process_outcome_carries_the_selection_reason() {
        let reason = "no process matched unit:kafka|port:9092";
        let view = MetricsTargetView {
            generated_at: "2026-11-21T00:00:00Z".to_string(),
            targets: Vec::new(),
            process_selection_error: Some(reason.to_string()),
            container_scan_error: None,
        };
        let snapshot = build_snapshot(&view, vec![build_process_outcome(Vec::new())]);
        let process = snapshot
            .outcomes
            .iter()
            .find(|outcome| outcome.collection_kind == "process_metrics")
            .expect("process outcome");
        assert_eq!(process.status, "idle");
        assert_eq!(process.last_error.as_deref(), Some(reason));

        // 没有选目标错误时不得凭空编一个。
        let clean = MetricsTargetView {
            generated_at: "2026-11-21T00:00:00Z".to_string(),
            targets: Vec::new(),
            process_selection_error: None,
            container_scan_error: None,
        };
        let snapshot = build_snapshot(&clean, vec![build_process_outcome(Vec::new())]);
        let process = snapshot
            .outcomes
            .iter()
            .find(|outcome| outcome.collection_kind == "process_metrics")
            .expect("process outcome");
        assert!(process.last_error.is_none());
    }

    /// 容器域同理，但回答的是另一件事：本机**看见了**运行时却读不了（权限 / socket 不可达）。
    ///
    /// 零目标 + 有原因 = 「该采而采不了」（采集记账报 `target_not_ready`）；
    /// 零目标 + 无原因 = 空集（本机本来就没容器，报 `no_targets`，不算阻塞）。
    #[test]
    fn an_idle_container_outcome_carries_the_scan_reason() {
        let reason =
            "容器运行时看不见（/run/containerd/io.containerd.runtime.v2.task/k8s.io）：权限不足";
        let view = MetricsTargetView {
            generated_at: "2026-11-28T00:00:00Z".to_string(),
            targets: Vec::new(),
            process_selection_error: None,
            container_scan_error: Some(reason.to_string()),
        };
        let snapshot = build_snapshot(&view, vec![build_container_outcome(Vec::new())]);
        let container = snapshot
            .outcomes
            .iter()
            .find(|outcome| outcome.collection_kind == "container_metrics")
            .expect("container outcome");
        assert_eq!(container.status, "idle");
        assert_eq!(container.last_error.as_deref(), Some(reason));

        // 本机说不出原因（没有运行时 / 真的没容器）：不凭空编一句。
        let clean = MetricsTargetView {
            generated_at: "2026-11-28T00:00:00Z".to_string(),
            targets: Vec::new(),
            process_selection_error: None,
            container_scan_error: None,
        };
        let snapshot = build_snapshot(&clean, vec![build_container_outcome(Vec::new())]);
        let container = snapshot
            .outcomes
            .iter()
            .find(|outcome| outcome.collection_kind == "container_metrics")
            .expect("container outcome");
        assert!(container.last_error.is_none());
    }

    /// 有目标时**不**把扫描原因糊上去：那句原因描述的是“一个目标都没有”的情形，
    /// 目标已经采到时再报一遍会让人以为这一轮也不可用。
    #[test]
    fn a_container_scan_reason_is_ignored_once_targets_exist() {
        let view = MetricsTargetView {
            generated_at: "2026-11-28T00:00:00Z".to_string(),
            targets: vec![MetricsTargetViewEntry {
                candidate_id: "container-1".to_string(),
                collection_kind: "container_metrics".to_string(),
                target_ref: "container-1".to_string(),
                resource_ref: "container-1".to_string(),
                execution_hints: vec![
                    StringKeyValue::new("container.runtime", "containerd"),
                    StringKeyValue::new("pid", std::process::id().to_string()),
                ],
            }],
            process_selection_error: None,
            container_scan_error: Some("读不到 /run/containerd（权限不足）".to_string()),
        };
        let targets = vec![&view.targets[0]];
        let snapshot = build_snapshot(&view, vec![build_container_outcome(targets)]);
        let container = snapshot
            .outcomes
            .iter()
            .find(|outcome| outcome.collection_kind == "container_metrics")
            .expect("container outcome");
        assert!(container.attempted_targets > 0);
        assert!(
            container.last_error.is_none(),
            "有目标时不该带着“看不见”的原因：{:?}",
            container.last_error
        );
    }

    #[test]
    fn build_runtime_snapshot_counts_batch_a_targets() {
        let state_dir = temp_dir("counts");
        let target_view = MetricsTargetView {
            generated_at: "2026-04-19T00:00:00Z".to_string(),
            targets: vec![
                MetricsTargetViewEntry {
                    candidate_id: "host-1".to_string(),
                    collection_kind: "host_metrics".to_string(),
                    target_ref: "host-1:host".to_string(),
                    resource_ref: "host-1".to_string(),
                    execution_hints: vec![StringKeyValue::new("host.name", "local-host")],
                },
                MetricsTargetViewEntry {
                    candidate_id: "proc-1".to_string(),
                    collection_kind: "process_metrics".to_string(),
                    target_ref: "proc-1".to_string(),
                    resource_ref: "proc-1".to_string(),
                    execution_hints: vec![StringKeyValue::new("process.pid", "42")],
                },
                MetricsTargetViewEntry {
                    candidate_id: "container-1".to_string(),
                    collection_kind: "container_metrics".to_string(),
                    target_ref: "container-1".to_string(),
                    resource_ref: "container-1".to_string(),
                    execution_hints: vec![
                        StringKeyValue::new("container.runtime", "containerd"),
                        StringKeyValue::new("pid", std::process::id().to_string()),
                    ],
                },
            ],
            process_selection_error: None,
            container_scan_error: None,
        };
        crate::telemetry::metrics::target_view::store(
            &crate::telemetry::metrics::target_view::path_for(&state_dir),
            &target_view,
        )
        .expect("store target view");

        let snapshot = build_runtime_snapshot(&state_dir).expect("build runtime snapshot");

        assert!(
            snapshot.generated_at.ends_with('Z'),
            "collection time should be RFC3339"
        );
        assert_eq!(snapshot.total_targets, 3);
        assert_eq!(snapshot.host_targets, 1);
        assert_eq!(snapshot.process_targets, 1);
        assert_eq!(snapshot.container_targets, 1);

        let host_outcome = snapshot
            .outcomes
            .iter()
            .find(|outcome| outcome.collection_kind == "host_metrics")
            .expect("host outcome");
        assert_eq!(host_outcome.status, "succeeded");
        assert_eq!(host_outcome.attempted_targets, 1);
        assert_eq!(host_outcome.succeeded_targets, 1);
        assert_eq!(host_outcome.failed_targets, 0);
        assert!(host_outcome.last_error.is_none());
        assert!(!host_outcome.runtime_facts.is_empty());
        assert_eq!(host_outcome.sample_targets.len(), 1);

        let process_outcome = snapshot
            .outcomes
            .iter()
            .find(|outcome| outcome.collection_kind == "process_metrics")
            .expect("process outcome");
        assert!(matches!(
            process_outcome.status.as_str(),
            "succeeded" | "partial" | "failed"
        ));
        assert_eq!(process_outcome.attempted_targets, 1);
        assert_eq!(
            process_outcome.succeeded_targets + process_outcome.failed_targets,
            1
        );
        assert!(!process_outcome.runtime_facts.is_empty());
        assert_eq!(process_outcome.sample_targets.len(), 1);
        assert_eq!(
            process_outcome.sample_targets[0].status,
            if process_outcome.succeeded_targets == 1 {
                "succeeded"
            } else {
                "failed"
            }
        );

        let container_outcome = snapshot
            .outcomes
            .iter()
            .find(|outcome| outcome.collection_kind == "container_metrics")
            .expect("container outcome");
        assert!(matches!(
            container_outcome.status.as_str(),
            "succeeded" | "partial" | "failed"
        ));
        assert_eq!(container_outcome.attempted_targets, 1);
        assert_eq!(
            container_outcome.succeeded_targets + container_outcome.failed_targets,
            1
        );
        assert!(!container_outcome.runtime_facts.is_empty());
        assert_eq!(container_outcome.sample_targets.len(), 1);
    }

    #[test]
    fn store_runtime_snapshot_round_trip() {
        let state_dir = temp_dir("store");
        let snapshot = MetricsRuntimeSnapshot {
            generated_at: "2026-04-19T00:00:00Z".to_string(),
            total_targets: 0,
            host_targets: 0,
            process_targets: 0,
            container_targets: 0,
            outcomes: vec![
                super::MetricsCollectionOutcome {
                    collection_kind: "host_metrics".to_string(),
                    status: "idle".to_string(),
                    attempted_targets: 0,
                    succeeded_targets: 0,
                    failed_targets: 0,
                    dropped_targets: 0,
                    last_error: None,
                    runtime_facts: Vec::new(),
                    labeled_facts: Vec::new(),
                    sample_targets: Vec::new(),
                },
                super::MetricsCollectionOutcome {
                    collection_kind: "process_metrics".to_string(),
                    status: "idle".to_string(),
                    attempted_targets: 0,
                    succeeded_targets: 0,
                    failed_targets: 0,
                    dropped_targets: 0,
                    last_error: None,
                    runtime_facts: Vec::new(),
                    labeled_facts: Vec::new(),
                    sample_targets: Vec::new(),
                },
                super::MetricsCollectionOutcome {
                    collection_kind: "container_metrics".to_string(),
                    status: "idle".to_string(),
                    attempted_targets: 0,
                    succeeded_targets: 0,
                    failed_targets: 0,
                    dropped_targets: 0,
                    last_error: None,
                    runtime_facts: Vec::new(),
                    labeled_facts: Vec::new(),
                    sample_targets: Vec::new(),
                },
            ],
        };
        let snapshot_path = path_for(&state_dir);

        store(&snapshot_path, &snapshot).expect("store runtime snapshot");
        let loaded: MetricsRuntimeSnapshot =
            wist_shared::fs::read_json(&snapshot_path).expect("load runtime snapshot");

        assert_eq!(loaded, snapshot);
    }

    /// 容器采样上限由**序列预算**算出来，不是一个常量：
    /// 正常节点（≤2000 容器）全量上送，只有“容器数失控”才被夹。
    #[test]
    fn container_sample_limit_follows_the_series_budget() {
        // 153 容器 × 10 facts = 1530 序列：远在预算内 → 全量。
        assert_eq!(container_sample_limit(153, 1_530), 153);
        // 3000 容器 × 10 facts：预算 20k → 2000 条/轮，其余靠轮转。
        assert_eq!(container_sample_limit(3_000, 30_000), 2_000);
        // facts 变多自动收紧（预算不变，能发的条数变少）。
        assert_eq!(container_sample_limit(2_000, 80_000), 500);
        // 夹到 1..=targets：facts 极端多也不能变成 0。
        assert_eq!(container_sample_limit(10, 300_000), 1);
        assert_eq!(container_sample_limit(0, 0), 0);
    }

    /// 上限触发后按**轮次环形切片**：`ceil(n/limit)` 轮覆盖全部，不是每轮同一批。
    #[test]
    fn container_samples_rotate_across_rounds() {
        let targets: Vec<MetricsCollectionTargetSample> = ["g", "a", "c", "b", "f", "d", "e"]
            .iter()
            .map(|name| sample(name))
            .collect();

        let mut seen = std::collections::BTreeSet::new();
        for round in 0..3 {
            let sent = rotate_container_samples(targets.clone(), 3, round);
            assert_eq!(sent.len(), 3, "每轮只发 limit 条");
            for item in &sent {
                seen.insert(item.target_ref.clone());
            }
        }
        assert_eq!(seen.len(), 7, "3 轮必须覆盖全部 7 个（轮转，不是取前 3）");

        // 每轮换一批，不是“每轮同一批”。
        assert_ne!(
            rotate_container_samples(targets.clone(), 3, 0),
            rotate_container_samples(targets.clone(), 3, 1)
        );
        // 不超额时原样返回。
        let all = rotate_container_samples(vec![sample("a"), sample("b")], 10, 0);
        assert_eq!(all.len(), 2);
    }

    /// 正常机队（不超过预算）：每个容器都要上送，`dropped` 必须是 0。
    ///
    /// 以前容器域写死 `SAMPLE_LIMIT = 3`，153 个容器只发 3 条、其余记 `dropped`，
    /// 页面上就是一句「采集丢弃 150 个目标」。
    #[test]
    fn container_outcome_sends_every_target_when_under_budget() {
        let view = MetricsTargetView {
            generated_at: "2026-12-08T00:00:00Z".to_string(),
            targets: (0..5)
                .map(|idx| MetricsTargetViewEntry {
                    candidate_id: format!("container-{idx}"),
                    collection_kind: "container_metrics".to_string(),
                    target_ref: format!("container-{idx}"),
                    resource_ref: format!("container-{idx}"),
                    execution_hints: Vec::new(),
                })
                .collect(),
            process_selection_error: None,
            container_scan_error: None,
        };
        let targets: Vec<&MetricsTargetViewEntry> = view.targets.iter().collect();
        let outcome = build_container_outcome(targets);

        assert_eq!(outcome.attempted_targets, 5);
        assert_eq!(outcome.sample_targets.len(), 5, "不超额时全量上送");
        assert_eq!(outcome.dropped_targets, 0, "采样上限不是「丢弃」");
    }

    /// 上限真的生效时：一轮只发 limit 条，且**不记 dropped**（轮转会覆盖全部）。
    #[test]
    fn a_capped_round_sends_only_the_rule_limit() {
        // 每个样本 20_000 条 facts → 预算 20_000 只够 1 条/轮。
        let samples: Vec<MetricsCollectionTargetSample> = (0..5)
            .map(|idx| fat_sample(&format!("c{idx}"), 20_000))
            .collect();
        let facts_total: usize = samples.iter().map(|item| item.runtime_facts.len()).sum();

        let sent = select_container_samples(samples.clone(), facts_total, 0);
        assert_eq!(sent.len(), 1, "上限 = 预算 / 每样本 facts");

        let next = select_container_samples(samples.clone(), facts_total, 1);
        assert_ne!(
            sent[0].target_ref, next[0].target_ref,
            "超额时必须换批，不能每轮都发同一个"
        );

        let mut seen = std::collections::BTreeSet::new();
        for round in 0..5 {
            for item in select_container_samples(samples.clone(), facts_total, round) {
                seen.insert(item.target_ref.clone());
            }
        }
        assert_eq!(seen.len(), 5, "5 轮必须覆盖全部 5 个");
    }

    /// 轮次计数溢出（进程活了很久 / 极端输入）不能 panic，也不能因此一条不发。
    #[test]
    fn an_extreme_round_number_still_sends_the_limit() {
        let samples: Vec<MetricsCollectionTargetSample> = (0..3)
            .map(|idx| fat_sample(&format!("c{idx}"), 20_000))
            .collect();
        let sent = select_container_samples(samples, 60_000, u64::MAX);
        assert_eq!(sent.len(), 1);
    }

    /// facts 越多，能发的条数只能变少（单调），不能反而变多。
    #[test]
    fn more_facts_never_raises_the_limit() {
        let base = container_sample_limit(1_000, 10_000);
        for extra in [0, 10_000, 100_000, 1_000_000, 100_000_000] {
            assert!(
                container_sample_limit(1_000, 10_000 + extra) <= base,
                "facts 增加后上限不得变高"
            );
        }
    }

    /// 主机域不再有采样上限：主机目标（本机）只有 1 个，上限只会静默少报。
    #[test]
    fn the_host_domain_keeps_every_target() {
        let entries: Vec<MetricsTargetViewEntry> = (0..4)
            .map(|idx| MetricsTargetViewEntry {
                candidate_id: format!("host-{idx}"),
                collection_kind: "host_metrics".to_string(),
                target_ref: format!("host-{idx}"),
                resource_ref: format!("host-{idx}"),
                execution_hints: Vec::new(),
            })
            .collect();
        let targets: Vec<&MetricsTargetViewEntry> = entries.iter().collect();
        let outcome = HostMetricsProvider.collect(targets);

        assert_eq!(outcome.attempted_targets, 4);
        assert_eq!(outcome.sample_targets.len(), 4, "主机域没有采样上限");
        assert_eq!(outcome.dropped_targets, 0);
    }

    fn fat_sample(name: &str, facts: usize) -> MetricsCollectionTargetSample {
        let mut item = sample(name);
        item.runtime_facts = (0..facts)
            .map(|idx| StringKeyValue::new(format!("k{idx}"), "v"))
            .collect();
        item
    }

    fn sample(name: &str) -> MetricsCollectionTargetSample {
        MetricsCollectionTargetSample {
            candidate_id: name.to_string(),
            target_ref: name.to_string(),
            resource_ref: name.to_string(),
            status: "succeeded".to_string(),
            last_error: None,
            execution_hints: Vec::new(),
            runtime_facts: Vec::new(),
            labeled_facts: Vec::new(),
        }
    }

    /// 进程域**不**按采样上限截断：授权面选出来的每个代表进程都要有序列。
    ///
    /// 以前进程域和容器域共用一个 `SAMPLE_LIMIT = 3` —— 950 个目标只上送 3 条，
    /// 正是 0.35 停采逐进程指标的原因。现在进程域没有上限，容器域的上限
    /// 由**序列预算**算出来（见 `container_sample_limit`）。
    #[test]
    fn build_runtime_snapshot_reports_every_process_target() {
        let state_dir = temp_dir("sample-limit");
        let target_view = MetricsTargetView {
            generated_at: "2026-04-19T00:00:00Z".to_string(),
            targets: (0..5)
                .map(|idx| MetricsTargetViewEntry {
                    candidate_id: format!("proc-{idx}"),
                    collection_kind: "process_metrics".to_string(),
                    target_ref: format!("proc-{idx}"),
                    resource_ref: format!("proc-{idx}"),
                    execution_hints: vec![StringKeyValue::new("process.pid", idx.to_string())],
                })
                .collect(),
            process_selection_error: None,
            container_scan_error: None,
        };
        crate::telemetry::metrics::target_view::store(
            &crate::telemetry::metrics::target_view::path_for(&state_dir),
            &target_view,
        )
        .expect("store target view");

        let snapshot = build_runtime_snapshot(&state_dir).expect("build runtime snapshot");
        let process_outcome = snapshot
            .outcomes
            .iter()
            .find(|outcome| outcome.collection_kind == "process_metrics")
            .expect("process outcome");

        assert_eq!(process_outcome.attempted_targets, 5);
        assert_eq!(
            process_outcome.succeeded_targets + process_outcome.failed_targets,
            5
        );
        assert!(matches!(
            process_outcome.status.as_str(),
            "succeeded" | "partial" | "failed"
        ));
        assert_eq!(
            process_outcome.sample_targets.len(),
            5,
            "每个代表进程都要上送，不能只给前 3 个"
        );
        assert_eq!(
            process_outcome.dropped_targets, 0,
            "截断在选目标那一层（按组），不在采样层"
        );
    }

    #[test]
    fn build_runtime_snapshot_marks_process_target_failed_when_pid_hint_missing() {
        let state_dir = temp_dir("process-missing-pid");
        let target_view = MetricsTargetView {
            generated_at: "2026-04-19T00:00:00Z".to_string(),
            targets: vec![MetricsTargetViewEntry {
                candidate_id: "proc-1".to_string(),
                collection_kind: "process_metrics".to_string(),
                target_ref: "proc-1".to_string(),
                resource_ref: "proc-1".to_string(),
                execution_hints: vec![StringKeyValue::new("process.identity", "demo")],
            }],
            process_selection_error: None,
            container_scan_error: None,
        };
        crate::telemetry::metrics::target_view::store(
            &crate::telemetry::metrics::target_view::path_for(&state_dir),
            &target_view,
        )
        .expect("store target view");

        let snapshot = build_runtime_snapshot(&state_dir).expect("build runtime snapshot");
        let process_outcome = snapshot
            .outcomes
            .iter()
            .find(|outcome| outcome.collection_kind == "process_metrics")
            .expect("process outcome");

        assert_eq!(process_outcome.status, "failed");
        assert_eq!(process_outcome.attempted_targets, 1);
        assert_eq!(process_outcome.succeeded_targets, 0);
        assert_eq!(process_outcome.failed_targets, 1);
        assert!(
            process_outcome
                .last_error
                .as_deref()
                .is_some_and(|error| error.contains("process.pid"))
        );
        assert_eq!(process_outcome.sample_targets.len(), 1);
        assert_eq!(process_outcome.sample_targets[0].status, "failed");
    }

    #[test]
    fn build_runtime_snapshot_marks_container_target_failed_when_hints_missing() {
        let state_dir = temp_dir("container-missing-hints");
        let target_view = MetricsTargetView {
            generated_at: "2026-04-19T00:00:00Z".to_string(),
            targets: vec![MetricsTargetViewEntry {
                candidate_id: "container-1".to_string(),
                collection_kind: "container_metrics".to_string(),
                target_ref: "container-1".to_string(),
                resource_ref: "container-1".to_string(),
                execution_hints: Vec::new(),
            }],
            process_selection_error: None,
            container_scan_error: None,
        };
        crate::telemetry::metrics::target_view::store(
            &crate::telemetry::metrics::target_view::path_for(&state_dir),
            &target_view,
        )
        .expect("store target view");

        let snapshot = build_runtime_snapshot(&state_dir).expect("build runtime snapshot");
        let container_outcome = snapshot
            .outcomes
            .iter()
            .find(|outcome| outcome.collection_kind == "container_metrics")
            .expect("container outcome");

        assert_eq!(container_outcome.status, "failed");
        assert_eq!(container_outcome.attempted_targets, 1);
        assert_eq!(container_outcome.succeeded_targets, 0);
        assert_eq!(container_outcome.failed_targets, 1);
        assert!(
            container_outcome
                .last_error
                .as_deref()
                .is_some_and(|error| error.contains("no pid hint")),
            "缺 pid 时要说是缺 pid，而不是泛泛的没有事实：{:?}",
            container_outcome.last_error
        );
        assert_eq!(container_outcome.sample_targets.len(), 1);
        assert_eq!(container_outcome.sample_targets[0].status, "failed");
    }

    /// Docker 现场的形状：目标带着身份 hints（runtime / cgroup.path）但**没有 pid**。
    /// 采集侧必须判 failed —— 「有 hints 就算 succeeded」正是静默零数据的来源。
    #[test]
    fn identity_hints_alone_are_not_a_container_success() {
        let state_dir = temp_dir("container-identity-hints-only");
        let target_view = MetricsTargetView {
            generated_at: "2026-04-19T00:00:00Z".to_string(),
            targets: vec![MetricsTargetViewEntry {
                candidate_id: "container-1".to_string(),
                collection_kind: "container_metrics".to_string(),
                target_ref: "container-1".to_string(),
                resource_ref: "container-1".to_string(),
                execution_hints: vec![
                    StringKeyValue::new("container.runtime", "docker"),
                    StringKeyValue::new("cgroup.path", "/docker/abc123"),
                ],
            }],
            process_selection_error: None,
            container_scan_error: None,
        };
        crate::telemetry::metrics::target_view::store(
            &crate::telemetry::metrics::target_view::path_for(&state_dir),
            &target_view,
        )
        .expect("store target view");

        let snapshot = build_runtime_snapshot(&state_dir).expect("build runtime snapshot");
        let container_outcome = snapshot
            .outcomes
            .iter()
            .find(|outcome| outcome.collection_kind == "container_metrics")
            .expect("container outcome");

        assert_eq!(container_outcome.status, "failed");
        assert_eq!(container_outcome.attempted_targets, 1);
        assert_eq!(container_outcome.succeeded_targets, 0);
        assert_eq!(container_outcome.failed_targets, 1);
        assert_eq!(container_outcome.sample_targets.len(), 1);
        assert_eq!(container_outcome.sample_targets[0].status, "failed");
    }

    #[test]
    fn provider_registry_covers_batch_a_kinds() {
        let kinds: Vec<&str> = super::providers()
            .iter()
            .map(|provider| provider.collection_kind())
            .collect();
        assert_eq!(
            kinds,
            vec!["host_metrics", "process_metrics", "container_metrics"]
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_host_runtime_facts_are_collected() {
        let collected = super::collect_host_runtime_facts(&[]);
        let facts = collected.facts;
        let fact_value = |key: &str| {
            facts
                .iter()
                .find(|fact| fact.key == key)
                .map(|fact| fact.value.as_str())
        };

        for key in ["host.loadavg.1m", "host.loadavg.5m", "host.loadavg.15m"] {
            let value = fact_value(key).unwrap_or_else(|| panic!("missing fact {key}"));
            assert!(
                value.parse::<f64>().is_ok(),
                "{key} should parse as f64, got {value:?}"
            );
        }

        let uptime = fact_value("host.uptime.seconds").expect("host.uptime.seconds");
        let uptime: f64 = uptime.parse().expect("uptime should parse as f64");
        assert!(uptime >= 0.0, "uptime should be non-negative, got {uptime}");

        let total = fact_value("host.memory.total_bytes").expect("host.memory.total_bytes");
        let total: i64 = total.parse().expect("total should parse as i64");
        assert!(total > 0, "total memory should be positive, got {total}");

        let available =
            fact_value("host.memory.available_bytes").expect("host.memory.available_bytes");
        let available: i64 = available.parse().expect("available should parse as i64");
        assert!(
            available > 0,
            "available memory should be positive, got {available}"
        );

        // 磁盘 I/O：平台拿不到时不发；发了就必须是整盘、数值可解析。
        let disk_io: Vec<_> = collected
            .labeled_facts
            .iter()
            .filter(|fact| fact.key == "host.disk.read_bytes")
            .collect();
        for fact in disk_io {
            assert!(fact.value.parse::<u64>().is_ok(), "{}", fact.value);
            assert!(
                fact.labels
                    .iter()
                    .any(|label| label.key == "device" && !label.value.is_empty()),
                "disk io fact must carry a device label"
            );
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_whole_disk_strips_volume_suffixes() {
        // APFS 卷名是 `diskNsM`（可嵌套）；I/O 统计只在整盘上有一份。
        assert_eq!(super::macos_whole_disk("/dev/disk3s1s1"), "disk3");
        assert_eq!(super::macos_whole_disk("/dev/disk0s2"), "disk0");
        assert_eq!(super::macos_whole_disk("disk3"), "disk3");
        assert_eq!(super::macos_whole_disk("/dev/disk10"), "disk10");
        assert_eq!(super::macos_whole_disk("/dev/disk3"), "disk3");
    }

    #[cfg(unix)]
    #[test]
    fn host_disk_runtime_facts_are_collected() {
        let facts = super::collect_host_runtime_facts(&[]).facts;
        let fact_value = |key: &str| {
            facts
                .iter()
                .find(|fact| fact.key == key)
                .map(|fact| fact.value.as_str())
        };

        let usage =
            fact_value("host.disk.system.usage_ratio").expect("host.disk.system.usage_ratio");
        let usage: f64 = usage.parse().expect("usage should parse as f64");
        assert!(
            (0.0..=1.0).contains(&usage),
            "usage should be 0..=1, got {usage}"
        );

        let total =
            fact_value("host.disk.system.total_bytes").expect("host.disk.system.total_bytes");
        let total: i64 = total.parse().expect("total should parse as i64");
        assert!(total > 0, "total disk should be positive, got {total}");

        let available = fact_value("host.disk.system.available_bytes")
            .expect("host.disk.system.available_bytes");
        let available: i64 = available.parse().expect("available should parse as i64");
        assert!(
            available >= 0,
            "available disk should be non-negative, got {available}"
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn host_info_fact_carries_machine_identity() {
        let collected = super::collect_host_runtime_facts(&[]);
        let info = collected
            .labeled_facts
            .iter()
            .find(|fact| fact.key == "host.info")
            .expect("host.info");

        assert_eq!(info.value, "1", "info 指标的值恒为 1");
        let label = |key: &str| {
            info.labels
                .iter()
                .find(|label| label.key == key)
                .map(|label| label.value.as_str())
        };
        assert!(!label("host_name").unwrap_or_default().is_empty());
        assert_eq!(label("os"), Some(std::env::consts::OS));
        assert_eq!(label("arch"), Some(std::env::consts::ARCH));

        // `host_ip` 可缺（机器没有可用 IPv4），但一旦有值，必须是可解析的非回环 IPv4。
        if let Some(ip) = label("host_ip") {
            let parsed: std::net::Ipv4Addr = ip.parse().expect("host_ip must be an IPv4 address");
            assert!(!parsed.is_loopback(), "host_ip 不得是回环地址: {ip}");
        }
    }

    /// 端到端：真实采集 → 样本 → VM 行。`system_host_info` 必须真的带上身份 label，
    /// 且这些 label **不得**跑到测量序列上。
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn real_host_facts_become_a_single_host_info_vm_line() {
        use crate::telemetry::metrics::samples::{
            build_samples_snapshot, build_vm_metric_lines_with,
        };

        let collected = super::collect_host_runtime_facts(&[]);
        let target = MetricsCollectionTargetSample {
            candidate_id: "host-1:host:host_metrics".to_string(),
            target_ref: "host-1:host".to_string(),
            status: "succeeded".to_string(),
            last_error: None,
            resource_ref: "host-1".to_string(),
            execution_hints: Vec::new(),
            runtime_facts: collected.facts,
            labeled_facts: collected.labeled_facts,
        };
        let runtime = MetricsRuntimeSnapshot {
            generated_at: "2026-04-19T00:00:00Z".to_string(),
            total_targets: 1,
            host_targets: 1,
            process_targets: 0,
            container_targets: 0,
            outcomes: vec![MetricsCollectionOutcome {
                collection_kind: "host_metrics".to_string(),
                status: "succeeded".to_string(),
                attempted_targets: 1,
                succeeded_targets: 1,
                failed_targets: 0,
                dropped_targets: 0,
                last_error: None,
                runtime_facts: Vec::new(),
                labeled_facts: Vec::new(),
                sample_targets: vec![target],
            }],
        };

        let snapshot = build_samples_snapshot(&runtime);
        let lines = build_vm_metric_lines_with(&snapshot, "agent-1", &Default::default());

        let info_lines: Vec<_> = lines
            .iter()
            .filter(|line| line.metric.name == "system_host_info")
            .collect();
        assert_eq!(info_lines.len(), 1, "每批只能有一条 info 序列");
        let info = info_lines[0];
        assert_eq!(info.metric.instance, "host-1");
        assert!(
            !info
                .metric
                .host_name
                .as_deref()
                .unwrap_or_default()
                .is_empty()
        );
        assert_eq!(info.metric.os.as_deref(), Some(std::env::consts::OS));
        assert_eq!(info.metric.arch.as_deref(), Some(std::env::consts::ARCH));
        if let Some(host_ip) = info.metric.host_ip.as_deref() {
            let parsed: std::net::Ipv4Addr = host_ip.parse().expect("host_ip must be IPv4");
            assert!(!parsed.is_loopback());
        }

        // 身份 label 只能出现在 info 序列上：漏到测量序列就是序列身份漂移。
        for line in &lines {
            if line.metric.name == "system_host_info" {
                continue;
            }
            assert!(
                line.metric.host_name.is_none(),
                "{} 带了 host_name",
                line.metric.name
            );
            assert!(
                line.metric.host_ip.is_none(),
                "{} 带了 host_ip",
                line.metric.name
            );
            assert!(line.metric.os.is_none(), "{} 带了 os", line.metric.name);
            assert!(line.metric.arch.is_none(), "{} 带了 arch", line.metric.name);
            assert!(
                line.metric.kernel.is_none(),
                "{} 带了 kernel",
                line.metric.name
            );
        }
    }

    /// 采两轮真实主机事实，直到 `host.cpu.usage_ratio` 出现。
    ///
    /// 不断言「首轮没有」：进程内的窗口是共享的，测试并行时会先被其它用例喂入基线。
    /// 有界重试只为了抵消「本轮 /proc/stat 恰好没读到」这种与环境有关的瞬态。
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn host_facts_with_cpu_usage() -> super::HostRuntimeFacts {
        let _ = super::collect_host_runtime_facts(&[]);
        for _ in 0..10 {
            std::thread::sleep(std::time::Duration::from_millis(20));
            let collected = super::collect_host_runtime_facts(&[]);
            if collected
                .facts
                .iter()
                .any(|fact| fact.key == "host.cpu.usage_ratio")
            {
                return collected;
            }
        }
        panic!("host.cpu.usage_ratio never appeared");
    }

    /// `system_cpu_usage_ratio` 必须作为 0–1 的 gauge 事实出现（不是百分比）。
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn cpu_usage_ratio_fact_is_a_bounded_gauge() {
        let collected = host_facts_with_cpu_usage();
        let usage = collected
            .facts
            .iter()
            .find(|fact| fact.key == "host.cpu.usage_ratio")
            .expect("host.cpu.usage_ratio");
        let usage: f64 = usage.value.parse().expect("usage should parse as f64");
        assert!(
            (0.0..=1.0).contains(&usage),
            "usage 必须是 0–1 的比例，不是百分比：{usage}"
        );
    }

    /// 端到端：真实事实 → 样本 → VM 行。整机口径只有一条，身份走 `instance`，
    /// 且**不得**带 `cpu` / `mode`（否则一台主机会裂成多条序列）。
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn cpu_usage_ratio_becomes_one_unlabeled_vm_line() {
        use crate::telemetry::metrics::samples::{
            build_samples_snapshot, build_vm_metric_lines_with,
        };

        let collected = host_facts_with_cpu_usage();
        let target = MetricsCollectionTargetSample {
            candidate_id: "host-1:host:host_metrics".to_string(),
            target_ref: "host-1:host".to_string(),
            status: "succeeded".to_string(),
            last_error: None,
            resource_ref: "host-1".to_string(),
            execution_hints: Vec::new(),
            runtime_facts: collected.facts,
            labeled_facts: collected.labeled_facts,
        };
        let runtime = MetricsRuntimeSnapshot {
            generated_at: "2026-11-09T00:00:00Z".to_string(),
            total_targets: 1,
            host_targets: 1,
            process_targets: 0,
            container_targets: 0,
            outcomes: vec![MetricsCollectionOutcome {
                collection_kind: "host_metrics".to_string(),
                status: "succeeded".to_string(),
                attempted_targets: 1,
                succeeded_targets: 1,
                failed_targets: 0,
                dropped_targets: 0,
                last_error: None,
                runtime_facts: Vec::new(),
                labeled_facts: Vec::new(),
                sample_targets: vec![target],
            }],
        };

        let snapshot = build_samples_snapshot(&runtime);
        let lines = build_vm_metric_lines_with(&snapshot, "agent-1", &Default::default());
        let ratio: Vec<_> = lines
            .iter()
            .filter(|line| line.metric.name == "system_cpu_usage_ratio")
            .collect();
        assert_eq!(ratio.len(), 1, "整机口径只能有一条序列");
        let line = ratio[0];
        assert_eq!(line.metric.agent, "agent-1");
        assert_eq!(line.metric.instance, "host-1");
        assert!(line.metric.cpu.is_none(), "核维度已平均，不得带 cpu");
        assert!(line.metric.mode.is_none(), "不得带 mode");
        assert_eq!(line.values.len(), 1, "每步一个点");
        let value = line.values[0].as_f64().expect("gauge_f64 应是 JSON 数值");
        assert!((0.0..=1.0).contains(&value), "got {value}");
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn host_filesystem_runtime_facts_carry_mount_labels() {
        let collected = super::collect_host_runtime_facts(&[]);
        let usage = collected
            .labeled_facts
            .iter()
            .find(|fact| fact.key == "host.filesystem.usage_ratio")
            .expect("host.filesystem.usage_ratio");
        let mountpoint = usage
            .labels
            .iter()
            .find(|label| label.key == "mountpoint")
            .expect("mountpoint label");
        let fstype = usage
            .labels
            .iter()
            .find(|label| label.key == "fstype")
            .expect("fstype label");
        assert!(!mountpoint.value.is_empty());
        assert!(!fstype.value.is_empty());
        let usage: f64 = usage.value.parse().expect("usage should parse as f64");
        assert!(
            (0.0..=1.0).contains(&usage),
            "usage should be 0..=1, got {usage}"
        );

        // 同一挂载点还要有一条身份序列：设备 + 介质类型（判不出就是 unknown）。
        let info = collected
            .labeled_facts
            .iter()
            .find(|fact| {
                fact.key == "host.filesystem.info"
                    && fact
                        .labels
                        .iter()
                        .any(|label| label.key == "mountpoint" && label.value == mountpoint.value)
            })
            .expect("host.filesystem.info for the same mountpoint");
        assert_eq!(info.value, "1");
        let kind = info
            .labels
            .iter()
            .find(|label| label.key == "disk_kind")
            .expect("disk_kind label");
        assert!(
            matches!(kind.value.as_str(), "ssd" | "hdd" | "unknown"),
            "disk_kind 必须是闭集取值，实际 {}",
            kind.value
        );

        #[cfg(target_os = "linux")]
        assert!(
            collected
                .labeled_facts
                .iter()
                .any(|fact| fact.key == "host.filesystem.usage_ratio"
                    && fact
                        .labels
                        .iter()
                        .any(|label| label.key == "mountpoint" && label.value == "/")),
            "root filesystem should be collected on Linux"
        );
    }

    #[cfg(unix)]
    #[test]
    fn host_provider_carries_labeled_facts_to_outcome_and_sample_targets() {
        use super::MetricProvider;

        let target = MetricsTargetViewEntry {
            candidate_id: "host-1:host:host_metrics".to_string(),
            collection_kind: "host_metrics".to_string(),
            target_ref: "host-1:host".to_string(),
            resource_ref: "host-1".to_string(),
            execution_hints: vec![StringKeyValue::new("host.name", "host-a")],
        };

        let outcome = super::HostMetricsProvider.collect(vec![&target]);

        assert_eq!(outcome.status, "succeeded");
        assert!(
            outcome
                .labeled_facts
                .iter()
                .any(|fact| fact.key == "host.filesystem.usage_ratio"),
            "outcome should carry filesystem facts"
        );
        assert_eq!(outcome.sample_targets.len(), 1);
        assert_eq!(
            outcome.sample_targets[0].labeled_facts,
            outcome.labeled_facts
        );
    }

    /// 两个采集面的流量 fact **只在采集器跑起来后才进快照**（`traffic::snapshot` 在
    /// `collecting=false` 时返回空表），所以上面那条「每个 fact 都已注册」的守卫在单测里
    /// 看不到它们。2026-12-11 现场就是这样漏掉的：`host.net.interface_*` 采集端一直在产，
    /// 注册表里没有 → 样本被静默丢弃，VM 里一条序列都没有。
    ///
    /// 这里直接钉住四个键：两个面、两个方向。注册表少一条就失败。
    ///
    /// 本用例依赖 `wist-metrics ≥ 0.24.2`（补上 `host.net.interface_*` 两条 spec）。
    /// 发版顺序：先发 `wist-metrics 0.24.2` → `cargo update -p wist-metrics` → 再发本仓。
    #[test]
    fn flow_plane_fact_keys_are_registered() {
        use crate::telemetry::metrics::spec::find_metric_spec;

        for key in [
            "host.net.internet_receive_bytes",
            "host.net.internet_transmit_bytes",
            "host.net.interface_receive_bytes",
            "host.net.interface_transmit_bytes",
        ] {
            assert!(
                find_metric_spec("host_metrics", key).is_some(),
                "`{key}` 没有在 wist-metrics 注册：样本会被静默丢弃（记录有、指标没有）"
            );
        }
    }

    /// Windows 网卡累计计数同样必须先有 spec，否则采集端产出的事实会被静默丢弃。
    #[test]
    fn nic_counter_fact_keys_are_registered() {
        use crate::telemetry::metrics::spec::find_metric_spec;

        for key in [
            "host.net.nic.receive_bytes",
            "host.net.nic.transmit_bytes",
            "host.net.nic.receive_packets",
            "host.net.nic.transmit_packets",
            "host.net.nic.receive_errors",
            "host.net.nic.transmit_errors",
            "host.net.nic.receive_discards",
            "host.net.nic.transmit_discards",
        ] {
            assert!(
                find_metric_spec("host_metrics", key).is_some(),
                "`{key}` 没有在 wist-metrics 注册：Windows NIC 计数会被静默丢弃"
            );
        }
    }

    /// 采集侧产出的 fact 必须能落到注册表，或在 ignore 表里明确登记。
    /// 这条测试是 §7.5「覆盖完整性」的可执行版本：新增 fact 忘了加注册表会在这里失败。
    #[test]
    fn every_emitted_fact_is_registered_or_explicitly_ignored() {
        use super::MetricProvider;
        use crate::telemetry::metrics::spec::find_metric_spec;

        let ignored = super::super::ASSET_ONLY_FACTS;

        let registered =
            |kind: &str, key: &str| find_metric_spec(kind, key).is_some() || ignored.contains(&key);

        let host = super::collect_host_runtime_facts(&[]);
        let host_keys = host
            .facts
            .iter()
            .map(|fact| fact.key.as_str())
            .chain(host.labeled_facts.iter().map(|fact| fact.key.as_str()));
        for key in host_keys {
            assert!(
                registered("host_metrics", key),
                "host fact `{key}` is neither registered nor ignored"
            );
        }

        let pid = std::process::id().to_string();
        let process_entry = MetricsTargetViewEntry {
            candidate_id: "proc:metrics".to_string(),
            collection_kind: "process_metrics".to_string(),
            target_ref: "host-1:pid".to_string(),
            resource_ref: "host-1:pid".to_string(),
            execution_hints: vec![StringKeyValue::new("process.pid", pid.clone())],
        };
        let container_entry = MetricsTargetViewEntry {
            candidate_id: "ctr:metrics".to_string(),
            collection_kind: "container_metrics".to_string(),
            target_ref: "container-1".to_string(),
            resource_ref: "container-1".to_string(),
            execution_hints: vec![
                StringKeyValue::new("container.runtime", "docker"),
                StringKeyValue::new("pid", pid),
            ],
        };

        for (kind, outcome) in [
            (
                "process_metrics",
                super::ProcessMetricsProvider.collect(vec![&process_entry]),
            ),
            (
                "container_metrics",
                super::ContainerMetricsProvider.collect(vec![&container_entry]),
            ),
        ] {
            for target in &outcome.sample_targets {
                let keys = target
                    .runtime_facts
                    .iter()
                    .map(|fact| fact.key.as_str())
                    .chain(target.labeled_facts.iter().map(|fact| fact.key.as_str()));
                for key in keys {
                    assert!(
                        registered(kind, key),
                        "{kind} fact `{key}` is neither registered nor ignored"
                    );
                }
            }
        }
    }

    /// Windows 真机端到端：provider → sys_proc 快照 → 当前进程的 process_* facts。
    /// 不注入 mock，直接证明 #78 的 provider 链路在 Windows 上实际产出数据。
    #[cfg(windows)]
    #[test]
    fn windows_process_provider_collects_current_process_end_to_end() {
        use super::MetricProvider;

        let pid = std::process::id();
        let target = MetricsTargetViewEntry {
            candidate_id: format!("proc:{pid}:process_metrics"),
            collection_kind: "process_metrics".to_string(),
            target_ref: format!("host-1:pid:{pid}:process"),
            resource_ref: format!("host-1:pid:{pid}"),
            execution_hints: vec![StringKeyValue::new("process.pid", pid.to_string())],
        };
        let outcome = super::ProcessMetricsProvider.collect(vec![&target]);

        assert_eq!(outcome.collection_kind, "process_metrics");
        assert_eq!(
            outcome.status, "succeeded",
            "last_error={:?}",
            outcome.last_error
        );
        assert_eq!(outcome.attempted_targets, 1);
        assert_eq!(outcome.succeeded_targets, 1);
        assert_eq!(outcome.failed_targets, 0);
        assert_eq!(outcome.sample_targets.len(), 1);

        let sample = &outcome.sample_targets[0];
        assert_eq!(
            sample.status, "succeeded",
            "last_error={:?}",
            sample.last_error
        );
        let fact = |key: &str| {
            sample
                .runtime_facts
                .iter()
                .find(|fact| fact.key == key)
                .map(|fact| fact.value.as_str())
        };
        assert_eq!(fact("process.pid"), Some(pid.to_string().as_str()));
        assert!(
            fact("process.memory.rss_bytes")
                .and_then(|value| value.parse::<u64>().ok())
                .is_some_and(|rss| rss > 0),
            "current process RSS should be positive"
        );
        assert!(fact("process.cpu.seconds").is_some());
        // sysinfo 在 Windows 不提供真实进程状态（恒 Run），本实现必须明确报 unknown，
        // 不能把每个进程都伪造成 running。
        assert_eq!(fact("process.state"), Some("unknown"));
        let comm = fact("process.executable.name").expect("executable name");
        let current = std::env::current_exe().expect("current exe");
        let expected_name = current.file_name().expect("exe filename").to_string_lossy();
        assert!(
            comm.to_ascii_lowercase()
                .ends_with(&expected_name.to_ascii_lowercase()),
            "comm={comm} current={}",
            current.display()
        );
        assert!(
            outcome
                .runtime_facts
                .iter()
                .any(|item| { item.key == "process.probe.mode" && item.value == "sysinfo" }),
            "probe mode should be sysinfo on Windows"
        );
    }

    /// 旧名已下线：事实与样本里都不允许再出现 `legacy.*` 或点分名字。
    #[test]
    fn no_legacy_facts_or_names_are_emitted() {
        use super::MetricProvider;

        let target = MetricsTargetViewEntry {
            candidate_id: "host-1:metrics".to_string(),
            collection_kind: "host_metrics".to_string(),
            target_ref: "host-1:host".to_string(),
            resource_ref: "host-1".to_string(),
            execution_hints: Vec::new(),
        };
        let outcome = super::HostMetricsProvider.collect(vec![&target]);

        let fact_keys: Vec<&str> = outcome
            .sample_targets
            .iter()
            .flat_map(|target| target.runtime_facts.iter().map(|fact| fact.key.as_str()))
            .chain(
                outcome
                    .sample_targets
                    .iter()
                    .flat_map(|target| target.labeled_facts.iter().map(|fact| fact.key.as_str())),
            )
            .collect();
        assert!(!fact_keys.is_empty());
        assert!(
            fact_keys.iter().all(|key| !key.starts_with("legacy.")),
            "legacy fact emitted: {fact_keys:?}"
        );

        let runtime = MetricsRuntimeSnapshot {
            generated_at: "2026-04-19T00:00:00Z".to_string(),
            total_targets: 1,
            host_targets: 1,
            process_targets: 0,
            container_targets: 0,
            outcomes: vec![outcome],
        };
        let samples = crate::telemetry::metrics::samples::build_samples_snapshot(&runtime);
        let names: Vec<&str> = samples
            .groups
            .iter()
            .flat_map(|group| group.samples.iter())
            .map(|sample| sample.name.as_str())
            .collect();
        // 负载均值只在 unix 产出（Windows 没有这个内核概念，sysinfo 恒 0），
        // 这条「老名字映射仍在」的断言也只在 unix 上有意义。
        #[cfg(unix)]
        assert!(names.contains(&"system_load_average_1m"));
        assert!(
            names.iter().all(|name| !name.contains('.')),
            "legacy name emitted: {names:?}"
        );
    }

    /// 主机级指标每批只挂到一个目标上：多个 host 目标不得复制出重复序列。
    #[test]
    fn host_facts_are_attached_to_the_first_target_only() {
        use super::MetricProvider;

        let target = |id: &str| MetricsTargetViewEntry {
            candidate_id: format!("{id}:metrics"),
            collection_kind: "host_metrics".to_string(),
            target_ref: format!("{id}:host"),
            resource_ref: id.to_string(),
            execution_hints: Vec::new(),
        };
        let (first, second) = (target("host-1"), target("host-2"));

        let outcome = super::HostMetricsProvider.collect(vec![&first, &second]);

        assert_eq!(outcome.sample_targets.len(), 2);
        assert!(!outcome.sample_targets[0].runtime_facts.is_empty());
        assert!(
            outcome.sample_targets[1].runtime_facts.is_empty()
                && outcome.sample_targets[1].labeled_facts.is_empty(),
            "second host target must not duplicate host-level facts"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn is_partition_is_false_for_unknown_devices() {
        assert!(!super::is_partition("definitely-not-a-block-device"));
    }

    #[test]
    fn disk_capacity_facts_derive_usage_from_total_and_available() {
        let mut facts = Vec::new();
        super::push_disk_capacity_facts(&mut facts, "data", 4096, 1024);
        let value = |key: &str| {
            facts
                .iter()
                .find(|fact| fact.key == key)
                .map(|fact| fact.value.as_str())
        };

        assert_eq!(value("host.disk.data.usage_ratio"), Some("0.75"));
        assert_eq!(value("host.disk.data.total_bytes"), Some("4096"));
        assert_eq!(value("host.disk.data.available_bytes"), Some("1024"));
    }

    #[test]
    fn linux_data_mounts_exclude_system_and_virtual_filesystems() {
        let is_data = super::is_linux_data_mount_point;

        assert!(is_data("/data", "ext4", 100));
        assert!(is_data("/home", "xfs", 100));
        // 恰好挂在运行时根目录上的盘是真实数据盘，保留。
        assert!(is_data("/var/lib/docker", "ext4", 100));

        assert!(!is_data("/", "ext4", 100));
        assert!(!is_data("/boot", "ext4", 100));
        assert!(!is_data("/boot/efi", "vfat", 100));
        assert!(!is_data("/run/media/u/disk", "ext4", 100));
        assert!(!is_data("/sys/fs/cgroup", "cgroup2", 100));
        assert!(!is_data("/proc", "proc", 100));
        assert!(!is_data("/data", "overlay", 100));
        assert!(!is_data("/data", "fuse.sshfs", 100));
        assert!(!is_data("/data", "nfs", 100));
        assert!(!is_data("/data", "ceph", 100));
        assert!(!is_data("/data", "tmpfs", 100));
        assert!(!is_data("/data", "ext4", 0));
        // 编排层内部卷（CSI globalmount / pod 卷）不是宿主机数据盘。
        assert!(!is_data(
            "/var/lib/kubelet/plugins/kubernetes.io/csi/rook-ceph.rbd.csi.ceph.com/\
             9ee13f3aa56d0a4ddd7718ebe2fb75f21a4271358f18bf6a28a2fb79bb7a4317/\
             globalmount/0001-0009-rook-ceph-0000000000000002",
            "ext4",
            100
        ));
        assert!(!is_data(
            "/var/lib/kubelet/pods/4f2a/volumes/kubernetes.io~csi/pvc-1/mount",
            "xfs",
            100
        ));
        assert!(!is_data(
            "/var/lib/containerd/io.containerd.snapshotter.v1.blockfile/snapshots/1/fs",
            "ext4",
            100
        ));
    }

    #[test]
    fn container_storage_roots_only_exclude_their_subpaths() {
        let inside = super::is_container_storage_mount_point;

        assert!(inside(
            "/var/lib/kubelet/plugins/kubernetes.io/csi/x/globalmount/vol"
        ));
        assert!(inside("/var/lib/docker/volumes/x/_data"));
        assert!(inside("/var/lib/rancher/k3s/agent/containerd/x"));
        assert!(inside("/var/snap/microk8s/common/var/lib/kubelet/x"));

        // 恰好是根目录本身：真的把一块盘挂在这里，不能误杀。
        assert!(!inside("/var/lib/kubelet"));
        assert!(!inside("/var/lib/docker"));
        // 前缀相近但不是一个目录，不能误杀。
        assert!(!inside("/var/lib/kubelet-backup"));
        assert!(!inside("/data"));
    }

    #[test]
    fn linux_filesystem_mount_filter_excludes_virtual_and_network_mounts() {
        let include = super::is_linux_filesystem_mount_point;

        assert!(include("/", "ext4", 100));
        assert!(include("/data", "xfs", 100));
        assert!(include("/var/lib/docker", "ext4", 100));
        assert!(include("/data", "zfs", 100));

        assert!(!include("/boot", "ext4", 100));
        assert!(!include("/boot/efi", "vfat", 100));
        assert!(!include("/run", "tmpfs", 100));
        assert!(!include("/run/media/u/disk", "ext4", 100));
        assert!(!include("/sys/fs/cgroup", "cgroup2", 100));
        assert!(!include("/proc", "proc", 100));
        assert!(!include("/dev/shm", "tmpfs", 100));
        assert!(!include("/data", "overlay", 100));
        assert!(!include("/data", "squashfs", 100));
        assert!(!include("/data", "fuse.sshfs", 100));
        assert!(!include("/data", "nfs4", 100));
        assert!(!include("/data", "ceph", 100));
        assert!(!include("/data", "lustre", 100));
        assert!(!include("/data", "virtiofs", 100));
        assert!(!include("/data", "ext4", 0));
        // kubelet CSI globalmount / pod 卷是内部路径，不是宿主机文件系统。
        assert!(!include(
            "/var/lib/kubelet/plugins/kubernetes.io/csi/rook-ceph.rbd.csi.ceph.com/\
             9ee13f3aa56d0a4ddd7718ebe2fb75f21a4271358f18bf6a28a2fb79bb7a4317/\
             globalmount/0001-0009-rook-ceph-0000000000000002",
            "ext4",
            100
        ));
        assert!(!include(
            "/var/lib/kubelet/pods/4f2a/volumes/kubernetes.io~csi/pvc-1/mount",
            "xfs",
            100
        ));
    }

    #[test]
    fn macos_filesystem_mount_filter_keeps_data_and_local_volumes() {
        let include = super::is_macos_filesystem_mount_point;

        assert!(include("/", "apfs", 100));
        assert!(include("/System/Volumes/Data", "apfs", 100));
        assert!(include("/Volumes/Backup", "apfs", 100));
        assert!(include("/Volumes/USB", "exfat", 100));
        assert!(include("/Volumes/Installer", "hfs", 100));

        assert!(!include("/System/Volumes/Preboot", "apfs", 100));
        assert!(!include("/System/Volumes/VM", "apfs", 100));
        assert!(!include("/Volumes/net", "smbfs", 100));
        assert!(!include("/Volumes/net", "nfs", 100));
        assert!(!include("/Volumes/net", "webdav", 100));
        assert!(!include("/Volumes/net", "afpfs", 100));
        assert!(!include("/private/var/vm", "apfs", 100));
        assert!(!include("/Volumes/Backup", "apfs", 0));
    }

    #[test]
    fn filesystem_facts_use_bytes_and_mountpoint_labels() {
        let facts = super::filesystem_facts("/var", "xfs", 4096, 1024);
        assert!(facts.len() >= 3);
        let value = |key: &str| {
            facts
                .iter()
                .find(|fact| fact.key == key)
                .map(|fact| fact.value.as_str())
        };

        assert_eq!(value("host.filesystem.usage_ratio"), Some("0.75"));
        assert_eq!(value("host.filesystem.total_bytes"), Some("4096"));
        assert_eq!(value("host.filesystem.available_bytes"), Some("1024"));
        for fact in &facts {
            assert!(
                fact.labels
                    .iter()
                    .any(|label| label.key == "mountpoint" && label.value == "/var")
            );
            assert!(
                fact.labels
                    .iter()
                    .any(|label| label.key == "fstype" && label.value == "xfs")
            );
        }
    }

    #[test]
    fn filesystem_dedupe_key_groups_bind_mounts_by_device() {
        assert_eq!(
            super::filesystem_dedupe_key("/dev/sda1", "/data"),
            super::filesystem_dedupe_key("/dev/sda1", "/mnt/data")
        );
        assert_ne!(
            super::filesystem_dedupe_key("", "/data"),
            super::filesystem_dedupe_key("", "/mnt/data")
        );
        assert_eq!(
            super::filesystem_dedupe_key("", "/data"),
            "mount:/data".to_string()
        );
    }

    #[test]
    fn process_state_characters_map_to_the_closed_set() {
        assert_eq!(super::process_state_label('R'), "running");
        assert_eq!(super::process_state_label('D'), "disk_sleep");
        assert_eq!(super::process_state_label('Z'), "zombie");
        assert_eq!(super::process_state_label('?'), "unknown");
    }

    #[test]
    fn memory_usage_ratio_is_derived_and_guards_zero_total() {
        assert_eq!(super::memory_usage_ratio(0, 0), None);
        assert_eq!(super::memory_usage_ratio(1000, 250), Some(0.75));
        // available 超出 total 时夹取，不产生负使用率。
        assert_eq!(super::memory_usage_ratio(1000, 4000), Some(0.0));
    }

    #[test]
    fn disk_capacity_facts_clamp_available_to_total() {
        let mut facts = Vec::new();
        super::push_disk_capacity_facts(&mut facts, "system", 100, 400);
        let value = |key: &str| {
            facts
                .iter()
                .find(|fact| fact.key == key)
                .map(|fact| fact.value.as_str())
        };
        assert_eq!(value("host.disk.system.available_bytes"), Some("100"));
        assert_eq!(value("host.disk.system.usage_ratio"), Some("0"));
    }

    #[test]
    fn diskstats_parser_maps_fields_and_skips_virtual_devices() {
        let text = "   8       0 sda 100 0 2000 30 50 0 1000 20 0 40 60 0 0 0 0\n\
                   8       1 sda1 10 0 100 3 5 0 50 2 0 4 6 0 0 0 0\n\
                   7       0 loop0 1 0 8 0 0 0 0 0 0 0 0 0 0 0 0\n";
        let stats = super::parse_diskstats(text);
        assert_eq!(stats.len(), 2, "loop devices are skipped");
        let sda = &stats[0];
        assert_eq!(sda.device, "sda");
        assert_eq!(sda.reads, 100);
        assert_eq!(sda.read_bytes, 2000 * 512);
        assert_eq!(sda.writes, 50);
        assert_eq!(sda.written_bytes, 1000 * 512);
        assert!((sda.io_seconds - 0.04).abs() < 1e-9);
        assert_eq!(stats[1].device, "sda1");
    }

    /// BUG-02 回归：`system_disk_io_time_seconds_total` 取第 13 列 `io_ticks`（ms）÷ 1000，
    /// 不是第 14 列 weighted `time_in_queue`；内核 4.19 起的 17 列（带 discard 尾列）也要能解析。
    #[test]
    fn diskstats_parser_uses_io_ticks_not_weighted_time() {
        let text = " 252       0 vda 10 0 200 15 20 0 400 25 0 40 60 0 0 0 0\n";
        let stats = super::parse_diskstats(text);
        assert_eq!(stats.len(), 1);
        let vda = &stats[0];
        assert_eq!(vda.device, "vda");
        assert_eq!(vda.read_bytes, 200 * 512);
        assert_eq!(vda.written_bytes, 400 * 512);
        assert!(
            (vda.io_seconds - 0.040).abs() < 1e-9,
            "io_ticks=40ms → 0.040s；取成 weighted=60ms 就会变成 0.060；got {}",
            vda.io_seconds
        );
    }

    #[test]
    fn diskstats_parser_ignores_short_lines() {
        assert!(super::parse_diskstats("8 0 sda 1 2 3\n").is_empty());
    }

    #[test]
    fn filesystem_facts_skip_empty_fstype_label() {
        let facts = super::filesystem_facts("/data", "", 100, 50);
        assert!(
            facts
                .iter()
                .all(|fact| fact.labels.iter().all(|label| label.key != "fstype"))
        );
    }

    #[test]
    fn filesystem_facts_clamp_available_to_total() {
        let facts = super::filesystem_facts("/", "ext4", 100, 200);
        let value = |key: &str| {
            facts
                .iter()
                .find(|fact| fact.key == key)
                .map(|fact| fact.value.as_str())
        };

        assert_eq!(value("host.filesystem.usage_ratio"), Some("0"));
        assert_eq!(value("host.filesystem.available_bytes"), Some("100"));
    }
}

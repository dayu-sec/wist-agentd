//! 指标样本规范化：采集 fact + 注册表 → 样本 → VM JSON line。
//!
//! 规则（对应《指标数据规范》）：
//! - 指标名/单位/类型/常量 label 只来自注册表；采集侧只产 `fact_key`。
//! - 一条样本 = 一条时间序列的一个点；身份是 `(name, agent, instance, 实例 label)`。
//! - 指标通道只收数值；解析失败丢弃样本，不降级为字符串。
//! - 失败目标不上送样本。

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use wist_contracts::discovery::StringKeyValue;
use wist_contracts::work::UnitSensitivity;
// 规范名 / label 键的唯一来源：写侧与读侧（gateway / center）引用同一份常量。
use wist_metrics::names::{agent as agent_metric, label};
use wist_metrics::provider::target_status;
use wist_metrics::spec::collection_kind;
use wist_shared::time::now_ts_ms;

use super::runtime::{
    MetricsCollectionOutcome, MetricsCollectionTargetSample, MetricsRuntimeSnapshot,
};
use super::self_obs;
use super::spec::find_metric_spec;

static METRICS_BATCH_SEQ: AtomicU64 = AtomicU64::new(0);

/// 已经报过「注册表里没有这个 fact_key」的键。
///
/// 采集端与注册表分属两个 crate：采集侧新增一个 fact 而注册表忘了登记时，
/// `find_metric_spec` 会返回 `None`，样本被**静默丢弃** —— 2026-12-11 的
/// `host.net.interface_*` 就是这样丢了一个面的网络指标（记录正常、指标一条没有）。
/// 每个键只警告一次：这是配置/发版错位，不是运行时噪声，15s 一拍刷屏反而没人看。
static UNREGISTERED_FACT_KEYS: OnceLock<Mutex<std::collections::BTreeSet<String>>> =
    OnceLock::new();

/// 注册表里找不到 spec 时留一条痕迹（同一个键只报一次）。
fn warn_unregistered_fact(collection_kind: &str, fact_key: &str) {
    let seen = UNREGISTERED_FACT_KEYS.get_or_init(|| Mutex::new(std::collections::BTreeSet::new()));
    let mut seen = seen.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    if !seen.insert(fact_key.to_string()) {
        return;
    }
    log::warn!(
        "event=MetricsFactUnregistered kind={collection_kind} fact_key={fact_key} \
         detail=\"注册表里没有这个 fact：样本被丢弃（采集端与 wist-metrics 发版错位？）\""
    );
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ::jumo_derive::Jumo)]
#[serde(deny_unknown_fields)]
#[jumo(kind = "struct", domain = "Discovery", module = "Discovery.Collect")]
pub struct MetricsSamplesSnapshot {
    pub batch_seq: u64,
    pub collected_at: String,
    #[serde(default)]
    pub groups: Vec<MetricsSampleGroup>,
}

/// 指标采集域到来源/策略元数据的映射结果（`collection_kind -> origin`）。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SampleOrigin {
    pub family: String,
    pub unit: String,
    pub sensitivity: Option<UnitSensitivity>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, ::jumo_derive::Jumo)]
#[serde(deny_unknown_fields)]
#[jumo(kind = "struct", domain = "Discovery", module = "Discovery.Collect")]
pub struct MetricsSampleGroup {
    /// 稳定身份（主机资源 id / `host:proc:identity` / 容器资源 id）。
    ///
    /// 注意：它是**样本上的身份**，不是分组的唯一键 —— agent 自观测组与主机组共用
    /// 同一个 host id，所以两组的 `instance` 相同。
    pub instance: String,
    #[serde(default)]
    pub samples: Vec<MetricsSampleRecord>,
    /// 来源/策略元数据（D9/P6）：派活来的指标带上面/单元与有效敏感度；
    /// agent 自观测组 / 旧网关无此项。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub family: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub unit: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sensitivity: Option<UnitSensitivity>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ::jumo_derive::Jumo)]
#[serde(deny_unknown_fields)]
#[jumo(kind = "struct", domain = "Discovery", module = "Discovery.Collect")]
pub struct MetricsSampleRecord {
    pub name: String,
    pub value: Value,
    #[serde(rename = "type")]
    pub value_type: String,
    /// 注册表声明的常量 label（如 `disk_role`）。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub const_labels: Vec<StringKeyValue>,
    /// 来自采集事实的动态 label（如 `mountpoint` / `device` / `state`）。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub labels: Vec<StringKeyValue>,
    /// 样本自带时间戳（Unix 毫秒）；`None` = 使用批次采集时间。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp_ms: Option<i64>,
}

/// VM（VictoriaMetrics）`/api/v1/import` 的 JSON line 单条指标。
///
/// `values` 用 `Number` 而不是 `f64`：`gauge_i64` / `counter_i64` 必须保持 JSON
/// 整数（规范 §4.1），浮点化会丢掉类型信息，且超过 2^53 的计数器会丢精度。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VmMetricLine {
    pub metric: VmMetricLabels,
    pub values: Vec<serde_json::Number>,
    pub timestamps: Vec<i64>,
}

/// VM JSON line 的 `metric` 对象：`__name__` 为指标名，其余为 label。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VmMetricLabels {
    #[serde(rename = "__name__")]
    pub name: String,
    pub agent: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub instance: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disk_role: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mountpoint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fstype: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
    /// 磁盘介质类型（`system_filesystem_info`）：`ssd` / `hdd` / `unknown`。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disk_kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    /// Kafka 消费组（`kafka_consumergroup_lag` / `.state`）：业务标识，只做 label。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    /// Kafka topic（`kafka_consumergroup_lag`）：定位积压落在哪条流上。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub topic: Option<String>,
    /// Doris BE（`doris_be_*`）：`ip:heartbeat_port`，一台 FE 管多台 BE。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub be: Option<String>,
    /// 等待事件大类（`pg_wait_sessions`）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wait_type: Option<String>,
    /// IO 操作类型（`pg_io_bytes_total`）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub op: Option<String>,
    /// 发起 IO 的进程类型（`pg_io_bytes_total`）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backend: Option<String>,
    /// 表名（`pg_dead_tuples` 的 TopN）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub table: Option<String>,
    /// 复制槽名（`pg_replication_slot_retained_bytes`）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub slot: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
    /// 主机身份（`system_host_info`）：主机名 / 主 IP / 系统 / 架构 / 内核。
    /// 只在这条 info 序列上出现；其余指标不写（`Option` + `skip_serializing_if` 保证不落空键）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub os: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kernel: Option<String>,
    /// 选择类 label（`app` / `env` / `cluster` …）：由配置下发，不参与身份。
    #[serde(flatten)]
    pub selection: BTreeMap<String, String>,
}

/// 一条指标帧：VM JSON line + 该组携带的来源/策略元数据（写进 DataFrame 信封）。
#[derive(Debug, Clone, PartialEq)]
pub struct VmMetricFrame {
    pub line: VmMetricLine,
    pub family: String,
    pub unit: String,
    pub sensitivity: Option<UnitSensitivity>,
}

/// 把样本快照拍平成 VM JSON lines（一 sample 一行），并把选择类 label 贴到每条序列上。
pub fn build_vm_metric_lines_with(
    snapshot: &MetricsSamplesSnapshot,
    agent_id: &str,
    selection: &BTreeMap<String, String>,
) -> Vec<VmMetricLine> {
    build_vm_metric_frames_with(snapshot, agent_id, selection)
        .into_iter()
        .map(|frame| frame.line)
        .collect()
}

/// 与 [`build_vm_metric_lines_with`] 相同，但同时带上每组的来源/策略元数据。
pub fn build_vm_metric_frames_with(
    snapshot: &MetricsSamplesSnapshot,
    agent_id: &str,
    selection: &BTreeMap<String, String>,
) -> Vec<VmMetricFrame> {
    // 贴标前先把选择层过一遍键闭集。`selection` 是 `#[serde(flatten)]` 的 map：
    // 键一旦与身份 label（`agent` / `instance` / `__name__`）重名，序列里就会同时出现
    // 两个同名键 —— JSON 允许、语义上是后者赢，等于一条配置就能**改写身份**。
    // 正常路径上键闭集早已挡住它；这里是纵深防御（缓存文件可被手工改、网关也可能有 bug）。
    let selection = sanitize_selection(selection);
    let batch_timestamp_ms = timestamp_ms(&snapshot.collected_at).unwrap_or_else(now_ts_ms);
    let mut lines = Vec::new();
    for group in &snapshot.groups {
        for sample in &group.samples {
            if !is_numeric_sample(&sample.value_type) {
                continue;
            }
            let Some(value) = wire_number(&sample.value, &sample.value_type) else {
                continue;
            };
            let mut sample_selection = selection.clone();
            for label in &sample.labels {
                if known_vm_label_key(&label.key)
                    || label.key == "__name__"
                    || label.key == "agent"
                    || label.key == "instance"
                {
                    continue;
                }
                sample_selection.insert(label.key.clone(), label.value.clone());
            }
            let line = VmMetricLine {
                metric: VmMetricLabels {
                    name: sample.name.clone(),
                    agent: agent_id.to_string(),
                    instance: group.instance.clone(),
                    disk_role: label_value(&sample.const_labels, label::DISK_ROLE)
                        .map(str::to_string),
                    mountpoint: label_value(&sample.labels, label::MOUNTPOINT).map(str::to_string),
                    fstype: label_value(&sample.labels, label::FSTYPE).map(str::to_string),
                    device: label_value(&sample.labels, label::DEVICE).map(str::to_string),
                    disk_kind: label_value(&sample.labels, label::DISK_KIND).map(str::to_string),
                    cpu: label_value(&sample.labels, label::CPU).map(str::to_string),
                    mode: label_value(&sample.labels, label::MODE).map(str::to_string),
                    state: label_value(&sample.labels, label::STATE).map(str::to_string),
                    group: label_value(&sample.labels, label::GROUP).map(str::to_string),
                    topic: label_value(&sample.labels, label::TOPIC).map(str::to_string),
                    be: label_value(&sample.labels, label::BE).map(str::to_string),
                    wait_type: label_value(&sample.labels, label::WAIT_TYPE).map(str::to_string),
                    op: label_value(&sample.labels, label::OP).map(str::to_string),
                    backend: label_value(&sample.labels, label::BACKEND).map(str::to_string),
                    table: label_value(&sample.labels, label::TABLE).map(str::to_string),
                    slot: label_value(&sample.labels, label::SLOT).map(str::to_string),
                    target_kind: label_value(&sample.labels, label::TARGET_KIND)
                        .map(str::to_string),
                    outcome: label_value(&sample.labels, label::OUTCOME).map(str::to_string),
                    host_name: label_value(&sample.labels, label::HOST_NAME).map(str::to_string),
                    host_ip: label_value(&sample.labels, label::HOST_IP).map(str::to_string),
                    os: label_value(&sample.labels, label::OS).map(str::to_string),
                    arch: label_value(&sample.labels, label::ARCH).map(str::to_string),
                    kernel: label_value(&sample.labels, label::KERNEL).map(str::to_string),
                    selection: sample_selection,
                },
                values: vec![value],
                timestamps: vec![sample.timestamp_ms.unwrap_or(batch_timestamp_ms)],
            };
            lines.push(VmMetricFrame {
                line: sanitize_vm_metric_line(line),
                family: group.family.clone(),
                unit: group.unit.clone(),
                sensitivity: group.sensitivity.clone(),
            });
        }
    }
    lines
}

/// 已在 `VmMetricLabels` 中有固定字段的 label 键（它们从 `sample.labels` 映射到结构体字段，
/// 不应再重复塞进 flatten 的 selection map）。
fn known_vm_label_key(key: &str) -> bool {
    matches!(
        key,
        "disk_role"
            | "mountpoint"
            | "fstype"
            | "device"
            | "disk_kind"
            | "cpu"
            | "mode"
            | "state"
            | "group"
            | "topic"
            | "be"
            | "wait_type"
            | "op"
            | "backend"
            | "table"
            | "slot"
            | "target_kind"
            | "outcome"
            | "host_name"
            | "host_ip"
            | "os"
            | "arch"
            | "kernel"
    )
}

/// 采集侧密钥禁采（D9/P6）：对指标字符串 label 执行硬编码规则。
fn sanitize_vm_metric_line(mut line: VmMetricLine) -> VmMetricLine {
    use crate::telemetry::secret_guard::redact_owned;
    let metric = &mut line.metric;
    metric.name = redact_owned(std::mem::take(&mut metric.name));
    metric.agent = redact_owned(std::mem::take(&mut metric.agent));
    metric.instance = redact_owned(std::mem::take(&mut metric.instance));
    for value in [
        &mut metric.disk_role,
        &mut metric.mountpoint,
        &mut metric.fstype,
        &mut metric.device,
        &mut metric.disk_kind,
        &mut metric.cpu,
        &mut metric.mode,
        &mut metric.state,
        &mut metric.group,
        &mut metric.topic,
        &mut metric.be,
        &mut metric.wait_type,
        &mut metric.op,
        &mut metric.backend,
        &mut metric.table,
        &mut metric.slot,
        &mut metric.target_kind,
        &mut metric.outcome,
        &mut metric.host_name,
        &mut metric.host_ip,
        &mut metric.os,
        &mut metric.arch,
        &mut metric.kernel,
    ] {
        if let Some(text) = value.take() {
            *value = Some(redact_owned(text));
        }
    }
    for value in metric.selection.values_mut() {
        *value = redact_owned(std::mem::take(value));
    }
    line
}

/// 过滤选择类 label：只保留键闭集内的，并把「与身份 label 重名」当作**安全事件**记一条。
fn sanitize_selection(selection: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    let mut kept = BTreeMap::new();
    for (key, value) in selection {
        // 身份 / 序列 label 优先判：闭合集以后扩容时也不会把
        // `host_ip` / `instance` 这类键放进去改写身份。
        if label::ALL_LABELS.contains(&key.as_str()) || key == "__name__" {
            log::warn!(
                "event=MetricsSelectionLabelRejected key={key} reason=identity_collision \
                 detail=\"选择类 label 不得覆盖身份 / 序列 label，已丢弃\""
            );
            continue;
        }
        if wist_api::metrics_labels::rules::KEYS.contains(&key.as_str()) {
            kept.insert(key.clone(), value.clone());
            continue;
        }
        log::debug!("event=MetricsSelectionLabelRejected key={key} reason=not_in_closed_set");
    }
    kept
}

fn timestamp_ms(collected_at: &str) -> Option<i64> {
    let parsed = OffsetDateTime::parse(collected_at, &Rfc3339).ok()?;
    i64::try_from(parsed.unix_timestamp_nanos() / 1_000_000).ok()
}

fn is_numeric_sample(value_type: &str) -> bool {
    matches!(
        value_type,
        "gauge_i64" | "counter_i64" | "gauge_f64" | "counter_f64"
    )
}

/// 按注册表类型选择 JSON 表示：整数类保持整数，浮点类保持浮点。
fn wire_number(value: &Value, value_type: &str) -> Option<serde_json::Number> {
    match value_type {
        "gauge_i64" | "counter_i64" => value.as_i64().map(serde_json::Number::from),
        "gauge_f64" | "counter_f64" => value.as_f64().and_then(serde_json::Number::from_f64),
        _ => None,
    }
}

pub fn build_samples_snapshot(runtime: &MetricsRuntimeSnapshot) -> MetricsSamplesSnapshot {
    build_samples_snapshot_with_origins(runtime, |_| None)
}

/// 与 [`build_samples_snapshot`] 相同，但按采集域填入来源/策略元数据。
pub fn build_samples_snapshot_with_origins<F>(
    runtime: &MetricsRuntimeSnapshot,
    origin_for: F,
) -> MetricsSamplesSnapshot
where
    F: Fn(&str) -> Option<SampleOrigin>,
{
    let seq = METRICS_BATCH_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut groups = Vec::new();

    for outcome in &runtime.outcomes {
        build_outcome_groups(outcome, &mut groups, origin_for(&outcome.collection_kind));
    }
    groups.extend(super::file_metrics::snapshot_groups());
    if let Some(group) = build_agent_group(runtime) {
        groups.push(group);
    }

    MetricsSamplesSnapshot {
        batch_seq: seq,
        collected_at: runtime.generated_at.clone(),
        groups,
    }
}

/// agent 自有指标：采集记账 + 自观测。
///
/// 合成一组而不是两组：它们共享同一个 `instance`（与主机指标一致的 host resource id），
/// 分开写只会在 Gateway 上多一次合并。
///
/// 这些不是采集面产物（没有授权的单元归属），因此不带 `family` / `unit`，
/// 不参与「采集产物来源必填」校验（D8 豁免）。
fn build_agent_group(runtime: &MetricsRuntimeSnapshot) -> Option<MetricsSampleGroup> {
    let mut samples = build_collect_target_samples(runtime);
    samples.extend(build_self_observation_samples(&self_obs::snapshot()));
    (!samples.is_empty()).then(|| MetricsSampleGroup {
        instance: agent_instance(runtime),
        samples,
        ..Default::default()
    })
}

/// agent 自观测指标与主机指标共用 `instance`（host resource id）。
///
/// 之前这里是空串，导致 `agent_cpu_ratio` 无法与 `system_host_info` 关联出 `host_ip`。
/// 优先取本批主机目标的 `resource_ref`（与主机序列完全一致）；没有主机目标时回退到
/// 发现层同一个 [`default_host_id`](crate::discovery::host::default_host_id)，
/// 保证 agent 重启 / 目标缺失时取值仍稳定。
fn agent_instance(runtime: &MetricsRuntimeSnapshot) -> String {
    runtime
        .outcomes
        .iter()
        .filter(|outcome| outcome.collection_kind == "host_metrics")
        .flat_map(|outcome| outcome.sample_targets.iter())
        .map(|target| target.resource_ref.as_str())
        .find(|value| !value.is_empty())
        .map(str::to_string)
        .unwrap_or_else(crate::discovery::host::default_host_id)
}

/// 采集记账：每批按 `target_kind × outcome` 报目标数（`dropped` 必须**每轮**有账）。
fn build_collect_target_samples(runtime: &MetricsRuntimeSnapshot) -> Vec<MetricsSampleRecord> {
    let mut samples = Vec::new();
    for outcome in &runtime.outcomes {
        let Some(kind) = collection_kind::target_kind(&outcome.collection_kind) else {
            continue;
        };
        let mut push = |result: &str, count: usize| {
            samples.push(MetricsSampleRecord {
                timestamp_ms: None,
                name: agent_metric::COLLECT_TARGETS.to_string(),
                value: Value::Number(count.into()),
                value_type: "gauge_i64".to_string(),
                const_labels: Vec::new(),
                labels: vec![
                    StringKeyValue::new(label::TARGET_KIND, kind),
                    StringKeyValue::new(label::OUTCOME, result),
                ],
            });
        };
        // 部分成功（partial）计入 succeeded：outcome 只给了 succeeded/failed 两个计数。
        // 为 0 不发（没目标就没这条读数）。
        for (result, count) in [
            ("succeeded", outcome.succeeded_targets),
            ("failed", outcome.failed_targets),
        ] {
            if count > 0 {
                push(result, count);
            }
        }
        // `dropped` 是「此刻有没有丢」的状态量，不是累计计数器：**0 也要发**。
        // 跳过 0 会让「已恢复」在页面上停在最后一次非零值，直到 VM 的 lookback 过期
        // （现场：容器采样上限修好后，页面还挂着 150 个丢弃目标好几分钟）。
        push("dropped", outcome.dropped_targets);
    }
    samples
}

/// 自观测：拿不到的读数**不发**（`None`），不补 0；失败累计是真实计数器，0 也发。
fn build_self_observation_samples(obs: &self_obs::SelfObservation) -> Vec<MetricsSampleRecord> {
    let mut samples = Vec::new();
    let mut push = |name: &str, value: Value, value_type: &str| {
        samples.push(MetricsSampleRecord {
            timestamp_ms: None,
            name: name.to_string(),
            value,
            value_type: value_type.to_string(),
            const_labels: Vec::new(),
            labels: Vec::new(),
        });
    };

    if let Some(bytes) = obs.memory_bytes {
        push(
            agent_metric::MEMORY_BYTES,
            Value::Number(bytes.into()),
            "gauge_i64",
        );
    }
    if let Some(cores) = obs.cpu_cores {
        push(
            agent_metric::CPU_CORES,
            Value::Number(cores.into()),
            "gauge_i64",
        );
    }
    if let Some(ratio) = obs.cpu_ratio
        && let Some(number) = serde_json::Number::from_f64(ratio)
    {
        push(agent_metric::CPU_RATIO, Value::Number(number), "gauge_f64");
    }
    if let Some(seconds) = obs.admin_latency_seconds
        && let Some(number) = serde_json::Number::from_f64(seconds)
    {
        push(
            agent_metric::ADMIN_LATENCY_SECONDS,
            Value::Number(number),
            "gauge_f64",
        );
    }
    if let Some(version) = obs.discovery_policy_version {
        push(
            agent_metric::DISCOVERY_POLICY_VERSION,
            Value::Number(version.into()),
            "gauge_i64",
        );
    }
    push(
        agent_metric::UPLINK_METRICS_FAILED_TOTAL,
        Value::Number(obs.uplink_metrics_failed_total.into()),
        "counter_i64",
    );
    // 下面三条是「丢了多少」：与「断了几次」分开计，0 也要发（与上面的失败计数同语义）。
    push(
        agent_metric::UPLINK_DROPPED_SAMPLES_TOTAL,
        Value::Number(obs.uplink_dropped_samples_total.into()),
        "counter_i64",
    );
    push(
        agent_metric::FLOW_UPLINK_DROPPED_RECORDS_TOTAL,
        Value::Number(obs.flow_uplink_dropped_records_total.into()),
        "counter_i64",
    );
    push(
        agent_metric::FLOW_KERNEL_DROPPED_PACKETS_TOTAL,
        Value::Number(obs.flow_kernel_dropped_packets_total.into()),
        "counter_i64",
    );
    // 采集 / 送达 / 重发：三份账分开记，否则「丢了多少」没有分母。
    push(
        agent_metric::FLOW_RECORDS_COLLECTED_TOTAL,
        Value::Number(obs.flow_records_collected_total.into()),
        "counter_i64",
    );
    push(
        agent_metric::FLOW_RECORDS_SENT_TOTAL,
        Value::Number(obs.flow_records_sent_total.into()),
        "counter_i64",
    );
    push(
        agent_metric::FLOW_UPLINK_RETRIED_RECORDS_TOTAL,
        Value::Number(obs.flow_uplink_retried_records_total.into()),
        "counter_i64",
    );
    // 丢因拆分：三者之和等于 `agent_flow_uplink_dropped_records_total`。
    push(
        agent_metric::FLOW_OVERFLOW_DROPPED_RECORDS_TOTAL,
        Value::Number(obs.flow_overflow_dropped_records_total.into()),
        "counter_i64",
    );
    push(
        agent_metric::FLOW_EXPIRED_DROPPED_RECORDS_TOTAL,
        Value::Number(obs.flow_expired_dropped_records_total.into()),
        "counter_i64",
    );
    push(
        agent_metric::FLOW_UNRETRYABLE_DROPPED_RECORDS_TOTAL,
        Value::Number(obs.flow_unretryable_dropped_records_total.into()),
        "counter_i64",
    );
    // 待发队列：状态量。**0 也发**，否则排空后页面会停在最后一次非零值
    // 直到 VM 的 lookback 过期（与 `agent_collect_targets` 的 `dropped` 同一个坑）。
    push(
        agent_metric::FLOW_PENDING_RECORDS,
        Value::Number(obs.flow_pending_records.into()),
        "gauge_i64",
    );
    push(
        agent_metric::FLOW_PENDING_BYTES,
        Value::Number(obs.flow_pending_bytes.into()),
        "gauge_i64",
    );
    push(
        agent_metric::FLOW_PENDING_OLDEST_AGE_SECONDS,
        Value::Number(obs.flow_pending_oldest_age_seconds.into()),
        "gauge_i64",
    );

    samples
}

fn build_outcome_groups(
    outcome: &MetricsCollectionOutcome,
    groups: &mut Vec<MetricsSampleGroup>,
    origin: Option<SampleOrigin>,
) {
    for target in &outcome.sample_targets {
        // 失败目标没有可信读数：不上送，也不补 0。
        if target.status == target_status::FAILED {
            continue;
        }
        let mut samples = Vec::new();

        for fact in &target.runtime_facts {
            push_metric_sample(
                &mut samples,
                &outcome.collection_kind,
                &fact.key,
                &fact.value,
                &[],
            );
        }
        for fact in &target.labeled_facts {
            push_metric_sample(
                &mut samples,
                &outcome.collection_kind,
                &fact.key,
                &fact.value,
                &fact.labels,
            );
        }

        if !samples.is_empty() {
            let origin = origin.clone().unwrap_or_default();
            groups.push(MetricsSampleGroup {
                instance: stable_instance(&outcome.collection_kind, target),
                samples,
                family: origin.family,
                unit: origin.unit,
                sensitivity: origin.sensitivity,
            });
        }
    }
}

/// 稳定身份：进程用 `host:proc:<identity>`，主机/容器用资源 id。
///
/// PID 会被回收，因此不作为身份；`process.identity` 缺失时退回资源 id
/// （此时身份里可能含 PID，属于降级路径，调用方应保证发现层给出 identity）。
fn stable_instance(collection_kind: &str, target: &MetricsCollectionTargetSample) -> String {
    if collection_kind != "process_metrics" {
        return target.resource_ref.clone();
    }
    let host = target
        .resource_ref
        .split(':')
        .next()
        .unwrap_or(&target.resource_ref);
    let identity = label_value(&target.execution_hints, "process.identity")
        .unwrap_or(target.resource_ref.as_str());
    format!("{host}:proc:{identity}")
}

fn push_metric_sample(
    samples: &mut Vec<MetricsSampleRecord>,
    collection_kind: &str,
    fact_key: &str,
    raw_value: &str,
    fact_labels: &[StringKeyValue],
) {
    let Some(spec) = find_metric_spec(collection_kind, fact_key) else {
        // "只进资产"的 fact 故意没有指标：静默丢弃。
        // 只有**名单外**的未登记 fact 才告警——否则每台机器都会报一条假告警，
        // 真正的发版错位会被噪声淹没。
        if !super::is_asset_only_fact(fact_key) {
            warn_unregistered_fact(collection_kind, fact_key);
        }
        return;
    };

    // 枚举类 fact：取值进 `state` label，样本值恒为 1（一热）。
    // 其它声明的维度（如 `kafka_consumergroup_state` 的 `group`）必须一起带上 ——
    // 丢掉它会让所有组的状态叠成一条序列。
    //
    // 例外：**数值事实自带 `state` label**（如 `pg.connections.client` 按会话状态拆的
    // 连接数）。这种事实的 value 是计数，不是状态名；不能走一热分支，否则每个状态
    // 都变成 1，计数全丢。
    //
    // 判据同时看 label 与取值：只看 label 会把 `kafka_consumergroup_state` 这类
    // 「值才是状态、label 里恰好也带着 state」的事实误判成普通数值。
    let numeric_with_state_label = fact_labels.iter().any(|label| label.key == "state")
        && raw_value.trim().parse::<f64>().is_ok();
    if spec.dynamic_labels.contains(&"state") && !numeric_with_state_label {
        let mut labels: Vec<StringKeyValue> = spec
            .dynamic_labels
            .iter()
            .filter(|key| **key != "state")
            .filter_map(|key| {
                label_value(fact_labels, key).map(|value| StringKeyValue::new(*key, value))
            })
            .collect();
        labels.push(StringKeyValue::new("state", normalize_state(raw_value)));
        samples.push(MetricsSampleRecord {
            timestamp_ms: None,
            name: spec.name.to_string(),
            value: Value::Number(1.into()),
            value_type: spec.value_type.to_string(),
            const_labels: spec
                .const_labels
                .iter()
                .map(|(key, value)| StringKeyValue::new(*key, *value))
                .collect(),
            labels,
        });
        return;
    }

    let Some(value) = sample_value(spec.value_type, raw_value) else {
        return;
    };
    let labels = spec
        .dynamic_labels
        .iter()
        .filter_map(|key| {
            label_value(fact_labels, key).map(|value| StringKeyValue::new(*key, value))
        })
        .collect();

    samples.push(MetricsSampleRecord {
        timestamp_ms: None,
        name: spec.name.to_string(),
        value,
        value_type: spec.value_type.to_string(),
        const_labels: spec
            .const_labels
            .iter()
            .map(|(key, value)| StringKeyValue::new(*key, *value))
            .collect(),
        labels,
    });
}

/// `state` 取值必须落在闭集内；未识别的值一律折成 `unknown`，不得新增取值。
fn normalize_state(raw: &str) -> &str {
    match raw {
        "running" | "sleeping" | "disk_sleep" | "stopped" | "zombie" | "dead" | "idle"
        | "stable" | "rebalancing" | "empty" | "unknown" => raw,
        _ => "unknown",
    }
}

fn label_value<'a>(labels: &'a [StringKeyValue], key: &str) -> Option<&'a str> {
    labels
        .iter()
        .find(|label| label.key == key)
        .map(|label| label.value.as_str())
}

/// 只接受可表示的数值：`NaN` / `±Inf` / 解析失败一律丢弃。
fn sample_value(value_type: &str, raw: &str) -> Option<Value> {
    match value_type {
        "gauge_i64" | "counter_i64" => raw.parse::<i64>().ok().map(|v| Value::Number(v.into())),
        "gauge_f64" | "counter_f64" => raw
            .parse::<f64>()
            .ok()
            .filter(|v| v.is_finite())
            .and_then(|v| serde_json::Number::from_f64(v).map(Value::Number)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use wist_contracts::discovery::StringKeyValue;
    // 与生产代码引用同一份常量（闭合断言就是在验它们）。
    use wist_metrics::names::{agent as agent_metric, label};
    use wist_metrics::provider::outcome_status;

    use super::{
        MetricsSampleGroup, MetricsSampleRecord, MetricsSamplesSnapshot, SampleOrigin,
        build_samples_snapshot, build_vm_metric_frames_with, build_vm_metric_lines_with,
        push_metric_sample,
    };
    use crate::telemetry::metrics::runtime::{
        MetricsCollectionOutcome, MetricsCollectionTargetSample, MetricsLabeledFact,
        MetricsRuntimeSnapshot,
    };

    fn target(status: &str, resource_ref: &str) -> MetricsCollectionTargetSample {
        MetricsCollectionTargetSample {
            candidate_id: format!("{resource_ref}:candidate"),
            target_ref: format!("{resource_ref}:target"),
            status: status.to_string(),
            last_error: None,
            resource_ref: resource_ref.to_string(),
            execution_hints: vec![StringKeyValue::new(
                "process.identity",
                "linux_proc_start:7",
            )],
            runtime_facts: Vec::new(),
            labeled_facts: Vec::new(),
        }
    }

    fn group_of<'a>(
        snapshot: &'a MetricsSamplesSnapshot,
        instance: &str,
    ) -> &'a MetricsSampleGroup {
        snapshot
            .groups
            .iter()
            .find(|group| group.instance == instance)
            .unwrap_or_else(|| panic!("missing group {instance}"))
    }

    /// 按样本名定位分组。
    ///
    /// `instance` 已不能当组的唯一键：agent 自观测组与主机组现在共用同一个 host id。
    fn group_with_sample<'a>(
        snapshot: &'a MetricsSamplesSnapshot,
        name: &str,
    ) -> &'a MetricsSampleGroup {
        snapshot
            .groups
            .iter()
            .find(|group| group.samples.iter().any(|sample| sample.name == name))
            .unwrap_or_else(|| panic!("missing group with sample {name}"))
    }

    fn snapshot(kind: &str, targets: Vec<MetricsCollectionTargetSample>) -> MetricsRuntimeSnapshot {
        MetricsRuntimeSnapshot {
            generated_at: "2026-04-19T00:00:00Z".to_string(),
            total_targets: targets.len(),
            host_targets: 0,
            process_targets: 0,
            container_targets: 0,
            outcomes: vec![MetricsCollectionOutcome {
                collection_kind: kind.to_string(),
                status: "succeeded".to_string(),
                attempted_targets: targets.len(),
                succeeded_targets: targets.len(),
                failed_targets: 0,
                dropped_targets: 0,
                last_error: None,
                runtime_facts: Vec::new(),
                labeled_facts: Vec::new(),
                sample_targets: targets,
            }],
        }
    }

    /// 两个流面的 fact 都必须变成样本（一条注册表漏登记 = 一整个面无指标）。
    /// 与 `runtime::tests::flow_plane_fact_keys_are_registered` 成对：那条钉死键已注册，
    /// 这条钉死「注册了就会真的变成序列」，免得只改注册表、采集侧却拼错名字。
    #[test]
    fn flow_plane_facts_become_per_device_samples() {
        for (fact_key, name) in [
            (
                "host.net.internet_receive_bytes",
                "system_network_internet_receive_bytes_total",
            ),
            (
                "host.net.interface_receive_bytes",
                "system_network_interface_receive_bytes_total",
            ),
            (
                "host.net.interface_transmit_bytes",
                "system_network_interface_transmit_bytes_total",
            ),
        ] {
            let mut samples = Vec::new();
            push_metric_sample(
                &mut samples,
                "host_metrics",
                fact_key,
                "4096",
                &[StringKeyValue::new("device", "wt0")],
            );
            assert_eq!(samples.len(), 1, "{fact_key} 应当产出一条样本");
            assert_eq!(samples[0].name, name);
            assert_eq!(samples[0].value_type, "counter_i64");
            assert_eq!(
                samples[0].labels,
                vec![StringKeyValue::new("device", "wt0")],
                "`device` 维度不能丢（丢了会把多张卡塌成一条）"
            );
        }
    }

    #[test]
    fn nic_counter_facts_become_per_device_samples() {
        for (fact_key, name) in [
            (
                "host.net.nic.receive_bytes",
                "system_network_nic_receive_bytes_total",
            ),
            (
                "host.net.nic.transmit_bytes",
                "system_network_nic_transmit_bytes_total",
            ),
            (
                "host.net.nic.receive_packets",
                "system_network_nic_receive_packets_total",
            ),
            (
                "host.net.nic.transmit_packets",
                "system_network_nic_transmit_packets_total",
            ),
            (
                "host.net.nic.receive_errors",
                "system_network_nic_receive_errors_total",
            ),
            (
                "host.net.nic.transmit_errors",
                "system_network_nic_transmit_errors_total",
            ),
            (
                "host.net.nic.receive_discards",
                "system_network_nic_receive_discards_total",
            ),
            (
                "host.net.nic.transmit_discards",
                "system_network_nic_transmit_discards_total",
            ),
        ] {
            let mut samples = Vec::new();
            push_metric_sample(
                &mut samples,
                "host_metrics",
                fact_key,
                "4096",
                &[StringKeyValue::new(
                    "device",
                    "4ed09975-1a2b-3c4d-aabb-ccddeeff0102",
                )],
            );
            assert_eq!(samples.len(), 1, "{fact_key} 应当产出一条样本");
            assert_eq!(samples[0].name, name);
            assert_eq!(samples[0].value_type, "counter_i64");
            assert_eq!(
                samples[0].labels,
                vec![StringKeyValue::new(
                    "device",
                    "4ed09975-1a2b-3c4d-aabb-ccddeeff0102"
                )],
                "`device` 维度不能丢"
            );
        }
    }

    /// 注册表里没有的 fact：**不产样本**，而且不能 panic（重复调用还要能正常去重）。
    #[test]
    fn an_unregistered_fact_produces_no_sample() {
        let mut samples = Vec::new();
        for _ in 0..2 {
            push_metric_sample(
                &mut samples,
                "host_metrics",
                "host.net.not_a_registered_metric",
                "1",
                &[],
            );
        }
        assert!(
            samples.is_empty(),
            "未注册的 fact 不得静默变成一条名字不明的序列"
        );
    }

    #[test]
    fn host_facts_become_snake_case_samples() {
        let mut sample_target = target("succeeded", "host-1");
        sample_target.runtime_facts = vec![
            StringKeyValue::new("host.loadavg.1m", "0.5"),
            StringKeyValue::new("host.memory.total_bytes", "17179869184"),
        ];

        let snapshot = build_samples_snapshot(&snapshot("host_metrics", vec![sample_target]));

        let group = group_with_sample(&snapshot, "system_load_average_1m");
        assert_eq!(group.instance, "host-1");
        let names: Vec<&str> = group
            .samples
            .iter()
            .map(|sample| sample.name.as_str())
            .collect();
        assert!(names.contains(&"system_load_average_1m"));
        assert!(names.contains(&"system_memory_total_bytes"));
    }

    #[test]
    fn failed_targets_do_not_emit_host_samples() {
        let mut sample_target = target("failed", "host-1");
        sample_target.runtime_facts = vec![StringKeyValue::new("host.loadavg.1m", "0.5")];
        let snapshot = build_samples_snapshot(&snapshot("host_metrics", vec![sample_target]));
        // 失败目标不产出主机样本；agent 自观测组仍会在（它描述 agent 自身，不属于该目标）。
        assert!(
            snapshot
                .groups
                .iter()
                .flat_map(|group| group.samples.iter())
                .all(|sample| !sample.name.starts_with("system_")),
            "failed targets must not produce host samples"
        );
    }

    #[test]
    fn invalid_numbers_are_dropped_not_stringified() {
        let mut sample_target = target("succeeded", "host-1");
        sample_target.runtime_facts = vec![
            StringKeyValue::new("host.loadavg.1m", "not-a-number"),
            StringKeyValue::new("host.uptime.seconds", "12.5"),
        ];
        let snapshot = build_samples_snapshot(&snapshot("host_metrics", vec![sample_target]));
        let samples = &group_with_sample(&snapshot, "system_uptime_seconds").samples;
        assert_eq!(samples.len(), 1);
        assert_eq!(samples[0].name, "system_uptime_seconds");
        assert!(samples[0].value.is_number());
    }

    #[test]
    fn const_labels_and_dynamic_labels_follow_the_registry() {
        let mut sample_target = target("succeeded", "host-1");
        sample_target.labeled_facts = vec![MetricsLabeledFact {
            key: "host.filesystem.available_bytes".to_string(),
            value: "1024".to_string(),
            labels: vec![
                StringKeyValue::new("mountpoint", "/data"),
                StringKeyValue::new("fstype", "xfs"),
                StringKeyValue::new("unexpected", "x"),
            ],
        }];
        let snapshot = build_samples_snapshot(&snapshot("host_metrics", vec![sample_target]));
        let group = group_with_sample(&snapshot, "system_filesystem_available_bytes");
        let sample = group
            .samples
            .iter()
            .find(|sample| sample.name == "system_filesystem_available_bytes")
            .expect("filesystem sample");
        assert_eq!(sample.name, "system_filesystem_available_bytes");
        assert_eq!(sample.labels.len(), 2, "unknown label must be dropped");
        assert!(sample.const_labels.is_empty());

        let lines = build_vm_metric_lines_with(&snapshot, "agent-1", &BTreeMap::new());
        let line = lines
            .iter()
            .find(|line| line.metric.name == "system_filesystem_available_bytes")
            .expect("filesystem line");
        assert_eq!(line.metric.mountpoint.as_deref(), Some("/data"));
        assert_eq!(line.metric.fstype.as_deref(), Some("xfs"));
        assert_eq!(line.timestamps[0], 1_776_556_800_000);
    }

    #[test]
    fn a_numeric_fact_with_a_state_label_keeps_its_value() {
        let mut sample_target = target("succeeded", "postgres:1");
        sample_target.labeled_facts = vec![MetricsLabeledFact {
            key: "pg.connections.client".to_string(),
            value: "7".to_string(),
            labels: vec![StringKeyValue::new("state", "active")],
        }];
        let snapshot = build_samples_snapshot(&snapshot("pg_metrics", vec![sample_target]));
        let samples = &group_with_sample(&snapshot, "pg_connections_client").samples;

        assert_eq!(samples.len(), 1);
        assert_eq!(samples[0].value.as_i64(), Some(7), "计数不能被一热成 1");
        assert!(
            samples[0]
                .labels
                .iter()
                .any(|label| label.key == "state" && label.value == "active")
        );
    }

    #[test]
    fn state_facts_become_one_hot_samples() {
        let mut sample_target = target("succeeded", "host-1:pid:42");
        sample_target.runtime_facts = vec![StringKeyValue::new("process.state", "running")];
        let snapshot = build_samples_snapshot(&snapshot("process_metrics", vec![sample_target]));
        let sample = &group_of(&snapshot, "host-1:proc:linux_proc_start:7").samples[0];
        assert_eq!(sample.name, "process_state");
        assert_eq!(sample.value.as_i64(), Some(1));
        assert_eq!(sample.labels[0].key, "state");
        assert_eq!(sample.labels[0].value, "running");
    }

    #[test]
    fn unknown_state_values_collapse_to_unknown() {
        let mut sample_target = target("succeeded", "host-1:pid:42");
        sample_target.runtime_facts = vec![StringKeyValue::new("process.state", "weird")];
        let snapshot = build_samples_snapshot(&snapshot("process_metrics", vec![sample_target]));
        assert_eq!(
            group_of(&snapshot, "host-1:proc:linux_proc_start:7").samples[0].labels[0].value,
            "unknown"
        );
    }

    #[test]
    fn process_instance_is_stable_identity_not_pid() {
        let sample_target = target("succeeded", "host-1:pid:42");
        let mut sample_target = sample_target;
        sample_target.runtime_facts = vec![StringKeyValue::new("process.cpu.seconds", "12.5")];
        let snapshot = build_samples_snapshot(&snapshot("process_metrics", vec![sample_target]));
        assert_eq!(
            group_of(&snapshot, "host-1:proc:linux_proc_start:7").instance,
            "host-1:proc:linux_proc_start:7"
        );
    }

    #[test]
    fn host_instance_is_the_host_resource_id() {
        let target = target("succeeded", "host-1");
        assert_eq!(super::stable_instance("host_metrics", &target), "host-1");
    }

    #[test]
    fn process_instance_without_identity_falls_back_to_resource_ref() {
        // 降级路径：发现层没给 process.identity 时，只能用资源 id（含 PID）。
        let mut target = target("succeeded", "host-1:pid:42");
        target.execution_hints.clear();
        assert_eq!(
            super::stable_instance("process_metrics", &target),
            "host-1:proc:host-1:pid:42"
        );
    }

    #[test]
    fn container_instance_falls_back_to_resource_ref() {
        // 已知缺口：发现层的容器 hint 里没有 container id，
        // 规范要求的 `<host>:ctr:<id>` 暂时拿不到，先退化为资源 id。
        let target = target("succeeded", "container-1");
        assert_eq!(
            super::stable_instance("container_metrics", &target),
            "container-1"
        );
    }

    #[test]
    fn vm_timestamps_follow_collected_at_not_send_time() {
        let snapshot = MetricsSamplesSnapshot {
            batch_seq: 0,
            collected_at: "2026-04-19T00:00:00Z".to_string(),
            groups: vec![MetricsSampleGroup {
                instance: "host-1".to_string(),
                samples: vec![MetricsSampleRecord {
                    timestamp_ms: None,
                    name: "system_uptime_seconds".to_string(),
                    value: serde_json::json!(42.0),
                    value_type: "gauge_f64".to_string(),
                    const_labels: Vec::new(),
                    labels: Vec::new(),
                }],
                ..Default::default()
            }],
        };
        let lines = build_vm_metric_lines_with(&snapshot, "agent-1", &BTreeMap::new());
        assert_eq!(lines[0].timestamps, vec![1_776_556_800_000]);
    }

    /// BUG-05 回归：样本时间就是 `collected_at` 的精确毫秒，**不**按整分/桶边界对齐或平移。
    #[test]
    fn vm_timestamps_keep_arbitrary_collection_instants_without_bucket_rounding() {
        let snapshot = MetricsSamplesSnapshot {
            batch_seq: 0,
            collected_at: "2026-04-19T00:00:07.123Z".to_string(),
            groups: vec![MetricsSampleGroup {
                instance: "host-1".to_string(),
                samples: vec![MetricsSampleRecord {
                    timestamp_ms: None,
                    name: "system_uptime_seconds".to_string(),
                    value: serde_json::json!(42.0),
                    value_type: "gauge_f64".to_string(),
                    const_labels: Vec::new(),
                    labels: Vec::new(),
                }],
                ..Default::default()
            }],
        };
        let lines = build_vm_metric_lines_with(&snapshot, "agent-1", &BTreeMap::new());
        assert_eq!(
            lines[0].timestamps,
            vec![1_776_556_807_123],
            "样本时间应为采集完成时刻（带毫秒），不得对齐到整分或窗口边界"
        );
    }

    #[test]
    fn collect_targets_are_reported_per_kind_and_outcome() {
        let runtime = MetricsRuntimeSnapshot {
            generated_at: "2026-04-19T00:00:00Z".to_string(),
            total_targets: 10,
            host_targets: 0,
            process_targets: 10,
            container_targets: 0,
            outcomes: vec![MetricsCollectionOutcome {
                collection_kind: "process_metrics".to_string(),
                status: "partial".to_string(),
                attempted_targets: 10,
                succeeded_targets: 5,
                failed_targets: 2,
                dropped_targets: 3,
                last_error: None,
                runtime_facts: Vec::new(),
                labeled_facts: Vec::new(),
                sample_targets: Vec::new(),
            }],
        };
        let snapshot = build_samples_snapshot(&runtime);

        // agent 自观测与记账组不再用空 instance 做标记，按样本名定位。
        let group = snapshot
            .groups
            .iter()
            .find(|group| {
                group
                    .samples
                    .iter()
                    .any(|sample| sample.name == "agent_collect_targets")
            })
            .expect("agent group");
        let value = |outcome: &str| {
            group
                .samples
                .iter()
                .find(|sample| {
                    sample.name == "agent_collect_targets"
                        && sample
                            .labels
                            .iter()
                            .any(|label| label.key == "outcome" && label.value == outcome)
                })
                .and_then(|sample| sample.value.as_i64())
        };
        assert_eq!(value("succeeded"), Some(5));
        assert_eq!(value("failed"), Some(2));
        assert_eq!(
            value("dropped"),
            Some(3),
            "dropped targets must be accounted"
        );

        // dropped 是状态量：恢复到 0 时也必须上报，否则页面会停在最后一次非零值
        // 直到 VM 的 lookback 过期（现场：容器采样修好后还挂着 150 个丢弃目标）。
        let healthy = MetricsRuntimeSnapshot {
            outcomes: vec![MetricsCollectionOutcome {
                collection_kind: "container_metrics".to_string(),
                status: "succeeded".to_string(),
                attempted_targets: 153,
                succeeded_targets: 153,
                failed_targets: 0,
                dropped_targets: 0,
                last_error: None,
                runtime_facts: Vec::new(),
                labeled_facts: Vec::new(),
                sample_targets: Vec::new(),
            }],
            ..runtime.clone()
        };
        let healthy_snapshot = build_samples_snapshot(&healthy);
        let dropped_zero = healthy_snapshot
            .groups
            .iter()
            .flat_map(|group| group.samples.iter())
            .find(|sample| {
                sample.name == "agent_collect_targets"
                    && sample
                        .labels
                        .iter()
                        .any(|label| label.key == "outcome" && label.value == "dropped")
            })
            .expect("dropped 为 0 时也必须发这条读数");
        assert_eq!(dropped_zero.value.as_i64(), Some(0));

        let lines = build_vm_metric_lines_with(&snapshot, "agent-1", &BTreeMap::new());
        let line = lines
            .iter()
            .find(|line| line.metric.name == "agent_collect_targets")
            .expect("collect-targets line");
        assert_eq!(line.metric.name, "agent_collect_targets");
        assert_eq!(line.metric.target_kind.as_deref(), Some("process"));
        // 没有主机目标时回退到本机 host id（与发现层同值），且绝不能为空。
        assert_eq!(
            line.metric.instance,
            crate::discovery::host::default_host_id(),
            "agent 指标必须带 instance 才能关联主机身份"
        );
        let json = serde_json::to_value(line).expect("serialize");
        assert_eq!(
            json["metric"]["instance"].as_str(),
            Some(line.metric.instance.as_str())
        );
    }

    #[test]
    fn collect_targets_include_external_metric_domains() {
        let outcome = |kind: &str, status: &str| MetricsCollectionOutcome {
            collection_kind: kind.to_string(),
            status: status.to_string(),
            attempted_targets: 1,
            succeeded_targets: usize::from(status == outcome_status::SUCCEEDED),
            failed_targets: usize::from(status == outcome_status::FAILED),
            dropped_targets: 0,
            last_error: None,
            runtime_facts: Vec::new(),
            labeled_facts: Vec::new(),
            sample_targets: Vec::new(),
        };
        let runtime = MetricsRuntimeSnapshot {
            generated_at: "2026-12-19T00:00:00Z".to_string(),
            total_targets: 2,
            host_targets: 0,
            process_targets: 0,
            container_targets: 0,
            outcomes: vec![
                outcome("kafka_broker_metrics", outcome_status::SUCCEEDED),
                outcome("pg_metrics", outcome_status::FAILED),
            ],
        };
        let snapshot = build_samples_snapshot(&runtime);
        let mut pairs: Vec<(String, String)> = Vec::new();
        for sample in snapshot
            .groups
            .iter()
            .flat_map(|group| group.samples.iter())
            .filter(|sample| sample.name == "agent_collect_targets")
        {
            let label = |key: &str| {
                sample
                    .labels
                    .iter()
                    .find(|label| label.key == key)
                    .map(|label| label.value.clone())
                    .unwrap_or_default()
            };
            pairs.push((label("target_kind"), label("outcome")));
        }
        assert!(
            pairs.contains(&("kafka".to_string(), "succeeded".to_string())),
            "Kafka 域必须进采集记账：{pairs:?}"
        );
        assert!(
            pairs.contains(&("pg".to_string(), "failed".to_string())),
            "PostgreSQL 域必须进采集记账：{pairs:?}"
        );
    }

    #[test]
    fn vm_line_json_has_no_null_labels() {
        let mut sample_target = target("succeeded", "host-1");
        sample_target.runtime_facts = vec![StringKeyValue::new("host.loadavg.1m", "0.25")];
        let snapshot = build_samples_snapshot(&snapshot("host_metrics", vec![sample_target]));
        let lines = build_vm_metric_lines_with(&snapshot, "agent-1", &BTreeMap::new());
        let line = lines
            .iter()
            .find(|line| line.metric.name == "system_load_average_1m")
            .expect("load line");
        let json = serde_json::to_value(line).expect("serialize line");

        assert_eq!(
            json["metric"],
            serde_json::json!({
                "__name__": "system_load_average_1m",
                "agent": "agent-1",
                "instance": "host-1",
            })
        );
        assert!(json.get("unit").is_none());
    }

    /// 写侧闭合：产出的每个 `agent_*` 名字都必须在 `names::agent::ALL_SELF_METRICS` 里。
    ///
    /// 这是「写侧偷偷加一个只有它自己知道的名字」的唯一防线 —— 那种名字不会被 gateway /
    /// center 的任何查询认领，最后只是一堆没人读的序列（`agent_collect_targets` 就漏过一次）。
    #[test]
    fn every_self_metric_name_is_in_the_shared_closed_set() {
        let mut sample_target = target("succeeded", "host-1");
        sample_target.runtime_facts = vec![StringKeyValue::new("host.loadavg.1m", "0.25")];
        let snapshot = build_samples_snapshot(&snapshot("host_metrics", vec![sample_target]));

        let self_metrics: Vec<&str> = snapshot
            .groups
            .iter()
            .flat_map(|group| group.samples.iter())
            .map(|sample| sample.name.as_str())
            .filter(|name| name.starts_with("agent_"))
            .collect();

        // 至少要看到采集记账与上送失败计数这两条（它们每批都会产出）。
        assert!(!self_metrics.is_empty(), "没有产出任何自观测指标");
        for name in self_metrics {
            assert!(
                agent_metric::ALL_SELF_METRICS.contains(&name),
                "{name} 不在 names::agent::ALL_SELF_METRICS 里（写侧又加了没登记的名字）"
            );
        }
    }

    /// 序列 label 闭合：VM 行 `metric` 对象里的键（除 `__name__` 与选择类键）必须在
    /// `names::label::ALL_LABELS` 里。数据面（WPL/OML）也要对照这张表 ——
    /// 少一个字段就意味着那个维度在线上静默丢失（`mountpoint` 踩过）。
    #[test]
    fn every_serialized_label_key_is_in_the_shared_closed_set() {
        let mut sample_target = target("succeeded", "host-1");
        sample_target.labeled_facts = vec![MetricsLabeledFact {
            key: "host.filesystem.available_bytes".to_string(),
            value: "1024".to_string(),
            labels: vec![
                StringKeyValue::new(label::MOUNTPOINT, "/data"),
                StringKeyValue::new(label::FSTYPE, "xfs"),
            ],
        }];
        let snapshot = build_samples_snapshot(&snapshot("host_metrics", vec![sample_target]));
        let selection = BTreeMap::from([("env".to_string(), "prod".to_string())]);
        let lines = build_vm_metric_lines_with(&snapshot, "agent-1", &selection);

        let mut checked = 0;
        for line in &lines {
            let json = serde_json::to_value(line).expect("serialize line");
            let metric = json["metric"].as_object().expect("metric object");
            for key in metric.keys() {
                if key == "__name__" || selection.contains_key(key.as_str()) {
                    continue;
                }
                assert!(
                    label::ALL_LABELS.contains(&key.as_str()),
                    "{key} 不在 names::label::ALL_LABELS 里（新增了未登记的 label）"
                );
                checked += 1;
            }
        }
        assert!(checked > 0, "没有校验到任何 label（夹具没带上 label？）");
    }

    /// 序列 label 不能**少**：`METRIC_SPECS` 声明的每个 `const_labels` / `dynamic_labels` 键，
    /// 都必须真的出现在序列化后的 VM 行里，且取到夹具给的值。
    ///
    /// 上一条闭合断言只管「不许多」；这条管「不许少」—— 少一个键，那个维度就永远到不了读侧，
    /// 而两侧单测都不会红。它盯的是 `build_vm_metric_lines_with` 里那张手写映射表：
    /// 以后 spec 加一个维度而这个函数没跟着接，这里先变红（`mountpoint` 就是那么丢的，
    /// 只是那一半丢在数据面）。
    #[test]
    fn every_declared_series_label_reaches_the_serialized_line() {
        let mut checked = 0;
        for spec in wist_metrics::spec::METRIC_SPECS {
            if spec.const_labels.is_empty() && spec.dynamic_labels.is_empty() {
                continue;
            }
            // `state` 是枚举类：取值来自事实本身（走 `normalize_state`），夹具要给合法取值。
            let enum_state = spec.dynamic_labels.contains(&"state");
            let mut sample_target = target("succeeded", "res-1");
            sample_target.labeled_facts = vec![MetricsLabeledFact {
                key: spec.fact_key.to_string(),
                value: if enum_state { "running" } else { "1" }.to_string(),
                labels: spec
                    .dynamic_labels
                    .iter()
                    .map(|key| StringKeyValue::new(*key, "fed"))
                    .collect(),
            }];

            let snapshot =
                build_samples_snapshot(&snapshot(spec.collection_kind, vec![sample_target]));
            let lines = build_vm_metric_lines_with(&snapshot, "agent-1", &BTreeMap::new());
            let line = lines
                .iter()
                .find(|line| line.metric.name == spec.name)
                .unwrap_or_else(|| panic!("{} 没有产出 VM 行", spec.name));
            let metric = serde_json::to_value(line).expect("serialize line")["metric"].clone();

            for (key, expected) in spec.const_labels {
                assert_eq!(
                    metric[*key].as_str(),
                    Some(*expected),
                    "{} 丢了常量 label {key}",
                    spec.name
                );
                checked += 1;
            }
            for key in spec.dynamic_labels {
                let expected = if *key == "state" { "running" } else { "fed" };
                assert_eq!(
                    metric[*key].as_str(),
                    Some(expected),
                    "{} 丢了动态 label {key}（写侧没搬），或取值被改写",
                    spec.name
                );
                checked += 1;
            }
        }
        assert!(
            checked > 0,
            "没有任何 spec 声明 label（spec 表或夹具变了？）"
        );
    }

    #[test]
    fn selection_labels_are_plain_labels_on_every_line() {
        let mut sample_target = target("succeeded", "host-1");
        sample_target.runtime_facts = vec![StringKeyValue::new("host.loadavg.1m", "0.25")];
        let snapshot = build_samples_snapshot(&snapshot("host_metrics", vec![sample_target]));
        let selection = BTreeMap::from([
            ("app".to_string(), "kafka".to_string()),
            ("env".to_string(), "prod".to_string()),
            ("cluster".to_string(), "kafka-prod".to_string()),
        ]);

        let lines = build_vm_metric_lines_with(&snapshot, "agent-1", &selection);
        let json = serde_json::to_value(&lines[0]).expect("serialize line");

        assert_eq!(json["metric"]["app"], "kafka");
        assert_eq!(json["metric"]["env"], "prod");
        assert_eq!(json["metric"]["cluster"], "kafka-prod");
        // 选择类 label 不是身份的一部分：`instance` 仍是目标身份。
        assert_eq!(json["metric"]["instance"], "host-1");
    }

    #[test]
    fn selection_labels_never_clobber_identity_labels() {
        // `selection` 是 `#[serde(flatten)]` 的 map：键一旦与身份 label 重名，
        // 序列里会出现**两个同名键**（JSON 允许、语义上却是最后一个赢），
        // 于是 `agent` / `instance` 会被一条配置意外改写 —— 那是身份串台。
        // 正常情况下文本层被键闭集挡住了，这里验的是「即使塞进来也不会赢」。
        let mut sample_target = target("succeeded", "host-1");
        sample_target.runtime_facts = vec![StringKeyValue::new("host.loadavg.1m", "0.25")];
        let snapshot = build_samples_snapshot(&snapshot("host_metrics", vec![sample_target]));
        let selection = BTreeMap::from([
            ("env".to_string(), "prod".to_string()),
            // 不该出现（键闭集里没有它们），但别让它们悄悄生效。
            ("agent".to_string(), "spoofed".to_string()),
            ("instance".to_string(), "spoofed".to_string()),
        ]);

        let lines = build_vm_metric_lines_with(&snapshot, "agent-1", &selection);
        let json = serde_json::to_value(&lines[0]).expect("serialize line");
        assert_eq!(json["metric"]["env"], "prod");
        // 身份仍是参数给的，不是 selection 里那条。
        assert_eq!(json["metric"]["agent"], "agent-1");
        assert_eq!(json["metric"]["instance"], "host-1");
    }

    #[test]
    fn unknown_selection_keys_are_dropped_before_the_wire() {
        // 规范 §12.2：样本 label 键 ⊆ 闭集，未登记键必须被丢弃。
        // 这条防线在 agent 侧也要有：缓存文件是本地可写的。
        let mut sample_target = target("succeeded", "host-1");
        sample_target.runtime_facts = vec![StringKeyValue::new("host.loadavg.1m", "0.25")];
        let snapshot = build_samples_snapshot(&snapshot("host_metrics", vec![sample_target]));
        let selection = BTreeMap::from([
            ("env".to_string(), "prod".to_string()),
            ("service".to_string(), "kafka".to_string()),
        ]);

        let lines = build_vm_metric_lines_with(&snapshot, "agent-1", &selection);
        let json = serde_json::to_value(&lines[0]).expect("serialize line");
        assert_eq!(json["metric"]["env"], "prod");
        assert!(
            json["metric"].get("service").is_none(),
            "未登记的键不能出现在样本 label 上：{json}"
        );
    }

    #[test]
    fn integer_metrics_keep_integer_json_numbers() {
        // 规范 §4.1：`gauge_i64` / `counter_i64` 的线上表示是 JSON 整数，浮点会丢类型与精度。
        let mut sample_target = target("succeeded", "host-1");
        sample_target.runtime_facts = vec![
            StringKeyValue::new("host.memory.total_bytes", "1073741824"),
            StringKeyValue::new("host.memory.usage_ratio", "0.5"),
        ];
        let snapshot = build_samples_snapshot(&snapshot("host_metrics", vec![sample_target]));
        let lines = build_vm_metric_lines_with(&snapshot, "agent-1", &BTreeMap::new());

        let integer = lines
            .iter()
            .find(|line| line.metric.name == "system_memory_total_bytes")
            .expect("integer metric line");
        let json = serde_json::to_value(integer).expect("serialize integer line");
        assert!(
            json["values"][0].is_i64(),
            "gauge_i64 must stay a JSON integer: {json}"
        );

        let float = lines
            .iter()
            .find(|line| line.metric.name == "system_memory_usage_ratio")
            .expect("float metric line");
        let json = serde_json::to_value(float).expect("serialize float line");
        assert!(
            json["values"][0].is_f64(),
            "gauge_f64 must stay a JSON float: {json}"
        );
    }

    /// 真实 `snapshot()` 产出的内存 / 核数必须能变成自观测序列（防「函数有值、组装时丢字段」）。
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    #[test]
    fn real_snapshot_feeds_memory_and_cpu_cores_into_samples() {
        let samples = super::build_self_observation_samples(&super::self_obs::snapshot());
        let names: Vec<&str> = samples.iter().map(|sample| sample.name.as_str()).collect();
        assert!(
            names.contains(&"agent_memory_bytes"),
            "缺少 agent_memory_bytes：{names:?}"
        );
        assert!(
            names.contains(&"agent_cpu_cores"),
            "缺少 agent_cpu_cores：{names:?}"
        );
    }

    #[test]
    fn self_observation_samples_skip_unknown_readings() {
        let obs = super::self_obs::SelfObservation {
            cpu_ratio: Some(0.5),
            cpu_cores: Some(8),
            memory_bytes: Some(1024),
            // 管理面还没成功交互过：不发这个序列，而不是补 0。
            admin_latency_seconds: None,
            discovery_policy_version: Some(7),
            uplink_metrics_failed_total: 3,
            uplink_dropped_samples_total: 5,
            flow_uplink_dropped_records_total: 7,
            flow_kernel_dropped_packets_total: 11,
            flow_records_collected_total: 21,
            flow_records_sent_total: 13,
            flow_uplink_retried_records_total: 2,
            flow_overflow_dropped_records_total: 1,
            flow_expired_dropped_records_total: 2,
            flow_unretryable_dropped_records_total: 4,
            flow_pending_records: 6,
            flow_pending_bytes: 2048,
            flow_pending_oldest_age_seconds: 42,
        };

        let samples = super::build_self_observation_samples(&obs);
        let names: Vec<&str> = samples.iter().map(|sample| sample.name.as_str()).collect();

        assert_eq!(
            names,
            vec![
                "agent_memory_bytes",
                "agent_cpu_cores",
                "agent_cpu_ratio",
                "agent_discovery_policy_version",
                "agent_uplink_metrics_failed_total",
                "agent_uplink_dropped_samples_total",
                "agent_flow_uplink_dropped_records_total",
                "agent_flow_kernel_dropped_packets_total",
                "agent_flow_records_collected_total",
                "agent_flow_records_sent_total",
                "agent_flow_uplink_retried_records_total",
                "agent_flow_overflow_dropped_records_total",
                "agent_flow_expired_dropped_records_total",
                "agent_flow_unretryable_dropped_records_total",
                "agent_flow_pending_records",
                "agent_flow_pending_bytes",
                "agent_flow_pending_oldest_age_seconds",
            ]
        );
        let uplink = samples
            .iter()
            .find(|sample| sample.name == "agent_uplink_metrics_failed_total")
            .expect("uplink counter");
        assert_eq!(uplink.value_type, "counter_i64");
        assert_eq!(uplink.value.as_i64(), Some(3));

        // 「丢了多少」三条也要在，且值与输入一致。
        for (name, expected) in [
            ("agent_uplink_dropped_samples_total", 5),
            ("agent_flow_uplink_dropped_records_total", 7),
            ("agent_flow_kernel_dropped_packets_total", 11),
            ("agent_flow_records_collected_total", 21),
            ("agent_flow_records_sent_total", 13),
            ("agent_flow_uplink_retried_records_total", 2),
            ("agent_flow_overflow_dropped_records_total", 1),
            ("agent_flow_expired_dropped_records_total", 2),
            ("agent_flow_unretryable_dropped_records_total", 4),
        ] {
            let sample = samples
                .iter()
                .find(|sample| sample.name == name)
                .unwrap_or_else(|| panic!("missing {name}"));
            assert_eq!(sample.value_type, "counter_i64");
            assert_eq!(sample.value.as_i64(), Some(expected), "{name}");
        }

        // 待发队列是状态量：类型必须是 gauge，否则 `rate()` 会把它当成计数器。
        for (name, expected) in [
            ("agent_flow_pending_records", 6),
            ("agent_flow_pending_bytes", 2048),
            ("agent_flow_pending_oldest_age_seconds", 42),
        ] {
            let sample = samples
                .iter()
                .find(|sample| sample.name == name)
                .unwrap_or_else(|| panic!("missing {name}"));
            assert_eq!(sample.value_type, "gauge_i64", "{name}");
            assert_eq!(sample.value.as_i64(), Some(expected), "{name}");
        }
    }

    /// 「丢了多少」是真实计数器：0 也要发（与中断轮次同语义）。
    ///
    /// 待发队列的 gauge 同理：排空后必须发 0，否则页面会停在最后一次非零值。
    #[test]
    fn dropped_counters_are_emitted_even_when_zero() {
        let obs = super::self_obs::SelfObservation::default();
        let samples = super::build_self_observation_samples(&obs);
        for name in [
            "agent_uplink_dropped_samples_total",
            "agent_flow_uplink_dropped_records_total",
            "agent_flow_kernel_dropped_packets_total",
            "agent_flow_records_collected_total",
            "agent_flow_records_sent_total",
            "agent_flow_uplink_retried_records_total",
            "agent_flow_overflow_dropped_records_total",
            "agent_flow_expired_dropped_records_total",
            "agent_flow_unretryable_dropped_records_total",
        ] {
            let sample = samples
                .iter()
                .find(|sample| sample.name == name)
                .unwrap_or_else(|| panic!("missing {name}"));
            assert_eq!(sample.value_type, "counter_i64", "{name}");
            assert_eq!(sample.value.as_i64(), Some(0), "{name}");
        }
        // 待发队列是状态量：类型必须是 gauge，且 0 也要发。
        for name in [
            "agent_flow_pending_records",
            "agent_flow_pending_bytes",
            "agent_flow_pending_oldest_age_seconds",
        ] {
            let sample = samples
                .iter()
                .find(|sample| sample.name == name)
                .unwrap_or_else(|| panic!("missing {name}"));
            assert_eq!(sample.value_type, "gauge_i64", "{name}");
            assert_eq!(sample.value.as_i64(), Some(0), "{name}");
        }
    }

    #[test]
    fn agent_group_merges_accounting_and_self_observation() {
        let snapshot = build_samples_snapshot(&snapshot(
            "host_metrics",
            vec![target("succeeded", "host-1")],
        ));
        // 记账与自观测共享同一身份，合成一组；身份就是主机目标的 instance。
        let agent_groups: Vec<_> = snapshot
            .groups
            .iter()
            .filter(|group| {
                group
                    .samples
                    .iter()
                    .any(|sample| sample.name == "agent_collect_targets")
            })
            .collect();
        assert_eq!(agent_groups.len(), 1, "agent metrics must not split groups");
        assert_eq!(agent_groups[0].instance, "host-1");
        let sample_names: Vec<&str> = agent_groups[0]
            .samples
            .iter()
            .map(|sample| sample.name.as_str())
            .collect();
        assert!(sample_names.contains(&"agent_collect_targets"));
        assert!(sample_names.contains(&"agent_uplink_metrics_failed_total"));
        assert!(sample_names.contains(&"agent_uplink_dropped_samples_total"));
        assert!(sample_names.contains(&"agent_flow_uplink_dropped_records_total"));
        assert!(sample_names.contains(&"agent_flow_kernel_dropped_packets_total"));
    }

    /// `agent_*` 与主机序列必须落在同一个 `instance` 上，否则关联不出 `host_ip`。
    #[cfg(unix)]
    #[test]
    fn agent_metrics_share_the_host_instance() {
        // 先喂一条自观测 CPU 基线：`agent_cpu_ratio` 是相邻两次读数的差分，
        // 首读不出值。这样下面的断言能确定地拿到这条样本。
        let _ = crate::telemetry::metrics::self_obs::snapshot();
        std::thread::sleep(std::time::Duration::from_millis(150));

        let mut host = target("succeeded", "host-1");
        host.labeled_facts = vec![MetricsLabeledFact {
            key: "host.info".to_string(),
            value: "1".to_string(),
            labels: vec![StringKeyValue::new("host_ip", "10.0.0.5")],
        }];
        let snapshot = build_samples_snapshot(&snapshot("host_metrics", vec![host]));

        let host_group = snapshot
            .groups
            .iter()
            .find(|group| {
                group
                    .samples
                    .iter()
                    .any(|sample| sample.name == "system_host_info")
            })
            .expect("host group");
        let agent_group = snapshot
            .groups
            .iter()
            .find(|group| {
                group
                    .samples
                    .iter()
                    .any(|sample| sample.name == "agent_collect_targets")
            })
            .expect("agent group");

        assert_eq!(host_group.instance, "host-1");
        assert_eq!(
            agent_group.instance, host_group.instance,
            "agent 与主机必须共用 instance"
        );

        let lines = build_vm_metric_lines_with(&snapshot, "agent-1", &BTreeMap::new());
        let agent_line = lines
            .iter()
            .find(|line| line.metric.name == "agent_uplink_metrics_failed_total")
            .expect("agent line");
        assert_eq!(agent_line.metric.instance, "host-1");

        // 用户报的就是这一条：`agent_cpu_ratio` 必须带得上主机身份。
        let cpu_line = lines
            .iter()
            .find(|line| line.metric.name == "agent_cpu_ratio")
            .expect("agent_cpu_ratio line");
        assert_eq!(cpu_line.metric.instance, "host-1");
    }

    #[test]
    fn batch_seq_is_monotonic_across_snapshots() {
        let first = build_samples_snapshot(&snapshot("host_metrics", Vec::new()));
        let second = build_samples_snapshot(&snapshot("host_metrics", Vec::new()));
        assert!(
            second.batch_seq > first.batch_seq,
            "batch_seq must increase: {} -> {}",
            first.batch_seq,
            second.batch_seq
        );
    }

    #[test]
    fn vm_lines_skip_non_numeric_samples() {
        let snapshot = MetricsSamplesSnapshot {
            batch_seq: 1,
            collected_at: "2026-04-19T00:00:00Z".to_string(),
            groups: vec![MetricsSampleGroup {
                instance: "host-1".to_string(),
                samples: vec![MetricsSampleRecord {
                    timestamp_ms: None,
                    name: "process_state".to_string(),
                    value: serde_json::json!("running"),
                    value_type: "gauge_string".to_string(),
                    const_labels: Vec::new(),
                    labels: Vec::new(),
                }],
                ..Default::default()
            }],
        };
        assert!(build_vm_metric_lines_with(&snapshot, "agent-1", &BTreeMap::new()).is_empty());
    }

    /// Kafka 消费组：lag / state 必须带着 `group`（lag 还要 `topic`）落在线协议上。
    #[test]
    fn kafka_consumergroup_facts_keep_their_labels_on_the_wire() {
        let mut cluster = target("succeeded", "kafka:abc");
        cluster.labeled_facts = vec![
            MetricsLabeledFact {
                key: "kafka.consumergroup.lag".to_string(),
                value: "42".to_string(),
                labels: vec![
                    StringKeyValue::new("group", "orders"),
                    StringKeyValue::new("topic", "orders-events"),
                ],
            },
            MetricsLabeledFact {
                key: "kafka.consumergroup.state".to_string(),
                value: "rebalancing".to_string(),
                labels: vec![StringKeyValue::new("group", "orders")],
            },
        ];
        let snapshot = build_samples_snapshot(&snapshot("kafka_broker_metrics", vec![cluster]));
        let lines = build_vm_metric_lines_with(&snapshot, "agent-1", &BTreeMap::new());

        let lag = lines
            .iter()
            .find(|line| line.metric.name == "kafka_consumergroup_lag")
            .expect("lag line");
        assert_eq!(lag.metric.instance, "kafka:abc");
        assert_eq!(lag.metric.group.as_deref(), Some("orders"));
        assert_eq!(lag.metric.topic.as_deref(), Some("orders-events"));
        assert_eq!(lag.values, vec![serde_json::Number::from(42)]);

        let state = lines
            .iter()
            .find(|line| line.metric.name == "kafka_consumergroup_state")
            .expect("state line");
        assert_eq!(
            state.metric.state.as_deref(),
            Some("rebalancing"),
            "枚举 fact 的取值进 state label"
        );
        assert_eq!(
            state.metric.group.as_deref(),
            Some("orders"),
            "一热时不能把同级 label（group）丢掉"
        );
        assert_eq!(
            state.values,
            vec![serde_json::Number::from(1)],
            "一热：样本值恒 1"
        );
    }

    #[test]
    fn direct_file_metric_sample_keeps_name_value_timestamp_and_dynamic_labels() {
        let snapshot = MetricsSamplesSnapshot {
            batch_seq: 0,
            collected_at: "2026-04-19T00:00:00Z".to_string(),
            groups: vec![MetricsSampleGroup {
                instance: "host-1".to_string(),
                samples: vec![MetricsSampleRecord {
                    name: "wparse_send_to_sink".to_string(),
                    value: serde_json::json!(25),
                    value_type: "gauge_i64".to_string(),
                    const_labels: Vec::new(),
                    labels: vec![
                        StringKeyValue::new("sink_group", "demo"),
                        StringKeyValue::new("sink_name", "json-file"),
                        StringKeyValue::new("instance", "pid-123"),
                    ],
                    timestamp_ms: Some(1_700_000_000_123),
                }],
                family: "ApplicationMetrics".to_string(),
                unit: "file-metrics-wparse".to_string(),
                sensitivity: None,
            }],
        };
        let lines = build_vm_metric_lines_with(&snapshot, "agent-1", &BTreeMap::new());
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0].metric.name, "wparse_send_to_sink");
        assert_eq!(lines[0].values, vec![serde_json::Number::from(25)]);
        assert_eq!(lines[0].timestamps, vec![1_700_000_000_123]);
        assert_eq!(lines[0].metric.instance, "host-1");
        assert_eq!(
            lines[0]
                .metric
                .selection
                .get("sink_group")
                .map(String::as_str),
            Some("demo")
        );
        assert_eq!(
            lines[0]
                .metric
                .selection
                .get("sink_name")
                .map(String::as_str),
            Some("json-file")
        );
        assert!(
            !lines[0].metric.selection.contains_key("instance"),
            "记录 label 不得覆盖身份 instance"
        );
    }

    #[test]
    fn metric_frames_carry_origin_and_mask_secret_labels() {
        let sensitivity = wist_contracts::work::UnitSensitivity {
            impact_scope: "organization".to_string(),
            exploitability: "unusable".to_string(),
            policy_tier: "internal".to_string(),
            redaction_groups: vec!["secrets_basic".to_string()],
        };
        let snapshot = MetricsSamplesSnapshot {
            batch_seq: 0,
            collected_at: "2026-04-19T00:00:00Z".to_string(),
            groups: vec![MetricsSampleGroup {
                instance: "host-1".to_string(),
                samples: vec![MetricsSampleRecord {
                    timestamp_ms: None,
                    name: "system_filesystem_size_bytes".to_string(),
                    value: serde_json::json!(42),
                    value_type: "gauge_i64".to_string(),
                    const_labels: Vec::new(),
                    labels: vec![StringKeyValue::new(
                        label::MOUNTPOINT,
                        "sk-0123456789abcdefghijklmnop",
                    )],
                }],
                family: "HostMetrics".to_string(),
                unit: "linux-host-metrics".to_string(),
                sensitivity: Some(sensitivity.clone()),
            }],
        };
        let frames = build_vm_metric_frames_with(&snapshot, "agent-1", &BTreeMap::new());
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].family, "HostMetrics");
        assert_eq!(frames[0].unit, "linux-host-metrics");
        assert_eq!(frames[0].sensitivity, Some(sensitivity));
        assert_eq!(
            frames[0].line.metric.mountpoint.as_deref(),
            Some("[redacted:token.openai]")
        );

        // 按采集域填元数据：host_metrics → 对应面/单元/策略。
        let origin = SampleOrigin {
            family: "HostMetrics".to_string(),
            unit: "linux-host-metrics".to_string(),
            sensitivity: frames[0].sensitivity.clone(),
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
                sample_targets: vec![MetricsCollectionTargetSample {
                    candidate_id: "host-1".to_string(),
                    target_ref: "host-1:host".to_string(),
                    status: "succeeded".to_string(),
                    last_error: None,
                    resource_ref: "host-1".to_string(),
                    execution_hints: Vec::new(),
                    runtime_facts: vec![StringKeyValue::new("host.loadavg.1m", "0.5")],
                    labeled_facts: Vec::new(),
                }],
            }],
        };
        let built = super::build_samples_snapshot_with_origins(&runtime, |kind| {
            (kind == "host_metrics").then(|| origin.clone())
        });
        assert!(
            built
                .groups
                .iter()
                .any(|group| group.family == "HostMetrics" && group.unit == "linux-host-metrics")
        );
    }
}

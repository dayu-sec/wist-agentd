use std::fs;
use std::io::Read;
use std::net::TcpListener;
use std::thread;
use std::time::Duration;

use serde::Deserialize;
use wist_agentd::bootstrap;
use wist_agentd::config::agent_config::{AgentConfig, DiscoverySection};
use wist_agentd::control::work::AppliedWorkGrant;
use wist_agentd::daemon;
use wist_agentd::self_observability::{DiscoveryReadiness, RuntimeHealthSnapshot};
use wist_api::work::WorkGrant;
use wist_contracts::discovery::{
    CollectionCandidate, DiscoveredResource, DiscoveredTarget, DiscoveryCacheMeta,
};
use wist_contracts::telemetry_record::TelemetryRecord;
use wist_contracts::work::{StandingWork, WorkSpec, WorkSpecSource, WorkSpecUnit};
use wist_shared::fs::read_json;

use super::common::{
    TestLogCheckpointState, standalone_config, standalone_config_with_file_input,
    standalone_config_with_file_output, standalone_config_with_tcp_output, temp_dir, test_exec_bin,
};

/// 假数据服务的**读超时**：只是“对端再也不发就放弃”的防挂死上限，不是“预期这么久才有数据”。
///
/// 取 30s：这套用例有 50+ 个 daemon 并行跑，一轮 tick 被调度拖到几秒是常见的；
/// 读取正常时连接关闭（EOF）会先返回，不会等满这个值。曾经的 2s 在并行负载下会
/// 偶发先超时后数据，让“本轮发了什么”变成空。
const FAKE_SERVER_READ_TIMEOUT: Duration = Duration::from_secs(30);

fn bind_tcp_listener(addr: &str) -> Option<TcpListener> {
    match TcpListener::bind(addr) {
        Ok(listener) => Some(listener),
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => None,
        Err(err) => panic!("bind tcp listener: {err}"),
    }
}

/// 从长度前缀帧（`{len} {json} LOGRAW: <raw>`）中提取原始日志正文，供 TCP 输出断言使用。
/// 指标帧（` METRICS: `）与日志帧（` LOGRAW: `）共用同一连接、指标优先，这里只取日志正文。
fn raw_body_sections(payload: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = payload;
    while let Some(space) = rest.find(' ') {
        let Ok(len) = rest[..space].parse::<usize>() else {
            break;
        };
        let start = space + 1;
        let end = start + len;
        if rest.len() < end {
            break;
        }
        if let Some((_, raw)) = rest[start..end].rsplit_once(" LOGRAW: ") {
            // `len` 帧把正文原样带上线；文件行自带的结尾换行也在里面。
            // 断言比的是「逻辑行」，去掉行终止符与旧 `line` 分帧的交付口径一致。
            out.push(raw.trim_end_matches(['\r', '\n']).to_string());
        }
        rest = &rest[end..];
    }
    out
}

/// 在本机配置 + 一份工作授权下跑一轮（`run_once` 本身不拉授权，得直接给）。
///
/// 采集路径只认授权工作：`run_once` 不带授权就等于「这台机器没被派活」—— 配置里的
/// `telemetry.logs.file_inputs` 已废弃，不再产生任何输入。
fn run_once_with(
    root: &std::path::Path,
    config: &AgentConfig,
    work: &AppliedWorkGrant,
) -> RuntimeHealthSnapshot {
    daemon::run_once_with_work(
        &daemon::DaemonLoop {
            config,
            exec_bin: &test_exec_bin(root),
            upgrader_bin: ::std::path::Path::new(""),
            config_dir: ::std::path::Path::new(""),
        },
        work,
    )
    .expect("daemon run once")
}

/// 授权一份工作（一个单元、一个来源）——授权快照是 agentd 唯一的工作来源。
fn granted_work(
    family: &str,
    capability: &str,
    source_kind: &str,
    source_target: &str,
) -> AppliedWorkGrant {
    granted_work_multiline(family, capability, source_kind, source_target, "none")
}

/// 同上，但可声明来源的读法（`none` / `indented`）。
fn granted_work_multiline(
    family: &str,
    capability: &str,
    source_kind: &str,
    source_target: &str,
    multiline: &str,
) -> AppliedWorkGrant {
    grant_work(
        family,
        vec![collect_unit(
            format!("unit-{family}"),
            capability,
            source_kind,
            source_target,
            multiline,
        )],
    )
}

/// 授权里的一条日志来源：`unit_id` 会进折算出的 input_id（`work-<family>-<unit>`），
/// 因此它同时决定 checkpoint 与 spool 的落盘名字。
struct GrantedLogUnit<'a> {
    unit_id: &'a str,
    target: &'a str,
    multiline: &'a str,
    exclude_globs: Vec<String>,
}

fn log_unit<'a>(unit_id: &'a str, target: &'a str) -> GrantedLogUnit<'a> {
    GrantedLogUnit {
        unit_id,
        target,
        multiline: "none",
        exclude_globs: Vec::new(),
    }
}

impl<'a> GrantedLogUnit<'a> {
    /// 选源排除项是**策展结论**（跟着单元走），不是本机偏好。
    fn excluding(mut self, exclude_globs: Vec<String>) -> Self {
        self.exclude_globs = exclude_globs;
        self
    }
}

/// 授权一份日志采集工作（`collect_logs` + `FileGlob`），一个单元对应一条输入。
///
/// 授权折算出的 `startup_position` **恒为 `tail`**（授权不重放历史，见
/// `AppliedWorkGrant::log_inputs`）：要验证「采到新内容」就得**先跑一轮建立位点 → 追加 →
/// 再跑一轮**，而不是往配置里写 `head`。
fn granted_log_work(family: &str, units: Vec<GrantedLogUnit<'_>>) -> AppliedWorkGrant {
    grant_work(
        family,
        units
            .into_iter()
            .map(|unit| {
                collect_logs_unit(
                    unit.unit_id,
                    unit.target,
                    unit.multiline,
                    unit.exclude_globs,
                )
            })
            .collect(),
    )
}

/// 日志 + 指标同时授权：两者共用一条上行连接，指标帧优先（日志帧在后）。
fn granted_log_and_metrics_work(log_units: Vec<GrantedLogUnit<'_>>) -> AppliedWorkGrant {
    let log_units: Vec<WorkSpecUnit> = log_units
        .into_iter()
        .map(|unit| {
            collect_logs_unit(
                unit.unit_id,
                unit.target,
                unit.multiline,
                unit.exclude_globs,
            )
        })
        .collect();
    grant_work_families(vec![
        ("Test", log_units),
        (
            "HostMetrics",
            vec![collect_metrics_unit("unit-HostMetrics", "15s")],
        ),
    ])
}

fn collect_logs_unit(
    unit_id: &str,
    target: &str,
    multiline: &str,
    exclude_globs: Vec<String>,
) -> WorkSpecUnit {
    WorkSpecUnit {
        unit_id: unit_id.to_string(),
        capability: "collect_logs".to_string(),
        rule_ref: "agent_uplink".to_string(),
        requires_privilege: "none".to_string(),
        sources: vec![WorkSpecSource {
            file_metrics: None,
            event_filter: None,
            kind: "FileGlob".to_string(),
            target: target.to_string(),
            multiline: multiline.to_string(),
            exclude_globs,
            suffixes: Vec::new(),
            filters: Default::default(),
            drop_if_contains: Vec::new(),
        }],
        sensitivity: None,
    }
}

fn collect_metrics_unit(unit_id: &str, interval: &str) -> WorkSpecUnit {
    collect_unit(
        unit_id.to_string(),
        "collect_metrics",
        "MetricInterval",
        interval,
        "none",
    )
}

fn collect_unit(
    unit_id: String,
    capability: &str,
    source_kind: &str,
    source_target: &str,
    multiline: &str,
) -> WorkSpecUnit {
    WorkSpecUnit {
        unit_id,
        capability: capability.to_string(),
        rule_ref: "agent_uplink".to_string(),
        requires_privilege: "none".to_string(),
        sources: vec![WorkSpecSource {
            file_metrics: None,
            event_filter: None,
            kind: source_kind.to_string(),
            target: source_target.to_string(),
            multiline: multiline.to_string(),
            exclude_globs: Vec::new(),
            suffixes: Vec::new(),
            filters: Default::default(),
            drop_if_contains: Vec::new(),
        }],
        sensitivity: None,
    }
}

fn grant_work(family: &str, units: Vec<WorkSpecUnit>) -> AppliedWorkGrant {
    grant_work_families(vec![(family, units)])
}

/// 把若干份工作合成**一份**授权快照：`apply` 只做一次，避免同序号的多份快照互相覆盖。
fn grant_work_families(families: Vec<(&str, Vec<WorkSpecUnit>)>) -> AppliedWorkGrant {
    let standing = families
        .into_iter()
        .map(|(family, units)| StandingWork {
            work_id: format!("work-agent-001-{family}"),
            agent_id: "agent-001".to_string(),
            family: family.to_string(),
            spec: WorkSpec { units }.encode().expect("encode spec"),
            catalog_version: 1,
            plan_version: 1,
            effective_from: "2026-09-23T00:00:00Z".to_string(),
            status: "active".to_string(),
            grant_origin: String::new(),
            spec_origin: String::new(),
            updated_by: "admin".to_string(),
            updated_at: "2026-09-23T00:00:00Z".to_string(),
        })
        .collect();
    let mut applied = AppliedWorkGrant::default();
    applied.apply(&WorkGrant {
        agent_id: "agent-001".to_string(),
        standing,
        one_shot: Vec::new(),
        sequence: 1,
        granted_at: "2026-09-23T00:00:00Z".to_string(),
    });
    applied
}

#[derive(Debug, Deserialize)]
struct TestMetricsTargetView {
    targets: Vec<TestMetricsTargetViewEntry>,
}

#[derive(Debug, Deserialize)]
struct TestMetricsTargetViewEntry {
    collection_kind: String,
}

#[derive(Debug, Deserialize)]
struct TestMetricsRuntimeSnapshot {
    total_targets: usize,
    host_targets: usize,
    process_targets: usize,
    container_targets: usize,
    outcomes: Vec<TestMetricsCollectionOutcome>,
}

#[derive(Debug, Deserialize)]
struct TestMetricsCollectionOutcome {
    collection_kind: String,
    status: String,
    attempted_targets: usize,
    succeeded_targets: usize,
    failed_targets: usize,
    last_error: Option<String>,
    runtime_facts: Vec<wist_contracts::discovery::StringKeyValue>,
    sample_targets: Vec<TestMetricsCollectionTargetSample>,
}

#[derive(Debug, Deserialize)]
struct TestMetricsCollectionTargetSample {
    candidate_id: String,
    target_ref: String,
}

#[cfg(unix)]
#[test]
fn daemon_run_once_processes_granted_log_work() {
    let root = temp_dir("daemon-file-input");
    let run_dir = root.join("run");
    let state_dir = root.join("state");
    let log_dir = root.join("log");
    let input_path = root.join("app.log");
    bootstrap::initialize(&root, &run_dir, &state_dir, &log_dir).expect("bootstrap");
    // 授权采集是 `tail`（不重放历史）：第一轮只建立位点，第二轮才采到新增内容。
    fs::write(&input_path, "").expect("create empty input log");

    let config = standalone_config_with_file_output(&root);
    let work = granted_log_work(
        "Test",
        vec![log_unit("app", input_path.to_str().expect("utf8 path"))],
    );
    // 第一轮：空文件上建立 tail 位点（offset = 0）。
    run_once_with(&root, &config, &work);
    fs::write(&input_path, "first\nsecond\n").expect("write input log");
    let snapshot = run_once_with(&root, &config, &work);

    let output_path = root.join("log").join("wist-records.ndjson");
    let output = fs::read_to_string(&output_path).expect("read output");
    let records: Vec<wist_contracts::telemetry_record::TelemetryRecord> = output
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).expect("parse telemetry record"))
        .collect();
    let checkpoint_path =
        wist_agentd::state_store::log_checkpoints::path_for(&state_dir, "work-Test-app");
    let checkpoint: TestLogCheckpointState = read_json(&checkpoint_path).expect("read checkpoint");
    let discovery_root = state_dir.join("discovery");
    let discovery_resources: Vec<DiscoveredResource> =
        read_json(&discovery_root.join("resources.json")).expect("read discovery resources");
    let discovery_targets: Vec<DiscoveredTarget> =
        read_json(&discovery_root.join("targets.json")).expect("read discovery targets");
    let discovery_meta: DiscoveryCacheMeta =
        read_json(&discovery_root.join("meta.json")).expect("read discovery meta");
    let host_planner_candidates: Vec<CollectionCandidate> = read_json(
        &state_dir
            .join("planner")
            .join("host_metrics_candidates.json"),
    )
    .expect("read host planner candidates");
    // 逐进程指标默认停采：候选文件**不应存在**（也不会产生进程采集目标）。
    let process_candidates_path = state_dir
        .join("planner")
        .join("process_metrics_candidates.json");
    assert!(
        !process_candidates_path.exists(),
        "逐进程指标停采时不得再写候选文件"
    );
    let process_planner_candidates: Vec<CollectionCandidate> = Vec::new();
    // 容器指标同理：**没授权就不产出候选**，文件不在 = 零目标（与逐进程指标同一条纪律）。
    // 这里不能假定文件存在 —— “不生成”本身就是被验证的行为。
    let container_candidates_path = state_dir
        .join("planner")
        .join("container_metrics_candidates.json");
    let container_planner_candidates: Vec<CollectionCandidate> =
        if container_candidates_path.exists() {
            read_json(&container_candidates_path).expect("read container planner candidates")
        } else {
            Vec::new()
        };
    assert!(
        !container_candidates_path.exists(),
        "容器指标未授权时不得写候选文件"
    );
    let metrics_target_view: TestMetricsTargetView =
        read_json(&state_dir.join("telemetry").join("metrics_target_view.json"))
            .expect("read metrics target view");
    let metrics_runtime_snapshot: TestMetricsRuntimeSnapshot = read_json(
        &state_dir
            .join("telemetry")
            .join("metrics_runtime_snapshot.json"),
    )
    .expect("read metrics runtime snapshot");
    let _metrics_samples_exporter = state_dir.join("export").join("metrics.jsonl");

    assert_eq!(
        snapshot.state,
        wist_agentd::self_observability::DaemonWorkState::Active
    );
    assert_eq!(snapshot.discovery.readiness, DiscoveryReadiness::Ready);
    assert!(!snapshot.discovery.used_cached_snapshot);
    assert!(snapshot.discovery.failure_count <= 1);
    assert!(snapshot.metrics.target_view_loaded);
    assert!(!snapshot.metrics.used_cached_snapshot);
    assert_eq!(
        snapshot.metrics.attempted_targets,
        metrics_runtime_snapshot.total_targets
    );
    assert_eq!(
        snapshot.metrics.succeeded_targets + snapshot.metrics.failed_targets,
        metrics_runtime_snapshot.total_targets
    );
    assert_eq!(snapshot.metrics.failure_count, 0);
    assert!(!snapshot.discovery.probes.is_empty());
    assert!(snapshot.discovery.probes.iter().any(|probe| {
        probe.source == "local_runtime"
            && probe.probe == "host"
            && probe.phase == "refresh"
            && probe.status == "ok"
    }));
    assert!(
        snapshot
            .discovery
            .probes
            .iter()
            .any(|probe| probe.probe == "process")
    );
    // 容器探针只在 Linux 注册：办公终端（macOS）不跑容器编排，本平台不适用。
    #[cfg(target_os = "linux")]
    {
        // 宿主上没有可读的 runtime root 时它返回空，但状态仍应是 ok ——
        // 「看不见容器」不是故障（非 root 读不到 /run/containerd 也一样）。
        assert!(
            snapshot
                .discovery
                .probes
                .iter()
                .any(|probe| probe.probe == "container" && probe.status == "ok"),
            "容器探针默认开启且不应因权限/根目录不存在而失败"
        );
    }
    #[cfg(not(target_os = "linux"))]
    assert!(
        !snapshot
            .discovery
            .probes
            .iter()
            .any(|probe| probe.probe == "container"),
        "办公终端不注册容器探针"
    );
    assert_eq!(records.len(), 2);
    assert_eq!(records[0].body, "first\n");
    assert_eq!(records[1].body, "second\n");
    assert_eq!(checkpoint.files.len(), 1);
    assert_eq!(
        checkpoint.files[0].checkpoint_offset,
        "first\nsecond\n".len() as u64
    );
    assert!(!discovery_resources.is_empty());
    assert!(!discovery_targets.is_empty());
    assert!(
        discovery_resources
            .iter()
            .any(|resource| resource.kind == "host")
    );
    assert!(discovery_targets.iter().any(|target| target.kind == "host"));
    assert_eq!(discovery_meta.schema_version, "v1");
    assert_eq!(
        discovery_meta.last_success_at,
        Some(discovery_meta.generated_at.clone())
    );
    assert!(
        host_planner_candidates
            .iter()
            .all(|candidate| candidate.collection_kind == "host_metrics")
    );
    assert!(
        process_planner_candidates
            .iter()
            .all(|candidate| candidate.collection_kind == "process_metrics")
    );
    assert!(
        container_planner_candidates
            .iter()
            .all(|candidate| candidate.collection_kind == "container_metrics")
    );
    assert!(container_planner_candidates.is_empty());
    assert!(
        metrics_target_view
            .targets
            .iter()
            .any(|target| target.collection_kind == "host_metrics")
    );
    if !process_planner_candidates.is_empty() {
        assert!(
            metrics_target_view
                .targets
                .iter()
                .any(|target| target.collection_kind == "process_metrics")
        );
    }
    if !container_planner_candidates.is_empty() {
        assert!(
            metrics_target_view
                .targets
                .iter()
                .any(|target| target.collection_kind == "container_metrics")
        );
    }
    assert!(metrics_runtime_snapshot.total_targets >= metrics_runtime_snapshot.host_targets);
    assert!(metrics_runtime_snapshot.host_targets >= 1);
    assert_eq!(metrics_runtime_snapshot.container_targets, 0);
    assert_eq!(
        metrics_runtime_snapshot.total_targets,
        metrics_runtime_snapshot.host_targets
            + metrics_runtime_snapshot.process_targets
            + metrics_runtime_snapshot.container_targets
    );
    assert_eq!(
        snapshot.metrics.total_targets,
        metrics_runtime_snapshot.total_targets
    );
    assert_eq!(
        snapshot.metrics.host_targets,
        metrics_runtime_snapshot.host_targets
    );
    assert_eq!(
        snapshot.metrics.process_targets,
        metrics_runtime_snapshot.process_targets
    );
    assert_eq!(
        snapshot.metrics.container_targets,
        metrics_runtime_snapshot.container_targets
    );
    assert_eq!(
        metrics_runtime_snapshot
            .outcomes
            .iter()
            .map(|outcome| outcome.attempted_targets)
            .sum::<usize>(),
        metrics_runtime_snapshot.total_targets
    );
    assert!(
        metrics_runtime_snapshot
            .outcomes
            .iter()
            .all(|outcome| outcome.attempted_targets
                == outcome.succeeded_targets + outcome.failed_targets)
    );
    let host_outcome = metrics_runtime_snapshot
        .outcomes
        .iter()
        .find(|outcome| outcome.collection_kind == "host_metrics")
        .expect("host outcome");
    assert_eq!(host_outcome.status, "succeeded");
    assert!(host_outcome.last_error.is_none());
    assert!(!host_outcome.runtime_facts.is_empty());
    assert!(
        host_outcome
            .runtime_facts
            .iter()
            .any(|fact| fact.key == "discovery.source" || fact.key.starts_with("host."))
    );
    let process_outcome = metrics_runtime_snapshot
        .outcomes
        .iter()
        .find(|outcome| outcome.collection_kind == "process_metrics")
        .expect("process outcome");
    if metrics_runtime_snapshot.process_targets > 0 {
        assert!(matches!(
            process_outcome.status.as_str(),
            "succeeded" | "partial" | "failed"
        ));
        assert_eq!(
            process_outcome.succeeded_targets + process_outcome.failed_targets,
            process_outcome.attempted_targets
        );
        assert!(!process_outcome.runtime_facts.is_empty());
    } else {
        assert_eq!(process_outcome.status, "idle");
        assert!(process_outcome.last_error.is_none());
        assert!(process_outcome.runtime_facts.is_empty());
    }
    let container_outcome = metrics_runtime_snapshot
        .outcomes
        .iter()
        .find(|outcome| outcome.collection_kind == "container_metrics")
        .expect("container outcome");
    if metrics_runtime_snapshot.container_targets > 0 {
        assert!(matches!(
            container_outcome.status.as_str(),
            "succeeded" | "partial" | "failed"
        ));
        assert_eq!(
            container_outcome.succeeded_targets + container_outcome.failed_targets,
            container_outcome.attempted_targets
        );
        assert!(!container_outcome.runtime_facts.is_empty());
    } else {
        assert_eq!(container_outcome.status, "idle");
        // 没有容器目标时**不该**是采集失败。但「容器运行时看不见」（socket 在、
        // 但连不上：Docker Desktop 没起 / 权限不够）是**记账信号**，会挂在 `last_error` 上 ——
        // 开发机装着 Docker 就会走到这里，不能因此当成采集失败。
        if let Some(error) = container_outcome.last_error.as_deref() {
            assert!(
                error.contains("容器运行时看不见"),
                "无目标时只允许「看不见运行时」这一种解释：{error}"
            );
        }
        assert!(container_outcome.runtime_facts.is_empty());
    }
    assert!(
        metrics_runtime_snapshot
            .outcomes
            .iter()
            .any(|outcome| outcome.collection_kind == "host_metrics")
    );
    assert!(
        metrics_runtime_snapshot
            .outcomes
            .iter()
            .flat_map(|outcome| outcome.sample_targets.iter())
            .any(|sample| !sample.candidate_id.is_empty() && !sample.target_ref.is_empty())
    );
    assert!(
        _metrics_samples_exporter.exists(),
        "metrics exporter output should exist"
    );
    assert!(snapshot.metrics.updated_at.is_some());
}

#[cfg(unix)]
#[test]
fn daemon_run_once_schedules_explicitly_enabled_discovery_probes() {
    let root = temp_dir("daemon-explicit-discovery");
    let run_dir = root.join("run");
    let state_dir = root.join("state");
    let log_dir = root.join("log");
    bootstrap::initialize(&root, &run_dir, &state_dir, &log_dir).expect("bootstrap");

    // 本用例只盯发现：不派日志工作，也不在配置里写已废弃的 `file_inputs`。
    // 发现探针恒开、无开关：这里只剩上送旋钮要注意（这些用例不该往外发 HTTP，
    // 日志源 / Kafka 候选解析也随快照一起关掉 —— 它们只看快照，没有再单独开关）
    let mut config = standalone_config(&root);
    config.discovery = DiscoverySection {
        snapshot_uplink_enabled: false,
        snapshot_uplink_interval_seconds: 300,
    };

    let snapshot = daemon::run_once(&daemon::DaemonLoop {
        config: &config,
        exec_bin: &test_exec_bin(&root),
        upgrader_bin: ::std::path::Path::new(""),
        config_dir: ::std::path::Path::new(""),
    })
    .expect("daemon run once");

    let discovery_resources: Vec<DiscoveredResource> =
        read_json(&state_dir.join("discovery").join("resources.json"))
            .expect("read discovery resources");

    let process_probe = snapshot
        .discovery
        .probes
        .iter()
        .find(|probe| probe.probe == "process")
        .expect("process probe should be scheduled when explicitly enabled");
    if process_probe.status == "ok" {
        assert!(
            discovery_resources
                .iter()
                .any(|resource| resource.kind == "process")
        );
    } else {
        assert!(process_probe.error.is_some());
    }
}

#[cfg(unix)]
#[test]
fn daemon_run_once_continues_when_discovery_cache_store_fails() {
    let root = temp_dir("daemon-discovery-store-fail");
    let run_dir = root.join("run");
    let state_dir = root.join("state");
    let log_dir = root.join("log");
    let input_path = root.join("app.log");
    bootstrap::initialize(&root, &run_dir, &state_dir, &log_dir).expect("bootstrap");
    // 授权采集是 tail：第一轮只建立位点（同时也写下 discovery 缓存）。
    fs::write(&input_path, "").expect("create empty input log");

    let discovery_dir = state_dir.join("discovery");
    let config = standalone_config_with_file_output(&root);
    let work = granted_log_work(
        "Test",
        vec![log_unit("app", input_path.to_str().expect("utf8 path"))],
    );
    run_once_with(&root, &config, &work);

    let mut perms = fs::metadata(&discovery_dir)
        .expect("discovery dir metadata")
        .permissions();
    use std::os::unix::fs::PermissionsExt;
    perms.set_mode(0o500);
    fs::set_permissions(&discovery_dir, perms).expect("set discovery dir readonly");

    fs::write(&input_path, "first\nsecond\n").expect("write test input");
    let snapshot = run_once_with(&root, &config, &work);

    let output_path = root.join("log").join("wist-records.ndjson");
    let output = fs::read_to_string(&output_path).expect("read output");
    let records: Vec<wist_contracts::telemetry_record::TelemetryRecord> = output
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).expect("parse telemetry record"))
        .collect();

    assert_eq!(records.len(), 2);
    assert_eq!(snapshot.discovery.readiness, DiscoveryReadiness::Ready);
    assert!(snapshot.discovery.failure_count >= 1);
    assert!(snapshot.discovery.probes.iter().any(|probe| {
        probe.source == "cache"
            && probe.probe == "discovery"
            && probe.phase == "cache_store"
            && probe.status == "failed"
    }));
}

#[cfg(unix)]
#[test]
fn daemon_run_once_rebuilds_when_discovery_cache_is_corrupt() {
    let root = temp_dir("daemon-discovery-cache-corrupt");
    let run_dir = root.join("run");
    let state_dir = root.join("state");
    let log_dir = root.join("log");
    let input_path = root.join("app.log");
    bootstrap::initialize(&root, &run_dir, &state_dir, &log_dir).expect("bootstrap");
    // 授权采集是 tail：第一轮只建立位点（同时也写下 discovery 缓存）。
    fs::write(&input_path, "").expect("create empty input log");

    let config = standalone_config_with_file_output(&root);
    let work = granted_log_work(
        "Test",
        vec![log_unit("app", input_path.to_str().expect("utf8 path"))],
    );
    run_once_with(&root, &config, &work);

    let discovery_dir = state_dir.join("discovery");
    fs::write(discovery_dir.join("meta.json"), "{broken-json}\n").expect("corrupt meta");
    fs::write(&input_path, "first\nsecond\n").expect("update input log");

    let snapshot = run_once_with(&root, &config, &work);

    let output_path = root.join("log").join("wist-records.ndjson");
    let output = fs::read_to_string(&output_path).expect("read output");
    let records: Vec<wist_contracts::telemetry_record::TelemetryRecord> = output
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).expect("parse telemetry record"))
        .collect();
    let discovery_meta: DiscoveryCacheMeta =
        read_json(&discovery_dir.join("meta.json")).expect("reloaded discovery meta");

    assert_eq!(records.len(), 2);
    assert_eq!(snapshot.discovery.readiness, DiscoveryReadiness::Ready);
    let cache_load_failures = snapshot
        .discovery
        .probes
        .iter()
        .filter(|probe| {
            probe.source == "cache"
                && probe.probe == "discovery"
                && probe.phase == "cache_load_meta"
                && probe.status == "failed"
        })
        .count();
    assert_eq!(cache_load_failures, 1);
    assert_eq!(discovery_meta.schema_version, "v1");
}

#[cfg(unix)]
#[test]
fn daemon_run_once_uses_cached_metrics_snapshot_when_target_view_is_missing() {
    let root = temp_dir("daemon-metrics-target-view-missing");
    let run_dir = root.join("run");
    let state_dir = root.join("state");
    let log_dir = root.join("log");
    let input_path = root.join("app.log");
    bootstrap::initialize(&root, &run_dir, &state_dir, &log_dir).expect("bootstrap");
    // 授权采集是 tail：第一轮只建立位点（同时生成可用的 metrics target view 与快照）。
    fs::write(&input_path, "").expect("create empty input log");

    let config = standalone_config_with_file_output(&root);
    let work = granted_log_work(
        "Test",
        vec![log_unit("app", input_path.to_str().expect("utf8 path"))],
    );
    run_once_with(&root, &config, &work);

    let telemetry_dir = state_dir.join("telemetry");
    let target_view_path = telemetry_dir.join("metrics_target_view.json");
    let runtime_snapshot_path = telemetry_dir.join("metrics_runtime_snapshot.json");
    let cached_snapshot: TestMetricsRuntimeSnapshot =
        read_json(&runtime_snapshot_path).expect("read cached runtime snapshot");
    fs::remove_file(&target_view_path).expect("remove target view");

    let mut perms = fs::metadata(&telemetry_dir)
        .expect("telemetry dir metadata")
        .permissions();
    use std::os::unix::fs::PermissionsExt;
    perms.set_mode(0o500);
    fs::set_permissions(&telemetry_dir, perms).expect("set telemetry dir readonly");

    fs::write(&input_path, "first\nsecond\n").expect("write input log");
    let snapshot = run_once_with(&root, &config, &work);

    let runtime_snapshot: TestMetricsRuntimeSnapshot =
        read_json(&runtime_snapshot_path).expect("read runtime snapshot after fallback");
    let output_path = root.join("log").join("wist-records.ndjson");
    let output = fs::read_to_string(&output_path).expect("read output");
    let records: Vec<wist_contracts::telemetry_record::TelemetryRecord> = output
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).expect("parse telemetry record"))
        .collect();

    assert_eq!(records.len(), 2);
    assert_eq!(
        snapshot.state,
        wist_agentd::self_observability::DaemonWorkState::Active
    );
    assert!(!snapshot.metrics.target_view_loaded);
    assert!(snapshot.metrics.used_cached_snapshot);
    assert!(snapshot.metrics.failure_count >= 1);
    assert_eq!(
        snapshot.metrics.attempted_targets,
        cached_snapshot.total_targets
    );
    assert_eq!(
        snapshot.metrics.succeeded_targets,
        cached_snapshot
            .outcomes
            .iter()
            .map(|outcome| outcome.succeeded_targets)
            .sum::<usize>()
    );
    assert_eq!(
        snapshot.metrics.failed_targets,
        cached_snapshot
            .outcomes
            .iter()
            .map(|outcome| outcome.failed_targets)
            .sum::<usize>()
    );
    assert!(
        snapshot
            .metrics
            .last_error
            .as_deref()
            .is_some_and(|error| error.contains("target_view_load"))
    );
    assert_eq!(
        snapshot.metrics.total_targets,
        cached_snapshot.total_targets
    );
    assert_eq!(snapshot.metrics.host_targets, cached_snapshot.host_targets);
    assert_eq!(
        snapshot.metrics.process_targets,
        cached_snapshot.process_targets
    );
    assert_eq!(
        snapshot.metrics.container_targets,
        cached_snapshot.container_targets
    );
    assert_eq!(
        runtime_snapshot.total_targets,
        cached_snapshot.total_targets
    );
    assert_eq!(runtime_snapshot.host_targets, cached_snapshot.host_targets);
    assert_eq!(
        runtime_snapshot.process_targets,
        cached_snapshot.process_targets
    );
    assert_eq!(
        runtime_snapshot.container_targets,
        cached_snapshot.container_targets
    );
    assert_eq!(
        runtime_snapshot
            .outcomes
            .iter()
            .map(|outcome| outcome.succeeded_targets)
            .sum::<usize>(),
        cached_snapshot
            .outcomes
            .iter()
            .map(|outcome| outcome.succeeded_targets)
            .sum::<usize>()
    );
    assert_eq!(
        runtime_snapshot
            .outcomes
            .iter()
            .map(|outcome| outcome.failed_targets)
            .sum::<usize>(),
        cached_snapshot
            .outcomes
            .iter()
            .map(|outcome| outcome.failed_targets)
            .sum::<usize>()
    );
}

#[cfg(unix)]
#[test]
fn daemon_run_once_continues_when_one_granted_input_fails() {
    // 「失败」用**不存在的显式路径**：W1 起目录/glob 是合法目标，且无匹配不算失败，
    // 所以目录不再能当这个用例的失败样本。
    let root = temp_dir("daemon-file-input-error-isolated");
    let run_dir = root.join("run");
    let state_dir = root.join("state");
    let log_dir = root.join("log");
    let good_input = root.join("good.log");
    let bad_input = root.join("missing-dir").join("bad.log");
    bootstrap::initialize(&root, &run_dir, &state_dir, &log_dir).expect("bootstrap");
    // 授权采集是 tail：先给一个空的好文件（第一轮只建立位点），坏文件根本不存在。
    fs::write(&good_input, "").expect("create good input");

    let config = standalone_config_with_file_output(&root);
    let work = granted_log_work(
        "Test",
        vec![
            log_unit("bad", bad_input.to_str().expect("utf8 path")),
            log_unit("good", good_input.to_str().expect("utf8 path")),
        ],
    );
    // 第一轮：坏输入每轮都失败，好输入只建立位点。
    run_once_with(&root, &config, &work);
    fs::write(&good_input, "good\n").expect("write good input");
    let snapshot = run_once_with(&root, &config, &work);

    let output_path = root.join("log").join("wist-records.ndjson");
    let output = fs::read_to_string(&output_path).expect("read output");
    let records: Vec<wist_contracts::telemetry_record::TelemetryRecord> = output
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).expect("parse telemetry record"))
        .collect();
    let checkpoint_path =
        wist_agentd::state_store::log_checkpoints::path_for(&state_dir, "work-Test-good");
    let checkpoint: TestLogCheckpointState = read_json(&checkpoint_path).expect("read checkpoint");

    assert_eq!(
        snapshot.state,
        wist_agentd::self_observability::DaemonWorkState::Active
    );
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].body, "good\n");
    assert_eq!(checkpoint.files.len(), 1);
    // 失败的输入不产生采集任务：连 checkpoint 文件都不该建。
    assert!(
        !wist_agentd::state_store::log_checkpoints::path_for(&state_dir, "work-Test-bad").exists()
    );
}

#[cfg(unix)]
#[test]
fn daemon_run_once_collects_a_file_family_glob_with_excludes() {
    // W1 端到端：一条 glob 输入采目录里所有匹配的文件，`exclude_globs` 把它们剔掉，
    // 同一个 input 的多份文件各有一条 checkpoint。
    let root = temp_dir("daemon-file-family");
    let run_dir = root.join("run");
    let state_dir = root.join("state");
    let log_dir = root.join("log");
    let containers = root.join("containers");
    bootstrap::initialize(&root, &run_dir, &state_dir, &log_dir).expect("bootstrap");
    fs::create_dir_all(&containers).expect("create containers");
    let first = containers.join("a.log");
    let second = containers.join("b.log");
    let skipped = containers.join("skip-me.log");
    fs::write(&first, "a-history\n").expect("write a");
    fs::write(&second, "b-history\n").expect("write b");
    fs::write(&skipped, "skipped\n").expect("write skipped");

    let config = standalone_config_with_file_output(&root);
    let work = granted_log_work(
        "Test",
        vec![
            log_unit(
                "family",
                containers.join("*.log").to_str().expect("utf8 path"),
            )
            .excluding(vec![
                containers
                    .join("skip-*.log")
                    .to_str()
                    .expect("utf8 path")
                    .to_string(),
            ]),
        ],
    );
    // 第一轮：目录里已经有历史行，授权采集是 tail，所以这一轮只建立位点。
    run_once_with(&root, &config, &work);
    fs::write(&first, "a-history\na\n").expect("append a");
    fs::write(&second, "b-history\nb\n").expect("append b");
    fs::write(&skipped, "skipped\nskipped-again\n").expect("append skipped");
    run_once_with(&root, &config, &work);

    let output =
        fs::read_to_string(root.join("log").join("wist-records.ndjson")).expect("read output");
    let mut bodies: Vec<String> = output
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            serde_json::from_str::<TelemetryRecord>(line)
                .expect("parse telemetry record")
                .body
        })
        .collect();
    bodies.sort();
    assert_eq!(bodies, vec!["a\n", "b\n"]);

    let checkpoint_path =
        wist_agentd::state_store::log_checkpoints::path_for(&state_dir, "work-Test-family");
    let checkpoint: TestLogCheckpointState = read_json(&checkpoint_path).expect("read checkpoint");
    assert_eq!(checkpoint.files.len(), 2, "{:?}", checkpoint.files);
    assert!(
        checkpoint
            .files
            .iter()
            .all(|entry| !entry.path.contains("skip-me")),
        "{:?}",
        checkpoint.files
    );
}

#[cfg(unix)]
#[test]
fn daemon_run_once_assigns_globally_monotonic_seq_across_inputs() {
    let root = temp_dir("daemon-global-seq");
    let run_dir = root.join("run");
    let state_dir = root.join("state");
    let log_dir = root.join("log");
    let input_a = root.join("a.log");
    let input_b = root.join("b.log");
    bootstrap::initialize(&root, &run_dir, &state_dir, &log_dir).expect("bootstrap");
    // 授权采集是 tail：两个输入先建空文件，第一轮只建立位点。
    fs::write(&input_a, "").expect("create input a");
    fs::write(&input_b, "").expect("create input b");

    let config = standalone_config_with_file_output(&root);
    let work = granted_log_work(
        "Test",
        vec![
            log_unit("a", input_a.to_str().expect("utf8 path")),
            log_unit("b", input_b.to_str().expect("utf8 path")),
        ],
    );
    run_once_with(&root, &config, &work);
    fs::write(&input_a, "a1\na2\n").expect("append input a");
    fs::write(&input_b, "b1\nb2\nb3\n").expect("append input b");
    run_once_with(&root, &config, &work);

    let output_path = root.join("log").join("wist-records.ndjson");
    let output = fs::read_to_string(&output_path).expect("read output");
    let records: Vec<TelemetryRecord> = output
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).expect("parse telemetry record"))
        .collect();

    assert_eq!(records.len(), 5);
    // 跨 input 共享同一个单调计数器：5 条日志 seq 全局连续且不撞号。
    let seqs: Vec<u64> = records.iter().map(|record| record.seq).collect();
    let start = seqs[0];
    assert_eq!(seqs, (start..start + 5).collect::<Vec<u64>>());
}

#[cfg(unix)]
#[test]
fn daemon_run_once_marks_active_when_only_the_granted_input_fails() {
    // 同上的样本口径：不存在的显式路径 = 采集失败（MissingInput），目录 = 合法文件族目标。
    let root = temp_dir("daemon-file-input-only-error");
    let run_dir = root.join("run");
    let state_dir = root.join("state");
    let log_dir = root.join("log");
    let bad_input = root.join("missing-dir").join("bad.log");
    bootstrap::initialize(&root, &run_dir, &state_dir, &log_dir).expect("bootstrap");

    let config = standalone_config_with_file_output(&root);
    let work = granted_log_work(
        "Test",
        vec![log_unit("bad", bad_input.to_str().expect("utf8 path"))],
    );
    let snapshot = run_once_with(&root, &config, &work);

    assert_eq!(
        snapshot.state,
        wist_agentd::self_observability::DaemonWorkState::Active
    );
    assert!(!root.join("log").join("wist-records.ndjson").exists());
}

#[cfg(unix)]
#[test]
fn daemon_run_once_marks_active_when_the_granted_file_is_missing() {
    let root = temp_dir("daemon-file-input-missing");
    let run_dir = root.join("run");
    let state_dir = root.join("state");
    let log_dir = root.join("log");
    let missing_input = root.join("missing.log");
    bootstrap::initialize(&root, &run_dir, &state_dir, &log_dir).expect("bootstrap");

    let config = standalone_config_with_file_output(&root);
    let work = granted_log_work(
        "Test",
        vec![log_unit(
            "missing",
            missing_input.to_str().expect("utf8 path"),
        )],
    );
    let snapshot = run_once_with(&root, &config, &work);

    assert_eq!(
        snapshot.state,
        wist_agentd::self_observability::DaemonWorkState::Active
    );
    assert!(!root.join("log").join("wist-records.ndjson").exists());
    assert!(
        !wist_agentd::state_store::log_checkpoints::path_for(&state_dir, "work-Test-missing")
            .exists()
    );
}

#[cfg(unix)]
#[test]
fn daemon_run_once_replays_existing_spool_even_when_source_file_is_missing() {
    let root = temp_dir("daemon-file-input-missing-replay");
    let run_dir = root.join("run");
    let state_dir = root.join("state");
    let log_dir = root.join("log");
    let missing_input = root.join("missing.log");
    bootstrap::initialize(&root, &run_dir, &state_dir, &log_dir).expect("bootstrap");

    // spool 文件按折算出的 input_id（`work-<family>-<unit>`）命名。
    let spool_path = root
        .join("state")
        .join("spool")
        .join("logs")
        .join("work-Test-missing.ndjson");
    fs::create_dir_all(spool_path.parent().expect("spool dir")).expect("create spool dir");
    let first = serde_json::to_string(&TelemetryRecord::new_log(
        "agent-test".to_string(),
        "2026-04-14T00:00:00Z".to_string(),
        "work-Test-missing".to_string(),
        missing_input.display().to_string(),
        "first\n".to_string(),
        0,
        6,
        0,
    ))
    .expect("encode first");
    let second = serde_json::to_string(&TelemetryRecord::new_log(
        "agent-test".to_string(),
        "2026-04-14T00:00:01Z".to_string(),
        "work-Test-missing".to_string(),
        missing_input.display().to_string(),
        "second\n".to_string(),
        6,
        13,
        1,
    ))
    .expect("encode second");
    fs::write(&spool_path, format!("{first}\n{second}\n")).expect("write spool");

    let config = standalone_config_with_file_output(&root);
    let work = granted_log_work(
        "Test",
        vec![log_unit(
            "missing",
            missing_input.to_str().expect("utf8 path"),
        )],
    );
    let snapshot = run_once_with(&root, &config, &work);

    let output_path = root.join("log").join("wist-records.ndjson");
    let output = fs::read_to_string(&output_path).expect("read output");
    let records: Vec<wist_contracts::telemetry_record::TelemetryRecord> = output
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).expect("parse telemetry record"))
        .collect();

    assert_eq!(
        snapshot.state,
        wist_agentd::self_observability::DaemonWorkState::Active
    );
    assert_eq!(records.len(), 2);
    assert_eq!(records[0].body, "first\n");
    assert_eq!(records[1].body, "second\n");
    assert!(!spool_path.exists());
}

#[cfg(unix)]
#[test]
fn daemon_run_once_sends_raw_log_lines_to_tcp_output() {
    let root = temp_dir("daemon-file-input-tcp");
    let run_dir = root.join("run");
    let state_dir = root.join("state");
    let log_dir = root.join("log");
    let input_path = root.join("app.log");
    bootstrap::initialize(&root, &run_dir, &state_dir, &log_dir).expect("bootstrap");
    // 授权采集是 tail：第一轮只建立位点（同时也会为事实帧开一条连接）。
    fs::write(&input_path, "").expect("create empty input log");

    let Some(listener) = bind_tcp_listener("127.0.0.1:0") else {
        return;
    };
    let port = listener.local_addr().expect("listener addr").port();
    // 两轮各自开一条连接（事实帧也走这条上行），服务端收两条并拼起来。
    let server = thread::spawn(move || {
        let mut collected = String::new();
        for _ in 0..2 {
            let (mut socket, _) = listener.accept().expect("accept");
            socket
                .set_read_timeout(Some(FAKE_SERVER_READ_TIMEOUT))
                .expect("set timeout");
            let mut buf = Vec::new();
            let mut chunk = [0u8; 128];
            loop {
                match socket.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    Err(err)
                        if matches!(
                            err.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ) =>
                    {
                        break;
                    }
                    Err(err) => panic!("read tcp payload: {err}"),
                }
            }
            collected.push_str(&String::from_utf8(buf).expect("utf8 payload"));
        }
        collected
    });

    let config = standalone_config_with_tcp_output(&root, "127.0.0.1", port, "line");
    // 指标上送需要**授权的指标工作**：没有授权就不上送（见后面的用例）。
    // 日志采集则来自同一份授权里的日志单元。
    let work = granted_log_and_metrics_work(vec![log_unit(
        "app",
        input_path.to_str().expect("utf8 path"),
    )]);
    run_once_with(&root, &config, &work);
    fs::write(&input_path, "alpha\nbeta\n").expect("write input log");
    let snapshot = run_once_with(&root, &config, &work);

    let payload = server.join().expect("join server");
    let checkpoint_path =
        wist_agentd::state_store::log_checkpoints::path_for(&state_dir, "work-Test-app");
    let checkpoint: TestLogCheckpointState = read_json(&checkpoint_path).expect("read checkpoint");

    assert_eq!(
        snapshot.state,
        wist_agentd::self_observability::DaemonWorkState::Active
    );
    let raws = raw_body_sections(&payload);
    assert_eq!(raws, vec!["alpha".to_string(), "beta".to_string()]);
    // 指标帧与日志帧共用同一 TCP 连接，且指标优先（先于日志帧）。
    let metrics_pos = payload
        .find(" METRICS: ")
        .expect("metrics frame on shared uplink");
    let raw_pos = payload.find(" LOGRAW: ").expect("raw log frame");
    assert!(
        metrics_pos < raw_pos,
        "metrics frame should precede log frames"
    );
    assert!(payload.contains("\"schema\":\"v1\""));
    assert!(payload.contains("\"agent\":\"agent-001\""));
    assert!(payload.contains("\"seq\":0"));
    // 授权派活的输入把**来源身份**带进帧：这是「这条来自哪个面」唯一的依据。
    assert!(
        payload.contains(r#""family":"Test","unit":"app""#),
        "授权采集要把面与目录单元带进帧：{payload}"
    );
    assert_eq!(checkpoint.files.len(), 1);
    assert_eq!(
        checkpoint.files[0].checkpoint_offset,
        "alpha\nbeta\n".len() as u64
    );
    assert!(!root.join("log").join("wist-records.ndjson").exists());
}

/// 输出总闸关闭（`enabled = false`）→ **只发事实摘要，不发别的**。
///
/// 待命指「不产出**主机内容**」：不读源、不上送日志/指标、不推进 log checkpoint。但**事实摘要
/// 照发** —— 新装机器靠它把进程列表推给网关，否则连「该派什么活」都定不下来（实测的死锁）。
///
/// 关键回归点：待命期不能推进 log checkpoint —— 否则重新启用后从新 offset 续读，
/// 待命期间写入的行会被永久丢掉。
#[test]
fn daemon_run_once_with_output_disabled_only_reports_facts() {
    let root = temp_dir("daemon-output-disabled");
    let run_dir = root.join("run");
    let state_dir = root.join("state");
    let log_dir = root.join("log");
    let input_path = root.join("app.log");
    bootstrap::initialize(&root, &run_dir, &state_dir, &log_dir).expect("bootstrap");
    fs::write(&input_path, "alpha\nbeta\n").expect("write input log");

    let Some(listener) = bind_tcp_listener("127.0.0.1:0") else {
        return;
    };
    listener.set_nonblocking(true).expect("nonblocking");
    let port = listener.local_addr().expect("listener addr").port();

    // 目标齐全但总闸关闭：连接里只该有事实帧。
    let mut config = standalone_config_with_tcp_output(&root, "127.0.0.1", port, "line");
    config.telemetry.logs.output.enabled = false;

    // 日志与指标都**有授权**：待命期不发它们不是因为“没活”，而是因为总闸关着。
    let work = granted_log_and_metrics_work(vec![log_unit(
        "app",
        input_path.to_str().expect("utf8 path"),
    )]);
    run_once_with(&root, &config, &work);

    // 待命期**会**建连接（推进程列表），但连接里只有事实帧。
    let payload = accept_and_drain(&listener);
    assert!(
        payload.contains(" OBSFACT: "),
        "待命必须仍把进程列表推出去: {payload}"
    );
    assert!(!payload.contains(" LOGRAW: "), "待命不发日志帧: {payload}");
    assert!(!payload.contains(" METRICS: "), "待命不发指标帧: {payload}");
    assert!(!root.join("log").join("wist-records.ndjson").exists());

    // 源文件 offset 不前进：待命期根本不读源，checkpoint 不该被创建/推进。
    let checkpoint_path =
        wist_agentd::state_store::log_checkpoints::path_for(&state_dir, "work-Test-app");
    assert!(
        !checkpoint_path.exists(),
        "待命期不该推进 log checkpoint：{}",
        checkpoint_path.display()
    );
}

/// 追平：**一轮 tick** 里必须跨多批读到文件尾。
///
/// 为什么钉住它：不追平的话单输入上限是 `max_lines_per_tick / 3s`（默认 4096 行 / 3s
/// ≈ 1365 行/秒）。一条万级 EPS 的 IDS `eve.json` 会把 checkpoint 永远甩在文件尾后面，
/// spool 涨满后 `pause` —— 数据“采了”，但一直在滞后，比采不到更难查。
#[test]
fn daemon_run_once_catches_up_across_multiple_read_batches() {
    let root = temp_dir("daemon-file-input-catchup");
    let run_dir = root.join("run");
    let state_dir = root.join("state");
    let log_dir = root.join("log");
    let input_path = root.join("app.log");
    bootstrap::initialize(&root, &run_dir, &state_dir, &log_dir).expect("bootstrap");

    let line_count = 5000usize;
    let mut body = String::new();
    for index in 0..line_count {
        body.push_str(&format!("line-{index}\n"));
    }
    // 授权采集是 tail：先给空文件建立位点，再看一轮能不能追 5000 行。
    fs::write(&input_path, "").expect("create empty input log");

    let mut config = standalone_config_with_file_output(&root);
    // 时间片给得比测试需要的大：这条用例钉的是“会不会追”，不是“追得多快”。
    config.telemetry.logs.catchup_slice_ms = 30_000;
    config.telemetry.logs.catchup_budget_ms = 30_000;
    let work = granted_log_work(
        "Test",
        vec![log_unit("app", input_path.to_str().expect("utf8 path"))],
    );
    run_once_with(&root, &config, &work);
    fs::write(&input_path, &body).expect("write input log");
    run_once_with(&root, &config, &work);

    let records = read_output_records(&root);
    assert_eq!(records.len(), line_count, "一轮 tick 必须跨多批追到文件尾");
    assert_eq!(records[0].body, "line-0\n");
    assert_eq!(
        records[line_count - 1].body,
        format!("line-{}\n", line_count - 1)
    );
    let checkpoint: TestLogCheckpointState = read_json(
        &wist_agentd::state_store::log_checkpoints::path_for(&state_dir, "work-Test-app"),
    )
    .expect("read checkpoint");
    assert_eq!(
        checkpoint.files[0].checkpoint_offset,
        body.len() as u64,
        "追到文件尾才提交 checkpoint"
    );
}

/// 逃生口：`catchup_slice_ms = 0` 回到“每 tick 一批”。
///
/// 后半段顺带钉住 **checkpoint 在多轮之间是连续的**：第一批只读 4096 行，
/// 下一次 `run_once` 必须从那里接着读，不重不丢。
#[test]
fn catchup_can_be_disabled_and_checkpoint_resumes_across_ticks() {
    let root = temp_dir("daemon-file-input-catchup-off");
    let run_dir = root.join("run");
    let state_dir = root.join("state");
    let log_dir = root.join("log");
    let input_path = root.join("app.log");
    bootstrap::initialize(&root, &run_dir, &state_dir, &log_dir).expect("bootstrap");

    let line_count = 5000usize;
    let mut body = String::new();
    for index in 0..line_count {
        body.push_str(&format!("line-{index}\n"));
    }
    // 授权采集是 tail：第一轮在空文件上建立位点后，再写入这 5000 行。
    fs::write(&input_path, "").expect("create empty input log");

    let mut config = standalone_config_with_file_output(&root);
    config.telemetry.logs.catchup_slice_ms = 0;
    let work = granted_log_work(
        "Test",
        vec![log_unit("app", input_path.to_str().expect("utf8 path"))],
    );
    run_once_with(&root, &config, &work);
    fs::write(&input_path, &body).expect("write input log");
    run_once_with(&root, &config, &work);
    // 一轮只吃一批：checkpoint 应该正好停在第 4096 行的行尾。
    //
    // 不能只数输出文件里的记录数：内存预算（`in_memory_buffer_bytes`）溢出时，一批里
    // 尾部那几条会先转进 spool（下一轮开头按序回放）—— 那是**交付层**的策略，
    // 不是“这一轮读了几行”。checkpoint 才是读进度的权威。
    let first_batch_end: u64 = body
        .split_inclusive('\n')
        .take(4096)
        .map(|line| line.len() as u64)
        .sum();
    let checkpoint_path =
        wist_agentd::state_store::log_checkpoints::path_for(&state_dir, "work-Test-app");
    let checkpoint: TestLogCheckpointState = read_json(&checkpoint_path).expect("read checkpoint");
    assert_eq!(
        checkpoint.files[0].checkpoint_offset, first_batch_end,
        "关闭追平后单轮只读一批（max_lines_per_tick）"
    );

    run_once_with(&root, &config, &work);
    let records = read_output_records(&root);
    assert_eq!(
        records.len(),
        line_count,
        "下一轮从 checkpoint 接着读，不重不丢"
    );
    assert_eq!(records[4096].body, "line-4096\n");
}

/// 「Suricata 实现」的**契约形状**：网关派下 `TrafficInspection / linux-suricata-eve`，
/// agentd 按**显式单路径**跟尾，帧里带 `family` / `unit`，正文逐字不动。
///
/// 为什么要这条：面名、单元名、路径是三处数据（知识库 / 派活 / 本机文件），任何一处写岔，
/// 现场表现都是「看起来在采，但下游归不了类 / 对不上账」—— 单测它们必须一起断。
#[test]
fn a_granted_traffic_inspection_work_collects_suricata_eve_json() {
    let root = temp_dir("daemon-suricata-eve");
    let run_dir = root.join("run");
    let state_dir = root.join("state");
    let log_dir = root.join("log");
    bootstrap::initialize(&root, &run_dir, &state_dir, &log_dir).expect("bootstrap");
    let eve = root
        .join("opt")
        .join("suricata")
        .join("logs")
        .join("eve.json");
    fs::create_dir_all(eve.parent().expect("log dir")).expect("create log dir");
    // 授权采集**恒为 tail**（不重放历史）：先建空文件跑一轮定位点，再写事件才采得到。
    fs::write(&eve, "").expect("create eve.json");

    let config = standalone_config_with_file_output(&root);
    let work = granted_log_work(
        "TrafficInspection",
        vec![log_unit(
            "linux-suricata-eve",
            eve.to_str().expect("utf8 path"),
        )],
    );
    let _ = run_once_with(&root, &config, &work);

    let alert = r#"{"timestamp":"2026-10-31T10:00:00Z","event_type":"alert","alert":{"signature":"ET DEMO"}}"#;
    let flow =
        r#"{"timestamp":"2026-10-31T10:00:01Z","event_type":"flow","flow":{"pkts_toserver":3}}"#;
    let body = format!("{alert}\n{flow}\n");
    fs::write(&eve, &body).expect("write events");

    let _ = run_once_with(&root, &config, &work);
    let records = read_output_records(&root);
    assert_eq!(records.len(), 2, "两条事件各成一条记录");
    // 正文逐字：JSON 行不能被重排 / 裁剪 / 加前缀（数据面按原样解析）。
    assert_eq!(records[0].body, format!("{alert}\n"));
    assert_eq!(records[1].body, format!("{flow}\n"));
    // 归属：面 + 单元 + 派活 input_id（checkpoint / spool 也用它命名）。
    assert_eq!(records[0].family, "TrafficInspection");
    assert_eq!(records[0].unit, "linux-suricata-eve");
    assert_eq!(
        records[0].input_id,
        "work-TrafficInspection-linux-suricata-eve"
    );
    assert_eq!(records[0].source_path, eve.display().to_string());
    assert_eq!(records[1].seq, records[0].seq + 1, "seq 连续");

    let checkpoint: TestLogCheckpointState =
        read_json(&wist_agentd::state_store::log_checkpoints::path_for(
            &state_dir,
            "work-TrafficInspection-linux-suricata-eve",
        ))
        .expect("read checkpoint");
    assert_eq!(
        checkpoint.files[0].checkpoint_offset,
        body.len() as u64,
        "跟到文件尾"
    );
}

/// 追平到**本轮预算耗尽**也不能丢数据：下一拍从已提交的 offset 接着读，不重不漏。
///
/// 为什么单靠“关追平 + 两轮”不够：那条路每轮读一批就**主动**停；这里要断的是
/// “追平跑到一半被预算打断”—— 中断点必须正好落在已提交的 offset 上，否则会重复或跳行。
#[test]
fn catchup_resumes_from_the_committed_offset_when_the_tick_budget_runs_out() {
    let root = temp_dir("daemon-catchup-budget");
    let run_dir = root.join("run");
    let state_dir = root.join("state");
    let log_dir = root.join("log");
    let input_path = root.join("app.log");
    bootstrap::initialize(&root, &run_dir, &state_dir, &log_dir).expect("bootstrap");
    fs::write(&input_path, "").expect("create input");

    let mut config = standalone_config_with_file_output(&root);
    // 小批量 + 1ms 预算：一拍只跑得完一批（10 行）。20 行 = 两拍，够验“跨拍续读”。
    config.telemetry.logs.max_lines_per_tick = 10;
    config.telemetry.logs.catchup_slice_ms = 1;
    config.telemetry.logs.catchup_budget_ms = 1;
    let work = granted_log_work(
        "Test",
        vec![log_unit(
            "unit-budget",
            input_path.to_str().expect("utf8 path"),
        )],
    );
    let _ = run_once_with(&root, &config, &work);

    let total = 20usize;
    let mut body = String::new();
    for index in 0..total {
        body.push_str(&format!("line-{index}\n"));
    }
    fs::write(&input_path, &body).expect("write input log");

    let _ = run_once_with(&root, &config, &work);
    let first = read_output_records(&root).len();
    assert!(first > 0, "预算再小，一拍也至少要读一批");
    assert!(
        first < total,
        "1ms 预算跑不完三批；读到 {first}/{total} 说明预算没生效"
    );

    // 1ms 预算下**每拍只跑得完一批**（10 行），所以后面要很多拍；循环到读完为止，
    // 实际上验的是“每一拍都从上次提交的 offset 接着读”—— 重一行/跳一行都会在总行数或顺序上露。
    let mut rounds = 1usize;
    let mut previous = first;
    loop {
        let _ = run_once_with(&root, &config, &work);
        let count = read_output_records(&root).len();
        assert!(count >= previous, "记录数不应回退：{previous} → {count}");
        rounds += 1;
        previous = count;
        if count == total {
            break;
        }
        assert!(
            rounds < 10,
            "每拍至少读一批（10 行）；{rounds} 拍只读到 {count}/{total} 说明卡住了"
        );
    }
    assert!(rounds >= 2, "应该跨了两拍才读完（实际上 {rounds} 拍）");

    let records = read_output_records(&root);
    assert_eq!(records.len(), total, "最终不重不漏");
    for (index, record) in records.iter().enumerate() {
        assert_eq!(
            record.body,
            format!("line-{index}\n"),
            "第 {index} 行乱序或串行"
        );
    }
}

/// 超长行被截断时，**追平不能提前停**：截断行也是「读进来的一行」。
///
/// 历史包袱：如果把进度判据写成 `records_processed` 或 `checkpoint_offset`，多行折叠 /
/// 噪音丢弃 / 未封口块下会是 0 → 追平在第一批后就 break，剩下的事件要等下一拍。
/// 这里用 `max_line_bytes = 32` 逼每行都被截断，断言**一拍内**读完 12 行。
#[test]
fn catchup_keeps_reading_long_lines_that_get_truncated() {
    let root = temp_dir("daemon-catchup-truncated");
    let run_dir = root.join("run");
    let state_dir = root.join("state");
    let log_dir = root.join("log");
    let input_path = root.join("app.log");
    bootstrap::initialize(&root, &run_dir, &state_dir, &log_dir).expect("bootstrap");
    fs::write(&input_path, "").expect("create input");

    let mut config = standalone_config_with_file_output(&root);
    config.telemetry.logs.max_line_bytes = 32;
    config.telemetry.logs.max_lines_per_tick = 2;
    let work = granted_log_work(
        "Test",
        vec![log_unit(
            "unit-long",
            input_path.to_str().expect("utf8 path"),
        )],
    );
    let _ = run_once_with(&root, &config, &work);

    let line_count = 12usize;
    let mut body = String::new();
    for _ in 0..line_count {
        body.push_str(&"x".repeat(100));
        body.push('\n');
    }
    fs::write(&input_path, &body).expect("write long lines");

    let _ = run_once_with(&root, &config, &work);
    let records = read_output_records(&root);
    assert_eq!(
        records.len(),
        line_count,
        "一拍内必须跨多批读完（截断行同样是进度）"
    );
    for record in &records {
        assert_eq!(record.body.len(), 32, "每条都被截到 max_line_bytes");
    }
}

/// 读本地文件输出的全部记录（`run_once` 多轮时是追加写的）。
fn read_output_records(root: &std::path::Path) -> Vec<TelemetryRecord> {
    let output =
        fs::read_to_string(root.join("log").join("wist-records.ndjson")).expect("read output");
    output
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).expect("parse telemetry record"))
        .collect()
}

/// 接受待命期的那条上行连接并把它读尽（sink 在轮次末断开，所以能读到 EOF）。
///
/// 待命期**会**建连接（推进程列表），所以不能再断言「无连接」—— 要断言的是**连接里装了什么**。
fn accept_and_drain(listener: &TcpListener) -> String {
    // 有上限地等：连接在 `run_once` 返回前就已排队，正常第一轮就 accept 到；
    // 上限只是防止回归时挂死。
    let mut socket = None;
    for _ in 0..250 {
        if let Ok((accepted, _)) = listener.accept() {
            socket = Some(accepted);
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    let mut socket = socket.expect("待命期必须建立上行连接推进程列表");
    socket
        .set_read_timeout(Some(FAKE_SERVER_READ_TIMEOUT))
        .expect("set read timeout");
    let mut payload = String::new();
    let mut chunk = [0u8; 512];
    loop {
        match socket.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => payload.push_str(&String::from_utf8_lossy(&chunk[..n])),
            Err(_) => break,
        }
    }
    payload
}

/// 跑一轮 `run_once`，把这一轮上送出去的**日志原文**收集回来（按 ` LOGRAW: ` 帧切分）。
///
/// 用于跨轮断言：`run_once` 每轮自己建 sink、连一次、写完整轮、断开，所以“这一轮发了什么”
/// 就是一次 accept + 读到 EOF。
#[cfg(unix)]
/// 跑一轮（在给定授权下），把这一轮上送出去的**日志原文**收集回来（按 ` LOGRAW: ` 帧切分）。
///
/// 用于跨轮断言：`run_once` 每轮自己建 sink、连一次、写完整轮、断开，所以“这一轮发了什么”
/// 就是一次 accept + 读到 EOF。每轮都会建连接（事实帧也走同一上行）。
#[cfg(unix)]
fn run_once_collecting_tcp(root: &std::path::Path, work: &AppliedWorkGrant) -> Vec<String> {
    let Some(listener) = bind_tcp_listener("127.0.0.1:0") else {
        return Vec::new();
    };
    let port = listener.local_addr().expect("listener addr").port();
    let reader = thread::spawn(move || {
        let Ok((mut socket, _)) = listener.accept() else {
            return Vec::new();
        };
        socket
            .set_read_timeout(Some(FAKE_SERVER_READ_TIMEOUT))
            .expect("set read timeout");
        let mut buf = Vec::new();
        let mut chunk = [0u8; 256];
        loop {
            match socket.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                Err(_) => break,
            }
        }
        raw_body_sections(&String::from_utf8_lossy(&buf))
    });

    let config = standalone_config_with_tcp_output(root, "127.0.0.1", port, "line");
    run_once_with(root, &config, work);
    reader.join().expect("reader thread")
}

/// 关闸（`enabled = false`）不是「没数据」：它**不该动 spool**。
///
/// 待命期若照常回放 spool，就是拿「上次没发出去的记录」在**未被授权**时再试着发一次；
/// 反过来若把 spool 当垃圾清掉，则是静默丢数据。两种都不能发生 —— 这份文件要原样留着，
/// 等重新启用时按原顺序发。
#[cfg(unix)]
#[test]
fn daemon_standby_leaves_the_spool_untouched() {
    let root = temp_dir("daemon-standby-keeps-spool");
    let run_dir = root.join("run");
    let state_dir = root.join("state");
    let log_dir = root.join("log");
    let input_path = root.join("app.log");
    bootstrap::initialize(&root, &run_dir, &state_dir, &log_dir).expect("bootstrap");
    fs::write(&input_path, "alpha\n").expect("write input log");

    // 预置一份「上次没发出去」的 spool（文件名跟着授权折算出的 input_id 走）。
    let spool_path = state_dir
        .join("spool")
        .join("logs")
        .join("work-Test-app.ndjson");
    fs::create_dir_all(spool_path.parent().expect("spool parent")).expect("mkdir spool");
    let spooled = "{\"agent_id\":\"agent-001\",\"raw\":\"beta\"}\n";
    fs::write(&spool_path, spooled).expect("seed spool");
    let before = fs::read(&spool_path).expect("read spool");

    let Some(listener) = bind_tcp_listener("127.0.0.1:0") else {
        return;
    };
    listener.set_nonblocking(true).expect("nonblocking");
    let port = listener.local_addr().expect("listener addr").port();

    let mut config = standalone_config_with_tcp_output(&root, "127.0.0.1", port, "line");
    config.telemetry.logs.output.enabled = false;

    // 日志与指标都有授权：spool 不动是因为总闸关着，不是因为压根没这条输入。
    let work = granted_log_and_metrics_work(vec![log_unit(
        "app",
        input_path.to_str().expect("utf8 path"),
    )]);
    run_once_with(&root, &config, &work);

    thread::sleep(Duration::from_millis(200));
    // 待命**会**建连接推进程列表，但它不该回放 spool：上行里不能有日志帧（` LOGRAW: `）。
    let payload = accept_and_drain(&listener);
    assert!(
        !payload.contains(" LOGRAW: "),
        "待命期不该回放 spool（上行里不该有日志帧）: {payload}"
    );
    let after = fs::read(&spool_path).expect("read spool");
    assert_eq!(
        before, after,
        "待命期不该回放、也不该清理 spool：它要原样留到重新启用"
    );
}

/// 待命期**不读源** ⇒ 不推进 checkpoint。所以「启用 → 关闸 → 再启用」不该丢待命期写入的行，
/// 也不该把已经很早发出去的行重复发一遍。
#[cfg(unix)]
#[test]
fn daemon_reenable_after_standby_resumes_from_the_previous_checkpoint() {
    let root = temp_dir("daemon-reenable-resumes");
    let run_dir = root.join("run");
    let state_dir = root.join("state");
    let log_dir = root.join("log");
    let input_path = root.join("app.log");
    bootstrap::initialize(&root, &run_dir, &state_dir, &log_dir).expect("bootstrap");
    fs::write(&input_path, "alpha\n").expect("write input log");

    let work = granted_log_work(
        "Test",
        vec![log_unit("app", input_path.to_str().expect("utf8 path"))],
    );
    // 第一轮：授权采集是 tail，历史行 alpha 不被采（只建立位点）。
    let baseline = run_once_collecting_tcp(&root, &work);
    assert!(
        baseline.is_empty(),
        "授权采集不重放历史（tail）：{baseline:?}"
    );

    // 第二轮：启用着，把 beta 发出去，checkpoint 前进到文件尾。
    fs::write(&input_path, "alpha\nbeta\n").expect("append beta");
    let first = run_once_collecting_tcp(&root, &work);
    assert!(first.iter().any(|body| body.contains("beta")), "{first:?}");

    // 追加 gamma，然后**关闸**跑一轮：不该有任何连接（也不该推进 checkpoint）。
    fs::write(&input_path, "alpha\nbeta\ngamma\n").expect("append gamma");
    let Some(listener) = bind_tcp_listener("127.0.0.1:0") else {
        return;
    };
    listener.set_nonblocking(true).expect("nonblocking");
    let port = listener.local_addr().expect("listener addr").port();
    let mut gated = standalone_config_with_tcp_output(&root, "127.0.0.1", port, "line");
    gated.telemetry.logs.output.enabled = false;
    run_once_with(&root, &gated, &work);
    thread::sleep(Duration::from_millis(200));
    assert!(listener.accept().is_err(), "关闸那一轮不该建立连接");

    // 再启用：gamma 必须发出来（从旧 offset 续读，没丢），beta 不该重复发。
    let resumed = run_once_collecting_tcp(&root, &work);
    assert!(
        resumed.iter().any(|body| body.contains("gamma")),
        "重新启用后待命期写入的行不能丢：{resumed:?}"
    );
    assert!(
        !resumed.iter().any(|body| body.contains("beta")),
        "checkpoint 不该回退：已发过的行不能重复发：{resumed:?}"
    );
}

/// 没有授权的指标工作 → **不上送指标**，但已授权的日志采集照旧。
///
/// 这是“不做任务工作的 Agent”在数据面上的具体含义：默认不发指标；
/// 而日志采集走的是**网关派的活**（不是本机配置里的手工源 —— 那条已废弃），
/// 两类授权各管各的，不该被连带关掉。
#[cfg(unix)]
#[test]
fn daemon_run_once_without_granted_metrics_work_skips_the_metrics_frame() {
    let root = temp_dir("daemon-no-metrics-work");
    let run_dir = root.join("run");
    let state_dir = root.join("state");
    let log_dir = root.join("log");
    let input_path = root.join("app.log");
    bootstrap::initialize(&root, &run_dir, &state_dir, &log_dir).expect("bootstrap");
    // 授权采集是 tail：第一轮只建立位点，第二轮才采到 alpha。
    fs::write(&input_path, "").expect("create empty input log");

    let Some(listener) = bind_tcp_listener("127.0.0.1:0") else {
        return;
    };
    let port = listener.local_addr().expect("listener addr").port();
    // 两轮各开一条连接（事实帧也走同一上行），服务端收两条并拼起来。
    let server = thread::spawn(move || {
        let mut collected = String::new();
        for _ in 0..2 {
            let (mut socket, _) = listener.accept().expect("accept");
            socket
                .set_read_timeout(Some(FAKE_SERVER_READ_TIMEOUT))
                .expect("set timeout");
            let mut buf = Vec::new();
            let mut chunk = [0u8; 128];
            loop {
                match socket.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    Err(_) => break,
                }
            }
            collected.push_str(&String::from_utf8(buf).expect("utf8 payload"));
        }
        collected
    });

    let config = standalone_config_with_tcp_output(&root, "127.0.0.1", port, "line");
    // 只授日志，不授指标。
    let work = granted_log_work(
        "Test",
        vec![log_unit("app", input_path.to_str().expect("utf8 path"))],
    );
    run_once_with(&root, &config, &work);
    fs::write(&input_path, "alpha\n").expect("write input log");
    run_once_with(&root, &config, &work);

    let payload = server.join().expect("join server");
    assert!(!payload.contains(" METRICS: "), "{payload}");
    assert!(payload.contains(" LOGRAW: alpha"), "{payload}");
}

/// 网关派的日志活真的变成采集：工作里的 FileGlob 直接变成一个采集任务，
/// 配置里**什么都没写**。这是「网关决定这台机器该采什么」在 agentd 侧的落点。
#[cfg(unix)]
#[test]
fn a_granted_log_work_collects_the_glob_without_any_config_file_input() {
    let root = temp_dir("daemon-work-log-input");
    let run_dir = root.join("run");
    let state_dir = root.join("state");
    let log_dir = root.join("log");
    let input_path = root.join("granted.log");
    bootstrap::initialize(&root, &run_dir, &state_dir, &log_dir).expect("bootstrap");
    // 先放一行历史：授权采集是 tail（不重放历史），所以这行**不该**被采。
    fs::write(&input_path, "history\n").expect("write input log");

    let Some(listener) = bind_tcp_listener("127.0.0.1:0") else {
        return;
    };
    let port = listener.local_addr().expect("listener addr").port();
    // 两轮采集各自开一条连接，服务端收两条并拼起来。
    let server = thread::spawn(move || {
        let mut collected = String::new();
        for _ in 0..2 {
            let (mut socket, _) = listener.accept().expect("accept");
            socket
                .set_read_timeout(Some(FAKE_SERVER_READ_TIMEOUT))
                .expect("set timeout");
            let mut buf = Vec::new();
            let mut chunk = [0u8; 128];
            loop {
                match socket.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    Err(_) => break,
                }
            }
            collected.push_str(&String::from_utf8(buf).expect("utf8 payload"));
        }
        collected
    });

    let config = standalone_config_with_tcp_output(&root, "127.0.0.1", port, "line");
    // 配置里**没有**任何 file_inputs：本用例要证明采集完全来自授权工作。
    let work = granted_work(
        "CrashPanic",
        "collect_logs",
        "FileGlob",
        input_path.to_str().expect("utf8 path"),
    );
    let run = || {
        daemon::run_once_with_work(
            &daemon::DaemonLoop {
                config: &config,
                exec_bin: &test_exec_bin(&root),
                upgrader_bin: ::std::path::Path::new(""),
                config_dir: ::std::path::Path::new(""),
            },
            &work,
        )
        .expect("daemon run once")
    };

    run();
    fs::write(&input_path, "history\nfrom-work\n").expect("append input log");
    run();

    let payload = server.join().expect("join server");
    assert!(
        payload.contains(" LOGRAW: from-work"),
        "授权工作应当采到新增行：{payload}"
    );
    assert!(
        !payload.contains(" LOGRAW: history"),
        "授权采集不重放历史（tail）：{payload}"
    );
    // 授权派活的输入把**来源身份**带进帧：这是「这条来自哪个面」唯一的依据 ——
    // 正文规则没写时 `category` 恒为泛化的 `agent.log`，两个面一起跑就分不出来了。
    assert!(
        payload.contains(r#""family":"CrashPanic","unit":"unit-CrashPanic""#),
        "授权采集要把面与目录单元带进帧：{payload}"
    );
    // 工作折算出的输入 id 带 `work-` 前缀，checkpoint 建在这个名字上。
    let checkpoint_path = wist_agentd::state_store::log_checkpoints::path_for(
        &state_dir,
        "work-CrashPanic-unit-CrashPanic",
    );
    assert!(checkpoint_path.exists(), "{}", checkpoint_path.display());
    assert!(!root.join("log").join("wist-records.ndjson").exists());
}

#[cfg(unix)]
#[test]
fn daemon_run_once_replays_spool_when_tcp_output_recovers() {
    let root = temp_dir("daemon-file-input-tcp-replay");
    let run_dir = root.join("run");
    let state_dir = root.join("state");
    let log_dir = root.join("log");
    let input_path = root.join("app.log");
    bootstrap::initialize(&root, &run_dir, &state_dir, &log_dir).expect("bootstrap");
    // 授权采集是 tail：第一轮只建立位点（此时上行不可达，但没有记录可 spool）。
    fs::write(&input_path, "").expect("create empty input log");

    let Some(reserved) = bind_tcp_listener("127.0.0.1:0") else {
        return;
    };
    let port = reserved.local_addr().expect("listener addr").port();
    drop(reserved);

    let work = granted_log_work(
        "Test",
        vec![log_unit("app", input_path.to_str().expect("utf8 path"))],
    );
    let failing_config = standalone_config_with_tcp_output(&root, "127.0.0.1", port, "line");
    run_once_with(&root, &failing_config, &work);

    // 第二轮：有记录要发但上行不可达 → 全部进 spool。
    fs::write(&input_path, "first\nsecond\n").expect("write input log");
    let first_snapshot = run_once_with(&root, &failing_config, &work);
    let spool_path = root
        .join("state")
        .join("spool")
        .join("logs")
        .join("work-Test-app.ndjson");
    let spooled = fs::read_to_string(&spool_path).expect("read spool");

    assert_eq!(
        first_snapshot.state,
        wist_agentd::self_observability::DaemonWorkState::Active
    );
    assert!(spooled.contains("\"body\":\"first\\n\""));
    assert!(spooled.contains("\"body\":\"second\\n\""));

    fs::write(&input_path, "first\nsecond\nthird\n").expect("append third line");
    let Some(listener) = bind_tcp_listener(&format!("127.0.0.1:{port}")) else {
        return;
    };
    let server = thread::spawn(move || {
        let (mut socket, _) = listener.accept().expect("accept");
        socket
            .set_read_timeout(Some(FAKE_SERVER_READ_TIMEOUT))
            .expect("set timeout");
        let mut buf = Vec::new();
        let mut chunk = [0u8; 128];
        loop {
            match socket.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                Err(err)
                    if matches!(
                        err.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    break;
                }
                Err(err) => panic!("read tcp payload: {err}"),
            }
        }
        String::from_utf8(buf).expect("utf8 payload")
    });

    let recovered_config = standalone_config_with_tcp_output(&root, "127.0.0.1", port, "line");
    let second_snapshot = run_once_with(&root, &recovered_config, &work);
    let payload = server.join().expect("join server");
    let checkpoint_path =
        wist_agentd::state_store::log_checkpoints::path_for(&state_dir, "work-Test-app");
    let checkpoint: TestLogCheckpointState = read_json(&checkpoint_path).expect("read checkpoint");

    assert_eq!(
        second_snapshot.state,
        wist_agentd::self_observability::DaemonWorkState::Active
    );
    assert_eq!(
        raw_body_sections(&payload),
        vec![
            "first".to_string(),
            "second".to_string(),
            "third".to_string()
        ]
    );
    assert!(!spool_path.exists());
    assert_eq!(checkpoint.files.len(), 1);
    assert_eq!(
        checkpoint.files[0].checkpoint_offset,
        "first\nsecond\nthird\n".len() as u64
    );
}

#[cfg(unix)]
#[test]
fn daemon_run_once_exposes_paused_input_and_recovers_in_health_snapshot() {
    let root = temp_dir("daemon-file-input-pause");
    let run_dir = root.join("run");
    let state_dir = root.join("state");
    let log_dir = root.join("log");
    let input_path = root.join("app.log");
    bootstrap::initialize(&root, &run_dir, &state_dir, &log_dir).expect("bootstrap");
    // 授权采集是 tail：先给空文件建立位点（此时没有记录可 spool）。
    fs::write(&input_path, "").expect("create empty input log");

    // 预留一个端口后立即释放，模拟 TCP 输出不可达，从而触发 spool。
    let Some(reserved) = bind_tcp_listener("127.0.0.1:0") else {
        return;
    };
    let port = reserved.local_addr().expect("listener addr").port();
    drop(reserved);

    let work = granted_log_work(
        "Test",
        vec![log_unit("app", input_path.to_str().expect("utf8 path"))],
    );
    let mut failing_config = standalone_config_with_tcp_output(&root, "127.0.0.1", port, "line");
    // 任意非空 spool 都视为超限，便于固定背压路径。
    failing_config.telemetry.logs.spool_max_bytes = 1;
    run_once_with(&root, &failing_config, &work);

    // 写入两行：尚无 spool，先落 spool，不进入暂停。
    fs::write(&input_path, "first\nsecond\n").expect("write input log");
    let first_snapshot = run_once_with(&root, &failing_config, &work);
    assert!(first_snapshot.paused_inputs.is_empty());

    // 再一轮：spool 已存在且上报仍不通，进入暂停，健康快照应暴露该输入。
    let paused_snapshot = run_once_with(&root, &failing_config, &work);
    assert_eq!(
        paused_snapshot.paused_inputs,
        vec!["work-Test-app".to_string()]
    );

    // 恢复：TCP 可连后 spool 回放成功，退出暂停。
    let Some(listener) = bind_tcp_listener(&format!("127.0.0.1:{port}")) else {
        return;
    };
    let server = thread::spawn(move || {
        let (mut socket, _) = listener.accept().expect("accept");
        socket
            .set_read_timeout(Some(FAKE_SERVER_READ_TIMEOUT))
            .expect("set timeout");
        let mut buf = Vec::new();
        let mut chunk = [0u8; 128];
        loop {
            match socket.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                Err(err)
                    if matches!(
                        err.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    break;
                }
                Err(err) => panic!("read tcp payload: {err}"),
            }
        }
        String::from_utf8(buf).expect("utf8 payload")
    });

    let recovered_config = standalone_config_with_tcp_output(&root, "127.0.0.1", port, "line");
    let recovered_snapshot = run_once_with(&root, &recovered_config, &work);
    let _payload = server.join().expect("join server");

    assert!(recovered_snapshot.paused_inputs.is_empty());
}

#[cfg(unix)]
#[test]
fn daemon_restart_recovers_checkpoint_without_loss_or_duplication() {
    let root = temp_dir("daemon-restart");
    let run_dir = root.join("run");
    let state_dir = root.join("state");
    let log_dir = root.join("log");
    let input_path = root.join("app.log");
    bootstrap::initialize(&root, &run_dir, &state_dir, &log_dir).expect("bootstrap");

    let first_lines = "first\nsecond\n";
    // 授权采集是 tail：首轮在空文件上建立位点。
    fs::write(&input_path, "").expect("create empty log");

    let config = standalone_config_with_file_output(&root);
    let work = granted_log_work(
        "Test",
        vec![log_unit("app", input_path.to_str().expect("utf8 path"))],
    );

    // 第一轮：只建立位点（此时还没写入任何内容）。
    run_once_with(&root, &config, &work);

    // 第二轮：首次真正采到内容，并把 checkpoint 持久化到磁盘。
    fs::write(&input_path, first_lines).expect("write initial log");
    run_once_with(&root, &config, &work);

    // 崩溃窗口：进程已退出（不优雅停机），但源文件仍在增长。
    let second_lines = "third\nfourth\n";
    fs::write(&input_path, format!("{first_lines}{second_lines}")).expect("append after crash");

    // 重启：新的一次 run（全新运行时）从持久化 checkpoint 恢复，只读新增行。
    run_once_with(&root, &config, &work);

    // 不丢不重：四行各恰好一次、顺序正确。
    let output_path = root.join("log").join("wist-records.ndjson");
    let output = fs::read_to_string(&output_path).expect("read output");
    let bodies: Vec<String> = output
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            let record: TelemetryRecord = serde_json::from_str(line).expect("parse record");
            record.body
        })
        .collect();

    assert_eq!(bodies, vec!["first\n", "second\n", "third\n", "fourth\n"]);

    // checkpoint 最终偏移覆盖全部内容，确认无回退。
    let checkpoint_path =
        wist_agentd::state_store::log_checkpoints::path_for(&state_dir, "work-Test-app");
    let checkpoint: TestLogCheckpointState = read_json(&checkpoint_path).expect("read checkpoint");
    assert_eq!(
        checkpoint.files[0].checkpoint_offset,
        (first_lines.len() + second_lines.len()) as u64
    );
}

/// 本机手工源（`telemetry.logs.file_inputs`）**已废弃**：配置里写了也不再采。
///
/// 为什么改：采集路径统一由网关派活（`Control.Agent.Work`）决定，本机再配一遍只会制造“配了、
/// 也以为在采、其实没人管”的错觉（0.18.5）。这条用例原本验证“配置里的手工源会被采集”，
/// 该语义在废弃之后已不成立 —— 现在钉住的是**新语义**：它既不上送、也不建 checkpoint / spool。
#[cfg(unix)]
#[test]
fn daemon_run_once_ignores_deprecated_configured_file_input() {
    let root = temp_dir("daemon-deprecated-file-input");
    let run_dir = root.join("run");
    let state_dir = root.join("state");
    let log_dir = root.join("log");
    let input_path = root.join("app.log");
    bootstrap::initialize(&root, &run_dir, &state_dir, &log_dir).expect("bootstrap");
    fs::write(&input_path, "first\nsecond\n").expect("write input log");

    // 配置里写了手工源，但没有任何授权：这条输入不该被任何路径采到。
    let config = standalone_config_with_file_input(&root, &input_path);
    daemon::run_once(&daemon::DaemonLoop {
        config: &config,
        exec_bin: &test_exec_bin(&root),
        upgrader_bin: ::std::path::Path::new(""),
        config_dir: ::std::path::Path::new(""),
    })
    .expect("daemon run once");

    assert!(
        !root.join("log").join("wist-records.ndjson").exists(),
        "已废弃的手工源不该产生任何记录"
    );
    assert!(
        !wist_agentd::state_store::log_checkpoints::path_for(&state_dir, "app").exists(),
        "已废弃的手工源不该建 checkpoint"
    );
    assert!(
        !state_dir
            .join("spool")
            .join("logs")
            .join("app.ndjson")
            .exists(),
        "已废弃的手工源不该产生 spool"
    );
}

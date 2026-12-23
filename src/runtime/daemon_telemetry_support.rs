use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::config::agent_config::{AgentConfig, LogFileInputSection, LogsOutputSection};
use wist_api::uplink::AgentUplinkGrant;

use crate::telemetry::logs::InputOrigin;
use crate::telemetry::logs::files::file_handles::DEFAULT_MAX_OPEN_HANDLES;
use crate::telemetry::logs::files::file_reader::ReadLimits;
use crate::telemetry::logs::files::file_watcher::StartupPosition;
use crate::telemetry::logs::files::{
    DEFAULT_MAX_FILES_PER_INPUT, DEFAULT_MAX_NEW_FILES_PER_TICK, DEFAULT_RESCAN_INTERVAL_MS,
    FileInputConfig, ProcessOutcome,
};
use crate::telemetry::logs::gate::Withheld;
use crate::telemetry::logs::multiline::MultilineMode;
use crate::telemetry::spool;
use crate::telemetry::warp_parse::RecordSink;

use super::{TelemetryFailure, TelemetryFailureKind};

pub(super) const SPOOL_REPLAY_BATCH_SIZE: usize = 128;

/// 给 socket / spool / WAL / 状态文件留的 fd 余量（不进工作集预算）。
const FD_HEADROOM: u64 = 128;
/// nofile 小到连「句柄表 + 余量」都装不下时，不再按它压工作集：
/// 那种环境本身就不具有运行采集器的条件，压到 1 只会把问题变成“什么也采不到”。
const MIN_USABLE_NOFILE: u64 = 64;

/// 进程的 `RLIMIT_NOFILE` 软上限（拿不到返回 `None`）。
fn nofile_soft_limit() -> Option<u64> {
    #[cfg(unix)]
    {
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `getrlimit` 只写传入的结构体，不读其它进程内存。
        if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } == 0 {
            return Some(limit.rlim_cur);
        }
    }
    None
}

/// 每 input 的工作集上限：配置值 与「nofile 扣掉保留量后的一半」取小。
///
/// 为什么要除以 2：一拍内的峰值 ≈ 上一拍保留的句柄（≤ 512）+ 本轮新打开的句柄。
/// 只保证 `inputs × max_files ≤ nofile` 不够，必须再给保留量留出同样多的空间。
pub(super) fn effective_max_files(
    configured: usize,
    input_count: usize,
    soft_nofile: Option<u64>,
) -> usize {
    let configured = configured.max(1);
    let Some(soft) = soft_nofile else {
        return configured;
    };
    let reserved = DEFAULT_MAX_OPEN_HANDLES as u64 + FD_HEADROOM;
    let usable = soft.saturating_sub(reserved);
    if usable < MIN_USABLE_NOFILE {
        // 上限本身就不够：压工作集救不了，保持配置值并由 `event=NofileBudget` 暴露。
        return configured;
    }
    let per_input = (usable / input_count.max(1) as u64 / 2).max(1);
    configured.min(per_input as usize)
}

/// 本拍实际用的工作集上限（读取进程事实），必要时打一条 `event=NofileBudget`。
pub(super) fn effective_max_files_for(config: &AgentConfig, input_count: usize) -> usize {
    let configured = configured_max_files(config);
    let soft = nofile_soft_limit();
    let effective = effective_max_files(configured, input_count, soft);
    note_nofile_budget(configured, input_count, effective, soft);
    effective
}

/// 配置里的工作集上限（`0` = 回退到单 input 的默认值）。
pub(super) fn configured_max_files(config: &AgentConfig) -> usize {
    if config.telemetry.logs.max_working_set == 0 {
        DEFAULT_MAX_FILES_PER_INPUT
    } else {
        config.telemetry.logs.max_working_set
    }
}

static LAST_LOGGED_BUDGET: AtomicUsize = AtomicUsize::new(usize::MAX);

/// 工作集被 nofile 压低时报告一次（值变化才报，避免每 tick 刷屏）。
fn note_nofile_budget(configured: usize, input_count: usize, effective: usize, soft: Option<u64>) {
    if effective >= configured {
        return;
    }
    if LAST_LOGGED_BUDGET.swap(effective, Ordering::Relaxed) == effective {
        return;
    }
    log::warn!(
        "event=NofileBudget configured={configured} effective={effective} inputs={input_count} \
         soft={soft:?} detail=\"RLIMIT_NOFILE is too small for the configured working set; \
         raise nofile or narrow the sources\""
    );
}

/// 本轮该用哪个输出 —— 本机 `[telemetry.logs.output]` 与控制面 grant 合流后的结论。
///
/// 返回的是一份**覆盖后的 `LogsOutputSection`**，用它表达三态：
///   * `enabled = false` → **完全静默**（不读源、不写、不上送）；
///   * `enabled = true` + `kind = "file"` / `"tcp"` → 照常产出到本地文件 / 数据面 TCP。
///
/// 用「覆盖后的配置段」而不是另造一个枚举：下游的 sink 构建、分帧升级、kind 校验（未知
/// kind → `InvalidOutput`）全都按 `LogsOutputSection` 工作，覆盖后原地复用，行为与从前一致。
///
/// 生效规则（控制面 grant 优先于本机配置，严格按契约语义）：
///   1. 未下发（`None`：未入网 / 旧网关 404 / 网络失败 / 解析失败）→ 用本机配置；
///   2. 下发 `enabled = false` → 静默；
///   3. 下发 `enabled = true` 且带 `host`/`port` → **强制** `tcp(host, port)`，覆盖本机 `kind`
///      （本机即使是 `file` 也改成 tcp，`enabled` 也随之上开）；
///   4. 下发 `enabled = true` 但没给目标 → 沿用本机 `kind`（本机 `enabled = false` 则仍静默）。
///
/// 注意 `kind` 与 `enabled` 正交：grant 只改「写到哪」（`kind`/目标），不改「怎么分帧」
/// （TCP 上送固定 `len`，见 `telemetry/warp_parse.rs`；配置里的 `line` 会被升级并提示一次）。
pub fn effective_output(
    config: &AgentConfig,
    grant: Option<&AgentUplinkGrant>,
) -> LogsOutputSection {
    let mut output = config.telemetry.logs.output.clone();

    if let Some(grant) = grant {
        if !grant.enabled {
            // 控制面明确关掉：总闸归零，与 kind 无关。
            output.enabled = false;
            return output;
        }
        if let Some((host, port)) = grant.target() {
            // 强制 tcp：覆盖本机 kind（本机 file 也改 tcp）与目标；enabled 随之上开。
            output.enabled = true;
            output.kind = "tcp".to_string();
            output.tcp.addr = host.to_string();
            output.tcp.port = port;
            return output;
        }
        // enabled 但没给目标：沿用本机 kind，继续往下按本机总闸判定。
    }

    // 本机总闸：与 kind 正交，false 即静默。
    if !output.enabled {
        return output;
    }
    output
}

pub(super) async fn replay_spool_only<S: RecordSink>(
    config: &AgentConfig,
    input: &LogFileInputSection,
    sink: &mut S,
) -> io::Result<Option<ProcessOutcome>> {
    let spool_path = spool_path_for(config, input);
    if !spool::has_records_async(&spool_path).await? {
        return Ok(None);
    }

    let replayed = spool::replay_records_async(&spool_path, sink, SPOOL_REPLAY_BATCH_SIZE).await?;
    Ok(Some(ProcessOutcome::spool_replay_only(replayed)))
}

/// 测试 / 默认路径：工作集上限取配置值（生产路径按本拍 fd 预算走
/// [`build_file_input_config_with_cap`]）。
#[cfg(test)]
pub(super) fn build_file_input_config(
    config: &AgentConfig,
    input: &LogFileInputSection,
    source_path: PathBuf,
    origin: &InputOrigin,
) -> FileInputConfig {
    build_file_input_config_with_cap(
        config,
        input,
        source_path,
        origin,
        configured_max_files(config),
    )
}

/// 同 [`build_file_input_config`]，但工作集上限由调用方按本拍的 fd 预算给出。
pub(super) fn build_file_input_config_with_cap(
    config: &AgentConfig,
    input: &LogFileInputSection,
    source_path: PathBuf,
    origin: &InputOrigin,
    max_files: usize,
) -> FileInputConfig {
    FileInputConfig {
        agent_id: config
            .agent
            .agent_id
            .clone()
            .unwrap_or_else(|| "unknown".to_string()),
        input_id: input.input_id.clone(),
        // 节点名是本机事实：k8s 容器日志的身份里需要它，而路径里没有。
        // 按输入取一次（一个 tick 一个来源一次），不缓存：它与 `/etc/hostname` 同源，
        // 改主机名后不需要重启 agent 才能生效。
        node_name: crate::discovery::host::default_host_name(),
        origin: origin.clone(),
        source_path,
        exclude_globs: input.exclude_globs.clone(),
        suffixes: input.suffixes.clone(),
        filters: input.filters.clone(),
        drop_if_contains: input.drop_if_contains.clone(),
        max_files: max_files.max(1),
        max_new_files: DEFAULT_MAX_NEW_FILES_PER_TICK,
        max_tracked_files: config.telemetry.logs.max_tracked_files.max(1),
        rescan_interval_ms: DEFAULT_RESCAN_INTERVAL_MS,
        discovery_mode: config.telemetry.logs.discovery_mode.clone(),
        discovery_slo_ms: config.telemetry.logs.discovery_slo_ms,
        discovery_max_interval_ms: config.telemetry.logs.discovery_max_interval_ms,
        scan_tick_budget_ms: config.telemetry.logs.scan_tick_budget_ms,
        stat_rate_ceiling: config.telemetry.logs.stat_rate_ceiling,
        state_dir: PathBuf::from(&config.paths.state_dir),
        spool_path: spool_path_for(config, input),
        startup_position: startup_position_for(input),
        multiline_mode: multiline_mode_for(input),
        in_memory_budget_bytes: config.telemetry.logs.in_memory_buffer_bytes as usize,
        read_limits: ReadLimits::new(
            config.telemetry.logs.max_line_bytes as usize,
            config.telemetry.logs.max_read_bytes_per_tick as usize,
            config.telemetry.logs.max_lines_per_tick as usize,
        ),
        spool_max_bytes: config.telemetry.logs.spool_max_bytes,
    }
}

pub(super) fn invalid_output_failure(
    input: &LogFileInputSection,
    detail: String,
) -> TelemetryFailure {
    TelemetryFailure {
        kind: TelemetryFailureKind::InvalidOutput,
        input_id: input.input_id.clone(),
        path: input.path.clone(),
        detail,
        magnitude: None,
    }
}

/// 路径本机不存在。**不是采集失败**：采集目录里的来源是跨发行版的
/// （`/var/log/messages` 只在 RHEL 系），Ubuntu 上缺一个文件很常见。
///
/// 面级不算失败（见 `collection_health::severity`），但这仍然是一条**原因**：
/// 现场要能回答“这个面到底采了哪几个文件、哪些本机没有”。
pub(super) fn missing_input_failure(input: &LogFileInputSection) -> TelemetryFailure {
    TelemetryFailure {
        kind: TelemetryFailureKind::SourceAbsent,
        input_id: input.input_id.clone(),
        path: input.path.clone(),
        detail: "本机没有这个路径（不适用；不是采集故障）".to_string(),
        magnitude: None,
    }
}

/// 这份输入的**目标形态**采集端今天能不能处理；不能就返回该报的失败。
///
/// 为什么单独一条（不复用 [`missing_input_failure`]）：
///   那个说的是“路径不存在”（去查权限/拼写），这个是“这种目标形态还没实现”
///   （去改成显式绝对路径 / 单层 glob）——两句话把人引向不同的下一步。
pub(super) fn unsupported_target(input: &LogFileInputSection) -> Option<TelemetryFailure> {
    let target = input.path.as_str();
    // `**` 没实现：先扫固定前缀目录、`*` 不跨目录。放在这里拒，是为了报「形态不支持」
    // 而不是让文件族处理器每轮抛一次 InvalidInput（那会被当成目录不可读）。
    let shape_ok = if cfg!(windows)
        && crate::telemetry::logs::files::glob_match::is_windows_file_target(target)
    {
        true
    } else {
        target.starts_with('/') && !target.contains('~') && !target.contains("**")
    };
    if shape_ok {
        return None;
    }
    Some(TelemetryFailure {
        kind: TelemetryFailureKind::MissingInput,
        input_id: input.input_id.clone(),
        path: input.path.clone(),
        detail: "target must be an absolute path without `**` \
                 (single-level globs are supported; `~`, relative paths and recursive globs are not)"
            .to_string(),
        magnitude: None,
    })
}

/// 把一次 io 错误分类成采集失败的性质。
///
/// 只认**错误码**，不认错误文本：Windows 的文案是本地化的，中文系统上"拒绝访问"与
/// "另一个程序正在使用此文件"是两句话，但 5 与 32 是稳定的。
pub(crate) fn io_failure_kind(err: &std::io::Error) -> TelemetryFailureKind {
    match err.raw_os_error() {
        // ERROR_ACCESS_DENIED / EACCES
        Some(5) | Some(13) => TelemetryFailureKind::Permission,
        // ERROR_SHARING_VIOLATION（Windows 独占打开）
        Some(32) => TelemetryFailureKind::SharingViolation,
        _ => TelemetryFailureKind::ProcessingFailed,
    }
}

/// 由 io 错误构造失败：种类按错误码分，`detail` 保留原文。
pub(super) fn io_failure(input: &LogFileInputSection, err: &std::io::Error) -> TelemetryFailure {
    TelemetryFailure {
        kind: io_failure_kind(err),
        input_id: input.input_id.clone(),
        path: input.path.clone(),
        detail: err.to_string(),
        magnitude: None,
    }
}

pub(super) fn processing_failure(input: &LogFileInputSection, detail: String) -> TelemetryFailure {
    TelemetryFailure {
        kind: TelemetryFailureKind::ProcessingFailed,
        input_id: input.input_id.clone(),
        path: input.path.clone(),
        detail,
        magnitude: None,
    }
}

/// 记录已进 spool（等重发），但**写出口**这一步失败了。
///
/// **身份必须稳定**：同一次出口故障在一次 tick 里可能以两种形态被看到 —— 先行上送的指标
/// 把连接打进退避后，日志侧看到 `tcp uplink in backoff`；而没有指标的 tick 真的去连，看到
/// `Connection refused`。把这种易变的原文放进 `detail`，两者就成了**两个签名**、交替重报
/// （实测退化成每 tick 一行）。所以：
///   * `detail` 用**固定**身份串（同一次出口故障永远同一行）；
///   * 目标与底层原因（含 `host:port`）放 `magnitude` —— 会变、不参与签名，但照常打出来。
///
/// `spooled` 为 `None` = 本次不是「直发失败入 spool」，而是回放阶段失败（记录本就在 spool 里）。
pub(super) fn uplink_failure(
    input: &LogFileInputSection,
    raw_detail: &str,
    spooled: Option<usize>,
) -> TelemetryFailure {
    let magnitude = match spooled {
        Some(spooled) => format!("records={spooled} cause={raw_detail}"),
        None => format!("cause={raw_detail}"),
    };
    TelemetryFailure {
        kind: TelemetryFailureKind::OutputWriteFailed,
        input_id: input.input_id.clone(),
        path: input.path.clone(),
        detail: "output write failed; records buffered to spool".to_string(),
        magnitude: Some(magnitude),
    }
}

/// 有记录因**内容不全**被挡下。什么都没挡下就返回 `None`。
///
/// 身份用 `Withheld::detail`（稳定，参与去重），量用 `Withheld::magnitude`（会变，不参与）。
pub(super) fn withheld_failure(
    input: &LogFileInputSection,
    withheld: &Withheld,
) -> Option<TelemetryFailure> {
    if withheld.is_empty() {
        return None;
    }
    Some(TelemetryFailure {
        kind: TelemetryFailureKind::RecordWithheld,
        input_id: input.input_id.clone(),
        path: input.path.clone(),
        detail: withheld.detail(),
        magnitude: Some(withheld.magnitude()),
    })
}

/// 文件族工作集触顶：**本轮新文件挤不下**（不是“没匹配”，也不是“历史文件占位”）。
///
/// `detail` 必须稳定（去重按 `kind|input_id|path|detail`）：同一次触顶反复出现应当是同一行字；
/// 会变的量（拒绝了多少、当前跟踪多少）放 `magnitude`。
pub(super) fn capacity_failure(
    input: &LogFileInputSection,
    capacity: &crate::telemetry::logs::files::file::FamilyCapacity,
) -> TelemetryFailure {
    TelemetryFailure {
        kind: TelemetryFailureKind::CapacityExceeded,
        input_id: input.input_id.clone(),
        path: input.path.clone(),
        detail: format!(
            "file family working set reached max_files={} ; new files are deferred \
             (raise max_working_set or narrow the pattern)",
            capacity.max_files
        ),
        magnitude: Some(format!(
            "refused={} tracked={}",
            capacity.refused, capacity.tracked
        )),
    }
}

/// 「读得比写得慢」：连续多拍把追平时间片用尽。
///
/// 这是本机唯一能区分「安静」与「追不上」的信号 —— 两者在吞吐上看着都是“有数据在进”。
///
/// `detail` 必须**稳定**（去重按 `kind|input_id|path|detail`）：这是同一个问题的反复出现，
/// 应该是同一行字；会变的量（几拍、几批、多少行、片多长）全放 `magnitude`。
pub(super) fn catchup_stall_failure(
    input: &LogFileInputSection,
    consecutive_ticks: u32,
    batches: usize,
    read_lines: usize,
    slice_ms: u64,
    spent_ms: u64,
    lag_bytes: Option<u64>,
) -> TelemetryFailure {
    let mut magnitude = format!(
        "consecutive_ticks={consecutive_ticks} spent_ms={spent_ms} batches={batches} read_lines={read_lines} slice={slice_ms}ms"
    );
    // 真正的落后量只在 > 0 时有意义（饱和型输入的让位时刻 lag ≈ 0）；文件族干脆没有。
    if let Some(lag_bytes) = lag_bytes {
        magnitude.push_str(&format!(" lag_bytes={lag_bytes}"));
    }
    TelemetryFailure {
        kind: TelemetryFailureKind::CatchupStalled,
        input_id: input.input_id.clone(),
        path: input.path.clone(),
        detail: "catchup slice exhausted on consecutive ticks; this input cannot drain the file within its share              of a tick (the writer outpaces the reader)"
            .to_string(),
        magnitude: Some(magnitude),
    }
}

pub(super) fn spool_paused_reason(spool_bytes: u64) -> String {
    format!("spool over limit ({spool_bytes} bytes); source read paused")
}

/// 按 `drop_if_contains` 丢掉噪音行的自观测记录。
///
/// `detail` 必须**稳定**（去重按 `kind|input_id|path|detail`）：同一份配置持续丢噪音只该报一次；
/// 丢了多少放 `magnitude`（它会变）。
pub(super) fn noise_dropped_failure(
    input: &LogFileInputSection,
    dropped: usize,
) -> TelemetryFailure {
    TelemetryFailure {
        kind: TelemetryFailureKind::NoiseDropped,
        input_id: input.input_id.clone(),
        path: input.path.clone(),
        detail: "drop_if_contains matched".to_string(),
        magnitude: Some(format!("records={dropped}")),
    }
}

/// 单行超过 `max_line_bytes`，已截断提交（每行仍是一条记录）。
///
/// `detail` 稳定（去重按 `kind|input_id|path|detail`），量与上限放 `magnitude`。
/// 对 JSON Lines 这类格式，截断 = 产出一条下游永远解析不了的记录 —— 不是无害的“少几个字”。
pub(super) fn truncated_failure(input: &LogFileInputSection, lines: usize) -> TelemetryFailure {
    TelemetryFailure {
        kind: TelemetryFailureKind::TruncatedLine,
        input_id: input.input_id.clone(),
        path: input.path.clone(),
        detail: "line exceeded max_line_bytes; submitted truncated".to_string(),
        magnitude: Some(format!("lines={lines}")),
    }
}

/// 选择层剔掉文件的记录 —— 配置真的生效了 / 自动跳过了非文本 / 命中凭据黑名单 / 跳过历史存量。
///
/// `detail` 稳定（去重按 `kind|input_id|path|detail`）；量放 `magnitude`，且把
/// 配置剔除 / 敏感命中 / 非文本跳过 / 历史存量跳过 / 身份读不到 分开列 —— 五者现场含义不同：
/// `excluded` 是配置主动剔，`sensitive` 是安全兜底，`non_text` 是 `.gz` 这类正常跳过，
/// `historical` 是首扫存量且 >30 天没更新（不采），`identity_unknown` 是读 `config.v2.json` 失败。
pub(super) fn selection_filtered_failure(
    input: &LogFileInputSection,
    filtered: usize,
    sensitive: usize,
    non_text: usize,
    historical: usize,
    identity_unknown: usize,
) -> TelemetryFailure {
    TelemetryFailure {
        kind: TelemetryFailureKind::SelectionFiltered,
        input_id: input.input_id.clone(),
        path: input.path.clone(),
        detail: "selection excluded files".to_string(),
        magnitude: Some(format!(
            "excluded={filtered} sensitive={sensitive} non_text={non_text} historical={historical} identity_unknown={identity_unknown}"
        )),
    }
}

/// 多行读法下“没有头”被丢掉的行数（自观测）。
///
/// `detail` 必须**稳定**（去重按 `kind|input_id|path|detail`）：同一个读法持续丢只报一次；
/// 丢了多少放 `magnitude`（它会变）。0 行返回 `None`（正常文件不该多一行日志）。
pub(super) fn headless_lines_failure(
    input: &LogFileInputSection,
    lines: usize,
) -> Option<TelemetryFailure> {
    if lines == 0 {
        return None;
    }
    Some(TelemetryFailure {
        kind: TelemetryFailureKind::HeadlessLinesDropped,
        input_id: input.input_id.clone(),
        path: input.path.clone(),
        detail: "lines had no record header and were not sent".to_string(),
        magnitude: Some(format!("lines={lines}")),
    })
}

/// 输入对应的 spool 文件。
fn spool_path_for(config: &AgentConfig, input: &LogFileInputSection) -> PathBuf {
    spool_path_for_id(config, &input.input_id)
}

/// 按 `input_id` 算 spool 文件。
///
/// `pub(crate)` 是为了让 `investigate telemetry-health` 看**同一个**文件：
/// 调查按另一套路径去猜，只会得到“报告说没积压、采集其实在 pause”。
pub(crate) fn spool_path_for_id(config: &AgentConfig, input_id: &str) -> PathBuf {
    Path::new(&config.telemetry.logs.spool_dir).join(format!("{input_id}.ndjson"))
}

fn multiline_mode_for(input: &LogFileInputSection) -> MultilineMode {
    // 认不出的值按 `none`：配置校验（`validate`）已经拒过，这里只是不出错地兼底。
    MultilineMode::parse(&input.multiline_mode).unwrap_or(MultilineMode::None)
}

/// 启动位：`tail`（默认，只采新增）| `head`（从文件头读一遍）。
///
/// 认不出的值一律按 `tail`：默认方向必须落在「不会把历史灌进去」那一侧。
fn startup_position_for(input: &LogFileInputSection) -> StartupPosition {
    match input.startup_position.as_str() {
        "head" => StartupPosition::Head,
        _ => StartupPosition::Tail,
    }
}

#[cfg(test)]
mod tests {

    #[cfg(test)]
    mod sharing_tests {
        use super::super::*;

        #[test]
        fn io_errors_are_classified_by_code_not_by_locale_text() {
            // 两个"打不开"的错误码，处理方向相反：5 提权、32 请对方放开共享。
            let denied = std::io::Error::from_raw_os_error(5);
            assert_eq!(io_failure_kind(&denied), TelemetryFailureKind::Permission);
            let eacces = std::io::Error::from_raw_os_error(13);
            assert_eq!(io_failure_kind(&eacces), TelemetryFailureKind::Permission);
            let sharing = std::io::Error::from_raw_os_error(32);
            assert_eq!(
                io_failure_kind(&sharing),
                TelemetryFailureKind::SharingViolation
            );
            let other = std::io::Error::from_raw_os_error(2);
            assert_eq!(
                io_failure_kind(&other),
                TelemetryFailureKind::ProcessingFailed
            );
        }

        #[test]
        fn io_failure_keeps_the_original_detail_and_input_identity() {
            let input = crate::config::agent_config::LogFileInputSection {
                input_id: "work-audit-log".to_string(),
                path: "C:\\logs\\app.log".to_string(),
                startup_position: "tail".to_string(),
                multiline_mode: "none".to_string(),
                exclude_globs: Vec::new(),
                suffixes: Vec::new(),
                filters: Default::default(),
                drop_if_contains: Vec::new(),
            };
            let failure = io_failure(&input, &std::io::Error::from_raw_os_error(32));
            assert_eq!(failure.kind, TelemetryFailureKind::SharingViolation);
            assert_eq!(failure.input_id, "work-audit-log");
            assert_eq!(failure.path, "C:\\logs\\app.log");
            assert!(!failure.detail.is_empty(), "原文要留着给排障看");
        }

        /// 真机：独占打开一个文件后，再打开它必须得到 sharing violation（32）。
        /// 这不是造出来的错误码 —— 正是 Windows 上"写方独占"的真实表现。
        #[cfg(windows)]
        #[test]
        fn an_exclusively_opened_file_yields_sharing_violation() {
            use std::os::windows::fs::OpenOptionsExt;
            let dir =
                std::env::temp_dir().join(format!("wist-agentd-sharing-{}", std::process::id()));
            std::fs::create_dir_all(&dir).expect("dir");
            let path = dir.join("exclusive.log");
            std::fs::write(&path, b"x\n").expect("write");

            // share_mode(0) = 不允许别人读/写/删，等价于"独占打开"。
            let _exclusive = std::fs::OpenOptions::new()
                .read(true)
                .share_mode(0)
                .open(&path)
                .expect("exclusive open");
            let err = std::fs::File::open(&path).expect_err("second open must fail");
            assert_eq!(
                err.raw_os_error(),
                Some(32),
                "独占打开后再打开应得到 ERROR_SHARING_VIOLATION，实际 {err:?}"
            );
            assert_eq!(
                io_failure_kind(&err),
                TelemetryFailureKind::SharingViolation
            );

            drop(_exclusive);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    use super::{
        InputOrigin, TelemetryFailureKind, Withheld, build_file_input_config,
        build_file_input_config_with_cap, capacity_failure, effective_max_files, effective_output,
        headless_lines_failure, multiline_mode_for, selection_filtered_failure,
        startup_position_for, truncated_failure, unsupported_target, uplink_failure,
        withheld_failure,
    };
    use crate::config::agent_config::{
        AgentConfig, AgentSection, ControlPlaneSection, ExecutionSection, LogFileInputSection,
        PathsSection,
    };
    use crate::telemetry::logs::files::file_watcher::StartupPosition;
    use std::path::PathBuf;
    use wist_api::uplink::AgentUplinkGrant;

    fn config_with_agent(agent_id: Option<&str>) -> AgentConfig {
        AgentConfig::new(
            AgentSection {
                agent_id: agent_id.map(str::to_string),
                environment_id: None,
                instance_name: None,
            },
            ControlPlaneSection::default(),
            PathsSection::default(),
            ExecutionSection::default(),
        )
    }

    fn input() -> LogFileInputSection {
        LogFileInputSection {
            input_id: "app".to_string(),
            path: "/var/log/app.log".to_string(),
            startup_position: "head".to_string(),
            multiline_mode: "none".to_string(),
            exclude_globs: Vec::new(),
            suffixes: Vec::new(),
            filters: Default::default(),
            drop_if_contains: Vec::new(),
        }
    }

    #[test]
    fn known_multiline_names_map_to_the_reader_modes() {
        // 目录 / 配置里的字符串 → 读法；认不出的兼底为 `none`（校验期已拒）。
        for (name, expected) in [
            (
                "none",
                crate::telemetry::logs::multiline::MultilineMode::None,
            ),
            (
                "indented",
                crate::telemetry::logs::multiline::MultilineMode::IndentedContinuation,
            ),
            (
                "mysql_slow",
                crate::telemetry::logs::multiline::MultilineMode::MysqlSlow,
            ),
            (
                "postgres_csv",
                crate::telemetry::logs::multiline::MultilineMode::PostgresCsv,
            ),
            (
                "typo",
                crate::telemetry::logs::multiline::MultilineMode::None,
            ),
        ] {
            let mut entry = input();
            entry.multiline_mode = name.to_string();
            assert_eq!(multiline_mode_for(&entry), expected, "{name}");
        }
    }

    #[test]
    fn startup_position_defaults_to_tail_and_a_typo_never_becomes_head() {
        // 默认方向必须落在“不会把历史灌进去”那一侧。
        // （本地配置里写错的值其实已在 `wist-validate` 被拒（`invalid_log_startup_position`）；
        // 这里是第二道：万一校验被绕过，也不能默默变成 head。）
        let cases = [
            ("tail", StartupPosition::Tail),
            ("", StartupPosition::Tail),
            ("head", StartupPosition::Head),
            ("typo", StartupPosition::Tail),
        ];
        for (raw, expected) in cases {
            let mut entry = input();
            entry.startup_position = raw.to_string();
            assert_eq!(startup_position_for(&entry), expected, "raw {raw:?}");
        }
    }

    #[test]
    fn a_relative_or_tilde_target_is_reported_as_such() {
        // `~` 不展开、相对路径依赖 cwd、`**` 未实现：必须报成“形态不支持”，
        // 而不是拖到下面报“路径不存在”或让文件族处理器每轮抛一次 IO 错误。
        for target in [
            "~/Library/Logs/Homebrew/*",
            "relative/app.log",
            "/var/log/**/*.log",
        ] {
            let mut entry = input();
            entry.path = target.to_string();
            let failure = unsupported_target(&entry).expect("must be rejected as unsupported");
            assert_eq!(failure.path, target);
            assert!(failure.detail.contains("absolute path"), "{failure:?}");
        }

        // 显式绝对路径、单层 glob、目录都放行：存在性 / 匹配由后面的处理器管。
        for target in [
            "/var/log/install.log",
            "/var/log/containers/*.log",
            "/var/log/postgresql",
        ] {
            let mut ok = input();
            ok.path = target.to_string();
            assert!(unsupported_target(&ok).is_none(), "{target}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_absolute_file_targets_are_not_shape_failures() {
        for target in [
            r"C:\inetpub\logs\LogFiles\W3SVC1\*.log",
            r"C:\logs\app.log",
            r"\\fileserver\share\logs\*.log",
            r"\\?\C:\very\long\logs\*.log",
            r"\\?\UNC\fileserver\share\logs\*.log",
        ] {
            let mut entry = input();
            entry.path = target.to_string();
            assert!(
                unsupported_target(&entry).is_none(),
                "{target} should reach the file reader"
            );
        }
        for target in [
            r"C:\logs\**\*.log",
            r"C:logs\*.log",
            r"\\.\C:\logs\*.log",
            r"\\server\*.log",
        ] {
            let mut entry = input();
            entry.path = target.to_string();
            assert!(
                unsupported_target(&entry).is_some(),
                "{target} should remain an unsupported target shape"
            );
        }
    }

    #[test]
    fn a_capacity_report_becomes_a_stable_failure() {
        // `detail` 稳定（去重按它），会变的量放 `magnitude`。
        use crate::telemetry::logs::files::file::FamilyCapacity;
        let mut entry = input();
        entry.path = "/var/log/containers/*.log".to_string();
        let capacity = FamilyCapacity {
            tracked: 512,
            max_files: 512,
            refused: 37,
        };
        let failure = capacity_failure(&entry, &capacity);
        assert!(failure.detail.contains("max_files=512"), "{failure:?}");
        assert_eq!(failure.magnitude.as_deref(), Some("refused=37 tracked=512"));
        let again = capacity_failure(
            &entry,
            &FamilyCapacity {
                tracked: 512,
                max_files: 512,
                refused: 5,
            },
        );
        assert_eq!(failure.detail, again.detail, "签名不含量");
    }

    /// 超长行截断的失败**身份必须稳定**：去重按 `kind|input_id|path|detail`，
    /// 量（本次截了几行）只能放 `magnitude` —— 否则每拍一个新签名、每拍多一行。
    #[test]
    fn a_truncation_report_becomes_a_stable_failure() {
        let entry = input();
        let first = truncated_failure(&entry, 1);
        let second = truncated_failure(&entry, 9);
        assert_eq!(first.kind, TelemetryFailureKind::TruncatedLine);
        assert_eq!(first.input_id, "app");
        assert_eq!(first.path, "/var/log/app.log");
        assert_eq!(
            first.detail, second.detail,
            "detail 参与去重，不能带会变的计数"
        );
        assert_eq!(first.magnitude.as_deref(), Some("lines=1"));
        assert_eq!(second.magnitude.as_deref(), Some("lines=9"));
    }

    #[test]
    fn a_headless_report_becomes_a_stable_failure() {
        // 0 行不该凭空多一行告警。
        assert!(headless_lines_failure(&input(), 0).is_none());

        let entry = input();
        let first = headless_lines_failure(&entry, 3).expect("failure");
        let later = headless_lines_failure(&entry, 40).expect("failure");
        assert_eq!(first.kind, TelemetryFailureKind::HeadlessLinesDropped);
        assert_eq!(first.input_id, "app");
        assert_eq!(first.path, "/var/log/app.log");
        assert_eq!(
            first.detail, later.detail,
            "detail 参与去重，不能带会变的计数"
        );
        assert_eq!(first.magnitude.as_deref(), Some("lines=3"));
        assert_eq!(later.magnitude.as_deref(), Some("lines=40"));
    }

    #[test]
    fn uses_configured_agent_id() {
        let config = build_file_input_config(
            &config_with_agent(Some("agent-x")),
            &input(),
            PathBuf::from("/var/log/app.log"),
            &InputOrigin::default(),
        );
        assert_eq!(config.agent_id, "agent-x");
    }

    #[test]
    fn falls_back_to_unknown_agent_id_when_not_configured() {
        let config = build_file_input_config(
            &config_with_agent(None),
            &input(),
            PathBuf::from("/var/log/app.log"),
            &InputOrigin::default(),
        );
        assert_eq!(config.agent_id, "unknown");
    }

    #[test]
    fn discovery_settings_flow_into_the_file_input_config() {
        let mut config = config_with_agent(Some("a"));
        config.telemetry.logs.discovery_mode = "legacy".to_string();
        config.telemetry.logs.discovery_slo_ms = 7_000;
        config.telemetry.logs.discovery_max_interval_ms = 900_000;
        config.telemetry.logs.scan_tick_budget_ms = 33;
        config.telemetry.logs.stat_rate_ceiling = 12_345;
        config.telemetry.logs.max_working_set = 7;
        config.telemetry.logs.max_tracked_files = 99;

        let built = build_file_input_config(
            &config,
            &input(),
            PathBuf::from("/var/log/app.log"),
            &InputOrigin::default(),
        );

        assert_eq!(built.discovery_mode, "legacy");
        assert_eq!(built.discovery_slo_ms, 7_000);
        assert_eq!(built.discovery_max_interval_ms, 900_000);
        assert_eq!(built.scan_tick_budget_ms, 33);
        assert_eq!(built.stat_rate_ceiling, 12_345);
        assert_eq!(built.max_files, 7, "max_working_set → 工作集上限");
        assert_eq!(built.max_tracked_files, 99);
    }

    #[test]
    fn working_set_shrinks_to_fit_the_nofile_budget() {
        // (1024 - (512 句柄表 + 128 余量)) / inputs / 2
        assert_eq!(effective_max_files(2048, 1, Some(1024)), 192);
        assert_eq!(effective_max_files(2048, 2, Some(1024)), 96);
        // 预算宽裕时保持配置值。
        assert_eq!(effective_max_files(2048, 1, Some(65_536)), 2048);
        assert_eq!(effective_max_files(2048, 8, Some(65_536)), 2048);
        // 拿不到 limit 就不猜。
        assert_eq!(effective_max_files(2048, 4, None), 2048);
        // 上限小到连保留量都装不下：压工作集救不了，别把采集压成 1。
        assert_eq!(effective_max_files(2048, 1, Some(256)), 2048);
        // 输入很多时也不会算出 0。
        assert!(effective_max_files(2048, 10_000, Some(1024)) >= 1);
    }

    #[test]
    fn the_effective_cap_is_applied_to_the_file_input_config() {
        let built = build_file_input_config_with_cap(
            &config_with_agent(None),
            &input(),
            PathBuf::from("/var/log/app.log"),
            &InputOrigin::default(),
            192,
        );
        assert_eq!(built.max_files, 192);
    }

    #[test]
    fn zero_working_set_falls_back_to_the_legacy_cap() {
        let mut config = config_with_agent(Some("a"));
        config.telemetry.logs.max_working_set = 0;

        let built = build_file_input_config(
            &config,
            &input(),
            PathBuf::from("/var/log/app.log"),
            &InputOrigin::default(),
        );

        assert_eq!(
            built.max_files,
            crate::telemetry::logs::files::DEFAULT_MAX_FILES_PER_INPUT
        );
    }

    #[test]
    fn the_default_config_uses_indexed_discovery() {
        // P7 默认值：目录目标走增量扫描；inotify 默认关；容量与 P7 复核值一致。
        let config = config_with_agent(Some("a"));
        let built = build_file_input_config(
            &config,
            &input(),
            PathBuf::from("/var/log/app.log"),
            &InputOrigin::default(),
        );

        assert_eq!(built.discovery_mode, "indexed");
        assert_eq!(built.max_tracked_files, 8_192);
        assert_eq!(built.max_files, 2_048);
    }

    #[test]
    fn the_declared_read_mode_becomes_the_fold_mode() {
        // 授权工作里声明的读法（或配置里的 file_inputs）读到这里就变成本轮真用的归并模式。
        // 默认必须是一行一条：它错成 `indented` 会把独立记录粘成一条（无声的内容损坏）。
        let mut input = input();
        assert_eq!(
            build_file_input_config(
                &config_with_agent(Some("a")),
                &input,
                PathBuf::from("/var/log/app.log"),
                &InputOrigin::default(),
            )
            .multiline_mode,
            crate::telemetry::logs::multiline::MultilineMode::None
        );

        input.multiline_mode = "indented".to_string();
        assert_eq!(
            build_file_input_config(
                &config_with_agent(Some("a")),
                &input,
                PathBuf::from("/var/log/app.log"),
                &InputOrigin::default(),
            )
            .multiline_mode,
            crate::telemetry::logs::multiline::MultilineMode::IndentedContinuation
        );
    }

    #[test]
    fn selection_filtered_magnitude_separates_identity_unknown() {
        // 四个量必须分开：`excluded` 是配置生效，`sensitive` 是安全兜底，
        // `non_text` 是 `.gz` 正常跳过，`identity_unknown` 是读 `config.v2.json` 失败 ——
        // 混在一起就无法判断“排除式是不是静默 no-op”或“为什么少采了”。
        let input = input();
        let failure = selection_filtered_failure(&input, 2, 1, 3, 5, 4);
        assert_eq!(failure.kind, TelemetryFailureKind::SelectionFiltered);
        assert_eq!(failure.detail, "selection excluded files");
        assert_eq!(
            failure.magnitude.as_deref(),
            Some("excluded=2 sensitive=1 non_text=3 historical=5 identity_unknown=4")
        );
        // 身份读不到、但没剔任何文件（排除式保留）也要报。
        let kept = selection_filtered_failure(&input, 0, 0, 0, 0, 1);
        assert_eq!(
            kept.magnitude.as_deref(),
            Some("excluded=0 sensitive=0 non_text=0 historical=0 identity_unknown=1")
        );
    }

    #[test]
    fn a_problem_that_only_grows_is_not_reported_again() {
        // 去重签名是 `kind|input_id|path|detail`，所以**量不能进 `detail`**：
        // 一个持续存在的病态块每 tick 的量都在变，进了 `detail` 就每 tick 算一个新问题 ——
        // 那正好毁掉"走 failure 通道蹭去重"这个选择。量交给 `magnitude`。
        use crate::runtime::daemon::runtime_state_support::{
            failure_signatures, filter_new_failures,
        };

        let input = input();
        let first = withheld_failure(
            &input,
            &Withheld {
                records: 1,
                bytes: 11_890,
            },
        )
        .expect("failure");
        let later = withheld_failure(
            &input,
            &Withheld {
                records: 1,
                bytes: 4_194_304,
            },
        )
        .expect("failure");

        let seen = failure_signatures(std::slice::from_ref(&first));
        assert!(
            filter_new_failures(std::slice::from_ref(&later), &seen).is_empty(),
            "同一个问题只是变大了，不该算新签名：{seen:?}"
        );
        // 但量确实被记下来了（只是不参与去重）。
        assert_ne!(first.magnitude, later.magnitude);
        assert!(
            later
                .magnitude
                .as_deref()
                .expect("magnitude")
                .contains("bytes=4194304")
        );
    }

    #[test]
    fn an_output_write_failure_keeps_a_stable_identity_and_puts_the_target_in_the_magnitude() {
        // 同一次出口故障在一次 tick 里可能以两种形态出现：指标先失败把连接打进退避，
        // 日志侧看到 `tcp uplink in backoff`；没有指标的 tick 真的去连，看到 `Connection refused`。
        // 两者**必须同一签名**，否则交替重报（实测退化成每 tick 一行）。
        let input = input();
        let in_backoff = uplink_failure(&input, "10.0.1.9:9000: tcp uplink in backoff", Some(3));
        let refused = uplink_failure(
            &input,
            "10.0.1.9:9000: Connection refused (os error 61)",
            Some(5),
        );

        use crate::runtime::daemon::runtime_state_support::{
            failure_signatures, filter_new_failures,
        };
        let seen = failure_signatures(std::slice::from_ref(&in_backoff));
        assert!(
            filter_new_failures(std::slice::from_ref(&refused), &seen).is_empty(),
            "同一目标、只是错误形态不同，必须是同一签名"
        );
        assert_eq!(in_backoff.detail, refused.detail, "身份串必须是固定的");

        // 目标与底层原因仍要看得见（走 magnitude）。
        assert_eq!(in_backoff.kind, TelemetryFailureKind::OutputWriteFailed);
        let magnitude = in_backoff.magnitude.as_deref().expect("magnitude");
        assert!(magnitude.contains("10.0.1.9:9000"), "{magnitude}");
        assert!(magnitude.contains("backoff"), "{magnitude}");
        assert!(magnitude.contains("records=3"), "{magnitude}");

        // 回放阶段（本轮没有入 spool 的量）也要能报，并同样保持同一身份。
        let replayed = uplink_failure(&input, "10.0.1.9:9000: tcp connect timed out", None);
        assert_eq!(replayed.detail, in_backoff.detail);
        let magnitude = replayed.magnitude.as_deref().expect("magnitude");
        assert!(magnitude.contains("timed out"), "{magnitude}");
        assert!(
            !magnitude.contains("records="),
            "回放轮没有本轮入 spool 的量：{magnitude}"
        );
    }

    #[test]
    fn nothing_withheld_means_no_failure_at_all() {
        // 什么都没挡下就不该造一条 failure：空 failure 会被当成"这个输入有问题"而进健康快照。
        assert!(withheld_failure(&input(), &Withheld::default()).is_none());
    }

    // ── 生效输出（本机配置 ⊕ 控制面 grant）────────────────────────

    fn config_with_output(kind: &str, enabled: bool) -> AgentConfig {
        let mut config = config_with_agent(Some("agent-x"));
        config.telemetry.logs.output.kind = kind.to_string();
        config.telemetry.logs.output.enabled = enabled;
        config.telemetry.logs.output.tcp.addr = "127.0.0.1".to_string();
        config.telemetry.logs.output.tcp.port = 9000;
        config
    }

    fn grant_enabled(host: &str, port: u16) -> AgentUplinkGrant {
        AgentUplinkGrant::enabled_at(host.to_string(), port, "2026-09-26T00:00:00Z".to_string())
    }

    fn standby() -> AgentUplinkGrant {
        AgentUplinkGrant::standby("2026-09-26T00:00:00Z".to_string())
    }

    #[test]
    fn without_a_grant_the_local_config_decides() {
        // 未下发（未入网 / 旧网关 404 / 网络失败）→ 用本机配置，一字不改。
        let config = config_with_output("file", true);
        let resolved = effective_output(&config, None);
        assert!(resolved.enabled);
        assert_eq!(resolved.kind, "file");
        assert_eq!(resolved.file.path, config.telemetry.logs.output.file.path);
    }

    #[test]
    fn a_standby_grant_silences_the_output() {
        // 控制面明确关掉：不管本机 kind 是什么，总闸归零。
        let config = config_with_output("tcp", true);
        let resolved = effective_output(&config, Some(&standby()));
        assert!(!resolved.enabled);
    }

    #[test]
    fn an_enabled_grant_with_a_target_forces_tcp_over_the_local_kind() {
        // 本机 kind = file，grant 给了目标 → 强制 tcp(host, port)，覆盖本机 kind。
        let config = config_with_output("file", true);
        let resolved = effective_output(&config, Some(&grant_enabled("dp.example", 9100)));
        assert!(resolved.enabled);
        assert_eq!(resolved.kind, "tcp");
        assert_eq!(resolved.tcp.addr, "dp.example");
        assert_eq!(resolved.tcp.port, 9100);
    }

    #[test]
    fn an_enabled_grant_with_a_target_also_overrides_a_locally_disabled_gate() {
        // grant 优先于本机总闸：本机 enabled=false 也挡不住控制面的 enabled=true + 目标。
        let config = config_with_output("file", false);
        let resolved = effective_output(&config, Some(&grant_enabled("dp.example", 9100)));
        assert!(resolved.enabled);
        assert_eq!(resolved.kind, "tcp");
    }

    #[test]
    fn an_enabled_grant_without_a_target_follows_the_local_kind() {
        // enabled 但没给目标：沿用本机 kind（本机 file 就仍是 file）。
        let config = config_with_output("file", true);
        let mut grant = grant_enabled("ignored.example", 1);
        grant.host = None;
        grant.port = None;
        grant.enabled = true;
        let resolved = effective_output(&config, Some(&grant));
        assert!(resolved.enabled);
        assert_eq!(resolved.kind, "file");
    }

    #[test]
    fn a_locally_disabled_gate_silences_the_output_without_a_grant() {
        // 本机总闸：与 kind 正交，false 即静默。
        let config = config_with_output("tcp", false);
        let resolved = effective_output(&config, None);
        assert!(!resolved.enabled);
    }

    #[test]
    fn an_enabled_grant_without_a_target_respects_a_locally_disabled_gate() {
        // 契约 §3 第 4 行括号里的子句：`enabled = true` 但没给目标 → 沿用本机 kind；
        // 而**本机总闸关着**时仍是静默 —— grant 的 `enabled` 只表示「控制面允许」，
        // 没有目标就不构成一次有效的目标覆盖，不该把本机总闸撬开。
        let config = config_with_output("file", false);
        let mut grant = grant_enabled("ignored.example", 1);
        grant.host = None;
        grant.port = None;
        let resolved = effective_output(&config, Some(&grant));
        assert!(!resolved.enabled, "没有目标时不得攤开本机总闸");
    }
}

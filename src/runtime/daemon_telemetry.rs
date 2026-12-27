use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::config::agent_config::{
    AgentConfig, LogFileInputSection, LogsOutputSection, LogsSection,
};
use wist_shared::time::now_rfc3339;

use crate::control::work::{AppliedWorkGrant, WorkExporterRun};
use crate::state_store::log_seq_state;
use crate::telemetry::exporters;
use crate::telemetry::logs::InputOrigin;
use crate::telemetry::logs::files::file::FamilyCapacity;
use crate::telemetry::logs::files::{
    FileFamilyProcessor, FileInputProcessor, LogFileHandles, ProcessOutcome, is_family_target,
};
use crate::telemetry::logs::gate::Withheld;
use crate::telemetry::warp_parse::{
    RecordSink, SinkIdentity, TelemetryRecordSink, uplink_write_detail,
};

#[path = "daemon_telemetry_support.rs"]
mod support;

use support::{
    build_file_input_config_with_cap, capacity_failure, catchup_stall_failure,
    effective_max_files_for, headless_lines_failure, invalid_output_failure, io_failure,
    missing_input_failure, noise_dropped_failure, processing_failure, replay_spool_only,
    selection_filtered_failure, spool_paused_reason, truncated_failure, unsupported_target,
    uplink_failure, withheld_failure,
};

// 生效输出解析要给主循环用（它在短路前算），所以在同一层再导出一次；
// `pub(crate)` 也让 `doctor` 复用同一套判定（工具说一套、进程做一套是没有意义的）。
pub(crate) use support::effective_output;
/// 供采集失败分类复用（测试也从这里取，避免两处各判一次）。
#[cfg(all(test, windows))]
pub(crate) use support::io_failure_kind;
/// 调查（`telemetry-health`）复用同一条 spool 路径：两处各写一份迟早会漂。
pub(crate) use support::spool_path_for_id;

#[derive(::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Reporting", module = "Reporting.Health")]
pub(super) struct TelemetryTick {
    pub(super) outcomes: Vec<ProcessOutcome>,
    pub(super) failures: Vec<TelemetryFailure>,
    /// 本 tick 处于暂停（spool 超限）的输入，作为“当前状态事实”供 daemon 跨 tick 差值。
    pub(super) notifications: Vec<TelemetryWorkState>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TelemetryFailureKind {
    /// 目标路径本机**根本没有**（发行版差异 / 未安装 / 服务未部署）。
    ///
    /// **不是故障**：采集目录里的来源是跨发行版的（`/var/log/messages` 只在 RHEL 系、
    /// `/var/log/secure` 与 `/var/log/sudo.log` 同理），把它们当失败会让每台 Ubuntu
    /// 永久带 4 个黄灯，训练运维忽略颜色。面级不算失败；**仍然作为一条原因上报**
    /// （现场要能回答“这个面到底采了哪几个文件”）。
    SourceAbsent,
    /// 目标形态/路径不合法（`~`、相对路径、`**`）—— 这是**配置错误**，不是“本机没有”。
    MissingInput,
    /// 打不开文件：**权限不足**（`ERROR_ACCESS_DENIED` = 5 / `EACCES`）。
    ///
    /// 与 [`Self::ProcessingFailed`] 分开：这条的处理动作是"提权"，不是"看日志找 bug"。
    Permission,
    /// 打不开文件：**写方以独占方式打开了它**（Windows `ERROR_SHARING_VIOLATION` = 32）。
    ///
    /// 与权限不足是**不同错误码**，处理方向相反：这里要请对方放开共享 / 改成共享写，
    /// 提权一点用没有。Windows 上的老程序、备份软件很常见。
    SharingViolation,
    ProcessingFailed,
    InvalidOutput,
    /// 有记录因**内容不全**被挡下不转发（边界判据在这个文件上没起作用）。
    /// 不是"采集失败"，但必须说出来 —— 否则一条永不结束的块会静默消失。
    RecordWithheld,
    /// 单行超过 `max_line_bytes` 被截断提交。
    ///
    /// 为什么它必须可见：对纯文本只是“少了一点尾巴”，对 **JSON Lines**（如 Suricata 的
    /// `eve.json`）产出的是一条永远解析不了的记录。没有这一行，“下游为什么有坏 JSON”
    /// 就只能猜。量与去重口径同 `NoiseDropped`（量在 `magnitude`）。
    TruncatedLine,
    /// 文件族触顶（`max_files`）：新文件不再纳入跟踪（**没采全**，不是"没匹配"）。
    CapacityExceeded,
    /// 按 `drop_if_contains` 丢掉噪音行：**配置的正常结果，不是故障**。
    ///
    /// 为什么走这条通道（并打 `info` 而不是 `error`）：它需要“同一问题只报一次”的去重，
    /// 否则每分钟一条的 `pam_unix(cron:session)` 会让自观测也变成噪音。
    NoiseDropped,
    /// 多行读法下因「没有头」被丢掉的行：既可能是落在一条记录的中间（启动 / 轮转的正常代价），
    /// 也可能是**这个格式根本不在起始行表里**（那就是这个容器一条数据都采不到）。
    ///
    /// 为什么它必须可见：以前这个数只活在界定器里，从不进自观测 ——
    /// “这个容器的日志怎么一条都没有”只能靠猜。
    HeadlessLinesDropped,
    /// 选源过滤器真的把现存文件剔掉了：**配置的正常结果，不是故障**。
    ///
    /// 与 `NoiseDropped` 同档（进 failure 通道只为蹭签名去重，打 `info`）。
    /// 它要回答两个问题：“过滤真的生效了吗”与“其中多少条是因为容器身份读不到才作的判定”
    /// —— 后者说明 `config.v2.json` 读不出来（权限 / 非 json-file 驱动 / 容器创建中），
    /// 那时排除式是静默 no-op、包含式会一条不收。
    SelectionFiltered,
    /// **读得比写得慢**：连续多拍把追平时间片用尽 —— 没报错，但这条面一直落在文件尾后面。
    ///
    /// 为什么必须单列一类：现有信号全是“**内容**出了什么问题”（暂停 / 挡下 / 截断 / 丢噪音 /
    /// 触顶），这个是“**速度**”问题，不属于其中任何一类 —— 于是它在管理面上长得和
    /// “采集正常”一模一样，直到 spool 涨满才第一次变红（那时已经落后几百拍）。
    /// 现场案例：审计规则盯读 `audit.log` 形成的自反馈环，就是靠这个症状被发现。
    CatchupStalled,
    /// **出口写失败**：记录已安全进 spool 等重发，但「写出口」这一步没成功。
    ///
    /// 单列一类是因为它与「读文件失败」的处置完全不同：输入没问题，是出口（数据面目标）
    /// 连不上 / 写了就断，或本地输出盘坏。身份串是**固定**的，目标与原因在 `magnitude`
    /// （见 `uplink_failure`）—— 否则同一次故障会因为「退避 / 拒绝」两种形态交替重报。
    OutputWriteFailed,
}

#[derive(Debug, Clone, PartialEq, Eq, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Reporting", module = "Reporting.Health")]
pub(super) struct TelemetryFailure {
    pub(super) kind: TelemetryFailureKind,
    pub(super) input_id: String,
    pub(super) path: String,
    /// 问题的**身份** —— 去重按它（`kind|input_id|path|detail`）。
    ///
    /// 所以它必须是**稳定**的：同一个问题反复出现就应该是同一行字。
    pub(super) detail: String,
    /// 这个问题的**量**（会变，如"本次挡下几条"）。
    ///
    /// **不参与去重**：重复报的是"问题还在"，不是"它又大了一点"。
    /// 把会变的东西放进 `detail` 会让每个 tick 都成新签名、每 tick 打印一次。
    pub(super) magnitude: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WorkState {
    Paused,
    Resumed,
}

/// 工作状态通知（非告警、非失败）。`Paused` 由采集 tick 产生，`Resumed` 由 daemon 跨 tick 差值合成。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct TelemetryWorkState {
    pub(super) input_id: String,
    pub(super) state: WorkState,
    pub(super) reason: String,
    pub(super) at: String,
}

impl TelemetryTick {
    /// 完全静默的一轮：没有产出、没有失败、没有通知。
    ///
    /// 用于生效输出被关闸（`enabled = false`）时：不是「采集失败」，而是「本就不该产出」——
    /// 既要零产出，也要零告警（把正常待命报成失败正是旧实现的毛病）。
    pub(super) fn silent() -> Self {
        Self {
            outcomes: Vec::new(),
            failures: Vec::new(),
            notifications: Vec::new(),
        }
    }

    pub(super) fn is_active(&self) -> bool {
        // 噪音行丢弃是**配置的正常结果**，不算“这台机器在干活”：
        // 一个持续丢 cron 噪音的空闲机器不该因此永远显示 `Active`。
        self.failures.iter().any(|failure| {
            failure.kind != TelemetryFailureKind::NoiseDropped
                && failure.kind != TelemetryFailureKind::SelectionFiltered
        }) || self.outcomes.iter().any(|outcome| {
            outcome.records_processed > 0
                || outcome.replayed_spool > 0
                || outcome.spooled > 0
                || outcome.paused
        })
    }
}

/// 出口健康的**跨 tick 记忆**：只用来在「失败 → 恢复」时补一行。
///
/// 为什么需要：失败本身每 tick 现算（失败面与 `is_active` 都对），但**恢复**没有任何一轮的失败面
/// 能表达 —— 没有它，运维看到 `output write failed …` 之后就无法知道「什么时候可以放下」。
///
/// 它**不臆造健康**：只有真的发出去了（直发或回放成功）才宣告恢复；源文件安静且无积压时
/// 既不尝试、也不宣告 —— 「没试就不知道」是诚实的，不是遗漏。
#[derive(Debug, Default)]
pub(super) struct UplinkHealth {
    failing: bool,
}

impl UplinkHealth {
    /// 最近的出口写失败是否**尚未恢复**。
    ///
    /// 只读，且刻意不参与任何迁移：状态上报（每 3s）会读它，但**不能**因为上报本身
    /// 就改变健康记忆 —— 唯一的状态迁移点仍是 `note_tick`（由真正的产出轮驱动）。
    pub(super) fn is_failing(&self) -> bool {
        self.failing
    }

    /// 记一轮的产出情况，返回**该打的一行**（只有恢复时才有）。
    pub(super) fn note_tick(&mut self, failed: bool, sent_something: bool) -> Option<&'static str> {
        if failed {
            self.failing = true;
            return None;
        }
        if self.failing && sent_something {
            self.failing = false;
            return Some("event=UplinkRecovered detail=\"出口写失败已恢复\"");
        }
        None
    }
}

/// 配置里的 `line` 是否会被上送固定升级成 `len`（只在真正会发送的 tcp 输出上提示）。
///
/// 抽成纯函数是为了能直接测这个判定：它决定日志/指标/事实是不是走安全分帧。
pub(super) fn uplink_framing_forced(output: &LogsOutputSection) -> bool {
    output.enabled && output.kind == "tcp" && output.tcp.framing == "line"
}

/// 构建共享的遥测上送 sink（日志与指标共用同一连接）。
///
/// 分帧**不看配置**：`line` 的帧边界是 `\n`，连接在帧中途断掉时（对端 RST、进程被杀、
/// tick future 被取消），线上留下的是一条没有换行的前缀；接收端只要在 EOF 上把残行
/// 当记录交付，数据面就会收到半条 JSON（issue #34、#43）。所以 TCP 上送固定 `len`
/// （见 [`SinkIdentity::resolve_with_config`]）；配置写 `line` 仍然能启动，但这里提示一次，
/// 避免「配了 line、实际跑 len」成为隐式行为。
///
/// 分帧取的是**生效输出**（`[telemetry.logs.output]` 与 grant 合流后的结论，见
/// [`effective_output`]），因此 grant 把本机 `file` 覆盖成 tcp 时也照样走 `len`。
pub(super) fn build_telemetry_sink(
    output: &LogsOutputSection,
    config: Option<&AgentConfig>,
) -> io::Result<TelemetryRecordSink> {
    if uplink_framing_forced(output) {
        warn_uplink_framing_forced_once();
    }
    Ok(SinkIdentity::resolve_with_config(output, config)?.sink())
}

/// 只提示一次：`build_telemetry_sink` / `get_or_build` 每 3s 一拍都会跑，按拍打印会把日志刷满。
fn warn_uplink_framing_forced_once() {
    static WARNED: std::sync::Once = std::sync::Once::new();
    WARNED.call_once(|| {
        log::warn!(
            "event=UplinkFramingForced from=line to=len reason=\"line 分帧无法区分完整记录与断连残行；上送固定使用 len（协议 §3，issue #43）\""
        );
    });
}

/// 跨 tick 复用的 sink 槽位。
///
/// **为什么必须复用**：`TcpRecordSink` 的连接、退避截止点与当前退避时长全在实例上。
/// 以前每轮 tick 都重新构造，于是：
///   * 健康链路每 3 秒重连一次（对端看到“连接抖动”，本机多一次 TCP 握手）；
///   * 断网时的指数退避（`1s..30s`）**跨不过 tick** —— 每拍都从 0 重来，
///     5 秒连接超时把 3 秒的节奏拉成 8 秒。
///
/// 重建条件只有一个：身份变了（本机配置与 grant 合流后的 `kind` / 目标）。
/// 分帧现在固定 `len`，不再参与身份变化；目标换了还留着旧连接是错的，
/// 同一目标上的退避与连接则应该活到下一轮。
#[derive(Default)]
pub(super) struct TelemetrySinkSlot {
    identity: Option<SinkIdentity>,
    sink: Option<TelemetryRecordSink>,
}

impl TelemetrySinkSlot {
    /// 取本轮可用的 sink：身份没变就复用上一轮的实例（连接 + 退避状态都在）。
    pub(super) fn get_or_build(
        &mut self,
        output: &LogsOutputSection,
        config: Option<&AgentConfig>,
    ) -> io::Result<&mut TelemetryRecordSink> {
        if uplink_framing_forced(output) {
            warn_uplink_framing_forced_once();
        }
        let identity = SinkIdentity::resolve_with_config(output, config)?;
        if self.identity.as_ref() != Some(&identity) {
            // 上一帧已经写完（写失败会交给后台收尾，见 `finish_in_background`），
            // 所以这里直接丢弃旧实例是干净的。
            self.identity = Some(identity);
            self.sink = None;
        }
        if self.sink.is_none() {
            self.sink = Some(self.identity.as_ref().expect("identity set above").sink());
        }
        Ok(self.sink.as_mut().expect("just built"))
    }
}

/// 当 sink 无法构建（非法输出配置）时，为每个输入生成一条 `InvalidOutput` 失败。
pub(super) fn invalid_output_tick(work: &AppliedWorkGrant, detail: String) -> TelemetryTick {
    let failures = work
        .log_inputs()
        .into_iter()
        .map(|entry| invalid_output_failure(&entry.input, detail.clone()))
        .collect();
    TelemetryTick {
        outcomes: Vec::new(),
        failures,
        notifications: Vec::new(),
    }
}

/// 按本轮要采的输入清单跑一遍。
///
/// 两类输入**并存**，各有各的道理：
///   * 配置里的 `file_inputs`：本机运维的逃生舱（临时盯一个文件不需要惊动网关）——
///     它**不来自任何采集面**，帧里就不带 `family`/`unit`；
///   * 工作折算出来的：平台派活（`Control.Agent.Work`），任务 id 带 `work-` 前缀，
///     并把**面 + 目录单元**带进帧 —— 这就是「这条来自哪个面」的依据。
///
/// 两者同名冲突是不可能的（前缀不同），但同一路径被两边同时盯着是可能的 —— 那会让
/// 同一行日志上送两次。这是有意留的：去重会掩盖“人手工加了一条本该由网关派的任务”，
/// 而那正是需要被看见的事。
pub(super) async fn process_telemetry_inputs(
    config: &AgentConfig,
    work: &AppliedWorkGrant,
    sink: &mut TelemetryRecordSink,
    next_seq: &mut u64,
    runtime: &mut LogInputRuntime,
) -> TelemetryTick {
    // 三个收集器装在一个结构里穿过去：它们本来就是「本 tick 的结果」，分散成三个参数
    // 只会让每个调用点重复三遍（也正好越过 clippy 的参数上限）。
    let mut tick = TelemetryTick {
        outcomes: Vec::new(),
        failures: Vec::new(),
        notifications: Vec::new(),
    };
    // 追平预算**一轮 tick 一份**：它是“采集段总共能占多久”，不是每条输入的。
    let budget = CatchupBudget::new(&config.telemetry.logs);

    // **只跑网关派活折算出来的采集任务**。
    //
    // 本机 `[[telemetry.logs.file_inputs]]` 已废弃（0.18.5）：规模化部署里路径由网关按
    // “采集面 + 平台单元”下发，这 5 个面已经覆盖了原来本机手写的那几条（install.log /
    // launchd.log / wifi.log …），本机再配一遍只会制造“配了、也以为在采、其实没人管”的错觉。
    // 字段保留只为让旧 toml 还能启动（值被忽略）。

    // 本 tick 用过哪些句柄、哪些没人用了：用完就把没人用的关掉（撤活 / 文件消失之后
    // 不该继续占 fd）。起点在此、终点在本函数末尾 —— 拍内多条输入共用同一份。
    let inputs = work.log_inputs();
    // 本拍的工作集上限：按实际 `RLIMIT_NOFILE` 与 input 数量收敛。
    // 容器 / CentOS 6 的默认 nofile 是 1024，而 `max_working_set` 默认 2048 ——
    // 不收敛的话，一拍内就会撞上 `EMFILE`（见 `event=NofileBudget`）。
    let max_files = effective_max_files_for(config, inputs.len());
    let handle_mark = runtime.handles.begin_tick();
    for entry in &inputs {
        process_telemetry_input(
            config,
            &entry.input,
            &InputOrigin::new(entry.family.clone(), entry.unit_id.clone())
                .with_sensitivity(entry.sensitivity.clone()),
            sink,
            &mut tick,
            next_seq,
            &budget,
            max_files,
            &mut runtime.handles,
            &mut runtime.stalls,
        )
        .await;
    }
    runtime.handles.end_tick(handle_mark);
    // 撤活后不该留着“连续追不平”的计数（否则重新授权会秒报）。
    runtime
        .stalls
        .retain_inputs(inputs.iter().map(|entry| entry.input.input_id.as_str()));

    tick
}

/// 导出器失败的**性质**。
///
/// 采集状态要把「没装工具」与「跑了但失败」分开：前者是部署前提，装上即自动恢复，
/// 报成 failed 会让一个只含导出器的工作整面变红；后者才是真的采集错误。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ExporterFailureKind {
    /// 前置条件不满足：工具/依赖缺失，本轮**根本没执行**。
    Precondition,
    /// 已执行但失败：参数解析、命令运行、或结果上送失败。
    Run,
    /// 权限不足：提权就能读（Windows 事件日志的 `ERROR_ACCESS_DENIED`）。
    Permission,
    /// 通道不存在：角色未装 / 镜像裁剪。
    ChannelMissing,
    /// 通道存在但被管理员关闭。
    ChannelDisabled,
    /// 审计策略没开：事件永远不会被产生（不是"没有事件"）。
    AuditPolicyOff,
    /// 参数不合法：附加通道名不显式 / 带通配等，根本没执行。
    InvalidSpec,
}

/// 把事件日志的失败细节映射成失败类别。
///
/// 归类**只靠稳定前缀** `eventlog:<tag>:`（见 `telemetry::eventlog::failure_tag`），
/// 不看本地化文本；`None` = 这不是事件日志的分类错误（外部命令导出器的普通失败等）。
fn eventlog_failure_kind(detail: &str) -> Option<ExporterFailureKind> {
    Some(match crate::telemetry::eventlog::failure_tag(detail)? {
        "permission" => ExporterFailureKind::Permission,
        "channel_missing" => ExporterFailureKind::ChannelMissing,
        "channel_disabled" => ExporterFailureKind::ChannelDisabled,
        "audit_policy_off" => ExporterFailureKind::AuditPolicyOff,
        "invalid_spec" => ExporterFailureKind::InvalidSpec,
        _ => return None,
    })
}

/// 一次导出器运行的失败（本轮没采成 / 没送达）。
///
/// 单独一条而不并进 [`TelemetryFailure`]：导出器按运行而不是按文件句柄计，
/// 且 `input_id` 带 `-exporter` 后缀、不落在工作视图的 `tasks` 里。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ExporterFailure {
    pub(super) work_id: String,
    pub(super) input_id: String,
    pub(super) exporter_id: String,
    pub(super) kind: ExporterFailureKind,
    pub(super) detail: String,
}

/// 一轮导出器运行的结果。
///
/// 同时给成功项：失败要跨 tick 记忆到下一次**成功**，否则一个 60s 周期的导出器失败后，
/// 中间 59 秒的 tick 都会显示「正常」—— 那是假健康。
#[derive(Debug, Default)]
pub(super) struct ExporterReport {
    pub(super) failures: Vec<ExporterFailure>,
    /// 本轮真跑成功（含「跑成功但窗口里没条目」）的 `input_id`。
    pub(super) succeeded: Vec<String>,
}

/// 跑一轮**到点**的导出器（`Exporter` 来源），把输出当记录上送。
///
/// 与 [`process_telemetry_inputs`] 平行，但导出器不是「读一个文件」而是「**周期跑一条固定命令**」：
///   * 周期是导出器属性（`crate::telemetry::exporters`），到点才跑；上次运行时刻落本地状态；
///   * 调度上**无论成败都推进下次时间**（失败不每 tick 重试，避免刷屏）；
///   * 但**有状态导出器的游标只在数据交出去之后才推进**：上送失败时下一轮重读同一段
///     （至少一次），宁可重复也不把没送达的一段永久跳过；
///   * 失败/写失败都如实打到自观测（`agentd.err`），不静默；
///   * 同时交还本轮失败/成功项，供采集健康汇总（`ExporterReport`）。
#[allow(clippy::too_many_arguments)]
pub(super) async fn process_exporters(
    work: &AppliedWorkGrant,
    state_dir: &Path,
    agent_id: &str,
    global_seq_path: &Path,
    sink: &mut TelemetryRecordSink,
    next_seq: &mut u64,
) -> ExporterReport {
    let runs = work.exporter_runs();
    let mut state = exporters::load_state(state_dir);
    let mut report = ExporterReport::default();
    let mut changed = false;
    // 剪掉不在本次授权里的缺件 / 解析记录（面撤了，记录不该留着误导）。
    let before = state.missing.len();
    state
        .missing
        .retain(|id, _| runs.iter().any(|run| run.exporter_id == *id));
    let resolved_before = state.resolved.len();
    state
        .resolved
        .retain(|id, _| runs.iter().any(|run| run.exporter_id == *id));
    if state.missing.len() != before || state.resolved.len() != resolved_before {
        changed = true;
    }
    if runs.is_empty() {
        if changed {
            exporters::save_state(state_dir, &state);
        }
        return report;
    }

    let now = exporters::now_ms();
    let host_ip = crate::telemetry::metrics::runtime::primary_host_ip();
    let mut ran_any = false;
    for run in runs {
        let Some(def) = exporters::def(&run.exporter_id) else {
            continue;
        };
        // 有状态导出器（内核日志）用上次落盘的游标续读；无状态的一律 `None`。
        // 游标的键是**运行标识**（与 `last_run_ms` 同一把钥匙）：两个单元盯同一个导出器时
        // 各读各的位置，最差重复，不会让其中一边静默收不到。
        let cursor = if exporters::uses_cursor(&run.exporter_id) {
            exporters::load_cursor(state_dir, &run.input_id)
        } else {
            None
        };
        // 进程内 exporter（Windows 事件日志）没有外部命令：用一个标签代替工具路径，
        // 既跳过 argv / 工具预检，又让下面的 `resolved` 与 diagnose 看得出走的是 EvtApi。
        let tool = if let Some(channel) =
            exporters::in_process_channel(&run.exporter_id, run.arg.as_deref())
        {
            format!("evtapi:{channel}")
        } else {
            let argv = match exporters::argv_for_run(
                &run.exporter_id,
                run.arg.as_deref(),
                cursor.as_deref(),
            ) {
                Ok(argv) => argv,
                Err(err) => {
                    // 事件日志的三类失败各自保留原因，不要都塌成"运行失败"：
                    // 归类靠稳定前缀（`eventlog:<tag>:`），不依赖本地化文本。
                    let kind =
                        eventlog_failure_kind(&err.to_string()).unwrap_or(ExporterFailureKind::Run);
                    report.failures.push(ExporterFailure {
                        work_id: run.work_id.clone(),
                        input_id: run.input_id.clone(),
                        exporter_id: run.exporter_id.clone(),
                        kind,
                        detail: err.to_string(),
                    });
                    log::error!("wist-agentd exporter {} failed: {err}", run.exporter_id);
                    continue;
                }
            };
            // 跑前预检：工具不在就别 spawn —— 缺件是部署缺口（如忘装 smartmontools），
            // 不是"运行错误"。如实记进状态（diagnose 会展示），工具装上即自动恢复。
            let tool = exporters::tool_path(&argv).unwrap_or_default().to_string();
            if !exporters::tool_present(&tool) {
                let newly = state.missing.get(&run.exporter_id) != Some(&tool);
                state.missing.insert(run.exporter_id.clone(), tool.clone());
                report.failures.push(ExporterFailure {
                    work_id: run.work_id.clone(),
                    input_id: run.input_id.clone(),
                    exporter_id: run.exporter_id.clone(),
                    kind: ExporterFailureKind::Precondition,
                    detail: format!("工具缺失：{tool}（装上后自动恢复）"),
                });
                if newly {
                    changed = true;
                    log::warn!(
                        "wist-agentd exporter {} tool missing: {tool} \
                         （对应面今天采不到；装上后自动恢复）",
                        run.exporter_id
                    );
                }
                // 不推进周期：工具一装上，下一个 tick 就能跑。
                continue;
            }
            tool
        };
        if state.missing.remove(&run.exporter_id).is_some() {
            changed = true;
            log::info!(
                "wist-agentd exporter {} tool available again: {tool}",
                run.exporter_id
            );
        }
        // 记下**实际解析到的路径**（变化才落盘 + 打日志）：换发行版 / 容器镜像后，
        // 这一行就是“它到底从哪找的”的答案；`diagnose` 也读它。
        if state.resolved.get(&run.exporter_id) != Some(&tool) {
            state.resolved.insert(run.exporter_id.clone(), tool.clone());
            changed = true;
            log::info!(
                "event=ExporterToolResolved exporter={} tool={}",
                run.exporter_id,
                tool
            );
        }
        if !exporters::is_due(
            exporters::effective_period_secs(def),
            state.last_run_ms.get(&run.input_id).copied(),
            now,
        ) {
            continue;
        }
        // 先记「已尝试」：失败也推进下次时间（否则一个坏导出器每 tick 重试）。
        state.last_run_ms.insert(run.input_id.clone(), now);
        changed = true;
        ran_any = true;
        match exporters::run_with_cursor_fallback_filtered(
            &run.exporter_id,
            run.arg.as_deref(),
            run.event_filter.as_ref(),
            cursor.as_deref(),
            exporters::effective_timeout_secs(def),
        )
        .await
        {
            Ok((output, fell_back)) => {
                if fell_back {
                    // 这条自观测就是“采集没有静默退回文件 / 没有卡死”的证据（见 D6）。
                    log::warn!(
                        "event=ExporterCursorFallback exporter={} action=\"游标已失效（可能被 journal vacuum 清掉）；已回退 --since {} 重读\"",
                        run.exporter_id,
                        exporters::KERNEL_INITIAL_SINCE
                    );
                }
                // 一行一条 JSON = 一条记录（body 原样）。
                let records = exporters::records_from_output_with_host_ip(
                    agent_id,
                    &run.input_id,
                    &run.target,
                    exporters::emits_journald_json(&run.exporter_id),
                    &run.family,
                    &run.unit_id,
                    run.sensitivity.as_ref(),
                    host_ip.as_deref(),
                    &output,
                    next_seq,
                );
                // 游标只在**这一段真的交出去**之后才推进：上送失败还推进，等于把这一段
                // 永久丢掉（journal 不会因为你没发成功就回滚）。宁可下一轮重读一次。
                let mut delivered = true;
                if !records.is_empty()
                    && let Some(err) = sink.write_records(&records).await.into_error()
                {
                    delivered = false;
                    log::error!(
                        "wist-agentd exporter {} uplink failed: {err}",
                        run.exporter_id
                    );
                    report.failures.push(ExporterFailure {
                        work_id: run.work_id.clone(),
                        input_id: run.input_id.clone(),
                        exporter_id: run.exporter_id.clone(),
                        kind: ExporterFailureKind::Run,
                        detail: format!("上送失败：{err}"),
                    });
                }
                if delivered {
                    // 真跑成功（含「窗口里没条目」）：清掉跨 tick 的失败记忆。
                    report.succeeded.push(run.input_id.clone());
                    persist_cursor(state_dir, &run, &output, fell_back);
                } else {
                    log::warn!(
                        "event=ExporterCursorHeld exporter={} note=\"本轮上送失败，游标不推进；下一轮重读同一段（至少一次）\"",
                        run.exporter_id
                    );
                }
                log::info!(
                    "event=ExporterRun exporter={} unit={} records={}",
                    run.exporter_id,
                    run.unit_id,
                    records.len()
                );
            }
            Err(err) => {
                // 带游标却超时 → 游标指向旧位置，journalctl 静默重读整份 journal（实测），
                // 留它只会每轮超时。清掉，下一轮走有界的 `--since`。
                let reset = exporters::should_reset_cursor(cursor.as_deref(), &err);
                if reset {
                    if let Err(clear_err) = exporters::clear_cursor(state_dir, &run.input_id) {
                        log::error!(
                            "wist-agentd exporter {} cursor clear failed: {clear_err}",
                            run.exporter_id
                        );
                    }
                    log::warn!(
                        "event=ExporterCursorReset exporter={} reason=timeout action=\"游标可能指向已不存在的旧位置（重读整份 journal 超时）；已清游标，下一轮从 --since 重读\"",
                        run.exporter_id
                    );
                }
                // 进程内（EvtApi）那条路的失败以前**只打日志**：`CollectionHealth` 永远
                // 收不到 permission / channel_disabled / audit_policy_off，页面上只剩一行
                // 日志，健康面还可能继续报 ok。只补事件日志的分类错误，其余错误保持原行为。
                if let Some(kind) = eventlog_failure_kind(&err.to_string()) {
                    report.failures.push(ExporterFailure {
                        work_id: run.work_id.clone(),
                        input_id: run.input_id.clone(),
                        exporter_id: run.exporter_id.clone(),
                        kind,
                        detail: err.to_string(),
                    });
                }
                log::error!("wist-agentd exporter {} failed: {err}", run.exporter_id)
            }
        }
    }
    if changed {
        exporters::save_state(state_dir, &state);
    }
    if ran_any && let Err(err) = log_seq_state::store_async(global_seq_path, *next_seq).await {
        log::error!("wist-agentd exporter seq persist failed: {err}");
    }
    report
}

/// 把本轮取到的游标落盘；取不到就如实说，不静默丢下一段。
///
/// 四种情形分开处理，因为「没游标」的原因决定了下一轮会不会重复读：
///   * 有新游标 → 原子落盘；
///   * 窗口里**真没条目**（输出为空）→ 什么都不做（内核安静是常态，不该每 60s 告警一次）；
///   * 回退过、且窗口里没条目 → 旧游标已证明是死的，**清掉**（否则每轮都失败一次再回退一次）；
///   * 有内容但取不到游标 → 保留旧游标并告警（宁可下一轮重复读一段，也不假装读到了）。
fn persist_cursor(state_dir: &Path, run: &WorkExporterRun, output: &str, fell_back: bool) {
    let exporter_id = run.exporter_id.as_str();
    let run_id = run.input_id.as_str();
    if !exporters::uses_cursor(exporter_id) {
        return;
    }
    match exporters::cursor_from_output(output) {
        Some(next) => {
            if let Err(err) = exporters::save_cursor(state_dir, run_id, &next) {
                log::error!("wist-agentd exporter {exporter_id} cursor persist failed: {err}");
            }
        }
        // 输出为空 = 这段时间没有新条目（正常）；但若刚回退过，说明旧游标确实是死的。
        None if output.trim().is_empty() => {
            if fell_back {
                if let Err(err) = exporters::clear_cursor(state_dir, run_id) {
                    log::error!("wist-agentd exporter {exporter_id} cursor clear failed: {err}");
                }
                log::warn!(
                    "event=ExporterCursorDropped exporter={exporter_id} \
                     note=\"回退后仍没有新游标；已清掉旧游标，下一轮从 --since 重新开始\""
                );
            }
        }
        None => log::warn!(
            "event=ExporterCursorMissing exporter={exporter_id} \
             note=\"本轮输出里没有 __CURSOR（journalctl 输出格式变了？）；保留旧游标，下一轮可能重复读同一段\""
        ),
    }
}

/// 「连续多少拍追不平」才算落后，而不是一次正常的追赶突发。
///
/// 一场轮转 / 停机后的补读本来就要吃满几拍，那不算病；持续 3 拍（约 9s）还追不平才是。
const CATCHUP_STALL_TICKS: u32 = 3;

/// 跨 tick 的日志输入运行态。
///
/// 两件事天然要一起活过 tick，所以放一个结构里：
///   * `handles`：已打开的文件句柄（稳态下不再 `open()`，见 `files::file_handles`）；
///   * `stalls`：「连续追不平」的拍数（「读得比写得慢」这个信号需要跨 tick 才能判）。
pub(super) struct LogInputRuntime {
    handles: LogFileHandles,
    stalls: CatchupStalls,
}

impl LogInputRuntime {
    pub(super) fn new() -> Self {
        Self {
            handles: LogFileHandles::new(),
            stalls: CatchupStalls::default(),
        }
    }

    /// 进入“不采集”的状态（待命 / 终态）：句柄全放、追平计数清零。
    ///
    /// 为什么连计数一起清：一段停采之后重新开，文件可能已经攒了很多 —— 那一轮确实会
    /// 追平几拍，但它与“停采前就在落后”是两件事，不该把旧账带上来（会“秒报”）。
    pub(super) fn release_for_idle(&mut self) {
        let mark = self.handles.begin_tick();
        self.handles.end_tick(mark);
        self.stalls.clear();
    }
}

/// 这一拍该不该算「没追平」。
///
/// 两个条件缺一不可：
///   * `exit_by_timeout`：退出是**时间到**，不是读到文件尾；
///   * `spent_ms >= slice`：这条输入确实吃掉了自己那份预算。
///
/// 为什么需要第二条：全局预算（`catchup_budget_ms`）被别的输入吃光时，排在后面的输入
/// 往往只跑一两批就被让位（`spent` 远小于 `slice`）—— 那不是它慢，不能记在它头上。
/// （这是**尽力而为**的归属：一条输入如果自己就吃掉了 ≥`slice` 的墙钟时间又没读完，
/// 算在它头上是合理的。）
///
/// 为什么**不**拿「落后多少字节」当判据：饱和型输入（读得跟得上、但文件永远在写）每批
/// 都读到文件尾才让位，让位那一刻 `lag ≈ 0`。用它当判据会正好放过要抓的那一类
/// （现场案例：`audit.log` 自反馈环）。
///
/// 追平被关掉（`catchup_slice_ms = 0`）时没有 `slice`，这条信号也就不存在 ——
/// “一拍一批”是用户明示的节奏，把那当成“落后”只会变成常驻告警。
fn saturated_without_catching_up(
    exit_by_timeout: bool,
    spent_ms: u64,
    slice_ms: Option<u64>,
) -> bool {
    exit_by_timeout && slice_ms.is_some_and(|slice| spent_ms >= slice)
}

/// 每条输入的「连续追不平」计数。
///
/// 为什么需要跨 tick 状态：单看一拍无法区分「一场正常的追赶」与「永远追不上」。
/// 追平一拍（本批没读到行）就清零，失败也清零 —— 两者都意味着“本拍不在追平”。
#[derive(Default)]
pub(super) struct CatchupStalls {
    consecutive: BTreeMap<String, u32>,
}

impl CatchupStalls {
    /// 记一拍的结果，返回**连续**追不平的拍数（追平 / 未追平都调，不可跳）。
    fn record(&mut self, input_id: &str, stalled: bool) -> u32 {
        if !stalled {
            self.consecutive.remove(input_id);
            return 0;
        }
        let count = self.consecutive.entry(input_id.to_string()).or_insert(0);
        *count += 1;
        *count
    }

    /// 丢掉已经不在本次授权里的输入：撤活后不该留着计数（否则重新授权会“秒报”）。
    fn retain_inputs<'a>(&mut self, keep: impl Iterator<Item = &'a str>) {
        let keep: BTreeSet<&str> = keep.collect();
        self.consecutive
            .retain(|input_id, _| keep.contains(input_id.as_str()));
    }

    /// 全部清零（进待命 / 终态：那段停采之后再开，不该继承旧账）。
    fn clear(&mut self) {
        self.consecutive.clear();
    }

    #[cfg(test)]
    fn count(&self, input_id: &str) -> u32 {
        self.consecutive.get(input_id).copied().unwrap_or(0)
    }
}

/// 一轮 tick 里「采集段」还能占多久。
///
/// 为什么需要它：`max_lines_per_tick` / `max_read_bytes_per_tick` 只是**一批**的上限，
/// 而主循环 3s 一拍 —— 只读一批的话，单输入上限就是 `4096 行 / 3s ≈ 1365 行/秒`。
/// 一条 IDS 的 `eve.json`（万级 EPS）会把 checkpoint 永远甩在文件尾后面，
/// spool 涨满后 `pause`：数据“采了”，但一直在滞后。
///
/// 两层时限：
///   * `slice`：**单条输入**的让位粒度（默认 400ms）—— 一个疯长的输入不能把后面的输饿死；
///   * `deadline`：**整轮 tick** 的总预算（默认 1800ms = 3s 拍的 60%）—— 采集排在
///     发现 / 指标之后，不能把一拍吃干净。
///
/// 任一为 `0` = 关闭追平，回到「每 tick 一批」的旧行为（逃生口）。
struct CatchupBudget {
    slice: Option<Duration>,
    deadline: Option<Instant>,
}

impl CatchupBudget {
    fn new(logs: &LogsSection) -> Self {
        if logs.catchup_slice_ms == 0 || logs.catchup_budget_ms == 0 {
            return Self {
                slice: None,
                deadline: None,
            };
        }
        let slice = Duration::from_millis(logs.catchup_slice_ms);
        let total = Duration::from_millis(logs.catchup_budget_ms);
        Self {
            slice: Some(slice),
            // 全局预算是**硬上限**：哪怕配置把片写得比它长，也不越过它 ——
            // 否则“采集段最多占一拍 60%”就只是一句口号。
            deadline: Some(Instant::now() + total),
        }
    }

    /// 本条输入的截止时刻（`None` = 追平已关闭，只跑一批）。
    fn slice_deadline(&self) -> Option<Instant> {
        let slice = self.slice?;
        let slice_end = Instant::now() + slice;
        Some(match self.deadline {
            Some(global) if global < slice_end => global,
            _ => slice_end,
        })
    }

    fn exhausted(&self) -> bool {
        self.deadline.is_some_and(|end| Instant::now() >= end)
    }

    /// 单条输入的时间片（毫秒）；`None` = 追平已关闭。
    fn slice_ms(&self) -> Option<u64> {
        self.slice.map(|slice| slice.as_millis() as u64)
    }
}

/// **一条输入**在一轮 tick 里的报告汇总。
///
/// 为什么要汇总：追平会让同一条输入在一拍里跑多批。若每批都往 `tick.failures` 里推一条，
/// 同一个问题在一拍里会被打 N 次（`filter_new_failures` 只跟**上一拍**的签名比，
/// 不处理同一拍内的重复）—— 那正好把「按签名去重」毁了。所以量在这里累加，拍末只报一次。
#[derive(Default)]
struct InputTickReports {
    /// 泵停时的 spool 字节数（只记第一次：暂停就跳出了，本来也只会有一批）。
    paused_spool_bytes: Option<u64>,
    withheld: Withheld,
    dropped_noise: usize,
    headless_lines: usize,
    truncated_lines: usize,
    selection_filtered: usize,
    selection_sensitive: usize,
    selection_non_text: usize,
    selection_historical: usize,
    identity_unknown: usize,
    spooled: usize,
    sink_error: Option<String>,
    capacity: Option<FamilyCapacity>,
}

impl InputTickReports {
    fn observe(&mut self, outcome: &ProcessOutcome) {
        if outcome.paused && self.paused_spool_bytes.is_none() {
            self.paused_spool_bytes = Some(outcome.spool_bytes);
        }
        self.withheld.records += outcome.withheld.records;
        self.withheld.bytes += outcome.withheld.bytes;
        self.dropped_noise += outcome.dropped_noise;
        self.headless_lines += outcome.headless_lines;
        self.truncated_lines += outcome.truncated_lines;
        self.selection_filtered += outcome.selection_filtered;
        self.selection_sensitive += outcome.selection_sensitive;
        self.selection_non_text += outcome.selection_non_text;
        self.selection_historical += outcome.selection_historical;
        self.identity_unknown += outcome.identity_unknown;
        self.spooled += outcome.spooled;
        if outcome.capacity.is_some() {
            self.capacity = outcome.capacity.clone();
        }
        if let Some(detail) = outcome.sink_error.as_deref() {
            self.sink_error = Some(detail.to_string());
        }
    }

    /// 能不能再追一批：追平靠**读到了行**判断（`records_processed` 会被多行折叠 / 噪音丢弃
    /// 变成 0，`checkpoint_offset` 在未封口块下不前进）。
    fn made_progress(outcome: &ProcessOutcome) -> bool {
        outcome.read_lines > 0 && !outcome.paused && outcome.sink_error.is_none()
    }
}

// 参数全是不同来源（配置 / 输入 / 出口 / 本 tick 结果 / 句柄表），打包成结构体只会把调用点弄长。
#[allow(clippy::too_many_arguments)]
async fn process_telemetry_input<S: RecordSink>(
    config: &AgentConfig,
    input: &LogFileInputSection,
    origin: &InputOrigin,
    sink: &mut S,
    tick: &mut TelemetryTick,
    next_seq: &mut u64,
    budget: &CatchupBudget,
    max_files: usize,
    handles: &mut LogFileHandles,
    stalls: &mut CatchupStalls,
) {
    // 目标形态先过一道：`**` / `~` / 相对路径采不了，要报成“形态不支持”，
    // 而不是拖到下面报“路径不存在”（那会把运维引去查权限）。
    if let Some(failure) = unsupported_target(input) {
        // 本拍根本没在读 —— “连续追不平”的计数要清，不能留着上一拍的。
        stalls.record(&input.input_id, false);
        tick.failures.push(failure);
        return;
    }

    let source_path = PathBuf::from(&input.path);
    let family_target = is_family_target(&input.path);
    if !family_target && !source_path.exists() {
        // 同上：文件不在了 = 没在追平，计数清零（否则文件回来时第一拍就“秒报”）。
        stalls.record(&input.input_id, false);
        tick.failures.push(missing_input_failure(input));
        match replay_spool_only(config, input, sink).await {
            Ok(Some(outcome)) => tick.outcomes.push(outcome),
            Ok(None) => {}
            Err(err) => tick.failures.push(processing_failure(
                input,
                format!("failed to replay spool: {err}"),
            )),
        }
        return;
    }

    let mut reports = InputTickReports::default();
    // 「追不平」的证据：本拍读到的行数、跑了几批、**这条输入吃掉了多少时间**。
    // 判据是时间（见 `saturated_without_catching_up`），不是“落后多少字节”。
    let mut read_lines: usize = 0;
    let mut batches: usize = 0;
    let mut checkpoint_offset: u64 = 0;
    let mut exit_by_timeout = false;
    let started = Instant::now();
    loop {
        let slice_end = budget.slice_deadline();
        let outcome = match process_input_with_sink(
            config,
            input,
            origin,
            source_path.clone(),
            sink,
            next_seq,
            max_files,
            handles,
        )
        .await
        {
            Ok(outcome) => outcome,
            Err(err) => {
                match uplink_write_detail(&err) {
                    // 回放阶段的出口失败也要归到出口失败类（而不是含混的「处理失败」）：
                    // 靠 `UplinkWriteError` 标记分辨（`warp_parse`），不靠错误文本。
                    Some(detail) => tick.failures.push(uplink_failure(input, detail, None)),
                    None => tick.failures.push(io_failure(input, &err)),
                }
                break;
            }
        };
        read_lines += outcome.read_lines;
        batches += 1;
        checkpoint_offset = outcome.checkpoint_offset;
        reports.observe(&outcome);
        let again = InputTickReports::made_progress(&outcome) && slice_end.is_some();
        // 每批的 outcome 都留下：`is_active` / “本轮发过东西吗”本来就是“任一批”的语义。
        tick.outcomes.push(outcome);
        if !again {
            break;
        }
        if slice_end.is_some_and(|end| Instant::now() >= end) || budget.exhausted() {
            // 上一批**还读到了行**，是时间用完才退出：这一拍没把文件读到头。
            exit_by_timeout = true;
            break;
        }
    }
    let spent_ms = started.elapsed().as_millis() as u64;

    // 「读得比写得慢」：连续几拍都「吃满自己那份预算 + 还没读到文件尾」才报。
    // 清零在 `CatchupStalls::record` 里，追平一拍就没了 —— 所以“恢复”不需要单独通知。
    let stalled = saturated_without_catching_up(exit_by_timeout, spent_ms, budget.slice_ms());
    let consecutive = stalls.record(&input.input_id, stalled);
    if consecutive >= CATCHUP_STALL_TICKS
        && let Some(slice_ms) = budget.slice_ms()
    {
        // 真落后多少字节：只在**确实 > 0** 时报。饱和型（每批都读到文件尾才让位）这个数
        // 天生接近 0，写成“落后 0 字节”只会误导人；文件族（glob / 目录）没有
        // “一个文件尾”，也不编一个假数。
        let lag_bytes = if family_target {
            None
        } else {
            tokio::fs::metadata(&source_path)
                .await
                .ok()
                .map(|metadata| metadata.len().saturating_sub(checkpoint_offset))
                .filter(|lag| *lag > 0)
        };
        tick.failures.push(catchup_stall_failure(
            input,
            consecutive,
            batches,
            read_lines,
            slice_ms,
            spent_ms,
            lag_bytes,
        ));
    }

    // 拍末一次性上报（顺序与旧行为一致：先工作状态，再失败）。
    if let Some(spool_bytes) = reports.paused_spool_bytes {
        tick.notifications.push(TelemetryWorkState {
            input_id: input.input_id.clone(),
            state: WorkState::Paused,
            reason: spool_paused_reason(spool_bytes),
            at: now_rfc3339(),
        });
    }
    if let Some(failure) = withheld_failure(input, &reports.withheld) {
        tick.failures.push(failure);
    }
    // 触顶：不说出来，「为什么这台机器的某个容器没数据」就只能靠猜。
    if let Some(capacity) = reports.capacity.as_ref() {
        tick.failures.push(capacity_failure(input, capacity));
    }
    // 噪音行丢弃：配置的正常结果，但**必须可对账** ——
    // 否则“这个面怎么少了一半”只能靠猜。走 failure 通道蹭它的按签名去重。
    if reports.dropped_noise > 0 {
        tick.failures
            .push(noise_dropped_failure(input, reports.dropped_noise));
    }
    // “没有头”被丢掉的行：多行读法下这就是“这个容器怎么一条都没有”的答案。
    // 与噪音丢弃分开报：一个是配置主动剔除，一个是读法没认出这个格式。
    if let Some(failure) = headless_lines_failure(input, reports.headless_lines) {
        tick.failures.push(failure);
    }
    // 超长行被截断：对纯文本是“丢一点尾巴”，对 **JSON Lines 就是产出一条永远解析不了的
    // 记录**。必须让它可见，否则“下游为什么有坏 JSON”查不到源头。
    if reports.truncated_lines > 0 {
        tick.failures
            .push(truncated_failure(input, reports.truncated_lines));
    }
    // 选源过滤：同样要能对账。与噪音丢弃分开报 ——
    // “剔了几个文件”与“丢了几行记录”是两种量，混在一起就都看不准。
    if reports.selection_filtered > 0
        || reports.selection_sensitive > 0
        || reports.selection_non_text > 0
        || reports.selection_historical > 0
        || reports.identity_unknown > 0
    {
        tick.failures.push(selection_filtered_failure(
            input,
            reports.selection_filtered,
            reports.selection_sensitive,
            reports.selection_non_text,
            reports.selection_historical,
            reports.identity_unknown,
        ));
    }
    // 出口写失败：记录已安全进 spool，但**写出口**没成。必须说出来 ——
    // 旧行为里第一次失败是完全静默的（只有下一轮的回放失败才会报），
    // 而目标现在由控制面下发 —— 填错必须当场看得见，不能等 spool 涨到上限才 `pause`。
    if let Some(detail) = reports.sink_error.as_deref() {
        tick.failures
            .push(uplink_failure(input, detail, Some(reports.spooled)));
    }
}

// 参数同样是不同来源（配置 / 输入 / 出口 / 预算 / 句柄表），再包一层只会把调用点弄长。
#[allow(clippy::too_many_arguments)]
async fn process_input_with_sink<S: RecordSink>(
    config: &AgentConfig,
    input: &LogFileInputSection,
    origin: &InputOrigin,
    source_path: PathBuf,
    sink: &mut S,
    next_seq: &mut u64,
    max_files: usize,
    handles: &mut LogFileHandles,
) -> io::Result<ProcessOutcome> {
    let config = build_file_input_config_with_cap(config, input, source_path, origin, max_files);
    if is_family_target(&input.path) {
        let mut processor = FileFamilyProcessor::new(config, sink);
        processor
            .process_once_with_handles_async(next_seq, handles)
            .await
    } else {
        let mut processor = FileInputProcessor::new(config, sink);
        processor
            .process_once_with_handles_async(next_seq, handles)
            .await
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    use super::{
        CATCHUP_STALL_TICKS, CatchupBudget, CatchupStalls, ExporterFailureKind, InputTickReports,
        LogInputRuntime, TelemetrySinkSlot, UplinkHealth, eventlog_failure_kind,
        uplink_framing_forced,
    };
    use crate::config::agent_config::{
        AgentConfig, AgentSection, ControlPlaneSection, ExecutionSection, LogFileInputSection,
        LogsSection, PathsSection,
    };
    use crate::control::work::AppliedWorkGrant;
    use crate::telemetry::logs::files::file::{FamilyCapacity, ProcessOutcome, ProcessOutcomeKind};
    use crate::telemetry::logs::gate::Withheld;
    use wist_api::work::WorkGrant;
    use wist_contracts::telemetry_record::DataFrame;
    use wist_contracts::work::{StandingWork, WorkSpec, WorkSpecSource, WorkSpecUnit};

    /// 事件日志的失败分类只靠稳定前缀，不看本地化文本；其它错误不分档。
    ///
    /// 这条守的是“分类码生成了却没人消费”：`CollectionHealth` 只认这里到得了的 kind。
    #[test]
    fn eventlog_failure_tags_map_to_failure_kinds() {
        for (tag, expected) in [
            ("permission", ExporterFailureKind::Permission),
            ("channel_missing", ExporterFailureKind::ChannelMissing),
            ("channel_disabled", ExporterFailureKind::ChannelDisabled),
            ("audit_policy_off", ExporterFailureKind::AuditPolicyOff),
            ("invalid_spec", ExporterFailureKind::InvalidSpec),
        ] {
            let detail = format!("eventlog:{tag}: detail");
            assert_eq!(eventlog_failure_kind(&detail), Some(expected), "{tag}");
        }
        // 未知 tag / 空 tag / 非事件日志：都不该被归成某个具体原因。
        assert_eq!(eventlog_failure_kind("eventlog:bogus: x"), None);
        assert_eq!(eventlog_failure_kind("eventlog:"), None);
        assert_eq!(eventlog_failure_kind("journalctl: timed out"), None);
    }

    /// 一个“本批读了 N 行”的来源批次；其余字段默认空，用例按需覆盖。
    fn outcome(read_lines: usize) -> ProcessOutcome {
        ProcessOutcome {
            kind: ProcessOutcomeKind::SourceBatch,
            records_processed: read_lines,
            emitted_directly: 0,
            spooled: 0,
            sink_error: None,
            checkpoint_offset: 0,
            replayed_spool: 0,
            truncated: false,
            truncated_lines: 0,
            read_lines,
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

    fn input() -> LogFileInputSection {
        LogFileInputSection {
            input_id: "work-audit-log".to_string(),
            path: "/var/log/audit/audit.log".to_string(),
            startup_position: "tail".to_string(),
            multiline_mode: "none".to_string(),
            exclude_globs: Vec::new(),
            suffixes: Vec::new(),
            filters: Default::default(),
            drop_if_contains: Vec::new(),
        }
    }

    /// 一拍的失败里只挑「追不平」那条（其余失败会混进来，本用例不关心）。
    fn stalled(tick: &super::TelemetryTick) -> Vec<&super::TelemetryFailure> {
        tick.failures
            .iter()
            .filter(|failure| matches!(failure.kind, super::TelemetryFailureKind::CatchupStalled))
            .collect()
    }

    fn block_on<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build tokio runtime")
            .block_on(future)
    }

    fn temp_dir(name: &str) -> PathBuf {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("wist-agentd-lag-{name}-{suffix}"));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    /// 一拍只读一行 + 1ms 时间片：5 万行的追加量在任何机器上都读不完 ——
    /// “吃满预算且没读到尾”因此是确定的，不靠调度运气。
    fn lag_signal_config(root: &Path) -> AgentConfig {
        let mut config = AgentConfig::new(
            AgentSection {
                agent_id: Some("agent-lag".to_string()),
                ..Default::default()
            },
            ControlPlaneSection::default(),
            PathsSection {
                root_dir: root.display().to_string(),
                run_dir: root.join("run").display().to_string(),
                state_dir: root.join("state").display().to_string(),
                log_dir: root.join("log").display().to_string(),
            },
            ExecutionSection::default(),
        );
        config.telemetry.logs.max_lines_per_tick = 1;
        config.telemetry.logs.catchup_slice_ms = 1;
        config.telemetry.logs.catchup_budget_ms = 50;
        config.telemetry.logs.output.kind = "file".to_string();
        config.telemetry.logs.output.file.path = root
            .join("log")
            .join("records.ndjson")
            .display()
            .to_string();
        config
    }

    /// 一份只含一条日志采集单元的授权（与生产同一条路径：授权 → `log_inputs`）。
    fn lag_signal_grant(source: &Path) -> AppliedWorkGrant {
        let standing = StandingWork {
            work_id: "work-agent-lag-HostLogs".to_string(),
            agent_id: "agent-lag".to_string(),
            family: "HostLogs".to_string(),
            spec: WorkSpec {
                units: vec![WorkSpecUnit {
                    unit_id: "unit-hot".to_string(),
                    capability: "collect_logs".to_string(),
                    rule_ref: "agent_uplink".to_string(),
                    requires_privilege: "none".to_string(),
                    sources: vec![WorkSpecSource {
                        file_metrics: None,
                        event_filter: None,
                        kind: "FileGlob".to_string(),
                        target: source.display().to_string(),
                        multiline: "none".to_string(),
                        exclude_globs: Vec::new(),
                        suffixes: Vec::new(),
                        filters: Default::default(),
                        drop_if_contains: Vec::new(),
                    }],
                    sensitivity: None,
                }],
            }
            .encode()
            .expect("encode spec"),
            catalog_version: 1,
            plan_version: 1,
            effective_from: "2026-11-18T00:00:00Z".to_string(),
            status: "active".to_string(),
            grant_origin: String::new(),
            spec_origin: String::new(),
            updated_by: "test".to_string(),
            updated_at: "2026-11-18T00:00:00Z".to_string(),
        };
        let mut applied = AppliedWorkGrant::default();
        applied.apply(&WorkGrant {
            agent_id: "agent-lag".to_string(),
            standing: vec![standing],
            one_shot: Vec::new(),
            sequence: 1,
            granted_at: "2026-11-18T00:00:00Z".to_string(),
        });
        applied
    }

    /// 端到端：这条信号是**采集循环自己**报出来的，不是只在构造器单测里成立。
    ///
    /// 回归的是现场那个故障：日志被写得比一拍能读完的速度快，循环每拍都吃满预算、
    /// 却永远读不到文件尾 —— 旧信号对此完全无感（不失败、不暂停、有数据在进）。
    #[cfg(unix)]
    #[test]
    fn the_lag_signal_is_raised_by_the_collection_loop_after_three_saturated_ticks() {
        use std::io::Write as _;

        let root = temp_dir("signal");
        for dir in ["state", "log", "run"] {
            std::fs::create_dir_all(root.join(dir)).expect("create dir");
        }
        let source = root.join("audit.log");
        std::fs::write(&source, "seed\n").expect("write seed");

        let config = lag_signal_config(&root);
        let grant = lag_signal_grant(&source);
        let mut sink = super::build_telemetry_sink(&config.telemetry.logs.output, Some(&config))
            .expect("build sink");
        let mut next_seq = 0u64;
        let mut runtime = LogInputRuntime::new();

        // 首拍只建立位点（授权折算出的 `startup_position` 恒为 `tail`）：安静的一拍不该报落后。
        let quiet = block_on(super::process_telemetry_inputs(
            &config,
            &grant,
            &mut sink,
            &mut next_seq,
            &mut runtime,
        ));
        assert!(stalled(&quiet).is_empty(), "安静的文件不是落后");

        // 制造“写比读快”：一次追加远超一拍能读完的量。
        let mut body = String::new();
        for index in 0..50_000 {
            body.push_str(&format!("line-{index:06}\n"));
        }
        std::fs::OpenOptions::new()
            .append(true)
            .open(&source)
            .expect("open for append")
            .write_all(body.as_bytes())
            .expect("append");

        // 第二、三拍：还在攒阈值（一场正常追赶不该被当成病）。
        for tick in 2..=3 {
            let report = block_on(super::process_telemetry_inputs(
                &config,
                &grant,
                &mut sink,
                &mut next_seq,
                &mut runtime,
            ));
            assert!(
                stalled(&report).is_empty(),
                "第 {tick} 拍还不足 {CATCHUP_STALL_TICKS} 拍"
            );
        }

        // 第四拍：连续三拍饱和 → 报一条，且量都在 magnitude 里。
        let report = block_on(super::process_telemetry_inputs(
            &config,
            &grant,
            &mut sink,
            &mut next_seq,
            &mut runtime,
        ));
        let failures = stalled(&report);
        assert_eq!(failures.len(), 1, "连续三拍追不平要报一条");
        assert_eq!(
            failures[0].path,
            source.display().to_string(),
            "指到哪个文件是运维第一个要看的字段"
        );
        let magnitude = failures[0].magnitude.clone().unwrap_or_default();
        assert!(
            magnitude.contains("consecutive_ticks=3"),
            "阈值处的拍数要如实带上：{magnitude}"
        );
        assert!(
            magnitude.contains("slice=1ms"),
            "报出去的预算要与本条输入实际拿到的配置一致：{magnitude}"
        );
        assert!(
            magnitude.contains("spent_ms=") && magnitude.contains("read_lines="),
            "吃掉的预算与读到的行数要能对账：{magnitude}"
        );
    }

    /// 计数按**输入**分开：“一条面在落后”不能变成“整台机在落后”。
    #[test]
    fn stalls_are_counted_per_input() {
        let mut stalls = CatchupStalls::default();

        stalls.record("work-a", true);
        stalls.record("work-a", true);
        stalls.record("work-b", true);

        assert_eq!(stalls.count("work-a"), 2);
        assert_eq!(stalls.count("work-b"), 1);
        assert_eq!(stalls.record("work-b", false), 0);
        assert_eq!(stalls.count("work-a"), 2, "清一条不能顺带清另一条");
    }

    /// 这条信号要回答“是不是**持续**追不上”，所以单拍不算：连续 N 拍才开始报。
    #[test]
    fn catchup_stalls_only_fire_after_consecutive_exhausted_ticks() {
        assert_eq!(CATCHUP_STALL_TICKS, 3, "默认阈值就是三拍（约 9s）");
        let mut stalls = CatchupStalls::default();

        assert_eq!(stalls.record("work-audit-log", true), 1);
        assert_eq!(stalls.record("work-audit-log", true), 2);
        assert!(
            stalls.count("work-audit-log") < CATCHUP_STALL_TICKS,
            "两拍还不到阈值（轮转 / 停机后的补读本来就要吃满几拍）"
        );
        assert_eq!(stalls.record("work-audit-log", true), 3);
        assert!(stalls.count("work-audit-log") >= CATCHUP_STALL_TICKS);
    }

    /// 追平一拍就清零：这条信号的“恢复”不需要单独通知（下一拍不再报就是不报了）。
    #[test]
    fn a_caught_up_tick_clears_the_stall_counter() {
        let mut stalls = CatchupStalls::default();
        stalls.record("work-audit-log", true);
        stalls.record("work-audit-log", true);

        assert_eq!(stalls.record("work-audit-log", false), 0);
        assert_eq!(stalls.count("work-audit-log"), 0);
        // 重新落后要重新攒满阈值，不能“继承”上一次的两拍。
        assert_eq!(stalls.record("work-audit-log", true), 1);
    }

    /// 撤活后不能留着计数：否则重新授权会在第一拍就“秒报”落后。
    #[test]
    fn a_retracted_input_does_not_carry_its_stall_history() {
        let mut stalls = CatchupStalls::default();
        stalls.record("work-audit-log", true);
        stalls.record("work-audit-log", true);

        stalls.retain_inputs(["work-other"].into_iter());

        assert_eq!(stalls.count("work-audit-log"), 0);
        assert_eq!(stalls.record("work-audit-log", true), 1);
    }

    /// 进待命 / 终态（不采集）时旧账也要清：那段停采之后重新开，不该“秒报”。
    #[test]
    fn idling_clears_the_stall_history() {
        let mut runtime = LogInputRuntime::new();
        runtime.stalls.record("work-audit-log", true);
        runtime.stalls.record("work-audit-log", true);

        runtime.release_for_idle();

        assert_eq!(runtime.stalls.count("work-audit-log"), 0);
        assert_eq!(runtime.stalls.record("work-audit-log", true), 1);
    }

    /// 判据是“吃满自己那份预算 + 还没读到文件尾”，两条缺一不可。
    #[test]
    fn a_tick_counts_as_stalled_only_when_it_saturated_its_own_slice() {
        // 典型现场：每条输入 400ms 预算，这条吃了 1800ms（整轮预算）且是时间到退出。
        assert!(super::saturated_without_catching_up(true, 1_800, Some(400)));
        // 恰好吃满也算（边界不靠运气）。
        assert!(super::saturated_without_catching_up(true, 400, Some(400)));
        // 全局预算被**别人**吃光：只跑了 120ms 就被让位 —— 不是它慢。
        assert!(!super::saturated_without_catching_up(true, 120, Some(400)));
        // 读到文件尾才退出（哪怕拍了很长）：那是追平了。
        assert!(!super::saturated_without_catching_up(
            false,
            5_000,
            Some(400)
        ));
        // 追平关掉（`catchup_slice_ms = 0`）：一拍一批是用户明示的节奏，不报落后。
        assert!(!super::saturated_without_catching_up(true, 5_000, None));
    }

    /// 饱和型输入让位那一刻 `lag ≈ 0`：拿它当判据会正好放过要抓的那一类。
    /// 所以落后量只能是**报出去的量**（且 >0 才写），不能是判据。
    #[test]
    fn the_byte_lag_is_reported_only_when_positive() {
        let input = input();

        let saturated = super::catchup_stall_failure(&input, 3, 23, 9_216, 400, 1_800, None);
        let magnitude = saturated.magnitude.unwrap_or_default();

        assert!(
            magnitude.contains("spent_ms=1800"),
            "吃满预算是运维要看的第一个数：{magnitude}"
        );
        assert!(
            !magnitude.contains("lag_bytes"),
            "lag≈0 时不写（写成“落后 0 字节”只会误导）：{magnitude}"
        );
    }

    /// 去重靠 `detail`，会变的量只能进 `magnitude` —— 否则每拍都是新签名，日志刷屏。
    #[test]
    fn the_lag_signal_keeps_a_stable_identity_and_moves_the_numbers_to_magnitude() {
        let input = input();

        let first =
            super::catchup_stall_failure(&input, 3, 5, 20_480, 400, 1_200, Some(19_600_000));
        let later =
            super::catchup_stall_failure(&input, 41, 7, 28_672, 400, 1_800, Some(24_000_000));

        assert_eq!(
            first.detail, later.detail,
            "同一个问题必须是同一行字（签名去重按 kind|input_id|path|detail）"
        );
        assert!(
            !first.detail.chars().any(|ch| ch.is_ascii_digit()),
            "detail 里不能出现会变的数字（它进签名，一变就每拍新报一条）：{}",
            first.detail
        );
        assert_ne!(
            first.magnitude, later.magnitude,
            "变化的量要留在 magnitude 里"
        );
        assert_eq!(first.kind, super::TelemetryFailureKind::CatchupStalled);
        assert!(
            first
                .magnitude
                .as_deref()
                .is_some_and(|magnitude| magnitude.contains("lag_bytes=19600000")),
            "落后多少字节是运维第一个要看的数"
        );
    }

    /// 文件族（glob / 目录）没有“一个文件尾”：不能编一个假的落后量出来。
    #[test]
    fn a_family_input_reports_no_byte_lag() {
        let mut input = input();
        input.path = "/var/log/containers/*.log".to_string();

        let failure = super::catchup_stall_failure(&input, 3, 9, 36_864, 400, 1_800, None);

        let magnitude = failure.magnitude.unwrap_or_default();
        assert!(magnitude.contains("consecutive_ticks=3"));
        assert!(
            !magnitude.contains("lag_bytes"),
            "多文件时落后量无意义：{magnitude}"
        );
    }

    /// 追平会把同一条输入的失败/计数拆到多批上；聚合必须“加起来只报一次”。
    #[test]
    fn input_tick_reports_aggregate_across_batches() {
        let mut reports = InputTickReports::default();

        let mut first = outcome(10);
        first.withheld = Withheld {
            records: 2,
            bytes: 100,
        };
        first.dropped_noise = 1;
        first.headless_lines = 4;
        first.truncated_lines = 3;
        first.spooled = 5;
        first.selection_filtered = 2;
        first.selection_sensitive = 1;
        first.selection_non_text = 5;
        first.selection_historical = 3;
        first.identity_unknown = 1;
        first.paused = true;
        first.spool_bytes = 1234;
        first.capacity = Some(FamilyCapacity {
            tracked: 512,
            max_files: 512,
            refused: 4,
        });
        reports.observe(&first);

        let mut second = outcome(7);
        second.withheld = Withheld {
            records: 1,
            bytes: 50,
        };
        second.dropped_noise = 2;
        second.headless_lines = 6;
        second.truncated_lines = 4;
        second.spooled = 6;
        second.selection_filtered = 1;
        second.selection_sensitive = 2;
        second.selection_non_text = 4;
        second.selection_historical = 2;
        second.identity_unknown = 2;
        // 第二批又报了一次暂停：只记第一次（暂停后本来就会跳出，这里只是钉住汇总口径）。
        second.paused = true;
        second.spool_bytes = 9999;
        // 触顶与出口失败都取“最后一次看到的”，量由各自签名去重后只报一行。
        second.capacity = Some(FamilyCapacity {
            tracked: 512,
            max_files: 512,
            refused: 1,
        });
        second.sink_error = Some("tcp 10.0.0.1:9000 refused".to_string());
        reports.observe(&second);

        assert_eq!(reports.withheld.records, 3);
        assert_eq!(reports.withheld.bytes, 150);
        assert_eq!(reports.dropped_noise, 3);
        assert_eq!(reports.headless_lines, 10, "无头行跨批累加");
        assert_eq!(reports.truncated_lines, 7, "截断数是跨批累加的");
        assert_eq!(reports.spooled, 11);
        assert_eq!(reports.selection_filtered, 3);
        assert_eq!(reports.selection_sensitive, 3);
        assert_eq!(reports.selection_non_text, 9);
        assert_eq!(reports.selection_historical, 5);
        assert_eq!(reports.identity_unknown, 3);
        assert_eq!(reports.paused_spool_bytes, Some(1234), "暂停只记第一次");
        assert_eq!(
            reports.capacity.as_ref().map(|capacity| capacity.refused),
            Some(1),
            "触顶取最后一次"
        );
        assert_eq!(
            reports.sink_error.as_deref(),
            Some("tcp 10.0.0.1:9000 refused"),
            "出口失败取最后一次（目标/原因会变）"
        );
    }

    /// 追平的唯一进度判据是「本批读到了行」。
    ///
    /// 用 `records_processed` 会漏：噪音全丢 / 多行未封口时它可以是 0；
    /// 用 `checkpoint_offset` 也会漏：未封口块下它不前进。
    #[test]
    fn made_progress_means_lines_were_read_and_nothing_is_stuck() {
        assert!(InputTickReports::made_progress(&outcome(1)));
        assert!(
            !InputTickReports::made_progress(&outcome(0)),
            "已追平就不再循环"
        );

        let mut paused = outcome(10);
        paused.paused = true;
        assert!(
            !InputTickReports::made_progress(&paused),
            "spool 暂停时继续读只会把积压堆高"
        );

        let mut failed = outcome(10);
        failed.sink_error = Some("refused".to_string());
        assert!(
            !InputTickReports::made_progress(&failed),
            "出口写失败时继续读只会把 spool 堆得更高"
        );
    }

    #[test]
    fn catchup_can_be_disabled_by_either_zero() {
        let logs = LogsSection {
            catchup_slice_ms: 0,
            ..Default::default()
        };
        let budget = CatchupBudget::new(&logs);
        assert!(
            budget.slice_deadline().is_none(),
            "slice=0 必须回到「每 tick 一批」"
        );
        assert!(!budget.exhausted(), "关闭追平时不应报预算耗尽");

        let logs = LogsSection {
            catchup_budget_ms: 0,
            ..Default::default()
        };
        assert!(CatchupBudget::new(&logs).slice_deadline().is_none());
    }

    #[test]
    fn catchup_slice_never_exceeds_the_tick_budget() {
        let logs = LogsSection {
            catchup_slice_ms: 5_000,
            catchup_budget_ms: 1_000,
            ..Default::default()
        };
        let budget = CatchupBudget::new(&logs);
        let deadline = budget.slice_deadline().expect("追平开启时必须给截止时间");
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(
            remaining <= Duration::from_millis(1_000),
            "单个片不能越过整轮预算（实际剩余 {remaining:?}）"
        );
    }

    #[test]
    fn tick_budget_is_a_hard_cap_even_when_the_slice_is_longer() {
        // 配置把片写得比预算长时不放大预算：采集段不能因此吃掉整拍。
        let logs = LogsSection {
            catchup_slice_ms: 400,
            catchup_budget_ms: 10,
            ..Default::default()
        };
        let budget = CatchupBudget::new(&logs);
        let deadline = budget.slice_deadline().expect("追平开启时必须有截止时间");
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(
            remaining <= Duration::from_millis(10),
            "整轮预算是硬上限（实际剩余 {remaining:?}）"
        );
    }

    #[test]
    fn uplink_health_reports_recovery_once_and_only_after_a_real_send() {
        let mut health = UplinkHealth::default();

        // 安静且没失败：不宣告任何事（“没试就不知道”）。
        assert!(health.note_tick(false, false).is_none());
        // 真的发出去过、也没失败：同样不宣告。
        assert!(health.note_tick(false, true).is_none());

        // 失败 → 只有**真的发出去了**才算恢复。
        assert!(health.note_tick(true, false).is_none());
        assert!(
            health.note_tick(false, false).is_none(),
            "没试就不算恢复（不能臆造健康）"
        );
        let recovery = health.note_tick(false, true).expect("recovery line");
        assert!(recovery.contains("UplinkRecovered"), "{recovery}");
        // 只报一次。
        assert!(health.note_tick(false, true).is_none());

        // 再次失败 → 恢复 → 再报一次（跳动的出口不该静默）。
        assert!(health.note_tick(true, true).is_none());
        assert!(health.note_tick(false, true).is_some());
    }
    use crate::config::agent_config::{LogsOutputSection, LogsTcpOutputSection};

    fn output(kind: &str, framing: &str) -> LogsOutputSection {
        LogsOutputSection {
            kind: kind.to_string(),
            tcp: LogsTcpOutputSection {
                framing: framing.to_string(),
                ..Default::default()
            },
            ..Default::default()
        }
    }

    #[test]
    fn a_line_tcp_uplink_is_forced_to_length_framing() {
        // `line` 分帧靠 `\n` 切帧；连接在帧中途断掉时，残行会被接收端当记录交付。
        // 所以哪怕采的全是单行日志，只要走 TCP 上送就必须固定 `len`。
        assert!(uplink_framing_forced(&output("tcp", "line")));
    }

    #[test]
    fn explicit_len_and_file_uplinks_need_no_force() {
        // 配置已经是 `len`：不重复提示。file sink 逐条 JSON 编码，换行天然安全。
        assert!(!uplink_framing_forced(&output("tcp", "len")));
        assert!(!uplink_framing_forced(&output("file", "line")));
    }

    #[test]
    fn a_standby_output_never_announces_framing_force() {
        // `enabled = false` 是「完全静默」：没有日志/指标帧要发，也就没有分帧被强制这回事。
        // 待命机器每 3s 打一条「你的 line 被改成 len 了」只会让人以为配置没生效。
        let mut standby = output("tcp", "line");
        standby.enabled = false;
        assert!(!uplink_framing_forced(&standby));
    }

    // ------------------------------------------------------------------
    // 跨 tick 复用（P0）：连接与退避状态必须活过一拍
    // ------------------------------------------------------------------

    fn tcp_output(port: u16) -> LogsOutputSection {
        LogsOutputSection {
            kind: "tcp".to_string(),
            tcp: LogsTcpOutputSection {
                addr: "127.0.0.1".to_string(),
                port,
                framing: "line".to_string(),
            },
            ..Default::default()
        }
    }

    /// 数一数字节流里出现了几次某个帧标记。
    fn marker_count(bytes: &[u8], marker: &[u8]) -> usize {
        bytes
            .windows(marker.len())
            .filter(|window| *window == marker)
            .count()
    }

    /// 同一目标上的两拍必须共用**一条**连接。
    ///
    /// 这是 `TcpRecordSink` 的连接与指数退避能活过一拍的前提：每拍重连既是对端的连接抖动，
    /// 也会让 `1s..30s` 的退避跨不过 tick（断网时 3s 节奏被 5s 连接超时拉成 8s）。
    #[tokio::test(flavor = "current_thread")]
    async fn the_sink_slot_reuses_one_connection_across_ticks() {
        use tokio::io::AsyncReadExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = listener.local_addr().expect("addr").port();
        // 只 accept 一次：第二拍若重连，就会在 backlog 里另起一条连接，这里只能看到一条。
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let mut seen = Vec::new();
            let mut buf = [0u8; 1024];
            loop {
                let read = socket.read(&mut buf).await.expect("read");
                if read == 0 {
                    break;
                }
                seen.extend_from_slice(&buf[..read]);
            }
            seen
        });

        let output = tcp_output(port);
        let mut slot = TelemetrySinkSlot::default();
        for seq in [1u64, 2] {
            let sink = slot.get_or_build(&output, None).expect("sink");
            sink.write_fact(
                &DataFrame::new("agent-1", "2026-11-08T00:00:00Z", seq),
                b"{}",
            )
            .await
            .expect("write fact");
        }
        // 丢掉槽位 → 连接关闭 → server 读到 EOF 收尾。
        drop(slot);

        let seen = server.await.expect("server task");
        assert_eq!(
            marker_count(&seen, b" OBSFACT:"),
            2,
            "两拍的两帧必须落在同一条连接上"
        );
    }

    /// 复用的真正目的：**指数退避必须活过一拍**。
    ///
    /// 以前 sink 每 tick 重建，`next_attempt_at` / `backoff` 跟着实例一起丢——
    /// 断网时每拍都从 0 重来，5 秒连接超时把 3 秒节奏拉成 8 秒。
    /// 本用例不验“连接被复用”（那是另一个用例），验的是**退避状态没被扔**：
    /// 第二拍必须直接按退避失败，而不是再发起一次连接。
    #[tokio::test(flavor = "current_thread")]
    async fn the_sink_slot_keeps_the_backoff_window_across_ticks() {
        // 拿一个确定没人监听的端口：bind 成功后立刻释放。
        let port = {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            listener.local_addr().expect("addr").port()
        };
        let output = tcp_output(port);
        let mut slot = TelemetrySinkSlot::default();

        // 第一拍：真的去连，被拒 → 进退避。
        let first = slot
            .get_or_build(&output, None)
            .expect("第一拍要能构造 sink")
            .write_fact(&DataFrame::new("agent-1", "2026-11-08T00:00:00Z", 1), b"{}")
            .await
            .expect_err("没人监听，必须失败");
        assert!(
            !first.to_string().contains("backoff"),
            "第一次是**真连接失败**，不是退避: {first}"
        );

        // 第二拍（同一目标）：**不得再连一次**，直接按退避失败。
        let second = slot
            .get_or_build(&output, None)
            .expect("第二拍要能取回同一份 sink")
            .write_fact(&DataFrame::new("agent-1", "2026-11-08T00:00:00Z", 2), b"{}")
            .await
            .expect_err("退避窗口内必须失败");
        assert!(
            second.to_string().contains("tcp uplink in backoff"),
            "退避状态必须活过一拍（否则每拍重连，退避等于没有）: {second}"
        );
    }

    /// 目标变了必须重建：留着指向旧地址的连接是错的（那是上一份授权的出口）。
    #[tokio::test(flavor = "current_thread")]
    async fn the_sink_slot_rebuilds_when_the_target_changes() {
        use tokio::io::AsyncReadExt;

        let first = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind first");
        let second = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind second");
        let first_port = first.local_addr().expect("addr").port();
        let second_port = second.local_addr().expect("addr").port();
        let reader = |listener: tokio::net::TcpListener| {
            tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.expect("accept");
                let mut seen = Vec::new();
                let mut buf = [0u8; 1024];
                loop {
                    let read = socket.read(&mut buf).await.expect("read");
                    if read == 0 {
                        break;
                    }
                    seen.extend_from_slice(&buf[..read]);
                }
                seen
            })
        };
        let first_server = reader(first);
        let second_server = reader(second);

        let mut slot = TelemetrySinkSlot::default();
        for (port, seq) in [(first_port, 1u64), (second_port, 2)] {
            let sink = slot.get_or_build(&tcp_output(port), None).expect("sink");
            sink.write_fact(
                &DataFrame::new("agent-1", "2026-11-08T00:00:00Z", seq),
                b"{}",
            )
            .await
            .expect("write fact");
        }
        drop(slot);

        let to_first = first_server.await.expect("first server");
        let to_second = second_server.await.expect("second server");
        assert_eq!(marker_count(&to_first, b" OBSFACT:"), 1);
        assert_eq!(
            marker_count(&to_second, b" OBSFACT:"),
            1,
            "换了目标就必须新建连接，而不是继续往旧地址写"
        );
    }
}

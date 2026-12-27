use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};

use orion_error::{conversion::ToStructError, prelude::*};

use crate::config_runtime::SYSTEM_CONFIG_DIR;
use crate::daemon;
use crate::enrollment::is_registered_agent_id;
use crate::error::{AgentdReason, AgentdResult};
use crate::self_observability;
use crate::service::{
    self, ServiceCommand, ServiceCommandOutcome, ServiceLayout, ServicePlatform, ServiceSpec,
};
use crate::state_store;
use crate::telemetry::metrics::probe_cli::{ProbeDomain, ProbeRequest};
use wist_shared::time::now_ts_ms;

const CONFIG_DIR: &str = "wist-agentd";
/// `refresh-facts` 默认等多久（秒）。一个 tick 是 3s，加上强拉策略（最坏 5s）与全量探针；
/// 15s 能盖住正常路径，等不到就如实说「守护进程可能没在跑」。
const REFRESH_FACTS_DEFAULT_WAIT_SECS: u64 = 15;
/// `--wait` 的上限（秒）：全量重采本身可能很慢，不要让人写出一个卡一整天的等待。
const REFRESH_FACTS_MAX_WAIT_SECS: u64 = 120;

pub(crate) async fn run() -> AgentdResult<i32> {
    let root =
        std::env::current_dir().source_err(AgentdReason::system_error(), "resolve current dir")?;
    run_from_args_async(root, std::env::args_os().skip(1)).await
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Command {
    Help,
    Version,
    Run,
    InitConfig {
        stdout_only: bool,
    },
    Service(ServiceRequest),
    Enroll(EnrollRequest),
    /// 自我诊断：只读地探一遍本机（见 [`crate::doctor`]）。默认人读文本，`--json` 给机器。
    Doctor {
        json: bool,
        offline: bool,
    },
    /// 手动「重采 + 重报」：写请求文件，守护进程下一个 tick 全量重采并立即上报事实。
    ///
    /// `wait_secs = 0` 不等待结果（只入队）；否则轮询结果文件最多这么久。
    RefreshFacts {
        wait_secs: u64,
    },
    /// 手工刷新一组「知识 / 期望状态」（`--all` 或 `--only <kinds>`）。
    ///
    /// 与 `refresh-facts` 的区别：后者只重采事实；这里可以点名任一来源，且**结果逐项**
    /// 记进命令台账（`policies=updated work=unchanged`）。
    Refresh {
        what: Vec<String>,
        wait_secs: u64,
    },
    /// 选择类 label 的本机视图与缓存操作（`show` / `refresh` / `clear-cache`）。
    MetricsLabels {
        action: MetricsLabelsAction,
    },
    /// 一次性调查（只读）：当场查一个问题并给证据表（见 [`crate::investigate`]）。
    Investigate {
        request: crate::investigate::InvestigateRequest,
        json: bool,
    },
    /// 单次采集 + 落文件：不启服务、不进授权链路（见 [`crate::telemetry::metrics::probe_cli`]）。
    Probe(ProbeRequest),
    /// 本地执行一条 ActionPlan（E0：不经网关；用于联调与排障）。
    RunPlan {
        plan_path: Option<PathBuf>,
        run_dir: Option<PathBuf>,
        state_dir: Option<PathBuf>,
        exec_bin: Option<PathBuf>,
        json: bool,
    },
}

/// `metrics-labels` 子命令的动作。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MetricsLabelsAction {
    /// 打印本机缓存（生效值 + 每键来源）。
    Show,
    /// 让守护进程立刻拉一次（走命令队列，结果进台账）。
    Refresh,
    /// 删掉本机缓存文件。守护进程内存里的那份要到重启 / 下一次拉取才变。
    ClearCache,
}

impl MetricsLabelsAction {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "show" => Some(Self::Show),
            "refresh" => Some(Self::Refresh),
            "clear-cache" => Some(Self::ClearCache),
            _ => None,
        }
    }
}

const METRICS_LABELS_ACTIONS: &str = "show | refresh | clear-cache";

/// `service` 子命令的动作。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ServiceAction {
    Print,
    Install,
    Uninstall,
    Status,
}

const SERVICE_ACTIONS: &str = "print | install | uninstall | status";

/// `service` 子命令的参数。
#[derive(Debug, Clone, PartialEq, Eq)]
struct ServiceRequest {
    action: ServiceAction,
    /// 仅 `print` 可用：为目标平台渲染定义（例如在 macOS 上为 Linux 生成 unit）。
    platform: Option<ServicePlatform>,
    bin: Option<PathBuf>,
    force: bool,
    activate: bool,
    /// 仅 `install` 可用：安装前用这个一次性 token 完成注册（不落盘）。
    enrollment_token: Option<String>,
}

/// `enroll` 子命令的参数（用一次性 token 注册，token 不落盘）。
#[derive(Debug, Clone, PartialEq, Eq)]
struct EnrollRequest {
    /// `Some` = `--token <value>`；`None` + `stdin` = `--token-stdin`；都没有则走配置/环境变量。
    token: Option<String>,
    token_stdin: bool,
    /// `--force`：先丢掉本地身份（凭据 state + 已签发的客户端证书）再重新注册。
    force: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedArgs {
    command: Command,
    config_dir: Option<PathBuf>,
}

pub(crate) async fn run_from_args_async<I, S>(root: PathBuf, args: I) -> AgentdResult<i32>
where
    I: IntoIterator<Item = S>,
    S: Into<OsString>,
{
    let parsed = parse_command(args).map_err(|err| {
        AgentdReason::InvalidArgs
            .to_err()
            .with_detail(err.to_string())
    })?;
    match parsed.command {
        Command::Help => {
            print!("{}", usage_message());
            Ok(0)
        }
        Command::Version => {
            println!("wist-agentd {}", env!("CARGO_PKG_VERSION"));
            Ok(0)
        }
        Command::Run => {
            run_daemon(root, parsed.config_dir.as_deref()).await?;
            Ok(0)
        }
        Command::Service(request) => {
            run_service(root, parsed.config_dir.as_deref(), request).await?;
            Ok(0)
        }
        Command::Enroll(request) => {
            run_enroll(root, parsed.config_dir.as_deref(), request).await?;
            Ok(0)
        }
        Command::InitConfig { stdout_only: true } => {
            print!("{}", crate::config_runtime::default_config_template());
            Ok(0)
        }
        Command::InitConfig { stdout_only: false } => {
            let config_root = match parsed.config_dir.as_deref() {
                Some(path) => resolve_config_dir_arg(&root, path),
                None => default_config_root(),
            };
            let ensured = crate::config_runtime::ensure_default_config(&config_root).conv_err()?;
            let data_root = crate::config_runtime::system_data_root_for(&config_root);
            println!(
                "{}",
                init_config_message(&ensured.path, ensured.created, data_root.as_deref())
            );
            Ok(0)
        }
        Command::Doctor { json, offline } => {
            let config_root = match parsed.config_dir.as_deref() {
                Some(path) => resolve_config_dir_arg(&root, path),
                None => default_config_root(),
            };
            crate::doctor::run(&config_root, json, offline).await
        }
        Command::RefreshFacts { wait_secs } => {
            run_refresh_facts(root, parsed.config_dir.as_deref(), wait_secs).await
        }
        Command::Refresh { what, wait_secs } => {
            run_refresh(root, parsed.config_dir.as_deref(), what, wait_secs).await
        }
        Command::MetricsLabels { action } => {
            run_metrics_labels(root, parsed.config_dir.as_deref(), action).await
        }
        Command::Investigate { request, json } => {
            // 配置是可选的：磁盘调查不依赖 agentd 配置（读不到只是少了一节「agent 自己占多少」）。
            let config_root = match parsed.config_dir.as_deref() {
                Some(path) => Some(resolve_config_dir_arg(&root, path)),
                None => Some(default_config_root()),
            };
            crate::investigate::run(config_root.as_deref(), request, json).await
        }
        Command::Probe(request) => crate::telemetry::metrics::probe_cli::run(request).await,
        Command::RunPlan {
            plan_path,
            run_dir,
            state_dir,
            exec_bin,
            json,
        } => {
            run_local_plan(
                &root,
                parsed.config_dir.as_deref(),
                plan_path.expect("parser guarantees --plan for run-plan"),
                run_dir,
                state_dir,
                exec_bin,
                json,
            )
            .await
        }
    }
}

/// 本地执行一条 `ActionPlan`：`run-plan --plan <file>`。
///
/// 不经网关、不进审批链路：这是**人在机器上跑一条计划**的入口，
/// 与手工 `rm` 同级；真正的远程派发在 E2 才接。
async fn run_local_plan(
    root: &Path,
    config_dir: Option<&Path>,
    plan_path: PathBuf,
    run_dir: Option<PathBuf>,
    state_dir: Option<PathBuf>,
    exec_bin: Option<PathBuf>,
    json: bool,
) -> AgentdResult<i32> {
    use wist_contracts::action_result::FinalStatus;

    let config_root = match config_dir {
        Some(path) => resolve_config_dir_arg(root, path),
        None => default_config_root(),
    };
    // 配置**存在但无效**时不能静默降级：那会让 `run-plan` 跳过本地终审（含验签），
    // 而“改坏配置文件”比“改开关”容易得多。只有**配置不存在**才走无配置的 CLI 用法。
    let config_path = crate::config_runtime::resolve_config_path(&config_root);
    let config = if config_path.exists() {
        Some(
            crate::config_runtime::load_from_path(&config_path).map_err(|err| {
                AgentdReason::system_error().to_err().with_detail(format!(
                    "配置文件 {} 加载失败（不会跳过本地终审）：{err}",
                    config_path.display()
                ))
            })?,
        )
    } else {
        None
    };
    let paths = config
        .as_ref()
        .map(|config| config.paths.clone())
        .unwrap_or_default();
    let execution = config
        .as_ref()
        .map(|config| config.execution.clone())
        .unwrap_or_default();
    let instance_id = config
        .as_ref()
        .and_then(|config| config.agent.instance_name.clone())
        .unwrap_or_else(|| "cli".to_string());

    let run_dir = run_dir.unwrap_or_else(|| PathBuf::from(&paths.run_dir));
    let state_dir = state_dir.unwrap_or_else(|| PathBuf::from(&paths.state_dir));
    let exec_bin = match exec_bin {
        Some(path) => path,
        None => {
            resolve_exec_bin().source_err(AgentdReason::ExecBinUnavailable, "resolve wist-exec")?
        }
    };
    let log_dir = PathBuf::from(&paths.log_dir);
    crate::bootstrap::initialize(root, &run_dir, &state_dir, &log_dir).map_err(|err| {
        AgentdReason::system_error()
            .to_err()
            .with_detail(format!("初始化运行目录失败：{err}"))
    })?;

    let plan: wist_contracts::action_plan::ActionPlan = wist_shared::fs::read_json(&plan_path)
        .map_err(|err| {
            AgentdReason::system_error()
                .to_err()
                .with_detail(format!("读取计划失败 {}：{err}", plan_path.display()))
        })?;
    match config.as_ref() {
        // 手工执行与网关下发走**同一套**本地终审：过期 / 目标 / 能力 / 审批
        // 不会因为「是人敲的命令」就被跳过。否则现场会以为验过了。
        Some(config) => {
            // 信任锚与网关同步目录都算本地输入（验签本身不做网络 I/O）。
            let keys_dir = crate::control::attestation_keys::keys_dir(&config_root);
            let outcome = crate::exec::plan_review::review_with_keys(
                &plan,
                config,
                Some(&keys_dir),
                now_ts_ms(),
            )
            .map_err(|rejection| {
                AgentdReason::system_error().to_err().with_detail(format!(
                    "计划未通过本地终审（{}）：{}",
                    rejection.code, rejection.detail
                ))
            })?;
            if let Some(summary) = outcome.attestation.summary() {
                eprintln!("attestation: {summary}");
            }
        }
        // 没有 agent 配置就没有身份与能力基线，只能做契约校验 —— 如实说没查什么。
        None => {
            wist_validate::action_plan::validate_action_plan(&plan).map_err(|err| {
                AgentdReason::system_error()
                    .to_err()
                    .with_detail(format!("计划校验失败：{}", err.code))
            })?;
            eprintln!(
                "warning: 未加载 agent 配置，已跳过本地终审（expires_at / target / capabilities / approval 未检查）"
            );
        }
    }

    let _submitted = crate::scheduler::submit_local_plan(&crate::scheduler::SchedulerRequest {
        run_dir: run_dir.clone(),
        state_dir: state_dir.clone(),
        plan,
    })
    .map_err(|err| {
        AgentdReason::system_error()
            .to_err()
            .with_detail(format!("计划入队失败：{err}"))
    })?;

    let drained = crate::scheduler::drain_next_with_report_async(&crate::scheduler::DrainRequest {
        run_dir: run_dir.clone(),
        state_dir: state_dir.clone(),
        exec_bin,
        instance_id,
        cancel_grace_ms: execution.cancel_grace_ms,
        stdout_limit_bytes: execution.default_stdout_limit_bytes,
        stderr_limit_bytes: execution.default_stderr_limit_bytes,
    })
    .await?;

    let Some(outcome) = drained else {
        return Err(AgentdReason::system_error().to_err().with_detail(
            "计划已入队但没有被调度（队列头被阻塞，或同一 action 正在执行）".to_string(),
        ));
    };

    let result = &outcome.report.result;
    let result_path = run_dir
        .join(wist_shared::paths::ACTIONS_DIR)
        .join(&outcome.execution_id)
        .join(wist_shared::paths::WORKDIR_RESULT_FILE);

    if json {
        let text = serde_json::to_string_pretty(result).map_err(|err| {
            AgentdReason::system_error()
                .to_err()
                .with_detail(format!("序列化结果失败：{err}"))
        })?;
        println!("{text}");
    } else {
        println!(
            "execution_id={} action_id={} status={} steps={}",
            outcome.execution_id,
            result.action_id,
            result.final_status.as_state_name(),
            result.step_records.len()
        );
        if let Some(reason) = result.exit_reason.as_deref() {
            println!("exit_reason={reason}");
        }
        println!("result={}", result_path.display());
    }

    Ok(match result.final_status {
        FinalStatus::Succeeded => 0,
        _ => 1,
    })
}

#[cfg(test)]
fn run_from_args<I, S>(root: PathBuf, args: I) -> AgentdResult<i32>
where
    I: IntoIterator<Item = S>,
    S: Into<OsString>,
{
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .source_err(AgentdReason::system_error(), "build tokio runtime")?
        .block_on(run_from_args_async(root, args))
}

fn parse_command<I, S>(args: I) -> io::Result<ParsedArgs>
where
    I: IntoIterator<Item = S>,
    S: Into<OsString>,
{
    let args: Vec<OsString> = args.into_iter().map(Into::into).collect();
    let mut command = Command::Run;
    let mut command_explicit = false;
    let mut config_dir = None;
    let mut index = 0usize;

    while index < args.len() {
        let arg = &args[index];
        if arg == "help" || arg == "--help" || arg == "-h" {
            if command_explicit {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "help cannot be combined with another command",
                ));
            }
            command = Command::Help;
            command_explicit = true;
            index += 1;
            continue;
        }
        if arg == "version" || arg == "--version" || arg == "-V" {
            if command_explicit {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "version cannot be combined with another command",
                ));
            }
            command = Command::Version;
            command_explicit = true;
            index += 1;
            continue;
        }
        if arg == "service" {
            if command_explicit {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "multiple commands are not supported",
                ));
            }
            let (request, sub_config_dir, next) = parse_service_request(&args, index + 1)?;
            merge_config_dir(&mut config_dir, sub_config_dir)?;
            command = Command::Service(request);
            command_explicit = true;
            index = next;
            continue;
        }
        if arg == "enroll" {
            if command_explicit {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "multiple commands are not supported",
                ));
            }
            let (request, sub_config_dir, next) = parse_enroll_request(&args, index + 1)?;
            merge_config_dir(&mut config_dir, sub_config_dir)?;
            command = Command::Enroll(request);
            command_explicit = true;
            index = next;
            continue;
        }
        if arg == "--config-dir" {
            let value = config_dir_value(&args, index + 1)?;
            config_dir = Some(PathBuf::from(value));
            index += 2;
            continue;
        }
        if arg == "--stdout" {
            match command {
                Command::InitConfig { .. } => {
                    command = Command::InitConfig { stdout_only: true };
                    index += 1;
                    continue;
                }
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "--stdout is only supported with init-config",
                    ));
                }
            }
        }
        if arg == "init-config" {
            if command_explicit {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "multiple commands are not supported",
                ));
            }
            command = Command::InitConfig { stdout_only: false };
            command_explicit = true;
            index += 1;
            continue;
        }
        if arg == "diagnose" {
            if command_explicit {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "multiple commands are not supported",
                ));
            }
            command = Command::Doctor {
                json: false,
                offline: false,
            };
            command_explicit = true;
            index += 1;
            continue;
        }
        if arg == "refresh-facts" {
            if command_explicit {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "multiple commands are not supported",
                ));
            }
            command = Command::RefreshFacts {
                wait_secs: REFRESH_FACTS_DEFAULT_WAIT_SECS,
            };
            command_explicit = true;
            index += 1;
            continue;
        }
        if arg == "refresh" {
            if command_explicit {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "multiple commands are not supported",
                ));
            }
            // `--all` 是默认？不：**必须显式**指定范围。一次把 6 个来源全刷一遍代价不小，
            // 手滑敲一个 `refresh` 不该悄悄触发它。
            command = Command::Refresh {
                what: Vec::new(),
                wait_secs: REFRESH_FACTS_DEFAULT_WAIT_SECS,
            };
            command_explicit = true;
            index += 1;
            continue;
        }
        if arg == "--all" {
            match &mut command {
                Command::Refresh { what, .. } => {
                    *what = refresh_all_sources();
                    index += 1;
                    continue;
                }
                Command::Probe(request) => {
                    request.all = true;
                    index += 1;
                    continue;
                }
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "--all is only supported with refresh / probe",
                    ));
                }
            }
        }
        if arg == "--only" {
            match &mut command {
                Command::Refresh { what, .. } => {
                    let value = option_value(&args, index + 1, "--only")?;
                    let text = value.to_string_lossy();
                    *what = parse_refresh_sources(&text)?;
                    index += 2;
                    continue;
                }
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "--only is only supported with refresh",
                    ));
                }
            }
        }
        if arg == "metrics-labels" {
            if command_explicit {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "multiple commands are not supported",
                ));
            }
            index += 1;
            let Some(candidate) = args.get(index) else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("metrics-labels needs an action: {METRICS_LABELS_ACTIONS}"),
                ));
            };
            let text = candidate.to_string_lossy();
            let Some(action) = MetricsLabelsAction::parse(&text) else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "unknown metrics-labels action {text:?} (supported: {METRICS_LABELS_ACTIONS})"
                    ),
                ));
            };
            command = Command::MetricsLabels { action };
            command_explicit = true;
            index += 1;
            continue;
        }
        if arg == "investigate" {
            if command_explicit {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "multiple commands are not supported",
                ));
            }
            index += 1;
            // 可选的题目紧跟其后（`investigate disk`）；不写题目就是默认的磁盘调查。
            let mut request = crate::investigate::InvestigateRequest::default();
            if let Some(candidate) = args.get(index)
                && !looks_like_option(candidate)
            {
                let topic = candidate.to_string_lossy().into_owned();
                request = crate::investigate::InvestigateRequest::for_topic(&topic)
                    .map_err(|detail| io::Error::new(io::ErrorKind::InvalidInput, detail))?;
                index += 1;
            }
            command = Command::Investigate {
                request,
                json: false,
            };
            command_explicit = true;
            continue;
        }
        if arg == "probe" {
            if command_explicit {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "multiple commands are not supported",
                ));
            }
            index += 1;
            let Some(candidate) = args.get(index) else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("probe needs a domain: {}", ProbeDomain::supported()),
                ));
            };
            let text = candidate.to_string_lossy();
            let Some(domain) = ProbeDomain::parse(&text) else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "unknown probe domain {text:?} (supported: {})",
                        ProbeDomain::supported()
                    ),
                ));
            };
            command = Command::Probe(ProbeRequest::new(domain));
            command_explicit = true;
            index += 1;
            continue;
        }
        if arg == "run-plan" {
            if command_explicit {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "multiple commands are not supported",
                ));
            }
            command = Command::RunPlan {
                plan_path: None,
                run_dir: None,
                state_dir: None,
                exec_bin: None,
                json: false,
            };
            command_explicit = true;
            index += 1;
            continue;
        }
        if arg == "--plan" || arg == "--run-dir" || arg == "--state-dir" || arg == "--exec-bin" {
            let value = option_value(&args, index + 1, arg.to_str().unwrap_or("flag"))?;
            match &mut command {
                Command::RunPlan {
                    plan_path,
                    run_dir,
                    state_dir,
                    exec_bin,
                    ..
                } => match arg.to_str().unwrap_or_default() {
                    "--plan" => *plan_path = Some(PathBuf::from(value)),
                    "--run-dir" => *run_dir = Some(PathBuf::from(value)),
                    "--state-dir" => *state_dir = Some(PathBuf::from(value)),
                    "--exec-bin" => *exec_bin = Some(PathBuf::from(value)),
                    _ => unreachable!("flag was matched above"),
                },
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("{arg:?} is only supported with run-plan"),
                    ));
                }
            }
            index += 2;
            continue;
        }
        if arg == "--no-wait" {
            match &mut command {
                Command::RefreshFacts { wait_secs } | Command::Refresh { wait_secs, .. } => {
                    *wait_secs = 0;
                    index += 1;
                    continue;
                }
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "--no-wait is only supported with refresh / refresh-facts",
                    ));
                }
            }
        }
        if arg == "--wait" {
            match &mut command {
                Command::RefreshFacts { wait_secs } | Command::Refresh { wait_secs, .. } => {
                    let value = option_value(&args, index + 1, "--wait")?;
                    let parsed = value.to_str().and_then(|text| text.parse::<u64>().ok());
                    let Some(seconds) = parsed else {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "--wait needs a non-negative integer number of seconds",
                        ));
                    };
                    *wait_secs = seconds.min(REFRESH_FACTS_MAX_WAIT_SECS);
                    index += 2;
                    continue;
                }
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "--wait is only supported with refresh / refresh-facts",
                    ));
                }
            }
        }
        if let Some(flag) = arg
            .to_str()
            .filter(|text| INVESTIGATE_VALUE_FLAGS.contains(text))
        {
            let value = option_value(&args, index + 1, flag)?;
            let Command::Investigate { request, .. } = &mut command else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("{flag} is only supported with investigate"),
                ));
            };
            apply_investigate_option(request, flag, value)?;
            index += 2;
            continue;
        }
        if let Some(flag) = arg.to_str().filter(|text| PROBE_VALUE_FLAGS.contains(text)) {
            let value = option_value(&args, index + 1, flag)?;
            let Command::Probe(request) = &mut command else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("{flag} is only supported with probe"),
                ));
            };
            let text = value.to_string_lossy();
            match flag {
                "--addr" => request.addr = Some(text.into_owned()),
                "--password-file" => request.password_file = Some(PathBuf::from(value)),
                "--out" => request.out = Some(PathBuf::from(value)),
                "--timeout-ms" => {
                    let parsed = text.parse::<u64>().ok();
                    let Some(timeout_ms) = parsed.filter(|value| *value > 0) else {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "--timeout-ms needs a positive integer number of milliseconds",
                        ));
                    };
                    request.timeout_ms = timeout_ms;
                }
                "--security-protocol" => {
                    let protocol = text.trim().to_ascii_uppercase();
                    if !matches!(
                        protocol.as_str(),
                        "PLAINTEXT" | "SSL" | "SASL_PLAINTEXT" | "SASL_SSL"
                    ) {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "--security-protocol must be PLAINTEXT | SSL | SASL_PLAINTEXT | SASL_SSL",
                        ));
                    }
                    request.security_protocol = Some(protocol);
                }
                "--username" => request.username = Some(text.into_owned()),
                "--ca-file" => request.ca_file = Some(PathBuf::from(value)),
                "--group" => {
                    for group in text.split(',').map(str::trim).filter(|g| !g.is_empty()) {
                        request.group_allowlist.push(group.to_string());
                    }
                }
                "--max-groups" => {
                    let parsed = text.parse::<usize>().ok();
                    let Some(max_groups) = parsed.filter(|value| *value > 0) else {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "--max-groups needs a positive integer",
                        ));
                    };
                    request.max_groups = Some(max_groups);
                }
                "--lag-threshold" => {
                    let parsed = text.parse::<i64>().ok();
                    let Some(lag_threshold) = parsed.filter(|value| *value >= 0) else {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "--lag-threshold needs a non-negative integer",
                        ));
                    };
                    request.lag_threshold = Some(lag_threshold);
                }
                _ => unreachable!("PROBE_VALUE_FLAGS 与分支必须一一对应"),
            }
            index += 2;
            continue;
        }
        if arg == "--list" {
            match &mut command {
                Command::Probe(request) => {
                    request.list = true;
                    index += 1;
                    continue;
                }
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "--list is only supported with probe",
                    ));
                }
            }
        }
        if arg == "--json" {
            match &mut command {
                Command::Doctor { json, .. } => {
                    *json = true;
                    index += 1;
                    continue;
                }
                Command::Investigate { json, .. } => {
                    *json = true;
                    index += 1;
                    continue;
                }
                Command::Probe(request) => {
                    request.json = true;
                    index += 1;
                    continue;
                }
                Command::RunPlan { json, .. } => {
                    *json = true;
                    index += 1;
                    continue;
                }
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "--json is only supported with diagnose / investigate / probe / run-plan",
                    ));
                }
            }
        }
        if arg == "--offline" {
            match &mut command {
                Command::Doctor { offline, .. } => {
                    *offline = true;
                    index += 1;
                    continue;
                }
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "--offline is only supported with diagnose",
                    ));
                }
            }
        }

        let display = PathBuf::from(arg).display().to_string();
        // 拼错子命令时给一句「你是不是想输入 X」——比干巴巴一句 unknown 有用得多。
        let suggestion = arg
            .to_str()
            .and_then(suggest_command)
            .map(|candidate| format!(" (did you mean `{candidate}`?)"))
            .unwrap_or_default();
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "unknown argument or command: {display}{suggestion} (supported: help | version | init-config [--stdout] | service <print|install|uninstall|status> | enroll | diagnose [--json] [--offline] | refresh-facts [--wait <secs> | --no-wait] | refresh <--all | --only policies,work,facts,metrics-labels[,credentials[,uplink]]> [--wait <secs> | --no-wait] | metrics-labels <show|refresh|clear-cache> | investigate [topic] [--path <dir>] [--top <n>] [--min-size <size>] [--depth <n>] [--max-seconds <n>] [--json] | probe <pg|mysql|doris|kafka> [--addr <host:port>] [--password-file <path>] [--out <dir|file>] [--timeout-ms <n>] [--list] [--all] [--security-protocol <p>] [--username <u>] [--ca-file <path>] [--json] | run-plan --plan <file> [--run-dir <dir>] [--state-dir <dir>] [--exec-bin <path>] [--json] | --config-dir <path>)",
            ),
        ));
    }

    // `refresh` 必须显式给范围：一次刷 4 个来源代价不小，手滑敲一个 `refresh` 不该触发它。
    if let Command::Refresh { what, .. } = &command
        && what.is_empty()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refresh needs a scope: --all or --only <sources>",
        ));
    }

    // `run-plan` 没有计划文件就什么也做不了。
    if let Command::RunPlan { plan_path, .. } = &command
        && plan_path.is_none()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "run-plan needs --plan <file>",
        ));
    }

    // `--addr` 是「只看这一台」，与「看全部 / 只看自探候选」互斥。
    if let Command::Probe(request) = &command
        && request.addr.is_some()
        && (request.all || request.list)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--addr cannot be combined with --list or --all",
        ));
    }

    Ok(ParsedArgs {
        command,
        config_dir,
    })
}

fn config_dir_value(args: &[OsString], value_index: usize) -> io::Result<&OsString> {
    option_value(args, value_index, "--config-dir")
}

/// 可选子命令名（给拼错时做建议用）。
const KNOWN_COMMANDS: &[&str] = &[
    "help",
    "version",
    "init-config",
    "service",
    "enroll",
    "diagnose",
    "refresh-facts",
    "refresh",
    "metrics-labels",
    "investigate",
    "probe",
    "run-plan",
];

/// `investigate` 的取值参数（题目本身的选项）。
const INVESTIGATE_VALUE_FLAGS: &[&str] = &[
    "--path",
    "--top",
    "--min-size",
    "--depth",
    "--max-seconds",
    "--since",
    "--limit",
    "--source",
];

/// `probe` 的取值参数（单次采集）。
const PROBE_VALUE_FLAGS: &[&str] = &[
    "--addr",
    "--password-file",
    "--out",
    "--timeout-ms",
    "--security-protocol",
    "--username",
    "--ca-file",
    "--group",
    "--max-groups",
    "--lag-threshold",
];

/// 把一个 `investigate` 选项写到请求上（并且**当场夹紧**，与 `--wait` 同一做法）。
fn apply_investigate_option(
    request: &mut crate::investigate::InvestigateRequest,
    flag: &str,
    value: &OsString,
) -> io::Result<()> {
    let text = value.to_str().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{flag} needs a text value"),
        )
    })?;
    match flag {
        "--path" => {
            // 只认绝对路径：相对路径取决于进程 cwd，同一台机器换一种启动方式就翻面。
            if !crate::investigate::is_absolute_path_text(text) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("--path needs an absolute directory, got `{text}`"),
                ));
            }
            request.path = Some(PathBuf::from(text));
        }
        "--top" => request.top = parse_investigate_number(flag, text)? as usize,
        "--depth" => request.depth = parse_investigate_number(flag, text)? as usize,
        "--max-seconds" => request.max_seconds = parse_investigate_number(flag, text)?,
        "--since" => request.since = Some(parse_investigate_number(flag, text)?),
        "--limit" => request.limit = parse_investigate_number(flag, text)? as usize,
        "--source" => {
            crate::investigate_logins::SourceFilter::parse(text).map_err(|detail| {
                io::Error::new(io::ErrorKind::InvalidInput, format!("--source: {detail}"))
            })?;
            request.source = Some(text.trim().to_string());
        }
        "--min-size" => {
            request.min_size = crate::investigate::parse_size(text).map_err(|detail| {
                io::Error::new(io::ErrorKind::InvalidInput, format!("--min-size: {detail}"))
            })?
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unsupported investigate option {flag}"),
            ));
        }
    }
    request.normalize();
    Ok(())
}

fn parse_investigate_number(flag: &str, text: &str) -> io::Result<u64> {
    text.parse::<u64>().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{flag} needs a non-negative integer, got `{text}`"),
        )
    })
}

/// 拼错的子命令 → 最接近的那个（简单的编辑距离，够用且不引新依赖）。
///
/// 只在「明显比乱输更像」时才建议（距离 ≤ 2 且小于候选长度）。
fn suggest_command(arg: &str) -> Option<&'static str> {
    let needle = arg.trim_start_matches('-').to_ascii_lowercase();
    let mut best: Option<(&'static str, usize)> = None;
    for candidate in KNOWN_COMMANDS {
        let distance = edit_distance(&needle, candidate);
        if distance <= 2 && distance < candidate.chars().count() {
            let better = match best {
                Some((_, best_distance)) => distance < best_distance,
                None => true,
            };
            if better {
                best = Some((candidate, distance));
            }
        }
    }
    best.map(|(candidate, _)| candidate)
}

/// 字节级 Levenshtein 距离（ASCII 名称足够；非 ASCII 按 `chars` 计数）。
fn edit_distance(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut previous: Vec<usize> = (0..=b.len()).collect();
    let mut current = vec![0usize; b.len() + 1];
    for (i, ca) in a.iter().enumerate() {
        current[0] = i + 1;
        for (j, cb) in b.iter().enumerate() {
            let substitution = previous[j] + usize::from(ca != cb);
            current[j + 1] = substitution.min(previous[j + 1] + 1).min(current[j] + 1);
        }
        std::mem::swap(&mut previous, &mut current);
    }
    previous[b.len()]
}

/// 取 `flag` 后面的取值；缺失或看起来像另一个选项时报错。
fn option_value<'a>(
    args: &'a [OsString],
    value_index: usize,
    flag: &str,
) -> io::Result<&'a OsString> {
    let Some(value) = args.get(value_index) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("missing value for {flag}"),
        ));
    };
    if looks_like_option(value) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("missing value for {flag}"),
        ));
    }
    Ok(value)
}

fn looks_like_option(value: &OsString) -> bool {
    value.to_str().is_some_and(|text| {
        matches!(
            text,
            "--help"
                | "-h"
                | "--version"
                | "-V"
                | "--stdout"
                | "--config-dir"
                | "--bin"
                | "--for"
                | "--token"
                | "--token-stdin"
                | "--enrollment-token"
                | "--force"
                | "--no-activate"
                | "--json"
                | "--offline"
                | "--wait"
                | "--no-wait"
                | "--path"
                | "--top"
                | "--min-size"
                | "--depth"
                | "--max-seconds"
                | "--since"
                | "--limit"
                | "--source"
                | "--plan"
                | "--run-dir"
                | "--state-dir"
                | "--exec-bin"
        )
    })
}

/// 解析 `service <action> [--bin <path>] [--force] [--no-activate] [--enrollment-token <t>]`。
///
/// 返回 `(请求, 本段解析到的 --config-dir, 下一个待扫描下标)`：子命令参数与全局参数可以**任意顺序**混用
/// （`--config-dir` 在子解析器里一并吃掉，否则 `service install --config-dir X --force` 会把 `--force`
/// 丢回主循环并报“unknown argument”）。
fn parse_service_request(
    args: &[OsString],
    action_index: usize,
) -> io::Result<(ServiceRequest, Option<PathBuf>, usize)> {
    let Some(action) = args.get(action_index) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("missing service action (supported: {SERVICE_ACTIONS})"),
        ));
    };
    let action = match action.to_str() {
        Some("print") => ServiceAction::Print,
        Some("install") => ServiceAction::Install,
        Some("uninstall") => ServiceAction::Uninstall,
        Some("status") => ServiceAction::Status,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "unknown service action: {} (supported: {SERVICE_ACTIONS})",
                    PathBuf::from(action).display()
                ),
            ));
        }
    };

    let mut request = ServiceRequest {
        action,
        platform: None,
        bin: None,
        force: false,
        activate: true,
        enrollment_token: None,
    };
    let mut index = action_index + 1;
    let mut config_dir = None;
    while index < args.len() {
        let arg = &args[index];
        if arg == "--config-dir" {
            let value = option_value(args, index + 1, "--config-dir")?;
            set_config_dir(&mut config_dir, PathBuf::from(value))?;
            index += 2;
            continue;
        }
        if arg == "--force" {
            require_install_action(action, "--force")?;
            request.force = true;
            index += 1;
            continue;
        }
        if arg == "--no-activate" {
            require_install_action(action, "--no-activate")?;
            request.activate = false;
            index += 1;
            continue;
        }
        if arg == "--for" {
            if action != ServiceAction::Print {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "--for is only supported with `service print`",
                ));
            }
            let value = option_value(args, index + 1, "--for")?;
            request.platform = Some(match value.to_str() {
                Some("systemd") | Some("linux") => ServicePlatform::Systemd,
                Some("upstart") | Some("init") => ServicePlatform::Upstart,
                Some("launchd") | Some("macos") => ServicePlatform::Launchd,
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!(
                            "unknown platform for --for: {} (supported: systemd | upstart | launchd)",
                            PathBuf::from(value).display()
                        ),
                    ));
                }
            });
            index += 2;
            continue;
        }
        if arg == "--bin" {
            let value = option_value(args, index + 1, "--bin")?;
            request.bin = Some(PathBuf::from(value));
            index += 2;
            continue;
        }
        if arg == "--enrollment-token" {
            require_install_action(action, "--enrollment-token")?;
            let value = option_value(args, index + 1, "--enrollment-token")?;
            request.enrollment_token = Some(os_string_to_token(value)?);
            index += 2;
            continue;
        }
        break;
    }

    Ok((request, config_dir, index))
}

/// 解析 `enroll [--token <T> | --token-stdin] [--force] [--config-dir <path>]`。
fn parse_enroll_request(
    args: &[OsString],
    start_index: usize,
) -> io::Result<(EnrollRequest, Option<PathBuf>, usize)> {
    let mut request = EnrollRequest {
        token: None,
        token_stdin: false,
        force: false,
    };
    let mut config_dir = None;
    let mut index = start_index;
    while index < args.len() {
        let arg = &args[index];
        if arg == "--config-dir" {
            let value = option_value(args, index + 1, "--config-dir")?;
            set_config_dir(&mut config_dir, PathBuf::from(value))?;
            index += 2;
            continue;
        }
        if arg == "--token" {
            let value = option_value(args, index + 1, "--token")?;
            request.token = Some(os_string_to_token(value)?);
            index += 2;
            continue;
        }
        if arg == "--token-stdin" {
            request.token_stdin = true;
            index += 1;
            continue;
        }
        if arg == "--force" {
            request.force = true;
            index += 1;
            continue;
        }
        break;
    }

    if request.token.is_some() && request.token_stdin {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--token and --token-stdin are mutually exclusive",
        ));
    }
    Ok((request, config_dir, index))
}

/// 写入 `--config-dir` 槽：重复且取值不一致时报错（重复且相同视为幂等）。
fn set_config_dir(slot: &mut Option<PathBuf>, path: PathBuf) -> io::Result<()> {
    if let Some(existing) = slot.as_ref()
        && *existing != path
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "conflicting --config-dir: {} vs {}",
                existing.display(),
                path.display()
            ),
        ));
    }
    *slot = Some(path);
    Ok(())
}

/// 把子解析器里的 `--config-dir` 合入全局槽。
fn merge_config_dir(slot: &mut Option<PathBuf>, value: Option<PathBuf>) -> io::Result<()> {
    match value {
        Some(path) => set_config_dir(slot, path),
        None => Ok(()),
    }
}

/// token 不接受非 UTF-8 值，且去首尾空白（避免 shell 换行混进凭据）。
fn os_string_to_token(value: &OsString) -> io::Result<String> {
    value
        .to_str()
        .map(|text| text.trim().to_string())
        .filter(|text| !text.is_empty())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "enrollment token must be non-empty UTF-8",
            )
        })
}

fn require_install_action(action: ServiceAction, flag: &str) -> io::Result<()> {
    if action == ServiceAction::Install {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("{flag} is only supported with `service install`"),
    ))
}

async fn run_daemon(root: PathBuf, config_dir: Option<&Path>) -> AgentdResult<()> {
    // 上次自升级留下的 `*.old`（旧进程当时还映射着，删不掉）：启动时清一次。
    // 删不掉只是留一份垃圾，不影响任何事。
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        crate::upgrade::cleanup_retired_binaries(dir);
    }

    let config_root = match config_dir {
        Some(path) => resolve_config_dir_arg(&root, path),
        None => default_config_root(),
    };
    let mut config = crate::config_runtime::load_or_init_async(&config_root)
        .await
        .conv_err()?;
    // 运行日志按配置的 `[log]` 段落地：越早初始化，后续诊断（含下面这些启动行）越完整。
    wist_log::init(
        &config.log,
        &wist_log::Identity::new(env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION")),
    );
    let root_dir = PathBuf::from(&config.paths.root_dir);
    let run_dir = PathBuf::from(&config.paths.run_dir);
    let state_dir = PathBuf::from(&config.paths.state_dir);
    let log_dir = PathBuf::from(&config.paths.log_dir);

    // 单实例锁：同一数据 home 下只允许一个 agentd 进程。
    // 覆盖 start.sh / --foreground / 直接运行二进制等所有入口。
    let _instance_lock = crate::single_instance::acquire(&state_dir)?;

    crate::bootstrap::initialize_async(&root_dir, &run_dir, &state_dir, &log_dir)
        .await
        .source_err(
            AgentdReason::system_error(),
            "initialize runtime directories",
        )?;
    // Windows：`C:\ProgramData` 对 Users 有继承的 ReadAndExecute，而我们的 mTLS 私钥
    // 就写在 state 目录里。必须在**写任何凭据之前**把目录 ACL 收紧，否则本地任何用户
    // 都能读走私钥、冒充这台机器接入网关。
    #[cfg(windows)]
    match crate::win_acl::harden_private_dirs(&config_root, &state_dir) {
        Ok(hardened) => {
            log::info!(
                "event=PrivateDirAclHardened config_dir={} state_dir={} files={hardened}",
                config_root.display(),
                state_dir.display()
            );
        }
        Err(err) => {
            // 不阻止启动（有些卷不支持 ACL），但必须留痕：`diagnose` 与日志都能看到。
            log::error!(
                "event=PrivateDirAclUnrestricted config_dir={} state_dir={} error={err}",
                config_root.display(),
                state_dir.display()
            );
        }
    }

    let config_path = crate::config_runtime::resolve_config_path(&config_root);
    crate::enrollment::ensure_enrolled_with_config_path(&mut config, &state_dir, &config_path)
        .await
        .conv_err()?;
    initialize_runtime_state_async(&state_dir, &config)
        .await
        .source_err(AgentdReason::system_error(), "initialize runtime state")?;
    self_observability::register();
    log::info!(
        "wist-agentd {} starting: config={} mode={} run_dir={} state_dir={} log_dir={}",
        env!("CARGO_PKG_VERSION"),
        config_path.display(),
        if config.control_plane.enabled {
            "managed"
        } else {
            "standalone"
        },
        run_dir.display(),
        state_dir.display(),
        log_dir.display(),
    );
    let exec_bin =
        resolve_exec_bin().source_err(AgentdReason::ExecBinUnavailable, "resolve wist-exec")?;
    // 升级器（同 crate 的另一个二进制）：找不到**不**阻止启动 —— 升级是低频动作，
    // 采集不该因为它缺席就停；真派下升级时会报 rejected 并写清原因。
    let upgrader_bin = match crate::upgrade::resolve_upgrader_bin() {
        Ok(path) => path,
        Err(detail) => {
            log::warn!("{detail}; one-shot work `upgrade` will be rejected until it is installed");
            PathBuf::new()
        }
    };
    let loop_ctx = daemon::DaemonLoop {
        config: &config,
        exec_bin: &exec_bin,
        upgrader_bin: &upgrader_bin,
        config_dir: &config_root,
    };

    if std::env::var("WIST_AGENTD_RUN_ONCE").ok().as_deref() == Some("1") {
        let snapshot = daemon::run_once_async(&loop_ctx).await?;
        self_observability::emit(&snapshot);
        return Ok(());
    }

    daemon::run_forever_async(loop_ctx).await?;
    Ok(())
}

/// 执行 `refresh-facts`：投递一次「重采 + 重报」请求，并按需等守护进程给出结果。
///
/// 为什么用请求文件而不是直接跑一次扫描：
///   * 单实例锁（`flock`）保证同一数据 home 只有一个守护进程，另起一个进程拿不到锁；
///   * 探针/策略的「上次运行时刻」在守护进程内存里，外部进程发不出真实的「全量重采」；
///   * 守护进程没有入站监听面，写文件是唯一不需要动控制面契约的通道。
async fn run_refresh_facts(
    root: PathBuf,
    config_dir: Option<&Path>,
    wait_secs: u64,
) -> AgentdResult<i32> {
    run_refresh_command(
        root,
        config_dir,
        wist_api::status::command_kind::REFRESH_FACTS,
        String::new(),
        wait_secs,
        "fact refresh",
    )
    .await
}

/// `refresh --all | --only <kinds>`：投递一条刷新命令。
async fn run_refresh(
    root: PathBuf,
    config_dir: Option<&Path>,
    what: Vec<String>,
    wait_secs: u64,
) -> AgentdResult<i32> {
    let params =
        serde_json::to_string(&wist_api::status::RefreshParams { what }).map_err(|err| {
            AgentdReason::InvalidArgs
                .to_err()
                .with_detail(err.to_string())
        })?;
    run_refresh_command(
        root,
        config_dir,
        wist_api::status::command_kind::REFRESH,
        params,
        wait_secs,
        "refresh",
    )
    .await
}

/// 投递一条命令并（按需）等守护进程写出结果。`refresh` 与 `refresh-facts` 共用。
async fn run_refresh_command(
    root: PathBuf,
    config_dir: Option<&Path>,
    kind: &str,
    params: String,
    wait_secs: u64,
    noun: &str,
) -> AgentdResult<i32> {
    let (_config, state_dir) = load_config_and_state_dir(root, config_dir).await?;

    let now_ms = now_ts_ms();
    let command = wist_api::status::AgentCommand {
        command_id: format!("local_refresh_{now_ms}"),
        requested_at_ms: now_ms,
        kind: kind.to_string(),
        params,
    };
    let command = match state_store::commands::submit_request_async(&state_dir, &command)
        .await
        .source_err(AgentdReason::system_error(), "queue command")?
    {
        state_store::commands::SubmitOutcome::Queued => {
            println!(
                "command queued: command_id={} file={}",
                command.command_id,
                state_store::commands::request_path(&state_dir).display()
            );
            command
        }
        // 请求文件是单槽：已有一条还没被守护进程取走。覆盖它会让那条命令的 id
        // 永远不会出现在台账里（正在等它的人要白等 15s），所以等**先到的那条**。
        state_store::commands::SubmitOutcome::AlreadyPending(pending) => {
            println!(
                "a refresh request is already queued: command_id={} (not queueing another)",
                pending.command_id
            );
            pending
        }
    };

    if wait_secs == 0 {
        println!("not waiting: the daemon applies it on its next tick (<=3s)");
        return Ok(0);
    }
    println!("waiting up to {wait_secs}s for the daemon to apply it...");

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(wait_secs);
    loop {
        match state_store::commands::load_history_async(&state_dir).await {
            Ok(history) => {
                if let Some(record) = history.find(&command.command_id) {
                    print_command_result(record, noun);
                    return Ok(command_exit_code(&record.outcome));
                }
            }
            Err(err) => eprintln!("warning: failed to read the command ledger: {err}"),
        }
        if tokio::time::Instant::now() >= deadline {
            println!(
                "timed out after {wait_secs}s: the daemon may not be running, or the tick is blocked; \
                 the request stays queued and will run if the daemon starts within 10 minutes"
            );
            return Ok(1);
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
}

/// 读配置与 state 目录。投递类子命令共用。
///
/// 这里**不**顺手初始化配置：一个「投递请求」的命令不该在 /etc 下凭空建文件。
async fn load_config_and_state_dir(
    root: PathBuf,
    config_dir: Option<&Path>,
) -> AgentdResult<(crate::config::agent_config::AgentConfig, PathBuf)> {
    let config_root = match config_dir {
        Some(path) => resolve_config_dir_arg(&root, path),
        None => default_config_root(),
    };
    // 与守护进程读同一份配置：state 目录必须一致，否则请求落在一个没人看的目录里。
    let config_path = crate::config_runtime::resolve_config_path(&config_root);
    if tokio::fs::metadata(&config_path).await.is_err() {
        return Err(AgentdReason::InvalidArgs.to_err().with_detail(format!(
            "no agentd config at {} (run `wist-agentd init-config --config-dir <path>` first)",
            config_path.display()
        )));
    }
    let config = crate::config_runtime::load_from_path_async(&config_path)
        .await
        .conv_err()?;
    let state_dir = PathBuf::from(&config.paths.state_dir);
    Ok((config, state_dir))
}

/// `refresh --all` 的范围：**不含** `uplink` 与 `credentials`。
///
/// * `uplink` 直接决定“发不发、发到哪”，静默批量改它等于让一批本该上送的机器停下来；
/// * `credentials` 是排障动作（提前续期），放进来只会让每次 `--all` 都多打一次控制面。
fn refresh_all_sources() -> Vec<String> {
    [
        wist_api::status::refresh_what::FACTS,
        wist_api::status::refresh_what::POLICIES,
        wist_api::status::refresh_what::WORK,
        wist_api::status::refresh_what::METRICS_LABELS,
    ]
    .into_iter()
    .map(str::to_string)
    .collect()
}

/// 解析 `--only a,b,c`。词表外的值直接拒（打错一个词等于少刷一项，静默更糟）。
fn parse_refresh_sources(text: &str) -> io::Result<Vec<String>> {
    let mut sources: Vec<String> = Vec::new();
    for raw in text.split(',') {
        let value = raw.trim();
        if value.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "--only needs a comma-separated list of sources",
            ));
        }
        if !wist_api::status::refresh_what::ALL.contains(&value) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "unknown refresh source {value:?} (supported: {})",
                    wist_api::status::refresh_what::ALL.join(" / ")
                ),
            ));
        }
        let value = value.to_string();
        if !sources.contains(&value) {
            sources.push(value);
        }
    }
    Ok(sources)
}

/// `metrics-labels show | refresh | clear-cache`
async fn run_metrics_labels(
    root: PathBuf,
    config_dir: Option<&Path>,
    action: MetricsLabelsAction,
) -> AgentdResult<i32> {
    let (config, state_dir) = load_config_and_state_dir(root.clone(), config_dir).await?;
    match action {
        MetricsLabelsAction::Show => {
            let cached = crate::control::metrics_labels::load(&state_dir);
            print!("{}", cached.render());
            if crate::control::metrics_labels::has_manual(&cached) {
                println!("(至少有一个值来自网关侧的手工覆盖；要改请到网关管理面)");
            }
            if !config.metrics.labels.is_empty() {
                // 配置文件里那一段已废弃：如实说明它不生效，免得人以为改它有用。
                println!(
                    "note: [metrics.labels] is deprecated and ignored — the values above come from the gateway"
                );
            }
            Ok(0)
        }
        MetricsLabelsAction::Refresh => {
            let params = serde_json::to_string(&wist_api::status::RefreshParams {
                what: vec![wist_api::status::refresh_what::METRICS_LABELS.to_string()],
            })
            .map_err(|err| {
                AgentdReason::InvalidArgs
                    .to_err()
                    .with_detail(err.to_string())
            })?;
            let code = run_refresh_command(
                root,
                config_dir,
                wist_api::status::command_kind::REFRESH,
                params,
                REFRESH_FACTS_DEFAULT_WAIT_SECS,
                "metrics-labels refresh",
            )
            .await?;
            // 顺手把新值打出来：刷新命令的全部意义就是“看到最新的那份”。
            let cached = crate::control::metrics_labels::load(&state_dir);
            print!("{}", cached.render());
            Ok(code)
        }
        MetricsLabelsAction::ClearCache => {
            match crate::control::metrics_labels::clear_cache(&state_dir) {
                Ok(true) => println!(
                    "cache cleared: {} (a running daemon keeps its in-memory copy until it restarts or fetches again)",
                    crate::control::metrics_labels::path_for(&state_dir).display()
                ),
                Ok(false) => println!("no cache to clear"),
                Err(err) => {
                    return Err(AgentdReason::system_error()
                        .to_err()
                        .with_detail(format!("failed to remove the labels cache: {err}")));
                }
            }
            Ok(0)
        }
    }
}

fn print_command_result(result: &state_store::commands::CommandRecord, noun: &str) {
    let detail = if result.detail.is_empty() {
        String::new()
    } else {
        format!(" detail={}", result.detail)
    };
    match result.outcome.as_str() {
        wist_api::status::command_outcome::SUCCEEDED => println!("{noun}: done{detail}"),
        wist_api::status::command_outcome::FAILED => {
            println!("{noun}: done, but at least one source failed{detail}")
        }
        wist_api::status::command_outcome::NO_UPLINK => println!(
            "{noun}: done, but facts cannot be sent: no TCP data-plane uplink \
             (check [telemetry.logs.output] / the uplink address){detail}"
        ),
        wist_api::status::command_outcome::THROTTLED => {
            println!("ignored: a manual refresh ran too recently{detail}")
        }
        wist_api::status::command_outcome::STALE => {
            println!("not executed: the command was too old{detail}")
        }
        wist_api::status::command_outcome::UNSUPPORTED => {
            println!("not executed: this agentd does not implement the command kind{detail}")
        }
        other => println!("unknown outcome {other}{detail}"),
    }
}

fn command_exit_code(outcome: &str) -> i32 {
    if outcome == wist_api::status::command_outcome::SUCCEEDED {
        0
    } else {
        1
    }
}

/// 执行 `enroll` 子命令：用一次性 token 注册，token 不落盘。
async fn run_enroll(
    root: PathBuf,
    config_dir: Option<&Path>,
    request: EnrollRequest,
) -> AgentdResult<()> {
    let config_root = match config_dir {
        Some(path) => resolve_config_dir_arg(&root, path),
        None => default_config_root(),
    };
    let token = if request.token_stdin {
        Some(read_token_from_stdin()?)
    } else {
        request.token
    };

    let decision = match token {
        // `--force` 只在有 token 时有意义：它做的事就是「把旧身份扔掉、拿 token 重注册」。
        Some(token) if request.force => {
            crate::enrollment::enroll_with_token_forced(&config_root, token)
                .await
                .conv_err()?
        }
        Some(token) => crate::enrollment::enroll_with_token(&config_root, token)
            .await
            .conv_err()?,
        None if request.force => {
            return Err(AgentdReason::InvalidArgs
                .to_err()
                .with_detail("enroll --force requires --token or --token-stdin"));
        }
        // 未给 token：等价于守护进程启动时的注册（用配置/环境变量里的 token）。
        None => crate::enrollment::enroll_from_config(&config_root)
            .await
            .conv_err()?,
    };
    let decision = reject_disabled(&config_root, decision)?;
    report_enrollment(&config_root, decision);
    Ok(())
}

/// 用一次性 token 注册；`Disabled` 视为错误（运维明确要求注册）。
async fn enroll_with_token_at(
    config_root: &Path,
    token: String,
) -> AgentdResult<crate::enrollment::EnrollmentDecision> {
    let decision = crate::enrollment::enroll_with_token(config_root, token)
        .await
        .conv_err()?;
    reject_disabled(config_root, decision)
}

/// `enroll` 的明确语义：配置里关掉了控制面就不能算“注册成功”。
fn reject_disabled(
    config_root: &Path,
    decision: crate::enrollment::EnrollmentDecision,
) -> AgentdResult<crate::enrollment::EnrollmentDecision> {
    match decision {
        crate::enrollment::EnrollmentDecision::Disabled => {
            Err(AgentdReason::Enrollment.to_err().with_detail(format!(
                "control_plane.enabled is false in {}/agentd.toml; enable it (with endpoint) before enrolling",
                config_root.display()
            )))
        }
        other => Ok(other),
    }
}

/// 从 stdin 读一次性 token（避免 token 出现在 argv / shell history）。
fn read_token_from_stdin() -> AgentdResult<String> {
    let mut buffer = String::new();
    std::io::Read::read_to_string(&mut std::io::stdin(), &mut buffer).source_err(
        AgentdReason::system_error(),
        "read enrollment token from stdin",
    )?;
    let token = buffer.trim().to_string();
    if token.is_empty() {
        return Err(AgentdReason::InvalidArgs
            .to_err()
            .with_detail("--token-stdin received an empty token"));
    }
    Ok(token)
}

/// 打印注册结果：只说结果与凭据落点，不吐任何秘密。
fn report_enrollment(config_root: &Path, decision: crate::enrollment::EnrollmentDecision) {
    for line in enrollment_report_lines(config_root, decision) {
        println!("{line}");
    }
}

/// 注册结果报告的各行。
///
/// 抽成纯函数只为了能断言（`report_enrollment` 只负责打印）：注册结果是安装脚本的
/// 最后一步产物，行数与顺序都是对外可见的，靠看日志回归不现实。
///
/// `agent_id=` 只在**真拿到已注册身份**时才出现：配置里没有就退回 state 里的身份；
/// 两边都没有（或只是个占位值，如 `local-agent`）就整行不打 —— 打 `agent_id=-` 会让人
/// 误以为没注册上，而实际原因可能只是这个安装还没注册。
fn enrollment_report_lines(
    config_root: &Path,
    decision: crate::enrollment::EnrollmentDecision,
) -> Vec<String> {
    use crate::enrollment::EnrollmentDecision;

    let label = match decision {
        EnrollmentDecision::Enrolled => "enrolled",
        EnrollmentDecision::ExistingStateIdentity => {
            "already enrolled (state identity, no request sent)"
        }
        EnrollmentDecision::ExistingConfigIdentity => {
            "already enrolled (config identity, no request sent)"
        }
        EnrollmentDecision::Disabled => "enrollment disabled",
    };
    let mut lines = vec![label.to_string()];

    let config_path = crate::config_runtime::resolve_config_path(config_root);
    if let Ok(config) = crate::config_runtime::load_from_path(&config_path) {
        let identity = reported_identity(&config);
        if let Some(agent_id) = identity.agent_id {
            lines.push(format!("agent_id={agent_id}"));
        }
        if let Some(warning) = identity.warning {
            lines.push(warning);
        }
        lines.push(format!(
            "credential_file={}",
            state_store::agent_runtime::path_for(Path::new(&config.paths.state_dir)).display()
        ));
    }
    lines.push("token_persisted=false".to_string());
    lines
}

/// 报告用的身份结论。
struct ReportedIdentity {
    /// 已注册身份；没有就是 `None`。
    agent_id: Option<String>,
    /// 需要提示运维的一行（state 文件读不出来时）；正常情况为 `None`。
    warning: Option<String>,
}

/// state 文件里的身份读取结果。
enum StateIdentity {
    Registered(String),
    /// 还没注册：文件不存在，或里面还是占位值。
    Absent,
    /// 文件在、但读不出来 —— 不能静默当成「没注册」。
    Unreadable(String),
}

/// 报告用的身份：配置里声明的优先，否则取 state 里的；两处都归一化后再判。
///
/// 不能把配置里的原样值直接当身份：`load_from_path` 不会把空串归一成 `None`，
/// 而占位值恰是 agentd 自己生成的默认身份（`local-agent`）。
///
/// state 文件读不出来时单独给一行提示：那份文件是守护进程启动的必需品
/// （`initialize_runtime_state_async` 读它失败会让 daemon 直接起不来），
/// 静默当成「没注册」会把一个真故障藏起来。
fn reported_identity(config: &crate::config::agent_config::AgentConfig) -> ReportedIdentity {
    let from_config = config
        .agent
        .agent_id
        .as_deref()
        .map(str::trim)
        .filter(|value| is_registered_agent_id(value))
        .map(str::to_string);
    let from_state = state_identity(&config.paths.state_dir);

    let warning = match &from_state {
        StateIdentity::Unreadable(detail) => Some(format!(
            "warning: state identity unreadable ({detail}); the daemon will not start until it is restored or removed"
        )),
        StateIdentity::Registered(_) | StateIdentity::Absent => None,
    };
    // 配置里的 agent_id 优先，否则用 state 里的已注册身份。`or`（而非 `or_else`）是 clippy 的要求：
    // 右侧就是一个廉价的 match，没有值得推迟的副作用。
    let agent_id = from_config.or(match from_state {
        StateIdentity::Registered(agent_id) => Some(agent_id),
        StateIdentity::Absent | StateIdentity::Unreadable(_) => None,
    });
    ReportedIdentity { agent_id, warning }
}

/// state 里的已注册身份（`agent_runtime.json`）。
fn state_identity(state_dir: &str) -> StateIdentity {
    let path = state_store::agent_runtime::path_for(Path::new(state_dir));
    if !path.exists() {
        return StateIdentity::Absent;
    }
    match state_store::agent_runtime::load_or_default(&path) {
        Ok(runtime) => {
            let agent_id = runtime.agent_id.trim().to_string();
            if is_registered_agent_id(&agent_id) {
                StateIdentity::Registered(agent_id)
            } else {
                StateIdentity::Absent
            }
        }
        Err(err) => StateIdentity::Unreadable(format!("{}: {err}", path.display())),
    }
}

/// 执行 `service` 子命令：解析安装位置 →（可选）先注册 → 落盘定义 → 交给服务管理器加载。
async fn run_service(
    root: PathBuf,
    config_dir: Option<&Path>,
    request: ServiceRequest,
) -> AgentdResult<()> {
    // Windows：SCM 的托管物是**注册表里的一条记录**，没有可写的定义文件，也没有
    // `systemctl enable` 这种"改完再加载"的步骤 —— 直接调 SCM。因此在这里分流。
    #[cfg(windows)]
    {
        if let Some(platform) = request.platform {
            return Err(AgentdReason::InvalidArgs.to_err().with_detail(format!(
                "Windows 上只能操作 Windows 服务定义（SCM）；收到平台 {}",
                platform.as_str()
            )));
        }
        let config_dir = match config_dir {
            Some(path) => resolve_config_dir_arg(&root, path),
            None => service::default_config_dir(),
        };
        let bin = match request.bin.as_ref() {
            Some(path) => path.clone(),
            None => service::default_bin()?,
        };
        return match request.action {
            ServiceAction::Print => {
                print!("{}", service::windows::print_text(&bin, &config_dir));
                Ok(())
            }
            ServiceAction::Install => {
                if request.enrollment_token.is_some() {
                    return Err(AgentdReason::InvalidArgs.to_err().with_detail(
                        "Windows 上 service install 暂不接受 --enrollment-token；\
                         先 `wist-agentd enroll` 完成注册，再 `service install`",
                    ));
                }
                service::windows::install(&bin, &config_dir, request.force)
            }
            ServiceAction::Uninstall => service::windows::uninstall(),
            ServiceAction::Status => service::windows::status(),
        };
    }

    #[cfg(not(windows))]
    {
        let platform = match request.platform {
        Some(platform) => platform,
        None => ServicePlatform::current().ok_or_else(|| {
            AgentdReason::ServicePathUnresolved.to_err().with_detail(
                "service management is supported on Linux (systemd / upstart) and macOS (launchd) only",
            )
        })?,
    };
        let config_dir = match config_dir {
            Some(path) => resolve_config_dir_arg(&root, path),
            None => service::default_config_dir(),
        };
        let bin = match request.bin.as_ref() {
            Some(path) => path.clone(),
            None => service::default_bin()?,
        };
        let spec = ServiceSpec::new(bin, config_dir);
        let layout = ServiceLayout::resolve(platform)?;

        match request.action {
            ServiceAction::Print => {
                print!("{}", service::render(&layout, &spec));
                Ok(())
            }
            ServiceAction::Install => run_service_install(&layout, &spec, &request).await,
            ServiceAction::Uninstall => run_service_uninstall(&layout, &spec, platform),
            ServiceAction::Status => run_service_status(&layout, &spec),
        }
    }
}

async fn run_service_install(
    layout: &ServiceLayout,
    spec: &ServiceSpec,
    request: &ServiceRequest,
) -> AgentdResult<()> {
    // 先注册再装服务：token 无效/控制面不可达时，不会留下一个启动即报错的半成品服务。
    if let Some(token) = request.enrollment_token.as_ref() {
        let decision = enroll_with_token_at(&spec.config_dir, token.clone()).await?;
        report_enrollment(&spec.config_dir, decision);
    }

    let report = service::install(layout, spec, request.force)?;
    println!(
        "service definition written: {}",
        report.definition_path.display()
    );
    if report.overwritten {
        println!("previous definition overwritten (--force)");
    }
    if !report.bin_present {
        eprintln!(
            "warning: wist-agentd binary not found: {} (install it before starting the service)",
            spec.bin.display()
        );
    }
    if !report.exec_bin_present {
        eprintln!(
            "warning: wist-exec not found next to wist-agentd: {} (the daemon resolves it as a sibling binary; set WARP_INSIGHT_EXEC_BIN or place it there)",
            spec.exec_bin().display()
        );
    }
    if let Some(log_dir) = report.log_dir.as_ref() {
        println!("{} logs: {}", report.platform.as_str(), log_dir.display());
    }
    if !spec.config_dir.is_dir() {
        eprintln!(
            "warning: config dir {} does not exist; the daemon writes the default agentd.toml on first start (run `wist-agentd init-config --config-dir {}` to create and review it before starting)",
            spec.config_dir.display(),
            spec.config_dir.display()
        );
    }

    let activate = service::activate_commands(layout, spec)?;
    if request.activate {
        run_service_commands(&activate)?;
        println!("service activated ({})", layout.platform.as_str());
    } else {
        println!("definition only (--no-activate); activate manually:");
        for command in &activate {
            println!("  {}", command.display_line());
        }
    }
    println!("logs: {}", service::log_hint(layout)?);
    for command in service::inspect_commands(layout, spec) {
        println!("check: {}", command.display_line());
    }
    Ok(())
}

fn run_service_uninstall(
    layout: &ServiceLayout,
    spec: &ServiceSpec,
    platform: ServicePlatform,
) -> AgentdResult<()> {
    // 先停再删：避免留下无人托管的孤儿进程（停止失败的兜底由启动时的 flock 承担）。
    run_service_commands(&service::deactivate_commands(platform, spec))?;
    let removed = service::remove(layout)?;
    println!(
        "service definition {}: {}",
        layout.definition_path.display(),
        if removed { "removed" } else { "not present" }
    );
    Ok(())
}

fn run_service_status(layout: &ServiceLayout, spec: &ServiceSpec) -> AgentdResult<()> {
    let status = service::status(layout, spec)?;
    println!("platform={}", status.platform.as_str());
    println!("definition={}", status.definition_path.display());
    println!("definition_present={}", status.definition_present);
    println!("bin={}", service::path_state(&status.bin));
    println!("exec_bin={}", service::path_state(&status.exec_bin));
    println!("config={}", service::path_state(&status.config_path));
    if let Some(reason) = status.config_error.as_ref() {
        println!("config_error={reason}");
    }
    for (key, path) in [
        ("root_dir", status.root_dir.as_ref()),
        ("run_dir", status.run_dir.as_ref()),
        ("state_dir", status.state_dir.as_ref()),
        ("log_dir", status.log_dir.as_ref()),
    ] {
        match path {
            Some(path) => println!("{key}={}", path.display()),
            None => println!("{key}=-"),
        }
    }
    match status.running {
        Some(true) => println!("running=true"),
        Some(false) => println!("running=false"),
        None => println!("running=unknown (no readable config)"),
    }
    println!("logs={}", status.log_hint);
    for command in service::inspect_commands(layout, spec) {
        println!("check={}", command.display_line());
    }
    Ok(())
}

/// 顺序执行服务管理器命令；`ignore_failure` 的失败只忽略，其余汇总报错。
fn run_service_commands(commands: &[ServiceCommand]) -> AgentdResult<()> {
    let mut failures = Vec::new();
    for command in commands {
        // 服务管理器拆除是异步的（尤其 launchd），瞬时失败靠有界重试吃掉。
        let outcome = service::run_with_retries(command)?;
        if outcome.success || command.ignore_failure {
            continue;
        }
        failures.push(format!(
            "`{}` failed: {}",
            command.display_line(),
            failure_detail(&outcome)
        ));
    }
    if failures.is_empty() {
        return Ok(());
    }
    Err(AgentdReason::ServiceCommandFailed
        .to_err()
        .with_detail(failures.join("; ")))
}

fn failure_detail(outcome: &ServiceCommandOutcome) -> String {
    let text = if outcome.stderr.is_empty() {
        outcome.stdout.as_str()
    } else {
        outcome.stderr.as_str()
    };
    text.lines().next().unwrap_or("no output").to_string()
}

fn init_config_message(path: &Path, created: bool, data_root: Option<&Path>) -> String {
    let config_dir = path
        .parent()
        .map(|value| value.display().to_string())
        .unwrap_or_else(|| CONFIG_DIR.to_string());
    let data_note = match data_root {
        Some(data_root) => format!(
            "\nconfig dir {} is the system location: data (run/state/spool + collected output data/) defaults to {}, logs to {} (declare [paths] to override)",
            config_dir,
            data_root.display(),
            crate::config_runtime::SYSTEM_LOG_DIR
        ),
        None => String::new(),
    };
    if created {
        format!(
            "initialized config directory {} and wrote config file {}{}",
            config_dir,
            path.display(),
            data_note
        )
    } else {
        format!(
            "config file already exists at {} (config directory: {}){}",
            path.display(),
            config_dir,
            data_note
        )
    }
}

fn usage_message() -> &'static str {
    concat!(
        "Usage:\n",
        "  wist-agentd [--config-dir <path>]\n",
        "  wist-agentd help\n",
        "  wist-agentd version\n",
        "  wist-agentd init-config [--stdout] [--config-dir <path>]\n",
        "  wist-agentd service <print|install|uninstall|status> [--bin <path>] [--force] [--no-activate] [--config-dir <path>]\n",
        "  wist-agentd service print --for <systemd|upstart|launchd>   (render for another platform)\n",
        "  wist-agentd enroll [--token <token> | --token-stdin] [--config-dir <path>]\n",
        "  wist-agentd diagnose [--json] [--offline] [--config-dir <path>]\n",
        "  wist-agentd refresh-facts [--wait <secs> | --no-wait] [--config-dir <path>]\n",
        "  wist-agentd refresh <--all | --only <kinds>> [--wait <secs> | --no-wait] [--config-dir <path>]\n",
        "  wist-agentd metrics-labels <show|refresh|clear-cache> [--config-dir <path>]\n",
        "  wist-agentd investigate [disk|load|accounts|persistence|exposure|logins|telemetry-health|weak-passwords]\n",
        "                                 [--path <dir>]\n",
        "                                 [--top <n>] [--limit <n>] [--since <unix>] [--source <ip|cidr>]\n",
        "                                 [--min-size <size>] [--depth <n>]\n",
        "                                 [--max-seconds <n>] [--json] [--config-dir <path>]\n",
        "  wist-agentd probe <pg|mysql|doris|kafka> [--addr <host:port>] [--password-file <path>]\n",
        "                                 [--out <dir|file>] [--timeout-ms <n>] [--json]\n",
        "                                 [--list] [--all] [--security-protocol <p>]\n",
        "                                 [--username <u>] [--ca-file <path>]\n",
        "\n",
        "Commands:\n",
        "  help                 Show this help message.\n",
        "  version              Print the daemon version.\n",
        "  init-config          Initialize config directory wist-agentd/ and write agentd.toml.\n",
        "  init-config --stdout Print the default config template to stdout.\n",
        "  service print        Print the systemd unit / upstart job / launchd plist without touching the system.\n",
        "  service install      Write the service definition and (unless --no-activate) load and start it.\n",
        "  service uninstall    Stop the service and remove its definition.\n",
        "  service status       Show definition / binary / config / lock / log status.\n",
        "  enroll               Enroll with a one-time token; the token is never written to disk.\n",
        "  diagnose             Diagnose this host: config / identity / service / connectivity / uplink.\n",
        "                       Exits nonzero when anything FAILs, so scripts can gate on it.\n",
        "  refresh-facts        Force a full discovery refresh and report the fact summary now\n",
        "                       (the daemon normally reports it at most once per 5 minutes).\n",
        "  refresh --all        Force the repeatable knowledge/desired-state pulls now:\n",
        "                       facts, policies, work, metrics-labels. Never uplink/credentials.\n",
        "  refresh --only ...   Same, for the named sources only (comma-separated).\n",
        "                       `uplink` is allowed here but never in --all: it decides whether\n",
        "                       this host sends at all. `credentials` renews now (troubleshooting).\n",
        "  metrics-labels show  Print the selection labels this host will attach (env/cluster/app...)\n",
        "                       and where each value came from (gateway default/inferred/manual).\n",
        "  metrics-labels refresh  Ask the daemon to re-fetch them now (goes through the ledger).\n",
        "  metrics-labels clear-cache  Remove the local cache file. A running daemon keeps its\n",
        "                       in-memory copy until it restarts or fetches again.\n",
        "  investigate [topic]  One-shot, read-only investigation of this host; prints evidence\n",
        "                       (paths + sizes), not just a verdict.\n",
        "                       Topics: disk (default) | load | accounts | persistence | exposure | logins | telemetry-health | weak-passwords\n",
        "                       (disk / load / telemetry-health: Linux+macOS;\n",
        "                       accounts / persistence / exposure / logins: Linux+Windows;\n",
        "                       weak-passwords: Linux only, needs root and the gateway weak-password dictionary).\n",
        "                       Exits nonzero when anything FAILs.\n",
        "  probe <domain>       Run ONE collection round and write a JSON report (no service,\n",
        "                       no enrollment, no gateway authorization needed).\n",
        "                       Domains: pg | mysql | doris | kafka.\n",
        "                       No --addr: use this host's discovery (Linux only, reads /proc).\n",
        "                       --list: only list discovery candidates (no credentials needed).\n",
        "                       --all: probe/list every domain.\n",
        "                       Exits 0 = all ok, 1 = collection failed, 2 = no target found.\n",
        "\n",
        "Refresh options (refresh / refresh-facts):\n",
        "  --wait <secs>        Wait up to <secs> for the daemon to finish (default 15, max 120).\n",
        "  --no-wait            Only queue the request; print where it was written and exit.\n",
        "\n",
        "Investigate options (topic `disk`: which files are big, and how big):\n",
        "  --path <dir>         Scan this absolute directory instead of the default scan root.\n",
        "  --top <n>            List the N biggest files / directories (default 10, max 50).\n",
        "  --min-size <size>    Only list files at least this big (e.g. 8MiB; default 0).\n",
        "  --depth <n>          Descend at most N levels (default 16, max 64).\n",
        "  --max-seconds <n>    Time budget for the scan (default 5, max 30).\n",
        "  --limit <n>          Rows per section for list topics (`logins`; default 50, max 200).\n",
        "  --since <unix>       Only include login events at/after this unix timestamp (`logins`).\n",
        "  --source <ip|cidr>   Only include sources matching this IP or CIDR (`logins`).\n",
        "\n",
        "Probe options (one-shot collection; the password is read from a file, never printed):\n",
        "  --addr <host:port>   Probe this instance instead of discovery (omit port = domain default).\n",
        "  --password-file <p>  Read the probe password from <p> (default: the documented\n",
        "                       /etc/wist-agentd/secrets/<domain>/<key>/password path).\n",
        "  --out <dir|file>     Where to write the JSON report (default: ./probe-<domain>-<UTC>.json).\n",
        "  --timeout-ms <n>     Per-request timeout (default 5000).\n",
        "  --list               Only list what discovery found; do not connect or collect.\n",
        "  --all                Run every domain (pg, mysql, doris, kafka). Not with --addr.\n",
        "  --security-protocol  Kafka only: PLAINTEXT | SSL | SASL_PLAINTEXT | SASL_SSL.\n",
        "  --username <u>       Kafka only: SASL username (password still comes from the file).\n",
        "  --ca-file <path>     Kafka only: private CA bundle (default: system roots).\n",
        "  --group <names>      Kafka only: only report these consumer groups (comma-separated).\n",
        "  --max-groups <n>     Kafka only: cap how many groups are queried per round (default 200).\n",
        "  --lag-threshold <n>  Kafka only: with no --group, only report groups above this lag (default 1000).\n",
        "\n",
        "Service options (Linux uses systemd, or upstart on RHEL/CentOS 6; macOS uses launchd):\n",
        "  --bin <path>         Installed path of the wist-agentd binary (default: current executable).\n",
        "  --for <platform>     Only with `service print`: render systemd, upstart or launchd output.\n",
        "  --force              Overwrite an existing service definition.\n",
        "  --no-activate        Only write the definition; print the commands to load it yourself.\n",
        "  --enrollment-token <token>  Only with `service install`: enroll first (token not persisted).\n",
        "\n",
        "Enroll options:\n",
        "  --token <token>      One-time enrollment token (visible in argv/ps for the run).\n",
        "  --token-stdin        Read the token from stdin instead (recommended on shared hosts).\n",
        "\n",
        "Options:\n",
        "  --config-dir <path>  Use the specified config directory. Relative paths are resolved from the current working directory.\n",
        "                       Default: /etc/wist-agentd.\n",
        "  --json               Only with `diagnose` / `investigate`: print machine-readable JSON instead of text.\n",
        "  --offline            Only with `diagnose`: skip network probes (control plane / data plane).\n",
    )
}

/// 显式 `--config-dir` 的解析：绝对路径原样使用，相对路径相对当前工作目录。
fn resolve_config_dir_arg(root: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        root.join(path)
    }
}

/// 命令行入口使用的默认配置目录：系统默认位置（要么给 `--config-dir`，要么就是它）。
fn default_config_root() -> PathBuf {
    PathBuf::from(SYSTEM_CONFIG_DIR)
}

async fn initialize_runtime_state_async(
    state_dir: &Path,
    config: &crate::config::agent_config::AgentConfig,
) -> io::Result<()> {
    let runtime_path = state_store::agent_runtime::path_for(state_dir);
    let mut runtime_state =
        state_store::agent_runtime::load_or_default_async(&runtime_path).await?;
    sync_runtime_identity(&mut runtime_state, config)?;
    refresh_runtime_version(&mut runtime_state);
    state_store::agent_runtime::store_async(&runtime_path, &runtime_state).await?;

    let queue_path = state_store::execution_queue::path_for(state_dir);
    let queue_state = state_store::execution_queue::load_or_default_async(&queue_path).await?;
    state_store::execution_queue::store_async(&queue_path, &queue_state).await?;
    Ok(())
}

/// 把运行态里的 `version` 刷成**当前这份二进制**的版本。
///
/// 版本不是注册时一次性的属性，而是「此刻在跑的是哪一版」这个事实：升级器换了件之后，它就绪
/// 判据读的正是这个字段（见 `crate::upgrade::running_version`）。只 `load_or_default` 再原样回写，
/// 它会永远停在**首次注册**写下的那一版 —— 机器上明明已经跑起新版，判定却仍是「没起来」，
/// 于是一次合法升级被回滚（`not_ready`）。
fn refresh_runtime_version(runtime_state: &mut wist_contracts::agent_state::AgentRuntimeState) {
    runtime_state.version = env!("CARGO_PKG_VERSION").to_string();
}

fn resolve_exec_bin() -> io::Result<PathBuf> {
    let env_override = std::env::var_os("WARP_INSIGHT_EXEC_BIN").map(PathBuf::from);
    let path_env = std::env::var_os("PATH");
    let current_exe = std::env::current_exe()?;
    resolve_exec_bin_from(&current_exe, env_override.as_deref(), path_env.as_deref())
}

fn resolve_exec_bin_from(
    current_exe: &Path,
    env_override: Option<&Path>,
    path_env: Option<&std::ffi::OsStr>,
) -> io::Result<PathBuf> {
    if let Some(path) = env_override {
        return validate_exec_bin(path.to_path_buf(), "WARP_INSIGHT_EXEC_BIN");
    }

    // P0（Windows）：同目录三件套要带可执行后缀（unix 上 EXE_SUFFIX 为空串，行为不变）。
    let sibling = current_exe.with_file_name(format!("wist-exec{}", std::env::consts::EXE_SUFFIX));
    if sibling.exists() {
        return validate_exec_bin(sibling, "current executable sibling");
    }

    if let Some(path_env) = path_env {
        for dir in std::env::split_paths(path_env) {
            let candidate = dir.join(format!("wist-exec{}", std::env::consts::EXE_SUFFIX));
            if candidate.exists() {
                return validate_exec_bin(candidate, "PATH");
            }
        }
    }

    validate_exec_bin(sibling, "current executable sibling")
}

fn validate_exec_bin(path: PathBuf, origin: &str) -> io::Result<PathBuf> {
    let metadata = std::fs::metadata(&path).map_err(|err| {
        io::Error::new(
            err.kind(),
            format!(
                "wist-exec was not found via {origin}: {} ({err})",
                path.display()
            ),
        )
    })?;
    if !metadata.is_file() {
        return Err(io::Error::other(format!(
            "wist-exec path is not a file: {}",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        if metadata.permissions().mode() & 0o111 == 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("wist-exec is not executable: {}", path.display()),
            ));
        }
    }
    Ok(path)
}

fn sync_runtime_identity(
    runtime_state: &mut wist_contracts::agent_state::AgentRuntimeState,
    config: &crate::config::agent_config::AgentConfig,
) -> io::Result<()> {
    if let Some(agent_id) = config
        .agent
        .agent_id
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        // Never silently rebind an already-enrolled identity to a different
        // config id while keeping its credentials — that would let state carry
        // a cross-agent credential. Fail loudly and ask the operator to resolve.
        if is_registered_agent_id(&runtime_state.agent_id) && runtime_state.agent_id != agent_id {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "config agent.agent_id ({agent_id}) conflicts with enrolled runtime identity {}; remove agent.agent_id or clear the agent state to re-enroll",
                    runtime_state.agent_id
                ),
            ));
        }
        runtime_state.agent_id = agent_id.to_string();
    }
    if let Some(instance_id) = config
        .agent
        .instance_name
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        runtime_state.instance_id = instance_id.to_string();
    }
    Ok(())
}

#[cfg(test)]
#[path = "runtime_entry_tests.rs"]
mod tests;

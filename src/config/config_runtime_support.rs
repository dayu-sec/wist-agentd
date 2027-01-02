use std::env;
use std::path::{Component, Path, PathBuf};

use crate::config::agent_config::AgentConfig;
use orion_error::conversion::ToStructError;

use crate::config_runtime::{
    ConfigError, ConfigReason, SYSTEM_CONFIG_DIR, SYSTEM_DATA_ROOT, SYSTEM_LOG_DIR,
};

/// 采集输出（file sink，属于数据）在数据根目录下的子目录。
const COLLECTED_OUTPUT_SUBDIR: &str = "data";
/// 采集输出默认文件名。
const COLLECTED_OUTPUT_FILE: &str = "wist-records.ndjson";

pub(super) fn default_file_config_text() -> String {
    r#"schema_version = "v1"

[telemetry.logs]
in_memory_buffer_bytes = 1048576
spool_dir = "state/spool/logs"

[telemetry.logs.output]
kind = "file"

# 采集输出（file sink）路径：不写则按“它是数据”处理，跟数据根目录走 ——
#   系统级部署（配置在 /etc/wist-agentd）→ /var/lib/wist-agentd/data/wist-records.ndjson
#   开发机 / 自定义配置目录安装 → <配置目录>/data/wist-records.ndjson
# 需要指定就显式声明（相对路径相对本配置文件所在目录，绝对路径原样使用）：
# [telemetry.logs.output.file]
# path = "/var/lib/wist-agentd/data/wist-records.ndjson"

[discovery]
# 发现探针（host / network / endpoint / process / container）**恒开、无开关**：
# 发现是产品本体，不需要部署方决定「要不要发现」。
# 这里只剩上送（egress）与周期的调优旋钮。
# 原文发现快照（DSNAP 帧）上送：送到数据面，由中心侧资产目录（wist-atlas）消费。
# 默认开、1 小时一帧（一台 100 资源的机器约 100 KB/帧 ≈ 2.7 MB/天）。
# 按机器调整：资产变化快的关键主机 300~900，容器/进程密集的机器 1800~3600。
# 低于 60s 会被夹到 60s；不需要资产清单就写 false。
snapshot_uplink_enabled = true
snapshot_uplink_interval_seconds = 3600
# 注：L3（在非标准目录下“找”日志目录）**不在本文件配**。它的搜索范围由
# 知识库 `[[units]] search_roots` ∩ 网关 `[collection] allowed_source_roots` 决定，
# 经控制面下发；拿不到就不搜索。改这里不会放宽它。

# 可选：
# [agent]
# # 为空时会自动生成实例名；如需显式指定可取消注释。
# # instance_name = "monitoring-host-01"
#
# 可选：
# [control_plane]
# # 管理端端点（非秘密，可由 CM 下发）。注册是一次性动作：成功后 daemon 把正式 agent_id
# # 与凭据写入 state，无需把 token 写进本文件。
# enabled = true
# endpoint = "https://10.0.1.1"
# tls_mode = "https"
# trust_bundle = ""
#
# 可选：暴露面外部可访问性实测（灯塔 `wist-light`）。
# 只有中心下发带灯塔取件号的 `exposure` 调查时才会连它；不配则仍做纯本机只读快照。
# agentd 用既有客户端证书（mTLS）认领任务，不新增长期凭据。
# [light]
# endpoint = "https://light.example.com"
# ca_file = "/etc/wist-agentd/light-ca.pem"   # 灯塔服务端信任锚（缺省系统根）
# timeout_seconds = 15
# 路径绑定验证端口候选（按顺序挑第一个空闲且未在发现端口里的；空 = 关闭验证）
# binding_port_candidates = [443, 80, 8443, 8080]
#
# 注册 token（一次性）不写配置，装的时候传一次就行（不落盘）：
#   sudo wist-agentd service install --enrollment-token <token>
# 已装好但还没注册，也可以单独补注册：
#   sudo wist-agentd enroll --token <token>            # 或： echo <token> | sudo wist-agentd enroll --token-stdin
#
# 可选：
# [paths]
# # 数据/日志目录默认值随**配置目录**而定（只填充未声明的键，显式声明优先）：
# #   配置在 /etc/wist-agentd（系统级部署）→ 数据（run/state/spool + 采集输出 data/）落 /var/lib/wist-agentd，
# #                                         日志落 /var/log/wist-agentd
# #   其它位置（开发机 / 自定义配置目录安装）→ 数据与日志就放在配置目录下
# # 解析规则：相对路径相对本配置文件所在目录，绝对路径原样使用。
# # root_dir = "/var/lib/wist-agentd"   # run/state/spool 的基准
# # run_dir = "run"
# # state_dir = "state"
# # log_dir = "/var/log/wist-agentd"
#
# 采集什么由**网关派活**决定（管理面「采集工作」按采集面下发 family + 路径 + 起读位置），
# 本机不需要配。旧版本的本机手工源（`[telemetry.logs] file_inputs` / `file_inputs_file`）
# **已废弃**：写在配置里也不会被采集（字段只为让旧配置还能启动）。
#
# 示例：把日志通过 TCP 发到本机数据面的 tcp_src。
# [telemetry.logs.output]
# kind = "tcp"
#
# [telemetry.logs.output.tcp]
# addr = "127.0.0.1"
# port = 9000
# framing = "len"   # 上送固定 len（line 仍可解析，但会被升级并提示）
#
# 本进程**运行日志**（与上面 telemetry.logs 的“被采集日志”不同）：级别 / 格式 / 落点 / 轮转。
# 缺省写 stderr（系统级部署交给 journald；容器里交给容器 runtime 收）。RUST_LOG 环境变量优先于 [log].level。
# 写文件时进程内按 max_bytes / keep_files / max_seconds 轮转；自己轮转就别再挂 logrotate。
# 容器里**不要**给 file，让容器 runtime 管日志落盘与轮转。
# [log]
# level = "info"          # 如 "wist_agentd=debug,wist_shared=warn"
# format = "text"         # text | json
# file = "/var/log/wist-agentd/agentd.log"
# max_bytes = 67108864    # 64 MiB
# keep_files = 4
# max_seconds = 604800    # 7 天；0 = 不按时间清
"#
    .to_string()
}

pub(super) fn expand_env_contract(mut config: AgentConfig) -> Result<AgentConfig, ConfigError> {
    config.agent.agent_id = expand_optional(config.agent.agent_id)?;
    config.agent.environment_id = expand_optional(config.agent.environment_id)?;
    config.agent.instance_name = expand_optional(config.agent.instance_name)?;
    config.control_plane.endpoint = expand_optional(config.control_plane.endpoint)?;
    config.control_plane.enrollment_token = expand_optional(config.control_plane.enrollment_token)?;
    config.control_plane.credential_request =
        expand_optional(config.control_plane.credential_request)?;
    config.control_plane.credential_id = expand_optional(config.control_plane.credential_id)?;
    config.control_plane.credential_expires_at =
        expand_optional(config.control_plane.credential_expires_at)?;
    config.control_plane.tls_mode = expand_optional(config.control_plane.tls_mode)?;
    config.control_plane.trust_bundle = expand_optional(config.control_plane.trust_bundle)?;
    config.control_plane.auth_mode = expand_optional(config.control_plane.auth_mode)?;
    config.light.endpoint = expand_optional(config.light.endpoint)?;
    config.light.ca_file = expand_optional(config.light.ca_file)?;
    config.paths.root_dir = expand_string(config.paths.root_dir)?;
    config.paths.run_dir = expand_string(config.paths.run_dir)?;
    config.paths.state_dir = expand_string(config.paths.state_dir)?;
    config.paths.log_dir = expand_string(config.paths.log_dir)?;
    config.telemetry.logs.spool_dir = expand_string(config.telemetry.logs.spool_dir)?;
    config.telemetry.logs.output.kind = expand_string(config.telemetry.logs.output.kind)?;
    config.telemetry.logs.output.file.path = expand_string(config.telemetry.logs.output.file.path)?;
    config.telemetry.logs.output.tcp.addr = expand_string(config.telemetry.logs.output.tcp.addr)?;
    config.telemetry.logs.output.tcp.framing =
        expand_string(config.telemetry.logs.output.tcp.framing)?;
    for input in &mut config.telemetry.logs.file_inputs {
        input.input_id = expand_string(std::mem::take(&mut input.input_id))?;
        input.path = expand_string(std::mem::take(&mut input.path))?;
        input.startup_position = expand_string(std::mem::take(&mut input.startup_position))?;
        input.multiline_mode = expand_string(std::mem::take(&mut input.multiline_mode))?;
    }
    Ok(config)
}

/// `[paths]` 中未显式声明时的默认目录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct DefaultPaths {
    pub(super) root_dir: String,
    pub(super) run_dir: String,
    pub(super) state_dir: String,
    pub(super) log_dir: String,
}

/// 数据默认落点由**配置目录**决定：
///
/// - 配置在 `/etc/wist-agentd`（系统级部署）→ 配置与数据分离：
///   `run/state/spool` 落 `/var/lib/wist-agentd`，日志（含采集输出）落 `/var/log/wist-agentd`；
/// - 其它位置（开发机 / 自定义配置目录）→ 数据就放在配置目录下（`run` / `state` / `log`）。
///
/// `run/state` 保持相对 `root_dir`，`log_dir` 在系统级下是绝对的 `/var/log/wist-agentd`。
pub(super) fn default_paths_for(config_dir: &Path) -> DefaultPaths {
    if is_system_config_dir(config_dir) {
        DefaultPaths {
            root_dir: SYSTEM_DATA_ROOT.to_string(),
            run_dir: "run".to_string(),
            state_dir: "state".to_string(),
            log_dir: SYSTEM_LOG_DIR.to_string(),
        }
    } else {
        DefaultPaths {
            root_dir: ".".to_string(),
            run_dir: "run".to_string(),
            state_dir: "state".to_string(),
            log_dir: "log".to_string(),
        }
    }
}

/// 配置目录是否落在系统级配置目录（`/etc/wist-agentd` 及其子目录）下。
pub(super) fn is_system_config_dir(config_dir: &Path) -> bool {
    let absolute = if config_dir.is_absolute() {
        config_dir.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(config_dir))
            .unwrap_or_else(|_| config_dir.to_path_buf())
    };
    absolute.starts_with(SYSTEM_CONFIG_DIR)
}

/// 把 `[paths]`（和采集输出路径）中**未显式声明**的键填成平台默认值。
///
/// 只填未声明的键：显式写 `root_dir = "."` 仍按原意解析，不会被静默改写。
/// 采集输出（`[telemetry.logs.output.file].path`）未声明时按“它是数据”处理：
/// 系统级 → `/var/lib/wist-agentd/data/wist-records.ndjson`；开发机 → `<配置目录>/data/wist-records.ndjson`。
pub(super) fn apply_path_defaults(config: &mut AgentConfig, config_path: &Path, raw: &toml::Value) {
    let config_dir = config_path.parent().unwrap_or_else(|| Path::new("."));
    let system = is_system_config_dir(config_dir);
    let defaults = default_paths_for(config_dir);
    let declared = raw.get("paths");
    let declared_key = |key: &str| declared.and_then(|paths| paths.get(key)).is_some();

    if !declared_key("root_dir") {
        config.paths.root_dir = defaults.root_dir;
    }
    if !declared_key("run_dir") {
        config.paths.run_dir = defaults.run_dir;
    }
    if !declared_key("state_dir") {
        config.paths.state_dir = defaults.state_dir;
    }
    if !declared_key("log_dir") {
        config.paths.log_dir = defaults.log_dir;
    }

    let output_declared = raw
        .get("telemetry")
        .and_then(|telemetry| telemetry.get("logs"))
        .and_then(|logs| logs.get("output"))
        .and_then(|output| output.get("file"))
        .and_then(|file| file.get("path"))
        .is_some();
    if !output_declared {
        config.telemetry.logs.output.file.path = collected_output_default(system);
    }
}

/// 采集输出（file sink）未显式声明时的默认路径：它是**数据**，跟数据根目录走 ——
/// 系统级 `/var/lib/wist-agentd/data/wist-records.ndjson`，
/// 开发机 / 自定义配置目录 `<配置目录>/data/wist-records.ndjson`。
fn collected_output_default(system: bool) -> String {
    let relative = format!("{COLLECTED_OUTPUT_SUBDIR}/{COLLECTED_OUTPUT_FILE}");
    if system {
        Path::new(SYSTEM_DATA_ROOT)
            .join(&relative)
            .display()
            .to_string()
    } else {
        relative
    }
}

pub(super) fn resolve_paths(mut config: AgentConfig, config_path: &Path) -> AgentConfig {
    let config_dir = config_path.parent().unwrap_or_else(|| Path::new("."));
    let root_dir = absolutize(config_dir, &config.paths.root_dir);

    config.paths.root_dir = root_dir.display().to_string();
    config.paths.run_dir = absolutize(&root_dir, &config.paths.run_dir)
        .display()
        .to_string();
    config.paths.state_dir = absolutize(&root_dir, &config.paths.state_dir)
        .display()
        .to_string();
    config.paths.log_dir = absolutize(&root_dir, &config.paths.log_dir)
        .display()
        .to_string();
    config.telemetry.logs.spool_dir = absolutize(&root_dir, &config.telemetry.logs.spool_dir)
        .display()
        .to_string();
    config.telemetry.logs.output.file.path =
        absolutize(&root_dir, &config.telemetry.logs.output.file.path)
            .display()
            .to_string();
    config.telemetry.logs.file_inputs = config
        .telemetry
        .logs
        .file_inputs
        .into_iter()
        .map(|mut input| {
            input.path = absolutize(&root_dir, &input.path).display().to_string();
            input
        })
        .collect();
    if let Some(ca_file) = config.light.ca_file.take() {
        config.light.ca_file = Some(absolutize(config_dir, &ca_file).display().to_string());
    }
    config
}

pub(super) fn absolutize(base: &Path, raw: &str) -> PathBuf {
    let path = Path::new(raw);
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    };
    normalize_path(joined)
}

fn normalize_path(path: PathBuf) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    normalized
}

fn expand_optional(value: Option<String>) -> Result<Option<String>, ConfigError> {
    value.map(expand_string).transpose()
}

pub(super) fn expand_string(value: String) -> Result<String, ConfigError> {
    let mut out = String::with_capacity(value.len());
    let mut cursor = 0usize;
    while let Some(start) = value[cursor..].find("${") {
        let start = cursor + start;
        out.push_str(&value[cursor..start]);
        let rest = &value[start + 2..];
        let Some(end_rel) = rest.find('}') else {
            out.push_str(&value[start..]);
            return Ok(out);
        };
        let end = start + 2 + end_rel;
        let name = &value[start + 2..end];
        let expanded =
            env::var(name).map_err(|_| ConfigReason::MissingEnvVar.to_err().with_detail(name))?;
        out.push_str(&expanded);
        cursor = end + 1;
    }
    out.push_str(&value[cursor..]);
    Ok(out)
}

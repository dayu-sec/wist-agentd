//! 常驻服务集成：把 `wist-agentd` 交给 OS 服务管理器长期托管。
//!
//! 三种落地形态：
//! - Linux + systemd：unit（`Restart=always`，日志进 journald）。
//! - Linux + upstart（RHEL / CentOS 6 等无 systemd 的发行版）：`/etc/init` job
//!   （`respawn`，日志落 `/var/log/wist-agentd`）。
//! - macOS：launchd plist（`KeepAlive`，日志进 `/var/log/wist-agentd`）。
//!
//! 平台**按运行态判定**（[`ServicePlatform::current`]），不按编译目标：同一个静态 musl
//! 制品既要能在 systemd 机器上装成 unit，也要能在 CentOS 6 上装成 upstart job。
//!
//! 设计前提：agentd 自身**只前台运行**（不 fork / 不 double-fork daemonize），
//! 开机自启、崩溃拉起、退出后重启全部由服务管理器负责；重复实例由 state 目录下的
//! flock（[`crate::single_instance`]）兜底——服务管理器重启期间若前任未退出，新进程
//! 会以 `AlreadyRunning` 快速失败，再由 `Restart` / `KeepAlive` / `respawn` 重试。
//!
//! 本模块只做三件事：渲染服务定义、落盘/删除定义文件、给出服务管理器的操作命令。
//! 真正的 `systemctl` / `initctl` / `launchctl` 调用由 CLI 层执行，便于单测只覆盖可确定的部分。

use std::fs;
use std::path::{Path, PathBuf};

use orion_error::{conversion::ToStructError, prelude::*};
use wist_shared::fs::write_bytes_atomic;

use crate::error::{AgentdReason, AgentdResult};

pub mod launchd;
pub mod systemd;
pub mod upstart;
/// Windows 服务托管（SCM）：没有可写的"服务定义文件"，直接调
/// `CreateServiceW` / `StartServiceCtrlDispatcherW`。
#[cfg(windows)]
pub mod windows;

/// 服务实例名（systemd unit 名 / upstart job 名 / 进程显示名）。
pub const SERVICE_NAME: &str = "wist-agentd";
/// 服务定义里固化的 nofile 上限（systemd `LimitNOFILE` / upstart `limit nofile`）。
///
/// 采集器一拍内的工作集上限是 `max_working_set`（默认 2048），跨 tick 还要保留最多
/// 512 个句柄（[`crate::telemetry::logs::files::file_handles::DEFAULT_MAX_OPEN_HANDLES`]），
/// 再算上 socket / spool / WAL，峰值在 3k 量级。65536 给到约 20x 余量，同时远低于
/// Linux 默认的 `fs.nr_open`（1048576），不会因为 `ulimit` 设不上去而启动失败。
pub const SERVICE_NOFILE_LIMIT: u64 = 65536;
/// macOS launchd label（反向域名，全机唯一）。
pub const LAUNCHD_LABEL: &str = "com.dayu-sec.wist-agentd";
/// 可选的环境变量文件（systemd `EnvironmentFile`），只放长期环境变量；
/// 一次性注册 token 走命令行（`service install --enrollment-token` / `enroll --token`），不落盘。
pub const ENV_FILE_NAME: &str = "agentd.env";
/// 与 `wist-agentd` 同目录发布、由守护进程拉起的执行器。
pub const EXEC_BIN_NAME: &str = "wist-exec";

/// 服务管理器形态（Linux 上由运行态判定；渲染函数显式接收，便于逐个平台测试）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServicePlatform {
    Systemd,
    /// RHEL / CentOS 6 等「有 upstart、没有 systemd」的 Linux。
    Upstart,
    Launchd,
}

impl ServicePlatform {
    /// 当前主机使用的服务管理器；非 Linux / macOS 返回 `None`。
    ///
    /// Linux 上按**运行态**判定，而不是编译目标：同一份静态制品会落到 systemd 机器、
    /// CentOS 6（upstart）以及两者都没有的精简镜像上。
    pub fn current() -> Option<ServicePlatform> {
        if cfg!(target_os = "linux") {
            Some(linux_platform())
        } else if cfg!(target_os = "macos") {
            Some(ServicePlatform::Launchd)
        } else {
            None
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            ServicePlatform::Systemd => "systemd",
            ServicePlatform::Upstart => "upstart",
            ServicePlatform::Launchd => "launchd",
        }
    }
}

/// Linux 主机的服务管理器：**正在跑的** systemd 优先，其次 upstart（RHEL / CentOS 6）。
///
/// 判据是"systemd 在不在跑"（[`systemd_running`]），不是"装没装 `systemctl`"：
/// CentOS 6 / RHEL 6 的 PID 1 是 upstart，机器上却可能留着 systemd 的组件。
/// 把这种机器判成 systemd 的后果很具体：升级到「换完件、该重启了」那一步会跑
/// `systemctl restart` 而必然失败，于是整个升级回滚，真正在管它的 `initctl` 一次都没试。
/// 升级器拉起时用的是同一条判据（见 `upgrade::spawn_upgrader`）。
fn linux_platform() -> ServicePlatform {
    linux_platform_from(systemd_running(), upstart_available())
}

/// 平台选择的纯函数形式（两个探针由调用方喂，便于把四种组合逐个锁住）。
///
/// 注意第二个探针叫 `upstart_available` 而不是 `systemctl_available`：
/// “装了 `systemctl`” 从来不是选 systemd 的理由，见 [`linux_platform`]。
fn linux_platform_from(systemd_running: bool, upstart_available: bool) -> ServicePlatform {
    if systemd_running {
        ServicePlatform::Systemd
    } else if upstart_available {
        ServicePlatform::Upstart
    } else {
        // 两者都没有（Alpine / 精简容器）：保持旧行为 —— 写 systemd unit，
        // 由运维决定怎么拉起（`service install --no-activate`）。
        ServicePlatform::Systemd
    }
}

/// systemd 的运行时标记目录（PID 1 是 systemd 时它才存在）。
const SYSTEMD_RUNTIME_DIR: &str = "/run/systemd/system";
/// PID 1 的进程名（内核 `comm`，最长 15 字节；`systemd` 只有 7 字节）。
const PID1_COMM: &str = "/proc/1/comm";

/// systemd 是不是**真的在管这台机器**。
///
/// 两个条件同时成立才算：`/run/systemd/system` 在（systemd 启动时自己建的标记），
/// **且** PID 1 的进程名是 `systemd`。
///
/// 只看目录不够：镜像 / 容器里可能残留这个目录（systemd 基础镜像把 `/run/systemd/system`
/// 一起 commit 进去、或构建期 `systemd-tmpfiles` 建过），而 PID 1 是别的 init。
/// 只看目录的话，这种 upstart 机器会被判成 systemd：`systemd-run` 被 exec 后升级卡死，
/// 真正能走通的 `setsid` 分离进程一次都没试。
///
/// 报错里跟着的那条 `Failed to create bus message: No such device or address` 不是
/// 总线/ dbus 问题：旧 systemd-run（219）碰到不认识的属性先报 `Unknown assignment ...`，
/// 随后把那个空条目写回消息容器时签名对不上（sd-bus 返回 ENXIO），于是顺手多打这一行。
/// 不能退化成「`systemctl` 在不在 PATH」：那会犯同一个错（见 [`linux_platform`]）。
pub fn systemd_running() -> bool {
    systemd_running_from(Path::new(SYSTEMD_RUNTIME_DIR), Path::new(PID1_COMM))
}

/// 判据本体（两个路径由调用方喂，便于单测覆盖四种组合）。
fn systemd_running_from(runtime_dir: &Path, pid1_comm: &Path) -> bool {
    runtime_dir.is_dir() && pid1_is_systemd(pid1_comm)
}

/// PID 1 的 `comm` 是不是 `systemd`（upstart / sysvinit / 容器里的应用都不算）。
fn pid1_is_systemd(pid1_comm: &Path) -> bool {
    fs::read_to_string(pid1_comm)
        .map(|name| name.trim() == "systemd")
        .unwrap_or(false)
}

/// upstart：job 目录 `/etc/init` 在，且 `initctl` 可用。
///
/// 绝对路径优先、再查 `PATH`：`install.sh` / CM 可能用受限环境变量拉起本命令，
/// 登进 root 的 `PATH` 与本进程拿到的 `PATH` 不是一回事。
fn upstart_available() -> bool {
    Path::new("/etc/init").is_dir()
        && (has_any_binary(&["/sbin/initctl", "/usr/sbin/initctl"]) || program_in_path("initctl"))
}

fn has_any_binary(paths: &[&str]) -> bool {
    paths.iter().any(|path| Path::new(path).is_file())
}

fn program_in_path(name: &str) -> bool {
    program_in_paths(std::env::var_os("PATH").as_deref(), name)
}

/// PATH 变量里能否找到 `name`。
///
/// 拆成纯函数（不读进程环境）是为了可单测：测试里改 `PATH` 会影响并行跑的其他用例。
fn program_in_paths(path_var: Option<&std::ffi::OsStr>, name: &str) -> bool {
    path_var
        .map(|paths| std::env::split_paths(paths).any(|dir| dir.join(name).is_file()))
        .unwrap_or(false)
}

/// 服务定义与日志的落盘位置（系统级）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceLayout {
    pub platform: ServicePlatform,
    /// service 定义文件（`*.service` / `/etc/init/*.conf` / `*.plist`）。
    pub definition_path: PathBuf,
    /// 标准输出/错误目录（upstart / launchd）；systemd 走 journald，故为 `None`。
    pub log_dir: Option<PathBuf>,
}

impl ServiceLayout {
    /// 按平台解析标准安装位置（系统级）。
    pub fn resolve(platform: ServicePlatform) -> AgentdResult<Self> {
        let (definition_path, log_dir) = match platform {
            ServicePlatform::Systemd => (systemd::unit_path()?, None),
            ServicePlatform::Upstart => (upstart::job_path()?, Some(upstart::log_dir()?)),
            ServicePlatform::Launchd => (launchd::plist_path()?, Some(launchd::log_dir()?)),
        };
        Ok(Self {
            platform,
            definition_path,
            log_dir,
        })
    }

    /// 使用显式路径构造（测试 / 非标准布局）。
    pub fn for_paths(
        platform: ServicePlatform,
        definition_path: PathBuf,
        log_dir: Option<PathBuf>,
    ) -> Self {
        Self {
            platform,
            definition_path,
            log_dir,
        }
    }
}

/// 一条服务定义（渲染 systemd unit 或 launchd plist 所需的全部信息）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceSpec {
    /// 已安装的 `wist-agentd` 绝对路径。
    pub bin: PathBuf,
    /// 绝对配置目录（必须绝对：服务启动时的工作目录不确定）。
    pub config_dir: PathBuf,
}

impl ServiceSpec {
    pub fn new(bin: PathBuf, config_dir: PathBuf) -> Self {
        Self { bin, config_dir }
    }

    /// 与 `wist-agentd` 同目录的执行器路径。
    pub fn exec_bin(&self) -> PathBuf {
        self.bin.with_file_name(EXEC_BIN_NAME)
    }

    /// 可选环境变量文件路径（systemd 会读取；macOS 仅作文档提示）。
    pub fn env_file(&self) -> PathBuf {
        self.config_dir.join(ENV_FILE_NAME)
    }

    /// launchd 的 domain target（系统级固定为 `system`）。
    pub fn launchd_domain(&self) -> String {
        "system".to_string()
    }

    /// launchd 运维 target（`<domain>/<label>`）。
    pub fn launchd_target(&self) -> String {
        format!("{}/{}", self.launchd_domain(), LAUNCHD_LABEL)
    }
}

/// 渲染服务定义文本。
pub fn render(layout: &ServiceLayout, spec: &ServiceSpec) -> String {
    match layout.platform {
        ServicePlatform::Systemd => systemd::unit_text(spec),
        ServicePlatform::Upstart => upstart::job_text(spec, layout.log_dir.as_deref()),
        ServicePlatform::Launchd => launchd::plist_text(spec, layout.log_dir.as_deref()),
    }
}

/// 默认配置目录（系统级：`/etc/wist-agentd`）。
pub fn default_config_dir() -> PathBuf {
    PathBuf::from(crate::config_runtime::SYSTEM_CONFIG_DIR)
}

/// 当前可执行文件（规范化后的绝对路径），作为 `--bin` 的默认值。
pub fn default_bin() -> AgentdResult<PathBuf> {
    let exe = std::env::current_exe().source_err(
        AgentdReason::ServicePathUnresolved,
        "resolve current executable for service install",
    )?;
    Ok(fs::canonicalize(&exe).unwrap_or(exe))
}

/// 安装结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallReport {
    pub platform: ServicePlatform,
    pub definition_path: PathBuf,
    pub overwritten: bool,
    pub bin_present: bool,
    pub exec_bin_present: bool,
    pub log_dir: Option<PathBuf>,
}

/// 落盘服务定义（不做任何服务管理器调用）。
pub fn install(
    layout: &ServiceLayout,
    spec: &ServiceSpec,
    force: bool,
) -> AgentdResult<InstallReport> {
    reject_unrepresentable_path(spec)?;

    let definition_path = layout.definition_path.clone();
    let existed = definition_path.exists();
    if existed && !force {
        return Err(AgentdReason::ServiceAlreadyInstalled
            .to_err()
            .with_detail(format!(
                "service definition already exists: {} (pass --force to overwrite)",
                definition_path.display()
            )));
    }

    let parent = definition_path.parent().ok_or_else(|| {
        AgentdReason::ServicePathUnresolved
            .to_err()
            .with_detail(format!(
                "no parent directory for {}",
                definition_path.display()
            ))
    })?;
    fs::create_dir_all(parent).source_err(
        AgentdReason::system_error(),
        format!("create service definition dir {}", parent.display()),
    )?;

    // 原子写：写中途失败不会留下半截的服务定义。
    // 注意 `write_bytes_atomic` 会自己补一个结尾换行，因此先去掉渲染文本的尾换行，
    // 保证落盘内容与 `render()` 逐字节一致（`install_writes_definition_and_is_guarded_by_force` 盯着这一点）。
    let text = render(layout, spec);
    let body = text.strip_suffix('\n').unwrap_or(&text);
    write_bytes_atomic(&definition_path, body.as_bytes()).source_err(
        AgentdReason::system_error(),
        format!("write service definition {}", definition_path.display()),
    )?;

    if let Some(log_dir) = layout.log_dir.as_ref() {
        fs::create_dir_all(log_dir).source_err(
            AgentdReason::system_error(),
            format!("create service log dir {}", log_dir.display()),
        )?;
    }

    Ok(InstallReport {
        platform: layout.platform,
        definition_path,
        overwritten: existed,
        bin_present: spec.bin.is_file(),
        exec_bin_present: spec.exec_bin().is_file(),
        log_dir: layout.log_dir.clone(),
    })
}

/// 升级时对已安装服务定义做 nofile 迁移的结果。
///
/// 只用于**记录**（升级记录里的 `definition=...`），失败不影响升级成败：定义写不进去
/// 时二进制照样换、服务照样重启，只是这台机器的 nofile 仍是旧值。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NofileOutcome {
    /// 这台机器没有我们安装的服务定义（未托管 / 已卸载 / 平台不支持）。
    NotManaged,
    /// 定义存在，但不是 `service install` 生成的（手改 / 配置管理接管）：不动它。
    NotOurs,
    /// 已经不低于目标值。
    Already,
    /// 本次写入成功。
    Updated { path: PathBuf },
    /// 尝试了但失败（已尽力恢复原状）。
    Failed { detail: String },
}

impl std::fmt::Display for NofileOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotManaged => f.write_str("not_managed"),
            Self::NotOurs => f.write_str("not_ours"),
            Self::Already => f.write_str("already"),
            Self::Updated { path } => write!(f, "updated:{}", path.display()),
            Self::Failed { detail } => write!(f, "failed:{detail}"),
        }
    }
}

/// 把已安装服务定义的 nofile 抬到 `target`：**只升不降、幂等、失败不致命**。
///
/// 为什么在升级里做而不是只改模板：升级只换二进制、不重写服务定义，存量机器的
/// `/etc/init/wist-agentd.conf` 会一直缺 `limit nofile`。这里按平台分别处理：
///   * systemd：写一个 drop-in（不改 unit 本体，blast radius 最小），随后由调用方的
///     `systemctl restart` 生效；
///   * upstart：在**我们自己生成的** job 里补/改那一行，并且**自己完成**
///     `stop → reload → start`（原因见 [`ensure_upstart_nofile`]）；
///   * launchd：没有等价项，跳过。
pub fn ensure_nofile_limit(target: u64) -> NofileOutcome {
    let Some(platform) = ServicePlatform::current() else {
        return NofileOutcome::NotManaged;
    };
    let Ok(layout) = ServiceLayout::resolve(platform) else {
        return NofileOutcome::NotManaged;
    };
    if !layout.definition_path.is_file() {
        return NofileOutcome::NotManaged;
    }
    match platform {
        ServicePlatform::Systemd => ensure_systemd_nofile(&layout.definition_path, target),
        ServicePlatform::Upstart => ensure_upstart_nofile(&layout.definition_path, target),
        // launchd 没有 rlimit 等价项；macOS 的默认 nofile 已经远高于采集所需。
        ServicePlatform::Launchd => NofileOutcome::NotManaged,
    }
}

/// `service install` 生成的定义带这一行；没有它就不是我们的文件（手改 / CM 接管）。
pub(crate) const UPSTART_GENERATED_MARKER: &str = "由 `wist-agentd service install` 生成";

fn ensure_systemd_nofile(definition_path: &Path, target: u64) -> NofileOutcome {
    let Some(file_name) = definition_path.file_name().and_then(|name| name.to_str()) else {
        return NofileOutcome::Failed {
            detail: format!("{} has no file name", definition_path.display()),
        };
    };
    let dropin_dir = definition_path.with_file_name(format!("{file_name}.d"));
    let dropin = dropin_dir.join("nofile.conf");
    let content = format!("[Service]\nLimitNOFILE={target}\n");

    if dropin.is_file() && fs::read_to_string(&dropin).is_ok_and(|text| text == content) {
        return NofileOutcome::Already;
    }
    if let Err(err) = fs::create_dir_all(&dropin_dir) {
        return NofileOutcome::Failed {
            detail: format!("create {}: {err}", dropin_dir.display()),
        };
    }
    if dropin.is_file() {
        let backup = dropin.with_extension("conf.bak");
        if let Err(err) = fs::copy(&dropin, &backup) {
            return NofileOutcome::Failed {
                detail: format!("backup {}: {err}", dropin.display()),
            };
        }
    }
    let body = content.strip_suffix('\n').unwrap_or(&content);
    if let Err(err) = write_bytes_atomic(&dropin, body.as_bytes()) {
        return NofileOutcome::Failed {
            detail: format!("write {}: {err}", dropin.display()),
        };
    }
    match run_service_command("systemctl", &["daemon-reload"]) {
        Ok(()) => NofileOutcome::Updated { path: dropin },
        Err(detail) => NofileOutcome::Failed { detail },
    }
}

fn ensure_upstart_nofile(definition_path: &Path, target: u64) -> NofileOutcome {
    let original = match fs::read_to_string(definition_path) {
        Ok(text) => text,
        Err(err) => {
            return NofileOutcome::Failed {
                detail: format!("read {}: {err}", definition_path.display()),
            };
        }
    };
    if !original.contains(UPSTART_GENERATED_MARKER) {
        return NofileOutcome::NotOurs;
    }
    let Some(updated) = with_nofile_limit(&original, target) else {
        return NofileOutcome::Already;
    };
    let backup = definition_path.with_extension("conf.bak-nofile");
    if let Err(err) = fs::copy(definition_path, &backup) {
        return NofileOutcome::Failed {
            detail: format!("backup {}: {err}", definition_path.display()),
        };
    }
    let body = updated.strip_suffix('\n').unwrap_or(&updated);
    if let Err(err) = write_bytes_atomic(definition_path, body.as_bytes()) {
        return NofileOutcome::Failed {
            detail: format!("write {}: {err}", definition_path.display()),
        };
    }
    // 先停：0.6.5 只有在 job **不处于运行中**时 reload 才会被下一次 start 采用。
    let _ = run_service_command("initctl", &["stop", SERVICE_NAME]);
    if let Err(detail) = reload_and_verify_upstart() {
        restore_upstart(definition_path, &backup);
        return NofileOutcome::Failed { detail };
    }
    // Upstart 0.6.5（RHEL 6 / CentOS 6）的**实测行为**：job 处于运行中时，
    // `reload-configuration` 之后的 `initctl restart` 不会拿到新定义（limits 仍是旧值）；
    // 必须 `stop → reload → start`。所以迁移要自己完成这次启动——调用方的 `restart`
    // 步骤随后还会再重启一次，属于幂等的额外开销。
    if let Err(detail) = run_service_command("initctl", &["start", SERVICE_NAME]) {
        restore_upstart(definition_path, &backup);
        return NofileOutcome::Failed { detail };
    }
    NofileOutcome::Updated {
        path: definition_path.to_path_buf(),
    }
}

/// 定义写坏 / 重启失败时恢复原状：把备份放回、reload、把 job 拉起来。
///
/// 宁可这一次不修，也不能把一个起不来的 job 留在盘上。
fn restore_upstart(definition_path: &Path, backup: &Path) {
    let _ = fs::copy(backup, definition_path);
    let _ = run_service_command("initctl", &["reload-configuration"]);
    let _ = run_service_command("initctl", &["start", SERVICE_NAME]);
}

fn reload_and_verify_upstart() -> Result<(), String> {
    run_service_command("initctl", &["reload-configuration"])?;
    // 解析失败时 upstart 可能「reload 成功、job 没了」；用 status 作为最终判据。
    run_service_command("initctl", &["status", SERVICE_NAME])
}

fn run_service_command(program: &str, args: &[&str]) -> Result<(), String> {
    let output = std::process::Command::new(program)
        .args(args)
        .output()
        .map_err(|err| format!("run {program}: {err}"))?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr)
        .trim()
        .replace('\n', " ");
    if stderr.is_empty() {
        Err(format!(
            "{program} {} exited with {}",
            args.join(" "),
            output.status
        ))
    } else {
        Err(format!("{program} {} failed: {stderr}", args.join(" ")))
    }
}

/// 纯文本变换：`Some(new)` = 需要写盘，`None` = 已经满足。
///
/// 规则（只升不降、幂等）：
///   * 已有 `limit nofile <soft> <hard>`：任一低于目标 → 替换成目标值；重复行折叠成一条；
///   * 都不低于目标 → 不动（运营方主动调得更高时绝不降回来）；
///   * 没有：插在 `respawn limit unlimited` 之后；没有它则插在 `script` 之前；再没有就追加。
pub(crate) fn with_nofile_limit(text: &str, target: u64) -> Option<String> {
    let desired = format!("limit nofile {target} {target}");
    let had_trailing_newline = text.ends_with('\n');
    let mut found = false;
    let mut changed = false;
    let mut out: Vec<String> = Vec::new();

    for line in text.lines() {
        let Some((soft, hard)) = parse_nofile_limit(line) else {
            out.push(line.to_string());
            continue;
        };
        if !found {
            found = true;
            if soft >= target && hard >= target {
                out.push(line.to_string());
            } else {
                out.push(desired.clone());
                changed = true;
            }
        } else {
            // 两行 `limit nofile` 的语义不确定：只保留第一条。
            changed = true;
        }
    }

    if !found {
        let insert_at = if let Some(index) = out
            .iter()
            .position(|line| line.trim() == "respawn limit unlimited")
        {
            index + 1
        } else if let Some(index) = out.iter().position(|line| line.trim() == "script") {
            index
        } else {
            out.len()
        };
        out.insert(insert_at, desired);
        changed = true;
    }

    if !changed {
        return None;
    }
    let mut joined = out.join("\n");
    if had_trailing_newline {
        joined.push('\n');
    }
    Some(joined)
}

fn parse_nofile_limit(line: &str) -> Option<(u64, u64)> {
    let mut parts = line.split_whitespace();
    if parts.next()? != "limit" || parts.next()? != "nofile" {
        return None;
    }
    let soft = parts.next()?.parse().ok()?;
    let hard = parts.next()?.parse().ok()?;
    Some((soft, hard))
}

/// 删除服务定义（不做任何服务管理器调用），返回是否真的删掉了文件。
pub fn remove(layout: &ServiceLayout) -> AgentdResult<bool> {
    let definition_path = &layout.definition_path;
    match fs::remove_file(definition_path) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(AgentdReason::system_error().to_err().with_detail(format!(
            "remove service definition {}: {err}",
            definition_path.display()
        ))),
    }
}

/// 服务定义是**行/XML 结构**：含换行的路径无法安全表达（会被当成下一条指令），直接拒绝。
fn reject_unrepresentable_path(spec: &ServiceSpec) -> AgentdResult<()> {
    for (label, value) in [
        ("binary", spec.bin.display().to_string()),
        ("config dir", spec.config_dir.display().to_string()),
    ] {
        if value.contains('\n') || value.contains('\r') {
            return Err(AgentdReason::ServicePathUnresolved.to_err().with_detail(
                format!("{label} contains a newline and cannot be written into a service definition: {value:?}"),
            ));
        }
    }
    Ok(())
}

/// 服务管理器**拆除是异步的**（launchd 的 bootout 返回后进程仍可能在退出中），
/// 紧随其后的加载可能拿到瞬时错误，因此留一小段重试窗口。
pub const ACTIVATE_RETRIES: u32 = 5;
pub const ACTIVATE_RETRY_DELAY: std::time::Duration = std::time::Duration::from_millis(300);

/// 一条服务管理器命令。`ignore_failure` 用于幂等前置步骤（如先 bootout 再 bootstrap）。
/// `retries` 是失败后**额外**重试的次数（0 = 不重试）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceCommand {
    pub program: String,
    pub args: Vec<String>,
    pub ignore_failure: bool,
    pub retries: u32,
}

impl ServiceCommand {
    fn new(program: &str, args: Vec<String>, ignore_failure: bool) -> Self {
        Self {
            program: program.to_string(),
            args,
            ignore_failure,
            retries: 0,
        }
    }

    /// 标记为「可重试」：只在失败时生效（成功立刻返回，不引入额外等待）。
    fn retryable(mut self, retries: u32) -> Self {
        self.retries = retries;
        self
    }

    /// 可直接粘到终端复现的命令行。
    pub fn display_line(&self) -> String {
        let mut parts = Vec::with_capacity(self.args.len() + 1);
        parts.push(shell_quote(&self.program));
        parts.extend(self.args.iter().map(|arg| shell_quote(arg)));
        parts.join(" ")
    }
}

/// 让服务管理器加载并启动服务（幂等）。
pub fn activate_commands(
    layout: &ServiceLayout,
    spec: &ServiceSpec,
) -> AgentdResult<Vec<ServiceCommand>> {
    match layout.platform {
        ServicePlatform::Systemd => {
            // 必须是 `restart` 而不是 `enable --now`：`--now` 在**已 active** 的 unit 上
            // 等同于 start，是 no-op。这样 `service install --force`（换二进制 / 改定义）
            // 在 Linux 上会留着旧进程跑旧二进制。restart 在「首次安装（未启动）」时
            // 也会把服务拉起来，因此两种情形都正确。
            Ok(vec![
                ServiceCommand::new("systemctl", vec!["daemon-reload".to_string()], false),
                ServiceCommand::new(
                    "systemctl",
                    vec!["enable".to_string(), SERVICE_NAME.to_string()],
                    false,
                ),
                ServiceCommand::new(
                    "systemctl",
                    vec!["restart".to_string(), SERVICE_NAME.to_string()],
                    false,
                )
                .retryable(ACTIVATE_RETRIES),
            ])
        }
        ServicePlatform::Upstart => Ok(vec![
            // 新写的 `/etc/init/<job>.conf` 必须 reload 才被 init 认识：RHEL 6 的
            // `initctl start` 对未知 job 直接报 `Unknown job`，不会自己重读目录。
            ServiceCommand::new("initctl", vec!["reload-configuration".to_string()], false),
            // `service install --force`（换二进制 / 改定义）必须真的重建进程，
            // 所以是 stop + start 而不是只 start（只 start 在已跑时是 no-op）。
            // 没跑过时 stop 返回非零，忽略；`post-stop` 的 5s 在 stop 返回前跑完，
            // 要紧随的 start 不会撞上它。
            ServiceCommand::new(
                "initctl",
                vec!["stop".to_string(), SERVICE_NAME.to_string()],
                true,
            ),
            ServiceCommand::new(
                "initctl",
                vec!["start".to_string(), SERVICE_NAME.to_string()],
                false,
            )
            .retryable(ACTIVATE_RETRIES),
        ]),
        ServicePlatform::Launchd => {
            let domain = spec.launchd_domain();
            Ok(vec![
                // 已加载时 bootstrap 会失败，先无脑 bootout 一次（失败可忽略）。
                ServiceCommand::new(
                    "launchctl",
                    vec!["bootout".to_string(), spec.launchd_target()],
                    true,
                ),
                // bootout 返回 ≠ 旧进程已退出；紧随其后的 bootstrap 可能拿到
                // `Bootstrap failed: 5: Input/output error`，因此这里允许重试。
                ServiceCommand::new(
                    "launchctl",
                    vec![
                        "bootstrap".to_string(),
                        domain,
                        layout.definition_path.display().to_string(),
                    ],
                    false,
                )
                .retryable(ACTIVATE_RETRIES),
                ServiceCommand::new(
                    "launchctl",
                    vec!["enable".to_string(), spec.launchd_target()],
                    false,
                ),
            ])
        }
    }
}

/// 停止并取消托管（卸载前调用，幂等）。
pub fn deactivate_commands(platform: ServicePlatform, spec: &ServiceSpec) -> Vec<ServiceCommand> {
    match platform {
        ServicePlatform::Systemd => vec![
            ServiceCommand::new(
                "systemctl",
                vec![
                    "disable".to_string(),
                    "--now".to_string(),
                    SERVICE_NAME.to_string(),
                ],
                true,
            ),
            ServiceCommand::new("systemctl", vec!["daemon-reload".to_string()], false),
        ],
        ServicePlatform::Upstart => vec![ServiceCommand::new(
            "initctl",
            vec!["stop".to_string(), SERVICE_NAME.to_string()],
            true,
        )],
        ServicePlatform::Launchd => vec![ServiceCommand::new(
            "launchctl",
            vec!["bootout".to_string(), spec.launchd_target()],
            true,
        )],
    }
}

/// 运维检查命令（只打印，不执行）。
///
/// 取 `layout` 而不是只取 `platform`：upstart 的 `tail` 目标必须与**实际渲染出来的**
/// 日志目录一致（`log_hint` 用的是同一个 `layout.log_dir`），不能另写一份常量。
pub fn inspect_commands(layout: &ServiceLayout, spec: &ServiceSpec) -> Vec<ServiceCommand> {
    let platform = layout.platform;
    match platform {
        ServicePlatform::Systemd => vec![
            ServiceCommand::new(
                "systemctl",
                vec!["status".to_string(), SERVICE_NAME.to_string()],
                false,
            ),
            ServiceCommand::new(
                "journalctl",
                vec!["-u".to_string(), SERVICE_NAME.to_string(), "-f".to_string()],
                false,
            ),
        ],
        ServicePlatform::Upstart => vec![
            ServiceCommand::new(
                "initctl",
                vec!["status".to_string(), SERVICE_NAME.to_string()],
                false,
            ),
            ServiceCommand::new(
                "tail",
                vec![
                    "-f".to_string(),
                    layout
                        .log_dir
                        .as_ref()
                        .map(|dir| dir.join(upstart::STDERR_FILE))
                        .unwrap_or_else(upstart::stderr_path)
                        .display()
                        .to_string(),
                ],
                false,
            ),
        ],
        ServicePlatform::Launchd => vec![ServiceCommand::new(
            "launchctl",
            vec!["print".to_string(), spec.launchd_target()],
            false,
        )],
    }
}

/// 服务状态自检结果（只读：不创建目录、不触发注册）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceStatus {
    pub platform: ServicePlatform,
    pub definition_path: PathBuf,
    pub definition_present: bool,
    pub bin: PathBuf,
    pub bin_present: bool,
    pub exec_bin: PathBuf,
    pub exec_bin_present: bool,
    pub config_path: PathBuf,
    pub config_present: bool,
    /// 配置读不到时的原因（首行），供运维定位“为什么落点都是 `-`”。
    pub config_error: Option<String>,
    /// 配置解析出的数据落点（配置读不到时为 `None`）。
    pub root_dir: Option<PathBuf>,
    pub run_dir: Option<PathBuf>,
    pub state_dir: Option<PathBuf>,
    pub log_dir: Option<PathBuf>,
    /// 单实例锁是否已被持有（即已有 agentd 在跑）；`None` 表示无法判定。
    pub running: Option<bool>,
    pub log_hint: String,
}

/// 采集服务状态。
pub fn status(layout: &ServiceLayout, spec: &ServiceSpec) -> AgentdResult<ServiceStatus> {
    let config_path = crate::config_runtime::resolve_config_path(&spec.config_dir);
    let config_present = config_path.is_file();
    // 配置能解析出就展示真实落点（含 /etc → /var/lib 的推导），否则把原因一并带回给运维。
    // 用 display_chain 的**全部**信息（首行只是 reason 名，真正的细节在缩进行里），压成一行便于 `key=value` 输出。
    let loaded = if config_present {
        crate::config_runtime::load_from_path(&config_path)
            .map_err(|err| one_line(&err.display_chain()))
    } else {
        Err("config file not found".to_string())
    };
    let (paths, config_error) = match loaded {
        Ok(config) => (Some(config), None),
        Err(reason) => (None, config_present.then_some(reason)),
    };
    let state_dir = paths
        .as_ref()
        .map(|config| PathBuf::from(&config.paths.state_dir));
    let running = state_dir
        .as_deref()
        .map(crate::single_instance::is_held)
        .transpose()
        .source_err(
            AgentdReason::system_error(),
            "probe single-instance lock for service status",
        )?;

    Ok(ServiceStatus {
        platform: layout.platform,
        definition_present: layout.definition_path.is_file(),
        definition_path: layout.definition_path.clone(),
        bin_present: spec.bin.is_file(),
        bin: spec.bin.clone(),
        exec_bin_present: spec.exec_bin().is_file(),
        exec_bin: spec.exec_bin(),
        config_present,
        config_path,
        config_error,
        root_dir: paths
            .as_ref()
            .map(|config| PathBuf::from(&config.paths.root_dir)),
        run_dir: paths
            .as_ref()
            .map(|config| PathBuf::from(&config.paths.run_dir)),
        log_dir: paths
            .as_ref()
            .map(|config| PathBuf::from(&config.paths.log_dir)),
        state_dir,
        running,
        log_hint: log_hint(layout)?,
    })
}

/// 日志查看提示（systemd 走 journald，launchd 走落盘文件）。
pub fn log_hint(layout: &ServiceLayout) -> AgentdResult<String> {
    match layout.platform {
        ServicePlatform::Systemd => Ok(format!("journalctl -u {SERVICE_NAME} -f")),
        ServicePlatform::Upstart => {
            let log_dir = layout
                .log_dir
                .clone()
                .ok_or_else(|| AgentdReason::ServicePathUnresolved.to_err())?;
            Ok(format!(
                "tail -f {}",
                log_dir.join(upstart::STDERR_FILE).display()
            ))
        }
        ServicePlatform::Launchd => {
            let log_dir = layout
                .log_dir
                .clone()
                .ok_or_else(|| AgentdReason::ServicePathUnresolved.to_err())?;
            Ok(format!(
                "tail -f {}",
                log_dir.join(launchd::STDERR_FILE).display()
            ))
        }
    }
}

/// 执行一条服务管理器命令，返回是否成功（含 stdout / stderr 供 CLI 回显）。
pub fn run(command: &ServiceCommand) -> AgentdResult<ServiceCommandOutcome> {
    let output = std::process::Command::new(&command.program)
        .args(&command.args)
        .output()
        .map_err(|err| {
            AgentdReason::ServiceCommandFailed
                .to_err()
                .with_detail(format!("run `{}`: {err}", command.display_line()))
        })?;

    Ok(ServiceCommandOutcome {
        command: command.clone(),
        success: output.status.success(),
        stdout: String::from_utf8_lossy(&output.stdout).trim().to_string(),
        stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
    })
}

/// 按 `command.retries` 重试执行：成功立刻返回，失败才等待后重试，
/// 最终返回**最后一次**的结果（交回调用方报错）。
pub fn run_with_retries(command: &ServiceCommand) -> AgentdResult<ServiceCommandOutcome> {
    let mut attempt = 0;
    loop {
        let outcome = run(command)?;
        if outcome.success || attempt >= command.retries {
            return Ok(outcome);
        }
        attempt += 1;
        std::thread::sleep(ACTIVATE_RETRY_DELAY);
    }
}

/// 一条命令的执行结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceCommandOutcome {
    pub command: ServiceCommand,
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
}

/// 把多行错误链压成一行（`service status` 的 `key=value` 输出用）。
fn one_line(text: &str) -> String {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join(" / ")
}

pub(crate) fn shell_quote(value: &str) -> String {
    if !value.is_empty()
        && value.chars().all(|ch| {
            ch.is_ascii_alphanumeric() || matches!(ch, '/' | '.' | '-' | '_' | '=' | ':' | '@')
        })
    {
        value.to_string()
    } else {
        format!("'{}'", value.replace('\'', "'\\''"))
    }
}

/// 只读探测某个路径是否存在（供状态输出使用）。
pub fn path_state(path: &Path) -> String {
    if path.is_file() {
        format!("{} (present)", path.display())
    } else {
        format!("{} (missing)", path.display())
    }
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;

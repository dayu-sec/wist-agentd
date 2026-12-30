//! `wist-agentd diagnose`：一屏内回答「这台机器现在有什么问题」。
//!
//! 为什么要有它：agentd 的故障大多出在**进程外** —— 配置里的 endpoint 端口与网关实际监听的不一致、
//! 信任锚被换过、凭据被拒或过期、网关换了库/锚、服务根本没起来……这些在日志里各是一行，
//! 读起来要自己拼因果（而且要 root 才能读日志）。`diagnose` 按
//! 「配置 → 身份 → 安装/服务 → 控制面连通 → 数据面（上送）→ 本地工作/升级」
//! 自己探一遍，每项给 `OK` / `WARN` / `FAIL` 与**下一步怎么做**，最后给一个总判定：
//! **退出码非零 = 有 FAIL**，脚本与 AI 可以直接用。
//!
//! 三条刻意的取舍：
//!
//! 1. **复用守护进程同款判定**：生效的上送输出用 [`effective_output`]、
//!    控制面探测用 [`fetch_uplink_grant`] —— 所以「`diagnose` 说通」与「守护进程能通」是同一套规则，
//!    不会出现工具说一套、进程做一套；
//! 2. **分层报错**：DNS → TCP → TLS（证书主机名）→ HTTP/鉴权 逐层报，断在哪层就说哪层（这正是「端口不对」与
//!    「证书主机名不对」的区别所在），并给出该改哪里；
//! 3. **只读**：不发心跳（不改网关状态）、不改配置、不建目录；唯一副作用是 `paths.writable`
//!    会临时建/删一个空探针文件。`--offline` 跳过网络探测，但**本地能得出的结论**
//!    （生效输出 / spool / 本地工作）照常报。

use std::fmt::Write as _;
use std::io::{self, IsTerminal, Write as _};
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::config::agent_config::AgentConfig;
use wist_api::uplink::AgentUplinkGrant;

use crate::config_runtime;
use crate::control::enrollment::{TERMINAL_AUTH_CODES, terminal_auth_advice};
use crate::control::uplink::{UplinkFetch, fetch_uplink_grant};
use crate::enrollment::is_registered_agent_id;
use crate::error::AgentdResult;
use crate::runtime::daemon::telemetry_support::effective_output;
use crate::service::{self, ServiceLayout, ServicePlatform, ServiceSpec};
use crate::state_store::{agent_runtime, auth_terminal, client_identity, work};
use crate::upgrade::{UPGRADE_RECORD_FILE, UPGRADER_DEAD_AFTER, UpgradeRecord, heartbeat_is_fresh};

/// 单次网络探测的超时（TCP 连接 / 数据面目标）。
///
/// 与上送/工作拉取同量级：诊断要快出结论，不该让一次黑洞连接把整条命令拖到分钟级。
const PROBE_TIMEOUT: Duration = Duration::from_secs(3);

/// spool 积压到这个体量就告警：说明出口在失败或长期跟不上。
const SPOOL_WARN_BYTES: u64 = 8 * 1024 * 1024;

/// ANSI 样式码（不引依赖；终端不支持时不会走到这里——
/// [`should_color`] 已经是 TTY 才开）。
const DIM: &str = "2";
const BOLD: &str = "1";
const RED: &str = "31";
const GREEN: &str = "32";
const YELLOW: &str = "33";
const CYAN: &str = "36";
const RESET: &str = "\x1b[0m";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Status {
    Ok,
    Warn,
    Fail,
    /// **无法判定**：这一节的数据没读到（权限 / 平台不支持 / 源不存在），
    /// 所以既不能说它正常，也不能说它有问题。
    ///
    /// 为什么必须是一个独立状态而不是“空表 + OK”：安全类调查的失败方向是**假阴性**
    /// （读不到被读成“没有”＝“安全”）。`disk` 里 `unreadable_dirs` 写 `—` 是这个道理，
    /// 但那个仍然可以给结论（盘用了多少是读得到的）；而 `accounts.passwords` 读不到
    /// `/etc/shadow` 时，整节没有任何可信结论。
    Unknown,
}

impl Status {
    pub(crate) fn tag(self) -> &'static str {
        match self {
            Status::Ok => "[OK]",
            Status::Warn => "[WARN]",
            Status::Fail => "[FAIL]",
            Status::Unknown => "[UNKNOWN]",
        }
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Status::Ok => "ok",
            Status::Warn => "warn",
            Status::Fail => "fail",
            Status::Unknown => "unknown",
        }
    }

    /// 状态对应的前景色（绿 / 黄 / 红 / 青）。
    ///
    /// 青色不是“更严重”，是“这里没有结论”——用红/黄都会让人以为查出了什么。
    pub(crate) fn color(self) -> &'static str {
        match self {
            Status::Ok => GREEN,
            Status::Warn => YELLOW,
            Status::Fail => RED,
            Status::Unknown => CYAN,
        }
    }
}

/// 一项检查结果。`id` 稳定（供脚本/AI 按项取用），`hint` 只在该项不是 OK 时给。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Check {
    pub(crate) id: &'static str,
    pub(crate) status: Status,
    pub(crate) title: String,
    pub(crate) detail: String,
    pub(crate) hint: Option<String>,
}

impl Check {
    /// 任意状态的一项检查。
    ///
    /// 已知状态的自定义检查（例如按多个探针聚合得到 `Unknown`/`Warn`）。
    #[cfg_attr(not(windows), allow(dead_code))]
    pub(crate) fn new(
        id: &'static str,
        status: Status,
        title: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            id,
            status,
            title: title.into(),
            detail: detail.into(),
            hint: None,
        }
    }

    fn ok(id: &'static str, title: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            id,
            status: Status::Ok,
            title: title.into(),
            detail: detail.into(),
            hint: None,
        }
    }

    fn warn(id: &'static str, title: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            id,
            status: Status::Warn,
            title: title.into(),
            detail: detail.into(),
            hint: None,
        }
    }

    fn fail(id: &'static str, title: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            id,
            status: Status::Fail,
            title: title.into(),
            detail: detail.into(),
            hint: None,
        }
    }

    /// 「无法判定」：数据拿到了，但**本版没资格解释它**（比如快照格式是更新的一版）。
    /// 用 Warn/Fail 都会让人以为查出了什么，而实际是「这里没有结论」。
    fn unknown(id: &'static str, title: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            id,
            status: Status::Unknown,
            title: title.into(),
            detail: detail.into(),
            hint: None,
        }
    }

    fn hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }
}

/// 一次诊断的全部结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Report {
    pub(crate) checks: Vec<Check>,
}

impl Report {
    fn counts(&self) -> (usize, usize, usize) {
        let count = |status: Status| self.checks.iter().filter(|c| c.status == status).count();
        (count(Status::Ok), count(Status::Warn), count(Status::Fail))
    }

    /// 有 FAIL → 1（便于 `wist-agentd diagnose || 处理`）；其余 0。
    pub(crate) fn exit_code(&self) -> i32 {
        i32::from(self.counts().2 > 0)
    }

    /// 总体状态：只要有一项 FAIL 就是 FAIL，否则有 WARN 就是 WARN，再否则 OK。
    fn overall(&self) -> Status {
        if self.checks.iter().any(|c| c.status == Status::Fail) {
            Status::Fail
        } else if self.checks.iter().any(|c| c.status == Status::Warn) {
            Status::Warn
        } else {
            Status::Ok
        }
    }

    /// 一句话总判定：先报计数，再点出第一个 FAIL（那是优先要处理的）。
    pub(crate) fn verdict(&self) -> String {
        let (ok, warn, fail) = self.counts();
        if fail == 0 && warn == 0 {
            return format!("全部正常（{ok} 项）");
        }
        let mut verdict = format!("{ok} 项正常 / {warn} 项警告 / {fail} 项失败");
        if let Some(first) = self.checks.iter().find(|c| c.status == Status::Fail) {
            let _ = write!(verdict, "；首要问题：{}", first.title);
        }
        verdict
    }

    /// 人读文本。`color = false`（重定向 / `NO_COLOR`）时输出**纯文本**，逐字节可断言。
    pub(crate) fn render_text(&self, color: bool) -> String {
        let paint = |code: &str, text: &str| -> String {
            if color {
                format!("\x1b[{code}m{text}{RESET}")
            } else {
                text.to_string()
            }
        };

        let mut out = String::new();
        let header = format!("wist-agentd diagnose  ({})", env!("CARGO_PKG_VERSION"));
        let _ = writeln!(out, "{}", paint(BOLD, &header));
        for check in &self.checks {
            // 标签按状态上色加粗（一眼扫到 FAIL/WARN）；标题加粗；提示用青色，跟“是什么毛病”区分开。
            let tag = paint(&format!("1;{}", check.status.color()), check.status.tag());
            let title = paint(BOLD, &check.title);
            // 带上检查项 id：现场排查要能 `Select-String "windows\."` 直接捞出来，
            // 文档里写的也是 id，两边对得上。
            let id = paint(DIM, check.id);
            let _ = writeln!(out, "{tag} {id} {title}\n       {}", check.detail);
            if let Some(hint) = &check.hint {
                // 提示词可能是多行的（例如「按 code 分条给处置」）—— 每行都缩进对齐，
                // 否则第二行会顶到行首、看起来像另一条检查。只有第一行带箭头。
                for (index, line) in hint.lines().enumerate() {
                    let marker = if index == 0 { "→ " } else { "  " };
                    let _ = writeln!(out, "       {}", paint(CYAN, &format!("{marker}{line}")));
                }
            }
        }
        let verdict = paint(&format!("1;{}", self.overall().color()), &self.verdict());
        let _ = writeln!(out, "\n{} {verdict}", paint(BOLD, "结论:"));
        out
    }

    pub(crate) fn render_json(&self) -> String {
        let (ok, warn, fail) = self.counts();
        let checks: Vec<serde_json::Value> = self
            .checks
            .iter()
            .map(|check| {
                serde_json::json!({
                    "id": check.id,
                    "status": check.status.as_str(),
                    "title": check.title,
                    "detail": check.detail,
                    "hint": check.hint,
                })
            })
            .collect();
        serde_json::json!({
            "command": "diagnose",
            "version": env!("CARGO_PKG_VERSION"),
            "checks": checks,
            "summary": { "ok": ok, "warn": warn, "fail": fail },
            "verdict": self.verdict(),
        })
        .to_string()
    }
}

/// 跑一遍诊断并打印结果；返回进程退出码（有 FAIL 时为 1）。
pub(crate) async fn run(config_root: &Path, json: bool, offline: bool) -> AgentdResult<i32> {
    let report = diagnose(config_root, offline).await;
    let text = if json {
        // JSON 永不上色：它是给机器/脚本读的。
        report.render_json()
    } else {
        report.render_text(should_color())
    };
    // 保证恰好一个结尾换行；不用 `println!`：下游提前关管道（如 `| head`）时它会 panic。
    let mut text = text;
    if !text.ends_with('\n') {
        text.push('\n');
    }
    #[cfg(windows)]
    crate::win_console::write_stdout(&text);
    #[cfg(not(windows))]
    let _ = write!(std::io::stdout(), "{text}");
    Ok(report.exit_code())
}

/// 纯函数版的上色判定（把环境取值与是否 TTY 作为入参）。
///
/// 约定：`NO_COLOR` 非空 → 关；否则 `CLICOLOR_FORCE` 非空且非 `0` → 开；再否则看是不是 TTY。
fn color_enabled(no_color: Option<&str>, force: Option<&str>, is_tty: bool) -> bool {
    if no_color.is_some_and(|value| !value.is_empty()) {
        return false;
    }
    if force.is_some_and(|value| !value.is_empty() && value != "0") {
        return true;
    }
    is_tty
}

/// 文本输出是否上色：默认**只在 TTY** 上色（重定向 / 管道输出保持纯文本）。
pub(crate) fn should_color() -> bool {
    color_enabled(
        std::env::var("NO_COLOR").ok().as_deref(),
        std::env::var("CLICOLOR_FORCE").ok().as_deref(),
        std::io::stdout().is_terminal(),
    )
}

async fn diagnose(config_root: &Path, offline: bool) -> Report {
    let mut checks = Vec::new();
    let config_path = config_runtime::resolve_config_path(config_root);

    let config = match load_config_with_state_identity(&config_path, &mut checks) {
        Some(config) => config,
        // 配置读不出来，后面的检查都无从谈起（服务状态、凭据、网络目标都来自它）。
        None => return Report { checks },
    };

    checks.push(config_path_check(&config_path));
    checks.extend(checks_after_config(&config, Some(config_root), offline).await);
    Report { checks }
}

/// 配置**已经加载**之后的全部检查（不含「配置能不能读」那一条）。
///
/// 两个入口共用这一份：
/// - CLI `diagnose`：先读配置，再把 `Some(config_root)` 传进来；
/// - 网关发起的调查（`investigate` 的 `diagnose` 题）：它手上就有 `AgentConfig`，
///   拿不到配置目录时传 `None` —— 那两项（服务定义 / 信任锚）会如实报「跳过」，
///   而**不是静默消失**（消除一条检查而不留痕，正是诊断要避免的事）。
pub(crate) async fn checks_after_config(
    config: &AgentConfig,
    config_root: Option<&Path>,
    offline: bool,
) -> Vec<Check> {
    let mut checks = Vec::new();
    checks.extend(control_plane_checks(config));
    checks.extend(data_plane_tls_checks(config));
    checks.extend(path_checks(config));
    checks.extend(identity_checks(config).await);
    match config_root {
        Some(root) => checks.extend(service_checks(root, config)),
        None => checks.push(
            Check::warn(
                "service.skipped",
                "服务定义与信任锚未检查",
                "本路径拿不到配置目录（网关发起的调查不携带它）",
            )
            .hint("在目标机上跑 `wist-agentd diagnose` 可看到这两项"),
        ),
    }
    #[cfg(windows)]
    checks.extend(windows_collector_checks());
    checks.extend(exporter_tool_checks(config));
    checks.push(log_source_check(config));
    checks.push(kafka_discovery_check());
    if let Some(root) = config_root {
        checks.push(attestation_anchor_check(config, root));
    }
    checks.push(mysql_discovery_check());
    checks.push(pg_discovery_check());
    checks.push(doris_discovery_check());
    checks.push(flows_check(config));

    if offline {
        checks.push(Check::warn(
            "network.skipped",
            "已跳过网络探测（--offline）",
            "控制面与数据面是否可达**未验证**",
        ));
        // 网络相关的跳过，但**本地就能得出的结论不该跟着丢**：生效输出 / spool 积压 / 本地工作。
        checks.extend(uplink_local_checks(config, None, true, None).await);
    } else {
        let (network_checks, grant) = network_checks(config).await;
        checks.extend(network_checks);
        // 快照周期的主来源是控制面（按机器设）。诊断要多问一次，否则页面显示“已关闭”时
        // 分不清是网关下发的还是本机配置的（而处置完全相反）。
        let snapshot_grant =
            crate::control::discovery_snapshot::fetch_discovery_snapshot(config, None)
                .await
                .grant();
        checks.extend(
            uplink_local_checks(config, grant.as_ref(), false, snapshot_grant.as_ref()).await,
        );
        checks.extend(uplink_target_check(config, grant.as_ref()).await);
    }

    // 升级器是**分离进程**：它死没死不在本进程的记忆里。agentd 判死后只把结论报给控制面，
    // 本机日志里只剩一行 —— 所以本地也报一项（离线也报：它只读本地文件）。
    checks.push(local_upgrade_check(config));

    checks
}

/// 读配置；失败时压成一条 FAIL（附完整因果链的一行版本）。
///
/// 先看 `metadata` 而不是 `is_file()`：这样「忘了 sudo」这种**权限不足**能与「真的没有文件」
/// 分开报 —— 否则系统级部署下非 root 运行会误报「配置文件不存在」。
fn load_config(path: &Path, checks: &mut Vec<Check>) -> Option<AgentConfig> {
    match std::fs::metadata(path) {
        Ok(meta) if meta.is_file() => {}
        Ok(_) => {
            checks.push(
                Check::fail(
                    "config.file",
                    "配置路径不是文件",
                    path.display().to_string(),
                )
                .hint("把配置写成 `agentd.toml` 文件"),
            );
            return None;
        }
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            checks.push(
                Check::fail(
                    "config.file",
                    "配置文件读不了（权限不足）",
                    format!("{}：{err}", path.display()),
                )
                .hint("系统级部署在 /etc/wist-agentd（需 root）：用 `sudo wist-agentd diagnose`"),
            );
            return None;
        }
        Err(_) => {
            checks.push(
                Check::fail("config.file", "配置文件不存在", path.display().to_string())
                    .hint("先初始化/安装：`wist-agentd init-config`，或跑安装脚本"),
            );
            return None;
        }
    }
    match config_runtime::load_from_path(path) {
        Ok(config) => Some(config),
        Err(err) => {
            checks.push(
                Check::fail(
                    "config.file",
                    "配置文件读不出来",
                    one_line(&err.display_chain()),
                )
                .hint("检查 TOML 语法、字段名与文件权限"),
            );
            None
        }
    }
}

fn config_path_check(path: &Path) -> Check {
    Check::ok("config.file", "配置文件可读", path.display().to_string())
}

/// 读配置，并**注入 state 里的身份与凭据** —— 与守护进程启动同一步
/// （`ensure_enrolled_with_config_path` → `load_state_identity`）。
///
/// 为什么必须做：**bearer 凭据从不写进 `agentd.toml`，只落 state**。不注入的话
/// `fetch_uplink_grant` 会因为“配置里没凭据”直接短路成 `NotDispatched`，工具就会把
/// 「网关应答正常、只是这次没下发授权」假报成「未入网 / 旧网关」—— 正是设计上要避免的
/// 「工具说一套、进程做一套」。这里只读 state 注入（内存态），不联网、不落盘。
fn load_config_with_state_identity(
    config_path: &Path,
    checks: &mut Vec<Check>,
) -> Option<AgentConfig> {
    let mut config = load_config(config_path, checks)?;
    let state_dir = PathBuf::from(&config.paths.state_dir);
    if let Err(err) = crate::enrollment::restore_runtime_identity(&mut config, &state_dir) {
        checks.push(Check::warn(
            "identity.state",
            "state 身份读不出来",
            one_line(&err.display_chain()),
        ));
    }
    Some(config)
}

/// 控制面配置本身是否自洽：开关、endpoint（含**推导出的端口**）、TLS 形态、信任锚。
///
/// 「推导出的端口」是刻意打出来的：`endpoint = "https://host"`（不写端口）实际会连 **443**，
/// 而网关可能发布在别的端口上 —— 这一条是本工具的常见命中点。
fn control_plane_checks(config: &AgentConfig) -> Vec<Check> {
    let control = &config.control_plane;
    let mut checks = Vec::new();

    if !control.enabled {
        checks.push(
            Check::warn(
                "config.control_plane",
                "控制面未启用（[control_plane] enabled = false）",
                "这台机器不会注册、不上报状态、也拿不到工作",
            )
            .hint("要接入网关就设 enabled = true 并填 endpoint"),
        );
        return checks;
    }

    let Some(endpoint) = control
        .endpoint
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    else {
        checks.push(
            Check::fail(
                "config.control_plane",
                "没配 [control_plane] endpoint",
                "控制面地址为空，agent 无处可连",
            )
            .hint("填 https://<网关域名>[:<端口>]"),
        );
        return checks;
    };

    let tls_mode = effective_tls_mode(control.tls_mode.as_deref(), endpoint);
    match split_endpoint(endpoint) {
        Some(target) => checks.push(Check::ok(
            "config.control_plane",
            format!("控制面 endpoint 将连接 {}:{}", target.host, target.port),
            format!(
                "endpoint={endpoint} tls_mode={tls_mode}{}",
                if target.port_explicit {
                    ""
                } else {
                    "（未写端口 ⇒ 按 scheme 的默认端口）"
                }
            ),
        )),
        None => checks.push(
            Check::fail(
                "config.control_plane",
                "endpoint 解析不出主机与端口",
                format!("endpoint={endpoint}"),
            )
            .hint("写成 https://host 或 https://host:port"),
        ),
    }

    if tls_mode == "none" {
        checks.push(
            Check::warn(
                "config.tls",
                "已关闭 TLS 证书校验（tls_mode = \"none\"）",
                "仅限自签/实验室环境；生产上会失去对网关的身份校验",
            )
            .hint("改成 tls_mode = \"https\" 并用 trust_bundle 做锚"),
        );
    } else if tls_mode == "http" {
        checks.push(Check::ok(
            "config.tls",
            "明文 HTTP（无 TLS）",
            format!("tls_mode={tls_mode}"),
        ));
    } else if control.trust_bundle.is_some() {
        checks.push(Check::ok(
            "config.tls",
            format!("TLS 形态：{tls_mode}"),
            "信任锚来自配置里的 trust_bundle",
        ));
    } else {
        // 没配信任锚**本身不是问题**：`https`/`verify` 下 reqwest 会回落到平台/公有根证书
        // （见 `enrollment.rs` 的 `https|verify` 分支）；只有网关用自签/私有 CA 才需要显式
        // trust_bundle，而那种情况由**实际握手结果**（`network.control_plane`）暴露 ——
        // 这里只作说明，不误报 WARN。
        checks.push(Check::ok(
            "config.tls",
            format!("TLS 形态：{tls_mode}（信任锚：平台根证书）"),
            "未配 trust_bundle；网关用公有 CA 正常，自签/私有 CA 需把网关 CA 填进 trust_bundle",
        ));
    }

    checks
}

/// 数据面上送在托管模式下自动启用 TLS 时，本地身份与信任锚是否能真正建出 TLS 客户端配置。
///
/// 不联网：只解析配置、读取本地证书/私钥与 CA，提前暴露「缺证书 / 证书过期 /
/// trust_bundle 不是证书」这类会导致出口一直失败重试的配置错误。
fn data_plane_tls_checks(config: &AgentConfig) -> Vec<Check> {
    let output = &config.telemetry.logs.output;
    if output.kind != "tcp" || !config.control_plane.enabled {
        return Vec::new();
    }
    let Some(identity) = crate::telemetry::uplink_tls::TcpTlsIdentity::resolve(config) else {
        return Vec::new();
    };
    match identity.connector() {
        Ok(_) => vec![Check::ok(
            "config.data_plane_tls",
            format!(
                "数据面 TLS/mTLS 已自动启用（server_name={}）",
                identity.server_name
            ),
            format!("信任锚：{}", describe_data_plane_trust(&identity.trust)),
        )],
        Err(err) => vec![
            Check::fail(
                "config.data_plane_tls",
                "数据面 TLS 配置不可用",
                one_line(&err.to_string()),
            )
            .hint(
                "检查 state/identity 下的客户端证书/私钥、证书有效期与 control_plane.trust_bundle",
            ),
        ],
    }
}

fn describe_data_plane_trust(trust: &crate::telemetry::uplink_tls::TlsTrustSource) -> String {
    match trust {
        crate::telemetry::uplink_tls::TlsTrustSource::Bundle(_) => {
            "control_plane.trust_bundle".to_string()
        }
        crate::telemetry::uplink_tls::TlsTrustSource::Platform => "平台根证书".to_string(),
    }
}

/// 运行期落点（root / state / log / run）是否可写 —— 这几个目录写不了，守护进程起不来或不上报。
/// **不新建目录**：不存在的目录回到最近的已存在祖先探写（见 [`probe_writable`]）。
fn path_checks(config: &AgentConfig) -> Vec<Check> {
    let mut checks = Vec::new();
    let dirs = [
        ("root", &config.paths.root_dir),
        ("state", &config.paths.state_dir),
        ("log", &config.paths.log_dir),
        ("run", &config.paths.run_dir),
    ];
    let mut bad = Vec::new();
    let mut will_create = Vec::new();
    for (name, dir) in dirs {
        match probe_writable(Path::new(dir)) {
            Ok(true) => {}
            Ok(false) => will_create.push(name),
            Err(err) => bad.push(format!("{name}={dir}（{err}）")),
        }
    }
    if !bad.is_empty() {
        checks.push(
            Check::fail("paths.writable", "运行目录写不了", bad.join("；"))
                .hint("系统级安装要看权限/挂载（/var/lib、/var/log）；用 `wist-agentd service status` 看落点"),
        );
    } else {
        let detail = if will_create.is_empty() {
            format!(
                "state={} log={}",
                config.paths.state_dir, config.paths.log_dir
            )
        } else {
            format!(
                "state={} log={}；尚不存在（启动时会创建）：{}",
                config.paths.state_dir,
                config.paths.log_dir,
                will_create.join(", ")
            )
        };
        checks.push(Check::ok("paths.writable", "运行目录可写", detail));
    }
    checks
}

/// 身份与凭据：agent_id / instance_id、bearer 凭据有效期、客户端证书（mTLS）状态、最近一次续签。
async fn identity_checks(config: &AgentConfig) -> Vec<Check> {
    let mut checks = Vec::new();
    let state_dir = PathBuf::from(&config.paths.state_dir);

    let runtime_state =
        match agent_runtime::load_or_default_async(&agent_runtime::path_for(&state_dir)).await {
            Ok(state) => state,
            Err(err) => {
                checks.push(
                    Check::fail(
                        "identity.state",
                        "身份状态文件读不出来",
                        format!("{}：{err}", agent_runtime::path_for(&state_dir).display()),
                    )
                    .hint("守护进程会因此起不来：恢复或删掉该文件后重装/重新注册"),
                );
                return checks;
            }
        };

    // 配置里声明的身份优先（安装脚本写进去的），否则看 state。
    let agent_id = config
        .agent
        .agent_id
        .as_deref()
        .map(str::trim)
        .filter(|value| is_registered_agent_id(value))
        .map(str::to_string)
        .or_else(|| {
            let from_state = runtime_state.agent_id.trim();
            is_registered_agent_id(from_state).then(|| from_state.to_string())
        });

    match agent_id {
        Some(agent_id) => checks.push(Check::ok(
            "identity.agent",
            format!("已注册身份 {agent_id}"),
            format!(
                "instance_id={} mode={:?}",
                runtime_state.instance_id, runtime_state.mode
            ),
        )),
        None => checks.push(
            Check::fail(
                "identity.agent",
                "还没注册（拿不到已注册身份）",
                format!("state 里的身份是占位值：{}", runtime_state.agent_id),
            )
            .hint("用一次性 token 注册：`wist-agentd service install --enrollment-token <token>`"),
        ),
    }

    checks.push(credential_check(config));
    checks.push(certificate_check(&state_dir));
    checks.push(auth_terminal_check(&state_dir).await);
    checks
}

/// 凭据**终态**：守护进程是否停在「网关明确拒了、不再发任何控制面请求」的状态。
///
/// 为什么必须要这一条（`docs/design/agent-uplink-enablement.md` §4.2）：终态原先只在守护进程
/// 内存里，`diagnose` 是新进程看不到它，于是出现过一个很坑的组合 ——
///   `[OK] 控制面可达且凭据被接受`（那是**本工具自己**发的一次探测）＋ 页面上只是「离线」，
///   而守护进程已经静默四个小时，一次状态上报都没发。
/// 现在终态落台账，这里把它**读出来**并说清该做什么。
///
/// 读它**只看不改**：清终态是守护进程自愈的事（或运维按处置重装），一个只读工具不该改变状态。
async fn auth_terminal_check(state_dir: &Path) -> Check {
    let path = auth_terminal::path_for(state_dir);
    match auth_terminal::load_async(&path).await {
        Ok(None) => Check::ok(
            "identity.terminal",
            "没有凭据终态",
            "台账不存在（没进过终态）；不声称守护进程此刻一定在跑 —— 那看 `service.` 那几项",
        ),
        Ok(Some(state)) => Check::fail(
            "identity.terminal",
            "凭据终态：守护进程已停发常规控制面请求",
            format!(
                "code={} source={} since={} 重试={}",
                state.code, state.source, state.detected_at, state.attempts
            ),
        )
        .hint(format!(
            "处置：{}。\
             注意：`diagnose` 自己的控制面探测**仍会通过**（那是本工具发的请求），不代表守护进程在跑。\
             守护进程会自己重试（进入终态后立刻试一次，之后每 {}s 一次），网关一恢复接受即自动清除终态，**不需要重装**。",
            terminal_auth_advice(&state.code).unwrap_or("看网关正文里的 code（尚无处置建议）"),
            crate::runtime::daemon::terminal_retry_interval().as_secs(),
        )),
        Err(err) => Check::warn(
            "identity.terminal",
            "凭据终态台账读不出来",
            format!("{}：{err}", path.display()),
        )
        .hint("读不动会被守护进程当成「没有终态」继续常规上报；想清干净可删掉该文件"),
    }
}

/// 已注册身份：网关下发的 `credential_id` 在不在（查库排障的关键线索）。
///
/// 凭据路径只剩客户端证书，所以这里**不再**判 bearer；证书的有效期由 [`certificate_check`] 负责。
fn credential_check(config: &AgentConfig) -> Check {
    match config
        .control_plane
        .credential_id
        .as_deref()
        .map(str::trim)
        .filter(|id| !id.is_empty())
    {
        Some(id) => Check::ok(
            "identity.credential",
            "已注册身份",
            format!("credential_id={id}"),
        ),
        None => Check::warn(
            "identity.credential",
            "本机没有已注册身份",
            "未注册，或 state 被清过".to_string(),
        )
        .hint("用一次性 token 重新注册：`wist-agentd service install --enrollment-token <token>`"),
    }
}

/// 客户端证书（mTLS）：有、有效、临期还是过期；并带上最近一次续签判定的结果。
fn certificate_check(state_dir: &Path) -> Check {
    let paths = client_identity::ClientIdentityPaths::under(state_dir);
    // 台账里的 detail 可能是**多行**错误链（`display_chain`）—— 先压成一行，
    // 否则原始换行会把这里的单行排版冲乱（还会冒出一个开头是 `；` 的裸短语）。
    let renewal = client_identity::read_renewal_ledger(&paths)
        .ok()
        .flatten()
        .map(|ledger| {
            format!(
                "最近一次续签：{}（{}）",
                ledger.outcome,
                one_line(&ledger.detail)
            )
        });
    // 有续签记录就接在正文后面（`；` 分隔）；没有就原样。
    let with_renewal = |detail: String| match &renewal {
        Some(renewal) => format!("{detail}；{renewal}"),
        None => detail,
    };

    match client_identity::client_certificate_status(&paths) {
        Ok(None) => {
            let detail = match &renewal {
                Some(renewal) => format!("没有客户端证书；{renewal}"),
                None => "网关未配 agent CA，或本机从未拿到过证书".to_string(),
            };
            Check::warn(
                "identity.certificate",
                "没有客户端证书（mTLS 不可用）",
                detail,
            )
            .hint("用一次性 token 重新注册，拿一张客户端证书")
        }
        Ok(Some(status)) => {
            let detail = format!("到期 {}", status.not_after);
            match status.validity {
                client_identity::CertificateValidity::Valid => Check::ok(
                    "identity.certificate",
                    "客户端证书有效",
                    with_renewal(detail),
                ),
                client_identity::CertificateValidity::RenewDue => Check::warn(
                    "identity.certificate",
                    "客户端证书该续签了",
                    with_renewal(format!("{detail}（在续签窗口内）")),
                )
                .hint("守护进程会在窗口内自动续签；长期没续上说明控制面不通"),
                client_identity::CertificateValidity::Expired => Check::fail(
                    "identity.certificate",
                    "客户端证书已过期",
                    with_renewal(detail),
                )
                .hint("过期证书进不来（无宽限）：带一次性 token 重装"),
            }
        }
        Err(err) => Check::warn(
            "identity.certificate",
            "客户端证书读不出来",
            err.to_string(),
        ),
    }
}

/// 常驻服务与二进制：服务定义在不在、agentd 在不在跑、升级三件套版本一致不一致。
fn service_checks(config_root: &Path, config: &AgentConfig) -> Vec<Check> {
    let mut checks = Vec::new();
    let Some(platform) = ServicePlatform::current() else {
        checks.push(Check::warn(
            "service.platform",
            "本平台没有托管服务支持",
            "只在 Linux(systemd) / macOS(launchd) 下检查服务定义",
        ));
        checks.extend(binary_checks());
        return checks;
    };

    let installed = ServiceLayout::resolve(platform)
        .ok()
        .filter(|layout| layout.definition_path.is_file());

    let state_dir = PathBuf::from(&config.paths.state_dir);
    match installed {
        Some(layout) => {
            let bin = service::default_bin().unwrap_or_default();
            let spec = ServiceSpec::new(bin, config_root.to_path_buf());
            match service::status(&layout, &spec) {
                Ok(status) => {
                    let detail = format!(
                        "{}（{}）；日志：{}",
                        layout.definition_path.display(),
                        if status.running == Some(true) {
                            "运行中"
                        } else {
                            "未在运行"
                        },
                        status.log_hint
                    );
                    if status.running == Some(true) {
                        checks.push(Check::ok(
                            "service.definition",
                            "常驻服务已安装并在跑",
                            detail,
                        ));
                    } else {
                        checks.push(
                            Check::fail("service.definition", "常驻服务已安装但没有在跑", detail)
                                .hint("按上面的日志路径看退出原因；必要时重装服务"),
                        );
                    }
                    if !status.bin_present {
                        checks.push(
                            Check::fail(
                                "service.binary",
                                "agentd 二进制不在",
                                status.bin.display().to_string(),
                            )
                            .hint("重装 agentd"),
                        );
                    } else if !status.exec_bin_present {
                        checks.push(
                            Check::warn(
                                "service.binary",
                                "wist-exec 不在",
                                status.exec_bin.display().to_string(),
                            )
                            .hint("执行类工作会失败；重装会补齐三件套"),
                        );
                    }
                }
                Err(err) => checks.push(Check::warn(
                    "service.definition",
                    "服务状态读不出来",
                    one_line(&err.display_chain()),
                )),
            }
        }
        None => {
            let running = crate::single_instance::is_held(&state_dir).unwrap_or(false);
            if running {
                checks.push(Check::ok(
                    "service.definition",
                    "没有托管服务定义，但有 agentd 在跑",
                    "开发态（手工启动）运行时属正常",
                ));
            } else {
                checks.push(
                    Check::warn(
                        "service.definition",
                        "没有托管服务定义，也没有在跑的 agentd",
                        "这台机器当前不会上报、也不会执行工作",
                    )
                    .hint("`wist-agentd service install --enrollment-token <token>`"),
                );
            }
        }
    }

    checks.extend(binary_checks());
    checks
}

/// 二进制齐全与版本一致：`wist-exec` **没有** `version` 子命令（只能看它在不在）；
/// `wist-upgrader` 能自报版本，混版会让升级失败（升级器只换自己同版本的那套）。
fn binary_checks() -> Vec<Check> {
    let mut checks = Vec::new();
    let our_version = env!("CARGO_PKG_VERSION");
    let Some(dir) = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(Path::to_path_buf))
    else {
        return checks;
    };

    let exec = dir.join(format!("wist-exec{}", std::env::consts::EXE_SUFFIX));
    if exec.is_file() {
        checks.push(Check::ok(
            "version.tools",
            "wist-exec 在 agentd 旁边",
            exec.display().to_string(),
        ));
    } else {
        checks.push(
            Check::warn(
                "version.tools",
                "wist-exec 不在 agentd 旁边",
                format!("{}（执行体）", exec.display()),
            )
            .hint("重装会补齐三件套；缺文件会让执行类工作失败"),
        );
    }

    let upgrader = dir.join(format!("wist-upgrader{}", std::env::consts::EXE_SUFFIX));
    if !upgrader.is_file() {
        checks.push(
            Check::warn(
                "version.tools",
                "wist-upgrader 不在 agentd 旁边",
                format!("{}（升级器）", upgrader.display()),
            )
            .hint("重装会补齐三件套；缺文件会让升级类工作失败"),
        );
        return checks;
    }
    match reported_version(&upgrader) {
        Some(version) if version.trim() == our_version => checks.push(Check::ok(
            "version.tools",
            "wist-upgrader 与 agentd 同版本",
            format!("wist-upgrader {version}"),
        )),
        Some(version) => checks.push(
            Check::warn(
                "version.tools",
                "wist-upgrader 与 agentd 版本不一致",
                format!("agentd {our_version} vs wist-upgrader {version}"),
            )
            .hint("升级会因混版失败：用同一个安装包重装三件套"),
        ),
        None => checks.push(Check::warn(
            "version.tools",
            "wist-upgrader 版本读不出来",
            upgrader.display().to_string(),
        )),
    }
    checks
}

/// 导出器工具：缺的**记在本地状态**里（由守护进程跑前预检写入），这里如实报出来。
///
/// 为什么读状态而不是自己 `stat`：需求是「缺件被记录」，而记录点就在采集路径上
/// （`process_exporters` 跑前预检）；diagnose 只做**呈现**，不另造一份判据。
/// 日志目录解析：**现场跑一次**（与守护进程同一个 `resolve`）。
///
/// 为什么要在诊断里现场跑：现场问的第一个问题就是「我明明配了 `-D`，为什么页面上没变」。
/// 只靠事后翻日志要等人登录主机；这里直接把「看到了几个实例、定位到几个」摆出来 ——
/// 而且它与守护进程走同一条解析路径，不存在「工具说找到了、进程没上报」。
fn log_source_check(config: &AgentConfig) -> Check {
    let policy =
        crate::control::source_search_policy::load(std::path::Path::new(&config.paths.state_dir));
    let sources = crate::discovery::log_source::resolve_live(&policy);
    let resolved = sources
        .iter()
        .filter(|source| !source.dir.is_empty())
        .count();
    let unresolved = sources.len() - resolved;
    let services: Vec<&str> = {
        let mut names: Vec<&str> = sources
            .iter()
            .map(|source| source.service.as_str())
            .collect();
        names.sort_unstable();
        names.dedup();
        names
    };
    let detail = format!(
        "resolved={resolved} unresolved={unresolved} services=[{}] search={}",
        services.join(", "),
        // 搜索范围不在本机配置里，而是知识库 ∩ 网关下发的交集（见设计 §5.4/§6.1.1）——
        // 现场排查“为什么没去搜”时，这两项就是答案。
        if policy.is_empty() {
            "off".to_string()
        } else {
            format!(
                "catalog_version={} {}",
                policy.catalog_version,
                policy.describe()
            )
        }
    );

    if resolved > 0 {
        return Check::ok(
            "discovery.log_sources",
            "已定位到日志目录",
            format!("{detail}；会随事实摘要一起上报给网关（含容器里的实例）"),
        );
    }
    if unresolved > 0 {
        let mut hint = "常见原因：① `logging_collector = off`（日志进 stderr/journald）；\
             ② 目录在容器里、但落在网关 `[collection] allowed_source_roots` 之外（named volume）；\
             ③ 是人工覆盖的活（管理面 API 指定目录）"
            .to_string();
        if policy.is_empty() {
            hint.push_str(
                "；④ L3 搜索是关的 —— 它由知识库 `[[units]] search_roots` ∩ 网关 \
                 `[collection] allowed_source_roots` 决定（本机无配置），两份都包含数据目录时才会去搜",
            );
        }
        return Check::warn(
            "discovery.log_sources",
            "看到了实例，但没找到日志目录",
            detail,
        )
        .hint(hint);
    }
    Check::ok(
        "discovery.log_sources",
        "没有可解析的实例",
        format!("{detail}；服务词表：postgresql / mysql / redis / mongodb"),
    )
}

/// Kafka 自探：本机到底有没有 broker、端点通没通。
///
/// 与守护进程走**同一条**解析路径（[`crate::discovery::kafka_source::resolve_live`]），
/// 所以不会出现「工具说发现了、进程没上报」。
fn kafka_discovery_check() -> Check {
    let clusters = crate::discovery::kafka_source::resolve_live();
    if clusters.is_empty() {
        return Check::ok(
            "discovery.kafka",
            "本机没有发现 Kafka broker",
            "只读进程证据：argv 里的 kafka.Kafka / kafka-server-start.sh",
        );
    }
    let reachable = clusters
        .iter()
        .flat_map(|cluster| &cluster.endpoints)
        .filter(|endpoint| endpoint.reachable)
        .count();
    let detail = format!(
        "clusters={} reachable_endpoints={} evidence=[{}]",
        clusters.len(),
        reachable,
        clusters
            .iter()
            .map(|cluster| cluster.evidence.as_str())
            .collect::<Vec<_>>()
            .join(",")
    );
    if reachable == 0 {
        return Check::warn(
            "discovery.kafka",
            "发现了 broker 进程，但没有一个端点可达",
            detail,
        )
        .hint(
            "常见原因：advertised.listeners 用的是集群内 DNS（宿主机解析不了）、\
             监听只绑在容器网络里、或 broker 只开了 TLS/SASL 而这里只做了 TCP 探测",
        );
    }
    Check::ok(
        "discovery.kafka",
        "已发现可达的 Kafka 端点",
        format!("{detail}；采集时直接用它，不需要本机配置"),
    )
}

/// 计划签发信任锚：强制验签下「一把锚都没有」= 所有 R2/R3 都会被拒。
///
/// 锚可以是配置里显式钉死的，也可以是网关登记后自动同步到
/// `<config-dir>/attestation/keys/` 的。两边都空时，没有任何计划能被验过 ——
/// 这种状态不报错很安静（只有计划到达时才会冒 `unknown_signing_key`），所以要在诊断里喊出来。
fn attestation_anchor_check(config: &AgentConfig, config_root: &Path) -> Check {
    if !config.control_plane.enabled {
        return Check::ok(
            "attestation.anchors",
            "standalone 模式：没有远程计划要验",
            "R2/R3 计划只来自控制面",
        );
    }
    let dir = crate::control::attestation_keys::keys_dir(config_root);
    match crate::exec::attestation::TrustedKeys::from_section_with_dir(
        &config.attestation,
        Some(&dir),
    ) {
        Ok(keys) if keys.is_empty() => Check::warn(
            "attestation.anchors",
            "没有任何信任锚：所有 R2/R3 计划都会被拒",
            format!(
                "`[attestation] trusted_keys` 为空，且 {} 下没有同步下来的钥匙；计划会以 unknown_signing_key 被拒",
                dir.display()
            ),
        )
        .hint(
            "在网关登记审批公钥（/api/v1/admin/approver-keys）后 agentd 会自动落盘；或在本机 `[attestation]` 显式钉死",
        ),
        Ok(keys) => {
            let ids: Vec<&str> = keys.key_ids().into_iter().collect();
            Check::ok(
                "attestation.anchors",
                format!("已加载 {} 把信任锚", ids.len()),
                ids.join(", "),
            )
        }
        Err(failure) => Check::warn(
            "attestation.anchors",
            "信任锚读不出来：所有 R2/R3 计划都会被拒",
            format!("{}: {}", failure.code, failure.detail),
        ),
    }
}

/// MySQL / TiDB 自探：本机（含 docker / pod）到底有没有实例、握手通没通，
/// 以及**凭据该放哪个文件** —— 最后这句是运维真正需要的。
///
/// 与守护进程走同一条解析路径（[`crate::discovery::mysql_source::resolve_live`]），
/// 所以不会出现「工具说发现了、进程没采」。
fn mysql_discovery_check() -> Check {
    let instances = crate::discovery::mysql_source::resolve_live();
    if instances.is_empty() {
        return Check::ok(
            "discovery.mysql",
            "本机没有发现 MySQL 实例",
            "只读进程证据 + 协议 10 握手；库跑在容器 / pod 里时，agentd 要能看见宿主进程（k8s 需 hostPID: true）",
        );
    }

    let detail = instances
        .iter()
        .map(|instance| {
            format!(
                "{} => {}:{}（证据 {}，凭据 {}）",
                instance.instance(),
                instance.host,
                instance.port,
                instance.evidence,
                crate::telemetry::metrics::mysql::password_file_for_key(&instance.credential_key)
            )
        })
        .collect::<Vec<_>>()
        .join("; ");
    Check::ok(
        "discovery.mysql",
        "已发现 MySQL 实例",
        format!("{detail}；采集还要采集面授权（MysqlInstance/auto）"),
    )
}

/// PostgreSQL 自探（与 MySQL 同一套口径）。
fn pg_discovery_check() -> Check {
    let instances = crate::discovery::pg_source::resolve_live();
    if instances.is_empty() {
        return Check::ok(
            "discovery.postgres",
            "本机没有发现 PostgreSQL 实例",
            "只读进程证据 + SSLRequest 握手；库跑在容器 / pod 里时，agentd 要能看见宿主进程（k8s 需 hostPID: true）",
        );
    }

    let detail = instances
        .iter()
        .map(|instance| {
            format!(
                "{} => {}:{}（证据 {}，凭据 {}）",
                instance.instance(),
                instance.host,
                instance.port,
                instance.evidence,
                crate::telemetry::metrics::postgres::password_file_for_key(
                    &instance.credential_key
                )
            )
        })
        .collect::<Vec<_>>()
        .join("; ");
    Check::ok(
        "discovery.postgres",
        "已发现 PostgreSQL 实例",
        format!("{detail}；采集还要采集面授权（PostgresInstance/auto）"),
    )
}

/// Doris FE 自探（只有 FE 能跑 `SHOW BACKENDS`）。
fn doris_discovery_check() -> Check {
    let fes = crate::discovery::doris_source::resolve_live();
    if fes.is_empty() {
        return Check::ok(
            "discovery.doris",
            "本机没有发现 Doris FE",
            "只有 BE 的机器采不了：`SHOW BACKENDS` 是 FE 的命令（这是已知边界，不是故障）",
        );
    }

    let detail = fes
        .iter()
        .map(|fe| {
            format!(
                "{} => {}:{}（凭据 {}）",
                fe.instance(),
                fe.host,
                fe.port,
                crate::telemetry::metrics::doris::password_file_for_key(&fe.credential_key)
            )
        })
        .collect::<Vec<_>>()
        .join("; ");
    Check::ok(
        "discovery.doris",
        "已发现 Doris FE",
        format!("{detail}；采集还要采集面授权（DorisCluster/auto）"),
    )
}

/// 主机流记录（` FLOW: ` 帧）的本机运行态（`state/flows/status.json`）。
///
/// 为什么在本地读：agentd → 网关的 v1 状态报文是 `deny_unknown_fields` 的，流记录的自观测
/// 新字段不能进那个报文；而「为什么没有流数据」正是现场的第一个问题 —— `diagnose` 是本机
/// 能回答它的地方（状态文件由 `daemon_flows` 每 30s 或失败面变化时写入）。
fn flows_check(config: &AgentConfig) -> Check {
    flows_check_at(&crate::state_store::flows::path_for(Path::new(
        &config.paths.state_dir,
    )))
}

/// 只看状态文件的那一半（便于单测）。
fn flows_check_at(path: &Path) -> Check {
    let status = match crate::state_store::flows::load(path) {
        Ok(Some(status)) => status,
        Ok(None) => {
            return Check::warn(
                "flows.status",
                "没有流记录运行态",
                format!("{} 不存在：agent 还没跑过流采集", path.display()),
            )
            .hint(
                "已经下发 `HostFlow` 授权却仍没有这个文件时，先确认 agentd 版本带 eBPF 采集器                 （`agentd diagnose` 的 binary 项）与本机是否拿到工作授权",
            );
        }
        Err(err) => {
            return Check::fail(
                "flows.status",
                "流记录运行态读不出来",
                format!("{}: {err}", path.display()),
            )
            .hint("文件损坏时删掉它：下一拍会自动重写");
        }
    };

    // 格式版本不匹配时**不解释**：字段语义可能已经变了（`load` 只做 JSON 解析、
    // 且结构体不吃未知键），继续按本版的字段名渲染只会给出一个看着正常、口径已经错的结论。
    // 这类“读到了但不可信”正是 `Status::Unknown` 的用途（红/黄都会让人以为查出了什么）。
    if status.schema_version != crate::state_store::flows::SCHEMA_VERSION {
        return Check::unknown(
            "flows.status",
            "流记录运行态版本不认识",
            format!(
                "{} 是 {}，本版只读 {}（升级/降级窗口里两边的字段语义可能不同）",
                path.display(),
                status.schema_version,
                crate::state_store::flows::SCHEMA_VERSION
            ),
        )
        .hint("现场可直接 `cat` 那个文件看原始字段；要正常判读请升到能读它的 agentd 版本");
    }

    let c = &status.counters;
    let detail = format!(
        "collecting={} planes={} path={} kernel={} ifaces={} collected={} sent={} pending={} pending_bytes={} pending_age={}s dropped_uplink={} (overflow={} expired={} unretryable={}) retried={} filtered={} late_dropped={} truncated={} kernel_dropped={} capped={} lost={} load_failures={} iface_changes={} clock_jumps={} uplink_failures={} updated={}",
        status.collecting,
        if status.planes.is_empty() {
            "-".to_string()
        } else {
            status.planes.join(",")
        },
        status.attach_path,
        status.kernel,
        if status.ifaces.is_empty() {
            "-".to_string()
        } else {
            status.ifaces.join(",")
        },
        c.records_flushed,
        c.windows_sent,
        c.records_pending,
        c.pending_bytes,
        c.pending_oldest_age_secs,
        c.uplink_dropped_records,
        c.overflow_dropped_records,
        c.expired_dropped_records,
        c.unretryable_dropped_records,
        c.uplink_retried_records,
        c.filtered,
        c.late_dropped,
        c.truncated_windows,
        c.kernel_dropped_packets,
        c.flush_capped,
        c.lost_records,
        c.load_failures,
        c.interface_changes,
        c.clock_jumps,
        c.uplink_failures,
        status.updated_at,
    );

    if let Some(error) = &status.last_error {
        return Check::fail("flows.status", "流记录没采成", format!("{error}（{detail}）"))
            .hint(
                "按原因处理：`qdisc:*` → 网卡上的 tc 冲突；`cap_*` → 权限；                 `bpf_load` → verifier 日志；`kernel` → 内核版本；`iface` → 没有可用对外网卡",
            );
    }
    if status.collecting {
        // 「在采」不是「有数据」：默认口径只留一端是公网的流量。如果本机这段时间只有
        // 内网东西向，就会 `sent=0` 且 `filtered>0` —— 那**不是**采集器坏了。
        // 不写这句的话，现场第一眼会把「一切都 OK、就是没数据」当成 bug（我们在别处
        // 反复强调「零记录 ≠ 故障」，但诊察项里得把理由当场给出来）。
        let ok = Check::ok("flows.status", "流记录在采", detail);
        if c.windows_sent == 0 && c.filtered > 0 {
            return ok.hint(format!(
                "`sent=0` 但 `filtered={}`：默认只采「一端是公网的流量」，本机这段时间只有内网东西向（不是采集器坏了）",
                c.filtered
            ));
        }
        if c.uplink_dropped_records > 0 {
            return ok.hint(format!(
                "自上次启动最终丢弃 {} 条 FLOW 记录（溢出 {} / 过期 {} / 无法重发 {}），另有 {} 条已靠重发救回；优先查网关/数据面接入是否抖动（`tcp write stalled` / `tcp uplink in backoff`）",
                c.uplink_dropped_records,
                c.overflow_dropped_records,
                c.expired_dropped_records,
                c.unretryable_dropped_records,
                c.uplink_retried_records
            ));
        }
        if c.records_pending > 0 {
            return ok.hint(format!(
                "待发队列还有 {} 条（{} 字节，最老 {}s）：出口在失败但数据还没丢；超过存活时间会进 `expired`",
                c.records_pending, c.pending_bytes, c.pending_oldest_age_secs
            ));
        }
        return ok;
    }
    Check::warn("flows.status", "流记录当前不在采", detail).hint(
        "没有 `HostFlow` 授权 / 输出不是 tcp（file 输出承载不了 FLOW 帧）/ 采集器在起不来的重试冷却",
    )
}

fn exporter_tool_checks(config: &AgentConfig) -> Vec<Check> {
    let state_dir = PathBuf::from(&config.paths.state_dir);
    let state = crate::telemetry::exporters::load_state(&state_dir);
    let mut checks = Vec::new();
    // 解析到了哪个路径：排障时最有用的那一行（usrmerge 的机器上 `/usr/bin` 与 `/bin` 都可能命中，
    // 值得知道实际用的是哪个；换发行版 / 容器镜像后这行会变）。
    if !state.resolved.is_empty() {
        let detail = state
            .resolved
            .iter()
            .map(|(id, path)| format!("{id} → {path}"))
            .collect::<Vec<_>>()
            .join("、");
        checks.push(Check::ok("exporter.resolved", "导出器二进制位置", detail));
    }
    if state.missing.is_empty() {
        return checks;
    }
    let detail = state
        .missing
        .iter()
        .map(|(id, path)| format!("{id}（{path}）"))
        .collect::<Vec<_>>()
        .join("、");
    checks.push(
        Check::warn("exporter.tools", "导出器工具缺失", detail).hint(
            "对应采集面今天采不到；装上工具后守护进程会自动恢复\
             （如 apt-get install smartmontools / auditd）。\
             如果工具其实装了，看它是不是在非标准目录（`exporter.resolved` 那行会显示实际找的位置）",
        ),
    );
    checks
}

/// 控制面连通：DNS → TCP → 应用层（TLS + 鉴权）。
///
/// 返回检查项与**这一趟拿到的上送授权**（拿不到就是 `None`），后者给上送组用 —— 一次探测、
/// 两处结论，避免「控制面通不通」与「为什么不上送」各探一次而结论打架。
async fn network_checks(config: &AgentConfig) -> (Vec<Check>, Option<AgentUplinkGrant>) {
    let mut checks = Vec::new();
    let Some(endpoint) = config.control_plane.endpoint.as_deref().map(str::trim) else {
        return (checks, None);
    };
    let Some(target) = split_endpoint(endpoint) else {
        return (checks, None);
    };

    let addrs = match resolve(&target.host, target.port).await {
        Ok(addrs) => {
            checks.push(Check::ok(
                "network.dns",
                "控制面域名可解析",
                format!(
                    "{}:{} → {}",
                    target.host,
                    target.port,
                    addrs
                        .iter()
                        .map(SocketAddr::to_string)
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            ));
            addrs
        }
        Err(err) => {
            checks.push(
                Check::fail(
                    "network.dns",
                    "控制面域名解析失败",
                    format!("{}:{}：{err}", target.host, target.port),
                )
                .hint("检查域名拼写、DNS 与 /etc/hosts（客户内网常见：域名没指向这台机器）"),
            );
            return (checks, None);
        }
    };

    match connect_tcp(&addrs).await {
        Ok(addr) => checks.push(Check::ok(
            "network.tcp",
            format!("TCP 可达 {}:{}", target.host, target.port),
            format!("已连上 {addr}"),
        )),
        Err(err) => {
            checks.push(
                Check::fail(
                    "network.tcp",
                    format!("TCP 连不上 {}:{}", target.host, target.port),
                    err,
                )
                .hint(
                    "先确认**端口**：endpoint 不写端口时按 443 连，而网关可能发布在别的端口（如 3000）；\
                     其次看网关进程/容器是否在跑、防火墙是否放行",
                ),
            );
            return (checks, None);
        }
    }

    // 域名不匹配是常见现场问题：证书链、端口都对，只是叶证书是给另一个域名签的。
    // 这一项单独报，避免它只以「transport error」的形式藏在实际请求的失败里。
    // 拿不到证书（握手失败）时不报：那属于 `network.control_plane` 的结论，
    // 在这里再报一条 WARN 会把「网关要求客户端证书」这类正常配置误报成问题。
    let tls_mode = effective_tls_mode(config.control_plane.tls_mode.as_deref(), endpoint);
    if matches!(tls_mode.as_str(), "https" | "verify")
        && let Some(check) = tls_certificate_check(&target, &addrs).await
    {
        checks.push(check);
    }

    // 应用层：复用守护进程那句「拉一次上送授权」——它自带证书校验/鉴权/超时的同一套判定。
    let fetch = fetch_uplink_grant(config).await;
    let (check, grant) = classify_control_plane_probe(fetch);
    checks.push(check);
    (checks, grant)
}

/// 把一次上送拉取的结果翻成检查项（纯函数，便于断言与复用）。
fn classify_control_plane_probe(fetch: UplinkFetch) -> (Check, Option<AgentUplinkGrant>) {
    match fetch {
        UplinkFetch::Granted(grant) => {
            let target = grant
                .target()
                .map(|(host, port)| format!("{host}:{port}"))
                .unwrap_or_else(|| "-".to_string());
            let check = Check::ok(
                "network.control_plane",
                "控制面可达且凭据被接受",
                format!(
                    "uplink grant: enabled={} target={target} granted_at={}",
                    grant.enabled, grant.granted_at
                ),
            );
            (check, Some(grant))
        }
        UplinkFetch::NotDispatched => (
            Check::warn(
                "network.control_plane",
                "控制面在应答，但没有上送授权下发",
                "未入网，或网关没有 `uplink:poll` 这个端点（旧网关回 404）",
            )
            .hint("确认网关版本 ≥ 0.1.7，并确认这台机器的凭据是这套网关签发的"),
            None,
        ),
        UplinkFetch::CredentialRejected(detail) => (
            Check::fail(
                "network.control_plane",
                "控制面拒绝了本机凭据（401/403）",
                detail,
            )
            .hint(credential_rejected_hint()),
            None,
        ),
        UplinkFetch::Failed(detail) => (
            Check::fail("network.control_plane", "控制面请求失败", detail)
                .hint("按上面的原因看：TLS 证书不受信 / 信任锚不对 / 超时 / 响应看不懂"),
            None,
        ),
    }
}

/// 「这个 code 该做什么」的全表提示。
///
/// 按 [`TERMINAL_AUTH_CODES`] 生成 —— 网关以后再加一个终态 code，它会**自动**出现在这里，
/// 不用再记得改提示词（2026-09-30 就是因为漏了 `credential_mismatch` 让操作者只能猜）。
fn credential_rejected_hint() -> String {
    let mut text = String::from("按正文里的 code 处理（这些 code 都是**终态**，重试不会自愈）：");
    for code in TERMINAL_AUTH_CODES {
        match terminal_auth_advice(code) {
            Some(advice) => text.push_str(&format!("\n  · `{code}`：{advice}")),
            // 新 code 还没写处置：宁可缺口看得见，也不让它静默漏掉。
            None => text.push_str(&format!("\n  · `{code}`：（尚无处置建议，看网关正文）")),
        }
    }
    text.push_str(
        "\n另：`certificate_required`（未带证书）、`missing_credential`（网关未开 mTLS）、\
         信任锚不对**不属于**终态 —— 凭据/配置到位后会自愈；\
         实在对不上时看 `identity.credential` 打出的 `credential_id`",
    );
    text
}

/// 上送（本地部分）：生效输出（复用守护进程那套合并规则）、spool 积压、本地工作视图。
///
/// 这三项都不需要网络 —— `--offline` 时也要报（否则本机能得出的结论被一并丢掉了）。
/// `grant = None` + `offline = true` 时，生效输出按本机配置算，但不声称“没有控制面授权”。
async fn uplink_local_checks(
    config: &AgentConfig,
    grant: Option<&AgentUplinkGrant>,
    offline: bool,
    snapshot_grant: Option<&wist_api::discovery_snapshot::DiscoverySnapshotGrant>,
) -> Vec<Check> {
    let mut checks = Vec::new();
    let effective = effective_output(config, grant);

    let detail = format!(
        "enabled={} kind={} addr={} port={}",
        effective.enabled, effective.kind, effective.tcp.addr, effective.tcp.port
    );
    match grant {
        None if offline => checks.push(
            Check::warn(
                "uplink.effective",
                "按本机配置走（--offline，未向控制面确认）",
                detail,
            )
            .hint("去掉 --offline 可确认控制面是否已授权上送"),
        ),
        None => checks.push(
            Check::warn("uplink.effective", "没有控制面授权，按本机配置走", detail).hint(
                "未入网或旧网关（没有 `uplink:poll`）——本机配置**不能**自己把上送打开；\
                 入网后由控制面按「派工 或 开关」下发授权",
            ),
        ),
        Some(grant) if !grant.enabled => {
            // 待命**只有一个形状**：`AgentUplinkGrant::standby` 恒不带目标，而 `target()` 在
            // `!enabled` 时也一律返回 `None`。所以这里**不能**靠「有没有 target」去猜原因 ——
            // 网关现算的是「（有生效工作 或 上送开关打开）且 有上送目标」，任一条不成立
            // 都下发同一个待命。旧文案只认 target，于是永远指向「网关侧没有上送地址」，
            // 哪怕地址配得好好的（`docs/design/agent-uplink-enablement.md` §4.3）。
            checks.push(
                Check::warn(
                    "uplink.effective",
                    "待命：控制面没启用上送",
                    format!(
                        "{detail}；网关的判据是「有生效工作 **或** 上送开关打开」且「有上送目标」，\
                         任一条不成立都是待命；上面那个 addr 是本机配置的，待命期**不生效**"
                    ),
                )
                .hint(
                    "到管理面查两处：①「Gateway 信息 → 数据面上送地址与开关」—— 目标在不在、\
                     开关开没开；② 这台的采集工作 —— 在「采集工作」页派一份常驻工作。\
                     补上任一条后下一个上报周期（≤30s）自动开始上送，不需要改配置或重装",
                ),
            );
        }
        Some(_) => checks.push(Check::ok(
            "uplink.effective",
            "控制面已启用上送",
            detail.clone(),
        )),
    }

    checks.push(snapshot_uplink_check(config, grant, snapshot_grant));
    checks.push(log_inputs_check(config, grant).await);
    checks.push(spool_check(config).await);
    checks.push(local_work_check(config).await);
    checks
}

/// 原文快照（DSNAP）上送：开关 + 实际周期 + 来源 + 生效输出。
///
/// 不探网络（`--offline` 也要报）：四项都是本机可得的结论。
///
/// 为什么专门有一项：0.9.11 现场「发布后一帧 DSNAP 都没回来」时，diagnose 报「20 项正常」——
/// 因为诊断里**根本没有发现/快照相关的项**，而根因只是配置里没有 `snapshot_uplink_enabled`
/// （旧配置没这个键，默认关），进程日志也一行都不提。
///
/// 现在多一个来源维度：周期可能由**控制面下发**（gateway-web 按机器设）。
/// 这种情况改本机 `agentd.toml` 是无效的，提示里必须说出来 —— 否则运维会反复改一份不生效的文件。
fn snapshot_uplink_check(
    config: &AgentConfig,
    grant: Option<&AgentUplinkGrant>,
    snapshot_grant: Option<&wist_api::discovery_snapshot::DiscoverySnapshotGrant>,
) -> Check {
    let policy = crate::control::discovery_snapshot::effective_policy(config, snapshot_grant);
    let output = effective_output(config, grant);
    let detail = format!(
        "enabled={} interval_seconds={} source={} output.enabled={} output.kind={}",
        policy.enabled, policy.interval_seconds, policy.source, output.enabled, output.kind
    );

    if !policy.enabled {
        return Check::warn(
            "discovery.snapshot_uplink",
            "原文快照上送已关闭",
            format!("{detail}；关掉后中心拿不到资产清单（进程 / 端口 / 容器明细），只剩事实摘要"),
        )
        .hint(if policy.source == "control_plane" {
            "这是**控制面下发**的设置：到管理面（gateway-web）的「原文快照上送」里改；\
             改本机 agentd.toml 不会生效"
        } else {
            "需要资产清单就在 [discovery] 里写 `snapshot_uplink_enabled = true`\
             （默认 3600s 一帧，约 100 KB/帧），改完重启守护进程"
        });
    }

    if output.enabled && output.kind == "tcp" {
        return Check::ok("discovery.snapshot_uplink", "原文快照上送已生效", detail);
    }
    Check::warn(
        "discovery.snapshot_uplink",
        "原文快照上送已开启，但输出不是已启用的 tcp",
        format!("{detail}；此状态下不发快照（开关开了也没用）"),
    )
    .hint(
        "输出由控制面 `uplink:poll` 授权决定：确认网关侧「数据面上送」开关与目标地址；\
         待命（enabled=false）或 kind=file 都不会发 DSNAP",
    )
}

/// 数据面目标可达性（需要网络）：只有「生效输出是 tcp 且给了目标」时才探。
async fn uplink_target_check(config: &AgentConfig, grant: Option<&AgentUplinkGrant>) -> Vec<Check> {
    let mut checks = Vec::new();
    let effective = effective_output(config, grant);
    if !(effective.enabled && effective.kind == "tcp" && !effective.tcp.addr.trim().is_empty()) {
        return checks;
    }
    match resolve(&effective.tcp.addr, effective.tcp.port).await {
        Ok(addrs) => match connect_tcp(&addrs).await {
            Ok(addr) => checks.push(Check::ok(
                "uplink.target",
                format!("数据面可达 {}:{}", effective.tcp.addr, effective.tcp.port),
                format!("已连上 {addr}"),
            )),
            Err(err) => checks.push(
                Check::fail(
                    "uplink.target",
                    format!("数据面连不上 {}:{}", effective.tcp.addr, effective.tcp.port),
                    err,
                )
                .hint("数据面（wparse）没跑、宿主没发布该端口、或防火墙挡了"),
            ),
        },
        Err(err) => checks.push(Check::fail(
            "uplink.target",
            "数据面地址解析失败",
            format!("{}:{}：{err}", effective.tcp.addr, effective.tcp.port),
        )),
    }
    checks
}

/// spool 积压：出口长期失败/跟不上时，本地会堆日志。
async fn spool_check(config: &AgentConfig) -> Check {
    let dir = PathBuf::from(&config.paths.state_dir)
        .join("spool")
        .join("logs");
    let mut entries = match tokio::fs::read_dir(&dir).await {
        Ok(entries) => entries,
        Err(_) => {
            return Check::ok(
                "uplink.spool",
                "本机没有 spool 积压目录",
                dir.display().to_string(),
            );
        }
    };
    let (mut files, mut bytes, mut corrupt) = (0u64, 0u64, 0u64);
    while let Ok(Some(entry)) = entries.next_entry().await {
        let name = entry.file_name().to_string_lossy().to_string();
        // 回放游标 / 压缩临时文件不是积压数据，别把它们的条数与字节算进“spool 积压”。
        if name.ends_with(".cursor") || name.ends_with(".compact") {
            continue;
        }
        if name.ends_with(".bad") {
            corrupt += 1;
        }
        if let Ok(meta) = entry.metadata().await {
            files += 1;
            // 已回放的前缀不算积压（只有数据文件有游标；`.bad` 等证据文件原样计入）。
            let consumed = if name.ends_with(".ndjson") {
                crate::telemetry::spool::consumed_prefix_bytes(&entry.path())
            } else {
                0
            };
            bytes += meta.len().saturating_sub(consumed);
        }
    }
    let detail = format!("{files} 个文件 / {} KiB", bytes / 1024);
    if corrupt > 0 {
        return Check::warn(
            "uplink.spool",
            format!("spool 里有 {corrupt} 个坏文件（{detail}）"),
            "坏行已被隔离到 *.bad，说明曾有写入失败",
        )
        .hint("看出口错误原因（数据面不可达/磁盘满）；坏文件可留证后删除");
    }
    if bytes > SPOOL_WARN_BYTES {
        return Check::warn(
            "uplink.spool",
            format!("spool 积压 {detail}"),
            "日志在本地排队说明上送没跟上（出口失败或目标不可达）",
        )
        .hint("先查 `uplink.target` 是否可达；积压会在恢复后自动回放");
    }
    Check::ok("uplink.spool", "没有明显 spool 积压", detail)
}

/// 采集输入能不能读 —— diagnose 里「平台上看不到数据」的第一现场。
///
/// 为什么需要它：配置对、工作也派了、进程也活着，但路径写错 / 权限不足 / 被采程序没启动，
/// 现象全是「没有数据」，而之前的 diagnose **完全不看输入** —— 现场只能猜。
///
/// 只读、不采：显式单文件真开一次（不读内容），glob / 目录只看**固定前缀目录**。
/// 匹配为空**不算失败**（运行时也不把“没匹配”当错误）；采集没运行（待命 / standalone）
/// 时说「待启用」，不制造假失败。
async fn log_inputs_check(config: &AgentConfig, grant: Option<&AgentUplinkGrant>) -> Check {
    let targets = log_input_targets(config).await;
    if !effective_output(config, grant).enabled {
        return Check::ok(
            "telemetry.inputs",
            "上送未启用，采集不运行",
            format!(
                "{} 条输入待启用（待命期不读源、不推进 checkpoint）",
                targets.len()
            ),
        );
    }
    if targets.is_empty() {
        return Check::ok(
            "telemetry.inputs",
            "没有文件采集输入",
            "只采指标 / 只有导出器时是正常的",
        );
    }
    let mut problems = Vec::new();
    let mut absent = Vec::new();
    for (label, target) in &targets {
        match check_log_target(target).await {
            Ok(()) => {}
            // 本机没有这个路径（发行版差异 / 未安装）：**不是故障** ——
            // 采集目录是跳发行版的（`/var/log/secure` 只在 RHEL 系），拿它当 FAIL 会把结论打黄。
            Err(LogTargetIssue::Absent(reason)) => {
                absent.push(format!("{label} {target}：{reason}"));
            }
            Err(LogTargetIssue::Problem(problem)) => {
                problems.push(format!("{label} {target}：{problem}"));
            }
        }
    }
    if !problems.is_empty() {
        let mut detail = problems.join("；");
        if !absent.is_empty() {
            detail.push_str(&format!(
                "；另有 {} 条本机不存在（不适用，不是故障）",
                absent.len()
            ));
        }
        return Check::fail(
            "telemetry.inputs",
            format!("{} 条采集输入有问题", problems.len()),
            detail,
        )
        .hint(
            "按上面的 path 依次查：① 权限（系统级 agentd 是 root，非 root 前台跑要加组）；\
             ② 被采程序是否在跑 / 是否已写出文件；`work-*` 的输入来自控制面派活 ——\
             要在管理面改单元的来源，改本机配置不会动它",
        );
    }
    let paths = targets
        .iter()
        .map(|(_, target)| target.as_str())
        .collect::<Vec<_>>()
        .join("，");
    if absent.is_empty() {
        return Check::ok(
            "telemetry.inputs",
            format!("{} 条采集输入可读", targets.len()),
            paths,
        );
    }
    Check::ok(
        "telemetry.inputs",
        format!(
            "{} 条采集输入可读，{} 条本机不存在（不适用，不是故障）",
            targets.len() - absent.len(),
            absent.len()
        ),
        format!(
            "{}\\n{}（采集目录是跳发行版的：这一条在别的系统上才有）",
            paths,
            absent.join("；")
        ),
    )
}

/// 日志目标的检查结果。
///
/// 分开两档是产品口径：**本机没有这个路径**（发行版差异 / 未安装）不是故障，
/// 只是“这条来源不适用于这台机”；形态错 / 读不了才是真问题。
enum LogTargetIssue {
    Absent(String),
    Problem(String),
}

/// 本机此刻该采的日志目标：**只来自已生效工作折算的采集任务**。
///
/// 本机 `[[telemetry.logs.file_inputs]]` 已废弃（不再采集），所以这里也不再并进去 ——
/// 否则 `diagnose` 会报一堆“根本没人读”的路径，把真问题淹掉。
async fn log_input_targets(config: &AgentConfig) -> Vec<(String, String)> {
    // 取 `tasks[]`（而不是从 `units[].sources` 再推一遍）：它就是 `log_inputs()` 的产物 ——
    // 已按“正在干活”过滤、已剔除不可执行的来源，与采集循环看的是同一份。
    let path = work::path_for(Path::new(&config.paths.state_dir));
    let Ok(Some(record)) = work::load_async(&path).await else {
        return Vec::new();
    };
    record
        .standing
        .iter()
        .filter(|standing| standing.status == "active")
        .flat_map(|standing| {
            standing
                .tasks
                .iter()
                .map(|task| (task.input_id.clone(), task.path.clone()))
        })
        .collect()
}

/// 单个目标能不能读（`Err` = 给人看的原因）。
async fn check_log_target(target: &str) -> Result<(), LogTargetIssue> {
    // 形态先过一道：`**` / `~` / 相对路径在运行时会被报成“不可执行”，这里提前说同一句话。
    let shape_ok = wist_contracts::work::is_executable_source("FileGlob", target);
    if !shape_ok {
        return Err(LogTargetIssue::Problem(
            "目标形态不支持（要绝对路径；`**` 与 `~` 都不支持）".to_string(),
        ));
    }
    if crate::telemetry::logs::files::glob_match::has_glob(target) {
        let base = glob_base_dir(target);
        return match tokio::fs::read_dir(&base).await {
            Ok(_) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Err(LogTargetIssue::Absent(
                format!("目录 {} 不存在", base.display()),
            )),
            Err(err) => Err(LogTargetIssue::Problem(format!(
                "目录 {} 读不了（{err}）",
                base.display()
            ))),
        };
    }

    let path = Path::new(target);
    match tokio::fs::metadata(path).await {
        Ok(meta) if meta.is_dir() => match tokio::fs::read_dir(path).await {
            Ok(_) => Ok(()),
            Err(err) => Err(LogTargetIssue::Problem(format!("目录读不了（{err}）"))),
        },
        // 只对普通文件真开一次：FIFO / 设备文件开读会阻塞，那不能由诊断来触发。
        Ok(meta) if meta.is_file() => tokio::fs::File::open(path)
            .await
            .map(|_| ())
            .map_err(|err| LogTargetIssue::Problem(format!("文件打不开（{err}）"))),
        Ok(_) => Err(LogTargetIssue::Problem(
            "不是普通文件（管道 / 设备？采集器按行读普通文件）".to_string(),
        )),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            Err(LogTargetIssue::Absent("不存在".to_string()))
        }
        Err(err) => Err(LogTargetIssue::Problem(format!("读不了（{err}）"))),
    }
}

/// glob 的**固定前缀目录**：第一个元字符之前的路径去掉文件名。
///
/// `/opt/suricata/logs/eve-*.json` → `/opt/suricata/logs`；
/// `/var/log/*/*.log` → `/var/log`；`/*.log` → `/`。
fn glob_base_dir(target: &str) -> PathBuf {
    crate::telemetry::logs::files::glob_match::glob_base_dir(target)
}

/// 本地工作视图（`state/work.json`）：手里有多少活、是不是还没派活。
async fn local_work_check(config: &AgentConfig) -> Check {
    let path = work::path_for(Path::new(&config.paths.state_dir));
    match work::load_async(&path).await {
        Ok(None) => Check::warn(
            "work.local",
            "还没有本地工作视图（没派过活）",
            path.display().to_string(),
        )
        .hint("采集由授权驱动：到管理面给这台机器派一份常驻工作"),
        Ok(Some(record)) => {
            let active = record
                .standing
                .iter()
                .filter(|item| item.status == "active")
                .count();
            let paused = record.standing.len() - active;
            let detail = format!(
                "常驻 {}（active {active} / paused {paused}）一次性 {} 指标周期 {:?}；recorded_at={}",
                record.standing.len(),
                record.one_shot.len(),
                record.metrics_interval_seconds,
                record.recorded_at
            );
            if record.standing.is_empty() && record.one_shot.is_empty() {
                Check::warn("work.local", "本地没有生效工作", detail)
                    .hint("到管理面派活；没有工作就不会采集，也不会上送")
            } else {
                Check::ok("work.local", "本地工作视图正常", detail)
            }
        }
        Err(err) => Check::warn("work.local", "本地工作视图读不出来", err.to_string()),
    }
}

/// 升级器失联时的排查提示（按这台机器**实际在用的服务管理器**选）。
///
/// 写死 systemd 的话：macOS 上指向不存在的 `journalctl`，CentOS 6 上指向不存在的
/// `systemctl`/瞬态 unit（upstart 下升级器是分离进程，根本没有 unit）。
fn upgrade_dead_hint(platform: Option<crate::service::ServicePlatform>) -> &'static str {
    use crate::service::ServicePlatform;
    match platform {
        // 这两者都没有 systemd 的瞬态 unit，升级器是分离进程，只能看落盘日志。
        Some(ServicePlatform::Upstart) | Some(ServicePlatform::Launchd) => {
            "看升级器日志：日志目录下的 `wist-upgrader.log` 与 `agentd.err`；\
             确认当前版本后到管理面重派升级"
        }
        _ => {
            "看升级器日志与那个瞬态 unit：`journalctl -u wist-agentd`、`journalctl -t wist-upgrader-<work_id>`\
             （systemd 240 以前没有 `append:`，升级器日志只在 journal）、日志目录下的 \
             `wist-upgrader.log`、`systemctl status wist-upgrader-<work_id>`；\
             确认当前版本后到管理面重派升级"
        }
    }
}

/// 升级（`state/upgrade.json` + `state/upgrade.heartbeat`）。
///
/// 为什么 diagnose 必须报这一项：升级器是**分离进程**，它死没死不在 agentd 的记忆里。agentd 判死后
/// 只把结论报给控制面、并解开互斥锁，**不重写升级记录**（那份记录是升级器写的）—— 于是会出现
/// 「控制面上次升级显示 failed（判定已死），而本机 diagnose 全绿」这种对不上的局面（2026-10-03 实撞）。
/// 这里用与守护进程**同一套**判据（[`heartbeat_is_fresh`] / [`UPGRADER_DEAD_AFTER`]）把记录读出来报。
///
/// 与守护进程的一处刻意不同：agentd 判死前还要确认「工作视图里有这件活」（它只对自己认领的工作
/// 负责）；诊断**不套**这道门槛 —— 一份停在 `running`、写入者已消失的记录，不管在不在视图里，
/// 都是这台机器上卡住的一件升级，正该报出来。
fn local_upgrade_check(config: &AgentConfig) -> Check {
    let state_dir = Path::new(&config.paths.state_dir);
    let path = state_dir.join(UPGRADE_RECORD_FILE);
    let record: UpgradeRecord = match wist_shared::fs::read_json(&path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Check::ok(
                "upgrade.local",
                "还没有升级记录（没升过级）",
                path.display().to_string(),
            );
        }
        Err(err) => {
            return Check::warn(
                "upgrade.local",
                "升级记录读不出来",
                format!("{}：{err}", path.display()),
            );
        }
        Ok(record) => record,
    };

    // 目标版本要等解包读到包内自报版本才确定；早于那一步的记录里它是空的。
    let target = if record.to_version.trim().is_empty() {
        "未定"
    } else {
        record.to_version.as_str()
    };
    let where_at = format!(
        "{} -> {target}（步骤 {}）",
        record.from_version, record.step
    );
    match record.status.as_str() {
        "succeeded" => Check::ok(
            "upgrade.local",
            "最近一次升级成功",
            format!("{where_at}；updated_at={}", record.updated_at),
        ),
        // 记录停在 `running` 就是升级器**还没写终态**；它还在不在，只能看心跳（与 agentd 同一判据）。
        "running" => {
            if heartbeat_is_fresh(state_dir, SystemTime::now()) {
                Check::ok(
                    "upgrade.local",
                    "有升级正在进行（升级器心跳正常）",
                    where_at,
                )
            } else {
                Check::fail(
                    "upgrade.local",
                    "升级器已失联（判定已死）",
                    format!(
                        "升级器 {}s 没有心跳（步骤 {}）；机器可能停在中间态",
                        UPGRADER_DEAD_AFTER.as_secs(),
                        record.step
                    ),
                )
                .hint(upgrade_dead_hint(crate::service::ServicePlatform::current()))
            }
        }
        "rolled_back" => Check::warn(
            "upgrade.local",
            "最近一次升级已回滚（机器已回到原版本）",
            join_detail(where_at, &record.detail),
        )
        .hint("升级没成、但机器是干净的；看升级器日志定因后再重派"),
        // 「被拒绝」（目标不比当前新 / 参数不对）与「升级失败」必须分开：前者机器一动没动，
        // 换台机器派同一件也一样被拒 —— 报成 FAIL 会让人去查一台根本没问题的机器。
        "failed" if crate::upgrade::refusal_reason(&record.detail).is_some() => Check::warn(
            "upgrade.local",
            "最近一次升级被拒绝（机器没动）",
            join_detail(where_at, &record.detail),
        )
        .hint(
            "这是派发侧与这台机器对不上（目标版本不比当前新、或参数不对），不是机器故障；\
             确认管理面的目标版本后重派。这条记录会被下一次升级覆盖，可以不管",
        ),
        "failed" => Check::fail(
            "upgrade.local",
            "最近一次升级失败",
            join_detail(where_at, &record.detail),
        )
        .hint("看升级器日志：`journalctl -u wist-agentd` 与日志目录下的 `wist-upgrader.log`"),
        other => Check::warn(
            "upgrade.local",
            "升级记录状态未知",
            format!("status={other}；{where_at}"),
        ),
    }
}

/// 正文后接一段可选说明（`；` 分隔）。
///
/// 说明先经 [`one_line`] 压成一行 —— 正文是单行排版（见 [`Report::render_text`]），原始换行会把版式
/// 冲乱；说明为空就不接，免得留一个孤零零的 `；`。
fn join_detail(base: String, detail: &str) -> String {
    let detail = one_line(detail);
    if detail.is_empty() {
        base
    } else {
        format!("{base}；{detail}")
    }
}

/// endpoint 拆成（主机，端口，端口是否显式写了）。
#[derive(Debug, Clone, PartialEq, Eq)]
struct EndpointTarget {
    host: String,
    port: u16,
    port_explicit: bool,
}

/// 解析 `scheme://host[:port][/path]`（host 可为 IPv4 / 域名 / 方括号 IPv6）。
///
/// 端口规则与守护进程一致：**显式端口优先；没写就按 scheme 的默认端口**（https → 443，
/// 其余 → 80）。没有 scheme 时按 http（与 `enrollment_http_client` 的推导一致）。
fn split_endpoint(endpoint: &str) -> Option<EndpointTarget> {
    let trimmed = endpoint.trim();
    let (scheme, rest) = match trimmed.split_once("://") {
        Some((scheme, rest)) => (scheme.to_ascii_lowercase(), rest),
        None => ("http".to_string(), trimmed),
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.is_empty() {
        return None;
    }
    let default_port: u16 = if scheme == "https" { 443 } else { 80 };

    let (host, port, port_explicit) = if let Some(bracketed) = authority.strip_prefix('[') {
        // IPv6 字面量：`[::1]` 或 `[::1]:3000`。
        let (host, after) = bracketed.split_once(']')?;
        match after.strip_prefix(':') {
            Some(port) => (host, port.parse().ok()?, true),
            None if after.is_empty() => (host, default_port, false),
            None => return None,
        }
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) => {
                // 非方括号形式里出现多个冒号 = 没加方括号的 IPv6（URL 不合法），拒绝。
                if host.contains(':') {
                    return None;
                }
                (host, port.parse().ok()?, true)
            }
            None => (authority, default_port, false),
        }
    };
    let host = host.trim();
    if host.is_empty() {
        return None;
    }
    Some(EndpointTarget {
        host: host.to_string(),
        port,
        port_explicit,
    })
}

/// `tls_mode` 的有效值：显式配置优先，否则按 endpoint 前缀推导（与守护进程同一口径）。
fn effective_tls_mode(configured: Option<&str>, endpoint: &str) -> String {
    match configured.map(str::trim).filter(|mode| !mode.is_empty()) {
        Some(mode) => mode.to_string(),
        None if endpoint.starts_with("https://") => "https".to_string(),
        None => "http".to_string(),
    }
}

async fn resolve(host: &str, port: u16) -> Result<Vec<SocketAddr>, String> {
    let (host, port) = (host.to_string(), port);
    tokio::task::spawn_blocking(move || {
        (host.as_str(), port)
            .to_socket_addrs()
            .map(|addrs| addrs.collect::<Vec<_>>())
            .map_err(|err| err.to_string())
    })
    .await
    .map_err(|err| err.to_string())?
    .and_then(|addrs| {
        if addrs.is_empty() {
            Err("没有解析到地址".to_string())
        } else {
            Ok(addrs)
        }
    })
}

async fn connect_tcp(addrs: &[SocketAddr]) -> Result<SocketAddr, String> {
    let mut last = String::from("没有可用地址");
    for addr in addrs {
        match tokio::time::timeout(PROBE_TIMEOUT, tokio::net::TcpStream::connect(addr)).await {
            Ok(Ok(_)) => return Ok(*addr),
            Ok(Err(err)) => last = err.to_string(),
            Err(_) => last = format!("连接 {addr} 超时（{}s）", PROBE_TIMEOUT.as_secs()),
        }
    }
    Err(last)
}

/// 控制面证书的域名自检：只读地开一次 TLS 握手，把对端叶证书的 SAN 与 endpoint 主机名对一遍。
///
/// 为什么单列一项：证书链是对的可信任锚也对，但叶证书是给**另一个域名**签的 —— 这时
/// 真实请求只会得到一句 `transport error`（rustls 的 `NotValidForName`），从日志里很难
/// 看出是「域名不对」。网关与 agent 共享同一份站点身份，重签叶证书时漏掉 endpoint 域名
/// 是常见现场问题（换域名、跑错部署路径、前面加了反代）。
///
/// 刻意不借助 reqwest：它拿不到对端证书。这里用一个「接受任意证书」的校验器，只为把证书
/// 读出来做域名判断；**信任链仍由 `network.control_plane` 那次真实请求负责**，本项不重复判。
///
/// 返回 `None` = 握手没完成、取不到证书（含服务端要求客户端证书的情形）：这时不额外报一项，
/// 避免把正常的 mTLS 配置误报成故障 —— 真正的结论由 `network.control_plane` 给出。
async fn tls_certificate_check(target: &EndpointTarget, addrs: &[SocketAddr]) -> Option<Check> {
    let der = fetch_presented_certificate(target, addrs).await.ok()?;
    Some(match presented_certificate(&der) {
        Ok(cert) => classify_presented_certificate(&target.host, &cert),
        Err(err) => Check::warn(
            "network.tls_cert",
            "控制面证书解析失败",
            format!("{}:{}：{err}", target.host, target.port),
        )
        .hint("服务端返回的不是可解析的 X.509 叶证书；检查网关的 TLS 配置"),
    })
}

/// 取对端叶证书 DER。逐个试解析出的地址，任何一个握手成功即可。
async fn fetch_presented_certificate(
    target: &EndpointTarget,
    addrs: &[SocketAddr],
) -> Result<CertificateDer<'static>, String> {
    let provider = CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()));
    let config = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|err| format!("TLS 配置失败：{err}"))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(CertificateCapture { provider }))
        .with_no_client_auth();
    let server_name = ServerName::try_from(target.host.clone())
        .map_err(|err| format!("endpoint 主机名不能用于 TLS：{err}"))?;
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));

    let mut last = String::from("没有可用地址");
    for addr in addrs {
        let stream =
            match tokio::time::timeout(PROBE_TIMEOUT, tokio::net::TcpStream::connect(addr)).await {
                Ok(Ok(stream)) => stream,
                Ok(Err(err)) => {
                    last = err.to_string();
                    continue;
                }
                Err(_) => {
                    last = format!("连接 {addr} 超时（{}s）", PROBE_TIMEOUT.as_secs());
                    continue;
                }
            };
        match tokio::time::timeout(
            PROBE_TIMEOUT,
            connector.connect(server_name.clone(), stream),
        )
        .await
        {
            Ok(Ok(stream)) => {
                let (_, conn) = stream.get_ref();
                return conn
                    .peer_certificates()
                    .and_then(|chain| chain.first())
                    .cloned()
                    .ok_or_else(|| "TLS 握手成功但服务端没有出示证书".to_string());
            }
            Ok(Err(err)) => last = err.to_string(),
            Err(_) => {
                last = format!("TLS 握手 {addr} 超时（{}s）", PROBE_TIMEOUT.as_secs());
            }
        }
    }
    Err(last)
}

/// 只为读取证书而存在的校验器：**不做任何信任判断**（那是真实请求的事）。
#[derive(Debug)]
struct CertificateCapture {
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for CertificateCapture {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// 从叶证书里取出域名判断要用的信息（只保留 DNS / IP 两类 SAN）。
#[derive(Debug, Clone, PartialEq, Eq)]
struct PresentedCertificate {
    subject: String,
    dns_names: Vec<String>,
    ip_addresses: Vec<String>,
}

fn presented_certificate(der: &CertificateDer<'_>) -> Result<PresentedCertificate, String> {
    let (_, certificate) = X509Certificate::from_der(der.as_ref())
        .map_err(|err| format!("不是可解析的 X.509 证书：{err}"))?;
    let mut dns_names = Vec::new();
    let mut ip_addresses = Vec::new();
    if let Ok(Some(extension)) = certificate.subject_alternative_name() {
        for name in &extension.value.general_names {
            match name {
                x509_parser::extensions::GeneralName::DNSName(name) => {
                    dns_names.push((*name).to_string());
                }
                x509_parser::extensions::GeneralName::IPAddress(bytes) => {
                    if let Some(ip) = ip_address_string(bytes) {
                        ip_addresses.push(ip);
                    }
                }
                _ => {}
            }
        }
    }
    Ok(PresentedCertificate {
        subject: certificate.subject().to_string(),
        dns_names,
        ip_addresses,
    })
}

fn ip_address_string(bytes: &[u8]) -> Option<String> {
    match bytes.len() {
        4 => Some(std::net::Ipv4Addr::from(<[u8; 4]>::try_from(bytes).ok()?).to_string()),
        16 => Some(std::net::Ipv6Addr::from(<[u8; 16]>::try_from(bytes).ok()?).to_string()),
        _ => None,
    }
}

/// endpoint 的主机名是否被证书覆盖；证书信息原样写进 detail，便于一眼看出「签给了谁」。
fn classify_presented_certificate(host: &str, certificate: &PresentedCertificate) -> Check {
    let san = if certificate.dns_names.is_empty() && certificate.ip_addresses.is_empty() {
        "（无 DNS/IP SAN）".to_string()
    } else {
        certificate
            .dns_names
            .iter()
            .map(|name| format!("DNS:{name}"))
            .chain(certificate.ip_addresses.iter().map(|ip| format!("IP:{ip}")))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let detail = format!("endpoint={host} subject={} SAN={san}", certificate.subject);
    if certificate_covers_host(host, certificate) {
        Check::ok(
            "network.tls_cert",
            format!("控制面证书包含 endpoint 主机名 {host}"),
            detail,
        )
    } else {
        Check::fail(
            "network.tls_cert",
            format!("控制面证书不包含 endpoint 主机名 {host}"),
            detail,
        )
        .hint(
            "网关叶证书是给别的主机名签的：dev 栈可用 `./dev/setup-domain.sh <域名>` 重签\
             （复用 CA，agent 不用重装）；发布栈把 `WEB_DOMAIN` 设成 endpoint 主机名后跑\
             `gops sys localize`。也可以把 endpoint 改成证书 SAN 里的主机名；\
             前面有反代时确认 SNI 透传的是 endpoint 主机名",
        )
    }
}

fn certificate_covers_host(host: &str, certificate: &PresentedCertificate) -> bool {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return false;
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return certificate
            .ip_addresses
            .iter()
            .any(|candidate| candidate.parse::<IpAddr>().ok() == Some(ip));
    }
    certificate
        .dns_names
        .iter()
        .any(|pattern| dns_name_matches(&host, pattern))
}

/// DNS SAN 匹配：大小写不敏感、忽略末尾点；`*.example.com` 只多吃一个最左标签。
fn dns_name_matches(host: &str, pattern: &str) -> bool {
    let pattern = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
    if pattern == host {
        return true;
    }
    let Some(suffix) = pattern.strip_prefix("*.") else {
        return false;
    };
    match host.split_once('.') {
        Some((label, rest)) => !label.is_empty() && rest == suffix,
        None => false,
    }
}

/// 目标目录能不能写：**不新建目录**（说好只读就得真只读）。
///
/// - 目录已存在 → 在其中建/删一个空探针文件，返回 `Ok(true)`；
/// - 目录不存在 → 回到最近的已存在祖先探写（能写祖先 ⇒ 守护进程启动时 `create_dir_all`
///   也能把它建出来），返回 `Ok(false)`；
/// - 路径存在但不是目录（或找不到可写的祖先）→ `Err`。
///
/// 唯一副作用是那个用完即删的探针文件；不改配置、不建目录。
fn probe_writable(dir: &Path) -> Result<bool, String> {
    let mut target = dir;
    let mut existed = true;
    loop {
        match std::fs::metadata(target) {
            Ok(meta) if meta.is_dir() => break,
            Ok(_) => return Err(format!("{} 不是目录", target.display())),
            Err(_) => {
                existed = false;
                match target.parent() {
                    Some(parent) if !parent.as_os_str().is_empty() => target = parent,
                    _ => return Err(format!("{} 不存在，且找不到可写的祖先目录", dir.display())),
                }
            }
        }
    }
    let probe = target.join(format!(".diagnose-write-probe-{}", std::process::id()));
    std::fs::write(&probe, b"probe").map_err(|err| format!("{}：{err}", target.display()))?;
    let _ = std::fs::remove_file(&probe);
    Ok(existed)
}

/// 取某个二进制的自报版本（`<bin> version` 的最后一段）。
fn reported_version(bin: &Path) -> Option<String> {
    let output = std::process::Command::new(bin)
        .arg("version")
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    stdout.split_whitespace().last().map(str::to_string)
}

/// 把可能多行的错误压成一行（诊断输出里一行一条最好读）。
fn one_line(value: &str) -> String {
    value
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join(" | ")
}

/// Windows 采集通道自检：**PowerShell 能不能真拿到输出**，以及三个依赖它的采集器状态。
///
/// 为什么要有这一组：PowerShell 采集失败时（无权限 / 被策略禁 / 管道拿不到输出），
/// 三个采集器都会"优雅降级"，页面上只剩空——**空与没有无法区分**。这条检查把
/// "通道坏没坏"变成一等结论，现场跑一次 `diagnose` 就有答案。
/// 单个事件日志通道的只读探针 → 稳定状态 token。
#[cfg(windows)]
fn windows_channel_probe(channel: &str) -> &'static str {
    use crate::telemetry::eventlog_windows::{channel_enabled, collect, collect_filtered};
    match channel_enabled(channel) {
        Ok(false) => return "channel_disabled",
        Err(err) => return err.tag(),
        Ok(true) => {}
    }
    // Security 用目标 EventID 过滤查询，避免空通道触发审计策略子进程或把
    // 普通「没有新登录」误报为 audit_policy_off；这里只验证当前进程可查询。
    let result = if channel.eq_ignore_ascii_case("Security") {
        let filter = wist_contracts::work::ExporterEventFilter {
            include_event_ids: vec![4624, 4625],
            exclude_event_ids: Vec::new(),
        };
        collect_filtered(channel, None, 1, Some(&filter))
    } else {
        collect(channel, None, 1)
    };
    match result {
        Ok(_) => "ok",
        Err(err) => err.tag(),
    }
}

#[cfg(windows)]
fn windows_eventlog_check() -> Check {
    let mut summary = Vec::new();
    let mut tags = Vec::new();
    let mut core_failed = false;
    for channel in ["System", "Application", "Security"] {
        let token = windows_channel_probe(channel);
        if channel != "Security" && token != "ok" {
            core_failed = true;
        }
        if token != "ok" {
            tags.push(token);
        }
        summary.push(format!("{channel}={token}"));
    }
    let detail = summary.join("；");
    let status = if core_failed {
        Status::Fail
    } else if tags.is_empty() {
        Status::Ok
    } else {
        Status::Warn
    };
    let mut hint_parts = Vec::new();
    if tags.contains(&"permission") {
        hint_parts
            .push("permission 表示当前进程权限不足：以管理员/SYSTEM 身份运行后复查 Security 通道");
    }
    if tags.contains(&"channel_disabled") {
        hint_parts.push("channel_disabled 表示通道被管理员关闭：在事件查看器/策略中启用对应通道");
    }
    if tags.contains(&"channel_missing") {
        hint_parts
            .push("channel_missing 表示通道不存在：确认 Windows Event Log 服务与角色/组件安装");
    }
    if tags.contains(&"run_failed") {
        hint_parts
            .push("run_failed 表示查询调用失败：查看系统事件日志与 Windows Event Log 服务状态");
    }
    let title = match status {
        Status::Ok => "Windows 事件日志通道可读",
        Status::Warn => "部分事件日志通道需要处理（权限/禁用/缺失）",
        Status::Fail => "核心事件日志通道不可读",
        Status::Unknown => "事件日志通道状态未知",
    };
    let check = Check::new("windows.eventlog", status, title, detail);
    if hint_parts.is_empty() {
        check
    } else {
        check.hint(hint_parts.join("\n"))
    }
}

#[cfg(windows)]
fn windows_audit_check() -> Check {
    match crate::telemetry::audit_policy_windows::snapshot() {
        Ok(baseline) => audit_check_from_baseline(baseline),
        Err(err) => audit_check_from_error(&err),
    }
}

#[cfg(windows)]
fn audit_check_from_error(err: &crate::telemetry::audit_policy_windows::AuditProbeError) -> Check {
    use crate::telemetry::audit_policy_windows::AuditProbeError;

    let detail = match err {
        AuditProbeError::PrivilegeNotHeld => {
            "auditpol 返回 1314 (ERROR_PRIVILEGE_NOT_HELD)：当前进程没有 SeSecurityPrivilege"
                .to_string()
        }
        AuditProbeError::Unavailable(detail) => detail.clone(),
    };
    Check::new(
        "windows.audit",
        Status::Unknown,
        "审计策略探测失败（不能当作未开启）",
        format!("{}: {detail}", err.as_str()),
    )
    .hint(
        "在提权/SYSTEM 终端运行 `auditpol /get /category:* /r`；若返回 1314，检查管理员 token 的 SeSecurityPrivilege 是否启用，或改用 SYSTEM 身份复核",
    )
}

#[cfg(windows)]
fn audit_check_from_baseline(
    baseline: crate::telemetry::audit_policy_windows::AuditBaseline,
) -> Check {
    use crate::telemetry::audit_policy_windows::AuditSetting;

    let fields = [
        ("logon", baseline.logon),
        ("process_creation", baseline.process_creation),
        ("account_management", baseline.account_management),
    ];
    let detail = fields
        .iter()
        .map(|(name, setting)| format!("{name}={}", setting.as_str()))
        .collect::<Vec<_>>()
        .join("；");
    let all_unknown = fields
        .iter()
        .all(|(_, setting)| *setting == AuditSetting::Unknown);
    let any_off = fields
        .iter()
        .any(|(_, setting)| matches!(setting, AuditSetting::None));
    let any_unknown = fields
        .iter()
        .any(|(_, setting)| *setting == AuditSetting::Unknown);
    if all_unknown {
        return Check::new(
            "windows.audit",
            Status::Unknown,
            "审计策略读不到（需管理员权限，不等于未开启）",
            detail,
        )
        .hint("以管理员/SYSTEM 身份运行 `auditpol /get /category:* /r`，或在提权会话中重新执行 diagnose");
    }
    if any_off {
        return Check::new(
            "windows.audit",
            Status::Warn,
            "审计策略未覆盖全部关键子类",
            detail,
        )
        .hint("none 表示该子类完全不记录：按安全基线启用登录/进程创建/账号管理的成功与失败审核");
    }
    if any_unknown {
        return Check::new(
            "windows.audit",
            Status::Unknown,
            "部分关键审计策略读不到（不能当作已开启）",
            detail,
        )
        .hint("以管理员/SYSTEM 身份重新执行 diagnose，确认未知子类的审计设置");
    }
    Check::new("windows.audit", Status::Ok, "关键审计策略已开启", detail)
}

#[cfg(windows)]
fn windows_service_check() -> Check {
    match crate::discovery::service_windows::list_services_without_sid() {
        Err(err) => Check::fail(
            "windows.service",
            "SCM 服务枚举失败",
            format!("无法枚举 Windows 服务：{err}"),
        )
        .hint("确认服务控制管理器可用，且当前账户有枚举服务权限"),
        Ok(services) => match services
            .iter()
            .find(|service| service.name == crate::service::windows::SERVICE_NAME)
        {
            None => Check::warn(
                "windows.service",
                "Wist Agent 未注册为 Windows 服务",
                "SCM 中没有 wist-agentd（可能正以交互模式运行，或尚未执行 service install）",
            )
            .hint("以管理员身份运行 `wist-agentd service install` 注册并启动服务"),
            Some(service) => {
                let detail = format!(
                    "name={} state={} start_type={} pid={} path={}",
                    service.name,
                    service.state,
                    service.start_type.unwrap_or("unreadable"),
                    service
                        .process_id
                        .map(|pid| pid.to_string())
                        .unwrap_or_else(|| "-".to_string()),
                    service.executable_path.as_deref().unwrap_or("unreadable")
                );
                if service.state == "running" && service.start_type == Some("auto") {
                    Check::ok("windows.service", "Wist Agent 服务运行中且自动启动", detail)
                } else {
                    Check::warn(
                        "windows.service",
                        "Wist Agent 服务已注册，但状态/启动类型需要关注",
                        detail,
                    )
                    .hint("执行 `wist-agentd service status`，必要时 `service install --force` 或启动服务")
                }
            }
        },
    }
}

/// 显示代理配置时只保留 scheme/host 或配置来源，不把凭据/查询串写进报告。
#[cfg(windows)]
fn sanitize_proxy_url(raw: &str) -> String {
    let raw = raw.trim();
    if raw.is_empty() {
        return "(empty)".to_string();
    }
    let raw = raw.split(['?', '#']).next().unwrap_or(raw);
    if let Some((scheme, rest)) = raw.split_once("://") {
        let rest = rest.trim_end_matches('/');
        let (authority, path) = match rest.split_once('/') {
            Some((authority, path)) => (authority, format!("/{path}")),
            None => (rest, String::new()),
        };
        let host = authority
            .rsplit_once('@')
            .map_or(authority, |(_, host)| host);
        let prefix = if authority.contains('@') {
            "<redacted>@"
        } else {
            ""
        };
        return format!("{scheme}://{prefix}{host}{path}");
    }
    if let Some((_, host)) = raw.rsplit_once('@') {
        return format!("<redacted>@{host}");
    }
    raw.to_string()
}

#[cfg(windows)]
fn sanitize_proxy_config(raw: &str) -> String {
    raw.split(';')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(|part| {
            if let Some((name, value)) = part.split_once('=')
                && !name.contains(':')
            {
                return format!("{name}={}", sanitize_proxy_url(value));
            }
            sanitize_proxy_url(part)
        })
        .collect::<Vec<_>>()
        .join("; ")
}

#[cfg(windows)]
fn read_hkcu_internet_setting_string(name: &str) -> Result<Option<String>, u32> {
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND};
    use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, RRF_RT_REG_SZ, RegGetValueW};
    let subkey: Vec<u16> = "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let value: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    let mut buffer = [0u16; 1024];
    let mut size = (buffer.len() * 2) as u32;
    // SAFETY: 输出缓冲区在栈上且大小以字节数准确传入。
    let status = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            subkey.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_SZ,
            std::ptr::null_mut(),
            buffer.as_mut_ptr().cast(),
            &mut size,
        )
    };
    if status != 0 {
        if status == ERROR_FILE_NOT_FOUND || status == ERROR_PATH_NOT_FOUND {
            return Ok(None);
        }
        return Err(status);
    }
    let len = (size as usize / 2).min(buffer.len());
    let end = buffer[..len]
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(len);
    let text = String::from_utf16_lossy(&buffer[..end]);
    Ok((!text.trim().is_empty()).then_some(text))
}

#[cfg(windows)]
fn read_hkcu_internet_setting_dword(name: &str) -> Result<Option<u32>, u32> {
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND};
    use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, RRF_RT_REG_DWORD, RegGetValueW};
    let subkey: Vec<u16> = "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let value: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    let mut data: u32 = 0;
    let mut size = std::mem::size_of::<u32>() as u32;
    // SAFETY: 输出指针指向本栈上的 u32，size 与之匹配。
    let status = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            subkey.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_DWORD,
            std::ptr::null_mut(),
            (&mut data as *mut u32).cast(),
            &mut size,
        )
    };
    if status == 0 {
        Ok(Some(data))
    } else if status == ERROR_FILE_NOT_FOUND || status == ERROR_PATH_NOT_FOUND {
        Ok(None)
    } else {
        Err(status)
    }
}

#[cfg(windows)]
fn windows_proxy_check() -> Check {
    let mut detail = Vec::new();
    let env_value = |upper: &str, lower: &str| {
        std::env::var(upper)
            .ok()
            .or_else(|| std::env::var(lower).ok())
            .filter(|value| !value.trim().is_empty())
    };
    let mut env_parts = Vec::new();
    for (label, upper, lower) in [
        ("HTTPS_PROXY", "HTTPS_PROXY", "https_proxy"),
        ("HTTP_PROXY", "HTTP_PROXY", "http_proxy"),
        ("ALL_PROXY", "ALL_PROXY", "all_proxy"),
    ] {
        if let Some(value) = env_value(upper, lower) {
            env_parts.push(format!("{label}={}", sanitize_proxy_url(&value)));
        }
    }
    if env_parts.is_empty() {
        detail.push("显式环境变量代理：未设置".to_string());
    } else {
        detail.push(format!("显式环境变量代理：{}", env_parts.join("；")));
    }

    let proxy_enable = read_hkcu_internet_setting_dword("ProxyEnable");
    let proxy_server = read_hkcu_internet_setting_string("ProxyServer");
    let mut wininet_unreadable = false;
    match (&proxy_enable, &proxy_server) {
        (Ok(enable), Ok(server)) => {
            let enabled = enable.unwrap_or(0) != 0;
            let server_note = match (enabled, server) {
                (true, Some(server)) => {
                    format!("；ProxyServer={}", sanitize_proxy_config(server))
                }
                (true, None) => "；ProxyServer 未配置".to_string(),
                (false, Some(server)) => format!(
                    "（已保存 ProxyServer={}，当前未启用）",
                    sanitize_proxy_config(server)
                ),
                (false, None) => String::new(),
            };
            detail.push(format!(
                "WinINET/HKCU：ProxyEnable={}{server_note}",
                u8::from(enabled)
            ));
        }
        (Err(code), _) => {
            wininet_unreadable = true;
            detail.push(format!(
                "WinINET/HKCU：ProxyEnable 读取失败（Win32 {code}），不能判定代理是否启用"
            ));
        }
        (_, Err(code)) => {
            wininet_unreadable = true;
            detail.push(format!(
                "WinINET/HKCU：ProxyServer 读取失败（Win32 {code}），不能判定已保存的代理"
            ));
        }
    }
    match read_hkcu_internet_setting_string("AutoConfigURL") {
        Ok(Some(_)) => {
            detail.push("WinINET/HKCU：PAC AutoConfigURL 已配置（值不输出）".to_string())
        }
        Ok(None) => detail.push("WinINET/HKCU：PAC AutoConfigURL 未配置".to_string()),
        Err(code) => {
            wininet_unreadable = true;
            detail.push(format!(
                "WinINET/HKCU：PAC AutoConfigURL 读取失败（Win32 {code}）"
            ));
        }
    }
    detail.push(
        "作用域：当前调用者进程环境变量与当前用户 HKCU（以 SYSTEM 运行服务时不是同一个 HKCU）；PAC 只报告已配置，是否被 HTTP 客户端实际采用取决于该客户端；WinHTTP 不继承 WinINET/HKCU；TLS 根证书使用 Windows 系统证书库或显式 tls_ca_file"
            .to_string(),
    );
    detail.push("出口连通性见 uplink 检查".to_string());
    if wininet_unreadable {
        Check::warn(
            "windows.proxy",
            "部分代理配置读不到（不能当作未启用）",
            detail.join("；"),
        )
        .hint("检查当前用户对 HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings 的读取权限")
    } else {
        Check::ok(
            "windows.proxy",
            "代理与 TLS 配置来源可读",
            detail.join("；"),
        )
    }
}

#[cfg(windows)]
fn windows_collector_checks() -> Vec<Check> {
    use crate::discovery::package_windows::{ScanStatus, collect as collect_packages};
    use crate::discovery::posture_windows::{PostureError, encryption_volumes};

    let mut checks = Vec::new();

    // 1) 通道本身：跑一条最小脚本，看能不能读到 stdout
    let probe = crate::discovery::win_cmd::run_with_timeout(
        "powershell",
        &[
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Write-Output wist-probe",
        ],
        std::time::Duration::from_secs(10),
    );
    checks.push(match probe {
        Ok(Some(text)) if text.contains("wist-probe") => Check::ok(
            "windows.powershell",
            "PowerShell 通道可用",
            "能启动 PowerShell 并读到输出（Appx / KB / BitLocker 依赖它）",
        ),
        Ok(Some(text)) => Check::fail(
            "windows.powershell",
            "PowerShell 有输出但不是期望内容",
            format!("拿到 {} 字节，但不含 wist-probe", text.len()),
        )
        .hint("检查是否有 PowerShell 执行策略/包装脚本改写了输出"),
        Ok(None) => Check::fail(
            "windows.powershell",
            "PowerShell 超时",
            "10s 内没有返回，已 kill（Appx / KB / BitLocker 会全部降级）",
        ),
        Err(err) => Check::fail(
            "windows.powershell",
            "PowerShell 启动失败",
            format!("{err}"),
        )
        .hint("确认 System32\\WindowsPowerShell\\v1.0\\powershell.exe 存在且未被策略禁用"),
    });

    // 2) 软件清单两个子源
    let scan = collect_packages();
    checks.push(sub_source_check(
        "windows.package.appx",
        "Appx / 商店应用清单",
        scan.appx.clone(),
        scan.entries
            .iter()
            .filter(|entry| entry.kind == "appx")
            .count(),
        "需要管理员（-AllUsers）；非管理员只能看到当前用户",
    ));
    checks.push(sub_source_check(
        "windows.package.hotfix",
        "KB 明细（证据，不作判定依据）",
        scan.hotfix.clone(),
        scan.entries
            .iter()
            .filter(|entry| entry.kind == "os_update")
            .count(),
        "判定\"是否已打某补丁\"请用 build+UBR（package.kind=os）",
    ));

    // 3) BitLocker
    checks.push(match encryption_volumes() {
        Ok(volumes) => Check::ok(
            "windows.bitlocker",
            "BitLocker 状态可读",
            format!("读到 {} 个卷", volumes.len()),
        ),
        Err(PostureError::Permission) => Check::warn(
            "windows.bitlocker",
            "BitLocker 需要提权",
            "当前进程不是 SYSTEM/管理员，读不到卷状态（**不代表没加密**）",
        )
        .hint("以服务身份（SYSTEM）运行后再验一次"),
        Err(PostureError::Unsupported) => Check::warn(
            "windows.bitlocker",
            "本机没有 BitLocker 组件",
            "家庭版或未安装该功能",
        ),
        Err(err) => Check::fail(
            "windows.bitlocker",
            "BitLocker 读取失败",
            format!("{}", err.token()),
        ),
    });

    // Sysmon = Windows 网络流的安全基线（决策见 docs/design/windows-flow-decision.md）
    checks.push(match crate::discovery::sysmon_windows::detect() {
        Ok(facts) if facts.baseline_met() => Check::ok(
            "windows.sysmon",
            "Sysmon 基线满足",
            format!(
                "服务 {} 运行中，驱动在，通道启用",
                facts.service.as_deref().unwrap_or("?")
            ),
        ),
        Ok(facts) if !facts.installed => Check::warn(
            "windows.sysmon",
            "Sysmon 未安装（安全基线未满足）",
            "网络流依赖 Sysmon 的 Event ID 3；没装这条线整个是空的",
        )
        .hint("安装 Sysmon64 并启用 Microsoft-Windows-Sysmon/Operational 通道"),
        Ok(facts) => Check::warn(
            "windows.sysmon",
            "Sysmon 已安装但基线未满足",
            format!(
                "state={:?} driver={} channel={}",
                facts.state,
                if facts.driver_present {
                    "present"
                } else {
                    "absent"
                },
                facts.channel
            ),
        )
        .hint("确认服务在运行、SysmonDrv 驱动在、事件日志通道启用"),
        Err(err) => Check::fail(
            "windows.sysmon",
            "Sysmon 状态读不到",
            format!("枚举服务失败：{err}"),
        ),
    });

    checks.push(windows_eventlog_check());
    checks.push(windows_audit_check());
    checks.push(windows_service_check());
    checks.push(windows_proxy_check());

    checks
}

/// 把子源状态翻译成检查结论：`Denied` 是 warn（预期内、要能看懂），超时/失败是 fail。
#[cfg(windows)]
fn sub_source_check(
    id: &'static str,
    title: &'static str,
    status: crate::discovery::package_windows::ScanStatus,
    count: usize,
    hint: &str,
) -> Check {
    use crate::discovery::package_windows::ScanStatus;
    match status {
        ScanStatus::Ok => Check::ok(id, title, format!("{count} 条")),
        ScanStatus::Denied => {
            Check::warn(id, title, "需要提权：读不到（**不代表没有**）").hint(hint)
        }
        ScanStatus::Timeout => Check::fail(id, title, "超时被 kill").hint(hint),
        ScanStatus::Failed(reason) => Check::fail(id, title, format!("失败：{reason}")).hint(hint),
    }
}

#[cfg(all(windows, test))]
mod windows_collector_tests {
    use super::*;

    /// 四项自检必须都在，且每项都要说清"发生了什么"——空 detail 等于没说。
    ///
    /// 注意：本测试**不**断言它们全绿。受限环境（子进程 WMI/CIM 被挡）下
    /// appx/hotfix/bitlocker 会是 warn 或 fail，这正是自检要暴露的东西。
    #[test]
    fn windows_collector_checks_are_present_and_explain_themselves() {
        let checks = windows_collector_checks();
        let ids: Vec<&str> = checks.iter().map(|check| check.id).collect();
        for expected in [
            "windows.powershell",
            "windows.package.appx",
            "windows.package.hotfix",
            "windows.bitlocker",
            "windows.eventlog",
            "windows.audit",
            "windows.service",
            "windows.proxy",
        ] {
            assert!(
                ids.iter().any(|id| *id == expected),
                "缺自检项 {expected}：{ids:?}"
            );
        }
        for check in &checks {
            assert!(!check.detail.trim().is_empty(), "{} 没有说明细节", check.id);
        }
        // PowerShell 通道检查无论成败都必须提到 PowerShell（现场好定位）
        let ps = checks
            .iter()
            .find(|check| check.id == "windows.powershell")
            .expect("powershell check");
        assert!(
            ps.title.contains("PowerShell") || ps.detail.contains("PowerShell"),
            "{} / {}",
            ps.title,
            ps.detail
        );
    }

    #[test]
    fn proxy_diagnostics_redact_credentials_and_query_strings() {
        let sanitized = sanitize_proxy_url("http://user:secret@proxy.example:8080/path?token=abc");
        assert!(!sanitized.contains("secret"), "{sanitized}");
        assert!(!sanitized.contains("token"), "{sanitized}");
        assert!(!sanitized.contains("user"), "{sanitized}");
        assert!(sanitized.contains("proxy.example:8080"), "{sanitized}");

        let config =
            sanitize_proxy_config("http=user:secret@proxy:8080;https=user:secret@proxy:8443");
        assert!(!config.contains("secret"), "{config}");
        assert!(config.contains("http=<redacted>@proxy:8080"), "{config}");
        assert!(config.contains("https="), "{config}");
    }

    #[test]
    fn windows_audit_and_proxy_checks_have_explanatory_detail() {
        let audit = windows_audit_check();
        assert_eq!(audit.id, "windows.audit");
        assert!(!audit.detail.trim().is_empty());
        let proxy = windows_proxy_check();
        assert_eq!(proxy.id, "windows.proxy");
        assert!(!proxy.detail.trim().is_empty());
        assert!(proxy.detail.contains("TLS"), "{}", proxy.detail);
    }

    #[test]
    fn audit_check_does_not_call_partial_unknown_policies_enabled() {
        use crate::telemetry::audit_policy_windows::{AuditBaseline, AuditSetting};
        let partial = audit_check_from_baseline(AuditBaseline {
            logon: AuditSetting::SuccessAndFailure,
            process_creation: AuditSetting::Unknown,
            account_management: AuditSetting::SuccessAndFailure,
        });
        assert_eq!(partial.status, Status::Unknown, "{}", partial.detail);
        assert!(partial.title.contains("读不到"), "{}", partial.title);

        let all_known = audit_check_from_baseline(AuditBaseline {
            logon: AuditSetting::SuccessAndFailure,
            process_creation: AuditSetting::Success,
            account_management: AuditSetting::SuccessAndFailure,
        });
        assert_eq!(all_known.status, Status::Ok, "{}", all_known.detail);

        let disabled = audit_check_from_baseline(AuditBaseline {
            logon: AuditSetting::SuccessAndFailure,
            process_creation: AuditSetting::None,
            account_management: AuditSetting::Unknown,
        });
        assert_eq!(disabled.status, Status::Warn, "{}", disabled.detail);
    }

    #[test]
    fn audit_probe_failures_keep_their_reason_and_are_never_reported_as_enabled() {
        use crate::telemetry::audit_policy_windows::AuditProbeError;

        let denied = audit_check_from_error(&AuditProbeError::PrivilegeNotHeld);
        assert_eq!(denied.status, Status::Unknown);
        assert!(denied.detail.contains("1314"), "{}", denied.detail);
        assert!(
            denied.detail.contains("privilege_not_held"),
            "{}",
            denied.detail
        );
        assert!(!denied.title.contains("已开启"), "{}", denied.title);

        let unavailable = audit_check_from_error(&AuditProbeError::Unavailable(
            "auditpol 退出码 Some(2)：access denied".to_string(),
        ));
        assert_eq!(unavailable.status, Status::Unknown);
        assert!(
            unavailable.detail.contains("access denied"),
            "{}",
            unavailable.detail
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(id: &'static str, status: Status) -> Check {
        Check {
            id,
            status,
            title: id.to_string(),
            detail: String::new(),
            hint: None,
        }
    }

    /// 防漂：`TERMINAL_AUTH_CODES` 里每个 code 都得有处置与提示 —— 网关再加一个终态 code，
    /// 这里会直接失败，逼着人把它写进同一张表（而不是让操作者拿到一句没头猪的 401）。
    #[test]
    fn every_terminal_auth_code_is_explained_in_the_hint() {
        let hint = credential_rejected_hint();
        for code in TERMINAL_AUTH_CODES {
            assert!(
                terminal_auth_advice(code).is_some(),
                "{code} 是终态 code，但没写处置建议"
            );
            assert!(
                hint.contains(code),
                "提示词里没列出终态 code {code}：\n{hint}"
            );
        }
        // 非终态的 code 不该被当成终态去吓人。
        assert!(hint.contains("certificate_required"), "{hint}");
    }

    #[test]
    fn endpoint_without_a_port_uses_the_scheme_default() {
        // 这是本工具最常命中的一条：不写端口时实际连的是 443，而网关可能发布在别的端口。
        let target = split_endpoint("https://gw.example.com").expect("parsed");
        assert_eq!(target.host, "gw.example.com");
        assert_eq!(target.port, 443);
        assert!(!target.port_explicit);

        let explicit = split_endpoint("https://gw.example.com:3000/api").expect("parsed");
        assert_eq!(explicit.port, 3000);
        assert!(explicit.port_explicit);

        let plain = split_endpoint("http://10.0.0.1").expect("parsed");
        assert_eq!(plain.port, 80);

        // 没有 scheme 时按 http（与守护进程的推导一致）。
        let bare = split_endpoint("gw.example.com:8080").expect("parsed");
        assert_eq!((bare.host.as_str(), bare.port), ("gw.example.com", 8080));

        for bad in [
            "",
            "https://",
            "https://[::1",
            "https://::1",
            "https://[::1]x",
        ] {
            assert!(split_endpoint(bad).is_none(), "should reject {bad}");
        }
    }

    #[test]
    fn endpoint_parses_ipv6_literals() {
        let bare = split_endpoint("https://[::1]").expect("parsed");
        assert_eq!((bare.host.as_str(), bare.port), ("::1", 443));
        assert!(!bare.port_explicit);

        let explicit = split_endpoint("https://[2001:db8::1]:8443/api").expect("parsed");
        assert_eq!(
            (explicit.host.as_str(), explicit.port),
            ("2001:db8::1", 8443)
        );
        assert!(explicit.port_explicit);
    }

    #[test]
    fn tls_mode_falls_back_to_the_endpoint_scheme() {
        assert_eq!(effective_tls_mode(None, "https://gw"), "https");
        assert_eq!(effective_tls_mode(None, "http://gw"), "http");
        assert_eq!(effective_tls_mode(Some("none"), "https://gw"), "none");
        assert_eq!(effective_tls_mode(Some("  "), "https://gw"), "https");
    }

    #[test]
    fn certificate_host_matching_handles_dns_wildcards_and_ips() {
        let certificate = PresentedCertificate {
            subject: "CN=gw.example.com".into(),
            dns_names: vec![
                "gw.example.com".into(),
                "*.dev.example.com".into(),
                "MiXeD.Example.COM".into(),
            ],
            ip_addresses: vec!["127.0.0.1".into(), "::1".into()],
        };

        assert!(certificate_covers_host("gw.example.com", &certificate));
        assert!(certificate_covers_host("GW.EXAMPLE.COM.", &certificate));
        assert!(certificate_covers_host("mixed.example.com", &certificate));
        // 通配符只吃一个最左标签。
        assert!(certificate_covers_host("a.dev.example.com", &certificate));
        assert!(!certificate_covers_host(
            "a.b.dev.example.com",
            &certificate
        ));
        assert!(!certificate_covers_host("dev.example.com", &certificate));
        assert!(certificate_covers_host("127.0.0.1", &certificate));
        assert!(!certificate_covers_host("127.0.0.2", &certificate));
        assert!(certificate_covers_host("::1", &certificate));
        assert!(!certificate_covers_host(
            "c-dev01.test.gw.jingang.cloud",
            &certificate
        ));
        assert!(dns_name_matches("a.dev.example.com", "*.DEV.example.com."));
    }

    #[test]
    fn ip_address_string_ignores_non_ip_san_lengths() {
        assert_eq!(
            ip_address_string(&[127, 0, 0, 1]),
            Some("127.0.0.1".to_string())
        );
        assert_eq!(ip_address_string(&[0; 5]), None);
    }

    #[test]
    fn presented_certificate_reads_dns_and_ip_sans_from_der() {
        let certified = rcgen::generate_simple_self_signed(vec![
            "c-dev01.test.gw.jingang.cloud".to_string(),
            "127.0.0.1".to_string(),
        ])
        .expect("self-signed certificate");
        let certificate = presented_certificate(certified.cert.der()).expect("parse certificate");

        assert!(
            certificate
                .dns_names
                .iter()
                .any(|name| name == "c-dev01.test.gw.jingang.cloud")
        );
        assert!(certificate.ip_addresses.iter().any(|ip| ip == "127.0.0.1"));
        assert!(certificate_covers_host(
            "c-dev01.test.gw.jingang.cloud",
            &certificate
        ));
    }

    #[test]
    fn presented_certificate_reads_ipv6_sans() {
        let certified = rcgen::generate_simple_self_signed(vec!["::1".to_string()])
            .expect("self-signed certificate");
        let certificate = presented_certificate(certified.cert.der()).expect("parse certificate");

        assert!(certificate.ip_addresses.iter().any(|ip| ip == "::1"));
        assert!(certificate_covers_host("::1", &certificate));
        assert!(!certificate_covers_host("127.0.0.1", &certificate));
    }

    #[test]
    fn presented_certificate_rejects_non_x509_bytes() {
        let der = CertificateDer::from(vec![0x30, 0x00]);
        assert!(presented_certificate(&der).is_err());
    }

    #[test]
    fn classifier_fails_a_certificate_without_dns_or_ip_san() {
        let certificate = PresentedCertificate {
            subject: "CN=gw.example.com".into(),
            dns_names: Vec::new(),
            ip_addresses: Vec::new(),
        };
        let check = classify_presented_certificate("gw.example.com", &certificate);
        assert_eq!(check.status, Status::Fail);
        assert!(
            check.detail.contains("无 DNS/IP SAN"),
            "no SAN must be visible in the detail: {}",
            check.detail
        );
    }

    /// 起一个只接受一次握手的本地 TLS 服务（证书由 rcgen 现造），用于端到端验证探针。
    async fn spawn_test_tls_server(
        subject_alt_names: Vec<String>,
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        use rustls::pki_types::PrivateKeyDer;

        if CryptoProvider::get_default().is_none() {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        }
        let certified =
            rcgen::generate_simple_self_signed(subject_alt_names).expect("self-signed certificate");
        let key = PrivateKeyDer::Pkcs8(certified.key_pair.serialize_der().into());
        let config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![certified.cert.der().clone()], key)
            .expect("server TLS config");
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind test listener");
        let addr = listener.local_addr().expect("listener addr");
        let handle = tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await {
                let _ = acceptor.accept(stream).await;
            }
        });
        (addr, handle)
    }

    #[tokio::test]
    async fn tls_certificate_check_accepts_a_matching_server_certificate() {
        let (addr, server) = spawn_test_tls_server(vec!["localhost".to_string()]).await;
        let target = EndpointTarget {
            host: "localhost".to_string(),
            port: addr.port(),
            port_explicit: true,
        };

        let check = tls_certificate_check(&target, &[addr])
            .await
            .expect("the probe must read the presented certificate");
        assert_eq!(check.status, Status::Ok);
        assert!(check.detail.contains("localhost"), "{}", check.detail);
        assert!(check.hint.is_none());
        let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
    }

    #[tokio::test]
    async fn tls_certificate_check_matches_an_ip_san_and_skips_dead_addresses() {
        let (addr, server) = spawn_test_tls_server(vec!["127.0.0.1".to_string()]).await;
        let dead = {
            let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
                .await
                .expect("bind dead address");
            let dead = listener.local_addr().expect("dead addr");
            drop(listener);
            dead
        };
        let target = EndpointTarget {
            host: "127.0.0.1".to_string(),
            port: addr.port(),
            port_explicit: true,
        };

        // 第一个地址已关闭：探针必须继续试下一个，而不是直接放弃。
        let check = tls_certificate_check(&target, &[dead, addr])
            .await
            .expect("the probe must fall through to the live address");
        assert_eq!(check.status, Status::Ok);
        assert!(check.detail.contains("IP:127.0.0.1"), "{}", check.detail);
        let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
    }

    #[tokio::test]
    async fn tls_certificate_check_fails_a_mismatching_server_certificate() {
        let (addr, server) = spawn_test_tls_server(vec!["wrong.example.com".to_string()]).await;
        let target = EndpointTarget {
            host: "localhost".to_string(),
            port: addr.port(),
            port_explicit: true,
        };

        let check = tls_certificate_check(&target, &[addr])
            .await
            .expect("the probe must read the presented certificate");
        assert_eq!(check.status, Status::Fail);
        assert_eq!(check.id, "network.tls_cert");
        assert!(
            check.detail.contains("wrong.example.com"),
            "{}",
            check.detail
        );
        assert!(
            check
                .hint
                .as_deref()
                .is_some_and(|hint| hint.contains("setup-domain.sh")),
            "mismatch must point at the repair path"
        );
        let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
    }

    #[tokio::test]
    async fn tls_certificate_check_stays_silent_when_no_certificate_can_be_read() {
        // 拿一个刚释放的回环端口：连接会立刻被拒 —— 探针不应再单独报一项 WARN，
        // 否则「网关要求客户端证书」之类正常配置会被误报。
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        drop(listener);
        let target = EndpointTarget {
            host: "localhost".to_string(),
            port: addr.port(),
            port_explicit: true,
        };

        assert!(
            tls_certificate_check(&target, &[addr]).await.is_none(),
            "an unreachable TLS peer must not add a check of its own"
        );
    }

    #[test]
    fn tls_certificate_mismatch_is_a_fail_with_actionable_hint() {
        let certificate = PresentedCertificate {
            subject: "CN=gw.example.com".into(),
            dns_names: vec!["gw.example.com".into(), "localhost".into()],
            ip_addresses: vec!["127.0.0.1".into()],
        };

        let check = classify_presented_certificate("c-dev01.test.gw.jingang.cloud", &certificate);
        assert_eq!(check.status, Status::Fail);
        assert_eq!(check.id, "network.tls_cert");
        assert!(check.detail.contains("gw.example.com"), "{}", check.detail);
        assert!(
            check.detail.contains("c-dev01.test.gw.jingang.cloud"),
            "{}",
            check.detail
        );
        let hint = check
            .hint
            .as_deref()
            .expect("mismatch must tell what to do");
        assert!(hint.contains("setup-domain.sh"), "{hint}");

        let ok = classify_presented_certificate("gw.example.com", &certificate);
        assert_eq!(ok.status, Status::Ok);
        assert!(ok.hint.is_none());
    }

    #[test]
    fn verdict_and_exit_code_follow_failures() {
        let clean = Report {
            checks: vec![check("a", Status::Ok), check("b", Status::Warn)],
        };
        assert_eq!(clean.exit_code(), 0);
        assert!(clean.verdict().contains("1 项警告"));

        let broken = Report {
            checks: vec![check("a", Status::Ok), check("first-fail", Status::Fail)],
        };
        assert_eq!(broken.exit_code(), 1);
        assert!(broken.verdict().contains("首要问题：first-fail"));
    }

    #[test]
    fn json_report_carries_ids_statuses_and_summary() {
        let report = Report {
            checks: vec![
                Check::fail("network.tcp", "连不上", "connection refused").hint("看端口"),
                Check::ok("config.file", "可读", "/etc/wist-agentd/agentd.toml"),
            ],
        };
        let parsed: serde_json::Value =
            serde_json::from_str(&report.render_json()).expect("valid json");
        assert_eq!(parsed["command"], "diagnose");
        assert_eq!(parsed["summary"]["fail"], 1);
        assert_eq!(parsed["summary"]["ok"], 1);
        assert_eq!(parsed["checks"][0]["id"], "network.tcp");
        assert_eq!(parsed["checks"][0]["status"], "fail");
        assert_eq!(parsed["checks"][0]["hint"], "看端口");
    }

    #[test]
    fn probe_results_are_classified_per_layer() {
        let granted: AgentUplinkGrant = serde_json::from_value(serde_json::json!({
            "enabled": true,
            "host": "10.0.0.9",
            "port": 9000,
            "granted_at": "2026-09-29T00:00:00Z",
        }))
        .expect("grant");
        let (check, grant) = classify_control_plane_probe(UplinkFetch::Granted(granted));
        assert_eq!(check.status, Status::Ok);
        assert!(check.detail.contains("10.0.0.9:9000"));
        assert!(grant.is_some());

        let (rejected, grant) =
            classify_control_plane_probe(UplinkFetch::CredentialRejected("http 401".to_string()));
        assert_eq!(rejected.status, Status::Fail);
        assert!(grant.is_none());

        let (old_gateway, _) = classify_control_plane_probe(UplinkFetch::NotDispatched);
        assert_eq!(old_gateway.status, Status::Warn);

        let (failed, _) =
            classify_control_plane_probe(UplinkFetch::Failed("transport: refused".to_string()));
        assert_eq!(failed.status, Status::Fail);
        assert!(failed.detail.contains("refused"));
    }

    #[test]
    fn flows_status_reports_missing_collecting_and_failed() {
        let dir = std::env::temp_dir().join(format!(
            "wist-doctor-flows-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let path = crate::state_store::flows::path_for(&dir);

        // 1) 从未跑过：是警告（不是失败），且 hint 指向「版本 / 授权」。
        let missing = flows_check_at(&path);
        assert_eq!(missing.status, Status::Warn);
        assert!(missing.hint.expect("hint").contains("HostFlow"));

        // 2) 在采：OK，计数器进 detail。
        let mut status = crate::state_store::flows::FlowStatus {
            schema_version: crate::state_store::flows::SCHEMA_VERSION.to_string(),
            updated_at: "2026-11-27T00:00:00Z".to_string(),
            collecting: true,
            planes: vec!["internet".to_string()],
            counters_by_plane: Default::default(),
            attach_path: "tcx".to_string(),
            kernel: "6.8.0".to_string(),
            ifaces: vec!["eth0".to_string()],
            counters: crate::state_store::flows::FlowCounters {
                windows_sent: 12,
                records_flushed: 15,
                uplink_dropped_records: 3,
                kernel_dropped_packets: 4,
                late_dropped: 2,
                ..Default::default()
            },
            last_error: None,
        };
        std::fs::create_dir_all(path.parent().expect("dir")).expect("mkdir");
        std::fs::write(&path, serde_json::to_vec(&status).expect("json")).expect("write");
        let ok = flows_check_at(&path);
        assert_eq!(ok.status, Status::Ok, "{ok:?}");
        assert!(ok.detail.contains("collected=15"), "{}", ok.detail);
        assert!(ok.detail.contains("sent=12"), "{}", ok.detail);
        assert!(ok.detail.contains("dropped_uplink=3"), "{}", ok.detail);
        assert!(ok.detail.contains("kernel_dropped=4"), "{}", ok.detail);
        assert!(ok.detail.contains("late_dropped=2"), "{}", ok.detail);
        assert!(ok.detail.contains("path=tcx"), "{}", ok.detail);
        assert!(ok.detail.contains("planes=internet"), "{}", ok.detail);
        assert!(ok.detail.contains("filtered=0"), "{}", ok.detail);
        let hint = ok.hint.expect("丢弃过 FLOW 记录必须给出提示");
        assert!(hint.contains("3"), "{hint}");

        // 3) 不在采、有原因：FAIL，原因原样带出来。
        status.collecting = false;
        status.last_error = Some("permission: cap_bpf HostFlow needs CAP_BPF".to_string());
        std::fs::write(&path, serde_json::to_vec(&status).expect("json")).expect("write");
        let failed = flows_check_at(&path);
        assert_eq!(failed.status, Status::Fail);
        assert!(failed.detail.contains("cap_bpf"), "{}", failed.detail);

        // 4) 不在采、没原因：WARN（授权撤了 / 输出是 file / 冷却中）。
        status.last_error = None;
        std::fs::write(&path, serde_json::to_vec(&status).expect("json")).expect("write");
        assert_eq!(flows_check_at(&path).status, Status::Warn);

        // 5) 文件坏了：FAIL 且 hint 说可以删。
        std::fs::write(&path, b"{not json").expect("write");
        let broken = flows_check_at(&path);
        assert_eq!(broken.status, Status::Fail);
        assert!(broken.hint.expect("hint").contains("删掉"));

        std::fs::remove_dir_all(&dir).ok();
    }

    /// 「在采、`sent=0`、`filtered>0`」必须给出「不是坏了」的解释。
    ///
    /// 默认口径只留「一端是公网的流量」：一台只跑内网东西向的机器会持续零记录。
    /// 诊断把它报成 OK 却不给理由时，现场只会当成 bug 去查采集器（而采集器好好的）。
    #[test]
    fn flows_status_explains_zero_records_under_the_public_peer_scope() {
        let dir = std::env::temp_dir().join(format!(
            "wist-doctor-flows-zero-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let path = crate::state_store::flows::path_for(&dir);
        std::fs::create_dir_all(path.parent().expect("dir")).expect("mkdir");
        let status = crate::state_store::flows::FlowStatus {
            schema_version: crate::state_store::flows::SCHEMA_VERSION.to_string(),
            updated_at: "2026-11-27T00:00:00Z".to_string(),
            collecting: true,
            planes: vec!["internet".to_string()],
            counters_by_plane: Default::default(),
            attach_path: "tcx".to_string(),
            kernel: "6.8.0".to_string(),
            ifaces: vec!["eth0".to_string()],
            counters: crate::state_store::flows::FlowCounters {
                windows_sent: 0,
                filtered: 4096,
                ..Default::default()
            },
            last_error: None,
        };
        std::fs::write(&path, serde_json::to_vec(&status).expect("json")).expect("write");

        let check = flows_check_at(&path);
        assert_eq!(check.status, Status::Ok, "{check:?}");
        let hint = check.hint.expect("零记录必须给出解释");
        assert!(hint.contains("filtered=4096"), "{hint}");
        assert!(hint.contains("公网"), "{hint}");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn text_report_prints_tags_and_hints() {
        let report = Report {
            checks: vec![Check::fail("network.tcp", "TCP 连不上", "refused").hint("看端口")],
        };
        let text = report.render_text(false);
        assert!(
            text.contains("[FAIL] network.tcp TCP 连不上"),
            "行里必须带检查项 id（现场要能 grep）：{text}"
        );
        assert!(text.contains("→ 看端口"), "{text}");
        assert!(text.contains("结论:"), "{text}");
    }

    #[test]
    fn text_report_colors_statuses_only_when_asked() {
        let report = Report {
            checks: vec![
                Check::ok("a", "正常", "x"),
                Check::warn("b", "警告", "x"),
                Check::fail("c", "失败", "x"),
            ],
        };

        // 重定向 / `NO_COLOR` 走这条路：不能混进任何 ANSI 码。
        let plain = report.render_text(false);
        assert!(
            !plain.contains('\x1b'),
            "plain output must be colorless: {plain:?}"
        );

        // TTY 走这条路：绿 / 黄 / 红加粗标签。
        let colored = report.render_text(true);
        assert!(colored.contains("\x1b[1;32m[OK]\x1b[0m"), "{colored:?}");
        assert!(colored.contains("\x1b[1;33m[WARN]\x1b[0m"), "{colored:?}");
        assert!(colored.contains("\x1b[1;31m[FAIL]\x1b[0m"), "{colored:?}");
    }

    /// 写一份 `state/work.json`，只带采集任务（`diagnose` 的采集目标只看这里）。
    fn write_work_tasks(state_dir: &std::path::Path, tasks: &[(&str, &str)]) {
        std::fs::create_dir_all(state_dir).expect("state dir");
        let tasks: Vec<String> = tasks
            .iter()
            .map(|(input_id, path)| {
                format!(
                    "{{\"input_id\":\"{input_id}\",\"path\":\"{path}\",\"startup_position\":\"tail\"}}"
                )
            })
            .collect();
        let body = format!(
            "{{\"schema_version\":\"v1\",\"recorded_at\":\"2026-01-01T00:00:00Z\",\"gateway_sequence\":1,\
             \"standing\":[{{\"work_id\":\"work-test\",\"family\":\"Test\",\"status\":\"active\",\
             \"plan_version\":1,\"acknowledged_version\":1,\"effective_from\":\"2026-01-01T00:00:00Z\",\
             \"units\":[],\"tasks\":[{}]}}]}}",
            tasks.join(",")
        );
        std::fs::write(state_dir.join("work.json"), body).expect("write work view");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn log_inputs_check_reports_missing_files_and_accepts_readable_ones() {
        let root = std::env::temp_dir().join(format!("doctor-inputs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("state")).expect("state dir");
        let mut config: AgentConfig =
            toml::from_str(&crate::config_runtime::default_config_template())
                .expect("default config parses");
        config.paths.state_dir = root.join("state").to_string_lossy().to_string();
        let eve = root.join("eve.json");
        write_work_tasks(
            &root.join("state"),
            &[("work-Test-suricata-eve", &eve.to_string_lossy())],
        );

        let missing = log_inputs_check(&config, None).await;
        // 本机没有这个路径 = 不适用，不是故障：结论仍然是 ok（详情里点名哪一条）。
        assert_eq!(missing.status, Status::Ok, "{missing:?}");
        assert!(missing.detail.contains("不存在"), "{missing:?}");
        assert!(missing.title.contains("不适用"), "{missing:?}");

        std::fs::write(&eve, b"{\"event_type\":\"stats\"}\n").expect("write eve");
        let readable = log_inputs_check(&config, None).await;
        assert_eq!(readable.status, Status::Ok, "{readable:?}");

        // 待命（上送未启用）时不制造假失败：那个阶段本来就不读源。
        let standby = AgentUplinkGrant::standby("2026-10-30T00:00:00Z".to_string());
        let idle = log_inputs_check(&config, Some(&standby)).await;
        assert_eq!(idle.status, Status::Ok, "{idle:?}");
        assert!(idle.title.contains("上送未启用"), "{idle:?}");
        assert!(idle.detail.contains("待启用"), "{idle:?}");

        let _ = std::fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn log_inputs_check_treats_an_empty_glob_as_healthy() {
        let root = std::env::temp_dir().join(format!("doctor-inputs-glob-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("state")).expect("state dir");
        let mut config: AgentConfig =
            toml::from_str(&crate::config_runtime::default_config_template())
                .expect("default config parses");
        config.paths.state_dir = root.join("state").to_string_lossy().to_string();
        write_work_tasks(
            &root.join("state"),
            &[(
                "work-Test-suricata-eve",
                &root.join("suricata/eve-*.json").to_string_lossy(),
            )],
        );

        // 目录不存在 → OK（来源本机不适用）；运行时同样不再把它当采集失败。
        let absent = log_inputs_check(&config, None).await;
        assert_eq!(absent.status, Status::Ok, "{absent:?}");
        assert!(absent.detail.contains("不存在"), "{absent:?}");

        // 目录在但一份都没匹配上 → OK（运行时同样不把“没匹配”当错误）。
        std::fs::create_dir_all(root.join("suricata")).expect("suricata dir");
        let empty = log_inputs_check(&config, None).await;
        assert_eq!(empty.status, Status::Ok, "{empty:?}");

        let _ = std::fs::remove_dir_all(root);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn windows_log_targets_use_the_windows_base_dir_and_shape() {
        let root =
            std::env::temp_dir().join(format!("doctor-windows-log-targets-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let logs = root.join("logs");
        std::fs::create_dir_all(&logs).expect("logs dir");
        std::fs::write(logs.join("app.log"), "line\n").expect("log file");

        let glob = format!("{}\\*.log", logs.display());
        assert_eq!(glob_base_dir(&glob), logs);
        assert!(matches!(check_log_target(&glob).await, Ok(())));

        let explicit = logs.join("app.log").to_string_lossy().replace('\\', "/");
        assert!(matches!(check_log_target(&explicit).await, Ok(())));

        let verbatim = format!(r"\\?\{}", glob);
        assert!(matches!(check_log_target(&verbatim).await, Ok(())));

        let missing = format!("{}\\missing\\*.log", root.display());
        assert!(matches!(
            check_log_target(&missing).await,
            Err(LogTargetIssue::Absent(_))
        ));
        let recursive = format!("{}\\**\\*.log", logs.display());
        assert!(matches!(
            check_log_target(&recursive).await,
            Err(LogTargetIssue::Problem(_))
        ));
        let _ = std::fs::remove_dir_all(root);
    }

    /// 本机 `[[telemetry.logs.file_inputs]]` 已废弃（0.18.5+）：诊断**不能**再把它当成采集目标。
    ///
    /// 否则运维会看到一条“路径不存在”的 FAIL，而那条配置根本不会被采集 —— 把人引去修
    /// 一份不生效的文件，真正的问题（没派活 / 派了但路径写错）反而看不到。
    #[tokio::test]
    async fn log_inputs_check_ignores_deprecated_local_file_inputs() {
        let root =
            std::env::temp_dir().join(format!("doctor-inputs-legacy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("state")).expect("state dir");
        let mut config: AgentConfig =
            toml::from_str(&crate::config_runtime::default_config_template())
                .expect("default config parses");
        config.paths.state_dir = root.join("state").to_string_lossy().to_string();
        config.telemetry.logs.file_inputs =
            vec![crate::config::agent_config::LogFileInputSection {
                input_id: "legacy-local-input".to_string(),
                // 这个路径**不存在**：如果诊断还认本机输入，就会报 FAIL —— 而那是不该报的。
                path: root
                    .join("gone")
                    .join("eve.json")
                    .to_string_lossy()
                    .to_string(),
                startup_position: "tail".to_string(),
                multiline_mode: "none".to_string(),
                exclude_globs: Vec::new(),
                suffixes: Vec::new(),
                filters: Default::default(),
                drop_if_contains: Vec::new(),
            }];

        let check = log_inputs_check(&config, None).await;
        assert_eq!(check.status, Status::Ok, "{check:?}");
        assert!(
            check.title.contains("没有文件采集输入"),
            "本机输入已废弃，不该被当成采集目标：{check:?}"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn spool_check_counts_files_and_flags_corrupt_ones() {
        let root = std::env::temp_dir().join(format!("doctor-spool-{}", std::process::id()));
        let spool = root.join("spool").join("logs");
        std::fs::create_dir_all(&spool).expect("create spool");
        std::fs::write(spool.join("input-a.ndjson"), b"{}\n").expect("write");
        // 回放游标不是积压数据：它不该把“spool 积压”的条数撑大。
        std::fs::write(spool.join("input-a.ndjson.cursor"), b"128").expect("write cursor");
        let mut config: AgentConfig =
            toml::from_str(&crate::config_runtime::default_config_template())
                .expect("default config parses");
        config.paths.state_dir = root.to_string_lossy().to_string();
        let clean = spool_check(&config).await;
        assert_eq!(clean.status, Status::Ok);
        assert!(
            clean.title.contains("没有明显") && clean.detail.contains("1 个文件"),
            "游标/临时文件不能算成积压文件：{clean:?}"
        );

        std::fs::write(spool.join("input-a.ndjson.bad"), b"broken\n").expect("write bad");
        let with_corrupt = spool_check(&config).await;
        assert_eq!(with_corrupt.status, Status::Warn);
        assert!(with_corrupt.title.contains("坏文件"), "{with_corrupt:?}");
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn certificate_check_collapses_a_multiline_renewal_detail() {
        let state = std::env::temp_dir().join(format!("doctor-cert-{}", std::process::id()));
        let paths = client_identity::ClientIdentityPaths::under(&state);
        client_identity::store_renewal_ledger(
            &paths,
            &client_identity::RenewalLedger {
                checked_at: "2026-09-29T00:00:00Z".to_string(),
                outcome: "failed".to_string(),
                // 台账里的错误链是多行的（`display_chain`）—— 曾经直接把它塞进单行输出，
                // 冒出一个“裸 `->` 行”和一个开头的 `；`。
                detail: "http\n  -> Info: enrollment http error".to_string(),
                not_after: String::new(),
                leaf_only_repair_not_after: None,
                leaf_only_repair_at: None,
            },
        )
        .expect("store renewal ledger");

        let check = certificate_check(&state);
        // 没有客户端证书：无法用 mTLS 认证 → WARN（不再是「按 bearer 凭据认证」）。
        assert_eq!(check.status, Status::Warn);
        assert!(
            !check.detail.contains('\n'),
            "detail must stay single-line: {}",
            check.detail
        );
        assert!(
            !check.detail.starts_with('；'),
            "no dangling separator: {}",
            check.detail
        );
        assert!(check.detail.contains("没有客户端证书"), "{}", check.detail);
        assert!(
            check.detail.contains("最近一次续签：failed"),
            "{}",
            check.detail
        );
        let _ = std::fs::remove_dir_all(state);
    }

    /// 没台账 = 没进过终态 = OK。这一条得是**常态**：几乎所有机器都该看到它，
    /// 不然「终态」这个信号会淹在噪声里。
    #[tokio::test]
    async fn auth_terminal_check_reports_absence_as_ok() {
        let state =
            std::env::temp_dir().join(format!("doctor-terminal-none-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&state);

        let check = auth_terminal_check(&state).await;
        assert_eq!(check.id, "identity.terminal");
        assert_eq!(check.status, Status::Ok);
    }

    /// 有台账 → FAIL，并且要说清三件事：哪个 code、什么时候进的、该怎么办。
    /// 这条检查存在的全部理由就是那个坑：终态期间 `diagnose` 的探测仍然会通过。
    #[tokio::test]
    async fn auth_terminal_check_reports_the_terminal_state_with_advice() {
        let state =
            std::env::temp_dir().join(format!("doctor-terminal-fail-{}", std::process::id()));
        std::fs::create_dir_all(&state).expect("create state dir");
        auth_terminal::store_async(
            &auth_terminal::path_for(&state),
            &auth_terminal::AuthTerminal {
                code: "certificate_revoked".to_string(),
                source: auth_terminal::SOURCE_RENEWAL.to_string(),
                detected_at: "2026-09-30T13:02:23Z".to_string(),
                attempts: 2,
            },
        )
        .await
        .expect("store ledger");

        let check = auth_terminal_check(&state).await;
        assert_eq!(check.status, Status::Fail);
        assert!(
            check.detail.contains("certificate_revoked"),
            "{}",
            check.detail
        );
        assert!(
            check.detail.contains("2026-09-30T13:02:23Z"),
            "{}",
            check.detail
        );
        assert!(check.detail.contains("重试=2"), "{}", check.detail);
        let hint = check.hint.expect("a terminal state must say what to do");
        assert!(
            hint.contains(terminal_auth_advice("certificate_revoked").expect("advice")),
            "{hint}"
        );
        // 自愈是重点：不得让运维走去重装。
        assert!(hint.contains("不需要重装"), "{hint}");
        // 也不能让人把工具自己的探测当成守护进程在跑。
        assert!(hint.contains("本工具发的请求"), "{hint}");
    }

    /// 台账读不出来（写坏了）→ WARN，而不是 FAIL：守护进程会把读不动当成「没有终态」
    /// 继续常规上报，所以这不是「已停发」的断言，只是本机有份读不了的残留。
    #[tokio::test]
    async fn auth_terminal_check_warns_on_an_unreadable_ledger() {
        let state =
            std::env::temp_dir().join(format!("doctor-terminal-bad-{}", std::process::id()));
        std::fs::create_dir_all(&state).expect("create state dir");
        std::fs::write(auth_terminal::path_for(&state), "not json").expect("write bad ledger");

        let check = auth_terminal_check(&state).await;
        assert_eq!(check.status, Status::Warn);
        assert!(
            check.hint.is_some(),
            "a warn must still tell the operator what to do"
        );
    }

    fn template_config() -> AgentConfig {
        toml::from_str(&crate::config_runtime::default_config_template())
            .expect("default config template parses")
    }

    /// 生成一个结构合法的 Ed25519 SPKI PEM（内容无关紧要：这里只验解析与加载）。
    fn spki_pem(public: &[u8; 32]) -> String {
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        const PREFIX: [u8; 12] = [
            0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00,
        ];
        let mut der = PREFIX.to_vec();
        der.extend_from_slice(public);
        let encoded = STANDARD.encode(&der);
        let mut wrapped = String::new();
        for chunk in encoded.as_bytes().chunks(64) {
            wrapped.push_str(std::str::from_utf8(chunk).unwrap_or_default());
            wrapped.push('\n');
        }
        format!("-----BEGIN PUBLIC KEY-----\n{wrapped}-----END PUBLIC KEY-----\n")
    }

    /// 距现在 `seconds` 秒的 RFC3339 时刻（负数为过去）。
    fn rfc3339_in(seconds: i64) -> String {
        (time::OffsetDateTime::now_utc() + time::Duration::seconds(seconds))
            .format(&time::format_description::well_known::Rfc3339)
            .expect("format timestamp")
    }

    #[test]
    fn missing_exporter_tools_are_reported_from_recorded_state() {
        // 优先预检记录在 `state/exporters.json` 的 `missing`；diagnose 只做呈现。
        let dir = std::env::temp_dir().join(format!("wist-doctor-exp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let mut recorded = crate::telemetry::exporters::ExporterState::default();
        recorded
            .missing
            .insert("smartctl".to_string(), "/usr/sbin/smartctl".to_string());
        crate::telemetry::exporters::save_state(&dir, &recorded);

        let mut config = template_config();
        config.paths.state_dir = dir.display().to_string();
        let checks = exporter_tool_checks(&config);
        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0].status, Status::Warn);
        assert!(
            checks[0].detail.contains("smartctl"),
            "{}",
            checks[0].detail
        );
        assert!(checks[0].hint.is_some(), "要告诉运维怎么处置");

        // 没记录 → 不报（不造噪声）。
        let empty =
            std::env::temp_dir().join(format!("wist-doctor-exp-empty-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&empty);
        std::fs::create_dir_all(&empty).expect("mkdir");
        config.paths.state_dir = empty.display().to_string();
        assert!(exporter_tool_checks(&config).is_empty());

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&empty);
    }

    /// 实际解析到的路径要能看见：换发行版 / 容器镜像后，“它到底找了哪里”就在这一行。
    #[test]
    fn resolved_exporter_paths_are_reported() {
        let dir =
            std::env::temp_dir().join(format!("wist-doctor-exp-resolved-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let mut recorded = crate::telemetry::exporters::ExporterState::default();
        recorded
            .resolved
            .insert("dmesg".to_string(), "/bin/dmesg".to_string());
        crate::telemetry::exporters::save_state(&dir, &recorded);

        let mut config = template_config();
        config.paths.state_dir = dir.display().to_string();
        let checks = exporter_tool_checks(&config);
        assert_eq!(checks.len(), 1, "只有 resolved，不该有缺件告警");
        assert_eq!(checks[0].status, Status::Ok);
        assert_eq!(checks[0].id, "exporter.resolved");
        assert!(
            checks[0].detail.contains("dmesg → /bin/dmesg"),
            "{}",
            checks[0].detail
        );

        // 两份都在时：先报位置（ok），再报缺件（warn）—— 顺序固定，便于人扫一眼。
        recorded
            .missing
            .insert("smartctl".to_string(), "/usr/sbin/smartctl".to_string());
        crate::telemetry::exporters::save_state(&dir, &recorded);
        let checks = exporter_tool_checks(&config);
        assert_eq!(checks.len(), 2);
        assert_eq!(checks[0].id, "exporter.resolved");
        assert_eq!(checks[1].status, Status::Warn);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn overall_reflects_the_worst_status() {
        assert_eq!(Report { checks: vec![] }.overall(), Status::Ok);
        assert_eq!(
            Report {
                checks: vec![check("a", Status::Ok), check("b", Status::Ok)]
            }
            .overall(),
            Status::Ok
        );
        assert_eq!(
            Report {
                checks: vec![check("a", Status::Ok), check("b", Status::Warn)]
            }
            .overall(),
            Status::Warn
        );
        assert_eq!(
            Report {
                checks: vec![check("a", Status::Warn), check("b", Status::Fail)]
            }
            .overall(),
            Status::Fail
        );
    }

    #[test]
    fn color_enabled_follows_env_precedence() {
        // 默认看 TTY。
        assert!(color_enabled(None, None, true));
        assert!(!color_enabled(None, None, false));
        // NO_COLOR 非空 → 关（连 TTY 也关）。
        assert!(!color_enabled(Some("1"), Some("1"), true));
        // 空的 NO_COLOR 不算设置（按规范：空串不生效）。
        assert!(color_enabled(Some(""), None, true));
        // CLICOLOR_FORCE 非空且非 0 → 强制开（即使非 TTY）。
        assert!(color_enabled(None, Some("1"), false));
        // 空 / "0" 的 CLICOLOR_FORCE 不强制。
        assert!(!color_enabled(None, Some(""), false));
        assert!(!color_enabled(None, Some("0"), false));
    }

    #[test]
    fn control_plane_checks_flag_disabled_and_missing_endpoint() {
        // 默认模板里 [control_plane] 是注释掉的 ⇒ enabled=false ⇒ 只有一条 WARN。
        let disabled = control_plane_checks(&template_config());
        assert_eq!(disabled.len(), 1);
        assert_eq!(disabled[0].status, Status::Warn);

        let mut no_endpoint = template_config();
        no_endpoint.control_plane.enabled = true;
        no_endpoint.control_plane.endpoint = None;
        assert_eq!(control_plane_checks(&no_endpoint)[0].status, Status::Fail);

        let mut unparsable = template_config();
        unparsable.control_plane.enabled = true;
        unparsable.control_plane.endpoint = Some("https://".to_string());
        unparsable.control_plane.tls_mode = Some("https".to_string());
        assert_eq!(control_plane_checks(&unparsable)[0].status, Status::Fail);

        let mut good = template_config();
        good.control_plane.enabled = true;
        good.control_plane.endpoint = Some("https://gw.example:3000".to_string());
        good.control_plane.tls_mode = Some("https".to_string());
        good.control_plane.trust_bundle = Some("PEM".to_string());
        assert!(
            control_plane_checks(&good)
                .iter()
                .all(|c| c.status == Status::Ok),
            "{good:?}"
        );
    }

    #[test]
    fn control_plane_checks_treat_missing_trust_bundle_as_informational() {
        // 没配 trust_bundle **不是问题**（https/verify 会回落平台/公有根证书）；以前这里误报 WARN。
        let mut config = template_config();
        config.control_plane.enabled = true;
        config.control_plane.endpoint = Some("https://gw.example:3000".to_string());
        config.control_plane.tls_mode = Some("https".to_string());
        config.control_plane.trust_bundle = None;

        let checks = control_plane_checks(&config);
        assert!(checks.iter().all(|c| c.status == Status::Ok), "{checks:?}");
        let tls = checks
            .iter()
            .find(|c| c.id == "config.tls")
            .expect("tls check");
        assert!(tls.title.contains("平台根证书"), "{tls:?}");
    }

    #[test]
    fn data_plane_tls_check_flags_missing_client_identity() {
        // standalone 不启用 TLS，也不该多出这条检查。
        let mut standalone = template_config();
        standalone.telemetry.logs.output.kind = "tcp".to_string();
        assert!(data_plane_tls_checks(&standalone).is_empty());

        let mut config = template_config();
        config.control_plane.enabled = true;
        config.control_plane.endpoint = Some("https://gw.example.com".to_string());
        config.telemetry.logs.output.kind = "tcp".to_string();
        config.paths.state_dir = std::env::temp_dir()
            .join(format!(
                "wist-agentd-doctor-tls-missing-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .expect("clock")
                    .as_nanos()
            ))
            .display()
            .to_string();

        let checks = data_plane_tls_checks(&config);
        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0].id, "config.data_plane_tls");
        assert_eq!(checks[0].status, Status::Fail);
    }

    #[test]
    fn data_plane_tls_check_reports_ready_identity() {
        let root = std::env::temp_dir().join(format!(
            "wist-agentd-doctor-tls-ready-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let state_dir = root.join("state");
        let pki = crate::telemetry::uplink_tls::test_pki::issue("wparse", "agent-1");
        crate::telemetry::uplink_tls::test_pki::write_identity(&state_dir, &pki);

        let mut config = template_config();
        config.control_plane.enabled = true;
        config.control_plane.endpoint = Some("https://gw.example.com".to_string());
        config.control_plane.trust_bundle = Some(pki.ca_pem.clone());
        config.telemetry.logs.output.kind = "tcp".to_string();
        config.paths.state_dir = state_dir.display().to_string();

        let checks = data_plane_tls_checks(&config);
        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0].id, "config.data_plane_tls");
        assert_eq!(checks[0].status, Status::Ok, "{checks:?}");
        assert!(checks[0].title.contains("server_name=wparse"), "{checks:?}");
        assert!(
            checks[0].detail.contains("control_plane.trust_bundle"),
            "{checks:?}"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn data_plane_tls_check_flags_malformed_trust_bundle() {
        let root = std::env::temp_dir().join(format!(
            "wist-agentd-doctor-tls-bad-trust-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let state_dir = root.join("state");
        let pki = crate::telemetry::uplink_tls::test_pki::issue("wparse", "agent-1");
        crate::telemetry::uplink_tls::test_pki::write_identity(&state_dir, &pki);

        let mut config = template_config();
        config.control_plane.enabled = true;
        config.control_plane.trust_bundle = Some("not a pem certificate".to_string());
        config.telemetry.logs.output.kind = "tcp".to_string();
        config.paths.state_dir = state_dir.display().to_string();

        let checks = data_plane_tls_checks(&config);
        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0].id, "config.data_plane_tls");
        assert_eq!(checks[0].status, Status::Fail);
        assert!(checks[0].detail.contains("trust_bundle"), "{checks:?}");
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn credential_check_reports_registered_identity() {
        // 有 credential_id → OK，并把它打出来（与网关库对照就能一眼判断「库里有没有这条」）。
        let mut config = template_config();
        config.control_plane.credential_id = Some("cred_abc123".to_string());

        let check = credential_check(&config);
        assert_eq!(check.status, Status::Ok);
        assert!(
            check.detail.contains("credential_id=cred_abc123"),
            "{check:?}"
        );

        // 没有 credential_id（未注册 / state 被清）→ WARN。
        let empty = credential_check(&template_config());
        assert_eq!(empty.status, Status::Warn);
    }

    #[test]
    fn probe_writable_probes_without_creating_directories() {
        let root = std::env::temp_dir().join(format!("doctor-probe-{}", std::process::id()));
        std::fs::create_dir_all(&root).expect("create root");
        let leaf = root.join("a").join("b").join("c");

        // 叶子不存在 → 用祖先探写，返回 Ok(false)，且**不把叶子/中间目录建出来**。
        assert_eq!(probe_writable(&leaf), Ok(false));
        assert!(!leaf.exists(), "probe must not create the leaf");
        assert!(
            !root.join("a").exists(),
            "probe must not create intermediates"
        );

        // 已存在的目录 → Ok(true)。
        assert_eq!(probe_writable(&root), Ok(true));

        // 路径存在但是文件 → Err。
        let file = root.join("not-a-dir");
        std::fs::write(&file, b"x").expect("write file");
        assert!(probe_writable(&file).is_err());

        let _ = std::fs::remove_dir_all(root);
    }

    /// 待命的提示**不得指错方向**（`docs/design/agent-uplink-enablement.md` §4.3）。
    ///
    /// 旧文案拿「grant 里有没有 target」去猜原因，而待命只有一个形状 ——
    /// `AgentUplinkGrant::standby` 恒不带目标，`target()` 在 `!enabled` 时也一律返回 `None`。
    /// 于是它**永远**指向「网关侧没有可用的数据面上送地址」，哪怕地址配得好好的；
    /// 现场就吃过这个亏（写这条测试时的那个实例：地址在库里躺着，人却被指去查地址）。
    #[tokio::test]
    async fn a_standby_uplink_names_both_possible_causes_instead_of_guessing() {
        let config = template_config();
        let grant = AgentUplinkGrant::standby("2026-10-01T00:00:00Z".to_string());

        let checks = uplink_local_checks(&config, Some(&grant), false, None).await;
        let standby = checks
            .iter()
            .find(|check| check.id == "uplink.effective")
            .expect("uplink.effective must be reported");
        assert_eq!(standby.status, Status::Warn);
        assert!(standby.title.contains("待命"), "{standby:?}");

        let hint = standby
            .hint
            .as_deref()
            .expect("a standby must say what to do");
        // 两种原因都要说到（网关的判据是「有生效工作 或 开关」且「有目标」）。
        assert!(standby.detail.contains("开关"), "{}", standby.detail);
        assert!(standby.detail.contains("上送目标"), "{}", standby.detail);
        // 两种可能对应的两个地方都要指到。
        assert!(hint.contains("Gateway 信息"), "{hint}");
        assert!(hint.contains("采集工作"), "{hint}");
        // 而且要说清「本机配的那个 addr 在待命期不生效」——否则 detail 里打出的 addr
        // 会被读成「目标明明有，为什么不上送」。
        assert!(standby.detail.contains("不生效"), "{}", standby.detail);
        // 回归护栏：不得再出现单因断言式的旧文案。
        assert!(
            !standby.detail.contains("网关侧没有可用的数据面上送地址"),
            "{}",
            standby.detail
        );
    }

    /// 0.9.11 现场：旧配置里没有这个键 → 默认关 → 一帧不发，而 diagnose 报了「20 项正常」。
    /// 现在三种状态都必须**显式**报出来，不得静默。
    #[test]
    fn snapshot_uplink_reports_disabled_instead_of_staying_silent() {
        let mut config = template_config();
        config.discovery.snapshot_uplink_enabled = false;

        let check = snapshot_uplink_check(&config, None, None);
        assert_eq!(check.id, "discovery.snapshot_uplink");
        assert_eq!(check.status, Status::Warn);
        assert!(check.title.contains("已关闭"), "{check:?}");
        assert!(check.detail.contains("enabled=false"), "{check:?}");
        assert!(
            check
                .hint
                .as_deref()
                .unwrap_or_default()
                .contains("snapshot_uplink_enabled = true"),
            "要告诉运维怎么打开"
        );
    }

    #[test]
    fn kafka_discovery_check_reports_a_live_scan() {
        // 自探恒开（没有开关）：只在现场实际扫一次，给出一个结论即可。
        let check = kafka_discovery_check();
        assert_eq!(check.id, "discovery.kafka");
        assert!(
            matches!(check.status, Status::Ok | Status::Warn),
            "{check:?}"
        );
    }

    #[test]
    fn attestation_anchor_check_warns_when_nothing_is_pinned() {
        let root = std::env::temp_dir().join(format!(
            "doctor-attestation-anchors-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&root).expect("create root");

        let mut config = template_config();
        config.control_plane.enabled = true;
        let check = attestation_anchor_check(&config, &root);
        assert_eq!(check.id, "attestation.anchors");
        assert_eq!(check.status, Status::Warn, "{check:?}");
        assert!(check.detail.contains("unknown_signing_key"), "{check:?}");

        // standalone 没有远程计划要验：不是问题。
        config.control_plane.enabled = false;
        let check = attestation_anchor_check(&config, &root);
        assert_eq!(check.status, Status::Ok, "{check:?}");
    }

    /// 同步目录里有一把钥匙就够了（这是常规形态：网关登记后自动落盘）。
    #[test]
    fn attestation_anchor_check_accepts_a_synced_key() {
        let root = std::env::temp_dir().join(format!(
            "doctor-attestation-synced-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let dir = crate::control::attestation_keys::keys_dir(&root);
        std::fs::create_dir_all(&dir).expect("create keys dir");
        std::fs::write(dir.join("k1.pem"), spki_pem(&[7u8; 32])).expect("write key");

        let mut config = template_config();
        config.control_plane.enabled = true;
        let check = attestation_anchor_check(&config, &root);
        assert_eq!(check.status, Status::Ok, "{check:?}");
        assert!(check.detail.contains("k1"), "{check:?}");
    }

    /// 显式钉死的锚文件读不出来 → fail-closed，不能报「已加载」。
    #[test]
    fn attestation_anchor_check_reports_an_unreadable_pinned_key() {
        let root = std::env::temp_dir().join(format!(
            "doctor-attestation-unreadable-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&root).expect("create root");

        let mut config = template_config();
        config.control_plane.enabled = true;
        config.attestation.trusted_keys =
            vec![crate::config::agent_config::AttestationKeySection {
                key_id: "k1".to_string(),
                public_key_pem_file: root.join("missing.pem").display().to_string(),
            }];
        let check = attestation_anchor_check(&config, &root);
        assert_eq!(check.status, Status::Warn, "{check:?}");
        assert!(
            check.detail.contains("missing.pem"),
            "失败详情要指明是哪把锚：{check:?}"
        );
    }

    #[test]
    fn log_source_check_survives_a_live_scan() {
        // 真跑一次进程 + 端点探针：不等于某个具体结论（依主机而异），
        // 但必须能给出一个结论，且 id 稳定。
        let check = log_source_check(&template_config());
        assert_eq!(check.id, "discovery.log_sources");
        assert!(
            matches!(check.status, Status::Ok | Status::Warn),
            "{check:?}"
        );
    }

    #[test]
    fn snapshot_uplink_reports_enabled_but_non_tcp_output() {
        let mut config = template_config();
        config.discovery.snapshot_uplink_enabled = true;
        config.telemetry.logs.output.enabled = true;
        config.telemetry.logs.output.kind = "file".to_string();

        let check = snapshot_uplink_check(&config, None, None);
        assert_eq!(check.status, Status::Warn);
        assert!(check.title.contains("tcp"), "{check:?}");
        assert!(check.detail.contains("kind=file"), "{check:?}");
    }

    #[test]
    fn snapshot_uplink_is_ok_when_output_is_tcp_and_granted() {
        let mut config = template_config();
        config.discovery.snapshot_uplink_enabled = true;
        // 低于下限的配置要按**实际生效值**报出来（60s），否则现场会以为仍是 30s。
        config.discovery.snapshot_uplink_interval_seconds = 30;
        let grant = AgentUplinkGrant::enabled_at(
            "c-001.example".to_string(),
            9000,
            "2026-10-26T00:00:00Z".to_string(),
        );

        let check = snapshot_uplink_check(&config, Some(&grant), None);
        assert_eq!(check.status, Status::Ok);
        assert!(check.detail.contains("interval_seconds=60"), "{check:?}");
        assert!(check.detail.contains("source=local_config"), "{check:?}");
    }

    /// 控制面下发优先级高于本机配置；此时提示必须指向管理面（改本机文件无效）。
    #[test]
    fn snapshot_uplink_prefers_the_control_plane_setting() {
        let mut config = template_config();
        config.discovery.snapshot_uplink_enabled = true;
        config.discovery.snapshot_uplink_interval_seconds = 3600;
        config.telemetry.logs.output.enabled = true;
        config.telemetry.logs.output.kind = "tcp".to_string();
        let grant = wist_api::discovery_snapshot::DiscoverySnapshotGrant {
            enabled: false,
            interval_seconds: 300,
            source: "agent".to_string(),
            granted_at: "2026-10-26T00:00:00Z".to_string(),
        };

        let check = snapshot_uplink_check(&config, None, Some(&grant));
        assert_eq!(check.status, Status::Warn);
        assert!(check.detail.contains("source=control_plane"), "{check:?}");
        assert!(check.detail.contains("interval_seconds=300"), "{check:?}");
        let hint = check.hint.as_deref().expect("hint");
        assert!(
            hint.contains("管理面"),
            "控制面下发时改本机无效，提示必须指对地方：{hint}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn diagnose_offline_keeps_local_uplink_spool_and_work() {
        let root = std::env::temp_dir().join(format!("doctor-offline-{}", std::process::id()));
        let config_dir = root.join("wist-agentd");
        std::fs::create_dir_all(&config_dir).expect("create config dir");
        std::fs::write(
            config_dir.join("agentd.toml"),
            format!(
                "schema_version = \"v1\"\n\n[control_plane]\nenabled = false\n\n[paths]\nroot_dir = \"{d}/data\"\nrun_dir = \"run\"\nstate_dir = \"state\"\nlog_dir = \"{d}/log\"\n",
                d = root.display()
            ),
        )
        .expect("write config");

        let report = diagnose(&config_dir, true).await;
        let ids: Vec<&str> = report.checks.iter().map(|c| c.id).collect();

        // 本地结论照常 —— 这正是本轮修的点：以前 `--offline` 把它们一起丢了。
        assert!(ids.contains(&"uplink.effective"), "{ids:?}");
        assert!(ids.contains(&"uplink.spool"), "{ids:?}");
        assert!(ids.contains(&"work.local"), "{ids:?}");
        // 升级记录也是纯本地文件：--offline 同样要报（否则又会「控制面报警、本机全绿」）。
        assert!(ids.contains(&"upgrade.local"), "{ids:?}");
        // 网络项一个都不该出现（除了那条“已跳过”的说明）。
        assert!(ids.contains(&"network.skipped"), "{ids:?}");
        assert!(
            !ids.iter()
                .any(|id| id.starts_with("network.") && *id != "network.skipped"),
            "{ids:?}"
        );
        assert!(!ids.contains(&"uplink.target"), "{ids:?}");
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn diagnose_treats_a_directory_config_path_as_not_a_file() {
        let root = std::env::temp_dir().join(format!("doctor-configdir-{}", std::process::id()));
        let config_dir = root.join("wist-agentd");
        // `agentd.toml` 是个目录（而不是文件）。
        std::fs::create_dir_all(config_dir.join("agentd.toml")).expect("create fake config dir");

        let report = diagnose(&config_dir, true).await;

        assert_eq!(report.checks.len(), 1);
        assert_eq!(report.checks[0].id, "config.file");
        assert!(
            report.checks[0].title.contains("不是文件"),
            "{:?}",
            report.checks[0]
        );
        assert_eq!(report.exit_code(), 1);
        let _ = std::fs::remove_dir_all(root);
    }

    fn upgrade_config_in(state_dir: &Path) -> AgentConfig {
        let mut config = template_config();
        config.paths.state_dir = state_dir.display().to_string();
        config
    }

    fn upgrade_record(status: &str, step: &str, detail: &str) -> UpgradeRecord {
        UpgradeRecord {
            work_id: "work-1".to_string(),
            from_version: "0.1.21".to_string(),
            to_version: "0.1.22".to_string(),
            step: step.to_string(),
            status: status.to_string(),
            detail: detail.to_string(),
            agentd_bin: "/usr/local/bin/wist-agentd".to_string(),
            updated_at: "2026-10-03T04:20:00Z".to_string(),
        }
    }

    fn write_upgrade_record(state_dir: &Path, record: &UpgradeRecord) {
        wist_shared::fs::write_json_atomic(&state_dir.join(UPGRADE_RECORD_FILE), record)
            .expect("write upgrade record");
    }

    fn upgrade_state_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "doctor-upgrade-{label}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create state dir");
        dir
    }

    #[test]
    fn local_upgrade_check_says_ok_when_nothing_was_ever_upgraded() {
        let dir = upgrade_state_dir("none");
        let check = local_upgrade_check(&upgrade_config_in(&dir));
        assert_eq!(check.status, Status::Ok, "{check:?}");
        assert!(check.title.contains("还没有升级记录"), "{check:?}");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// 记录停在 `running` 而心跳已旧 = 升级器没了。这正是控制面收到「判定已死」时的本机事实 ——
    /// diagnose 必须把同一句话报出来，否则又回到「控制面报警、本机全绿」的对不上。
    #[test]
    fn local_upgrade_check_surfaces_a_lost_upgrader_as_a_failure() {
        let dir = upgrade_state_dir("dead");
        write_upgrade_record(&dir, &upgrade_record("running", "restart", ""));
        // 没有心跳文件 = 不新鲜（[`heartbeat_is_fresh`] 的既有语义）。
        let check = local_upgrade_check(&upgrade_config_in(&dir));
        assert_eq!(check.status, Status::Fail, "{check:?}");
        assert!(check.title.contains("失联"), "{check:?}");
        assert!(check.detail.contains("没有心跳"), "{}", check.detail);
        assert!(check.detail.contains("restart"), "{}", check.detail);
        assert!(check.hint.is_some(), "must say what to do next");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// 升级器失联的提示必须指向这台机器**真实存在**的服务管理器：CentOS 6 / macOS 上
    /// 没有 systemd 瞬态 unit，给 `systemctl status` 只会把人带到不存在的命令上。
    #[test]
    fn upgrade_dead_hint_matches_the_actual_service_manager() {
        use crate::service::ServicePlatform;

        for platform in [ServicePlatform::Upstart, ServicePlatform::Launchd] {
            let hint = upgrade_dead_hint(Some(platform));
            assert!(!hint.contains("systemctl"), "{platform:?}: {hint}");
            assert!(!hint.contains("journalctl"), "{platform:?}: {hint}");
            assert!(hint.contains("wist-upgrader.log"), "{platform:?}: {hint}");
        }

        for platform in [Some(ServicePlatform::Systemd), None] {
            let hint = upgrade_dead_hint(platform);
            assert!(hint.contains("systemctl"), "{platform:?}: {hint}");
            assert!(hint.contains("wist-upgrader.log"), "{platform:?}: {hint}");
        }
    }

    /// 心跳文件存在但时间戳已越过死亡阈值 —— 走的是真实的「老化」路径，不是「文件不存在」。
    #[test]
    fn local_upgrade_check_treats_a_stale_heartbeat_as_dead() {
        let dir = upgrade_state_dir("stale");
        write_upgrade_record(&dir, &upgrade_record("running", "wait_ready", ""));
        crate::upgrade::touch_heartbeat(&dir).expect("touch heartbeat");
        let hb = dir.join(crate::upgrade::UPGRADE_HEARTBEAT_FILE);
        let file = std::fs::OpenOptions::new()
            .write(true)
            .open(&hb)
            .expect("open heartbeat");
        let old = SystemTime::now() - Duration::from_secs(UPGRADER_DEAD_AFTER.as_secs() + 5);
        file.set_modified(old).expect("backdate heartbeat");

        let check = local_upgrade_check(&upgrade_config_in(&dir));
        assert_eq!(check.status, Status::Fail, "{check:?}");
        assert!(check.detail.contains("没有心跳"), "{}", check.detail);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn local_upgrade_check_calls_a_live_upgrade_ok() {
        let dir = upgrade_state_dir("live");
        write_upgrade_record(&dir, &upgrade_record("running", "install", ""));
        crate::upgrade::touch_heartbeat(&dir).expect("touch heartbeat");
        let check = local_upgrade_check(&upgrade_config_in(&dir));
        assert_eq!(check.status, Status::Ok, "{check:?}");
        assert!(check.title.contains("正在进行"), "{check:?}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn local_upgrade_check_reports_terminal_outcomes() {
        let dir = upgrade_state_dir("terminal");

        write_upgrade_record(&dir, &upgrade_record("succeeded", "wait_ready", ""));
        let ok = local_upgrade_check(&upgrade_config_in(&dir));
        assert_eq!(ok.status, Status::Ok, "{ok:?}");
        assert!(ok.title.contains("成功"), "{ok:?}");

        write_upgrade_record(
            &dir,
            &upgrade_record("failed", "fetch", "unreachable package"),
        );
        let failed = local_upgrade_check(&upgrade_config_in(&dir));
        assert_eq!(failed.status, Status::Fail, "{failed:?}");
        assert!(
            failed.detail.contains("unreachable package"),
            "{}",
            failed.detail
        );

        write_upgrade_record(
            &dir,
            &upgrade_record("rolled_back", "wait_ready", "not_ready"),
        );
        let rolled = local_upgrade_check(&upgrade_config_in(&dir));
        assert_eq!(rolled.status, Status::Warn, "{rolled:?}");
        assert!(rolled.title.contains("回滚"), "{rolled:?}");

        let _ = std::fs::remove_dir_all(dir);
    }

    /// 被别人先装好的机器会被派一次「同版本重装」，升级器拒得对 —— 但这不是机器故障。
    /// diagnose 必须报「被拒绝」而不是「升级失败」，否则人会去查一台没事的机器。
    #[test]
    fn local_upgrade_check_calls_a_refused_upgrade_a_warning() {
        let dir = upgrade_state_dir("refused");
        write_upgrade_record(
            &dir,
            &upgrade_record(
                "failed",
                "verify_artifact",
                "not_newer: target 0.1.22 is not newer than running 0.1.22 \
                 (downgrade and reinstall are refused)",
            ),
        );
        let check = local_upgrade_check(&upgrade_config_in(&dir));
        assert_eq!(check.status, Status::Warn, "{check:?}");
        assert!(check.title.contains("被拒绝"), "{check:?}");
        assert!(check.detail.contains("not_newer"), "{}", check.detail);
        assert!(check.hint.is_some(), "must say what to do next");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn local_upgrade_check_warns_on_an_unreadable_record() {
        let dir = upgrade_state_dir("corrupt");
        std::fs::write(dir.join(UPGRADE_RECORD_FILE), b"{ not json").expect("write garbage");
        let check = local_upgrade_check(&upgrade_config_in(&dir));
        assert_eq!(check.status, Status::Warn, "{check:?}");
        assert!(check.title.contains("读不出来"), "{check:?}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn local_upgrade_check_warns_on_an_unknown_status() {
        let dir = upgrade_state_dir("unknown");
        write_upgrade_record(&dir, &upgrade_record("bogus", "install", ""));
        let check = local_upgrade_check(&upgrade_config_in(&dir));
        assert_eq!(check.status, Status::Warn, "{check:?}");
        assert!(check.detail.contains("status=bogus"), "{}", check.detail);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// 早于 `verify_artifact` 的步骤里目标版本还没定 —— 显示成 `未定`，不要打出一个空箭头。
    #[test]
    fn local_upgrade_check_shows_an_undecided_target_before_it_is_known() {
        let dir = upgrade_state_dir("undecided");
        let mut record = upgrade_record("running", "fetch", "");
        record.to_version = String::new();
        write_upgrade_record(&dir, &record);
        crate::upgrade::touch_heartbeat(&dir).expect("touch heartbeat");
        let check = local_upgrade_check(&upgrade_config_in(&dir));
        assert_eq!(check.status, Status::Ok, "{check:?}");
        assert!(check.detail.contains("-> 未定"), "{}", check.detail);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// 失败原因是多行错误链时，正文里要压成一行（正文是单行排版，换行会把版式冲乱）。
    #[test]
    fn local_upgrade_check_flattens_a_multiline_failure_detail() {
        let dir = upgrade_state_dir("multiline");
        write_upgrade_record(
            &dir,
            &upgrade_record("failed", "stage", "outer\n  inner\n\nlast"),
        );
        let check = local_upgrade_check(&upgrade_config_in(&dir));
        assert_eq!(check.status, Status::Fail, "{check:?}");
        assert!(!check.detail.contains('\n'), "{:?}", check.detail);
        assert!(
            check.detail.contains("outer | inner | last"),
            "{}",
            check.detail
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// 端到端：一份「升级器已失联」的记录要能穿过整个 `diagnose` 报成 FAIL（而不只是函数单测）。
    #[cfg(unix)]
    #[tokio::test]
    async fn diagnose_surfaces_a_dead_upgrader_as_a_failure() {
        let root = std::env::temp_dir().join(format!(
            "doctor-upgrade-e2e-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let config_dir = root.join("wist-agentd");
        let state_dir = root.join("state");
        std::fs::create_dir_all(&config_dir).expect("config dir");
        std::fs::create_dir_all(&state_dir).expect("state dir");
        std::fs::write(
            config_dir.join("agentd.toml"),
            format!(
                "schema_version = \"v1\"\n\n[control_plane]\nenabled = false\n\n[paths]\nroot_dir = \"{d}\"\nrun_dir = \"{d}/run\"\nstate_dir = \"{s}\"\nlog_dir = \"{d}/log\"\n",
                d = root.display(),
                s = state_dir.display()
            ),
        )
        .expect("write config");
        write_upgrade_record(&state_dir, &upgrade_record("running", "restart", ""));

        let report = diagnose(&config_dir, true).await;
        let check = report
            .checks
            .iter()
            .find(|check| check.id == "upgrade.local")
            .expect("upgrade.local must be reported");
        assert_eq!(check.status, Status::Fail, "{check:?}");
        assert!(check.detail.contains("没有心跳"), "{}", check.detail);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn load_config_with_state_identity_injects_credentials_from_state() {
        let root = std::env::temp_dir().join(format!("doctor-inject-{}", std::process::id()));
        let config_dir = root.join("wist-agentd");
        let state_dir = config_dir.join("state");
        std::fs::create_dir_all(&state_dir).expect("create state dir");
        std::fs::write(
            config_dir.join("agentd.toml"),
            "schema_version = \"v1\"\n\n[control_plane]\nenabled = true\nendpoint = \"https://gw.example\"\n\n[paths]\nroot_dir = \".\"\nrun_dir = \"run\"\nstate_dir = \"state\"\nlog_dir = \"log\"\n",
        )
        .expect("write config");

        let mut state = wist_contracts::agent_state::AgentRuntimeState::new(
            "agent-real".to_string(),
            "inst-real".to_string(),
            "0.1.16".to_string(),
            wist_contracts::agent_state::RuntimeMode::Normal,
            "2026-09-29T00:00:00Z".to_string(),
        );
        state.credential_id = Some("cred-from-state".to_string());
        state.credential_expires_at = Some(rfc3339_in(30 * 24 * 60 * 60));
        agent_runtime::store(&agent_runtime::path_for(&state_dir), &state).expect("store state");

        let config_path = config_runtime::resolve_config_path(&config_dir);

        // 前提：身份/凭据**不在** toml 里（只落 state）—— 这正是要注入的理由。
        let mut raw_checks = Vec::new();
        let plain = load_config(&config_path, &mut raw_checks).expect("plain load");
        assert!(
            plain.control_plane.credential_id.is_none(),
            "凭据不应写进 toml"
        );
        assert!(plain.agent.agent_id.is_none(), "agent_id 不应写进 toml");

        // 注入后：配置拿到 state 的身份与凭据，控制面探测不再误判为「无下发」。
        let mut checks = Vec::new();
        let config = load_config_with_state_identity(&config_path, &mut checks).expect("load");
        assert_eq!(
            config.control_plane.credential_id.as_deref(),
            Some("cred-from-state")
        );
        assert_eq!(config.agent.agent_id.as_deref(), Some("agent-real"));
        assert!(
            checks.iter().all(|c| c.status != Status::Fail),
            "{checks:?}"
        );

        let _ = std::fs::remove_dir_all(root);
    }

    // ── 主机流记录运行态（`flows.status`）───────────────────────────
    //
    // 这是现场回答「为什么没有流数据」的第一站：agentd → 网关的 v1 报文是
    // `deny_unknown_fields` 的，自观测只能落本地文件，由 `diagnose` 直接读。
    // 五个分支各有各的处置（没跑过 / 文件坏了 / 有 last_error / 在采 / 停了），
    // 逐个钉住 —— 它们就是现场拿到的原话。

    fn flow_status_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("doctor-flow-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        dir
    }

    fn flow_status(
        collecting: bool,
        last_error: Option<&str>,
    ) -> crate::state_store::flows::FlowStatus {
        crate::state_store::flows::FlowStatus {
            schema_version: crate::state_store::flows::SCHEMA_VERSION.to_string(),
            updated_at: "2026-11-27T00:00:00Z".to_string(),
            collecting,
            planes: vec!["internet".to_string()],
            counters_by_plane: Default::default(),
            attach_path: "tcx".to_string(),
            kernel: "6.8.0-138-generic".to_string(),
            ifaces: vec!["eth0".to_string()],
            counters: crate::state_store::flows::FlowCounters {
                windows_sent: 42,
                late_dropped: 3,
                ..Default::default()
            },
            last_error: last_error.map(ToString::to_string),
        }
    }

    fn write_flow_status(
        dir: &std::path::Path,
        status: &crate::state_store::flows::FlowStatus,
    ) -> std::path::PathBuf {
        let path = crate::state_store::flows::path_for(dir);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("dir");
        std::fs::write(&path, serde_json::to_vec(status).expect("json")).expect("write");
        path
    }

    #[test]
    fn flows_check_fails_when_the_status_file_is_corrupt() {
        let dir = flow_status_dir("corrupt");
        let path = crate::state_store::flows::path_for(&dir);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("dir");
        std::fs::write(&path, b"{not json").expect("write");

        let check = flows_check_at(&path);
        assert_eq!(check.status, Status::Fail, "{}", check.title);
        assert!(check.title.contains("读不出来"), "{}", check.title);
        assert!(check.hint.expect("hint").contains("删掉它"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn flows_check_fails_on_last_error_even_while_collecting() {
        let dir = flow_status_dir("error");
        let path = write_flow_status(&dir, &flow_status(true, Some("cap_bpf: permission denied")));

        let check = flows_check_at(&path);
        // 采集器声称自己在采、但同时记了失败：失败优先（不能报 OK）。
        assert_eq!(check.status, Status::Fail, "{}", check.detail);
        assert!(check.detail.contains("cap_bpf"), "{}", check.detail);
        assert!(
            check.detail.contains("sent=42"),
            "计数也要一起看：{}",
            check.detail
        );
        assert!(check.hint.expect("hint").contains("cap_"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn flows_check_warns_when_collection_is_stopped() {
        let dir = flow_status_dir("idle");
        let path = write_flow_status(&dir, &flow_status(false, None));

        let check = flows_check_at(&path);
        assert_eq!(check.status, Status::Warn, "{}", check.detail);
        let hint = check.hint.expect("hint");
        // 三个最常见的「没在采」原因都要能对上。
        assert!(hint.contains("HostFlow"), "{hint}");
        assert!(hint.contains("file"), "{hint}");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn flows_check_renders_an_empty_interface_list_as_a_dash() {
        let dir = flow_status_dir("no-iface");
        let mut status = flow_status(false, None);
        status.ifaces.clear();
        let path = write_flow_status(&dir, &status);

        let check = flows_check_at(&path);
        assert!(
            check.detail.contains("ifaces=-"),
            "空列表不能渲染成 `ifaces=`：{}",
            check.detail
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// 格式版本对不上时**不解释**（Unknown，而不是 OK/Warn）：
    /// 字段语义可能已经变了，按本版的字段名继续渲染会给出一个“看着正常、口径已经错”的结论。
    #[test]
    fn flows_check_reports_an_unknown_schema_version_as_unknown() {
        let dir = flow_status_dir("schema");
        let mut status = flow_status(true, None);
        status.schema_version = "agentd.flow_status/v9".to_string();
        let path = write_flow_status(&dir, &status);

        let check = flows_check_at(&path);
        assert_eq!(check.status, Status::Unknown, "{}", check.detail);
        assert!(
            check.detail.contains("agentd.flow_status/v9"),
            "{}",
            check.detail
        );
        assert!(
            check
                .detail
                .contains(crate::state_store::flows::SCHEMA_VERSION),
            "要把本版能读的版本号一并说出来：{}",
            check.detail
        );
        assert!(
            check.hint.expect("hint").contains("cat"),
            "要点出现场直接看原文件"
        );
        std::fs::remove_dir_all(&dir).ok();
    }
}

//! 升级执行体（`wist-upgrader`）：把「让这台机器的 Agent 换到目标版本」真正做掉。
//!
//! ## 为什么与 agentd 同 crate、但**单独一个二进制**
//!
//! - 同 crate：升级要替换的正是 `wist-agentd` + `wist-exec` 这一对（它们**版本锁死**，错配会让
//!   执行类任务直接失败）。同一个 package 里的三个 bin 天然同版本，不存在「升级器与 agentd 版本
//!   对不上」这一类问题；同时它要复用 agentd 的配置加载、带信任锚的 HTTP 客户端、state 目录约定，
//!   分成独立 crate 就得把这些再抄一遍。
//! - 单独二进制：它必须能在 **agentd 被换掉的那个窗口里活着** —— 等新版起来、失败回滚。
//!   agentd 对 `wist-exec` 的每个子进程有完整生命周期控制（超时杀 / cancel / kill），
//!   所以**不能**把它塞进 `wist-exec`；它也不该进 agentd 自己的调度，而是以分离进程运行。
//!   Linux 上还要再进一步：由 agentd 把它包成一个**独立的 systemd 瞬态 unit** 拉起
//!   （见 [`spawn_upgrader`]）—— 否则 agentd 的 `KillMode=control-group` 会在
//!   `systemctl restart` 时按 cgroup 把它一起收走。
//!
//! ## 与 `install.sh` 的关系：同一份制品、同一套动作
//!
//! 升级不是另一条供应链：包还是那一个（网关缓存的同一份制品、同一个 sha256），动作还是那几步
//! （取包 → 校验摘要 → 按形态解包 → 先写 `.new` 再改名 → 重启常驻）。区别只有两点：
//! 升级的**来源**是网关自己的分发端点（由网关在派活时给出），以及升级必须**可回滚**。
//!
//! ## 这个模块只做「执行」，不做「决定」
//!
//! 「要不要升、升到哪一版」是控制面的事（一次性工作 + 动作目录）。执行体只保证：
//! 版本只会前进、摘要必须相符、换件是原子的、失败能回到原样。

use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::config::agent_config::AgentConfig;
use serde::{Deserialize, Serialize};
use wist_artifact::digest::{parse_digest, sha256_hex_bytes};
use wist_artifact::source::{ArtifactError, read_local_source, read_source_with_client};
use wist_artifact::version::{parse_version, version_is_newer};
use wist_shared::fs::{read_json, write_json_atomic};
use wist_shared::time::now_rfc3339;

use crate::control::enrollment::enrollment_http_client;
use crate::service::{LAUNCHD_LABEL, SERVICE_NAME};

/// 与 `wist-agentd` 同级发布的二进制：制品里必须都带上，换的时候**一起换**。
pub const AGENTD_BIN_NAME: &str = "wist-agentd";
pub const EXEC_BIN_NAME: &str = "wist-exec";
/// 本执行体自己也在制品里 —— 它也一起换（新版 agentd 下次会用新的升级器）。
pub const UPGRADER_BIN_NAME: &str = "wist-upgrader";

/// 升级进度/结果落盘（放 agentd 的 state 目录下）：agentd 重启后据此回报并识别「有一件在做」。
pub const UPGRADE_RECORD_FILE: &str = "upgrade.json";
/// 升级器的**心跳**文件：活着就持续写，agentd 据此判定「那个进程还在不在」。
///
/// 为什么不看升级记录的 `updated_at`：正常升级里有**合法的长静默**（`wait_ready` 默认等 60s、
/// 取包最多 300s），那段时间记录本来就不动。心跳是另一条持续在写的线，
/// 于是「60s 没动静」才真的等于「进程没了（被 kill / 卡死）」。
pub const UPGRADE_HEARTBEAT_FILE: &str = "upgrade.heartbeat";
/// 下载与暂存的子目录（放 state 下而不是 run 下：它要跨重启留着，便于事后取证）。
pub const UPGRADE_WORK_DIR: &str = "upgrade";
/// 换件后等新版起来的默认上限。
pub const DEFAULT_READY_WAIT: Duration = Duration::from_secs(60);
/// 心跳间隔：要明显小于 [`UPGRADER_DEAD_AFTER`]，否则任务调度抖动会被误判成死亡。
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(10);
/// 升级器多久没心跳就**当它死了**（被 kill / 崩溃 / 卡死）。
///
/// 为什么由 agentd 判：升级器是**分离进程**，agentd 对它有调度权、没有生命周期权。
/// 不判就会有件活永远占着「有升级在飞」这把互斥锁，之后再派升级都不做。
pub const UPGRADER_DEAD_AFTER: Duration = Duration::from_secs(60);
/// 取包超时：制品几十 MB，给足时间但不能无限等。
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(300);
/// 取包**大小**上限：制品几十 MB，这是远高于正常值的天花板。
///
/// 少了它，`response.bytes()` 是无界的 —— 一个坏掉的 / 被投毒的网关（或它重定向到的
/// 第三方）就能让 agentd 把内存吃光。
const MAX_PACKAGE_BYTES: u64 = 512 * 1024 * 1024;
/// 等新版起来的轮询间隔。
const READY_POLL_INTERVAL: Duration = Duration::from_secs(1);
/// 在解包目录里找二进制时最多往下走几层（制品常带一层 `wist-agentd-<ver>-<target>/`）。
const MAX_ARTIFACT_DEPTH: usize = 3;

/// 一次性工作里 `action = upgrade` 的参数形状（JSON）。
///
/// `package_url` / `package_sha256` 由网关在派活时按**当前分发端点**与**实际缓存制品**填入，
/// 而不是让运维手抄：摘要必须与真正会被分发出去的那份字节同源，否则升级会变成
/// 「谁写这个字段谁决定装什么」。
///
/// `target_version` **可省**（空串等同于没给）：版本本来就是「那份包里 agentd 自报的版本」，
/// 缺省时由升级器解包后从二进制读出来 —— 让运维手抄只会多一个「填错就 version_mismatch」的坑。
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct UpgradeSpec {
    #[serde(default)]
    pub target_version: Option<String>,
    pub package_url: String,
    pub package_sha256: String,
    /// 是否允许同版本/降级。默认 `false`：只前进。
    ///
    /// 守卫默认在最严的一侧：降级会真的把机器往回退，所以要**显式**在这里写 `true`，
    /// 而不是靠缺省字段静默放行（见 [`validate_request`] / [`resolve_target_version`]）。
    #[serde(default)]
    pub allow_downgrade: bool,
}

/// 一次升级请求：把工作参数与「本机现状」凑在一起。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpgradeRequest {
    /// 触发这次升级的一次性工作 id（结果要挂回它）。
    pub work_id: String,
    /// 目标版本：`Some` = 显式要求（必须与包内自报版本一致）；`None` = 由包决定。
    pub target_version: Option<String>,
    /// agentd 自报的版本（来自它自己的 `CARGO_PKG_VERSION`，不是从文件名猜的）。
    pub current_version: String,
    /// 要替换的 `wist-agentd` 路径（agentd 传自己的 `current_exe`）。
    pub agentd_bin: PathBuf,
    pub package_url: String,
    pub package_sha256: String,
    /// 是否允许同版本/降级。默认 `false`：只前进（见 [`validate_request`]）。
    pub allow_downgrade: bool,
}

impl UpgradeRequest {
    /// 与守护进程同级发布的执行器路径。
    pub fn exec_bin(&self) -> PathBuf {
        self.agentd_bin.with_file_name(EXEC_BIN_NAME)
    }

    /// 升级器自身路径（它也会被换）。
    pub fn upgrader_bin(&self) -> PathBuf {
        self.agentd_bin.with_file_name(UPGRADER_BIN_NAME)
    }
}

/// 重启手段。默认按平台推导，但允许显式给命令（联调、非常规安装）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestartPlan {
    /// 不重启（演练：只走到换件之前）。
    None,
    Command {
        program: String,
        args: Vec<String>,
    },
    /// Windows SCM 服务重启：**先停（等 `SERVICE_STOPPED`）再起**。
    ///
    /// 不能表示成 `sc.exe start <name>`：换件时旧进程还在运行，直接 start 会得到
    /// 1056（`ERROR_SERVICE_ALREADY_RUNNING`），新版本永远不会真正起来。
    WindowsService {
        name: String,
    },
}

/// 执行选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpgradeOptions {
    /// 只做到「准备好新件」，不落盘、不重启（第一次在真机上试的时候用）。
    pub dry_run: bool,
    pub ready_wait: Duration,
    pub restart: RestartPlan,
    /// 换件之后、重启之前对**已安装服务定义**做的事。
    ///
    /// 默认 `None`：单元测试 / 演练不应该碰本机的 `/etc/init` 或 `/etc/systemd`。
    /// 生产路径（`wist-upgrader --apply`）显式要求 `Nofile(SERVICE_NOFILE_LIMIT)`。
    pub service_definition: ServiceDefinitionPlan,
}

/// 换件后对服务定义的处理方式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ServiceDefinitionPlan {
    /// 不碰服务定义。
    #[default]
    None,
    /// 把已安装定义里的 nofile 抬到目标（只升不降；失败不影响升级成败）。
    Nofile(u64),
}

impl Default for UpgradeOptions {
    fn default() -> Self {
        Self {
            dry_run: true,
            ready_wait: DEFAULT_READY_WAIT,
            restart: RestartPlan::None,
            service_definition: ServiceDefinitionPlan::None,
        }
    }
}

/// 升级过程落盘的进度/结果。`step` + `status` 合起来回答「做到哪一步了、成没成」。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpgradeRecord {
    pub work_id: String,
    pub from_version: String,
    pub to_version: String,
    /// 走到/停在哪一步。
    pub step: String,
    /// `running` | `succeeded` | `failed` | `rolled_back`。
    pub status: String,
    /// 给人看的说明（失败原因原样带上）。
    pub detail: String,
    pub agentd_bin: String,
    pub updated_at: String,
}

impl UpgradeRecord {
    fn new(request: &UpgradeRequest) -> Self {
        Self {
            work_id: request.work_id.clone(),
            from_version: request.current_version.clone(),
            // 目标版本要等解包读到包内自报版本才能定；这里先落显式给的那个（可能为空）。
            to_version: request.target_version.clone().unwrap_or_default(),
            step: "validate".to_string(),
            status: "running".to_string(),
            detail: String::new(),
            agentd_bin: request.agentd_bin.display().to_string(),
            updated_at: now_rfc3339(),
        }
    }

    fn step(&mut self, step: &str) {
        self.step = step.to_string();
        self.updated_at = now_rfc3339();
    }

    fn finish(&mut self, status: &str, detail: impl Into<String>) {
        self.status = status.to_string();
        self.detail = detail.into();
        self.updated_at = now_rfc3339();
    }
}

/// 执行体的失败：给人看的原因 + 机器可读的短码（回报网关时只带短码与说明）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpgradeError {
    pub reason: &'static str,
    pub detail: String,
}

impl std::fmt::Display for UpgradeError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}: {}", self.reason, self.detail)
    }
}

impl std::error::Error for UpgradeError {}

fn fail(reason: &'static str, detail: impl Into<String>) -> UpgradeError {
    UpgradeError {
        reason,
        detail: detail.into(),
    }
}

/// 解析工作参数。形状不对就直接拒（宁可不升，也不要猜参数）。
///
/// `target_version` 可省：空串等同于「没给」，交给包内自报的版本决定（见
/// [`resolve_target_version`]）。
pub fn parse_spec(text: &str) -> Result<UpgradeSpec, UpgradeError> {
    let mut spec: UpgradeSpec = serde_json::from_str(text).map_err(|err| {
        fail(
            "spec_invalid",
            format!(
                "expected JSON {{\"package_url\":\"…\",\"package_sha256\":\"…\"}} (optional \"target_version\":\"…\"), got: {err}"
            ),
        )
    })?;
    if spec.package_url.trim().is_empty() {
        return Err(fail("spec_invalid", "package_url is empty"));
    }
    if spec
        .target_version
        .as_deref()
        .map(str::trim)
        .unwrap_or("")
        .is_empty()
    {
        spec.target_version = None;
    }
    Ok(spec)
}

/// 版本号拆成可比的分段（`0.1.4` → `[0,1,4]`）。带 `-pre` 后缀时只看前面的数字段。
///
/// 认不出来就返回 `None`：升级方向宁可拒绝，也不要拿字符串比较去猜大小。
///
/// 实现在**底座** crate `wist-artifact`（与「该不该升 / 是不是降级」同一口径）；中心、网关、
/// gwlinkd 将来都用它。旧的本地实现已删。
fn version_parts(value: &str) -> Option<Vec<u64>> {
    parse_version(value)
}

/// 摘要字段：允许 `sha256:` 前缀（管理面/模型里就是那个写法），但必须是 64 位裸 hex。
///
/// 口径（前缀 / 大小写 / 长度）在**底座** crate `wist-artifact`（与网关缓存、中心发布同一份）；
/// 这里只把它翻成 agentd 自己的错误码。
fn digest_hex(value: &str) -> Result<String, UpgradeError> {
    parse_digest(value).map_err(|_| {
        fail(
            "digest_invalid",
            format!("package_sha256 must be 64 hex chars, got {value:?}"),
        )
    })
}

fn validate_request(request: &UpgradeRequest) -> Result<(), UpgradeError> {
    if request.work_id.trim().is_empty() {
        return Err(fail("spec_invalid", "work_id is empty"));
    }
    // 与 `parse_spec` 同口径：空地址在这里就拒。少了这道，空地址会一路走到 `fetch_package`
    // 才以一条费解的 HTTP 错误暴露（而 `build_launch` 的路径不经过 `parse_spec`）。
    if request.package_url.trim().is_empty() {
        return Err(fail("spec_invalid", "package_url is empty"));
    }
    // 显式给了目标版本就先比一次（早失败）；没给就跳过 —— 它要等解包、读到包内
    // agentd 自报的版本才能比（见 `resolve_target_version`）。
    if let Some(target) = provided_target(request) {
        // 默认只前进；降级要**显式声明** `allow_downgrade` 才放行。
        if !request.allow_downgrade {
            ensure_newer(target, &request.current_version)?;
        }
    }
    digest_hex(&request.package_sha256)?;
    Ok(())
}

/// 请求里**显式给的**目标版本（空串当作没给）。
fn provided_target(request: &UpgradeRequest) -> Option<&str> {
    request
        .target_version
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

/// 「这次升级**被拒绝**」的原因短码：前提不满足，机器一动没动。
///
/// 与真失败（取包 / 解包 / 换件 / 重启）分开看：拒绝是**派发方与这台机器对不上**
/// （目标不比当前新、参数不对），换一台机器派同一件也一样被拒 —— 不是这台机器坏了。
///
/// 记录里 `detail` 由 [`UpgradeError`] 的 `Display` 写就，形如 `not_newer: …`，
/// 第一个 `:` 之前就是短码。
const REFUSAL_REASONS: &[&str] = &[
    "spec_invalid",
    "digest_invalid",
    "not_newer",
    "version_uncomparable",
    "version_mismatch",
];

/// 这条失败记录是「被拒绝」（什么都没改），还是真的升级失败。
///
/// 只认**开头那个短码**：说明里随手提到 `not_newer` 不算。
pub fn refusal_reason(detail: &str) -> Option<&str> {
    let code = detail.split(':').next().unwrap_or_default().trim();
    REFUSAL_REASONS.contains(&code).then_some(code)
}

/// 只前进：目标必须比当前运行版本新（降级与重装一律拒），且两者都得是点分数字。
fn ensure_newer(target: &str, current: &str) -> Result<(), UpgradeError> {
    match version_is_newer(target, current) {
        Some(true) => Ok(()),
        Some(false) => Err(fail(
            "not_newer",
            format!(
                "target {target} is not newer than running {current} (downgrade and reinstall are refused)"
            ),
        )),
        None => Err(fail(
            "version_uncomparable",
            format!("cannot compare {target} with {current} as dotted numeric versions"),
        )),
    }
}

/// 定下这次升级的**目标版本**：
///
/// * 显式给了就用它，但要求与包内 agentd 自报的版本**一致**（不一致 = 说的与装的是两回事）；
/// * 没给（常见）就**以包内自报的版本为准** —— 版本本来就是那份包里的版本;
///
/// 无论哪条，最后都要比当前运行版本新（只前进）—— 除非请求**显式声明**了
/// `allow_downgrade`（同版本/降级才放行；目标版本仍以包内自报为准，这里不改）。
fn resolve_target_version(
    request: &UpgradeRequest,
    reported: &str,
) -> Result<String, UpgradeError> {
    let target = match provided_target(request) {
        Some(target) => {
            if target != reported {
                return Err(fail(
                    "version_mismatch",
                    format!("package reports {reported:?}, target is {target:?}"),
                ));
            }
            target.to_string()
        }
        None => reported.to_string(),
    };
    // 默认只前进；降级要**显式声明** `allow_downgrade` 才放行。
    if !request.allow_downgrade {
        ensure_newer(&target, &request.current_version)?;
    }
    Ok(target)
}

fn verify_digest(bytes: &[u8], expected: &str) -> Result<(), UpgradeError> {
    let expected = digest_hex(expected)?;
    // 摘要算法在共享 crate（`ring`）——与网关缓存那份、中心发布那份同一个实现。
    let actual = sha256_hex_bytes(bytes);
    if actual != expected {
        return Err(fail(
            "digest_mismatch",
            format!("expected {expected}, got {actual}"),
        ));
    }
    Ok(())
}

/// 取包：`https://…` 走网关（带信任锚与 mTLS 客户端证书），`/abs/path` 直接读本机（联调与离线演练）。
///
/// 读字节这套**机制**（甄别路径 / URL、读完前拦大小超限）在**底座** crate `wist-artifact`，
/// 与网关缓存、中心发布同一份；这里只保留 agentd 的**策略与错误码**：
/// 超时 300s、上限 512 MiB、`package_too_large` / `package_unavailable`。
///
/// 本机路径分支**刻意不建 client**：联调 / 离线演练常在没有已签发身份、甚至没有 trust
/// bundle 的机器上跑，那边一旦要求 client，就把「能读本地文件」变成了读不了。
async fn fetch_package(config: &AgentConfig, source: &str) -> Result<Vec<u8>, UpgradeError> {
    let source = source.trim();
    // 「本地路径」要用平台的绝对路径判定，不能只看前导 `/`：
    // Windows 上是 `D:\\...` 或 UNC `\\\\server\\share`，只看 `/` 会把它们当成 URL 去请求。
    if Path::new(source).is_absolute() {
        return read_local_source(source, MAX_PACKAGE_BYTES).map_err(map_fetch_error);
    }
    // 网关的分发端点要 agent 身份：靠 `enrollment_http_client` 里挂上的客户端证书（mTLS）
    // 认证，不再有 bearer token。client 交给共享 crate，就是为了不把这层身份丢掉。
    let client = enrollment_http_client(config)
        .map_err(|err| fail("package_unavailable", format!("build http client: {err}")))?;
    read_source_with_client(&client, source, MAX_PACKAGE_BYTES, DOWNLOAD_TIMEOUT)
        .await
        .map_err(map_fetch_error)
}

/// 把共享 crate 的取包错误翻成 agentd 自己的码：`package_too_large` 单独一类（可操作：
/// 「你指的包太大」），其余「拿不到」统一归 `package_unavailable`。
fn map_fetch_error(err: ArtifactError) -> UpgradeError {
    match err {
        ArtifactError::TooLarge(detail) => fail("package_too_large", detail),
        other => fail("package_unavailable", other.to_string()),
    }
}

/// 制品里被认出来的一个二进制。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedBinary {
    pub name: String,
    pub path: PathBuf,
}

fn looks_gzipped(bytes: &[u8]) -> bool {
    bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b
}

/// zip 的本地文件头魔数（`PK\x03\x04`）：Windows 制品是 zip。
fn looks_zipped(bytes: &[u8]) -> bool {
    bytes.len() >= 4 && bytes[..4] == [0x50, 0x4b, 0x03, 0x04]
}

/// 给暂存件补执行位（`0755`）。
fn set_executable(path: &Path) -> Result<(), UpgradeError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(path)
            .map_err(|err| fail("staging_failed", format!("stat {}: {err}", path.display())))?
            .permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(path, perms)
            .map_err(|err| fail("staging_failed", format!("chmod {}: {err}", path.display())))?;
    }
    let _ = path;
    Ok(())
}

fn is_known_binary(name: &str) -> bool {
    matches!(
        binary_stem(name),
        AGENTD_BIN_NAME | EXEC_BIN_NAME | UPGRADER_BIN_NAME
    )
}

/// 去掉 Windows 的 `.exe` 后缀：制品里是 `wist-agentd.exe`，逻辑上仍是 `wist-agentd`。
///
/// 两个方向都要用：识别制品里的件（`is_known_binary`）、以及判断"三件是否齐"
/// （`brings`）。只在 Windows 制品上带后缀，Linux / macOS 上名字原样。
fn binary_stem(name: &str) -> &str {
    name.strip_suffix(".exe").unwrap_or(name)
}

/// 在解包目录里找已知二进制（制品常带一层 `wist-agentd-<ver>-<target>/`）。
fn find_binaries(root: &Path) -> Result<Vec<StagedBinary>, UpgradeError> {
    let mut found: Vec<StagedBinary> = Vec::new();
    let mut queue: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
    while let Some((dir, depth)) = queue.pop() {
        let entries = std::fs::read_dir(&dir)
            .map_err(|err| fail("artifact_invalid", format!("read {}: {err}", dir.display())))?;
        for entry in entries {
            let entry = entry.map_err(|err| {
                fail("artifact_invalid", format!("read {}: {err}", dir.display()))
            })?;
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            // 符号链接不认：`install` 会**跟随**它，把链接指向的东西（甚至制品之外的文件）
            // 当成本件装进去。已知件名上出现链接直接拒；其它链接与安装无关，跳过。
            if path.is_symlink() {
                if is_known_binary(&name) {
                    return Err(fail(
                        "artifact_invalid",
                        format!("{name} is a symlink ({})", path.display()),
                    ));
                }
                continue;
            }
            if path.is_dir() {
                if depth < MAX_ARTIFACT_DEPTH {
                    queue.push((path, depth + 1));
                }
                continue;
            }
            if is_known_binary(&name) {
                // 同名多份：制品有歧义（哪一份才是要装的？），正规产出不会这样 —— 拒，
                // 而不是「先遍历到谁就装谁」。
                if found
                    .iter()
                    .any(|item| binary_stem(&item.name) == binary_stem(&name))
                {
                    return Err(fail(
                        "artifact_invalid",
                        format!("artifact carries more than one {name}"),
                    ));
                }
                found.push(StagedBinary { name, path });
            }
        }
    }
    if !found
        .iter()
        .any(|item| binary_stem(&item.name) == AGENTD_BIN_NAME)
    {
        return Err(fail(
            "artifact_invalid",
            format!("{AGENTD_BIN_NAME} not found in the artifact"),
        ));
    }
    found.sort_by(|left, right| left.name.cmp(&right.name));
    Ok(found)
}

/// 把下载到的字节摊成可安装的二进制：tarball 解包，裸二进制就当作 `wist-agentd`。
///
/// 每次升级都**重建暂存目录**：上一次失败留下的半截文件绝不能被当成本次的件。
/// 升级**不许把机器变成混合版本**。两条一起看：
///
///   1. **制品形态**只能是两种之一：「三件齐全」（发布 tarball）或「只有 `wist-agentd`」
///      （网关内置的裸包）。带两件不带第三件不是任何正规产出，直接拒。
///   2. **盘上已有的件，制品必须也带了**：升级只装不删，制品没带的那个件会原样留着 ——
///      于是 agentd 换成了新版、它还是旧版，而升级器去换的正是 agentd 自己。
///
/// 为什么必须在换件**之前**拦：换完才发现就晚了（得回滚）。而**摘要校验拦不住**：
/// 网关按它自己缓存的那份字节算摘要，漏打包的包自己跟自己对得上。
///
/// 为什么不能只查制品形态：**裸包盖在三件套机器上**同样会留混合版本 ——
/// 制品的形态完全合法，问题出在「它与这台机器」的组合上。
fn check_upgrade_keeps_bin_directory_consistent(
    staged: &[StagedBinary],
    bin_dir: &Path,
) -> Result<(), UpgradeError> {
    let brings = |name: &str| staged.iter().any(|item| binary_stem(&item.name) == name);
    let exec = brings(EXEC_BIN_NAME);
    let upgrader = brings(UPGRADER_BIN_NAME);

    // 1) 制品形态：两个兄弟件要么都在，要么都不在。
    if exec != upgrader {
        return Err(fail(
            "artifact_invalid",
            format!(
                "the artifact carries {EXEC_BIN_NAME}={exec}, {UPGRADER_BIN_NAME}={upgrader}: \
                 a package must carry all three binaries, or only {AGENTD_BIN_NAME}"
            ),
        ));
    }
    // 2) 三件齐全：缺的那两件自己也换新，没有什么可挑的。
    if exec {
        return Ok(());
    }
    // 3) 只带 agentd：盘上不能已经有那两件 —— 升级只装不删，它们会留在旧版本。
    for name in [EXEC_BIN_NAME, UPGRADER_BIN_NAME] {
        if bin_dir.join(name).exists() {
            return Err(fail(
                "artifact_invalid",
                format!(
                    "{name} already exists in {}: the artifact must carry it too, \
                     otherwise the upgrade would leave it at the old version",
                    bin_dir.display()
                ),
            ));
        }
    }
    Ok(())
}

fn stage_package(bytes: &[u8], staging_dir: &Path) -> Result<Vec<StagedBinary>, UpgradeError> {
    if staging_dir.exists() {
        std::fs::remove_dir_all(staging_dir).map_err(|err| {
            fail(
                "staging_failed",
                format!("clear {}: {err}", staging_dir.display()),
            )
        })?;
    }
    std::fs::create_dir_all(staging_dir).map_err(|err| {
        fail(
            "staging_failed",
            format!("create {}: {err}", staging_dir.display()),
        )
    })?;

    // 三种形态：gzip tar（Linux/macOS 制品）、zip（Windows 制品）、裸二进制。
    // zip 必须**先**认出来：否则它会被当成"裸二进制"写成 wis t-agentd，后面自报版本直接失败。
    let zipped = looks_zipped(bytes);
    if !looks_gzipped(bytes) && !zipped {
        let path = staging_dir.join(AGENTD_BIN_NAME);
        std::fs::write(&path, bytes)
            .map_err(|err| fail("staging_failed", format!("write {}: {err}", path.display())))?;
        // 裸二进制也可能没带执行位（制品打包时丢掉）：不补的话下一步「让它自报版本」会失败。
        set_executable(&path)?;
        return Ok(vec![StagedBinary {
            name: AGENTD_BIN_NAME.to_string(),
            path,
        }]);
    }

    let archive = staging_dir.join(if zipped {
        "package.zip"
    } else {
        "package.tar.gz"
    });
    std::fs::write(&archive, bytes).map_err(|err| {
        fail(
            "staging_failed",
            format!("write {}: {err}", archive.display()),
        )
    })?;
    let unpacked = staging_dir.join("unpacked");
    std::fs::create_dir_all(&unpacked).map_err(|err| {
        fail(
            "staging_failed",
            format!("create {}: {err}", unpacked.display()),
        )
    })?;
    // 解包在进程内做，不依赖系统 `tar`：Windows Server 2016 没有内置 tar.exe
    // （Windows 10 1803 / Server 2019 才加入），服务进程的 PATH 也可能找不到它；
    // 升级器自己必须能解开制品，不能把这个前提留给客户机。
    if zipped {
        extract_zip(&archive, &unpacked)?;
    } else {
        extract_tar_gz(&archive, &unpacked)?;
    }
    let staged = find_binaries(&unpacked)?;
    // zip 不保留 Unix 执行位；统补一次（Windows 上是 no-op）。
    for item in &staged {
        set_executable(&item.path)?;
    }
    Ok(staged)
}

/// 解包后的总字节上限：防止恶意/损坏的压缩包在解压时把内存或磁盘吃光。
///
/// 压缩包本身最多 [`MAX_PACKAGE_BYTES`]（512 MiB），解包后允许 4 倍余量；正常三件套制品
/// 远小于这个值。
const MAX_UNPACKED_BYTES: u64 = MAX_PACKAGE_BYTES.saturating_mul(4);

fn add_unpacked_size(total: &mut u64, size: u64) -> Result<(), UpgradeError> {
    let next = total
        .checked_add(size)
        .ok_or_else(|| fail("staging_failed", "unpacked artifact size overflow"))?;
    if next > MAX_UNPACKED_BYTES {
        return Err(fail(
            "staging_failed",
            format!("unpacked artifact exceeds {MAX_UNPACKED_BYTES} bytes"),
        ));
    }
    *total = next;
    Ok(())
}

/// 解开 zip 制品（Windows 制品形态）。
///
/// 只写普通文件与目录：符号链接条目跳过（`find_binaries` 同样不允许已知件是 symlink）；
/// `enclosed_name` 拒绝 `../` 与绝对路径，防止 zip-slip。
fn extract_zip(archive: &Path, unpacked: &Path) -> Result<(), UpgradeError> {
    let file = std::fs::File::open(archive).map_err(|err| {
        fail(
            "staging_failed",
            format!("open {}: {err}", archive.display()),
        )
    })?;
    let mut zip = zip::ZipArchive::new(file).map_err(|err| {
        fail(
            "staging_failed",
            format!("open zip {}: {err}", archive.display()),
        )
    })?;
    let mut unpacked_bytes = 0u64;
    for index in 0..zip.len() {
        let mut entry = zip
            .by_index(index)
            .map_err(|err| fail("staging_failed", format!("read zip entry #{index}: {err}")))?;
        if entry.is_symlink() {
            let name = entry.name().to_string();
            let file_name = Path::new(&name)
                .file_name()
                .and_then(|value| value.to_str())
                .unwrap_or(&name);
            if is_known_binary(file_name) {
                return Err(fail(
                    "artifact_invalid",
                    format!("{name} is a symlink in the artifact"),
                ));
            }
            continue;
        }
        let Some(relative) = entry.enclosed_name() else {
            return Err(fail(
                "staging_failed",
                format!("zip entry escapes staging directory: {}", entry.name()),
            ));
        };
        let destination = unpacked.join(&relative);
        if entry.is_dir() {
            std::fs::create_dir_all(&destination).map_err(|err| {
                fail(
                    "staging_failed",
                    format!("create {}: {err}", destination.display()),
                )
            })?;
            continue;
        }
        if let Some(parent) = destination.parent() {
            std::fs::create_dir_all(parent).map_err(|err| {
                fail(
                    "staging_failed",
                    format!("create {}: {err}", parent.display()),
                )
            })?;
        }
        let remaining = MAX_UNPACKED_BYTES.saturating_sub(unpacked_bytes);
        let mut out = std::fs::File::create(&destination).map_err(|err| {
            fail(
                "staging_failed",
                format!("create {}: {err}", destination.display()),
            )
        })?;
        // 不单信头里的 size：按实际写出字节计数（上限 +1 用来发现越界）。
        let written = std::io::copy(
            &mut (&mut entry).take(remaining.saturating_add(1)),
            &mut out,
        )
        .map_err(|err| {
            fail(
                "staging_failed",
                format!("extract {}: {err}", destination.display()),
            )
        })?;
        if written > remaining {
            return Err(fail(
                "staging_failed",
                format!("unpacked artifact exceeds {MAX_UNPACKED_BYTES} bytes"),
            ));
        }
        unpacked_bytes += written;
    }
    Ok(())
}

/// 解开 gzip tar 制品（Linux/macOS 制品形态）。
///
/// 与 [`extract_zip`] 同样的安全边界：不落符号链接/硬链接，`unpack_in` 拒绝逃逸路径。
fn extract_tar_gz(archive: &Path, unpacked: &Path) -> Result<(), UpgradeError> {
    let file = std::fs::File::open(archive).map_err(|err| {
        fail(
            "staging_failed",
            format!("open {}: {err}", archive.display()),
        )
    })?;
    let decoder = flate2::read::GzDecoder::new(file);
    let mut archive = tar::Archive::new(decoder);
    let entries = archive
        .entries()
        .map_err(|err| fail("staging_failed", format!("read archive: {err}")))?;
    let mut unpacked_bytes = 0u64;
    for entry in entries {
        let mut entry =
            entry.map_err(|err| fail("staging_failed", format!("read tar entry: {err}")))?;
        let entry_type = entry.header().entry_type();
        let relative = entry
            .path()
            .map_err(|err| fail("staging_failed", format!("read tar path: {err}")))?
            .to_path_buf();
        if entry_type.is_symlink() || entry_type.is_hard_link() {
            if relative
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(is_known_binary)
            {
                return Err(fail(
                    "artifact_invalid",
                    format!("{} is a symlink in the artifact", relative.display()),
                ));
            }
            continue;
        }
        // 只落普通文件与目录；FIFO / 设备 / 稀疏等特殊条目直接跳过。
        if !(entry_type.is_file() || entry_type.is_dir()) {
            continue;
        }
        add_unpacked_size(&mut unpacked_bytes, entry.size())?;
        if !entry.unpack_in(unpacked).map_err(|err| {
            fail(
                "staging_failed",
                format!("extract {}: {err}", relative.display()),
            )
        })? {
            return Err(fail(
                "staging_failed",
                format!(
                    "tar entry escapes staging directory: {}",
                    relative.display()
                ),
            ));
        }
    }
    Ok(())
}

/// 版本号输出形如 `wist-agentd 0.1.3`，也可能只是 `0.1.3`：取最后一个**像版本号**的词。
///
/// 「像版本号」= **至少两段点分数字**（`0.1.11`）。只要求「含点」不够：输出里若在版本后面
/// 又跟了别的带点词（`…T16:05:49.090849Z` 这种时间戳也含点），会被误当版本 —— 而
/// [`version_parts`] 把时间戳读成 `[2026]`，于是「目标版本 = 2026」、`ensure_newer` 恒成立。
/// 找不到多段数字就当「没报版本」（`None`）：宁可拒升级，也不要猜。
fn parse_version_output(stdout: &str) -> Option<String> {
    stdout
        .split_whitespace()
        .rev()
        .find(|token| version_parts(token).is_some_and(|parts| parts.len() >= 2))
        .map(|token| token.trim().to_string())
}

/// 让包里的 agentd **自报版本**并返回 —— 这就是这次升级的目标版本。
///
/// 摘要对了不代表版本对（例如把旧包重新压了一遍），所以换件前要问一句「你到底自称哪一版」。
/// 调用方拿这个值去定目标版本（见 `resolve_target_version`），并等新版起来后与运行态对账。
fn verify_staged_agentd(staged: &[StagedBinary]) -> Result<String, UpgradeError> {
    let agentd = staged
        .iter()
        .find(|item| binary_stem(&item.name) == AGENTD_BIN_NAME)
        .ok_or_else(|| fail("artifact_invalid", "staged artifact has no wist-agentd"))?;
    let output = std::process::Command::new(&agentd.path)
        .arg("version")
        .output()
        .map_err(|err| {
            fail(
                "artifact_invalid",
                format!("run {} version: {err}", agentd.path.display()),
            )
        })?;
    if !output.status.success() {
        return Err(fail(
            "artifact_invalid",
            format!(
                "{} version exited with {}",
                agentd.path.display(),
                output.status
            ),
        ));
    }
    let reported =
        parse_version_output(&String::from_utf8_lossy(&output.stdout)).unwrap_or_default();
    if reported.trim().is_empty() {
        return Err(fail(
            "artifact_invalid",
            format!("{} did not report a version", agentd.path.display()),
        ));
    }
    Ok(reported)
}

/// 一件被换掉的二进制及其备份。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Backup {
    pub installed: PathBuf,
    pub backup: PathBuf,
    /// 换之前这个位置**有没有东西**：回滚时据此决定「放回旧件」还是「删掉新件」。
    /// 不能靠「备份文件在不在」推断：`.bak-<版本>` 是刻意保留的，_上一次_升级留下的备份
    /// 会让一个本来就不存在的文件看起来像「有过旧件」。
    pub existed: bool,
}

fn run_command(program: &str, args: &[String]) -> Result<(), UpgradeError> {
    let status = std::process::Command::new(program)
        .args(args)
        .status()
        .map_err(|err| fail("command_failed", format!("run {program}: {err}")))?;
    if !status.success() {
        return Err(fail(
            "command_failed",
            format!("{program} exited with {status}"),
        ));
    }
    Ok(())
}

/// 原子换件：备份现值 → 写 `.new` → 改名。
///
/// 为什么不原地覆盖：运行中的进程持有旧 inode，原地改写等于给「正在跑的那个」投毒；
/// 改名换的是 inode，运行中的进程不受影响，重启后自然拿到新件。
/// 换件：备份 → 落新件 → 原子换入（`install` + `mv`，不直接覆写正在跑的二进制）。
///
/// **失败时自己收尾**：换到一半出错，就把已经换掉的那几个放回去再返回错误。
/// 半套制品（agentd 新版 + exec 旧版）比整套旧版更危险，而调用方拿不到「换成功了哪几个」
/// （`Err` 里没有 `backups`），所以这副收尾只能在这里做。
fn install_binaries(
    staged: &[StagedBinary],
    bin_dir: &Path,
    current_version: &str,
    dry_run: bool,
) -> Result<Vec<Backup>, UpgradeError> {
    let mut backups = Vec::new();
    for item in staged {
        let installed = bin_dir.join(&item.name);
        let backup = bin_dir.join(format!("{}.bak-{current_version}", item.name));
        let new_path = bin_dir.join(format!("{}.new", item.name));
        // 先问「换之前有没有」，再动手 —— 动手之后这个判断就没了。
        let existed = installed.exists();
        if dry_run {
            backups.push(Backup {
                installed,
                backup,
                existed,
            });
            continue;
        }

        let attempt = (|| -> Result<(), UpgradeError> {
            if existed && !backup.exists() {
                std::fs::copy(&installed, &backup).map_err(|err| {
                    fail(
                        "install_failed",
                        format!("backup {}: {err}", installed.display()),
                    )
                })?;
            }
            // 先落到同目录的 `.new`（权限一并设好），再换入正式路径。
            // 不依赖外部 `install` / `mv`（Windows 上没有）：unix 覆盖运行中的二进制
            // 合法（旧 inode 由进程继续持有），Windows 见 [`place_binary`]。
            write_executable(&item.path, &new_path, "install_failed")?;
            place_binary(&new_path, &installed, "install_failed")
        })();

        if let Err(err) = attempt {
            // 换到一半失败：把**已经换掉的那几个**先放回去。否则盘上会留一个
            // 「agentd 是新版、exec 还是旧版」的半套制品 —— 两个件版本不一致正是
            // 「一起换」要防的事，而这一刻还没人知道。
            // 当前这个件没换成功（它还没进 `backups`），所以只回滚前面几个。
            let note = match restore_backups(&backups, bin_dir) {
                Ok(()) => "; already-replaced binaries were rolled back".to_string(),
                Err(rollback_err) => {
                    format!("; rollback of the already-replaced binaries failed: {rollback_err}")
                }
            };
            return Err(fail(err.reason, format!("{}{note}", err.detail)));
        }
        backups.push(Backup {
            installed,
            backup,
            existed,
        });
    }
    Ok(backups)
}

/// 把源文件写成目标位置的**可执行**副本（跨平台，不依赖外部工具）。
///
/// unix 上显式设 `0755`；Windows 不需要执行位。用于安装新件与回滚旧件。
fn write_executable(source: &Path, dest: &Path, reason: &'static str) -> Result<(), UpgradeError> {
    std::fs::copy(source, dest)
        .map_err(|err| fail(reason, format!("copy {}: {err}", source.display())))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dest, std::fs::Permissions::from_mode(0o755))
            .map_err(|err| fail(reason, format!("chmod {}: {err}", dest.display())))?;
    }
    Ok(())
}

/// 把 `staged` 放到正式路径 `installed`。
///
/// unix：`rename` 直接原子覆盖（旧 inode 由运行中的进程继续持有）。
/// Windows：**不能覆盖正在运行的映像**，先把现有件改名退场，再把新文件改名入位；
/// 若入位失败，尽力把退场件改名放回 —— 不让正式路径空着。
fn place_binary(staged: &Path, installed: &Path, reason: &'static str) -> Result<(), UpgradeError> {
    #[cfg(windows)]
    {
        let retired = retire_existing(installed, reason)?;
        if let Err(err) = std::fs::rename(staged, installed) {
            if let Some(retired) = retired {
                let _ = std::fs::rename(&retired, installed);
            }
            return Err(fail(
                reason,
                format!("place {}: {err}", installed.display()),
            ));
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        std::fs::rename(staged, installed)
            .map_err(|err| fail(reason, format!("place {}: {err}", installed.display())))
    }
}

/// 把已安装的件丢弃（回滚到「换之前本来没有」）：unix 直接删，Windows 只能改名退场。
fn discard_installed(installed: &Path, reason: &'static str) -> Result<(), UpgradeError> {
    #[cfg(windows)]
    {
        retire_existing(installed, reason).map(|_| ())
    }
    #[cfg(not(windows))]
    {
        if installed.is_file() {
            std::fs::remove_file(installed)
                .map_err(|err| fail(reason, format!("remove {}: {err}", installed.display())))?;
        }
        Ok(())
    }
}

/// Windows 的换件：**给正在运行的映像改名**，再把新文件放到正式路径。
///
/// 为什么不能像 unix 那样直接覆盖：Windows 不允许改写/删除正在映射的映像
/// （`ERROR_ACCESS_DENIED`），但 `MoveFile` 改名是允许的 —— 这是自升级器的通用一招。
/// 被改名的旧映像要等旧进程退出后才能删，所以留给下次启动清理。
#[cfg(windows)]
fn swap_binary_windows(new_file: &Path, installed: &Path) -> Result<(), UpgradeError> {
    place_binary(new_file, installed, "install_failed")
}

/// 把现存文件改名退场（Windows）：优先 `<name>.old`；若那份还被旧进程映射着，
/// 再换一个带序号的名字（仍以 `.old` 结尾，下次启动统一清理）。
/// 返回实际退场到的路径（本来没有文件时为 `None`）。
#[cfg(windows)]
fn retire_existing(
    installed: &Path,
    reason: &'static str,
) -> Result<Option<PathBuf>, UpgradeError> {
    if !installed.is_file() {
        return Ok(None);
    }
    let base = retired_path(installed);
    // 上一轮残留（旧进程已退出）能删就删；删不掉说明还有进程映射它，换序号名退场。
    let _ = std::fs::remove_file(&base);
    if std::fs::rename(installed, &base).is_ok() {
        return Ok(Some(base));
    }
    let name = installed
        .file_name()
        .map(|value| value.to_string_lossy().to_string())
        .unwrap_or_default();
    for attempt in 1..100 {
        let candidate = installed.with_file_name(format!("{name}.{attempt}.old"));
        if std::fs::rename(installed, &candidate).is_ok() {
            return Ok(Some(candidate));
        }
    }
    Err(fail(
        reason,
        format!(
            "retire {}: {}",
            installed.display(),
            std::io::Error::last_os_error()
        ),
    ))
}

/// 被换下来的旧映像文件名：`wist-agentd.exe` → `wist-agentd.exe.old`。
#[cfg(windows)]
fn retired_path(installed: &Path) -> PathBuf {
    let mut name = installed.file_name().unwrap_or_default().to_os_string();
    name.push(".old");
    installed.with_file_name(name)
}

/// 清理上次升级留下的 `*.old`（旧进程那时还映射着，删不掉）。
///
/// 启动时调用一次；删不掉只是留一份垃圾，不影响升级。
pub fn cleanup_retired_binaries(bin_dir: &Path) {
    #[cfg(windows)]
    if let Ok(entries) = std::fs::read_dir(bin_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().is_some_and(|ext| ext == "old") {
                let _ = std::fs::remove_file(&path);
            }
        }
    }
    #[cfg(not(windows))]
    let _ = bin_dir;
}

/// 回滚：把备份放回去（备份本身保留，事后要能取证）。
fn restore_backups(backups: &[Backup], bin_dir: &Path) -> Result<(), UpgradeError> {
    for backup in backups {
        if !backup.existed {
            // 换之前这个位置**本来就没有**（例如裸包装的机器升到三件套制品）：
            // 「回到原样」就是把它删掉，而不是去找一份不存在的备份。
            // 留一个没人核对过的新件，比什么都没有更危险。
            discard_installed(&backup.installed, "rollback_failed")?;
            continue;
        }
        if !backup.backup.is_file() {
            return Err(fail(
                "rollback_failed",
                format!("missing backup {}", backup.backup.display()),
            ));
        }
        let name = backup
            .installed
            .file_name()
            .map(|value| value.to_string_lossy().to_string())
            .unwrap_or_default();
        let new_path = bin_dir.join(format!("{name}.rollback"));
        write_executable(&backup.backup, &new_path, "rollback_failed")?;
        place_binary(&new_path, &backup.installed, "rollback_failed")?;
    }
    Ok(())
}

/// 新版「起来了」的判据：`state/agent_runtime.json` 里的 `version` 变成目标版本。
///
/// 为什么不另加一个新行为：agentd 每轮都在重写这份派生状态、里面本来就有版本，
/// 让它再写一个「我起来了」的标记文件，等于给同一个事实造两个来源。
fn running_version(state_dir: &Path) -> Option<String> {
    let path = state_dir.join(wist_shared::paths::AGENT_RUNTIME_FILE);
    let state: wist_contracts::agent_state::AgentRuntimeState = read_json(&path).ok()?;
    Some(state.version)
}

async fn wait_for_version(state_dir: &Path, target_version: &str, limit: Duration) -> bool {
    let deadline = std::time::Instant::now() + limit;
    loop {
        if running_version(state_dir).as_deref() == Some(target_version) {
            return true;
        }
        if std::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(READY_POLL_INTERVAL).await;
    }
}

fn store_record(state_dir: &Path, record: &UpgradeRecord) -> std::io::Result<()> {
    write_json_atomic(&state_dir.join(UPGRADE_RECORD_FILE), record)
}

/// 跳一次心跳（内容给人看“现在几点”，判新旧看的是文件时间戳 —— 就是 `touch` 的语义）。
pub fn touch_heartbeat(state_dir: &Path) -> std::io::Result<()> {
    write_json_atomic(&state_dir.join(UPGRADE_HEARTBEAT_FILE), &now_rfc3339())
}

/// 心跳还新不新。读不到心跳文件也算「没在跳」：没有证据就不能当成活着。
pub fn heartbeat_is_fresh(state_dir: &Path, now: std::time::SystemTime) -> bool {
    let Ok(modified) =
        std::fs::metadata(state_dir.join(UPGRADE_HEARTBEAT_FILE)).and_then(|meta| meta.modified())
    else {
        return false;
    };
    match now.duration_since(modified) {
        Ok(age) => age < UPGRADER_DEAD_AFTER,
        // 时间戳在未来（时钟回拨 / 跨机拷贝）：不拿它当死亡证据。
        Err(_) => true,
    }
}

/// 只要进程活着就每隔 [`HEARTBEAT_INTERVAL`] 写一次心跳。
///
/// 它跑在自己的任务里，所以**不管升级走到哪一步都在跳** —— 取包、解包、换件、等新版起来
/// 都不会留下让 agentd 误判的静默。
fn spawn_heartbeat(state_dir: PathBuf) {
    // 先**同步**跳一次再交给任务循环：从「记录写成 running」到「心跳任务第一次被调度」
    // 之间有一段窗口，agentd 若恰好在那时来看，会把一份陈旧（或缺席）的心跳当成
    // 「那个进程已经没了」。写一次是原子的，代价可以忽略。
    let _ = touch_heartbeat(&state_dir);
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(HEARTBEAT_INTERVAL).await;
            // 写失败只忽略：心跳是尽力而为的存活性信号，不该反过来把升级弄挂。
            let _ = touch_heartbeat(&state_dir);
        }
    });
}

/// 按平台给默认重启手段（系统级）。
///
/// 只做**重启**（定义不动）：换的是二进制，不是服务定义。
/// Windows 的重启手段：装了服务就交给 SCM（停 → 等 STOPPED → 起），没装就直接拉二进制。
#[cfg(windows)]
pub fn default_restart_plan() -> RestartPlan {
    let bin = std::env::current_exe().unwrap_or_default();
    crate::service::windows::restart_plan(&bin, Path::new("."))
}

/// 带上下文的 Windows 重启计划：知道「换好的二进制在哪、用哪份配置」。
#[cfg(windows)]
pub fn restart_plan_with_context(bin: &Path, config_dir: &Path) -> RestartPlan {
    crate::service::windows::restart_plan(bin, config_dir)
}

/// 纯映射：装了服务就交给 SCM 重启（停 → 等 STOPPED → 起）；没装就直接拉起新二进制。
///
/// 为什么不一律 `sc.exe start`：手工托管（前台跑、计划任务）的机器上没有服务，
/// 硬发 start 会让升级停在"换完件但没起来"；而装了服务的机器上直接 `start`
/// 在旧进程还活着时会返回 1056（`ERROR_SERVICE_ALREADY_RUNNING`），新件永远不运行。
/// 直接拉二进制还会**绕过 SCM** —— 之后再 stop 就找不到它了。
pub fn windows_restart_plan(
    service_installed: bool,
    service_name: &str,
    bin: &Path,
    config_dir: &Path,
) -> RestartPlan {
    if service_installed {
        return RestartPlan::WindowsService {
            name: service_name.to_string(),
        };
    }
    // 独立托管（手工跑 / 计划任务）：直接拉起**刚换好的**那个二进制，
    // 并且带上同一份 `--config-dir` —— 不带的话它会去用默认目录，
    // 看起来"起来了"，实际跑的是另一套配置。
    RestartPlan::Command {
        program: bin.display().to_string(),
        args: vec!["--config-dir".to_string(), config_dir.display().to_string()],
    }
}

/// unix 上重启只认服务管理器，与上下文无关。
#[cfg(not(windows))]
pub fn restart_plan_with_context(_bin: &Path, _config_dir: &Path) -> RestartPlan {
    default_restart_plan()
}

#[cfg(not(windows))]
pub fn default_restart_plan() -> RestartPlan {
    // 重启的必须是**这台机器上真正在管 agentd 的那个服务管理器**：CentOS 6 / RHEL 6
    // 没有 systemctl，写死 `systemctl restart` 会让「换完二进制重启」必失败，
    // 于是整个升级被误判失败并白白回滚。判定与 `service` 子命令共用一套。
    match crate::service::ServicePlatform::current() {
        Some(platform) => restart_plan_for(platform),
        // 非 Linux / macOS（目前不支持服务托管）：保持旧的 systemd 缺省，由调用方报错。
        None => restart_plan_for(crate::service::ServicePlatform::Systemd),
    }
}

/// 某个服务管理器重启 agentd 的命令（纯映射，便于单测逐个平台覆盖）。
///
/// upstart 0.6.5（RHEL 6）的 `initctl restart` 是有的，语义是先停后起；
/// 它会把 `post-stop exec sleep 5` 等完再返回（升级慢 5 秒，但重启确实发生了）。
fn restart_plan_for(platform: crate::service::ServicePlatform) -> RestartPlan {
    let (program, args) = match platform {
        crate::service::ServicePlatform::Systemd => (
            "systemctl",
            vec!["restart".to_string(), SERVICE_NAME.to_string()],
        ),
        crate::service::ServicePlatform::Upstart => (
            "initctl",
            vec!["restart".to_string(), SERVICE_NAME.to_string()],
        ),
        crate::service::ServicePlatform::Launchd => (
            "launchctl",
            vec![
                "kickstart".to_string(),
                "-k".to_string(),
                format!("system/{LAUNCHD_LABEL}"),
            ],
        ),
    };
    RestartPlan::Command {
        program: program.to_string(),
        args,
    }
}

fn run_restart(plan: &RestartPlan) -> Result<(), UpgradeError> {
    match plan {
        RestartPlan::None => Ok(()),
        RestartPlan::Command { program, args } => run_command(program, args),
        RestartPlan::WindowsService { name } => restart_windows_service(name),
    }
}

#[cfg(windows)]
fn restart_windows_service(name: &str) -> Result<(), UpgradeError> {
    crate::service::windows::restart_service(name).map_err(|err| {
        let detail = err.detail().clone().unwrap_or_else(|| err.to_string());
        fail("command_failed", detail)
    })
}

#[cfg(not(windows))]
fn restart_windows_service(_name: &str) -> Result<(), UpgradeError> {
    Err(fail(
        "command_failed",
        "windows service restart is not available on this platform",
    ))
}

/// 解析升级器自己的路径：`WARP_INSIGHT_UPGRADER_BIN` 覆盖 → 与 agentd 同级。
///
/// 与 `wist-exec` 的解析同一优先级（见 `runtime_entry::resolve_exec_bin`），只是**不再回退 PATH**：
/// 升级器与 agentd 是同一份制品里的两个件，必须挨着放（否则「一起换」这个前提就不成立）。
pub fn resolve_upgrader_bin() -> Result<PathBuf, String> {
    let env_override = std::env::var_os("WARP_INSIGHT_UPGRADER_BIN").map(PathBuf::from);
    let current_exe =
        std::env::current_exe().map_err(|err| format!("resolve current exe: {err}"))?;
    resolve_upgrader_bin_from(&current_exe, env_override.as_deref())
}

/// 兄弟件要**沿用 agentd 自己的扩展名**：Windows 上是 `.exe`。
///
/// 不沿用的话 `wist-agentd.exe` 的兄弟会算成 `wist-upgrader`（无后缀），文件明明在
/// 却报"找不到"——而这条错误会让一次性 `upgrade` 工作直接被拒。
fn exe_suffix(current_exe: &Path) -> String {
    current_exe
        .extension()
        .map(|ext| format!(".{}", ext.to_string_lossy()))
        .unwrap_or_default()
}

fn resolve_upgrader_bin_from(
    current_exe: &Path,
    env_override: Option<&Path>,
) -> Result<PathBuf, String> {
    let candidate = match env_override {
        Some(path) => (path.to_path_buf(), "WARP_INSIGHT_UPGRADER_BIN"),
        None => (
            current_exe.with_file_name(format!("{UPGRADER_BIN_NAME}{}", exe_suffix(current_exe))),
            "sibling of the running agentd",
        ),
    };
    if !candidate.0.is_file() {
        return Err(format!(
            "{UPGRADER_BIN_NAME} not found at {} ({})",
            candidate.0.display(),
            candidate.1
        ));
    }
    Ok(candidate.0)
}

/// 交给 agentd 去起的那条命令（只构造，不执行 —— 可测的部分与副作用分开）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpgradeLaunch {
    pub program: PathBuf,
    pub args: Vec<String>,
}

/// 构造拉起升级器的命令行。
///
/// 参数全部**显式**给（包括 `--bin`：默认值会猜成「升级器自己」，那就换错对象了），
/// 且一律带 `--apply`：预演是人在终端里做的事，agentd 派下来的活就是要求执行。
/// `--target-version` 只在**显式给了**时才传：不给就让升级器从包里自报的版本取。
pub fn build_launch(program: &Path, config_dir: &Path, request: &UpgradeRequest) -> UpgradeLaunch {
    let mut args = vec![
        "apply".to_string(),
        "--config-dir".to_string(),
        config_dir.display().to_string(),
        "--bin".to_string(),
        request.agentd_bin.display().to_string(),
        "--work-id".to_string(),
        request.work_id.clone(),
    ];
    if let Some(target) = provided_target(request) {
        args.push("--target-version".to_string());
        args.push(target.to_string());
    }
    // 降级是显式动作：只有请求声明了才把这条事实传给升级器（缺省不带 = 只前进）。
    if request.allow_downgrade {
        args.push("--allow-downgrade".to_string());
    }
    args.extend([
        "--current-version".to_string(),
        request.current_version.clone(),
        "--package-url".to_string(),
        request.package_url.clone(),
        "--package-sha256".to_string(),
        request.package_sha256.clone(),
        "--apply".to_string(),
    ]);
    UpgradeLaunch {
        program: program.to_path_buf(),
        args,
    }
}

/// 把升级器作为**分离进程**起起来（不等待、不随 agentd 退出而死），返回其 pid。
///
/// 为什么要自成会话：agentd 马上就会被这个进程换掉并重启，它必须在那个窗口里活着。
/// `setsid()` 能逃开**按会话/进程组**回收的服务管理器（launchd），但**逃不开 systemd 的
/// cgroup** —— `wist-agentd.service` 是 `KillMode=control-group`，`systemctl restart` 按 cgroup
/// 把整组进程一起收走。所以 Linux 上真正的入口是 [`spawn_upgrader`]（先包成独立瞬态 unit），
/// 本函数只作为它的退化路径（无 `systemd-run`）与 launchd 路径。
pub fn launch_detached(launch: &UpgradeLaunch, log_path: &Path) -> std::io::Result<u32> {
    if let Some(parent) = log_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)?;
    let log_err = log.try_clone()?;
    let mut command = std::process::Command::new(&launch.program);
    command
        .args(&launch.args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::from(log))
        .stderr(std::process::Stdio::from(log_err));
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // SAFETY: `setsid` 只动本进程的会话/进程组归属，不碰内存；子进程在 exec 前调用它
        // 是标准做法（daemonize 的第一步）。
        unsafe {
            command.pre_exec(|| {
                if libc::setsid() == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // DETACHED_PROCESS：不继承 agentd 的控制台/服务会话 —— 服务停掉时
        // 控制台一关会把同控制台的子进程一起带走，升级器必须在那个窗口里活着。
        // CREATE_NO_WINDOW：即使 agentd 跑在控制台里也不要弹出新窗口。
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(DETACHED_PROCESS | CREATE_NO_WINDOW);
    }
    let child = command.spawn()?;
    // 不 `wait`：它的生命周期比本次调用长得多（要活到新版 agentd 起来）。
    // 它退出时会短暂成为僵尸，旧 agentd 一死就由服务管理器收尸 —— 对一件稀有动作可接受。
    Ok(child.id())
}

/// systemd 瞬态 unit 名前缀：一眼能看出这是「一次升级」的进程。
const UPGRADER_UNIT_PREFIX: &str = "wist-upgrader-";

/// 瞬态 unit 名：unit 名只允许 `[A-Za-z0-9:_.-]`，`work_id` 里其余字符一律换成 `_`。
///
/// 用 `work_id`（而非随机名）是为了运维能直接 `systemctl status wist-upgrader-<id>` 找到它。
pub fn upgrader_unit_name(work_id: &str) -> String {
    let mut name = String::from(UPGRADER_UNIT_PREFIX);
    for ch in work_id.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, ':' | '_' | '.' | '-') {
            name.push(ch);
        } else {
            name.push('_');
        }
    }
    name
}

/// `systemd-run` 里**要新版本才认**的那几个参数，按主版本一次性定下来。
///
/// 老 systemd 收到不认识的赋值是**整条命令失败**（`Unknown assignment ...`），
/// 升级直接卡在「起不来」—— 比少一个锦上添花的参数严重得多。所以一律
/// 「新的才用，旧的就地降级」，且每个门槛都取**在发行版 man page 上核实过的下界**，
/// 不是凭印象的版本号：
///
/// - `--collect`：Debian 9（232）的 `systemd-run` 还没有，Ubuntu 18.04（237）有。
/// - `StandardOutput=append:`：Ubuntu 18.04（237）的 `systemd.exec` 只到 `file:`，
///   240 的提交才把 `append:` 接进 `systemd-run` 的属性白名单。
/// - 瞬态 unit 的 `EnvironmentFile=` / `SyslogIdentifier=`：228 才进属性白名单；
///   RHEL / CentOS 7 的 219 传了就是 `Unknown assignment EnvironmentFile=...`，
///   整条 `systemd-run` 直接失败（2026-12-01 现场：CentOS 7.9 + systemd 219 + agentd 0.47.0）。
///
/// 刻意**没有** `--service-type=exec`：`Type=exec` 在 232 / 237 / 239 的 man page 上都还没有
/// （`Type=` 只到 `idle`），具体从哪版起才认说不准 —— 而传一个不认的值是整条 `systemd-run`
/// 失败，比少这条严重得多。少它的代价只是「execve 失败时晚一个心跳周期才判死」：
/// 升级器二进制在派发前已经查过存在（见 [`resolve_upgrader_bin`]），这条路径本来就极窄。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg(any(target_os = "linux", test))]
struct SystemdCapabilities {
    /// `StandardOutput=append:` / `StandardError=append:`（systemd 240+）。
    /// 旧版能用的只有 `file:`，而它是**截断**写（每次升级都会清掉上一次的日志），
    /// 所以干脆不传：输出进 journal，靠 `SyslogIdentifier` 定位。
    log_append: bool,
    /// `--collect`（`CollectMode=`，systemd 237+）：退出即清，不留下 failed unit。
    collect: bool,
    /// 瞬态 unit 的 `EnvironmentFile=` / `SyslogIdentifier=`（systemd 228+）。
    /// 更老的（219 就是）先把 `agentd.env` 在本地读出来，逐个用 `--setenv=` 带过去。
    transient_exec_props: bool,
}

#[cfg(any(target_os = "linux", test))]
impl SystemdCapabilities {
    fn for_version(major: u32) -> Self {
        Self {
            log_append: major >= 240,
            collect: major >= 237,
            transient_exec_props: major >= 228,
        }
    }

    /// 版本探测不到时的最保守一套：只留 systemd 很早就有、任何能跑 `systemd-run`
    /// 的机器都认的参数（`--unit` / `--property` / `--setenv` / `--`）。
    fn legacy() -> Self {
        Self {
            log_append: false,
            collect: false,
            transient_exec_props: false,
        }
    }
}

/// 从 `systemctl --version` 的首行（`systemd 219` / `systemd 255 (255.4-1ubuntu8)`）取主版本。
#[cfg(any(target_os = "linux", test))]
fn parse_systemd_major(report: &str) -> Option<u32> {
    let line = report.lines().next()?;
    let mut tokens = line.split_whitespace();
    tokens.next()?;
    let version = tokens.next()?;
    let digits: String = version
        .chars()
        .take_while(|ch: &char| ch.is_ascii_digit())
        .collect();
    digits.parse().ok()
}

/// 探测本机 systemd 的版本能力（每种能力各自降级，不整体押一个高版本）。
#[cfg(target_os = "linux")]
fn systemd_capabilities() -> SystemdCapabilities {
    let report = std::process::Command::new("systemctl")
        .arg("--version")
        .output()
        .ok()
        .filter(|output| output.status.success())
        .map(|output| String::from_utf8_lossy(&output.stdout).into_owned());
    capabilities_from_report(report.as_deref())
}

/// 版本报告 → 能力（纯函数，便于单测）。
///
/// 探测不到（`systemctl` 不在 `PATH`）或读不懂时一律退最保守的一套：
/// 赌一个高版本，输掉的是「升级能不能起得来」。
#[cfg(any(target_os = "linux", test))]
fn capabilities_from_report(report: Option<&str>) -> SystemdCapabilities {
    report
        .and_then(parse_systemd_major)
        .map(SystemdCapabilities::for_version)
        .unwrap_or_else(SystemdCapabilities::legacy)
}

/// 把升级器包进一个**独立的 systemd 瞬态 unit**（纯构造，便于单测）。
///
/// 为什么必须独立成 unit：`wist-agentd.service` 用 `KillMode=control-group`，`systemctl restart`
/// 是按 **cgroup** 回收进程的；升级器是 agentd 的子进程，`setsid()` 只换会话、换不掉 cgroup，
/// 于是会被这次 restart 一起杀掉（记录停在 `restart`，心跳断 60s 后即被判死）。
/// 拉成瞬态 unit 后它自带一个新 cgroup，restart 收不到它，`wait_ready` 才有机会跑完并上报成功。
#[cfg(any(target_os = "linux", test))]
fn build_systemd_run_launch(
    inner: &UpgradeLaunch,
    unit_name: &str,
    log_path: &Path,
    env_file: &Path,
    env_vars: &[(String, String)],
    caps: SystemdCapabilities,
) -> UpgradeLaunch {
    let mut args = Vec::new();
    args.push(format!("--unit={unit_name}"));
    // 退出即清（成功失败都清）：留着同名 unit 会让下一次同 work_id 的升级起不来。
    if caps.collect {
        args.push("--collect".to_string());
    }
    // 日志仍去 agentd 那份文件（与不包 unit 时一致，运维不用换地方找）。
    // `append:` 是 systemd 240 才有的；老版本不认这个赋值，整条 systemd-run 会失败，
    // 于是这里干脆不传 —— 输出按默认进 journal，靠下面的 `SyslogIdentifier` 定位。
    if caps.log_append {
        let log = systemd_property_path_escape(&log_path.display().to_string());
        args.push(format!("--property=StandardOutput=append:{log}"));
        args.push(format!("--property=StandardError=append:{log}"));
    }
    // 瞬态 unit 跑在 systemd 给的干净环境里，**不继承** agentd 的进程环境；长期环境变量
    // （代理等）得显式带过去。
    //
    // `EnvironmentFile=` 到 systemd 228 才进瞬态 unit 的属性白名单，219（RHEL / CentOS 7）
    // 传了就是 `Unknown assignment ...`；此时由调用方先按数据语义读好 `agentd.env`，
    // 这里逐个用 `--setenv=` 带过去（`--setenv` 212 起就有，219 上核实过）。
    //
    // **值按字面传，不转义 `%`**：transient unit 的 `Environment=` 在 manager 里是原样
    // 合进 ExecContext 的（v219 - v228 的 dbus-execute.c 都是 `strv_env_merge`，没有
    // `unit_full_printf`），转成 `%%` 反而会把口令 / URL 里的百分号写坏。
    // systemd 会顺手把同一个值写进 drop-in，但那份只会在 daemon-reload 时重新解析，
    // 改不了已经在跑的升级器进程的环境。
    if caps.transient_exec_props {
        let env = systemd_property_path_escape(&env_file.display().to_string());
        args.push(format!("--property=EnvironmentFile=-{env}"));
    } else {
        for (key, value) in env_vars {
            args.push(format!("--setenv={key}={value}"));
        }
    }
    // 同一个门槛（228）：没有 `EnvironmentFile` 的旧版也没有 `SyslogIdentifier`。
    if caps.transient_exec_props {
        args.push(format!("--property=SyslogIdentifier={unit_name}"));
    }
    // `--` 把 systemd-run 的选项与要跑的命令分开，命令原样跟在后面。
    args.push("--".to_string());
    args.push(systemd_exec_escape(&inner.program.display().to_string()));
    args.extend(inner.args.iter().map(|arg| systemd_exec_escape(arg)));
    UpgradeLaunch {
        program: PathBuf::from("systemd-run"),
        args,
    }
}

/// 读 `agentd.env`，按 systemd `EnvironmentFile` 的**数据语义**取 `KEY=VALUE`。
///
/// 文件可缺失（与 `EnvironmentFile=-...` 同语义）；读不出来就当没有变量 ——
/// 升级本身不依赖这些变量，丢的只是代理之类长期设置。
#[cfg(any(target_os = "linux", test))]
fn read_env_vars(path: &Path) -> Vec<(String, String)> {
    match std::fs::read(path) {
        // 不因为文件里有一行非 UTF-8（比如 Latin-1 注释）就把整份变量丢掉：
        // 代理之类的键值都是 ASCII，lossy 后保留的部分仍然可用。
        Ok(bytes) => parse_env_assignments(&String::from_utf8_lossy(&bytes)),
        Err(_) => Vec::new(),
    }
}

/// 纯解析（便于单测）：空行 / `#` 注释 / 没有 `=` 的行跳过，键必须是合法环境变量名，
/// 值外层的一对引号去掉。**不执行**文件内容（与 systemd / upstart 脚本同一契约）。
///
/// 重复键按 systemd 的 `strv_env_set` 语义**后值覆盖**（保留首次出现的位置）。
#[cfg(any(target_os = "linux", test))]
fn parse_env_assignments(text: &str) -> Vec<(String, String)> {
    let mut vars: Vec<(String, String)> = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        if !is_env_name(key) {
            continue;
        }
        let value = unquote(value.trim()).to_string();
        if let Some(existing) = vars.iter_mut().find(|(existing, _)| existing == key) {
            existing.1 = value;
        } else {
            vars.push((key.to_string(), value));
        }
    }
    vars
}

/// 环境变量名：首字符字母或 `_`，其余字母 / 数字 / `_`（与 systemd 的校验一致）。
#[cfg(any(target_os = "linux", test))]
fn is_env_name(name: &str) -> bool {
    let mut chars = name.chars();
    matches!(chars.next(), Some(ch) if ch == '_' || ch.is_ascii_alphabetic())
        && chars.all(|ch| ch == '_' || ch.is_ascii_alphanumeric())
}

/// 去掉值外层的一对引号（`"..."` / `'...'`）；不成对就原样返回。
#[cfg(any(target_os = "linux", test))]
fn unquote(value: &str) -> &str {
    let bytes = value.as_bytes();
    if bytes.len() >= 2
        && ((bytes[0] == b'"' && bytes[bytes.len() - 1] == b'"')
            || (bytes[0] == b'\'' && bytes[bytes.len() - 1] == b'\''))
    {
        &value[1..value.len() - 1]
    } else {
        value
    }
}

/// 命令（会被当成 `ExecStart`）里不该被服务管理器展开的字符要转义：
/// `$`→`$$`（环境变量展开）、`%`→`%%`（specifier 展开）。
///
/// 不转义的话，URL 里的百分号编码（如 `%2F`）会被当成 specifier 吞掉，`$` 会被当变量展开 ——
/// 而走 [`launch_detached`] 时这些参数是逐字传的，两条路径的语义必须一致。
#[cfg(any(target_os = "linux", test))]
fn systemd_exec_escape(arg: &str) -> String {
    arg.replace('$', "$$").replace('%', "%%")
}

/// unit 属性里的路径只做 specifier 转义（`%`→`%%`）。
///
/// 属性值不做 `$` 展开，所以**不能**顺手把 `$` 也转了（那会把一个 `$` 写成两个）——
/// 只转 `%`。这也跟 unit 文件里对 `EnvironmentFile=` / `StandardOutput=` 路径的处理一致。
#[cfg(any(target_os = "linux", test))]
fn systemd_property_path_escape(value: &str) -> String {
    value.replace('%', "%%")
}

/// 拉起升级器，并保证它能**活过**紧接着的 `systemctl restart wist-agentd`。
///
/// 只有「systemd 真的在跑」才包成独立瞬态 unit（见 [`build_systemd_run_launch`]）；
/// upstart（CentOS 6 / RHEL 6）、容器里没有 systemd、以及 macOS（launchd 按进程组回收，
/// `setsid` 已足够）都沿用 [`launch_detached`]。返回一个用于日志的句柄：瞬态 unit 名，或分离进程的 pid。
pub fn spawn_upgrader(
    launch: &UpgradeLaunch,
    log_path: &Path,
    work_id: &str,
    env_file: &Path,
) -> Result<String, String> {
    #[cfg(target_os = "linux")]
    {
        if let Some(parent) = log_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|err| format!("create log dir: {err}"))?;
        }
        // 关键判定：不是「有没有 systemd-run 这个命令」，而是「systemd 在不在管这台机器」
        // （判据与 `service manage` 选平台时同一条，理由见 `service::systemd_running`）。
        // 判错方向会把一台 upstart 机器当成 systemd 机器：systemd-run 能起、立刻失败，
        // 而本该走通的分离进程路径一次都没试。
        if crate::service::systemd_running() {
            let unit = upgrader_unit_name(work_id);
            let caps = systemd_capabilities();
            // 旧版 systemd 不认瞬态 unit 的 `EnvironmentFile=`：先在本地按数据语义读出
            // `agentd.env`，由构造器逐个用 `--setenv=` 带过去。新版仍然交给 systemd 自己读
            // （文件缺失 / 写错时的行为与 agentd 服务定义完全一致）。
            // 差异只在一处：旧版是**拉起时读一次**，之后改文件不会影响本次升级。
            let env_vars = if caps.transient_exec_props {
                Vec::new()
            } else {
                read_env_vars(env_file)
            };
            let wrapped =
                build_systemd_run_launch(launch, &unit, log_path, env_file, &env_vars, caps);
            match std::process::Command::new(&wrapped.program)
                .args(&wrapped.args)
                .output()
            {
                // 起 unit 成功即返回：`systemd-run` 只是个 D-Bus 客户端，立刻退出；升级器在那个
                // 瞬态 unit 里继续跑（不等它：它的生命周期比本次调用长得多）。
                Ok(output) if output.status.success() => return Ok(unit),
                // `systemd-run` 在，但没起起来（权限 / 总线不可达 / 重名）：如实报错，绝不确认这活。
                Ok(output) => {
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    let detail = if stderr.trim().is_empty() {
                        format!("exit status {}", output.status)
                    } else {
                        stderr.trim().to_string()
                    };
                    return Err(format!("systemd-run {unit}: {detail}"));
                }
                // systemd 在跑却没有 systemd-run：退回到分离进程。
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(format!("run systemd-run: {err}")),
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (work_id, env_file);
    launch_detached(launch, log_path)
        .map(|pid| pid.to_string())
        .map_err(|err| format!("launch {}: {err}", launch.program.display()))
}

/// 执行一次升级，并把进度/结果落盘。
///
/// 返回值同时已经写进 `<state_dir>/upgrade.json`（写失败只记在返回值的 detail 里，
/// 不让「记不上账」把升级本身判成失败）。
pub async fn apply(
    config: &AgentConfig,
    request: &UpgradeRequest,
    options: &UpgradeOptions,
) -> UpgradeRecord {
    let state_dir = PathBuf::from(&config.paths.state_dir);
    // 心跳跟本次进程同生共死：不需要收尾，进程一走心跳自然就旧了。
    spawn_heartbeat(state_dir.clone());
    let mut record = UpgradeRecord::new(request);
    match apply_inner(config, request, options, &state_dir, &mut record).await {
        Ok(()) => {
            // 成功路径也要保留 `detail`：`service_definition` 非致命步的结论
            // （`definition=updated|already|not_ours|failed`）要能被控制面看到。
            let detail = std::mem::take(&mut record.detail);
            record.finish("succeeded", detail);
        }
        Err(err) => {
            // 回滚过的结果与「纯失败」必须分开：前者机器已经回到原样，后者可能停在中间态。
            let status = if record.status == "rolled_back" {
                "rolled_back"
            } else {
                "failed"
            };
            record.finish(status, err.to_string());
        }
    }
    if let Err(err) = store_record(&state_dir, &record) {
        let note = format!("; record store failed: {err}");
        record.detail.push_str(&note);
    }
    record
}

async fn apply_inner(
    config: &AgentConfig,
    request: &UpgradeRequest,
    options: &UpgradeOptions,
    state_dir: &Path,
    record: &mut UpgradeRecord,
) -> Result<(), UpgradeError> {
    record.step("validate");
    validate_request(request)?;

    let staging_dir = state_dir.join(UPGRADE_WORK_DIR);
    record.step("fetch");
    // 每一步都落盘，不只开头那一条：agentd 每 tick 读这份记录来更新本机工作视图，
    // 它也是「升级进行中、不许再派第二件」的唯一依据 —— 进程活着却不落盘，外面就没人知道。
    // 更重要的是「判死」要报「停在哪一步」：`step` 只在内存里推进的话，进程被 kill / 掉电后
    // 留下的记录永远停在「fetch」，判死说明会把「换到一半」误说成「还没开始」。
    let _ = store_record(state_dir, record);
    let bytes = fetch_package(config, &request.package_url).await?;

    record.step("verify_digest");
    let _ = store_record(state_dir, record);
    verify_digest(&bytes, &request.package_sha256)?;

    record.step("stage");
    let _ = store_record(state_dir, record);
    let staged = stage_package(&bytes, &staging_dir)?;

    record.step("verify_artifact");
    let _ = store_record(state_dir, record);
    // 让包里的 agentd 自报版本 —— **目标版本以它为准**（没显式给就是它）；
    // 显式给了则要求两者一致（说的与装的是两回事就拒）。
    let reported = verify_staged_agentd(&staged)?;
    let target_version = resolve_target_version(request, &reported)?;
    record.to_version = target_version.clone();
    let _ = store_record(state_dir, record);
    // 制品本身没问题，还要看它与**这台机器**组合起来能不能落地（见函数注释）——
    // 与「验制品」同一步：都是换件之前的体检，都只读不写。
    let bin_dir = request
        .agentd_bin
        .parent()
        .ok_or_else(|| {
            fail(
                "install_failed",
                format!("no parent directory for {}", request.agentd_bin.display()),
            )
        })?
        .to_path_buf();
    check_upgrade_keeps_bin_directory_consistent(&staged, &bin_dir)?;

    record.step("install");
    let _ = store_record(state_dir, record);
    let backups = install_binaries(&staged, &bin_dir, &request.current_version, options.dry_run)?;
    if options.dry_run {
        return Ok(());
    }

    // 服务定义的 nofile 迁移：**非致命**。写失败不回滚二进制 —— 否则刚装上的新
    // `wist-upgrader` 会被一起换回旧版，下次升级又跑旧逻辑，这个修复永远落不了地。
    // 必须放在 `restart` 之前：upstart 要先 `initctl reload-configuration` 才会读到新定义。
    if let ServiceDefinitionPlan::Nofile(target) = options.service_definition {
        record.step("service_definition");
        let _ = store_record(state_dir, record);
        let outcome = crate::service::ensure_nofile_limit(target);
        if !record.detail.is_empty() {
            record.detail.push_str("; ");
        }
        record.detail.push_str(&format!("definition={outcome}"));
    }

    record.step("restart");
    let _ = store_record(state_dir, record);
    if let Err(err) = run_restart(&options.restart) {
        // 换件已经发生但没重启：先回滚，否则机器上会留一个「装着新版、跑着旧版」的中间态。
        let rollback = restore_backups(&backups, &bin_dir).err();
        let retry = run_restart(&options.restart).err();
        // `rolled_back` 的含义是「机器已回到原样」—— **回退真成了**才敢这么写。
        // 回退也失败就落成 `failed`：控制面该看到的是「这台机器停在一个说不清的状态」，
        // 而不是一个听起来很干净的「已回滚」。
        if rollback.is_none() {
            record.status = "rolled_back".to_string();
        }
        return Err(fail(
            "restart_failed",
            format!(
                "{err}{}{}",
                rollback
                    .map(|err| format!("; rollback failed: {err}"))
                    .unwrap_or_default(),
                retry
                    .map(|err| format!("; restart after rollback failed: {err}"))
                    .unwrap_or_default(),
            ),
        ));
    }

    record.step("wait_ready");
    let _ = store_record(state_dir, record);
    if !wait_for_version(state_dir, &target_version, options.ready_wait).await {
        let rollback = restore_backups(&backups, &bin_dir).err();
        let retry = run_restart(&options.restart).err();
        // 同 `restart` 那条：回退没成就不算 `rolled_back`。
        if rollback.is_none() {
            record.status = "rolled_back".to_string();
        }
        return Err(fail(
            "not_ready",
            format!(
                "new version did not report {} within {:?}{}{}",
                target_version,
                options.ready_wait,
                rollback
                    .map(|err| format!("; rollback failed: {err}"))
                    .unwrap_or_default(),
                retry
                    .map(|err| format!("; restart after rollback failed: {err}"))
                    .unwrap_or_default(),
            ),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    use crate::config::agent_config::{
        AgentConfig, AgentSection, ControlPlaneSection, PathsSection,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use wist_contracts::agent_state::{AgentRuntimeState, RuntimeMode};

    use super::*;

    fn temp_dir(label: &str) -> PathBuf {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("wist-upgrade-{label}-{suffix}"));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    /// 拒绝（目标不比当前新、参数不对）与真失败必须能分开：前者机器一动没动。
    #[cfg(unix)]
    #[test]
    fn refusal_reasons_are_not_failures() {
        for code in REFUSAL_REASONS {
            let detail = format!("{code}: something");
            assert_eq!(refusal_reason(&detail), Some(*code), "{detail}");
        }
        // 真失败：取包 / 解包 / 换件 / 重启。
        for detail in [
            "package_unavailable: connect refused",
            "artifact_invalid: staged artifact has no wist-agentd",
            "staging_failed: write /var/lib/wist-agentd/upgrade/x",
            "command_failed: run mv: permission denied",
            "",
        ] {
            assert_eq!(refusal_reason(detail), None, "{detail}");
        }
        // 只认开头那个短码：说明里提到 not_newer 不算。
        assert_eq!(
            refusal_reason("package_unavailable: not_newer mentioned in passing"),
            None
        );
    }

    fn config_with_state(state_dir: &Path) -> AgentConfig {
        let mut config = AgentConfig::new(
            AgentSection::default(),
            ControlPlaneSection::default(),
            PathsSection::default(),
            Default::default(),
        );
        config.paths.state_dir = state_dir.display().to_string();
        config
    }

    fn request(agentd_bin: PathBuf) -> UpgradeRequest {
        UpgradeRequest {
            work_id: "work-upgrade-1".to_string(),
            target_version: Some("0.1.4".to_string()),
            current_version: "0.1.3".to_string(),
            agentd_bin,
            package_url: "/nonexistent/package.tar.gz".to_string(),
            package_sha256: "0".repeat(64),
            allow_downgrade: false,
        }
    }

    /// 一个「自称某个版本」的假 agentd（脚本），供 artifact 校验用。
    #[cfg(unix)]
    fn fake_agentd(dir: &Path, reported_version: &str) -> PathBuf {
        let path = dir.join(AGENTD_BIN_NAME);
        fs::write(
            &path,
            format!("#!/bin/sh\necho \"wist-agentd {reported_version}\"\n"),
        )
        .expect("write fake agentd");
        let mut perms = fs::metadata(&path).expect("metadata").permissions();
        std::os::unix::fs::PermissionsExt::set_mode(&mut perms, 0o755);
        fs::set_permissions(&path, perms).expect("chmod");
        path
    }

    #[test]
    fn parse_spec_reads_the_three_fields() {
        let spec = parse_spec(
            r#"{"target_version":"0.1.4","package_url":"https://gw/api/v1/agent/packages/current","package_sha256":"sha256:abc"}"#,
        )
        .expect("parse");
        assert_eq!(spec.target_version.as_deref(), Some("0.1.4"));
        assert_eq!(spec.package_url, "https://gw/api/v1/agent/packages/current");
        assert_eq!(spec.package_sha256, "sha256:abc");
    }

    #[test]
    fn parse_spec_explains_the_expected_shape() {
        let err = parse_spec("0.1.4").expect_err("garbage must fail");
        assert_eq!(err.reason, "spec_invalid");
        assert!(err.detail.contains("target_version"), "{err}");
    }

    #[test]
    fn validate_refuses_downgrade_and_reinstall() {
        let dir = temp_dir("validate-downgrade");
        for (target, current) in [("0.1.3", "0.1.3"), ("0.1.2", "0.1.3")] {
            let mut request = request(dir.join(AGENTD_BIN_NAME));
            request.target_version = Some(target.to_string());
            request.current_version = current.to_string();
            let err = validate_request(&request).expect_err("must refuse");
            assert_eq!(err.reason, "not_newer", "{err}");
        }
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn validate_refuses_uncomparable_versions() {
        let dir = temp_dir("validate-version");
        let mut request = request(dir.join(AGENTD_BIN_NAME));
        request.current_version = "dev".to_string();
        let err = validate_request(&request).expect_err("must refuse");
        assert_eq!(err.reason, "version_uncomparable");
        let _ = fs::remove_dir_all(dir);
    }

    /// 版本比较的边界逐条钉住：相等 / 数值段 / 预发布后缀 / 四段 / `v` 前缀 / 空串 / 非数字。
    /// 判据只有两档：能比就比出新旧，比不出来一律 `version_uncomparable`（宁可拒绝也不猜）。
    #[test]
    fn validate_maps_version_boundaries_to_the_right_codes() {
        let dir = temp_dir("validate-boundaries");
        // (target, current, allow_downgrade, 该不该拒)
        let cases: &[(&str, &str, bool, Option<&str>)] = &[
            // 数值比较：0.1.10 比 0.1.9 新（不是字典序），反过来旧。
            ("0.1.10", "0.1.9", false, None),
            ("0.1.9", "0.1.10", false, Some("not_newer")),
            // 相等：同版本重装也算「不更新」→ not_newer（不是 uncomparable）。
            ("0.1.9", "0.1.9", false, Some("not_newer")),
            // 显式声明降级：同版本/低版本都放行。
            ("0.1.9", "0.1.9", true, None),
            ("0.1.9", "0.1.10", true, None),
            // 预发布后缀只看前面的数字段。
            ("0.2.0-beta.1", "0.1.9", false, None),
            // 四段：多一段视为更细的补丁，比三段新。
            ("0.1.9.1", "0.1.9", false, None),
            // 空前缀 `v` / 非数字 / 当前版本不可比 → 认不出来，拒。
            ("v0.1.9", "0.1.9", false, Some("version_uncomparable")),
            ("abc", "0.1.9", false, Some("version_uncomparable")),
            ("0.1.9", "dev", false, Some("version_uncomparable")),
            ("0.1.9", "", false, Some("version_uncomparable")),
            // 显式声明降级会连同「可比性」一起让开：这是刻意的取舍 ——
            // 版本来自摘要校验过的包，且没有方向可判时不该替运维对非语义化版本猜大小。
            ("abc", "0.1.9", true, None),
        ];
        for (target, current, allow_downgrade, expected) in cases {
            let mut request = request(dir.join(AGENTD_BIN_NAME));
            request.target_version = Some((*target).to_string());
            request.current_version = (*current).to_string();
            request.allow_downgrade = *allow_downgrade;
            let outcome = validate_request(&request);
            match expected {
                None => {
                    outcome.unwrap_or_else(|err| {
                        panic!("{target} vs {current} (allow={allow_downgrade}) should pass: {err}")
                    });
                }
                Some(code) => {
                    let err = outcome.expect_err(&format!(
                        "{target} vs {current} (allow={allow_downgrade}) should be refused"
                    ));
                    assert_eq!(err.reason, *code, "{target} vs {current}");
                }
            }
        }
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn validate_refuses_a_malformed_digest() {
        let dir = temp_dir("validate-digest");
        let mut request = request(dir.join(AGENTD_BIN_NAME));
        request.package_sha256 = "sha256:nothex".to_string();
        let err = validate_request(&request).expect_err("must refuse");
        assert_eq!(err.reason, "digest_invalid");
        let _ = fs::remove_dir_all(dir);
    }

    /// 版本比较只看数字段：带 `-pre` / `+meta` 后缀也认；多段按数值比而不是按字符串比；
    /// 认不出来的宁可拒绝也不猜（返回 `None`）。
    #[test]
    fn version_is_newer_handles_suffixes_and_multi_segment_versions() {
        assert_eq!(version_is_newer("0.1.4-pre", "0.1.3"), Some(true));
        assert_eq!(version_is_newer("0.1.4+meta", "0.1.3"), Some(true));
        // 多段按数值比：0.10 比 0.9 新，不能拿字符串比成 0.10 < 0.9。
        assert_eq!(version_is_newer("0.10.0", "0.9.9"), Some(true));
        assert_eq!(version_is_newer("1.0.0", "0.9.9"), Some(true));
        // 前缀关系：0.1.0 看成 0.1 的补零补丁，比 0.1 新。
        assert_eq!(version_is_newer("0.1.0", "0.1"), Some(true));
        // 认不出来的版本：宁可拒绝也不猜大小。
        assert_eq!(version_is_newer("dev", "0.1.3"), None);
        assert_eq!(version_is_newer("0.1.3", "dev"), None);
        assert_eq!(version_is_newer("v0.1.4", "0.1.3"), None);
    }

    /// 版本比较的三档结果本身（`Some(true)` / `Some(false)` / `None`）在边界上的取值。
    ///
    /// 这条把「相等」显式钉成 `Some(false)`（不是 `None`）：`ensure_newer` 据此报 `not_newer`
    /// 而不是 `version_uncomparable` —— 同版本重装的错误码靠它定。
    #[test]
    fn version_is_newer_boundaries_return_the_right_three_ways() {
        // 相等 → Some(false)（不是「新」，也不是「比不出来」）。
        assert_eq!(version_is_newer("0.1.9", "0.1.9"), Some(false));
        assert_eq!(version_is_newer("1.2.3", "1.2.3"), Some(false));
        // 数值比较而不是字典序："0.1.10" > "0.1.9"。
        assert_eq!(version_is_newer("0.1.10", "0.1.9"), Some(true));
        assert_eq!(version_is_newer("0.1.9", "0.1.10"), Some(false));
        // 预发布后缀：只看前缀的数字段。
        assert_eq!(version_is_newer("0.2.0-beta.1", "0.1.9"), Some(true));
        assert_eq!(version_is_newer("0.2.0-beta.1", "0.2.0"), Some(false));
        // 四段：段数更多（同一前缀）视为更新。
        assert_eq!(version_is_newer("0.1.9.1", "0.1.9"), Some(true));
        assert_eq!(version_is_newer("1.2.3.4", "1.2.3.3"), Some(true));
        // 空前缀 `v`：不是点分数字 → 不可比（即使数值部分相同也拒）。
        assert_eq!(version_is_newer("v0.1.9", "0.1.9"), None);
        assert_eq!(version_is_newer("0.1.9", "v0.1.9"), None);
        // 空串 / 非数字 → 不可比。
        assert_eq!(version_is_newer("", "0.1.9"), None);
        assert_eq!(version_is_newer("0.1.9", ""), None);
        assert_eq!(version_is_newer("abc", "0.1.9"), None);
    }

    #[test]
    fn parse_spec_treats_the_target_version_as_optional() {
        // 包地址空 → 拒（它必须有）。
        let err =
            parse_spec(r#"{"target_version":"0.1.4","package_url":"","package_sha256":"abc"}"#)
                .expect_err("empty url must fail");
        assert_eq!(err.reason, "spec_invalid");

        // 目标版本空/缺 → **可以**：空串归一成 None，由包内自报的版本决定。
        for text in [
            r#"{"target_version":"","package_url":"https://gw/x","package_sha256":"abc"}"#,
            r#"{"package_url":"https://gw/x","package_sha256":"abc"}"#,
        ] {
            let spec = parse_spec(text).expect("target_version is optional");
            assert_eq!(spec.target_version, None);
            assert_eq!(spec.package_url, "https://gw/x");
        }

        // 包地址/摘要键缺失仍是形状不对（宁可不升，也不拿默认值猜参数）。
        let err = parse_spec(r#"{"target_version":"0.1.4"}"#).expect_err("missing fields");
        assert_eq!(err.reason, "spec_invalid");
    }

    #[test]
    fn resolve_target_version_derives_from_the_package_or_checks_the_explicit_one() {
        let dir = temp_dir("resolve-target");

        // 没显式给 → 以包内自报为准。
        let mut req = request(dir.join(AGENTD_BIN_NAME));
        req.target_version = None;
        assert_eq!(
            resolve_target_version(&req, "0.1.4").expect("derive"),
            "0.1.4"
        );

        // 显式给了且一致 → 用它。
        req.target_version = Some("0.1.4".to_string());
        assert_eq!(
            resolve_target_version(&req, "0.1.4").expect("explicit matches"),
            "0.1.4"
        );

        // 显式给了但对不上 → version_mismatch。
        let err = resolve_target_version(&req, "0.1.5").expect_err("mismatch must fail");
        assert_eq!(err.reason, "version_mismatch");

        // 推导出来的版本也得比当前运行的新。
        req.target_version = None;
        let err = resolve_target_version(&req, "0.1.3").expect_err("not newer");
        assert_eq!(err.reason, "not_newer");

        let _ = fs::remove_dir_all(dir);
    }

    /// `resolve_target_version` 这条路上的边界：相等 → `not_newer`；包内自报不可比 →
    /// `version_uncomparable`；显式声明降级后相等也放行。
    #[test]
    fn resolve_target_version_handles_equal_and_uncomparable_versions() {
        let dir = temp_dir("resolve-boundaries");
        let mut req = request(dir.join(AGENTD_BIN_NAME));
        req.current_version = "0.1.4".to_string();

        // 同版本（目标 == 当前）默认拒 —— 错码是 `not_newer`，不是 `version_uncomparable`。
        req.target_version = Some("0.1.4".to_string());
        let err = resolve_target_version(&req, "0.1.4").expect_err("same version refused");
        assert_eq!(err.reason, "not_newer");

        // 没显式给时以包内自报为准；自报的版本不可比（空串）→ `version_uncomparable`。
        req.target_version = None;
        let err = resolve_target_version(&req, "").expect_err("uncomparable refused");
        assert_eq!(err.reason, "version_uncomparable");

        // 显式声明降级后，同版本放行。
        req.target_version = Some("0.1.4".to_string());
        req.allow_downgrade = true;
        assert_eq!(
            resolve_target_version(&req, "0.1.4").expect("declared reinstall"),
            "0.1.4"
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn validate_request_rejects_an_empty_work_id() {
        let dir = temp_dir("validate-work-id");
        let mut request = request(dir.join(AGENTD_BIN_NAME));
        request.work_id = "   ".to_string();
        let err = validate_request(&request).expect_err("empty work_id must fail");
        assert_eq!(err.reason, "spec_invalid");
        let _ = fs::remove_dir_all(dir);
    }

    /// 空 / 空白的 `package_url` 在 `validate_request` 就被拒 —— 与 `parse_spec` 同口径。
    /// 少了这道，空地址会一路走到 `fetch_package` 才以一条费解的 HTTP 错误暴露
    /// （而 `build_launch` 那条路径不经过 `parse_spec`）。
    #[test]
    fn validate_request_rejects_an_empty_package_url() {
        let dir = temp_dir("validate-package-url");
        let mut request = request(dir.join(AGENTD_BIN_NAME));
        request.package_url = "   ".to_string();
        let err = validate_request(&request).expect_err("empty package_url must fail");
        assert_eq!(err.reason, "spec_invalid", "{err:?}");
        assert!(err.detail.contains("package_url"), "{}", err.detail);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn build_launch_passes_every_fact_explicitly() {
        let request = UpgradeRequest {
            work_id: "work-upgrade-1".to_string(),
            target_version: Some("0.1.4".to_string()),
            current_version: "0.1.3".to_string(),
            agentd_bin: PathBuf::from("/usr/local/bin/wist-agentd"),
            package_url: "https://gw/api/v1/agent/packages/current".to_string(),
            package_sha256: "sha256:abc".to_string(),
            allow_downgrade: false,
        };
        let launch = build_launch(
            Path::new("/usr/local/bin/wist-upgrader"),
            Path::new("/etc/wist-agentd"),
            &request,
        );
        assert_eq!(
            launch.program,
            PathBuf::from("/usr/local/bin/wist-upgrader")
        );
        let args = launch.args;
        // 三个事实都不能靠默认值去猜：换哪个件、换到哪一版、从哪取包。
        assert!(args.iter().any(|arg| arg == "--bin"));
        assert!(args.iter().any(|arg| arg == "/usr/local/bin/wist-agentd"));
        assert!(args.iter().any(|arg| arg == "0.1.4"));
        assert!(args.iter().any(|arg| arg == "0.1.3"));
        assert!(
            args.iter()
                .any(|arg| arg == "https://gw/api/v1/agent/packages/current")
        );
        assert!(args.iter().any(|arg| arg == "sha256:abc"));
        // 派下来的活就是要求执行：预演是人在终端里做的事。
        assert_eq!(args.last().map(String::as_str), Some("--apply"));
    }

    /// `allow_downgrade` 的传递：只前进时 argv 里**不该**出现该标志（负例），
    /// 显式声明降级时**必须**带上（否则升级器会按「只前进」把降级拒掉）。
    #[test]
    fn build_launch_carries_allow_downgrade_only_when_declared() {
        let dir = temp_dir("launch-downgrade");
        let mut request = request(dir.join(AGENTD_BIN_NAME));

        // 缺省 = 只前进：负例 —— 标志不该被“顺手”带上。
        assert!(!request.allow_downgrade);
        let launch = build_launch(
            Path::new("/usr/local/bin/wist-upgrader"),
            Path::new("/etc/wist-agentd"),
            &request,
        );
        assert!(
            !launch.args.iter().any(|arg| arg == "--allow-downgrade"),
            "only-forward launch must not carry the flag: {:?}",
            launch.args
        );

        // 显式声明降级：标志必须出现。
        request.allow_downgrade = true;
        let launch = build_launch(
            Path::new("/usr/local/bin/wist-upgrader"),
            Path::new("/etc/wist-agentd"),
            &request,
        );
        assert!(
            launch.args.iter().any(|arg| arg == "--allow-downgrade"),
            "declared downgrade must reach the upgrader: {:?}",
            launch.args
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    /// Windows 的兄弟件是 `wist-upgrader.exe`：查找必须沿用 agentd 的扩展名，
    /// 否则文件在位也会被判"没装"。
    #[test]
    fn resolve_upgrader_bin_follows_the_agentd_extension() {
        let dir = temp_dir("resolve-bin-exe");
        fs::create_dir_all(&dir).expect("dir");
        let agentd = dir.join(format!("{AGENTD_BIN_NAME}.exe"));
        let upgrader = dir.join(format!("{UPGRADER_BIN_NAME}.exe"));
        fs::write(&agentd, b"agentd").expect("agentd");
        fs::write(&upgrader, b"upgrader").expect("upgrader");

        let resolved = resolve_upgrader_bin_from(&agentd, None).expect("sibling found");
        assert_eq!(resolved, upgrader, "兄弟件应该带 .exe");
        let _ = fs::remove_dir_all(dir);
    }

    fn resolve_upgrader_bin_finds_the_sibling_and_reports_misses() {
        let dir = temp_dir("resolve-bin");
        let agentd = dir.join(AGENTD_BIN_NAME);
        let missing = resolve_upgrader_bin_from(&agentd, None).expect_err("no sibling yet");
        assert!(missing.contains(UPGRADER_BIN_NAME), "{missing}");

        let sibling = dir.join(UPGRADER_BIN_NAME);
        fs::write(&sibling, "#!/bin/sh\n").expect("write sibling");
        assert_eq!(
            resolve_upgrader_bin_from(&agentd, None).expect("sibling found"),
            sibling
        );

        let override_path = dir.join("elsewhere");
        fs::write(&override_path, "#!/bin/sh\n").expect("write override");
        assert_eq!(
            resolve_upgrader_bin_from(&agentd, Some(&override_path)).expect("override wins"),
            override_path
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn launch_detached_starts_a_process_outside_this_one() {
        let dir = temp_dir("launch-detached");
        let marker = dir.join("marker");
        let script = dir.join("fake-upgrader");
        fs::write(
            &script,
            format!("#!/bin/sh\necho started > {}\n", marker.display()),
        )
        .expect("write script");
        set_executable(&script).expect("chmod");

        let launch = UpgradeLaunch {
            program: script,
            args: Vec::new(),
        };
        let pid = launch_detached(&launch, &dir.join("log").join("out.log")).expect("launch");
        assert!(pid > 0);

        // 子进程是**分离**的：这里不能 wait 到它，但它的副作用应当很快出现。
        for _ in 0..50 {
            if marker.is_file() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(marker.is_file(), "detached child should have run");
        assert!(dir.join("log").join("out.log").is_file(), "log file");
        let _ = fs::remove_dir_all(dir);
    }

    /// systemd 上必须把升级器包成**独立瞬态 unit**：否则 `systemctl restart wist-agentd`
    /// （`KillMode=control-group`，按 cgroup 回收）会把它和旧 agentd 一起收走 ——
    /// 记录停在 `restart`、心跳断 60s，于是每次成功升级都被判死。
    #[test]
    fn systemd_run_launch_wraps_the_upgrader_in_its_own_unit() {
        let inner = UpgradeLaunch {
            program: PathBuf::from("/usr/local/bin/wist-upgrader"),
            args: vec![
                "apply".to_string(),
                "--work-id".to_string(),
                "work-1".to_string(),
            ],
        };
        let log = Path::new("/var/log/wist-agentd/wist-upgrader.log");
        let env_file = Path::new("/etc/wist-agentd/agentd.env");

        let system = build_systemd_run_launch(
            &inner,
            "wist-upgrader-work-1",
            log,
            env_file,
            &[],
            SystemdCapabilities::for_version(255),
        );
        assert_eq!(system.program, PathBuf::from("systemd-run"));
        assert!(
            system
                .args
                .iter()
                .any(|arg| arg == "--unit=wist-upgrader-work-1")
        );
        // `--collect`：退出即清，免得同名 unit 残留挡住下一次同 work_id 的升级。
        assert!(system.args.iter().any(|arg| arg == "--collect"));
        // `--service-type=exec` 一律不传：`Type=exec` 在 239 及以前的 man page 上都没有，
        // 而传一个不认的值是整条 systemd-run 失败（就是这次报错的形状）。
        assert!(
            !system
                .args
                .iter()
                .any(|arg| arg.starts_with("--service-type")),
            "{:?}",
            system.args
        );
        assert!(
            system
                .args
                .iter()
                .any(|arg| arg == "--property=EnvironmentFile=-/etc/wist-agentd/agentd.env"),
            "瞬态 unit 不继承 agentd 进程环境，要显式指出 EnvironmentFile：{:?}",
            system.args
        );
        assert!(system.args.iter().any(|arg| {
            arg == "--property=StandardOutput=append:/var/log/wist-agentd/wist-upgrader.log"
        }));
        assert!(
            system
                .args
                .iter()
                .any(|arg| arg == "--property=SyslogIdentifier=wist-upgrader-work-1")
        );
        // `--` 把 systemd-run 的选项与命令分开：它只能出现一次，且之前全是以 `-` 开头的选项。
        assert_eq!(system.args.iter().filter(|arg| *arg == "--").count(), 1);
        let sep = system
            .args
            .iter()
            .position(|arg| arg == "--")
            .expect("separator before the command");
        assert!(
            system.args[..sep].iter().all(|arg| arg.starts_with('-')),
            "选项必须在 `--` 之前：{:?}",
            system.args
        );
        assert_eq!(system.args[sep + 1], "/usr/local/bin/wist-upgrader");
        assert_eq!(&system.args[sep + 2..], &inner.args[..]);
        // 用户级已移除：瞬态 unit 绝不能带 `--user`（会走到不存在的用户 systemd 实例）。
        assert!(
            !system.args.iter().any(|arg| arg == "--user"),
            "{:?}",
            system.args
        );
    }

    /// 命令（会被当成 `ExecStart`）里带 `$` / `%` 必须转义：systemd-run 会把它们当变量 / specifier
    /// 展开。`%` 不是可选项 —— URL 里的百分号编码（`%2F`）不加转义就会被吞掉。
    #[test]
    fn systemd_run_launch_escapes_dollar_and_percent_in_the_command() {
        let inner = UpgradeLaunch {
            program: PathBuf::from("/usr/local/bin/wist-upgrader"),
            args: vec![
                "https://gw/pkg%2Fa?token=$FILE".to_string(),
                "plain".to_string(),
            ],
        };
        let wrapped = build_systemd_run_launch(
            &inner,
            "wist-upgrader-w",
            Path::new("/var/log/x.log"),
            Path::new("/etc/wist-agentd/agentd.env"),
            &[],
            SystemdCapabilities::for_version(255),
        );
        let sep = wrapped.args.iter().position(|a| a == "--").expect("--");
        // `$`→`$$`、`%`→`%%`；不含这两个字符的参数原样不动。
        assert_eq!(&wrapped.args[sep + 2], "https://gw/pkg%%2Fa?token=$$FILE");
        assert_eq!(&wrapped.args[sep + 3], "plain");
    }

    /// 属性里的路径只转 `%`（不转 `$`）：属性值不做 `$` 展开，多转会把一个 `$` 写成两个。
    #[test]
    fn systemd_run_launch_escapes_percent_in_property_paths() {
        let inner = UpgradeLaunch {
            program: PathBuf::from("/usr/local/bin/wist-upgrader"),
            args: Vec::new(),
        };
        let wrapped = build_systemd_run_launch(
            &inner,
            "wist-upgrader-w",
            Path::new("/var/log/%d/up.log"),
            Path::new("/etc/%n/agentd.env"),
            &[],
            SystemdCapabilities::for_version(255),
        );
        assert!(
            wrapped
                .args
                .iter()
                .any(|arg| { arg == "--property=StandardOutput=append:/var/log/%%d/up.log" })
        );
        assert!(
            wrapped
                .args
                .iter()
                .any(|arg| arg == "--property=EnvironmentFile=-/etc/%%n/agentd.env")
        );
    }

    /// 老 systemd（RHEL/CentOS 7 的 219）不认瞬态 unit 的 `EnvironmentFile=` / `SyslogIdentifier=`，
    /// 也不认 `append:` / `--collect`：硬塞会得到 `Unknown assignment ...`，整条 systemd-run 直接失败
    /// （2026-12-01 现场报错的形状）。旧版改为：环境变量本地读好后逐个 `--setenv=` 带过去，
    /// 日志交给 journal（按 unit 名 / `_COMM` 定位）。
    #[test]
    fn systemd_run_launch_degrades_on_an_old_systemd() {
        let inner = UpgradeLaunch {
            program: PathBuf::from("/usr/local/bin/wist-upgrader"),
            args: vec![
                "apply".to_string(),
                "--work-id".to_string(),
                "w".to_string(),
            ],
        };
        let env_vars = vec![
            (
                "HTTPS_PROXY".to_string(),
                "http://user:p%40ss@proxy:8080".to_string(),
            ),
            ("NO_PROXY".to_string(), "localhost".to_string()),
        ];
        let wrapped = build_systemd_run_launch(
            &inner,
            "wist-upgrader-w",
            Path::new("/var/log/wist-agentd/wist-upgrader.log"),
            Path::new("/etc/wist-agentd/agentd.env"),
            &env_vars,
            SystemdCapabilities::for_version(219),
        );

        for unsupported in [
            "--collect",
            "--property=StandardOutput=append:/var/log/wist-agentd/wist-upgrader.log",
            "--property=StandardError=append:/var/log/wist-agentd/wist-upgrader.log",
            "--property=EnvironmentFile=-/etc/wist-agentd/agentd.env",
            "--property=SyslogIdentifier=wist-upgrader-w",
        ] {
            assert!(
                !wrapped.args.iter().any(|arg| arg == unsupported),
                "旧版 systemd 不认 {unsupported}，传了会让升级起不来：{:?}",
                wrapped.args
            );
        }
        // 但「包成独立 unit」这件事本身不能降级：cgroup 回收才是这条路径存在的理由。
        assert!(
            wrapped
                .args
                .iter()
                .any(|arg| arg == "--unit=wist-upgrader-w")
        );
        // 环境变量改成逐个 `--setenv=`。值按字面传：transient 的 `Environment=` 不做
        // specifier 展开，转义 `%` 会把口令 / URL 写坏（v219 的 dbus-execute.c 核实过）。
        assert!(
            wrapped
                .args
                .iter()
                .any(|arg| arg == "--setenv=HTTPS_PROXY=http://user:p%40ss@proxy:8080"),
            "旧版要显式把长期环境带过去：{:?}",
            wrapped.args
        );
        assert!(
            wrapped
                .args
                .iter()
                .any(|arg| arg == "--setenv=NO_PROXY=localhost")
        );
        let sep = wrapped.args.iter().position(|arg| arg == "--").expect("--");
        assert_eq!(wrapped.args[sep + 1], "/usr/local/bin/wist-upgrader");
        assert_eq!(&wrapped.args[sep + 2..], &inner.args[..]);
    }

    /// `agentd.env` 是**数据**语义：不执行文件内容，只取 `KEY=VALUE`；文件可缺失。
    #[test]
    fn env_file_is_read_as_data_not_code() {
        let vars = parse_env_assignments(
            "# 注释\n\nHTTPS_PROXY=\"http://user:p%40ss@proxy:8080\"\nNO_PROXY='localhost,127.0.0.1'\nEVIL=$(touch /tmp/pwned)\nno_equals_line\n=novalue\n1BAD=x\nEMPTY=\n",
        );
        assert_eq!(
            vars,
            vec![
                (
                    "HTTPS_PROXY".to_string(),
                    "http://user:p%40ss@proxy:8080".to_string()
                ),
                ("NO_PROXY".to_string(), "localhost,127.0.0.1".to_string()),
                ("EVIL".to_string(), "$(touch /tmp/pwned)".to_string()),
                ("EMPTY".to_string(), String::new()),
            ]
        );

        let dir = temp_dir("env-file");
        assert!(
            read_env_vars(&dir.join("missing.env")).is_empty(),
            "文件缺失与 `EnvironmentFile=-...` 同语义：不报错、没有变量"
        );
        let _ = fs::remove_dir_all(dir);
    }

    /// 解析边界：重复键后值覆盖（与 systemd `strv_env_set` 一致）、CRLF、
    /// 值里可以有 `=`、合法键检验、未闭合引号不吞字符、引号内空白保留。
    #[test]
    fn env_file_parsing_matches_systemd_data_semantics() {
        let vars = parse_env_assignments(
            "HTTPS_PROXY=first\r\nHTTPS_PROXY=second\r\nTOKEN=a=b\r\nexport FOO=bar\r\nBAD NAME=x\r\nQ=\"unbalanced\r\nSPACED=   \" a b \"\r\nEMPTY=\r\n",
        );
        assert_eq!(
            vars,
            vec![
                ("HTTPS_PROXY".to_string(), "second".to_string()),
                ("TOKEN".to_string(), "a=b".to_string()),
                ("Q".to_string(), "\"unbalanced".to_string()),
                ("SPACED".to_string(), " a b ".to_string()),
                ("EMPTY".to_string(), String::new()),
            ],
            "重复键必须后值覆盖；非法键（export 前缀 / 带空格）跳过"
        );
    }

    /// 文件里混入非 UTF-8 字节时，不能因为一行注释解不出 UTF-8 就把整份变量丢掉。
    #[test]
    fn env_file_with_invalid_utf8_keeps_ascii_assignments() {
        let dir = temp_dir("env-file-lossy");
        let path = dir.join("agentd.env");
        // `\xe9`（Latin-1 的 é）在注释里：整行会被跳过，但不能连累下一行。
        fs::write(&path, b"# caf\xe9\nHTTPS_PROXY=http://proxy:8080\n").expect("write env file");
        assert_eq!(
            read_env_vars(&path),
            vec![("HTTPS_PROXY".to_string(), "http://proxy:8080".to_string())]
        );
        let _ = fs::remove_dir_all(dir);
    }

    /// <228（含版本探测失败）时，argv 里**一个 `--property=` 都不能有**：
    /// 属性白名单正是两次现场故障的根因，能不用就一个都不用；
    /// 环境变量走 `--setenv`，值逐字保留（不拆词、不转义 `%` / `$`）。
    #[test]
    fn old_systemd_argv_carries_no_unit_properties() {
        let inner = UpgradeLaunch {
            program: PathBuf::from("/usr/local/bin/wist-upgrader"),
            args: vec!["apply".to_string()],
        };
        let env_vars = vec![
            (
                "HTTPS_PROXY".to_string(),
                "http://user:p%40ss@proxy:8080".to_string(),
            ),
            ("NO_PROXY".to_string(), "localhost, 127.0.0.1".to_string()),
            ("TOKEN".to_string(), "a=b$c".to_string()),
        ];
        for caps in [
            SystemdCapabilities::for_version(219),
            SystemdCapabilities::legacy(),
        ] {
            let launch = build_systemd_run_launch(
                &inner,
                "wist-upgrader-w",
                Path::new("/var/log/wist-agentd/wist-upgrader.log"),
                Path::new("/etc/wist-agentd/agentd.env"),
                &env_vars,
                caps,
            );
            assert!(
                !launch.args.iter().any(|arg| arg.starts_with("--property=")),
                "旧版一个属性都不能传：{:?}",
                launch.args
            );
            assert_eq!(
                launch.args,
                vec![
                    "--unit=wist-upgrader-w",
                    "--setenv=HTTPS_PROXY=http://user:p%40ss@proxy:8080",
                    "--setenv=NO_PROXY=localhost, 127.0.0.1",
                    "--setenv=TOKEN=a=b$c",
                    "--",
                    "/usr/local/bin/wist-upgrader",
                    "apply",
                ],
                "`--setenv` 必须是单个 argv 元素，值不做任何转义"
            );
        }
    }

    /// 没有可带的环境变量时，旧版 argv 只有 `--unit` + 命令，不凭空多出参数。
    #[test]
    fn old_systemd_argv_without_env_has_only_unit_and_command() {
        let inner = UpgradeLaunch {
            program: PathBuf::from("/usr/local/bin/wist-upgrader"),
            args: vec!["apply".to_string()],
        };
        let launch = build_systemd_run_launch(
            &inner,
            "wist-upgrader-w",
            Path::new("/var/log/wist-agentd/wist-upgrader.log"),
            Path::new("/etc/wist-agentd/agentd.env"),
            &[],
            SystemdCapabilities::for_version(219),
        );
        assert_eq!(
            launch.args,
            vec![
                "--unit=wist-upgrader-w",
                "--",
                "/usr/local/bin/wist-upgrader",
                "apply",
            ]
        );
    }

    /// 三项能力的门槛都是**核实过的下界**，不是凭印象：
    /// `--collect` 在 Debian 9（232）还没有、Ubuntu 18.04（237）有；
    /// `append:` 在 237 的 `systemd.exec` 里还只有 `file:`，到 240 才接进属性白名单；
    /// 瞬态 unit 的 `EnvironmentFile=` / `SyslogIdentifier=` 在 219（RHEL / CentOS 7）
    /// 的属性白名单里都没有，228 才有。取“核实过的下界”意味着只会**少用**，
    /// 不会把一个旧版不认的参数塞进去。
    #[test]
    fn systemd_capabilities_follow_verified_lower_bounds() {
        let at = |major| SystemdCapabilities::for_version(major);

        assert!(!at(219).collect && !at(219).log_append);
        assert!(
            !at(219).transient_exec_props,
            "219 的 systemd-run 属性白名单里没有 EnvironmentFile / SyslogIdentifier"
        );
        assert!(!at(227).transient_exec_props);
        assert!(at(228).transient_exec_props);
        assert!(!at(232).collect, "232 的 systemd-run 还没有 --collect");
        assert!(at(237).collect);
        assert!(!at(237).log_append, "237 只有 file:，没有 append:");
        assert!(at(240).log_append);
        // 探测不到版本时全部降级（保守的一套在任何版本上都认）。
        assert_eq!(SystemdCapabilities::legacy(), at(0));
    }

    #[test]
    fn parse_systemd_major_reads_the_first_line() {
        assert_eq!(parse_systemd_major("systemd 219\n+PAM +AUDIT\n"), Some(219));
        // RHEL / CentOS 7 的真实输出（带补丁版本号）。
        assert_eq!(
            parse_systemd_major("systemd 219 (219-78.el7_9.9)\n+PAM +AUDIT\n"),
            Some(219)
        );
        assert_eq!(
            parse_systemd_major("systemd 255 (255.4-1ubuntu8)\n+PAM +AUDIT\n"),
            Some(255)
        );
        assert_eq!(parse_systemd_major(""), None);
        assert_eq!(parse_systemd_major("garbage"), None);
    }

    /// 回归：现场报错就是「把新版才认的参数塞给旧 systemd-run」。
    ///
    /// 按发行版逐个锁死「该版本能收到什么」：219 = RHEL / CentOS 7、232 = Debian 9、
    /// 237 = Ubuntu 18.04、239 = RHEL / CentOS 8、240 = 第一个认 `append:` 的版本。
    /// 任何一格对不上，那一版机器上的升级就会在 `systemd-run` 这一行直接失败（而不是降级）。
    #[test]
    fn systemd_run_argv_never_carries_flags_the_host_version_rejects() {
        let inner = UpgradeLaunch {
            program: PathBuf::from("/usr/local/bin/wist-upgrader"),
            args: vec!["apply".to_string()],
        };
        const LOG: &str = "/var/log/wist-agentd/wist-upgrader.log";
        let stdout = format!("--property=StandardOutput=append:{LOG}");
        let stderr = format!("--property=StandardError=append:{LOG}");
        let env_vars = vec![("HTTPS_PROXY".to_string(), "http://proxy:8080".to_string())];

        // (主版本, 认不认 --collect, 认不认 append:, 认不认瞬态 exec 属性)
        for (major, collect, appends, exec_props) in [
            (219, false, false, false),
            (227, false, false, false),
            (228, false, false, true),
            (232, false, false, true),
            (237, true, false, true),
            (239, true, false, true),
            (240, true, true, true),
            (255, true, true, true),
        ] {
            let args = build_systemd_run_launch(
                &inner,
                "wist-upgrader-w",
                Path::new(LOG),
                Path::new("/etc/wist-agentd/agentd.env"),
                &env_vars,
                SystemdCapabilities::for_version(major),
            )
            .args;
            let has = |needle: &str| args.iter().any(|arg| arg == needle);

            assert_eq!(
                has("--collect"),
                collect,
                "systemd {major} 的 --collect：{args:?}"
            );
            assert_eq!(
                has(&stdout),
                appends,
                "systemd {major} 的 StandardOutput：{args:?}"
            );
            assert_eq!(
                has(&stderr),
                appends,
                "systemd {major} 的 StandardError：{args:?}"
            );
            assert_eq!(
                has("--property=EnvironmentFile=-/etc/wist-agentd/agentd.env"),
                exec_props,
                "systemd {major} 的 EnvironmentFile：{args:?}"
            );
            assert_eq!(
                has("--property=SyslogIdentifier=wist-upgrader-w"),
                exec_props,
                "systemd {major} 的 SyslogIdentifier：{args:?}"
            );
            assert_eq!(
                has("--setenv=HTTPS_PROXY=http://proxy:8080"),
                !exec_props,
                "旧版 systemd 用 --setenv 带环境变量：{args:?}"
            );
            // `Type=exec` 在 239 及以前都没有 —— 任何版本都不传。
            assert!(
                !args.iter().any(|arg| arg.starts_with("--service-type")),
                "systemd {major} 不该带 --service-type：{args:?}"
            );
            // 与版本无关、任何能跑 systemd-run 的机器都认的部分必须一直在。
            for required in [
                "--unit=wist-upgrader-w",
                "--",
                "/usr/local/bin/wist-upgrader",
            ] {
                assert!(has(required), "systemd {major} 少了 {required}：{args:?}");
            }
        }
    }

    /// 探测不到 systemd 版本（`systemctl` 不在 `PATH` / 输出读不懂）时只能退最保守的一套：
    /// 猜一个高版本赌的是「升级能不能起来」。
    #[test]
    fn an_unreadable_systemd_version_report_degrades_instead_of_guessing() {
        for report in [
            None,
            Some(""),
            Some("systemd\n"),
            Some("not systemd at all\n"),
        ] {
            assert_eq!(
                capabilities_from_report(report),
                SystemdCapabilities::legacy(),
                "报告 = {report:?}"
            );
        }
        assert_eq!(
            capabilities_from_report(Some("systemd 219 (219-78.el7_9.9)\n+PAM +AUDIT\n")),
            SystemdCapabilities::for_version(219),
            "RHEL / CentOS 7 的真实输出必须能认出来"
        );
    }

    #[test]
    fn upgrader_unit_name_sanitizes_the_work_id() {
        assert_eq!(upgrader_unit_name("work-1"), "wist-upgrader-work-1");
        // unit 名只允许 [A-Za-z0-9:_.-]，其余一律替换，避免 systemd 拒收。
        assert_eq!(upgrader_unit_name("a/b c@d"), "wist-upgrader-a_b_c_d");
        // 空 work_id 也得是个合法 unit 名（前面有固定前缀）。
        assert_eq!(upgrader_unit_name(""), "wist-upgrader-");
        // 非 ASCII 一律替换（systemd unit 名只接受 ASCII 白名单）。
        assert_eq!(upgrader_unit_name("工单-1"), "wist-upgrader-__-1");
        // 白名单内的字符原样保留。
        assert_eq!(upgrader_unit_name("a:b_c.d-e"), "wist-upgrader-a:b_c.d-e");
    }

    /// 非 Linux（以及无 `systemd-run` 的 Linux）走原来的分离进程：句柄是 pid，且脚本真跑起来了。
    #[cfg(unix)]
    #[cfg(not(target_os = "linux"))]
    #[tokio::test]
    async fn spawn_upgrader_falls_back_to_a_detached_process() {
        let dir = temp_dir("spawn-fallback");
        let marker = dir.join("marker");
        let script = dir.join("fake-upgrader");
        fs::write(
            &script,
            format!("#!/bin/sh\necho started > {}\n", marker.display()),
        )
        .expect("write script");
        set_executable(&script).expect("chmod");

        let launch = UpgradeLaunch {
            program: script,
            args: Vec::new(),
        };
        let log_path = dir.join("log").join("out.log");
        let handle = spawn_upgrader(
            &launch,
            &log_path,
            "work-fallback",
            Path::new("/etc/wist-agentd/agentd.env"),
        )
        .expect("spawn");
        // 分离进程路径返回 pid（纯数字），而不是瞬态 unit 名。
        assert!(
            handle.parse::<u32>().is_ok(),
            "expected a pid, got {handle}"
        );

        for _ in 0..50 {
            if marker.is_file() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(marker.is_file(), "detached child should have run");
        assert!(log_path.is_file(), "log file");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn default_restart_plan_targets_the_agentd_service() {
        match default_restart_plan() {
            RestartPlan::Command { program, args } => {
                #[cfg(target_os = "macos")]
                {
                    assert_eq!(program, "launchctl");
                    assert!(args.iter().any(|arg| arg == "kickstart"));
                    assert!(args.iter().any(|arg| arg == "-k"));
                    assert!(
                        args.iter().any(|arg| arg.starts_with("system/")),
                        "{args:?}"
                    );
                }
                #[cfg(windows)]
                {
                    // 装了服务 → SCM 「停 → 等 STOPPED → 起」；没装 → 直接拉当前二进制。
                    // 两种都是合法结果，取决于这台机器有没有 `service install` 过。
                    assert!(!program.is_empty(), "program must not be empty");
                    assert_eq!(args, vec!["--config-dir".to_string(), ".".to_string()]);
                }
                #[cfg(all(not(target_os = "macos"), not(windows)))]
                {
                    // 具体是哪个由 `ServicePlatform::current()` 决定（systemd / upstart），
                    // 这里只断言「它确实是 restart <service>」。
                    assert!(
                        program == "systemctl" || program == "initctl",
                        "unexpected program: {program}"
                    );
                    assert_eq!(
                        args,
                        vec![
                            "restart".to_string(),
                            crate::service::SERVICE_NAME.to_string()
                        ]
                    );
                }
            }
            RestartPlan::WindowsService { name } => {
                #[cfg(windows)]
                assert_eq!(name, crate::service::SERVICE_NAME);
                #[cfg(not(windows))]
                panic!("non-windows must not plan a windows service restart: {name}");
            }
            RestartPlan::None => panic!("default plan must be a command"),
        }
    }

    /// 重启计划为「只执行不等待」之外的所有情况都要有明确结果：
    /// None 是空操作；命令起不来必须报 `command_failed`（不能静默当成功）。
    #[test]
    fn run_restart_reports_a_missing_command() {
        run_restart(&RestartPlan::None).expect("None must be a no-op");
        let err = run_restart(&RestartPlan::Command {
            program: "wist-agentd-test-missing-command".to_string(),
            args: Vec::new(),
        })
        .expect_err("missing command must fail");
        assert_eq!(err.reason, "command_failed");
        assert!(
            err.detail.contains("run wist-agentd-test-missing-command"),
            "{}",
            err.detail
        );
    }

    /// Windows 装了 SCM 服务时，升级重启必须是「停→等→起」，而不是只 `sc.exe start`：
    /// 旧进程还运行着时直接 start 会得到 1056（`ERROR_SERVICE_ALREADY_RUNNING`），
    /// 新版本永远不会真正被启动。
    #[test]
    fn windows_restart_plan_uses_scm_restart_for_installed_service() {
        let bin = Path::new("C:\\wist\\wist-agentd.exe");
        let config_dir = Path::new("C:\\wist\\conf");
        assert_eq!(
            windows_restart_plan(true, "wist-agentd", bin, config_dir),
            RestartPlan::WindowsService {
                name: "wist-agentd".to_string()
            }
        );
        // 没装服务（手工 / 计划任务托管）：直接拉起刚换好的二进制，带上同一份配置目录。
        assert_eq!(
            windows_restart_plan(false, "wist-agentd", bin, config_dir),
            RestartPlan::Command {
                program: bin.display().to_string(),
                args: vec!["--config-dir".to_string(), config_dir.display().to_string()],
            }
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn windows_service_restart_plan_is_refused_on_other_platforms() {
        let err = run_restart(&RestartPlan::WindowsService {
            name: "wist-agentd".to_string(),
        })
        .expect_err("must refuse");
        assert_eq!(err.reason, "command_failed");
    }

    /// 每个平台的升级重启命令都必须落到那个平台的真实命令上：CentOS 6 上写死
    /// `systemctl` 会让「换完二进制重启」必失败，升级被误判失败并无谓回滚。
    #[test]
    fn restart_plan_maps_each_platform_to_its_real_command() {
        use crate::service::ServicePlatform;

        for (platform, program, expected) in [
            (
                ServicePlatform::Systemd,
                "systemctl",
                vec!["restart", crate::service::SERVICE_NAME],
            ),
            (
                ServicePlatform::Upstart,
                "initctl",
                vec!["restart", crate::service::SERVICE_NAME],
            ),
        ] {
            match restart_plan_for(platform) {
                RestartPlan::Command { program: got, args } => {
                    assert_eq!(got, program, "{platform:?}");
                    assert_eq!(args, expected, "{platform:?}");
                }
                other => panic!("{platform:?} must be a command, got {other:?}"),
            }
        }

        match restart_plan_for(ServicePlatform::Launchd) {
            RestartPlan::Command { program, args } => {
                assert_eq!(program, "launchctl");
                assert!(args.iter().any(|arg| arg == "kickstart"));
                assert!(args.iter().any(|arg| arg == "-k"));
                assert!(args.iter().any(|arg| arg.starts_with("system/")));
            }
            other => panic!("launchd must be a command, got {other:?}"),
        }
    }

    #[test]
    fn parse_version_output_takes_the_last_version_like_token() {
        assert_eq!(
            parse_version_output("wist-agentd 0.1.3\n").as_deref(),
            Some("0.1.3")
        );
        assert_eq!(parse_version_output("0.1.3").as_deref(), Some("0.1.3"));
        assert_eq!(parse_version_output("no version here"), None);
    }

    /// 挑版本词必须认「多段点分数字」，不能被版本后面跟的时间戳骗到：
    /// `…T16:05:49.090849Z` 也含点、也能被 `version_parts` 读成 `[2026]` —— 选错会让「目标版本」
    /// 变成 2026、`ensure_newer` 恒成立（包里的东西是什么就不重要了）。
    #[test]
    fn parse_version_output_ignores_a_trailing_dotted_timestamp() {
        assert_eq!(
            parse_version_output("wist-agentd 0.1.11 built 2026-09-27T16:05:49.090849Z").as_deref(),
            Some("0.1.11")
        );
        // 只有单段数字的词（时间戳 / 日期）时**不猜**：当作没报版本，让升级器拒掉。
        assert_eq!(
            parse_version_output("built 2026-09-27T16:05:49.090849Z"),
            None
        );
    }

    #[test]
    fn verify_digest_accepts_with_and_without_prefix() {
        let bytes = b"package-bytes";
        let hex = sha256_hex_bytes(bytes);
        verify_digest(bytes, &hex).expect("bare hex");
        verify_digest(bytes, &format!("sha256:{hex}")).expect("prefixed hex");
        let err = verify_digest(bytes, &"1".repeat(64)).expect_err("mismatch");
        assert_eq!(err.reason, "digest_mismatch");
    }

    #[test]
    /// zip 魔数必须被认出来：认不出来它会被当成裸二进制写成 agentd，后面自报版本直接失败。
    #[test]
    fn looks_zipped_detects_the_zip_magic() {
        assert!(looks_zipped(b"PK\x03\x04rest"));
        assert!(!looks_zipped(b"PK\x05\x06"));
        assert!(!looks_zipped(b"\x1f\x8b"));
        assert!(!looks_zipped(b"x"));
    }

    /// Windows 制品是 zip：`stage_package` 进程内解包，不依赖系统 tar
    /// （Windows Server 2016 没有内置 tar.exe；曾经导致 `staging_failed: run tar`）。
    fn write_zip(path: &Path, entries: &[(&str, &[u8])]) {
        use std::io::Write;
        let file = fs::File::create(path).expect("create zip");
        let mut writer = zip::ZipWriter::new(file);
        for (name, bytes) in entries {
            let options = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            writer.start_file(*name, options).expect("start zip entry");
            writer.write_all(bytes).expect("write zip entry");
        }
        writer.finish().expect("finish zip");
    }

    fn write_tar_gz(path: &Path, entries: &[(&str, &[u8])]) {
        use std::io::Cursor;

        let file = fs::File::create(path).expect("create tar.gz");
        let encoder = flate2::write::GzEncoder::new(file, flate2::Compression::default());
        let mut builder = tar::Builder::new(encoder);
        for (name, bytes) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_size(bytes.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            builder
                .append_data(&mut header, *name, &mut Cursor::new(*bytes))
                .expect("append tar entry");
        }
        builder
            .into_inner()
            .expect("finish tar")
            .finish()
            .expect("finish gzip");
    }

    /// 制品里是 `wist-agentd.exe`，逻辑上是 `wist-agentd`：两处判定都要认。
    #[test]
    fn binary_stem_strips_only_the_exe_suffix() {
        assert_eq!(binary_stem("wist-agentd.exe"), AGENTD_BIN_NAME);
        assert_eq!(binary_stem("wist-exec.exe"), EXEC_BIN_NAME);
        assert_eq!(binary_stem("wist-upgrader.exe"), UPGRADER_BIN_NAME);
        assert_eq!(binary_stem("wist-agentd"), AGENTD_BIN_NAME);
        assert_eq!(binary_stem("notes.txt"), "notes.txt");
    }

    /// Windows 制品是 zip：进程内解包（不依赖系统 tar）。
    #[test]
    fn stage_package_unpacks_a_zip_artifact() {
        let dir = temp_dir("stage-zip");
        let archive = dir.join("package.zip");
        write_zip(
            &archive,
            &[
                ("wist-agentd-0.1.4/wist-agentd.exe", b"fake-agentd"),
                ("wist-agentd-0.1.4/wist-exec.exe", b"fake-exec"),
                ("wist-agentd-0.1.4/README.md", b"docs"),
            ],
        );

        let bytes = fs::read(&archive).expect("read zip");
        assert!(looks_zipped(&bytes), "造出来的不是 zip？");
        let staged = stage_package(&bytes, &dir.join("upgrade")).expect("stage zip");
        let mut names: Vec<&str> = staged.iter().map(|item| item.name.as_str()).collect();
        names.sort_unstable();
        assert_eq!(names, vec!["wist-agentd.exe", "wist-exec.exe"]);
        let _ = fs::remove_dir_all(dir);
    }

    /// 恶意 zip 里的 `../` 条目必须被拒绝，不能写到 staging 目录之外。
    #[test]
    fn stage_package_rejects_zip_path_traversal() {
        let dir = temp_dir("stage-zip-slip");
        let archive = dir.join("package.zip");
        write_zip(
            &archive,
            &[
                ("wist-agentd-0.1.4/wist-agentd.exe", b"fake-agentd"),
                ("../escape.txt", b"escaped"),
            ],
        );
        let bytes = fs::read(&archive).expect("read zip");
        let err = stage_package(&bytes, &dir.join("upgrade")).expect_err("must refuse traversal");
        assert_eq!(err.reason, "staging_failed", "{err:?}");
        assert!(!dir.join("escape.txt").exists());
        let _ = fs::remove_dir_all(dir);
    }

    /// zip 里的已知件如果是符号链接（即便指向目录外）必须拒绝。
    #[test]
    fn stage_package_rejects_zip_symlink_for_known_binary() {
        let dir = temp_dir("stage-zip-symlink");
        let archive = dir.join("package.zip");
        {
            let file = fs::File::create(&archive).expect("create zip");
            let mut writer = zip::ZipWriter::new(file);
            writer
                .add_symlink(
                    "wist-agentd-0.1.4/wist-agentd.exe",
                    "../../outside",
                    zip::write::SimpleFileOptions::default(),
                )
                .expect("add symlink");
            writer.finish().expect("finish zip");
        }
        let bytes = fs::read(&archive).expect("read zip");
        let err = stage_package(&bytes, &dir.join("upgrade")).expect_err("must refuse symlink");
        assert_eq!(err.reason, "artifact_invalid", "{err:?}");
        let _ = fs::remove_dir_all(dir);
    }

    /// 损坏的 zip 必须是可报告的 staging_failed，而不是 panic 或静默成功。
    #[test]
    fn stage_package_rejects_corrupt_zip_archive() {
        let dir = temp_dir("stage-zip-corrupt");
        let bytes = b"PK\x03\x04this is not a real zip";
        let err = stage_package(bytes, &dir.join("upgrade")).expect_err("must refuse corrupt zip");
        assert_eq!(err.reason, "staging_failed", "{err:?}");
        let _ = fs::remove_dir_all(dir);
    }

    /// 解包后的总大小上限：防止压缩炸弹把磁盘吃光。
    #[test]
    fn unpacked_size_limit_rejects_oversized_archives() {
        let mut total = 0u64;
        add_unpacked_size(&mut total, 1024).expect("small");
        assert_eq!(total, 1024);
        let err = add_unpacked_size(&mut total, MAX_UNPACKED_BYTES).expect_err("must refuse");
        assert_eq!(err.reason, "staging_failed");
    }

    /// zip 不保留 Unix 执行位：解包后必须补成可执行（否则自报版本会失败）。
    #[cfg(unix)]
    #[test]
    fn stage_package_marks_zip_extracted_binaries_executable() {
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_dir("stage-zip-exec");
        let archive = dir.join("package.zip");
        write_zip(
            &archive,
            &[("wist-agentd-0.1.4/wist-agentd.exe", b"fake-agentd")],
        );
        let bytes = fs::read(&archive).expect("read zip");
        let staged = stage_package(&bytes, &dir.join("upgrade")).expect("stage zip");
        for item in &staged {
            let mode = fs::metadata(&item.path)
                .expect("metadata")
                .permissions()
                .mode();
            assert!(mode & 0o111 != 0, "{} mode={mode:o}", item.name);
        }
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn stage_package_treats_a_bare_binary_as_agentd() {
        let dir = temp_dir("stage-bare");
        let staging = dir.join("upgrade");
        let staged = stage_package(b"#!/bin/sh\necho hi\n", &staging).expect("stage");
        assert_eq!(staged.len(), 1);
        assert_eq!(staged[0].name, AGENTD_BIN_NAME);
        assert!(staged[0].path.is_file());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn stage_package_unpacks_a_tarball_and_ignores_unknown_files() {
        let dir = temp_dir("stage-tar");
        let archive = dir.join("package.tar.gz");
        write_tar_gz(
            &archive,
            &[
                ("wist-agentd-0.1.4/wist-agentd", b"#!/bin/sh\necho agentd\n"),
                ("wist-agentd-0.1.4/wist-exec", b"exec"),
                ("wist-agentd-0.1.4/README.md", b"docs"),
            ],
        );

        let bytes = fs::read(&archive).expect("read archive");
        let staged = stage_package(&bytes, &dir.join("upgrade")).expect("stage");
        let names: Vec<&str> = staged.iter().map(|item| item.name.as_str()).collect();
        assert_eq!(names, vec![AGENTD_BIN_NAME, EXEC_BIN_NAME]);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn stage_package_rejects_an_artifact_without_agentd() {
        let dir = temp_dir("stage-missing");
        let archive = dir.join("package.zip");
        write_zip(&archive, &[("wist-agentd-0.1.4/wist-exec.exe", b"exec")]);

        let bytes = fs::read(&archive).expect("read archive");
        let err = stage_package(&bytes, &dir.join("upgrade")).expect_err("must refuse");
        assert_eq!(err.reason, "artifact_invalid");
        let _ = fs::remove_dir_all(dir);
    }

    /// 制品里的 `wist-agentd` 如果是**符号链接**必须拒：`install` 会跟随它，把链接指向的东西
    /// （可能在制品之外）当成本件装进去。
    #[cfg(unix)]
    #[test]
    fn find_binaries_rejects_a_symlinked_agentd() {
        let dir = temp_dir("find-symlink");
        let outside = dir.join("outside-binary");
        fs::write(&outside, "#!/bin/sh\necho pwned\n").expect("write target");
        std::os::unix::fs::symlink(&outside, dir.join(AGENTD_BIN_NAME)).expect("symlink");

        let err = find_binaries(&dir).expect_err("symlink must be refused");
        assert_eq!(err.reason, "artifact_invalid", "{err:?}");
        let _ = fs::remove_dir_all(dir);
    }

    /// 制品里出现**两份**同名已知件是有歧义的（哪一份才是要装的？），正规产出不会这样 —— 拒，
    /// 而不是「先遍历到谁就装谁」。
    #[test]
    fn find_binaries_rejects_a_duplicate_known_binary() {
        let dir = temp_dir("find-duplicate");
        let nested = dir.join("nested");
        fs::create_dir_all(&nested).expect("nested");
        fs::write(dir.join(AGENTD_BIN_NAME), "#!/bin/sh\necho a\n").expect("write a");
        fs::write(nested.join(AGENTD_BIN_NAME), "#!/bin/sh\necho b\n").expect("write b");

        let err = find_binaries(&dir).expect_err("duplicate must be refused");
        assert_eq!(err.reason, "artifact_invalid", "{err:?}");
        assert!(err.detail.contains("more than one"), "{}", err.detail);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn stage_package_rebuilds_the_staging_dir_every_time() {
        let dir = temp_dir("stage-rebuild");
        let staging = dir.join("upgrade");
        fs::create_dir_all(&staging).expect("staging");
        fs::write(staging.join("leftover"), "half-written").expect("leftover");
        stage_package(b"bare", &staging).expect("stage");
        assert!(!staging.join("leftover").exists());
        let _ = fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn verify_staged_agentd_reports_the_version_the_package_claims() {
        let dir = temp_dir("verify-version");
        let staging = dir.join("staging");
        fs::create_dir_all(&staging).expect("staging");
        let bin = fake_agentd(&staging, "0.1.4");
        let staged = vec![StagedBinary {
            name: AGENTD_BIN_NAME.to_string(),
            path: bin,
        }];

        // 现在它只负责「问一句你自称哪一版」；与目标对不对由 `resolve_target_version` 判。
        assert_eq!(verify_staged_agentd(&staged).expect("reports"), "0.1.4");
        let _ = fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn install_binaries_backs_up_and_replaces() {
        let dir = temp_dir("install");
        let bin_dir = dir.join("bin");
        fs::create_dir_all(&bin_dir).expect("bin dir");
        let installed = fake_agentd(&bin_dir, "0.1.3");
        let staged = dir.join("staged");
        fs::create_dir_all(&staged).expect("staged");
        let new_bin = fake_agentd(&staged, "0.1.4");
        let items = vec![StagedBinary {
            name: AGENTD_BIN_NAME.to_string(),
            path: new_bin,
        }];

        let backups = install_binaries(&items, &bin_dir, "0.1.3", false).expect("install");
        assert_eq!(backups.len(), 1);
        assert!(backups[0].backup.is_file(), "old binary must be kept");
        let installed_text = fs::read_to_string(&installed).expect("read installed");
        assert!(installed_text.contains("0.1.4"), "{installed_text}");

        restore_backups(&backups, &bin_dir).expect("rollback");
        let restored = fs::read_to_string(&installed).expect("read restored");
        assert!(restored.contains("0.1.3"), "{restored}");
        assert!(backups[0].backup.is_file(), "backup survives rollback");
        let _ = fs::remove_dir_all(dir);
    }

    /// 换之前**本来不存在**的位置：回滚要把它删掉（回到原样），
    /// 而不是去找一份不存在的备份、把整轮回滚卡在那儿。
    #[cfg(unix)]
    #[test]
    fn restoring_a_binary_that_did_not_exist_before_removes_it() {
        let dir = temp_dir("restore-missing");
        let bin_dir = dir.join("bin");
        fs::create_dir_all(&bin_dir).expect("bin dir");
        let staged = dir.join("staged");
        fs::create_dir_all(&staged).expect("staged");
        let new_bin = staged.join(EXEC_BIN_NAME);
        fs::write(&new_bin, "#!/bin/sh\nexit 0\n").expect("write staged exec");
        // 只带来执行器，而机器上本来没有它（裸包装升到三件套制品）。
        let items = vec![StagedBinary {
            name: EXEC_BIN_NAME.to_string(),
            path: new_bin,
        }];

        let backups = install_binaries(&items, &bin_dir, "0.1.3", false).expect("install");
        assert!(bin_dir.join(EXEC_BIN_NAME).is_file(), "新件该被装上");
        assert!(!backups[0].backup.exists(), "本来没有的件不该有备份");
        assert!(!backups[0].existed);

        restore_backups(&backups, &bin_dir).expect("rollback");
        assert!(
            !bin_dir.join(EXEC_BIN_NAME).exists(),
            "回滚后该回到「本来没有」"
        );
        let _ = fs::remove_dir_all(dir);
    }

    /// `existed` 但备份文件不在（备份那一步没成功 / 被占位）：回滚必须报 `rollback_failed`，
    /// 而不是假装放回了旧件 —— 否则机器停在一个没人核对过的状态，却对外声称「已回到原样」。
    #[test]
    fn restore_backups_reports_a_missing_backup() {
        let dir = temp_dir("restore-missing-backup");
        let bin_dir = dir.join("bin");
        fs::create_dir_all(&bin_dir).expect("bin dir");
        fs::write(bin_dir.join(AGENTD_BIN_NAME), "new").expect("write installed");
        let backup = Backup {
            installed: bin_dir.join(AGENTD_BIN_NAME),
            backup: bin_dir.join(format!("{AGENTD_BIN_NAME}.bak-0.1.3")),
            existed: true,
        };
        let err = restore_backups(&[backup], &bin_dir).expect_err("must refuse");
        assert_eq!(err.reason, "rollback_failed");
        let _ = fs::remove_dir_all(dir);
    }

    /// Windows 换件：先把在跑的映像改名，再把新文件放到正式路径。
    ///
    /// 关键点是**运行中的 exe 不能覆盖、但能改名**——这正是 swap 依赖的那条语义。
    #[cfg(windows)]
    #[test]
    fn windows_swap_retires_the_old_image_and_places_the_new_one() {
        let dir = temp_dir("win-swap");
        let installed = dir.join("wist-agentd.exe");
        let staged = dir.join("wist-agentd.exe.new");
        fs::write(&installed, b"OLD").expect("old image");
        fs::write(&staged, b"NEW").expect("new image");

        swap_binary_windows(&staged, &installed).expect("swap");

        assert_eq!(fs::read(&installed).expect("installed"), b"NEW");
        let retired = retired_path(&installed);
        assert_eq!(fs::read(&retired).expect("retired"), b"OLD");
        assert!(!staged.exists(), "新件应该被改名走了，不该留副本");
    }

    /// 退场后落位失败不能把正式路径留空：必须把刚退场的原文件改名放回去。
    #[cfg(windows)]
    #[test]
    fn windows_place_failure_restores_the_retired_image() {
        let dir = temp_dir("win-place-fail");
        let installed = dir.join("wist-agentd.exe");
        let missing = dir.join("wist-agentd.exe.new");
        fs::write(&installed, b"OLD").expect("old image");

        let err = place_binary(&missing, &installed, "install_failed").expect_err("must fail");

        assert_eq!(err.reason, "install_failed");
        assert_eq!(fs::read(&installed).expect("installed restored"), b"OLD");
        assert!(
            !retired_path(&installed).exists(),
            "退场件应该被放回，而不是留在 .old"
        );
        let _ = fs::remove_dir_all(dir);
    }

    /// 退场名被占用（旧进程还映射上一份 `.old`）时，换一个带序号的 `.old` 名，
    /// 不能因为改名失败就把换件/回滚整体卡死。
    #[cfg(windows)]
    #[test]
    fn windows_swap_falls_back_to_a_numbered_retired_name() {
        let dir = temp_dir("win-swap-collision");
        let installed = dir.join("wist-agentd.exe");
        let staged = dir.join("wist-agentd.exe.new");
        // `.old` 是个目录：删不掉、也不能被 rename 覆盖，模拟被旧进程占着。
        fs::create_dir_all(retired_path(&installed)).expect("occupied base");
        fs::write(&installed, b"OLD").expect("old image");
        fs::write(&staged, b"NEW").expect("new image");

        swap_binary_windows(&staged, &installed).expect("swap");

        assert_eq!(fs::read(&installed).expect("installed"), b"NEW");
        let fallback = dir.join("wist-agentd.exe.1.old");
        assert_eq!(fs::read(&fallback).expect("fallback retired"), b"OLD");
        let _ = fs::remove_dir_all(dir);
    }

    /// 旧映像被占用时删不掉是常态，清理只能尽力而为；不能因此报错。
    #[cfg(windows)]
    #[test]
    fn cleanup_retired_binaries_removes_what_it_can() {
        let dir = temp_dir("win-cleanup");
        fs::create_dir_all(&dir).expect("dir");
        let retired = dir.join("wist-agentd.exe.old");
        let numbered = dir.join("wist-agentd.exe.1.old");
        let live = dir.join("wist-exec.exe");
        fs::write(&retired, b"OLD").expect("retired");
        fs::write(&numbered, b"OLD").expect("numbered");
        fs::write(&live, b"LIVE").expect("live");

        cleanup_retired_binaries(&dir);

        assert!(!retired.exists(), "*.old 应该被清掉");
        assert!(!numbered.exists(), "带序号的 *.old 也要清掉");
        assert!(live.exists(), "绝不能碰正式文件");
        let _ = fs::remove_dir_all(dir);
    }

    /// 回滚不得依赖外部 `install` / `mv`（Windows 上没有）：用标准文件操作完成
    /// 「备份进回滚位置 → 换入正式路径」，备份本身保留。
    #[test]
    fn restore_backups_replaces_files_without_external_commands() {
        let dir = temp_dir("restore-plain");
        let bin_dir = dir.join("bin");
        fs::create_dir_all(&bin_dir).expect("bin dir");
        let installed = bin_dir.join(AGENTD_BIN_NAME);
        fs::write(&installed, b"NEW").expect("write installed");
        let backup_path = bin_dir.join(format!("{AGENTD_BIN_NAME}.bak-0.1.3"));
        fs::write(&backup_path, b"OLD").expect("write backup");
        let backup = Backup {
            installed: installed.clone(),
            backup: backup_path.clone(),
            existed: true,
        };

        restore_backups(&[backup], &bin_dir).expect("rollback");

        assert_eq!(fs::read(&installed).expect("read installed"), b"OLD");
        assert_eq!(fs::read(&backup_path).expect("read backup"), b"OLD");
        assert!(
            !bin_dir.join(format!("{AGENTD_BIN_NAME}.rollback")).exists(),
            "临时回滚件应该被换走，不该留在目录里"
        );
        let _ = fs::remove_dir_all(dir);
    }

    /// 正式路径当前不存在（换件中途丢失等）：回滚仍应把备份放回去，而不是报找不到目标。
    #[test]
    fn restore_backups_recreates_a_missing_installed_file() {
        let dir = temp_dir("restore-missing-installed");
        let bin_dir = dir.join("bin");
        fs::create_dir_all(&bin_dir).expect("bin dir");
        let installed = bin_dir.join(AGENTD_BIN_NAME);
        let backup_path = bin_dir.join(format!("{AGENTD_BIN_NAME}.bak-0.1.3"));
        fs::write(&backup_path, b"OLD").expect("write backup");
        let backup = Backup {
            installed: installed.clone(),
            backup: backup_path.clone(),
            existed: true,
        };

        restore_backups(&[backup], &bin_dir).expect("rollback");

        assert_eq!(fs::read(&installed).expect("read installed"), b"OLD");
        assert_eq!(fs::read(&backup_path).expect("read backup"), b"OLD");
        let _ = fs::remove_dir_all(dir);
    }

    /// 回滚到「换之前本来没有」：删掉新装上的件；这套语义在 Windows 上也要成立。
    #[test]
    fn restore_backups_removes_files_that_did_not_exist_before() {
        let dir = temp_dir("restore-absent");
        let bin_dir = dir.join("bin");
        fs::create_dir_all(&bin_dir).expect("bin dir");
        let installed = bin_dir.join(EXEC_BIN_NAME);
        fs::write(&installed, b"NEW").expect("write installed");
        let backup = Backup {
            installed: installed.clone(),
            backup: bin_dir.join(format!("{EXEC_BIN_NAME}.bak-0.1.3")),
            existed: false,
        };

        restore_backups(&[backup], &bin_dir).expect("rollback");

        assert!(!installed.exists(), "本来没有的件应该被清掉");
        let _ = fs::remove_dir_all(dir);
    }

    /// unix 上回滚恢复出来的件必须是可执行的（否则下一次根本跑不起来）。
    #[cfg(unix)]
    #[test]
    fn restore_backups_marks_restored_files_executable() {
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_dir("restore-mode");
        let bin_dir = dir.join("bin");
        fs::create_dir_all(&bin_dir).expect("bin dir");
        let installed = bin_dir.join(AGENTD_BIN_NAME);
        fs::write(&installed, b"NEW").expect("write installed");
        let backup_path = bin_dir.join(format!("{AGENTD_BIN_NAME}.bak-0.1.3"));
        fs::write(&backup_path, b"OLD").expect("write backup");
        fs::set_permissions(&backup_path, fs::Permissions::from_mode(0o600)).expect("chmod");
        let backup = Backup {
            installed: installed.clone(),
            backup: backup_path,
            existed: true,
        };

        restore_backups(&[backup], &bin_dir).expect("rollback");

        let mode = fs::metadata(&installed)
            .expect("metadata")
            .permissions()
            .mode();
        assert!(mode & 0o111 != 0, "restored mode={mode:o}");
        let _ = fs::remove_dir_all(dir);
    }

    /// 装新件也不依赖外部 `install` / `mv`：非脚本的普通文件在任意平台都能装上并回滚。
    #[test]
    fn install_binaries_works_for_plain_files_on_every_platform() {
        let dir = temp_dir("install-plain");
        let bin_dir = dir.join("bin");
        fs::create_dir_all(&bin_dir).expect("bin dir");
        let installed = bin_dir.join(AGENTD_BIN_NAME);
        fs::write(&installed, b"OLD").expect("write old");
        let staged_dir = dir.join("staged");
        fs::create_dir_all(&staged_dir).expect("staged dir");
        let new_file = staged_dir.join(AGENTD_BIN_NAME);
        fs::write(&new_file, b"NEW").expect("write new");
        let items = vec![StagedBinary {
            name: AGENTD_BIN_NAME.to_string(),
            path: new_file,
        }];

        let backups = install_binaries(&items, &bin_dir, "0.1.3", false).expect("install");
        assert_eq!(fs::read(&installed).expect("read installed"), b"NEW");
        assert_eq!(fs::read(&backups[0].backup).expect("read backup"), b"OLD");
        assert!(!bin_dir.join(format!("{AGENTD_BIN_NAME}.new")).exists());

        restore_backups(&backups, &bin_dir).expect("rollback");
        assert_eq!(fs::read(&installed).expect("read restored"), b"OLD");
        let _ = fs::remove_dir_all(dir);
    }

    /// 换到一半失败（普通文件，不依赖脚本）：已经换掉的前一个必须回滚，
    /// 且不能留下 `.new` 半成品。
    #[test]
    fn install_binaries_rolls_back_replaced_plain_files_on_failure() {
        let dir = temp_dir("install-partial-plain");
        let bin_dir = dir.join("bin");
        fs::create_dir_all(&bin_dir).expect("bin dir");
        let installed = bin_dir.join(AGENTD_BIN_NAME);
        fs::write(&installed, b"OLD_AGENTD").expect("write old");
        let staged_dir = dir.join("staged");
        fs::create_dir_all(&staged_dir).expect("staged dir");
        let new_agentd = staged_dir.join(AGENTD_BIN_NAME);
        fs::write(&new_agentd, b"NEW_AGENTD").expect("write new");
        let items = vec![
            StagedBinary {
                name: AGENTD_BIN_NAME.to_string(),
                path: new_agentd,
            },
            StagedBinary {
                name: EXEC_BIN_NAME.to_string(),
                path: staged_dir.join("not-here"),
            },
        ];

        let err = install_binaries(&items, &bin_dir, "0.1.3", false).expect_err("must fail");

        assert_eq!(err.reason, "install_failed", "{err:?}");
        assert!(err.detail.contains("rolled back"), "{}", err.detail);
        assert_eq!(fs::read(&installed).expect("read restored"), b"OLD_AGENTD");
        assert!(!bin_dir.join(EXEC_BIN_NAME).exists());
        assert!(!bin_dir.join(format!("{AGENTD_BIN_NAME}.new")).exists());
        let _ = fs::remove_dir_all(dir);
    }

    /// 换到一半失败：**已经换掉的那几个**必须放回去。否则盘上会留一个
    /// 「agentd 是新版、exec 还是旧版」的半套制品 —— 两个件版本不一致正是「一起换」要防的事，
    /// 而这一刻还没人知道。
    #[cfg(unix)]
    #[test]
    fn a_failure_halfway_through_install_rolls_back_what_was_already_replaced() {
        let dir = temp_dir("install-partial");
        let bin_dir = dir.join("bin");
        fs::create_dir_all(&bin_dir).expect("bin dir");
        let installed_agentd = fake_agentd(&bin_dir, "0.1.3");
        let staged = dir.join("staged");
        fs::create_dir_all(&staged).expect("staged");
        let new_agentd = fake_agentd(&staged, "0.1.4");
        let items = vec![
            StagedBinary {
                name: AGENTD_BIN_NAME.to_string(),
                path: new_agentd,
            },
            // 第二个件的实体不在（制品不完整 / 文件半途丢了）：`install` 这一步会失败。
            StagedBinary {
                name: EXEC_BIN_NAME.to_string(),
                path: staged.join("not-here"),
            },
        ];

        let err = install_binaries(&items, &bin_dir, "0.1.3", false).expect_err("必须失败");
        assert_eq!(err.reason, "install_failed", "{err:?}");
        assert!(err.detail.contains("rolled back"), "{}", err.detail);

        // 第一个件已经换过，必须回滚；第二个件从没被换上。
        let restored = fs::read_to_string(&installed_agentd).expect("read agentd");
        assert!(restored.contains("0.1.3"), "{restored}");
        assert!(!bin_dir.join(EXEC_BIN_NAME).exists());
        let _ = fs::remove_dir_all(dir);
    }

    /// 「升级不许把机器变成混合版本」：只有「换完三件齐全」与「换完只有 agentd」两种放行。
    #[test]
    fn an_upgrade_must_not_leave_a_mixed_set_of_binaries() {
        let dir = temp_dir("mixed-bins");
        let bin_dir = dir.join("bin");
        let staged_dir = dir.join("staged");
        fs::create_dir_all(&bin_dir).expect("bin dir");
        fs::create_dir_all(&staged_dir).expect("staged dir");

        let staged = |names: &[&str]| -> Vec<StagedBinary> {
            names
                .iter()
                .map(|name| StagedBinary {
                    name: (*name).to_string(),
                    path: staged_dir.join(name),
                })
                .collect()
        };

        let full: &[&str] = &[AGENTD_BIN_NAME, EXEC_BIN_NAME, UPGRADER_BIN_NAME];
        let bare: &[&str] = &[AGENTD_BIN_NAME];
        let no_upgrader: &[&str] = &[AGENTD_BIN_NAME, EXEC_BIN_NAME];

        // (盘上原本有谁, 制品带了谁, 该不该放行)
        let cases: [(&[&str], &[&str], bool); 6] = [
            (bare, full, true),         // 裸机升三件套：补全，放行
            (full, full, true),         // 三件套升三件套
            (bare, bare, true),         // 裸机升裸包（网关内置的形态）
            (full, bare, false),        // 裸包盖三件套：会留下 agentd 新版 + 另两件旧版
            (full, no_upgrader, false), // 漏件的制品
            (bare, no_upgrader, false), // 会有 exec 而没有 upgrader：将来没人能换 agentd
        ];
        for (installed, artifact, allowed) in cases {
            let _ = fs::remove_dir_all(&bin_dir);
            fs::create_dir_all(&bin_dir).expect("bin dir");
            for name in installed {
                fs::write(bin_dir.join(name), b"old").expect("write installed");
            }
            let outcome = check_upgrade_keeps_bin_directory_consistent(&staged(artifact), &bin_dir);
            assert_eq!(
                outcome.is_ok(),
                allowed,
                "installed={installed:?} artifact={artifact:?}: {outcome:?}"
            );
            if let Err(err) = outcome {
                assert_eq!(err.reason, "artifact_invalid");
            }
        }
        let _ = fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn install_binaries_dry_run_touches_nothing() {
        let dir = temp_dir("install-dry");
        let bin_dir = dir.join("bin");
        fs::create_dir_all(&bin_dir).expect("bin dir");
        let installed = fake_agentd(&bin_dir, "0.1.3");
        let staged = dir.join("staged");
        fs::create_dir_all(&staged).expect("staged");
        let new_bin = fake_agentd(&staged, "0.1.4");
        let items = vec![StagedBinary {
            name: AGENTD_BIN_NAME.to_string(),
            path: new_bin,
        }];

        let backups = install_binaries(&items, &bin_dir, "0.1.3", true).expect("dry run");
        assert_eq!(backups.len(), 1);
        assert!(!backups[0].backup.exists());
        let installed_text = fs::read_to_string(&installed).expect("read installed");
        assert!(installed_text.contains("0.1.3"), "{installed_text}");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn parse_spec_reads_the_optional_allow_downgrade() {
        // `allow_downgrade` 可省、可显式给：给 `true` 就认，缺字段默认 `false`（只前进）。
        let spec = parse_spec(
            r#"{"package_url":"https://gw/x","package_sha256":"abc","allow_downgrade":true}"#,
        )
        .expect("parse");
        assert!(spec.allow_downgrade);

        let spec =
            parse_spec(r#"{"package_url":"https://gw/x","package_sha256":"abc"}"#).expect("parse");
        assert!(!spec.allow_downgrade, "缺字段时默认就必须是「只前进」");
    }

    #[test]
    fn declared_downgrade_is_allowed() {
        let dir = temp_dir("allow-downgrade");
        let mut req = request(dir.join(AGENTD_BIN_NAME));
        req.current_version = "0.1.5".to_string();
        req.target_version = Some("0.1.3".to_string());
        req.allow_downgrade = true;

        // 显式声明降级：校验放行，目标版本仍以（这里的显式值 = 包内自报）为准。
        validate_request(&req).expect("declared downgrade passes validate");
        assert_eq!(
            resolve_target_version(&req, "0.1.3").expect("declared downgrade resolves"),
            "0.1.3"
        );

        // 同版本（重装）也放行。
        req.current_version = "0.1.3".to_string();
        validate_request(&req).expect("declared reinstall passes validate");
        assert_eq!(
            resolve_target_version(&req, "0.1.3").expect("declared reinstall resolves"),
            "0.1.3"
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn downgrade_is_refused_unless_declared() {
        let dir = temp_dir("refuse-downgrade");
        let mut req = request(dir.join(AGENTD_BIN_NAME));
        req.current_version = "0.1.5".to_string();
        req.target_version = Some("0.1.3".to_string());
        // 缺省（或显式 `false`）= 只前进：降级与重装照样拒。
        assert!(!req.allow_downgrade, "默认必须是「只前进」");

        let err = validate_request(&req).expect_err("default must refuse downgrade");
        assert_eq!(err.reason, "not_newer", "{err}");
        let err = resolve_target_version(&req, "0.1.3").expect_err("default must refuse downgrade");
        assert_eq!(err.reason, "not_newer", "{err}");

        // 显式 `false` 与缺省等价。
        req.allow_downgrade = false;
        let err = validate_request(&req).expect_err("explicit false must refuse");
        assert_eq!(err.reason, "not_newer", "{err}");
        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn fetch_package_sends_no_authorization_header() {
        let dir = temp_dir("fetch-cert");
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let source = format!("http://{}/package", listener.local_addr().expect("addr"));
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let mut request_bytes = Vec::new();
            loop {
                let mut chunk = [0u8; 1024];
                let read = socket.read(&mut chunk).await.expect("read");
                if read == 0 {
                    break;
                }
                request_bytes.extend_from_slice(&chunk[..read]);
                if request_bytes.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            let request = String::from_utf8_lossy(&request_bytes);
            // 凭据走客户端证书（mTLS）：取包请求不再带 Authorization 头。
            assert!(
                !request.to_lowercase().contains("authorization:"),
                "{request}"
            );
            socket
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 3\r\nconnection: close\r\n\r\nPKG")
                .await
                .expect("write response");
        });

        let config = config_with_state(&dir);
        let bytes = fetch_package(&config, &source).await.expect("fetch");
        server.await.expect("server task");

        assert_eq!(bytes, b"PKG");
        let _ = fs::remove_dir_all(dir);
    }

    /// 取包有大小上限：对端报一个超过上限的 `content-length` 时**先拦**，不去读那个体。
    /// 没有这道，`response.bytes()` 无界 —— 坏掉 / 被投毒的网关能把 agentd 内存吃光。
    #[tokio::test]
    async fn fetch_package_rejects_an_oversized_content_length() {
        let dir = temp_dir("fetch-too-large");
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let source = format!("http://{}/package", listener.local_addr().expect("addr"));
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let mut request_bytes = Vec::new();
            loop {
                let mut chunk = [0u8; 1024];
                let read = socket.read(&mut chunk).await.expect("read");
                if read == 0 {
                    break;
                }
                request_bytes.extend_from_slice(&chunk[..read]);
                if request_bytes.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            // 只发头、不发体：要钉的正是「在读到 body 之前就按 content-length 拒掉」。
            socket
                .write_all(
                    b"HTTP/1.1 200 OK\r\ncontent-length: 900000000000\r\nconnection: close\r\n\r\n",
                )
                .await
                .expect("write response");
            // 留一会儿再关，免得 RST 抢在客户端读到头之前。
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        });

        let config = config_with_state(&dir);
        let err = fetch_package(&config, &source)
            .await
            .expect_err("must refuse");
        assert_eq!(err.reason, "package_too_large", "{err:?}");
        server.await.expect("server task");
        let _ = fs::remove_dir_all(dir);
    }

    /// 本地路径分支不发 HTTP：直接读文件，与任何凭据无关。
    #[cfg(unix)]
    #[tokio::test]
    async fn fetch_package_reads_a_local_path() {
        let dir = temp_dir("fetch-local");
        let package = dir.join("package.tar.gz");
        fs::write(&package, b"LOCAL").expect("write package");
        let config = config_with_state(&dir);
        let bytes = fetch_package(&config, &package.display().to_string())
            .await
            .expect("local read");
        assert_eq!(bytes, b"LOCAL");
        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn apply_reports_an_unreachable_package_without_touching_anything() {
        let dir = temp_dir("apply-fetch");
        let state_dir = dir.join("state");
        fs::create_dir_all(&state_dir).expect("state dir");
        let config = config_with_state(&state_dir);
        let request = request(dir.join(AGENTD_BIN_NAME));

        let record = apply(&config, &request, &UpgradeOptions::default()).await;
        assert_eq!(record.status, "failed");
        assert_eq!(record.step, "fetch");
        assert!(record.detail.contains("package_unavailable"), "{record:?}");
        // 记录必须落盘：agentd 重启后要靠它回报，也不能让「记不上账」变成静默失败。
        let stored: UpgradeRecord =
            read_json(&state_dir.join(UPGRADE_RECORD_FILE)).expect("record stored");
        assert_eq!(stored.status, "failed");
        let _ = fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn apply_dry_run_stops_before_install_and_succeeds() {
        let dir = temp_dir("apply-dry");
        let state_dir = dir.join("state");
        let bin_dir = dir.join("bin");
        fs::create_dir_all(&state_dir).expect("state dir");
        fs::create_dir_all(&bin_dir).expect("bin dir");
        let installed = fake_agentd(&bin_dir, "0.1.3");
        // 制品：一个自称 0.1.4 的 agentd，放在本地路径上（离线演练）。
        let artifact = dir.join("artifact");
        fs::create_dir_all(&artifact).expect("artifact dir");
        let packaged = artifact.join(AGENTD_BIN_NAME);
        fs::write(&packaged, "#!/bin/sh\necho \"wist-agentd 0.1.4\"\n").expect("write artifact");
        let bytes = fs::read(&packaged).expect("read artifact");

        let config = config_with_state(&state_dir);
        let mut request = request(installed.clone());
        request.package_url = packaged.display().to_string();
        request.package_sha256 = sha256_hex_bytes(&bytes);

        let record = apply(&config, &request, &UpgradeOptions::default()).await;
        assert_eq!(record.status, "succeeded", "{record:?}");
        assert_eq!(record.step, "install");
        let installed_text = fs::read_to_string(&installed).expect("read installed");
        assert!(installed_text.contains("0.1.3"), "dry run must not replace");
        let _ = fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn apply_rolls_back_binaries_when_restart_fails() {
        let dir = temp_dir("apply-restart-rollback");
        let state_dir = dir.join("state");
        let bin_dir = dir.join("bin");
        fs::create_dir_all(&state_dir).expect("state dir");
        fs::create_dir_all(&bin_dir).expect("bin dir");
        let installed = fake_agentd(&bin_dir, "0.1.3");
        let artifact = dir.join("artifact");
        fs::create_dir_all(&artifact).expect("artifact dir");
        let packaged = artifact.join(AGENTD_BIN_NAME);
        fs::write(&packaged, "#!/bin/sh\necho \"wist-agentd 0.1.4\"\n").expect("write artifact");
        let bytes = fs::read(&packaged).expect("read artifact");

        let config = config_with_state(&state_dir);
        let mut request = request(installed.clone());
        request.package_url = packaged.display().to_string();
        request.package_sha256 = sha256_hex_bytes(&bytes);
        let options = UpgradeOptions {
            dry_run: false,
            restart: RestartPlan::Command {
                program: "wist-upgrade-test-no-such-program".to_string(),
                args: Vec::new(),
            },
            ..UpgradeOptions::default()
        };

        let record = apply(&config, &request, &options).await;
        assert_eq!(record.status, "rolled_back", "{record:?}");
        assert!(record.detail.contains("restart_failed"), "{record:?}");
        assert!(
            record.detail.contains("restart after rollback failed"),
            "{record:?}"
        );
        let restored = fs::read_to_string(&installed).expect("read restored");
        assert!(restored.contains("0.1.3"), "{restored}");
        assert!(
            bin_dir
                .join(format!("{AGENTD_BIN_NAME}.bak-0.1.3"))
                .is_file(),
            "rollback must keep the backup"
        );
        let _ = fs::remove_dir_all(dir);
    }

    /// 重启命令成功但新版在等待窗口内从未报告就绪：一样要回滚并保留备份。
    #[cfg(unix)]
    #[tokio::test]
    async fn apply_rolls_back_binaries_when_new_version_never_reports_ready() {
        let dir = temp_dir("apply-not-ready");
        let state_dir = dir.join("state");
        let bin_dir = dir.join("bin");
        fs::create_dir_all(&state_dir).expect("state dir");
        fs::create_dir_all(&bin_dir).expect("bin dir");
        let installed = fake_agentd(&bin_dir, "0.1.3");
        let artifact = dir.join("artifact");
        fs::create_dir_all(&artifact).expect("artifact dir");
        let packaged = artifact.join(AGENTD_BIN_NAME);
        fs::write(&packaged, "#!/bin/sh\necho \"wist-agentd 0.1.4\"\n").expect("write artifact");
        let bytes = fs::read(&packaged).expect("read artifact");

        let config = config_with_state(&state_dir);
        let mut request = request(installed.clone());
        request.package_url = packaged.display().to_string();
        request.package_sha256 = sha256_hex_bytes(&bytes);
        let options = UpgradeOptions {
            dry_run: false,
            ready_wait: Duration::from_millis(50),
            restart: RestartPlan::Command {
                program: "true".to_string(),
                args: Vec::new(),
            },
            ..UpgradeOptions::default()
        };

        let record = apply(&config, &request, &options).await;

        assert_eq!(record.status, "rolled_back", "{record:?}");
        assert!(record.detail.contains("not_ready"), "{record:?}");
        assert!(!record.detail.contains("rollback failed"), "{record:?}");
        assert!(
            !record.detail.contains("restart after rollback failed"),
            "{record:?}"
        );
        let restored = fs::read_to_string(&installed).expect("read restored");
        assert!(restored.contains("0.1.3"), "{restored}");
        assert!(
            bin_dir
                .join(format!("{AGENTD_BIN_NAME}.bak-0.1.3"))
                .is_file(),
            "rollback must keep the backup"
        );
        let _ = fs::remove_dir_all(dir);
    }

    /// 回滚本身失败时不能落成 `rolled_back`：记录必须是 `failed`，磁盘状态如实保留（失败时仍是新版）。
    #[cfg(unix)]
    #[tokio::test]
    async fn apply_marks_failed_when_rollback_cannot_restore_the_backup() {
        let dir = temp_dir("apply-rollback-fails");
        let state_dir = dir.join("state");
        let bin_dir = dir.join("bin");
        fs::create_dir_all(&state_dir).expect("state dir");
        fs::create_dir_all(&bin_dir).expect("bin dir");
        let installed = fake_agentd(&bin_dir, "0.1.3");
        let artifact = dir.join("artifact");
        fs::create_dir_all(&artifact).expect("artifact dir");
        let packaged = artifact.join(AGENTD_BIN_NAME);
        fs::write(&packaged, "#!/bin/sh\necho \"wist-agentd 0.1.4\"\n").expect("write artifact");
        let bytes = fs::read(&packaged).expect("read artifact");
        let backup = bin_dir.join(format!("{AGENTD_BIN_NAME}.bak-0.1.3"));

        let config = config_with_state(&state_dir);
        let mut request = request(installed.clone());
        request.package_url = packaged.display().to_string();
        request.package_sha256 = sha256_hex_bytes(&bytes);
        let options = UpgradeOptions {
            dry_run: false,
            restart: RestartPlan::Command {
                program: "sh".to_string(),
                // 模拟备份在重启后被破坏/丢失：回滚找不到备份 → rollback_failed。
                args: vec![
                    "-c".to_string(),
                    "rm -f \"$1\"; exit 1".to_string(),
                    "sh".to_string(),
                    backup.display().to_string(),
                ],
            },
            ..UpgradeOptions::default()
        };

        let record = apply(&config, &request, &options).await;

        assert_eq!(record.status, "failed", "{record:?}");
        assert!(record.detail.contains("restart_failed"), "{record:?}");
        assert!(record.detail.contains("rollback failed"), "{record:?}");
        assert!(
            record.detail.contains("restart after rollback failed"),
            "{record:?}"
        );
        let installed_text = fs::read_to_string(&installed).expect("read installed");
        assert!(
            installed_text.contains("0.1.4"),
            "rollback failed, so the new binary must still be on disk: {installed_text}"
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn apply_derives_the_target_version_from_the_package_when_not_given() {
        let dir = temp_dir("apply-derived");
        let state_dir = dir.join("state");
        let bin_dir = dir.join("bin");
        fs::create_dir_all(&state_dir).expect("state dir");
        fs::create_dir_all(&bin_dir).expect("bin dir");
        let installed = fake_agentd(&bin_dir, "0.1.3");
        let artifact = dir.join("artifact");
        fs::create_dir_all(&artifact).expect("artifact dir");
        let packaged = artifact.join(AGENTD_BIN_NAME);
        fs::write(&packaged, "#!/bin/sh\necho \"wist-agentd 0.1.4\"\n").expect("write artifact");
        let bytes = fs::read(&packaged).expect("read artifact");

        let config = config_with_state(&state_dir);
        let mut request = request(installed);
        request.target_version = None; // 没给 → 以包内 agentd 自报的版本为准
        request.package_url = packaged.display().to_string();
        request.package_sha256 = sha256_hex_bytes(&bytes);

        let record = apply(&config, &request, &UpgradeOptions::default()).await;
        assert_eq!(record.status, "succeeded", "{record:?}");
        assert_eq!(record.to_version, "0.1.4", "目标版本应从包里推出来");
        let _ = fs::remove_dir_all(dir);
    }

    /// 降级全流程（演练到换件前）：声明降级则落地，记录里 `from` 高 `to` 低，状态仍是成功 ——
    /// 不因为「版本变小」被判失败。没声明则在验制品这步被 `not_newer` 拦下。
    #[cfg(unix)]
    #[tokio::test]
    async fn apply_records_a_declared_downgrade_as_succeeded_high_to_low() {
        let dir = temp_dir("apply-downgrade");
        let state_dir = dir.join("state");
        let bin_dir = dir.join("bin");
        fs::create_dir_all(&state_dir).expect("state dir");
        fs::create_dir_all(&bin_dir).expect("bin dir");
        // 盘上跑的是 0.1.5，包里是更低的 0.1.3。
        let installed = fake_agentd(&bin_dir, "0.1.5");
        let artifact = dir.join("artifact");
        fs::create_dir_all(&artifact).expect("artifact dir");
        let packaged = artifact.join(AGENTD_BIN_NAME);
        fs::write(&packaged, "#!/bin/sh\necho \"wist-agentd 0.1.3\"\n").expect("write artifact");
        let bytes = fs::read(&packaged).expect("read artifact");

        let config = config_with_state(&state_dir);
        let mut request = request(installed);
        request.current_version = "0.1.5".to_string();
        request.target_version = None; // 版本由包内自报决定 → 更低的 0.1.3
        request.package_url = packaged.display().to_string();
        request.package_sha256 = sha256_hex_bytes(&bytes);

        // 没声明降级：默认只前进，在“验制品”这步被 `not_newer` 拦住（不落件）。
        let record = apply(&config, &request, &UpgradeOptions::default()).await;
        assert_eq!(record.status, "failed", "{record:?}");
        assert_eq!(record.step, "verify_artifact", "{record:?}");
        assert!(record.detail.contains("not_newer"), "{record:?}");

        // 显式声明降级：放行；演练停在换件前，记录里 from 高 to 低，状态是成功。
        request.allow_downgrade = true;
        let record = apply(&config, &request, &UpgradeOptions::default()).await;
        assert_eq!(record.status, "succeeded", "{record:?}");
        assert_eq!(record.step, "install", "{record:?}");
        assert_eq!(record.from_version, "0.1.5");
        assert_eq!(record.to_version, "0.1.3");
        // 演练不落件：旧件原样在。
        let installed_text =
            fs::read_to_string(bin_dir.join(AGENTD_BIN_NAME)).expect("read installed");
        assert!(
            installed_text.contains("0.1.5"),
            "dry run must not replace: {installed_text}"
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn wait_for_version_reads_the_running_state() {
        let dir = temp_dir("wait-ready");
        let state_dir = dir.join("state");
        fs::create_dir_all(&state_dir).expect("state dir");
        let path = state_dir.join(wist_shared::paths::AGENT_RUNTIME_FILE);
        let state = AgentRuntimeState::new(
            "agent-a".to_string(),
            "instance-a".to_string(),
            "0.1.4".to_string(),
            RuntimeMode::Normal,
            now_rfc3339(),
        );
        write_json_atomic(&path, &state).expect("store runtime state");

        assert!(
            wait_for_version(&state_dir, "0.1.4", Duration::from_millis(200)).await,
            "matching version must be seen"
        );
        assert!(
            !wait_for_version(&state_dir, "9.9.9", Duration::from_millis(200)).await,
            "other version must time out"
        );
        let _ = fs::remove_dir_all(dir);
    }

    /// 降级专用：就绪判据是 `==`，不是「必须比原来更高」。
    ///
    /// 场景：原本跑 0.1.5，降级到 0.1.3。重启那一刻盘上的状态还是**高的** 0.1.5，
    /// 此时等 0.1.3 必须判「还没起来」；新版自报 0.1.3 后才算就绪 —— 这证明判据对低版本同样成立。
    #[tokio::test]
    async fn wait_for_version_accepts_a_lower_downgrade_target() {
        let dir = temp_dir("wait-downgrade");
        let state_dir = dir.join("state");
        fs::create_dir_all(&state_dir).expect("state dir");
        let path = state_dir.join(wist_shared::paths::AGENT_RUNTIME_FILE);

        // 旧（高）版本还在报着：它不等于降级目标，不能当成「新版本起来了」。
        let old = AgentRuntimeState::new(
            "agent-a".to_string(),
            "instance-a".to_string(),
            "0.1.5".to_string(),
            RuntimeMode::Normal,
            now_rfc3339(),
        );
        write_json_atomic(&path, &old).expect("store old runtime state");
        assert!(
            !wait_for_version(&state_dir, "0.1.3", Duration::from_millis(200)).await,
            "the still-running higher version must not satisfy a downgrade target"
        );

        // 降级后的新版自报**低**版本：`==` 成立，判就绪。
        let downgraded = AgentRuntimeState::new(
            "agent-a".to_string(),
            "instance-a".to_string(),
            "0.1.3".to_string(),
            RuntimeMode::Normal,
            now_rfc3339(),
        );
        write_json_atomic(&path, &downgraded).expect("store downgraded runtime state");
        assert!(
            wait_for_version(&state_dir, "0.1.3", Duration::from_millis(200)).await,
            "a lower (downgraded) target must count as ready"
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn running_version_requires_a_readable_runtime_state() {
        let dir = temp_dir("running-version");
        let state_dir = dir.join("state");
        fs::create_dir_all(&state_dir).expect("state dir");
        let path = state_dir.join(wist_shared::paths::AGENT_RUNTIME_FILE);

        // 没有文件：无从判断 —— 不能当成「已经是新版」。
        assert_eq!(running_version(&state_dir), None);

        // 文件在但内容坏了：同样不认。就绪判据宁可判「没起来」，也不拿坏数据当依据。
        fs::write(&path, b"{ not json").expect("write garbage");
        assert_eq!(running_version(&state_dir), None);

        // 正常一份：读出它的 `version` —— 这也是启动时被刷新的那个字段。
        let state = AgentRuntimeState::new(
            "agent-a".to_string(),
            "instance-a".to_string(),
            "0.1.5".to_string(),
            RuntimeMode::Normal,
            now_rfc3339(),
        );
        write_json_atomic(&path, &state).expect("store runtime state");
        assert_eq!(running_version(&state_dir).as_deref(), Some("0.1.5"));

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn heartbeat_freshness_ages_out() {
        let dir = temp_dir("heartbeat");
        // 没有心跳文件 = 没在跳：没有证据就不能当成活着。
        assert!(!heartbeat_is_fresh(&dir, SystemTime::now()));

        touch_heartbeat(&dir).expect("touch heartbeat");
        assert!(heartbeat_is_fresh(&dir, SystemTime::now()));
        // 阈值：过了它就旧。
        assert!(!heartbeat_is_fresh(
            &dir,
            SystemTime::now() + UPGRADER_DEAD_AFTER + Duration::from_secs(1)
        ));
        // 时间戳在未来（时钟回拨 / 跨机拷贝）不拿它当死亡证据。
        assert!(heartbeat_is_fresh(
            &dir,
            SystemTime::now() - Duration::from_secs(5)
        ));

        let _ = fs::remove_dir_all(dir);
    }
}

//! Windows 软件清单与补丁水平（`package` 面的实现）。
//!
//! 来源（都不需要管理员权限）：
//!
//! | 来源 | 位置 | 得到什么 |
//! |---|---|---|
//! | `registry_uninstall` | `HKLM/HKCU\…\CurrentVersion\Uninstall`（含 WOW6432Node） | 已安装应用：名称/版本/厂商/安装日期/安装位置 |
//! | `appx` | `Get-AppxPackage` | Appx/MSIX（不写 Uninstall 注册表） |
//! | `windows_service` | SCM 服务配置的二进制路径 | 服务可执行名（zip 解压 + 注册服务的 nginx.exe 等） |
//! | `process` | 运行中进程表（`sys_proc::snapshot`） | 裸跑 / 包装器拉起服务的可执行名（进程匹配） |
//! | `os` | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion` | 系统版本与补丁水平（`CurrentBuild` + `UBR`） |
//!
//! 为什么补丁水平用 `build + UBR` 而不是枚举 KB：
//! 合规要回答的是"这台机器补到哪个水平"，`26100.2314` 就是权威答案；逐个列 KB 既慢
//! （CBS 下几千个包）又容易把"已卸载/被取代"的补丁算进去。KB 明细留给后续切片。
//!
//! 边界：只读注册表；不读文件、不扫磁盘。`DisplayName` 为空的条目是系统组件/补丁残留，
//! 不是"装了什么软件"，按规则跳过。

use std::io;

use windows_sys::Win32::Foundation::{ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, RegCloseKey, RegEnumKeyExW,
    RegGetValueW, RegOpenKeyExW,
};

/// 一条软件/系统版本记录（平台无关中间形态，便于单测）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PackageEntry {
    /// `application` / `appx` / `os_update` / `os`
    pub kind: &'static str,
    pub name: String,
    pub version: Option<String>,
    pub publisher: Option<String>,
    /// 归一成 `YYYY-MM-DD`（注册表里常见的是 `20240131`）。
    pub install_date: Option<String>,
    pub install_location: Option<String>,
    /// `registry_uninstall` / `appx` / `windows_service` / `process` / `os`
    pub source: &'static str,
    /// Appx：`store` / `system` / `developer` / `enterprise` / `none` / `unknown`
    pub signature_kind: Option<&'static str>,
    /// Appx：`x64` / `x86` / `arm64` / `neutral` / `unknown`
    pub architecture: Option<String>,
}

/// 安装位置最多保留这么多字符（够认出装在哪个盘/目录，又不至于一条记录几 KB）。
const MAX_LOCATION_CHARS: usize = 256;

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// 一次子采集的结局（**可区分**的失败原因，不是"空"）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ScanStatus {
    /// 拿到了（可能为空列表，但确实问到了）
    Ok,
    /// 需要更高权限（.NET `UnauthorizedAccessException`）
    Denied,
    /// 超时（脚本没在时限内返回，已 kill）
    Timeout,
    /// 其它失败（解析不了 / 脚本报错），带稳定 token
    Failed(&'static str),
}

impl ScanStatus {
    pub(crate) fn token(&self) -> &'static str {
        match self {
            ScanStatus::Ok => "ok",
            ScanStatus::Denied => "permission",
            ScanStatus::Timeout => "timeout",
            ScanStatus::Failed(reason) => reason,
        }
    }
}

/// 一次完整扫描的结果：条目 + 每个子源的状态。
///
/// 为什么要带状态：Appx 与 KB 原来失败就 `unwrap_or_default()` 变成空列表，
/// 于是"读不到"和"没装"在页面上长得一样——这正是本仓一直在防的那类失败。
#[derive(Debug, Clone, Default)]
pub(crate) struct PackageScan {
    pub entries: Vec<PackageEntry>,
    /// Uninstall 根键能不能打开
    pub uninstall_readable: bool,
    pub appx: ScanStatus,
    pub hotfix: ScanStatus,
    /// 新子源（服务二进制 / 运行中进程可执行名）的读取状态。
    pub service: ScanStatus,
    pub process: ScanStatus,
}

impl Default for ScanStatus {
    fn default() -> Self {
        ScanStatus::Ok
    }
}

/// 采集全部应用 + 一条系统版本记录。
pub(crate) fn collect() -> PackageScan {
    let mut entries = Vec::new();
    entries.extend(uninstall_entries());
    // Appx/MSIX：不写 Uninstall 注册表，必须单独取。失败**不再静默**——状态随结果返回。
    let (appx_entries, appx) = match appx_entries() {
        Ok(entries) => (entries, ScanStatus::Ok),
        Err(status) => (Vec::new(), status),
    };
    entries.extend(appx_entries);
    // KB 明细：只作**证据**（变更/时间线），不用于"是否已打某补丁"的判定。
    let (kb_entries, hotfix) = match kb_entries() {
        Ok(entries) => (entries, ScanStatus::Ok),
        Err(status) => (Vec::new(), status),
    };
    entries.extend(kb_entries);
    if let Some(os) = os_release() {
        entries.push(os);
    }

    // 补充来源：SCM 服务的二进制路径 + 运行中进程的映像名。
    // 常见服务（nginx / redis / …）在 Windows 上常以 zip 解压 + 注册服务、或直接裸跑部署，
    // 不写 Uninstall 注册表，原来的 registry / Appx 来源看不到它们。
    // 只保留命中白名单的可执行名；已在命中白名单的安装记录目录下的 exe 不重复报。
    let installed_locations: Vec<String> = entries
        .iter()
        .filter(|entry| matches!(entry.source, "registry_uninstall" | "appx"))
        .filter(|entry| crate::discovery::package::is_server_software(&entry.name))
        .filter_map(|entry| entry.install_location.clone())
        .collect();
    let (service, services) = match super::service_windows::list_services_without_sid() {
        Ok(rows) => (
            ScanStatus::Ok,
            rows.into_iter()
                .map(|row| crate::discovery::package::ServiceExecutable {
                    application_path: super::service_windows::application_path(
                        &row.name,
                        row.executable_path.as_deref(),
                    ),
                    executable_path: row.executable_path,
                    display_name: row.display_name,
                    service_name: row.name,
                    running: row.state == "running",
                })
                .collect::<Vec<_>>(),
        ),
        Err(err) => (
            classify_sub_source_error(&err, "service_failed"),
            Vec::new(),
        ),
    };
    // 只取 exe 路径（不刷内存/CPU）：package 面只需要运行中进程的映像名。
    let (process, process_paths) = match crate::sys_proc::executable_paths() {
        Ok(paths) => (ScanStatus::Ok, paths),
        Err(_) => (ScanStatus::Failed("process_failed"), Vec::new()),
    };
    for candidate in crate::discovery::package::executable_package_entries(
        &installed_locations,
        &services,
        &process_paths,
    ) {
        entries.push(PackageEntry {
            kind: "application",
            name: candidate.name,
            version: None,
            publisher: None,
            install_date: None,
            install_location: candidate
                .install_location
                .map(|dir| truncate(&dir, MAX_LOCATION_CHARS)),
            source: candidate.source,
            signature_kind: None,
            architecture: None,
        });
    }

    sort_and_dedup(&mut entries);
    PackageScan {
        entries,
        uninstall_readable: uninstall_root_readable(),
        appx,
        hotfix,
        service,
        process,
    }
}

/// 新子源的读取失败分类：拒绝访问（5）是 `Denied`，其余带稳定 token 的 `Failed`。
fn classify_sub_source_error(err: &io::Error, token: &'static str) -> ScanStatus {
    if err.raw_os_error() == Some(5) {
        ScanStatus::Denied
    } else {
        ScanStatus::Failed(token)
    }
}

/// 三个视角的 Uninstall 键：机器级 64 位、机器级 32 位、当前用户。
fn uninstall_entries() -> Vec<PackageEntry> {
    const UNINSTALL: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
    const UNINSTALL_WOW: &str = r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall";

    let targets: [(HKEY, &str); 3] = [
        (HKEY_LOCAL_MACHINE, UNINSTALL),
        (HKEY_LOCAL_MACHINE, UNINSTALL_WOW),
        (HKEY_CURRENT_USER, UNINSTALL),
    ];
    let mut entries = Vec::new();
    for (root, subkey) in targets {
        for child in subkeys(root, subkey) {
            let path = format!(r"{subkey}\{child}");
            let Some(name) = query_string(root, &path, "DisplayName") else {
                continue; // 没有 DisplayName = 系统组件/补丁残留，不算"装了什么软件"
            };
            let name = name.trim().to_string();
            if name.is_empty() {
                continue;
            }
            entries.push(PackageEntry {
                kind: "application",
                name,
                version: query_string(root, &path, "DisplayVersion")
                    .filter(|v| !v.trim().is_empty()),
                publisher: query_string(root, &path, "Publisher").filter(|v| !v.trim().is_empty()),
                install_date: query_string(root, &path, "InstallDate")
                    .and_then(|raw| normalize_install_date(&raw)),
                install_location: crate::discovery::package::windows_registry_install_location(
                    query_string(root, &path, "InstallLocation").as_deref(),
                    query_string(root, &path, "DisplayIcon").as_deref(),
                    query_string(root, &path, "UninstallString").as_deref(),
                )
                .map(|v| truncate(&v, MAX_LOCATION_CHARS)),
                source: "registry_uninstall",
                signature_kind: None,
                architecture: None,
            });
        }
    }
    entries
}

/// KB 明细（`Get-HotFix`）。
///
/// **语义**：这是**证据**，不是判定依据。判定"是否已打某补丁"请用 build+UBR——
/// 月度累积更新不会把包含的每个 KB 单列，被取代的旧 KB 也可能从清单里消失，
/// 拿它做判定会把"已修"读成"没修"。
fn kb_entries() -> Result<Vec<PackageEntry>, ScanStatus> {
    // 自报错误类型：`Get-HotFix` 走 WMI，失败原因（权限 / 服务未起 / 查询失败）
    // 比笼统的 "hotfix_failed" 有用得多。
    const SCRIPT: &str = "$err=''; $items=@(); try { $items=@(Get-HotFix -ErrorAction Stop | Select-Object HotFixID,@{Name='InstalledOn';Expression={ if ($_.InstalledOn) { $_.InstalledOn.ToString('yyyy-MM-dd') } }}) } catch { $err=$_.Exception.GetType().Name }; [pscustomobject]@{ error_type=$err; items=$items } | ConvertTo-Json -Depth 4 -Compress";
    let output = super::win_cmd::run_with_timeout(
        "powershell",
        &["-NoProfile", "-NonInteractive", "-Command", SCRIPT],
        std::time::Duration::from_secs(25),
    )
    .map_err(|_| ScanStatus::Failed("spawn_failed"))?;
    let Some(stdout) = output else {
        return Err(ScanStatus::Timeout);
    };
    let parsed = parse_hotfix_report(&stdout);
    if let Err(ref status) = parsed {
        log::warn!(
            "event=HotfixScanDegraded status={} bytes={} head={:?}",
            status.token(),
            stdout.len(),
            stdout.chars().take(200).collect::<String>()
        );
    }
    parsed
}

/// 解析 KB 的自报结果：`{error_type, items}`。
fn parse_hotfix_report(stdout: &str) -> Result<Vec<PackageEntry>, ScanStatus> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Err(ScanStatus::Failed("empty_output"));
    }
    let value: serde_json::Value =
        serde_json::from_str(trimmed).map_err(|_| ScanStatus::Failed("parse_failed"))?;
    let error_type = value
        .get("error_type")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    if !error_type.is_empty() {
        return Err(
            if error_type.contains("Unauthorized") || error_type.contains("AccessDenied") {
                ScanStatus::Denied
            } else {
                ScanStatus::Failed("hotfix_failed")
            },
        );
    }
    let items = value
        .get("items")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let entries = parse_hotfix_items(&items);
    if entries.is_empty() {
        return Err(ScanStatus::Failed("no_kb_entries"));
    }
    Ok(entries)
}

/// 从 `Get-HotFix` 的条目里取 KB 号与安装日期。
fn parse_hotfix_items(items: &[serde_json::Value]) -> Vec<PackageEntry> {
    let mut entries = Vec::new();
    for item in items {
        let Some(id) = item
            .get("HotFixID")
            .and_then(|value| value.as_str())
            .map(str::trim)
            .filter(|value| value.starts_with("KB"))
        else {
            continue;
        };
        entries.push(PackageEntry {
            kind: "os_update",
            name: id.to_string(),
            version: None,
            publisher: Some("Microsoft".to_string()),
            install_date: hotfix_date(item.get("InstalledOn")),
            install_location: None,
            source: "get_hotfix",
            signature_kind: None,
            architecture: None,
        });
    }
    entries
}

/// 解析 `Get-HotFix` 的 JSON。
///
/// `InstalledOn` 在 PowerShell 5.1 里是 `{"value":"/Date(<ms>)/","DateTime":"<本地化文本>"}`，
/// 中文机上 `DateTime` 是"2026年12月12日"这种——**只取 ms**，不碰本地化文本。

/// `{"value":"/Date(1797004800000)/"}` → `2026-12-12`。
fn hotfix_date(value: Option<&serde_json::Value>) -> Option<String> {
    // 新脚本直接给 `yyyy-MM-dd` 字符串；旧形状（`{value:"/Date(ms)/"}`）仍兼容
    if let Some(text) = value?.as_str() {
        let trimmed = text.trim();
        let bytes = trimmed.as_bytes();
        if bytes.len() == 10 && bytes[4] == b'-' && bytes[7] == b'-' {
            return Some(trimmed.to_string());
        }
        return None;
    }
    let raw = value?.get("value")?.as_str()?;
    let start = raw.find("Date(")? + "Date(".len();
    let end = raw[start..].find(')')? + start;
    let millis: i64 = raw[start..end].trim().parse().ok()?;
    let seconds = millis / 1000;
    let datetime = time::OffsetDateTime::from_unix_timestamp(seconds).ok()?;
    Some(format!(
        "{:04}-{:02}-{:02}",
        datetime.year(),
        u8::from(datetime.month()),
        datetime.day()
    ))
}

/// Appx / MSIX 应用（商店应用、打包应用）。
///
/// 这类应用**不写** Uninstall 注册表，只能靠 `Get-AppxPackage` 取。
/// 先试 `-AllUsers`（agentd 以 SYSTEM 运行时有权限，能看全机器）；失败/为空则退回
/// 当前用户视角——**不猜**，也不因此让整个 package 面失败。
fn appx_entries() -> Result<Vec<PackageEntry>, ScanStatus> {
    const FIELDS: &str =
        "Name,Version,Publisher,Architecture,SignatureKind,IsFramework,InstallLocation";
    // 两个要点：
    // 1. **不要**全局 `$ErrorActionPreference='Stop'`：`Get-AppxPackage` 内部遇到单个包的
    //    非终止错误会被提升成终止错误，把"能读"误判成"没权限"。
    // 2. 只有 `-AllUsers` 那次显式 `-ErrorAction Stop`（它就是需要提权的那次）。
    let script = format!(
        "$scope='failed'; $err=''; $items=@(); try {{ $items=@(Get-AppxPackage -AllUsers -ErrorAction Stop | Select-Object {FIELDS}); $scope='all_users' }} catch {{ $err=$_.Exception.GetType().Name }}; if ($scope -ne 'all_users') {{ try {{ $items=@(Get-AppxPackage -ErrorAction SilentlyContinue | Select-Object {FIELDS}); $scope='current_user' }} catch {{ $err=$_.Exception.GetType().Name }} }}; [pscustomobject]@{{ scope=$scope; error_type=$err; items=$items }} | ConvertTo-Json -Depth 4 -Compress"
    );
    let output = super::win_cmd::run_with_timeout(
        "powershell",
        &["-NoProfile", "-NonInteractive", "-Command", &script],
        std::time::Duration::from_secs(20),
    )
    .map_err(|_| ScanStatus::Failed("spawn_failed"))?;
    let Some(stdout) = output else {
        return Err(ScanStatus::Timeout);
    };
    let parsed = parse_appx_report(&stdout);
    if let Err(ref status) = parsed {
        log::warn!(
            "event=AppxScanDegraded status={} bytes={} head={:?}",
            status.token(),
            stdout.len(),
            stdout.chars().take(200).collect::<String>()
        );
    }
    let (status, entries) = parsed?;
    match status {
        ScanStatus::Ok => Ok(entries),
        other => Err(other),
    }
}

/// 解析 Appx 的自报结果：`{scope, error_type, items}`。
fn parse_appx_report(stdout: &str) -> Result<(ScanStatus, Vec<PackageEntry>), ScanStatus> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Err(ScanStatus::Failed("empty_output"));
    }
    let value: serde_json::Value =
        serde_json::from_str(trimmed).map_err(|_| ScanStatus::Failed("parse_failed"))?;
    let scope = value
        .get("scope")
        .and_then(|v| v.as_str())
        .unwrap_or("failed");
    let error_type = value
        .get("error_type")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    let items = value
        .get("items")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();

    let entries = parse_appx_items(&items);
    match scope {
        "all_users" | "current_user" => Ok((ScanStatus::Ok, entries)),
        _ if error_type.contains("Unauthorized") => Err(ScanStatus::Denied),
        _ => Err(ScanStatus::Failed("appx_failed")),
    }
}

/// 解析 `Get-AppxPackage` 的 JSON。框架包（`IsFramework=true`）不是"应用"，过滤掉。
fn parse_appx_items(items: &[serde_json::Value]) -> Vec<PackageEntry> {
    let mut entries = Vec::new();
    for item in items {
        if item
            .get("IsFramework")
            .and_then(|value| value.as_bool())
            .unwrap_or(false)
        {
            continue; // 运行库/框架包不是"装了什么应用"
        }
        let Some(name) = item
            .get("Name")
            .and_then(|value| value.as_str())
            .map(str::trim)
            .filter(|value| !value.is_empty())
        else {
            continue;
        };
        entries.push(PackageEntry {
            kind: "appx",
            name: name.to_string(),
            version: item
                .get("Version")
                .and_then(|value| value.as_str())
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_string),
            publisher: item
                .get("Publisher")
                .and_then(|value| value.as_str())
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_string),
            install_date: None,
            install_location: item
                .get("InstallLocation")
                .and_then(|value| value.as_str())
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(|value| truncate(value, MAX_LOCATION_CHARS)),
            source: "appx",
            signature_kind: Some(signature_kind_token(
                item.get("SignatureKind").and_then(|value| value.as_str()),
            )),
            architecture: item
                .get("Architecture")
                .and_then(|value| value.as_str())
                .map(|value| value.to_ascii_lowercase()),
        });
    }
    entries
}

/// `SignatureKind` → 稳定 token。
///
/// `Developer`（开发者旁加载）在合规上是要单独看一眼的：它意味着这台机器接受过
/// 未签名/自签名的包。
fn signature_kind_token(value: Option<&str>) -> &'static str {
    match value.map(str::trim).map(str::to_ascii_lowercase).as_deref() {
        Some("store") => "store",
        Some("system") => "system",
        Some("developer") => "developer",
        Some("enterprise") => "enterprise",
        Some("none") => "none",
        _ => "unknown",
    }
}

/// 系统版本与补丁水平：`24H2 (26100.2314)` 这种形状。
fn os_release() -> Option<PackageEntry> {
    const CURRENT_VERSION: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    let product = query_string(HKEY_LOCAL_MACHINE, CURRENT_VERSION, "ProductName")?;
    let display = query_string(HKEY_LOCAL_MACHINE, CURRENT_VERSION, "DisplayVersion");
    let build = query_string(HKEY_LOCAL_MACHINE, CURRENT_VERSION, "CurrentBuild");
    let ubr = query_string(HKEY_LOCAL_MACHINE, CURRENT_VERSION, "UBR");
    Some(PackageEntry {
        kind: "os",
        name: product.trim().to_string(),
        version: Some(format_os_version(
            display.as_deref(),
            build.as_deref(),
            ubr.as_deref(),
        )),
        publisher: Some("Microsoft".to_string()),
        install_date: None,
        install_location: None,
        source: "os",
        signature_kind: None,
        architecture: None,
    })
}

/// `DisplayVersion` + `build.UBR` → `24H2 (26100.2314)`。
///
/// 缺哪段就少哪段，**不编造**：只有 build 就给 `(26100)`。
fn format_os_version(display: Option<&str>, build: Option<&str>, ubr: Option<&str>) -> String {
    let build_part = match (build, ubr) {
        (Some(build), Some(ubr)) => format!("{}.{}", build.trim(), ubr.trim()),
        (Some(build), None) => build.trim().to_string(),
        _ => String::new(),
    };
    match (
        display.map(str::trim).filter(|d| !d.is_empty()),
        build_part.is_empty(),
    ) {
        (Some(display), false) => format!("{display} ({build_part})"),
        (Some(display), true) => display.to_string(),
        (None, false) => format!("({build_part})"),
        (None, true) => "unknown".to_string(),
    }
}

/// 注册表的安装日期常见两种：`20240131` 与 `2024-01-31`。归一成后者；看不懂就丢。
fn normalize_install_date(raw: &str) -> Option<String> {
    let digits: String = raw.chars().filter(|ch| ch.is_ascii_digit()).collect();
    if digits.len() != 8 {
        return None;
    }
    let (year, rest) = digits.split_at(4);
    let (month, day) = rest.split_at(2);
    let month_value: u32 = month.parse().ok()?;
    let day_value: u32 = day.parse().ok()?;
    if !(1..=12).contains(&month_value) || !(1..=31).contains(&day_value) {
        return None;
    }
    Some(format!("{year}-{month}-{day}"))
}

fn truncate(value: &str, limit: usize) -> String {
    let trimmed = value.trim();
    if trimmed.chars().count() <= limit {
        return trimmed.to_string();
    }
    trimmed.chars().take(limit).collect::<String>() + "…"
}

/// 排序 + 去重：同一份软件可能同时出现在机器级与用户级（重复安装），按
/// (kind, name, version, install_location) 去重后顺序稳定，前端 diff 才没有噪声。
///
/// 带上 `install_location`：同名 exe 装在不同目录是两份不同的安装（如 nginx 装在 C 盘与 D 盘、
/// 或两份 `mysqld.exe`），不能被同名去重合二为一；没有安装位置时退化为按名字去重。
fn sort_and_dedup(entries: &mut Vec<PackageEntry>) {
    // 排序键用**小写名**：`dedup_by` 只去掉相邻重复，若按原样大小写排，
    // "App" 与 "app" 会被 "Other" 隔开而漏掉去重。
    entries.sort_by_key(|entry| {
        (
            entry.kind,
            entry.name.to_lowercase(),
            entry.version.clone().unwrap_or_default(),
            install_location_key(entry),
        )
    });
    entries.dedup_by(|left, right| {
        left.kind == right.kind
            && left.name.eq_ignore_ascii_case(&right.name)
            && left.version == right.version
            && install_location_key(left) == install_location_key(right)
    });
}

fn install_location_key(entry: &PackageEntry) -> String {
    entry
        .install_location
        .as_deref()
        .unwrap_or("")
        .trim()
        .trim_end_matches('\\')
        .to_ascii_lowercase()
}

fn subkeys(root: HKEY, subkey: &str) -> Vec<String> {
    let subkey_w = wide(subkey);
    let mut handle: HKEY = std::ptr::null_mut();
    if unsafe { RegOpenKeyExW(root, subkey_w.as_ptr(), 0, KEY_READ, &mut handle) } != ERROR_SUCCESS
    {
        return Vec::new();
    }
    let mut names = Vec::new();
    let mut index: u32 = 0;
    loop {
        let mut name = [0u16; 512];
        let mut name_len = name.len() as u32;
        let status = unsafe {
            RegEnumKeyExW(
                handle,
                index,
                name.as_mut_ptr(),
                &mut name_len,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if status == ERROR_NO_MORE_ITEMS {
            break;
        }
        if status != ERROR_SUCCESS {
            break;
        }
        index += 1;
        names.push(String::from_utf16_lossy(&name[..name_len as usize]));
    }
    unsafe { RegCloseKey(handle) };
    names
}

fn query_string(root: HKEY, subkey: &str, value_name: &str) -> Option<String> {
    let subkey_w = wide(subkey);
    let value_w = wide(value_name);
    let mut buffer = [0u16; 1024];
    let mut size = (buffer.len() * 2) as u32;
    let status = unsafe {
        RegGetValueW(
            root,
            subkey_w.as_ptr(),
            value_w.as_ptr(),
            0x0000_0002, // RRF_RT_REG_SZ
            std::ptr::null_mut(),
            buffer.as_mut_ptr() as *mut core::ffi::c_void,
            &mut size,
        )
    };
    if status != ERROR_SUCCESS {
        return None;
    }
    let len = size as usize / 2;
    let end = buffer[..len.min(buffer.len())]
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(len);
    Some(String::from_utf16_lossy(&buffer[..end]))
}

/// Uninstall 根键是否可读（区分"确实没装软件"与"读不到"）。
pub(crate) fn uninstall_root_readable() -> bool {
    const UNINSTALL: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
    let subkey = wide(UNINSTALL);
    let mut handle: HKEY = std::ptr::null_mut();
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            0,
            KEY_READ,
            &mut handle,
        )
    };
    if status != ERROR_SUCCESS {
        return false;
    }
    unsafe { RegCloseKey(handle) };
    true
}

#[cfg(test)]
mod tests {

    /// KB 结果自报错误类型：权限失败要单独成 token，不能伪装成"没有补丁"。
    #[test]
    fn hotfix_report_classifies_failures() {
        let ok = r#"{"error_type":"","items":[{"HotFixID":"KB5137299","InstalledOn":"2026-12-12"},
                     {"HotFixID":"Security Update","InstalledOn":null}]}"#;
        let entries = parse_hotfix_report(ok).expect("parsed");
        assert_eq!(entries.len(), 1, "非 KB 编号要跳过");
        assert_eq!(entries[0].name, "KB5137299");
        assert_eq!(entries[0].install_date.as_deref(), Some("2026-12-12"));

        let denied = r#"{"error_type":"UnauthorizedAccessException","items":[]}"#;
        assert_eq!(parse_hotfix_report(denied), Err(ScanStatus::Denied));

        assert_eq!(
            parse_hotfix_report(r#"{"error_type":"","items":[]}"#),
            Err(ScanStatus::Failed("no_kb_entries"))
        );
        assert_eq!(
            parse_hotfix_report(""),
            Err(ScanStatus::Failed("empty_output"))
        );
    }
    use super::*;

    #[test]
    fn os_version_formats_with_and_without_parts() {
        assert_eq!(
            format_os_version(Some("24H2"), Some("26100"), Some("2314")),
            "24H2 (26100.2314)"
        );
        assert_eq!(
            format_os_version(Some("24H2"), Some("26100"), None),
            "24H2 (26100)"
        );
        assert_eq!(format_os_version(Some("24H2"), None, None), "24H2");
        assert_eq!(
            format_os_version(None, Some("26100"), Some("1")),
            "(26100.1)"
        );
        // 什么都没有就不编造
        assert_eq!(format_os_version(None, None, None), "unknown");
    }

    #[test]
    fn install_dates_are_normalized_or_dropped() {
        assert_eq!(
            normalize_install_date("20240131").as_deref(),
            Some("2024-01-31")
        );
        assert_eq!(
            normalize_install_date("2024-01-31").as_deref(),
            Some("2024-01-31")
        );
        // 越界/长度不对一律丢，不猜
        assert!(normalize_install_date("20241331").is_none());
        assert!(normalize_install_date("202401").is_none());
        assert!(normalize_install_date("").is_none());
    }

    /// 同款软件在机器级与用户级各登记一次时只算一条；名字大小写不同也算同一款。
    #[test]
    fn duplicates_are_collapsed_case_insensitively() {
        let make = |name: &str| PackageEntry {
            kind: "application",
            name: name.to_string(),
            version: Some("1.0".to_string()),
            publisher: None,
            install_date: None,
            install_location: None,
            source: "registry_uninstall",
            signature_kind: None,
            architecture: None,
        };
        let mut entries = vec![make("App"), make("app"), make("Other")];
        sort_and_dedup(&mut entries);
        assert_eq!(entries.len(), 2, "{entries:?}");
    }

    #[test]
    fn same_name_with_different_install_locations_are_kept_apart() {
        let make = |location: &str| PackageEntry {
            kind: "application",
            name: "nginx.exe".to_string(),
            version: None,
            publisher: None,
            install_date: None,
            install_location: Some(location.to_string()),
            source: "windows_service",
            signature_kind: None,
            architecture: None,
        };
        let mut entries = vec![make(r"C:\nginx"), make(r"D:\nginx"), make(r"c:\NGINX\\")];
        sort_and_dedup(&mut entries);
        assert_eq!(entries.len(), 2, "{entries:?}");
    }

    /// Appx 解析：框架包要过滤，签名来源要成 token，空输出要报错（交给上层判读不到）。
    #[test]
    fn appx_report_filters_frameworks_and_maps_signature_kind() {
        let payload = r#"{"scope":"current_user","error_type":"","items":[
                        {"Name":"Microsoft.VCLibs.140.00","Version":"14.0.30704.0","IsFramework":true,"SignatureKind":"Store"},
                        {"Name":"Contoso.Lob","Version":"1.2.3.0","Publisher":"CN=Contoso","Architecture":"X64","SignatureKind":"Developer","IsFramework":false,"InstallLocation":"C:\\Apps\\Contoso"}]}"#;
        let (status, entries) = parse_appx_report(payload).expect("parsed");
        assert_eq!(status, ScanStatus::Ok);
        assert_eq!(entries.len(), 1, "框架包不该算应用");
        let entry = &entries[0];
        assert_eq!(entry.kind, "appx");
        assert_eq!(entry.name, "Contoso.Lob");
        assert_eq!(entry.version.as_deref(), Some("1.2.3.0"));
        assert_eq!(entry.signature_kind, Some("developer"));
        assert_eq!(entry.architecture.as_deref(), Some("x64"));
        assert_eq!(entry.source, "appx");
    }

    /// 子源失败必须**可区分**：没权限是 `permission`，不是"没有商店应用"。
    #[test]
    fn appx_failures_are_classified() {
        // 需要提权：.NET 类型名不随系统语言变
        let denied = r#"{"scope":"failed","error_type":"UnauthorizedAccessException","items":[]}"#;
        assert_eq!(parse_appx_report(denied), Err(ScanStatus::Denied));

        // 其它失败：稳定 token，不冒充"没装"
        let broken = r#"{"scope":"failed","error_type":"SomeOtherException","items":[]}"#;
        assert_eq!(
            parse_appx_report(broken),
            Err(ScanStatus::Failed("appx_failed"))
        );

        // 空输出/非 JSON
        assert_eq!(
            parse_appx_report(""),
            Err(ScanStatus::Failed("empty_output"))
        );
        assert_eq!(
            parse_appx_report("not json"),
            Err(ScanStatus::Failed("parse_failed"))
        );

        // 拿得到但一条应用都没有：是 Ok(空)，不是失败
        let empty = r#"{"scope":"all_users","error_type":"","items":[]}"#;
        assert_eq!(parse_appx_report(empty), Ok((ScanStatus::Ok, Vec::new())));
    }

    /// 真机：至少能采到一条应用，且系统版本记录带 build 数字。
    #[test]
    fn live_collection_finds_apps_and_os_build() {
        let scan = collect();
        let entries = &scan.entries;
        let os = entries
            .iter()
            .find(|entry| entry.kind == "os")
            .expect("Windows 上必须有系统版本记录");
        let version = os.version.as_deref().unwrap_or_default();
        assert!(
            version.chars().any(|ch| ch.is_ascii_digit()),
            "系统版本里应带 build 数字：{version}"
        );
        if entries.len() <= 1 {
            eprintln!("skip: 本机 Uninstall 下没有可显示的软件（或不可读）");
            return;
        }
        for entry in entries {
            assert!(
                ["application", "appx", "os_update", "os"].contains(&entry.kind),
                "unexpected package kind: {}",
                entry.kind
            );
            assert!(!entry.name.is_empty());
            if let Some(location) = &entry.install_location {
                assert!(location.chars().count() <= MAX_LOCATION_CHARS + 1);
            }
        }
    }
}

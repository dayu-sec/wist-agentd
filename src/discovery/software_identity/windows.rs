//! Windows：已安装软件身份解析（Uninstall 注册表 + Appx/MSIX）。
//!
//! 数据来自现成的 `package` 发现面（`discovery/package_windows.rs`），不重复读注册表：
//!
//! | 来源 | 条目 `source` | `ClaimSource` |
//! | --- | --- | --- |
//! | `HKLM` 64/32 位 + `HKCU … Uninstall` 注册表 | `registry_uninstall` | `RegistryUninstall` |
//! | Appx / MSIX | `appx` | `Appx` |
//!
//! 匹配规则（保守，**认不出就不猜**）：
//!
//! - 只处理 [`TargetKind::Executable`]（`process.executable.path` 的完整路径）；
//! - 用条目的 `install_location` 做**目录前缀**匹配（大小写不敏感、最长前缀优先）；
//! - `os` / `os_update`（系统版本 / KB）不是“装了什么软件”，不进索引；
//! - 没有 `InstallLocation` 时，`package` 面已按 `DisplayIcon` / `UninstallString` 推安装目录
//!   （宽目录与通用卸载器直接丢弃）。仍然没有安装目录的条目匹配不到可执行文件，
//!   由下面的 PE 版本资源解析器兜底。
//!
//! 解析器（按注册顺序）：
//! 1. [`WindowsFileVersionResolver`] — exe 的 PE 版本资源（`FileVersionInfo`），
//!    覆盖便携 / bundled / 包装器拉起的 exe；**优先于外层安装器**（iWebEditor 内嵌的
//!    `nginx.exe` 归到 nginx，而不是 iWebEditor）；
//! 2. [`WindowsInstalledResolver`] — Uninstall 注册表 + Appx（`install_location` 前缀匹配），
//!    PE 认不出（无版本资源 / Windows 系统产品）时回退。
//!
//! 两者都只回答 [`TargetKind::Executable`]；服务锚点（`windows_service`）由渲染层
//! 把服务二进制 / 包装器目标 exe 放进候选后自然走同样的解析。
//!
//! 注册表不可读时 [`SoftwareResolver::status`] 为 `permission`（非 `ok`），
//! 与“问到了但没有装软件”区分开；非 Windows 上是 `unsupported`。

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use super::{ClaimSource, ResolveTarget, SoftwareClaim, SoftwareResolver, TargetKind};
use crate::discovery::package_index::{PACKAGE_CACHE_TTL, PACKAGE_FAILURE_TTL};

/// 一条已安装应用（`package_windows` 条目的平台无关投影，便于跨平台单测）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct InstalledApp {
    pub name: String,
    pub version: String,
    pub install_location: Option<String>,
    pub source: ClaimSource,
}

#[derive(Default)]
struct AppIndex {
    /// `(标准化后的安装目录, 条目)`：按目录长度降序，最长前缀优先。
    by_location: Vec<(String, InstalledApp)>,
}

struct State {
    index: Option<AppIndex>,
    status: &'static str,
    built_at: Option<Instant>,
    ttl: Duration,
}

pub(crate) struct WindowsInstalledResolver {
    state: Mutex<State>,
}

impl WindowsInstalledResolver {
    pub(crate) fn new() -> Self {
        Self {
            state: Mutex::new(State {
                index: None,
                status: if cfg!(windows) { "ok" } else { "unsupported" },
                built_at: None,
                ttl: PACKAGE_CACHE_TTL,
            }),
        }
    }

    /// 测试用：直接种一份已安装应用索引，不碰注册表。
    #[cfg(test)]
    fn with_apps(apps: Vec<InstalledApp>, status: &'static str) -> Self {
        let resolver = Self::new();
        let mut state = resolver.state.lock().expect("lock");
        state.index = Some(build_index(apps));
        state.status = status;
        state.built_at = Some(Instant::now());
        state.ttl = PACKAGE_CACHE_TTL;
        drop(state);
        resolver
    }

    #[cfg_attr(not(windows), allow(dead_code))]
    fn store(&self, apps: Vec<InstalledApp>, status: &'static str) {
        let ttl = if apps.is_empty() {
            PACKAGE_FAILURE_TTL
        } else {
            PACKAGE_CACHE_TTL
        };
        let index = build_index(apps);
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.index = Some(index);
        state.status = status;
        state.built_at = Some(Instant::now());
        state.ttl = ttl;
    }

    #[cfg(windows)]
    fn collect_from_system(&self) {
        let scan = crate::discovery::package_windows::collect();
        let apps: Vec<InstalledApp> = scan
            .entries
            .into_iter()
            .filter(|entry| matches!(entry.source, "registry_uninstall" | "appx"))
            .filter(|entry| !entry.name.trim().is_empty())
            .map(|entry| InstalledApp {
                name: entry.name,
                version: entry.version.unwrap_or_default(),
                install_location: entry.install_location,
                source: if entry.source == "appx" {
                    ClaimSource::Appx
                } else {
                    ClaimSource::RegistryUninstall
                },
            })
            .collect();
        // 空列表且 Uninstall 根键打不开 = 读不到（permission），不是"没装软件"。
        let readable = scan.uninstall_readable || !apps.is_empty();
        let status = if readable { "ok" } else { "permission" };
        self.store(apps, status);
    }
}

impl SoftwareResolver for WindowsInstalledResolver {
    fn platform(&self) -> &'static str {
        "windows-installed"
    }

    fn status(&self) -> &'static str {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .status
    }

    fn prepare(&self, targets: &[ResolveTarget<'_>]) {
        if !cfg!(windows) {
            return;
        }
        if !targets
            .iter()
            .any(|target| target.kind == TargetKind::Executable)
        {
            return;
        }
        let fresh = {
            let state = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state
                .built_at
                .is_some_and(|built_at| built_at.elapsed() < state.ttl)
        };
        if fresh {
            return;
        }
        #[cfg(windows)]
        self.collect_from_system();
    }

    fn resolve(&self, target: &ResolveTarget<'_>) -> Option<SoftwareClaim> {
        if target.kind != TargetKind::Executable {
            return None;
        }
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let index = state.index.as_ref()?;
        lookup_app(index, target.value).map(|app| {
            SoftwareClaim::new(app.name.clone(), app.version.clone(), app.source)
                .with_normalized_product_id()
        })
    }
}

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn build_index(apps: Vec<InstalledApp>) -> AppIndex {
    let mut by_location: Vec<(String, InstalledApp)> = Vec::new();
    for app in apps {
        let Some(location) = app.install_location.as_deref() else {
            continue;
        };
        let location = normalize_path(location);
        if location.is_empty() {
            continue;
        }
        by_location.push((location, app));
    }
    // 最长前缀优先：`C:\Program Files\PostgreSQL\16` 比 `C:\Program Files` 更具体。
    by_location.sort_by(|left, right| right.0.len().cmp(&left.0.len()));
    AppIndex { by_location }
}

fn normalize_path(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('"').trim();
    let trimmed = trimmed
        .strip_prefix(r"\\?\")
        .or_else(|| trimmed.strip_prefix(r"\??\"))
        .unwrap_or(trimmed);
    trimmed
        .replace('/', "\\")
        .to_ascii_lowercase()
        .trim_end_matches('\\')
        .to_string()
}

fn lookup_app<'a>(index: &'a AppIndex, executable: &str) -> Option<&'a InstalledApp> {
    let path = normalize_path(executable);
    if path.is_empty() {
        return None;
    }
    index
        .by_location
        .iter()
        .find(|(location, _)| path == *location || path.starts_with(&format!("{location}\\")))
        .map(|(_, app)| app)
}

/// PE 文件版本资源里自报的名字 / 版本。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct FileVersionInfo {
    pub product_name: String,
    pub file_description: String,
    pub product_version: String,
    pub file_version: String,
}

impl FileVersionInfo {
    fn claim(&self) -> Option<SoftwareClaim> {
        let product_name = self.product_name.trim();
        // ProductName 存在时它就是“这是什么产品”的权威声明；如果是 Windows 系统产品名，
        // 不能退到 FileDescription（那会把 `Spooler SubSystem App` 这类系统组件描述当软件名），
        // 直接交回给注册表解析器。
        let name = if !product_name.is_empty() {
            if is_generic_windows_product(product_name) {
                return None;
            }
            product_name
        } else {
            let description = self.file_description.trim();
            if description.is_empty() || is_generic_windows_product(description) {
                return None;
            }
            description
        };
        let version = [&self.product_version, &self.file_version]
            .into_iter()
            .map(|value| value.trim())
            .find(|value| !value.is_empty())
            .unwrap_or("");
        Some(
            SoftwareClaim::new(name, version, ClaimSource::FileVersion)
                .with_normalized_product_id(),
        )
    }
}

struct FileVersionState {
    /// 路径 → (自报信息, 探测时刻)；带 TTL 缓存，避免每轮对同一批系统 exe 重复读版本资源。
    index: HashMap<String, (Option<FileVersionInfo>, Instant)>,
    status: &'static str,
}

/// Windows exe 自报身份（PE 版本资源）。不依赖安装器：便携 / bundled 的 exe 也能解出名字与版本。
pub(crate) struct WindowsFileVersionResolver {
    state: Mutex<FileVersionState>,
}

impl WindowsFileVersionResolver {
    pub(crate) fn new() -> Self {
        Self {
            state: Mutex::new(FileVersionState {
                index: HashMap::new(),
                status: if cfg!(windows) { "ok" } else { "unsupported" },
            }),
        }
    }

    #[cfg(test)]
    fn with_probed(entries: Vec<(&str, Option<FileVersionInfo>)>) -> Self {
        let now = Instant::now();
        let index = entries
            .into_iter()
            .map(|(path, info)| (normalize_path(path), (info, now)))
            .collect();
        Self {
            state: Mutex::new(FileVersionState {
                index,
                status: "ok",
            }),
        }
    }
}

impl SoftwareResolver for WindowsFileVersionResolver {
    fn platform(&self) -> &'static str {
        "windows-file-version"
    }

    fn status(&self) -> &'static str {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .status
    }

    fn prepare(&self, targets: &[ResolveTarget<'_>]) {
        let _ = targets;
        if !cfg!(windows) {
            return;
        }
        #[cfg(windows)]
        {
            let executables: Vec<String> = targets
                .iter()
                .filter(|target| target.kind == TargetKind::Executable)
                .map(|target| normalize_path(target.value))
                .collect();
            if executables.is_empty() {
                return;
            }
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if state.index.len() > 2048 {
                state
                    .index
                    .retain(|_, (_, probed_at)| probed_at.elapsed() < PACKAGE_CACHE_TTL);
            }
            for key in executables {
                if state
                    .index
                    .get(&key)
                    .is_some_and(|(_, probed_at)| probed_at.elapsed() < PACKAGE_CACHE_TTL)
                {
                    continue;
                }
                let info = if is_generic_system_host(&key) {
                    None
                } else {
                    probe_file_version(&key)
                };
                state.index.insert(key, (info, Instant::now()));
            }
            state.status = "ok";
        }
    }

    fn resolve(&self, target: &ResolveTarget<'_>) -> Option<SoftwareClaim> {
        if target.kind != TargetKind::Executable {
            return None;
        }
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let info = state.index.get(&normalize_path(target.value))?.0.as_ref()?;
        info.claim()
    }
}

/// Windows 系统产品名：PE 自报里不能当软件名的值。
///
/// 例：`Microsoft® Windows® Operating System` / `Windows Operating System` / `Windows`。
/// 命中时换下一个候选（`FileDescription`）或回落注册表解析器。
fn is_generic_windows_product(name: &str) -> bool {
    let normalized = name
        .to_lowercase()
        .replace('®', " ")
        .replace('™', " ")
        .replace('©', " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    normalized.contains("windows operating system")
        || normalized == "windows"
        || normalized == "microsoft windows"
        || normalized.starts_with("windows ")
}

/// Windows 系统宿主进程（svchost 等）的 PE 版本只说明“是 Windows”，不是它承载的服务软件。
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn is_generic_system_host(path: &str) -> bool {
    let base = path
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(path)
        .to_ascii_lowercase();
    matches!(
        base.as_str(),
        "svchost.exe"
            | "services.exe"
            | "lsass.exe"
            | "csrss.exe"
            | "smss.exe"
            | "wininit.exe"
            | "winlogon.exe"
            | "taskhostw.exe"
            | "dllhost.exe"
            | "conhost.exe"
            | "rundll32.exe"
            | "cmd.exe"
            | "powershell.exe"
            | "pwsh.exe"
    )
}

#[cfg(windows)]
fn wide_cstr(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
fn probe_file_version(path: &str) -> Option<FileVersionInfo> {
    use std::ffi::c_void;
    use windows_sys::Win32::Storage::FileSystem::{GetFileVersionInfoSizeW, GetFileVersionInfoW};

    let path_w = wide_cstr(path);
    let mut handle = 0u32;
    let size = unsafe { GetFileVersionInfoSizeW(path_w.as_ptr(), &mut handle) };
    if size == 0 {
        return None;
    }
    let mut buffer = vec![0u8; size as usize];
    if unsafe { GetFileVersionInfoW(path_w.as_ptr(), 0, size, buffer.as_mut_ptr() as *mut c_void) }
        == 0
    {
        return None;
    }
    let translations = version_translations(&buffer).unwrap_or_else(|| vec![(0x0409, 0x04b0)]);
    let mut info = FileVersionInfo::default();
    for (language, codepage) in translations {
        let prefix = format!("\\StringFileInfo\\{language:04x}{codepage:04x}\\");
        info.product_name =
            query_version_string(&buffer, &format!("{prefix}ProductName")).unwrap_or_default();
        info.file_description =
            query_version_string(&buffer, &format!("{prefix}FileDescription")).unwrap_or_default();
        info.product_version =
            query_version_string(&buffer, &format!("{prefix}ProductVersion")).unwrap_or_default();
        info.file_version =
            query_version_string(&buffer, &format!("{prefix}FileVersion")).unwrap_or_default();
        if !info.product_name.is_empty() || !info.file_description.is_empty() {
            break;
        }
    }
    if info.product_version.is_empty() && info.file_version.is_empty() {
        if let Some((product, file)) = version_fixed_numbers(&buffer) {
            info.product_version = product;
            info.file_version = file;
        }
    }
    Some(info)
}

#[cfg(windows)]
fn version_translations(buffer: &[u8]) -> Option<Vec<(u16, u16)>> {
    use std::ffi::c_void;
    use windows_sys::Win32::Storage::FileSystem::VerQueryValueW;

    let mut ptr: *mut c_void = std::ptr::null_mut();
    let mut len = 0u32;
    let sub = wide_cstr(r"\VarFileInfo\Translation");
    let ok = unsafe {
        VerQueryValueW(
            buffer.as_ptr() as *const c_void,
            sub.as_ptr(),
            &mut ptr,
            &mut len,
        )
    };
    if ok == 0 || ptr.is_null() || len < 4 {
        return None;
    }
    let words = unsafe { std::slice::from_raw_parts(ptr as *const u16, len as usize / 2) };
    let translations: Vec<(u16, u16)> = words
        .chunks_exact(2)
        .map(|pair| (pair[0], pair[1]))
        .collect();
    (!translations.is_empty()).then_some(translations)
}

#[cfg(windows)]
fn query_version_string(buffer: &[u8], key: &str) -> Option<String> {
    use std::ffi::c_void;
    use windows_sys::Win32::Storage::FileSystem::VerQueryValueW;

    let mut ptr: *mut c_void = std::ptr::null_mut();
    let mut len = 0u32;
    let sub = wide_cstr(key);
    let ok = unsafe {
        VerQueryValueW(
            buffer.as_ptr() as *const c_void,
            sub.as_ptr(),
            &mut ptr,
            &mut len,
        )
    };
    if ok == 0 || ptr.is_null() || len == 0 {
        return None;
    }
    let slice = unsafe { std::slice::from_raw_parts(ptr as *const u16, len as usize) };
    let text = String::from_utf16_lossy(slice);
    let text = text.trim_end_matches('\0').trim();
    (!text.is_empty()).then(|| text.to_string())
}

#[cfg(windows)]
fn version_fixed_numbers(buffer: &[u8]) -> Option<(String, String)> {
    use std::ffi::c_void;
    use windows_sys::Win32::Storage::FileSystem::{VS_FIXEDFILEINFO, VerQueryValueW};

    let mut ptr: *mut c_void = std::ptr::null_mut();
    let mut len = 0u32;
    let root = wide_cstr("\\");
    let ok = unsafe {
        VerQueryValueW(
            buffer.as_ptr() as *const c_void,
            root.as_ptr(),
            &mut ptr,
            &mut len,
        )
    };
    if ok == 0 || ptr.is_null() || (len as usize) < std::mem::size_of::<VS_FIXEDFILEINFO>() {
        return None;
    }
    let fixed = unsafe { &*(ptr as *const VS_FIXEDFILEINFO) };
    let format =
        |ms: u32, ls: u32| format!("{}.{}.{}.{}", ms >> 16, ms & 0xffff, ls >> 16, ls & 0xffff);
    Some((
        format(fixed.dwProductVersionMS, fixed.dwProductVersionLS),
        format(fixed.dwFileVersionMS, fixed.dwFileVersionLS),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::software_identity::ResolverSet;

    fn app(name: &str, version: &str, location: Option<&str>, source: ClaimSource) -> InstalledApp {
        InstalledApp {
            name: name.to_string(),
            version: version.to_string(),
            install_location: location.map(str::to_string),
            source,
        }
    }

    #[test]
    fn executable_under_install_location_resolves_to_the_installed_app() {
        let resolver = WindowsInstalledResolver::with_apps(
            vec![app(
                "PostgreSQL 16",
                "16.4",
                Some(r"C:\Program Files\PostgreSQL\16"),
                ClaimSource::RegistryUninstall,
            )],
            "ok",
        );
        let claim = resolver
            .resolve(&ResolveTarget::executable(
                r"C:\Program Files\PostgreSQL\16\bin\postgres.exe",
            ))
            .expect("命中");
        assert_eq!(claim.package_name, "PostgreSQL 16");
        assert_eq!(claim.product_id, "postgresql");
        assert_eq!(claim.version, "16.4");
        assert_eq!(claim.source, ClaimSource::RegistryUninstall);
    }

    #[test]
    fn matching_is_case_insensitive_and_longest_prefix_wins() {
        let resolver = WindowsInstalledResolver::with_apps(
            vec![
                app(
                    "Vendor Suite",
                    "1.0",
                    Some(r"C:\Program Files\Vendor"),
                    ClaimSource::RegistryUninstall,
                ),
                app(
                    "Vendor DB 2",
                    "2.5",
                    Some(r"C:\Program Files\Vendor\DB"),
                    ClaimSource::RegistryUninstall,
                ),
            ],
            "ok",
        );
        let inner = resolver
            .resolve(&ResolveTarget::executable(
                r"c:\program files\vendor\db\bin\server.exe",
            ))
            .expect("命中更深的目录");
        assert_eq!(inner.package_name, "Vendor DB 2");
        assert_eq!(inner.product_id, "vendor-db");

        let outer = resolver
            .resolve(&ResolveTarget::executable(
                r"C:\Program Files\Vendor\Tool\agent.exe",
            ))
            .expect("命中父目录");
        assert_eq!(outer.package_name, "Vendor Suite");
    }

    #[test]
    fn outside_any_install_location_is_not_guessed() {
        let resolver = WindowsInstalledResolver::with_apps(
            vec![app(
                "PostgreSQL 16",
                "16.4",
                Some(r"C:\Program Files\PostgreSQL\16"),
                ClaimSource::RegistryUninstall,
            )],
            "ok",
        );
        assert_eq!(
            resolver.resolve(&ResolveTarget::executable(
                r"C:\Windows\System32\svchost.exe"
            )),
            None
        );
        // 目录名只是前缀但不在其下（缺分隔符）：不能算命中。
        assert_eq!(
            resolver.resolve(&ResolveTarget::executable(
                r"C:\Program Files\PostgreSQL\16-backup\tool.exe"
            )),
            None
        );
    }

    #[test]
    fn appx_entries_keep_their_claim_source() {
        let resolver = WindowsInstalledResolver::with_apps(
            vec![app(
                "Microsoft.WindowsTerminal",
                "1.20",
                Some(r"C:\Program Files\WindowsApps\Microsoft.WindowsTerminal"),
                ClaimSource::Appx,
            )],
            "ok",
        );
        let claim = resolver
            .resolve(&ResolveTarget::executable(
                r"C:\Program Files\WindowsApps\Microsoft.WindowsTerminal\wt.exe",
            ))
            .expect("命中");
        assert_eq!(claim.source, ClaimSource::Appx);
    }

    #[test]
    fn service_and_bundle_targets_are_not_answered_here() {
        let resolver = WindowsInstalledResolver::with_apps(
            vec![app(
                "PostgreSQL 16",
                "16.4",
                Some(r"C:\Program Files\PostgreSQL\16"),
                ClaimSource::RegistryUninstall,
            )],
            "ok",
        );
        assert_eq!(
            resolver.resolve(&ResolveTarget::service("postgresql")),
            None
        );
        assert_eq!(
            resolver.resolve(&ResolveTarget::bundle(r"C:\Applications\X.app")),
            None
        );
    }

    #[test]
    fn permission_status_is_reported_separately_from_empty_results() {
        let resolver = WindowsInstalledResolver::with_apps(Vec::new(), "permission");
        assert_eq!(resolver.status(), "permission");
        assert_eq!(
            resolver.resolve(&ResolveTarget::executable(r"C:\app\app.exe")),
            None
        );
        if !cfg!(windows) {
            assert_eq!(WindowsInstalledResolver::new().status(), "unsupported");
        }
    }

    #[test]
    fn file_version_prefers_product_name_and_version() {
        let resolver = WindowsFileVersionResolver::with_probed(vec![
            (
                r"D:\Seeyon\NginxServer\nginx\nginx.exe",
                Some(FileVersionInfo {
                    product_name: "nginx".to_string(),
                    file_description: "nginx web server".to_string(),
                    product_version: "1.26.3".to_string(),
                    file_version: "1.26.3.0".to_string(),
                }),
            ),
            (r"C:\Windows\System32\svchost.exe", None),
        ]);
        let claim = resolver
            .resolve(&ResolveTarget::executable(
                r"d:\seeyon\nginxserver\nginx\NGINX.EXE",
            ))
            .expect("命中");
        assert_eq!(claim.package_name, "nginx");
        assert_eq!(claim.product_id, "nginx");
        assert_eq!(claim.version, "1.26.3");
        assert_eq!(claim.source, ClaimSource::FileVersion);

        assert_eq!(
            resolver.resolve(&ResolveTarget::executable(r"C:\app\unknown.exe")),
            None
        );
        assert_eq!(resolver.resolve(&ResolveTarget::service("nginx")), None);
    }

    #[test]
    fn file_version_falls_back_to_file_description_and_file_version() {
        let resolver = WindowsFileVersionResolver::with_probed(vec![(
            r"C:\Program Files\erl-24.2\erts-12.2\bin\erl.exe",
            Some(FileVersionInfo {
                product_name: String::new(),
                file_description: "Erlang Runtime".to_string(),
                product_version: String::new(),
                file_version: "12.2.0".to_string(),
            }),
        )]);
        let claim = resolver
            .resolve(&ResolveTarget::executable(
                r"C:\Program Files\erl-24.2\erts-12.2\bin\erl.exe",
            ))
            .expect("命中");
        assert_eq!(claim.package_name, "Erlang Runtime");
        assert_eq!(claim.product_id, "erlang-runtime");
        assert_eq!(claim.version, "12.2.0");
    }

    #[test]
    fn generic_windows_hosts_are_not_reported_as_software() {
        assert!(is_generic_system_host(r"C:\Windows\System32\svchost.exe"));
        assert!(is_generic_system_host("cmd.exe"));
        assert!(!is_generic_system_host(
            r"D:\Seeyon\NginxServer\nginx\nginx.exe"
        ));
    }

    #[test]
    fn generic_windows_products_are_not_used_as_software_names() {
        assert!(is_generic_windows_product(
            "Microsoft® Windows® Operating System"
        ));
        assert!(is_generic_windows_product("Windows Operating System"));
        assert!(is_generic_windows_product("Windows"));
        assert!(!is_generic_windows_product("nginx"));
        assert!(!is_generic_windows_product("Java(TM) Platform SE 8"));
        assert!(!is_generic_windows_product("Microsoft SQL Server"));
        // product_name 命中系统产品名时不能退到 file_description（哪怕它看上去像软件名）。
        let info = FileVersionInfo {
            product_name: "Microsoft® Windows® Operating System".to_string(),
            file_description: "Spooler SubSystem App".to_string(),
            product_version: "10.0.14393.0".to_string(),
            file_version: "10.0.14393.0".to_string(),
        };
        assert_eq!(info.claim(), None);
        // 没 ProductName 时仍可用 FileDescription（第三方自报常见）。
        let info = FileVersionInfo {
            product_name: String::new(),
            file_description: "nginx web server".to_string(),
            product_version: String::new(),
            file_version: "1.26.3".to_string(),
        };
        assert_eq!(
            info.claim().map(|claim| claim.package_name),
            Some("nginx web server".to_string())
        );
    }

    #[test]
    fn generic_file_version_falls_back_to_the_installed_resolver() {
        let file_version = WindowsFileVersionResolver::with_probed(vec![(
            r"D:\Program Files\iWebEditor\DocumentServer\nginx\nginx.exe",
            Some(FileVersionInfo {
                product_name: "Microsoft® Windows® Operating System".to_string(),
                file_description: "Windows Service Host".to_string(),
                product_version: "10.0.14393.0".to_string(),
                file_version: "10.0.14393.0".to_string(),
            }),
        )]);
        let installed = WindowsInstalledResolver::with_apps(
            vec![app(
                "iWebEditor DocumentServer 1.6.23",
                "1.6.23.1",
                Some(r"D:\Program Files\iWebEditor\DocumentServer"),
                ClaimSource::RegistryUninstall,
            )],
            "ok",
        );
        let resolvers: ResolverSet<'_> = ResolverSet::new(vec![
            Box::new(file_version) as Box<dyn SoftwareResolver>,
            Box::new(installed) as Box<dyn SoftwareResolver>,
        ]);
        let claim = resolvers
            .resolve(&ResolveTarget::executable(
                r"D:\Program Files\iWebEditor\DocumentServer\nginx\nginx.exe",
            ))
            .expect("回落安装器");
        assert_eq!(claim.package_name, "iWebEditor DocumentServer 1.6.23");
        assert_eq!(claim.source, ClaimSource::RegistryUninstall);
    }

    #[test]
    fn peer_self_identity_beats_the_enclosing_installer() {
        // 模拟新的解析顺序：PE 自报（nginx）排在外层安装器（iWebEditor）之前。
        let file_version = WindowsFileVersionResolver::with_probed(vec![(
            r"D:\Program Files\iWebEditor\DocumentServer\nginx\nginx.exe",
            Some(FileVersionInfo {
                product_name: "nginx".to_string(),
                file_description: "nginx".to_string(),
                product_version: "1.24.0".to_string(),
                file_version: "1.24.0.0".to_string(),
            }),
        )]);
        let installed = WindowsInstalledResolver::with_apps(
            vec![app(
                "iWebEditor DocumentServer 1.6.23",
                "1.6.23.1",
                Some(r"D:\Program Files\iWebEditor\DocumentServer"),
                ClaimSource::RegistryUninstall,
            )],
            "ok",
        );
        let resolvers: ResolverSet<'_> = ResolverSet::new(vec![
            Box::new(file_version) as Box<dyn SoftwareResolver>,
            Box::new(installed) as Box<dyn SoftwareResolver>,
        ]);
        let claim = resolvers
            .resolve(&ResolveTarget::executable(
                r"D:\Program Files\iWebEditor\DocumentServer\nginx\nginx.exe",
            ))
            .expect("命中");
        assert_eq!(claim.package_name, "nginx");
        assert_eq!(claim.product_id, "nginx");
        assert_eq!(claim.version, "1.24.0");
        assert_eq!(claim.source, ClaimSource::FileVersion);
    }

    #[test]
    fn file_version_paths_are_normalized_case_insensitively() {
        assert_eq!(
            normalize_path(r#""\\?\D:\Seeyon\NginxServer\nginx\nginx.exe""#),
            r"d:\seeyon\nginxserver\nginx\nginx.exe"
        );
        assert_eq!(
            normalize_path(r"D:/Seeyon/NginxServer/nginx/nginx.exe"),
            r"d:\seeyon\nginxserver\nginx\nginx.exe"
        );
    }

    #[test]
    fn non_windows_file_version_resolver_is_unsupported_and_never_guesses() {
        if !cfg!(windows) {
            let resolver = WindowsFileVersionResolver::new();
            assert_eq!(resolver.status(), "unsupported");
            assert_eq!(
                resolver.resolve(&ResolveTarget::executable(r"C:\nginx\nginx.exe")),
                None
            );
        }
    }
}

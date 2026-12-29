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
//! - 没有 `install_location` 的条目匹配不到可执行文件，如实落空（后续可按 `DisplayIcon` 补）。
//!
//! 服务锚点（`windows_service`）只提供“部署位身份”，身份解析仍靠该服务进程的
//! 可执行路径；`TargetKind::Service` 本解析器不回答。
//!
//! 注册表不可读时 [`SoftwareResolver::status`] 为 `permission`（非 `ok`），
//! 与“问到了但没有装软件”区分开；非 Windows 上是 `unsupported`。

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
    raw.trim()
        .trim_matches('"')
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

#[cfg(test)]
mod tests {
    use super::*;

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
}

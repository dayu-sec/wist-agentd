//! Linux：dpkg / rpm 包库反查（复用 `discovery::package_index`）+ systemd 单元 `ExecStart`。
//!
//! 处理两种目标：
//!
//! - [`TargetKind::Executable`]：可执行路径 → 包名 + 版本（dpkg / rpm）；
//! - [`TargetKind::Service`]：systemd 单元名 → `ExecStart` 路径 → 同一份包索引。
//!   单元名解析失败的（容器里没有 systemd / 单元已卸载）不报错，也不猜。
//!
//! 包库与 systemd 都只在 Linux 存在；别的平台上 [`LinuxPackageResolver::status`] 恒为
//! `unsupported`，不 spawn 不存在的命令。

use std::collections::HashMap;
use std::process::Command;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use super::{ClaimSource, ResolveTarget, SoftwareClaim, SoftwareResolver, TargetKind};
use crate::discovery::package_index;
use crate::discovery::package_index::{PACKAGE_CACHE_TTL, PACKAGE_FAILURE_TTL};

/// 一份 `prepare` 建好的索引与它的可用性状态。
#[derive(Default)]
struct Index {
    /// 路径（含 basename 兜底键）→ (包名, 版本)。
    map: HashMap<String, (String, String)>,
    /// systemd 单元 key → `ExecStart` 可执行路径（见 [`unit_key`]）。
    services: HashMap<String, Vec<String>>,
    status: &'static str,
    primed: bool,
}

struct UnitCache {
    map: HashMap<String, Vec<String>>,
    built_at: Instant,
    ttl: Duration,
}

static UNIT_CACHE: OnceLock<Mutex<Option<UnitCache>>> = OnceLock::new();

pub(crate) struct LinuxPackageResolver {
    index: Mutex<Index>,
}

impl LinuxPackageResolver {
    pub(crate) fn new() -> Self {
        Self {
            index: Mutex::new(Index {
                map: HashMap::new(),
                services: HashMap::new(),
                status: if cfg!(target_os = "linux") {
                    "ok"
                } else {
                    "unsupported"
                },
                primed: false,
            }),
        }
    }
}

impl SoftwareResolver for LinuxPackageResolver {
    fn platform(&self) -> &'static str {
        "linux-package"
    }

    fn status(&self) -> &'static str {
        self.index
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .status
    }

    fn prepare(&self, targets: &[ResolveTarget<'_>]) {
        // dpkg / rpm / systemd 只在 Linux 存在：别的平台不去 spawn 不存在的命令。
        if !cfg!(target_os = "linux") {
            return;
        }
        let mut paths: Vec<String> = targets
            .iter()
            .filter(|target| target.kind == TargetKind::Executable)
            .map(|target| target.value.to_string())
            .collect();
        let units: Vec<String> = targets
            .iter()
            .filter(|target| target.kind == TargetKind::Service)
            .map(|target| target.value.to_string())
            .collect();
        let services = if units.is_empty() {
            HashMap::new()
        } else {
            systemd_executables(&units)
        };
        for exe in services.values().flatten() {
            paths.push(exe.clone());
        }
        if paths.is_empty() {
            return;
        }
        let resolution = package_index::resolve_with_status("governed", &paths);
        let mut index = self
            .index
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        index.map = resolution.map;
        index.services = services;
        index.status = resolution.status;
        index.primed = true;
    }

    fn resolve(&self, target: &ResolveTarget<'_>) -> Option<SoftwareClaim> {
        let index = self
            .index
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !index.primed {
            return None;
        }
        match target.kind {
            TargetKind::Executable => lookup(&index.map, target.value),
            TargetKind::Service => index
                .services
                .get(&unit_key(target.value))
                .and_then(|executables| executables.iter().find_map(|exe| lookup(&index.map, exe))),
            TargetKind::Bundle => None,
        }
        .map(|(name, version)| {
            SoftwareClaim::new(name, version, ClaimSource::PathPackage).with_normalized_product_id()
        })
    }
}

/// 先按完整路径查，查不到按 basename 兜一次。
///
/// dpkg / rpm 打印的是包内路径；符号链接或 realpath 差异时路径对不上，basename 往往还在。
fn lookup(packages: &HashMap<String, (String, String)>, exe: &str) -> Option<(String, String)> {
    if let Some(hit) = packages.get(exe) {
        return Some(hit.clone());
    }
    exe.rsplit('/')
        .next()
        .and_then(|base| packages.get(base).cloned())
}

/// systemd 单元名的比较键：小写 + 去掉常见单元后缀（`kafka.service` 与 `kafka` 等价）。
fn unit_key(unit: &str) -> String {
    let lower = unit.trim().to_ascii_lowercase();
    for suffix in [
        ".service", ".socket", ".timer", ".target", ".mount", ".scope", ".path",
    ] {
        if let Some(stripped) = lower.strip_suffix(suffix) {
            return stripped.to_string();
        }
    }
    lower
}

/// 查 systemd 单元的 `ExecStart` 可执行路径（带缓存；非 Linux / systemctl 不可用返回空）。
fn systemd_executables(units: &[String]) -> HashMap<String, Vec<String>> {
    if !cfg!(target_os = "linux") || units.is_empty() {
        return HashMap::new();
    }
    let cache = UNIT_CACHE.get_or_init(|| Mutex::new(None));
    {
        let guard = cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(cached) = guard.as_ref()
            && cached.built_at.elapsed() < cached.ttl
        {
            return cached.map.clone();
        }
    }
    let map = query_systemctl(units);
    let ttl = if map.is_empty() {
        PACKAGE_FAILURE_TTL
    } else {
        PACKAGE_CACHE_TTL
    };
    let mut guard = cache
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    *guard = Some(UnitCache {
        map: map.clone(),
        built_at: Instant::now(),
        ttl,
    });
    map
}

fn query_systemctl(units: &[String]) -> HashMap<String, Vec<String>> {
    let output = Command::new("systemctl")
        .args(["show", "--no-pager", "-p", "Id", "-p", "ExecStart"])
        .args(units)
        .output();
    let Ok(output) = output else {
        return HashMap::new();
    };
    if !output.status.success() {
        return HashMap::new();
    }
    parse_systemctl_show(&String::from_utf8_lossy(&output.stdout))
}

/// 解析 `systemctl show -p Id -p ExecStart` 的输出：unit key → 可执行路径。
///
/// 输出形如（一个单元一块属性）：
///
/// ```text
/// Id=nginx.service
/// ExecStart={ path=/usr/sbin/nginx ; argv[]=/usr/sbin/nginx -g daemon on; ; ... }
/// Id=postgresql@16.service
/// ExecStart={ path=/usr/lib/postgresql/16/bin/postgres ; argv[]=... }
/// ```
///
/// 老版本 / 简单格式没有花括号：`ExecStart=/usr/sbin/nginx -g ...`。
fn parse_systemctl_show(text: &str) -> HashMap<String, Vec<String>> {
    let mut map: HashMap<String, Vec<String>> = HashMap::new();
    let mut current: Option<String> = None;
    for line in text.lines() {
        if let Some(id) = line.strip_prefix("Id=") {
            let key = unit_key(id);
            if !key.is_empty() {
                map.entry(key.clone()).or_default();
                current = Some(key);
            }
            continue;
        }
        if let Some(value) = line.strip_prefix("ExecStart=") {
            let Some(key) = current.clone() else {
                continue;
            };
            let paths = exec_start_paths(value);
            if paths.is_empty() {
                continue;
            }
            let entry = map.entry(key).or_default();
            for path in paths {
                if !entry.contains(&path) {
                    entry.push(path);
                }
            }
        }
    }
    map
}

/// 从一条 `ExecStart` 值里取出可执行路径（可能多条：systemd 允许多个 `ExecStart`）。
fn exec_start_paths(value: &str) -> Vec<String> {
    let value = value.trim();
    if value.is_empty() {
        return Vec::new();
    }
    let mut paths = Vec::new();
    if value.starts_with('{') {
        // 结构格式：每个 `{ path=PATH ; argv[]=... ; … }` 是一个 ExecStart 条目。
        // 只认块首的 `path=`；argv 里出现 `path=` 不会误伤。
        for block in value.split('}') {
            let Some(rest) = block.trim_start().strip_prefix('{') else {
                continue;
            };
            let Some(after) = rest.trim_start().strip_prefix("path=") else {
                continue;
            };
            let token = after
                .split(|c: char| c.is_whitespace() || c == ';')
                .next()
                .unwrap_or_default()
                .trim();
            if !token.is_empty() && !paths.iter().any(|path| path == token) {
                paths.push(token.to_string());
            }
        }
        return paths;
    }
    // 老格式：`ExecStart=/usr/sbin/nginx -g ...`
    if let Some(first) = value.split_whitespace().next()
        && first.starts_with('/')
    {
        paths.push(first.to_string());
    }
    paths
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 测试用：绕过外部 `prepare`，直接种一份索引。
    fn resolver_with(
        map: HashMap<String, (String, String)>,
        services: HashMap<String, Vec<String>>,
    ) -> LinuxPackageResolver {
        let resolver = LinuxPackageResolver::new();
        let mut index = resolver.index.lock().expect("lock");
        index.map = map;
        index.services = services;
        index.primed = true;
        drop(index);
        resolver
    }

    #[test]
    fn package_lookup_falls_back_to_the_basename() {
        let mut packages = HashMap::new();
        packages.insert(
            "nginx".to_string(),
            ("nginx".to_string(), "1.24".to_string()),
        );
        // dpkg 打印的是包内路径，符号链接 / realpath 差异时按 basename 兜一次。
        assert_eq!(
            lookup(&packages, "/usr/sbin/nginx"),
            Some(("nginx".to_string(), "1.24".to_string()))
        );
        assert_eq!(lookup(&packages, "/usr/sbin/other"), None);
    }

    #[test]
    fn resolve_only_answers_supported_target_kinds() {
        let mut map = HashMap::new();
        map.insert(
            "/usr/sbin/nginx".to_string(),
            ("nginx".to_string(), "1.24".to_string()),
        );
        let resolver = resolver_with(map, HashMap::new());
        let claim = resolver
            .resolve(&ResolveTarget::executable("/usr/sbin/nginx"))
            .expect("命中");
        assert_eq!(claim.package_name, "nginx");
        assert_eq!(claim.product_id, "nginx");
        assert_eq!(claim.version, "1.24");
        assert_eq!(claim.source, ClaimSource::PathPackage);
        assert_eq!(
            resolver.resolve(&ResolveTarget::bundle("/Applications/X.app")),
            None
        );
        assert_eq!(resolver.resolve(&ResolveTarget::service("nginx")), None);
    }

    #[test]
    fn service_target_resolves_through_its_exec_start_path() {
        let mut map = HashMap::new();
        map.insert(
            "/usr/lib/postgresql/16/bin/postgres".to_string(),
            ("postgresql-16".to_string(), "16.4-1".to_string()),
        );
        let mut services = HashMap::new();
        services.insert(
            "postgresql@16".to_string(),
            vec!["/usr/lib/postgresql/16/bin/postgres".to_string()],
        );
        let resolver = resolver_with(map, services);
        // 单元名带不带 `.service` 后缀都能查到同一个单元（unit_key 归一）。
        for unit in ["postgresql@16", "postgresql@16.service"] {
            let claim = resolver
                .resolve(&ResolveTarget::service(unit))
                .expect("命中");
            assert_eq!(claim.package_name, "postgresql-16");
            assert_eq!(claim.product_id, "postgresql");
            assert_eq!(claim.version, "16.4-1");
        }
    }

    #[test]
    fn systemctl_show_parsing_handles_struct_and_legacy_formats() {
        let output = "\
Id=nginx.service
ExecStart={ path=/usr/sbin/nginx ; argv[]=/usr/sbin/nginx -g daemon on; master_process on; ; ignore_errors=no ; pid=0 }
Id=postgresql@16.service
ExecStart={ path=/usr/lib/postgresql/16/bin/postgres ; argv[]=/usr/lib/postgresql/16/bin/postgres -D /var/lib/postgresql/16/main }
Id=legacy.service
ExecStart=/opt/legacy/bin/serve --port 9000
Id=empty.service
ExecStart=
";
        let map = parse_systemctl_show(output);
        assert_eq!(map.get("nginx"), Some(&vec!["/usr/sbin/nginx".to_string()]));
        assert_eq!(
            map.get("postgresql@16"),
            Some(&vec!["/usr/lib/postgresql/16/bin/postgres".to_string()])
        );
        assert_eq!(
            map.get("legacy"),
            Some(&vec!["/opt/legacy/bin/serve".to_string()])
        );
        assert_eq!(map.get("empty"), Some(&Vec::new()));
    }

    #[test]
    fn exec_start_paths_collects_every_executable_without_argv_noise() {
        let value = "{ path=/usr/bin/a ; argv[]=/usr/bin/a --flag path=/not/exe ; } { path=/usr/bin/b ; argv[]=/usr/bin/b ; }";
        assert_eq!(
            exec_start_paths(value),
            vec!["/usr/bin/a".to_string(), "/usr/bin/b".to_string()]
        );
        assert_eq!(exec_start_paths(""), Vec::<String>::new());
        assert_eq!(exec_start_paths("nginx -g daemon on"), Vec::<String>::new());
    }

    #[test]
    fn unprepared_resolver_does_not_guess() {
        let resolver = LinuxPackageResolver::new();
        assert_eq!(
            resolver.resolve(&ResolveTarget::executable("/usr/sbin/nginx")),
            None
        );
    }

    #[test]
    fn non_linux_status_is_unsupported() {
        let resolver = LinuxPackageResolver::new();
        if cfg!(target_os = "linux") {
            assert_eq!(resolver.status(), "ok");
        } else {
            assert_eq!(resolver.status(), "unsupported");
        }
    }
}

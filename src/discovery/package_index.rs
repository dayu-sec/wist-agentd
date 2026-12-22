//! 包名 / 版本索引（Linux），供治理软件清单与安全相关共享库共用。
//!
//! dpkg 走两次调用：一次读 `/var/lib/dpkg/status` 拿 package→version，一次
//! `dpkg-query -S <候选路径...>` 拿 path→package（**批量**，不是 per-path）。
//! rpm 没有等价的批量“路径→包”查询，只能每个候选路径一次 `rpm -qf`；候选集是
//! 几十个、30 分钟一次，可以接受（设计文档反对的是 627 次/轮的那种）。
//!
//! 两个调用方（治理软件清单 / 安全相关共享库）用各自的 `scope` 缓存，互不覆盖。

use std::collections::HashMap;
use std::process::Command;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// 包索引的缓存时间。包升级是分钟级以上的慢变量；每帧重扫没有必要。
pub(super) const PACKAGE_CACHE_TTL: Duration = Duration::from_secs(30 * 60);
/// 包管理器不可用时的重试时间：短一点，别让一次临时失败把版本锁死半小时。
pub(super) const PACKAGE_FAILURE_TTL: Duration = Duration::from_secs(60);

/// 一次包索引查询的结果：映射 + 查询是否真正可用（`ok` / `missing_tool` / `unsupported`）。
///
/// 状态必须单独带出来：空映射既可能是「路径不属于任何包」，也可能是
/// 「dpkg / rpm 都不存在」——后者不能冒充前者。
pub(crate) struct Resolution {
    pub(crate) map: HashMap<String, (String, String)>,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) status: &'static str,
}

struct Cached {
    map: HashMap<String, (String, String)>,
    status: &'static str,
    built_at: Instant,
    ttl: Duration,
}

static CACHE: OnceLock<Mutex<HashMap<&'static str, Cached>>> = OnceLock::new();

/// 缓存的是「扫到的路径 → 包」的映射，按 TTL 整体重建。
///
/// 取舍：新启动 / 新装的软件最多 30 分钟内拿不到包名（行仍在，`source = unknown`），
/// 而不是每帧重扫一遍 dpkg —— 后者在百级进程的机器上会把采集成本放大到不可接受。
pub(crate) fn resolve(exes: &[String]) -> HashMap<String, (String, String)> {
    resolve_with_status("governed", exes).map
}

/// 带状态与独立缓存的查询入口（共享库探针用 `scope = "library"`）。
pub(crate) fn resolve_with_status(scope: &'static str, paths: &[String]) -> Resolution {
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = cache
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(cached) = guard.get(scope)
        && cached.built_at.elapsed() < cached.ttl
    {
        return Resolution {
            map: cached.map.clone(),
            status: cached.status,
        };
    }

    let (map, status) = resolve_uncached(paths);
    let ttl = if status != "ok" || map.is_empty() {
        PACKAGE_FAILURE_TTL
    } else {
        PACKAGE_CACHE_TTL
    };
    guard.insert(
        scope,
        Cached {
            map: map.clone(),
            status,
            built_at: Instant::now(),
            ttl,
        },
    );
    Resolution { map, status }
}

fn resolve_uncached(paths_in: &[String]) -> (HashMap<String, (String, String)>, &'static str) {
    // dpkg / rpm 只在 Linux 存在：macOS 上直接空手回来，不去 spawn 两个不存在的命令。
    if !cfg!(target_os = "linux") {
        return (HashMap::new(), "unsupported");
    }
    let mut paths: Vec<&String> = paths_in
        .iter()
        .filter(|path| path.starts_with('/'))
        .collect();
    paths.sort();
    paths.dedup();
    if paths.is_empty() {
        return (HashMap::new(), "ok");
    }
    if let Some(map) = resolve_dpkg(&paths) {
        return (map, "ok");
    }
    match resolve_rpm(&paths) {
        Some(map) => (map, "ok"),
        None => (HashMap::new(), "missing_tool"),
    }
}

fn resolve_dpkg(paths: &[&String]) -> Option<HashMap<String, (String, String)>> {
    let status = std::fs::read_to_string("/var/lib/dpkg/status").ok()?;
    let versions = parse_dpkg_status(&status);
    let output = Command::new("dpkg-query")
        .arg("-S")
        .args(paths)
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&output.stdout);
    // dpkg 在但一个都没命中，也是有效结果（说明这些路径不属于任何包）。
    Some(parse_dpkg_query(&text, &versions))
}

/// 解析 `dpkg-query -S` 的输出。
///
/// 形如 `postgresql-16: /usr/lib/postgresql/16/bin/postgres`；多包共享同一路径时是
/// `pkg1, pkg2: /path`（取第一个）。包名查不到版本时整行跳过 —— 没有版本的「声称值」
/// 只会让中心把一个包当成两个。
pub(crate) fn parse_dpkg_query(
    text: &str,
    versions: &HashMap<String, String>,
) -> HashMap<String, (String, String)> {
    let mut map = HashMap::new();
    for line in text.lines() {
        let Some((packages, rest)) = line.split_once(": ") else {
            continue;
        };
        let Some(path) = rest.split_whitespace().next() else {
            continue;
        };
        let Some(package) = packages.split(',').next().map(str::trim) else {
            continue;
        };
        // 多架构包在输出里带架构限定符：`libssl3t64:amd64: /usr/lib/...`；
        // `/var/lib/dpkg/status` 的 Package 字段不带它，不剥就会全部查不到版本。
        let package = package.split(':').next().unwrap_or(package).trim();
        if package.is_empty() {
            continue;
        }
        let Some(version) = versions.get(package) else {
            continue;
        };
        let entry = (package.to_string(), version.clone());
        map.insert(path.to_string(), entry.clone());
        if let Some(base) = path.rsplit('/').next() {
            map.entry(base.to_string()).or_insert(entry);
        }
    }
    map
}

pub(crate) fn parse_dpkg_status(text: &str) -> HashMap<String, String> {
    let mut versions = HashMap::new();
    let mut package: Option<String> = None;
    let mut version: Option<String> = None;
    // 末尾补一个空行，保证最后一个 stanza 也会被收尾。
    for line in text.lines().chain(std::iter::once("")) {
        if line.trim().is_empty() {
            if let (Some(package), Some(version)) = (package.take(), version.take()) {
                versions.insert(package, version);
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("Package: ") {
            package = Some(rest.trim().to_string());
        } else if let Some(rest) = line.strip_prefix("Version: ") {
            version = Some(rest.trim().to_string());
        }
    }
    versions
}

fn resolve_rpm(paths: &[&String]) -> Option<HashMap<String, (String, String)>> {
    let mut map = HashMap::new();
    for path in paths {
        let Ok(output) = Command::new("rpm")
            .args([
                "-qf",
                "--queryformat",
                "%{NAME}\t%{VERSION}-%{RELEASE}",
                path,
            ])
            .output()
        else {
            // spawn 本身失败 = 这台机没有 rpm（macOS / Debian）。后面的路径也不会突然有，
            // 直接收手；否则每个候选都要白白 ENOENT 一次。
            return if map.is_empty() { None } else { Some(map) };
        };
        if !output.status.success() {
            // 包在、但这个路径不属于任何包：继续问下一个。
            continue;
        }
        let text = String::from_utf8_lossy(&output.stdout);
        let mut parts = text.trim().splitn(2, '\t');
        let (Some(package), Some(version)) = (parts.next(), parts.next()) else {
            continue;
        };
        if package.is_empty() || version.is_empty() {
            continue;
        }
        let entry = (package.to_string(), version.to_string());
        map.insert((*path).clone(), entry.clone());
        if let Some(base) = path.rsplit('/').next() {
            map.entry(base.to_string()).or_insert(entry);
        }
    }
    Some(map)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_paths_do_not_report_missing_tool() {
        let (map, status) = resolve_uncached(&[]);
        assert!(map.is_empty());
        #[cfg(target_os = "linux")]
        assert_eq!(status, "ok");
        #[cfg(not(target_os = "linux"))]
        assert_eq!(status, "unsupported");
    }

    #[test]
    fn dpkg_query_strips_architecture_qualifier_and_finds_version() {
        let mut versions = HashMap::new();
        versions.insert("libssl3t64".to_string(), "3.0.13-0ubuntu3.6".to_string());
        let map = parse_dpkg_query(
            "libssl3t64:amd64: /usr/lib/x86_64-linux-gnu/libssl.so.3\n",
            &versions,
        );
        assert_eq!(
            map.get("/usr/lib/x86_64-linux-gnu/libssl.so.3"),
            Some(&("libssl3t64".to_string(), "3.0.13-0ubuntu3.6".to_string()))
        );
        assert!(map.contains_key("libssl.so.3"));
    }

    #[test]
    fn dpkg_query_handles_comma_list_with_arch_qualifiers() {
        let mut versions = HashMap::new();
        versions.insert("python3".to_string(), "3.12.3-1".to_string());
        let map = parse_dpkg_query(
            "python3:amd64, python3-minimal:amd64: /usr/bin/python3\n",
            &versions,
        );
        assert_eq!(
            map.get("/usr/bin/python3"),
            Some(&("python3".to_string(), "3.12.3-1".to_string()))
        );
    }

    #[test]
    fn relative_paths_are_filtered_out_before_spawning_tools() {
        let (map, status) = resolve_uncached(&["relative/path.so".to_string()]);
        assert!(map.is_empty());
        #[cfg(target_os = "linux")]
        assert_eq!(status, "ok");
        #[cfg(not(target_os = "linux"))]
        assert_eq!(status, "unsupported");
    }
}

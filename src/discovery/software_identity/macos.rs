//! macOS：`.app` bundle 的包名与版本（`Contents/Info.plist`）。
//!
//! bundle 的 `Contents/Info.plist` 就是它自己的元数据声明 —— 相当于 macOS 上的“包记录”。
//! 用 `plutil` 读：它同时能处理 XML 与二进制 plist（大多数发行版 app 是二进制），
//! 而且不必给 agentd 引入 plist 解析依赖。
//!
//! **读不到就不猜**：没有 Info.plist / plutil 不可用 / 里面一个有用字段都没有，
//! 都返回 `None`，让这条变成“认不出包名”，而不是拿目录名编一个版本。
//!
//! 只处理 [`TargetKind::Bundle`]；brew / launchd 服务的解析是后续平台实现，不在本模块猜。

use std::collections::HashMap;
use std::path::Path;
use std::process::Command;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use super::{ClaimSource, ResolveTarget, SoftwareClaim, SoftwareResolver, TargetKind};
use crate::discovery::package_index::{PACKAGE_CACHE_TTL, PACKAGE_FAILURE_TTL};

const NAME_KEYS: [&str; 2] = ["CFBundleDisplayName", "CFBundleName"];
const VERSION_KEYS: [&str; 2] = ["CFBundleShortVersionString", "CFBundleVersion"];

struct Cached {
    map: HashMap<String, (String, String)>,
    built_at: Instant,
    ttl: Duration,
}

static CACHE: OnceLock<Mutex<Option<Cached>>> = OnceLock::new();

pub(crate) struct MacosBundleResolver;

impl MacosBundleResolver {
    pub(crate) fn new() -> Self {
        Self
    }
}

impl SoftwareResolver for MacosBundleResolver {
    fn platform(&self) -> &'static str {
        "macos-bundle"
    }

    fn status(&self) -> &'static str {
        // `.app` 只存在于 macOS；别的平台直接 `unsupported`，不去启动 plutil。
        if cfg!(target_os = "macos") {
            "ok"
        } else {
            "unsupported"
        }
    }

    fn prepare(&self, targets: &[ResolveTarget<'_>]) {
        if !cfg!(target_os = "macos") {
            return;
        }
        let bundles: Vec<String> = targets
            .iter()
            .filter(|target| target.kind == TargetKind::Bundle)
            .map(|target| target.value.to_string())
            .collect();
        if bundles.is_empty() {
            return;
        }
        // 结果进模块级缓存（与 package_index 同一套 TTL 口径）：bundle 路径只在存在时
        // 才有内容，路径稳定，跨帧复用。
        let _ = resolve_bundles(&bundles);
    }

    fn resolve(&self, target: &ResolveTarget<'_>) -> Option<SoftwareClaim> {
        if target.kind != TargetKind::Bundle || !cfg!(target_os = "macos") {
            return None;
        }
        resolve_bundles(&[target.value.to_string()])
            .get(target.value)
            .map(|(name, version)| {
                SoftwareClaim::new(name.clone(), version.clone(), ClaimSource::BundleMetadata)
                    .with_normalized_product_id()
            })
    }
}

fn resolve_bundles(bundles: &[String]) -> HashMap<String, (String, String)> {
    let cache = CACHE.get_or_init(|| Mutex::new(None));
    let mut guard = cache
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(cached) = guard.as_ref()
        && cached.built_at.elapsed() < cached.ttl
    {
        return cached.map.clone();
    }
    let map = resolve_uncached(bundles);
    let ttl = if map.is_empty() {
        PACKAGE_FAILURE_TTL
    } else {
        PACKAGE_CACHE_TTL
    };
    *guard = Some(Cached {
        map: map.clone(),
        built_at: Instant::now(),
        ttl,
    });
    map
}

fn resolve_uncached(bundles: &[String]) -> HashMap<String, (String, String)> {
    let mut map = HashMap::new();
    for bundle in bundles {
        if let Some(entry) = read_bundle(bundle) {
            map.insert(bundle.clone(), entry);
        }
    }
    map
}

fn read_bundle(bundle: &str) -> Option<(String, String)> {
    let plist = Path::new(bundle).join("Contents/Info.plist");
    if !plist.is_file() {
        return None;
    }
    let display = NAME_KEYS.iter().find_map(|key| plist_value(&plist, key));
    let version = VERSION_KEYS.iter().find_map(|key| plist_value(&plist, key));
    // 一个字段都读不出来 = plist 解析不了（不是“没有名字”），不猜。
    if display.is_none() && version.is_none() {
        return None;
    }
    let name = display.unwrap_or_else(|| bundle_name(bundle));
    Some((name, version.unwrap_or_default()))
}

fn plist_value(plist: &Path, key: &str) -> Option<String> {
    let output = Command::new("plutil")
        .args(["-extract", key, "raw", "-o", "-"])
        .arg(plist)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let value = String::from_utf8_lossy(&output.stdout).trim().to_string();
    (!value.is_empty()).then_some(value)
}

/// `/Applications/SomeDB.app` → `SomeDB`（plist 里没有名字时的兜底显示名）。
fn bundle_name(bundle: &str) -> String {
    let trimmed = bundle.trim_end_matches('/');
    let base = trimmed.rsplit('/').next().unwrap_or_default();
    base.strip_suffix(".app").unwrap_or(base).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundle_name_strips_the_extension_and_trailing_slash() {
        assert_eq!(bundle_name("/Applications/SomeDB.app"), "SomeDB");
        assert_eq!(bundle_name("/Applications/SomeDB.app/"), "SomeDB");
        assert_eq!(bundle_name("SomeDB.app"), "SomeDB");
        // 不是 bundle 的目录：原样返回（调用方只在锚点就是 app_bundle 时用它）。
        assert_eq!(bundle_name("/opt/somedb"), "somedb");
    }

    #[test]
    fn only_bundle_targets_are_handled() {
        let resolver = MacosBundleResolver::new();
        assert_eq!(
            resolver.resolve(&ResolveTarget::executable("/usr/sbin/nginx")),
            None
        );
        assert_eq!(
            resolver.resolve(&ResolveTarget::service("postgresql")),
            None
        );
    }

    #[test]
    fn missing_plist_is_not_guessed() {
        // 不存在的 bundle：读不到就是读不到。
        assert_eq!(read_bundle("/nonexistent/SomeDB.app"), None);
    }

    #[test]
    fn status_reflects_platform_support() {
        let resolver = MacosBundleResolver::new();
        if cfg!(target_os = "macos") {
            assert_eq!(resolver.status(), "ok");
        } else {
            assert_eq!(resolver.status(), "unsupported");
        }
    }
}

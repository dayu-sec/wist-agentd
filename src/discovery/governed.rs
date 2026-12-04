//! 治理软件清单：从发现快照里筛出“值得管”的软件（DSNAP 的 `governed_software[]`）。
//!
//! ## 口径
//!
//! 一条记录 = 一个**部署位**（systemd unit / 容器 / `.app` / argv0），不是一份文件。
//! 只有满足下面任一条才进清单：
//!
//! - **A 对外监听**：持有稳定端口（`service_endpoint` 上的端口 < 32768）且 bind 地址不是回环；
//!   容器的**发布端口**（`container_port`）不受临时区间限制：`-p 55439:5432` 是部署决策，
//!   不是内核分配给客户端 socket 的临时端口；
//! - **C 属于治理类别**：可执行名 / unit 名 / 包名 / 镜像名命中类别规则（数据库、MQ、缓存、
//!   Web、运行时、采集器）。容器只看镜像，镜像命中就进——**不要求它发布了宿主端口**
//!   （只在容器内网跑的库同样是“这台机器在跑什么”）；
//!
//! 其余一律丢弃（`<defunct>`、shell、浏览器 helper、系统守护……）。这就是“5%”的来源：
//! 筛在 host 上做，中心只拿到策展后的结果。
//!
//! ## 版本是声称值
//!
//! Linux 上包名/版本来自包管理器（dpkg / rpm），是**声称值**，不是执行探测出来的。
//! 取不到就留空（中心会把它算进“认不出包名”，不猜）。容器内软件本期不解析包
//! （宿主的包库不代表容器里的文件）。

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::process::Command;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use wist_contracts::discovery::{DiscoverySnapshot, GovernedSoftware, SoftwareListener};
use wist_contracts::fact_summary::EPHEMERAL_PORT_START;

const ANCHOR_SYSTEMD: &str = "systemd_unit";
const ANCHOR_CONTAINER: &str = "container";
const ANCHOR_APP_BUNDLE: &str = "app_bundle";
const ANCHOR_ARGV0: &str = "argv0";

/// 一份快照最多报多少条。超了按锚点排序截断并告警（DSNAP 是数据面大包，不能无界）。
const MAX_UNITS: usize = 256;

/// 包索引的缓存时间。包升级是分钟级以上的慢变量；每帧重扫没有必要。
const PACKAGE_CACHE_TTL: Duration = Duration::from_secs(30 * 60);
/// 包管理器不可用时的重试时间：短一点，别让一次临时失败把版本锁死半小时。
const PACKAGE_FAILURE_TTL: Duration = Duration::from_secs(60);

/// 从快照构建治理软件清单。
pub(crate) fn build(snapshot: &DiscoverySnapshot) -> Vec<GovernedSoftware> {
    let units = collect_units(snapshot);
    let mut exes: Vec<String> = units
        .iter()
        .flat_map(|unit| unit.executables.iter().cloned())
        .collect();
    exes.sort();
    exes.dedup();
    let mut bundles: Vec<String> = units
        .iter()
        .filter(|unit| unit.anchor_kind == ANCHOR_APP_BUNDLE)
        .map(|unit| unit.anchor_value.clone())
        .collect();
    bundles.sort();
    bundles.dedup();
    let packages = package_index::resolve(&exes);
    let bundle_packages = bundle_metadata::resolve(&bundles);
    // 同一个 resolver 两套库：bundle 路径只有 macOS 会命中，可执行路径只有 Linux 会命中，
    // 互不覆盖。渲染层不需要知道平台差异。
    render(units, &|target| {
        lookup_package(&packages, target).or_else(|| bundle_packages.get(target).cloned())
    })
}

fn lookup_package(
    packages: &HashMap<String, (String, String)>,
    exe: &str,
) -> Option<(String, String)> {
    if let Some(hit) = packages.get(exe) {
        return Some(hit.clone());
    }
    // dpkg / rpm 打印的是包内路径；符号链接或 realpath 差异时按 basename 再兜一次。
    exe.rsplit('/')
        .next()
        .and_then(|base| packages.get(base).cloned())
}

#[derive(Debug, Clone, Default)]
struct ProcessFacts {
    executable: Option<String>,
    unit: Option<String>,
    container: Option<String>,
    /// JVM 主类 / jar 名：中间件用 java 跑时，可执行名本身没有语义。
    jvm_main: Option<String>,
    jvm_jar: Option<String>,
}

#[derive(Debug, Default)]
struct Unit {
    anchor_kind: &'static str,
    anchor_value: String,
    executables: BTreeSet<String>,
    /// JVM 应用身份（主类 / jar 名，已小写）：用于治理类别匹配。
    jvm_candidates: BTreeSet<String>,
    /// 容器镜像引用（只在 `anchor_kind == container` 时有值）。
    image: Option<String>,
    listeners: Vec<SoftwareListener>,
}

fn attr<'a>(
    resource: &'a wist_contracts::discovery::DiscoveredResource,
    key: &str,
) -> Option<&'a str> {
    resource.attributes.get(key).map(String::as_str)
}

fn anchor_of(facts: &ProcessFacts) -> Option<(&'static str, String)> {
    if let Some(unit) = facts
        .unit
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        return Some((ANCHOR_SYSTEMD, unit.to_string()));
    }
    if let Some(container) = facts
        .container
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        return Some((ANCHOR_CONTAINER, container.to_string()));
    }
    if let Some(exe) = facts
        .executable
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        if let Some(bundle) = app_bundle_of(exe) {
            return Some((ANCHOR_APP_BUNDLE, bundle));
        }
        return Some((ANCHOR_ARGV0, exe.to_string()));
    }
    None
}

fn collect_units(snapshot: &DiscoverySnapshot) -> Vec<Unit> {
    // 容器镜像只在容器资源上：先把 `container.id → image` 收起来，
    // 后面给同一个锚点的 unit 补上（进程只带 container.id，不带 image）。
    let mut container_images: BTreeMap<String, String> = BTreeMap::new();
    for resource in &snapshot.resources {
        if resource.kind != "container" {
            continue;
        }
        let Some(id) = attr(resource, "container.id")
            .map(str::trim)
            .filter(|value| !value.is_empty())
        else {
            continue;
        };
        if let Some(image) = attr(resource, "container.image")
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            container_images.insert(id.to_string(), image.to_string());
        }
    }

    let mut processes: BTreeMap<u32, ProcessFacts> = BTreeMap::new();
    for resource in &snapshot.resources {
        if resource.kind != "process" {
            continue;
        }
        let Some(pid) = attr(resource, "process.pid").and_then(|v| v.trim().parse::<u32>().ok())
        else {
            continue;
        };
        processes.insert(
            pid,
            ProcessFacts {
                executable: attr(resource, "process.executable.name").map(str::to_string),
                unit: attr(resource, "service.unit").map(str::to_string),
                container: attr(resource, "container.id").map(str::to_string),
                jvm_main: attr(resource, "process.jvm.main").map(str::to_string),
                jvm_jar: attr(resource, "process.jvm.jar").map(str::to_string),
            },
        );
    }

    let mut units: BTreeMap<(&'static str, String), Unit> = BTreeMap::new();
    // 容器即使没有发布端口也是「这台机器上在跑什么」：先从容器资源建 unit，
    // 后面的进程/发布端口只是往上挂监听。镜像身份在 render 里决定它算不算关键服务。
    for id in container_images.keys() {
        units.insert(
            (ANCHOR_CONTAINER, id.clone()),
            Unit {
                anchor_kind: ANCHOR_CONTAINER,
                anchor_value: id.clone(),
                ..Unit::default()
            },
        );
    }
    for facts in processes.values() {
        let Some((kind, value)) = anchor_of(facts) else {
            continue;
        };
        let entry = units.entry((kind, value.clone())).or_insert_with(|| Unit {
            anchor_kind: kind,
            anchor_value: value,
            ..Unit::default()
        });
        if let Some(exe) = facts
            .executable
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            entry.executables.insert(exe.to_string());
        }
        for value in [facts.jvm_main.as_deref(), facts.jvm_jar.as_deref()]
            .into_iter()
            .flatten()
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            entry.jvm_candidates.insert(value.to_lowercase());
        }
    }

    for resource in &snapshot.resources {
        let kind = resource.kind.as_str();
        let is_endpoint = kind == "service_endpoint";
        let is_container_port = kind == "container_port";
        if !is_endpoint && !is_container_port {
            continue;
        }
        let Some(port) =
            attr(resource, "endpoint.bind.port").and_then(|v| v.trim().parse::<u16>().ok())
        else {
            continue;
        };
        // 临时端口段不是“服务在对外提供什么”，只是客户端 socket / 端口池的副产物。
        //
        // 只对 `service_endpoint` 成立：容器发布端口（`container_port`）是部署者写下的
        // `-p 55439:5432`，端口号落在临时区间也只说明运维挑了高位端口，不是临时 socket ——
        // 套这条过滤会让整台机器的高位发布数据库直接从快照里消失。
        if is_endpoint && port >= EPHEMERAL_PORT_START {
            continue;
        }
        let listener = SoftwareListener {
            protocol: attr(resource, "endpoint.protocol")
                .unwrap_or("tcp")
                .to_ascii_lowercase(),
            bind_ip: attr(resource, "endpoint.bind.ip")
                .unwrap_or_default()
                .to_string(),
            port,
        };

        if let Some(pid) = attr(resource, "process.pid").and_then(|v| v.trim().parse::<u32>().ok())
            && let Some(facts) = processes.get(&pid)
            && let Some((kind, value)) = anchor_of(facts)
            && let Some(unit) = units.get_mut(&(kind, value))
        {
            unit.listeners.push(listener);
            continue;
        }

        // macOS 上容器的发布端口是独立资源（宿主看不到容器内进程）。
        if is_container_port
            && let Some(container) = attr(resource, "container.id")
                .map(str::trim)
                .filter(|v| !v.is_empty())
        {
            units
                .entry((ANCHOR_CONTAINER, container.to_string()))
                .or_insert_with(|| Unit {
                    anchor_kind: ANCHOR_CONTAINER,
                    anchor_value: container.to_string(),
                    ..Unit::default()
                })
                .listeners
                .push(listener);
        }
    }

    let mut units: Vec<Unit> = units.into_values().collect();
    for unit in &mut units {
        if unit.anchor_kind == ANCHOR_CONTAINER {
            unit.image = container_images.get(&unit.anchor_value).cloned();
        }
    }
    units
}

fn render(
    units: Vec<Unit>,
    resolve: &dyn Fn(&str) -> Option<(String, String)>,
) -> Vec<GovernedSoftware> {
    let mut rows = Vec::new();
    let mut memo: HashMap<String, Option<(String, String)>> = HashMap::new();

    for unit in units {
        let exposed = unit
            .listeners
            .iter()
            .any(|listener| !is_loopback(&listener.bind_ip));
        let package = primary_package(&unit, resolve, &mut memo);
        let role = classify(&unit, package.as_ref().map(|(name, _)| name.as_str()));

        let mut roles: Vec<String> = Vec::new();
        let mut reasons: Vec<String> = Vec::new();
        if exposed {
            roles.push("exposed_service".to_string());
            reasons.push("listener".to_string());
        }
        if let Some(role) = role {
            if !roles.iter().any(|existing| existing == role) {
                roles.push(role.to_string());
            }
            reasons.push("governance_class".to_string());
        }
        if roles.is_empty() {
            continue;
        }

        let source = match (&package, unit.anchor_kind) {
            // 容器里没有宿主包记录：镜像 tag 是它的声称值。
            (Some(_), ANCHOR_CONTAINER) => "image_tag",
            // `.app` 的版本是 bundle 自己声明的（Info.plist），不是包管理器反查的。
            (Some(_), ANCHOR_APP_BUNDLE) => "probe",
            (Some(_), _) => "path_package",
            (None, _) => "unknown",
        };
        rows.push(GovernedSoftware {
            anchor_kind: unit.anchor_kind.to_string(),
            anchor_value: unit.anchor_value,
            executable: unit.executables.iter().next().cloned().unwrap_or_default(),
            listeners: unit.listeners,
            package_name: package
                .as_ref()
                .map(|(name, _)| name.clone())
                .unwrap_or_default(),
            version: package.map(|(_, version)| version).unwrap_or_default(),
            source: source.to_string(),
            roles,
            reasons,
        });
    }

    rows.sort_by(|left, right| {
        left.anchor_kind
            .cmp(&right.anchor_kind)
            .then(left.anchor_value.cmp(&right.anchor_value))
    });
    if rows.len() > MAX_UNITS {
        log::warn!(
            "event=GovernedSoftwareTruncated total={} limit={MAX_UNITS}",
            rows.len()
        );
        rows.truncate(MAX_UNITS);
    }
    rows
}

/// 从镜像引用取 (包名, 版本)：`docker.io/bitnami/kafka:3.7` → (`kafka`, `3.7`)。
///
/// 容器里没有宿主包记录，镜像 tag 就是它的声称值。只取最后一段仓库名：
/// `bitnami/` 这类命名空间不带进软件名，否则同一个 postgres 换个来源就变成两个软件。
fn image_identity(image: Option<&str>) -> Option<(String, String)> {
    let image = image?.trim();
    if image.is_empty() {
        return None;
    }
    // 去掉 digest：`repo@sha256:...`。
    let without_digest = image.split('@').next().unwrap_or(image);
    let last_slash = without_digest.rfind('/');
    let (repo, tag) = match without_digest.rfind(':') {
        // 冒号在最后一个 `/` 之前是 registry 端口（`registry:5000/repo`），不是 tag。
        Some(index) if last_slash.is_none_or(|slash| index > slash) => {
            (&without_digest[..index], &without_digest[index + 1..])
        }
        _ => (without_digest, ""),
    };
    let name = repo.rsplit('/').next().unwrap_or(repo).trim();
    if name.is_empty() {
        return None;
    }
    Some((name.to_string(), tag.to_string()))
}

fn primary_package(
    unit: &Unit,
    resolve: &dyn Fn(&str) -> Option<(String, String)>,
    memo: &mut HashMap<String, Option<(String, String)>>,
) -> Option<(String, String)> {
    // 容器里的文件与宿主包库不是一回事：用镜像 tag 作为它的声称值。
    if unit.anchor_kind == ANCHOR_CONTAINER {
        return image_identity(unit.image.as_deref());
    }
    // `.app` 的包名/版本在 bundle 自己身上（Info.plist），不在宿主包库里。
    if unit.anchor_kind == ANCHOR_APP_BUNDLE {
        let hit = memo
            .entry(unit.anchor_value.clone())
            .or_insert_with(|| resolve(&unit.anchor_value));
        if let Some(value) = hit {
            return Some(value.clone());
        }
    }
    for exe in &unit.executables {
        let hit = memo.entry(exe.clone()).or_insert_with(|| resolve(exe));
        if let Some(value) = hit {
            return Some(value.clone());
        }
    }
    None
}

struct Rule {
    role: &'static str,
    patterns: &'static [&'static str],
}

/// 类别规则（内建最小集）。
///
/// 顺序有意义：`agent` 必须在最前面，否则 `node_exporter` 会先命中运行时的 `node`。
/// 只匹配 basename / unit 名 / 包名的子串，不看完整路径（路径里的目录名会误伤）。
const RULES: &[Rule] = &[
    Rule {
        role: "agent",
        patterns: &[
            "wist-agentd",
            "wparse",
            "vector",
            "filebeat",
            "fluent-bit",
            "telegraf",
            "node_exporter",
            "promtail",
        ],
    },
    Rule {
        role: "middleware",
        patterns: &[
            "postgres",
            "mysqld",
            "mariadbd",
            "mongod",
            "clickhouse",
            "doris",
            "oracle",
            "kafka",
            "rabbitmq",
            "nats",
            "pulsar",
            "rocketmq",
            "redis",
            "memcached",
            "varnish",
            "nginx",
            "httpd",
            "apache2",
            "caddy",
            "haproxy",
            "traefik",
            "envoy",
        ],
    },
    Rule {
        role: "runtime",
        patterns: &[
            "java", "python", "node", "dotnet", "php-fpm", "ruby", "gunicorn", "uvicorn",
        ],
    },
];

fn classify(unit: &Unit, package: Option<&str>) -> Option<&'static str> {
    let mut candidates: Vec<String> = Vec::new();
    // argv0 是**完整路径**：拿整条路径去匹配会被目录名误伤（`/opt/postgres-backup/runner`）。
    // unit / 容器 / bundle 的名字是部署者命名的，本身就有语义，可以直接用。
    if unit.anchor_kind != ANCHOR_ARGV0 {
        candidates.push(unit.anchor_value.to_lowercase());
    }
    for exe in &unit.executables {
        if let Some(name) = exe.rsplit('/').next() {
            candidates.push(name.to_lowercase());
        }
    }
    if let Some(package) = package {
        candidates.push(package.to_lowercase());
    }
    // JVM 应用的真正身份在主类 / jar 名里（`kafka.Kafka`、`kafka_2.13.jar`）。
    candidates.extend(unit.jvm_candidates.iter().cloned());
    RULES.iter().find_map(|rule| {
        rule.patterns
            .iter()
            .any(|pattern| {
                candidates
                    .iter()
                    .any(|candidate| candidate.contains(pattern))
            })
            .then_some(rule.role)
    })
}

fn is_loopback(ip: &str) -> bool {
    let ip = ip.trim();
    ip == "::1"
        || ip.starts_with("127.")
        || ip == "::ffff:127.0.0.1"
        || ip.eq_ignore_ascii_case("localhost")
}

fn app_bundle_of(path: &str) -> Option<String> {
    let index = path.find(".app/")?;
    Some(path[..index + 4].to_string())
}

mod package_index {
    //! 包名 / 版本索引（Linux）。
    //!
    //! dpkg 走两次调用：一次读 `/var/lib/dpkg/status` 拿 package→version，一次
    //! `dpkg-query -S <候选路径...>` 拿 path→package（**批量**，不是 per-path）。
    //! rpm 没有等价的批量“路径→包”查询，只能每个候选路径一次 `rpm -qf`；候选集是
    //! 几十个、30 分钟一次，可以接受（设计文档反对的是 627 次/轮的那种）。

    use super::*;

    struct Cached {
        map: HashMap<String, (String, String)>,
        built_at: Instant,
        ttl: Duration,
    }

    static CACHE: OnceLock<Mutex<Option<Cached>>> = OnceLock::new();

    /// 缓存的是「扫到的路径 → 包」的映射，按 TTL 整体重建。
    ///
    /// 取舍：新启动 / 新装的软件最多 30 分钟内拿不到包名（行仍在，`source = unknown`），
    /// 而不是每帧重扫一遍 dpkg —— 后者在百级进程的机器上会把采集成本放大到不可接受。
    pub(super) fn resolve(exes: &[String]) -> HashMap<String, (String, String)> {
        let cache = CACHE.get_or_init(|| Mutex::new(None));
        let mut guard = cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(cached) = guard.as_ref()
            && cached.built_at.elapsed() < cached.ttl
        {
            return cached.map.clone();
        }

        let map = resolve_uncached(exes);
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

    fn resolve_uncached(exes: &[String]) -> HashMap<String, (String, String)> {
        // dpkg / rpm 只在 Linux 存在：macOS 上直接空手回来，不去 spawn 两个不存在的命令。
        if !cfg!(target_os = "linux") {
            return HashMap::new();
        }
        let mut paths: Vec<&String> = exes.iter().filter(|exe| exe.starts_with('/')).collect();
        paths.sort();
        paths.dedup();
        if paths.is_empty() {
            return HashMap::new();
        }
        if let Some(map) = resolve_dpkg(&paths) {
            return map;
        }
        resolve_rpm(&paths)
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
    pub(super) fn parse_dpkg_query(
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

    pub(super) fn parse_dpkg_status(text: &str) -> HashMap<String, String> {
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

    fn resolve_rpm(paths: &[&String]) -> HashMap<String, (String, String)> {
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
                break;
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
        map
    }
}

mod bundle_metadata {
    //! macOS `.app` 的包名与版本。
    //!
    //! bundle 的 `Contents/Info.plist` 就是它自己的元数据声明 —— 相当于 macOS 上的“包记录”。
    //! 用 `plutil` 读：它同时能处理 XML 与二进制 plist（大多数发行版 app 是二进制），
    //! 而且不必给 agentd 引入 plist 解析依赖。
    //!
    //! **读不到就不猜**：没有 Info.plist / plutil 不可用 / 里面一个有用字段都没有，
    //! 都返回 `None`，让这条变成“认不出包名”，而不是拿目录名编一个版本。

    use std::path::Path;

    use super::*;

    const NAME_KEYS: [&str; 2] = ["CFBundleDisplayName", "CFBundleName"];
    const VERSION_KEYS: [&str; 2] = ["CFBundleShortVersionString", "CFBundleVersion"];

    struct Cached {
        map: HashMap<String, (String, String)>,
        built_at: Instant,
        ttl: Duration,
    }

    static CACHE: OnceLock<Mutex<Option<Cached>>> = OnceLock::new();

    pub(super) fn resolve(bundles: &[String]) -> HashMap<String, (String, String)> {
        // `.app` 只存在于 macOS；别的平台不白启动进程。
        if bundles.is_empty() || !cfg!(target_os = "macos") {
            return HashMap::new();
        }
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
    pub(super) fn bundle_name(bundle: &str) -> String {
        let trimmed = bundle.trim_end_matches('/');
        let base = trimmed.rsplit('/').next().unwrap_or_default();
        base.strip_suffix(".app").unwrap_or(base).to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wist_contracts::discovery::DiscoveredResource;

    use super::bundle_metadata::bundle_name;

    fn resource(kind: &str, attrs: &[(&str, &str)]) -> DiscoveredResource {
        DiscoveredResource {
            resource_id: format!("{kind}:{}", attrs.len()),
            kind: kind.to_string(),
            origin_idx: 0,
            attributes: attrs
                .iter()
                .map(|(key, value)| (key.to_string(), value.to_string()))
                .collect(),
            discovered_at: "2026-11-29T00:00:00Z".to_string(),
            last_seen_at: "2026-11-29T00:00:00Z".to_string(),
            health: "healthy".to_string(),
            source: "test".to_string(),
        }
    }

    fn make_snapshot(resources: Vec<DiscoveredResource>) -> DiscoverySnapshot {
        let mut snapshot = DiscoverySnapshot::new(
            "snap-test".to_string(),
            1,
            "2026-11-29T00:00:00Z".to_string(),
        );
        snapshot.resources = resources;
        snapshot
    }

    fn build_with(
        snap: &DiscoverySnapshot,
        resolve: &dyn Fn(&str) -> Option<(String, String)>,
    ) -> Vec<GovernedSoftware> {
        render(collect_units(snap), resolve)
    }

    #[test]
    fn exposed_service_with_a_governance_class_becomes_one_row() {
        let snapshot = make_snapshot(vec![
            resource(
                "process",
                &[
                    ("process.pid", "100"),
                    (
                        "process.executable.name",
                        "/usr/lib/postgresql/16/bin/postgres",
                    ),
                    ("service.unit", "postgresql@16"),
                ],
            ),
            resource(
                "service_endpoint",
                &[
                    ("process.pid", "100"),
                    ("endpoint.protocol", "tcp"),
                    ("endpoint.bind.ip", "0.0.0.0"),
                    ("endpoint.bind.port", "5432"),
                ],
            ),
        ]);
        let rows = build_with(&snapshot, &|_| {
            Some(("postgresql-16".to_string(), "16.4".to_string()))
        });
        assert_eq!(rows.len(), 1);
        let row = &rows[0];
        assert_eq!(row.anchor_kind, ANCHOR_SYSTEMD);
        assert_eq!(row.anchor_value, "postgresql@16");
        assert_eq!(row.package_name, "postgresql-16");
        assert_eq!(row.version, "16.4");
        assert_eq!(row.source, "path_package");
        assert_eq!(row.listeners.len(), 1);
        assert!(row.roles.contains(&"exposed_service".to_string()));
        assert!(row.roles.contains(&"middleware".to_string()));
        assert!(row.reasons.contains(&"listener".to_string()));
        assert!(row.reasons.contains(&"governance_class".to_string()));
    }

    #[test]
    fn a_jvm_kafka_process_is_recognized_by_its_main_class() {
        // 可执行名是 java，唯一有语义的身份是主类；没有这条规则，Kafka 永远不会被归类。
        let snapshot = make_snapshot(vec![
            resource(
                "process",
                &[
                    ("process.pid", "200"),
                    ("process.executable.name", "/usr/bin/java"),
                    ("process.jvm.main", "kafka.Kafka"),
                ],
            ),
            resource(
                "service_endpoint",
                &[
                    ("process.pid", "200"),
                    ("endpoint.protocol", "tcp"),
                    ("endpoint.bind.ip", "0.0.0.0"),
                    ("endpoint.bind.port", "9092"),
                ],
            ),
        ]);
        let rows = build_with(&snapshot, &|_| None);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].anchor_kind, ANCHOR_ARGV0);
        assert_eq!(rows[0].anchor_value, "/usr/bin/java");
        assert!(
            rows[0].roles.contains(&"middleware".to_string()),
            "roles={:?}",
            rows[0].roles
        );
        assert!(rows[0].roles.contains(&"exposed_service".to_string()));
    }

    #[test]
    fn container_software_takes_its_identity_from_the_image() {
        // 容器里的 Kafka：宿主包库没有它，镜像 tag 是唯一身份。
        let snapshot = make_snapshot(vec![
            resource(
                "container",
                &[
                    ("container.id", "c1"),
                    ("container.name", "kafka"),
                    ("container.image", "docker.io/bitnami/kafka:3.7"),
                ],
            ),
            resource(
                "process",
                &[
                    ("process.pid", "300"),
                    ("process.executable.name", "/opt/bitnami/java/bin/java"),
                    ("container.id", "c1"),
                    ("process.jvm.main", "kafka.Kafka"),
                ],
            ),
        ]);
        let rows = build_with(&snapshot, &|_| None);
        assert_eq!(rows.len(), 1);
        let row = &rows[0];
        assert_eq!(row.anchor_kind, ANCHOR_CONTAINER);
        assert_eq!(row.package_name, "kafka");
        assert_eq!(row.version, "3.7");
        assert_eq!(row.source, "image_tag");
        assert!(row.roles.contains(&"middleware".to_string()));
    }

    #[test]
    fn image_identity_strips_registry_tag_and_namespace() {
        assert_eq!(
            super::image_identity(Some("postgres:16.16")),
            Some(("postgres".to_string(), "16.16".to_string()))
        );
        assert_eq!(
            super::image_identity(Some("docker.io/bitnami/kafka:3.7")),
            Some(("kafka".to_string(), "3.7".to_string()))
        );
        // registry 端口不是 tag；没有 tag 就留空。
        assert_eq!(
            super::image_identity(Some("registry.local:5000/team/app")),
            Some(("app".to_string(), String::new()))
        );
        assert_eq!(
            super::image_identity(Some("repo@sha256:abc")),
            Some(("repo".to_string(), String::new()))
        );
        assert_eq!(super::image_identity(None), None);
    }

    #[test]
    fn two_processes_of_one_unit_are_one_row() {
        let snapshot = make_snapshot(vec![
            resource(
                "process",
                &[
                    ("process.pid", "10"),
                    ("process.executable.name", "/usr/sbin/nginx"),
                    ("service.unit", "nginx"),
                ],
            ),
            resource(
                "process",
                &[
                    ("process.pid", "11"),
                    ("process.executable.name", "/usr/sbin/nginx"),
                    ("service.unit", "nginx"),
                ],
            ),
            resource(
                "service_endpoint",
                &[
                    ("process.pid", "10"),
                    ("endpoint.protocol", "tcp"),
                    ("endpoint.bind.ip", "0.0.0.0"),
                    ("endpoint.bind.port", "443"),
                ],
            ),
        ]);
        let rows = build_with(&snapshot, &|_| {
            Some(("nginx".to_string(), "1.24".to_string()))
        });
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].anchor_value, "nginx");
        assert_eq!(rows[0].executable, "/usr/sbin/nginx");
    }

    #[test]
    fn loopback_only_listener_is_governed_by_class_not_exposure() {
        let snapshot = make_snapshot(vec![
            resource(
                "process",
                &[
                    ("process.pid", "20"),
                    ("process.executable.name", "/usr/bin/redis-server"),
                ],
            ),
            resource(
                "service_endpoint",
                &[
                    ("process.pid", "20"),
                    ("endpoint.protocol", "tcp"),
                    ("endpoint.bind.ip", "127.0.0.1"),
                    ("endpoint.bind.port", "6379"),
                ],
            ),
        ]);
        let rows = build_with(&snapshot, &|_| {
            Some(("redis-server".to_string(), "7.2".to_string()))
        });
        assert_eq!(rows.len(), 1);
        assert!(!rows[0].roles.contains(&"exposed_service".to_string()));
        assert!(!rows[0].reasons.contains(&"listener".to_string()));
        assert_eq!(rows[0].roles, vec!["middleware".to_string()]);
        assert_eq!(rows[0].reasons, vec!["governance_class".to_string()]);
    }

    #[test]
    fn unrelated_processes_are_dropped() {
        let snapshot = make_snapshot(vec![
            resource(
                "process",
                &[
                    ("process.pid", "30"),
                    ("process.executable.name", "/bin/bash"),
                ],
            ),
            resource(
                "process",
                &[
                    ("process.pid", "31"),
                    ("process.executable.name", "/usr/bin/mdworker_shared"),
                ],
            ),
        ]);
        assert!(build_with(&snapshot, &|_| None).is_empty());
    }

    #[test]
    fn container_without_published_ports_is_governed_by_its_image() {
        // 内部资源：只在容器内网监听的 PG，宿主没有发布端口，也要进治理清单。
        let snapshot = make_snapshot(vec![resource(
            "container",
            &[
                ("container.id", "pg9"),
                ("container.name", "wist-field-stack-cost-pg"),
                (
                    "container.image",
                    "docker.m.daocloud.io/library/postgres:16.16",
                ),
            ],
        )]);
        let rows = build_with(&snapshot, &|_| None);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].anchor_kind, ANCHOR_CONTAINER);
        assert_eq!(rows[0].package_name, "postgres");
        assert!(rows[0].listeners.is_empty());
        assert_eq!(rows[0].roles, vec!["middleware".to_string()]);
    }

    #[test]
    fn container_with_an_unclassified_image_is_not_governed() {
        let snapshot = make_snapshot(vec![resource(
            "container",
            &[
                ("container.id", "app1"),
                ("container.name", "some-business-app"),
                ("container.image", "ghcr.io/acme/business-app:1.0"),
            ],
        )]);
        assert!(build_with(&snapshot, &|_| None).is_empty());
    }

    #[test]
    fn published_container_port_in_the_ephemeral_range_is_kept() {
        // `-p 127.0.0.1:55439:5432`：宿主端口在临时区间，但这是部署者写下的映射。
        // 按临时端口丢掉，会让整台机器的高位发布数据库从快照里直接消失。
        let snapshot = make_snapshot(vec![
            resource(
                "container",
                &[
                    ("container.id", "pg1"),
                    ("container.name", "warp-hub-dev-pg"),
                    ("container.image", "postgres:16"),
                ],
            ),
            resource(
                "container_port",
                &[
                    ("container.id", "pg1"),
                    ("endpoint.protocol", "tcp"),
                    ("endpoint.bind.ip", "127.0.0.1"),
                    ("endpoint.bind.port", "55439"),
                ],
            ),
        ]);
        let rows = build_with(&snapshot, &|_| None);
        assert_eq!(rows.len(), 1, "发布端口不能被当作临时端口丢掉");
        assert_eq!(rows[0].anchor_kind, ANCHOR_CONTAINER);
        assert_eq!(rows[0].package_name, "postgres");
        assert_eq!(rows[0].listeners.len(), 1);
        assert_eq!(rows[0].listeners[0].port, 55439);
        assert_eq!(rows[0].roles, vec!["middleware".to_string()]);
    }

    #[test]
    fn ephemeral_port_does_not_make_a_service_exposed() {
        let snapshot = make_snapshot(vec![
            resource(
                "process",
                &[
                    ("process.pid", "40"),
                    ("process.executable.name", "/usr/bin/python3"),
                ],
            ),
            resource(
                "service_endpoint",
                &[
                    ("process.pid", "40"),
                    ("endpoint.protocol", "tcp"),
                    ("endpoint.bind.ip", "0.0.0.0"),
                    ("endpoint.bind.port", "51234"),
                ],
            ),
        ]);
        let rows = build_with(&snapshot, &|_| {
            Some(("python3".to_string(), "3.12".to_string()))
        });
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].roles, vec!["runtime".to_string()]);
        assert!(rows[0].listeners.is_empty());
    }

    #[test]
    fn container_software_does_not_borrow_host_packages() {
        let snapshot = make_snapshot(vec![
            resource(
                "process",
                &[
                    ("process.pid", "50"),
                    ("process.executable.name", "/usr/bin/postgres"),
                    ("container.id", "abc123"),
                ],
            ),
            resource(
                "service_endpoint",
                &[
                    ("process.pid", "50"),
                    ("endpoint.protocol", "tcp"),
                    ("endpoint.bind.ip", "0.0.0.0"),
                    ("endpoint.bind.port", "5432"),
                ],
            ),
        ]);
        // 即使宿主包库命中，容器锚点也不该拿它当容器里的包。
        let rows = build_with(&snapshot, &|_| {
            Some(("postgresql-16".to_string(), "16.4".to_string()))
        });
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].anchor_kind, ANCHOR_CONTAINER);
        assert_eq!(rows[0].package_name, "");
        assert_eq!(rows[0].source, "unknown");
    }

    #[test]
    fn app_bundle_is_the_anchor_on_macos_paths() {
        let snapshot = make_snapshot(vec![resource(
            "process",
            &[
                ("process.pid", "60"),
                (
                    "process.executable.name",
                    "/Applications/Firefox.app/Contents/MacOS/firefox",
                ),
            ],
        )]);
        // Firefox 不命中类别，也没有监听：不会进清单。
        assert!(build_with(&snapshot, &|_| None).is_empty());

        let snapshot = make_snapshot(vec![resource(
            "process",
            &[
                ("process.pid", "61"),
                (
                    "process.executable.name",
                    "/Applications/SomeDB.app/Contents/MacOS/postgres",
                ),
            ],
        )]);
        let rows = build_with(&snapshot, &|_| None);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].anchor_kind, ANCHOR_APP_BUNDLE);
        assert_eq!(rows[0].anchor_value, "/Applications/SomeDB.app");
    }

    #[test]
    fn an_exposed_process_without_a_governance_class_is_still_kept() {
        // A 档：只靠「对外监听」就够格，不要求类别匹配。
        let snapshot = make_snapshot(vec![
            resource(
                "process",
                &[
                    ("process.pid", "70"),
                    ("process.executable.name", "/opt/acme/server"),
                ],
            ),
            resource(
                "service_endpoint",
                &[
                    ("process.pid", "70"),
                    ("endpoint.protocol", "tcp"),
                    ("endpoint.bind.ip", "10.0.0.7"),
                    ("endpoint.bind.port", "8080"),
                ],
            ),
        ]);
        let rows = build_with(&snapshot, &|_| None);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].roles, vec!["exposed_service".to_string()]);
        assert_eq!(rows[0].reasons, vec!["listener".to_string()]);
        assert_eq!(rows[0].source, "unknown");
        assert_eq!(rows[0].package_name, "");
        assert_eq!(rows[0].version, "");
    }

    #[test]
    fn argv0_path_directories_do_not_fake_a_governance_class() {
        // `/opt/postgres-backup/runner` 的目录名里带 postgres，但它不是数据库。
        let snapshot = make_snapshot(vec![resource(
            "process",
            &[
                ("process.pid", "80"),
                ("process.executable.name", "/opt/postgres-backup/runner"),
            ],
        )]);
        assert!(build_with(&snapshot, &|_| None).is_empty());

        // unit 名是部署者命名的，本身就有语义：同一个可执行挂成 unit 就能命中。
        let snapshot = make_snapshot(vec![resource(
            "process",
            &[
                ("process.pid", "81"),
                ("process.executable.name", "/opt/postgres-backup/runner"),
                ("service.unit", "postgres-backup"),
            ],
        )]);
        let rows = build_with(&snapshot, &|_| None);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].anchor_kind, ANCHOR_SYSTEMD);
        assert_eq!(rows[0].roles, vec!["middleware".to_string()]);
    }

    #[test]
    fn every_stable_listener_on_a_unit_is_kept() {
        let snapshot = make_snapshot(vec![
            resource(
                "process",
                &[
                    ("process.pid", "90"),
                    ("process.executable.name", "/usr/sbin/nginx"),
                    ("service.unit", "nginx"),
                ],
            ),
            resource(
                "service_endpoint",
                &[
                    ("process.pid", "90"),
                    ("endpoint.protocol", "TCP"),
                    ("endpoint.bind.ip", "0.0.0.0"),
                    ("endpoint.bind.port", "80"),
                ],
            ),
            resource(
                "service_endpoint",
                &[
                    ("process.pid", "90"),
                    ("endpoint.protocol", "tcp"),
                    ("endpoint.bind.ip", "0.0.0.0"),
                    ("endpoint.bind.port", "443"),
                ],
            ),
            // 临时端口不算服务，不能跟着带出去。
            resource(
                "service_endpoint",
                &[
                    ("process.pid", "90"),
                    ("endpoint.protocol", "tcp"),
                    ("endpoint.bind.ip", "10.0.0.9"),
                    ("endpoint.bind.port", "51234"),
                ],
            ),
        ]);
        let rows = build_with(&snapshot, &|_| None);
        assert_eq!(rows.len(), 1);
        let ports: Vec<u16> = rows[0].listeners.iter().map(|item| item.port).collect();
        assert_eq!(ports, vec![80, 443]);
        // 协议统一小写，中心不需要再归一。
        assert!(rows[0].listeners.iter().all(|item| item.protocol == "tcp"));
    }

    #[test]
    fn loopback_detection_covers_the_shapes_discovery_emits() {
        for loopback in [
            "127.0.0.1",
            "127.1.2.3",
            "::1",
            "::ffff:127.0.0.1",
            "LOCALHOST",
        ] {
            assert!(is_loopback(loopback), "{loopback} 应判为回环");
        }
        for exposed in ["0.0.0.0", "::", "10.0.0.7", "192.168.1.1", "fe80::1"] {
            assert!(!is_loopback(exposed), "{exposed} 不能判为回环");
        }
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
            lookup_package(&packages, "/usr/sbin/nginx"),
            Some(("nginx".to_string(), "1.24".to_string()))
        );
        assert_eq!(lookup_package(&packages, "/usr/sbin/other"), None);
    }

    #[test]
    fn dpkg_status_parses_stanzas_and_skips_incomplete_ones() {
        let status = "Package: nginx\nStatus: install ok installed\nVersion: 1.24.0-1\n\n\
                      Package: broken\nStatus: install ok installed\n\n\
                      Package: redis-server\nVersion: 7:7.2.4-1\n";
        let versions = package_index::parse_dpkg_status(status);
        assert_eq!(versions.get("nginx").map(String::as_str), Some("1.24.0-1"));
        assert_eq!(
            versions.get("redis-server").map(String::as_str),
            Some("7:7.2.4-1")
        );
        // 没有 Version 的 stanza 不能产出一条空版本。
        assert!(!versions.contains_key("broken"));
    }

    #[test]
    fn dpkg_query_takes_the_first_package_and_skips_unknown_versions() {
        let mut versions = HashMap::new();
        versions.insert("postgresql-16".to_string(), "16.4-1".to_string());
        let output = "postgresql-16: /usr/lib/postgresql/16/bin/postgres\n\
                      missing-pkg: /usr/bin/mystery\n\
                      not a query line\n";
        let map = package_index::parse_dpkg_query(output, &versions);
        assert_eq!(
            map.get("/usr/lib/postgresql/16/bin/postgres"),
            Some(&("postgresql-16".to_string(), "16.4-1".to_string()))
        );
        // basename 也建索引：可执行名与包内路径不一致时还能命中。
        assert!(map.contains_key("postgres"));
        // 版本查不到的行整条跳过，不产生一个空版本的"声称值"。
        assert!(!map.contains_key("/usr/bin/mystery"));
    }

    #[test]
    fn dpkg_query_prefers_the_first_package_when_several_own_a_path() {
        let mut versions = HashMap::new();
        versions.insert("python3-minimal".to_string(), "3.12.3-1".to_string());
        versions.insert("python3".to_string(), "3.12.3-1".to_string());
        let map = package_index::parse_dpkg_query(
            "python3, python3-minimal: /usr/bin/python3\n",
            &versions,
        );
        assert_eq!(
            map.get("/usr/bin/python3"),
            Some(&("python3".to_string(), "3.12.3-1".to_string()))
        );
    }

    #[test]
    fn app_bundle_of_only_matches_paths_inside_a_bundle() {
        assert_eq!(
            app_bundle_of("/Applications/SomeDB.app/Contents/MacOS/postgres"),
            Some("/Applications/SomeDB.app".to_string())
        );
        assert_eq!(app_bundle_of("/usr/local/bin/postgres"), None);
        // 目录名里带 `.app` 但不是 bundle 本身：不能误判成锚点。
        assert_eq!(app_bundle_of("/opt/my.appdata/bin/runner"), None);
    }

    #[test]
    fn app_bundle_uses_its_own_metadata_when_available() {
        // macOS 的包记录就是 bundle 自己：resolver 对 bundle 路径返回 Info.plist 里的值，
        // 渲染层把它当 `probe`（自报），不能冒充 `path_package`。
        let snapshot = make_snapshot(vec![resource(
            "process",
            &[
                ("process.pid", "62"),
                (
                    "process.executable.name",
                    "/Applications/SomeDB.app/Contents/MacOS/postgres",
                ),
            ],
        )]);
        let rows = build_with(&snapshot, &|target| {
            (target == "/Applications/SomeDB.app")
                .then(|| ("SomeDB".to_string(), "4.2.1".to_string()))
        });
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].anchor_kind, ANCHOR_APP_BUNDLE);
        assert_eq!(rows[0].package_name, "SomeDB");
        assert_eq!(rows[0].version, "4.2.1");
        assert_eq!(rows[0].source, "probe");
    }

    #[test]
    fn bundle_name_strips_the_extension_and_trailing_slash() {
        assert_eq!(bundle_name("/Applications/SomeDB.app"), "SomeDB");
        assert_eq!(bundle_name("/Applications/SomeDB.app/"), "SomeDB");
        assert_eq!(bundle_name("SomeDB.app"), "SomeDB");
        // 不是 bundle 的目录：原样返回（调用方只在锚点就是 app_bundle 时用它）。
        assert_eq!(bundle_name("/opt/somedb"), "somedb");
    }

    #[test]
    fn rows_are_sorted_and_bounded() {
        let mut resources = Vec::new();
        for index in 0..(MAX_UNITS + 5) {
            // 每个进程一个不同的可执行文件，否则它们会归到同一个 argv0 锚点。
            let exe = format!("/usr/bin/python3-{index}");
            resources.push(resource(
                "process",
                &[
                    ("process.pid", &index.to_string()),
                    ("process.executable.name", &exe),
                ],
            ));
        }
        let snapshot = make_snapshot(resources);
        let rows = build_with(&snapshot, &|_| None);
        assert_eq!(rows.len(), MAX_UNITS);
        let mut sorted = rows.clone();
        sorted.sort_by(|left, right| {
            left.anchor_kind
                .cmp(&right.anchor_kind)
                .then(left.anchor_value.cmp(&right.anchor_value))
        });
        assert_eq!(rows, sorted);
    }
}

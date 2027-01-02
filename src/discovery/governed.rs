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
//! 身份（包名/版本/来源）由**平台解析器**给出（见 `discovery::software_identity`）：
//! Linux 是包管理器（dpkg / rpm）、macOS 是 `.app` 的 Info.plist、Windows 待接
//! Uninstall 注册表 + Appx。它们都是**声称值**，不是执行探测出来的；解析器读不到就不猜
//! （中心把它算进“认不出包名”）。容器内软件不解析宿主包库，用镜像 tag 作声称值。
//!
//! 本文件只管「哪些部署位值得管」与渲染，不关心平台差异。

use std::collections::{BTreeMap, BTreeSet};

use super::software_identity::{self, ClaimSource, ResolveTarget, ResolverSet, SoftwareClaim};
use wist_contracts::discovery::{DiscoverySnapshot, GovernedSoftware, SoftwareListener};
use wist_contracts::fact_summary::EPHEMERAL_PORT_START;

const ANCHOR_SYSTEMD: &str = "systemd_unit";
/// Windows 的 SCM 服务（部署位自己命名的服务名）。
const ANCHOR_WINDOWS_SERVICE: &str = "windows_service";
const ANCHOR_CONTAINER: &str = "container";
const ANCHOR_APP_BUNDLE: &str = "app_bundle";
const ANCHOR_ARGV0: &str = "argv0";

/// 一份快照最多报多少条。超了按锚点排序截断并告警（DSNAP 是数据面大包，不能无界）。
const MAX_UNITS: usize = 256;

/// 从快照构建治理软件清单。
pub(crate) fn build(snapshot: &DiscoverySnapshot) -> Vec<GovernedSoftware> {
    let units = collect_units(snapshot);
    render(units, &software_identity::default_resolvers())
}

#[derive(Debug, Clone, Default)]
struct ProcessFacts {
    /// 可执行名（Linux 上是 `/proc/<pid>/exe` 的完整路径；Windows 上是 exe 文件名）。
    executable: Option<String>,
    /// 可执行文件完整路径（Windows 的 `process.executable.path`；其它平台通常缺省）。
    executable_path: Option<String>,
    unit: Option<String>,
    /// Windows SCM 服务名（同一 PID 只服务一个服务时才有；共享 `svchost` 不猜）。
    service: Option<String>,
    container: Option<String>,
    /// JVM 主类 / jar 名：中间件用 java 跑时，可执行名本身没有语义。
    jvm_main: Option<String>,
    jvm_jar: Option<String>,
}

impl ProcessFacts {
    /// 身份用的可执行路径：有完整路径优先用路径（Windows），否则用可执行名。
    fn executable_identity(&self) -> Option<&str> {
        [self.executable_path.as_deref(), self.executable.as_deref()]
            .into_iter()
            .flatten()
            .map(str::trim)
            .find(|value| !value.is_empty())
    }
}

#[derive(Debug, Default)]
struct Unit {
    anchor_kind: &'static str,
    anchor_value: String,
    executables: BTreeSet<String>,
    /// JVM 应用身份（主类 / jar 名，已小写）：用于治理类别匹配。
    jvm_candidates: BTreeSet<String>,
    /// 部署位自己的别名（Windows 服务的显示名）：只用于分类匹配。
    aliases: BTreeSet<String>,
    /// 首选可执行文件（服务包装器的 application 目标）：解析身份与写出路径优先用它，
    /// 避免把 nssm.exe 这种包装器当成软件本体。
    primary: Option<String>,
    /// 容器镜像引用（只在 `anchor_kind == container` 时有值）。
    image: Option<String>,
    listeners: Vec<SoftwareListener>,
}

/// 一条 Windows SCM 服务的元数据（来自 `service` 发现面）。
///
/// 与进程表的 `pid → 服务名` 是两条互补证据：进程表能给出运行中的服务，
/// 服务面能给出**停止状态/共享 svchost** 的服务及其二进制路径（含包装器目标）。
#[derive(Debug, Default)]
struct ServiceFacts {
    display_name: Option<String>,
    executables: Vec<String>,
}

fn attr<'a>(
    resource: &'a wist_contracts::discovery::DiscoveredResource,
    key: &str,
) -> Option<&'a str> {
    resource.attributes.get(key).map(String::as_str)
}

/// 服务是否命中治理软件分类规则（用服务名 / 显示名 / 可执行名做子串匹配）。
///
/// 用来决定要不要为没有进程证据的服务（停止 / 共享 svchost）建 unit：
/// 否则上百个 Windows 内置服务都会进渲染，且逐个查身份。
fn service_is_interesting(name: &str, facts: &ServiceFacts) -> bool {
    let mut candidates = vec![name.to_lowercase()];
    if let Some(display) = &facts.display_name {
        candidates.push(display.to_lowercase());
    }
    for executable in &facts.executables {
        let base = exe_basename(executable).to_lowercase();
        if !base.is_empty() {
            candidates.push(base);
        }
    }
    let table =
        crate::control::pattern_table::active(&crate::control::pattern_table::GOVERNED_SOFTWARE);
    table.categories.iter().any(|category| {
        category.items.iter().any(|pattern| {
            candidates
                .iter()
                .any(|candidate| candidate.contains(pattern.as_str()))
        })
    })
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
    if let Some(service) = facts
        .service
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        return Some((ANCHOR_WINDOWS_SERVICE, service.to_string()));
    }
    if let Some(container) = facts
        .container
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        return Some((ANCHOR_CONTAINER, container.to_string()));
    }
    if let Some(exe) = facts.executable_identity() {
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

    // Windows 的 SCM 服务：`service.pid` 反查 `pid → 服务名`。
    // 同一 PID 承载多个服务（共享 `svchost.exe`）时不归属，不猜到底是谁。
    let mut services_by_pid: BTreeMap<u32, Vec<String>> = BTreeMap::new();
    for resource in &snapshot.resources {
        if resource.kind != "service" {
            continue;
        }
        let Some(pid) = attr(resource, "service.pid").and_then(|v| v.trim().parse::<u32>().ok())
        else {
            continue;
        };
        let Some(name) = attr(resource, "service.name")
            .map(str::trim)
            .filter(|value| !value.is_empty())
        else {
            continue;
        };
        services_by_pid
            .entry(pid)
            .or_default()
            .push(name.to_string());
    }

    let mut services: BTreeMap<String, ServiceFacts> = BTreeMap::new();
    for resource in &snapshot.resources {
        if resource.kind != "service" {
            continue;
        }
        let Some(name) = attr(resource, "service.name")
            .map(str::trim)
            .filter(|value| !value.is_empty())
        else {
            continue;
        };
        let mut executables = Vec::new();
        if let Some(command) = attr(resource, "service.application.path") {
            executables.extend(super::package::executable_paths_from_command(command));
        }
        if executables.is_empty()
            && let Some(command) = attr(resource, "service.executable.path")
        {
            executables.extend(super::package::executable_paths_from_command(command));
        }
        let facts = services.entry(name.to_string()).or_default();
        facts.display_name = attr(resource, "service.display_name")
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string);
        for executable in executables {
            if !facts
                .executables
                .iter()
                .any(|e| e.eq_ignore_ascii_case(&executable))
            {
                facts.executables.push(executable);
            }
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
        let service = services_by_pid
            .get(&pid)
            .filter(|names| names.len() == 1)
            .map(|names| names[0].clone());
        processes.insert(
            pid,
            ProcessFacts {
                executable: attr(resource, "process.executable.name").map(str::to_string),
                executable_path: attr(resource, "process.executable.path").map(str::to_string),
                unit: attr(resource, "service.unit").map(str::to_string),
                service,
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
            anchor_value: value.clone(),
            ..Unit::default()
        });
        if let Some(exe) = facts.executable_identity() {
            entry.executables.insert(exe.to_string());
        }
        // 服务有 application 目标时，目标 exe 优先于进程里的包装器 exe（nssm.exe / WinSW）。
        if let Some(service_facts) = services.get(&value)
            && let Some(preferred) = service_facts.executables.first()
        {
            entry.primary = Some(preferred.clone());
            for executable in &service_facts.executables {
                entry.executables.insert(executable.clone());
            }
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

    // 服务面补充：把服务二进制路径（含 nssm/WinSW 包装器的目标 exe）挂到已有服务 unit 上；
    // 停止状态/共享 svchost 的服务没有进程证据，按治理规则/显示名相关的服务建 unit。
    for (name, facts) in &services {
        let key = (ANCHOR_WINDOWS_SERVICE, name.clone());
        let mut interesting = units.contains_key(&key);
        if !interesting {
            interesting = service_is_interesting(name, facts);
        }
        if !interesting {
            continue;
        }
        let unit = units.entry(key).or_insert_with(|| Unit {
            anchor_kind: ANCHOR_WINDOWS_SERVICE,
            anchor_value: name.clone(),
            ..Unit::default()
        });
        if let Some(display_name) = &facts.display_name {
            unit.aliases.insert(display_name.to_lowercase());
        }
        if unit.primary.is_none() {
            unit.primary = facts.executables.first().cloned();
        }
        for executable in &facts.executables {
            unit.executables.insert(executable.clone());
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
        // 同一进程名（如 nginx worker）会持有重复监听项；同一个地址/协议的端口只留一条，
        // 否则 32 个 worker 会把 443 报成 32 条相同 listener。
        unit.listeners.sort_by(|left, right| {
            left.protocol
                .cmp(&right.protocol)
                .then(left.bind_ip.cmp(&right.bind_ip))
                .then(left.port.cmp(&right.port))
        });
        unit.listeners.dedup();
    }
    units
}

fn render(units: Vec<Unit>, resolvers: &ResolverSet<'_>) -> Vec<GovernedSoftware> {
    // 先让平台解析器批量准备好本轮索引（dpkg-query 一次 / plist 缓存），再逐条渲染。
    resolvers.prepare(&collect_targets(&units));

    let mut rows = Vec::new();

    for unit in units {
        let exposed = unit
            .listeners
            .iter()
            .any(|listener| !is_loopback(&listener.bind_ip));
        let claim = resolve_claim(&unit, resolvers);
        let role = classify(
            &unit,
            claim.as_ref().map(|claim| claim.package_name.as_str()),
        );

        let mut roles: Vec<String> = Vec::new();
        let mut reasons: Vec<String> = Vec::new();
        if exposed {
            roles.push("exposed_service".to_string());
            reasons.push("listener".to_string());
        }
        if let Some(role) = role {
            if !roles.iter().any(|existing| existing == &role) {
                roles.push(role);
            }
            reasons.push("governance_class".to_string());
        }
        if roles.is_empty() {
            continue;
        }

        // 认出来就带包名/版本/来源；认不出留空（中心把它算进“认不出包名”，不猜）。
        let (package_name, product_id, version, source) = match &claim {
            Some(claim) => (
                claim.package_name.clone(),
                claim.product_id.clone(),
                claim.version.clone(),
                claim.source.as_str(),
            ),
            None => (String::new(), String::new(), String::new(), "unknown"),
        };
        let executable = primary_executable(&unit);
        rows.push(GovernedSoftware {
            anchor_kind: unit.anchor_kind.to_string(),
            anchor_value: unit.anchor_value,
            executable,
            listeners: unit.listeners,
            package_name,
            product_id,
            version,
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

/// 部署位自己的锚点目标：`.app` 查 bundle，systemd 单元 / Windows 服务查服务名。
fn anchor_target(unit: &Unit) -> Option<ResolveTarget<'_>> {
    match unit.anchor_kind {
        ANCHOR_APP_BUNDLE => Some(ResolveTarget::bundle(&unit.anchor_value)),
        ANCHOR_SYSTEMD | ANCHOR_WINDOWS_SERVICE => Some(ResolveTarget::service(&unit.anchor_value)),
        _ => None,
    }
}

/// 本轮要交给平台解析器的全部候选（去重、有序）。
///
/// 容器不走平台解析器（镜像 tag 是平台无关身份）；锚点目标（bundle / 服务名）先于
/// 可执行路径：服务名能从 systemd ExecStart / 服务定义直接定位到可执行。
fn collect_targets(units: &[Unit]) -> Vec<ResolveTarget<'_>> {
    let mut targets = Vec::new();
    for unit in units {
        if unit.anchor_kind == ANCHOR_CONTAINER {
            continue;
        }
        if let Some(target) = anchor_target(unit) {
            targets.push(target);
        }
        for exe in ordered_executables(unit) {
            targets.push(ResolveTarget::executable(exe));
        }
    }
    targets.sort();
    targets.dedup();
    targets
}

/// 部署位的声称身份：容器看镜像 tag；其余先看部署位自己的锚点（bundle / 服务名），
/// 再看可执行路径——依次交给平台解析器，第一个命中的为准。
fn resolve_claim(unit: &Unit, resolvers: &ResolverSet<'_>) -> Option<SoftwareClaim> {
    // 容器里的文件与宿主包库不是一回事：用镜像 tag 作为它的声称值。
    if unit.anchor_kind == ANCHOR_CONTAINER {
        return image_identity(unit.image.as_deref()).map(|(name, version)| {
            SoftwareClaim::new(name, version, ClaimSource::ImageTag).with_normalized_product_id()
        });
    }
    if let Some(target) = anchor_target(unit)
        && let Some(claim) = resolvers.resolve(&target)
    {
        return Some(claim);
    }
    for exe in ordered_executables(unit) {
        if let Some(claim) = resolvers.resolve(&ResolveTarget::executable(exe)) {
            return Some(claim);
        }
    }
    None
}

/// 可执行候选的解析顺序：服务包装器的目标 exe 在最前，其余按字典序稳定排列。
fn ordered_executables(unit: &Unit) -> Vec<&str> {
    let mut ordered = Vec::new();
    if let Some(primary) = unit.primary.as_deref() {
        ordered.push(primary);
    }
    for exe in &unit.executables {
        if unit.primary.as_deref() != Some(exe.as_str()) {
            ordered.push(exe.as_str());
        }
    }
    ordered
}

/// 写进契约的 `executable`：有完整路径的优先（Windows 是完整路径），否则取第一个。
fn primary_executable(unit: &Unit) -> String {
    ordered_executables(unit)
        .into_iter()
        .find(|exe| exe.contains('/') || exe.contains('\\'))
        .map(str::to_string)
        .or_else(|| unit.primary.clone())
        .or_else(|| unit.executables.iter().next().cloned())
        .unwrap_or_default()
}

/// 可执行路径的 basename（同时接受 `/` 与 `\\`：Windows 路径用反斜杠）。
fn exe_basename(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

fn classify(unit: &Unit, package: Option<&str>) -> Option<String> {
    let mut candidates: Vec<String> = Vec::new();
    // argv0 是**完整路径**：拿整条路径去匹配会被目录名误伤（`/opt/postgres-backup/runner`）。
    // unit / 容器 / bundle 的名字是部署者命名的，本身就有语义，可以直接用。
    if unit.anchor_kind != ANCHOR_ARGV0 {
        candidates.push(unit.anchor_value.to_lowercase());
    }
    candidates.extend(unit.aliases.iter().cloned());
    for exe in &unit.executables {
        let name = exe_basename(exe);
        if !name.is_empty() {
            candidates.push(name.to_lowercase());
        }
    }
    if let Some(package) = package {
        candidates.push(package.to_lowercase());
    }
    // JVM 应用的真正身份在主类 / jar 名里（`kafka.Kafka`、`kafka_2.13.jar`）。
    candidates.extend(unit.jvm_candidates.iter().cloned());
    let table =
        crate::control::pattern_table::active(&crate::control::pattern_table::GOVERNED_SOFTWARE);
    table.categories.iter().find_map(|category| {
        category
            .items
            .iter()
            .any(|pattern| {
                candidates
                    .iter()
                    .any(|candidate| candidate.contains(pattern.as_str()))
            })
            .then(|| category.id.clone())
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

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::super::software_identity::{
        ClaimSource, ResolveTarget, ResolverSet, SoftwareResolver,
    };
    use super::*;
    use crate::discovery::package_index;
    use wist_contracts::discovery::DiscoveredResource;

    /// 测试用：把闭包当平台解析器（参数是目标值，返回 (包名, 版本)）。
    struct FnResolver<'a>(&'a dyn Fn(&str) -> Option<(String, String)>);

    impl SoftwareResolver for FnResolver<'_> {
        fn platform(&self) -> &'static str {
            "test"
        }

        fn resolve(&self, target: &ResolveTarget<'_>) -> Option<SoftwareClaim> {
            (self.0)(target.value).map(|(name, version)| {
                // 与真实解析器一致：bundle 目标是平台自报元数据，其它是包库反查。
                let source = match target.kind {
                    crate::discovery::software_identity::TargetKind::Bundle => {
                        ClaimSource::BundleMetadata
                    }
                    _ => ClaimSource::PathPackage,
                };
                SoftwareClaim::new(name, version, source).with_normalized_product_id()
            })
        }
    }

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
        let resolvers = ResolverSet::new(vec![Box::new(FnResolver(resolve))]);
        render(collect_units(snap), &resolvers)
    }

    #[test]
    fn stopped_windows_service_is_listed_from_the_service_probe() {
        // 停止的 Redis 服务：没有进程，但服务面有二进制路径 → 仍能归入治理清单并拿到身份。
        let snapshot = make_snapshot(vec![resource(
            "service",
            &[
                ("service.name", "Redis"),
                ("service.display_name", "Redis"),
                (
                    "service.executable.path",
                    r#""D:\Redis\redis-server.exe" redis.windows.conf"#,
                ),
                ("service.state", "stopped"),
            ],
        )]);
        let rows = build_with(&snapshot, &|target| {
            target
                .contains("redis-server.exe")
                .then(|| ("Redis".to_string(), "7.2".to_string()))
        });
        assert_eq!(rows.len(), 1, "{rows:?}");
        let row = &rows[0];
        assert_eq!(row.anchor_kind, ANCHOR_WINDOWS_SERVICE);
        assert_eq!(row.anchor_value, "Redis");
        assert_eq!(row.executable, r"D:\Redis\redis-server.exe");
        assert_eq!(row.package_name, "Redis");
        assert_eq!(row.version, "7.2");
        assert!(row.roles.contains(&"middleware".to_string()));
    }

    #[test]
    fn wrapper_service_prefers_the_application_executable() {
        // nssm 包装的服务：服务二进制是 nssm.exe，真实应用在 application.path。
        let snapshot = make_snapshot(vec![resource(
            "service",
            &[
                ("service.name", "seeyon-nginx"),
                ("service.display_name", "Seeyon Nginx"),
                ("service.executable.path", r"C:\tools\nssm.exe"),
                (
                    "service.application.path",
                    r"D:\Seeyon\NginxServer\nginx\nginx.exe",
                ),
            ],
        )]);
        let rows = build_with(&snapshot, &|target| {
            target
                .contains("nginx.exe")
                .then(|| ("nginx".to_string(), "1.26.3".to_string()))
        });
        assert_eq!(rows.len(), 1, "{rows:?}");
        let row = &rows[0];
        assert_eq!(row.anchor_kind, ANCHOR_WINDOWS_SERVICE);
        assert_eq!(row.executable, r"D:\Seeyon\NginxServer\nginx\nginx.exe");
        assert_eq!(row.package_name, "nginx");
        assert_eq!(row.version, "1.26.3");
    }

    #[test]
    fn wrapper_service_prefers_application_target_over_process_wrapper() {
        let snapshot = make_snapshot(vec![
            resource(
                "process",
                &[
                    ("process.pid", "900"),
                    ("process.executable.name", r"C:\tools\nssm.exe"),
                    ("process.executable.path", r"C:\tools\nssm.exe"),
                ],
            ),
            resource(
                "service",
                &[
                    ("service.name", "seeyon-nginx"),
                    ("service.display_name", "Seeyon Nginx"),
                    ("service.pid", "900"),
                    ("service.executable.path", r"C:\tools\nssm.exe"),
                    (
                        "service.application.path",
                        r"D:\Seeyon\NginxServer\nginx\nginx.exe",
                    ),
                ],
            ),
        ]);
        let rows = build_with(&snapshot, &|target| {
            if target.to_ascii_lowercase().contains("nginx.exe") {
                Some(("nginx".to_string(), "1.26.3".to_string()))
            } else if target.to_ascii_lowercase().ends_with("nssm.exe") {
                Some(("NSSM".to_string(), "2.24".to_string()))
            } else {
                None
            }
        });
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!(rows[0].anchor_kind, ANCHOR_WINDOWS_SERVICE);
        assert_eq!(rows[0].executable, r"D:\Seeyon\NginxServer\nginx\nginx.exe");
        assert_eq!(rows[0].package_name, "nginx");
        assert_eq!(rows[0].version, "1.26.3");
    }

    #[test]
    fn service_display_name_can_classify_a_generic_service_name() {
        // 服务名本身无语义，但显示名包含治理规则里的产品词 → 仍归入类别。
        let snapshot = make_snapshot(vec![resource(
            "service",
            &[
                ("service.name", "svc-001"),
                ("service.display_name", "My Redis Cache"),
                ("service.executable.path", r"C:\tools\wrapper.exe"),
            ],
        )]);
        let rows = build_with(&snapshot, &|_| None);
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!(rows[0].anchor_kind, ANCHOR_WINDOWS_SERVICE);
        assert!(rows[0].roles.contains(&"middleware".to_string()));
    }

    #[test]
    fn unrelated_windows_services_are_not_turned_into_units() {
        // 内置服务（svchost 承载、名字/显示名/路径都不命中治理规则）不能进清单。
        let snapshot = make_snapshot(vec![resource(
            "service",
            &[
                ("service.name", "Winmgmt"),
                ("service.display_name", "Windows Management Instrumentation"),
                (
                    "service.executable.path",
                    r"C:\Windows\System32\svchost.exe -k netsvcs",
                ),
            ],
        )]);
        let rows = build_with(&snapshot, &|_| {
            Some(("Something".to_string(), "1.0".to_string()))
        });
        assert!(rows.is_empty(), "{rows:?}");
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
        assert_eq!(row.product_id, "postgresql");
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
        assert_eq!(row.product_id, "kafka");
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
    fn duplicate_listeners_are_collapsed() {
        // nginx 多个 worker 会各自报同一条 0.0.0.0:443；导出里 443 不能重复几十次。
        let snapshot = make_snapshot(vec![
            resource(
                "process",
                &[
                    ("process.pid", "90"),
                    (
                        "process.executable.name",
                        r"D:\Seeyon\NginxServer\nginx\nginx.exe",
                    ),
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
            resource(
                "service_endpoint",
                &[
                    ("process.pid", "90"),
                    ("endpoint.protocol", "TCP"),
                    ("endpoint.bind.ip", "0.0.0.0"),
                    ("endpoint.bind.port", "443"),
                ],
            ),
            // 同一端口不同绑定地址是不同监听，不能误去重。
            resource(
                "service_endpoint",
                &[
                    ("process.pid", "90"),
                    ("endpoint.protocol", "tcp"),
                    ("endpoint.bind.ip", "127.0.0.1"),
                    ("endpoint.bind.port", "443"),
                ],
            ),
        ]);
        let rows = build_with(&snapshot, &|_| None);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].listeners.len(), 2, "{rows:?}");
        assert!(
            rows[0]
                .listeners
                .iter()
                .any(|item| item.bind_ip == "0.0.0.0" && item.port == 443)
        );
        assert!(
            rows[0]
                .listeners
                .iter()
                .any(|item| item.bind_ip == "127.0.0.1" && item.port == 443)
        );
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
    fn windows_service_is_the_anchor_when_the_pid_maps_to_exactly_one_service() {
        let snapshot = make_snapshot(vec![
            resource(
                "process",
                &[
                    ("process.pid", "400"),
                    ("process.executable.name", "postgres.exe"),
                    (
                        "process.executable.path",
                        r"C:\Program Files\PostgreSQL\16\bin\postgres.exe",
                    ),
                ],
            ),
            resource(
                "service",
                &[
                    ("service.name", "postgresql-x64-16"),
                    ("service.pid", "400"),
                ],
            ),
            resource(
                "service_endpoint",
                &[
                    ("process.pid", "400"),
                    ("endpoint.protocol", "tcp"),
                    ("endpoint.bind.ip", "0.0.0.0"),
                    ("endpoint.bind.port", "5432"),
                ],
            ),
        ]);
        let rows = build_with(&snapshot, &|target| {
            (target == "postgresql-x64-16")
                .then(|| ("PostgreSQL 16".to_string(), "16.4".to_string()))
        });
        assert_eq!(rows.len(), 1);
        let row = &rows[0];
        assert_eq!(row.anchor_kind, ANCHOR_WINDOWS_SERVICE);
        assert_eq!(row.anchor_value, "postgresql-x64-16");
        assert_eq!(
            row.executable,
            r"C:\Program Files\PostgreSQL\16\bin\postgres.exe"
        );
        assert_eq!(row.package_name, "PostgreSQL 16");
        assert_eq!(row.product_id, "postgresql");
        assert_eq!(row.version, "16.4");
        assert_eq!(row.source, "path_package");
        assert!(row.roles.contains(&"exposed_service".to_string()));
        assert!(row.roles.contains(&"middleware".to_string()));
    }

    #[test]
    fn windows_server_roles_are_classified_as_middleware() {
        // SQL Server（`MSSQLSERVER` 服务 / `sqlservr.exe`）与 IIS（`W3SVC` / `w3wp.exe`）
        // 是 Windows 上的服务器软件，应该进治理类别（即使没有对外监听也保留）。
        let snapshot = make_snapshot(vec![
            resource(
                "process",
                &[
                    ("process.pid", "600"),
                    (
                        "process.executable.path",
                        r"C:\Program Files\Microsoft SQL Server\MSSQL16.MSSQLSERVER\MSSQL\Binn\sqlservr.exe",
                    ),
                ],
            ),
            resource(
                "service",
                &[("service.name", "MSSQLSERVER"), ("service.pid", "600")],
            ),
            resource(
                "process",
                &[
                    ("process.pid", "700"),
                    (
                        "process.executable.path",
                        r"C:\Windows\System32\inetsrv\w3wp.exe",
                    ),
                ],
            ),
            resource(
                "service",
                &[("service.name", "W3SVC"), ("service.pid", "700")],
            ),
        ]);
        let rows = build_with(&snapshot, &|_| None);
        assert_eq!(rows.len(), 2);
        for row in &rows {
            assert_eq!(row.anchor_kind, ANCHOR_WINDOWS_SERVICE);
            assert!(
                row.roles.contains(&"middleware".to_string()),
                "{:?} 应归为 middleware：{:?}",
                row.anchor_value,
                row.roles
            );
        }
    }

    #[test]
    fn a_pid_shared_by_several_windows_services_does_not_pick_one() {
        // `svchost.exe` 一个 PID 承载多个服务：不能随便挑一个当部署位身份。
        let snapshot = make_snapshot(vec![
            resource(
                "process",
                &[
                    ("process.pid", "500"),
                    ("process.executable.name", "svchost.exe"),
                    (
                        "process.executable.path",
                        r"C:\Windows\System32\svchost.exe",
                    ),
                ],
            ),
            resource(
                "service",
                &[("service.name", "wuauserv"), ("service.pid", "500")],
            ),
            resource(
                "service",
                &[("service.name", "BITS"), ("service.pid", "500")],
            ),
            resource(
                "service_endpoint",
                &[
                    ("process.pid", "500"),
                    ("endpoint.protocol", "tcp"),
                    ("endpoint.bind.ip", "0.0.0.0"),
                    ("endpoint.bind.port", "443"),
                ],
            ),
        ]);
        let rows = build_with(&snapshot, &|_| None);
        assert_eq!(rows.len(), 1);
        let row = &rows[0];
        assert_eq!(row.anchor_kind, ANCHOR_ARGV0);
        assert_eq!(row.anchor_value, r"C:\Windows\System32\svchost.exe");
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

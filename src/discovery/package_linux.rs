//! Linux 软件明细（`package` 发现面）：dpkg / rpm 已装软件 → 服务器软件白名单过滤。
//!
//! 与 Windows 同一口径：全量已装包动辄几百上千条，明细只保留名字命中知识库
//! `server-software.toml` 的服务端软件（`os` 记录始终保留）；`package.filtered_out`
//! 记滤掉条数；摘要（count / digest / truncated）覆盖过滤后的全集，不受明细上限影响。
//!
//! 数据来源（只读本地元数据，无需 root）：
//!
//! - Debian / Ubuntu / Kylin / UOS（deb）：`dpkg-query -W`（`Status` 只留 `installed`）；
//! - RHEL / CentOS / openEuler / Kylin（rpm）：`rpm -qa`；
//! - 两者都没有 → `unobserved`（`subject = "package.software"`），**不冒充「没装软件」**。
//!
//! 包名与显示名不同：Linux 包名常带版本后缀（`apache2` / `php8.2` / `tomcat10` /
//! `kingbase8`），匹配前按 [`package_match_name`] 归一（去词尾数字）再走
//! [`super::package::keep_package_entry`]；上报时仍保留原始包名。

use std::process::Command;

use wist_contracts::discovery::{DiscoveredResource, DiscoveredTarget, DiscoveryOrigin};

use super::package::{MAX_PACKAGE_RESOURCES, keep_package_entry, server_software_product};
use super::{DiscoverySourceKind, ProbeOutput, UnobservedSource};

/// 一条已装软件记录（平台中间形态，便于单测）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LinuxPackageEntry {
    /// `application` / `os`
    pub kind: &'static str,
    pub name: String,
    pub version: Option<String>,
    pub publisher: Option<String>,
    pub architecture: Option<String>,
    /// `dpkg` / `rpm` / `os_release`
    pub source: &'static str,
}

/// 一次已装软件扫描的结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LinuxPackageScan {
    pub entries: Vec<LinuxPackageEntry>,
    /// `dpkg` / `rpm` / `none`
    pub manager: &'static str,
    /// `ok` / `missing_tool` / `failed` / `unsupported`
    pub manager_status: &'static str,
    pub unobserved: Vec<UnobservedSource>,
}

enum ProviderOutcome {
    Ok(Vec<LinuxPackageEntry>),
    Missing,
    Failed(&'static str),
}

/// dpkg-query 的字段格式（真实制表符 / 换行，dpkg 按字面输出）。
const DPKG_FORMAT: &str = "${Package}\t${Version}\t${Architecture}\t${Status}\t${Maintainer}\n";
/// rpm 的字段格式：name / version-release / arch / vendor。
const RPM_FORMAT: &str = "%{NAME}\t%{VERSION}-%{RELEASE}\t%{ARCH}\t%{VENDOR}\n";

/// 执行采集并成形 `ProbeOutput`（`package` 探针的 Linux 分支入口之一）。
pub(crate) fn probe_output(
    probe: &str,
    source: DiscoverySourceKind,
    now: String,
    host_id: &str,
) -> ProbeOutput {
    render(collect(), probe, source, now, host_id)
}

pub(crate) fn collect() -> LinuxPackageScan {
    if !cfg!(target_os = "linux") {
        return LinuxPackageScan {
            entries: Vec::new(),
            manager: "none",
            manager_status: "unsupported",
            unobserved: vec![UnobservedSource {
                subject: "package.software".to_string(),
                location: "dpkg-query / rpm".to_string(),
                detail: "已装软件清单只在 Linux 上采集".to_string(),
            }],
        };
    }

    let dpkg = collect_dpkg();
    let (mut entries, manager, manager_status, unobserved) = match dpkg {
        ProviderOutcome::Ok(entries) => (entries, "dpkg", "ok", Vec::new()),
        other => match collect_rpm() {
            ProviderOutcome::Ok(entries) => (entries, "rpm", "ok", Vec::new()),
            rpm => {
                let failed_reason = match (&other, &rpm) {
                    (ProviderOutcome::Failed(reason), _) | (_, ProviderOutcome::Failed(reason)) => {
                        Some(*reason)
                    }
                    _ => None,
                };
                let (status, detail) = match failed_reason {
                    Some(reason) => (
                        "failed",
                        format!("已装软件清单读取失败（{reason}）：不能当作\"没装软件\""),
                    ),
                    None => (
                        "missing_tool",
                        "包管理器不可用（dpkg / rpm 都找不到）：无法枚举已装软件，不能当作\"没装软件\""
                            .to_string(),
                    ),
                };
                (
                    Vec::new(),
                    "none",
                    status,
                    vec![UnobservedSource {
                        subject: "package.software".to_string(),
                        location: "dpkg-query / rpm".to_string(),
                        detail,
                    }],
                )
            }
        },
    };
    if manager_status == "ok"
        && let Some(os) = os_release_entry()
    {
        entries.push(os);
    }
    LinuxPackageScan {
        entries,
        manager,
        manager_status,
        unobserved,
    }
}

fn collect_dpkg() -> ProviderOutcome {
    let output = match Command::new("dpkg-query")
        .args(["-W", "-f", DPKG_FORMAT])
        .output()
    {
        Ok(output) => output,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return ProviderOutcome::Missing,
        Err(_) => return ProviderOutcome::Failed("spawn_failed"),
    };
    if !output.status.success() {
        return ProviderOutcome::Failed("command_failed");
    }
    let text = String::from_utf8_lossy(&output.stdout);
    ProviderOutcome::Ok(parse_dpkg_output(&text))
}

fn collect_rpm() -> ProviderOutcome {
    let output = match Command::new("rpm")
        .args(["-qa", "--qf", RPM_FORMAT])
        .output()
    {
        Ok(output) => output,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return ProviderOutcome::Missing,
        Err(_) => return ProviderOutcome::Failed("spawn_failed"),
    };
    if !output.status.success() {
        return ProviderOutcome::Failed("command_failed");
    }
    let text = String::from_utf8_lossy(&output.stdout);
    ProviderOutcome::Ok(parse_rpm_output(&text))
}

/// 解析 `dpkg-query -W` 的输出：只保留 `… installed` 状态的包，缺字段/畸形行跳过。
pub(crate) fn parse_dpkg_output(text: &str) -> Vec<LinuxPackageEntry> {
    let mut entries = Vec::new();
    for line in text.lines() {
        let mut fields = line.splitn(5, '\t');
        let (Some(package), Some(version), Some(architecture), Some(status)) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        let package = package.trim();
        if package.is_empty() {
            continue;
        }
        // `deinstall ok config-files` / `purge ok not-installed` 都不是装着的软件。
        if status.split_whitespace().last() != Some("installed") {
            continue;
        }
        let publisher = fields
            .next()
            .and_then(non_empty)
            .map(|value| value.to_string());
        entries.push(LinuxPackageEntry {
            kind: "application",
            name: package.to_string(),
            version: non_empty(version).map(str::to_string),
            publisher,
            architecture: non_empty(architecture).map(str::to_string),
            source: "dpkg",
        });
    }
    entries
}

/// 解析 `rpm -qa --qf ...` 的输出；rpm 缺字段时常打印 `(none)`，按缺省处理。
pub(crate) fn parse_rpm_output(text: &str) -> Vec<LinuxPackageEntry> {
    let mut entries = Vec::new();
    for line in text.lines() {
        let mut fields = line.splitn(4, '\t');
        let Some(name) = fields.next().map(str::trim) else {
            continue;
        };
        if name.is_empty() || name == "(none)" {
            continue;
        }
        let Some(version_field) = fields.next() else {
            continue;
        };
        let version = rpm_optional(version_field);
        let architecture = fields.next().and_then(rpm_optional);
        let publisher = fields.next().and_then(rpm_optional);
        entries.push(LinuxPackageEntry {
            kind: "application",
            name: name.to_string(),
            version,
            publisher,
            architecture,
            source: "rpm",
        });
    }
    entries
}

fn non_empty(value: &str) -> Option<&str> {
    let trimmed = value.trim();
    (!trimmed.is_empty()).then_some(trimmed)
}

fn rpm_optional(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed == "(none)" {
        None
    } else {
        Some(trimmed.to_string())
    }
}

/// 从 `/etc/os-release` 取一条 `kind = os` 记录（与 Windows 的 `kind = os` 同义）。
fn os_release_entry() -> Option<LinuxPackageEntry> {
    let text = std::fs::read_to_string("/etc/os-release").ok()?;
    parse_os_release(&text)
}

pub(crate) fn parse_os_release(text: &str) -> Option<LinuxPackageEntry> {
    let mut pretty_name: Option<String> = None;
    let mut name: Option<String> = None;
    let mut version: Option<String> = None;
    let mut id: Option<String> = None;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = value
            .trim()
            .trim_matches('"')
            .trim_matches('\'')
            .trim()
            .to_string();
        if value.is_empty() {
            continue;
        }
        match key.trim() {
            "PRETTY_NAME" => pretty_name = Some(value),
            "NAME" => name = Some(value),
            "VERSION_ID" => version = Some(value),
            "ID" => id = Some(value),
            _ => {}
        }
    }
    let display_name = pretty_name.or(name).or(id)?;
    Some(LinuxPackageEntry {
        kind: "os",
        name: display_name,
        version,
        publisher: None,
        architecture: None,
        source: "os_release",
    })
}

/// 包名归一：把每个词尾的 ASCII 数字剥掉后再拼成空格分隔的匹配文本。
///
/// 例如 `apache2` → `apache`、`php8.2-fpm` → `php 2 fpm`、`kingbase8` → `kingbase`、
/// `sql-server` → `sql server`；上报的 `package.name` 仍是原始包名。
pub(crate) fn package_match_name(name: &str) -> String {
    let lower = name.trim().to_lowercase();
    let mut parts = Vec::new();
    for token in lower.split(|c: char| !c.is_alphanumeric()) {
        if token.is_empty() {
            continue;
        }
        let trimmed = token.trim_end_matches(|c: char| c.is_ascii_digit());
        parts.push(if trimmed.is_empty() { token } else { trimmed });
    }
    parts.join(" ")
}

pub(crate) fn render(
    scan: LinuxPackageScan,
    probe: &str,
    source: DiscoverySourceKind,
    now: String,
    host_id: &str,
) -> ProbeOutput {
    let origin = DiscoveryOrigin {
        origin_id: format!("{}:{}:{}", source.as_str(), probe, now),
        probe: probe.to_string(),
        source: source.as_str().to_string(),
        observed_at: now.clone(),
    };

    // 包管理器不可用 / 失败：看不见 ≠ 没有。不产摘要（否则 count=0 会被读成「一条都没有」）。
    if scan.manager_status != "ok" {
        return ProbeOutput {
            probe: probe.to_string(),
            source,
            refreshed_at: now,
            origin,
            resources: Vec::new(),
            targets: Vec::new(),
            unobserved: scan.unobserved,
        };
    }

    let mut entries = scan.entries;
    entries.sort_by(|left, right| {
        (
            left.kind,
            left.name.to_lowercase(),
            left.version.as_deref().unwrap_or_default(),
        )
            .cmp(&(
                right.kind,
                right.name.to_lowercase(),
                right.version.as_deref().unwrap_or_default(),
            ))
    });

    let scanned_total = entries.len();
    let mut kept = Vec::with_capacity(entries.len());
    let mut filtered_out = 0usize;
    for entry in entries {
        let match_name = if entry.kind == "os" {
            entry.name.clone()
        } else {
            package_match_name(&entry.name)
        };
        if keep_package_entry(entry.kind, &match_name, entry.publisher.as_deref()) {
            kept.push(entry);
        } else {
            filtered_out += 1;
        }
    }

    let total = kept.len();
    let digest = package_digest(&kept);
    let truncated = total > MAX_PACKAGE_RESOURCES;
    let listed = total.min(MAX_PACKAGE_RESOURCES);
    let mut resources = Vec::with_capacity(listed + 1);
    let mut targets = Vec::with_capacity(listed + 1);
    for (index, entry) in kept.iter().take(MAX_PACKAGE_RESOURCES).enumerate() {
        let key = format!("{}:{}:#{index}", entry.kind, entry.name.to_lowercase());
        let resource_id = format!("{host_id}:package:{key}");
        let product = if matches!(entry.kind, "os" | "os_update") {
            None
        } else {
            server_software_product(&package_match_name(&entry.name))
        };
        let mut attributes = std::collections::BTreeMap::new();
        attributes.insert("package.kind".to_string(), entry.kind.to_string());
        attributes.insert("package.name".to_string(), entry.name.clone());
        attributes.insert("package.source".to_string(), entry.source.to_string());
        if let Some((product_id, category)) = product {
            attributes.insert("package.product_id".to_string(), product_id);
            attributes.insert("package.category".to_string(), category);
        }
        if let Some(version) = &entry.version {
            attributes.insert("package.version".to_string(), version.clone());
        }
        if let Some(publisher) = &entry.publisher {
            attributes.insert("package.publisher".to_string(), publisher.clone());
        }
        if let Some(architecture) = &entry.architecture {
            attributes.insert("package.architecture".to_string(), architecture.clone());
        }
        resources.push(DiscoveredResource {
            resource_id: resource_id.clone(),
            kind: "package".to_string(),
            origin_idx: 0,
            attributes,
            discovered_at: now.clone(),
            last_seen_at: now.clone(),
            health: "healthy".to_string(),
            source: probe.to_string(),
        });
        targets.push(DiscoveredTarget {
            target_id: format!("{resource_id}:package"),
            kind: "package".to_string(),
            origin_idx: 0,
            resource_ref: resource_id,
            execution_hints: std::collections::BTreeMap::new(),
            state: "active".to_string(),
        });
    }

    let mut summary = std::collections::BTreeMap::new();
    summary.insert("package.kind".to_string(), "summary".to_string());
    summary.insert("package.name".to_string(), "package-summary".to_string());
    summary.insert("package.summary_kind".to_string(), "digest".to_string());
    summary.insert("package.count".to_string(), total.to_string());
    summary.insert("package.scanned".to_string(), scanned_total.to_string());
    summary.insert("package.filtered_out".to_string(), filtered_out.to_string());
    summary.insert("package.whitelist".to_string(), "server".to_string());
    summary.insert("package.digest".to_string(), digest);
    summary.insert("package.truncated".to_string(), truncated.to_string());
    summary.insert(
        "package.listing_cap".to_string(),
        MAX_PACKAGE_RESOURCES.to_string(),
    );
    summary.insert("package.manager".to_string(), scan.manager.to_string());
    summary.insert(
        "package.manager_status".to_string(),
        scan.manager_status.to_string(),
    );
    let summary_id = format!("{host_id}:package:summary");
    resources.push(DiscoveredResource {
        resource_id: summary_id.clone(),
        kind: "package".to_string(),
        origin_idx: 0,
        attributes: summary,
        discovered_at: now.clone(),
        last_seen_at: now.clone(),
        health: "healthy".to_string(),
        source: probe.to_string(),
    });
    targets.push(DiscoveredTarget {
        target_id: format!("{summary_id}:package"),
        kind: "package".to_string(),
        origin_idx: 0,
        resource_ref: summary_id,
        execution_hints: std::collections::BTreeMap::new(),
        state: "active".to_string(),
    });

    ProbeOutput {
        probe: probe.to_string(),
        source,
        refreshed_at: now,
        origin,
        resources,
        targets,
        unobserved: scan.unobserved,
    }
}

fn package_digest(entries: &[LinuxPackageEntry]) -> String {
    use sha2::{Digest, Sha256};

    let mut lines: Vec<String> = entries
        .iter()
        .map(|entry| {
            format!(
                "{}|{}|{}",
                entry.source,
                entry.name.to_lowercase(),
                entry.version.as_deref().unwrap_or_default()
            )
        })
        .collect();
    lines.sort();
    let mut hasher = Sha256::new();
    for line in lines {
        hasher.update(line.as_bytes());
        hasher.update(b"\n");
    }
    format!("sha256:{:x}", hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app(name: &str) -> LinuxPackageEntry {
        LinuxPackageEntry {
            kind: "application",
            name: name.to_string(),
            version: Some("1.0".to_string()),
            publisher: None,
            architecture: None,
            source: "dpkg",
        }
    }

    #[test]
    fn dpkg_output_keeps_only_installed_packages() {
        let text = concat!(
            "postgresql-16\t16.4-1\tamd64\tinstall ok installed\tDebian PostgreSQL Maintainers\n",
            "vim-common\t9.0\tall\tdeinstall ok config-files\tDebian Vim Maintainers\n",
            "broken-line\n",
        );
        let entries = parse_dpkg_output(text);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "postgresql-16");
        assert_eq!(entries[0].version.as_deref(), Some("16.4-1"));
        assert_eq!(entries[0].architecture.as_deref(), Some("amd64"));
        assert_eq!(
            entries[0].publisher.as_deref(),
            Some("Debian PostgreSQL Maintainers")
        );
        assert_eq!(entries[0].source, "dpkg");
    }

    #[test]
    fn rpm_output_treats_none_as_missing() {
        let text = "nginx\t1.22.1-1\tx86_64\t(none)\nbroken\n";
        let entries = parse_rpm_output(text);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "nginx");
        assert_eq!(entries[0].version.as_deref(), Some("1.22.1-1"));
        assert_eq!(entries[0].architecture.as_deref(), Some("x86_64"));
        assert_eq!(entries[0].publisher, None);
        assert_eq!(entries[0].source, "rpm");
    }

    #[test]
    fn os_release_prefers_pretty_name_and_version_id() {
        let text = r#"
NAME="Ubuntu"
PRETTY_NAME="Ubuntu 24.04.1 LTS"
VERSION_ID="24.04"
ID=ubuntu
"#;
        let entry = parse_os_release(text).expect("os-release");
        assert_eq!(entry.kind, "os");
        assert_eq!(entry.name, "Ubuntu 24.04.1 LTS");
        assert_eq!(entry.version.as_deref(), Some("24.04"));
        assert_eq!(entry.source, "os_release");
    }

    #[test]
    fn package_match_name_strips_version_digits_and_splits_separators() {
        assert_eq!(package_match_name("apache2"), "apache");
        assert_eq!(package_match_name("php8.2-fpm"), "php 2 fpm");
        assert_eq!(package_match_name("kingbase8"), "kingbase");
        assert_eq!(package_match_name("sql-server"), "sql server");
        assert_eq!(package_match_name("mysql-server-8.0"), "mysql server 8 0");
    }

    #[test]
    fn render_filters_through_server_software_whitelist_and_keeps_os() {
        let os = LinuxPackageEntry {
            kind: "os",
            name: "Ubuntu 24.04".to_string(),
            version: Some("24.04".to_string()),
            publisher: None,
            architecture: None,
            source: "os_release",
        };
        let scan = LinuxPackageScan {
            entries: vec![
                app("postgresql-16"),
                app("apache2"),
                app("nginx-core"),
                app("kingbase8"),
                app("vim"),
                app("libcurl4"),
                app("openssh-server"),
                os,
            ],
            manager: "dpkg",
            manager_status: "ok",
            unobserved: Vec::new(),
        };
        let output = render(
            scan,
            "package",
            DiscoverySourceKind::LocalRuntime,
            "2026-12-29T00:00:00Z".to_string(),
            "host-1",
        );
        let names: Vec<&str> = output
            .resources
            .iter()
            .filter_map(|resource| resource.attributes.get("package.name"))
            .map(String::as_str)
            .collect();
        assert!(names.contains(&"postgresql-16"), "{names:?}");
        assert!(names.contains(&"apache2"), "{names:?}");
        assert!(names.contains(&"nginx-core"), "{names:?}");
        assert!(names.contains(&"kingbase8"), "{names:?}");
        assert!(names.contains(&"openssh-server"), "{names:?}");
        assert!(names.contains(&"Ubuntu 24.04"), "{names:?}");
        assert!(!names.contains(&"vim"), "{names:?}");
        assert!(!names.contains(&"libcurl4"), "{names:?}");

        let summary = output
            .resources
            .iter()
            .find(|resource| {
                resource.attributes.get("package.kind").map(String::as_str) == Some("summary")
            })
            .expect("package summary");
        assert_eq!(summary.attributes["package.count"], "6");
        assert_eq!(summary.attributes["package.scanned"], "8");
        assert_eq!(summary.attributes["package.filtered_out"], "2");
        assert_eq!(summary.attributes["package.whitelist"], "server");
        assert_eq!(summary.attributes["package.manager"], "dpkg");
        assert_eq!(summary.attributes["package.manager_status"], "ok");
        assert_eq!(summary.attributes["package.truncated"], "false");
        assert!(summary.attributes["package.digest"].starts_with("sha256:"));

        // 保留的软件带上产品身份（中心按 product_id + version 匹配 advisory）。
        let find = |name: &str| {
            output
                .resources
                .iter()
                .find(|resource| {
                    resource.attributes.get("package.name").map(String::as_str) == Some(name)
                })
                .expect(name)
        };
        assert_eq!(
            find("postgresql-16").attributes["package.product_id"],
            "postgresql"
        );
        assert_eq!(
            find("postgresql-16").attributes["package.category"],
            "database"
        );
        assert_eq!(find("nginx-core").attributes["package.product_id"], "nginx");
        assert_eq!(find("nginx-core").attributes["package.category"], "web");
        assert_eq!(find("apache2").attributes["package.product_id"], "apache");
        assert_eq!(find("apache2").attributes["package.category"], "web");
        assert_eq!(
            find("kingbase8").attributes["package.product_id"],
            "kingbase"
        );
        assert_eq!(find("kingbase8").attributes["package.category"], "database");
        // 系统版本条目不做产品匹配（任何业务产品都不算）。
        assert!(
            !find("Ubuntu 24.04")
                .attributes
                .contains_key("package.product_id")
        );
        assert!(
            !find("Ubuntu 24.04")
                .attributes
                .contains_key("package.category")
        );
    }

    #[test]
    fn render_keeps_os_update_without_product_attributes() {
        let os_update = LinuxPackageEntry {
            kind: "os_update",
            name: "security update 2026".to_string(),
            version: Some("1".to_string()),
            publisher: None,
            architecture: None,
            source: "dpkg",
        };
        let scan = LinuxPackageScan {
            entries: vec![app("postgresql-16"), os_update],
            manager: "dpkg",
            manager_status: "ok",
            unobserved: Vec::new(),
        };
        let output = render(
            scan,
            "package",
            DiscoverySourceKind::LocalRuntime,
            "2026-12-29T00:00:00Z".to_string(),
            "host-1",
        );
        let update = output
            .resources
            .iter()
            .find(|resource| {
                resource.attributes.get("package.name").map(String::as_str)
                    == Some("security update 2026")
            })
            .expect("os_update 应保留");
        assert_eq!(update.attributes["package.kind"], "os_update");
        assert!(!update.attributes.contains_key("package.product_id"));
        assert!(!update.attributes.contains_key("package.category"));
        let software = output
            .resources
            .iter()
            .find(|resource| {
                resource.attributes.get("package.name").map(String::as_str) == Some("postgresql-16")
            })
            .expect("postgresql-16");
        assert_eq!(software.attributes["package.product_id"], "postgresql");
    }

    #[test]
    fn manager_failure_is_unobserved_not_an_empty_inventory() {
        let scan = LinuxPackageScan {
            entries: Vec::new(),
            manager: "none",
            manager_status: "missing_tool",
            unobserved: vec![UnobservedSource {
                subject: "package.software".to_string(),
                location: "dpkg-query / rpm".to_string(),
                detail: "包管理器不可用".to_string(),
            }],
        };
        let output = render(
            scan,
            "package",
            DiscoverySourceKind::LocalRuntime,
            "2026-12-29T00:00:00Z".to_string(),
            "host-1",
        );
        assert!(output.resources.is_empty());
        assert_eq!(output.unobserved.len(), 1);
        assert_eq!(output.unobserved[0].subject, "package.software");
    }

    #[test]
    fn listing_is_capped_but_summary_covers_everything() {
        let mut entries: Vec<LinuxPackageEntry> = (0..(MAX_PACKAGE_RESOURCES + 5))
            .map(|index| app(&format!("postgresql-{index}")))
            .collect();
        entries.push(app("vim"));
        let scan = LinuxPackageScan {
            entries,
            manager: "dpkg",
            manager_status: "ok",
            unobserved: Vec::new(),
        };
        let output = render(
            scan,
            "package",
            DiscoverySourceKind::LocalRuntime,
            "2026-12-29T00:00:00Z".to_string(),
            "host-1",
        );
        let summary = output
            .resources
            .iter()
            .find(|resource| {
                resource.attributes.get("package.kind").map(String::as_str) == Some("summary")
            })
            .expect("summary");
        assert_eq!(
            summary.attributes["package.count"],
            (MAX_PACKAGE_RESOURCES + 5).to_string()
        );
        assert_eq!(summary.attributes["package.truncated"], "true");
        let listed = output
            .resources
            .iter()
            .filter(|resource| {
                resource.attributes.get("package.kind").map(String::as_str) != Some("summary")
            })
            .count();
        assert_eq!(listed, MAX_PACKAGE_RESOURCES);
    }
}

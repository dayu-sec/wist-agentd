//! 安全相关共享库（Linux，随 `package` 发现面上报）。
//!
//! ## 为什么不是新开发现面
//!
//! `DISCOVERY_ASPECTS` 是跨仓闭集（契约 / 知识库策略 / 网关校验）；软件与补丁的既有约定是
//! **不新开面，复用 `package`**。共享库本身就是「这台机器上有哪些软件」的一部分，挂在
//! `package` 面下，resource `kind = "library"`。
//!
//! ## 口径：白名单 + 双来源
//!
//! 全量 `.so` 是噪声；安全治理真正关心的是 CVE 高发、且经常被业务自带一份的库：
//! TLS/密码学、SSH、压缩、XML、认证/目录、图像解析、SQLite、正则、系统安全（`libcap` 等）。
//! 白名单是**按库族匹配**的：前缀后只能跟结束、`-` 或 `_`；带数字后缀的真实名字
//! （`libpng16` / `libpcre2-8` / `libssl3` 等）显式列入。`libz` 不会命中 `libzstd` / `libz3`，
//! `libc` 不会命中 `libcurl`。
//!
//! 两个来源取并集：
//!
//! - **已安装**：`ldconfig -p`（动态链接器缓存里的可用库）；
//! - **运行中加载**：`/proc/<pid>/maps`（按白名单筛选被进程实际 mmap 的库，
//!   能捞到不在 ldconfig 缓存里的私有路径副本，并记录 `library.loaded_by`）。
//!
//! ## 来源与「unknown ≠ empty」
//!
//! - `ldconfig` 不可用 → 报 `unobserved`（`subject = "library"`），不冒充「没有共享库」；
//! - 有进程的 `/proc/<pid>/maps` 读不了（非 root / 已退出）→ `proc_maps_status = partial`
//!   或 `unavailable`，并报 `unobserved`（`subject = "library.proc_maps"`）；
//! - 版本优先包管理器（`dpkg` / `rpm`，与治理软件清单共用 `package_index`）；没有包归属时，
//!   OpenSSL 家族（`libssl` / `libcrypto`）读二进制里的 `OpenSSL x.y.z` 版本横幅；
//!   其余保持 `version_source = "unknown"`，**不猜**。

use std::collections::{BTreeMap, BTreeSet};
use std::io::ErrorKind;
use std::path::Path;
use std::process::Command;

use sha2::{Digest, Sha256};
use wist_contracts::discovery::{DiscoveredResource, DiscoveredTarget, DiscoveryOrigin};

use super::{DiscoverySourceKind, ProbeOutput, UnobservedSource};

/// 单次最多上报多少条共享库明细（摘要覆盖全集）。
const MAX_LIBRARY_RESOURCES: usize = 256;

/// 每条库最多在 `library.loaded_by` 里带多少个进程名（完整数量看
/// `library.loaded_process_count`）。
const MAX_LOADED_BY_ATTRS: usize = 8;

/// OpenSSL 版本横幅扫描最多读多少字节（libcrypto 通常几 MB，留足余量）。
const MAX_BANNER_SCAN_BYTES: u64 = 8 * 1024 * 1024;

/// 白名单落点：代码常量（与 `governed.rs` 的 `RULES` 同一种策展方式）。
/// 改名单 = 发 agent 版本；后续如需要热更新再迁到 `wist-knowledge`。
///
/// 匹配规则见 [`stem_matches`]：库族后必须是结束、数字或 `-` / `_` 分隔。
/// 档 1（TLS/密码学、SSH、TLS 客户端）+ 档 2（压缩、XML、认证/目录、图像、
/// 内嵌库、系统安全）；glibc 一族（`libc` / `libpthread` …）本期不收。
const WHITELIST: &[(&str, &[&str])] = &[
    (
        "crypto",
        &[
            "libssl",
            "libcrypto",
            "libgnutls",
            "libgcrypt",
            "libmbedtls",
            "libmbedcrypto",
            "libmbedx509",
            "libwolfssl",
            "libnss3",
            "libnssutil3",
            "libsmime3",
            "libnspr4",
            "libssl3",
            "libnettle",
            "libhogweed",
            "libgmp",
            "libsodium",
            "libp11-kit",
            "libtasn1",
            "libgpg-error",
            "libcryptopp",
            "libbotan",
            "libtomcrypt",
        ],
    ),
    ("ssh", &["libssh", "libssh2"]),
    ("network", &["libcurl", "libnghttp2", "libnghttp3"]),
    (
        "compression",
        &[
            "libz",
            "libbz2",
            "liblzma",
            "libzstd",
            "liblz4",
            "libbrotlienc",
            "libbrotlidec",
            "libbrotlicommon",
            "libsnappy",
        ],
    ),
    ("xml", &["libxml2", "libxslt", "libexpat"]),
    ("database", &["libsqlite3"]),
    (
        "auth",
        &[
            "libkrb5",
            "libk5crypto",
            "libgssapi_krb5",
            "libldap",
            "liblber",
            "libsasl2",
            "libpam",
            "libpolkit-gobject-1",
            "libcap",
            "libaudit",
            "libselinux",
            "libseccomp",
        ],
    ),
    (
        "image",
        &[
            "libpng",
            "libpng16",
            "libpng12",
            "libjpeg",
            "libturbojpeg",
            "libtiff",
            "libwebp",
            "libfreetype",
        ],
    ),
    (
        "regex",
        &[
            "libpcre",
            "libpcre2-8",
            "libpcre2-16",
            "libpcre2-32",
            "libpcre2-posix",
        ],
    ),
];

/// 一条命中的共享库。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LibraryEntry {
    pub soname: String,
    pub path: String,
    pub real_path: String,
    pub category: &'static str,
    pub arch: Option<&'static str>,
    pub size_bytes: Option<u64>,
    pub package_name: Option<String>,
    pub version: Option<String>,
    pub version_source: &'static str,
    /// 运行中加载该库的进程名（来自 `/proc/<pid>/maps`；空 = 没看到它被加载）。
    pub loaded_by: BTreeSet<String>,
}

/// 一次共享库扫描的结果（含失败状态与「看不见」说明）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LibraryScan {
    pub entries: Vec<LibraryEntry>,
    pub ldconfig_status: &'static str,
    pub proc_maps_status: &'static str,
    pub package_index_status: &'static str,
    pub unobserved: Vec<UnobservedSource>,
}

/// 执行采集并成形 `ProbeOutput`（`package` 探针的 Linux 分支入口）。
pub(crate) fn probe_output(
    probe: &str,
    source: DiscoverySourceKind,
    now: String,
    host_id: &str,
) -> ProbeOutput {
    render(collect(), probe, source, now, host_id)
}

fn render(
    mut scan: LibraryScan,
    probe: &str,
    source: DiscoverySourceKind,
    now: String,
    host_id: &str,
) -> ProbeOutput {
    scan.entries.sort_by(|left, right| {
        (
            left.soname.to_lowercase(),
            left.path.as_str(),
            left.real_path.as_str(),
        )
            .cmp(&(
                right.soname.to_lowercase(),
                right.path.as_str(),
                right.real_path.as_str(),
            ))
    });
    let origin = DiscoveryOrigin {
        origin_id: format!("{}:{}:{}", source.as_str(), probe, now),
        probe: probe.to_string(),
        source: source.as_str().to_string(),
        observed_at: now.clone(),
    };

    // 两个来源都没成：看不见 ≠ 没有。不产摘要（否则 count=0 会被读成「一条都没有」）。
    let any_source =
        scan.ldconfig_status == "ok" || matches!(scan.proc_maps_status, "ok" | "partial");
    if !any_source {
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

    let total = scan.entries.len();
    let digest = library_digest(&scan.entries);
    let truncated = total > MAX_LIBRARY_RESOURCES;
    let listed = total.min(MAX_LIBRARY_RESOURCES);
    let mut resources = Vec::with_capacity(listed + 1);
    let mut targets = Vec::with_capacity(listed + 1);
    let proc_maps_ok = scan.proc_maps_status == "ok";

    for entry in scan.entries.iter().take(MAX_LIBRARY_RESOURCES) {
        // 身份按 realpath 算，不用 soname：`ldconfig` 给 `libssl.so.3`、
        // `/proc/maps` 给 `libssl.so.3.0.13`，用 soname 会让同一文件在两源间抖动。
        let resource_id = format!("{host_id}:library:{}", short_path_hash(&entry.real_path));
        let mut attributes = BTreeMap::new();
        attributes.insert("library.name".to_string(), entry.soname.clone());
        attributes.insert("library.path".to_string(), entry.path.clone());
        if entry.real_path != entry.path {
            attributes.insert("library.real_path".to_string(), entry.real_path.clone());
        }
        attributes.insert("library.category".to_string(), entry.category.to_string());
        if let Some(arch) = entry.arch {
            attributes.insert("library.arch".to_string(), arch.to_string());
        }
        if let Some(size) = entry.size_bytes {
            attributes.insert("library.size_bytes".to_string(), size.to_string());
        }
        if let Some(package) = &entry.package_name {
            attributes.insert("library.package_name".to_string(), package.clone());
        }
        if let Some(version) = &entry.version {
            attributes.insert("library.version".to_string(), version.clone());
        }
        attributes.insert(
            "library.version_source".to_string(),
            entry.version_source.to_string(),
        );
        // `proc_maps` 没跑全时不能把「没看到」写成 `false`（它会读成「确实没加载」）：
        // 只有扫描完整（ok）且未命中才是 false；视图不完整时写 unknown。
        let loaded = if !entry.loaded_by.is_empty() {
            "true"
        } else if proc_maps_ok {
            "false"
        } else {
            "unknown"
        };
        attributes.insert("library.loaded".to_string(), loaded.to_string());
        if !entry.loaded_by.is_empty() {
            attributes.insert(
                "library.loaded_process_count".to_string(),
                entry.loaded_by.len().to_string(),
            );
            let names: Vec<&str> = entry
                .loaded_by
                .iter()
                .take(MAX_LOADED_BY_ATTRS)
                .map(String::as_str)
                .collect();
            attributes.insert("library.loaded_by".to_string(), names.join(","));
        }
        resources.push(DiscoveredResource {
            resource_id: resource_id.clone(),
            kind: "library".to_string(),
            origin_idx: 0,
            attributes,
            discovered_at: now.clone(),
            last_seen_at: now.clone(),
            health: "healthy".to_string(),
            source: probe.to_string(),
        });
        targets.push(DiscoveredTarget {
            target_id: format!("{resource_id}:library"),
            kind: "library".to_string(),
            origin_idx: 0,
            resource_ref: resource_id,
            execution_hints: BTreeMap::new(),
            state: "active".to_string(),
        });
    }

    // 摘要资源：不受明细上限影响；三个状态让「枚举到了但版本查不了 / 看不到已加载」
    // 在摘要上一眼可见。
    let mut summary = BTreeMap::new();
    summary.insert("library.kind".to_string(), "summary".to_string());
    summary.insert("library.name".to_string(), "library-summary".to_string());
    summary.insert("library.summary_kind".to_string(), "digest".to_string());
    summary.insert("library.count".to_string(), total.to_string());
    summary.insert("library.digest".to_string(), digest);
    summary.insert("library.truncated".to_string(), truncated.to_string());
    summary.insert(
        "library.listing_cap".to_string(),
        MAX_LIBRARY_RESOURCES.to_string(),
    );
    summary.insert(
        "library.ldconfig_status".to_string(),
        scan.ldconfig_status.to_string(),
    );
    summary.insert(
        "library.proc_maps_status".to_string(),
        scan.proc_maps_status.to_string(),
    );
    summary.insert(
        "library.package_index_status".to_string(),
        scan.package_index_status.to_string(),
    );
    let summary_id = format!("{host_id}:library:summary");
    resources.push(DiscoveredResource {
        resource_id: summary_id.clone(),
        kind: "library".to_string(),
        origin_idx: 0,
        attributes: summary,
        discovered_at: now.clone(),
        last_seen_at: now.clone(),
        health: "healthy".to_string(),
        source: probe.to_string(),
    });
    targets.push(DiscoveredTarget {
        target_id: format!("{summary_id}:library"),
        kind: "library".to_string(),
        origin_idx: 0,
        resource_ref: summary_id,
        execution_hints: BTreeMap::new(),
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

/// 双来源取并集：`ldconfig -p`（已安装）+ `/proc/<pid>/maps`（运行中加载）→ 白名单
/// 过滤 → 补版本。
fn collect() -> LibraryScan {
    let mut unobserved = Vec::new();
    let mut entries: Vec<LibraryEntry> = Vec::new();
    let mut by_real_path: BTreeMap<String, usize> = BTreeMap::new();

    let ldconfig_status = match run_ldconfig() {
        Ok(text) => {
            for candidate in parse_ldconfig(&text) {
                let Some(category) = classify(&candidate.soname) else {
                    continue;
                };
                let path = Path::new(&candidate.path);
                let Ok(metadata) = std::fs::metadata(path) else {
                    // 缓存里有、磁盘上没有（坏链接 / 已卸载残留）：不是有效资产。
                    continue;
                };
                if !metadata.is_file() {
                    continue;
                }
                let real_path = canonical_path(path, &candidate.path);
                let arch = read_elf_arch(path);
                let next = LibraryEntry {
                    soname: candidate.soname,
                    path: candidate.path,
                    real_path,
                    category,
                    arch,
                    size_bytes: Some(metadata.len()),
                    package_name: None,
                    version: None,
                    version_source: "unknown",
                    loaded_by: BTreeSet::new(),
                };
                upsert_entry(&mut entries, &mut by_real_path, next);
            }
            "ok"
        }
        Err(status) => {
            unobserved.push(UnobservedSource {
                subject: "library".to_string(),
                location: "ldconfig -p".to_string(),
                detail: match status {
                    "missing_tool" => "ldconfig 不可用（PATH / /sbin / /usr/sbin 都没有）：\
                        无法枚举已安装的安全相关共享库"
                        .to_string(),
                    _ => "ldconfig -p 执行失败：无法读取动态链接器缓存".to_string(),
                },
            });
            status
        }
    };

    let maps = scan_proc_maps();
    let proc_maps_status = maps.status;
    for record in &maps.loaded {
        let basename = record.path.rsplit('/').next().unwrap_or(&record.path);
        let Some(category) = classify(basename) else {
            continue;
        };
        let path = Path::new(&record.path);
        let Ok(metadata) = std::fs::metadata(path) else {
            // 已删除仍映射的文件（`(deleted)` 也已剥掉）：文件不在磁盘上，不当作已安装资产。
            continue;
        };
        if !metadata.is_file() {
            continue;
        }
        let real_path = canonical_path(path, &record.path);
        let next = LibraryEntry {
            soname: basename.to_string(),
            path: record.path.clone(),
            real_path,
            category,
            arch: read_elf_arch(path),
            size_bytes: Some(metadata.len()),
            package_name: None,
            version: None,
            version_source: "unknown",
            loaded_by: record.processes.clone(),
        };
        upsert_entry(&mut entries, &mut by_real_path, next);
    }
    if let Some(detail) = maps.detail {
        unobserved.push(UnobservedSource {
            subject: "library.proc_maps".to_string(),
            location: "/proc/*/maps".to_string(),
            detail,
        });
    }

    let mut query_paths: Vec<String> = Vec::new();
    for entry in &entries {
        query_paths.push(entry.path.clone());
        if entry.real_path != entry.path {
            query_paths.push(entry.real_path.clone());
        }
    }
    query_paths.sort();
    query_paths.dedup();
    let resolution = super::package_index::resolve_with_status("library", &query_paths);

    if resolution.status == "missing_tool" {
        unobserved.push(UnobservedSource {
            subject: "library.package_index".to_string(),
            location: "dpkg-query / rpm".to_string(),
            detail: "包管理器不可用（dpkg / rpm 都找不到）：共享库条目仍上报，但\
                     library.version_source = unknown"
                .to_string(),
        });
    }

    for entry in &mut entries {
        let hit = resolution
            .map
            .get(&entry.path)
            .or_else(|| resolution.map.get(&entry.real_path))
            .or_else(|| {
                entry
                    .path
                    .rsplit('/')
                    .next()
                    .and_then(|base| resolution.map.get(base))
            });
        if let Some((package, version)) = hit {
            entry.package_name = Some(package.clone());
            entry.version = Some(version.clone());
            entry.version_source = "package";
            continue;
        }
        if is_openssl(&entry.soname)
            && let Some(version) = read_embedded_openssl_version(Path::new(&entry.real_path))
        {
            entry.version = Some(version);
            entry.version_source = "embedded_banner";
        }
    }

    LibraryScan {
        entries,
        ldconfig_status,
        proc_maps_status,
        package_index_status: resolution.status,
        unobserved,
    }
}

/// 同一文件（realpath 相同）只保留一条：`ldconfig` 的别名 soname 与 `/proc/maps`
/// 的运行时路径都归并到同一条目，运行中加载信息累加到 `loaded_by`。
fn upsert_entry(
    entries: &mut Vec<LibraryEntry>,
    by_real_path: &mut BTreeMap<String, usize>,
    candidate: LibraryEntry,
) {
    if let Some(&index) = by_real_path.get(&candidate.real_path) {
        let existing = &mut entries[index];
        existing.loaded_by.extend(candidate.loaded_by);
        // 同一文件常有 `libssl.so`（开发链接名）与 `libssl.so.3`（SONAME）同时存在：
        // 优先保留带 `.so.` 的版本化名字，同等时取更短的（SONAME 而不是补丁号全名）。
        if soname_preference(&candidate.soname) > soname_preference(&existing.soname) {
            existing.soname = candidate.soname;
            existing.path = candidate.path;
        }
        return;
    }
    by_real_path.insert(candidate.real_path.clone(), entries.len());
    entries.push(candidate);
}

fn soname_preference(soname: &str) -> (bool, std::cmp::Reverse<usize>) {
    (soname.contains(".so."), std::cmp::Reverse(soname.len()))
}

/// 资源 id 的稳定尾缀：取 realpath 的 sha256 前 12 位，
/// 避免新增/消失的条目让其它条目的 id 因列表序号而漂移。
fn short_path_hash(real_path: &str) -> String {
    let digest = Sha256::digest(real_path.as_bytes());
    let hex = format!("{digest:x}");
    hex[..12].to_string()
}

fn canonical_path(path: &Path, fallback: &str) -> String {
    std::fs::canonicalize(path)
        .map(|resolved| resolved.to_string_lossy().into_owned())
        .unwrap_or_else(|_| fallback.to_string())
}

fn run_ldconfig() -> Result<String, &'static str> {
    let mut failed = false;
    for candidate in ["ldconfig", "/sbin/ldconfig", "/usr/sbin/ldconfig"] {
        match Command::new(candidate).arg("-p").output() {
            Ok(output) if output.status.success() => {
                return Ok(String::from_utf8_lossy(&output.stdout).into_owned());
            }
            Ok(_) => failed = true,
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(_) => failed = true,
        }
    }
    Err(if failed { "run_failed" } else { "missing_tool" })
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LdconfigEntry {
    soname: String,
    path: String,
}

/// 解析 `ldconfig -p`：每行形如 `\tlibssl.so.3 (libc6,x86-64) => /lib/.../libssl.so.3`。
fn parse_ldconfig(output: &str) -> Vec<LdconfigEntry> {
    let mut entries = Vec::new();
    for line in output.lines() {
        let line = line.trim();
        let Some((left, right)) = line.split_once("=>") else {
            continue;
        };
        let Some(soname) = left.split_whitespace().next() else {
            continue;
        };
        let path = right.trim();
        if soname.is_empty() || path.is_empty() || !path.starts_with('/') {
            continue;
        }
        entries.push(LdconfigEntry {
            soname: soname.to_string(),
            path: path.to_string(),
        });
    }
    entries.sort_by(|left, right| {
        (left.soname.as_str(), left.path.as_str())
            .cmp(&(right.soname.as_str(), right.path.as_str()))
    });
    entries.dedup();
    entries
}

struct MappedLibrary {
    path: String,
    processes: BTreeSet<String>,
}

struct MapsScan {
    loaded: Vec<MappedLibrary>,
    status: &'static str,
    detail: Option<String>,
}

/// 遍历 `/proc/<pid>/maps`，按白名单筛出被进程实际映射的共享库。
///
/// 进程退出（`NotFound`）属常态跳过；`PermissionDenied` 等记成不可读 ——
/// 非 root 运行时只能看到自己的进程，必须如实说「视图不完整」。
fn scan_proc_maps() -> MapsScan {
    let proc_dir = match std::fs::read_dir("/proc") {
        Ok(dir) => dir,
        Err(err) => {
            return MapsScan {
                loaded: Vec::new(),
                status: "unavailable",
                detail: Some(format!("/proc 不可读（{err}）：无法看到运行中加载的共享库")),
            };
        }
    };
    let mut map: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut unreadable = 0usize;
    let mut readable = 0usize;
    for entry in proc_dir.flatten() {
        let file_name = entry.file_name();
        let Some(pid) = file_name.to_str() else {
            continue;
        };
        if pid.is_empty() || !pid.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let maps_path = entry.path().join("maps");
        let text = match std::fs::read_to_string(&maps_path) {
            Ok(text) => text,
            Err(err) if err.kind() == ErrorKind::NotFound => continue, // 进程已退出
            Err(_) => {
                unreadable += 1;
                continue;
            }
        };
        readable += 1;
        // 先解析并过滤白名单，命中为空就不必再去读 comm（少一次进程文件读取）。
        let paths: Vec<String> = parse_proc_maps_paths(&text)
            .into_iter()
            .filter(|path| {
                let basename = path.rsplit('/').next().unwrap_or(path.as_str());
                classify(basename).is_some()
            })
            .collect();
        if paths.is_empty() {
            continue;
        }
        let process = std::fs::read_to_string(entry.path().join("comm"))
            .map(|comm| comm.trim().to_string())
            .ok()
            .filter(|comm| !comm.is_empty())
            .unwrap_or_else(|| format!("pid:{pid}"));
        for path in paths {
            map.entry(path).or_default().insert(process.clone());
        }
    }
    let loaded = map
        .into_iter()
        .map(|(path, processes)| MappedLibrary { path, processes })
        .collect();
    let status = if unreadable == 0 {
        "ok"
    } else if readable > 0 {
        "partial"
    } else {
        "unavailable"
    };
    let detail = (status != "ok").then(|| {
        format!(
            "{unreadable} 个进程的 /proc/<pid>/maps 不可读（权限不足或已退出）：\
             运行中加载的共享库视图不完整"
        )
    });
    MapsScan {
        loaded,
        status,
        detail,
    }
}

/// 解析 `/proc/<pid>/maps` 里的绝对路径。
///
/// 每行前 5 个字段是 `address perms offset dev inode`，之后才是 pathname
/// （pathname 里可能含空格，不能按空格切完）。
///
/// **已删除仍映射（` (deleted)`）的条目直接跳过**：文件不在磁盘上，如果只剥后缀，
/// 同路径重建新文件时会把旧进程误算到新文件头上。
fn parse_proc_maps_paths(text: &str) -> Vec<String> {
    let mut paths = BTreeSet::new();
    for line in text.lines() {
        let mut rest = line.trim_start();
        let mut fields = 0;
        while fields < 5 {
            let Some(index) = rest.find(char::is_whitespace) else {
                rest = "";
                break;
            };
            rest = rest[index..].trim_start();
            fields += 1;
        }
        if fields < 5 || rest.is_empty() {
            continue;
        }
        let path = rest.trim();
        if path.ends_with(" (deleted)") {
            continue;
        }
        if path.starts_with('/') && path.contains(".so") {
            paths.insert(path.to_string());
        }
    }
    paths.into_iter().collect()
}

/// 命中白名单则返回类别。
fn classify(soname: &str) -> Option<&'static str> {
    let stem = library_stem(soname)?;
    WHITELIST.iter().find_map(|(category, stems)| {
        stems
            .iter()
            .any(|pattern| stem_matches(&stem, pattern))
            .then_some(*category)
    })
}

/// `libssl.so.3` → `libssl`；`libpcre2-8.so.0` → `libpcre2-8`。
fn library_stem(soname: &str) -> Option<String> {
    let base = soname.rsplit('/').next().unwrap_or(soname).to_lowercase();
    let stem = base.split_once(".so")?.0;
    if stem.is_empty() {
        None
    } else {
        Some(stem.to_string())
    }
}

/// 库族边界匹配：只允许 `-` / `_` 作为族内分隔。
///
/// 不用“后跟数字”的宽规则：`libz` 会把图证明器 `libz3.so` 也吃进来。
/// 带数字后缀的真实名字写进白名单（`libpng16` / `libpcre2-8` / `libssh2` / `libssl3`）。
fn stem_matches(stem: &str, pattern: &str) -> bool {
    stem == pattern
        || stem
            .strip_prefix(pattern)
            .is_some_and(|rest| rest.starts_with(['-', '_']))
}

fn is_openssl(soname: &str) -> bool {
    matches!(
        library_stem(soname).as_deref(),
        Some("libssl" | "libcrypto")
    )
}

fn read_elf_arch(path: &Path) -> Option<&'static str> {
    use std::io::Read;

    let mut header = [0u8; 20];
    let mut file = std::fs::File::open(path).ok()?;
    let read = file.read(&mut header).ok()?;
    parse_elf_arch(&header[..read])
}

/// 从 ELF 头解析架构名（只认常见机器类型；不认识返回 `None`，不猜）。
fn parse_elf_arch(header: &[u8]) -> Option<&'static str> {
    if header.len() < 20 || &header[..4] != b"\x7fELF" {
        return None;
    }
    let class = header[4];
    let little_endian = header[5] == 1;
    let machine = if little_endian {
        u16::from_le_bytes([header[18], header[19]])
    } else {
        u16::from_be_bytes([header[18], header[19]])
    };
    Some(match (class, machine) {
        (2, 0x3e) => "x86_64",
        (1, 0x03) => "i386",
        (2, 0xb7) => "aarch64",
        (1, 0x28) => "arm",
        (1, 0x14) => "ppc",
        (2, 0x15) => "ppc64",
        (2, 0x16) => "s390x",
        (1, 0xf3) => "riscv32",
        (2, 0xf3) => "riscv64",
        (2, 0x102) => "loongarch64",
        _ => return None,
    })
}

fn read_embedded_openssl_version(path: &Path) -> Option<String> {
    use std::io::Read;

    let file = std::fs::File::open(path).ok()?;
    let mut bytes = Vec::new();
    file.take(MAX_BANNER_SCAN_BYTES)
        .read_to_end(&mut bytes)
        .ok()?;
    extract_openssl_version(&bytes)
}

/// 在二进制内容里找 `OpenSSL <version>` 横幅（如 `OpenSSL 3.0.13 30 Jan 2024`）。
///
/// 遇到第一个 `OpenSSL ` 不是版本串（如 `OpenSSL Project`）时继续往后找。
fn extract_openssl_version(bytes: &[u8]) -> Option<String> {
    const NEEDLE: &[u8] = b"OpenSSL ";
    let mut offset = 0usize;
    while let Some(relative) = bytes[offset..]
        .windows(NEEDLE.len())
        .position(|window| window == NEEDLE)
    {
        let start = offset + relative + NEEDLE.len();
        let rest = &bytes[start..];
        let token_len = rest
            .iter()
            .take_while(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
            .count();
        offset = start;
        if token_len == 0 {
            continue;
        }
        let Ok(token) = std::str::from_utf8(&rest[..token_len]) else {
            continue;
        };
        if token.starts_with(|c: char| c.is_ascii_digit()) && token.contains('.') {
            return Some(token.to_string());
        }
    }
    None
}

fn library_digest(entries: &[LibraryEntry]) -> String {
    let mut lines: Vec<String> = entries
        .iter()
        .map(|entry| {
            // 用 realpath 而不是 soname 作为身份：同一文件经 ldconfig / maps 命名不同，
            // 摘要不应该因此抖动。
            format!(
                "{}|{}|{}|{}",
                entry.real_path,
                entry.package_name.as_deref().unwrap_or_default(),
                entry.version.as_deref().unwrap_or_default(),
                !entry.loaded_by.is_empty()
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

    fn entry(
        soname: &str,
        path: &str,
        version: Option<&str>,
        source: &'static str,
    ) -> LibraryEntry {
        LibraryEntry {
            soname: soname.to_string(),
            path: path.to_string(),
            real_path: path.to_string(),
            category: classify(soname).unwrap_or("crypto"),
            arch: Some("x86_64"),
            size_bytes: Some(1024),
            package_name: version.map(|_| "libssl3".to_string()),
            version: version.map(str::to_string),
            version_source: source,
            loaded_by: BTreeSet::new(),
        }
    }

    fn render_for_test(scan: LibraryScan) -> ProbeOutput {
        render(
            scan,
            "package",
            DiscoverySourceKind::LocalRuntime,
            "2026-12-22T00:00:00Z".to_string(),
            "host-1",
        )
    }

    #[test]
    fn whitelist_matches_families_but_not_neighbours() {
        assert_eq!(classify("libssl.so.3"), Some("crypto"));
        assert_eq!(classify("libcrypto.so.3"), Some("crypto"));
        assert_eq!(classify("libzstd.so.1"), Some("compression"));
        assert_eq!(classify("libz.so.1"), Some("compression"));
        assert_eq!(classify("libcurl.so.4"), Some("network"));
        assert_eq!(classify("libpcre2-8.so.0"), Some("regex"));
        assert_eq!(classify("libpython3.12.so.1.0"), None);
        assert_eq!(classify("libz3.so.4"), None);
        assert_eq!(classify("libpng16.so.16"), Some("image"));
        assert_eq!(classify("libssl3.so"), Some("crypto"));
        assert_eq!(classify("not-a-library"), None);
    }

    #[test]
    fn whitelist_has_no_shadowed_or_misspelled_families() {
        for (category, stems) in WHITELIST {
            for stem in *stems {
                let soname = format!("{stem}.so.1");
                assert_eq!(
                    classify(&soname),
                    Some(*category),
                    "{soname} 必须命中 {category}（检查是否被前面的规则吃掉或拼错）"
                );
            }
        }
    }

    #[test]
    fn stem_parsing_and_boundary_rules() {
        assert_eq!(library_stem("libssl.so.3").as_deref(), Some("libssl"));
        assert_eq!(
            library_stem("/usr/lib/LIBSSL.SO.3").as_deref(),
            Some("libssl")
        );
        assert_eq!(library_stem("libfoo.so").as_deref(), Some("libfoo"));
        assert_eq!(library_stem("libfoo"), None);
        assert_eq!(library_stem(".so.1"), None);

        assert!(stem_matches("libssl", "libssl"));
        assert!(!stem_matches("libssl3", "libssl"));
        assert!(stem_matches("libfoo-bar", "libfoo"));
        assert!(stem_matches("libfoo_impl", "libfoo"));
        assert!(stem_matches("libpcre2-8", "libpcre2-8"));
        assert!(!stem_matches("libfoobar", "libfoo"));
        assert!(!stem_matches("libzstd", "libz"));
        assert!(!stem_matches("libz3", "libz"));
        assert!(!stem_matches("libcurl", "libc"));

        assert!(is_openssl("libssl.so.3"));
        assert!(is_openssl("libcrypto.so.1.1"));
        assert!(!is_openssl("libssl3.so"));
        assert!(!is_openssl("libssh2.so.1"));
    }

    #[test]
    fn upsert_entry_merges_same_real_path_and_loaded_processes() {
        let mut entries = Vec::new();
        let mut by_real_path = BTreeMap::new();
        let mut first = entry("libssl.so.3", "/lib/libssl.so.3", Some("3.0.13"), "package");
        first.real_path = "/usr/lib/x86_64-linux-gnu/libssl.so.3.0.13".to_string();
        upsert_entry(&mut entries, &mut by_real_path, first);

        let mut second = entry("libssl.so.3.0.13", "/opt/app/libssl.so.3", None, "unknown");
        second.real_path = "/usr/lib/x86_64-linux-gnu/libssl.so.3.0.13".to_string();
        second.loaded_by.insert("nginx".to_string());
        upsert_entry(&mut entries, &mut by_real_path, second);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].soname, "libssl.so.3");
        assert!(entries[0].loaded_by.contains("nginx"));

        let mut third = entry("libz.so.1", "/lib/libz.so.1", Some("1.3"), "package");
        third.loaded_by.insert("python3".to_string());
        upsert_entry(&mut entries, &mut by_real_path, third);
        assert_eq!(entries.len(), 2);
        assert!(!entries[0].loaded_by.contains("python3"));
    }

    #[test]
    fn upsert_prefers_versioned_soname_over_dev_symlink_name() {
        let mut entries = Vec::new();
        let mut by_real_path = BTreeMap::new();
        let mut dev = entry("libssl.so", "/lib/libssl.so", None, "unknown");
        dev.real_path = "/usr/lib/libssl.so.3".to_string();
        upsert_entry(&mut entries, &mut by_real_path, dev);

        let mut soname = entry("libssl.so.3", "/lib/libssl.so.3", None, "unknown");
        soname.real_path = "/usr/lib/libssl.so.3".to_string();
        upsert_entry(&mut entries, &mut by_real_path, soname);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].soname, "libssl.so.3");
        assert_eq!(entries[0].path, "/lib/libssl.so.3");

        // 同等版本化时保留更短的 SONAME：`libssl.so.3` 优于 `libssl.so.3.0.13`。
        let mut full = entry("libssl.so.3.0.13", "/lib/libssl.so.3.0.13", None, "unknown");
        full.real_path = "/usr/lib/libssl.so.3".to_string();
        upsert_entry(&mut entries, &mut by_real_path, full);
        assert_eq!(entries[0].soname, "libssl.so.3");
    }

    #[test]
    fn glibc_family_is_not_in_this_round() {
        assert_eq!(classify("libc.so.6"), None);
        assert_eq!(classify("libpthread.so.0"), None);
    }

    #[test]
    fn ldconfig_parser_reads_soname_path_and_skips_garbage() {
        let text = "\tlibssl.so.3 (libc6,x86-64) => /lib/x86_64-linux-gnu/libssl.so.3\n\
                    \tlibz.so.1 (libc6,x86-64) => /lib/x86_64-linux-gnu/libz.so.1   \n\
                    \tlibssl.so.3 (libc6,x86-64) => /lib/x86_64-linux-gnu/libssl.so.3\n\
                    \tbroken (libc6) => relative/lib.so\n\
                    1234 libs found in cache `/etc/ld.so.cache`\n\
                    garbage without arrow\n";
        let parsed = parse_ldconfig(text);
        assert_eq!(parsed.len(), 2, "重复行 / 相对路径 / 垃圾行都要过滤");
        assert_eq!(parsed[0].soname, "libssl.so.3");
        assert_eq!(parsed[0].path, "/lib/x86_64-linux-gnu/libssl.so.3");
        assert_eq!(parsed[1].soname, "libz.so.1");
        assert_eq!(parsed[1].path, "/lib/x86_64-linux-gnu/libz.so.1");
    }

    #[test]
    fn proc_maps_parser_reads_paths_and_handles_deleted_suffix() {
        let text = "7f00-7f01 r-xp 00000000 08:01 1234 /usr/lib/x86_64-linux-gnu/libssl.so.3.0.13\n\
                    7f01-7f02 r--p 00000000 08:01 5678 /opt/app/lib/libcrypto.so.3\n\
                    7f02-7f03 rw-p 00000000 00:00 0 \n\
                    7f03-7f04 r-xp 00000000 08:01 9999 /usr/lib/libz.so.1 (deleted)\n\
                    7f04-7f05 r-xp 00000000 08:01 1111 /usr/lib/libfoo.so.1\n\
                    7f05-7f06 r-xp 00000000 08:01 2222 /opt/my app/lib/libssl.so.3\n\
                    7f06-7f07 r-xp 00000000 08:01 3333 [vdso]\n\
                    7f07-7f08 r-xp 00000000 08:01 4444 /usr/lib/libbar.so.1 (deleted)\n";
        assert_eq!(
            parse_proc_maps_paths(text),
            vec![
                "/opt/app/lib/libcrypto.so.3".to_string(),
                "/opt/my app/lib/libssl.so.3".to_string(),
                "/usr/lib/libfoo.so.1".to_string(),
                "/usr/lib/x86_64-linux-gnu/libssl.so.3.0.13".to_string(),
            ],
            "已删除仍映射的条目不能当作有效路径"
        );
    }

    #[test]
    fn elf_arch_covers_common_machines() {
        let mut header = [0u8; 20];
        header[..4].copy_from_slice(b"\x7fELF");
        header[4] = 2;
        header[5] = 1;
        header[18..20].copy_from_slice(&0x3eu16.to_le_bytes());
        assert_eq!(parse_elf_arch(&header), Some("x86_64"));
        header[18..20].copy_from_slice(&0xb7u16.to_le_bytes());
        assert_eq!(parse_elf_arch(&header), Some("aarch64"));
        header[4] = 1;
        header[18..20].copy_from_slice(&0x03u16.to_le_bytes());
        assert_eq!(parse_elf_arch(&header), Some("i386"));
        header[4] = 2;
        header[18..20].copy_from_slice(&0xf3u16.to_le_bytes());
        assert_eq!(parse_elf_arch(&header), Some("riscv64"));
        header[18..20].copy_from_slice(&0x102u16.to_le_bytes());
        assert_eq!(parse_elf_arch(&header), Some("loongarch64"));
        // 大端 ELF（s390x）
        header[5] = 2;
        header[18..20].copy_from_slice(&0x16u16.to_be_bytes());
        assert_eq!(parse_elf_arch(&header), Some("s390x"));
        assert_eq!(parse_elf_arch(b"not an elf"), None);
        assert_eq!(parse_elf_arch(b"\x7fELF"), None);
    }

    #[test]
    fn openssl_banner_scan_skips_non_version_mentions() {
        let bytes = b"OpenSSL Project OpenSSL 3.0.13 30 Jan 2024\0";
        assert_eq!(extract_openssl_version(bytes).as_deref(), Some("3.0.13"));
        assert_eq!(
            extract_openssl_version(b"... OpenSSL 1.1.1w 11 Sep 2023\0").as_deref(),
            Some("1.1.1w")
        );
        assert_eq!(
            extract_openssl_version(b"OpenSSL 3.0.13-dev\0").as_deref(),
            Some("3.0.13-dev")
        );
        assert_eq!(extract_openssl_version(b"no banner here"), None);
        assert_eq!(extract_openssl_version(b"OpenSSL Project\0"), None);
        assert_eq!(extract_openssl_version(b"OpenSSL 3 \0"), None);
        assert_eq!(extract_openssl_version(b"OpenSSL"), None);
        assert_eq!(extract_openssl_version(b""), None);
    }

    #[test]
    fn digest_is_stable_and_order_independent() {
        let forward = vec![
            entry("libssl.so.3", "/lib/libssl.so.3", Some("3.0.13"), "package"),
            entry("libz.so.1", "/lib/libz.so.1", Some("1.3"), "package"),
        ];
        let reversed = vec![forward[1].clone(), forward[0].clone()];
        assert_eq!(library_digest(&forward), library_digest(&reversed));
        // 同一文件不同 soname 命名（ldconfig vs /proc/maps）不能改变摘要。
        let mut alias = forward.clone();
        alias[0].soname = "libssl.so.3.0.13".to_string();
        assert_eq!(library_digest(&forward), library_digest(&alias));
        let bumped = vec![
            entry("libssl.so.3", "/lib/libssl.so.3", Some("3.0.14"), "package"),
            forward[1].clone(),
        ];
        assert_ne!(library_digest(&forward), library_digest(&bumped));
        let mut loaded = forward.clone();
        loaded[0].loaded_by.insert("nginx".to_string());
        assert_ne!(library_digest(&forward), library_digest(&loaded));
        // digest 只区分「是否被加载」，不因进程名变化而抖动。
        let mut renamed = forward.clone();
        renamed[0].loaded_by.insert("redis-server".to_string());
        assert_eq!(library_digest(&loaded), library_digest(&renamed));
    }

    #[test]
    fn render_emits_entries_and_summary_with_truncation_flag() {
        let entries: Vec<LibraryEntry> = (0..MAX_LIBRARY_RESOURCES + 1)
            .map(|index| {
                entry(
                    &format!("libssl{index}.so.3"),
                    &format!("/lib/libssl{index}.so.3"),
                    Some("3.0.13"),
                    "package",
                )
            })
            .collect();
        let output = render_for_test(LibraryScan {
            entries,
            ldconfig_status: "ok",
            proc_maps_status: "ok",
            package_index_status: "ok",
            unobserved: Vec::new(),
        });
        let summary = output
            .resources
            .iter()
            .find(|resource| {
                resource.attributes.get("library.kind").map(String::as_str) == Some("summary")
            })
            .expect("summary resource");
        assert_eq!(
            summary.attributes["library.count"],
            (MAX_LIBRARY_RESOURCES + 1).to_string()
        );
        assert_eq!(summary.attributes["library.truncated"], "true");
        assert_eq!(
            output
                .resources
                .iter()
                .filter(|resource| resource.attributes.get("library.kind").is_none())
                .count(),
            MAX_LIBRARY_RESOURCES
        );
        let first = output
            .resources
            .iter()
            .find(|resource| resource.attributes.get("library.kind").is_none())
            .expect("detail resource");
        assert_eq!(first.kind, "library");
        assert_eq!(first.attributes["library.version_source"], "package");
        assert_eq!(first.attributes["library.package_name"], "libssl3");
        assert!(summary.attributes["library.digest"].starts_with("sha256:"));
    }

    #[test]
    fn render_with_zero_matches_emits_a_zero_summary() {
        let output = render_for_test(LibraryScan {
            entries: Vec::new(),
            ldconfig_status: "ok",
            proc_maps_status: "ok",
            package_index_status: "ok",
            unobserved: Vec::new(),
        });
        let summary = output
            .resources
            .iter()
            .find(|resource| resource.attributes.get("library.summary_kind").is_some())
            .expect("zero summary");
        assert_eq!(summary.attributes["library.count"], "0");
        assert_eq!(summary.attributes["library.truncated"], "false");
        assert!(summary.attributes["library.digest"].starts_with("sha256:"));
    }

    #[test]
    fn render_at_exactly_the_cap_is_not_truncated() {
        let entries: Vec<LibraryEntry> = (0..MAX_LIBRARY_RESOURCES)
            .map(|index| {
                entry(
                    &format!("libssl{index}.so.3"),
                    &format!("/lib/libssl{index}.so.3"),
                    Some("3.0.13"),
                    "package",
                )
            })
            .collect();
        let output = render_for_test(LibraryScan {
            entries,
            ldconfig_status: "ok",
            proc_maps_status: "ok",
            package_index_status: "ok",
            unobserved: Vec::new(),
        });
        let summary = output
            .resources
            .iter()
            .find(|resource| resource.attributes.get("library.summary_kind").is_some())
            .expect("summary");
        assert_eq!(
            summary.attributes["library.count"],
            MAX_LIBRARY_RESOURCES.to_string()
        );
        assert_eq!(summary.attributes["library.truncated"], "false");
        assert_eq!(output.resources.len(), MAX_LIBRARY_RESOURCES + 1);
    }

    #[test]
    fn render_reports_loaded_processes() {
        let mut loaded = entry("libssl.so.3", "/lib/libssl.so.3", Some("3.0.13"), "package");
        loaded.loaded_by.insert("nginx".to_string());
        loaded.loaded_by.insert("python3".to_string());
        let output = render_for_test(LibraryScan {
            entries: vec![loaded],
            ldconfig_status: "ok",
            proc_maps_status: "ok",
            package_index_status: "ok",
            unobserved: Vec::new(),
        });
        let detail = output
            .resources
            .iter()
            .find(|resource| resource.attributes.get("library.kind").is_none())
            .expect("detail resource");
        assert_eq!(detail.attributes["library.loaded"], "true");
        assert_eq!(detail.attributes["library.loaded_process_count"], "2");
        assert_eq!(detail.attributes["library.loaded_by"], "nginx,python3");
    }

    #[test]
    fn render_caps_loaded_by_names_but_keeps_the_full_count() {
        let mut loaded = entry("libssl.so.3", "/lib/libssl.so.3", Some("3.0.13"), "package");
        for index in 0..10 {
            loaded.loaded_by.insert(format!("proc{index}"));
        }
        let output = render_for_test(LibraryScan {
            entries: vec![loaded],
            ldconfig_status: "ok",
            proc_maps_status: "ok",
            package_index_status: "ok",
            unobserved: Vec::new(),
        });
        let detail = output
            .resources
            .iter()
            .find(|resource| resource.attributes.get("library.kind").is_none())
            .expect("detail resource");
        assert_eq!(detail.attributes["library.loaded_process_count"], "10");
        assert_eq!(
            detail.attributes["library.loaded_by"],
            "proc0,proc1,proc2,proc3,proc4,proc5,proc6,proc7"
        );
    }

    #[test]
    fn render_keeps_ids_and_order_stable_across_input_order() {
        let first = entry("libssl.so.3", "/lib/libssl.so.3", Some("3.0.13"), "package");
        let second = entry("libz.so.1", "/lib/libz.so.1", Some("1.3"), "package");
        let render_ids = |entries: Vec<LibraryEntry>| -> Vec<String> {
            let output = render_for_test(LibraryScan {
                entries,
                ldconfig_status: "ok",
                proc_maps_status: "ok",
                package_index_status: "ok",
                unobserved: Vec::new(),
            });
            output
                .resources
                .iter()
                .map(|resource| resource.resource_id.clone())
                .collect()
        };
        let forward = render_ids(vec![first.clone(), second.clone()]);
        let reversed = render_ids(vec![second, first]);
        assert_eq!(forward, reversed);
        // 同一 soname 不同路径必须拿到不同 id（否则会互相覆盖）。
        let mut other_copy = entry(
            "libssl.so.3",
            "/opt/app/libssl.so.3",
            Some("3.0.13"),
            "package",
        );
        other_copy.real_path = "/opt/app/libssl.so.3.0.13".to_string();
        let output = render_for_test(LibraryScan {
            entries: vec![
                entry("libssl.so.3", "/lib/libssl.so.3", Some("3.0.13"), "package"),
                other_copy,
            ],
            ldconfig_status: "ok",
            proc_maps_status: "ok",
            package_index_status: "ok",
            unobserved: Vec::new(),
        });
        let ids: BTreeSet<&str> = output
            .resources
            .iter()
            .filter(|resource| resource.attributes.get("library.kind").is_none())
            .map(|resource| resource.resource_id.as_str())
            .collect();
        assert_eq!(ids.len(), 2);

        // 同一 realpath 的不同 soname 命名必须得到同一个 id（不因来源命名抖动）。
        let single_id = |soname: &str| {
            let entry = entry(soname, "/lib/libssl.so.3", Some("3.0.13"), "package");
            render_for_test(LibraryScan {
                entries: vec![entry],
                ldconfig_status: "ok",
                proc_maps_status: "ok",
                package_index_status: "ok",
                unobserved: Vec::new(),
            })
            .resources
            .into_iter()
            .find(|resource| resource.attributes.get("library.kind").is_none())
            .expect("detail")
            .resource_id
        };
        assert_eq!(single_id("libssl.so.3"), single_id("libssl.so.3.0.13"));
    }

    #[test]
    fn render_outputs_targets_for_every_resource() {
        let output = render_for_test(LibraryScan {
            entries: vec![entry("libz.so.1", "/lib/libz.so.1", Some("1.3"), "package")],
            ldconfig_status: "ok",
            proc_maps_status: "ok",
            package_index_status: "ok",
            unobserved: Vec::new(),
        });
        assert_eq!(output.resources.len(), 2);
        assert_eq!(output.targets.len(), output.resources.len());
        let resource_ids: BTreeSet<&str> = output
            .resources
            .iter()
            .map(|resource| resource.resource_id.as_str())
            .collect();
        for target in &output.targets {
            assert_eq!(target.kind, "library");
            assert!(resource_ids.contains(target.resource_ref.as_str()));
            assert!(target.target_id.ends_with(":library"));
        }
    }

    #[test]
    fn loaded_is_false_only_when_proc_maps_view_is_complete() {
        let entry = entry("libz.so.1", "/lib/libz.so.1", Some("1.3"), "package");
        for (status, expected) in [
            ("ok", "false"),
            ("partial", "unknown"),
            ("unavailable", "unknown"),
        ] {
            let output = render_for_test(LibraryScan {
                entries: vec![entry.clone()],
                ldconfig_status: "ok",
                proc_maps_status: status,
                package_index_status: "ok",
                unobserved: Vec::new(),
            });
            let detail = output
                .resources
                .iter()
                .find(|resource| resource.attributes.get("library.kind").is_none())
                .expect("detail resource");
            assert_eq!(detail.attributes["library.loaded"], expected, "{status}");
        }
    }

    #[test]
    fn render_keeps_loaded_entries_when_ldconfig_is_unavailable() {
        let mut loaded = entry(
            "libssl.so.3.0.13",
            "/opt/app/lib/libssl.so.3.0.13",
            None,
            "unknown",
        );
        loaded.loaded_by.insert("nginx".to_string());
        let output = render_for_test(LibraryScan {
            entries: vec![loaded],
            ldconfig_status: "missing_tool",
            proc_maps_status: "partial",
            package_index_status: "missing_tool",
            unobserved: vec![
                UnobservedSource {
                    subject: "library".to_string(),
                    location: "ldconfig -p".to_string(),
                    detail: "ldconfig 不可用".to_string(),
                },
                UnobservedSource {
                    subject: "library.proc_maps".to_string(),
                    location: "/proc/*/maps".to_string(),
                    detail: "1 个进程不可读".to_string(),
                },
            ],
        });
        let detail = output
            .resources
            .iter()
            .find(|resource| resource.attributes.get("library.kind").is_none())
            .expect("loaded entry still reported");
        assert_eq!(detail.attributes["library.loaded"], "true");
        let summary = output
            .resources
            .iter()
            .find(|resource| {
                resource.attributes.get("library.kind").map(String::as_str) == Some("summary")
            })
            .expect("summary");
        assert_eq!(
            summary.attributes["library.ldconfig_status"],
            "missing_tool"
        );
        assert_eq!(summary.attributes["library.proc_maps_status"], "partial");
        assert_eq!(output.unobserved.len(), 2);
    }

    #[test]
    fn render_reports_unobserved_instead_of_an_empty_summary() {
        let output = render_for_test(LibraryScan {
            entries: Vec::new(),
            ldconfig_status: "missing_tool",
            proc_maps_status: "unavailable",
            package_index_status: "not_run",
            unobserved: vec![UnobservedSource {
                subject: "library".to_string(),
                location: "ldconfig -p".to_string(),
                detail: "ldconfig 不可用".to_string(),
            }],
        });
        assert!(output.resources.is_empty());
        assert!(output.targets.is_empty());
        assert_eq!(output.unobserved.len(), 1);
        assert_eq!(output.unobserved[0].subject, "library");
    }

    #[test]
    fn package_index_missing_tool_keeps_entries_and_marks_source_unknown() {
        let output = render_for_test(LibraryScan {
            entries: vec![entry("libz.so.1", "/lib/libz.so.1", None, "unknown")],
            ldconfig_status: "ok",
            proc_maps_status: "partial",
            package_index_status: "missing_tool",
            unobserved: vec![UnobservedSource {
                subject: "library.package_index".to_string(),
                location: "dpkg-query / rpm".to_string(),
                detail: "包管理器不可用".to_string(),
            }],
        });
        let detail = output
            .resources
            .iter()
            .find(|resource| resource.attributes.get("library.kind").is_none())
            .expect("detail resource");
        assert_eq!(detail.attributes["library.version_source"], "unknown");
        assert_eq!(detail.attributes["library.loaded"], "unknown");
        assert!(!detail.attributes.contains_key("library.version"));
        let summary = output
            .resources
            .iter()
            .find(|resource| {
                resource.attributes.get("library.kind").map(String::as_str) == Some("summary")
            })
            .expect("summary");
        assert_eq!(
            summary.attributes["library.package_index_status"],
            "missing_tool"
        );
        assert_eq!(summary.attributes["library.proc_maps_status"], "partial");
        assert_eq!(output.unobserved.len(), 1);
    }
}

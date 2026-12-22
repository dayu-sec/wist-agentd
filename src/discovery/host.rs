//! Host discovery probe skeleton.

// `fs` 只被 unix 的 machine-id / product_uuid 读取用到；Windows 走注册表与 SMBIOS。
#[cfg(unix)]
use std::fs;

use std::collections::BTreeMap;

use wist_contracts::discovery::{DiscoveredResource, DiscoveredTarget, DiscoveryOrigin};
use wist_shared::time::now_rfc3339;

use super::cloud_meta;
#[cfg(windows)]
#[path = "host_windows.rs"]
mod windows;
use super::{DiscoveryError, DiscoveryProbe, DiscoverySourceKind, ProbeOutput};

#[derive(::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Discovery", module = "Discovery.Probe")]
pub struct HostDiscoveryProbe;

impl DiscoveryProbe for HostDiscoveryProbe {
    fn name(&self) -> &'static str {
        "host"
    }

    fn source(&self) -> DiscoverySourceKind {
        DiscoverySourceKind::LocalRuntime
    }

    fn refresh_interval(&self) -> std::time::Duration {
        // 这是**内建默认值**：与策展数据 `wist-knowledge/aspect-policies.toml` 里的
        // `default_interval_seconds` 同值，只在拿不到平台下发的策略表（断网 / 网关未配表）时生效。
        // 拿得到表就由表盖过（见 `DiscoveryRuntime` 的到期判定）；改策展值不必改这里。

        std::time::Duration::from_secs(900)
    }

    fn refresh(&self, _now: std::time::SystemTime) -> Result<ProbeOutput, DiscoveryError> {
        let discovered_at = now_rfc3339();
        let host_id = default_host_id();
        let host_name = default_host_name();
        let source = self.source().as_str().to_string();
        let origin_id = format!("{}:{}:{}", source, self.name(), discovered_at);

        let mut attributes = BTreeMap::from([
            ("host.id".to_string(), host_id.clone()),
            ("host.name".to_string(), host_name.clone()),
        ]);
        attributes.extend(platform_attributes());
        // 硬件身份：与 `host.id`（machine-id）互补。machine-id 在系统安装时生成，
        // 镜像克隆会原样复制；`product_uuid` 由固件 / 虚拟化平台烧写，克隆出来的每台机
        // 各有各的值。中心侧按 `cloud_instance_id` → `host.hardware_uuid` → `machine_id`
        // 归并主机，靠它把共用 machine-id 的克隆机拆开。
        //
        // 只走**发现快照**这条路（属性 map，加键不动契约），**不**写进 `HostProfile`
        // （注册 / 状态心跳）：那是 gateway 侧 `deny_unknown_fields` 的报文，加字段要跨仓改
        // `wist-api` 契约并遵守「网关先发」的升级顺序，而 atlas 归并用不到它。
        //
        // 拿不到就**不写**这个键（缺键比空串好）。
        // 硬件身份与机型。Windows 一次 SMBIOS 读取同时给三样东西，不重复读。
        #[cfg(windows)]
        {
            if let Some(facts) = windows::system_facts() {
                if let Some(uuid) = sanitize_hardware_uuid(facts.uuid.as_deref()) {
                    attributes.insert("host.hardware_uuid".to_string(), uuid);
                }
                if let Some(serial) = facts.serial {
                    attributes.insert("host.serial".to_string(), serial);
                }
                if let Some(vendor) = facts.vendor {
                    attributes.insert("host.vendor".to_string(), vendor);
                }
                if let Some(product) = facts.product {
                    attributes.insert("host.model".to_string(), product);
                }
            }
            // 审计策略体检：未提权时三项都是 `unknown`，**不会**变成"没开"。
            // 结果进程内缓存（成功 1h / 失败 5min），不会每个 tick 都跑 auditpol。
            for (key, value) in crate::telemetry::audit_policy_windows::host_attributes(
                crate::telemetry::audit_policy_windows::cached(),
            ) {
                attributes.insert(key.to_string(), value.to_string());
            }
            // 安全软件健康：检测到才产出（缺席 = 未知，不是「没有 AV」）。
            for (key, value) in super::av_windows::collect_attributes() {
                attributes.insert(key, value);
            }
            // 安全合规事实：Secure Boot / TPM / Defender / Update / Firewall。
            for (key, value) in super::compliance_windows::collect_attributes() {
                attributes.insert(key, value);
            }
            // Sysmon 安全基线：Windows 网络流依赖它（Event ID 3），没装就是"基线未满足"，
            // 不是"这台机器很干净"。检测失败写 host.sysmon.unobserved，不写 installed=false。
            for (key, value) in super::sysmon_windows::collect_attributes() {
                attributes.insert(key, value);
            }
            // 合规事实：加密状态与加入状态。加密读不到时写**原因**（permission/unsupported/
            // unavailable），绝不写"没加密"——那会让合规报告凭空变红。
            if let Ok(join) = super::posture_windows::join_state() {
                attributes.insert("host.join.kind".to_string(), join.kind.token().to_string());
                if let Some(domain) = join.domain {
                    attributes.insert("host.join.domain".to_string(), domain);
                }
                if let Some(tenant) = join.tenant {
                    attributes.insert("host.join.tenant".to_string(), tenant);
                }
            } else {
                attributes.insert(
                    "host.join.unobserved".to_string(),
                    "unavailable".to_string(),
                );
            }
            match super::posture_windows::encryption_volumes() {
                Ok(volumes) => {
                    let protected = volumes
                        .iter()
                        .filter(|volume| volume.protection == "on")
                        .count();
                    let total = volumes.len();
                    let status = if total == 0 {
                        "unknown"
                    } else if protected == total {
                        "all_protected"
                    } else if protected == 0 {
                        "none_protected"
                    } else {
                        "partial"
                    };
                    attributes.insert("host.encryption.status".to_string(), status.to_string());
                    attributes.insert("host.encryption.volumes".to_string(), total.to_string());
                    for volume in volumes {
                        let mount = volume.mount.trim_end_matches(':');
                        if mount.is_empty() {
                            continue;
                        }
                        attributes.insert(
                            format!("host.encryption.volume.{}", mount.to_lowercase()),
                            volume.protection.to_string(),
                        );
                        attributes.insert(
                            format!("host.encryption.volume.{}.status", mount.to_lowercase()),
                            volume.status.to_string(),
                        );
                    }
                }
                Err(err) => {
                    attributes.insert(
                        "host.encryption.unobserved".to_string(),
                        err.token().to_string(),
                    );
                }
            }
        }
        #[cfg(not(windows))]
        if let Some(hardware_uuid) = hardware_uuid_from_known_locations() {
            attributes.insert("host.hardware_uuid".to_string(), hardware_uuid);
        }
        // 云实例身份：两个来源（agentd / 云 API）的唯一确定性关联键。
        // 不在云上时 `probe()` 返回 None，这里就**什么都不写**（缺键比空串好）。
        // 注意这是**同步阻塞**调用（跑在本 tick 线程上）：总预算 ≤ `PROBE_BUDGET`（400ms），
        // 不要把它加到更频繁的探针里。详见 `cloud_meta` 模块头。
        if let Some(cloud) = cloud_meta::probe() {
            attributes.insert("cloud.provider".to_string(), cloud.provider.to_string());
            attributes.insert("cloud.instance_id".to_string(), cloud.instance_id);
        }

        Ok(ProbeOutput {
            probe: self.name().to_string(),
            source: self.source(),
            refreshed_at: discovered_at.clone(),
            origin: DiscoveryOrigin {
                origin_id: origin_id.clone(),
                probe: self.name().to_string(),
                source: source.clone(),
                observed_at: discovered_at.clone(),
            },
            resources: vec![DiscoveredResource {
                resource_id: host_id.clone(),
                kind: "host".to_string(),
                origin_idx: 0,
                attributes,
                discovered_at: discovered_at.clone(),
                last_seen_at: discovered_at.clone(),
                health: "healthy".to_string(),
                source: self.name().to_string(),
            }],
            targets: vec![DiscoveredTarget {
                target_id: format!("{host_id}:host"),
                kind: "host".to_string(),
                origin_idx: 0,
                resource_ref: host_id,
                execution_hints: BTreeMap::from([("host.name".to_string(), host_name.clone())]),
                state: "active".to_string(),
            }],
            unobserved: Vec::new(),
        })
    }
}

/// 操作系统的身份属性。
///
/// 没有这几个键，中心侧的资产目录就只有「一台叫 xxx 的机器」—— 系统信息全空，
/// 按发行版筛、按版本查漏洞都做不了。
///
/// 四个键，每个都有消费方：
///
/// - `os.type`：机器可读（`macos` / `linux` / `windows`），编译期常量，用在过滤与分派上。
/// - `os.name`：**产品名**（`macOS` / `Ubuntu`），直接给资产卡片显示。
/// - `os.version`：系统版本号。注意 Linux 上这是**内核**版本（sysinfo 的语义）。
/// - `host.arch`：CPU 架构（`aarch64` / `x86_64`）。与事实摘要的 `arch` 同一取值
///   （`std::env::consts::ARCH`），两个载荷不能各说一套。
///
/// 为什么不用 `sysinfo::System::name()` 直接当 `os.name`：它在 macOS 上返回**内核名**
/// `Darwin`（实测），而资产卡片要的是 `macOS`；在 Linux 上它本身就是发行版名，
/// 所以只有 macOS 一个特例。原始内核名不另发 —— 没人消费的空属性只会让快照变大。
///
/// 取不到的值不写：缺一个键比写一个空串好，空串会被下游当成"已知为空"。
fn platform_attributes() -> BTreeMap<String, String> {
    let mut attributes = BTreeMap::new();

    attributes.insert("os.type".to_string(), std::env::consts::OS.to_string());
    if let Some(name) = os_product_name() {
        attributes.insert("os.name".to_string(), name);
    }
    if let Some(version) = non_blank(sysinfo::System::os_version()) {
        attributes.insert("os.version".to_string(), version);
    }
    // 编译期常量，恒有值：不用 `sysinfo::System::cpu_arch()` —— 那个在多架构进程
    // （如 Rosetta）下报的是**运行进程**的架构，而资产目录问的是这台机器是什么。
    attributes.insert("host.arch".to_string(), std::env::consts::ARCH.to_string());

    attributes
}

/// 硬件 / 固件层的机器 UUID：Linux 的 SMBIOS `product_uuid`、macOS 的 `IOPlatformUUID`。
///
/// 和 [`default_host_id`] 用的 `/etc/machine-id` 是**两回事**：
///
/// - `machine-id` 在系统安装时生成，**镜像克隆会原样复制** —— 现场三台机共用
///   同一个值，中心侧就把它们并成了一台（表现：装了 agentd 却显示「无 Agent」）。
/// - `product_uuid` 由固件 / 虚拟化平台分配，克隆出来的每台机不同。
///
/// 它**不参与** `host.id` 的生成：主机 ID 一旦随身份证据变化，历史主机行会整体换 ID，
/// 进程 / 软件 / 容器全断关联。这里只作为附加属性上报，由中心侧当归并证据用。
///
/// 取不到的值不写：缺键比空串好，空串会被下游当成「已知为空」。
#[cfg(not(windows))]
fn hardware_uuid_from_known_locations() -> Option<String> {
    if let Some(uuid) = sanitize_hardware_uuid(
        fs::read_to_string("/sys/class/dmi/id/product_uuid")
            .ok()
            .as_deref(),
    ) {
        return Some(uuid);
    }
    // macOS 没有 sysfs，走系统自带的只读查询 `ioreg`（一次调用 ~30ms）。
    ioreg_platform_uuid()
}

/// OEM / 云镜像的**出厂默认** UUID：这些值每台机器都一样，当成身份就等于再造一个
/// machine-id 撞车问题，所以命中就不上报。
const HARDWARE_UUID_PLACEHOLDERS: [&str; 2] = [
    "03000200-0400-0500-0006-000700080009",
    "00020003-0004-0005-0006-000700080009",
];

/// 归一化 + 校验一个硬件 UUID：统一小写、统一成 `8-4-4-4-12`，挡掉占位符与非 UUID 文本。
///
/// 为什么要统一：macOS 的 `IOPlatformUUID` 是大写、Linux 的 `product_uuid` 通常是小写，
/// 有的固件干脆不带连字符；中心侧按字符串比较，写法不一致会被判成「同一台机有两个身份」，
/// 结果就是一台机拆成两行。
fn sanitize_hardware_uuid(raw: Option<&str>) -> Option<String> {
    let raw = raw?.trim().to_ascii_lowercase();
    let hex: String = raw.chars().filter(|c| *c != '-').collect();
    // 只接受十六进制 UUID：SMBIOS 没烧写时会出现 `Not Settable` /
    // `To Be Filled By O.E.M.` 这类文本，那不是身份。
    if hex.len() < 16 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    // 全 0 / 全 F 是「没有分配」的两种写法。
    if hex.chars().all(|c| c == '0') || hex.chars().all(|c| c == 'f') {
        return None;
    }
    // 标准 UUID（32 个十六进制位）统一成带连字符的写法；短值不知道如何分组，保持原样。
    let value = if hex.len() == 32 {
        format!(
            "{}-{}-{}-{}-{}",
            &hex[0..8],
            &hex[8..12],
            &hex[12..16],
            &hex[16..20],
            &hex[20..32]
        )
    } else {
        raw
    };
    if HARDWARE_UUID_PLACEHOLDERS.contains(&value.as_str()) {
        return None;
    }
    Some(value)
}

#[cfg(target_os = "macos")]
fn ioreg_platform_uuid() -> Option<String> {
    let output = std::process::Command::new("ioreg")
        .args(["-rd1", "-c", "IOPlatformExpertDevice"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    parse_platform_uuid(&String::from_utf8_lossy(&output.stdout))
}

#[cfg(not(target_os = "macos"))]
fn ioreg_platform_uuid() -> Option<String> {
    None
}

/// 从 `ioreg` 输出里取 `"IOPlatformUUID" = "...."` 的值。
fn parse_platform_uuid(ioreg_dump: &str) -> Option<String> {
    ioreg_dump.lines().find_map(|line| {
        let (key, value) = line.split_once('=')?;
        if !key.contains("IOPlatformUUID") {
            return None;
        }
        sanitize_hardware_uuid(Some(value.trim().trim_matches('"')))
    })
}

fn os_product_name() -> Option<String> {
    if cfg!(target_os = "macos") {
        return Some("macOS".to_string());
    }
    non_blank(sysinfo::System::name())
}

fn non_blank(value: Option<String>) -> Option<String> {
    value
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

/// 机器名的**唯一**来源优先级：`HOSTNAME` → `COMPUTERNAME` → `/etc/hostname` → 系统主机名
/// （`gethostname`）。返回 `None` = 四个来源都拿不到 —— 占位名由调用方按语境定
/// （`local-host` / `local-instance`）。
///
/// 三处都需要「这台机器叫什么」（发现探针、注册/状态上报的机器画像、实例名兜底），优先级只在这里
/// 定义一次。前两个来源不可靠：macOS 没有 `/etc/hostname`、守护进程环境里也常常没有 `HOSTNAME`，
/// 只靠它们会退化成占位名；系统主机名才是管理面想看的那个（macOS 上是 `MacBook-Pro-2.local`）。
pub(crate) fn host_name_from_sources<'a>(
    hostname_env: Option<&'a str>,
    computername_env: Option<&'a str>,
    hostname_file: Option<&'a str>,
    os_hostname: Option<&'a str>,
) -> Option<&'a str> {
    [hostname_env, computername_env, hostname_file, os_hostname]
        .into_iter()
        .flatten()
        .map(str::trim)
        .find(|value| !value.is_empty())
}

/// 从**本机**来源解析机器名（优先级见 [`host_name_from_sources`]）。
pub(crate) fn resolve_host_name() -> Option<String> {
    host_name_from_sources(
        std::env::var("HOSTNAME").ok().as_deref(),
        std::env::var("COMPUTERNAME").ok().as_deref(),
        hostname_from_file().as_deref(),
        os_hostname().as_deref(),
    )
    .map(str::to_string)
}

/// 当前机器名，四个来源都拿不到时回落占位名 `local-host`。
pub(crate) fn default_host_name() -> String {
    resolve_host_name().unwrap_or_else(|| "local-host".to_string())
}

/// 本机操作系统主机名（`gethostname`）。
///
/// `HOSTNAME` / `COMPUTERNAME` / `/etc/hostname` 是「好来源」，但都不可靠：macOS 没有
/// `/etc/hostname`，守护进程环境里也常常没有导出的 `HOSTNAME`。两者都拿不到时会退化成占位名
/// `local-host` —— 而系统主机名正是管理面想看的那个（macOS 上是 `MacBook-Pro-2.local`）。
/// 所以让它排在占位名之前。
pub(crate) fn os_hostname() -> Option<String> {
    sysinfo::System::host_name()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

pub(crate) fn default_host_id() -> String {
    machine_id_from_known_locations()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| format!("hostname:{}", default_host_name()))
}

#[cfg(unix)]
fn hostname_from_file() -> Option<String> {
    fs::read_to_string("/etc/hostname").ok()
}

#[cfg(not(unix))]
fn hostname_from_file() -> Option<String> {
    None
}

#[cfg(unix)]
fn machine_id_from_known_locations() -> Option<String> {
    ["/etc/machine-id", "/var/lib/dbus/machine-id"]
        .into_iter()
        .find_map(|path| fs::read_to_string(path).ok())
}

#[cfg(windows)]
fn machine_id_from_known_locations() -> Option<String> {
    // Windows has no /etc/machine-id; the registry MachineGuid is the equivalent
    // (generated at install, copied by image cloning, reset by sysprep).
    windows::machine_guid()
}

#[cfg(all(not(unix), not(windows)))]
fn machine_id_from_known_locations() -> Option<String> {
    None
}

#[cfg(test)]
mod tests {
    use super::{
        HostDiscoveryProbe, default_host_name, host_name_from_sources, parse_platform_uuid,
        platform_attributes, sanitize_hardware_uuid,
    };
    use crate::discovery::DiscoveryProbe;

    #[test]
    fn platform_attributes_always_carry_a_machine_readable_os_type() {
        // 编译期常量：拿不到任何系统信息时也得有它，否则下游无法分派。
        let attributes = platform_attributes();
        assert_eq!(
            attributes.get("os.type").map(String::as_str),
            Some(std::env::consts::OS)
        );
    }

    #[test]
    fn platform_attributes_never_contain_blank_values() {
        // 缺键比空串好：空串会被下游当成「已知为空」。
        for (key, value) in platform_attributes() {
            assert!(!value.trim().is_empty(), "{key} must not be blank");
        }
    }

    #[test]
    fn platform_attributes_use_the_expected_keys() {
        for key in platform_attributes().keys() {
            assert!(
                key.starts_with("os.") || key == "host.arch",
                "host 探针的平台上属性只用 os.* 与 host.arch，实际: {key}"
            );
        }
    }

    #[test]
    fn arch_is_the_compile_time_constant() {
        // 与事实摘要同源，避免两个载荷对同一台机器报不同架构。
        assert_eq!(
            platform_attributes().get("host.arch").map(String::as_str),
            Some(std::env::consts::ARCH)
        );
    }

    #[test]
    fn os_name_is_a_product_name_not_a_kernel_name() {
        // sysinfo 在 macOS 上返回 `Darwin`（内核名）。资产卡片要的是 `macOS`。
        let attributes = platform_attributes();
        let name = attributes.get("os.name").expect("os.name present");
        assert_ne!(name, "Darwin", "内核名不能直接当产品名");
        if cfg!(target_os = "macos") {
            assert_eq!(name, "macOS");
        }
    }

    #[test]
    fn platform_attributes_do_not_leak_unconsumed_keys() {
        // 只发有消费方的键：空属性只会让快照变大，还会让人以为已经采了。
        let allowed = ["os.type", "os.name", "os.version", "host.arch"];
        for key in platform_attributes().keys() {
            assert!(allowed.contains(&key.as_str()), "未预期的属性: {key}");
        }
    }

    #[test]
    fn host_name_prefers_hostname_env() {
        assert_eq!(
            host_name_from_sources(Some("host-a"), Some("pc-a"), Some("file-a"), Some("os-a")),
            Some("host-a")
        );
    }

    #[test]
    fn host_name_falls_back_to_hostname_file() {
        assert_eq!(
            host_name_from_sources(None, None, Some("file-a"), Some("os-a")),
            Some("file-a")
        );
    }

    #[test]
    fn host_name_falls_back_to_os_hostname_before_placeholder() {
        // env / file 都拿不到（macOS 的常态）时，得用系统主机名，而不是占位名。
        assert_eq!(
            host_name_from_sources(None, None, None, Some("MacBook-Pro-2.local")),
            Some("MacBook-Pro-2.local")
        );
    }

    #[test]
    fn host_name_is_none_when_all_sources_missing() {
        assert_eq!(host_name_from_sources(None, None, None, None), None);
    }

    #[test]
    fn host_name_skips_blank_sources() {
        // 空串 / 纯空白不算来源，继续往后找。
        assert_eq!(
            host_name_from_sources(Some("  "), None, Some(""), Some("os-a")),
            Some("os-a")
        );
    }

    #[test]
    fn default_host_name_is_never_empty() {
        assert!(!default_host_name().is_empty());
    }

    #[test]
    fn hardware_uuid_is_normalized_to_lowercase() {
        // macOS 报大写、Linux 报小写；归一化后才是同一个取值，
        // 否则中心侧按字符串比较会判成两台机。
        assert_eq!(
            sanitize_hardware_uuid(Some(" 99917EA5-16DC-48B4-8D18-BF3B4DBB3FD1\n")).as_deref(),
            Some("99917ea5-16dc-48b4-8d18-bf3b4dbb3fd1")
        );
    }

    #[test]
    fn a_bare_hex_hardware_uuid_gets_the_dashed_shape() {
        // 有些固件报不带连字符的 32 位十六进制；两种写法必须落到同一个值。
        assert_eq!(
            sanitize_hardware_uuid(Some("99917EA516DC48B48D18BF3B4DBB3FD1")).as_deref(),
            Some("99917ea5-16dc-48b4-8d18-bf3b4dbb3fd1")
        );
        // 裸写法也要能认成占位符。
        assert_eq!(
            sanitize_hardware_uuid(Some("03000200040005000006000700080009")),
            None
        );
    }

    #[test]
    fn placeholder_hardware_uuids_are_dropped() {
        // 这些都是「固件没烧写」时的默认值：每台机都一样，拿去当身份就会重演
        // machine-id 撞车。
        for raw in [
            "00000000-0000-0000-0000-000000000000",
            "FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF",
            "03000200-0400-0500-0006-000700080009",
            "00020003-0004-0005-0006-000700080009",
        ] {
            assert_eq!(sanitize_hardware_uuid(Some(raw)), None, "{raw}");
        }
    }

    #[test]
    fn non_uuid_text_is_not_a_hardware_uuid() {
        for raw in ["", "   ", "Not Settable", "To Be Filled By O.E.M.", "12345"] {
            assert_eq!(sanitize_hardware_uuid(Some(raw)), None, "{raw}");
        }
        assert_eq!(sanitize_hardware_uuid(None), None);
    }

    #[test]
    fn ioreg_output_yields_the_platform_uuid() {
        let dump = "\n+-o Root  <class IORegistryEntry, id 0x100000100, retain 15>\n  {\n    \"IOPlatformSerialNumber\" = \"C02XXXXXXX\"\n    \"IOPlatformUUID\" = \"99917EA5-16DC-48B4-8D18-BF3B4DBB3FD1\"\n  }\n";
        assert_eq!(
            parse_platform_uuid(dump).as_deref(),
            Some("99917ea5-16dc-48b4-8d18-bf3b4dbb3fd1")
        );
        assert_eq!(parse_platform_uuid("nothing here"), None);
    }

    #[test]
    fn missing_hardware_uuid_does_not_break_the_probe() {
        // 拿不到就**不写**这个键：缺键比空串好，探针也不能因此失败。
        let output = HostDiscoveryProbe
            .refresh(std::time::SystemTime::now())
            .expect("host probe must not depend on the hardware uuid");
        let host = output
            .resources
            .iter()
            .find(|resource| resource.kind == "host")
            .expect("host resource");
        if let Some(value) = host.attributes.get("host.hardware_uuid") {
            assert!(!value.trim().is_empty(), "空串会被下游当成「已知为空」");
            assert_eq!(value, &value.to_ascii_lowercase(), "上报值必须已归一化");
        }
    }
}

//! Host-side network inventory discovery probe.

use std::collections::BTreeMap;
#[cfg(target_os = "linux")]
use std::fs;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
#[cfg(unix)]
use std::{ffi::CStr, ptr};

use wist_contracts::discovery::{DiscoveredResource, DiscoveredTarget, DiscoveryOrigin};
use wist_shared::time::now_rfc3339;

use super::host::{default_host_id, default_host_name};
use super::{DiscoveryError, DiscoveryProbe, DiscoverySourceKind, ProbeOutput};

#[derive(::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Discovery", module = "Discovery.Probe")]
pub struct NetworkDiscoveryProbe;

impl DiscoveryProbe for NetworkDiscoveryProbe {
    fn name(&self) -> &'static str {
        "network"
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
        let observed_at = discovered_at.clone();
        let origin_id = format!("{}:{}:{}", source, self.name(), observed_at);
        let inventory = discover_network_inventory().map_err(|err| {
            super::probe_failed(
                self.name(),
                self.source(),
                format!("network discovery failed: {err}"),
            )
        })?;

        let mut resources = Vec::new();
        let mut targets = Vec::new();
        for iface in inventory {
            // 稳定键优先用 interface GUID：显示名会被本地化 / 被管理员改名。
            let iface_key = iface.guid.clone().unwrap_or_else(|| iface.name.clone());
            let iface_id = format!("{host_id}:if:{iface_key}");
            let mut iface_attrs = BTreeMap::from([
                ("host.id".to_string(), host_id.clone()),
                ("host.name".to_string(), host_name.clone()),
                ("net.if.name".to_string(), iface.name.clone()),
            ]);
            if let Some(guid) = &iface.guid {
                iface_attrs.insert("net.if.guid".to_string(), guid.clone());
            }
            if let Some(mac) = &iface.mac {
                iface_attrs.insert("net.if.mac".to_string(), mac.clone());
            }
            if let Some(state) = &iface.state {
                iface_attrs.insert("net.if.state".to_string(), state.clone());
            }
            if !iface.dns_servers.is_empty() {
                iface_attrs.insert(
                    "net.if.dns.servers".to_string(),
                    iface.dns_servers.join(","),
                );
            }
            if let Some(dhcp) = &iface.dhcp_server {
                iface_attrs.insert("net.if.dhcp.server".to_string(), dhcp.clone());
            }
            if let Some(interface_type) = &iface.interface_type {
                iface_attrs.insert("net.if.type".to_string(), interface_type.clone());
            }

            resources.push(DiscoveredResource {
                resource_id: iface_id.clone(),
                kind: "network_interface".to_string(),
                origin_idx: 0,
                attributes: iface_attrs,
                discovered_at: discovered_at.clone(),
                last_seen_at: discovered_at.clone(),
                health: "healthy".to_string(),
                source: self.name().to_string(),
            });
            targets.push(DiscoveredTarget {
                target_id: format!("{iface_id}:network_interface"),
                kind: "network_interface".to_string(),
                origin_idx: 0,
                resource_ref: iface_id.clone(),
                execution_hints: BTreeMap::from([
                    ("host.id".to_string(), host_id.clone()),
                    ("host.name".to_string(), host_name.clone()),
                    ("net.if.name".to_string(), iface.name.clone()),
                ]),
                state: "active".to_string(),
            });

            for address in iface.addresses {
                let address_id = format!("{}:ip:{}", iface_id, encode_id_segment(&address.ip));
                let cidr = address.cidr();
                let mut attrs = BTreeMap::from([
                    ("host.id".to_string(), host_id.clone()),
                    ("host.name".to_string(), host_name.clone()),
                    ("net.if.name".to_string(), iface.name.clone()),
                    ("net.if.addr".to_string(), address.ip.clone()),
                    ("net.if.prefix".to_string(), address.prefix.to_string()),
                    ("net.if.cidr".to_string(), cidr.clone()),
                    ("network.interface.ref".to_string(), iface_id.clone()),
                ]);
                if let Some(gateway) = &address.gateway_ip {
                    attrs.insert("net.if.gateway".to_string(), gateway.clone());
                }
                if let Some(scope) = &address.scope {
                    attrs.insert("net.if.addr.scope".to_string(), scope.clone());
                }
                if let Some(mac) = &iface.mac {
                    attrs.insert("net.if.mac".to_string(), mac.clone());
                }

                resources.push(DiscoveredResource {
                    resource_id: address_id.clone(),
                    kind: "ip_address".to_string(),
                    origin_idx: 0,
                    attributes: attrs.clone(),
                    discovered_at: discovered_at.clone(),
                    last_seen_at: discovered_at.clone(),
                    health: "healthy".to_string(),
                    source: self.name().to_string(),
                });
                targets.push(DiscoveredTarget {
                    target_id: format!("{address_id}:ip_address"),
                    kind: "ip_address".to_string(),
                    origin_idx: 0,
                    resource_ref: address_id,
                    execution_hints: attrs,
                    state: "active".to_string(),
                });
            }
        }

        Ok(ProbeOutput {
            probe: self.name().to_string(),
            source: self.source(),
            refreshed_at: discovered_at,
            origin: DiscoveryOrigin {
                origin_id,
                probe: self.name().to_string(),
                source,
                observed_at,
            },
            resources,
            targets,
            unobserved: Vec::new(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Observed", module = "Observed.Entity")]
struct ObservedNetworkInterface {
    name: String,
    /// 稳定键：Windows 的 interface GUID（`IP_ADAPTER_ADDRESSES_LH.NetworkGuid`）。
    /// `name` 只是显示名，会被本地化、会被管理员改名，不能做键。unix 上没有这个概念，恒为 None。
    guid: Option<String>,
    mac: Option<String>,
    state: Option<String>,
    /// DNS 服务器地址（Windows `FirstDnsServerAddress`；其它平台暂不填充）。
    dns_servers: Vec<String>,
    /// DHCPv4 服务器地址（Windows `Dhcpv4Server`；未启用/读不到则 None）。
    dhcp_server: Option<String>,
    /// 稳定接口类型 token（`ethernet` / `wifi` / `tunnel` / `other` 等）。
    interface_type: Option<String>,
    addresses: Vec<ObservedIpAddress>,
}

#[derive(Debug, Clone, PartialEq, Eq, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Observed", module = "Observed.Entity")]
struct ObservedIpAddress {
    ip: String,
    prefix: u8,
    gateway_ip: Option<String>,
    scope: Option<String>,
}

impl ObservedIpAddress {
    fn cidr(&self) -> String {
        format!("{}/{}", self.ip, self.prefix)
    }
}

#[cfg(target_os = "linux")]
fn discover_network_inventory() -> io::Result<Vec<ObservedNetworkInterface>> {
    let gateways = linux_default_gateways()?;
    let mut interfaces = unix_interfaces_from_getifaddrs(&gateways)?;
    for iface in &mut interfaces {
        iface.mac = linux_read_interface_file(&iface.name, "address")
            .filter(|mac| mac != "00:00:00:00:00:00");
        iface.state = linux_read_interface_file(&iface.name, "operstate");
    }
    Ok(interfaces)
}

#[cfg(target_os = "linux")]
fn linux_default_gateways() -> io::Result<BTreeMap<String, String>> {
    fs::read_to_string("/proc/net/route")
        .map(|content| parse_linux_proc_default_gateways(&content))
        .or_else(|err| {
            if err.kind() == io::ErrorKind::NotFound {
                Ok(BTreeMap::new())
            } else {
                Err(err)
            }
        })
}

#[cfg(target_os = "linux")]
fn linux_read_interface_file(iface: &str, file: &str) -> Option<String> {
    fs::read_to_string(format!("/sys/class/net/{iface}/{file}"))
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

#[cfg(target_os = "linux")]
fn parse_linux_proc_default_gateways(content: &str) -> BTreeMap<String, String> {
    content
        .lines()
        .skip(1)
        .filter_map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            if fields.len() < 3 || fields[1] != "00000000" {
                return None;
            }
            let iface = fields[0].to_string();
            let gateway = u32::from_str_radix(fields[2], 16).ok()?;
            let octets = gateway.to_le_bytes();
            Some((iface, Ipv4Addr::from(octets).to_string()))
        })
        .collect()
}

#[cfg(all(unix, not(target_os = "linux")))]
fn discover_network_inventory() -> io::Result<Vec<ObservedNetworkInterface>> {
    unix_interfaces_from_getifaddrs(&BTreeMap::new())
}

/// 一条「本机地址」候选：接口名 + IPv4（已滤掉回环 / 链路本地 / 未指定）。
///
/// 与 [`local_ip_addresses`]（给管理面展示全量 `<iface> <cidr>`）分工不同：这里只回答
/// 「哪个地址能代表这台主机」，所以保留接口名与「该接口是否承担默认路由」两条判据。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HostAddress {
    pub iface: String,
    pub ip: String,
    /// 该地址所在接口承担默认路由（Linux 从 `/proc/net/route` 来；其它平台恒为 `false`）。
    pub default_route: bool,
}

/// 枚举可用作「主机身份」的 IPv4 地址（已滤掉回环 / 链路本地 / 未指定）。
///
/// 一台主机天然有多个地址（物理网卡 / 容器网桥 / VPN / 虚拟化）。这里**只枚举不选择** ——
/// 选哪个由调用方的策略决定（见 `telemetry::metrics::runtime::host`）。
pub(crate) fn host_addresses() -> Vec<HostAddress> {
    let Ok(interfaces) = discover_network_inventory() else {
        return Vec::new();
    };
    host_addresses_from(interfaces)
}

/// 纯函数：从网卡枚举里挑出「能用亽主机身份」的 IPv4，并标出默认路由口。
///
/// 拆出来是为了能用合成数据单测：真实枚举依赖运行环境的网卡，测不稳定。
fn host_addresses_from(interfaces: Vec<ObservedNetworkInterface>) -> Vec<HostAddress> {
    let mut addresses = Vec::new();
    for iface in interfaces {
        for address in iface.addresses {
            if address.ip.parse::<Ipv4Addr>().is_err() || is_meaningless_address(&address.ip) {
                continue;
            }
            addresses.push(HostAddress {
                iface: iface.name.clone(),
                ip: address.ip,
                default_route: address.gateway_ip.is_some(),
            });
        }
    }
    addresses
}

/// 「不适合当主机身份」的接口名前缀：容器网桥 / veth / VPN / 虚拟化 / k8s CNI。
///
/// 只在**兜底**里用（既拿不到平台路由、也没有默认路由时）。按名字判断是启发式：
/// 这些接口的地址随容器 / 隧道 / 虚拟机生命周期变化，而且每台装 Docker 的机器
/// 都有相同的 `.1` 网关地址（`172.17.0.1` / `172.19.0.1` …），拿它当身份会指错机器。
/// 特意不写 `br`（会误伤真实的 `br0` 网桥）：容器网桥的名字是 `br-<hash>`。
pub(crate) fn is_virtual_interface(name: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "docker",
        "br-",
        "veth",
        "virbr",
        "cni",
        "flannel",
        "tunl",
        "vxlan",
        "genev",
        "utun",
        "tailscale",
        "wg",
        "zt",
        "vmnet",
        "vmenet",
        "bridge",
        "awdl",
        "llw",
        "lxc",
        "lxd",
        "podman",
        // Windows 上常见的虚拟 / 隧道适配器（别名或描述都可能命中）。
        "vethernet",
        "vmware",
        "virtualbox",
        "vbox",
        "hyper-v",
        "wintun",
        "tap-",
        "wireguard",
        "zerotier",
        "npcap",
        "pseudo-interface",
        "teredo",
        "isatap",
    ];
    let name = name.to_ascii_lowercase();
    PREFIXES.iter().any(|prefix| name.starts_with(prefix))
}

/// 本机网卡地址列表（形如 `en0 192.168.1.5/24`），供机器画像 / 状态上报在管理面展示。
///
/// 与发现探针共用同一份枚举（`discover_network_inventory`，已跳过回环）。**只保留有信息量的地址**：
/// 滤掉 IPv6 链路本地（`fe80::/10`，每张网卡都有一条）、回环与 IPv4 自分配（`169.254.0.0/16`）——
/// 一台多网卡主机否则会带上十几条这种噪声，把管理面的「这是哪台机器」淹掉。格式与事实摘要的
/// `network_addresses` 一致（`iface cidr`）；采不到就返回空表 —— 这是展示信息，不该影响上报本身。
#[cfg(any(unix, windows))]
pub(crate) fn local_ip_addresses() -> Vec<String> {
    let Ok(interfaces) = discover_network_inventory() else {
        return Vec::new();
    };
    project_host_addresses(interfaces)
}

/// 从网卡枚举投影出「这台机器是谁」的 `iface cidr` 列表：滤掉噪声，其余保持枚举顺序。
///
/// 拆成纯函数是为了能用合成 inventory 单测 —— 真实枚举（`discover_network_inventory`）依赖
/// 运行环境的网卡，测不稳定。
fn project_host_addresses(interfaces: Vec<ObservedNetworkInterface>) -> Vec<String> {
    let mut addresses = Vec::new();
    for iface in interfaces {
        for address in iface.addresses {
            if is_meaningless_address(&address.ip) {
                continue;
            }
            addresses.push(format!("{} {}", iface.name, address.cidr()));
        }
    }
    addresses
}

/// 对「这台机器是谁」没有信息量的地址：IPv6 链路本地 / 回环 / 未指定，IPv4 回环 / 自分配（APIPA）/ 未指定。
///
/// 判断靠解析而不是字符串前缀：`fe80::/10` 覆盖 `fe80`–`febf`，只有按位判断才不漏。解析不了的
/// 串（不该出现）不作为噪声，原样保留 —— 展示层宁愿多一条也不要错删。
pub(crate) fn is_meaningless_address(ip: &str) -> bool {
    if let Ok(v6) = ip.parse::<Ipv6Addr>() {
        return v6.is_loopback() || v6.is_unspecified() || v6.is_unicast_link_local();
    }
    if let Ok(v4) = ip.parse::<Ipv4Addr>() {
        return v4.is_loopback() || v4.is_unspecified() || v4.is_link_local();
    }
    false
}

/// 判断一条地址 **spec**（`192.168.1.5/24` 或裸 `10.0.0.2`）是否是展示噪声：
/// 取 `/` 前的地址段再交给 [`is_meaningless_address`]。
///
/// 供不经过 `project_host_addresses` 的展示口径使用（发现快照里的 `net.if.cidr` / `net.if.addr`）。
pub(crate) fn is_meaningless_address_spec(spec: &str) -> bool {
    is_meaningless_address(spec.split('/').next().unwrap_or(spec))
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn local_ip_addresses() -> Vec<String> {
    Vec::new()
}

#[cfg(unix)]
fn unix_interfaces_from_getifaddrs(
    gateways: &BTreeMap<String, String>,
) -> io::Result<Vec<ObservedNetworkInterface>> {
    let mut addrs: *mut libc::ifaddrs = ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut addrs) } != 0 {
        return Err(io::Error::last_os_error());
    }

    let mut interfaces: BTreeMap<String, ObservedNetworkInterface> = BTreeMap::new();
    let result = {
        let mut cursor = addrs;
        while !cursor.is_null() {
            let item = unsafe { &*cursor };
            cursor = item.ifa_next;
            if item.ifa_addr.is_null() {
                continue;
            }
            let flags = item.ifa_flags;
            if flags & (libc::IFF_LOOPBACK as u32) != 0 {
                continue;
            }
            let name = unsafe { CStr::from_ptr(item.ifa_name) }
                .to_string_lossy()
                .to_string();
            let iface =
                interfaces
                    .entry(name.clone())
                    .or_insert_with(|| ObservedNetworkInterface {
                        name: name.clone(),
                        guid: None,
                        mac: None,
                        state: Some(if flags & (libc::IFF_UP as u32) != 0 {
                            "up".to_string()
                        } else {
                            "down".to_string()
                        }),
                        dns_servers: Vec::new(),
                        dhcp_server: None,
                        interface_type: None,
                        addresses: Vec::new(),
                    });

            let family = unsafe { (*item.ifa_addr).sa_family as i32 };
            match family {
                libc::AF_INET => {
                    let sockaddr = unsafe { &*(item.ifa_addr as *const libc::sockaddr_in) };
                    let ip = Ipv4Addr::from(u32::from_be(sockaddr.sin_addr.s_addr)).to_string();
                    if ip.starts_with("127.") {
                        continue;
                    }
                    let prefix = if item.ifa_netmask.is_null() {
                        32
                    } else {
                        let netmask = unsafe { &*(item.ifa_netmask as *const libc::sockaddr_in) };
                        u32::from_be(netmask.sin_addr.s_addr).count_ones() as u8
                    };
                    iface.addresses.push(ObservedIpAddress {
                        ip,
                        prefix,
                        gateway_ip: gateways.get(&name).cloned(),
                        scope: None,
                    });
                }
                libc::AF_INET6 => {
                    let sockaddr = unsafe { &*(item.ifa_addr as *const libc::sockaddr_in6) };
                    let ip = Ipv6Addr::from(sockaddr.sin6_addr.s6_addr).to_string();
                    if ip == "::1" {
                        continue;
                    }
                    let prefix = if item.ifa_netmask.is_null() {
                        128
                    } else {
                        let netmask = unsafe { &*(item.ifa_netmask as *const libc::sockaddr_in6) };
                        netmask
                            .sin6_addr
                            .s6_addr
                            .iter()
                            .map(|octet| octet.count_ones())
                            .sum::<u32>() as u8
                    };
                    iface.addresses.push(ObservedIpAddress {
                        scope: ipv6_scope(&ip).map(str::to_string),
                        ip,
                        prefix,
                        gateway_ip: None,
                    });
                }
                _ => {}
            }
        }

        Ok(interfaces
            .into_values()
            .filter(|iface| !iface.addresses.is_empty())
            .collect())
    };
    unsafe { libc::freeifaddrs(addrs) };
    result
}

fn encode_id_segment(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len() * 2);
    for byte in value.as_bytes() {
        encoded.push_str(&format!("{byte:02x}"));
    }
    encoded
}

fn ipv6_scope(ip: &str) -> Option<&'static str> {
    let addr = ip.parse::<Ipv6Addr>().ok()?;
    if addr.is_unicast_link_local() {
        Some("link_local")
    } else if addr.is_unique_local() {
        Some("unique_local")
    } else {
        None
    }
}

#[cfg(windows)]
fn discover_network_inventory() -> io::Result<Vec<ObservedNetworkInterface>> {
    windows_net::interfaces()
}

/// 既不是 unix 也不是 windows（目前不存在）：保持诚实空集，由上层决定如何呈现。
#[cfg(all(not(unix), not(windows)))]
fn discover_network_inventory() -> io::Result<Vec<ObservedNetworkInterface>> {
    Ok(Vec::new())
}

/// Windows 网卡枚举：`GetAdaptersAddresses`（一次调用拿全部适配器 + 单播地址 + 网关）。
///
/// 为什么不用 WMI / `GetIfTable2`：前者慢且可能挂死，后者只有计数、拿不到地址与网关。
#[cfg(windows)]
mod windows_net {
    // edition 2024 要求 unsafe fn 体内再包一层 unsafe 块；这个模块整个就是 FFI 封装，
    // 逐句加三行缩进只会让指针链更难读。安全边界由函数的 SAFETY 注释统一交代。
    #![allow(unsafe_op_in_unsafe_fn)]

    use std::net::{Ipv4Addr, Ipv6Addr};

    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_SUCCESS};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST,
        GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH, IP_ADAPTER_DNS_SERVER_ADDRESS_XP,
        IP_ADAPTER_GATEWAY_ADDRESS_LH,
    };
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6,
    };

    use super::{ObservedIpAddress, ObservedNetworkInterface, ipv6_scope};

    /// `IF_TYPE_SOFTWARE_LOOPBACK`：回环适配器与其它平台一样不进清单。
    const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
    /// `IfOperStatusUp`
    const IF_OPER_STATUS_UP: i32 = 1;
    const INITIAL_BUFFER: u32 = 16 * 1024;
    const MAX_ATTEMPTS: usize = 8;

    pub(super) fn interfaces() -> std::io::Result<Vec<ObservedNetworkInterface>> {
        // SAFETY: 所有指针都来自 Win32 在同一缓冲区上填好的链表，遍历期间不释放缓冲区。
        unsafe { interfaces_inner() }
    }

    unsafe fn interfaces_inner() -> std::io::Result<Vec<ObservedNetworkInterface>> {
        let mut size: u32 = INITIAL_BUFFER;
        // `IP_ADAPTER_ADDRESSES_LH` 里有指针与 u64，缓冲区必须 8 字节对齐；
        // `Vec<u8>` 只保证 1 字节对齐，所以用 `Vec<u64>` 申请、再当字节缓冲用。
        let mut buffer: Vec<u64> = Vec::new();
        let flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
        let mut attempt = 0;
        loop {
            buffer.resize((size as usize).div_ceil(8), 0);
            let base = buffer.as_mut_ptr() as *mut u8;
            let rc = GetAdaptersAddresses(
                AF_UNSPEC as u32,
                flags,
                std::ptr::null(),
                base as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut size,
            );
            if rc == ERROR_BUFFER_OVERFLOW {
                attempt += 1;
                if attempt >= MAX_ATTEMPTS {
                    return Err(std::io::Error::other(
                        "GetAdaptersAddresses: buffer kept overflowing",
                    ));
                }
                // 适配器在两次调用之间被增删时也会 overflow：size 已被 API 填成新需求。
                size = size.max((buffer.len() * 8) as u32).saturating_add(4096);
                continue;
            }
            if rc != ERROR_SUCCESS {
                return Err(std::io::Error::from_raw_os_error(rc as i32));
            }
            break;
        }

        let mut out = Vec::new();
        let mut cursor = buffer.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !cursor.is_null() {
            let adapter = &*cursor;
            cursor = adapter.Next;
            if adapter.IfType == IF_TYPE_SOFTWARE_LOOPBACK {
                continue;
            }

            let name = wstr(adapter.FriendlyName)
                .or_else(|| str_from_cstr(adapter.AdapterName))
                .unwrap_or_else(|| "unknown".to_string());
            // 注意：`NetworkGuid` 是**网络**的 GUID，一台机器上所有适配器都一样；
            // 接口自己的 GUID 在 `AdapterName` 里（形如 `\\Device\\{4ED09975-...}` 或 `{...}`）。
            let guid = guid_from_adapter_name(adapter.AdapterName)
                .or_else(|| Some(format!("luid:{:x}", adapter.Luid.Value)));
            let state = Some(
                if adapter.OperStatus as i32 == IF_OPER_STATUS_UP {
                    "up"
                } else {
                    "down"
                }
                .to_string(),
            );
            let mac = mac_string(&adapter.PhysicalAddress, adapter.PhysicalAddressLength);
            let gateway_v4 = gateway_ipv4(adapter.FirstGatewayAddress);
            let dns_servers = dns_server_addresses(adapter.FirstDnsServerAddress);
            let dhcp_server = sockaddr_ip(&adapter.Dhcpv4Server, 0)
                .map(|(ip, _)| ip)
                .filter(|ip| ip != "0.0.0.0");
            let interface_type = Some(interface_type_token(adapter.IfType).to_string());

            let mut addresses = Vec::new();
            let mut unicast = adapter.FirstUnicastAddress;
            while !unicast.is_null() {
                let item = &*unicast;
                unicast = item.Next;
                if let Some((ip, prefix)) = sockaddr_ip(&item.Address, item.OnLinkPrefixLength) {
                    let (gateway_ip, scope) = if ip.contains(':') {
                        (None, ipv6_scope(&ip).map(str::to_string))
                    } else {
                        (gateway_v4.clone(), None)
                    };
                    addresses.push(ObservedIpAddress {
                        ip,
                        prefix,
                        gateway_ip,
                        scope,
                    });
                }
            }

            // 一个地址都没有的适配器（如已拔网线、未绑定的虚拟网卡）不算资产。
            if addresses.is_empty() {
                continue;
            }
            out.push(ObservedNetworkInterface {
                name,
                guid,
                mac,
                state,
                dns_servers,
                dhcp_server,
                interface_type,
                addresses,
            });
        }
        Ok(out)
    }

    /// `SOCKET_ADDRESS` → 文本 IP + 前缀长度。只认 IPv4 / IPv6。
    ///
    /// 除了 `sa_family`，还要校验 `iSockaddrLength`：API 正常会给对，但一旦拿到被截断的
    /// sockaddr，按 family 强转就会越界读——宁可少一条地址，也不读越界。
    unsafe fn sockaddr_ip(
        address: &windows_sys::Win32::Networking::WinSock::SOCKET_ADDRESS,
        prefix: u8,
    ) -> Option<(String, u8)> {
        if address.lpSockaddr.is_null() {
            return None;
        }
        let length = address.iSockaddrLength.max(0) as usize;
        if length < std::mem::size_of::<u16>() {
            return None;
        }
        let family = (*address.lpSockaddr).sa_family;
        if family == AF_INET {
            if length < std::mem::size_of::<SOCKADDR_IN>() {
                return None;
            }
            let v4 = &*(address.lpSockaddr as *const SOCKADDR_IN);
            let octets = v4.sin_addr.S_un.S_addr.to_ne_bytes();
            return Some((Ipv4Addr::from(octets).to_string(), prefix.min(32)));
        }
        if family == AF_INET6 {
            if length < std::mem::size_of::<SOCKADDR_IN6>() {
                return None;
            }
            let v6 = &*(address.lpSockaddr as *const SOCKADDR_IN6);
            let octets = v6.sin6_addr.u.Byte;
            return Some((Ipv6Addr::from(octets).to_string(), prefix.min(128)));
        }
        None
    }

    /// 第一个 IPv4 网关（有网关 = 该适配器承担默认路由，与 Linux `/proc/net/route` 的口径对齐）。
    unsafe fn gateway_ipv4(first: *mut IP_ADAPTER_GATEWAY_ADDRESS_LH) -> Option<String> {
        let mut cursor = first;
        while !cursor.is_null() {
            let item = &*cursor;
            cursor = item.Next;
            if let Some((ip, _)) = sockaddr_ip(&item.Address, 0) {
                if !ip.contains(':') {
                    return Some(ip);
                }
            }
        }
        None
    }

    /// `FirstDnsServerAddress` 链表 → 地址列表（保持 API 顺序、去重）。
    unsafe fn dns_server_addresses(first: *mut IP_ADAPTER_DNS_SERVER_ADDRESS_XP) -> Vec<String> {
        let mut servers = Vec::new();
        let mut cursor = first;
        while !cursor.is_null() {
            let item = &*cursor;
            cursor = item.Next;
            if let Some(ip) = dns_server_text(&item.Address)
                && !ip.is_empty()
                && !servers.contains(&ip)
            {
                servers.push(ip);
            }
        }
        servers
    }

    /// DNS 地址的文本形式。IPv6 link-local DNS 必须带 scope id（如 `fe80::1%12`），
    /// 否则同一个 `fe80::1` 在多网卡机器上无法判断走哪张网卡。
    unsafe fn dns_server_text(
        address: &windows_sys::Win32::Networking::WinSock::SOCKET_ADDRESS,
    ) -> Option<String> {
        let (ip, _) = sockaddr_ip(address, 0)?;
        let length = address.iSockaddrLength.max(0) as usize;
        if address.lpSockaddr.is_null() || length < std::mem::size_of::<SOCKADDR_IN6>() {
            return Some(ip);
        }
        let sockaddr = &*address.lpSockaddr;
        if sockaddr.sa_family != AF_INET6 {
            return Some(ip);
        }
        let v6 = &*(address.lpSockaddr as *const SOCKADDR_IN6);
        let scope = v6.Anonymous.sin6_scope_id;
        Some(if scope != 0 {
            format!("{ip}%{scope}")
        } else {
            ip
        })
    }

    /// Windows `IfType` → 稳定、与语言无关的接口类型 token。
    fn interface_type_token(if_type: u32) -> &'static str {
        match if_type {
            6 => "ethernet",
            23 => "ppp",
            24 => "loopback",
            71 => "wifi",
            131 => "tunnel",
            _ => "other",
        }
    }

    fn mac_string(bytes: &[u8; 8], len: u32) -> Option<String> {
        let len = (len as usize).min(bytes.len());
        // 长度 0 或全零 = 没有 MAC。不能把 `00:00:00:00:00:00` 当值上报：
        // 中心侧会把它当成"真实 MAC"，多台虚拟机会因此归并冲突。
        if len == 0 || bytes[..len].iter().all(|b| *b == 0) {
            return None;
        }
        let parts: Vec<String> = bytes[..len].iter().map(|b| format!("{b:02X}")).collect();
        Some(parts.join(":"))
    }

    /// 接口 GUID：从 `AdapterName` 里取，去花括号、转小写。
    fn guid_from_adapter_name(name: *const u8) -> Option<String> {
        // SAFETY: `AdapterName` 由 API 填成以 NUL 结尾的 ASCII 串，缓冲在本次调用内有效。
        let raw = unsafe { str_from_cstr(name) }?;
        parse_adapter_guid(&raw)
    }

    /// 纯解析：`{GUID}` 与 `\DEVICE\{GUID}` 两种形态都认（不同 Windows 版本 / 驱动给的不一样）。
    ///
    /// 只接受 8-4-4-4-12 的十六进制形状：`AdapterName` 还可能是不带 GUID 的别名，
    /// 那就返回 None，由调用方退回 LUID。
    fn parse_adapter_guid(raw: &str) -> Option<String> {
        let trimmed = raw.trim();
        let candidate = trimmed
            .strip_prefix('{')
            .and_then(|rest| rest.strip_suffix('}'))
            .or_else(|| {
                let start = trimmed.rfind('{')?;
                let end = trimmed.rfind('}')?;
                (end > start).then(|| &trimmed[start + 1..end])
            })?;
        let shape_ok = candidate.len() == 36
            && candidate
                .chars()
                .enumerate()
                .all(|(index, ch)| match index {
                    8 | 13 | 18 | 23 => ch == '-',
                    _ => ch.is_ascii_hexdigit(),
                });
        shape_ok.then(|| candidate.to_ascii_lowercase())
    }

    unsafe fn wstr(ptr: *const u16) -> Option<String> {
        if ptr.is_null() {
            return None;
        }
        let mut len = 0usize;
        while *ptr.add(len) != 0 {
            len += 1;
            if len > 1024 {
                break;
            }
        }
        let slice = std::slice::from_raw_parts(ptr, len);
        let value = String::from_utf16_lossy(slice);
        (!value.trim().is_empty()).then_some(value)
    }

    unsafe fn str_from_cstr(ptr: *const u8) -> Option<String> {
        if ptr.is_null() {
            return None;
        }
        let mut len = 0usize;
        while *ptr.add(len) != 0 {
            len += 1;
            if len > 1024 {
                break;
            }
        }
        let slice = std::slice::from_raw_parts(ptr, len);
        let value = String::from_utf8_lossy(slice).into_owned();
        (!value.trim().is_empty()).then_some(value)
    }

    #[cfg(test)]
    mod tests {
        use super::{mac_string, parse_adapter_guid};

        #[test]
        fn adapter_guid_accepts_both_windows_shapes() {
            // 同一台机器上不同驱动给 `AdapterName` 的形态不同：带花括号、带 `\DEVICE\` 前缀。
            assert_eq!(
                parse_adapter_guid("{4ED09975-8711-4BE3-8690-D1E33F26C4EC}").as_deref(),
                Some("4ed09975-8711-4be3-8690-d1e33f26c4ec")
            );
            assert_eq!(
                parse_adapter_guid(r"\DEVICE\{4ED09975-8711-4BE3-8690-D1E33F26C4EC}").as_deref(),
                Some("4ed09975-8711-4be3-8690-d1e33f26c4ec")
            );
        }

        #[test]
        fn adapter_guid_rejects_non_guids() {
            assert_eq!(parse_adapter_guid(""), None);
            assert_eq!(parse_adapter_guid("Ethernet"), None);
            assert_eq!(
                parse_adapter_guid("{not-a-guid-with-36-characters-xx}"),
                None
            );
            // 少一位：形状对但长度不对，必须拒绝（否则会拿半个 GUID 当键）。
            assert_eq!(
                parse_adapter_guid("{4ED09975-8711-4BE3-8690-D1E33F26C4E}"),
                None
            );
        }

        #[test]
        fn mac_string_skips_absent_and_zero_macs() {
            let mut bytes = [0u8; 8];
            bytes[..6].copy_from_slice(&[0xA0, 0xAD, 0x9F, 0xC1, 0xE0, 0x16]);
            assert_eq!(mac_string(&bytes, 6).as_deref(), Some("A0:AD:9F:C1:E0:16"));
            // 没有 MAC（隧道 / 未绑定）和全零 MAC 都不能上报，否则中心侧会拿它当归并键。
            assert_eq!(mac_string(&bytes, 0), None);
            assert_eq!(mac_string(&[0u8; 8], 6), None);
        }

        #[test]
        fn link_local_dns_ipv6_keeps_scope_id() {
            use windows_sys::Win32::Networking::WinSock::{
                AF_INET6, SOCKADDR, SOCKADDR_IN6, SOCKET_ADDRESS,
            };

            let mut v6 = SOCKADDR_IN6::default();
            v6.sin6_family = AF_INET6;
            v6.sin6_addr.u.Byte = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
            v6.Anonymous.sin6_scope_id = 12;
            let address = SOCKET_ADDRESS {
                lpSockaddr: (&mut v6 as *mut SOCKADDR_IN6).cast::<SOCKADDR>(),
                iSockaddrLength: std::mem::size_of::<SOCKADDR_IN6>() as i32,
            };
            assert_eq!(
                unsafe { super::dns_server_text(&address) }.as_deref(),
                Some("fe80::1%12")
            );
        }

        #[test]
        fn live_interfaces_include_type_dns_and_dhcp_fields() {
            let interfaces = super::interfaces().expect("enumerate Windows adapters");
            assert!(
                !interfaces.is_empty(),
                "Windows 主机至少应有一块已绑定地址的网卡"
            );
            let mut dns_total = 0usize;
            let mut dhcp_total = 0usize;
            for iface in &interfaces {
                assert!(iface.interface_type.is_some(), "{}: 缺接口类型", iface.name);
                assert!(!iface.addresses.is_empty());
                for server in &iface.dns_servers {
                    let host = server.split('%').next().unwrap_or(server);
                    assert!(
                        host.parse::<std::net::IpAddr>().is_ok(),
                        "DNS 服务器不是合法 IP：{server}"
                    );
                }
                dns_total += iface.dns_servers.len();
                dhcp_total += usize::from(iface.dhcp_server.is_some());
            }
            println!(
                "interfaces={} dns_total={dns_total} dhcp_total={dhcp_total}",
                interfaces.len()
            );
            // 离线/独立主机可以合法没有 DNS 配置；只要求拿到的地址都合法（上面已断言）。
            let _ = dns_total;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::ObservedIpAddress;
    use super::ObservedNetworkInterface;
    #[cfg(target_os = "linux")]
    use super::parse_linux_proc_default_gateways;
    use super::{encode_id_segment, ipv6_scope, is_meaningless_address, project_host_addresses};

    fn iface(name: &str, addresses: &[(&str, u8)]) -> ObservedNetworkInterface {
        ObservedNetworkInterface {
            name: name.to_string(),
            guid: None,
            mac: None,
            state: Some("up".to_string()),
            dns_servers: Vec::new(),
            dhcp_server: None,
            interface_type: None,
            addresses: addresses
                .iter()
                .map(|(ip, prefix)| ObservedIpAddress {
                    ip: (*ip).to_string(),
                    prefix: *prefix,
                    gateway_ip: None,
                    scope: None,
                })
                .collect(),
        }
    }

    /// 端到端投影：用一条真实的 macOS 记录（18 条，其中 12 条是每张网卡一条的链路本地 IPv6）
    /// 验证噪声被滤掉、有信息量的保留。
    #[test]
    fn projects_only_meaningful_host_addresses() {
        let interfaces = vec![
            iface("awdl0", &[("fe80::303b:c4ff:fe6b:406e", 64)]),
            iface(
                "bridge100",
                &[
                    ("192.168.139.3", 23),
                    ("fe80::603e:5fff:fef3:3364", 64),
                    ("fd07:b51a:cc66:0:a617:db5e:ab7:e9f1", 64),
                ],
            ),
            iface(
                "bridge101",
                &[("192.168.117.0", 24), ("fe80::603e:5fff:fef3:3365", 64)],
            ),
            iface(
                "bridge102",
                &[("192.168.107.0", 24), ("fe80::603e:5fff:fef3:3366", 64)],
            ),
            iface(
                "en0",
                &[("fe80::1857:ec5:fe03:af06", 64), ("192.168.3.178", 24)],
            ),
            iface("llw0", &[("fe80::303b:c4ff:fe6b:406e", 64)]),
            iface("utun0", &[("fe80::19c3:bef7:1b4f:f4f5", 64)]),
            iface("utun1", &[("fe80::3de5:8507:afee:5945", 64)]),
            iface(
                "utun100",
                &[
                    ("100.121.111.48", 8),
                    ("fe80::845:a9a4:a00a:8bcd", 64),
                    ("fe80::", 64),
                ],
            ),
            iface("utun2", &[("fe80::4aef:bbdd:5acd:f782", 64)]),
            iface("utun3", &[("fe80::ce81:b1c:bd2c:69e", 64)]),
        ];

        let addresses = project_host_addresses(interfaces);

        // 18 → 6：只留物理/虚拟网卡上的有信息量地址。
        assert_eq!(addresses.len(), 6, "实际：{addresses:?}");
        assert!(
            !addresses.iter().any(|entry| entry.contains("fe80")),
            "不得留链路本地：{addresses:?}"
        );
        // en0 的物理 IPv4、ULA 与 Tailscale CGNAT 都保留；顺序按枚举来。
        assert_eq!(
            addresses,
            vec![
                "bridge100 192.168.139.3/23",
                "bridge100 fd07:b51a:cc66:0:a617:db5e:ab7:e9f1/64",
                "bridge101 192.168.117.0/24",
                "bridge102 192.168.107.0/24",
                "en0 192.168.3.178/24",
                "utun100 100.121.111.48/8",
            ]
        );
    }

    #[test]
    fn classifies_meaningless_addresses() {
        // 噪声：IPv6 链路本地（每张网卡一条）、回环、未指定、IPv4 自分配。
        for noise in [
            "fe80::1",
            "fe80::303b:c4ff:fe6b:406e",
            "febf::1",
            "Fe80::1",
            "::1",
            "::",
            "127.0.0.1",
            "169.254.10.20",
            "0.0.0.0",
        ] {
            assert!(is_meaningless_address(noise), "{noise} 应被判为噪声");
        }
        // 有信息量：私网 / 公网 / ULA（fd00::/8）/ Tailscale CGNAT（100.64.0.0/10）/
        // site-local（fec0::/10，虽废弃但不是链路本地）/ IPv4-mapped。
        for meaningful in [
            "192.168.3.178",
            "10.0.0.5",
            "100.121.111.48",
            "fd07:b51a:cc66:0:a617:db5e:ab7:e9f1",
            "2001:db8::1",
            "fec0::1",
            "::ffff:127.0.0.1",
        ] {
            assert!(
                !is_meaningless_address(meaningful),
                "{meaningful} 不该被滤掉"
            );
        }
        // 解析不了的串（含空串）保留，宁可多一条也不错删 —— 真实枚举不会产生这些。
        assert!(!is_meaningless_address("not-an-ip"));
        assert!(!is_meaningless_address(""));
    }

    #[test]
    fn projects_nothing_when_every_address_is_noise() {
        let interfaces = vec![
            iface("lo0", &[("127.0.0.1", 8), ("::1", 128)]),
            iface("en0", &[("fe80::1", 64), ("169.254.1.2", 16)]),
        ];
        assert!(project_host_addresses(interfaces).is_empty());
    }

    #[test]
    fn address_formats_cidr() {
        let address = ObservedIpAddress {
            ip: "192.168.10.41".to_string(),
            prefix: 24,
            gateway_ip: None,
            scope: None,
        };

        assert_eq!(address.cidr(), "192.168.10.41/24");
    }

    #[test]
    fn address_id_segments_are_encoded() {
        assert_eq!(encode_id_segment("fe80::1"), "666538303a3a31");
    }

    #[test]
    fn classifies_ipv6_address_scope() {
        assert_eq!(ipv6_scope("fe80::1"), Some("link_local"));
        assert_eq!(ipv6_scope("fd00::1"), Some("unique_local"));
        assert_eq!(ipv6_scope("2001:db8::1"), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn parses_linux_proc_default_gateways_by_interface() {
        let gateways = parse_linux_proc_default_gateways(
            "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n\
             eth0\t00000000\t010AA8C0\t0003\t0\t0\t100\t00000000\n\
             wlan0\t00000000\t0101A8C0\t0003\t0\t0\t200\t00000000\n",
        );

        assert_eq!(
            gateways.get("eth0").map(String::as_str),
            Some("192.168.10.1")
        );
        assert_eq!(
            gateways.get("wlan0").map(String::as_str),
            Some("192.168.1.1")
        );
    }

    #[test]
    fn host_addresses_keep_the_interface_and_flag_the_default_route() {
        // `eth0` 承担默认路由（网关来自 `/proc/net/route`），网桥不承担；
        // 回环与 IPv6 一律不进入候选。
        let mut ethernet = iface("eth0", &[("10.0.0.5", 24), ("fe80::1", 64)]);
        ethernet.addresses[0].gateway_ip = Some("10.0.0.1".to_string());
        let bridge = iface("br-1a2b3c4d", &[("172.19.0.1", 16)]);
        let loopback = iface("lo0", &[("127.0.0.1", 8)]);

        let addresses = super::host_addresses_from(vec![ethernet, bridge, loopback]);

        assert_eq!(
            addresses,
            vec![
                super::HostAddress {
                    iface: "eth0".to_string(),
                    ip: "10.0.0.5".to_string(),
                    default_route: true,
                },
                super::HostAddress {
                    iface: "br-1a2b3c4d".to_string(),
                    ip: "172.19.0.1".to_string(),
                    default_route: false,
                },
            ]
        );
    }

    #[test]
    fn virtual_interface_names_cover_bridges_and_keep_real_nics() {
        for name in [
            "docker0",
            "br-1a2b3c4d",
            "veth12ab",
            "virbr0",
            "bridge100",
            "utun100",
            "tailscale0",
            "wg0",
            "cni0",
            "flannel.1",
            "vmnet8",
            "vmenet0",
            "vEthernet (Default Switch)",
            "VMware Network Adapter VMnet8",
            "TAP-Windows Adapter V9",
            "Tailscale Tunnel",
        ] {
            assert!(super::is_virtual_interface(name), "{name} 应被当作虚拟接口");
        }
        // 真实网卡（包括 `br0` 这种**真网桥**）不能误伤。
        for name in ["en0", "en1", "eth0", "eth1", "ens18", "br0", "bond0"] {
            assert!(
                !super::is_virtual_interface(name),
                "{name} 是真实网卡，不该被跳过"
            );
        }
    }

    #[test]
    fn real_host_addresses_are_usable_identity_candidates() {
        // 真实枚举只验不变量（不依赖这台机器有几块网卡）。
        for address in super::host_addresses() {
            let ip: Ipv4Addr = address.ip.parse().expect("候选必须是 IPv4");
            assert!(!ip.is_loopback(), "不得给回环地址: {ip}");
            assert!(!ip.is_link_local(), "不得给链路本地地址: {ip}");
            assert!(!address.iface.is_empty(), "接口名不能为空");
        }
    }
}

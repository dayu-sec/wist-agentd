//! Linux `/proc` implementation for service endpoint discovery.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::process_control::process_identity;

use super::ObservedServiceEndpoint;

/// 一张要扫的 socket 表：proto / 地址族 / LISTEN vs BOUND。
const SOCKET_TABLES: &[(&str, &str, AddressFamily, SocketTableKind)] = &[
    (
        "tcp",
        "tcp",
        AddressFamily::Inet4,
        SocketTableKind::TcpListen,
    ),
    (
        "tcp6",
        "tcp",
        AddressFamily::Inet6,
        SocketTableKind::TcpListen,
    ),
    (
        "udp",
        "udp",
        AddressFamily::Inet4,
        SocketTableKind::UdpBound,
    ),
    (
        "udp6",
        "udp",
        AddressFamily::Inet6,
        SocketTableKind::UdpBound,
    ),
];

pub(super) fn discover_service_endpoints() -> io::Result<Vec<ObservedServiceEndpoint>> {
    // 只读宿主 `/proc/net/*` 会漏掉 Pod 自己的网络命名空间：典型 k8s Pod 不是
    // hostNetwork，它的监听端口在宿主表里根本不存在。这里按 netns 去重后逐个读
    // `/proc/<pid>/net/*`（与数据库发现 `db_source.rs` 同一套口径）。
    let mut endpoints =
        collect_endpoints_across_namespaces(network_namespace_groups()?, read_namespace_endpoints)?;

    let inodes: BTreeSet<_> = endpoints
        .iter()
        .map(|endpoint| endpoint.socket_inode.clone())
        .collect();
    let owners = map_socket_inodes_to_processes(&inodes)?;
    for endpoint in &mut endpoints {
        if let Some(socket_owners) = owners.get(&endpoint.socket_inode) {
            let Some(owner) = socket_owners.first() else {
                continue;
            };
            endpoint.pid = Some(owner.pid);
            endpoint.process_identity = owner.process_identity.clone();
            endpoint.process_name = owner.process_name.clone();
            endpoint.cgroup_path = owner.cgroup_path.clone();
            endpoint.container_id = owner.container_id.clone();
            endpoint.owner_count = Some(socket_owners.len());
            endpoint.binding_confidence = Some(if socket_owners.len() == 1 {
                "single_owner".to_string()
            } else {
                "shared_socket".to_string()
            });
        }
    }
    Ok(endpoints)
}

/// 逐 netns 收集端点：同一命名空间里挑一个读得动的进程。
///
/// 代表进程可能在枚举与读取之间退出，或者属于别的用户（hidepid / 非 root），
/// 所以要换同 netns 的另一个 pid 再试，别整段丢掉。
fn collect_endpoints_across_namespaces(
    groups: Vec<Vec<u32>>,
    mut read_namespace: impl FnMut(u32) -> io::Result<Option<Vec<ObservedServiceEndpoint>>>,
) -> io::Result<Vec<ObservedServiceEndpoint>> {
    let mut endpoints = Vec::new();
    let mut seen_inodes: BTreeSet<String> = BTreeSet::new();
    for pids in groups {
        for pid in pids {
            if let Some(parsed) = read_namespace(pid)? {
                push_unique_endpoints(&mut endpoints, &mut seen_inodes, parsed);
                break;
            }
        }
    }
    sort_endpoints(&mut endpoints);
    Ok(endpoints)
}

/// 枚举顺序来自 /proc，不稳定；排序后快照可复现，也方便对账。
fn sort_endpoints(endpoints: &mut [ObservedServiceEndpoint]) {
    endpoints.sort_by(|left, right| {
        left.protocol
            .cmp(&right.protocol)
            .then_with(|| left.local_ip.cmp(&right.local_ip))
            .then_with(|| left.local_port.cmp(&right.local_port))
            .then_with(|| left.socket_inode.cmp(&right.socket_inode))
    });
}

#[derive(Debug, Clone, Copy)]
enum AddressFamily {
    Inet4,
    Inet6,
}

#[derive(Debug, Clone, Copy)]
enum SocketTableKind {
    TcpListen,
    UdpBound,
}

#[derive(Debug, Clone, PartialEq, Eq, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Observed", module = "Observed.Entity")]
struct ProcessSocketOwner {
    pid: u32,
    process_identity: Option<String>,
    process_name: Option<String>,
    cgroup_path: Option<String>,
    container_id: Option<String>,
}

fn parse_linux_socket_table(
    content: &str,
    protocol: &str,
    family: AddressFamily,
    table_kind: SocketTableKind,
) -> Vec<ObservedServiceEndpoint> {
    content
        .lines()
        .skip(1)
        .filter_map(|line| parse_linux_socket_line(line, protocol, family, table_kind))
        .collect()
}

fn parse_linux_socket_line(
    line: &str,
    protocol: &str,
    family: AddressFamily,
    table_kind: SocketTableKind,
) -> Option<ObservedServiceEndpoint> {
    let fields: Vec<_> = line.split_whitespace().collect();
    if fields.len() <= 9 {
        return None;
    }
    if matches!(table_kind, SocketTableKind::TcpListen) && fields[3] != "0A" {
        return None;
    }
    let (local_addr, local_port) = fields[1].split_once(':')?;
    let (remote_addr, remote_port) = fields[2].split_once(':')?;
    if matches!(table_kind, SocketTableKind::UdpBound)
        && (!is_unspecified_proc_addr(remote_addr) || remote_port != "0000")
    {
        return None;
    }
    let local_ip = match family {
        AddressFamily::Inet4 => parse_proc_ipv4(local_addr)?,
        AddressFamily::Inet6 => parse_proc_ipv6(local_addr)?,
    };
    let local_port = u16::from_str_radix(local_port, 16).ok()?;
    if local_port == 0 {
        return None;
    }
    let socket_inode = fields[9].to_string();
    if socket_inode == "0" {
        return None;
    }

    Some(ObservedServiceEndpoint {
        protocol: protocol.to_string(),
        local_ip,
        local_port,
        socket_inode,
        pid: None,
        process_identity: None,
        process_name: None,
        cgroup_path: None,
        container_id: None,
        owner_count: None,
        binding_confidence: None,
    })
}

/// 读某个进程 netns 的四张表。
///
/// 返回 `None` = 这个进程的 netns 一张表都读不了（进程已退出 / 权限不足），
/// 调用方应该换同一个 netns 的另一个进程再试。
fn read_namespace_endpoints(pid: u32) -> io::Result<Option<Vec<ObservedServiceEndpoint>>> {
    collect_namespace_endpoints(|table| fs::read_to_string(socket_table_path(pid, table)))
}

/// 从注入的表读取器里读四张表。
///
/// 单独拆出来是为了可测：单测用闭包伪造 /proc 的各种权限组合，不必依赖真实内核状态。
fn collect_namespace_endpoints(
    mut read_table: impl FnMut(&str) -> io::Result<String>,
) -> io::Result<Option<Vec<ObservedServiceEndpoint>>> {
    let mut parsed = Vec::new();
    let mut any_read = false;
    for (table, protocol, family, table_kind) in SOCKET_TABLES {
        let content = match read_table(table) {
            Ok(content) => content,
            // 读不到别的用户的 netns 是常态；换代表进程，或跳过这个命名空间，
            // 不要因此让整轮探针失败。
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied
                ) =>
            {
                continue;
            }
            Err(err) => return Err(err),
        };
        any_read = true;
        parsed.extend(parse_linux_socket_table(
            &content,
            protocol,
            *family,
            *table_kind,
        ));
    }
    Ok(any_read.then_some(parsed))
}

/// 按 netns 分组：同一命名空间里的多个 pid 互为备选（代表进程可能退出 / 无权限）。
///
/// 自己的 pid 永远在第一组、且永远存在；读不到 `/proc/<pid>/ns/net` 的进程
/// 各自成一组（无从去重，但仍可以尝试读它的表）。
fn network_namespace_groups() -> io::Result<Vec<Vec<u32>>> {
    let self_pid = std::process::id();
    let self_key = network_namespace_key(self_pid);
    let mut entries = Vec::new();
    for entry in fs::read_dir("/proc")? {
        let entry = entry?;
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        let Ok(pid) = name.parse::<u32>() else {
            continue;
        };
        if pid == self_pid {
            continue;
        }
        entries.push((pid, network_namespace_key(pid)));
    }
    Ok(group_network_namespaces(self_pid, self_key, entries))
}

/// 纯分组逻辑（便于测试）：同 key 归一组，key 缺失的各成一组。
fn group_network_namespaces(
    self_pid: u32,
    self_key: Option<String>,
    entries: Vec<(u32, Option<String>)>,
) -> Vec<Vec<u32>> {
    let mut groups: Vec<(Option<String>, Vec<u32>)> = vec![(self_key.clone(), vec![self_pid])];
    let mut by_key: BTreeMap<String, usize> = BTreeMap::new();
    if let Some(key) = &self_key {
        by_key.insert(key.clone(), 0);
    }

    for (pid, key) in entries {
        if pid == self_pid {
            continue;
        }
        match key {
            Some(key) => match by_key.get(&key) {
                Some(index) => groups[*index].1.push(pid),
                None => {
                    by_key.insert(key.clone(), groups.len());
                    groups.push((Some(key), vec![pid]));
                }
            },
            // 读不到 ns 链接：无法与其他进程合并，自己成一组。
            None => groups.push((None, vec![pid])),
        }
    }

    for (_, pids) in &mut groups {
        pids.sort_unstable();
        pids.dedup();
    }
    groups.into_iter().map(|(_, pids)| pids).collect()
}

fn network_namespace_key(pid: u32) -> Option<String> {
    fs::read_link(format!("/proc/{pid}/ns/net"))
        .ok()
        .map(|target| target.to_string_lossy().into_owned())
}

fn socket_table_path(pid: u32, table: &str) -> String {
    format!("/proc/{pid}/net/{table}")
}

/// socket inode 在内核里全局唯一：同一个 inode 只保留一次，避免多个 netns 反复计时。
fn push_unique_endpoints(
    target: &mut Vec<ObservedServiceEndpoint>,
    seen_inodes: &mut BTreeSet<String>,
    parsed: Vec<ObservedServiceEndpoint>,
) {
    for endpoint in parsed {
        if seen_inodes.insert(endpoint.socket_inode.clone()) {
            target.push(endpoint);
        }
    }
}

fn map_socket_inodes_to_processes(
    inodes: &BTreeSet<String>,
) -> io::Result<BTreeMap<String, Vec<ProcessSocketOwner>>> {
    let mut inode_pids: BTreeMap<String, BTreeSet<u32>> = BTreeMap::new();
    if inodes.is_empty() {
        return Ok(BTreeMap::new());
    }

    for entry in fs::read_dir("/proc")? {
        let entry = entry?;
        let Some(file_name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        let Ok(pid) = file_name.parse::<u32>() else {
            continue;
        };
        let fd_dir = entry.path().join("fd");
        let fds = match fs::read_dir(fd_dir) {
            Ok(fds) => fds,
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::PermissionDenied | io::ErrorKind::NotFound
                ) =>
            {
                continue;
            }
            Err(err) => return Err(err),
        };
        for fd in fds {
            let fd = match fd {
                Ok(fd) => fd,
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::PermissionDenied | io::ErrorKind::NotFound
                    ) =>
                {
                    continue;
                }
                Err(err) => return Err(err),
            };
            let target = match fs::read_link(fd.path()) {
                Ok(target) => target,
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::PermissionDenied | io::ErrorKind::NotFound
                    ) =>
                {
                    continue;
                }
                Err(err) => return Err(err),
            };
            let Some(inode) = socket_inode_from_link(&target.to_string_lossy()) else {
                continue;
            };
            if inodes.contains(&inode) {
                inode_pids.entry(inode).or_default().insert(pid);
            }
        }
    }

    let mut owner_cache = BTreeMap::new();
    let mut owners = BTreeMap::new();
    for (inode, pids) in inode_pids {
        let socket_owners = pids
            .into_iter()
            .map(|pid| {
                owner_cache
                    .entry(pid)
                    .or_insert_with(|| process_owner(pid))
                    .clone()
            })
            .collect();
        owners.insert(inode, socket_owners);
    }
    Ok(owners)
}

fn process_owner(pid: u32) -> ProcessSocketOwner {
    let cgroup_path = crate::discovery::cgroup::process_cgroup_path(pid);
    ProcessSocketOwner {
        pid,
        process_identity: process_identity(pid).ok().flatten(),
        process_name: process_name(pid),
        container_id: cgroup_path
            .as_deref()
            .and_then(crate::discovery::cgroup::container_id_from_cgroup_path),
        cgroup_path,
    }
}

fn parse_proc_ipv4(value: &str) -> Option<String> {
    let raw = u32::from_str_radix(value, 16).ok()?;
    Some(Ipv4Addr::from(raw.to_le_bytes()).to_string())
}

fn is_unspecified_proc_addr(value: &str) -> bool {
    value.chars().all(|ch| ch == '0')
}

fn parse_proc_ipv6(value: &str) -> Option<String> {
    if value.len() != 32 {
        return None;
    }
    let mut bytes = [0u8; 16];
    for (chunk_idx, chunk) in value.as_bytes().chunks(8).enumerate() {
        let text = std::str::from_utf8(chunk).ok()?;
        let raw = u32::from_str_radix(text, 16).ok()?;
        bytes[chunk_idx * 4..chunk_idx * 4 + 4].copy_from_slice(&raw.to_le_bytes());
    }
    Some(Ipv6Addr::from(bytes).to_string())
}

fn socket_inode_from_link(link: &str) -> Option<String> {
    link.strip_prefix("socket:[")?
        .strip_suffix(']')
        .filter(|inode| !inode.is_empty())
        .map(str::to_string)
}

fn process_name(pid: u32) -> Option<String> {
    fs::read_to_string(format!("/proc/{pid}/comm"))
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

#[cfg(test)]
mod tests {
    use std::io;

    use super::{
        AddressFamily, ObservedServiceEndpoint, SocketTableKind,
        collect_endpoints_across_namespaces, collect_namespace_endpoints, group_network_namespaces,
        is_unspecified_proc_addr, parse_linux_socket_line, parse_proc_ipv4, parse_proc_ipv6,
        push_unique_endpoints, socket_inode_from_link, socket_table_path, sort_endpoints,
    };

    fn endpoint(
        protocol: &str,
        local_ip: &str,
        local_port: u16,
        socket_inode: &str,
    ) -> ObservedServiceEndpoint {
        ObservedServiceEndpoint {
            protocol: protocol.to_string(),
            local_ip: local_ip.to_string(),
            local_port,
            socket_inode: socket_inode.to_string(),
            pid: None,
            process_identity: None,
            process_name: None,
            cgroup_path: None,
            container_id: None,
            owner_count: None,
            binding_confidence: None,
        }
    }

    #[test]
    fn socket_tables_are_read_from_the_process_netns() {
        assert_eq!(socket_table_path(4242, "tcp"), "/proc/4242/net/tcp");
        assert_eq!(socket_table_path(4242, "udp6"), "/proc/4242/net/udp6");
    }

    #[test]
    fn namespace_groups_put_self_first_and_merge_same_namespace() {
        let groups = group_network_namespaces(
            10,
            Some("net:[1]".to_string()),
            vec![
                (20, Some("net:[1]".to_string())),
                (30, Some("net:[2]".to_string())),
                (40, Some("net:[2]".to_string())),
                (50, None),
                (60, None),
            ],
        );

        // 第一组永远是自己的 netns；同 key 的进程按 pid 排序、互为备选。
        assert_eq!(groups[0], vec![10, 20]);
        assert_eq!(groups[1], vec![30, 40]);
        // 读不到 ns 链接的各自成一组。
        assert_eq!(groups[2], vec![50]);
        assert_eq!(groups[3], vec![60]);
    }

    #[test]
    fn namespace_groups_keep_self_even_without_a_readable_key() {
        let groups = group_network_namespaces(7, None, vec![(8, None)]);
        assert_eq!(groups[0], vec![7]);
        assert_eq!(groups[1], vec![8]);
    }

    #[test]
    fn namespace_groups_never_duplicate_the_self_pid() {
        // 枚举 /proc 时也会遇到自己的 pid；它已经在第一组里，不能再加一次。
        let groups = group_network_namespaces(
            10,
            Some("net:[1]".to_string()),
            vec![(10, Some("net:[1]".to_string())), (20, None)],
        );
        assert_eq!(groups, vec![vec![10], vec![20]]);
    }

    #[test]
    fn collect_endpoints_retries_the_next_pid_in_the_same_namespace() {
        // 代表进程可能在枚举与读取之间退出：必须换同 netns 的另一个 pid 再读，
        // 而不是把整个命名空间丢掉（丢掉就等于 Pod 里的监听端口全部消失）。
        let mut tried = Vec::new();
        let endpoints = collect_endpoints_across_namespaces(vec![vec![100, 101]], |pid| {
            tried.push(pid);
            Ok(match pid {
                101 => Some(vec![endpoint("tcp", "0.0.0.0", 8080, "111")]),
                _ => None,
            })
        })
        .unwrap();

        assert_eq!(tried, vec![100, 101]);
        assert_eq!(endpoints.len(), 1);
        assert_eq!(endpoints[0].socket_inode, "111");
    }

    #[test]
    fn collect_endpoints_stops_at_the_first_readable_pid() {
        // 同一个 netns 的进程共享同一套表，读到一次就够了，不必重复扫。
        let mut tried = Vec::new();
        collect_endpoints_across_namespaces(vec![vec![100, 101, 102]], |pid| {
            tried.push(pid);
            Ok(Some(Vec::new()))
        })
        .unwrap();

        assert_eq!(tried, vec![100]);
    }

    #[test]
    fn collect_endpoints_skips_namespaces_that_are_unreadable() {
        // 非 root / hidepid 下整个命名空间都读不了，不能因此让整轮探针失败。
        let endpoints =
            collect_endpoints_across_namespaces(vec![vec![100], vec![200, 201]], |_| Ok(None))
                .unwrap();

        assert!(endpoints.is_empty());
    }

    #[test]
    fn collect_endpoints_dedups_socket_inodes_across_namespaces() {
        // inode 在内核里全局唯一；万一两个 netns 都报同一条，只留一条。
        let endpoints = collect_endpoints_across_namespaces(vec![vec![100], vec![200]], |_| {
            Ok(Some(vec![endpoint("tcp", "0.0.0.0", 8080, "111")]))
        })
        .unwrap();

        assert_eq!(endpoints.len(), 1);
    }

    #[test]
    fn collect_endpoints_propagates_unexpected_read_errors() {
        let err = collect_endpoints_across_namespaces(vec![vec![100]], |_| {
            Err(io::Error::from(io::ErrorKind::InvalidData))
        })
        .unwrap_err();

        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn sort_endpoints_is_reproducible() {
        // /proc 的枚举顺序不稳定，快照必须可复现，否则每次上报都在抖。
        let mut endpoints = vec![
            endpoint("udp", "0.0.0.0", 53, "9"),
            endpoint("tcp", "10.0.0.2", 80, "7"),
            endpoint("tcp", "10.0.0.1", 443, "5"),
            endpoint("tcp", "10.0.0.1", 443, "3"),
        ];

        sort_endpoints(&mut endpoints);

        let order: Vec<_> = endpoints
            .iter()
            .map(|item| {
                (
                    item.protocol.as_str(),
                    item.local_ip.as_str(),
                    item.local_port,
                    item.socket_inode.as_str(),
                )
            })
            .collect();
        assert_eq!(
            order,
            vec![
                ("tcp", "10.0.0.1", 443, "3"),
                ("tcp", "10.0.0.1", 443, "5"),
                ("tcp", "10.0.0.2", 80, "7"),
                ("udp", "0.0.0.0", 53, "9"),
            ]
        );
    }

    #[test]
    fn namespace_endpoints_returns_none_when_no_table_is_readable() {
        for kind in [io::ErrorKind::NotFound, io::ErrorKind::PermissionDenied] {
            let parsed = collect_namespace_endpoints(|_| Err(io::Error::from(kind))).unwrap();
            assert!(parsed.is_none(), "{kind:?} 应该让上层换一个 pid 再试");
        }
    }

    #[test]
    fn namespace_endpoints_keeps_the_tables_it_can_read() {
        // hidepid / 非 root 时常见：tcp 可读、udp 不可读，仍然要拿到 tcp 的监听项。
        let tcp_line = "0: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000 1000 0 12345 1 0000000000000000 100 0 0 10 0";
        let parsed = collect_namespace_endpoints(|table| match table {
            "tcp" => Ok(format!("header\n{tcp_line}\n")),
            _ => Err(io::Error::from(io::ErrorKind::PermissionDenied)),
        })
        .unwrap()
        .expect("只要有一张表读到了就不该返回 None");

        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].protocol, "tcp");
        assert_eq!(parsed[0].local_port, 8080);
    }

    #[test]
    fn namespace_endpoints_treats_an_empty_table_as_readable() {
        // 读到表头但没有任何监听项：这是「读到了」，不该让上层再换 pid 重试。
        let parsed = collect_namespace_endpoints(|_| Ok("header\n".to_string())).unwrap();
        assert_eq!(parsed, Some(Vec::new()));
    }

    #[test]
    fn duplicate_socket_inodes_are_dropped_once() {
        let line = "0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000 1000 0 12345 1 0000000000000000 100 0 0 10 0";
        let endpoint = parse_linux_socket_line(
            line,
            "tcp",
            AddressFamily::Inet4,
            SocketTableKind::TcpListen,
        )
        .unwrap();

        let mut endpoints = Vec::new();
        let mut seen = Default::default();
        push_unique_endpoints(
            &mut endpoints,
            &mut seen,
            vec![endpoint.clone(), endpoint.clone()],
        );
        assert_eq!(endpoints.len(), 1);
        assert_eq!(endpoints[0].socket_inode, "12345");
    }

    #[test]
    fn parses_linux_tcp_listen_line() {
        let line = "0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000 1000 0 12345 1 0000000000000000 100 0 0 10 0";
        let endpoint = parse_linux_socket_line(
            line,
            "tcp",
            AddressFamily::Inet4,
            SocketTableKind::TcpListen,
        )
        .unwrap();

        assert_eq!(endpoint.local_ip, "127.0.0.1");
        assert_eq!(endpoint.local_port, 8080);
        assert_eq!(endpoint.socket_inode, "12345");
    }

    #[test]
    fn ignores_non_listening_tcp_line() {
        let line =
            "0: 0100007F:1F90 0200007F:0050 01 00000000:00000000 00:00000000 00000000 1000 0 12345";

        assert!(
            parse_linux_socket_line(
                line,
                "tcp",
                AddressFamily::Inet4,
                SocketTableKind::TcpListen
            )
            .is_none()
        );
    }

    #[test]
    fn parses_linux_udp_bound_line() {
        let line = "0: 00000000:1F90 00000000:0000 07 00000000:00000000 00:00000000 00000000 1000 0 12346 1 0000000000000000 100 0 0 10 0";
        let endpoint =
            parse_linux_socket_line(line, "udp", AddressFamily::Inet4, SocketTableKind::UdpBound)
                .unwrap();

        assert_eq!(endpoint.protocol, "udp");
        assert_eq!(endpoint.local_ip, "0.0.0.0");
        assert_eq!(endpoint.local_port, 8080);
        assert_eq!(endpoint.socket_inode, "12346");
    }

    #[test]
    fn ignores_connected_udp_line() {
        let line = "0: 00000000:1F90 0100007F:0035 01 00000000:00000000 00:00000000 00000000 1000 0 12346 1 0000000000000000 100 0 0 10 0";

        assert!(
            parse_linux_socket_line(line, "udp", AddressFamily::Inet4, SocketTableKind::UdpBound)
                .is_none()
        );
    }

    #[test]
    fn parses_proc_addresses_and_socket_links() {
        assert_eq!(parse_proc_ipv4("0100007F"), Some("127.0.0.1".to_string()));
        assert_eq!(
            parse_proc_ipv6("00000000000000000000000001000000"),
            Some("::1".to_string())
        );
        assert_eq!(
            socket_inode_from_link("socket:[12345]"),
            Some("12345".to_string())
        );
        assert!(is_unspecified_proc_addr("00000000"));
        assert!(is_unspecified_proc_addr("00000000000000000000000000000000"));
        assert!(!is_unspecified_proc_addr(
            "00000000000000000000000000000001"
        ));
    }
}

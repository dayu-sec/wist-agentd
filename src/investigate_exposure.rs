//! 暴露面（`wist-agentd investigate exposure`）：**这台机器此刻在等谁连进来**。
//!
//! 只答属性，不答行为：监听 socket 是机器的一种**状态**，一次枚举就是全集；而"它往外连了谁"
//! 是行为，只有连续观测才准，归采集面（且我们已经明确不建这种"有结构性缺口"的采集面）。
//!
//! 这题刻意**不做安全判定**（`EVIDENCE_ONLY_TOPICS`）：`0.0.0.0:8080` 是好是坏，取决于这台
//! 机器该不该有它、以及它前面有没有反代/安全组 —— 主机只看得见绑定地址，看不见可访问性。
//! 所以它给证据，判定留给中心的 join：`listeners × software(漏洞) × 拓扑(是否真对外)`。
//!
//! 三条边界：
//!
//! 1. **只读** `/proc/net/tcp{,6}` / `udp{,6}` + `/proc/<pid>/fd`，不 exec `ss`/`netstat`。
//! 2. **只做快照**：没有观察窗口。短连接看不到，这一点必须写在报告的 `limits` 里。
//! 3. **容器 netns 不覆盖**：宿主只看得见自己的 netns；有容器运行时就把这条认知写出来，
//!    否则"没看到 8080"会被读成"容器没开 8080"。

#![cfg_attr(any(windows, target_os = "macos"), allow(dead_code))]

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::path::Path;

use crate::config::agent_config::AgentConfig;
use crate::doctor::Status;
use crate::exposure_extended_fact::ExposureScanOutcome;
use crate::investigate::{Finding, InvestigateRequest, Row, running_as_root};
use crate::investigate_probe::{Tally, truncate_rows};
use crate::sys_sockets::{self, Socket};
use wist_contracts::extended_fact::ExposureListenerFact;

pub(crate) fn investigate(
    request: &InvestigateRequest,
    _config: Option<&AgentConfig>,
) -> Result<ExposureScanOutcome, String> {
    if !cfg!(target_os = "linux") {
        return Err("exposure 调查暂只支持 Linux（macOS 需要 netstat/sysctl 的只读白名单）".into());
    }
    let (finding, listeners) = listeners_finding(request.top);
    Ok(ExposureScanOutcome {
        findings: vec![finding],
        listeners,
    })
}

#[derive(Debug, Clone)]
struct Listener {
    proto: String,
    addr: String,
    port: u16,
    uid: u32,
    pids: BTreeSet<u32>,
    names: BTreeSet<String>,
}

/// 监听扫描是否完整：任一来源读不到，或套接字表有行解析失败，
/// 都不能把「没看到」当成「没有」；reachability 层据此跳过灯塔认领（写 `unknown`）。
fn listener_scan_status(
    unreadable: usize,
    unparsable: usize,
) -> (Status, &'static str, &'static str) {
    if unreadable > 0 || unparsable > 0 {
        (
            Status::Unknown,
            "监听端口可能不完整",
            "Listening ports may be incomplete",
        )
    } else {
        (Status::Ok, "监听端口已列出", "Listening ports listed")
    }
}

/// 从完整监听集合里取可测端口：TCP IPv4、非 loopback、去重保序。
fn discovered_tcp_ports(listeners: &[Listener]) -> Vec<u16> {
    let mut ports: Vec<u16> = Vec::new();
    for listener in listeners {
        if !listener.proto.eq_ignore_ascii_case("tcp") {
            continue;
        }
        let Ok(ip) = listener.addr.parse::<Ipv4Addr>() else {
            continue;
        };
        if ip.is_loopback() || listener.port == 0 || ports.contains(&listener.port) {
            continue;
        }
        ports.push(listener.port);
    }
    ports
}

fn listeners_finding(top: usize) -> (Finding, Vec<ExposureListenerFact>) {
    let mut tally = Tally::default();
    let mut sockets: Vec<Socket> = Vec::new();
    let mut unreadable = 0usize;
    let mut unparsable = 0usize;
    for (path, proto) in sys_sockets::SOURCES {
        match tally.read(Path::new(path)) {
            Some(text) => {
                let table = sys_sockets::parse_proc_net(&text, proto);
                sockets.extend(table.sockets);
                unparsable += table.unparsable;
            }
            None => unreadable += 1,
        }
    }
    if sockets.is_empty() && unreadable == 4 {
        return (
            Finding::new(
                "exposure.listeners",
                Status::Unknown,
                "无法读取套接字表",
                "/proc/net/tcp{,6} 与 udp{,6} 都不可读",
            )
            .title_en("Unable to read socket tables")
            .detail_en("/proc/net/tcp{,6} and udp{,6} are both unreadable")
            .coverage(tally.coverage())
            .limit_en(
                "本机可能是受限容器（/proc/net 被隐藏）",
                "The host may be a restricted container (/proc/net is hidden)",
            ),
            Vec::new(),
        );
    }

    let root = running_as_root();
    let (owners, owners_truncated) = if root {
        sys_sockets::socket_owners(sys_sockets::MAX_FDS, None)
    } else {
        (BTreeMap::new(), false)
    };

    // 聚合：同一个 (proto, 地址, 端口, uid) 下的多个 socket（SO_REUSEPORT）算一行。
    let mut grouped: BTreeMap<(String, String, u16, u32), Listener> = BTreeMap::new();
    let mut skipped = 0usize;
    for socket in sockets {
        // UDP 没有 LISTEN 状态（未连接 socket 显示 07），所以只对 TCP 过滤状态。
        if socket.proto.starts_with("tcp") && socket.state != "0A" {
            continue;
        }
        if socket.inode == 0 {
            // 内核内部 socket（如 ICMP），没有可归属的进程。
            skipped += 1;
            continue;
        }
        let key = (
            socket.proto.clone(),
            socket.addr.clone(),
            socket.port,
            socket.uid,
        );
        let entry = grouped.entry(key).or_insert_with(|| Listener {
            proto: socket.proto.clone(),
            addr: socket.addr.clone(),
            port: socket.port,
            uid: socket.uid,
            pids: BTreeSet::new(),
            names: BTreeSet::new(),
        });
        if let Some((pid, name)) = owners.get(&socket.inode) {
            entry.pids.insert(*pid);
            if !name.is_empty() {
                entry.names.insert(name.clone());
            }
        }
    }

    let mut listeners: Vec<Listener> = grouped.into_values().collect();
    // 对外的排前面：`all` → `specific` → `loopback`。
    listeners.sort_by_key(|listener| {
        (
            sys_sockets::scope_rank(&listener.addr),
            listener.port,
            listener.proto.clone(),
            listener.addr.clone(),
        )
    });

    // 发现到的可测端口：从**完整**监听集合算（不受 `top` 展示截断影响）。
    let discovered_ports = discovered_tcp_ports(&listeners);
    // 扩展事实的监听条目也从**完整**集合算（与报告 `rows` 截断无关）。
    let listener_facts: Vec<ExposureListenerFact> = listeners
        .iter()
        .map(|listener| ExposureListenerFact {
            proto: listener.proto.clone(),
            address: listener.addr.clone(),
            port: listener.port,
            bind_scope: sys_sockets::bind_scope(&listener.addr).to_string(),
            uid: Some(listener.uid),
            pids: listener.pids.iter().copied().collect(),
            process_names: listener.names.iter().cloned().collect(),
        })
        .collect();
    let mut public = 0usize;
    let mut rows: Vec<Row> = Vec::new();
    for listener in &listeners {
        let scope = sys_sockets::bind_scope(&listener.addr);
        if scope == "all" {
            public += 1;
        }
        let mut note = scope.to_string();
        let mut note_en = scope.to_string();
        if !listener.names.is_empty() {
            let names = listener
                .names
                .iter()
                .cloned()
                .collect::<Vec<_>>()
                .join(", ");
            note.push('；');
            note.push_str(&names);
            note_en.push_str("; ");
            note_en.push_str(&names);
        } else if !root {
            note.push_str("；属主不可见（非 root）");
            note_en.push_str("; owner not visible (non-root)");
        }
        rows.push(
            Row::new(
                format!("{}:{}", listener.addr, listener.port),
                format!("{} / uid {}", listener.proto, listener.uid),
                note,
            )
            .note_en(note_en),
        );
    }
    let (rows, omitted) = truncate_rows(rows, top);

    let mut detail = format!(
        "监听套接字 {} 个；绑定全部地址（0.0.0.0 / ::）{} 个",
        listeners.len(),
        public
    );
    let mut detail_en = format!(
        "{} listening sockets; {} bound to all addresses (0.0.0.0 / ::)",
        listeners.len(),
        public
    );
    if omitted > 0 {
        let _ = std::fmt::Write::write_fmt(&mut detail, format_args!("；另有 {omitted} 条未列出"));
        let _ =
            std::fmt::Write::write_fmt(&mut detail_en, format_args!("; {omitted} more not listed"));
    }
    if unreadable > 0 {
        let _ =
            std::fmt::Write::write_fmt(&mut detail, format_args!("；{unreadable} 个来源不可读"));
        let _ = std::fmt::Write::write_fmt(
            &mut detail_en,
            format_args!("; {unreadable} sources unreadable"),
        );
    }
    if unparsable > 0 {
        let _ = std::fmt::Write::write_fmt(
            &mut detail,
            format_args!("；{unparsable} 行套接字表结构不认识"),
        );
        let _ = std::fmt::Write::write_fmt(
            &mut detail_en,
            format_args!("; {unparsable} socket table rows unrecognized"),
        );
    }

    let coverage = crate::investigate::Coverage::new(
        tally.checked,
        if root { 0 } else { 1 },
        skipped + tally.skipped + usize::from(owners_truncated),
    );
    let (status, title, title_en) = listener_scan_status(unreadable, unparsable);
    let mut finding = Finding::new("exposure.listeners", status, title, detail)
        .title_en(title_en)
        .detail_en(detail_en)
        .rows(rows)
        .with_discovered_ports(discovered_ports)
        .coverage(coverage)
        .limit_en(
            "这是一次快照：生命周期短于一次读取的连接不会出现在报告里",
            "This is a snapshot: connections shorter than one read may not appear in the report",
        )
        .limit_en(
            "只覆盖 agent 所在 netns；容器里的监听端口不在本报告里",
            "Covers only the netns of the agent; listening ports inside containers are not included",
        );

    if !root {
        finding = finding.limit_en(
            "非 root：端口可见，但属主（pid/进程名）不可见 —— 以 root 重跑才完整",
            "Non-root: ports are visible, but owners (pid/process name) are hidden — rerun as root for the full result",
        );
    }
    if owners_truncated {
        // “预算用完”必须说出来：否则这张表看起来像“所有端口都归好属了”。
        finding = finding.limit_en(
            format!(
                "进程表超过扫描预算（{} 个 fd）：部分端口没有属主",
                sys_sockets::MAX_FDS
            ),
            format!(
                "Process table exceeded the scan budget ({} fds): some ports have no owner",
                sys_sockets::MAX_FDS
            ),
        );
    }
    if unparsable > 0 {
        finding = finding.limit_en(
            format!(
                "套接字表有 {unparsable} 行结构不认识（内核格式变了？），已跳过 —— 监听端口可能不止这些"
            ),
            format!(
                "Socket table has {unparsable} unrecognized rows (kernel format changed?); skipped — there may be more listening ports"
            ),
        );
    }
    if Path::new("/var/run/docker.sock").exists()
        || Path::new("/run/containerd/containerd.sock").exists()
    {
        finding = finding.limit_en(
            "本机有容器运行时：宿主 netns 之外的端口需要另行检查（container 题）",
            "A container runtime is present on this host: ports outside the host netns must be checked separately (container topic)",
        );
    }
    let finding = finding
        .hint("绑定 `0.0.0.0` / `::` 只说明本机在听；是否真的对外取决于反代、安全组与拓扑")
        .hint_en("Binding `0.0.0.0` / `::` only means the host is listening; actual external reachability depends on reverse proxy, security groups, and topology");
    (finding, listener_facts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partial_socket_table_marks_listeners_unknown() {
        assert_eq!(
            listener_scan_status(0, 0),
            (Status::Ok, "监听端口已列出", "Listening ports listed")
        );
        assert_eq!(listener_scan_status(1, 0).0, Status::Unknown);
        assert_eq!(listener_scan_status(0, 1).0, Status::Unknown);
    }
}

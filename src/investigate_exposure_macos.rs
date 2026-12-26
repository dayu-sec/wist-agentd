//! 暴露面（macOS）：**此刻有谁在等连接**。
//!
//! 与 Linux / Windows 版同一题（`exposure`，证据型、不做安全判定）：
//!
//! | 节 | 来源 |
//! |---|---|
//! | `exposure.listeners` | `discovery::endpoint::discover_service_endpoints()`（libproc 逐进程读 socket fd，只取 LISTEN / 已绑定 UDP） |
//!
//! 边界（写进 limits，不假装覆盖）：
//! - 快照一次；生命周期短于一次枚举的连接看不到；
//! - 只看 macOS 宿主上的进程；容器 / 虚拟机（Docker Desktop / OrbStack 等）里的监听不在本报告；
//! - 非 root 只能读到当前用户的进程 fd：枚举结果可能不全，不能读成「没有监听」。

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use crate::discovery::endpoint::{ObservedServiceEndpoint, discover_service_endpoints};
use crate::doctor::Status;
use crate::exposure_extended_fact::ExposureScanOutcome;
use crate::investigate::{Coverage, Finding, InvestigateRequest, Row, running_as_root};
use crate::sys_sockets;
use wist_contracts::extended_fact::ExposureListenerFact;

pub(crate) fn investigate(
    request: &InvestigateRequest,
    _config: Option<&crate::config::agent_config::AgentConfig>,
) -> Result<ExposureScanOutcome, String> {
    let limit = request.top.max(1);
    let (finding, listeners) = listeners_finding(limit);
    Ok(ExposureScanOutcome {
        findings: vec![finding],
        listeners,
    })
}

fn listeners_finding(limit: usize) -> (Finding, Vec<ExposureListenerFact>) {
    match discover_service_endpoints() {
        Ok(endpoints) => listeners_finding_from(endpoints, limit, running_as_root()),
        Err(err) => (
            Finding::new(
                "exposure.listeners",
                Status::Unknown,
                "无法读取监听端口",
                format!("endpoint discovery: {err}"),
            )
            .coverage(Coverage::new(0, if running_as_root() { 0 } else { 1 }, 0))
            .limit("macOS 上用 libproc 逐进程读取 socket fd；读不到时不会当作「没有监听」")
            .limit("非 root：只能看到当前用户的进程；以 root 重跑才完整"),
            Vec::new(),
        ),
    }
}

/// 把端点列表聚合/排序/截断成 `exposure.listeners` 节（纯逻辑，可单测）。
///
/// 聚合口径与 Linux 版一致：同一 `(proto, 地址, 端口)` 下的多个进程算一行。
fn listeners_finding_from(
    endpoints: Vec<ObservedServiceEndpoint>,
    limit: usize,
    root: bool,
) -> (Finding, Vec<ExposureListenerFact>) {
    struct Listener {
        proto: String,
        addr: String,
        port: u16,
        pids: BTreeSet<u32>,
        names: BTreeSet<String>,
    }

    let mut grouped: BTreeMap<(u8, u16, String, String), Listener> = BTreeMap::new();
    for endpoint in &endpoints {
        let key = (
            sys_sockets::scope_rank(&endpoint.local_ip),
            endpoint.local_port,
            endpoint.protocol.clone(),
            endpoint.local_ip.clone(),
        );
        let entry = grouped.entry(key).or_insert_with(|| Listener {
            proto: endpoint.protocol.clone(),
            addr: endpoint.local_ip.clone(),
            port: endpoint.local_port,
            pids: BTreeSet::new(),
            names: BTreeSet::new(),
        });
        if let Some(pid) = endpoint.pid {
            entry.pids.insert(pid);
        }
        if let Some(name) = endpoint.process_name.as_deref() {
            let name = name.rsplit('/').next().unwrap_or(name).trim();
            if !name.is_empty() {
                entry.names.insert(name.to_string());
            }
        }
    }

    let listeners: Vec<Listener> = grouped.into_values().collect();
    let total = listeners.len();
    let listener_facts: Vec<ExposureListenerFact> = listeners
        .iter()
        .map(|listener| ExposureListenerFact {
            proto: listener.proto.clone(),
            address: listener.addr.clone(),
            port: listener.port,
            bind_scope: sys_sockets::bind_scope(&listener.addr).to_string(),
            uid: None,
            pids: listener.pids.iter().copied().collect(),
            process_names: listener.names.iter().cloned().collect(),
        })
        .collect();
    let public = listeners
        .iter()
        .filter(|listener| sys_sockets::bind_scope(&listener.addr) == "all")
        .count();

    let mut rows: Vec<Row> = Vec::with_capacity(total);
    for listener in &listeners {
        let scope = sys_sockets::bind_scope(&listener.addr);
        let mut note = scope.to_string();
        if !listener.names.is_empty() {
            note.push('；');
            note.push_str(
                &listener
                    .names
                    .iter()
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", "),
            );
        } else if !listener.pids.is_empty() {
            note.push_str("；pid ");
            note.push_str(
                &listener
                    .pids
                    .iter()
                    .map(u32::to_string)
                    .collect::<Vec<_>>()
                    .join(", "),
            );
        } else if !root {
            note.push_str("；属主不可见（非 root）");
        }
        rows.push(Row::new(
            format!("{}:{}", listener.addr, listener.port),
            listener.proto.clone(),
            note,
        ));
    }
    let (rows, omitted) = crate::investigate_probe::truncate_rows(rows, limit);

    let mut detail = format!(
        "监听套接字 {} 个；绑定全部地址（0.0.0.0 / ::）{} 个",
        total, public
    );
    if omitted > 0 {
        let _ = std::fmt::Write::write_fmt(&mut detail, format_args!("；另有 {omitted} 条未列出"));
    }

    // 非 root 下 libproc 读不到其他用户的进程 fd：非 root 的枚举永远是不完整的，
    // 既不能把空结果当作「没有监听」，也不能把可见的部分当作完整发现集合去认领灯塔。
    let (status, title) = if !root {
        if total == 0 {
            (Status::Unknown, "没有枚举到监听端口（非 root，结果不完整）")
        } else {
            (Status::Unknown, "监听端口枚举不完整（非 root）")
        }
    } else {
        (Status::Ok, "监听端口已列出")
    };

    // 发现到的可测端口：从**完整**监听集合算（不受 `top` 展示截断影响）。
    let discovered_ports: Vec<u16> = {
        let mut ports: Vec<u16> = Vec::new();
        for listener in &listeners {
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
    };
    let coverage = Coverage::new(endpoints.len(), if root { 0 } else { 1 }, 0);
    let mut finding = Finding::new("exposure.listeners", status, title, detail)
        .rows(rows)
        .with_discovered_ports(discovered_ports)
        .coverage(coverage)
        .limit("这是一次快照：生命周期短于一次枚举的连接不会出现在报告里")
        .limit("只覆盖 macOS 宿主上的进程；容器 / 虚拟机里的监听端口不在本报告里");
    if !root {
        finding = finding
            .limit("非 root：只能看到当前用户的进程，监听端口可能不全 —— 以 root 重跑才完整");
    }
    if std::path::Path::new("/var/run/docker.sock").exists() {
        finding = finding
            .limit("本机有容器运行时：容器 / 虚拟机 netns 里的端口需要另行检查（container 题）");
    }
    let finding =
        finding.hint("绑定 `0.0.0.0` / `::` 只说明本机在听；是否真的对外取决于反代、安全组与拓扑");
    (finding, listener_facts)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn endpoint(
        protocol: &str,
        local_ip: &str,
        local_port: u16,
        pid: Option<u32>,
        process_name: Option<&str>,
    ) -> ObservedServiceEndpoint {
        ObservedServiceEndpoint {
            protocol: protocol.to_string(),
            local_ip: local_ip.to_string(),
            local_port,
            socket_inode: format!("{}:{}", pid.unwrap_or(0), local_port),
            pid,
            process_identity: None,
            process_name: process_name.map(str::to_string),
            cgroup_path: None,
            container_id: None,
            owner_count: Some(1),
            binding_confidence: Some("single_owner".to_string()),
        }
    }

    #[test]
    fn listeners_are_ranked_all_specific_loopback_and_aggregated() {
        let (finding, _) = listeners_finding_from(
            vec![
                endpoint(
                    "tcp",
                    "127.0.0.1",
                    3000,
                    Some(10),
                    Some("/usr/local/bin/dev"),
                ),
                endpoint(
                    "tcp",
                    "192.168.1.10",
                    8080,
                    Some(11),
                    Some("/usr/sbin/nginx"),
                ),
                endpoint("tcp", "0.0.0.0", 443, Some(12), Some("/usr/sbin/nginx")),
                // SO_REUSEPORT 多进程监听同一端点：聚合为一行，两个名字都保留
                endpoint("tcp", "0.0.0.0", 443, Some(13), Some("/usr/sbin/nginx")),
                endpoint(
                    "udp",
                    "0.0.0.0",
                    5353,
                    Some(14),
                    Some("/usr/sbin/mDNSResponder"),
                ),
            ],
            20,
            true,
        );
        assert_eq!(finding.status, Status::Ok);
        let labels: Vec<&str> = finding.rows.iter().map(|row| row.label.as_str()).collect();
        assert_eq!(
            labels,
            vec![
                "0.0.0.0:443",
                "0.0.0.0:5353",
                "192.168.1.10:8080",
                "127.0.0.1:3000"
            ]
        );
        let first = &finding.rows[0];
        assert_eq!(first.value, "tcp");
        assert!(first.note.contains("all"), "{}", first.note);
        assert!(first.note.contains("nginx"), "{}", first.note);
        assert!(
            finding.detail.contains("监听套接字 4 个"),
            "{}",
            finding.detail
        );
        assert!(
            finding.detail.contains("绑定全部地址（0.0.0.0 / ::）2 个"),
            "{}",
            finding.detail
        );
    }

    #[test]
    fn truncation_reports_omitted_rows() {
        let (finding, _) = listeners_finding_from(
            vec![
                endpoint("tcp", "0.0.0.0", 443, Some(1), None),
                endpoint("tcp", "0.0.0.0", 80, Some(2), None),
            ],
            1,
            true,
        );
        assert_eq!(finding.rows.len(), 1);
        assert!(
            finding.detail.contains("另有 1 条未列出"),
            "{}",
            finding.detail
        );
    }

    #[test]
    fn non_root_empty_listeners_is_unknown_not_empty() {
        let (finding, _) = listeners_finding_from(Vec::new(), 20, false);
        assert_eq!(finding.status, Status::Unknown);
        assert!(
            finding.detail.contains("监听套接字 0 个"),
            "{}",
            finding.detail
        );
        assert!(
            finding.limits.iter().any(|limit| limit.contains("非 root")),
            "{:?}",
            finding.limits
        );
    }

    #[test]
    fn non_root_partial_listeners_is_unknown_not_ok() {
        let (finding, _) = listeners_finding_from(
            vec![
                endpoint("tcp", "0.0.0.0", 443, Some(1), None),
                endpoint("tcp", "0.0.0.0", 80, Some(2), None),
            ],
            20,
            false,
        );
        assert_eq!(finding.status, Status::Unknown);
        assert!(finding.title.contains("非 root"), "{}", finding.title);
    }

    #[test]
    fn root_empty_listeners_is_ok() {
        let (finding, _) = listeners_finding_from(Vec::new(), 20, true);
        assert_eq!(finding.status, Status::Ok);
        assert_eq!(finding.rows.len(), 0);
    }
}

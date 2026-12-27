//! Runtime service endpoint discovery probe.

use std::collections::BTreeMap;
#[cfg(any(windows, test))]
use std::collections::BTreeSet;

#[cfg(target_os = "linux")]
mod endpoint_linux;
#[cfg(target_os = "macos")]
mod endpoint_macos;
#[cfg(windows)]
mod endpoint_windows;

use wist_contracts::discovery::{DiscoveredResource, DiscoveredTarget, DiscoveryOrigin};
use wist_shared::time::now_rfc3339;

use super::host::default_host_id;
use super::{DiscoveryError, DiscoveryProbe, DiscoverySourceKind, ProbeOutput};

#[derive(::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Discovery", module = "Discovery.Probe")]
pub struct EndpointDiscoveryProbe;

impl DiscoveryProbe for EndpointDiscoveryProbe {
    fn name(&self) -> &'static str {
        "endpoint"
    }

    fn source(&self) -> DiscoverySourceKind {
        DiscoverySourceKind::LocalRuntime
    }

    fn refresh_interval(&self) -> std::time::Duration {
        // 这是**内建默认值**：与策展数据 `wist-knowledge/aspect-policies.toml` 里的
        // `default_interval_seconds` 同值，只在拿不到平台下发的策略表（断网 / 网关未配表）时生效。
        // 拿得到表就由表盖过（见 `DiscoveryRuntime` 的到期判定）；改策展值不必改这里。

        std::time::Duration::from_secs(300)
    }

    fn refresh(&self, _now: std::time::SystemTime) -> Result<ProbeOutput, DiscoveryError> {
        let discovered_at = now_rfc3339();
        let host_id = default_host_id();
        let source = self.source().as_str().to_string();
        let observed_at = discovered_at.clone();
        let origin_id = format!("{}:{}:{}", source, self.name(), observed_at);
        let endpoints = discover_service_endpoints().map_err(|err| {
            super::probe_failed(
                self.name(),
                self.source(),
                format!("endpoint discovery failed: {err}"),
            )
        })?;

        let mut resources = Vec::with_capacity(endpoints.len());
        let mut targets = Vec::with_capacity(endpoints.len());
        for endpoint in endpoints {
            let resource_id = endpoint.resource_id(&host_id);
            let attrs = endpoint.attributes(&host_id);

            resources.push(DiscoveredResource {
                resource_id: resource_id.clone(),
                kind: "service_endpoint".to_string(),
                origin_idx: 0,
                attributes: attrs.clone(),
                discovered_at: discovered_at.clone(),
                last_seen_at: discovered_at.clone(),
                health: "healthy".to_string(),
                source: self.name().to_string(),
            });
            targets.push(DiscoveredTarget {
                target_id: format!("{resource_id}:service_endpoint"),
                kind: "service_endpoint".to_string(),
                origin_idx: 0,
                resource_ref: resource_id,
                execution_hints: attrs,
                state: "active".to_string(),
            });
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
pub(crate) struct ObservedServiceEndpoint {
    pub(crate) protocol: String,
    pub(crate) local_ip: String,
    pub(crate) local_port: u16,
    pub(crate) socket_inode: String,
    pub(crate) pid: Option<u32>,
    pub(crate) process_identity: Option<String>,
    pub(crate) process_name: Option<String>,
    pub(crate) cgroup_path: Option<String>,
    pub(crate) container_id: Option<String>,
    pub(crate) owner_count: Option<usize>,
    pub(crate) binding_confidence: Option<String>,
}

impl ObservedServiceEndpoint {
    fn resource_id(&self, host_id: &str) -> String {
        format!(
            "{host_id}:endpoint:{}:{}:{}:{}",
            self.protocol,
            encode_id_segment(&self.local_ip),
            self.local_port,
            self.socket_inode
        )
    }

    fn process_ref(&self, host_id: &str) -> Option<String> {
        let pid = self.pid?;
        Some(match &self.process_identity {
            Some(identity) => format!("{host_id}:pid:{pid}:{identity}"),
            None => format!("{host_id}:pid:{pid}"),
        })
    }

    fn attributes(&self, host_id: &str) -> BTreeMap<String, String> {
        let mut attrs = BTreeMap::from([
            ("host.id".to_string(), host_id.to_string()),
            ("endpoint.protocol".to_string(), self.protocol.clone()),
            ("endpoint.bind.ip".to_string(), self.local_ip.clone()),
            (
                "endpoint.bind.port".to_string(),
                self.local_port.to_string(),
            ),
            ("socket.inode".to_string(), self.socket_inode.clone()),
        ]);
        if let Some(pid) = self.pid {
            attrs.insert("process.pid".to_string(), pid.to_string());
            attrs.insert(
                "runtime.binding.evidence".to_string(),
                "socket_inode_owner".to_string(),
            );
        }
        if let Some(process_ref) = self.process_ref(host_id) {
            attrs.insert("process.ref".to_string(), process_ref);
        }
        if let Some(identity) = &self.process_identity {
            attrs.insert("process.identity".to_string(), identity.clone());
        }
        if let Some(process_name) = &self.process_name {
            attrs.insert("process.executable.name".to_string(), process_name.clone());
        }
        if let Some(cgroup_path) = &self.cgroup_path {
            attrs.insert("cgroup.path".to_string(), cgroup_path.clone());
        }
        if let Some(container_id) = &self.container_id {
            attrs.insert("container.id".to_string(), container_id.clone());
            attrs.insert("container.ref".to_string(), container_id.clone());
            attrs.insert(
                "runtime.binding.container.evidence".to_string(),
                "process_cgroup".to_string(),
            );
        }
        if let Some(owner_count) = self.owner_count {
            attrs.insert(
                "runtime.binding.owner.count".to_string(),
                owner_count.to_string(),
            );
        }
        if let Some(confidence) = &self.binding_confidence {
            attrs.insert("runtime.binding.confidence".to_string(), confidence.clone());
        }
        attrs
    }
}

fn encode_id_segment(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len() * 2);
    for byte in value.as_bytes() {
        encoded.push_str(&format!("{byte:02x}"));
    }
    encoded
}

#[cfg(target_os = "linux")]
pub(crate) fn discover_service_endpoints() -> std::io::Result<Vec<ObservedServiceEndpoint>> {
    endpoint_linux::discover_service_endpoints()
}

#[cfg(target_os = "macos")]
pub(crate) fn discover_service_endpoints() -> std::io::Result<Vec<ObservedServiceEndpoint>> {
    endpoint_macos::discover_service_endpoints()
}

#[cfg(windows)]
pub(crate) fn discover_service_endpoints() -> std::io::Result<Vec<ObservedServiceEndpoint>> {
    // Windows 的端点表直接给 PID；"同一 (proto, ip, port) 有几个所有者"由这里统一判，
    // 与 Linux 的 `shared_socket` 口径保持一致。
    let mut endpoints = apply_owner_groups(endpoint_windows::discover()?);
    // 回填进程身份：`process.ref` 是**精确 join 键**，少了 `:{start_time}` 就指不到
    // 进程资源（Linux / macOS 两个面也是用与进程侧同一份令牌）。
    if endpoints.iter().any(|endpoint| endpoint.pid.is_some()) {
        let identities = crate::discovery::process::process_identities_by_pid();
        apply_process_identities(&mut endpoints, &identities);
    }
    Ok(endpoints)
}

/// 把进程身份回填到端点上。
///
/// 抽成与平台无关的纯函数：Windows 是唯一需要"后置回填"的平台（它的端点表直接给 PID，
/// 不像 Linux/macOS 那样能当场拿到身份），而这段逻辑本身可以跨平台验证。
#[cfg(any(windows, test))]
fn apply_process_identities(
    endpoints: &mut [ObservedServiceEndpoint],
    identities: &std::collections::BTreeMap<u32, (Option<String>, Option<String>)>,
) {
    for endpoint in endpoints {
        let Some(pid) = endpoint.pid else {
            continue;
        };
        if let Some((identity, name)) = identities.get(&pid) {
            endpoint.process_identity = identity.clone();
            endpoint.process_name = name.clone();
        }
    }
}

#[cfg(all(not(unix), not(windows)))]
pub(crate) fn discover_service_endpoints() -> std::io::Result<Vec<ObservedServiceEndpoint>> {
    // 既没有 `/proc`、也没有 libproc，也没有 IP Helper 的平台：诚实空集。
    Ok(Vec::new())
}

/// 按 `(协议, 本机地址, 端口)` 分组，给每条端点标"几个进程在听"和置信度。
///
/// * `single_owner`：唯一所有者，归属可信；
/// * `shared_socket`：多进程 bind 同一端口（Windows 上 `SO_REUSEADDR` 很常见），
///   调用方必须把多个候选都当"可能的服务"，不能只取第一条。
///
/// `pid` 未知（0）的端点不猜：`owner_count` / `binding_confidence` 留空。
#[cfg(any(windows, test))]
pub(super) fn apply_owner_groups(
    endpoints: Vec<ObservedServiceEndpoint>,
) -> Vec<ObservedServiceEndpoint> {
    // 同一进程可以用 `SO_REUSEADDR` 在同一个 (协议, 地址, 端口) 上开多个 socket
    // （mDNS 的 5353 很典型）。对资产来说这是**一个**端点，先按资源身份去重，
    // 否则同一个 resource_id 会在快照里出现多次。
    let mut seen: BTreeSet<(String, String, u16, String)> = BTreeSet::new();
    let endpoints: Vec<_> = endpoints
        .into_iter()
        .filter(|endpoint| {
            seen.insert((
                endpoint.protocol.clone(),
                endpoint.local_ip.clone(),
                endpoint.local_port,
                endpoint.socket_inode.clone(),
            ))
        })
        .collect();

    let mut owners: BTreeMap<(String, String, u16), BTreeSet<u32>> = BTreeMap::new();
    for endpoint in &endpoints {
        if let Some(pid) = endpoint.pid {
            owners
                .entry((
                    endpoint.protocol.clone(),
                    endpoint.local_ip.clone(),
                    endpoint.local_port,
                ))
                .or_default()
                .insert(pid);
        }
    }
    endpoints
        .into_iter()
        .map(|mut endpoint| {
            let Some(pid) = endpoint.pid else {
                return endpoint;
            };
            let key = (
                endpoint.protocol.clone(),
                endpoint.local_ip.clone(),
                endpoint.local_port,
            );
            let count = owners.get(&key).map(BTreeSet::len).unwrap_or(1);
            endpoint.owner_count = Some(count);
            endpoint.binding_confidence = Some(
                if count == 1 {
                    "single_owner"
                } else {
                    "shared_socket"
                }
                .to_string(),
            );
            let _ = pid;
            endpoint
        })
        .collect()
}

/// 单个 pid 的 TCP 监听端点（地址, 端口）—— 给数据库自探用。
///
/// Linux 上**不**走这条：容器的端口在**它自己的 netns** 里，宿主的端点表看不到；
/// 那边用 `/proc/<pid>/net/tcp`（见 `db_source.rs`）。macOS 没有 netns，
/// 一个进程在宿主机上听的端口就是 libproc 报的那些。
#[cfg(target_os = "macos")]
pub(crate) fn listening_tcp_for_pid(pid: u32) -> Vec<(String, u16)> {
    endpoint_macos::listening_tcp_for_pid(pid)
}

#[cfg(test)]
mod tests {
    use super::ObservedServiceEndpoint;
    #[cfg(any(windows, test))]
    use super::apply_owner_groups;
    #[cfg(any(windows, test))]
    use super::apply_process_identities;

    fn endpoint_with_pid(pid: Option<u32>) -> ObservedServiceEndpoint {
        ObservedServiceEndpoint {
            protocol: "tcp".to_string(),
            local_ip: "0.0.0.0".to_string(),
            local_port: 8080,
            socket_inode: format!("pid:{}", pid.unwrap_or(0)),
            pid,
            process_identity: None,
            process_name: None,
            cgroup_path: None,
            container_id: None,
            owner_count: None,
            binding_confidence: None,
        }
    }

    #[test]
    fn windows_process_identity_backfill_keeps_the_join_key_shape() {
        // Windows 端点表只给 PID：身份必须回填成与进程资源**同一个**令牌，
        // 否则 `process.ref`（`{host}:pid:{pid}:{identity}`）永远 join 不上进程。
        let mut endpoints = vec![
            endpoint_with_pid(Some(42)),
            endpoint_with_pid(Some(43)),
            endpoint_with_pid(None),
        ];
        let identities = std::collections::BTreeMap::from([
            (
                42u32,
                (Some("1700000000".to_string()), Some("nginx".to_string())),
            ),
            // 启动时间读不到（`start_time == 0`）→ 令牌为 None，与进程侧同一口径。
            (43u32, (None, Some("svchost".to_string()))),
        ]);

        apply_process_identities(&mut endpoints, &identities);

        assert_eq!(endpoints[0].process_identity.as_deref(), Some("1700000000"));
        assert_eq!(endpoints[0].process_name.as_deref(), Some("nginx"));
        assert_eq!(
            endpoints[0].process_ref("host-a").as_deref(),
            Some("host-a:pid:42:1700000000")
        );
        // 令牌缺失时与进程资源 ID 的无身份形态一致（`{host}:pid:{pid}`）。
        assert_eq!(endpoints[1].process_identity, None);
        assert_eq!(
            endpoints[1].process_ref("host-a").as_deref(),
            Some("host-a:pid:43")
        );
        assert_eq!(endpoints[2].process_ref("host-a"), None);
    }

    #[test]
    fn endpoint_resource_id_contains_socket_identity() {
        let endpoint = ObservedServiceEndpoint {
            protocol: "tcp".to_string(),
            local_ip: "127.0.0.1".to_string(),
            local_port: 8080,
            socket_inode: "12345".to_string(),
            pid: Some(42),
            process_identity: Some("linux_proc_start:99".to_string()),
            process_name: Some("demo".to_string()),
            cgroup_path: Some("/kubepods/test".to_string()),
            container_id: Some("container-a".to_string()),
            owner_count: Some(1),
            binding_confidence: Some("single_owner".to_string()),
        };

        assert_eq!(
            endpoint.resource_id("host-1"),
            "host-1:endpoint:tcp:3132372e302e302e31:8080:12345"
        );
        assert_eq!(
            endpoint.process_ref("host-1").as_deref(),
            Some("host-1:pid:42:linux_proc_start:99")
        );
    }

    #[test]
    fn endpoint_resource_id_encodes_ipv6_address() {
        let endpoint = ObservedServiceEndpoint {
            protocol: "tcp".to_string(),
            local_ip: "::1".to_string(),
            local_port: 8080,
            socket_inode: "12345".to_string(),
            pid: None,
            process_identity: None,
            process_name: None,
            cgroup_path: None,
            container_id: None,
            owner_count: None,
            binding_confidence: None,
        };

        assert_eq!(
            endpoint.resource_id("host-1"),
            "host-1:endpoint:tcp:3a3a31:8080:12345"
        );
    }

    #[test]
    fn endpoint_attributes_include_runtime_binding_evidence() {
        let endpoint = ObservedServiceEndpoint {
            protocol: "tcp".to_string(),
            local_ip: "127.0.0.1".to_string(),
            local_port: 8080,
            socket_inode: "12345".to_string(),
            pid: Some(42),
            process_identity: Some("linux_proc_start:99".to_string()),
            process_name: Some("demo".to_string()),
            cgroup_path: Some("/kubepods/test".to_string()),
            container_id: Some("container-a".to_string()),
            owner_count: Some(2),
            binding_confidence: Some("shared_socket".to_string()),
        };

        let attrs = endpoint.attributes("host-1");
        assert_eq!(
            attrs.get("runtime.binding.evidence").map(String::as_str),
            Some("socket_inode_owner")
        );
        assert_eq!(
            attrs
                .get("runtime.binding.container.evidence")
                .map(String::as_str),
            Some("process_cgroup")
        );
        assert_eq!(
            attrs.get("process.ref").map(String::as_str),
            Some("host-1:pid:42:linux_proc_start:99")
        );
        assert_eq!(
            attrs.get("runtime.binding.owner.count").map(String::as_str),
            Some("2")
        );
        assert_eq!(
            attrs.get("runtime.binding.confidence").map(String::as_str),
            Some("shared_socket")
        );
    }

    fn endpoint_row(
        protocol: &str,
        ip: &str,
        port: u16,
        pid: Option<u32>,
    ) -> ObservedServiceEndpoint {
        ObservedServiceEndpoint {
            protocol: protocol.to_string(),
            local_ip: ip.to_string(),
            local_port: port,
            socket_inode: format!("pid:{}", pid.unwrap_or(0)),
            pid,
            process_identity: None,
            process_name: None,
            cgroup_path: None,
            container_id: None,
            owner_count: None,
            binding_confidence: None,
        }
    }

    #[test]
    fn shared_port_is_marked_shared_socket() {
        let rows = vec![
            endpoint_row("tcp", "0.0.0.0", 8080, Some(100)),
            endpoint_row("tcp", "0.0.0.0", 8080, Some(200)),
            endpoint_row("tcp", "0.0.0.0", 9090, Some(300)),
        ];
        let out = apply_owner_groups(rows);
        assert_eq!(out[0].owner_count, Some(2));
        assert_eq!(out[0].binding_confidence.as_deref(), Some("shared_socket"));
        assert_eq!(out[2].owner_count, Some(1));
        assert_eq!(out[2].binding_confidence.as_deref(), Some("single_owner"));
    }

    #[test]
    fn protocol_and_address_partition_the_owner_groups() {
        // 同端口不同协议、同端口不同地址都不是"共享 socket"——把它们并成一组会
        // 让每台机器都变成 shared_socket，置信度就失去意义。
        let rows = vec![
            endpoint_row("tcp", "0.0.0.0", 53, Some(100)),
            endpoint_row("udp", "0.0.0.0", 53, Some(100)),
            endpoint_row("tcp", "127.0.0.1", 53, Some(200)),
        ];
        let out = apply_owner_groups(rows);
        for endpoint in &out {
            assert_eq!(endpoint.owner_count, Some(1), "{endpoint:?}");
            assert_eq!(endpoint.binding_confidence.as_deref(), Some("single_owner"));
        }
    }

    #[test]
    fn unknown_pid_keeps_binding_fields_empty() {
        // PID 0（系统 / 读不到）不猜：既不说单所有者，也不说共享。
        let out = apply_owner_groups(vec![endpoint_row("tcp", "0.0.0.0", 445, None)]);
        assert_eq!(out[0].owner_count, None);
        assert_eq!(out[0].binding_confidence, None);
    }

    #[test]
    fn one_process_with_several_sockets_on_a_port_is_one_endpoint() {
        // mDNS 这类进程会在同一个 5353 上开多个 socket（SO_REUSEADDR）。
        // 资产视图里它是**一个**端点，快照里不能出现四条同 id 的资源。
        let rows = vec![
            endpoint_row("udp", "0.0.0.0", 5353, Some(14196)),
            endpoint_row("udp", "0.0.0.0", 5353, Some(14196)),
            endpoint_row("udp", "0.0.0.0", 5353, Some(14196)),
        ];
        let out = apply_owner_groups(rows);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].binding_confidence.as_deref(), Some("single_owner"));
    }
}

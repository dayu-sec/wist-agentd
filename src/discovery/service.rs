//! 服务清单发现面（Windows Server v1）。
//!
//! 服务是**独立实体**：有自己的启动类型、账户、可执行路径；而且"服务停了"与
//! "服务对应进程不在"是两件事。所以它单独一个 aspect（`service`），不是 process 的属性。
//!
//! 只在 Windows 上注册；unix 的服务管理器（systemd）由既有的 process 面把
//! `service.unit` 挂在进程上，那是另一种建模，不在这里假装统一。

use std::collections::BTreeMap;

use wist_contracts::discovery::{DiscoveredResource, DiscoveredTarget, DiscoveryOrigin};
use wist_shared::time::now_rfc3339;

use super::host::default_host_id;
use super::{DiscoveryError, DiscoveryProbe, DiscoverySourceKind, ProbeOutput};

#[derive(::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Discovery", module = "Discovery.Probe")]
pub struct ServiceDiscoveryProbe;

impl DiscoveryProbe for ServiceDiscoveryProbe {
    fn name(&self) -> &'static str {
        "service"
    }

    fn source(&self) -> DiscoverySourceKind {
        DiscoverySourceKind::LocalRuntime
    }

    fn refresh_interval(&self) -> std::time::Duration {
        // 服务清单不是分钟级变化的东西；与其它面一样给内建默认值，策略表可覆盖。
        std::time::Duration::from_secs(900)
    }

    fn refresh(&self, _now: std::time::SystemTime) -> Result<ProbeOutput, DiscoveryError> {
        let discovered_at = now_rfc3339();
        let host_id = default_host_id();
        let source = self.source().as_str().to_string();
        let observed_at = discovered_at.clone();
        let origin_id = format!("{}:{}:{}", source, self.name(), observed_at);
        let services = super::service_windows::list_services().map_err(|err| {
            super::probe_failed(
                self.name(),
                self.source(),
                format!("service discovery failed: {err}"),
            )
        })?;

        let mut resources = Vec::with_capacity(services.len());
        let mut targets = Vec::with_capacity(services.len());
        for service in services {
            let resource_id = format!("{host_id}:service:{}", service.name);
            let target_id = format!("{}:service", resource_id);
            let mut attributes = BTreeMap::new();
            attributes.insert("service.name".to_string(), service.name.clone());
            if !service.display_name.is_empty() {
                attributes.insert("service.display_name".to_string(), service.display_name);
            }
            attributes.insert("service.state".to_string(), service.state.to_string());
            if let Some(start_type) = service.start_type {
                attributes.insert("service.start_type".to_string(), start_type.to_string());
            }
            if let Some(path) = service.executable_path {
                if let Some(application) =
                    super::service_windows::application_path(&service.name, Some(path.as_str()))
                {
                    attributes.insert("service.application.path".to_string(), application);
                }
                attributes.insert("service.executable.path".to_string(), path);
            }
            if let Some(account) = service.account {
                attributes.insert("service.account".to_string(), account);
            }
            if let Some(pid) = service.process_id {
                attributes.insert("service.pid".to_string(), pid.to_string());
            }
            if let Some(sid) = &service.account_sid {
                attributes.insert("service.account.sid".to_string(), sid.clone());
            }
            if let Some(status) = service.account_sid_status {
                attributes.insert("service.account.sid_status".to_string(), status.to_string());
            }

            let mut execution_hints = BTreeMap::new();
            execution_hints.insert("service.name".to_string(), service.name.clone());

            resources.push(DiscoveredResource {
                resource_id: resource_id.clone(),
                kind: "service".to_string(),
                origin_idx: 0,
                attributes,
                discovered_at: discovered_at.clone(),
                last_seen_at: discovered_at.clone(),
                health: "healthy".to_string(),
                source: self.name().to_string(),
            });
            targets.push(DiscoveredTarget {
                target_id,
                kind: "service".to_string(),
                origin_idx: 0,
                resource_ref: resource_id,
                execution_hints,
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

#[cfg(test)]
mod tests {
    use super::*;

    /// `service` 方向与 `windows` 平台都必须在契约闭集里，否则网关侧策略挂不上。
    #[test]
    fn the_service_aspect_and_windows_platform_are_in_the_contract_vocabulary() {
        use crate::discovery::DiscoveryProbe;
        assert!(
            wist_contracts::discovery_policy::DISCOVERY_ASPECTS.contains(&"service"),
            "service 不是契约里的方向"
        );
        assert!(
            wist_contracts::discovery_policy::DISCOVERY_PLATFORMS.contains(&"windows"),
            "windows 不在契约的平台闭集里：策略会静默落空"
        );
        assert_eq!(ServiceDiscoveryProbe.name(), "service");
    }

    /// 真机：探针要能产出 service 资源，且属性键齐全。
    #[test]
    fn live_probe_yields_service_resources() {
        let output = ServiceDiscoveryProbe
            .refresh(std::time::SystemTime::now())
            .expect("refresh");
        assert!(!output.resources.is_empty(), "Windows 上不可能没有服务");
        assert_eq!(output.resources.len(), output.targets.len());
        let mut saw_pid = false;
        let mut saw_sid_status = false;
        for resource in &output.resources {
            if let Some(pid) = resource.attributes.get("service.pid") {
                assert!(
                    pid.parse::<u32>().is_ok(),
                    "service.pid must be a PID: {pid}"
                );
                saw_pid = true;
            }
            if let Some(status) = resource.attributes.get("service.account.sid_status") {
                saw_sid_status = true;
                assert!(
                    ["ok", "denied", "failed"].contains(&status.as_str()),
                    "unknown service.account.sid_status: {status}"
                );
                let sid = resource.attributes.get("service.account.sid");
                if status == "ok" {
                    assert!(
                        sid.is_some_and(|sid| sid.starts_with("S-1-")),
                        "ok SID status must carry an S-1-... SID"
                    );
                } else {
                    assert!(sid.is_none(), "failed SID lookup must not carry a SID");
                }
            }
        }
        assert!(saw_pid, "运行中的服务应输出 service.pid");
        assert!(saw_sid_status, "服务探针应输出账户 SID 解析状态");
        for resource in output.resources.iter().take(3) {
            assert_eq!(resource.kind, "service");
            assert!(resource.resource_id.contains(":service:"));
            let state = resource
                .attributes
                .get("service.state")
                .expect("service.state");
            assert!(
                ["running", "stopped", "paused", "unknown", "start_pending"]
                    .contains(&state.as_str()),
                "{state}"
            );
        }
    }
}

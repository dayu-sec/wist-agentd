//! 自启动 / 持久化点面（`autostart`）：**为什么它开机就会自己跑**。
//!
//! 办公终端安全账单里最高价值的一面：攻击者落地之后几乎一定要留一个自启动项
//! （注册表 Run、计划任务、服务、启动文件夹、WMI 订阅、LaunchAgents…）。
//!
//! 当前状态：**探针已注册但采集未实现**，因此每个平台都显式返回 `unobserved`
//! 并带原因。这比"什么都不返回"好得多——网关与页面能区分三个不同的结论：
//!   1. 这个面还没实现（本文件）；
//!   2. 实现了但读不到（权限/被保护）；
//!   3. 实现了、读到了、确实没有自启动项。
//! 只有第三种可以显示成"没有"。

use std::collections::BTreeMap;

use wist_contracts::discovery::DiscoveryOrigin;
use wist_shared::time::now_rfc3339;

use super::host::default_host_id;
use super::{DiscoveryError, DiscoveryProbe, DiscoverySourceKind, ProbeOutput, UnobservedSource};

/// 持久化点变化是人的动作（装软件、被植入），15 分钟一次足够。
const AUTOSTART_INTERVAL: std::time::Duration = std::time::Duration::from_secs(900);

pub(crate) struct AutostartDiscoveryProbe;

impl DiscoveryProbe for AutostartDiscoveryProbe {
    fn name(&self) -> &'static str {
        "autostart"
    }

    fn source(&self) -> DiscoverySourceKind {
        DiscoverySourceKind::LocalRuntime
    }

    fn refresh_interval(&self) -> std::time::Duration {
        AUTOSTART_INTERVAL
    }

    fn refresh(&self, _now: std::time::SystemTime) -> Result<ProbeOutput, DiscoveryError> {
        let now = now_rfc3339();
        let source = self.source();
        let host_id = default_host_id();

        #[cfg(windows)]
        let entries = super::autostart_windows::collect();
        #[cfg(not(windows))]
        let entries: Vec<super::autostart_windows::AutostartEntry> = Vec::new();

        #[cfg(not(windows))]
        {
            return Ok(ProbeOutput {
                probe: self.name().to_string(),
                source,
                refreshed_at: now.clone(),
                origin: DiscoveryOrigin {
                    origin_id: format!("{}:{}:{}", source.as_str(), self.name(), now),
                    probe: self.name().to_string(),
                    source: source.as_str().to_string(),
                    observed_at: now,
                },
                resources: Vec::new(),
                targets: Vec::new(),
                unobserved: vec![UnobservedSource {
                    subject: self.name().to_string(),
                    location: String::new(),
                    detail: "autostart discovery is not implemented on this platform yet"
                        .to_string(),
                }],
            });
        }

        #[cfg(windows)]
        {
            let mut resources = Vec::with_capacity(entries.len());
            let mut targets = Vec::with_capacity(entries.len());
            for entry in entries {
                let key = format!("{}:{}", entry.source, entry.name);
                let resource_id = format!("{host_id}:autostart:{key}");
                let mut attributes = BTreeMap::new();
                attributes.insert("autostart.source".to_string(), entry.source.to_string());
                attributes.insert("autostart.name".to_string(), entry.name.clone());
                if !entry.command.is_empty() {
                    attributes.insert("autostart.command".to_string(), entry.command);
                }
                if let Some(account) = entry.account {
                    attributes.insert("autostart.account".to_string(), account);
                }
                if let Some(enabled) = entry.enabled {
                    // 只有明确知道才写：服务的 disabled、任务的 <Enabled>false</Enabled>
                    attributes.insert("autostart.enabled".to_string(), enabled.to_string());
                }
                resources.push(wist_contracts::discovery::DiscoveredResource {
                    resource_id: resource_id.clone(),
                    kind: "autostart".to_string(),
                    origin_idx: 0,
                    attributes,
                    discovered_at: now.clone(),
                    last_seen_at: now.clone(),
                    health: "healthy".to_string(),
                    source: self.name().to_string(),
                });
                targets.push(wist_contracts::discovery::DiscoveredTarget {
                    target_id: format!("{resource_id}:autostart"),
                    kind: "autostart".to_string(),
                    origin_idx: 0,
                    resource_ref: resource_id,
                    execution_hints: BTreeMap::new(),
                    state: "active".to_string(),
                });
            }
            Ok(ProbeOutput {
                probe: self.name().to_string(),
                source,
                refreshed_at: now.clone(),
                origin: DiscoveryOrigin {
                    origin_id: format!("{}:{}:{}", source.as_str(), self.name(), now),
                    probe: self.name().to_string(),
                    source: source.as_str().to_string(),
                    observed_at: now,
                },
                resources,
                targets,
                unobserved: Vec::new(),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Windows：真采集至少要有自启服务；每条资源的来源/名字/命令行都要成型。
    #[cfg(windows)]
    #[test]
    fn windows_collects_real_autostart_entries() {
        let output = AutostartDiscoveryProbe
            .refresh(std::time::SystemTime::now())
            .expect("probe must not fail");
        assert!(output.unobserved.is_empty());
        assert!(!output.resources.is_empty(), "Windows 上至少要采到自启服务");
        for resource in &output.resources {
            assert_eq!(resource.kind, "autostart");
            assert!(
                [
                    "registry_run",
                    "registry_runonce",
                    "startup_folder",
                    "service",
                    "scheduled_task"
                ]
                .contains(&resource.attributes["autostart.source"].as_str()),
                "来源不是稳定 token: {:?}",
                resource.attributes
            );
            assert!(!resource.attributes["autostart.name"].is_empty());
        }
    }

    /// 非 Windows：明确说"没实现"，不是空集冒充"没有自启动项"。
    #[cfg(not(windows))]
    #[test]
    fn an_unimplemented_face_reports_unobserved_not_empty() {
        let output = AutostartDiscoveryProbe
            .refresh(std::time::SystemTime::now())
            .expect("probe must not fail");
        assert!(output.resources.is_empty());
        assert_eq!(output.unobserved[0].subject, "autostart");
    }
}

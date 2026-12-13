//! 软件清单面（`package`）：**这台机器上装了什么、补到哪个水平**。
//!
//! 契约里早就有这个面（`DISCOVERY_ASPECTS` 里的 `package`），但 agentd 一直没实现——
//! 办公终端的"资产账单"缺的正是它。本模块只做平台分派与资源成形：
//!
//! - Windows → [`super::package_windows`]（Uninstall 注册表三视角 + 系统版本/UBR）；
//! - macOS / Linux → 暂未实现，**明确返回 `unobserved`**（不是空集）。
//!
//! 刷新间隔 1800s：装软件是低频动作，半小时一次足够，也不至于把办公机的 IO 拖起来。

use std::collections::BTreeMap;

use wist_contracts::discovery::{DiscoveredResource, DiscoveredTarget, DiscoveryOrigin};
use wist_shared::time::now_rfc3339;

use super::host::default_host_id;
use super::{DiscoveryError, DiscoveryProbe, DiscoverySourceKind, ProbeOutput, UnobservedSource};

const PACKAGE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(1800);

pub(crate) struct PackageDiscoveryProbe;

impl DiscoveryProbe for PackageDiscoveryProbe {
    fn name(&self) -> &'static str {
        "package"
    }

    fn source(&self) -> DiscoverySourceKind {
        DiscoverySourceKind::LocalRuntime
    }

    fn refresh_interval(&self) -> std::time::Duration {
        PACKAGE_INTERVAL
    }

    fn refresh(&self, _now: std::time::SystemTime) -> Result<ProbeOutput, DiscoveryError> {
        let now = now_rfc3339();
        let source = self.source();
        let host_id = default_host_id();

        #[cfg(windows)]
        let entries = super::package_windows::collect();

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
                    detail: "package discovery is not implemented on this platform yet".to_string(),
                }],
            });
        }

        #[cfg(windows)]
        {
            // 一条都没有且根键打不开：说明是"读不到"，不是"没装软件"
            if entries.is_empty() && !super::package_windows::uninstall_root_readable() {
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
                        location: r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
                            .to_string(),
                        detail: "Uninstall 注册表不可读：无法区分\"没装软件\"与\"读不到\""
                            .to_string(),
                    }],
                });
            }

            let mut resources = Vec::with_capacity(entries.len());
            let mut targets = Vec::with_capacity(entries.len());
            for (index, entry) in entries.into_iter().enumerate() {
                // 系统版本与软件共用一个面：用 kind + 名字区分，序号兜底保证 id 唯一
                let key = format!("{}:{}:#{index}", entry.kind, entry.name.to_lowercase());
                let resource_id = format!("{host_id}:package:{key}");
                let mut attributes = BTreeMap::new();
                attributes.insert("package.kind".to_string(), entry.kind.to_string());
                attributes.insert("package.name".to_string(), entry.name.clone());
                attributes.insert("package.source".to_string(), entry.source.to_string());
                if let Some(version) = entry.version {
                    attributes.insert("package.version".to_string(), version);
                }
                if let Some(publisher) = entry.publisher {
                    attributes.insert("package.publisher".to_string(), publisher);
                }
                if let Some(installed) = entry.install_date {
                    attributes.insert("package.install_date".to_string(), installed);
                }
                if let Some(location) = entry.install_location {
                    attributes.insert("package.install_location".to_string(), location);
                }
                if let Some(signature) = entry.signature_kind {
                    // Appx 的签名来源：`developer`（旁加载）值得单独看
                    attributes.insert("package.signature_kind".to_string(), signature.to_string());
                }
                if let Some(architecture) = entry.architecture {
                    attributes.insert("package.architecture".to_string(), architecture);
                }
                resources.push(DiscoveredResource {
                    resource_id: resource_id.clone(),
                    kind: "package".to_string(),
                    origin_idx: 0,
                    attributes,
                    discovered_at: now.clone(),
                    last_seen_at: now.clone(),
                    health: "healthy".to_string(),
                    source: self.name().to_string(),
                });
                targets.push(DiscoveredTarget {
                    target_id: format!("{resource_id}:package"),
                    kind: "package".to_string(),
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

    /// Windows：软件清单非空（至少系统版本一条），属性形态正确。
    #[cfg(windows)]
    #[test]
    fn windows_collects_packages() {
        let output = PackageDiscoveryProbe
            .refresh(std::time::SystemTime::now())
            .expect("probe must not fail");
        assert!(output.unobserved.is_empty(), "读得到就不该报看不见");
        assert!(!output.resources.is_empty(), "至少应有系统版本一条");
        assert!(
            output
                .resources
                .iter()
                .any(|resource| resource.attributes["package.kind"] == "os"),
            "必须有一条系统版本记录（补丁水平靠它）"
        );
        for resource in &output.resources {
            assert_eq!(resource.kind, "package");
            assert!(
                ["application", "os"].contains(&resource.attributes["package.kind"].as_str()),
                "{:?}",
                resource.attributes
            );
            assert!(!resource.attributes["package.name"].is_empty());
        }
    }

    /// 非 Windows：明确说"没实现"，不冒充"没装软件"。
    #[cfg(not(windows))]
    #[test]
    fn an_unimplemented_face_reports_unobserved_not_empty() {
        let output = PackageDiscoveryProbe
            .refresh(std::time::SystemTime::now())
            .expect("probe must not fail");
        assert!(output.resources.is_empty());
        assert_eq!(output.unobserved[0].subject, "package");
    }
}

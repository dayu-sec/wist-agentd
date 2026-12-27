//! 外设 / 可移动存储面（`device`）：**数据是怎么出去的**。
//!
//! 办公终端的事件账单里，USB 是"第一现场"：什么时候插的、什么设备、序列号多少。
//! 它是高隐私属性的一面，默认只采**设备事实**（不采文件内容、不读卷内数据）。
//!
//! 当前状态：与 [`super::autostart`] 一样——**探针已注册、采集未实现**，
//! 显式返回 `unobserved` + 原因，让"未实现 / 读不到 / 确实没有"三种结论可区分。

#[cfg(windows)]
use std::collections::BTreeMap;

use wist_contracts::discovery::DiscoveryOrigin;
use wist_shared::time::now_rfc3339;

#[cfg(windows)]
use super::host::default_host_id;
use super::{DiscoveryError, DiscoveryProbe, DiscoverySourceKind, ProbeOutput, UnobservedSource};

const DEVICE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(900);

pub(crate) struct DeviceDiscoveryProbe;

impl DiscoveryProbe for DeviceDiscoveryProbe {
    fn name(&self) -> &'static str {
        "device"
    }

    fn source(&self) -> DiscoverySourceKind {
        DiscoverySourceKind::LocalRuntime
    }

    fn refresh_interval(&self) -> std::time::Duration {
        DEVICE_INTERVAL
    }

    fn refresh(&self, _now: std::time::SystemTime) -> Result<ProbeOutput, DiscoveryError> {
        let now = now_rfc3339();
        let source = self.source();
        #[cfg(windows)]
        let host_id = default_host_id();

        #[cfg(windows)]
        let entries = super::device_windows::collect();
        #[cfg(not(windows))]
        {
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
                resources: Vec::new(),
                targets: Vec::new(),
                unobserved: vec![UnobservedSource {
                    subject: self.name().to_string(),
                    location: String::new(),
                    detail: "device discovery is not implemented on this platform yet".to_string(),
                }],
            })
        }

        #[cfg(windows)]
        {
            // 空结果要分清两种情况：确实从没插过（正常，Ok + 空）+ 注册表读不到（看不见）
            if entries.is_empty() && !super::device_windows::storage_root_readable() {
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
                        location: r"HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR".to_string(),
                        detail: "USBSTOR 注册表不可读：无法区分\"没有设备\"与\"读不到\""
                            .to_string(),
                    }],
                });
            }
            let mut resources = Vec::with_capacity(entries.len());
            let mut targets = Vec::with_capacity(entries.len());
            for (index, entry) in entries.into_iter().enumerate() {
                let key = resource_key(&entry, index);
                let resource_id = format!("{host_id}:device:{key}");
                let mut attributes = BTreeMap::new();
                attributes.insert("device.kind".to_string(), entry.kind.to_string());
                attributes.insert("device.name".to_string(), entry.name.clone());
                if let Some(vendor) = entry.vendor {
                    attributes.insert("device.vendor".to_string(), vendor);
                }
                if let Some(product) = entry.product {
                    attributes.insert("device.product".to_string(), product);
                }
                if let Some(serial) = entry.serial {
                    attributes.insert("device.serial".to_string(), serial);
                }
                if let Some(friendly) = entry.friendly_name {
                    attributes.insert("device.friendly_name".to_string(), friendly);
                }
                if let Some(last) = entry.last_write_at {
                    // 语义是"最后一次出现在这台机器上"的近似
                    attributes.insert("device.last_seen_at".to_string(), last);
                }
                if let Some(present) = entry.present {
                    // 只有 SetupAPI 枚举成功才写：true = 现在插着，false = 拔了
                    attributes.insert("device.present".to_string(), present.to_string());
                }
                resources.push(wist_contracts::discovery::DiscoveredResource {
                    resource_id: resource_id.clone(),
                    kind: "device".to_string(),
                    origin_idx: 0,
                    attributes,
                    discovered_at: now.clone(),
                    last_seen_at: now.clone(),
                    health: "healthy".to_string(),
                    source: self.name().to_string(),
                });
                targets.push(wist_contracts::discovery::DiscoveredTarget {
                    target_id: format!("{resource_id}:device"),
                    kind: "device".to_string(),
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

/// 同一型号可能有多支（不同序列号）；**没有序列号时用序号占位**，保证 id 唯一——
/// 否则两支同型号无序列号的 U 盘会撞成同一条资源。
#[cfg(windows)]
fn resource_key(entry: &super::device_windows::DeviceEntry, index: usize) -> String {
    match &entry.serial {
        Some(serial) => format!("{}:{serial}", entry.name),
        None => format!("{}:#{index}", entry.name),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Windows：采集能跑通；每条资源形态正确（内容可能为空——这台机器也许从没插过 U 盘）。
    #[cfg(windows)]
    #[test]
    fn windows_collects_shaped_device_entries() {
        let output = DeviceDiscoveryProbe
            .refresh(std::time::SystemTime::now())
            .expect("probe must not fail");
        // 无 USBSTOR 键（如精简 CI 镜像）时采集会诚实上报 unobserved；此时只验形状
        // 没有意义，按「本机无该注册表项」跳过，而不是把环境差异报成缺陷。
        if !output.unobserved.is_empty() {
            eprintln!("skip: USBSTOR 不可读：{:?}", output.unobserved);
            return;
        }
        for resource in &output.resources {
            assert_eq!(resource.kind, "device");
            assert_eq!(resource.attributes["device.kind"], "usb_storage");
            assert!(!resource.attributes["device.name"].is_empty());
            // 在位判定是三值的：写了就必须是 true/false，没写代表"枚举不到"
            if let Some(present) = resource.attributes.get("device.present") {
                assert!(present == "true" || present == "false", "{present}");
            }
        }
    }

    /// 两支同型号、都无序列号的设备不能撞成同一条资源。
    #[cfg(windows)]
    #[test]
    fn devices_without_serial_get_distinct_keys() {
        use crate::discovery::device_windows::DeviceEntry;

        let make = || DeviceEntry {
            kind: "usb_storage",
            name: "Disk&Ven_Generic".to_string(),
            vendor: None,
            product: None,
            serial: None,
            friendly_name: None,
            last_write_at: None,
            present: None,
        };
        let first = resource_key(&make(), 0);
        let second = resource_key(&make(), 1);
        assert_ne!(
            first, second,
            "无序列号设备必须靠序号区分：{first} vs {second}"
        );

        let with_serial = DeviceEntry {
            serial: Some("ABC123".to_string()),
            ..make()
        };
        assert!(resource_key(&with_serial, 7).ends_with(":ABC123"));
    }

    /// 非 Windows：明确说"没实现"，不冒充"没有设备"。
    #[cfg(not(windows))]
    #[test]
    fn an_unimplemented_face_reports_unobserved_not_empty() {
        let output = DeviceDiscoveryProbe
            .refresh(std::time::SystemTime::now())
            .expect("probe must not fail");
        assert!(output.resources.is_empty());
        assert_eq!(output.unobserved[0].subject, "device");
    }
}

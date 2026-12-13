//! 外设 / 可移动存储面（`device`）：**数据是怎么出去的**。
//!
//! 办公终端的事件账单里，USB 是"第一现场"：什么时候插的、什么设备、序列号多少。
//! 它是高隐私属性的一面，默认只采**设备事实**（不采文件内容、不读卷内数据）。
//!
//! 当前状态：与 [`super::autostart`] 一样——**探针已注册、采集未实现**，
//! 显式返回 `unobserved` + 原因，让"未实现 / 读不到 / 确实没有"三种结论可区分。

use std::collections::BTreeMap;

use wist_contracts::discovery::DiscoveryOrigin;
use wist_shared::time::now_rfc3339;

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
        let _host_id = default_host_id();
        let _attributes: BTreeMap<String, String> = BTreeMap::new();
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
                detail: "device discovery is not implemented yet".to_string(),
            }],
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unimplemented_face_reports_unobserved_not_empty() {
        let output = DeviceDiscoveryProbe
            .refresh(std::time::SystemTime::now())
            .expect("probe must not fail");
        assert!(output.resources.is_empty());
        assert_eq!(output.unobserved[0].subject, "device");
        assert!(
            output.unobserved[0].detail.contains("not implemented"),
            "原因要能被人读懂：{}",
            output.unobserved[0].detail
        );
    }
}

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
        // `host_id` 现在没用上，但保留：实现时每条资源都要 `{host_id}:autostart:{key}`。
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
                detail: "autostart discovery is not implemented yet".to_string(),
            }],
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 未实现的面必须**明确说出来**：给 `unobserved` + 原因，而不是空资源列表冒充"没有自启动项"。
    #[test]
    fn an_unimplemented_face_reports_unobserved_not_empty() {
        let output = AutostartDiscoveryProbe
            .refresh(std::time::SystemTime::now())
            .expect("probe must not fail");
        assert!(output.resources.is_empty());
        assert_eq!(output.unobserved.len(), 1);
        assert_eq!(output.unobserved[0].subject, "autostart");
        assert!(
            output.unobserved[0].detail.contains("not implemented"),
            "原因要能被人读懂：{}",
            output.unobserved[0].detail
        );
    }
}

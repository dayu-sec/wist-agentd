//! 暴露面扩展事实草稿（`wist.extfact.exposure/v4`）。
//!
//! 设计见 `wist-design/doc/design/center/exposure-reachability-lighthouse.md` §14 / §18.5：
//! `exposure` 调查任务完成时，除 `IVSREP` 调查报告外，再产出一份结构化资产事实
//! （主机监听 + 网络可访问性 + 方向结论/灯塔侧网段 + 网关声明的网络暴露等级/威胁等级 +
//! 客户外部地址可访问性及探测会话元信息/地址清单/命题），经数据面 ` DSNAP: `
//! （信封 `schema=atlas.in.extfact.v1`）进 Atlas。
//!
//! 草稿在执行调查时产出；`command_id` 与 `observed_at` 在 daemon 收尾回传时注入。

use wist_contracts::extended_fact::{
    EXTFACT_EXPOSURE_SCHEMA_V4, ExposureExtendedFact, ExposureExternalClaimFact,
    ExposureExternalProbeFact, ExposureExternalReachabilityFact, ExposureExternalTargetFact,
    ExposureListenerFact, ExposureReachabilityDirectionFact, ExposureReachabilityFact,
    ExtendedFactHost, TOPIC_EXPOSURE as EXTFACT_TOPIC_EXPOSURE,
};

/// 暴露面调查的本地扫描结果：报告 finding + 供扩展事实的结构化监听列表。
pub(crate) struct ExposureScanOutcome {
    pub findings: Vec<crate::investigate::Finding>,
    /// 主机暴露：本次扫描的完整监听集合（不受报告 `rows` 展示截断影响）。
    pub listeners: Vec<ExposureListenerFact>,
}

/// 暴露面扩展事实草稿。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ExposureExtendedFactDraft {
    pub host: ExtendedFactHost,
    pub network_exposure_level: Option<u8>,
    pub threat_level: String,
    pub listeners: Vec<ExposureListenerFact>,
    pub reachability: Vec<ExposureReachabilityFact>,
    pub reachability_directions: Vec<ExposureReachabilityDirectionFact>,
    /// 客户外部地址可访问性（v3 新增；无外部目标时为空并省略）。
    pub external_reachability: Vec<ExposureExternalReachabilityFact>,
    /// 外部地址实测探测会话元信息（v4 新增；每台灯塔一条）。
    pub external_probes: Vec<ExposureExternalProbeFact>,
    /// 外部地址清单（v4 新增；含无开放端口被跳过的地址）。
    pub external_targets: Vec<ExposureExternalTargetFact>,
    /// 外部地址实测的报告命题与证据（v4 新增）。
    pub external_claims: Vec<ExposureExternalClaimFact>,
}

impl ExposureExtendedFactDraft {
    /// 注入命令 id 与观测时刻，得到可校验/可上行的 `wist.extfact.exposure/v4`。
    pub(crate) fn into_fact(self, command_id: &str, observed_at: &str) -> ExposureExtendedFact {
        ExposureExtendedFact {
            schema: EXTFACT_EXPOSURE_SCHEMA_V4.to_string(),
            observed_at: observed_at.to_string(),
            command_id: command_id.to_string(),
            topic: EXTFACT_TOPIC_EXPOSURE.to_string(),
            host: self.host,
            network_exposure_level: self.network_exposure_level,
            threat_level: self.threat_level,
            listeners: self.listeners,
            reachability: self.reachability,
            reachability_directions: self.reachability_directions,
            external_reachability: self.external_reachability,
            external_probes: self.external_probes,
            external_targets: self.external_targets,
            external_claims: self.external_claims,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wist_contracts::extended_fact::{
        DIRECTION_BIDIRECTIONAL, DIRECTION_OUTBOUND_BLOCKED, FAILURE_CLASS_TIMEOUT,
        network_exposure_threat_level,
    };

    fn sample_direction() -> ExposureReachabilityDirectionFact {
        ExposureReachabilityDirectionFact {
            vantage_id: "internal-X4".into(),
            vantage_kind: Some("internal".into()),
            lighthouse_id: Some("internal-X4".into()),
            vantage_network: Some("10.168.0.0/24".into()),
            direction: DIRECTION_BIDIRECTIONAL.into(),
            observed_source_ip: Some("192.168.97.1".into()),
            binding_outcome: Some("verified".into()),
            binding_port: Some(18443),
            failure_class: None,
        }
    }

    fn sample_external_fact() -> ExposureExternalReachabilityFact {
        ExposureExternalReachabilityFact {
            vantage_id: "internet-lh1".into(),
            vantage_kind: Some("internet".into()),
            lighthouse_id: Some("internet-lh1".into()),
            external_ip: "203.0.113.10".into(),
            family: "v4".into(),
            kind: "eip".into(),
            sharing: Some("dedicated".into()),
            proto: "tcp".into(),
            port: 443,
            outcome: "reachable".into(),
            local_port: Some(443),
            terminated_at_host: "confirmed".into(),
            local_inbound: Some("syn_from_198.51.100.7:51234".into()),
            port_source: "scan_fresh".into(),
            scan_state: Some("scanned".into()),
            scan_expires_at: Some("2026-12-28T08:40:00Z".into()),
            observed_source_ip: Some("198.51.100.7".into()),
            inbound_match: Some("probe_marker".into()),
            marker_ttl: Some(195),
            marker_tos: Some(28),
            marker_hops: Some(6),
            dscp_cleared: Some(false),
            inbound_ambiguous: None,
            latency_ms: Some(3),
            started_at: Some("2026-12-26T06:13:36Z".into()),
            finished_at: Some("2026-12-26T06:13:37Z".into()),
            hit_ttl: Some(189),
            hit_tos: Some(28),
            source_ip: Some("198.51.100.7".into()),
            source_port: Some(51234),
        }
    }

    #[test]
    fn draft_becomes_a_valid_exposure_extended_fact() {
        let draft = ExposureExtendedFactDraft {
            host: ExtendedFactHost {
                host_name: "node-02".into(),
                machine_id: Some("hostname:node-02".into()),
            },
            network_exposure_level: Some(1),
            threat_level: network_exposure_threat_level(Some(1)).to_string(),
            listeners: vec![ExposureListenerFact {
                proto: "tcp".into(),
                address: "0.0.0.0".into(),
                port: 443,
                bind_scope: "all".into(),
                uid: Some(0),
                pids: vec![1234],
                process_names: vec!["nginx".into()],
            }],
            reachability: vec![ExposureReachabilityFact {
                vantage_id: "internal-X4".into(),
                vantage_kind: Some("internal".into()),
                lighthouse_id: Some("internal-X4".into()),
                proto: "tcp".into(),
                family: "v4".into(),
                port: 443,
                outcome: "reachable".into(),
                observed_source_ip: Some("192.168.97.1".into()),
                egress_attribution: Some("direct_interface".into()),
                binding_outcome: Some("verified".into()),
                binding_port: Some(18443),
                vantage_network: Some("10.168.0.0/24".into()),
                direction: Some(DIRECTION_BIDIRECTIONAL.into()),
            }],
            reachability_directions: vec![sample_direction()],
            external_reachability: vec![sample_external_fact()],
            external_probes: vec![ExposureExternalProbeFact {
                vantage_id: "internet-lh1".into(),
                vantage_kind: Some("internet".into()),
                lighthouse_id: Some("internet-lh1".into()),
                vantage_network: None,
                lighthouse_label: Some("light.example:2034".into()),
                observed_source_ip: Some("198.51.100.7".into()),
                probe_id: Some("prb_fixture".into()),
                mode: Some("existing_listener".into()),
                started_at: Some("2026-12-26T06:13:36Z".into()),
                finished_at: Some("2026-12-26T06:13:37Z".into()),
                coverage: wist_contracts::extended_fact::ExposureCoverageFact {
                    read: 1,
                    rejected: 0,
                    skipped: 0,
                },
            }],
            external_targets: vec![ExposureExternalTargetFact {
                external_ip: "203.0.113.10".into(),
                family: "v4".into(),
                kind: "eip".into(),
                sharing: Some("dedicated".into()),
                port_source: "scan_fresh".into(),
                scan_state: Some("scanned".into()),
                scan_scanned_at: Some("2026-12-26T06:00:00Z".into()),
                scan_expires_at: Some("2026-12-26T07:00:00Z".into()),
                scan_open_ports_count: Some(1),
                scan_truncated: Some(false),
            }],
            external_claims: vec![ExposureExternalClaimFact {
                verdict: "proof".into(),
                claim: "tcp/v4/203.0.113.10:443 经 NAT/转发终止在本机".into(),
                evidence: "入站 SYN 匹配探测信标".into(),
            }],
        };
        let fact = draft.into_fact("cmd-exposure-1", "2026-12-26T06:13:37Z");
        fact.validate().expect("draft fact must be contract-valid");
        assert_eq!(fact.schema, EXTFACT_EXPOSURE_SCHEMA_V4);
        assert_eq!(fact.topic, "exposure");
        assert_eq!(fact.command_id, "cmd-exposure-1");
        assert_eq!(fact.threat_level, "medium");
        assert_eq!(fact.reachability_directions.len(), 1);
        assert_eq!(fact.external_reachability.len(), 1);
        assert_eq!(
            fact.external_reachability[0].terminated_at_host,
            "confirmed"
        );
    }

    #[test]
    fn unset_level_uses_unknown_threat_and_still_validates() {
        let draft = ExposureExtendedFactDraft {
            host: ExtendedFactHost {
                host_name: "node-02".into(),
                machine_id: None,
            },
            network_exposure_level: None,
            threat_level: network_exposure_threat_level(None).to_string(),
            listeners: Vec::new(),
            reachability: Vec::new(),
            reachability_directions: vec![ExposureReachabilityDirectionFact {
                vantage_id: "internal-dysec-hk".into(),
                vantage_kind: Some("internal".into()),
                lighthouse_id: Some("internal-dysec-hk".into()),
                vantage_network: None,
                direction: DIRECTION_OUTBOUND_BLOCKED.into(),
                observed_source_ip: None,
                binding_outcome: None,
                binding_port: None,
                failure_class: Some(FAILURE_CLASS_TIMEOUT.into()),
            }],
            external_reachability: Vec::new(),
            external_probes: Vec::new(),
            external_targets: Vec::new(),
            external_claims: Vec::new(),
        };
        let fact = draft.into_fact("cmd-exposure-2", "2026-12-26T06:13:37Z");
        fact.validate().expect("unset exposure fact valid");
        assert_eq!(fact.threat_level, "unknown");
        assert!(fact.network_exposure_level.is_none());
        assert_eq!(fact.reachability_directions.len(), 1);
        assert!(fact.external_reachability.is_empty());
    }
}

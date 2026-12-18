//! 自检通道（`command_kind=diagnose`）：agent 自身的配置/身份/服务/连通检查。
//!
//! 迁出自 `investigate topic=diagnose`：检查本体仍只有一份（[`crate::doctor`]），这里只做
//! 报告外壳。与调查通道的差别：
//! - 报告 schema 是 `wist.selfcheck.agent/v1`（不是 `wist.investigation.*`，无 `topic` 字段）；
//! - 证据产物 `kind = agent_diagnose_report`（区别于 gwlinkd 的 `diagnose_report`）；
//! - 不占用调查的按面 grant，固定检查集、固定预算。

use std::path::Path;

use wist_contracts::investigation::SELF_CHECK_REPORT_SCHEMA_V1;
use wist_shared::time::now_rfc3339;

use crate::config::agent_config::AgentConfig;
use crate::investigate::{Finding, ReportDoc};

/// 命令 kind（词表的家在 `wist_api::status::command_kind`）。
pub const COMMAND_KIND: &str = wist_api::status::command_kind::DIAGNOSE;

/// v1 参数只接受空对象（保留 `profile` 未来扩展位）；校验规则见 `wist_contracts::agent_channel`。
pub(crate) fn parse_params(params: &str) -> Result<(), String> {
    wist_contracts::agent_channel::parse_self_check_params(params)
}

/// 一次自检的完整结果（沿用 Finding / Verdict 形状，独立 schema）。
#[derive(Debug, Clone)]
pub(crate) struct SelfCheckReport {
    pub observed_at: String,
    pub findings: Vec<Finding>,
}

impl SelfCheckReport {
    /// 自检不走调查通道：`command=diagnose`、无 `topic`、独立 schema，`judged` 显式恒真。
    fn doc(&self) -> ReportDoc<'_> {
        ReportDoc {
            command: COMMAND_KIND,
            topic: None,
            report_schema: SELF_CHECK_REPORT_SCHEMA_V1.to_string(),
            observed_at: &self.observed_at,
            findings: &self.findings,
            judged: true,
            // `judged=true` 时不渲染 unjudged 提示，避免误导为 evidence-only。
            unjudged_note: "",
        }
    }

    pub(crate) fn verdict(&self) -> String {
        self.doc().verdict()
    }

    pub(crate) fn summary(&self) -> String {
        let verdict = self.verdict();
        let first_fail = self
            .findings
            .iter()
            .find(|finding| finding.status == crate::doctor::Status::Fail);
        match first_fail {
            Some(finding) => format!("自检：{verdict}（{}）", finding.title),
            None => format!("自检：{verdict}"),
        }
    }

    pub fn to_json(&self) -> serde_json::Value {
        self.doc().to_json()
    }

    /// 数据面回传正文（` IVSREP: ` 帧），沿用报告的超限退化规则。
    pub fn to_uplink_body(&self, command_id: &str) -> Vec<u8> {
        self.doc().to_uplink_body(command_id)
    }
}

/// 执行一次自检（异步：doctor 含网络探测 / TLS 握手）。
pub(crate) async fn execute(
    config: &AgentConfig,
    config_dir: Option<&Path>,
) -> Result<SelfCheckReport, String> {
    let findings = crate::investigate_diagnose::investigate(config, config_dir).await?;
    Ok(SelfCheckReport {
        observed_at: now_rfc3339(),
        findings,
    })
}

/// 本机自检能力（固定检查集始终可用）。
pub(crate) fn capabilities() -> wist_contracts::capability_report::SelfCheckCapabilities {
    wist_contracts::capability_report::SelfCheckCapabilities { supported: true }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn params_accept_only_an_empty_object() {
        assert!(parse_params("").is_ok());
        assert!(parse_params("{}").is_ok());
        assert!(parse_params(r#"{"profile":"x"}"#).is_err());
        assert!(parse_params("[]").is_err());
        assert!(parse_params("not json").is_err());
    }

    #[test]
    fn report_uses_the_self_check_schema_without_topic() {
        let report = SelfCheckReport {
            observed_at: "2026-01-01T00:00:00Z".to_string(),
            findings: vec![Finding::ok("diagnose.config", "配置", "ok")],
        };
        let value = report.to_json();
        assert_eq!(value["command"], COMMAND_KIND);
        assert_eq!(value["report_schema"], SELF_CHECK_REPORT_SCHEMA_V1);
        assert!(value.get("topic").is_none());
        assert_eq!(value["judged"], serde_json::json!(true));
        assert_eq!(report.verdict(), "全部正常（1 项）");
    }

    #[test]
    fn capabilities_report_supported() {
        assert!(capabilities().supported);
    }

    /// 自检报告：
    /// - 报告必须过脱敏策略（finding id 落在 `diagnose.` 前缀内）；
    /// - 「拿不到配置目录」必须**如实出现**，而不是静默少两项；
    /// - `command=diagnose`、无 `topic`、`judged` 恒为 true。
    #[tokio::test]
    async fn self_check_report_is_policy_clean_and_admits_what_it_skipped() {
        let suffix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let state_dir = std::env::temp_dir().join(format!("wist-agentd-self-check-{suffix}"));
        std::fs::create_dir_all(&state_dir).expect("state dir");

        let config = AgentConfig::new(
            crate::config::agent_config::AgentSection::default(),
            crate::config::agent_config::ControlPlaneSection::default(),
            crate::config::agent_config::PathsSection {
                state_dir: state_dir.display().to_string(),
                ..crate::config::agent_config::PathsSection::default()
            },
            crate::config::agent_config::ExecutionSection::default(),
        );

        let report = execute(&config, None).await.expect("self check ran");
        assert!(!report.findings.is_empty(), "至少要有一节");
        assert!(
            report
                .findings
                .iter()
                .all(|finding| finding.id.starts_with("diagnose.")),
            "finding id 必须落在脱敏策略允许的前缀下"
        );
        assert!(
            report
                .findings
                .iter()
                .any(|finding| finding.id == "diagnose.service"),
            "拿不到配置目录时也要报「服务定义未检查」，不能静默消失"
        );

        let value = report.to_json();
        // 脱敏策略的信封是调查报告形状：把 findings 放进历史 `diagnose` 信封里扫一遍，
        // 钉住自检内容本身仍不含敏感值/越界字段。
        let wrapped = serde_json::json!({
            "command": COMMAND_KIND,
            "topic": "diagnose",
            "report_schema": "wist.investigation.diagnose/v1",
            "observed_at": report.observed_at,
            "findings": value["findings"].clone(),
        });
        let violations = crate::investigate_safety::scan(&wrapped);
        assert!(violations.is_empty(), "报告违反脱敏策略：{violations:?}");
        assert_eq!(value["command"], COMMAND_KIND);
        assert!(value.get("topic").is_none());
        assert_eq!(value["judged"], serde_json::json!(true));
        assert_eq!(value["report_schema"], SELF_CHECK_REPORT_SCHEMA_V1);

        let _ = std::fs::remove_dir_all(&state_dir);
    }
}

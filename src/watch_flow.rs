//! 限时观测通道（`command_kind=watch_flow`）：按规则在一段时间内采内网会话，到期自动停止。
//!
//! 迁出自 `investigate topic=flow-watch`；与调查报告的差别：
//! - 不起一次性扫描任务，由主循环的 `FlowRuntime` 驱动临时 WatchFlow 采集会话；
//! - 窗口结束摘要 schema 是 `wist.watchflow.report/v1`（不是 `wist.investigation.*`，无 `topic`）；
//! - 证据产物 `kind = watch_flow_report`；流量记录继续走既有流通道；
//! - 不做安全判定（不能把「采到 N 条」说成“健康”）。

use wist_contracts::agent_channel::{WATCH_FLOW_DEFAULT_CIDRS, WATCH_FLOW_DEFAULT_PORTS};
#[cfg(test)]
use wist_contracts::agent_channel::{
    WATCH_FLOW_DEFAULT_DURATION_SECONDS, WATCH_FLOW_MAX_DURATION_SECONDS,
};
use wist_contracts::investigation::WATCH_FLOW_REPORT_SCHEMA_V1;
use wist_shared::time::now_rfc3339;

pub(crate) use wist_contracts::agent_channel::WatchFlowParams;

use crate::investigate::{Finding, ReportDoc, Row};

/// 命令 kind（词表的家在 `wist_api::status::command_kind`）。
pub const COMMAND_KIND: &str = wist_api::status::command_kind::WATCH_FLOW;

/// 本机报告文件名：由 `command_id` 派生并做字符集清洗（`:` 等在非 Linux 文件名上不安全）。
pub(crate) fn report_file_name(command_id: &str) -> String {
    format!("{}.json", rule_id_for_command(command_id))
}

/// 规则标识由 `command_id` 派生（证据里的 `rule_id` 可关联回命令）。
///
/// `rule_id` 契约上限 64 字节；超长时取尾部（时间戳在尾部，避免同一主机多条命令撞号）。
pub(crate) fn rule_id_for_command(command_id: &str) -> String {
    // WatchFlow 规则的 `rule_id` 只接受 ASCII 字母数字与 `_`/`-`/`.`；命令 id 可能带
    // `:`（网关 command_id 字符集更宽），这里统一替换掉。
    let sanitized: String = command_id
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.') {
                ch
            } else {
                '_'
            }
        })
        .collect();
    if sanitized.len() <= 64 {
        sanitized
    } else {
        sanitized[sanitized.len() - 64..].to_string()
    }
}

/// 观测窗口结束的 findings。
pub(crate) fn findings(
    request: &WatchFlowParams,
    rule_id: &str,
    capture_started: bool,
    records: u64,
    ended_reason: &str,
) -> Vec<Finding> {
    let mut scope_rows = vec![
        Row::new("rule_id", rule_id, "命中的 WatchFlow 规则标识"),
        Row::new(
            "duration_seconds",
            request.duration_seconds.to_string(),
            "请求的观测时长",
        ),
        Row::new("ended_reason", ended_reason, "本次观测的结束原因"),
    ];
    let cidrs: Vec<&str> = if request.cidrs.is_empty() {
        WATCH_FLOW_DEFAULT_CIDRS.to_vec()
    } else {
        request.cidrs.iter().map(String::as_str).collect()
    };
    scope_rows.push(Row::new("cidrs", cidrs.join(","), "关注网段"));
    let ports: Vec<u16> = if request.ports.is_empty() {
        WATCH_FLOW_DEFAULT_PORTS.to_vec()
    } else {
        request.ports.clone()
    };
    scope_rows.push(Row::new(
        "ports",
        ports
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(","),
        "关注端口",
    ));
    scope_rows.push(Row::new(
        "ifname",
        request.ifname.as_deref().unwrap_or("*"),
        "限定网卡（* = 全部物理网卡）",
    ));
    let capture = if capture_started {
        Finding::ok(
            "flow-watch.capture",
            "WatchFlow 采集",
            format!("观测期间采集器已运行，生成会话记录 {records} 条"),
        )
    } else {
        Finding::new(
            "flow-watch.capture",
            crate::doctor::Status::Unknown,
            "WatchFlow 采集",
            "观测窗口内采集器未启动（检查流上送出口 / 权限 / 所选网卡是否就绪）",
        )
    };
    vec![
        Finding::ok(
            "flow-watch.rule",
            "观测规则",
            format!(
                "rule_id={rule_id}，{} 个网段，{} 个端口",
                cidrs.len(),
                ports.len()
            ),
        )
        .rows(scope_rows),
        Finding::ok(
            "flow-watch.window",
            "观测窗口",
            format!(
                "时长 {} 秒，结束原因：{ended_reason}",
                request.duration_seconds
            ),
        ),
        capture,
    ]
}

/// 一次限时观测的结束摘要（独立 schema，无 `topic`）。
#[derive(Debug, Clone)]
pub(crate) struct WatchFlowReport {
    observed_at: String,
    findings: Vec<Finding>,
    records: u64,
}

impl WatchFlowReport {
    pub(crate) fn new(
        request: &WatchFlowParams,
        rule_id: &str,
        capture_started: bool,
        records: u64,
        ended_reason: &str,
    ) -> Self {
        Self {
            observed_at: now_rfc3339(),
            findings: findings(request, rule_id, capture_started, records, ended_reason),
            records,
        }
    }

    /// 限时观测不走调查通道：`command=watch_flow`、无 `topic`、独立 schema，
    /// `judged=false`（只出观测事实，不做安全判定）。
    fn doc(&self) -> ReportDoc<'_> {
        ReportDoc {
            command: COMMAND_KIND,
            topic: None,
            report_schema: WATCH_FLOW_REPORT_SCHEMA_V1.to_string(),
            observed_at: &self.observed_at,
            findings: &self.findings,
            judged: false,
            unjudged_note: "（本观测不做安全判定）",
        }
    }

    pub(crate) fn observed_at(&self) -> &str {
        &self.observed_at
    }

    pub(crate) fn summary(&self) -> String {
        crate::investigate::truncate_chars(
            format!(
                "流量观测：{}；采集记录 {} 条",
                self.doc().verdict(),
                self.records
            ),
            600,
        )
    }

    pub(crate) fn to_json(&self) -> serde_json::Value {
        self.doc().to_json()
    }

    /// 数据面回传正文（` IVSREP: ` 帧），沿用报告的超限退化规则。
    pub(crate) fn to_uplink_body(&self, command_id: &str) -> Vec<u8> {
        self.doc().to_uplink_body(command_id)
    }
}

/// 本机限时观测能力：依赖 Linux eBPF 流采集器（WatchFlow）。
pub(crate) fn capabilities() -> wist_contracts::capability_report::WatchFlowCapabilities {
    let supported = cfg!(target_os = "linux");
    wist_contracts::capability_report::WatchFlowCapabilities {
        supported,
        platforms: if supported {
            vec!["linux".to_string()]
        } else {
            Vec::new()
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn params_default_and_validate_the_rule() {
        let defaults = WatchFlowParams::from_json("").expect("empty defaults");
        assert_eq!(
            defaults.duration_seconds,
            WATCH_FLOW_DEFAULT_DURATION_SECONDS
        );
        let target = defaults.target("cmd-1").expect("target");
        assert_eq!(target.cidrs.len(), WATCH_FLOW_DEFAULT_CIDRS.len());
        assert_eq!(target.ports.len(), WATCH_FLOW_DEFAULT_PORTS.len());

        let empty = WatchFlowParams::from_json("{}").expect("empty object defaults");
        assert_eq!(empty, defaults);

        let parsed =
            WatchFlowParams::from_json(r#"{"duration_seconds":30}"#).expect("duration only");
        assert_eq!(parsed.duration_seconds, 30);
        assert!(parsed.cidrs.is_empty());

        let explicit = WatchFlowParams::from_json(
            r#"{"duration_seconds":1800,"cidrs":["10.0.0.0/8"],"ports":[22,3389],"ifname":"eth0"}"#,
        )
        .expect("explicit");
        assert_eq!(explicit.duration_seconds, WATCH_FLOW_MAX_DURATION_SECONDS);
        assert_eq!(explicit.cidrs, vec!["10.0.0.0/8"]);
        assert_eq!(explicit.ports, vec![22, 3389]);
        assert_eq!(explicit.ifname.as_deref(), Some("eth0"));

        for bad in [
            r#"{"duration_seconds":0}"#,
            r#"{"duration_seconds":1801}"#,
            r#"{"duration_seconds":"600"}"#,
            r#"{"cidrs":["10.0.0.1/8"]}"#,
            r#"{"cidrs":[""]}"#,
            r#"{"cidrs":["10.0.0.0/8","10.0.0.0/8"]}"#,
            r#"{"ports":[0]}"#,
            r#"{"ports":[22,22]}"#,
            r#"{"ifname":"auto"}"#,
            r#"{"ifname":"abcdefghijklmnop"}"#,
            r#"{"ifname":"eth0/1"}"#,
            r#"{"ifname":" "}"#,
            r#"{"topic":"flow-watch"}"#,
            r#"[]"#,
        ] {
            assert!(
                WatchFlowParams::from_json(bad).is_err(),
                "非法 watch_flow 参数必须被拒: {bad}"
            );
        }
    }

    #[test]
    fn report_uses_the_watch_flow_schema_without_topic() {
        let request = WatchFlowParams {
            duration_seconds: 10,
            cidrs: vec!["10.0.0.0/8".to_string()],
            ports: vec![22],
            ifname: None,
        };
        let report = WatchFlowReport::new(&request, "cmd-1", true, 8, "duration_elapsed");
        let value = report.to_json();
        assert_eq!(value["command"], COMMAND_KIND);
        assert_eq!(value["report_schema"], WATCH_FLOW_REPORT_SCHEMA_V1);
        assert!(value.get("topic").is_none());
        assert_eq!(value["judged"], serde_json::json!(false));
        assert!(
            value["verdict"]
                .as_str()
                .is_some_and(|verdict| verdict.contains("本观测不做安全判定")),
            "evidence-only verdict 不应借用调查文案: {}",
            value["verdict"]
        );
        let findings = value["findings"].as_array().expect("findings");
        assert!(
            findings.iter().all(|finding| finding["id"]
                .as_str()
                .is_some_and(|id| id.starts_with("flow-watch."))),
            "finding.id 前缀保留（历史兼容）"
        );
        let body = report.to_uplink_body("cmd-1");
        let parsed: serde_json::Value = serde_json::from_slice(&body).expect("body json");
        assert_eq!(parsed["report_schema"], WATCH_FLOW_REPORT_SCHEMA_V1);
        assert_eq!(parsed["command_id"], "cmd-1");
        assert!(parsed.get("topic").is_none());
    }

    #[test]
    fn rule_id_sanitizes_and_fits_the_contract_limit() {
        assert_eq!(rule_id_for_command("cmd:host:1"), "cmd_host_1");
        let long = format!("cmd_{}_watch_flow_1799999999999999", "a".repeat(80));
        let id = rule_id_for_command(&long);
        assert_eq!(id.len(), 64);
        assert!(id.ends_with("1799999999999999"));
        assert!(
            id.chars()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.'))
        );
    }

    #[test]
    fn report_file_name_is_safe_for_paths() {
        assert_eq!(report_file_name("cmd:host:1"), "cmd_host_1.json");
        assert_eq!(
            report_file_name("cmd/../../etc/passwd"),
            "cmd_.._.._etc_passwd.json"
        );
        assert_eq!(
            report_file_name("../../etc/passwd"),
            ".._.._etc_passwd.json"
        );
        assert!(
            !report_file_name("cmd:host:1").contains('/')
                && !report_file_name("cmd:host:1").contains(':')
        );
    }

    #[test]
    fn capabilities_match_the_platform() {
        let caps = capabilities();
        if cfg!(target_os = "linux") {
            assert!(caps.supported);
            assert_eq!(caps.platforms, vec!["linux"]);
        } else {
            assert!(!caps.supported);
            assert!(caps.platforms.is_empty());
        }
    }
}

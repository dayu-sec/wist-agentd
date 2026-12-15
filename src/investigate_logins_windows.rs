//! 登录历史（Windows）：**谁登录过、失败过、现在谁还在**。
//!
//! 与 Linux 版同一题（`logins`），换的是事实来源：
//!
//! | 节 | 来源 |
//! |---|---|
//! | `logins.recent` | Security 通道 4624（成功登录） |
//! | `logins.failed` | Security 通道 4625（失败登录） |
//! | `logins.sessions` | WTS（`discovery::session_windows::list_sessions`，与 `sessions` 题同一份数据） |
//!
//! ## 三条边界（写进 limits，不假装覆盖）
//!
//! 1. **依赖审核策略**：没开"审核登录事件"时，Security 通道里**根本不会产生** 4624/4625 ——
//!    空结果不等于"没有登录"。读不到（无权限/通道缺失）给 `unknown` + 原因，不给空集。
//! 2. **只读最近 limit 条**：一次 `EvtQuery` 反向取最新；更早的用事件日志本身归档查。
//! 3. 只解析标准字段（`TargetUserName` / `LogonType` / `IpAddress` / `WorkstationName`），
//!    不解析 4688 的命令行、不做行为判定。

use std::collections::BTreeMap;

use crate::doctor::Status;
use crate::investigate::{Coverage, Finding, InvestigateRequest, Row};

const SECURITY_CHANNEL: &str = "Security";
const EVENT_LOGON_SUCCESS: u32 = 4624;
const EVENT_LOGON_FAILURE: u32 = 4625;
const DEFAULT_LIMIT: usize = 50;

/// 一次 Events 读取的结果。
enum SecurityEvents {
    Events(Vec<crate::telemetry::eventlog::RawEvent>),
    Unreadable(String),
}

fn read_security_events(limit: usize) -> SecurityEvents {
    match crate::telemetry::eventlog_windows::collect(SECURITY_CHANNEL, None, limit) {
        Ok(batch) => SecurityEvents::Events(batch.events),
        Err(failure) => SecurityEvents::Unreadable(failure.tag().to_string()),
    }
}

/// 登录类型（4624/4625 的 `LogonType`）→ 可读词。
fn logon_type_name(code: &str) -> &'static str {
    match code.trim() {
        "2" => "interactive(2)",
        "3" => "network(3)",
        "4" => "batch(4)",
        "5" => "service(5)",
        "7" => "unlock(7)",
        "8" => "network_cleartext(8)",
        "9" => "new_credentials(9)",
        "10" => "remote_interactive(10)",
        "11" => "cached_interactive(11)",
        _ => "other/unknown",
    }
}

fn field<'a>(fields: &'a BTreeMap<String, String>, key: &str) -> &'a str {
    fields.get(key).map(String::as_str).unwrap_or("")
}

/// 4624 / 4625 的一行证据。
fn event_row(event: &crate::telemetry::eventlog::RawEvent) -> Row {
    let user = field(&event.data_fields, "TargetUserName");
    let domain = field(&event.data_fields, "TargetDomainName");
    let user_label = if domain.is_empty() {
        user.to_string()
    } else {
        format!("{domain}\\{user}")
    };
    let logon_type = logon_type_name(field(&event.data_fields, "LogonType"));
    let ip = field(&event.data_fields, "IpAddress");
    let workstation = field(&event.data_fields, "WorkstationName");
    let mut note = format!("{logon_type}");
    if !ip.is_empty() && ip != "-" {
        note.push_str(&format!(" from {ip}"));
    }
    if !workstation.is_empty() && workstation != "-" {
        note.push_str(&format!(" ws={workstation}"));
    }
    let when = event
        .time_created
        .clone()
        .unwrap_or_else(|| "-".to_string());
    Row::new(user_label, when, note)
}

fn recent_finding(limit: usize) -> Finding {
    match read_security_events(limit) {
        SecurityEvents::Unreadable(tag) => Finding::new(
            "logins.recent",
            Status::Unknown,
            "登录历史无法判定",
            format!("Security 通道不可读（{tag}）：需要管理员/SeSecurityPrivilege，或通道缺失"),
        )
        .coverage(Coverage::new(0, 0, 0))
        .limit("只读 Security 通道；4624 需要审核策略（Audit logon）开启"),
        SecurityEvents::Events(events) => {
            let rows: Vec<Row> = events
                .iter()
                .filter(|event| event.event_id == EVENT_LOGON_SUCCESS)
                .rev()
                .take(limit)
                .map(event_row)
                .collect();
            let total = rows.len();
            Finding::new(
                "logins.recent",
                Status::Ok,
                if rows.is_empty() {
                    "没有匹配的成功登录".to_string()
                } else {
                    "最近的登录记录".to_string()
                },
                format!("共 {total} 条 4624（取自 Security 通道最近 {limit} 条事件）"),
            )
            .rows(rows)
            .coverage(Coverage::new(total, 0, 0))
            .limit("只读 Security 通道最近 limit 条事件；更早的需看事件日志归档")
            .limit("若审核策略没开（Audit logon），4624 根本不会产生——空结果不等于没有登录")
        }
    }
}

fn failed_finding(limit: usize) -> Finding {
    match read_security_events(limit) {
        SecurityEvents::Unreadable(tag) => Finding::new(
            "logins.failed",
            Status::Unknown,
            "失败登录无法判定",
            format!("Security 通道不可读（{tag}）：需要管理员/SeSecurityPrivilege，或通道缺失"),
        )
        .coverage(Coverage::new(0, 0, 0))
        .limit("只读 Security 通道；4625 需要审核策略（Audit logon failure）开启"),
        SecurityEvents::Events(events) => {
            let rows: Vec<Row> = events
                .iter()
                .filter(|event| event.event_id == EVENT_LOGON_FAILURE)
                .rev()
                .take(limit)
                .map(event_row)
                .collect();
            let total = rows.len();
            let mut finding = Finding::new(
                "logins.failed",
                if total > 0 { Status::Warn } else { Status::Ok },
                if total == 0 {
                    "没有匹配的失败登录".to_string()
                } else {
                    format!("最近有 {total} 条失败登录")
                },
                format!("共 {total} 条 4625（取自 Security 通道最近 {limit} 条事件）"),
            )
            .rows(rows)
            .coverage(Coverage::new(total, 0, 0))
            .limit("只读 Security 通道最近 limit 条事件；按来源 IP 的聚合留给规则层")
            .limit("若审核策略没开（Audit logon failure），4625 根本不会产生");
            finding = finding.limit("失败登录的来源 IP 是证据本身；不做封禁动作");
            finding
        }
    }
}

fn sessions_finding(limit: usize) -> Finding {
    match crate::discovery::session_windows::list_sessions() {
        Ok(sessions) => {
            let total = sessions.len();
            let rows: Vec<Row> = sessions
                .iter()
                .take(limit)
                .map(|session| {
                    let user = session
                        .user_name()
                        .unwrap_or_else(|| "<无登录用户>".to_string());
                    let mut note = format!("state={}", session.state);
                    if let Some(station) = &session.station {
                        note.push_str(&format!(" station={station}"));
                    }
                    if let Some(client) = &session.client_name {
                        note.push_str(&format!(" client={client}"));
                    }
                    Row::new(format!("session {}", session.id), user, note)
                })
                .collect();
            let hidden = total.saturating_sub(rows.len());
            let mut finding = Finding::new(
                "logins.sessions",
                Status::Ok,
                "当前登录会话",
                format!("共 {total} 个会话（WTS）"),
            )
            .rows(rows)
            .coverage(Coverage::new(total, 0, 0))
            .limit("与 `sessions` 题同一份 WTS 数据；只列本机交互/服务会话");
            if hidden > 0 {
                finding = finding.limit(format!("另有 {hidden} 个会话未展示（用 `--top` 调大）"));
            }
            finding
        }
        Err(err) => Finding::new(
            "logins.sessions",
            Status::Unknown,
            "当前会话无法判定",
            format!("WTS 枚举失败：{err}"),
        )
        .coverage(Coverage::new(0, 0, 0)),
    }
}

pub(crate) fn investigate(
    request: &InvestigateRequest,
    _config: Option<&crate::config::agent_config::AgentConfig>,
) -> Result<Vec<Finding>, String> {
    let limit = request.top.max(1).min(500);
    Ok(vec![
        recent_finding(limit),
        failed_finding(limit),
        sessions_finding(limit),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(
        id: u32,
        user: &str,
        domain: &str,
        logon_type: &str,
        ip: &str,
    ) -> crate::telemetry::eventlog::RawEvent {
        let mut data_fields = BTreeMap::new();
        data_fields.insert("TargetUserName".to_string(), user.to_string());
        data_fields.insert("TargetDomainName".to_string(), domain.to_string());
        data_fields.insert("LogonType".to_string(), logon_type.to_string());
        data_fields.insert("IpAddress".to_string(), ip.to_string());
        crate::telemetry::eventlog::RawEvent {
            channel: SECURITY_CHANNEL.to_string(),
            record_id: 1,
            provider: "Microsoft-Windows-Security-Auditing".to_string(),
            provider_guid: None,
            event_id: id,
            level: 0,
            time_created: Some("2026-12-14T01:02:03Z".to_string()),
            computer: None,
            user_sid: None,
            process_id: None,
            thread_id: None,
            data_raw: None,
            data_fields,
            data_parse_error: None,
        }
    }

    #[test]
    fn logon_types_map_to_readable_names() {
        assert_eq!(logon_type_name("3"), "network(3)");
        assert_eq!(logon_type_name("10"), "remote_interactive(10)");
        assert_eq!(logon_type_name(""), "other/unknown");
    }

    #[test]
    fn event_row_renders_user_time_and_source() {
        let row = event_row(&event(4624, "alice", "CORP", "3", "10.0.0.5"));
        assert_eq!(row.label, "CORP\\alice");
        assert_eq!(row.value, "2026-12-14T01:02:03Z");
        assert!(row.note.contains("network(3)"));
        assert!(row.note.contains("from 10.0.0.5"));
    }

    /// 真机：三节齐全；Security 读不到时必须是 Unknown（带原因），不是空 + Ok。
    #[test]
    fn live_logins_never_pretends_empty_is_clean() {
        let request = InvestigateRequest {
            topic: "logins".to_string(),
            top: 20,
            ..InvestigateRequest::default()
        };
        let findings = investigate(&request, None).expect("logins");
        assert_eq!(findings.len(), 3);
        assert_eq!(findings[0].id, "logins.recent");
        assert_eq!(findings[1].id, "logins.failed");
        assert_eq!(findings[2].id, "logins.sessions");
        for finding in &findings[..2] {
            if finding.status == Status::Unknown {
                assert!(
                    finding.detail.contains("Security") || finding.detail.contains("通道"),
                    "{}",
                    finding.detail
                );
            }
        }
    }
}

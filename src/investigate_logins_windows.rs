//! 登录历史（Windows）：**谁登录过、失败过、现在谁还在**。
//!
//! 与 Linux 版同一题（`logins`），换的是事实来源：
//!
//! | 节 | 来源 |
//! |---|---|
//! | `logins.recent` | Security 通道 4624（成功登录） |
//! | `logins.failed` | Security 通道 4625（失败登录） |
//! | `logins.sessions` | WTS（`discovery::session_windows::list_sessions`，与 discovery 的 `session` 方向同一份数据） |
//!
//! ## 请求参数（与 Linux 版语义一致）
//!
//! - `limit`：每节最多多少条（默认 50，`normalize()` 已钳到 1..=200）；
//! - `since`：只看该 unix 秒（含）之后的事件；
//! - `source`：只保留来源 IP / CIDR 命中的记录（复用 Linux 版的 [`SourceFilter`]）。
//!
//! ## 三条边界（写进 limits，不假装覆盖）
//!
//! 1. **依赖审核策略**：没开"审核登录事件"时，Security 通道里**根本不会产生** 4624/4625 ——
//!    空结果不等于"没有登录"。读不到（无权限/通道缺失）给 `unknown` + 原因，不给空集。
//! 2. **按 EventID 过滤是在取回之后做的**：一次 `EvtQuery` 反向取最新 `limit × 5` 条（封顶 500），
//!    再从里面挑 4624 / 4625。极端混合的通道（大量其它事件）可能让本页条数偏少。
//! 3. 只解析标准字段（`TargetUserName` / `LogonType` / `IpAddress` / `WorkstationName`），
//!    不解析 4688 的命令行、不做行为判定。

use std::collections::BTreeMap;

use crate::doctor::Status;
use crate::investigate::{Coverage, Finding, InvestigateRequest, Row};
use crate::investigate_logins::SourceFilter;

const SECURITY_CHANNEL: &str = "Security";
const EVENT_LOGON_SUCCESS: u32 = 4624;
const EVENT_LOGON_FAILURE: u32 = 4625;
/// 一次取回的事件数 = `limit × 5`，封顶（`EvtQuery` 单批上限远高于此）。
const MAX_FETCH: usize = 500;

/// 一次取回多少条事件：`limit × 5`，封顶 500。
fn fetch_window(limit: usize) -> usize {
    limit.saturating_mul(5).min(MAX_FETCH)
}

/// 一次 Security 事件读取的结果。
enum SecurityEvents {
    Events(Vec<crate::telemetry::eventlog::RawEvent>),
    Unreadable(String),
}

fn read_security_events(fetch: usize) -> SecurityEvents {
    match crate::telemetry::eventlog_windows::collect(SECURITY_CHANNEL, None, fetch) {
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

/// `time_created`（RFC3339 UTC）→ unix 秒；解析不了返回 `None`。
fn event_unix_seconds(event: &crate::telemetry::eventlog::RawEvent) -> Option<i64> {
    let text = event.time_created.as_deref()?;
    time::OffsetDateTime::parse(text, &time::format_description::well_known::Rfc3339)
        .ok()
        .map(|dt| dt.unix_timestamp())
}

/// 事件是否满足 `since` / `source` 两个过滤（都缺省 = 全要）。
fn event_matches(
    event: &crate::telemetry::eventlog::RawEvent,
    since: Option<u64>,
    source: Option<&SourceFilter>,
) -> bool {
    if let Some(since) = since {
        match event_unix_seconds(event) {
            // 没有时间的记录不猜：保留（事件本身就是证据），由调用方在 limits 里说明
            Some(unix) => {
                if unix < since as i64 {
                    return false;
                }
            }
            None => {}
        }
    }
    if let Some(filter) = source {
        let ip_text = field(&event.data_fields, "IpAddress");
        let Ok(ip) = ip_text.trim().parse::<std::net::IpAddr>() else {
            return false;
        };
        if !filter.matches(ip) {
            return false;
        }
    }
    true
}

/// 4624 / 4625 的一行证据。
fn event_row(event: &crate::telemetry::eventlog::RawEvent) -> Row {
    let user = field(&event.data_fields, "TargetUserName");
    let domain = field(&event.data_fields, "TargetDomainName");
    let user_label = match (domain.is_empty(), user.is_empty()) {
        (true, true) => "<未知用户>".to_string(),
        (true, false) => user.to_string(),
        (false, true) => domain.to_string(),
        (false, false) => format!("{domain}\\{user}"),
    };
    let logon_type = logon_type_name(field(&event.data_fields, "LogonType"));
    let ip = field(&event.data_fields, "IpAddress");
    let workstation = field(&event.data_fields, "WorkstationName");
    let mut note = logon_type.to_string();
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

fn select_rows(
    events: &[crate::telemetry::eventlog::RawEvent],
    event_id: u32,
    limit: usize,
    since: Option<u64>,
    source: Option<&SourceFilter>,
) -> Vec<Row> {
    events
        .iter()
        .filter(|event| event.event_id == event_id)
        .filter(|event| event_matches(event, since, source))
        .rev()
        .take(limit)
        .map(event_row)
        .collect()
}

fn recent_finding(
    limit: usize,
    since: Option<u64>,
    source: Option<&SourceFilter>,
    fetched: usize,
) -> Finding {
    match read_security_events(fetched) {
        SecurityEvents::Unreadable(tag) => Finding::new(
            "logins.recent",
            Status::Unknown,
            "登录历史无法判定",
            format!("Security 通道不可读（{tag}）：需要管理员/SeSecurityPrivilege，或通道缺失"),
        )
        .coverage(Coverage::new(0, 0, 0))
        .limit("只读 Security 通道；4624 需要审核策略（Audit logon）开启"),
        SecurityEvents::Events(events) => {
            let rows = select_rows(&events, EVENT_LOGON_SUCCESS, limit, since, source);
            let total = rows.len();
            Finding::new(
                "logins.recent",
                Status::Ok,
                if rows.is_empty() {
                    "没有匹配的成功登录".to_string()
                } else {
                    "最近的登录记录".to_string()
                },
                format!(
                    "共 {total} 条 4624（取自 Security 通道最近 {fetched} 条事件，按 EventID 过滤）"
                ),
            )
            .rows(rows)
            .coverage(Coverage::new(total, 0, 0))
            .limit("只读 Security 通道最近一批事件；更早的需看事件日志归档")
            .limit("若审核策略没开（Audit logon），4624 根本不会产生——空结果不等于没有登录")
            .limit(format!(
                "按 EventID 过滤在取回之后做：一次取最近 {fetched} 条，再挑 4624；其它事件很多时本页可能偏少"
            ))
        }
    }
}

fn failed_finding(
    limit: usize,
    since: Option<u64>,
    source: Option<&SourceFilter>,
    fetched: usize,
) -> Finding {
    match read_security_events(fetched) {
        SecurityEvents::Unreadable(tag) => Finding::new(
            "logins.failed",
            Status::Unknown,
            "失败登录无法判定",
            format!("Security 通道不可读（{tag}）：需要管理员/SeSecurityPrivilege，或通道缺失"),
        )
        .coverage(Coverage::new(0, 0, 0))
        .limit("只读 Security 通道；4625 需要审核策略（Audit logon failure）开启"),
        SecurityEvents::Events(events) => {
            let rows = select_rows(&events, EVENT_LOGON_FAILURE, limit, since, source);
            let total = rows.len();
            let mut finding = Finding::new(
                "logins.failed",
                if total > 0 { Status::Warn } else { Status::Ok },
                if total == 0 {
                    "没有匹配的失败登录".to_string()
                } else {
                    format!("最近有 {total} 条失败登录")
                },
                format!(
                    "共 {total} 条 4625（取自 Security 通道最近 {fetched} 条事件，按 EventID 过滤）"
                ),
            )
            .rows(rows)
            .coverage(Coverage::new(total, 0, 0))
            .limit("只读 Security 通道最近一批事件；按来源 IP 的聚合留给规则层")
            .limit("若审核策略没开（Audit logon failure），4625 根本不会产生")
            .limit("失败登录的来源 IP 是证据本身；不做封禁动作");
            finding = finding.limit(format!(
                "按 EventID 过滤在取回之后做：一次取最近 {fetched} 条，再挑 4625"
            ));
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
            .limit("与 discovery 的 `session` 方向同一份 WTS 数据；只列本机交互/服务会话")
            .limit("`since` / `source` 不作用于当前会话：那是此刻的清单，不是历史事件");
            if hidden > 0 {
                finding = finding.limit(format!("另有 {hidden} 个会话未展示（用 `--limit` 调大）"));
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
    // 与 Linux 版一致：用 `limit`（每节条数），不是 `top`
    let limit = request.limit.max(1).min(200);
    let source = match request.source.as_deref() {
        Some(text) => Some(SourceFilter::parse(text)?),
        None => None,
    };
    let fetched = fetch_window(limit);
    Ok(vec![
        recent_finding(limit, request.since, source.as_ref(), fetched),
        failed_finding(limit, request.since, source.as_ref(), fetched),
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
        time: Option<&str>,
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
            time_created: time.map(str::to_string),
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
        let row = event_row(&event(
            4624,
            "alice",
            "CORP",
            "3",
            "10.0.0.5",
            Some("2026-12-14T01:02:03Z"),
        ));
        assert_eq!(row.label, "CORP\\alice");
        assert_eq!(row.value, "2026-12-14T01:02:03Z");
        assert!(row.note.contains("network(3)"));
        assert!(row.note.contains("from 10.0.0.5"));
    }

    /// 空用户名不冒充一个用户（显示 <未知用户>）。
    #[test]
    fn empty_user_is_labelled_unknown() {
        let row = event_row(&event(4625, "", "", "3", "10.0.0.9", None));
        assert_eq!(row.label, "<未知用户>");
        assert_eq!(row.value, "-");
    }

    /// since 过滤：早于 since 的记录被移除，时间解析不了的记录保留（不猜）。
    #[test]
    fn since_filters_older_events_and_keeps_untimed() {
        let events = vec![
            event(
                4624,
                "a",
                "D",
                "3",
                "10.0.0.1",
                Some("2026-12-14T00:00:00Z"),
            ),
            event(
                4624,
                "b",
                "D",
                "3",
                "10.0.0.2",
                Some("2026-12-15T00:00:00Z"),
            ),
            event(4624, "c", "D", "3", "10.0.0.3", None),
        ];
        // 2026-12-15T00:00:00Z 的 unix 秒
        // 2026-12-15T00:00:00Z 的 unix 秒
        let since = 1797292800u64;
        let rows = select_rows(&events, 4624, 10, Some(since), None);
        let labels: Vec<&str> = rows.iter().map(|row| row.label.as_str()).collect();
        assert!(labels.contains(&"D\\c"), "没有时间的记录保留：{labels:?}");
        assert!(labels.contains(&"D\\b"), "{labels:?}");
        assert!(
            !labels.contains(&"D\\a"),
            "早于 since 的应被移除：{labels:?}"
        );
    }

    /// source 过滤：IP / CIDR 命中才保留。
    #[test]
    fn source_filter_matches_ip_and_cidr() {
        let filter = SourceFilter::parse("10.0.0.0/24").expect("parse cidr");
        let events = vec![
            event(
                4625,
                "a",
                "D",
                "3",
                "10.0.0.5",
                Some("2026-12-15T00:00:00Z"),
            ),
            event(
                4625,
                "b",
                "D",
                "3",
                "10.0.1.5",
                Some("2026-12-15T00:00:00Z"),
            ),
            event(4625, "c", "D", "3", "-", Some("2026-12-15T00:00:00Z")),
        ];
        let rows = select_rows(&events, 4625, 10, None, Some(&filter));
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].label, "D\\a");
    }

    /// 非法 source 要报错（而不是静默不匹配）。
    #[test]
    fn invalid_source_is_rejected() {
        assert!(SourceFilter::parse("not-an-ip").is_err());
    }

    /// 真机：三节齐全；Security 读不到时必须是 Unknown（带原因），不是空 + Ok。
    #[test]
    fn live_logins_never_pretends_empty_is_clean() {
        let request = InvestigateRequest {
            topic: "logins".to_string(),
            limit: 20,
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

#[cfg(test)]
mod extra_tests {
    use super::*;

    fn event(id: u32, ip: &str, time: Option<&str>) -> crate::telemetry::eventlog::RawEvent {
        let mut data_fields = BTreeMap::new();
        data_fields.insert("TargetUserName".to_string(), "u".to_string());
        data_fields.insert("TargetDomainName".to_string(), "D".to_string());
        data_fields.insert("LogonType".to_string(), "3".to_string());
        data_fields.insert("IpAddress".to_string(), ip.to_string());
        crate::telemetry::eventlog::RawEvent {
            channel: SECURITY_CHANNEL.to_string(),
            record_id: 1,
            provider: "Microsoft-Windows-Security-Auditing".to_string(),
            provider_guid: None,
            event_id: id,
            level: 0,
            time_created: time.map(str::to_string),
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
    fn fetch_window_is_five_times_limit_capped_at_500() {
        assert_eq!(fetch_window(1), 5);
        assert_eq!(fetch_window(20), 100);
        assert_eq!(fetch_window(100), 500);
        assert_eq!(fetch_window(200), 500);
        assert_eq!(fetch_window(usize::MAX), 500);
    }

    #[test]
    fn every_known_logon_type_is_mapped() {
        let cases = [
            ("2", "interactive(2)"),
            ("3", "network(3)"),
            ("4", "batch(4)"),
            ("5", "service(5)"),
            ("7", "unlock(7)"),
            ("8", "network_cleartext(8)"),
            ("9", "new_credentials(9)"),
            ("10", "remote_interactive(10)"),
            ("11", "cached_interactive(11)"),
            ("99", "other/unknown"),
        ];
        for (code, expected) in cases {
            assert_eq!(logon_type_name(code), expected, "{code}");
        }
    }

    #[test]
    fn since_boundary_is_inclusive() {
        // 2026-12-15T00:00:00Z = 1797292800
        let at = event(4624, "10.0.0.1", Some("2026-12-15T00:00:00Z"));
        let before = event(4624, "10.0.0.1", Some("2026-12-14T23:59:59Z"));
        assert!(
            event_matches(&at, Some(1797292800), None),
            "等于 since 要保留"
        );
        assert!(!event_matches(&before, Some(1797292800), None));
    }

    #[test]
    fn select_rows_is_newest_first_and_limited() {
        let events = vec![
            event(4624, "10.0.0.1", Some("2026-12-15T01:00:00Z")),
            event(4625, "10.0.0.2", Some("2026-12-15T02:00:00Z")),
            event(4624, "10.0.0.3", Some("2026-12-15T03:00:00Z")),
        ];
        let rows = select_rows(&events, 4624, 10, None, None);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].value, "2026-12-15T03:00:00Z", "最新的在前");
        assert_eq!(rows[1].value, "2026-12-15T01:00:00Z");
        let one = select_rows(&events, 4624, 1, None, None);
        assert_eq!(one.len(), 1);
    }

    #[test]
    fn empty_events_select_nothing() {
        assert!(select_rows(&[], 4624, 10, None, None).is_empty());
    }

    #[test]
    fn source_filter_without_ip_field_is_excluded() {
        let filter = SourceFilter::parse("10.0.0.0/8").expect("cidr");
        // IpAddress 是 `-` → 不算命中
        let no_ip = event(4625, "-", Some("2026-12-15T00:00:00Z"));
        assert!(!event_matches(&no_ip, None, Some(&filter)));
    }
}

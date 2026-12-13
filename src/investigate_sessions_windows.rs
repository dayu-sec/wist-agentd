//! 会话调查（Windows）：**此刻有谁在这台机器上、从哪进来的**。
//!
//! 与 `persistence` 的分工：那一题回答"下次开机谁会自己跑"，这一题回答"现在谁在"。
//! 办公终端上它有两个用途：
//! 1. **合规**：一台机器同时有几个人在用（共享工位、远程运维都靠它取证）；
//! 2. **异常**：出现 RDP 会话、或同一台机器上并发多个交互用户，是最常见的入侵迹象之一。
//!
//! 证据边界：只读 WTS 的会话事实（用户名/状态/窗口站/客户端名），**不读用户目录、
//! 不抓屏、不碰进程内存**。"有人在用"不是问题，"多个不该同时出现的人在"才是线索。

use std::collections::BTreeSet;

use crate::discovery::session::SessionRow;
use crate::discovery::session_windows::list_sessions;
use crate::doctor::Status;
use crate::investigate::{Coverage, Finding, InvestigateRequest, Row};

/// 默认最多列这么多行。
const DEFAULT_TOP: usize = 30;

/// 会话状态的分类结果（纯函数产物，便于单测）。
#[derive(Debug, Default, PartialEq, Eq)]
struct SessionSummary {
    /// 登录着的人（去重、排序），只统计 active/connected 且用户名非空。
    interactive_users: Vec<String>,
    /// 远程（RDP）会话的 `客户端名@用户` 列表。
    remote_sessions: Vec<String>,
    /// 处于 active 的会话数。
    active_sessions: usize,
    /// 明确断开的会话数（断开的会话仍是证据：可能有人忘了注销）。
    disconnected_sessions: usize,
}

pub(crate) fn investigate(
    request: &InvestigateRequest,
    _config: Option<&crate::config::agent_config::AgentConfig>,
) -> Result<Vec<Finding>, String> {
    let top = request.top.max(1).min(DEFAULT_TOP);
    let sessions = list_sessions().map_err(|err| format!("enumerate sessions: {err}"))?;
    let summary = summarize(&sessions);

    Ok(vec![
        current_finding(&sessions, top),
        concurrent_users_finding(&summary),
        remote_finding(&summary, top),
    ])
}

/// 把会话表归约成"谁在、几个、从哪来"。
fn summarize(sessions: &[SessionRow]) -> SessionSummary {
    let mut users = BTreeSet::new();
    let mut remote = Vec::new();
    let mut active = 0usize;
    let mut disconnected = 0usize;

    for session in sessions {
        match session.state {
            "active" => active += 1,
            "disconnected" => disconnected += 1,
            _ => {}
        }
        let Some(user) = session.user_name() else {
            continue; // 服务会话没有用户名，不算"有人在用"
        };
        if matches!(session.state, "active" | "connected" | "idle") {
            users.insert(user.clone());
        }
        if let Some(client) = session
            .client_name
            .as_deref()
            .filter(|name| !name.is_empty())
        {
            remote.push(format!("{client}@{user}"));
        }
    }
    remote.sort();
    remote.dedup();

    SessionSummary {
        interactive_users: users.into_iter().collect(),
        remote_sessions: remote,
        active_sessions: active,
        disconnected_sessions: disconnected,
    }
}

/// 本节：完整会话表。
fn current_finding(sessions: &[SessionRow], top: usize) -> Finding {
    let mut rows = Vec::new();
    for session in sessions.iter().take(top) {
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
        rows.push(Row::new(format!("session {}", session.id), user, note));
    }
    let (rows, hidden) = truncate(rows, top);
    let mut finding = Finding::new(
        "session.current",
        Status::Ok,
        "当前登录会话",
        format!("共 {} 个会话", sessions.len()),
    )
    .rows(rows)
    .coverage(Coverage::new(sessions.len(), 0, 0));
    if hidden > 0 {
        finding = finding.limit(format!("另有 {hidden} 个会话未展示（用 `--top` 调大）"));
    }
    finding
}

/// 本节：并发交互用户。>1 就要看一眼（共享工位是合法的，入侵也是这个形状）。
fn concurrent_users_finding(summary: &SessionSummary) -> Finding {
    let count = summary.interactive_users.len();
    let rows = summary
        .interactive_users
        .iter()
        .map(|user| Row::new(user.clone(), "interactive", "有活动会话"))
        .collect();
    Finding::new(
        "session.concurrent_users",
        if count > 1 { Status::Warn } else { Status::Ok },
        "并发交互用户",
        if count > 1 {
            format!(
                "{count} 个用户同时有活动会话：{}（共享工位属正常，否则值得确认）",
                summary.interactive_users.join(" / ")
            )
        } else if count == 1 {
            format!(
                "1 个用户有活动会话（另有 {} 个已断开）",
                summary.disconnected_sessions
            )
        } else {
            "没有交互用户（只有服务会话）".to_string()
        },
    )
    .rows(rows)
    .coverage(Coverage::new(count, 0, 0))
}

/// 本节：远程会话（RDP）。
fn remote_finding(summary: &SessionSummary, top: usize) -> Finding {
    let rows: Vec<Row> = summary
        .remote_sessions
        .iter()
        .take(top)
        .map(|entry| Row::new(entry.clone(), "rdp", "远程桌面会话"))
        .collect();
    let (rows, hidden) = truncate(rows, top);
    let mut finding = Finding::new(
        "session.remote",
        if summary.remote_sessions.is_empty() {
            Status::Ok
        } else {
            Status::Warn
        },
        "远程会话",
        if summary.remote_sessions.is_empty() {
            format!(
                "没有远程会话（{} 个活动 / {} 个已断开）",
                summary.active_sessions, summary.disconnected_sessions
            )
        } else {
            format!(
                "发现 {} 个远程会话：{}",
                summary.remote_sessions.len(),
                summary.remote_sessions.join(" / ")
            )
        },
    )
    .rows(rows)
    .coverage(Coverage::new(summary.remote_sessions.len(), 0, 0));
    if hidden > 0 {
        finding = finding.limit(format!("另有 {hidden} 个远程会话未展示"));
    }
    finding
}

fn truncate(rows: Vec<Row>, top: usize) -> (Vec<Row>, usize) {
    let total = rows.len();
    let mut rows = rows;
    rows.truncate(top);
    (rows, total.saturating_sub(top))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session(
        id: u32,
        state: &'static str,
        user: Option<&str>,
        client: Option<&str>,
    ) -> SessionRow {
        SessionRow {
            id,
            state,
            user: user.map(str::to_string),
            domain: Some("CORP".to_string()),
            station: Some("Console".to_string()),
            client_name: client.map(str::to_string),
        }
    }

    /// 服务会话（无用户名）不算"有人在用"。
    #[test]
    fn service_sessions_are_not_interactive_users() {
        let summary = summarize(&[
            session(0, "connected", None, None),
            session(1, "active", Some("alice"), None),
        ]);
        assert_eq!(summary.interactive_users, vec!["CORP\\alice".to_string()]);
        assert_eq!(summary.active_sessions, 1);
    }

    /// 两个用户同时活动 = 并发告警；同名多会话只算一个人。
    #[test]
    fn concurrent_users_are_deduplicated() {
        let summary = summarize(&[
            session(1, "active", Some("alice"), None),
            session(2, "active", Some("alice"), None),
            session(3, "active", Some("bob"), None),
        ]);
        assert_eq!(
            summary.interactive_users,
            vec!["CORP\\alice".to_string(), "CORP\\bob".to_string()]
        );
    }

    /// 远程会话要带客户端名；断开状态仍计入"已断开"证据。
    #[test]
    fn remote_sessions_carry_the_client_and_disconnected_is_counted() {
        let summary = summarize(&[
            session(1, "active", Some("alice"), Some("LAPTOP-7")),
            session(2, "disconnected", Some("bob"), None),
        ]);
        assert_eq!(
            summary.remote_sessions,
            vec!["LAPTOP-7@CORP\\alice".to_string()]
        );
        assert_eq!(summary.disconnected_sessions, 1);
    }

    /// `idle` 算"有人在用"（锁屏也是人），`listen`/`reset` 不算。
    #[test]
    fn idle_counts_as_interactive_but_listen_does_not() {
        let summary = summarize(&[
            session(1, "idle", Some("alice"), None),
            session(2, "listen", Some("bob"), None),
            session(3, "reset", Some("carol"), None),
        ]);
        assert_eq!(summary.interactive_users, vec!["CORP\\alice".to_string()]);
    }

    /// 真机：三节齐全；会话数应与采集侧一致。
    #[test]
    fn live_investigation_returns_findings() {
        let request = InvestigateRequest::default();
        let findings = investigate(&request, None).expect("investigate sessions");
        let ids: Vec<&str> = findings.iter().map(|finding| finding.id).collect();
        assert_eq!(
            ids,
            vec![
                "session.current",
                "session.concurrent_users",
                "session.remote"
            ]
        );
        assert!(findings[0].coverage.checked > 0, "本机至少应有服务会话");
    }
}

//! 用户会话面：**谁在用这台机器**（办公终端资产账单的地基）。
//!
//! 服务器可以只关心"机器在不在"，办公电脑必须回答"谁在用、什么时候登录、是不是 RDP 进来的"。
//! 每个会话一条资源（`kind = "session"`），而不是把它塞进主机属性——一台机器可以同时有
//! 控制台会话、RDP 会话、服务会话，属性表达不了"多条"。
//!
//! 平台：
//! - Windows → [`session_windows`]（WTS API）；
//! - macOS / Linux → 暂未实现，**明确返回 `unobserved`**（不是空集）：未实现必须说出来，
//!   否则页面上就是"这个面永远没数据"，没人会去查。

use std::collections::BTreeMap;

use wist_contracts::discovery::DiscoveryOrigin;
#[cfg(windows)]
use wist_contracts::discovery::{DiscoveredResource, DiscoveredTarget};
use wist_shared::time::now_rfc3339;

#[cfg(windows)]
use super::host::default_host_id;
use super::{DiscoveryError, DiscoveryProbe, DiscoverySourceKind, ProbeOutput};

/// 会话面的刷新间隔：会话变化是人的动作，分钟级足够。
const SESSION_INTERVAL: std::time::Duration = std::time::Duration::from_secs(300);

pub(crate) struct SessionDiscoveryProbe;

impl DiscoveryProbe for SessionDiscoveryProbe {
    fn name(&self) -> &'static str {
        "session"
    }

    fn source(&self) -> DiscoverySourceKind {
        DiscoverySourceKind::LocalRuntime
    }

    fn refresh_interval(&self) -> std::time::Duration {
        SESSION_INTERVAL
    }

    fn refresh(&self, _now: std::time::SystemTime) -> Result<ProbeOutput, DiscoveryError> {
        let now = now_rfc3339();
        let source = self.source();

        #[cfg(not(windows))]
        {
            // 明确声明"这台机器上这个面还没有实现"，而不是假装"没有会话"。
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
                unobserved: vec![super::UnobservedSource {
                    subject: self.name().to_string(),
                    location: String::new(),
                    detail: "session discovery is not implemented on this platform yet".to_string(),
                }],
            })
        }

        #[cfg(windows)]
        {
            let host_id = default_host_id();
            let rows = match super::session_windows::list_sessions() {
                Ok(rows) => rows,
                Err(err) => {
                    return Err(super::probe_failed(
                        self.name(),
                        source,
                        format!("enumerate sessions: {err}"),
                    ));
                }
            };

            let mut resources = Vec::with_capacity(rows.len());
            let mut targets = Vec::with_capacity(rows.len());
            for row in rows {
                let resource_id = format!("{host_id}:session:{}", row.id);
                let attributes = attributes_for(&row);
                resources.push(DiscoveredResource {
                    resource_id: resource_id.clone(),
                    kind: "session".to_string(),
                    origin_idx: 0,
                    attributes,
                    discovered_at: now.clone(),
                    last_seen_at: now.clone(),
                    health: "healthy".to_string(),
                    source: self.name().to_string(),
                });
                targets.push(DiscoveredTarget {
                    target_id: format!("{resource_id}:session"),
                    kind: "session".to_string(),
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

/// 一个会话在发现面里的属性。
///
/// 取值全部是**稳定 token**（不随语言变）：`state` 用 WTS 的状态语义，
/// `user` 用 `DOMAIN\user`（读不到就不写，不写空串）。
#[cfg_attr(not(windows), allow(dead_code))]
fn attributes_for(row: &SessionRow) -> BTreeMap<String, String> {
    let mut attributes = BTreeMap::new();
    attributes.insert("session.id".to_string(), row.id.to_string());
    attributes.insert("session.state".to_string(), row.state.to_string());
    if let Some(station) = &row.station {
        attributes.insert("session.station".to_string(), station.clone());
    }
    if let Some(user) = row.user_name() {
        attributes.insert("session.user".to_string(), user);
    }
    if let Some(client) = &row.client_name {
        attributes.insert("session.client".to_string(), client.clone());
    }
    if let Some(address) = &row.client_address {
        attributes.insert("session.client.address".to_string(), address.clone());
        // 兼容更短的读取键；两个值同源，避免不同消费方重新解析。
        attributes.insert("session.client_ip".to_string(), address.clone());
    }
    if let Some(logon_time) = &row.logon_time {
        attributes.insert("session.logon_time".to_string(), logon_time.clone());
    }
    attributes
}

/// 一个会话的全部事实（平台无关的中间形态，便于单测）。
#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SessionRow {
    pub id: u32,
    /// `active` / `connected` / `disconnected` / `idle` / `listen` / `reset` / `down` / `unknown`
    pub state: &'static str,
    pub user: Option<String>,
    pub domain: Option<String>,
    pub station: Option<String>,
    pub client_name: Option<String>,
    /// 客户端 IP（`WTS_CLIENT_ADDRESS`：IPv4 `Address[2..6]` / IPv6 `Address[0..16]`）。
    pub client_address: Option<String>,
    /// 登录时间（WTSINFOEX 的 FILETIME → UTC RFC3339）。
    pub logon_time: Option<String>,
}

#[cfg_attr(not(windows), allow(dead_code))]
impl SessionRow {
    /// `DOMAIN\user`；只有用户没域时给 `user`；都没有 = `None`。
    pub(crate) fn user_name(&self) -> Option<String> {
        match (&self.domain, &self.user) {
            (Some(domain), Some(user)) if !domain.is_empty() && !user.is_empty() => {
                Some(format!("{domain}\\{user}"))
            }
            (_, Some(user)) if !user.is_empty() => Some(user.clone()),
            _ => None,
        }
    }
}

/// WTS 连接状态 → 稳定 token。
///
/// `WTSListen` / `WTSDown` 这类不是"有人在用"，但必须保留：它们说明"这个会话槽位存在"。
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub(crate) fn state_token(state: i32) -> &'static str {
    match state {
        0 => "active",
        1 => "connected",
        2 => "connect_query",
        3 => "shadow",
        4 => "disconnected",
        5 => "idle",
        6 => "listen",
        7 => "reset",
        8 => "down",
        9 => "init",
        _ => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(id: u32, state: &'static str) -> SessionRow {
        SessionRow {
            id,
            state,
            user: Some("alice".to_string()),
            domain: Some("CORP".to_string()),
            station: Some("Console".to_string()),
            client_name: None,
            client_address: None,
            logon_time: None,
        }
    }

    /// 会话属性必须能表达"多条"：一台机器上控制台 + RDP + 服务会话同时存在。
    #[test]
    fn attributes_carry_identity_and_state() {
        let attributes = attributes_for(&row(1, "active"));
        assert_eq!(attributes["session.id"], "1");
        assert_eq!(attributes["session.state"], "active");
        assert_eq!(attributes["session.user"], "CORP\\alice");
        assert_eq!(attributes["session.station"], "Console");
        assert!(!attributes.contains_key("session.client"));
    }

    /// 没有域时只写用户名；用户名为空时**不写** `session.user`（不写空串）。
    #[test]
    fn user_name_degrades_without_domain() {
        let mut session = row(2, "disconnected");
        session.domain = None;
        assert_eq!(attributes_for(&session)["session.user"], "alice");

        session.user = None;
        assert!(!attributes_for(&session).contains_key("session.user"));
    }

    /// RDP 会话要带来源客户端名（谁连进来的）。
    #[test]
    fn remote_sessions_carry_the_client_name() {
        let mut session = row(3, "active");
        session.client_name = Some("LAPTOP-42".to_string());
        assert_eq!(attributes_for(&session)["session.client"], "LAPTOP-42");
    }

    #[test]
    fn windows_session_details_are_additive_attributes() {
        let mut session = row(3, "active");
        session.client_address = Some("10.0.0.5".to_string());
        session.logon_time = Some("2026-12-21T07:30:12Z".to_string());
        let attributes = attributes_for(&session);
        assert_eq!(attributes["session.client.address"], "10.0.0.5");
        assert_eq!(attributes["session.client_ip"], "10.0.0.5");
        assert_eq!(attributes["session.logon_time"], "2026-12-21T07:30:12Z");
        // Existing consumers keep their old keys.
        assert_eq!(attributes["session.user"], "CORP\\alice");
    }

    #[test]
    fn state_tokens_are_stable() {
        assert_eq!(state_token(0), "active");
        assert_eq!(state_token(4), "disconnected");
        assert_eq!(state_token(6), "listen");
        assert_eq!(state_token(9), "init");
        assert_eq!(state_token(999), "unknown");
    }

    /// 真机：本机至少要能枚举出会话，且状态是稳定 token。
    #[cfg(windows)]
    #[test]
    fn live_sessions_are_enumerable() {
        let rows = super::super::session_windows::list_sessions().expect("enumerate sessions");
        assert!(!rows.is_empty(), "Windows 上至少应有服务会话（session 0）");
        for row in &rows {
            assert!(
                [
                    "active",
                    "connected",
                    "connect_query",
                    "shadow",
                    "disconnected",
                    "idle",
                    "listen",
                    "reset",
                    "down",
                    "init",
                    "unknown"
                ]
                .contains(&row.state),
                "session {}: 状态 `{}` 不是稳定 token",
                row.id,
                row.state
            );
        }
    }
}

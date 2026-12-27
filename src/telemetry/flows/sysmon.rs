//! Sysmon Event ID 3（Network connection detected）→ `wist.sysmon_flow/v1` 记录。
//!
//! 纯映射层：只在「事件日志 → 记录」这一步做判定，不碰 EvtApi / 游标。EvtApi 在
//! `telemetry::eventlog_windows`，运行时接线在 `runtime::daemon_flows`。这样映射与
//! 字段口径可以在所有平台上单测（与 `telemetry::eventlog` 的分层同一取向）。

#![cfg_attr(not(windows), allow(dead_code))]

use std::collections::BTreeMap;
use std::net::IpAddr;

use wist_contracts::flow_origin::{
    INITIATED_DIRECTION_IN, INITIATED_DIRECTION_OUT, INSTIGATED_BY_LOCAL, INSTIGATED_BY_REMOTE,
    TRAFFIC_ROLE_ENDPOINT,
};
use wist_contracts::sysmon_flow::{
    CHANNEL_SYSMON_OPERATIONAL, EVENT_ID_NETWORK_CONNECTION, PROTOCOL_TCP, PROTOCOL_UDP,
    RECORD_SCHEMA_V1, SOURCE_SYSMON, SysmonFlowRecord,
};

use crate::telemetry::eventlog::RawEvent;

/// 一条记录的采集实例 / 主机身份（与 `HostFlowV2Record` 的 `collector_instance_id` /
/// `host_id` / `host_name` 同源：agent 身份 + 事实摘要）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SysmonFlowCtx<'a> {
    pub(crate) collector_instance_id: &'a str,
    pub(crate) host_id: &'a str,
    pub(crate) host_name: Option<&'a str>,
}

/// 把一条事件日志记录映射成 Sysmon 流记录。
///
/// 返回 `None` 的两种情况都**不产出记录**：
/// - 不是 Event ID 3（同一通道里还有 1/22/… 等事件，调用方按 ID 过滤）；
/// - 必需字段缺失或非法（Protocol / Initiated / Source* / Destination* / UtcTime）。
///
/// 返回前再跑一次契约的 `validate()`，确保任何分支都不会造出过不了版本闸门的记录。
pub(crate) fn record_from_event(
    event: &RawEvent,
    ctx: &SysmonFlowCtx<'_>,
) -> Option<SysmonFlowRecord> {
    if event.event_id != EVENT_ID_NETWORK_CONNECTION {
        return None;
    }
    // 通道名大小写不敏感地核对，记录里写契约常量（`validate()` 按精确值检查）。
    if !event
        .channel
        .eq_ignore_ascii_case(CHANNEL_SYSMON_OPERATIONAL)
    {
        return None;
    }
    let fields = &event.data_fields;
    let event_time = parse_sysmon_utc_time(field(fields, "UtcTime")?)?;
    let protocol = match field(fields, "Protocol")?.to_ascii_lowercase().as_str() {
        "tcp" => PROTOCOL_TCP,
        "udp" => PROTOCOL_UDP,
        _ => return None,
    };
    let initiated = match field(fields, "Initiated")?.to_ascii_lowercase().as_str() {
        "true" => true,
        "false" => false,
        _ => return None,
    };

    let source_addr = required_address(field(fields, "SourceIp")?)?;
    let source_port = required_port(field(fields, "SourcePort")?)?;
    let destination_addr = required_address(field(fields, "DestinationIp")?)?;
    let destination_port = required_port(field(fields, "DestinationPort")?)?;
    let source_hostname = optional_field(fields, "SourceHostname");
    let destination_hostname = optional_field(fields, "DestinationHostname");

    // `Initiated` 说的是**本机**是不是发起方：本机=true 时本机就是 Source 端。
    let (
        instigated_by,
        initiated_direction,
        local_addr,
        local_port,
        remote_addr,
        remote_port,
        local_hostname,
        remote_hostname,
    ) = if initiated {
        (
            INSTIGATED_BY_LOCAL,
            INITIATED_DIRECTION_OUT,
            source_addr,
            source_port,
            destination_addr,
            destination_port,
            source_hostname,
            destination_hostname,
        )
    } else {
        (
            INSTIGATED_BY_REMOTE,
            INITIATED_DIRECTION_IN,
            destination_addr,
            destination_port,
            source_addr,
            source_port,
            destination_hostname,
            source_hostname,
        )
    };

    let record = SysmonFlowRecord {
        record_schema: RECORD_SCHEMA_V1.to_string(),
        source: SOURCE_SYSMON.to_string(),
        collector_instance_id: ctx.collector_instance_id.to_string(),
        host_id: ctx.host_id.to_string(),
        host_name: ctx
            .host_name
            .filter(|name| !name.is_empty())
            .map(str::to_string),
        channel: CHANNEL_SYSMON_OPERATIONAL.to_string(),
        event_id: event.event_id,
        event_record_id: event.record_id,
        event_time,
        traffic_role: TRAFFIC_ROLE_ENDPOINT.to_string(),
        instigated_by: instigated_by.to_string(),
        initiated_direction: initiated_direction.to_string(),
        direction: initiated_direction.to_string(),
        protocol: protocol.to_string(),
        local_addr,
        local_port,
        remote_addr,
        remote_port,
        local_hostname,
        remote_hostname,
        image: optional_field(fields, "Image"),
        process_guid: optional_field(fields, "ProcessGuid"),
        process_id: optional_field(fields, "ProcessId").and_then(|text| text.parse::<u32>().ok()),
        user: optional_field(fields, "User"),
    };
    record.validate().ok()?;
    Some(record)
}

/// 取一个必填字段：缺失、空串、纯空白都算缺失。
fn field<'a>(fields: &'a BTreeMap<String, String>, key: &str) -> Option<&'a str> {
    fields
        .get(key)
        .map(|value| value.trim())
        .filter(|value| !value.is_empty())
}

/// 可选字段：缺失/空白 → `None`（不写空字符串，`validate()` 后省略该键）。
fn optional_field(fields: &BTreeMap<String, String>, key: &str) -> Option<String> {
    field(fields, key).map(str::to_string)
}

fn required_address(text: &str) -> Option<String> {
    text.parse::<IpAddr>().ok()?;
    Some(text.to_string())
}

fn required_port(text: &str) -> Option<String> {
    (!text.is_empty()
        && text.bytes().all(|byte| byte.is_ascii_digit())
        && text.parse::<u16>().is_ok())
    .then(|| text.to_string())
}

/// Sysmon `UtcTime`（UTC，形如 `2026-12-20 07:00:00.123`）→ RFC3339 UTC。
///
/// 分母可选（最多 9 位纳秒）；尾随零去掉（`.1230000` → `.123`，全零则不带小数点）。
/// 日期/时间越界直接拒绝（不猜、不填补）。没有时区后缀——Sysmon 的 UtcTime 本来就是 UTC。
fn parse_sysmon_utc_time(text: &str) -> Option<String> {
    let (date, rest) = text.split_once(' ').or_else(|| text.split_once('T'))?;
    let mut date_parts = date.split('-');
    let year = fixed_digits(date_parts.next()?, 4)?;
    let month = fixed_digits(date_parts.next()?, 2)?;
    let day = fixed_digits(date_parts.next()?, 2)?;
    if date_parts.next().is_some() || !(1..=12).contains(&month) {
        return None;
    }
    if day == 0 || day > days_in_month(year, month) {
        return None;
    }

    let (time, fraction) = match rest.split_once('.') {
        Some((time, fraction)) => (time, Some(fraction)),
        None => (rest, None),
    };
    let mut time_parts = time.split(':');
    let hour = fixed_digits(time_parts.next()?, 2)?;
    let minute = fixed_digits(time_parts.next()?, 2)?;
    let second = fixed_digits(time_parts.next()?, 2)?;
    if time_parts.next().is_some() || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let fraction = match fraction {
        Some(fraction) => {
            if fraction.is_empty()
                || fraction.len() > 9
                || !fraction.bytes().all(|byte| byte.is_ascii_digit())
            {
                return None;
            }
            let trimmed = fraction.trim_end_matches('0');
            (!trimmed.is_empty()).then_some(trimmed)
        }
        None => None,
    };

    let mut out = format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}");
    if let Some(fraction) = fraction {
        out.push('.');
        out.push_str(fraction);
    }
    out.push('Z');
    Some(out)
}

fn fixed_digits(text: &str, len: usize) -> Option<u32> {
    (text.len() == len && text.bytes().all(|byte| byte.is_ascii_digit()))
        .then(|| text.parse().ok())?
}

fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400)) => {
            29
        }
        2 => 28,
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHANNEL: &str = CHANNEL_SYSMON_OPERATIONAL;

    fn ctx() -> SysmonFlowCtx<'static> {
        SysmonFlowCtx {
            collector_instance_id: "agent-host-1",
            host_id: "host-1",
            host_name: Some("WIN-OFFICE-01"),
        }
    }

    fn fields(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
            .collect()
    }

    /// 一条本机发起的 TCP 连接（Sysmon Event ID 3 的典型对象）。
    fn network_event() -> RawEvent {
        RawEvent {
            channel: CHANNEL.to_string(),
            record_id: 1_234_567,
            provider: "Microsoft-Windows-Sysmon".to_string(),
            event_id: EVENT_ID_NETWORK_CONNECTION,
            level: 4,
            computer: Some("WIN-OFFICE-01".to_string()),
            data_fields: fields(&[
                ("UtcTime", "2026-12-20 07:00:00.123"),
                ("ProcessGuid", "{11111111-2222-3333-4444-555555555555}"),
                ("ProcessId", "4242"),
                ("Image", r"C:\Windows\System32\curl.exe"),
                ("User", r"HOST\alice"),
                ("Protocol", "tcp"),
                ("Initiated", "true"),
                ("SourceIsIpv6", "false"),
                ("SourceIp", "10.0.0.5"),
                ("SourceHostname", "win-box"),
                ("SourcePort", "50123"),
                ("DestinationIsIpv6", "false"),
                ("DestinationIp", "93.184.216.34"),
                ("DestinationHostname", "example.com"),
                ("DestinationPort", "443"),
            ]),
            ..RawEvent::default()
        }
    }

    #[test]
    fn maps_a_local_outbound_tcp_connection() {
        let record = record_from_event(&network_event(), &ctx()).expect("map");
        assert_eq!(record.record_schema, RECORD_SCHEMA_V1);
        assert_eq!(record.source, SOURCE_SYSMON);
        assert_eq!(record.collector_instance_id, "agent-host-1");
        assert_eq!(record.host_id, "host-1");
        assert_eq!(record.host_name.as_deref(), Some("WIN-OFFICE-01"));
        assert_eq!(record.channel, CHANNEL_SYSMON_OPERATIONAL);
        assert_eq!(record.event_id, 3);
        assert_eq!(record.event_record_id, 1_234_567);
        assert_eq!(record.event_time, "2026-12-20T07:00:00.123Z");
        assert_eq!(record.traffic_role, "endpoint");
        assert_eq!(record.instigated_by, "local");
        assert_eq!(record.initiated_direction, "out");
        assert_eq!(record.direction, "out");
        assert_eq!(record.protocol, "6");
        assert_eq!(record.local_addr, "10.0.0.5");
        assert_eq!(record.local_port, "50123");
        assert_eq!(record.remote_addr, "93.184.216.34");
        assert_eq!(record.remote_port, "443");
        assert_eq!(record.local_hostname.as_deref(), Some("win-box"));
        assert_eq!(record.remote_hostname.as_deref(), Some("example.com"));
        assert_eq!(
            record.image.as_deref(),
            Some(r"C:\Windows\System32\curl.exe")
        );
        assert_eq!(
            record.process_guid.as_deref(),
            Some("{11111111-2222-3333-4444-555555555555}")
        );
        assert_eq!(record.process_id, Some(4242));
        assert_eq!(record.user.as_deref(), Some(r"HOST\alice"));
        assert_eq!(record.validate(), Ok(()));
    }

    #[test]
    fn maps_a_remote_initiated_connection_with_swapped_endpoints() {
        let mut event = network_event();
        event.data_fields.insert("Initiated".into(), "false".into());
        event
            .data_fields
            .insert("SourceIp".into(), "203.0.113.9".into());
        event
            .data_fields
            .insert("SourcePort".into(), "51515".into());
        event
            .data_fields
            .insert("SourceHostname".into(), "remote.example".into());
        event
            .data_fields
            .insert("DestinationIp".into(), "10.0.0.5".into());
        event
            .data_fields
            .insert("DestinationPort".into(), "443".into());
        event
            .data_fields
            .insert("DestinationHostname".into(), "srv.corp.example".into());

        let record = record_from_event(&event, &ctx()).expect("map");
        assert_eq!(record.instigated_by, "remote");
        assert_eq!(record.initiated_direction, "in");
        assert_eq!(record.direction, "in");
        assert_eq!(record.local_addr, "10.0.0.5");
        assert_eq!(record.local_port, "443");
        assert_eq!(record.remote_addr, "203.0.113.9");
        assert_eq!(record.remote_port, "51515");
        assert_eq!(record.local_hostname.as_deref(), Some("srv.corp.example"));
        assert_eq!(record.remote_hostname.as_deref(), Some("remote.example"));
        assert_eq!(record.validate(), Ok(()));
    }

    #[test]
    fn maps_udp_and_ipv6_and_normalizes_time() {
        let mut event = network_event();
        event.data_fields.insert("Protocol".into(), "udp".into());
        event
            .data_fields
            .insert("UtcTime".into(), "2026-12-20 07:00:00".into());
        event
            .data_fields
            .insert("SourceIp".into(), "2001:db8::1".into());
        event
            .data_fields
            .insert("DestinationIp".into(), "2001:db8::2".into());
        // 可选字段缺省 / 空白都不写。
        for key in [
            "SourceHostname",
            "DestinationHostname",
            "Image",
            "ProcessGuid",
            "ProcessId",
            "User",
        ] {
            event.data_fields.remove(key);
        }

        let record = record_from_event(&event, &ctx()).expect("map");
        assert_eq!(record.protocol, "17");
        assert_eq!(record.local_addr, "2001:db8::1");
        assert_eq!(record.remote_addr, "2001:db8::2");
        assert_eq!(record.event_time, "2026-12-20T07:00:00Z");
        assert_eq!(record.local_hostname, None);
        assert_eq!(record.remote_hostname, None);
        assert_eq!(record.image, None);
        assert_eq!(record.process_guid, None);
        assert_eq!(record.process_id, None);
        assert_eq!(record.user, None);
        assert_eq!(record.validate(), Ok(()));
    }

    #[test]
    fn optional_fields_are_omitted_when_blank_or_malformed() {
        let mut event = network_event();
        event
            .data_fields
            .insert("SourceHostname".into(), "   ".into());
        event
            .data_fields
            .insert("ProcessId".into(), "not-a-number".into());
        let record = record_from_event(&event, &ctx()).expect("map");
        assert_eq!(record.local_hostname, None);
        assert_eq!(record.process_id, None);
        assert_eq!(record.validate(), Ok(()));
    }

    #[test]
    fn non_network_events_are_not_mapped() {
        let mut event = network_event();
        event.event_id = 1;
        assert!(record_from_event(&event, &ctx()).is_none());
        event.event_id = 22;
        assert!(
            record_from_event(&event, &ctx()).is_none(),
            "Sysmon ID 1/22 走 windows-evtlog-sysmon 日志记录，不产出网络流记录"
        );
    }

    #[test]
    fn wrong_channel_is_not_mapped() {
        let mut event = network_event();
        event.channel = "Security".into();
        assert!(record_from_event(&event, &ctx()).is_none());

        // 大小写不敏感地认通道（XML 里的大小写不保证），记录写回契约常量。
        let mut event = network_event();
        event.channel = CHANNEL_SYSMON_OPERATIONAL.to_ascii_lowercase();
        let record = record_from_event(&event, &ctx()).expect("map");
        assert_eq!(record.channel, CHANNEL_SYSMON_OPERATIONAL);
    }

    #[test]
    fn missing_or_invalid_required_fields_drop_the_event() {
        let cases: [(&str, &str); 8] = [
            ("UtcTime", "not-a-time"),
            ("Protocol", "icmp"),
            ("Initiated", "maybe"),
            ("SourceIp", "not-an-ip"),
            ("DestinationIp", ""),
            ("SourcePort", "70000"),
            ("DestinationPort", "https"),
            ("UtcTime", "2026-13-40 07:00:00"),
        ];
        for (key, value) in cases {
            let mut event = network_event();
            event.data_fields.insert(key.to_string(), value.to_string());
            assert!(
                record_from_event(&event, &ctx()).is_none(),
                "{key}={value} 必须被拒绝"
            );
        }
        // 必需字段整个缺失也拒绝。
        let mut event = network_event();
        event.data_fields.remove("UtcTime");
        assert!(record_from_event(&event, &ctx()).is_none());
    }

    #[test]
    fn utc_time_parsing_is_strict_and_normalizes_fractions() {
        assert_eq!(
            parse_sysmon_utc_time("2026-12-20 07:00:00.1230000").as_deref(),
            Some("2026-12-20T07:00:00.123Z")
        );
        assert_eq!(
            parse_sysmon_utc_time("2026-12-20T07:00:00.000").as_deref(),
            Some("2026-12-20T07:00:00Z")
        );
        assert_eq!(
            parse_sysmon_utc_time("2024-02-29 23:59:59.123456789").as_deref(),
            Some("2024-02-29T23:59:59.123456789Z")
        );
        for bad in [
            "2025-02-29 00:00:00",
            "2026-12-20 24:00:00",
            "2026-12-20 07:60:00",
            "2026-12-20 07:00:60",
            "2026-12-20 07:00:00.",
            "2026-12-20 07:00:00.1234567890",
            "2026-12-20 07:00:00Z",
            "not-a-date",
        ] {
            assert!(
                parse_sysmon_utc_time(bad).is_none(),
                "{bad} 不该被当成合法 UtcTime"
            );
        }
    }

    #[test]
    fn missing_host_name_in_context_is_not_written() {
        let ctx = SysmonFlowCtx {
            collector_instance_id: "agent-1",
            host_id: "host-1",
            host_name: None,
        };
        let record = record_from_event(&network_event(), &ctx).expect("map");
        assert_eq!(record.host_name, None);
    }

    #[cfg(windows)]
    mod windows_live_tests {
        use super::*;
        use crate::telemetry::eventlog_windows::{self, EvtFailure};

        #[test]
        #[ignore = "需要真实 Sysmon 通道（未安装或已禁用的机器会走对应的原因）"]
        fn live_sysmon_channel_state_is_reported_honestly() {
            match eventlog_windows::channel_enabled(CHANNEL_SYSMON_OPERATIONAL) {
                Ok(true) => {
                    let batch = eventlog_windows::collect(CHANNEL_SYSMON_OPERATIONAL, None, 50)
                        .expect("query Sysmon channel");
                    for event in batch.events.iter().filter(|event| event.event_id == 3) {
                        if let Some(record) = record_from_event(event, &ctx()) {
                            assert_eq!(record.validate(), Ok(()), "{record:?}");
                        }
                    }
                }
                Ok(false) => eprintln!("skip: Sysmon Operational 通道存在但已禁用"),
                Err(
                    EvtFailure::ChannelMissing(_)
                    | EvtFailure::ChannelDisabled(_)
                    | EvtFailure::Permission(_),
                ) => {}
                Err(other) => panic!("Sysmon 通道状态必须是可解释的一类，实际 {other:?}"),
            }
        }

        /// 管理员真机验收：从真实 Sysmon Operational 通道只取 Event ID 3，
        /// 确认 agentd 的 mapping 确实能产出可过契约校验的记录（不是仅合成样例）。
        #[test]
        #[ignore = "需要管理员和已产生 Event ID 3 的真实 Sysmon 通道"]
        fn live_sysmon_event3_maps_to_valid_flow_records() {
            let filter = wist_contracts::work::ExporterEventFilter {
                include_event_ids: vec![EVENT_ID_NETWORK_CONNECTION],
                exclude_event_ids: Vec::new(),
            };
            match eventlog_windows::collect_filtered(
                CHANNEL_SYSMON_OPERATIONAL,
                None,
                50,
                Some(&filter),
            ) {
                Ok(batch) => {
                    let mapped: Vec<_> = batch
                        .events
                        .iter()
                        .filter_map(|event| record_from_event(event, &ctx()))
                        .collect();
                    println!(
                        "live Sysmon ID 3: events={} mapped={}",
                        batch.events.len(),
                        mapped.len()
                    );
                    assert!(
                        batch
                            .events
                            .iter()
                            .all(|event| event.event_id == EVENT_ID_NETWORK_CONNECTION),
                        "filter returned non-ID-3 events"
                    );
                    assert!(!mapped.is_empty(), "no real Event ID 3 mapped");
                    for record in mapped {
                        assert_eq!(record.validate(), Ok(()), "{record:?}");
                    }
                }
                Err(EvtFailure::Permission(_)) => {
                    eprintln!("Sysmon 通道需要管理员权限；先以管理员运行此验收")
                }
                Err(err) => panic!("Sysmon filtered query failed: {err:?}"),
            }
        }

        /// 游标落盘 → 重启读回 → 用读回的游标再查：不重复交付。
        #[tokio::test]
        #[ignore = "需要真实 Sysmon 通道"]
        async fn live_sysmon_cursor_restart_does_not_redeliver() {
            let Ok(true) = eventlog_windows::channel_enabled(CHANNEL_SYSMON_OPERATIONAL) else {
                eprintln!("skip: Sysmon Operational 通道不可用");
                return;
            };
            let first = eventlog_windows::collect(CHANNEL_SYSMON_OPERATIONAL, None, 50)
                .expect("query Sysmon channel");
            let Some(cursor) = first.next else {
                eprintln!("skip: 通道里暂时没有事件");
                return;
            };

            let state_dir = std::env::temp_dir().join(format!(
                "wist-agentd-sysmon-live-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .expect("clock")
                    .as_nanos()
            ));
            crate::state_store::sysmon_flow::save_async(&state_dir, "live", cursor)
                .await
                .expect("save cursor");
            let loaded = crate::state_store::sysmon_flow::load_async(&state_dir, "live")
                .await
                .expect("load cursor")
                .expect("cursor exists");
            assert_eq!(loaded, cursor);

            let again = eventlog_windows::collect(CHANNEL_SYSMON_OPERATIONAL, Some(loaded), 50)
                .expect("query after cursor");
            assert!(
                again.events.iter().all(|event| event.record_id > cursor),
                "游标之后不应重复交付（cursor={cursor}）"
            );
            let _ = tokio::fs::remove_dir_all(&state_dir).await;
        }
    }
}

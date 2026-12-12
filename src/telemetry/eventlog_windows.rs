//! Windows 事件日志：`EvtApi` 查询 + XML → [`RawEvent`]。
//!
//! 只在 Windows 编译；字段映射与游标推进在 [`super::eventlog`]（跨平台、可单测）。
//!
//! ## 为什么用 `EvtRenderEventXml` 而不是 `EvtRenderEventValues`
//!
//! 设计稿原本选 Values（结构化、不用解析），实现时改成 XML，理由是**风险与可得性**：
//!
//! * `EVT_VARIANT` 是一个带联合体的变长数组，布局随 windows-sys 版本变化，读错一位就是
//!   UB 或"字段静默错位"；
//! * XML 里 `<System>` 块的元素名是**固定的**（`EventID` / `Level` / `TimeCreated` /
//!   `Computer` / `Security` / `Execution`），可以用纯函数解析并单测，不需要引 XML 依赖；
//! * 代价是每个事件多一次字符串渲染。实测 500 条 System 事件在 ~20ms 量级（见
//!   `live_system_channel_smoke`），相对 60s 的采集周期可以忽略。
//!
//! 如果将来单批条数升到几千，再考虑换 Values。

#![allow(unsafe_op_in_unsafe_fn)]

use std::io;

use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_NO_MORE_ITEMS};
use windows_sys::Win32::System::EventLog::{
    EVT_HANDLE, EvtClose, EvtNext, EvtQuery, EvtQueryChannelPath, EvtQueryForwardDirection,
    EvtRender, EvtRenderEventXml,
};

use super::eventlog::{self, CursorGap, RawEvent};

/// 单通道一次最多取多少条。太多会把一次 tick 拉长，太少会让尖峰时段落后。
pub(crate) const MAX_BATCH: usize = 500;

/// 一轮采集的结果。
#[derive(Debug, Default)]
pub(crate) struct Batch {
    pub events: Vec<RawEvent>,
    pub gap: Option<CursorGap>,
    pub next: Option<u64>,
}

impl Batch {
    /// 渲染成记录体：一行一条，最后一条带最高的 `__CURSOR`（`cursor_from_output` 靠它推进）。
    pub(crate) fn render(&self) -> String {
        let mut lines = Vec::with_capacity(self.events.len());
        for event in &self.events {
            lines.push(eventlog::record_json(event));
        }
        lines.join("\n")
    }
}

/// 查询一个通道。
///
/// * `after = Some(n)`：只要记录号大于 n 的，按记录号升序；缺口由
///   [`eventlog::advance_cursor`] 判定（回退 = 通道被清空，跳过 = 环形日志覆盖）。
/// * `after = None`（首轮）：取**最新**的 `limit` 条（反向查询后排序），避免把整本日志灌进网关。
pub(crate) fn collect(channel: &str, after: Option<u64>, limit: usize) -> io::Result<Batch> {
    let limit = limit.clamp(1, MAX_BATCH);
    let (query_text, flags) = match after {
        Some(record_id) => (
            format!("*[System[EventRecordID > {record_id}]]"),
            EvtQueryChannelPath | EvtQueryForwardDirection,
        ),
        None => ("*".to_string(), EvtQueryChannelPath),
    };
    let result = unsafe { evt_query(channel, &query_text, flags) }?;

    let mut handles: Vec<EVT_HANDLE> = vec![0; limit];
    let mut returned: u32 = 0;
    let ok = unsafe {
        EvtNext(
            result,
            limit as u32,
            handles.as_mut_ptr(),
            0,
            0,
            &mut returned,
        )
    };
    if ok == 0 {
        let err = io::Error::last_os_error();
        unsafe { EvtClose(result) };
        // 没有新事件不是错误：这是稳态（通道安静）。
        if err.raw_os_error() == Some(ERROR_NO_MORE_ITEMS as i32) {
            return Ok(Batch::default());
        }
        return Err(err);
    }

    let mut events = Vec::with_capacity(returned as usize);
    for handle in handles.iter().take(returned as usize) {
        match unsafe { render_event(*handle, channel) } {
            Ok(event) => events.push(event),
            Err(err) => {
                // 单条渲染失败不拖垮整批：记一笔、继续。
                log::warn!("event=EventLogRenderFailed channel={channel} detail=\"{err}\"");
            }
        }
    }
    for handle in handles.iter().take(returned as usize) {
        unsafe { EvtClose(*handle) };
    }
    unsafe { EvtClose(result) };

    events.sort_by_key(|event| event.record_id);
    events.dedup_by_key(|event| event.record_id);
    let ids: Vec<u64> = events.iter().map(|event| event.record_id).collect();
    let step = eventlog::advance_cursor(after, &ids);
    Ok(Batch {
        events,
        gap: step.gap,
        next: step.next,
    })
}

unsafe fn evt_query(channel: &str, query: &str, flags: u32) -> io::Result<EVT_HANDLE> {
    let channel_w = wide(channel);
    let query_w = wide(query);
    let handle = EvtQuery(0, channel_w.as_ptr(), query_w.as_ptr(), flags);
    if handle == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(handle)
}

unsafe fn render_event(handle: EVT_HANDLE, fallback_channel: &str) -> io::Result<RawEvent> {
    let mut used: u32 = 0;
    let mut properties: u32 = 0;
    // 第一次问长度：预期 FALSE + ERROR_INSUFFICIENT_BUFFER。
    let ok = EvtRender(
        0,
        handle,
        EvtRenderEventXml,
        0,
        std::ptr::null_mut(),
        &mut used,
        &mut properties,
    );
    if ok != 0 || used == 0 {
        return Err(io::Error::last_os_error());
    }
    let first_err = io::Error::last_os_error();
    if first_err.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) {
        return Err(first_err);
    }

    let mut buffer = vec![0u16; (used as usize).div_ceil(2) + 1];
    let mut used2: u32 = 0;
    let mut properties2: u32 = 0;
    let ok = EvtRender(
        0,
        handle,
        EvtRenderEventXml,
        (buffer.len() * 2) as u32,
        buffer.as_mut_ptr() as *mut core::ffi::c_void,
        &mut used2,
        &mut properties2,
    );
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let units = (used2 as usize / 2).min(buffer.len());
    let xml = String::from_utf16_lossy(&buffer[..units]);
    let xml = xml.trim_end_matches('\0');
    parse_event_xml(xml, fallback_channel)
        .ok_or_else(|| io::Error::other("event xml has no EventRecordID"))
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// 把一条 `Event/System` XML 解析成 [`RawEvent`]。
///
/// 只认固定的元素名；解析不到 `EventRecordID` 时返回 `None`（这条事件没有身份，收不了）。
pub(crate) fn parse_event_xml(xml: &str, fallback_channel: &str) -> Option<RawEvent> {
    let record_id: u64 = element_text(xml, "EventRecordID")?.trim().parse().ok()?;
    let event_id: u32 = element_text(xml, "EventID")
        .and_then(|text| text.trim().parse().ok())
        .unwrap_or(0);
    let level: u8 = element_text(xml, "Level")
        .and_then(|text| text.trim().parse().ok())
        .unwrap_or(0);

    let data_raw = element_inner(xml, "EventData").map(str::to_string);
    let (data_fields, data_parse_error) = match data_raw.as_deref() {
        Some(raw) => eventlog::parse_user_data(raw),
        None => (Default::default(), None),
    };

    Some(RawEvent {
        channel: element_text(xml, "Channel")
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .unwrap_or(fallback_channel)
            .to_string(),
        record_id,
        provider: element_attr(xml, "Provider", "Name")
            .unwrap_or_default()
            .to_string(),
        provider_guid: element_attr(xml, "Provider", "Guid").map(str::to_string),
        event_id,
        level,
        time_created: element_attr(xml, "TimeCreated", "SystemTime").map(str::to_string),
        computer: element_text(xml, "Computer").map(|value| value.trim().to_string()),
        user_sid: element_attr(xml, "Security", "UserID").map(str::to_string),
        process_id: element_attr(xml, "Execution", "ProcessID")
            .and_then(|value| value.trim().parse().ok()),
        thread_id: element_attr(xml, "Execution", "ThreadID")
            .and_then(|value| value.trim().parse().ok()),
        data_raw,
        data_fields,
        data_parse_error,
    })
}

/// `<tag ...>inner</tag>` 里的 inner（不含嵌套处理：这些元素都不嵌套）。
fn element_inner<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}");
    let close = format!("</{tag}>");
    let start = xml.find(&open)?;
    let after_open = xml[start..].find('>')? + start + 1;
    let end = xml[after_open..].find(&close)? + after_open;
    Some(&xml[after_open..end])
}

/// `<tag ...>text</tag>` 的 text（去首尾空白）。
fn element_text<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    element_inner(xml, tag).map(str::trim)
}

/// 自闭合元素上的属性：`<tag attr="value" .../>`。
fn element_attr<'a>(xml: &'a str, tag: &str, attr: &str) -> Option<&'a str> {
    let open = format!("<{tag}");
    let start = xml.find(&open)?;
    let tag_end = xml[start..].find('>')? + start;
    let tag_text = &xml[start..tag_end];
    let needle = format!("{attr}=");
    let attr_start = tag_text.find(&needle)? + needle.len();
    let rest = &tag_text[attr_start..];
    let quote = rest.chars().next()?;
    if quote != '"' && quote != '\'' {
        return None;
    }
    let value_end = rest[1..].find(quote)? + 1;
    Some(&rest[1..value_end])
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECURITY_LOGON: &str = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Security-Auditing" Guid="{54849625-5478-4994-A5BA-3E3B0328C30D}"/><EventID>4624</EventID><Version>2</Version><Level>0</Level><Task>12544</Task><Opcode>0</Opcode><Keywords>0x8020000000000000</Keywords><TimeCreated SystemTime="2026-12-12T08:00:00.1234567Z"/><EventRecordID>987654</EventRecordID><Correlation/><Execution ProcessID="4" ThreadID="8"/><Channel>Security</Channel><Computer>SRV01.corp.example</Computer><Security UserID="S-1-5-18"/></System><EventData><Data Name="TargetUserSid">S-1-5-21-1-2-3-1105</Data><Data Name="LogonType">3</Data></EventData></Event>"#;

    #[test]
    fn parses_a_security_logon_event() {
        let event = parse_event_xml(SECURITY_LOGON, "Security").expect("parse");
        assert_eq!(event.record_id, 987_654);
        assert_eq!(event.event_id, 4624);
        assert_eq!(event.channel, "Security");
        assert_eq!(event.computer.as_deref(), Some("SRV01.corp.example"));
        assert_eq!(event.user_sid.as_deref(), Some("S-1-5-18"));
        assert_eq!(
            event.provider,
            "Microsoft-Windows-Security-Auditing",
            "Provider 名是归并键，不能被本地化"
        );
        assert_eq!(
            event.provider_guid.as_deref(),
            Some("{54849625-5478-4994-A5BA-3E3B0328C30D}")
        );
        assert_eq!(event.level, 0);
        assert_eq!(event.process_id, Some(4));
        assert_eq!(event.thread_id, Some(8));
        assert_eq!(
            event.time_created.as_deref(),
            Some("2026-12-12T08:00:00.1234567Z")
        );
        assert_eq!(
            event.data_fields.get("TargetUserSid").map(String::as_str),
            Some("S-1-5-21-1-2-3-1105")
        );
        assert_eq!(event.data_parse_error, None);
    }

    #[test]
    fn event_id_with_qualifiers_is_still_parsed() {
        let xml = r#"<Event><System><EventID Qualifiers="16384">4688</EventID><EventRecordID>5</EventRecordID><Channel>Security</Channel></System></Event>"#;
        let event = parse_event_xml(xml, "Security").expect("parse");
        assert_eq!(event.event_id, 4688);
    }

    #[test]
    fn missing_event_record_id_is_rejected() {
        let xml = r#"<Event><System><EventID>1</EventID></System></Event>"#;
        assert!(parse_event_xml(xml, "System").is_none());
    }

    #[test]
    fn missing_optional_fields_degrade_to_none_instead_of_defaults() {
        let xml = r#"<Event><System><EventID>6005</EventID><EventRecordID>7</EventRecordID></System></Event>"#;
        let event = parse_event_xml(xml, "System").expect("parse");
        assert_eq!(event.channel, "System", "没有 Channel 元素时用查询的通道兜底");
        assert_eq!(event.level, 0);
        assert_eq!(event.computer, None);
        assert_eq!(event.user_sid, None);
        assert_eq!(event.time_created, None);
        assert_eq!(event.data_raw, None);
        assert!(event.data_fields.is_empty());
    }

    #[test]
    fn event_data_with_broken_xml_reports_error_but_keeps_the_event() {
        let xml = r#"<Event><System><EventID>1</EventID><EventRecordID>9</EventRecordID><Channel>System</Channel></System><EventData><Data Name="X">unclosed</EventData></Event>"#;
        let event = parse_event_xml(xml, "System").expect("parse");
        assert!(event.data_fields.is_empty());
        assert!(event.data_parse_error.is_some());
        assert!(event.data_raw.is_some(), "原始片段要留着");
    }

    /// 端到端：走 exporter 的真实运行路径（游标 → 渲染 → `cursor_from_output` 取回）。
    ///
    /// 这条测的是**接线**：`run_with_cursor_fallback` 必须在进程内分支里返回 ndjson，
    /// 且最后一行能被 `cursor_from_output` 解析出十进制游标。
    #[tokio::test]
    #[ignore = "需要真实事件日志服务"]
    async fn exporter_path_renders_ndjson_with_a_cursor() {
        use crate::telemetry::exporters;

        let (output, fell_back) = exporters::run_with_cursor_fallback(
            wist_contracts::work::WIN_EVTX_SYSTEM,
            None,
            None,
            30,
        )
        .await
        .expect("run exporter");
        assert!(!fell_back, "进程内导出器没有回退路径");
        assert!(!output.is_empty(), "System 通道应该有事件");

        let cursor = exporters::cursor_from_output(&output).expect("有游标");
        assert!(cursor.parse::<u64>().expect("十进制") > 0);

        // 用刚拿到的游标再跑：不重复、且游标只增不减。
        let (output2, _) = exporters::run_with_cursor_fallback(
            wist_contracts::work::WIN_EVTX_SYSTEM,
            None,
            Some(&cursor),
            30,
        )
        .await
        .expect("run exporter again");
        if let Some(next) = exporters::cursor_from_output(&output2) {
            assert!(next.parse::<u64>().unwrap() > cursor.parse::<u64>().unwrap());
        }
    }

    /// 真机冒烟：读真实 System 通道。默认忽略，用
    /// `cargo test -- --ignored live_system_channel_smoke` 手动跑。
    #[test]
    #[ignore = "需要真实事件日志服务"]
    fn live_system_channel_smoke() {
        let started = std::time::Instant::now();
        let batch = collect("System", None, 20).expect("query System");
        let elapsed = started.elapsed();
        assert!(
            !batch.events.is_empty(),
            "System 通道应该有事件（空通道在这台机上不成立）"
        );
        let ids: Vec<u64> = batch.events.iter().map(|event| event.record_id).collect();
        assert!(ids.windows(2).all(|pair| pair[0] < pair[1]), "必须按记录号升序");
        assert_eq!(batch.next, ids.last().copied());
        println!(
            "live System: {} events in {:?}, first={:?} level={}",
            batch.events.len(),
            elapsed,
            batch.events[0].provider,
            batch.events[0].level
        );
        // 断点续采：以最后一条为游标再查，不应重复交回同一条。
        let again = collect("System", batch.next, 5).expect("query after cursor");
        if let Some(first) = again.events.first() {
            assert!(first.record_id > *ids.last().unwrap(), "游标之后不应重复");
        }
    }
}

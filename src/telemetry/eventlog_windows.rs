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
    EvtQueryReverseDirection, EvtRender, EvtRenderEventXml,
};

use wist_contracts::work::ExporterEventFilter;

use super::eventlog::{self, CursorGap, RawEvent};

/// 单通道一次最多取多少条。太多会把一次 tick 拉长，太少会让尖峰时段落后。
pub(crate) const MAX_BATCH: usize = 500;

/// 采集失败的三类**不同原因**。
///
/// 为什么不能都塞进 `io::Error`：`permission` / `channel_missing` / `channel_disabled`
/// 在页面上是三个不同结论（提权 / 装角色 / 打开通道），并成一个"运行失败"就等于
/// 把排障方向抹掉了。`tag()` 给 daemon 归类用，是稳定标识，不依赖本地化文本。
#[derive(Debug)]
pub(crate) enum EvtFailure {
    /// ERROR_ACCESS_DENIED(5)：提权就能读。
    Permission(String),
    /// ERROR_EVT_CHANNEL_NOT_FOUND(15007)：角色未装 / 镜像裁剪。
    ChannelMissing(String),
    /// 通道存在但被管理员关闭：`EvtChannelConfigEnabled = false`。
    ChannelDisabled(String),
    /// 通道读得到，但**审计策略没开**：这类事件永远不会被产生。
    AuditPolicyOff(String),
    Other(io::Error),
}

impl EvtFailure {
    pub(crate) fn tag(&self) -> &'static str {
        match self {
            EvtFailure::Permission(_) => "permission",
            EvtFailure::ChannelMissing(_) => "channel_missing",
            EvtFailure::ChannelDisabled(_) => "channel_disabled",
            EvtFailure::AuditPolicyOff(_) => "audit_policy_off",
            EvtFailure::Other(_) => "run_failed",
        }
    }

    pub(crate) fn detail(&self) -> String {
        match self {
            EvtFailure::Permission(msg)
            | EvtFailure::ChannelMissing(msg)
            | EvtFailure::ChannelDisabled(msg)
            | EvtFailure::AuditPolicyOff(msg) => msg.clone(),
            EvtFailure::Other(err) => err.to_string(),
        }
    }

    /// 转成 `io::Error`，把分类塞进**消息前缀**（`eventlog:<tag>:<detail>`）。
    ///
    /// 为什么不是自定义错误类型：exporter 的运行路径统一返回 `io::Result`，
    /// 为了一个分类把整条调用链换掉不划算；前缀是稳定契约，daemon 侧按它归类。
    pub(crate) fn into_io(self) -> io::Error {
        let tag = self.tag();
        let detail = self.detail();
        let kind = match self {
            EvtFailure::Permission(_) => io::ErrorKind::PermissionDenied,
            _ => io::ErrorKind::Other,
        };
        io::Error::new(kind, format!("eventlog:{tag}:{detail}"))
    }
}

fn classify(err: io::Error, channel: &str) -> EvtFailure {
    match err.raw_os_error() {
        Some(5) => {
            EvtFailure::Permission(format!("{channel}: 拒绝访问（需要 SeSecurityPrivilege）"))
        }
        Some(15007) => EvtFailure::ChannelMissing(format!("{channel}: 通道不存在")),
        _ => EvtFailure::Other(err),
    }
}

/// 通道是不是被管理员关掉了。
///
/// 关掉的通道查询会返回空集，和"这段时间没有事件"长得一模一样 —— 不先问一句，
/// 现场会把"没人开审计"读成"这台机器很干净"。
pub(crate) fn channel_enabled(channel: &str) -> Result<bool, EvtFailure> {
    use windows_sys::Win32::System::EventLog::{
        EVT_VARIANT, EvtChannelConfigEnabled, EvtGetChannelConfigProperty, EvtOpenChannelConfig,
        EvtVarTypeBoolean,
    };

    let channel_w = wide(channel);
    let handle = unsafe { EvtOpenChannelConfig(0, channel_w.as_ptr(), 0) };
    if handle == 0 {
        return Err(classify(io::Error::last_os_error(), channel));
    }
    // 直接用 windows-sys 的 EVT_VARIANT，而不是自己算偏移：联合体布局由 crate 保证，
    // 手算偏移一旦版本变化就是"类型读成 0"这类静默错误。
    let mut variant: EVT_VARIANT = unsafe { std::mem::zeroed() };
    let mut used: u32 = 0;
    let ok = unsafe {
        EvtGetChannelConfigProperty(
            handle,
            EvtChannelConfigEnabled,
            0,
            std::mem::size_of::<EVT_VARIANT>() as u32,
            &mut variant,
            &mut used,
        )
    };
    unsafe { EvtClose(handle) };
    if ok == 0 {
        return Err(classify(io::Error::last_os_error(), channel));
    }
    if variant.Type as i32 != EvtVarTypeBoolean {
        return Err(EvtFailure::Other(io::Error::other(format!(
            "{channel}: 通道开关的变体类型不是 Boolean（{}），别硬读",
            variant.Type
        ))));
    }
    let enabled = unsafe { variant.Anonymous.BooleanVal } != 0;
    Ok(enabled)
}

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
pub(crate) fn collect(
    channel: &str,
    after: Option<u64>,
    limit: usize,
) -> Result<Batch, EvtFailure> {
    collect_filtered(channel, after, limit, None)
}

/// 带 Event ID 过滤的采集。过滤条件来自 `WorkSpec` 的 `Exporter` 来源参数。
pub(crate) fn collect_filtered(
    channel: &str,
    after: Option<u64>,
    limit: usize,
    event_filter: Option<&ExporterEventFilter>,
) -> Result<Batch, EvtFailure> {
    collect_filtered_impl(channel, after, limit, event_filter, None)
}

/// 按时间下界（unix 秒，含）查询匹配事件。
///
/// `EvtQuery` 的 XPath 里下推 `TimeCreated[@SystemTime >= ...]`；因此 `since`
/// 不再只是把“最新 N 条”拿回来后在内存里裁掉。仍然受单批 `MAX_BATCH` 限制：
/// 时间范围内匹配事件超过这个数时只返回最新的一段。
pub(crate) fn collect_filtered_since(
    channel: &str,
    after: Option<u64>,
    limit: usize,
    event_filter: Option<&ExporterEventFilter>,
    since: Option<u64>,
) -> Result<Batch, EvtFailure> {
    let since_unix = match since {
        Some(value) => Some(i64::try_from(value).map_err(|_| {
            EvtFailure::Other(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("since={value} 超出 Windows 事件时间范围"),
            ))
        })?),
        None => None,
    };
    collect_filtered_impl(channel, after, limit, event_filter, since_unix)
}

fn collect_filtered_impl(
    channel: &str,
    after: Option<u64>,
    limit: usize,
    event_filter: Option<&ExporterEventFilter>,
    since_unix: Option<i64>,
) -> Result<Batch, EvtFailure> {
    let limit = limit.clamp(1, MAX_BATCH);
    // 先问通道开没开：关掉的通道查询只回空集，与"安静"无法区分。
    if !channel_enabled(channel)? {
        return Err(EvtFailure::ChannelDisabled(format!(
            "{channel}: 通道已禁用（管理员关闭了日志通道）"
        )));
    }
    let since_text = match since_unix {
        Some(unix) => Some(format_windows_event_time(unix).ok_or_else(|| {
            EvtFailure::Other(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("since={unix} 无法格式化为 Windows 事件时间"),
            ))
        })?),
        None => None,
    };
    let query_text = event_query_with_since(after, event_filter, since_text.as_deref());
    let flags = if after.is_some() {
        EvtQueryChannelPath | EvtQueryForwardDirection
    } else {
        // 首轮：**反向**取最新的 limit 条。没有这个标志，`*` 会从**最旧**的记录开始，
        // 等于把整本历史日志以 500 条/轮的速度灌进网关（注释写的是“取最新”，之前没落实）。
        // 取回来的批次会按 `record_id` 升序排（见文件下部），所以游标推进到最后一条即最新。
        EvtQueryChannelPath | EvtQueryReverseDirection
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
        return Err(classify(err, channel));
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

    // Security 空批：先分清"这轮没有"和"永远不会有"。
    // 只在这几类审计**明确关着**时才下结论；读不出来（无权限）一律不下结论。
    if events.is_empty() && should_check_security_audit_policy(channel, event_filter) {
        let baseline = crate::telemetry::audit_policy_windows::cached();
        if baseline.any_explicitly_off() {
            return Err(EvtFailure::AuditPolicyOff(format!(
                "Security: 审计策略未开启（logon={} process_creation={} account_management={}）",
                baseline.logon.as_str(),
                baseline.process_creation.as_str(),
                baseline.account_management.as_str()
            )));
        }
    }
    let ids: Vec<u64> = events.iter().map(|event| event.record_id).collect();
    let step = suppress_filtered_rolloff(
        eventlog::advance_cursor(after, &ids),
        event_filter.is_some(),
    );
    Ok(Batch {
        events,
        gap: step.gap,
        next: step.next,
    })
}

/// 只有不过滤的 Security 空批才由采集器替用户判断“审计策略没开”。
/// 过滤后的空批可能只是白名单没有命中；具体调查（如 `investigate logins`）会按
/// 自己需要的审计子类另行检查，不能在这里统一报 `audit_policy_off`。
fn should_check_security_audit_policy(
    channel: &str,
    event_filter: Option<&ExporterEventFilter>,
) -> bool {
    channel.eq_ignore_ascii_case("Security") && event_filter.is_none()
}

/// 带 Event ID 过滤时，记录号之间本来就可能因为被过滤的事件而跳号；
/// 只有“记录号回退”能说明通道被清空，不能把过滤跳号误报成环形日志覆盖。
fn suppress_filtered_rolloff(
    mut step: eventlog::CursorStep,
    filtered: bool,
) -> eventlog::CursorStep {
    if filtered
        && matches!(
            step.gap,
            Some(CursorGap {
                reason: eventlog::GapReason::RolledOff,
                ..
            })
        )
    {
        step.gap = None;
    }
    step
}

/// 生成 EvtQuery 的 XPath。
///
/// `include`/`exclude` 都下推到查询层：否则白名单/黑名单只是"读完再丢"，
/// 高噪声的 Security/Sysmon 通道既浪费一次 EvtNext，也无法保证在 500 条窗口里
/// 很快推进到有内容的记录。
fn event_query(after: Option<u64>, filter: Option<&ExporterEventFilter>) -> String {
    event_query_with_since(after, filter, None)
}

fn event_query_with_since(
    after: Option<u64>,
    filter: Option<&ExporterEventFilter>,
    since: Option<&str>,
) -> String {
    let mut conditions = Vec::new();
    if let Some(filter) = filter.filter(|filter| !filter.is_empty()) {
        if !filter.include_event_ids.is_empty() {
            let include = filter
                .include_event_ids
                .iter()
                .map(|id| format!("EventID={id}"))
                .collect::<Vec<_>>()
                .join(" or ");
            conditions.push(format!("({include})"));
        }
        if !filter.exclude_event_ids.is_empty() {
            let exclude = filter
                .exclude_event_ids
                .iter()
                .map(|id| format!("EventID!={id}"))
                .collect::<Vec<_>>()
                .join(" and ");
            conditions.push(format!("({exclude})"));
        }
    }
    if let Some(record_id) = after {
        conditions.push(format!("(EventRecordID > {record_id})"));
    }
    if let Some(since) = since {
        // Windows 事件日志的 XPath 时间比较；时间由 `format_windows_event_time` 生成，
        // 只含 RFC3339 字符，不存在把外部字符串拼进查询的注入面。
        conditions.push(format!("(TimeCreated[@SystemTime >= '{since}'])"));
    }
    if conditions.is_empty() {
        "*".to_string()
    } else {
        format!("*[System[{}]]", conditions.join(" and "))
    }
}

fn format_windows_event_time(unix: i64) -> Option<String> {
    time::OffsetDateTime::from_unix_timestamp(unix)
        .ok()?
        .format(&time::format_description::well_known::Rfc3339)
        .ok()
}

unsafe fn evt_query(channel: &str, query: &str, flags: u32) -> Result<EVT_HANDLE, EvtFailure> {
    let channel_w = wide(channel);
    let query_w = wide(query);
    let handle = EvtQuery(0, channel_w.as_ptr(), query_w.as_ptr(), flags);
    if handle == 0 {
        return Err(classify(io::Error::last_os_error(), channel));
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
        return Err(io::Error::other(format!(
            "EvtRender 第一次取长度异常（ok={ok}, used={used}）"
        )));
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
            event.provider, "Microsoft-Windows-Security-Auditing",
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
        assert_eq!(
            event.channel, "System",
            "没有 Channel 元素时用查询的通道兜底"
        );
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

    const SYSMON_PROCESS_CREATE: &str = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Sysmon" Guid="{5770385F-C22A-43E0-BF4C-06F5698FFBD9}"/><EventID>1</EventID><Version>5</Version><Level>4</Level><TimeCreated SystemTime="2026-12-22T08:00:00.0000000Z"/><EventRecordID>1001</EventRecordID><Channel>Microsoft-Windows-Sysmon/Operational</Channel><Computer>WIN01.corp.example</Computer><Security UserID="S-1-5-18"/></System><EventData><Data Name="RuleName">-</Data><Data Name="UtcTime">2026-12-22 08:00:00.000</Data><Data Name="ProcessGuid">{12345678-1234-1234-1234-1234567890AB}</Data><Data Name="ProcessId">1234</Data><Data Name="Image">C:\Windows\System32\cmd.exe</Data><Data Name="CommandLine">cmd /c whoami</Data><Data Name="User">NT AUTHORITY\SYSTEM</Data><Data Name="Hashes">SHA256=abc</Data><Data Name="ParentImage">C:\Windows\explorer.exe</Data><Data Name="ParentProcessId">5678</Data><Data Name="ParentCommandLine">explorer.exe</Data></EventData></Event>"#;

    const SYSMON_DNS_QUERY: &str = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Sysmon" Guid="{5770385F-C22A-43E0-BF4C-06F5698FFBD9}"/><EventID>22</EventID><Version>5</Version><Level>4</Level><TimeCreated SystemTime="2026-12-22T08:00:01.0000000Z"/><EventRecordID>1002</EventRecordID><Channel>Microsoft-Windows-Sysmon/Operational</Channel><Computer>WIN01.corp.example</Computer><Security UserID="S-1-5-18"/></System><EventData><Data Name="RuleName">-</Data><Data Name="UtcTime">2026-12-22 08:00:01.000</Data><Data Name="ProcessGuid">{12345678-1234-1234-1234-1234567890AB}</Data><Data Name="ProcessId">1234</Data><Data Name="Image">C:\Windows\System32\cmd.exe</Data><Data Name="QueryName">example.com</Data><Data Name="QueryStatus">0</Data><Data Name="QueryResults">type: 1 example.com;::ffff:93.184.216.34;</Data><Data Name="User">NT AUTHORITY\SYSTEM</Data><Data Name="Protocol">UDP</Data><Data Name="IsTransparent">false</Data></EventData></Event>"#;

    #[test]
    fn sysmon_process_create_is_a_valid_windows_event_record() {
        let event = parse_event_xml(
            SYSMON_PROCESS_CREATE,
            "Microsoft-Windows-Sysmon/Operational",
        )
        .expect("parse Sysmon ID 1");
        assert_eq!(event.event_id, 1);
        assert_eq!(event.channel, "Microsoft-Windows-Sysmon/Operational");
        assert_eq!(event.provider, "Microsoft-Windows-Sysmon");
        assert_eq!(
            event.data_fields.get("CommandLine").map(String::as_str),
            Some("cmd /c whoami")
        );
        assert_eq!(
            event.data_fields.get("ParentImage").map(String::as_str),
            Some(r"C:\Windows\explorer.exe")
        );
        assert_eq!(event.data_parse_error, None);

        let body: serde_json::Value =
            serde_json::from_str(&crate::telemetry::eventlog::record_json(&event)).expect("json");
        assert_eq!(body["record_schema"], "wist.windows_event/v1");
        assert_eq!(body["event_id"], 1);
        assert_eq!(body["event_record_id"], 1001);
        assert_eq!(body["event_data"]["Image"], r"C:\Windows\System32\cmd.exe");
        assert_eq!(body["data"]["CommandLine"], "cmd /c whoami");
    }

    #[test]
    fn sysmon_dns_query_is_a_valid_windows_event_record() {
        let event = parse_event_xml(SYSMON_DNS_QUERY, "Microsoft-Windows-Sysmon/Operational")
            .expect("parse Sysmon ID 22");
        assert_eq!(event.event_id, 22);
        assert_eq!(event.channel, "Microsoft-Windows-Sysmon/Operational");
        assert_eq!(event.provider, "Microsoft-Windows-Sysmon");
        assert_eq!(
            event.data_fields.get("QueryName").map(String::as_str),
            Some("example.com")
        );
        assert_eq!(
            event.data_fields.get("Protocol").map(String::as_str),
            Some("UDP")
        );
        assert_eq!(event.data_parse_error, None);

        let body: serde_json::Value =
            serde_json::from_str(&crate::telemetry::eventlog::record_json(&event)).expect("json");
        assert_eq!(body["record_schema"], "wist.windows_event/v1");
        assert_eq!(body["event_id"], 22);
        assert_eq!(body["event_record_id"], 1002);
        assert_eq!(body["event_data"]["QueryName"], "example.com");
        assert_eq!(body["data"]["QueryStatus"], "0");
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

    #[test]
    fn an_empty_batch_renders_to_an_empty_string() {
        // daemon 的 persist_cursor 依赖这一点：输出为空 = 这一轮没新事件，游标不动。
        let batch = Batch::default();
        assert_eq!(batch.render(), "");
        assert_eq!(batch.next, None);
    }

    #[test]
    fn render_is_one_json_per_line_without_a_trailing_newline() {
        let mut batch = Batch::default();
        batch
            .events
            .push(parse_event_xml(SECURITY_LOGON, "Security").expect("parse"));
        let xml = r#"<Event><System><EventID>6005</EventID><EventRecordID>2</EventRecordID><Channel>System</Channel></System></Event>"#;
        batch
            .events
            .push(parse_event_xml(xml, "System").expect("parse"));
        let rendered = batch.render();
        assert_eq!(rendered.lines().count(), 2);
        assert!(!rendered.ends_with('\n'), "不要尾随换行：宿主按行切");
        for line in rendered.lines() {
            serde_json::from_str::<serde_json::Value>(line).expect("每行都是合法 JSON");
        }
    }

    #[test]
    fn missing_level_and_event_id_degrade_to_zero_not_to_a_fake_value() {
        // 0 = LogAlways / 未知；level_name(0) 落在 info，不会变成 error 触发误告警。
        let xml = r#"<Event><System><EventRecordID>3</EventRecordID><Channel>System</Channel></System></Event>"#;
        let event = parse_event_xml(xml, "System").expect("parse");
        assert_eq!(event.event_id, 0);
        assert_eq!(event.level, 0);
        let body: serde_json::Value =
            serde_json::from_str(&eventlog::record_json(&event)).expect("json");
        assert_eq!(body["severity"], "info");
    }

    #[test]
    fn duplicate_data_names_keep_the_last_value() {
        // 同名参数在个别 Provider 上会出现；BTreeMap 后写覆盖，行为要固定下来。
        let xml = r#"<Event><System><EventRecordID>4</EventRecordID><Channel>System</Channel></System><EventData><Data Name="X">first</Data><Data Name="X">second</Data></EventData></Event>"#;
        let event = parse_event_xml(xml, "System").expect("parse");
        assert_eq!(
            event.data_fields.get("X").map(String::as_str),
            Some("second")
        );
    }

    /// WEC 转发场景：`Computer` 是**事件来源主机**，不是本机。
    ///
    /// 采集端绝不能用自己的主机名覆盖它——否则一台 WEC 收集器上的所有转发事件
    /// 都会变成"本机发生"，归属彻底丢掉。归属由网关按这个字段判断。
    #[test]
    fn forwarded_events_keep_the_origin_computer() {
        let xml = r#"<Event><System><EventID>4624</EventID><EventRecordID>1</EventRecordID><Channel>Security</Channel><Computer>WEB01.corp.example</Computer><Level>0</Level></System></Event>"#;
        let event = parse_event_xml(xml, "Security").expect("parse");
        assert_eq!(event.computer.as_deref(), Some("WEB01.corp.example"));
        let body = eventlog::record_json(&event);
        assert!(
            body.contains("WEB01.corp.example"),
            "记录体必须带上来源主机"
        );
        // 本机名不应该被注入：本机是谁由 host 事实单独上报。
        let local = std::env::var("COMPUTERNAME").unwrap_or_default();
        if !local.is_empty() && !local.eq_ignore_ascii_case("WEB01") {
            assert!(
                !body.contains(&local) || local.eq_ignore_ascii_case("WEB01.corp.example"),
                "记录体里不该出现本机名 {local}"
            );
        }
    }

    /// 通道开关必须能**如实**回答：关掉的通道查询只会回空集，与"安静"无法区分。
    #[test]
    #[ignore = "需要真实事件日志服务"]
    fn live_channel_enabled_reports_the_real_state() {
        assert!(
            channel_enabled("System").expect("System exists"),
            "System 默认是开的"
        );
        assert!(channel_enabled("Application").expect("Application exists"));
        // 不存在的通道 → 分类成 channel_missing，而不是"关着"或"读不到"。
        match channel_enabled("wist-no-such-channel") {
            Err(EvtFailure::ChannelMissing(_)) => {}
            other => panic!("不存在的通道必须是 channel_missing，实际 {other:?}"),
        }
    }

    /// Security 通道在**没有 SeSecurityPrivilege** 时报 permission（提权后则会成功）。
    #[test]
    #[ignore = "需要真实事件日志服务；以是否提权分支断言"]
    fn live_security_channel_reports_permission_or_succeeds() {
        match collect("Security", None, 5) {
            Ok(batch) => println!("已提权：读到 {} 条 Security 事件", batch.events.len()),
            Err(EvtFailure::Permission(detail)) => {
                assert!(detail.contains("Security"), "{detail}");
            }
            Err(other) => panic!("Security 要么可读、要么 permission，实际 {other:?}"),
        }
    }

    /// 附加通道端到端：`win-evtx-channel:<名>` 走的是同一条运行路径。
    #[tokio::test]
    #[ignore = "需要真实事件日志服务"]
    async fn extra_channel_exporter_runs_through_the_same_path() {
        let (output, _) = crate::telemetry::exporters::run_with_cursor_fallback(
            wist_contracts::work::WIN_EVTX_CHANNEL,
            Some("Application"),
            None,
            30,
        )
        .await
        .expect("run extra channel");
        assert!(!output.is_empty(), "Application 通道通常有事件");
        let value: serde_json::Value =
            serde_json::from_str(output.lines().next().expect("line")).expect("json");
        assert_eq!(value["channel"], "Application", "附加通道要如实记通道名");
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
        assert!(
            ids.windows(2).all(|pair| pair[0] < pair[1]),
            "必须按记录号升序"
        );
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

    #[test]
    fn event_query_filters_include_exclude_and_cursor() {
        let filter = ExporterEventFilter {
            include_event_ids: vec![4624, 4625],
            exclude_event_ids: vec![4688],
        };
        assert_eq!(
            event_query(None, Some(&filter)),
            "*[System[(EventID=4624 or EventID=4625) and (EventID!=4688)]]"
        );
        assert_eq!(
            event_query(Some(99), Some(&filter)),
            "*[System[(EventID=4624 or EventID=4625) and (EventID!=4688) and (EventRecordID > 99)]]"
        );
        assert_eq!(
            event_query(Some(99), None),
            "*[System[(EventRecordID > 99)]]"
        );
        assert_eq!(event_query(None, None), "*");

        let exclude_only = ExporterEventFilter {
            include_event_ids: vec![],
            exclude_event_ids: vec![23, 24],
        };
        assert_eq!(
            event_query(Some(7), Some(&exclude_only)),
            "*[System[(EventID!=23 and EventID!=24) and (EventRecordID > 7)]]"
        );

        assert_eq!(event_query(Some(7), None), "*[System[(EventRecordID > 7)]]");

        assert_eq!(
            event_query_with_since(Some(99), Some(&filter), Some("2026-12-15T00:00:00Z")),
            "*[System[(EventID=4624 or EventID=4625) and (EventID!=4688) and (EventRecordID > 99) and (TimeCreated[@SystemTime >= '2026-12-15T00:00:00Z'])]]"
        );
        assert_eq!(
            format_windows_event_time(1_797_292_800),
            Some("2026-12-15T00:00:00Z".to_string())
        );
        assert_eq!(
            event_query_with_since(None, None, Some("2026-12-15T00:00:00Z")),
            "*[System[(TimeCreated[@SystemTime >= '2026-12-15T00:00:00Z'])]]"
        );

        let sysmon_dns_process = ExporterEventFilter {
            include_event_ids: vec![1, 22],
            exclude_event_ids: vec![],
        };
        assert_eq!(
            event_query(None, Some(&sysmon_dns_process)),
            "*[System[(EventID=1 or EventID=22)]]",
            "Sysmon 进程/DNS 日志单元应把 Event ID 过滤下推到 EvtQuery"
        );
    }

    #[test]
    fn event_filter_suppresses_only_rolled_off_gaps() {
        let rolled = eventlog::CursorStep {
            next: Some(10),
            gap: Some(CursorGap {
                reason: eventlog::GapReason::RolledOff,
                expected_after: 5,
                observed_first: 10,
            }),
        };
        let cleared = eventlog::CursorStep {
            next: Some(10),
            gap: Some(CursorGap {
                reason: eventlog::GapReason::Cleared,
                expected_after: 5,
                observed_first: 10,
            }),
        };
        assert_eq!(suppress_filtered_rolloff(rolled.clone(), true).gap, None);
        assert_eq!(
            suppress_filtered_rolloff(cleared.clone(), true).gap,
            cleared.gap
        );
        assert_eq!(
            suppress_filtered_rolloff(rolled.clone(), false).gap,
            rolled.gap
        );
    }

    #[test]
    fn filtered_security_does_not_trigger_the_audit_policy_off_branch() {
        let filter = ExporterEventFilter {
            include_event_ids: vec![4624, 4625],
            exclude_event_ids: vec![],
        };
        assert!(!should_check_security_audit_policy(
            "Security",
            Some(&filter)
        ));
        assert!(should_check_security_audit_policy("Security", None));
        assert!(!should_check_security_audit_policy("System", None));
    }

    #[test]
    #[ignore = "需要真实事件日志服务"]
    fn live_filtered_system_query_smoke() {
        let filter = ExporterEventFilter {
            include_event_ids: vec![7001, 7045],
            exclude_event_ids: vec![],
        };
        let batch = collect_filtered("System", None, 20, Some(&filter)).expect("query System");
        assert!(
            batch
                .events
                .iter()
                .all(|event| event.event_id == 7001 || event.event_id == 7045),
            "filtered query returned an event outside the whitelist"
        );
        assert_eq!(
            batch.next,
            batch.events.iter().map(|event| event.record_id).max()
        );

        // 第二轮带游标，确认 EventID 条件与 EventRecordID 条件能同时下推。
        let after = batch.next;
        let next_batch =
            collect_filtered("System", after, 20, Some(&filter)).expect("query System with cursor");
        assert!(
            next_batch
                .events
                .iter()
                .all(|event| event.event_id == 7001 || event.event_id == 7045),
            "cursor query returned an event outside the whitelist"
        );
        assert!(
            next_batch
                .events
                .iter()
                .all(|event| Some(event.record_id) > after),
            "cursor query returned a record at or before the cursor"
        );

        // 只设黑名单也必须下推到 EvtQuery，不能退化成“读回来再丢”。
        let exclude = ExporterEventFilter {
            include_event_ids: vec![],
            exclude_event_ids: vec![7001],
        };
        let batch = collect_filtered("System", None, 20, Some(&exclude)).expect("exclude System");
        assert!(
            batch.events.iter().all(|event| event.event_id != 7001),
            "exclude-only filter leaked an excluded event"
        );
    }

    #[test]
    #[ignore = "需要真实事件日志服务"]
    fn live_filtered_time_window_smoke() {
        let filter = ExporterEventFilter {
            include_event_ids: vec![6005, 6006, 7036, 7045],
            exclude_event_ids: vec![],
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_secs();

        // 未来时间下界：XPath 时间条件必须被 EvtQuery 接受，且没有事件能命中。
        let future = collect_filtered_since("System", None, 20, Some(&filter), Some(now + 3600))
            .expect("query System with future since");
        assert!(
            future.events.is_empty(),
            "未来 since 不应返回任何事件：{:?}",
            future.events
        );

        // 较早的下界应能覆盖日志里已有的匹配事件（同时证明时间条件不会把查询弄坏）。
        let past = collect_filtered_since(
            "System",
            None,
            20,
            Some(&filter),
            Some(now.saturating_sub(365 * 24 * 3600)),
        )
        .expect("query System with past since");
        assert!(
            past.events
                .iter()
                .all(|event| filter.include_event_ids.contains(&event.event_id)),
            "时间窗查询返回了不在白名单里的事件"
        );
    }

    #[test]
    #[ignore = "需要真实事件日志服务"]
    fn live_filtered_powershell_rdp_and_privileged_channels_smoke() {
        // PowerShell / RDP 在普通用户下可读；Security / Sysmon 需要管理员，
        // 所以这条测试只要求“能读则结果必须被过滤；读不了则必须是明确的权限错误”。
        let cases: [(&str, &[u32], bool); 4] = [
            ("Microsoft-Windows-PowerShell/Operational", &[4104], true),
            (
                "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
                &[21, 22, 24, 25],
                true,
            ),
            ("Security", &[4624, 4625, 4688], false),
            ("Microsoft-Windows-Sysmon/Operational", &[1, 3, 11], false),
        ];
        for (channel, include, readable_without_elevation) in cases {
            let filter = ExporterEventFilter {
                include_event_ids: include.to_vec(),
                exclude_event_ids: vec![],
            };
            match collect_filtered(channel, None, 20, Some(&filter)) {
                Ok(batch) => {
                    assert!(
                        batch
                            .events
                            .iter()
                            .all(|event| include.contains(&event.event_id)),
                        "{channel}: filtered query returned an event outside the whitelist"
                    );
                    if channel.contains("PowerShell") && !batch.events.is_empty() {
                        assert!(
                            batch
                                .events
                                .iter()
                                .any(|event| !event.data_fields.is_empty()),
                            "{channel}: 4104 应带 EventData 键值"
                        );
                    }
                }
                Err(EvtFailure::Permission(_)) if !readable_without_elevation => {}
                Err(EvtFailure::ChannelMissing(_)) if !readable_without_elevation => {}
                Err(err) => panic!("{channel}: unexpected eventlog failure: {err:?}"),
            }
        }
    }

    #[test]
    #[ignore = "需要管理员/真实 Sysmon 通道"]
    fn live_sysmon_process_and_dns_filtered_smoke() {
        let filter = ExporterEventFilter {
            include_event_ids: vec![1, 22],
            exclude_event_ids: vec![],
        };
        match collect_filtered(
            "Microsoft-Windows-Sysmon/Operational",
            None,
            50,
            Some(&filter),
        ) {
            Ok(batch) => {
                let id1 = batch
                    .events
                    .iter()
                    .filter(|event| event.event_id == 1)
                    .count();
                let id22 = batch
                    .events
                    .iter()
                    .filter(|event| event.event_id == 22)
                    .count();
                println!(
                    "live Sysmon ID 1/22: {} events (id1={id1}, id22={id22})",
                    batch.events.len()
                );
                assert!(
                    batch
                        .events
                        .iter()
                        .all(|event| filter.include_event_ids.contains(&event.event_id)),
                    "Sysmon 过滤查询返回了白名单外的事件"
                );
                for event in &batch.events {
                    assert!(
                        !event.data_fields.is_empty(),
                        "Sysmon 事件应带 EventData 键值"
                    );
                    let body: serde_json::Value =
                        serde_json::from_str(&crate::telemetry::eventlog::record_json(event))
                            .expect("Sysmon 事件应能渲染为 JSON 记录");
                    assert_eq!(body["record_schema"], "wist.windows_event/v1");
                }
            }
            Err(EvtFailure::Permission(_)) => {
                eprintln!("Sysmon 通道需要管理员权限；非管理员下跳过正例");
            }
            Err(err) => panic!("Sysmon 过滤查询失败: {err:?}"),
        }
    }

    /// 性能实测（默认忽略）：读最近 500 条事件与游标向前 500 条的耗时/体积。
    ///
    /// 运行：`cargo test --lib -- --ignored bench_eventlog_collect --nocapture`
    /// 默认测 System / Application；`WIST_BENCH_CHANNEL=Microsoft-Windows-Sysmon/Operational`
    /// 可指定通道（Sysmon 需要管理员 / `SeSecurityPrivilege`）。
    #[test]
    #[ignore = "性能实测：需要真实事件日志通道"]
    fn bench_eventlog_collect() {
        let channels: Vec<String> = match std::env::var("WIST_BENCH_CHANNEL") {
            Ok(value) if !value.trim().is_empty() => vec![value],
            _ => vec!["System".to_string(), "Application".to_string()],
        };
        let rounds: usize = std::env::var("WIST_BENCH_ROUNDS")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(3)
            .max(1);
        for channel in &channels {
            let mut events: Vec<crate::telemetry::eventlog::RawEvent> = Vec::new();
            for round in 1..=rounds {
                let started = std::time::Instant::now();
                match collect(channel, None, 500) {
                    Ok(batch) => {
                        let elapsed = started.elapsed();
                        let bytes = batch.render().len();
                        println!(
                            "bench_eventlog_latest channel={channel} round={round} elapsed_ms={} events={} bytes={} gap={} next={:?}",
                            elapsed.as_millis(),
                            batch.events.len(),
                            bytes,
                            batch.gap.is_some(),
                            batch.next
                        );
                        if round == rounds {
                            events = batch.events;
                        }
                    }
                    Err(err) => println!(
                        "bench_eventlog_latest channel={channel} round={round} error={err:?}"
                    ),
                }
            }
            // 向前读（导出器游标续读时的形态）：从这批里最小 record_id 的前一条开始。
            if let (Some(first), Some(last)) = (events.first(), events.last()) {
                let after = first.record_id.saturating_sub(1);
                let started = std::time::Instant::now();
                match collect(channel, Some(after), 500) {
                    Ok(batch) => {
                        println!(
                            "bench_eventlog_forward channel={channel} since={after} elapsed_ms={} events={} bytes={} next={:?}",
                            started.elapsed().as_millis(),
                            batch.events.len(),
                            batch.render().len(),
                            batch.next
                        );
                    }
                    Err(err) => println!("bench_eventlog_forward channel={channel} error={err:?}"),
                }
                let _ = last;
            }
        }
    }
}

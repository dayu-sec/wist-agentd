//! Windows 事件日志 → 记录体（纯函数层，无 FFI）。
//!
//! 为什么单独一层：EvtApi 那部分只能在 Windows 上跑，而**字段映射、级别映射、参数抽取、
//! 游标推进/缺口判定**全是纯逻辑——把它们放这里，两个平台都能单测，Windows 侧只负责
//! 把 `EVT_VARIANT` 数组读成 [`RawEvent`]。
//!
//! 设计见 `docs/design/windows-event-log-exporter.md`。

#![cfg_attr(not(windows), allow(dead_code))]

use std::collections::BTreeMap;

/// 一个事件在被渲染成记录体之前的形状（字段与 `EvtRenderEventValues` 一一对应）。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RawEvent {
    pub channel: String,
    pub record_id: u64,
    pub provider: String,
    pub provider_guid: Option<String>,
    pub event_id: u32,
    /// `EVT_LEVEL`：0 LogAlways / 1 Critical / 2 Error / 3 Warning / 4 Information / 5 Verbose。
    pub level: u8,
    /// 已格式化成 RFC3339 的 UTC 时间（转换在 FFI 层做，这里只放结果）。
    pub time_created: Option<String>,
    /// WEC 场景下的**归属主机**：转发来的事件里这个字段不是本机。
    pub computer: Option<String>,
    pub user_sid: Option<String>,
    pub process_id: Option<u32>,
    pub thread_id: Option<u32>,
    /// UserData XML 原文（解析失败时下游仍能拿到它）。
    pub data_raw: Option<String>,
    /// 从 UserData 里抽出的 `Data Name="X"` 键值。
    pub data_fields: BTreeMap<String, String>,
    /// 参数抽取失败的原因（`data_fields` 为空但 `data_raw` 有值时才设置）。
    pub data_parse_error: Option<String>,
}

/// `EVT_LEVEL` → 记录体的级别名。
///
/// Windows 的 0（LogAlways）在不同 Provider 上含义不同：它既可能是"关键"也可能是"调试"。
/// 这里按"不知道就按信息处理"，避免把正常事件标成 error 引发误告警。
pub fn level_name(level: u8) -> &'static str {
    match level {
        1 | 2 => "error",
        3 => "warning",
        4 | 0 => "info",
        _ => "debug",
    }
}

/// 单条事件里 `UserData` 原文的上限。
///
/// 为什么要有上限：4688 的 `CommandLine`、4104 的脚本块动辄几十上百 KB，
/// 一条事件就能把记录体撑到网关的帧上限之外，整批上送都会失败。
/// 截断**不丢事件**：给 `data_truncated: true`，参数键值仍完整保留。
pub const MAX_DATA_RAW_BYTES: usize = 8 * 1024;

/// 单个 `EventData` 字段值的上限（如 PowerShell 4104 的 `ScriptBlockText`）。
///
/// `data_raw` 的 8KB 上限只截原始 XML 片段，不会截 `data`/`event_data` 里的字段值；
/// 不单独限制会让一条脚本块事件把上送帧撑爆。截断后保留 `truncated: true`。
pub const MAX_EVENT_DATA_FIELD_BYTES: usize = 32 * 1024;

/// Windows 事件原始记录体的 schema 标识；数据平面据此选择事件类型/字段抽取规则。
pub const RECORD_SCHEMA: &str = "wist.windows_event/v1";

/// 渲染成**一行** JSON（`records_from_output` 按行切成记录体）。
pub fn record_json(event: &RawEvent) -> String {
    let mut value = serde_json::json!({
        // 与 journalctl 记录同一约定：游标随记录体走，宿主按最后一行推进。
        "__CURSOR": event.record_id.to_string(),
        "record_schema": RECORD_SCHEMA,
        "channel": event.channel,
        "record_id": event.record_id,
        "event_record_id": event.record_id,
        "provider": event.provider,
        "event_id": event.event_id,
        "level": event.level,
        "severity": level_name(event.level),
    });
    let object = value.as_object_mut().expect("object literal");
    if let Some(guid) = &event.provider_guid {
        object.insert("provider_guid".into(), guid.clone().into());
    }
    if let Some(time) = &event.time_created {
        object.insert("time_created".into(), time.clone().into());
    }
    if let Some(computer) = &event.computer {
        object.insert("computer".into(), computer.clone().into());
    }
    if let Some(sid) = &event.user_sid {
        object.insert("user_sid".into(), sid.clone().into());
    }
    if let Some(pid) = event.process_id {
        object.insert("process_id".into(), pid.into());
    }
    if let Some(tid) = event.thread_id {
        object.insert("thread_id".into(), tid.into());
    }
    let mut event_data_fields = BTreeMap::new();
    let mut event_data_truncated = false;
    for (key, value) in &event.data_fields {
        let (text, truncated) = truncate_utf8(value, MAX_EVENT_DATA_FIELD_BYTES);
        event_data_fields.insert(key.clone(), text.to_string());
        event_data_truncated |= truncated;
    }
    let event_data = serde_json::to_value(&event_data_fields).unwrap_or_default();
    // `data` 是旧字段；`event_data` 是给 SDM 2.0 的规范字段名。两者暂时同值，
    // 等下游切换完成后再移除旧字段。
    object.insert("event_data".into(), event_data.clone());
    if !event.data_fields.is_empty() {
        object.insert("data".into(), event_data);
    }
    if event_data_truncated {
        object.insert("truncated".into(), true.into());
    }
    if let Some(raw) = &event.data_raw {
        let (text, truncated) = truncate_utf8(raw, MAX_DATA_RAW_BYTES);
        object.insert("data_raw".into(), text.to_string().into());
        if truncated {
            object.insert("data_truncated".into(), true.into());
        }
    }
    if let Some(err) = &event.data_parse_error {
        object.insert("data_parse_error".into(), err.clone().into());
    }
    value.to_string()
}

/// 从 UserData XML 里抽 `Data Name="X">value</Data>` 形式的参数。
///
/// 不做完整 XML 解析：事件日志的 UserData 由各 Provider 自定义，结构差异大，
/// 完整解析要么引依赖、要么自造状态机。这里只做**最小扫描**，目标是把 4624 的
/// `TargetUserSid`、4688 的 `CommandLine` 这类常见字段取出来。
///
/// 返回值第二项是"解析失败原因"：**失败不丢事件**，原始 XML 仍然在 `data_raw` 里。
pub fn parse_user_data(xml: &str) -> (BTreeMap<String, String>, Option<String>) {
    let mut fields = BTreeMap::new();
    let mut cursor = 0usize;
    let bytes = xml.as_bytes();
    while let Some(start) = find_from(xml, "<Data", cursor) {
        // 必须是 `<Data` 后紧跟边界：`<DataSet>` / `<DataX>` 不是事件参数。
        let boundary = xml.as_bytes().get(start + 5).copied();
        if !matches!(
            boundary,
            Some(b'>') | Some(b' ') | Some(b'\t') | Some(b'\r') | Some(b'\n') | Some(b'/')
        ) {
            cursor = start + 5;
            continue;
        }
        let open_end = match find_from(xml, ">", start) {
            Some(end) => end,
            None => return (fields, Some("unterminated <Data>".to_string())),
        };
        let tag = &xml[start..open_end];
        let name = attribute(tag, "Name");
        let value_start = open_end + 1;
        let close = match find_from(xml, "</Data>", value_start) {
            Some(end) => end,
            // 没有闭合标签：**不猜值**，如实报解析失败（原始 XML 仍在 data_raw 里）。
            None => return (fields, Some("unterminated </Data>".to_string())),
        };
        if let Some(name) = name {
            let value = strip_cdata(&xml[value_start..close]);
            fields.insert(name, value);
        }
        cursor = close + "</Data>".len();
        if cursor >= bytes.len() {
            break;
        }
    }
    (fields, None)
}

fn find_from(haystack: &str, needle: &str, from: usize) -> Option<usize> {
    haystack
        .get(from..)
        .and_then(|rest| rest.find(needle))
        .map(|offset| offset + from)
}

/// 取一个标签属性：`Name="Value"` / `Name='Value'` / `Name = "Value"`。
///
/// 三条约束都是踩过的：
/// * 允许 `=` 两侧有空白（事件 XML 由运行库拼，不保证紧凑）；
/// * 属性名必须是**独立的**（前一个字符是空白或 `<`），否则 `SubName=` 会被当成 `Name=`；
/// * 单双引号都认。
fn attribute(tag: &str, name: &str) -> Option<String> {
    let mut search = 0usize;
    while let Some(offset) = tag[search..].find(name) {
        let at = search + offset;
        search = at + name.len();
        let independent = at == 0
            || tag[..at]
                .chars()
                .next_back()
                .is_some_and(|ch| ch.is_whitespace() || ch == '<');
        if !independent {
            continue;
        }
        let rest = tag[at + name.len()..].trim_start();
        let Some(after_eq) = rest.strip_prefix('=') else {
            continue;
        };
        let value = after_eq.trim_start();
        let quote = value.chars().next()?;
        if quote != '"' && quote != '\'' {
            continue;
        }
        let end = value[1..].find(quote)? + 1;
        return Some(value[1..end].to_string());
    }
    None
}

/// 按字符边界截断（不能切在多字节字符中间，否则 JSON 里的字符串是坏的）。
fn truncate_utf8(text: &str, max_bytes: usize) -> (&str, bool) {
    if text.len() <= max_bytes {
        return (text, false);
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    (&text[..end], true)
}

fn strip_cdata(value: &str) -> String {
    let trimmed = value.trim();
    trimmed
        .strip_prefix("<![CDATA[")
        .and_then(|inner| inner.strip_suffix("]]>"))
        .unwrap_or(trimmed)
        .to_string()
}

/// 从 exporter 的错误消息里取失败分类（`eventlog:<tag>:` 前缀）。
///
/// 放在跨平台模块里：daemon 的失败归类在所有平台都要编译，而生成方只在 Windows。
/// 返回 `None` = 这条错误不是事件日志产生的。
pub fn failure_tag(message: &str) -> Option<&str> {
    let tag = message.strip_prefix("eventlog:")?.split(':').next()?;
    // 空 tag（`"eventlog:"`）算"不是事件日志错误"，不能归成空分类。
    (!tag.is_empty()).then_some(tag)
}

/// 把落盘的游标字符串解析成记录号。
///
/// 只接受十进制非负整数：`-1`、`1e9`、空串、超 `u64` 一律当"没有游标"
/// （下一轮按首轮处理，宁可重读一段，也不要把游标推到一个不存在的记录号上）。
pub fn cursor_to_record_id(cursor: Option<&str>) -> Option<u64> {
    cursor.and_then(|value| value.trim().parse::<u64>().ok())
}

/// 游标推进的结果：要么前进，要么发现缺口。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CursorStep {
    /// 下一轮要从哪里读；`None` = 本轮没有记录，游标不变。
    pub next: Option<u64>,
    pub gap: Option<CursorGap>,
}

/// 缺口：这一轮读到的记录号与上一轮游标**接不上**。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CursorGap {
    pub reason: GapReason,
    /// 上一轮游标（缺口的起点）。
    pub expected_after: u64,
    /// 本轮读到的第一条。
    pub observed_first: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GapReason {
    /// 记录号**回退**：通道被 `wevtutil cl` 清空过。
    Cleared,
    /// 记录号**跳过**：中间那段已经被环形日志覆盖（日志滚过头了）。
    RolledOff,
}

impl GapReason {
    /// 写进记录/日志的稳定标识（中文只在 `detail` 里出现）。
    pub fn as_str(self) -> &'static str {
        match self {
            GapReason::Cleared => "channel_cleared",
            GapReason::RolledOff => "records_rolled_off",
        }
    }
}

/// 按 `(上一轮游标, 本轮记录号列表)` 推进游标。
///
/// 三条规则：
/// 1. 本轮为空 → 游标不动（`next = prev` 由调用方保持）；
/// 2. 第一条**小于**上一轮游标 → 通道被清空（记录号回退），报缺口；
/// 3. 第一条**大于**游标 + 1 → 中间那段被环形日志覆盖，报缺口。
///
/// 缺口只是**上报**，不阻止推进：停在这里只会让下一轮重复同样的判断。
pub fn advance_cursor(previous: Option<u64>, ids: &[u64]) -> CursorStep {
    // 用 min/max 而不是首尾：调用方理应升序，但这个函数是公开的，
    // 乱序输入下"首元素=最小"不成立，会把游标推回到中间。
    let Some((first, last)) = ids.iter().copied().min().zip(ids.iter().copied().max()) else {
        return CursorStep {
            next: previous,
            gap: None,
        };
    };
    let mut gap = None;
    if let Some(prev) = previous {
        if first < prev {
            gap = Some(CursorGap {
                reason: GapReason::Cleared,
                expected_after: prev,
                observed_first: first,
            });
        } else if first > prev.saturating_add(1) {
            gap = Some(CursorGap {
                reason: GapReason::RolledOff,
                expected_after: prev,
                observed_first: first,
            });
        }
    }
    CursorStep {
        next: Some(last),
        gap,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event() -> RawEvent {
        RawEvent {
            channel: "Security".into(),
            record_id: 42,
            provider: "Microsoft-Windows-Security-Auditing".into(),
            provider_guid: Some("{54849625-5478-4994-a5ba-3e3b0328c30d}".into()),
            event_id: 4624,
            level: 0,
            time_created: Some("2026-12-12T08:00:00Z".into()),
            computer: Some("SRV01.corp.example".into()),
            user_sid: Some("S-1-5-18".into()),
            process_id: Some(0x1234),
            thread_id: Some(0x5678),
            data_raw: Some(
                "<EventData><Data Name=\"TargetUserSid\">S-1-5-21-1</Data></EventData>".into(),
            ),
            data_fields: BTreeMap::from([("TargetUserSid".to_string(), "S-1-5-21-1".to_string())]),
            data_parse_error: None,
        }
    }

    #[test]
    fn record_json_carries_the_join_keys() {
        let value: serde_json::Value = serde_json::from_str(&record_json(&event())).expect("json");
        assert_eq!(value["channel"], "Security");
        assert_eq!(value["record_schema"], "wist.windows_event/v1");
        assert_eq!(value["record_id"], 42);
        assert_eq!(value["event_record_id"], 42);
        assert_eq!(value["event_id"], 4624);
        assert_eq!(value["computer"], "SRV01.corp.example");
        assert_eq!(value["user_sid"], "S-1-5-18");
        assert_eq!(value["data"]["TargetUserSid"], "S-1-5-21-1");
        assert_eq!(value["event_data"]["TargetUserSid"], "S-1-5-21-1");
        // 一行 = 一条记录体：JSON 里不能有裸换行。
        assert!(!record_json(&event()).contains('\n'));
    }

    #[test]
    fn level_mapping_keeps_unknown_levels_out_of_error() {
        assert_eq!(level_name(0), "info");
        assert_eq!(level_name(1), "error");
        assert_eq!(level_name(2), "error");
        assert_eq!(level_name(3), "warning");
        assert_eq!(level_name(4), "info");
        assert_eq!(level_name(5), "debug");
        // 超出枚举的取值（Provider 乱填）不能变成告警。
        assert_eq!(level_name(200), "debug");
    }

    #[test]
    fn user_data_extracts_common_fields_and_tolerates_cdata() {
        let xml = "<EventData><Data Name=\"SubjectUserSid\">S-1-5-18</Data>\
                   <Data Name=\"CommandLine\"><![CDATA[powershell -c x]]></Data>\
                   <Data>ignored</Data></EventData>";
        let (fields, error) = parse_user_data(xml);
        assert_eq!(error, None);
        assert_eq!(
            fields.get("SubjectUserSid").map(String::as_str),
            Some("S-1-5-18")
        );
        assert_eq!(
            fields.get("CommandLine").map(String::as_str),
            Some("powershell -c x")
        );
        // 没有 Name 属性的 Data 不做猜测，但也不影响其它字段。
        assert_eq!(fields.len(), 2);
    }

    #[test]
    fn user_data_failure_reports_without_dropping_the_event() {
        let (fields, error) = parse_user_data("<EventData><Data Name=\"X\">value");
        assert!(fields.is_empty());
        assert!(error.is_some(), "未闭合的标签必须报解析失败");
    }

    #[test]
    fn empty_user_data_is_not_a_failure() {
        let (fields, error) = parse_user_data("");
        assert!(fields.is_empty());
        assert_eq!(error, None);
    }

    #[test]
    fn empty_batch_does_not_move_the_cursor() {
        assert_eq!(
            advance_cursor(Some(10), &[]),
            CursorStep {
                next: Some(10),
                gap: None
            }
        );
    }

    #[test]
    fn contiguous_records_advance_without_a_gap() {
        assert_eq!(
            advance_cursor(Some(10), &[11, 12, 13]),
            CursorStep {
                next: Some(13),
                gap: None
            }
        );
    }

    #[test]
    fn record_id_going_backwards_is_a_cleared_channel() {
        let step = advance_cursor(Some(500), &[3, 4]);
        assert_eq!(step.next, Some(4));
        let gap = step.gap.expect("gap");
        assert_eq!(gap.reason, GapReason::Cleared);
        assert_eq!(gap.expected_after, 500);
        assert_eq!(gap.observed_first, 3);
    }

    #[test]
    fn skipped_record_ids_mean_the_log_rolled_over() {
        let step = advance_cursor(Some(10), &[200, 201]);
        let gap = step.gap.expect("gap");
        assert_eq!(gap.reason, GapReason::RolledOff);
        assert_eq!(gap.expected_after, 10);
        assert_eq!(gap.observed_first, 200);
    }

    #[test]
    fn first_run_starts_from_the_first_record_without_a_gap() {
        let step = advance_cursor(None, &[7, 8]);
        assert_eq!(step.next, Some(8));
        assert_eq!(step.gap, None);
    }

    #[test]
    fn oversized_user_data_is_truncated_with_a_marker() {
        // 4688 的长命令行 / 4104 的脚本块：一条事件就能把记录体撑爆。
        let big = "x".repeat(MAX_DATA_RAW_BYTES * 2);
        let mut event = RawEvent {
            channel: "Security".into(),
            record_id: 7,
            provider: "Microsoft-Windows-Security-Auditing".into(),
            event_id: 4688,
            ..RawEvent::default()
        };
        event.data_raw = Some(big.clone());
        event
            .data_fields
            .insert("CommandLine".into(), "whoami".into());

        let body: serde_json::Value = serde_json::from_str(&record_json(&event)).expect("json");
        let raw = body["data_raw"].as_str().expect("data_raw");
        assert!(raw.len() <= MAX_DATA_RAW_BYTES, "截断后不能超上限");
        assert_eq!(body["data_truncated"], true, "截断要如实标注");
        assert_eq!(
            body["data"]["CommandLine"], "whoami",
            "参数键值不受截断影响"
        );
    }

    #[test]
    fn oversized_event_data_fields_are_truncated_with_a_marker() {
        let mut event = event();
        event.data_fields.insert(
            "ScriptBlockText".to_string(),
            "x".repeat(MAX_EVENT_DATA_FIELD_BYTES + 10),
        );
        event.data_raw = None;
        let value: serde_json::Value = serde_json::from_str(&record_json(&event)).expect("json");
        let text = value["event_data"]["ScriptBlockText"]
            .as_str()
            .expect("string");
        assert_eq!(text.len(), MAX_EVENT_DATA_FIELD_BYTES);
        assert_eq!(value["truncated"], true);
        assert_eq!(value["data"]["ScriptBlockText"].as_str(), Some(text));
    }

    #[test]
    fn small_user_data_is_not_truncated() {
        let mut event = RawEvent {
            channel: "Security".into(),
            record_id: 8,
            ..RawEvent::default()
        };
        event.data_raw = Some("<EventData/>".into());
        let body: serde_json::Value = serde_json::from_str(&record_json(&event)).expect("json");
        assert_eq!(body["data_raw"], "<EventData/>");
        assert!(body.get("data_truncated").is_none());
    }

    #[test]
    fn truncation_never_splits_a_utf8_character() {
        let text = "汉".repeat(10_000); // 每个 3 字节
        let (cut, truncated) = truncate_utf8(&text, 7);
        assert!(truncated);
        assert_eq!(cut, "汉汉", "7 字节只能放下两个完整汉字");
    }

    #[test]
    fn data_tags_require_a_boundary_so_dataset_is_not_a_parameter() {
        // `<DataSet>` / `<DataX>` 不是参数：用 starts_with 的朴素扫描会把它们吃进来。
        let xml = "<EventData><DataSet Name=\"Fake\">nope</DataSet>\
                   <DataX Name=\"AlsoFake\">nope</DataX>\
                   <Data Name=\"Real\">yes</Data></EventData>";
        let (fields, error) = parse_user_data(xml);
        assert_eq!(error, None);
        assert_eq!(fields.len(), 1, "{fields:?}");
        assert_eq!(fields.get("Real").map(String::as_str), Some("yes"));
    }

    #[test]
    fn attributes_tolerate_spacing_and_single_quotes() {
        let xml = "<EventData><Data  Name = 'Spaced' >v1</Data>\
                   <Data Name=\"Compact\">v2</Data>\
                   <Data SubName=\"NotName\">v3</Data></EventData>";
        let (fields, error) = parse_user_data(xml);
        assert_eq!(error, None);
        assert_eq!(fields.get("Spaced").map(String::as_str), Some("v1"));
        assert_eq!(fields.get("Compact").map(String::as_str), Some("v2"));
        // `SubName=` 不能被当成 `Name=`
        assert!(!fields.contains_key("NotName"), "{fields:?}");
    }

    #[test]
    fn cursor_parsing_rejects_anything_that_is_not_a_decimal_record_id() {
        assert_eq!(cursor_to_record_id(Some("42")), Some(42));
        assert_eq!(cursor_to_record_id(Some(" 42 ")), Some(42));
        for bad in ["", "  ", "-1", "1e9", "0x10", "abc", "18446744073709551616"] {
            assert_eq!(
                cursor_to_record_id(Some(bad)),
                None,
                "`{bad}` 不该被当成游标"
            );
        }
        assert_eq!(cursor_to_record_id(None), None);
    }

    #[test]
    fn unsorted_record_ids_still_advance_to_the_maximum() {
        // 调用方理应升序；乱序时用 min/max 才不会把游标推回中间。
        let step = advance_cursor(Some(10), &[13, 11, 12]);
        assert_eq!(step.next, Some(13));
        let step = advance_cursor(Some(100), &[5, 3, 9]);
        assert_eq!(step.next, Some(9));
        let gap = step.gap.expect("回退应识别为清空");
        assert_eq!(gap.reason, GapReason::Cleared);
        assert_eq!(gap.observed_first, 3, "缺口的第一条是**最小**记录号");
    }

    #[test]
    fn failure_tags_are_parsed_from_the_stable_prefix() {
        assert_eq!(
            failure_tag("eventlog:permission:Security: 拒绝访问"),
            Some("permission")
        );
        assert_eq!(
            failure_tag("eventlog:channel_missing:Acme/Operational: 通道不存在"),
            Some("channel_missing")
        );
        assert_eq!(
            failure_tag("eventlog:channel_disabled:System"),
            Some("channel_disabled")
        );
        // 不是事件日志的错误：不能误归类。
        assert_eq!(failure_tag("journalctl exited with 1"), None);
        assert_eq!(failure_tag("eventlog:"), None);
    }

    /// 契约兼容性：Windows 采集面靠这四个原因码把「为什么没有数据」分开。
    ///
    /// 常量缺失时这里**编译期**就失败，比等网关收到未知 kind 再排查早得多。
    /// 同时确认它们进了闭集（`ALL`）——网关/页面按闭集渲染，漏登记等于白加。
    #[test]
    fn contracts_expose_the_windows_reason_kinds() {
        use wist_contracts::local_work::collection_reason_kind as kind;
        for value in [
            kind::AUDIT_POLICY_OFF,
            kind::CHANNEL_MISSING,
            kind::PROTECTED_PROCESS,
            kind::SHARING_VIOLATION,
        ] {
            assert!(
                kind::ALL.contains(&value),
                "`{value}` 不在 contracts 的闭集里：加了常量却漏登记 ALL"
            );
            assert_eq!(
                value,
                value.to_ascii_lowercase(),
                "kind 必须是 snake_case：{value}"
            );
        }
    }
}

//! 自检通道（`command_kind=diagnose`）的检查清单：把 `agentd diagnose` 的全部检查搬到网关能看见的地方。
//!
//! 为什么需要：`diagnose` 只能在目标机上跑，而排障的人常常只有网关 Web。状态报文（v1）是
//! `deny_unknown_fields` 的，**不能**往里加字段；所以走**自检通道**（网关下发 → agent 执行
//! → `IVSREP` 回传）—— 那条链路本来就有授权、脱敏、落盘与保留期。
//!
//! 与 CLI 的关系：检查本体只有一份（[`crate::doctor::checks_after_config`]），本模块只做
//! 「检查 → 报告章节」的映射，不复制任何判定逻辑。CLI 改了判定，这里自动跟着改。
//!
//! 为什么要分组：`Finding.id` 是 `&'static str`，而 `Check.id` 是运行期才确定的 —— 脱敏策略
//! 又要求 id 落在 `diagnose.` 前缀内。所以按检查 id 的第一段聚成固定章节（`diagnose.flows`…），
//! 每项检查作为该章节的一行证据保留下来。

use std::collections::BTreeMap;
use std::path::Path;

use crate::config::agent_config::AgentConfig;
use crate::doctor::{Check, Status};
use crate::investigate::{Coverage, Finding, Row, truncate_chars};

/// 一项证据行里 detail 保留多少字符。
///
/// 诊断的 detail 偶尔会带一长串路径或因果链；报告是要经数据面上送、再由页面渲染的，
/// 太长只会把「一眼看出哪儿坏了」变成「先滚三屏」。完整值仍在 `diagnose` 的本地输出里。
const DETAIL_MAX_CHARS: usize = 400;

/// 最多把几条 hint 拼进章节提示（再多就不是提示，是第二份报告）。
const MAX_HINTS: usize = 3;

/// 检查 id → 报告章节 id（`&'static str`，供脱敏策略按前缀白名单校验）。
///
/// 只按第一段归类：`flows.status` → `diagnose.flows`，`uplink.targets` → `diagnose.uplink`。
/// 不认识的段落一律进 `diagnose.other` —— **宁可归类粗糙，也不能把一项检查丢掉**。
fn finding_id_for(check_id: &str) -> &'static str {
    let head = check_id.split('.').next().unwrap_or_default();
    match head {
        "config" => "diagnose.config",
        "control-plane" | "control_plane" => "diagnose.control_plane",
        "identity" | "credential" | "auth" => "diagnose.identity",
        "service" => "diagnose.service",
        "network" | "dns" | "tls" => "diagnose.network",
        "uplink" => "diagnose.uplink",
        "spool" => "diagnose.spool",
        "log" | "log-inputs" => "diagnose.log_inputs",
        "exporter" => "diagnose.exporters",
        "binary" | "upgrade" | "version" => "diagnose.binary",
        "kafka" | "mysql" | "postgres" | "pg" | "doris" => "diagnose.discovery",
        "attestation" => "diagnose.attestation",
        "flows" => "diagnose.flows",
        _ => "diagnose.other",
    }
}

/// 章节标题（人话）。
fn finding_title(id: &str) -> &'static str {
    match id {
        "diagnose.config" => "配置",
        "diagnose.control_plane" => "控制面",
        "diagnose.identity" => "身份与凭据",
        "diagnose.service" => "服务定义",
        "diagnose.network" => "网络可达性",
        "diagnose.uplink" => "数据面上送",
        "diagnose.spool" => "落盘积压",
        "diagnose.log_inputs" => "日志采集输入",
        "diagnose.exporters" => "导出器",
        "diagnose.binary" => "二进制与升级",
        "diagnose.discovery" => "应用指标发现",
        "diagnose.attestation" => "计划签发信任锚",
        "diagnose.flows" => "主机流记录",
        _ => "其它检查",
    }
}

/// 章节聚合后的状态：**Fail > Warn > Unknown > Ok**。
///
/// 不能直接取 `max()`：`Status` 的 `Ord` 里 `Unknown` 排在 `Fail` 之后（那是给排序用的），
/// 拿它聚合会让「有一项 FAIL + 一项无法判定」的章节降级成「无法判定」，把真故障说小。
fn worst(statuses: impl Iterator<Item = Status>) -> Status {
    let mut worst = Status::Ok;
    for status in statuses {
        worst = match (worst, status) {
            (Status::Fail, _) | (_, Status::Fail) => Status::Fail,
            (Status::Warn, _) | (_, Status::Warn) => Status::Warn,
            (Status::Unknown, _) | (_, Status::Unknown) => Status::Unknown,
            _ => Status::Ok,
        };
    }
    worst
}

/// 一次 `diagnose` 的检查结果 → 调查报告章节（按章节首次出现顺序稳定排列）。
pub(crate) fn findings_from_checks(checks: Vec<Check>) -> Vec<Finding> {
    let mut order: Vec<&'static str> = Vec::new();
    let mut buckets: BTreeMap<&'static str, Vec<Check>> = BTreeMap::new();
    for check in checks {
        let id = finding_id_for(check.id);
        if !buckets.contains_key(id) {
            order.push(id);
        }
        buckets.entry(id).or_default().push(check);
    }

    order
        .into_iter()
        .map(|id| {
            let group = buckets.remove(id).unwrap_or_default();
            let status = worst(group.iter().map(|check| check.status));
            let detail = summarize(&group);
            let mut finding = Finding::new(id, status, finding_title(id), detail)
                .rows(group.iter().map(row_for).collect())
                .coverage(Coverage::new(group.len(), 0, 0))
                .limit("诊断只读：不修改任何配置与状态");
            if let Some(hint) = best_hint(&group) {
                finding = finding.hint(hint);
            }
            finding
        })
        .collect()
}

/// 章节摘要：`12 项检查：10 ok / 1 warn / 1 fail`（不出现为 0 的项，读起来才是一句话）。
fn summarize(group: &[Check]) -> String {
    let count = |status: Status| group.iter().filter(|check| check.status == status).count();
    let mut parts = Vec::new();
    for status in [Status::Ok, Status::Warn, Status::Fail, Status::Unknown] {
        let n = count(status);
        if n > 0 {
            parts.push(format!("{n} {}", status.as_str()));
        }
    }
    format!("{} 项检查：{}", group.len(), parts.join(" / "))
}

fn row_for(check: &Check) -> Row {
    Row::new(
        check.id,
        check.status.as_str(),
        truncate_chars(
            format!("{} — {}", check.title, check.detail),
            DETAIL_MAX_CHARS,
        ),
    )
}

/// 挑几条 hint：**先 FAIL 再 WARN**，去重保序，最多 [`MAX_HINTS`] 条。
///
/// 只挑出问题的那些：OK 项的 hint 是“以后怎么更好”，混进故障章节的提示会稀释它。
fn best_hint(group: &[Check]) -> Option<String> {
    let mut hints: Vec<&str> = Vec::new();
    for status in [Status::Fail, Status::Warn, Status::Unknown] {
        for check in group.iter().filter(|check| check.status == status) {
            let Some(hint) = check.hint.as_deref() else {
                continue;
            };
            let hint = hint.trim();
            if hint.is_empty() || hints.contains(&hint) {
                continue;
            }
            hints.push(hint);
            if hints.len() >= MAX_HINTS {
                return Some(hints.join("；"));
            }
        }
    }
    (!hints.is_empty()).then(|| hints.join("；"))
}

/// 跑一遍诊断并映射成报告章节。
///
/// `config_root` 是**配置目录**（不是数据目录）：`None` 时服务定义与信任锚两项会如实报「跳过」。
pub(crate) async fn investigate(
    config: &AgentConfig,
    config_root: Option<&Path>,
) -> Result<Vec<Finding>, String> {
    // 不在调查里跑 `--offline`：网关发起这次调查，要的正是「现在能不能通」。
    let checks = crate::doctor::checks_after_config(config, config_root, false).await;
    Ok(findings_from_checks(checks))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(id: &'static str, status: Status, hint: Option<&str>) -> Check {
        let mut check = Check::new(id, status, format!("{id} 标题"), format!("{id} 详情"));
        check.hint = hint.map(str::to_string);
        check
    }

    #[test]
    fn every_check_lands_in_a_diagnose_prefixed_section() {
        let checks = vec![
            check("flows.status", Status::Fail, None),
            check("service.launchd", Status::Ok, None),
            check("uplink.targets", Status::Ok, None),
            check("totally.unknown", Status::Warn, None),
        ];
        let findings = findings_from_checks(checks);
        for finding in &findings {
            assert!(
                finding.id.starts_with("diagnose."),
                "{} 不在脱敏策略允许的前缀内",
                finding.id
            );
        }
        let ids: Vec<&str> = findings.iter().map(|finding| finding.id).collect();
        assert_eq!(
            ids,
            vec![
                "diagnose.flows",
                "diagnose.service",
                "diagnose.uplink",
                "diagnose.other"
            ],
            "按首次出现顺序排列"
        );
    }

    #[test]
    fn a_section_with_any_fail_is_not_downgraded_by_unknown() {
        let checks = vec![
            check("flows.status", Status::Unknown, None),
            check("flows.queues", Status::Fail, None),
        ];
        let findings = findings_from_checks(checks);
        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings[0].status,
            Status::Fail,
            "FAIL 不能被 UNKNOWN 盖掉（否则真故障会被说成「没结论」）"
        );
    }

    #[test]
    fn rows_keep_every_check_and_count_the_coverage() {
        let checks = vec![
            check("log.source", Status::Ok, None),
            check("log.inputs", Status::Warn, None),
        ];
        let findings = findings_from_checks(checks);
        let finding = &findings[0];
        assert_eq!(finding.rows.len(), 2, "每项检查都留一行证据");
        assert_eq!(finding.coverage.checked, 2);
        assert!(finding.detail.contains("2 项检查"), "{}", finding.detail);
        assert!(finding.detail.contains("1 warn"), "{}", finding.detail);
    }

    #[test]
    fn hints_prefer_failures_and_are_deduplicated() {
        let checks = vec![
            check("flows.status", Status::Ok, Some("一切正常时的建议")),
            check("flows.targets", Status::Fail, Some("先查网关")),
            check("flows.queues", Status::Warn, Some("先查网关")),
            check("flows.retry", Status::Warn, Some("再看队列")),
        ];
        let findings = findings_from_checks(checks);
        let hint = findings[0].hint.as_deref().expect("要有提示");
        assert!(!hint.contains("一切正常时的建议"), "{hint}");
        assert_eq!(hint, "先查网关；再看队列", "{hint}");
    }

    #[test]
    fn long_details_are_truncated_in_rows() {
        let mut long = Check::new("flows.long", Status::Warn, "长", "x".repeat(2_000));
        long.hint = None;
        let findings = findings_from_checks(vec![long]);
        let note = findings[0].rows[0].note.clone();
        assert!(
            note.chars().count() <= DETAIL_MAX_CHARS + 1,
            "行内容应被截断：{} 字符",
            note.chars().count()
        );
    }
}

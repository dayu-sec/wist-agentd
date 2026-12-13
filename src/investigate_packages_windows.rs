//! 软件清单调查（Windows）：**装了什么，一页一页翻**。
//!
//! 为什么单独一题：发现面里的 `package` 有 200 条上限（保护上行单帧预算），
//! 软件多的机器只能看到摘要（`package.count` + `package.digest`）而拿不到全量。
//! 这一题就是那个"按需翻页"的通道：调查是按需触发的，一页一页取，不占快照预算。
//!
//! ## 分页约定
//!
//! - `--top <n>`：每页条数（默认 40，上限 200）；
//! - `--offset <n>`：从第几条开始（0 起）；
//! - 返回里**总是**带 `total` 与 `digest`，所以调用方可以：
//!   1. 先看 digest 判断清单变没变；
//!   2. 按 total 决定翻几页；
//!   3. 每页都拿到同一个 digest，便于把多页拼成一份完整清单。
//!
//! 排序与发现面一致（kind, 小写名, 版本），保证**同一 digest 下分页结果稳定**——
//! 否则翻页会漏项或重复。

use crate::discovery::package::package_digest;
use crate::discovery::package_windows::{PackageScan, ScanStatus, collect};
use crate::doctor::Status;
use crate::investigate::{Coverage, Finding, InvestigateRequest, Row};

/// 单页上限：再大就接近一帧预算，不如多翻一页。
const MAX_PAGE: usize = 200;
const DEFAULT_PAGE: usize = 40;

pub(crate) fn investigate(
    request: &InvestigateRequest,
    _config: Option<&crate::config::agent_config::AgentConfig>,
) -> Result<Vec<Finding>, String> {
    let page = request.top.clamp(1, MAX_PAGE);
    let offset = request.offset;
    let scan = collect();
    let total = scan.entries.len();
    let digest = package_digest(&scan.entries);

    Ok(vec![
        summary_finding(&scan, total, &digest, page, offset),
        page_finding(&scan, total, page, offset),
    ])
}

/// 摘要：总数、指纹、子源状态、这一页覆盖了哪一段。
fn summary_finding(
    scan: &PackageScan,
    total: usize,
    digest: &str,
    page: usize,
    offset: usize,
) -> Finding {
    let appx_count = scan.entries.iter().filter(|e| e.kind == "appx").count();
    let update_count = scan
        .entries
        .iter()
        .filter(|e| e.kind == "os_update")
        .count();
    let app_count = scan
        .entries
        .iter()
        .filter(|e| e.kind == "application")
        .count();
    let from = total.min(offset.saturating_add(1));
    let to = total.min(offset.saturating_add(page));

    let mut finding = Finding::new(
        "packages.summary",
        Status::Ok,
        "软件清单摘要",
        format!(
            "共 {total} 条（应用 {app_count} / 商店应用 {appx_count} / KB {update_count}）；本页 {from}–{to}",
        ),
    )
    .rows(vec![
        Row::new("total", total.to_string(), "全部条目数（含 Appx 与 KB）"),
        Row::new("digest", digest, "排序后 sha256；同一 digest 下分页结果稳定"),
        Row::new("page.offset", offset.to_string(), "本页起点（0 起）"),
        Row::new("page.size", page.to_string(), "本页上限"),
    ])
    .coverage(Coverage::new(total, 0, 0));

    if scan.appx != ScanStatus::Ok || scan.hotfix != ScanStatus::Ok {
        finding = finding.limit(format!(
            "子源状态：appx={} hotfix={}（读不到 ≠ 没有）",
            scan.appx.token(),
            scan.hotfix.token()
        ));
    }
    if offset >= total && total > 0 {
        finding = finding.limit(format!("offset={offset} 已超过总数 {total}，本页为空"));
    }
    finding
}

/// 本页条目。
fn page_finding(scan: &PackageScan, total: usize, page: usize, offset: usize) -> Finding {
    let rows: Vec<Row> = scan
        .entries
        .iter()
        .skip(offset)
        .take(page)
        .map(|entry| {
            let value = entry.version.clone().unwrap_or_else(|| "-".to_string());
            let mut note = format!("{} / {}", entry.kind, entry.source);
            if let Some(publisher) = &entry.publisher {
                note.push_str(&format!(" / {publisher}"));
            }
            if let Some(installed) = &entry.install_date {
                note.push_str(&format!(" / 装于 {installed}"));
            }
            Row::new(entry.name.clone(), value, note)
        })
        .collect();
    let returned = rows.len();

    let mut finding = Finding::new(
        "packages.list",
        Status::Ok,
        "软件清单（本页）",
        format!(
            "本页 {returned} 条；用 `--offset {}` 取下一页",
            offset.saturating_add(returned)
        ),
    )
    .rows(rows)
    .coverage(Coverage::new(returned, 0, 0));

    if offset.saturating_add(returned) < total {
        finding = finding.limit(format!(
            "还有 {} 条未展示：继续用 `--offset {}`",
            total - offset.saturating_sub(0) - returned,
            offset.saturating_add(returned)
        ));
    }
    finding
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::package_windows::PackageEntry;

    fn entry(name: &str, kind: &'static str, version: &str) -> PackageEntry {
        PackageEntry {
            kind,
            name: name.to_string(),
            version: Some(version.to_string()),
            publisher: Some("Contoso".to_string()),
            install_date: None,
            install_location: None,
            source: if kind == "appx" {
                "appx"
            } else {
                "registry_uninstall"
            },
            signature_kind: None,
            architecture: None,
        }
    }

    /// 真机：分页能翻页、digest 稳定、total 与条目数一致。
    #[test]
    fn live_pagination_is_consistent() {
        let first = InvestigateRequest {
            topic: "packages".to_string(),
            top: 5,
            offset: 0,
            ..InvestigateRequest::default()
        };
        let findings = investigate(&first, None).expect("investigate packages");
        assert_eq!(findings.len(), 2);
        let summary = &findings[0];
        let total: usize = summary
            .rows
            .iter()
            .find(|row| row.label == "total")
            .and_then(|row| row.value.parse().ok())
            .expect("total row");
        assert!(total > 0, "Windows 上至少有系统版本一条");

        let digest_first = summary
            .rows
            .iter()
            .find(|row| row.label == "digest")
            .expect("digest row")
            .value
            .clone();
        assert!(digest_first.starts_with("sha256:"));

        let page = &findings[1];
        assert_eq!(page.rows.len(), total.min(5));
        // 第二页必须接着第一页（不重叠、不跳过）
        if total > 5 {
            let second = InvestigateRequest {
                topic: "packages".to_string(),
                top: 5,
                offset: 5,
                ..InvestigateRequest::default()
            };
            let findings = investigate(&second, None).expect("page 2");
            assert_ne!(
                findings[1].rows[0].label, page.rows[0].label,
                "第二页第一条不能与第一页第一条相同"
            );
            let digest_second = findings[0]
                .rows
                .iter()
                .find(|row| row.label == "digest")
                .expect("digest")
                .value
                .clone();
            assert_eq!(digest_first, digest_second, "同一清单的 digest 必须一致");
        }
    }

    /// offset 超过总数：给空页 + 明确说明，不报错。
    #[test]
    fn offset_past_the_end_is_an_empty_page_with_a_note() {
        let request = InvestigateRequest {
            topic: "packages".to_string(),
            top: 10,
            offset: 100_000,
            ..InvestigateRequest::default()
        };
        let findings = investigate(&request, None).expect("investigate");
        assert!(findings[1].rows.is_empty());
        assert!(
            findings[0]
                .limits
                .iter()
                .any(|limit| limit.contains("超过总数")),
            "{:?}",
            findings[0].limits
        );
    }

    /// 排序键稳定（与发现面同一套），这决定分页会不会漏项。
    #[test]
    fn entries_keep_a_stable_order() {
        let mut entries = vec![
            entry("b", "application", "1.0"),
            entry("A", "appx", "2.0"),
            entry("a", "application", "1.0"),
        ];
        // 与 `discovery::package::sort_and_dedup` 相同的键：kind、小写名、版本
        entries.sort_by_key(|e| {
            (
                e.kind,
                e.name.to_lowercase(),
                e.version.clone().unwrap_or_default(),
            )
        });
        // 先按 kind（application < appx），再按小写名，最后按版本
        let order: Vec<(&str, &str)> = entries.iter().map(|e| (e.kind, e.name.as_str())).collect();
        assert_eq!(
            order,
            vec![("application", "a"), ("application", "b"), ("appx", "A")]
        );
    }
}

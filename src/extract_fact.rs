//! 事实抽取通道（`command_kind=extract_fact`）：把本机状态抽成结构化资产事实。
//!
//! 首期只有 `fact_kind=process`（`wist.extfact.process/v1`），与旧的 `investigate topic=process`
//! 共用同一份采集与校验逻辑，但**不再附带调查报告**（`IVSREP`）：事实走既有
//! `DSNAP` 信封（`schema=atlas.in.extfact.v1`）合并进 Atlas，ack 只回数量/截断摘要。
//!
//! 与调查通道的区别：调查产出一次性只读证据表；事实抽取的产物是平台侧资产事实
//! （`SideEffect = atlas_extfact`），授权轴走资产/事实写权限，不占用调查的每面 grant。

use crate::config::agent_config::AgentConfig;
use crate::investigate_process::ProcessExtendedFactDraft;

pub(crate) use wist_contracts::agent_channel::{FACT_KIND_PROCESS, FACT_KINDS, FactExtractParams};

/// 命令 kind（词表的家在 `wist_api::status::command_kind`，这里只做别名）。
pub const COMMAND_KIND: &str = wist_api::status::command_kind::EXTRACT_FACT;

/// 一次抽取的结果（只含事实草稿与数量，不含报告）。
#[derive(Debug, Clone)]
pub(crate) struct ExtractFactOutcome {
    pub draft: ProcessExtendedFactDraft,
    /// 抽取到的总条目数（截断前）。
    pub total: usize,
    /// 实际产出条目数（截断后）。
    pub returned: usize,
    pub max_entries: Option<u32>,
    pub truncated: bool,
}

/// 执行一次事实抽取。只读采样、不写盘、不 exec；daemon 收尾负责回传与 ack。
pub(crate) fn extract(
    request: &FactExtractParams,
    config: Option<&AgentConfig>,
) -> Result<ExtractFactOutcome, String> {
    if request.fact_kind != FACT_KIND_PROCESS {
        return Err(format!(
            "unsupported fact_kind `{}` (supported: {})",
            request.fact_kind,
            FACT_KINDS.join(" | ")
        ));
    }
    let mut draft = crate::investigate_process::extract_draft(config)?;
    let total = draft.processes.len();
    let mut truncated = false;
    if let Some(max) = request.max_entries.map(|value| value as usize)
        && total > max
    {
        draft.processes.truncate(max);
        truncated = true;
    }
    let returned = draft.processes.len();
    Ok(ExtractFactOutcome {
        draft,
        total,
        returned,
        max_entries: request.max_entries,
        truncated,
    })
}

/// 本机事实抽取能力：网关据此在入队前判断能不能下发 `extract_fact`。
pub(crate) fn capabilities() -> wist_contracts::capability_report::FactExtractionCapabilities {
    wist_contracts::capability_report::FactExtractionCapabilities {
        fact_kinds: FACT_KINDS.iter().map(|kind| (*kind).to_string()).collect(),
        privileged: crate::investigate::running_as_root(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn params_require_a_known_fact_kind_and_reject_extras() {
        let request =
            FactExtractParams::from_json(r#"{"fact_kind":"process"}"#).expect("process params");
        assert_eq!(request.fact_kind, FACT_KIND_PROCESS);
        assert_eq!(request.max_entries, None);

        let request = FactExtractParams::from_json(r#"{"fact_kind":"process","max_entries":7}"#)
            .expect("max_entries");
        assert_eq!(request.max_entries, Some(7));

        let err = FactExtractParams::from_json("").expect_err("empty params");
        assert!(err.contains("fact_kind"), "{err}");
        let err = FactExtractParams::from_json(r#"{"fact_kind":"net"}"#).expect_err("unknown");
        assert!(err.contains("net"), "{err}");
        let err =
            FactExtractParams::from_json(r#"{"fact_kind":"process","nope":1}"#).expect_err("extra");
        assert!(err.contains("nope"), "{err}");
        let err = FactExtractParams::from_json(r#"{"fact_kind":"process","max_entries":0}"#)
            .expect_err("zero");
        assert!(err.contains("max_entries"), "{err}");
        let err = FactExtractParams::from_json(r#"{"fact_kind":"process","max_entries":"x"}"#)
            .expect_err("type");
        assert!(err.contains("max_entries"), "{err}");
    }

    #[test]
    fn capabilities_report_the_process_fact_kind() {
        let caps = capabilities();
        assert_eq!(caps.fact_kinds, vec![FACT_KIND_PROCESS.to_string()]);
    }
}

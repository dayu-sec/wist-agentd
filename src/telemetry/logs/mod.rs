//! File-log ingestion runtime pieces for standalone replacement.

pub mod files;
pub mod gate;
pub mod multiline;
pub mod parser;

#[cfg(test)]
mod platform_guard;

/// 一条日志输入的**来源身份**：属于哪个采集面、哪条目录单元。
///
/// 为什么要有它：正文规则还没写时，记录的 `category` 恒为泛化的 `agent.log`，
/// 于是「这条来自哪个面」在数据里**没有位置** —— 两个面（如 launchd 与 wifi）一起跑就分不出来。
/// 它从工作授权（`AppliedWorkGrant::log_inputs`）一路带到数据帧里。
///
/// **采集输入的 `family` / `unit` 必须非空（D8 配套）**：新输入写入前用 [`Self::validate`] 校验；
/// 空串只用于旧数据 / 非采集路径的兼容读取，不再作为合法的采集输入。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InputOrigin {
    pub family: String,
    pub unit: String,
    /// 网关在 `WorkSpec v3` 上算好的有效敏感度（旧 v1/v2 为 `None`）。
    pub sensitivity: Option<wist_contracts::work::UnitSensitivity>,
}

impl InputOrigin {
    pub fn new(family: impl Into<String>, unit: impl Into<String>) -> Self {
        Self {
            family: family.into(),
            unit: unit.into(),
            sensitivity: None,
        }
    }

    /// 校验采集输入的来源身份（`family` / `unit` 必须非空；D8 配套）。
    pub fn validate(&self) -> Result<(), String> {
        wist_contracts::telemetry_record::validate_origin_fields(
            "InputOrigin",
            &self.family,
            &self.unit,
        )
    }

    pub fn with_sensitivity(
        mut self,
        sensitivity: Option<wist_contracts::work::UnitSensitivity>,
    ) -> Self {
        self.sensitivity = sensitivity;
        self
    }
}

//! Sysmon 作为**安全基线**：（这台机器有没有装、装的是不是活着、通道开没开）。
//!
//! ## 为什么是"基线"而不是"一个可选的日志源"
//!
//! 决策（见 `docs/design/windows-flow-decision.md`）：Windows 的**网络流**不自己建
//! ETW 会话，而是复用 Sysmon 的事件（Event ID 3）。由此推出：
//!
//! - Sysmon 没装 → 网络流这条线整个是空的，而且**没有替代**；
//! - Sysmon 装了但服务停了 / 通道被关 → 事件根本没有产生（不是"没看到"，是"没发生"）。
//!
//! 所以这三件事必须作为**可观测的合规事实**上报（`host.sysmon.*`），
//! 并在 `diagnose` 里给一条基线判定——"没装"是**基线未满足**，不是"这台机器很干净"。
//!
//! ## 判据（都不需要管理员）
//!
//! | 事实 | 取法 |
//! |---|---|
//! | 服务与状态 | `EnumServicesStatusExW`（`Sysmon64` / `Sysmon`） |
//! | 驱动在不在 | 注册表 `HKLM\SYSTEM\CurrentControlSet\Services\SysmonDrv` |
//! | 通道开没开 | `EvtQuery` 的通道启用查询（`Microsoft-Windows-Sysmon/Operational`） |
//!
//! 取不到时**写明原因**（`host.sysmon.unobserved`），不写 `false` 冒充"没装"。

use std::collections::BTreeMap;

use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_READ, RegCloseKey, RegOpenKeyExW,
};

const CHANNEL: &str = "Microsoft-Windows-Sysmon/Operational";
const DRIVER_KEY: &str = r"SYSTEM\CurrentControlSet\Services\SysmonDrv";

/// 一次检测的结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SysmonFacts {
    /// 找到服务（`Sysmon64` 优先于 `Sysmon`）
    pub installed: bool,
    pub service: Option<String>,
    /// `running` / `stopped` / …（SCM 稳定 token）
    pub state: Option<&'static str>,
    /// `SysmonDrv` 驱动是否登记
    pub driver_present: bool,
    /// `enabled` / `disabled` / `missing` / `permission` / `unknown`
    pub channel: &'static str,
    pub executable_path: Option<String>,
}

impl SysmonFacts {
    /// 安全基线是否满足：装了、在跑、驱动在、通道开着，四件都成立。
    pub(crate) fn baseline_met(&self) -> bool {
        self.installed
            && self.state == Some("running")
            && self.driver_present
            && self.channel == "enabled"
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// 注册表键存在与否（驱动是否登记）。
fn registry_key_exists(subkey: &str) -> Result<bool, String> {
    let subkey_w = wide(subkey);
    let mut handle: HKEY = std::ptr::null_mut();
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            subkey_w.as_ptr(),
            0,
            KEY_READ,
            &mut handle,
        )
    };
    if status == ERROR_SUCCESS {
        unsafe { RegCloseKey(handle) };
        return Ok(true);
    }
    // ERROR_FILE_NOT_FOUND(2) / ERROR_PATH_NOT_FOUND(3)
    if status == 2 || status == 3 {
        return Ok(false);
    }
    Err(format!("registry status {status}"))
}

/// 通道状态（走 `eventlog_windows` 的同一套查询）。
fn channel_state() -> &'static str {
    match crate::telemetry::eventlog_windows::channel_enabled(CHANNEL) {
        Ok(true) => "enabled",
        Ok(false) => "disabled",
        Err(failure) => failure.tag(),
    }
}

/// 检测一次。失败（枚举不到服务）返回错误，由调用方写 `unobserved`。
pub(crate) fn detect() -> Result<SysmonFacts, String> {
    let services = crate::discovery::service_windows::list_services()
        .map_err(|err| format!("enumerate services: {err}"))?;

    // `Sysmon64` 优先（官方 64 位安装的服务名），其次 `Sysmon`
    let mut matched = services
        .iter()
        .find(|service| service.name.eq_ignore_ascii_case("Sysmon64"))
        .or_else(|| {
            services
                .iter()
                .find(|service| service.name.eq_ignore_ascii_case("Sysmon"))
        });

    // 找不到也检查一下有没有以别的名字安装（例如自定义服务名）：驱动存在但服务名不认识
    let driver_present = registry_key_exists(DRIVER_KEY).unwrap_or(false);

    let (service, state, executable_path) = match matched.take() {
        Some(service) => (
            Some(service.name.clone()),
            Some(service.state),
            service.executable_path.clone(),
        ),
        None => (None, None, None),
    };

    Ok(SysmonFacts {
        installed: service.is_some(),
        service,
        state,
        driver_present,
        channel: channel_state(),
        executable_path,
    })
}

/// 产出主机属性（按 `av_windows` 同一约定：键 `host.sysmon.*`）。
///
/// 检测失败时写 `host.sysmon.unobserved`（带原因），**不写** `installed=false`。
pub(crate) fn collect_attributes() -> BTreeMap<String, String> {
    let mut attributes = BTreeMap::new();
    match detect() {
        Ok(facts) => {
            attributes.insert(
                "host.sysmon.installed".to_string(),
                facts.installed.to_string(),
            );
            if let Some(service) = &facts.service {
                attributes.insert("host.sysmon.service".to_string(), service.clone());
            }
            if let Some(state) = facts.state {
                attributes.insert("host.sysmon.state".to_string(), state.to_string());
            }
            attributes.insert(
                "host.sysmon.driver".to_string(),
                if facts.driver_present {
                    "present"
                } else {
                    "absent"
                }
                .to_string(),
            );
            attributes.insert("host.sysmon.channel".to_string(), facts.channel.to_string());
            if let Some(path) = &facts.executable_path {
                attributes.insert("host.sysmon.executable".to_string(), path.clone());
            }
            attributes.insert(
                "host.sysmon.baseline".to_string(),
                if facts.baseline_met() { "met" } else { "unmet" }.to_string(),
            );
        }
        Err(err) => {
            attributes.insert("host.sysmon.unobserved".to_string(), err);
        }
    }
    attributes
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts(
        installed: bool,
        state: Option<&'static str>,
        driver: bool,
        channel: &'static str,
    ) -> SysmonFacts {
        SysmonFacts {
            installed,
            service: if installed {
                Some("Sysmon64".to_string())
            } else {
                None
            },
            state,
            driver_present: driver,
            channel,
            executable_path: None,
        }
    }

    /// 基线四件套缺一不可。
    #[test]
    fn baseline_requires_all_four() {
        assert!(facts(true, Some("running"), true, "enabled").baseline_met());
        assert!(!facts(false, None, false, "missing").baseline_met());
        assert!(!facts(true, Some("stopped"), true, "enabled").baseline_met());
        assert!(!facts(true, Some("running"), false, "enabled").baseline_met());
        assert!(!facts(true, Some("running"), true, "disabled").baseline_met());
    }

    /// 真机：至少能给出"装了没有"的结论；装了的话状态与通道也要在场。
    #[test]
    fn live_detection_lands_on_host_keys() {
        let attributes = collect_attributes();
        assert!(
            attributes.contains_key("host.sysmon.installed"),
            "缺 installed：{:?}",
            attributes.keys().collect::<Vec<_>>()
        );
        assert!(attributes.contains_key("host.sysmon.channel"));
        assert!(attributes.contains_key("host.sysmon.baseline"));
        let installed = attributes["host.sysmon.installed"] == "true";
        if installed {
            assert!(
                attributes.contains_key("host.sysmon.state"),
                "{attributes:?}"
            );
        }
    }
}

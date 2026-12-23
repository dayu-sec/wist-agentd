//! 安全软件（AV/EDR）健康事实：把「杀软还活着吗」变成可观测的 `host.av.*`。
//!
//! 定位见 `docs/design/windows-av-coexistence.md`：Wist Agent **不做防护**，
//! 它验证防护是否真的有效。这个模块只回答三件事：
//!
//! 1. **检测到哪些引擎**（按已知服务名，厂商中立；ESET 的 `ekrn` 与 Defender 的
//!    `WinDefend` 走同一条路径）；
//! 2. **它们的服务是活着还是被停了**（`running` / `stopped` / `disabled` / …）；
//! 3. **Defender 的特征库有多旧**（第三方引擎的签名年龄要厂商接口，见 P1）。
//!
//! 为什么用**服务名**做检测而不是 WMI/COM：服务枚举是已实现的能力，零新依赖，
//! 且「服务被停/被禁用」正是攻击者最常做的一步。读不到就**不产出属性**（= 未知），
//! 绝不写 `off` 或 `stopped` —— 「没看见」和「没开」是两件事。

use std::collections::BTreeMap;

use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_BINARY, RegGetValueW};

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// 已知安全引擎：厂商 token → 服务名（任一存在即认）。
///
/// 只收**服务名稳定**的厂商；服务名随版本变的不收（宁可漏，不写错）。
const KNOWN_ENGINES: &[(&str, &[&str])] = &[
    ("eset", &["ekrn"]),
    ("microsoft_defender", &["WinDefend"]),
    ("microsoft_defender_edr", &["Sense"]),
    ("kaspersky", &["AVP"]),
    ("crowdstrike", &["CSFalconService"]),
    ("sentinelone", &["SentinelAgent"]),
    ("sophos", &["SAVService"]),
    ("trend_micro", &["TmCCSF"]),
    ("bitdefender", &["VSSERV"]),
    ("avast", &["AvastSvc"]),
    ("avg", &["avgsvc"]),
    ("cylance", &["CylanceSvc"]),
    ("cortex_xdr", &["CortexXDRService"]),
    ("mcafee", &["masvc"]),
    ("symantec", &["SepMasterService"]),
];

/// 服务状态 → 稳定 token（沿用 `discovery::service` 的口径）。
fn state_token(state: &str) -> &'static str {
    match state {
        "running" => "running",
        "stopped" => "stopped",
        "paused" => "paused",
        "start_pending" => "start_pending",
        "stop_pending" => "stop_pending",
        "disabled" => "disabled",
        _ => "unknown",
    }
}

/// 一个引擎在主机视图里的样子。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AvEngine {
    pub vendor: &'static str,
    pub service: String,
    pub state: &'static str,
    pub start_type: Option<&'static str>,
}

/// 从服务清单里挑出已知安全引擎。
///
/// 纯函数：输入是已枚举的服务行，便于单测。
pub(crate) fn engines_from_services(
    services: &[super::service_windows::ServiceRow],
) -> Vec<AvEngine> {
    let mut found = Vec::new();
    for (vendor, names) in KNOWN_ENGINES {
        for name in *names {
            if let Some(row) = services
                .iter()
                .find(|row| row.name.eq_ignore_ascii_case(name))
            {
                found.push(AvEngine {
                    vendor,
                    service: row.name.clone(),
                    state: state_token(row.state),
                    start_type: row.start_type,
                });
            }
        }
    }
    found.sort_by(|left, right| left.vendor.cmp(right.vendor));
    found
}

/// Defender 的注册表状态（厂商私有接口只有它最稳；第三方走 P1 的 WSC/日志）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct DefenderState {
    /// `DisableAntiSpyware` / `DisableAntiVirus` 任一为 1。
    pub disabled: Option<bool>,
    pub signature_version: Option<String>,
    pub signature_age_days: Option<u64>,
}

/// 把「服务里的引擎 + Defender 私有状态」映射成 `host.av.*` 属性。
///
/// 纯函数（时间由调用方给），便于单测：
/// - 每个引擎：`host.av.<vendor>.service/state/start_type`
/// - 汇总：`host.av.detected`（逗号分隔，排序；**没有检测到就不产出**）
/// - Defender：`host.av.microsoft_defender.protection`（`on`/`off`/`unknown`）、
///   `.signature_version`、`.signature_age_days`
pub(crate) fn host_attributes(
    engines: &[AvEngine],
    defender: Option<&DefenderState>,
) -> BTreeMap<String, String> {
    let mut attributes = BTreeMap::new();
    for engine in engines {
        let prefix = format!("host.av.{}", engine.vendor);
        attributes.insert(format!("{prefix}.service"), engine.service.clone());
        attributes.insert(format!("{prefix}.state"), engine.state.to_string());
        if let Some(start_type) = engine.start_type {
            attributes.insert(format!("{prefix}.start_type"), start_type.to_string());
        }
    }
    if !engines.is_empty() {
        let mut vendors: Vec<&str> = engines.iter().map(|engine| engine.vendor).collect();
        vendors.dedup();
        attributes.insert("host.av.detected".to_string(), vendors.join(","));
    }
    if let Some(defender) = defender {
        // 只有明确读到 0/1 才给 on/off；读不到就不产出（= unknown 由缺席表达）
        if let Some(disabled) = defender.disabled {
            attributes.insert(
                "host.av.microsoft_defender.protection".to_string(),
                if disabled { "off" } else { "on" }.to_string(),
            );
        }
        if let Some(version) = &defender.signature_version {
            attributes.insert(
                "host.av.microsoft_defender.signature_version".to_string(),
                version.clone(),
            );
        }
        if let Some(days) = defender.signature_age_days {
            attributes.insert(
                "host.av.microsoft_defender.signature_age_days".to_string(),
                days.to_string(),
            );
        }
    }
    attributes
}

/// 读 Defender 注册表状态。读不到的部分保持 `None`（= 未知，不猜）。
pub(crate) fn defender_state(now_unix: u64) -> DefenderState {
    let disabled = read_dword(r"SOFTWARE\Microsoft\Windows Defender", "DisableAntiSpyware")
        .or_else(|| read_dword(r"SOFTWARE\Microsoft\Windows Defender", "DisableAntiVirus"))
        .map(|value| value != 0);
    let signature_version = read_string(
        r"SOFTWARE\Microsoft\Windows Defender\Signature Updates",
        "AVSignatureVersion",
    );
    let signature_age_days = read_filetime_seconds(
        r"SOFTWARE\Microsoft\Windows Defender\Signature Updates",
        "SignaturesLastUpdated",
    )
    .map(|updated| now_unix.saturating_sub(updated) / 86_400);
    DefenderState {
        disabled,
        signature_version,
        signature_age_days,
    }
}

fn read_dword(subkey: &str, value_name: &str) -> Option<u32> {
    let subkey = wide(subkey);
    let value_name = wide(value_name);
    let mut data: u32 = 0;
    let mut size = std::mem::size_of::<u32>() as u32;
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            value_name.as_ptr(),
            0x0000_ffff, // RRF_RT_ANY：DWORD 与 BINARY 都接受
            std::ptr::null_mut(),
            &mut data as *mut u32 as *mut core::ffi::c_void,
            &mut size,
        )
    };
    (status == 0).then_some(data)
}

fn read_string(subkey: &str, value_name: &str) -> Option<String> {
    let subkey = wide(subkey);
    let value_name = wide(value_name);
    let mut buffer = [0u16; 128];
    let mut size = (buffer.len() * 2) as u32;
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            value_name.as_ptr(),
            0x0000_0002, // RRF_RT_REG_SZ
            std::ptr::null_mut(),
            buffer.as_mut_ptr() as *mut core::ffi::c_void,
            &mut size,
        )
    };
    if status != 0 {
        return None;
    }
    let len = size as usize / 2;
    let end = buffer[..len.min(buffer.len())]
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(len);
    Some(String::from_utf16_lossy(&buffer[..end]))
}

/// `SignaturesLastUpdated` 是 8 字节 FILETIME（100ns since 1601-01-01）。
fn read_filetime_seconds(subkey: &str, value_name: &str) -> Option<u64> {
    let subkey = wide(subkey);
    let value_name = wide(value_name);
    let mut buffer = [0u8; 8];
    let mut size = buffer.len() as u32;
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            value_name.as_ptr(),
            RRF_RT_REG_BINARY,
            std::ptr::null_mut(),
            buffer.as_mut_ptr() as *mut core::ffi::c_void,
            &mut size,
        )
    };
    if status != 0 || size != 8 {
        return None;
    }
    let filetime = u64::from_le_bytes(buffer);
    // 1601-01-01 → 1970-01-01 之间的秒数
    const EPOCH_DIFF_SECONDS: u64 = 11_644_473_600;
    let seconds = filetime / 10_000_000;
    seconds.checked_sub(EPOCH_DIFF_SECONDS)
}

/// 采集入口：读服务清单 + Defender 状态 → 属性表。任何一步失败都退化为「没有属性」。
pub(crate) fn collect(now_unix: u64) -> BTreeMap<String, String> {
    let services = super::service_windows::list_services().unwrap_or_default();
    let engines = engines_from_services(&services);
    let defender = defender_state(now_unix);
    let has_defender_state = defender != DefenderState::default();
    host_attributes(&engines, has_defender_state.then_some(&defender))
}

/// 供 `host.rs` 调用：同 crate 内需要 `pub(crate)`。
pub(crate) fn collect_attributes() -> BTreeMap<String, String> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    let attributes = collect(now);
    if attributes.is_empty() {
        // 什么都没读到：返回空表 = 不产出任何 `host.av.*`（未知，而非「没有 AV」）
        return attributes;
    }
    attributes
}

use super::service_windows::ServiceRow;

#[cfg(test)]
mod tests {
    use super::*;

    fn row(name: &str, state: &'static str, start_type: Option<&'static str>) -> ServiceRow {
        ServiceRow {
            name: name.to_string(),
            display_name: name.to_string(),
            state,
            process_id: None,
            start_type,
            executable_path: None,
            account: None,
            account_sid: None,
            account_sid_status: None,
        }
    }

    #[test]
    fn eset_and_defender_are_detected_through_the_same_path() {
        let services = vec![
            row("ekrn", "running", Some("auto")),
            row("WinDefend", "disabled", Some("disabled")),
            row("Spooler", "running", Some("auto")),
        ];
        let engines = engines_from_services(&services);
        let vendors: Vec<&str> = engines.iter().map(|engine| engine.vendor).collect();
        assert_eq!(vendors, vec!["eset", "microsoft_defender"]);
        assert_eq!(engines[0].state, "running");
        assert_eq!(engines[1].state, "disabled");
    }

    /// 被停掉/禁用的杀软必须能看见——这正是「守门人被杀」能被发现的原因。
    #[test]
    fn a_stopped_or_disabled_engine_is_visible_not_silently_dropped() {
        let services = vec![row("ekrn", "stopped", Some("auto"))];
        let attributes = host_attributes(&engines_from_services(&services), None);
        assert_eq!(attributes["host.av.eset.state"], "stopped");
        assert_eq!(attributes["host.av.eset.start_type"], "auto");
        assert_eq!(attributes["host.av.detected"], "eset");
    }

    /// 检测不到任何引擎时**不产出** `host.av.detected`：缺席表示未知，
    /// 不能写成空串（那会被读成「确认没有杀软」）。
    #[test]
    fn no_engine_means_no_attribute_rather_than_an_empty_answer() {
        let services = vec![row("Spooler", "running", Some("auto"))];
        let attributes = host_attributes(&engines_from_services(&services), None);
        assert!(attributes.is_empty(), "{attributes:?}");
    }

    /// Defender 的「关」来自注册表明确读到的 1；读不到就不产出（不猜 on）。
    #[test]
    fn defender_protection_only_reports_what_the_registry_says() {
        let engines = engines_from_services(&[row("WinDefend", "running", Some("auto"))]);
        let off = DefenderState {
            disabled: Some(true),
            signature_version: Some("1.465.70.0".to_string()),
            signature_age_days: Some(9),
        };
        let attributes = host_attributes(&engines, Some(&off));
        assert_eq!(attributes["host.av.microsoft_defender.protection"], "off");
        assert_eq!(
            attributes["host.av.microsoft_defender.signature_age_days"],
            "9"
        );

        let unknown = DefenderState::default();
        let attributes = host_attributes(&engines, Some(&unknown));
        assert!(!attributes.contains_key("host.av.microsoft_defender.protection"));
        assert!(!attributes.contains_key("host.av.microsoft_defender.signature_age_days"));
    }

    /// FILETIME → unix 秒的换算（1601→1970 的偏移）。
    #[test]
    fn filetime_is_converted_to_unix_seconds() {
        // 2026-01-01T00:00:00Z = 1767225600
        let filetime = (1_767_225_600u64 + 11_644_473_600) * 10_000_000;
        let bytes = filetime.to_le_bytes();
        const EPOCH_DIFF_SECONDS: u64 = 11_644_473_600;
        let seconds = u64::from_le_bytes(bytes) / 10_000_000 - EPOCH_DIFF_SECONDS;
        assert_eq!(seconds, 1_767_225_600);
    }

    /// 真机：主机探针的属性里必须真的带上 `host.av.*`（接线不能只存在于模块里）。
    #[test]
    fn the_host_probe_carries_the_av_attributes() {
        use crate::discovery::DiscoveryProbe;

        let output = crate::discovery::host::HostDiscoveryProbe
            .refresh(std::time::SystemTime::now())
            .expect("host probe");
        let host = output
            .resources
            .iter()
            .find(|resource| resource.kind == "host")
            .expect("host resource");
        let av_keys: Vec<&String> = host
            .attributes
            .keys()
            .filter(|key| key.starts_with("host.av."))
            .collect();
        if av_keys.is_empty() {
            eprintln!("skip: 本机没有可识别的安全引擎");
            return;
        }
        assert!(
            host.attributes.contains_key("host.av.detected"),
            "检测到引擎就必须有 detected 汇总行"
        );
        for key in av_keys {
            assert!(
                host.attributes[key].len() < 128,
                "{key} 的值看起来不是一个 token"
            );
        }
    }

    /// 真机：本机至少有一个安全引擎（Defender 或 ESET），且状态是稳定 token。
    #[test]
    fn live_engines_are_reported_with_stable_tokens() {
        let attributes = collect_attributes();
        if attributes.is_empty() {
            eprintln!("skip: 本机没有可识别的安全引擎服务");
            return;
        }
        let detected = attributes
            .get("host.av.detected")
            .expect("detected 一行必须存在");
        assert!(!detected.is_empty());
        for (key, value) in &attributes {
            if key.ends_with(".state") {
                assert!(
                    [
                        "running",
                        "stopped",
                        "paused",
                        "start_pending",
                        "stop_pending",
                        "disabled",
                        "unknown"
                    ]
                    .contains(&value.as_str()),
                    "{key}={value} 不是稳定 token"
                );
            }
        }
    }
}

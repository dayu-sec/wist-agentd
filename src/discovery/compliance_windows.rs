//! Windows 安全合规事实：Secure Boot、TPM、Defender、Windows Update 与防火墙。
//!
//! 这些事实补在主机发现快照的属性 map 上（`host.*` 键），不改已有契约。
//! 读不到时必须带原因（`permission` / `unsupported` / `unavailable`），不把
//! “看不见”写成“没开”；Defender 排除项只报路径/进程，不读文件内容，也不读
//! BitLocker 恢复密钥。

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde_json::Value;
use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RegGetValueW};
use windows_sys::Win32::System::SystemInformation::{
    FIRMWARE_TYPE, FirmwareTypeBios, FirmwareTypeUefi, GetFirmwareType,
};

use super::posture_windows::PostureError;
use super::win_cmd::{TTL_FAILED, TTL_OK, run_with_timeout};

const POWERSHELL_TIMEOUT: Duration = Duration::from_secs(8);
const SECURE_BOOT_KEY: &str = r"SYSTEM\CurrentControlSet\Control\SecureBoot\State";
const FIREWALL_ROOT: &str =
    r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy";
const MAX_EXCLUSIONS: usize = 64;

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// 读 HKLM 下的 DWORD；区分“值不存在”和“读失败（含权限）”。
fn read_registry_dword(subkey: &str, value_name: &str) -> Result<Option<u32>, u32> {
    let subkey = wide(subkey);
    let value_name = wide(value_name);
    let mut value: u32 = 0;
    let mut size = std::mem::size_of::<u32>() as u32;
    // SAFETY: 两个路径都是 NUL 结尾的宽字符串，输出缓冲区在栈上且长度正确。
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            value_name.as_ptr(),
            RRF_RT_REG_DWORD,
            std::ptr::null_mut(),
            &mut value as *mut u32 as *mut core::ffi::c_void,
            &mut size,
        )
    };
    match status {
        ERROR_SUCCESS => Ok(Some(value)),
        ERROR_FILE_NOT_FOUND => Ok(None),
        other => Err(other),
    }
}

fn registry_error_token(status: u32) -> &'static str {
    if status == ERROR_ACCESS_DENIED {
        "permission"
    } else {
        "unavailable"
    }
}

fn firmware_type() -> Option<&'static str> {
    let mut firmware: FIRMWARE_TYPE = 0;
    // SAFETY: 输出变量在栈上，API 成功时写回固件类型。
    let ok = unsafe { GetFirmwareType(&mut firmware) };
    if ok == 0 {
        return None;
    }
    Some(match firmware {
        FirmwareTypeUefi => "uefi",
        FirmwareTypeBios => "bios",
        _ => "unknown",
    })
}

fn bool_token(value: bool) -> &'static str {
    if value { "true" } else { "false" }
}

fn on_off(value: bool) -> &'static str {
    if value { "on" } else { "off" }
}

fn token_to_error(token: String) -> PostureError {
    match token.as_str() {
        "permission" => PostureError::Permission,
        "unsupported" => PostureError::Unsupported,
        "unavailable" => PostureError::Unavailable(token),
        _ => PostureError::Unavailable(token),
    }
}

fn run_powershell_json(script: &str) -> Result<Value, PostureError> {
    let output = run_with_timeout(
        "powershell",
        &["-NoProfile", "-NonInteractive", "-Command", script],
        POWERSHELL_TIMEOUT,
    )
    .map_err(|err| PostureError::Unavailable(format!("run powershell: {err}")))?;
    let Some(stdout) = output else {
        return Err(PostureError::Unavailable(
            "powershell timed out".to_string(),
        ));
    };
    let trimmed = stdout.trim().trim_start_matches('\u{feff}');
    serde_json::from_str(trimmed)
        .map_err(|_| PostureError::Unavailable("powershell output is not JSON".to_string()))
}

/// 成功 1h、失败（属性里有 `*unobserved`）5min。不要把权限失败缓存成 1h。
fn cached_facts(
    cache: &Mutex<Option<(Instant, BTreeMap<String, String>)>>,
    collect: impl FnOnce() -> BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    if let Ok(guard) = cache.lock()
        && let Some((at, value)) = guard.as_ref()
    {
        let failed = value.keys().any(|key| key.ends_with("unobserved"));
        let ttl = if failed { TTL_FAILED } else { TTL_OK };
        if at.elapsed() < ttl {
            return value.clone();
        }
    }
    let fresh = collect();
    if let Ok(mut guard) = cache.lock() {
        *guard = Some((Instant::now(), fresh.clone()));
    }
    fresh
}

fn unobserved_map(key: &str, error: PostureError) -> BTreeMap<String, String> {
    BTreeMap::from([(key.to_string(), error.token().to_string())])
}

// ---- Secure Boot（注册表 + 固件类型） ----

static SECURE_BOOT_CACHE: Mutex<Option<(Instant, BTreeMap<String, String>)>> = Mutex::new(None);

fn secure_boot_attributes_with(
    read: impl Fn(&str, &str) -> Result<Option<u32>, u32>,
    firmware: Option<&'static str>,
) -> BTreeMap<String, String> {
    let mut attributes = BTreeMap::from([(
        "host.secure_boot.firmware".to_string(),
        firmware.unwrap_or("unknown").to_string(),
    )]);
    match read(SECURE_BOOT_KEY, "UEFISecureBootEnabled") {
        Ok(Some(value)) => {
            attributes.insert(
                "host.secure_boot.enabled".to_string(),
                bool_token(value != 0).to_string(),
            );
        }
        Ok(None) => {
            let reason = if firmware == Some("bios") {
                "unsupported"
            } else {
                "unavailable"
            };
            attributes.insert(
                "host.secure_boot.unobserved".to_string(),
                reason.to_string(),
            );
        }
        Err(status) => {
            attributes.insert(
                "host.secure_boot.unobserved".to_string(),
                registry_error_token(status).to_string(),
            );
        }
    }
    attributes
}

fn secure_boot_attributes() -> BTreeMap<String, String> {
    secure_boot_attributes_with(read_registry_dword, firmware_type())
}

// ---- TPM（WMI Win32_Tpm；需要管理员） ----

static TPM_CACHE: Mutex<Option<(Instant, BTreeMap<String, String>)>> = Mutex::new(None);

const TPM_SCRIPT: &str = r#"$ErrorActionPreference='Stop'
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
  $s = if (Get-Service TPM -ErrorAction SilentlyContinue) { 'permission' } else { 'unsupported' }
  @{status=$s} | ConvertTo-Json -Compress
  exit 0
}
try {
  $t = Get-Tpm -ErrorAction Stop
  if ($null -eq $t -or -not $t.TpmPresent) { '{"status":"absent"}' }
  else {
    $spec = ''
    try {
      $c = Get-CimInstance -Namespace 'root/cimv2/security/microsofttpm' -ClassName 'Win32_Tpm' -ErrorAction Stop
      if ($c) { $spec = $c.SpecVersion }
    } catch {}
    @{status='ok'; spec=$spec; enabled=[bool]$t.TpmEnabled; activated=[bool]$t.TpmActivated; owned=[bool]$t.TpmOwned} | ConvertTo-Json -Compress
  }
} catch {
  $m=$_.Exception.Message
  $s = if ($m -match '(?i)access.*denied|拒绝访问|权限') { 'permission' }
       elseif ($m -match '(?i)invalid namespace|not found|不存在') { 'unsupported' }
       elseif (Get-Service TPM -ErrorAction SilentlyContinue) { 'unavailable' }
       else { 'unsupported' }
  @{status=$s} | ConvertTo-Json -Compress
}"#;

fn tpm_version_token(spec: &str) -> &'static str {
    let lowered = spec.to_ascii_lowercase();
    if lowered.starts_with("2.") || lowered.contains("2.0") {
        "2.0"
    } else if lowered.starts_with("1.2") {
        "1.2"
    } else {
        "unknown"
    }
}

fn tpm_attributes_from_json(value: &Value) -> Result<BTreeMap<String, String>, PostureError> {
    let status = value
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("unavailable");
    match status {
        "ok" => {
            let mut attributes =
                BTreeMap::from([("host.tpm.present".to_string(), "true".to_string())]);
            if let Some(spec) = value.get("spec").and_then(Value::as_str) {
                attributes.insert(
                    "host.tpm.version".to_string(),
                    tpm_version_token(spec).to_string(),
                );
            }
            for (json_key, attr_key) in [
                ("enabled", "host.tpm.enabled"),
                ("activated", "host.tpm.activated"),
                ("owned", "host.tpm.owned"),
            ] {
                if let Some(enabled) = value.get(json_key).and_then(Value::as_bool) {
                    attributes.insert(attr_key.to_string(), bool_token(enabled).to_string());
                }
            }
            Ok(attributes)
        }
        "absent" => Ok(BTreeMap::from([(
            "host.tpm.present".to_string(),
            "false".to_string(),
        )])),
        "permission" => Err(PostureError::Permission),
        "unsupported" => Err(PostureError::Unsupported),
        _ => Err(PostureError::Unavailable(format!("tpm status: {status}"))),
    }
}

fn tpm_attributes_uncached() -> Result<BTreeMap<String, String>, PostureError> {
    let value = run_powershell_json(TPM_SCRIPT)?;
    tpm_attributes_from_json(&value)
}

// ---- Defender（WMI/Defender 模块；状态通常非管理员可读，排除项通常需要管理员） ----

static DEFENDER_CACHE: Mutex<Option<(Instant, BTreeMap<String, String>)>> = Mutex::new(None);

const DEFENDER_SCRIPT: &str = r#"$ErrorActionPreference='Stop'
$out=@{}
if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) {
  try {
    $s=Get-MpComputerStatus -ErrorAction Stop
    $out['status']='ok'
    $out['realtime']=$s.RealTimeProtectionEnabled
    $out['tamper']=$s.IsTamperProtected
    $out['quick_age']=$s.QuickScanAge
    $out['full_age']=$s.FullScanAge
  } catch {
    $m=$_.Exception.Message
    $out['status'] = if ($m -match '(?i)access.*denied|拒绝访问|权限') { 'permission' } else { 'unavailable' }
  }
} else { $out['status']='unsupported' }
if (Get-Command Get-MpPreference -ErrorAction SilentlyContinue) {
  try {
    $p=Get-MpPreference -ErrorAction Stop
    $paths=@($p.ExclusionPath | Where-Object { $_ })
    $procs=@($p.ExclusionProcess | Where-Object { $_ })
    $out['prefs']='ok'; $out['paths']=$paths; $out['procs']=$procs
  } catch {
    $m=$_.Exception.Message
    $out['prefs'] = if ($m -match '(?i)access.*denied|拒绝访问|权限') { 'permission' } else { 'unavailable' }
  }
} else { $out['prefs']='unsupported' }
$out | ConvertTo-Json -Depth 5 -Compress"#;

fn string_list(value: Option<&Value>) -> Vec<String> {
    match value {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(Value::as_str)
            .filter(|value| !value.is_empty())
            .map(str::to_string)
            .collect(),
        Some(Value::String(value)) if !value.is_empty() => vec![value.clone()],
        _ => Vec::new(),
    }
}

fn truncated_list(mut values: Vec<String>) -> (Vec<String>, bool) {
    let truncated = values.len() > MAX_EXCLUSIONS;
    values.truncate(MAX_EXCLUSIONS);
    (values, truncated)
}

/// 非管理员时 Defender 模块把权限提示当作排除项字符串返回；这不是真实排除项。
fn is_exclusion_marker(value: &str) -> bool {
    let lowered = value.to_ascii_lowercase();
    lowered.contains("administrator")
        || lowered.contains("n/a:")
        || value.contains("管理员")
        || value.contains("权限")
}

fn defender_attributes_from_json(value: &Value) -> BTreeMap<String, String> {
    let mut attributes = BTreeMap::new();
    let status = value
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("unavailable");
    match status {
        "ok" => {
            if let Some(realtime) = value.get("realtime").and_then(Value::as_bool) {
                attributes.insert(
                    "host.av.microsoft_defender.realtime_protection".to_string(),
                    on_off(realtime).to_string(),
                );
            }
            if let Some(tamper) = value.get("tamper").and_then(Value::as_bool) {
                attributes.insert(
                    "host.av.microsoft_defender.tamper_protection".to_string(),
                    on_off(tamper).to_string(),
                );
            }
            for (json_key, attr_key) in [
                (
                    "quick_age",
                    "host.av.microsoft_defender.quick_scan_age_days",
                ),
                ("full_age", "host.av.microsoft_defender.full_scan_age_days"),
            ] {
                if let Some(age) = value.get(json_key).and_then(Value::as_u64)
                    && age != u32::MAX as u64
                {
                    attributes.insert(attr_key.to_string(), age.to_string());
                }
            }
        }
        other => {
            attributes.insert(
                "host.av.microsoft_defender.unobserved".to_string(),
                other.to_string(),
            );
        }
    }

    let prefs = value
        .get("prefs")
        .and_then(Value::as_str)
        .unwrap_or("unavailable");
    match prefs {
        "ok" => {
            let raw_paths = string_list(value.get("paths"));
            let raw_procs = string_list(value.get("procs"));
            if raw_paths
                .iter()
                .chain(raw_procs.iter())
                .any(|value| is_exclusion_marker(value))
            {
                attributes.insert(
                    "host.av.microsoft_defender.exclusions_unobserved".to_string(),
                    "permission".to_string(),
                );
            } else {
                let (paths, paths_truncated) = truncated_list(raw_paths);
                let (procs, procs_truncated) = truncated_list(raw_procs);
                attributes.insert(
                    "host.av.microsoft_defender.exclusion_paths".to_string(),
                    serde_json::to_string(&paths).unwrap_or_else(|_| "[]".to_string()),
                );
                attributes.insert(
                    "host.av.microsoft_defender.exclusion_processes".to_string(),
                    serde_json::to_string(&procs).unwrap_or_else(|_| "[]".to_string()),
                );
                if paths_truncated || procs_truncated {
                    attributes.insert(
                        "host.av.microsoft_defender.exclusions_truncated".to_string(),
                        "true".to_string(),
                    );
                }
            }
        }
        other => {
            attributes.insert(
                "host.av.microsoft_defender.exclusions_unobserved".to_string(),
                other.to_string(),
            );
        }
    }
    attributes
}

fn defender_attributes_uncached() -> Result<BTreeMap<String, String>, PostureError> {
    let value = run_powershell_json(DEFENDER_SCRIPT)?;
    Ok(defender_attributes_from_json(&value))
}

// ---- Windows Update / 待重启 ----

static UPDATE_CACHE: Mutex<Option<(Instant, BTreeMap<String, String>)>> = Mutex::new(None);

const UPDATE_SCRIPT: &str = r#"$ErrorActionPreference='Stop'
try {
  $pending = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
             (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') -or
             (Test-Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\PendingFileRenameOperations')
  $q = Get-HotFix -ErrorAction Stop | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1
  $installed = if ($q) { $q.InstalledOn.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } else { $null }
  $hotfix = if ($q) { $q.HotFixID } else { $null }
  [pscustomobject]@{status='ok'; pending=[bool]$pending; hotfix=$hotfix; installed=$installed} | ConvertTo-Json -Compress
} catch {
  $m=$_.Exception.Message
  $s = if ($m -match '(?i)access.*denied|拒绝访问|权限') { 'permission' } else { 'unavailable' }
  [pscustomobject]@{status=$s} | ConvertTo-Json -Compress
}"#;

fn update_attributes_from_json(value: &Value) -> Result<BTreeMap<String, String>, PostureError> {
    let status = value
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("unavailable");
    match status {
        "ok" => {
            let mut attributes = BTreeMap::new();
            if let Some(pending) = value.get("pending").and_then(Value::as_bool) {
                attributes.insert(
                    "host.update.pending_reboot".to_string(),
                    bool_token(pending).to_string(),
                );
            }
            if let Some(hotfix) = value
                .get("hotfix")
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty())
            {
                attributes.insert("host.update.last_hotfix".to_string(), hotfix.to_string());
            }
            if let Some(installed) = value
                .get("installed")
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty())
            {
                attributes.insert(
                    "host.update.last_installed".to_string(),
                    installed.to_string(),
                );
            }
            Ok(attributes)
        }
        "permission" => Err(PostureError::Permission),
        "unsupported" => Err(PostureError::Unsupported),
        _ => Err(PostureError::Unavailable(format!(
            "update status: {status}"
        ))),
    }
}

fn update_attributes_uncached() -> Result<BTreeMap<String, String>, PostureError> {
    let value = run_powershell_json(UPDATE_SCRIPT)?;
    update_attributes_from_json(&value)
}

// ---- 防火墙（三份 profile 的 EnableFirewall，注册表直读） ----

static FIREWALL_CACHE: Mutex<Option<(Instant, BTreeMap<String, String>)>> = Mutex::new(None);

const FIREWALL_PROFILES: [(&str, &str); 3] = [
    ("domain", "DomainProfile"),
    ("private", "StandardProfile"),
    ("public", "PublicProfile"),
];

fn firewall_attributes_with(
    read: impl Fn(&str, &str) -> Result<Option<u32>, u32>,
) -> BTreeMap<String, String> {
    let mut attributes = BTreeMap::new();
    for (label, subkey) in FIREWALL_PROFILES {
        let subkey = format!(r"{FIREWALL_ROOT}\{subkey}");
        match read(&subkey, "EnableFirewall") {
            Ok(Some(0)) => {
                attributes.insert(
                    format!("host.firewall.{label}.enabled"),
                    "disabled".to_string(),
                );
            }
            Ok(Some(_)) => {
                attributes.insert(
                    format!("host.firewall.{label}.enabled"),
                    "enabled".to_string(),
                );
            }
            Ok(None) => {
                attributes.insert(
                    format!("host.firewall.{label}.unobserved"),
                    "unavailable".to_string(),
                );
            }
            Err(status) => {
                attributes.insert(
                    format!("host.firewall.{label}.unobserved"),
                    registry_error_token(status).to_string(),
                );
            }
        }
    }
    attributes
}

fn firewall_attributes() -> BTreeMap<String, String> {
    firewall_attributes_with(read_registry_dword)
}

/// 合规事实总入口；供 `host` 发现探针追加到属性 map。
pub(crate) fn collect_attributes() -> BTreeMap<String, String> {
    let mut attributes = BTreeMap::new();
    attributes.extend(cached_facts(&SECURE_BOOT_CACHE, secure_boot_attributes));
    attributes.extend(cached_facts(&TPM_CACHE, || {
        tpm_attributes_uncached().unwrap_or_else(|err| unobserved_map("host.tpm.unobserved", err))
    }));
    attributes.extend(cached_facts(&DEFENDER_CACHE, || {
        defender_attributes_uncached()
            .unwrap_or_else(|err| unobserved_map("host.av.microsoft_defender.unobserved", err))
    }));
    attributes.extend(cached_facts(&UPDATE_CACHE, || {
        update_attributes_uncached()
            .unwrap_or_else(|err| unobserved_map("host.update.unobserved", err))
    }));
    attributes.extend(cached_facts(&FIREWALL_CACHE, firewall_attributes));
    attributes
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read_value(value: u32) -> impl Fn(&str, &str) -> Result<Option<u32>, u32> {
        move |_, _| Ok(Some(value))
    }

    #[test]
    fn secure_boot_reports_enabled_and_firmware() {
        let enabled = secure_boot_attributes_with(read_value(1), Some("uefi"));
        assert_eq!(enabled["host.secure_boot.enabled"], "true");
        assert_eq!(enabled["host.secure_boot.firmware"], "uefi");
        assert!(!enabled.contains_key("host.secure_boot.unobserved"));

        let disabled = secure_boot_attributes_with(read_value(0), Some("uefi"));
        assert_eq!(disabled["host.secure_boot.enabled"], "false");

        let bios = secure_boot_attributes_with(|_, _| Ok(None), Some("bios"));
        assert_eq!(bios["host.secure_boot.unobserved"], "unsupported");

        let missing = secure_boot_attributes_with(|_, _| Ok(None), Some("uefi"));
        assert_eq!(missing["host.secure_boot.unobserved"], "unavailable");

        let denied = secure_boot_attributes_with(|_, _| Err(ERROR_ACCESS_DENIED), Some("uefi"));
        assert_eq!(denied["host.secure_boot.unobserved"], "permission");

        let unknown = secure_boot_attributes_with(|_, _| Err(5), None);
        assert_eq!(unknown["host.secure_boot.firmware"], "unknown");
        assert_eq!(unknown["host.secure_boot.unobserved"], "permission");
    }

    #[test]
    fn firewall_reports_three_profiles_and_read_reasons() {
        let all_on = firewall_attributes_with(|_, _| Ok(Some(1)));
        for profile in ["domain", "private", "public"] {
            assert_eq!(
                all_on[&format!("host.firewall.{profile}.enabled")],
                "enabled"
            );
        }
        let all_off = firewall_attributes_with(|_, _| Ok(Some(0)));
        for profile in ["domain", "private", "public"] {
            assert_eq!(
                all_off[&format!("host.firewall.{profile}.enabled")],
                "disabled"
            );
        }
        let missing = firewall_attributes_with(|_, _| Ok(None));
        assert_eq!(missing["host.firewall.domain.unobserved"], "unavailable");
        let denied = firewall_attributes_with(|_, _| Err(ERROR_ACCESS_DENIED));
        assert_eq!(denied["host.firewall.public.unobserved"], "permission");
    }

    #[test]
    fn tpm_json_preserves_version_and_failure_tokens() {
        let present = serde_json::json!({
            "status": "ok",
            "spec": "2.0, 0, 1.59",
            "enabled": true,
            "activated": true,
            "owned": false
        });
        let attributes = tpm_attributes_from_json(&present).expect("tpm facts");
        assert_eq!(attributes["host.tpm.present"], "true");
        assert_eq!(attributes["host.tpm.version"], "2.0");
        assert_eq!(attributes["host.tpm.enabled"], "true");
        assert_eq!(attributes["host.tpm.owned"], "false");

        let absent = serde_json::json!({"status": "absent"});
        let attributes = tpm_attributes_from_json(&absent).expect("absent");
        assert_eq!(attributes["host.tpm.present"], "false");

        assert_eq!(
            tpm_attributes_from_json(&serde_json::json!({"status": "permission"})).unwrap_err(),
            PostureError::Permission
        );
        assert_eq!(
            tpm_attributes_from_json(&serde_json::json!({"status": "unsupported"})).unwrap_err(),
            PostureError::Unsupported
        );
    }

    #[test]
    fn defender_exclusions_only_carry_paths_and_processes() {
        let value = serde_json::json!({
            "status": "ok",
            "realtime": true,
            "tamper": true,
            "quick_age": 3,
            "full_age": 4294967295u64,
            "prefs": "ok",
            "paths": ["C:\\Temp", "D:\\Excluded"],
            "procs": ["agent.exe"]
        });
        let attributes = defender_attributes_from_json(&value);
        assert_eq!(
            attributes["host.av.microsoft_defender.realtime_protection"],
            "on"
        );
        assert_eq!(
            attributes["host.av.microsoft_defender.tamper_protection"],
            "on"
        );
        assert_eq!(
            attributes["host.av.microsoft_defender.quick_scan_age_days"],
            "3"
        );
        assert!(
            !attributes.contains_key("host.av.microsoft_defender.full_scan_age_days"),
            "0xFFFFFFFF 不是真实扫描年龄"
        );
        assert_eq!(
            attributes["host.av.microsoft_defender.exclusion_paths"],
            r#"["C:\\Temp","D:\\Excluded"]"#
        );
        assert_eq!(
            attributes["host.av.microsoft_defender.exclusion_processes"],
            r#"["agent.exe"]"#
        );

        let marker = serde_json::json!({
            "status": "ok",
            "prefs": "ok",
            "paths": ["N/A: Must be an administrator to view exclusions"],
            "procs": []
        });
        let attributes = defender_attributes_from_json(&marker);
        assert_eq!(
            attributes["host.av.microsoft_defender.exclusions_unobserved"],
            "permission"
        );
        assert!(!attributes.contains_key("host.av.microsoft_defender.exclusion_paths"));
        assert!(
            attributes
                .values()
                .all(|value| !value.contains("Must be an administrator")),
            "权限提示不能作为排除路径上报：{attributes:?}"
        );
    }

    #[test]
    fn defender_exclusions_are_capped_and_marked_truncated() {
        let paths: Vec<String> = (0..(MAX_EXCLUSIONS + 5))
            .map(|index| format!(r"C:\excluded\{index}"))
            .collect();
        let value = serde_json::json!({
            "status": "ok", "prefs": "ok", "paths": paths, "procs": []
        });
        let attributes = defender_attributes_from_json(&value);
        let rendered = attributes["host.av.microsoft_defender.exclusion_paths"].clone();
        let parsed: Vec<String> = serde_json::from_str(&rendered).expect("array");
        assert_eq!(parsed.len(), MAX_EXCLUSIONS);
        assert_eq!(
            attributes["host.av.microsoft_defender.exclusions_truncated"],
            "true"
        );
    }

    #[test]
    fn firewall_partial_failure_keeps_readable_profiles() {
        let attributes = firewall_attributes_with(|subkey, _| match subkey {
            key if key.ends_with(r"\DomainProfile") => Ok(Some(1)),
            key if key.ends_with(r"\StandardProfile") => Err(ERROR_ACCESS_DENIED),
            _ => Ok(Some(0)),
        });
        assert_eq!(attributes["host.firewall.domain.enabled"], "enabled");
        assert_eq!(attributes["host.firewall.private.unobserved"], "permission");
        assert_eq!(attributes["host.firewall.public.enabled"], "disabled");
    }

    #[test]
    fn cached_facts_use_short_ttl_when_any_unobserved_key_exists() {
        let cache = Mutex::new(None);
        let mut calls = 0;
        for _ in 0..2 {
            let value = cached_facts(&cache, || {
                calls += 1;
                BTreeMap::from([("host.tpm.unobserved".to_string(), "permission".to_string())])
            });
            assert_eq!(value["host.tpm.unobserved"], "permission");
        }
        assert_eq!(calls, 1, "失败结果在 5min 内复用");

        let expired = Mutex::new(Some((
            Instant::now() - TTL_FAILED - Duration::from_secs(1),
            BTreeMap::from([("host.tpm.unobserved".to_string(), "permission".to_string())]),
        )));
        let mut calls = 0;
        let value = cached_facts(&expired, || {
            calls += 1;
            BTreeMap::from([("host.tpm.present".to_string(), "true".to_string())])
        });
        assert_eq!(value["host.tpm.present"], "true");
        assert_eq!(calls, 1, "失败缓存过期后要重新取数");
    }

    #[test]
    fn update_json_maps_hotfix_and_pending_reboot() {
        let value = serde_json::json!({
            "status": "ok",
            "pending": true,
            "hotfix": "KB5143579",
            "installed": "2026-12-15T00:00:00Z"
        });
        let attributes = update_attributes_from_json(&value).expect("update facts");
        assert_eq!(attributes["host.update.pending_reboot"], "true");
        assert_eq!(attributes["host.update.last_hotfix"], "KB5143579");
        assert_eq!(
            attributes["host.update.last_installed"],
            "2026-12-15T00:00:00Z"
        );
        assert_eq!(
            update_attributes_from_json(&serde_json::json!({"status": "permission"})).unwrap_err(),
            PostureError::Permission
        );
    }

    #[test]
    fn host_probe_exposes_compliance_facts_or_reasons() {
        use crate::discovery::DiscoveryProbe;

        let output = crate::discovery::host::HostDiscoveryProbe
            .refresh(std::time::SystemTime::now())
            .expect("host probe");
        let attributes = &output
            .resources
            .iter()
            .find(|resource| resource.kind == "host")
            .expect("host resource")
            .attributes;

        assert!(
            attributes.contains_key("host.secure_boot.enabled")
                || attributes.contains_key("host.secure_boot.unobserved"),
            "Secure Boot 必须给出状态或原因"
        );
        assert!(
            attributes.contains_key("host.firewall.domain.enabled")
                || attributes.contains_key("host.firewall.domain.unobserved"),
            "防火墙必须给出状态或原因"
        );
        assert!(
            attributes.contains_key("host.tpm.present")
                || attributes.contains_key("host.tpm.unobserved"),
            "TPM 必须给出存在性或原因"
        );
        assert!(
            attributes.contains_key("host.update.pending_reboot")
                || attributes.contains_key("host.update.unobserved"),
            "更新状态必须给出结果或原因"
        );
        assert!(
            attributes.contains_key("host.av.microsoft_defender.realtime_protection")
                || attributes.contains_key("host.av.microsoft_defender.unobserved"),
            "Defender 必须给出状态或原因"
        );
        assert!(
            attributes.contains_key("host.av.microsoft_defender.exclusion_paths")
                || attributes.contains_key("host.av.microsoft_defender.exclusions_unobserved"),
            "Defender 排除项必须给出列表或原因"
        );
    }

    #[test]
    #[ignore = "需要管理员权限与真实 TPM/Defender"]
    fn live_tpm_and_defender_exclusions_are_readable_as_admin() {
        let attributes = collect_attributes();
        assert!(
            !attributes.contains_key("host.tpm.unobserved"),
            "管理员下 TPM 不应再是 permission：{attributes:?}"
        );
        assert_eq!(
            attributes.get("host.tpm.present").map(String::as_str),
            Some("true")
        );
        assert!(
            attributes.contains_key("host.tpm.version"),
            "管理员下应读到 TPM spec version：{attributes:?}"
        );
        assert!(
            attributes.contains_key("host.av.microsoft_defender.exclusion_paths"),
            "管理员下应能读到 Defender 排除路径事实：{attributes:?}"
        );
        assert!(
            !attributes.contains_key("host.av.microsoft_defender.exclusions_unobserved"),
            "管理员下排除项不应标 permission：{attributes:?}"
        );
    }
}

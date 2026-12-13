//! 合规事实采集（Windows）：**加密了吗**、**归谁管**。
//!
//! 这两条是资产账单最后两块"合规事实"（补丁水平已在 `package` 面里）：
//!
//! | 事实 | 数据源 | 为什么用它 |
//! |---|---|---|
//! | 磁盘加密 | `Get-BitLockerVolume`（PowerShell，属性名是英文、不随系统语言变） | `manage-bde` 的输出是本地化的，中文机上字段名不同；WMI 直连要自己封 COM |
//! | 域 / AAD 加入 | `dsregcmd /status`（键名英文，值 YES/NO） | 一条命令同时给出 DomainJoined / AzureAdJoined / EnterpriseJoined |
//!
//! **降级语义（本模块最重要的部分）**：
//! - BitLocker 的 WMI 命名空间**需要提权**：非管理员会拿到 `Access denied`。这时必须报
//!   `permission`（"看不见"），**绝不能**据此说"没加密"——那会让合规报告凭空变红；
//! - 系统没有 BitLocker 组件（家庭版 / 未装功能）报 `unsupported`；
//! - 其它失败报 `unavailable`，并把首行原因带出来。
//!
//! **不采什么**：恢复密钥（recovery password）永不读取、永不外传——只报"是否已托管"这类
//! 布尔事实。

use std::io;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// 一条卷的加密状态（平台无关中间形态，便于单测）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EncryptedVolume {
    /// `C:` 这种挂载点；没有挂载点的卷用卷 GUID 的短形式。
    pub mount: String,
    /// `fully_encrypted` / `partially_encrypted` / `decrypted` / `unknown`
    pub status: &'static str,
    /// `on` / `off` / `unknown`
    pub protection: &'static str,
    /// `xts_aes128` / `xts_aes256` / `aes128` / `aes256` / `unknown`
    pub method: &'static str,
}

/// 加密读取失败的三类原因（对应 `unobserved` 的 detail token）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PostureError {
    /// 需要提权（WMI 命名空间拒绝访问）
    Permission,
    /// 本机没有 BitLocker 组件
    Unsupported,
    /// 其它失败，带首行原因
    Unavailable(String),
}

impl PostureError {
    pub(crate) fn token(&self) -> &'static str {
        match self {
            PostureError::Permission => "permission",
            PostureError::Unsupported => "unsupported",
            PostureError::Unavailable(_) => "unavailable",
        }
    }
}

/// 域 / AAD 加入状态。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum JoinKind {
    DomainJoined,
    AzureAdJoined,
    HybridJoined,
    EnterpriseJoined,
    Workgroup,
}

impl JoinKind {
    pub(crate) fn token(&self) -> &'static str {
        match self {
            JoinKind::DomainJoined => "domain_joined",
            JoinKind::AzureAdJoined => "azure_ad_joined",
            JoinKind::HybridJoined => "hybrid_joined",
            JoinKind::EnterpriseJoined => "enterprise_joined",
            JoinKind::Workgroup => "workgroup",
        }
    }
}

/// 加入状态的解析结果（含可选的域/租户名）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct JoinState {
    pub kind: JoinKind,
    pub domain: Option<String>,
    pub tenant: Option<String>,
}

/// PowerShell 查询超时：桌面机上通常是几百毫秒，超过 8 秒就当失败（不阻塞发现 tick）。
const POWERSHELL_TIMEOUT: Duration = Duration::from_secs(8);
const DSREGCMD_TIMEOUT: Duration = Duration::from_secs(5);

/// 一次命令执行结果：`None` = 超时（已 kill）。
fn run_with_timeout(program: &str, args: &[&str], timeout: Duration) -> io::Result<Option<String>> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let deadline = Instant::now() + timeout;
    loop {
        if child.try_wait()?.is_some() {
            let output = child.wait_with_output()?;
            return Ok(Some(String::from_utf8_lossy(&output.stdout).into_owned()));
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Ok(None);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// 成功结果缓存 1 小时、失败缓存 5 分钟。
///
/// 为什么必须缓存：主机探针每次 refresh 都会问一次，而 `Get-BitLockerVolume` 要起
/// PowerShell（几百毫秒到数秒）。加密状态与加入状态都是"一年变一次"的事实，
/// 每个 tick 都去问纯属浪费——测试里也会因此慢一倍。
const TTL_OK: Duration = Duration::from_secs(3600);
const TTL_FAILED: Duration = Duration::from_secs(300);

fn cached<T: Clone>(
    cache: &Mutex<Option<(Instant, Result<T, PostureError>)>>,
    collect: impl FnOnce() -> Result<T, PostureError>,
) -> Result<T, PostureError> {
    if let Ok(guard) = cache.lock()
        && let Some((at, value)) = guard.as_ref()
    {
        let ttl = if value.is_ok() { TTL_OK } else { TTL_FAILED };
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

/// BitLocker 卷状态（带缓存）。失败时给出**可区分的原因**，调用方据此报 `unobserved`。
pub(crate) fn encryption_volumes() -> Result<Vec<EncryptedVolume>, PostureError> {
    static CACHE: Mutex<Option<(Instant, Result<Vec<EncryptedVolume>, PostureError>)>> =
        Mutex::new(None);
    cached(&CACHE, encryption_volumes_uncached)
}

fn encryption_volumes_uncached() -> Result<Vec<EncryptedVolume>, PostureError> {
    const SCRIPT: &str = "Get-BitLockerVolume | Select-Object MountPoint,VolumeStatus,ProtectionStatus,EncryptionMethod | ConvertTo-Json -Compress";
    let output = run_with_timeout(
        "powershell",
        &["-NoProfile", "-NonInteractive", "-Command", SCRIPT],
        POWERSHELL_TIMEOUT,
    )
    .map_err(|err| PostureError::Unavailable(format!("run powershell: {err}")))?;
    let Some(stdout) = output else {
        return Err(PostureError::Unavailable(
            "powershell timed out".to_string(),
        ));
    };
    match parse_bitlocker_json(&stdout) {
        Ok(volumes) => Ok(volumes),
        Err(empty) => {
            // 没有 JSON：跑一次"模块是否存在"的探测，把"没装功能"与"没权限"分开
            if module_available() {
                Err(PostureError::Permission)
            } else {
                Err(PostureError::Unsupported)
            }
        }
    }
}

/// `Get-BitLockerVolume` 是否存在于本机（只探模块，不读数据，所以不需要提权）。
fn module_available() -> bool {
    const SCRIPT: &str = "if (Get-Command Get-BitLockerVolume -ErrorAction SilentlyContinue) { 'yes' } else { 'no' }";
    run_with_timeout(
        "powershell",
        &["-NoProfile", "-NonInteractive", "-Command", SCRIPT],
        POWERSHELL_TIMEOUT,
    )
    .ok()
    .flatten()
    .is_some_and(|stdout| stdout.trim().eq_ignore_ascii_case("yes"))
}

/// 解析 PowerShell 的 JSON（单卷时是对象，多卷是数组）。空/非法 → `Err(())`。
fn parse_bitlocker_json(stdout: &str) -> Result<Vec<EncryptedVolume>, ()> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Err(());
    }
    let value: serde_json::Value = serde_json::from_str(trimmed).map_err(|_| ())?;
    let items: Vec<&serde_json::Value> = match &value {
        serde_json::Value::Array(items) => items.iter().collect(),
        serde_json::Value::Object(_) => vec![&value],
        _ => return Err(()),
    };
    let mut volumes = Vec::new();
    for item in items {
        let mount = item
            .get("MountPoint")
            .and_then(|value| value.as_str())
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| "unknown".to_string());
        let status = item
            .get("VolumeStatus")
            .and_then(|value| value.as_str())
            .map(volume_status_token)
            .unwrap_or_else(|| "unknown".to_string());
        let protection = item
            .get("ProtectionStatus")
            .and_then(|value| value.as_str())
            .map(|value| match value {
                "On" | "on" => "on",
                "Off" | "off" => "off",
                _ => "unknown",
            })
            .unwrap_or("unknown");
        let method = item
            .get("EncryptionMethod")
            .and_then(|value| value.as_str())
            .map(encryption_method_token)
            .unwrap_or_else(|| "unknown".to_string());
        volumes.push(EncryptedVolume {
            mount,
            status: Box::leak(status.into_boxed_str()),
            protection,
            method: Box::leak(method.into_boxed_str()),
        });
    }
    if volumes.is_empty() {
        return Err(());
    }
    volumes.sort_by(|left, right| left.mount.cmp(&right.mount));
    Ok(volumes)
}

/// `VolumeStatus` 枚举值 → 稳定 token（只认我们需要的几类）。
fn volume_status_token(value: &str) -> String {
    let lowered = value.to_ascii_lowercase();
    match lowered.as_str() {
        "fullydecrypted" | "fully decrypted" => "decrypted".to_string(),
        "fullyencrypted" | "fully encrypted" => "fully_encrypted".to_string(),
        "encryptioninprogress" | "encryption in progress" => "encrypting".to_string(),
        "decryptioninprogress" | "decryption in progress" => "decrypting".to_string(),
        "encryptionpaused" | "encryption paused" => "encryption_paused".to_string(),
        "decryptionpaused" | "decryption paused" => "decryption_paused".to_string(),
        "unknown" => "unknown".to_string(),
        _ => "unknown".to_string(),
    }
}

/// `EncryptionMethod` 枚举值 → 稳定 token。
fn encryption_method_token(value: &str) -> String {
    let lowered = value.to_ascii_lowercase().replace(' ', "");
    match lowered.as_str() {
        "xtsaes128" => "xts_aes128".to_string(),
        "xtsaes256" => "xts_aes256".to_string(),
        "aes128" => "aes128".to_string(),
        "aes256" => "aes256".to_string(),
        "none" => "none".to_string(),
        _ => "unknown".to_string(),
    }
}

/// 加入状态（带缓存）：`dsregcmd /status`。
pub(crate) fn join_state() -> Result<JoinState, PostureError> {
    static CACHE: Mutex<Option<(Instant, Result<JoinState, PostureError>)>> = Mutex::new(None);
    cached(&CACHE, join_state_uncached)
}

fn join_state_uncached() -> Result<JoinState, PostureError> {
    let output = run_with_timeout("dsregcmd", &["/status"], DSREGCMD_TIMEOUT)
        .map_err(|err| PostureError::Unavailable(format!("run dsregcmd: {err}")))?;
    let Some(stdout) = output else {
        return Err(PostureError::Unavailable("dsregcmd timed out".to_string()));
    };
    let state = parse_dsregcmd(&stdout)
        .ok_or_else(|| PostureError::Unavailable("dsregcmd 输出里没有加入状态字段".to_string()))?;
    Ok(state)
}

/// 解析 `dsregcmd /status` 的 `键 : 值` 行。
///
/// 只看三个 YES/NO 键与两个名字键；缺 `AzureAdJoined`/`DomainJoined` 视为解析失败
/// （说明输出形状变了，宁可报错也不猜"工作组"）。
fn parse_dsregcmd(text: &str) -> Option<JoinState> {
    let mut domain_joined = None;
    let mut azure_ad_joined = None;
    let mut enterprise_joined = None;
    let mut domain = None;
    let mut tenant = None;

    for line in text.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        match key {
            "DomainJoined" => domain_joined = Some(value.eq_ignore_ascii_case("YES")),
            "AzureAdJoined" => azure_ad_joined = Some(value.eq_ignore_ascii_case("YES")),
            "EnterpriseJoined" => enterprise_joined = Some(value.eq_ignore_ascii_case("YES")),
            "DomainName" => domain = Some(value.to_string()).filter(|value| !value.is_empty()),
            "TenantName" => tenant = Some(value.to_string()).filter(|value| !value.is_empty()),
            _ => {}
        }
    }

    let domain_joined = domain_joined?;
    let azure_ad_joined = azure_ad_joined?;
    let kind = match (domain_joined, azure_ad_joined) {
        (true, true) => JoinKind::HybridJoined,
        (false, true) => JoinKind::AzureAdJoined,
        (true, false) => JoinKind::DomainJoined,
        (false, false) if enterprise_joined == Some(true) => JoinKind::EnterpriseJoined,
        (false, false) => JoinKind::Workgroup,
    };
    Some(JoinState {
        kind,
        domain,
        tenant,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bitlocker_json_parses_single_and_array_shapes() {
        let single = r#"{"MountPoint":"C:","VolumeStatus":"FullyEncrypted","ProtectionStatus":"On","EncryptionMethod":"XtsAes256"}"#;
        let volumes = parse_bitlocker_json(single).expect("single");
        assert_eq!(volumes.len(), 1);
        assert_eq!(volumes[0].mount, "C:");
        assert_eq!(volumes[0].status, "fully_encrypted");
        assert_eq!(volumes[0].protection, "on");
        assert_eq!(volumes[0].method, "xts_aes256");

        let array = r#"[{"MountPoint":"D:","VolumeStatus":"FullyDecrypted","ProtectionStatus":"Off","EncryptionMethod":"None"},
                        {"MountPoint":"C:","VolumeStatus":"FullyEncrypted","ProtectionStatus":"On","EncryptionMethod":"XtsAes128"}]"#;
        let volumes = parse_bitlocker_json(array).expect("array");
        assert_eq!(volumes.len(), 2);
        // 排序稳定：按挂载点
        assert_eq!(volumes[0].mount, "C:");
        assert_eq!(volumes[1].status, "decrypted");
        assert_eq!(volumes[1].protection, "off");
    }

    /// 空输出/非 JSON 必须报错（交给上层判"没权限/没组件"），不能返回空卷列表冒充"没有盘"。
    #[test]
    fn empty_or_invalid_bitlocker_output_is_an_error() {
        assert!(parse_bitlocker_json("").is_err());
        assert!(parse_bitlocker_json("Get-CimInstance : 拒绝访问").is_err());
        assert!(parse_bitlocker_json("[]").is_err());
    }

    #[test]
    fn dsregcmd_states_map_to_stable_tokens() {
        let workgroup = "        AzureAdJoined : NO\n       EnterpriseJoined : NO\n           DomainJoined : NO\n";
        assert_eq!(
            parse_dsregcmd(workgroup).expect("parsed").kind,
            JoinKind::Workgroup
        );

        let domain = "           DomainJoined : YES\n          AzureAdJoined : NO\n               DomainName : corp.example.com\n";
        let state = parse_dsregcmd(domain).expect("parsed");
        assert_eq!(state.kind, JoinKind::DomainJoined);
        assert_eq!(state.domain.as_deref(), Some("corp.example.com"));

        let hybrid = "           DomainJoined : YES\n          AzureAdJoined : YES\n";
        assert_eq!(
            parse_dsregcmd(hybrid).expect("parsed").kind,
            JoinKind::HybridJoined
        );

        let cloud = "           DomainJoined : NO\n          AzureAdJoined : YES\n             TenantName : contoso.onmicrosoft.com\n";
        let state = parse_dsregcmd(cloud).expect("parsed");
        assert_eq!(state.kind, JoinKind::AzureAdJoined);
        assert_eq!(state.tenant.as_deref(), Some("contoso.onmicrosoft.com"));
    }

    /// 输出形状变了（缺关键字段）时要解析失败，而不是猜成"工作组"。
    #[test]
    fn dsregcmd_without_the_key_lines_is_not_guessed() {
        assert!(parse_dsregcmd("something else entirely").is_none());
        assert!(
            parse_dsregcmd("DomainJoined : YES").is_none(),
            "缺 AzureAdJoined 不猜"
        );
    }

    /// 真机·接线：主机探针的属性里必须真的带上合规事实（接线不能只存在于本模块）。
    #[test]
    fn the_host_probe_carries_posture_attributes() {
        use crate::discovery::DiscoveryProbe;

        let output = crate::discovery::host::HostDiscoveryProbe
            .refresh(std::time::SystemTime::now())
            .expect("host probe");
        let host = output
            .resources
            .iter()
            .find(|resource| resource.kind == "host")
            .expect("host resource");

        assert!(
            host.attributes.contains_key("host.join.kind"),
            "主机属性缺 host.join.kind：{:?}",
            host.attributes.keys().collect::<Vec<_>>()
        );
        // 加密：要么给状态，要么给"看不见的原因"——**不允许两个都没有**
        let has_status = host.attributes.contains_key("host.encryption.status");
        let has_reason = host.attributes.contains_key("host.encryption.unobserved");
        assert!(
            has_status || has_reason,
            "加密既没状态也没原因：{:?}",
            host.attributes.keys().collect::<Vec<_>>()
        );
        if has_reason {
            let reason = host.attributes["host.encryption.unobserved"].as_str();
            assert!(
                ["permission", "unsupported", "unavailable"].contains(&reason),
                "{reason}"
            );
        }
    }

    /// 真机：加入状态能读到（本机大概是 workgroup）；加密读不到时必须给出**可区分**的原因。
    #[test]
    fn live_posture_is_readable_or_explained() {
        let join = join_state().expect("dsregcmd 应当可用");
        assert!(
            [
                "domain_joined",
                "azure_ad_joined",
                "hybrid_joined",
                "enterprise_joined",
                "workgroup"
            ]
            .contains(&join.kind.token())
        );

        match encryption_volumes() {
            Ok(volumes) => {
                for volume in volumes {
                    assert!(["on", "off", "unknown"].contains(&volume.protection));
                }
            }
            Err(err) => {
                // 非管理员会拿到 permission —— 这正是"看不见"而不是"没加密"
                assert!(
                    ["permission", "unsupported", "unavailable"].contains(&err.token()),
                    "{err:?}"
                );
                eprintln!("encryption unavailable: {}", err.token());
            }
        }
    }
}

//! 审计策略体检（Windows）：回答「Security 通道为什么是空的」。
//!
//! ## 为什么需要它
//!
//! Security 通道的"空"有两种完全不同的含义：
//!
//! * **这一段时间没有事件**（通道安静）；
//! * **审计策略没开，这类事件永远不会被产生**（`no_content` 的假象）。
//!
//! 后者在默认策略的 Windows Server 上很常见：通道存在、权限也够，但"登录/进程创建"
//! 一条都不会记。不把两者分开，现场会把"没人开审计"读成"这台机器很干净"。
//!
//! ## 取数方式
//!
//! 用 `auditpol /get /category:* /r`（in-box，CSV 报告模式），解析：
//!
//! ```text
//! Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value
//! ,System,Logon,{0CCE9215-69AE-11D9-BED3-505054503030},Success and Failure,,3
//! ```
//!
//! 只看两列：**Subcategory GUID**（稳定，不随语言变）与**Setting Value**（数字，稳定）。
//! `Inclusion Setting` 那一列是本地化文本，不用它。
//!
//! ## 为什么不用 LSA
//!
//! `AuditQuerySystemPolicy` 才是"正统"接口，但 windows-sys 没提供，自声明 advapi32 绑定
//! 要自己保证 `AUDIT_POLICY_INFORMATION` 的布局——这和事件日志那边避开 `EVT_VARIANT`
//! 手算偏移是同一个理由：**体检是低频探针，不值得为它引入一次结构体布局风险**。
//!
//! ## 读不到时绝不猜
//!
//! `auditpol /get` 需要 `SeSecurityPrivilege`：非提权进程会返回 `1314`
//! （`ERROR_PRIVILEGE_NOT_HELD`）。这时结论是 **未知**，不是"没开"——把"我没有权限看"
//! 报成"你没开审计"，就是另一种谎报。

use std::sync::Mutex;
use std::time::{Duration, Instant};

/// 一个子类的审计设置。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditSetting {
    /// 不审计：这类事件**永远不会产生**。
    None,
    Success,
    Failure,
    SuccessAndFailure,
    /// 读不出来（无权限 / 命令不可用 / 解析不了）：**不作任何断言**。
    Unknown,
}

impl AuditSetting {
    /// 稳定的字符串取值（写进主机事实，不随语言变）。
    pub fn as_str(self) -> &'static str {
        match self {
            AuditSetting::None => "none",
            AuditSetting::Success => "success",
            AuditSetting::Failure => "failure",
            AuditSetting::SuccessAndFailure => "success_and_failure",
            AuditSetting::Unknown => "unknown",
        }
    }

    fn from_code(code: i64) -> Self {
        match code {
            0 => AuditSetting::None,
            1 => AuditSetting::Success,
            2 => AuditSetting::Failure,
            3 => AuditSetting::SuccessAndFailure,
            _ => AuditSetting::Unknown,
        }
    }

    /// 这一类是不是**一条都不会产生**。
    pub fn is_off(self) -> bool {
        matches!(self, AuditSetting::None)
    }
}

/// 我们关心的三个子类（决定"登录/提权/账号变更"事件会不会被记录）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditBaseline {
    /// 登录/注销（4624 / 4625 / 4634）。
    pub logon: AuditSetting,
    /// 进程创建（4688）。
    pub process_creation: AuditSetting,
    /// 账号管理（4720 / 4726 ...）。
    pub account_management: AuditSetting,
}

/// 主机发现面用的三行事实。
///
/// **只报已知值**：读不到（未提权 / auditpol 缺失）写 `unknown`，绝不写 `none`
/// ——「没有权限看」和「确实没开」在页面上必须是两个样子。
pub fn host_attributes(baseline: AuditBaseline) -> [(&'static str, &'static str); 3] {
    [
        ("host.audit.logon", baseline.logon.as_str()),
        (
            "host.audit.process_creation",
            baseline.process_creation.as_str(),
        ),
        (
            "host.audit.account_management",
            baseline.account_management.as_str(),
        ),
    ]
}

impl AuditBaseline {
    fn unknown() -> Self {
        Self {
            logon: AuditSetting::Unknown,
            process_creation: AuditSetting::Unknown,
            account_management: AuditSetting::Unknown,
        }
    }

    /// 这几类里**有没有一个明确是关着的**——有才敢说"Security 空是因为策略没开"。
    pub fn any_explicitly_off(self) -> bool {
        self.logon.is_off() || self.process_creation.is_off() || self.account_management.is_off()
    }

    /// 三个都没开（最典型：全新装的服务器）。
    /// 只有测试在断言「全关」时用到；生产路径只看「有没有明确关掉的」。
    #[cfg(test)]
    pub fn all_off(self) -> bool {
        self.logon.is_off() && self.process_creation.is_off() && self.account_management.is_off()
    }
}

/// 体检失败的两类原因。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditProbeError {
    /// `1314`：当前进程没有 `SeSecurityPrivilege`（非提权）。
    PrivilegeNotHeld,
    /// 其它原因（命令不存在、输出不认识……）。
    Unavailable(String),
}

impl AuditProbeError {
    pub fn as_str(&self) -> &'static str {
        match self {
            AuditProbeError::PrivilegeNotHeld => "privilege_not_held",
            AuditProbeError::Unavailable(_) => "unavailable",
        }
    }
}

// 子类 GUID（微软审计策略表里的固定值；不随系统语言变）。
const GUID_LOGON: &str = "0cce9215-69ae-11d9-bed3-505054503030";
const GUID_PROCESS_CREATION: &str = "0cce922b-69ae-11d9-bed3-505054503030";
const GUID_ACCOUNT_MANAGEMENT: &str = "0cce9235-69ae-11d9-bed3-505054503030";

/// 从字段里认出子类 GUID：`{8-4-4-4-12}`（大小写不敏感，允许不带花括号）。
///
/// 只认形状，不认位置：列号会随 CSV 的引号/本地化漂移，GUID 形状不会。
fn guid_token(field: &str) -> Option<String> {
    let token = field.trim().trim_matches(|ch| ch == '{' || ch == '}');
    let parts: Vec<&str> = token.split('-').collect();
    if parts.len() != 5
        || [8usize, 4, 4, 4, 12]
            .iter()
            .zip(parts.iter())
            .any(|(len, part)| part.len() != *len || !part.chars().all(|ch| ch.is_ascii_hexdigit()))
    {
        return None;
    }
    Some(token.to_ascii_lowercase())
}

/// 解析 `auditpol /get /category:* /r` 的 CSV。
///
/// 只要两列：**Subcategory GUID**（第 4 列）与 **Setting Value**（最后一列）。
/// `Subcategory` 与 `Inclusion Setting` 都是本地化文本，不参与判断。
pub fn parse_report(report: &str) -> Result<AuditBaseline, String> {
    let mut baseline = AuditBaseline::unknown();
    let mut matched = 0usize;
    for line in report.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with("Machine Name") || line.starts_with('\u{feff}') {
            continue;
        }
        // 中文版 auditpol /r 用全角逗号 `，` 分隔字段（不是 ASCII CSV），
        // 只按 `,` 切会把整行当成一个字段，GUID 永远读不到。
        let fields: Vec<&str> = line
            .split(|ch| ch == ',' || ch == '，')
            .map(|field| field.trim().trim_matches('"'))
            .collect();
        // 不用固定列号：子类名里带逗号时会整体错位（本地位/带引号的 CSV 都见过）。
        // 改为按"GUID 形状"找子类，按"最后一个能解析成整数的字段"取设置值。
        let Some(guid) = fields.iter().find_map(|field| guid_token(field)) else {
            continue;
        };
        let Some(code) = fields
            .iter()
            .rev()
            .find_map(|value| value.trim().parse::<i64>().ok())
        else {
            continue;
        };
        let setting = AuditSetting::from_code(code);
        match guid.as_str() {
            GUID_LOGON => {
                baseline.logon = setting;
                matched += 1;
            }
            GUID_PROCESS_CREATION => {
                baseline.process_creation = setting;
                matched += 1;
            }
            GUID_ACCOUNT_MANAGEMENT => {
                baseline.account_management = setting;
                matched += 1;
            }
            _ => {}
        }
    }
    if matched == 0 {
        return Err("报告里没有任何已知子类 GUID（命令不可用或输出格式变了）".to_string());
    }
    Ok(baseline)
}

/// 跑一次体检。**失败不猜**：调用方据此把结论标成未知。
pub fn snapshot() -> Result<AuditBaseline, AuditProbeError> {
    use std::os::windows::process::CommandExt;

    // 不走 PATH：管理员从可写目录运行 diagnose 时，裸 `auditpol` 可能先命中
    // 当前目录里的恶意同名程序。auditpol 是 in-box 工具，固定在 System32。
    let system_root = std::env::var_os("SystemRoot")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows"));
    let program = system_root.join("System32").join("auditpol.exe");
    let output = std::process::Command::new(program)
        .args(["/get", "/category:*", "/r"])
        .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
        .output()
        .map_err(|err| AuditProbeError::Unavailable(format!("无法运行 auditpol：{err}")))?;
    if !output.status.success() {
        // 1314 = ERROR_PRIVILEGE_NOT_HELD：非提权进程读不了审计策略。
        if output.status.code() == Some(1314) {
            return Err(AuditProbeError::PrivilegeNotHeld);
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let detail = if stderr.trim().is_empty() {
            stdout.trim().to_string()
        } else {
            stderr.trim().to_string()
        };
        return Err(AuditProbeError::Unavailable(format!(
            "auditpol 退出码 {:?}：{detail}",
            output.status.code()
        )));
    }
    let text = decode_console(&output.stdout);
    parse_report(&text).map_err(|err| {
        let mut nonempty = text.lines().map(str::trim).filter(|line| !line.is_empty());
        let first_line: String = nonempty.next().unwrap_or("").chars().take(120).collect();
        let data_line: String = nonempty.next().unwrap_or("").chars().take(320).collect();
        AuditProbeError::Unavailable(format!(
            "{err}（stdout_bytes={} decoded_chars={} first_line={first_line:?} data_line={data_line:?}）",
            output.stdout.len(),
            text.chars().count()
        ))
    })
}

/// 控制台输出可能是 UTF-16LE（auditpol 在部分系统上就是），也可能是 OEM/UTF-8。
fn decode_console(bytes: &[u8]) -> String {
    // UTF-16LE 的 ASCII 文本特征：偶数长度 + 大量 `\0` 在奇数位。
    // UTF-16LE 里 ASCII 字符的高字节是 0，中文没有——所以不能用"固定位置全 0"或
    // "NUL 比例很高"判（中文文本里 NUL 很少）。判据取最朴素也最稳的一条：
    // **偶数长度 + 含 NUL 字节** → 按 UTF-16LE 解；正常文本不会含 NUL。
    if bytes.len() >= 2 && bytes.len() % 2 == 0 && bytes.contains(&0) {
        let units: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    if let Ok(text) = std::str::from_utf8(bytes) {
        return text.to_string();
    }
    // auditpol 的输出使用控制台代码页（中文系统是 GBK/OEM 936），不是 UTF-8。
    // 之前用 from_utf8_lossy 会把中文变 U+FFFD，并可能吞掉紧邻的 CSV 分隔/GUID 字段。
    use windows_sys::Win32::Globalization::{CP_ACP, CP_OEMCP, MultiByteToWideChar};

    let decode = |code_page: u32| -> Option<String> {
        let length = i32::try_from(bytes.len()).ok()?;
        // SAFETY: bytes 指针/长度有效；第一次查询所需 UTF-16 单元数。
        let needed = unsafe {
            MultiByteToWideChar(
                code_page,
                0,
                bytes.as_ptr(),
                length,
                std::ptr::null_mut(),
                0,
            )
        };
        if needed <= 0 {
            return None;
        }
        let mut wide = vec![0u16; needed as usize];
        // SAFETY: wide 缓冲区容量由 API 第一次调用给出。
        let written = unsafe {
            MultiByteToWideChar(
                code_page,
                0,
                bytes.as_ptr(),
                length,
                wide.as_mut_ptr(),
                needed,
            )
        };
        (written > 0).then(|| String::from_utf16_lossy(&wide[..written as usize]))
    };
    decode(CP_OEMCP)
        .or_else(|| decode(CP_ACP))
        .unwrap_or_else(|| String::from_utf8_lossy(bytes).into_owned())
}

/// 最近一次体检结果（1 小时缓存）。
///
/// 为什么缓存：体检要起一个进程，而 exporter 每 60s 就可能需要它来判"为什么是空的"。
/// 审计策略不是分钟级变化的东西，一小时一次足够，且不会让 tick 变慢。
fn cache_ttl_for(baseline: &AuditBaseline) -> Duration {
    const TTL_OK: Duration = Duration::from_secs(3600);
    const TTL_FAILED: Duration = Duration::from_secs(300);
    if [
        baseline.logon,
        baseline.process_creation,
        baseline.account_management,
    ]
    .iter()
    .any(|setting| *setting == AuditSetting::Unknown)
    {
        TTL_FAILED
    } else {
        TTL_OK
    }
}

pub fn cached() -> AuditBaseline {
    static CACHE: Mutex<Option<(Instant, AuditBaseline)>> = Mutex::new(None);
    // 成功缓存 1 小时；**失败只缓存 5 分钟**——提权/改策略后要能较快自愈，
    // 而不是把"读不到"钉死一小时。
    if let Ok(guard) = CACHE.lock()
        && let Some((at, baseline)) = guard.as_ref()
    {
        let ttl = cache_ttl_for(baseline);
        if at.elapsed() < ttl {
            return *baseline;
        }
    }
    let baseline = snapshot().unwrap_or_else(|err| {
        log::info!(
            "event=AuditBaselineUnavailable reason={} detail=\"{}\"",
            err.as_str(),
            match &err {
                AuditProbeError::Unavailable(detail) => detail.as_str(),
                AuditProbeError::PrivilegeNotHeld => "当前进程没有 SeSecurityPrivilege",
            }
        );
        AuditBaseline::unknown()
    });
    if let Ok(mut guard) = CACHE.lock() {
        *guard = Some((Instant::now(), baseline));
    }
    baseline
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 未提权时三项都必须是 `unknown`——不能因为"没读到"就变成"没开"。
    #[test]
    fn unknown_baseline_reports_unknown_not_none() {
        let facts = host_attributes(AuditBaseline::unknown());
        assert_eq!(facts[0].0, "host.audit.logon");
        for (key, value) in facts {
            assert_eq!(value, "unknown", "{key} 在未知基线下必须写 unknown");
        }
    }

    /// 明确读到"没有审核"时才是 `none`。
    #[test]
    fn explicitly_disabled_auditing_reports_none() {
        let baseline = AuditBaseline {
            logon: AuditSetting::None,
            process_creation: AuditSetting::SuccessAndFailure,
            account_management: AuditSetting::Unknown,
        };
        let facts = host_attributes(baseline);
        assert_eq!(facts[0].1, "none");
        assert_eq!(facts[1].1, "success_and_failure");
        assert_eq!(facts[2].1, "unknown");
    }

    #[test]
    fn partial_unknown_baseline_uses_the_short_cache_not_hourly() {
        let partial = AuditBaseline {
            logon: AuditSetting::SuccessAndFailure,
            process_creation: AuditSetting::Unknown,
            account_management: AuditSetting::SuccessAndFailure,
        };
        assert_eq!(cache_ttl_for(&partial), Duration::from_secs(300));
        assert_eq!(
            cache_ttl_for(&AuditBaseline {
                logon: AuditSetting::Success,
                process_creation: AuditSetting::Success,
                account_management: AuditSetting::Success,
            }),
            Duration::from_secs(3600)
        );
    }

    const REPORT: &str = "\u{feff}Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value\r\n\
,System,Logon,{0CCE9215-69AE-11D9-BED3-505054503030},Success and Failure,,3\r\n\
,System,Logoff,{0CCE9216-69AE-11D9-BED3-505054503030},Success and Failure,,3\r\n\
,System,Process Creation,{0CCE922B-69AE-11D9-BED3-505054503030},No Auditing,,0\r\n\
,System,Account Management,{0CCE9235-69AE-11D9-BED3-505054503030},Success,,1\r\n";

    #[test]
    fn a_normal_report_is_parsed_by_guid_and_numeric_value() {
        let baseline = parse_report(REPORT).expect("parse");
        assert_eq!(baseline.logon, AuditSetting::SuccessAndFailure);
        assert_eq!(baseline.process_creation, AuditSetting::None);
        assert_eq!(baseline.account_management, AuditSetting::Success);
        assert!(baseline.any_explicitly_off());
        assert!(!baseline.all_off());
    }

    #[test]
    fn a_fully_off_policy_is_detected() {
        let report = "\u{feff}Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value\r\n\
,System,Logon,{0CCE9215-69AE-11D9-BED3-505054503030},No Auditing,,0\r\n\
,System,Process Creation,{0CCE922B-69AE-11D9-BED3-505054503030},No Auditing,,0\r\n\
,System,Account Management,{0CCE9235-69AE-11D9-BED3-505054503030},No Auditing,,0\r\n";
        let baseline = parse_report(report).expect("parse");
        assert!(baseline.all_off(), "三个子类全关才是「全关」");
    }

    #[test]
    fn a_localized_report_still_works_because_only_guid_and_number_are_read() {
        // 中文系统：Subcategory / Inclusion Setting 都是中文，但 GUID 与数字不变。
        let report = "计算机名,策略目标,子类别,子类别 GUID,包含设置,排除设置,设置值\r\n\
,System,登录,{0CCE9215-69AE-11D9-BED3-505054503030},成功,,1\r\n\
,System,进程创建,{0CCE922B-69AE-11D9-BED3-505054503030},无审核,,0\r\n";
        let baseline = parse_report(report).expect("parse");
        assert_eq!(baseline.logon, AuditSetting::Success);
        assert_eq!(baseline.process_creation, AuditSetting::None);
        assert_eq!(baseline.account_management, AuditSetting::Unknown);
    }

    #[test]
    fn unknown_guids_alone_are_a_parse_failure_not_a_guess() {
        let report = "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value\r\n\
,System,Something,{11111111-2222-3333-4444-555555555555},No Auditing,,0\r\n";
        assert!(
            parse_report(report).is_err(),
            "一个已知子类都没有 = 解析失败"
        );
    }

    #[test]
    fn out_of_range_setting_values_become_unknown_instead_of_off() {
        let report = "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value\r\n\
,System,Logon,{0CCE9215-69AE-11D9-BED3-505054503030},Weird,,9\r\n";
        let baseline = parse_report(report).expect("parse");
        assert_eq!(baseline.logon, AuditSetting::Unknown);
        assert!(!baseline.any_explicitly_off(), "读不懂的值不能当成「没开」");
    }

    #[test]
    fn utf16_console_output_is_decoded() {
        let text = "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value\r\n";
        let bytes: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert_eq!(decode_console(&bytes), text);
    }

    #[test]
    fn quoted_or_shifted_columns_do_not_break_parsing() {
        // 子类名里带逗号 → 整体右移；再带引号。固定列号在这里必错。
        let report = "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value\r\n\
,System,\"Logon, special\",{0CCE9215-69AE-11D9-BED3-505054503030},Success,,1\r\n\
,System,Process Creation,{0CCE922B-69AE-11D9-BED3-505054503030},No Auditing,,0\r\n";
        let baseline = parse_report(report).expect("parse");
        assert_eq!(baseline.logon, AuditSetting::Success);
        assert_eq!(baseline.process_creation, AuditSetting::None);
    }

    #[test]
    fn quoted_guid_and_value_fields_are_recognized() {
        let report = "\"Machine Name\",\"Policy Target\",\"Subcategory\",\"Subcategory GUID\",\"Inclusion Setting\",\"Exclusion Setting\",\"Setting Value\"\r\n\
\"\",\"System\",\"Logon\",\"{0CCE9215-69AE-11D9-BED3-505054503030}\",\"Success and Failure\",,\"3\"\r\n\
\"\",\"System\",\"Process Creation\",\"{0CCE922B-69AE-11D9-BED3-505054503030}\",\"No Auditing\",,\"0\"\r\n\
\"\",\"System\",\"Account Management\",\"{0CCE9235-69AE-11D9-BED3-505054503030}\",\"Success\",,\"1\"\r\n";
        let baseline = parse_report(report).expect("quoted CSV report must parse");
        assert_eq!(baseline.logon, AuditSetting::SuccessAndFailure);
        assert_eq!(baseline.process_creation, AuditSetting::None);
        assert_eq!(baseline.account_management, AuditSetting::Success);
    }

    #[test]
    fn chinese_localized_full_width_commas_are_parsed() {
        let report = "计算机名称，策略目标，子类别，子类别 GUID，包含设置，排除设置，设置值\r\n\
,System，登录，{0CCE9215-69AE-11D9-BED3-505054503030}，成功和失败，，3\r\n\
,System，进程创建，{0CCE922B-69AE-11D9-BED3-505054503030}，无审核，，0\r\n\
,System，账户管理，{0CCE9235-69AE-11D9-BED3-505054503030}，成功，，1\r\n";
        let baseline = parse_report(report).expect("full-width comma report must parse");
        assert_eq!(baseline.logon, AuditSetting::SuccessAndFailure);
        assert_eq!(baseline.process_creation, AuditSetting::None);
        assert_eq!(baseline.account_management, AuditSetting::Success);
    }

    #[test]
    fn guids_are_recognized_by_shape_with_or_without_braces() {
        assert_eq!(
            guid_token("0CCE9215-69AE-11D9-BED3-505054503030").as_deref(),
            Some("0cce9215-69ae-11d9-bed3-505054503030")
        );
        assert!(guid_token("{0CCE9215-69AE-11D9-BED3-505054503030}").is_some());
        assert_eq!(guid_token("Logon"), None);
        assert_eq!(guid_token("0CCE9215-69AE-11D9-BED3"), None, "段数不对");
        assert_eq!(guid_token("zzzzzzzz-69AE-11D9-BED3-505054503030"), None);
    }

    #[test]
    fn chinese_utf16_output_is_decoded() {
        let text = "计算机名,策略目标,子类别,子类别 GUID,包含设置,排除设置,设置值\r\n\r\n";
        let bytes: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert_eq!(decode_console(&bytes), text, "中文 UTF-16 也要认出来");
        // UTF-8 的中文不能被误判成 UTF-16。
        let utf8 = text.as_bytes().to_vec();
        assert_eq!(decode_console(&utf8), text);
    }

    #[test]
    fn chinese_oem_console_output_is_decoded_not_replaced() {
        use windows_sys::Win32::Globalization::{
            GetOEMCP, MultiByteToWideChar, WideCharToMultiByte,
        };

        let text = "计算机名,策略目标,子类别,子类别 GUID,包含设置,排除设置,设置值\r\n\
,System,登录,{0CCE9215-69AE-11D9-BED3-505054503030},成功,,1\r\n";
        let units: Vec<u16> = text.encode_utf16().collect();
        let code_page = unsafe { GetOEMCP() };
        let needed = unsafe {
            WideCharToMultiByte(
                code_page,
                0,
                units.as_ptr(),
                units.len() as i32,
                std::ptr::null_mut(),
                0,
                std::ptr::null(),
                std::ptr::null_mut(),
            )
        };
        assert!(needed > 0);
        let mut bytes = vec![0u8; needed as usize];
        let written = unsafe {
            WideCharToMultiByte(
                code_page,
                0,
                units.as_ptr(),
                units.len() as i32,
                bytes.as_mut_ptr(),
                needed,
                std::ptr::null(),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(written, needed);
        // 英文 Windows 的 OEM 代码页（437）无法表示中文：放过去不能验证解码行为，反而必然失败。
        let mut roundtrip = vec![0u16; units.len() + 1];
        let back = unsafe {
            MultiByteToWideChar(
                code_page,
                0,
                bytes.as_ptr(),
                needed,
                roundtrip.as_mut_ptr(),
                roundtrip.len() as i32,
            )
        };
        if back <= 0 || String::from_utf16_lossy(&roundtrip[..back as usize]) != text {
            eprintln!("skip: OEM code page {code_page} 无法无损表示中文测试文本");
            return;
        }
        let decoded = decode_console(&bytes);
        assert_eq!(decoded, text, "OEM code page {code_page}");
        assert!(!decoded.contains('\u{FFFD}'));
        assert!(parse_report(&decoded).is_ok());
    }

    /// 真机：非提权进程必须得到「无权限」，而不是「没开审计」。
    #[test]
    #[ignore = "依赖当前进程是否提权"]
    fn live_snapshot_never_lies_about_privilege() {
        match snapshot() {
            Ok(baseline) => {
                println!("baseline = {baseline:?}");
            }
            Err(AuditProbeError::PrivilegeNotHeld) => {
                println!("非提权：如实体检不了（不是「没开」）");
            }
            Err(AuditProbeError::Unavailable(detail)) => panic!("不可用：{detail}"),
        }
    }
}

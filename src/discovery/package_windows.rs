//! Windows 软件清单与补丁水平（`package` 面的实现）。
//!
//! 两个来源，都不需要管理员权限：
//!
//! | 来源 | 位置 | 得到什么 |
//! |---|---|---|
//! | `registry_uninstall` | `HKLM/HKCU\…\CurrentVersion\Uninstall`（含 WOW6432Node） | 已安装应用：名称/版本/厂商/安装日期/安装位置 |
//! | `os` | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion` | 系统版本与补丁水平（`CurrentBuild` + `UBR`） |
//!
//! 为什么补丁水平用 `build + UBR` 而不是枚举 KB：
//! 合规要回答的是"这台机器补到哪个水平"，`26100.2314` 就是权威答案；逐个列 KB 既慢
//! （CBS 下几千个包）又容易把"已卸载/被取代"的补丁算进去。KB 明细留给后续切片。
//!
//! 边界：只读注册表；不读文件、不扫磁盘。`DisplayName` 为空的条目是系统组件/补丁残留，
//! 不是"装了什么软件"，按规则跳过。

use std::io;

use windows_sys::Win32::Foundation::{ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, RegCloseKey, RegEnumKeyExW,
    RegGetValueW, RegOpenKeyExW,
};

/// 一条软件/系统版本记录（平台无关中间形态，便于单测）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PackageEntry {
    /// `application` / `os`
    pub kind: &'static str,
    pub name: String,
    pub version: Option<String>,
    pub publisher: Option<String>,
    /// 归一成 `YYYY-MM-DD`（注册表里常见的是 `20240131`）。
    pub install_date: Option<String>,
    pub install_location: Option<String>,
    /// `registry_uninstall` / `os`
    pub source: &'static str,
}

/// 安装位置最多保留这么多字符（够认出装在哪个盘/目录，又不至于一条记录几 KB）。
const MAX_LOCATION_CHARS: usize = 256;

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// 采集全部应用 + 一条系统版本记录。
pub(crate) fn collect() -> Vec<PackageEntry> {
    let mut entries = Vec::new();
    entries.extend(uninstall_entries());
    if let Some(os) = os_release() {
        entries.push(os);
    }
    sort_and_dedup(&mut entries);
    entries
}

/// 三个视角的 Uninstall 键：机器级 64 位、机器级 32 位、当前用户。
fn uninstall_entries() -> Vec<PackageEntry> {
    const UNINSTALL: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
    const UNINSTALL_WOW: &str = r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall";

    let targets: [(HKEY, &str); 3] = [
        (HKEY_LOCAL_MACHINE, UNINSTALL),
        (HKEY_LOCAL_MACHINE, UNINSTALL_WOW),
        (HKEY_CURRENT_USER, UNINSTALL),
    ];
    let mut entries = Vec::new();
    for (root, subkey) in targets {
        for child in subkeys(root, subkey) {
            let path = format!(r"{subkey}\{child}");
            let Some(name) = query_string(root, &path, "DisplayName") else {
                continue; // 没有 DisplayName = 系统组件/补丁残留，不算"装了什么软件"
            };
            let name = name.trim().to_string();
            if name.is_empty() {
                continue;
            }
            entries.push(PackageEntry {
                kind: "application",
                name,
                version: query_string(root, &path, "DisplayVersion")
                    .filter(|v| !v.trim().is_empty()),
                publisher: query_string(root, &path, "Publisher").filter(|v| !v.trim().is_empty()),
                install_date: query_string(root, &path, "InstallDate")
                    .and_then(|raw| normalize_install_date(&raw)),
                install_location: query_string(root, &path, "InstallLocation")
                    .filter(|v| !v.trim().is_empty())
                    .map(|v| truncate(&v, MAX_LOCATION_CHARS)),
                source: "registry_uninstall",
            });
        }
    }
    entries
}

/// 系统版本与补丁水平：`24H2 (26100.2314)` 这种形状。
fn os_release() -> Option<PackageEntry> {
    const CURRENT_VERSION: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    let product = query_string(HKEY_LOCAL_MACHINE, CURRENT_VERSION, "ProductName")?;
    let display = query_string(HKEY_LOCAL_MACHINE, CURRENT_VERSION, "DisplayVersion");
    let build = query_string(HKEY_LOCAL_MACHINE, CURRENT_VERSION, "CurrentBuild");
    let ubr = query_string(HKEY_LOCAL_MACHINE, CURRENT_VERSION, "UBR");
    Some(PackageEntry {
        kind: "os",
        name: product.trim().to_string(),
        version: Some(format_os_version(
            display.as_deref(),
            build.as_deref(),
            ubr.as_deref(),
        )),
        publisher: Some("Microsoft".to_string()),
        install_date: None,
        install_location: None,
        source: "os",
    })
}

/// `DisplayVersion` + `build.UBR` → `24H2 (26100.2314)`。
///
/// 缺哪段就少哪段，**不编造**：只有 build 就给 `(26100)`。
fn format_os_version(display: Option<&str>, build: Option<&str>, ubr: Option<&str>) -> String {
    let build_part = match (build, ubr) {
        (Some(build), Some(ubr)) => format!("{}.{}", build.trim(), ubr.trim()),
        (Some(build), None) => build.trim().to_string(),
        _ => String::new(),
    };
    match (
        display.map(str::trim).filter(|d| !d.is_empty()),
        build_part.is_empty(),
    ) {
        (Some(display), false) => format!("{display} ({build_part})"),
        (Some(display), true) => display.to_string(),
        (None, false) => format!("({build_part})"),
        (None, true) => "unknown".to_string(),
    }
}

/// 注册表的安装日期常见两种：`20240131` 与 `2024-01-31`。归一成后者；看不懂就丢。
fn normalize_install_date(raw: &str) -> Option<String> {
    let digits: String = raw.chars().filter(|ch| ch.is_ascii_digit()).collect();
    if digits.len() != 8 {
        return None;
    }
    let (year, rest) = digits.split_at(4);
    let (month, day) = rest.split_at(2);
    let month_value: u32 = month.parse().ok()?;
    let day_value: u32 = day.parse().ok()?;
    if !(1..=12).contains(&month_value) || !(1..=31).contains(&day_value) {
        return None;
    }
    Some(format!("{year}-{month}-{day}"))
}

fn truncate(value: &str, limit: usize) -> String {
    let trimmed = value.trim();
    if trimmed.chars().count() <= limit {
        return trimmed.to_string();
    }
    trimmed.chars().take(limit).collect::<String>() + "…"
}

/// 排序 + 去重：同一份软件可能同时出现在机器级与用户级（重复安装），按
/// (kind, name, version) 去重后顺序稳定，前端 diff 才没有噪声。
fn sort_and_dedup(entries: &mut Vec<PackageEntry>) {
    // 排序键用**小写名**：`dedup_by` 只去掉相邻重复，若按原样大小写排，
    // "App" 与 "app" 会被 "Other" 隔开而漏掉去重。
    entries.sort_by_key(|entry| {
        (
            entry.kind,
            entry.name.to_lowercase(),
            entry.version.clone().unwrap_or_default(),
        )
    });
    entries.dedup_by(|left, right| {
        left.kind == right.kind
            && left.name.eq_ignore_ascii_case(&right.name)
            && left.version == right.version
    });
}

fn subkeys(root: HKEY, subkey: &str) -> Vec<String> {
    let subkey_w = wide(subkey);
    let mut handle: HKEY = std::ptr::null_mut();
    if unsafe { RegOpenKeyExW(root, subkey_w.as_ptr(), 0, KEY_READ, &mut handle) } != ERROR_SUCCESS
    {
        return Vec::new();
    }
    let mut names = Vec::new();
    let mut index: u32 = 0;
    loop {
        let mut name = [0u16; 512];
        let mut name_len = name.len() as u32;
        let status = unsafe {
            RegEnumKeyExW(
                handle,
                index,
                name.as_mut_ptr(),
                &mut name_len,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if status == ERROR_NO_MORE_ITEMS {
            break;
        }
        if status != ERROR_SUCCESS {
            break;
        }
        index += 1;
        names.push(String::from_utf16_lossy(&name[..name_len as usize]));
    }
    unsafe { RegCloseKey(handle) };
    names
}

fn query_string(root: HKEY, subkey: &str, value_name: &str) -> Option<String> {
    let subkey_w = wide(subkey);
    let value_w = wide(value_name);
    let mut buffer = [0u16; 1024];
    let mut size = (buffer.len() * 2) as u32;
    let status = unsafe {
        RegGetValueW(
            root,
            subkey_w.as_ptr(),
            value_w.as_ptr(),
            0x0000_0002, // RRF_RT_REG_SZ
            std::ptr::null_mut(),
            buffer.as_mut_ptr() as *mut core::ffi::c_void,
            &mut size,
        )
    };
    if status != ERROR_SUCCESS {
        return None;
    }
    let len = size as usize / 2;
    let end = buffer[..len.min(buffer.len())]
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(len);
    Some(String::from_utf16_lossy(&buffer[..end]))
}

/// Uninstall 根键是否可读（区分"确实没装软件"与"读不到"）。
pub(crate) fn uninstall_root_readable() -> bool {
    const UNINSTALL: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
    let subkey = wide(UNINSTALL);
    let mut handle: HKEY = std::ptr::null_mut();
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            0,
            KEY_READ,
            &mut handle,
        )
    };
    if status != ERROR_SUCCESS {
        return false;
    }
    unsafe { RegCloseKey(handle) };
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn os_version_formats_with_and_without_parts() {
        assert_eq!(
            format_os_version(Some("24H2"), Some("26100"), Some("2314")),
            "24H2 (26100.2314)"
        );
        assert_eq!(
            format_os_version(Some("24H2"), Some("26100"), None),
            "24H2 (26100)"
        );
        assert_eq!(format_os_version(Some("24H2"), None, None), "24H2");
        assert_eq!(
            format_os_version(None, Some("26100"), Some("1")),
            "(26100.1)"
        );
        // 什么都没有就不编造
        assert_eq!(format_os_version(None, None, None), "unknown");
    }

    #[test]
    fn install_dates_are_normalized_or_dropped() {
        assert_eq!(
            normalize_install_date("20240131").as_deref(),
            Some("2024-01-31")
        );
        assert_eq!(
            normalize_install_date("2024-01-31").as_deref(),
            Some("2024-01-31")
        );
        // 越界/长度不对一律丢，不猜
        assert!(normalize_install_date("20241331").is_none());
        assert!(normalize_install_date("202401").is_none());
        assert!(normalize_install_date("").is_none());
    }

    /// 同款软件在机器级与用户级各登记一次时只算一条；名字大小写不同也算同一款。
    #[test]
    fn duplicates_are_collapsed_case_insensitively() {
        let make = |name: &str| PackageEntry {
            kind: "application",
            name: name.to_string(),
            version: Some("1.0".to_string()),
            publisher: None,
            install_date: None,
            install_location: None,
            source: "registry_uninstall",
        };
        let mut entries = vec![make("App"), make("app"), make("Other")];
        sort_and_dedup(&mut entries);
        assert_eq!(entries.len(), 2, "{entries:?}");
    }

    /// 真机：至少能采到一条应用，且系统版本记录带 build 数字。
    #[test]
    fn live_collection_finds_apps_and_os_build() {
        let entries = collect();
        let os = entries
            .iter()
            .find(|entry| entry.kind == "os")
            .expect("Windows 上必须有系统版本记录");
        let version = os.version.as_deref().unwrap_or_default();
        assert!(
            version.chars().any(|ch| ch.is_ascii_digit()),
            "系统版本里应带 build 数字：{version}"
        );
        if entries.len() <= 1 {
            eprintln!("skip: 本机 Uninstall 下没有可显示的软件（或不可读）");
            return;
        }
        for entry in &entries {
            assert!(["application", "os"].contains(&entry.kind));
            assert!(!entry.name.is_empty());
            if let Some(location) = &entry.install_location {
                assert!(location.chars().count() <= MAX_LOCATION_CHARS + 1);
            }
        }
    }
}

//! Windows 自启动采集（`autostart` 面的实现）。
//!
//! 只看**开机自启**的四类落点，全部只读、不碰文件内容：
//!
//! | 来源 | 位置 | 为什么值得看 |
//! |---|---|---|
//! | `registry_run` / `registry_runonce` | `HKLM/HKCU\…\CurrentVersion\Run(Once)`（含 WOW6432Node） | 最经典的持久化点，一行值就能拉起任意程序 |
//! | `startup_folder` | 用户/公共「启动」文件夹 | 丢一个快捷方式即可，不需要注册表权限 |
//! | `service` | 服务（`start_type` = boot/system/auto） | 服务自启最"合法"，也最常被滥用 |
//! | `scheduled_task` | `%SystemRoot%\System32\Tasks` 下的 XML | 计划任务能带触发器/权限，比 Run 键更隐蔽 |
//!
//! 计划任务特意**不解析 `schtasks` 的 CSV**：列名随系统语言变，中文机上字段就对不上。
//! 直接读任务目录里的 XML（`<Command>` / `<Arguments>` / `<UserId>` / `<Enabled>`），
//! 与语言无关；读不到（非管理员被 ACL 拦）时按"看不见"记，不猜。

use std::io;
use std::path::{Path, PathBuf};

use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, REG_SZ, RegCloseKey, RegEnumValueW,
    RegOpenKeyExW,
};

use super::service_windows::list_services;

/// 一条自启动项（平台无关的中间形态，便于单测）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AutostartEntry {
    /// `registry_run` / `registry_runonce` / `startup_folder` / `service` / `scheduled_task`
    pub source: &'static str,
    pub name: String,
    /// 命令行（或服务的可执行路径、快捷方式的文件名）。
    pub command: String,
    /// 跑它的账户（服务账户 / 计划任务 UserId）。
    pub account: Option<String>,
    /// `Some(false)` = 明确被禁用（如服务 `disabled`、任务 `<Enabled>false</Enabled>`）。
    pub enabled: Option<bool>,
}

/// 命令行的最大保留长度：够看清"跑的是什么"，又不至于把一条自启动项变成几 KB。
const MAX_COMMAND_CHARS: usize = 512;

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// 采集全部自启动项（失败的部分跳过，不整体失败）。
pub(crate) fn collect() -> Vec<AutostartEntry> {
    let mut entries = Vec::new();
    entries.extend(registry_runs());
    entries.extend(startup_folders());
    entries.extend(auto_services());
    entries.extend(scheduled_tasks());
    sort_and_dedup(&mut entries);
    entries
}

/// 稳定排序 + 去重：同一轮里同一个自启动项可能被多条路径采到（例如服务的可执行路径
/// 与注册表 Run 都指向 svchost）。排序键 (name, source) 保证多次采集顺序一致，
/// 前端 diff 才不会有噪声。
fn sort_and_dedup(entries: &mut Vec<AutostartEntry>) {
    entries.sort_by(|left, right| {
        (left.name.as_str(), left.source).cmp(&(right.name.as_str(), right.source))
    });
    entries.dedup();
}

/// 注册表 Run / RunOnce（四个视角 + 32 位重定向）。
fn registry_runs() -> Vec<AutostartEntry> {
    const RUN: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
    const RUN_ONCE: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce";
    const RUN_WOW: &str = r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run";
    const RUN_ONCE_WOW: &str = r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce";

    let targets: [(HKEY, &str, &'static str); 6] = [
        (HKEY_LOCAL_MACHINE, RUN, "registry_run"),
        (HKEY_LOCAL_MACHINE, RUN_ONCE, "registry_runonce"),
        (HKEY_LOCAL_MACHINE, RUN_WOW, "registry_run"),
        (HKEY_LOCAL_MACHINE, RUN_ONCE_WOW, "registry_runonce"),
        (HKEY_CURRENT_USER, RUN, "registry_run"),
        (HKEY_CURRENT_USER, RUN_ONCE, "registry_runonce"),
    ];

    let mut entries = Vec::new();
    for (root, subkey, source) in targets {
        for (name, command) in enum_string_values(root, subkey) {
            entries.push(AutostartEntry {
                source,
                name,
                command: truncate_command(&command),
                account: None,
                enabled: None,
            });
        }
    }
    entries
}

/// 「启动」文件夹里的快捷方式/程序。
fn startup_folders() -> Vec<AutostartEntry> {
    let mut folders: Vec<PathBuf> = Vec::new();
    if let Some(program_data) = std::env::var_os("ProgramData") {
        folders.push(
            PathBuf::from(program_data).join(r"Microsoft\Windows\Start Menu\Programs\StartUp"),
        );
    }
    if let Some(app_data) = std::env::var_os("APPDATA") {
        folders
            .push(PathBuf::from(app_data).join(r"Microsoft\Windows\Start Menu\Programs\Startup"));
    }

    let mut entries = Vec::new();
    for folder in folders {
        let Ok(read_dir) = std::fs::read_dir(&folder) else {
            continue; // 没有这个目录 / 无权读：跳过，不编造
        };
        for item in read_dir.flatten() {
            let name = item.file_name().to_string_lossy().to_string();
            // `desktop.ini` 是 Windows 自己放的，不是自启动项
            if name.eq_ignore_ascii_case("desktop.ini") {
                continue;
            }
            entries.push(AutostartEntry {
                source: "startup_folder",
                name,
                command: folder.display().to_string(),
                account: None,
                enabled: None,
            });
        }
    }
    entries
}

/// 自启服务：`start_type` 是 boot/system/auto 的那些（`disabled` 不算自启，但**要标出来**）。
fn auto_services() -> Vec<AutostartEntry> {
    let Ok(services) = list_services() else {
        return Vec::new();
    };
    services
        .into_iter()
        .filter(|service| {
            matches!(
                service.start_type,
                Some("boot") | Some("system") | Some("auto") | Some("disabled")
            )
        })
        .map(|service| AutostartEntry {
            source: "service",
            name: service.name,
            command: service
                .executable_path
                .as_deref()
                .map(truncate_command)
                .unwrap_or_default(),
            account: service.account,
            // 服务被禁用 = 明确不自启；这里给 false，而不是省略
            enabled: Some(service.start_type != Some("disabled")),
        })
        .collect()
}

/// 计划任务：读 `%SystemRoot%\System32\Tasks` 下的 XML。
///
/// 只取"开机/登录会触发"的那一类不好从 XML 里精确判定（触发器结构复杂），
/// 因此**全部任务**都收进来，并用 `enabled` 标出明确禁用的——宁可多报，不漏报；
/// 页面上按 `autostart.source = scheduled_task` 过滤即可。
fn scheduled_tasks() -> Vec<AutostartEntry> {
    let root = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
        .join(r"System32\Tasks");

    let mut entries = Vec::new();
    collect_task_files(&root, &root, 0, &mut entries);
    entries
}

fn collect_task_files(root: &Path, dir: &Path, depth: usize, entries: &mut Vec<AutostartEntry>) {
    // 任务目录按子目录组织，最多往下走 4 层，防止异常结构把递归拖死
    if depth > 4 {
        return;
    }
    let Ok(read_dir) = std::fs::read_dir(dir) else {
        return; // 非管理员常被 ACL 拦：跳过，不编造
    };
    for item in read_dir.flatten() {
        let path = item.path();
        if path.is_dir() {
            collect_task_files(root, &path, depth + 1, entries);
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        if let Some(entry) = parse_task_xml(root, &path, &text) {
            entries.push(entry);
        }
    }
}

/// 从任务 XML 里取名字/命令/账户/是否启用。
fn parse_task_xml(root: &Path, path: &Path, text: &str) -> Option<AutostartEntry> {
    let command = xml_tag(text, "Command").unwrap_or_default();
    let arguments = xml_tag(text, "Arguments").unwrap_or_default();
    if command.is_empty() {
        return None;
    }
    let command_line = if arguments.is_empty() {
        command
    } else {
        format!("{command} {arguments}")
    };
    // 任务名 = 相对 Tasks 目录的路径（去掉 .xml），与 schtasks 的显示名一致
    let name = path
        .strip_prefix(root)
        .ok()
        .map(|relative| relative.with_extension(""))
        .map(|relative| relative.display().to_string())
        .unwrap_or_else(|| path.display().to_string());
    Some(AutostartEntry {
        source: "scheduled_task",
        name: name.replace('\\', "/"),
        command: truncate_command(&command_line),
        account: xml_tag(text, "UserId"),
        enabled: xml_tag(text, "Enabled").map(|value| !value.eq_ignore_ascii_case("false")),
    })
}

/// 取第一个 `<tag>…</tag>` 的文本（任务 XML 结构简单，不引 XML 库）。
fn xml_tag(text: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = text.find(&open)? + open.len();
    let end = text[start..].find(&close)? + start;
    let value = text[start..end].trim();
    (!value.is_empty()).then(|| value.to_string())
}

/// 枚举一个注册表键下的字符串值（`REG_SZ` / `REG_EXPAND_SZ`）。
fn enum_string_values(root: HKEY, subkey: &str) -> Vec<(String, String)> {
    let subkey = wide(subkey);
    let mut handle: HKEY = std::ptr::null_mut();
    let status = unsafe { RegOpenKeyExW(root, subkey.as_ptr(), 0, KEY_READ, &mut handle) };
    if status != ERROR_SUCCESS {
        return Vec::new();
    }

    let mut values = Vec::new();
    let mut index: u32 = 0;
    loop {
        let mut name = [0u16; 512];
        let mut name_len = name.len() as u32;
        let mut data = [0u8; 4096];
        let mut data_len = data.len() as u32;
        let mut value_type: u32 = 0;
        let status = unsafe {
            RegEnumValueW(
                handle,
                index,
                name.as_mut_ptr(),
                &mut name_len,
                std::ptr::null_mut(),
                &mut value_type,
                data.as_mut_ptr(),
                &mut data_len,
            )
        };
        if status == ERROR_NO_MORE_ITEMS {
            break;
        }
        if status == ERROR_MORE_DATA {
            // 单个值超缓冲：跳过它继续枚举，不能因为一条超长命令丢掉后面所有自启项
            index += 1;
            continue;
        }
        if status != ERROR_SUCCESS {
            break;
        }
        index += 1;
        // 只认字符串值：REG_SZ = 1、REG_EXPAND_SZ = 2（两者都按宽字符串读）
        const REG_EXPAND_SZ: u32 = 2;
        if value_type != REG_SZ && value_type != REG_EXPAND_SZ {
            continue;
        }
        let value_name = String::from_utf16_lossy(&name[..name_len as usize]);
        let units: Vec<u16> = data[..data_len as usize]
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        let end = units
            .iter()
            .position(|unit| *unit == 0)
            .unwrap_or(units.len());
        let value = String::from_utf16_lossy(&units[..end]);
        if value_name.is_empty() || value.is_empty() {
            continue; // 默认值/空值不是自启动项
        }
        values.push((value_name, value));
    }
    unsafe { RegCloseKey(handle) };
    values
}

fn truncate_command(command: &str) -> String {
    let trimmed = command.trim();
    if trimmed.chars().count() <= MAX_COMMAND_CHARS {
        return trimmed.to_string();
    }
    let mut truncated: String = trimmed.chars().take(MAX_COMMAND_CHARS).collect();
    truncated.push('…');
    truncated
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn task_xml_yields_command_account_and_enabled() {
        let xml = r#"<Task><RegistrationInfo><UserId>S-1-5-21-1</UserId></RegistrationInfo>
<Actions><Exec><Command>C:\Windows\System32\cmd.exe</Command><Arguments>/c echo hi</Arguments></Exec></Actions>
<Settings><Enabled>false</Enabled></Settings></Task>"#;
        let entry = parse_task_xml(
            Path::new(r"C:\Windows\System32\Tasks"),
            Path::new(r"C:\Windows\System32\Tasks\Microsoft\Evil"),
            xml,
        )
        .expect("task parsed");
        assert_eq!(entry.source, "scheduled_task");
        assert_eq!(entry.name, "Microsoft/Evil");
        assert_eq!(entry.command, r"C:\Windows\System32\cmd.exe /c echo hi");
        assert_eq!(entry.account.as_deref(), Some("S-1-5-21-1"));
        assert_eq!(entry.enabled, Some(false));
    }

    /// 没有 `<Command>` 的 XML（目录/settings 之类）不算自启动项。
    #[test]
    fn task_xml_without_command_is_skipped() {
        assert!(
            parse_task_xml(
                Path::new(r"C:\T"),
                Path::new(r"C:\T\Empty"),
                "<Task><Settings/></Task>"
            )
            .is_none()
        );
    }

    #[test]
    fn commands_are_truncated_without_breaking_utf8() {
        let long = "a".repeat(MAX_COMMAND_CHARS + 50);
        let truncated = truncate_command(&long);
        assert_eq!(truncated.chars().count(), MAX_COMMAND_CHARS + 1);
        assert!(truncated.ends_with('…'));

        let short = "  C:\\Windows\\notepad.exe  ";
        assert_eq!(truncate_command(short), r"C:\Windows\notepad.exe");
    }

    /// 排序去重要可重复：两次采集（同一批事实）必须给出同一顺序、且不重复。
    #[test]
    fn sorting_is_deterministic_and_dedupes() {
        let make = |name: &str, source: &'static str| AutostartEntry {
            source,
            name: name.to_string(),
            command: "cmd".to_string(),
            account: None,
            enabled: None,
        };
        let mut entries = vec![
            make("b", "registry_run"),
            make("a", "service"),
            make("a", "service"),
            make("a", "registry_run"),
        ];
        sort_and_dedup(&mut entries);
        let keys: Vec<(&str, &str)> = entries
            .iter()
            .map(|entry| (entry.name.as_str(), entry.source))
            .collect();
        assert_eq!(
            keys,
            vec![
                ("a", "registry_run"),
                ("a", "service"),
                ("b", "registry_run")
            ]
        );
    }

    /// XML 里的空白要吃掉；带属性的标签不解析（任务 XML 的这些标签不带属性）。
    #[test]
    fn xml_tag_trims_and_ignores_attribute_decode() {
        assert_eq!(
            xml_tag("<Enabled> false </Enabled>", "Enabled").as_deref(),
            Some("false")
        );
        assert!(xml_tag("<Command x=\"1\">cmd</Command>", "Command").is_none());
        assert!(xml_tag("<Settings/>", "Command").is_none());
    }

    /// 截断边界：等于上限不截断，超一个字符才截断并加省略号。
    #[test]
    fn truncate_boundary_is_exact() {
        let exact = "x".repeat(MAX_COMMAND_CHARS);
        assert_eq!(truncate_command(&exact), exact);

        let over = "x".repeat(MAX_COMMAND_CHARS + 1);
        let truncated = truncate_command(&over);
        assert_eq!(truncated.chars().count(), MAX_COMMAND_CHARS + 1);
        assert!(truncated.ends_with('…'));
    }

    /// 真机·回归：枚举遇到**非字符串值**要跳过它，但**不能跳过后面的值**。
    ///
    /// 这条锁的是一个真实缺陷：早期实现里"跳过非字符串"与"下一个索引"各加了一次，
    /// 于是一条 REG_DWORD 会把紧随其后的自启项一起吞掉——正是"静默漏采"。
    #[test]
    fn registry_enumeration_skips_non_string_values_without_losing_the_rest() {
        use windows_sys::Win32::System::Registry::{
            HKEY, KEY_ALL_ACCESS, REG_DWORD, REG_SZ, RegCloseKey, RegCreateKeyExW, RegDeleteTreeW,
            RegSetValueExW,
        };

        let subkey = format!(r"Software\wist-agentd-tests\enum-{}", std::process::id());
        let subkey_w = wide(&subkey);
        let mut handle: HKEY = std::ptr::null_mut();
        let created = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                subkey_w.as_ptr(),
                0,
                std::ptr::null(),
                0,
                KEY_ALL_ACCESS,
                std::ptr::null(),
                &mut handle,
                std::ptr::null_mut(),
            )
        };
        if created != ERROR_SUCCESS {
            eprintln!("skip: 无法在 HKCU 下建测试键（可能被策略禁止）");
            return;
        }

        let mut set_string = |name: &str, value: &str| {
            let name_w = wide(name);
            let bytes: Vec<u8> = value
                .encode_utf16()
                .chain(std::iter::once(0))
                .flat_map(|unit| unit.to_le_bytes())
                .collect();
            unsafe {
                RegSetValueExW(
                    handle,
                    name_w.as_ptr(),
                    0,
                    REG_SZ,
                    bytes.as_ptr(),
                    bytes.len() as u32,
                );
            }
        };
        set_string("A", "a.exe");
        let dword_name = wide("B");
        let dword = 7u32;
        unsafe {
            RegSetValueExW(
                handle,
                dword_name.as_ptr(),
                0,
                REG_DWORD,
                &dword as *const u32 as *const u8,
                4,
            );
        }
        set_string("C", "c.exe");
        unsafe { RegCloseKey(handle) };

        let values = enum_string_values(HKEY_CURRENT_USER, &subkey);
        let names: Vec<&str> = values.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(
            names,
            vec!["A", "C"],
            "DWORD 后面的字符串值不能丢：{names:?}"
        );

        let cleanup = wide(&subkey);
        unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, cleanup.as_ptr()) };
    }

    /// 真机：Run 键 / 服务 / 启动文件夹至少能采到一些东西，且来源与名字都不为空。
    #[test]
    fn live_collection_finds_real_autostart_entries() {
        let entries = collect();
        assert!(
            !entries.is_empty(),
            "Windows 上至少应有自启服务（auto/boot/system）"
        );
        for entry in &entries {
            assert!(!entry.name.is_empty(), "{entry:?} 名字为空");
            assert!(
                [
                    "registry_run",
                    "registry_runonce",
                    "startup_folder",
                    "service",
                    "scheduled_task"
                ]
                .contains(&entry.source),
                "{entry:?} 来源不是稳定 token"
            );
            assert!(
                entry.command.chars().count() <= MAX_COMMAND_CHARS + 1,
                "{entry:?} 命令行没有截断"
            );
        }
        // 服务的自启是 Windows 的固有事实：至少能看见一条
        assert!(
            entries.iter().any(|entry| entry.source == "service"),
            "自启服务一条都没采到，采集路径可能整个失效了"
        );
    }
}

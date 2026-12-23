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
//! | `ifeo` | IFEO 的 `Debugger` 值 | 调试器劫持：启动目标进程时实际执行 Debugger |
//!
//! 计划任务特意**不解析 `schtasks` 的 CSV**：列名随系统语言变，中文机上字段就对不上。
//! 直接读任务目录里的 XML（`<Command>` / `<Arguments>` / `<UserId>` / `<Enabled>`），
//! 与语言无关；读不到（非管理员被 ACL 拦）时按"看不见"记，不猜。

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
    /// `registry_run` / `registry_runonce` / `startup_folder` / `service` / `scheduled_task` / `ifeo`
    pub source: &'static str,
    pub name: String,
    /// 命令行（或服务的可执行路径、快捷方式的文件名）。
    pub command: String,
    /// 跑它的账户（服务账户 / 计划任务 UserId）。
    pub account: Option<String>,
    /// `Some(false)` = 明确被禁用（如服务 `disabled`、任务 `<Enabled>false</Enabled>`）。
    pub enabled: Option<bool>,
    /// Startup 文件夹里的 `.lnk`：解析出的本地目标 / 参数 / 工作目录。
    /// 非快捷方式或非启动文件夹项为 None。
    pub shortcut_target: Option<String>,
    pub shortcut_arguments: Option<String>,
    pub shortcut_working_dir: Option<String>,
    /// `.lnk` 读取/解析失败时的稳定原因 token（`unreadable` / `invalid_shell_link`）。
    pub shortcut_unobserved: Option<&'static str>,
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
    entries.extend(ifeo_debuggers());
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
                shortcut_target: None,
                shortcut_arguments: None,
                shortcut_working_dir: None,
                shortcut_unobserved: None,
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
            let path = item.path();
            if !path.is_file() {
                continue;
            }
            let name = item.file_name().to_string_lossy().to_string();
            // `desktop.ini` 是 Windows 自己放的，不是自启动项
            if name.eq_ignore_ascii_case("desktop.ini") {
                continue;
            }
            let mut entry = AutostartEntry {
                source: "startup_folder",
                name,
                command: path.display().to_string(),
                account: None,
                enabled: None,
                shortcut_target: None,
                shortcut_arguments: None,
                shortcut_working_dir: None,
                shortcut_unobserved: None,
            };
            if path
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("lnk"))
            {
                match read_lnk_details(&path) {
                    Ok(details) => {
                        // 只有目标解析成功才用「目标 + 参数」替换原始 .lnk 路径；
                        // 目标缺失时保留 .lnk 路径，不能只剩参数而掩盖 unresolved。
                        if let Some(target) = &details.target {
                            let mut command = target.clone();
                            if let Some(args) = &details.arguments {
                                command.push(' ');
                                command.push_str(args);
                            }
                            entry.command = truncate_command(&command);
                        }
                        entry.shortcut_target = details.target;
                        entry.shortcut_arguments = details.arguments;
                        entry.shortcut_working_dir = details.working_dir;
                        if entry.shortcut_target.is_none() {
                            entry.shortcut_unobserved = Some("target_unresolved");
                        }
                    }
                    Err(reason) => entry.shortcut_unobserved = Some(reason),
                }
            }
            entries.push(entry);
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
            shortcut_target: None,
            shortcut_arguments: None,
            shortcut_working_dir: None,
            shortcut_unobserved: None,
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
        shortcut_target: None,
        shortcut_arguments: None,
        shortcut_working_dir: None,
        shortcut_unobserved: None,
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

const LNK_CLSID: [u8; 16] = [
    0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
];

#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct LnkDetails {
    target: Option<String>,
    arguments: Option<String>,
    working_dir: Option<String>,
}

fn read_lnk_details(path: &Path) -> Result<LnkDetails, &'static str> {
    let metadata = std::fs::metadata(path).map_err(|_| "unreadable")?;
    if metadata.len() > 2 * 1024 * 1024 {
        return Err("invalid_shell_link");
    }
    let bytes = std::fs::read(path).map_err(|_| "unreadable")?;
    parse_lnk_bytes(&bytes)
}

fn lnk_u16(data: &[u8], offset: usize) -> Option<u16> {
    let bytes: [u8; 2] = data.get(offset..offset + 2)?.try_into().ok()?;
    Some(u16::from_le_bytes(bytes))
}

fn lnk_u32(data: &[u8], offset: usize) -> Option<u32> {
    let bytes: [u8; 4] = data.get(offset..offset + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

/// `.lnk` 的 ANSI 字段按系统默认代码页（MS-SHLLINK），不是 UTF-8。
/// 在中文 Windows（CP936）上必须用 `MultiByteToWideChar(CP_ACP)`，否则合法的
/// GBK 目标/参数/工作目录会被解成 U+FFFD。转换失败返回 None，由上层标 unobserved。
fn ansi_bytes_to_string(bytes: &[u8]) -> Option<String> {
    use windows_sys::Win32::Globalization::{CP_ACP, MultiByteToWideChar};

    if bytes.is_empty() {
        return Some(String::new());
    }
    let length = i32::try_from(bytes.len()).ok()?;
    // SAFETY: bytes 指针/长度有效；第一次查询所需 UTF-16 单元数不写输出。
    let needed =
        unsafe { MultiByteToWideChar(CP_ACP, 0, bytes.as_ptr(), length, std::ptr::null_mut(), 0) };
    if needed <= 0 {
        return None;
    }
    let mut wide = vec![0u16; needed as usize];
    // SAFETY: wide 容量由 API 第一次调用给出，输入仍为同一有效字节切片。
    let written = unsafe {
        MultiByteToWideChar(CP_ACP, 0, bytes.as_ptr(), length, wide.as_mut_ptr(), needed)
    };
    if written <= 0 {
        return None;
    }
    Some(String::from_utf16_lossy(&wide[..written as usize]))
}

fn lnk_c_string(data: &[u8], offset: usize) -> Option<String> {
    let tail = data.get(offset..)?;
    let end = tail.iter().position(|byte| *byte == 0)?;
    let text = ansi_bytes_to_string(&tail[..end])?.trim().to_string();
    (!text.is_empty()).then_some(text)
}

/// LinkInfo 块内的 UTF-16LE NUL 结尾字符串（`LocalBasePathOffsetUnicode` 等）。
fn lnk_utf16_string(data: &[u8], offset: usize) -> Option<String> {
    let tail = data.get(offset..)?;
    let mut units = Vec::new();
    for pair in tail.chunks_exact(2) {
        let unit = u16::from_le_bytes([pair[0], pair[1]]);
        if unit == 0 {
            break;
        }
        units.push(unit);
    }
    if units.is_empty() {
        return None;
    }
    let text = String::from_utf16_lossy(&units).trim().to_string();
    (!text.is_empty()).then_some(text)
}

fn append_link_info_suffix(base: String, suffix: Option<String>) -> String {
    let Some(suffix) = suffix else {
        return base;
    };
    if suffix.is_empty() {
        return base;
    }
    // MS-SHLLINK：CommonPathSuffix 是追加到 LocalBasePath 的字符串，不做路径
    // 规范化、不去重、不补分隔符。证据层保留文件写明的字面拼接结果。
    format!("{base}{suffix}")
}

fn read_lnk_optional_string(
    data: &[u8],
    offset: &mut usize,
    unicode: bool,
) -> Result<String, &'static str> {
    let count = lnk_u16(data, *offset).ok_or("invalid_shell_link")? as usize;
    *offset += 2;
    if unicode {
        let bytes = count.checked_mul(2).ok_or("invalid_shell_link")?;
        let slice = data
            .get(*offset..offset.checked_add(bytes).ok_or("invalid_shell_link")?)
            .ok_or("invalid_shell_link")?;
        let units: Vec<u16> = slice
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        *offset += bytes;
        Ok(String::from_utf16_lossy(&units)
            .trim_end_matches('\0')
            .to_string())
    } else {
        let slice = data
            .get(*offset..offset.checked_add(count).ok_or("invalid_shell_link")?)
            .ok_or("invalid_shell_link")?;
        *offset += count;
        let decoded = ansi_bytes_to_string(slice).ok_or("invalid_shell_link")?;
        Ok(decoded.trim_end_matches('\0').to_string())
    }
}

/// 从 LinkInfo 块里取本地目标；优先 header >= 0x24 时的 Unicode 路径（中文 Windows
/// 上 ANSI 字段可能是 GBK，不能按 UTF-8 读数），否则退回 ANSI。
fn parse_lnk_link_info_target(block: &[u8]) -> Option<String> {
    let header_size = lnk_u32(block, 4)?;
    let flags = lnk_u32(block, 8)?;
    let volume_id_offset = lnk_u32(block, 12)? as usize;
    let local_base_path_offset = lnk_u32(block, 16)? as usize;
    if header_size < 0x1c || block.len() < header_size as usize {
        return None;
    }
    let _ = volume_id_offset;
    // VolumeIDAndLocalBasePath（bit 0）：本地路径在这个块内，相对块起点寻址。
    if flags & 0x1 == 0 {
        return None;
    }

    let suffix_offset_ansi = lnk_u32(block, 24).unwrap_or(0) as usize;
    let suffix_ansi = (suffix_offset_ansi != 0)
        .then(|| lnk_c_string(block, suffix_offset_ansi))
        .flatten();
    if header_size >= 0x24 {
        let local_base_path_unicode = lnk_u32(block, 28).unwrap_or(0) as usize;
        let suffix_offset_unicode = lnk_u32(block, 32).unwrap_or(0) as usize;
        if local_base_path_unicode != 0
            && local_base_path_unicode < block.len()
            && let Some(base) = lnk_utf16_string(block, local_base_path_unicode)
        {
            let suffix = (suffix_offset_unicode != 0)
                .then(|| lnk_utf16_string(block, suffix_offset_unicode))
                .flatten();
            return Some(append_link_info_suffix(base, suffix));
        }
    }
    if local_base_path_offset < block.len() {
        if let Some(base) = lnk_c_string(block, local_base_path_offset) {
            return Some(append_link_info_suffix(base, suffix_ansi));
        }
    }
    None
}

/// 最小只读 `.lnk`（MS-SHLLINK）解析：本地目标、参数、工作目录。
///
/// 不执行、不创建任何 COM 对象；只读磁盘上已有的文件。解析失败返回稳定 token，
/// 调用方必须把它写进 `shortcut_unobserved`，而不是假装快捷方式没有目标。
fn parse_lnk_bytes(data: &[u8]) -> Result<LnkDetails, &'static str> {
    if data.len() < 0x4c
        || lnk_u32(data, 0) != Some(0x4c)
        || data.get(4..20) != Some(LNK_CLSID.as_slice())
    {
        return Err("invalid_shell_link");
    }
    let flags = lnk_u32(data, 20).ok_or("invalid_shell_link")?;
    let unicode = flags & 0x80 != 0;
    let mut offset = 0x4cusize;

    if flags & 0x1 != 0 {
        let id_list_size = lnk_u16(data, offset).ok_or("invalid_shell_link")? as usize;
        offset = offset
            .checked_add(2)
            .and_then(|value| value.checked_add(id_list_size))
            .filter(|end| *end <= data.len())
            .ok_or("invalid_shell_link")?;
    }

    let mut link_info_target = None;
    let mut has_network_link_info = false;
    if flags & 0x2 != 0 {
        let info_size = lnk_u32(data, offset).ok_or("invalid_shell_link")? as usize;
        if info_size < 4 {
            return Err("invalid_shell_link");
        }
        let end = offset.checked_add(info_size).ok_or("invalid_shell_link")?;
        let block = data.get(offset..end).ok_or("invalid_shell_link")?;
        has_network_link_info = lnk_u32(block, 8).is_some_and(|info_flags| info_flags & 0x2 != 0);
        link_info_target = parse_lnk_link_info_target(block);
        offset = end;
    }

    let mut read_if_present =
        |flag: u32, offset: &mut usize| -> Result<Option<String>, &'static str> {
            if flags & flag == 0 {
                return Ok(None);
            }
            let text = read_lnk_optional_string(data, offset, unicode)?;
            Ok((!text.is_empty()).then_some(text))
        };
    let _name = read_if_present(0x4, &mut offset)?;
    let relative_path = read_if_present(0x8, &mut offset)?;
    let working_dir = read_if_present(0x10, &mut offset)?;
    let arguments = read_if_present(0x20, &mut offset)?;
    let _icon_location = read_if_present(0x40, &mut offset)?;

    // ANSI LinkInfo 在中文路径上可能出现 U+FFFD；此时若有未损坏的 relative_path 就优先它。
    let target = match link_info_target {
        Some(info) if info.contains('\u{FFFD}') => relative_path
            .clone()
            .filter(|path| !path.contains('\u{FFFD}'))
            .or(Some(info)),
        Some(info) => Some(info),
        // 规范允许 LinkInfo 只带 CommonNetworkRelativeLink（bit 2）；我们没有解析网络路径，
        // 不能把 relative_path 冒充为已解析的本地目标。留 None -> target_unresolved。
        None if has_network_link_info => None,
        None => relative_path,
    };
    Ok(LnkDetails {
        target,
        arguments,
        working_dir,
    })
}

/// 枚举注册表子键名（用于 IFEO 的每个映像选项）。
fn enum_subkeys(root: HKEY, subkey: &str) -> Vec<String> {
    use windows_sys::Win32::System::Registry::RegEnumKeyExW;

    let subkey = wide(subkey);
    let mut handle: HKEY = std::ptr::null_mut();
    // SAFETY: handle 是指向本栈的有效输出变量。
    let status = unsafe { RegOpenKeyExW(root, subkey.as_ptr(), 0, KEY_READ, &mut handle) };
    if status != ERROR_SUCCESS {
        return Vec::new();
    }
    let mut names = Vec::new();
    let mut index: u32 = 0;
    loop {
        let mut name = [0u16; 1024];
        let mut name_len = name.len() as u32;
        // SAFETY: 缓冲区与长度由本栈持有；可选输出（class/time）传空。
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
        if status == ERROR_NO_MORE_ITEMS || status != ERROR_SUCCESS {
            break;
        }
        index += 1;
        let text = String::from_utf16_lossy(&name[..name_len as usize]);
        if !text.is_empty() {
            names.push(text);
        }
    }
    // SAFETY: handle 由 RegOpenKeyExW 成功打开。
    unsafe { RegCloseKey(handle) };
    names
}

fn reg_query_string(root: HKEY, subkey: &str, value: &str) -> Option<String> {
    use windows_sys::Win32::System::Registry::{RRF_RT_REG_SZ, RegGetValueW};

    let subkey = wide(subkey);
    let value = wide(value);
    let mut buffer = [0u16; 1024];
    let mut size = (buffer.len() * 2) as u32;
    // SAFETY: 输出缓冲区在栈上，大小以字节数传入。
    let status = unsafe {
        RegGetValueW(
            root,
            subkey.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_SZ,
            std::ptr::null_mut(),
            buffer.as_mut_ptr().cast(),
            &mut size,
        )
    };
    if status != 0 {
        return None;
    }
    let len = (size as usize / 2).min(buffer.len());
    let end = buffer[..len]
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(len);
    let text = String::from_utf16_lossy(&buffer[..end]);
    (!text.trim().is_empty()).then(|| text.trim().to_string())
}

/// IFEO `Debugger` 劫持：设置该值后启动映像时实际执行 Debugger 指向的程序。
fn ifeo_debuggers() -> Vec<AutostartEntry> {
    const IFEO_ROOTS: [(&str, HKEY); 2] = [
        (
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
            HKEY_LOCAL_MACHINE,
        ),
        (
            r"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
            HKEY_LOCAL_MACHINE,
        ),
    ];
    let mut entries = Vec::new();
    for (root_path, root) in IFEO_ROOTS {
        for image in enum_subkeys(root, root_path) {
            let subkey = format!(r"{root_path}\{image}");
            if let Some(debugger) = reg_query_string(root, &subkey, "Debugger") {
                entries.push(AutostartEntry {
                    source: "ifeo",
                    name: format!("ifeo:{image}"),
                    command: truncate_command(&debugger),
                    account: None,
                    enabled: Some(true),
                    shortcut_target: None,
                    shortcut_arguments: None,
                    shortcut_working_dir: None,
                    shortcut_unobserved: None,
                });
            }
        }
    }
    entries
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
            shortcut_target: None,
            shortcut_arguments: None,
            shortcut_working_dir: None,
            shortcut_unobserved: None,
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

    fn synthetic_lnk(relative_path: &str, working_dir: &str, arguments: &str) -> Vec<u8> {
        let mut data = vec![0u8; 0x4c];
        data[..4].copy_from_slice(&0x4cu32.to_le_bytes());
        data[4..20].copy_from_slice(&LNK_CLSID);
        // HasRelativePath | HasWorkingDir | HasArguments, ANSI strings.
        data[20..24].copy_from_slice(&(0x8u32 | 0x10 | 0x20).to_le_bytes());
        for text in [relative_path, working_dir, arguments] {
            data.extend_from_slice(&(text.len() as u16).to_le_bytes());
            data.extend_from_slice(text.as_bytes());
        }
        data
    }

    #[test]
    fn shell_link_reads_target_arguments_and_working_directory() {
        let data = synthetic_lnk(
            r"..\..\App\evil.exe",
            r"C:\Users\alice\AppData\Local\Temp",
            "/run --quiet",
        );
        let details = parse_lnk_bytes(&data).expect("valid lnk");
        assert_eq!(details.target.as_deref(), Some(r"..\..\App\evil.exe"));
        assert_eq!(details.arguments.as_deref(), Some("/run --quiet"));
        assert_eq!(
            details.working_dir.as_deref(),
            Some(r"C:\Users\alice\AppData\Local\Temp")
        );
        assert_eq!(
            parse_lnk_bytes(b"not a shell link"),
            Err("invalid_shell_link")
        );
    }

    #[test]
    fn shell_link_rejects_truncated_strings() {
        let mut data = synthetic_lnk("relative.exe", "", "");
        data.truncate(data.len() - 1);
        assert!(parse_lnk_bytes(&data).is_err());
    }

    #[test]
    fn link_info_prefers_unicode_local_path_and_appends_suffix() {
        let base = r"C:\日志\";
        let suffix = "app.exe";
        let base_units: Vec<u16> = base.encode_utf16().chain(std::iter::once(0)).collect();
        let suffix_units: Vec<u16> = suffix.encode_utf16().chain(std::iter::once(0)).collect();
        let header = 0x24usize;
        let base_offset = header as u32;
        let suffix_offset = (header + base_units.len() * 2) as u32;
        let total = header + (base_units.len() + suffix_units.len()) * 2;
        let mut block = vec![0u8; total];
        block[0..4].copy_from_slice(&(total as u32).to_le_bytes());
        block[4..8].copy_from_slice(&(header as u32).to_le_bytes());
        block[8..12].copy_from_slice(&1u32.to_le_bytes()); // VolumeIDAndLocalBasePath
        block[28..32].copy_from_slice(&base_offset.to_le_bytes());
        block[32..36].copy_from_slice(&suffix_offset.to_le_bytes());
        let mut cursor = base_offset as usize;
        for unit in base_units.iter().chain(suffix_units.iter()) {
            block[cursor..cursor + 2].copy_from_slice(&unit.to_le_bytes());
            cursor += 2;
        }
        assert_eq!(
            parse_lnk_link_info_target(&block).as_deref(),
            Some(r"C:\日志\app.exe")
        );
    }

    #[test]
    fn link_info_common_path_suffix_is_always_appended() {
        assert_eq!(
            append_link_info_suffix(r"C:\apps\".to_string(), Some("app.exe".to_string())),
            r"C:\apps\app.exe"
        );
        // 字面拼接：不替文件补 `\`，也不去重。
        assert_eq!(
            append_link_info_suffix(r"C:\apps\app".to_string(), Some("app".to_string())),
            r"C:\apps\appapp"
        );
        assert_eq!(
            append_link_info_suffix("C:\\logs\\".to_string(), Some("app.exe".to_string())),
            r"C:\logs\app.exe"
        );
    }

    #[test]
    fn ansi_link_info_is_decoded_with_the_system_code_page() {
        use windows_sys::Win32::Globalization::GetACP;

        let mut data = vec![0u8; 0x4c];
        data[..4].copy_from_slice(&0x4cu32.to_le_bytes());
        data[4..20].copy_from_slice(&LNK_CLSID);
        data[20..24].copy_from_slice(&(0x2u32 | 0x8).to_le_bytes());

        let header = 0x1cusize;
        let ansi_path: &[u8] = b"C:\\\xB2\xE2\\app.exe\0";
        let local_offset = header as u32;
        let total = header + ansi_path.len();
        let mut info = vec![0u8; total];
        info[0..4].copy_from_slice(&(total as u32).to_le_bytes());
        info[4..8].copy_from_slice(&(header as u32).to_le_bytes());
        info[8..12].copy_from_slice(&1u32.to_le_bytes());
        info[16..20].copy_from_slice(&local_offset.to_le_bytes());
        info[header..].copy_from_slice(ansi_path);
        data.extend_from_slice(&info);
        let relative = r"..\app.exe";
        data.extend_from_slice(&(relative.len() as u16).to_le_bytes());
        data.extend_from_slice(relative.as_bytes());

        let details = parse_lnk_bytes(&data).expect("lnk with ANSI LinkInfo");
        let acp = unsafe { GetACP() };
        if acp == 936 {
            // `C:\测\app.exe` 的 GBK 字节是 B2 E2；能读成中文而不是 U+FFFD。
            assert_eq!(details.target.as_deref(), Some(r"C:\测\app.exe"));
        } else {
            // 其它代码页下同一字节序列含义不同；至少不能退化为 UTF-8 的替换字符。
            assert!(
                details
                    .target
                    .as_deref()
                    .is_some_and(|target| !target.contains('\u{FFFD}')),
                "ACP {acp}: {:?}",
                details.target
            );
        }
    }

    #[test]
    fn network_link_info_is_not_promoted_to_a_local_relative_target() {
        let mut data = vec![0u8; 0x4c];
        data[..4].copy_from_slice(&0x4cu32.to_le_bytes());
        data[4..20].copy_from_slice(&LNK_CLSID);
        data[20..24].copy_from_slice(&(0x2u32 | 0x8).to_le_bytes());

        let header = 0x1cusize;
        let mut info = vec![0u8; header];
        info[0..4].copy_from_slice(&(header as u32).to_le_bytes());
        info[4..8].copy_from_slice(&(header as u32).to_le_bytes());
        info[8..12].copy_from_slice(&0x2u32.to_le_bytes()); // CommonNetworkRelativeLinkAndPathSuffix
        data.extend_from_slice(&info);
        let relative = r"..\app.exe";
        data.extend_from_slice(&(relative.len() as u16).to_le_bytes());
        data.extend_from_slice(relative.as_bytes());

        let details = parse_lnk_bytes(&data).expect("valid link with network LinkInfo");
        assert_eq!(details.target, None, "{details:?}");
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
                    "scheduled_task",
                    "ifeo"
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

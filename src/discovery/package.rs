//! 软件清单面（`package`）：**这台机器上装了什么、补到哪个水平**。
//!
//! 契约里早就有这个面（`DISCOVERY_ASPECTS` 里的 `package`），但 agentd 一直没实现——
//! 办公终端的"资产账单"缺的正是它。本模块只做平台分派与资源成形：
//!
//! - Windows → [`super::package_windows`]（Uninstall 注册表三视角 + Appx + SCM 服务二进制路径 +
//!   运行中进程映像名 + 系统版本/UBR）；
//! - Linux → [`super::library`]（安全相关共享库白名单：`ldconfig -p` 已安装 +
//!   `/proc/*/maps` 运行中加载；**不采全量包清单**）；
//! - macOS → 暂未实现，**明确返回 `unobserved`**（不是空集）。
//!
//! 刷新间隔 1800s：装软件是低频动作，半小时一次足够，也不至于把办公机的 IO 拖起来。

#[cfg(windows)]
use std::collections::BTreeMap;
#[cfg(any(windows, test))]
use std::collections::BTreeSet;

#[cfg(not(target_os = "linux"))]
use wist_contracts::discovery::DiscoveryOrigin;
#[cfg(windows)]
use wist_contracts::discovery::{DiscoveredResource, DiscoveredTarget};
use wist_shared::time::now_rfc3339;

use super::DiscoveryError;
use super::DiscoveryProbe;
use super::DiscoverySourceKind;
use super::ProbeOutput;
#[cfg(not(target_os = "linux"))]
use super::UnobservedSource;
use super::host::default_host_id;

const PACKAGE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(1800);

/// 单次最多上报多少条软件明细。
///
/// 上限存在的理由：DSNAP 是数据面的大包，不能无界；但 200 条对办公机不够
/// （Win32 + Appx + KB 很容易超过，且 2026-12 起旧的 `investigate packages` 分页题已退役，
/// 发现面是唯一入口）——2026-12-20 提到 **1000**。
/// **摘要（digest+count）永远完整**，明细按上限截断并标 `truncated`——
/// 客户看到的是"我知道有 1200 条，这里列了 1000 条"，而不是一份看起来完整、其实被截掉的清单。
#[cfg(any(windows, target_os = "linux", test))]
#[cfg_attr(not(any(windows, target_os = "linux")), allow(dead_code))]
pub(crate) const MAX_PACKAGE_RESOURCES: usize = 1000;

/// 这条安装记录是否属于服务器软件白名单。
///
/// 白名单来自知识库 `server-software.toml`（经网关 `POST /api/v1/agent/knowledge-tables:poll`
/// 下发，见 `control::pattern_table`）；拿不到时用代码内置最小集。
/// `os` / `os_update` 不是第三方软件，但属于「软件与补丁」面的补丁证据，**始终保留**；
/// `application` / `appx` 仅名字命中白名单才保留；没命中则丢弃（调用方计 `package.filtered_out`）。
#[cfg_attr(not(any(windows, target_os = "linux", test)), allow(dead_code))]
pub(crate) fn keep_package_entry(_kind: &str, name: &str, publisher: Option<&str>) -> bool {
    if matches!(_kind, "os" | "os_update") {
        return true;
    }
    let _ = publisher;
    server_software_category(name).is_some()
}

/// 名字是否命中服务器软件白名单。
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub(crate) fn is_server_software(name: &str) -> bool {
    server_software_category(name).is_some()
}

/// 命中则返回类别（`database` / `web` / `finance_erp` …），没命中 `None`。
#[cfg_attr(not(any(windows, target_os = "linux", test)), allow(dead_code))]
pub(crate) fn server_software_category(name: &str) -> Option<String> {
    server_software_product(name).map(|(_, category)| category)
}

/// 命中则返回 `(product_id, category)`，没命中 `None`。
///
/// 匹配规则（与知识库 `server-software.toml` 头部一致）：先查排除项；多词 / 带符号 /
/// 中文写法按子串，纯 ASCII 单词按词边界（避免 `iis` / `java` 误伤无关软件名）；
/// 多个产品同时命中取**匹配位置最靠右**的，同位置取更长 pattern，再按文件顺序。
/// 表里的 pattern 已由 `control::pattern_table` 统一小写。
#[cfg_attr(not(any(windows, target_os = "linux", test)), allow(dead_code))]
pub(crate) fn server_software_product(name: &str) -> Option<(String, String)> {
    let table =
        crate::control::pattern_table::active(&crate::control::pattern_table::SERVER_SOFTWARE);
    let lower = name.trim().to_lowercase();
    if lower.is_empty() {
        return None;
    }
    if table
        .exclude
        .iter()
        .any(|pattern| pattern_match_position(&lower, pattern).is_some())
    {
        return None;
    }
    if table.products.is_empty() {
        // 防御：未经 sanitize 的表只有扁平分类时，回退到按分类匹配。
        return table.categories.iter().find_map(|category| {
            category
                .items
                .iter()
                .find(|pattern| pattern_match_position(&lower, pattern).is_some())
                .map(|pattern| (pattern.clone(), category.id.clone()))
        });
    }
    matching_product(&table, &lower).map(|product| (product.id.clone(), product.category.clone()))
}

/// 在一张已 sanitize 的表里按产品层选一个命中：最靠右 > 更长 > 文件顺序。
fn matching_product<'a>(
    table: &'a crate::control::pattern_table::PatternTable,
    lower: &str,
) -> Option<&'a crate::control::pattern_table::PatternProduct> {
    let mut best: Option<(usize, usize, &crate::control::pattern_table::PatternProduct)> = None;
    for product in &table.products {
        for pattern in &product.patterns {
            let Some(position) = pattern_match_position(lower, pattern) else {
                continue;
            };
            let length = pattern.chars().count();
            let replace = match &best {
                None => true,
                Some((best_position, best_length, _)) => {
                    position > *best_position
                        || (position == *best_position && length > *best_length)
                }
            };
            if replace {
                best = Some((position, length, product));
            }
        }
    }
    best.map(|(_, _, product)| product)
}

/// 返回 pattern 在 `lower` 里最靠右的匹配起点（字节偏移），不命中 `None`。
fn pattern_match_position(lower: &str, pattern: &str) -> Option<usize> {
    if pattern.chars().any(|c| !c.is_ascii_alphanumeric()) {
        // 多词 / 带符号 / 中文写法走子串匹配（`sql server` / `node.js` / `达梦`）。
        return lower.rfind(pattern);
    }
    // 单词走词边界：避免短词（`iis` / `java`）误中无关软件名里的片段。
    // 英文与中文粘连的写法（`TongWeb应用服务器` / `用友U8`）：边界只看 ASCII 字母数字，
    // 中文不算单词字符，所以 `tongweb` 后紧跟中文仍算命中。
    let mut best = None;
    let mut start = 0usize;
    while let Some(relative) = lower[start..].find(pattern) {
        let index = start + relative;
        let end = index + pattern.len();
        let before_ok = lower[..index]
            .chars()
            .next_back()
            .is_none_or(|c| !c.is_ascii_alphanumeric());
        let after_ok = lower[end..]
            .chars()
            .next()
            .is_none_or(|c| !c.is_ascii_alphanumeric());
        if before_ok && after_ok {
            best = Some(index);
        }
        start = end;
    }
    best
}

/// 由 Windows 服务 / 运行中进程推导出的软件条目候选。
#[cfg(any(windows, test))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ExecutableCandidate {
    pub name: String,
    pub install_location: Option<String>,
    /// `windows_service` 或 `process`。
    pub source: &'static str,
}

/// 从 Windows 命令行 / 可执行路径里提取 `(可执行名, 所在目录)`。
///
/// 规则：尊重双引号（`"C:\Program Files\nginx\nginx.exe" -g ...`）；只取 basename
/// 以 `.exe` 结尾的 token —— 包装器命令行里的目标 exe 也会取出（`nssm.exe C:\nginx\nginx.exe`
/// 给出两个），再交给白名单筛选。
pub(crate) fn executable_candidates(command: &str) -> Vec<(String, Option<String>)> {
    let mut out = Vec::new();
    let push = |raw: &str, out: &mut Vec<(String, Option<String>)>| {
        let path = normalize_windows_path(raw);
        let name = path.rsplit('\\').next().unwrap_or(&path).trim();
        if name.is_empty() || !name.to_ascii_lowercase().ends_with(".exe") {
            return;
        }
        if out
            .iter()
            .any(|(existing, _): &(String, Option<String>)| existing.eq_ignore_ascii_case(name))
        {
            return;
        }
        let dir = path
            .rfind('\\')
            .map(|index| path[..index].to_string())
            .filter(|dir| !dir.is_empty());
        out.push((name.to_string(), dir));
    };

    // 未加引号的 Windows 路径常带空格（服务 ImagePath 尤其常见：
    // `C:\Program Files\Microsoft SQL Server\...\SQLAGENT.EXE -i MSSQLSERVER`）。
    // 按空白切会把 `C:\Program` 和 `Files\...\SQLAGENT.EXE` 拆开，得到一个相对路径，
    // 后续 PE / 注册表解析全部落空。这里把连续的未加引号 token 拼回一个路径，
    // 直到遇到 `.exe` 边界。
    let mut pending = String::new();
    for token in split_windows_command_tokens(command) {
        let text = token.text.trim();
        if text.is_empty() || text.starts_with('-') {
            pending.clear();
            continue;
        }
        if token.quoted {
            pending.clear();
            push(text, &mut out);
            continue;
        }
        let starts_new_path = !pending.is_empty() && looks_like_windows_path_start(text);
        if starts_new_path {
            pending.clear();
        }
        if pending.is_empty() {
            if is_exe_token(text) {
                push(text, &mut out);
            } else if looks_like_windows_path_start(text) {
                pending.push_str(text);
            }
            continue;
        }
        pending.push(' ');
        pending.push_str(text);
        if is_exe_token(&pending) {
            push(&pending, &mut out);
            pending.clear();
        } else if pending.len() > 1024 {
            pending.clear();
        }
    }
    out
}

fn is_exe_token(token: &str) -> bool {
    token.trim().to_ascii_lowercase().ends_with(".exe")
}

/// 绝对路径起点（盘符 / UNC / `\??\` 前缀）。普通无路径词不应开启拼接，
/// 否则 `nssm.exe service_name C:\...` 这类命令会把参数和后面的路径粘在一起。
fn looks_like_windows_path_start(token: &str) -> bool {
    token.contains(':')
        || token.starts_with('\\')
        || token.starts_with('/')
        || token.starts_with('%')
}

struct CommandToken {
    text: String,
    quoted: bool,
}

fn split_windows_command_tokens(command: &str) -> Vec<CommandToken> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    let mut token_quoted = false;
    for ch in command.chars() {
        match ch {
            '"' => {
                quoted = !quoted;
                token_quoted = true;
            }
            c if c.is_whitespace() && !quoted => {
                if !current.is_empty() {
                    tokens.push(CommandToken {
                        text: std::mem::take(&mut current),
                        quoted: token_quoted,
                    });
                }
                token_quoted = false;
            }
            c => current.push(c),
        }
    }
    if !current.is_empty() {
        tokens.push(CommandToken {
            text: current,
            quoted: token_quoted,
        });
    }
    tokens
}

fn split_windows_command_line(command: &str) -> Vec<String> {
    split_windows_command_tokens(command)
        .into_iter()
        .map(|token| token.text)
        .collect()
}

fn normalize_windows_path(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('"').trim();
    let trimmed = trimmed
        .strip_prefix(r"\\?\")
        .or_else(|| trimmed.strip_prefix(r"\??\"))
        .unwrap_or(trimmed);
    trimmed.replace('/', "\\")
}

/// 从 Windows 命令行 / 可执行路径里取完整可执行路径（供治理软件身份解析用）。
pub(crate) fn executable_paths_from_command(command: &str) -> Vec<String> {
    executable_candidates(command)
        .into_iter()
        .map(|(name, dir)| match dir {
            Some(dir) => format!("{dir}\\{name}"),
            None => name,
        })
        .collect()
}

/// 从 WinSW 配置 XML 里取 `<executable>` 路径（WinSW 配置在服务 exe 同目录、同名 `.xml`）。
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub(crate) fn winsw_executable_path_from_xml(xml: &str) -> Option<String> {
    let (start, end) = find_tag_ci(xml, "executable")?;
    let raw = xml[start..end].trim().trim_matches('"');
    let decoded = raw
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'");
    let decoded = decoded.trim();
    (!decoded.is_empty()).then(|| decoded.to_string())
}

/// 在 XML 里找 `<tag ...>...</tag>` 内容区间（不区分大小写；不引入 XML 依赖）。
fn find_tag_ci(xml: &str, tag: &str) -> Option<(usize, usize)> {
    let lower = xml.to_ascii_lowercase();
    let open = format!("<{tag}");
    let open_at = lower.find(&open)?;
    let after_open = lower[open_at..].find('>')? + open_at + 1;
    let close = format!("</{tag}>");
    let close_at = lower[after_open..].find(&close)? + after_open;
    (after_open <= close_at).then_some((after_open, close_at))
}

/// 从 Uninstall 注册表字段推安装目录（`InstallLocation` 缺失时的兼容回退）：
/// `InstallLocation` → `DisplayIcon` 去图标索引 → `UninstallString` 首个可执行文件的父目录。
///
/// 拒绝宽目录（盘根 / `Windows` / `System32` / `Program Files` / `ProgramData`）与通用
/// 卸载器（`msiexec.exe` / `rundll32.exe` / `cmd.exe` 等）：按前缀匹配会把这些当成所有
/// 软件的安装目录，比认不出更糟。
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub(crate) fn windows_registry_install_location(
    install_location: Option<&str>,
    display_icon: Option<&str>,
    uninstall_string: Option<&str>,
) -> Option<String> {
    if let Some(location) = install_location
        .map(str::trim)
        .map(|value| value.trim_matches('"').trim())
        .filter(|value| !value.is_empty())
    {
        if !is_broad_install_dir(location) {
            return Some(location.to_string());
        }
    }
    if let Some(icon) = display_icon.and_then(display_icon_path)
        && let Some(dir) = install_dir_from_file_path(&icon)
        && !is_broad_install_dir(&dir)
    {
        return Some(dir);
    }
    let command = uninstall_string.and_then(first_command_path)?;
    if is_generic_uninstaller(&command) {
        return None;
    }
    let dir = install_dir_from_file_path(&command)?;
    (!is_broad_install_dir(&dir)).then_some(dir)
}

fn display_icon_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let unquoted = if let Some(rest) = trimmed.strip_prefix('"') {
        rest.split('"').next().unwrap_or(rest).trim()
    } else {
        trimmed
    };
    if unquoted.is_empty() {
        return None;
    }
    let path = match unquoted.rsplit_once(',') {
        Some((head, tail))
            if !tail.trim().is_empty()
                && tail
                    .trim()
                    .trim_start_matches('-')
                    .chars()
                    .all(|c| c.is_ascii_digit()) =>
        {
            head.trim()
        }
        _ => unquoted,
    };
    let normalized = normalize_windows_path(path);
    (!normalized.is_empty()).then_some(normalized)
}

fn first_command_path(command: &str) -> Option<String> {
    let trimmed = command.trim();
    let first = split_windows_command_line(trimmed).into_iter().next()?;
    let candidate = normalize_windows_path(&first);
    if candidate.contains('\\') && candidate.to_ascii_lowercase().ends_with(".exe") {
        return Some(candidate);
    }
    // 未加引号但路径含空格（`C:\Program Files\App\unins000.exe /S`）：取到第一个 `.exe` 为止。
    let lower = trimmed.to_ascii_lowercase();
    let index = lower.find(".exe")?;
    let end = index + 4;
    let next = trimmed[end..].chars().next();
    if next.is_some_and(|c| !c.is_whitespace() && c != '"' && c != ',') {
        return None;
    }
    let path = normalize_windows_path(trimmed[..end].trim().trim_matches('"'));
    path.contains('\\').then_some(path)
}

fn install_dir_from_file_path(path: &str) -> Option<String> {
    let path = normalize_windows_path(path);
    let trimmed = path.trim_end_matches('\\');
    let index = trimmed.rfind('\\')?;
    let dir = trimmed[..index].trim();
    (!dir.is_empty()).then(|| dir.to_string())
}

fn is_generic_uninstaller(path: &str) -> bool {
    let base = path
        .rsplit('\\')
        .next()
        .unwrap_or(path)
        .to_ascii_lowercase();
    matches!(
        base.as_str(),
        "msiexec.exe"
            | "rundll32.exe"
            | "cmd.exe"
            | "powershell.exe"
            | "pwsh.exe"
            | "wscript.exe"
            | "cscript.exe"
    )
}

fn is_broad_install_dir(path: &str) -> bool {
    let dir = normalize_windows_path(path)
        .trim_end_matches('\\')
        .to_ascii_lowercase();
    if dir.is_empty() || dir.contains('%') {
        return true;
    }
    // 盘根：`c:`（规范化时已去掉尾 `\`）。
    if dir.len() == 2 && dir.ends_with(':') {
        return true;
    }
    // 任意盘符上的系统/公共目录都算宽（不只 C 盘）。
    let rest = if dir.len() > 2 && dir.as_bytes()[1] == b':' {
        &dir[2..]
    } else {
        dir.as_str()
    };
    matches!(
        rest,
        "\\windows"
            | "\\windows\\system32"
            | "\\windows\\syswow64"
            | "\\program files"
            | "\\program files (x86)"
            | "\\program files\\common files"
            | "\\program files (x86)\\common files"
            | "\\programdata"
            | "\\users"
    )
}

/// WinSW 配置路径：`myapp.exe` → `myapp.xml`（与服务 exe 同目录、同名非 `.exe` 后缀）。
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub(crate) fn winsw_config_path(executable: &str) -> String {
    let path = normalize_windows_path(executable);
    let lower = path.to_ascii_lowercase();
    if lower.ends_with(".exe") {
        format!("{}.xml", &path[..path.len() - 4])
    } else {
        format!("{path}.xml")
    }
}

/// `path` 是否落在 `install_location` 目录下（大小写不敏感，按目录边界匹配）。
#[cfg(any(windows, test))]
pub(crate) fn path_is_under_install_location(path: &str, install_location: &str) -> bool {
    let path = normalize_windows_path(path).to_ascii_lowercase();
    let root = normalize_windows_path(install_location)
        .trim_end_matches('\\')
        .to_ascii_lowercase();
    if root.is_empty() {
        return false;
    }
    path == root
        || path
            .strip_prefix(&root)
            .is_some_and(|rest| rest.starts_with('\\'))
}

/// 一条 Windows SCM 服务给软件清单的字段（跨平台单测也构造它）。
#[cfg(any(windows, test))]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ServiceExecutable {
    pub executable_path: Option<String>,
    /// 包装器目标可执行路径（nssm `Parameters\Application` / WinSW XML 解析结果）。
    pub application_path: Option<String>,
    pub display_name: String,
    pub service_name: String,
    /// 服务是否正在运行（运行中的包装器服务由进程来源盖，不再用显示名兜底）。
    pub running: bool,
}

/// 把 Windows 服务命令行与运行中进程路径拼成软件条目候选（已去重、已过白名单与安装目录去重）。
///
/// 为什么需要：nginx / redis 等常见服务在 Windows 上常以 zip 解压 + 注册服务（或直接裸跑）
/// 部署，不写 Uninstall 注册表，原来的 registry / Appx 两个来源看不到它们。
///
/// * 服务优先于进程（服务是稳定安装位）；去重键是 `(exe 名, 所在目录)` —— 同名 exe 装在不同目录
///   是两份不同的安装，不能互相吞掉；
/// * 服务二进制是包装器（`nssm.exe` / WinSW）或路径读不到时，**停止状态**的服务用显示名 / 服务名
///   兜底（如 nssm 服务 `nginx` → 仍是 `nginx`）；运行中的包装器由进程来源认目标 exe；
/// * 已命中白名单的 Uninstall / Appx 安装目录下的 exe 不再重复报；
/// * 只保留命中 server-software 白名单的名字，否则 svchost / explorer 会灌满清单。
#[cfg(any(windows, test))]
pub(crate) fn executable_package_entries(
    installed_locations: &[String],
    services: &[ServiceExecutable],
    process_paths: &[String],
) -> Vec<ExecutableCandidate> {
    let mut entries = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut push = |name: String,
                    dir: Option<String>,
                    source: &'static str,
                    entries: &mut Vec<ExecutableCandidate>|
     -> bool {
        if !is_server_software(&name) {
            return false;
        }
        let key = format!(
            "{}|{}",
            name.to_ascii_lowercase(),
            normalize_windows_path(dir.as_deref().unwrap_or(""))
                .trim_end_matches('\\')
                .to_ascii_lowercase()
        );
        if !seen.insert(key) {
            return true;
        }
        if let Some(dir) = dir.as_deref()
            && installed_locations
                .iter()
                .any(|root| path_is_under_install_location(dir, root))
        {
            return true;
        }
        entries.push(ExecutableCandidate {
            name,
            install_location: dir,
            source,
        });
        true
    };
    let mut unresolved_services: Vec<&ServiceExecutable> = Vec::new();
    for service in services {
        let mut handled = false;
        for command in [
            service.executable_path.as_deref(),
            service.application_path.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            for (name, dir) in executable_candidates(command) {
                handled |= push(name, dir, "windows_service", &mut entries);
            }
        }
        if !handled {
            unresolved_services.push(service);
        }
    }
    for path in process_paths {
        for (name, dir) in executable_candidates(path) {
            push(name, dir, "process", &mut entries);
        }
    }
    // 停止状态的包装器服务：二进制名是 nssm.exe / 包装器，认不出被包装的软件。
    // 用服务显示名 / 服务名兜底（如 nssm 服务显示名 nginx）——若同一软件已由进程来源报出
    // （`nginx.exe`），不再重复加一条 `nginx`。
    for service in unresolved_services {
        if service.running {
            continue;
        }
        for label in [service.display_name.trim(), service.service_name.trim()] {
            if label.is_empty() || !is_server_software(label) {
                continue;
            }
            let stem = name_stem_key(label);
            if entries
                .iter()
                .any(|entry| name_stem_key(&entry.name) == stem)
            {
                break;
            }
            push(label.to_string(), None, "windows_service", &mut entries);
            break;
        }
    }
    entries
}

/// 去重比较用的名字规约：小写、去掉 `.exe` 后缀（`nginx.exe` 与 `nginx` 是同一个软件）。
#[cfg(any(windows, test))]
fn name_stem_key(name: &str) -> String {
    let lower = name.trim().to_ascii_lowercase();
    lower.strip_suffix(".exe").unwrap_or(&lower).to_string()
}

pub(crate) struct PackageDiscoveryProbe;

impl DiscoveryProbe for PackageDiscoveryProbe {
    fn name(&self) -> &'static str {
        "package"
    }

    fn source(&self) -> DiscoverySourceKind {
        DiscoverySourceKind::LocalRuntime
    }

    fn refresh_interval(&self) -> std::time::Duration {
        PACKAGE_INTERVAL
    }

    fn refresh(&self, _now: std::time::SystemTime) -> Result<ProbeOutput, DiscoveryError> {
        let now = now_rfc3339();
        let source = self.source();
        let host_id = default_host_id();

        #[cfg(target_os = "linux")]
        {
            // 同一个 `package` 面里：安全相关共享库（`kind = library`）+ 已装服务器软件
            // 明细（`kind = package`），两类资源合并上报。
            let mut output =
                super::library::probe_output(self.name(), source, now.clone(), &host_id);
            let software = super::package_linux::probe_output(self.name(), source, now, &host_id);
            output.resources.extend(software.resources);
            output.targets.extend(software.targets);
            output.unobserved.extend(software.unobserved);
            return Ok(output);
        }

        #[cfg(windows)]
        let scan = super::package_windows::collect();
        #[cfg(windows)]
        let scanned = scan.entries.clone();

        #[cfg(not(any(windows, target_os = "linux")))]
        {
            let _ = host_id;
            Ok(ProbeOutput {
                probe: self.name().to_string(),
                source,
                refreshed_at: now.clone(),
                origin: DiscoveryOrigin {
                    origin_id: format!("{}:{}:{}", source.as_str(), self.name(), now),
                    probe: self.name().to_string(),
                    source: source.as_str().to_string(),
                    observed_at: now,
                },
                resources: Vec::new(),
                targets: Vec::new(),
                unobserved: vec![UnobservedSource {
                    subject: self.name().to_string(),
                    location: String::new(),
                    detail: "package discovery is not implemented on this platform yet".to_string(),
                }],
            })
        }

        #[cfg(windows)]
        {
            // 一条都没有且根键打不开：说明是"读不到"，不是"没装软件"
            if scanned.is_empty() && !scan.uninstall_readable {
                return Ok(ProbeOutput {
                    probe: self.name().to_string(),
                    source,
                    refreshed_at: now.clone(),
                    origin: DiscoveryOrigin {
                        origin_id: format!("{}:{}:{}", source.as_str(), self.name(), now),
                        probe: self.name().to_string(),
                        source: source.as_str().to_string(),
                        observed_at: now,
                    },
                    resources: Vec::new(),
                    targets: Vec::new(),
                    unobserved: vec![UnobservedSource {
                        subject: self.name().to_string(),
                        location: r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
                            .to_string(),
                        detail: "Uninstall 注册表不可读：无法区分\"没装软件\"与\"读不到\""
                            .to_string(),
                    }],
                });
            }

            // 服务器软件白名单：明细只保留服务端值得关注的软件（桌面应用/系统组件丢弃，
            // 计数放 `package.filtered_out`；`os` / `os_update` 是补丁证据，始终保留）。
            let scanned_total = scanned.len();
            let mut entries = Vec::with_capacity(scanned.len());
            let mut filtered_out = 0usize;
            for entry in scanned {
                if keep_package_entry(entry.kind, &entry.name, entry.publisher.as_deref()) {
                    entries.push(entry);
                } else {
                    filtered_out += 1;
                }
            }
            let total = entries.len();
            let digest = package_digest(&entries);
            let truncated = total > MAX_PACKAGE_RESOURCES;
            let mut resources = Vec::with_capacity(entries.len().min(MAX_PACKAGE_RESOURCES) + 1);
            let mut targets = Vec::with_capacity(entries.len().min(MAX_PACKAGE_RESOURCES) + 1);
            for (index, entry) in entries.into_iter().take(MAX_PACKAGE_RESOURCES).enumerate() {
                // 系统版本与软件共用一个面：用 kind + 名字区分，序号兜底保证 id 唯一
                let key = format!("{}:{}:#{index}", entry.kind, entry.name.to_lowercase());
                let resource_id = format!("{host_id}:package:{key}");
                let product = if matches!(entry.kind, "os" | "os_update") {
                    None
                } else {
                    server_software_product(&entry.name)
                };
                let mut attributes = BTreeMap::new();
                attributes.insert("package.kind".to_string(), entry.kind.to_string());
                attributes.insert("package.name".to_string(), entry.name.clone());
                attributes.insert("package.source".to_string(), entry.source.to_string());
                if let Some((product_id, category)) = product {
                    attributes.insert("package.product_id".to_string(), product_id);
                    attributes.insert("package.category".to_string(), category);
                }
                if let Some(version) = entry.version {
                    attributes.insert("package.version".to_string(), version);
                }
                if let Some(publisher) = entry.publisher {
                    attributes.insert("package.publisher".to_string(), publisher);
                }
                if let Some(installed) = entry.install_date {
                    attributes.insert("package.install_date".to_string(), installed);
                }
                if let Some(location) = entry.install_location {
                    attributes.insert("package.install_location".to_string(), location);
                }
                if let Some(signature) = entry.signature_kind {
                    // Appx 的签名来源：`developer`（旁加载）值得单独看
                    attributes.insert("package.signature_kind".to_string(), signature.to_string());
                }
                if let Some(architecture) = entry.architecture {
                    attributes.insert("package.architecture".to_string(), architecture);
                }
                resources.push(DiscoveredResource {
                    resource_id: resource_id.clone(),
                    kind: "package".to_string(),
                    origin_idx: 0,
                    attributes,
                    discovered_at: now.clone(),
                    last_seen_at: now.clone(),
                    health: "healthy".to_string(),
                    source: self.name().to_string(),
                });
                targets.push(DiscoveredTarget {
                    target_id: format!("{resource_id}:package"),
                    kind: "package".to_string(),
                    origin_idx: 0,
                    resource_ref: resource_id,
                    execution_hints: BTreeMap::new(),
                    state: "active".to_string(),
                });
            }
            // 摘要资源：只要清单存在就必须有，且**不受明细上限影响**
            let mut summary = BTreeMap::new();
            // 摘要本身也是一条 package 资源，`kind` 用 summary 与真实条目区分开
            summary.insert("package.kind".to_string(), "summary".to_string());
            summary.insert("package.name".to_string(), "package-summary".to_string());
            summary.insert("package.summary_kind".to_string(), "digest".to_string());
            summary.insert("package.count".to_string(), total.to_string());
            summary.insert("package.scanned".to_string(), scanned_total.to_string());
            summary.insert("package.filtered_out".to_string(), filtered_out.to_string());
            summary.insert("package.whitelist".to_string(), "server".to_string());
            summary.insert("package.digest".to_string(), digest);
            summary.insert("package.truncated".to_string(), truncated.to_string());
            summary.insert(
                "package.listing_cap".to_string(),
                MAX_PACKAGE_RESOURCES.to_string(),
            );
            // 子源状态：`ok` / `permission` / `timeout` / 其它 token。
            // 摘要是"清单的真相"，子源读不到时这里能直接看出来，不用去翻 unobserved。
            summary.insert(
                "package.appx_status".to_string(),
                scan.appx.token().to_string(),
            );
            summary.insert(
                "package.hotfix_status".to_string(),
                scan.hotfix.token().to_string(),
            );
            summary.insert(
                "package.service_status".to_string(),
                scan.service.token().to_string(),
            );
            summary.insert(
                "package.process_status".to_string(),
                scan.process.token().to_string(),
            );
            let summary_id = format!("{host_id}:package:summary");
            resources.push(DiscoveredResource {
                resource_id: summary_id.clone(),
                kind: "package".to_string(),
                origin_idx: 0,
                attributes: summary,
                discovered_at: now.clone(),
                last_seen_at: now.clone(),
                health: "healthy".to_string(),
                source: self.name().to_string(),
            });
            targets.push(DiscoveredTarget {
                target_id: format!("{summary_id}:package"),
                kind: "package".to_string(),
                origin_idx: 0,
                resource_ref: summary_id,
                execution_hints: BTreeMap::new(),
                state: "active".to_string(),
            });

            Ok(ProbeOutput {
                probe: self.name().to_string(),
                source,
                refreshed_at: now.clone(),
                origin: DiscoveryOrigin {
                    origin_id: format!("{}:{}:{}", source.as_str(), self.name(), now),
                    probe: self.name().to_string(),
                    source: source.as_str().to_string(),
                    observed_at: now,
                },
                resources,
                targets,
                unobserved: sub_source_failures(&scan),
            })
        }
    }
}

/// 清单摘要：对**全部**条目算稳定指纹（排序后 join，sha256）。
///
/// 为什么不用"逐条比较"做变更检测：明细会被上限截断，而摘要覆盖全集——
/// 网关只看 digest 是否变化，就知道"软件清单有没有变"，不必记住每一条。
#[cfg(windows)]
pub(crate) fn package_digest(entries: &[super::package_windows::PackageEntry]) -> String {
    use sha2::{Digest, Sha256};

    let mut lines: Vec<String> = entries
        .iter()
        .map(|entry| {
            format!(
                "{}|{}|{}",
                entry.source,
                entry.name.to_lowercase(),
                entry.version.as_deref().unwrap_or_default()
            )
        })
        .collect();
    lines.sort();
    let mut hasher = Sha256::new();
    for line in lines {
        hasher.update(line.as_bytes());
        hasher.update(b"\n");
    }
    format!("sha256:{:x}", hasher.finalize())
}

/// 把子源（Appx / KB / SCM 服务 / 运行中进程）的失败翻译成 `unobserved`：**读不到要说出来**，
/// 不能让它表现成"这台机器没装 Appx / 没打过补丁 / 没有服务软件"。
#[cfg(windows)]
fn sub_source_failures(scan: &super::package_windows::PackageScan) -> Vec<UnobservedSource> {
    use super::package_windows::ScanStatus;

    let mut failures = Vec::new();
    if scan.appx != ScanStatus::Ok {
        failures.push(UnobservedSource {
            subject: "package.appx".to_string(),
            location: "Get-AppxPackage".to_string(),
            detail: format!(
                "Appx 清单读不到（{}）：不能当作\"没有商店应用\"",
                scan.appx.token()
            ),
        });
    }
    if scan.hotfix != ScanStatus::Ok {
        failures.push(UnobservedSource {
            subject: "package.os_update".to_string(),
            location: "Get-HotFix".to_string(),
            detail: format!(
                "KB 明细读不到（{}）：补丁证据缺失，但补丁水平仍以 build+UBR 为准",
                scan.hotfix.token()
            ),
        });
    }
    if scan.service != ScanStatus::Ok {
        failures.push(UnobservedSource {
            subject: "package.service".to_string(),
            location: "SCM QueryServiceConfig".to_string(),
            detail: format!(
                "服务二进制路径读不到（{}）：以服务方式部署的软件可能漏报",
                scan.service.token()
            ),
        });
    }
    if scan.process != ScanStatus::Ok {
        failures.push(UnobservedSource {
            subject: "package.process".to_string(),
            location: "sys_proc::snapshot".to_string(),
            detail: format!(
                "运行中进程可执行名读不到（{}）：裸跑/服务包装器拉起的软件可能漏报",
                scan.process.token()
            ),
        });
    }
    failures
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(target_os = "linux")]
    use wist_contracts::discovery::DiscoveredResource;

    /// Windows：软件清单非空（至少系统版本一条），属性形态正确。
    #[cfg(windows)]
    #[test]
    fn windows_collects_packages() {
        let output = PackageDiscoveryProbe
            .refresh(std::time::SystemTime::now())
            .expect("probe must not fail");
        // 读得到的时候不该报"看不见"；读不到时也**必须带原因**（不能静默）。
        // 注意：受限环境（无 PowerShell 输出）下 Appx/KB 会进 unobserved，这是预期语义。
        for entry in &output.unobserved {
            assert!(
                entry.detail.contains("读不到") || entry.detail.contains("不可读"),
                "unobserved 必须说清原因：{:?}",
                entry.detail
            );
        }
        assert!(!output.resources.is_empty(), "至少应有系统版本一条");
        assert!(
            output
                .resources
                .iter()
                .any(|resource| resource.attributes["package.kind"] == "os"),
            "必须有一条系统版本记录（补丁水平靠它）"
        );
        for resource in &output.resources {
            assert_eq!(resource.kind, "package");
            assert!(
                ["application", "os", "appx", "os_update", "summary"]
                    .contains(&resource.attributes["package.kind"].as_str()),
                "{:?}",
                resource.attributes
            );
            assert!(!resource.attributes["package.name"].is_empty());
        }
    }

    /// 摘要必须**稳定**且与顺序无关：同一批事实换个顺序，digest 不变。
    #[cfg(windows)]
    #[test]
    fn digest_is_stable_and_order_independent() {
        use crate::discovery::package_windows::PackageEntry;

        let make = |name: &str, version: &str| PackageEntry {
            kind: "application",
            name: name.to_string(),
            version: Some(version.to_string()),
            publisher: None,
            install_date: None,
            install_location: None,
            source: "registry_uninstall",
            signature_kind: None,
            architecture: None,
        };
        let forward = vec![make("A", "1.0"), make("b", "2.0")];
        let reversed = vec![make("b", "2.0"), make("A", "1.0")];
        assert_eq!(package_digest(&forward), package_digest(&reversed));

        // 名字大小写不敏感：只换大小写不算变化
        let upper = vec![make("a", "1.0"), make("B", "2.0")];
        assert_eq!(package_digest(&forward), package_digest(&upper));

        // 版本变化必须改变指纹
        let bumped = vec![make("A", "1.1"), make("b", "2.0")];
        assert_ne!(package_digest(&forward), package_digest(&bumped));
    }

    /// 明细上限：超出时截断，但**摘要的 count 与 digest 仍覆盖全集**，并标 truncated。
    #[cfg(windows)]
    #[test]
    fn listing_is_capped_but_summary_covers_everything() {
        let output = PackageDiscoveryProbe
            .refresh(std::time::SystemTime::now())
            .expect("probe");
        let summary = output
            .resources
            .iter()
            .find(|resource| resource.attributes.contains_key("package.summary_kind"))
            .expect("摘要资源必须存在");
        let count: usize = summary.attributes["package.count"].parse().expect("count");
        let listed = output
            .resources
            .iter()
            .filter(|resource| resource.attributes.get("package.summary_kind").is_none())
            .count();
        assert_eq!(
            listed,
            count.min(MAX_PACKAGE_RESOURCES),
            "明细条数必须等于 min(count, cap)"
        );
        let truncated = summary.attributes["package.truncated"] == "true";
        assert_eq!(truncated, count > MAX_PACKAGE_RESOURCES);
        assert!(summary.attributes["package.digest"].starts_with("sha256:"));
        // 子源状态必须出现在摘要里（读不到时能直接看出来，不用翻 unobserved）
        for key in [
            "package.appx_status",
            "package.hotfix_status",
            "package.service_status",
            "package.process_status",
        ] {
            let value = summary
                .attributes
                .get(key)
                .map(String::as_str)
                .unwrap_or("<missing>");
            assert!(
                matches!(
                    value,
                    "ok" | "permission"
                        | "timeout"
                        | "appx_failed"
                        | "hotfix_failed"
                        | "service_failed"
                        | "process_failed"
                        | "no_kb_entries"
                        | "empty_output"
                        | "parse_failed"
                        | "spawn_failed"
                ),
                "{key}={value}"
            );
        }
    }

    /// 非 Windows / 非 Linux：明确说"没实现"，不冒充"没装软件"。
    #[cfg(not(any(windows, target_os = "linux")))]
    #[test]
    fn an_unimplemented_face_reports_unobserved_not_empty() {
        let output = PackageDiscoveryProbe
            .refresh(std::time::SystemTime::now())
            .expect("probe must not fail");
        assert!(output.resources.is_empty());
        assert_eq!(output.unobserved[0].subject, "package");
    }

    /// Linux：`package` 面同时上报安全相关共享库（`kind = library`）与已装服务器软件
    /// 明细（`kind = package`）。环境可能缺 `ldconfig` / `dpkg` / `rpm`：那也必须是
    /// 带原因的 `unobserved`，而不是伪造的空集。
    #[cfg(target_os = "linux")]
    #[test]
    fn linux_reports_security_libraries_and_software_or_an_explicit_unobserved() {
        let output = PackageDiscoveryProbe
            .refresh(std::time::SystemTime::now())
            .expect("probe must not fail");
        for source in &output.unobserved {
            assert_ne!(source.subject, "package", "Linux 不再是未实现面");
        }
        let library_resources: Vec<&DiscoveredResource> = output
            .resources
            .iter()
            .filter(|resource| resource.kind == "library")
            .collect();
        let package_resources: Vec<&DiscoveredResource> = output
            .resources
            .iter()
            .filter(|resource| resource.kind == "package")
            .collect();

        if library_resources.is_empty() {
            assert!(
                output
                    .unobserved
                    .iter()
                    .any(|source| source.subject.starts_with("library")),
                "没共享库数据就必须说清看不见的原因"
            );
        } else {
            let summary = library_resources
                .iter()
                .find(|resource| {
                    resource
                        .attributes
                        .get("library.summary_kind")
                        .map(String::as_str)
                        == Some("digest")
                })
                .expect("有 library 资源就必须有摘要");
            assert!(summary.attributes.contains_key("library.count"));
            assert!(summary.attributes.contains_key("library.digest"));
            assert!(summary.attributes.contains_key("library.ldconfig_status"));
            assert!(summary.attributes.contains_key("library.proc_maps_status"));
            assert!(
                summary
                    .attributes
                    .contains_key("library.package_index_status")
            );
            for resource in &library_resources {
                if resource.attributes.get("library.kind").map(String::as_str) == Some("summary") {
                    continue;
                }
                assert!(resource.attributes.contains_key("library.name"));
                assert!(resource.attributes.contains_key("library.path"));
                assert!(resource.attributes.contains_key("library.category"));
                assert!(resource.attributes.contains_key("library.version_source"));
                assert!(resource.attributes.contains_key("library.loaded"));
            }
        }

        if package_resources.is_empty() {
            assert!(
                output
                    .unobserved
                    .iter()
                    .any(|source| source.subject == "package.software"),
                "没软件数据就必须说清看不见的原因"
            );
        } else {
            let summary = package_resources
                .iter()
                .find(|resource| {
                    resource.attributes.get("package.kind").map(String::as_str) == Some("summary")
                })
                .expect("有 package 资源就必须有摘要");
            assert!(summary.attributes.contains_key("package.count"));
            assert!(summary.attributes.contains_key("package.digest"));
            assert!(summary.attributes.contains_key("package.scanned"));
            assert!(summary.attributes.contains_key("package.filtered_out"));
            assert!(summary.attributes.contains_key("package.manager"));
            assert!(summary.attributes.contains_key("package.manager_status"));
            for resource in &package_resources {
                if resource.attributes.get("package.kind").map(String::as_str) == Some("summary") {
                    continue;
                }
                assert!(resource.attributes.contains_key("package.name"));
                assert!(resource.attributes.contains_key("package.source"));
                assert!(matches!(
                    resource.attributes.get("package.kind").map(String::as_str),
                    Some("application" | "os")
                ));
            }
        }
    }

    /// 性能实测（默认忽略）：完整 package 探针刷新耗时。
    ///
    /// 运行：`cargo test --lib -- --ignored bench_package_probe --nocapture`
    /// 会起两次 PowerShell（Appx / HotFix），所以默认不跑。
    #[cfg(windows)]
    #[test]
    #[ignore = "性能实测：需要真实 Windows 环境（Appx/HotFix 会起 PowerShell）"]
    fn bench_package_probe_refresh() {
        let rounds: usize = std::env::var("WIST_BENCH_ROUNDS")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(2)
            .max(1);
        for round in 1..=rounds {
            let started = std::time::Instant::now();
            let output = PackageDiscoveryProbe
                .refresh(std::time::SystemTime::now())
                .expect("probe must not fail");
            let elapsed = started.elapsed();
            let summary = output
                .resources
                .iter()
                .find(|resource| {
                    resource.attributes.get("package.kind").map(String::as_str) == Some("summary")
                })
                .map(|resource| &resource.attributes);
            let count = summary
                .and_then(|attrs| attrs.get("package.count"))
                .cloned()
                .unwrap_or_default();
            let truncated = summary
                .and_then(|attrs| attrs.get("package.truncated"))
                .cloned()
                .unwrap_or_default();
            let appx = summary
                .and_then(|attrs| attrs.get("package.appx_status"))
                .cloned()
                .unwrap_or_default();
            let hotfix = summary
                .and_then(|attrs| attrs.get("package.hotfix_status"))
                .cloned()
                .unwrap_or_default();
            println!(
                "bench_package_probe round={round} elapsed_ms={} resources={} targets={} count={} truncated={} appx={} hotfix={} unobserved={}",
                elapsed.as_millis(),
                output.resources.len(),
                output.targets.len(),
                count,
                truncated,
                appx,
                hotfix,
                output.unobserved.len()
            );
        }
    }

    #[test]
    fn server_software_whitelist_keeps_server_roles_and_drops_desktop_apps() {
        // 保留：数据库 / Web / MQ / 运行时 / 监控 / 安全 / 远程接入 / 容器 / 备份。
        for kept in [
            "PostgreSQL 16 (x64)",
            "Microsoft SQL Server 2022",
            "MySQL Server 8.0",
            "Redis Server 7.2",
            "Internet Information Services 10.0",
            "nginx 1.24",
            "Apache Tomcat 9.0",
            "Kafka 3.7",
            "OpenJDK 17 (64-bit)",
            "Python 3.12",
            "Docker Desktop 4.30",
            "Veeam Backup & Replication 12",
            "CrowdStrike Falcon Sensor",
            "Telegraf 1.30",
            "OpenSSH for Windows",
            "达梦数据库管理系统 V8",
        ] {
            assert!(is_server_software(kept), "{kept} 应属于服务器软件");
        }

        // 丢弃：桌面应用 / 系统组件（服务器不关注）。
        for dropped in [
            "Google Chrome",
            "Microsoft Edge",
            "微信",
            "7-Zip 23.01",
            "Microsoft Office Professional Plus 2019",
            "Windows Terminal",
            "Notepad++",
            "MyISAM Backup Helper",
        ] {
            assert!(
                !is_server_software(dropped),
                "{dropped} 不应该进服务器软件白名单"
            );
        }
    }

    #[test]
    fn windows_service_executables_are_whitelisted() {
        // 常见服务在 Windows 上的可执行名 / 服务名（Linux 上是 mysqld / nginx / openssh，
        // Windows 上是 mysqld.exe / nginx.exe / sshd.exe / W3SVC …）。
        for (name, category) in [
            ("nginx.exe", "web"),
            ("httpd.exe", "web"),
            ("w3wp.exe", "web"),
            ("W3SVC", "web"),
            ("iisexpress.exe", "web"),
            ("tomcat9.exe", "web"),
            ("mysqld.exe", "database"),
            ("postgres.exe", "database"),
            ("mongod.exe", "database"),
            ("redis-server.exe", "database"),
            ("sqlservr.exe", "database"),
            ("MSSQLSERVER", "database"),
            ("python.exe", "runtime"),
            ("node.exe", "runtime"),
            ("sshd.exe", "remote_access"),
            ("openvpnserv.exe", "remote_access"),
            ("dockerd.exe", "virtualization"),
            ("msmpeng.exe", "security"),
            ("splunkd.exe", "monitoring"),
        ] {
            assert_eq!(
                server_software_category(name).as_deref(),
                Some(category),
                "{name} 应归入 {category}"
            );
        }
    }

    #[test]
    fn windows_executable_candidates_parse_quoted_and_wrapped_commands() {
        let quoted =
            executable_candidates(r#""C:\Program Files\nginx\nginx.exe" -g "daemon off;""#);
        assert_eq!(
            quoted,
            vec![(
                "nginx.exe".to_string(),
                Some(r"C:\Program Files\nginx".to_string())
            )]
        );
        let wrapped = executable_candidates(r"C:\tools\nssm.exe C:\nginx\nginx.exe");
        assert_eq!(
            wrapped,
            vec![
                ("nssm.exe".to_string(), Some(r"C:\tools".to_string())),
                ("nginx.exe".to_string(), Some(r"C:\nginx".to_string())),
            ]
        );
        assert!(executable_candidates("").is_empty());
        assert!(executable_candidates(r"C:\nginx\nginx.conf").is_empty());
        assert!(
            executable_candidates(r"\??\C:\nginx\NGINX.EXE -g daemon")
                .iter()
                .any(|(name, _)| name == "NGINX.EXE")
        );
    }

    #[test]
    fn windows_install_location_prefix_matches_on_directory_boundary() {
        assert!(path_is_under_install_location(
            r"C:\nginx\nginx.exe",
            r"C:\nginx"
        ));
        assert!(path_is_under_install_location(
            r"c:\NGINX\sub\nginx.exe",
            r"C:\nginx\"
        ));
        assert!(!path_is_under_install_location(
            r"C:\nginx-backup\nginx.exe",
            r"C:\nginx"
        ));
        assert!(!path_is_under_install_location(r"C:\nginx\nginx.exe", ""));
    }

    #[cfg(any(windows, test))]
    fn service(
        command: Option<&str>,
        display: &str,
        name: &str,
        running: bool,
    ) -> ServiceExecutable {
        ServiceExecutable {
            executable_path: command.map(str::to_string),
            application_path: None,
            display_name: display.to_string(),
            service_name: name.to_string(),
            running,
        }
    }

    #[test]
    fn windows_executable_source_adds_only_whitelisted_and_deduplicates() {
        let installed = vec![r"C:\Installed\Redis".to_string()];
        let services = vec![
            service(
                Some(r#""C:\nginx\nginx.exe" -g "daemon off;""#),
                "nginx",
                "nginx",
                false,
            ),
            service(
                Some(r"C:\Windows\System32\svchost.exe -k netsvcs"),
                "Windows Management Instrumentation",
                "Winmgmt",
                true,
            ),
            service(
                Some(r"C:\Program Files\MySQL\MySQL Server 8.0\bin\mysqld.exe"),
                "MySQL80",
                "MySQL80",
                false,
            ),
            service(
                Some(r"C:\Installed\Redis\redis-server.exe"),
                "Redis",
                "Redis",
                false,
            ),
        ];
        let processes = vec![
            r"C:\nginx\nginx.exe".to_string(),
            r"C:\Windows\explorer.exe".to_string(),
            r"C:\Program Files\Node\node.exe".to_string(),
        ];
        let entries = executable_package_entries(&installed, &services, &processes);
        let names: Vec<&str> = entries.iter().map(|entry| entry.name.as_str()).collect();
        assert!(names.contains(&"nginx.exe"), "{names:?}");
        assert!(names.contains(&"mysqld.exe"), "{names:?}");
        assert!(names.contains(&"node.exe"), "{names:?}");
        assert!(!names.contains(&"svchost.exe"), "{names:?}");
        assert!(!names.contains(&"explorer.exe"), "{names:?}");
        assert!(
            !names.contains(&"redis-server.exe"),
            "已在安装目录下，不能重复报：{names:?}"
        );
        assert_eq!(
            names.iter().filter(|name| **name == "nginx.exe").count(),
            1,
            "服务与进程同名只报一条：{names:?}"
        );
        let nginx = entries
            .iter()
            .find(|entry| entry.name == "nginx.exe")
            .expect("nginx");
        assert_eq!(nginx.source, "windows_service");
        assert_eq!(nginx.install_location.as_deref(), Some(r"C:\nginx"));
        let node = entries
            .iter()
            .find(|entry| entry.name == "node.exe")
            .expect("node");
        assert_eq!(node.source, "process");
    }

    #[test]
    fn wrapper_application_path_is_used_before_display_name_fallback() {
        let services = vec![ServiceExecutable {
            executable_path: Some(r"C:\tools\nssm.exe".to_string()),
            application_path: Some(r"D:\nginx\nginx.exe".to_string()),
            display_name: "nginx".to_string(),
            service_name: "nginx".to_string(),
            running: false,
        }];
        let entries = executable_package_entries(&[], &services, &[]);
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert_eq!(entries[0].name, "nginx.exe");
        assert_eq!(entries[0].install_location.as_deref(), Some(r"D:\nginx"));
        assert_eq!(entries[0].source, "windows_service");
    }

    #[test]
    fn windows_install_location_falls_back_to_display_icon_and_uninstall_string() {
        // InstallLocation 缺失时：DisplayIcon 的 exe 父目录。
        assert_eq!(
            windows_registry_install_location(
                None,
                Some(r#""C:\Program Files\Nginx\nginx.exe",0"#),
                None,
            ),
            Some(r"C:\Program Files\Nginx".to_string())
        );
        assert_eq!(
            windows_registry_install_location(
                Some(r#""D:\Seeyon\A8""#),
                Some(r"C:\ignored\x.exe"),
                None,
            ),
            Some(r"D:\Seeyon\A8".to_string())
        );
        // UninstallString 是 unins000.exe（在应用目录里）→ 取父目录；不是通用卸载器。
        assert_eq!(
            windows_registry_install_location(
                None,
                None,
                Some(r#""D:\Program Files\Redis\unins000.exe" /SILENT"#),
            ),
            Some(r"D:\Program Files\Redis".to_string())
        );
        // 通用卸载器 / 宽目录不能当安装目录（否则 System32 下所有 exe 都归给它）。
        assert_eq!(
            windows_registry_install_location(
                None,
                None,
                Some(r"C:\Windows\System32\msiexec.exe /X{ABC}")
            ),
            None
        );
        assert_eq!(
            windows_registry_install_location(None, Some(r"C:\Windows\System32\app.exe,0"), None),
            None
        );
        assert_eq!(windows_registry_install_location(None, None, None), None);
    }

    #[test]
    fn winsw_xml_executable_is_extracted_case_insensitively() {
        let xml = r#"<service>
            <id>nginx</id>
            <Executable>D:\nginx\nginx.exe</Executable>
            <arguments>-g &quot;daemon off;&quot;</arguments>
        </service>"#;
        assert_eq!(
            winsw_executable_path_from_xml(xml).as_deref(),
            Some(r"D:\nginx\nginx.exe")
        );
        assert_eq!(winsw_executable_path_from_xml("<service></service>"), None);
        assert_eq!(windows_registry_install_location(None, None, None), None);
        // 任意盘符上的系统/公共目录也算宽目录。
        assert_eq!(
            windows_registry_install_location(Some(r"D:\Windows\System32"), None, None),
            None
        );
        assert_eq!(
            windows_registry_install_location(Some(r"D:\Program Files"), None, None),
            None
        );
        assert_eq!(
            windows_registry_install_location(Some(r"%ProgramFiles%\App"), None, None),
            None
        );
        // 未加引号的 UninstallString 路径带空格：仍能取到 `.exe` 为止。
        assert_eq!(
            windows_registry_install_location(
                None,
                None,
                Some(r"C:\Program Files\My App\unins000.exe /VERYSILENT")
            ),
            Some(r"C:\Program Files\My App".to_string())
        );
    }

    #[test]
    fn winsw_config_path_replaces_exe_suffix() {
        assert_eq!(
            winsw_config_path(r"C:\nginx\nginx-service.exe"),
            r"C:\nginx\nginx-service.xml"
        );
        assert_eq!(
            winsw_config_path(r"C:\nginx\nginx-service.EXE"),
            r"C:\nginx\nginx-service.xml"
        );
        assert_eq!(
            winsw_config_path(r"C:\nginx\nginx-service"),
            r"C:\nginx\nginx-service.xml"
        );
    }

    #[test]
    fn command_executables_keep_full_windows_paths() {
        assert_eq!(
            executable_paths_from_command(r#""C:\Program Files\nginx\nginx.exe" -g x"#),
            vec![r"C:\Program Files\nginx\nginx.exe".to_string()]
        );
        assert_eq!(
            executable_paths_from_command(r"C:\tools\nssm.exe C:\nginx\nginx.exe"),
            vec![
                r"C:\tools\nssm.exe".to_string(),
                r"C:\nginx\nginx.exe".to_string()
            ]
        );
    }

    #[test]
    fn unquoted_service_paths_with_spaces_are_kept_whole() {
        // SQL Server Agent 等服务的 ImagePath 常常不加引号；按空白切会把路径截断成
        // `Server\MSSQL16...\SQLAGENT.EXE`，导致 PE / 注册表身份解析全部失败。
        let command = r"C:\Program Files\Microsoft SQL Server\MSSQL16.MSSQLSERVER\MSSQL\Binn\SQLAGENT.EXE -i MSSQLSERVER";
        assert_eq!(
            executable_candidates(command),
            vec![(
                "SQLAGENT.EXE".to_string(),
                Some(
                    r"C:\Program Files\Microsoft SQL Server\MSSQL16.MSSQLSERVER\MSSQL\Binn"
                        .to_string()
                )
            )]
        );
        assert_eq!(
            executable_paths_from_command(command),
            vec![r"C:\Program Files\Microsoft SQL Server\MSSQL16.MSSQLSERVER\MSSQL\Binn\SQLAGENT.EXE".to_string()]
        );
        // 包装器本身也带空格：两个路径都要完整取出。
        assert_eq!(
            executable_paths_from_command(
                r"C:\Program Files\nssm\nssm.exe C:\Program Files\nginx\nginx.exe -g off"
            ),
            vec![
                r"C:\Program Files\nssm\nssm.exe".to_string(),
                r"C:\Program Files\nginx\nginx.exe".to_string()
            ]
        );
        // 参数名不能被误当成路径起点拼进去。
        assert_eq!(
            executable_paths_from_command(r"C:\tools\nssm.exe service_name C:\nginx\nginx.exe"),
            vec![
                r"C:\tools\nssm.exe".to_string(),
                r"C:\nginx\nginx.exe".to_string()
            ]
        );
        // 环境变量开头且未加引号的路径也要完整拼接。
        assert_eq!(
            executable_paths_from_command(r"%ProgramFiles%\My App\app.exe /service"),
            vec![r"%ProgramFiles%\My App\app.exe".to_string()]
        );
        // 相对路径无盘符不能把后面的绝对路径粘进来。
        assert_eq!(
            executable_paths_from_command(r"bin\nssm.exe C:\Program Files\nginx\nginx.exe"),
            vec![
                r"bin\nssm.exe".to_string(),
                r"C:\Program Files\nginx\nginx.exe".to_string()
            ]
        );
    }

    #[test]
    fn unquoted_whitelisted_service_path_keeps_full_install_dir() {
        let services = vec![service(
            Some(r"C:\Program Files\My Tools\nginx\nginx.exe -g daemon off;"),
            "nginx",
            "nginx",
            false,
        )];
        let entries = executable_package_entries(&[], &services, &[]);
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert_eq!(entries[0].name, "nginx.exe");
        assert_eq!(
            entries[0].install_location.as_deref(),
            Some(r"C:\Program Files\My Tools\nginx")
        );
        assert_eq!(entries[0].source, "windows_service");
    }

    #[test]
    fn stopped_wrapper_service_falls_back_to_display_name() {
        let services = vec![service(Some(r"C:\tools\nssm.exe"), "nginx", "nginx", false)];
        let entries = executable_package_entries(&[], &services, &[]);
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert_eq!(entries[0].name, "nginx");
        assert_eq!(entries[0].source, "windows_service");
        assert_eq!(entries[0].install_location, None);
    }

    #[test]
    fn running_wrapper_service_prefers_the_process_executable() {
        let services = vec![service(Some(r"C:\tools\nssm.exe"), "nginx", "nginx", true)];
        let processes = vec![r"C:\nginx\nginx.exe".to_string()];
        let entries = executable_package_entries(&[], &services, &processes);
        let names: Vec<&str> = entries.iter().map(|entry| entry.name.as_str()).collect();
        assert_eq!(names, vec!["nginx.exe"], "{entries:?}");
        assert_eq!(entries[0].source, "process");
    }

    #[test]
    fn same_exe_name_in_different_directories_is_kept_twice() {
        let processes = vec![
            r"C:\nginx\nginx.exe".to_string(),
            r"D:\nginx\nginx.exe".to_string(),
        ];
        let entries = executable_package_entries(&[], &[], &processes);
        assert_eq!(entries.len(), 2, "{entries:?}");
        assert_eq!(
            entries
                .iter()
                .filter(|entry| entry.name == "nginx.exe")
                .count(),
            2
        );
    }

    #[test]
    fn server_software_whitelist_is_case_insensitive_and_token_aware() {
        assert!(is_server_software("POSTGRESQL 16"));
        assert_eq!(
            server_software_category("Microsoft SQL Server 2022").as_deref(),
            Some("database")
        );
        assert_eq!(
            server_software_category("Nginx For Windows").as_deref(),
            Some("web")
        );
        // 短词走词元相等，不会因为名字里含 `iis` / `java` 片段而误中。
        assert!(!is_server_software("MiiSoftware Agent"));
        assert!(!is_server_software("JavaScript Runtime Helper"));
        assert!(!is_server_software(""));
    }

    #[test]
    fn client_tools_with_server_keywords_are_excluded() {
        // SQL Server 客户端/开发工具不是服务器软件。
        assert!(!is_server_software(
            "Microsoft SQL Server Management Studio 19"
        ));
        assert!(!is_server_software("SQL Server Data Tools 2022"));
        // 同名产品的服务端本体仍然保留。
        assert!(is_server_software("Microsoft SQL Server 2022"));
    }

    #[test]
    fn os_and_patch_entries_always_survive_the_filter() {
        assert!(keep_package_entry("os", "Windows Server 2022", None));
        assert!(keep_package_entry("os_update", "KB5021234", None));
        assert!(keep_package_entry(
            "application",
            "Microsoft SQL Server 2022",
            None
        ));
        assert!(!keep_package_entry("application", "Google Chrome", None));
        assert!(!keep_package_entry(
            "appx",
            "Microsoft.WindowsTerminal",
            None
        ));
    }

    #[test]
    fn chinese_commercial_finance_erp_and_oa_software_is_whitelisted() {
        for (name, category) in [
            ("金蝶K3 Wise 15.0", "finance_erp"),
            ("金蝶云星空企业版", "finance_erp"),
            ("Kingdee EAS Cloud", "finance_erp"),
            ("用友U8+ V16.5", "finance_erp"),
            ("用友NC Cloud", "finance_erp"),
            ("Yonyou YonSuite", "finance_erp"),
            ("浪潮GS财务共享平台", "finance_erp"),
            ("远光软件DSM", "finance_erp"),
            ("鼎捷ERP T100", "finance_erp"),
            ("SAP S/4HANA 2023", "finance_erp"),
            ("泛微e-cology 9.0", "office_oa"),
            ("致远A8+协同管理软件", "office_oa"),
            ("蓝凌EKP", "office_oa"),
            ("通达OA网络智能办公系统", "office_oa"),
            ("东方通TongWeb", "web"),
            ("TongWeb应用服务器", "web"),
            ("中创应用服务器InforSuite", "web"),
            ("InforSuite AS 10.0", "web"),
            ("达梦数据库管理系统 V8", "database"),
            ("南大通用GBase 8s", "database"),
            ("神通数据库", "database"),
            ("奇安信天擎终端安全管理系统", "security"),
            ("深信服SSL VPN", "security"),
            ("启明星辰天珣", "security"),
            ("Coremail XT6", "mail_collab"),
        ] {
            assert_eq!(
                server_software_category(name).as_deref(),
                Some(category),
                "{name} 应归入 {category}"
            );
        }
        // 客户端/非服务器产品不因为撞词进白名单。
        assert!(!is_server_software("SAP GUI for Windows 7.70"));
        assert!(!is_server_software("通达信金融终端"));
    }

    #[test]
    fn server_software_product_returns_product_id_and_category() {
        assert_eq!(
            server_software_product("Nginx For Windows"),
            Some(("nginx".to_string(), "web".to_string()))
        );
        assert_eq!(
            server_software_product("PostgreSQL 16"),
            Some(("postgresql".to_string(), "database".to_string()))
        );
        assert_eq!(server_software_product("Google Chrome"), None);
        assert_eq!(
            server_software_product("Microsoft SQL Server Management Studio 19"),
            None,
            "排除项优先于产品匹配"
        );
        assert_eq!(server_software_product(""), None);
    }

    #[test]
    fn product_selection_prefers_rightmost_then_longer_pattern() {
        use crate::control::pattern_table::{PatternProduct, PatternTable};

        let table = PatternTable {
            version: 4,
            products: vec![
                PatternProduct {
                    id: "apache".to_string(),
                    category: "web".to_string(),
                    name: "Apache".to_string(),
                    patterns: vec!["apache".to_string()],
                    canonical: None,
                },
                PatternProduct {
                    id: "tomcat".to_string(),
                    category: "web".to_string(),
                    name: "Apache Tomcat".to_string(),
                    patterns: vec!["tomcat".to_string()],
                    canonical: None,
                },
                PatternProduct {
                    id: "node".to_string(),
                    category: "runtime".to_string(),
                    name: "Node".to_string(),
                    patterns: vec!["node".to_string()],
                    canonical: None,
                },
                PatternProduct {
                    id: "nodejs".to_string(),
                    category: "runtime".to_string(),
                    name: "Node.js".to_string(),
                    patterns: vec!["node.js".to_string()],
                    canonical: None,
                },
                PatternProduct {
                    id: "java".to_string(),
                    category: "runtime".to_string(),
                    name: "Java".to_string(),
                    patterns: vec!["java".to_string()],
                    canonical: None,
                },
            ],
            ..Default::default()
        };
        // 两个产品同时命中：取匹配位置靠右的（apache 在 0，tomcat 在 7）。
        assert_eq!(
            matching_product(&table, "apache tomcat").map(|p| p.id.as_str()),
            Some("tomcat")
        );
        // 同位置取更长的 pattern：node.js（7）优于 node（4）。
        assert_eq!(
            matching_product(&table, "node.js").map(|p| p.id.as_str()),
            Some("nodejs")
        );
        // 纯 ASCII 单词按词边界，javascript 不命中 java。
        assert!(matching_product(&table, "javascript runtime").is_none());
        assert_eq!(
            matching_product(&table, "java 17").map(|p| p.id.as_str()),
            Some("java")
        );
    }
}

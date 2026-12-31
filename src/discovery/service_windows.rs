//! Windows 服务清单（SCM）。
//!
//! 为什么单独一个面而不是进程的属性：服务有**自己的**启动类型、账户、可执行路径，
//! 而且"服务已停止"与"服务对应的进程不在"是两件事（前者是配置/运维动作）。
//!
//! 取数：`OpenSCManagerW` → `EnumServicesStatusExW`（拿到名字/显示名/运行状态）
//! → 逐个 `QueryServiceConfigW`（启动类型/可执行路径/服务账户）。
//!
//! 注意：这些调用需要 `SC_MANAGER_ENUMERATE_SERVICE`；**普通用户通常也够**
//! （枚举服务不需要管理员），但读某些服务的配置会失败——那一条就只给能读到的字段。

use std::collections::HashMap;
use std::io;
use std::sync::{Mutex, OnceLock};

use windows_sys::Win32::Foundation::{CloseHandle, ERROR_MORE_DATA};
use windows_sys::Win32::System::Services::{
    ENUM_SERVICE_STATUS_PROCESSW, EnumServicesStatusExW, OpenSCManagerW, OpenServiceW,
    QUERY_SERVICE_CONFIGW, QueryServiceConfigW, SC_ENUM_PROCESS_INFO, SC_MANAGER_ENUMERATE_SERVICE,
    SERVICE_QUERY_CONFIG, SERVICE_STATE_ALL, SERVICE_WIN32,
};

/// 一个服务在发现面里的样子。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ServiceRow {
    pub name: String,
    pub display_name: String,
    /// `running` / `stopped` / `start_pending` / …（稳定小写标识，不随语言变）。
    pub state: &'static str,
    /// 当前承载这个服务的进程 PID；服务已停止 / 读取不到时为 `None`。
    ///
    /// 多个服务可以共用一个 `svchost.exe` 进程（同一 PID）；调用方要按这个字段
    /// 反向建立 `pid -> services`，不能只看可执行文件名。
    pub process_id: Option<u32>,
    /// `boot` / `system` / `auto` / `demand` / `disabled`。
    pub start_type: Option<&'static str>,
    pub executable_path: Option<String>,
    /// 服务账户（`LocalSystem` / `NT AUTHORITY\\NetworkService` / 域账号…）。
    pub account: Option<String>,
    /// 服务账户解析出的 SID（`S-1-...`）；解析失败为 None，原因见 `account_sid_status`。
    pub account_sid: Option<String>,
    /// `ok` / `denied` / `failed`；没拿到服务账户配置时为 None（不是解析失败）。
    pub account_sid_status: Option<&'static str>,
}

pub(crate) fn list_services() -> io::Result<Vec<ServiceRow>> {
    unsafe {
        let scm = OpenSCManagerW(
            std::ptr::null(),
            std::ptr::null(),
            SC_MANAGER_ENUMERATE_SERVICE,
        );
        if scm.is_null() {
            return Err(io::Error::last_os_error());
        }
        let result = enumerate(scm, true, true);
        CloseHandle(scm);
        result
    }
}

unsafe fn enumerate(
    scm: windows_sys::Win32::System::Services::SC_HANDLE,
    include_config: bool,
    resolve_account_sid: bool,
) -> io::Result<Vec<ServiceRow>> {
    let mut needed: u32 = 0;
    let mut returned: u32 = 0;
    // 8 字节对齐：ENUM_SERVICE_STATUS_PROCESSW 里有指针；`Vec<u8>` 是 1 字节对齐，
    // 强转后解引用是 UB（x86_64 上通常"能跑"，但不该依赖这个）。
    let mut buffer: Vec<u64> = Vec::new();
    loop {
        let ok = EnumServicesStatusExW(
            scm,
            SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32,
            SERVICE_STATE_ALL,
            buffer.as_mut_ptr() as *mut u8,
            (buffer.len() * 8) as u32,
            &mut needed,
            &mut returned,
            std::ptr::null_mut(),
            std::ptr::null(),
        );
        if ok != 0 {
            break;
        }
        let err = io::Error::last_os_error();
        // 缓冲区不够：按 needed 扩容重试（第一次 buffer 为空必然走这条）。
        if err.raw_os_error() != Some(ERROR_MORE_DATA as i32) || needed == 0 {
            return Err(err);
        }
        buffer.resize((needed as usize).div_ceil(8), 0);
    }

    let rows = std::slice::from_raw_parts(
        buffer.as_ptr() as *const ENUM_SERVICE_STATUS_PROCESSW,
        returned as usize,
    );
    let mut services = Vec::with_capacity(rows.len());
    for row in rows {
        let name = wide_to_string(row.lpServiceName);
        if name.is_empty() {
            continue;
        }
        let display_name = wide_to_string(row.lpDisplayName);
        let state = state_name(row.ServiceStatusProcess.dwCurrentState);
        let process_id = (row.ServiceStatusProcess.dwProcessId != 0)
            .then_some(row.ServiceStatusProcess.dwProcessId);
        // `investigate load` 只需要 PID/服务名；不要为它逐个读 `QueryServiceConfig`。
        let (start_type, executable_path, account, account_sid, account_sid_status) =
            if include_config {
                query_config(scm, &name, resolve_account_sid)
            } else {
                (None, None, None, None, None)
            };
        services.push(ServiceRow {
            name,
            display_name,
            state,
            process_id,
            start_type,
            executable_path,
            account,
            account_sid,
            account_sid_status,
        });
    }
    Ok(services)
}

/// 服务实际拉起的应用可执行路径（包装器 nssm / WinSW 背后那个 exe）。
///
/// * nssm：`HKLM\SYSTEM\CurrentControlSet\Services\<svc>\Parameters\Application`；
/// * WinSW：服务 exe 同目录同名 `.xml` 里的 `<executable>`。
///
/// 只读，不做猜测：两处都没有就返回 `None`。
pub(crate) fn application_path(
    service_name: &str,
    executable_path: Option<&str>,
) -> Option<String> {
    if let Some(application) = registry_application_path(service_name) {
        return Some(application);
    }
    winsw_application_path(executable_path?)
}

fn registry_application_path(service_name: &str) -> Option<String> {
    use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RegGetValueW};

    let subkey = format!(r"SYSTEM\CurrentControlSet\Services\{service_name}\Parameters");
    let subkey_w = to_wide(&subkey);
    let value_w = to_wide("Application");
    let mut buffer = [0u16; 1024];
    let mut size = (buffer.len() * 2) as u32;
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            subkey_w.as_ptr(),
            value_w.as_ptr(),
            0x0000_0002, // RRF_RT_REG_SZ
            std::ptr::null_mut(),
            buffer.as_mut_ptr() as *mut core::ffi::c_void,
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
    let text = text.trim().trim_matches('"').trim();
    (!text.is_empty()).then(|| text.to_string())
}

fn winsw_application_path(executable_path: &str) -> Option<String> {
    let exe = crate::discovery::package::executable_paths_from_command(executable_path)
        .into_iter()
        .next()?;
    let xml_path = crate::discovery::package::winsw_config_path(&exe);
    let metadata = std::fs::metadata(&xml_path).ok()?;
    if !metadata.is_file() || metadata.len() > 256 * 1024 {
        return None;
    }
    let xml = std::fs::read_to_string(&xml_path).ok()?;
    let target = crate::discovery::package::winsw_executable_path_from_xml(&xml)?;
    if target.contains(':') || target.starts_with(r"\\") {
        return Some(target);
    }
    let parent = std::path::Path::new(&exe).parent()?;
    Some(parent.join(target).display().to_string())
}

/// 供 diagnose 使用的轻量服务清单：读取状态/启动类型/路径，但不解析账户 SID，
/// 避免逐个服务触发网络域控查询；调用方只关心单个服务的健康时也不要走全量 SID 路径。
pub(crate) fn list_services_without_sid() -> io::Result<Vec<ServiceRow>> {
    unsafe {
        let scm = OpenSCManagerW(
            std::ptr::null(),
            std::ptr::null(),
            SC_MANAGER_ENUMERATE_SERVICE,
        );
        if scm.is_null() {
            return Err(io::Error::last_os_error());
        }
        let result = enumerate(scm, true, false);
        CloseHandle(scm);
        result
    }
}

/// 运行中的 SCM 服务按 PID 分组（一个 `svchost.exe` 可以承载多个服务）。
///
/// 只保留有进程的服务；同一 PID 下的服务名排序去重，便于 `investigate load` 稳定渲染。
pub(crate) fn running_services_by_pid() -> io::Result<HashMap<u32, Vec<String>>> {
    let services = unsafe {
        let scm = OpenSCManagerW(
            std::ptr::null(),
            std::ptr::null(),
            SC_MANAGER_ENUMERATE_SERVICE,
        );
        if scm.is_null() {
            return Err(io::Error::last_os_error());
        }
        let result = enumerate(scm, false, false);
        CloseHandle(scm);
        result?
    };
    let mut by_pid: HashMap<u32, Vec<String>> = HashMap::new();
    for service in services {
        let Some(pid) = service.process_id.filter(|pid| *pid != 0) else {
            continue;
        };
        by_pid.entry(pid).or_default().push(service.name);
    }
    for names in by_pid.values_mut() {
        names.sort();
        names.dedup();
    }
    Ok(by_pid)
}

unsafe fn query_config(
    scm: windows_sys::Win32::System::Services::SC_HANDLE,
    name: &str,
    resolve_account_sid: bool,
) -> (
    Option<&'static str>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<&'static str>,
) {
    let name_w = to_wide(name);
    let service = OpenServiceW(scm, name_w.as_ptr(), SERVICE_QUERY_CONFIG);
    if service.is_null() {
        // 读不到配置（权限/已删除）不影响"这个服务存在"这个事实。
        return (None, None, None, None, None);
    }
    let mut needed: u32 = 0;
    // 同上：QUERY_SERVICE_CONFIGW 里的字符串指针要求 8 字节对齐。
    let mut buffer: Vec<u64> = Vec::new();
    let config = loop {
        let ok = QueryServiceConfigW(
            service,
            buffer.as_mut_ptr() as *mut QUERY_SERVICE_CONFIGW,
            (buffer.len() * 8) as u32,
            &mut needed,
        );
        if ok != 0 {
            break buffer.as_ptr() as *const QUERY_SERVICE_CONFIGW;
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(122) || needed == 0 {
            // 122 = ERROR_INSUFFICIENT_BUFFER；其它错误就放弃这条服务的配置。
            CloseHandle(service);
            return (None, None, None, None, None);
        }
        buffer.resize((needed as usize).div_ceil(8), 0);
    };

    let config = &*config;
    let start_type = start_type_name(config.dwStartType);
    let executable_path = {
        let raw = wide_to_string(config.lpBinaryPathName);
        clean_binary_path(&raw)
    };
    let account = {
        let raw = wide_to_string(config.lpServiceStartName);
        (!raw.is_empty()).then_some(raw)
    };
    CloseHandle(service);
    let (account_sid, account_sid_status) = match account.as_deref().filter(|_| resolve_account_sid)
    {
        Some(account_name) => match cached_account_name_to_sid(account_name) {
            Ok(sid) => (Some(sid), Some("ok")),
            Err(reason) => (None, Some(reason)),
        },
        None => (None, None),
    };
    (
        start_type,
        executable_path,
        account,
        account_sid,
        account_sid_status,
    )
}

type SidLookup = Result<String, &'static str>;
static ACCOUNT_SID_CACHE: OnceLock<Mutex<HashMap<String, SidLookup>>> = OnceLock::new();

/// 缓存**成功**的 `账户名 → SID` 查询；失败不永久缓存，避免开机早期域控不可达或
/// 临时拒绝访问后一直缺失到进程重启。`list_services()` 被 load/autostart/av/sysmon/
/// diagnose 多次调用时，已解析成功的域账户不需要每次重复走网络查询。
fn cached_account_name_to_sid(account: &str) -> SidLookup {
    let key = account.trim().to_ascii_lowercase();
    let cache = ACCOUNT_SID_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock()
        && let Some(hit) = guard.get(&key)
    {
        return hit.clone();
    }
    let result = account_name_to_sid(account);
    if result.is_ok()
        && let Ok(mut guard) = cache.lock()
    {
        guard.insert(key, result.clone());
    }
    result
}

/// 服务账户名 → SID（`LookupAccountNameW`）。
///
/// 失败分成 `denied`（访问被拒）与 `failed`（无此映射、找不到等），由调用方原样上报，
/// 不把账户解析失败写成“服务没有账户”。
fn account_name_to_sid(account: &str) -> Result<String, &'static str> {
    use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, LocalFree};
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{LookupAccountNameW, SID_NAME_USE};

    // SCM 配置里 LocalSystem / NetworkService 等用的是服务账户别名，
    // LookupAccountNameW 不保证认识这些别名；它们是 Windows 文档固定的 well-known SID。
    let lower = account.trim().to_ascii_lowercase();
    let bare = lower.strip_prefix("nt authority\\").unwrap_or(&lower);
    let well_known = match bare {
        "localsystem" | "system" => Some("S-1-5-18"),
        "localservice" | "local service" => Some("S-1-5-19"),
        "networkservice" | "network service" => Some("S-1-5-20"),
        _ => None,
    };
    if let Some(sid) = well_known {
        return Ok(sid.to_string());
    }

    let account_w = to_wide(account);
    let mut sid_size: u32 = 0;
    let mut domain_size: u32 = 0;
    let mut sid_type: SID_NAME_USE = 0;
    // SAFETY: 第一次调用只问所需长度；空指针 + 0 长度是 Win32 约定的探测方式。
    let _ = unsafe {
        LookupAccountNameW(
            std::ptr::null(),
            account_w.as_ptr(),
            std::ptr::null_mut(),
            &mut sid_size,
            std::ptr::null_mut(),
            &mut domain_size,
            &mut sid_type,
        )
    };
    let err = io::Error::last_os_error();
    if sid_size == 0 || (err.raw_os_error() != Some(122) && err.raw_os_error() != Some(1332)) {
        // 1332 = ERROR_NONE_MAPPED：账户名不存在；122 = ERROR_INSUFFICIENT_BUFFER（正常）。
        return Err(if err.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) {
            "denied"
        } else {
            "failed"
        });
    }

    // SID 需要 DWORD 对齐；用 u32 缓冲再按字节传给 API。
    let mut sid_buffer: Vec<u32> = vec![0; (sid_size as usize).div_ceil(4)];
    let mut domain_buffer: Vec<u16> = vec![0; domain_size.max(1) as usize];
    let mut sid_size2 = (sid_buffer.len() * 4) as u32;
    let mut domain_size2 = domain_buffer.len() as u32;
    // SAFETY: 两个输出缓冲区的容量已按第一次查询的长度分配。
    let ok = unsafe {
        LookupAccountNameW(
            std::ptr::null(),
            account_w.as_ptr(),
            sid_buffer.as_mut_ptr().cast(),
            &mut sid_size2,
            domain_buffer.as_mut_ptr(),
            &mut domain_size2,
            &mut sid_type,
        )
    };
    if ok == 0 {
        let err = io::Error::last_os_error();
        return Err(if err.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) {
            "denied"
        } else {
            "failed"
        });
    }

    let mut raw: *mut u16 = std::ptr::null_mut();
    // SAFETY: sid_buffer 中是有效 SID；ConvertSidToStringSidW 分配的输出由 LocalFree 释放。
    let ok = unsafe { ConvertSidToStringSidW(sid_buffer.as_mut_ptr().cast(), &mut raw) };
    if ok == 0 {
        return Err("failed");
    }
    let text = unsafe { wide_to_string(raw) };
    // SAFETY: raw 由 ConvertSidToStringSidW 通过 LocalAlloc 分配。
    unsafe { LocalFree(raw.cast()) };
    (!text.is_empty()).then_some(text).ok_or("failed")
}

fn state_name(state: u32) -> &'static str {
    match state {
        1 => "stopped",
        2 => "start_pending",
        3 => "stop_pending",
        4 => "running",
        5 => "continue_pending",
        6 => "pause_pending",
        7 => "paused",
        _ => "unknown",
    }
}

fn start_type_name(start: u32) -> Option<&'static str> {
    match start {
        0 => Some("boot"),
        1 => Some("system"),
        2 => Some("auto"),
        3 => Some("demand"),
        4 => Some("disabled"),
        _ => None,
    }
}

/// 服务配置里的 `ImagePath` 常带引号、`\??\` 前缀，甚至是 `svchost.exe -k netsvcs`。
///
/// 这里**只做去噪**，不展开 `%SystemRoot%`（那需要 ExpandEnvironmentStrings，且不同来源
/// 的语义不同）：把外层引号去掉、去掉 `\??\`、若带参数则只保留第一个 `.exe` 之前的部分。
fn clean_binary_path(raw: &str) -> Option<String> {
    let text = raw.trim();
    if text.is_empty() {
        return None;
    }
    let unquoted = if let Some(rest) = text.strip_prefix('"') {
        rest.split('"').next().unwrap_or(rest).trim().to_string()
    } else if let Some(rest) = text.strip_prefix(r"\??\") {
        rest.trim().to_string()
    } else {
        text.to_string()
    };
    // `svchost.exe -k netsvcs` / `C:\x\a.exe /service`：只保留可执行文件本身。
    if let Some(rest) = unquoted.strip_prefix(r"\??\") {
        return Some(rest.trim().to_string());
    }
    let cut = unquoted
        .to_ascii_lowercase()
        .find(".exe")
        .map(|index| index + 4)
        .unwrap_or(unquoted.len());
    let path = unquoted[..cut].trim();
    (!path.is_empty()).then(|| path.to_string())
}

fn to_wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

unsafe fn wide_to_string(raw: *const u16) -> String {
    if raw.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while *raw.add(len) != 0 {
        len += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(raw, len))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_path_noise_is_stripped() {
        assert_eq!(
            clean_binary_path(r#""C:\Program Files\App\app.exe" -k netsvcs"#).as_deref(),
            Some(r"C:\Program Files\App\app.exe")
        );
        assert_eq!(
            clean_binary_path(r"\??\C:\Windows\System32\svchost.exe -k netsvcs").as_deref(),
            Some(r"C:\Windows\System32\svchost.exe")
        );
        assert_eq!(
            clean_binary_path(r"C:\Windows\System32\drivers\x.sys").as_deref(),
            Some(r"C:\Windows\System32\drivers\x.sys")
        );
        assert_eq!(clean_binary_path("   "), None);
    }

    #[test]
    fn state_and_start_type_names_are_stable_tokens() {
        assert_eq!(state_name(4), "running");
        assert_eq!(state_name(1), "stopped");
        assert_eq!(state_name(999), "unknown");
        assert_eq!(start_type_name(2), Some("auto"));
        assert_eq!(start_type_name(4), Some("disabled"));
        assert_eq!(start_type_name(99), None);
    }

    #[test]
    fn well_known_service_accounts_resolve_to_their_documented_sids() {
        assert_eq!(
            account_name_to_sid("LocalSystem").as_deref(),
            Ok("S-1-5-18")
        );
        assert_eq!(
            account_name_to_sid(r"NT AUTHORITY\NetworkService").as_deref(),
            Ok("S-1-5-20")
        );
        assert!(account_name_to_sid("definitely-not-a-real-account-xyz").is_err());
    }

    /// 真机：本机一定有服务（Windows 上 100+ 是常态，但沙箱里可能只有几个）。
    #[test]
    fn live_services_are_enumerable() {
        let services = list_services().expect("枚举服务");
        assert!(!services.is_empty(), "Windows 上不可能一个服务都没有");
        // 至少有一条能读到配置（权限允许时）。
        let with_config = services.iter().filter(|s| s.start_type.is_some()).count();
        assert!(with_config > 0, "服务配置一条都读不到：{services:?}");
        let with_sid = services
            .iter()
            .filter(|service| service.account_sid_status == Some("ok"))
            .count();
        assert!(with_sid > 0, "至少应有一个服务账户能解析出 SID");
        for service in &services {
            if let Some(status) = service.account_sid_status {
                assert!(
                    ["ok", "denied", "failed"].contains(&status),
                    "{}: 未知账户 SID 状态 {status}",
                    service.name
                );
                if status == "ok" {
                    assert!(
                        service
                            .account_sid
                            .as_deref()
                            .is_some_and(|sid| sid.starts_with("S-1-")),
                        "{}: ok 必须有形如 S-1- 的 SID",
                        service.name
                    );
                } else {
                    assert!(
                        service.account_sid.is_none(),
                        "{}: 解析失败时不能带 SID",
                        service.name
                    );
                }
            }
        }
        // 每一行的形态都要稳：名字非空、状态是稳定 token（页面按它着色）。
        for service in &services {
            assert!(!service.name.trim().is_empty(), "服务名不能为空");
            assert!(
                [
                    "running",
                    "stopped",
                    "paused",
                    "unknown",
                    "start_pending",
                    "stop_pending",
                    "continue_pending",
                    "pause_pending"
                ]
                .contains(&service.state),
                "{}: 状态 `{}` 不是稳定 token",
                service.name,
                service.state
            );
            if let Some(start) = service.start_type {
                assert!(
                    ["boot", "system", "auto", "demand", "disabled"].contains(&start),
                    "{}: 启动类型 `{start}` 不是稳定 token",
                    service.name
                );
            }
        }
        for service in services.iter().take(3) {
            println!(
                "service={} display={:?} state={} start={:?} path={:?}",
                service.name,
                service.display_name,
                service.state,
                service.start_type,
                service.executable_path
            );
        }
    }

    #[test]
    fn lightweight_service_listing_does_not_resolve_account_sids() {
        let services = list_services_without_sid().expect("轻量枚举服务");
        assert!(!services.is_empty());
        assert!(
            services.iter().all(
                |service| service.account_sid.is_none() && service.account_sid_status.is_none()
            ),
            "diagnose 的轻量枚举不应触发账户 SID 查询"
        );
    }

    #[test]
    fn running_services_are_mapped_to_their_process_ids() {
        let services = list_services().expect("枚举服务");
        assert!(
            services
                .iter()
                .any(|service| service.state == "running" && service.process_id.is_some()),
            "运行中的服务应带有 PID"
        );
        let by_pid = running_services_by_pid().expect("按 PID 映射服务");
        assert!(!by_pid.is_empty(), "至少应有一个带 PID 的运行服务");
        for (pid, names) in &by_pid {
            assert!(*pid != 0, "PID 0 不应进入进程映射");
            assert!(!names.is_empty());
            assert!(names.windows(2).all(|pair| pair[0] < pair[1]));
        }
    }
}

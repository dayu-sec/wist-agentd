//! Windows 进程表的补充取数：**进程账户（SID）**。
//!
//! 为什么需要这一层：`sysinfo` 能给出 pid / 父 pid / 映像路径 / 命令行，但**给不出 SID**。
//! 而账号契约（`docs/design/windows-account-identity.md`）定的是 SID——名字会变、可重名，
//! SID 不会。Windows 上的"这个进程以谁在跑"只能用令牌问。
//!
//! 失败分两种，不能糊在一起：
//!
//! * `Denied`：`OpenProcess` / `OpenProcessToken` 被拒（PPL 进程、系统进程）。
//!   这不是 bug，是**正常状态**——进程表里本来就有几个打不开的。
//! * `Failed`：其它错误（进程已退出等）。

use std::io;

/// 取一个进程的账户 SID。
#[derive(Debug)]
pub(crate) enum SidError {
    /// 权限不足：PPL / 受保护进程，连查询令牌都不允许。
    Denied,
    /// 其它失败（进程已退出、句柄失效……）：存文本，调用方只需要"为什么"。
    Failed(String),
}

impl SidError {
    pub(crate) fn as_str(&self) -> &'static str {
        match self {
            SidError::Denied => "denied",
            SidError::Failed(_) => "failed",
        }
    }
}

/// 查 `pid` 的账户 SID（形如 `S-1-5-18`）。
pub(crate) fn process_sid(pid: u32) -> Result<String, SidError> {
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_ACCESS_DENIED, HANDLE, LocalFree};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    unsafe {
        let process: HANDLE = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if process.is_null() {
            let err = io::Error::last_os_error();
            return Err(classify(err));
        }
        let mut token: HANDLE = std::ptr::null_mut();
        let opened = windows_sys::Win32::System::Threading::OpenProcessToken(
            process,
            TOKEN_QUERY,
            &mut token,
        );
        CloseHandle(process);
        if opened == 0 {
            return Err(classify(io::Error::last_os_error()));
        }

        // 先问长度（预期失败 + ERROR_INSUFFICIENT_BUFFER）。
        let mut needed: u32 = 0;
        GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
        if needed == 0 {
            let err = io::Error::last_os_error();
            CloseHandle(token);
            return Err(classify(err));
        }
        let mut buffer = vec![0u8; needed as usize];
        let ok = GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr() as *mut core::ffi::c_void,
            needed,
            &mut needed,
        );
        CloseHandle(token);
        if ok == 0 {
            return Err(classify(io::Error::last_os_error()));
        }

        let user: &TOKEN_USER = &*(buffer.as_ptr() as *const TOKEN_USER);
        sid_to_string(user.User.Sid).map_err(|err| {
            if err.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) {
                SidError::Denied
            } else {
                SidError::Failed(err.to_string())
            }
        })
        .map(|sid| {
            // 字符串由 LocalAlloc 分配，用完要 LocalFree（见 sid_to_string 内部）。
            sid
        })
        .map(|sid| {
            let _ = LocalFree as unsafe extern "system" fn(*mut core::ffi::c_void) -> *mut core::ffi::c_void;
            sid
        })
    }
}

fn classify(err: io::Error) -> SidError {
    // 5 = ERROR_ACCESS_DENIED：PPL / 受保护进程的**正常**结果。
    if err.raw_os_error() == Some(5) {
        SidError::Denied
    } else {
        SidError::Failed(err.to_string())
    }
}

/// `ConvertSidToStringSidW` → `S-1-5-21-...`，并把缓冲区释放掉。
unsafe fn sid_to_string(sid: *mut core::ffi::c_void) -> io::Result<String> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;

    let mut raw: *mut u16 = std::ptr::null_mut();
    // Rust 2024：unsafe fn 内部也要显式 unsafe 块。
    let ok = unsafe { ConvertSidToStringSidW(sid, &mut raw) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut len = 0usize;
    while *raw.add(len) != 0 {
        len += 1;
    }
    let text = String::from_utf16_lossy(std::slice::from_raw_parts(raw, len));
    unsafe { LocalFree(raw as *mut core::ffi::c_void) };
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 真机：自己的进程一定有 SID，且形如 `S-1-...`。
    #[test]
    fn the_current_process_has_a_well_formed_sid() {
        let sid = process_sid(std::process::id()).expect("自己的 SID");
        assert!(sid.starts_with("S-1-"), "{sid}");
        assert_eq!(sid, sid.trim());
        assert!(!sid.contains(' '), "{sid}");
    }

    /// 不存在的 pid：必须是 `Failed`（进程没了），不能报成 `Denied`。
    #[test]
    fn a_missing_pid_is_a_failure_not_a_denial() {
        match process_sid(0xFFFF_FFF0) {
            Err(SidError::Failed(_)) => {}
            other => panic!("不存在/已退出的 pid 应是 Failed，实际 {other:?}"),
        }
    }


    /// 人工核对用：打印前几行（`--ignored --nocapture`）。
    #[test]
    #[ignore = "需要真实进程表，仅用于人工核对"]
    fn live_process_table_snapshot() {
        let (processes, extras) = super::super::list_processes_with_extras().expect("进程表");
        for process in processes.iter().take(5) {
            let extra = extras.get(&process.pid).cloned().unwrap_or_default();
            println!(
                "pid={} name={:?} ppid={:?} sid={:?} status={:?} path={:?}",
                process.pid,
                process.name,
                extra.ppid,
                extra.account_sid,
                extra.account_status,
                extra.executable_path
            );
        }
    }

    /// 整张进程表：每个进程都要有账户状态，且状态只能是 ok / denied / failed。
    ///
    /// 不写死 pid 4/8 那类"系统进程"：它们的 pid 在不同版本上是变的（这台机上 8 号
    /// 甚至不存在，OpenProcess 直接 87）。测"表的形状"比测"某个 pid"稳。
    #[test]
    fn the_process_table_carries_account_status_for_every_row() {
        let (processes, extras) = super::super::list_processes_with_extras().expect("进程表");
        // 不假设"机器上有一百个进程"：受限环境（容器 / 沙箱）里只看得见几个。
        assert!(!processes.is_empty(), "进程表不该是空的");
        let own = std::process::id();
        assert!(
            processes.iter().any(|process| process.pid == own),
            "自己的进程必须在表里"
        );

        let mut ok = 0usize;
        let mut unreadable = 0usize;
        for process in &processes {
            let extra = extras
                .get(&process.pid)
                .unwrap_or_else(|| panic!("进程 {} 缺 extras", process.pid));
            match extra.account_status {
                Some("ok") => {
                    ok += 1;
                    let sid = extra.account_sid.as_ref().expect("ok 必须有 SID");
                    assert!(sid.starts_with("S-1-"), "{}: {sid}", process.pid);
                }
                // 打不开是正常状态（PPL / 系统进程），不能算错。
                Some("denied") | Some("failed") => unreadable += 1,
                other => panic!("账户状态只能是 ok/denied/failed：{other:?}"),
            }
        }
        assert!(ok > 0, "至少自己的进程能读到账户");
        let own_status = extras
            .get(&own)
            .and_then(|extra| extra.account_status);
        assert_eq!(own_status, Some("ok"), "自己的 SID 必须读得到");
        let _ = unreadable;
    }
}

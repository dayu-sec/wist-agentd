//! Windows 会话枚举（WTS API）。
//!
//! 用 `WTSEnumerateSessionsW` 拿会话槽位，再逐个 `WTSQuerySessionInformationW` 问
//! 用户名/域/窗口站/客户端名。**不查 SID**：`WTSQueryUserToken` 需要
//! `SeTcbPrivilege`（只有 SYSTEM 有），以普通权限跑会失败——与其给一个有时有有时无的
//! 字段，不如先给稳定的 `DOMAIN\user`；SID 后续通过进程表（我们已有 SID）反查。

use std::io;

use windows_sys::Win32::System::RemoteDesktop::{
    WTS_CURRENT_SERVER_HANDLE, WTS_INFO_CLASS, WTS_SESSION_INFOW, WTSClientName, WTSDomainName,
    WTSEnumerateSessionsW, WTSFreeMemory, WTSQuerySessionInformationW, WTSUserName,
    WTSWinStationName,
};

use super::session::{SessionRow, state_token};

/// 枚举本机全部会话。失败返回 io 错误（调用方转成 probe failed，不伪装成"没有会话"）。
pub(crate) fn list_sessions() -> io::Result<Vec<SessionRow>> {
    unsafe {
        let mut info: *mut WTS_SESSION_INFOW = std::ptr::null_mut();
        let mut count: u32 = 0;
        let ok = WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &mut info, &mut count);
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let sessions = std::slice::from_raw_parts(info, count as usize);
        let mut rows = Vec::with_capacity(count as usize);
        for session in sessions {
            let id = session.SessionId;
            rows.push(SessionRow {
                id,
                // `State` 是 `WTS_CONNECTSTATE_CLASS`（i32）
                state: state_token(session.State as i32),
                user: query_string(id, WTSUserName),
                domain: query_string(id, WTSDomainName),
                station: query_string(id, WTSWinStationName),
                client_name: query_string(id, WTSClientName).filter(|name| !name.is_empty()),
            });
        }
        WTSFreeMemory(info as *mut core::ffi::c_void);
        rows.sort_by_key(|row| row.id);
        Ok(rows)
    }
}

/// 问一个会话的某类字符串信息；失败 = `None`（例如服务会话没有用户名）。
unsafe fn query_string(session_id: u32, class: WTS_INFO_CLASS) -> Option<String> {
    let mut buffer: *mut u16 = std::ptr::null_mut();
    let mut bytes: u32 = 0;
    let ok = WTSQuerySessionInformationW(
        WTS_CURRENT_SERVER_HANDLE,
        session_id,
        class,
        &mut buffer,
        &mut bytes,
    );
    if ok == 0 || buffer.is_null() || bytes < 2 {
        if !buffer.is_null() {
            WTSFreeMemory(buffer as *mut core::ffi::c_void);
        }
        return None;
    }
    let len = (bytes as usize / 2).saturating_sub(1); // 去掉结尾 NUL
    let value = String::from_utf16_lossy(std::slice::from_raw_parts(buffer, len));
    WTSFreeMemory(buffer as *mut core::ffi::c_void);
    Some(value)
}

#[cfg(test)]
mod tests {
    /// 真机：枚举结果必须非空，且至少有一条会话的状态不是 `unknown`
    /// （全是 unknown 说明 `WTS_SESSION_INFOW` 的字段读错了）。
    #[test]
    fn live_enumeration_reads_real_sessions() {
        let rows = super::list_sessions().expect("enumerate");
        assert!(!rows.is_empty());
        assert!(
            rows.iter().any(|row| row.state != "unknown"),
            "全部会话都是 unknown：结构体字段读错位了"
        );
    }
}

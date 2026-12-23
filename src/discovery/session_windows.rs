//! Windows 会话枚举（WTS API）。
//!
//! 用 `WTSEnumerateSessionsW` 拿会话槽位，再逐个 `WTSQuerySessionInformationW` 问
//! 用户名/域/窗口站/客户端名。**不查 SID**：`WTSQueryUserToken` 需要
//! `SeTcbPrivilege`（只有 SYSTEM 有），以普通权限跑会失败——与其给一个有时有有时无的
//! 字段，不如先给稳定的 `DOMAIN\user`；SID 后续通过进程表（我们已有 SID）反查。

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};

use windows_sys::Win32::System::RemoteDesktop::{
    WTS_CLIENT_ADDRESS, WTS_CURRENT_SERVER_HANDLE, WTS_INFO_CLASS, WTS_SESSION_INFOW,
    WTSClientAddress, WTSClientName, WTSDomainName, WTSEnumerateSessionsW, WTSFreeMemory,
    WTSINFOEXW, WTSQuerySessionInformationW, WTSSessionInfoEx, WTSUserName, WTSWinStationName,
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
                client_address: client_address(id),
                logon_time: logon_time(id),
            });
        }
        WTSFreeMemory(info as *mut core::ffi::c_void);
        rows.sort_by_key(|row| row.id);
        Ok(rows)
    }
}

/// 客户端 IP：`WTSClientAddress` 返回 `WTS_CLIENT_ADDRESS`。Win32 文档规定：
/// IPv4 的原始 4 字节在 `Address[2..6]`（前两字节是填充）；IPv6 的 16 字节是
/// 裸 IPv6 地址，直接从 `Address[0..16]` 开始，没有 2 字节偏移。
fn decode_client_address(address: &WTS_CLIENT_ADDRESS) -> Option<String> {
    let raw = &address.Address;
    let ip = match address.AddressFamily {
        2 => {
            let value = Ipv4Addr::new(raw[2], raw[3], raw[4], raw[5]);
            (!value.is_unspecified()).then(|| value.to_string())
        }
        23 => {
            let mut bytes = [0u8; 16];
            bytes.copy_from_slice(&raw[0..16]);
            let value = Ipv6Addr::from(bytes);
            (!value.is_unspecified()).then(|| value.to_string())
        }
        _ => None,
    };
    ip
}

fn client_address(session_id: u32) -> Option<String> {
    let mut buffer: *mut u16 = std::ptr::null_mut();
    let mut bytes: u32 = 0;
    // SAFETY: buffer 由 WTS API 分配，在函数末尾用 WTSFreeMemory 释放。
    let ok = unsafe {
        WTSQuerySessionInformationW(
            WTS_CURRENT_SERVER_HANDLE,
            session_id,
            WTSClientAddress,
            &mut buffer,
            &mut bytes,
        )
    };
    if ok == 0 || buffer.is_null() || (bytes as usize) < std::mem::size_of::<WTS_CLIENT_ADDRESS>() {
        if !buffer.is_null() {
            // SAFETY: 该缓冲区由 WTS API 分配。
            unsafe { WTSFreeMemory(buffer.cast()) };
        }
        return None;
    }
    // SAFETY: API 按 WTS_CLIENT_ADDRESS 填充且 bytes 已校验足够大。
    let result = unsafe { decode_client_address(&*buffer.cast::<WTS_CLIENT_ADDRESS>()) };
    // SAFETY: 释放上面 WTSQuerySessionInformationW 分配的缓冲区。
    unsafe { WTSFreeMemory(buffer.cast()) };
    result
}

/// `WTSINFOEXW.LogonTime` 是 Windows FILETIME（自 1601-01-01 UTC 起的 100ns 数）。
/// 转成 UTC RFC3339；0/非法值返回 None，绝不把 1601 或本地时间当成登录时间。
fn filetime_to_rfc3339(filetime: i64) -> Option<String> {
    const OFFSET_1601_TO_1970_100NS: i64 = 116_444_736_000_000_000;
    let ticks = filetime.checked_sub(OFFSET_1601_TO_1970_100NS)?;
    if ticks < 0 {
        return None;
    }
    let seconds = ticks / 10_000_000;
    let nanos = (ticks % 10_000_000) * 100;
    let timestamp = seconds as i128 * 1_000_000_000 + nanos as i128;
    let dt = time::OffsetDateTime::from_unix_timestamp_nanos(timestamp).ok()?;
    dt.format(&time::format_description::well_known::Rfc3339)
        .ok()
}

fn logon_time(session_id: u32) -> Option<String> {
    let mut buffer: *mut u16 = std::ptr::null_mut();
    let mut bytes: u32 = 0;
    // SAFETY: buffer 由 WTS API 分配；传统 WTSLogonTime 已不支持，使用 WTSINFOEXW。
    let ok = unsafe {
        WTSQuerySessionInformationW(
            WTS_CURRENT_SERVER_HANDLE,
            session_id,
            WTSSessionInfoEx,
            &mut buffer,
            &mut bytes,
        )
    };
    if ok == 0 || buffer.is_null() || (bytes as usize) < std::mem::size_of::<WTSINFOEXW>() {
        if !buffer.is_null() {
            // SAFETY: 该缓冲区由 WTS API 分配。
            unsafe { WTSFreeMemory(buffer.cast()) };
        }
        return None;
    }
    // SAFETY: API 返回 WTSINFOEXW；Level == 1 时有效成员是 WTSInfoExLevel1。
    let result = unsafe {
        let info = &*buffer.cast::<WTSINFOEXW>();
        if info.Level == 1 {
            filetime_to_rfc3339(info.Data.WTSInfoExLevel1.LogonTime)
        } else {
            None
        }
    };
    // SAFETY: 释放上面 WTSQuerySessionInformationW 分配的缓冲区。
    unsafe { WTSFreeMemory(buffer.cast()) };
    result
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
    use super::WTS_CLIENT_ADDRESS;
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
        assert!(
            rows.iter().any(|row| row
                .logon_time
                .as_deref()
                .is_some_and(|time| time.ends_with('Z'))),
            "WTSINFOEX 应返回至少一个带 UTC 登录时间的会话：{rows:?}"
        );
    }

    #[test]
    fn filetime_is_rendered_as_utc_rfc3339_or_omitted() {
        assert_eq!(
            super::filetime_to_rfc3339(116_444_736_000_000_000 + 10_000_000).as_deref(),
            Some("1970-01-01T00:00:01Z")
        );
        assert_eq!(super::filetime_to_rfc3339(0), None);
        assert_eq!(super::filetime_to_rfc3339(-1), None);
    }

    #[test]
    fn client_address_decodes_ipv4_and_ipv6_from_sockaddr_offset() {
        let mut address = WTS_CLIENT_ADDRESS::default();
        address.AddressFamily = 2;
        address.Address[2..6].copy_from_slice(&[10, 0, 0, 5]);
        assert_eq!(
            super::decode_client_address(&address).as_deref(),
            Some("10.0.0.5")
        );

        address.AddressFamily = 2;
        address.Address.fill(0);
        assert_eq!(super::decode_client_address(&address), None);

        address.AddressFamily = 23;
        address.Address[0..16]
            .copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        assert_eq!(
            super::decode_client_address(&address).as_deref(),
            Some("2001:db8::1")
        );
    }
}

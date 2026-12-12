//! Windows 监听端点：`GetExtendedTcpTable` / `GetExtendedUdpTable`。
//!
//! 与 Linux 的差别：Windows 的表**直接给所有者 PID**，不需要从 socket inode 反查进程。
//! 但"端点表快照"与"进程表快照"不是同一时刻，归属仍要标置信度——
//! 分组与置信度由 `super::apply_owner_groups` 统一处理，这里只负责把表读出来。
//!
//! 只取 **监听中的 TCP**（`TCP_TABLE_OWNER_PID_LISTENER`）与**已绑定的 UDP**：
//! 已建立的 TCP 连接不是"服务在听"，把它们算进来会把资产清单变成连接清单。

use std::ffi::c_void;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};

use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID,
    MIB_UDP6ROW_OWNER_PID, MIB_UDPROW_OWNER_PID, TCP_TABLE_OWNER_PID_LISTENER, UDP_TABLE_OWNER_PID,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

use super::ObservedServiceEndpoint;

pub(super) fn discover() -> io::Result<Vec<ObservedServiceEndpoint>> {
    let mut endpoints = Vec::new();
    endpoints.extend(tcp4()?);
    endpoints.extend(tcp6()?);
    endpoints.extend(udp4()?);
    endpoints.extend(udp6()?);
    Ok(endpoints)
}

fn tcp4() -> io::Result<Vec<ObservedServiceEndpoint>> {
    let buffer = table_buffer(|ptr, size| unsafe {
        GetExtendedTcpTable(
            ptr,
            size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_LISTENER,
            0,
        )
    })?;
    let rows = rows::<MIB_TCPROW_OWNER_PID>(&buffer);
    Ok(rows
        .iter()
        .filter_map(|row| {
            endpoint(
                "tcp",
                Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes()).to_string(),
                local_port(row.dwLocalPort),
                row.dwOwningPid,
            )
        })
        .collect())
}

fn tcp6() -> io::Result<Vec<ObservedServiceEndpoint>> {
    let buffer = table_buffer(|ptr, size| unsafe {
        GetExtendedTcpTable(
            ptr,
            size,
            0,
            AF_INET6 as u32,
            TCP_TABLE_OWNER_PID_LISTENER,
            0,
        )
    })?;
    let rows = rows::<MIB_TCP6ROW_OWNER_PID>(&buffer);
    Ok(rows
        .iter()
        .filter_map(|row| {
            endpoint(
                "tcp",
                Ipv6Addr::from(row.ucLocalAddr).to_string(),
                local_port(row.dwLocalPort),
                row.dwOwningPid,
            )
        })
        .collect())
}

fn udp4() -> io::Result<Vec<ObservedServiceEndpoint>> {
    let buffer = table_buffer(|ptr, size| unsafe {
        GetExtendedUdpTable(ptr, size, 0, AF_INET as u32, UDP_TABLE_OWNER_PID, 0)
    })?;
    let rows = rows::<MIB_UDPROW_OWNER_PID>(&buffer);
    Ok(rows
        .iter()
        .filter_map(|row| {
            endpoint(
                "udp",
                Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes()).to_string(),
                local_port(row.dwLocalPort),
                row.dwOwningPid,
            )
        })
        .collect())
}

fn udp6() -> io::Result<Vec<ObservedServiceEndpoint>> {
    let buffer = table_buffer(|ptr, size| unsafe {
        GetExtendedUdpTable(ptr, size, 0, AF_INET6 as u32, UDP_TABLE_OWNER_PID, 0)
    })?;
    let rows = rows::<MIB_UDP6ROW_OWNER_PID>(&buffer);
    Ok(rows
        .iter()
        .filter_map(|row| {
            endpoint(
                "udp",
                Ipv6Addr::from(row.ucLocalAddr).to_string(),
                local_port(row.dwLocalPort),
                row.dwOwningPid,
            )
        })
        .collect())
}

fn endpoint(protocol: &str, local_ip: String, local_port: u16, pid: u32) -> Option<ObservedServiceEndpoint> {
    // 端口 0 不是"服务在听"，是未绑定 / 保留。
    if local_port == 0 {
        return None;
    }
    Some(ObservedServiceEndpoint {
        protocol: protocol.to_string(),
        local_ip,
        local_port,
        // Windows 没有 socket inode：用 PID 当同 (proto, ip, port) 下的判别位。
        // 多进程 bind 同一端口时，resource_id 因此不会互相覆盖。
        socket_inode: format!("pid:{pid}"),
        pid: (pid != 0).then_some(pid),
        process_identity: None,
        process_name: None,
        cgroup_path: None,
        container_id: None,
        owner_count: None,
        binding_confidence: None,
    })
}

/// 端口字段是网络字节序（低 16 位有效）。
fn local_port(raw: u32) -> u16 {
    u16::from_be((raw & 0xFFFF) as u16)
}

/// 先把表读进缓冲：第一次调用拿所需大小，第二次调用取数据。
fn table_buffer(mut call: impl FnMut(*mut c_void, *mut u32) -> u32) -> io::Result<Vec<u8>> {
    let mut size: u32 = 0;
    let rc = call(std::ptr::null_mut(), &mut size);
    if rc != ERROR_SUCCESS && rc != ERROR_INSUFFICIENT_BUFFER {
        return Err(io::Error::from_raw_os_error(rc as i32));
    }
    // 空表时 size 可能是 0（或只有 4 字节的条目数），交给 `rows` 处理。
    let mut buffer = vec![0u8; size as usize];
    let rc = call(buffer.as_mut_ptr() as *mut c_void, &mut size);
    if rc != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(rc as i32));
    }
    Ok(buffer)
}

/// 表结构是 `{ u32 条目数; 行[条目数] }`。条目数按缓冲长度夹一次，绝不越界读。
///
/// 用 `read_unaligned` 逐行拷贝：`Vec<u8>` 的指针对行结构没有对齐保证，
/// 直接 `from_raw_parts` 成 `&[T]` 在严格意义上算 UB。
fn rows<T: Copy>(buffer: &[u8]) -> Vec<T> {
    if buffer.len() < 4 {
        return Vec::new();
    }
    // SAFETY: 首 4 字节是 API 填的 `dwNumEntries`；只读 4 字节，且用 `read_unaligned`。
    let count = unsafe { std::ptr::read_unaligned(buffer.as_ptr() as *const u32) } as usize;
    let available = (buffer.len() - 4) / std::mem::size_of::<T>();
    let count = count.min(available);
    let mut out = Vec::with_capacity(count);
    for index in 0..count {
        // SAFETY: 已按缓冲区容量夹过，索引不会越界；逐行 `read_unaligned` 拷贝。
        let row = unsafe {
            std::ptr::read_unaligned(
                buffer
                    .as_ptr()
                    .add(4 + index * std::mem::size_of::<T>())
                    as *const T,
            )
        };
        out.push(row);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{local_port, rows};

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[repr(C)]
    struct Row {
        a: u32,
        b: u32,
    }

    fn table(rows_data: &[Row], declared: u32) -> Vec<u8> {
        let mut bytes = declared.to_le_bytes().to_vec();
        for row in rows_data {
            bytes.extend_from_slice(&row.a.to_le_bytes());
            bytes.extend_from_slice(&row.b.to_le_bytes());
        }
        bytes
    }

    #[test]
    fn port_is_decoded_from_network_byte_order() {
        // Windows 把端口放在低 16 位、网络字节序：443 = 0x01BB → 高字节在前。
        assert_eq!(local_port(0x0000_BB01), 443);
        assert_eq!(local_port(0x0000_5000), 80);
        assert_eq!(local_port(0x0000_0000), 0);
    }

    #[test]
    fn row_count_is_clamped_to_the_buffer() {
        let data = [Row { a: 1, b: 2 }, Row { a: 3, b: 4 }];
        // 声明 2 行、缓冲里也只有 2 行：都读出来。
        assert_eq!(rows::<Row>(&table(&data, 2)), data);
        // 声明比缓冲多（API 竞争导致的截断）：只能读缓冲里实际有的行。
        assert_eq!(rows::<Row>(&table(&data, 9)), data);
        // 声明比缓冲少：只读声明的行数。
        assert_eq!(rows::<Row>(&table(&data, 1)), vec![data[0]]);
        // 空表 / 只有条目数的缓冲。
        assert!(rows::<Row>(&table(&[], 0)).is_empty());
        assert!(rows::<Row>(&[]).is_empty());
        assert!(rows::<Row>(&[1, 0]).is_empty());
    }
}

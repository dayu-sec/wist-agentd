//! 暴露面调查的本机入站观测：在灯塔认领/探测窗口内观察指向本机端口的入站 TCP SYN。
//!
//! 为什么在调查里直接做：灯塔返回 `reachable` 只证明「出口地址:端口有人完成了 TCP 握手」，
//! 可能是本机服务，也可能是 LB/反代/防火墙代答或共享 NAT 后的另一台机器。要确认
//! `terminated_at_host`，必须在**同一次调查的探测窗口内**从本机侧看到那条入站连接；
//! 不能在事后再去 join 流量库（那样既可能已过保留期，也有时间差）。
//!
//! 实现约束：
//! - Linux 用 `AF_INET / SOCK_RAW / IPPROTO_TCP`、Windows 用 `SOCK_RAW / SIO_RCVALL`
//!   短时只读观测（Linux 需要 root 或 `CAP_NET_RAW`；Windows 需要管理员权限）；
//!   只解析 IP/TCP 头部与标志位，不读取、不落盘应用层载荷；
//! - 只认「目的地址是本机地址、SYN=1 且 ACK=0」的包；端口集模式只看本次提交的探测端口，
//!   全端口模式（外部地址探测）看全部 TCP 目的端口以捕获端口映射后的本地端口；
//! - 其它平台 / 无权限 / 取不到本机地址时返回 `None`：报告保持 `terminated_at_host=unconfirmed`，
//!   并明确记录本机观测不可用，不伪装成「未观察到」。

use std::collections::HashSet;
use std::net::Ipv4Addr;

/// 一次窗口内观察到的入站 SYN（只保留报告需要的字段）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct InboundSyn {
    pub src_ip: Ipv4Addr,
    pub src_port: u16,
    pub dst_port: u16,
    /// IP 头 TTL（供探测信标匹配：`marker_ttl - ttl = hops`）。
    pub ttl: u8,
    /// IP 头 TOS 字节（DSCP 在高 6 位；用于逐目标信标）。
    pub tos: u8,
    /// 观测到该包的本机时刻（用于与外部目标探测时间窗对齐）。
    pub observed_at: time::OffsetDateTime,
}

/// 上限：覆盖单次最多 256 个提交端口、全端口映射观测与重传，同时避免 2 秒窗口内的异常扫描撑大内存。
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
const MAX_RECORDED_HITS: usize = 512;
/// 原始套接字读超时：决定停止信号的最长响应延迟。
#[cfg(any(target_os = "linux", target_os = "windows"))]
const READ_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(100);

/// 记录一条命中：去重且不超过上限（重传不应挤占其它端口的名额）。
///
/// 去重看连接四元组中的 `src_ip/src_port/dst_port`，**不看 `observed_at`**：
/// 同一 SYN 的重传时间不同，但仍是同一次探测，不能当成多条命中（否则时间窗内
/// 会出现多条候选导致“有歧义”而无法确认终止归属）。保留首次观测时刻。
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
fn record_inbound_hit(hits: &mut Vec<InboundSyn>, hit: InboundSyn) {
    if hits.len() >= MAX_RECORDED_HITS
        || hits.iter().any(|existing| {
            existing.src_ip == hit.src_ip
                && existing.src_port == hit.src_port
                && existing.dst_port == hit.dst_port
        })
    {
        return;
    }
    hits.push(hit);
}

#[cfg_attr(
    not(any(target_os = "linux", target_os = "windows", test)),
    allow(dead_code)
)]
fn local_ipv4_octets() -> HashSet<[u8; 4]> {
    crate::discovery::network::local_ip_addresses()
        .iter()
        .filter_map(|entry| {
            let cidr = entry.split_whitespace().last()?;
            let ip = cidr.split('/').next()?;
            ip.parse::<Ipv4Addr>().ok().map(|value| value.octets())
        })
        .collect()
}

/// 解析一个 IPv4 包；仅当它是发往本机目标端口的入站纯 SYN 时返回命中。
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
fn parse_inbound_syn(
    packet: &[u8],
    ports: &HashSet<u16>,
    local_addrs: &HashSet<[u8; 4]>,
) -> Option<InboundSyn> {
    parse_inbound_syn_inner(packet, local_addrs, |port| ports.contains(&port))
}

/// 全端口观测版本（外部地址探测用于捕获端口映射后的本地端口）：接受任意 TCP 目的端口。
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
fn parse_inbound_syn_all(packet: &[u8], local_addrs: &HashSet<[u8; 4]>) -> Option<InboundSyn> {
    parse_inbound_syn_inner(packet, local_addrs, |_| true)
}

#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
fn parse_inbound_syn_inner(
    packet: &[u8],
    local_addrs: &HashSet<[u8; 4]>,
    accept_port: impl Fn(u16) -> bool,
) -> Option<InboundSyn> {
    if packet.len() < 20 || packet[0] >> 4 != 4 {
        return None;
    }
    // 分片包（MF=1 或片偏移 != 0）不保证有完整 TCP 头，不作为可解析证据。
    let flags_frag = u16::from_be_bytes([packet[6], packet[7]]);
    if flags_frag & 0x3fff != 0 {
        return None;
    }
    let ihl = usize::from(packet[0] & 0x0f) * 4;
    if ihl < 20 || packet.len() < ihl + 20 || packet[9] != 6 {
        return None;
    }
    let src = [packet[12], packet[13], packet[14], packet[15]];
    let dst = [packet[16], packet[17], packet[18], packet[19]];
    let tos = packet[1];
    let ttl = packet[8];
    // 只认进入本机的包：目的地址必须是本机地址；本机自发/回环流量不算入站证据。
    if local_addrs.is_empty() || !local_addrs.contains(&dst) || local_addrs.contains(&src) {
        return None;
    }
    let tcp = &packet[ihl..];
    let src_port = u16::from_be_bytes([tcp[0], tcp[1]]);
    let dst_port = u16::from_be_bytes([tcp[2], tcp[3]]);
    let flags = tcp[13];
    let syn = flags & 0x02 != 0;
    let ack = flags & 0x10 != 0;
    let fin_or_rst = flags & 0x05 != 0;
    if !syn || ack || fin_or_rst || !accept_port(dst_port) {
        return None;
    }
    Some(InboundSyn {
        src_ip: Ipv4Addr::from(src),
        src_port,
        dst_port,
        ttl,
        tos,
        observed_at: time::OffsetDateTime::now_utc(),
    })
}

#[cfg(target_os = "linux")]
mod platform {
    use super::*;
    use std::io;
    use std::mem::MaybeUninit;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread::JoinHandle;

    use socket2::{Domain, Protocol, Socket, Type};

    pub(crate) struct InboundObserver {
        hits: Arc<Mutex<Vec<InboundSyn>>>,
        stop: Arc<AtomicBool>,
        failed: Arc<AtomicBool>,
        handle: Option<JoinHandle<()>>,
    }

    impl InboundObserver {
        /// 停止并返回观测结果；`None` 表示观测过程中发生不可恢复错误（按不可用处理）。
        pub(crate) fn finish(mut self) -> Option<Vec<InboundSyn>> {
            self.stop.store(true, Ordering::Relaxed);
            if let Some(handle) = self.handle.take()
                && handle.join().is_err()
            {
                self.failed.store(true, Ordering::Relaxed);
            }
            if self.failed.load(Ordering::Relaxed) {
                return None;
            }
            self.hits.lock().ok().map(|guard| guard.clone())
        }
    }

    impl Drop for InboundObserver {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    #[allow(dead_code)]
    pub(crate) fn start(ports: &[u16]) -> Option<InboundObserver> {
        let watched: HashSet<u16> = ports.iter().copied().filter(|port| *port != 0).collect();
        if watched.is_empty() {
            return None;
        }
        start_inner(Some(watched))
    }

    /// 全端口模式：观察所有指向本机的入站 TCP SYN（用于外部地址端口映射）。
    pub(crate) fn start_all() -> Option<InboundObserver> {
        start_inner(None)
    }

    fn start_inner(watched: Option<HashSet<u16>>) -> Option<InboundObserver> {
        let local_addrs = local_ipv4_octets();
        if local_addrs.is_empty() {
            return None;
        }
        let socket = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::TCP)).ok()?;
        socket.set_read_timeout(Some(READ_TIMEOUT)).ok()?;
        let hits = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let failed = Arc::new(AtomicBool::new(false));
        let thread_hits = Arc::clone(&hits);
        let thread_stop = Arc::clone(&stop);
        let thread_failed = Arc::clone(&failed);
        let handle = std::thread::Builder::new()
            .name("wist-inbound-syn".to_string())
            .spawn(move || {
                let mut buf = [MaybeUninit::<u8>::uninit(); 2048];
                while !thread_stop.load(Ordering::Relaxed) {
                    match socket.recv_from(&mut buf) {
                        Ok((len, _)) => {
                            // SAFETY: `recv_from` 已初始化前 `len` 字节。
                            let bytes = unsafe {
                                std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), len)
                            };
                            let hit = match watched.as_ref() {
                                Some(ports) => parse_inbound_syn(bytes, ports, &local_addrs),
                                None => parse_inbound_syn_all(bytes, &local_addrs),
                            };
                            if let Some(hit) = hit
                                && let Ok(mut guard) = thread_hits.lock()
                            {
                                record_inbound_hit(&mut guard, hit);
                            }
                        }
                        Err(err)
                            if matches!(
                                err.kind(),
                                io::ErrorKind::WouldBlock
                                    | io::ErrorKind::TimedOut
                                    | io::ErrorKind::Interrupted
                            ) =>
                        {
                            continue;
                        }
                        Err(_) => {
                            thread_failed.store(true, Ordering::Relaxed);
                            break;
                        }
                    }
                }
            })
            .ok()?;
        Some(InboundObserver {
            hits,
            stop,
            failed,
            handle: Some(handle),
        })
    }
}

#[cfg(windows)]
mod platform {
    use super::*;
    use std::io;
    use std::mem::{MaybeUninit, size_of};
    use std::net::{SocketAddr, SocketAddrV4};
    use std::os::windows::io::AsRawSocket;
    use std::ptr;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread::JoinHandle;

    use socket2::{Domain, Protocol, Socket, Type};
    use windows_sys::Win32::Networking::WinSock::{SIO_RCVALL, WSAIoctl};

    pub(crate) struct InboundObserver {
        hits: Arc<Mutex<Vec<InboundSyn>>>,
        stop: Arc<AtomicBool>,
        failed: Arc<AtomicBool>,
        handles: Vec<JoinHandle<()>>,
    }

    impl InboundObserver {
        pub(crate) fn finish(mut self) -> Option<Vec<InboundSyn>> {
            self.stop.store(true, Ordering::Relaxed);
            for handle in self.handles.drain(..) {
                if handle.join().is_err() {
                    self.failed.store(true, Ordering::Relaxed);
                }
            }
            if self.failed.load(Ordering::Relaxed) {
                return None;
            }
            self.hits.lock().ok().map(|guard| guard.clone())
        }
    }

    impl Drop for InboundObserver {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            for handle in self.handles.drain(..) {
                let _ = handle.join();
            }
        }
    }

    #[allow(dead_code)]
    pub(crate) fn start(ports: &[u16]) -> Option<InboundObserver> {
        let watched: HashSet<u16> = ports.iter().copied().filter(|port| *port != 0).collect();
        if watched.is_empty() {
            return None;
        }
        start_inner(Some(watched))
    }

    /// 全端口模式：观察所有指向本机的入站 TCP SYN（用于外部地址端口映射）。
    pub(crate) fn start_all() -> Option<InboundObserver> {
        start_inner(None)
    }

    fn open_raw_socket(bind_address: Ipv4Addr) -> Option<Socket> {
        let socket = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::from(0))).ok()?;
        socket.set_read_timeout(Some(READ_TIMEOUT)).ok()?;
        let bind_address: SocketAddr = SocketAddrV4::new(bind_address, 0).into();
        socket.bind(&bind_address.into()).ok()?;
        let mut enabled: u32 = 1;
        let mut returned: u32 = 0;
        // SAFETY: socket 是有效的 raw IPv4 socket；enabled 与 returned 都在调用期间有效。
        let status = unsafe {
            WSAIoctl(
                socket.as_raw_socket() as _,
                SIO_RCVALL,
                &enabled as *const u32 as *const core::ffi::c_void,
                size_of::<u32>() as u32,
                ptr::null_mut(),
                0,
                &mut returned,
                ptr::null_mut(),
                None,
            )
        };
        (status == 0).then_some(socket)
    }

    fn start_inner(watched: Option<HashSet<u16>>) -> Option<InboundObserver> {
        let local_addrs = local_ipv4_octets();
        if local_addrs.is_empty() {
            return None;
        }
        // Prefer binding to 0.0.0.0 so that all local IPv4 interfaces are observed.
        // Some hardened stacks reject that; fall back to each concrete local address.
        let mut sockets = Vec::new();
        if let Some(socket) = open_raw_socket(Ipv4Addr::UNSPECIFIED) {
            sockets.push(socket);
        } else {
            for octets in &local_addrs {
                let address = Ipv4Addr::from(*octets);
                if address.is_loopback() || address.is_unspecified() {
                    continue;
                }
                if let Some(socket) = open_raw_socket(address) {
                    sockets.push(socket);
                }
            }
        }
        if sockets.is_empty() {
            return None;
        }

        let hits = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let failed = Arc::new(AtomicBool::new(false));
        let mut handles = Vec::new();
        for socket in sockets {
            let thread_hits = Arc::clone(&hits);
            let thread_stop = Arc::clone(&stop);
            let thread_failed = Arc::clone(&failed);
            let thread_local_addrs = local_addrs.clone();
            let thread_watched = watched.clone();
            let Ok(handle) = std::thread::Builder::new()
                .name("wist-inbound-syn".to_string())
                .spawn(move || {
                    // SIO_RCVALL delivers every IPv4 packet on the interface, including
                    // large non-TCP packets. Keep the full IPv4 datagram size so a
                    // WSAEMSGSIZE for one unrelated packet does not end the observer.
                    let mut buf = vec![MaybeUninit::<u8>::uninit(); 65_535];
                    while !thread_stop.load(Ordering::Relaxed) {
                        match socket.recv_from(&mut buf) {
                            Ok((len, _)) => {
                                // SAFETY: `recv_from` 已初始化前 `len` 字节。
                                let bytes = unsafe {
                                    std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), len)
                                };
                                let hit = match thread_watched.as_ref() {
                                    Some(ports) => {
                                        parse_inbound_syn(bytes, ports, &thread_local_addrs)
                                    }
                                    None => parse_inbound_syn_all(bytes, &thread_local_addrs),
                                };
                                if let Some(hit) = hit
                                    && let Ok(mut guard) = thread_hits.lock()
                                {
                                    record_inbound_hit(&mut guard, hit);
                                }
                            }
                            Err(err)
                                if matches!(
                                    err.kind(),
                                    io::ErrorKind::WouldBlock
                                        | io::ErrorKind::TimedOut
                                        | io::ErrorKind::Interrupted
                                ) =>
                            {
                                continue;
                            }
                            Err(_) => {
                                thread_failed.store(true, Ordering::Relaxed);
                                break;
                            }
                        }
                    }
                })
            else {
                continue;
            };
            handles.push(handle);
        }
        if handles.is_empty() {
            return None;
        }
        Some(InboundObserver {
            hits,
            stop,
            failed,
            handles,
        })
    }
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
mod platform {
    use super::*;

    pub(crate) struct InboundObserver;

    impl InboundObserver {
        pub(crate) fn finish(self) -> Option<Vec<InboundSyn>> {
            None
        }
    }

    #[allow(dead_code)]
    pub(crate) fn start(_ports: &[u16]) -> Option<InboundObserver> {
        None
    }

    pub(crate) fn start_all() -> Option<InboundObserver> {
        None
    }
}

#[allow(unused_imports)]
pub(crate) use platform::{start, start_all};

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(src: [u8; 4], dst: [u8; 4], src_port: u16, dst_port: u16, flags: u8) -> Vec<u8> {
        let mut bytes = vec![0u8; 40];
        bytes[0] = 0x45;
        bytes[2..4].copy_from_slice(&40u16.to_be_bytes());
        bytes[8] = 64;
        bytes[9] = 6;
        bytes[12..16].copy_from_slice(&src);
        bytes[16..20].copy_from_slice(&dst);
        bytes[20..22].copy_from_slice(&src_port.to_be_bytes());
        bytes[22..24].copy_from_slice(&dst_port.to_be_bytes());
        bytes[32] = 0x50;
        bytes[33] = flags;
        bytes
    }

    #[test]
    fn records_hits_deduped_and_capped() {
        let hit = InboundSyn {
            src_ip: Ipv4Addr::new(1, 2, 3, 4),
            src_port: 51000,
            dst_port: 443,
            ttl: 64,
            tos: 0,
            observed_at: time::OffsetDateTime::UNIX_EPOCH,
        };
        let mut hits = Vec::new();
        record_inbound_hit(&mut hits, hit.clone());
        record_inbound_hit(&mut hits, hit.clone());
        assert_eq!(hits.len(), 1, "重传不应重复记录");
        // 同一连接的重传观测时刻不同，仍按连接去重并保留首次时刻。
        record_inbound_hit(
            &mut hits,
            InboundSyn {
                observed_at: hit.observed_at + time::Duration::milliseconds(300),
                ..hit.clone()
            },
        );
        assert_eq!(hits.len(), 1, "同一连接重传不应因时间戳不同而重复");
        assert_eq!(hits[0].observed_at, time::OffsetDateTime::UNIX_EPOCH);
        record_inbound_hit(
            &mut hits,
            InboundSyn {
                src_port: 51001,
                ..hit
            },
        );
        assert_eq!(hits.len(), 2, "不同来源端口是不同探测连接");
        for port in 1..=(MAX_RECORDED_HITS as u16 + 10) {
            record_inbound_hit(
                &mut hits,
                InboundSyn {
                    src_ip: Ipv4Addr::new(1, 2, 3, 4),
                    src_port: 51000,
                    dst_port: port,
                    ttl: 64,
                    tos: 0,
                    observed_at: time::OffsetDateTime::UNIX_EPOCH,
                },
            );
        }
        assert_eq!(hits.len(), MAX_RECORDED_HITS, "命中总数要有上限");
    }

    #[test]
    fn accepts_ipv4_options_and_rejects_fragments_or_non_syn() {
        let local: HashSet<[u8; 4]> = [[10, 0, 0, 5]].into_iter().collect();
        let ports: HashSet<u16> = [443].into_iter().collect();

        // IHL=6（带 4 字节 IPv4 选项）：TCP 头从第 24 字节开始。
        let mut with_options = vec![0u8; 44];
        with_options[0] = 0x46;
        with_options[2..4].copy_from_slice(&44u16.to_be_bytes());
        with_options[9] = 6;
        with_options[12..16].copy_from_slice(&[1, 2, 3, 4]);
        with_options[16..20].copy_from_slice(&[10, 0, 0, 5]);
        with_options[24..26].copy_from_slice(&51000u16.to_be_bytes());
        with_options[26..28].copy_from_slice(&443u16.to_be_bytes());
        with_options[37] = 0x02;
        assert!(
            parse_inbound_syn(&with_options, &ports, &local).is_some(),
            "IPv4 选项不应影响 TCP 头定位"
        );

        // 分片包：MF=1 或片偏移非 0 都拒绝。
        let mut mf = packet([1, 2, 3, 4], [10, 0, 0, 5], 51000, 443, 0x02);
        mf[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
        assert!(parse_inbound_syn(&mf, &ports, &local).is_none());
        let mut offset = packet([1, 2, 3, 4], [10, 0, 0, 5], 51000, 443, 0x02);
        offset[6..8].copy_from_slice(&1u16.to_be_bytes());
        assert!(parse_inbound_syn(&offset, &ports, &local).is_none());

        // SYN+FIN / SYN+RST 不是正常连接发起；非 TCP、截断、非 IPv4、空本机地址都拒绝。
        for bad_flags in [0x03u8, 0x06] {
            assert!(
                parse_inbound_syn(
                    &packet([1, 2, 3, 4], [10, 0, 0, 5], 51000, 443, bad_flags),
                    &ports,
                    &local
                )
                .is_none()
            );
        }
        let mut udp = packet([1, 2, 3, 4], [10, 0, 0, 5], 51000, 443, 0x02);
        udp[9] = 17;
        assert!(parse_inbound_syn(&udp, &ports, &local).is_none());
        let truncated = packet([1, 2, 3, 4], [10, 0, 0, 5], 51000, 443, 0x02);
        assert!(parse_inbound_syn(&truncated[..39], &ports, &local).is_none());
        let mut v6_first_nibble = packet([1, 2, 3, 4], [10, 0, 0, 5], 51000, 443, 0x02);
        v6_first_nibble[0] = 0x65;
        assert!(parse_inbound_syn(&v6_first_nibble, &ports, &local).is_none());
        assert!(
            parse_inbound_syn(
                &packet([1, 2, 3, 4], [10, 0, 0, 5], 51000, 443, 0x02),
                &ports,
                &HashSet::new()
            )
            .is_none(),
            "本机地址为空时不能认为命中"
        );
    }

    #[test]
    fn parses_only_inbound_syn_to_local_watched_port() {
        let local: HashSet<[u8; 4]> = [[10, 0, 0, 5]].into_iter().collect();
        let ports: HashSet<u16> = [443, 80].into_iter().collect();

        let hit = parse_inbound_syn(
            &packet([1, 2, 3, 4], [10, 0, 0, 5], 51000, 443, 0x02),
            &ports,
            &local,
        )
        .expect("inbound SYN");
        assert_eq!(hit.src_ip, Ipv4Addr::new(1, 2, 3, 4));
        assert_eq!(hit.src_port, 51000);
        assert_eq!(hit.dst_port, 443);

        // SYN+ACK 不是入站发起；普通 ACK 也不是。
        assert!(
            parse_inbound_syn(
                &packet([1, 2, 3, 4], [10, 0, 0, 5], 51000, 443, 0x12),
                &ports,
                &local
            )
            .is_none()
        );
        assert!(
            parse_inbound_syn(
                &packet([1, 2, 3, 4], [10, 0, 0, 5], 51000, 443, 0x10),
                &ports,
                &local
            )
            .is_none()
        );
        // 未提交的端口、非本机目的地址、本机自己发出的 SYN 都不算。
        assert!(
            parse_inbound_syn(
                &packet([1, 2, 3, 4], [10, 0, 0, 5], 51000, 22, 0x02),
                &ports,
                &local
            )
            .is_none()
        );
        assert!(
            parse_inbound_syn(
                &packet([1, 2, 3, 4], [10, 0, 0, 9], 51000, 443, 0x02),
                &ports,
                &local
            )
            .is_none()
        );
        assert!(
            parse_inbound_syn(
                &packet([10, 0, 0, 5], [10, 0, 0, 5], 51000, 443, 0x02),
                &ports,
                &local
            )
            .is_none()
        );
    }

    #[test]
    fn watch_all_accepts_any_tcp_destination_port() {
        let local: HashSet<[u8; 4]> = [[10, 0, 0, 5]].into_iter().collect();
        let hit = parse_inbound_syn_all(
            &packet([1, 2, 3, 4], [10, 0, 0, 5], 51000, 8443, 0x02),
            &local,
        )
        .expect("inbound SYN to mapped port");
        assert_eq!(hit.dst_port, 8443);
        assert_eq!(hit.src_ip, Ipv4Addr::new(1, 2, 3, 4));
        // 仍然拒绝非本机目的、本机源与 SYN+ACK。
        assert!(
            parse_inbound_syn_all(
                &packet([1, 2, 3, 4], [10, 0, 0, 9], 51000, 8443, 0x02),
                &local
            )
            .is_none()
        );
        assert!(
            parse_inbound_syn_all(
                &packet([10, 0, 0, 5], [10, 0, 0, 5], 51000, 8443, 0x02),
                &local
            )
            .is_none()
        );
        assert!(
            parse_inbound_syn_all(
                &packet([1, 2, 3, 4], [10, 0, 0, 5], 51000, 8443, 0x12),
                &local
            )
            .is_none()
        );
    }

    #[cfg(target_os = "windows")]
    #[test]
    #[ignore = "requires Administrator raw socket (SIO_RCVALL)"]
    fn windows_raw_socket_observer_can_start() {
        let observer = start_all().expect("Administrator raw socket should start");
        assert!(observer.finish().is_some(), "observer should stop cleanly");
    }
}

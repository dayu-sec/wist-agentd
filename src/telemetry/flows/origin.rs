//! 流来源判定（纯逻辑，平台无关）：`traffic_role` / `instigated_by` / `initiated_direction`。
//!
//! 口径见 `docs/design/host-flow-initiator.md` 与 #68 设计：
//! - `traffic_role` 判本机是不是连接端点（`endpoint` / `forwarded` / `unknown`）；
//! - `instigated_by` 只在 `endpoint` 角色按 TCP 握手给 `local` / `remote`，其余一律
//!   `unknown`（转发流量不得因为 egress SYN 就被说成本机发起）；
//! - `initiated_direction` 是发起握手包相对被观测网卡的方向，`forwarded` 同样有效。
//!
//! 这里只做判定，不碰 BPF / sysfs；Linux 采集层把本地地址集合与 TCP flags 传进来。
//! 连接表 key 用 `canonical_connection_key`（方向无关），供 v2 / internal flow 共用。

#![allow(dead_code)] // 采集层接线在下一刀；本刀先钉住纯判定与表 key 口径。

use std::net::IpAddr;

use wist_contracts::flow_origin::{
    INITIATED_DIRECTION_IN, INITIATED_DIRECTION_OUT, INITIATED_DIRECTION_UNKNOWN,
    INSTIGATED_BY_LOCAL, INSTIGATED_BY_REMOTE, INSTIGATED_BY_UNKNOWN, TCP_FLAGS_SYN,
    TCP_FLAGS_SYN_ACK, TRAFFIC_ROLE_ENDPOINT, TRAFFIC_ROLE_FORWARDED, TRAFFIC_ROLE_UNKNOWN,
};

use super::record::{Direction, PROTO_TCP};

/// TCP flags 位（与 TCP 头第 13 字节一致）。
const TCP_FLAG_FIN: u8 = 0x01;
const TCP_FLAG_SYN: u8 = 0x02;
const TCP_FLAG_RST: u8 = 0x04;
const TCP_FLAG_ACK: u8 = 0x10;

/// 本机在连接中的位置。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum TrafficRole {
    Endpoint,
    Forwarded,
    Unknown,
}

impl TrafficRole {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Endpoint => TRAFFIC_ROLE_ENDPOINT,
            Self::Forwarded => TRAFFIC_ROLE_FORWARDED,
            Self::Unknown => TRAFFIC_ROLE_UNKNOWN,
        }
    }
}

/// 谁先发起 TCP 连接（相对本机）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum InstigatedBy {
    Local,
    Remote,
    Unknown,
}

impl InstigatedBy {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Local => INSTIGATED_BY_LOCAL,
            Self::Remote => INSTIGATED_BY_REMOTE,
            Self::Unknown => INSTIGATED_BY_UNKNOWN,
        }
    }
}

/// 发起握手包相对被观测网卡的方向。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum InitiatedDirection {
    In,
    Out,
    Unknown,
}

impl InitiatedDirection {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::In => INITIATED_DIRECTION_IN,
            Self::Out => INITIATED_DIRECTION_OUT,
            Self::Unknown => INITIATED_DIRECTION_UNKNOWN,
        }
    }
}

/// 一次握手表观察到的包类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HandshakePacket {
    Syn,
    SynAck,
}

impl HandshakePacket {
    pub(crate) const fn evidence(self) -> &'static str {
        match self {
            Self::Syn => TCP_FLAGS_SYN,
            Self::SynAck => TCP_FLAGS_SYN_ACK,
        }
    }
}

/// 一条连接在一个方向上的来源结论。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FlowOrigin {
    pub traffic_role: TrafficRole,
    pub instigated_by: InstigatedBy,
    pub initiated_direction: InitiatedDirection,
    pub tcp_flags: Option<&'static str>,
}

/// `conn_state` 表里返回的连接级握手证据（v2 窗口记录用）。
///
/// `initiator` 是**发起方端点**（发纯 SYN 的一端；看到 SYN+ACK 时反推为对端），
/// 与观测网卡无关（跨网卡共享也成立）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct InitiatorEvidence {
    pub initiator: CanonicalEndpoint,
    pub packet: HandshakePacket,
}

/// 从 TCP flags 字节识别握手包；非握手/畸形返回 `None`。
pub(crate) const fn handshake_packet(tcp_flags: u8) -> Option<HandshakePacket> {
    let syn = tcp_flags & TCP_FLAG_SYN != 0;
    if !syn || tcp_flags & (TCP_FLAG_RST | TCP_FLAG_FIN) != 0 {
        return None;
    }
    if tcp_flags & TCP_FLAG_ACK != 0 {
        Some(HandshakePacket::SynAck)
    } else {
        Some(HandshakePacket::Syn)
    }
}

/// 本机是不是连接端点。
///
/// `local_addrs` 必须是**本机所有接口的本地地址集合**，不是只看被观测网卡：
/// 转发主机（routing peer / k8s Node / NAT 网关）两端都不在集合里 → `forwarded`；
/// 集合为空/不可用 → `unknown`（不默认 `endpoint`）。
pub(crate) fn classify_traffic_role(
    src: IpAddr,
    dst: IpAddr,
    local_addrs: &[IpAddr],
) -> TrafficRole {
    if local_addrs.is_empty() {
        return TrafficRole::Unknown;
    }
    if local_addrs.contains(&src) || local_addrs.contains(&dst) {
        TrafficRole::Endpoint
    } else {
        TrafficRole::Forwarded
    }
}

/// 连接表用 key 的一端。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct CanonicalEndpoint {
    pub addr: IpAddr,
    pub port: u16,
}

/// 规范化的连接 key：**方向无关**（两端排序），转发场景（无 local/remote 之分）也可用。
///
/// 同一连接的两个方向、以及 `SYN` / `SYN+ACK` 查到的是同一个 key。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct CanonicalConnectionKey {
    pub protocol: u8,
    pub low: CanonicalEndpoint,
    pub high: CanonicalEndpoint,
}

/// 把五元组归一成连接表 key。非 TCP 也返回确定 key（v2 对 UDP/ICMP 的发起方为
/// `unknown`，但会话表仍需要方向无关的会话键）。
pub(crate) fn canonical_connection_key(
    protocol: u8,
    src: IpAddr,
    src_port: u16,
    dst: IpAddr,
    dst_port: u16,
) -> CanonicalConnectionKey {
    let a = CanonicalEndpoint {
        addr: src,
        port: src_port,
    };
    let b = CanonicalEndpoint {
        addr: dst,
        port: dst_port,
    };
    let (low, high) = if a <= b { (a, b) } else { (b, a) };
    CanonicalConnectionKey {
        protocol,
        low,
        high,
    }
}

/// 由本机角色 + 观测方向 + 握手证据得出来源结论。
///
/// * `SynAck` 用于补救漏采 SYN：它能反推发起包的方向（与本包方向相反）。
/// * 只有 `TrafficRole::Endpoint` 才可能得到 `instigated_by=local/remote`；
///   `Forwarded` / `Unknown` 恒为 `unknown`，但 `initiated_direction` 仍可确定。
/// * 非 TCP（或没有握手证据）时，`instigated_by` / `initiated_direction` 都是 `unknown`。
pub(crate) fn resolve_origin(
    traffic_role: TrafficRole,
    protocol: u8,
    direction: Direction,
    handshake: Option<HandshakePacket>,
) -> FlowOrigin {
    let Some(packet) = handshake else {
        return FlowOrigin {
            traffic_role,
            instigated_by: InstigatedBy::Unknown,
            initiated_direction: InitiatedDirection::Unknown,
            tcp_flags: None,
        };
    };
    // 非 TCP 不应有握手证据；防御性归为未知。
    if protocol != PROTO_TCP {
        return FlowOrigin {
            traffic_role,
            instigated_by: InstigatedBy::Unknown,
            initiated_direction: InitiatedDirection::Unknown,
            tcp_flags: None,
        };
    }

    let (initiated_direction, instigated_by) = match (packet, direction) {
        (HandshakePacket::Syn, Direction::Out) => (InitiatedDirection::Out, InstigatedBy::Local),
        (HandshakePacket::Syn, Direction::In) => (InitiatedDirection::In, InstigatedBy::Remote),
        // SYN+ACK 是应答：发起包在相反方向。
        (HandshakePacket::SynAck, Direction::Out) => (InitiatedDirection::In, InstigatedBy::Remote),
        (HandshakePacket::SynAck, Direction::In) => (InitiatedDirection::Out, InstigatedBy::Local),
    };
    // 转发/未知角色：方向仍可填，发起方身份一律不能声称是本机或对端。
    let instigated_by = if traffic_role == TrafficRole::Endpoint {
        instigated_by
    } else {
        InstigatedBy::Unknown
    };
    FlowOrigin {
        traffic_role,
        instigated_by,
        initiated_direction,
        tcp_flags: Some(packet.evidence()),
    }
}

/// 由连接级握手证据 + 本条窗口记录的端点/方向得出 v2 来源结论。
///
/// 与 [`resolve_origin`] 的区别：这里拿到的是「哪个端点发起了连接」（`conn_state` 存的是
/// 端点而不是 hook 方向），因此对同一条连接的两个方向记录都能得出同一个发起方，
/// 并按当前记录的 `direction` 换算 `initiated_direction`。
#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_v2_origin(
    traffic_role: TrafficRole,
    protocol: u8,
    direction: Direction,
    src: IpAddr,
    src_port: u16,
    dst: IpAddr,
    dst_port: u16,
    evidence: Option<InitiatorEvidence>,
    local_addrs: &[IpAddr],
) -> FlowOrigin {
    let unknown = FlowOrigin {
        traffic_role,
        instigated_by: InstigatedBy::Unknown,
        initiated_direction: InitiatedDirection::Unknown,
        tcp_flags: None,
    };
    if protocol != PROTO_TCP {
        return unknown;
    }
    let Some(evidence) = evidence else {
        return unknown;
    };
    let src_ep = CanonicalEndpoint {
        addr: src,
        port: src_port,
    };
    let dst_ep = CanonicalEndpoint {
        addr: dst,
        port: dst_port,
    };
    let initiator_is_src = if evidence.initiator == src_ep {
        true
    } else if evidence.initiator == dst_ep {
        false
    } else {
        // 端点对不上（NAT / 键不一致）：不猜。
        return unknown;
    };
    let initiated_direction = match (direction, initiator_is_src) {
        (Direction::Out, true) | (Direction::In, false) => InitiatedDirection::Out,
        (Direction::Out, false) | (Direction::In, true) => InitiatedDirection::In,
    };
    let instigated_by = if traffic_role == TrafficRole::Endpoint {
        if local_addrs.contains(&evidence.initiator.addr) {
            InstigatedBy::Local
        } else {
            InstigatedBy::Remote
        }
    } else {
        InstigatedBy::Unknown
    };
    FlowOrigin {
        traffic_role,
        instigated_by,
        initiated_direction,
        tcp_flags: Some(evidence.packet.evidence()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn v4(s: &str) -> IpAddr {
        IpAddr::V4(s.parse::<Ipv4Addr>().expect("v4"))
    }

    #[test]
    fn canonical_key_is_direction_independent() {
        let a = v4("10.0.0.1");
        let b = v4("10.0.0.2");
        let forward = canonical_connection_key(6, a, 50123, b, 22);
        let reverse = canonical_connection_key(6, b, 22, a, 50123);
        assert_eq!(forward, reverse);
        assert_eq!(
            forward.low,
            CanonicalEndpoint {
                addr: a,
                port: 50123
            }
        );
        assert_eq!(forward.high, CanonicalEndpoint { addr: b, port: 22 });

        // 同地址不同端口也要稳定排序。
        let x = canonical_connection_key(17, a, 9000, a, 53);
        let y = canonical_connection_key(17, a, 53, a, 9000);
        assert_eq!(x, y);
        assert_eq!(x.low.port, 53);
    }

    #[test]
    fn canonical_key_handles_ipv6() {
        let a = IpAddr::V6("fd00::1".parse::<Ipv6Addr>().expect("v6"));
        let b = v4("10.0.0.2");
        assert_eq!(
            canonical_connection_key(6, a, 1, b, 2),
            canonical_connection_key(6, b, 2, a, 1)
        );
    }

    #[test]
    fn traffic_role_distinguishes_endpoint_from_forwarded() {
        let local = vec![v4("10.0.0.1"), v4("192.168.1.5")];
        // 本机主动外连：src 是本机。
        assert_eq!(
            classify_traffic_role(v4("10.0.0.1"), v4("10.0.0.2"), &local),
            TrafficRole::Endpoint
        );
        // 对端连本机：dst 是本机。
        assert_eq!(
            classify_traffic_role(v4("10.0.0.2"), v4("192.168.1.5"), &local),
            TrafficRole::Endpoint
        );
        // routing peer / 网关转发：两端都不是本机。
        assert_eq!(
            classify_traffic_role(v4("100.92.7.9"), v4("10.0.0.20"), &local),
            TrafficRole::Forwarded
        );
        // 不知道本地地址时不能默认本机端点。
        assert_eq!(
            classify_traffic_role(v4("10.0.0.1"), v4("10.0.0.2"), &[]),
            TrafficRole::Unknown
        );
    }

    #[test]
    fn endpoint_handshake_matches_the_design_table() {
        let cases = [
            (
                HandshakePacket::Syn,
                Direction::Out,
                InstigatedBy::Local,
                InitiatedDirection::Out,
            ),
            (
                HandshakePacket::Syn,
                Direction::In,
                InstigatedBy::Remote,
                InitiatedDirection::In,
            ),
            (
                HandshakePacket::SynAck,
                Direction::Out,
                InstigatedBy::Remote,
                InitiatedDirection::In,
            ),
            (
                HandshakePacket::SynAck,
                Direction::In,
                InstigatedBy::Local,
                InitiatedDirection::Out,
            ),
        ];
        for (packet, direction, expected_by, expected_dir) in cases {
            let origin = resolve_origin(TrafficRole::Endpoint, PROTO_TCP, direction, Some(packet));
            assert_eq!(
                origin.instigated_by, expected_by,
                "{packet:?}/{direction:?}"
            );
            assert_eq!(
                origin.initiated_direction, expected_dir,
                "{packet:?}/{direction:?}"
            );
            assert_eq!(origin.tcp_flags, Some(packet.evidence()));
        }
    }

    #[test]
    fn forwarded_handshake_never_claims_local_or_remote_initiator() {
        for direction in [Direction::In, Direction::Out] {
            for packet in [HandshakePacket::Syn, HandshakePacket::SynAck] {
                let origin =
                    resolve_origin(TrafficRole::Forwarded, PROTO_TCP, direction, Some(packet));
                assert_eq!(origin.traffic_role, TrafficRole::Forwarded);
                assert_eq!(
                    origin.instigated_by,
                    InstigatedBy::Unknown,
                    "forwarded must not claim local/remote: {packet:?}/{direction:?}"
                );
                // 发起方向仍然可知。
                assert_ne!(origin.initiated_direction, InitiatedDirection::Unknown);
                assert_eq!(origin.tcp_flags, Some(packet.evidence()));
            }
        }
    }

    #[test]
    fn missing_handshake_or_non_tcp_is_unknown() {
        for role in [
            TrafficRole::Endpoint,
            TrafficRole::Forwarded,
            TrafficRole::Unknown,
        ] {
            let none = resolve_origin(role, PROTO_TCP, Direction::Out, None);
            assert_eq!(none.instigated_by, InstigatedBy::Unknown);
            assert_eq!(none.initiated_direction, InitiatedDirection::Unknown);
            assert_eq!(none.tcp_flags, None);

            // UDP/ICMP 即使误传握手证据，也不得产出判定。
            let non_tcp = resolve_origin(role, 17, Direction::Out, Some(HandshakePacket::Syn));
            assert_eq!(non_tcp.instigated_by, InstigatedBy::Unknown);
            assert_eq!(non_tcp.initiated_direction, InitiatedDirection::Unknown);
            assert_eq!(non_tcp.tcp_flags, None);
        }
    }

    #[test]
    fn tcp_flag_parsing_only_accepts_syn_and_syn_ack() {
        assert_eq!(handshake_packet(0x02), Some(HandshakePacket::Syn));
        assert_eq!(handshake_packet(0x12), Some(HandshakePacket::SynAck));
        // ACK / PSH / 非握手 / 畸形组合都不是握手包。
        assert_eq!(handshake_packet(0x10), None);
        assert_eq!(handshake_packet(0x18), None);
        assert_eq!(handshake_packet(0x00), None);
        assert_eq!(handshake_packet(0x06), None); // SYN+RST
        assert_eq!(handshake_packet(0x03), None); // SYN+FIN
    }

    #[test]
    fn v2_origin_resolves_local_and_remote_initiators_in_both_directions() {
        let local = vec![v4("10.118.0.14")];
        let remote = v4("88.214.25.121");
        let local_ep = CanonicalEndpoint {
            addr: local[0],
            port: 50123,
        };
        let remote_ep = CanonicalEndpoint {
            addr: remote,
            port: 443,
        };

        // 本机发 SYN：out 记录看是 local/out；同一连接的回包 in 记录也是 local/out。
        let evidence = Some(InitiatorEvidence {
            initiator: local_ep,
            packet: HandshakePacket::Syn,
        });
        let out = resolve_v2_origin(
            TrafficRole::Endpoint,
            PROTO_TCP,
            Direction::Out,
            local[0],
            50123,
            remote,
            443,
            evidence,
            &local,
        );
        assert_eq!(out.instigated_by, InstigatedBy::Local);
        assert_eq!(out.initiated_direction, InitiatedDirection::Out);
        assert_eq!(out.tcp_flags, Some("syn"));

        let inbound = resolve_v2_origin(
            TrafficRole::Endpoint,
            PROTO_TCP,
            Direction::In,
            remote,
            443,
            local[0],
            50123,
            evidence,
            &local,
        );
        assert_eq!(inbound.instigated_by, InstigatedBy::Local);
        assert_eq!(inbound.initiated_direction, InitiatedDirection::Out);

        // 对端发 SYN：out 记录看是 remote/in；in 记录也共享 remote/in。
        let evidence = Some(InitiatorEvidence {
            initiator: remote_ep,
            packet: HandshakePacket::Syn,
        });
        let out = resolve_v2_origin(
            TrafficRole::Endpoint,
            PROTO_TCP,
            Direction::Out,
            local[0],
            50123,
            remote,
            443,
            evidence,
            &local,
        );
        assert_eq!(out.instigated_by, InstigatedBy::Remote);
        assert_eq!(out.initiated_direction, InitiatedDirection::In);
        let inbound = resolve_v2_origin(
            TrafficRole::Endpoint,
            PROTO_TCP,
            Direction::In,
            remote,
            443,
            local[0],
            50123,
            evidence,
            &local,
        );
        assert_eq!(inbound.instigated_by, InstigatedBy::Remote);
        assert_eq!(inbound.initiated_direction, InitiatedDirection::In);
    }

    #[test]
    fn v2_origin_keeps_forwarded_unknown_and_handles_missing_or_mismatched_evidence() {
        let local = vec![v4("192.168.99.1")];
        let a = v4("10.0.0.1");
        let b = v4("10.0.0.2");
        let evidence = Some(InitiatorEvidence {
            initiator: CanonicalEndpoint {
                addr: a,
                port: 50000,
            },
            packet: HandshakePacket::SynAck,
        });
        let forwarded = resolve_v2_origin(
            TrafficRole::Forwarded,
            PROTO_TCP,
            Direction::Out,
            a,
            50000,
            b,
            22,
            evidence,
            &local,
        );
        assert_eq!(forwarded.traffic_role, TrafficRole::Forwarded);
        assert_eq!(forwarded.instigated_by, InstigatedBy::Unknown);
        assert_eq!(forwarded.initiated_direction, InitiatedDirection::Out);
        assert_eq!(forwarded.tcp_flags, Some("syn+ack"));

        // 没有证据 / 非 TCP / 端点对不上：role 保留，其余 unknown。
        for result in [
            resolve_v2_origin(
                TrafficRole::Endpoint,
                PROTO_TCP,
                Direction::Out,
                a,
                50000,
                b,
                22,
                None,
                &local,
            ),
            resolve_v2_origin(
                TrafficRole::Endpoint,
                17,
                Direction::Out,
                a,
                50000,
                b,
                22,
                evidence,
                &local,
            ),
            resolve_v2_origin(
                TrafficRole::Endpoint,
                PROTO_TCP,
                Direction::Out,
                a,
                50001,
                b,
                22,
                evidence,
                &local,
            ),
        ] {
            assert_eq!(result.traffic_role, TrafficRole::Endpoint);
            assert_eq!(result.instigated_by, InstigatedBy::Unknown);
            assert_eq!(result.initiated_direction, InitiatedDirection::Unknown);
            assert_eq!(result.tcp_flags, None);
        }
    }
}

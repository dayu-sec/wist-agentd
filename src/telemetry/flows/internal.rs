//! 内网关注流量（`wist.internal_flow/v1`）：规则选择与**会话级**记录构造。
//!
//! 纯逻辑、平台无关：BPF 侧只做包级过滤、会话聚合与握手证据记录；
//! 本机角色（`traffic_role`）、发起方（`instigated_by`）与记录字段在这里确定。
//!
//! 口径见 `docs/design/host-flow-initiator.md` 与 #68：
//! - 命中规则：关注 CIDR 命中**任一端**，端口白名单命中**任一端**（连接双向都算）；
//! - 多条规则重叠时选「最具体」的那条：先用 dst 的 LPM 结果，再用 src；
//!   prefix 更长者胜，等长时 dst 优先（与 BPF 侧同一个判定，见 `flow.bpf.c`）；
//! - 会话记录每个方向一条：只有该方向有包才产出；
//! - 首包不是握手包（没看到 SYN/SYN+ACK）→ `partial=session_started_mid_connection`，
//!   且 `instigated_by` / `initiated_direction` 如实为 `unknown`。

#![allow(dead_code)] // linux 采集层接线在同一批改动里；先钉住口径与记录构造。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use wist_contracts::host_flow::{
    COVERAGE_HOST_PARTIAL, DIRECTION_IN, DIRECTION_OUT, SOURCE_HOST_EBPF,
    WIRE_BYTES_SOURCE_UNAVAILABLE,
};
use wist_contracts::internal_flow::{
    InternalFlowRecord, PARTIAL_REASON_EXPIRED, PARTIAL_REASON_INTERFACE_CHANGED,
    PARTIAL_REASON_PAUSED, PARTIAL_REASON_SESSION_STARTED_MID_CONNECTION, PARTIAL_REASON_SHUTDOWN,
    RECORD_SCHEMA_INTERNAL_V1,
};

use super::origin::{HandshakePacket, classify_traffic_role, resolve_origin};
use super::record::{Direction, PROTO_ICMP, PROTO_ICMPV6, PROTO_TCP, PROTO_UDP, WindowCtx};

/// BPF 侧 `internal_rule_meta` / 规则 LPM 值的索引上限（与 `flow.bpf.c` 的
/// `MAX_INTERNAL_RULES` 同一个数）。
pub(crate) const MAX_INTERNAL_RULES: u32 = 16;

/// 为限时观测（`command_kind=watch_flow`）预留的规则槽位（D7：常驻与限时预算分开）。
///
/// BPF 表总容量仍为 [`MAX_INTERNAL_RULES`]；常驻 `InternalFlow` 最多占前
/// `MAX_INTERNAL_RULES - TEMP_WATCH_RESERVED_RULES` 个槽，剩下的留给限时观测，
/// 避免常驻规则把临时观测挤掉。
pub(crate) const TEMP_WATCH_RESERVED_RULES: u32 = 4;
/// 常驻内网关注规则上限（`InternalFlow` 授权）。
pub(crate) const MAX_RESIDENT_INTERNAL_RULES: u32 = MAX_INTERNAL_RULES - TEMP_WATCH_RESERVED_RULES;
/// 限时观测规则上限（`command_kind=watch_flow`）。
pub(crate) const MAX_TEMP_WATCH_RULES: u32 = TEMP_WATCH_RESERVED_RULES;

/// `iface_cfg.planes` 里的内网关注面位（与 `flow.bpf.c` 的 `PLANE_INTERNAL` 同一个值）。
pub(crate) const INTERNAL_PLANE_BIT: u32 = 1 << 2;

/// 会话空闲多久可收尾（秒）：最后一次包之后超过它，用户态把会话吐出来并从表里删除。
pub(crate) const INTERNAL_SESSION_IDLE_SECS: u64 = 120;

/// 一次内网关注 flush 的结果。
#[derive(Debug, Default)]
pub(crate) struct InternalFlushBatch {
    pub sessions: Vec<InternalSession>,
    /// 内网会话表满/更新失败导致的丢弃事件增量。
    pub dropped: u64,
}

/// BPF 侧 `internal_session_val.evidence_kind` 的取值（与 `flow.bpf.c` 一致）。
pub(crate) const EVIDENCE_NONE: u8 = 0;
pub(crate) const EVIDENCE_SYN: u8 = 1;
pub(crate) const EVIDENCE_SYN_ACK: u8 = 2;

/// 一个会话在一个方向上的累计（时间已是 Unix 秒）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct DirectionAgg {
    pub first_seen: u64,
    pub last_seen: u64,
    pub packets: u64,
    pub bytes: u64,
    pub skb_count: u64,
    pub gso_skb_count: u64,
}

impl DirectionAgg {
    pub(crate) const fn is_empty(&self) -> bool {
        self.packets == 0 && self.bytes == 0
    }
}

/// 观测到的一次握手证据（记录的是**握手包**自身的方向）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HandshakeEvidence {
    pub packet: HandshakePacket,
    pub direction: Direction,
}

impl HandshakeEvidence {
    /// 从 BPF 存的两个字节还原；未知/冲突/非 TCP 返回 `None`。
    pub(crate) fn decode(protocol: u8, kind: u8, direction: u8) -> Option<Self> {
        if protocol != PROTO_TCP {
            return None;
        }
        let packet = match kind {
            EVIDENCE_SYN => HandshakePacket::Syn,
            EVIDENCE_SYN_ACK => HandshakePacket::SynAck,
            _ => return None,
        };
        let direction = match direction {
            0 => Direction::In,
            1 => Direction::Out,
            _ => return None,
        };
        Some(Self { packet, direction })
    }
}

/// 一条规则 + 它在 BPF 表里的下标。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct InternalRule {
    pub index: u32,
    pub rule_id: String,
    pub cidrs: Vec<wist_contracts::watch_flow_rule::WatchFlowCidr>,
    pub ports: Vec<u16>,
    /// 规则限定的网卡（`Some(name)`）；`None` = 不限定。
    pub ifname: Option<String>,
}

/// 规则选择看的一个包。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct InternalPacket {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub protocol: u8,
    /// 观测到该包的网卡名字（`None` = 未知/不适用）。
    pub ifname: Option<&'static str>,
}

/// 选中的规则 + 用它命中的前缀长度。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RuleMatch {
    pub rule_index: u32,
    pub prefix_len: u8,
}

/// 某一边（src 或 dst）命中的最长前缀规则（与 BPF LPM 同口径）。
///
/// 同前缀长度时后写规则胜出（调用方按 `index` 顺序插入）。
fn best_rule_for_side(rules: &[InternalRule], ip: IpAddr) -> Option<RuleMatch> {
    let mut best: Option<RuleMatch> = None;
    for rule in rules {
        for cidr in &rule.cidrs {
            if !cidr.contains(ip) {
                continue;
            }
            let candidate = RuleMatch {
                rule_index: rule.index,
                prefix_len: cidr.prefix_len,
            };
            let better = match best {
                None => true,
                Some(current) => {
                    candidate.prefix_len > current.prefix_len
                        || (candidate.prefix_len == current.prefix_len
                            && candidate.rule_index >= current.rule_index)
                }
            };
            if better {
                best = Some(candidate);
            }
        }
    }
    best
}

/// 选出命中的规则（与 BPF 侧同一套：dst 优先、前缀更长者胜、端口任一命中）。
///
/// 1. 先按 src / dst 各自做 longest-prefix 查找，合并时更长的前缀胜、等长 dst 胜；
/// 2. 再对选中的规则检查 `iface` 与端口白名单（源/目的任一命中）。
pub(crate) fn select_rule(rules: &[InternalRule], packet: &InternalPacket) -> Option<u32> {
    let dst_match = best_rule_for_side(rules, packet.dst);
    let src_match = best_rule_for_side(rules, packet.src);
    let chosen = match (dst_match, src_match) {
        (Some(d), Some(s)) if s.prefix_len > d.prefix_len => s,
        (Some(d), _) => d,
        (None, Some(s)) => s,
        (None, None) => return None,
    };
    let rule = rules.iter().find(|rule| rule.index == chosen.rule_index)?;
    if let Some(want) = rule.ifname.as_deref()
        && packet.ifname != Some(want)
    {
        return None;
    }
    if !rule.ports.is_empty() {
        let hit = packet
            .src_port
            .is_some_and(|port| rule.ports.contains(&port))
            || packet
                .dst_port
                .is_some_and(|port| rule.ports.contains(&port));
        if !hit {
            return None;
        }
    }
    Some(chosen.rule_index)
}

/// BPF 解码出的一个会话（时间已换成 Unix 秒）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct InternalSession {
    pub ifindex: u32,
    pub family: u8,
    pub protocol: u8,
    /// 规范化后的两端（`low <= high`）：地址排序、同址按端口排序。
    pub low_addr: IpAddr,
    pub low_port: u16,
    pub high_addr: IpAddr,
    pub high_port: u16,
    pub icmp_type: u8,
    pub icmp_code: u8,
    /// `out` 方向的首包源地址是不是 `low_addr`。
    pub out_src_is_low: bool,
    pub rule_idx: u32,
    pub out: DirectionAgg,
    pub in_: DirectionAgg,
    pub evidence: Option<HandshakeEvidence>,
    /// 建表时没看到握手（中途中止 / 采集器晚启动）。
    pub created_mid_connection: bool,
    /// 会话表满/更新失败等导致的丢弃事件数。
    pub dropped: u32,
    /// 这条会话是否已观测到 RST（可提前收尾）。
    pub closed: bool,
    pub port_unavailable: bool,
}

impl InternalSession {
    /// 这个会话的「最后见到的时刻」（Unix 秒）：空闲收敛按它判。
    pub(crate) fn last_seen(&self) -> u64 {
        self.out.last_seen.max(self.in_.last_seen)
    }

    /// 该方向记录里的 `(src, dst, src_port, dst_port)`。
    pub(crate) fn endpoints_for(&self, direction: Direction) -> (IpAddr, u16, IpAddr, u16) {
        let out_src = if self.out_src_is_low {
            (self.low_addr, self.low_port)
        } else {
            (self.high_addr, self.high_port)
        };
        let out_dst = if self.out_src_is_low {
            (self.high_addr, self.high_port)
        } else {
            (self.low_addr, self.low_port)
        };
        match direction {
            Direction::Out => (out_src.0, out_src.1, out_dst.0, out_dst.1),
            Direction::In => (out_dst.0, out_dst.1, out_src.0, out_src.1),
        }
    }

    /// 这条会话在指定方向上的来源结论。
    pub(crate) fn origin_for(
        &self,
        direction: Direction,
        local_addrs: &[IpAddr],
    ) -> super::origin::FlowOrigin {
        let (src, _, dst, _) = self.endpoints_for(direction);
        let role = classify_traffic_role(src, dst, local_addrs);
        match self.evidence {
            Some(evidence) => resolve_origin(
                role,
                self.protocol,
                evidence.direction,
                Some(evidence.packet),
            ),
            None => resolve_origin(role, self.protocol, direction, None),
        }
    }
}

/// 会话记录的截断/提前收尾原因。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InternalPartialReason {
    MidConnection,
    Expired,
    Paused,
    InterfaceChanged,
    Shutdown,
}

impl InternalPartialReason {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::MidConnection => PARTIAL_REASON_SESSION_STARTED_MID_CONNECTION,
            Self::Expired => PARTIAL_REASON_EXPIRED,
            Self::Paused => PARTIAL_REASON_PAUSED,
            Self::InterfaceChanged => PARTIAL_REASON_INTERFACE_CHANGED,
            Self::Shutdown => PARTIAL_REASON_SHUTDOWN,
        }
    }
}

/// 把一条会话按方向构造成 `wist.internal_flow/v1` 记录（唯一构造点）。
///
/// 该方向没有包（累积为空）时返回 `None`。`partial` 是**外部**原因
/// （到期/暂停/接口变化/停机）；建表时没看到握手会自动叠加 `session_started_mid_connection`
/// （优先于外部原因，因为它说明记录本身从连接中途开始）。
#[allow(clippy::too_many_arguments)]
pub(crate) fn record_from_session(
    ctx: &WindowCtx,
    rule_id: &str,
    session: &InternalSession,
    direction: Direction,
    local_addrs: &[IpAddr],
    partial: Option<InternalPartialReason>,
) -> Option<InternalFlowRecord> {
    let agg = match direction {
        Direction::Out => &session.out,
        Direction::In => &session.in_,
    };
    if agg.is_empty() {
        return None;
    }
    let (src, src_port, dst, dst_port) = session.endpoints_for(direction);
    let has_ports = matches!(session.protocol, PROTO_TCP | PROTO_UDP);
    let port_unavailable = session.port_unavailable;
    let (srcport, dstport) = if has_ports && !port_unavailable {
        (src_port.to_string(), dst_port.to_string())
    } else if has_ports {
        ("0".to_string(), "0".to_string())
    } else {
        ("0".to_string(), "0".to_string())
    };
    let (icmp_type, icmp_code) = if matches!(session.protocol, PROTO_ICMP | PROTO_ICMPV6) {
        (
            Some(session.icmp_type.to_string()),
            Some(session.icmp_code.to_string()),
        )
    } else {
        (None, None)
    };
    let origin = session.origin_for(direction, local_addrs);
    let effective_partial = if session.created_mid_connection {
        Some(InternalPartialReason::MidConnection)
    } else {
        partial
    };
    let partial_reason = effective_partial.map(|reason| reason.as_str().to_string());
    let record = InternalFlowRecord {
        record_schema: RECORD_SCHEMA_INTERNAL_V1.to_string(),
        source: SOURCE_HOST_EBPF.to_string(),
        coverage: COVERAGE_HOST_PARTIAL.to_string(),
        capture: direction.capture().to_string(),
        collector_instance_id: ctx.collector_instance_id.clone(),
        host_id: ctx.host_id.clone(),
        host_name: ctx.host_name.clone(),
        kernel: ctx.kernel.clone(),
        ifname: ctx.ifname.clone(),
        ifindex: ctx.ifindex,
        if_mac: ctx.if_mac.clone(),
        // 与 HostFlowRecord 同口径：只留可在网络上路由的地址（回环/链路本地是噪音）；
        // 来源判定仍用调用方传入的完整本地地址集合。
        local_addrs: local_addrs
            .iter()
            .copied()
            .filter(|addr| super::iface::is_flow_addr(*addr))
            .map(|addr| addr.to_string())
            .collect(),
        rule_id: rule_id.to_string(),
        traffic_role: origin.traffic_role.as_str().to_string(),
        instigated_by: origin.instigated_by.as_str().to_string(),
        initiated_direction: origin.initiated_direction.as_str().to_string(),
        tcp_flags: origin.tcp_flags.map(str::to_string),
        direction: match direction {
            Direction::In => DIRECTION_IN,
            Direction::Out => DIRECTION_OUT,
        }
        .to_string(),
        protocol: session.protocol.to_string(),
        srcaddr: src.to_string(),
        dstaddr: dst.to_string(),
        srcport,
        dstport,
        icmp_type,
        icmp_code,
        port_unavailable: port_unavailable.then_some(true),
        first_seen: agg.first_seen,
        last_seen: agg.last_seen,
        packets: agg.packets,
        bytes: agg.bytes,
        wire_bytes: None,
        wire_bytes_source: WIRE_BYTES_SOURCE_UNAVAILABLE.to_string(),
        skb_count: Some(agg.skb_count),
        gso_skb_count: Some(agg.gso_skb_count),
        truncated: session.dropped > 0,
        dropped: session.dropped,
        partial: effective_partial.map(|_| true),
        partial_reason,
    };
    // 构造点自检：任何闭集/自洽性错误都不该流出采集层。
    debug_assert_eq!(
        record.validate(),
        Ok(()),
        "invalid internal flow record: {record:?}"
    );
    Some(record)
}

/// 把 IP 端点按 `(地址, 端口)` 规范化成 `low`/`high`（与 `origin::canonical_connection_key` 同序）。
pub(crate) fn canonical_endpoints(
    src: IpAddr,
    src_port: u16,
    dst: IpAddr,
    dst_port: u16,
) -> (IpAddr, u16, IpAddr, u16, bool) {
    let src_key = (src, src_port);
    let dst_key = (dst, dst_port);
    if src_key <= dst_key {
        (src, src_port, dst, dst_port, true)
    } else {
        (dst, dst_port, src, src_port, false)
    }
}

/// 把 decode 出来的 `(family, addr_bytes)` 转为 `IpAddr`。
pub(crate) fn ip_from_raw(family: u8, bytes: &[u8; 16]) -> Option<IpAddr> {
    match family {
        4 => Some(IpAddr::V4(Ipv4Addr::new(
            bytes[0], bytes[1], bytes[2], bytes[3],
        ))),
        6 => Some(IpAddr::V6(Ipv6Addr::from(*bytes))),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use wist_contracts::flow_origin::{
        INITIATED_DIRECTION_OUT, INSTIGATED_BY_LOCAL, INSTIGATED_BY_REMOTE, INSTIGATED_BY_UNKNOWN,
        TCP_FLAGS_SYN, TRAFFIC_ROLE_ENDPOINT, TRAFFIC_ROLE_FORWARDED,
    };

    fn ip(text: &str) -> IpAddr {
        text.parse().expect("ip")
    }

    fn rule(index: u32, rule_id: &str, target: &str) -> InternalRule {
        let parsed = wist_contracts::work::parse_watch_flow_target(target).expect("target");
        InternalRule {
            index,
            rule_id: rule_id.to_string(),
            cidrs: parsed.cidrs,
            ports: parsed.ports,
            ifname: parsed.ifname,
        }
    }

    fn ctx() -> WindowCtx {
        WindowCtx {
            collector_instance_id: "agent-host-1".to_string(),
            host_id: "host-1".to_string(),
            host_name: Some("vm-web-01".to_string()),
            kernel: "5.15.0".to_string(),
            ifname: "eth0".to_string(),
            ifindex: 2,
            if_mac: Some("52:54:00:aa:bb:cc".to_string()),
            local_addrs: vec![ip("10.118.0.14")],
        }
    }

    fn session() -> InternalSession {
        InternalSession {
            ifindex: 2,
            family: 4,
            protocol: PROTO_TCP,
            low_addr: ip("10.0.0.20"),
            low_port: 22,
            high_addr: ip("10.118.0.14"),
            high_port: 50123,
            icmp_type: 0,
            icmp_code: 0,
            out_src_is_low: false,
            rule_idx: 0,
            out: DirectionAgg {
                first_seen: 1_700_000_000,
                last_seen: 1_700_000_020,
                packets: 5,
                bytes: 500,
                skb_count: 3,
                gso_skb_count: 1,
            },
            in_: DirectionAgg {
                first_seen: 1_700_000_001,
                last_seen: 1_700_000_030,
                packets: 7,
                bytes: 900,
                skb_count: 4,
                gso_skb_count: 0,
            },
            evidence: Some(HandshakeEvidence {
                packet: HandshakePacket::Syn,
                direction: Direction::Out,
            }),
            created_mid_connection: false,
            dropped: 0,
            closed: false,
            port_unavailable: false,
        }
    }

    #[test]
    fn endpoint_origin_uses_the_handshake_and_names_the_rule() {
        let local = vec![ip("10.118.0.14")];
        let session = session();
        let record = record_from_session(
            &ctx(),
            "internal-watch",
            &session,
            Direction::Out,
            &local,
            None,
        )
        .expect("record");
        assert_eq!(record.validate(), Ok(()));
        assert_eq!(record.rule_id, "internal-watch");
        assert_eq!(record.traffic_role, TRAFFIC_ROLE_ENDPOINT);
        assert_eq!(record.instigated_by, INSTIGATED_BY_LOCAL);
        assert_eq!(record.initiated_direction, INITIATED_DIRECTION_OUT);
        assert_eq!(record.tcp_flags.as_deref(), Some(TCP_FLAGS_SYN));
        assert_eq!(record.srcaddr, "10.118.0.14");
        assert_eq!(record.srcport, "50123");
        assert_eq!(record.dstaddr, "10.0.0.20");
        assert_eq!(record.dstport, "22");
        assert_eq!(record.first_seen, 1_700_000_000);
        assert_eq!(record.last_seen, 1_700_000_020);

        // 反方向记录：地址对调，来源判定共享同一结论。
        let inbound = record_from_session(
            &ctx(),
            "internal-watch",
            &session,
            Direction::In,
            &local,
            None,
        )
        .expect("record");
        assert_eq!(inbound.validate(), Ok(()));
        assert_eq!(inbound.srcaddr, "10.0.0.20");
        assert_eq!(inbound.dstaddr, "10.118.0.14");
        assert_eq!(inbound.instigated_by, INSTIGATED_BY_LOCAL);
        assert_eq!(inbound.packets, 7);
    }

    #[test]
    fn forwarded_session_never_claims_endpoint_initiator() {
        let local = vec![ip("192.168.99.1")];
        let session = session();
        let record = record_from_session(&ctx(), "r", &session, Direction::Out, &local, None)
            .expect("record");
        assert_eq!(record.traffic_role, TRAFFIC_ROLE_FORWARDED);
        assert_eq!(record.instigated_by, INSTIGATED_BY_UNKNOWN);
        assert_eq!(record.initiated_direction, INITIATED_DIRECTION_OUT);
    }

    #[test]
    fn mid_connection_sessions_are_partial_and_origin_is_unknown() {
        let local = vec![ip("10.118.0.14")];
        let mut session = session();
        session.evidence = None;
        session.created_mid_connection = true;
        let record = record_from_session(
            &ctx(),
            "r",
            &session,
            Direction::Out,
            &local,
            Some(InternalPartialReason::Shutdown),
        )
        .expect("record");
        assert_eq!(record.validate(), Ok(()));
        assert_eq!(record.partial, Some(true));
        assert_eq!(
            record.partial_reason.as_deref(),
            Some(PARTIAL_REASON_SESSION_STARTED_MID_CONNECTION)
        );
        assert_eq!(record.instigated_by, INSTIGATED_BY_UNKNOWN);
    }

    #[test]
    fn syn_ack_alone_recovers_the_initiated_direction() {
        let local = vec![ip("10.118.0.14")];
        let mut session = session();
        // 只采到入方向的 SYN+ACK：说明本机先发了 SYN（发起包在 out 方向）。
        session.evidence = Some(HandshakeEvidence {
            packet: HandshakePacket::SynAck,
            direction: Direction::In,
        });
        let record = record_from_session(&ctx(), "r", &session, Direction::Out, &local, None)
            .expect("record");
        assert_eq!(record.instigated_by, INSTIGATED_BY_LOCAL);
        assert_eq!(record.initiated_direction, INITIATED_DIRECTION_OUT);

        // 入方向 SYN+ACK 以外的另一组：出方向 SYN+ACK → 对端发起。
        session.evidence = Some(HandshakeEvidence {
            packet: HandshakePacket::SynAck,
            direction: Direction::Out,
        });
        let record = record_from_session(&ctx(), "r", &session, Direction::Out, &local, None)
            .expect("record");
        assert_eq!(record.instigated_by, INSTIGATED_BY_REMOTE);
    }

    #[test]
    fn empty_direction_produces_no_record() {
        let local = vec![ip("10.118.0.14")];
        let mut session = session();
        session.in_ = DirectionAgg::default();
        assert!(record_from_session(&ctx(), "r", &session, Direction::In, &local, None).is_none());
    }

    #[test]
    fn longest_prefix_wins_and_ties_prefer_destination() {
        let rules = vec![
            rule(0, "broad", "rule:broad|cidr:10.0.0.0/8"),
            rule(1, "narrow", "rule:narrow|cidr:10.1.0.0/16"),
        ];
        // dst 落在更具体的前缀 → 选 narrow。
        let packet = InternalPacket {
            src: ip("192.168.1.1"),
            dst: ip("10.1.2.3"),
            src_port: Some(50000),
            dst_port: Some(22),
            protocol: PROTO_TCP,
            ifname: Some("eth0"),
        };
        assert_eq!(select_rule(&rules, &packet), Some(1));

        // src 落在更具体的前缀 → 也选 narrow。
        let packet = InternalPacket {
            src: ip("10.1.2.3"),
            dst: ip("192.168.1.1"),
            ..packet
        };
        assert_eq!(select_rule(&rules, &packet), Some(1));

        // 等长前缀：dst 优先。
        let rules = vec![
            rule(0, "src-side", "rule:src|cidr:192.168.0.0/16"),
            rule(1, "dst-side", "rule:dst|cidr:10.0.0.0/16"),
        ];
        let packet = InternalPacket {
            src: ip("192.168.1.1"),
            dst: ip("10.0.2.3"),
            src_port: Some(50000),
            dst_port: Some(22),
            protocol: PROTO_TCP,
            ifname: Some("eth0"),
        };
        assert_eq!(select_rule(&rules, &packet), Some(1));
    }

    #[test]
    fn port_whitelist_filters_but_matches_either_direction() {
        let rules = vec![rule(0, "ssh", "rule:ssh|cidr:10.0.0.0/8|port:22")];
        let mut packet = InternalPacket {
            src: ip("10.0.0.1"),
            dst: ip("10.0.0.2"),
            src_port: Some(50000),
            dst_port: Some(22),
            protocol: PROTO_TCP,
            ifname: Some("eth0"),
        };
        assert_eq!(select_rule(&rules, &packet), Some(0));
        // 回包方向：src_port 是 22。
        packet.src_port = Some(22);
        packet.dst_port = Some(50000);
        assert_eq!(select_rule(&rules, &packet), Some(0));
        // 非关注端口不命中。
        packet.src_port = Some(50000);
        packet.dst_port = Some(443);
        assert_eq!(select_rule(&rules, &packet), None);
        // ICMP（无端口）在白名单非空时不命中。
        let icmp = InternalPacket {
            src_port: None,
            dst_port: None,
            protocol: PROTO_ICMP,
            ..packet
        };
        assert_eq!(select_rule(&rules, &icmp), None);
    }

    #[test]
    fn iface_scoped_rules_only_match_that_interface() {
        let rules = vec![rule(
            0,
            "eth1-only",
            "rule:eth1-only|cidr:10.0.0.0/8|iface:eth1",
        )];
        let packet = InternalPacket {
            src: ip("10.0.0.1"),
            dst: ip("10.0.0.2"),
            src_port: Some(50000),
            dst_port: Some(22),
            protocol: PROTO_TCP,
            ifname: Some("eth0"),
        };
        assert_eq!(select_rule(&rules, &packet), None);
        let packet = InternalPacket {
            ifname: Some("eth1"),
            ..packet
        };
        assert_eq!(select_rule(&rules, &packet), Some(0));
    }

    #[test]
    fn canonical_endpoints_sort_address_then_port() {
        let (low, low_port, high, high_port, src_is_low) =
            canonical_endpoints(ip("10.0.0.2"), 22, ip("10.0.0.1"), 50000);
        assert_eq!((low, low_port), (ip("10.0.0.1"), 50000));
        assert_eq!((high, high_port), (ip("10.0.0.2"), 22));
        assert!(!src_is_low);

        // 同地址不同端口：按端口排序，与 BPF `endpoint_cmp` 同口径。
        let (low, low_port, high, high_port, src_is_low) =
            canonical_endpoints(ip("10.0.0.1"), 50000, ip("10.0.0.1"), 22);
        assert_eq!((low, low_port), (ip("10.0.0.1"), 22));
        assert_eq!((high, high_port), (ip("10.0.0.1"), 50000));
        assert!(!src_is_low);
    }

    #[test]
    fn handshake_evidence_decode_stays_within_the_closed_sets() {
        assert_eq!(
            HandshakeEvidence::decode(PROTO_TCP, EVIDENCE_SYN, 1),
            Some(HandshakeEvidence {
                packet: HandshakePacket::Syn,
                direction: Direction::Out,
            })
        );
        assert_eq!(
            HandshakeEvidence::decode(PROTO_TCP, EVIDENCE_SYN_ACK, 0),
            Some(HandshakeEvidence {
                packet: HandshakePacket::SynAck,
                direction: Direction::In,
            })
        );
        // 非 TCP / 未知 kind / 冲突值（0）/ 未知方向 → 无证据。
        assert_eq!(HandshakeEvidence::decode(PROTO_UDP, EVIDENCE_SYN, 1), None);
        assert_eq!(HandshakeEvidence::decode(PROTO_TCP, EVIDENCE_NONE, 1), None);
        assert_eq!(HandshakeEvidence::decode(PROTO_TCP, 9, 1), None);
        assert_eq!(HandshakeEvidence::decode(PROTO_TCP, EVIDENCE_SYN, 2), None);
    }

    #[test]
    fn icmp_sessions_record_no_ports_and_keep_type_code() {
        let session = InternalSession {
            protocol: PROTO_ICMP,
            family: 4,
            low_addr: ip("10.0.0.2"),
            low_port: 0,
            high_addr: ip("10.0.0.1"),
            high_port: 0,
            icmp_type: 8,
            icmp_code: 0,
            out_src_is_low: false,
            evidence: None,
            out: DirectionAgg {
                first_seen: 1_700_000_000,
                last_seen: 1_700_000_001,
                packets: 1,
                bytes: 64,
                skb_count: 1,
                gso_skb_count: 0,
            },
            in_: DirectionAgg::default(),
            ..session()
        };
        let local = vec![ip("10.0.0.1")];
        let record = record_from_session(
            &ctx(),
            "icmp-watch",
            &session,
            Direction::Out,
            &local,
            Some(InternalPartialReason::Expired),
        )
        .expect("record");
        assert_eq!(record.validate(), Ok(()));
        assert_eq!(record.srcport, "0");
        assert_eq!(record.dstport, "0");
        assert_eq!(record.icmp_type.as_deref(), Some("8"));
        assert_eq!(record.icmp_code.as_deref(), Some("0"));
        assert_eq!(record.port_unavailable, None);
        assert_eq!(record.partial, Some(true));
        assert_eq!(
            record.partial_reason.as_deref(),
            Some(PARTIAL_REASON_EXPIRED)
        );
        assert_eq!(record.instigated_by, INSTIGATED_BY_UNKNOWN);
    }

    #[test]
    fn port_unavailable_and_dropped_are_reported_truthfully() {
        let mut session = session();
        session.port_unavailable = true;
        session.dropped = 3;
        session.in_ = DirectionAgg::default();
        let local = vec![ip("10.118.0.14")];
        let record = record_from_session(&ctx(), "r", &session, Direction::Out, &local, None)
            .expect("record");
        assert_eq!(record.srcport, "0");
        assert_eq!(record.dstport, "0");
        assert_eq!(record.port_unavailable, Some(true));
        assert!(record.truncated);
        assert_eq!(record.dropped, 3);
    }

    #[test]
    fn local_addrs_on_the_record_drop_loopback_and_link_local() {
        let local = vec![
            ip("127.0.0.1"),
            ip("fe80::1"),
            ip("10.118.0.14"),
            ip("fd00::14"),
        ];
        let session = session();
        let record = record_from_session(&ctx(), "r", &session, Direction::Out, &local, None)
            .expect("record");
        assert_eq!(record.local_addrs, vec!["10.118.0.14", "fd00::14"]);
        // 但来源判定用完整集合（本机地址集合）：端点仍能认出 10.118.0.14。
        assert_eq!(record.traffic_role, TRAFFIC_ROLE_ENDPOINT);
    }

    #[test]
    fn overlapping_rule_policy_is_deterministic_with_bpf() {
        let rules = vec![
            rule(0, "broad", "rule:broad|cidr:10.0.0.0/8"),
            rule(
                1,
                "scoped-other-iface",
                "rule:scoped|cidr:10.1.0.0/16|iface:eth9",
            ),
        ];
        let packet = InternalPacket {
            src: ip("192.168.1.1"),
            dst: ip("10.1.2.3"),
            src_port: Some(50000),
            dst_port: Some(22),
            protocol: PROTO_TCP,
            ifname: Some("eth0"),
        };
        // 最具体的规则命中但限定在 eth9：按 BPF 同口径不回落到大规则。
        assert_eq!(select_rule(&rules, &packet), None);
        // 在 eth9 上才命中 scoped 规则。
        let packet_eth9 = InternalPacket {
            ifname: Some("eth9"),
            ..packet
        };
        assert_eq!(select_rule(&rules, &packet_eth9), Some(1));

        // 空规则集 / 完全不命中 → None。
        assert_eq!(select_rule(&[], &packet), None);
        let outside = InternalPacket {
            src: ip("172.16.0.1"),
            dst: ip("172.16.0.2"),
            ..packet
        };
        assert_eq!(select_rule(&rules, &outside), None);
    }
}

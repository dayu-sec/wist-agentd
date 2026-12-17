//! tc/eBPF 采集器（Linux + 构建期有 clang 时编译）。
//!
//! 只做三件事：加载/挂载、按窗口扫表、把原始累计量还原成 [`FlowKey`] + [`WindowAgg`]。
//! 窗口时间由 **BPF 侧**决定：用户态把「墙钟 − 单调」的偏移写进 `clock_offset` map，
//! BPF 的 `window_id` 因此就是 UTC 整分序号（`floor(epoch/60)`），窗口起点 = `id * 60`。
//! 这样桶边界天然落在整分上，用户态不需要（也不应该）再按「桶差」回推窗口时间。

use crate::telemetry::flows::iface::{
    self, IfaceSnapshot, parse_default_routes_v4, parse_default_routes_v6,
};
use crate::telemetry::flows::internal::{
    DirectionAgg, HandshakeEvidence, INTERNAL_SESSION_IDLE_SECS, InternalFlushBatch,
    InternalPartialReason, InternalRule, InternalSession, MAX_INTERNAL_RULES,
};
use crate::telemetry::flows::origin::{
    CanonicalConnectionKey, HandshakePacket, InitiatorEvidence, canonical_connection_key,
};
use crate::telemetry::flows::record::{
    Direction, FLUSH_LAG_WINDOWS, FlowKey, PROTO_ICMP, PROTO_ICMPV6, PROTO_TCP, WindowAgg, is_late,
    plan_take, proto_is_collected,
};
use crate::telemetry::flows::support::{FlowSupport, Unavailable};
use crate::telemetry::flows::{
    CaptureIface, FlowPlane, FlushBatch, FlushedFlow, FlushedTraffic, WatchedIface,
};
use aya::maps::lpm_trie::{Key as LpmKey, LpmTrie};
use aya::maps::{Array, HashMap, MapData, PerCpuArray, PerCpuHashMap};
use aya::programs::ProgramError;
use aya::programs::tc::{
    NlOptions, SchedClassifier, TcAttach, TcAttachType, TcError, qdisc_add_clsact,
    qdisc_detach_program,
};
use aya::{Ebpf, EbpfError};
use std::collections::HashMap as StdHashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Instant;

/// 构建期由 build.rs 编好并嵌入。对齐要求来自 aya（map/程序结构需要 8 字节对齐）。
static FLOW_BPF: &[u8] = aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/flow.bpf.o"));

const MIN_KERNEL: (u32, u32) = (5, 4);
/// 内核 6.6 起 aya 的 `attach` 走 TCX（BPF link）：进程死了内核自己摘，不会留东西。
/// 更老的内核走 netlink clsact filter —— **进程被 SIGKILL 时它会留在网卡上**，
/// 所以那条路在挂之前必须先清掉自己上一次的残留（见 [`detach_stale_filters`]）。
const TCX_MIN_KERNEL: (u32, u32) = (6, 6);
const PROG_EGRESS: &str = "flow_egress";
const PROG_INGRESS: &str = "flow_ingress";
const MAP_NAME: &str = "flow_map";
const MAP_NAME_FULL: &str = "flow_map_full";
const MAP_TRAFFIC: &str = "traffic_map";
const MAP_DROPS: &str = "drops";
const MAP_IFACE_CFG: &str = "iface_cfg";
const MAP_FILTERED: &str = "filtered";
const MAP_CLOCK: &str = "clock_offset";
const MAP_INTERNAL_CIDR_V4: &str = "internal_cidr_v4";
const MAP_INTERNAL_CIDR_V6: &str = "internal_cidr_v6";
const MAP_INTERNAL_RULE_META: &str = "internal_rule_meta";
const MAP_INTERNAL_PORTS: &str = "internal_ports";
const MAP_INTERNAL_SESSIONS: &str = "internal_sessions";
const MAP_INTERNAL_DROPS: &str = "internal_drops";
const MAP_CONN_STATE: &str = "conn_state";
const MAP_CONN_DROPS: &str = "conn_drops";
const MAP_CONN_ENABLED: &str = "conn_enabled";

/// `conn_state` 表条目最短回收间隔（秒）与空闲存活时间（秒）。
const CONN_STATE_CLEANUP_INTERVAL_SECS: u64 = 60;
const CONN_STATE_TTL_SECS: u64 = 1800;

/// 每张卡的观测计划（与 `flow.bpf.c` 的 `struct iface_cfg` 逐字节一致）。
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct RawIfaceCfg {
    l2_len: u32,
    planes: u32,
}
// SAFETY: `repr(C)`、两个 u32，没有指针也没有未初始化字节。
unsafe impl aya::Pod for RawIfaceCfg {}

/// BPF map 的键（与 `flow.bpf.c` 的 `struct flow_key` 逐字节一致）。
#[repr(C, packed)]
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct RawFlowKey {
    window_id: u64,
    ifindex: u32,
    direction: u8,
    protocol: u8,
    family: u8,
    flags: u8,
    src: [u8; 16],
    dst: [u8; 16],
    src_port: u16,
    dst_port: u16,
    icmp_type: u8,
    icmp_code: u8,
    pad: [u8; 6],
}
// SAFETY: `repr(C, packed)`、字段全是整数数组，没有指针也没有未初始化字节。
unsafe impl aya::Pod for RawFlowKey {}

/// BPF map 的值（与 `flow.bpf.c` 的 `struct flow_val` 逐字节一致）。
#[repr(C, packed)]
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct RawFlowVal {
    packets: u64,
    bytes: u64,
    wire_bytes: u64,
    skb_count: u64,
    gso_skb_count: u64,
    dropped: u32,
    flags: u32,
}
// SAFETY: 同上。
unsafe impl aya::Pod for RawFlowVal {}

/// 指标字节计数表的键（与 `flow.bpf.c` 的 `struct traffic_key` 逐字节一致）。
#[repr(C, packed)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub(crate) struct RawTrafficKey {
    window_id: u64,
    ifindex: u32,
    direction: u8,
    plane: u8,
    pad: u16,
}
// SAFETY: `repr(C, packed)`、字段全是整数，没有指针也没有未初始化字节。
unsafe impl aya::Pod for RawTrafficKey {}

/// 内网关注规则元数据（与 `flow.bpf.c` 的 `struct internal_rule_meta` 一致）。
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct RawInternalRuleMeta {
    ifindex: u32,
    has_ports: u32,
}
// SAFETY: `repr(C)`、两个 u32，没有指针也没有未初始化字节。
unsafe impl aya::Pod for RawInternalRuleMeta {}

/// LPM 值（与 `flow.bpf.c` 的 `struct internal_lpm_val` 一致）。
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct RawInternalLpmVal {
    rule_idx: u32,
    prefix_len: u32,
}
// SAFETY: 同上。
unsafe impl aya::Pod for RawInternalLpmVal {}

/// 端口白名单键（与 `flow.bpf.c` 的 `struct internal_port_key` 一致）。
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct RawInternalPortKey {
    rule_idx: u32,
    port: u16,
    pad: u16,
}
// SAFETY: 同上。
unsafe impl aya::Pod for RawInternalPortKey {}

/// 会话键（与 `flow.bpf.c` 的 `struct internal_session_key` 逐字节一致）。
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub(crate) struct RawInternalSessionKey {
    ifindex: u32,
    family: u8,
    protocol: u8,
    icmp_type: u8,
    icmp_code: u8,
    low: [u8; 16],
    high: [u8; 16],
    low_port: u16,
    high_port: u16,
}
// SAFETY: `repr(C)`、字段全是整数数组，没有指针也没有未初始化字节。
unsafe impl aya::Pod for RawInternalSessionKey {}

/// 会话值（与 `flow.bpf.c` 的 `struct internal_session_val` 逐字节一致）。
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct RawInternalSessionVal {
    out_first: u64,
    out_last: u64,
    out_packets: u64,
    out_bytes: u64,
    out_skb: u64,
    out_gso: u64,
    in_first: u64,
    in_last: u64,
    in_packets: u64,
    in_bytes: u64,
    in_skb: u64,
    in_gso: u64,
    rule_idx: u32,
    dropped: u32,
    flags: u32,
    evidence_kind: u8,
    evidence_dir: u8,
    initiated_dir: u8,
    out_src_is_low: u8,
    created_mid: u8,
    pad: [u8; 7],
}
// SAFETY: 同上。
unsafe impl aya::Pod for RawInternalSessionVal {}

const INTERNAL_FLAG_PORT_UNAVAILABLE: u32 = 1;
const INTERNAL_FLAG_CLOSED: u32 = 2;

/// `conn_state` 键（与 `flow.bpf.c` 的 `struct conn_state_key` 一致）。
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub(crate) struct RawConnStateKey {
    family: u8,
    protocol: u8,
    pad: [u8; 2],
    low: [u8; 16],
    high: [u8; 16],
    low_port: u16,
    high_port: u16,
}
// SAFETY: `repr(C)`、字段全是整数数组，没有指针也没有未初始化字节。
unsafe impl aya::Pod for RawConnStateKey {}

/// `conn_state` 值（与 `flow.bpf.c` 的 `struct conn_state_val` 一致）。
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct RawConnStateVal {
    handshake_ns: u64,
    evidence_kind: u8,
    initiator_is_low: u8,
    pad: [u8; 6],
}
// SAFETY: 同上。
unsafe impl aya::Pod for RawConnStateVal {}

const CONN_EVIDENCE_SYN: u8 = 1;
const CONN_EVIDENCE_SYN_ACK: u8 = 2;

const FLAG_PORT_UNAVAILABLE: u8 = 1;
const FLAG_WIRE_BYTES_MISSING: u32 = 2;

/// 读内核版本（`uname -r` 的前两个数字）。
pub(crate) fn kernel_release() -> Option<String> {
    let mut buf: libc::utsname = unsafe { std::mem::zeroed() };
    if unsafe { libc::uname(&mut buf) } != 0 {
        return None;
    }
    let bytes: Vec<u8> = buf
        .release
        .iter()
        .take_while(|byte| **byte != 0)
        .map(|byte| *byte as u8)
        .collect();
    String::from_utf8(bytes).ok()
}

fn parse_kernel(release: &str) -> Option<(u32, u32)> {
    let mut parts = release.split(|ch: char| !ch.is_ascii_digit());
    let major = parts.find(|p| !p.is_empty())?.parse().ok()?;
    let minor = parts.find(|p| !p.is_empty())?.parse().ok()?;
    Some((major, minor))
}

/// 本机能采吗（只判内核；权限/挂载在 `start` 里才会暴露）。
pub(crate) fn probe() -> FlowSupport {
    let Some(release) = kernel_release() else {
        return FlowSupport::Unavailable(Unavailable::KernelTooOld {
            running: "unknown".to_string(),
            required: "5.4".to_string(),
        });
    };
    match parse_kernel(&release) {
        Some(version) if version >= MIN_KERNEL => FlowSupport::Available,
        _ => FlowSupport::Unavailable(Unavailable::KernelTooOld {
            running: release,
            required: "5.4".to_string(),
        }),
    }
}

/// 已挂载的观测器。`Drop` 时 aya 负责摘掉 filter（不删除宿主已有的 qdisc）。
pub(crate) struct Collector {
    bpf: Ebpf,
    ifaces: Vec<WatchedIface>,
    /// 这个采集器要读哪些面（位掩码 = 所有采集单元的面之或）。
    planes: u32,
    /// 上次读到的 drops 累计值（per-cpu 计数器本身不清零，只算增量），按面分开。
    last_drops: [u64; 2],
    /// 上次读到的「被范围过滤」累计值（同上，只算增量）。
    last_filtered: u64,
    /// 上次读到的内网会话丢弃累计值（只算增量）。
    last_internal_drops: u64,
    /// 上次读到的 conn_state 丢弃累计值（只算增量）。
    last_conn_drops: u64,
    /// 当前是否产出 v2（不产出时跳过 conn_state 查找与回收，BPF 也不写表）。
    v2_origin: bool,
    /// 最近被窗口记录命中的连接（规范键 → 单调秒）：`conn_state` 回收时的活跃保护。
    conn_active: StdHashMap<CanonicalConnectionKey, u64>,
    /// `conn_state` 上次回收时刻（节流）。
    last_conn_cleanup: Option<Instant>,
    /// 已经 flush 到哪个桶（含），**每个面一份**。再落进这个桶的包是**迟到**，
    /// 只能计丢，不能再发一条。
    ///
    /// 为什么按面分开：两个面各自受批量上限约束。共用一份时，没被截断的面会把
    /// 水位推到 horizon，另一个面**被推迟的桶**就会被判成迟到而静默丢掉（真机难查）。
    flushed_through: [u64; 2],
    /// 迟到包数（补发会破坏「一个键一个窗口一条记录」，所以只记数），按面分开。
    late_dropped: [u64; 2],
    /// 上次刷新偏移失败的原因（只在**变化**时告警，不每拍刷屏）。
    clock_error: Option<String>,
}

fn attach_error(ifname: &str, err: ProgramError) -> Unavailable {
    let text = err.to_string();
    // EPERM/EACCES 是能力问题，其余（EBUSY/ENOENT/verifier）按运行失败报。
    if text.contains("Operation not permitted") || text.contains("Permission denied") {
        Unavailable::PermissionDenied {
            capability: "CAP_NET_ADMIN/CAP_BPF".to_string(),
        }
    } else {
        Unavailable::QdiscConflict {
            ifname: ifname.to_string(),
            detail: text,
        }
    }
}

/// 走哪条 attach 路径。
///
/// `WIST_FLOW_TC=tcx|netlink` 是给**验证与现场兜底**用的：6.6+ 也能强制走 netlink 路径
/// （真机上验证“同坐标覆盖”），换了厂商内核而 TCX 有怪癖时也能临时绕开。
fn use_tcx_path() -> bool {
    match std::env::var("WIST_FLOW_TC").ok().as_deref() {
        Some("netlink") => false,
        Some("tcx") => true,
        // 读不到内核版本时走保守的 netlink 路径（能覆盖自己的残留）。
        _ => kernel_at_least(&TCX_MIN_KERNEL),
    }
}

/// 给自观测用的一句话：当前会走哪条 attach 路径。
pub(crate) fn attach_path() -> &'static str {
    if use_tcx_path() { "tcx" } else { "netlink" }
}

fn kernel_at_least(min: &(u32, u32)) -> bool {
    kernel_release()
        .as_deref()
        .and_then(parse_kernel)
        .is_some_and(|version| version >= *min)
}

/// 挂一个方向。
///
/// 两条路径的差别不在功能，而在**异常退出时留下什么**：
/// * 6.6+ 的 TCX 是 BPF link，进程一死 fd 就关，内核自动摘；
/// * 更老的内核是 netlink clsact filter —— SIGKILL 会把 prog 与它的 map 一直钉在内核里，
///   所以那条路在挂之前先按**程序名**清掉自己上一次的残留。
fn attach(
    program: &mut SchedClassifier,
    ifname: &str,
    cname: &std::ffi::CStr,
    attach_type: TcAttachType,
) -> Result<(), Unavailable> {
    if use_tcx_path() {
        return program
            .attach(cname, attach_type)
            .map(|_| ())
            .map_err(|err| attach_error(ifname, err));
    }

    // netlink 路径三步：确保 clsact → 清自己的残留 → 挂。
    //
    // 1) `clsact` 不会替我们建（aya 文档明确要求先建；不建就是
    //    “Parent Qdisc doesn't exists”）。已存在不算错。
    match qdisc_add_clsact(cname) {
        Ok(()) => log::info!("event=HostFlowClsactAdded iface={ifname}"),
        Err(err) if is_already_exists(&err) => {}
        Err(err) => {
            let detail = err.to_string();
            return Err(
                if detail.contains("Operation not permitted")
                    || detail.contains("Permission denied")
                {
                    Unavailable::PermissionDenied {
                        capability: "CAP_NET_ADMIN".to_string(),
                    }
                } else {
                    Unavailable::QdiscConflict {
                        ifname: ifname.to_string(),
                        detail,
                    }
                },
            );
        }
    }

    // 2) 按**程序名**清掉自己的残留：只会匹配 `flow_egress` / `flow_ingress`，
    //    别人的 filter 一个字节也不碰（这也是为什么不用固定 priority/handle ——
    //    那組坐标一旦撞上第三方就会误删）。
    let prog_name = match attach_type {
        TcAttachType::Egress => PROG_EGRESS,
        TcAttachType::Ingress => PROG_INGRESS,
    };
    detach_stale_filters(ifname, cname, attach_type, prog_name);

    // 3) 挂。显式 `TcAttach::Netlink`（`Auto` 在 6.6+ 会反弹回 TCX，破坏这条验证路径）；
    //    坐标用默认（内核自动分配），不与任何第三方 filter 抢位置。
    program
        .attach(
            cname,
            TcAttach::Netlink {
                parent: attach_type.into(),
                options: NlOptions::default(),
            },
        )
        .map(|_| ())
        .map_err(|err| attach_error(ifname, err))
}

/// clsact 已存在（EEXIST）—— 那不是错。
fn is_already_exists(err: &TcError) -> bool {
    match err {
        TcError::AlreadyAttached => true,
        TcError::NetlinkError(inner) => inner.raw_os_error() == Some(libc::EEXIST),
        _ => false,
    }
}

/// 清掉上一次异常退出（SIGKILL / OOM / 断电）留下的自己的 filter。
///
/// 尽力而为：清不掉只告警，让下面的 attach 报真正的原因（不把它变成新的失败面）。
fn detach_stale_filters(
    ifname: &str,
    cname: &std::ffi::CStr,
    attach_type: TcAttachType,
    prog_name: &str,
) {
    let parent = attach_type.into();
    match qdisc_detach_program(cname, parent, prog_name) {
        Ok(()) => log::warn!(
            "event=HostFlowStaleTcDetached iface={ifname} prog={prog_name} \
             detail=\"上一次异常退出留下的 tc filter 已清掉（它之前一直在逐包执行）\""
        ),
        // 没有残留：正常路径。
        Err(TcError::IoError(err)) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => log::warn!(
            "event=HostFlowStaleTcCleanupFailed iface={ifname} prog={prog_name} detail=\"{err}\""
        ),
    }
}

/// 把「墙钟 − 单调」偏移写进 BPF（桶号 = UTC 整分序号就靠它）。
fn write_clock_offset(bpf: &mut Ebpf, offset: u64) -> Result<(), String> {
    let map = bpf
        .map_mut(MAP_CLOCK)
        .ok_or_else(|| "clock_offset map missing from flow.bpf.o".to_string())?;
    let mut array = Array::<_, u64>::try_from(map).map_err(|err| err.to_string())?;
    array.set(0, &offset, 0).map_err(|err| err.to_string())
}

/// `/sys/class/net/<if>/type`（`ARPHRD_*`）。读不到返回 `None`，由调用方如实报。
fn netdev_type(ifname: &str) -> Option<u32> {
    std::fs::read_to_string(format!("/sys/class/net/{ifname}/type"))
        .ok()?
        .trim()
        .parse()
        .ok()
}

/// 写一张卡的观测计划（链路层形态 + 要出的面）。
///
/// 必须在 **attach 之前**写：BPF 侧 `handle()` 读不到配置就直接返回（不采）。
/// 写不进去不是“降级成默认值”——那样会把 L3 设备当成以太网解析、静默采不到任何流，
/// 所以这里宁可让整个采集器起不来。
fn write_iface_cfg(
    bpf: &mut Ebpf,
    ifindex: u32,
    l2_len: u32,
    planes: u32,
) -> Result<(), Unavailable> {
    let map = bpf
        .map_mut(MAP_IFACE_CFG)
        .ok_or_else(|| Unavailable::LoadFailed {
            detail: "iface_cfg map missing from flow.bpf.o".to_string(),
        })?;
    let mut hash =
        HashMap::<_, u32, RawIfaceCfg>::try_from(map).map_err(|err| Unavailable::LoadFailed {
            detail: err.to_string(),
        })?;
    hash.insert(&ifindex, &RawIfaceCfg { l2_len, planes }, 0)
        .map_err(|err| Unavailable::LoadFailed {
            detail: err.to_string(),
        })
}

/// 写 `conn_enabled`（v2 开关）：不产 v2 时 BPF 连握手表都不写，零额外开支。
fn write_conn_enabled(bpf: &mut Ebpf, enabled: bool) -> Result<(), Unavailable> {
    let map = bpf
        .map_mut(MAP_CONN_ENABLED)
        .ok_or_else(|| Unavailable::LoadFailed {
            detail: "conn_enabled map missing from flow.bpf.o".to_string(),
        })?;
    let mut array = Array::<_, u64>::try_from(map).map_err(|err| Unavailable::LoadFailed {
        detail: err.to_string(),
    })?;
    array
        .set(0, &u64::from(enabled), 0)
        .map_err(|err| Unavailable::LoadFailed {
            detail: err.to_string(),
        })
}

/// 把内网关注规则写进 BPF 的 LPM / 端口 / 元数据表。
///
/// 必须在 **attach / load 之前** 写：程序加载后就会逐包查这些表。
fn write_internal_rules(
    bpf: &mut Ebpf,
    captures: &[CaptureIface],
    rules: &[InternalRule],
) -> Result<(), Unavailable> {
    if rules.len() > MAX_INTERNAL_RULES as usize {
        return Err(Unavailable::LoadFailed {
            detail: format!(
                "too many internal flow rules: {} (max {MAX_INTERNAL_RULES})",
                rules.len()
            ),
        });
    }
    let load_failed = |err: String| Unavailable::LoadFailed { detail: err };
    if let Some(rule) = rules.iter().find(|rule| rule.index >= MAX_INTERNAL_RULES) {
        return Err(load_failed(format!(
            "internal rule index {} out of range (max {MAX_INTERNAL_RULES})",
            rule.index
        )));
    }

    {
        let map = bpf
            .map_mut(MAP_INTERNAL_RULE_META)
            .ok_or_else(|| load_failed("internal_rule_meta map missing".to_string()))?;
        let mut array = Array::<_, RawInternalRuleMeta>::try_from(map)
            .map_err(|err| load_failed(err.to_string()))?;
        for rule in rules {
            let ifindex = match rule.ifname.as_deref() {
                None => 0,
                // 指定网卡不在本次采集单元里（plan 中缺失）：禁用该规则（u32::MAX 不匹配任何 ifindex），
                // 而不是退化成「不限网卡」把范围放大。
                Some(name) => captures
                    .iter()
                    .find(|capture| capture.iface.name == name)
                    .map_or(u32::MAX, |capture| capture.iface.ifindex),
            };
            let meta = RawInternalRuleMeta {
                ifindex,
                has_ports: u32::from(!rule.ports.is_empty()),
            };
            array
                .set(rule.index, &meta, 0)
                .map_err(|err| load_failed(err.to_string()))?;
        }
    }

    {
        let map = bpf
            .map_mut(MAP_INTERNAL_CIDR_V4)
            .ok_or_else(|| load_failed("internal_cidr_v4 map missing".to_string()))?;
        let mut trie = LpmTrie::<_, u32, RawInternalLpmVal>::try_from(map)
            .map_err(|err| load_failed(err.to_string()))?;
        for rule in rules {
            for cidr in &rule.cidrs {
                let IpAddr::V4(v4) = cidr.addr else { continue };
                let key = LpmKey::new(u32::from(cidr.prefix_len), u32::from(v4).to_be());
                let value = RawInternalLpmVal {
                    rule_idx: rule.index,
                    prefix_len: u32::from(cidr.prefix_len),
                };
                trie.insert(&key, &value, 0)
                    .map_err(|err| load_failed(err.to_string()))?;
            }
        }
    }

    {
        let map = bpf
            .map_mut(MAP_INTERNAL_CIDR_V6)
            .ok_or_else(|| load_failed("internal_cidr_v6 map missing".to_string()))?;
        let mut trie = LpmTrie::<_, [u8; 16], RawInternalLpmVal>::try_from(map)
            .map_err(|err| load_failed(err.to_string()))?;
        for rule in rules {
            for cidr in &rule.cidrs {
                let IpAddr::V6(v6) = cidr.addr else { continue };
                let key = LpmKey::new(u32::from(cidr.prefix_len), v6.octets());
                let value = RawInternalLpmVal {
                    rule_idx: rule.index,
                    prefix_len: u32::from(cidr.prefix_len),
                };
                trie.insert(&key, &value, 0)
                    .map_err(|err| load_failed(err.to_string()))?;
            }
        }
    }

    {
        let map = bpf
            .map_mut(MAP_INTERNAL_PORTS)
            .ok_or_else(|| load_failed("internal_ports map missing".to_string()))?;
        let mut hash = HashMap::<_, RawInternalPortKey, u32>::try_from(map)
            .map_err(|err| load_failed(err.to_string()))?;
        for rule in rules {
            for port in &rule.ports {
                let key = RawInternalPortKey {
                    rule_idx: rule.index,
                    // 网络序：与 BPF 里从包体直接拷进 `flow_key` 的端口字节日序一致。
                    port: port.to_be(),
                    pad: 0,
                };
                hash.insert(&key, &0u32, 0)
                    .map_err(|err| load_failed(err.to_string()))?;
            }
        }
    }
    Ok(())
}

impl Collector {
    /// `captures` 是**按网卡**组织的观测计划；每张卡带自己那几位面。
    ///
    /// 必须在**挂之前**写进 `iface_cfg`：BPF 侧读不到配置就不采。
    /// `internal_rules` 是本机授权的内网关注规则（空 = 不开内网关注面）。
    pub(crate) fn start(
        captures: &[CaptureIface],
        internal_rules: &[InternalRule],
        v2_origin: bool,
    ) -> Result<Self, Unavailable> {
        let mut bpf = Ebpf::load(FLOW_BPF).map_err(|err: EbpfError| Unavailable::LoadFailed {
            detail: err.to_string(),
        })?;

        // 观测计划：每张卡的链路层形态 + 要出的面。
        // 判不出链路层就**如实报**，不猜 —— 猜错的后果是静默的错数据（比如在 tun 上
        // 按以太头解析，一条流都采不到，而且不报错）。
        let mut planes = 0u32;
        for capture in captures {
            let iface = &capture.iface;
            // 读不到 `type` = 接口在选卡之后不见了（热拔/重命名）：这是**网络事实**变了，
            // 不是能力不支持 —— 报 `source_not_ready`，下一拍重选卡就能自愈。
            let netdev_type =
                netdev_type(&iface.name).ok_or_else(|| Unavailable::NoObservedInterface {
                    detail: format!("读不到 /sys/class/net/{}/type（接口已消失？）", iface.name),
                })?;
            let l2_len = iface::l2_len_for_netdev_type(netdev_type).ok_or_else(|| {
                Unavailable::UnsupportedLinkType {
                    ifname: iface.name.clone(),
                    netdev_type,
                }
            })?;
            write_iface_cfg(&mut bpf, iface.ifindex, l2_len, capture.planes)?;
            planes |= capture.planes;
        }
        write_internal_rules(&mut bpf, captures, internal_rules)?;
        write_conn_enabled(&mut bpf, v2_origin)?;

        // 墙钟对齐：不写这个偏移，桶号就是纯单调计数，记录里的窗口时间会全错 ——
        // 与 scope 不同，这里**写不进去就不采**：宁可不采，也不要发出一批时间错位的记录。
        let offset =
            crate::telemetry::flows::clock_offset_ns().ok_or_else(|| Unavailable::LoadFailed {
                detail: "读不到 CLOCK_REALTIME/CLOCK_MONOTONIC，无法把窗口对齐到 UTC 整分"
                    .to_string(),
            })?;
        write_clock_offset(&mut bpf, offset)
            .map_err(|detail| Unavailable::LoadFailed { detail })?;

        // 先各加载一次（挂到多张网卡时复用同一个已加载程序）。
        for name in [PROG_EGRESS, PROG_INGRESS] {
            let program: &mut SchedClassifier = bpf
                .program_mut(name)
                .ok_or_else(|| Unavailable::LoadFailed {
                    detail: format!("program {name} missing from flow.bpf.o"),
                })?
                .try_into()
                .map_err(|err: ProgramError| Unavailable::LoadFailed {
                    detail: err.to_string(),
                })?;
            program
                .load()
                .map_err(|err: ProgramError| Unavailable::LoadFailed {
                    detail: err.to_string(),
                })?;
        }

        for capture in captures {
            for (name, attach_type) in [
                (PROG_EGRESS, TcAttachType::Egress),
                (PROG_INGRESS, TcAttachType::Ingress),
            ] {
                let program: &mut SchedClassifier = bpf
                    .program_mut(name)
                    .expect("checked above")
                    .try_into()
                    .map_err(|err: ProgramError| Unavailable::LoadFailed {
                        detail: err.to_string(),
                    })?;
                // aya 会在需要时创建 clsact；失败按「装不上」归类，**不强行删已有 qdisc**。
                let cname = std::ffi::CString::new(capture.iface.name.as_str()).map_err(|_| {
                    Unavailable::QdiscConflict {
                        ifname: capture.iface.name.clone(),
                        detail: "interface name contains a NUL byte".to_string(),
                    }
                })?;
                attach(program, &capture.iface.name, cname.as_c_str(), attach_type)?;
            }
        }

        Ok(Self {
            bpf,
            planes,
            last_drops: [0; 2],
            last_filtered: 0,
            last_internal_drops: 0,
            last_conn_drops: 0,
            v2_origin,
            conn_active: StdHashMap::new(),
            last_conn_cleanup: None,
            flushed_through: [0; 2],
            late_dropped: [0; 2],
            clock_error: None,
            ifaces: captures
                .iter()
                .map(|capture| WatchedIface {
                    name: capture.iface.name.clone(),
                    ifindex: capture.iface.ifindex,
                    mac: capture.iface.mac.clone(),
                    addrs: capture.iface.addrs.clone(),
                    planes: capture.planes,
                })
                .collect(),
        })
    }

    pub(crate) fn watched(&self) -> &[WatchedIface] {
        &self.ifaces
    }

    /// 当前在采哪些面（位掩码）。
    pub(crate) fn planes(&self) -> u32 {
        self.planes
    }

    /// 读某个面「表满/更新失败」计数的**增量**（per-cpu 计数器只增不清）。
    fn take_drops(&mut self, plane: FlowPlane) -> u64 {
        let idx = plane.index();
        let Some(map) = self.bpf.map_mut(MAP_DROPS) else {
            return 0;
        };
        let Ok(counter) = PerCpuArray::<_, u64>::try_from(map) else {
            return 0;
        };
        let total: u64 = match counter.get(&idx, 0) {
            Ok(values) => values.iter().copied().sum(),
            Err(_) => return 0,
        };
        let slot = &mut self.last_drops[idx as usize];
        let delta = total.saturating_sub(*slot);
        *slot = total;
        delta
    }

    /// 读「被范围过滤掉的包数」的**增量**（per-cpu 计数器只增不清）。
    pub(crate) fn take_filtered(&mut self) -> u64 {
        let Some(map) = self.bpf.map_mut(MAP_FILTERED) else {
            return 0;
        };
        let Ok(counter) = PerCpuArray::<_, u64>::try_from(map) else {
            return 0;
        };
        let total: u64 = match counter.get(&0, 0) {
            Ok(values) => values.iter().copied().sum(),
            Err(_) => return 0,
        };
        let delta = total.saturating_sub(self.last_filtered);
        self.last_filtered = total;
        delta
    }

    /// 迟到包数（上一次 flush 之后落进已 flush 窗口的包），按面分开。自观测用。
    pub(crate) fn take_late_dropped(&mut self) -> [u64; 2] {
        std::mem::take(&mut self.late_dropped)
    }

    /// 读内网会话表丢弃累计值（只增计数器）的增量。
    fn take_internal_drops(&mut self) -> u64 {
        let Some(map) = self.bpf.map_mut(MAP_INTERNAL_DROPS) else {
            return 0;
        };
        let Ok(counter) = PerCpuArray::<_, u64>::try_from(map) else {
            return 0;
        };
        let total: u64 = match counter.get(&0, 0) {
            Ok(values) => values.iter().copied().sum(),
            Err(_) => return 0,
        };
        let delta = total.saturating_sub(self.last_internal_drops);
        self.last_internal_drops = total;
        delta
    }

    /// 扫内网关注会话表，吐出可以交付的会话。
    ///
    /// 常态下只吐「空闲超过 [`INTERNAL_SESSION_IDLE_SECS`]」或已观察到 RST 的会话；
    /// `force = Some(...)` 时全部吐出（停采 / 授权变更，采集器马上要被 drop）。
    ///
    /// 会话表是普通 HASH（不是 LRU），取走即删除；失败/表满由 `internal_drops` 计入
    /// 返回值，不静默丢。
    pub(crate) fn flush_internal(
        &mut self,
        now_secs: u64,
        force: Option<InternalPartialReason>,
    ) -> InternalFlushBatch {
        let dropped = self.take_internal_drops();
        let offset_ns = crate::telemetry::flows::clock_offset_ns().unwrap_or(0);
        let Some(map) = self.bpf.map_mut(MAP_INTERNAL_SESSIONS) else {
            return InternalFlushBatch {
                sessions: Vec::new(),
                dropped,
            };
        };
        let Ok(mut hash) =
            HashMap::<&mut MapData, RawInternalSessionKey, RawInternalSessionVal>::try_from(map)
        else {
            return InternalFlushBatch {
                sessions: Vec::new(),
                dropped,
            };
        };
        let keys: Vec<RawInternalSessionKey> = hash
            .iter()
            .filter_map(|entry| entry.ok().map(|(key, _)| key))
            .collect();
        let mut sessions = Vec::new();
        for key in keys {
            let Ok(value) = hash.get(&key, 0) else {
                continue;
            };
            let Some(session) = decode_internal_session(&key, &value, offset_ns) else {
                let _ = hash.remove(&key);
                continue;
            };
            let idle = now_secs.saturating_sub(session.last_seen()) >= INTERNAL_SESSION_IDLE_SECS;
            if force.is_none() && !idle && !session.closed {
                continue;
            }
            let _ = hash.remove(&key);
            sessions.push(session);
        }
        sessions.sort_by_key(|session| {
            (
                session.ifindex,
                session.rule_idx,
                session.protocol,
                session.low_addr,
                session.low_port,
                session.high_addr,
                session.high_port,
            )
        });
        InternalFlushBatch { sessions, dropped }
    }

    /// 读 `conn_state` 丢弃累计值的增量。
    fn take_conn_drops(&mut self) -> u64 {
        let Some(map) = self.bpf.map_mut(MAP_CONN_DROPS) else {
            return 0;
        };
        let Ok(counter) = PerCpuArray::<_, u64>::try_from(map) else {
            return 0;
        };
        let total: u64 = match counter.get(&0, 0) {
            Ok(values) => values.iter().copied().sum(),
            Err(_) => return 0,
        };
        let delta = total.saturating_sub(self.last_conn_drops);
        self.last_conn_drops = total;
        delta
    }

    /// 按规范五元组查 `conn_state`：得到连接级发起方证据（v2 窗口记录用）。
    ///
    /// 命中时顺便把该连接记入 `conn_active`（用户态活跃保护，避免回收误删正在跑的连接）。
    fn lookup_conn_initiator(&mut self, key: &FlowKey) -> Option<InitiatorEvidence> {
        if key.protocol != PROTO_TCP || key.port_unavailable {
            return None;
        }
        let canonical =
            canonical_connection_key(key.protocol, key.src, key.src_port, key.dst, key.dst_port);
        let raw_key = raw_conn_key(&canonical)?;
        let value = {
            let map = self.bpf.map_mut(MAP_CONN_STATE)?;
            let Ok(hash) = HashMap::<&mut MapData, RawConnStateKey, RawConnStateVal>::try_from(map)
            else {
                return None;
            };
            let Ok(value) = hash.get(&raw_key, 0) else {
                return None;
            };
            value
        };
        let packet = match value.evidence_kind {
            CONN_EVIDENCE_SYN => HandshakePacket::Syn,
            CONN_EVIDENCE_SYN_ACK => HandshakePacket::SynAck,
            _ => return None,
        };
        let initiator = if value.initiator_is_low != 0 {
            canonical.low
        } else {
            canonical.high
        };
        self.conn_active
            .insert(canonical, crate::telemetry::flows::monotonic_secs());
        Some(InitiatorEvidence { initiator, packet })
    }

    /// 回收 `conn_state` 表里过期的连接（节流到 60s 一次）。
    ///
    /// 活跃集合（最近有窗口流量命中的连接）受 TTL 保护；从未被窗口记录命中的条目
    /// （如只有 SYN 没有后续数据 / 纯重传）按握手时间回收。只做容量回收，
    /// 不对“连接还活着”作承诺（5.4 基线无 `bpf_timer`）。
    fn cleanup_conn_state(&mut self) {
        if !self.v2_origin {
            return;
        }
        let now_instant = Instant::now();
        if let Some(last) = self.last_conn_cleanup
            && now_instant.duration_since(last).as_secs() < CONN_STATE_CLEANUP_INTERVAL_SECS
        {
            return;
        }
        self.last_conn_cleanup = Some(now_instant);
        let now = crate::telemetry::flows::monotonic_secs();
        if now == 0 {
            return;
        }
        let cutoff = now.saturating_sub(CONN_STATE_TTL_SECS);
        self.conn_active.retain(|_, seen| *seen >= cutoff);
        let active: std::collections::HashSet<CanonicalConnectionKey> =
            self.conn_active.keys().copied().collect();
        let Some(map) = self.bpf.map_mut(MAP_CONN_STATE) else {
            return;
        };
        let Ok(mut hash) = HashMap::<&mut MapData, RawConnStateKey, RawConnStateVal>::try_from(map)
        else {
            return;
        };
        let entries: Vec<(RawConnStateKey, RawConnStateVal)> =
            hash.iter().filter_map(|entry| entry.ok()).collect();
        for (raw, value) in entries {
            let Some(canonical) = decode_conn_state_key(&raw) else {
                let _ = hash.remove(&raw);
                continue;
            };
            if active.contains(&canonical) {
                continue;
            }
            let handshake_secs = value.handshake_ns / 1_000_000_000;
            if handshake_secs == 0 || handshake_secs < cutoff {
                let _ = hash.remove(&raw);
            }
        }
    }

    /// flush 掉已经结束满 `FLUSH_LAG_WINDOWS` 个窗口的桶，**最多** `max` 条。
    ///
    /// `now_bucket` 是**当前时刻的 UTC 整分序号**（`floor(epoch/60)`）——
    /// 与表里的 `window_id` 同一坐标系。
    ///
    /// 超出的桶留在 BPF 表里（`FlushBatch::deferred`），下一拍照着取 —— 见
    /// [`plan_take`] 的两条性质。
    pub(crate) fn flush(&mut self, now_bucket: u64, max: usize) -> FlushBatch {
        self.cleanup_conn_state();
        let horizon = now_bucket.saturating_sub(FLUSH_LAG_WINDOWS);
        let mut batch = self.take_buckets(&|window| window <= horizon, horizon, max);
        batch.traffic = self.take_traffic(&|window| window <= horizon);
        batch.conn_dropped = self.take_conn_drops();
        batch
    }

    /// 把**所有**桶都取出来（含还没 settle 的当前窗口），**不限量**。
    ///
    /// 只在**停采**时用（撤授权 / 接口切换 / 进程退出）：那一刻的在途窗口没有“下一轮”可等，
    /// 丢掉它等于让这一分钟凭空少一段。分批只会把数据留给一个马上要被 drop 的采集器，
    /// 所以这里宁可一次取完（停采是一次性事件，不是每 3s 的稳态开销）。
    pub(crate) fn flush_all(&mut self, now_bucket: u64) -> FlushBatch {
        let mut batch = self.take_buckets(&|_| true, now_bucket, 0);
        batch.traffic = self.take_traffic(&|_| true);
        batch.conn_dropped = self.take_conn_drops();
        batch
    }

    /// 取走满足 `want(window_id)` 的按 (网卡, 方向, 面) 字节累计。
    ///
    /// 每张卡每个窗口每方向每面在 BPF 侧只有一条记录，数量很小，因此不分批。
    /// 取走即删除：迟到的包会重新建键，留到下一个窗口水位再收（与流记录同口径）。
    fn take_traffic(&mut self, want: &dyn Fn(u64) -> bool) -> Vec<FlushedTraffic> {
        let Some(map) = self.bpf.map_mut(MAP_TRAFFIC) else {
            return Vec::new();
        };
        let Ok(mut hash) = PerCpuHashMap::<&mut MapData, RawTrafficKey, u64>::try_from(map) else {
            return Vec::new();
        };
        let candidates: Vec<(RawTrafficKey, u64)> = {
            let mut found = Vec::new();
            for entry in hash.iter() {
                let Ok((key, values)) = entry else { continue };
                if !want(key.window_id) {
                    continue;
                }
                let bytes = values.iter().copied().fold(0u64, u64::saturating_add);
                found.push((key, bytes));
            }
            found
        };
        let mut out = Vec::with_capacity(candidates.len());
        for (key, bytes) in candidates {
            let _ = hash.remove(&key);
            if let Some(entry) = decode_traffic(&key, bytes) {
                out.push(entry);
            }
        }
        out.sort_unstable_by_key(|entry| {
            (
                entry.window_bucket,
                entry.plane.index(),
                entry.ifindex,
                entry.direction == Direction::Out,
            )
        });
        out
    }

    /// 刷新 BPF 侧的「墙钟 − 单调」偏移（每拍一次）。
    ///
    /// 为什么不是只写一次：墙钟与单调时钟会以 ppm 级速度相互漂移（NTP slewing），
    /// 只写一次的话桶边界会慢慢偏出整分来。写一次是一句 `bpf_map_update_elem`，
    /// 比让窗口时间缓慢漂移便宜得多。
    ///
    /// 失败只告警：本次按上一次的偏移继续算。
    pub(crate) fn sync_clock(&mut self) {
        let Some(offset) = crate::telemetry::flows::clock_offset_ns() else {
            self.note_clock_error("读不到 CLOCK_REALTIME/CLOCK_MONOTONIC".to_string());
            return;
        };
        match write_clock_offset(&mut self.bpf, offset) {
            Ok(()) => self.clock_error = None,
            Err(err) => self.note_clock_error(err),
        }
    }

    /// 同一个错因只告警一次：每 3s 重复一句只会把日志刷满。
    fn note_clock_error(&mut self, err: String) {
        if self.clock_error.as_deref() != Some(err.as_str()) {
            log::warn!(
                "event=HostFlowClockOffsetUnavailable detail=\"{err}\"（窗口时间仍按上一次的偏移换算）"
            );
            self.clock_error = Some(err);
        }
    }

    /// 扫**每个在采的面**的聚合表。
    ///
    /// 分面只影响“读写哪张表”与水位的推进：窗口号是同一个坐标系，所以时间语义不变；
    /// `late_dropped` 仍是一个汇总量（两个面加起来）。
    fn take_buckets(&mut self, want: &dyn Fn(u64) -> bool, horizon: u64, max: usize) -> FlushBatch {
        let mut batch = FlushBatch::default();
        for plane in FlowPlane::ALL {
            if self.planes & plane.bit() == 0 {
                continue;
            }
            let drops = self.take_drops(plane);
            batch.dropped = batch.dropped.saturating_add(drops);
            batch.dropped_by_plane[plane.index() as usize] = drops;
            let map_name = match plane {
                FlowPlane::Internet => MAP_NAME,
                FlowPlane::Full => MAP_NAME_FULL,
            };
            // 表不见了也要把刚读到的 drops 交出去：否则这段丢包会静默消失。
            let (taken, plan) = {
                let Some(map) = self.bpf.map_mut(map_name) else {
                    continue;
                };
                let Ok(mut hash) = HashMap::<&mut MapData, RawFlowKey, RawFlowVal>::try_from(map)
                else {
                    continue;
                };

                // 先收集候选（迭代中删除会破坏遍历），再逐条取走。
                let mut candidates: Vec<RawFlowKey> = Vec::new();
                for entry in hash.iter() {
                    let Ok((key, _)) = entry else { continue };
                    if want(key.window_id) {
                        candidates.push(key);
                    }
                }
                // 最老的先走（批量上限下这是公平性要求，见 `plan_take`）。
                candidates.sort_unstable_by_key(|key| key.window_id);
                let windows: Vec<u64> = candidates.iter().map(|key| key.window_id).collect();
                let plan = plan_take(&windows, horizon, max);
                candidates.truncate(plan.taken);

                let mut taken = Vec::with_capacity(candidates.len());
                for key in candidates {
                    if let Ok(value) = hash.get(&key, 0) {
                        let _ = hash.remove(&key);
                        taken.push((key, value));
                    }
                }
                (taken, plan)
            };

            let mut flushed = Vec::with_capacity(taken.len());
            for (key, value) in taken {
                // 迟到：这个桶在上一轮已经 flush 过，再发一条就是同一幂等键的第二条记录。
                // 判据用**本面**的水位：另一个面推到哪不影响这一面还没交出去的桶。
                if is_late(key.window_id, self.flushed_through[plane.index() as usize]) {
                    self.late_dropped[plane.index() as usize] =
                        self.late_dropped[plane.index() as usize].saturating_add(1);
                    continue;
                }
                let agg = WindowAgg {
                    packets: value.packets,
                    bytes: value.bytes,
                    wire_bytes: (value.flags & FLAG_WIRE_BYTES_MISSING == 0)
                        .then_some(value.wire_bytes),
                    skb_count: value.skb_count,
                    gso_skb_count: value.gso_skb_count,
                    dropped: value.dropped,
                    // 近似：BPF 侧只知道「自上次读取以来有没有失败过」，没有按窗口分桶。
                    // 这里用的是**本面**的 drops —— 全流量面表满不该让公网面的记录挂 truncated。
                    truncated: drops > 0,
                };
                if agg.is_empty() {
                    continue;
                }
                let Some(decoded) = decode_key(&key) else {
                    continue;
                };
                let initiator = if self.v2_origin {
                    self.lookup_conn_initiator(&decoded)
                } else {
                    None
                };
                flushed.push(FlushedFlow {
                    ifindex: key.ifindex,
                    key: decoded,
                    window_bucket: key.window_id,
                    agg,
                    plane,
                    initiator,
                });
            }
            batch.flows.extend(flushed);
            batch.deferred |= plan.deferred;
            batch.deferred_by_plane[plane.index() as usize] |= plan.deferred;
            // 水位只推进到**本面真正取走的那一窗**（推迟的桶不能被判成迟到）。
            let slot = &mut self.flushed_through[plane.index() as usize];
            *slot = (*slot).max(plan.advance_to);
        }
        batch
    }
    /// drops 的**累计**值（只给真机测试用；`take_drops` 会推进增量基线，这里不动）。
    /// 两个面的计数相加。
    #[cfg(test)]
    pub(crate) fn drops_total(&mut self) -> u64 {
        let Some(map) = self.bpf.map_mut(MAP_DROPS) else {
            return 0;
        };
        let Ok(counter) = PerCpuArray::<_, u64>::try_from(map) else {
            return 0;
        };
        let mut total = 0u64;
        for plane in FlowPlane::ALL {
            if let Ok(values) = counter.get(&plane.index(), 0) {
                total = total.saturating_add(values.iter().copied().sum::<u64>());
            }
        }
        total
    }

    /// 不按窗口过滤地把**在采的每个面**的表里条目全取出来（只给真机冒烟测试用）。
    #[cfg(test)]
    pub(crate) fn snapshot_all(&mut self) -> Vec<FlushedFlow> {
        let mut out = Vec::new();
        for plane in FlowPlane::ALL {
            if self.planes & plane.bit() == 0 {
                continue;
            }
            let map_name = match plane {
                FlowPlane::Internet => MAP_NAME,
                FlowPlane::Full => MAP_NAME_FULL,
            };
            let Some(map) = self.bpf.map_mut(map_name) else {
                continue;
            };
            let Ok(hash) = HashMap::<&mut MapData, RawFlowKey, RawFlowVal>::try_from(map) else {
                continue;
            };
            for entry in hash.iter() {
                let Ok((key, value)) = entry else { continue };
                let Some(decoded) = decode_key(&key) else {
                    continue;
                };
                out.push(FlushedFlow {
                    ifindex: key.ifindex,
                    key: decoded,
                    window_bucket: key.window_id,
                    plane,
                    initiator: None,
                    agg: WindowAgg {
                        packets: value.packets,
                        bytes: value.bytes,
                        wire_bytes: (value.flags & FLAG_WIRE_BYTES_MISSING == 0)
                            .then_some(value.wire_bytes),
                        skb_count: value.skb_count,
                        gso_skb_count: value.gso_skb_count,
                        dropped: value.dropped,
                        truncated: false,
                    },
                });
            }
        }
        out
    }
}

fn raw_addr16(addr: IpAddr) -> ([u8; 16], u8) {
    match addr {
        IpAddr::V4(v4) => {
            let mut bytes = [0u8; 16];
            bytes[..4].copy_from_slice(&v4.octets());
            (bytes, 4)
        }
        IpAddr::V6(v6) => (v6.octets(), 6),
    }
}

fn raw_conn_key(key: &CanonicalConnectionKey) -> Option<RawConnStateKey> {
    let (low, low_family) = raw_addr16(key.low.addr);
    let (high, high_family) = raw_addr16(key.high.addr);
    if low_family != high_family {
        return None;
    }
    Some(RawConnStateKey {
        family: low_family,
        protocol: key.protocol,
        pad: [0; 2],
        low,
        high,
        low_port: key.low.port.to_be(),
        high_port: key.high.port.to_be(),
    })
}

fn decode_conn_state_key(raw: &RawConnStateKey) -> Option<CanonicalConnectionKey> {
    let low = crate::telemetry::flows::internal::ip_from_raw(raw.family, &raw.low)?;
    let high = crate::telemetry::flows::internal::ip_from_raw(raw.family, &raw.high)?;
    Some(canonical_connection_key(
        raw.protocol,
        low,
        u16::from_be(raw.low_port),
        high,
        u16::from_be(raw.high_port),
    ))
}

fn decode_internal_session(
    key: &RawInternalSessionKey,
    value: &RawInternalSessionVal,
    offset_ns: u64,
) -> Option<InternalSession> {
    let low = crate::telemetry::flows::internal::ip_from_raw(key.family, &key.low)?;
    let high = crate::telemetry::flows::internal::ip_from_raw(key.family, &key.high)?;
    let to_secs = |ns: u64| {
        if ns == 0 {
            0
        } else {
            ns.wrapping_add(offset_ns) / 1_000_000_000
        }
    };
    let evidence = HandshakeEvidence::decode(key.protocol, value.evidence_kind, value.evidence_dir);
    Some(InternalSession {
        ifindex: key.ifindex,
        family: key.family,
        protocol: key.protocol,
        low_addr: low,
        low_port: u16::from_be(key.low_port),
        high_addr: high,
        high_port: u16::from_be(key.high_port),
        icmp_type: key.icmp_type,
        icmp_code: key.icmp_code,
        out_src_is_low: value.out_src_is_low != 0,
        rule_idx: value.rule_idx,
        out: DirectionAgg {
            first_seen: to_secs(value.out_first),
            last_seen: to_secs(value.out_last),
            packets: value.out_packets,
            bytes: value.out_bytes,
            skb_count: value.out_skb,
            gso_skb_count: value.out_gso,
        },
        in_: DirectionAgg {
            first_seen: to_secs(value.in_first),
            last_seen: to_secs(value.in_last),
            packets: value.in_packets,
            bytes: value.in_bytes,
            skb_count: value.in_skb,
            gso_skb_count: value.in_gso,
        },
        evidence,
        created_mid_connection: value.created_mid != 0,
        dropped: value.dropped,
        closed: value.flags & INTERNAL_FLAG_CLOSED != 0,
        port_unavailable: value.flags & INTERNAL_FLAG_PORT_UNAVAILABLE != 0,
    })
}

fn decode_traffic(key: &RawTrafficKey, bytes: u64) -> Option<FlushedTraffic> {
    if bytes == 0 {
        return None;
    }
    let direction = decode_direction(key.direction)?;
    let plane = decode_plane(key.plane)?;
    Some(FlushedTraffic {
        window_bucket: key.window_id,
        ifindex: key.ifindex,
        direction,
        plane,
        bytes,
    })
}

fn decode_direction(raw: u8) -> Option<Direction> {
    match raw {
        0 => Some(Direction::In),
        1 => Some(Direction::Out),
        _ => None,
    }
}

fn decode_plane(raw: u8) -> Option<FlowPlane> {
    match raw {
        0 => Some(FlowPlane::Internet),
        1 => Some(FlowPlane::Full),
        _ => None,
    }
}

fn decode_key(raw: &RawFlowKey) -> Option<FlowKey> {
    // BPF 侧已经把不在采集集里的协议丢了；这里再守一道：契约只认 TCP/UDP/ICMP/ICMPv6，
    // 其余协议号落到记录里下游无法解释（宁可少一条，也不要一条看不懂的）。
    if !proto_is_collected(raw.protocol) {
        return None;
    }
    let family = raw.family;
    let src = match family {
        4 => IpAddr::V4(Ipv4Addr::new(
            raw.src[0], raw.src[1], raw.src[2], raw.src[3],
        )),
        6 => IpAddr::V6(Ipv6Addr::from(raw.src)),
        _ => return None,
    };
    let dst = match family {
        4 => IpAddr::V4(Ipv4Addr::new(
            raw.dst[0], raw.dst[1], raw.dst[2], raw.dst[3],
        )),
        6 => IpAddr::V6(Ipv6Addr::from(raw.dst)),
        _ => return None,
    };
    let direction = decode_direction(raw.direction)?;
    let icmp =
        matches!(raw.protocol, PROTO_ICMP | PROTO_ICMPV6).then_some((raw.icmp_type, raw.icmp_code));
    Some(FlowKey {
        direction,
        protocol: raw.protocol,
        src,
        dst,
        src_port: u16::from_be(raw.src_port),
        dst_port: u16::from_be(raw.dst_port),
        icmp_type: icmp.map(|(kind, _)| kind),
        icmp_code: icmp.map(|(_, code)| code),
        port_unavailable: raw.flags & FLAG_PORT_UNAVAILABLE != 0,
    })
}

// ── 网卡发现（Linux 事实，平台不指定）────────────────────────────────────────

/// 当前接口快照：名字/ifindex/MAC/地址 + 是不是默认路由出口。
///
/// 只读 `/sys`、`/proc/net/route` 与 libc 的 `getifaddrs`：不依赖 `ip` 命令，
/// 也不打开 netlink 长连接（这里只需要"现在是什么样"）。
pub(crate) fn interfaces() -> Vec<IfaceSnapshot> {
    use std::collections::HashMap;

    let mut addrs: HashMap<String, Vec<IpAddr>> = HashMap::new();
    let mut raw: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut raw) } == 0 {
        let mut cursor = raw;
        while !cursor.is_null() {
            let entry = unsafe { &*cursor };
            if !entry.ifa_addr.is_null() {
                let family = unsafe { (*entry.ifa_addr).sa_family as i32 };
                if family == libc::AF_INET || family == libc::AF_INET6 {
                    let name = unsafe { std::ffi::CStr::from_ptr(entry.ifa_name) }
                        .to_string_lossy()
                        .into_owned();
                    if let Some(ip) = sockaddr_to_ip(entry.ifa_addr) {
                        addrs.entry(name).or_default().push(ip);
                    }
                }
            }
            cursor = entry.ifa_next;
        }
        unsafe { libc::freeifaddrs(raw) };
    }

    let default_egress = default_egress_ifaces();

    let mut snapshot: Vec<IfaceSnapshot> = Vec::new();
    let raw_names = unsafe { libc::if_nameindex() };
    if raw_names.is_null() {
        return snapshot;
    }
    let mut index = 0usize;
    loop {
        let entry = unsafe { *raw_names.add(index) };
        if entry.if_index == 0 {
            break;
        }
        // SAFETY: `if_nameindex()` 返回的 name 以 NUL 结尾，且在本循环内有效。
        let name = unsafe { std::ffi::CStr::from_ptr(entry.if_name) }
            .to_string_lossy()
            .into_owned();
        let mut iface_addrs = addrs.remove(&name).unwrap_or_default();
        iface_addrs.sort();
        iface_addrs.dedup();
        snapshot.push(IfaceSnapshot {
            mac: read_mac(&name),
            name: name.clone(),
            ifindex: entry.if_index,
            addrs: iface_addrs,
            is_default_egress: default_egress.contains(&name),
        });
        index += 1;
    }
    unsafe { libc::if_freenameindex(raw_names) };
    snapshot
}

fn sockaddr_to_ip(addr: *const libc::sockaddr) -> Option<IpAddr> {
    let family = unsafe { (*addr).sa_family as i32 };
    match family {
        libc::AF_INET => {
            let sin = unsafe { &*(addr as *const libc::sockaddr_in) };
            Some(IpAddr::V4(std::net::Ipv4Addr::from(u32::from_be(
                sin.sin_addr.s_addr,
            ))))
        }
        libc::AF_INET6 => {
            let sin6 = unsafe { &*(addr as *const libc::sockaddr_in6) };
            Some(IpAddr::V6(std::net::Ipv6Addr::from(sin6.sin6_addr.s6_addr)))
        }
        _ => None,
    }
}

fn read_mac(ifname: &str) -> Option<String> {
    let text = std::fs::read_to_string(format!("/sys/class/net/{ifname}/address")).ok()?;
    let mac = text.trim();
    (!mac.is_empty()).then(|| mac.to_string())
}

/// 默认路由的出口网卡（**可能多张**：多默认路由 / ECMP / v4 与 v6 各有默认）。
///
/// v4 读 `/proc/net/route`，v6 读 `/proc/net/ipv6_route` —— 纯 v6 主机的 v4 表是空的，
/// 只读 v4 会把那类机器永远卡在 `source_not_ready`。
///
/// 只取第一条会丢掉多上行里的其余网卡（设计 §7.2 要求全观测；每条记录带 `ifname`，
/// 不需要跨接口合并）。
fn default_egress_ifaces() -> std::collections::BTreeSet<String> {
    let mut ifaces = std::fs::read_to_string("/proc/net/route")
        .map(|text| parse_default_routes_v4(&text))
        .unwrap_or_default();
    if let Ok(text) = std::fs::read_to_string("/proc/net/ipv6_route") {
        ifaces.extend(parse_default_routes_v6(&text));
    }
    ifaces
}

/// 默认路由的网关（v4），给真机冒烟测试选一个本机确实会经 eth0 走的目的地址。
#[cfg(test)]
fn default_gateway_v4() -> Option<std::net::Ipv4Addr> {
    let text = std::fs::read_to_string("/proc/net/route").ok()?;
    for line in text.lines().skip(1) {
        let mut fields = line.split_whitespace();
        let _iface = fields.next()?;
        let dest = fields.next()?;
        let gateway = fields.next()?;
        if dest == "00000000" {
            // /proc/net/route 里的地址是「按小端打印的 32 位值」。
            let raw = u32::from_str_radix(gateway, 16).ok()?;
            return Some(std::net::Ipv4Addr::from(raw.to_be()));
        }
    }
    None
}

/// 发一个原始以太帧。
///
/// 用 AF_PACKET 直接发：不需要建 VLAN 设备/网桥，也不依赖交换机 —— 这样 VLAN / QinQ /
/// IPv6 这些「现场不一定造得出来」的形态都能在任意一台 Linux 上被验证。
#[cfg(test)]
fn send_raw(ifindex: u32, frame: &[u8]) -> std::io::Result<()> {
    // SAFETY: 只把已构造的字节缓冲交给内核；fd 立即关闭，地址结构指向栈上值。
    unsafe {
        let fd = libc::socket(
            libc::AF_PACKET,
            libc::SOCK_RAW,
            i32::from(0x0003u16.to_be()), // ETH_P_ALL
        );
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut addr: libc::sockaddr_ll = std::mem::zeroed();
        addr.sll_family = libc::AF_PACKET as u16;
        addr.sll_protocol = 0x0003u16.to_be();
        addr.sll_ifindex = ifindex as i32;
        addr.sll_halen = 6;
        addr.sll_addr[..6].copy_from_slice(&[0xff; 6]);
        let sent = libc::sendto(
            fd,
            frame.as_ptr() as *const libc::c_void,
            frame.len(),
            0,
            &addr as *const libc::sockaddr_ll as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        );
        let err = std::io::Error::last_os_error();
        libc::close(fd);
        if sent < 0 {
            return Err(err);
        }
    }
    Ok(())
}

/// 以太 + 若干层 VLAN/TPID（每层 4 字节：TPID + TCI）+ 内层 ethertype。
#[cfg(test)]
fn tagged_head(src_mac: [u8; 6], tags: &[(u16, u16)], inner: u16) -> Vec<u8> {
    let mut frame = Vec::with_capacity(32);
    frame.extend_from_slice(&[0xff; 6]); // 目的 MAC：广播（L2 谁收不影响观测）
    frame.extend_from_slice(&src_mac);
    for (tpid, vid) in tags {
        frame.extend_from_slice(&tpid.to_be_bytes());
        frame.extend_from_slice(&vid.to_be_bytes());
    }
    frame.extend_from_slice(&inner.to_be_bytes());
    frame
}

#[cfg(test)]
fn build_tagged_udp4(
    src_mac: [u8; 6],
    tags: &[(u16, u16)],
    src: std::net::Ipv4Addr,
    dst: std::net::Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    payload_len: usize,
) -> Vec<u8> {
    let mut frame = tagged_head(src_mac, tags, 0x0800);
    let total_len = (20 + 8 + payload_len) as u16;
    frame.push(0x45);
    frame.push(0);
    frame.extend_from_slice(&total_len.to_be_bytes());
    frame.extend_from_slice(&0u16.to_be_bytes()); // id
    frame.extend_from_slice(&0x4000u16.to_be_bytes()); // DF
    frame.push(64); // ttl
    frame.push(17); // udp
    frame.extend_from_slice(&0u16.to_be_bytes()); // checksum（采集器不校验）
    frame.extend_from_slice(&src.octets());
    frame.extend_from_slice(&dst.octets());
    frame.extend_from_slice(&src_port.to_be_bytes());
    frame.extend_from_slice(&dst_port.to_be_bytes());
    frame.extend_from_slice(&((8 + payload_len) as u16).to_be_bytes());
    frame.extend_from_slice(&0u16.to_be_bytes());
    frame.extend(std::iter::repeat_n(b'q', payload_len));
    frame
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn build_tcp4(
    src_mac: [u8; 6],
    src: std::net::Ipv4Addr,
    dst: std::net::Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    tcp_flags: u8,
) -> Vec<u8> {
    let mut frame = tagged_head(src_mac, &[], 0x0800);
    let total_len = 20u16 + 20;
    frame.push(0x45);
    frame.push(0);
    frame.extend_from_slice(&total_len.to_be_bytes());
    frame.extend_from_slice(&0u16.to_be_bytes());
    frame.extend_from_slice(&0x4000u16.to_be_bytes());
    frame.push(64);
    frame.push(6); // TCP
    frame.extend_from_slice(&0u16.to_be_bytes());
    frame.extend_from_slice(&src.octets());
    frame.extend_from_slice(&dst.octets());
    // TCP header: ports, seq, ack, data-offset(5)*4, flags, window, checksum, urgent
    frame.extend_from_slice(&src_port.to_be_bytes());
    frame.extend_from_slice(&dst_port.to_be_bytes());
    frame.extend_from_slice(&1u32.to_be_bytes());
    frame.extend_from_slice(&0u32.to_be_bytes());
    frame.push(0x50);
    frame.push(tcp_flags);
    frame.extend_from_slice(&65535u16.to_be_bytes());
    frame.extend_from_slice(&0u16.to_be_bytes());
    frame.extend_from_slice(&0u16.to_be_bytes());
    frame
}

/// 非 TCP/UDP/ICMP 协议的 IPv4 帧（例：ESP=50）：流记录不解析该协议，
/// 但带宽字节计数应当计入。
#[cfg(test)]
fn build_raw_ipv4_proto(
    src_mac: [u8; 6],
    src: std::net::Ipv4Addr,
    dst: std::net::Ipv4Addr,
    protocol: u8,
    payload_len: usize,
) -> Vec<u8> {
    let mut frame = tagged_head(src_mac, &[], 0x0800);
    let total_len = (20 + payload_len) as u16;
    frame.push(0x45);
    frame.push(0);
    frame.extend_from_slice(&total_len.to_be_bytes());
    frame.extend_from_slice(&0u16.to_be_bytes());
    frame.extend_from_slice(&0x4000u16.to_be_bytes());
    frame.push(64);
    frame.push(protocol);
    frame.extend_from_slice(&0u16.to_be_bytes());
    frame.extend_from_slice(&src.octets());
    frame.extend_from_slice(&dst.octets());
    frame.extend(std::iter::repeat_n(b'e', payload_len));
    frame
}

/// 非 L4 识别协议的 IPv6 帧（例：ESP=50）：只进带宽字节，不进流记录。
#[cfg(test)]
fn build_raw_ipv6_proto(
    src_mac: [u8; 6],
    src: std::net::Ipv6Addr,
    dst: std::net::Ipv6Addr,
    next_header: u8,
    payload_len: usize,
) -> Vec<u8> {
    let mut frame = tagged_head(src_mac, &[], 0x86dd);
    frame.push(0x60);
    frame.extend_from_slice(&[0, 0, 0]);
    frame.extend_from_slice(&(payload_len as u16).to_be_bytes());
    frame.push(next_header);
    frame.push(64);
    frame.extend_from_slice(&src.octets());
    frame.extend_from_slice(&dst.octets());
    frame.extend(std::iter::repeat_n(b'e', payload_len));
    frame
}

#[cfg(test)]
fn build_tagged_udp6(
    src_mac: [u8; 6],
    tags: &[(u16, u16)],
    src: std::net::Ipv6Addr,
    dst: std::net::Ipv6Addr,
    src_port: u16,
    dst_port: u16,
    payload_len: usize,
) -> Vec<u8> {
    let mut frame = tagged_head(src_mac, tags, 0x86dd);
    frame.push(0x60);
    frame.extend_from_slice(&[0, 0, 0]);
    frame.extend_from_slice(&((8 + payload_len) as u16).to_be_bytes());
    frame.push(17); // next header: udp
    frame.push(64); // hop limit
    frame.extend_from_slice(&src.octets());
    frame.extend_from_slice(&dst.octets());
    frame.extend_from_slice(&src_port.to_be_bytes());
    frame.extend_from_slice(&dst_port.to_be_bytes());
    frame.extend_from_slice(&((8 + payload_len) as u16).to_be_bytes());
    frame.extend_from_slice(&0u16.to_be_bytes());
    frame.extend(std::iter::repeat_n(b'q', payload_len));
    frame
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::telemetry::flows::iface::{self, select_observed};
    use crate::telemetry::flows::record::{WINDOW_SECONDS, window_of_bucket};
    use std::mem::{offset_of, size_of};

    /// 真机用例的便捷入口：一组网卡 + 一个面 → 采集单元。
    fn start_for_test(refs: &[&IfaceSnapshot], plane: FlowPlane) -> Result<Collector, Unavailable> {
        let captures: Vec<CaptureIface> = refs
            .iter()
            .map(|iface| CaptureIface {
                iface: (*iface).clone(),
                planes: plane.bit(),
            })
            .collect();
        Collector::start(&captures, &[], false)
    }

    /// C 与 Rust 两边的结构必须逐字节一致：改了任一边而没改另一边，map 会解析出垃圾。
    #[test]
    fn raw_struct_layout_matches_the_bpf_object() {
        assert_eq!(size_of::<RawFlowKey>(), 60, "flow_key 大小");
        assert_eq!(size_of::<RawFlowVal>(), 48, "flow_val 大小");
        assert_eq!(
            size_of::<RawInternalSessionKey>(),
            44,
            "internal_session_key 大小"
        );
        assert_eq!(
            size_of::<RawInternalSessionVal>(),
            120,
            "internal_session_val 大小"
        );
        assert_eq!(size_of::<RawInternalPortKey>(), 8, "internal_port_key 大小");
        assert_eq!(
            size_of::<RawInternalRuleMeta>(),
            8,
            "internal_rule_meta 大小"
        );
        assert_eq!(size_of::<RawInternalLpmVal>(), 8, "internal_lpm_val 大小");
        assert_eq!(size_of::<RawTrafficKey>(), 16, "traffic_key 大小");
        assert_eq!(offset_of!(RawTrafficKey, window_id), 0);
        assert_eq!(offset_of!(RawTrafficKey, ifindex), 8);
        assert_eq!(offset_of!(RawTrafficKey, direction), 12);
        assert_eq!(offset_of!(RawTrafficKey, plane), 13);
        assert_eq!(offset_of!(RawTrafficKey, pad), 14);
        assert_eq!(offset_of!(RawFlowKey, window_id), 0);
        assert_eq!(offset_of!(RawFlowKey, ifindex), 8);
        assert_eq!(offset_of!(RawFlowKey, direction), 12);
        assert_eq!(offset_of!(RawFlowKey, protocol), 13);
        assert_eq!(offset_of!(RawFlowKey, family), 14);
        assert_eq!(offset_of!(RawFlowKey, flags), 15);
        assert_eq!(offset_of!(RawFlowKey, src), 16);
        assert_eq!(offset_of!(RawFlowKey, dst), 32);
        assert_eq!(offset_of!(RawFlowKey, src_port), 48);
        assert_eq!(offset_of!(RawFlowKey, dst_port), 50);
        assert_eq!(offset_of!(RawFlowKey, icmp_type), 52);
        assert_eq!(offset_of!(RawFlowKey, pad), 54);
        assert_eq!(offset_of!(RawFlowVal, packets), 0);
        assert_eq!(offset_of!(RawFlowVal, wire_bytes), 16);
        assert_eq!(offset_of!(RawFlowVal, dropped), 40);
        assert_eq!(offset_of!(RawFlowVal, flags), 44);
        // 内网关注结构（与 flow.bpf.c 的 `_Static_assert` / 字段顺序一一对应）。
        assert_eq!(offset_of!(RawInternalSessionKey, ifindex), 0);
        assert_eq!(offset_of!(RawInternalSessionKey, family), 4);
        assert_eq!(offset_of!(RawInternalSessionKey, protocol), 5);
        assert_eq!(offset_of!(RawInternalSessionKey, icmp_type), 6);
        assert_eq!(offset_of!(RawInternalSessionKey, icmp_code), 7);
        assert_eq!(offset_of!(RawInternalSessionKey, low), 8);
        assert_eq!(offset_of!(RawInternalSessionKey, high), 24);
        assert_eq!(offset_of!(RawInternalSessionKey, low_port), 40);
        assert_eq!(offset_of!(RawInternalSessionKey, high_port), 42);
        assert_eq!(offset_of!(RawInternalSessionVal, rule_idx), 96);
        assert_eq!(offset_of!(RawInternalSessionVal, dropped), 100);
        assert_eq!(offset_of!(RawInternalSessionVal, flags), 104);
        assert_eq!(offset_of!(RawInternalSessionVal, evidence_kind), 108);
        assert_eq!(offset_of!(RawInternalSessionVal, evidence_dir), 109);
        assert_eq!(offset_of!(RawInternalSessionVal, initiated_dir), 110);
        assert_eq!(offset_of!(RawInternalSessionVal, out_src_is_low), 111);
        assert_eq!(offset_of!(RawInternalSessionVal, created_mid), 112);
        // conn_state 结构
        assert_eq!(size_of::<RawConnStateKey>(), 40, "conn_state_key 大小");
        assert_eq!(size_of::<RawConnStateVal>(), 16, "conn_state_val 大小");
        assert_eq!(offset_of!(RawConnStateKey, family), 0);
        assert_eq!(offset_of!(RawConnStateKey, protocol), 1);
        assert_eq!(offset_of!(RawConnStateKey, low), 4);
        assert_eq!(offset_of!(RawConnStateKey, high), 20);
        assert_eq!(offset_of!(RawConnStateKey, low_port), 36);
        assert_eq!(offset_of!(RawConnStateKey, high_port), 38);
        assert_eq!(offset_of!(RawConnStateVal, handshake_ns), 0);
        assert_eq!(offset_of!(RawConnStateVal, evidence_kind), 8);
        assert_eq!(offset_of!(RawConnStateVal, initiator_is_low), 9);
    }

    #[test]
    fn conn_state_keys_roundtrip_ipv4_and_ipv6_with_network_byte_order() {
        use crate::telemetry::flows::origin::CanonicalEndpoint;
        for (low, low_port, high, high_port) in [
            (
                "10.0.0.1".parse::<IpAddr>().expect("v4"),
                50123u16,
                "10.0.0.2".parse::<IpAddr>().expect("v4"),
                443u16,
            ),
            (
                "fd00::1".parse::<IpAddr>().expect("v6"),
                22,
                "fd00::2".parse::<IpAddr>().expect("v6"),
                50000,
            ),
        ] {
            let canonical = CanonicalConnectionKey {
                protocol: PROTO_TCP,
                low: CanonicalEndpoint {
                    addr: low,
                    port: low_port,
                },
                high: CanonicalEndpoint {
                    addr: high,
                    port: high_port,
                },
            };
            let raw = raw_conn_key(&canonical).expect("raw key");
            // 端口在 map 键里是网络序（与 BPF 从包体拷出的字节序一致）。
            assert_eq!(raw.low_port, low_port.to_be());
            assert_eq!(raw.high_port, high_port.to_be());
            assert_eq!(decode_conn_state_key(&raw), Some(canonical));
        }
        // 混合地址族不能组成的连接：返回 None 而不是拼一个错键。
        let mixed = CanonicalConnectionKey {
            protocol: PROTO_TCP,
            low: CanonicalEndpoint {
                addr: "10.0.0.1".parse().expect("v4"),
                port: 1,
            },
            high: CanonicalEndpoint {
                addr: "fd00::1".parse().expect("v6"),
                port: 2,
            },
        };
        assert!(raw_conn_key(&mixed).is_none());
    }

    #[test]
    fn decodes_an_internal_session_with_handshake_evidence() {
        use crate::telemetry::flows::origin::HandshakePacket;

        let mut key = RawInternalSessionKey::default();
        key.ifindex = 2;
        key.family = 4;
        key.protocol = PROTO_TCP;
        key.low[..4].copy_from_slice(&[10, 0, 0, 20]);
        key.high[..4].copy_from_slice(&[10, 118, 0, 14]);
        key.low_port = 22u16.to_be();
        key.high_port = 50123u16.to_be();

        let first = 1_700_000_000u64 * 1_000_000_000;
        let last = 1_700_000_020u64 * 1_000_000_000;
        let mut value = RawInternalSessionVal::default();
        value.rule_idx = 3;
        value.out_src_is_low = 0;
        value.out_first = first;
        value.out_last = last;
        value.out_packets = 5;
        value.out_bytes = 500;
        value.out_skb = 3;
        value.out_gso = 1;
        value.evidence_kind = 1; // SYN
        value.evidence_dir = 1; // out
        value.initiated_dir = 2; // out

        let session = decode_internal_session(&key, &value, 0).expect("decode");
        assert_eq!(session.ifindex, 2);
        assert_eq!(session.protocol, PROTO_TCP);
        assert_eq!(session.low_addr.to_string(), "10.0.0.20");
        assert_eq!(session.low_port, 22);
        assert_eq!(session.high_addr.to_string(), "10.118.0.14");
        assert_eq!(session.high_port, 50123);
        assert!(!session.out_src_is_low);
        assert_eq!(session.rule_idx, 3);
        assert_eq!(session.out.packets, 5);
        assert_eq!(session.out.bytes, 500);
        assert_eq!(session.out.first_seen, 1_700_000_000);
        assert_eq!(session.out.last_seen, 1_700_000_020);
        assert_eq!(
            session.evidence,
            Some(HandshakeEvidence {
                packet: HandshakePacket::Syn,
                direction: Direction::Out,
            })
        );
        assert!(!session.created_mid_connection);
        assert!(!session.closed);
        assert!(!session.port_unavailable);
        assert_eq!(session.last_seen(), 1_700_000_020);

        // 中途中止的会话：无握手证据、created_mid 置位、带缺失端口标记。
        let mut mid = RawInternalSessionVal::default();
        mid.created_mid = 1;
        mid.flags = INTERNAL_FLAG_PORT_UNAVAILABLE | INTERNAL_FLAG_CLOSED;
        let session = decode_internal_session(&key, &mid, 0).expect("decode");
        assert!(session.evidence.is_none());
        assert!(session.created_mid_connection);
        assert!(session.closed);
        assert!(session.port_unavailable);
    }

    fn raw_key(family: u8, direction: u8, protocol: u8, flags: u8) -> RawFlowKey {
        RawFlowKey {
            window_id: 7,
            ifindex: 2,
            direction,
            protocol,
            family,
            flags,
            src: [0; 16],
            dst: [0; 16],
            // 端口在 map 里是网络序：0x1f90 = 8080。
            src_port: 0x1f90u16.to_be(),
            dst_port: 0x01bbu16.to_be(),
            icmp_type: 0,
            icmp_code: 0,
            pad: [0; 6],
        }
    }

    #[test]
    fn decodes_a_v4_tcp_key() {
        let mut raw = raw_key(4, 1, 6, 0);
        raw.src[..4].copy_from_slice(&[10, 118, 0, 14]);
        raw.dst[..4].copy_from_slice(&[88, 214, 25, 121]);
        let key = decode_key(&raw).expect("decode");
        assert_eq!(key.direction, Direction::Out);
        assert_eq!(key.protocol, 6);
        assert_eq!(key.src.to_string(), "10.118.0.14");
        assert_eq!(key.dst.to_string(), "88.214.25.121");
        assert_eq!(key.src_port, 8080, "网络序要转回来");
        assert_eq!(key.dst_port, 443);
        assert!(key.icmp_type.is_none(), "TCP 不该带 icmp 字段");
        assert!(!key.port_unavailable);
    }

    #[test]
    fn decodes_a_v6_icmp_key_and_the_unavailable_flag() {
        let mut raw = raw_key(6, 0, 58, FLAG_PORT_UNAVAILABLE);
        raw.src = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        raw.dst = [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        raw.icmp_type = 128;
        raw.icmp_code = 1;
        let key = decode_key(&raw).expect("decode");
        assert_eq!(key.direction, Direction::In);
        assert_eq!(key.src.to_string(), "2001:db8::1");
        assert_eq!(key.dst.to_string(), "fd00::2");
        assert_eq!(key.icmp_type, Some(128));
        assert_eq!(key.icmp_code, Some(1));
        assert!(key.port_unavailable);
    }

    #[test]
    fn decodes_traffic_entries_and_rejects_bad_fields() {
        let key = RawTrafficKey {
            window_id: 123,
            ifindex: 7,
            direction: 1,
            plane: 0,
            pad: 0,
        };
        let entry = decode_traffic(&key, 512).expect("valid traffic entry");
        assert_eq!(entry.window_bucket, 123);
        assert_eq!(entry.ifindex, 7);
        assert_eq!(entry.direction, Direction::Out);
        assert_eq!(entry.plane, FlowPlane::Internet);
        assert_eq!(entry.bytes, 512);
        assert!(decode_traffic(&key, 0).is_none(), "零字节不出条目");
        assert!(
            decode_traffic(
                &RawTrafficKey {
                    direction: 2,
                    ..key
                },
                1
            )
            .is_none(),
            "方向非法要丢"
        );
        assert!(
            decode_traffic(&RawTrafficKey { plane: 9, ..key }, 1).is_none(),
            "面非法要丢"
        );
    }

    #[test]
    fn rejects_unknown_family_and_direction() {
        assert!(decode_key(&raw_key(0, 1, 6, 0)).is_none(), "family 0");
        assert!(decode_key(&raw_key(5, 1, 6, 0)).is_none(), "family 5");
        assert!(decode_key(&raw_key(4, 2, 6, 0)).is_none(), "direction 2");
        assert!(decode_key(&raw_key(4, 9, 6, 0)).is_none(), "direction 9");
    }

    #[test]
    fn interface_snapshot_finds_the_default_egress_with_a_routable_addr() {
        // 纯读：任何 Linux 主机都该有默认出口；没有就说明这台机不适合做流采集。
        let snapshot = interfaces();
        let chosen = select_observed(&snapshot);
        assert!(
            !chosen.is_empty(),
            "没有可观测网卡：{:?}",
            snapshot
                .iter()
                .map(|iface| (&iface.name, iface.is_default_egress))
                .collect::<Vec<_>>()
        );
        let iface = chosen[0];
        assert!(iface.addrs.iter().any(|addr| iface::is_flow_addr(*addr)));
        assert!(!iface.name.is_empty() && iface.ifindex > 0);
    }

    /// 真机冒烟（root + tc）：一次挂载里验四件事 ——
    /// 1) UDP 出向的**精确 L3 字节**；2) 不同目的端口不合并；3) 大报文仍按 L3 计；
    /// 4) ICMP echo 进得到 `protocol=1` + `icmp_type=8`。
    #[test]
    #[ignore = "需要 root + tc + 真实流量（在 Linux 真机上跑）"]
    fn counts_real_flows_on_a_live_interface() {
        // 与其他真机测试串行：并行 attach 同一张网卡会互相干扰（见 `REAL_NIC_TEST_LOCK`）。
        let _exclusive = crate::telemetry::flows::REAL_NIC_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let snapshot = interfaces();
        let chosen = select_observed(&snapshot);
        let iface = (*chosen.first().expect("默认出口网卡")).clone();
        let ifaces = [iface.clone()];
        let refs: Vec<&IfaceSnapshot> = ifaces.iter().collect();
        // 这个用例验的是「聚合口径」，用的是发往默认网关（私网）的流量 —— 必须显式
        // `All`，否则默认的 `internet` 范围会把它的包全过滤掉（那才是正确行为）。
        let mut collector = start_for_test(&refs, FlowPlane::Full).expect("attach tc");

        // 诊断：attach **成功但看不到包**时，光靠断言分不清是「没挂上」还是「挂错位置」。
        // 把选了哪张网卡、attach 后这张网卡上的 tc 实际状态打进 stderr ——
        // stderr 不缓冲，CI 日志与真机终端里都立即可见。
        eprintln!(
            "观察网卡 {} ifindex={} attach_path={}",
            iface.name,
            iface.ifindex,
            crate::telemetry::flows::attach_path()
        );
        for (label, args) in [
            ("qdisc", vec!["qdisc", "show", "dev", iface.name.as_str()]),
            (
                "filter egress",
                vec!["filter", "show", "dev", iface.name.as_str(), "egress"],
            ),
            (
                "filter ingress",
                vec!["filter", "show", "dev", iface.name.as_str(), "ingress"],
            ),
        ] {
            match std::process::Command::new("tc").args(&args).output() {
                Ok(out) => eprintln!(
                    "tc {label}:\n{}{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                ),
                Err(err) => eprintln!("tc {label}: 跑不起来：{err}"),
            }
        }

        let gateway = default_gateway_v4().expect("默认网关");
        let local_v4 = iface
            .addrs
            .iter()
            .find_map(|addr| match addr {
                IpAddr::V4(v4) => Some(*v4),
                IpAddr::V6(_) => None,
            })
            .expect("网卡应有一个 v4 地址");

        let socket = std::net::UdpSocket::bind("0.0.0.0:0").expect("bind");
        let send = |payload: usize, port: u16, count: u64| {
            let body = vec![b'x'; payload];
            for _ in 0..count {
                socket.send_to(&body, (gateway, port)).expect("send");
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
        };
        // 同一个目的地址、三个不同端口；第三个是大报文（1400B payload）。
        send(15, 9, 5);
        send(15, 10, 3);
        send(1400, 11, 2);
        std::thread::sleep(std::time::Duration::from_millis(300));

        let flows = collector.snapshot_all();
        for (port, count, per_packet_l3) in [
            (9u16, 5u64, 20u64 + 8 + 15),
            (10, 3, 20u64 + 8 + 15),
            (11, 2, 20u64 + 8 + 1400),
        ] {
            let flow = flows
                .iter()
                .find(|flow| {
                    flow.ifindex == iface.ifindex
                        && flow.key.direction == Direction::Out
                        && flow.key.protocol == 17
                        && flow.key.dst_port == port
                })
                .unwrap_or_else(|| {
                    panic!(
                        "没数到出向 UDP 到 {}:{port}；已看到 {:?}",
                        gateway,
                        flows
                            .iter()
                            .map(|flow| (
                                flow.key.protocol,
                                flow.key.direction,
                                flow.key.dst_port,
                                flow.agg.packets,
                                flow.agg.bytes
                            ))
                            .collect::<Vec<_>>()
                    )
                });
            assert_eq!(flow.agg.packets, count, "端口 {port} 的报文数");
            assert_eq!(
                flow.agg.bytes,
                per_packet_l3 * count,
                "端口 {port} 的 L3 字节（不含以太头）"
            );
            assert_eq!(flow.key.src, IpAddr::V4(local_v4), "源地址");
            assert_eq!(flow.key.dst, IpAddr::V4(gateway), "目的地址");
            // 本版不读 5.14+ 的 wire_len：口径必须如实说 unavailable。
            assert!(flow.agg.wire_bytes.is_none(), "wire_bytes 应报 unavailable");
        }

        // ICMP echo：走 ping（root 下是 raw socket）。
        // **不要求 ping 成功**：很多 VPC 网关不回 ICMP，但出向 echo request 一定会经过
        // 我们的 hook —— 这正是要验的东西（回包有没有是网络策略的事，不是采集器的事）。
        let status = std::process::Command::new("ping")
            .args(["-c", "3", "-W", "1", "-q", &gateway.to_string()])
            .status()
            .expect("run ping");
        eprintln!("ping {gateway} exit={status}");
        std::thread::sleep(std::time::Duration::from_millis(300));

        let flows = collector.snapshot_all();
        let echo = flows
            .iter()
            .find(|flow| {
                flow.ifindex == iface.ifindex
                    && flow.key.protocol == 1
                    && flow.key.direction == Direction::Out
                    && flow.key.icmp_type == Some(8)
                    && flow.key.dst == IpAddr::V4(gateway)
            })
            .unwrap_or_else(|| {
                panic!(
                    "没数到 ICMP echo；已看到 {:?}",
                    flows
                        .iter()
                        .map(|flow| (
                            flow.key.protocol,
                            flow.key.direction,
                            flow.key.icmp_type,
                            flow.key.dst.to_string()
                        ))
                        .collect::<Vec<_>>()
                )
            });
        assert!(echo.agg.packets >= 1, "至少 1 个 echo request");

        // 5) VLAN / QinQ / IPv6 / 截断：手工构造帧（不需要网桥或 VLAN 设备）。
        let src_mac: [u8; 6] = {
            let text = std::fs::read_to_string(format!("/sys/class/net/{}/address", iface.name))
                .expect("mac");
            let mut mac = [0u8; 6];
            for (slot, part) in mac.iter_mut().zip(text.trim().split(':')) {
                *slot = u8::from_str_radix(part, 16).expect("mac octet");
            }
            mac
        };
        const PAY: usize = 8;
        // (名字, 标签层, 源端口, 目的端口) —— 每层是 (TPID, VID)。
        type Case<'a> = (&'a str, &'a [(u16, u16)], u16, u16);
        let cases: [Case; 4] = [
            ("单层 802.1Q", &[(0x8100, 100)], 20000, 20),
            ("QinQ 802.1ad", &[(0x88a8, 100), (0x8100, 200)], 20001, 21),
            ("双层 802.1Q", &[(0x8100, 100), (0x8100, 200)], 20002, 22),
            ("QinQ 0x9100", &[(0x9100, 100), (0x8100, 200)], 20003, 23),
        ];
        for (_name, tags, src_port, dst_port) in cases.iter() {
            for _ in 0..2 {
                let frame =
                    build_tagged_udp4(src_mac, tags, local_v4, gateway, *src_port, *dst_port, PAY);
                send_raw(iface.ifindex, &frame).expect("send tagged v4");
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
        }
        // IPv6 + QinQ：v6 头 40 字节，端口落在偏移 62~66 —— 覆盖"缓冲要够长"这条。
        let v6_src: Ipv6Addr = "2001:db8::1".parse().expect("v6 src");
        let v6_dst: Ipv6Addr = "2001:db8::2".parse().expect("v6 dst");
        for _ in 0..2 {
            let frame = build_tagged_udp6(
                src_mac,
                &[(0x88a8, 100), (0x8100, 200)],
                v6_src,
                v6_dst,
                20004,
                24,
                PAY,
            );
            send_raw(iface.ifindex, &frame).expect("send tagged v6");
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        // 三层 tag（非标准）：本版不解析，但**必须可见**（drops 增长），且不能产出一条看似正常的流。
        let drops_before = collector.drops_total();
        {
            let frame = build_tagged_udp4(
                src_mac,
                &[(0x88a8, 100), (0x8100, 200), (0x8100, 300)],
                local_v4,
                gateway,
                20005,
                25,
                PAY,
            );
            send_raw(iface.ifindex, &frame).expect("send triple-tagged");
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        // 截断内层：以太 + 一层 tag + 只有 4 字节的"IPv4"→ 不能产出任何流。
        {
            let mut frame = tagged_head(src_mac, &[(0x8100, 100)], 0x0800);
            frame.extend_from_slice(&[0x45, 0x00, 0x00, 0x00]);
            send_raw(iface.ifindex, &frame).expect("send truncated");
        }
        std::thread::sleep(std::time::Duration::from_millis(300));

        let flows = collector.snapshot_all();
        let dump = || {
            flows
                .iter()
                .map(|flow| {
                    (
                        flow.key.protocol,
                        flow.key.direction,
                        flow.key.src_port,
                        flow.key.dst_port,
                        flow.agg.packets,
                        flow.agg.bytes,
                    )
                })
                .collect::<Vec<_>>()
        };
        for (name, _tags, src_port, dst_port) in cases.iter() {
            let flow = flows
                .iter()
                .find(|flow| {
                    flow.ifindex == iface.ifindex
                        && flow.key.direction == Direction::Out
                        && flow.key.protocol == 17
                        && flow.key.src_port == *src_port
                        && flow.key.dst_port == *dst_port
                })
                .unwrap_or_else(|| panic!("{name} 没被解析；已看到 {:?}", dump()));
            assert_eq!(flow.agg.packets, 2, "{name} 的包数");
            assert_eq!(
                flow.agg.bytes,
                (20 + 8 + PAY as u64) * 2,
                "{name} 的 L3 字节（tag 不计入 L3）"
            );
        }

        let v6_flow = flows
            .iter()
            .find(|flow| {
                flow.ifindex == iface.ifindex
                    && flow.key.direction == Direction::Out
                    && flow.key.protocol == 17
                    && flow.key.src_port == 20004
            })
            .unwrap_or_else(|| panic!("QinQ+v6 没被解析；已看到 {:?}", dump()));
        assert_eq!(v6_flow.key.src, IpAddr::V6(v6_src), "v6 源地址");
        assert_eq!(v6_flow.key.dst, IpAddr::V6(v6_dst), "v6 目的地址");
        assert_eq!(v6_flow.key.dst_port, 24, "v6 端口不该被 64 字节缓冲切掉");
        assert_eq!(v6_flow.agg.packets, 2);
        assert_eq!(v6_flow.agg.bytes, (40 + 8 + PAY as u64) * 2, "v6 L3 字节");

        assert!(
            !flows.iter().any(|flow| flow.key.dst_port == 9999),
            "截断帧不该产出流"
        );
        assert!(
            !flows.iter().any(|flow| flow.key.dst_port == 25),
            "三层 tag 超出 MAX_VLAN_TAGS，不该产出流（应进 drops）"
        );
        assert!(
            collector.drops_total() > drops_before,
            "三层 tag 必须让 drops 增长（否则这段流量就是无声消失）"
        );
        assert!(echo.agg.bytes >= 3 * (20 + 8), "ICMP 至少含 IP + ICMP 头");
    }

    /// 真机验收（issue #51）：窗口桶必须落在 **UTC 整分**上。
    ///
    /// 发一个 UDP 包再把它那个桶取出来：`window_id * 60` 必须是整分，且就是发包那一分钟
    /// （恰好跨整分时邻居一分钟也算对）。这条用例是「`start` 前移 1 分钟」的反向回归 ——
    /// 桶边界由 BPF 侧（`clock_offset` + `ktime`）决定，用户态只乘 60。
    #[test]
    #[ignore = "需要 root + tc + 真实流量（在 Linux 真机上跑）"]
    fn windows_land_on_utc_minute_boundaries() {
        let _exclusive = crate::telemetry::flows::REAL_NIC_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let snapshot = interfaces();
        let chosen = select_observed(&snapshot);
        let iface = (*chosen.first().expect("默认出口网卡")).clone();
        let ifaces = [iface.clone()];
        let refs: Vec<&IfaceSnapshot> = ifaces.iter().collect();
        // 发往默认网关是内网流量：必须显式 `All`，否则默认的 `internet` 范围会把它过滤掉。
        let mut collector = start_for_test(&refs, FlowPlane::Full).expect("attach tc");

        // 目的地址用 TEST-NET-1（RFC 5737）：不会打到真实主机，但会走默认路由、
        // 必定从被观测网卡发出去 —— 用例只需要“包真的经过 tc egress hook”。
        // （不用默认网关做目的地址：云上很多虚拟网关自己不可达，包在邻居层就被丢了，
        // 根本到不了 tc hook。）
        let dst: std::net::Ipv4Addr = [192, 0, 2, 1].into();
        let socket = std::net::UdpSocket::bind("0.0.0.0:0").expect("bind");
        // 固定一个不常用的目的端口：避免与真机上其他流量归到同一个键。
        let port = 45678u16;
        socket.send_to(&[b'x'; 32], (dst, port)).expect("send");
        std::thread::sleep(std::time::Duration::from_millis(300));

        // 刷新偏移（daemon 每拍做一次），再把所有桶一次取出来。
        collector.sync_clock();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_secs();
        let flows = collector.flush_all(now / WINDOW_SECONDS).flows;
        let flow = flows
            .iter()
            .find(|flow| flow.ifindex == iface.ifindex && flow.key.dst_port == port)
            .unwrap_or_else(|| {
                panic!(
                    "没数到出向 UDP 到 {dst}:{port}；已看到 {:?}",
                    flows
                        .iter()
                        .map(|flow| (flow.key.direction, flow.key.dst_port, flow.window_bucket))
                        .collect::<Vec<_>>()
                )
            });

        let start = window_of_bucket(flow.window_bucket);
        assert_eq!(start % WINDOW_SECONDS, 0, "窗口起点必须整分对齐：{start}");
        // 桶号 = UTC 整分序号：发包那一分钟（跨整分时邻居一分钟也算对）。
        let expected = now / WINDOW_SECONDS;
        assert!(
            flow.window_bucket.abs_diff(expected) <= 1,
            "窗口桶 {} 与当前 UTC 整分 {expected} 差得太远（offset 没生效？）",
            flow.window_bucket
        );
    }

    /// `internet` 范围（**默认且唯一的生产行为**）：只要**一端是公网**就留，内网两端才丢。
    ///
    /// 这是默认口径的端到端验证，要同时在真内核上看到三件不一样的事：
    ///
    /// 1. 内网 → 内网（本机 IP 发往默认网关）**不进表**；
    /// 2. 本机 → 公网（`src` 私网、`dst` 公网）**进表**；
    /// 3. **公网 → 本机**（`src` 公网、`dst` 私网）也**进表**。
    ///
    /// 第 3 条是后加的，因为「只采对外」这句话太容易被人理解成「只看 `dst`」——
    /// 那样写出来会把**入站公网流量整片丢掉**（入站包的 `dst` 就是本机私网地址），
    /// 而「谁在访问我」恰恰是最有价值的观测之一。地址形状靠 AF_PACKET 注入帧造（
    /// 不需要真实入站流量），判据本身只看 `src`/`dst`、与 hook 无关。
    #[test]
    #[ignore = "需要 root + tc + 真实流量（在 Linux 真机上跑）"]
    fn internet_scope_keeps_any_public_peer_and_drops_private_to_private() {
        let _exclusive = crate::telemetry::flows::REAL_NIC_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let snapshot = interfaces();
        let chosen = select_observed(&snapshot);
        let iface = (*chosen.first().expect("默认出口网卡")).clone();
        let gateway = default_gateway_v4().expect("默认网关");
        let ifaces = [iface.clone()];
        let refs: Vec<&IfaceSnapshot> = ifaces.iter().collect();
        let mut collector = start_for_test(&refs, FlowPlane::Internet).expect("attach tc");
        let local_v4 = iface
            .addrs
            .iter()
            .find_map(|addr| match addr {
                IpAddr::V4(v4) => Some(*v4),
                IpAddr::V6(_) => None,
            })
            .expect("默认出口网卡应有 v4 地址");

        let socket = std::net::UdpSocket::bind("0.0.0.0:0").expect("bind");
        let payload = vec![b'z'; 16];
        // ① 内网 → 内网（默认网关）：应被过滤。
        for _ in 0..3 {
            socket
                .send_to(&payload, (gateway, 9))
                .expect("send internal");
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        // ② 本机 → 公网：应留下（不需要有回应，只要包出去了）。
        let public: Ipv4Addr = "1.1.1.1".parse().expect("public");
        for _ in 0..3 {
            socket.send_to(&payload, (public, 9)).expect("send public");
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        // ③ 公网 → 本机（入站形状）：同样应留下。手工造帧，源地址写成公网 IP、
        // 目的写成内网网关 —— 判据只看两端地址，这就是 ingress hook 上入站包的形状。
        let src_mac: [u8; 6] = {
            let text = std::fs::read_to_string(format!("/sys/class/net/{}/address", iface.name))
                .expect("mac");
            let mut mac = [0u8; 6];
            for (slot, part) in mac.iter_mut().zip(text.trim().split(':')) {
                *slot = u8::from_str_radix(part, 16).expect("mac octet");
            }
            mac
        };
        for _ in 0..3 {
            let frame = build_tagged_udp4(src_mac, &[], public, gateway, 31000, 80, 16);
            send_raw(iface.ifindex, &frame).expect("send inbound-shaped v4");
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        std::thread::sleep(std::time::Duration::from_millis(300));

        let flows = collector.snapshot_all();
        let dump = || {
            flows
                .iter()
                .map(|f| (f.key.direction, f.key.src, f.key.dst, f.key.dst_port))
                .collect::<Vec<_>>()
        };
        assert!(
            flows.iter().any(|flow| {
                flow.key.direction == Direction::Out
                    && flow.key.protocol == 17
                    && flow.key.dst == IpAddr::V4(public)
                    && flow.key.dst_port == 9
            }),
            "① 本机→公网必须留下；已看到 {:?}",
            dump()
        );
        assert!(
            flows.iter().any(|flow| {
                flow.key.direction == Direction::Out
                    && flow.key.protocol == 17
                    && flow.key.src == IpAddr::V4(public)
                    && flow.key.dst == IpAddr::V4(gateway)
                    && flow.key.src_port == 31000
            }),
            "② 公网→本机（入站形状）也必须留下 —— 只判 dst 的实现会在这里挂；已看到 {:?}",
            dump()
        );
        assert!(
            !flows
                .iter()
                .any(|flow| flow.key.src == IpAddr::V4(local_v4)
                    && flow.key.dst == IpAddr::V4(gateway)),
            "③ 内网→内网（本机→默认网关）必须被过滤掉；已看到 {:?}",
            dump()
        );
        let filtered = collector.take_filtered();
        assert!(filtered >= 3, "被过滤的包要计数（got {filtered}）");
    }

    /// L2 路径（以太网）必须剥 14 字节：用一对 **veth** 做，不依赖真实网卡与外网。
    ///
    /// 为什么不用 eth0：真机用例需要“真流量”，而 CI/开发机的 eth0 可能因为
    /// 虚拟化/多队列而根本不经过注入点（未改动的 HEAD 也一样采不到）—— 那是环境的
    /// 不确定，不是采集器的对错。veth 两端都在本机，链路层是标准以太网，可控。
    #[test]
    #[ignore = "需要 root + ip 命令（在 Linux 真机上跑）"]
    fn veth_frames_are_parsed_with_an_ethernet_header() {
        let _exclusive = crate::telemetry::flows::REAL_NIC_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(_guard) = setup_veth() else {
            eprintln!("skip: 建不了 / 配不上 veth（需要 CAP_NET_ADMIN）");
            return;
        };
        let Some(iface) = veth_host_iface() else {
            eprintln!("skip: 读不到 {} 的 ifindex", VETH_HOST);
            return;
        };
        let ifindex = iface.ifindex;
        assert_eq!(netdev_type(VETH_HOST), Some(1), "应该 ARPHRD_ETHER");
        let refs = vec![&iface];
        let mut collector = start_for_test(&refs, FlowPlane::Full).expect("attach tc on veth");

        let payload_len = 16usize;
        // 不能开 socket 发：两端在**同一个 netns** 里，`192.168.99.2` 被当成本机地址，
        // 内核走 loopback 直接投递，根本不在 wistvh0 上出现。改用 AF_PACKET 注入
        // 以太帧（与 eth0 那几条真机用例同一个做法），目的地址特意用不可达的公网段。
        let src_mac = veth_src_mac();
        let peer_ip: Ipv4Addr = "198.51.100.7".parse().expect("peer ip");
        let src_ip = Ipv4Addr::new(192, 168, 99, 1);
        // 三种 L2 形状：不带 tag / 单层 802.1Q / QinQ。
        //
        // 为什么连 tag 一起钉：`account()` 用的 L2 头长度**必须是解析出来的**
        // （以太头 + 已剥的 tag），不能拿 `iface_cfg.l2_len`（那只是「这张卡有没有
        // 以太头」）—— 拿错了每层 tag 会多算 4 字节，`bytes` 静默偏大。
        // 这条是 CI 上抓到的真回归，放在 veth 里是因为它不依赖 eth0 是否真能收到包。
        let shapes: [(&str, &[(u16, u16)], u16, u64); 3] = [
            ("无 tag", &[], 9999, 3),
            ("单层 802.1Q", &[(0x8100, 100)], 9998, 2),
            ("QinQ", &[(0x88a8, 100), (0x8100, 200)], 9997, 2),
        ];
        for (_name, tags, dst_port, count) in shapes.iter() {
            for _ in 0..*count {
                let frame = build_tagged_udp4(
                    src_mac,
                    tags,
                    src_ip,
                    peer_ip,
                    40000,
                    *dst_port,
                    payload_len,
                );
                send_raw(ifindex, &frame).expect("send across veth");
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
        }
        // 非 L4 可识别协议（ESP=50）：不产生流记录，但带宽指标字节要计入。
        let esp_payload = 8usize;
        let esp = build_raw_ipv4_proto(src_mac, src_ip, peer_ip, 50, esp_payload);
        send_raw(ifindex, &esp).expect("send esp");
        std::thread::sleep(std::time::Duration::from_millis(300));

        let flows = collector.snapshot_all();
        for (name, _tags, dst_port, count) in shapes.iter() {
            let flow = flows
                .iter()
                .find(|flow| {
                    flow.ifindex == ifindex
                        && flow.key.protocol == 17
                        && flow.key.direction == Direction::Out
                        && flow.key.dst_port == *dst_port
                })
                .unwrap_or_else(|| {
                    panic!(
                        "{name} 没数到 veth 的出向 UDP；已看到 {:?}",
                        flows
                            .iter()
                            .map(|f| (f.key.direction, f.key.protocol, f.key.dst_port, f.agg.bytes))
                            .collect::<Vec<_>>()
                    )
                });
            assert_eq!(flow.agg.packets, *count, "{name} 的包数");
            assert_eq!(
                flow.agg.bytes,
                *count * (20 + 8 + payload_len) as u64,
                "{name} 的 L3 字节（14 字节以太头与 tag 都不计入）"
            );
        }
        assert!(
            !flows.iter().any(|flow| flow.key.protocol == 50),
            "ESP 不应进入五元组流记录（协议闭集）"
        );

        // 指标字节计数：所有 UDP 形状 + ESP 全算，且与五元组记录无关。
        let traffic = collector.flush_all(0).traffic;
        let full_out: u64 = traffic
            .iter()
            .filter(|entry| entry.plane == FlowPlane::Full && entry.ifindex == ifindex)
            .map(|entry| entry.bytes)
            .sum();
        let expected_udp: u64 = shapes
            .iter()
            .map(|(_, _, _, count)| *count * (20 + 8 + payload_len) as u64)
            .sum();
        assert_eq!(
            full_out,
            expected_udp + (20 + esp_payload) as u64,
            "带宽字节应包含 UDP 与 ESP 的全部 L3 字节；traffic={traffic:?}"
        );
        assert!(
            collector.flush_all(0).traffic.is_empty(),
            "取走后不得重复累计同一批字节"
        );
    }

    /// 带宽字节计数与范围过滤：两个面共卡时各自按自己的口径计数，
    /// 且 GRE/ESP 等不产出流记录的协议也要计入带宽字节。
    #[test]
    #[ignore = "需要 root + ip 命令（在 Linux 真机上跑）"]
    fn veth_traffic_counters_separate_planes_and_include_non_flow_protocols() {
        let _exclusive = crate::telemetry::flows::REAL_NIC_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(_guard) = setup_veth() else {
            eprintln!("skip: 建不了 / 配不上 veth（需要 CAP_NET_ADMIN）");
            return;
        };
        let Some(iface) = veth_host_iface() else {
            eprintln!("skip: 读不到 {} 的 ifindex", VETH_HOST);
            return;
        };
        let ifindex = iface.ifindex;
        let captures = vec![CaptureIface {
            iface: iface.clone(),
            planes: FlowPlane::Internet.bit() | FlowPlane::Full.bit(),
        }];
        let mut collector = Collector::start(&captures, &[], false).expect("attach tc on veth");

        let src_mac = veth_src_mac();
        let local: Ipv4Addr = Ipv4Addr::new(192, 168, 99, 1);
        let peer: Ipv4Addr = Ipv4Addr::new(192, 168, 99, 2);
        let public: Ipv4Addr = "198.51.100.7".parse().expect("public ip");
        let payload = 16usize;
        let udp_l3 = (20 + 8 + payload) as u64;
        let esp_payload = 8usize;
        let esp_l3 = (20 + esp_payload) as u64;
        let public_v6: std::net::Ipv6Addr = "2001:db8::7".parse().expect("public v6");
        let local_v6: std::net::Ipv6Addr = "fd00::1".parse().expect("local v6");
        let esp_v6_l3 = (40 + esp_payload) as u64;
        let frames = [
            // 内网→内网 UDP：full 计，internet 过滤。
            build_tagged_udp4(src_mac, &[], local, peer, 41001, 9001, payload),
            // 本机→公网 UDP：两个面都计。
            build_tagged_udp4(src_mac, &[], local, public, 41002, 9002, payload),
            // 公网→本机 ESP（协议 50）：不产出流记录，但两个面的带宽都计。
            build_raw_ipv4_proto(src_mac, public, local, 50, esp_payload),
            // 内网→内网 ESP：只进 full 的带宽。
            build_raw_ipv4_proto(src_mac, local, peer, 50, esp_payload),
            // IPv6 ESP（next header 50）：同样只进带宽字节。
            build_raw_ipv6_proto(src_mac, public_v6, local_v6, 50, esp_payload),
        ];
        for frame in &frames {
            send_raw(ifindex, frame).expect("send across veth");
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        std::thread::sleep(std::time::Duration::from_millis(300));

        let batch = collector.flush_all(0);
        let plane_bytes = |plane: FlowPlane| -> u64 {
            batch
                .traffic
                .iter()
                .filter(|entry| {
                    entry.ifindex == ifindex
                        && entry.direction == Direction::Out
                        && entry.plane == plane
                })
                .map(|entry| entry.bytes)
                .sum()
        };
        assert_eq!(
            plane_bytes(FlowPlane::Full),
            2 * udp_l3 + 2 * esp_l3 + esp_v6_l3,
            "full 面应计入全部 IP 字节（含 ESP）；traffic={:?}",
            batch.traffic
        );
        assert_eq!(
            plane_bytes(FlowPlane::Internet),
            udp_l3 + esp_l3 + esp_v6_l3,
            "internet 面只留涉公网字节（ESP 也计入）；traffic={:?}",
            batch.traffic
        );
        assert!(
            collector.flush_all(0).traffic.is_empty(),
            "取走后不得重复累计同一批字节"
        );

        let flow_has = |plane: FlowPlane, protocol: u8, dst_port: u16| {
            batch.flows.iter().any(|flow| {
                flow.ifindex == ifindex
                    && flow.plane == plane
                    && flow.key.protocol == protocol
                    && flow.key.dst_port == dst_port
            })
        };
        assert!(
            flow_has(FlowPlane::Full, 17, 9001),
            "full 应保留内网 UDP 记录"
        );
        assert!(
            flow_has(FlowPlane::Full, 17, 9002),
            "full 应保留公网 UDP 记录"
        );
        assert!(
            !flow_has(FlowPlane::Internet, 17, 9001),
            "internet 不应保留内网 UDP 记录"
        );
        assert!(
            flow_has(FlowPlane::Internet, 17, 9002),
            "internet 应保留公网 UDP 记录"
        );
        assert!(
            !batch.flows.iter().any(|flow| flow.key.protocol == 50),
            "ESP 不应产出流记录"
        );
    }

    /// v2 真机验：真实 tc 路径下 SYN / SYN+ACK 写入 conn_state，并在 flush 时带回发起方。
    #[test]
    #[ignore = "需要 root + ip 命令（在 Linux 真机上跑）"]
    fn v2_conn_state_identifies_initiator_on_real_frames() {
        use crate::telemetry::flows::origin::{CanonicalEndpoint, HandshakePacket};

        let _exclusive = crate::telemetry::flows::REAL_NIC_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(_guard) = setup_veth() else {
            eprintln!("skip: 建不了 / 配不上 veth（需要 CAP_NET_ADMIN）");
            return;
        };
        let Some(iface) = veth_host_iface() else {
            eprintln!("skip: 读不到 {} 的 ifindex", VETH_HOST);
            return;
        };
        let ifindex = iface.ifindex;
        let captures = vec![CaptureIface {
            iface: iface.clone(),
            planes: FlowPlane::Full.bit(),
        }];
        let mut collector =
            Collector::start(&captures, &[], true).expect("attach tc on veth with v2 origin");
        let src_mac = veth_src_mac();
        let local: Ipv4Addr = Ipv4Addr::new(192, 168, 99, 1);
        let peer: Ipv4Addr = "198.51.100.7".parse().expect("peer ip");

        // 1) 本机主动发 SYN：发起方 = src（local:40000）。
        let syn = build_tcp4(src_mac, local, peer, 40000, 443, 0x02);
        send_raw(ifindex, &syn).expect("send syn");
        // 2) 只看到对端的 SYN+ACK：从 synack 反向推出发起方 = 本端（local:40001）。
        let synack = build_tcp4(src_mac, peer, local, 443, 40001, 0x12);
        send_raw(ifindex, &synack).expect("send synack");
        std::thread::sleep(std::time::Duration::from_millis(300));

        let batch = collector.flush_all(0);
        let initiator_of = |src_port: u16, dst_port: u16| {
            batch
                .flows
                .iter()
                .find(|flow| {
                    flow.ifindex == ifindex
                        && flow.key.protocol == PROTO_TCP
                        && flow.key.src_port == src_port
                        && flow.key.dst_port == dst_port
                })
                .unwrap_or_else(|| {
                    panic!(
                        "没找到端口 {src_port}->{dst_port} 的记录；已看到 {:?}",
                        batch.flows
                    )
                })
                .initiator
                .expect("应当有 conn_state 证据")
        };

        let first = initiator_of(40000, 443);
        assert_eq!(
            first.initiator,
            CanonicalEndpoint {
                addr: IpAddr::V4(local),
                port: 40000,
            }
        );
        assert_eq!(first.packet, HandshakePacket::Syn);

        let second = initiator_of(443, 40001);
        assert_eq!(
            second.initiator,
            CanonicalEndpoint {
                addr: IpAddr::V4(local),
                port: 40001,
            }
        );
        assert_eq!(second.packet, HandshakePacket::SynAck);
    }

    /// veth 的兜底清理：测试提前 return / panic 都不会把设备留在机器上。
    struct VethGuard;

    impl Drop for VethGuard {
        fn drop(&mut self) {
            let _ = ip(&["link", "del", VETH_HOST]);
        }
    }

    const VETH_HOST: &str = "wistvh0";
    const VETH_PEER: &str = "wistvh1";

    /// 建一对已配好地址的 veth。失败返回 `None`（调用方打 `skip:` 返回）。
    fn setup_veth() -> Option<VethGuard> {
        // 上一次失败残留：先清掉（删一端会连带删对端）。
        let _ = ip(&["link", "del", VETH_HOST]);
        if !ip(&[
            "link", "add", VETH_HOST, "type", "veth", "peer", "name", VETH_PEER,
        ]) {
            return None;
        }
        // 先建 guard 再配地址：配置失败也不会留下设备。
        let guard = VethGuard;
        for (dev, addr) in [
            (VETH_HOST, "192.168.99.1/24"),
            (VETH_PEER, "192.168.99.2/24"),
        ] {
            if !ip(&["addr", "add", addr, "dev", dev]) || !ip(&["link", "set", dev, "up"]) {
                return None;
            }
        }
        Some(guard)
    }

    fn veth_host_iface() -> Option<IfaceSnapshot> {
        Some(IfaceSnapshot {
            name: VETH_HOST.to_string(),
            ifindex: ifindex_of(VETH_HOST)?,
            mac: read_mac(VETH_HOST),
            addrs: vec![IpAddr::V4(Ipv4Addr::new(192, 168, 99, 1))],
            is_default_egress: false,
        })
    }

    fn veth_src_mac() -> [u8; 6] {
        let text = read_mac(VETH_HOST).expect("veth 有 MAC");
        let mut mac = [0u8; 6];
        for (slot, part) in mac.iter_mut().zip(text.split(':')) {
            *slot = u8::from_str_radix(part, 16).expect("mac octet");
        }
        mac
    }

    /// **一张卡同时出两个面**：采集共享，两份记录的计数必须逐字相同。
    ///
    /// 这是「重叠授权」的核心验收：平台既让 `auto` 选中了这张卡、又用 `iface:` 指定了它 ——
    /// 一个采集单元、两个面（`internet` + `full`），每个包只解析一次。
    #[test]
    #[ignore = "需要 root + ip 命令（在 Linux 真机上跑）"]
    fn one_nic_produces_two_planes_with_identical_counters() {
        let _exclusive = crate::telemetry::flows::REAL_NIC_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(_guard) = setup_veth() else {
            eprintln!("skip: 建不了 / 配不上 veth（需要 CAP_NET_ADMIN）");
            return;
        };
        let Some(iface) = veth_host_iface() else {
            eprintln!("skip: 读不到 {} 的 ifindex", VETH_HOST);
            return;
        };
        let captures = vec![CaptureIface {
            iface: iface.clone(),
            planes: FlowPlane::Internet.bit() | FlowPlane::Full.bit(),
        }];
        let mut collector = Collector::start(&captures, &[], false).expect("attach tc on veth");

        // 目的地址用 TEST-NET-3（公网）：这样公网面也会留下来，两个面才能对账。
        let public: Ipv4Addr = "203.0.113.9".parse().expect("test-net");
        let payload_len = 16usize;
        let port = 8080u16;
        for _ in 0..3 {
            let frame = build_tagged_udp4(
                veth_src_mac(),
                &[],
                Ipv4Addr::new(192, 168, 99, 1),
                public,
                40002,
                port,
                payload_len,
            );
            send_raw(iface.ifindex, &frame).expect("send across veth");
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        std::thread::sleep(std::time::Duration::from_millis(300));

        let flows = collector.snapshot_all();
        let find = |plane: FlowPlane| {
            flows
                .iter()
                .find(|flow| {
                    flow.plane == plane
                        && flow.key.direction == Direction::Out
                        && flow.key.dst_port == port
                })
                .unwrap_or_else(|| {
                    panic!(
                        "{plane:?} 面没数到这条流；已看到 {:?}",
                        flows
                            .iter()
                            .map(|f| (f.plane, f.key.direction, f.key.dst_port, f.agg.bytes))
                            .collect::<Vec<_>>()
                    )
                })
        };
        let internet = find(FlowPlane::Internet);
        let full = find(FlowPlane::Full);
        let expected = 3 * (20 + 8 + payload_len) as u64;
        assert_eq!(internet.agg.bytes, expected, "公网面：3 个包、排除以太头");
        assert_eq!(
            full.agg.bytes, internet.agg.bytes,
            "两个面的计数必须逐字相同"
        );
        assert_eq!(full.agg.packets, internet.agg.packets);
        assert_eq!(full.agg.skb_count, internet.agg.skb_count);
        assert_eq!(full.agg.gso_skb_count, internet.agg.gso_skb_count);
    }

    // ── L3 设备（tun）：没有以太头 ──

    /// 自己开一个 tun 设备：只有持有 fd 才能往里**注入**包，`ip tuntap add` 做不到。
    struct TunDevice {
        fd: libc::c_int,
        name: String,
    }

    impl TunDevice {
        fn create(name: &str) -> Option<Self> {
            const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
            #[repr(C)]
            struct IfReqFlags {
                name: [libc::c_char; libc::IFNAMSIZ],
                flags: libc::c_short,
                _pad: [u8; 22],
            }
            let path = std::ffi::CString::new("/dev/net/tun").ok()?;
            let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDWR) };
            if fd < 0 {
                return None;
            }
            let mut req = IfReqFlags {
                name: [0; libc::IFNAMSIZ],
                flags: (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short,
                _pad: [0; 22],
            };
            for (slot, byte) in req.name.iter_mut().zip(name.bytes()) {
                *slot = byte as libc::c_char;
            }
            if unsafe { libc::ioctl(fd, TUNSETIFF, &mut req) } < 0 {
                unsafe { libc::close(fd) };
                return None;
            }
            Some(Self {
                fd,
                name: name.to_string(),
            })
        }

        fn write_packet(&self, packet: &[u8]) -> std::io::Result<()> {
            let written = unsafe {
                libc::write(
                    self.fd,
                    packet.as_ptr() as *const libc::c_void,
                    packet.len(),
                )
            };
            if written < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        }
    }

    impl Drop for TunDevice {
        fn drop(&mut self) {
            // 关闭 fd 就是删设备：不留任何东西给下一轮/下一台。
            unsafe { libc::close(self.fd) };
        }
    }

    /// 一个只含 L3 头的 UDP 包（**没有以太头**）。
    #[cfg(test)]
    fn build_l3_udp4(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        payload_len: usize,
    ) -> Vec<u8> {
        let mut packet = Vec::with_capacity(28 + payload_len);
        let total_len = (20 + 8 + payload_len) as u16;
        packet.push(0x45);
        packet.push(0);
        packet.extend_from_slice(&total_len.to_be_bytes());
        packet.extend_from_slice(&0u16.to_be_bytes()); // id
        packet.extend_from_slice(&0x4000u16.to_be_bytes()); // DF
        packet.push(64); // ttl
        packet.push(17); // udp
        packet.extend_from_slice(&0u16.to_be_bytes()); // checksum（tc 不校验）
        packet.extend_from_slice(&src.octets());
        packet.extend_from_slice(&dst.octets());
        packet.extend_from_slice(&src_port.to_be_bytes());
        packet.extend_from_slice(&dst_port.to_be_bytes());
        packet.extend_from_slice(&((8 + payload_len) as u16).to_be_bytes());
        packet.extend_from_slice(&0u16.to_be_bytes()); // checksum=0（IPv4 允许）
        packet.extend(std::iter::repeat_n(b'q', payload_len));
        packet
    }

    fn ifindex_of(name: &str) -> Option<u32> {
        let cname = std::ffi::CString::new(name).ok()?;
        let index = unsafe { libc::if_nametoindex(cname.as_ptr()) };
        (index > 0).then_some(index)
    }

    fn ip(args: &[&str]) -> bool {
        std::process::Command::new("ip")
            .args(args)
            .status()
            .map(|status| status.success())
            .unwrap_or(false)
    }

    /// L3 设备（tun）上必须**不按以太头解析**：这一条走的就是 `wt0` 那条路。
    ///
    /// 判据全在「没有以太头」本身：
    /// 1) `bytes` 必须等于 IP 总长（旧实现会多减 14）；
    /// 2) 包能采到（旧实现拿 `buf[12..13]` 当 ethertype，一条都采不到，而且不报错）；
    /// 3) 能 attach = BPF 程序过了 verifier（含新的动态 `l2_len` 分支）。
    #[test]
    #[ignore = "需要 root + /dev/net/tun（在 Linux 真机上跑）"]
    fn l3_tun_frames_are_parsed_without_an_ethernet_header() {
        let _exclusive = crate::telemetry::flows::REAL_NIC_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(tun) = TunDevice::create("wistun0") else {
            eprintln!("skip: 拿不到 /dev/net/tun（或没有 CAP_NET_ADMIN）");
            return;
        };
        let name = tun.name.clone();
        // 地址只是为了有本地事实可读；本用例只验**入站**（写进 tun = 从网卡进来）。
        if !ip(&["addr", "add", "100.92.7.4/24", "dev", name.as_str()]) {
            eprintln!("skip: 给 {name} 配地址失败（可能已存在）");
            return;
        }
        if !ip(&["link", "set", name.as_str(), "up"]) {
            eprintln!("skip: {name} 起不来");
            return;
        }
        let Some(ifindex) = ifindex_of(&name) else {
            eprintln!("skip: 读不到 {name} 的 ifindex");
            return;
        };
        let iface = IfaceSnapshot {
            name: name.clone(),
            ifindex,
            mac: read_mac(&name),
            addrs: vec![IpAddr::V4(Ipv4Addr::new(100, 92, 7, 4))],
            is_default_egress: false,
        };
        assert_eq!(
            netdev_type(&name),
            Some(65534),
            "{name} 应该是 ARPHRD_NONE（tun）"
        );
        let refs = vec![&iface];
        // `All` = 全流量面：本用例验的就是“不过滤 + L3 解析”。
        let mut collector = start_for_test(&refs, FlowPlane::Full).expect("attach tc on tun");

        let payload_len = 16usize;
        let packet = build_l3_udp4(
            Ipv4Addr::new(100, 92, 7, 9),
            Ipv4Addr::new(100, 92, 7, 4),
            50123,
            51820,
            payload_len,
        );
        tun.write_packet(&packet).expect("write into tun");
        std::thread::sleep(std::time::Duration::from_millis(300));

        let flows = collector.snapshot_all();
        let dump = || {
            flows
                .iter()
                .map(|f| {
                    (
                        f.key.direction,
                        f.key.protocol,
                        f.key.src,
                        f.key.dst,
                        f.key.dst_port,
                        f.agg.bytes,
                    )
                })
                .collect::<Vec<_>>()
        };
        let flow = flows
            .iter()
            .find(|flow| {
                flow.ifindex == ifindex
                    && flow.key.protocol == 17
                    && flow.key.direction == Direction::In
                    && flow.key.dst_port == 51820
            })
            .unwrap_or_else(|| panic!("没数到 tun 的入向 UDP；已看到 {:?}", dump()));
        assert_eq!(
            flow.agg.bytes,
            (20 + 8 + payload_len) as u64,
            "L3 字节必须等于 IP 总长（按以太头减 14 就会少 14）"
        );
        assert_eq!(flow.agg.packets, 1, "一个包");
        assert_eq!(flow.key.src, IpAddr::V4(Ipv4Addr::new(100, 92, 7, 9)));
    }
}

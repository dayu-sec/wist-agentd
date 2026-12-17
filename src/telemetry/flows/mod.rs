//! 主机流记录（`FLOW:` 帧）：记录形状、窗口切分、选卡与采集器入口。
//!
//! 设计见 `docs/design/host-ebpf-flow-collection.md`。分工：
//! - `record`：窗口/键/记录编码（平台无关，唯一构造点）；
//! - `iface`：观测哪张网卡（纯判定）；
//! - `support`：采不了的原因，映射到采集状态闭集；
//! - `linux`：tc/eBPF 采集器（Linux + 构建期有 clang 时才会编译进去）。
//!
//! 这里给出的 [`Collector`] 是**跨平台门面**：非 Linux 或没编进 BPF 对象时，
//! `start` 返回 `NotBuilt`，调用方据此如实上报，而不是假装能采。

// 解码侧（协议号、方向、迟到判定、各类「采不了」原因）只在 Linux + 构建期编了 BPF 对象时
// 才被构造。其余平台（或没 clang 的构建）里这些项会显示为 dead_code —— 那是 cfg 的产物，
// 不是真的死代码。注意这条 **只在非采集平台生效**：Linux 构建照常报死代码。
#![cfg_attr(not(all(target_os = "linux", have_flow_bpf)), allow(dead_code))]

pub mod iface;
pub mod internal;
pub mod origin;
pub mod record;
pub mod scope;
pub mod support;
/// 互联网出入流量的进程内累计（主机指标的读侧与流采集共享）。
pub mod traffic;

#[cfg(all(target_os = "linux", have_flow_bpf))]
mod linux;

use iface::IfaceSnapshot;
use record::{FlowKey, WindowAgg};
use std::net::IpAddr;
use support::{FlowSupport, Unavailable};

/// 采集面：**同一份采集可以产出多个面**，每个面一张聚合表、一段记录 schema。
///
/// 为什么不是“一张卡一个采集器”：同一张卡可能同时被平台显式指定（全流量）
/// 与被 `auto` 选中（公网），每个包只解析一次、按面各记一笔 —— 这是「共享采集、
/// 分面输出」的全部含义。记录里靠 `record_schema` 区分，**不靠 ifname**。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum FlowPlane {
    /// 只留「一端是公网」的流量（`HostFlow` 的口径）。
    Internet,
    /// 不做地址范围过滤（`InterfaceFlow` 的口径）。
    Full,
}

impl FlowPlane {
    /// 全部面，稠定顺序（状态与统计输出靠它稳定）。
    pub(crate) const ALL: [Self; 2] = [Self::Internet, Self::Full];

    /// 与 `flow.bpf.c` 的 `PLANE_*_IDX` 同一套值：`drops` 的数组下标。
    pub(crate) const fn index(self) -> u32 {
        match self {
            Self::Internet => 0,
            Self::Full => 1,
        }
    }

    /// 与 `flow.bpf.c` 的 `PLANE_*` 同一套值：`iface_cfg` 里的位掩码。
    pub(crate) const fn bit(self) -> u32 {
        1 << self.index()
    }

    /// 写进日志 / 状态快照的稳定词（与 `FlowScope::as_str` 同一套说法）。
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Internet => "internet",
            Self::Full => "full",
        }
    }

    /// 这个面产出的记录版本闸门（正文 `record_schema`）。
    ///
    /// 两个面的字段集相同（共用 `HostFlowRecord`），**分流只看这个值**：
    /// 下游不得靠 `ifname`（主机本地事实）或信封来区分。
    pub(crate) const fn schema(self) -> &'static str {
        match self {
            Self::Internet => wist_contracts::host_flow::RECORD_SCHEMA_V1,
            Self::Full => wist_contracts::nic_flow::RECORD_SCHEMA_NIC_V1,
        }
    }
}

/// 窗口流记录版本（`record_schema` 闸门）。
///
/// v2 在 v1 字段集上恒增 `traffic_role` / `instigated_by` / `initiated_direction`
/// 与可选 `tcp_flags`；切换通过本地配置 `[telemetry.flows] record_version`（默认 v1），
/// 便于下游双读就绪后逐机灰度。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum FlowRecordVersion {
    #[default]
    V1,
    V2,
}

impl FlowRecordVersion {
    pub(crate) fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "v1" | "1" => Some(Self::V1),
            "v2" | "2" => Some(Self::V2),
            _ => None,
        }
    }

    pub(crate) const fn schema(self, plane: FlowPlane) -> &'static str {
        match (self, plane) {
            (Self::V1, FlowPlane::Internet) => wist_contracts::host_flow::RECORD_SCHEMA_V1,
            (Self::V1, FlowPlane::Full) => wist_contracts::nic_flow::RECORD_SCHEMA_NIC_V1,
            (Self::V2, FlowPlane::Internet) => wist_contracts::host_flow::RECORD_SCHEMA_V2,
            (Self::V2, FlowPlane::Full) => wist_contracts::nic_flow::RECORD_SCHEMA_NIC_V2,
        }
    }
}

/// 一次 flush 交出去的一条聚合（窗口墙钟由调用方换算）。
#[derive(Debug, Clone)]
pub(crate) struct FlushedFlow {
    pub ifindex: u32,
    pub key: FlowKey,
    pub window_bucket: u64,
    pub agg: WindowAgg,
    /// 这一条属于哪个面（同一张卡同一窗口可能在两个面各有一条）。
    pub plane: FlowPlane,
    /// `conn_state` 里的连接级握手证据（v2 用）；无证据/非 TCP 为 `None`。
    pub initiator: Option<origin::InitiatorEvidence>,
}

/// 一个窗口里某张网卡、某个方向、某个面的 L3 字节总流量（主机指标专用）。
///
/// 与 [`FlushedFlow`] 分开：它由 BPF 的 per-(窗口, 网卡, 方向, 面) 计数器直接给出，
/// 不经过五元组 LRU 聚合表，也不受 FLOW 批量上限/协议闭集影响（GRE/ESP 等也计入）。
///
/// `direction` 是相对被观测网卡的方向（与流记录同一个词表）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FlushedTraffic {
    pub window_bucket: u64,
    pub ifindex: u32,
    pub direction: record::Direction,
    pub plane: FlowPlane,
    pub bytes: u64,
}

/// 一次 flush 的结果。
#[derive(Debug, Default)]
pub(crate) struct FlushBatch {
    pub flows: Vec<FlushedFlow>,
    /// 本批取走的按 (网卡, 方向, 面) 汇总字节（与 `flows` 同一批窗口水位）。
    pub traffic: Vec<FlushedTraffic>,
    /// 还有桶没取走（这一拍到了批量上限）：桶留在 BPF 表里，下一拍照着取。
    /// 不是丢数据，只是分拍 —— 见 [`record::plan_take`]。
    pub deferred: bool,
    /// 本批读取窗口期间内核侧 `drops` 的增量（噪声地址 / 不支持的协议 / 聚合表更新失败）。
    ///
    /// 它不是「某个窗口丢了多少」，而是「这批窗口处理期间总共丢了多少包」；
    /// 与窗口级 `truncated` 同源（`dropped > 0` 即该批标 truncated）。
    pub dropped: u64,
    /// 按面拆开的 `dropped` / `deferred`（索引 = [`FlowPlane::index`]）：
    /// 一个面表满不能把另一个面的状态也拉成 `truncated`。
    pub dropped_by_plane: [u64; 2],
    pub deferred_by_plane: [bool; 2],
    /// `conn_state` 表满/建表失败导致的丢弃事件增量（不按面，v2 来源判定退化为 unknown）。
    pub conn_dropped: u64,
}

/// 正在被观测的网卡（采集层快照，用于填记录上下文）。
#[derive(Debug, Clone)]
pub(crate) struct WatchedIface {
    pub name: String,
    pub ifindex: u32,
    pub mac: Option<String>,
    pub addrs: Vec<IpAddr>,
    /// 这张卡当前出哪几个面（位掩码）。两张面共一张卡时两个位都置。
    pub planes: u32,
}

/// 一个采集单元：**一张网卡 + 这张卡要出哪几个面**。
///
/// 为什么按网卡而不是按面组织：同一个 `ifindex` 上只能 attach 一次、每个包只解析一次。
/// 平台可以既要公网面又要全流量面（比如 `auto` 选中的那张卡正好也被 `iface:` 指定），
/// 那就一个采集单元、两个输出 —— 两份记录的 `packets`/`bytes` 必须逐字相同。
#[derive(Debug, Clone)]
pub(crate) struct CaptureIface {
    pub iface: IfaceSnapshot,
    /// 要出的面（[`FlowPlane::bit`] 的位或）。**不得为 0**。
    pub planes: u32,
}

/// 真机测试的**网卡互斥**。
///
/// 两个真机用例（采集层单测与 daemon 端到端）都会 attach 到同一张网卡：并行跑时 filter
/// 会叠加，计数与丢包判定不可解释，而且先挂的那个会把流量“抢”走 —— 结果是偶发挂死。
/// 这里用一把进程内锁把它们串起来，不依赖调用者记得传 `--test-threads=1`。
#[cfg(test)]
pub(crate) static REAL_NIC_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// 本构建没有采集器时的原因。
///
/// 只在「非 Linux 平台 / 构建时没有 clang」编译：Linux + 编进 BPF 对象时报的是内核/权限，
/// 轮不到这一条。
#[cfg(not(all(target_os = "linux", have_flow_bpf)))]
fn not_built() -> Unavailable {
    Unavailable::NotBuilt {
        platform: if cfg!(target_os = "linux") {
            "linux, built without clang".to_string()
        } else {
            std::env::consts::OS.to_string()
        },
    }
}

/// 本机能不能采流记录（只判内核/构建；权限与 qdisc 在 `Collector::start` 才暴露）。
pub(crate) fn probe() -> FlowSupport {
    #[cfg(all(target_os = "linux", have_flow_bpf))]
    {
        linux::probe()
    }
    #[cfg(not(all(target_os = "linux", have_flow_bpf)))]
    {
        FlowSupport::Unavailable(not_built())
    }
}

/// 单调时钟的秒数（与 BPF 侧 `bpf_ktime_get_ns()` 同一台钟）。取不到返回 0。
///
/// 只给**墙钟跳变检测**用：算「两拍之间单调时钟走了几秒」。不能拿桶差来算 ——
/// 桶是 60s 量化，跨桶那一拍会把「走了 3 秒」读成「走了 60 秒」，凭空判成跳变。
#[cfg(unix)]
pub(crate) fn monotonic_secs() -> u64 {
    clock_ns(libc::CLOCK_MONOTONIC)
        .map(|ns| ns / 1_000_000_000)
        .unwrap_or(0)
}

/// P0（Windows）：流采集在 Windows 上首版不启用（`FlowSupport::Unavailable`），
/// 时钟只服务 BPF 侧的窗口聚合，这里没有调用点。
#[cfg(not(unix))]
pub(crate) fn monotonic_secs() -> u64 {
    0
}

/// 「墙钟 − 单调时钟」的偏移（纳秒，按 u64 补码算）。
///
/// 写进 BPF 的 `clock_offset` 后，`(ktime_ns + offset) / 60e9` 就是 `floor(epoch/60)` ——
/// 桶边界落在 UTC 整分上。
#[cfg(unix)]
pub(crate) fn clock_offset_ns() -> Option<u64> {
    let wall = clock_ns(libc::CLOCK_REALTIME)?;
    let mono = clock_ns(libc::CLOCK_MONOTONIC)?;
    Some(wall.wrapping_sub(mono))
}

#[cfg(not(unix))]
pub(crate) fn clock_offset_ns() -> Option<u64> {
    None
}

#[cfg(unix)]
fn clock_ns(clock: libc::clockid_t) -> Option<u64> {
    let mut now: libc::timespec = unsafe { std::mem::zeroed() };
    if unsafe { libc::clock_gettime(clock, &mut now) } != 0 {
        return None;
    }
    Some((now.tv_sec.max(0) as u64).saturating_mul(1_000_000_000) + now.tv_nsec.max(0) as u64)
}

/// 本机网卡快照（采集层事实）。非 Linux / 没编进 BPF 对象时为空。
pub(crate) fn interfaces() -> Vec<IfaceSnapshot> {
    #[cfg(all(target_os = "linux", have_flow_bpf))]
    {
        linux::interfaces()
    }
    #[cfg(not(all(target_os = "linux", have_flow_bpf)))]
    {
        Vec::new()
    }
}

/// 运行内核版本（`uname -r`）。取不到就写 `unknown`（不猜、不伪造）。
pub(crate) fn kernel_release() -> String {
    #[cfg(all(target_os = "linux", have_flow_bpf))]
    {
        linux::kernel_release().unwrap_or_else(|| "unknown".to_string())
    }
    #[cfg(not(all(target_os = "linux", have_flow_bpf)))]
    {
        "unknown".to_string()
    }
}

/// 当前走哪条 attach 路径：`tcx`（≥6.6，内核自动摘）| `netlink`（<6.6，需自己清残留）
/// | `unavailable`（本构建没有采集器）。自观测（`state/flows/status.json`）用它。
pub(crate) fn attach_path() -> &'static str {
    #[cfg(all(target_os = "linux", have_flow_bpf))]
    {
        linux::attach_path()
    }
    #[cfg(not(all(target_os = "linux", have_flow_bpf)))]
    {
        "unavailable"
    }
}

/// 采集器门面。
pub(crate) struct Collector {
    #[cfg(all(target_os = "linux", have_flow_bpf))]
    inner: linux::Collector,
    /// 本机所有接口的地址集合（来源判定用：`endpoint` vs `forwarded`）。
    local_addrs: Vec<IpAddr>,
}

impl Collector {
    /// 在给定的采集单元上开始观测。
    ///
    /// 返回 `Err` 表示**采不了**（内核/权限/qdisc/加载失败），调用方必须如实上报。
    pub(crate) fn start(
        captures: &[CaptureIface],
        internal_rules: &[internal::InternalRule],
        v2_origin: bool,
    ) -> Result<Self, Unavailable> {
        let local_addrs: Vec<IpAddr> = interfaces()
            .into_iter()
            .flat_map(|iface| iface.addrs)
            .collect();
        #[cfg(all(target_os = "linux", have_flow_bpf))]
        {
            linux::Collector::start(captures, internal_rules, v2_origin)
                .map(|inner| Self { inner, local_addrs })
        }
        #[cfg(not(all(target_os = "linux", have_flow_bpf)))]
        {
            let _ = (captures, internal_rules, local_addrs, v2_origin);
            Err(not_built())
        }
    }

    /// 本机所有接口的地址集合（分类 `endpoint` / `forwarded` 用）。
    pub(crate) fn local_addrs(&self) -> &[IpAddr] {
        &self.local_addrs
    }

    pub(crate) fn watched(&self) -> &[WatchedIface] {
        #[cfg(all(target_os = "linux", have_flow_bpf))]
        {
            self.inner.watched()
        }
        #[cfg(not(all(target_os = "linux", have_flow_bpf)))]
        {
            &[]
        }
    }

    /// 这个采集器当前在采哪些面（位掩码，所有采集单元之或）。
    pub(crate) fn planes(&self) -> u32 {
        #[cfg(all(target_os = "linux", have_flow_bpf))]
        {
            self.inner.planes()
        }
        #[cfg(not(all(target_os = "linux", have_flow_bpf)))]
        {
            0
        }
    }

    /// flush 已经结束满 `FLUSH_LAG_WINDOWS` 个窗口的桶，最多 `max` 条（`0` = 不限）。
    pub(crate) fn flush(&mut self, now_bucket: u64, max: usize) -> FlushBatch {
        #[cfg(all(target_os = "linux", have_flow_bpf))]
        {
            self.inner.flush(now_bucket, max)
        }
        #[cfg(not(all(target_os = "linux", have_flow_bpf)))]
        {
            let _ = (now_bucket, max);
            FlushBatch::default()
        }
    }

    /// 把**所有**桶（含在途窗口）取出来，用于停采时的截断窗口。不限量：停采只有一次机会。
    pub(crate) fn flush_all(&mut self, now_bucket: u64) -> FlushBatch {
        #[cfg(all(target_os = "linux", have_flow_bpf))]
        {
            self.inner.flush_all(now_bucket)
        }
        #[cfg(not(all(target_os = "linux", have_flow_bpf)))]
        {
            let _ = now_bucket;
            FlushBatch::default()
        }
    }

    /// 刷新 BPF 侧的「墙钟 − 单调」偏移（桶边界靠它落到 UTC 整分上）。
    ///
    /// 失败只告警：窗口时间会按上一次的偏移继续算（偏差随时间缓慢增长），
    /// 不值得为此停采。
    pub(crate) fn sync_clock(&mut self) {
        #[cfg(all(target_os = "linux", have_flow_bpf))]
        {
            self.inner.sync_clock();
        }
    }

    /// 被采集范围过滤掉的包数（增量）。`scope = internet` 时它回答「有没有东西被丢」。
    pub(crate) fn take_filtered(&mut self) -> u64 {
        #[cfg(all(target_os = "linux", have_flow_bpf))]
        {
            self.inner.take_filtered()
        }
        #[cfg(not(all(target_os = "linux", have_flow_bpf)))]
        {
            0
        }
    }

    /// 上一轮 flush 之后落进已 flush 窗口的包数（迟到，不补发），**按面**。
    pub(crate) fn take_late_dropped(&mut self) -> [u64; 2] {
        #[cfg(all(target_os = "linux", have_flow_bpf))]
        {
            self.inner.take_late_dropped()
        }
        #[cfg(not(all(target_os = "linux", have_flow_bpf)))]
        {
            [0; 2]
        }
    }

    /// 扫内网关注会话表：常态只吐空闲/已关闭会话；`force = Some(...)` 时全部吐出。
    pub(crate) fn flush_internal(
        &mut self,
        now_secs: u64,
        force: Option<internal::InternalPartialReason>,
    ) -> internal::InternalFlushBatch {
        #[cfg(all(target_os = "linux", have_flow_bpf))]
        {
            self.inner.flush_internal(now_secs, force)
        }
        #[cfg(not(all(target_os = "linux", have_flow_bpf)))]
        {
            let _ = (now_secs, force);
            internal::InternalFlushBatch::default()
        }
    }
}

#[cfg(test)]
mod clock_offset_tests {
    use super::*;
    use crate::telemetry::flows::record::{WINDOW_SECONDS, bucket_at};

    #[test]
    fn record_versions_map_to_their_schema_and_reject_unknown_values() {
        assert_eq!(FlowRecordVersion::parse("v1"), Some(FlowRecordVersion::V1));
        assert_eq!(FlowRecordVersion::parse("V2"), Some(FlowRecordVersion::V2));
        assert_eq!(FlowRecordVersion::parse("2"), Some(FlowRecordVersion::V2));
        assert_eq!(FlowRecordVersion::parse("v3"), None);
        assert_eq!(FlowRecordVersion::default(), FlowRecordVersion::V1);
        assert_eq!(
            FlowRecordVersion::V1.schema(FlowPlane::Internet),
            wist_contracts::host_flow::RECORD_SCHEMA_V1
        );
        assert_eq!(
            FlowRecordVersion::V1.schema(FlowPlane::Full),
            wist_contracts::nic_flow::RECORD_SCHEMA_NIC_V1
        );
        assert_eq!(
            FlowRecordVersion::V2.schema(FlowPlane::Internet),
            wist_contracts::host_flow::RECORD_SCHEMA_V2
        );
        assert_eq!(
            FlowRecordVersion::V2.schema(FlowPlane::Full),
            wist_contracts::nic_flow::RECORD_SCHEMA_NIC_V2
        );
    }

    /// 墙钟偏移必须真的把单调时钟搬到 UTC 整分上 —— BPF 只会做
    /// `(ktime_ns + offset) / 60e9`，所以等式必须在这里就成立。
    #[cfg(unix)]
    #[test]
    fn the_offset_maps_the_monotonic_clock_onto_utc_minutes() {
        let bucket_ns = WINDOW_SECONDS * 1_000_000_000;
        let offset = clock_offset_ns().expect("clock_gettime");
        let mono = clock_ns(libc::CLOCK_MONOTONIC).expect("monotonic");
        let wall = clock_ns(libc::CLOCK_REALTIME).expect("realtime");

        // `单调 + 偏移` 必须回到墙钟：两次读之间的抖动远小于 5ms。
        let mapped = mono.wrapping_add(offset);
        assert!(
            mapped.abs_diff(wall) < 5_000_000,
            "换回墙钟后差得太多：mapped={mapped} wall={wall}"
        );

        // 桶号与 `bucket_at(epoch 秒)` 同一坐标系。两次读若恰好跨过整分，最多差 1 个桶。
        let from_clock = mapped / bucket_ns;
        let from_epoch = bucket_at(wall / 1_000_000_000);
        assert!(
            from_clock.abs_diff(from_epoch) <= 1,
            "桶号对不上：from_clock={from_clock} from_epoch={from_epoch}"
        );
    }

    /// 单调秒只用于「两拍之间走了多久」，必须单调递增且与纳秒读数一致。
    #[cfg(unix)]
    #[test]
    fn monotonic_secs_agrees_with_the_nanosecond_reading() {
        let ns = clock_ns(libc::CLOCK_MONOTONIC).expect("monotonic");
        let secs = monotonic_secs();
        assert!(
            secs.abs_diff(ns / 1_000_000_000) <= 1,
            "secs={secs} ns={ns}"
        );
    }
}

//! 互联网出入流量的进程内累计（供主机指标导出）。
//!
//! 数据源是流采集 flush 出来的窗口聚合（`WindowAgg.bytes`：Σ `skb->len`，**L3 字节、
//! 不含 L2**），按 `(面, 网卡, 方向)` 累加成**单调计数器**。指标层只做快照、不做差分 ——
//! `rate()` 由查询层算，与其它 `*_total` 一致。
//!
//! 为什么按面分开：公网面是「一端是公网的流量」，全流量面是「这张卡上的全部流量」——
//! 同一张网卡在两个面的数字**本来就不一样**，混成一份序列就是把两种口径相加。
//!
//! 为什么放在进程内共享：流窗口是 60s，而且要等 `FLUSH_LAG_WINDOWS` 个窗口 settle 后
//! 才 flush；主机指标是 3s 采一次。把累计量放在两边都能读的一张表里，比「把 60s 窗口
//! 塞进 3s 快照」简单，也不会因为两次采样之间没有新窗口而丢数。
//!
//! 计数器随进程重启归零（与 `agent_uplink_metrics_failed_total` 等一致）。

use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock};

use super::record::Direction;
use super::{FlowPlane, WatchedIface};

/// 一个已 flush 窗口带来的流量：`(ifindex, direction, bytes)`。
pub(crate) type WindowTraffic = (u32, Direction, u64);

/// 按 `(网卡名, 方向)` 把一批窗口聚合成 `(device, received_bytes, transmitted_bytes)`。
///
/// `ifindex` 不在 `watched` 里的流量**不计**：没有 `device` 就没法进序列 ——
/// 这与记录侧「找不到网卡就丢」同一口径（且调用方已经为它记过 `lost_records`）。
/// 同一网卡在两个方向上各自求和；返回按网卡名升序，便于稳定输出。
pub(crate) fn sum_windows(
    windows: &[WindowTraffic],
    watched: &[WatchedIface],
) -> Vec<(String, u64, u64)> {
    let mut by_device: BTreeMap<&str, (u64, u64)> = BTreeMap::new();
    for &(ifindex, direction, bytes) in windows {
        let Some(iface) = watched.iter().find(|iface| iface.ifindex == ifindex) else {
            continue;
        };
        let entry = by_device.entry(iface.name.as_str()).or_insert((0, 0));
        match direction {
            Direction::In => entry.0 = entry.0.saturating_add(bytes),
            Direction::Out => entry.1 = entry.1.saturating_add(bytes),
        }
    }
    by_device
        .into_iter()
        .map(|(device, (received, transmitted))| (device.to_string(), received, transmitted))
        .collect()
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct DeviceTotals {
    received_bytes: u64,
    transmitted_bytes: u64,
}

/// 累计状态机（不碰全局）：便于把「没在采不导出 / 热插拔裁剪 / 饱和累加」单独测出来。
///
/// 按**面**分账：公网面 → `host.net.internet_*`，全流量面 → `host.net.interface_*`。
/// 同一张网卡在两个面的数字本来就不一样，混成一份序列等于把两种口径相加。
#[derive(Debug, Default)]
pub(crate) struct TrafficRegistry {
    collecting: bool,
    devices: [BTreeMap<String, DeviceTotals>; 2],
}

impl TrafficRegistry {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// 采集器是否在跑。不在跑时 [`Self::snapshot`] 返回空。
    pub(crate) fn set_collecting(&mut self, collecting: bool) {
        self.collecting = collecting;
    }

    /// 把一批已观测流量并进某个面的累计（单调、饱和）。
    pub(crate) fn record(&mut self, plane: FlowPlane, deltas: &[(String, u64, u64)]) {
        let devices = &mut self.devices[plane.index() as usize];
        for (device, received, transmitted) in deltas {
            let entry = devices.entry(device.clone()).or_default();
            entry.received_bytes = entry.received_bytes.saturating_add(*received);
            entry.transmitted_bytes = entry.transmitted_bytes.saturating_add(*transmitted);
        }
    }

    /// 只保留当前被观测的网卡（两个面都要裁）。
    ///
    /// 热插拔后旧网卡的累计不再增长；如果还继续导出，`rate()` 会把它读成 0 带宽。
    /// 重新插回时从 0 重新累计（计数器重置，与进程重启同语义）。
    pub(crate) fn retain(&mut self, names: &[&str]) {
        for devices in &mut self.devices {
            devices.retain(|device, _| names.contains(&device.as_str()));
        }
    }

    /// 某个面当前的累计快照（按网卡名升序）。
    ///
    /// 空 = 没有可上报的读数：该面没在采 / 采集器没在跑 / 窗口未 settle，
    /// 调用方据此**不发**指标（不补 0，也不重发冻结值）。
    pub(crate) fn snapshot(&self, plane: FlowPlane) -> Vec<(String, u64, u64)> {
        if !self.collecting {
            return Vec::new();
        }
        self.devices[plane.index() as usize]
            .iter()
            .map(|(device, totals)| {
                (
                    device.clone(),
                    totals.received_bytes,
                    totals.transmitted_bytes,
                )
            })
            .collect()
    }
}

static REGISTRY: OnceLock<Mutex<TrafficRegistry>> = OnceLock::new();

fn registry() -> &'static Mutex<TrafficRegistry> {
    REGISTRY.get_or_init(|| Mutex::new(TrafficRegistry::new()))
}

/// 记录采集器当前是否在跑（由流采集每拍更新）。
pub(crate) fn set_collecting(collecting: bool) {
    registry()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .set_collecting(collecting);
}

/// 把一批已观测流量并进某个面的进程内累计（单调、饱和）。
pub(crate) fn record(plane: FlowPlane, deltas: &[(String, u64, u64)]) {
    if deltas.is_empty() {
        return;
    }
    registry()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .record(plane, deltas);
}

/// 只保留当前被观测的网卡（热插拔后旧网卡的累计不再导出）。
pub(crate) fn retain(devices: &[&str]) {
    registry()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .retain(devices);
}

/// 某个面当前的累计快照（按网卡名升序）；采集器没在跑时为空。
pub(crate) fn snapshot(plane: FlowPlane) -> Vec<(String, u64, u64)> {
    registry()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .snapshot(plane)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn iface(name: &str, ifindex: u32) -> WatchedIface {
        WatchedIface {
            name: name.to_string(),
            ifindex,
            mac: None,
            addrs: Vec::new(),
            planes: crate::telemetry::flows::FlowPlane::Internet.bit(),
        }
    }

    #[test]
    fn windows_are_summed_per_device_and_direction() {
        let watched = vec![iface("eth0", 2)];
        let windows = [
            (2, Direction::In, 100),
            (2, Direction::In, 50),
            (2, Direction::Out, 300),
            (2, Direction::Out, 7),
        ];
        assert_eq!(
            sum_windows(&windows, &watched),
            vec![("eth0".to_string(), 150, 307)]
        );
    }

    #[test]
    fn devices_are_kept_apart_and_sorted_by_name() {
        let watched = vec![iface("eth1", 3), iface("eth0", 2)];
        let windows = [
            (3, Direction::In, 10),
            (2, Direction::Out, 20),
            (2, Direction::In, 1),
        ];
        assert_eq!(
            sum_windows(&windows, &watched),
            vec![("eth0".to_string(), 1, 20), ("eth1".to_string(), 10, 0),]
        );
    }

    /// 拿不到网卡名（ifindex 不在 `watched`）的流量不能计入任何序列：
    /// 记到一个「unknown」桶里会让总量对得上、逐设备对不上，更难查。
    #[test]
    fn windows_without_a_watched_interface_are_skipped() {
        let watched = vec![iface("eth0", 2)];
        let windows = [(2, Direction::In, 5), (99, Direction::In, 1000)];
        assert_eq!(
            sum_windows(&windows, &watched),
            vec![("eth0".to_string(), 5, 0)]
        );
    }

    #[test]
    fn no_windows_means_no_devices() {
        assert!(sum_windows(&[], &[iface("eth0", 2)]).is_empty());
    }

    /// 采集没在跑时快照必须为空：否则指标层会把**冻结的**计数器每 15s 重发一遍，
    /// `rate()` 读出 0，页面显示「没有互联网流量」—— 而真相是「没在采」。
    #[test]
    fn a_stopped_collector_publishes_nothing() {
        let mut registry = TrafficRegistry::new();
        registry.record(FlowPlane::Internet, &[("eth0".to_string(), 100, 200)]);

        registry.set_collecting(false);
        assert!(registry.snapshot(FlowPlane::Internet).is_empty());

        registry.set_collecting(true);
        assert_eq!(
            registry.snapshot(FlowPlane::Internet),
            vec![("eth0".to_string(), 100, 200)]
        );
    }

    #[test]
    fn recording_accumulates_per_device() {
        let mut registry = TrafficRegistry::new();
        registry.set_collecting(true);
        registry.record(FlowPlane::Internet, &[("eth0".to_string(), 100, 200)]);
        registry.record(
            FlowPlane::Internet,
            &[("eth0".to_string(), 5, 7), ("eth1".to_string(), 0, 9)],
        );
        assert_eq!(
            registry.snapshot(FlowPlane::Internet),
            vec![("eth0".to_string(), 105, 207), ("eth1".to_string(), 0, 9),]
        );
    }

    /// 两个面各计各的：同一张网卡在两个面的数字本来就不同（口径不同），不能相加。
    #[test]
    fn planes_accumulate_separately() {
        let mut registry = TrafficRegistry::new();
        registry.set_collecting(true);
        // 没采过的面一开始是空的，不补 0。
        assert!(registry.snapshot(FlowPlane::Full).is_empty());

        registry.record(FlowPlane::Internet, &[("eth0".to_string(), 100, 200)]);
        registry.record(FlowPlane::Full, &[("eth0".to_string(), 900, 1000)]);
        assert_eq!(
            registry.snapshot(FlowPlane::Internet),
            vec![("eth0".to_string(), 100, 200)]
        );
        assert_eq!(
            registry.snapshot(FlowPlane::Full),
            vec![("eth0".to_string(), 900, 1000)]
        );
        // 热插拔裁剪对两个面都生效。
        registry.retain(&["eth9"]);
        assert!(registry.snapshot(FlowPlane::Internet).is_empty());
        assert!(registry.snapshot(FlowPlane::Full).is_empty());
    }

    #[test]
    fn accumulation_saturates_instead_of_wrapping() {
        let mut registry = TrafficRegistry::new();
        registry.set_collecting(true);
        registry.record(
            FlowPlane::Internet,
            &[("eth0".to_string(), u64::MAX, u64::MAX)],
        );
        registry.record(FlowPlane::Internet, &[("eth0".to_string(), 10, 10)]);
        assert_eq!(
            registry.snapshot(FlowPlane::Internet),
            vec![("eth0".to_string(), u64::MAX, u64::MAX)]
        );
    }

    /// 网卡拔掉后它的累计不再增长；继续导出会被 `rate()` 读成 0 带宽。
    #[test]
    fn devices_that_stop_being_watched_are_dropped() {
        let mut registry = TrafficRegistry::new();
        registry.set_collecting(true);
        registry.record(
            FlowPlane::Internet,
            &[("eth0".to_string(), 100, 200), ("eth1".to_string(), 1, 2)],
        );
        registry.retain(&["eth0"]);
        assert_eq!(
            registry.snapshot(FlowPlane::Internet),
            vec![("eth0".to_string(), 100, 200)]
        );
    }
}

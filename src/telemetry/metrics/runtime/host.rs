//! 主机域采集：CPU、负载、内存、磁盘容量、逐挂载点文件系统、块设备 I/O（含 IOPS）、
//! 互联网出入流量累计。
//!
//! 只产出 `fact_key`（单位中立），指标名/单位/类型由 `wist-metrics` 注册表决定。

use std::collections::HashSet;
#[cfg(any(target_os = "linux", target_os = "windows", test))]
use std::collections::{BTreeMap, VecDeque};
#[cfg(target_os = "linux")]
use std::fs;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::path::Path;
#[cfg(any(target_os = "linux", target_os = "windows"))]
use std::sync::{Mutex, OnceLock};
#[cfg(any(target_os = "linux", target_os = "windows", test))]
use std::time::Duration;
use std::time::Instant;

use sysinfo::{DiskKind, Disks, System};
use wist_contracts::discovery::StringKeyValue;

use super::super::cpu;
use super::push_fact_if_absent;
use super::{MetricsCollectionTargetSample, MetricsLabeledFact};

pub(super) struct HostRuntimeFacts {
    pub(super) facts: Vec<StringKeyValue>,
    pub(super) labeled_facts: Vec<MetricsLabeledFact>,
}

pub(super) fn collect_host_runtime_facts(
    _sample_targets: &[MetricsCollectionTargetSample],
) -> HostRuntimeFacts {
    let mut facts = Vec::new();
    let mut labeled_facts = Vec::new();

    // CPU：逐核逐 mode 的累计秒（权威源）。
    let cpu_times = cpu::host_cpu_times();
    for time in &cpu_times {
        labeled_facts.push(MetricsLabeledFact {
            key: "host.cpu.seconds".to_string(),
            value: format!("{:.3}", time.seconds),
            labels: vec![
                StringKeyValue::new("cpu", time.cpu.clone()),
                StringKeyValue::new("mode", time.mode),
            ],
        });
    }
    // 整机使用率（0–1）：窗口内 idle 增量 / (经过时间 × 核数)，再取 `1 -`。
    // 首轮 / 计数器回退 / 核数变化时不出值（见 `cpu::CpuUsageWindow`）。
    if let Some(ratio) = cpu::usage_ratio(Instant::now(), &cpu_times) {
        push_fact_if_absent(
            &mut facts,
            StringKeyValue::new("host.cpu.usage_ratio", ratio.to_string()),
        );
    }

    // 负载均值只有 unix 语义。Windows 没有这个内核概念，sysinfo 会**恒返回 0**——
    // 把 0 发上去比不发更糟：网关侧会把一台满载的 Windows 机器读成"完全空载"。
    #[cfg(unix)]
    {
        let loadavg = System::load_average();
        for (key, value) in [
            ("host.loadavg.1m", loadavg.one),
            ("host.loadavg.5m", loadavg.five),
            ("host.loadavg.15m", loadavg.fifteen),
        ] {
            push_fact_if_absent(&mut facts, StringKeyValue::new(key, value.to_string()));
        }
    }

    let uptime = System::uptime();
    push_fact_if_absent(
        &mut facts,
        StringKeyValue::new("host.uptime.seconds", uptime.to_string()),
    );

    let mut system = System::new();
    system.refresh_memory();
    let total_memory = system.total_memory();
    let available_memory = system.available_memory();
    push_fact_if_absent(
        &mut facts,
        StringKeyValue::new("host.memory.total_bytes", total_memory.to_string()),
    );
    push_fact_if_absent(
        &mut facts,
        StringKeyValue::new("host.memory.available_bytes", available_memory.to_string()),
    );
    // 总量未知时不发比例：算出 0% 会伪造一个「内存很空」的读数。
    if let Some(ratio) = memory_usage_ratio(total_memory, available_memory) {
        push_fact_if_absent(
            &mut facts,
            StringKeyValue::new("host.memory.usage_ratio", ratio.to_string()),
        );
    }
    // swap 总量为 0 表示未配置交换分区（或平台拿不到）：两者都不发，避免伪造 0。
    let swap_total = system.total_swap();
    if swap_total > 0 {
        push_fact_if_absent(
            &mut facts,
            StringKeyValue::new("host.memory.swap_total_bytes", swap_total.to_string()),
        );
        push_fact_if_absent(
            &mut facts,
            StringKeyValue::new(
                "host.memory.swap_free_bytes",
                system.free_swap().to_string(),
            ),
        );
    }

    let disks = Disks::new_with_refreshed_list();
    collect_host_disk_usage(&disks, &mut facts);
    collect_host_filesystem_usage(&disks, &mut labeled_facts);
    collect_disk_io(&disks, &mut labeled_facts);
    collect_internet_traffic_facts(&mut labeled_facts);
    collect_network_nic_facts(&mut labeled_facts);
    collect_host_info(&mut labeled_facts);

    HostRuntimeFacts {
        facts,
        labeled_facts,
    }
}

/// 主机身份：一条 `system_host_info` 序列（值恒为 1），承载「这是哪台机器」。
///
/// 为什么不把这些字段贴到每条测量序列上：主机名会改、IP 会随 DHCP/迁移变、内核会升级。
/// 平铺会让全部 `system_*` 序列在变化时断成两段；集中在 info 指标上，变化只替换这一条。
fn collect_host_info(labeled_facts: &mut Vec<MetricsLabeledFact>) {
    let mut labels = Vec::new();

    let host_name = crate::discovery::host::default_host_name();
    if !host_name.trim().is_empty() {
        labels.push(StringKeyValue::new("host_name", host_name));
    }
    if let Some(ip) = primary_host_ip() {
        labels.push(StringKeyValue::new("host_ip", ip));
    }
    labels.push(StringKeyValue::new("os", std::env::consts::OS));
    labels.push(StringKeyValue::new("arch", std::env::consts::ARCH));
    if let Some(kernel) = System::kernel_version()
        && !kernel.trim().is_empty()
    {
        labels.push(StringKeyValue::new("kernel", kernel));
    }

    labeled_facts.push(MetricsLabeledFact {
        key: "host.info".to_string(),
        value: "1".to_string(),
        labels,
    });
}

/// 主 IP：优先「到平台的源地址」，其次默认路由口，最后字典序（跳过虚拟网卡）。
///
/// 一台主机天然有多个地址（物理网卡 / 容器网桥 / VPN / 虚拟化），没有一个天然是「唯一」的。
/// 对平台来说唯一有意义的定义是「平台到达这台主机时用的那个源地址」—— 所以先按控制面
/// endpoint 做一次**零报文**的路由探测（UDP connect 不发包，只让内核按路由表选源地址）。
pub(crate) fn primary_host_ip() -> Option<String> {
    choose_primary_host_ip(
        super::platform_endpoint().and_then(platform_source_ip),
        crate::discovery::network::host_addresses(),
    )
}

/// 纯函数：三种来源的优先级（拆出来是为了能用合成数据单测）。
fn choose_primary_host_ip(
    platform_ip: Option<String>,
    addresses: Vec<crate::discovery::network::HostAddress>,
) -> Option<String> {
    // 1) 内核按路由表给出的「去平台」源地址：最贴近「平台眼里的这台机器」。
    if let Some(ip) = platform_ip {
        return Some(ip);
    }

    // 同优先级内保持确定性：按 (接口名, 地址) 排序，不依赖枚举顺序。
    fn first_by_name(items: Vec<&crate::discovery::network::HostAddress>) -> Option<String> {
        let mut items = items;
        items.sort_by(|left, right| {
            left.iface
                .cmp(&right.iface)
                .then_with(|| left.ip.cmp(&right.ip))
        });
        items.first().map(|address| address.ip.clone())
    }

    // 2) 默认路由口（Linux `/proc/net/route` 已经解析出来并挂在地址上）。
    let default_route: Vec<_> = addresses
        .iter()
        .filter(|address| address.default_route)
        .collect();
    if let Some(ip) = first_by_name(default_route) {
        return Some(ip);
    }

    // 3) 兜底：字典序，跳过容器网桥 / veth / VPN / 虚拟化接口。
    let physical: Vec<_> = addresses
        .iter()
        .filter(|address| !crate::discovery::network::is_virtual_interface(&address.iface))
        .collect();
    if let Some(ip) = first_by_name(physical) {
        return Some(ip);
    }

    // 4) 只剩虚拟网卡（例如容器里只有 eth0/veth）：宁可给个地址，也不要空着。
    first_by_name(addresses.iter().collect())
}

/// 控制面 endpoint → 内核按路由表选出的本地源 IPv4（**不发包**）。
///
/// `UdpSocket::connect` 在 UDP 上只设对端、不做握手；取到的 `local_addr` 就是
/// 内核去往该地址时会给包用的源地址。拿不到（没配置 / 解析失败 / 无路由 / 选到回环）→ `None`，
/// 由调用方走默认路由兜底。
fn platform_source_ip(endpoint: &str) -> Option<String> {
    let authority = endpoint_authority(endpoint)?;
    // `host_ip` 的契约是 IPv4：优先 v4；只有 v6 时不给（不写一条 v6 的 host_ip）。
    let target = authority
        .to_socket_addrs()
        .ok()?
        .find(|address| address.is_ipv4())?;
    let socket = UdpSocket::bind(SocketAddr::from(([0, 0, 0, 0], 0))).ok()?;
    socket.connect(target).ok()?;
    match socket.local_addr().ok()?.ip() {
        IpAddr::V4(ip) if !ip.is_loopback() && !ip.is_unspecified() && !ip.is_link_local() => {
            Some(ip.to_string())
        }
        _ => None,
    }
}

/// `https://host:3100/api` → `host:3100`；没写端口时按 scheme 补（`http`→80，其余→443）。
fn endpoint_authority(endpoint: &str) -> Option<String> {
    let endpoint = endpoint.trim();
    if endpoint.is_empty() {
        return None;
    }
    let (scheme, rest) = match endpoint.split_once("://") {
        Some((scheme, rest)) => (scheme.to_ascii_lowercase(), rest),
        None => (String::new(), endpoint),
    };
    let authority = rest.split('/').next()?.trim();
    if authority.is_empty() {
        return None;
    }
    // IPv6 字面量必须带端口（`[::1]:443`），原样交给 `to_socket_addrs`。
    if authority.starts_with('[') {
        return Some(authority.to_string());
    }
    let has_port = authority
        .rsplit_once(':')
        .is_some_and(|(_, port)| port.parse::<u16>().is_ok());
    if has_port {
        return Some(authority.to_string());
    }
    Some(format!(
        "{authority}:{}",
        if scheme == "http" { 80 } else { 443 }
    ))
}

#[cfg(windows)]
mod windows_disks {
    use std::collections::HashSet;
    use std::mem::size_of_val;
    use std::ptr;

    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_READ_ATTRIBUTES, FILE_SHARE_READ,
        FILE_SHARE_WRITE, GetDiskFreeSpaceExW, GetDriveTypeW, GetLogicalDrives,
        GetVolumeInformationW, GetVolumeNameForVolumeMountPointW, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::{
        DEVICE_SEEK_PENALTY_DESCRIPTOR, DISK_PERFORMANCE, IOCTL_DISK_PERFORMANCE,
        IOCTL_STORAGE_GET_DEVICE_NUMBER, IOCTL_STORAGE_QUERY_PROPERTY, PropertyStandardQuery,
        STORAGE_DEVICE_NUMBER, STORAGE_PROPERTY_QUERY, StorageDeviceSeekPenaltyProperty,
    };

    use super::{StringKeyValue, push_disk_capacity_facts, push_fact_if_absent};

    const DRIVE_FIXED: u32 = 3;

    /// 一个固定盘卷的元数据与容量快照。
    ///
    /// 同一份枚举同时供主机指标（`host.filesystem.*`）与 `investigate disk` 使用；
    /// 两边不能再各自维护一套「Windows 有哪些卷」的判断。
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(super) struct WindowsVolume {
        pub letter: char,
        pub mount: String,
        pub device: String,
        pub file_system: String,
        pub disk_kind: &'static str,
        /// 承载这个卷的物理盘号；拿不到时不做块设备 I/O 归属。
        pub physical_drive: Option<u32>,
        pub total_space: u64,
        pub available_space: u64,
    }

    /// `IOCTL_DISK_PERFORMANCE` 的累计读数（已换算为统一口径）。
    #[derive(Debug, Clone, Copy, PartialEq)]
    pub(super) struct DiskPerformance {
        pub reads: u64,
        pub read_bytes: u64,
        pub writes: u64,
        pub written_bytes: u64,
        /// `ReadTime + WriteTime`（100ns → 秒）；Windows 没有 Linux `io_ticks` 的直接等价。
        pub io_seconds: f64,
    }

    fn system_drive() -> String {
        std::env::var("SystemDrive")
            .ok()
            .map(|value| value.trim_end_matches('\\').to_ascii_uppercase())
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| "C:".to_string())
    }

    fn system_mount() -> String {
        format!("{}\\", system_drive())
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn wide_to_string(buffer: &[u16]) -> String {
        let end = buffer
            .iter()
            .position(|unit| *unit == 0)
            .unwrap_or(buffer.len());
        String::from_utf16_lossy(&buffer[..end])
    }

    fn volume_information(root: &[u16]) -> (String, String) {
        let mut serial: u32 = 0;
        let mut file_system_buffer = [0u16; 261];
        // SAFETY: `root` 是 NUL 结尾的卷根路径；文件系统缓冲区在栈上且长度匹配。
        let ok = unsafe {
            GetVolumeInformationW(
                root.as_ptr(),
                ptr::null_mut(),
                0,
                &mut serial,
                ptr::null_mut(),
                ptr::null_mut(),
                file_system_buffer.as_mut_ptr(),
                file_system_buffer.len() as u32,
            )
        };
        let file_system = if ok != 0 {
            wide_to_string(&file_system_buffer)
        } else {
            String::new()
        };

        let mut volume_name_buffer = [0u16; 1024];
        // SAFETY: 输入是 NUL 结尾的驱动器根路径，输出缓冲区由本函数独占且长度正确。
        let ok = unsafe {
            GetVolumeNameForVolumeMountPointW(
                root.as_ptr(),
                volume_name_buffer.as_mut_ptr(),
                volume_name_buffer.len() as u32,
            )
        };
        let device = if ok != 0 {
            wide_to_string(&volume_name_buffer)
                .trim_end_matches('\\')
                .to_string()
        } else {
            format!("serial-{serial:08X}")
        };
        (device, file_system)
    }

    /// 通过 `IOCTL_STORAGE_QUERY_PROPERTY(StorageDeviceSeekPenaltyProperty)` 判断介质。
    /// 打不开卷或查询失败就返回 `unknown`，不凭盘符/名称猜。
    fn disk_kind(letter: char) -> &'static str {
        let device = wide(&format!("\\\\.\\{letter}:"));
        // SAFETY: 设备路径以 NUL 结尾；安全属性/模板句柄允许为空。
        let handle = unsafe {
            CreateFileW(
                device.as_ptr(),
                FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                ptr::null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return "unknown";
        }

        let query = STORAGE_PROPERTY_QUERY {
            PropertyId: StorageDeviceSeekPenaltyProperty,
            QueryType: PropertyStandardQuery,
            AdditionalParameters: [0],
        };
        let mut descriptor = DEVICE_SEEK_PENALTY_DESCRIPTOR::default();
        let mut returned: u32 = 0;
        // SAFETY: 两个指针分别指向栈上的只读查询和可写的描述符缓冲区。
        let ok = unsafe {
            DeviceIoControl(
                handle,
                IOCTL_STORAGE_QUERY_PROPERTY,
                &query as *const _ as *const _,
                size_of_val(&query) as u32,
                &mut descriptor as *mut _ as *mut _,
                size_of_val(&descriptor) as u32,
                &mut returned,
                ptr::null_mut(),
            )
        };
        // SAFETY: `handle` 是 `CreateFileW` 返回的有效句柄，且只在此处关闭一次。
        unsafe {
            CloseHandle(handle);
        }
        if ok == 0 {
            return "unknown";
        }
        if descriptor.IncursSeekPenalty {
            "hdd"
        } else {
            "ssd"
        }
    }

    /// 卷所在的物理盘号（`IOCTL_STORAGE_GET_DEVICE_NUMBER`）。
    /// 用固定盘符反查整盘，后续只按物理盘号取一次性能计数，分区/多盘符不会重复计数。
    fn physical_drive(letter: char) -> Option<u32> {
        let device = wide(&format!("\\\\.\\{letter}:"));
        // SAFETY: 路径以 NUL 结尾；只读属性访问不要求管理员。
        let handle = unsafe {
            CreateFileW(
                device.as_ptr(),
                FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                ptr::null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return None;
        }
        let mut number = STORAGE_DEVICE_NUMBER::default();
        let mut returned: u32 = 0;
        // SAFETY: `handle` 有效；输出缓冲区是栈上的 `STORAGE_DEVICE_NUMBER`。
        let ok = unsafe {
            DeviceIoControl(
                handle,
                IOCTL_STORAGE_GET_DEVICE_NUMBER,
                ptr::null(),
                0,
                &mut number as *mut _ as *mut _,
                size_of_val(&number) as u32,
                &mut returned,
                ptr::null_mut(),
            )
        };
        // SAFETY: `handle` 是上面成功打开的有效句柄，只关闭一次。
        unsafe {
            CloseHandle(handle);
        }
        (ok != 0).then_some(number.DeviceNumber)
    }

    /// 读一块整盘的 `IOCTL_DISK_PERFORMANCE` 累计值。
    ///
    /// `ReadTime` / `WriteTime` 的单位是 100ns；这里把两者之和换算成秒作为
    /// `host.disk.io_time_seconds`。Windows 没有 `/proc/diskstats` 的 `io_ticks`
    /// 直接等价字段：这里不是“把 io_ticks 改名”，README/指标文档里写明了口径差异。
    pub(super) fn disk_performance(number: u32) -> Option<DiskPerformance> {
        let device = wide(&format!("\\\\.\\PhysicalDrive{number}"));
        // SAFETY: 设备路径以 NUL 结尾；只读属性访问即可查询性能计数。
        let handle = unsafe {
            CreateFileW(
                device.as_ptr(),
                FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                ptr::null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return None;
        }
        let mut performance = DISK_PERFORMANCE::default();
        let mut returned: u32 = 0;
        // SAFETY: `handle` 有效；输出缓冲区是栈上的 `DISK_PERFORMANCE`。
        let ok = unsafe {
            DeviceIoControl(
                handle,
                IOCTL_DISK_PERFORMANCE,
                ptr::null(),
                0,
                &mut performance as *mut _ as *mut _,
                size_of_val(&performance) as u32,
                &mut returned,
                ptr::null_mut(),
            )
        };
        // SAFETY: `handle` 是上面成功打开的有效句柄，只关闭一次。
        unsafe {
            CloseHandle(handle);
        }
        if ok == 0 {
            return None;
        }
        let read_time = performance.ReadTime.max(0);
        let write_time = performance.WriteTime.max(0);
        Some(DiskPerformance {
            reads: performance.ReadCount as u64,
            read_bytes: performance.BytesRead.max(0) as u64,
            writes: performance.WriteCount as u64,
            written_bytes: performance.BytesWritten.max(0) as u64,
            io_seconds: (read_time.saturating_add(write_time) as f64) / 10_000_000.0,
        })
    }

    /// 枚举所有**固定盘**的卷级信息（系统盘排在最前）。
    pub(super) fn fixed_volumes() -> Vec<WindowsVolume> {
        // SAFETY: 无参数的位掩码查询。
        let mask = unsafe { GetLogicalDrives() };
        if mask == 0 {
            return Vec::new();
        }

        let mut volumes = Vec::new();
        for index in 0..26u32 {
            if mask & (1 << index) == 0 {
                continue;
            }
            let letter = (b'A' + index as u8) as char;
            let root = format!("{letter}:\\");
            let wide_root = wide(&root);
            // SAFETY: `wide_root` 是以 NUL 结尾的驱动器根路径。
            let drive_type = unsafe { GetDriveTypeW(wide_root.as_ptr()) };
            if drive_type != DRIVE_FIXED {
                continue;
            }
            let Some((total, available)) = free_space(&wide_root) else {
                continue;
            };
            if total == 0 {
                continue;
            }
            let (device, file_system) = volume_information(&wide_root);
            volumes.push(WindowsVolume {
                letter,
                mount: root,
                device,
                file_system,
                disk_kind: disk_kind(letter),
                physical_drive: physical_drive(letter),
                total_space: total,
                available_space: available,
            });
        }

        let system_mount = system_mount();
        volumes.sort_by(|left, right| {
            let left_system = left.mount.eq_ignore_ascii_case(&system_mount);
            let right_system = right.mount.eq_ignore_ascii_case(&system_mount);
            right_system
                .cmp(&left_system)
                .then_with(|| left.letter.cmp(&right.letter))
        });
        dedupe_volumes(volumes)
    }

    /// 同一卷被 `subst`/重复盘符映射时只保留一条：逐卷指标与调查不能重复计数。
    /// GUID/有效序列号是卷身份；两者都拿不到时才退回盘符，避免把未知卷误合并。
    fn volume_dedupe_key(volume: &WindowsVolume) -> String {
        if volume.device.starts_with(r"\\?\Volume{")
            || (volume.device.starts_with("serial-") && volume.device != "serial-00000000")
        {
            volume.device.clone()
        } else {
            format!("mount:{}", volume.mount)
        }
    }

    fn dedupe_volumes(volumes: Vec<WindowsVolume>) -> Vec<WindowsVolume> {
        let mut seen = HashSet::new();
        volumes
            .into_iter()
            .filter(|volume| seen.insert(volume_dedupe_key(volume)))
            .collect()
    }

    /// 给调查面用：与主机指标共用同一份固定盘枚举与字段口径。
    pub(super) fn list_filesystems() -> Vec<super::LocalFilesystem> {
        fixed_volumes()
            .into_iter()
            .map(|volume| super::LocalFilesystem {
                mount: volume.mount,
                device: volume.device,
                file_system: volume.file_system,
                disk_kind: volume.disk_kind,
                total_space: volume.total_space,
                available_space: volume.available_space,
            })
            .collect()
    }

    /// 枚举逻辑驱动器并回报容量。
    ///
    /// 只认**固定盘**（`DRIVE_FIXED`）：
    /// * 网络映射盘会让"容量"变成远端共享的容量，算进主机容量会直接误导容量告警；
    /// * 光驱 / RAM 盘同理跳过；
    /// * 可移动盘（U 盘）不纳入主机容量——它随时插拔，会把 `data` 的容量和告警搅成噪声。
    pub(super) fn collect(facts: &mut Vec<StringKeyValue>) {
        let volumes: Vec<(char, u64, u64)> = fixed_volumes()
            .iter()
            .map(|volume| (volume.letter, volume.total_space, volume.available_space))
            .collect();

        let summary = summarize(&volumes, &system_drive());
        if let Some((total, available)) = summary.system {
            push_disk_capacity_facts(facts, "system", total, available);
        }
        if summary.data_volumes > 0 {
            push_disk_capacity_facts(facts, "data", summary.data_total, summary.data_available);
            push_fact_if_absent(
                facts,
                StringKeyValue::new("host.disk.data.volumes", summary.data_volumes.to_string()),
            );
        }
    }

    /// 按"系统盘 / 其余固定盘"两个角色汇总卷容量。纯函数，便于单测。
    #[derive(Debug, Default, PartialEq, Eq)]
    struct VolumeSummary {
        system: Option<(u64, u64)>,
        data_total: u64,
        data_available: u64,
        data_volumes: usize,
    }

    fn summarize(volumes: &[(char, u64, u64)], system_drive: &str) -> VolumeSummary {
        let mut summary = VolumeSummary::default();
        for (letter, total, available) in volumes {
            if format!("{letter}:").eq_ignore_ascii_case(system_drive) {
                // 同一盘符不该出现两次；真出现也以第一条为准，避免重复计数。
                if summary.system.is_none() {
                    summary.system = Some((*total, *available));
                }
                continue;
            }
            summary.data_total = summary.data_total.saturating_add(*total);
            summary.data_available = summary.data_available.saturating_add(*available);
            summary.data_volumes += 1;
        }
        summary
    }

    fn free_space(root: &[u16]) -> Option<(u64, u64)> {
        let mut available_to_caller: u64 = 0;
        let mut total: u64 = 0;
        let mut free: u64 = 0;
        // SAFETY: 三个输出指针都指向本栈上的 u64。
        let ok = unsafe {
            GetDiskFreeSpaceExW(
                root.as_ptr(),
                &mut available_to_caller,
                &mut total,
                &mut free,
            )
        };
        (ok != 0).then_some((total, free))
    }

    #[cfg(test)]
    mod tests {
        use std::collections::HashSet;

        use super::{
            DRIVE_FIXED, GetDriveTypeW, WindowsVolume, dedupe_volumes, disk_performance,
            fixed_volumes, list_filesystems, summarize, system_drive, wide,
        };

        #[test]
        fn system_volume_is_split_out_and_the_rest_aggregated() {
            let volumes = [('C', 200, 80), ('D', 500, 100), ('E', 300, 300)];
            let summary = summarize(&volumes, "C:");
            assert_eq!(summary.system, Some((200, 80)));
            assert_eq!(summary.data_total, 800);
            assert_eq!(summary.data_available, 400);
            assert_eq!(summary.data_volumes, 2);
        }

        #[test]
        fn system_drive_match_is_case_insensitive() {
            let summary = summarize(&[('C', 10, 5)], "c:");
            assert_eq!(summary.system, Some((10, 5)));
            assert_eq!(summary.data_volumes, 0);
        }

        #[test]
        fn unknown_system_drive_leaves_system_facts_empty() {
            // `SystemDrive` 指向一个不存在的盘符时**不能**猜：宁可不报 system，
            // 也不要把某个数据盘当成系统盘（那会让容量告警指向错误的盘）。
            let summary = summarize(&[('D', 100, 50)], "C:");
            assert_eq!(summary.system, None);
            assert_eq!(summary.data_volumes, 1);
        }

        #[test]
        fn empty_inventory_reports_nothing() {
            assert_eq!(summarize(&[], "C:"), super::VolumeSummary::default());
        }

        #[test]
        fn fixed_volumes_include_the_system_drive_with_identity() {
            let volumes = fixed_volumes();
            assert!(!volumes.is_empty(), "Windows 至少应枚举到固定盘");
            let system_mount = format!("{}\\", system_drive());
            let system = volumes
                .iter()
                .find(|volume| volume.mount.eq_ignore_ascii_case(&system_mount))
                .unwrap_or_else(|| panic!("缺少系统盘 {system_mount}: {volumes:?}"));
            assert!(!system.file_system.is_empty(), "应能读到文件系统类型");
            assert!(!system.device.is_empty(), "应能读到卷 GUID 或序列号");
            assert!(matches!(system.disk_kind, "ssd" | "hdd" | "unknown"));
            assert!(system.total_space > 0);
            assert!(system.available_space <= system.total_space);
        }

        #[test]
        fn list_filesystems_exposes_fixed_volumes_to_investigation() {
            let filesystems = list_filesystems();
            assert!(!filesystems.is_empty());
            assert!(
                filesystems.iter().all(|fs| fs.mount.ends_with('\\')),
                "Windows 挂载点应是盘符根路径: {filesystems:?}"
            );
        }

        #[test]
        fn duplicate_volume_identity_is_counted_once() {
            let volume = |letter: char, device: &str| WindowsVolume {
                letter,
                mount: format!("{letter}:\\"),
                device: device.to_string(),
                file_system: "NTFS".to_string(),
                disk_kind: "ssd",
                physical_drive: None,
                total_space: 100,
                available_space: 50,
            };
            let volumes = dedupe_volumes(vec![
                volume('C', r"\\?\Volume{00000000-0000-0000-0000-000000000001}"),
                volume('D', r"\\?\Volume{00000000-0000-0000-0000-000000000001}"),
                volume('E', "serial-00000002"),
                volume('F', "serial-00000000"),
                volume('G', "serial-00000000"),
            ]);
            assert_eq!(
                volumes
                    .iter()
                    .map(|volume| volume.letter)
                    .collect::<Vec<_>>(),
                vec!['C', 'E', 'F', 'G'],
                "同一 GUID/有效序列号只算一次；未知序列号不能误合并"
            );
        }

        #[test]
        fn fixed_volumes_identify_their_physical_drive() {
            let volumes = fixed_volumes();
            let with_drive = volumes
                .iter()
                .filter_map(|volume| volume.physical_drive)
                .collect::<HashSet<_>>();
            assert!(
                !with_drive.is_empty(),
                "固定盘应能反查到 PhysicalDrive 编号: {volumes:?}"
            );
        }

        #[test]
        fn fixed_volume_enumeration_only_returns_fixed_drives() {
            let volumes = fixed_volumes();
            assert!(!volumes.is_empty());
            for volume in &volumes {
                let root = wide(&volume.mount);
                // SAFETY: `root` 是 NUL 结尾的驱动器根路径。
                let drive_type = unsafe { GetDriveTypeW(root.as_ptr()) };
                assert_eq!(
                    drive_type, DRIVE_FIXED,
                    "{} 不是固定盘，不应进入逐卷指标",
                    volume.mount
                );
            }
        }

        #[test]
        fn disk_performance_reads_cumulative_counters() {
            let volumes = fixed_volumes();
            let number = volumes
                .iter()
                .find_map(|volume| volume.physical_drive)
                .expect("固定盘应能反查到物理盘号");
            let performance = disk_performance(number).expect("IOCTL_DISK_PERFORMANCE 应可读");
            assert!(performance.reads > 0 || performance.writes > 0);
            assert!(performance.read_bytes > 0 || performance.written_bytes > 0);
            assert!(performance.io_seconds >= 0.0);
        }
    }
}

/// Windows 网卡累计计数（`GetIfTable2` / `MIB_IF_ROW2`）。
///
/// 这是网卡自开机以来的累计值，**不是** eBPF 的 60s 流窗口字节：不要塞进
/// `host.net.internet_*` / `host.net.interface_*`。每次采集重新枚举接口，
/// 热插拔后旧接口自然停止上报，不保留旧序列、不补 0。
#[cfg(windows)]
mod windows_net {
    use std::ptr;
    use std::slice;

    use windows_sys::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetIfTable2, IF_TYPE_PPP, IF_TYPE_SOFTWARE_LOOPBACK, IF_TYPE_TUNNEL,
        MIB_IF_ROW2, MIB_IF_TABLE2,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::core::GUID;

    use super::{MetricsLabeledFact, StringKeyValue};

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(super) struct NicCounters {
        pub device: String,
        pub receive_bytes: u64,
        pub transmit_bytes: u64,
        pub receive_packets: u64,
        pub transmit_packets: u64,
        pub receive_errors: u64,
        pub transmit_errors: u64,
        pub receive_discards: u64,
        pub transmit_discards: u64,
    }

    fn wide_string(units: &[u16]) -> String {
        let end = units
            .iter()
            .position(|unit| *unit == 0)
            .unwrap_or(units.len());
        String::from_utf16_lossy(&units[..end])
    }

    /// 与发现面 `AdapterName` 的稳定键格式一致：小写、无花括号的接口 GUID。
    fn guid_string(guid: &GUID) -> String {
        format!(
            "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            guid.data1,
            guid.data2,
            guid.data3,
            guid.data4[0],
            guid.data4[1],
            guid.data4[2],
            guid.data4[3],
            guid.data4[4],
            guid.data4[5],
            guid.data4[6],
            guid.data4[7]
        )
    }

    fn is_zero_guid(guid: &GUID) -> bool {
        guid.data1 == 0 && guid.data2 == 0 && guid.data3 == 0 && guid.data4 == [0; 8]
    }

    /// 过滤策略：只保留硬件接口（`HardwareInterface`）且不是 NDIS 过滤接口；
    /// loopback / 隧道 / PPP 不算；只保留 `OperStatus == up`；名称或描述命中
    /// `is_virtual_interface` 的虚拟适配器跳过。
    fn interface_kept(row: &MIB_IF_ROW2) -> bool {
        let flags = row.InterfaceAndOperStatusFlags._bitfield;
        if flags & 0x01 == 0 || flags & 0x02 != 0 {
            return false;
        }
        if row.Type == IF_TYPE_SOFTWARE_LOOPBACK
            || row.Type == IF_TYPE_TUNNEL
            || row.Type == IF_TYPE_PPP
        {
            return false;
        }
        if row.OperStatus != IfOperStatusUp {
            return false;
        }
        let alias = wide_string(&row.Alias);
        let description = wide_string(&row.Description);
        !crate::discovery::network::is_virtual_interface(&alias)
            && !crate::discovery::network::is_virtual_interface(&description)
    }

    /// 读当前上线的非虚拟接口累计计数。
    pub(super) fn snapshot() -> Vec<NicCounters> {
        let mut table: *mut MIB_IF_TABLE2 = ptr::null_mut();
        // SAFETY: `table` 指向由 GetIfTable2 分配的缓冲区，成功时由 FreeMibTable 释放。
        let status = unsafe { GetIfTable2(&mut table) };
        if status != 0 || table.is_null() {
            return Vec::new();
        }
        // SAFETY: `table` 非空且由 GetIfTable2 返回；`NumEntries` 给出行数，
        // `Table` 是变长数组的首个元素。
        let counters = unsafe {
            let table = &*table;
            let rows = slice::from_raw_parts(table.Table.as_ptr(), table.NumEntries as usize);
            rows.iter()
                .filter(|row| interface_kept(row))
                .filter_map(|row| {
                    let alias = wide_string(&row.Alias);
                    let device = if is_zero_guid(&row.InterfaceGuid) {
                        alias
                    } else {
                        guid_string(&row.InterfaceGuid)
                    };
                    if device.is_empty() {
                        return None;
                    }
                    Some(NicCounters {
                        device,
                        receive_bytes: row.InOctets,
                        transmit_bytes: row.OutOctets,
                        receive_packets: row.InUcastPkts.saturating_add(row.InNUcastPkts),
                        transmit_packets: row.OutUcastPkts.saturating_add(row.OutNUcastPkts),
                        receive_errors: row.InErrors,
                        transmit_errors: row.OutErrors,
                        receive_discards: row.InDiscards,
                        transmit_discards: row.OutDiscards,
                    })
                })
                .collect()
        };
        // SAFETY: `table` 来自 GetIfTable2，且上面的借用已结束。
        unsafe {
            FreeMibTable(table as *const _);
        }
        counters
    }

    /// 纯函数：每个接口 8 条累计事实，label 只有 `device`。
    pub(super) fn facts(counters: &[NicCounters]) -> Vec<MetricsLabeledFact> {
        let mut facts = Vec::with_capacity(counters.len() * 8);
        for counter in counters {
            let labels = vec![StringKeyValue::new("device", counter.device.clone())];
            for (key, value) in [
                ("host.net.nic.receive_bytes", counter.receive_bytes),
                ("host.net.nic.transmit_bytes", counter.transmit_bytes),
                ("host.net.nic.receive_packets", counter.receive_packets),
                ("host.net.nic.transmit_packets", counter.transmit_packets),
                ("host.net.nic.receive_errors", counter.receive_errors),
                ("host.net.nic.transmit_errors", counter.transmit_errors),
                ("host.net.nic.receive_discards", counter.receive_discards),
                ("host.net.nic.transmit_discards", counter.transmit_discards),
            ] {
                facts.push(MetricsLabeledFact {
                    key: key.to_string(),
                    value: value.to_string(),
                    labels: labels.clone(),
                });
            }
        }
        facts
    }

    #[cfg(test)]
    mod tests {
        use super::super::super::MetricsLabeledFact;
        use super::{NicCounters, facts, guid_string, interface_kept, is_zero_guid};
        use windows_sys::Win32::NetworkManagement::IpHelper::{
            IF_TYPE_SOFTWARE_LOOPBACK, MIB_IF_ROW2,
        };
        use windows_sys::Win32::NetworkManagement::Ndis::{IfOperStatusDown, IfOperStatusUp};
        use windows_sys::core::GUID;

        fn set_wide<const N: usize>(target: &mut [u16; N], value: &str) {
            let units: Vec<u16> = value.encode_utf16().collect();
            assert!(units.len() < N);
            target[..units.len()].copy_from_slice(&units);
        }

        fn row(alias: &str, description: &str) -> MIB_IF_ROW2 {
            let mut row = MIB_IF_ROW2::default();
            row.Type = 6; // IF_TYPE_ETHERNET_CSMACD
            row.OperStatus = IfOperStatusUp;
            // HardwareInterface = 1；NDIS 过滤接口会在用例中单独置位。
            row.InterfaceAndOperStatusFlags._bitfield = 0x01;
            set_wide(&mut row.Alias, alias);
            set_wide(&mut row.Description, description);
            row
        }

        #[test]
        fn guid_format_matches_discovery_stable_key() {
            let guid = GUID {
                data1: 0x4ed09975,
                data2: 0x1a2b,
                data3: 0x3c4d,
                data4: [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01, 0x02],
            };
            assert_eq!(guid_string(&guid), "4ed09975-1a2b-3c4d-aabb-ccddeeff0102");
            assert!(!is_zero_guid(&guid));
            assert!(is_zero_guid(&GUID::default()));
        }

        #[test]
        fn interface_filter_skips_loopback_down_and_virtual_adapters() {
            let mut loopback = row("Loopback Pseudo-Interface 1", "");
            loopback.Type = IF_TYPE_SOFTWARE_LOOPBACK;
            assert!(!interface_kept(&loopback));
            let mut down = row("Ethernet", "Intel Ethernet");
            down.OperStatus = IfOperStatusDown;
            assert!(!interface_kept(&down));
            let mut filter_interface = row("Ethernet", "Intel Ethernet");
            filter_interface.InterfaceAndOperStatusFlags._bitfield = 0x01 | 0x02;
            assert!(!interface_kept(&filter_interface));
            let mut not_hardware = row("Ethernet", "Intel Ethernet");
            not_hardware.InterfaceAndOperStatusFlags._bitfield = 0;
            assert!(!interface_kept(&not_hardware));
            assert!(!interface_kept(&row(
                "vEthernet (Default Switch)",
                "Hyper-V Virtual Ethernet Adapter"
            )));
            assert!(!interface_kept(&row(
                "VMware Network Adapter VMnet8",
                "VMware Virtual Ethernet Adapter"
            )));
            assert!(!interface_kept(&row(
                "Ethernet 2",
                "TAP-Windows Adapter V9"
            )));
            assert!(interface_kept(&row(
                "Ethernet",
                "Intel(R) Ethernet Connection"
            )));
            assert!(interface_kept(&row("Wi-Fi", "Intel(R) Wi-Fi 6 AX201")));
        }

        #[test]
        fn nic_facts_are_eight_counters_per_device() {
            let facts = facts(&[NicCounters {
                device: "4ed09975-1a2b-3c4d-aabb-ccddeeff0102".to_string(),
                receive_bytes: 100,
                transmit_bytes: 200,
                receive_packets: 10,
                transmit_packets: 20,
                receive_errors: 1,
                transmit_errors: 2,
                receive_discards: 3,
                transmit_discards: 4,
            }]);
            assert_eq!(facts.len(), 8);
            let value = |key: &str| {
                facts
                    .iter()
                    .find(|fact| fact.key == key)
                    .map(|fact| fact.value.as_str())
            };
            assert_eq!(value("host.net.nic.receive_bytes"), Some("100"));
            assert_eq!(value("host.net.nic.transmit_packets"), Some("20"));
            assert_eq!(value("host.net.nic.receive_errors"), Some("1"));
            assert_eq!(value("host.net.nic.transmit_discards"), Some("4"));
            assert!(facts.iter().all(|fact: &MetricsLabeledFact| {
                fact.labels.len() == 1
                    && fact.labels[0].key == "device"
                    && fact.labels[0].value == "4ed09975-1a2b-3c4d-aabb-ccddeeff0102"
            }));
        }

        #[test]
        fn live_snapshot_has_counters() {
            let counters = super::snapshot();
            assert!(
                !counters.is_empty(),
                "Windows 应至少枚举到一块上线非虚拟网卡"
            );
            assert!(counters.iter().all(|counter| !counter.device.is_empty()));
        }
    }
}

pub(super) fn collect_host_disk_usage(disks: &Disks, facts: &mut Vec<StringKeyValue>) {
    #[cfg(windows)]
    {
        // Windows 的「盘」是卷（盘符），不是挂载点：sysinfo 的挂载表在这里拿不到可靠结果，
        // 直接枚举逻辑驱动器，按「系统盘 / 其余固定盘」两个角色报，键名与 Linux 保持一致。
        let _ = disks;
        windows_disks::collect(facts);
    }
    #[cfg(not(windows))]
    {
        if cfg!(target_os = "linux") {
            collect_linux_disk_usage(disks, facts);
        } else {
            collect_primary_disk_usage(disks, facts);
        }
    }
}

/// 非 Linux 平台只报「主盘」：macOS APFS 把用户数据放在 Data 卷（`/` 只是只读系统快照），
/// 所以优先取 Data、回落到 `/`；其它 Unix 取 `/`。
#[cfg(not(windows))]
pub(super) fn collect_primary_disk_usage(disks: &Disks, facts: &mut Vec<StringKeyValue>) {
    let mounts: &[&str] = if cfg!(target_os = "macos") {
        &["/System/Volumes/Data", "/"]
    } else {
        &["/"]
    };

    for mount in mounts {
        let Some(disk) = disks
            .list()
            .iter()
            .find(|disk| disk.mount_point() == Path::new(mount))
        else {
            continue;
        };
        push_disk_capacity_facts(facts, "system", disk.total_space(), disk.available_space());
        return;
    }
}

/// Linux 把容量拆成两个角色：
/// - `system`：根文件系统 `/`（系统盘）；
/// - `data`：其余本地块设备挂载点（数据盘）。多块数据盘按容量汇总，
///   同一设备被 bind mount 到多个路径时只算一次。
///
/// 原有的 `host.disk.*` 保持为系统盘，兼容既有网关接口与页面。
#[cfg(not(windows))]
pub(super) fn collect_linux_disk_usage(disks: &Disks, facts: &mut Vec<StringKeyValue>) {
    let Some(root) = disks
        .list()
        .iter()
        .find(|disk| disk.mount_point() == Path::new("/"))
    else {
        return;
    };
    let root_total = root.total_space();
    let root_available = root.available_space();
    push_disk_capacity_facts(facts, "system", root_total, root_available);

    let mut seen_devices = HashSet::new();
    // 根文件系统的 bind mount 也是「系统盘」，不能重复计入数据盘。
    let root_device = root.name().to_string_lossy();
    if !root_device.is_empty() {
        seen_devices.insert(root_device.into_owned());
    }
    let mut data_total = 0u64;
    let mut data_available = 0u64;
    let mut data_mounts = 0usize;
    for disk in disks.list() {
        if !is_linux_data_mount(disk) {
            continue;
        }
        // 同一设备可能被 bind mount 到多个路径（如 /data 与 /mnt/data），只算一次。
        let device = disk.name().to_string_lossy();
        let key = if device.is_empty() {
            format!("mount:{}", disk.mount_point().display())
        } else {
            device.into_owned()
        };
        if !seen_devices.insert(key) {
            continue;
        }
        data_total = data_total.saturating_add(disk.total_space());
        data_available = data_available.saturating_add(disk.available_space());
        data_mounts += 1;
    }

    if data_mounts > 0 {
        push_disk_capacity_facts(facts, "data", data_total, data_available);
        push_fact_if_absent(
            facts,
            StringKeyValue::new("host.disk.data.mounts", data_mounts.to_string()),
        );
    }
}

/// 是否计入 Linux「数据盘」。
///
/// `sysinfo::Disks` 已经过滤掉 proc/sys/devtmpfs/tmpfs/NFS 等虚拟或网络挂载；
/// 这里再排除根（系统盘）、引导分区、运行期目录、容器叠加层，以及容器 / K8s 的
/// 内部卷（`/var/lib/kubelet/**` 等，见 [`is_container_storage_mount_point`]），
/// 避免把系统自身、临时文件系统或编排层卷误算成数据盘。
pub(super) fn is_linux_data_mount(disk: &sysinfo::Disk) -> bool {
    is_linux_data_mount_point(
        &disk.mount_point().to_string_lossy(),
        &disk.file_system().to_string_lossy(),
        disk.total_space(),
    )
}

/// 容器 / Kubernetes 运行时的**内部**挂载点根目录。
///
/// 这些路径下挂的是编排层自己的卷（CSI globalmount、pod 卷 bind mount、运行时快照目录）：
/// - 数量随 Pod / 卷增长，路径里带 UUID → label 基数不可控；
/// - 容量由存储系统（Ceph / 云盘 / 宿主 PV）管理，不属于宿主机盘；
/// - 不进 `host.disk.data.*`，否则网络存储会被算成“数据盘”，一个卷满载还会触发主机盘告警。
///
/// 只排除**子路径**：挂载点恰好等于根目录（真的把一块盘挂在 `/var/lib/kubelet` 或
/// `/var/lib/docker`）仍然保留。
///
/// 局限：按**默认路径前缀**匹配。kubelet 自定义 `--root-dir`、或非标准运行时存储目录
/// 不在表内，需要时补前缀（不按设备类型猜，iSCSI / local PV 与本地盘无法区分）。
const CONTAINER_STORAGE_ROOTS: &[&str] = &[
    "/var/lib/kubelet",
    "/var/lib/containerd",
    "/var/lib/docker",
    "/var/lib/containers", // podman / CRI-O
    "/var/lib/rancher",    // k3s / RKE2
    "/var/snap/microk8s",  // microk8s
];

/// 宿主机文件系统 / 数据盘过滤：容器与 K8s 内部挂载点不算。
pub(super) fn is_container_storage_mount_point(mount: &str) -> bool {
    CONTAINER_STORAGE_ROOTS.iter().any(|root| {
        mount
            .strip_prefix(root)
            .is_some_and(|rest| rest.starts_with('/'))
    })
}

pub(super) fn is_linux_data_mount_point(mount: &str, file_system: &str, total_space: u64) -> bool {
    if total_space == 0 || mount == "/" {
        return false;
    }
    if mount == "/boot" || mount.starts_with("/boot/") {
        return false;
    }
    if is_container_storage_mount_point(mount) {
        return false;
    }
    if mount == "/run"
        || mount.starts_with("/run/")
        || mount == "/sys"
        || mount.starts_with("/sys/")
        || mount == "/proc"
        || mount.starts_with("/proc/")
        || mount == "/dev"
        || mount.starts_with("/dev/")
    {
        return false;
    }
    !is_excluded_filesystem(file_system)
}

pub(super) fn push_disk_capacity_facts(
    facts: &mut Vec<StringKeyValue>,
    role: &str,
    total: u64,
    available: u64,
) {
    let available = available.min(total);
    let usage_ratio = if total == 0 {
        0.0
    } else {
        total.saturating_sub(available) as f64 / total as f64
    };
    push_fact_if_absent(
        facts,
        StringKeyValue::new(
            format!("host.disk.{role}.usage_ratio"),
            usage_ratio.to_string(),
        ),
    );
    push_fact_if_absent(
        facts,
        StringKeyValue::new(format!("host.disk.{role}.total_bytes"), total.to_string()),
    );
    push_fact_if_absent(
        facts,
        StringKeyValue::new(
            format!("host.disk.{role}.available_bytes"),
            available.to_string(),
        ),
    );
}

/// 逐挂载点文件系统容量：同一 fact key 的多条实例用 `mountpoint` / `fstype` 标签区分。
///
/// 与 [`collect_host_disk_usage`] 的 `host.disk.*` 汇总不是重复：汇总是整盘（按 `disk_role`
/// 分 system/data），这里是逐挂载点细粒度容量。
pub(super) fn collect_host_filesystem_usage(disks: &Disks, facts: &mut Vec<MetricsLabeledFact>) {
    for filesystem in local_filesystems(disks) {
        facts.extend(filesystem_facts(
            &filesystem.mount,
            &filesystem.file_system,
            filesystem.total_space,
            filesystem.available_space,
        ));
        // 挂载点的「这块盘是什么」单独一条 info，容量 / inode 序列不重复这些维度。
        facts.push(filesystem_info_fact(&filesystem));
    }
}

/// 文件系统身份：一条 1 值序列，回答「这个挂载点是哪块盘、什么介质」。
///
/// 不把这些字段加到容量 / inode 序列上：那会改已发布序列的 label 集（断历史），
/// 而且 `device` 在磁盘 I/O 上已经是另一个口径（`/proc/diskstats` 的整盘名）。
/// 读取侧用 `* on(mountpoint) group_left(device, disk_kind) system_filesystem_info` 关联。
pub(super) fn filesystem_info_fact(filesystem: &LocalFilesystem) -> MetricsLabeledFact {
    let mut labels = vec![StringKeyValue::new("mountpoint", filesystem.mount.clone())];
    if !filesystem.file_system.is_empty() {
        labels.push(StringKeyValue::new(
            "fstype",
            filesystem.file_system.clone(),
        ));
    }
    if !filesystem.device.is_empty() {
        labels.push(StringKeyValue::new("device", filesystem.device.clone()));
    }
    labels.push(StringKeyValue::new("disk_kind", filesystem.disk_kind));
    MetricsLabeledFact {
        key: "host.filesystem.info".to_string(),
        value: "1".to_string(),
        labels,
    }
}

/// 本机一个「真实文件系统」的容量快照。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LocalFilesystem {
    pub mount: String,
    pub device: String,
    pub file_system: String,
    /// 介质类型（闭集）：`ssd` / `hdd` / `unknown`。
    pub disk_kind: &'static str,
    pub total_space: u64,
    pub available_space: u64,
}

/// 本机真实文件系统清单（指标与 `investigate disk` **共用同一套过滤与去重规则**）。
///
/// 顺序是刻意的：**规范挂载点优先**（Linux `/`、macOS 的 Data 卷），其余按系统给出的顺序补齐。
/// 同一设备被 bind mount / btrfs 子卷挂到多处时只保留第一条 —— 逐条上报会把容量重复计数。
pub(crate) fn local_filesystems(disks: &Disks) -> Vec<LocalFilesystem> {
    #[cfg(windows)]
    {
        let _ = disks;
        return windows_disks::list_filesystems();
    }
    #[cfg(not(windows))]
    {
        let preferred: &[&str] = if cfg!(target_os = "macos") {
            &["/System/Volumes/Data", "/"]
        } else {
            &["/"]
        };

        let mut seen = HashSet::new();
        let mut filesystems = Vec::new();
        for mount in preferred {
            let Some(disk) = disks
                .list()
                .iter()
                .find(|disk| disk.mount_point() == Path::new(mount))
            else {
                continue;
            };
            if !is_local_filesystem_mount(disk) {
                continue;
            }
            let device = disk.name().to_string_lossy().to_string();
            if !seen.insert(filesystem_dedupe_key(&device, mount)) {
                continue;
            }
            filesystems.push(local_filesystem(disk));
        }
        for disk in disks.list() {
            if !is_local_filesystem_mount(disk) {
                continue;
            }
            let device = disk.name().to_string_lossy().to_string();
            let mount = disk.mount_point().to_string_lossy();
            if !seen.insert(filesystem_dedupe_key(&device, &mount)) {
                continue;
            }
            filesystems.push(local_filesystem(disk));
        }
        filesystems
    }
}

pub(super) fn local_filesystem(disk: &sysinfo::Disk) -> LocalFilesystem {
    LocalFilesystem {
        mount: disk.mount_point().to_string_lossy().to_string(),
        device: disk.name().to_string_lossy().to_string(),
        file_system: disk.file_system().to_string_lossy().to_string(),
        disk_kind: disk_kind_label(disk.kind()),
        total_space: disk.total_space(),
        available_space: disk.available_space(),
    }
}

/// 磁盘介质类型 → 线上 label 取值（闭集）。
///
/// 只区分旋转介质（HDD）与非旋转介质（SSD）；`Unknown` 不猜。bus 类型（nvme/sata）
/// 由 `device` 名字体现，不混进介质类型。
pub(super) fn disk_kind_label(kind: DiskKind) -> &'static str {
    match kind {
        DiskKind::HDD => "hdd",
        DiskKind::SSD => "ssd",
        DiskKind::Unknown(_) => "unknown",
    }
}

pub(super) fn is_local_filesystem_mount(disk: &sysinfo::Disk) -> bool {
    if cfg!(target_os = "macos") {
        is_macos_filesystem_mount(disk)
    } else {
        is_linux_filesystem_mount(disk)
    }
}

/// 同一设备（bind mount / btrfs 子卷）只保留第一条；设备名为空时用挂载点兜底。
pub(super) fn filesystem_dedupe_key(device: &str, mount: &str) -> String {
    if device.is_empty() {
        format!("mount:{mount}")
    } else {
        device.to_string()
    }
}

pub(super) fn is_linux_filesystem_mount(disk: &sysinfo::Disk) -> bool {
    is_linux_filesystem_mount_point(
        &disk.mount_point().to_string_lossy(),
        &disk.file_system().to_string_lossy(),
        disk.total_space(),
    )
}

pub(super) fn is_linux_filesystem_mount_point(
    mount: &str,
    file_system: &str,
    total_space: u64,
) -> bool {
    if total_space == 0 {
        return false;
    }
    if mount == "/boot" || mount.starts_with("/boot/") {
        return false;
    }
    if is_container_storage_mount_point(mount) {
        return false;
    }
    if mount == "/run"
        || mount.starts_with("/run/")
        || mount == "/sys"
        || mount.starts_with("/sys/")
        || mount == "/proc"
        || mount.starts_with("/proc/")
        || mount == "/dev"
        || mount.starts_with("/dev/")
    {
        return false;
    }
    !is_excluded_filesystem(file_system)
}

pub(super) fn is_macos_filesystem_mount(disk: &sysinfo::Disk) -> bool {
    is_macos_filesystem_mount_point(
        &disk.mount_point().to_string_lossy(),
        &disk.file_system().to_string_lossy(),
        disk.total_space(),
    )
}

pub(super) fn is_macos_filesystem_mount_point(
    mount: &str,
    file_system: &str,
    total_space: u64,
) -> bool {
    if total_space == 0 {
        return false;
    }
    if mount == "/" || mount == "/System/Volumes/Data" {
        return true;
    }
    // 其它系统辅助卷（Preboot / VM / Update / xarts / iSCPreboot / Hardware）
    // 与 Data 共享 APFS container，逐卷上报会重复计数。
    if mount.starts_with("/System/Volumes/") {
        return false;
    }
    if mount.starts_with("/Volumes/") {
        return !is_excluded_filesystem(file_system) && !file_system.contains("fuse");
    }
    false
}

pub(super) fn is_excluded_filesystem(file_system: &str) -> bool {
    matches!(
        file_system,
        "proc"
            | "sysfs"
            | "devtmpfs"
            | "devpts"
            | "tmpfs"
            | "cgroup"
            | "cgroup2"
            | "pstore"
            | "securityfs"
            | "debugfs"
            | "tracefs"
            | "hugetlbfs"
            | "mqueue"
            | "configfs"
            | "fusectl"
            | "binfmt_misc"
            | "rpc_pipefs"
            | "nsfs"
            | "efivarfs"
            | "ramfs"
            | "rootfs"
            | "overlay"
            | "aufs"
            | "squashfs"
            | "iso9660"
            | "nfs"
            | "nfs4"
            | "cifs"
            | "smb3"
            | "ceph"
            | "glusterfs"
            | "lustre"
            | "beegfs"
            | "gpfs"
            | "orangefs"
            | "pvfs2"
            | "afs"
            | "ncpfs"
            | "coda"
            | "davfs"
            | "shfs"
            | "9p"
            | "virtiofs"
            | "autofs"
            | "devfs"
            | "map"
            | "smbfs"
            | "webdav"
            | "afpfs"
    ) || file_system.starts_with("fuse")
}

pub(super) fn filesystem_facts(
    mount: &str,
    file_system: &str,
    total: u64,
    available: u64,
) -> Vec<MetricsLabeledFact> {
    let available = available.min(total);
    let usage_ratio = if total == 0 {
        0.0
    } else {
        total.saturating_sub(available) as f64 / total as f64
    };
    let mut labels = vec![StringKeyValue::new("mountpoint", mount)];
    if !file_system.is_empty() {
        labels.push(StringKeyValue::new("fstype", file_system));
    }
    let mut facts = vec![
        MetricsLabeledFact {
            key: "host.filesystem.usage_ratio".to_string(),
            value: usage_ratio.to_string(),
            labels: labels.clone(),
        },
        MetricsLabeledFact {
            key: "host.filesystem.total_bytes".to_string(),
            value: total.to_string(),
            labels: labels.clone(),
        },
        MetricsLabeledFact {
            key: "host.filesystem.available_bytes".to_string(),
            value: available.to_string(),
            labels: labels.clone(),
        },
    ];
    if let Some((inodes, inodes_free)) = filesystem_inode_counts(mount) {
        facts.push(MetricsLabeledFact {
            key: "host.filesystem.inodes".to_string(),
            value: inodes.to_string(),
            labels: labels.clone(),
        });
        facts.push(MetricsLabeledFact {
            key: "host.filesystem.inodes_free".to_string(),
            value: inodes_free.to_string(),
            labels,
        });
    }
    facts
}

/// inode 总数 / 剩余数（`statvfs`）。读不到就不发这两个事实。
#[cfg(unix)]
pub(super) fn filesystem_inode_counts(mount: &str) -> Option<(u64, u64)> {
    use std::ffi::CString;

    let path = CString::new(mount).ok()?;
    let mut buf: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(path.as_ptr(), &mut buf) };
    if rc != 0 {
        return None;
    }
    Some((buf.f_files as u64, buf.f_ffree as u64))
}

#[cfg(not(unix))]
pub(super) fn filesystem_inode_counts(_mount: &str) -> Option<(u64, u64)> {
    None
}

/// 解析 `/proc/diskstats` 的一行（纯函数，便于在任何平台跑测试）。
#[cfg(any(target_os = "linux", target_os = "windows", test))]
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct DiskIoStat {
    pub device: String,
    pub reads: u64,
    pub read_bytes: u64,
    pub writes: u64,
    pub written_bytes: u64,
    pub io_seconds: f64,
}

/// `/proc/diskstats` 字段：2 name / 3 reads / 5 sectors read / 7 writes /
/// 9 sectors written / 12 ms doing I/O；扇区恒为 512 字节。
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_diskstats(text: &str) -> Vec<DiskIoStat> {
    let mut out = Vec::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 13 {
            continue;
        }
        let device = fields[2];
        if device.starts_with("loop") || device.starts_with("ram") {
            continue;
        }
        let number = |index: usize| -> u64 { fields[index].parse().unwrap_or(0) };
        out.push(DiskIoStat {
            device: device.to_string(),
            reads: number(3),
            read_bytes: number(5).saturating_mul(512),
            writes: number(7),
            written_bytes: number(9).saturating_mul(512),
            io_seconds: number(12) as f64 / 1000.0,
        });
    }
    out
}

/// 分区（`sda1`、`nvme0n1p1`）与整盘（`sda`、`nvme0n1`）共存于 diskstats；
/// 两者都上报会在求和时双计，因此只保留整盘。
#[cfg(target_os = "linux")]
pub(super) fn is_partition(device: &str) -> bool {
    std::path::Path::new("/sys/class/block")
        .join(device)
        .join("partition")
        .exists()
}

/// `system_disk_{read,write}_iops` 的窗口长度。
///
/// 与 `system_cpu_usage_ratio` 同口径（规范 §4.1 的便利值）：窗口内至少两个采样点才出值。
/// 60s 与参考 PromQL `rate(...[60s])` 对齐；累计量仍是权威源，查询层可自行换窗口重算。
#[cfg(any(target_os = "linux", target_os = "windows", test))]
const IOPS_WINDOW: Duration = Duration::from_secs(60);

/// 窗口内每个设备保留的最大采样点数。主机采集轮次是 3s，60s 正常只有 ~20 个点；
/// 上限只防止调用方把间隔调得很小后无界增长。
#[cfg(any(target_os = "linux", target_os = "windows", test))]
const MAX_IOPS_SAMPLES: usize = 256;

/// 局部差分窗口的下限。同一 tick 里可能被调多次（本地导出 + 上送），
/// 毫秒级窗口会把一份“零增量”算成 0 IOPS（规范 §9.1 规则 5：局部窗口不得小于采集间隔）。
#[cfg(any(target_os = "linux", target_os = "windows", test))]
const MIN_IOPS_ELAPSED: Duration = Duration::from_secs(1);

/// 一次「设备累计操作数」读数。时间用单调时钟：墙钟回拨不能把窗口算歪。
#[cfg(any(target_os = "linux", target_os = "windows", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DiskIoPoint {
    at: Instant,
    reads: u64,
    writes: u64,
}

/// 逐设备的操作计数窗口：把累计 `reads` / `writes` 变成每秒操作数（IOPS）。
///
/// 纯状态机，不读 `/proc`：首轮 / 计数器回退 / 设备消失这些边界单独可测。
#[cfg(any(target_os = "linux", target_os = "windows", test))]
#[derive(Debug, Default)]
pub(crate) struct DiskIopsWindow {
    devices: BTreeMap<String, VecDeque<DiskIoPoint>>,
}

#[cfg(any(target_os = "linux", target_os = "windows", test))]
impl DiskIopsWindow {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// 记录一轮读数，返回窗口内有足够基线的设备的 `(device, read_iops, write_iops)`。
    ///
    /// 不出值的情况，都是「宁可不报，也不伪造 0」：
    /// - 设备首轮出现（窗口内不足两个点）；
    /// - 计数器回退（设备重启 / 计数重置 / 设备号复用）；
    /// - 窗口内经过时间不足一个采集轮次（同一 tick 内重复调用）。
    pub(crate) fn observe(
        &mut self,
        at: Instant,
        stats: &[DiskIoStat],
        window: Duration,
    ) -> Vec<(String, f64, f64)> {
        // 上一轮还在、这一轮消失的设备：清掉，避免拔盘后还留着一份旧基线。
        let present: HashSet<&str> = stats.iter().map(|stat| stat.device.as_str()).collect();
        self.devices
            .retain(|device, _| present.contains(device.as_str()));

        let mut out = Vec::new();
        for stat in stats {
            let samples = self.devices.entry(stat.device.clone()).or_default();

            // 回退 = 计数器被重置；旧点不能再参与差分。
            if samples
                .back()
                .is_some_and(|last| stat.reads < last.reads || stat.writes < last.writes)
            {
                samples.clear();
            }

            while samples
                .front()
                .is_some_and(|oldest| at.saturating_duration_since(oldest.at) > window)
            {
                samples.pop_front();
            }

            samples.push_back(DiskIoPoint {
                at,
                reads: stat.reads,
                writes: stat.writes,
            });
            while samples.len() > MAX_IOPS_SAMPLES {
                samples.pop_front();
            }

            let (Some(first), Some(last)) = (samples.front(), samples.back()) else {
                continue;
            };
            let elapsed = last.at.saturating_duration_since(first.at).as_secs_f64();
            if samples.len() < 2 || elapsed < MIN_IOPS_ELAPSED.as_secs_f64() {
                continue;
            }
            out.push((
                stat.device.clone(),
                last.reads.saturating_sub(first.reads) as f64 / elapsed,
                last.writes.saturating_sub(first.writes) as f64 / elapsed,
            ));
        }
        out
    }
}

/// 进程内共享的窗口：采集线程只有一条，窗口必须跨轮次存活。
#[cfg(any(target_os = "linux", target_os = "windows"))]
static DISK_IOPS_WINDOW: OnceLock<Mutex<DiskIopsWindow>> = OnceLock::new();

/// 记录一轮读数并返回各设备的 IOPS；窗口不足两个点时该设备不出值。
#[cfg(any(target_os = "linux", target_os = "windows"))]
fn disk_iops(at: Instant, stats: &[DiskIoStat]) -> Vec<(String, f64, f64)> {
    let mut window = DISK_IOPS_WINDOW
        .get_or_init(|| Mutex::new(DiskIopsWindow::new()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    window.observe(at, stats, IOPS_WINDOW)
}

/// 把一轮块设备读数组装成带 `device` 标签的事实：累计计数 + IOPS。
///
/// 纯函数（不读 `/proc`），因此在任何平台都能验证 fact key / 值格式 / label ——
/// Linux 采集路径本身在 macOS 上编不进来，不能只靠它测。
#[cfg(any(target_os = "linux", target_os = "windows", test))]
pub(super) fn disk_io_facts(
    stats: &[DiskIoStat],
    iops: &[(String, f64, f64)],
) -> Vec<MetricsLabeledFact> {
    let mut facts = Vec::new();
    for stat in stats {
        let labels = vec![StringKeyValue::new("device", stat.device.clone())];
        for (key, value) in [
            ("host.disk.read_bytes", stat.read_bytes.to_string()),
            ("host.disk.written_bytes", stat.written_bytes.to_string()),
            ("host.disk.reads", stat.reads.to_string()),
            ("host.disk.writes", stat.writes.to_string()),
            (
                "host.disk.io_time_seconds",
                format!("{:.3}", stat.io_seconds),
            ),
        ] {
            facts.push(MetricsLabeledFact {
                key: key.to_string(),
                value,
                labels: labels.clone(),
            });
        }
    }

    // IOPS：由上面的累计计数在固定窗口内求差。累计量仍是权威源（规范 §4.1 的便利值）。
    for (device, read_iops, write_iops) in iops {
        let labels = vec![StringKeyValue::new("device", device.clone())];
        for (key, value) in [
            ("host.disk.read_iops", format!("{read_iops:.3}")),
            ("host.disk.write_iops", format!("{write_iops:.3}")),
        ] {
            facts.push(MetricsLabeledFact {
                key: key.to_string(),
                value,
                labels: labels.clone(),
            });
        }
    }
    facts
}

/// 块设备 I/O 累计计数与 IOPS（`/proc/diskstats`）。其它平台见下方 `macos` 实现。
#[cfg(target_os = "linux")]
pub(super) fn collect_disk_io(_disks: &Disks, labeled: &mut Vec<MetricsLabeledFact>) {
    let Ok(text) = fs::read_to_string("/proc/diskstats") else {
        return;
    };
    // 分区与整盘共存于 diskstats：只保留整盘，避免按设备求和时双计。
    let stats: Vec<DiskIoStat> = parse_diskstats(&text)
        .into_iter()
        .filter(|stat| !is_partition(&stat.device))
        .collect();

    let iops = disk_iops(Instant::now(), &stats);
    labeled.extend(disk_io_facts(&stats, &iops));
}

/// Windows：每块固定物理盘只统计一次（盘符 → `IOCTL_STORAGE_GET_DEVICE_NUMBER` →
/// `PhysicalDriveN` 的 `IOCTL_DISK_PERFORMANCE`）。网络盘/光驱/可移动盘不会进
/// `fixed_volumes`；分区不作为独立设备，避免与整盘重复计数。
#[cfg(target_os = "windows")]
pub(super) fn collect_disk_io(_disks: &Disks, labeled: &mut Vec<MetricsLabeledFact>) {
    let mut seen = HashSet::new();
    let mut stats = Vec::new();
    for volume in windows_disks::fixed_volumes() {
        let Some(number) = volume.physical_drive else {
            continue;
        };
        if !seen.insert(number) {
            continue;
        }
        let Some(performance) = windows_disks::disk_performance(number) else {
            continue;
        };
        stats.push(DiskIoStat {
            device: format!("PhysicalDrive{number}"),
            reads: performance.reads,
            read_bytes: performance.read_bytes,
            writes: performance.writes,
            written_bytes: performance.written_bytes,
            io_seconds: performance.io_seconds,
        });
    }
    let iops = disk_iops(Instant::now(), &stats);
    labeled.extend(disk_io_facts(&stats, &iops));
}

/// macOS：IOKit 的统计挂在 `IOBlockStorageDriver`（**整盘**）上，
/// 同一物理盘的多个 APFS 卷会返回**同一组**计数。
///
/// 因此必须按整盘 bsd 名（`disk3s1` → `disk3`）去重后取组内最大值；
/// 逐卷相加会把 I/O 按卷数放大，属于伪造读数。
///
/// ⚠ macOS 侧 `sysinfo` 只给累计**字节**，不给读/写**操作数**，所以这里不出
/// `system_disk_{read,write}_iops`（不得用字节数 / 块大小去猜操作数）。
#[cfg(target_os = "macos")]
pub(super) fn collect_disk_io(disks: &Disks, labeled: &mut Vec<MetricsLabeledFact>) {
    let mut by_device: std::collections::BTreeMap<String, (u64, u64)> =
        std::collections::BTreeMap::new();
    for disk in disks.list() {
        // 网络/虚拟卷的 I/O 不属于本地块设备，混进来会污染“磁盘”语义。
        if !is_local_filesystem_mount(disk) {
            continue;
        }
        let device = macos_whole_disk(&disk.name().to_string_lossy());
        let usage = disk.usage();
        let entry = by_device.entry(device).or_insert((0, 0));
        entry.0 = entry.0.max(usage.total_read_bytes);
        entry.1 = entry.1.max(usage.total_written_bytes);
    }

    for (device, (read_bytes, written_bytes)) in by_device {
        // 两个计数都为 0 只可能是“读不到 I/O”，真实开机盘不可能一次读写都没有；
        // 不发比发一个假 0 安全。
        if read_bytes == 0 && written_bytes == 0 {
            continue;
        }
        let labels = vec![StringKeyValue::new("device", device)];
        for (key, value) in [
            ("host.disk.read_bytes", read_bytes.to_string()),
            ("host.disk.written_bytes", written_bytes.to_string()),
        ] {
            labeled.push(MetricsLabeledFact {
                key: key.to_string(),
                value,
                labels: labels.clone(),
            });
        }
    }
}

/// `disk3s1s1` → `disk3`：反复去掉尾部的 `s<数字>` 分段，得到整盘 bsd 名。
#[cfg(target_os = "macos")]
pub(super) fn macos_whole_disk(device: &str) -> String {
    let mut base = device.rsplit('/').next().unwrap_or(device).to_string();
    loop {
        let Some(index) = base.rfind('s') else {
            return base;
        };
        let (head, tail) = base.split_at(index);
        let is_volume_suffix =
            !head.is_empty() && tail.len() > 1 && tail[1..].chars().all(|c| c.is_ascii_digit());
        if !is_volume_suffix {
            return base;
        }
        base = head.to_string();
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
pub(super) fn collect_disk_io(_disks: &Disks, _labeled: &mut Vec<MetricsLabeledFact>) {}

/// 两个采集面的累计字节：公网面 → `host.net.internet_*`，全流量面 → `host.net.interface_*`。
///
/// 两条序列**绝不能相加**：同一张网卡在两个面的数字本来就是两种口径
/// （设计 §10.2 / 指标清单里的那条）。
fn collect_internet_traffic_facts(labeled: &mut Vec<MetricsLabeledFact>) {
    for (keys, plane) in [
        (
            (
                "host.net.internet_receive_bytes",
                "host.net.internet_transmit_bytes",
            ),
            crate::telemetry::flows::FlowPlane::Internet,
        ),
        (
            (
                "host.net.interface_receive_bytes",
                "host.net.interface_transmit_bytes",
            ),
            crate::telemetry::flows::FlowPlane::Full,
        ),
    ] {
        labeled.extend(traffic_facts(
            keys,
            &crate::telemetry::flows::traffic::snapshot(plane),
        ));
    }
}

/// Windows 网卡累计计数；其它平台暂无同口径数据源，不发任何事实。
fn collect_network_nic_facts(labeled: &mut Vec<MetricsLabeledFact>) {
    #[cfg(windows)]
    labeled.extend(windows_net::facts(&windows_net::snapshot()));
    #[cfg(not(windows))]
    let _ = labeled;
}

/// 纯函数：`(device, received_bytes, transmitted_bytes)` → 两条计数事实。
///
/// 拆出来是为了在 macOS / 非 eBPF 构建上也能验证 fact key / label / 值（流采集本身
/// 只在 Linux 且编进 BPF 对象时才会产出数字）。
fn traffic_facts(keys: (&str, &str), totals: &[(String, u64, u64)]) -> Vec<MetricsLabeledFact> {
    let mut facts = Vec::with_capacity(totals.len() * 2);
    for (device, received, transmitted) in totals {
        let labels = vec![StringKeyValue::new("device", device.clone())];
        for (key, value) in [
            (keys.0, received.to_string()),
            (keys.1, transmitted.to_string()),
        ] {
            facts.push(MetricsLabeledFact {
                key: key.to_string(),
                value,
                labels: labels.clone(),
            });
        }
    }
    facts
}

/// 内存使用率：`(total - available) / total`；总量未知返回 `None`（不发比例）。
pub(super) fn memory_usage_ratio(total: u64, available: u64) -> Option<f64> {
    if total == 0 {
        return None;
    }
    Some(total.saturating_sub(available.min(total)) as f64 / total as f64)
}

#[cfg(test)]
mod tests {
    use super::{
        DiskIoStat, DiskIopsWindow, IOPS_WINDOW, choose_primary_host_ip, endpoint_authority,
        platform_source_ip,
    };
    use crate::discovery::network::HostAddress;
    use std::time::{Duration, Instant};

    fn addr(iface: &str, ip: &str, default_route: bool) -> HostAddress {
        HostAddress {
            iface: iface.to_string(),
            ip: ip.to_string(),
            default_route,
        }
    }

    #[test]
    fn platform_route_wins_over_everything() {
        // 平台路由是「内核去平台时会用的源地址」：哪怕网卡字典序更小的存在，也用它。
        assert_eq!(
            choose_primary_host_ip(
                Some("10.0.0.7".to_string()),
                vec![
                    addr("br-1a2b3c4d", "172.19.0.1", false),
                    addr("eth0", "10.0.0.5", true),
                ],
            ),
            Some("10.0.0.7".to_string())
        );
    }

    #[test]
    fn default_route_interface_wins_without_a_platform_route() {
        // 没有平台路由时，选承担默认路由的接口（Linux `/proc/net/route`）。
        assert_eq!(
            choose_primary_host_ip(
                None,
                vec![
                    addr("br-1a2b3c4d", "172.19.0.1", false),
                    addr("docker0", "172.17.0.1", false),
                    addr("eth0", "10.0.0.5", true),
                ],
            ),
            Some("10.0.0.5".to_string())
        );
    }

    #[test]
    fn virtual_interfaces_are_skipped_in_the_fallback() {
        // 既没平台路由也没默认路由：字典序会先命中文档网桥，必须跳过。
        assert_eq!(
            choose_primary_host_ip(
                None,
                vec![
                    addr("bridge100", "192.168.139.3", false),
                    addr("docker0", "172.17.0.1", false),
                    addr("en0", "192.168.1.128", false),
                    addr("utun100", "100.64.0.9", false),
                ],
            ),
            Some("192.168.1.128".to_string())
        );
    }

    #[test]
    fn fallback_still_answers_when_every_interface_is_virtual() {
        // 容器里只有 eth0/veth 这类接口：宁可回一个地址，也不留空。
        assert_eq!(
            choose_primary_host_ip(
                None,
                vec![
                    addr("veth12ab", "172.19.0.2", false),
                    addr("docker0", "172.17.0.1", false),
                ],
            ),
            Some("172.17.0.1".to_string())
        );
    }

    #[test]
    fn no_addresses_means_no_host_ip() {
        // 取不到就不写（不补 127.0.0.1，也不写空串）。
        assert_eq!(choose_primary_host_ip(None, Vec::new()), None);
    }

    #[test]
    fn chooses_deterministically_by_interface_name_within_a_tier() {
        // 同为「非虚拟」：按接口名字典序，不依赖枚举顺序。
        assert_eq!(
            choose_primary_host_ip(
                None,
                vec![
                    addr("en1", "10.0.0.7", false),
                    addr("en0", "192.168.1.5", true),
                ],
            ),
            Some("192.168.1.5".to_string())
        );
    }

    #[test]
    fn endpoint_authority_strips_scheme_path_and_defaults_the_port() {
        assert_eq!(
            endpoint_authority("https://c-dev01.test.gw:3100/api/v1").as_deref(),
            Some("c-dev01.test.gw:3100")
        );
        assert_eq!(
            endpoint_authority("http://10.0.0.5").as_deref(),
            Some("10.0.0.5:80")
        );
        assert_eq!(
            endpoint_authority("https://gateway.example").as_deref(),
            Some("gateway.example:443")
        );
        assert_eq!(
            endpoint_authority("10.0.0.5:3000").as_deref(),
            Some("10.0.0.5:3000")
        );
        // 大写 scheme 一样按 http/https 判断默认端口。
        assert_eq!(
            endpoint_authority("HTTP://10.0.0.5").as_deref(),
            Some("10.0.0.5:80")
        );
        // IPv6 字面量带端口时原样透传（必须带端口，否则 `to_socket_addrs` 无法解析）。
        assert_eq!(
            endpoint_authority("https://[fd00::1]:443").as_deref(),
            Some("[fd00::1]:443")
        );
        assert_eq!(endpoint_authority("  "), None);
        assert_eq!(endpoint_authority("https://"), None);
    }

    #[test]
    fn platform_probe_rejects_loopback_and_unparseable_endpoints() {
        // 回环不是「平台眼里的这台机器」；解析不了 / 没端口也直接放弃（由默认路由兜底）。
        assert_eq!(platform_source_ip("http://127.0.0.1:9"), None);
        assert_eq!(platform_source_ip("[::1]:9"), None);
        assert_eq!(platform_source_ip(""), None);
    }

    fn disk_stat(device: &str, reads: u64, writes: u64) -> DiskIoStat {
        DiskIoStat {
            device: device.to_string(),
            reads,
            read_bytes: 0,
            writes,
            written_bytes: 0,
            io_seconds: 0.0,
        }
    }

    #[test]
    fn disk_iops_needs_two_samples_before_reporting() {
        let mut window = DiskIopsWindow::new();
        let base = Instant::now();
        assert!(
            window
                .observe(base, &[disk_stat("sda", 100, 50)], IOPS_WINDOW)
                .is_empty(),
            "首轮只有基线，不出值"
        );

        let values = window.observe(
            base + Duration::from_secs(10),
            &[disk_stat("sda", 200, 80)],
            IOPS_WINDOW,
        );
        assert_eq!(values.len(), 1);
        assert_eq!(values[0].0, "sda");
        assert!(
            (values[0].1 - 10.0).abs() < 1e-9,
            "read iops {}",
            values[0].1
        );
        assert!(
            (values[0].2 - 3.0).abs() < 1e-9,
            "write iops {}",
            values[0].2
        );
    }

    #[test]
    fn disk_iops_uses_the_oldest_point_still_inside_the_window() {
        let mut window = DiskIopsWindow::new();
        let base = Instant::now();
        window.observe(base, &[disk_stat("sda", 0, 0)], IOPS_WINDOW);
        window.observe(
            base + Duration::from_secs(30),
            &[disk_stat("sda", 300, 0)],
            IOPS_WINDOW,
        );

        // t=70s：t=0 已出窗口（70 > 60），基线应是 t=30 的 300。
        let values = window.observe(
            base + Duration::from_secs(70),
            &[disk_stat("sda", 700, 0)],
            IOPS_WINDOW,
        );
        assert_eq!(values.len(), 1);
        assert!(
            (values[0].1 - 10.0).abs() < 1e-9,
            "read iops {}",
            values[0].1
        );
    }

    #[test]
    fn disk_iops_counter_reset_drops_the_baseline() {
        let mut window = DiskIopsWindow::new();
        let base = Instant::now();
        window.observe(base, &[disk_stat("sda", 1000, 1000)], IOPS_WINDOW);

        // 计数器回退（设备重启 / 计数重置）：这一轮不出值，旧基线被清掉。
        assert!(
            window
                .observe(
                    base + Duration::from_secs(10),
                    &[disk_stat("sda", 5, 5)],
                    IOPS_WINDOW
                )
                .is_empty()
        );

        // 下一轮从重置后的基线算，不会把 1000 当成起点。
        let values = window.observe(
            base + Duration::from_secs(20),
            &[disk_stat("sda", 105, 55)],
            IOPS_WINDOW,
        );
        assert_eq!(values.len(), 1);
        assert!(
            (values[0].1 - 10.0).abs() < 1e-9,
            "read iops {}",
            values[0].1
        );
        assert!(
            (values[0].2 - 5.0).abs() < 1e-9,
            "write iops {}",
            values[0].2
        );
    }

    #[test]
    fn disk_iops_drops_devices_that_disappear() {
        let mut window = DiskIopsWindow::new();
        let base = Instant::now();
        window.observe(
            base,
            &[disk_stat("sda", 0, 0), disk_stat("sdb", 0, 0)],
            IOPS_WINDOW,
        );

        // sdb 拔掉：这一轮只报 sda。
        let values = window.observe(
            base + Duration::from_secs(10),
            &[disk_stat("sda", 100, 0)],
            IOPS_WINDOW,
        );
        assert_eq!(values.len(), 1);
        assert_eq!(values[0].0, "sda");

        // sdb 再插回来时是首轮，不出值（不会拿拔盘前的旧基线相减）。
        let values = window.observe(
            base + Duration::from_secs(20),
            &[disk_stat("sda", 200, 0), disk_stat("sdb", 500, 0)],
            IOPS_WINDOW,
        );
        assert!(values.iter().any(|(device, _, _)| device == "sda"));
        assert!(
            !values.iter().any(|(device, _, _)| device == "sdb"),
            "重新出现的设备不应复用旧基线"
        );
    }

    #[test]
    fn disk_iops_ignores_samples_taken_within_the_same_tick() {
        let mut window = DiskIopsWindow::new();
        let base = Instant::now();
        window.observe(base, &[disk_stat("sda", 100, 50)], IOPS_WINDOW);

        // 同一 tick 内的第二次采集（本地导出 + 上送）不应该拿毫秒级窗口算出一个值。
        assert!(
            window
                .observe(
                    base + Duration::from_millis(5),
                    &[disk_stat("sda", 100, 50)],
                    IOPS_WINDOW
                )
                .is_empty()
        );
    }

    #[test]
    fn disk_iops_reports_zero_for_an_idle_device() {
        let mut window = DiskIopsWindow::new();
        let base = Instant::now();
        window.observe(base, &[disk_stat("sda", 100, 50)], IOPS_WINDOW);

        let values = window.observe(
            base + Duration::from_secs(10),
            &[disk_stat("sda", 100, 50)],
            IOPS_WINDOW,
        );
        assert_eq!(values.len(), 1, "读数在场时 0 次操作是真实值，应当上报");
        assert_eq!(values[0].1, 0.0);
        assert_eq!(values[0].2, 0.0);
    }

    #[test]
    fn disk_iops_tracks_devices_independently() {
        let mut window = DiskIopsWindow::new();
        let base = Instant::now();
        window.observe(
            base,
            &[disk_stat("sda", 0, 0), disk_stat("sdb", 0, 0)],
            IOPS_WINDOW,
        );

        let values = window.observe(
            base + Duration::from_secs(10),
            &[disk_stat("sda", 100, 20), disk_stat("sdb", 50, 200)],
            IOPS_WINDOW,
        );
        let sda = values
            .iter()
            .find(|(device, _, _)| device == "sda")
            .expect("sda");
        assert!((sda.1 - 10.0).abs() < 1e-9, "sda read {}", sda.1);
        assert!((sda.2 - 2.0).abs() < 1e-9, "sda write {}", sda.2);

        let sdb = values
            .iter()
            .find(|(device, _, _)| device == "sdb")
            .expect("sdb");
        assert!((sdb.1 - 5.0).abs() < 1e-9, "sdb read {}", sdb.1);
        assert!((sdb.2 - 20.0).abs() < 1e-9, "sdb write {}", sdb.2);
    }

    #[test]
    fn disk_iops_keeps_a_point_exactly_on_the_window_edge() {
        let mut window = DiskIopsWindow::new();
        let base = Instant::now();
        window.observe(base, &[disk_stat("sda", 0, 0)], IOPS_WINDOW);

        // 恰好 60s：窗口边界用 `>` 而不是 `>=`，t=0 仍是最老的基线点。
        let values = window.observe(base + IOPS_WINDOW, &[disk_stat("sda", 600, 0)], IOPS_WINDOW);
        assert_eq!(values.len(), 1);
        assert!(
            (values[0].1 - 10.0).abs() < 1e-9,
            "read iops {}",
            values[0].1
        );
    }

    #[test]
    fn disk_iops_resets_when_only_the_write_counter_goes_back() {
        let mut window = DiskIopsWindow::new();
        let base = Instant::now();
        window.observe(base, &[disk_stat("sda", 100, 100)], IOPS_WINDOW);

        // 只写了回退，也视为计数器重置：保守清基线，本轮不出值。
        assert!(
            window
                .observe(
                    base + Duration::from_secs(10),
                    &[disk_stat("sda", 200, 5)],
                    IOPS_WINDOW
                )
                .is_empty()
        );

        let values = window.observe(
            base + Duration::from_secs(20),
            &[disk_stat("sda", 300, 105)],
            IOPS_WINDOW,
        );
        assert_eq!(values.len(), 1);
        assert!(
            (values[0].1 - 10.0).abs() < 1e-9,
            "read iops {}",
            values[0].1
        );
        assert!(
            (values[0].2 - 10.0).abs() < 1e-9,
            "write iops {}",
            values[0].2
        );
    }

    #[test]
    fn disk_io_facts_cover_counters_and_iops_per_device() {
        let stats = [DiskIoStat {
            device: "sda".to_string(),
            reads: 100,
            read_bytes: 2000 * 512,
            writes: 50,
            written_bytes: 1000 * 512,
            io_seconds: 0.04,
        }];
        let facts = super::disk_io_facts(&stats, &[("sda".to_string(), 12.3456, 0.5)]);

        let value = |key: &str| {
            facts
                .iter()
                .find(|fact| fact.key == key)
                .map(|fact| fact.value.as_str())
        };
        assert_eq!(value("host.disk.reads"), Some("100"));
        assert_eq!(value("host.disk.writes"), Some("50"));
        assert_eq!(value("host.disk.read_bytes"), Some("1024000"));
        assert_eq!(value("host.disk.written_bytes"), Some("512000"));
        assert_eq!(value("host.disk.io_time_seconds"), Some("0.040"));
        // IOPS 保留三位小数：既能表达每秒不足一次，又不把浮点噪声带到线上。
        assert_eq!(value("host.disk.read_iops"), Some("12.346"));
        assert_eq!(value("host.disk.write_iops"), Some("0.500"));
        assert_eq!(facts.len(), 7, "每设备 5 条累计 + 2 条 IOPS");
        assert!(
            facts.iter().all(|fact| fact.labels.len() == 1
                && fact.labels[0].key == "device"
                && fact.labels[0].value == "sda"),
            "所有事实都必须按 device 拆序列"
        );
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn windows_disk_io_collects_physical_drive_facts() {
        let disks = sysinfo::Disks::new_with_refreshed_list();
        let mut facts = Vec::new();
        super::collect_disk_io(&disks, &mut facts);
        let disk_facts: Vec<_> = facts
            .iter()
            .filter(|fact| fact.key.starts_with("host.disk."))
            .collect();
        assert!(
            !disk_facts.is_empty(),
            "Windows 至少应能采集到一块固定物理盘的 I/O 事实"
        );
        assert!(
            disk_facts
                .iter()
                .any(|fact| fact.key == "host.disk.read_bytes")
        );
        assert!(disk_facts.iter().any(|fact| fact.key == "host.disk.writes"));
        assert!(disk_facts.iter().all(|fact| {
            fact.labels
                .iter()
                .any(|label| label.key == "device" && label.value.starts_with("PhysicalDrive"))
        }));
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn windows_disk_io_emits_iops_after_two_samples() {
        let disks = sysinfo::Disks::new_with_refreshed_list();
        let mut first = Vec::new();
        super::collect_disk_io(&disks, &mut first);
        std::thread::sleep(Duration::from_millis(1100));
        let mut second = Vec::new();
        super::collect_disk_io(&disks, &mut second);
        assert!(
            second
                .iter()
                .any(|fact| fact.key == "host.disk.read_iops" || fact.key == "host.disk.write_iops"),
            "第二个采样点后应产出一个 60s 窗口 IOPS"
        );
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn windows_filesystem_metrics_cover_fixed_volumes_without_inodes() {
        let disks = sysinfo::Disks::new_with_refreshed_list();
        let mut facts = Vec::new();
        super::collect_host_filesystem_usage(&disks, &mut facts);

        let usages: Vec<_> = facts
            .iter()
            .filter(|fact| fact.key == "host.filesystem.usage_ratio")
            .collect();
        assert!(!usages.is_empty(), "Windows 固定卷应产出 usage_ratio");
        let infos: Vec<_> = facts
            .iter()
            .filter(|fact| fact.key == "host.filesystem.info")
            .collect();
        assert!(
            !infos.is_empty(),
            "Windows 固定卷应产出 system_filesystem_info"
        );
        for usage in &usages {
            assert!(
                usage
                    .labels
                    .iter()
                    .any(|label| { label.key == "mountpoint" && label.value.contains(':') }),
                "{:?}",
                usage.labels
            );
        }
        for info in &infos {
            for key in ["mountpoint", "fstype", "device", "disk_kind"] {
                assert!(
                    info.labels.iter().any(|label| label.key == key),
                    "info 缺 {key}: {:?}",
                    info.labels
                );
            }
            let disk_kind = info
                .labels
                .iter()
                .find(|label| label.key == "disk_kind")
                .map(|label| label.value.as_str());
            assert!(
                matches!(disk_kind, Some("ssd" | "hdd" | "unknown")),
                "{disk_kind:?}"
            );
        }
        assert!(
            !facts.iter().any(|fact| fact.key.contains("inodes")),
            "Windows 没有 inode 概念，不应伪造 inode 指标"
        );
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn windows_role_summary_matches_per_volume_totals() {
        let disks = sysinfo::Disks::new_with_refreshed_list();
        let mut filesystem_facts = Vec::new();
        super::collect_host_filesystem_usage(&disks, &mut filesystem_facts);
        let mut disk_facts = Vec::new();
        super::collect_host_disk_usage(&disks, &mut disk_facts);

        let per_volume_total: u64 = filesystem_facts
            .iter()
            .filter(|fact| fact.key == "host.filesystem.total_bytes")
            .filter_map(|fact| fact.value.parse::<u64>().ok())
            .sum();
        let per_volume_available: u64 = filesystem_facts
            .iter()
            .filter(|fact| fact.key == "host.filesystem.available_bytes")
            .filter_map(|fact| fact.value.parse::<u64>().ok())
            .sum();
        let summary_total: u64 = disk_facts
            .iter()
            .filter(|fact| fact.key.ends_with(".total_bytes") && fact.key.starts_with("host.disk."))
            .filter_map(|fact| fact.value.parse::<u64>().ok())
            .sum();
        let summary_available: u64 = disk_facts
            .iter()
            .filter(|fact| {
                fact.key.ends_with(".available_bytes") && fact.key.starts_with("host.disk.")
            })
            .filter_map(|fact| fact.value.parse::<u64>().ok())
            .sum();

        assert_eq!(
            per_volume_total, summary_total,
            "逐卷总量必须等于 host.disk.system/data 汇总"
        );
        assert_eq!(
            per_volume_available, summary_available,
            "逐卷可用量必须等于 host.disk.system/data 汇总"
        );
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn windows_nic_counters_are_emitted_only_as_nic_metrics() {
        let mut facts = Vec::new();
        super::collect_network_nic_facts(&mut facts);
        assert!(
            !facts.is_empty(),
            "Windows 应至少产出一块网卡的 NIC 计数事实"
        );
        assert!(
            facts
                .iter()
                .all(|fact| fact.key.starts_with("host.net.nic.")),
            "NIC 计数不得混入 internet_* / interface_* 流口径"
        );
        assert!(
            facts
                .iter()
                .all(|fact| fact.labels.len() == 1 && fact.labels[0].key == "device")
        );
    }

    /// 两个采集面的指标名必须不同：一旦重名，下游按 device 求和就会把两种口径混在一起。
    #[test]
    fn the_two_planes_use_distinct_metric_names() {
        let internet = super::traffic_facts(
            (
                "host.net.internet_receive_bytes",
                "host.net.internet_transmit_bytes",
            ),
            &[("wt0".to_string(), 100, 200)],
        );
        let full = super::traffic_facts(
            (
                "host.net.interface_receive_bytes",
                "host.net.interface_transmit_bytes",
            ),
            &[("wt0".to_string(), 900, 1000)],
        );
        let internet_keys: Vec<&str> = internet.iter().map(|fact| fact.key.as_str()).collect();
        let full_keys: Vec<&str> = full.iter().map(|fact| fact.key.as_str()).collect();
        assert!(internet_keys.iter().all(|key| !full_keys.contains(key)));
        // 同一个 device 在两族序列里各一条（`device` label 不唯一，**不能**跨名相加）。
        assert_eq!(internet[0].labels[0].value, full[0].labels[0].value);
        assert_eq!(internet[0].value, "100");
        assert_eq!(full[0].value, "900");
    }

    #[test]
    fn traffic_facts_are_per_device_counters() {
        let facts = super::traffic_facts(
            (
                "host.net.internet_receive_bytes",
                "host.net.internet_transmit_bytes",
            ),
            &[("eth0".to_string(), 1200, 3400), ("eth1".to_string(), 0, 7)],
        );
        let value = |device: &str, key: &str| {
            facts
                .iter()
                .find(|fact| {
                    fact.key == key
                        && fact
                            .labels
                            .iter()
                            .any(|label| label.key == "device" && label.value == device)
                })
                .map(|fact| fact.value.as_str())
        };

        assert_eq!(
            value("eth0", "host.net.internet_receive_bytes"),
            Some("1200")
        );
        assert_eq!(
            value("eth0", "host.net.internet_transmit_bytes"),
            Some("3400")
        );
        // 设备在场、另一方向为 0 是真实值（不能当成「没采到」而丢掉）。
        assert_eq!(value("eth1", "host.net.internet_receive_bytes"), Some("0"));
        assert_eq!(value("eth1", "host.net.internet_transmit_bytes"), Some("7"));
        assert_eq!(facts.len(), 4);
        assert!(
            facts
                .iter()
                .all(|fact| fact.labels.len() == 1 && fact.labels[0].key == "device"),
            "流量只按 device 拆序列"
        );
        // 没有任何已观测窗口时不能变成「0 字节」：空快照就应当没有事实。
        assert!(super::traffic_facts(("a", "b"), &[]).is_empty());
    }

    fn local_filesystem(kind: &'static str) -> super::LocalFilesystem {
        super::LocalFilesystem {
            mount: "/data".to_string(),
            device: "/dev/nvme0n1p1".to_string(),
            file_system: "xfs".to_string(),
            disk_kind: kind,
            total_space: 100,
            available_space: 40,
        }
    }

    #[test]
    fn filesystem_info_carries_device_and_disk_kind() {
        let fact = super::filesystem_info_fact(&local_filesystem("ssd"));
        assert_eq!(fact.key, "host.filesystem.info");
        assert_eq!(fact.value, "1");
        let label = |key: &str| {
            fact.labels
                .iter()
                .find(|label| label.key == key)
                .map(|label| label.value.as_str())
        };
        assert_eq!(label("mountpoint"), Some("/data"));
        assert_eq!(label("fstype"), Some("xfs"));
        assert_eq!(label("device"), Some("/dev/nvme0n1p1"));
        assert_eq!(label("disk_kind"), Some("ssd"));
    }

    #[test]
    fn filesystem_info_skips_empty_fstype_and_device() {
        let mut filesystem = local_filesystem("hdd");
        filesystem.file_system.clear();
        filesystem.device.clear();
        let fact = super::filesystem_info_fact(&filesystem);
        assert!(
            fact.labels
                .iter()
                .all(|label| label.key != "fstype" && label.key != "device")
        );
        // 介质类型是必填项（`unknown` 也是合法值，不省略）。
        assert!(
            fact.labels
                .iter()
                .any(|label| label.key == "disk_kind" && label.value == "hdd")
        );
    }

    #[test]
    fn disk_kind_maps_to_the_closed_label_set() {
        use sysinfo::DiskKind;
        assert_eq!(super::disk_kind_label(DiskKind::SSD), "ssd");
        assert_eq!(super::disk_kind_label(DiskKind::HDD), "hdd");
        assert_eq!(super::disk_kind_label(DiskKind::Unknown(0)), "unknown");
    }
}

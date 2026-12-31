//! agent 自观测指标：不经采集目标，由 agent 进程自己产出。
//!
//! 这些指标回答「agent 本身是否健康与工作正常」，不指向任何采集目标，也不受目标采样
//! 上限约束。它们与主机指标共用同一个 `instance`（host resource id），用于和
//! `system_host_info` 关联出 `host_ip` 等主机身份。值分两类来源：
//!
//! - **直接可读**：内存占用（各平台取用户可见的那个口径，见 `current_memory_bytes`）、
//!   逻辑核数；
//! - **跨批次状态**：单核 CPU 占用率（3 秒窗口）、管理面延迟、已生效策略版本、
//!   指标上送失败累计。这些由运行时在各事件点写入，指标批次只负责读出。
//!
//! 计数器（`*_total`）在进程重启后从 0 重新开始。查询侧按 Prometheus 的重置语义处理
//! （`rate` / `increase` 遇到下降即视为重置），不为了跨重启连续而引入持久化写入。

use std::sync::Mutex;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::time::Instant;

/// 单核占用率的最小窗口：短于它时差分只反映调度抖动，不发读数。
const MIN_CPU_WINDOW: std::time::Duration = std::time::Duration::from_millis(100);

/// 一次 CPU 计数采样点。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CpuSample {
    pub(crate) ticks: u64,
    pub(crate) at: Instant,
}

impl CpuSample {
    pub(crate) fn now() -> Option<Self> {
        Some(Self {
            ticks: cpu_ticks()?,
            at: Instant::now(),
        })
    }
}

/// 本进程上一次 CPU 计数（自观测自己的差分基线，与状态上报互不影响）。
static LAST_CPU: Mutex<Option<CpuSample>> = Mutex::new(None);
/// 最近一次成功算出的单核占用率。同一 tick 内重复取数时复用它，
/// 否则后一次会把窗口压到几毫秒以下而永远拿不到读数。
static LAST_CPU_RATIO: Mutex<Option<f64>> = Mutex::new(None);
/// 最近一次管理面交互延迟（毫秒）；`u64::MAX` 表示还没有成功读数。
static ADMIN_LATENCY_MS: AtomicU64 = AtomicU64::new(u64::MAX);
/// 已生效的发现策略版本；`i64::MIN` 表示还没收到过策略。
static POLICY_VERSION: AtomicI64 = AtomicI64::new(i64::MIN);
/// 指标帧上送失败时没送出去的采样条数累计。
static UPLINK_DROPPED_SAMPLES: AtomicU64 = AtomicU64::new(0);
/// 流记录上送失败时没送出去的记录条数累计。
///
/// 语义是**最终丢弃**：暂时发不出去、还躺在待发队列里的不算（那些在 pending gauge 里）。
static FLOW_UPLINK_DROPPED_RECORDS: AtomicU64 = AtomicU64::new(0);
/// 内核侧聚合表丢弃的包数累计。
static FLOW_KERNEL_DROPPED_PACKETS: AtomicU64 = AtomicU64::new(0);
/// 采集到的流记录条数（重发不入账）。
static FLOW_RECORDS_COLLECTED: AtomicU64 = AtomicU64::new(0);
/// 送达的流记录条数（含重发成功）。
static FLOW_RECORDS_SENT: AtomicU64 = AtomicU64::new(0);
/// 重发救回的记录条数（**不进**采集量）。
static FLOW_UPLINK_RETRIED_RECORDS: AtomicU64 = AtomicU64::new(0);
/// 丢因拆分：队列满丢最旧。
static FLOW_OVERFLOW_DROPPED_RECORDS: AtomicU64 = AtomicU64::new(0);
/// 丢因拆分：超过存活时间 / 主动放弃。
static FLOW_EXPIRED_DROPPED_RECORDS: AtomicU64 = AtomicU64::new(0);
/// 丢因拆分：写了一半或编不出帧，重发会重复计数。
static FLOW_UNRETRYABLE_DROPPED_RECORDS: AtomicU64 = AtomicU64::new(0);
/// 待发队列深度（状态量）。
static FLOW_PENDING_RECORDS: AtomicU64 = AtomicU64::new(0);
/// 待发队列字节数（状态量）。
static FLOW_PENDING_BYTES: AtomicU64 = AtomicU64::new(0);
/// 待发队列里最老一条的年龄秒数（状态量）。
static FLOW_PENDING_OLDEST_AGE_SECS: AtomicU64 = AtomicU64::new(0);
/// 指标上送失败计数（每轮**中断** +1，不是每个失败批次 +1）。
///
/// 一次网关 / 数据面重启会让我们每 15s 重试一次，而那些重试**是同一个故障**。
/// 按批次计数会把一次中断放大成十几条（页面「近 1 小时失败 N 次」因此虚高），
/// 所以只在一轮中断的**第一次**失败时计数，成功上送后再开启下一轮。
static UPLINK_FAILURES: Mutex<UplinkFailures> = Mutex::new(UplinkFailures {
    total: 0,
    outage_open: false,
});

/// 失败计数的状态机：同一轮中断只计一次。
///
/// 单拿一个结构体（而不是两个原子）是因为两个字段必须一起变（“计数 +1”与“开启一轮”
/// 本来就是一个动作），拆开就会出现“已计数但没开轮”的中间态。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct UplinkFailures {
    total: u64,
    outage_open: bool,
}

impl UplinkFailures {
    /// 记一次失败；返回是否新开启一轮中断。
    fn failure(&mut self) -> bool {
        if self.outage_open {
            return false;
        }
        self.outage_open = true;
        self.total += 1;
        true
    }

    fn success(&mut self) {
        self.outage_open = false;
    }
}

/// 一次自观测读数；`None` 字段表示本批次拿不到可信值（不发该序列）。
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub(crate) struct SelfObservation {
    pub(crate) cpu_ratio: Option<f64>,
    pub(crate) cpu_cores: Option<u64>,
    pub(crate) memory_bytes: Option<u64>,
    pub(crate) admin_latency_seconds: Option<f64>,
    pub(crate) discovery_policy_version: Option<i64>,
    pub(crate) uplink_metrics_failed_total: u64,
    /// 指标帧失败时没送出去的采样条数（与「中断轮次」分开计）。
    pub(crate) uplink_dropped_samples_total: u64,
    /// 流记录**最终丢弃**的条数。
    pub(crate) flow_uplink_dropped_records_total: u64,
    /// 内核侧聚合表丢弃的包数。
    pub(crate) flow_kernel_dropped_packets_total: u64,
    /// 采集到的流记录条数（重发不入账）。
    pub(crate) flow_records_collected_total: u64,
    /// 送达的流记录条数（含重发成功）。
    pub(crate) flow_records_sent_total: u64,
    /// 重发救回的记录条数。
    pub(crate) flow_uplink_retried_records_total: u64,
    /// 队列满丢最旧的记录条数。
    pub(crate) flow_overflow_dropped_records_total: u64,
    /// 超时/主动放弃的记录条数。
    pub(crate) flow_expired_dropped_records_total: u64,
    /// 无法重发的记录条数。
    pub(crate) flow_unretryable_dropped_records_total: u64,
    /// 待发队列深度（状态量）。
    pub(crate) flow_pending_records: u64,
    /// 待发队列字节数（状态量）。
    pub(crate) flow_pending_bytes: u64,
    /// 待发队列最老一条的年龄（状态量）。
    pub(crate) flow_pending_oldest_age_seconds: u64,
}

/// 记录一次管理面交互延迟（毫秒）。
pub(crate) fn record_admin_latency(ms: u64) {
    ADMIN_LATENCY_MS.store(ms, Ordering::Relaxed);
}

/// 记录当前已生效的发现策略版本。
pub(crate) fn record_policy_version(version: i64) {
    POLICY_VERSION.store(version, Ordering::Relaxed);
}

/// 记录一次指标上送失败。**同一轮中断只计一次**；返回值表示这是否是新的一轮
/// （调用方据此决定打 WARN 还是 DEBUG —— 一次中断不该刷十几条 WARN）。
pub(crate) fn record_uplink_failure() -> bool {
    UPLINK_FAILURES
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .failure()
}

/// 记录指标帧失败时没送出去的采样条数。
pub(crate) fn record_uplink_dropped_samples(samples: u64) {
    if samples > 0 {
        UPLINK_DROPPED_SAMPLES.fetch_add(samples, Ordering::Relaxed);
    }
}

/// 记录流记录失败时没送出去的条数。
pub(crate) fn record_flow_uplink_dropped(records: u64) {
    if records > 0 {
        FLOW_UPLINK_DROPPED_RECORDS.fetch_add(records, Ordering::Relaxed);
    }
}

/// 记录采集到的流记录条数（每批一次，**重发不调这里**）。
pub(crate) fn record_flow_collected(records: u64) {
    if records > 0 {
        FLOW_RECORDS_COLLECTED.fetch_add(records, Ordering::Relaxed);
    }
}

/// 记录送达的流记录条数（直发与重发成功都算）。
pub(crate) fn record_flow_sent(records: u64) {
    if records > 0 {
        FLOW_RECORDS_SENT.fetch_add(records, Ordering::Relaxed);
    }
}

/// 记录重发救回的流记录条数。
pub(crate) fn record_flow_retried(records: u64) {
    if records > 0 {
        FLOW_UPLINK_RETRIED_RECORDS.fetch_add(records, Ordering::Relaxed);
    }
}

/// 记录因队列上限丢掉的最旧记录条数。
pub(crate) fn record_flow_overflow_dropped(records: u64) {
    if records > 0 {
        FLOW_OVERFLOW_DROPPED_RECORDS.fetch_add(records, Ordering::Relaxed);
    }
}

/// 记录因超时/主动放弃丢弃的条数。
pub(crate) fn record_flow_expired_dropped(records: u64) {
    if records > 0 {
        FLOW_EXPIRED_DROPPED_RECORDS.fetch_add(records, Ordering::Relaxed);
    }
}

/// 记录无法重发（写了一半 / 编不出帧）而丢弃的条数。
pub(crate) fn record_flow_unretryable_dropped(records: u64) {
    if records > 0 {
        FLOW_UNRETRYABLE_DROPPED_RECORDS.fetch_add(records, Ordering::Relaxed);
    }
}

/// 刷新待发队列的三个状态量。**每拍都写**（含 0）：
/// 否则队列排空后页面会停在最后一次非零值，直到 VM 的 lookback 过期。
pub(crate) fn set_flow_pending(records: u64, bytes: u64, oldest_age_secs: u64) {
    FLOW_PENDING_RECORDS.store(records, Ordering::Relaxed);
    FLOW_PENDING_BYTES.store(bytes, Ordering::Relaxed);
    FLOW_PENDING_OLDEST_AGE_SECS.store(oldest_age_secs, Ordering::Relaxed);
}

/// 记录内核侧聚合表丢弃的包数。
pub(crate) fn record_flow_kernel_dropped(packets: u64) {
    if packets > 0 {
        FLOW_KERNEL_DROPPED_PACKETS.fetch_add(packets, Ordering::Relaxed);
    }
}

/// 一次成功上送：关闭当前中断轮次，下次失败重新计数。
pub(crate) fn record_uplink_success() {
    UPLINK_FAILURES
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .success();
}

/// 读出当前自观测值；CPU 占用率用与上次调用之间的差分计算。
pub(crate) fn snapshot() -> SelfObservation {
    SelfObservation {
        cpu_ratio: take_cpu_ratio(),
        cpu_cores: local_cpu_cores().map(u64::from),
        memory_bytes: current_memory_bytes(),
        admin_latency_seconds: admin_latency_seconds(),
        discovery_policy_version: discovery_policy_version(),
        uplink_metrics_failed_total: UPLINK_FAILURES
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .total,
        uplink_dropped_samples_total: UPLINK_DROPPED_SAMPLES.load(Ordering::Relaxed),
        flow_uplink_dropped_records_total: FLOW_UPLINK_DROPPED_RECORDS.load(Ordering::Relaxed),
        flow_kernel_dropped_packets_total: FLOW_KERNEL_DROPPED_PACKETS.load(Ordering::Relaxed),
        flow_records_collected_total: FLOW_RECORDS_COLLECTED.load(Ordering::Relaxed),
        flow_records_sent_total: FLOW_RECORDS_SENT.load(Ordering::Relaxed),
        flow_uplink_retried_records_total: FLOW_UPLINK_RETRIED_RECORDS.load(Ordering::Relaxed),
        flow_overflow_dropped_records_total: FLOW_OVERFLOW_DROPPED_RECORDS.load(Ordering::Relaxed),
        flow_expired_dropped_records_total: FLOW_EXPIRED_DROPPED_RECORDS.load(Ordering::Relaxed),
        flow_unretryable_dropped_records_total: FLOW_UNRETRYABLE_DROPPED_RECORDS
            .load(Ordering::Relaxed),
        flow_pending_records: FLOW_PENDING_RECORDS.load(Ordering::Relaxed),
        flow_pending_bytes: FLOW_PENDING_BYTES.load(Ordering::Relaxed),
        flow_pending_oldest_age_seconds: FLOW_PENDING_OLDEST_AGE_SECS.load(Ordering::Relaxed),
    }
}

fn admin_latency_seconds() -> Option<f64> {
    match ADMIN_LATENCY_MS.load(Ordering::Relaxed) {
        u64::MAX => None,
        ms => Some(ms as f64 / 1000.0),
    }
}

fn discovery_policy_version() -> Option<i64> {
    match POLICY_VERSION.load(Ordering::Relaxed) {
        i64::MIN => None,
        version => Some(version),
    }
}

fn take_cpu_ratio() -> Option<f64> {
    let now = CpuSample::now()?;
    let mut baseline = LAST_CPU.lock().unwrap_or_else(|err| err.into_inner());
    let mut last_ratio = LAST_CPU_RATIO.lock().unwrap_or_else(|err| err.into_inner());
    let step = step_cpu_ratio(*baseline, now, *last_ratio, ticks_per_sec());
    *baseline = step.baseline;
    *last_ratio = step.last_ratio;
    step.ratio
}

/// 一次采样推进（纯函数，便于测试）。
#[derive(Debug, Clone, Copy, PartialEq)]
struct RatioStep {
    ratio: Option<f64>,
    baseline: Option<CpuSample>,
    last_ratio: Option<f64>,
}

/// 窗口太短时**不推进基线**，直接复用上一次的读数：
/// 同一 tick 里本地导出与上送各取一次，第二次不应当把窗口重置成毫秒级。
fn step_cpu_ratio(
    previous: Option<CpuSample>,
    now: CpuSample,
    last_ratio: Option<f64>,
    ticks_per_sec: u64,
) -> RatioStep {
    let Some(previous) = previous else {
        return RatioStep {
            ratio: None,
            baseline: Some(now),
            last_ratio,
        };
    };
    let wall = now.at.duration_since(previous.at);
    if wall < MIN_CPU_WINDOW {
        return RatioStep {
            ratio: last_ratio,
            baseline: Some(previous),
            last_ratio,
        };
    }
    let ratio = cpu_ratio_between(previous.ticks, now.ticks, wall.as_secs_f64(), ticks_per_sec);
    RatioStep {
        ratio,
        baseline: Some(now),
        last_ratio: ratio.or(last_ratio),
    }
}

/// 单核占用率：`ΔCPU秒 / Δ墙钟秒`，`1.0` = 占满一个核（可 > 1，多核并行时）。
fn cpu_ratio_between(
    previous_ticks: u64,
    now_ticks: u64,
    wall_secs: f64,
    ticks_per_sec: u64,
) -> Option<f64> {
    if wall_secs <= 0.0 || ticks_per_sec == 0 {
        return None;
    }
    let tick_delta = now_ticks.saturating_sub(previous_ticks) as f64;
    Some(tick_delta / ticks_per_sec as f64 / wall_secs)
}

/// 单核口径的**百分比**（100 = 占满一个核），状态上报用。
pub(crate) fn cpu_percent_since(
    previous: &CpuSample,
    now: Instant,
    ticks_per_sec: u64,
) -> Option<f64> {
    let now_ticks = cpu_ticks()?;
    let wall = now.duration_since(previous.at).as_secs_f64();
    if wall <= 0.0 {
        return Some(0.0);
    }
    cpu_ratio_between(previous.ticks, now_ticks, wall, ticks_per_sec).map(|ratio| ratio * 100.0)
}

/// 本机**逻辑核数**（`available_parallelism`）。
///
/// 单核口径的占用率需要除以核数才能得到整机占比；分子分母都由 agent 给出，
/// 换算留给查询侧，避免在这里先除一遍再乘回去。
pub(crate) fn local_cpu_cores() -> Option<u32> {
    std::thread::available_parallelism()
        .ok()
        .map(|count| count.get() as u32)
}

/// 当前内存占用（字节），平台不提供时返回 `None`。
///
/// 取的是**用户在各自平台上看惯的那个数**，而不是统一的 RSS——两个平台的口径本来就不一样：
///
/// - **macOS**：`phys_footprint`（脏页 + 压缩页 + IOKit），等于 `top` 的 `MEM` 列、
///   活动监视器和 `footprint` 的输出。不用 RSS 是因为它会把二进制 `__TEXT` 和系统框架
///   的干净文件页算进来——这些页内核随时可回收，不构成内存压力，实测同一个进程
///   RSS 53.8 MB vs footprint 9.4 MB，差近 6 倍，上报 RSS 会让面板和用户看到的工具对不上。
/// - **Linux**：`VmRSS`，与 `top` 的 `RES`、`ps` 的 `rss` 是同一个数，无需换算。
/// - **Windows**：`GetProcessMemoryInfo` 的 `WorkingSetSize`（资源监视器 / Process Explorer
///   的「工作集」口径）。没有取「专用工作集」（任务管理器「内存」列）是因为它需要额外查询
///   working set 明细。注意它包含已驻留的系统 DLL 页，而 Linux 静态 musl 制品不链接共享库，
///   所以它与 Linux 的 VmRSS 数值不能直接横向比较（同版本 Windows 通常高一截）。
pub(crate) fn current_memory_bytes() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let content = std::fs::read_to_string("/proc/self/statm").ok()?;
        // statm: size, resident, shared, text, lib, data, dt（单位：页）。
        let resident_pages: u64 = content.split_whitespace().nth(1)?.parse().ok()?;
        Some(resident_pages * page_size())
    }
    #[cfg(target_os = "macos")]
    {
        // 老系统上 `proc_pid_rusage` 可能不可用，退回到 resident；两者都拿不到才不发序列。
        phys_footprint().or_else(resident_size)
    }
    #[cfg(windows)]
    {
        windows_memory_bytes()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        None
    }
}

/// Windows：本进程工作集字节数（`PROCESS_MEMORY_COUNTERS.WorkingSetSize`）。
#[cfg(windows)]
fn windows_memory_bytes() -> Option<u64> {
    use windows_sys::Win32::System::ProcessStatus::{
        GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    let mut counters = PROCESS_MEMORY_COUNTERS {
        cb: std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
        ..Default::default()
    };
    // SAFETY: 传当前进程伪句柄（无需关闭）与已初始化、`cb` 正确的计数器结构。
    let ok = unsafe { GetProcessMemoryInfo(GetCurrentProcess(), &mut counters, counters.cb) };
    (ok != 0).then_some(counters.WorkingSetSize as u64)
}

/// macOS 的 `phys_footprint`：与 `top` 的 `MEM` 列、活动监视器同口径。
#[cfg(target_os = "macos")]
fn phys_footprint() -> Option<u64> {
    let mut info: libc::rusage_info_v4 = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        libc::proc_pid_rusage(
            std::process::id() as libc::c_int,
            libc::RUSAGE_INFO_V4,
            &mut info as *mut libc::rusage_info_v4 as *mut libc::rusage_info_t,
        )
    };
    (rc == 0).then_some(info.ri_phys_footprint)
}

/// `PROC_PIDTASKINFO` 的 resident_size（RSS，字节）；`phys_footprint` 不可用时的退路。
#[cfg(target_os = "macos")]
fn resident_size() -> Option<u64> {
    let mut info: libc::proc_taskinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_taskinfo>() as libc::c_int;
    let written = unsafe {
        libc::proc_pidinfo(
            std::process::id() as libc::c_int,
            libc::PROC_PIDTASKINFO,
            0,
            &mut info as *mut libc::proc_taskinfo as *mut libc::c_void,
            size,
        )
    };
    (written == size).then_some(info.pti_resident_size)
}

/// 本进程累计 CPU 时间（user + system），单位是 `ticks_per_sec()` 的 tick。
pub(crate) fn cpu_ticks() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let content = std::fs::read_to_string("/proc/self/stat").ok()?;
        // comm 可能含空格与 ')'，所以从最后一个 ')' 之后切：state(3) 起算，
        // utime(14) 是第 11 个字段、stime(15) 是第 12 个。
        let fields: Vec<&str> = content.rsplit(')').next()?.split_whitespace().collect();
        let utime: u64 = fields.get(11)?.parse().ok()?;
        let stime: u64 = fields.get(12)?.parse().ok()?;
        Some(utime + stime)
    }
    #[cfg(target_os = "macos")]
    {
        // getrusage 给的是 timeval（秒 + 微秒）；用微秒作 tick，
        // 于是 ticks_per_sec() = 1_000_000，换算保持线性。
        let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
        if unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) } != 0 {
            return None;
        }
        let user_us = usage.ru_utime.tv_sec as i64 * 1_000_000 + usage.ru_utime.tv_usec as i64;
        let system_us = usage.ru_stime.tv_sec as i64 * 1_000_000 + usage.ru_stime.tv_usec as i64;
        Some((user_us + system_us) as u64)
    }
    #[cfg(windows)]
    {
        windows_cpu_ticks()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        None
    }
}

/// Windows：本进程累计内核 + 用户态时间（单位 100ns，与 `ticks_per_sec()` 对应）。
#[cfg(windows)]
fn windows_cpu_ticks() -> Option<u64> {
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};

    let mut creation = empty_filetime();
    let mut exit = creation;
    let mut kernel = creation;
    let mut user = creation;
    // SAFETY: 传当前进程伪句柄与四个可写 FILETIME 输出参数。
    let ok = unsafe {
        GetProcessTimes(
            GetCurrentProcess(),
            &mut creation,
            &mut exit,
            &mut kernel,
            &mut user,
        )
    };
    (ok != 0).then(|| filetime_to_u64(kernel) + filetime_to_u64(user))
}

#[cfg(windows)]
fn empty_filetime() -> windows_sys::Win32::Foundation::FILETIME {
    windows_sys::Win32::Foundation::FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    }
}

/// `FILETIME` 是低/高两个 32 位字，必须按 64 位无符号拼回（单位 100ns）。
#[cfg(windows)]
fn filetime_to_u64(ft: windows_sys::Win32::Foundation::FILETIME) -> u64 {
    ((ft.dwHighDateTime as u64) << 32) | ft.dwLowDateTime as u64
}

#[cfg(target_os = "linux")]
pub(crate) fn ticks_per_sec() -> u64 {
    let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if hz <= 0 { 100 } else { hz as u64 }
}

#[cfg(target_os = "macos")]
pub(crate) fn ticks_per_sec() -> u64 {
    1_000_000
}

#[cfg(windows)]
pub(crate) fn ticks_per_sec() -> u64 {
    // GetProcessTimes 的 FILETIME 单位是 100ns。
    10_000_000
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub(crate) fn ticks_per_sec() -> u64 {
    100
}

#[cfg(target_os = "linux")]
fn page_size() -> u64 {
    let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if size <= 0 { 4096 } else { size as u64 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_core_ratio_is_cpu_seconds_over_wall_seconds() {
        // 3 秒窗口里用掉 1.5 秒 CPU（Linux USER_HZ=100 → 150 tick）= 0.5 个核。
        assert_eq!(cpu_ratio_between(0, 150, 3.0, 100), Some(0.5));
        // 用满两个核：Δ 6 秒 / 3 秒 = 2.0。
        assert_eq!(cpu_ratio_between(0, 600, 3.0, 100), Some(2.0));
    }

    #[test]
    fn ratio_is_none_without_a_usable_window() {
        assert_eq!(cpu_ratio_between(0, 100, 0.0, 100), None);
        assert_eq!(cpu_ratio_between(0, 100, 3.0, 0), None);
    }

    #[test]
    fn repeated_reads_in_one_tick_reuse_the_last_ratio() {
        let base = Instant::now();
        let first = CpuSample { ticks: 0, at: base };
        let after_window = CpuSample {
            ticks: 300,
            at: base + std::time::Duration::from_secs(3),
        };
        let step = step_cpu_ratio(Some(first), after_window, None, 100);
        assert_eq!(step.ratio, Some(1.0));
        assert_eq!(step.baseline, Some(after_window));

        // 同一 tick 里紧接着再取一次：窗口很短，不发新值，但**基线不后退**。
        let immediately = CpuSample {
            ticks: 301,
            at: after_window.at + std::time::Duration::from_millis(1),
        };
        let step = step_cpu_ratio(step.baseline, immediately, step.last_ratio, 100);
        assert_eq!(step.ratio, Some(1.0));
        assert_eq!(step.baseline, Some(after_window));
        assert_eq!(step.last_ratio, Some(1.0));
    }

    #[test]
    fn counter_ticks_never_go_backwards() {
        // 重启后计数归零，差分必须夹到 0，不能出现负占用。
        assert_eq!(cpu_ratio_between(1_000, 10, 1.0, 100), Some(0.0));
    }

    /// macOS 上报的必须是 `phys_footprint`（`top` 的 `MEM` 列口径），不是 RSS。
    ///
    /// 这里不同 `resident_size()` 比大小——两者差多少取决于此刻有多少干净文件页驻留，
    /// 在 CI 上不稳定；真正确认口径的是「上报值跟 `phys_footprint()` 一致」。
    #[cfg(target_os = "macos")]
    #[test]
    fn macos_memory_uses_phys_footprint() {
        let footprint = phys_footprint().expect("proc_pid_rusage(RUSAGE_INFO_V4) on macos");
        assert!(
            footprint > 0,
            "footprint should be positive, got {footprint}"
        );

        let reported = current_memory_bytes().expect("current_memory_bytes on macos");
        let drift = reported.abs_diff(footprint);
        assert!(
            drift * 10 < footprint,
            "reported {reported} should track footprint {footprint}"
        );
    }

    /// 支持自观测的平台都必须能读到本进程的 CPU 计数与内存。
    ///
    /// 钉的是「平台分支不能静默退化成 `None`」：Windows 曾落到兜底分支返回 `None`，
    /// 页面上的「内存」「CPU 单核」就全变 `—`。
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    #[test]
    fn supported_platforms_expose_process_cpu_and_memory() {
        assert!(cpu_ticks().is_some(), "应能读到本进程 CPU 累计时间");
        assert!(ticks_per_sec() > 0, "tick 频率必须为正");
        let memory = current_memory_bytes().expect("应能读到本进程内存");
        assert!(memory > 0, "本进程内存应大于 0，得到 {memory}");
        assert!(
            local_cpu_cores().is_some_and(|cores| cores > 0),
            "应能读到本机逻辑核数"
        );
        // snapshot 是同一条组装链，单独过一遍，避开「函数有值、组装时丢字段」。
        let snapshot = snapshot();
        assert!(
            snapshot.memory_bytes.is_some_and(|bytes| bytes > 0),
            "snapshot 必须带上本进程内存"
        );
        assert!(
            snapshot.cpu_cores.is_some_and(|cores| cores > 0),
            "snapshot 必须带上逻辑核数"
        );
    }

    /// Windows 上自观测必须能读到本进程的 CPU 计数与内存（否则机队列显示 `—`）。
    #[cfg(windows)]
    #[test]
    fn windows_self_observation_reads_cpu_and_memory() {
        let first = cpu_ticks().expect("Windows 应能读到本进程 CPU 时间");
        let second = cpu_ticks().expect("Windows 应能读到本进程 CPU 时间");
        assert!(second >= first, "进程 CPU 时间不应回退：{first} → {second}");
        let memory = current_memory_bytes().expect("Windows 应能读到本进程内存");
        assert!(memory > 0, "Windows 本进程内存应大于 0，得到 {memory}");
        // GetProcessTimes 的 FILETIME 是 100ns，比例换算必须用同一个单位。
        assert_eq!(ticks_per_sec(), 10_000_000);
    }

    /// FILETIME 是低/高两个 32 位字：高位的进位不能丢，也不能只取低位。
    #[cfg(windows)]
    #[test]
    fn windows_filetime_combines_low_and_high_words() {
        use windows_sys::Win32::Foundation::FILETIME;
        assert_eq!(
            filetime_to_u64(FILETIME {
                dwLowDateTime: 0,
                dwHighDateTime: 0,
            }),
            0
        );
        assert_eq!(
            filetime_to_u64(FILETIME {
                dwLowDateTime: 0x89AB_CDEF,
                dwHighDateTime: 0x0123_4567,
            }),
            0x0123_4567_89AB_CDEF
        );
    }

    #[test]
    fn one_outage_counted_once_no_matter_how_many_retries() {
        let mut failures = UplinkFailures::default();
        // 一次 2 分钟的重启：15s 一次退避重试 ≈ 8 次失败，只应记 1。
        assert!(failures.failure(), "首条失败 = 新的一轮中断");
        for _ in 0..7 {
            assert!(!failures.failure(), "同一轮里的重试不计数");
        }
        assert_eq!(failures.total, 1);
    }

    #[test]
    fn recovery_reopens_the_counter() {
        let mut failures = UplinkFailures::default();
        failures.failure();
        failures.success();
        assert!(failures.failure(), "恢复后再断 = 新的一轮");
        assert_eq!(failures.total, 2);
    }

    /// 交替的失败 / 恢复：每一段失败各算一轮，连续失败不重复算。
    #[test]
    fn alternating_failures_and_successes_count_each_outage() {
        let mut failures = UplinkFailures::default();
        // F F S F S S F F → 3 轮。
        let seq = [true, true, false, true, false, false, true, true];
        let opened: Vec<bool> = seq
            .into_iter()
            .map(|failed| {
                if failed {
                    failures.failure()
                } else {
                    failures.success();
                    false
                }
            })
            .collect();
        assert_eq!(
            opened,
            vec![true, false, false, true, false, false, true, false]
        );
        assert_eq!(failures.total, 3);
    }

    /// 计数器只增不减：一轮接一轮。
    #[test]
    fn the_counter_never_goes_backwards() {
        let mut failures = UplinkFailures::default();
        let mut last = 0;
        for round in 0..5 {
            failures.failure();
            failures.success();
            assert!(failures.total >= last, "第 {round} 轮计数回退了");
            last = failures.total;
        }
        assert_eq!(failures.total, 5);
    }

    /// 全局入口（`record_*` + `snapshot`）也要过一遍：纯结构体测不到锁与转换。
    ///
    /// 用一把测试锁串行化，避开与其它用例并行抢同一份全局状态。
    #[test]
    fn global_counter_round_trips_through_the_public_entry_points() {
        static GLOBAL_COUNTER_LOCK: Mutex<()> = Mutex::new(());
        let _guard = GLOBAL_COUNTER_LOCK
            .lock()
            .unwrap_or_else(|err| err.into_inner());

        record_uplink_success(); // 从干净的一轮开始
        let before = snapshot().uplink_metrics_failed_total;

        assert!(record_uplink_failure(), "首条失败 = 新的一轮");
        assert!(!record_uplink_failure(), "同轮重试不重复计");
        assert_eq!(snapshot().uplink_metrics_failed_total, before + 1);

        record_uplink_success();
        assert!(record_uplink_failure(), "恢复后再断 = 新的一轮");
        assert_eq!(snapshot().uplink_metrics_failed_total, before + 2);

        record_uplink_success();
    }

    /// 「丢了多少」三个计数器：累加、0 不产生增量、可经 `snapshot` 读出。
    #[test]
    fn drop_counters_accumulate_through_the_public_entry_points() {
        static DROP_COUNTER_LOCK: Mutex<()> = Mutex::new(());
        let _guard = DROP_COUNTER_LOCK
            .lock()
            .unwrap_or_else(|err| err.into_inner());

        let before = snapshot();
        record_uplink_dropped_samples(3);
        record_flow_uplink_dropped(5);
        record_flow_kernel_dropped(7);
        // 0 是「本拍没丢」，不该产生增量。
        record_uplink_dropped_samples(0);
        record_flow_uplink_dropped(0);
        record_flow_kernel_dropped(0);

        let after = snapshot();
        assert_eq!(
            after.uplink_dropped_samples_total,
            before.uplink_dropped_samples_total + 3
        );
        assert_eq!(
            after.flow_uplink_dropped_records_total,
            before.flow_uplink_dropped_records_total + 5
        );
        assert_eq!(
            after.flow_kernel_dropped_packets_total,
            before.flow_kernel_dropped_packets_total + 7
        );
    }

    #[test]
    fn success_without_a_failure_is_a_no_op() {
        let mut failures = UplinkFailures::default();
        failures.success();
        assert_eq!(failures, UplinkFailures::default());
    }
}

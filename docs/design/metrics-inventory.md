# 指标采集清单（当前实现）

> 用途：一眼看清 agentd **现在**采什么、多久采一次、带哪些 label、什么情况下不出值。
>
> **规范性定义只维护两处**：[`metrics-data-spec.md`](./metrics-data-spec.md) §10（主机 / 进程 / 容器 / agent 自观测）
> 与 `wist-metrics` 的 `METRIC_SPECS`（含 Kafka / MySQL / PG / Doris）。本文是**运行态快照**，
> 新增或改名时请同步这三处，避免文档与注册表漂移。
>
> 对应版本：`wist-agentd 0.49.2-alpha` + **未发布**的主机指标改动（磁盘 IOPS / 互联网出入流量 /
> 文件系统 `device`+`disk_kind`）；`wist-metrics 0.22.1` + 未发布的同名注册项与 `disk_kind` label。

## 1. 采集与上送

| 项 | 当前值 |
|---|---|
| 主机三域采集周期 | **3s**（`scheduler::HOST_ROUND_INTERVAL`） |
| 指标上送周期 | 由网关 `collect_metrics` 授权下发，缺省 **15s**（`DEFAULT_METRICS_UPLINK_SECONDS`） |
| 样本时间 | 本轮采集完成时刻（UTC，毫秒）；**点采样**，不是发送时刻，也不是 60s 桶的结束时刻 |
| 序列身份 | `(name, agent, instance)` + 按需 label；选择类 label（`env` / `cluster` / …）由控制面下发 |
| `tenant_id` | **不由 agentd 写入**；下游按业务单元附加 |
| 前提 | 发现层产出采集目标 + 指标采集授权 + 上送通道启用；缺一不产生指标帧 |

每个上送步取最近一轮采集结果；`system_cpu_usage_ratio` 的值本身是最近 **60s** 窗口的派生量。

**时间桶约定**：主机采集每 3s 一轮、上送周期由 `MetricInterval` 决定（缺省 15s），
样本时间戳是采集完成时刻，**不对齐整分钟**。展示层按 1 分钟聚合时，若对照源（如云监控）
以「分钟窗口结束时刻」标注桶，需要把本侧样本归到所在分钟桶的结束时刻（两侧用同一种
桶标记约定）；采集侧不把样本时间前移或后移到未来/过去的整分，否则会破坏 `rate()`、
阈值告警时效与跨源 join。

## 2. 主机域（`system_*`）

### 2.1 CPU / 负载

| 指标 | 类型 | 单位 | label | 说明 |
|---|---|---|---|---|
| `system_cpu_seconds_total` | counter_f64 | s | `cpu`,`mode` | 逐核逐 mode 的累计秒（`user` / `nice` / `system` / `idle` / `iowait` / `irq` / `softirq` / `steal`）；权威源 |
| `system_cpu_usage_ratio` | gauge_f64 | 1 | — | **整机**使用率 0–1：`1 - idle 增量 / (经过时间 × 核数)`，60s 窗口；非 idle 的口径见下 |
| `system_load_average_1m` | gauge_f64 | 1 | — | 1 分钟负载 |
| `system_load_average_5m` | gauge_f64 | 1 | — | 5 分钟负载 |
| `system_load_average_15m` | gauge_f64 | 1 | — | 15 分钟负载 |

- **Windows**：`system_cpu_seconds_total` 的 `mode` 只有 `user` / `system` / `idle`
  （`NtQuerySystemInformation(SystemProcessorPerformanceInformation)` 的 100ns 计数；
  `KernelTime` 含 `IdleTime`，相减才是 `system`）。`system_load_average_*` **不产出**
  （Windows 没有这个内核概念，不伪造 0）；页面在缺负载均值时改用 `system_cpu_usage_ratio`。

- **CPU 口径**：`1 - idle 占比` 与参考 PromQL `1 - avg(rate(system_cpu_seconds_total{mode="idle"}))`
  都把 `iowait` / `steal` / `irq` / `softirq` 计为「非 idle」。对照云监控若其口径不含 `iowait`，
  查询侧需写成 `1 - (rate(idle) + rate(iowait)) / (经过时间 × 核数)` 再比较；
  低负载主机上 ~1% 的固定差先看 `agent_cpu_ratio`（agent 自身开销）以及 `iowait` / `steal` 分量，
  不要归因到采样取整。

### 2.2 内存

| 指标 | 类型 | 单位 | 说明 |
|---|---|---|---|
| `system_memory_total_bytes` | gauge_i64 | By | 物理内存总量 |
| `system_memory_available_bytes` | gauge_i64 | By | 可用内存 |
| `system_memory_usage_ratio` | gauge_f64 | 1 | 使用率 0–1 |
| `system_memory_swap_total_bytes` | gauge_i64 | By | **仅在配置了 swap 时上报** |
| `system_memory_swap_free_bytes` | gauge_i64 | By | 同上 |

### 2.3 磁盘容量（角色汇总）

| 指标 | 类型 | 单位 | 常量 label | 说明 |
|---|---|---|---|---|
| `system_disk_usage_ratio` | gauge_f64 | 1 | `disk_role`（`system` / `data`） | 角色汇总使用率 |
| `system_disk_total_bytes` | gauge_i64 | By | 同上 | 角色汇总容量 |
| `system_disk_available_bytes` | gauge_i64 | By | 同上 | 角色汇总可用量 |
| `system_disk_mounts` | gauge_i64 | 1 | `disk_role=data` | 数据盘挂载点数 |

- Linux：`system` = 根文件系统 `/`；`data` = 其余本地块设备挂载点（同一设备 bind mount 只算一次）。
- macOS / 其它 Unix：只报主盘（macOS 优先 Data 卷，回落 `/`）为 `system`，不产生 `data` 系列。

### 2.4 块设备 I/O

| 指标 | 类型 | 单位 | label |
|---|---|---|---|
| `system_disk_read_bytes_total` | counter_i64 | By | `device` |
| `system_disk_written_bytes_total` | counter_i64 | By | `device` |
| `system_disk_reads_total` | counter_i64 | 1 | `device` |
| `system_disk_writes_total` | counter_i64 | 1 | `device` |
| `system_disk_io_time_seconds_total` | counter_f64 | s | `device` |
| `system_disk_read_iops` | gauge_f64 | 1/s | `device` |
| `system_disk_write_iops` | gauge_f64 | 1/s | `device` |

IOPS 是**采集端按 60s 固定窗口**从 `system_disk_{reads,writes}_total` 求出的便利值（规范 §4.1）；
累计量仍是权威源，查询层可用 `rate()` 重算。Linux 从 `/proc/diskstats` 取读写操作数；macOS 的
`sysinfo` 只给累计字节、不给操作数，因此**不出** IOPS（不用字节数 / 块大小去猜）；
Windows 通过 `IOCTL_DISK_PERFORMANCE` 按整盘 `PhysicalDriveN` 取读写字节/次数与 `ReadTime+WriteTime`，
固定盘之外的网络盘/光驱/可移动盘不进入该枚举。

- **磁盘 I/O 口径**：`system_disk_io_time_seconds_total` 来自 Linux `/proc/diskstats` 的**第 13 列**
  （1-based，`io_ticks`，单位毫秒）÷ 1000，**不是**第 14 列 weighted `time_in_queue`；
  读写字节按第 6/10 列扇区数 × 512 B。解析实现在 `runtime/host.rs::parse_diskstats`，
  回归测试同时给了 `io_ticks=40ms` 与 `weighted=60ms` 并断言输出 `0.040`。
  Windows 没有 `io_ticks` 的直接等价字段：该项取 `IOCTL_DISK_PERFORMANCE` 的
  `(ReadTime + WriteTime) / 10_000_000` 秒（`ReadTime`/`WriteTime` 为 100ns 单位），
  `ReadCount`/`WriteCount` 为累计操作数；设备 label 为 `PhysicalDriveN`，按物理盘去重一次。
  因此如果主机空闲时原始计数器仍按固定比例增长，应直接在目标机读 `/proc/diskstats`
  第 13 列（以及第 7/11 列的读写耗时）复核，属于内核对 `io_ticks` 的统计口径/实际 I/O，
  采集侧不做补偿。

### 2.5 流采集出入流量（两个采集面）

| 指标 | 类型 | 单位 | label | 说明 |
|---|---|---|---|---|
| `system_network_internet_receive_bytes_total` | counter_i64 | By | `device` | 公网 → 本机的 L3 字节累计（相对被观测网卡：**in**） |
| `system_network_internet_transmit_bytes_total` | counter_i64 | By | `device` | 本机 → 公网的 L3 字节累计（相对被观测网卡：**out**） |
| `system_network_interface_receive_bytes_total` | counter_i64 | By | `device` | **指定网卡全流量**（`InterfaceFlow:iface:<name>`）的入向 L3 字节累计 |
| `system_network_interface_transmit_bytes_total` | counter_i64 | By | `device` | 同上，出向 |

- **两族序列绝不能相加**：`internet_*` 是「一端是公网的流量」，`interface_*` 是「这张卡上的
  全部流量」（含内网东西向）。同一张卡同时被两个面观测时，公网那部分在**两族里各计一次** ——
  那是两种口径，不是重复计。按 `agent` 汇总时只能选一族（或分开展示）。
- **`device` 是流采集观测的网卡**：`internet` 面是默认路由出口（多默认路由 / ECMP 会同时有
  多张）；`interface` 面是平台下发的 `iface:<name>`（包括 `wt0` 这类没有默认路由的覆盖网
  接口）。它**不是**主机全部网卡。
- **观测点**：Linux `tc` clsact ingress/egress（eBPF），不是 `/proc/net/dev`；经过被观测网卡的
  转发/NAT 流量且地址命中范围就会计入。多网卡 / 桥接 / 透明代理主机若业务公网卡不是默认路由
  出口，需授权 `InterfaceFlow:iface:<name>` 并读 `interface_*` 全流量族。`internet_*` 按主机
  可见 IP 判断公网；云 CLB/NAT/EIP 之后主机只看到私网地址的流量会按东西向过滤，与云侧公网
  带宽口径不能直接等同。
- 口径来自流采集（`FlowScope::Internet`：`src` / `dst` **任意一端是公网**，含入站；东西向不采，
  见 [`host-ebpf-flow-collection.md`](./host-ebpf-flow-collection.md) §10.2）。
- 数据是 60s 窗口的 `bytes`（Σ `skb->len`，**L3、不含 L2**，也不是线缆字节）；窗口要 settle
  `FLUSH_LAG_WINDOWS = 2` 个窗口后才 flush，所以指标最多滞后约 2 分钟——查询用 `rate(...[5m])`。
- 指标由 BPF 侧独立的 `(窗口, 网卡, 方向, 面)` 字节计数器累加，**不再从五元组聚合表/FLOW 记录**
  反推：高连接数主机上五元组 LRU（65536）淘汰、FLOW 每拍 4096 条的上限都不会让带宽指标偏低；
  带宽计数字节覆盖所有正常 IP 报文（含 GRE / ESP；链路本地/组播与 ICMPv6 ND/MLD 等噪声仍排除；FLOW 记录仍只出 TCP/UDP/ICMP/ICMPv6）。
- **只在流采集运行时累计**：无授权 / 内核不支持 / 权限不足 / 还没有 settled 窗口都**没有序列**
  （不补 0）；**采集停止后也不再重发冻结值**（否则 `rate()` 会把「没在采」读成 0 带宽），
  网卡热插拔后旧网卡的序列也停止，进程重启计数器归零。上送 FLOW 记录失败不影响计量
  （记的是观测到的流量）。
- **暂停 / 停机边界**：`stop()` 会把在途窗口强制 flush 并计入累计，但 `collecting = false` 后
  不再导出；恢复后计数器接续累加（跨空窗会有一次跳变）。那一窗的 FLOW 记录照常发出
  （`partial = paused | shutdown`），所以暂停点上「记录有、指标没导出」是预期行为。
- **流记录**的统计范围是 **TCP / UDP / ICMP / ICMPv6**；GRE / ESP 等其它 IP 协议不在五元组
  聚合里（记录不计入，只进 `kernel_dropped_packets`/可见性计数），但**带宽指标计入**。
  聚合表淘汰（窗口 `truncated`）与迟到包（`late_dropped`）会影响记录；带宽指标走独立字节计数器，
  不受表淘汰与批量上限影响。
- 生产口径：`HostFlow:auto` 固定出 `internet` 面；`InterfaceFlow:iface:<name>` 出 `full` 面。
  **不得**在 `internet` 名下混入东西向流量（那是另一族序列）。
- **与流记录对账**：一般情况下同一窗口内某 `(device, direction)` 的指标增量 ≈ 该窗口 FLOW 记录按
  `device`/`direction` 求和；差额来自**指标计入但记录不产出**的部分（GRE/ESP 等协议、五元组表
  淘汰/批量推迟、记录上送丢失）。指标是累计量且样本时间在窗口之后，只能按区间
  `increase()` / 求和比，不能拿单点逐窗对齐。指标帧失败只丢一个采样点（下次快照自动补上），
  FLOW 记录失败则永久丢。

### 2.5.1 Windows 网卡累计计数（NIC counters）

| 指标 | 类型 | 单位 | label | 说明 |
|---|---|---|---|---|
| `system_network_nic_receive_bytes_total` | counter_i64 | By | `device` | 接口自开机累计接收字节（`MIB_IF_ROW2.InOctets`） |
| `system_network_nic_transmit_bytes_total` | counter_i64 | By | `device` | 接口自开机累计发送字节（`OutOctets`） |
| `system_network_nic_receive_packets_total` | counter_i64 | 1 | `device` | 接收包（`InUcastPkts + InNUcastPkts`） |
| `system_network_nic_transmit_packets_total` | counter_i64 | 1 | `device` | 发送包（`OutUcastPkts + OutNUcastPkts`） |
| `system_network_nic_receive_errors_total` | counter_i64 | 1 | `device` | 接收错误（`InErrors`） |
| `system_network_nic_transmit_errors_total` | counter_i64 | 1 | `device` | 发送错误（`OutErrors`） |
| `system_network_nic_receive_discards_total` | counter_i64 | 1 | `device` | 接收丢弃（`InDiscards`） |
| `system_network_nic_transmit_discards_total` | counter_i64 | 1 | `device` | 发送丢弃（`OutDiscards`） |

- **口径**：Windows `GetIfTable2` / `MIB_IF_ROW2` 的 NIC 累计值，从开机累计，不是流采集的
  60s 窗口字节；**不是** `internet_*` 的公网面，也不是 `interface_*` 的 eBPF 全流量面。
  这两族与 `nic_*` 不能相加或互相替代。
- **device**：接口 GUID（小写、无花括号，与 network inventory 的 `net.if.guid` /
  resource_id 稳定键一致）；拿不到 GUID 时退回接口别名。
- **过滤**：`MIB_IF_ROW2.Type` 排除 loopback / tunnel / PPP；只收 `OperStatus = up` 且
  `HardwareInterface`、非 `FilterInterface` 的硬件接口；别名或描述命中
  `is_virtual_interface`（Hyper-V vEthernet、VMware、VirtualBox、TAP/Wintun、Tailscale 等）
  的虚拟适配器跳过。接口消失后不再产出；不出值时不补 0。
- 当前仅 Windows 产出本族指标；Linux/macOS 没有同口径的 NIC 累计计数实现。

### 2.6 文件系统（逐挂载点）

| 指标 | 类型 | 单位 | label |
|---|---|---|---|
| `system_filesystem_usage_ratio` | gauge_f64 | 1 | `mountpoint`,`fstype` |
| `system_filesystem_total_bytes` | gauge_i64 | By | `mountpoint`,`fstype` |
| `system_filesystem_available_bytes` | gauge_i64 | By | `mountpoint`,`fstype` |
| `system_filesystem_inodes` | gauge_i64 | 1 | `mountpoint`,`fstype` |
| `system_filesystem_inodes_free` | gauge_i64 | 1 | `mountpoint`,`fstype` |
| `system_filesystem_info` | gauge_i64 | 1 | `mountpoint`,`fstype`,`device`,`disk_kind` |

网络 / 伪文件系统（`nfs` / `fuse*` / `proc` / `sysfs` / `cgroup*` 等）被过滤，不进序列；inode 数拿不到时
只缺这两条，不补 0。

**容器 / K8s 内部挂载也不进序列**：`/var/lib/kubelet/**`（CSI globalmount、pod 卷 bind mount）、
`/var/lib/containerd/**`、`/var/lib/docker/**`、`/var/lib/containers/**`（podman / CRI-O）、
`/var/lib/rancher/**`（k3s / RKE2）、`/var/snap/microk8s/**`。它们随 Pod / 卷增长（路径带 UUID，
label 基数不可控）、容量由存储系统管理，不是宿主机文件系统；混进来会让 `host.disk.data.*`
把网络存储算成数据盘，一个卷满载还会触发主机盘告警。恰好挂在这些目录**本身**的数据盘仍保留。
（按默认路径前缀匹配：kubelet 自定义 `--root-dir` 或非标准运行时目录不在表内，需要时补前缀。）

`system_filesystem_info` 是**每挂载点一条 1 值序列**，回答「这块盘是什么」：

- `device`：挂载源（Linux 如 `/dev/sda1`、`/dev/mapper/vg-lv`；与块 I/O 的整盘 `device`
  不是同一粒度，不要混用做 join，按 `mountpoint` 关联）；
- `disk_kind`：介质类型 `ssd` / `hdd` / `unknown`（只看旋转介质，bus 类型看 `device` 名字；
  判不出就是 `unknown`，不猜）；
- 容量 / inode 测量序列**不**带这两个 label（避免断历史、避免与 I/O 维度重复）；
- 同一个挂载点取不到 `fstype` / `device` 时省略对应 label（与容量序列同口径）。

- **Windows** 同样逐卷产出上述容量与 `system_filesystem_info`：`mountpoint` 是 `C:\` 这类卷根，
  `fstype` 来自 `GetVolumeInformationW`，`device` 是卷 GUID，`disk_kind` 由
  `IOCTL_STORAGE_QUERY_PROPERTY` 判定；只枚举 `DRIVE_FIXED` 固定卷（网络盘/光驱/可移动盘不进入），
  **不产出 inode 指标**。`host.disk.system/data` 角色汇总与逐卷序列来自同一份固定卷枚举：
  前者是粗粒度汇总，后者是细粒度明细，不是两套口径。

### 2.7 身份与运行时长

| 指标 | 类型 | 单位 | label | 说明 |
|---|---|---|---|---|
| `system_uptime_seconds` | gauge_f64 | s | — | 开机时长 |
| `system_host_info` | gauge_i64 | 1 | `host_name`,`host_ip`,`os`,`arch`,`kernel` | 值恒为 1；主机可读身份**只**在这条序列上 |

### 2.8 条件与边界

- **不补 0**：拿不到的读数直接不发（swap 未配置、inode 不可用、数据盘不存在都属此类）。
- `system_cpu_usage_ratio` 需要窗口内至少两个采样点；以下情况**不出值**：
  首轮、idle 计数器回退（重启 / 热插拔）、核数变化、读数非法。
- `system_disk_{read,write}_iops` 同样需要窗口内至少两个采样点：设备首轮、读写计数器回退
  （设备重启 / 计数重置）、设备消失期间、同一 tick 内重复采集（窗口不足 1s）都不出值；
  设备存在且窗口够长时，0 次操作是真实值，照常上报。
- 网络流量指标来自流采集的 60s 窗口：**没有窗口就没有序列**（未授权 / 内核不支持 / 权限不足 /
  窗口尚未 settle 都不补 0）；某一方向真为 0 时（设备在场）照常上报 0。
- Windows `system_network_nic_*` 是网卡累计计数：接口下线 / 热插拔后不再产出，不保留冻结序列；
  上线接口的 0 次收发是真实值；回退由下游按 counter reset 处理。
- 内存总量未知时不发 `system_memory_usage_ratio`（避免伪造「很空」）。
- 主机身份（`host_name` / `host_ip` / `os` / `arch` / `kernel`）**不得**出现在测量序列上，
  否则改名 / 换 IP / 升级内核会把历史切断。

## 3. agent 自观测（`agent_*`）

| 指标 | 类型 | 单位 | label | 说明 |
|---|---|---|---|---|
| `agent_memory_bytes` | gauge_i64 | By | — | agent 进程自身内存占用，各平台取其用户可见口径：macOS = `phys_footprint`（= `top` 的 `MEM` 列 / 活动监视器），Linux = `VmRSS`（= `top` 的 `RES`） |
| `agent_cpu_ratio` | gauge_f64 | 1 | — | **agent 进程自身** CPU，单核口径（`1.0` = 占满一个核，可 > 1） |
| `agent_cpu_cores` | gauge_i64 | 1 | — | 逻辑核数（把单核口径换算成整机占比的分母） |
| `agent_admin_latency_seconds` | gauge_f64 | s | — | 最近一次成功的管理面交互耗时 |
| `agent_discovery_policy_version` | gauge_i64 | 1 | — | 已生效的发现策略版本（阶标，不进趋势） |
| `agent_uplink_metrics_failed_total` | counter_i64 | 1 | — | 指标上送失败累计（每轮中断 +1，进程生命周期内） |
| `agent_uplink_dropped_samples_total` | counter_i64 | 1 | — | 指标帧失败时没送出去的采样条数（与「中断轮次」分开计） |
| `agent_flow_uplink_dropped_records_total` | counter_i64 | 1 | — | FLOW 记录**最终丢弃**的条数（= 溢出 + 过期 + 无法重发） |
| `agent_flow_kernel_dropped_packets_total` | counter_i64 | 1 | — | 内核侧丢弃的包数（BPF `drops`：噪声地址 / 不支持协议 / 聚合表更新失败） |
| `agent_flow_records_collected_total` | counter_i64 | 1 | — | 采集到的 FLOW 记录条数（**重发不入账**；送达率的分母） |
| `agent_flow_records_sent_total` | counter_i64 | 1 | — | 送达的 FLOW 记录条数（含重发成功） |
| `agent_flow_pending_records` | gauge_i64 | 1 | — | 待发队列里的记录条数（状态量，0 也发） |
| `agent_flow_pending_bytes` | gauge_i64 | 1 | — | 待发队列占用的字节数（状态量） |
| `agent_flow_pending_oldest_age_seconds` | gauge_i64 | `s` | — | 待发队列里最老一条的年龄（提前报警信号） |
| `agent_flow_uplink_retried_records_total` | counter_i64 | 1 | — | 重发救回的记录条数（只用于观测，不进采集量） |
| `agent_flow_overflow_dropped_records_total` | counter_i64 | 1 | — | 队列达上限而丢掉**最旧**记录的条数 |
| `agent_flow_expired_dropped_records_total` | counter_i64 | 1 | — | 超存活时间（或采集/上送已停而主动放弃）丢弃的条数 |
| `agent_flow_unretryable_dropped_records_total` | counter_i64 | 1 | — | 写了一半等无法安全重发而丢弃的条数 |
| `agent_collect_targets` | gauge_i64 | 1 | `target_kind`,`outcome` | 每批按目标类型 × 结果的目标数（`dropped` 也记账） |

`agent_*` 的 `instance` 与主机指标一致（host resource id），可直接与 `system_host_info` 关联。
这**不改变**测量对象：它们仍然描述 agent 自己。

FLOW 那组的读法（三份账，**不能互相代替**）：

```
送达率  = rate(agent_flow_records_sent_total)      / rate(agent_flow_records_collected_total)
重发率  = rate(agent_flow_uplink_retried_records_total)
丢率    = rate(agent_flow_uplink_dropped_records_total) / rate(agent_flow_records_collected_total)
```

不变量（同一拍末读）：`collected = sent + pending + dropped`。重发只在 `pending → sent` 移动，
**不进** `collected` —— 否则重发会让「丢了多少」算成负值。`pending_oldest_age_seconds` 是唯一
能**提前**报警的信号：它逼近下游回看窗口时，`dropped` 一定跟着涨。

### 3.1 `agent_cpu_ratio` 与 `system_cpu_usage_ratio` 的区别

| | `agent_cpu_ratio` | `system_cpu_usage_ratio` |
|---|---|---|
| 测量对象 | **agent 进程自身** | **主机整机** |
| 数据源 | `/proc/self/stat`（Linux）/ `getrusage(RUSAGE_SELF)`（macOS） | `/proc/stat` 各核 idle（Linux）/ `host_processor_info`（macOS） |
| 口径 | 单核比例，可 > 1 | 0–1 的整机比例 |
| 窗口 | 相邻两次读数的间隔 | 60s 滑动窗口 |

```promql
# agent 进程占整机的比例（0–1）
agent_cpu_ratio / agent_cpu_cores

# 主机整机使用率（0–1）——不要用 agent_cpu_ratio 代替
system_cpu_usage_ratio
```

## 4. 进程与容器

### 4.1 进程（`process_*`，`collection_kind=process_metrics`）

身份：`instance = <host>:proc:<identity>`（可执行文件 + 启动时间，**不含 PID**）。

| 指标 | 类型 | 单位 | label | 说明 |
|---|---|---|---|---|
| `process_memory_rss_bytes` | gauge_i64 | By | — | 常驻内存 |
| `process_cpu_seconds_total` | counter_f64 | s | — | 进程累计 CPU 秒 |
| `process_state` | gauge_i64 | 1 | `state` | 一热：状态进 label，值恒为 1 |
| `process_pid` | gauge_i64 | 1 | — | 当前 PID（只作值，不作 label） |

### 4.2 容器（`container_*`，`collection_kind=container_metrics`）

归属采集面：`ContainerMetrics`（单元 `linux-container-metrics`，来源 `ContainerMetrics/auto`）。
**容器目标只在那个面被授权时产出**：没授权的机器不会“顺手”上送容器序列。

身份：`instance = <host>:ctr:<container_id>`（cgroup 口径）。

**载体现状**：Linux 走宿主 `/proc` + 运行时根目录（`/run/containerd/...`、`/run/docker/runtime-runc/moby`）；
macOS 的 cgroup 在独立的 Linux VM 里，宿主读不到 —— 所以 macOS 上容器**能被发现**（`container_names` 进事实摘要，
供知识库门控与数据库自探），但**不产出 `container` target**。

**零目标有两种含义，必须分开报**（`ProbeOutput.unobserved` → `MetricsTargetView.container_scan_error`）：

| 本机情况 | 扫描结论 | 采集记账 |
|---|---|---|
| 运行时根目录不存在（没装 / 没起） | 空集 | `no_targets`（信息级，不算阻塞） |
| 运行时在，但**读不了**（非 root 读 `/run/containerd` 的 0700 / macOS Docker socket 不可达） | 看不见 | `target_not_ready` + 具体原因（阻塞项，指向要修的权限） |
| 运行时在、读得到、确实 0 个容器 | 空集 | `no_targets` |

> 把「看不见」静默当成「没有容器」是错的：前者需要人修权限，后者什么也不用做。
> 日志侧对应 `event=ContainerScanUnreadable location="..." detail="..."`。

| 指标 | 类型 | 单位 | label | 说明 |
|---|---|---|---|---|
| `container_memory_rss_bytes` | gauge_i64 | By | — | 容器内存 |
| `container_cpu_seconds_total` | counter_f64 | s | — | 容器累计 CPU 秒 |
| `container_state` | gauge_i64 | 1 | `state` | 一热：状态进 label，值恒为 1 |
| `container_pid` | gauge_i64 | 1 | — | 主进程 PID（只作值） |

## 5. Kafka（`kafka_*`，`collection_kind=kafka_broker_metrics`）

- **身份**：broker 级 `instance = kafka:<cluster>:<node_id>`；集群级 `instance = kafka:<cluster>`（离线分区、消费组读数）。
- **周期**：拓扑 / 分区 / 容量 / 组状态 **30s**（`[kafka] interval_ms`）；消费组 lag **60s**（`lag_interval_ms`，单独节奏）；单次超时 5s。
- **前提**：Kafka 集群自探命中 + 采集授权 + 凭据（`secrets/kafka/<key>/`，SCRAM/TLS 见 [`kafka-sasl-implementation.md`](./kafka-sasl-implementation.md)）。
- **上限**：单轮最多 `max_groups`（默认 200）个消费组；`lag_group_allowlist` 非空时忽略阈值、只采名单内的组。

| 指标 | 类型 | 单位 | label | 说明 |
|---|---|---|---|---|
| `kafka_broker_up` | gauge_i64 | 1 | — | broker 可达 |
| `kafka_broker_role_is_controller` | gauge_i64 | 1 | — | 是否 controller |
| `kafka_partition_count` | gauge_i64 | 1 | — | 分区数 |
| `kafka_partition_under_replicated` | gauge_i64 | 1 | — | 副本不足的分区数 |
| `kafka_partition_offline` | gauge_i64 | 1 | — | 离线分区数（集群级） |
| `kafka_log_dir_size_bytes` | gauge_i64 | By | — | 全部 log dir 合计大小 |
| `kafka_log_dir_usable_bytes` | gauge_i64 | By | — | 可用空间；仅 `DescribeLogDirs v4` 才有，老 broker 少这一条 |
| `kafka_consumergroup_lag` | gauge_i64 | 1 | `group`,`topic` | 消费积压（按 topic 求和） |
| `kafka_consumergroup_state` | gauge_i64 | 1 | `group`,`state` | 一热：`stable` / `rebalancing` / `empty` / `dead`，值恒为 1 |

> 组名与 topic 是业务标识，只做 label；拿不到容量的 broker **不发** `kafka_log_dir_size_bytes`（不补 0，0 会被当成「磁盘空」）。

## 6. MySQL / TiDB（`mysql_*`，`collection_kind=mysql_metrics`）

- **身份**：`instance = mysql:<host>:<port>`（容器场景用凭据 key，重启换 IP 不断档）。
- **周期**：30s（`[mysql] interval_ms`）；单轮总超时 5s。
- **凭据**：只读账号 `wist-probe`，密码 `secrets/mysql/<key>/password`；有 `ca.pem` 时升级为 `VerifyCa`，否则 `Preferred`。
- **约定**：读不到的键记 warning 并跳过；不是副本就不出 `mysql_replication_*`（TiDB / 单机 MySQL 走这条路）。

| 指标 | 类型 | 单位 | 说明 |
|---|---|---|---|
| `mysql_up` | gauge_i64 | 1 | 实例可达 |
| `mysql_uptime_seconds` | gauge_i64 | s | 运行时长 |
| `mysql_connections_current` | gauge_i64 | 1 | 当前连接数 |
| `mysql_connections_max` | gauge_i64 | 1 | 连接数上限 |
| `mysql_threads_running` | gauge_i64 | 1 | 正在运行的线程 |
| `mysql_queries_total` | counter_i64 | 1 | 累计查询数 |
| `mysql_slow_queries_total` | counter_i64 | 1 | 累计慢查询 |
| `mysql_aborted_connects_total` | counter_i64 | 1 | 累计异常连接 |
| `mysql_received_bytes_total` | counter_i64 | By | 累计接收字节 |
| `mysql_sent_bytes_total` | counter_i64 | By | 累计发送字节 |
| `mysql_innodb_buffer_pool_pages` | gauge_i64 | 1 | buffer pool 页数 |
| `mysql_innodb_buffer_pool_pages_free` | gauge_i64 | 1 | buffer pool 空闲页数 |
| `mysql_innodb_buffer_pool_size_bytes` | gauge_i64 | By | buffer pool 大小 |
| `mysql_threads_created_total` | counter_i64 | 1 | 累计创建的连接线程（churn） |
| `mysql_tmp_disk_tables_total` | counter_i64 | 1 | 累计落盘的临时表 |
| `mysql_innodb_row_lock_waits_total` | counter_i64 | 1 | 累计行锁等待 |
| `mysql_innodb_row_lock_time_seconds_total` | counter_i64 | s | 累计行锁等待时间（毫秒 → 秒） |
| `mysql_innodb_rows_read_total` | counter_i64 | 1 | 累计读取行数 |
| `mysql_open_files` | gauge_i64 | 1 | 打开的文件句柄 |
| `mysql_open_tables` | gauge_i64 | 1 | 打开的表 |
| `mysql_xact_longest_seconds` | gauge_i64 | s | 最久事务时长 |
| `mysql_locks_blocked_sessions` | gauge_i64 | 1 | 被锁阻塞的会话数 |
| `mysql_replication_lag_seconds` | gauge_f64 | s | 复制延迟（仅副本） |
| `mysql_replication_running` | gauge_i64 | 1 | 复制线程是否运行（仅副本） |

## 7. PostgreSQL（`pg_*`，`collection_kind=pg_metrics`）

- **身份**：`instance = postgres:<host>:<port>`。
- **周期**：30s（与 MySQL 共用 `[postgres] interval_ms`）；单轮总超时 5s。
- **凭据 / 约定**：与 MySQL 同形；不是副本不出 `pg_replication_*`。

| 指标 | 类型 | 单位 | 说明 |
|---|---|---|---|
| `pg_up` | gauge_i64 | 1 | 实例可达 |
| `pg_uptime_seconds` | gauge_i64 | s | 运行时长 |
| `pg_connections_current` | gauge_i64 | 1 | 当前连接数（**仅 client backend**） |
| `pg_connections_client` | gauge_i64 | 1 | 按 `state` 拆的客户端连接（`active` / `idle` / `idle_in_transaction`） |
| `pg_locks_blocked_sessions` | gauge_i64 | 1 | 被锁阻塞的会话数 |
| `pg_locks_max_blocked_query_seconds` | gauge_i64 | s | 被阻塞查询的总时长（从 `query_start` 起算） |
| `pg_xact_longest_seconds` | gauge_i64 | s | 最久事务 |
| `pg_xact_idle_in_transaction_seconds` | gauge_i64 | s | 最久 `idle in transaction` |
| `pg_wait_sessions` | gauge_i64 | 1 | 按 `wait_type` 聚合的等待会话数 |
| `pg_checkpoint_requested_total` | counter_i64 | 1 | 累计强制 checkpoint |
| `pg_checkpoint_buffers_backend_total` | counter_i64 | 1 | 后端进程刷脏页次数 |
| `pg_wal_bytes_total` | counter_i64 | By | 累计 WAL 字节 |
| `pg_wal_buffers_full_total` | counter_i64 | 1 | WAL buffer 写满次数 |
| `pg_io_bytes_total` | counter_i64 | By | 按 `op`（read/write/extend/evict）+ `backend` 拆的 IO 字节 |
| `pg_temp_files_total` | counter_i64 | 1 | 累计临时文件个数 |
| `pg_dead_tuples` | gauge_i64 | 1 | 死元组（TopN 表，`table` label） |
| `pg_xid_age` | gauge_i64 | 1 | `age(datfrozenxid)` |
| `pg_replication_slot_retained_bytes` | gauge_i64 | By | 复制槽保留的 WAL（`slot` label） |
| `pg_replication_slots_inactive` | gauge_i64 | 1 | inactive 复制槽数 |
| `pg_archive_failed_total` | counter_i64 | 1 | 归档失败次数 |
| `pg_connections_max` | gauge_i64 | 1 | 连接数上限 |
| `pg_xact_commit_total` | counter_i64 | 1 | 累计提交事务 |
| `pg_xact_rollback_total` | counter_i64 | 1 | 累计回滚事务 |
| `pg_deadlocks_total` | counter_i64 | 1 | 累计死锁 |
| `pg_temp_bytes_total` | counter_i64 | By | 累计临时文件字节 |
| `pg_disk_read_bytes_total` | counter_i64 | By | 累计读盘字节 |
| `pg_cache_hit_bytes_total` | counter_i64 | By | 累计命中缓存字节 |
| `pg_database_size_bytes` | gauge_i64 | By | 数据库大小 |
| `pg_replication_lag_seconds` | gauge_f64 | s | 复制延迟（仅副本） |
| `pg_replication_running` | gauge_i64 | 1 | 复制线程是否运行（仅副本） |

## 8. Doris（`doris_*`，`collection_kind=doris_metrics`）

- **身份**：`instance = doris:<host>:<port>`（FE）；读数按 **BE** 拆开，`be` label = `ip:heartbeat_port`。
- **周期**：30s（`[doris] interval_ms`，与 `[postgres]` 同形）；单轮总超时 5s。
- **查询**：只从本机 FE 读 `SHOW BACKENDS`（不依赖审计日志、不读 compaction 明细）。
- **边界**：BE 掉线时该 BE 的序列**消失**，不补 0；只看集群合计会把「一台写满、其余空闲」看成整体有余量。

| 指标 | 类型 | 单位 | label | 说明 |
|---|---|---|---|---|
| `doris_be_up` | gauge_i64 | 1 | `be` | BE 存活 |
| `doris_be_capacity_bytes` | gauge_i64 | By | `be` | BE 容量 |
| `doris_be_available_bytes` | gauge_i64 | By | `be` | BE 可用空间 |
| `doris_be_tablets` | gauge_i64 | 1 | `be` | BE tablet 数 |
| `doris_be_data_used_bytes` | gauge_i64 | By | `be` | BE 已用数据量 |
| `doris_be_used_ratio` | gauge_f64 | 1 | `be` | 磁盘使用率（0..1） |
| `doris_be_max_disk_used_ratio` | gauge_f64 | 1 | `be` | 单盘最高使用率 |
| `doris_be_mem_used_bytes` | gauge_i64 | By | `be` | BE 已用内存 |
| `doris_be_mem_limit_bytes` | gauge_i64 | By | `be` | BE 内存上限 |
| `doris_be_cpu_cores` | gauge_i64 | 1 | `be` | BE CPU 核数 |
| `doris_be_running_queries` | gauge_i64 | 1 | `be` | BE 正在跑的查询 |

## 9. 常用查询

```promql
# 主机 CPU 使用率（0–1）
system_cpu_usage_ratio

# 主机 CPU 使用率 + 主机名 / IP
system_cpu_usage_ratio
  * on(agent, instance) group_left(host_name, host_ip) system_host_info

# 逐核 user 时间（rate）
rate(system_cpu_seconds_total{mode="user"}[5m])

# 磁盘读写 IOPS（逐设备，采集端 60s 窗口便利值）
system_disk_read_iops or system_disk_write_iops

# 同一个量用累计量重算（窗口可自己选；与上面口径一致）
rate(system_disk_reads_total[5m])
rate(system_disk_writes_total[5m])

# 内存使用率
system_memory_usage_ratio

# 互联网出入带宽（字节/秒，逐网卡；窗口更新粒度 60s，用 5m 拉平）
rate(system_network_internet_receive_bytes_total[5m])
rate(system_network_internet_transmit_bytes_total[5m])

# 整机出入口带宽合计（多网卡）
sum by (agent) (rate(system_network_internet_receive_bytes_total[5m]))
sum by (agent) (rate(system_network_internet_transmit_bytes_total[5m]))

# 最紧张的挂载点
topk(1, system_filesystem_usage_ratio)

# agent 进程的 CPU（单核口径）
agent_cpu_ratio

# Kafka：消费积压 TopN（按组 + topic）
topk(10, kafka_consumergroup_lag)

# Kafka：副本不足分区总数
sum(kafka_partition_under_replicated)

# MySQL / PG：复制延迟最差的副本
topk(3, mysql_replication_lag_seconds or pg_replication_lag_seconds)

# Doris：按 BE 看剩余空间
doris_be_available_bytes
```

## 10. 维护约定

1. 新增 / 改名 / 改单位：先改 `wist-metrics::METRIC_SPECS`，再改 [`metrics-data-spec.md`](./metrics-data-spec.md) §10，
   最后同步本文；按 §0.1 的破坏性变更流程走。
2. 本文不引入新的口径描述；有冲突时以 `metrics-data-spec.md` 与注册表为准。
3. 条件上报（不补 0、窗口不足不出值、副本才有 replication_*）属于实现语义，改动时同步 §2.8、§6、§7、§8。

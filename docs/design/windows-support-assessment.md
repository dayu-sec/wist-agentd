# wist-agentd Windows 支持评估（采集技术视角）

> 文档状态：**评估稿**，2026-12-12。
> 标 `[已核对]` 的结论在仓库源码中逐条核对过（附文件与函数/行号）；
> 标 `[待验证]` 的是平台通识判断，**未在 Windows 实机上验证**，动手前应先做最小样例。

## 1. 结论

1. **当前不支持 Windows，且这是一个明确的设计边界**，不是"没试过"：发布矩阵、服务托管、执行面、安装链路都只有 Linux / macOS 两条腿。
2. **不是"加一个 target 编译一下"就能支持**。agentd 的核心价值来自操作系统事实（`/proc`、cgroup、eBPF、journald、flock、POSIX 进程控制），Windows 上几乎每一层都要换事实来源；代码里现存的 `#[cfg(not(unix))]` 兜底多为**空实现**，硬编出来的制品会**静默给出错误事实**，比编译失败危险。
3. 采集技术上有 **5 条跨平台"事实语义"必须先定义**（进程身份、文件身份、端点归属、网卡稳定键、CPU/内存口径），否则数据能进库但对不上人、对不上服务。
4. 量级（**估算，非仓库既有结论**）：只做"能装、能起、能上报状态 + 文件日志 + 基础主机指标，执行面自报空能力"的最小可用版本，约 **4~8 人周**；做到与 Linux 等价（执行面、升级、调查面、数据库自探、流量）是**数月级**，风险集中在**升级换件**、**日志目录自发现**、**流量采集**三处。

## 2. 当前支持边界（证据）

| 维度 | 现状 | 位置 `[已核对]` |
|---|---|---|
| 平台声明 | `Linux or macOS (uses libc and sysinfo)` | `README.md` Requirements |
| 运维前提 | 操作系统：Linux（systemd/upstart）、macOS（launchd） | `docs/usage/agentd-install-and-usage.md` §1 |
| 发布矩阵 | `x86_64-unknown-linux-musl`、`aarch64-unknown-linux-musl`、`aarch64-apple-darwin` | `.github/workflows/release.yml` `build-matrix.matrix` |
| 服务托管 | 仅 `Systemd` / `Upstart` / `Launchd`；非 linux/macos 返回 `None` | `src/service/mod.rs` `ServicePlatform::current` |
| 升级重启 | 非 linux/macos 缺省回落 `systemctl restart`（代码注释："目前不支持服务托管"） | `src/upgrade.rs` `default_restart_plan` |
| 执行面平台 | 非 linux/macos → `None` → 所有 op 一律 `unsupported_platform` | `src/exec/opcode/mod.rs` `current_platform` / `execute` |
| 安装链路 | 按 `uname -s` 只认 `Darwin` / `Linux`；tar.gz + POSIX shell | `wist-gateway/src/api/install.sh` 平台校验段 |

## 3. 为什么"能编译"不等于"能用"

代码中大量 `#[cfg(not(unix))]` 分支是**空实现**。在 Windows 上它们不报错，只是安静地给出假事实：

| 面 | 位置 `[已核对]` | Windows 上的行为 | 后果 |
|---|---|---|---|
| 单实例锁 | `src/single_instance.rs` `try_lock`（not unix） | 恒返回 `Ok(())` | 两个 agentd 可同时运行、同时上报/执行 |
| 进程终止 | `src/exec/process_control_support.rs` `send_terminate` / `force_kill` | `Ok(())` / `Ok(false)` | 执行器杀不掉失控作业 |
| 进程存活 | 同文件 `process_exists` | 恒 `Ok(false)` | 恢复守护把**正在跑**的作业判成"进程已死" |
| 进程身份 | 同文件 `process_identity_token` | 恒 `Ok(None)` | "作业还是不是那个作业"无法判定 |
| 端点发现 | `src/discovery/endpoint.rs` `discover_service_endpoints` | **返回空表**（不报 unsupported） | 页面显示"这台机没有服务在听" |
| CPU 时间 | `src/telemetry/metrics/cpu.rs` `platform` 模块 | 恒返回空 `Vec` | 没有 CPU 使用率 |
| 磁盘容量 | `src/telemetry/metrics/runtime/host.rs` `collect_primary_disk_usage` | 只找 `/` 挂载点 | Windows 上无任何容量事实 |
| 进程表 | `src/sys_proc.rs` `imp::snapshot`（非 Linux） | 执行 `ps -axo` | Windows 无 `ps` → 整表失败 |
| 系统日志 | `src/telemetry/exporters.rs`、`src/kmsg.rs` | 只有 journalctl / `/dev/kmsg` | 事件日志采不到，崩溃遗言无兜底 |

**取向：所有未实现的采集面必须返回"未观测 + 原因码"，不得返回空集或零值。** 本仓已有这套纪律（`ProbeOutput.unobserved`、`AgentLocalCollection` 五状态、`collection_reason_kind` 闭集），移植时直接沿用，不要绕开。

## 4. 采集技术难点（按"踩了难查"排序）

### 4.1 进程身份与 PID 复用（最致命）

现状：Linux 用 `/proc/<pid>/stat` 的 `starttime` → `linux_proc_start:<n>`；macOS 用 `ps -o lstart=` → `ps_lstart:<str>`（`src/exec/process_control_support.rs`、`src/sys_proc.rs` 顶部注释）。身份令牌持久化在 `state/running/*`，是"作业还是不是那个作业"的唯一判据。

Windows 上的坑：

- **令牌必须是 `GetProcessTimes` 的 `CreationTime`（100ns FILETIME）**。不要用 `sysinfo` 的 `start_time`：它是"自 boot 起的秒"，同秒内 PID 复用会直接撞令牌。
- **权限分界线**：`PROCESS_QUERY_LIMITED_INFORMATION` 拿不到命令行；`SeDebugPrivilege` 才读得到其他用户进程；PPL 进程（Defender 等）一律拒绝。这是常态而非异常，必须体现为"部分进程看不见"的未观测记录。
- **取数方式**：一次 `NtQuerySystemInformation(SystemProcessInformation)` 拿全表，遵守本仓"一轮一张表"的纪律（`sys_proc.rs` 模块注释）。**不要用 WMI `Win32_Process`**：大机器秒级起步且可能挂死。
- **状态字母表**：`ProcRow.state: char` 是 R/S/D/Z 语义，Windows 没有 D/Z，硬套会让 IO 等待归因失效。需要独立映射，并同步调整 `process_state_label` 的消费者。

### 4.2 日志文件身份与句柄复用（本仓实现会**静默退化**，已确认）

现状（`[已核对]`）：

- `fs_ident::device_id / inode` 非 unix 返回 `None`（`src/telemetry/logs/files/fs_ident.rs`）。
- `OpenLogFile::points_at` 规则："任一侧拿不到 `(dev, ino)` 一律当不是同一个文件"（`src/telemetry/logs/files/file_reader.rs`）。
- `FileHandleCache::acquire` 用 `points_at` 找可复用句柄（`src/telemetry/logs/files/file_handles.rs`）。

**结论：Windows 上句柄缓存 100% 未命中，每批读取都重新 `open`。** 而该模块存在的理由就是"稳态 0 次 open"（避免"读 `audit.log` → 产生审计记录 → 再读"的反馈环）。同时 `stable_file_id` 退化为 `path:<canonical>:fingerprint:<…>`，指纹只有**头 32 字节**（`read_prefix_async`）——固定 header 的日志（IIS / .NET / 国产中间件很常见）轮转后会判成同一个文件，导致**漏采或重采**。

Windows 上还需要：

- **打开共享模式**：Rust `File::open` 不带 `FILE_SHARE_DELETE`，服务独占写日志时连读都读不了（报出来却是"权限不足"）。必须经 `std::os::windows::fs::OpenOptionsExt::share_mode(FILE_SHARE_READ|WRITE|DELETE)`。这属于平台层——**不要**在 `src/telemetry/logs` 内部加 `cfg(target_os)`，否则会破坏 `src/telemetry/logs/platform_guard.rs` 的守卫（该测试禁止日志链路出现平台分支）；正确做法是扩展 `fs_ident` / 打开封装这一层。
- **rename 轮转**：Windows 上有打开句柄时 `MoveFile` 失败（除非 share-delete）。真实形态常是"新文件先建、旧文件改名失败"，与 Linux 的 copytruncate 完全不同 → 判据要靠"size 回退 + 指纹变化"，并与 checkpoint 回绕对齐（`read_from_open_async` 里的 `bounded_offset`）。
- **路径语义**：大小写不敏感（同文件两个 key）、`\` 分隔、UNC、>260 字符长路径、junction / symlink 别名（Linux 上 `/var` → `/private/var` 那类问题在 Windows 上只会更多）。`glob_match.rs` 的 `literal_separator(true)` 在 Windows 上的分隔符与转义语义 `[待验证]`，必须补 Windows 用例。
- **编码**：本仓立场是"非 UTF-8 字节丢弃而不是替换"（`exporters.rs` 单测 `invalid_utf8_bytes_are_dropped_not_replaced`）。但 Windows Server 上 **UTF-16LE / GBK 日志极常见**：UTF-16LE 经 `from_utf8_lossy` 会变成满屏 `\0` 与乱码，且会被 `prefix_looks_binary`（含 `0` 即判二进制）**整份跳过** → 现场现象是"文件在写、就是没数据"。需要显式编码配置或探测，并写进输入契约。
- **换行**：CRLF，`\r` 会跟字段值一起进下游；字段提取/正则普遍带尾巴。

### 4.3 监听端点归属（看起来更简单，其实更容易错）

现状：Linux 按网络命名空间去重后读 `/proc/<pid>/net/{tcp,tcp6,udp,udp6}`（Pod 自己的 netns 也能看到）+ `/proc/<pid>/fd` 反查 socket inode；macOS 用 libproc（`src/discovery/endpoint.rs` + `endpoint_linux.rs` / `endpoint_macos.rs`）。Windows 用 `GetExtendedTcpTable(TCP_TABLE_OWNER_PID_ALL)` 直接给 PID：

- 端点表与进程表**不是同一时刻的快照** → PID 可能已复用。`ObservedServiceEndpoint` 的 `socket_inode` 与 `binding_confidence` 就是表达"归属可信度"的字段，Windows 实现不得退化成"有 PID 即 100%"。
- **同端口多进程 bind**（`SO_REUSEADDR` / `SO_EXCLUSIVEADDRUSE`）在 Windows 上是常态 → 必须报 `shared_socket` 并保留多个候选。
- **双栈重复**：`0.0.0.0` 与 `::` 各占一行，是否真的两条还取决于 `IPV6_V6ONLY`。
- **系统保留端口**：Hyper-V / WinNAT 会大段占用动态端口范围，宿主表里大量端口归属 `svchost`；不排除会产出"svchost 在听 49xxx"的垃圾资产。
- **容器**：Windows 容器走 HNS + NAT/透明网络，宿主看到的是 HNS 代理端口，容器内 PID 在宿主不可见 —— 与 Linux netns（读容器自己的 `/proc/<pid>/net/tcp`，见 `discovery/db_source.rs`）是两套模型。

### 4.4 Windows 事件日志（是**另一个数据源**，不是文件）

现状：`src/telemetry/exporters.rs` 只有 `journalctl-unit` / `journalctl-shutdown`，游标是 journald 字符串；`src/kmsg.rs` 只有 `/dev/kmsg`。

需要新增一条 exporter（`wevtapi` 或 `wevtutil`），坑位：

- 游标是 **`EventRecordID` / bookmark**，断点续采不能用文件偏移；通道（Security/System/Application/自建）≠ unit。
- `Security` 通道需要 `SeSecurityPrivilege`，且**默认审计策略下可能根本没有目标事件** —— "通道空"与"没权限"必须给不同原因码。
- 消息文本要解析 message DLL；精简镜像/老服务器缺 DLL 时只剩 `EventID` + 参数，前端不能假设"总有可读描述"。
- `.evtx` 被内核占用：直接读文件需 VSS 或 copy。
- WEC 转发主机上，本地日志是"别人机器的事件"，`Computer` 字段才是归属 —— 弄错会把资产挂错主机。

### 4.5 流量采集（最贵，且有产品级陷阱）

- Windows 没有 tc/eBPF。`src/telemetry/flows/` 现在的 `NotBuilt` 诚实上报是唯一"体面降级"的采集面，首版应保持。
- 三条候选路各有硬伤：
  1. ETW `Microsoft-Windows-Kernel-Network`：**`NT Kernel Logger` 会话是全机单例**。WPR、Sysmon、其它 ETW 采集器占了会话，你就起不来；抢占会踢断对方。这是"能否与客户机上现有工具共存"的产品问题。
  2. ETW provider（`Microsoft-Windows-TCPIP`）：事件量大、需提权、字段完整度随版本变化。
  3. WFP callout 驱动：要内核驱动签名（EV 证书 + 微软 attestation），等于另起一个产品。
- **不要用网卡计数冒充流记录**：`GetIfTable2` / `GetIpStatisticsEx` 便宜但只有字节/包计数；本仓 `HostFlow` 是窗口化五元组聚合，语义不同。
- **网卡标识**：`InterfaceFlow` 的 target 是网卡名（`src/telemetry/flows/iface.rs` 按名字找卡）。Windows 上 `eth0`/`en0` 不存在，`ifAlias`（"以太网"）、`ifDescr`、`ifIndex`、GUID 四者并存且 `ifIndex` 会变。必须定稳定键（建议 interface GUID），否则网关下发的授权永远对不上。`looks_virtual` 里的 `veth/docker/br-` 前缀判断也要换成 Hyper-V / vSwitch / `vEthernet` 判据。

### 4.6 主机指标：口径比实现难

- **CPU**：`GetSystemTimes` 只有全机 idle/kernel/user；per-core 需 `NtQuerySystemInformation(SystemProcessorPerformanceInformation)`。进程 CPU 是 FILETIME 差值 / 核数，`>100%` 的表示约定与 Linux 不同 —— `system_cpu_usage_ratio` 必须写清是"单核百分比"还是"全机百分比"。
- **磁盘**：`collect_primary_disk_usage` 只找 `/` 挂载点，Windows 是 `C:\` → 采不到容量。要按**卷**去重（不是盘符），跳过网络盘/映射盘，标注 BitLocker 锁定卷与 CSV（集群共享卷）。
- **内存**：`sysinfo` 可用，但 Working Set / Private Bytes / Commit 三口径要选一并写清；Linux `rss` 与 Windows working set 不完全等价（共享页）。
- **缺失能力必须显式**：iowait、PSI、D 状态在 Windows 不存在。`load.sample` 的"平台能力"字段要如实填"没有"，不能填 0。

### 4.7 日志目录自发现（这条会挂）

Linux 的 log-source resolution 靠 `/proc/<pid>/root` + `/proc/<pid>/fd` 从进程证据反推日志路径（`src/discovery/log_source/`）。Windows 的"等价做法"是 `SystemHandleInformation` + `NtQueryObject` 枚举句柄 —— **这是众所周知的挂死点**：对同步命名管道做 `NtQueryObject` 会阻塞（秒级到分钟级，甚至永久）。可行路径只有 ETW FileIO 或要求显式配置日志路径。不要把它当"换个 API 就行"。

### 4.8 容器与虚拟化

- Linux：netns + cgroup，容器里的库读的是**容器自己的** `/proc`（`db_source.rs`）。
- Windows：容器走 HNS，宿主看不到容器内进程；`cgroup` 不存在，容器指标只能走 Docker/containerd API 或 `JobObject` 口径。
- WSL2 里的 Linux 是一个独立 VM：在那跑 agentd 采到的是 WSL 的 Linux 事实，**不是** Windows Server 主机的进程、服务与事件日志。服务托管与升级也不成立 —— 不作为支持方案。

### 4.9 权限模型："能采"的定义变了

- root 读一切 vs LocalSystem + ACL + 特权（`SeSecurityPrivilege` / `SeDebugPrivilege` / `SeBackupPrivilege`）。
- LocalSystem 访问 UNC 用机器账号（`DOMAIN\HOST$`），读远程共享日志会失败，与 root 的 NFS 行为不同。
- 因此 `collection_reason_kind` 闭集需要 Windows 专属原因：拒绝访问 / 进程受保护 / 通道未启用审计 / 卷已锁定。**不要统一塞成 `permission_denied`**，否则现场排障分不出来。

### 4.10 落盘与状态可靠性

- 原子写模式是"写 tmp → rename → fsync 父目录"（`src/fs_async.rs`、`src/telemetry/spool.rs`）。Windows 上：目录 fsync 无意义（已 cfg 掉，正确）；**`rename` 覆盖已存在目标时若目标被他人打开会失败**（共享冲突）；快照/索引发布需改 `ReplaceFile` 或带重试。
- 单实例锁改命名 Mutex；优雅停机改 console / service control handler（现在只有 SIGTERM/SIGINT，`src/runtime/shutdown.rs`）。
- 时间戳：NTFS 是 100ns（够用），但 **SMB 上 mtime 会退化到 1~2s**；而日志发现完全建立在"目录 mtime 变 = 有新增"上（`discovery/engine.rs` 的 `observed_mtime_ns` → `dir_index.rs` 的 `dir_mtime_ns`）→ 网络盘上的日志发现会变钝甚至静默漏发现。

### 4.11 云元数据

`src/discovery/cloud_meta.rs` 只认 `tencent` / `aliyun` / `aws` / 通用 `imds`。**Azure IMDS 必须带 `Metadata: true` 头**，否则 400；而 Azure 是 Windows Server 最常见的落点 → 一台 Azure Windows 机会落到 `imds` 而非 `azure`。契约侧的 provider 取值也要加 `azure`。

## 5. 必须先定的 5 条跨平台事实语义

| # | 语义 | 现有取值 | Windows 建议 | 落点 |
|---|---|---|---|---|
| 1 | 进程身份令牌 | `linux_proc_start:<n>` / `ps_lstart:<str>` | `windows_create_time:<100ns>` | `process_control_support.rs`、`sys_proc.rs` |
| 2 | 文件身份 | `(dev, ino)` + 头 32B 指纹 | `(volume_serial, file_index)` + 指纹（可用 `GetFileInformationByHandle`） | `fs_ident.rs`、`file_reader.rs` |
| 3 | 端点归属置信度 | `socket_inode` 反查 + `binding_confidence` | 表快照 + 创建时间校验；多 bind 报 `shared_socket` | `discovery/endpoint.rs` |
| 4 | 网卡稳定键 | 接口名（`eth0`/`en0`） | interface GUID（alias/descr 仅展示） | `telemetry/flows/iface.rs`、`wist-contracts::nic_flow` |
| 5 | CPU/内存口径 | `/proc/stat` ticks、`rss` | `GetSystemTimes` / per-core `NtQuerySystemInformation`；Working Set | `telemetry/metrics/cpu.rs`、`runtime/host.rs`、`wist-metrics` spec |

这五条不定，实现写完还要推翻；且它们都会进契约与页面，属于"改一次全链路动"的量级。

## 6. 非采集面的底座改造清单

| 层 | 现状 | Windows 需要的形态 |
|---|---|---|
| 服务托管 | systemd / upstart / launchd | SCM（`CreateService` / `sc.exe`），定义渲染 + 状态查询 + 日志落点 |
| 单实例 | `flock` | 命名 Mutex |
| 优雅停机 | SIGTERM / SIGINT | console control handler / service stop |
| 进程控制 | `kill(2)` | `OpenProcess` + `TerminateProcess`；`CreateToolhelp32Snapshot` 判存活 |
| 执行面 | `platforms: ["linux","macos"]` 白名单，未知平台全拒 | 增加 `"windows"` 并逐条重新标注；**未实现的一律不进 capabilities** |
| 升级 | tar.gz + 换三件 + `systemctl restart` | 运行中 exe 不能替换 → `MoveFileEx` / 计划重启；包格式与服务重启命令都要新形态 |
| 发版 | 三个 target | 增加 Windows target（**需 MSVC 或 `*-pc-windows-gnu` 工具链**；`aws-lc-sys` 等 C 依赖要一并验证） |
| 安装 | `install.sh` + `uname -s` | PowerShell 安装脚本 + 平台校验 + 服务注册 |
| 网关 | 按 target triple 渲染命令、能力闸 | Windows 栏位、制品命名、`ensure_plan_capable` 白名单 |

## 7. 分阶段计划（估算）

| 阶段 | 范围 | 退出标准 |
|---|---|---|
| P0 语义与骨架 | 第 5 节五条语义定稿；平台层抽象（`sys_proc` / `fs_ident` / `endpoint` / `service` 无 Windows 实现时显式 unsupported）；`current_platform()` 增加 `"windows"` 但 capabilities 为空 | 能在 Windows 上编出三件套；daemon 能起、能注册、上报状态；**任何未实现采集面都带原因码**，不出现空集假象 |
| P1 文件日志 | 打开共享模式、文件身份（卷号+索引）、轮转判据、路径/大小写、CRLF、编码探测/配置 | 反例用例全绿：独占打开的日志、copytruncate 式轮转、同 32B 前缀轮转、UTF-16LE、长路径、SMB 目录 |
| P2 主机指标 + 进程表 | `GetSystemTimes` / per-core / Working Set / 卷容量；进程表全量一次取 | 指标与 Linux 同名同单位同口径；权限不足的进程出现在未观测清单里 |
| P3 端点 + 事件日志 | `GetExtendedTcpTable` + 归属校验；EvtQuery exporter + 游标 | 服务归属可解释（含 `shared_socket`）；事件日志断点续采不重复不丢 |
| P4 流量（可选） | ETW 或计数面，视产品对共存的要求 | 明确写出"与 ETW 采集器互斥"或"仅计数无五元组"的边界 |

调查面（`investigate_*`）、数据库自探、`disk.cleanup.apply` 这类平台强相关能力，**建议首版一律不进 capabilities**，等价于"网关不下发"，后续按需求补。

## 8. 验收清单（反例用例，Linux/macOS 上写不出来）

| 采集面 | 反例 |
|---|---|
| 进程 | 同秒内 PID 复用；PPL 进程；内存含大量共享页的进程 |
| 文件日志 | 被服务独占打开（无 share-delete）的日志；`MoveFile` 失败的轮转；头 32 字节相同的轮转；UTF-16LE / GBK；`\\?\` 长路径；junction 别名；SMB 上的目录 mtime 退化 |
| 端点 | 双进程 bind 同端口；`0.0.0.0` + `::` 双栈；Hyper-V 保留端口段；Windows 容器发布端口 |
| 事件日志 | Security 通道无权限；通道未启用审计；缺 message DLL；WEC 转发主机 |
| 指标 | `C:` + `D:` 双盘；映射网络盘；BitLocker 锁定卷；CPU `>100%` 口径 |
| 可靠性 | 目标文件被打开时 rename 快照；单实例（两个进程同时起） |

## 9. 短期替代方案（不引入 agentd Windows 支持）

若目标只是"Windows 服务器也要进资产/日志体系"，短期更划算的路子是旁路：

- 事件日志 / 性能计数器由 Windows 侧落成文件，走已有文件日志链路或 `warp-parse` 输入；
- 资产侧用远程发现或手工登记补齐，不要求本机 agent 事实等价。

明确**不采用**：WSL2 里跑 agentd（采到的是 WSL 的 Linux 事实，服务托管与升级也不成立）。

## 10. 未验证项与风险

1. **编译可行性未验证**：本机无 Windows target，且 `aws-lc-sys`（rustls 后端）无法在 macOS 上交叉编到 MSVC。需要一台 Windows 或装了 MSVC 构建环境的机器跑 `cargo check --target x86_64-pc-windows-msvc`。
2. `globset` 在 Windows 上的分隔符 / 转义语义（`literal_separator(true)`）`[待验证]`。
3. `NtQueryObject` 的阻塞条件随管道类型/版本变化 `[待验证]`，先做最小样例。
4. ETW `NT Kernel Logger` 会话冲突需在装有 WPR / Sysmon 的机器实测。
5. 上述工作量估算为**人周量级判断**，不含网关 / 前端 / 契约的联动改动。

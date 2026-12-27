# Windows Server v1 采集范围与能力清单

> 文档状态：**范围稿（scope）**，2026-12-12（现状列 2026-12-27 按 `0.81.1-alpha` 复核）。
> 定位：这份文档只回答两件事——**v1 采什么**、**达成它需要哪些能力（OS 权限 + 客户侧前提 + 产品能力位）**。
> 不回答"怎么实现"。实现难点与取舍见 [windows-support-assessment.md](./windows-support-assessment.md)；
> 运行态能力对比与验收差异以 [platform-collection-capabilities.md](./platform-collection-capabilities.md) 为准。
> 标 `[已实测]` 的结论在本机 Windows x64 + MSVC 上验证过；标 `[待验证]` 的需实机确认。

## 1. 结论

1. **v1 只交付 Windows Server**，桌面（办公电脑）不在本版范围，但两类的公共面（资产 / 指标 / 事件 / 进程 / 服务）在本文里一并定义，桌面版复用，不再重写。
2. **v1 交付八个采集面**：主机资产、卷与容量、网络库存、主机指标、事件日志（System / Application / Security）、审计基线体检、文件日志（显式路径）、进程/服务/端点/软件补丁。日志目录自发现与流量采集不进 v1。
3. **执行面（exec）v1 一律不下发**：`current_platform()` 不返回 `"windows"`，capabilities 为空，网关因此不会排计划。这与"编译期 40 个错误里 30 个在 `exec/opcode/*`"是同一件事——先不碰它，P0 才收敛。
4. **能力位分三组**（`win.common.*` / `win.server.*` / `win.exec.*`），网关按组下发；没有能力位 = 不下发，agent 报 `unsupported`，不得静默返回空集。
5. **很多事实不是"读不到"，是"没产生"**：审计策略未开时 Security 通道里根本没有目标事件。因此审计基线体检必须先于 Security 采集落地，且"策略未开"要有独立原因码，不能和"通道空"混为一谈。

## 2. 采集面清单（v1 范围）

「现状」列已按当前实现（`0.81.1-alpha`）刷新；早期“从零加/恒空”的盘点结论不再适用。

| # | 采集面 | v1 采什么 | OS 能力 | 需要的权限 | 客户侧前提 | 现状 |
|---|---|---|---|---|---|---|
| 1 | 主机资产 | OS 名称/版本/build、域/工作组、时区、机型、SMBIOS 序列号、系统 UUID、开机时间 | `GetSystemFirmwareTable('RSMB')`、注册表、`sysinfo` | 无 | 无 | ✅ 已实现：`discovery/host.rs` + `host_windows.rs`（SMBIOS/UUID/机型、`MachineGuid`、BitLocker、域/租户加入、AV、审计基线、Sysmon 基线、Secure Boot/TPM/Defender/Update/防火墙合规事实） |
| 2 | 卷与容量 | 每个卷：卷 GUID、卷序列号、文件系统、容量/可用、类型（固定/网络/可移动）、BitLocker 状态 | `GetVolumeInformation`、`GetDiskFreeSpaceEx`、`Win32_EncryptableVolume` | 容量无需权限；BitLocker 状态需管理员 | 无 | ✅ 已实现：固定卷枚举输出容量/文件系统/卷 GUID/`disk_kind`（`system_filesystem_info`）；BitLocker 状态见 `host.encryption.*`；无 inode（Windows 无此概念） |
| 3 | 网络库存 | 每网卡：interface GUID、别名、MAC、MTU、状态、IPv4/IPv6 + 前缀、默认路由、DNS | `GetAdaptersAddresses`、`GetIpForwardTable2` | 无 | 无 | ✅ 已实现：`discovery/network.rs` 用 `GetAdaptersAddresses`（GUID 稳定键、MAC/MTU/状态/地址/前缀/默认路由/DNS/DHCPv4/接口类型）；DNS/DHCP 读不到不伪造 |
| 4 | 主机指标 | CPU 总体 + 每核、内存（Working Set / Commit 口径写明）、各卷容量与 IO、网卡计数 | `GetSystemTimes`、`NtQuerySystemInformation(SystemProcessorPerformanceInformation)`、`GetPerformanceInfo`、`GetIfTable2` | 无 | 无 | ✅ 已实现：逐核 user/system/idle（100ns → 秒，`KernelTime` 含 `IdleTime`）、内存/启动时长（sysinfo）、逐固定卷容量/文件系统/介质、整盘 `IOCTL_DISK_PERFORMANCE` I/O + 60s IOPS、NIC 累计计数 `system_network_nic_*`、`sys_proc` 进程指标（sysinfo 快照）；**无 load average / inode / 容器/DB/MQ 指标** |
| 5 | 进程表 | pid、ppid、name、exe 路径、命令行、SID、CPU 时间、RSS、状态、启动时间令牌 | `NtQuerySystemInformation(SystemProcessInformation)` 一次全表 + `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` | 基础信息无需权限；**命令行需 `SeDebugPrivilege`**；PPL 进程一律读不到（预期，不是故障） | 无 | ✅ 已实现：`sys_proc::snapshot` 用 sysinfo 进程表（pid/RSS/累计 CPU/start_time/exe，`process_probe_mode=sysinfo`；状态不可靠时 `process.state=unknown`）；SID/命令行（1024 截断，需权限）；受保护/打不开的进程记 unreadable，不伪造 0 |
| 6 | 服务清单 | 服务名、显示名、启动类型、运行账号、状态、可执行路径、依赖 | `EnumServicesStatusEx` + `QueryServiceConfig`（`SC_MANAGER_ENUMERATE_SERVICE`） | 无需特权（部分配置项需 `SERVICE_QUERY_CONFIG`） | 无 | ✅ 已实现：SCM 枚举 + 启动类型/路径/账户/PID；`service.account.sid`（`LookupAccountNameW` + well-known SID）与 `sid_status`（`ok`/`denied`/`failed`，仅缓存成功）；共享 `svchost` 按 PID 聚合 |
| 7 | 事件日志 System / Application | 事件 ID、级别、Provider、时间（UTC + 本地）、RecordId、参数 | `EvtQuery` / `EvtSubscribe`（wevtapi） | 无需特权 | 无 | ✅ 已实现：进程内 EvtApi（`win-evtx-system`/`win-evtx-application`/`win-evtx-channel:<通道>`）；`event_filter` include/exclude Event ID 下推到 `EvtQuery`；记录体 `wist.windows_event/v1`；支持附加通道与 `ForwardedEvents` 显式配置 |
| 8 | 事件日志 Security | 登录成功/失败、提权、服务安装、账户与组变更、日志清除、显式凭据 | 同上 | **`SeSecurityPrivilege`**（LocalSystem 默认具备） | **审计策略必须先开**；客户用 WEC 集中收 Security 时本项关闭（§4.6） | ✅ 已实现：同上（`win-evtx-channel:Security`）；权限/通道缺失/通道禁用/审计策略未开各自成码，过滤后空批不误报 `audit_policy_off`；真实 WEC 链路仍待实机验收（issue #80） |
| 9 | 审计基线体检 | `auditpol` 各子类当前设置（成功/失败/未开）；通道是否启用；是否 WEC 转发主机 | `AuditQuerySystemPolicy` / `EvtGetChannelConfigProperty` | 读策略无需特权 | 无 | ✅ 已实现：`host.audit.{logon,process_creation,account_management}`（`auditpol /get /category:* /r`，GUID + 数字列，支持引号字段/OEM 代码页/全角逗号）；非提权 1314/解析失败不当作未开启；`diagnose` 的 `windows.audit` 用新鲜探测并保留失败原因 |
| 10 | 文件日志（显式路径） | 按配置的日志文件：增量读、checkpoint、轮转识别、CRLF、编码 | 共享模式打开 + `GetFileInformationByHandle`（卷序列号+文件索引） | 读 ACL；跨用户目录需 `SeBackupPrivilege` | 路径显式配置（**不做自发现**） | ✅ 已实现：Windows 文件身份 `(卷序列号, 文件索引)`、UTF-16LE/BE/GBK 解码、CRLF 归一、盘符/UNC/`\\?\` 路径与大小写不敏感 glob；共享冲突与权限不足分码；候选日志源模板见 `windows-file-log-templates.md`（尚未入 knowledge） |
| 11 | 监听端点 | 端口、协议、地址、PID、归属置信度、`shared_socket` | `GetExtendedTcpTable(TCP_TABLE_OWNER_PID_ALL)` / UDP 同理 | 无需特权 | 无 | ✅ 已实现：`discovery/endpoint.rs` 用 `GetExtendedTcpTable` + UDP 表（PID/进程身份/`shared_socket`）；调查 `exposure` 另补 SMB 共享只读枚举 |
| 12 | 软件与补丁 | 卸载项（名称/版本/发布者/安装时间）、KB 列表、OS 补丁级别 | 注册表 `...\Uninstall`（含 `WOW6432Node`）+ `Win32_QuickFixEngineering` | 无 | 无 | ✅ 已实现：Uninstall 注册表（含 WOW6432Node/当前用户）+ Appx + `Get-HotFix` + OS build/UBR；明细上限 1000 条与 `truncated`；**未做**分页取全量与 Win32 Authenticode 签名（issue #84） |

**v1 不做**：日志目录自发现、流量（ETW/WFP）、PDH 性能计数器库、角色专用通道（AD DS / DNS / DHCP / Hyper-V / IIS）、容器、数据库自探、`investigate_*`、任何 `exec` op。

> 注：这是 v1 原始范围；当前 agentd 已在 v1 之外补齐 `investigate_*` 调查面、Sysmon flow、合规/审计事实等，
> 实际能力以 [platform-collection-capabilities.md](./platform-collection-capabilities.md) 为准；Windows `exec` 仍按决策为空。

不做这些的理由不是"难"，而是**它们都需要一个 v1 还不具备的前提**：自发现要 ETW FileIO（会与 EDR 抢会话）、流量要全机单例的 `NT Kernel Logger`、角色通道要客户侧先装角色、执行面要先有审批链与回滚路径。先把"能诚实上报"的五类做齐，判断力才有依据。

## 3. 能力位（产品侧闸门）

网关按能力位决定下发；agent 侧对应的采集面在能力位关闭时**必须**报 `unsupported`，不得返回空集或零值。

| 能力位 | 覆盖 | 组 | v1 |
|---|---|---|---|
| `win.host.facts` | #1 主机资产 | common | ✅ |
| `win.host.volumes` | #2 卷与容量 | common | ✅ |
| `win.metrics.host` | #4 主机指标 | common | ✅ |
| `win.net.inventory` | #3 网络库存 | common | ✅ |
| `win.proc.table` | #5 进程表（元数据） | common | ✅ |
| `win.proc.cmdline` | #5 命令行（需 `SeDebugPrivilege`，单独开关） | common | ✅ 默认关 |
| `win.svc.inventory` | #6 服务清单 | common | ✅ |
| `win.eventlog.system` | #7 System / Application | common | ✅ |
| `win.eventlog.security` | #8 Security 通道 | common | ✅（依赖 #9 体检结果；WEC 环境可关） |
| `win.audit.baseline` | #9 审计基线体检 | common | ✅（先行） |
| `win.log.files` | #10 文件日志（显式路径） | common | ✅ |
| `win.endpoint.listening` | #11 监听端点 | server | ✅ |
| `win.inventory.software` | #12 软件 | server | ✅ |
| `win.inventory.patch` | #12 补丁/KB | server | ✅ |
| `win.exec.*` | 执行面 | exec | ❌ 空 |

约定：`common` 组桌面版直接复用；`server` 组是 v1 独有（桌面版要不要采软件/补丁另议）；`exec` 组 v1 完全为空——**空集合本身就是一个能力声明**，比"能下发但报错"好。

## 4. OS 权限与安装前提

### 4.1 运行身份与特权

| 项 | 要求 | 说明 |
|---|---|---|
| 服务身份 | **LocalSystem**（SCM 服务，session 0） | 不做用户态进程。安装器用 `CreateService` 注册，`lpAccountName = NULL` 即 LocalSystem |
| `SeSecurityPrivilege` | 默认具备 | LocalSystem 自带；若客户强制改受限服务账户，必须显式授予"管理审核和安全日志"，否则 Security 通道读不到 |
| `SeDebugPrivilege` | 仅 `win.proc.cmdline` 打开时启用 | 只对 server；桌面版默认不开（会读员工进程内存） |
| `SeBackupPrivilege` | 仅文件日志跨用户目录时启用 | 不默认开，按日志路径判定后临时启用 |
| 目录 ACL | `%ProgramData%\wist-agentd\` 仅 SYSTEM + Administrators 可写；`conf\` 里的私钥仅 SYSTEM 可读 | 私钥是本机生成的（mTLS），泄漏等于身份被冒用 |

### 4.2 目录布局

配置项 `root_dir` / `state_dir` / `log_dir` / `logs_spool_dir` 全是**相对路径**，默认值分别是 `.` / `state` / `log` / `state/spool/logs` `[已核对：src/config/agent_config.rs:802-834]`。因此 Windows 布局**不需要改代码**，只需安装器写这份配置：

```
%ProgramData%\wist-agentd\        # root_dir
├── conf\                          # agent.toml + secrets\（私钥，仅 SYSTEM）
├── state\                         # state_dir：running/ checkpoint/ spool/
├── log\                           # log_dir：agentd 自身日志
└── run\                           # run_dir：单实例命名 Mutex、pid 文件
```

### 4.3 客户侧前提（做不到就只能"诚实未观测"）

| 前提 | 影响 | agent 能否自解 |
|---|---|---|
| 审计策略（4688 进程创建、登录/注销、账户管理、日志清除） | 决定 #8 有没有数据 | **不能**。只能体检 + 上报缺口 |
| 出站防火墙放行到网关端口 | 上行 | 不能（安装器可提示，不代改） |
| 代理可达（PAC / WinHTTP / 认证代理） | 上行 | **不能自动发现**。用显式代理配置项解决；PAC/WPAD 与 407 认证见 §4.5 |
| 代码签名证书 | 安装/升级不触发 SmartScreen | 不能（发布侧职责） |
| 若启用 WEC 转发 | 本地日志可能被清空转发，归属看 `Computer` 字段 | 只能识别并标注（见 §4.6） |

### 4.4 构建与分发：静态 CRT（Windows 侧的"musl 制品"）

Windows 没有 musl（musl 是 Linux 的 libc），对应物是 **MSVC + `-C target-feature=+crt-static`**：

- **实测**（本机探针：reqwest 0.13 + rustls 0.23 + tokio，`RUSTFLAGS='-C target-feature=+crt-static' cargo build`）：编译通过、可运行；产物导入表中**没有** `vcruntime140.dll` / `ucrtbase.dll` / `api-ms-win-crt-*`，即**客户机不需要安装 vcredist**。
- 仓库已落 `.cargo/config.toml`：

  ```toml
  [target.x86_64-pc-windows-msvc]
  rustflags = ["-C", "target-feature=+crt-static"]
  ```

  并已实测：**不设 `RUSTFLAGS`**、仅靠这份配置构建，产物同样无 vcredist 依赖且运行正常。用 `[target.*]` 而非全局 `RUSTFLAGS`，是为了不把 host 侧 build script 一起改成静态 CRT。
- 代价：单文件变大（探针 debug 8.3 MB；release 会小很多）；`kernel32` / `advapi32` 等系统 DLL 仍动态导入——这是正常的，"静态"指不依赖**可再分发**的 CRT。
- C 依赖（`aws-lc-sys`）由 `cc` 依据 `CARGO_CFG_TARGET_FEATURE` 自动用 `/MT`，实测链接通过，不需要额外开关。
- **不推荐** `x86_64-pc-windows-gnu`（MinGW）：能编，但本项目 C 依赖、崩溃转储分析、签名工具链都按 MSVC 走，混用没有收益。
- 发布矩阵建议：`x86_64-pc-windows-msvc` + `+crt-static`，产物 `wist-agentd-windows-x86_64.zip`（exe + 配置样例 + 安装脚本）。ARM64 另议。

### 4.5 代理（首轮调研结论）

用本地 CONNECT 代理 + Rust（reqwest/rustls）客户端实测：

| 场景 | 结果 | 说明 |
|---|---|---|
| 显式代理 + Basic 凭据（`Proxy::all("http://user:pass@host:port")`） | ✅ 通（200） | 建议作为 v1 唯一正式支持形态 |
| `HTTPS_PROXY` 环境变量，代理无需认证 | ✅ 通 | reqwest 读环境变量 |
| `HTTPS_PROXY` 环境变量，凭据写在 URL 里 | ❌ 失败 | 环境变量里的 userinfo 不被采用 |
| 代理要求认证但客户端没带凭据 | ❌ 失败，且只报 `error sending request` | **拿不到 407 状态码**，现场无法定位 → 需要自己包一层错误与原因码 |
| 系统 HKCU WinINet（`ProxyEnable`/`ProxyServer`/`ProxyOverride`） | 代码路径存在，未实机验证 | 只读**当前账户** HKCU；不读 WinHTTP 机器级 |
| PAC / WPAD（`AutoConfigURL`） | 不支持 | 需 `WinHttpGetIEProxyConfigForCurrentUser` + `WinHttpGetProxyForUrl` |

结论与建议：

1. v1 支持**显式代理配置项**（`http` / `https` / `no_proxy`，支持 Basic 凭据）。这是企业里最常见也最可控的形态。
2. PAC/WPAD 用 WinHTTP 两个 API 补（读配置 + 解析 PAC 得到 `proxy:port`），成本约 2~3 天，进 v2。
3. **407（NTLM/Negotiate）不建议自己做**：需要 SSPI + TLS-in-TLS，工作量大且难测。建议客户侧为服务账号开一条免认证出口，或提供 Basic 凭据的代理账号。
4. 与运维相关的一个观察：本机 SChannel 已坏（cargo / curl / PowerShell 全部 TLS 失败），而 rustls 客户端正常 200 —— **agent 自身上行不受 SChannel 影响**；但安装器若用 PowerShell 下载会踩到，因此安装包必须自带二进制，不依赖联网下载。
5. 2026-12-23 更新：`diagnose` 已增加 `windows.proxy`（显式环境变量 / HKCU WinINet / PAC 是否配置的只读、脱敏展示；HKCU 失败报 Warn 而非当作未启用）；它只做配置可观测性，**不代表 HTTP 客户端会自动采用 PAC**，WinHTTP 也不继承 WinINET/HKCU。

### 4.6 WEC（事件转发）——网关侧已覆盖，agent 侧只留开关

WEC = Windows Event Collector / Event Forwarding：企业用一台收集器集中收事件，客户端订阅后把事件发过去。

**已定**：网关已支持多种日志源接入，WEC / 集中式事件日志由网关侧处理。因此 agent **不再承担**"发现 WEC、替代 WEC、自行订阅转发"的任何工作，也不做策略判断。agent 侧只保留三条义务：

1. **每条事件带 `Computer` 字段**（本机名），供网关归一。收集器上的日志里，这是"别人的事件"唯一的归属依据。
2. **Security 采集可关**：客户已用 WEC 集中收 Security 时，关掉 `win.eventlog.security`，只采 System / Application。关闭时按**能力位关闭**报 `unsupported`，不报 `no_content`。
3. **"转发走导致的空"不算故障**：这类通道仍被采集时报 `no_content` 并附采集属性，不报 `run_failed`。

因此原计划的"WEC 识别（约 1 天）"取消，成本降为**一个配置开关 + 一条字段约定**。

## 5. 必须先定的事实语义（server 版）

| # | 语义 | 现有取值 | Windows server 取值 | 落点 |
|---|---|---|---|---|
| 1 | 进程身份令牌 | `linux_proc_start:<n>` / `ps_lstart:<str>` | `windows_create_time:<100ns>`（`GetProcessTimes` CreationTime；勿用 sysinfo 的秒级 `start_time`） | `exec/process_control_support.rs`、`sys_proc.rs` |
| 2 | 文件身份 | `(dev, ino)` + 头 32B 指纹 | `(volume_serial, file_index)`（`GetFileInformationByHandle`）+ 指纹 | `telemetry/logs/files/fs_ident.rs` |
| 3 | 端点归属置信度 | `socket_inode` 反查 + `binding_confidence` | 表快照 + 进程创建时间校验；多 bind 报 `shared_socket` | `discovery/endpoint.rs` |
| 4 | 网卡稳定键 | 接口名（`eth0`/`en0`） | **interface GUID**（`ifAlias` 只做展示） | `discovery/network.rs`、`telemetry/flows/iface.rs` |
| 5 | CPU/内存口径 | `/proc/stat` ticks、`rss` | `GetSystemTimes` + 每核 `SystemProcessorPerformanceInformation`；写清 Working Set / Commit | `metrics/cpu.rs`、`runtime/host.rs` |
| 6 | **账号** | `uid: u32` | **`account` 对象，见 §5.1（已定）** | `exec/opcode/{process,file,logs}.rs`、事件日志 exporter |
| 7 | 服务身份 | systemd unit / launchd label | SCM 服务名 + 宿主 PID 二次映射（`svchost` 一进程多服务）；服务 SID（`S-1-5-80-*`）跨机稳定，可作归并依据 | `discovery/endpoint.rs`、服务清单 |

### 5.1 账号字段（已定）

```text
account: { kind: "windows-sid" | "unix-uid", id: "S-1-5-21-…" | "1000", name: "CORP\\alice" | null }
```

- `kind` 区分平台；`id` 是外部键（Windows=SID，**一律大写**；Linux=uid）；`name` 解析不出来就是 `null`，**不上报 `"unknown"`**。
- 为什么是 SID：Windows 只给 SID —— 进程 token、文件属主、事件日志（4624 `TargetUserSid`、4688 `SubjectUserSid`）里都是 SID，没有 `uid`；名字会改名、同名、删号重建，不能做键。
- 迁移：一个版本内 `uid` 与 `account` 双写，下一版删 `uid`（需与网关同步发版）。
- **不做（v1）**：AID / 账号映射 / 别名链 / ACL / 机器 SID 参照物。等平台真的有"账号主数据"并且要做跨机账号视图时再引入，触发条件见 [windows-account-identity.md](./windows-account-identity.md)。

### 5.2 机器身份

`host.hardware_uuid`（SMBIOS UUID）+ `host.id`（`MachineGuid`）+ `cloud_instance_id`，归并顺序不变。Windows 上目前后两级都没有 → `host.id` 退化成 `hostname:<name>`（改主机名就是一台新机器），必须在 P1 补上。
**不要用 machine SID 当资产身份**：重装 / `sysprep` 之后它会变。

## 6. 事件日志 exporter 设计要点

不复用现有 `Exporter` 的"外部命令 + bin 白名单"形态（`telemetry/exporters.rs` 的 `journalctl-*`），改为**进程序内的 EvtApi 源**：

1. **游标**：`EventRecordID`（每通道单调）+ 可选 bookmark。断点续采用 RecordId，不用时间（时钟可回拨）。
2. **清除检测**：通道被 `wevtutil cl` 清空后 RecordId 回退 → 必须识别为"缺口"并上报，不能当成"没有新事件"。
3. **通道白名单**：`System`、`Application`、`Security`，加配置化附加通道；**不允许通配**（避免把 `Microsoft-Windows-*` 全采一遍）。
4. **权限错误与空通道分离**：`ERROR_ACCESS_DENIED`（5）→ `permission`；`ERROR_EVT_CHANNEL_NOT_FOUND`（15007）→ 通道不存在；`ERROR_EVT_QUERY_RESULT_STALE` → 不丢游标重试。
5. **消息 DLL 缺失**：精简镜像/老服务器上 `EvtFormatMessage` 可能失败 → 只给 `EventID` + 参数，前端不得假设"总有可读描述"。
6. **WEC 转发主机**：`Computer` 字段才是归属主机；本机通道里的"别人的事件"必须带这个字段，不能挂到本机资产上。
7. **Security 前置**：先跑审计基线体检；`audit_policy_off` 时该通道报原因码，不报 `no_content`。

## 7. 需要新增的原因码（契约变更）

现有闭集在 `wist-contracts::local_work::collection_reason_kind`，共 17 个 `[已核对]`。Windows v1 需要新增 4 个，并且**必须与网关同步发版**：

| 新 kind | 何时用 | 为什么不能复用现有 |
|---|---|---|
| `audit_policy_off` | 审计策略未开，通道里不可能有目标事件 | `no_content` 表达"这次没有"，掩盖"永远不会有" |
| `channel_missing` | 通道不存在（角色未装） | 与"空通道""无权限"是三个不同结论 |
| `protected_process` | PPL / 无法 open 的进程 | `permission` 会让现场以为"提权就能读"，实际永远读不到 |
| `sharing_violation` | 文件被写方独占打开（错误 32） | `permission` 是错误 5；混用会让排障走反向 |

`collection_health.rs` 对这些 kind 是穷尽 `match`，新增一个会**编译期**逼着所有消费点表态——这是好事，但要按"契约 → 网关 → 前端"顺序改，且网关必须容忍未知 kind（跨仓待确认，见 §11）。

## 8. 分阶段与退出标准

估算按"熟悉本仓的人"计，**不含** CI 机器、签名、网关、前端与契约联动的工时。

| 阶段 | 范围 | 退出标准 | 估算 |
|---|---|---|---|
| P0 编译骨架 | 7 个文件的平台裁剪（清单见 §8.1，已实测）；`ServicePlatform` 增加 Windows 分支（先返回 `Unsupported`）；单实例改命名 Mutex；发布形态定为 `x86_64-pc-windows-msvc` + `+crt-static`（§4.4） | `cargo check --target x86_64-pc-windows-msvc` 零错误；`cargo build` 产物在无 vcredist 的干净机器上能起、能注册服务、能上报状态；**所有未实现采集面报原因码，无空集假象** | 1~1.5 周 |
| P1 资产 + 指标 + 网络 | #1 #2 #3 #4；修掉 `network.rs` 的恒空（这条直接影响注册上报的 IP） | 五类事实里"资产/指标/网络"三类齐全；`ip_addresses` 非空；卷按**卷**去重（不是盘符），跳过网络盘，标注 BitLocker 锁定卷 | 1.5~2 周 |
| P2 事件日志 + 审计基线 | #7 #8 #9；in-process EvtApi exporter；审计基线体检 | System/Application 断点续采不重不漏；清空通道能识别缺口；`audit_policy_off` 与"通道空"可区分 | 2~2.5 周 |
| P3 文件日志（显式路径） | #10：共享模式、`(volume_serial, file_index)`、轮转判据、CRLF、编码配置 | 反例全绿：独占打开的日志、`MoveFile` 失败的轮转、同 32B 前缀轮转、UTF-16LE、长路径、SMB 目录 | 1.5~2 周 |
| P4 进程/服务/端点/软件补丁 | #5 #6 #11 #12；服务↔PID 二次映射 | 5000 进程机器上一轮全表 < 200ms；`svchost` 多服务能归到具体服务；PPL 进程出现在未观测清单 | 1.5~2 周 |

合计 **8~11 人周**（不含浮动）。若客户审计策略可从 GPO 统一下发，P2 能压到 1.5 周；若要求 2016 年前的老系统，另行评估。

> 与评估稿 §1 的"4~8 人周"不同，不是矛盾：那份估的是"能装、能起、能上报 + 文件日志 + 基础指标"的最小可用版，**不含**事件日志、审计基线、服务/端点/软件补丁，也不含 40 处编译错误的收敛。本文的 8~11 周是"server 侧事实齐全"的口径。

### 8.1 P0 裁剪实验（已完成，实测）

在一份**副本**里做平台裁剪后，`cargo check` 零错误、`cargo build --bins` 成功、三个 exe 均为静态 CRT、daemon 实际启动并持续运行。改动只有 **7 个文件、8 处**：

| 文件 | 改动 | 量化 |
|---|---|---|
| `src/exec/opcode/mod.rs` | 6 个 POSIX 依赖模块 `#[cfg(not(windows))]`；`PROD_REGISTRY` 拆成"通用 5 条 + UNIX 16 条" | 消掉 30 个编译错误 |
| `src/exec/plan_review.rs` | "必须验签 op"名单里引用 `db_provision` 的部分按平台分开 | 1 处 |
| `src/telemetry/flows/mod.rs` | `monotonic_secs` / `clock_offset_ns` / `clock_ns` 按 unix 分支（非 unix 返回 0 / None） | 5 处 |
| `src/telemetry/exporters.rs` | `is_group_or_world_writable` / `tool_present` 的 unix 权限位判断按平台分开 | 4 处 |
| `src/investigate_load.rs` | `uid` 字段按平台分别赋值（Windows 为 `None`，等 `account{}` 契约） | 1 处 |
| `src/config/config_runtime.rs` | `SYSTEM_CONFIG_DIR` / `SYSTEM_DATA_ROOT` / `SYSTEM_LOG_DIR` 给 Windows 值（`C:\ProgramData\wist-agentd\...`） | **运行期才暴露** |
| `src/control/runtime_entry.rs`、`src/doctor.rs` | 同目录三件套查找加 `std::env::consts::EXE_SUFFIX` | **运行期才暴露，且是致命的** |

运行期实测（Windows x64，standalone 模式）：

- `wist-agentd --version` / `--help` 正常；`init-config` 正常写配置。
- `diagnose --offline`：**12 项正常 / 11 项警告 / 1 项失败**（唯一失败是"还没注册"，符合预期），并如实报告"本平台没有托管服务支持"。
- daemon 启动后**持续运行**（10 秒未被杀），日志显示 `metrics_runtime host_targets=1 succeeded=1`、`discovery probe=host status=ok`。
- 同时暴露三个恒空面：`probe=network/endpoint/process/container` 全部 `resources=0` —— 这就是评估稿说的"静默空集"，现在是**运行日志里可复现的证据**。

两个只在运行期才暴露的坑值得记住：默认配置目录是 `/etc/wist-agentd`（Windows 上会解析成 `C:\etc\...`）；三件套按文件名 `wist-exec` 找兄弟进程，缺 `.exe` 后缀 → daemon 直接退出（`exec bin unavailable`）。**这两个坑编译器一个都拦不住**，也印证了"编译期能过 ≠ 能用"。

### 8.2 P1 进展（网络库存 / 主机资产 / 卷容量）

已在实验副本里落地并实测：

| 面 | 实现 | 实测结果 |
|---|---|---|
| 网络库存 | `GetAdaptersAddresses`（适配器 + 单播地址 + 网关） | `resources` 0 → **6 张网卡 / 12 个地址**；默认路由识别到 `192.168.3.1`，主机 IP 选 `192.168.3.143` 而不是 WireGuard / APIPA |
| 主机资产 | SMBIOS（`GetSystemFirmwareTable('RSMB')`）+ 注册表 `MachineGuid` | `host.id` 从 `hostname:HOME-MX` 变成 `4c53d48f-…`（MachineGuid）；新增 `host.hardware_uuid` / `host.vendor` |
| 卷容量 | `GetLogicalDrives` + `GetDriveTypeW` + `GetDiskFreeSpaceExW` | `host.disk.system.*`（192 GB / 54%）、`host.disk.data.*`（2 个卷 / 830 GB / 77%）；网络映射盘与光驱被跳过 |
| 监听端点 | `GetExtendedTcpTable`（TCP listener）+ `GetExtendedUdpTable`（UDP bound），v4 + v6 | `resources` 0 → **75 个端点 / 44 个端口**；8 个标 `shared_socket`（UDP 5353 mDNS 多所有者）；同进程多 socket 已去重（否则同一 resource_id 会在快照里出现 4 次） |

四个只在实机上才会撞到的坑（实现时踩过，写下来免得重踩）：

1. **`NetworkGuid` 不是接口 GUID**：它是"网络"的 GUID，一台机器上**所有适配器相同**。第一版用它做键，6 张网卡塌成 1 个资源，而且不报错。接口自己的 GUID 在 `AdapterName`（`{4ED09975-…}`）里。
2. **`GetSystemFirmwareTable('RSMB')` 的 provider 要大端打包**：`u32::from_le_bytes(b"RSMB")` 得到的是 `0x424D5352`（"BMSR"），API 返回 `ERROR_INVALID_FUNCTION`（1）。必须 `from_be_bytes`。
3. **SMBIOS 结构链跳过两个 NUL**：字符串表以额外一个 NUL 结束，`offset = strings_end + 2`；写成 +1 会让整表解析失败（还不会报错，只是"没有硬件 UUID"）。
4. **OEM 占位串要过滤**：白牌/DIY 主板把序列号写成 `System Serial Number`、机型写成 `System Product Name`；不过滤就会让资产清单里全是这些值（与 `HARDWARE_UUID_PLACEHOLDERS` 同一个纪律）。

### 8.3 P1 实现评审（5 个角度）与测试

按"内存安全 / 语义正确 / 静默失败 / 跨平台回归 / 资源健壮性"五个角度过了一遍，发现 6 个问题，4 个已修、2 个记录待验证；补了 12 个单测。

| 角度 | 发现 | 处理 |
|---|---|---|
| 内存安全 / FFI | `SOCKET_ADDRESS` 只校验 `sa_family`，没校验 `iSockaddrLength`：被截断的 sockaddr 按 family 强转会越界读 | 已修：长度不足直接丢弃该地址（宁可少一条，不读越界） |
| 语义正确 | `mac_string` 用 `trim_matches` 判"全零"，逻辑不严谨 | 已修：显式 `all(|b| *b == 0)` |
| 语义正确 | `AdapterName` 只认 `{GUID}`；`\DEVICE\{GUID}` 形态会静默退化成 LUID 键 | 已修：抽出纯函数 `parse_adapter_guid`，两种形态都认 |
| 语义正确（**测试抓到**） | SMBIOS 字符串表切片少了终止符 → **最后一个字符串永远读不到**（序列号恰好是最后一串时必丢） | 已修：切片改为包含终止符 |
| 静默失败 | 可移动盘被算进 `data` 容量，U 盘插拔会搅动容量与告警 | 已修：只认 `DRIVE_FIXED` |
| 资源健壮性 | 离线的固定盘（BitLocker 锁定 / 未就绪）调 `GetDiskFreeSpaceExW` 可能阻塞 | `[待验证]`：需实机挂一个锁定卷测 |

跨平台回归：`ObservedNetworkInterface` 新增 `guid` 字段，unix 构造点置 `None`，`iface_id` 行为不变（已核对唯一构造点）。**但 `iface_id` 从"名称"改为"GUID"是破坏性变更**——若先上线过按名称做键的版本，同一张网卡会变成两条资产。Windows 首次上线不存在历史，记录在此备查。

测试：

- 新增 12 个单测（网卡 GUID 双形态/非法形态、MAC 全零、SMBIOS 合成表 Type1 / 跳过前置结构 / 截断表、OEM 占位串、卷容量汇总的系统盘拆分 / 大小写 / 未知系统盘 / 空集）。
- **为了让测试目标能在 Windows 上编起来，给 16 个 unix-only 单测加了 `#[cfg(unix)]`**——此前 `cargo test` 在 Windows 上直接编不过（`std::os::unix` 出现在测试代码里）。这项工作量不在原计划内，属于 P0 的隐藏成本。
- 结果：`cargo test --lib` 在 Windows 上可运行；新增测试全绿。

全量跑一遍的现状（**这是 P1 之后的第一个量化基线**）：

```
2040 passed / 159 failed / 12 ignored
```

失败按模块分布：`telemetry` 72、`exec` 20、`investigate_telemetry` 17、`config` 9、`discovery` 8、`runtime` 7、`service` 7、`control` / `doctor` / `upgrade` 各 4。

这 159 个不能一律当成"Windows 不支持"：要分三类处理，否则会掩盖真问题——

| 类别 | 处理 |
|---|---|
| 平台无关、但实现假设了 POSIX（路径拼接、`/`、Unix 权限位、`sh`） | **修实现**，这类失败是真缺陷 |
| 断言 unix 语义（`/proc`、uid、`flock`、systemctl） | 加 `#[cfg(unix)]`，并在 Windows 侧补等价断言 |
| 行为确实应报 `unsupported` 的 | 改成断言"报原因码"，不是断言"没有数据" |

这件事（159 → 0 的分诊）建议单独排一个工作包，别混进 P2 事件日志里。

### 8.4 分诊结果（150 个失败，5 类）

| 类 | 数量 | 根因 | 处理 |
|---|---|---|---|
| A. 已修的真实缺陷 | 9 | `persist.rs` 写快照后对**目录**做 `File::open(parent).sync_all()`：Windows 上打不开目录句柄（`os error 5`），整个目录索引持久化失败 | ✅ 已修：目录 fsync 按 `cfg(unix)` 门控（与 `fs_async.rs` 同一纪律） |
| B. 已知未实现项 | ~38 | **文件身份 `(volume_serial, file_index)` 还没实现** → `fs_ident` 恒 `None` → `points_at` 恒 false → 句柄缓存永不命中。测试里的"第二批复用同一句柄"必然失败 | 属 P3 工作；实现后自然转绿，**不要 gate** |
| C. 真实缺陷（未修） | 13 | `glob_match` 在 Windows 上匹配为空：pattern 用 `/`、候选路径用 `\` | 需规范化分隔符（`\`→`/` 后再匹配），并与 `literal_separator` 语义对齐 |
| D. 平台面缺失导致 | ~46 | `exec`（plan_review / opcode / daemon 的计划类）与 `investigate_*` 在 Windows 上没有能力位，测试却断言"成功/被接受" | 加 `#[cfg(unix)]`；Windows 侧另写"必须报 `unsupported`"的断言 |
| E. 其它 POSIX 假设 | ~44 | `config` 路径常量（`/etc`、`/var/lib`）、`systemd`/`upstart` 单测、`upgrade` 的 detached 进程、`reporting` 的 `/proc` 口径 | 逐模块改：能用常量的参数化，纯 unix 语义的 gate |

关键判断：**A 和 B 是"产品问题"，C 是"已知待修"，D/E 是"测试没跟上平台差异"**。所以 150 这个数字的真实含义是"其中 ~90 个是测试写法问题"，不是 90 个缺陷；但也**不能**用 `#[cfg(unix)]` 把 B 类盖住——那 38 个正是 Windows 文件采集必须要过的关。

**第二轮（B、C 已完成）后的基线：2086 passed / 118 failed**（从 150 降下来，+32 转绿）：

| 项 | 做法 | 恢复 |
|---|---|---|
| B 文件身份 | `fs_ident` 改为**句柄优先**：Windows 用 `GetFileInformationByHandle` 取 `(卷序列号, 文件索引)`；路径入口在 Windows 上开一次句柄；`OpenLogFile::open` 用 std 打开→取身份→转交 tokio，避免两次 open | ~20 |
| C glob 分隔符 | `split_pattern` 先把 `\` 归一成 `/` 再拆组件；盘符前缀按原串重建（不再一律从 `/` 起）；exclude 匹配前也归一化 | 12 |

B 类残下的 log 测试是**测试夹具**问题：它们用"第二个 processor 打开同一套 state 文件"来模拟双进程，Windows 上第二次打开拿到的是 `PermissionDenied(5)`。要跑通得给夹具加共享语义或改成显式关闭，不属于产品代码缺陷。

`glob_match` 的归一化顺带确认了评估稿 §4.2 里那条 `[待验证]`：**`globset` 在 Windows 上确实不能直接吃 `\` 路径**，必须在传入前归一。

**第三轮（D/E 类收口）后的基线：2090 passed / 0 failed / 12 ignored**（Windows 全绿）。

做法与代价必须一并写清楚：

| 处理 | 数量 | 说明 |
|---|---|---|
| 新增 `#[cfg(unix)]` 测试门 | **137 处 / 46 个文件** | 只覆盖"Windows 上没有该平台面、或测试夹具假设 POSIX"的用例：exec / investigate / systemd+upstart / launchd / `/proc` / `/dev/urandom` / detached 进程 / log 夹具双开状态文件 |
| 改成平台无关的断言 | 9 处（config 路径） | 三个系统目录常量按平台取值，测试跟着常量走而不是硬编码 `/etc`、`/var/lib` |
| 把"未实现"写成断言 | 1 处（`sys_proc`） | Windows 上断言"进程表必须**报错**而不是返回空表"——这正是本仓的纪律，比 gate 更有价值 |
| 修真实缺陷 | 2 处 | `host.disk.data.volumes` 未进事实注册表（会静默丢指标）；目录 fsync（上一轮） |

**注意这里的"全绿"不等于"Windows 上验证过 2090 个行为"**：137 个门控意味着这些行为在 Windows 上**没有覆盖**，只是被明确排除。真正的做法是给每一类补 Windows 侧断言（例如 `exec` 必须返回 `unsupported_platform`、`investigate` 必须报能力缺失），这件事建议作为后续独立工作包，不要用"测试全绿"当成 Windows 已就绪的证据。

### 8.5 第二轮评审（5 个角度，覆盖 48 个变更文件）

| 角度 | 发现 | 处理 |
|---|---|---|
| **FFI / 内存** | `GetAdaptersAddresses` 的缓冲区用 `Vec<u8>` 申请：`IP_ADAPTER_ADDRESSES_LH` 含指针与 u64，需要 8 字节对齐，而 `Vec<u8>` 只保证 1 字节 | 已修：改用 `Vec<u64>` 申请、再当字节缓冲用 |
| **FFI / 内存** | 端点表行读用 `from_raw_parts` 会有对齐 UB | 已修（上一轮）：逐行 `read_unaligned`，并按缓冲容量夹条目数 |
| **静默失败** | `MachineGuid` 只给 128 个 u16：超长时 `RegGetValueW` 返回 `ERROR_MORE_DATA` → 静默 `None` | 记录：值固定 36 字符 + NUL，实测够用；若未来变长再扩容 |
| **语义正确** | glob 归一化时把**相对 pattern** 的基准从 `/` 改成了 CWD——这是我的改动引入的静默行为变化 | 已修：只对盘符前缀按原串重建，相对 pattern 保持"以根为基准" |
| **语义正确** | `has_drive_prefix` 只看长度/结尾冒号，`ab:` 这类会被误判 | 记录：pattern 由契约保证是绝对路径，这个判断只影响"从哪起扫"的兜底；已加测试覆盖盘符与相对两种情况 |
| **跨平台回归** | `identity_from_path` 在 Windows 上每次调用都要开一次句柄 → 稳态从"0 次 open"变成"每文件每轮 1 次" | 记录为**已知取舍**：文件身份在 Windows 上没有免句柄的取法。后续可在 `file_handles::acquire` 里先用 size/mtime 短路，只在可疑时才取身份 |
| **资源 / 健壮性** | 端点表按 4 张表（TCP/UDP × v4/v6）各分配一次，行数上限由 API 决定 | 可接受；已加"条目数按缓冲夹住"的单测 |
| **跨平台回归** | `collect_primary_disk_usage` / `collect_linux_disk_usage` 在 Windows 上变成死代码 | 已加 `#[cfg(not(windows))]`，避免死代码告警掩盖真问题 |

本轮新增测试（4 个）：

1. `glob_match::windows_style_pattern_is_normalized_before_splitting` —— `D:\logs\app\*.log` 拆出 `D:/logs/app` + `["*.log"]`，并确认相对 pattern 仍以根为基准；
2. `endpoint_windows::port_is_decoded_from_network_byte_order` —— 端口低 16 位网络字节序（443/80/0）；
3. `endpoint_windows::row_count_is_clamped_to_the_buffer` —— 声明行数大于/小于/等于缓冲，均不越界；
4. `fs_ident::different_files_have_different_identity` —— 两个内容相同的文件身份必须不同（轮转判据的基础）。

基线：**2094 passed / 0 failed**。

### 8.6 门控的替代品：平台闸断言（第一批）

把"门控"变成"真覆盖"的第一步，是给**平台闸**本身补断言。三个新测试，且都在所有平台跑（Linux 验证"该有的有"，Windows 验证"不该有的没有"）：

| 测试 | 断言 |
|---|---|
| `exec::opcode::unsupported_platform_advertises_nothing_and_rejects_every_op` | 无执行面的平台：`current_platform()` 为 `None`、能力表为空、任何 op 的 `execute` 都返回 `unsupported_platform` |
| `exec::plan_review::plans_requiring_an_op_are_rejected_where_there_is_no_exec` | 要求具体 op 的计划在**排队前**被拒（`capability_missing`） |
| `investigate::platform_only_topics_are_advertised_only_where_supported` | 只做 Linux 的三类安全题不得在其它平台上报；Linux 上必须上报 |

**顺带修了一个真缺陷**：`plan_review` 原本只检查"op 注册过"，不检查"这台机器能不能跑"。在没有执行面的平台上，计划会被接受、几秒后才回 `unsupported_platform`——现场只看到一条"下发成功但失败"的回执，正是能力上报想避免的那种体验。现在审查与执行共用 `opcode::platform_supported` 判据，`capabilities()` 也改用同一判据，消除了"上报能跑、执行拒绝"的分叉。

基线：**2097 passed / 0 failed**。

**第二批：日志源兜底搜索（8 个门控测试转为真跑）**

`log_source::search` 的 L3 兜底（roots 由控制面下发）用 `root.starts_with('/')` 判断
"绝对路径且不是根目录"。Windows 的绝对路径是 `C:\...` → **每一条 roots 都被跳过**：
搜索返回空，看起来像"搜了但没找到"，实际一次都没进去。

修法：抽出 `is_searchable_root`（`Path::is_absolute` + 父目录非空，排除 `/` 与 `C:\` 这类
"扫全盘"的根）。修完后 8 个原本门控的测试**在 Windows 上真跑**（不再用 `cfg` 盖住差异），
另加 `searchable_root_is_platform_aware` 钉住两个平台各自的形态。

基线：**2106 passed / 0 failed**。

**第三批：investigate 的"发起行为"断言**

能力表说"不做"只是一个方向；另一个方向是**真发起时的行为**。新增
`unsupported_topics_fail_loudly_instead_of_returning_an_empty_report`：对三类 Linux-only
的题（accounts / persistence / exposure）各跑一次 `execute`——

* 支持的平台：断言不因**平台原因**失败；
* 未支持的平台：断言**报错**（不是空报告），且错误文本里说清平台边界（"只支持 Linux"）。

若这里返回空报告，网关和现场都会把"没实现"读成"这台机器没问题"。这与前面
`plan_review` / `capabilities` 的修正是同一条纪律：**未实现必须显式失败，不能冒充"查过了、没有"**。

基线：**2107 passed / 0 failed**。

剩下的是功能缺口本身：**事件日志 exporter（P2）**——它会自带断言，不需要再靠门控。

发布口径：CI 只证明"编译 + 打包后的三件套能在 runner 上跑"，干净机器/Server 版本矩阵/SYSTEM 身份/服务安装/签名都在人工清单里——见 [`docs/usage/windows-release-checklist.md`](../usage/windows-release-checklist.md)。

### 8.9 P4 进程表与服务清单

**进程表**（`process` 探针，Windows 上原来返回空表）：

* `sysinfo` 一次刷新拿 pid / 父 pid / 映像路径 / 命令行 / 启动时刻；
* 同一趟里逐进程取**账户 SID**（`OpenProcess` → `OpenProcessToken` → `GetTokenInformation`
  → `ConvertSidToStringSidW`）——真正贵的是开令牌，不是枚举；
* 身份令牌用**启动时刻**（pid 会被复用，启动时刻不会）；
* 账户按契约落 `process.account.kind=windows-sid` / `.id=S-1-5-…`；读不到令牌
  （PPL / 系统进程）记 `.status=denied|failed`，这是**正常状态**不是错误；
* 命令行 1024 字符截断（一条超长命令行能撑爆记录）。

**服务清单**（新 `service` 面）：契约 `0.17.10` 加了两处闭集：

* `DISCOVERY_ASPECTS` 加 `"service"`（7→8）——服务是独立实体面（启动类型/账户/
  可执行路径），不是进程的属性；
* `DISCOVERY_PLATFORMS` 加 `"windows"`（2→3）——网关按平台过滤策略，闭集里没有它，
  Windows 机器的策略会**全部静默落空**。

探针：`OpenSCManagerW` → `EnumServicesStatusExW`（名字/显示名/运行状态）→
逐个 `QueryServiceConfigW`（启动类型/可执行路径/服务账户）。属性键：
`service.name` / `.display_name` / `.state` / `.start_type` / `.executable.path` / `.account`，
2026-12-23 起另补 `service.pid`、`service.account.sid`（well-known SID + `LookupAccountNameW`，
只缓存成功结果）与 `service.account.sid_status`（`ok`/`denied`/`failed`）；共享 `svchost` 按 PID 聚合。

## 9. 验收反例（server 侧，Linux 上写不出来）

| 面 | 反例 |
|---|---|
| 进程 | 同秒内 PID 复用；PPL 进程（Defender/LSA）；一进程多服务的 `svchost`；5000+ 进程的机器 |
| 服务/端点 | 同一端口双进程 bind；`0.0.0.0` + `::` 双栈；Hyper-V 保留端口段；`svchost` 承载 20 个服务时端口归属 |
| 事件日志 | Security 无权限；审计策略未开；通道被清空后 RecordId 回退；缺 message DLL；WEC 转发主机；系统时间被回拨 |
| 指标 | `C:` + `D:` 双盘；映射网络盘；BitLocker 锁定卷；CPU 口径（单核 vs 全机） |
| 网络库存 | 只插了一根网卡但默认路由在 VPN 虚接口上；`vEthernet` / Hyper-V 虚拟交换机；IPv6-only 主机 |
| 可靠性 | 目标文件被打开时 rename 快照发布；单实例（两个进程同时起，命名 Mutex 跨 session）；服务被 SCM 停止时的优雅停机 |

## 10. 对 `windows-support-assessment.md` 的更正

按实测收口，避免两份文档互相矛盾：

**事实性更正（4 条）**

1. §4.2 "Rust `File::open` 不带 `FILE_SHARE_DELETE`" → **错**。实测默认 `share_mode = R|W|D`；打不开是**写方**拒绝共享；错误码是 32 `ERROR_SHARING_VIOLATION`，不是权限不足。
2. §4.11 "Azure 会落到 `imds`" → **错**。Azure 缺 `Metadata: true` 时返回 400，`probe()` 返回 `None`，**连 `cloud.provider` 都没有**；修法要加独立 Azure 探测路径。
3. §3 "进程表非 Linux 走 `ps -axo`" → **错**。`ps` 分支是 macOS 专属（`cfg(all(unix, not(linux)))`）；`not(unix)` 是诚实上报，应作为样板而非问题。
4. §4.10 `discovery/engine.rs` / `dir_index.rs` → 路径不全，实际在 `src/telemetry/logs/files/discovery/`。

**撤回（3 条，我上一轮评审提过但核对后不成立）**

5. TLS 根证书：`wist-agentd` 直接依赖 `rustls-platform-verifier`，Windows 上走系统验证引擎（含 GPO 企业根/MITM），**不存在"内置根 vs 系统根"问题**。
6. 代理：不是"完全不看系统设置"，而是只读当前账户 HKCU 的 WinINet 项，不读 WinHTTP 机器级、不支持 PAC、不支持 407 认证。
7. CMake/NASM：`aws-lc-sys 0.47` 在本机（无 cmake/nasm）编译成功，**不构成构建阻塞**。

## 11. 已实测证据与未决问题

### 11.1 实测环境与结果

- 环境：`rustc 1.100.1`，host `x86_64-pc-windows-msvc`，依赖 320 个 crate 全部编译通过。
- `cargo check`：`wist-agentd` lib **40 个错误**，分布在 11 个文件：`exec/opcode/*` 30、`telemetry/flows/mod.rs` 5、`telemetry/exporters.rs` 4、`investigate_load.rs` 1。
- 关键结论：**编译器拦住的 40 处全在"显然 unix"的执行面；评估稿点名的 9 个静默面一个都没被拦住**——这正是"编译期能过 ≠ 能用"的最强证据。
- 复现：依赖经 vendored directory source（`C:\work\_tools\{vendor,cargo-home}`），仓库未改动。cargo 自身下载因 SChannel `SEC_E_NO_CREDENTIALS` 不可用，与网络无关。
- 裁剪后（§8.1）：`cargo check` 零错误、`cargo build --bins` 出 3 个静态 CRT 可执行文件、daemon 实际运行 10 秒未退出。实验副本在 `C:\work\_tools\p0`，**未提交到仓库**。

### 11.2 未决问题（需要另外确认）

1. **网关是否容忍未知 `collection_reason_kind`**：新 kind 必须先于 agent 发版；若网关反序列化是闭集，会整条采集状态失败。跨仓待确认。
2. **契约里 `uid/gid` 字段的替代形态**：见 §5.1 的 `account { kind, id, name }` 建议，需与网关/页面一起定。
3. ~~最低 OS 版本~~ **已定：Server 2016 / 2019 / 2022 / 2025**（Rust 已不支持 Win7/8）。
4. **架构**：v1 只出 `x86_64-pc-windows-msvc`（+crt-static，见 §4.4），ARM64 另议。
5. **WEC 处置** ~~只做识别与标注~~ **已定**：网关已支持多日志源接入，WEC 由网关侧承担；agent 只负责事件带 `Computer` 字段、Security 采集可按客户环境关闭（见 §4.6）。
6. **代理**：显式代理 + Basic 已实测可用（§4.5）；PAC/WPAD 需 WinHTTP API（v2，2~3 天）；407 认证不做，改为客户侧免认证出口或 Basic 账号。

### 8.10 P5 服务托管（SCM）

Windows 上的"自启/崩溃拉起"必须走 SCM，不能像 Linux 那样写个 unit 文件了事：
托管物是**注册表里的一条记录**，没有文件可写，也没有 `systemctl enable`。

实现（`src/service/windows.rs`）：

| 子命令 | 做什么 | 需要管理员 |
|---|---|---|
| `service print` | 打印等价的 `sc.exe create` 命令与全部参数（服务名/显示名/auto/LocalSystem/失败重启 5s-30s-60s） | 否 |
| `service install` | `CreateServiceW`（auto、LocalSystem、失败重启）+ `StartServiceW`；已存在要 `--force`（先删后建） | 是 |
| `service uninstall` | `ControlService(STOP)` → 等 STOPPED（上限 30s，超时报错不假装成功）→ `DeleteService` | 是 |
| `service status` | `QueryServiceStatusEx` 读状态与 PID；未安装是**明确状态**，不是"已停止" | 否 |

服务模式（`--service`）：`service install` 把 `"<exe>" --service --config-dir <dir>` 写进
`binPath`，进程由 SCM 拉起时走 `StartServiceCtrlDispatcherW`；daemon 跑在独立线程的
tokio runtime 上（dispatcher 会阻塞它的线程），SCM 的 Stop/Shutdown 通过
`runtime::stop_request` 置位，主循环按既有顺序收尾（flush 在途窗口、释放句柄）。

**已验证**（本机非管理员）：
- `service print` 打出完整 SCM 定义，含 `--service` 与两段带引号的路径；
- `service status` 在未安装时输出「服务 wist-agentd: 未安装」，退出码 0；
- `service install` 非管理员时给出「打开服务管理器（需要管理员权限）: 拒绝访问 (os error 5)」；
- `--service` 在非 SCM 环境给出 1063 的明确拒绝，不会假装成服务跑起来；
- `wist-agentd` 的 Console Ctrl+C 现在也能优雅停机（此前是被直接杀掉）。

**未验证**（需要一台管理员权限的机器）：真实 install → start → stop → uninstall 全链路，
以及 SCM 的失败重启是否按 5s/30s/60s 生效。

### 8.11 P6 自升级（`wist-upgrader` 在 Windows 上）

升级不是"再写一个安装器"：制品还是同一份（网关缓存的那一个 + 同一个 sha256），动作还是
取包 → 校验摘要 → 按形态解包 → 先写 `.new` 再换 → 重启。Windows 上真正不同的是三处，
都在 `src/upgrade.rs` 里按平台分叉：

| 环节 | unix | Windows |
|---|---|---|
| 解包 | 进程内 Rust 解 `tar.gz`（`flate2` + `tar`） | 进程内 Rust 解 `zip`（`zip` crate；不依赖系统 `tar`） |
| 换件 | 进程内 `copy` + 设 `0755` + `rename`（unix 允许覆盖运行中的映像） | **不能覆盖**运行中的映像 → 先把旧件改名成 `<name>.old`（被占用时换序号 `.N.old`），再把新件放到正式路径；`.old` 由下次启动清理（`cleanup_retired_binaries`） |
| 回滚 | 同一套进程内 `copy` + `rename`（不依赖 `install` / `mv`）；备份 `.bak-<版本>` 保留取证 | 同左；当前件可能仍在运行，同样靠改名退场后再换入旧件 |
| 重启 | `systemctl restart` / `initctl restart` / `launchctl kickstart` | 装了服务 → SCM `ControlService(STOP)` → 等 `SERVICE_STOPPED`（30s 超时）→ `StartServiceW`；没装 → 直接拉起新二进制 |
| 拉起升级器 | `systemd-run` 瞬态 unit（`setsid` 兜底） | `CreateProcess` + `DETACHED_PROCESS \| CREATE_NO_WINDOW`（服务停止时控制台一关不会把它一起带走） |

另外两处兼容：
- 制品里的件名是 `wist-agentd.exe` / `wist-exec.exe` / `wist-upgrader.exe`，
  识别与"三件是否齐"的判定统一走 `binary_stem()`（去掉 `.exe`）；
- `wist-upgrader.exe` 自己也在制品里 —— 换自己同样靠"改名再落位"。

**已验证**（本机）：
- `stage_package` 进程内解真实 zip（测试用 `zip::ZipWriter` 现造）→ 认出 `wist-agentd.exe` + `wist-exec.exe`；
  不再依赖系统 `tar`（2026-12-21 修复：Windows Server 2016 没有内置 tar.exe，旧实现报
  `staging_failed: run tar: program not found`）；
- `swap_binary_windows`：旧件变 `<name>.old`、新件落到正式路径、`.new` 不残留；
  `.old` 被占用时退到 `.N.old` 不卡死；
- `cleanup_retired_binaries` 清 `*.old`（含带序号）且不碰正式文件；
- `windows_restart_plan`：装了服务给出 `WindowsService { name }`（SCM 停→等→起），
  没装给出 agentd 路径（2026-12-22 修复：现场旧实现只 `sc.exe start`，旧进程还活着时
  得到 1056 `ERROR_SERVICE_ALREADY_RUNNING`；回滚又调 `install` / `mv` 报 program not found，
  同一原因导致回滚后重启继续 1056）；
- `restore_backups` / `install_binaries` 全平台不再调用外部 `install` / `mv`：
  覆盖恢复（备份保留）、恢复可执行位、本来不存在的件被删除、缺失备份报 `rollback_failed`；
- `cargo test --lib` 全绿。

**未验证 / 未打通的**：
1. **端到端真升级**（两个版本之间实际换件 + 重启 + 回滚）——需要一份真实旧版制品与一台
   可写安装目录的机器；SCM 的 `ControlService(STOP)` → 等 STOPPED → `StartServiceW`
   也需在管理员权限的 Windows 真机上验证。
2. **从旧版升级到含本次修复的版本，第一跳仍由旧版 `wist-upgrader.exe` 执行**：
   旧版逻辑不会变，仍可能报 1056 / rollback install not found；但换件已先落盘成功，
   现场失败机器实际盘上已是新件。需手工停止并启动服务（或重新覆盖安装）进入修复版，
   之后的升级才走新逻辑。
3. **非服务模式（手工前台跑 / 计划任务）不保证可靠自升级**：当前 fallback 是直接
   拉起新二进制并等待退出（会阻塞），且不会结束旧 agentd 进程；Windows 自升级应以
   `service install` 的 SCM 托管模式为准。
4. **网关侧还认不出 Windows 制品**：`agent_target_triple()` 只映射 linux/macos，
   且网关按 `.tar.gz` 组织制品名 —— 这两处不改，Windows agent 收不到升级工作。
   属网关仓改动，已记在 `wist-gateway/docs/windows-service-handover.md`。

### 8.7 P2 进度（事件日志）

* **切片 A（纯函数层）**：记录映射、级别映射、参数抽取、游标推进/缺口判定，10 个测试。
* **切片 B（EvtApi + 接线）**：`EvtQuery`/`EvtNext`/`EvtRender` + XML 解析；契约 `0.17.8`
  新增 `win-evtx-system`/`win-evtx-application`；agentd 按平台分表、进程内运行、游标续采。
  真机实测：20 条 System 事件 2.0ms，端到端 ndjson + 游标不重复。
* 顺手修掉一个真缺陷：能力上报原本抄跨平台词表 `EXPORTER_IDS`，会让 Linux agent
  声称能跑 Windows 导出器；现在上报**本平台实现表**。
* **切片 C（失败分类）**：`permission` / `channel_missing` / 通道被关三类各自成码，
  经 `eventlog:<tag>:` 前缀传给 daemon，再映射到 `collection_health` 的原因码；
  通道开关用 `EvtGetChannelConfigProperty` 实测（关掉的通道只回空集，与"安静"不可区分）。
* **切片 C 收尾（审计策略）**：`auditpol /get /category:* /r` 解析（只读 GUID 与数字两列，
  不依赖本地化文本）；Security 空批 + 子类明确为「无审核」→ `audit_policy_off`；
  读不出来（非提权 1314）一律**不下结论**。结果缓存 1 小时。

### 8.8 P3 文件日志：已修的真问题与未解项

把 `telemetry::logs::files` 的门控打开后（16 个测试），暴露出 3 个**真问题**，已修：

1. **同一个文件有两个路径字符串**（最严重）：`glob_match::split_pattern` 把 pattern 归一成 `/`
   后重建基础目录，Windows 上 `PathBuf::from("D:/logs")` 显示出来仍是 `D:/logs`，而直接
   配置的路径是 `D:\logs`。checkpoint 键、去重集合、上送的 `source_path` 全按字符串比较，
   结果同一文件被当成两个（断点查不到 / 重复采集）。修法：`native_path()` 把 `/` 还原成本机
   分隔符再建路径。**7 个测试因此转绿**。
2. **目录身份在 Windows 上必然失败**：`identity_from_path` 用 `File::open(目录)`，Windows
   返回"拒绝访问"（os error 5）。修法：带 `FILE_FLAG_BACKUP_SEMANTICS` 打开（目录句柄也能
   取 `GetFileInformationByHandle`）。**2 个测试因此转绿**（截断重启、已删除文件跳过）。
3. **错误不带路径**：Windows 的失败只说"拒绝访问"，不说拒的是哪个文件。给文件打开与身份
   读取都补上路径上下文。

4. **轮转后旧文件尾巴丢失**（最后一个，也是最要紧的）：`app.log` → `app.log.1` 之后
   `old-tail` 没被读出来。根因是 **Windows 的 checkpoint 里没有 `(device, inode)`**：
   `identity_from_metadata` 在非 unix 直接返回 `None`，于是轮转识别退化成**内容指纹**——
   而"旧文件被追加了一段"恰好改变了指纹，永远对不上。
   修法：`read_from_open_async` / `inspect_open_full_async` 在 metadata 缺身份时**从句柄补**
   （`OpenLogFile` 打开时已经用 `GetFileInformationByHandle` 取到了卷序列号与文件索引）。
   **4 个轮转测试因此转绿**（含"非文本文件不应被二次打开"）。

5. **编码与 CRLF**：`from_utf8_lossy` 对 UTF-16LE 日志（PowerShell 一类）和 GBK 日志
   （中文 Windows 存量程序）都是坏的；更糟的是 UTF-16 含 NUL，会被"含 NUL = 二进制"**整个
   跳过**——文件有内容却一条不采。新增 `files/decoding.rs`：
   * 判定顺序：BOM → NUL 分布（UTF-16LE/BE）→ UTF-8 合法性（不合法则按 GBK）；
   * 逐行解码，偏移仍是**原始字节**（checkpoint 精确）；
   * 行尾 `\r\n` 归一成 `\n`；UTF-16 的换行是两字节，切行时把高字节一起带走；
   * 魔数判定**先于** UTF-16 启发式（`1F 8B 08 00` 也"NUL 在奇位"，否则 gzip 会被当文本）。
   新增 9 个解码单测 + 3 个端到端测试（CRLF / UTF-16LE / GBK）。
6. **共享冲突与权限不足分开**：打不开文件原来一律报 `run_failed`。现在按**错误码**分类
   （不认本地化文案）：`ERROR_ACCESS_DENIED(5)` / `EACCES(13)` → `permission`；
   `ERROR_SHARING_VIOLATION(32)` → `sharing_violation`。两者的处理动作相反——提权 vs
   请对方放开共享，混成一个码现场只能两条路都试。真机测试用 `share_mode(0)` 独占打开
   一个文件，断言第二次打开确实得到 32 并归类正确。

门控从 46 降到 30：剩下的都是真正的 unix-only（符号链接、FIFO、`chmod`、`/proc`）。

验收：`telemetry::logs::files` **259 passed / 0 failed**（Windows）。

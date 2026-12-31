# 平台采集能力对比（Linux / Windows，持续维护）

> 文档状态：**运行态能力总览（持续维护）**。
> 用途：一眼看清 `wist-agentd` 在 **Linux** 与 **Windows** 上分别采得到什么、缺什么、差异在哪里，供
> 范围评审、补齐排期、发布说明与现场排查引用。
> 规范性定义不在这里维护：指标名称/单位见 [`metrics-inventory.md`](./metrics-inventory.md) 与
> `wist-metrics::METRIC_SPECS`；采集状态口径见 [`collection-status.md`](./collection-status.md)；Windows
> 范围与决策见 [`windows-server-v1-scope.md`](./windows-server-v1-scope.md)、
> [`windows-exec-v1-decision.md`](./windows-exec-v1-decision.md)、
> [`windows-sysmon-flow-design.md`](./windows-sysmon-flow-design.md)。
>
> **最近核对基线（2026-12-27）**：`wist-agentd` `0.81.1-alpha`（`5cacfab`，含 #72–#89 相关实现与 0.79–0.81 调查/指标扩展（#89 实机验收未闭环））；
> `wist-knowledge` `0.26.0-alpha`（`0d735f7`，`catalog_version = 45`）已发布并安装到本地
> WSL 验收网关；按内容面拆分的 Windows 事件日志新单元已生效。

## 维护约定

本页是**平台差异的运行态结论**，会随代码和知识库漂移。以下变更必须同批更新本页：

| 变更类型 | 先改哪里（实现/来源） | 本页要改什么 |
|---|---|---|
| 新增/下线发现探针、改变某平台探针实现 | `src/runtime/daemon.rs::discovery_probes`、`src/discovery/` | 「发现面」表 + 结论摘要 |
| 新增指标 fact / provider / 平台分支 | `src/telemetry/metrics/runtime*`、`src/sys_proc.rs`、`src/telemetry/metrics/*` | 「指标采集」表 |
| 新增/调整导出器、事件日志通道或过滤语义 | `src/telemetry/exporters.rs`、`src/telemetry/eventlog*.rs` | 「日志采集」表 |
| 新增流来源、面或记录 schema | `src/telemetry/flows/`、`src/runtime/daemon_flows.rs`、`src/watch_flow.rs` | 「流记录与流量」表 |
| 调整调查题、事实抽取或执行面能力 | `src/investigate*.rs`、`src/extract_fact.rs`、`src/exec/opcode/mod.rs` | 「调查/执行/自检」表 |
| 知识库单元/包平台覆盖变化 | `wist-knowledge/catalog.toml`、`packs.toml` | 「知识库单元」相关行 + 核对基线 |
| 某平台权限/前置条件变化 | `docs/usage/*`、`src/service/`、`src/doctor.rs` | 「权限与前置条件」表 |

每次改动后在文末「变更记录」追加一行；表格内结论请优先引用**代码路径**而不是旧设计稿（部分历史
设计稿早于当前实现，结论已漂移）。

### 核对入口

| 能力 | 代码/数据入口 |
|---|---|
| 发现面注册 | `src/runtime/daemon.rs`（`discovery_probes()`）；各面在 `src/discovery/*.rs` |
| 主机指标 | `src/telemetry/metrics/runtime/host.rs`、`src/telemetry/metrics/cpu.rs` |
| 进程 / 容器指标 | `src/sys_proc.rs`、`src/telemetry/metrics/runtime/process.rs`、`runtime/container.rs` |
| 主机流 / Sysmon 流 | `src/telemetry/flows/`、`src/runtime/daemon_flows.rs`、`src/watch_flow.rs` |
| 文件日志 / 编码 / 身份 | `src/telemetry/logs/files/`（`decoding.rs`、`fs_ident.rs`、`discovery/`） |
| 事件日志 / 导出器 | `src/telemetry/exporters.rs`、`src/telemetry/eventlog.rs`、`eventlog_windows.rs` |
| 调查 / 事实抽取 / 执行面 | `src/investigate*.rs`、`src/extract_fact.rs`、`src/exec/opcode/mod.rs` |
| 知识库平台覆盖 | `wist-knowledge/catalog.toml`、`packs.toml`（以部署版本为准） |

## 1. 结论摘要

| 维度 | Linux | Windows |
|---|---|---|
| 定位 | 全能力采集：指标最深、日志/流最全、执行面可用 | Server v1 + 终端形态：资产/发现面齐全 + 原生事件日志 + 主机/进程指标 + 可选 Sysmon flow + 合规事实 |
| 发现面 | 容器、systemd/cgroup 归属、endpoint 强；`package` 含安全相关共享库白名单（`ldconfig -p` + `/proc/*/maps`）与已装服务器软件明细（`dpkg-query` / `rpm -qa`，过 `server-software.toml` 白名单）；服务/会话/自启动/外设显式 `unobserved` | 服务/会话/自启动/外设/软件/补丁五面为 Windows 独有实现；缺容器（不适用） |
| 指标 | 逐核全 mode CPU、逐挂载点文件系统、块设备 I/O / IOPS、eBPF 流量、进程/容器/DB/MQ 指标 | 逐核 `user/system/idle` CPU、内存、逐固定卷容量/文件系统/设备/介质、整盘块设备 I/O / IOPS、网卡累计计数（`system_network_nic_*`）、uptime、进程指标（`sys_proc` sysinfo 快照）；**无 load average、无 inode、无 eBPF `internet_*` / `interface_*` 流指标、无容器/DB/MQ 指标** |
| 日志 | 文件日志 + journald/audit/dmesg/smartctl 等预置单元 | 文件日志（显式路径为主）+ 进程内 EvtApi 事件日志（System/Application/Security/Sysmon/附加通道） |
| 流 | eBPF `host_flow/v2` / `nic_flow/v2`（含 packets/bytes） + `InternalFlow` + `watch_flow` | Sysmon Event ID 3 → `wist.sysmon_flow/v1` 连接事件（无 bytes/packets，依赖 Sysmon）；无 `watch_flow` |
| 调查 / 执行 | 7/7 调查题 + `weak-passwords`（仅 Linux）；`exposure` 支持外部可达性实测与扩展事实；执行面有生产 op | 7/7 调查题（无 `weak-passwords`，执行面按决策为空）；`exposure` 产出扩展事实并支持可达性（需灯塔）；提权令牌识别准确 |
| 权限模型 | root / CAP_BPF / 文件 ACL | LocalSystem / `SeSecurityPrivilege` / `SeDebugPrivilege` / `SeBackupPrivilege`；Security 依赖审计策略，Sysmon 需客户自行安装 |

## 2. 发现面（Discovery）

| 面 | Linux | Windows | 说明 |
|---|---|---|---|
| host | ✅ | ✅ | Windows 额外有 SMBIOS UUID/序列号/厂商/机型、`MachineGuid`、BitLocker、域/租户加入、AV 健康、审计策略体检、Sysmon 基线，以及 Secure Boot / TPM / Defender 合规 / Windows Update / 防火墙事实 |
| network | ✅ | ✅ | Linux 走 procfs/route；Windows 走 `GetAdaptersAddresses`（接口 GUID 为稳定键），补 `net.if.dns.servers` / `net.if.dhcp.server` / `net.if.type`（DHCP/DNS 读不到则不输出，不伪造） |
| process | ✅ | ✅ | Linux 有 cgroup/container id/systemd unit/JVM main+jar；Windows 有 SID、exe、命令行、ppid、启动时间 |
| service | ⚠️ 无独立探针 | ✅ SCM | Linux 服务归属挂在 `process.service_unit`（systemd 单元）；Windows 输出 `service.pid`、`service.account.sid`（成功）/`service.account.sid_status`（`ok`/`denied`/`failed`），并按 PID→services 聚合（共享 `svchost` 不覆盖） |
| session | ❌ 显式 `unobserved` | ✅ WTS | Windows 可列控制台/RDP 会话，含客户端名、`session.client.address`（同义 `session.client_ip`）、`session.logon_time`（WTSINFOEX FILETIME → UTC RFC3339）；解析失败省略 |
| autostart | ❌ 显式 `unobserved` | ✅ | 注册表 Run / 计划任务 / 服务 + 启动文件夹 `.lnk` 解析（目标/参数/工作目录）+ IFEO `Debugger`；`shortcut_unobserved` 如实标注读不到/解析失败 |
| device | ❌ 显式 `unobserved` | ✅ | USBSTOR + SetupAPI |
| endpoint | ✅ | ✅ | Linux 跨网络命名空间读 `/proc/<pid>/net/*` + socket inode 反查；Windows `GetExtendedTcpTable` + UDP 表，带 PID/进程身份与 `shared_socket` |
| package | ✅ | ✅ | 两侧均采明细 + 摘要，明细只保留**服务器软件白名单**（名单由 `wist-knowledge` 的 `server-software.toml` 经 `/api/v1/agent/knowledge-tables:poll` 统一一次下发，agentd `control::pattern_table::active(SERVER_SOFTWARE)` 读取并落盘 `state/server_software.json`，未下发/拉取失败回落到内置最小集：数据库/Web/MQ/运行时/监控/安全/远程接入/虚拟化/备份/邮件目录/国产财务 ERP/办公 OA；`os`/`os_update` 补丁证据始终保留；`package.filtered_out` 记滤掉条数），上限 1000，摘要完整。Windows 采 Uninstall 注册表（含 WOW6432Node）+ Appx + 热修复 + SCM 服务二进制路径 + 运行中进程映像名（命中白名单才进明细：zip 解压 + 注册服务的 `nginx.exe` / `mysqld.exe` 等；已在命中白名单的安装目录下不重复报；摘要带 `package.service_status` / `package.process_status`）；Linux 采 `dpkg-query -W` / `rpm -qa` 已装包（匹配前去包名词尾数字，保留原始包名）+ `/etc/os-release`，同时上报安全相关共享库（`kind = library`，见 §2.1）；Linux 软件明细见 §2.2 |
| container | ✅ | —（不注册探针） | 仅 Linux；Windows 不适用 |

> 纪律：未实现的面返回 `unobserved` 并带原因，不返回空集伪装「没有」。

Windows `host` 上的安全合规事实（只加发现快照属性键，不改 contracts）：

- `host.secure_boot.{enabled,firmware,unobserved}`：注册表 `UEFISecureBootEnabled` + `GetFirmwareType`；
- `host.tpm.{present,version,enabled,activated,owned,unobserved}`：WMI `Win32_Tpm`（需要管理员；非管理员返回 `permission`）；
- `host.av.microsoft_defender.{realtime_protection,tamper_protection,quick_scan_age_days,full_scan_age_days,exclusion_paths,exclusion_processes,exclusions_truncated,exclusions_unobserved,unobserved}`：
  `Get-MpComputerStatus` / `Get-MpPreference`；排除项只保留路径/进程字符串（JSON 数组，最多 64 条），不读文件内容；
  非管理员时模块把权限提示当作排除项字符串返回，命中 `administrator` / `管理员` / `N/A:` / `权限` 标记时
  识别为 `exclusions_unobserved = permission`，不写进真实排除项；
- `host.update.{pending_reboot,last_hotfix,last_installed,unobserved}`：`Get-HotFix` + CBS/Windows Update 待重启键；
- `host.firewall.{domain,private,public}.{enabled,unobserved}`：三段 `EnableFirewall` 注册表值；每个 profile 单独读，
  读失败只把该 profile 写成 `unobserved`（`permission` / `unavailable`），不影响其余 profile。

各合规事实分别缓存：成功 1h；结果里出现任一 `*unobserved` 时按 5min 短 TTL 重试（不把权限失败缓存成 1h）；
PowerShell 单次超时 8s 并 kill 子进程；读不到写对应 `unobserved`，不把未知写成 `off`；发现 tick 不直接起长期外部进程。

实机记录（2026-12-22，Windows 11 中文，非管理员）：Secure Boot `enabled=true` / `firmware=uefi`、三段防火墙均 `enabled`、Update `pending_reboot=true` + 最近热修复、Defender `realtime=off` / `tamper=on`；TPM 与 Defender 排除项因非管理员分别返回 `permission`。管理员下 TPM 读到存在且版本 `2.0`、Defender 排除项可读（本机为空数组）。

Windows 审计基线体检（`src/telemetry/audit_policy_windows.rs`）：`auditpol /get /category:* /r` 解析
`host.audit.{logon,process_creation,account_management}`（GUID + 数字列，不依赖本地化文本）；
支持引号字段、OEM 代码页（如中文 CP936）与全角逗号；非提权（1314）/读取失败不当作“未开启”，
结果缓存成功 1h、含 Unknown/失败 5min；`diagnose` 的 `windows.audit` 用新鲜探测并保留失败原因。

### 2.1 安全相关共享库（Linux，`package` 面内 `kind = library`）

实现：`src/discovery/library.rs`（Linux 分支由 `PackageDiscoveryProbe` 调用，不新开
`DISCOVERY_ASPECTS` 闭集）。完整决策与字段说明见
[`security-shared-library-collection.md`](./security-shared-library-collection.md)。

| 项 | 口径 |
|---|---|
| 采集范围 | 知识库白名单（`security-libraries.toml` 经 `/api/v1/agent/knowledge-tables:poll` 统一下发，`control::pattern_table` 落盘并兜底内置最小集；按库族前缀匹配）：档 1 TLS/密码学（OpenSSL `libssl`/`libcrypto`、GnuTLS、mbedTLS、wolfSSL、NSS、Nettle、GnuPG 等）、SSH（`libssh`/`libssh2`）、TLS 客户端（`libcurl`/`libnghttp2`/`libnghttp3`）；档 2 压缩（zlib/zstd/lzma/bzip2/lz4/brotli/snappy）、XML（libxml2/libxslt/expat）、认证/目录（krb5/ldap/sasl2/pam/polkit/cap/audit/selinux/seccomp）、图像（png/jpeg/tiff/webp/freetype）、内嵌库（sqlite3/pcre/pcre2）。**glibc 一族本期不收**；白名单外库不采 |
| 两个来源 | ① `ldconfig -p`：动态链接器缓存（已安装、可加载）；② `/proc/<pid>/maps`：运行中进程实际映射的库（能捞到不在缓存里的私有路径副本）。同一文件按 realpath 合并 |
| 条目属性 | `library.name`（soname）/ `library.path` / `library.real_path` / `library.category` / `library.arch`（ELF 头）/ `library.size_bytes` / `library.package_name` / `library.version` / `library.version_source` / `library.loaded` / `library.loaded_process_count` / `library.loaded_by`（最多 8 个进程名，余量看 count） |
| 版本 | 优先 `dpkg`/`rpm` 归属（复用 `governed::package_index`，`version_source = package`）；无包归属时仅 OpenSSL 家族（`libssl`/`libcrypto`）读二进制内嵌 `OpenSSL x.y.z` 横幅（`embedded_banner`）；其余 `unknown`，**不猜** |
| 摘要 / 上限 | 明细上限 256；摘要资源 `kind = library` + `library.kind = summary`，带 `library.count` / `digest` / `truncated` 与 `library.ldconfig_status` / `library.proc_maps_status` / `library.package_index_status` |
| 失败语义 | `ldconfig` 不可用 → `unobserved`（`subject = library`），不产摘要；`/proc` 部分读不了（非 root / 进程已退出）→ `proc_maps_status = partial`，`unobserved`（`subject = library.proc_maps`）；`dpkg`/`rpm` 都缺 → `package_index_status = missing_tool`，条目保留但 `version_source = unknown` |
| 已知边界 | 枚举不到 `ldconfig` 缓存外的静态安装私有副本（只有运行中加载才能被 `/proc` 看到）；容器内进程的库路径是容器命名空间视角；macOS dylib / Windows DLL 未覆盖；Linux 已装包清单按白名单过滤，**仍不是全量包清单**（见 §2.2） |

### 2.2 已装服务器软件（Linux，`package` 面内 `kind = package`）

实现：`src/discovery/package_linux.rs`（与共享库一起合并到同一个 `package` 探针输出）。

| 项 | 口径 |
|---|---|
| 采集来源 | ① Debian 家族：`dpkg-query -W -f '${Package}\t${Version}\t${Architecture}\t${Status}\t${Maintainer}\n'`，只保留 `Status` 末词为 `installed` 的包；② RHEL 家族：`rpm -qa --qf '%{NAME}\t%{VERSION}-%{RELEASE}\t%{ARCH}\t%{VENDOR}\n'`；dpkg 可用时优先 dpkg，否则回退 rpm；③ `/etc/os-release`（`PRETTY_NAME` / `VERSION_ID`）生成一条 `kind = os` 记录 |
| 白名单过滤 | 复用 `package.rs::keep_package_entry()`；Linux 侧匹配前先 `package_match_name`（词尾 ASCII 数字剥离、分隔符归一为空格），`apache2` / `php8.2-fpm` / `tomcat10` / `kingbase8` / `sql-server` 均能命中；**上报保留原始包名**；`os` 始终保留 |
| 条目属性 | `package.kind`（`application` / `os`）/ `package.name` / `package.source`（`dpkg` / `rpm` / `os_release`）/ `package.version` / `package.publisher`（dpkg Maintainer 或 rpm Vendor，`(none)` 省略）/ `package.architecture` |
| 摘要 / 上限 | 明细上限 1000；摘要 `kind = package` + `package.kind = summary`，带 `package.count` / `scanned` / `filtered_out` / `whitelist = server` / `digest` / `truncated` / `listing_cap` 与 `package.manager`（`dpkg`/`rpm`/`none`）/ `package.manager_status`（`ok`/`missing_tool`/`failed`） |
| 失败语义 | `dpkg`/`rpm` 都不可用或命令失败 → `unobserved`（`subject = package.software`），**不产 package 资源与摘要**（不能当作「没装软件」）；library 资源照旧独立上报 |
| 已知边界 | 不支持仅 `apk` 的发行版（Alpine 等会得到 `missing_tool`）；`dpkg`/`rpm` 都在时只用 dpkg；供应商包名若与产品名不对应，需在 `server-software.toml` 补别名 |

## 3. 指标采集

| 指标域 | Linux | Windows |
|---|---|---|
| CPU | 逐核逐 mode（`user`/`nice`/`system`/`idle`/`iowait`/`irq`/`softirq`/`steal`）、整机 usage ratio、1/5/15m load average | 逐核 `user`/`system`/`idle`（`NtQuerySystemInformation(SystemProcessorPerformanceInformation)`）、整机 usage ratio；**不产出 load average** |
| 内存 / swap / uptime | ✅ | ✅（内存/启动时长走 `sysinfo`；swap 总量为 0 时不上报） |
| 磁盘容量 | `system`/`data` 角色汇总 + 逐挂载点 filesystem/inode/`disk_kind`/`device` | 固定盘符按 `system`/`data` 角色汇总，另有逐卷 filesystem/`device`（卷 GUID）/`disk_kind`（`GetDiskFreeSpaceExW` + `GetVolumeInformationW` + `IOCTL_STORAGE_QUERY_PROPERTY`）；**无 inode** |
| 块设备 I/O | `/proc/diskstats` 累计字节/操作数/`io_ticks` + 60s 窗口 IOPS | 固定整盘 `PhysicalDriveN`：`IOCTL_DISK_PERFORMANCE` 的累计字节/操作数 + 60s 窗口 IOPS；`io_time` 取 `ReadTime+WriteTime`（100ns→秒），不是 Linux `io_ticks` 的直接等价；分区/网络盘/光驱/可移动盘不计 |
| 网络流量指标 | eBPF 流采集的 `host.net.internet_*` / `host.net.interface_*` | 网卡累计计数 `system_network_nic_*`（`GetIfTable2`：收/发字节、包、错误、丢弃共 8 项；`device` 为小写接口 GUID，零 GUID 回退别名；只保留上线硬件接口，排除 NDIS 过滤 / loopback / 隧道 / PPP / 虚拟接口）；**无** `internet_*` / `interface_*` 流口径；Sysmon flow 不产出流量字节/包数 |
| 进程指标 | ✅ 一轮 `/proc` 表 | ✅ 一轮 sysinfo 进程表（pid/RSS/累计 CPU/start_time/exe，`process_probe_mode=sysinfo`；sysinfo 的 Windows 状态不可靠，`process.state` 明示 `unknown`）；受保护/打不开的进程记 unreadable、不伪造 0 值 |
| 容器指标 | ✅ 容器运行时 + cgroup | ❌ 不适用 |
| 数据库 / 消息队列指标 | PostgreSQL / MySQL / Doris / Kafka（Linux/macOS，需凭据） | ❌ 暂无 |
| 关键进程指标 | ✅（Linux） | ✅ `exe:` / `port:` 可用（完整 Windows 路径按 basename 匹配）；`cmdline:` 明确不支持（仅 Linux `/proc/<pid>/cmdline`） |
| 自定义文件指标来源 | ✅（`FileMetrics` jsonl 增量读取） | ✅ 同左（显式绝对路径，受敏感路径硬黑名单与契约 `validate()` 保护；`tail`/`head` + checkpoint） |

## 4. 日志采集

### 4.1 文件日志

| 能力 | 两平台情况 |
|---|---|
| 增量读 / checkpoint / 轮转 / 多行 / glob 与显式路径 | 共用同一套跨平台文件采集链路；Windows 支持盘符绝对路径、UNC、`\\?\` 扩展长度与大小写不敏感的 glob 匹配，`wist-contracts 0.24.2` 与 agentd 共用同一判定（网关需升级到同版 contract） |
| 文件身份 | Linux `(dev, ino)`；Windows `(卷序列号, 文件索引)`，通过 `GetFileInformationByHandle` 取 |
| 编码 | 支持 UTF-8 / UTF-16LE / UTF-16BE / GBK，CRLF 归一为 LF |
| 预置基线单元 | Linux 有 auth/sudo/audit/软件变更/服务生命周期/崩溃/重启/内核/存储/数据库/容器/Suricata 等大量单元；Windows 尚无已发布的同等文件日志基线，候选模板见 [`windows-file-log-templates.md`](./windows-file-log-templates.md)（IIS/SQL Server/Exchange/Defender/DNS/PowerShell），待 wist-knowledge 入库 |
| 日志路径自动发现 | 主要由 Linux `/proc` 反推进程日志路径（`discovery/log_source`）；Windows v1 明确不做日志目录自发现 |

### 4.2 系统 / 事件日志

| 项目 | Linux | Windows |
|---|---|---|
| 来源 | `journalctl-unit` / `journalctl-shutdown` / `journalctl-kernel`、`dmesg`、`ausearch`、`smartctl`、`last-reboot`、`nft-ruleset`、`iptables-save` 等外部导出器 | 进程内 EvtApi：`win-evtx-system`、`win-evtx-application`、`win-evtx-channel:<通道>`（Security、Sysmon、PowerShell/Operational 等），不依赖外部命令 |
| 游标 | journald 字符串游标 / 文件偏移 | `EventRecordID` 数值游标；识别通道清空与环形日志覆盖造成的缺口 |
| 失败归因 | `missing_tool` / `permission` / `run_failed` 等 | `permission` / `audit_policy_off` / `channel_missing` / `channel_disabled` / `run_failed` 独立闭集 |
| Event ID 过滤 | 依赖导出器/文件内容筛选 | `WorkSpec` 的 `event_filter`（include/exclude Event ID）下推到 `EvtQuery`（0.76.0）；过滤跳号不误报 `rolled_off` |
| 记录体 | journald JSON / 文本行 | `wist.windows_event/v1`：`record_schema`、`provider`、`provider_guid`、`event_id`、`event_data`/`data`、`data_raw`、`computer`（WEC 归属）、`truncated`；`data_raw` 8KB、单字段 32KB 截断；`host_ip` 在记录/信封上 |
| 限制 / 前提 | 依赖发行版 journald/auditd 配置与工具存在 | Security 需 `SeSecurityPrivilege` + 审计策略；Sysmon 通道需客户自行安装 Sysmon；WEC 归属解析已实现，真实 WEC 链路仍待实机验收 |

- **Sysmon 内容面**：`windows-evtlog-sysmon` 仍全量透传 `wist.windows_event/v1`；ID 1（ProcessCreate）/
  ID 22（DnsQuery）走该日志单元，不新增 flow schema 或平行知识单元。手写 spec 可用 `event_filter`
  按 `[1, 22]` 过滤；与 `windows-sysmon-flow` 的 ID 3 是不同采集面，不跨源去重。
- **过滤后空批语义**：带 `event_filter` 的 Security 空批可能只是白名单未命中，采集器不在这里推断
  `audit_policy_off`；只有无过滤的 Security 空批才结合审计策略体检给出该原因。`investigate logins`
  自己按所需审计子类另行检查。
- **WEC / `ForwardedEvents`**：`parse_event_xml` 原样保留 `<Computer>`（来源主机）并在记录体带 `computer`，
  而 `host_ip` 是采集端（收集器）地址；`win-evtx-channel:ForwardedEvents` 可作为显式自定义通道采集，
  默认不分配置单元。真实 WEC 链路（多源 RecordID/Channel 语义、重复转发、清空、与本地 Security 重复）
  仍待实机验收（issue #80）；WEC 配置建议与边界暂见 issue 分析与 `windows-server-v1-scope.md` §4.6。

### 4.3 知识库侧内容单元

- 当前 `wist-knowledge 0.26.0-alpha`（catalog 45，已安装到本地 WSL 验收网关）按内容面拆分：
  `windows-evtlog-logon`、`windows-evtlog-identity-audit`、`windows-evtlog-service`、`windows-evtlog-powershell`
  为 active（`min_agentd_version = "0.76.0"`）；`windows-evtlog-rdp` / `windows-evtlog-process` 为 draft
  （仍要求手写 spec）；旧全量 `windows-evtlog-system/application/security` 带 `max_agentd_version = "0.75.0"`。
  gateway 侧版本闸门测试已核对：0.75 旧 agent 仍拿全量单元，0.76 新 agent 拿过滤单元且不会同时拿到旧全量。

## 5. 流记录与流量

| 能力 | Linux | Windows |
|---|---|---|
| 主机流记录 | eBPF `HostFlow`/`InterfaceFlow` → `wist.host_flow/v2` / `wist.nic_flow/v2`：五元组、`packets`/`bytes`/`wire_bytes`、`truncated`/`dropped`、发起方证据 | Sysmon Event ID 3 → `wist.sysmon_flow/v1`：一条连接一条记录，TCP/UDP、local/remote、进程 image/user；**无 `ifname`、无 `packets`/`bytes`、不聚合** |
| 流量字节指标 | `system_network_internet_*` / `system_network_interface_*` | ❌ 无流口径；另有接口累计计数 `system_network_nic_*`（§3，不按公网/东西向过滤，不能替代本行） |
| 限时观测 / 内网关注 | `InternalFlow`、`watch_flow` | ❌ `watch_flow.capabilities().supported = false` |
| 前提 | Linux + 构建期编入 BPF（clang）+ 内核/权限支持 | 需安装并启用 Sysmon；Feature 包 `windows-flow` 不在 `windows-base` 基线；通道不可用报 `channel_missing` 等原因 |
| 流量检测（Suricata EVE） | ✅ `linux-suricata-eve` | ❌ 无 |

## 6. 调查 / 事实抽取 / 执行面 / 自检

| 能力 | Linux | Windows |
|---|---|---|
| 调查题 | 7/7（disk/load/accounts/persistence/exposure/logins/telemetry-health）+ `weak-passwords`（仅 Linux） | 7/7（无 `weak-passwords`）；差异：disk 用固定盘卷枚举、默认扫描占用率最高的卷（支持 `--path C:\...`），无 Linux 的「已删除仍打开」一节；load 没有 load average，改用 CPU 使用率/每核占用/PDH 处理器队列与上下文切换，服务按 SCM 映射；exposure 新增 SMB 共享只读枚举（`NetShareEnum` level 2，权限不足与无共享可区分），防火墙仍只报三 profile 开关、不含规则明细；persistence 解析启动文件夹 `.lnk` 目标/参数/工作目录并新增 IFEO `Debugger` 来源，WMI 永久事件订阅未实现；logins 依赖 Security 4624/4625 + 审计策略，EventID 与 `since` 时间窗下推到 EvtQuery（单批最多 500 条） |
| `exposure` 扩展事实 / 可达性 | 7/7 均支持；`exposure` 产出 `wist.extfact.exposure/v3` 扩展事实（完整监听集合 + 可达性 + 方向结论/灯塔侧网段 + 声明等级映射 + 外部可达性归属证据；消费方兼容旧字段） | ✅ 支持（监听集合来自 Windows 端点枚举、SMB 共享节已补、`exposure.listeners` 中英双语）；外部可达性实测需网关配置灯塔；`exposure.reachability` 可达性结果随报告/扩展事实上报；Windows 管理员可启用 `SOCK_RAW/SIO_RCVALL` 入站 SYN 观测，非管理员明确标 unavailable |
| Windows 调查权限判定 | — | `running_as_root()` 用 `TokenElevation` 区分真正提权（管理员提权运行 / LocalSystem 服务）；UAC 下仅属 Administrators 组的非提权进程报 `privileged=false`（正确），不再把已提权进程误报为非提权（0.79.1 修复） |
| `extract_fact process` | ✅ | ✅（Windows 用启动时间令牌 + SID） |
| `watch_flow` | ✅ | ❌ 仅 Linux |
| 执行面 `exec` | ✅ 有生产 op | ❌ 按决策完全为空：`current_platform()` 返回 `None`，capabilities 为空，网关排活前拒绝 |
| 自检 `self_check` | ✅ | ✅；Windows 额外有 `windows.powershell` / `windows.package.appx` / `windows.package.hotfix` / `windows.bitlocker` / `windows.sysmon` / `windows.eventlog` / `windows.audit` / `windows.service` / `windows.proxy` |
| 服务托管 / 安装 / 自升级 | systemd / upstart（macOS launchd）；`wist-upgrader` 进程内解 `tar.gz` + 服务管理器 restart；回滚用标准文件操作 | SCM 服务（LocalSystem）、MSI / zip / 网关 `install.ps1`；`wist-upgrader` 进程内解 `zip`、换件先把运行中映像改名为 `.old`（占用时 `.N.old`）、SCM 停→等 `SERVICE_STOPPED`→起；回滚用标准文件操作，不依赖 `install` / `mv` |

> Windows 自升级以 SCM 服务托管为前提：非服务模式（手工前台 / 计划任务）当前不保证可靠自升级
> （不会结束旧 agentd 进程，且 fallback 启动会等待子进程退出）。

## 7. 权限与前置条件

| 项 | Linux | Windows |
|---|---|---|
| 运行身份 | root（部分能力需要）/ 普通用户可采部分 | LocalSystem（SCM 服务，session 0） |
| 关键特权 | root、CAP_BPF（流采集） | `SeSecurityPrivilege`（Security 通道）、`SeDebugPrivilege`（命令行）、`SeBackupPrivilege`（跨用户日志） |
| 客户侧前提 | auditd/rsyslog、内核配置、eBPF 支持、外部工具（journalctl/smartctl/audit 等） | 审计策略、Sysmon 安装、出站防火墙、代理可达、代码签名 |
| 权限/前提缺失的表达 | `permission` / `missing_tool` / `unsupported` 等闭集原因 | `permission` / `audit_policy_off` / `channel_missing` / `channel_disabled` / `protected_process` / `sharing_violation` 等闭集原因 |

- Secure Boot / 防火墙 / Update 通常普通用户可读；TPM（WMI）与 Defender 排除项需要管理员（服务以 LocalSystem 运行时满足）；失败原因分别写在对应 `host.*.unobserved` / `exclusions_unobserved`。
- Windows 调查与事实抽取的权限判定用 `TokenElevation`（管理员提权 / 系统服务）；非提权但属于管理员组的进程不当作已提权。
- Windows `diagnose` 的 `windows.audit` 使用新鲜 `auditpol` 探测并保留失败原因（如 1314 `privilege_not_held`）；审计策略解析支持引号字段、OEM 代码页与中文全角逗号。

## 8. 已知差距与建议优先级

### Windows 相比 Linux 的短板

1. **主机指标深度**：缺 inode；无 eBPF 的 `internet_*` / `interface_*` 流指标（逐卷容量/文件系统/设备/`disk_kind`、整盘块设备 I/O、NIC 累计计数已补；Windows `io_time` 与 Linux `io_ticks` 不是同一口径）。
2. **流与流量**：只有 Sysmon 连接事件，无字节/包数；无 `watch_flow` / `InternalFlow` / eBPF 级流记录。
3. **容器 / 数据库 / 消息队列指标**：Windows 无容器指标与 DB/MQ 指标。进程指标已通过 sysinfo 快照补齐（`process_metrics`，关键进程 `exe:`/`port:` 可用；`cmdline:` 不支持）。
4. **日志自动发现与预置基线**：Windows 无 Linux 同等的预置 FileGlob 基线单元（本轮只给候选模板，尚未入 wist-knowledge），也不做日志目录自发现。
5. **执行面**：按决策为空；如要做需单独立项并更新范围文档。
6. **事件日志内容跟版**：0.76.0 已支持 `event_filter` 与记录 schema；`wist-knowledge 0.26.0-alpha` 已跟版并安装到 WSL 验收网关。System / PowerShell / RDP 通道的真实查询测试通过；Security / Sysmon 需要管理员权限，Windows Server 2016 中英文实机仍待验收；WEC / `ForwardedEvents` 真实链路仍未验收（#80，见 §4.2）。
7. **合规事实边界**：Secure Boot 只报 UEFI 是否启用，不校验启动链签名；Windows Update 只报最近热修复 / 待重启，不查询在线待装更新；Defender 排除项与 TPM 需要管理员；第三方 AV 的 WSC/策略基线仍属后续。
8. **软件清单与验收矩阵**：`package` 明细上限 1000 条（摘要完整、`truncated` 准确）、无分页取全量入口与 Authenticode 签名状态（#84）；管理员 SCM 生命周期、真实自升级、Server 2016–2025 中英文、干净机与代码签名仍待实机验收（#89，记录见 `docs/usage/windows-acceptance-record.md`）。
9. **调查/指标边界**：`weak-passwords` 仅 Linux（`/etc/shadow` 与 Linux 口令哈希）；Windows 无容器/DB/MQ 指标、无 `cmdline:` 关键进程签名、无 inode；文件日志候选模板尚未入 knowledge。

### Windows 相比 Linux 的优势

- 服务、会话、自启动、外设、软件/补丁发现面更完整；
- 事件日志原生 EvtApi 路径更可控（无外部工具依赖、游标/缺口/审计政策/WEC 归属/Event ID 下推过滤）；
- 合规与安全基线事实更丰富（BitLocker、域/租户加入、AV/Defender 实时保护与排除项、Secure Boot、TPM、Update/防火墙、Sysmon 基线、审计策略体检）；
- Windows 安装（MSI / zip / `install.ps1`）与服务托管链路已具备。

### 建议

1. `wist-knowledge 0.26.0-alpha` 已跟版并安装到 WSL 验收网关；下一步在管理员权限、Server 2016 实机上触发四个 P0 单元并核对上报字段。
2. 主机指标的基础盘（逐卷容量/文件系统/介质、整盘块设备 I/O/IOPS、NIC 累计计数）已补齐；
   剩余差距主要在容器/DB/MQ 指标与 inode（Windows 无 inode）。
3. Windows 进程指标（issue #78）已补 `sys_proc::snapshot` 的 sysinfo 分支并打通 `process_metrics` / 关键进程；身份令牌保持发现面同源的秒级 `start_time`，未来若升级 100ns CreationTime 需与 discovery/endpoint/state 迁移一起评估。
4. 若还需字节/包数级流量看板，再评估 ETW/WFP 方案（成本与 EDR/Sysmon 共存风险较高）。
5. 同步检查历史设计稿（`windows-support-assessment.md` 等）中的过期结论，避免与当前实现对照时产生误读。

### 共享库与软件面的边界

- Linux 的 `package` 面同时采**白名单内安全相关共享库**（§2.1）与**白名单内已装服务器软件**（§2.2，dpkg/rpm 全量清单过滤）；两侧都仍**不是全量包清单**。
- 安全相关共享库白名单与服务器软件白名单都已迁 `wist-knowledge`：`security-libraries.toml` / `server-software.toml`，各自独立版本与 `:poll` 端点；agentd 只保留内置最小集兜底。
- 治理软件分类规则同样已迁 `wist-knowledge/governed-software.toml`（`governed_software_version = 1`，随三张表经 `/api/v1/agent/knowledge-tables:poll` 一次下发）；`discovery/governed.rs` 只保留匹配逻辑，内置最小集兜底。
- macOS dylib（系统库在 dyld shared cache 中无独立文件）与 Windows DLL 的同类白名单尚未做；macOS `package` 面仍未实现（`unobserved`）。

## 9. 变更记录

| 日期 | 核对基线（agentd / knowledge） | 变更摘要 |
|---|---|---|
| 2026-12-21 | agentd `0.76.0-alpha`（`e4ef7fb`）/ knowledge 本地 `0.25.0-alpha`（catalog 44，远端 `0.26.0-alpha` 未跟版） | 首版：新增 Linux/Windows 采集能力对比与维护约定（发现面、指标、日志、流、调查/执行、权限、差距与建议） |
| 2026-12-22 | agentd `0.76.0-alpha`（工作区） | Linux `package` 面新增安全相关共享库白名单采集（`ldconfig -p` + `/proc/*/maps`，`kind = library`）；补 §2.1 口径与 §8 边界，修正 `package` 行 Linux 列（不再是整体未实现） |
| 2026-12-22 | agentd `0.77.1-alpha`（工作区含 #72） | Windows `investigate disk` 接入固定盘卷枚举：逐卷文件系统/卷 GUID/SSD-HDD、默认扫描系统盘、Windows 常见目录提示、`--path C:\...` 与网关 params 路径校验；补主机/调查单测 |
| 2026-12-22 | agentd `0.77.1-alpha`（工作区含 #73） | Windows `investigate load` 明确无 load average，改用 CPU/每核/PDH 队列与上下文切换；SCM 按 PID 映射服务，区分同一 `svchost.exe` 承载的不同服务；补 Windows 单测 |
| 2026-12-22 | agentd `0.77.1-alpha`（工作区含 #74） | Windows `investigate logins` 将 Security 4624/4625 的 EventID 过滤与 `since` 时间窗下推到 EvtQuery；保留权限/通道/审计策略失败原因；补过滤查询与时间窗测试 |
| 2026-12-22 | agentd `0.77.1-alpha`（工作区含 #75） | Windows 主机指标接入整盘 `IOCTL_DISK_PERFORMANCE`：读写字节/操作数/读写耗时与 60s IOPS；按物理盘去重，网络盘/光驱不混入；同步指标口径文档 |
| 2026-12-22 | agentd `0.77.1-alpha`（工作区含 #76） | 确认 Windows 逐固定卷文件系统指标已由固定盘枚举提供：容量、`system_filesystem_info`（fstype/卷 GUID/disk_kind）、无 inode；补 Windows 事实/标签测试与指标文档 |
| 2026-12-22 | agentd `0.77.1-alpha`（工作区含 #77） | 确认 knowledge 0.26.0-alpha 已跟版并安装到验收网关；核对 gateway 0.75/0.76 版本闸门、Windows 单元内容与过滤空批分支；真实事件日志 live 测试通过（System/PowerShell/RDP；Security 需管理员），补文档与验收边界 |
| 2026-12-22 | agentd `0.77.1-alpha`（工作区含 #79） | Windows 主机指标新增 NIC 累计计数（收/发字节、包、错误、丢弃）：`GetIfTable2` 按接口 GUID 输出独立 `system_network_nic_*` 族，过滤 loopback/隧道/PPP/虚拟/未上线接口；同步 metrics spec、指标清单与数据规范 |
| 2026-12-22 | agentd `0.77.1-alpha`（工作区含 #83） | Sysmon ID 1/22 选型为现有 `windows-evtlog-sysmon` 日志路径（`wist.windows_event/v1`）：不新增 schema/unit/source kind，不重复读通道；补 Sysmon 事件样例、过滤与记录体测试，实机管理员读取 50 条（ID1=42、ID22=8），更新文档 |
| 2026-12-22 | agentd `0.77.1-alpha`（工作区含 #86） | Windows 主机发现新增 Secure Boot / TPM / Defender 实时与排除项 / Update / 防火墙合规事实；失败带 unobserved 原因，PowerShell/WMI 结果缓存；补纯映射、缓存与真机管理员验证 |
| 2026-12-23 | agentd `0.77.1-alpha`（`f714455`） | 合规事实缓存按结果降级（任一 `unobserved` 5min、成功 1h）；Defender 非管理员伪排除项标记在 Rust 侧识别为 `exclusions_unobserved = permission`；补 truncation / partial firewall / 失败 TTL 测试；同步 §2 口径 |
| 2026-12-23 | agentd `0.77.1-alpha`（`92766c2`） | Windows 自升级修复：服务模式重启改为 SCM 停→等 `SERVICE_STOPPED`→起（修复 1056）；回滚/安装不再依赖 `install` / `mv`；补 §6 自升级口径与非服务模式限制 |
| 2026-12-23 | agentd `0.79.0-alpha`（含 #78） | Windows 进程指标：`sys_proc::snapshot` 用 sysinfo 快照（`process_probe_mode=sysinfo`），打通 `process_metrics` facts 与 `exe:`/`port:` 关键进程签名（`cmdline:` 明确不支持）；受保护进程 unreadable 不伪造，补 Windows 单测与真机验证 |
| 2026-12-23 | agentd `0.79.0-alpha`（含 #82） | Windows 发现面增强：`GetAdaptersAddresses` 补 DNS 服务器/DHCPv4/接口类型；服务补 `service.pid` 与账户 SID/解析状态（well-known SID + LookupAccountNameW，仅缓存成功结果）；WTS 会话补客户端 IP 与 UTC 登录时间，并同步 `investigate logins` 会话备注；补 Windows 真机/解码测试 |
| 2026-12-23 | agentd `0.79.0-alpha`（含 #81） | Windows 文件日志路径边界：UNC/`\\?\` 不再被 glob 拆分折成单斜杠，扩展前缀的 `?` 不再当通配符；Windows glob 大小写不敏感；`wist-contracts 0.24.2` 已发布并接受盘符/UNC/扩展绝对路径（网关需升级到同版），agentd 改用统一契约判定；新增常见日志源候选模板文档（未入 knowledge） |
| 2026-12-23 | agentd `0.79.0-alpha`（含 #87） | Windows `diagnose` 新增 `windows.eventlog`（System/Application/Security 可按 EventID/时间过滤只读查询，区分 permission/channel_disabled/channel_missing/run_failed）、`windows.audit`（部分未知不报 Ok）、`windows.service`（SCM 注册/状态/启动类型/PID/路径）、`windows.proxy`（显式/WinINET-HKCU 来源、PAC、代理脱敏、读取失败不伪装未启用；出口看 uplink）；补 Windows 测试与部署指南自检表 |
| 2026-12-23 | agentd `0.79.0-alpha`（含 #85） | `investigate exposure` 新增 `exposure.smb_shares`（`NetShareEnum` level 2，只读、类型/使用数、limit 与失败边界；Windows 不支持 share-level security，不把 `shi2_permissions` 当有效权限）；`investigate persistence` 的启动文件夹 `.lnk` 解析本地目标/参数/工作目录（Unicode LinkInfo 优先、CommonPathSuffix 按规范字面追加、ANSI 按系统代码页解码、失败标 `shortcut_unobserved`），新增 IFEO `Debugger` 持久化来源；未做防火墙规则明细/WMI 永久订阅 |
| 2026-12-23 | agentd `0.79.0-alpha`（含 #89 部分） | 新增管理员 SCM 生命周期验收脚本 `dev/verify-windows-lifecycle.ps1`（install/start/stop/uninstall、失败动作 5s/30s/60s、三轮 crash 重启；仅语法校验，未在管理员环境执行）、验收记录模板 `docs/usage/windows-acceptance-record.md` 与新版发布清单；当前非管理员 Windows 11 无法验证 SCM/真自升级/Server 矩阵/代理/签名，全部如实标未执行，issue 不宣称闭环 |
| 2026-12-27 | agentd `0.79.0-alpha`（`e27c716`） | 数据面上送默认 TLS/mTLS（9443 优先、回退 9000）；`Sysmon ID 3` 实机映射回归测试；auditpol 解析支持引号字段、OEM 代码页（CP936）与全角逗号，`windows.audit` 用新鲜探测并保留失败原因（1314 `privilege_not_held`） |
| 2026-12-27 | agentd `0.79.1-alpha`（`863e17c`） | Windows 调查提权判定改用 `TokenElevation`（真正管理员提权/系统服务），不再误报 `privileged=false`；`windows.audit` 解析失败附带首条数据行；新建本地客户端身份密钥改用 ECDSA P-384 |
| 2026-12-27 | agentd `0.80.0-alpha` / `0.81.x`（`c57cd6c`/`5cacfab`） | 调查面新增 `weak-passwords`（仅 Linux，独立字典库下发 + 本机哈希比对）；`exposure` 增加外部可达性实测、路径绑定验证与 `wist.extfact.exposure/v1` 扩展事实（Windows 产出监听集合与 SMB 节，可达性需灯塔）；新增跨平台 `FileMetrics` jsonl 文件指标来源；字典升级 SecLists 10k + yescrypt/bcrypt/argon2（0.81.0）与 CLI 身份注入修复（0.81.1） |
| 2026-12-29 | agentd `0.88.5`（工作区） | Windows `package` 明细按服务器软件白名单过滤（`SERVER_SOFTWARE`：数据库/Web/MQ/运行时/监控/安全/远程接入/虚拟化/备份/邮件目录 + 国产商业软件 `finance_erp`（金蝶/用友/浪潮/远光/鼎捷/新中大/SAP/Infor）、`office_oa`（泛微/致远/蓝凌/通达OA）、国产库（达梦/人大金仓/瀚高/南大通用/神通/优炫）、国产中间件（东方通/中创/宝兰德）、国产安全（奇安信/启明星辰/天融信/深信服/绿盟/安恒/亚信）；`NOT_SERVER_SOFTWARE` 排除客户端工具；`os`/`os_update` 始终保留；摘要新增 `package.scanned`/`filtered_out`/`whitelist`）；`governed.rs` 类别规则补 Windows 服务端进程/服务名（`sqlservr`/`sqlserver`/`mssql`/`w3wp`/`w3svc`/`iisexpress`） |
| 2026-12-29 | agentd `0.88.5`（工作区）/ knowledge `0.27.0`（工作区）/ gateway（工作区） | 服务器软件白名单迁到 `wist-knowledge/server-software.toml`（`server_software_version` + `exclude` + `[[category]]`，含国产财务 ERP/办公 OA/国产库/中间件/安全）；gateway 新增 `POST /api/v1/agent/server-software:poll`（知识库空载返回 `server_software_version: 0` 空表），agentd `control/server_software` 启动加载落盘、按节奏刷新并 `sanitize` 截断，`discovery/package.rs` 改为读进程内 `active()` 策略（内置最小集兜底）；`package.rs` 不再内嵌完整表 |
| 2026-12-29 | agentd `0.88.5`（工作区） | 新增治理软件身份解析框架 `discovery/software_identity`（`SoftwareResolver` trait + `ResolverSet` 注册表 + `TargetKind`/`ClaimSource` 模型）：Linux（dpkg/rpm）与 macOS（`.app` Info.plist）搬入独立平台模块并保留原行为；`governed.rs` 只负责部署位与渲染，平台差异由解析器给出。本轮分平台实现：① Windows `WindowsInstalledResolver`（复用 `package_windows` 的 Uninstall/Appx，按 `install_location` 最长前缀匹配 exe 路径，注册表不可读报 `permission`；新增 `windows_service` 锚点，同 PID 多服务不猜）→ `ClaimSource::RegistryUninstall/Appx`；② Linux `LinuxPackageResolver` 补 systemd 单元 `ExecStart` 路径反查（批量 `systemctl show`，带 TTL 缓存）；③ 契约 `GovernedSoftware` 新增可选 `product_id`（0.27.5）+ atlas `claimed_product_id` 落库与 `software_key` 优先 product_id，边缘保守归一（去括号/尾部版本词） |
| 2026-12-29 | agentd `0.88.5`（工作区）/ knowledge `0.27.0`（工作区）/ gateway（工作区） | 重构为“统一模式表”形态：三张 agent 表合并为 `POST /api/v1/agent/knowledge-tables:poll`（一次返回 `tables.server_software / security_libraries / governed_software`），网关 `app/pattern_tables.rs` 统一加载/校验/序列化，agentd `control/pattern_table.rs` 统一落盘/刷新/sanitize/内置兑底（`state/<table>.json`，一次拉取三表）；knowledge `scripts/tables.py` 成为文件/版本键/打包/CI 的单一来源，新增 `scripts/check_tables.py` 在 CI 校验 TOML 与表结构 |
| 2026-12-29 | agentd `0.88.5`（工作区）/ knowledge `0.27.0`（工作区）/ gateway（工作区） | 治理软件分类规则迁到 `wist-knowledge/governed-software.toml`（`governed_software_version = 1`，agent / middleware / runtime 有序 pattern）；gateway 新增 `POST /api/v1/agent/governed-software:poll`（空载回 200 + version 0 空表）；agentd `control/governed_software` 启动加载落盘、按节奏刷新并 `sanitize`，`discovery/governed.rs` 删除硬编码 `RULES` 改读 `active()`，内置最小集兜底 |
| 2026-12-29 | agentd `0.88.5`（工作区）/ knowledge `0.27.0`（工作区）/ gateway（工作区） | 安全相关共享库白名单迁到 `wist-knowledge/security-libraries.toml`（`security_libraries_version = 1` + 9 类库族 `stems`）；gateway 新增 `POST /api/v1/agent/security-libraries:poll`（空载回 200 + version 0 空表）；agentd `control/security_libraries` 启动加载落盘、按节奏刷新并 `sanitize`，`discovery/library.rs` 删除硬编码 `WHITELIST` 改读 `active()`，内置最小集兜底 |
| 2026-12-29 | agentd `0.88.5`（工作区）/ knowledge `0.27.0`（工作区） | Linux `package` 面新增已装服务器软件明细（`discovery/package_linux.rs`：`dpkg-query -W` / `rpm -qa` → 同一个 `server-software.toml` 白名单过滤 → `kind = package` 明细 + 摘要，`package.manager` / `manager_status`，1000 上限；匹配前包名词尾数字归一，`apache2` / `php8.2` / `kingbase8` 可命中，上报保留原包名）；`/etc/os-release` 产一条 `kind = os`；`package` 探针 Linux 分支合并共享库与软件两类资源；knowledge `server_software_version` 1→2 补 `mssql` / `dameng` / `dm8` 别名 |
| 2026-12-29 | agentd `0.88.5-alpha`（工作区） | Windows 暴露面对齐 Linux：`exposure.listeners`/firewall/SMB 报告中英双语与 limits 对齐、排序按 bind scope；Windows 增加管理员 `SOCK_RAW/SIO_RCVALL` 入站 SYN 观测（与 Linux root/CAP_NET_RAW 对应），不可用时明确 `unavailable`；可达性文案同步跨平台权限说明 |

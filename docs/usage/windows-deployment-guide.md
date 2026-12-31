# Windows 办公终端部署指南（MSI / zip / Intune / SCCM / GPO）

> 目标读者：客户 IT 管理员。
> 制品：`wist-agentd-<version>-x86_64-pc-windows-msvc.zip`（三件 exe + `compat.json`），
> 或 `wist-agentd-<version>-x86_64-pc-windows-msvc.msi`。
> 服务名固定为 **`wist-agentd`**（显示名 `Wist Agent`），以 **LocalSystem** 运行。

## 0. 交付前必查

| 项 | 命令 | 期望 |
|---|---|---|
| 制品版本 | `wist-agentd --version` | 与发布版本一致 |
| 不依赖 VC 运行库 | 打包脚本已自证 | 无 `vcruntime140.dll` / `ucrtbase.dll` 依赖 |
| 签名状态 | `Get-AuthenticodeSignature .\wist-agentd.exe` | `Status = Valid`（未签名会在 §5 说明影响） |

## 1. 安装方式

### 1.1 MSI（推荐，适合 Intune / GPO）

> **构建 MSI 需要 WiX Toolset v4**（v3 不兼容：root 命名空间与 Product/Package 元素都不同）。
> 打包脚本会先探版本，v3 直接报错并给升级命令；正式包请走 `dev/package-agentd-windows.ps1`。
>
> 脚本在**没有 WiX 的机器上**也会做"源预检"，拦住三类最常见的首编失败：
> ① schema 不是 v4；② `Source` 指向的文件不存在；③ **同一个文件登记了两次**（重复文件 ICE 警告）。



```powershell
msiexec /i wist-agentd-<version>-x86_64-pc-windows-msvc.msi /qn /norestart
```

MSI 做三件事：装文件到 `C:\Program Files\Wist\WistAgent`、注册服务（`--service --config-dir "C:\ProgramData\wist-agentd\conf"`）、卸载时停服务并删除。

**MSI 不写配置**：`agentd.toml` 由 `wist-agentd init-config` 或 Intune 下发，不由安装包替客户决定。

### 1.2 zip + 手工装服务（适合测试与小规模）

```powershell
Expand-Archive wist-agentd-<version>-x86_64-pc-windows-msvc.zip -DestinationPath C:\Wist
cd C:\Wist\wist-agentd-<version>-x86_64-pc-windows-msvc
.\wist-agentd.exe init-config --config-dir C:\ProgramData\wist-agentd\conf
.\wist-agentd.exe service install          # 需要管理员
.\wist-agentd.exe service status            # 期望：running
```

### 1.3 Intune（Win32 app 或 MSI）

| 字段 | 值 |
|---|---|
| 安装命令 | `msiexec /i "wist-agentd-<version>-x86_64-pc-windows-msvc.msi" /qn /norestart` |
| 卸载命令 | `msiexec /x "{ProductCode}" /qn`（或用 `.\wist-agentd.exe service uninstall`） |
| 安装行为 | 系统上下文（**必须**：服务要 LocalSystem） |
| 重启行为 | 无 |
| **检测规则** | 文件 `C:\Program Files\Wist\WistAgent\wist-agentd.exe` 存在且版本 = `<version>`；**或** 注册表 `HKLM\SOFTWARE\Dayu\WistAgent\Version`（若后续加） |
| 返回码 | 0 / 3010 成功；1603 失败（多半是权限或已有服务） |

> 检测规则用**文件版本**比用文件夹存在更可靠：升级后旧文件仍在，只看"文件存在"会导致误判"已安装"。

### 1.4 SCCM

- 部署类型：MSI 或脚本安装（§1.2）；
- 检测方法：文件版本检测（同上）；
- 客户端代理：无特殊要求。

### 1.5 GPO（软件安装策略）

- 使用 MSI，分配到"计算机"节点（**不要**用"用户"节点：服务需要系统上下文）；
- 升级：勾选"卸载旧版本"。

### 1.6 网关远程安装（install.ps1）

网关「安装 Agent」页的 Windows 栏会生成一条 PowerShell 命令（网关先录入
`wist-agentd-<版本>-x86_64-pc-windows-msvc.zip`）；在目标主机的**管理员 PowerShell**
里粘贴执行即可（脚本也会在非管理员时请求 UAC 提权）：

- 需要 Windows 10 1809+ / Server 2019+（脚本用系统自带的 `curl.exe`）；
- 页面把一次性 token 注入命令外层 `$env:WIST_ENROLLMENT_TOKEN`，重装模式另加
  `$env:WIST_AGENTD_REINSTALL='1'`；
- 脚本顺序：平台校验 → 下载 zip 并校验摘要 → 停旧服务 → 装二进制到
  `C:\Program Files\Wist\WistAgent` → 写 `C:\ProgramData\wist-agentd\conf\agentd.toml`
  → `enroll --token` → `service install`（SCM，LocalSystem）；
- 重跑等价于升级（换二进制与配置、保留已注册身份）；重装模式（`enroll --force`）才替换本机
  客户端证书；`WIST_AGENTD_SERVICE=0` 时只装二进制与配置、跳过注册与服务托管（若本机已有
  `wist-agentd` 服务，会先停掉但保留注册，装完需手工启动或重装服务）。

同一套能力的手工等价步骤见 §1.2、§2；远程安装脚本的设计见
`wist-gateway/docs/design/windows-agent-install.md`。

## 2. 首次配置与注册

安装包**不注册**（注册需要一次性 token，不能烧进安装包）：

```powershell
# 方式 A：一次性 token 注册（推荐）
.\wist-agentd.exe enroll --token <one-time-token> --config-dir C:\ProgramData\wist-agentd\conf

# 方式 B：先写配置再注册（控制面地址由 Intune 下发）
.\wist-agentd.exe init-config --config-dir C:\ProgramData\wist-agentd\conf
# 编辑 agentd.toml 的 [control_plane]，再 enroll
```

> token 是**一次性**的：不要写进 MSI、不要写进 Intune 的明文脚本参数（会进日志）。

## 3. 采集策略（客户可见的开关）

采集由控制面下发，粒度是"面 × 平台"：

| 面 | 默认 | 说明 |
|---|---|---|
| `session` | 开 | 谁在用这台机器 |
| `autostart` | 开 | 开机自启项（合规/安全都要） |
| `device` | 开 | USB 设备事实（**不含文件内容**） |
| `package` | 开 | 软件清单 + 补丁水平（KB 明细是证据） |
| `host` | 开 | 含 `host.encryption.*` / `host.join.*` / `host.av.*` |

关掉某个面的方法：控制面策略表把该 aspect 的 `enabled_by_default` 置 false，或按机器排除。

## 3.5 事件日志与 Sysmon（桌面安全日志的主源）

agentd 内置三个事件日志导出器（进程内执行，无需额外二进制）：

| 导出器 | 通道 | 权限 |
|---|---|---|
| `win-evtx-system` | `System` | 普通 |
| `win-evtx-application` | `Application` | 普通 |
| `win-evtx-channel:<通道名>` | 任意通道（如 `Security`、Sysmon） | 视通道而定 |

**Sysmon** 是 Windows 桌面上最重要的安全日志源（进程创建、网络连接、镜像加载、注册表改动）。
**它是安全基线的一部分**（与磁盘加密、域/AAD 加入、AV 健康同级）：网络流复用 Sysmon 的事件，
没有它这条线就是空的。`diagnose` 的 `windows.sysmon` 会给出基线判定（未安装 = WARN）。
它**不是 Windows 自带**，需要单独安装：

```powershell
# 1. 装 Sysmon（微软 Sysinternals）
#    https://learn.microsoft.com/sysinternals/downloads/sysmon
sysmon64.exe -accepteula -i sysmonconfig.xml

# 2. 确认通道存在（没装的话这一步会报"找不到通道"）
wevtutil gli Microsoft-Windows-Sysmon/Operational

# 3. 确认通道已启用（被禁用时查询只回空集，与"安静"无法区分）
wevtutil gl Microsoft-Windows-Sysmon/Operational | Select-String "enabled"
```

采集通道名必须**逐字**一致：`Microsoft-Windows-Sysmon/Operational`。

**Sysmon 事件覆盖（与 agentd 边界）**：`windows-evtlog-sysmon` 读取完整
`Microsoft-Windows-Sysmon/Operational` 通道，agentd 不对 Event ID 3 / 11 / 23 做过滤。
如果库内缺少这些事件，先查终端 `sysmonconfig.xml`：至少应保留 Web/脚本进程
（`w3wp.exe`、`powershell.exe`、`cmd.exe`、`mshta.exe`）的出向 `NetworkConnect`（ID 3），
以及 Web 根目录（如 `C:\inetpub\wwwroot\`）下的 `FileCreate`（ID 11）/`FileDelete`（ID 23）规则；
被 Sysmon XML 排除或未配置的事件，agentd 不会凭空生成。agentd 当前没有 Sysmon 配置下发通道，
该配置需由终端管理/MDM 或安装流程标准化投放。

**新增安全事件的本地前置条件**：

- Security：`4776`（凭据验证）、`5140`/`5145`（网络共享访问，需详细文件共享审核）、
  `4697`/`4698`/`4699`（服务安装、计划任务创建/删除）、`4946`/`4947`（防火墙规则变更）
  需要在组策略/高级审核策略中开启对应子类；否则 Event Viewer 不会产生这些事件。
- RDP：`Microsoft-Windows-TerminalServices-LocalSessionManager/Operational` 的
  `21/22/24/25` 与 `TerminalServices-RemoteConnectionManager/Operational` 的 `1149`
  需要 RDP 服务启用。
- WinRM `91`、WMI `5858`、TaskScheduler `106/140/141`、Defender
  `1150/1151/5001/5007/5013` 分别依赖对应服务/日志通道；通道缺失或被禁用时 agentd
  会报 `channel_missing` / `channel_disabled`，不会用空结果冒充“没有事件”。

边界（重要）：

- 没装 Sysmon 时，agentd 会报**通道相关**的失败（不是假造事件、也不是"没有日志"）；
- `Security` 通道与 Sysmon 通道需要管理员权限 —— 服务身份是 SYSTEM，满足；
- 通道名里不允许 `*` / `?` / `:`（前者能一次问遍全系统，后者是 `exporter:arg` 分隔符）。

知识库侧已登记按面拆分的 Windows 采集单元（登录、账号审计、服务、PowerShell、
Sysmon、`windows-evtlog-process` 的 4688 进程创建兜底等）；`windows-base` 包默认包含
`windows-evtlog-process` 作为 Sysmon Event 1 的正交兜底；
Sysmon 单元直接读 `Microsoft-Windows-Sysmon/Operational`，通道缺失/被禁由 agentd 如实报
`channel_missing` / `channel_disabled`（目录里不做路径预判）。

**Windows 主机指标**：单元 `windows-host-metrics`（`MetricInterval 15s`）随 `windows-base` 基线下发。
Windows 上采逐核 CPU（`user` / `system` / `idle`，`NtQuerySystemInformation`）、内存、卷容量与开机时长；
Windows 没有 load average，所以不产出 `system_load_average_*`，管理页的「CPU 使用率」卡片读
`system_cpu_usage_ratio`（需 agentd 含 Windows CPU 实现的版本）。

**Windows 网络流（可选，agentd 0.74.0+）**：知识库 Feature 包 `windows-flow` 的单元
`windows-sysmon-flow` 读同一个 Sysmon 通道的 **Event ID 3**，产出 `wist.sysmon_flow/v1`
连接事件记录（一条 = 一次连接，**没有流量字节/包数**）。它**不在 `windows-base` 基线里**，
需要单独授权 `NetworkFlow` family；没装 Sysmon 时采集状态带 `channel_missing` 等原因，
不是"没有流量"。与 `windows-evtlog-sysmon` 日志单元各自独立游标；限时观测 `watch_flow` 仅 Linux。

## 3.6 Windows 文件日志（显式授权路径）

Windows 文件日志 v1 **不做目录自动发现**，需要为服务/应用配置显式的 `FileGlob` 来源（单文件、
目录、或单层 glob，不接受 `**`）。常见来源的候选模板与读取参数见
[`docs/design/windows-file-log-templates.md`](../design/windows-file-log-templates.md)，包含 IIS W3C、
SQL Server ERRORLOG、Exchange message tracking、Defender MPLog、DNS debug 与 PowerShell transcript。
这些模板尚未发布为 `wist-knowledge` 的 active 单元，不能当作 `windows-base` 默认基线。

- 路径可以是盘符绝对路径（`C:\inetpub\logs\LogFiles\W3SVC*\*.log`）、UNC
  （`\\server\share\logs\*.log`）或扩展长度前缀（`\\?\C:\very\long\logs\*.log`）；`D:/logs/*.log`
  也会归一为 Windows 路径。Windows 上 glob 大小写不敏感。显式长文件路径不会被误当 glob。
- 授权任务从文件尾开始读（`tail`），不自动回放历史；读取不到/路径缺失/共享冲突保持现有
  `missing` / `permission` / `sharing_violation` 归因，不伪装成"没有日志"。
- **契约跟版**：`wist-contracts 0.24.2` 已支持 Windows 盘符、UNC 与扩展绝对路径；
  agentd 已锁到 0.24.2 并复用它作为唯一判定。网关需升级同版 contract 才能派发这些单元；
  `wist-knowledge` 模板单元也仍需另行入库发布。

## 4. 与 AV/EDR（如 ESET）共存

| 项 | 要求 |
|---|---|
| ESET 排除（性能） | 排除 `C:\Program Files\Wist\WistAgent`、`C:\ProgramData\wist-agentd`（spool/state 目录） |
| ESET 放行（安装） | HIPS 可能拦 `service install`：部署前在 ESET 策略里放行 |
| 我们不扫 ESET | agentd 不读 ESET 目录、不读隔离区；读不到按 `unavailable` 记因，不报故障 |
| 我们不取代 ESET | agentd 是证据层；`host.av.*` 只报"杀软是否有效" |

## 5. 代码签名（强烈建议）

未签名制品的问题：SmartScreen 弹窗、EDR/AV 误杀、部分企业策略直接拒装。

```powershell
# 打包脚本内已完成（推荐）
pwsh dev/package-agentd-windows.ps1 -Version <v> -BinDir <release> -CertThumbprint <thumb>

# 或手工（对 zip 内 exe 与 msi 都要签，且要带时间戳）
signtool sign /sha1 <thumb> /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 <file>
signtool verify /pa /v <file>
```

**顺序很重要**：先打包、后签名；签完不要再改 zip（改动即失效）。

## 6. 升级与回滚

| 场景 | 做法 |
|---|---|
| 手工升级 | 装新 MSI（MajorUpgrade 自动卸旧版）或解压新 zip 覆盖 + `.\wist-agentd.exe service install --force` |
| 控制面升级 | 网关下发 upgrade 工作 → agentd 拉包 → `wist-upgrader` 换件（zip 制品，需网关认 `x86_64-pc-windows-msvc`） |
| 回滚 | `wist-upgrader` 失败会自动回滚；手工回滚用升级时留下的 `.bak-<version>` / `.old` 文件 |

升级后核对：

```powershell
.\wist-agentd.exe --version
.\wist-agentd.exe service status
Get-ChildItem "C:\Program Files\Wist\WistAgent" -Filter *.old   # 应被下次启动清理
```

## 7. 卸载

```powershell
msiexec /x "{ProductCode}" /qn            # MSI
# 或（zip 安装）
.\wist-agentd.exe service uninstall
Remove-Item -Recurse "C:\Program Files\Wist\WistAgent"
```

**配置与状态默认保留**（`C:\ProgramData\wist-agentd`）：卸载重装不必重新注册。
要彻底清理再手工删该目录。

## 7.5 采集通道自检（装完先跑这一条）

```powershell
wist-agentd diagnose             # 人读
wist-agentd diagnose --json      # 机器读（可喂给 Intune 汇总）
```

Windows 上会多出这些检查，专门回答"**通道通不通、前提是否满足**"，而不是"有没有数据"：

| 检查项 | 绿 = | 黄/红 = 说明什么 |
|---|---|---|
| `windows.powershell` | 能启动 PowerShell 并读到输出 | 红：PowerShell 被策略禁/启动失败——Appx/KB/BitLocker **三项都会降级**，别去查那三项 |
| `windows.package.appx` | 读到 N 条商店应用 | 黄 `permission`：非 SYSTEM 只能看当前用户；**不等于没有商店应用** |
| `windows.package.hotfix` | 读到 N 条 KB | 黄 `permission` / 红 `no_kb_entries`：WMI 查询被挡，证据缺失；**补丁水平仍以 build+UBR 为准** |
| `windows.bitlocker` | 读到 N 个卷 | 黄 `permission`：非 SYSTEM 读不到，**不代表没加密** |
| `windows.sysmon` | Sysmon 服务、驱动、通道基线满足 | 未安装/未启用只报 Warn：网络流和部分要求 Sysmon 的单元会为空 |
| `windows.eventlog` | System/Application/Security 均可查询且已启用 | 红：System/Application 不可读；Security 权限不足/禁用为 Warn，detail 给出 `permission` / `channel_disabled` / `channel_missing` 等原因 |
| `windows.audit` | 登录/进程创建/账号管理子类都读到且非 none | `unknown` = 读不到（需管理员，不能当作已开启）；`none` = 明确未开启（Warn） |
| `windows.service` | `wist-agentd` 已注册、running 且自动启动 | 未安装/未运行/启动类型不对为 Warn，detail 给 state、start_type、PID、path；SCM 枚举失败为 Fail |
| `windows.proxy` | 显式环境变量/WinINET-HKCU 代理来源与 PAC 配置可读 | 只展示脱敏后的 host/path；不输出 userinfo、query token；HKCU 读取失败为 Warn 而不是当作未启用；出口连通性看 `uplink` |

为什么单独做这一组：前几项走的是 WMI/CIM/PowerShell（`Get-AppxPackage` / `Get-HotFix` / `Get-BitLockerVolume`），
在没有 WMI 访问权的进程里会"优雅降级"成空——空与没有在页面上无法区分。自检把"通道坏没坏"
变成一等结论。

**验收标准（服务身份）**：以 SYSTEM 跑一次 `diagnose`，至少
`windows.powershell` / `windows.package.appx` / `windows.package.hotfix` / `windows.bitlocker` /
`windows.service` 应通过；`windows.eventlog` 的 Security、`windows.audit` 取决于审计策略，
`windows.sysmon` 取决于是否安装 Sysmon，按 detail 的原因动作。若 `windows.powershell` 绿而
Appx/KB/BitLocker 黄，说明是 WMI 权限问题，不是采集代码问题。

## 7.6 软件清单（明细上限 1000 条）

发现面的 `package` 明细上限是 **1000 条**（Win32 + Appx + KB + SCM 服务可执行名 + 运行中进程可执行名；DSNAP 是数据面大包，不能无界），
但摘要永远是全量：

```
package.count     真实总数
package.digest    排序后 sha256（同一清单下稳定）
package.truncated true = 明细被截断
```

- `package.truncated = true` 表示只列了前 1000 条（排序：kind、小写名、版本）；**不等于没有这些软件**；
- 旧的调查题 `investigate packages --top/--offset` 已在调查题收敛中退役（`packages` 并入发现面，
  `--offset` 已移除）：目前**没有**"按需拉取剩余明细"的入口，超过 1000 条时只给 count/digest/truncated。

## 7.7 睡眠/唤醒：醒来第一拍就补采

笔记本合盖再开时，守护循环的 3 秒节拍会被冻结，醒来后 wall clock 可能已经跳了几小时。
agentd 用「wall clock 与 monotonic 时钟的偏差」判断睡眠：

```
偏差 > 90s  → event=HostResumed slept_seconds=… → 立刻强制刷新一轮采集
```

- 事件日志本身靠 `EventRecordID` 游标追，醒来后天然补齐；
- **发现面**（进程/会话/自启/软件）不会再等满 15 分钟；
- 阈值 90s 是为了不把 NTP 校时当成睡眠；报一次就清，不会连续多拍强制刷新。

## 7.8 安装验收脚本（装完一条命令出 PASS/FAIL）

```powershell
# 管理员 PowerShell
pwsh dev\verify-windows-install.ps1 -InstallDir "C:\Wist\wist-agentd-0.62.2-x86_64-pc-windows-msvc"
```

逐项验证，退出码：`0` 全 PASS / `1` 有 FAIL / `2` 只有 WARN。

| 项 | 验什么 |
|---|---|
| `files.*` | 三件 exe + `compat.json` 是否在位；`--version` 是否自证成功；可选 `-ExpectedAgentdSha256` 核对哈希 |
| `files.signature` | 未签名只报 WARN（企业环境需注意） |
| `service.*` | 服务在不在、是否 Running、`StartMode=Auto`、`StartName=LocalSystem` |
| `acl.state_dir` | 私钥目录有没有对 `Users/Authenticated Users/Everyone` 开放；**连目录都读不到 = PASS**（那正是加固目标） |
| `diagnose.windows.*` | 所有 Windows 自检项（PowerShell / Appx / KB / BitLocker / Sysmon / 事件日志 / 审计 / 服务 / 代理） |
| `collect.discovery` | `resources.json` 是否在 30 分钟内更新过（发现面真的在跑） |

`ConfigDir` 默认从服务 `ImagePath` 里的 `--config-dir` 推导——装在别的路径也能验。

**它能抓到的典型问题**：装的是旧制品（`diagnose.windows` 缺项）、服务没起来、ACL 没加固、
采集通道降级（黄项带原因）。

## 8. 排障

```powershell
.\wist-agentd.exe service status          # 服务状态与 PID
.\wist-agentd.exe diagnose --offline      # 配置/身份/路径/服务 一屏诊断
.\wist-agentd.exe diagnose --json         # 机器可读（可给 Intune 汇总）
sc.exe queryex wist-agentd                # SCM 视角
```

常见问题：

| 现象 | 原因 | 处理 |
|---|---|---|
| 服务启动失败 `0xc000007b` | 缺 VC 运行库（旧制品） | 用静态 CRT 制品（本版已保证） |
| `service install` 报 `拒绝访问 (os error 5)` | 没有管理员权限 | 用系统上下文部署（Intune/MDM） |
| ESET 拦截安装 | HIPS 策略 | 放行安装程序 |
| `diagnose` 报 `host.encryption.unobserved = permission` | 非 SYSTEM 跑 diagnose | 正常：以服务身份跑才有权限 |
| 采集面一直“没有数据” | aspect 被策略关闭 | 检查控制面策略表该项 `enabled_by_default` |

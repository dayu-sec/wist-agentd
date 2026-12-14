# Windows 办公终端部署指南（MSI / zip / Intune / SCCM / GPO）

> 目标读者：客户 IT 管理员。
> 制品：`wist-agentd-<version>-x86_64-pc-windows-msvc.zip`（三件 exe + `compat.json`），
> 或 `wist-agentd-<version>-x86_64-pc-windows-msvc.msi`。
> 服务名固定为 **`wist-agentd`**（显示名 `WARP Agent`），以 **LocalSystem** 运行。

## 0. 交付前必查

| 项 | 命令 | 期望 |
|---|---|---|
| 制品版本 | `wist-agentd --version` | 与发布版本一致 |
| 不依赖 VC 运行库 | 打包脚本已自证 | 无 `vcruntime140.dll` / `ucrtbase.dll` 依赖 |
| 签名状态 | `Get-AuthenticodeSignature .\wist-agentd.exe` | `Status = Valid`（未签名会在 §5 说明影响） |

## 1. 安装方式（三选一）

### 1.1 MSI（推荐，适合 Intune / GPO）

> **构建 MSI 需要 WiX Toolset v4**（v3 不兼容：root 命名空间与 Product/Package 元素都不同）。
> 打包脚本会先探版本，v3 直接报错并给升级命令；正式包请走 `dev/package-agentd-windows.ps1`。
>
> 脚本在**没有 WiX 的机器上**也会做"源预检"，拦住三类最常见的首编失败：
> ① schema 不是 v4；② `Source` 指向的文件不存在；③ **同一个文件登记了两次**（重复文件 ICE 警告）。



```powershell
msiexec /i wist-agentd-<version>-x86_64-pc-windows-msvc.msi /qn /norestart
```

MSI 做三件事：装文件到 `C:\Program Files\Wist\WARP Agent`、注册服务（`--service --config-dir "C:\ProgramData\wist-agentd\conf"`）、卸载时停服务并删除。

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
| **检测规则** | 文件 `C:\Program Files\Wist\WARP Agent\wist-agentd.exe` 存在且版本 = `<version>`；**或** 注册表 `HKLM\SOFTWARE\Dayu\WARP Agent\Version`（若后续加） |
| 返回码 | 0 / 3010 成功；1603 失败（多半是权限或已有服务） |

> 检测规则用**文件版本**比用文件夹存在更可靠：升级后旧文件仍在，只看"文件存在"会导致误判"已安装"。

### 1.4 SCCM

- 部署类型：MSI 或脚本安装（§1.2）；
- 检测方法：文件版本检测（同上）；
- 客户端代理：无特殊要求。

### 1.5 GPO（软件安装策略）

- 使用 MSI，分配到"计算机"节点（**不要**用"用户"节点：服务需要系统上下文）；
- 升级：勾选"卸载旧版本"。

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

边界（重要）：

- 没装 Sysmon 时，agentd 会报**通道相关**的失败（不是假造事件、也不是"没有日志"）；
- `Security` 通道与 Sysmon 通道需要管理员权限 —— 服务身份是 SYSTEM，满足；
- 通道名里不允许 `*` / `?` / `:`（前者能一次问遍全系统，后者是 `exporter:arg` 分隔符）。

知识库侧已登记四个 Windows 采集单元（`win-eventlog-system` / `-application` /
`win-sysmon` / `win-eventlog-security`）与 `windows-base` 包；Sysmon 单元只在检测到
`C:\Windows\Sysmon64.exe`（或 `Sysmon.exe`）时才采。

## 4. 与 AV/EDR（如 ESET）共存

| 项 | 要求 |
|---|---|
| ESET 排除（性能） | 排除 `C:\Program Files\Wist\WARP Agent`、`C:\ProgramData\wist-agentd`（spool/state 目录） |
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
Get-ChildItem "C:\Program Files\Wist\WARP Agent" -Filter *.old   # 应被下次启动清理
```

## 7. 卸载

```powershell
msiexec /x "{ProductCode}" /qn            # MSI
# 或（zip 安装）
.\wist-agentd.exe service uninstall
Remove-Item -Recurse "C:\Program Files\Wist\WARP Agent"
```

**配置与状态默认保留**（`C:\ProgramData\wist-agentd`）：卸载重装不必重新注册。
要彻底清理再手工删该目录。

## 7.5 采集通道自检（装完先跑这一条）

```powershell
wist-agentd diagnose             # 人读
wist-agentd diagnose --json      # 机器读（可喂给 Intune 汇总）
```

Windows 上会多出四项，专门回答"**通道通不通**"，而不是"有没有数据"：

| 检查项 | 绿 = | 黄/红 = 说明什么 |
|---|---|---|
| `windows.powershell` | 能启动 PowerShell 并读到输出 | 红：PowerShell 被策略禁/启动失败——Appx/KB/BitLocker **三项都会降级**，别去查那三项 |
| `windows.package.appx` | 读到 N 条商店应用 | 黄 `permission`：非 SYSTEM 只能看当前用户；**不等于没有商店应用** |
| `windows.package.hotfix` | 读到 N 条 KB | 黄 `permission` / 红 `no_kb_entries`：WMI 查询被挡，证据缺失；**补丁水平仍以 build+UBR 为准** |
| `windows.bitlocker` | 读到 N 个卷 | 黄 `permission`：非 SYSTEM 读不到，**不代表没加密** |

为什么单独做这一组：这三项走的是 WMI/CIM（`Get-AppxPackage` / `Get-HotFix` / `Get-BitLockerVolume`），
在没有 WMI 访问权的进程里会"优雅降级"成空——空与没有在页面上无法区分。自检把"通道坏没坏"
变成一等结论。

**验收标准（服务身份）**：以 SYSTEM 跑一次 `diagnose`，这四项应当全绿；
若 `windows.powershell` 绿而其余三项黄，说明是 WMI 权限问题，不是采集代码问题。

## 7.6 软件清单翻页（超过 200 条时）

发现面的 `package` 只带 200 条明细（保护上行单帧预算），但摘要永远是全量：

```
package.count     真实总数
package.digest    排序后 sha256（同一 digest 下分页结果稳定）
package.truncated true = 明细被截断
```

拿全量用调查题（按需触发，不占快照预算）：

```powershell
# 每页 50 条，从第 0 条开始
wist-agentd investigate packages --top 50 --offset 0
wist-agentd investigate packages --top 50 --offset 50
wist-agentd investigate packages --top 50 --offset 50 --json
```

- 每页返回都带 `total` 与 `digest`；**同一清单的 digest 不随页变化**，可据此把多页拼成完整清单；
- 排序与发现面一致（kind、小写名、版本），所以翻页不会漏项或重复；
- `--offset` 超过总数时给空页并明确提示，不报错。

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
| `diagnose.windows.*` | 四项采集通道（PowerShell / Appx / KB / BitLocker） |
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

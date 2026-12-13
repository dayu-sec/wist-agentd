# 工作终端方案（Windows + macOS 办公电脑）

> 适用对象：员工办公电脑（笔记本/台式），非服务器。目标不是"多一层拦截"，
> 而是把**资产、事件、合规证据**三张账单交出来，并与客户已有的 AV/EDR（如 ESET）
> 形成互补（定位见 [`windows-av-coexistence.md`](./windows-av-coexistence.md)）。
>
> 本方案同时覆盖 Windows 与 macOS：两平台共享七成能力，真正分叉的只有
> "日志源、授权模型、部署包"三处。

## 1. 交付目标：三张账单

| 账单 | 回答什么 | 关键数据 |
|---|---|---|
| **资产** | 这台机器是谁的、谁在用、装的什么、合规不合规 | 会话/用户、OS 与补丁、软件清单、磁盘加密、加入状态 |
| **事件** | 出什么事了、怎么发生的、影响谁 | 登录事件、进程与命令行、持久化、USB、网络流 |
| **合规** | 审计能不能交得出 | 登录留痕、补丁合规率、外带可追溯、处置记录 |

以及一条底线：**不采屏幕/键盘/剪贴板，不读内存，不扫个人文件**。

## 2. 两平台现状对照

| 面 | Windows | macOS | 差距 |
|---|---|---|---|
| 主机身份 / 网络 / 进程 / 端点发现 | ✅ v1 已实现 | ✅ 已实现（libproc / getifaddrs） | 无 |
| 文件日志（编码/轮转/断点/共享冲突） | ✅ | ✅ | 无 |
| 事件日志 | ✅ EvtApi（System/Application/Security/Sysmon 可扩） | ❌ **无 unified log 采集** | **macOS 最大缺口** |
| 主机指标 | ✅ | ✅ | 无 |
| 服务清单 | ✅（SCM 枚举） | ⚠️ 无独立服务面（launchd 单元在进程属性里） | 中 |
| 软件 / 补丁清单 | ❌（`package` 面未实现） | ❌ | **两平台都缺** |
| 用户会话 / 交互身份 | ❌ | ❌ | **两平台都缺** |
| 持久化（自启项） | ❌ | ❌ | **两平台都缺** |
| USB / 外设 | ❌ | ❌ | 两平台都缺 |
| 网络流 | ❌（需 ETW） | ❌（需 Network Extension 授权） | 两平台都缺，macOS 更难 |
| 执行面（exec opcodes） | 0（v1 主动关闭） | ✅ 16 个 unix op | 桌面版应保持 Windows 为 0 |
| 服务托管 | ✅ SCM（install/uninstall/status/print） | ✅ launchd | 无 |
| 自升级 | ✅ zip + 改名换件 + SCM 重启 | ✅ tar.gz + launchctl kickstart | 无 |
| AV/EDR 健康 | ✅ `host.av.*`（P0） | ❌ 未做（macOS 走 `system_profiler`/配置文件） | 中 |
| 排障题 | 4/7（disk/load/telemetry/diagnose） | 4/7（同上） | 两平台都缺 accounts/persistence/exposure |

结论：**macOS 的短板是"日志源"（unified log），Windows 的短板是"执行面关闭"（刻意）**；
真正的公共缺口是**资产三件套（会话/软件/补丁）+ 持久化 + USB + 网络流**。

## 3. 目标能力集（MVP → 完整）

### MVP（能装、能采、能盘点、能交证据）

| # | 能力 | Windows | macOS | 说明 |
|---|---|---|---|---|
| 1 | 用户会话与交互身份 | 新探针（WTS） | 新探针（utmp/who + 登录会话） | 资产账单的地基 |
| 2 | 软件清单 | 注册表 Uninstall + Appx/MSIX | `/Applications` + `pkgutil` + Homebrew（可选） | 合规盘点 |
| 3 | 补丁 / 更新清单 | Windows Update 历史 / KB | `softwareupdate --history` / OS build | 合规盘点 |
| 4 | 事件/日志源 | ✅ 已有（EvtApi） | **unified log**（`log show --style ndjson` 增量） | macOS 必做 |
| 5 | 磁盘加密 / 加入状态 | BitLocker（WMI/注册表）、Domain/AAD | FileVault（`fdesetup status`）、MDM 注册 | 丢失防护 |
| 6 | AV/EDR 健康 | ✅ 已有 `host.av.*` | `system_profiler SPConfigurationProfileDataType` / XProtect 版本 | 守门人可验证 |
| 7 | 部署包 | MSI + Intune/SCCM | PKG + MDM（Jamf/Intune）+ PPPC | 推得进去 |
| 8 | 签名 | 代码签名证书 | 签名 + **公证（notarization）** | 不签装不上 |
| 9 | 能力位（采什么由策略定） | 共享实现 | 共享实现 | 桌面合规底线 |

### P1（真正有区分度）

| # | 能力 | Windows | macOS |
|---|---|---|---|
| 10 | 持久化（自启项） | Run/RunOnce、计划任务、服务、WMI 订阅、Startup、BITS | LaunchAgents/LaunchDaemons、LoginItems、配置描述文件 |
| 11 | USB / 外设 | USBSTOR + SetupAPI | IOKit 通知 / `ioreg` 增量 |
| 12 | 会话级采集（按用户） | 服务以 SYSTEM 运行 → 需要 impersonation | 以 root 运行 + per-user 路径枚举 |
| 13 | 排障题补齐 | accounts / persistence / exposure | 同左（两平台共享实现） |

### P2（可选/高成本）

| # | 能力 | 说明 |
|---|---|---|
| 14 | 网络流 | Windows 用 ETW（Kernel-Network + DNS Client）；macOS 需 Network Extension entitlement，或降级为定时 `netstat` 快照 |
| 15 | 实时文件/进程事件 | macOS 需 Endpoint Security entitlement + Apple 审核；Windows 可走 ETW/Minifilter（不推荐自研驱动） |
| 16 | 浏览器/下载（默认关） | 高隐私属性，只在客户显式授权时开 |

## 4. 工作量（人日）

### 共享部分（两平台复用）

| 项 | 人日 |
|---|---|
| 能力位机制（`win.common/server/exec` 真正落地 + 网关下发） | 5–7 |
| 隐私与脱敏（用户名/路径/命令行策略、留存上限） | 5–7 |
| 资产视图（网关侧：会话/软件/补丁汇聚与查询） | 5–8 |
| ESET 集成（syslog 接入、字段映射、身份对齐、脱敏） | 6–9 |
| 持久化/排障题（两平台共享解析与知识） | 8–10 |
| 公共测试基线（多语言、域/AAD、无管理员） | 4–6 |
| **小计** | **33–47** |

### Windows 特有

| 项 | 人日 |
|---|---|
| 会话探针（WTS） | 5–7 |
| 软件清单（注册表 + Appx） | 6–8 |
| 补丁清单 + BitLocker/加入状态 | 5–7 |
| 持久化面（Run/Tasks/WMI/Services/BITS） | 8–10 |
| USB（USBSTOR/SetupAPI） | 4–6 |
| MSI 打包 + Intune/SCCM 文档 | 6–8 |
| 代码签名流程（证书 + 内网分发） | 3–5 |
| 网络流 ETW（P2） | 10–15 |
| **小计（不含 P2）** | **37–51** |

### macOS 特有

| 项 | 人日 |
|---|---|
| **unified log 采集**（增量游标、`log show` 解析、字段归一） | 8–12 |
| 会话探针（utmp/who + 登录会话） | 4–6 |
| 软件清单（Applications/pkgutil/Homebrew） | 5–7 |
| 补丁 + FileVault + MDM 注册状态 | 4–6 |
| 持久化面（LaunchAgents/Daemons/LoginItems） | 6–8 |
| USB（IOKit/ioreg） | 3–5 |
| PKG 打包 + **签名与公证** + PPPC（FDA 授权） | 8–12 |
| 网络流（P2，需 entitlement） | 10–15 |
| **小计（不含 P2）** | **38–56** |

### 汇总

| 口径 | 人日 | 两人并行周期 |
|---|---|---|
| **MVP（1–9）** | **约 60–75** | 7–9 周 |
| MVP + P1 | 约 **100–130** | 12–16 周 |
| 加 P2（网络流/实时事件） | +20–30 | +3–4 周 |


## 5. 阶段计划与依赖

| 阶段 | 内容 | 前置依赖 |
|---|---|---|
| **S0（1 周）** | 签名证书申请（Windows 证书 + Apple Developer 账号）、Intune/Jamf 试点环境、ESET 租户开 syslog | 采购/客户 IT |
| **S1（4–5 周）** | 共享地基：能力位、会话探针、资产视图 | — |
| **S2（4–5 周）** | Windows：软件/补丁/BitLocker + MSI + 签名；macOS：unified log + PKG + 公证 + PPPC | S0 证书 |
| **S3（3–4 周）** | 持久化 + USB + 排障题；ESET syslog 接入与双源交叉 | S1/S2 |
| **S4（可选）** | 网络流（ETW / Network Extension） | Apple entitlement 审批（周期不可控） |

**关键路径风险**：
1. **Apple 公证与 PPPC**：公证需要 Apple Developer 账号（企业账号审批 1–2 周）；PPPC/FDA 必须靠 MDM 下发，**没有 MDM 的客户采不到关键路径**；
2. **macOS Endpoint Security entitlement**：审批周期不可控，P2 才能碰；
3. **代码签名证书**：Windows 侧无证书 = 装不上；macOS 侧无公证 = Gatekeeper 拦截；
4. **ESET syslog 默认关闭**：客户不配置就退回"只有 WSC/AV 服务状态"的 C 档。

## 6. 验收标准（每项可测）

| 项 | 验收 |
|---|---|
| 会话 | 一台机器多个登录会话时，每个会话的 user SID/uid 与登录时间可查；无会话时明确为空而不是报错 |
| 软件/补丁 | 与 `wmic product`/`pkgutil` 手工结果抽样一致（≥95%）；无权限时给 `unavailable` 而非空集 |
| unified log | 增量游标可续；断点后不丢不重（同一 event id 不重复计数） |
| 持久化 | 手工加一个 Run key / LaunchAgent，5 分钟内出现在事件里 |
| USB | 插入后 1 分钟内出现设备记录（序列号 + 首次/最近时间） |
| 部署 | 无管理员用户的机器上，MDM 推送后服务自启；`diagnose` 全绿 |
| AV 健康 | 停掉杀软后 15 分钟内可见（已有 `host.av.*` 机制） |
| 隐私 | 开启脱敏后，导出的路径/用户名不含明文 |

## 7. 不做什么（红线，写死）

1. 屏幕截图、键盘记录、剪贴板、麦克风/摄像头；
2. 读进程内存、注入、API hook（与 EDR 冲突）；
3. 扫描员工个人文件（照片/私人文档）；
4. "生产力分析"（每个应用用了多久）——争议极大；
5. Windows 桌面版**不启用 exec 执行面**（能力位保持空集合）。

## 8. 与 ESET 的分工（组合价值）

| 层 | 谁做 | 我们拿什么 |
|---|---|---|
| 拦截/查杀 | ESET | 不碰 |
| 守门人健康 | **我们** | `host.av.*`（已实现）+ ESET syslog 的事件 |
| 取证时间线 | **我们** | 进程/登录/持久化/USB/网络 + ESET Detection/HIPS 事件 |
| 合规证据 | **我们** | 补丁率、软件清单、加密状态、审计导出 |

## 9. 一句话结论

**Windows 与 macOS 的工作终端方案，本质是同一套"资产 + 事件 + 合规"骨架，加上两平台各自的日志源与授权模型。**
MVP 约 **60–75 人日**（两人 7–9 周），关键不在代码量，而在**签名/公证、MDM 与 PPPC、ESET syslog 配置**这三件客户侧的事——它们不解决，代码写完也装不上、采不到。

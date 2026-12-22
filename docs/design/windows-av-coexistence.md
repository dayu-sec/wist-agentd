# 与 EDR/AV 共存：Wist Agent 的定位与守护能力目标

> 结论先行：**Wist Agent 不做防护，它做"防护是否真的有效"这件事的可验证化。**
> 工作电脑上装着 ESET（或任何 AV/EDR）时，两者叠加的目标不是"多一层拦截"，
> 而是让**杀软本身的状态、策略、盲区**进入可观测、可审计、可与其它证据关联的范围。

## 1. 为什么不是"再做一层防护"

| 防护能力 | AV/EDR | Wist Agent | 结论 |
|---|---|---|---|
| 实时阻断（落地扫描 / 行为拦截 / 勒索回滚） | 有内核驱动 + 行为引擎 | 无内核组件 | 我们做不到，也不该承诺 |
| 查杀（特征 / 云查 / 启发） | 有 | 无 | 不是我们的品类 |
| 主动处置（隔离 / 杀进程 / 断网） | 有 | Windows v1 exec 面为空 | 目前没有"动手"能力 |
| 事后取证（谁、何时、做了什么） | 有告警，缺完整时间线 | 进程/登录/事件日志/USB/网络/持久化 | **我们的强项** |
| 资产与合规（软件/补丁/加密/审计项） | 不是它的目标 | 强项 | **我们的强项** |
| **防护自身的有效性** | **自己被杀时不会说话** | **可验证** | **组合后的真正增量** |

一句话：**ESET 负责"不让坏事发生"，Wist Agent 负责"防护是否真的有效、出了事能不能说清、合规能不能交得出"。**

## 2. 目标：四种守护

| # | 守护什么 | 数据来源（厂商中立） | 验收标准 |
|---|---|---|---|
| G1 | **杀软还活着** | AV 的**服务**状态/启动类型（SCM）+ 进程存在性 | 服务停止或被禁用 → 15 分钟内出现在主机视图，带 `stopped`/`disabled` 明确取值 |
| G2 | **实时保护没被关** | 厂商注册的状态（Defender 走 `Get-MpComputerStatus`；第三方走 WSC/WMI 或厂商日志） | 关闭状态可读则给出 `off`；读不到写 `unknown`，**绝不猜成 on** |
| G3 | **特征库没过期** | AV 产品状态 / 签名版本与时间 | 超过阈值（默认 7 天）标 `stale`，并带上实际天数 |
| G4 | **排除项/策略没被篡改** | AV 配置与基线比对（ESET 走其策略导出或日志；Defender 走 `Get-MpPreference`） | 相对基线新增的排除项逐条列出（攻击者常用"把盘符加排除"） |

这四条合起来回答一个客户必问的问题：**"你怎么知道杀软真的在保护我？"**

## 3. 非目标（写死，避免越走越偏）

1. 不做实时阻断、不做查杀、不做内核驱动；
2. 不读 AV 隔离区、不读员工个人文件；
3. 不替代 EDR 的告警台，也不与它抢"告警"这个位置——我们提供**证据与验证**；
4. 不做"实时监控员工行为"（见交付红线）。

## 4. 与 ESET 共存的工程前提（必须做，否则装不上或误报）

| 项 | 要求 |
|---|---|
| 代码签名 | Wist Agent 二进制必须签名，否则 ESET/Intune 直接拦；同时申请 ESET 白名单 |
| 双向排除 | ESET 排除 Wist Agent 的安装目录与 spool 目录（避免 IO 风暴）；Wist Agent 不扫 ESET 目录 |
| Self-Defense | 读 ESET 私有配置失败时按 `protected_process` / `unavailable` 记因，**不报故障** |
| ETW 会话 | 网络流采集用独立 session 名，不抢 AV 的 provider |
| 事件源分工 | ESET 负责告警，Wist Agent 负责时间线；同一事件不重复计数 |

## 5. 阶段计划

| 阶段 | 内容 | 产出 | 估工 |
|---|---|---|---|
| **P0**（本次开始） | G1 + G3 的通用实现：已知 AV 服务的状态/启动类型 + Defender 状态与签名库年龄，作为 `host.av.*` 属性进主机视图 | 本文 + `discovery/av_windows.rs` | 6–8 人日 |
| P1（部分完成） | G2/G4：Defender 实时/篡改保护与排除项已进 `host.av.*`；第三方 AV 的 WSC/WMI、ESET 策略/排除项基线比对仍待做 | 新数据源 + 基线存储 | 8–12 人日 |
| P2 | ESET 事件源接入 + 双源交叉（报了但还在跑 / 可疑但没报） | 关联规则 + 提级事件 | 8–12 人日 |
| P3 | 处置闭环（可选）：网关下发 kill/stop，依赖 exec 能力位与审计 | 处置动作 + 审计 | 8–12 人日 |

## 6. 数据落点（为什么先放 `host.av.*` 而不是新开一个面）

- **不新增契约面**：`DISCOVERY_ASPECTS` 是闭集，加 `av` 要连带网关与知识库改动（`service` 那次就是三仓联动）。
- `host.av.*` 作为**主机属性**已经能进主机视图与快照，客户立刻能看；等 G2/G4 的数据形态稳定（多产品、多状态、基线差异），再决定是否升格为独立面。
- 取值必须是**稳定 token**（`running`/`stopped`/`disabled`/`missing`、`on`/`off`/`unknown`、天数整数），不随语言变。

### 2026-12-22：Defender 合规事实已落地

- `host.av.microsoft_defender.realtime_protection` / `.tamper_protection`（`on`/`off`）、
  `.quick_scan_age_days` / `.full_scan_age_days` 来自 `Get-MpComputerStatus`；无扫描记录
  （`0xFFFFFFFF`）不产出天数。
- `.exclusion_paths` / `.exclusion_processes` 来自 `Get-MpPreference`，只保留路径/进程字符串
  （JSON 数组，最多 64 条，超出标 `exclusions_truncated=true`），**不读文件内容**。
- 非管理员时 Windows 模块会返回 `"N/A: Must be an administrator..."`，采集端把它识别为
  `host.av.microsoft_defender.exclusions_unobserved = permission`，不会当成真实排除项上报。
  管理员下（或 LocalSystem 服务）才能看到真正的排除列表。
- 状态读取失败写 `host.av.microsoft_defender.unobserved`，不退回 `off`；成功/失败结果按
  `win_cmd` 的 1h / 5min 缓存。

## 7. 验收（本机可做）

```powershell
# 1) 属性出现且取值稳定
wist-agentd refresh-facts --wait      # 或看 get host 视图
# 期望：host.av.windefend.state = running|stopped|disabled|missing
#       host.av.windefend.signature_age_days = <整数>

# 2) 停掉杀软必须能看见（本机用 Defender 验证同一路径）
Stop-Service WinDefend -Force         # 需要管理员；若被 PPL 保护则用注册表模拟
# 期望：下一次发现后 state=stopped，并带明确取值，不谎报 running
```

## 8. 对销售/交付口径的约束

- 可以说：**"我们验证你的杀软是否在有效工作，并补齐它看不到的证据。"**
- 不可以说：**"我们提供防护/拦截/查杀"** —— 这句话一旦写进方案，一次勒索事件就会被追责。

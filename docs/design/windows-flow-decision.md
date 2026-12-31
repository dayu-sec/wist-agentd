# 决策记录：Windows 网络流走 Sysmon（A），Sysmon 安装作为安全基线

> 记录时间：2026-12-14
> 状态：生效。配套实现：`host.sysmon.*` 事实 + `diagnose` 的 `windows.sysmon` 检查
> 后续设计：`windows-sysmon-flow-design.md`（Event ID 3 → flow 记录；**已实现**：contracts 0.24.0 / knowledge 0.24.0 / gateway 0.92.0-alpha / agentd 0.74.0-alpha）
> 背景：`windows-server-v1-scope.md` §2 写明 v1 不做流量（ETW/WFP）；本决策回答"之后怎么做"。

## 1. 决定

1. **Windows 网络流复用 Sysmon 的事件（路线 A）**，不自建内核 ETW 会话（路线 B）。
2. **把"安装并运行 Sysmon"作为安全基线**：与本机 AV 健康、磁盘加密、域/AAD 加入状态同级，
   上报为可观测事实，并由 `diagnose` 给基线判定。

## 2. 为什么选 A

| 维度 | A：Sysmon 事件 | B：自建 ETW 会话 |
|---|---|---|
| 产出 | 进程/网络/DNS/文件/注册表一整套事件 | 只有网络/DNS |
| 需要的内核工作 | 无（Sysmon 自带驱动） | 系统级 ETW 会话（scope 文档写的"全机单例 NT Kernel Logger"），与 EDR 可能冲突 |
| 过滤 | Sysmon 配置里的 include/exclude，成熟 | 要自己写过滤/聚合，否则 Kernel-Network 的按次收发事件会被淹没 |
| 实现成本 | 用现有 `win-evtx-channel` 读通道（2–4 人日） | 新内核级采集器（8–12 人日） |
| 客户已有部署 | 很多企业已为安全目的装了 Sysmon → **边际成本接近零** | 不利用此项 |
| 我们已有基础 | 已能读任意事件日志通道；知识库已登记 `windows-evtlog-sysmon` | 无 |

## 3. "安全基线"具体意味着什么

基线四件套（`host.sysmon.*`，全部不需要管理员）：

| 事实 | 键 | 取值 |
|---|---|---|
| 装了没 | `host.sysmon.installed` | true / false |
| 服务与状态 | `host.sysmon.service` / `host.sysmon.state` | `Sysmon64`（优先）/`Sysmon`；running/stopped/… |
| 驱动在不在 | `host.sysmon.driver` | present / absent |
| 通道开没开 | `host.sysmon.channel` | enabled / disabled / missing / permission / unknown |
| 基线判定 | `host.sysmon.baseline` | met / unmet（四件都成立才是 met） |

- 读不到时写 `host.sysmon.unobserved`（带原因），**不写 `installed=false`**。
- `diagnose` 的 `windows.sysmon`：基线满足 → OK；**未安装 → WARN（基线未满足）**，并提示安装与开通道；
  已装但基线不满足（停了/驱动不在/通道关）→ WARN 并列出哪几项；服务枚举失败 → FAIL。
- 它**不是**"这台机器很干净"的结论：基线未满足时，网络流这条线是空的，其他事实照常上报。

## 4. 用 Sysmon 的什么（以及不用什么）

| 用途 | Sysmon 事件 | 状态 |
|---|---|---|
| 网络连接 → flow 记录 | Event ID 3（Network connection detected） | ✅ **已实现**（agentd 0.74.0-alpha）：新 schema `wist.sysmon_flow/v1`、来源 kind `SysmonFlow`、单元 `windows-sysmon-flow`（知识库 Feature 包 `windows-flow`）；一条记录 = 一次连接事件，**不含 packets/bytes**（有 eBPF 形状的 `wist.host_flow/v2` 参数不同，未硬套）。见 `windows-sysmon-flow-design.md` §8 |
| DNS 查询 | Event ID 22 | 后续（先不做） |
| 进程创建（补强 persistence/sessions 证据） | Event ID 1 | 后续（现有 process 面已覆盖基础字段） |
| **不做** | 应用层 payload、抓包 | 红线 |

隐私边界：远端地址/域名属于敏感数据，flow 记录按客户策略脱敏；不读不传应用层内容。

## 5. 不做 / 边界

- **不自建 ETW 会话**（B 不立项）：kernel ETW 的会话单例限制与 EDR 共存问题，需先在客户实际环境验证；
  在验证通过前不承诺。
- 不把 Sysmon 二进制/配置放进 agent 安装包或 `wist-knowledge`。安装与配置由**安全基线**集中管理
  （[`endpoint-security-baseline-design.md`](./endpoint-security-baseline-design.md)，B0 决策 2026-12-30）：
  官方发布包不在包内再分发 Sysmon 二进制（按官方来源锁定，EULA 通过激活基线确认）；
  客户 MDM/Intune 预装仍支持，此时基线跳过安装、只收敛配置与服务开通。
- 不建议双开：装了 Sysmon 就不要再让 agentd 开一份等价的 kernel 会话。
- `watch_flow`（限时观测）仅 Linux eBPF；Windows 的 flow 只走 Sysmon 事件，不做 WatchFlow。
- 知识库 flow 家族：`NetworkFlow` 已加 `windows`（`InternalFlow` 仍仅 Linux）；Windows flow 只有 Sysmon 连接事件（无字节/包数），不是 HostFlow 的等价物。

## 6. 后续（未承诺）

| 步骤 | 内容 | 估工 |
|---|---|---|
| 1 | flow 映射设计：Sysmon Event ID 3 → flow 记录 | ✅ `windows-sysmon-flow-design.md` |
| 2 | 契约 / 知识库 / agentd 实现（新记录 schema + `SysmonFlow` 来源 + flow 单元 + 采集器） | ✅ 已落地：contracts 0.24.0 / knowledge 0.24.0 / gateway 0.92.0-alpha / agentd 0.74.0-alpha（见设计文档 §8） |
| 3 | 知识库：为 Sysmon 列最小事件集（ID 1/3/22）与配置建议 | 0.5–1 人日 |
| 4 | 安全基线：集中安装/配置/开通 Sysmon（issue #95；设计见 `endpoint-security-baseline-design.md`） | 方案/实施计划已定（B0/B1 已完成） |
| 5 | 客户侧：MDM 预装或网关 vendor 拉取（按 EULA/环境选择） | 外部/部署依赖 |

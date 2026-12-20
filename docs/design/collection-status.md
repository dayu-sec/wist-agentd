# 采集状态（`AgentLocalCollection`）

> 回答一个问题：**这个采集面到底采成没采成**。
>
> 线上字段：`local.standing[].collection`，由 agentd 本机观测后随工作视图上报。
> 状态是**多字段、正变的**：前置条件、执行结果、原因分开表达，不折叠成单一 `status`。
> **D10 已采纳（2026-12-19）**：本模型是采集运行时唯一结果模型；`status` / `detail` 已删除
> （旧报文反序列化兼容读取；旧网关降级副本由新字段动态派生）；
> 预检/选中排除/运行时原因收敛到 `wist-contracts` 单一 canonical 闭集（预检 state 由它派生）。

## 1. 字段

| 字段 | 闭集 | 定义 |
|---|---|---|
| `prerequisites` | `ready` / `blocked` | 前置条件是否具备：工具、依赖、来源、目标 |
| `result` | `success` / `partial` / `failure` / `cancelled` / `pending` | 执行结果 |
| `reasons` | `[{kind, subject, detail}]` | 为什么不是成功；不参与状态判定 |
| `observed_at` | 时间 | 得出该结论的时刻 |

### `prerequisites`

| 取值 | 含义 |
|---|---|
| `ready` | 所需工具 / 依赖 / 来源 / 目标都已具备 |
| `blocked` | 至少一个必备条件缺失；具体原因看 `reasons` |

### `result`

| 取值 | 含义 |
|---|---|
| `success` | 尝试过的单元全部成功，且没有软缺陷 |
| `partial` | 有内容采到，但部分单元失败 / 被阻塞，或有软缺陷（截断、指标部分失败） |
| `failure` | 尝试过但全部失败，或结构性错误（参数解析失败 / 零单元） |
| `cancelled` | **未执行**：工作暂停、上送关闸，或前置条件不满足 |
| `pending` | 还没有可判定的观测（首轮未完成）；不是错误，也不是取消 |

### 原因 `kind`（闭集）

`missing_tool` / `missing_dependency` / `source_not_ready` / `target_not_ready` /
`permission` / `missing_input` / `run_failed` / `unsupported` / `truncated` /
`invalid_spec` / `no_units` / `no_content` / `incomplete_data` / `paused` /
`standby` / `metric_partial` / `no_targets` /
`audit_policy_off` / `channel_missing` / `channel_disabled` / `protected_process` /
`sharing_violation`（后 5 个为 Windows 事件日志/WEC 事实，与 `wist-contracts::local_work::collection_reason_kind::ALL` 同源）

`no_targets`（信息级，不参与判定）与 `target_not_ready` 的分界：

- `target_not_ready` = **该采而采不了**：有目标但没有可判定结果（首轮未完成），
  或者有目标却一个都没选出来 / 载体读不到 —— 后者 agentd 一定带得出 `detail`；
- `no_targets` = **本来就没有**：这个采集域本轮零目标，而且本机也说不出原因
  （典型：这台机器上没跑容器）。它不是阻塞项，不得把面拉成 `partial`。

## 2. 判定顺序（agentd `CollectionHealth::assess`）

1. 数据面上送关闸 → `result=cancelled`，`reasons=[standby]`
2. 工作 `status != active` → `result=cancelled`，`reasons=[paused]`
3. 工作参数无法解析 → `result=failure`，`reasons=[invalid_spec]`
4. `active` 但零单元 → `result=failure`，`reasons=[no_units]`
5. 汇总本 tick 证据：
   - **硬失败**：文件不存在 / 权限不足 / 未支持单元 / 导出器**运行**失败 / 指标域全部失败；
   - **阻塞**：导出器工具缺失（`blocked`）、指标目标未就绪（`blocked` + `pending`）；
     指标域零目标且本机无原因时只记 `no_targets`（信息级，不进阻塞）
   - **软问题**：行截断、记录不完整、指标 tick 级失败、指标部分目标失败，以及**持续追不平**
     （连续 ≥3 拍把这条输入那份预算吃掉、却仍没读到文件尾：写比读快，见
     `daemon_telemetry.rs::saturated_without_catching_up`）；
   - **健康信号**：成功采集的任务 / 正常跑完的导出器 / 成功的指标域。
6. 折叠：
   - 有硬失败：还有健康 → `partial`；没有 → `failure`
   - 无硬失败、缺工具：还有健康 → `partial`；没有 → `cancelled`
   - 无硬失败、目标未就绪：还有健康 → `partial`；没有 → `pending`
   - 只有软问题：还有健康 → `partial`；没有 → `pending`
   - 有健康 → `success`；否则 `pending`

判定**每 tick 全量重算**，失败修好后会自然恢复（不靠人工清状态）。

### 2.1 主机流记录按采集面折叠

主机流记录在同一个 source 下可以**同时有两个面**（`HostFlow:auto` → `internet`；
`InterfaceFlow:iface:<name>` → `full`，见设计文档 §6.7）。状态按**面**折叠，不按授权条数：

| 情形 | 归属 |
|---|---|
| 面无关失败（内核过低、缺 CAP、`tc`/qdisc 失败、verifier 拒绝、上送关闸） | 共享：**每个已授权面各算一次**，但不能拿它去否定未授权的面 |
| 面私有失败（该面聚合表淘汰、该面 `truncated_windows>0`） | 只算给那个面，`subject` 用 `flow_map` / `flow_map_full` |
| 某个已授权面 `collecting=false` 且无失败原因 | `target_not_ready` + `pending`：本拍刚授权，或网卡还没出现 |
| 工作授权了该面但收集器未启动 | 同上（授权了就要看得见，不能静默） |
| 只授权了 `full` 面而公网面失败 | **不影响**这个面的结论；反之亦然 |

折叠规则本身不变（§2 第 6 步），只是分母从「一条授权」变成「已授权的面」。
**两个面的计数器不得相加**：同一张卡两面都授权时，同一批字节会被计两次（这是设计如此）。

**观测计划变化**（新增/移除授权面、网卡被换掉）一律**整体重挂**：先让旧观测停掉、
切窗时给窗口打 `partial_reason=interface_changed`，再按新计划重新 attach + 写 `iface_cfg`。
重挂是正常动作，不产生失败原因；状态从下一拍自然回到 `collecting`。

## 3. 什么**不是**错误

| 现象 | 字段组合 | 说明 |
|---|---|---|
| 工作暂停 / 上送关闸 | `cancelled` + reason `paused`/`standby` | 本就不该采 |
| 日志文件很安静 | `success` | 没有失败 ≠ 没有新数据 |
| 过滤 / 降噪命中 | `success` | 主动不采 |
| 行被截断 / 记录不完整 | `partial` + reason `truncated`/`incomplete_data` | 软缺陷，不判 failure |
| 指标域本轮零目标（如机器没跑容器） | 不阻塞：还有健康内容 → `success`，否则 `pending`；reason `no_targets` | 空集，不是「待就绪」更不是失败 |
| 轮转 / 停机后的补读（连续不足 3 拍） | `success` | 追赶是正常态；连续 ≥3 拍才报 `incomplete_data` |
| **导出器工具未安装**（如 `smartctl`） | `prerequisites=blocked`、`result=cancelled`、reason `missing_tool` | 装上即自动恢复 |
| 发现层目标未产出 | `prerequisites=blocked`、`result=pending`、reason `target_not_ready` | 等自动条件 |
| 首轮还没跑完 | `result=pending` | 还没有可判定的观测 |
| 授权的网卡不存在（`InterfaceFlow:iface:<name>`） | `blocked` + `pending`，reason `source_not_ready`，`subject="iface:<name>"` | **不是** `unsupported`：网卡插回来（或 `wt0` 起来）就自动恢复 |

`smartctl` 的完整形态：

```json
{
  "prerequisites": "blocked",
  "result": "cancelled",
  "reasons": [
    {"kind": "missing_tool", "subject": "smartctl",
     "detail": "工具缺失：/usr/sbin/smartctl（装上后自动恢复）"}
  ],
  "observed_at": "2026-11-10T00:00:00Z"
}
```

## 4. 页面如何组合

| `prerequisites` | `result` | 展示 |
|---|---|---|
| `ready` | `success` | 采集正常 |
| `ready` | `partial` | 部分失败 |
| `ready` | `failure` | 采集失败 |
| `ready` | `cancelled` | 未采集（暂停 / 待命） |
| `ready` | `pending` | 尚未观测 |
| `blocked` | `cancelled` | **待就绪（缺工具）** |
| `blocked` | `pending` | 待就绪（等目标 / 首轮） |
| `blocked` | `partial` / `success` | 有内容在采 **+ 待就绪项** |

原因列表（`reasons`）原样展示，不再从一段 `detail` 里猜。

## 5. 兼容与迁移

- `status` / `detail` 已从 `AgentLocalCollection` 删除，新报文不再携带这两个字段。
- 旧 agentd 只报 `status` / `detail` 时，新消费方反序列化兼容读取并映射到
  `(prerequisites, result)`：`ok → ready/success`、`degraded → ready/partial`、`failed → ready/failure`、
  `paused → ready/cancelled`、`unknown → ready/pending`。
- **新 agentd + 旧网关：降级重发，不会离线。** 网关的 v1 上报报文是 `deny_unknown_fields`，
  新字段会让它整份拒收；agentd 遇 `400/413/415/422` 会改发一份摘掉新字段的**降级副本**，
  其中 `status` / `detail` 由 `(prerequisites, result, reasons)` 动态派生（粒度粗），并打一行 `warn` 提醒升级网关。
  所以滚动升级里 **agentd 先发是安全的** —— 只是新字段要等网关升上来才看得见。
- 但**不要据此反过来长期不升网关**：降级后页面只能看到三态，`reasons` 永远收不到。
- 旧端降级重发保留到旧网关淘汰。

## 6. 与其他状态的区别

| 概念 | 区别 |
|---|---|
| 工作状态（`active` / `paused`） | 回答「**该不该**采」 |
| 确认版本（`acknowledged_version`） | 回答「工作**收到没**」 |
| 采集状态（本文） | 回答「**到底采成没采成、为什么**」 |
| `agent_*` 自观测 | agent 进程自身的健康，不替代采集状态 |

## 7. 演进约定

新增取值是一次**跨仓契约变更**：

1. `wist-contracts` 的 `collection_prerequisites` / `collection_result` /
   `collection_reason_kind` 加常量并纳入 `ALL`；
2. `wist-agentd` 的判定逻辑与测试；
3. `wist-gateway` 透传 + 契约测试；
4. `wist-gateway-web` / `wist-center-web` 的 label / tone / 统计；
5. 同步本文与契约注释。

只在 agentd 单侧新增取值 = 页面显示原始字符串、统计漏计，属于故障。

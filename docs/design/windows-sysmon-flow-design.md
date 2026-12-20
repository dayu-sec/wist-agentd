# 设计（待评审）：Sysmon Event ID 3 → Windows 网络流记录

> 记录时间：2026-12-20
> 状态：**设计稿，等评审**（下一阶段才改契约/知识库/网关/agentd）
> 前置：`windows-flow-decision.md`（路线 A：Sysmon 事件；Sysmon 安装作为安全基线）；
> 基线：agentd 0.73.0-alpha、contracts 0.23.1、knowledge catalog_version 42。

## 1. 现状与问题：这不是一张字段映射表

系统里现有的流记录形状**都是 eBPF / 线上包形状**：

| 现有记录 | 关键字段 | 来源 |
|---|---|---|
| `wist.host_flow/v2`（`HostFlowV2Record`） | `ifname` `ifindex` `kernel` `local_addrs` `direction` `packets` `bytes` `wire_bytes` `truncated` + v2 的 `traffic_role` `instigated_by` `initiated_direction` `tcp_flags` | HostFlow（eBPF） |
| `wist.internal_flow/v1`（`InternalFlowRecord`） | 同上 + `rule_id` | WatchFlow（限时观测） |

两者都是 `deny_unknown_fields`；知识库 flow 家族（`NetworkFlow` / `InternalFlow`）的 `platforms`
目前都是 `["linux"]`，流单元只有 `linux-host-flow` / `linux-overlay-flow` / `linux-internal-flow`。

Sysmon Event ID 3 给的是：

```
UtcTime, ProcessGuid, ProcessId, Image, User, Protocol(tcp/udp), Initiated(true/false),
SourceIsIpv6, SourceIp, SourceHostname, SourcePort,
DestinationIsIpv6, DestinationIp, DestinationHostname, DestinationPort
```

**没有 `ifname`/`ifindex`，没有 `packets`，没有 `bytes`。** 把 ID 3 硬塞进 `HostFlowV2Record` 只能给这些字段
填 0 / 空 —— 会把「不知道」写成「0 字节 / 0 包」，这是本仓最忌讳的那类假阴性。

所以需要：① 新记录形状（连接事件型）② 新 source kind ③ 知识库平台与流单元 ④ agentd 的 Windows flow
采集器 ⑤ 网关/数据面配合。

## 2. 决定（建议）

1. **新记录 schema：`wist.sysmon_flow/v1`**，family 沿用 `NetworkFlow`（content_kind = `FlowRecords`）。
   - 一条记录 = **一次 Sysmon ID 3 连接事件**；不聚合、**不含流量字节/包数**。
   - 不塞进 `wist.host_flow/v2`：字段语义不同（无 ifname/bytes），且 `deny_unknown_fields`；多 schema 并存
     与 `wist.internal_flow/v1` 先例一致。
   - 备选（不推荐）：把 v2 的 `ifname`/`bytes` 放宽成 optional 并加 `source="sysmon"` —— 会把两种语义混在
     一个 schema 里，下游要按 `source` 分支才能解释字段。
2. **family 平台**：`NetworkFlow.platforms` 从 `["linux"]` 扩成 `["linux", "windows"]`（不新开 family）。
3. **新 unit**（知识库）：`windows-sysmon-flow`
   - `family = NetworkFlow`、`capability = collect_flows`、`platform = windows`、`origin = curated`、
     `requires_privilege = root`；
   - `sources = [{ kind = "SysmonFlow", target = "Microsoft-Windows-Sysmon/Operational" }]`
     （`SysmonFlow` 是 WorkSpec 来源 kind 新闭集值，需要在 contracts 里加）；
   - 是否进 `windows-base` pack：**待定**（建议先做独立可选单元，不默认开启 —— 没装 Sysmon 的机器不应
     被默认要求 flow；要在基线评审里定）。
4. **保留现有 `windows-evtlog-sysmon` 日志单元**（PrivilegeExecution family，收集 Sysmon 原始日志）：
   flow 是新单元、**独立游标**，同一通道会被读两遍（按单元各自游标，避免两个产品共享游标耦合）。
   如果后续嫌重复读，再谈共享游标/共享读取器。
5. **不新增 WatchFlow/限时观测**：Windows 只做常驻 flow（`watch_flow` 能力在 Windows 保持 `false`）。

## 3. 记录形状（建议稿）

公共身份/来源：

| 字段 | 取值 / 来源 |
|---|---|
| `record_schema` | `"wist.sysmon_flow/v1"` |
| `source` | `"sysmon"`（新常量；现有值如 `host_ebpf`） |
| `collector_instance_id` / `host_id` / `host_name?` | 与其它 flow 记录同口径（重启不变，幂等键） |
| `channel` / `event_id` / `event_record_id` | `Microsoft-Windows-Sysmon/Operational` / `3` / 通道 `EventRecordID`（去重/幂等键） |
| `event_time` | `UtcTime` 转 RFC3339 UTC |

连接语义（复用 v2 的词表，不新造词）：

| 字段 | 取值 |
|---|---|
| `traffic_role` | `endpoint`（ID 3 是主机上的连接端点） |
| `instigated_by` | `Initiated=true` → `local`；`false` → `remote`（与 `wist.host_flow/v2` 同义） |
| `initiated_direction` | `out` / `in` |
| `direction` | 同 `initiated_direction`（广播/转发不涉及） |
| `protocol` | Sysmon `tcp`→`"6"`、`udp`→`"17"`（与现有 flow 的 IANA 数字字符串口径一致） |
| `local_addr` / `local_port` | `Initiated=true` 取 Source；`false` 取 Destination |
| `remote_addr` / `remote_port` | 另一端 |
| `remote_hostname?` / `local_hostname?` | `DestinationHostname` / `SourceHostname` 原值（可能为空） |
| `image` / `process_guid` / `process_id` / `user?` | 来自事件（`User` 是否纳入见 §6 待确认） |

**不写** `packets` / `bytes` / `wire_bytes` 这类流量字段：Sysmon ID 3 给不了；消费端不要把
`sysmon_flow` 记录当流量卷。如果以后要连接聚合（同一 5 元组 / 进程在时间窗内出现多少次），
是在这个「连接事件」之上做，而不是把它伪装成 `host_flow` 窗口记录。

## 4. 采集与语义

- **读取**：复用现有 EvtApi 事件日志读取路径（`telemetry/eventlog_windows.rs` + `win-evtx-*` 通道导出器）；
  只订阅 `Microsoft-Windows-Sysmon/Operational`，按 `event_id == 3` 过滤。
- **游标**：按 `EventRecordID`（或 EvtBookmark）持久化到 state，重启不重发、不漏读（与日志单元同样机制）。
- **通道不可用**：Sysmon 没装 / 通道被禁 / 无权限 → 按现有 collection 原因码（`channel_missing` /
  `channel_disabled` / `permission` 等）如实上报，**不产出空记录**；`host.sysmon.baseline` 同时给出
  基线判定（已实现）。
- **上行**：走数据面 ` FLOW: ` 帧（与现有 flow 同一 seq 空间/批量配置）；family/unit 来源与敏感度
  按 0.72/0.73 的产物模型（来自工作授权的 `NetworkFlow` / `windows-sysmon-flow`）。
- **权限**：读 Sysmon Operational 通道需要管理员/SYSTEM（或通道 ACL 放行）；agentd 以服务身份运行，
  需实测确认（与 `win-evtx-channel` 读 Security 通道的前提不同：Sysmon 通道 ACL 通常 SYSTEM 可读）。
- **性能**：每条 ID 3 = 一条记录；办公机常见量级（百~千级/天）；采集批次遵循 flow 上行 `max_records` /
  `max_bytes` 配置，突发时按现有 flow 重试预算处理。
- **不读**：Event ID 1（进程创建，已有进程面）、ID 22（DNS，后续）、任何 payload（红线）。

## 5. 要改什么（跨仓清单）

| 仓 | 改动 | 估工 |
|---|---|---|
| `wist-contracts` | 新增 `wist.sysmon_flow/v1` 记录（字段、schema 常量、`source="sysmon"` 常量、`deny_unknown_fields` + 测试）；WorkSpec 来源 kind 闭集加 `SysmonFlow`（连带校验/测试） | 1–2 人日 |
| `wist-knowledge` | `NetworkFlow` family `platforms` 加 `windows`；新 unit `windows-sysmon-flow`（+ 是否加入 pack/template，待定）；抬 `catalog_version` | 0.5–1 人日 |
| `wist-agentd` | 新的 Windows flow 采集器：读 Sysmon 通道 ID 3 → 映射 → 游标/去重 → 批量 → ` FLOW: ` 上行；`content_kinds` 加 `FlowRecords`（Windows）；单测（字段映射、发起/被发起、tcp/udp 映射、IPv6/主机名、缺字段、游标重启、通道缺失原因）；可选自检项 `windows.sysmon.flow` | 3–5 人日 |
| `wist-gateway` | 流能力协商与新 unit/source kind 的物化下发；展示/检索能区分 `source=sysmon`；规则/关联是否需要适配 | 1–2 人日 |
| 数据面（外部） | 新 schema 的入库与查询（是否与现有 flow 同表、字段兼容性） | 外部依赖 |

**验收**：单测覆盖字段映射与错误原因；真机（装 Sysmon + 开 ID 3）产生一次连接（例如访问一个
HTTP/共享）后核对条数/字段/去重；没装 Sysmon 的机器上采集结果是有原因的空（不是「一切正常」）；
非管理员/无权限场景给出明确原因。

## 6. 待评审的问题

1. **schema 名与字段集**：`wist.sysmon_flow/v1` 接不接受？数据面是同一张 flow 表还是新表？
   若必须复用 `NetworkFlow` 的现有表结构，字段清单要按表结构重新对齐。
2. **是否进 `windows-base` pack**（默认采集？）：不进的话客户怎么开的是一步（模板/租户策略）？
3. **`User` / `hostname` 是否默认纳入**：隐私敏感；数据面的脱敏组（`secrets_strict` /
   `identity_hash`）是否够，还是 agentd 要预脱敏。
4. **source kind 名**（建议 `SysmonFlow`）与 target 语法（建议 `Microsoft-Windows-Sysmon/Operational`）：
   要和 WorkSpec 的闭集校验、网关物化一致。
5. **能力上报**：Windows 的 `content_kinds` 是否加 `FlowRecords`（建议实现后加；Sysmon 未装时用
   unit 的结果原因表达，不靠隐藏能力规避）。
6. **是否聚合**：先做「一连接一记录」；如果数据面更希望按窗口聚合，需要定义聚合口径（次数、首末时间）
   再改 schema 字段。

## 7. 不做 / 边界

- 不抓包、不读应用层 payload；不自建 ETW 会话（决策 B 不立项）。
- 不把 Sysmon 安装/配置打进我们的包（第三方分发；基线只做检测，已实现）。
- 不做 ID 1 / ID 22（后续）；不做 WatchFlow（仅 Linux）；不做 Windows 的 `watch_flow` 通道。
- **没有流量字节/包数**：`sysmon_flow` 不能回答「用了多少带宽」；那是 HostFlow/指标面的问题。

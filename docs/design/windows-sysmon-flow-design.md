# 设计（已实现）：Sysmon Event ID 3 → Windows 网络流记录

> 记录时间：2026-12-20（评审通过，同日实现）
> 状态：**已实现** —— contracts 0.24.0 / knowledge 0.24.0 / gateway 0.92.0-alpha / agentd 0.74.0-alpha（见 §8）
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

## 6. 评审问题（结论见 §8）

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
- 不把 Sysmon 二进制/配置放进 `wist-knowledge` 或 agent 安装包；Sysmon 安装与配置由
  **安全基线**集中管理（见 [`endpoint-security-baseline-design.md`](./endpoint-security-baseline-design.md)，
  B0 决策 2026-12-30）；Sysmon 二进制不在发布包再分发（按官方来源锁定，EULA 通过激活基线确认）。
- 不在本 flow schema 中做 ID 1 / ID 22；它们的采集选型见 §9（走现有日志单元）。
  不做 WatchFlow（仅 Linux）；不做 Windows 的 `watch_flow` 通道。
- **没有流量字节/包数**：`sysmon_flow` 不能回答「用了多少带宽」；那是 HostFlow/指标面的问题。

## 8. 实现对照（2026-12-20）

评审通过后按本设计落地，跨仓版本：**contracts 0.24.0 → api 0.24.0 / validate 0.23.0 /
metrics 0.32.0 → gateway 0.92.0-alpha → knowledge 0.24.0 → agentd 0.74.0-alpha**。

### 评审问题结论

| §6 问题 | 结论 |
|---|---|
| 1. schema 名与字段集 | 按 §3 落地为 `wist.sysmon_flow/v1`（`SysmonFlowRecord`，`deny_unknown_fields`，`validate()`）；数据面入库表由数据面侧对齐（本仓不含） |
| 2. 是否进 `windows-base` | **不进**；新 Feature 包 `windows-flow`（`families=["NetworkFlow"]`、`unit_refs=["windows-sysmon-flow"]`），`windows-server` 模板引用该包；单独授权才采 |
| 3. `User` / hostname | 事件里有就带上（可选字段、空值不写）；脱敏由数据面按策略执行，agentd 不预脱敏（flow 体仍走既有 `redact_flow_body`） |
| 4. source kind / target | `SysmonFlow` / `Microsoft-Windows-Sysmon/Operational`（大小写不敏感；`accepts_target` 校验） |
| 5. 能力上报 | `content_kinds` 不改（`LogsCapabilities.content_kinds` 本来就来自契约 `ALL`，含 `FlowRecords`） |
| 6. 是否聚合 | 先「一连接一记录」（v1）；聚合留给后续/消费端 |

### 各仓落地

| 仓 | 版本 | 内容 |
|---|---|---|
| contracts | 0.24.0 | `sysmon_flow` 模块（记录 + 常量 + `validate`）；`CollectionSourceKind::SysmonFlow`（ALL 13→14，`FlowRecords` / `periodic_export` / `curated_exporter`）；`WorkSpecSourceV2::SysmonFlow { target }` 与 v1↔v2 互转；`EXECUTABLE_SOURCE_KINDS` / `is_executable_source` |
| api / validate / metrics | 0.24.0 / 0.23.0 / 0.32.0 | 只升依赖与版本（contracts 0.24）；无代码改动 |
| gateway | 0.92.0-alpha | 只升依赖（contracts 0.24 等）；来源 kind 闭集与内容形态由契约派生，无源码逻辑改动；checked-in 表 catalog_version 断言 42→43 |
| knowledge | 0.24.0 | `NetworkFlow.platforms += windows`；单元 `windows-sysmon-flow`（`collect_flows` / windows / curated / `agent_uplink` / `min_agentd_version=0.74.0`）；Feature 包 `windows-flow`；`windows-server` 模板引用；catalog_version 42→43；`compat.json` 要求网关 `>=0.92.0` |
| agentd | 0.74.0-alpha | 见下 |

### agentd（0.74.0-alpha）实现要点

- **Work apply**（`control/work.rs`）：`WorkSysmonFlowGrant` + `AppliedWorkGrant::sysmon_flow_grants()`（仅 `collect_flows` / 兼容 `collect_logs` + 合法 target）；`sysmon_origin()` 取最严 origin；`unsupported_reason` 给出 target 提示；`all_flow_grants` **不**扩（那是 eBPF 的 `FlowPlane` 面）。
- **纯映射**（`telemetry/flows/sysmon.rs`，全平台编译）：`record_from_event` 只收通道 + ID 3；`Initiated` → `instigated_by`/`initiated_direction`（local→out、remote→in）并交换 local/remote；`tcp/udp`→`6/17`；`UtcTime`（`YYYY-MM-DD HH:MM:SS[.fraction]`，无时区）→ RFC3339 UTC；必填字段缺失/非法整条跳过；最终过 `validate()`。
- **运行时**（`runtime/daemon_flows.rs`）：`FlowRuntime` 内与 eBPF 分离的 Sysmon 分支；`collect_sysmon()` 按授权读通道（`eventlog_windows::collect(..., after, 500)`，**取回后**过滤 ID 3），复用 `encode_flow_frames`（同一全局 seq、`DataFrame`、` FLOW: `、`with_origin`、待发队列/重试）；`PendingFrame.sysmon_cursor` 把「帧真的写出」与游标推进绑定。sysmon-only 授权不触发 BPF 启动（Windows 的 HostFlow 仍报 unsupported）。
- **游标**（`state_store/sysmon_flow.rs`）：`state/flows/sysmon/<run_id>.json`（`run_id = work-<family>-<unit>-sysmon`，与日志单元游标分开）；内存读位置读后前进，**持久游标只在帧 `Complete` 后**在 tick 末尾原子落盘；写失败下一拍重试；`abandon_pending` 清内存读位置→从已交付游标重读（至少一次，可能重复不丢）。首次无游标 `after=None`（最新 ≤500 条，不回放历史）。
- **健康**（`runtime/collection_health.rs`）：Sysmon 独立面：只认 `flow.sysmon.failures` + 共享 `uplink`/`flow_output` 失败（eBPF 的 `plane=None` 物理失败不毒化 Sysmon）；失败原因映射闭集（`permission` / `channel_missing` / `channel_disabled` / `audit_policy_off` / `run_failed`）；没跑起来 `target_not_ready`（subject `sysmon_flow`）；有内容计数，只 Sysmon 的工作不报 `NO_CONTENT`。
- **测试**：映射/游标/健康/授权/帧队列测试；Windows 真机 `#[ignore]` 两条（通道状态、游标重启不重发）；`cargo test --lib → 2470 passed / 0 failed / 21 ignored`。

### 已知限制 / 后续

- EvtApi 查询**没有**事件 ID 过滤参数：ID 3 是在取回后过滤的；通道很忙时可能要多拍/多扫（后续可给 `collect` 加 XPath 过滤）。
- 游标是「至少一次」：崩溃/重传可能重复（下游按键去重）；队列溢出的丢弃沿用既有 flow 计数（可见）。
- 每个 Sysmon 单元一条独立游标、各读一遍通道；同机多个 Sysmon 单元会重复产记录（与多个 Exporter 运行同性质）。
- 未做：`windows.sysmon.flow` 自检项、`state/flows/status.json` 的 Sysmon 面、聚合、`watch_flow`（仍仅 Linux）。
  ID 1 / ID 22 不产出 flow 记录，走日志单元（§9）。
- 配置/安装已另立项：由安全基线集中下发与应用（issue #95，见
  [`endpoint-security-baseline-design.md`](./endpoint-security-baseline-design.md)）；本 flow 采集设计不变。
- 真机验证：本机（2026-12-20）已安装 Sysmon 15.31（`Sysmon64.exe -accepteula -i`，配置 4.90 启用
  `NetworkConnect` / `ProcessCreate` / `DnsQuery`）；`windows.sysmon` 基线满足（服务 Sysmon64 运行、
  驱动 SysmonDrv 存在、通道启用）；两条 `#[ignore]` 真机测试在管理员下通过（真实 Event ID 3 映射过
  `validate()`、游标重启不重发）；注：非管理员读通道报 `Permission`（需要 SeSecurityPrivilege）。
  数据面入库/查询按 schema 另行对齐。

## 9. 2026-12-22：ID 1 / ID 22 选型结论（日志路径）

**结论：走日志记录路径，不新增流记录 schema，也不新增知识库单元。**

- Sysmon ID 1（ProcessCreate）/ ID 22（DnsQuery）由现有 `windows-evtlog-sysmon`
  （`PrivilegeExecution`，通道 `Microsoft-Windows-Sysmon/Operational`）作为普通 Windows 事件日志
  采集，记录体是已有的 `wist.windows_event/v1`：`event_data` / `data` 保留 Sysmon 字段
  （`Image`、`CommandLine`、`ParentImage`、`QueryName`、`QueryResults`、`User` 等），
  缺失字段不编造。
- **不新增** contracts 记录形状 / source kind、knowledge unit / family / `min_agentd_version`、
  gateway 规则或数据面入库表：现有全量 Sysmon 日志单元已覆盖 ID 1 / 22，新增平行单元只会
  让同一通道多读一遍并放大噪声。若后续要做进程/DNS 关联查询，再按本设计约束评估独立 schema。
- **游标 / 过滤**：沿用 `windows-evtlog-sysmon` 的 `EventRecordID` 游标与现有 EvtApi；
  手写/自定义 spec 可继续用 `event_filter` 的 include/exclude 下推到 `EvtQuery`
  （例如 include `[1, 22]`），不会改变记录 schema。
- **与现有进程发现面的关系**：发现面的进程/连接清单是资产快照；Sysmon ID 1/22 日志是带命令行、
  哈希、用户、DNS 结果的事件证据。两者不互相替代，也不跨源去重。
- **边界**：不解析/展开额外 payload，也不把 ID 1 / 22 伪装成 `wist.sysmon_flow/v1`；
  `event_type` / `parsed` 仍由上游数据平面生成，agentd 不越权生成。
- **实机验证（2026-12-22）**：Windows 11 本机管理员下对
  `Microsoft-Windows-Sysmon/Operational` 做 `event_filter` include `[1, 22]`，
  返回 50 条（ID 1=42、ID 22=8），全部解析为 `wist.windows_event/v1` 记录，
  字段缺失时省略、不做 payload 展开。

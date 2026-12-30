# Windows 事件日志 exporter 设计

> 文档状态：**设计稿**，2026-12-12。
> 配套：[windows-server-v1-scope.md](./windows-server-v1-scope.md)（§5 事实语义、§6 exporter 要点）。
> 范围：Windows Server v1 的 P2 采集面——事件日志（System / Application / Security）。

## 1. 结论

1. **不沿用现有 exporter 的"外部命令 + stdout"形态**（`journalctl-*`）。Windows 侧做成**进程序内**的 EvtApi 源，理由见 §2。
2. **取字段用 `EvtRender(EvtRenderEventValues)` 而不是 `EvtRenderEventXml`**：前者直接给结构化字段（记录号、Provider、EventID、级别、时间、Computer、UserSid、参数数组），后者要么引 XML 依赖、要么手写解析，两种都是自找的脆弱点。
3. **游标是 `(通道, EventRecordID)`**，只按数字推进；**通道被清空后记录号会回退**，必须识别成"缺口"并上报，不能当成"没有新事件"。
4. **Security 通道的"空"有三种原因**（没权限 / 没开审计 / 已转发走），必须能分开；审计基线体检是 Security 采集的**前置**，不是可选项。
5. **新增 4 个原因码是契约变更**（`wist-contracts`），当前发版流程下**不能**先落 agent；本设计给出过渡映射，见 §6。

## 1.1 更正：原文第 2 条有一个事实错误

原文写 `EvtRenderEventValues` 会给出「记录号、Provider、EventID、级别、时间、Computer、
UserSid、**参数数组**」。**最后一项是错的**：

* `EvtRender(EvtRenderEventValues)` 渲染的是**事件属性（System 段）**的 18 个变体：
  ProviderName / ProviderGuid / EventID / Qualifiers / Level / Task / Opcode / Keywords /
  TimeCreated / EventRecordID / ActivityID / RelatedActivityID / ProcessID / ThreadID /
  Channel / Computer / UserID / Version；
* **事件参数（`EventData` 里的 TargetUserSid、CommandLine 等）不在这个数组里**。要拿参数
  只有两条路：解析 `EvtRenderEventXml` 的 `<EventData>`，或用 `EvtFormatMessage` 取
  **已本地化的消息文本**（依赖 message DLL，且不是结构化字段）。

也就是说：**「不用 XML」等于「放弃事件参数」**。对 4624/4688 这类题，没有参数的记录基本
没有分析价值（只有"谁在什么时候产生了事件 4688"，没有"执行了什么"）。

这就是改用 XML 的实质原因——不是为了省事，而是参数只有那里有。



* `EVT_VARIANT` 是带联合体的变长数组，布局随 windows-sys 版本变化，读错一位就是 UB
  或**字段静默错位**（比解析失败更难发现）；
* XML 的 `<System>` 块元素名是**固定的**，可用纯函数解析并单测，不必引 XML 依赖；
* 代价是每事件一次字符串渲染：真机实测 **20 条 2.0ms**（`live_system_channel_smoke`），
  按 500 条/批约 50ms，相对 30s/60s 周期可忽略。

保留原决策记录是为了留痕：这不是"选错了"，而是在"正确性风险"和"性能"之间换了取舍。
单批条数如果将来升到几千，再回头评估 Values。

## 2. 为什么不做成外部命令

| 维度 | `wevtutil`（外部命令） | EvtApi（进程内） |
|---|---|---|
| 断点续采 | 只支持按时间/条数，**不支持 bookmark**；`EventRecordID` 要靠 `qe` 输出再解析 | query 直接带 `RecordId > N` 条件 |
| 启动成本 | 每次进程创建 + .NET/CLR 加载，百毫秒级 | 一次 query 调用 |
| 编码 | 输出受控制台代码页影响（`chcp`），中文通道名/消息会乱 | 宽字符直接取，无中间编码 |
| 错误区分 | 只能看退出码与本地化 stderr 文本（随语言变） | 拿得到 `ERROR_ACCESS_DENIED(5)` / `ERROR_EVT_CHANNEL_NOT_FOUND(15007)` 等具体错误 |
| 权限 | 仍需 `SeSecurityPrivilege` | 同 |

所以：**新增一种 exporter 源**，而不是给 `wevtutil` 写 argv。

## 3. 数据模型

一条记录对应一个事件。字段与现有记录体的对齐（`records_from_output` 产出的是"一行一条 JSON"）：

| 字段 | 来源（EvtRenderEventValues） | 说明 |
|---|---|---|
| `channel` | `EvtSystemChannel` | `System` / `Application` / `Security` / 自建通道 |
| `record_id` | `EvtSystemEventRecordId` | **游标就靠它**，u64 |
| `provider` | `EvtSystemProviderName` | 例如 `Microsoft-Windows-Security-Auditing` |
| `provider_guid` | `EvtSystemProviderGuid` | Provider 改名/本地化时仍可对 |
| `event_id` | `EvtSystemEventID` | 如 4624 / 4688 |
| `level` | `EvtSystemLevel` | 映射到 `info` / `warning` / `error`（0-5，含义见下） |
| `time_created` | `EvtSystemTimeCreated` | FILETIME(100ns) → RFC3339 **UTC** |
| `computer` | `EvtSystemComputer` | **WEC 场景的归属主机**，必须带 |
| `user_sid` | `EvtSystemUserID` | SID 字符串（§5.1 的 `account` 契约） |
| `process_id` / `thread_id` | `EvtSystemProcessID` / `ThreadID` | 只对"产生事件的进程"有意义 |
| `data` | `EVT_VARIANT` 数组第 18 项（UserData XML） | 见下 |

`level` 映射（Windows 的 `EVT_LEVEL`）：

```
0 LogAlways / 1 Critical / 2 Error → error
3 Warning                          → warning
4 Information                      → info
5 Verbose                          → debug
```

`data`（事件参数）：`EvtRenderEventValues` 的第 18 个变体是**该事件的 UserData XML**。这一段必须解析才能拿到 4624 的 `TargetUserSid`、4688 的 `CommandLine` 等参数。取舍：

* **保留原始片段**（`data.raw`）+ **抽取 `Data Name="X"` 的键值对**（`data.fields`）；
* 抽取用最小扫描器，不做完整 XML 解析；失败时只给 `raw`，**不丢事件**；
* 参数缺失（老系统没这个字段）与解析失败要能区分：前者无键、后者带 `data.parse_error`。

## 4. 游标与缺口

```text
state/exporters/<run_id>.cursor  ← 文本，内容 = 十进制 EventRecordID
```

规则：

1. 查询条件 `*[System[(EventRecordID > N)]]`，按 `EventRecordID` 升序，单次最多 `MAX_BATCH`（默认 500）条；
   一次导出器运行最多连续追 4 批（总输出上限 32 MiB），避免 PowerShell 4104 等高流量通道
   在周期内积压后只能以每周期 500 条缓慢追平；
2. **只有这一段真的交付出去**才推进游标（与 journalctl exporter 同一条纪律：宁可下一轮重读，不能丢）；
3. 首次运行（无游标）走**窗口回看**（默认 5 分钟 / 最多 500 条），避免把整本日志灌进网关；
4. **清空检测**：若本轮读到的第一条 `record_id` **小于**游标，说明通道被 `wevtutil cl` 清过 → 上报一条缺口（`gap`）并把游标重置到当前值。没有这条，现场看到的是"日志突然不来了"；
5. 通道被禁用（`EvtGetChannelConfigProperty` 的 `EvtChannelConfigEnabled = false`）→ 与"没有事件"区分。

## 5. 采集面与能力位

| 能力位 | 通道 | 默认 | 前提 |
|---|---|---|---|
| `win.eventlog.system` | System | 开 | 无 |
| `win.eventlog.application` | Application | 开 | 无 |
| `win.eventlog.security` | Security | 开（见下） | `SeSecurityPrivilege` + 审计策略已开 |
| `win.eventlog.extra` | 配置追加（显式通道名，**不允许通配**） | 关 | 按通道 |

Security 通道的三个前提缺一不可，且必须分别报：

1. **权限**：`ERROR_ACCESS_DENIED(5)` → `permission`；
2. **审计策略**：读得到通道、但目标事件根本不会被产生 → `audit_policy_off`（见 §7）；
3. **通道存在性**：`ERROR_EVT_CHANNEL_NOT_FOUND(15007)` → `channel_missing`（角色未装 / 镜像裁剪）。

## 6. 失败与原因码（含契约约束）

v1 需要的 4 个新 kind（`audit_policy_off` / `channel_missing` / `protected_process` / `sharing_violation`）都在 `wist-contracts` 里，**本仓不能先行落地**。在契约发版之前，用现有闭集 + `detail` 前缀过渡：

| 语义 | 过渡映射（当前） | 契约发版后 |
|---|---|---|
| 审计策略未开 | `no_content` + `detail="audit_policy_off: ..."` | `audit_policy_off` |
| 通道不存在 | `unsupported` + `detail="channel_missing: <channel>"` | `channel_missing` |
| PPL 进程 | `permission` + `detail="protected_process: <pid>"` | `protected_process` |
| 共享冲突 | `permission` + `detail="sharing_violation: <path>"` | `sharing_violation` |

**这不是偷懒**：`detail` 前缀是可被网关/页面认出来的稳定约定（与 `collection_reason_kind` 的闭集不冲突），发版时按前缀回填新 kind 即可。风险写进 §10。

## 7. 审计基线体检（Security 的前置）

读两样东西：

| 项 | 取法 | 用来回答 |
|---|---|---|
| 子类审计设置 | `AuditQuerySystemPolicy`（LSA，子类 GUID：Logon/Logoff、Process Creation、Account Management、Audit Policy Change、Object Access） | "登录/提权事件会不会被产生" |
| 通道开关 | `EvtGetChannelConfigProperty(EvtChannelConfigEnabled)` | "通道是不是被管理员关了" |

输出为**主机事实**（`host.audit.*`），例如：

```
host.audit.logon              = success_and_failure | success | failure | none
host.audit.process_creation   = none
host.audit.channel.security   = enabled | disabled
```

`none` 是**关键取值**：它意味着"这里的空不是故障，是策略"。没有它，Security 通道的 `no_content` 会被当成"这台机很干净"。

## 8. 分片

| 片 | 内容 | 退出标准 |
|---|---|---|
| **A. 记录映射与游标（纯函数）** | `RawEvent → JSON 行`、游标推进、缺口检测（记录号回退） | 单测覆盖：字段映射、level 映射、清空回退、首次窗口 |
| **B. EvtApi 查询（System/Application）** | `EvtQuery` + `EvtNext` + `EvtRender(Values)`；接进 exporter 运行循环 | 真机跑出记录；游标断点续采不重不漏；通道禁用与"空"可区分 |
| **C. Security + 审计基线** | 权限/策略/通道三分；`host.audit.*` 事实 | 无权限、未开审计、已转发三种情形分别有原因；WEC 记录的 `computer` 正确 |
| **D. 附加通道与限额** | 配置化通道白名单、批量上限、单通道失败不影响其它通道 | 配置不存在/通道不存在/超时各自有原因 |

## 9. 测试计划

* **纯函数**（A）：`RawEvent` 合成数据 → JSON 形状；`level` 边界；`record_id` 回退（缺口）；游标首次窗口；`data` 参数抽取（含缺失字段 / 坏 XML → 只给 raw）。
* **实机**（B/C，`#[ignore]` 或 Windows-only）：读真实 System 通道至少 1 条；重复跑两次不重复交付（游标生效）；`wevtutil cl System` 后能识别缺口（**破坏性，只在专用测试机跑**）。
* **反例**：通道不存在；Security 无权限；审计策略全关；缺 message DLL（`EvtFormatMessage` 失败）→ 只给 EventID + 参数。

## 10. 未决与风险

1. **契约发版顺序**：4 个新 kind 必须先进 `wist-contracts` 并发网关；否则 `detail` 前缀方案要一直保留。
2. **`EvtRenderEventValues` 的 `UserData` 解析**：不同 Provider 的 XML 结构差异大，抽取器只保证"常见 `Data Name=...`"；解析失败不能丢事件。
3. **WEC**：网关已有多日志源接入（§4.6），本 exporter 只保证 `computer` 字段正确，不做 WEC 订阅。
4. **性能**：单批最多 500 条，单次运行最多 4 批；`EvtNext` 是批量的，但要防止"首次运行整本日志"——
   无游标时仍只取最新一段，不是把整本历史日志一次灌出去。附加通道（Security / Sysmon / PowerShell）
   默认 30s 周期，固定 System / Application 通道保持 60s。
5. **审计基线的 LSA 调用**：`AuditQuerySystemPolicy` 需要打开 LSA 策略句柄（`LsaOpenPolicy`），失败要降级为"未知"而不是"未开"。

## 11. 接线（进程内 exporter，已落地）

事件日志**走现有的「网关授权驱动」采集模型**，不是自驱通道。为此契约 `0.17.8` 加了两个
exporter id：`win-evtx-system` / `win-evtx-application`（见 `EXPORTER_IDS`）。

agentd 侧的形状：

| 位置 | 做法 |
|---|---|
| `exporters::EXPORTERS` | 按平台分表：unix 是外部命令表，Windows 是进程内表（`bin` 为空） |
| `exporters::in_process_channel(id)` | id → 通道名；运行路径据此分支，**没有 argv** |
| `uses_cursor` | 进程内 id 也走游标（十进制 `EventRecordID`，写在记录体的 `__CURSOR`） |
| `run_with_cursor_fallback` | 进程内分支直接 `collect()` + `render()`，返回 ndjson |
| `daemon_telemetry` | 进程内跳过 argv / `tool_present` 预检，`resolved` 里记 `evtapi:<channel>` |
| `declared_logs_capabilities` | 上报**本平台实现表**，不是跨平台词表 |

最后一条是这次顺手修的真缺陷：原来能力上报直接抄 `EXPORTER_IDS`（跨平台词表），
Windows 一加进程内导出器，Linux agent 就会声称自己能跑 `win-evtx-system` —— 正是
"上报说会、下发就失败"。现在两端各自上报自己实现的那份，测试用
`other_platform_exporters()` 显式列出"另一半"，词表多出没人实现的 id 时当场红。

验收（真机）：`exporter_path_renders_ndjson_with_a_cursor` 走完整运行路径，
断言 ndjson 非空、`cursor_from_output` 取得到十进制游标、用该游标再跑不重复且只增不减。

## 12. 失败分类与原因码（切片 C，已落地）

三类失败**各自成码**，不再塌成 `run_failed`：

| 失败 | 判据 | 原因码 |
|---|---|---|
| 没权限 | `ERROR_ACCESS_DENIED(5)`（Security 需要 `SeSecurityPrivilege`） | `permission` |
| 通道不存在 | `ERROR_EVT_CHANNEL_NOT_FOUND(15007)` | `channel_missing` |
| 通道被关 | `EvtGetChannelConfigProperty(EvtChannelConfigEnabled) == false` | `unsupported` + `channel_disabled:` 前缀（待契约加 `channel_disabled`） |

传递方式：`EvtFailure` 在 exporter 边界转成 `io::Error("eventlog:<tag>:<detail>")`，
daemon 用 `eventlog::failure_tag` 归类——**不依赖本地化文本**。`failure_tag` 放在跨平台模块里，
因为归类代码在所有平台都要编译，而生成方只在 Windows。

为什么"通道被关"必须单独识别：关掉的通道查询只回空集，和"这段时间没有事件"长得一模一样。
不先问一句 `channel_enabled`，现场会把"管理员关了通道"读成"这台机器很干净"。

真机验证（`--ignored`）：

* `channel_enabled("System") == true`；不存在的通道 → `channel_missing`；
* 非提权进程查 Security → `permission`（提权后走成功分支，测试两边都接受）。

### 12.1 审计策略体检（`audit_policy_off`，已落地）

取数是 `auditpol /get /category:* /r`（in-box，CSV 报告模式），解析**两列**：
`Subcategory GUID`（稳定，不随语言变）与 `Setting Value`（数字：0 不审计 / 1 成功 /
2 失败 / 3 成功+失败）。`Subcategory`、`Inclusion Setting` 是本地化文本，**不参与判断**。

关心的三个子类（决定"登录/提权/账号变更"会不会被记录）：

| 子类 | GUID | 事件 |
|---|---|---|
| Logon | `0CCE9215-…` | 4624 / 4625 / 4634 |
| Process Creation | `0CCE922B-…` | 4688 |
| Account Management | `0CCE9235-…` | 4720 / 4726 … |

判定（只在 **Security 空批**时做）：

* 三个子类里**明确有一个是 0** → 报 `audit_policy_off`（"永远不会有"，不是"这轮没有"）；
* **读不出来 → 不下结论**：`auditpol /get` 需要 `SeSecurityPrivilege`，非提权进程返回
  `1314`。把"我没有权限看"报成"你没开审计"是另一种谎报。

结果缓存 1 小时：体检要起一个进程，而 exporter 每 60s 就可能问一次；审计策略不是分钟级变化。

为什么不用 LSA：`AuditQuerySystemPolicy` 是正统接口，但 windows-sys 没提供，自声明 advapi32
要自己保证 `AUDIT_POLICY_INFORMATION` 布局——与事件日志那边避开手算 `EVT_VARIANT` 偏移
是同一个理由：低频探针不值得引入一次结构体布局风险。

**仍未做**：附加通道白名单；WEC 的 `computer` 已在记录体里，但"多日志源归属"仍由网关决定；
`channel_disabled` 尚缺契约取值（现用 `unsupported` + 前缀）。

## 12.2 WEC（Windows Event Collector）的归属

转发到收集器的事件，XML 里的 `<Computer>` 是**来源主机**，不是收集器自己。约定：

* agentd **只如实转抄** `Computer`，绝不用本机名覆盖——否则收集器上的所有转发事件都会
  变成"本机发生"，归属彻底丢掉；
* 本机是谁由 host 事实（`host.id` / `host.name`）单独上报，两者不混；
* "这条事件属于哪台机器"由**网关**按 `computer` 判定（网关已支持多日志源接入）。

真机测试 `forwarded_events_keep_the_origin_computer` 钉住这一点：解析出的 `computer`
与记录体里的值必须都是来源主机，且不出现本机名。

验证状态（2026-12-20）：该单测通过（合成 XML）。真实 WEC 收集器搭建（WinRM listener + Wecsvc +
订阅 → ForwardedEvents）**未完成**——需要管理员权限，本机 UAC 未获同意；因此真实转发事件的
`computer` 归属还没有在本机现场验证过。

## 13. 仍未做（切片 D）

真实 WEC 转发链路、Server 2016 中英文实机验收、数据平面 `event_type`/`parsed`
规则仍未完成；其中数据平面规则属于上游 `warp-parse`，不在本仓库。

## 14. 2026-12-21：按内容面拆单元 + Event ID 过滤（切片 E，已落地）

### 14.1 采集正交化

不再默认全量采 Security / System / Application，也不再按通道建一个大单元。新 agent
（`>=0.76.0`）的 Windows 基线按内容面拆：

| 单元 | 面 | 来源与过滤 |
|---|---|---|
| `windows-evtlog-logon` | LoginSession | Security：4624/4625/4634/4648/4672/4776 |
| `windows-evtlog-identity-audit` | PrivilegeExecution | Security：账号/组/审计策略事件 |
| `windows-evtlog-service` | ServiceLifecycle | System 7045 + Security 4697/4698/4699/4702/4946/4947 |
| `windows-evtlog-powershell` | PrivilegeExecution | PowerShell/Operational：4104 |
| `windows-evtlog-rdp` | LoginSession | RDP LocalSessionManager 21/22/24/25 + RemoteConnectionManager 1149（默认基线） |
| `windows-evtlog-process` | PrivilegeExecution | Security 4688（默认基线；与 Sysmon 1 正交兜底） |
| `windows-evtlog-object-access` | LoginSession | Security 5140/5145 |
| `windows-evtlog-winrm` | LoginSession | WinRM/Operational：91 |
| `windows-evtlog-wmi` | PrivilegeExecution | WMI-Activity/Operational：5858 |
| `windows-evtlog-taskscheduler` | ServiceLifecycle | TaskScheduler/Operational：106/140/141 |
| `windows-evtlog-defender` | ApplicationLog | Windows Defender/Operational：5001/5007/5013/1150/1151 |

`windows-evtlog-sysmon` 保持原有全量 Sysmon 日志；`windows-sysmon-flow` 仍是独立流单元。
旧全量 `windows-evtlog-system/application/security` 带 `max_agentd_version = "0.75.0"`，
只服务旧 agent。

Event ID 过滤是**强类型来源参数**（`WorkSpecSource.event_filter`），不写进 target 字符串，
也不硬编码在 agentd。agentd 在 EvtQuery 里下推 include / exclude 条件；过滤模式不再做
“Security 空批 → 检查审计策略”的判断，因为空结果可能是白名单过滤造成的。
过滤造成的记录号跳号不报 `records_rolled_off`；通道清空（`channel_cleared`）仍保留。

`investigate logins` 复用同一条 EvtQuery 下推路径：Security 查询固定包含
`EventID=4624 or EventID=4625`；给了 `since` 时追加 `TimeCreated[@SystemTime >= ...]`，
单批最多取回 500 条匹配事件（超出时只返回最新一段，报告的 `limits` 会说明）。
因此通道里的其它事件不会挤掉登录事件。过滤模式下的空 Security 批不再由采集器判断
“审计策略没开”；调查侧会按请求的是 4624（成功）还是 4625（失败）单独检查登录审计子类，
明确未开启时返回 `unknown` 而不是“没有登录”。

### 14.2 记录体与信封

- 原始记录保留 `record_id` / `event_record_id`、`data` / `event_data` 两套别名；
  `event_data` 保留完整键值，`data_raw` 仍受 8KB 上限约束。
- `event_data` 单字段值超过 32KB 时截断，并附加 `truncated: true`；不伪造缺失字段。
- `host_ip` 放在记录 / `DataFrame` 信封（与 `system_host_info` 的 `host_ip` 同口径，
  取到平台源地址优先）。WEC 转发事件的 `computer` 仍是**来源主机**；`host_ip` 是
  产生这条记录的 agent 主机地址，两者不混。
- `event_type` / `parsed` 等语义标准化字段由数据平面 / SDM 2.0 生成，agentd 不在
  这里做规则解析，也不在事件正文重复复制主机事实。

### 14.3 数据平面交接口径

WPL/OML 侧需要的原始字段：
`record_schema`（`wist.windows_event/v1`）、`channel`、`provider`、`provider_guid`、
`event_id`、`level`、`time_created`、
`computer`、`record_id`/`event_record_id`、`event_data`、`data_raw`、`truncated`。
`event_type` 应按 `(family, event_id)` 映射；`parsed` 从 `event_data` 提取
用户/进程/服务/脚本/PowerShell 字段；未知 Event ID 或缺失字段不编造值。
数据平面字段清单与规则需要 `warp-parse` 仓同步。

### 14.4 验收状态（2026-12-22）

- **知识库跟版**：`wist-knowledge 0.26.0-alpha`（`0d735f7`，catalog 45）已发布，并已安装激活到
  本地 WSL 验收网关；`windows-evtlog-logon/identity-audit/service/powershell` 为 active
  （`min_agentd_version = "0.76.0"`），`windows-evtlog-rdp/process` 为 draft 且需手写 spec；
  旧的 `windows-evtlog-system/application/security` 带 `max_agentd_version = "0.75.0"`。
  网关版本闸门测试已核对 0.75/0.76 两条路径。
- **已跑通的真实通道测试**：Windows 本机 `System`/`Application` 查询、EventID 下推过滤、
  时间窗 `since`、过滤跳号/清空、PowerShell 4104（非管理员可读）、RDP 通道及
  Security 的 `permission` 分类；记录体 schema / `event_data` / 32KB 截断 / `host_ip`
  由单元测试覆盖。
- **仍未完成**：管理员或 `LocalSystem` 下四个 P0 安全单元的端到端正例（本机当前只有
  非管理员权限，Security 返回 `permission`；不能把“读到 permission”当成“采集成功”）、
  Windows Server 2016/2019/2022/2025 中英文矩阵，以及数据平面
  `event_type` / `parsed`（上游 `warp-parse`）。

## 15. 2026-12-22：Sysmon ID 1 / 22 选型（日志路径）

- **结论**：Sysmon ID 1（ProcessCreate）/ ID 22（DnsQuery）继续由现有
  `windows-evtlog-sysmon` 日志单元采集，使用 `wist.windows_event/v1` 通用记录形状；
  不新增 contracts schema / source kind、knowledge unit 或 gateway 规则。
- **记录形状**：`event_data` / `data` 保留 Sysmon 的 `Image`、`CommandLine`、`ParentImage`、
  `ParentProcessId`、`Hashes`、`User`、`QueryName`、`QueryResults`、`Protocol` 等字段；
  缺失字段省略，`data_raw` / 单字段仍沿用既有 8KB / 32KB 上限，不额外解析 payload。
- **重复与游标**：不新增平行单元，避免同一 `Microsoft-Windows-Sysmon/Operational` 通道多读；
  沿用 `EventRecordID` 游标与 `event_filter`（手写 spec 可按需 include `[1, 22]`）。
- **跨仓**：contracts / knowledge / gateway / 数据面无新增版本要求；`windows-evtlog-sysmon`
  已在 `wist-knowledge 0.26.0-alpha` 的 `windows-base` 中 active。上游 `event_type` / `parsed`
  仍由 `warp-parse` 负责。
- **实机记录（2026-12-22）**：Windows 11 本机管理员下读取
  `Microsoft-Windows-Sysmon/Operational` 的过滤 `[1, 22]` 返回 50 条事件
  （ID 1 = 42、ID 22 = 8）；每条都解析出 `event_data` 并渲染为 `wist.windows_event/v1`
  JSON 记录，未新增 schema。

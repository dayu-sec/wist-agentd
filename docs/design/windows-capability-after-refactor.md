# Windows 采集 / 调查能力：采集正交化与调查收敛后的现状分析

> 基线：`wist-agentd` 0.73.0-alpha（`96f3da9`）、`wist-contracts` 0.23.1、`wist-knowledge` catalog_version 42
> （19 个 family / 40 个单元）。写于 2026-12-20。本文只做**现状盘点与影响判断**，不含实现承诺。

## 1. 结论

| 维度 | 结论 |
|---|---|
| 发现面（采集） | Windows 9 个面全部还在注册：host / network / process / service / session / autostart / device / endpoint / package；`container` 仍仅 Linux |
| 事件日志单元 | 4 条 Windows 单元保留（system / application / security / sysmon），family、origin 齐；新的「产物来源必填」满足 |
| 调查题 | 契约收敛为 7 题，Windows 覆盖 7/7；我们的 accounts / exposure / logins 未受影响 |
| 退役题 | sessions / packages 的**旧调查模块已被上游删除**（数据仍在 discovery 面）；diagnose → 自检通道、process → extract_fact、flow-watch → watch_flow |
| 最大缺口 | ~~flow 记录~~ **已补**（2026-12-20，agentd 0.74.0-alpha）：Sysmon Event ID 3 → `wist.sysmon_flow/v1`、单元 `windows-sysmon-flow`（Feature 包 `windows-flow`，需 Sysmon 基线）；无字节/包数；`watch_flow` 仍仅 Linux；`InternalFlow` 仍仅 Linux |
| 文档债 | ✅ 已清（2026-12-20）：部署指南 §7.6 按新模型重写；status/delivery 的退役题已改；本清单按 7 题口径 |

## 2. 这轮设计变更（和 Windows 相关的）

| 变更 | 内容 | 对 Windows 的影响 |
|---|---|---|
| 调查题闭集搬进 contracts | 7 题：disk / load / accounts / persistence / exposure / logins / telemetry-health；旧题给出新入口提示 | 三题（accounts/exposure/logins）照常；persistence/disk/load/telemetry-health 照常 |
| 新通道 | `self_check`（command_kind=diagnose）、`extract_fact`（fact_kind=process）、`watch_flow` | 前两个 Windows 可用；watch_flow 仅 Linux |
| 采集正交化 D0–D12 | WorkSpec v2/v3；family 带 content_kind / scope / impact_scope / exploitability / origin；流记录 v2 | 事件日志单元走 family→content_kind=Logs；Windows 无 flow 单元 |
| 敏感度 v3（3×3） | family 两维 → policy_tier（open/internal/restricted/strict）+ 保留期 / 读角色 / 脱敏组 / sink | **直接改变 Windows 事件日志的保留期**（见 §3.4） |
| 产物来源必填（P1） | Exporter 记录写入前校验 family/unit 非空，缺失拒绝产出、不消耗 seq | 事件日志单元带 family/unit（来自工作授权）→ 满足 |
| 密钥禁采 | `telemetry/secret_guard.rs` 13 条规则（硬编码、不读配置）；导出行与 flow 命中整值替换 | 事件日志导出器行同样被遮 |
| 知识库清理 | 19 families / 40 units；Windows 单元、packs、template 均保留 | 无损失 |

## 3. Windows 采集现状

### 3.1 发现面（探针）

| 面（aspect） | Windows 来源 | 状态 |
|---|---|---|
| host | host 事实 + AV / 加密 / 加入 / **sysmon 基线** | ✅ |
| network | 网卡/地址/路由 | ✅ |
| process | sysinfo 进程表 | ✅ |
| service | SCM 枚举 | ✅ |
| session | WTS | ✅ |
| autostart | 注册表 Run / 计划任务 / 服务 | ✅ |
| device | 外设/可移动存储 | ✅ |
| endpoint | GetExtendedTcpTable/UDP | ✅ |
| package | Win32 卸载项 + Appx + 热修复 | ✅（明细上限 **1000**，摘要全量） |
| container | — | 仅 Linux（本平台不适用，不是未实现） |

旁证：`runtime/daemon.rs` 探针列表仍注册 10 个探针（container 有 `#[cfg(target_os = "linux")]`）；
`host.rs` 仍在写 `host.sysmon.*`；`doctor` 的 5 个 Windows 自检项（powershell / package.appx /
package.hotfix / bitlocker / sysmon）都还在。

### 3.2 事件日志单元（敏感度是这轮变化最大的地方）

| 单元 | family | content_kind / scope | 敏感度两维 | policy_tier | 默认日志保留 |
|---|---|---|---|---|---|
| windows-evtlog-system | KernelSystem | Logs / host | organization / high_cost | restricted | 7 天 |
| windows-evtlog-application | ApplicationLog | Logs / host | organization / high_cost | restricted | 7 天 |
| windows-evtlog-security | LoginSession | Logs / host | individual / low_cost | **strict** | **3 天** |
| windows-evtlog-sysmon | PrivilegeExecution | Logs / host | individual / low_cost | **strict** | **3 天** |

- `origin = "curated"`（curated / host_config 两值闭集），family 齐全 → **产物来源新规满足**；
  family/unit 来自工作授权所带的单元，不需要额外补字段。
- **安全事件日志与 Sysmon 默认落在 strict 档**：日志保留 3 天、`read_roles = ["explicit_user"]`、
  脱敏组 `secrets_strict` + `identity_hash`、`allowed_sinks = ["isolated", "approved"]`。
  这是「敏感度 v3」对 Windows 最实质的影响——**如果客户期望更长保留，租户只能收紧不能放宽**，
  需要在基线评审里确认（System/Application 的 restricted 档是 7 天）。
- discovery 面（host/session/autostart/package…）不在 logs / metrics / flow 三类内容里，
  知识库 `aspect-policies.toml` 也不带敏感度字段；敏感度表只覆盖采集内容单元。

### 3.2.1 主机指标（2026-12-21 补）

- 知识库：新单元 `windows-host-metrics`（`HostMetrics` / `collect_metrics` / `windows` /
  `MetricInterval 15s` / `rule_ref = agent_uplink` / `origin = curated`），并接入 `windows-base` 包
  （`families` 增 `HostMetrics`，`catalog_version` 43 → 44）。
- agentd：`telemetry/metrics/cpu.rs` 的 Windows 分支用
  `NtQuerySystemInformation(SystemProcessorPerformanceInformation)` 取逐核累计时间（`user` / `system` / `idle`；
  `KernelTime` 含 `IdleTime`，相减才是 `system`）。内存与开机时长走 `sysinfo`，卷容量走 `windows_disks`。
- 负载均值（`system_load_average_*`）不是 Windows 内核概念，Windows 不产出；网关/页面在缺负载均值时
  回落到 `system_cpu_usage_ratio`（接口字段 `cpu_usage_percent`，0–100）。
- 旧版 agentd（含 0.73 / 0.74）收到该单元仍会采到内存 / 卷容量 / 开机时长，但 CPU 为空（等升级）。

### 3.3 Windows 没有的东西

- **flow 记录（原缺口，2026-12-20 补上）**：`NetworkFlow` 已加 `windows` 平台，新增
  `windows-sysmon-flow`（来源 `SysmonFlow` → Sysmon Event ID 3 → `wist.sysmon_flow/v1` 连接事件，
  一连接一条、**无字节/包数**）；它在 Feature 包 `windows-flow` 里、**不进 `windows-base`**，
  需要 Sysmon 基线（没装时采集状态带 `channel_missing` 等原因）。遗留：`InternalFlow` /
  `TrafficInspection` 仍仅 Linux；Sysmon 的 Event 1/22 未加；数据面入库按新 schema 另行对齐。
- **限时观测**：`watch_flow.capabilities().supported` 在 Windows 是 `false`（仅 Linux eBPF）。
- **限时观测的替代**：没有。Windows 若收到 watch_flow 会明确报不支持（能力表已说）。

## 4. Windows 调查现状

### 4.1 7 题覆盖

| 题 | Windows | 实现 / 边界 |
|---|---|---|
| disk | ✅ | 跨平台；Windows 用通用 `USUAL_SUSPECTS` 文案；没有 Linux 的「已删除仍打开」一节 |
| load | ✅ | sysinfo；Linux 专有的 cgroup 指标不适用 |
| accounts | ✅ | 我们的 `NetUserEnum` + 已知 SID 查管理员组 |
| persistence | ✅ | 注册表 Run / 计划任务 / 服务 |
| exposure | ✅ | 监听端点 + 防火墙三配置；**SMB 共享未做** |
| logins | ✅ | Security 4624/4625（需权限 + 审核策略）+ WTS 会话 |
| telemetry-health | ✅ | 跨平台（仅测试里有 unix-only 分支） |

`topic_supported_here` 对 7 题在 Windows 均返回 true；`windows_advertises_accounts_exposure_logins`
测试仍通过。

### 4.2 退役题与新入口

| 旧题 | 现在走哪里 | Windows 状态 |
|---|---|---|
| `diagnose` | 自检通道 `command_kind=diagnose`（`wist.selfcheck.agent/v1`） | ✅ `supported: true`；doctor 的 5 个 `windows.*` 检查都在 |
| `process` | `extract_fact`（`fact_kind=process`，`wist.extfact.process/v1`） | ✅ `investigate_process` 有 windows 分支（账号查询等） |
| `flow-watch` | `watch_flow` 通道 | ❌ Windows `supported=false`（Linux only） |
| `sessions` | 发现面 `session` 方向 | 探针在；**调查快照入口没有了**（我们此前的 Windows 模块被上游删除） |
| `packages` | 发现面 `package` 方向 | 探针在；**调查分页入口没有了**：discovery 明细上限 1000 + `truncated`，`--offset` 已移除 |

### 4.3 文档债务（✅ 2026-12-20 已清）

| 文件 | 原来过期内容 | 处置 |
|---|---|---|
| `docs/usage/windows-deployment-guide.md` §7.6 | `investigate packages --top --offset` | 重写为「明细上限 1000 条 + 旧题已退役、无分页入口」 |
| `docs/design/work-endpoint-status.md` §2 | `investigate sessions` 行 | 标为退役（并入发现面 `session`） |
| `docs/design/work-endpoint-status.md` §7.5 / §10 | 旧题口径的缺口清单、200 条上限 | 按 7 题 + 新通道重写；上限改 1000 |
| `docs/design/work-endpoint-delivery-plan.md` | `investigate sessions` 行 | 标为退役 |
| `docs/design/windows-flow-decision.md` | flow 形状引用旧 HostFlow 家族 | 指向 `windows-sysmon-flow-design.md`（flow 记录现状是 eBPF 形状、family 目前仅 Linux） |

## 5. 建议（按优先级）

1. ~~改文档（半天）~~ ✅ 2026-12-20 已做（见 §4.3）。
2. ~~确认敏感度基线~~：暂不处理（保留时间由中心/数据面逻辑决定）。
3. ~~packages 退役后的清单入口~~：明细上限已提到 **1000**（2026-12-20）；仍无分页入口，超过 1000 条只给 count/digest/truncated。
   是否要 `extract_fact` 新 fact_kind / 更高上限，待再评。
4. **Sysmon Event ID 3 → flow**：✅ 已实现（2026-12-20，agentd 0.74.0-alpha）：`wist.sysmon_flow/v1`、`SysmonFlow`、`windows-sysmon-flow` 单元（Feature 包 `windows-flow`）、游标/健康/上送；见 `windows-sysmon-flow-design.md` §8。
5. **确认 discovery 面无敏感度元数据是设计预期**（它不属 logs/metrics/flows；如要分级需另议）。
6. **自检可用于 Sysmon 基线验收**：self_check 在 Windows 可用，且带 `windows.sysmon` 与 `host.sysmon.*`。

## 6. 本轮没有做的事

- 2026-12-20 已做：过期文档已改（§4.3）、package 明细上限 200 → 1000、Sysmon Event 3 → flow 已实现
  （contracts 0.24.0 / knowledge 0.24.0 / gateway 0.92.0-alpha / agentd 0.74.0-alpha）。
- 没有重新 vendor（工作区已拉新，测试用网络 CARGO_HOME 验证过 2451 条通过）。

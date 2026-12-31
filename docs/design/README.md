# wist-agentd 设计文档

wist-agentd（edge daemon）实现时最重要的设计文档。

> **位置约定**：agentd 专属设计文档在本目录维护（crate 就近阅读入口），不在其他位置维护副本。
> 全部文档入口见 [`docs/README.md`](../README.md)。

## 阅读顺序建议

0. [development-plan.md](./development-plan.md) — 开发计划（当前差距 → 批次落地 → 验收标准）
1. [agentd-architecture.md](./agentd-architecture.md) — daemon 总体架构与边界
2. [agentd-state-and-boundaries.md](./agentd-state-and-boundaries.md) — 状态与边界
3. [agentd-state-schema.md](./agentd-state-schema.md) — 本地状态 schema
4. [agentd-failure-handling.md](./agentd-failure-handling.md) — 故障处理
   - 采集结果的状态口径见 [collection-status.md](./collection-status.md) — `AgentLocalCollection` 五状态定义、判定顺序与「什么不是错误」
5. [agentd-exec-protocol.md](./agentd-exec-protocol.md) — 本地执行协议（配合 `src/exec/`）
   - 计划签发证明的**验签与信任锚**：[plan-anchor-distribution.md](./plan-anchor-distribution.md) — 锚目录化、存量机队怎么铺/怎么轮换（设计稿）；签名与审批语义在上游 `wist-gateway/docs/design/plan-attestation.md`
6. [agent-config-schema.md](./agent-config-schema.md) — 配置 schema（配合 `src/config/`）
7. [self-observability.md](./self-observability.md) — 自观测（配合 `src/runtime/self_observability.rs`）
8. [agentd-service-deployment.md](./agentd-service-deployment.md) — 后台长期运行方案（设计说明；配合 `src/service/`）
9. [agentd-investigation.md](./agentd-investigation.md) — 一次性调查 `investigate`（题目模型 / 磁盘证据 / 扫描边界 / 命令 seam；配合 `src/investigate*.rs`）
10. [metrics-data-spec.md](./metrics-data-spec.md) — 指标数据规范（草案；配合 `src/telemetry/metrics/`）

> 面向运维的安装/使用/排障手册不在本目录，在 [`../usage/`](../usage/README.md)：
> [agentd-install-and-usage.md](../usage/agentd-install-and-usage.md)（安装与使用手册）、
> [README.md](../usage/README.md)（使用帮助：常见问题处理）。

## 指标采集（配合 `src/telemetry/metrics/`）

- [metrics-inventory.md](./metrics-inventory.md) — **当前采集清单**：主机 / 进程 / 容器 / agent 自观测 / Kafka / MySQL / PostgreSQL / Doris 的指标名、单位、label、周期与条件上报（运行态快照；规范性定义见 `metrics-data-spec.md` §10 与 `wist-metrics::METRIC_SPECS`）
- [metrics-collection-runtime.md](./metrics-collection-runtime.md) — **采集运行时**：统一调度 + `enum Collector` + async/blocking 双执行器（**P0/P0.5 已落地**：主机三域 + Kafka；**P1 已落地**：MySQL / TiDB）
- [key-process-metrics.md](./key-process-metrics.md) — **关键进程指标**（0.36.0 已落地）：采集面 + 单元授权、`unit:`/`exe:`/`port:`/`cmdline:` 签名语法、代表进程与上限、跨平台差异；含 0.35.0 那个编译期开关的归宿
- [mysql-metrics.md](./mysql-metrics.md) — MySQL / TiDB 指标采集：P0 指标子集 / `sqlx` 连接与凭据 / 自探证据层与握手 / 失败表现
- [pg-metrics.md](./pg-metrics.md) — PostgreSQL 指标采集：与 MySQL 共用运行时与凭据规则，只换了 SQL / 握手 / 指标
- [doris-metrics.md](./doris-metrics.md) — Doris 指标采集（P0：BE 存活/容量/tablet）：只从本机 FE 读 `SHOW BACKENDS`，能力边界与凭据
- [metrics-data-spec.md](./metrics-data-spec.md) — 指标数据规范（v1 草案：命名/单位/类型/身份/选择类 label/主机身份 info 指标（`system_host_info`）/常见系统取值/投递语义与决策记录）
- [kafka-sasl-implementation.md](./kafka-sasl-implementation.md) — Kafka 探针的 SASL/TLS 实现交接（协议顺序 / SCRAM 步骤 / 测试清单）
- [metrics-selection-labels.md](./metrics-selection-labels.md) — 选择类 label 的下发与刷新（网关三层来源 / agent 拉取与缓存 / 手工刷新命令面 / 管理面补发入口 P4）
- [metrics-spec-rollout.md](./metrics-spec-rollout.md) — 上述规范的落地计划（工作包 / 分支策略 / 切换策略 / 验收）

## 日志 / telemetry 采集（配合 `src/telemetry/logs/files/`）

- [log-file-input-spec.md](./log-file-input-spec.md) — 文件日志输入规格（checkpoint/tail/rotate）
- [log-file-discovery-incremental-scan.md](./log-file-discovery-incremental-scan.md) — **文件发现：增量扫描与索引持久化**（目录 mtime 发现 + 文件分级追量 + 游标续扫；取代「5 万条目预算漏发现」与「`max_files` 触顶拒新文件」，不依赖目录命名）
- [log-file-discovery-implementation-plan.md](./log-file-discovery-implementation-plan.md) — 上述设计的**实施计划**（P0–P7 批次 / PR 边界 / 差分测试 / 回滚开关）
- [log-source-exporters.md](./log-source-exporters.md) — 定时导出器（`Exporter` 采集来源）设计（journald/smartctl/nft/dmesg…）
- [log-file-state-schema.md](./log-file-state-schema.md) — 文件日志 checkpoint 状态 schema
- [suricata-eve-collection.md](./suricata-eve-collection.md) — 流量镜像与 Suricata `eve.json` 采集（形态/吞吐/容量/控制面落点）
- [macos-agent-uplink-to-warp-parse.md](./macos-agent-uplink-to-warp-parse.md) — macOS P0 采集端到端方案
- [macos-security-audit-log-sources.md](./macos-security-audit-log-sources.md) — macOS 安全/审计日志源清单
- [linux-security-audit-log-sources.md](./linux-security-audit-log-sources.md) — Linux 采集源清单（计算/数据服务器；**未核对**，规则/样本为零）
- [host-ebpf-flow-collection.md](./host-ebpf-flow-collection.md) — 主机流记录（eBPF `FLOW:` 帧）采集：三层契约 / 窗口聚合 / 统计口径 / 选型与基线

> Windows Server v1 相关文档集中在下一节，与核心设计集分开读。

## Windows Server v1

> 现状（2026-12）：v1 范围里的采集面**已全部实现**（P0–P4），Windows 上 `cargo check
> --all-targets` 与全量测试都绿，CI 有专门的 Windows 测试腿与冒烟 job，发布产出
> `x86_64-pc-windows-msvc` 的 zip。跨仓兼容要求以 `compat.json` 与发布说明为准；
> Windows 部署见 [Windows 部署指南](../usage/windows-deployment-guide.md)。

**建议阅读顺序**：先看范围稿知道"做什么、为什么"，再看三份实现/决策记录，最后是跨仓与发布。

| 文档 | 解决什么问题 | 状态 |
|---|---|---|
| [windows-server-v1-scope.md](./windows-server-v1-scope.md) | **主文档**：v1 只交付服务器；采什么（8 个面）、要哪些能力、Windows 侧七条事实语义、原因码、P0–P4 与验收反例、逐阶段进度（§8.6–§8.9） | 范围 + 已实现 |
| [windows-support-assessment.md](./windows-support-assessment.md) | 起点评估：为什么"能编译"≠"能用"、采集技术难点、必须先定的语义。**已被范围稿多处实测更正**（§10），读它是为了理解取舍从哪来 | 历史/评估稿 |
| [windows-account-identity.md](./windows-account-identity.md) | 账号字段用 SID 还是名字/uid；v1 不做 AID/映射/别名/ACL，以及什么条件下再引入 | 决策已定 |
| [windows-event-log-exporter.md](./windows-event-log-exporter.md) | 事件日志怎么采：进程内 EvtApi（不用 `wevtutil`）、`EvtRenderEventValues` vs XML 的取舍与更正、游标=（通道, EventRecordID）与清空/滚动缺口、Security 的五种归因、审计策略体检、附加通道 | 已实现（切片 A–C） |
| [windows-gateway-migration.md](./windows-gateway-migration.md) | 网关仍停在 contracts 0.9.9 与 agentd 0.17.10 的差距：`service` 方向与 `windows` 平台两处闭集要一起动，逐文件行号、合并顺序、验证清单、实测进度 | 待网关侧执行 |
| [windows-av-coexistence.md](./windows-av-coexistence.md) | **与 AV/EDR 共存的产品目标**：我们不做防护，做"防护是否真的有效"——四种守护（活着/实时保护/特征库/排除项基线）与非目标、与 ESET 的共存前提、P0–P3 路线。落点 `host.av.*` | 目标已定 + P0 已实现 |
| [windows-exec-v1-decision.md](./windows-exec-v1-decision.md) | **决策记录**：Windows 执行面（exec）v1 不下发（`current_platform()` 返回 None）；范围里也没有 `process.kill` / `service.restart`；含本次越界实现被 revert 的经过与教训 | 生效 |
| [windows-flow-decision.md](./windows-flow-decision.md) | **决策记录**：Windows 网络流复用 Sysmon 事件（A），不自建 ETW 会话；Sysmon 安装作为安全基线（`host.sysmon.*` + `diagnose` 的 `windows.sysmon`） | 生效 |
| [windows-sysmon-flow-design.md](./windows-sysmon-flow-design.md) | **已实现**（agentd 0.74.0-alpha / contracts 0.24.0 / knowledge 0.24.0 / gateway 0.92.0-alpha）：Sysmon Event ID 3 → `wist.sysmon_flow/v1` 连接事件，`SysmonFlow` 来源、`windows-sysmon-flow` 单元（Feature 包 `windows-flow`） | 2026-12-20 |
| [windows-collection-performance.md](./windows-collection-performance.md) | **实测**：package 探针（1000+ 条）、Appx/HotFix PowerShell、事件日志 500 条读取的耗时与体积（2026-12-20 本机） | 2026-12-20 |
| [windows-file-log-templates.md](./windows-file-log-templates.md) | **候选模板**：Windows 常见文件日志源（IIS/SQL Server/Exchange/Defender/DNS/PowerShell transcript）的 FileGlob 路径与读取参数、路径边界、contract 0.24.2 升级说明 | issue #81（模板未入 knowledge） |
| [windows-capability-after-refactor.md](./windows-capability-after-refactor.md) | **现状分析**：采集正交化 + 调查收敛 7 题后，Windows 采集面的保留情况、事件日志单元的 family/敏感度/保留期、退役题的新入口、缺口与文档债务 | 2026-12-20 |
| [work-endpoint-status.md](./work-endpoint-status.md) | **Windows 办公终端 v1 收口总结**：能力矩阵、14 个提交、验证证据（2275 passed）、六轮 review 的 4 个真缺陷、已知边界、剩余风险、合并顺序、PR 骨架 | 可评审 |
| [work-endpoint-review.md](./work-endpoint-review.md) | **Windows 三面六轮 review**：4 个真缺陷（注册表枚举静默漏采、跨平台编译错误、空结果语义、大小写漏判）+ 6 条补充测试 + 已知边界清单 | 已修完 |
| [work-endpoint-agentd-estimate.md](./work-endpoint-agentd-estimate.md) | **Agentd 办公终端研发估算（自下而上）**：S/W/M/D 四组、逐项「实现/测试/真机」三段人日；MVP 100–120、P1 55–65、全量 165–185 人日；含超支风险项与压缩范围的砍单顺序 | 估算法定口径 |
| [work-endpoint-delivery-plan.md](./work-endpoint-delivery-plan.md) | **办公终端支持计划（开工版）**：8 条开工前决策（D1–D8）、contracts 0.18.0 三仓合批步骤、M0–M6 里程碑与逐项人日（约 95–125 人日）、依赖关键路径、风险登记、DoD、第一周动作 | 开工执行 |
| [work-endpoint-plan.md](./work-endpoint-plan.md) | **工作终端方案（Windows + macOS 办公电脑）**：三张账单、两平台现状对照、MVP/P1/P2 能力集、逐项人日估算（MVP 约 60–75 人日）、阶段计划与关键路径风险（签名/公证、MDM/PPPC、ESET syslog） | 方案稿 |
| [windows-release-checklist.md](../usage/windows-release-checklist.md) | 发布前人工清单：CI 已经证明什么、**证明不了什么**（干净机器 / Server 版本矩阵 / SYSTEM 身份 / SCM 安装 / 签名），以及每次发行的 15 分钟验证步骤 | 随发布执行 |

**一条纪律**（贯穿以上文档）：Windows 上"没实现"必须**显式拒绝并说清平台边界**，
不能返回空集或假装成功——`service print` 的拒绝文案、`audit_policy_off` 与 `no_content`
的分家、`plan_review` 在排队前拒掉平台跑不了的 op，都是这条纪律的具体化。

## 安全基线（Windows Sysmon / Linux audit）

- [endpoint-security-baseline-design.md](./endpoint-security-baseline-design.md) — **方案稿（待评审）**：安全基线 = 配置 + 相关服务的安装与开通；`wist-baseline` 签名包、gateway 下发/激活/回滚/状态、agentd 窄 reconciler（`windows_sysmon`、`linux_audit` recipe），含失败回滚、漂移、验收与估工；对应 issue #95 的边界修订。
- [endpoint-security-baseline-development-plan.md](./endpoint-security-baseline-development-plan.md) — **实施计划（待评审）**：B0–B7 批次、现状代码落点、接口/状态/夹具契约、PR 切分、测试与真机验收矩阵、风险与部署顺序。

## 平台采集能力对比（Linux / Windows，持续维护）

- [platform-collection-capabilities.md](./platform-collection-capabilities.md) — **Linux / Windows 采集能力对比（持续维护）**：发现面、指标、文件/事件日志、流记录、调查/执行、权限前提、已知差距与建议；含代码核对入口与更新约定，代码或知识库平台覆盖变化时同步维护。

## 安全相关共享库（Linux）

- [security-shared-library-collection.md](./security-shared-library-collection.md) — **决策记录 + 已实现**：按代码常量白名单采集安全相关共享库（档 1+2），`ldconfig -p`（已安装）+ `/proc/<pid>/maps`（运行中加载）双来源，复用 `package` 发现面（`kind = library`），版本走 `dpkg`/`rpm` + OpenSSL 横幅兜底，含属性/摘要/unobserved 语义、边界与后续演进。

## 模块对照（src 目录化后）

| 域 | 相关文档 |
|---|---|
| `src/bootstrap` | agentd-state-and-boundaries |
| `src/config` | agent-config-schema |
| `src/exec` | agentd-exec-protocol、agentd-failure-handling、plan-anchor-distribution |
| `src/investigate*` | agentd-investigation |
| `src/runtime` | agentd-architecture、self-observability |
| `src/service` | agentd-service-deployment（设计）＋ `../usage/agentd-install-and-usage`（安装/运维） |
| `src/telemetry` | metrics-data-spec、log-file-input-spec、log-file-discovery-incremental-scan、log-file-discovery-implementation-plan、log-file-state-schema、macos-*、linux-* |

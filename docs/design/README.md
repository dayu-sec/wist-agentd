# wist-agentd 设计文档

wist-agentd（edge daemon）实现时最重要的设计文档。

> **位置约定**：agentd 专属设计文档在本目录维护（crate 就近阅读入口），不在其他位置维护副本。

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

## 平台支持评估

- [windows-support-assessment.md](./windows-support-assessment.md) — **Windows 支持评估（评估稿）**：当前支持边界与证据、为什么"能编译"≠"能用"、采集技术难点（进程身份 / 文件身份 / 端点归属 / 事件日志 / 流量 / 本机指标）、必须先定的五条跨平台事实语义、分阶段计划与验收反例
- [windows-server-v1-scope.md](./windows-server-v1-scope.md) — **Windows Server v1 采集范围与能力清单（范围稿）**：v1 只交付服务器；采什么（资产 / 卷与容量 / 网络库存 / 主机指标 / 事件日志 / 审计基线 / 进程与服务 / 端点 / 软件补丁）、要哪些能力（OS 权限、客户侧前提、产品能力位三组）、Windows 侧七条事实语义（含 SID 与 svchost）、事件日志 exporter 要点、新增原因码、P0–P4 与验收反例；含对评估稿的实测更正
- [windows-account-identity.md](./windows-account-identity.md) — **账号字段决策记录（SID）**：为什么用 SID 而不是名字/uid、v1 不做什么（AID / 映射 / 别名 / ACL）、什么条件下再引入 AID
- [windows-event-log-exporter.md](./windows-event-log-exporter.md) — **Windows 事件日志 exporter 设计**：为什么用进程内 EvtApi 而不是 `wevtutil`、记录字段与 `EvtRenderEventValues` 的对应、游标 =（通道, EventRecordID）与清空/滚动的缺口判定、Security 的三种"空"、审计基线体检、分片 A–D 与测试计划
- [windows-gateway-migration.md](./windows-gateway-migration.md) — **网关侧 Migration 清单**：网关仍停在 contracts 0.9.9（agentd 0.17.10），`service`/`windows` 两处闭集要一起动；含逐文件行号、合并顺序与验证清单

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

# 端点安全基线实施计划（开发方案）

> **对应设计**：[`endpoint-security-baseline-design.md`](./endpoint-security-baseline-design.md)（方案稿）
> **状态**：实施计划（待评审）；**B0、B1、B2 已完成（2026-12-30），B3 已完成（2026-12-31）**，B4 起待开始
> **关联 issue**：[dayu-sec/wist-agentd#95](https://github.com/dayu-sec/wist-agentd/issues/95)、#93、#92
> **原则**：一个批次一个 PR，可独立合并与回滚；默认不生效（没有激活基线时 agent 不做任何系统改动）；
> 行为切换靠“激活基线”，不靠大爆炸替换。

## 进度

| 批次 | 状态 | 说明 |
|---|---|---|
| B0 | ✅ 已完成（2026-12-30） | 决策 D1–D11 已记入设计文档 §14；契约与 golden 夹具冻结；旧决策文档已修订 |
| B1 | ✅ 已完成（2026-12-30） | `wist-baseline` 仓库、首批内容/清单/校验/打包脚本/CI 与签名包；已发布 `v0.1.0-alpha`（`.tar.gz`/`.sha256`/`.sig`），并在本地运行栈激活验证 |
| B2 | ✅ 已完成（2026-12-30） | Gateway：验签/包管理/激活回滚、`0062_baseline.sql` 迁移与存储、管理面 + 环回端点；单测/接口测试通过 |
| B3 | ✅ 已完成（2026-12-31） | Gateway：agent 面 `poll/content/report` + 管理面状态视图；单测/接口测试通过 |
| B4 | 未开始 | agentd：security_baseline 框架（client / state / recipe trait / 后台 worker） |
| B5 | 未开始 | agentd：`windows_sysmon` recipe（安装 + 配置 + 开通） |
| B6 | 未开始 | agentd：`linux_audit` recipe（安装 + 规则 + 开通） |
| B7 | 未开始 | 真机验收、运维文档、发布收口 |

> 推荐顺序：B0 →（B1 ∥ B2）→ B3 → B4 →（B5 ∥ B6）→ B7。
> B4 可在 B3 完成前先用 golden 夹具/mock server 开发；B5 与 B6 在 B4 完成后并行。

---

## 0. 现状代码落点（改动前先认门）

| 设计概念 | 现有落点 | 说明 |
|---|---|---|
| 知识库包管理（录入 ≠ 激活 + 回滚 + 环回） | `wist-gateway/src/app/knowledge.rs`、`api/knowledge_ops.rs`、`api/knowledge_package.rs`、`api/mod.rs` | baseline 包管理直接照此模式实现 |
| 包签名验签 | `wist-gateway/src/infra/ed25519.rs::verify_ed25519`、`infra/config.rs::knowledge_signing_public_key*`、`app/knowledge.rs::read_signature/verify` | 抽取/复用 PEM 读取与验签；baseline 强制验签 |
| 独立内容下发（可借鉴的最小形态） | `wist-agentd/src/control/weak_password_dictionary.rs`、`wist-gateway/src/api/weak_password_dictionary.rs` | `:poll` + 本地内容寻址缓存 + `known_sha` 判新旧 + 旧网关 404 fail-safe |
| 知识库模式表轮询 | `wist-agentd/src/control/pattern_table.rs`、`runtime/daemon.rs`（`refresh_pattern_tables`、`DISCOVERY_POLICY_FETCH_MIN_INTERVAL`） | 低频轮询、失败沿用缓存、本机复核 |
| agent 面路由表 + 路由测试 | `wist-gateway/src/api/agent_api/v1.rs`、`api/agent_api/mod.rs`（`v1_is_wired_in_the_version_table`） | 新端点必须加进 v1 列表与测试清单 |
| agent 身份认证 | `wist-gateway/src/api/agent_ops.rs::authenticate_agent`、`api/weak_password_dictionary.rs::poll_*` | 请求体带 `agent_id` / `instance_id`，身份由 mTLS 证书验明 |
| gateway 存储 | `wist-gateway/src/infra/store.rs`（trait）、`infra/sqlite_store.rs`、`migrations/sqlite/00NN_*.sql`（最新 0061） | 新增 `0062_baseline.sql`，additive migration |
| gateway 状态目录 | `wist-gateway/src/infra/config.rs`（`knowledge_dir` / `weak_password_dictionary_dir` 同类方法） | 新增 baseline 目录派生方法 |
| agentd 控制面 HTTP 客户端 | `agentd/src/control/enrollment.rs::enrollment_http_client` | 复用连接池与 mTLS 配置 |
| agentd 原子写/状态 | `agentd/src/fs_async.rs::write_json_atomic_async`、`wist-shared::fs`、`state_store/` 现有模式 | 新 state 文件沿用原子写 |
| Sysmon 只读检测 | `agentd/src/discovery/sysmon_windows.rs::detect` / `SysmonFacts`（`#[cfg(windows)]`） | recipe 前置检查与结果校验直接复用；必要时增加只读 helper |
| Windows 进程/命令 | `agentd/src/discovery/win_cmd.rs::run_with_timeout`（仅 stdout、需缓存语义） | baseline 需要 exit code + stderr + 进程组清理，另建 `security_baseline/process.rs`，不复用 `win_cmd` |
| Windows ACL | `agentd/src/win_acl.rs::{restrict_dir, restrict_file}` | 受管配置/暂存目录收紧 |
| Windows 第三方签名校验 | 当前无；`Cargo.toml` `windows-sys` features 未含 WinTrust | 新增 `Win32_Security_WinTrust`（按编译需求），B0/B5 先 spike |
| Linux systemd 判定 | `agentd/src/service/mod.rs::systemd_running` | recipe 前置与开通校验复用 |
| Linux 包/os 信息 | `agentd/src/discovery/package_linux.rs`（`/etc/os-release`、dpkg/rpm） | 发行版家族判定可复用其解析 |
| Linux 审计采集 | 知识库 `linux-audit-log`（`path_exists:/var/log/audit/audit.log`）、`agentd/src/telemetry/exporters.rs`（`auditd-execve`） | 基线只开通；采集授权/配置不变 |
| 审计日志读反馈环 | `agentd/docs/design/log-file-input-spec.md` §356、`telemetry/logs/files/file_handles.rs` | 规则校验必须禁止监视 `audit.log` |
| agentd 模块注册 | `agentd/src/lib.rs` | 新增 `security_baseline` 模块 |
| 既有 golden 夹具 | `wist-gateway/tests/fixtures/weak_password_dictionary_response_v1.json`、`wist-agentd/tests/fixtures/attestation_keys_response_v1.json` | baseline DTO 两侧各持一份，用 schema 常量 + 夹具对齐 |

**明确不改的部分**：`wist-contracts` / `wist-api` / `wist-validate` v1 不改（DTO 在 gateway 与 agentd 各持一份，
与 `weak-password-dictionary` / `knowledge-tables` 先例一致）；`wist-knowledge` 不加入基线内容；
`wist-agentd` 的通用 `exec` opcode 与 `wist-exec` 不新增基线动作。

---

## 1. 批次总览

| 批次 | 内容 | 行为变化 | 依赖 | 体量 |
|---|---|---|---|---|
| **B0** | 决策收口 + manifest/DTO/状态 schema 冻结 + 旧决策文档修订 | 无代码行为 | — | S |
| **B1** | `wist-baseline` 仓库、首批制品（Sysmon 安装包/配置、audit 规则）、打包签名脚本与 CI | 无（制品未下发） | B0 | M |
| **B2** | gateway：`baseline` 配置/验签、包解析存储、SQLite 迁移、管理面 + 环回端点 | 无（不激活不生效） | B0、B1（清单格式） | L |
| **B3** | gateway：agent 面 `poll/content/report` + 管理面状态视图 | 无（旧 agent 不调） | B2 | M |
| **B4** | agentd：框架（client、内容缓存/备份/pending、状态机、recipe trait、后台 worker、fake recipe 测试） | 仅轮询空表/上报；不改系统 | B0（契约） | L |
| **B5** | agentd：`windows_sysmon` recipe（安装/配置/开通/回滚/漂移 + 真机） | 仅激活且匹配 Windows 时生效 | B4 | L |
| **B6** | agentd：`linux_audit` recipe（安装/规则/开通/回滚/漂移 + 真机） | 仅激活且匹配 Linux 时生效 | B4 | L |
| **B7** | 真机验收记录、运维/能力文档、发布与部署顺序收口 | 无 | B3–B6 | S |

---

## 2. B0 — 决策收口与契约冻结

**目标**：把会影响数据格式和真机实现的决策先定下来，并遵循“改代码前先改文档”。

### 必须收口的决策（结论已记入设计文档 §14）

- D1 Sysmon 安装包来源与许可：**不随包再分发**（EULA 禁止），`installer` 用 `source = vendor` 锁定官方 URL/摘要；
- D2 Linux 支持范围：Debian/Ubuntu + RHEL 家族；允许固定包管理器命令访问仓库；离线预装 auditd；
- D3 审计规则与不可变：禁止 `-D` / `-e` / 监视 `audit.log`；不在受管规则里写 `-e 2`；
- D4 Sysmon 安装命令语义：v1 仅缺失安装，`sysmon64.exe -accepteula -i <固定配置>`；完整语义 B5 真机 spike；
- D5 Linux 服务开通：v1 要求 systemd，`augenrules --load` + `systemctl enable --now auditd`；
- D6–D11（`auditd.conf` 只读校验、安装失败不自动清理、激活范围、停用语义、无 compat.json、版本口径）
  均已按设计文档 §14 定稿。

B0 处理方式：按上表定稿（不再留待评审）；真机 spike（D4/D5）在 B5/B6 开头执行，结果如需修正只影响
reason/文档，不改 DTO 与 manifest schema。

### 改动

| 位置 | 动作 |
|---|---|
| `docs/design/windows-sysmon-flow-design.md` §7/§8 | 修订“基线只做检测、不安装/配置”为“安装与配置由安全基线承担”（决策先行） |
| `docs/design/windows-flow-decision.md` §5 | 同步边界修订 |
| 本文与设计文档 | 冻结 `baseline.json` v1、`:poll`/`:content`/`:report` 的字段、状态与原因码闭集、大小上限 |
| golden 夹具（骨架） | `wist-gateway/tests/fixtures/baseline_poll_response_v1.json`、`baseline_report_v1.json`，`wist-agentd/tests/fixtures/` 同名镜像（B3/B4 填充实际值） |
| 设计文档 §14 | 记录已决结论 |

### 冻结项（实现以此为准）

**常量/端点**

| 项 | 值 |
|---|---|
| poll 端点 | `POST /api/v1/agent/baselines:poll` |
| content 端点 | `POST /api/v1/agent/baselines:content` |
| report 端点 | `POST /api/v1/agent/baselines:report` |
| 环回端点 | `POST /api/v1/gateway/baseline-package` |
| poll kind | `baseline_poll` |
| content kind | `baseline_content` |
| report kind | `baseline_report` |
| 响应 schema | `wist.agent_baselines/v1` |
| 本地状态 schema | `wist.baseline_state/v1` |

**大小上限（网关与 agentd 双重校验）**

| 项 | 上限 |
|---|---|
| XML 配置 artifact（`role=config`） | 512 KiB |
| 规则 artifact（`role=rules`） | 256 KiB |
| 安装包 artifact（`role=installer`） | 32 MiB |
| 单次 report 请求体 | 64 KiB |
| 单次 poll 返回 baseline 数 | 16 |

**校验项归属**：Sysmon 的必需事件集、Linux 审计规则的必需 key 与禁用规则都是
**agentd recipe 代码常量**，不随服务端 manifest 下发（避免服务端放宽校验）；manifest 只提供
`recipe`、`artifacts[role,path,sha256,size]`、`requires` 等数据。

### 验收

- 设计文档与两份旧决策文档不再矛盾；
- 夹具骨架能描述一次完整 poll / report 往返；
- 真机 spike 记录（Sysmon 命令行为、auditd 行为）落入设计文档或本文附录。

---

## 3. B1 — `wist-baseline` 仓库与首批制品

**目标**：产出可验签、可复现的 baseline 包，供 gateway 导入。

### 改动（新仓库 `wist-baseline`）

| 文件 | 内容 |
|---|---|
| `baseline.json` | v1 清单：`package_version = 0.1.0-alpha`；`windows.sysmon`（installer vendor + config package）、`linux.audit`（rules package） |
| `windows/sysmon/sysmon.lock.json` | Sysmon 15.31 官方来源锁定：URL、zip sha256/size、可执行文件 sha256、EULA 摘要；**不含二进制** |
| `windows/sysmon/sysmonconfig.xml` | 安全基线配置：覆盖 `ProcessCreate` / `NetworkConnect` / `FileCreate` / `FileDelete`（Event ID 1/3/11/23） |
| `linux/audit/95-wist-baseline.rules` | 最小必要审计规则（账号/权限文件 watch + 64 位 execve；key `wist_identity`/`wist_exec`）；**无 `-D`、无 `-e`、不监视 `/var/log/audit/audit.log`** |
| `keys/baseline-signing.pub.pem` | baseline 签名公钥（与 knowledge 密钥分离；初始化阶段密钥，生产可依脚本轮换） |
| `scripts/package.sh` | 生成 `wist-baseline-<version>.tar.gz`、`.sha256`、`.sig`（Ed25519，与 knowledge 包同口径） |
| `scripts/check_manifest.py` | 校验 manifest schema/版本、package 文件 sha256/size、vendor 与 lock 一致、XML/规则内容静态校验 |
| `scripts/gen-signing-key.sh` | 生成 Ed25519 密钥对（私钥进 CI secret `BASELINE_SIGNING_KEY`） |
| `version.txt`、`CHANGELOG.md`、`README.md`、`_gal/`、`.github/workflows/{ci,release}.yml` | 版本、文档、打包/发布与签名校验 |

### 关键约束

- 不携带 Sysmon 二进制（EULA 禁止再分发）；`source = vendor` 仅允许官方 URL 且与 lock 一致；
- 安装包二进制不进入 `wist-knowledge`；
- 签名私钥只在发布侧，网关只持公钥；
- manifest 内 `path` 只能是相对路径，禁止 `..`、绝对路径、重复条目。

### 测试与验收

- CI 可打印清单校验与打包 dry-run，并实际打出未签名包供检查；
- `baseline.json` 校验脚本通过；篡改任意文件后摘要检查失败；
- 本地产出 `wist-baseline-0.1.0-alpha.tar.gz` + `.sha256` + `.sig`，可用仓内公钥验签；
- 该包可在 B2 导入测试。

### 回滚

仓库独立；不发布/不导入即无影响。

---

## 4. B2 — Gateway：包管理、验签、存储、管理面

**目标**：网关能安全导入/激活/回滚 baseline 包，并在管理面查看；暂无 agent 面端点。

### 改动

| 文件 | 动作 |
|---|---|
| `wist-gateway/migrations/sqlite/0062_baseline.sql` | 新增表：`baseline_package`、`baseline_active`、`baseline_activation`、`agent_baseline_status`、`agent_baseline_event`（字段与 `knowledge_*` 对齐：package_id、sha256、manifest_json、cached_path、created_by/at、generation、activated_by/at、reason；状态表按 `(agent_id, baseline_id)` 主键，含 `steps_json`/`observed_json`/`state`/`reason`/`tool_version`/`applied_at`/`observed_at`/`backup_ref`） |
| `wist-gateway/migrations/sqlite/0063_baseline_trust_anchor.sql` | 新增 `baseline_trust_anchor` 单例表：验签公钥（Ed25519 SPKI PEM）、指纹、来源（admin/center）、来源留痕、录入人/时间 |
| `wist-gateway/src/infra/store.rs` | 新增 `StoredBaselinePackage` / `BaselineActivation` / `StoredBaselineTrustAnchor` / `StoredBaselineStatus` / `StoredBaselineEvent` 与 trait 方法：upsert/get/list package、active 指针读写（带 generation 递增）、activation 历史、trust anchor 读写、status upsert/list、event append/list |
| `wist-gateway/src/infra/sqlite_store.rs` | 实现上述方法 + migration 测试（参照 knowledge migration 测试） |
| `wist-gateway/src/infra/config.rs` | 新增 `[baseline]` 段：`allow_vendor_installer_fetch`（默认 `false`）；新增 `baseline_dir()` / `baseline_package_dir(id)` 派生方法；验签公钥**不落配置文件**（由管理面录入或中心同步），未录入时允许启动、导入返回 `baseline_signing_key_missing` |
| `wist-gateway/src/app/baseline.rs`（新） | manifest 严格解析（`deny_unknown_fields`）、recipe/role/platform 闭集校验、artifact source（package/vendor）校验、路径校验、artifact 大小与 sha256 校验、Ed25519 验签（对包 sha256 原文）、包解包到状态目录、content 按 sha256 存储/读取（vendor installer 由 `allow_vendor_installer_fetch` 控制是否按固定官方 URL 拉取并校验入库）、生效指针/激活/回滚/留痕、管理面视图组装 |
| `wist-gateway/src/app/mod.rs` | `pub mod baseline;` |
| `wist-gateway/src/api/baseline_ops.rs`（新） | 管理面：`POST/GET /api/v1/admin/baselines/packages`、`GET …/packages/{id}`、`POST …/packages/{id}/activate`、`GET /api/v1/admin/baselines`、`GET/POST /api/v1/admin/baselines/trust-anchor`（公钥录入/轮换）；admin bearer 鉴权，DEFAULT_ACTOR 与 knowledge 同口径 |
| `wist-gateway/src/api/baseline_package.rs`（新） | 环回 `POST /api/v1/gateway/baseline-package`（loopback-only，请求 `{source, sha256, activate?, requested_by?}`）与 `POST /api/v1/gateway/baseline-trust-anchor`（中心同步验签公钥），与 `knowledge_package.rs` 同内核 |
| `wist-gateway/src/api/mod.rs` | 注册 `baseline_ops` 管理路由与 `baseline_package` 环回路由（注意 `NOTE(hand-added)` 注释） |
| `wist-gateway/src/api/codes.rs` | 新错误码：签名缺失/无效、信任锚无效、manifest 非法、sha 不符、artifact 越界、包不存在、未激活等 |
| `wist-gateway/src/api/tests.rs` | 测试：信任锚管理面录入 / 中心环回同步；有效签名包导入；未录入公钥拒绝；签名被篡改拒绝；sha256 不符拒绝；manifest 含 `..`/未知 recipe/超限拒绝；vendor URL 非官方/lock 不一致拒绝；`allow_vendor_installer_fetch=false` 不下载；激活/回滚与留痕；环回端点仅 loopback 可入；状态迁移测试 |

### 关键点

- 内容存储：`<baseline_dir>/packages/<package_id>/` 保存包与 manifest；
  `<baseline_dir>/content/<sha256>` 保存解出的 artifact（内容寻址，B3 供下载）。
- 网关状态目录派生方法集中放 `infra/config.rs`，不要在 handler 里拼路径。
- 录入 ≠ 生效；激活指针是包级（与 knowledge 一致）；`activate` 支持同一端点做回滚。
- 验签公钥（信任锚）属于发布侧（`wist-baseline` 仓），不进网关配置文件：管理面录入或中心经
  gwlinkd 同步；轮换即覆盖单例行，历史包用 `signed_by` 记录当时指纹。
- 所有响应与日志不得输出签名私钥/敏感路径细节（沿用现有日志口径）。

### 验收

- 使用 B1 的签名包完成导入 → 查看 → 激活 → 回滚；
- 所有篡改用例被拒且有明确错误码；
- `cargo test`（gateway）绿，migration 测试覆盖新表。

### 回滚

新表 additive、端点未接入 agent；不激活基线则无任何运行影响。

---

## 5. B3 — Gateway：agent 面端点与状态视图

**目标**：agentd 可以轮询、按 sha 拉内容、上报状态；管理面可查看机队覆盖与漂移。

### 改动

| 文件 | 动作 |
|---|---|
| `wist-gateway/src/api/agent_baselines.rs`（新） | 三个 handler + DTO（见 §10 契约） |
| `wist-gateway/src/api/agent_api/v1.rs` | 注册 `/baselines:poll`、`/baselines:content`、`/baselines:report` |
| `wist-gateway/src/api/agent_api/mod.rs` | 路由存在性测试清单加入三个路径 |
| `wist-gateway/src/api/codes.rs` | agent 面错误码：`INVALID_BASELINE_POLL/CONTENT/REPORT`、`BASELINE_CONTENT_NOT_FOUND` 等（命名按现有 codes 风格） |
| `wist-gateway/src/api/baseline_ops.rs` | 增加 `GET /api/v1/admin/baselines/status`（按 baseline_id/state 过滤，返回每 agent 最新状态、分步结果、陈旧标记） |
| `wist-gateway/src/api/tests.rs` | 测试：无生效包返回空列表；按 platform 过滤；content 命中/不存在/未认证；二进制响应头与字节一致；report 校验/upsert/状态变化写事件/过大拒绝；旧路由兼容 |
| `wist-gateway/tests/fixtures/baseline_poll_response_v1.json` 等 | 定型 golden 夹具（与 agentd 镜像） |

### 行为细节

- **poll**：`authenticate_agent` 验明身份；校验 `api_version` / `kind`；按请求 `platform` 返回生效包内匹配条目；
  只返回元数据（不内联正文）；
- **content**：`authenticate_agent`；请求 `{api_version, kind, agent_id, instance_id, sha256}`；
  在 content store 按 sha 命中即返回（不要求是该 baseline 当前指针——避免激活切换竞态），
  响应 `Content-Type: application/octet-stream`、`X-Baseline-Sha256`、`Content-Length`；
  未命中返回 JSON 错误（404 语义码）；
- **report**：`authenticate_agent`；请求体上限 64 KiB；校验 baseline_id / state / reason 闭集与
  steps 结构；upsert 最新状态；仅状态或摘要变化时写 event；返回 ack；
- **旧网关/新 agentd**：agentd 收到 404 时按 fail-safe 处理（见 B4）。

### 验收

- 用 `curl`/集成测试走通 `poll → content → report`；
- 夹具与实现一致；agentd 侧可据此写 mock 测试；
- 管理面状态视图能看到每个 agent 的最新状态与最近漂移/失败事件。

### 回滚

端点 additive；旧 agentd 不调用；新 agentd 对旧网关 404 自动退避。

---

## 6. B4 — agentd：security_baseline 框架

**目标**：建立与平台无关的 baseline 框架（轮询、内容缓存、状态机、recipe 抽象、后台 worker），
用 fake recipe 验证全流程；真实 recipe 在 B5/B6 接入。

### 模块

```text
wist-agentd/src/security_baseline/
  mod.rs           # 对外类型、reconcile 状态机、worker 入口/spawn
  client.rs        # poll / content / report（mTLS 复用 enrollment_http_client）
  state.rs         # current.json / pending.json / content 缓存 / backups 原子读写
  validate.rs      # XML 校验（roxmltree）；audit rules 文本校验（B6 用）
  process.rs       # 固定命令执行：argv 数组、无 shell、超时、exit code+stderr、进程组清理
  recipes/
    mod.rs         # BaselineRecipe / SystemOps trait、RecipeStep 结果类型
    fake.rs        # 仅测试用 fake recipe
```

| 文件 | 动作 |
|---|---|
| `wist-agentd/src/lib.rs` | `pub(crate) mod security_baseline;` |
| `wist-agentd/Cargo.toml` | 新增 `roxmltree`（纯 Rust、禁 DTD、无 C 依赖）；确认 `wist-artifact` 的摘要函数可用；如后续 real recipe 需要则补 `windows-sys` WinTrust feature（B5 加） |
| `src/security_baseline/mod.rs` | poll 响应解析（宽容追加字段）；按 recipe 过滤平台；逐条目串行 reconcile；report 去重/节流（状态变化立即报，稳定态按周期心跳）；启动 pending 恢复 |
| `src/security_baseline/client.rs` | 三端点请求/响应 DTO、超时（poll 5s、content 60s 流式校验、report 5s）、404 → `unavailable` 且不修改系统；响应大小上限 |
| `src/security_baseline/state.rs` | `current.json`、`pending.json`、`content/<sha256>`、`backups/<baseline_id>/<ts>-<sha>`；临时文件 + fsync + rename；文件锁（单 worker 串行，防重复执行）；权限/ACL（Windows 复用 `win_acl`，Linux 0600/0700） |
| `src/security_baseline/validate.rs` | XML：大小上限、禁 `DOCTYPE`/`ENTITY`、良构、根元素与必需事件名；规则文本：逐行校验（B6 实现在此） |
| `src/security_baseline/process.rs` | `run_fixed(program_candidates, args, timeout, env)`：固定 argv、不经过 shell、捕获 exit code/stdout/stderr（截断）、超时 kill 进程组；返回结构化 `CommandOutcome` 供原因码映射 |
| `src/security_baseline/recipes/mod.rs` | trait（见下）+ 测试友好的 `SystemOps` seam（文件/命令/服务检测可替换） |
| `src/runtime/daemon.rs` | 启动 resident worker（`tokio::spawn`）；**不得阻塞 3s 主 tick**（安装/命令执行走 `spawn_blocking`）；主循环退出/停止时通过取消信号关停 worker 并等待落盘 |
| `tests/fixtures/` | baseline poll/report golden 夹具（与 gateway 镜像） |

### Recipe trait（建议形状）

```rust
pub(crate) enum StepOutcome {
    Ok { detail: String },
    Skipped { reason: String },
    Failed { reason: String, detail: String },
}

pub(crate) trait BaselineRecipe: Send + Sync {
    fn baseline_id(&self) -> &'static str;   // "windows.sysmon" / "linux.audit"
    fn recipe(&self) -> &'static str;        // "windows_sysmon" / "linux_audit"
    fn platform(&self) -> &'static str;      // "windows" / "linux"
    fn precheck(&self, ctx: &ReconcileCtx) -> PrecheckResult;
    fn install(&self, ctx: &ReconcileCtx) -> StepOutcome;
    fn configure(&self, ctx: &ReconcileCtx, artifact: &Artifact) -> StepOutcome;
    fn enable(&self, ctx: &ReconcileCtx) -> StepOutcome;
    fn observe(&self, ctx: &ReconcileCtx) -> Observation;
    fn rollback(&self, ctx: &ReconcileCtx) -> StepOutcome;
}
```

- 平台不匹配的 recipe 编译为 stub（返回 `unsupported_install`），保证 Linux/macOS/Windows 均可编译；
- 所有系统改动只在 recipe 内，通过固定常量路径/命令实现；`SystemOps` 仅用于测试替换与进程隔离。

### worker 调度

- 启动时立即一次 poll，之后每 5 分钟（可复用 `DISCOVERY_POLICY_FETCH_MIN_INTERVAL` 量级常量）；
- 轮询成功后按需拉取 artifact、reconcile；状态变化立即 report，稳定态按心跳（如 10 分钟）；
- 单 worker 串行；异常不 panic，记录日志并进入下次重试退避；
- 与 daemon 采集/上报链路解耦（独立 task + 独立 HTTP 客户端复用池）。

### 测试

- 状态机单测：`not_installed → installed → configured → enabled → in_sync`、drift → 收敛、
  failure → rollback、`pending.json` 崩溃恢复（fake recipe + fake fs/ops）；
- client 测试：本地 mock HTTP 服务器（参考 daemon 测试模式）验证 poll 解析、content sha 校验失败、
  大小超限、旧网关 404、report 节流；
- golden 夹具双向一致测试（两侧各自断言 JSON 字段）；
- 全平台 `cargo test` 绿；无真实系统改动（fake recipe 只写临时 state 目录）。

### 验收

- 用一个 fake recipe（`baseline_id = "test.fake"` 仅在测试代码）跑通完整
  poll → content → validate → apply → report → drift → rollback；
- 未激活任何基线（poll 返回空）时 agent 只发 poll，无系统操作；
- 服务停止/重启不丢 `current.json`/`pending.json` 语义。

### 回滚

代码增量默认空跑；没有匹配的真实 recipe 时不会改动系统。

---

## 7. B5 — agentd：`windows_sysmon` recipe

**目标**：在 Windows 上完成 Sysmon 的安装、配置应用、服务/通道开通、回滚与漂移收敛。

### 改动

| 文件 | 动作 |
|---|---|
| `src/security_baseline/recipes/windows_sysmon.rs` | 平台无关逻辑：状态机步骤、校验、reason 映射、报告组装；`#[cfg(windows)]` 调用 Win 实现 |
| `src/security_baseline/recipes/windows_sysmon_win.rs`（或同文件 cfg 模块） | Windows 实现：检测（复用 `discovery/sysmon_windows::detect` 并补必要只读 helper：服务 exe 路径/版本）、Authenticode 校验、zip 解包、固定命令执行、服务/通道校验 |
| `src/discovery/sysmon_windows.rs` | 必要时增加只读 helper（如暴露 `executable_path`/`Facts` 访问、读取 Sysmon 文件版本）；不改 `host.sysmon.*` 既有语义 |
| `wist-agentd/Cargo.toml` | `windows-sys` 增加 WinTrust/加密所需 feature（按编译最小集添加：如 `Win32_Security_WinTrust`） |
| `src/win_acl.rs` | 复用 `restrict_dir`/`restrict_file` 收紧 `%ProgramData%\Wist\Baseline\...` 与 staging 目录 |
| 测试 | 单测（fake ops）+ `#[cfg(windows)] #[ignore]` 真机测试 |

### 步骤与常量

- **固定路径**（代码常量，不取服务端）：
  - 受管配置：`%ProgramData%\Wist\Baseline\windows.sysmon\sysmonconfig.xml`
  - 暂存：`%ProgramData%\Wist\Baseline\windows.sysmon\staging\<sha>\`
- **前置**：Windows + LocalSystem/管理员；`sysmon_windows::detect()`；
  - 未安装 + 有 `installer` artifact → 进入安装；
  - 已安装 → `install = skipped`；版本 < `requires.min_version` → `dependency_unsatisfied`；
  - 不认识的安装（自定义服务名/路径不可信/重解析点）→ `unsupported_install`。
- **安装**：
  1. 拉取 installer（B4 client）→ 校验大小/sha256；
  2. **Authenticode 校验**：`WinVerifyTrust` 校验签名有效，并校验签名发布者为 Microsoft（按 B0 spike 结论实现）；
  3. 解压 zip（`zip` crate；拒绝 `..`/绝对路径/链接/超限文件）；定位 `sysmon64.exe`（或 `sysmon.exe`），再次校验 sha256；
  4. 固定命令 `sysmon64.exe -accepteula -i <受管配置路径>`（argv 常量、60s 超时）；
     失败原因区分 exit code/timeout；记录 `install_partial` 残留状态。
- **配置**：
  - 校验 XML：大小、禁 DTD/ENTITY、良构、根元素 `Sysmon`、必需事件常量（`ProcessCreate`、`NetworkConnect`、`FileCreate`、`FileDelete`）；
  - 备份 → 原子替换 → 固定 `sysmon64.exe -c <受管路径>`；
  - 失败回滚：恢复旧文件；有上一版记录则用上一版再 `-c`；无上一版标 `prior_unmanaged`。
- **开通**：校验 `Sysmon64` running、启动类型、`SysmonDrv` 存在、通道 enabled；
  服务被停止/禁用时按固定服务控制 API/命令恢复（实现前真机验证选型）。
- **漂移**：配置摘要变化、服务停止、通道被禁、组件被卸载 → `drifted` 后收敛；
  可选的持久化配置指纹读取失败时标 `effective_unobserved`。
- **停用**：不卸载 Sysmon，只报 `not_managed`。

### 测试与真机验收（需管理员）

- 单测：XML 校验、zip 路径穿越拒绝、命令 argv 构造、状态机/回滚/漂移（fake ops）、report 形状；
- `#[ignore]` 真机用例（环境变量提供安装包路径，避免把大二进制入库）：
  - 空机安装并应用配置 → `Sysmon64` running、通道 enabled、实际产生 Event ID 3/11/23（可用本机触发文件/网络操作验证）；
  - 恶意/非法 XML 应用失败并回滚；
  - 手动改受管配置 → 漂移检测并恢复；
  - 已安装场景 `install=skipped`；
  - 非管理员 → `permission_denied`。
- 真机结果写入 `docs/usage/windows-acceptance-record.md` 或 B7 验收记录。

---

## 8. B6 — agentd：`linux_audit` recipe

**目标**：在 Linux 上完成 auditd 安装、受管规则写入/加载、服务开通、回滚与漂移收敛。

### 改动

| 文件 | 动作 |
|---|---|
| `src/security_baseline/recipes/linux_audit.rs` | 平台无关逻辑：前置、规则校验、步骤编排、reason 映射、报告；`#[cfg(target_os = "linux")]` 调用 Linux ops |
| `src/security_baseline/recipes/linux_audit_linux.rs` | Linux 实现：发行版/包管理器探测、apt/dnf/yum 固定命令、`augenrules`/`auditctl`/`systemctl` 固定调用与输出解析、`auditd.conf` 只读校验 |
| `src/security_baseline/validate.rs` | 审计规则校验：大小/UTF-8/行白名单、禁 `-D` 与 `-e`、禁监视 `audit.log`、必需 key 常量 |
| 测试 | 单测（解析器/规则校验/fake ops）+ `#[cfg(target_os = "linux")] #[ignore]` 真机测试 |

### 步骤与常量

- **固定路径**（代码常量）：
  - 受管规则：`/etc/audit/rules.d/95-wist-baseline.rules`
  - 读取 `auditd.conf`：`/etc/audit/auditd.conf`（只读）
  - 日志路径校验：`/var/log/audit/audit.log`
- **前置**：Linux + root；非容器；systemd 可判定（复用 `service::systemd_running`）；
  发行版家族支持（Debian 家族 apt-get / RHEL 家族 dnf|yum），否则 `unsupported_install`。
- **安装**：缺 `auditctl`/`augenrules`/`auditd` 时，固定命令：
  - `/usr/bin/apt-get install -y --no-install-recommends auditd`（`DEBIAN_FRONTEND=noninteractive`）
  - `/usr/bin/dnf install -y audit` 或 `/usr/bin/yum install -y audit`
  - 固定 timeout（如 300s），区分 `package_manager_missing` / `package_repo_unreachable` /
    `package_manager_busy` / 超时；不修改 repo 配置；不改 `auditd.conf`。
- **配置**：
  - 校验规则文本（见上）；备份旧受管文件；root-only 权限 + 原子写；
  - 只读检查 `auditd.conf` 的 `log_file`，不符报 `audit_log_path_mismatch`；
  - 不覆盖/删除其它 `rules.d/*.rules`。
- **开通**：
  1. 固定 `augenrules --load`；失败区分语法/不可变（`audit_immutable_reboot_required`）/其他；
  2. `systemctl enable --now auditd`（固定候选路径）；
  3. 校验 `auditctl -l` 含 recipe 必需 key 常量、`auditctl -s` 的 `enabled` 为 1/2、`auditd` active；
  4. 需要重启 → `pending_reboot`，不重启。
- **回滚**：恢复上一份受管规则（或删除新建文件）并重新 `augenrules --load`；恢复记录的服务 active 状态；
  不自动卸载 auditd 包。
- **漂移**：规则文件摘要变化、服务停止、key 未加载、`enabled=0`、包被卸载 → `drifted` 后收敛。
- **采集联动验收**：开通后 `/var/log/audit/audit.log` 出现，`linux-audit-log` 单元门控满足
  （采集仍需 WorkGrant）；`ausearch` 可用。

### 测试与真机验收（需 root）

- 单测：规则校验（`-D`、`-e 2`、监视 audit.log、超长、缺 key）、`auditctl -s/-l` 输出解析、
  `/etc/os-release` 家族判定、状态机/回滚/漂移（fake ops）；
- `#[ignore]` 真机用例（要求 `WIST_BASELINE_AUDIT_REAL_TEST=1` 且在测试前保存/恢复原规则与 auditd 状态）：
  - Ubuntu（Debian 家族）与 RHEL/CentOS/Rocky（RHEL 家族）各一台：
    空 auditd → 安装 → 规则加载 → 服务 enabled/active → `auditctl -l` 见 key → 产生审计记录；
  - 已有客户规则文件保留；已有 `-e 2` 场景报 `pending_reboot`；
  - 手动改受管规则/停 auditd → 漂移检测并收敛；
  - 容器/无包管理器/非 root 场景报对应状态/原因。

---

## 9. B7 — 验收、文档与发布

### 文档更新（对应设计文档 §11）

- `docs/design/windows-sysmon-flow-design.md` §7/§8（B0 已改决策，B7 补实现细节/已知限制）；
- `docs/design/windows-flow-decision.md` §5；
- `docs/usage/windows-deployment-guide.md`：移除“无配置下发通道/安装由 MDM 完成”，补基线操作、
  激活/回滚/漂移/离线/EULA 说明；
- `docs/design/platform-collection-capabilities.md`：Sysmon/auditd 安装与权限描述；
- `docs/design/linux-security-audit-log-sources.md` §5.2：审计规则由基线开通、与采集边界；
- `docs/design/README.md` 补充开发方案入口（B0 即可加）；
- 各仓 `CHANGELOG.md` 与版本号（按各自 `_gal` 工作流）；
- 发布说明：网关要求（`[baseline]` 配置/公钥）、agentd 最低版本、`wist-baseline` 包版本。

### 部署顺序（推荐）

1. 部署新 gateway（含 `[baseline]` 公钥配置）——此时无生效基线，无行为变化；
2. 部署新 agentd —— poll 返回空，仍无行为变化；
3. 通过管理面/环回导入并激活 `wist-baseline` 包；
4. 观察管理面 `baselines/status`：安装/配置/开通分步结果、漂移与失败原因；
5. 需要回滚时激活上一版包。

### 运维文档需写清的行为

- 激活基线 = 接管 Sysmon 配置 / auditd 规则与服务状态；
- 停放/停用不自动卸载、不自动重启；
- 离线/旧网关行为（保持现状、不修改组件）；
- EULA 接受语义、签名公钥指纹；
- 失败时的管理面字段与日志位置（`<state_dir>/security-baseline/`）。

### 验收清单（DoD）

- [ ] B0 决策已记录，旧决策文档已修订；
- [ ] `wist-baseline` 产出签名包且验签通过；
- [ ] gateway：导入/验签/激活/回滚/poll/content/report/status 全链路测试通过；
- [ ] agentd：框架单测 + fake recipe 全流程通过；三平台 `cargo check --all-targets` 通过；
- [ ] Windows 真机：空机安装+配置+开通、失败回滚、漂移恢复、已安装跳过、非管理员拒绝；
- [ ] Linux 真机：Ubuntu + RHEL 家族各一台覆盖安装/规则/开通/漂移/回滚/异常场景；
- [ ] 管理面可看到 applied version/hash、service 状态、drift、失败原因；
- [ ] 文档与发布说明完成；未激活基线时无任何系统改动（回归验证）。

---

## 10. 接口与文件契约（实现以本节为准）

### 10.1 Poll

请求（`deny_unknown_fields`；kind 与字段命名参考现有 `:poll`）：

```json
{
  "api_version": "v1",
  "kind": "baseline_poll",
  "agent_id": "…",
  "instance_id": "…",
  "platform": "windows",
  "requested_at": "2026-12-30T00:00:00Z"
}
```

响应（宽容追加字段；agentd 不使用 `deny_unknown_fields`）：

```json
{
  "schema": "wist.agent_baselines/v1",
  "api_version": "v1",
  "kind": "baseline_poll",
  "available": true,
  "baselines": [
    {
      "id": "windows.sysmon",
      "platform": "windows",
      "version": "15.31+2026.12.1",
      "recipe": "windows_sysmon",
      "artifacts": [
        { "role": "installer", "source": "vendor", "sha256": "7f9a33d68973834b02f0b37409aaf46f1d0b69e5f2ea3b1b5006b48b9da8660c", "size": 3652642 },
        { "role": "config", "source": "package", "sha256": "9526bbca124481b5a6dd570d6dc808cd4af76831bcfe9bf21e060d787ebe631b", "size": 2232 }
      ],
      "requires": { "tool": "sysmon", "min_version": "15.0" }
    }
  ],
  "returned_at": "…"
}
```

说明：无生效包或包内无该平台条目 → `available: true` 且 `baselines: []`；旧网关 404 视为不支持。

### 10.2 Content

请求：

```json
{
  "api_version": "v1",
  "kind": "baseline_content",
  "agent_id": "…",
  "instance_id": "…",
  "sha256": "…"
}
```

响应成功：`200 OK`，`Content-Type: application/octet-stream`，头 `X-Baseline-Sha256: <sha256>`、
`Content-Length: <size>`，body 为原始字节。agentd 边读边算 sha256 且限制大小；不符则丢弃并报
`digest_mismatch`，不使用该内容。

### 10.3 Report

请求：

```json
{
  "api_version": "v1",
  "kind": "baseline_report",
  "agent_id": "…",
  "instance_id": "…",
  "reports": [
    {
      "baseline_id": "linux.audit",
      "version": "2026.12.1",
      "steps": {
        "install": { "result": "ok", "reason": null, "detail": "auditd installed" },
        "configure": { "result": "ok", "reason": null, "detail": null },
        "enable": { "result": "ok", "reason": null, "detail": "auditd active; keys loaded" }
      },
      "observed": {
        "managed_sha256": "…",
        "service": "active",
        "enabled": "1"
      },
      "state": "in_sync",
      "reason": null,
      "tool_version": "3.1.1",
      "applied_at": "…",
      "observed_at": "…",
      "backup_ref": "…"
    }
  ]
}
```

响应：

```json
{
  "schema": "wist.agent_baselines/v1",
  "api_version": "v1",
  "kind": "baseline_report",
  "accepted": true,
  "received_at": "…"
}
```

### 10.4 本地状态文件（`<state_dir>/security-baseline/`）

`current.json`（`deny_unknown_fields`）：

```json
{
  "schema": "wist.baseline_state/v1",
  "baselines": {
    "windows.sysmon": {
      "version": "15.31+2026.12.1",
      "recipe": "windows_sysmon",
      "desired_artifacts": { "installer": "…", "config": "…" },
      "applied": { "installer": "…", "config": "…" },
      "observed": { "managed_sha256": "…", "service": "running", "state": "in_sync" },
      "state": "in_sync",
      "reason": null,
      "tool_version": "15.31",
      "applied_at": "…",
      "backup_ref": "…",
      "last_report_at": "…"
    }
  }
}
```

`pending.json`（崩溃恢复；`deny_unknown_fields`）：

```json
{
  "schema": "wist.baseline_pending/v1",
  "baseline_id": "windows.sysmon",
  "step": "configure",
  "target": { "config": "…" },
  "previous": { "config": "…" },
  "backup_ref": "…",
  "started_at": "…"
}
```

目录约定：`content/<sha256>`（内容寻址缓存）、`backups/<baseline_id>/<ts>-<sha>`（保留最近 N 份，建议 5）。

### 10.5 状态与原因码

状态闭集与原因码见设计文档 §5.2；实现时集中在单个枚举（agentd）与校验函数（gateway report 校验）中，
不得散落字符串字面量；golden 夹具覆盖每个状态的序列化。

---

## 11. 测试与验证矩阵

| 层 | 测试 | 位置/形态 |
|---|---|---|
| gateway 单测/集成 | 验签/篡改/sha 不符/路径穿越/超限/未知 recipe；导入/激活/回滚；poll 过滤；content 字节一致；report 校验/事件；路由存在性 | `wist-gateway/src/api/tests.rs`、`api/agent_api/mod.rs`、`infra/sqlite_store.rs` |
| gateway 夹具 | poll/report golden | `wist-gateway/tests/fixtures/` |
| agentd 框架 | 状态机/回滚/漂移/中断恢复（fake recipe + fake ops）；client mock 服务器；404 兼容；节流；夹具 | `src/security_baseline/*` 内联单测、`tests/fixtures/` |
| agentd Windows | XML/zip/argv/状态机单测；真机 `#[ignore]` | `windows_sysmon` 模块测试 + 真机记录 |
| agentd Linux | 规则校验/`auditctl` 解析/发行版判定/状态机单测；真机 `#[ignore]` | `linux_audit` 模块测试 + 真机记录 |
| 跨平台编译 | `cargo check --all-targets`（Linux/Windows） | 各仓 CI |
| 真机验收 | 空机/已安装/失败回滚/漂移/非管理员/无权限/容器/不可变规则 | 人工 + `#[ignore]` + B7 验收记录 |

---

## 12. 风险与依赖

| 风险/依赖 | 影响 | 缓解 |
|---|---|---|
| Sysmon 再分发许可未确认（D1） | 阻塞 B1 安装包形态、B5 | B0 先确认；若不可随包分发，改网关代理下载并按固定 sha256/vendor 校验 |
| 真机环境：Windows 管理员机 + Linux root VM（Ubuntu/RHEL 各一） | 阻塞 B5/B6 收口 | B0 提前准备环境与验收脚本；单测/逻辑不依赖真机 |
| Sysmon 安装/升级/卸载命令语义、Authenticode API 细节 | B5 返工 | B5 开始前 0.5 人日真机 spike，结论写进设计文档 |
| auditd 不可变模式、RHEL service 管理差异 | B6 返工/需重启 | B6 spike + `pending_reboot` 显式状态；不自动重启 |
| 客户已有 MDM/GPO 管 Sysmon 或 audit 规则 | 配置打架/运维困惑 | 激活即接管需在文档/管理面明示；默认不激活；漂移可见；不自动卸载 |
| gateway 配置新增 `[baseline]` 段与旧版不兼容 | 部署顺序错误导致配置解析失败 | B7 部署顺序：先升级网关再写配置/激活；按仓 `_gal` 发布说明 |
| 包管理器安装耗时/网络/锁 | daemon 卡顿/失败 | 独立后台 worker + `spawn_blocking` + 超时 + 固定原因码 + 不阻塞采集 tick |
| 新依赖 `roxmltree`/`windows-sys` feature 体积 | 编译/发布体积 | 均为纯 Rust/按需 feature；先单测验证，必要时用已有 XML 能力替代 |
| 服务端放宽校验 | 安全边界破坏 | 必需事件/规则 key/路径/命令全部是 agentd 常量；manifest 只传内容与摘要 |

---

## 13. PR 切分与提交顺序（建议）

| PR | 内容 | 仓库 | 依赖 |
|---|---|---|---|
| PR-0 | B0 文档修订 + 本文 + 夹具骨架 | `wist-agentd`（文档） | — |
| PR-1 | `wist-baseline` 仓库初始化 + 首批签名包 | `wist-baseline`（新） | PR-0 / D1 |
| PR-2 | gateway migration + store + config + `app/baseline.rs` | `wist-gateway` | PR-1 格式约定 |
| PR-3 | gateway 管理面 + 环回端点 + 测试 | `wist-gateway` | PR-2 |
| PR-4 | gateway agent 面端点 + 状态视图 + 夹具 | `wist-gateway` | PR-3 |
| PR-5 | agentd 框架 + fake recipe + 后台 worker | `wist-agentd` | PR-0（可并行 PR-2/3） |
| PR-6 | `windows_sysmon` recipe + Windows 测试 | `wist-agentd` | PR-5 |
| PR-7 | `linux_audit` recipe + Linux 测试 | `wist-agentd` | PR-5 |
| PR-8 | 运维/能力文档、验收记录、发布说明 | `wist-agentd` / 各仓 | PR-4/6/7 |

每批合入要求：对应单测全绿、`cargo check --all-targets` 通过、无新增未处理 warning；
真机相关 PR 提供真机记录或说明未验证原因。

# 设计（方案稿）：端点安全基线 —— 配置与相关服务的安装、开通

> 记录时间：2026-12-30
> 状态：**方案稿（待评审）**，实现进行中；**B0（决策与契约冻结）、B1（`wist-baseline` 仓库与首批签名制品）、B2（gateway 包管理/验签/存储/管理面与环回端点）、B3（gateway agent 面 `poll/content/report` 与管理面状态视图）已完成（2026-12-31）**
> 实施计划：[`endpoint-security-baseline-development-plan.md`](./endpoint-security-baseline-development-plan.md)
> 关联 issue：[dayu-sec/wist-agentd#95](https://github.com/dayu-sec/wist-agentd/issues/95)（集中下发并应用 Sysmon 配置）、#93（Sysmon Event ID 3 / 11 / 23 缺口）、#92
> 前置/相关文档：
> - [`windows-flow-decision.md`](./windows-flow-decision.md)（Sysmon 作为安全基线，当前只做检测）
> - [`windows-sysmon-flow-design.md`](./windows-sysmon-flow-design.md)（Sysmon flow 采集，已实现）
> - [`windows-exec-v1-decision.md`](./windows-exec-v1-decision.md)（Windows 不开放通用 exec）
> - [`linux-security-audit-log-sources.md`](./linux-security-audit-log-sources.md)（Linux 审计源清单）
> - [`log-source-exporters.md`](./log-source-exporters.md)（`auditd-execve` 等导出器）

## 1. 背景与目标

issue #95 指出：终端 `sysmonconfig.xml` 没有覆盖 Event ID 3 / 11 / 23 时，
`windows-evtlog-sysmon` 采不到对应事件，而当前只能逐台修改配置，规模化运维不可接受。

本文把“安全基线”定义为一个**可版本化、可审计、可集中收敛的端点安全期望终态**，包含：

1. **相关服务的安装**：组件不存在时受控安装；已存在（含客户通过 MDM/GPO 安装）时复用并校验；
2. **配置应用**：下发受管配置/规则，校验摘要与格式，原子写入，保留备份；
3. **服务开通**：服务启用/启动、规则/通道生效，并以可观测事实验证；
4. **观测与收敛**：上报安装结果、配置 hash、服务状态、漂移与失败原因；失败可回滚。

### 1.1 相对 issue #95 原文的边界修订

issue #95 原文写的是“Sysmon 未安装时只报 `not_installed`，不静默安装二进制/驱动”。
本方案将其修订为：

- **基线可以负责安装** Sysmon / auditd 等基线依赖；
- 客户已经装好的组件，安装步骤为 `install = skipped`，但仍由基线收敛配置与服务开通；
- “安装边界与配置分发清晰”依然成立：安装仍只能由基线 recipe 以**固定来源、固定校验、固定命令**完成，
  不开放任意安装包或命令；
- 许可/EULA 通过“激活基线”显式确认（见 §9）。

## 2. 基线模型

### 2.1 一个 baseline entry 的含义

一个 baseline entry = 一个平台上的一个期望终态，由 agentd 内部固定的 **recipe**（闭集）驱动。

| 维度 | 含义 | 例子 |
|---|---|---|
| 依赖安装 | 组件不存在时受控安装；已存在则复用、校验版本 | Sysmon 二进制/驱动/服务；`auditd` 且含 `auditctl`/`augenrules`/`ausearch` |
| 配置应用 | 受管文件/规则内容：验摘要、格式校验、原子写、备份 | `sysmonconfig.xml`；`/etc/audit/rules.d/95-wist-baseline.rules` |
| 服务开通 | 服务启用 + 启动，最终能力真的生效 | `Sysmon64` running、`SysmonDrv` 存在、Sysmon 通道 enabled；`auditd` enabled/active、规则已加载、审计 `enabled=1` |
| 观测与收敛 | 分步上报、漂移检测、失败回滚 | `steps.{install,configure,enable}` + `state` + `reason` |

### 2.2 生命周期

```
not_installed ──install──▶ installed ──configure──▶ configured ──enable──▶ enabled ──▶ in_sync
      │ install_failed        │ configure_failed / apply_failed       │ enable_failed / pending_reboot
      ▼                       ▼                                       ▼
  (可重试/上报原因)        rollback → apply_failed / rollback_failed   rollback / pending_reboot
in_sync ⇄ drifted（检测到后上报并自动收敛）
```

说明：

- `install = skipped` 表示组件已存在（无论由谁安装），不是失败；
- 状态是最终摘要，管理面同时展示分步结果，区分“装不上 / 配不上 / 开不起来”。

### 2.3 v1 基线条目

| baseline id | platform | recipe | 安装 | 配置 | 开通 |
|---|---|---|---|---|---|
| `windows.sysmon` | windows | `windows_sysmon` | 固定版本官方 Sysmon 包（sha256 + Authenticode），安装为 `Sysmon64` 服务与 `SysmonDrv` 驱动 | 受管 `sysmonconfig.xml` | 服务 running/启动类型；通道 `Microsoft-Windows-Sysmon/Operational` enabled；`sysmon64 -c` 应用成功 |
| `linux.audit` | linux | `linux_audit` | 固定包管理器命令安装 `auditd`（Debian 家族）或 `audit`（RHEL 家族） | 受管审计规则文件 | `augenrules --load` 成功；`auditd` enabled/active；`auditctl -l` 含基线 key；`auditctl -s` 的 `enabled` 非 0；日志路径匹配 |

> 命名注意：仓库里 `auto_baseline` 指“采集自动授权基线”。本文的安全基线在代码中建议使用
> `security_baseline` / `baseline_config` 等命名，避免与采集面混淆。

## 3. 制品与清单：`wist-baseline`

新建独立仓库 `wist-baseline` 承载安全基线内容（`wist-knowledge` 继续只负责采集目录与证据解释）。

```text
wist-baseline/
  baseline.json
  windows/sysmon/sysmon.lock.json      # 官方包 provenance 锁定（不携带二进制）
  windows/sysmon/sysmonconfig.xml
  linux/audit/95-wist-baseline.rules
  keys/baseline-signing.pub.pem
  scripts/check_manifest.py
  scripts/package.sh
  scripts/gen-signing-key.sh
```

制品输出 `wist-baseline-<package_version>.tar.gz` + `.sha256` + `.sig`，签名方式与知识库包一致
（对包 sha256 原文做 Ed25519 签名）。`package_version` 跟仓库 `version.txt`；条目的 `version`
是内容/工具版本。

包内 `baseline.json`（与 `wist-baseline` 仓保持同一形状）：

```json
{
  "schema": "wist.baseline/v1",
  "package_version": "0.1.0-alpha",
  "baselines": [
    {
      "id": "windows.sysmon",
      "platform": "windows",
      "version": "15.31+2026.12.1",
      "recipe": "windows_sysmon",
      "artifacts": [
        {
          "role": "installer",
          "source": "vendor",
          "url": "https://download.sysinternals.com/files/Sysmon.zip",
          "version": "15.31",
          "sha256": "7f9a33d68973834b02f0b37409aaf46f1d0b69e5f2ea3b1b5006b48b9da8660c",
          "size": 3652642,
          "executable": "sysmon64.exe",
          "executable_sha256": "b77c0b98fc1badcc362d2a11df45f55361d54dc1b73b38e77d29a9bf1dea9b5a"
        },
        {
          "role": "config",
          "source": "package",
          "path": "windows/sysmon/sysmonconfig.xml",
          "sha256": "…",
          "size": 2232
        }
      ],
      "requires": { "tool": "sysmon", "min_version": "15.0" }
    },
    {
      "id": "linux.audit",
      "platform": "linux",
      "version": "2026.12.1",
      "recipe": "linux_audit",
      "artifacts": [
        {
          "role": "rules",
          "source": "package",
          "path": "linux/audit/95-wist-baseline.rules",
          "sha256": "…",
          "size": 954
        }
      ],
      "requires": { "tool": "auditd", "min_version": "" }
    }
  ]
}
```

约束：

- `recipe`、`role` 是闭集；未知取值的 entry 在 agentd 侧跳过（向前兼容）。
- artifact `source` 只允许 `package` 或 `vendor`：
  - `package`：文件在包内，`path`/`sha256`/`size` 必须与包内容一致；
  - `vendor`：仅 `windows_sysmon` 的 `installer` 允许，只指向官方固定 URL
    `https://download.sysinternals.com/files/Sysmon.zip` + 版本 + 摘要，必须与
    `windows/sysmon/sysmon.lock.json` 一致，**包内不携带二进制**。
- 内容按 artifact 的 `sha256` 寻址；基线级身份 = 版本 + 全部 artifact 摘要集合。
- 服务端只下发“期望终态 + 内容摘要 + 内容字节”；**可执行路径、参数、安装包名、目标路径
  全部由 agentd 代码常量决定**，不是通用 exec。
- 每个 artifact 大小有上限（config ≤ 512 KiB、rules ≤ 256 KiB、installer ≤ 32 MiB）；
  网关与 agentd 双重校验大小与摘要。
- `wist-baseline` 不发布 `compat.json`；兼容由 schema / recipe 闭集与网关、agentd 版本门控约束（见 §14）。

### 3.1 Sysmon 二进制来源与许可（B0 决策）

Sysinternals EULA 禁止 “publish the software for others to copy”，官方发布包**不携带** Sysmon zip/exe：

- `windows/sysmon/sysmon.lock.json` 锁定官方 URL、版本（15.31）、zip sha256、`sysmon64.exe` sha256、
  EULA 摘要；
- 网关按 `[baseline] allow_vendor_installer_fetch`（默认 `false`）决定是否按 vendor 锁定拉取并缓存
  到内容库；关闭时包只含 vendor 元数据，未安装场景 agentd 报 `not_installed`；
- 客户可用 `source: "package"` 构建自有导入包（客户自行满足 Sysinternals 许可），
  或由 MDM/GPO 预装，此时 agentd 的 `install` 步骤为 `skipped`；
- 激活 `windows.sysmon` 即视为接受 EULA（安装使用固定参数 `-accepteula`），管理面/运维文档需明示。

## 4. Gateway 侧

复用知识库内容包的生命周期模型：`wist-gateway/src/app/knowledge.rs`、
`api/knowledge_ops.rs`（管理面，录入 ≠ 生效）、`api/knowledge_package.rs`（环回写入），
以及 `infra/ed25519.rs` 的 Ed25519 验签与指纹工具。

### 4.1 配置与验签

- 验签公钥（信任锚）**不进网关配置文件**：它属于发布侧（`wist-baseline` 仓的
  `keys/baseline-signing.pub.pem`），由运行期的信任面决定来源：
  - **管理面录入**：`POST /api/v1/admin/baselines/trust-anchor`（管理台「知识库 → 录入基线库」
    提供粘贴框），存 `baseline_trust_anchor` 单例行（PEM + 指纹 + 来源/录入人/时间）；
  - **中心同步**：`POST /api/v1/gateway/baseline-trust-anchor`（loopback-only），由
    `wist-gwlinkd` 把中心登记的公钥交付网关；可带中心期望指纹，不匹配即拒。
- 验签使用现有 `infra::verify_ed25519`；公钥格式错在录入时即拒（`baseline_trust_anchor_invalid`）。
- 新增 `[baseline] allow_vendor_installer_fetch`（默认 `false`）：
  - `true`：导入时对 `source=vendor` 的 installer 按固定的官方 URL 下载，校验 `sha256`/`size` 后写入
    content store；仅允许官方 Microsoft 域名与固定摘要，不跟随重定向到其它主机、不读任意 URL；
  - `false`：不在网关侧下载；vendor artifact 只保留元数据，content store 不含该 sha。
- baseline 包**强制验签**：未录入公钥时导入被拒绝（`baseline_signing_key_missing`）。基线会改终端系统配置，
  不像知识库那样允许跳过验签。

### 4.2 端点

管理面（admin bearer）：

| 端点 | 语义 |
|---|---|
| `POST /api/v1/admin/baselines/packages` | `{source, sha256, activate?, requested_by?}`：拉取/读取包，核对 sha256，验签，解包校验清单与每个 artifact，登记；录入 ≠ 生效 |
| `GET /api/v1/admin/baselines/packages` | 包历史 |
| `GET /api/v1/admin/baselines/packages/{package_id}` | 包详情（manifest、artifact 摘要） |
| `POST /api/v1/admin/baselines/packages/{package_id}/activate` | 切生效指针（激活/回滚同核），写激活留痕 |
| `GET /api/v1/admin/baselines` | 当前生效版本、各 baseline id 摘要、最近激活/回滚记录 |
| `GET /api/v1/admin/baselines/trust-anchor` | 当前基线验签公钥（配置状态、指纹、来源与录入人/时间） |
| `POST /api/v1/admin/baselines/trust-anchor` | `{public_key}`：录入 / 轮换基线验签公钥（Ed25519 SPKI PEM） |
| `GET /api/v1/admin/baselines/status` | 按 agent 汇总的状态/分步结果/漂移/失败（可按 baseline id、状态过滤） |

环回（gwlinkd/中心下发，loopback-only）：

- `POST /api/v1/gateway/baseline-package`，请求形状与 `knowledge-package` 相同；中心/gwlinkd 侧适配作为后续。
- `POST /api/v1/gateway/baseline-trust-anchor`，`{public_key, fingerprint?, origin?, requested_by?}`：
  中心经 gwlinkd 同步基线验签公钥；`fingerprint` 给出时必须与公钥匹配。

Agent 面（agent 凭据）：

| 端点 | 语义 |
|---|---|
| `POST /api/v1/agent/baselines:poll` | 请求带 `agent_id` / `instance_id` / `platform`；返回平台匹配的当前生效 baseline 元数据（`id/version/recipe/artifacts[role,source?,sha256,size]/requires`），只包含 content store 中**已有内容**的 artifact（vendor 未拉取/无 installer 时不返回该项）。网关始终以生效指针为准，agent 不上报版本来影响下发 |
| `POST /api/v1/agent/baselines:content` | 请求 `{sha256}`（或 `{baseline_id, role, sha256}`）；返回原始字节流（`application/octet-stream`），响应头带 `X-Baseline-Sha256`、`Content-Length`。按内容寻址，只要内容存在即可返回，避免激活切换与轮询之间的竞态 |
| `POST /api/v1/agent/baselines:report` | 上报分步结果、最终状态、版本、hash、服务状态、原因、工具版本、时间 |

### 4.3 存储

- 磁盘：`<gateway_state>/baselines/packages/<package_id>/`（包副本 + manifest）；
  `<gateway_state>/baselines/content/<sha256>`（内容寻址）；`current.json` 记录生效包。
- SQLite（`infra/sqlite_store.rs`）新增：`baseline_packages`、`baseline_activations`、
  `agent_baseline_status`、`agent_baseline_events`（状态变化/漂移/失败历史）。

### 4.4 上报形状（示意）

```json
{
  "baseline_id": "linux.audit",
  "version": "2026.12.1",
  "steps": {
    "install": { "result": "ok", "detail": "auditd installed" },
    "configure": { "result": "ok", "sha256": "…" },
    "enable": { "result": "ok", "detail": "auditd active; 2 keys loaded" }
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
```

### 4.5 兼容

- 全部是新端点：旧 agentd 从不调用；新 agentd 遇旧网关 404 时保持本机现状（不修改组件），
  本地记录并在下次轮询重试。
- 激活包是包级切换（与知识库一致）；回滚 = 激活上一版包，agent 看到 artifact 摘要变化后收敛回旧版。
- 响应结构对追加字段保持宽容（参考弱口令字典响应，不使用 `deny_unknown_fields`）。

## 5. agentd 侧

### 5.1 模块与状态目录

建议模块：

```text
src/security_baseline/
  mod.rs          # 类型、状态机、调度入口
  client.rs       # poll / content / report（控制面 HTTP，沿用现有入学凭据与超时风格）
  state.rs        # current.json / pending.json / 内容缓存 / 备份
  validate.rs     # XML / audit rules 校验
  windows_sysmon.rs   # windows_sysmon recipe
  linux_audit.rs      # linux_audit recipe
```

状态目录（`<state_dir>/security-baseline/`）：

```text
current.json
content/<sha256>                     # 内容寻址缓存
backups/<baseline_id>/<ts>-<sha>     # 受管文件/规则备份，保留最近 N 份
pending.json                         # 执行中的意图（崩溃恢复用）
```

轮询节奏：启动时一次 + 每 5 分钟（与现有 `DISCOVERY_POLICY_FETCH_MIN_INTERVAL` 同量级）；
状态变化立即上报，稳定状态按周期心跳上报，避免每 tick 打网关。

### 5.2 状态与原因码

状态闭集：

- `in_sync`：终态已满足；
- `drifted`：检测到漂移（带 observed 摘要/服务状态），随后尝试收敛；
- `not_managed`：已停用/无生效基线，不修改系统；
- `not_installed`：基线未提供 installer 或策略不允许安装，且组件不存在；
- `install_failed`：安装步骤失败；
- `install_partial`：安装残留（例如服务已建但启用失败）；
- `apply_failed`：配置应用失败（含已回滚）；
- `rollback_failed`：失败后的回滚本身失败（需要人工介入，保留备份路径）；
- `pending_reboot`：需重启才能生效（如 Linux 审计不可变模式），**不自动重启**；
- `permission_denied`：非 LocalSystem/管理员/root；
- `dependency_unsatisfied`：工具版本不满足 `requires.min_version`；
- `unsupported_install`：不认识的安装形态/发行版/容器等不适用场景；
- `not_applicable`：容器内等不适用；
- `unavailable`：网关不可达且此前无任何状态。

原因码（稳定 token 闭集，示例）：
`xml_invalid`、`digest_mismatch`、`too_large`、`audit_rules_invalid`、`audit_immutable_reboot_required`、
`audit_log_path_mismatch`、`authenticode_invalid`、`package_manager_missing`、`package_repo_unreachable`、
`package_manager_busy`、`apply_exit_nonzero`、`apply_timeout`、`rollback_apply_failed`、`reparse_point`、
`not_elevated`、`tool_too_old`、`service_start_failed`、`rules_load_failed`、`interrupted`。

### 5.3 通用 reconciler 规则

- 单个 baseline 串行执行（文件锁）；进程内全局最多一个 baseline 在应用；
- 应用前写 `pending.json`，记录 `{baseline_id, target artifact 摘要, previous 摘要/备份, step}`；
  成功并更新 `current.json` 后清除；启动时发现 pending → 重新校验/收敛，无法确认时回滚到上一版并报 `interrupted`；
- 配置应用一律“临时文件同目录写 + fsync + 校验摘要 + 原子替换/rename”；
- 固定路径目录用现有 `win_acl.rs`（Windows）或 root-only 权限（Linux）收紧；
  拒绝目标路径为符号链接/重解析点；
- 子进程一律固定程序路径候选、固定 argv、无 shell、带超时并杀进程组；
- 不上报伪造的成功；拿不到就报原因；
- 停用基线：不回滚、不卸载、不删除既有系统配置，只报 `not_managed`。

## 6. Recipe：`windows_sysmon`

### 6.1 前置与检测

复用 `src/discovery/sysmon_windows.rs`：

- 服务 `Sysmon64`（优先）/`Sysmon`、状态、可执行路径；
- `SysmonDrv` 驱动注册；
- 通道 `Microsoft-Windows-Sysmon/Operational` 状态；
- 运行身份需 LocalSystem/管理员，否则 `permission_denied`。

### 6.2 安装

- 已安装：`install = skipped`；若版本低于 `requires.min_version` → `dependency_unsatisfied`
  （v1 不自动升级，升级命令需真机验证后再开放）。
- 未安装且基线带 `installer` artifact（内容已由网关缓存；来源可为 `package` 或 `vendor` 锁定）：
  1. 通过 `:content` 拉取到固定 staging 目录 `%ProgramData%\Wist\Baseline\windows.sysmon\staging\<sha>\`；
  2. 校验大小与 sha256；
  3. **校验 Authenticode 签名**（发布者为 Microsoft Corporation / Sysinternals，走 Windows 信任链）；
     不通过即 `authenticode_invalid`，不执行；
  4. 进程内解压 zip（`zip` crate 已是依赖，拒绝 `..`/绝对路径/链接）；定位 `sysmon64.exe`
     并再次校验其 sha256 与清单一致；
  5. 固定命令执行：`sysmon64.exe -accepteula -i <固定受管配置路径>`
     （不经过 shell、无额外参数、60s 超时）；
  6. 校验服务/驱动/通道；安装失败按 §8 处理。
- `-accepteula` 语义：**激活基线即视为接受 Sysinternals EULA**，需在管理面与运维文档中明示。

### 6.3 配置应用

- 固定受管路径（常量，不取服务端值）：`%ProgramData%\Wist\Baseline\windows.sysmon\sysmonconfig.xml`；
- 校验：大小上限、拒绝 `<!DOCTYPE`/`<!ENTITY`、UTF-8 XML 良构（建议引入纯 Rust `roxmltree`，
  禁用 DTD）、根元素/`schemaversion`/必需事件规则由 recipe 常量校验；
  recipe 必需事件至少覆盖 issue #93 需要的 `ProcessCreate`、`NetworkConnect`、
  `FileCreate`、`FileDelete`（对应 Event ID 1 / 3 / 11 / 23）；
- 备份旧受管文件 → 原子替换 → 固定命令 `sysmon64.exe -c <受管路径>`；
- 失败时恢复备份；若存在上一版 Wist 应用记录，再用上一版文件执行 `-c` 恢复引擎配置。

### 6.4 开通与漂移

- 开通校验：服务 `Sysmon64` running、启动类型/驱动存在、通道 enabled；
  如服务被停止/禁用，按固定命令恢复（`net start` / `sc config` 或服务控制 API，均在代码中固定，
  真机验证选型）；
- 漂移判据：受管文件摘要变化、服务停止、通道被禁、组件被卸载；上报 `drifted` 后收敛；
- 可选的“有效配置指纹”：读取 Sysmon 持久化配置摘要（注册表键位实现前真机核对），
  读不到时如实标 `effective_unobserved`，不伪造。

### 6.5 首次接管与回滚

- 首次接管时不存在 Wist 上一版配置：失败回滚只能恢复受管文件本身，**无法恢复客户原有外部配置**；
  记录 `prior_unmanaged = true`。依赖 `sysmon64 -c` 失败不改变已生效配置的行为（真机验证）。
- 停用基线不自动卸载 Sysmon。

## 7. Recipe：`linux_audit`

### 7.1 前置与支持范围

- 平台 Linux；运行身份 root（服务身份满足），否则 `permission_denied`；
- 容器内不适用：报 `not_applicable` / `unsupported_install`（宿主机级审计）；
- 支持的发行版家族：Debian/Ubuntu（`apt-get`）与 RHEL 家族（`dnf`/`yum`）；
  其他（如仅 `apk`）→ `unsupported_install`；
- 非 systemd 的 service 管理策略在评审时确认（v1 建议要求 systemd，否则 `unsupported_install`）。

### 7.2 安装（仅缺包时）

固定命令（程序路径与包名均为 agentd 常量，不取服务端输入）：

- Debian/Ubuntu：`/usr/bin/apt-get install -y --no-install-recommends auditd`
  （环境 `DEBIAN_FRONTEND=noninteractive`）；
- RHEL 家族：`/usr/bin/dnf install -y audit` 或 `/usr/bin/yum install -y audit`。

失败原因区分：`package_manager_missing` / `package_repo_unreachable` / `package_manager_busy` /
超时；不修改 repo 配置、不静默失败。离线主机应预装 auditd。
已有 auditd：`install = skipped`，继续配置与开通。

### 7.3 配置（审计规则）

- 固定受管文件：`/etc/audit/rules.d/95-wist-baseline.rules`（放在常见 `99-finalize.rules` 之前）；
  root-only 权限，临时文件 + fsync + rename 原子替换，备份旧文件；
- 校验：
  - 大小上限、UTF-8、逐行语法白名单；
  - **禁止 `-D`**（会清空客户既有规则）与 **`-e 2`**（不可变模式，阻止后续更新）；
  - **禁止监视 `/var/log/audit/audit.log`**（会造成“读日志→产生审计记录→再读”的反馈环，
    仓库已有专门处理，见 `log-file-input-spec.md`）；
  - 必须包含 recipe 要求的 key（agentd 常量，如 `wist_exec`、`wist_identity`）；
- 只追加自己的受管规则文件，不覆盖/删除客户已有规则文件；
- 只读检查 `/etc/audit/auditd.conf` 的 `log_file`：不是 `/var/log/audit/audit.log` 时报
  `audit_log_path_mismatch`（知识库 `linux-audit-log` 采该路径）；v1 不重写 `auditd.conf`。
- 规则内容（execve、账号/权限文件、sudoers、sshd 配置等）由安全侧按最小必要集定稿，见 §14。

### 7.4 开通

固定步骤与验证：

1. `augenrules --load`（固定绝对路径候选），失败区分语法/`audit_immutable_reboot_required`/其他；
2. `systemctl enable --now auditd`（或受支持的固定 service 命令）；
3. 验证 `auditd` active、`auditctl -l` 包含基线 key、`auditctl -s` 的 `enabled` 为 1/2；
4. 已有不可变规则导致必须重启：报 `pending_reboot`，**不自动重启**；
5. 不自动修改其他 audit 规则或服务配置。

### 7.5 回滚、漂移与采集衔接

- 回滚：恢复上一份受管规则（没有则删除受管文件）并重新 `augenrules --load`；
  记录并恢复此前 auditd 的 active 状态；**不自动卸载刚安装的 auditd 包**（包管理副作用不可靠回滚）。
- 漂移：受管规则文件摘要变化、auditd 停止、规则 key 不在 `auditctl -l`、`enabled=0`、
  包被卸载 → 报 `drifted` 并按终态收敛（允许按固定安装步骤重装，失败如实报 `install_failed`）。
- 与采集的关系：开通审计后，知识库 `linux-audit-log` 的 `match = path_exists:/var/log/audit/audit.log`
  自然满足，`auditd-execve` 导出器依赖的 `ausearch` 也随包提供；
  但**日志是否采集仍由知识库单元 + WorkGrant 决定**，基线不授予采集授权。

## 8. 失败、回滚与恢复矩阵

| 场景 | 动作 | 上报状态 |
|---|---|---|
| 安装包校验失败（sha/Authenticode/大小） | 不执行；清理 staging | `install_failed` + 对应 reason |
| 包管理器不可用/仓库不可达/锁占用 | 不重试风暴；按节流重试 | `install_failed` + reason |
| 安装命令成功但服务/驱动/规则未生效 | 校验失败；记录残留 | `install_partial` / `enable_failed` 原因 |
| 配置校验失败 | 不写受管路径、不执行应用 | `apply_failed`（`xml_invalid` / `audit_rules_invalid` 等） |
| 应用命令失败/超时 | 恢复备份文件；存在上一版则重新应用上一版并校验 | `apply_failed`，附回滚结果 |
| 回滚命令本身失败 | 保留备份路径，停止自动重试或退避重试 | `rollback_failed`（需人工介入） |
| 需要重启才生效 | 不自动重启 | `pending_reboot` |
| 进程在应用中崩溃 | 启动时读 `pending.json`，重新校验/收敛或回滚 | `interrupted` 原因 |
| 配置/服务被外部修改 | 上报漂移并重新收敛 | `drifted` → `in_sync`（记录 `drift_recovered`） |
| 停用生效基线 | 不改系统 | `not_managed` |

## 9. 安全边界与不做

- 服务端**不能**指定命令、参数、可执行路径、目标路径、包名；只能指定 recipe 标识、
  artifact 字节与摘要。所有安装/配置/开通命令均为 agentd 常量，固定路径候选 + 固定 argv + 超时 + 无 shell。
- 所有基线包必须验签；所有 artifact 必须校验 sha256 与大小；Windows 可执行文件还必须过 Authenticode。
- 官方发布包不携带 Sysmon 二进制（EULA 禁止再分发，见 §3.1 / §14）；`-accepteula` 通过激活基线显式确认并文档化。
- 不自动重启；不自动卸载客户已有组件；不清空/覆盖客户既有审计规则与配置；
  不修改 `auditd.conf`（v1 只读校验）；不监视 `audit.log` 造成反馈环。
- 不开放通用 exec、不开放任意脚本执行；不把 Sysmon 二进制/驱动放进 `wist-knowledge`。
- 不授予采集权限：基线只负责“让系统产生配置好的安全事件”，采集仍受知识库单元与工作授权控制。
- 不自动安装其他与基线无关的软件；Linux 包安装使用固定包名并尊重发行版原生包管理器。

## 10. 采集面与诊断联动

- Windows：`host.sysmon.*` 事实与 `diagnose` 的 `windows.sysmon` 继续作为只读检测；
  基线状态作为独立面上报（不改现有事实键语义）。可在 `diagnose` 中增加基线状态摘要（后续）。
- Linux：建议在 `diagnose` 增加 `linux.audit` 检查（auditd 存在/active、规则 key 加载、
  `enabled`、日志路径），与 Windows `windows.audit` 对称；如暂不实现，至少基线 report 可查。
- 知识库不变：`wist-knowledge` 继续登记 `linux-audit-log`、`windows-evtlog-sysmon` 等采集单元；
  基线开通后单元门控自然满足。

## 11. 需要同步更新的设计/运维文档（实现时执行）

- [`windows-sysmon-flow-design.md`](./windows-sysmon-flow-design.md) §7：修订“不把 Sysmon 安装/配置打进我们的包……基线只做检测”的决策，
  明确安装与配置由安全基线承担；§8 已知限制补充配置下发通道。
- [`windows-flow-decision.md`](./windows-flow-decision.md) §5：同步“Sysmon 安装作为安全基线”的边界修订。
- [`windows-deployment-guide.md`](../usage/windows-deployment-guide.md)：
  移除“agentd 当前没有 Sysmon 配置下发通道”“Sysmon 安装由客户 MDM/Intune 完成”的过时表述，
  改为基线激活/回滚/漂移/离线行为说明。
- [`platform-collection-capabilities.md`](./platform-collection-capabilities.md)：
  更新“Sysmon 需客户自行安装”等权限/前置条件描述。
- [`linux-security-audit-log-sources.md`](./linux-security-audit-log-sources.md) §5.2：
  补充审计规则可由 `linux.audit` 基线开通，列出与采集的边界。
- 设计文档索引 [`README.md`](./README.md) 增加本文入口。

## 12. 分期与估工

| 阶段 | 内容 | 估工 |
|---|---|---|
| 0 | 本文评审定稿 + 修订相关设计/文档 + 清单格式约定 | 1–2 人日 |
| 1 | `wist-baseline` 仓库骨架、Sysmon 官方包接入（许可确认）、`sysmonconfig.xml` 基线内容、audit 规则内容、打包/签名脚本与 CI | 2–4 人日（内容需安全侧评审） |
| 2 | gateway：验签/包管理/激活/回滚、二进制内容下载、poll/content/report、SQLite 表、管理面视图、测试 | 5–7 人日 |
| 3 | agentd 框架：client、状态/缓存/备份/pending、状态机与分步上报、fake recipe 单测 | 4–5 人日 |
| 4 | `windows_sysmon` recipe：检测、Authenticode、zip 解包、安装、配置、开通、回滚、漂移、ACL、单测 + 真机 | 5–7 人日 |
| 5 | `linux_audit` recipe：包安装、规则校验、加载、服务、immutable、回滚、漂移、单测 + Ubuntu/RHEL 真机 | 5–8 人日 |
| 6 | Windows/Linux 真机验收、运维文档与发布检查单 | 2–3 人日 |

合计约 **4–5 周 1 人**；阶段 4、5 在框架完成后可并行。

## 13. 验收标准

- **Windows（空机）**：激活 `windows.sysmon` 后自动安装固定版本 Sysmon、应用覆盖 Event ID 3 / 11 / 23 的配置、
  服务/驱动/通道满足基线；报告安装版本、配置 hash 与分步结果；Authenticode 失败/安装失败有明确原因。
- **Windows（已由 MDM/GPO 安装）**：`install = skipped`，配置与服务开通仍生效；
  版本低于要求报 `dependency_unsatisfied`。
- **Linux（空机）**：激活 `linux.audit` 后自动安装 auditd、写入受管规则并加载、`auditd` active/enabled、
  `auditctl -l` 可见基线 key、`auditctl -s` enabled 非 0、`/var/log/audit/audit.log` 产生日志；
  客户已有规则文件不被破坏；`audit_log_path_mismatch`、不可变规则（`pending_reboot`）、
  无包源、容器场景均有明确原因，不伪装成功。
- **漂移与收敛**：手动修改受管配置/规则、停止服务、卸载组件后，上报 `drifted` 并可收敛/受控失败。
- **回滚**：应用失败恢复上一版并重新应用；首次接管无上一版时 `prior_unmanaged = true`；回滚失败报 `rollback_failed`。
- **停用**：不自动卸载 Sysmon/auditd、不改既有系统配置，报 `not_managed`。
- **安全验收**：服务端无法注入命令/路径/参数/包名；无验签/摘要不符/签名无效的包不被安装或应用。
- **测试**：gateway 验签/激活/回滚/轮询/内容/上报单测；agentd 状态机、校验、固定命令构造、回滚、漂移、
  中断恢复单测；Windows 与 Linux 真机 `#[ignore]`/验收脚本。
- **文档**：§11 列出的文档全部更新。

## 14. B0 决策结论（2026-12-30）

| # | 决策 | 结论 |
|---|---|---|
| D1 | Sysmon 来源与许可 | 官方发布包**不携带 Sysmon 二进制**（EULA 禁止再分发）；`installer` 以 `source=vendor` 锁定官方 URL/版本/sha256；网关 `allow_vendor_installer_fetch` 默认 `false`，开启后才按固定官方 URL 拉取并校验入库；客户可自有 `package` 源或 MDM 预装；激活即接受 EULA |
| D2 | Linux 支持范围 | v1 支持 Debian/Ubuntu（`apt-get`）与 RHEL 家族（`dnf`/`yum`），并覆盖 `/etc/os-release` 的 `ID_LIKE` 衍生发行版；允许包管理器按固定命令访问仓库；离线主机须预装 auditd，否则报安装失败原因；容器与非 systemd 报 `not_applicable`/`unsupported_install` |
| D3 | 审计规则与不可变 | `95-wist-baseline.rules` 含账号/权限文件 watch（key `wist_identity`）与 64 位 `execve`（key `wist_exec`）；禁止 `-D`、`-e`、监视 `/var/log/audit/audit.log`；不在受管规则里写 `-e 2`，系统现有 finalize 规则导致不可变时按 `pending_reboot` 上报 |
| D4 | Sysmon 安装命令语义 | v1 只做缺失安装：`sysmon64.exe -accepteula -i <固定受管配置路径>`；已安装则 `install=skipped`；低于 `min_version` 报 `dependency_unsatisfied`，不自动升级；完整命令行为在 B5 真机 spike 复核 |
| D5 | Linux 服务开通 | v1 要求 systemd；固定 `augenrules --load` + `systemctl enable --now auditd`，校验 `auditctl -l/-s`；不自动重启 |
| D6 | `auditd.conf` 管理 | v1 只读校验 `log_file`，不符报 `audit_log_path_mismatch`，不重写 `auditd.conf` |
| D7 | 安装失败清理 | v1 不自动卸载/清理已安装组件（避免误删客户资产）；残留报 `install_partial`，等待重试或人工处理 |
| D8 | 激活范围 | v1 包级生效，作用于网关下所有匹配平台 agent；多租户/标签定向留到后续 |
| D9 | 停用/卸载语义 | 停用只报 `not_managed`，不自动卸载、不改既有配置、不提供独立卸载端点 |
| D10 | `compat.json` | v1 不发布 `compat.json`；兼容由 `schema = wist.baseline/v1`、recipe 闭集与网关/agentd 版本门控约束 |
| D11 | 包版本口径 | `package_version` 跟仓库 `version.txt`（如 `0.1.0-alpha`）；baseline entry 的 `version` 是内容/工具版本（如 `15.31+2026.12.1`、`2026.12.1`） |

> 上述决策落在 [`endpoint-security-baseline-development-plan.md`](./endpoint-security-baseline-development-plan.md) 的 B0/B1 实现中；
> 如需变更，先改本表与设计文档，再改代码。

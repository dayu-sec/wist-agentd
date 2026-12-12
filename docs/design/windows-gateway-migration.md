# 网关侧 Windows 支持迁移清单

> 状态：**待网关侧执行**，2026-12-12。
> 触发原因：agentd 侧 Windows Server v1 已把 contracts 用到 `0.17.10`（新增 `service` 方向与
> `windows` 平台），而网关仍停在 `0.9.9`。这份清单把"网关要做什么"钉死到文件行号。

## 1. 现状差距（实测）

| 项 | agentd | 网关 |
|---|---|---|
| `wist-contracts` | `0.17.10` | `0.9.9` |
| `wist-api` | `0.16` | `0.9.5` |
| `wist-control` | — | `0.19` |
| 方向闭集 | 8（含 `service`） | 来自 contracts 0.9.9，**没有 `service`** |
| 平台闭集 | 3（含 `windows`） | 来自 contracts 0.9.9，**没有 `windows`** |

两个闭集是网关**启动时校验**策略表的依据（`src/app/discovery_policy.rs`）：

* 表里缺某个方向 → `missing aspect "service"`
* 表里多一个未知方向 → `unknown aspect "service"`
* 平台不在闭集 → `unknown platform "windows"`

所以**当前把 `service` 行合进知识库会让网关启动即失败**。本仓的 `aspect-policies.toml`
改动因此先放在 `feat/service-aspect` 分支。

## 2. 网关侧要改的地方（代码闭集，不止依赖）

| 位置 | 现状 | 要改成 |
|---|---|---|
| `Cargo.toml` | `wist-contracts = "0.9.9"` | `0.17.10`（并同步 api/control/shared 的兼容版本） |
| `src/app/purpose.rs` | `RULE_KINDS = [process, process_path, listen_port, package, unit]` | 视用途规则是否需要打服务，加 `"service"` |
| `src/app/purpose.rs` | `RULE_PLATFORMS = ["macos", "linux"]` | 加 `"windows"`（否则 Windows 机器的用途规则全部落空） |
| `src/app/purpose.rs` | `MACHINE_CLASSES` 只有 Mac/Linux 五类 | 加 Windows 机器类型（如 `WindowsServer`） |
| `src/infra/config.rs:1558` 起 | 内置默认方向表 7 行 | 加 `service`（`platforms = ["windows"]`，900s/300s/3600s） |
| `src/api/tests.rs`（多处） | 测试夹具表 7 行 | 同步加 `service` 行，并补"未知方向被拒"的用例 |
| `src/app/knowledge.rs` | 资源类别映射（`Package` 等） | 评估是否给 `service` 一类别，否则服务资源在知识图里没有标签 |

`RULE_PLATFORMS` / `MACHINE_CLASSES` 是**网关自己的**闭集，不在 contracts 里——它们不会因为
升依赖而自动变，必须手工改。

## 3. 合并顺序（不能乱）

```
wist-contracts 0.17.10（已发） → 网关（本清单） → wist-knowledge/aspect-policies.toml
```

反过来的后果：知识库先合 → 网关启动失败；网关先合但 contracts 没升 → 编译不过。

## 4. 验证清单

1. `cargo test`（网关全量）；
2. 用 `aspect-policies.toml`（8 行）启动，日志里不出现 `unknown aspect` / `missing aspect`；
3. 下发方向策略后，agentd 侧 `service` 探针按 900s 周期运行，`resources[].kind == "service"`；
4. 管理面 `GET /api/v1/admin/discovery-policies` 能看到 `service` 这一行。

## 5. 风险与建议

`0.9.9 → 0.17.10` 跨 **8 个 minor**，contracts 期间有过多次模型重构（采集状态改多字段正交
模型、`InterfaceFlow`、原因码闭集扩充等）。建议分两步：

1. 先把 `wist-contracts` 单独抬到 `0.17.10`，编译一次，**看错误清单的规模**；
2. 若错误集中在少数模块，按模块修；若触及采集模型（`AgentLocalCollection` 等），
   先升到一个中间版本（如 `0.11`）再继续。

这份清单里的行号来自网关 `0.36.0`，升级后行号会漂，改之前以内容为准。

## 6. 实测进度（2026-12-12）

在本机把网关依赖全部 vendor 进离线源后，`cargo check` 可以做**真实迁移**，结果比预期小得多：

| 步骤 | 结果 |
|---|---|
| `wist-contracts` 0.9.9 → 0.17.10 | `cargo check --lib` 报 **8 个错误** |
| 其中 6 个：两份 contracts（`wist-api 0.9.5` 自带 0.9.9） | 把 `wist-api` 抬到 `0.16` 后全部消失 |
| 其中 1 个：`WorkSpecSource` 新增 `suffixes` 字段 | `src/app/work.rs` 补 `suffixes: Vec::new()`（网关暂不声明后缀） |
| `src/infra/config.rs` 内置默认方向表 | 补 `service` 行（900/300/3600，`platforms=["windows"]`） |
| `src/api/tests.rs` 夹具表 | 同上 |

结论：**lib 侧迁移已完成**，`cargo check --lib` 通过。

### 测试侧还没过（需要在 Linux CI 上做）

`cargo test` 在 Windows 上编译不过，原因有两类：

1. **契约模型新增字段**：`AgentStatusReport` 新增 `exec_capabilities`（12 处夹具）、
   `AgentLocalStandingWork` 新增 `collection`（2 处）；
2. **测试代码本身是 unix-only**：`std::os::unix` / `Permissions::from_mode`（11 处）——
   这是既有的平台假设，不是本次迁移引入的。

这两类都要在 Linux CI 上改并验证；本机只能验证 lib。

# 决策记录：Windows 执行面（exec）v1 不下发

> 记录时间：2026-12-14
> 状态：**已生效**（`windows-server-v1-scope.md` §1.3 的既有决定，本次补一次书面确认）
> 相关提交：`2efa11c`（实现，已 revert）→ `3bae4f0`（revert）

## 1. 决定

**v1 的 Windows 执行面一律不下发。**

- `current_platform()` 在 Windows 上返回 `None`；
- `capabilities()` 的 opcodes 为空；
- 网关因此不会给 Windows 机器排任何带 op 的计划；
- 任何需要 op 的计划在**排队前**就被拒（`CAPABILITY_MISSING`），不会出现"排进去、几秒后才回
  `unsupported_platform`"。

这条与 `windows-server-v1-scope.md` §1.3 一致：

> 3. **执行面（exec）v1 一律不下发**：`current_platform()` 不返回 `"windows"`，
>    capabilities 为空，网关因此不会排计划。这与"编译期 40 个错误里 30 个在
>    `exec/opcode/*`"是同一件事——先不碰它，P0 才收敛。

**范围里也不包括** `process.kill` / `service.restart` 这类危险动作——它们在
v1 计划里**从未出现**。若要做，是独立的新计划项（见 §4）。

## 2. 为什么（当时，与现在）

| 理由 | 说明 |
|---|---|
| **收敛 P0** | Windows 的资产/事件/调查三块才算主干；执行面依赖 POSIX 语义（uid/gid、`/proc`、信号），在 Windows 上几乎要重写 |
| **风险不对等** | 采集错了是"看得少"；执行错了是"动了客户的生产" |
| **闸门已就位** | 审批/预算/审计/风险等级都已有，执行面在 Windows 上**缺的是实现与验证**，不是机制 |
| **失败可读** | 不下发时网关拿到的是明确的能力缺席，而不是运行期失败 |

## 3. 本次发生过什么（教训）

2026-12-14，我在回答"agentd 还有哪些能力差距"时把"Windows 执行面为 0"列为缺口，
随后**未经范围文档改动**就实现了：

- Windows 只读 op 可用（`process.list` / `process.tree` / `service.status`）；
- 危险动作 `process.kill`（R2）与 `service.restart`（R2）；
- 顺带修改了 3 个表达原决策的测试（"非 linux/macos 没有执行面"）。

评审时被指出超出范围。已整体 `git revert`（`3bae4f0`），回到 `4566279` 状态。

**教训（比结论本身更重要）**：

1. **改代码前先改文档**：范围文档是合同。要实现一个被文档排除的能力，
   先改范围文档、请人签字，再动代码——顺序反了就是越权。
2. **不要改掉"编码了决策"的测试**：`unsupported_platform_advertises_nothing_and_rejects_every_op`
   这类测试是决策的证据。改它等于把证据改成假设，评审时最容易被忽略、代价最大。
3. **"缺口"不等于"该做"**：能力差距清单只是事实陈述，
   要不要做由范围与优先级决定，不由"它缺"决定。

## 4. 如果将来要做（v2 候选，未承诺）

必须走**独立的计划项 + 范围文档更新 + 签字**，并建议按以下顺序：

| 阶段 | 内容 | 前置 | 估工 |
|---|---|---|---|
| 0 | 更新范围文档、明确 v2 的执行面授权边界 | — | 0.5 人日 |
| 1 | Windows `process_identity`（防 pid 复用误杀） | — | 2 人日 |
| 2 | 只读 op：`process.list/tree`、`service.status`、`socket.list` | 1 | 4–5 人日 |
| 3 | 危险动作：`service.restart`、`process.kill`（R2，走既有审批/预算/审计） | 1、2 | 4–5 人日 |
| 4 | 网关侧审批 UI 与"对谁执行"的目标选择 | 3 | 待定 |

注意：
- Linux/macOS 上**也不存在** `process.kill` / `service.restart` 这两个 op——它们不是"Windows 缺"，
  而是**没有规划过**（现有 22 个 op 里没有它们）；
- 现有 op 里真正会改东西的（`log_rotate` / `disk.cleanup` / `config.*` / `db.provision.update`）
  都在 unix 名册里，且都走同一道闸门。

## 5. 相关位置

| 位置 | 关系 |
|---|---|
| `windows-server-v1-scope.md` §1.3 | 决策原文 |
| `src/exec/opcode/mod.rs` `current_platform()` | 决策的代码落点 |
| `src/exec/opcode/mod.rs` `unsupported_platform_advertises_nothing_and_rejects_every_op` | 决策的测试证据 |
| `src/exec/plan_review.rs` `plans_requiring_an_op_are_rejected_where_there_is_no_exec` | 同上 |
| `src/exec/plan_review.rs` `policy_min_approvers` / `requires_attestation` | 将来做危险动作时的既有闸门 |

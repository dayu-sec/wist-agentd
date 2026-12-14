# Windows 执行 op：只读先可用 + 两个危险动作走同一道闸门

> 目的：让 agentd 在 Windows 上**既能看也能动手**，同时不让危险动作绕过审批。
> 范围：exec op（`src/exec/opcode`）。采集面与调查题不在这里。

## 1. 平台闸

原来 `current_platform()` 在 Windows 返回 `None`，所有 op 都被判 `unsupported_platform`。
现在返回 `"windows"`，Windows 上的 op 按各自的 `platforms` 白名单放行。

## 2. 只读 op（R0）在 Windows 可用

| op | Windows 实现 | 说明 |
|---|---|---|
| `process.list` | sysinfo（与 Linux 同一份采样） | `account` 给 `null`（Windows SID 取数在采集层还没落，**不猜**） |
| `process.tree` | 同上 | |
| `service.status` | SCM 枚举（`list_services`） | 返回 name / display_name / state / start_type / account；没有 systemd 的"被哪个 target 启用" |
| `process.open_files` | ❌ 仍只 Linux/macOS | 需要 NtQuerySystemInformation，单独排期 |
| `socket.list` | ❌ 仍只 Linux | Windows 需要 `GetExtendedTcpTable` 的另一套封装 |

## 3. 两个危险动作（R2）

| op | 语义 | 拒绝条件 |
|---|---|---|
| `process.kill { pid, force? }` | 先请求终止（Windows=TerminateProcess，unix=SIGTERM），等 2s，`force` 时再强杀 | pid 0、agentd 自身、Windows 系统 pid（≤4） |
| `service.restart { name }` | Windows：SCM 停→等停稳→启→等运行（各 15s 超时）；Linux `systemctl restart`；macOS `launchctl kickstart -k` | 空名、超过 128 字符、含空白或 shell 元字符 |

**闸门**（不是新机制，用现成的）：

```
R2 → policy_min_approvers(R2) = 1 审批 + 必须带签发证明（requires_attestation）
   → 预算（OpBudget：时长/条数/字节）
   → 审计（requested_by / 结果落账）
   → 风险不得低估（plan 声明的 risk < op 的 risk 会被 RISK_UNDERSTATED 拦）
```

## 4. 测试

`windows_kill_tests` / `windows_service_tests`（真机）：

- `kill_terminates_a_child_process`：结束 agentd 自己拉起的子进程（安全目标），确认进程消失；
- `kill_refuses_self_and_zero`：拒绝 pid 0 与自身；
- `kill_spec_is_r2_and_covers_windows` / `restart_validates_name_and_risk`：风险等级与平台白名单；
- `status_lists_services_via_scm`：SCM 清单非空且字段齐；
- `restart_reports_missing_service_clearly`：不存在的服务报"打开服务失败"而不是笼统错误。

## 5. 没做的（明确列出）

- `socket.list` / `process.open_files` 的 Windows 实现；
- 服务/进程的身份校验（"你以为在杀那个进程，其实 pid 已被复用"）——需要先做
  `process_identity` 的 Windows 实现，再谈"先验身份后杀"；
- 远程执行"在 Windows 上启停服务"的审批 UI（网关侧能力，不在 agentd）。

# Windows 采集性能实测（本机，2026-12-20）

> 目标：补 `work-endpoint-status.md` §7.5「PowerShell 采集性能实测（大量包/大量事件时）」。
> 机器：Windows 11 家用机 `Home-MX`（用户 `zuowe`，非管理员）；Sysmon 15.31 已装；
> agentd 0.74.0-alpha（2026-12-20 构建）。`cargo test --lib` 两项忽略型基准：
> `discovery::package::tests::bench_package_probe_refresh` 与
> `telemetry::eventlog_windows::tests::bench_eventlog_collect`，都可用 `--nocapture` 复跑。

## 1. 软件清单（package 探针）

### 1.1 端到端探针（含 Appx / HotFix 两个 PowerShell 子源）

| 场景 | 明细条数 `package.count` | resources | 耗时 | truncated | appx / hotfix |
|---|---|---|---|---|---|
| 本机真实数据 | 141（Win32 + Appx + KB + OS） | 142 | 572–577 ms | false | permission / no_kb_entries（见 §1.3 环境说明） |
| HKCU 合成 Uninstall 500 条 | 641 | 642 | ~0.8 s | false | 同上 |
| HKCU 合成 Uninstall 1200 条 | 1341 | **1001**（1000 明细 + summary） | 577 ms | **true** | 同上 |

- 结论：**注册表枚举 + digest + 资源构建 + 截断的非 PowerShell 部分，在 1300+ 条时仍 <0.6 s**。
  合成数据后清理了全部 `HKCU\...\Uninstall\WistPerfTest*` 键（`remaining=0`）。
- 明细上限 1000（`MAX_PACKAGE_RESOURCES`）工作正常：1341 条时 resources=1001 且 `package.truncated=true`；
  `package.count` / `digest` 仍覆盖全集（摘要一条另算）。

### 1.2 PowerShell 直接实测（同一机器、非管理员）

| 命令 | 耗时 | 输出 | 备注 |
|---|---|---|---|
| `Get-AppxPackage -AllUsers` | 321 ms | 失败（`UnauthorizedAccessException`） | 非管理员预期；服务身份 SYSTEM 才有 |
| `Get-AppxPackage`（当前用户） | 661 ms | JSON 39,303 bytes；122 items（26 framework） | 探针里是 fallback 路径 |
| `Get-HotFix` | 1,499 ms | 6 条 KB（265 bytes） | WMI 查询是主要开销 |

- 代码里的超时：Appx 20 s、HotFix 25 s。本机实测余量充足（~0.7 s / ~1.5 s）；
  大量 Appx 或慢盘/WMI 拥塞的机器上需继续观察（超时会如实报 `timeout`，不伪装成空清单）。

### 1.3 环境说明（重要）

本次是在 DSH 会话里跑的：**由 agentd 子进程启动的 PowerShell 读 `Get-AppxPackage`/`Get-HotFix`
会被拒绝**（`scope=failed, UnauthorizedAccessException` / 空 items），但直接启动 PowerShell
（同用户、同机器）能正常返回。这与本机受限环境的既有现象一致，**不是探针逻辑错误**；
因此上表 §1.1 的 appx/hotfix 是降级状态下的耗时（~0.57 s 主要是两个子源快速失败），
真实 PowerShell 采集开销以 §1.2 的直接实测为准。服务身份（SYSTEM）下这两条路径应返回数据；
本机未能以管理员复核（UAC 请求被取消）。

## 2. 事件日志（`eventlog_windows::collect`，单次取 500 条）

| 通道 | 通道总记录数 | 最近 500 条耗时 | 输出 JSON | 向前 500 条（游标续读） |
|---|---|---|---|---|
| System | 3,238 | 20–22 ms | ~409 KB | 23 ms |
| Application | 18,578 | 16 ms | ~230 KB | 40 ms |
| Sysmon Operational | 已启用，实测 ~1,230 条（启用 NetworkConnect 后增长很快） | 非管理员读不了（需要 `SeSecurityPrivilege`）；同通道逻辑见 `telemetry/flows/sysmon.rs` 的 live 测试 | — | — |

- 结论：每条 500 条事件的读取/XML 解析在 **16–40 ms** 量级；Application 近 1.9 万条时也不退化。
  单条事件 JSON ~0.5–0.8 KB（System）——500 条约 0.4 MB；上行批量配置（默认 1 MiB 内存缓冲）
  需要按此估容量。
- Sysmon 通道：启用 `NetworkConnect` 后增长很快（本机 Thunder 的 UDP 连接几十秒涨千条）；
  Sysmon flow 单元每拍最多取 500 条、**取回后**按 Event ID 3 过滤，通道繁忙时可能需要多拍
  （设计文档 §8 已列此限制）。

## 3. 结论与仍待做的事

- ✅ package 探针在 1000+ 条时仍是亚秒级（不含成功的 PowerShell 子源耗时）；
- ✅ 事件日志 500 条读取在几十毫秒级，Application 18k 条稳定；
- ⚠ Appx/HotFix 在服务身份（SYSTEM）下、以及 Win10/11/Server + 非英文机器上的真实耗时未测；
- ⚠ Sysmon Operational 500 条读取的真实耗时未测（需要管理员）；
- 复跑命令：

```powershell
$env:CARGO_HOME='D:\devspace\_tools\cargo-home-net'; $env:CARGO_TARGET_DIR='D:\devspace\_tools\target-repo'
cargo test --offline --lib -- --ignored bench_package_probe --nocapture
cargo test --offline --lib -- --ignored bench_eventlog_collect --nocapture
# Sysmon（需管理员 / SeSecurityPrivilege）：
#   $env:WIST_BENCH_CHANNEL='Microsoft-Windows-Sysmon/Operational'
```

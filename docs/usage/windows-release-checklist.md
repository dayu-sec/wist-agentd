# Windows 制品发布检查清单

> 适用：`wist-agentd` 的 Windows Server 制品（`wist-agentd-<tag>-x86_64-pc-windows-msvc.zip`）。
> 目的不是"再列一遍 CI 做了什么"，而是**把 CI 证明不了的东西钉成人工步骤**——
> 否则最容易发生的事故是：CI 全绿，现场 `0xc000007b`。

## 1. CI 已经证明什么（可以不复验）

| 项 | 由谁证明 | 证据 |
|---|---|---|
| 全量编译 + 全量测试（Windows） | `Build & Test` 的 `test` 腿（`windows-2022`） | `cargo test --release --all` 绿 |
| 打包后的三件套能在**空目录**里起来 | `windows-smoke` | 只搬 3 个 exe + `compat.json` 到临时目录，`--version` / `init-config` / `diagnose --offline` / `service print` 全按预期 |
| 制品不依赖 VC 运行库 | `windows-smoke` + `release` 打包步 | 导入表里没有 `vcruntime140.dll` / `ucrtbase.dll` / `api-ms-win-crt-runtime-l1-1-0.dll` |
| zip 内三件套 + `compat.json` 齐全 | `release` 打包步 | 打包后逐个校验 |

## 2. CI **证明不了**什么（必须人工确认，或明确接受风险）

| 缺口 | 为什么 CI 不行 | 风险表现 |
|---|---|---|
| **真·干净机器** | GitHub runner 装了 Visual Studio，`vcredist` 通常已在 | 只要导入表断言漏了一条 CRT 依赖，现场就是 `0xc000007b`（服务起不来，日志里只有一条加载器错误） |
| **Windows Server 版本矩阵** | runner 是 2022（桌面系），没有 2016 / 2019 / Server Core | 老系统缺 API、Server Core 上没有 GUI 相关组件 |
| **SYSTEM 身份 / 提权路径** | runner 的工作负载不是服务身份 | Security 通道权限、PPL 进程、服务安装/卸载都会变 |
| **SCM 安装卸载** | 已实现（`service install/uninstall/status/print`），但只在非管理员环境下验过「拒绝路径」；新增 `dev/verify-windows-lifecycle.ps1` 可复跑管理员验收 | 真实 install→start→stop→uninstall 与失败重启未验证；2026-12-23 当前验收机为非管理员 Windows 11，未执行脚本 |
| **代码签名** | 没有证书 | SmartScreen / 杀软告警；企业环境可能直接拦截 |
| **自升级端到端** | 单元测试覆盖了换件/清理/重启计划，但没有"两个真实版本之间升一次"；2026-12-23 仍未执行 | 换件失败会留下 `<name>.old` + 半套二进制；真实升级必须在一台可写安装目录的机器上验 |

## 3. 每次 Windows 发布前的人工步骤

在一台**可回滚、没装过 VC++ 运行库**的 Windows Server（至少 2022；矩阵见 §3.5）上执行，
将环境、步骤、结果、失败原因写入 [windows-acceptance-record.md](./windows-acceptance-record.md)。
**2026-12-23 的记录**：当前验收机是 Windows 11 Home 中文版 build 26200、普通用户（非管理员），
只能完成静态/单测；下面需要管理员和 Server 环境的项目仍全部是未执行/待验收。

```powershell
# 0) 环境与基线（先证明这台机器确实没有运行库，否则后面的验证没有意义）
Get-ComputerInfo | Select-Object WindowsProductName, WindowsVersion, OsBuildNumber, OsArchitecture
Get-ChildItem C:\Windows\System32\vcruntime140.dll, C:\Windows\System32\ucrtbase.dll -ErrorAction SilentlyContinue
Get-FileHash .\wist-agentd-<tag>-x86_64-pc-windows-msvc.zip -Algorithm SHA256
Get-AuthenticodeSignature .\wist-agentd.exe | Format-List Status, SignerCertificate

# 1) 解包 + 起得来
Expand-Archive wist-agentd-<tag>-x86_64-pc-windows-msvc.zip -DestinationPath C:\wist
cd C:\wist\wist-agentd-<tag>-x86_64-pc-windows-msvc
.\wist-agentd.exe --version            # 期望：wist-agentd <tag>

# 2) 配置初始化
.\wist-agentd.exe init-config --config-dir C:\wist\conf
Test-Path C:\wist\conf\agentd.toml     # 期望：True

# 3) 离线自检（未注册时**退出码应为 1**，且 JSON 合法）
.\wist-agentd.exe diagnose --offline --json --config-dir C:\wist\conf
$LASTEXITCODE                          # 期望：1（有 FAIL 项），不是 0、不是崩溃码
```

### 3.1 SCM 生命周期与失败重启（管理员）

```powershell
# 必须使用提升后的管理员 PowerShell；脚本拒绝覆盖已存在的 wist-agentd 服务，
# 结束时在 finally 中 uninstall（-KeepInstalled 仅用于排障时保留现场）。
pwsh -NoLogo -NoProfile -File .\dev\verify-windows-lifecycle.ps1 `
  -AgentdPath 'C:\wist\wist-agentd-<tag>-x86_64-pc-windows-msvc\wist-agentd.exe' `
  -ConfigDir 'C:\wist\conf'

# 脚本逐项验证：service print exit 0；install 后 Running；
# StartMode=Auto / StartName=LocalSystem / PathName 指向被验制品；
# sc qfailure 含 restart 5000/30000/60000；stop→Stopped；start→Running；
# 连续 Stop-Process(force) 三次，分别测到 5s/30s/60s 后以新 PID Running；
# 最后执行 service uninstall 并确认服务消失。
```

脚本本身的语法已在本机用 PowerShell Parser 校验，**尚未在管理员环境执行**。
若失败，保存完整输出、`sc.exe qc wist-agentd`、`sc.exe qfailure wist-agentd` 和系统事件日志
（`Get-WinEvent -LogName System -MaxEvents 100`）并拆成独立 issue。

### 3.2 自升级端到端（管理员 + 网关）

1. 用旧版 zip 安装经 `service install` 的 SCM 服务，确认 `--version` 旧值、`diagnose` 正常。
2. 通过网关派发/本地等价的一次性 `upgrade` 任务，目标制品用目标版本 zip 及正确 sha256；
   记录操作时间、来源 URL/target 版本和 `upgrade.json` 记录位置。
3. 期望：`wist-agentd --version` 变成目标版本；服务保持 Running 且 PID 为新版本；
   `*.new` 不残留，`*.old` 为可接受备份；`upgrade.json` 成功且心跳结束。
4. 失败回滚：另起一次从旧版到新版的升级，人为让换件/重启阶段失败（例如错误摘要/损坏制品，
   按 `src/upgrade.rs` 的失败路径选择，不修改系统文件以绕过校验）；期望旧版本仍在运行，
   `upgrade.json` 记录错误原因，备份/回滚目录可定位。
5. 网关还必须证明 Windows 制品（目标三元组、压缩格式、sha256）识别正确；未验证前不宣称
   “Windows 自升级已打通”。两版真实升级与失败回滚当前均**未执行**。

### 3.3 SYSTEM 身份与自检

通过计划任务（RunAs SYSTEM）或 Sysinternals `psexec -s` 运行（两者都需管理员且只用于验收机）：

```powershell
& 'C:\wist\wist-agentd-<tag>-x86_64-pc-windows-msvc\wist-agentd.exe' diagnose --json |
  Out-File C:\wist\system-diagnose.json -Encoding utf8
```

期望：不崩溃；`windows.eventlog` 的 Security 不再报权限不足，`windows.audit` 不再是全
`unknown`；记录所有 `windows.*` 状态与 detail。非管理员下的 `permission` 结果是预期行为，
不能拿来冒充 SYSTEM 验收。

### 3.4 代理与代码签名

- 显式 HTTPS CONNECT 代理 + Basic 凭据：分别验证注册、uplink 上报、自升级下载；确认代理 URL
  中的 userinfo/查询串不进入日志和 diagnose 输出，并在验收记录写明通过/失败环节。
- `Get-AuthenticodeSignature` 记录签名状态与 signer；有证书时还要实际走一遍 SmartScreen/首次安装
  与升级；当前仓库无签名证书，未签名只能作为已知风险写入发布说明，不能勾“已验证签名”。

### 3.5 Windows Server 覆盖矩阵

至少覆盖 **Server 2016 / 2019 / 2022 / 2025**，中英文各一台（可按可用资源分批），每台都记录：
`WindowsProductName`、build、架构、语言、是否干净机（无 VC 运行库）、管理员/SYSTEM 是否可用、
§3.1 生命周期、§3.2 升级、SYSTEM 自检、代理、签名结果。未覆盖的组合必须在发布说明明确为
未验证，而不是默认通过。

## 4. 签核

| 检查 | 负责人 | 记录位置 |
|---|---|---|
| CI 全绿（三个平台） | 提 PR 的人 | PR 链接 |
| 干净机器人工验证（§3） | 发布负责人 | 发布说明 / 本清单截图 |
| 签名状态已知（未签名需在发布说明里写明） | 发布负责人 | 发布说明 |
| Windows Server 版本覆盖范围已知（不能默认通过；当前无实测矩阵） | 发布负责人 | 验收记录与发布说明 |
| SCM 生命周期/失败重启与自升级端到端 | 发布负责人 + QA | `windows-acceptance-record.md` |
| 代理（显式+Basic）与签名安装路径 | 发布负责人 + QA | `windows-acceptance-record.md` |

## 5. 将来可以消掉的人工项

- **代码签名**接上后：SmartScreen 告警消失，§2 里"签名"一行可以删掉；
- **windows container** 里跑冒烟（`mcr.microsoft.com/windows/servercore`，无 VS）可以替代 §3 的"干净机器"——但要确认容器里能拿到 SCM/事件日志；
- **SCM 服务安装**已实现，但只有在管理员实机跑通 `verify-windows-lifecycle.ps1` 后，才允许把
  §2 的"SCM 安装卸载"一行改成"已验证"。

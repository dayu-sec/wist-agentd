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
| **SCM 安装卸载** | 已实现（`service install/uninstall/status/print`），但只在非管理员环境下验过「拒绝路径」 | 真实 install→start→stop→uninstall 与失败重启未验证；发布前需一台管理员机器按 §3 复跑 |
| **代码签名** | 没有证书 | SmartScreen / 杀软告警；企业环境可能直接拦截 |
| **自升级端到端** | 单元测试覆盖了换件/清理/重启计划，但没有"两个真实版本之间升一次" | 换件失败会留下 `<name>.old` + 半套二进制；真实升级必须在一台可写安装目录的机器上验 |

## 3. 每次 Windows 发布前的人工步骤（约 15 分钟）

在一台**没装过 VC++ 运行库**的 Windows Server 2022（或同代）上：

```powershell
# 0) 先证明这台机器确实没有运行库（否则后面的验证没有意义）
Get-ChildItem C:\Windows\System32\vcruntime140.dll, C:\Windows\System32\ucrtbase.dll -ErrorAction SilentlyContinue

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

# 4) 服务托管（SCM）：定义/状态/安装
.\wist-agentd.exe service print        # 期望：打出 sc.exe 等价定义，退出码 0
.\wist-agentd.exe service status       # 期望：running / stopped / 未安装
#    以管理员身份：
.\wist-agentd.exe service install --config-dir C:\wist\conf
sc.exe query wist-agentd               # 期望：STATE = RUNNING
.\wist-agentd.exe service uninstall    # 期望：停止并删除

# 5) 自升级：拿上一版制品做一次真实升级（换件 + 重启 + 版本号前进）
#    期望：wist-agentd --version 变成目标版本；bin 目录里最多留 *.old，不留 *.new

# 6) 以 SYSTEM 再跑一次自检（提权路径与 Security 通道权限）
#    计划任务或 psexec -s；期望：不崩、Security 相关项不再报权限不足
```

记录到发布说明里：

```
机器：Windows Server 2022 build 20348（无 vcredist）
--version：wist-agentd <tag>
diagnose --offline：<summary.ok>/<summary.warn>/<summary.fail>，首要问题：<verdict>
service print：按预期拒绝
签名状态：未签名（Get-AuthenticodeSignature）
```

## 4. 签核

| 检查 | 负责人 | 记录位置 |
|---|---|---|
| CI 全绿（三个平台） | 提 PR 的人 | PR 链接 |
| 干净机器人工验证（§3） | 发布负责人 | 发布说明 / 本清单截图 |
| 签名状态已知（未签名需在发布说明里写明） | 发布负责人 | 发布说明 |
| Windows Server 版本覆盖范围已知（目前仅验证 2022） | 发布负责人 | 发布说明 |

## 5. 将来可以消掉的人工项

- **代码签名**接上后：SmartScreen 告警消失，§2 里"签名"一行可以删掉；
- **windows container** 里跑冒烟（`mcr.microsoft.com/windows/servercore`，无 VS）可以替代 §3 的"干净机器"——但要确认容器里能拿到 SCM/事件日志；
- **服务安装**（SCM `CreateServiceW`）实现后，§2 的"SCM 安装卸载"一行才允许改成"已验证"。

# Windows 实机验收记录（issue #89）

每次发布前在可回滚验收机执行 `windows-release-checklist.md` §3，并填写本表。
**记录原则**：只写实际执行过的环境与结果；未执行写“未执行/阻塞”，不要用单测或非管理员结果代替。

## 1. 当前记录（2026-12-23）

| 项 | 结果 |
|---|---|
| 验收机 | 开发机 Windows 11 Home 中文版，build 26200，x64，普通用户 `sys-n`（`IsInRole(Administrator)=False`） |
| 能完成的静态/单测 | agentd `cargo check --all-targets` 与相关 Windows 单测通过；Windows 11 非管理员下的过程指标/发现/调查/自检测试有单独记录 |
| SCM install/start/stop/uninstall | **未执行**：当前不是管理员；新增 `dev/verify-windows-lifecycle.ps1` 仅完成语法校验，未运行 |
| 失败重启 5s/30s/60s | **未执行**：需要管理员实机；脚本配置了三轮 crash 检测 |
| 真实旧版→新版自升级（成功） | **未执行**：需要可写安装目录、旧版制品、网关/升级触发 |
| 自升级失败回滚 | **未执行** |
| Server 2016/2019/2022/2025 × 中英文矩阵 | **未执行**：当前只有 Windows 11 桌面普通用户环境 |
| 干净机（无 VC 运行库） | **未执行**：当前开发机不是干净的 Server 验收机 |
| SYSTEM 身份自检 | **未执行** |
| 显式代理 + Basic 全链路 | **未执行** |
| 代码签名安装/升级体验 | **未执行**：无签名证书 |

结论：issue #89 的**实机验收尚未闭环**；agentd 代码已包含 SCM install/uninstall、失败动作
配置和 Windows 自升级实现，但本环境不能证明上述管理员/跨版本/跨 OS 行为。不要勾选验收标准。

## 2. 本次运行记录模板（每次发布复制一份）

```text
日期：
执行人：
验收机（角色/可回滚快照）：
WindowsProductName / build / 架构 / 语言：
是否干净机（vcruntime140.dll / ucrtbase.dll 存在性）：
是否提升为管理员；SYSTEM 执行方式：
制品文件名 / sha256：
Get-AuthenticodeSignature 状态与 signer：

service print 退出码：
lifecycle 脚本命令与完整输出路径：
install/start/stop/uninstall 结果：
service definition（StartMode/StartName/PathName/PID）：
sc qfailure 输出：
crash #1 / #2 / #3 的观察重启秒数与新 PID：

自升级：
  旧版本 / 目标版本：
  触发方式（网关任务 id 或等价本地方式）：
  结果：--version / 服务 PID / *.new / *.old / upgrade.json / 心跳：
  失败回滚：注入的失败点 / 回滚后版本与运行状态 / upgrade.json 错误：

SYSTEM diagnose --json：
  保存路径：
  windows.eventlog / windows.audit / windows.service / windows.proxy 状态：

代理（显式 + Basic）：
  注册 / uplink / 自升级下载分别结果：
  日志与 diagnose 是否泄露 userinfo/query：

Server 矩阵：
  2016 zh / en：结果或“未验证”
  2019 zh / en：结果或“未验证”
  2022 zh / en：结果或“未验证”
  2025 zh / en：结果或“未验证”

发现的问题 / issue 链接：
限制与未覆盖项：
```

## 3. 可复用入口

- 管理员 SCM 生命周期与失败重启：`dev/verify-windows-lifecycle.ps1`
- 安装后基础验收（文件/服务/ACL/诊断）：`dev/verify-windows-install.ps1`
- 发布前步骤与判据：[windows-release-checklist.md](./windows-release-checklist.md)
- 自升级实现边界：[windows-server-v1-scope.md](../design/windows-server-v1-scope.md) §8.10/§8.11

# Windows 办公终端 v1：收口总结（分支 → 可评审状态）

> 分支：`wist-agentd` 的 `feat/work-endpoint`（14 个提交，相对 `alpha` 的 `f1d0cd4`）。
> 配套分支：`wist-gateway` / `wist-knowledge` 的 `feat/work-endpoint-aspects`。
> 依赖发布（历史基线）：contracts **0.18.0** / api **0.17.0** / metrics **0.25.0** / validate **0.16.0**。
> 当前基线（2026-12-20）：agentd **0.73.0-alpha**、contracts **0.23.1** / api **0.23** / metrics **0.31** / validate **0.22**；
> 设计变更后的 Windows 现状见 `windows-capability-after-refactor.md`。

## 1. 一句话交付

**Windows 办公终端现在能交付“资产 / 事件”两张账单，并把合规事实与 AV/EDR 互补守护接上；macOS 侧仍全部是“明确未实现”。**

## 2. 能力矩阵（Windows）

| 面 / 题 | 数据来源 | 状态 | 备注 |
|---|---|---|---|
| `session` | WTS API | ✅ 真机 | 每会话一条；不含 SID（需 SYSTEM，后续用进程表反查） |
| `autostart` | Run/RunOnce×6、启动文件夹、自启服务、任务 XML | ✅ 真机 | 计划任务读 XML 而非 schtasks（避开本地化） |
| `device` | USBSTOR + SetupAPI | ✅ 真机 | `last_seen_at`（历史）与 `present`（在位）分列，三值语义 |
| `package` | Uninstall 三视角 + `Get-AppxPackage` + `Get-HotFix` | ✅ 真机 | 摘要 digest+count+1000 条上限；KB 只作证据 |
| 合规事实 | `Get-BitLockerVolume` + `dsregcmd /status` | ✅ 真机 | `host.encryption.*` / `host.join.*`；读不到给原因，不写“没加密” |
| AV 健康 | 服务枚举 + Defender 注册表 | ✅ 真机 | 15 家引擎；`host.av.*` |
| `investigate persistence` | 复用 autostart | ✅ | 4 类可疑 token（未加引号服务路径 / LOLBin / 编码 PowerShell / 用户可写目录） |
| ~~`investigate sessions`~~ | 已退役：并入发现面 `session`（0.70.0 调查收敛） | — | 不再经调查通道 |

## 3. 提交清单（14）

| 提交 | 内容 |
|---|---|
| `5eee620` | Windows 会话面（WTS）——第一个真实探针 |
| `ebd3af5` | autostart / device 骨架（先明确“没实现”） |
| `f4a2ca2` | 四依赖同步抬到 contracts 0.18 线 |
| `674bb1a` | autostart 真采集（四来源） |
| `7af8afb` | device 真采集（USBSTOR） |
| `42d6418` | persistence 调查题接上自启数据 |
| `74bc2e0` | device 在位判定（SetupAPI）+ sessions 调查题 |
| `abe780a` | 修跨平台编译错误 + 在位匹配大小写 |
| `5646f60` | 六轮 review：4 个真缺陷 + 6 条补充测试 |
| `b832102` | package 面（软件清单 + 补丁水平） |
| `1c25c17` | 合规事实（BitLocker + 域/AAD） |
| `39623b8` | Appx/MSIX + 共享 `win_cmd`（超时/缓存） |
| `6c5b2c9` | 清单摘要 + 上限 + KB 明细 |
| `0a86313` | 部署工程（打包脚本 + WiX 源 + 部署指南） |

规模：**27 个文件，+4427 / −18**。

## 4. 验证证据（本机 Windows 真机）

| 项 | 结果 |
|---|---|
| `cargo check --all-targets` | 0 错误 |
| `cargo test --lib` | **2288 passed / 0 failed / 19 ignored**（基线 2194 → +81） |
| 制品自证 | `wist-agentd --version` 输出与 `Cargo.toml` 一致 |
| 静态 CRT | `dumpbin` 无 `vcruntime140` / `ucrtbase`；打包脚本自动断言 |
| 打包脚本 | zip 15.2 MB，SHA256 `cd37942e…a3d8`，退出码 0；`-BuildMsi` 缺 WiX 时明确失败 |
| 真实数据抽样 | 非管理员可见 101 个非框架 Appx；本机 ESET `ekrn` + Defender 均被识别；自启服务、计划任务、USBSTOR 均采到 |

## 5. 六轮 review 的产出（不是形式）

真缺陷 4 个，全部已修并有测试锁住：

1. **注册表枚举静默漏采**：`index` 自增两次，一条 `REG_DWORD` 会吞掉紧随其后的自启项 → 回归测试用 HKCU 临时键（SZ/DWORD/SZ）锁住；
2. **单值超 4 KiB 中断整轮枚举**：`ERROR_MORE_DATA` 直接 break → 改为跳过继续；
3. **跨平台编译错误**：非 Windows 分支引用 windows-only 类型（Windows CI 抓不到）；
4. **空结果语义混淆**：device 空列表无法区分“没插过”与“读不到” → 加 `unobserved` + 原因。

补充测试 6 条：注册表漏采回归、排序去重确定性、`xml_tag` 边界、截断边界、无序列号设备 key 唯一、`idle` 算交互而 `listen` 不算。

## 5.5 产品决策：办公终端**不检查容器 / K8s**

工作机器不跑容器编排。因此：

- agentd 只在 **Linux** 注册容器探针（`#[cfg(target_os = "linux")]`）；Windows/macOS 上
  不再产出"看不见容器运行时"——那不是"没实现"，也不是"机器有问题"，而是**本平台不适用**；
- 知识库 `aspect-policies.toml` 里 `container` / `k8s` 的平台收窄为 `["linux"]`；
- 采集面闭集里这两个名字保留（契约不变），只是办公终端不会请求它们。

判定依据（写进测试）：`container_face_is_not_registered_on_work_endpoints` ——
非 Linux 上探针清单必须**不含** container，但 host/session/autostart/device/package 必须在。

---

## 6. 已知边界（明确写死，避免被当成“已覆盖”）

- 单值 > 4 KiB 的注册表值跳过；
- 启动文件夹只报目录/文件名，**不解析 `.lnk` 目标**；
- 计划任务不解析触发器（全收 + `enabled` 标记）；
- 会话无 SID、无登录时间；
- USB 只覆盖 USBSTOR（存储类），不含键鼠/摄像头；
- KB 明细**只作证据**，“是否已打某补丁”仍以 build+UBR 判定；
- 非 Windows 三面 + package 均为“明确未实现”（`unobserved`），不返回空集。

## 6.5 本轮补的安全修复：私钥 ACL 加固

实测发现 `C:\ProgramData` 对 `BUILTIN\Users` 有**继承的** `ReadAndExecute`，而 agentd 以
SYSTEM 把 mTLS 客户端**私钥**写在 `C:\ProgramData\wist-agentd\state` —— 默认继承后，
**任何本地用户都能读走私钥并冒充这台机器接入网关**。
（`wist_shared::fs::write_bytes_private_atomic` 在 unix 上 chmod 700，在 Windows 上是空实现。）

修复（`src/win_acl.rs`）：
- 启动时在**写任何凭据之前**给 config/state 目录写**受保护 DACL**（断开继承），只留
  `SYSTEM` / `Administrators` / `CREATOR OWNER`；
- 同时扫一遍已存在的 `*.key / *.pem / *.crt / *.p12 / *.pfx`（老安装留下的文件不会被目录
  DACL 追溯）；
- 失败不阻止启动，但打 `event=PrivateDirAclUnrestricted`，运维可见。

真机验证：加固后 state 目录 ACL 只剩 `CREATOR OWNER / SYSTEM / Administrators / 属主`，
`BUILTIN\Users`、`Authenticated Users`、`Everyone` 全部消失。

---

## 6.6 本轮追加的加固与自检

| 项 | 内容 |
|---|---|
| **控制台编码** | Rust stdout 恒为 UTF-8，而中文 Windows 管道按 GBK(936) 解码 → 中文乱码。新增 `win_console`：启动设 65001，输出前按**当前控制台代码页**转码（cmd/PS5.1/PS7 都能读对） |
| **采集通道自检** | `diagnose` 新增四项：`windows.powershell` / `windows.package.appx` / `windows.package.hotfix` / `windows.bitlocker`。红/黄都带原因，避免"空 = 没有" |
| **检查项 id 可见** | 人类可读行改为 `[OK] windows.powershell …`，现场可 `Select-String "windows\."`，与文档 id 对齐 |
| **package 子源状态** | Appx/KB 失败不再是空列表：状态进 `unobserved` + 摘要属性 `package.appx_status/hotfix_status` |
| **Appx 误判修复** | 去掉全局 `$ErrorActionPreference='Stop'`（它会把单包非终止错误升级成终止错误，把"能读"误判成"没权限"） |
| **stdout 捕获 bug** | `try_wait` 后 `wait_with_output()` 读到空串 → 改为轮询前先取管道、另起线程 `read_to_end`；超时不 join（孙进程握管道会让 join 等 19s） |

**管理员机实测（用户执行）**

```
[OK] windows.powershell      PowerShell 通道可用
[OK] windows.package.appx    101 条
[OK] windows.package.hotfix  6 条
[OK] windows.bitlocker       读到 3 个卷
```

---

## 7. 剩余风险（按严重度）

| 风险 | 影响 | 现状 |
|---|---|---|
| **无代码签名证书** | SmartScreen/EDR 拦截，企业可能直接拒装 | 打包脚本已支持签名，缺证书 |
| ~~WiX 源未编译~~ | — | ✅ 已关闭（2026-12-20）：本机 WiX 4.0.6 首编通过；MSI 13,078,528 bytes（0.74.0），`msiexec /a` 解包验证 3 exe + compat.json；发现并修复打包脚本的 WiX v4 `-d` 参数写法（`-dName=Value` → `-d Name=Value`，原写法报 WIX0118） |
| ~~无管理员机器验证 BitLocker 正向路径~~ | — | ✅ 已关闭：管理员机上四项自检全绿（Appx 101 / KB 6 / BitLocker 3 卷） |
| **macOS 全部未实现** | 桌面方案只覆盖一半 | 计划见 `work-endpoint-delivery-plan.md` |
| **清单明细上限 1000 条** | 超过 1000 条的软件明细不全（摘要仍完整） | 已提到 1000（2026-12-20）；旧 `investigate packages` 分页已随调查收敛退役，**无分页入口** |
| **网关/K 库分支未合** | 三面已下发但网关默认表与策略行在分支上 | 合并顺序：contracts → 网关 → 知识库 → agentd |

## 7.5 Windows 能力缺口（滚动清单，2026-12-20 更新）

> 只列**事实**；是否做、何时做由范围与优先级决定。
> 调查面已收敛为契约里的 7 题（`wist-contracts::investigation::INVESTIGATION_TOPIC_IDS`）。

**调查题（现行 7 题）**

| 题 | Windows | 取数 / 边界 |
|---|---|---|
| `disk` | ✅ | 跨平台；Windows 用通用 suspects；无 Linux 的"已删除仍打开"一节 |
| `load` | ✅ | sysinfo；无 cgroup |
| `accounts` | ✅ | `NetUserEnum` + 已知 SID 查管理员组 |
| `persistence` | ✅ | 注册表 Run / 计划任务 / 服务 |
| `exposure` | ✅ | 监听端点 + 防火墙；SMB 共享未做 |
| `logins` | ✅ | Security 4624/4625（需权限 + 审核策略）+ WTS |
| `telemetry-health` | ✅ | 跨平台 |

**退役题的新入口**（旧 `investigate <题>` 不可用；`--offset` 已移除）

| 旧题 | 现在走哪里 | Windows |
|---|---|---|
| `diagnose` | 自检通道 `command_kind=diagnose`（`wist.selfcheck.agent/v1`） | ✅ 带 5 个 `windows.*` 检查与 `host.sysmon.*` |
| `process` | `extract_fact`（`fact_kind=process`，`wist.extfact.process/v1`） | ✅ |
| `flow-watch` | `watch_flow` 通道 | ❌ 仅 Linux（eBPF） |
| `sessions` | 发现面 `session` | 探针在；无调查快照 |
| `packages` | 发现面 `package`（明细上限 **1000**，摘要永远全量） | 探针在；**无分页入口**（超 1000 只给 `truncated`） |

**合规事实补全**

| 缺口 | 说明 | 估工 |
|---|---|---|
| 加密：算法 / 密钥保护器类型 / 恢复密钥是否托管 | 现只有卷的 protection + status | 1–2 人日 |
| 加入：设备 ID / MDM 注册与合规状态 | 现只有 kind / domain / tenant | 1–2 人日 |

**其他 Windows 能力**

| 缺口 | 估工 |
|---|---|
| 事件日志检索（按时间 / 关键字） | 3–4 人日 |
| 端口 / 网络排障 | 2–3 人日 |
| 服务排障（为什么没起来） | 2–3 人日 |
| USB 排障 | 2–3 人日 |
| 崩溃 / 蓝屏分析（minidump） | 3–5 人日 |
| 启动项深度（触发器 / .lnk 目标 / WMI 订阅 / BITS） | 3–5 人日 |
| 会话补 SID 与登录时间 | 1 人日 |
| 补丁证据粒度（Get-HotFix 之外的规则映射） | 2–3 人日 |
| Sysmon Event ID 3 → flow 记录 | ✅ 已实现（agentd 0.74.0-alpha；contracts 0.24.0 / knowledge 0.24.0 / gateway 0.92.0-alpha）：schema `wist.sysmon_flow/v1`，单元 `windows-sysmon-flow` 在 Feature 包 `windows-flow`（不进基线） |

**工程与交付**：MSI 首编 ✅（2026-12-20，WiX 4.0.6；见 §7）；PowerShell 采集性能 ✅ 已实测（见
`windows-collection-performance.md`）；WEC 验证：agent 侧 `computer` 字段单测通过，**真实 WEC
收集器搭建未完成**（需管理员：WinRM / Wecsvc / 订阅；本机 UAC 未获同意）；代码签名（缺证书）、
Win10/11/Server + 非英文 + 域/AAD + ARM64 矩阵。

**明确不做 / 已另有决策**

| 项 | 依据 |
|---|---|
| Windows 执行面（exec） | `windows-exec-v1-decision.md`：v1 不下发 |
| 网络流自建 ETW 会话 | `windows-flow-decision.md`：走 Sysmon（A）；Event 3 → flow 见 `windows-sysmon-flow-design.md` |
| 容器 / K8s | 办公终端不跑容器，平台不适用 |
| 日志目录自发现、屏幕 / 键盘 / 剪贴板、内核驱动 | v1 不做 / 红线 |

---

## 8. 合并顺序（不可乱）

```
contracts 0.18.0（已发）→ api 0.17 / metrics 0.25 / validate 0.16（已发）
   → 网关 feat/work-endpoint-aspects
   → 知识库 feat/work-endpoint-aspects
   → agentd feat/work-endpoint
```

## 9. PR 描述骨架（可直接用）

```
标题：feat(windows): 办公终端采集（session/autostart/device/package + 合规事实 + 部署）

摘要：
- 四个新面 + 两条合规事实 + 两个调查题，Windows 真机验证；
- contracts 0.18.0 及 api/metrics/validate 联动发布；
- 六轮 review 修掉 4 个真缺陷（含 1 个静默漏采、1 个跨平台编译失败）并补 6 条测试；
- 部署工程：打包脚本（MSI/签名可选）+ WiX 源 + 部署指南。

验证：cargo test --lib → 2275 passed；打包脚本本机跑通（zip + 哈希）；
      制品无 VC 运行库依赖。

已知边界与剩余风险见 docs/design/work-endpoint-status.md §6/§7。
```

## 10. 建议的下一步（按价值）

1. ~~发布机上跑一次 `wix build`~~ ✅（2026-12-20，WiX 4.0.6）；拿证书签名；
2. 提权机器验证 BitLocker 正向路径；
3. 网关/知识库分支合并 + 主干 CI；
4. macOS 侧按方案推进；
5. 清单超过 1000 条时的完整明细入口（需契约/网关一起设计；`investigate packages` 已退役）。

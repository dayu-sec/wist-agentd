# 办公终端支持计划（Windows + macOS）—— 开工版

> 这份是**执行计划**，不是方案稿。方案背景见 [`work-endpoint-plan.md`](./work-endpoint-plan.md)，
> 与 AV/EDR 的定位见 [`windows-av-coexistence.md`](./windows-av-coexistence.md)。
>
> 目标：让 Windows 与 macOS 办公终端能交付**资产 / 事件 / 合规**三张账单，
> 并在客户已有 ESET 的前提下形成"守门人可验证"的互补关系。

## 0. 一页纸

| 项 | 内容 |
|---|---|
| 交付物 | 办公终端采集能力（Windows + macOS）+ 部署包 + 审计导出 + ESET 集成 |
| 人力假设 | 2 名工程师（1 Windows / 1 macOS，共享层共同做），1 名兼职测试 |
| 周期 | **12–14 周**（含 1 周决策与前置） |
| 总量 | **约 95–125 人日** |
| 关键路径 | 签名/公证、MDM+PPPC、contracts 0.18.0 三仓联动 |
| 不做什么 | 屏幕/键盘/剪贴板、读内存、扫个人文件、Windows 桌面启用 exec |

## 0.5 进展（滚动更新）

| 里程碑 | 状态 | 说明 |
|---|---|---|
| **M0 决策与前置** | ⏳ | D1–D8 待签字；签名/MDM/ESET 四项外部前置未启动 |
| **M1 共享地基** | ✅ 代码侧完成 | contracts 0.18.0 发布；api 0.17 / metrics 0.25 / validate 0.16 联动发布；agentd 四依赖同步抬版；三个探针全部注册 |
| **M2 Windows 资产** | ✅ 完成 | `session`（WTS）、`autostart`（四来源）、`device`（USBSTOR + SetupAPI 在位）、`package`（Uninstall + build/UBR）、合规事实（BitLocker + 域/AAD 加入）均已实现 |
| **M3 macOS 资产** | ⬜ 未开始 | unified log / 会话 / package / FileVault 均未做 |
| **M4 事件与持久化** | 🟡 部分 | Windows `persistence` 与 `sessions` 两题已可用；USB 排障题未做 |
| **M5 集成** | ⬜ 未开始 | ESET syslog / lslog 未接 |
| **M6 硬化** | ⬜ 未开始 | — |

**已落地能力（Windows，真机验证）**

| 面/题 | 数据来源 | 备注 |
|---|---|---|
| `session` 面 | WTS API | 每会话一条；不含 SID（需 SYSTEM，后续用进程表反查） |
| `autostart` 面 | Run/RunOnce×6 + 启动文件夹 + 自启服务 + 任务 XML | 计划任务读 XML 而非 schtasks（避开本地化） |
| `device` 面 | USBSTOR + SetupAPI | `last_seen_at`（历史）与 `present`（在位）分列，三值语义 |
| `investigate persistence` | 复用 autostart | 4 类可疑 token（未加引号的服务路径/LOLBin/编码 PowerShell/用户可写目录） |
| ~~`investigate sessions`~~ | 已退役（0.70.0 调查收敛）：并入发现面 `session` | 不再经调查通道 |
| 合规事实 `host.encryption.*` | `Get-BitLockerVolume`（PowerShell + JSON） | 卷级 protection/status/method；**恢复密钥永不读取** |
| 合规事实 `host.join.*` | `dsregcmd /status` | domain_joined / azure_ad_joined / hybrid_joined / workgroup |

> 两条合规事实都带缓存（成功 1h / 失败 5min）：它们都是"一年变一次"的事实，
> 而取数要起 PowerShell，每个 tick 都问纯属浪费（未缓存时全量测试从 66s 涨到 112s）。

**评审发现并已修复**：`autostart` / `device` 的非 Windows 分支引用了 windows-only 类型
（`version::Entry`），在 macOS/Linux 上编译会失败——Windows CI 抓不到，属于"只在另一个平台暴露"的
一类问题。已改为只在 `#[cfg(windows)]` 分支内绑定。

---

## 1. 开工前必须签字的决策（D1–D8）

没有这 8 条，第一周就会返工。建议一次性开会过完，结论写回本文。

| # | 决策 | 建议 | 影响 |
|---|---|---|---|
| **D1** | 新增哪些发现面 | 新增 `session`（用户会话）、`autostart`（持久化）、`device`（USB/外设）；**软件与补丁复用已有的 `package` 面**（契约里早就有，agentd 没实现） | 决定 contracts 版本与三仓联动次数 |
| **D2** | 采集开关用新机制还是复用策略表 | **复用现有 `aspect-policies`**（aspect × platform × `enabled_by_default` × 间隔），不新造"能力位" | 省 5–7 人日，且与现有下发链路一致 |
| **D3** | macOS 日志源怎么采 | `log show --style ndjson --start <游标>` 轮询（无需额外 entitlement）；OSLogStore API 作为后续优化 | 决定 macOS 是否卡在 Apple 审核 |
| **D4** | 是否做"按用户"采集（读用户目录/浏览器） | **不做**。只采会话身份与系统级证据，个人目录不碰 | 规避隐私红线与 impersonation 复杂度 |
| **D5** | Windows 桌面是否启用 exec 执行面 | **不启用**（保持空集合） | 避免"能动手"带来的责任与攻击面 |
| **D6** | ESET 集成先做哪条 | **先 Linux `lslog --csv`**（零配置、复用 exporter 机制），Windows PROTECT syslog 随后 | 用 Linux 环境先验证交叉规则 |
| **D7** | 签名/公证/MDM 谁负责、何时到位 | Windows 证书 + Apple Developer + 客户侧 MDM/PPPC，**必须在 M1 结束前到位** | 不到位则 M4 起无法真机验证 |
| **D8** | 隐私红线与客户告知模板 | 采用方案稿 §7 红线，输出一页《采集说明》给客户 | 影响销售与法务 |

## 2. 契约与三仓联动（这是最贵的协调项）

新增 3 个 aspect 意味着 **contracts → 网关 → 知识库 → agentd** 四处一起动，建议**一次性合批**：

| 步骤 | 仓库 | 内容 | 验收 |
|---|---|---|---|
| 1 | wist-contracts | `DISCOVERY_ASPECTS` += `session` / `autostart` / `device`；版本 **0.18.0**；CHANGELOG 写明"办公终端三面" | `cargo test --lib` 全绿；发布 crates.io |
| 2 | wist-gateway | 默认策略表补三行（间隔/平台：`session` 300s、`autostart` 900s、`device` 900s）；夹具表同步 | `cargo test` 绿（Linux CI） |
| 3 | wist-knowledge | `aspect-policies.toml` 补三行，`policy_version` +1 | TOML 可解析、行数一致 |
| 4 | wist-agentd | 三个探针 + 平台闸 + 守卫测试（探针名 ⊂ `DISCOVERY_ASPECTS`） | Windows/macOS 真机各一条 live 测试 |

> 顺序不可乱：contracts 先发，网关与知识库必须在 agentd 之前合（否则策略表校验失败）。

## 3. 里程碑与工作分解

### M0 决策与前置（第 1 周，3–5 人日）

- [ ] D1–D8 签字，写回本文
- [ ] 申请 Windows 代码签名证书、Apple Developer 账号（公证用）
- [ ] 客户/内网准备 Intune 或 Jamf 试点、PPPC 描述文件草案
- [ ] ESET：确认客户版本（On-Prem/Cloud）、开 syslog 的流程；Linux 侧确认 `lslog` 路径与版本
- [ ] 建分支：`feat/work-endpoint`（agentd）、`feat/work-endpoint-aspects`（contracts）、网关与知识库各一条

### M1 共享地基（第 2–3 周，12–16 人日）

| 任务 | 人日 | 验收 |
|---|---|---|
| contracts 0.18.0（三面 + 发布） | 2 | crates.io 可拉取 |
| 网关默认表 + 夹具补三行 | 2 | CI 绿 |
| 知识库策略行 + `policy_version` | 1 | 解析通过 |
| 三个探针骨架（返回 `unobserved` + 原因，先不采集） | 3 | 平台闸断言：未实现时明确拒绝而非空集 |
| 采集开关走策略表（确认 aspect-policies 覆盖） | 2 | 关掉某个 aspect → 该面不产出 |
| 会话探针（Windows WTS + macOS utmp） | 5–7 | 多会话机器上每人一条 |
| 测试基线脚本（多语言/无管理员/域与 AAD） | 2 | 一台机器 10 分钟跑完 |

### M2 Windows 资产（第 4–5 周，16–22 人日）

| 任务 | 人日 | 验收 |
|---|---|---|
| `package` 面：软件清单（注册表 Uninstall + Appx/MSIX） | 6–8 | 与 `wmic product` 抽样 ≥95% |
| 补丁/KB 清单 | 3–4 | 与 `Get-HotFix` 抽样一致 |
| BitLocker / 域·AAD 加入状态 | 3–4 | 关闭加密时明确显示 |
| 与 ESET 共存验证（服务枚举、受保护进程、IO） | 2–3 | 真实 ESET 机器上不误报故障 |
| Windows 真机测试（含 Server 与桌面各一台） | 2–3 | 全绿 |

### M3 macOS 资产（第 4–6 周，18–24 人日）

| 任务 | 人日 | 验收 |
|---|---|---|
| **unified log 采集**（`log show --style ndjson`、增量游标、字段归一） | 8–12 | 断点续采不丢不重 |
| 会话探针 | 4–6 | 与 `who` 一致 |
| `package` 面（`/Applications` + `pkgutil` + 可选 Homebrew） | 5–7 | 与 `pkgutil --pkgs` 抽样一致 |
| FileVault / MDM 注册状态 | 4–6 | 关闭加密可见 |
| PKG 打包 + 签名 + **公证** + PPPC | 8–12 | Gatekeeper 放行；FDA 生效 |

### M4 事件与持久化（第 7–9 周，20–26 人日）

| 任务 | 人日 | 验收 |
|---|---|---|
| `autostart` Windows（Run/Tasks/Services/WMI/BITS） | 8–10 | 手工加 Run key → 5 分钟内可见 |
| `autostart` macOS（LaunchAgents/Daemons/LoginItems） | 6–8 | 手工加 LaunchAgent → 5 分钟内可见 |
| `device` USB（Win: USBSTOR/SetupAPI；mac: IOKit/ioreg） | 7–11 | 插入 → 1 分钟内可见（序列号） |
| 排障题补齐：accounts / persistence / exposure | 8–10 | 两平台各一条 live 测试 |
| 隐私脱敏（用户名/路径/命令行） | 5–7 | 导出不含明文 |

### M5 集成与交付（第 10–11 周，12–18 人日）

| 任务 | 人日 | 验收 |
|---|---|---|
| ESET `lslog --csv` exporter（Linux 先行） | 3–5 | 构造 CSV 单测 + 真机一次 |
| 双源交叉规则 v1（报了还在跑 / 可疑没报） | 5–7 | 两条规则可复现 |
| ESET PROTECT syslog 接入（Windows） | 5–8 | 三条事件字段映射正确 |
| 审计导出（登录/补丁率/加密状态） | 4–6 | 一份可交审计的报告 |
| 部署文档（Intune/Jamf/PPPC/syslog 配置） | 3–4 | 客户 IT 可按文档独立完成 |

### M6 硬化与发布（第 12–14 周，10–14 人日）

- [ ] 测试矩阵：Win10 22H2 / Win11 24H2 / macOS 14 / macOS 15；中英文；无管理员；域与 AAD
- [ ] 性能预算：CPU < 2%、内存 < 80MB、磁盘写 < 50MB/天（办公机常态）
- [ ] 升级与回滚演练（两个真实版本之间）
- [ ] 发布检查清单扩展（办公终端一节）
- [ ] 一页《采集说明》交付客户（D8）

## 4. 依赖关系（关键路径）

```
D1-D8 签字
   └─> contracts 0.18.0 ──> 网关默认表 ──> 知识库策略行 ──> agentd 探针
                                                       ├─> 会话（Win/mac）
                                                       ├─> package（Win/mac）
                                                       ├─> autostart（Win/mac）
                                                       └─> device（Win/mac）
签名/公证/MDM（D7） ────────────────────────────────────┘（M4 起必需）
ESET 租户/syslog 配置 ─────────────────────────────────> M5
```

**两条会拖死进度的前置**：签名证书（Windows 证书签发、Apple 公证账号审核）与
MDM/PPPC（macOS 的 FDA 只能靠 MDM 下发）。这两件在 M0 就要启动，等 M3 再办必然滑期。

## 5. 风险登记

| 风险 | 概率 | 影响 | 缓解 |
|---|---|---|---|
| Apple 公证/PPPC 审批超期 | 中 | macOS 无法真机验证 | M0 就提交；先用本地 ad-hoc 签名做开发验证 |
| contracts 三仓联动返工 | 中 | 整体滑 1–2 周 | 三面一次合批；网关/知识库在 agentd 之前合 |
| macOS unified log 量大 | 高 | 磁盘/CPU 超预算 | 服务端下推 predicate 过滤；本地按类别白名单 |
| ESET syslog 客户不配合 | 中 | 双源交叉无法上线 | Linux `lslog` 先行，Windows 走"客户配置后才生效"的 C 档降级 |
| 桌面隐私争议 | 中 | 销售受阻 | D8 一页说明 + 默认关高敏面（浏览器/USB 可选） |
| Windows 桌面受 EDR 拦截 | 中 | 装不上 | 签名 + 客户白名单；安装说明里写明排除项 |

## 6. 完成定义（DoD）

一个能力算"完成"必须同时满足：

1. 有**真机**测试（不是只跑 mock），且失败路径给明确原因（`unobserved` + reason，不返回空集冒充"没有"）；
2. 探针名在 `DISCOVERY_ASPECTS` 内（守卫测试）；
3. 平台不支持的路径**明确拒绝**并说清边界；
4. 关闭该 aspect 后确实不产出（策略表生效）；
5. 隐私：默认不采高敏字段，导出前脱敏；
6. 有对应的验收断言写进本文或测试。

## 7. 第一周就能开工的具体动作

```bash
# 1) 分支
cd wist-agentd        && git checkout -b feat/work-endpoint
cd wist-contracts     && git checkout -b feat/work-endpoint-aspects
cd wist-gateway       && git checkout -b feat/work-endpoint-aspects
cd wist-knowledge     && git checkout -b feat/work-endpoint-aspects

# 2) contracts：三个 aspect 先加进去（agentd 探针随后）
#    DISCOVERY_ASPECTS = [... , "session", "autostart", "device"]

# 3) agentd：先写三个"明确未实现"的探针骨架 + 平台闸测试
#    这样哪怕采集还没写，网关下发这三个 aspect 时也不会得到空集
```

**先做"拒绝"再做"采集"**：这是我们这条线最值钱的纪律——未实现必须说出来，
否则页面上就是"这个面永远没数据"，没人会去查。

# 更新日志

本文件记录 `wist-agentd` 的所有重要变更。格式遵循 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，
版本号遵循[语义化版本](https://semver.org/lang/zh-CN/)。

## [0.93.4-alpha] - 2027-01-03

### 修复

- Windows 服务软件身份解析支持未加引号的带空格可执行路径（如 SQL Server 服务），
  服务不再因路径被截断而丢失包名/版本。
- 治理软件同一部署位重复的监听地址按 `(protocol, bind_ip, port)` 去重，
  多个 worker 共享端口时不再重复上报相同 listener。
- Linux systemd 单元的软件身份解析按 `systemctl show` 实际属性顺序配对 `Id` 与
  `ExecStart`，修复单元与软件包错配（如 `crond` 被识别成 `dbus-broker`、`sshd` 被识别成 `systemd`）。

## [0.93.3-alpha] - 2027-01-02

### 修复

- 外部地址可访问性调查：本机公网地址的外部探测 SYN 即使信标（TTL/DSCP）未匹配，也只作为
  该本机地址:端口的入站证据，不再把其它主机同端口的外部目标误判为「无法确认」（按端口扣除
  本机地址外部探测的预期连接数；超出预算的多余入站 SYN 仍保持「无法确认」）。
- 报告「证伪：源 IP + 源端口可用于归属本机」不再混入经探针目标交叉确认的条目（两者不是同一连接）。

## [0.93.2-alpha] - 2027-01-02

### 修复

- 外部地址可访问性调查：当外部目标地址就是本机公网地址、且同一次调查的探针目标已确认本机在
  该端口收到入站 TCP SYN（含端口映射到本机端口的场景）时，直接确认为「终止在本机」，不再把
  本机公网 IP 的端口误判为「未到达本机」并汇总成「本机无暴露面」（修复与 `exposure.reachability`
  结论自相矛盾的问题）。
- 外部地址可访问性调查：探测窗口内出现端口匹配、但源元组/探测信标未对上的入站 SYN 时改为
  「无法确认」并给出观测到的 TTL/TOS，不再判成「未到达本机」；「本机无暴露面」只在本机没有
  任何端口匹配入站 SYN 时才会出现。

## [0.93.1-alpha] - 2027-01-02

### 修复

- 暴露面入站观测在 Linux 改用 `AF_PACKET` 链路层抓包（DNAT 之前），修复宿主机将端口发布到容器
  （`docker-proxy` / iptables DNAT）时看不到入站 SYN、把真实到达的连接误判为
  `terminated_at_host=not_exposed` /「本机无暴露面」的问题；`AF_PACKET` 不可用时退回
  `AF_INET` raw 套接字。
- 外部地址本机归属匹配除灯塔目标时间窗外，也接受本机观测窗口（认领前到认领结束），
  避免本机与灯塔时钟偏差把真实到达的 SYN 挤出几毫秒窗口而错判 `not_exposed`。

### 变更

- 暴露面调查结果中文文案统一：探测结果「可达」改为「可访问」（机器 token `reachable` 等不变）。

## [0.93.0-alpha] - 2027-01-01

### 新增

- 软件清单（`package` 面）明细上报 `package.product_id` / `package.category`：
  Windows / Linux 按知识库 `server-software.toml` 产品层匹配，Linux 包名先做词尾数字归一
  （`apache2` → `apache`）；`os` / `os_update` 条目不做产品匹配。
- `refresh_facts` 被接受（或 `refresh --only facts`）时，在强制重采后立即上送一帧发现快照
  （DSNAP），事件发现可立即拿到最新软件清单；仍受快照开关 / 上送授权 / tcp 输出约束。

### 变更

- 知识库模式表支持产品层（`products[]`）：按产品匹配（匹配位置最靠右 > 更长 pattern >
  文件顺序）；旧网关 / 旧落盘 / 内置表自动从分类派生兼容产品层。

## [0.92.1-alpha] - 2027-01-01

### 变更

- Windows 软件身份解析顺序调整为 **PE 自报优先**（`windows-file-version` → `windows-installed`）：
  exe 自己的 ProductName / ProductVersion 优先于外层 Uninstall 安装器的 `InstallLocation`
  前缀匹配（如 iWebEditor 内嵌的 `nginx.exe` 现在归到 `nginx`，不再被归成
  `iWebEditor DocumentServer`）；Windows 系统产品名（`Microsoft® Windows® Operating System`
  等）不作为软件名，仍回退注册表解析。

## [0.92.0-alpha] - 2027-01-01

### 新增

- Windows 软件身份解析补齐（解决常见服务/便携部署拿不到程序名与版本）：
  - Uninstall 注册表 `InstallLocation` 缺失时按 `DisplayIcon` / `UninstallString` 推安装目录
    （宽目录与 `msiexec.exe` 等通用卸载器直接丢弃）；
  - 新增 PE 版本资源解析器（`file_version` 来源）：便携 / bundled / 包装器拉起的 exe
    也能自报 ProductName / ProductVersion；
  - 服务发现补充 `service.application.path`：nssm（注册表 `Parameters\Application`）与
    WinSW（同名 `.xml` 的 `<executable>`）背后真实 exe，服务停止也能识别，治理软件清单
    不再只依赖进程 PID 映射；
  - Windows 进程发现补 JVM 主类 / jar 提取（支持 `java.exe` / `javaw.exe` 与反斜杠路径）。

## [0.91.0-alpha] - 2026-12-31

### 修复

- Windows `investigate disk` 默认扫描根不再固定系统盘（`C:\`）：所有平台统一取占用率最高的
  文件系统挂载点（修复 `disk.filesystems` 第 1 行是 `D:\ 92.1%`、后面却去扫 `C:\` 的不一致）。

### 新增

- Windows `package` 软件清单新增「SCM 服务二进制路径」与「运行中进程映像名」两个来源：
  常见服务（nginx / mysql / redis 等）以 zip 解压 + 注册服务或裸跑部署、不写 Uninstall 注册表时，
  也能以可执行名（`nginx.exe` / `mysqld.exe` / `w3wp.exe` / `sqlservr.exe` …）进入软件清单；
  只在命中 `server-software.toml` 白名单时上报，已在命中白名单的安装目录下不重复报；
  去重键带安装目录（同名 exe 装在不同目录是两安装）；停止状态的包装器服务
  （nssm/WinSW）按显示名/服务名兜底；摘要新增 `package.service_status` /
  `package.process_status`，读取失败进 `unobserved`。进程列表只刷 exe 路径（不刷内存/CPU）。

## [0.90.2-alpha] - 2026-12-30

### 文档

- 补齐 Windows 新增安全事件采集说明与本地前置条件：覆盖 Security（4776、4699、4946、4947、
  5140、5145）、RDP（1149）、WinRM（91）、WMI（5858）、TaskScheduler（106/140/141）与
  Defender（1150/1151/5001/5007/5013）及对应审计策略 / 日志通道要求。

## [0.90.1-alpha] - 2026-12-30

### 修复

- Windows 补上 agent 自观测的 CPU / 内存读数：机队列里的「内存」「CPU 单核」不再显示 `—`。
  此前 `self_obs` 只在 Linux / macOS 实现，Windows 恒返回 `None`，导致 `agent_memory_bytes`
  与 `agent_cpu_ratio` 序列缺失。现通过 `GetProcessMemoryInfo`（工作集）与 `GetProcessTimes`
  （内核 + 用户态累计时间，100ns tick）采集。

## [0.90.0-alpha] - 2026-12-30

### 新增

- 暴露面调查产出的扩展事实升到 `wist.extfact.exposure/v4`，把调查报告里已有的证据
  补进结构化事实，Atlas 面板不再只能靠反推：
  - 顶层 `external_probes[]`：灯塔展示名、探测模式、灯塔任务号、探测窗口与覆盖
    （读到 / 被拒 / 跳过）；
  - 顶层 `external_targets[]`：全量外部地址扫描清单（含 0 开放端口被跳过的地址、
    `scan_state` / `scan_open_ports_count` / `scan_scanned_at` / `scan_truncated`）；
  - 顶层 `external_claims[]`：报告「证明 / 证伪 / 未决」的命题与证据；
  - `external_reachability[]` 逐目标补 `latency_ms` / `started_at` / `finished_at` /
    `hit_ttl` / `hit_tos` / `source_ip` / `source_port`（灯塔侧源元组）。

## [0.89.2-alpha] - 2026-12-30

### 修复

- 缺中间 CA 链的客户端证书（leaf-only）不再「一张证书只试一次」：
  `renewal_ledger` 新增 `leaf_only_repair_at`，同一张 leaf-only 证书失败后按
  **6 小时冷却期**重试（旧台账无时间戳的允许立即重试一次）。网关后来具备拼链能力
  （`agent-ca.center.pem` 到位 / 网关 ≥ 0.32.0）时，存量 leaf-only 证书无需人工干预即可
  在下一轮 1 小时巡检中自愈。

## [0.89.0-alpha] - 2026-12-29

### 新增

- 软件资产跨平台采集：
  - 新增治理软件身份解析框架 `discovery/software_identity`（`SoftwareResolver` /
    `ResolverSet` / `TargetKind` / `ClaimSource`）：Linux（dpkg/rpm + systemd `ExecStart`）、
    macOS（`.app` Info.plist）、Windows（Uninstall 注册表 / Appx，按 `install_location`
    最长前缀匹配，新增 `windows_service` 锚点，共享 `svchost` 不猜）；
  - `governed_software[]` 写入规范产品 id（`wist-contracts 0.27.5` 的 `GovernedSoftware.product_id`）；
  - Linux `package` 面新增已装服务器软件明细（`discovery/package_linux.rs`：`dpkg-query -W`
    / `rpm -qa` → 知识库 `server-software.toml` 过滤 → `kind = package` 明细 + 摘要，1000 上限；
    匹配前包名词尾数字归一，保留原始包名；`/etc/os-release` 产 `kind = os`）；
  - Windows `package` 明细按服务器软件白名单过滤，`os` / `os_update` 始终保留；
- 新增统一模式表下发消费 `control/pattern_table.rs`：一次拉取
  `POST /api/v1/agent/knowledge-tables:poll`（`server-software` / `security-libraries` /
  `governed-software` 三张知识库表），逐表落盘 `state/<table>.json`、启动恢复、
  sanitize 截断，网关未下发/旧网关 404/网络失败回落到内置最小集。

### 变更

- 治理软件类别规则、安全相关共享库白名单、服务器软件白名单迁到 `wist-knowledge`
  （`governed-software.toml` / `security-libraries.toml` / `server-software.toml`），
  agentd 删硬编码 `RULES` / `WHITELIST` / `SERVER_SOFTWARE`，改读 `control::pattern_table::active()`；
  `discovery/library.rs` 白名单同步改为知识库下发（匹配语义不变）。
- `wist-contracts` 升级到 `0.27.5`（本地联调期 `[patch.crates-io]` 走 path，
  contracts 发布后需注回 registry）。
- 补单测：模式表严格解析/sanitize/落盘/内置兑底、Linux 软件明细解析过滤与上限、
  治理软件跨平台身份解析；更新平台采集能力与共享库设计文档。

## [0.88.5-alpha] - 2026-12-29

### 变更

- `exposure.external_reachability` 报告正文改为「结论 / 证明 / 证伪 / 未决」结构（中英同步）：
  - `结论：` 先行：有 confirmed 时写「本机对互联网暴露面：确认暴露 N 个端口（`tcp/v4/<ip>:<port>`…）」，
    再列 reachable / confirmed / not_exposed / unconfirmed 计数；全 `not_exposed` 仍写「本机无暴露面」。
  - `证明：` 逐 confirmed 目标给「命题 + 证据」：灯塔窗口/观测源 IP、目标信标 `ttl/tos（DSCP）`、
    本机入站 SYN 源元组 → 本机端口、入站 TTL（跳数 = 信标 TTL − 入站 TTL）与 TOS（DSCP）、
    归属依据（`inbound_match`）。
  - `证伪：` 列「命题 + 证据」：其余可达外部 IP:端口终止在本机（各目标 DSCP + 0 条可归属入站 SYN
    → `not_exposed`）、源 IP+源端口可用于归属本机（NAT 改写源元组 → 改用信标）、
    N 个扫描无开放端口的外部地址存在暴露、本机其他端口无暴露/应用层归属未测的边界。
  - `未决：`（有 unconfirmed / 未测地址 / 扫描不完整时）：逐目标给出原因（观测器不可用、
    多条候选或共享、不可验证、outcome 非 reachable）；行级 `note` 机器串与 `rows` 不变。
- 扩展事实 `external_reachability[]` 补归属证据字段：`inbound_match` / `marker_ttl` / `marker_tos` /
  `marker_hops` / `dscp_cleared` / `inbound_ambiguous`（contracts 0.27.4）。

## [0.88.4-alpha] - 2026-12-29

### 新增

- 外部可达性本机入站归属改为三层判定：
  1. 灯塔本地源 IP + 源端口完全匹配 → `confirmed`（`inbound_match=source_tuple`）；
  2. 探测信标（IP TTL 跳数 `1..=64` + DSCP 高 6 位）匹配 → `confirmed`（`inbound_match=probe_marker`；
     DSCP 被清零时退回 TTL 并标 `dscp_cleared=true`）；
  3. 0 条可归属入站 SYN、观测器可用且时间窗可验证 → `terminated_at_host=not_exposed`；
     多条候选/被他目标共享 → `inbound_ambiguous=true` + `unconfirmed`。
- 认领请求新增 `probe_marker { ttl_base, tos_base }`（`ttl_base ∈ 190..=205` 随机）；
  旧灯塔因 `deny_unknown_fields` 返回 400/422 时自动去掉该字段重试一次。
- 报告：全部目标 `not_exposed`（无部分扫描/未测地址）时标题与结论写「本机无暴露面」；
  扫描已完成且 `open_ports_count=0` 的地址不阻塞该结论；
  note 新增 `inbound_match` / `marker_hops` / `dscp_cleared`，事实闭集接受 `not_exposed`（contracts 0.27.3）。

### 修复

- 信标命中支持未知端口映射（外部端口 → 内网端口不同且无 `port_mappings` 时仍可归属）；
  同 IP 多端口结果优先归属到目的端口命中的结果，避免共享信标互相争抢导致全歧义。
- 入站观测解析 IP 头 TTL/TOS；新灯塔未落实信标时保持可验证=false（不误判 `not_exposed`）。

## [0.88.3-alpha] - 2026-12-28

### 变更

- 外部地址可达性报告歧义文案更准确：统计单位改为「目标端口 / target result(s)」；
  补充 NAT 改写源端口时 `source_port` 不匹配保持 `terminated_at_host=unconfirmed` 的回归用例。

## [0.88.2-alpha] - 2026-12-28

### 修复

- 外部地址本机入站 SYN 改为**全局唯一归属**：同一 SYN 只能确认一个外部目标；
  多个外部目标共享同一 SYN 或单目标多条候选时全部保持 `terminated_at_host=unconfirmed`，
  并在报告 note 标 `inbound_ambiguous=true`、detail 说明无法唯一归属，不再重复使用同一 SYN。
- 支持灯塔回传的 `source_port`（`wist-contracts 0.27.2`）：带源端口时只匹配该源端口的入站 SYN，
  让并发探测的外部目标各自唯一确认；NAT 改写源端口或旧灯塔缺字段时宁可不确认。

## [0.88.1-alpha] - 2026-12-28

### 修复

- 适配外部端口扫描状态 `pending`（灯塔 claim 只读缓存、后台扫描完成前返回 `pending`）：
  报告与扩展事实保留 `scan_state=pending`，按扫描未完成证据处理，不读成「未暴露」；
  依赖 `wist-contracts 0.27.1`。

## [0.88.0-alpha] - 2026-12-28

### 新增

- **外部地址可达性实测（P3）**：报告新增可选节 `exposure.external_reachability`，逐行
  `tcp/v4/<外部IP>:<端口>` / `value=outcome`，`note` 带 `external_ip` / `external_port` /
  `external_kind` / `external_sharing` / `local_port` / `terminated_at_host` / `local_inbound` /
  `port_source` / `scan_state` / `scanned_at` / `scan_expires_at` / `vantage` 等 token（中英
  `note_en` 同步）；只有 `reachable` 且在目标 `started_at..finished_at` 时间窗内唯一匹配本机
  入站 SYN 才 `terminated_at_host=confirmed`（优先用 `port_mappings.internal_port` 匹配，否则按
  外部端口），有歧义/无匹配/观测不可用保持 `unconfirmed`；无外部目标省略节，扫描失败/无结果
  记为 `unknown` 而非「未暴露」。
- 本机入站 SYN 观测扩展为全端口模式（`investigate_inbound::start_all`），可捕获端口映射后的
  本地端口；`InboundSyn` 记录观测时刻用于时间窗对齐。
- 暴露面扩展事实升级为 `wist.extfact.exposure/v3`，新增 `external_reachability[]`
  （字段按契约 §18.5）；消费 lighthouse 返回的 `external_targets[].results[]`（旧灯塔缺省为空时
  按未执行处理，不写「未暴露」）。

## [0.87.1-alpha] - 2026-12-28

### 修复

- 调查报告 / 扩展事实经数据面 TLS 上送后出现「已回传但报告列表看不到」：发送完一次性控制帧后
  优雅关闭连接（flush + shutdown 并等待对端读完），避免较大报告（含中英双语的 exposure 6 项证据）
  在连接立刻关闭时被数据面丢弃。

## [0.87.0-alpha] - 2026-12-28

### 新增

- 暴露面调查在灯塔认领窗口内直接做本机入站 SYN 观测（Linux + `CAP_NET_RAW`）：
  `tcp/v4` 且结果为 `reachable` / `refused` 的目标在探测窗内看到入站 TCP SYN 时，报告写
  `terminated_at_host=confirmed` 与 `local_inbound=syn_from_<IP>:<port>`；未命中 / 不可用分别写
  `not_observed` / `unavailable`，不再需要事后关联流量库。
- 暴露面报告（`exposure.listeners` / `exposure.reachability`）提供中英双语：新增 `title_en` /
  `detail_en` / `hint_en` / `note_en` / `limits_en` / `verdict_en`；中文原字段保持不变，旧报告回退中文。
- 暴露面报告可读性：`detail` 的枚举值翻成中文 / 英文短语，新增本机入站观测行，全 `timeout` 报告
  不额外输出无关观测行。

## [0.86.1-alpha] - 2026-12-28

### 修复

- 暴露面报告 limits 说明改为「探测方式 `tcp_handshake_only`：只发起 TCP 连接；成功则握手后立即关闭，
  不发送应用层数据」，避免 `timeout` 行被误读为已发生 TCP 握手。

## [0.86.0-alpha] - 2026-12-28

### 修复

- 互联网灯塔（`kind = "internet"`）忽略灯塔侧网段：报告标题/标签、扩展事实 `vantage_network`
  与 `reachability_directions[]` 都不再使用 `network`（回落灯塔 endpoint），避免旧 center
  残留的 VPC 私网被展示成 `internet（灯塔侧 10.168.0.0/24 → 本机 …）`。

## [0.85.0-alpha] - 2026-12-28

### 新增

- 暴露面扩展事实升级到 `wist.extfact.exposure/v2`：逐端口实测新增灯塔侧网段
  `vantage_network` 与方向结论 `direction`；新增逐灯塔 `reachability_directions[]`
  （含认领失败灯塔的 `failure_class`），在 Atlas 中可直接回答「与哪个网络之间可出/可入」。
- 暴露面报告展示灯塔侧网段：`internal-DAYU01（灯塔侧 10.168.0.0/24 → 本机 10.158.0.10）`；
  灯塔未上报网段时回落 endpoint，再缺仅显示灯塔标签。

### 变更

- 依赖跟进：`wist-contracts` 0.25.0、`wist-api` 0.25、`wist-metrics` 0.34、
  `wist-validate` 0.24。

## [0.84.0-alpha] - 2026-12-27

### 变更

- `exposure.reachability` 报告直接给出方向结论：title 与 `结论：` 首句写「与 <灯塔> 网络：
  可出不可入 / 可出可入 / 可出，入向部分可达 / 不可出，入向未测 / 出向网络可达但 TLS 失败」
  等，并分别列明出向（认领请求）与入向（回连 + 验证端口）依据；认领失败同样先给方向结论。
- 单次调查单任务最多提交 **256** 个监听端口（与 light-ctrl 默认上限对齐，认领请求体不超 8KB）；
  超出时在 `limits` 写未探测数量；灯塔按许可 `max_targets` 返回不足时记 `coverage.skipped` 与
  未测说明；目标数 > 32 时 `detail` 附带紧凑 `端口结果：...` 行，上行 64KiB 退化去掉 rows 后
  仍保留完整端口清单。

### 修复

- 监听扫描不完整（`exposure.listeners` 非 OK）时不再拿部分发现的端口去认领灯塔，统一写
  `外部可达性实测未执行` + `unknown`。
- 校验灯塔响应里的目标端口必须属于本次提交集合；返回未提交端口按 `class=response` 落
  `unknown`，不写进报告（防扩大探测范围）。
- Windows 补齐本机 IPv4 地址枚举，`egress_attribution=direct_interface` 不再永远缺失。
- outcome 比较统一去首尾空白，与 tally 口径一致。

## [0.83.1-alpha] - 2026-12-27

### 修复

- 客户端证书缺中间 CA 链时自动补链续期：网关自 0.32.0 起才会把中心 CA-G 签发的
  agent CA 中间证书拼进 `client.crt.pem`，存量旧证书只有 leaf，而共享互联网灯塔只信
  中心 CA-G 根，mTLS 认领会报 `UnknownCA` / `UnknownIssuer`。agentd 现在读到「有效期还长
  但只有 leaf」的证书时会主动续期一次拿带链证书；同一张证书只试一次 —— 对端网关仍回
  leaf-only 时把该证书的 `not_after` 记进续期台账（`renewal.json`），换证书前不重复续期。
- `refresh --only credentials` 改为**强制续期**：不看剩余有效期，立刻续一张新证书
  （过期 / 无本地证书仍按终态 `needs_reinstall` 处理）。供网关管理面对存量 agent 批量补链。

## [0.83.0-alpha] - 2026-12-27

### 变更

- `exposure.reachability` 报告结论先行、分段可读：`title` 写成结论（如
  `外部可达性实测：3 个目标均超时`），`detail` 改为多行
  `结论：` / `观测：` / `目标：` / `本机侧判断：` / `声明：`；认领失败同样先给
  `结论：` + 人话摘要（如 `外部可达性实测未完成：请求超时`），错误链另起 `原因：` 行；
  行级 `note` 统一 `; ` 分隔（修正 `latency_ms` 后缺分号与 `;;`）。
  仍保持 `judged=false` 与「失败/未测 ≠ 未暴露」口径；`render_text` 逐行缩进、
  `summary` 折成单行。

## [0.82.1-alpha] - 2026-12-27

### 修复

- `exposure.reachability` 灯塔认领失败不再只有一句 `error sending request for url (…)`：
  错误链补出 reqwest 的 `source()`（DNS / 建连 / TLS / 超时），报告写
  `认领失败（class=dns|connect|timeout|tls|http_rejected|response|config|other）` 并附
  「失败分类 <分类>：<下一步查什么>」limit，同时打 `event=LightClaimFailed` warn 日志。
  失败/未测仍记 `unknown`（不是「未暴露」）。
- `exposure.reachability` 对 `timeout` 目标增加 agentd 本机侧判断：每条 row 标
  `local_listener=listen_at_scan|not_in_scan|unscoped`，`detail` 追加「本机侧判断」——
  目标在 LISTEN 快照中说明快照时服务在监听；agentd 自身验证端口也 timeout/unreachable 且
  尚无目标收到响应（reachable/refused）→ 主机级入向路径不通；已有目标收到响应 → 按端口
  差异归因；验证端口 verified → 更像逐端口过滤。仍是证据与归因提示，不是安全判定。
- `weak-passwords` 拉取网关字典时校验响应契约：`api_version` / `kind` 不符、`schema` 不认识或
  `available=false` 时拒绝该响应并报明确原因（继续走本地缓存回退），不再把非预期响应当字典
  内容使用；`weak-passwords.dictionary` 的 `note` 行改为在 `value` 列展示提示文本；usage
  文案改为“gateway weak-password dictionary”。
- 清理本地 `gx run lint` 的 clippy 告警（跨平台 `cfg_attr(allow(dead_code))`、参数与循环写法、
  测试属性重复等），不改变运行时行为。

## [0.82.0-alpha] - 2026-12-27

### 变更

- 暴露面网络暴露等级扩充到 `0..=4`：新增 `2` 开发网、`3` 生产网、`4` 机密网；
  `threat_level` 声明映射调整为 `0→high` / `1→medium` / `2,3→low` / `4→none`。
  `exposure` 命令参数宽容解析 `0..=4`，扩展事实同步依赖 `wist-contracts 0.24.5`。

## [0.81.1-alpha] - 2026-12-27

### 修复

- `investigate weak-passwords` 的 CLI 路径补上运行时身份注入（与守护进程 / `diagnose` / 升级器同口径）：
  从 state 注入 `agent_id` 与凭据身份；此前请求体 `agent_id` 为空，会被网关 mTLS 证书认证拒成
  `401 certificate_mismatch`（首次运行报“弱口令字典不可用”，仅在本地已有缓存时才能回退成功）。

### 测试

- 新增 `load_optional_config_restores_runtime_identity_from_state` 单测，钉住 CLI 读取配置时注入 state 身份。

## [0.81.0-alpha] - 2026-12-27

### 变更

- `weak-passwords` 字典来源换成成熟来源：SecLists（MIT）Common-Credentials
  `xato-net-10-million-passwords-10000.txt`（10,000 条按出现频率从高到低，固定 commit `c205c36a`）；
  `weak-passwords.dictionary` 增加 `version` 行，展示独立字典库制品版本（网关 `:poll` 响应与
  本地缓存透传 `version`，旧缓存缺失时显示 `unknown`）。
- `weak-passwords` 每账号候选上限从 5000 提到 10000，覆盖当前 SecLists 10k 字典；
  超过上限/预算时 `not_checked` 注明实际比对进度与原因；新增哈希参数资源上限，
  超限或畸形哈希标 `unsupported_hash`（不当“未命中=强”）。
- `weak-passwords` 现代 Linux 哈希补齐：新增纯 Rust 实现的 yescrypt（`$y$`，Ubuntu 22.04+/
  Debian 12 默认）、bcrypt（`$2a/$2b/$2x/$2y$`）与 argon2（`argon2id/argon2i/argon2d`）；
  `$1$` / `$5$` / `$6$` 保持不变。慢哈希每条候选前都检查 `max_seconds` 预算；不支持的算法
  （如 `$7$` scrypt）仍标 `unsupported_hash`（未比对，不当作“未命中=强”）。

### 测试

- 新增 yescrypt（libcrypt/perl crypt 交叉向量）、bcrypt（python bcrypt / htpasswd）、
  argon2id/argon2i/argon2d（python argon2-cffi）向量单测，覆盖命中/未命中/格式非法；
  新增三种现代哈希的账号比对与脱敏断言、字典制品版本行断言。

## [0.80.0-alpha] - 2026-12-26

### 新增

- 调查面 `weak-passwords`（Linux、root）：用独立字典库 `wist-weak-passwords`（网关下发）的弱口令字典核对本机账号口令。
  启动时向网关 `POST /api/v1/agent/weak-password-dictionary:poll` 查最新字典（按 sha256 判新旧，
  缓存到 `<state_dir>/weak-passwords/`，网关不可达/旧网关 404 时回退缓存），只在本机把候选算成
  `$1$`/`$5$`/`$6$` 哈希与 `/etc/shadow` 比对；三节 `weak-passwords.dictionary` /
  `weak-passwords.accounts` / `weak-passwords.scan`。命中为 FAIL，空口令 FAIL；非 root、
  预算截断、yescrypt/bcrypt/argon2 等未实现算法标 `Unknown`/`not_checked`/`unsupported_hash`
  （不当作“未命中=强”）。报告不回传哈希/字典正文；命中口令脱敏展示（首尾字符 + 位数 + 常见弱口令排名，
  如 `p******d（共 8 位，常见弱口令第 2 名）`）。

- 暴露面报告带网关声明的网络威胁等级：`exposure` 调查参数支持可选
  `network_exposure_level`（0 互联网 / 1 办公网 / 2 受限内网 / 3 隔离，由网关管理面设置注入，
  调用方不能自报；宽容解析，越界/非数字忽略）；每条 `exposure.reachability` finding 写
  `network_exposure_level` 与声明映射的 `threat_level`（`0→high` / `1→medium` / `2→low` /
  `3→none` / 未配置 `unknown`），`detail` 末尾追加「网络暴露等级 Lx（zone，网关声明）；
  威胁等级 <threat>」。主机暴露节 `exposure.listeners` 不挂该标签，旧报告形状不变。
- 暴露面调查完成时另发一帧**扩展事实** `wist.extfact.exposure/v1`（`DSNAP` 信封
  `schema=atlas.in.extfact.v1`，topic `exposure`，与 `IVSREP` 报告共用 seq/sink），
  供 Atlas 入库并在主机视图展示：`host`、`network_exposure_level?`、`threat_level`、
  `listeners[]`（本次扫描的完整监听集合，不受 `top` 截断）、`reachability[]`
  （每个 vantage 的 `(协议, 地址族, 端口)` 的可达性结果与 `egress_attribution` / `binding_*`）。
  报告本身与旧流程不变。
- 暴露面外部可达性实测（`exposure.reachability`）：`exposure` 调查命令可带 `probe_token` +
  `lighthouses: [{lighthouse_id, vantage_id, kind, endpoint, probe_id, ca_pem?}]`（旧单灯塔
  `probe_id` + `probe_token` 形态仍可用，灯塔地址/信任锚回落 `[light].endpoint` /`ca_file`）；
  agentd 用既有客户端证书（mTLS）逐灯塔认领 `POST /api/v1/agent/probe-tasks:claim` 并上报结果，
  每台灯塔一节、按 vantage 分栏；某台灯塔不可达 / 认领失败 / 未配置 `[light]` 只把该 vantage
  记 `unknown`，不影响其它 vantage、本机 `exposure.listeners` 与 `judged=false`。
- 端口发现式提交（路线 A）：从本次暴露面调查的完整监听集合提取可测端口（TCP IPv4、非 loopback、
  去重保序，不受 `top` 展示截断影响），随认领提交 `ports`；0 个发现端口时不认领并写明确
  `unknown`（“未发现非回环 TCP IPv4 监听端口”）；`discovered_ports` 不进入报告 JSON。
- `exposure` 调查支持 macOS：通过 libproc 逐进程读取监听 socket（只取 LISTEN / 已绑定 UDP）。
- 新增 `[light]` 配置段（`endpoint` / `ca_file` / `timeout_seconds` / `allow_insecure_http`）；
  灯塔地址默认只接受 `https://`，明文 `http://` 需显式开发开关。
- 暴露面路径绑定验证（binding，P0）：认领前从 `[light].binding_port_candidates`（默认
  `[443, 80, 8443, 8080]`，空 = 关闭）挑空闲且不在发现端口里的端口临时监听（一次调查共用
  一个端口 + 一次性 nonce，短 TTL / 连接数上限，claim 结束关闭）；claim 请求带
  `binding: {port, nonce}`；灯塔从认证会话观测到的源 IP 连该端口做 HMAC 挑战应答，报告
  `exposure.reachability` 标 `egress_attribution`（`direct_interface` / `verified_path` /
  `reachable_but_unauthenticated` / `egress_only`）并记验证端口与结果，解决“出口 IP 与主机
  关系不确定”的问题。

### 修复

- 监听扫描不完整时不再当作完整结果认领灯塔：Linux 套接字表部分来源不可读 / 解析失败、
  macOS 非 root 枚举时 `exposure.listeners` 降级为 `unknown`，`exposure.reachability`
  记“监听扫描不可用或不完整”并跳过认领，避免低估暴露面。

### 测试

- 新增网络暴露等级单测：参数解析（0..=3 接受，越界/负数/字符串/布尔忽略；非 exposure 或
  无探针任务时不生效）、等级→zone/threat 映射四态 + unknown、报告 JSON 字段与 `detail`
  后缀、未发现端口节带标签；脱敏策略放行新 key；e2e 验证网关配 `network_level = 1`
  时报告 `threat_level = medium`、未配置时 `unknown`。
- 新增 reachability / 发现端口 / 监听扫描状态 / `[light]` 配置解析与 https-only 校验单测；
  覆盖发现端口集合不受 `rows` 截断、0 端口不认领、认领失败写 `unknown`、单灯失败不影响
  其他 vantage、取件号不入报告与 Debug 脱敏等。
- 新增路径绑定验证单测：候选项跳过已占用/被排除端口、临时监听回正确的 HMAC 应答、
  RFC 4231 标准 MAC 对照、认领请求携带 `binding{port,nonce}`，以及四种出口归属分类。

## [0.79.1-alpha] - 2026-12-25

### 修复

- Windows 调查与事实抽取能力正确识别**提权令牌**（管理员身份运行 / 系统服务运行），
  不再在已是管理员权限时仍上报 `privileged = false`、把报告标成“非 root 部分答案”。
- Windows `diagnose` 审计基线解析失败时，在错误详情里附带首条非空数据行，便于直接定位
  本地化 `auditpol` 输出格式（分隔符 / GUID 外观）。
- 新建本地客户端身份密钥改用 ECDSA P-384（`ECDSA_P384_SHA384`）；已有密钥不受影响。

## [0.79.0-alpha] - 2026-12-23

### 新增

- Windows 进程指标：`sys_proc::snapshot()` 使用 sysinfo 一轮进程表（pid/RSS/累计 CPU/start_time/exe；sysinfo 的 Windows 状态不可靠，`process.state` 明示 `unknown`），
  `process_probe_mode=sysinfo`，打通 `ProcessMetricsProvider` 的 `process_*` facts 与关键进程
  `exe:`/`port:` 签名；受保护进程/读不到的句柄记 unreadable，不伪造 0；`cmdline:` 明确不支持。
  身份令牌与 discovery 同源（秒级 `start_time`），补 Windows 真机单测与平台/关键进程文档。
- Windows 网络发现不再跳过 DNS：`GetAdaptersAddresses` 输出 `net.if.dns.servers`、`net.if.dhcp.server`
  与稳定 `net.if.type` token；空/不可得字段不输出。
- 服务发现补 `service.pid`、账户 SID（`service.account.sid` / `sid_status`，失败显式
  `denied`/`failed` 不伪造），well-known 服务账户直接映射；SID 只缓存成功结果。
- WTS 会话补 `session.client.address`（兼容 `session.client_ip`）与 `session.logon_time`
  （WTSINFOEX FILETIME → UTC RFC3339，解析失败省略）；`investigate logins` 的会话备注同步展示。
- Windows 文件日志：UNC / `\\?\` 前缀在路径拆分时不再被当成 Unix 双斜杠单斜杠化，
  扩展前缀里的 `?` 不再被误认作通配符；Windows glob 大小写不敏感；agentd 本地 `FileGlob`
  折算接受盘符绝对路径、UNC 与扩展长度绝对路径（`**`/相对路径/设备命名空间仍拒绝）。
  新增 [`docs/design/windows-file-log-templates.md`](docs/design/windows-file-log-templates.md)
  候选模板（IIS、SQL Server、Exchange、Defender、DNS、PowerShell transcript），尚未入 knowledge；
  `wist-contracts 0.24.2` 已发布并支持同一组 Windows 绝对路径；网关需升级同版。
- `diagnose` 新增 Windows 自检：`windows.eventlog`（System/Application/Security 可读与启用状态）、
  `windows.audit`（关键审计子类，部分 unknown 不报 Ok）、`windows.service`（SCM 注册/运行/启动类型/PID/路径）、
  `windows.proxy`（显式与 WinINET/HKCU 配置来源、PAC、脱敏 token/userinfo，读取失败为 Warn 不伪装未启用）。
- `investigate exposure` 新增 `exposure.smb_shares`（`NetShareEnum` level 2；共享名/路径/类型/使用数，
  只读不读共享内容，失败不伪装无共享；Windows 不支持 share-level security，不把 `shi2_permissions` 当有效权限）；
  `investigate persistence` 解析启动文件夹 `.lnk` 的目标/参数/工作目录，并新增 IFEO `Debugger` 持久化来源；
  防火墙规则明细与 WMI 永久事件订阅仍未做。
- 新增 Windows 管理员验收脚本 `dev/verify-windows-lifecycle.ps1`（SCM install/start/stop/uninstall、
  5s/30s/60s 失败重启的三轮 crash 探测）与 `docs/usage/windows-acceptance-record.md` 验收模板；
  发布清单明确当前非管理员 Windows 11 仅完成脚本/文档准备，SCM、真实自升级、Server 矩阵、代理/签名
  实机验收仍未执行，issue #89 不关闭。

### 审查修复

- Windows 文件日志：修复驱动器根 glob（`C:\*.log` / `\\?\C:\*.log`）被当成 drive-relative
  路径扫描当前目录的问题；运行时目标形态检查与 diagnose 日志检查改用同一 Windows 判定/固定前缀
  拆分；显式目标统一 `/` → `\`；Windows 硬黑名单补 SAM/SYSTEM/SECURITY 配置、NTDS、
  Credential Manager/DPAPI/Crypto 与大小写不敏感目录；`\\?\unc\...` 小写扩展 UNC 可接受。
- Windows 进程指标：`process.state` 不再伪造 `running`（sysinfo 的 Windows 状态恒 Run，改为
  `unknown`）；枚举返回 0 行记成 process table unavailable，不冒充“进程不存在”。
- DNS 发现保留 IPv6 link-local 的 scope id（`fe80::1%12`）；仅对当前用户 HKCU/环境的代理诊断
  明确作用域与 PAC 限制；`auditpol` 走固定 System32 路径，部分未知审计基线只缓存 5 分钟。
- `windows.audit` 自检改用新鲜 `auditpol` 探测并显示失败原因（如返回 1314 的
  `privilege_not_held`），不再在管理员已经提权时仍只给“请以管理员运行”的模糊提示。
- `.lnk` ANSI 字段按系统默认代码页解码（中文 CP936 不再乱码），网络 LinkInfo 不冒充本地目标，
  CommonPathSuffix 按规范字面追加；持久化 working_dir 有长度上限；启动文件夹/IFEO 读取受权限
  限制的边界写入 limits；`windows.service` 自检不再解析所有服务账户 SID。
- 管理员验收脚本：清理不依赖 install 成功标志、兼容 Windows PowerShell 5.1 原生命令 stderr、
  校验精确 ImagePath 与失败动作顺序、断言重启不会早于配置延迟、uninstall 后确认服务消失。

### 数据面传输安全

- 托管模式下数据面上送自动启用 TLS + mTLS，无需新增配置：复用控制面客户端身份，按可信 CA
  校验服务端身份；数据面服务端证书只对 `wparse` 生效，与控制面域名隔离。
- 本地客户端证书缺失/过期、信任锚不可用或服务端证书校验失败时拒绝建立加密连接，
  不提供跳过校验的开关；`standalone` 模式保持本机明文调试行为。
- 过渡期端口策略：网关下发默认数据面端口时优先连接 `9443` 安全入口；建连或 TLS 握手失败时
  回退旧明文入口 `9000` 并输出告警（当前连接复用期间保持回退）；自定义端口按原端口走 TLS 且不回退。
- `diagnose` 新增数据面 TLS/mTLS 检查，可提前发现本地证书、信任锚与服务器名校验问题。
- 注意：过渡期 `9000` 仍为明文兼容入口；机队切换完成后将下线，期间请限制其网络可达范围。

## [0.78.0-alpha] - 2026-12-23

**Windows 主机指标、安全合规发现与调查能力补齐。**

### 新增

- Windows 主机指标新增整盘块设备 I/O 与 60s 窗口 IOPS（固定 `PhysicalDriveN`，排除分区/网络盘/光驱/可移动盘），
  并补齐逐固定卷容量/文件系统/设备/介质指标（不伪造 inode）。
- Windows 主机指标新增网卡累计计数 `system_network_nic_*`（收/发字节、包、错误、丢弃），按接口 GUID 标识，
  过滤回环/隧道/PPP/NDIS 过滤/虚拟与未上线接口。
- Windows 主机发现新增安全合规事实：Secure Boot、TPM、Defender 实时保护与排除项、Windows Update/待重启、
  防火墙三 profile；读取失败以 `unobserved` 返回原因，缓存按成功 1h / 含 `unobserved` 5min 降级，
  Defender 非管理员提示不会误报为真实排除项。
- Windows 事件日志复用 `windows-evtlog-sysmon` 采集 Sysmon ID 1/22（支持 `event_filter`），不新增平行单元。

### 修复

- Windows `investigate disk` 支持固定盘卷枚举、默认系统盘、`--path C:\...` 与 Windows 常见目录提示，并去重卷标识。
- Windows `investigate load` 明确不适用 load average，改用 CPU 使用率/每核占用/PDH 处理器队列与上下文切换，
  并按 SCM 映射服务（共享 `svchost` 按服务聚合）；iowait/PSI 不再伪造 0。
- Windows `investigate logins` 将 Event ID 4624/4625 与时间窗下推到事件日志查询（单批最多 500 条），
  保留权限/通道/审计策略失败原因。
- 带 `event_filter` 的 Security 空批不再误报 `audit_policy_off`（可能只是过滤未命中）。

## [0.77.1-alpha] - 2026-12-22

**修复 Windows 远程升级失败（重启报 1056、回滚找不到命令、回滚后重启再次失败）。**

### 修复

- Windows 服务模式升级重启改为先停止服务并等待停止完成、再启动新版本，修复旧进程仍在运行时
  报 `1056` 导致升级失败的问题，升级后能真正切到新版本。
- 升级与回滚改为跨平台文件操作，不再依赖 Windows 上不存在的 `install` / `mv`；
  换件或重启失败时能正确恢复旧版本并保留备份。
- 回滚后的再次重启复用同一套服务停止/启动逻辑，不再重复报 `1056`。
- 说明：已因旧版升级器失败而停在「新文件已落盘、旧服务仍运行」状态的机器，
  需先手工重启服务或重新覆盖安装进入本版本，后续升级才走新逻辑。

## [0.77.0-alpha] - 2026-12-22

**Linux 安全相关共享库采集（`package` 面 `kind=library`）；Windows 自升级解包改为进程内完成。**

### 新增

- Linux `package` 发现面新增**安全相关共享库白名单采集**（resource `kind = library`）：
  白名单（代码常量）覆盖 TLS/密码学、SSH、TLS 客户端，以及压缩、XML、认证/目录、图像、
  SQLite、正则、系统安全库；glibc 一族本期不收。来源取并集：`ldconfig -p`（已安装）与
  `/proc/<pid>/maps`（运行中加载，记 `library.loaded` / `library.loaded_process_count` /
  `library.loaded_by`）。版本优先 `dpkg`/`rpm` 归属（共享 `package_index`），
  无包归属时仅 OpenSSL 家族读二进制内嵌 `OpenSSL x.y.z` 横幅，其余 `version_source = unknown`。
  已删除仍映射的库不归属；`/proc/maps` 视图不完整时 `library.loaded` 为 `unknown` 而不是
  `false`；资源 id 与摘要按 realpath 算，不因 `ldconfig` / `/proc/maps` 的 soname 命名差异抖动。
  摘要带 `library.ldconfig_status` / `library.proc_maps_status` / `library.package_index_status`，
  读不到时以 `unobserved` 显式表达。`package` 面在 Linux 上仍不采全量包清单。
  包索引查询抽成共享模块 `src/discovery/package_index.rs`（按 scope 缓存）。

### 修复

- Windows 自升级解包改为进程内 `zip` / `tar.gz`，不再依赖系统 `tar.exe`：Windows Server 2016
  无内置 tar，旧实现在现场报 `staging_failed: run tar: program not found`。
- Linux 共享库采集实机验证发现的两处缺陷：
  - `dpkg-query -S` 对多架构包输出 `libssl3t64:amd64: /path`，原解析没剥架构限定符，
    导致 Ubuntu 24.04 上包版本全部查不到 → 剥掉 `:arch` 再查版本；
  - 白名单族边界不再把数字当通配（`libz` 误命中 `libz3.so`），带数字后缀的真实库名
    显式列入白名单；同一文件在 `ldconfig` 中同时有 `libssl.so` / `libssl.so.3` 时
    优先保留版本化 SONAME。

## [0.76.0-alpha] - 2026-12-21

**Windows 安全审计采集：按内容面拆分的单元 + Event ID 来源过滤。**

### 新增

- `WorkSpec` 的 `Exporter` 来源支持强类型 `event_filter`（`include_event_ids` / `exclude_event_ids`）；
  agentd 只对 Windows 事件日志导出器执行，过滤下推到 EvtQuery，不读取无用事件后再丢弃。
- Windows 事件记录增加 `record_schema = "wist.windows_event/v1"`、`event_record_id` /
  `event_data` 兼容字段；`event_data` 单字段 32KB 截断并标记 `truncated: true`。
- 导出器记录/`DataFrame` 信封增加 `host_ip`（与 `system_host_info` 同口径：优先到平台的源地址），
  供数据平面关联主机，不在事件正文里逐条复制。

### 修复

- 带 Event ID 过滤的事件日志通道不再把白名单造成的记录号跳号误报为 `records_rolled_off`；
  通道清空的 `channel_cleared` 仍保留。

### 设计边界

- `event_type` / `parsed` 等语义标准化字段由数据平面 / SDM 2.0 生成，agentd 只提供原始
  Windows 事件字段（`channel` / `provider` / `event_id` / `event_record_id` / `time_created` /
  `computer` / `event_data`），并保留历史事件可重放。
- 新的 Windows 单元按内容面归类（LoginSession / PrivilegeExecution / ServiceLifecycle），
  Event ID 白名单作为来源参数由知识库下发；旧全量单元通过 `max_agentd_version` 只服务旧 agent。

### 文档

- 补齐开源项目治理资料：`CONTRIBUTING.md`、`CODE_OF_CONDUCT.md`、`SECURITY.md`、
  `SUPPORT.md`、`NOTICE`、issue / pull request 模板，以及文档入口
  [`docs/README.md`](docs/README.md)。
- README 增加安装、平台支持、命令行摘要、参与贡献、安全、支持与许可证说明；
  `Cargo.toml` 补齐 `description` / `repository` / `documentation` /
  `readme` / `keywords` / `categories` 元数据。
- `wist-agentd help` 补全 `telemetry-health` 调查题及各题平台支持说明，与 README 对齐。
- 将示例中的内网/公网 IP 和本机路径替换为通用示例，跨仓文档链接改为 GitHub 绝对链接。

## [0.75.0-alpha] - 2026-12-21

**Windows 主机指标：逐核 CPU 累计时间（`NtQuerySystemInformation`）+ 显示名 / 安装目录统一为 Wist Agent / WistAgent。**

### 新增

- `telemetry/metrics/cpu.rs` 的 Windows 实现：`NtQuerySystemInformation(SystemProcessorPerformanceInformation)`
  取逐核累计 100ns 计数 → `user` / `system` / `idle` 三个 mode 的累计秒（`KernelTime` 含 `IdleTime`，
  相减才是 `system`）；`host.cpu.seconds` 与 `host.cpu.usage_ratio` 在三平台口径一致。
  缓冲按 `ReturnLength` 截断（未写的 0 不当读数），长度不足（热插拔 / 多处理器组）时按内核告知大小重试一次。
- `Cargo.toml`（windows-sys）增加 `Wdk_System_SystemInformation`、`Win32_System_WindowsProgramming`。

### 变更

- Windows 显示名 / 安装目录统一：MSI 包名与 `ServiceInstall` 显示名均为 `Wist Agent`、安装目录
  `C:\Program Files\Wist\WistAgent`（`dev/windows/agentd.wxs`、`src/service/windows.rs` 测试夹具、
  部署指南与 av-coexistence 文档同步）；服务名 / 配置目录仍为 `wist-agentd`。

### 配套

- 知识库 `windows-host-metrics`（接入 `windows-base` 基线）要求 `min_agentd_version = "0.75.0"`；
  网关 `0.94.0` 读出 `cpu_usage_percent`；页面在无 load average 时展示 CPU 使用率。

### 测试

- `cargo test --lib`：Windows 逐核计数换算、零计数、usage 窗口联动、`windows_written_entries` 边界；
  `host_cpu_times_is_present_on_supported_platforms` 纳入 windows 断言。

## [0.74.1-alpha] - 2026-12-20

**Windows 服务显示名对齐，配套网关远程安装（install.ps1）。**

### 变更

- Windows 服务（`service install` 的 SCM 记录）显示名改为 `Wist Agent`、描述改为
  `Wist 主机采集代理（agentd）`，与 MSI / 部署指南一致；服务名仍为 `wist-agentd`。
- Windows 部署指南新增「网关远程安装（install.ps1）」：复用 `enroll --token` + `service install`，
  支持重装（替换证书）与 `WIST_AGENTD_SERVICE=0`（只装二进制/配置；已有服务会被停止但保留注册）；
  配套 `wist-gateway 0.93.0-alpha`。
- MSI 打包脚本修复 WiX v4 `-d` 参数写法（`-d Name=Value`）；补采集性能基准/实测文档与 WEC 验证
  状态记录（真实 WEC 收集器仍待有第二台源机后在管理员环境验证）。

### 测试

- Windows 采集测试对齐：流记录 v2（`host_flow/v2`、`nic_flow/v2`，`srcaddr` / `dstaddr`）；package
  探针接受 `appx` / `os_update`；设备发现遇到无 USBSTOR 的精简/CI 环境诚实跳过。
- 服务定义打印测试锁定显示名 `Wist Agent` 与描述。

## [0.74.0-alpha] - 2026-12-20

**Windows 网络流：Sysmon Event ID 3 → 流记录（`wist.sysmon_flow/v1`）。**

### 新增

- Windows 流采集：新来源 kind `SysmonFlow` 的单元（`windows-sysmon-flow`，family `NetworkFlow`）
  读取 `Microsoft-Windows-Sysmon/Operational` 的 Event ID 3，映射为 `wist.sysmon_flow/v1`
  连接事件记录（一条 = 一次连接，**不含 `packets` / `bytes`**）；经既有全局 seq / `DataFrame` /
  ` FLOW: ` 帧 / 待发队列与重试上送（origin 来自工作授权的 family/unit/sensitivity）。
- 纯映射模块 `telemetry/flows/sysmon.rs`（全平台可测）+ Windows EvtApi 读取；失败按闭集原因
  上报（`permission` / `channel_missing` / `channel_disabled` / `audit_policy_off` / `run_failed`）。
- 游标：每单元独立（与 `windows-evtlog-sysmon` 日志单元分开），`state/flows/sysmon/<run_id>.json`；
  内存读位置在读取后前进，**持久游标只在帧真正写出后**推进（至少一次）；首轮不回放历史；
  队列被放弃（abandon）时清内存读位置，从持久游标重读。
- 采集健康：Sysmon 是独立面（不与 eBPF 两个 `FlowPlane` 混用）；只有 Sysmon 授权的工作不会被
  报 `NO_CONTENT`；没跑起来报 `target_not_ready`（subject `sysmon_flow`），通道/权限失败如实报。
- 非 Windows 上 SysmonFlow 单位报 `unsupported`（不给空数据）。

### 变更

- 依赖升级：`wist-contracts` 0.24.0（`SysmonFlow` + `wist.sysmon_flow/v1`）、`wist-api` 0.24、
  `wist-validate` 0.23、`wist-metrics` 0.32；`compat.json` 要求网关 `>=0.92.0`。

### 测试

- 映射纯函数（出向 / 被发起 / udp+IPv6 / 时间格式 / 缺字段 / 非 ID3）、grant/origin、
  FLOW 帧 + seq + 游标仅在交付后推进、EvtApi 失败原因闭集、游标存储 round-trip/损坏场景；
  Windows 真机 `#[ignore]` 两条。
- `cargo test --lib → 2470 passed / 0 failed / 21 ignored`。

## [0.73.0-alpha] - 2026-12-20

**P1 契约收口：采集产物来源（family / unit）写入前强制非空，敏感度缺省回落保守默认。**

### 变更

- 日志与导出器产物生成前校验 `family` / `unit` 非空（契约 `validate_origin_fields`），
  缺失时记错误并拒绝产出（不消耗 `seq`）；正常路径来自工作授权的面/单元。
- agent 自观测 / 记账指标与限时观测等非采集通道继续豁免（不带 family/unit）。
- 依赖升级：`wist-contracts` 下限抬到 `0.23.1`（产物来源校验与 `UnitSensitivity::conservative()`）。

## [0.72.0-alpha] - 2026-12-20

**采集敏感度 v3 与采集结果/授权模型收尾（D5/D6/D9/D10）。**

### 新增

- 解析 `WorkSpec` v3 的每单元 `sensitivity`，随日志 / 指标 / 流产物携带来源与策略元数据
  （`TelemetryRecord` / `DataFrame` 加性字段，旧帧兼容）。
- 密钥禁采硬编码 `src/telemetry/secret_guard.rs`（13 条规则，不读配置；命中整值替换为 `[redacted:<rule_id>]`）。

### 变更

- 删除 `collection/redaction-policy.toml` 与旧单源测试；采集敏感度由知识库策略表 + 网关物化下发，
  通用脱敏由数据面执行。
- `AgentLocalCollection` 不再写旧 `status` / `detail` 字段；旧网关降级副本由
  `(prerequisites, result, reasons)` 动态派生。
- `StandingWork` 消费侧去掉 `proposal_id`。
- 依赖升级：`wist-contracts 0.23`、`wist-api 0.23`、`wist-validate 0.22`、`wist-metrics 0.31`；`compat.json` 要求网关 `>=0.89.0`。

## [0.71.0-alpha] - 2026-12-19

**采集正交化 D0–D12 agentd 侧落地：WorkSpec v2 读取、流能力闭集、内网关注规则预算、采集脱敏单源。**

### 新增

- `WorkSpec::parse_any`：同时接受 v1 平铺与 v2 kind-tagged（D5），内部统一为现行执行形状。
- 能力上报补齐 `content_kinds` 与 `work_spec_schema_versions`（均由契约常量派生，D3/D5）。
- 流记录单元能力支持 `collect_flows`（D3），旧 `collect_logs` 兼容保留。
- `collection/redaction-policy.toml`（D9/D11）：采集侧脱敏分组与永不回传清单，引用
  `investigation/redaction-policy.toml` 的规则 id；新增 `tests/collection_redaction_policy.rs` 校验单源一致。
  注意：本期只落地策略声明与校验，采集出口尚未加载执行该策略（运行时接线属 P6）。
- 内网关注规则预算拆分（D7）：总 BPF 槽 16 = 常驻 `InternalFlow` 12 + 限时观测预留 4；
  超预算在采集失败里明确上报。

### 变更

- 采集结果/指标记账使用 `wist-metrics 0.29` 的闭集常量（`collection_kind` / `outcome_status` /
  `target_status`），并补外部系统指标域（kafka / pg 等）的采集记账测试。
- 采集状态文档补充 D10 canonical 原因码与 Windows 事实原因。
- 依赖升级：`wist-contracts 0.22.0`、`wist-api 0.22`、`wist-metrics 0.30`、
  `wist-validate 0.21`；`compat.json` 要求网关 `>=0.88.0`。

## [0.70.0-alpha] - 2026-12-18

### 新增

- **调查报告保留 7 个 `EvidenceTable` 题面**：`disk` / `load` / `accounts` /
  `persistence` / `exposure` / `logins` / `telemetry-health`；旧题面 `diagnose` /
  `sessions` / `packages` / `flow-watch` / `process` 不再经调查通道执行，并给出新入口提示。
- **自检通道** `command_kind=diagnose`：复用 doctor 检查集，报告 schema
  `wist.selfcheck.agent/v1`。
- **限时观测通道** `command_kind=watch_flow`：按规则启动临时 WatchFlow 会话，
  到期输出 `wist.watchflow.report/v1`。
- **事实抽取通道** `command_kind=extract_fact`（`fact_kind=process`）：产出扩展事实走
  `DSNAP`，不再附带调查报告。
- 能力上报接入 `self_check_capabilities` / `watch_flow_capabilities` /
  `fact_extraction_capabilities`。

### 变更

- 调查参数 `source` 统一按共享契约校验与归一化；CLI 移除 `investigate --offset`。
- 升级依赖 `wist-contracts` / `wist-api` / `wist-metrics` / `wist-validate`。

## [0.69.2-alpha] - 2026-12-18

### 修复

- `flow-watch` 到期会话的 `partial_reason` 现在标为 `expired`（不再落成 `paused` /
  `interface_changed`）。
- 限时观测启动/到期后强制下一拍重算采集计划，不再被 30s 的网卡/计划检查节流拖住：
  新规则立即挂载，到期立即停采并 flush 在途会话。

## [0.69.1-alpha] - 2026-12-17

### 修复

- `flow-watch` 规则 `rule_id` 清洗为契约允许字符（`:` 等替换为 `_`），避免 `command_id`
  含 `:` 时解析失败；超长仍取尾部 64 字节。
- 重启/重发时按命令原始时间扣除已消耗时长，只观测剩余时长；已过期明确失败，
  不再重新给满时长。

## [0.69.0-alpha] - 2026-12-17

**调查新增 `flow-watch`：限时内网流量观测（#68）。**

### 新增

- 新调查题目 `flow-watch`（Linux）：按规则在指定时长内（默认 600s，上限 1800s）
  启动 WatchFlow 采集（`cidrs` / `ports` / `ifname`，缺省 RFC1918+ULA 与常见横向移动端口），
  到期自动停止采集并 flush 在途会话，产出 `IVSREP` 报告（观测规则 / 窗口 / 采集状态）。
- 限时观测规则进入采集计划但独立于常驻授权：结束时自动移除，不影响常驻 `HostFlow` /
  `WatchFlow`；记录 `rule_id` 使用调查 `command_id`，便于关联调查与证据。
- 调查进行中网关重发同一条命令时幂等回 `accepted`，不重起第二个观测会话。
- 脱敏策略登记新题目 `flow-watch`（id 前缀 `flow-watch.`）。

### 限制

- 限时观测会话只在进程内存中：agentd 中途重启不会恢复会话（网关重发会按安全中止处理）。

## [0.68.0-alpha] - 2026-12-17

**内网关注采集面统一改名 `WatchFlow`（#68）。**

### 变更

- 采集来源 `InternalFlow` → **`WatchFlow`**（契约 `wist-contracts` 0.19.0）：
  授权 `kind` 现在写 `WatchFlow`，`target` 规则语法不变
  （`rule:<id>|cidr:<cidr>[|port:<n>][|iface:<name>]`）。
  `event=WatchFlowDropped` / `WatchFlowRecordsLost` / `WatchFlowUplink` 日志事件同步改名。
- 记录 schema `wist.internal_flow/v1` 与表/查询面名称不变。
- 依赖抬版：`wist-contracts` 0.19 / `wist-api` 0.19 / `wist-metrics` 0.26 /
  `wist-validate` 0.17（0.x 次版本破坏性，需整套一起升级）。

### 兼容性

- 旧授权若 `kind` 仍是 `InternalFlow`，将不会被识别为可执行采集面；
  平台侧需重新下发 `WatchFlow` 授权。

## [0.67.1-alpha] - 2026-12-17

**流记录全面转为 v2：废弃 `record_version` 配置，无需逐台改配置。**

### 变更

- **废弃 `[telemetry.flows] record_version`**：agentd 恒输出 `wist.host_flow/v2` / `wist.nic_flow/v2`
  （`traffic_role` / `instigated_by` / `initiated_direction` / 可选 `tcp_flags`）；
  下游 `wist-evidence ≥ 0.9.0` 已双读 v1/v2。
- 存量配置里写过的 `record_version` 在加载时自动摘除并清理（与已废弃发现开关同机制），
  不会因 `deny_unknown_fields` 拒绝启动。

## [0.67.0-alpha] - 2026-12-17

**流记录 v2：连接发起方语义；新增内网关注采集面（#68 / #61）。**

### 新增

- **`InternalFlow` 内网关注采集面**（`wist.internal_flow/v1`）：按工作授权的
  `rule:<id>|cidr:<cidr>[|port:<n>][|iface:<name>]` 规则采集内网↔内网流量；BPF 侧 LPM CIDR +
  端口/网卡过滤、会话表（会话级首末时间/字节/包数、规则 id、丢弃计数），会话空闲收敛后
  以 `FLOW:` 帧上送；产出 `wist.internal_flow/v1` 会话记录（不发公网/全流量平面，不重复计量）。
  只有 `InternalFlow` 授权的工作也会被识别为可执行采集面，不会报 `NO_CONTENT`。
- **流记录 v2 连接来源**：`wist.host_flow/v2` / `wist.nic_flow/v2` 新增
  `traffic_role`（`endpoint` / `forwarded` / `unknown`）、`instigated_by`
  （`local` / `remote` / `unknown`）、`initiated_direction`（`in` / `out` / `unknown`）
  与可选 `tcp_flags`（`syn` / `syn+ack`）；BPF `conn_state` 表按规范化五元组记录握手证据，
  转发流量（两端均非本机）`instigated_by` 恒为 `unknown`，缺失/冲突如实记 `unknown`。
- 新增配置 `[telemetry.flows] record_version = "v1"|"v2"`（默认 `v1`，待下游双读就绪后
  逐机灰度）；`record_version = "v2"` 时输出 `wist.host_flow/v2` / `wist.nic_flow/v2`。
- 设计文档：`docs/design/host-flow-initiator.md`；同步更新 `host-ebpf-flow-collection.md`
  / `host-flow-data-spec.md`。

### 依赖

- `wist-contracts 0.18.2`。

## [0.66.0-alpha] - 2026-12-17

**新增 `process` 调查题：产出进程扩展事实并合并进 Atlas 进程视图（issue #6）。**

### 新增

- `wist-agentd investigate process`：只读采样本机进程，产出可读报告（`process.summary` / `process.list`）
  及结构化扩展事实 `wist.extfact.process/v1`（`pid` / `identity` / `executable` / `ppid` / `account` /
  `start_time`）；取不到 `identity` 或 `executable` 的进程不产出条目。
- 调查任务完成时随报告一起上送一帧 ` DSNAP: `（信封 `schema=atlas.in.extfact.v1`，
  与 `IVSREP` 共用同一 sink / `seq` 空间），由 Atlas 合并进进程视图；
  调查报告与脱敏策略（新增 `process` 主题登记）保持原通道。
- 本机调查能力上报新增 `process`；Windows 进程账号复用 SID 取数。

## [0.65.0-alpha] - 2026-12-16

**`file.find` 支持按时间窗找新增或改动的文件（issue #67）。**

### 新增

- `file.find` 支持按修改时间（`modified_after` / `modified_before`）与变更时间（`changed_after` / `changed_before`）过滤（unix 秒，含边界），可按窗口查找新出现或被改过的文件；窗口外条目**不占 `limit`**、不计入 `matched`，单独计入 `skipped.out_of_window`。
- `file.find` 的 `pattern` 可省略（默认 `*`）；结果行补充 `ctime_unix`、`uid`、`mode`，输出回显实际生效的时间窗参数。

## [0.64.0-alpha] - 2026-12-15

**持久化调查补齐用户级落点（issue #65）；进程表支持可选脱敏命令行与容器归属（issue #66）。**

### 新增

- `wist-agentd investigate persistence` 新增 `persistence.shell_rc`：枚举可登录账号家目录下的 shell 启动文件及 `/etc/bash.bashrc`、`/etc/profile`，给出属主、权限、大小、时间与 `sha256`（不回传正文）；近 7 天变更同步进入 `persistence.recent`。
- 定时任务与 systemd 单元给出完整执行命令：cron / at / anacron 行保留 `program` 并输出完整命令行，systemd 单元附 `ExecStart` / `ExecStartPre`；命令均经过脱敏策略处理。
- 非 root 读不到用户 crontab 时明确区分 `denied` 与“无用户 crontab”（该节状态为 `unknown`）；文档补充 `CAP_DAC_READ_SEARCH` / 只读 ACL 的授权方式。
- `process.list` / `process.tree` 新增可选参数 `with_cmdline`（默认 `false`，旧输出不变）：为 `true` 时每行给出按脱敏策略处理后的 `cmdline` 与 `cmdline_truncated`（4 KiB 上限），保留同一参数里的非敏感上下文；读不到（内核线程 / 已退出 / 无权限）为 `null`。命令行按 `commandlines` 敏感度档处理，默认不外发。
- `process.list` / `process.tree` 每行新增 `start_time_unix`（绝对启动时间）与 `container_id`（从 `/proc/<pid>/cgroup` 解析的容器归属，宿主进程为 `null`）。

## [0.63.0-alpha] - 2026-12-15

**新增调查题 `logins`：查清告警来源 IP 有没有登录成功过、失败过，当前会话还在不在（issue #64）。**

### 新增

- `wist-agentd investigate logins`：只读解析本机登录记账文件（`wtmp` / `btmp` / `lastlog` / `utmp`），输出最近成功登录（含轮转 `wtmp.1` 与 `still logged in`）、失败登录按来源 IP 聚合、每个可登录账号的最后登录、当前会话（来源 / 空闲时长 / 会话首进程 pid），以及 `wtmp` 被清空或最早记录晚于开机的完整性提示。
- 支持 `since` / `limit` / `source`（IP 或 CIDR）筛选；非 root 读不到 `btmp` 时 `logins.failed` 明确为 `unknown` 并说明原因。

## [0.62.3-alpha] - 2026-12-15

**繁忙网关主机的外网带宽指标不再被少计；指标口径与运维核对结论已对齐（issue #63）。**

### 修复

- 主机网络流量指标（`system_network_internet_*` / `system_network_interface_*`）改为独立的按窗口字节计数：繁忙 WAF / ZTNA 等网关主机连接数很多时，不再因五元组聚合表淘汰或批量上限而静默少计。
- 带宽字节统计覆盖正常 IP 报文（含 GRE / ESP 等不产出流记录的协议）；流记录仍保持 TCP / UDP / ICMP / ICMPv6 协议范围。
- 修复非 Windows 平台构建（Windows 专用发现模块缺少平台门控）。

### 说明

- 明确磁盘 I/O 时间指标取自 `/proc/diskstats` 第 13 列 `io_ticks`（毫秒 ÷ 1000）；CPU 使用率 `1 - idle` 口径与样本时间戳为“采集完成时刻（点采样）”的约定已写入指标规范，便于与云监控逐分钟核对。

## [0.62.2-alpha] - 2026-12-13

**Docker 宿主机上的容器指标不再「采集成功、一条序列都没有」。**

现场（`dev-int-datafield-01`，Docker 宿主）的账是矛盾的：
`agent_collect_targets{target_kind="container",outcome="succeeded"}=9`，但 VictoriaMetrics 里
`container_pid` 一条也没有；日志只剩一条 `MetricsFactUnregistered fact_key=container.runtime`。

两个原因叠在一起：

- **pid 没取到**：Docker（moby）的任务目录 `/run/docker/runtime-runc/moby/<id>/` **只有
  `state.json`**，pid 在 `init_process_pid`（更老的 runc 叫 `pid`）；探针只读 `init.pid`，
  而那是 containerd（shim v2）的写法。
- **假绿**：容器探针只要 facts 非空就判 `succeeded` —— 仅有的几条是身份 hints
  （`container.runtime` / `cgroup.path` / `k8s.*`），注册表里没有对应指标，于是全部被丢。

### 修复

- `discover_container_pid` 加 `state.json` 回退：`init.pid` 优先，其次 `init_process_pid` /
  `pid`（两者都读不到才算没有 pid）。
- 容器探针**没有 pid（含 pid 非法）一律 `failed`**，错误文案直说「缺 pid 提示」；
  进程已退出仍是 `partial`（带身份 hints）。不再用「有 hints 就算成功」。

### 影响与兼容

- k8s（containerd）节点行为不变（`init.pid` 一直在）。Docker 宿主升级后开始产出
  `container_*` 序列。
- 升级前 Docker 宿主上的容器目标会从「假绿」变成 `failed` —— 这是如实上报：修好之前
  本来就没采到数据。
- 只动发现侧的 pid 读取与容器域的成功判定，不涉及采集内容与指标口径。

## [0.62.1-alpha] - 2026-12-13

**Windows 服务可以正式装成 SCM 服务了；依赖对齐 contracts 0.17.11。**

### 新增（Windows）

- **SCM 服务托管**：`service install / uninstall / status / print` 全部可用，agentd 可以作为
  Windows 服务常驻（服务模式入口），不再只支持控制台运行。
- **Ctrl+C 优雅停机**：控制台运行时收到 Ctrl+C 会走正常停机流程（之前是直接被杀，
  正在写的日志与状态可能丢半截）。
- **审计基线进主机事实**：审计策略结论随主机事实一起上报；Windows 不再产出无意义的
  `loadavg`。

### 依赖

- `wist-contracts` 0.17.10 → 0.17.11：纯追加，把 agentd 本来就采的 6 个自探指标 kind
  （Kafka / MySQL / PostgreSQL / Doris / 关键进程 / 容器）补进契约的「可执行来源」闭集。
  之前网关报 `status = active but no source agentd can collect` 就是缺这一块。

> `0.62.0` 说明里的「Windows 上 `service install` 仍明确拒绝」已被本版取代。

## [0.62.0-alpha] - 2026-12-13

**Windows Server 可以接入了；容器里的监听端口也不再漏。**

### 新增：Windows Server v1

- **事件日志**（System / Application / Security）：进程内 EvtApi，不依赖客户机装什么；按记录号游标续读，首轮只取**最新**一批（不把整本历史日志灌进网关）。
- **进程 / 服务 / 端点**：进程表带可执行路径、命令行、SID 与受保护标记；服务是**独立实体**（启动类型 / 账户 / 可执行路径），不是进程的属性；监听端点直接给 PID。
- **主机资产 / 卷与容量 / 网络库存 / 主机指标**：与 Linux / macOS 同一套事实形状。
- **审计基线体检**：审计策略关闭会作为单独结论上报（不是「没有事件」）。
- **文件日志（显式路径）**：编码判定（UTF-16 / GBK）、CRLF 归一、轮转后的文件身份（句柄优先）；「共享冲突」与「权限不足」分开上报。
- 事件日志的失败按**稳定原因码**分开： `permission` / `channel_missing` /
  `channel_disabled` / `audit_policy_off` / `invalid_spec`，不再都塌成「运行失败」。

### 新增：容器 / Pod 里的监听端口可见

端口探针改为按**网络命名空间**分组读取（`/proc/<pid>/net/*`）：非 hostNetwork 的
Pod 里跑的服务终于能被发现。同一命名空间的代表进程退出（或权限不够）时会换一个
pid 重试；快照排序稳定可复现。

### 说明

- 未实现的能力一律**显式拒绝并说清平台边界**（例如 Windows 上的 `service install`），
  不返回空集、也不假装成功。
- Windows 制品**未签名**；`service install`（SCM）与代码签名仍是后续项。
  发布前的人工冒烟步骤（干净机器 + SYSTEM 身份）见
  `docs/usage/windows-release-checklist.md`。

## [0.61.3-alpha] - 2026-12-11

**让「注册表漏登记」不再静默：找不到 spec 的 fact 至少留一条日志，并补上回归测试。**

2026-12-11 现场：`wt0` 上的全流量面已经在采（`planes=[internet,full]`），
`wist.nic_flow/v1` 记录也正常上送，但 VictoriaMetrics 里一条
`system_network_interface_*` 序列都没有。原因是 `wist-metrics` 0.24.1 的注册表只有
`host.net.internet_*`，没有 `host.net.interface_*`，`push_metric_sample` 找不到 spec
就直接 `return` —— 样本被**静默丢弃**。

- `samples.rs`：注册表里找不到 fact 时打一条 `event=MetricsFactUnregistered`（每个键只报一次），
  把「采集端与 wist-metrics 发版错位」从无声变成可查。
- `runtime.rs`：新增 `flow_plane_fact_keys_are_registered`。原有的
  `every_emitted_fact_is_registered_or_explicitly_ignored` 看不到流量 fact ——
  `traffic::snapshot` 在采集器未运行时返回空表，单测里永远没这两个键。

### 依赖

- `wist-metrics` **0.24.2**（补上两条 `host.net.interface_*` spec）。
  发版顺序：先发 `wist-metrics 0.24.2` → 本仓 `cargo update -p wist-metrics` → 再发本版本。

## [0.61.2-alpha] - 2026-12-11

**防御性一步：网关漏了替换的 `platform` 会直接指向网关，而不是静默不采。**

采集目录里写 `InterfaceFlow` 的 `target = "platform"` 表示「网卡由平台按主机指定」，
正常的派发链路会在网关侧把它替换成 `iface:<name>`（contracts 0.17.6 起）。
万一这个值原样落到本机：

- 采集面**不会被授权**（`interface_flow_grants()` 仍然只认具体网卡名）；
- 采集状态把它报成 `unsupported`，文案明确写「gateway must replace the platform-assigned
  placeholder with `iface:<name>`」—— 这是派发链路的 bug 信号，**不猜网卡**。

### 兼容性

- 行为与 0.61.1 相同（正常链路上 agentd 收不到 `platform`）；依赖 `wist-contracts` 0.17.6。

## [0.61.1-alpha] - 2026-12-10

**修复 0.61.0-alpha 的一个静默错误：带 VLAN tag 的包 `bytes` 偏大。**

`account()` 当时拿的是 `iface_cfg.l2_len` —— 那只是「这张卡有没有以太头」（14 / 0），
而 L2 头长度必须按**解析结果**算（以太头 + 已剥的 tag）。后果：802.1Q 每层多算 4 字节、
QinQ 多算 8 字节，记录与 `host.net.*` 指标同比例偏大，**而且不报错**。
CI 的 `Host flow (real eBPF)` 作业在 `counts_real_flows_on_a_live_interface` 上当场红了。

### 修复

- `flow.bpf.c`：`account()` 的三处调用改传**解析出的** L2 头长度（L3 设备仍为 0），
  `iface_cfg.l2_len` 只用来选解析分支（以太 / L3）与判下界。

### 测试

- veth 真机用例扩成三种 L2 形状（无 tag / 单层 802.1Q / QinQ），逐个断言 `packets` 与
  `bytes`（14 字节以太头与 tag 都不计入 L3）。这条**不依赖 eth0 真能收到包** ——
  在虚拟化/多队列机器上也能跑，已验证「把 L2 长度改回 `iface_cfg.l2_len` 它就红」。

### 兼容性

- **0.61.0-alpha 的制品不要部署**（同一个问题）；其余行为与 0.61.0 一致。

## [0.61.0-alpha] - 2026-12-10

**新增一个采集面：可以按网卡采「全量流量」了（`InterfaceFlow`）。**

为什么：`HostFlow` 只回答「这台机器跟公网谁通信」，东西向在聚合**前**就被丢掉。
要看清一张卡上到底跑了什么（内网东西向、`wt0` 上的覆盖网流量、排障时对账总量），
需要一个不做地址过滤的面。它是**新的采集面**，不是 `HostFlow` 的开关 ——
口径、授权粒度、聚合表、状态条目都不同，塞进一个 kind 里会让数据无法解释。

### 新增

- 采集面 `InterfaceFlow`，target 语法 `iface:<name>`（1..15 字节，`[A-Za-z0-9_.@-]`）：
  **不接受 `auto`、不接受空**（按名字采是它的全部意义）；网卡名不合法时在授权解析阶段就拒，
  而不是采成一个空面。
- 记录契约 `wist.nic_flow/v1`：**形状与 `wist.host_flow/v1` 完全相同**，只有 `record_schema` 不同。
  下游只看这个值分流，不看 `ifname`、不看信封（帧标记仍是 ` FLOW: `，数据面零改动）。
- 新增指标族 `host.net.interface_{receive,transmit}_bytes_total`（带 `ifname` / `direction`），
  来自全流量面。原有的 `host.net.internet_*` 口径不变；**两族不得相加**
  （同一张卡两面都授权时同一批字节会被计两次，这是设计如此）。
- 每面独立的聚合表：`flow_map_full`（65536 条，≈9MB）与公网表分开，
  东西向流量不再挤占涉公网流的 LRU 位置。

### 变更

- 同一张网卡被两个面同时授权时，**只 attach 一次**：用户态按 `ifindex` 合并观测计划，
  BPF 用位掩码一次解析、按面分别入账 —— 于是同一窗口会产出**两条**记录
  （`record_schema` 不同）。平台侧幂等键因此以 `record_schema` 打头。
- 观测计划变化（新增/移除授权面、换网卡）**整体重挂**，切窗照旧打 `partial_reason=interface_changed`
  （不新增取值）。
- `L3` 设备（`tun` / `wireguard`）按 IP 版本号解析，不假设以太头；这类设备没有 MAC，
  `if_mac` 按契约**省略**（不写空串、不写全 0）。
- 本机状态文件 `state/flows/status.json` 升到 `agentd.flow_status/v2`：`scope` 换成 `planes`
  （位掩码）并新增 `counters_by_plane`。`agentd diagnose` 打出 `planes=`。
- `collection-status` 按**面**折叠：整条采集共享的失败（内核/CAP/qdisc/verifier/上送）
  对每个已授权面各算一次，面私有问题只归该面；一个面的问题不会把另一个面拖成 `partial`。

### 兼容性

- 没授权 `InterfaceFlow` 的主机行为**完全不变**：不发新帧、不写新指标、不占 `flow_map_full` 之外的资源。
- 旧 agentd 收到 `InterfaceFlow` 授权 → 如实报 `unsupported`（不是静默忽略）。
- 升级顺序：`wist-contracts` →（`wist-api` / `wist-metrics` / `wist-validate`）→ **网关** → agentd。
  网关先升最稳（它只需认识新 kind，零代码改动）；反序不会丢数据（agentd 有降级重发），
  但现场会看到「授了全流量却一条记录也没有」。

### 运维

- 授权的网卡不存在时报 `source_not_ready` + `subject="iface:<name>"`，**每拍都报**，
  网卡出现（或 `wt0` 起来）后自动恢复 —— 不会静默成一个「空的成功」。

### 测试

- 新增契约/解析/面级折叠/指标命名/状态写出等单测；真机用例三条：
  `one_nic_produces_two_planes_with_identical_counters`（同卡两面计数逐字段相同）、
  `veth_frames_are_parsed_with_an_ethernet_header`（L2 路径）、
  `l3_tun_frames_are_parsed_without_an_ethernet_header`（L3 设备无以太头）。

## [0.60.1-alpha] - 2026-12-10

**测试修复，制品与 0.60.0 功能一致。**

为什么值得单独发一版：0.60.0 的 Linux e2e 在 CI 覆盖率作业上会误报 —— 镜像的 `/bin/sleep`
是 **coreutils 单二进制**（按文件名选 applet），测试把副本改名后它直接以 1 退出，
进程变成僵尸、`exe` 读出 `null`。看起来像功能坏了，其实是测试本身不兼容这种镜像。

### 测试

- `process` 的 Linux e2e：副本按 coreutils 单二进制的规则命名（文件名就叫 `sleep`，
  唯一性由纳秒临时目录保证）；子进程 stderr 落盘，提前退出时直接报出退出状态与原因，
  不再表现为「`exe` 是 null」的哑谜。

## [0.60.0-alpha] - 2026-12-10

**`process.list` / `process.tree` 能回答「这个进程是不是冒名的、它底下有没有挂 shell」了。**

为什么：安全调查里 `name` 是最不可信的一列 —— `comm` 是进程自己可以随便设的，挖矿木马常起名
`kworker`、`systemd-cache`，但二进制落在 `/tmp`、`/dev/shm`，或者跑起来之后就把文件删了。
而 `investigate_load` 早就读过 `exe`、算过服务归属，只是没写进 opcode 输出。仍是 **R0**，不读 argv。

### 新增

- `process.list` / `process.tree` 的行增加：
  - `exe`：`/proc/<pid>/exe` 的**原始**指向；读不到时为 `null`，**不回退 comm**
    （内核线程本来就没有 exe，非 root 读别人的进程也会被拒）；
  - `exe_deleted`：可执行文件是否已被删除（内核在 readlink 结果后追加 ` (deleted)`）；
    `null` = 不知道（读不到，或本平台没有这个标记）；
  - `service` / `service_source`：服务归属，与 `load` / `service.status` 同一份口径。
- `process.tree` 新增 `descendants`（+ `depth` / `limit`）：**一次采样**把子树展开，
  `depth` 默认 4、上限 32，`limit` 默认 100、上限 256；`descendants` 为 `null` 表示没要求展开，
  `[]` 表示要求了但确实没有子进程。**子树只走进程，不列线程**（sysinfo 把线程的 `ppid`
  设成所属进程，收进来就把同一进程的线程当成子进程了，会把「nginx 底下有没有 sh」淹掉）。
- 两条 opcode 的输出都带 `exe_visible` 与 `notes`：非 root 看不到别人的 `exe`、平台拿不到
  「已删除」标记、服务归属因读取预算退化、父链/子树被截断——都会**说出来**，不让 `null` 被读成「没有」。
- 行上增加 `thread`：`true` = 同一进程的线程。进程表里本来就混着线程行（`with_tasks()`），
  以前看不出来；现在调用方可以自己筛，`process.tree` 已默认不把线程当子进程。

### 变更

- 服务归属来源多一个取值 `name`：进程没有 `exe`（内核线程 / 读不到）时按 comm 兜底，
  不再谎称来源是 `exe`（`load` 报告里按 `source == "cgroup"` 判定的地方不受影响）。
- Linux 上不再让 sysinfo 读 `exe`（它会把 ` (deleted)` 后缀剥掉，sysinfo#1585），
  改由 agentd 自己 readlink，一个 pid 一次。
- `process.tree` 的条数预算从 32 提到 256；向上追父链仍然是 32 层上限，行为不变。
- `process.list` 的 `total` / `matched` 计的是**行数**（含线程行）。以前就是这样，只是没人看得出来；
  现在有 `thread` 字段与 `notes` 把这件事说清楚。

### 兼容性

- 只增字段与参数，`schema` 不变（`wist.opcode.process_list/v1` / `process_tree/v1`）：
  旧读取方按字段有无降级即可。
- args 仍是 `deny_unknown_fields`：把新参数（`descendants` / `depth` / `limit`）发给旧版 agentd
  会得到 `INVALID_ARGS`，不会静默少数据；`depth` / `limit` 不带 `descendants: true` 同样 `INVALID_ARGS`。

## [0.59.1-alpha] - 2026-12-09

**`agentd diagnose` 可以在网关上跑了：新增调查题目 `diagnose`。**

为什么：`diagnose` 只能在目标机上跑，而排障的人常常只有网关 Web；`flows.status` 这类
“只落本机文件”的东西更是只有 SSH 上去才看得到。状态报文（v1）是 `deny_unknown_fields` 的，
加字段会让旧读取方整份拒收 —— 所以走**已有的调查通道**（授权 / 脱敏 / 落盘 / 回传都是现成的）。

### 新增

- 调查题目 `diagnose`（`investigate diagnose`）：把 `wist-agentd diagnose` 的**全部**检查
  搬成报告章节，按类别聚合为 `diagnose.config` / `diagnose.flows` / `diagnose.uplink` /
  `diagnose.log_inputs` / … 每项检查作为该章节的一行证据（id / 状态 / 标题—详情）。
  章节状态取 **Fail > Warn > Unknown > Ok**（`Unknown` 不能盖掉真故障）。
- 检查本体仍然只有一份：[`doctor::checks_after_config`]；本题目只做「检查 → 章节」映射，
  不复制任何判定（CLI 改了判定，报告自动跟着改）。
- 拿不到配置目录时（网关发起的路径不携带它）如实报 `service.skipped`「服务定义与信任锚未检查」，
  **不静默少两项**。
- 脱敏策略登记 `[topics.diagnose]`（`id_prefixes = ["diagnose."]`）。

### 变更

- `investigate::execute` / `run_for_command` 多一个 `config_dir` 参数（仅 `diagnose` 题使用）；
  守护进程的命令处理把配置目录传下去，拿不到就传 `None`。
- `doctor::diagnose` 拆成「读配置」+ `checks_after_config`，两个入口共用后者。

### 测试

- 映射：每项检查都落到 `diagnose.` 前缀下、章节顺序稳定、FAIL 不被 UNKNOWN 降级、
  行内容截断、hint 只取出问题的项并去重。
- 端到端：`diagnose` 报告过 `investigate_safety::scan`（无违规）、`judged=true`、
  拿不到配置目录时 `diagnose.service` 仍存在。

## [0.59.0-alpha] - 2026-12-09

**丢数据从「只记失败次数」变成「记丢了多少」；FLOW 帧从「至多一次」改成有界队列 + 重发。**

### 新增（FLOW 上送改为可重发）

- 上送失败的 FLOW 帧不再直接丢弃，而是留在**有界内存队列**里重发；队列满了按 `drop_oldest`
  （丢最旧、留最新），并如实记账。
- 新增配置段 `[telemetry.flows]`：`uplink_max_bytes`（默认 16 MiB）、`uplink_max_records`（5 万条）、
  `uplink_max_age_secs`（1800 秒）。存活时间必须远小于下游 `--lookback-hours 3`，否则重发也不会被聚合。
- 三种丢因分开计：`overflow_dropped_records`（队列满丢最旧）、`expired_dropped_records`
  （超存活时间 / 采集已停而主动放弃）、`unretryable_dropped_records`（**写了一半**，重发会让下游
  `COUNT(*)` 重复计数）。`uplink_dropped_records` 改为三者之和，即「**最终**丢弃」。
- 新指标（依赖 `wist-metrics 0.24.1`）：`agent_flow_records_collected_total` /
  `agent_flow_records_sent_total` / `agent_flow_pending_records` / `agent_flow_pending_bytes` /
  `agent_flow_pending_oldest_age_seconds` / `agent_flow_uplink_retried_records_total` /
  `agent_flow_overflow_dropped_records_total` / `agent_flow_expired_dropped_records_total` /
  `agent_flow_unretryable_dropped_records_total`。
- 记账不变量（同一拍末读）：`collected == sent + pending + dropped`。重发只在 `pending → sent`
  移动，**绝不回流**到 `collected` —— 否则重发会让「丢了多少」算成负值。
- `TelemetryRecordSink` 新增 `write_flow_measured`：把「一个字节都没出去」与「可能已写出半帧」
  分开报告 —— 前者重发安全，后者只能丢。连接未建立不再报成「写了多少不可知」（`PayloadOutcome::not_sent`）。

### 新增（投递丢失量化）

- 指标：`write_metrics_uplink` 按帧记账，失败时把没送出去的采样条数计入
  `agent_uplink_dropped_samples_total`。
- 新指标：`agent_flow_uplink_dropped_records_total` / `agent_flow_kernel_dropped_packets_total`。
- `agentd diagnose` 的 `flows.status` 行新增 `collected=` / `sent=` / `pending=` / `pending_age=` /
  `dropped_uplink=`（含三个丢因拆分）/ `retried=` / `kernel_dropped=`：
  现场可直接回答「采了多少、发出去多少、还欠着多少、丢了多少」。

### 变更

- `state/flows/status.json` 的 `uplink_dropped_records` 语义改为「最终丢弃」；新增待发队列快照
  （`records_pending` / `pending_bytes` / `pending_oldest_age_secs`）与 `uplink_retried_records`。
  旧文件按 0 读，不需要迁移。
- `FlowRuntime` 在撤授权、文件输出、待命、停机时都会清空待发队列并计入 `expired`，
  不会留下一个永远不归零的 `pending`。
- 内核聚合表淘汰的采集健康原因带上本拍丢包数。

### 依赖

- `wist-metrics 0.24.1`（先发布 metrics，再发布 agentd）。

## [0.58.7-alpha] - 2026-12-08

**丢弃数不再「好了还挂在页面上」：`dropped` 每轮都报，含 0。**

### 修复（采集记账）

- `agent_collect_targets{outcome="dropped"}` 是**状态量**（此刻有多少目标没采到），不是累计计数器；
  但生成样本时 `count == 0` 会被跳过，于是恢复之后页面上还挂着最后一次非零值，要等
  VictoriaMetrics 的 lookback（默认 5 分钟）过期才消失。现场：容器采样上限从常量 3 改成
  按序列预算轮转（0.58.5）后，页面仍然显示「丢弃 150」。
- 现在 `dropped` **每轮都上报，含 0**；`succeeded` / `failed` 保持「为 0 不发」。
- 单测钉住：`dropped = 0` 也必须产生这条读数。

## [0.58.6-alpha] - 2026-12-08

**「本机已经没有这个文件」不再算采集失败：容器日志面不会每轮都红。**

### 修复（容器 / 轮转日志）

- 现场 `192.0.2.145` 的 `ContainerWorkload` 面恒 `failed`，detail 是
  `/var/log/containers/*.log: No such file or directory (os error 2)`。根因不是「日志读不了」：
  checkpoint 里留着几条指向**已被 k8s 回收的 pod 目录**的轮转日志，它们带着未封口块或积压，
  于是每轮必进工作集 → 扫描父目录时 `ENOENT` 被放大成整个文件族的失败（面级 detail 只剩一句错误原文）。
- 现在「文件 / 目录在本机不存在」一律按**不适用**处理：交出手里的未封口块、骊掉那条已经
  不成立的 checkpoint，面不再报错。轮转后被压缩删掉的旧文件、pod 回收带走的一整目录都在此列。
- 反过来，真正读不了的（权限 / I/O 错误）照旧上报，而且面级失败现在会**点名是哪个文件**
  （以前只有一句 `Permission denied`，现场只能猜）。
- 轮转排空改成「读成功之后才迁移 checkpoint 路径」：读失败时条目仍留在显示路径上，
  不会留下一条换过名字的死条目。

### 升级注意

- 升级后的第一轮会把历史遗留的、指向已删除目录的 checkpoint 条目清掉（伴随一次封口投递），
  属正常现象，不改变采集内容与授权。
- 瞬时 `ENOENT`（如网络文件系统抖动）会丢一次续读位置，文件回来后按新文件从头部读 ——
  方向是**偏向重复、不漏采**。

## [0.58.5-alpha] - 2026-12-08

**容器指标不再只发 3 个容器；「采集丢弃 N 个目标」这句噪音消失了。**

### 修复（容器域采样上限）

- 以前容器域写死 `SAMPLE_LIMIT = 3`：153 个容器的节点只上送 3 条样本、其余 150 条记成
  `dropped`，页面上就是「采集丢弃 150 个目标」—— 而实际上另外 150 个容器**没有任何容器指标**。
- 现在上限**由规则算出**（每轮序列预算 20_000 ÷ 本轮实测的每样本 facts 数），**不新增配置项**：
  正常机队（≤ 2000 容器）直接全量上送；只有容器数失控的节点才按**轮次环形切片**分轮发送，
  `ceil(n/limit)` 轮保证每个容器都被覆盖，并留 `event=ContainerSamplingCap` 日志。
- `dropped_targets` 的语义收窄为「探针停摆」—— 采样上限不再记成丢弃，页面不再出现
  「采集丢弃」；主机域也去掉了同源的上限。

### 修复（健康面计数）

- 同一条输入既「本机没有这个路径」又「回放 spool 失败」时，健康数以前会多扣一次，
  把「还有其它文件在采」的面从 `partial` 误判成 `failure`；改为按并集扣。

### 升级注意

- 只影响**指标抽样与记账**，不改变采集内容与授权。升级后 153 容器的节点会从
  「成功 153 / 丢弃 150」变成「成功 153」，且真的上送 153 条容器样本（≈1530 序列/轮）。
- 容器数超预算的节点（目前没有）：指标改成“分轮发”，同一台机的容器实例观测会随轮转出现。

## [0.58.4-alpha] - 2026-12-08

**「本机没有这个路径」不再被算成采集失败。**

### 修复（跳发行版的日志清单）

- 采集目录里的来源是**跳发行版**的（`/var/log/messages` 只在 RHEL 系，`/var/log/secure` /
  `/var/log/sudo.log` / `dnf.log` / `yum.log` 同理）。以前「路径不存在」按硬失败计，结果每台
  Ubuntu 的「内核与系统日志 / 登录会话 / 提权执行 / 软件变更」永久显示「部分失败」——
  运维只能学会忽略黄色。
- 现在这类来源归为**不适用**：不算失败、也不拉黄，但仍作为一条原因上报（页面能回答
  “这个面到底采了哪几个文件、哪些本机没有”）；「全部来源本机都不存在」时显示「尚未观测」，
  不冒充成功。
- **真错误照旧是失败**：路径形态不合法（`**` / `~` / 相对路径）、文件在但读不了、读到一半出错；
  缺导出工具仍是 warn。
- `wist-agentd diagnose` 同步口径：本机不存在的路径不再让结论变 FAIL，改成
  「N 条可读，M 条本机不存在（不适用）」；读不了 / 形态错仍报 FAIL。

### 升级注意

- 只影响**状态口径**，不影响采集内容：升级后之前被判「部分失败」的面会回到「采集正常」，
  **不需要**重新授权。
- 存量工作参数里仍可能带着本机不存在的来源（网关侧派活时按实测事实裁源是另一件事），
  本版在 agent 侧兜住显示，不报错。

## [0.58.3-alpha] - 2026-12-07

**k8s 里的 Kafka 终于能在页面上显示「采集中」了。**

### 修复（Kafka 实例身份）

- 本机 broker 的中心侧身份改用与数据库同一套解析：k8s pod 是
  `pod-<namespace>-<pod>`，其它容器是 `container-<容器名>`，宿主仍是 `127.0.0.1:<端口>`。
  以前只拼容器名，与网关（它优先用 `k8s=` 证据算 pod 身份）永远对不上 —— 现场表现是
  **采集面显示「采集正常」、实例行却一直是「未采 · 待下发」**：指标其实一直在采、一直在报
  （按资源身份 `kafka:<cluster>:<broker>`），只是页面 join 不回这个实例。
- 半截的 k8s 归属（只有 namespace 或只有 pod）不算 pod 身份，退回容器名，与网关同口径；
  两者都能推时以 pod 为准，容器重建换 ID 不影响归属。

### 升级注意

- 只影响 k8s / docker 里 Kafka 实例的**页面归属**，不改变采集内容与指标口径。升级后
  下一轮采集（约 30 秒）页面即显示「采集中」，**不需要**重新授权或重新审批。

## [0.58.2-alpha] - 2026-12-07

**MySQL 8.0 / PostgreSQL 17+ 的监控视图变了：锁等待、检查点、IO 三组指标不再整组缺失。**

### 修复（MySQL 锁等待指标一直采不到）

- 首选查询从 `performance_schema.data_lock_waits` 改成
  `information_schema.innodb_trx WHERE trx_state = 'LOCK WAIT'`：
  - 前者需要额外的 `SELECT` 授权，而自动开通只给了 `PROCESS, REPLICATION CLIENT` →
    现场报 **1142（权限不够）**，不是「表不存在」；
  - 后者的 `PROCESS` 权限已经够，且每行就是一个被阻塞的事务，**天然按事务去重**。
- 删掉 `information_schema.innodb_lock_waits` 兜底：MySQL 8.0 已经删除该视图，
  它只会回一句误导人的「表不存在」。
- 告警现在带上**每一条**失败原因（以前只留最后一条，把真正的权限问题盖掉了）。

### 修复（PostgreSQL 17+ 检查点 / IO 指标整组缺失）

- 检查点：PG17 把 `checkpoints_req` 拆到 `pg_stat_checkpointer`（`num_requested`），
  `buffers_backend` 从 `pg_stat_bgwriter` 挪到 `pg_stat_io`
  （client backend / relation / normal 的 `writes`）。新增 PG17+ 分支，旧版本自动回落。
- IO：PG18 移除了 `pg_stat_io.op_bytes`，改为直接给 `read_bytes` / `write_bytes` /
  `extend_bytes`。新增字节列分支；`evictions` 在 17+ 只有次数、没有字节口径，
  所以不再输出 `op="evict"`（不编 0）。
- 新增 `optional_rows_any`：同一指标跨大版本换表 / 换列名时按顺序试，
  全部失败才告警且列出所有原因。

### 兼容性

- 不需要重新投放凭据、不需要改数据库权限：MySQL 侧只换了读取视图。

## [0.58.1-alpha] - 2026-12-07

**MySQL 自探终于是真的在探了（以前永远 0 候选）。**

### 修复（MySQL 问候包判定读错了字节）

- `mysql_greeting` 把**包长低字节**当成了 `protocol_version`：问候包是
  `长度(3) + 序号(1) + payload`，`protocol_version = 0x0a` 在 payload 的首字节，也就是整个报文
  的第 5 个字节。真实服务端的包长远大于 10（现场 `bitnami/mysql:8.0` 是 `0x4a`），所以**所有
  真实 MySQL 都被判成「不是 MySQL」**。
- 现场表现：`probe mysql --list` 恒为 `candidates=0`、每轮
  `event=MysqlProbeNoEndpoint`、页面「已授权但永远未采」，且申请采集会在 apply 阶段报
  `本机自探没有 container-<名字>`（agentd 的可执行目标只能来自本机自探）。
- 改为读满 5 字节后判 payload 首字节；仍能区分 3306（经典协议 `0x0a`）与 33060（X 协议
  的消息类型 `0x00`），原来「TCP 能连不等于能用 SQL 采」的意图不变。
- 新增三条用例：真实问候包要认、X 协议（且包长低字节恰好是 `0x0a`，旧实现会误接）要拒、
  连上什么都不发也要拒。

## [0.58.0-alpha] - 2026-12-07

**一套身份、一套发现、一套验签：不再需要在上万台机器上改配置。**

### 修复（数据库凭据身份与网关对齐）

- 凭据目录名改由 `wist_contracts::credential::resolve_credential_key` 唯一决定，与网关
  （审批计划 / 观测 join）**同一份实现**：k8s `pod-<ns>-<pod>` → 容器名
  `container-<name>` → 容器 ID `container-<id>`（降级）→ 宿主 `port-<port>`。
  现场「已授权但读不到密码文件」+「采集中却永远未采」就是两边各算一套造成的。
- 容器名与「容器探针开没开」解耦：快照里没有容器身份时，按容器 ID 直接读
  `<data-root>/containers/<id>/config.v2.json`；仍拿不到才退容器 ID，并打
  `event=DbCredentialIdentityDegraded`（重建容器会换 ID，需重新投放）。
- **删除** `addr-<ip>-<port>` 兜底：IP 会变，且网关的 key 空间里没有这种形状。
  推不出身份的目标现在跳过并打 `event=DbTargetSkipped`。
- 关键服务证据新增 `k8s=<ns>/<pod>`（由 contracts 提取），网关据此算出的 key 与 agentd 一致。

### 变更（发现探针恒开，删除 7 个配置开关）

- `[discovery]` 不再有 `host/network/endpoint/process/container_enabled`、
  `source_resolve`、`kafka_discovery`：发现是产品本体，不该由部署方决定，
  也不该在成千上万台机器上逐台翻。
- `[discovery]` 只剩上送与周期：`snapshot_uplink_enabled` / `snapshot_uplink_interval_seconds`
  （两者本来就能被控制面策略覆盖）。
- 存量配置加载时**摘行并落盘清理**（注释行不动、其余字节原样保留，含 CRLF）；
  只读挂载清理失败不阻断启动；旧值 `false` 打 `event=ObsoleteSwitchRemoved`。
- 删除 `missing_discovery_probe` 校验（「全关」已不可能）。

### 变更（计划签发验签恒强制）

- 删除 `[attestation] enforced`：R2/R3 计划没有可信签发证明就拒绝，签名坏了就拒绝。
  「只记录不拦」等于把验签失败变成静默降级，而且没法在机队上批量翻。
- `db.provision.apply` 的 op 级强制保留（现在与全局强制一致，作为策略不再放松的保险）。
- `doctor` 新增 `attestation.anchors`：托管模式下「一把锚都没有」明确告警（所有 R2/R3 会被拒）。

### 兼容性

- 旧配置（含上述 8 个键）可直接升级：加载时自动摘除并清理；`true` 行为不变。
- `[discovery]` / `[attestation]` 段缺省仍走默认值；standalone 只是不上报，探针照跑。

## [0.57.0-alpha] - 2026-12-06

**主机多报一个硬件 UUID：克隆镜像里 `machine-id` 撞车时，中心侧还能把它们拆开。**

### 新增（`host.hardware_uuid`）

- 发现快照的 host 资源新增 `host.hardware_uuid`：Linux 读 `/sys/class/dmi/id/product_uuid`，
  macOS 走 `ioreg -rd1 -c IOPlatformExpertDevice` 取 `IOPlatformUUID`。
  它由固件 / 虚拟化平台分配，**镜像克隆不会复用**；`/etc/machine-id` 会。
- 上报前统一归一化：小写 + `8-4-4-4-12`（裸 32 位十六进制也转成带连字符的写法），
  占位符（全 0 / 全 F / `03000200-0400-0500-0006-000700080009` 这类 OEM 默认值）
  与 `Not Settable` 之类文本一律丢弃。
- 取不到就**不写这个键**：缺键比空串好，空串会被下游当成「已知为空」。
- **`host.id` 的生成规则没动**（仍是 machine-id）：主机 ID 一旦随身份证据变化，
  历史主机行会整体换 ID，进程 / 软件 / 容器全断关联。它只当附加属性 + 归并证据。
- 只走发现快照（属性 map，加键不动契约），**不进** `HostProfile`（注册 / 状态报文是
  网关侧 `deny_unknown_fields` 的契约，加字段要跨仓改并遵守「网关先发」的升级顺序）。
- 中心侧配套：`wist-atlas` 0.9.12 起按 `cloud_instance_id → hardware_uuid → machine_id`
  的顺序归并主机。本版单独升级不改变任何现有行为（多报一个属性而已）。

## [0.56.0-alpha] - 2026-12-06

**容器内的 Kafka 不再依赖宿主发布端口：自探改走容器网络地址。**

### 修复（容器内 Kafka 端点）

- broker 进程属于容器时，自探把**容器 netns 自身的地址**（docker bridge / pod IP）作为端点候选
  （`source=container_netns`），再交给原有的去重 / 排序 / 握手探测。
- 此前端点只来自宿主侧 `service_endpoint` 与 advertised listeners：`docker run` 不发布端口时
  宿主看不到容器里的 socket，broker 永远不可达 —— 现场表现是「Kafka 识别出来了、页面恒未采」。
- 每个集群最多展开 2 个 netns 地址，总候选仍受 `MAX_ENDPOINTS_PER_CLUSTER` 约束；
  地址来源与数据库自探同一处（`/proc/<pid>/net/fib_trie`），不 `setns`、不起子进程。
- 数据库不受影响：`db_source::candidate_addrs` 早已按「容器先试自己的地址」处理。

## [0.55.0-alpha] - 2026-12-06

**修复 Linux 容器发布端口丢失；Kafka 采集身份与中心侧对齐。**

### 修复（Linux 容器发布端口）

- Linux 容器探针现在从 Docker 的 `config.v2.json` / `hostconfig.json` 读取容器名与发布端口，
  产出 `container_port` 资源；`governed` 会把它挂到**容器 unit** 上。
- 此前 Linux 上发布端口由宿主 `docker-proxy` 持有，端点探针只能把监听归到
  `docker.service`，容器的关键服务 `endpoints` 恒为空 → 页面误判「仅容器内网」。
- 容器内数据库的自探也复用这批发布端口（`db_source::container_ports`），
  Linux 上不再只能依赖宿主进程路径。
- 注意：容器服务的 key 可能从容器 ID 变成发布端口 / 容器名，旧的 grants / 审批单
  不跨 key，需对受影响实例重新授权 / 申请。

### 变更（Kafka）

- Kafka 采集目标的本机实例身份改用中心侧 `target_ref`
  （`kafka:<host>:<port>` / `kafka:container-<名>`），`kafka:<cluster>:<broker>` 留在
  `resource_ref`；只采本机 broker。
- 整轮失败也会带一条 `failed` 目标，网关能点出是哪个实例。

## [0.54.0-alpha] - 2026-12-06

### 新增（审批公钥自动同步，不用再手工改 agentd.toml）

- **信任锚自动下发**：后台每 5 分钟（及 `refresh --all`）拉一次
  `/api/v1/agent/attestation-keys:poll`，把网关登记过的审批公钥**原子写入**
  `<config-dir>/attestation/keys/<key_id>.pem`；网关吐销后本地文件会被删掉。
- **验签路径仍然只读本地**（`agentd.toml` 的 `trusted_keys` + 该目录），不做任何网络 I/O；
  配置里显式钉死的同名 `key_id` **优先**，自动同步盖不掉它。
- 响应按**宽容**方式解析（不 `deny_unknown_fields`）：网关后续加字段（如 `fingerprint`）
  不会让旧 agentd 整份拒掉、导致自动下发静默失效。
- 响应带 `schema`（`wist.attestation_keys/v1`）：缺失视为 v1（兼容旧网关）；
  **未知版本 fail-closed**（不应用、保留本地旧锚）。
- 新增 golden 夹具（与网关同名）：`tests/fixtures/attestation_keys_response_v1.json`，
  两侧各自断言同一份形状。
- 同步把 `exporter-policy` / `source-search-policy` 的**响应**解码改成宽容解析：
  网关多一个字段不该让整份策略静默不生效（请求侧仍然严格）。
- 遇到 `unknown_signing_key` 时会**现场拉一次再验**（不用等下一个同步周期），
  减少「审批刚签完却要等几分钟」的坑。
- 旧网关（404）/ 断网 / 坏响应：保留本地已有锚，不清空、不报错。

### 修复（数据库采集链路：此前库指标从未真正采上）

- **采集线程的 runtime 补了 `enable_io()`**：此前只启用了 `time`，MySQL / PostgreSQL / Doris /
  Kafka 探针在建立 TCP 连接时都会 panic，被调度循环当成「作业失败」吞掉，`latest` 永远不更新。
  现场表现是「密码文件明明在，页面一直报读不到密码文件」，而**所有库指标从未成功上送过一轮**
  （主机三域不碰网络，所以一直正常）。
- **采集失败的目标也逐目标上报**：`targets[]` 里带 `status = "failed"` 与原因（**不补 0 值**），
  网关才能按 `target_ref` join 回实例、指出是哪个库没采上；此前失败目标被整体丢弃，
  页面只能显示一句面级聚合错误。
- **探针结果加保鲜期**：超过 3 个采集周期（下限 30s）没有新结果的旧读数不再当作「当前状态」
  上报，改为 `pending` + 「探针已停摆」原因；避免一次 panic / 卡死就把一小时前的错误无限重放。
- 采集线程 runtime 与其它 15 处 runtime 一样启用 `io + time`，并补了回归测试
  （`the_collector_runtime_enables_io` / `the_collector_runtime_enables_time`）。

## [0.53.0-alpha] - 2026-12-06

### 新增（采集状态报到实例级）

- **状态上报带上逐目标采集结果**：`local_work.standing[].collection.targets[]` 现在包含每个采集目标
  （数据库实例等）的 `target_ref` / `status` / `last_error`。管理面的「采集」列可以显示这个实例
  是「采集中」还是「采集失败（原因）」，不再只有面级汇总。
- **只报本面自己的目标**：每个采集面只带自己声明的指标域（主机 / 进程 / 容器 / 数据库互不串），
  同名目标去重，单面上限 200 条。
- **滚动升级安全**：撞上旧网关（`deny_unknown_fields`）时，已有的降级重发会连 `targets` 一并摘掉。
  数据面上送关闸时不带旧一轮的结果。

## [0.52.0-alpha] - 2026-12-05

### 新增（数据库采集 P1 + 采集开通）

- **P1 诊断指标**（PG / MySQL / Doris）：阻塞与锁等待、长事务与「事务中空闲」、
  checkpoint / WAL / IO、临时文件、死元组 TopN、复制槽保留量；MySQL 行锁 / 临时表 /
  打开文件；Doris 容量 / 内存 / CPU / 运行查询。指标 spec 在 `wist-metrics 0.24.0`。
- **`db.provision.preview` / `db.provision.apply`**：审批通过后在本机用 root / docker 入口
  创建 `wist-probe` 只读账号，随机密码写入 `secrets/<engine>/<key>/password`（0400）。
  目标只能来自本机自探，SQL 为固定模板；PG 只下发 SCRAM verifier（明文不出进程）。
- **调度器**：同一拍内 pg / mysql / doris 三个 SQL 域都会自探，不再互相覆盖。

### 安全

- `db.provision.apply` 即使 `[attestation] enforced = false` 也必须带可信签发证明。
- `wist-probe` 已存在时默认拒绝；只有计划显式 `rotate_existing` 才轮换密码。
- 错误详情先脱敏再截断；Doris 不再授予 `ADMIN_PRIV`（只建账号）。

### 修复

- **超时必须真的超时**：子进程独立成组，超时时连它派生的孙进程一起杀。否则
  `sh -c` / `sudo psql` 留下的孙进程会持有 stdout/stderr，读线程一直等到它退出，
  op 超时后仍然挂住。

## [0.51.6-alpha] - 2026-12-04

### 修复（出口背压）

- **下游变慢时不再重复放大日志**：上送卡住后的回放改为**从断点续发**，只补没送达的部分；
  下游恢复后不会再把同一批日志反复重投（现场曾出现同一条日志被放大数百倍）。
- **一次写停住不再整批重发**：已经完整送出的日志按条记账，只有没送出去的那几条进本地队列。
- **退避真正生效**：对端“能连但不读”时，重试间隔会逐步拉长到 30 秒上限（原来每次连上就被复位，
  相当于固定几秒一次），新建连接的频率同步下降。
- **本地队列上限按“还没送出去”的字节判定**：长故障恢复期间不会因为已发送部分的体积误判超限、
  白停采集；`diagnose` / `investigate` 的积压数同口径。
- **坏行不再钉死输入**：spool 里出现无法解析（含非法 UTF-8）的行时只隔离那一行，
  其余记录照常上送，坏行按原始字节留证。

### 测试

- 回放断点续传、坏行不越过未送达记录（含批内位置）、压缩失败降级、游标损坏/过期、
  重复停住下每条记录恰好投递一次；非法 UTF-8 隔离；出口声称成功但少送时补落尾巴。

## [0.51.5-alpha] - 2026-12-04

### 修复（容器识别）

- **容器发布端口不再被当作临时端口**：`-p 55439:5432` 的宿主端口落在内核临时区间
  （≥ 32768），之前整条容器 unit 被丢弃 —— 高位发布的 PG / MySQL 直接从快照里消失。
  临时端口过滤现在只作用于 `service_endpoint`（客户端 socket）；`container_port` 是部署者
  写下的映射，不进这道闸。
- **镜像引用只剩 digest 时回退 `Config.Image`**：镜像重新打过 tag / 容器按 ID 启动时
  `/containers/json` 只回 `sha256:…`，之前认不出是什么服务。现在只对认不出的容器补一次
  `GET /containers/{id}/json`，取创建时的镜像名。
- **没有发布端口的容器也进治理清单**：容器只在容器内网监听时同样是「这台机器在跑什么」，
  镜像命中治理类别即入选（中心用容器名定位，见 contracts 0.17.2）。

### 测试

- `governed`：高位发布端口入选 / 无端口容器按镜像入选 / 未分类镜像仍丢弃。
- `docker_macos`：digest 引用判定 / `Config.Image` 解析。

## [0.51.4-alpha] - 2026-12-04

### 修复（JVM 身份误判）

- `jvm_identity` 只跳过了 `-cp` / `-classpath` 这两个**选项本身**，没跳过它们的**值**：
  相对 classpath（`conf:libs/a.b:c`）里带点，会被误当成主类，把业务应用判成错误的服务。
  现在 `-cp` / `-classpath` / `--class-path` 的下一项一律跳过。

### 测试

- `process_attributes` 补 JVM key 契约测试（`process.jvm.main` / `process.jvm.jar` 是跨组件
  读取的名字，改名会被测试拦下）。
- Docker 镜像回落拆出「根目录可传」的纯函数并补单测：缺失 / 损坏 / 空镜像名一律留空。

## [0.51.3-alpha] - 2026-12-04

### 修复（Linux 构建失败）

- `src/discovery/process.rs` 的 Linux 分支把 `String` 当成 `Option` 调了 `as_deref()`：
  该函数只在 `#[cfg(target_os = "linux")]` 下编译，macOS 本地与 CI 都发现不了，
  导致 0.51.2 的 Linux 构建失败（0.51.2 未产出任何制品）。改为 `Some(name.as_str())`。

## [0.51.2-alpha] - 2026-12-04

### 新增（容器镜像身份 + JVM 中间件识别）

- **Linux 容器发现补镜像名**：containerd / CRI 从运行时 annotation 取，docker 回落到
  `/var/lib/docker/containers/<id>/config.v2.json` 的 `Config.Image`，上报为 `container.image`。
  没有它，容器里的软件只有 64 位容器 ID，无法成为资产。
- **容器软件用镜像 tag 作身份**：`docker.io/bitnami/kafka:3.7` → 软件名 `kafka`、版本 `3.7`、
  source `image_tag`。以前容器锚点一律不解析身份，容器里的 PG / Kafka 在软件清单里不可见。
- **JVM 中间件识别**：`java` 进程读 `/proc/<pid>/cmdline`，提取主类（`kafka.Kafka`）与
  `-jar` 的文件名，上报 `process.jvm.main` / `process.jvm.jar`；治理类别匹配同时看这两个值。
  以前 Kafka / ZooKeeper / Nacos 这类「可执行名是 java」的中间件只能靠端口暴露被发现。

### 修复（文件日志：fd 耗尽导致采集中断）

- **不再在 `nofile` 偏小的机器上撞 `EMFILE`（`No file descriptors available (os error 24)`）**：
  每拍的工作集上限按进程实际的 `RLIMIT_NOFILE` 收敛（`max_working_set` 与
  `(nofile - 句柄表/余量) / 输入数 / 2` 取小），并在值变化时打一条 `event=NofileBudget`。
  CentOS 6 / 容器常见的 `nofile=1024` 下，一拍内同时打开上千个文件会让落 spool 的
  `open()` 失败；现在峰值被压在预算内，报错会自动消失（吞吐受限，等 nofile 抬高后恢复）。
- **UpStart job 补 `limit nofile 65536 65536`**：与 systemd 的 `LimitNOFILE` 对齐。
  RHEL / CentOS 6 的 upstart 0.6.5 默认只给 1024，大目录采集会在峰值时失败。
- **升级自动迁移存量服务定义**：`wist-upgrader --apply` 在换件后、重启前把已安装定义的
  nofile 抬到 65536（只升不降、幂等、失败不影响升级成败）。
  - UpStart 0.6.5 必须在 job **停止**时 `reload-configuration`，再 `start` 才生效
    （运行中 `reload` + `restart` 仍是旧值，已按 `stop → reload → start` 实现并带失败回滚）；
  - systemd 写 `wist-agentd.service.d/nofile.conf` drop-in，不改 unit 本体。
  - 迁移只改 `service install` 生成的 job（带生成标记），手改 / 配置管理接管的文件不动；
    结果写进升级记录（`definition=updated|already|not_ours|failed`）。
  - 迁移由**升级器**执行：本次升级负责装上新升级器，存量定义要到**下一次升级**才会被改写。

## [0.51.1-alpha] - 2026-12-03

### 修复（日志发现：新文件几小时上不来）

- **目录退避的上限不再等于发现 SLO。** 0.51.0 把这个上限写成 `discovery_slo_ms` 本身，
  等于退避永不生效：6.7 万个目录每 10 秒**全部**到期，引擎永远扫不完，
  正在写的小时文件几小时都进不了工作集（现场表现：CPU 降了，但一条数据都没有）。
  现在按活跃度分层：
  - **活跃目录**（下面有文件在写 / 还有积压 / 未封口块）→ SLO（默认 10s），并排在到期集合最前面；
  - **温目录**（有已跟踪文件、但近期没在写）与**祖先链** → 60s
    （新一个整点文件 / 新的一天目录最晚晚一分钟被发现）；
  - **其余静默目录** → `discovery_max_interval_ms`（默认 30 分钟）。
- 到期目录按 **`mtime` 从新到旧**扫：首次建索引时最新的目录先被检查，
  不再在几万个历史目录里按字典序平均爬（不依赖目录命名）。
- 子目录入索引时预先记录自己的 `mtime`，首次扫描就能参与上述排序。

### 变更

- 新增配置 `telemetry.logs.discovery_max_interval_ms`（默认 `1800000` = 30 分钟；
  `0` 或超过 1 天会被拒绝）。写到 SLO 以下**不报错**，运行期夹到 SLO ——
  旧配置不会因为升级起不来。默认值对按天/小时切分的日志树够用；
  如果新文件会出现在“从未采集过”的目录里，把它调小。

### 修复（自观测）

- `slo_breach` 改为按「活跃目录已经超过 SLO 没被重列」统计。旧口径（目录数 vs
  `stat_rate_ceiling`）在现场永远是 0 —— 正好把本次故障盖住了。

## [0.51.0-alpha] - 2026-12-03

### 新增（超大日志目录的增量发现）

- 目录型日志源改为**增量发现**：每轮只检查“该看的目录”，内容没变的目录不再重扫整棵树。
  文件上百万、目录数万的环境下，扫描开销从“每轮全量”降为“只碰变化的目录”。
- 文件读取按活跃度分级：最近在写的看得更勤，长期不动的降到约每 10s 一次；工作集有上限，
  冷文件给新文件让位 —— 目录里堆着大量历史文件时，新文件仍能及时开始采集。
- 新文件发现目标 ≤ 10s（从创建到开始读取）。

### 变更

- **默认 `discovery_mode = "indexed"`**（目录型来源）。需要旧行为可显式配 `legacy`；
  glob 型来源不受影响。
- `max_working_set` 默认 `2048`、`max_tracked_files` 默认 `8192`：前者限制每轮同时读的文件数，
  后者限制保留读取位置的文件数（超出时丢弃最久没变化的冷条目）。
- 本地读取位置状态升级到 v2（新增活跃度与下次检查时间）。**升级后不要回滚到不认识 v2 的旧版本**，
  否则该版本读不懂状态文件会重新定位，可能重复上报。

### 修复

- 大目录（历史文件占绝大多数）下，新文件被历史文件占满名额而**一直采不上来**的问题。
- 目录扫描每轮全量遍历导致的单核 CPU 打满、采集断流。

## [0.50.0-alpha] - 2026-12-02

### 新增（主机指标：磁盘读写 IOPS）

- 注册 `system_disk_read_iops` / `system_disk_write_iops`（`gauge_f64`，单位 `1/s`，label `device`）：
  采集端按**固定 60s 窗口**从 `system_disk_{reads,writes}_total` 求每秒操作数，给不写 PromQL 的
  调用方一个现成值；累计量仍是权威源，查询层可用 `rate()` 重算（规范 §4.1，与
  `system_cpu_usage_ratio` 同类的例外）。
- Linux 从 `/proc/diskstats` 取读写操作数；macOS 的 `sysinfo` 只给累计字节、不给操作数，因此
  **不出** IOPS（不拿字节数 / 块大小去猜）。
- 不出值的边界：设备首轮、读写计数器回退（设备重启 / 计数重置）、设备消失期间、同一 tick 内
  重复采集（窗口不足 1s）；窗口够长时 0 次操作是真实值，照常上报。
- 文档：`docs/design/metrics-inventory.md` §2.4 / §2.8、`docs/design/metrics-data-spec.md` §4.1 / §10.1。

### 新增（主机指标：互联网出入流量）

- 注册 `system_network_internet_receive_bytes_total` / `system_network_internet_transmit_bytes_total`
  （`counter_i64`，单位 `By`，label `device`）：由流采集的 60s 窗口 `bytes` 按
  `(被观测网卡, 方向)` 旁路累加，与 FLOW 记录**同源同口径**（`FlowScope::Internet`：任意一端
  是公网；L3 字节，∑ `skb->len`）。
- `device` 是**被观测网卡**（默认路由出口，ECMP 可能同时有多张；vlan 子接口记父接口，bond 记
  bond 本身），不是主机全部网卡；多网卡合计用 `sum by (agent)`。方向相对被观测网卡：
  `receive` = 进入，`transmit` = 离开。
- 窗口要 settle `FLUSH_LAG_WINDOWS = 2` 个窗口才 flush，指标最多滞后约 2 分钟，查询用
  `rate(...[5m])`。
- **没有窗口就没有序列**（未授权 / 内核不支持 / 权限不足 / 尚未 settle 都不补 0）；
  **采集停止后也不再重发冻结值**（否则 `rate()` 会把「没在采」读成 0 带宽）。
- 文档：`docs/design/metrics-inventory.md` §2.5、`docs/design/metrics-data-spec.md` §9.1 / §10.1、
  `docs/design/host-flow-data-spec.md` §8.1（与流记录的对账口径）。

### 新增（文件系统身份：`device` + `disk_kind`）

- 新增 `system_filesystem_info{mountpoint,fstype,device,disk_kind}`（值恒为 1）：回答「这个挂载点
  是哪块盘、什么介质」。容量 / inode 测量序列**不**加这两个 label（避免断历史、避免与块 I/O
  的整盘 `device` 粒度混用），读取侧按 `mountpoint` 关联。
- `disk_kind ∈ {ssd,hdd,unknown}`：取自 `sysinfo::DiskKind`，只判旋转介质（Linux 读
  `/sys/block/*/queue/rotational`，macOS 由 IOKit 的 medium type 判定），判不出就是 `unknown`，
  不猜；`device` 是挂载源（`/dev/sda1` / `/dev/mapper/vg-lv`）。
- **容器 / K8s 内部挂载不再算宿主机文件系统**：`/var/lib/kubelet/**`（CSI globalmount、pod 卷
  bind mount）、`/var/lib/containerd/**`、`/var/lib/docker/**`、`/var/lib/containers/**`（podman /
  CRI-O）、`/var/lib/rancher/**`（k3s / RKE2）、`/var/snap/microk8s/**` 不进
  `system_filesystem_*`，也不参与 `disk_role=data` 汇总与扫描根选择；恰好挂在这些目录**本身**的
  数据盘仍保留。（按默认路径前缀匹配，kubelet 自定义 `--root-dir` 不在表内。）
- `agentd investigate` 的 `disk.filesystems` 每行也带 `[fstype device 介质]`
  （如 `[ext4 /dev/sda1 ssd]`）。
- 文档：`docs/design/metrics-inventory.md` §2.6、`docs/design/metrics-data-spec.md` §3.2 / §7.4 /
  §10.1、`docs/design/agentd-investigation.md`。

### 修复（容器日志多行：纯时刻头部）

- `multiline = container_cri` 现在认**不带日期的纯时刻**头部。logback 的默认 pattern 是
  `%d{HH:mm:ss.SSS} [%thread] %-5level %logger{36} - %msg%n`，行首只有 `09:08:07.962`；
  此前这类行不算头，落在 `WaitForStart` 起点上会被当成“没有头”**整块丢弃**。
  两种写法都认：裸时刻 `09:08:07.962 [main] INFO …` 与方括号包住的时刻
  `[09:08:07.962] INFO …`。带 CRI 封装头 / 不带封装头都适用。
- 收窄条件：时刻之后必须紧跟日志级别（`TRACE|DEBUG|INFO|WARN|WARNING|ERROR|FATAL`）或 `[`（线程名），
  否则 `09:08:07 count=3` 这类正文会把一条日志劈成两半。小数秒认 1..=9 位（毫秒 / 微秒 / 纳秒）。

### 修复（容器日志多行：log4j 方括号时间戳）

- `multiline = container_cri` 现在把**行首被方括号包住的时间戳** `[yyyy-mm-dd hh:mm:ss,SSS]`
  认作应用自己的记录头（log4j / logback 的 `[%d] %p` 形态）。此前 `[2026-11-25 09:08:07,962] INFO …`
  不算头，落在 `WaitForStart` 起点上会被当成“没有头”**整块丢弃** —— Kafka LogCleaner
  这类日志一条都发不出去（issue #49 第 2 种形态）。
- 其余四种形态（Forest 请求、Hibernate 多行 SQL、Java 异常堆栈、带 SQL 与 `Caused by` 的
  嵌套异常）本来就是行首时间戳头，本次用 issue 的原料逐条钉成回归用例
  （`the_issue_49_five_container_shapes_keep_their_boundaries`）。
- `]` 必须在时间之后的有限窗口内闭合：正文里引用时间（`at [2026-11-25 09:08:07]`）不会
  因此被误判成新记录。

## [0.49.2-alpha] - 2026-12-02

**修复目录采集不下探子目录：`host/YYYY/MM/DD/access.log` 这种分层布局一条文件都发现不了。**

- 根因：自定义采集目录下发的是一条**目录**目标，而目录目标只扫**直接子文件**。现场日志
  普遍按「站点 / 年 / 月 / 日」分层（nginx、业务日志都是这个形状），根目录下全是子目录 →
  匹配集为空。文件怎么变都不会被识别到，这不是“少采几条”，是整条来源静默失效。
- 修复：目录目标改为**有界递归**下探子目录，已经配好的来源**不需要改配置**，下一轮重扫
  （≤15s）就会按递归发现文件。
- 递归边界（防止遍历失控）：
  - 深度上限 **8 层**（`host/年/月/日` 是 4 层，留足余量）；
  - **不跟随目录 symlink**（防环，也不让遍历跑出目标根）；文件 symlink 仍照旧跟随；
  - 命中**硬黑名单**的目录整棵剪掉（`.ssh` / `/proc` / `/sys` / `/var/lib/docker` 等）；
  - 单次扫描最多访问 **5 万**个目录项（含被筛掉的）；
  - **深度剪枝与预算耗尽都不再静默**：会打 warn，深度那一项还给出一个被剪目录的例子；
  - 子目录读不了（权限 / 竞态）只跳过该子树，**目标根**不可读仍上报；
  - `max_files`（跟踪上限）与 `max_new_files`（纳管节奏）不变。
- glob 目标的行为不变：`*` 仍不跨目录，`**` 仍被拒（目录目标已经提供了有界的递归）。
- 首次发现的存量文件按既有规则处理：30 天内的按 `tail`（只收新增行），之后的从 `head` 读。

## [0.49.1-alpha] - 2026-12-02

**修复首扫后新出现的文件被误判为存量（Linux 上 `mtime` 与墙钟不同源）。**

- 根因：0.49.0 用“首扫墙钟毫秒”直接比文件 `mtime` 判断“是不是首扫之后出现”。
  Linux 的 `mtime` 由粗粒度时钟按 tick 刷新，刚创建的文件 `mtime` 可能比记录的扫描毫秒
  **早几毫秒** → 被判成首扫存量 `tail`，新文件内容整段丢（CI ubuntu 上必现；
  macOS 时间戳更细所以本地没露）。
- 修复：首扫时记录**现存文件里最新的 `mtime`** 作为水位（`first_scan_watermark_ms`），
  之后 `mtime > 水位` 才是首扫之后出现 → `head`；首扫时目录为空则之后出现的文件都算新。
  水位与待判文件的 `mtime` 同源，不受墙钟 / 粗粒度时钟偏差影响；也不会把首扫前
  刚写过的活跃大文件误判成新文件整份回放。
- `first_scan_at` 保留为“首扫做过”的标记与排障用，不再参与位置判定。

## [0.49.0-alpha] - 2026-12-02

**目录采集不再回放历史日志：首扫存量按 `mtime` 过滤（30 天），首扫后出现的新文件照常从头发。**

- 目录 / glob 目标**首次扫描**时，`mtime` 超过 **30 天**的文件视为历史存量：不纳入跟踪、
  不 `open`、不占 fd。一个塞满旧日志的目录不会再在首装时把一个月前的存量整段送上去。
- 首扫时就存在、`mtime` 在 30 天内的文件仍按 `startup_position`（默认 `tail`）只采追加；
  首扫之后**新出现**的文件从文件头读（`head`），停机期间新建的文件不丢。
- 判定基准是持久化的 `first_scan_at`（首次扫描写入，重启保留），不是“第几轮被纳入”。
  老文件被写入“复活”（`mtime` 变新）也按新文件从 0 读整份。
- 修复：首扫时因 `max_new_files`（默认 32/轮）没轮到纳管的历史文件，原会在后续轮次被
  当成“首扫后新文件”从头发一遍 —— 现在按 `mtime` 一次判定，不再回放。
- 被跳过的历史存量计入自观测：`SelectionFiltered` 的 `magnitude` 增加 `historical=N`
  （与 `excluded` / `sensitive` / `non_text` / `identity_unknown` 并列），
  “目录里明明有文件、为什么一条没采”不再只能靠猜。`CapacityExceeded` 的 `refused`
  也排除了历史文件，只有真正因 `max_files` 被拒的才计数。
- 已跟踪的文件**不受** 30 天过滤，静默的老文件不会被踢出工作集。
- 已知限制：首扫之后**拷入**且保留了旧 `mtime` 的文件（`cp -p` / 解包保留时间戳）会被判为
  历史存量而不采；识别“刚出现”需要 ctime/birthtime，暂无计划。

## [0.48.6-alpha] - 2026-12-02

**修复 RHEL / CentOS 7（systemd 219）上的自升级：瞬态 unit 不再传旧版不认的属性。**

- 根因：0.43.2 只按版本降级了 `--collect`（237+）与 `StandardOutput=append:`（240+），
  但瞬态 unit 的 `EnvironmentFile=` / `SyslogIdentifier=` 到 **systemd 228** 才进属性白名单；
  219 上会以 `Unknown assignment EnvironmentFile=...` 拒绝整条 `systemd-run`，
  升级在「起升级器」这一步就失败。
- 修复：`systemd-run` 的能力门槛补上 `transient_exec_props`（228+）。< 228 时由 agentd
  按数据语义读取 `agentd.env`，逐个 `--setenv=` 交给升级器；这条路径的 argv 里**不再有任何
  `--property=`**，旧版属性白名单不会再被触碰。
- `--setenv` 的值按字面传、**不**转义 `%`：瞬态 unit 的 `Environment=` 在 manager 里是原样合入的
  （v219–v228 的 `dbus-execute.c` 都是 `strv_env_merge`，没有 specifier 展开），
  转义反而会把代理口令 / URL 里的百分号写坏。
- 判据加固：`systemd_running` 要求 `/run/systemd/system` 在**且** PID 1 的 `comm` 是 `systemd`。
  只看目录会被镜像 / 容器里残留的标记骗过。
- **影响面：RHEL / CentOS 7 全系（systemd 219）。** 按代码推断，自 0.1.23 引入瞬态 unit 起，
  这些机器上的自升级一直起不来（< 0.43.2 死在 `--collect` / `append:`，0.43.2–0.48.5 死在
  `EnvironmentFile`）。已经在报这个错的老机器需**手工换一次三件套**（`wist-agentd` / `wist-exec` /
  `wist-upgrader`），之后自升级恢复。
- 测试：219 / legacy 的完整 argv 逐字锁定（禁止任何 `--property=`）；升级器 env 解析的重复键
  last-wins、CRLF、非 UTF-8、引号与空白边界；PID 1 判据的四组合与「普通文件冒充标记目录」。

现场注记：2026-12-01，CentOS 7.9 + systemd 219 + agentd 0.47.0。

## [0.48.5-alpha] - 2026-12-01

**凭据黑名单补上符号链接与系统敏感路径；非文本判定只做一次；主机流窗口修正为真·UTC 整分。**

- 安全：凭据 / 敏感路径黑名单现在连**符号链接指向的真实文件**一起判 ——
  `app.log -> ~/.ssh/id_rsa`、跨 symlink 目录的 glob 都不再绕过。
- 安全：文件级黑名单补齐 `/etc/shadow`、`/etc/gshadow`、`/etc/sudoers`、`/etc/ssh`、
  `/var/lib/docker` 等，与网关的目录级黑名单对齐（agentd 是最后一道）。
- 非文本文件（`.gz` / `core` 等）判定只做一次并记入 checkpoint：后续不再重复打开、
  读首字节、占文件句柄；文件被轮转 / 改写后自动重新判定。
- 采集过滤量拆成四项上报：配置剔除 / 凭据命中 / 非文本跳过 / 容器身份未知，
  “正常跳过 `.gz`”与“配置把日志剔光了”不再混成一个数。
- 修复（issue #51）：主机流记录只带出窗口开头 1~4 秒的增量、`start` 前移 1 分钟、
  100% 帧带 `partial_reason=clock_changed`。墙钟跳变检测原来拿 60s 窗口桶外推，
  每跨一次桶边界就凭空多出 60s 的预期增量 → 每 60s 误判一次跳变，把在途聚合桶
  提前 flush 出去；现在改用单调秒做基准，稳态不再出现假跳变。
- 流记录窗口改成**真·UTC 整分对齐**：原来 BPF 按单调时钟分桶，一个物理 60s 桶横跨两个
  整分，用户态只能把整桶归到其中一个分钟（逐分钟与 pcap / VPC 流日志对账会差一个桶相位）。
  现在用户态把「墙钟 − 单调」偏移写进 BPF（每拍刷新跟随 NTP 纠偏），`window_id` 就是 UTC
  整分序号、`start = window_id * 60`；偏移写不进去就不采，不出一批时间错位的记录。

## [0.48.4-alpha] - 2026-12-01

**非文本文件自动过滤：不需要人去写排除项。**

- 发现阶段按扩展名跳过：压缩包 / 归档（`gz` `bz2` `xz` `zst` `tar` `zip` `7z` …）、
  可执行/目标文件（`so` `dll` `exe` `o` `a` …）、数据库/抓包（`sqlite` `db` `pcap` …）、
  误放进日志目录的媒体文件。`.log.1` / `.log.2` 这类**轮转纯文本**不受影响。
- 读取前再按**首字节**兜底：NUL 字节与常见魔数（gzip / xz / zstd / zip / ELF / Mach-O /
  SQLite / PDF 等）—— 覆盖不带后缀的 `core`、被轮转脚本写成 gzip 的 `.log`。

## [0.48.3-alpha] - 2026-12-01

**硬黑名单补上历史命令文件；确认家目录下的业务日志可采。**

- 新增拦：`.bash_history` / `.sh_history` / `.zsh_history` / `.mysql_history` /
  `.psql_history` / `.lesshst` / `.viminfo`（里面有口令、连接串、环境变量）。
- 口径说明：黑名单拦的是**凭据材料**，不是家目录本身 ——
  `/home/app/logs`、`/root/app/logs` 这类路径正常采（`.ssh` 等目录段仍被拦）。

## [0.48.2-alpha] - 2026-12-01

**发现阶段加硬黑名单（不可配）：凭据目录/文件永不采。**

- `.ssh` / `.gnupg` / `.aws` / `.kube` / `.docker` / `.password-store` 目录段、
  `/proc` `/sys` `/dev` `/run/secrets` 前缀，以及 `id_rsa*` / `id_dsa*` / `id_ecdsa*` /
  `id_ed25519*` / `*.pem` / `*.key` / `*.p12` / `*.pfx` / `*.jks` / `*.keystore` / `*.env` /
  `.netrc` / `.pgpass` / `.my.cnf` / `.git-credentials` 一律跳过 —— **显式点名也不放行**。
- 与网关 `0.62.3` 的目录级黑名单是同一张表的两层：
  网关判“目录在哪”，这里判“具体哪个文件”（目录里同时有 `app.log` 与 `id_rsa` 时靠这一层拦）。

## [0.48.1-alpha] - 2026-12-01

**收回配置面的后缀入口：采哪个目录、哪些后缀只由网关下发。**

### 变更（破坏性：仅限本机配置）

- `[[telemetry.logs.file_inputs]].suffixes` **不再从配置文件反序列化**（`skip_deserializing`）。
  配置里写 `suffixes` 会被 `deny_unknown_fields` 当场拒掉，而不是“配了不生效”。
  后缀只有一个来源：网关 `ApplicationLog` 工作 spec（`/api/v1/admin/agents/{id}/custom-log-sources`）。
  运行期字段保留（工作下发路径内部构造），行为不变。
- 文档同步：`docs/design/log-file-input-spec.md` 写明后缀是网关侧策展结论，不是本机配置。

## [0.48.0-alpha] - 2026-11-30

### 新增（自定义采集目录：目录 + 可选后缀）

- **`[[telemetry.logs.file_inputs]].suffixes`**（**0.48.1 已收回，改由网关下发**）/ 工作来源 `suffixes`：只采文件名命中这些
  **字面后缀**的文件（目录 / glob 目标生效；显式单文件目标不筛）。典型用法：
  `path = "/data/logs/myproj"` + `suffixes = ["log"]`，等价于 `/data/logs/myproj/*.log`，
  但可以一次给多个后缀，不必把 glob 语法写进路径。
  - 大小写敏感、整段结尾；`log` 与 `.log` 等价；`app.log.1` 不命中 `log`。
  - 形状与匹配语义取自 `wist_contracts::work`（与网关装载期 / 管理 API 同一份）。
- **能力上报 `suffixes: ["literal"]`**：网关据此决定能不能把带后缀的来源派给这台机器。
- **非普通文件**（子目录 / FIFO / socket / 指向目录的 symlink / 断链）在目录目标下
  永远不采 —— 本就如此，本次用集成测试钉住（含 `mkfifo`）。

### 修复

- **收紧后缀现在会当轮停读已跟踪的文件**：不再命中的路径进 `deselected`（与 `filters` 同一
  纪律）。以前只作用于“新发现”，一个还在增长的文件会因为“永远没读完”而继续被 tail。
- 后缀剔掉的文件数进选择层自观测（`SelectionFiltered` 的 `excluded`），失败文案改为
  `selection excluded files`（过滤器与后缀共用同一个计数）。

### 升级顺序（重要）

- **网关必须先升到 ≥ 0.62.0，再升 agentd**。本版会在状态报文里上报
  `logs_capabilities.suffixes`，而 `AgentStatusReport` 是 `deny_unknown_fields` 的 ——
  旧网关收到会整份拒收（机器在线、上报全丢、管理面显示离线）。`compat.json` 已抬到
  `requires wist-gateway >= 0.62.0`。

### 内部

- 文件族发现链（`glob_match`）多带一层后缀筛：目录列表与 glob 最后一层都按文件名判；
  显式单文件目标不按后缀筛；非普通文件（子目录 / FIFO / socket / 断链）永不采。
- 依赖 `wist-contracts 0.17` / `wist-api 0.16` / `wist-validate 0.15`。

## [0.47.0-alpha] - 2026-11-29

### 新增（DSNAP 携带「值得管的软件」）

主机上跑着什么软件，以前要么靠全量包清单（噪声大），要么只能看进程表（没有版本）。
现在 DSNAP 增加 `governed_software[]`：**在主机侧就筛出值得管的软件**，带包名与版本，
随发现快照走数据面到 atlas，不再单独开帧。

- 筛选口径：**A 档**对外监听（稳定端口 + 非回环 bind）；**C 档**按治理类目
  （agent / middleware / runtime / business_runtime）。两者取并集。
- 按**部署位**聚合，不按进程：同一 systemd unit / 容器的多个进程（fork、多 worker）
  收敛成一行；锚点优先级 `systemd_unit → container → app_bundle → argv0`。
- 版本是**声称值**：dpkg / rpm 包索引反查（一次读 `status`、一次批量 `-S`，30 min TTL；
  读失败 60 s 后重试）。本期不计算 hash，取不到版本就留空。
- 容器内的软件**不借宿主包库**：宿主 `dpkg-query -S` 查到的是宿主自己的包，借了就是错归。
  容器这个部署位本期标 unknown。
- macOS：锚点是 `.app` bundle；包名与版本读 bundle 自己的 `Contents/Info.plist`
  （`CFBundleDisplayName` / `CFBundleName`，`CFBundleShortVersionString` 回落 `CFBundleVersion`，
  用 `plutil` 读，XML / 二进制 plist 都支持），`source = probe`（自报，不冒充包管理器）。
  `Info.plist` 读不到就不猜：这条只带锚点，到中心后计入「认不出包名」。
- 上限 256 行/快照，截断记 `event=GovernedSoftwareTruncated`；发送日志里带 `software={n}`。
- 不发全量包清单（2026-11-07 已定）。

### 修复

- `rpm` 不存在时（macOS / Debian）不再对**每个**候选可执行文件各 spawn 一次 `rpm -qf`：
  spawn 失败就直接收手。以前每帧会白白 ENOENT 几十次，且空结果按 60s 重试。

## [0.46.0-alpha] - 2026-11-28

### 新增（主机流记录只采「一端是公网」的流量）

流记录以前把网卡上看到的每条五元组都聚合上报。东西向（内网互通，尤其 k8s / service mesh /
同 VPC）在**连接条数**上通常比对外多两个数量级，是聚合表容量、每拍扫表、上行带宽与下游存储的
大头；真正有信息量的是「这台机器跟公网上谁通信」——对外暴露面与外联基线都在这里。

- 判定在 BPF 侧、**聚合之前**：`src` / `dst` **任意一端是公网**就保留，两端都是内网才丢弃。
  被丢的包不进聚合表，也就不会被每拍扫到、不会把涉公网的流挤出 LRU。
- **入站同样保留**：公网连进来 / 公网回包的地址形状是「公网 `src` + 私网 `dst`」，
  只判 `dst` 会把它整片丢掉 —— 而「谁在访问我」正是暴露面分析的另一半。
- 内网段用常量表判定（不查 LPM）：v4 含 `0/8`、`10/8`、`127/8`、`169.254/16`、`172.16/12`、
  `192.168/16`、`100.64/10`（CGNAT）与组播/保留段；v6 含 `::/8`（`::ffff:a.b.c.d` 解包看
  内嵌 v4）、`fc00::/7`、`fe80::/10`、`ff00::/8`。判不出来时方向是**多采**，不是丢数据。
- **不提供本机开关**：上千台机器没人会去改每台的 `agentd.toml`，加了只会永远停在默认值；
  按站点/主机改口径要走平台下发，属后续项。
- 可见性：被过滤的包数进 `state/flows/status.json` 的 `counters.filtered`，
  `agentd diagnose` 的 `flows.status` 同时打出 `scope=` 与 `filtered=`；
  `sent=0` 且 `filtered>0` 时直接提示「是口径过滤，不是采集器坏了」。

设计见 `docs/design/host-ebpf-flow-collection.md` §10.2（含 8 类内网段、为何入站必须留、
为何不提供本机配置）。

### 变化（发布流程）

`release.yml` 在打包前先跑与 `build-and-test` 同口径的构建与测试（含 flow BPF 的 clang 前置），
不再出现「测试没跑就先产出制品」。

## [0.45.1-alpha] - 2026-11-28

### 修复（用例）

- 集成用例 `daemon_run_once_processes_granted_log_work` 还按**旧行为**要求「容器候选文件必须存在（但为空）」。
  本版容器指标改为「没授权就不产出候选」，那条断言就成了假红 —— 改为「文件不存在 = 零目标」，
  并把「不生成」本身也断言上。**二进制行为与 0.45.0 完全一致，只改用例。**

## [0.45.0-alpha] - 2026-11-28

### 新增（容器指标拆为独立面 `ContainerMetrics`）

容器指标以前藏在「主机指标」面里，于是零目标会被当成整面「部分失败」。现在它是自己的面：

- 每个容器一条序列（内存 / CPU / 状态），采哪些容器由**本机发现**决定（`target` 只认 `auto`）。
- **域归属只看来源**：`CollectionSourceKind::metric_domain()`。面名不再参与运行时判定，
  面改名 / 拆面 / 加面都不再需要 agentd 发版。
- 容器目标必须**授权**才会产出候选；撤授权后候选文件立即清除（不会留着旧数据“看起来还在采”）。

### 变化（采集状态：空集不是故障，看不见也不是没有）

- 指标域 `idle` 且本机**说不出原因** → `no_targets`（信息级）：一台没跑容器的机器不再把整面拉成「部分失败」。
- **看见了容器运行时却读不了**（权限 / socket 不可达）不再静默：报 `target_not_ready` 并带具体原因
  （哪个目录、什么错误），而不是一句笼统的「首轮未完成」。两者靠同一份视图文件跨拍传递
  （扫描在发现拍、记账在指标 tick）。
- 发现未到期沿用缓存的那一拍也会把「看不见」一并带出 —— 否则发现周期一拉长，
  管理面会在两次发现之间把「容器读不了」退化成「本机没容器」。

### 新增（导出器安装位置由知识库下发）

- 导出器二进制改为「**候选目录 + 登记的可执行名**」解析：`/usr/bin`、`/bin`、`/usr/sbin`、`/sbin`、
  `/usr/local/{bin,sbin}`、Homebrew 前缀逐个找。解决「非 usrmerge / busybox / 最小镜像里工具只在 `/bin`，
  却被报成没装」——同一台机器上路径猜错不再等于部署缺口。
- 搜索目录与周期/超时可由知识库 `exporters.toml` 下发（网关校验后经
  `POST /api/v1/agent/exporter-policy:poll`）。**数据能改「去哪找、多久跑」，不能改「跑什么」**：
  二进制名与参数仍登记在代码里，`PATH` 永不参与解析（root 守护进程里 PATH 解析是本地提权面）。
- 组 / 世界可写的候选会**跳过**并告警（`event=ExporterToolWritable`）；若全部候选都可写，
  仍用它采集（带风险地采 > 假装没装——后者会让采集静默停摆）。
- 拿不到策略（旧网关 404 / 网络失败）→ 静默回落内置目录表，不告警、不停采。
- `exporter_id → 实际解析到的绝对路径` 落进 `exporters.json` 并在 `agentd diagnose` 展示，
  排障时不用再猜“它到底找了哪里”。

### 变更（依赖）

- 升 `wist-contracts 0.16.1`：新增 `ContainerMetrics` 来源与 `metric_domain()`；
  `collection_reason_kind::NO_TARGETS`（指标域“空集”）。`api` / `metrics` / `validate` 本版未动。

### 未完成（下一版）

- **macOS 的容器指标本轮仍是空集**：载体采集（Docker Engine API）排在后续版本。
  macOS 上目前不发 `container` 目标；socket 存在但读不了时（权限）会如实报原因。

## [0.44.0-alpha] - 2026-11-27

### 新增（主机侧流记录：`HostFlow` 采集面）

平台下发 `HostFlow:auto` 的采集授权后，agentd 直接在本机对外网卡上采 TCP / UDP /
ICMP / ICMPv6 的五元组聚合流，按 60 秒整分窗口聚成一条条记录，走现有上行帧
` FLOW: `（JSON 信封不变）发给数据面。

- **它是云 VPC 流日志的补充来源，不是替代**：主机视角看不到「到网卡之前就被云侧
  策略丢弃」的流量（记录里 `coverage = host_partial` 说的就是这件事），两侧**不可相加**。
- 记录字段是观测事实 + 平台 join 键，**不含任何云侧身份**（`instance-id`/`vpc-id`/…）
  与推断字段（`action`/`needs_enrichment`）—— 富化与判决在平台做。
- 采集可用条件：Linux 内核 ≥ 5.4、root（或 `CAP_BPF`/`CAP_NET_ADMIN`）、对外网卡可用。
  采不了时**不静默**：采集状态面会给出 `unsupported` / `permission` / `run_failed` 与原因，
  `agentd diagnose` 也新增一项 `flows.status`（含 `ifaces` / `sent` / `late_dropped` /
  `truncated` / `lost` / `clock_jumps` 等计数）。
- 输出只支持 tcp 上行：本地 `file` 输出承载不了 ` FLOW: ` 帧，此时不会采集并在日志里说明。

### 变更（依赖）

- 升到 `wist-contracts 0.16`（连带 `wist-api 0.15` / `wist-metrics 0.22` / `wist-validate 0.14`）：
  流记录的形状现在**只有一份定义**（`wist_contracts::host_flow::HostFlowRecord`），
  agentd 只负责构造与序列化，不再维护一份同构结构体。

### 测试

- 流记录的形状、窗口切分（半开区间 / flush 滞后 / 迟到不补发）、选卡、IP 分片与
  QinQ/VLAN、IPv6 默认路由、墙钟跳变、采集状态映射都有单测；eBPF 采集器另有一组
  需要真实网卡的用例（TCX 与 netlink 两条 attach 路径各跑一遍）。

### 构建 / CI

- **CI 与发布机现在强制带 eBPF 采集器**：缺 clang 时构建直接失败（`WIST_REQUIRE_FLOW_BPF=1`），
  避免发出一个「授权了却永远采不到」的包。clang 版本集中在 `dev/ci/flow-clang.txt`。

### 升级注意

- **数据面必须先认识 ` FLOW: ` 帧**，否则上行会被当成坏帧。本火车已一并发布
  `wist-gateway-stack 0.19.15-alpha`（含 `agent_uplink_flow_frame` 规则与 `agent-flows` sink），
  建议同步升级。
- 没有 `HostFlow` 授权时完全不启用采集，也不会加载 BPF 对象 —— 不授权即零开销。

## [0.43.2-alpha] - 2026-11-25

### 修复（CentOS 6 / RHEL 6 的自动升级不再必然失败）

现场：机器上留着 systemd 组件、但 PID 1 仍是 upstart 时，agentd 会把升级器交给
`systemd-run` —— 它一跑就报 `Unknown assignment StandardOutput=append:...`，升级当场判死；
即便起得来，最后一步也会去跑 `systemctl restart`，而真正在管它的 `initctl` 一次都没试。

- **按「systemd 在不在跑」选服务管理器，不再按「装没装 `systemctl`」**
  （判据 `/run/systemd/system`）。同一条判据也用于 `service install/status` 与 `diagnose`。
- **`systemd-run` 的参数按版本降级**：只有 `--collect`（237+）与
  `StandardOutput=append:`（240+）才传；更老的 systemd 上升级器日志在 journal
  （tag `wist-upgrader-<work_id>`）。
- **不再传 `--service-type=exec`**：它在 systemd 239 及以前都不存在，传错会让整条
  `systemd-run` 失败 —— 那正是这次故障的形状。

### 注意

已经在报这个错的老机器需要**手工换一次三件套**（`wist-agentd` / `wist-exec` /
`wist-upgrader`）：修的是 agentd 自己的派发逻辑，卡住的那台没法自己升上来。

### 测试

- 六个 systemd 版本（219 / 232 / 237 / 239 / 240 / 255）的 `systemd-run` 参数逐一锁定，
  多带一个旧版不认的参数就会红；
- 平台选择四种组合，包含「装了 `systemctl` 但 systemd 没跑」这条回归；
- 版本探测不到时退最保守参数。

## [0.43.1-alpha] - 2026-11-24

### 修复（日志句柄按 inode 归属，别名不再各开一次）

`FileFamilyProcessor` 观测走 `display` 路径、续读判定走 `canonicalize(display)`，两个不同的
key 指向同一个文件，而 `LogFileHandles` 按**路径字符串**缓存 → 同一文件被 `open` 两次、
占两个 fd。macOS 上 `/var` 是 `/private/var` 的软链，k8s 的 `/var/log/containers/*.log`
是指向 `/var/log/pods/...` 的软链 —— 这两种现场都会把本模块要消掉的 open 放大又加回来。

- `LogFileHandles::acquire` 改为按 `(device, inode)` 归属：命中已持有的 inode 就复用句柄，
  只把条目改挂到本次请求的路径。稳态仍是 0 次 `open`，且同一真实文件只占一个句柄。
- 这条在 CI 上表现为 `a_second_family_batch_reuses_every_open_handle` 失败
  （`left: 4, right: 2`）；本地 `TMPDIR` 已是规范路径，所以看不到。

### 修复（测试不再依赖 runner 的路径布局）

- `macos_cmdline_reads_our_own_argv` 原先断言 argv[0] 里含 `deps`，而 CI 的 macOS runner
  把测试二进制放在 `target/release/build/.../out/` 下，于是这条从 v0.40 起连红。
  改为断言 argv[0] 指向本进程的可执行文件（文件名相同，或 canonicalize 后相同）。

### 测试

- `acquire_shares_one_handle_across_two_paths_to_the_same_inode`：symlink 别名与真名
  交替调用只产生 1 次 `open`、句柄表只占 1 条。

## [0.43.0-alpha] - 2026-11-24

### 新增（`disk.cleanup.apply` 支持 macOS）

**症状**：在 macOS 机器上派一条 `disk.cleanup.apply`，网关一路放行并下发，机器执行时才拒：
命令队列显示 `执行结束：rejected（unsupported_platform）`。

原因不是权限，是这个 op 之前只登记了 Linux。`apply` 的硬前提是**先查清哪些文件正被占用** ——
删掉一个被打开的文件不释放空间（inode 要等最后一个句柄关闭），进程还会继续往一个看不见的
文件里写，现场看到的是「清理了但磁盘没变」。而这个检查原先只实现了 Linux 的
`/proc/<pid>/fd`。

- macOS 侧改用 **libproc** 实现同一件事：`proc_listallpids` → `PROC_PIDLISTFDS` →
  `proc_pidfdinfo(PROC_PIDFDVNODEPATHINFO)`。与发现侧**共用**新增的 `sys_libproc` 公共层
  （pid 表 / fd 表 / vnode 路径），不各写一套 FFI。
  - 口径与 Linux 一致：看不到的进程跳过、预算/截止时间用尽算「没扫完」（`apply` 因此中止）、
    只收 vnode（普通文件）—— socket / pipe / kqueue 不参与。
  - 路径按**原始字节**比较（不走 `to_string_lossy`）：非 UTF-8 文件名不会被误判成“没人占用”。
- `APPLY_SPEC.platforms` 改为 `["linux", "macos"]`；能力上报随之在 macOS 上带上
  `disk.cleanup.apply`，网关的能力闸不再把它当成“这台机器跑不了”。

### 修复（能力上报与本机实际能力对齐）

- `capabilities()` 按 `spec.platforms` 过滤（此前不过滤，把“注册表里有”当成了“本机能跑”）。
  这是一道通用防线：以后任何 op 收窄平台，网关都会在**签发/下发前**回
  `action_plan_capability_missing`，而不是排一条注定失败的活。
- 失败步的 `stderr_summary` 现在带 `OpError.detail`
  （如 `op disk.cleanup.apply 不支持当前平台 macos`）；`exit_reason` 仍保持**机器码**，
  不破坏文档/日志里按 code 检索的口径。网关会把它拼进回执。

### 测试

- `files_held_open_are_skipped_unless_requested`（占用检查；macOS 侧即 libproc 的真实校验）
- `a_file_held_open_by_this_process_is_visible`、`the_pid_list_contains_the_current_process`
  （libproc 取数地基）
- `capabilities_report_exactly_what_this_platform_can_run`（双向：支持的不许漏报、不支持的不许上报）
- `cleanup_apply_is_advertised_on_every_supported_platform`
- `failed_step_carries_the_human_detail`
- `tests/local_exec/cleanup_execution.rs::sandbox` 现在 **Linux 与 macOS 都跑**
  （真二进制 + `WIST_CLEANUP_ROOT` 沙箱根，验证删哪些、跳过哪些、释放字节数）

## [0.42.0-alpha] - 2026-11-22

### 修复（执行结果从来没有上报给网关）

**症状**：页面发起响应 → 预览一下发就停住；命令队列里那条 `action_plan` 停在 `claimed`
（agent 已回报 `accepted`）而 `outcome` 一直为空；网关的 `action_result` 表没有任何记录。

**根因**：调度器把结果写成 `state/reporting/<execution>.report.json` 之后，**没有任何代码把它
POST 出去** —— `drain_next_async` 把 `DrainOutcome` 连同 `report` 一起丢掉（`.is_some()`），
`run-plan` CLI 也只打印到 stdout。网关侧的 `POST /api/v1/agent/action-results` 收货端点与
测试一直都在，**agentd 这侧的发送线从未接上**。

- 新增 `control/action_results.rs`：每拍扫描 `state/reporting/*.report.json` 并上报。
  - 成功后删信封与状态文件；删不掉最多重发一次（网关按 `(agent_id, action_id)` 幂等）。
  - 网关不可达时本拍收手、下一拍重试 —— daemon 重启与离线期间产出的结果不会丢。
  - 4xx 跳过该条（报文/身份问题重试无意义）；5xx 与网络错误留待下拍。
- 为什么以**磁盘**为队列而不是在 drain 里顺手发：drain 的返回值可能因进程重启丢失，
  而信封已经落盘；扫盘还能补发「当时网关联不上」的历史积压。

## [0.41.0-alpha] - 2026-11-22

### 变更（审批策略：多票 → **单次审批**）

- `plan_review::policy_min_approvers`：R3 的下限从 **2 降到 1**。R2 / R3 都只要求
  「一人批一次」。
  - 为什么：网关只有单一 Admin Token，所有票共享同一指纹，凑不出第二个身份；
    留着 2 票只会让 R3 变成「永远批不了」。
  - 兼容性：本机只把 `1` 当下限，所以**旧网关签发的「2 人」证明仍然接受**（`2 >= 1`），
    不会把已发出的计划误拒。
  - 契约不变：`ActionPlanApproval.required_approvers` 字段保留（它在签名覆盖范围内），
    将来 center 接手身份体系要恢复多票时，改策略即可，不用动 contracts。

## [0.40.0-alpha] - 2026-11-22

### 新增（B 线：计划签发证明的**本地验签**）

本地终审从 4 项扩到 5 项。第 5 项只做 `wist-validate` 做不了的三个判断：

- **签的是不是这一份**：本地用 `plan_digest` 重算并与 `attestation.plan_digest` 比对；
- **本机信不信这把钥匙**：`key_id` 必须命中 `[attestation] trusted_keys`；
- **政策下限**：`attestation.risk_level` 不能低于计划声明（防「批了 R1、跑 R2」），
  且 `required_approvers` 不能低于本机硬编码下限（R2 = 1、R3 = 2）。签发方可以更严，不能更松。

新配置段（顶层，因为它是「凭什么相信这份计划」，不是执行调优旋钮）：

```toml
[attestation]
enforced = false            # 灰度开关：false = 只记录不拦
trusted_keys = [
  { key_id = "gw-plan-k1", public_key_pem_file = "/etc/wist-agentd/gateway-signing.pub" },
]
```

- 公钥**只能来自本地绝对路径**：绝不「每次向网关要公钥」，否则验签退化成装饰。
- `enforced = false` 时仍然**会验**，只是不拦；结论记进日志（`event=ActionPlanAttestationNotVerified`）
  与命令结果的 `detail`（`attestation 已验签` / `校验失败（…，仅记录）`）。
- `enforced = true` 且信任锚为空 ⇒ 所有 R2/R3 计划都会被拒（`unknown_signing_key`）——
  fail-closed，不是「没配就不查」。

新错误码：`attestation_missing`、`plan_digest_mismatch`、`signature_invalid`、
`unknown_signing_key`、`attestation_key_unavailable`、`attestation_key_invalid`、
`approval_mismatch`、`approval_risk_mismatch`、`approval_insufficient`、`attestation_expired`。

### 依赖

- 新增直依赖 `ring = "0.17"`（本来就在依赖树里，只是不再靠 rustls 转接）。

### 升级顺序（重要）

`AgentConfig` 是 `deny_unknown_fields`：**旧 agentd 读到 `[attestation]` 段会直接拒启**。
所以配置下发必须在升级**之后**：

1. 先升 agentd 到 0.40；
2. 再把 `[attestation]` 段写进 `agentd.toml`（可以先 `enforced = false` 观察）；
3. 确认日志里出现 `attestation 已验签` 后再翻 `enforced = true`。

反向操作（先推配置）会让机器停在启动失败 —— 这是 `deny_unknown_fields` 的既有代价，
与其它配置段一致。

### 真机验证（Ubuntu 24.04 / Linux 6.8）

四条路径全部按预期：未签名 → `attestation_missing`；改签名 → `signature_invalid`；
改内容 → `plan_digest_mismatch`；有效签名 → `final_status=succeeded`（删 3 个旧临时文件、
保留 1 个新的）。`enforced=false` 时未签名计划被执行，且日志明确标注「仅记录」。

## [0.39.0-alpha] - 2026-11-22

### 新增（E3：日志归档与轮转）

- `log.archive`（R2）：把日志复制到同目录的 `<原文件名>.<UTC 时间戳>.archive`（0600），
  **不动原文件**。写完**复读校验**（sha256 + 长度）：对不上就删掉残缺归档、原文件未动，
  报 `archive_incomplete`。
- `log.rotate`（R2）：归档 → 校验通过 → 原地截断 → 复核长度为 0。截断失败时归档仍在，
  detail 会说明「内容没丢、归档在哪」。
- 源的词表与 `log.read_range` **同一份**（`syslog` / `auth` / `kern`，各映射一组写死的
  候选路径）；`journald` / `audit` 依然是 `unsupported_target`。
- copytruncate 的两条代价写进 `notes`：复制到截断之间写入的行会丢（毫秒级窗口）；
  写者需以 `O_APPEND` 打开，否则截断后会留空洞。
- 归档名 `<原文件名>.<UTC 时间戳>.archive` 刻意**不匹配** `disk.cleanup` 的轮转词表
  （`*.gz` / `*.[0-9]` …）：归档什么时候删是运维的决定，不该被「清理过期临时文件」顺手带走。
- 同一秒内再归档（`archive` 紧跟 `rotate` 就是这个形状）会在时间戳后追加 `-2`、`-3` …：
  候选名用 `create_new` 原子地「检查 + 创建」，**任何情况下都不覆盖已有归档**。
- 新错误码：`archive_incomplete`。

### 刻意不做（写清理由）

- **不实现 `service.reload` / `service.restart`**。本机没有可靠的主 pid 来源：systemd 的
  `ExecReload` 只有它自己知道，而不 exec / 不走 D-Bus 时只能猜 cgroup 里哪个是主进程 ——
  猜错就是给 worker 发信号（重载变重启、worker 被打死）。要做就得先引入 D-Bus 客户端，
  或把「允许 reload 的 unit → 命令」做成白名单；这是需要单独评审的架构决定，不在本版偷做。

## [0.38.0-alpha] - 2026-11-22

### 新增（E3 第一块：可回滚的配置变更）

- `config.backup`（R2）：把目标文件原样 + 元数据（摘要 / 大小 / mode / uid / gid）存进
  `<state>/action_backups/<action_id>/<sha16>-<basename>/`。同一 `action_id` 里
  **只保留第一份前像**（重跑不会把已经改动过的内容当成原始快照）。
- `config.apply`（R2）：`path` + `source`（暂存的新文件）+ **必填** `source_sha256`，
  两者都必须在 `allow.paths` 内。写之前四道闸：本次有备份记录、source 摘要匹配、
  目标仍等于备份时那份、内容能按需解析；写之后重读验摘要 + 语法，不过就**自动回滚**
  并报 `verify_failed`（回滚也失败会在 detail 里直接说）。
- `config.rollback`（R2）：按备份记录还原，支持 `expect_sha256`（只回滚“我们写进去的那一版”），
  目标被删掉也能恢复；回滚的语义是“原样放回去”，所以**不做格式闸门**（解析结果只作信息）。
- 写盘一律是“同目录临时文件 → fsync → 保留 mode/owner → rename”，并在 rename 前完成
  `fchown`；属主保不住就报错，不默默把 `root:nginx` 变成 `root:root`。
- 执行器新增 `--backup-dir`（由 agentd 从 `state` 目录传入）：**没给就不允许做变更**
  （`backup_unavailable`），绝不悄悄跳过备份。`config.*` 的 `backup_missing` /
  `backup_unavailable` 属于计划级拒绝（`rejected`）。
- 新错误码：`backup_unavailable` / `backup_missing` / `source_hash_mismatch` /
  `target_changed` / `invalid_config` / `verify_failed` / `write_failed`。

### 变更（内部结构）

- `exec/opcode/config.rs` → `exec/opcode/config/`（`inspect` / `backup` / `change` / `store`）：
  四个 `config.*` op 共用同一套解析器与路径白名单。
- `OpInput` 新增 `backups: Option<&BackupContext>`；`wist-exec` 的 `execute()` 新增
  `backup_dir` 参数。

## [0.37.0-alpha] - 2026-11-22

### 新增（E0：执行器内核 + 清理）

- `wist-exec` 不再空跑：按 `program.entry` 顺序执行，`invoke` 走 opcode 注册表，
  `output` 空操作，`abort` 中止，`branch` / `guard` 明确拒绝（`unsupported_step_kind`）；
  `StepRecord` 记录真实耗时与稳定错误码。
- 新增 opcode 注册表（`exec/opcode`）：闭集 + 风险等级 + 平台 + 预算 + 统一错误码
  （`unknown_op` / `invalid_args` / `budget_exceeded` / `risk_understated` …）。
- 新增 `disk.cleanup.preview`（R0，只读）与 `disk.cleanup.apply`（R2，仅 Linux）：
  `target` 闭集（`tmp` / `rotated_logs`），根目录写死；年龄下沉 + 硬上限；
  符号链接 / 硬链接 / 跨挂载点 / 受保护名 / 被占用文件全部跳过并计数；
  `apply` 扫描不完整或超上限时**一个文件都不删**。
- 新增 `wist-agentd run-plan --plan <file>` 本地入口 + 两份示例计划（`examples/cleanup-tmp.*.plan.json`）。
- 风险守卫：计划风险低于 opcode 要求时拒绝（`risk_understated`），例如 `R0` 计划里放 `apply`。

### 新增（E1：只读 opcode + 执行能力上报）

- `process.list`（R0）：全量进程表，支持 `top` / `name`（子串）/ `uid` / `state` 过滤；
  **不含 argv**，复用 `investigate_load` 的同一份映射。
- `process.tree`（R0）：按 `pid` 或 `name` 向上追父进程链（≤ 32 层）。
- `process.open_files`（R1，仅 Linux）：读 `/proc/<pid>/fd`，区分文件 / socket / pipe / anon；
  已删除仍打开的文件单列。
- `file.stat`（R0）/ `file.read_range`（R1）：**必须**命中 `plan.constraints.allow.paths`；
  canonicalize 后做前缀匹配，符号链接逃逸无效；读取上限 64 KiB，二进制不回传正文。
- `AgentStatusReport.exec_capabilities`：从注册表取（不另写名单）。
- `service.status`（R0，仅 Linux/systemd）：**不 exec `systemctl`、不走 D-Bus**。从文件事实给出
  单元文件位置（local `/etc` / generated `/run` / packaged `/usr/lib`）、`Description=`、
  `enabled`（`*.wants`/`*.requires` 链接）、`masked`（→ `/dev/null`），并用 cgroup 归属
  回答「现在有没有进程」。`state` 只有 `running` / `no_process_observed` / `unknown`，
  `state_source` 写明口径 —— systemd 自己的 `ActiveState`/`SubState`/`NRestarts` 本版拿不到，
  **不假装知道**。
- `file.find`（R0）：按**文件名** glob 搜索（`pattern` 不许含路径分隔符），受 `allow.paths`
  约束（空列表 = 全拒绝），`max_depth`（默认 4 / 上限 16）与条目/时间预算都有界；
  **永不跟随符号链接**（只列链接本身，不展开目标）；`matched` 不受 `limit` 影响，
  所以 `truncated` 如实。
- `socket.list`（R0，仅 Linux）：读 `/proc/net/{tcp,tcp6,udp,udp6}`，**不 exec `ss`/`netstat`**。
  `proto?`（`tcp`/`udp`，各自含 v4/v6）、`listening_only?`（默认 `true`）；同一
  `(proto, addr, port, uid, state)` 的多个 socket（`SO_REUSEPORT`）聚合成一行并保留 inode；
  属于同一组的多个 pid 合并在 `pids`/`processes`。非 root 时 `owners_visible=false`，
  并在 `notes` 里说「属主不可见 ≠ 没有属主」；快照/netns 两条局限每次输出都带。
- `file.hash`（R0）：`sha256`，受 `allow.paths` 约束；**只对完整文件算摘要** ——
  超过 `max_bytes`（默认/上限 256 MiB）或读取中变大时 `sha256=null` + `truncated=true`
  （半截哈希看起来像真哈希，比没有更危险）。空文件也给确定值。
- `config.inspect`（R1）：解析 `toml` / `json` / `env`（`format=auto` 时按扩展名再依次试），
  回结构不回值：`parsed` / `error{kind,line,column}` / `root` / `top_level_keys` / `leaf_count` /
  `selected[{selector,found,value_type}]`。解析错误**只报行列**，不回放出错行的原文
  ——那等于绕过「不回值」的承诺。
- `log.read_range`（R1）：`source` 闭集（`syslog` / `auth` / `kern`，各映射 Debian 与 RHEL 的
  候选路径），只读尾部：`tail_bytes`（默认 64 KiB / 上限 1 MiB）+ `since_minutes`（1..1440）。
  `since` 支持 RFC3339 与传统 syslog（`Nov 22 10:00:00`）两种行首时间：后者没带时区，
  用本机 `localtime_r` 的偏移还原（跨 DST 可能差一小时）；认不出时间的行**不丢**，
  但 `since.applied=false` 会如实说「本次没有按时间过滤」。**不支持 journald**。
- `audit.list`（R1，仅 Linux）：只读 `/var/log/audit/audit.log` 尾部，把每行解析成
  `{type, seq, timestamp_unix, key, exe, comm, uid}`（时间来自 `msg=audit(<sec>.<frac>:<seq>)`，
  不从行文本猜）；支持 `types` 过滤与 `since_minutes`，并给 `type_counts`。
  多记录事件**不合并**，在 `notes` 里说明。

### 变更（内部结构）

- 新增 `sys_sockets`：`/proc/net/*` 与 `/proc/<pid>/fd` 的解析/归属从 `investigate_exposure`
  抽出，调查面与 `socket.list` **共用同一份**（避免字段与过滤条件分叉）。
- `socket_owners` 增加可选 deadline：时间或 fd 条数任一用完都报「没扫完」，不假装全部归属。

### 新增（E2：下发计划 + 本地终审）

- 新增命令 `kind = action_plan`：`params` 是完整 `ActionPlan`；入队后由调度器执行，
  ack 回 `accepted` / `failed`（拒绝原因形如 `plan_rejected:<code>:<detail>`）。
- 本地终审（`exec/plan_review.rs`）：结构 → 过期（与当前时刻比）→ 目标身份 →
  `required_capabilities` 都在注册表里 → `approval_mode=required` 必须带 `approval_ref`。
  签名校验**不在本版**（没有信任锚），不假装验过。
- 路径白名单在执行侧逐次校验（`path_not_allowed`），不在入队时判。

### 修正（发布前实现审查）

- `final_status` 语义收敛：**计划级缺陷**（`unknown_op` / `unsupported_step_kind` /
  `unsupported_platform` / `unsupported_target` / `invalid_args` / `risk_understated` /
  `budget_exceeds_step_timeout`）且此前没有任何步骤成功 → `rejected`；
  运行时失败（`op_failed` / `target_not_found` / `scan_incomplete` / `budget_exceeded`）→ `failed`。
- `disk.cleanup.apply` 删除前逐条复核：仍是普通文件、`nlink == 1`、mtime 仍早于
  `min_age_hours`；不成立就不删并记 `changed_since_scan`（防“重建的同名新文件被顺手删”）。
- `file.stat` / `file.read_range`：`allow.paths` 里出现相对路径 → `invalid_args`
  （此前静默跳过，会让现场误以为白名单没生效）。
- `disk.cleanup.*` 输出加 `scan.duration_ms`（`apply` 也带 `scan` 块），便于判断预算是否够用。
- `run-plan` CLI 现在也过本地终审（`exec/plan_review.rs`）；没有 agent 配置时只做契约校验，
  并**明确打印未检查的项**。

### 变更（依赖）

- 对齐 `wist-contracts 0.13.0` / `wist-validate 0.11.0` / `wist-api 0.13.1` / `wist-metrics 0.20.1`。
  `[patch.crates-io]` 已临时指向本地路径，**发布后逐行注释回去**。

## [0.36.0-alpha] - 2026-11-21

### 新增（关键进程指标：按授权选目标）

- 新增采集来源 `KeyProcessMetrics`：`target` 是**匹配签名列表**
  （`unit:kafka|port:9092|exe:kafka|cmdline:app.jar`，或语义），实体定义在 `wist-contracts 0.12.0`。
- `AppliedWorkGrant::key_process_grant()`：从 `collect_metrics` 单元的 `KeyProcessMetrics` 来源里
  取签名（多份工作取**并集**）；周期仍由 `metrics_interval()` 统一算。
- `telemetry::metrics::key_process`：从发现快照里选代表进程——
  按归属分组（`service.unit` → `container.id` → 命中的签名）、组内取 **PID 最小**
  （worker 在 master 之后 fork，PID 必然更大）、按组截断到上限（默认 50）。
- 四种签名：`unit`（systemd 单元名，子串）、`exe`（basename 相等）、`port`（端点探针反查）、
  `cmdline`（argv token 完全相等）。
- **进程域不再按 `SAMPLE_LIMIT = 3` 截样本**：授权面选出来的每个代表进程都要有序列。
  以前这个上限对进程域也生效 —— 950 个目标只上送 3 条样本、其余记 `dropped`，
  正是 0.35 停采逐进程指标的直接原因；改按授权选目标后目标数降到了服务个数，
  再截一刀就是“授权了 4 个服务、只看到 3 个”。截断只发生在**选目标**那一层（按组，上限 50）。
- `cmdline` **只在发现拍读一次、读完就丢**：它常带 `--password=…`，不进入任何持久化结构、
  不上送、不进诊断包。
- `PROCESS_METRICS_COLLECTION_ENABLED` 编译期开关删除：**授权决定采不采**——
  没授权时连候选文件都不生成（保持 0.35.0 的行为）。
- 「授权了但一条签名都没命中」记 `event=KeyProcessNoMatch`（带尝试过的签名），
  并作为 `target_not_ready` 进面的采集结果（明细就是具体签名）。
- 单元**只带签名、没写 `MetricInterval`** 时仍然按内建默认 15s 上送（不静默无数据）；
  `event=WorkGrantApplied … metrics=on(15s default)` 里的 `default` 就是这条兜底在生效的记号 ——
  没有它就没法区分“策展写的 15s”和“缺周期走了默认值”。
  - 另修一个 0.35.0 带来的旧账：`process_metrics` 从 `HostMetrics` 的面映射里拿出，
  否则“只授权了主机指标”的机器会误报一个“进程目标未就绪”。
  同时按**来源**兜底：若 `KeyProcessMetrics` 单元被挂在别的面下，进程域的信号也不会静默消失。

### 知识库

- 新增 `ProcessMetrics` 面 + 4 个单元（`linux-keyproc-{kafka,nginx,redis,postgres}`），
  每个单元两条来源：`MetricInterval/15s` + `KeyProcessMetrics/<签名列表>`。
- 新增包 `linux-process-metrics`，挂到 `linux-compute` 与 `linux-data` 模板；
  `catalog_version` 抬到 **24**（包/模板的 `catalog_version` 必须与它相等）。
- 单元 `match` 只用**有探针的**条件（`path_exists:` / `port:`）；`installed:` 目前恒为
  “无法判定”，写它等于永不展开。

### 依赖

- `wist-contracts` 0.11 → **0.12**（新增枚举变体）；连带 `wist-api` 0.11 → 0.12。
  contracts 0.12 要求整条链（metrics / api / validate）一起升版，否则同一棵树里会出现
  两份 contracts、跨边界类型对不上。

### 已知未处理

- 端到端未验收：真机授权 → 指标落 VictoriaMetrics → atlas 查询时 join。
- atlas 侧仍持有`process_state` / `memory_rss_kib` 两个“最新值”列（待按
  `docs/design/key-process-metrics.md` §12.2 删除）。

### 变更（`agent_memory_bytes` 改用用户视角口径）

- macOS 的自观测内存从 RSS（`PROC_PIDTASKINFO.pti_resident_size`）改为 `phys_footprint`
  （`proc_pid_rusage(RUSAGE_INFO_V4)`）。只有 `phys_footprint` 才是 `top` 的 `MEM` 列、
  活动监视器和 `footprint` 给出的那个数；RSS 会把二进制 `__TEXT` 和系统框架的干净文件页
  算进来（实测同一进程 53.8 MB vs 9.4 MB，差近 6 倍），上报 RSS 会让面板上的数字和用户
  自己查工具看到的对不上。取不到 `phys_footprint` 时退回 resident，两者都拿不到才不发该序列。
- Linux 不变：`VmRSS` 与 `top` 的 `RES`、`ps` 的 `rss` 本来就是同一个数。
- **看趋势时注意台阶**：`agent_memory_bytes` 在 macOS 上会从 ~54 MB 掉到 ~9 MB 并稳定在
  后者。这是口径变更而不是内存占用下降，跨 v0.35.0 / v0.36.0 对比时按此解读。

### 变更（稳态写盘：内容没变就不碰磁盘）

承接 0.35.0 的「空闲拍不落盘」，把剩下三处与 tick 绑定的无条件写也收掉。

- **发现导出按 revision 跳过**（`state/export/*.jsonl`）：导出行里的 `generated_at` / `seq` /
  `output_id` 每拍都变，而它们描述的发现内容只在探针真的刷新时才变（host/network 900s，
  process/endpoint/container 300s）。原来每 3s 重写 6~9 个 JSONL（几百个进程的机器上
  200 KB+/拍、十几个 fsync）；现在发现缓存 `revision` 没前进且上次写出的文件都还在时整组跳过。
  文件被外部删掉会重写；任一 probe 写失败不记 revision，下一拍重试。重启后先整组重写一次。
- **`agent_runtime.json` 只在缺失时补一份**：原来每拍把 `updated_at` 刷成当前时间再整份重写
  （tmp + fsync + rename）。但 `updated_at` 没有读者——控制面拿的是 `AgentStatusReport`，
  `diagnose` 用的是 `agent_id` / 凭据 / `mode`，而 `mode` 只在 enroll / upgrade 时由那两处自己写盘。
  该字段因此按「内容最后真变化的时间」解释（与 `metrics_runtime_snapshot.generated_at` 同约定）。
- **`metrics_runtime_snapshot.json` 对数值抖动节流**：主机事实里的 CPU / 内存 / uptime 每拍
  都在变，所以「内容变了才写」对这类抖动不起作用。现在**结构性**变化（目标集合、状态、错误、
  计数）仍然立即落盘，只有数值抖动才走 60s 下限。
- **`export/metrics.jsonl` 跟着缓存同频**：它本来也是每拍重写一份（内容每拍都在变）。现在
  只在快照真正落盘的那一拍导出（`None` = 本拍不导），于是也降到 ≤1/60s。内容来自**本拍
  内存快照**，不是磁盘上那份节流过的缓存；代价是这个本地导出最多滞后 60s（它是调试/离线
  产物，上送不受影响）。
- 代价：`metrics_runtime_snapshot.json` 里的数值最多滞后 60s。**上送不受影响**（用的是内存快照）；
  `export/metrics.jsonl` 也直接用内存快照（`exporter::export_metrics_async` 现在收 `&snapshot`），
  不再读磁盘那份节流过的缓存。
- 依据：`state/export/` 在仓库与整个 workspace 里**没有消费方**——`atlas-wist-adapter` 读的是
  `state/discovery/*.json`（内部发现缓存），warp-parse 数据面只有 tcp / syslog 输入（`file_json_sink`
  写的是它自己的 `out_dat/*.jsonl`），`state/exporters*.json` 是日志源导出器的另一个特性。
  `doc/data-format/warp-insight-output-format.md` 是 `warp-insightd` 的 Target 态文档，非现行契约。

## [0.35.0-alpha] - 2026-11-21

### 变更（进程域开销归零：一轮一张表；空闲拍不再落盘）

- **进程取数改「一轮一张表」**：macOS 没有 `/proc`，原来每个采集目标各 fork 一次 `ps`
  （900 进程的机器上一轮 ≈ 900 次 fork，实测 470–660 forks/s、约 20% 一个核，launchd 还会
  把进程判成 `immediate reason = inefficient`）。现在每轮只取一次全表（macOS 一次 `ps -axo`，
  Linux 一次 `/proc` 遍历），指标域与容器域都查同一张表。实测：fork 归零；CPU 21% → 0.2–4.9%
  （含 debug 构建）。
- **发现快照只在真的采集过之后才前进/落盘**：没有探针到期的一拍，`generated_at` / `revision`
  不前进，也不重写 discovery / planner / target view（原来每 3s 全量重写：Ubuntu 实测
  227 KB/3s ≈ 6.5 GB/天，CentOS 6 约 115 KB/3s ≈ 3.3 GB/天）。实测稳态下这些文件的 mtime
  只在探针刷新（host/network 900s，process/endpoint/container 300s）时变化。
- **进程可执行名两端都发**（`process.executable.name`）：Linux 补 `/proc/<pid>/exe`（读不到时
  回退 `/proc/<pid>/comm` 的 basename），与 macOS 的 `ps comm` 同口径。该 fact 在指标映射里
  是 ignored，不增加上送序列，只为两端 fact 集合一致。
- 发现侧 **全量进程清单不变**（用途推断的 `process` / `process_path` 规则依赖它），身份令牌
  格式也不变（`ps_lstart:` / `linux_proc_start:`，与旧实现逐字节一致，`state/running/*` 无需迁移）。
- 已知未处理：`metrics_runtime_snapshot.json` 仍随 host 指标每拍变化而重写（约 24 KB/3s，
  ≈ 0.7 GB/天），留待下一版按上送周期节流。

### 移除（逐进程指标默认停采）

- 逐进程指标（`process_*` 序列与 `agent_collect_targets{target_kind="process"}` 记账）
  **默认不再采集**。理由：`CollectionSourceKind` 里没有进程类来源，没有任何工作能授权它；
  网关与前端也没有消费它的查询（资产平台 wist-atlas 的进程维度只认旧指标名
  `process.memory.rss` / `process.state`，而 agentd 自 0.21.0 起已停止上送旧名）。
  在此之前它实际只上送 **3 条随机**进程样本（950 个目标里 `dropped_targets=947`）。
- 恢复条件：给进程域加上「按授权选目标」（`process_path` / label 选择 + 上限 + 确定性选样）
  后，再打开 `target_view::PROCESS_METRICS_COLLECTION_ENABLED`。**不要**只开开关：选样仍是
  「遍历顺序前 3 个」，会回到本次修掉的问题。
- 影响面：发现侧进程清单、用途推断、资产清单不受影响；指标侧只少了 process 域。

### 修复（身份令牌保真 / 缓存补写）

- `lstart` 的空格保真：`ps` 的 `lstart` 用 `%e` 填充，单位数日期是**两个空格**
  （`Fri Nov  5 …`）。按空白切词再拼接会把它归一化，身份令牌随之变化，升级后会把在飞的
  execution 判成「进程换了」。改为取原始切片（`comm` 同理，路径里的连续空格也保真）。
- 缓存缺文件时仍补写：发现缓存三件套（`resources` / `targets` / `meta`）任一缺失都要重写，
  否则下次读取会把它当成「从未采集过」。

## [0.34.1-alpha] - 2026-11-19

### 修复（老内核上任何 TLS 握手都会 `Aborted`：`getentropy failed.`）

- 现场（CentOS 6 / kernel 2.6.32）：`wist-agentd diagnose` 直接 `getentropy failed.` + SIGABRT。
  三个事实叠在一起：`getrandom(2)` 是 Linux 3.17 才有的系统调用；musl 的 `getentropy()`
  **只调它、没有 `/dev/urandom` 回退**；aws-lc（rustls 的加密后端）在构建时看不到
  `<linux/random.h>` 就编入 `getentropy` 路径，失败即 `abort()`——而我们的 musl 交叉构
  建正好走这条。结果是这类机器上 enroll / 上报 / 连通性探测全不可用。
- 修法：静态 musl 制品里提供一个带 `/dev/urandom` 回退的 `getentropy`（覆盖 libc 那份）：
  新内核仍走 `getrandom`，老内核 / 受限沙箱（`ENOSYS` / `EPERM`）回退读 `/dev/urandom`。
  只对 Linux + musl 编译，其它平台不参与。真机验证：2.6.32 上取出非零熵。
- **发布门禁**：`release.yml` 在打包前用 seccomp 把 `getrandom(2)` 变成 `ENOSYS`（模拟
  kernel < 3.17），再让**制品本身**跑一次 TLS 握手（`enroll` → 本地 `openssl s_server`）。
  断言：不 SIGABRT、不出现 `getentropy failed.`、不卡死，且**确实走到了证书校验**（否则
  门禁会因为没跑到那段代码而假绿）。CI runner 内核是新的，不用这个手法永远复现不出来。

## [0.34.0-alpha] - 2026-11-19

### 新增（CentOS 6 / RHEL 6 可以用 `service install` 托管了）

- 服务管理器改为按**机器实际状态**选：有 systemd 走 systemd，只有 upstart（EL6 的 PID 1）就走
  upstart；`service print --for upstart` 可以先看渲染结果。已在 CentOS 6.10（glibc 2.12 /
kernel 2.6.32）实测：安装、开机自启、崩溃拉起、单实例、卸载都正常。
- upstart 侧与 systemd 语义对齐：崩溃无限重拉（不像 `StartLimitBurst` 那样失败几次就永久
  放弃）、`agentd.env` 按 `KEY=VALUE` 读取（**数据语义，不执行文件内容**）、
  升级后由 `initctl restart` 重建进程；日志落 `/var/log/wist-agentd/agentd.{out,err}`。
- 已知代价：upstart 没有指数退避，用固定 5 秒间隔压重启风暴，所以 `stop` / `uninstall` /
  `--force` 重装会多等 5 秒。
- 这类老系统请用 CI 产出的 **静态 musl** 制品（glibc 2.12 上动态链接的构建起不来）。

### 修复（服务不会因反复失败而永久躺死）

- systemd 模板不再用 `StartLimitIntervalSec` / `StartLimitBurst`：它会在失败 N 次后把服务
  标成 failed 并**放弃拉起**，而真正高频的是磁盘满 / 网络未就绪这类**可恢复**故障——故障
  解除后也不会自己回来（现场：盘满 8 天无人发现）。改用指数退避（`RestartSteps` /
  `RestartMaxDelaySec`），老 systemd 忽略这两项、退化为固定间隔重试。
- 致命错误的因果链现在**同时**写进内核环形缓冲（`/dev/kmsg`）：stderr 走 journald，
  而磁盘写满时 journald 自身就写不了盘 —— 那种时刻这次启动失败不再是完全无痕（issue #47）。

## [0.33.0-alpha] - 2026-11-18

### 新增（云实例身份：接云 API 来源的归并键）

- 云主机现在会带上 `cloud.instance_id` / `cloud.provider`。同一台机器会被两路报到资产平台
  （agentd 本机发现、云端 API 采集），两边的外部 ID 天生对不上，拓扑里就会变成两个节点；
  元数据服务的 `InstanceId` 是机器自己声明的、与云端 API 同源同格式，是唯一能**自动归并**的证据。
  不在云上就不写这两个属性（缺键优于空串）。
  （agentd 侧属性名 `cloud.instance_id`，atlas IN-01 叫 `cloud_instance_id`，由 edge adapter 映射。）

### 修复（云实例探测不再拖慢主循环，也不再乱标厂商）

- **探测总预算从“最坏 1.8s（AWS 2.4s）”收到 400ms**：探针是同步的、跑在主循环线程上，
  原来的“每步各 200ms”会让心跳 / 状态上报 / 命令轮询 / 采集一起停一到两秒。
- `169.254.169.254` 不再一律标成 `aws` —— OpenStack / 华为云 / 火山 / Oracle 也用它，
  错标会把资产挂到错误的云账号下。确认是 `amazonaws.com` 才给 `aws`，否则中性 `imds`；
  **实例 ID 照旧上报**，归并不受影响。
- 云实例 ID 的校验补上最短长度与厂商前缀：被链路门户接住时返回的 `OK` / `healthy`
  不会再被当成资产 ID。

### 修复（审计日志不再被采集器自己喂成噪声）

- **采集不再反复打开源日志文件**：同一文件改为跨 tick 持句柄跟尾，**稳态 0 次 `open()`**，
  只有首次接入 / 轮转 / 文件重建时才重开。

  修的是一个现场故障：在「审计日志自身也被审计」的主机上（`-w /var/log/audit/audit.log -p rwa`，
  等保 / CIS 基线常见）会形成「读 `audit.log` → 产生审计记录 → 再被采集」的反馈环。
  实测一台机被打到 ~50 次 open/秒，10 分钟几十万条记录全是采集器自己踩出来的，
  并会顶高 auditd backlog、压掉真正的安全事件。
- 待命 / 终态期间把已持有的源文件句柄全部放掉（不再钉住已轮转文件的磁盘块）；
  fd 级读失败会摘掉句柄、下一批重开。

### 新增（「读得比写得慢」信号）

- 某条采集面**连续 3 拍**吃满自己的追平预算、却仍读不到文件尾时，agentd 日志出现
  `telemetry input lagging`（`warn`），页面上该面变为 `partial` + reason `incomplete_data`。
  它补上了一类此前完全不可见的状态：采集没停、没报错、有数据在进，但一直落后于写入速度
  —— 上面那条反馈环就是靠这个症状发现的。

### 测试

- 日志采集：跨批次复用句柄（单路径 / 文件族）、轮转与 copytruncate 在共享句柄下语义不变、
  句柄淘汰与失效，以及一条**走完整采集循环**的信号用例（第 4 拍报出 `consecutive_ticks=3`）。
- 云实例探测：IMDSv2 完整流程（401 → token → 带 token 的 GET）、通用端点的厂商判定两个方向、
  门户词 / 前缀不匹配 / 不可达端点穿透、deadline 与预算护栏。

## [0.32.1-alpha] - 2026-11-10

### 修复（升级顺序不再是硬约束）

- **新 agentd 撞上旧网关不再让机器“离线”**：网关的 v1 上报报文是 `deny_unknown_fields`，
  采集状态的新字段会让它整份拒收（HTTP 422）——而那次拒绝发生在 `Json` 提取器里，
  网关不打业务日志、`last_seen_at` 也不再前进，管理面上就是一台“离线”的机器、两边都查不到原因。
  现在上报被这类形状拒绝时，agentd 会自动改发一份**摘掉新字段的降级副本**
  （`status` / `detail` 仍在，只是粒度粗），并打一行 `warn` 提醒升级网关。
  滚动升级里 agentd 先发是常态，这条必须不断线。
- `diagnose` 不再把「目标不比当前新」的**拒绝**报成升级失败：`not_newer` /
  `version_uncomparable` / `version_mismatch` / `spec_invalid` / `digest_invalid`
  改为 WARN「最近一次升级被拒绝（机器没动）」。此前手工先把机器装到最新、
  又收到同一次下发时，会永久留一条红色失败让人去查一台没事的机器。

### 测试

降级语义（`runtime::daemon::tests`）：

- `a_rejected_status_report_is_retried_with_the_legacy_body`：422 后必须用降级正文重发并算送达；
- `a_repeated_rejection_is_retried_exactly_once`：两份都被拒就是真失败，不能循环；
- `a_payload_too_large_is_downgraded_too`：413 同属形状类；
- `nothing_to_downgrade_means_no_retry`：无可降内容时不发第二份；
- `an_auth_rejection_is_not_downgraded`：401 不能拿降级当创可贴；
- `command_acks_survive_the_downgrade`：回执照送；
- `contract_rejections_are_only_the_body_shape_codes`：400/413/415/422 才降级，401/403/404/429/5xx 不降；
- `the_downgrade_covers_every_field_the_old_contract_lacks`：漂移守卫 ——
  `AgentLocalCollection` 字段一变，`COLLECTION_NEW_FIELDS` 不改就红；
- `the_legacy_body_only_drops_the_new_collection_fields`：只摘新字段，身份 / 工作清单 / `observed_at` 不动；
- `a_legacy_shaped_body_is_not_downgraded`：旧形状本就不降级。

升级记录分类：

- `local_upgrade_check_calls_a_refused_upgrade_a_warning`：拒绝类终态报 WARN 而非 FAIL。

### 文档

- `docs/design/collection-status.md` §5 改口径：升级顺序从“必须网关先”改为
  “agentd 先发安全（自动降级），但新字段要等网关升级才可见”。

## [0.32.0-alpha] - 2026-11-10

### 变更（采集结果改多字段正交模型）

- 本机工作视图里的采集结果不再用单一 `status`，改为三个正交字段：
  - `prerequisites`：`ready` / `blocked` —— 前置条件（工具 / 依赖 / 来源 / 目标）；
  - `result`：`success` / `partial` / `failure` / `cancelled` / `pending` —— 执行结果；
  - `reasons`：`[{kind, subject, detail}]` —— 为什么不是成功，闭集 16 种。
- 旧 `status` / `detail` 仍输出（由新字段派生），供未升级的网关 / 中心 / 页面使用。

### 修复

- **缺工具不再算采集失败**：`smartctl: 工具缺失（装上后自动恢复）` 改为
  `prerequisites=blocked` + `result=cancelled` + reason `missing_tool`。
  此前它被当硬失败，一个只含导出器的工作整面变红；装上工具后自动恢复。
- 导出器失败按**性质**分两类（`ExporterFailureKind`）：缺工具/依赖 = `Precondition`
  （不执行），参数解析 / 命令运行 / 结果上送 = `Run`（真失败）。
- 「导出器缺工具 + 同一份授权里还有健康采集单元」现在是 `partial`（降级），
  而不是整面取消。
- 指标目标未就绪（首轮未完成）是 `pending`，不是 `failed`。

### 文档

- 新增 `docs/design/collection-status.md`：字段定义、判定顺序、什么不是错误、
  页面组合、兼容与升级顺序。

### 兼容性

- **必须先把 gateway / center 升到支持新字段的版本，再升本版**：旧网关
  （`deny_unknown_fields`）会拒收带新字段的上报。

## [0.31.1-alpha] - 2026-11-10

### 修复（agent 自观测指标带上主机身份）

- `agent_*` 序列（`agent_cpu_ratio` / `agent_memory_bytes` / …）现在带 `instance`，
  取值与主机指标一致（host resource id）。此前是空串，导致 `agent_cpu_ratio`
  无法与 `system_host_info` 关联出 `host_ip`。
- 取值优先用本批主机目标的 `resource_ref`；没有主机目标时回退到本机 host id，
  **不写空串**。

### 兼容性

- 旧序列（无 `instance`）与新序列（带 `instance`）是两条不同的时间线：切换后
  `{instance=""}` 的查询会变空；按 `agent` 聚合（`sum by (agent)`）不受影响。

### 测试

- `agent_metrics_share_the_host_instance`：`system_host_info` 与 `agent_*` 必须落在
  同一个 `instance`；
- 导出的 `metrics.jsonl` 断言 agent 记账 / 自观测行带 `host-1`。

## [0.31.0-alpha] - 2026-11-09

### 新增（主机整机 CPU 使用率）

- 主机采集新增 `system_cpu_usage_ratio`（`host.cpu.usage_ratio`，0–1）：
  按 60s 窗口对 `mode="idle"` 的累计秒做差分，
  `usage = 1 - idle 增量 / (经过时间 × 核数)`。
  与 `system_cpu_seconds_total` 并存：累计量仍是权威源，比例是给不写 PromQL 的调用方的便利值。
- 窗口边界：首轮、计数器回退（重启/热插拔）、核数变化、窗口内不足两个点时**不出值**；
  时钟用单调时钟，墙钟回拨不影响窗口。
- 依赖 `wist-metrics` 0.18（注册表新增该指标）。

### 测试

- `CpuUsageWindow`：首轮不出值、`1 - idle` 口径、两端点、异常增量夹取、
  计数器回退、核数变化、超窗裁剪；
- 真实采集两轮后产出 0–1 的 gauge 事实。

## [0.30.2-alpha] - 2026-11-09

### 修复（半帧补写不再重复投递）

- `write_payload` 在「一个字节都没写出去」（`written == 0`）时不再把整批交后台重写。
  线上本无半帧，直接关连接是干净的；旧实现会让后台把整批补一遍，同时调用方又把整批落
  spool 重放 —— 同一批数据投递两次（靠数据面 `(agent, seq)` 去重兜底，但白白多发了）。
  现在只有 `0 < written < total` 才走后台补完。

### 修复（告警语义）

- `event=UplinkFramingForced` 只在**真正会发送**的 `tcp` 输出上打：
  `enabled = true && kind == "tcp" && framing == "line"`。待命（`enabled = false`）与
  已显式写 `len` 的配置不再误报。
- 告警里去掉无意义的 `inputs=<n>` 字段：分帧与采集面数量无关。

### 文档

- 修正 0.30.1 里写错的升级提示：多行采集的数据面 `tcp_src` 必须是 `framing = "len"`。
  `auto` 在长度前缀读到一半时会回退按行，`container_cri` / 缩进续行仍会被切碎
  （上游修复见 `wp-core-connectors#24`；合入并升级后可再评估）。
- 同步清理 `metrics-data-spec.md`、`agentd-investigation.md`、`runtime-structure-review.md`
  与代码注释里「行分帧下残行会被当记录交付」的旧理由：上送固定 `len` 后，凑不齐长度的
  尾巴只会被接收端丢弃（不产生脏记录），但那一帧也就丢了。

### 行为说明（承 0.30.1）

- 单行日志的 `raw` 正文现在带尾部 `\n`：`len` 按字节原样携带正文，不再像 `line` 那样
  吃掉行尾。下游按整行文本比对的地方需要知道这一点。

### 测试

- `only_a_partial_write_needs_a_background_finish`：钉住 `written == 0` 不走后台补写；
- `a_len_frame_preserves_the_body_line_terminator`：钉住 `len` 原样携带正文换行；
- `a_torn_multiline_length_frame_is_not_delivered_as_lines`：用含 `\n` 的多行正文，
  遍历每个字节截断点，模拟修好后的 `Auto`（长度前缀进行中不回退按行），任何截断都不产出
  可见记录。

## [0.30.1-alpha] - 2026-11-09

### 修复（上送不再产生截断帧：固定 `len` 分帧）

- TCP 上送一律使用 `len` 分帧（`{字节长度} {帧内容}`），不再使用 `line`。`line` 的帧边界是
  `\n`，连接在帧中途断掉时（对端 RST、进程被杀、主循环 tick 被取消），接收端会把没有换行的
  残行当记录交付，数据面因此收到半条 JSON（issue #34、#43）。
- `[telemetry.logs.output.tcp] framing` 默认值改为 `len`；旧配置里的 `line` 仍可启动，
  但会被升级为 `len` 并打一条 `event=UplinkFramingForced`（只提示一次）。
- 半帧不再可能被当成记录：`len` 帧凑不齐长度时，接收端可以明确丢弃。
- 删除「按多行读法升 `len`」的运行时判定：所有帧都已固定 `len`，sink 仍按目标/类型
  跨 tick 复用。

### 升级提示

- 本机 `agentd.toml` 无需修改；旧配置里的 `line` 会自动按 `len` 工作。
- 数据面 `tcp_src` **必须**用 `framing = "len"`：`auto` 在「长度前缀读到一半」时会回退按行，多行正文
  （`container_cri` / 缩进续行）仍会被切碎。0.30.2 起栈模板与现场配置都已改 `len`。

## [0.30.0-alpha] - 2026-11-08

### 新增

- **macOS 数据库指标自探**：数据库指标的发现链（进程 → argv → 配置证据 → 监听端口 → 握手）
  现在有 macOS 实现，语义与 Linux **完全一致**，只换平台事实来源：
  - 端口 / 绑定地址：复用端点探针的 libproc 实现（新增 `listening_tcp_for_pid`，按 pid 查，
    不全文扇出）；
  - argv：`sysctl(KERN_PROCARGS2)`，不引入外部二进制（与 `endpoint_macos.rs` 同取舍）；
  - 配置文件：读真实路径（`rooted` 在非 Linux 上是恒等）；
  - netns：macOS 没有，恒为同一个 ⇒ 凭据口径是 `Host`（`secrets/<domain>/port-<port>/`）。
- **macOS 容器发现（Docker / OrbStack）**：容器跑在独立的 Linux VM 里，宿主扫不到运行时
  目录也看不到进程，所以容器探针改走 Docker Engine API（Unix socket，手写一个 HTTP GET，
  不引入 HTTP 客户端、不依赖 `docker` 命令）。产出两类事实：
  - `container` 资源（id / 名字 / **镜像**）→ 事实摘要里的 `container_names`，供知识库按
    `container:postgres` 这类条件门控单元；
  - `container_port` 资源（容器 → 发布到宿主的 TCP 端口）→ 数据库自探据此对容器里的库
    做协议握手，凭据口径 `container-<name>`（与 Linux 容器侧一致）。
- 证据路径补 Homebrew 布局：`/opt/homebrew/etc/my.cnf`、`/usr/local/etc/my.cnf`、
  `/opt/homebrew/var/postgres[/postgresql@N]`（Intel 前缀同样），且**只在 macOS 上**列入候选。

### 边界

- 没把端口发布到宿主（`-p` 没写）的容器不在这条路上；远端库需要显式端点覆盖（待定）。

### 测试

- `KERN_PROCARGS2` 解析抽成纯函数并有偏移用例（Linux CI 也跑）；
- 真 libproc / 真 sysctl 冒烟：自己绑的监听口必须被看到、自己的 argv 必须读回来；
- 既有 MySQL / PG 用例改成跟 `rooted` 走，不再写死 `/proc/42/root/...`。

## [0.29.0-beta] - 2026-11-08

与 `0.29.0-alpha` **内容相同**（采集面结果上报 + 运行时 P0），推进到 beta 通道。

### 构建

- **发布流水线自证 musl 制品是静态链接**：打包前逐个检查 `wist-agentd` / `wist-exec` /
  `wist-upgrader`，状态不是 `statically linked` / `static-pie linked` 就**当场拒发**。
  制品会被抽到宿主原生运行，一旦绑上构建机或宿主的动态库（glibc、`libgcc_s`），现场就是
  容器起来又倒、日志里只有一行加载器错误 —— 这种问题不该靠人事后下载产物复核。

## [0.29.0-alpha] - 2026-11-08

### 变更

- **依赖 `wist-contracts 0.10.4`（下限从 `0.10.3` 抬起）**：本仓用到了该版本才有的
  `AgentLocalStandingWork.collection`（采集面采集结果）。同时删除了本地联调用的
  `[patch.crates-io]` —— 已核对 crates.io 上 0.10.4 源码确带该字段，构建改为纯从 registry 解析。

### 新增

- **每个采集面的采集结果上报**（`AgentLocalStandingWork.collection`）：随状态心跳告诉网关
  「这个面到底采成没采成」——以前只有期望侧（工作收到没 / 准备采哪些文件），
  文件不存在、导出器没装、指标目标全部失败都只留在本机日志里。
  - 汇总来源：日志任务失败面、导出器运行、指标采集域、签发时就折算不了的单元、工作参数解析失败；
  - 状态闭集 `ok` / `degraded` / `failed` / `unknown` / `paused`：`ok` 只代表**本轮没观测到失败**
    （安静的日志文件是正常态）；待命 / 工作暂停报 `paused`，不报成故障；
  - 失败原因原样带上（最多 3 条 + 「等 N 项」），观测时间用本机时钟。
- **`process_exporters` 返回失败清单**：工具缺失 / 运行失败 / 上送失败不再只打日志，
  也进上面这份健康汇总（同一个导出器被多个单元各跑一份时按运行计）。

### 修复（运行时结构 P0：卡点 / 资源占用）

- **控制面 HTTP client 跨请求复用**：以前每个请求都 `Client::builder()…build()`，
  而状态上报是每 3 秒一次 —— 于是每拍两次 PEM 解析 + 两次 X.509 解析 + 一次完整
  TCP+TLS 握手。现在按「端点 / TLS 模式 / 信任锚 / 证书与私钥 mtime+长度」做 key 缓存，
  只有凭据轮换或配置变化才重建；`reqwest::Client` 自带连接池与 TLS 会话缓存。
- **本机证书状态 60s TTL 缓存**：读盘 + 解 X.509 + 读续签台账从每 3 秒一次降到每分钟一次；
  证书或续签台账文件一变就立刻失效（两者都是该状态的输入）。到期与续签是「分钟」级事件，
  滞后不影响判定；但刚续签完不该等一分钟才能在页面上看到。
- **遥测 sink 跨 tick 复用**（`TelemetrySinkSlot`）：`TcpRecordSink` 的连接、退避截止点与
  当前退避时长以前随每拍重建一起丢掉 —— 健康链路每 3 秒重连一次，断网时 `1s..30s` 的
  指数退避**跨不过 tick**（每拍从 0 重来，5 秒连接超时把 3 秒节奏拉成 8 秒）。
  现在按「输出类别 / 目标 / 分帧」的身份复用，身份变了才重建（分帧升级必须算进身份，
  否则含换行的正文会继续按 `line` 被切开）。一次性路径（调查回传）行为不变。
- **上送连接开 TCP keepalive**（空闲 60 秒 / 探测间隔 15 秒）：复用意味着连接能活几小时，
  而被 NAT / 防火墙 / 对端重启静默弄死的连接，本端**第一次写仍会成功**，要等下一次写才报错。
  keepalive 让 kernel 在分钟级把死连接判掉，写随即失败 → 落 spool 重放。
- **指标 tick 不再占着主循环**：`process_metrics_tick` 改为 `async` 并把整段（读 `target_view`
  → 同步扫主机进程 → 落盘）丢进 blocking 池；以前这些同步 IO 压在 async 主循环上，
  每 3 秒让日志采集、指标上送与心跳一起等。
- **指标运行时快照「内容未变不写」**：签名排除 `generated_at`（它每拍都变，但内容不变）。
  受益最多的是「有授权但内容稳定」的机器（待命机器、闲置机）：不再每 3 秒一次
  pretty JSON + tmp + fsync + rename + 目录 fsync。采着几百个进程的机器内容本来就每拍在变，
  照写 —— 那是应该写的。磁盘上的 `generated_at` 因此表示「内容最后一次真变化」，
  上送用的是内存快照，不受影响。文件被外部删掉时会重新落盘（缓存不盲信）。

## [0.28.1-alpha] - 2026-11-08

### 变更

- **采集来源 kind 改用 `wist-contracts 0.10.3`**（`KafkaCluster` / `MysqlInstance` /
  `PostgresInstance` / `DorisCluster` 不再由 agentd 自定义字符串）：两侧共用一份词汇表，
  `target` 只认 `auto` 的规则也收敛到契约的 `accepts_target`。无行为变化。

### 内部重构（无行为变化）

- **执行状态查重**：`running/` / `reporting/` / `history/` 三处重复的目录扫描收敛为
  `scan_state_dir` / `scan_state_dir_async`；判定口径（只认 `*.json`、跳过上报信封、
  坏文件当不命中、目录本身读不了才报错）原样保留。
- **日志文件选取**：抽出 `SelectionGate`（排除 glob + 结构化过滤 + 自观测计数）与
  `split_pattern` / `walk_components` / `walk_entry` 等骨架；k8s 与名字两维度的
  三态（命中 / 剔除 / 身份未知）降级方向不变。
- **spool 回放**：抽出 `replay_batches` / `next_record` / `flush_batch`；
  坏行隔离后继续、sink 失败不清空 spool 的语义不变。

### 文档

- `docs/usage`：「重跑安装」改为钉**脚本摘要**（不再是 `--pinnedpubkey` 钉网关证书指纹）——
  换证书后旧写法反而会挡路。
- `dev/` 两个验证脚本：变量引用统一成 `${name}` 形式（与仓库其余脚本一致）。

## [0.28.0-alpha] - 2026-11-07

### 新增

- **`probe` 能力增强**：
  - 新增 **Kafka 域**（`probe kafka`）：走真实 admin 采集（拓扑 / 消费组 lag / 状态 / 日志目录可用空间），
    支持 `--security-protocol` / `--username` / `--ca-file`，密码仍只从文件读；
  - **`--list`**：只跑自探列候选（地址 / 凭据 key / 证据 / 置信度），不采集、不读凭据；
  - **`--all`**：四个域一起跑（可与 `--list` 组合）；
  - **分级退出码**：`0` 全成功（`--list` = 有候选）、`1` 采集失败、`2` 没找到候选/目标；
  - 报告新增 `summary`（目标/成功/失败/事实数 + **已注册 vs 未注册**指标数 + 候选数），
    并让 `--all` 的每条目标带 `domain`；Kafka 组读数的 `group` / `topic` label 进报告；
  - Kafka 消费组策略可临时覆盖：`--group <a,b>` / `--max-groups <n>` / `--lag-threshold <n>`；
  - Kafka 自探：**NodePort 等「advertised 端口 ≠ bind 端口」的端点现在能拿到监听器协议**
    （原来按端口回查会落成 `unknown`，采集侧因此不敢走明文握手）。

## [0.27.0-alpha] - 2026-11-07

### 新增

- **`wist-agentd probe <pg|mysql|doris>`：单次采集自检**。跑**一轮**采集并把结果写成
  JSON（`--out`，默认 `./probe-<域>-<UTC>.json`），**不需要注册、不需要网关派活、不起服务**。
  人读输出逐条列出 fact → 指标名（看到「指标未注册」说明 `wist-metrics` 版本对不上）；
  JSON 里有地址 / 凭据 key / 耗时 / attempted·succeeded·failed / `last_error` / `warnings`。
  支持 `--addr` 显式指定（本机运维用；守护进程仍只认自探 + 授权）与不带 `--addr` 走自探
  （Linux 专有，读 `/proc`）。退出码：成功 0，失败或没找到候选 1。密码只读文件、不进报告。
- **Doris 指标采集（P2 P0 子集）**：新采集域 `doris_metrics` —— `doris_be_up` /
  `doris_be_capacity_bytes` / `doris_be_available_bytes` / `doris_be_tablets`，全部带 `be` label。
  只从**本机 FE** 读 `SHOW BACKENDS`（只有 BE 的机器采不了，`doctor` 会说清楚）；
  掉线的 BE 只报 `up=0`，不报容量（不伪造）。授权 `DorisCluster/auto`，
  凭据 `secrets/doris/<key>/password`。`be` label 已贯通到上送行
  （`VmMetricLabels` 有对应字段，缺了会被「声明 label 必须到达线上」的门禁挡住）。
  设计见 `docs/design/doris-metrics.md`。
- **依赖升级**：`wist-metrics` 0.14 → **0.17**（`mysql_metrics` / `pg_metrics` /
  `doris_metrics` 三个域上线；之前这些 fact 查不到 spec，会被规范化层静默丢弃）。
- **数据库自探改看 netns（host / docker-compose / k8s）**：端口读 `/proc/<pid>/net/tcp`
  （该进程 netns 的监听表，宿主表里看不到 pod 的），地址按「回环 → 该 netns 的非回环地址」
  逐个握手；凭据 key 分运行时：`port-<port>` / `pod-<ns>-<pod>` / `container-<name>` /
  `addr-<ip>-<port>`。`doctor` 新增 `discovery.mysql` / `discovery.postgres`，
  直接列出「发现的实例 + 它期望的凭据文件路径」。
- **PostgreSQL 指标采集（P1.2）**：新采集域 `pg_metrics`（13 条指标：存活 / 连接 /
  事务与回滚 / 死锁 / 临时文件 / 磁盘读与缓存命中 / 库大小 / 复制）。授权
  `collect_metrics` + `PostgresInstance/auto`，凭据 `secrets/postgres/<key>/password`
  （用户名 `wist-probe`），握手用 `SSLRequest`。设计见 `docs/design/pg-metrics.md`。
- **MySQL / TiDB 指标采集（P1）**：新采集域 `mysql_metrics`（15 条指标：存活 / 连接 / 线程 /
  QPS·慢查询·异常连接·收发字节 / InnoDB buffer pool / 复制延迟与运行状态）。
  采集由采集面授权驱动（`collect_metrics` + `MysqlInstance/auto`），撤授权下一个 tick 内停采；
  本机配置只留 `[mysql] interval_ms / timeout_ms` 两个旋钮。
  端口与凭据来自自探：`mysqld` 进程证据（`my.cnf` / argv / 监听端口）+ 协议 10 问候包握手，
  密码固定走 `/etc/wist-agentd/secrets/mysql/port-<port>/password`（用户名 `wist-probe`）。
  执行上走**真 async**（`sqlx` + tokio，不进阻塞池），与 Kafka 共用同一个调度器。
  设计见 `docs/design/mysql-metrics.md`。
- **采集运行时 P0.5（行为不变）**：采集作业改成 async —— `Collector::collect` 返回 future，
  同步实现（主机三域 / Kafka）在作业里走 `spawn_blocking`；调度循环用 `JoinSet` + `Semaphore`
  并发跑作业，同目标在飞时不重复排轮；超预算只打 `CollectorTargetStalled`（不终止阻塞调用）。
  自探扫描也改成 blocking 作业，不再霸住异步执行器。
- **采集运行时 P0（行为不变）**：把 Kafka 的单域线程抽象成统一调度器
  （`src/telemetry/metrics/scheduler.rs`）：一条采集线程 + 自带 `current_thread` runtime，
  同时管主机三域与 Kafka 的周期/预算/撤授权/自探扫描；`enum Collector` 分发，
  Kafka 的协议实现（`probe_once`）原样保留。
  主机指标不再在 3s tick 里采集：`process_metrics_tick` 改读调度器快照
  （目标集合变化时同步补一轮），上送链路与指标口径不变。
  设计见 `docs/design/metrics-collection-runtime.md`。

- **Kafka 采集改为采集面授权驱动**：网关派一份工作
  （`collect_metrics` + `source={kind:"KafkaCluster", target:"auto"}`）即启采，
  撤授权下一个 tick 内停采；机器侧**不需要任何 Kafka 配置**。
  `[kafka] enabled` 不再决定采集（保留字段兼容旧配置，启动时打一条 ignored）。
- 采集端点/协议由 agentd 自探决定，凭据只认约定路径
  （`/etc/wist-agentd/secrets/kafka/probe`，SASL；`ca.pem` 私有 CA 可选）。
- **Kafka broker 自探**：agentd 从进程证据（`server.properties` /
  容器 `KAFKA_CFG_*` / 监听端口）推出端点、协议、SASL 机制，并对每个端点实测可达性。
  结果**只在本机使用**（采集选端点、`doctor` 诊断），不上报、不新增网关接口；
  机器侧**不需要任何 Kafka 配置**。只读白名单键，密码类键一律不读不报。
- `doctor` 新增 `discovery.kafka` 检查（与守护进程同一解析路径）。
- `[discovery]` 新增 `kafka_discovery`（默认开）：自探的逃生开关。
- **Kafka 消费积压（P0）**：`kafka_consumergroup_lag{group,topic}`
  （`ListGroups → DescribeGroups → OffsetFetch → ListOffsets`）。
  `lag = Σ max(0, log_end_offset - committed_offset)`，与 `kafka-consumer-groups.sh` 同口径。
- **Kafka 消费组状态（P1）**：`kafka_consumergroup_state{group,state}`（一热），
  取值 `stable` / `rebalancing` / `empty` / `dead`。
- **Kafka 可用空间（P1）**：`kafka_log_dir_usable_bytes`，来自 `DescribeLogDirs v4`；
  broker 不支持 v4 时缺序列（不伪造 0）。
- 消费组基数上限：`[kafka]` 新增 `lag_group_allowlist` / `max_groups`（默认 200）/
  `lag_threshold`（默认 1000）/ `lag_interval_ms`（默认 60s，lag 不跟拓扑面 30s 跑）。
- Kafka SASL/TLS：`security_protocol` / `sasl_mechanism`（`auto` / `SCRAM-SHA-512` /
  `SCRAM-SHA-256` / `PLAIN`）/ `username` / `password_file` / `tls_ca_file`，握手在
  `kafka_auth.rs`（`ApiVersions` 在认证前发，凭据只从文件读、不进错误与日志）。
- **采集失败日志**：`MetricsCollectionFailed` / `MetricsCollectionPartial` /
  `MetricsCollectionRecovered` 只在状态变化时打，带 `collection` / `target` / `error`；
  单 broker 级别的缺失走 `KafkaProbeWarning`。

### 修复

- **PostgreSQL 自探在真实部署上一个实例都发现不了**（两个叠加原因）：
  ① `is_server` 拿 **完整路径**（`/usr/lib/postgresql/16/bin/postgres`）去 `starts_with("postgres")`，
  单测用的是裸名所以一路绿；现在统一取 basename。
  ② PG 把连接后端的 `argv[0]` 改成 `postgres: <cluster>: <user> …`，它们不监听端口却会
  吃满 8 个检查名额；现在排除后端，且名额只统计「真有候选端口」的进程。
- **Kafka 自探在有 broker 的机器上说「没有发现」**（三个原因）：
  ① Bitnami 等发行版把 `zookeeper-*.jar` 放在 `-cp` 里，按整串 argv 排除 zookeeper 会把
  **KRaft broker** 判成 ZooKeeper；现在只匹配主类/启动脚本，不看 classpath。
  ② `cmdline` 读取上限 4 KiB：Java broker 的 classpath 就有 6–30 KiB，`kafka.Kafka` 与
  配置路径都在末尾被截掉；上限提到 64 KiB（`db_source` 同步，Doris FE 同病）。
  ③ 配置路径取「第一个 `.properties`」，先命中 `-Dlog4j.configuration=…/log4j.properties`；
  现在只从位置参数取**最后一个**。
- **PG 采集告警按原因聚合**：`pg_stat_database` / `pg_stat_activity` 返回 0 行时，原来会逐列
  打 7 条「查询结果缺少 X」，现在一条原因级告警；且不补 0。
- **MySQL 自探的检查名额同样只统计有候选端口的进程**（`--skip-networking` 的实例不再
  白占名额，否则多实例机器上后面的真库轮不到）。
- **PostgreSQL 采集在真库上根本连不上**：连接没有指定 `dbname`，libpq / sqlx 按**用户名**
  找库，于是每轮都是 `database "wist-probe" does not exist` —— 按文档只建 `wist-probe`
  账号的机器会一直没数据。现在固定连维护库 `postgres`。
- **`pg_database_size_bytes` 在真库上直接丢**：`sum(bigint)` 在 PG 里返回 `numeric`，
  采集侧的类型解析只认 text/bigint/float/bool，列被静默丢弃。SQL 里补了 `::bigint`。
- **PG 的事务 / IO / 库大小改成按实例汇总**（`pg_stat_database` 除模板库求和）：
  指标名没有 `database` label，原来只看 `current_database()`（= 维护库）会少一个量级。
- 新增真库验收：`src/telemetry/metrics/postgres_live.rs`（`#[ignore]`）+ 一键脚本
  `dev/verify-pg-metrics.sh`（起一次性 PG → 建只读账号 → 跑三条用例）。
- `DescribeLogDirs v2+` 是 flexible 版本：请求头 tagged fields、compact `topics`、响应逐结构
  tagged fields 都已支持（v0-v4），v3+ 的顶层 `error_code` 不再被当成「0 个日志目录」。
- `Metadata v1+` 的 nullable `rack`：漏读会让后续字段整体错位。
- `DescribeGroups v3+` 请求末尾的 `include_authorized_operations`：漏掉它 broker 直接断连接
  （真集群跑出来的）；请求失败后不再复用已死的缓存连接。
- 枚举类 fact（`state` 一热）不再丢掉同级 label：`kafka_consumergroup_state` 现在能带上 `group`。
- **白名单先筛、再截断**：原先先按 `max_groups` 截断再筛白名单，大集群里白名单的组会被随机截掉。
- **LEO 一轮只取一次**：`ListOffsets` 结果按 `(topic, partition)` 在本轮内共享给所有组，
  请求数从「组数 × leader 数」降到「leader 数」（200 组 / 30 leader：6000 → 30），
  同一轮各组的 lag 也基于同一时刻的 LEO。拿不到的分区本轮不再重试（但仍计入「lag 偏低」）。
- **容量面总算有了总预算**（默认 10s）：单个 broker 失败早就不影响别人，但
  「不可达 broker 数 × 单次超时」是串行叠加的 —— 现在超预算就少采尾部 broker 的容量 + 一条
  warning；消费组面也已挪到容量面**之前**（lag 是 P0，不该被 P1 饿死）。
- **日志目录级 `error_code` 不再静默**：`DescribeLogDirs` 某个目录读不出来时计入
  `failed_dirs` 并留 warning；全部目录都失败时整条容量读数报错（**不发 0**，0 会被读成磁盘空）。
- **采集计数同口径**：`kafka_broker_metrics` 的 `attempted_targets` 改用目标数
  （每 broker 一个 + 集群级），不再用 bootstrap 地址数 —— 否则 3 broker 的集群会报出
  `attempted=1 / succeeded=4`。
- **`[kafka]` 的遗留连通性字段不再拦启动**：`enabled` / `bootstrap_servers` /
  `security_protocol` / `sasl_*` / `username` / `password_file` / `tls_ca_file` 已不参与采集，
  仍然能加载、只在写了时做形式校验；启动时以 `event=KafkaProbeConfigIgnored` 点名被忽略的键。
  调优旋钮改为**始终**校验（原先 `enabled = false` 时 `max_groups = 0` 能静默通过）。
- **自探扫描移出 3s 主循环**：主循环只判断时机并投递快照（`kafka::request_scan`），
  读 `/proc` 与有界 TCP 探测都在探测线程上做。扫描带代号（epoch）：撤授权或又投递新扫描时，
  晚一步回来的旧结果会被丢弃 —— 否则撤销授权后一个迟到的扫描会把集群又加回去。
- **逐组告警按原因聚合**：大集群里「所有组都没权限 / 协调者都在迁移」以前会让一轮打 200 行
  （`KafkaProbeWarning` 闸门按内容变化判断，组集合一变就重打一屏）。现在同一种原因只占一行：
  单组保持原写法，多组写成 `N 个组（如 a, b, c…） DescribeGroups 失败：…`；
  `DescribeGroups 返回的组是 X` 也不再带上请求的组名（否则每组的错误文本都不同，聚合失效）。
- **分区级 `error_code` 不再静默丢**：`OffsetFetch` / `ListOffsets` 的分区级失败（无权限 /
  `NOT_LEADER` / 元数据过期）计入 warnings（「lag 会偏低」）——它们本来就只能表现为「lag 看起来正常」。
- VM 行 label 新增 `group` / `topic`（`wist-metrics::names::label` 同步登记）。

### 依赖

- `wist-metrics` 升到 `0.17`（新增 lag / state / usable_bytes 声明与 `GROUP` / `TOPIC`
  label 常量，并注册 `mysql_metrics` / `pg_metrics` / `doris_metrics` 三个域）。
  **发布顺序：先发 wist-metrics，再发 agentd** —— 否则 `find_metric_spec` 查不到声明，
  序列会被静默丢弃。

## [0.26.1-alpha] - 2026-11-06

### 修复

- **`system_host_info.host_ip` 会取到 Docker 网桥地址**（如 `172.19.0.1`）：原来按接口名
  字典序取第一个非回环 IPv4，`br-*` / `docker0` / `utun*` / `bridge*` 排在 `eth0` / `en0`
  前面，等于把「宿主在某个容器网络里的网关地址」当成了主机身份（每台装了 Docker 的机器
  都有相同的 `.1`，按它分组/排障会指错机器）。
  现在按「**平台到达这台主机用的源地址**」选：先用控制面 endpoint 做一次**零报文**的路由
  探测（UDP connect，不发包），拿不到就取默认路由口的地址，最后才回落字典序并跳过
  容器网桥 / veth / VPN / 虚拟化接口。

## [0.26.0-alpha] - 2026-11-06

### 新增

- **调查报告帧（` IVSREP: `）的信封新增 `command_id`**：报告走数据面、ack 走控制面，
  两边靠它 join；计算区证据服务也拿它当幂等键。正文里的 `command_id` 保留不变（网关按
  `body` 读报告），信封这份是给数据面的 —— WPL/OML 解不了正文里的 JSON，解了就会
  丢 `body` 原文。旧数据面忽略这个键；新数据面对旧 agentd 的帧回落事件 id。
- 依赖 `wist-contracts` **0.10.2**（信封字段定义）。
## [0.25.0-alpha] - 2026-11-05

### 新增（k8s 容器日志：身份与多行合并，issue #32）

- **`linux-container-stdout` 的帧带完整身份**：从日志路径还原 `namespace` / `pod_name` /
  `pod_uid` / `service`（容器名）/ `log_path`（软链接解析后的真实文件）与 `node_name`（本机），
  `container{name,image,id}` 与 Docker 侧同形（镜像需查运行时，查不到为空串）。
  不再只能看到一串 64 位十六进制；旧 spool / 旧帧无这些键，`None` 或空串。
- **新读法 `container_cri`**（契约侧词表同源）：按**应用自己的头部**（行首时间戳 /
  glog / `RuntimeLogger`）切记录，`at …` / `Caused by:` 等堆栈续行跟着整条走，
  空闲 1s 封口。CRI 的 `F` 只说“这一行写完了”，一次事务状态输出会被拆成
  几十条 `F` 行 —— 按它切会把 ERROR 堆栈只剩第一行。
  行首时间戳包括 `yyyy-mm-dd` 与 `yyyy/mm/dd`，所以 Go 标准库 / 无方括号的
  log4j / Python 也能起头（否则这些容器的行会被当成“没有头”被全部丢掉）。
- k8s + Docker（dockershim / cri-dockerd）节点上的 `{"log":…}` 仍是一行一条：
  不认它会把整台机器的容器日志当成“没有头”全部丢掉。
- **自观测新增 `HeadlessLinesDropped`**（`warn`，按签名去重）：多行读法下因“没有头”被丢掉的行数
  现在会以 `telemetry headless lines dropped … lines=N` 上报。以前这个数只活在界定器里，
  出事时（某容器的日志格式不在起始行表里）只能看到“没有数据”，看不到原因。

### 升级

- 依赖 `wist-contracts ≥ 0.10.1`（新信封字段 + 新读法）。旧网关不认识 `container_cri` 时
  按能力清单裁掉该来源，需要网关同版或更新。

## [0.24.0-alpha] - 2026-11-04

### 新增

- 主机指标新增身份序列 `system_host_info`（值恒为 1），带 `host_name` / `host_ip` / `os` /
  `arch` / `kernel`。这些字段随每批主机指标上送，VM 侧第一次能直接回答「这是哪台机器」，
  不再依赖读侧 join 注册表。
- `host_ip` 取**非回环 IPv4、按接口名排序的第一条**（与日志链路 `host_ip` 同一口径）；
  取不到就不写该 label，多网卡机器不会裂出多条 info 序列。
- 依赖 `wist-metrics 0.13.0` 新增的 label 常量（`HOST_NAME` / `HOST_IP` / `OS` / `ARCH` / `KERNEL`）。

### 为什么

注册表的机器画像只在管理面读时 join 才有（`wist-gateway/src/api/host_metrics.rs`），
数据面（Grafana / 告警 / 中心聚合）拿不到主机名与 IP；而 `os` / `arch` / 内核连注册表都没存。
不把这些值平铺到测量序列上是有意的：它们会变，平铺会让全部 `system_*` 在变化时断段。

## [0.23.4-alpha] - 2026-11-03

### 变更（内部：规范名收口）

- 自观测指标名与序列 label 键改为引用 `wist-metrics::names`（与网关 / 中心同一份常量），
  agentd 不再自己写字符串；依赖升到 `wist-metrics 0.10`。
- 新增两条**闭合断言**（都在 `samples.rs`）：
  - 产出的每个 `agent_*` 指标名必须属于 `names::agent::ALL_SELF_METRICS`；
  - VM 行 `metric` 对象里的每个 label 键必须属于 `names::label::ALL_LABELS`。
  新增一条「只存在于写侧」的名字/维度时，测试会先变红 —— 而不是上线后多出一堆没人读的序列。

无行为变化：上送的名字、label、单位与 0.23.3 一致。

## [0.23.3-alpha] - 2026-11-03

### 修复（label 机制 review 第二轮）

- **「值没变」不再算变更**：原先 `revision` 变了（管理员把同一个值再写一次）就报 `updated`
  并重写缓存，命令台账与日志里全是假变更。现在只比**生效值**。
- **未入网 / 未配控制面不再报失败**：那等于「没有可拉的东西」，报 `failed` 会让一台长期
  脱管的机器每 5 分钟一条告警。只有「配置齐全但请求失败」才是 `failed`。
- 缓存改为**每次成功拉取都落盘**（值没变也写）：它同时回答「上次成功拉取是哪一刻」，
  只在变更时写会让 `metrics-labels show` 的 `fetched_at` 停住，现场以为「根本没在拉」。

### 测试

- 新增：同值不同版本 → `unchanged`、未配置 → `unchanged` 且不写盘、HTTP 500 → `failed`。

## [0.23.2-alpha] - 2026-11-03

### 修复（label 机制专项 review）

- **选择类 label 不得覆盖身份 label**：`selection` 是 `#[serde(flatten)]` 的 map，
  键一旦与 `agent` / `instance` / `__name__` 重名，序列里会出现两个同名键、后者赢 ——
  等于一份（可本地改写的）缓存文件就能改写身份。现在贴标前按**键闭集**过滤，
  与身份重名的情况记一条 `MetricsSelectionLabelRejected` 事件；未登记的键一并丢弃（规范 §12.2）。
- 依赖 `wist-api 0.10.4`（新增 `validate_shape`，写路径逐键校验用）。

### 测试

- 新增 10 条用例：拉取/落盘/缓存不重写、整包拒收（值越界）、串台（回的是别的 agent）、
  旧网关 404、清空值、revision 回退但内容变了、未配置端点/身份、身份 label 不被覆盖、
  未登记键被丢弃、`uplink`/`credentials` 显式刷新可用、旧 `[metrics.labels]` 仍能解析。

## [0.23.1-alpha] - 2026-11-03

### 修复

- **发现 tick 不再重复读 `/proc/<pid>/cgroup`**：容器归属与 systemd 单元现在从**
  同一次读取**推出（两处各读一次会让每轮发现的 `/proc` 读取量翻倍）。
  顺带删掉已无调用方的 `process_container_id`。

## [0.23.0-alpha] - 2026-11-03

### 新增

- **事实摘要携带 `app` 推断的高置信度证据**（`service_units` / `container_names`）：
  - `service_units` 从进程的 `/proc/<pid>/cgroup` 里取 systemd 单元（**不 fork `systemctl`**），
    归一为小写、去掉 `.service`/`.socket`/`.timer` 后缀，**保留 `@实例`**
    （`kafka@broker-1` 里的 `broker` 是 `role` 推断的输入）。
  - `container_names` 取自容器探针已有的 `container.name`（k8s 下即 pod spec 的容器名）。
  - 两者都**进内容摘要**（`fact-v4`）：证据变了却不改摘要，会让指标永远带着旧用途，
    且没有任何一层能发现。升级后每台机器会强制重报一次。
  - 清单**有界**（各 ≤ 64 条，字典序截断）：一台跑几百个容器的机器不该把摘要顶成 MB 级。
- 依赖 `wist-contracts 0.10` / `wist-metrics 0.8` / `wist-validate 0.8`（同一批必须一起升）。

### 已知缺口

- macOS 的 launchd label 需要 `launchctl` 子进程，本阶段不采 → **macOS 上 `app` 留空**
  （符合规范：判不出就留空，`{app=""}` 可查）。

## [0.22.1-alpha] - 2026-11-03

### 修复

- `metrics-labels show` 不再在配置里根本没有 `[metrics.labels]` 时提示“该段已废弃”
  （只有真的写了这段才提示，否则每个默认安装都会看到一句无意义的说明）。

## [0.22.0-alpha] - 2026-11-03

### 新增

- **选择类 label 改由网关下发**：`env` / `cluster` / `app` / `role` … 不再来自本机配置。
  agentd 从 `POST /api/v1/agent/metrics-labels:poll` 拉取，缓存在
  `state/metrics/labels.json`；启动、每 5 分钟、手工刷新时更新。拿不到就沿用缓存，
  连缓存也没有 → 指标不带这些 label（不猜、不补默认值）。
- **`wist-agentd metrics-labels show | refresh | clear-cache`**：查看本机将贴哪些值、
  每键来源（`default` / `inferred` / `manual`），并可就地重拉 / 清缓存。
- **`wist-agentd refresh --all | --only <kinds>`**：一次强制拉取一组“知识 / 期望状态”
  （`facts` / `policies` / `work` / `metrics-labels` / `credentials` / `uplink`）。
  结果逐项记进命令台账（`work=unchanged policies=updated`）。`uplink` 只能显式点名 ——
  它直接决定“发不发、发到哪”。范围必须显式给，手滑敲一个 `refresh` 不会触发任何拉取。
- **`refresh` 命令 kind**：网关改完某台机器的 label 后可让它立刻重拉（下一次状态上报即送达）。

### 变更（兼容）

- **`agentd.toml` 的 `[metrics.labels]` 废弃**：仍可解析（旧配置必须还能启动），但**不再生效**，
  启动时告警一次。取值一律以网关为准 —— 本机配置文件不再是“谁能改标签”的旁路。
- 本机改选 label 的入口统一到网关管理面；`refresh --all` **不含** `uplink` 与 `credentials`。
- 依赖 `wist-api 0.10` / `wist-validate 0.7`。

## [0.21.2-alpha] - 2026-11-03

### 修复

- **Linux 制品恢复构建**：进程采集补上缺失的 `std::fs` 导入。该分支在 macOS 上被 `cfg` 掉，
  导致 0.20.0 起 Linux/musl 制品构建失败。
- **整数指标不再写成小数**：目标计数、上送失败累计这类整数指标（`*_i64` / `counter_i64`）
  在线上保持 JSON 整数（`2` 而不是 `2.0`）。避免下游丢掉类型信息，也避免超大计数器丢精度。

## [0.21.0] - 2026-11-03

### 变更（不兼容）

- **旧指标名停止上送**：不再产出 `system.memory.total`、`system.disk.usage`、
  `process.memory.rss_kb` 这类点分旧名，只保留规范名。旧看板需改用新名；
  旧名的历史曲线不再新增数据。
- 依赖 `wist-metrics 0.7`（注册表不再包含旧名）。

### 升级提示

- 新旧名不再并存，网关与 agentd 应在同一个版本窗口内升级。
- 未升级的旧版 agent 仍会上送旧名，可用
  `dev/verify-metrics-legacy-drop.py` 按 agent 找出它们。

## [0.20.1-alpha] - 2026-11-03

### 修复

- `agent_cpu_ratio` 在上送线一直缺失：本地导出与指标上送在同一 tick 内各取一次样本，
  第二次取数把差分窗口压到毫秒级而跳过。现在窗口不足时复用最近一次读数，不再重置基线。

## [0.20.0-alpha] - 2026-11-03

### 新增

- **agent 自身的指标**：`agent_cpu_ratio`（单核口径，窗口 = 相邻两批间隔）、`agent_cpu_cores`、
  `agent_memory_bytes`、`agent_admin_latency_seconds`、`agent_discovery_policy_version`、
  `agent_uplink_metrics_failed_total`。它们与主机指标走同一条上送链路，
  看机器负载时能同时看到「是不是 agent 自己吃掉了 CPU / 内存」。
- **macOS 磁盘 I/O**：上报整盘的读写累计字节（`system_disk_{read,written}_bytes_total`）；
  APFS 多卷按整盘去重，不会把 I/O 按卷数放大。
- **本地导出带上选择类 label**：`export/metrics.jsonl` 与上送线同构，
  `[metrics.labels]` 在离线文件里也能按集群 / 环境筛。

### 变更

- 指标运行时按采集域拆分为 `host` / `process` / `container`，对外指标与配置行为不变。

### 兼容性

- 旧配置可直接启动；自观测指标在平台拿不到读数时**不发**，不补 0。

## [0.19.0-alpha] - 2026-11-03

### 新增（指标数据规范 v1）

- **指标名与单位统一**：线上序列改用 `system_cpu_seconds_total`、
  `system_memory_total_bytes`、`system_filesystem_usage_ratio` 这类
  “`snake_case` + 单位后缀”的名字，字节一律用 `By`、时间用 `s`、比例用 0–1。
  双写期内旧名（`host.disk.system.usage_percent` 等）按旧单位同时上送，
  老看板不改也能看，新看板直接读新名。
- **主机容量与压力指标**：逐核逐 mode 的 CPU 累计时间、内存总量/可用/使用比例、
  磁盘按 `system` / `data` 角色分行、逐挂载点文件系统容量与 inodes。
- **`[metrics.labels]` 选择类 label**：`app` / `env` / `cluster` / `role` / `shard` /
  `tier` / `region` / `zone`（最多 6 对）。填一次就能用
  `{cluster="kafka-prod"}` 一次选出整个部署单元的机器，不用逐台拼 `agent`。
- **`agent_collect_targets{target_kind,outcome}`**：每批上报成功 / 失败 / 未采样
  （超出每域上限 3）的目标数，采样截断从数据侧可见。

### 变更

- **失败目标不再上送样本**：不补 0、不沿用上次读数；缺失比伪造更安全。
- **样本时间取采集完成时刻**：同一批次共用一个时间戳，不再用发送时刻。
- **进程/容器内存按字节归一**：页数、`ps` 的 KiB 都在采集侧换算成 `By`。

### 兼容性

- `wist-metrics` 依赖升到 `0.6`。旧配置可直接启动，`[metrics.labels]` 不写则不加选择类 label。

## [0.18.7-alpha] - 2026-11-01

### 变更（流量检测落点固定为 `/opt/suricata/logs/eve.json`）

- 设计文档与 `doctor` 示例路径统一到**自定义安装**位置 `/opt/suricata/logs/eve.json`
  （发行版包默认的 `/var/log/suricata` 不是现场形态）：采集只按这一条显式路径跟尾，
  部署契约（Suricata `eve-log.filename`、logrotate、目录权限）同步改到该目录。
- 采集接法只保留**网关派活**这一条；本机 `[[telemetry.logs.file_inputs]]` 自 0.18.5 起已废弃。
  `doctor` 不再把这份废弃配置当成采集目标（之前会对着一条根本不会被采的路径报 FAIL）。

### 测试（+6）

- 采集链路：授权工作采 `eve.json`、追平从已提交 offset 续读（本拍预算用尽即停）、
  长行被截断后仍继续读。
- tick 汇总：跨批聚合只报一次、只有 `read_lines` 才算「有进展」、截断行转为稳定失败。
- `doctor`：已废弃的本机输入不参与检查。

## [0.18.6-alpha] - 2026-11-01

### 修复（CI 日志验收脚本跟随 0.18.5 的废弃）

- `dev/verify-log-acceptance.sh` 不再依赖已废弃的 `[[telemetry.logs.file_inputs]]`：
  它现在把验收用的采集单元折算成 `state/work.json`（与现场同一条路径：网关派活 → 本机按
  最后已知工作继续采）。
- 授权采集一律 `tail`（不重放历史），而验收要求“启动时文件已在、一轮读完”：harness 在
  启动前把 fixture **清零**（路径/inode 不变，不算轮转也不报 missing）、启动后写回，
  对采集来说就是“同一文件新增了内容”。容器身份元数据 `config.v2.json` 不清零，
  否则 `name_in` / `name_not_in` 会在启动瞬间把容器当成“身份未知”。
- `WIST_ACCEPT_TICK_WAIT` 默认 7 → 10：多行题（`mysql_slow` / `postgres_csv`）的
  EOF 提交要再等一个 tick。`name_in` / `name_not_in` 两个 phase 改用各自独立的 fixture
  目录（共用一份会被第二个 phase 清掉）。

## [0.18.5-alpha] - 2026-11-01

### 变更（本机手工采集源废弃，采集只认网关派活）

- `[[telemetry.logs.file_inputs]]` / `file_inputs_file` **已废弃**：写在配置里也不会被采集。
  字段保留**只是为了让旧 `agentd.toml` 还能启动**（删字段会让带该段的配置直接起不来），
  启动时会打一条 `event=DeprecatedConfigIgnored` 提醒。
  理由：规模化部署不可能一台台手配路径，而网关按「采集面 + 平台单元」已经能把同几条路径
  派下来；两处都能配只会造成“配了、以为在采、实际没人管”。
- `init-config` 生成的配置模板**不再包含**该段的任何示例。
- 上报给网关的 `local_inputs` 恒为空（字段保留，旧网关照常解析）。

### 修复（遥测健康把“正在采”说成“没采”）

- `investigate telemetry-health` 的判据从本机 `file_inputs` 改成**本机实际生效的采集任务**
  （`state/work.json` 里 `standing[].tasks[]`，即网关派活折算出的 `work-*` 输入）。
  以前的版本在“网关派了 5 个面、机器正在采、本机没写 file_inputs”的机器上会报
  「没有配置任何日志输入 / agentd 不会采集任何主机日志」—— 结论正好反了。
- 没有工作快照（刚装 / 从没连上网关 / state 被删）时如实报 `unknown`，不再当“没采”。
- `diagnose` 的采集目标检查同样只看派活任务（不再拿已废弃的配置路径报假失败）。

### 升级提示

- 如果某台机器**只**靠本机 `file_inputs` 在采（网关没派活），升级后这些源会停 —— 需要去管理面
  给它派对应的采集面。单机 / 离线场景请改用网关工作授权。

## [0.18.4-alpha] - 2026-11-01

### 改进（调查一取走就能看见，不用等扫完）

- 取走调查命令时**先回一条阶段回报**（`outcome = accepted`，细节里带「最长 Ns」），
  扫描结束再回终态。管理面因此能把「等待认领」换成「调查中」——
  不配这套网关（< 0.34.3）时依旧只看到「等待认领」，不会报错。
- 网关在收到终态前会每 3s 重发同一条命令；重发时**补发**阶段回报（上一次丢了也能自愈），
  但不会起第二个扫描，也不会进台账。
- 本机命令行发起的调查不回阶段回报（没有对端在等）。

### 升级提示

- **网关必须先升（0.34.3+）**。旧网关会把 `accepted` 当终态落库：命令被提前收口，
  真正的结果 ack 到达时已无处可写。
- 依赖 `wist-api ≥ 0.9.5`（`command_outcome::ACCEPTED` 在那里定）。

## [0.18.3-alpha] - 2026-11-01

### 修复（磁盘调查把心跳停了两分钟）

- `investigate` 命令的扫描（`disk` 默认 120s）原先在守护进程**主循环里 `await`**：
  扫描期间 3s 心跳、命令认领、采集全都停摆。管理面上看起来是「等 Agent 认领」两分多钟，
  其实命令早被取走了，只是没有回执。
- 现在扫描在**独立任务**里跑：心跳照常、其它排队的命令照常被取走；扫描结束后由主循环统一
  收尾（回传 `IVSREP` + 回 ack），数据面 `seq` 仍然只由主循环分配（不会和日志/指标帧撞号）。
- 同一 `command_id` 在跑时，网关每次上报的重发不会再起第二个任务；不同题目可以并行。

### 升级提示

- 本版的 ack 仍然是**扫描结束后**才回：页面上「等待认领」的时长等于扫描时长（`disk` 默认 120s、
  封顶 300s），这是预期行为，不是命令丢失（`0.18.4` 起改成取走即回一条阶段回报）。
  日志里的 `event=CommandAccepted` / `event=CommandHandled` 之间就是这段扫描。

## [0.18.2-alpha] - 2026-10-31

### 修复（发版链路：macOS runner 镜像下线）

- CI 矩阵 `macos-14` → `macos-15`。GitHub 从 10 月起对 `macos-14` 做 brownout，
  **11-02 永久下线**；期间 job 一启动就被 `cancelled`（`runner_name` 为空），
  连带把 `Upload to COS` / `release` 变成 skipped。
- 因此 **0.18.1 从未产出制品**（GitHub Release 与 COS 都没有）。本版内容与它相同，只修了 CI，
  用于把 alpha 通道补发到位。

## [0.18.1-alpha] - 2026-10-31

### 修复（`telemetry-health` 复查）

- “源里有未读字节但一条都没提交”现在明确报成 **N 个源有未读数据**（WARN），
  不再落进“状态无法判定”的笼统标题 —— 前者是读到了没送出去，后者是不知道。
- `telemetry.pipeline` 的 `coverage` 把 “`seq.json` 不存在”也计入 `checked`：
  报告能看出这一节确实检查过，而不是没查。
- checkpoint 单文件读取上限 **16 MiB**（R2：有预算才有资格登记）；超过按 `unknown` 处理，
  不让异常大的状态文件把调查拖死或吃光内存。
- 没有 checkpoint 的源补一条处置提示（确认 agentd 在跑 / 路径可读 / 输入已生效）。

## [0.18.0-alpha] - 2026-10-31

### 新增（遥测健康：`telemetry-health` —— 我们瞎了多久）

- `investigate telemetry-health`：回答“配好的安全日志源还活着吗”，而不是“机器上有什么”。
  * `telemetry.sources`：每个配置输入的最近一次**提交**、源路径可读性、未读字节；
    静默 ≥ 15 分钟 WARN、≥ 24 小时 FAIL；没有 checkpoint / 读不到是 `unknown`（不是 `ok`）。
  * `telemetry.backlog`：每个输入的 spool 积压；到 `spool_max_bytes` 判 FAIL（运行时会把该输入 `pause`）。
  * `telemetry.pipeline`：输出闸门（待命态 `enabled=false` → WARN）与全局 `seq` 高水位的写入时间。
- 只读 agentd 自己的状态（checkpoint / spool / `seq.json`）：**不读日志正文**、不 exec、不连网络。
- 两平台都实现（判据不依赖 `/proc`），`capabilities` 会把它报上去。

### 新增（报告头的时间线锚点）

- `to_json` 与数据面 `IVSREP` 正文新增 `boot_id`（Linux 读 `/proc`）与 `boot_time`：
  调查报告要和采集流拼**同一次开机**的时间线；读不到就省略，不编一个数。
- 出口脱敏策略的顶层白名单同步登记这两个键。

### 文档 / 验收

- `dev/verify-investigate-security.sh` 增加 `telemetry-health` 三段（没有 checkpoint → `unknown`、
  近期提交 → `ok`、`boot_id` 存在），root 与非 root 两轮都跑。
- 设计文档新增 §11（数据来源、判定与边界）。

## [0.17.0-alpha] - 2026-10-31

### 新增（安全向调查：`accounts` / `persistence` / `exposure`，Linux）

- `investigate accounts`：谁能在本机登录、谁能提权 —— uid 0 别名、空口令、`NOPASSWD: ALL`、
  密钥符号链接与近 7 天新增、sshd 生效策略（含 `Include` 与 drop-in）。
- `investigate persistence`：重启后还有什么会自己起来 —— systemd 启用状态（不调 `systemctl`）、
  cron/at（标出“下载并执行”）、`ld.so.preload`、`rc.local`、`profile.d`，并汇总近 7 天新增。
  只在 `/etc/systemd/system` 里躺着、没被任何 `.wants` 拉起的单元会明确标成“未启用”。
- `investigate exposure`：谁在听、绑在哪（`0.0.0.0` / 具体地址 / 仅本机）。

三题**只出证据**；`exposure` 连判定都不做（`judged=false`）。先只支持 Linux，macOS 不会收到这三道题。

### 新增（报告契约：读不到不再等于正常）

- 新增 `unknown` 状态：非 root 读不到 `/etc/shadow` 时整节是“无法判定”，不会显示成 `[OK]`；
  `unknown` 不让退出码变非零。
- 每节带 `coverage`（读到 / 被拒 / 跳过），报告带 `limits`（能力边界）；终端输出也会打印这两项。
- 不做安全判定的题，结论只说“N 项证据”，不会输出“全部正常”。

### 新增（报告出口脱敏）

- “永不回传清单”变成可执行策略：口令哈希、私钥、连接串口令、云/平台 token、`authorized_keys`
  正文命中即整值替换为 `[redacted:<规则>]`，并有 CI 闸门防止回归。
- 新增 `dev/verify-investigate-security.sh`：Linux 上 root / 非 root 两轮验收，可经 OrbStack Docker 运行。

## [0.16.0-alpha] - 2026-10-31

### 修复（“最大的目录根本没找到” —— 三个真原因）

现场反馈：`/Users/example/devspace/rust` 是最大的目录，报告里完全没有它。
重查后确认是三个叠加的缺陷，不是“没扫完”一句话能交代的：

1. **体量用错了口径（最严重）**：用的是 `metadata.len()`（逻辑大小），不是盘上实际占用。
   稀疏文件（VM 磁盘镜像）的 `len()` 能是实际占用的几十倍 —— 现场实测：
   OrbStack 的一个镜像 `len()` = **927 GiB**，实际只占 **63 GiB**（而整盘才 926 GiB）。
   结果是报告凭空多出 800 多 GiB，并且把真正的目录（104 GiB）挤出榜单。
   现在统一用 `st_blocks * 512`（与 `du` 同口径），`disk.top_files` 同理。
2. **条目上限 200k 把预算锁死了**：实测 5.9s 就撞上限，`--max-seconds` 再大也**无效** ——
   而现场那台 macOS 的 `/Users` 有 **200 万条**、`~/devspace` 自己就 160 万条。
   现在条目上限提到 **3M**，由**时间**主导（默认 **120s**、上限 **300s**；扫完提前结束）。
3. **每个目录 1.4 KB 的内存成本**（旧实现一个目录存 3~4 份完整路径，200k 条 = 66 MB）
   是上一条解不开的直接原因。改成**目录 arena**（一份路径 + id 互指，~100B/目录）：
   同样 200k 条从 **66 MB → 28 MB**，扫描从 **3.9s → 2.1s**；现在 1.5M 条/30s 也能跑。

修完实测（同一条命令 `investigate disk --path /Users`，默认 120s）：

```
/Users/example                         377.5 GiB
/Users/example/Library                 105.6 GiB
/Users/example/devspace                 99.7 GiB   ← 之前根本不出现
/Users/example/devspace/rust            93.1 GiB   ← 用户指的那个
.../devspace/rust/x-topology/wist       73.6 GiB
```

其他随行：

- 重扫 hint 直接给 `--max-seconds 300`（旧值 60 秒对两百万条的目录依旧 “没扫完”，等于让人再失望一次）；
- 新增 `disk.scan` 的 `dirs_untracked=`（跟踪目录数封顶 80 万时的兜底计数，不为 0 就说明有体量没归到目录上）；
- 网关侧 `max_seconds` 夹紧同步改为 1..=300（旧值 30 会把 UI 的请求夹回去）。

### 测试（+2，共 37；lib 1000 全绿）

- `a_sparse_file_is_counted_by_its_allocated_size_not_its_length`：512 MiB 的空洞文件不能按 512 MiB 计；
- `the_incomplete_hint_gives_a_budget_that_can_actually_finish`：hint 必须给到上限预算。
- 受口径变化影响的 10 个旧用例改成“按 `disk_size()` 算期望值”（文件系统块大小相关的断言不再写死字节数）。

## [0.15.1-alpha] - 2026-10-31

### 修复（对 `load` 题做了 5 轮 review，找到 4 个真缺陷）

- **百分比的分母用了“想等多久”而不是“真实经过多久”**（最严重）：机器越忙 `sleep` 越容易超时，
  而那种机器恰好就是调查对象。用 `window` 当分母会把每个服务的 CPU **同时**算高，
  看起来像“整机负载高”，实际只是分母错了。现在计时从基准读完开始，用
  `Instant::elapsed()`；`load.sample` 同时报 `window=` 与 `elapsed=`。
- **`/proc/stat` 把 `guest` / `guest_nice` 算了两遍**：它们已经含在 `user` / `nice` 里，
  多加一遍会让分母虚高，`load.cpu` 的 user/system/iowait/idle 去向全部偏低
  （跑虚拟机的机器上尤其明显）。改为只加前 8 项。
- **服务名里带 `-pod` 的普通 unit 被误归成 k8s pod**：`mypod-worker.service` 会被写成
  `k8s:pod/worker.service`，于是下一条命令变成 `kubectl`。现在先确认 `kubepods` 前缀。
- **“有 cgroup 口径”被误报成“没有 cgroup 口径”**：精确值计数是在**截断后**数的，
  所以当排在前面的都是采样值时，正文会写“无 cgroup 口径：非 Linux，或没权限”。
  现在计数覆盖全量，并把三种情况分开说：有精确值 / 归属可用但读不到用量 / 非 Linux。
- 顺带：pod uid（UUID 带连字符）截断前先去掉 `-`，不再出现 `1a2b3c4d-5e6` 这种“像被截坏”的 ID；
  `/proc/<pid>/cgroup` 读取改为**每 pid 一次 + 总次数封顶**（`LabelCache`），
  大进程数机器上不会把一次调查拖成 IO 长跑；服务行的 CPU 做了非负夹紧。

### 测试（+11，共 46）

分母取真实 elapsed、`guest` 不双计、`-pod` 不误判、直接落在 pod cgroup 的进程、
标签缓存的“同 pid 只读一次”与“超预算退回可执行名”、无法命名的进程仍有着落、
精确计数覆盖全量、三种口径的文案区分、无任何服务时不能报“干净”、
进程节指向服务节。

## [0.15.0-alpha] - 2026-10-31

### 新增（`load` 题：从「哪个进程」到「哪个服务」）

上一版只给进程榜，而现场的答案经常不在单进程里：**nginx / gunicorn / JVM / 容器里的服务都是
多进程多 worker**，8 个 worker 各 12% 时，进程榜里谁都不显眼，服务合计却是一个核。
这与磁盘题“最大的文件不是根因，目录才是”是同一条道理。

- **`load.top_services`**：按**服务**聚合 CPU/RSS（多 worker 已加总），与 `disk.largest_dirs` 同构；
  判据放在服务层：≥1 核 → WARN，≥3 核 → FAIL。每行给出「N 个进程 / 占整机 X% / RSS」。
- **服务归属**：Linux 读 `/proc/<pid>/cgroup` —— `system.slice/xxx.service`、
  `docker-<id>.scope`、`kubepods…/pod<uid>`、`session-N.scope`；容器/pod 只给 12 位前缀
  （`docker ps --filter id=<前缀>` 能用）。其它平台按可执行名聚合，并在正文**注明是下界**
  （同一服务的多个可执行文件会被拆开，例如 Firefox 的 plugin-container / GPU Helper）。
- **精确累计**（Linux）：读 cgroup `cpu.stat` 的 `usage_usec` 两次差值，得到**不依赖进程采样**的
  每服务 CPU，包含窗口内起落的进程；这种服务在表里以 `进程数 = 0` 出现，备注写「窗口内已退出」。
  读不到就退回“进程采样加总”，正文标注精确值与采样值的数量。
- **采样窗口 1s～3s**（`--max-seconds` 拉长到 3s，默认 3s）：1s 里周期性批处理/GC 的尖峰经常
  刚好躲过，多等 2s 是值得的。
- **CPU 压力（PSI）**：Linux 读 `/proc/pressure/cpu`，在 `load.summary` 里给出 some/full avg10；
  some ≥30% 时提示“有任务在排队等 CPU，光看平均利用率会低估饱和程度”。
- `load.summary` 的 hint 改为「先看服务 → 再看进程 → 再谈扩容」；`load.sample` 增报
  `services / exact / psi_cpu`。

### 测试（+12，共 35）

`build_services`（8 个 worker 加成 96%、精确值优先、窗口内起落的服务、排序与截断）、
服务阈值（1 核 WARN / 3 核 FAIL）、exe 归属的「下界」声明、每类服务的下一条命令、
`/proc/*/cgroup` 的 v1/v2 解析、cgroup 路径 → 服务名（unit/docker/cri/k8s/session/无法识别）、
`usage_usec` 差值 → 核数、采样窗口夹紧、PSI CPU 行。

## [0.14.1-alpha] - 2026-10-31

### 修复（`load` 题的两处诚实性）

- **非 Linux 的 D 状态要标注不确定性**：macOS 上进程状态来自平台 API，不可中断睡眠
  可能映射不上 —— 0 个不等于「没有」。行备注改成「本平台的状态映射可能不全：0 个 ≠ 没有」
  （Linux 保持空备注，那里的 `D` 是真读到的）。
- **agent 自占的合计与行数对齐**：合计算的是**全量**，行却只来自 CPU 前 N；
  现在会补一行「其余 N 个 agent 进程（CPU 没进前 N，已计入合计）」，
  不会再出现「3 个进程」配 1 行。

## [0.14.0-alpha] - 2026-10-31

### 新增（负载调查：`investigate load`）

`diagnose` 说「它自己为什么不对」，`disk` 说「盘被谁占了」，这一题回答**「负载高了，谁在吃 CPU / 内存 / IO」**。
七节，判据是**每核负载**（负载不分平台都只是 runnable + uninterruptible 的**数量**，
`load 8` 在 32 核上是闲的、在 4 核上已经过载）：

- **`load.summary`**：1/5/15 分钟负载 + 核数 + 每核负载 + 运行队列（Linux）；
  每核 ≥1.0 → WARN，≥2.0 → FAIL。
- **`load.cpu`**：总体与每核占用（只列忙的核）；Linux 额外给 user/system/iowait/idle 去向。
  总体 ≥85%/≥95% 分档，**单个核打满也算 WARN**——那是“负载不高但服务慢”最常见的形态（
  单线程瓶颈，hint 直接说“加核没用”）。
- **`load.top_processes`**：按 CPU 排的进程（pid + 名称 + RSS + 状态 + 运行时长）。
  **不放 argv**（里面有密码/令牌），要看请对着 pid 自己 `ps`。
- **`load.memory`**：物理内存与 swap；内存 ≥85%/≥95% 分档，swap ≥50% → WARN（已在换页）。
  macOS 上 sysinfo 带不到 swap 总量时写「读不到」，**不**写成「未启用」（那是没证据的断言）。
- **`load.io`**：iowait（Linux，`/proc/stat` 两次采样增量）、PSI io `some/full`（有才报）、
  以及**不可中断睡眠（D 状态）进程数**。**负载高而 CPU 闲**时这一节就是结论：hint 把下一步
  指向 `investigate disk`（是谁在写），而不是扩容 CPU。
- **`load.agent_processes`**：先排除「是不是我们自己」（agentd / exec / upgrader 的 CPU 与 RSS）。
- **`load.sample`**：采样窗口、进程数、平台能力（有没有 iowait/PSI）；进程数为 0 或窗口过短时
  判 WARN——「没采到」绝不能长成「一切正常」。

采样是有界的：两次刷新之间 300ms～1s（`--max-seconds` 可拉长，上限 1s），
只读、不调外部命令、不跟随任何链接；进程列表按 `--top` 截断。

`load` 与 `disk` 共用同一套入口：`wist-agentd investigate load`、网关一次性命令
（`params.topic = "load"`）、状态上报的 `investigation_capabilities` 自动多一项。

## [0.13.1-alpha] - 2026-10-31

### 修复（“没出现”有三种，不能混成一种）

对 0.13.0 的实现做了 5 轮 review，找到同一类错误的另外两个变体 —— 都是「目录不出现 → 被当成它不存在」：

- **整目录读不了的一级目录不再消失**（权限，如 macOS 的 `.Spotlight-V100` /
  `.DocumentRevisions-V100` / `.fseventsd`）：以前它们不贡献字节，就从 `disk.top_dirs` 里整条
  不见了，看起来像“本机只有这几个目录”。现在：
  - 新增 `unreadable_dirs`（整个目录打不开的一级目录），`disk.top_dirs` 里给它们补一行，
    值写 `—`（**不是 `0 B`**），备注「读不了（需要 root），这里不是 0」；
  - `disk.largest_dirs` / `disk.top_dirs` / `disk.unattributed` 的正文会写
    「**N 个一级目录读不了**（…）—— 它们一个字节也没计入，需 root」；
  - `disk.scan` 的正文多一项 `unreadable_top_dirs=N`，hint 点名具体目录。
- **`--depth` 到顶不再静默**：深度到顶的目录里的内容**不会被计入**，但以前 `truncated=false`，
  那些数字会被当成完整值。现在计数器 `depth_limited`：`disk.scan` 正文多一项
  `depth_limited=N`，标题写成「扫描完成（部分目录深度到顶）」，hint 说明
  「体量/占比都是下界，要更全就把 `--depth` 加大」。
  （不把状态刷成 WARN：默认 `depth=16` 几乎每台机器都有到顶目录，那会让 WARN 变成噪声。）
- **“读不了”不再说成“没有”**：扫描根读不了、或目录全读不了时，`disk.top_dirs` /
  `disk.largest_dirs` 的标题从「没有子目录（只有文件）」改成「读不了（权限）」，正文引导 `sudo`。
- 「没扫完」的文案统一为「表里是已扫到的下界，实际更大」（原文案“它们实际只会更大”缺主语）。

### 测试（+9）

`src/investigate_disk.rs`：

- `resuming_a_cursor_never_counts_a_file_twice`：预算被切成 5+ 片时，字节数必须等于
  `文件数 × 单文件大小`（守住可续游标不重读）；
- `a_scan_with_enough_budget_reports_nothing_unfinished`：反例守卫，别让「没扫完」变成常驻噪音；
- `walk_counts_directories_it_stopped_descending_at_the_depth_cap`：`depth_limited` 必须有值，
  且深度外的体量不能凭空出现；
- `walk_names_a_top_level_directory_it_cannot_open`（unix，root 下跳过）：`chmod 000` 的一级
  目录必须进 `unreadable_dirs`，且不能把其它目录的扫描带崩；
- `top_dirs_renders_an_unreadable_directory_instead_of_dropping_it`：读不了的目录必须有行、
  备注写读不了；
- `unfinished_and_unreadable_directories_are_reported_apart`：两种处置（重扫 vs 要 root）分开说；
- `the_incomplete_hint_lists_a_bounded_number_of_rescan_commands`：hint 最多列
  `INCOMPLETE_DIRS_SHOWN` 条命令，总数在正文里说；
- `the_scan_section_says_when_depth_stopped_the_walk`：`depth_limited` 进正文 + 标题 + hint；
- `unattributed_points_at_the_directories_it_could_not_read`：差量解释里点名读不了的目录。

实测（926 GiB 的 macOS）：默认参数下 `disk.top_dirs` 现在写
「共 18 个一级目录」，4 个没扫完 + 3 个读不了全部点名；`disk.scan` 带
`incomplete_top_dirs=4 unreadable_top_dirs=3 depth_limited=41`。

### 兼容性

报告 schema 仍为 `wist.investigation.disk/v1`（只增字段与文案）；网关/web 无需变更。

## [0.13.0-alpha] - 2026-10-31

### 修复（磁盘调查：先「一级目录列全」，再均匀花预算）

现场报告（926 GiB 的 macOS）暴露的问题：`/Applications` 有 14 万条，深度优先一路走到底
把 200k 条目上限吃干，同级的 `/Users`（真正占了 200 GiB，`~/.Trash` 就 151 GiB）连名字都
没进报告，`disk.top_dirs` 只写了「共 3 个一级目录」——**看起来像扫全了，答案却不在表里**。

- **预算改成「一级目录轮流分配」**：先用极小代价枚举根下一级目录全集（这一层不计预算），
  再让各一级目录各持一个**可续游标**轮流花剩余预算（每轮每目录最多 4096 条），
  先扫完的目录会把额度让出来。巨型目录不再能把同级目录饿死。
- **`disk.top_dirs` 的「共 N 个一级目录」现在总是真的**（取枚举全量，不再是被截断后的条数）。
- **没扫完的一级目录点名**：报告新增 `incomplete_dirs`（路径 + 已扫到的字节，按体量降序），
  `disk.top_dirs` / `disk.largest_dirs` / `disk.unattributed` 都会写「N 个一级目录没扫完（/Users、…），
  它们实际只会更大」，对应的行标注 `没扫完，实际更大`。
- **每条「没扫完」都配一条可直接复制的重扫命令**
  （`wist-agentd investigate disk --path <目录> --max-seconds 60`）。
  「没扫完」不是免责声明，而是**下一步该跑什么**。
- **时限按条目复查**（每 512 条）：只在目录边界查，一个巨型目录会一路超时跑下去。
- **平台化的大头提示**：磁盘紧张时按平台给出常见元凶 ——
  macOS：`~/.Trash`、`~/Library/Caches`、`~/Library/Containers`、`~/Library/Developer`、`/private/var/folders`；
  Linux：`/var/log`、`/var/lib/docker`、`/var/lib/containerd`、`/var/cache`、`/home/*/.cache`。
- `disk.scan` 的正文多一项 `incomplete_top_dirs=N`，hint 改为引导「单独扫某个目录」
  （`--depth` 不再是瓶颈，条目/时长才是）。

实测（同一台机器）：默认参数下归因从 25 GiB 提升到 ~83 GiB，且指向的目录是对的；
按提示单独扫 `/Users`（30s）后，`~/.Trash` 151.9 GiB（占扫描总量 70.2%）立刻成为热点。

### 兼容性

报告 schema 仍为 `wist.investigation.disk/v1`（本次只增字段与文案，不改结构）；
网关/web 无需变更。

## [0.12.0-alpha] - 2026-10-30

### 新增（磁盘调查：先找「哪个目录」，再找文件）

- **`disk.largest_dirs`**：**递归累计**最大的目录（任意深度）+ **热点下钻链**。
  为什么：**最大的文件不一定是根因**。现场最常见的是「一堆中小文件堆在一个深层目录里」
  （容器层、会话目录、百万小文件写满 inode），单个文件都不大，一级目录只会告诉你“/var 很大”。
  - 自底向上累计（`du` 的做法）：每个文件把字节加到所有祖先目录，硬链接按 inode **只算一次**；
  - 逐层下钻（`du -h --max-depth=1 | sort -h | tail -1` 重复做）：每层选占父级 ≥60% 的子目录，
    直到不再集中 —— 得到 `热点路径：/ → /var (100%) → /var/lib (78.9%) → … → /app`；
  - 同体量的祖先目录不进列表（只会把同一串数字重复四遍）；链末端主要由某个文件撑时直接点名。
- **`disk.unattributed`**：`df` 已用 − 扫描合计的**差量**摊到明面上（扫描根就是挂载点时才报）。
  Linux 下顺带扫 `/proc/<pid>/fd`，给出「已删除但仍被打开」的文件数与合计
  （`df` 满而 `du` 找不到的头号原因）；非 Linux 只给方向提示。
- ack 摘要的“证据节”改为优先取 `disk.largest_dirs`（目录才是根因，文件是落地动作）。

## [0.11.0-alpha] - 2026-10-30

### 新增（一次性调查：磁盘满了，到底是哪几大文件）

- **`wist-agentd investigate [disk]`**：只读、有界的一次性调查，给**证据表**而不是红绿检查。
  磁盘题固定五节：文件系统占用（含 **inode**）→ 一级目录合计 → 最大的文件 → **agent 自己占多少**
  → 扫描完成度。有 FAIL 退出码非零（与 `diagnose` 同一条门禁语义）。
  - 默认扫描根 = 占用率最高的文件系统挂载点（数据盘先报警时不用手写 `--path`）；
  - 选项：`--path` / `--top` / `--min-size` / `--depth` / `--max-seconds` / `--json`；
  - 扫描**不跟随符号链接、不跨文件系统**，条目 200k / 时长 5s / 深度 16 三重上限；
    触顶如实标 `truncated`，「最大的文件」不会被当成本机全部真相；
  - 不需要守护进程在跑、读不到配置也能用（只少一节 `disk.agent_dirs`）。
- **网关一次性命令 `kind = investigate`**：搭在既有的命令通道上（`AgentStatusAck.commands` →
  `command_acks`）。执行完 ack 回结论摘要；**完整报告走数据面回传**：新增 ` IVSREP: ` 帧
  （与 `LOGREC`/`METRICS`/`OBSFACT`/`DSNAP` 同一套信封与 `seq` 空间），正文带 `command_id`
  （数据面报告与控制面 ack 的唯一关联键）与 `report_schema`（`wist.investigation.<topic>/v1`）。
  `outcome` 只表达「调查做成了没有」（磁盘紧张是结论，不是命令失败）；回传失败不改 outcome，
  只写在 `detail` 里。`params` 为 JSON：`{topic, path, top, min_size, depth, max_seconds}`，
  宽容解析、夹紧区间；**题目不认识就回 `failed`**，不猜一个题目去扫盘。
- 回传的几条规矩：只有 `kind = tcp` 能承载（待命也发 —— 调查是诊断元数据，不是主机内容）；
  单帧上限 64 KiB，超了**逐级退化**（去 `rows` → 去 `hint` + 截 `detail`，结论始终保留），
  **不发半条 JSON**；不重试、不进 spool（证据迟到就没意义）；本地另留一份 `state/investigations/<topic>.json`。
- ack 的 `detail` 摘要**不绑定题目**：优先取 `*.top_files`，其次 `*.top_dirs`，再退到第一个带证据表的节。
  写死 `disk.top_files` 会让新增第二道题时摘要静默只剩结论、没有任何证据（而且不会报错）。
- 设计取舍见 [`docs/design/agentd-investigation.md`](docs/design/agentd-investigation.md)；
  调查面的词表与网关授权见跨仓
  [`investigation-surfaces.md`](https://github.com/dayu-sec/wist-design/blob/main/doc/design/center/investigation-surfaces.md)。
- ⚠ **升级顺序：网关先于 agentd**。`AgentStatusReport` 是 `deny_unknown_fields` 的，0.11.0 起每次
  状态上报都带 `investigation_capabilities` —— 发给 0.26.x 网关会被整条拒掉（agent 看上去会“掉线”）。
  `compat.json` 的 `requires.wist-gateway` 因此从 `>=0.26.0` 提到 **`>=0.27.0`**；
  旧 agentd 在 0.27 网关上照常工作，只是调查菜单一直置灰。

### 新增（采集追平：让 agentd 跟得上高吞吐日志源）

- **`[telemetry.logs] catchup_slice_ms`（默认 400）/ `catchup_budget_ms`（默认 1800）**：
  一轮 tick 里对同一条输入**反复读多批**，直到追平或时间片用完；任一为 `0` = 关闭（回到
  「每 tick 一批」）。
  - 为什么：`max_lines_per_tick` / `max_read_bytes_per_tick` 只是**一批**的上限，而主循环 3s 一拍 ——
    单输入上限就是 `4096 行 / 3s ≈ 1365 行/秒`。Suricata 的 `eve.json`、高频应用日志会因此
    永远滞后：checkpoint 追不上文件尾，spool 涨满后 `pause`（「采了但一直在滞后」比采不到更难查）。
  - 每条输入一个**让位粒度**（片），整轮另有一个**硬预算**（3s 拍的 60%）= 采集段不能吃掉整拍。
  - 追的判据是「本批**读到了行**」而不是「产出记录」：多行折叠 / `drop_if_contains` /
    未封口块都会让记录数为 0，但文件确实在前进。
- **超长行截断进自观测**：`telemetry line truncated input_id=… path=… detail=… magnitude=lines=N`
  （`warn`，按签名去重）。对 JSON Lines（如 `eve.json`）截断 = 产出一条下游永远解析不了的记录，
  必须能在源头看见，否则「下游为什么有坏 JSON」查不到。

### 新增（诊断：采集输入能不能读）

- **`diagnose` 新增 `telemetry.inputs`**：逐个检查本机配置 + 已生效工作折算出的日志目标，
  只读不采：显式单文件真开一次（不读内容），glob / 目录只看**固定前缀目录**；
  匹配为空**不算失败**（运行时也不把“没匹配”当错误）。采集未运行（待命 / standalone）
  时报「待启用」，不制造假失败。
  为什么：路径写错 / 权限不足 / 被采程序没启动，现象全是「平台上看不到数据」，
  而以前的 diagnose **完全不看输入**，现场只能猜。

### 变更（内部）

- `ProcessOutcome.read_lines`：本批真正读进来的行数，追平循环的唯一进度信号
  （不能用 `records_processed`：多行折叠 / 噪音丢弃 / 未封口块下它会是 0）。
- tick 内的失败/计数改为**每条输入聚合后拍末只报一次**：追平会让同一输入一拍跑多批，
  每批各推一条会让同一个问题一拍打 N 次，毁掉既有的按签名去重。

- 文件系统枚举收敛到 `telemetry::metrics::runtime::local_filesystems`：指标 `host.filesystem.*`
  与 `investigate disk` **共用同一套过滤与去重规则**（bind mount / APFS 辅助卷不会两处口径不一）。
- `doctor::Status` 增加 `Ord`（`Ok < Warn < Fail`），调查复用同一套状态词表，不再另起一套。

### 升级注意

- 新增的 `investigate` 命令 kind 对旧 agentd **不兼容是有意的**：本机 CLI 新能力需要升级二进制；
  网关下发调查要求 agentd ≥ 0.11.0（旧版本会回 `unsupported`，不会静默）。其余行为不变。
- 数据面（warp-parse）需要新增 `IVSREP:` 的 WPL/OML 与 sink 分组（`business.d/agent_ivsrep.toml`）
  才能把报告入库；在那之前记录会落兑底 sink `gateway-logs`（可见但错位，不会丢）。
  **顺序建议：先发数据面规则包，再开网关侧调查入口**（agentd 先升也不会有副作用：没下发过
  `investigate` 命令就不会发帧）。

## [0.10.3-alpha] - 2026-10-29

### 变更（发版带上升级兼容声明）

- 新增仓根 `compat.json`：`requires: { "wist-gateway": ">=0.26.0" }`，**故意不给**
  `compat_mode` / `coexists_with` —— 旧网关的 `deny_unknown_fields` 会拒收新 agentd 的上报，
  混合态真的不行，就该硬拦，把“先升网关”这个顺序钉住。
- `dev/package-agentd.sh` 与发布流水线都会把它打进包内（仓根缺件则拒绝发布）。

## [0.10.2-alpha] - 2026-10-28

### 修复（上送不再产生截断帧）

- 数据面（wparse）不再收到「半条 JSON 帧」：agentd 写停住时会把已经写到线上的那条记录**补完再断连接**，
  而不是直接断开——现象就是 miss 里出现 `{"schema":"v1",...` 这类截断报文（issue #34）。
- 上送变慢不再被误判成链路坏了（超时看的是「一段时间里没有任何进展」，不是「整次写超过 5 秒」）；
  「对端一直滴数据」也拖不住 agent 的主循环。

## [0.10.1-alpha] - 2026-10-27

### 修复（macOS 上的存储健康）

- `smartctl` 导出器不再写死 `/usr/sbin/smartctl`：按顺序探测
  `/usr/sbin` → `/opt/homebrew/sbin`（Apple Silicon）→ `/usr/local/sbin`（Intel），取第一个**可执行**的。
  三个都没有时仍保留第一个候选，由既有的「工具缺失」预检如实上报（不静默）。
- 与知识库 0.7.0 配套：macOS 开发机（MacDev）的 StorageHealth 面现在能真的跑起来。

## [0.10.0-alpha] - 2026-10-27

### 新增（日志源动态定位：库装在 `/data/db/...` 也能采到）

- **本机推导数据库日志目录**：从进程证据（`-D` / `PGDATA` / `--log-error` / `my.cnf` /
  `redis.conf` / `mongod.conf` / 正在打开的日志文件）推出 PostgreSQL、MySQL、Redis、MongoDB
  的日志目录，作为**候选**随事实摘要同拍上报（`POST /api/v1/agent/log-sources`）。
  采不采仍由网关判定，agent 不自作主张。
- **容器里的实例**：容器视角的路径经 `/proc/<pid>/root` + `realpath` 变成**宿主可见**路径；
  命名卷、可写层、bind mount 三种形态都能定位。
- **多实例**：同一机器上 5432 / 5433 两个实例各自一条（按端口作身份，重启不丢）。
- **受限搜索（L3，默认关）**：前几层证据都落不了地时，在**控制面下发**的 roots 下有界查找
  （标记：`PG_VERSION` / `ibdata1` / `dump.rdb` / `WiredTiger` 或日志文件名）。
  上限：roots ≤ 8、深度 ≤ 4、2000 条目、总时长 2s；不跟随符号链接；只读目录名，不读文件内容。
- **`agentd diagnose` 新增 `discovery.log_sources`**：现场跑一次解析（与守护进程同一条路），
  直接报「看到了几个实例、定位到几个、当前搜索范围」，专治「我配了 `-D`，为什么页面上没变」。

### 变更（配置）

- `[discovery]` 新增 `source_resolve`（默认开：只读 `/proc`，常数成本）。
- **搜索范围不在本机配置里**：由网关下发（知识库 `search_roots` ∩ `allowed_source_roots`），
  落 `state/source_search_policy.json`（重启后仍生效）；拿不到就不搜索。主机侧改不了范围。

### 升级注意

- 需要的网关端点（`/api/v1/agent/log-sources`、`/source-search-policy:poll`）需要
  **网关 ≥ 0.23.0-alpha**；旧网关下这两个能力静默不可用，**其它行为不变**（404 不告警）。

## [0.9.13-alpha] - 2026-10-26

### 修复（探针：看不到 ≠ 不存在）

- 路径探测从**两态**改成**三态**：存在 / 确认不存在（`NotFound`）/ **探不了**（权限、IO 等）。
  以前 `Path::exists()` 把所有错误压成 `false`，于是「没权限」会伪装成「没有这个目录」——
  网关只能报「本机没有」，人就会去改采集配置而不是查权限。
- 探不了的路径**不再计入「已探过」**：网关据此给出「无法判定」（要查权限 / 再探一次），
  而不是「确认没有」。原始错误（`permission denied` 等）会带到回传里。

### 新增（配合网关的采集预检）

- 识别命令 `refresh_facts` 的 `params` = `{"scope":"paths","paths":[…]}`：
  只探这几条路径并回传到 `POST /api/v1/agent/collection-preflight`，**不做整轮重采**
  （探十几条路径是纯读、毫秒级，所以不受重采的 60s 节流限制）。
- 不认这个 `params` 的旧网关不受影响（它们不会发）；旧 agentd 收到也不受影响（忽略 params，
  退化成整轮重采，结论照样出得来）。
- 回传失败（网关不可达 / 未入网）会**大声失败**：命令记 `failed` + 原因，不静默成功。

## [0.9.12-alpha] - 2026-10-26

### 新增（通用的一次性命令通道）

- **统一入口**：网关下发的命令（状态回执 `AgentStatusAck.commands`）与本机 `refresh-facts` CLI
  共用一份**命令台账**（`state/command_history.json`）和一条执行路径。新增一种命令只需加一个
  `kind` 分支，不再新增通道 / 去重 / 结果格式。
- 每条命令带 `command_id`：已处理过的（网关重发、重启后重发）只补结果，不再执行；结果在下一次
  状态上报的 `command_acks` 里回传（`succeeded` / `failed` / `no_uplink` / `throttled` / `stale` /
  `unsupported`），上报成功才清。
- 首个命令 `refresh_facts`：强制拉一次发现策略 → **全量重采**所有探针 → **绕过事实摘要的 5 分钟
  节流**立即上报。本机入口 `wist-agentd refresh-facts`（`--wait <secs>` / `--no-wait`）。
- 单台最小间隔 60s（`WIST_AGENTD_FACT_REFRESH_SECS` 可覆盖）；命令超过 10 分钟才拿到则判 `stale`。
- 本机请求文件是**单槽**的：已有一条未被拾取的请求时，新的 `refresh-facts` 不覆盖它，
  而是等**先到的那条**的台账结果（覆盖会丢掉前一条的 `command_id`，等它的人会白白超时）。
- 按需全量重采时，**单个探针失败沿用上次成功输出**（并在 detail 里列出失败项），避免紧接着的重报把
  「没采到」写成「采到了空的」；同时修正全量刷新后 `last_run_at` 被写成 `None`、导致下一轮又全刷一遍的问题。
- 日志：`CommandAccepted` / `CommandHandled` / `CommandDuplicate` / `FactRefreshCompleted`；
  请求/台账读不出或写不回时另有 `CommandRequestUnreadable` / `CommandHistoryUnreadable` /
  `CommandHistoryStoreFailed`（都是 warn，不影响下一轮）。

### 升级提示（命令通道）

- 依赖 `wist-api` 的 `AgentCommand` / `AgentCommandAck`（`AgentStatusAck.commands` /
  `AgentStatusReport.command_acks`）。**网关必须先升级**：旧网关的 `AgentStatusReport` 是
  `deny_unknown_fields`，收到带 `command_acks` 的报文会整份 400。没有结果时 agentd 不发该字段，
  所以本机 `refresh-facts` 这条路径可以先上。

### 变更（原文快照默认开启，默认 1 小时一帧）

- `[discovery] snapshot_uplink_enabled` 默认从 **关** 改为 **开**：资产清单（进程 / 端口 / 容器明细）
  只有原文快照里有，默认关等于中心看不到资产。**升级后旧配置（没有这个键）会开始上报**；
  显式写了 `false` 的保持不变。
- `snapshot_uplink_interval_seconds` 默认从 `300` 改为 `3600`（1 小时）。实测一台 117 资源的机器
  一帧约 114 KB：1 小时一帧 ≈ 2.7 MB/天，5 分钟一帧 ≈ 33 MB/天。
  周期是**本机配置**，不同机器可以不同（关键主机 300~900，容器密集的 1800~3600）；低于 60s 仍夹到 60s。
- 新建配置模板直接写出这两项（而不是注释掉），让「发不发、多久发」一眼可见。

### 新增（可观测性：不再「静默不发」）

- **周期改由控制面下发**（`agent/discovery-snapshot:poll`，管理面 web 按机器设）：
  优先级 **单机覆盖 > 全局设置 > 本机 `[discovery]`**。网关没有设置时回 `204`，继续用本机配置 ——
  本机配置仍是离线 / 旧网关 / 未入网时唯一的来源。旧网关没有这个端点（404）同样静默回落，
  不会每 30s 刷一行 failed。
- 网关**撤销**设置时会把已下发的值清掉并回落本机配置（否则会一直沿用旧周期）。
- 启动行 `event=DiscoverySnapshotUplinkConfigured ... source=local_config` 说明本机值；
  控制面值到达/变化时另打 `event=DiscoverySnapshotPolicyApplied/ Cleared`。

- 启动时打一行 `event=DiscoverySnapshotUplinkConfigured enabled=... interval_seconds=...`：
  关闭时明说关闭及后果。此前「配置里没有这个键 → 默认关」在日志里**一行都没有**，
  现场表现为「采集一切正常、数据面一帧都没有」。
- `diagnose` 新增 `discovery.snapshot_uplink` 检查，四种状态都报：
  已关闭（warn，附开启方法）/ 已开启但输出不是已启用的 tcp（warn，说明开关开了也不发）/ 已生效（ok，
  报实际周期与 `source`）。来源是 `control_plane` 时提示会**明确说改本机 toml 无效**。
  此前诊断里**没有任何发现/快照项**，所以故障时它报「全部正常」。

### 备注

- 失败语义不变：到点就发，失败只 warn 一行，等下一个整周期（不做秒级重试，也不堆积 spool）。
- 数据面 `agent-dsnap.jsonl` 仍无内置轮转：默认 1 小时后写入量降为原来的 1/12，
  但长期运行仍需按大小/天轮转（数据面侧配置，不在本仓）。

## [0.9.11-alpha] - 2026-10-25

### 变更（容器采集默认开启）

- 容器发现从「按需打开」改为**默认开启**：Linux 上会采集运行时里的容器，以及每个进程
  属于哪个容器。升级后不用改配置就生效，容器资产不会再因为少一行配置而缺一层。
- **老配置自动迁移**：早期版本生成的配置把 `container_enabled` 写死为 `false`。
  只要这份配置还带着旧模板的说明行（说明这一段没人动过），升级后首次启动会自动改写为
  `true`，并在日志里留一条 warn；手写过 `false` 的配置不动 —— 那是明确的选择。
- 确实不需要容器的部署，显式写 `container_enabled = false`。
- 非 root 运行的 agent 读不到运行时目录（`/run/containerd`）时不再让探针失败：
  只是看不到容器，不应该把探针健康度永久标红。

### 说明

- 需要 `service install` 换二进制并重启守护进程后才生效。容器只会在 Linux 上出现；
  macOS 的容器跑在虚拟机里，宿主看不到归属。

## [0.9.10-alpha] - 2026-10-25

### 新增（进程标注所属容器）

- 采集到的进程会带上「它跑在哪个容器里」。中心侧据此把进程归到对应容器下 ——
  以前只有正在监听端口的进程能被归位，批处理任务、sidecar 这类不监听端口的进程
  只能游离在外。
- 只对宿主上能观察到的容器生效。macOS 的容器跑在虚拟机里，宿主看不到归属，
  这类进程不带该信息（不会写成空值）。

### 说明

- 需要 `service install` 换二进制并重启守护进程后才生效。

## [0.9.9-alpha] - 2026-10-25

### 新增（macOS 监听端口采集）

- **macOS 上也能知道「这台机器对谁开了什么口」了**。endpoint probe 之前只在 Linux 有实现，
  macOS 一直报「一个端口都没开」，中心侧的服务列表因此为空。现在会列出本机所有监听中的
  TCP / UDP 地址，并带上持有它的进程（pid + 可执行路径）。
  - 每条记录包含协议、绑定地址、端口。`0.0.0.0`（对外）与 `127.0.0.1`（仅本机）
    能区分开 —— 这两者是完全不同的暴露面。
  - 只看正在监听的 socket，已建立的连接不计入。
  - 同一进程重复绑同一端口只报一次。
- 本机实测 60 个监听端点（`wparse` 1514、`wist-gateway` 3000、`wist-atlas` 8080、
  Postgres 55437 …），端口 / 绑定地址 / 进程均正确。

### 说明

- 需要 `service install` 换二进制并重启守护进程后才生效。

## [0.9.8-alpha] - 2026-10-25

### 新增（发现快照原文上送）

- **完整发现快照可以作为 `DSNAP:` 帧周期上送到数据面**，消费者是中心侧资产目录（`wist-atlas`），
  不是网关。与事实摘要**分开标记、分开周期**：摘要走网关（10~30 KB），原文快照走 atlas
  （一台几百 KB），互不挤占。
  - 默认**关**（`[discovery] snapshot_uplink_enabled`）—— 几百 KB 的上送不该因升级自动打开。
  - 周期 `snapshot_uplink_interval_seconds` 默认 300s；**低于 60s 会被夹到 60s**，一块全量
    快照不能因手滑配置打到秒级。
  - 只在 `[telemetry.logs.output] kind = "tcp"` 且输出启用时生效。开了开关但输出不是 tcp 时，
    启动后打一行 `event=DiscoverySnapshotUplinkInactive` 说明原因 —— 这个组合以前是**完全静默**的。
  - 与日志 / 指标 / 事实共用一条连接与同一个 `seq` 号源。号先落盘再发送：发送失败会留一个
    **可见的空洞**，因为退号会让同一个号被两帧复用，下游按 `(agent, seq)` 去重时会误删。

### 说明

- 配置模板里的新增键是**注释掉的**：旧版本 agentd 的配置是 `deny_unknown_fields`，
  把新键写进旧 agent 读的模板会启动即拒。
- 快照里目前只有 `host.id` / `host.name`，没有 `os.*` / `host.arch`；中心侧主机资产卡片的
  系统信息暂时为空，属于下一步的采集项。

## [0.9.7-alpha] - 2026-10-25

### 新增（选源过滤的自观测）

- **`filters` 真的剔了哪些文件，现在看得见**：每轮通过已有的 failure 通道报一行
  `telemetry selection filtered … magnitude=excluded=N identity_unknown=M`（打 `info`，
  与 `noise dropped` 同一档：配置的正常结果、但必须可对账）。
  - `excluded`：被 `filters` 剔掉的**现存文件数**（`exclude_globs` 不算）；
  - `identity_unknown`：其中因为**读不到容器身份**（`config.v2.json` 缺失 / 坏 / 非 json-file）
    而作判定的条数 —— 这是“排除式静默 no-op”“包含式一条不收”的唯一线索。
  - 量进 `magnitude`、不进签名：持续生效的过滤器只报一次，不会每 tick 刷屏。
- 验收脚本的两个 name 过滤 phase 同时断言这条日志（含 `identity_unknown=1`）。

## [0.9.6-alpha] - 2026-10-24

### 修复

- **本机配置里的容器过滤器校验按维度拆分**。以前“有任一 `filters` 非空就必须在
  `/var/log/containers` 下”，而 M1.5 的 `name_in` / `name_not_in` 也支持纯 Docker 载体：
  同一份配置在网关派活里能用、写进 `[[telemetry.logs.file_inputs]]` 或任务清单却启动即拒。
  现在与网关同一条口径：k8s 维限 `/var/log/containers`；name 维只要求是容器日志来源的形状
  （共用 `wist_contracts::work::is_container_log_target`，接受目录形态）。

### 测试

- 验收脚本新增两个 phase：`name_in` 只采指定容器、身份读不到的不收；`name_not_in` 剔掉
  指定容器、身份读不到的**保留**（共用同一份三容器 fixture，钉住这个不对称语义）。
- 补形状断言：空容器段（`a_b_-d.log`）不算 k8s 命名；四段以上容器名完整吃掉剩余部分。

### 依赖

- `wist-contracts` 0.9.8。

## [0.9.5-alpha] - 2026-10-24

### 新增（M1.5：容器名过滤）

- **`filters.name_in` / `filters.name_not_in` 在采集端生效**：两种容器载体共用一个语义，
  名字来源不同 —— k8s 取文件名第三段（`<pod>_<ns>_<container>-<id>.log`），Docker 读同目录
  `config.v2.json` 的 `Name`（与帧字段 `container.name` 同源，因此不会出现“过滤用一个名字、
  上报另一个名字”）。
- **取不到身份时的三态刻意不对称**：包含式（`name_in`）要求“证明确实是它”，读不到就不命中；
  排除式（`name_not_in`）不能因为读不到配置就把日志全丢了，保留。
- `namespace_in` / `pod_not_in` 仍只对 k8s 命名有效；只用这两维时，非 k8s 命名的候选一律不收
  （与旧行为一致）。

### 依赖

- `wist-contracts` 0.9.7（新增两个过滤维度与能力轴 `filters:name_in` / `filters:name_not_in`；
  `CONTAINER_FILTERS` 扩到 4 维，能力上报自动带上）。

## [0.9.4-alpha] - 2026-10-24

### 新增（M1：容器身份）

- **纯 Docker 主机的容器日志记录带上 `container { name, image, id }`**：从日志同目录的
  `config.v2.json` 读（`Name` 去前导 `/`、`Config.Image`），**只读元数据、不碰正文**。
  k8s 侧这个信息编码在文件名里，Docker 侧文件名只有容器 id —— 不带它，数据面只能看到
  一串十六进制，分不出哪个是业务 / 网关 / 数据库容器。
- 识别靠**路径形状**（`<root>/containers/<id>/<file>`），不写死 `/var/lib/docker`：
  改过 `data-root` 的现场照样能认。配置缺失 / 坏 JSON / 容器创建中 → `None`（下一轮重试），
  不会把半个身份发出去；按 `(mtime, size)` 缓存，容器重建自然失效。
- 取开销：每轮每**文件**问一次（不是每条记录），非容器路径只是一次字符串扫描。

### 依赖

- `wist-contracts` 0.9.6（`ContainerRef` + 帧字段）。

## [0.9.3-alpha] - 2026-10-24

### 变更

- **策略表收编改用契约提供的唯一转换**：`DiscoveryAspectPolicySet::from(returned)`
  （wist-api 0.9.2）取代手写的 `::new(..)` 重建。那处重建正是 0.9.2 那个白名单丢失 bug 的源头；
  现在转换实现在两侧都**穷尽解构**，以后无论哪边加字段，编译器会直接报错，而不是静默丢掉。

## [0.9.2-alpha] - 2026-10-24

### 修复

- **网关下发的探测白名单被丢掉，导致按路径判定的面永远授不了权**：agentd 收到策略表后
  用 `DiscoveryAspectPolicySet::new(..)` 重建了一份，而那个构造器把 `probe_paths` 置空，
  且**漏了**链上 `.with_probe_paths(returned.probe_paths)`。后果：agentd 从不探测任何路径，
  事实摘要里的 `probed_paths` / `present_paths` 恒为空；网关侧的 `path_exists:` 条件只能判成
  「无法判定」——`linux-db-service`（csvlog / slow log）与 `linux-container-stdout` 因此
  **永远授不了权**，`POST /api/v1/admin/agents/<id>/work` 回
  `work_conflict: no unit selected for DatabaseService: linux-db-service=fact_not_collected`。
  升级到本版并重启 agentd 即可：下一轮策略拉取（≤5 分钟）后开始探测，事实重报后就能授权。
- 补上回归位：`fetch_discovery_policies` 的用例现在断言白名单**完整带过来**
  （以前假响应里根本没有 `probe_paths`，所以这个 bug 静默了很久）。

## [0.9.1-alpha] - 2026-10-24

### 新增

- **能力上报补全（G1 / G3）**：`logs_capabilities` 增 `filters`（`namespace_in` /
  `pod_not_in`）与 `drop_if_contains`（`substring`），从契约常量派生。网关据此在派活时
  判断旧机队能不能承接对应的来源。
- **噪音行丢弃（W4）**：输入配置 / 目录单元支持 `drop_if_contains` —— 整条记录命中任一
  精确子串就丢，**不消耗 `seq`**（与闸门挡下同一条理由：取号不上报会让接收端报假丢失）。
  丢弃数进自观测（`telemetry noise dropped …`，`info` 级、按签名去重）。
- **两种记录边界读法（W4）**：
  - `mysql_slow`：`# Time:` 起块（要求冒号后是时间戳，避开 SQL 的 `#` 行注释），
    下一条 `# Time:` 或空闲超时封口；
  - `postgres_csv`：引号状态跨行的 CSV 状态机，**引号外**的换行才切记录；
    未封口的块跨读批时从 pending 正文重算引号状态（不另存一份会漂的状态）；
    读取器截断的长行按 `Oversized` 挡下（不会把下一行粘进来）；
    长空闲（60s）才按 `Oversized` 回收“写到一半”的记录（否则一条截断记录会永久吸收后续行）。
- 配置校验的读法词表改为直接取契约 `MULTILINE_MODES`。
- **真机验收脚本**：`dev/verify-log-acceptance.sh`（配合 CI 的 `log-acceptance` job）。
  单测证明的是「给定行 → 给定记录」，证明不了轮转 / symlink / inode、checkpoint 跨进程
  续读、噪音不取号这几类**只有真文件系统 + 真进程**才暴露的行为。脚本用临时目录自造
  fixture（不需要 root），断言全是逐字比对与计数：记录集合、`[file_offset, file_offset_end)`
  与来源字节一致、marker 恰好一次、`seq` 严格递增、自观测 `records=N` 对账。

### 变更

- `ProcessOutcome` 新增 `dropped_noise`：采集批次里被噪音过滤掉的条数。
- `NoiseDropped` 不计入 `TelemetryTick::is_active()`：持续丢 cron 噪音的空闲机器不该永远显示 `Active`。
- **事实采集跟上 `fact-v3`**：进程标识改取 `/proc/<pid>/exe` 的**完整路径**
  （内核线程 / 僵尸整条跳过，读不到 `exe` 时退回 argv、再退回 `comm`）；监听端口只报稳定
  服务端口。两者都是为了让内容摘要稳定 —— 15 字符短名会撞名、临时端口会随无关进程换号，
  都会让幂等键失效。

### 升级提示

- **依赖 `wist-contracts` 0.9.5**（本版用到 `filters` / `drop_if_contains` 两个新能力轴）。
  contracts 发布后再 `cargo update -p wist-contracts` 刷新 `Cargo.lock`。
- 与本版配套的网关是 **0.20.1**：`WorkSpecSource` 是 `deny_unknown_fields` 的，低于它的网关
  解析不了 `drop_if_contains`（整份目录加载失败），也不会把 `filters` 纳入能力裁剪。

## [0.9.0-alpha] - 2026-10-23

### 新增

- **一条输入可以盯一个文件族（W2 收口）**：容器日志的结构化选源 `filters`（`namespace_in` /
  `pod_not_in`）在**发现阶段**求值（展开 → 剔 `exclude_globs` → 剔 filters），
  读取器（tail / checkpoint / 轮转 / 预算）一行未改。
- **内核日志改走 journald（W3）**：新导出器 `journalctl-kernel`（`journalctl -k -p 4 -o json`，
  周期 60s）。游标续读，重启不重放；`--show-cursor` 不可靠，改用 JSON 里的 `__CURSOR`。
  journal 被 vacuum 时 journalctl **不报错**（实测 systemd 255 / 259）而是静默重读，
  所以带游标超时会清游标退回有界的 `--since`，不会永久卡死。
- **状态上报带日志能力清单（D7）**：`logs_capabilities`（`file_inputs` / `multiline_modes` /
  `exporters`），从契约常量派生。网关据此不再把「这台机器接不了的来源」派下来。

### 变更

- 上送失败时不推进游标（至少一次）：宁可下一轮重读，不把没送达的一段永久跳过。

### 升级提示

- **依赖 `wist-contracts` 0.9.4 / `wist-api` 0.9.1**。
- ⚠ **先升级网关再升级本版**：`AgentStatusReport` 是 `deny_unknown_fields` 的，
  旧网关收到 `logs_capabilities` 会**整份拒收**，本版会一直报 400。
- 新增导出器 `journalctl-kernel`：需要本机有 `/usr/bin/journalctl`（非 systemd 主机不派这个面）。

## [0.8.0-alpha] - 2026-10-22

### 新增

- **文件族输入（W1）：一条输入可以盯一个 glob 或一个目录**。`path` 为绝对路径时按形态分流：
  显式单文件走既有单文件读取器（行为逐字不变），单层 glob（`/var/log/containers/*.log`）
  与目录走新的 `FileFamilyProcessor`。`*` 不跨目录、`**` 不支持、`~` 不展开。
- **`exclude_globs`**（`LogFileInputSection`，默认空）：从文件族匹配集里剔掉绝对路径 glob，
  按展开后的完整路径匹配。容器日志的选源就是 `*.log` + 排除平台自身的 pod。
- **`exclude_globs` 从工作参数透传**：网关派活的单元里声明的排除项会原样进入本机采集任务。
- **起始位置（写死）**：input 首次扫描用 `startup_position`（默认 tail）；运行中/重启后
  **新发现**的文件从 head 读（停机期间的日志不整段丢）；已跟踪的文件按 checkpoint 续读。
- **symlink 轮转**：发现时持久化 `real_path`（`/var/log/containers/*.log` 是 symlink，
  轮转发生在 `/var/log/pods/...`）；排空与找回轮转文件都在真实路径上进行。
- **每文件独立的多行块**：`pending_multiline` 下移到 `TrackedFileCheckpoint`，
  旧 checkpoint 的 input 级块在首轮自动迁到对应文件（多文件交错不会再把两个块粘错）。
- 保护：`max_files` 512（跟踪上限）、`max_new_files` 32/轮、目录重扫 15s（与 3s tick 解耦）、
  单轮读取预算跨文件递减（预算耗尽时后面的文件留到下一轮，且不落 offset=0 的 checkpoint）。
- **触顶上报**：匹配数超过 `max_files` 时新增失败类 `CapacityExceeded`（`refused/tracked`
  进 `magnitude`，按稳定签名去重）—— 否则「这台机器的某个容器为什么没数据」只能靠猜。

### 变更

- **`FileGlob` 来源的「可执行」判据放宽**（随 `wist-contracts` 0.9.1）：绝对路径 + 单层通配
  现在会被折算成采集任务；`**` / `~` / 相对路径仍进 `unsupported_units`，文案改为
  「not a collectable absolute path」。`**` 也在本机配置这一层被 `unsupported_target()`
  拒成「目标形态不支持」（而不是让文件族每轮抛一次 IO 错误）。
- 目录目标不再被当作「采集失败」：无匹配是正常空集合（目录不可读才报错）。
- **checkpoint 只在真的变了时重写**：位置没推进、集合没变、也没扫描的 tick 不落盘
  （512 个文件的全量状态每 3s 重写一次是数 GB/天的写放大）。

### 修复

- 文件在轮转/删除后找不到旧文件时，手里的未封口多行块现在会按到期封口交出去，
  不再既不发也不清（此前会一直挂在 checkpoint 里）。
- **一个路径只保留一条 checkpoint**：同一路径换了 inode（轮转但旧文件已不在、或停机期间被替换）
  时旧条目让位 —— 否则 `checkpoint_for_path` 只取第一条，新文件永远读不到。
- **单文件读失败不拖垮整族**：其余文件照常交付并提交 checkpoint，错误在本轮末尾上报。
- **扫描失败不推进扫描时钟**：目录不可读时每轮都重试并报错，而不是 15s 才报一次、
  中间那些 tick 看着「一切正常」。
- **同一真实文件只读一次**：目录里同时有 symlink 与其目标文件时按 `realpath` 去重。
- 轮转 / 截断后起点确定为 0 时，即使本轮预算已耗尽也会留下 offset=0 的 checkpoint，
  否则下一轮会把新文件当「新出现的文件」从 head 读，这中间写入的内容整段丢。
- 旧状态里迁移不上文件的 input 级未封口块，改为按到期封口交出去（此前会随迁移静默消失）。

### 升级提示

- **依赖 `wist-contracts` 0.9.1**（`is_glob_path` / `is_file_target` / `WorkSpecSource.exclude_globs`）。
  发布顺序：先发 contracts，再发本仓；本地同期开发时用 `Cargo.toml` 末尾的
  `[patch.crates-io]`（注释块）指向 `../wist-contracts`。
- 旧网关不会派 glob 来源，因此升级本仓本身不改变现有采集行为。
- **降级**：本版 checkpoint 新增 `last_scan_ms` / `real_path` / 每文件的 `pending_multiline`，
  旧版 agentd 的 `LogCheckpointState` 是 `deny_unknown_fields` 的 —— 它会把整份状态读成
  「读不动」，打一条 `LogCheckpointUnreadable` 警告后按 `startup_position` 重新定位。
  `tail` 下不重放也不丢；**glob/目录输入在旧版会被报成 unsupported**（旧版不认这种形态）。
- 本版工作参数会带 `exclude_globs`（仅当单元声明了排除项）：旧版 agentd 的
  `WorkSpecSource` 同样 `deny_unknown_fields`，会把**整份 spec** 判为解析失败。所以目录里带
  排除项的单元必须等机队升级后再翻 `active`（见设计文档 D7）。

## [0.7.0-alpha] - 2026-10-19

### 新增

- **`diagnose` 新增控制面证书主机名检查**：`network.tls_cert` 只读地开一次 TLS 握手，读取网关
  叶证书的 `subject` / `SAN` 并与 endpoint 主机名比对（支持 DNS、通配符与 IP SAN）。
  主机名不匹配时直接 FAIL 并给出重签提示，不再只表现为一句 `transport error`（换域名、
  共享 `identity/` 被另一条部署路径重签、反代 SNI 不对都会命中）。
  取不到证书时**不额外报项**（避免把“网关要求客户端证书”误报成故障），真正结论仍由
  `network.control_plane` 给出。

## [0.6.0-alpha] - 2026-10-19

### 新增

- **主机磁盘容量按挂载点采集**：新增 `host.filesystem.{usage_percent,total_kb,available_kb}`，
  带 `mount` / `fstype` 标签，规范化成 `system.filesystem.{usage,total,available}`。
  - Linux 排除引导/运行期/虚拟/网络挂载；macOS 计入 Data 卷与本地 `/Volumes/*`，
    排除其它 `/System/Volumes/*` 与网络卷。
  - 同一文件系统被 bind mount 到多个路径时只报一次；旧 `host.disk.*` 保留兼容。
- 指标样本 / VM line 支持 `labels`，数据面可按 `mount` / `fstype` 透传。

### 变更（依赖）

- 对齐 `wist-metrics 0.5`；发布顺序：先发 `wist-metrics 0.5.0`，再发本版。

### 文档

- 明确 `standalone`（`control_plane.enabled = false`）不采集、不缓冲、不上送；
  file input 与 discovery 只在 `managed` 下运行。

## [0.5.0] - 2026-10-18

### 新增

- **路径存在性事实（`path_exists` 的采集端）**：网关把发现策略里 `path_exists:<绝对路径>`
  条件推导出的路径白名单（`DiscoveryAspectPolicySet.probe_paths`）随策略下发；agentd 在压缩事实摘要时
  逐条探测（`build_summary(snapshot, probe_paths)`），并把「探测过」与「存在」分开上报
  （`probed_paths` / `present_paths`）。这样采集目录里的 `match = "path_exists:…"` 才能区分
  **无法判定**（没探测过）、**不存在**（探测过但不在）与**存在**。
  - 只探**绝对路径**：相对路径的结果取决于进程 cwd，同一台机器换个启动方式就会翻面，不当事实。
  - 内容摘要随契约升级到 `fact-v2`（`probed_paths` / `present_paths` 参与摘要计算）。

### 变更（依赖）

- 对齐 `wist-contracts` / `wist-api` **0.9**、`wist-validate` **0.6**、`wist-metrics` **0.4**。
  **升级顺序**：本版会多报两个字段，旧网关（`deny_unknown_fields`）会拒整份事实上报 ——
  必须**先升网关**（≥ 0.14.0），再升 agentd。

## [0.4.0-alpha] - 2026-10-15

### 变更（不兼容）

- **移除 `--user` 用户级作用域**：`wist-agentd` 只保留系统级托管（Linux systemd 系统 unit /
  macOS `LaunchDaemons`）。`service` 子命令不再有任何作用域旗标（系统级为默认且唯一）；
  升级器 `wist-upgrader` 的 `--scope system|user` 选项一并删除，systemd 重启不再带 `--user`，launchd 固定
  用 `system/<label>` 域。`--config-dir` 与“非 `/etc/wist-agentd` 配置目录 → 数据/日志就地”的开发机行为保留。
- **`dev/install-local.sh` 不再接受 `WIST_AGENTD_SCOPE`**：一律系统级安装，落点固定
  `/usr/local/bin`（二进制）+ `/etc/wist-agentd`（配置）。
- **升级注意**：旧的 `--user` 用户级安装需先重装为系统级 —— 否则升级重启会指向不存在的 system 服务。

## [0.3.2-alpha] - 2026-10-14

### 变更

- **制品推送到 COS 时自带 sha256**：上传的每个对象带自定义元数据 `x-cos-meta-artifact-sha256`
  （COS 只存 MD5 ETag，GitHub 资产摘要过不来）；可用 `coscli stat`（HEAD）读回。`x-cos-meta-`
  是 COS 对自定义元数据的强制前缀。

## [0.3.1-alpha] - 2026-10-13

### 变更

- **发布时可选把制品推送到腾讯云 COS**：打 tag 时新增 `upload-cos` job，把各平台 tarball 上传到
  `cos://<桶>/wist-agentd/<tag>/` 与 `.../latest/`（未配置 `COS_BUCKET` 时自动跳过，不影响发布）。

## [0.3.0-alpha] - 2026-10-11

### 新增

- **接入统一日志**（共享 crate `wist-log`）：daemon 启动早期按配置的 `[log]` 段初始化，级别 / 格式
  （`text` | `json`）/ 落点（缺省 stderr；可选文件 + 进程内轮转）与全栈同名同义。
  daemon 运行诊断从 `eprintln!` 改为 `log::{info,warn,error}!`（CLI 输出 `version` / `init-config` /
  `wist-exec` / `wist-upgrader` 仍走 stdout）。

### 变更（不兼容）

- **`AgentConfig` 新增顶层 `[log]` 段**（直接内嵌 `wist_log::LogSection`，与 gateway / center 同口径）。
- **依赖升到** `wist-contracts 0.8` / `wist-api 0.8` / `wist-metrics 0.3` / `wist-validate 0.5` /
  `wist-log 0.1`。`AgentConfig` 与配置校验（`config::agent_config` / `config::validate`）现由本仓承载
  —— `wist-contracts` 删了 `agent_config`、`wist-validate` 删了 `config`。

## [0.2.3-alpha] - 2026-10-09

### 变更

- **对齐 `orion-error` 0.9**：依赖由 `0.8` 升到 `0.9`（`OperationContext` 变纯数据、Drop 日志交给
  `AutoLogGuard`）。本仓只用 `to_err` / `source_err` / builder，无行为变更。

## [0.2.2-alpha] - 2026-10-09

### 变更

- **对齐生态版本**：依赖升到 `wist-contracts 0.7` / `wist-api 0.7` / `wist-validate 0.4` /
  `wist-metrics 0.2` / `wist-shared 0.2`（0.4–0.7 期间 seam 报文迁入 `wist-api`）。无行为变更。

## [0.2.1-alpha] - 2026-10-08

### 变更

- **Linux 制品改为静态 musl**：发布矩阵从 `x86_64-unknown-linux-gnu` / `aarch64-unknown-linux-gnu`
  收敛为 `x86_64-unknown-linux-musl` / `aarch64-unknown-linux-musl`（macOS 仍 `aarch64-apple-darwin`），
  构建时装 `musl-tools` 并把 C 依赖（`ring` 等）的 `CC`/链接器指向 `musl-gcc`，产出**静态链接**二进制
  （`file` → `statically linked`，`ldd` → `not a dynamic executable`），glibc 与 musl（Alpine）主机上都能跑。
  制品名相应变为 `<repo>-<version>-<triple>.tar.gz` 的 musl 形态，满足控制中心「三平台、不出现 glibc」的平台集。
  **包内三件套**（`wist-agentd` / `wist-exec` / `wist-upgrader`）与安装脚本口径不变；仅发布产物形态变更。

## [0.2.0-alpha] - 2026-10-07

### 新增

- **机器名兜底到系统主机名**：`HOSTNAME` / `COMPUTERNAME` / `/etc/hostname` 都拿不到时（macOS 的常态）
  改用 `gethostname()` —— 此前会退化成占位名 `local-host`，导致管理面上**所有 macOS 机器同名**。

### 变更

- **机器画像与事实摘要只带有信息量的网卡地址**：在采集侧就滤掉 IPv6 链路本地（`fe80::/10`）、
  回环与 IPv4 自分配（`169.254.0.0/16`）—— 多网卡主机不再把十几条噪声地址带上管理面 / 中心。
- 机器名优先级（`HOSTNAME → COMPUTERNAME → /etc/hostname → gethostname`）收成**一份共享实现**
  （发现探针 / 机器画像 / 实例名三处共用），不再各自复制、各自退化。

## [0.1.34-alpha] - 2026-10-06

### 变更

- **依赖换到底座 crate `wist-artifact`**：升级取包 / 摘要校验 / 版本比较原先经 `wist-release` 拿 ——
  那是**发布域** crate（包身份解析 + 发布计划），被管端不该依赖控制面的域 crate：它只需要
  「拿下来 / 核摘要 / 判方向」。换到底座之后，agentd 的依赖树里**不再有 `wist-release`，也不再
  有 `flate2` / `tar`**（那两个只在身份解析那层用），发布域升版也不会再牵着 agent 走。
  **行为不变**（错误码 `package_unavailable` / `package_too_large` / `digest_invalid` /
  `digest_mismatch` 与「只前进、降级需显式声明」的规则逐条保持原样）。
- **`reqwest` 0.13.1 → 0.13.5，并去掉 `webpki-roots`**：它不是 reqwest 0.13 的 feature（只是可选依赖
  的隐式 feature，reqwest 源码也不引用），0.13.5 已把它去掉 —— 留着会把本仓**钉死在 0.13.1**，任何
  forward 更新都解析失败。0.13 里 TLS 根由 `rustls`（系统根）决定。

## [0.1.33-alpha] - 2026-10-06

### 变更

- **升级取包与摘要校验收进共享 crate `wist-release` 0.2**：本仓原先自带一份「读来源（本机路径 / 
  mTLS 请求）+ 大小上限 + sha256 + `sha256:` 前缀口径 + 版本比较」，与网关缓存、中心发布那两份是同口径的
  **第三、四份**实现。现在统一走 `wist-release`，**行为不变**（错误码
  `package_unavailable` / `package_too_large` / `digest_invalid` / `digest_mismatch`
  与「只前进、降级需显式声明」的拒绝规则逐条保持原样）。
  - 本机路径分支**刻意不构造 HTTP client**：联调 / 离线演练常在还没有已签发身份的机器上跑；
    一旦那里要求 client，「能读本地文件」就会变成读不了。
  - 生产代码不再直依赖 `sha2`（摘要改由 `wist-release` 算，与中心 / 网关同一个实现）；
    `sha2` 只留在 dev-dependencies —— e2e 需要一个**独立于被测实现**算出来的摘要夹具。

## [0.1.32-alpha] - 2026-10-06

### 变更

- 依赖跟随：`wist-api` `0.5` → **`0.6`**（seam 模块名统一：`gateway` 拆成
  `action_plan` / `action_result` / `facts` / `discovery_policies`；`agent_status` / `agent_uplink`
  改名为 `status` / `uplink`）、`wist-validate` `0.2.2` → **`0.3`**（后者也是跟随 `wist-api 0.6`）。
  **线上 JSON 与行为不变**，本仓只改 `use` / 类型路径。

## [0.1.31-alpha] - 2026-10-06

### 变更

- 依赖跟随：`wist-api` `0.4` → **`0.5`**（非破坏：`gateway` / `work` / `agent_uplink` 规范成 `v1` 子模块，
  报文路径经 `pub use v1::*` 不变）、`wist-validate` `0.2.1` → **`0.2.2`**（后者也是跟随 `wist-api 0.5`）。
  无行为变化。

## [0.1.30-alpha] - 2026-10-05

### 变更

- **`work` / `agent_uplink` 的 seam 报文改用 `wist-api`**（`wist-api::work` / `wist-api::agent_uplink`）；
  **领域 / 状态类仍在 `wist-contracts`**。**线上 JSON 不变**。
- 依赖：`wist-api` 0.4、`wist-validate` 0.2.1。

## [0.1.29-alpha] - 2026-10-05

### 变更

- **agent 面其余 seam 报文改用 `wist-api::gateway`**：`ReportActionResult` / `ReportAgentFactSummary` /
  `PollDiscoveryPolicies` / `DiscoveryPoliciesReturned` 等由 `wist-api` 提供
  （`wist_contracts::gateway` 已整体移出）。**线上 JSON 不变**。
- 依赖跟进：`wist-validate` 0.2（其校验输入类型也随迁）、`wist-api` 0.3。

## [0.1.28-alpha] - 2026-10-05

### 变更

- **`agent/status` 报文改用独立 seam crate `wist-api` 0.2**：上报体 `AgentStatusReport`（及
  `AgentWorkState(Change)` / `AgentCertificateStatus` / `AgentCredentialRenewal`）由
  `wist_api::agent_status` 提供（`wist_contracts::gateway` 里的对应报文已移出）。**线上 JSON 不变**。

## [0.1.27-alpha] - 2026-10-05

### 变更

- **对齐 `wist-contracts` 0.3**：agent 注册/续期（`agent/enroll`、`agent/credentials:renew`）的报文
  改由独立 seam crate **`wist-api` 0.1** 提供（`wist_contracts::enrollment` 里的报文已移出）；
  **线上 JSON 不变**，纯依赖归位。契约里被多条 seam 复用的领域类型（`HostProfile` /
  `CredentialBundle` 等）仍在 `wist-contracts`。
- 依赖链一并跟进：`wist-validate` 0.1.5、`wist-metrics` 0.1.6（均已切 `wist-contracts` 0.3）。

## [0.1.26-alpha] - 2026-10-05

### 变更

- **对齐 `wist-contracts` 0.2**：由 0.1 升至 0.2，与 `wist-gateway` / `wist-center` 统一边缘契约版本；
  一并跟进依赖链（`wist-validate` 0.1.4 / `wist-metrics` 0.1.5 也已切到 `wist-contracts` 0.2）。
  agentd 用到的契约类型（`enrollment` / `work` / `gateway` / `action_*` / `discovery` 等）在 0.2.0 中未变
  —— 0.2.0 的破坏点集中在网关↔中心注册/凭据（`gateway_control`），agentd 不消费。

## [0.1.25-alpha] - 2026-10-05

### 变更

- **排障文档路径更新**：网关开发态 home 从 `~/.wist-gateway` 迁到 `<栈根>/dev/configs/gateway`
  （对称发布态 `configs/gateway`）；FAQ 里的 admin token / TLS 证书路径同步更新。

## [0.1.24] - 2026-10-03

### 新增

- **状态上报带上机器画像**（机器名 / `node_id` / `machine_id` / 网卡地址）：此前凭客户端证书首触
  注册的机器在管理面只有一个 ID，认不出是哪台；现在由每次状态上报补齐，管理面可显示主机名与 IP。
  依赖 `wist-contracts` 0.1.14。

### 修复

- 注册时上报的 `ip_addresses` 以前恒为空表（写死），现在如实填本机网卡地址。

## [0.1.23] - 2026-10-03

### 修复

- **升级其实成功了、控制面却显示失败**：此前 Linux 上服务重启会把升级器一并终止，于是升级结果再也报不回去 —— 控制面看到的是「升级器 60s 没有心跳，判定已死（步骤 restart）；机器可能停在中间态」，而机器其实已经换好并跑起来了。现在升级结果能被如实上报。

### 新增

- **`wist-agentd diagnose` 增加「升级」检查项**：直接读本机升级记录与心跳，报出最近一次升级的成败 / 进度，以及「升级器已失联（判定已死）」这类结论 —— 不再出现「控制面显示失败、本机诊断全绿」的对不上。

## [0.1.22] - 2026-10-03

### 变更

- **导出器先预检工具、再执行**：导出器工具（如 `smartctl` / `ausearch`）缺失时，agentd 不再靠
  「进程启动失败」表达，而是**跑前判存在**（且要可执行）—— 缺失的**记进本地状态**
  （`state/exporters.json` 的 `missing`）并打一行清晰的 `tool missing`；工具装上后**自动恢复**
  （缺失期间不推进周期，装上即跑）。
- **`wist-agentd diagnose` 展示缺的导出器工具**：新增检查项「导出器工具缺失」，把记在案的
  缺件（`id（路径）`）连同处置提示一起报出来 —— 缺件是一类**部署缺口**，不该只藏在日志里。

### 说明

- 采集语义不变：缺件只让**对应面**今天采不到，不影响其它面；`diagnose` 里没有缺件记录时
  不出现该检查项。

## [0.1.21] - 2026-10-03

### 新增

- **定时导出器（`Exporter` 来源）落地**：采集内容目录里那些「不是 tail 一个文件」的来源
  （journald、`last`、`smartctl`、`nft` / `iptables-save`、`dmesg`、`auditd`）现在能采了。agentd 按
  **授权**把它们折算成**周期任务**：到点跑一条**固定命令**（无 shell、无参数拼接、有超时），
  输出按行变成记录上送，`source_path` 记为 `exporter:<target>`。
- 导出器上次运行时刻落本地 `state/exporters.json`（跨重启保留，重启不重跑快照）。
- 失败（二进制缺失 / 退出非 0 / 超时）如实打到自观测，不静默。

### 说明

- 「能不能采」的判据与网关是**同一个**（`wist-contracts::work::is_executable_source`）：只有
  **已知导出器 ID** 才算可采，未知 ID 仍如实报 `unsupported`。
- 首版导出器：`journalctl-unit` / `journalctl-shutdown` / `last-reboot` / `nft-ruleset` /
  `iptables-save` / `smartctl` / `dmesg`（`panic` / `nvidia-xid`）/ `auditd-execve`。
  命令路径与开关按通用发行版写，**建议在目标机核对**；`smartctl` 首版只枚举磁盘。

## [0.1.20] - 2026-10-02

### 修复

- **官方 Release 的安装包缺件，经网关下发的安装脚本会当场中止**
  （`agent package is missing wist-upgrader`）：「三件必须一起换」是硬要求（升级器正是去换 agentd
  自己的那个进程，版本错配就失去“同版本”前提），而 release 工作流只打了 `wist-agentd` 与 `wist-exec`
  —— 于是**每个官方 Release 都是漏件制品**，从网关上装不下来（开发环境自己打的包是好的，所以一直没暴露）。
  现在三件一起打，并补上两道漏件校验（**打前**查可执行、**打后**查包内），与开发环境打包脚本同口径：
  再漏件会在 CI 当场失败，而不是把残包发出去。
- 包内一层目录改成与包同名（原来是 `artifacts/`）：与开发环境打的包一致，`tar tzf` 看着也不再像临时目录。

## [0.1.19] - 2026-10-01

### 修复

- **凭据被网关拒绝后，不再必须人工重启才能恢复**：被拒（吊销 / 证书身份对不上）之后 agentd 会
  停止一切常规上报，而那个状态以前只存在内存里 —— 网关侧改好了（解除拒绝名单、重新登记），
  这台机器仍然一直静默，且排障时看不出来（本机诊断工具自己探一遍是通的，页面上也只是“离线”）。
  现在这类状态会**落盘保留**、按固定间隔**自己重试**，网关一恢复接受就自动回到常规上报；
  机器重启后也能接着认账并自愈。重试不会刷日志（只在进入与恢复各留一行）。

### 变更

- **`diagnose` 新增「凭据终态」检查**：处在终态时报 FAIL，并给出 code、进入时间、已重试次数与
  处理办法；网关换了拒绝理由时会跟着更新，不再照旧理由给错建议。
- **`diagnose` 对「待命（不上送）」的说明改准确**：以前它总是归因为「网关侧没有上送地址」，
  而实际原因可能是这台没有派工、或上送开关没开；现在并列两种可能，并指出去管理面的哪两处补齐
  （原来那句话会把运维往错的方向引）。

## [0.1.18] - 2026-09-30

### 变更

- **与控制面通信只凭客户端证书（mTLS）**：状态上报 / 派活 / 数据面 / 发现策略 / 续期 / 升级取包都不再
  发送业务 bearer 凭据；配置与本地状态里也不再保存 bearer token。
- **注册与续期必须带 CSR**：拿不到本地密钥就不再注册（mTLS 是唯一凭据路径）。
- `diagnose` 的凭据/证书两项语义更新：无客户端证书不再是「正常（未启用 mTLS）」，而是 **WARN**，
  并提示用一次性 token 重新注册。

### 修复

- **续期换发的新证书现在会落盘**：此前续期只换了服务端记录，本机仍在用旧证书。
- **没有客户端证书时不再无限重试续期**：改为明确记「需重装」（带一次性 token 重新注册），
  不再每轮静默失败。
- 控制面明确拒绝（如被拒名单）时的处置提示与实际原因码保持一致。

## [0.1.17] - 2026-09-29

### 修复

- **`diagnose` 不再误报「未入网 / 旧网关」**：bearer 凭据**从不写进 `agentd.toml`、只落 state**，
  daemon 启动时会把它注入内存配置；`diagnose` 以前只读 toml，于是控制面探测会「没凭据就不发请求」
  并假报无下发。现在它做同一步注入 —— 你看到的是**真实结论**（401 就报 401，并带上网关的原因码）。
- **`diagnose --offline` 不再丢掉本地能得出的结论**：生效上送输出 / spool 积压 / 本地工作视图照常报。
- `paths.writable` 不再创建目录（回到最近已存在祖先探写）；IPv6 端点（`https://[::1]:3000`）
  不再被误判为坏地址。

### 变更

- **凭据被网关明确拒绝时进入终态**：`unknown_credential`（库里没有这条凭据）/ `certificate_revoked`
  （被拒名单）/ `credential_mismatch` 等，agentd 不再每 3 秒空转重试，而是打出一行
  `event=AgentAuthTerminal code=… source=…` 并按 code 告诉运维**该做什么**；凭据**过期**等可自愈的情况不误停。
- `diagnose` 在凭据一项打出 `credential_id`，一眼即可与网关库对照（判断「库里到底有没有这条」）。
- 被拒详情（控制面探测 / 上送）里带上网关的稳定原因码。

## [0.1.16] - 2026-09-29

### 新增

- **自我诊断 `wist-agentd diagnose`**：一屏回答「这台机器现在有什么问题」。只读地按
  「配置 → 身份 → 安装/服务 → 控制面连通 → 数据面（上送） → 本地工作」逐项自检，每项给出
  `[OK]/[WARN]/[FAIL]` 与**下一步怎么做**；网络按 DNS → TCP → TLS/HTTP/鉴权**分层报错**，
  直接指出「端口不对」「证书不受信」这类常见原因。
- `diagnose --json`：机器可读（`checks[].id/status/hint` + `summary`），供脚本与自动化消费；
  `diagnose --offline`：跳过网络探测，只查本机配置/身份/服务/落点。
- **有 FAIL 时退出码非零**：可直接当门禁（`wist-agentd diagnose || 处理`）。

### 变更

- `[OK]/[WARN]/[FAIL]` 在终端上按状态着色（绿/黄/红），一眼扫到 FAIL；重定向与 `--json`
  恒为纯文本，并支持 `NO_COLOR` / `CLICOLOR_FORCE`。
- 诊断复用守护进程同款判定（生效上送目标、控制面探测），不会「工具说一套、进程做一套」；
  全程只读，不改配置、不建目录（唯一副作用是 `paths.writable` 临时建/删一个探针文件）。

## [0.1.3]

### 新增

- **后台服务托管**：`service print | install | uninstall | status` 渲染并安装 systemd unit 或 launchd plist，
  随后加载并启动服务；`--no-activate` 只落盘定义并打印需要手动执行的加载命令。
- **命令行一次性注册**：`enroll --token <t>` / `enroll --token-stdin`，以及
  `service install --enrollment-token <t>`（先注册后装服务，token 被拒时不会留下半成品服务）。token 不写入配置、
  不落盘；重复注册是幂等空操作。
- 新增 `init-config [--stdout]`、`version`、`help` 子命令。
- file sink 不再要求显式声明路径：未声明的采集输出默认落到 `<数据根>/data/wist-records.ndjson`。
- `dev/verify-system-install.sh`：服务托管真机验收脚本（服务定义、开机自启、running、目录落点、采集输出、
  崩溃拉起、单实例），失败时保留现场并自动 dump 诊断。
- 新增文档：`docs/agentd-install-and-usage.md`（按安装方式组织的安装与使用手册）、
  `docs/agentd-service-deployment.md`（后台长期运行方案设计说明）。

### 变更

- 常驻/自启/拉起交给 OS 服务管理器；daemon 自身**只前台运行**（不自带 daemonize），单实例由 `flock` 保证。
- 默认配置目录：`/etc/wist-agentd`。配置目录在 `/etc/wist-agentd`
  下时，数据落 `/var/lib/wist-agentd`、日志落 `/var/log/wist-agentd`；其它位置则配置/数据/日志全部就地，因此非 root
  开发不会碰到 `/etc`、`/var/lib`、`/var/log`。只填充**未声明**的 `[paths]` 键——显式声明优先。
- `service install --force` 会**重建服务进程**：systemd 走 `daemon-reload` + `enable` + `restart`，launchd 走
  `bootout` + `bootstrap` + `enable`。其中"重建进程"这一步失败时会少量重试，以吸收服务管理器异步拆除的窗口；
  幂等步骤不重试。
- 主循环周期由 250ms 改为 3s（`TICK_INTERVAL`）。
- 稳态周期快照按"内容签名 + 心跳"收敛（`WIST_AGENTD_LOG_HEARTBEAT_SECS`，默认 300s，`0` 关闭收敛），
  内容不变的快照不再刷满磁盘。
- `service status` 额外输出运行/状态/日志目录、单实例锁状态，以及压成一行的配置错误。
- 文档：清除了仓库拆分前的旧路径引用，以及从未落地的机制描述。

### 修复

- systemd 定义对参数做转义，二进制与配置路径含空格、`%`、`$` 也能正确传递。
- systemd 上重装现在会重启服务，替换二进制或改动定义后能真正生效（`enable --now` 对已 active 的 unit 是 no-op）。
- 非 root 用户运行 `service status` 时，能探测 root 属主的单实例锁。
- 验收脚本某一步失败时保留现场并打印诊断，而不是在第一条失败命令上提前退出。

### 移除

- `control::capability_report` 及其 schema 文档：该 builder 没有任何调用方，且 `wist-contracts` 里没有任何消息
  承载 `CapabilityReport`，这份能力声明从未被发送出去。
- `docs/agentd-events.md`：其中描述的进程内事件对象在代码里不存在。

## [0.1.2-alpha] - 2026-09-14

### 变更

- 采用 `wist-contracts` 0.1.2 的 `AgentStatusReport` 命名。

## [0.1.1-alpha] - 2026-09-14

### 新增

- 首个独立发布：tag 触发构建 `x86_64-unknown-linux-gnu`、`aarch64-unknown-linux-gnu`、
  `aarch64-apple-darwin` 三个平台的产物，并接入 CI（build / test / clippy）与 `version.txt`。
- `wist-exec` 与守护进程同 crate 构建、一起发布。

### 变更

- 仓库从 `warp-insight` 拆出，`warp-agentd` 更名为 `wist-agentd`；适配 `wist-contracts` 的类型与 wire 值重命名。
- 升级 CI 依赖的 action 版本。

### 修复

- macOS 上指标上送的 TCP 读取更稳健。
- `endpoint_linux` 的 IPv6 `/proc` 地址用例；模块迁移、未使用 import 与 `reqwest` feature 问题。
- 拆分后 `test_exec_bin` 的 workspace 根定位。

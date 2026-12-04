# warp-insight 文件日志输入设计

## 1. 文档目的

本文档定义 `wist-agentd` 对日志文件的常驻读取能力。

这里的“文件日志输入”特指：

- `wist-agentd` 作为数据面常驻组件持续监控和读取文本日志文件
- 将文件新增内容转换为统一 telemetry record
- 进入统一 `record -> buffer/spool -> export` 主线

本文档不讨论：

- 远程动作里的 `file.tail` / `file.read_range`
- `syslog` / `journald` / `winlog` 等非文件输入
- `warp-parse` 内部 receiver 的实现细节

---

## 2. 核心结论

第一版固定以下结论：

- 文件日志读取是 `wist-agentd` 的一等数据面能力，不是远程动作替代方案
- 第一版必须明确对标 `Fluent Bit tail input`
- 对标对象是能力边界和工程行为，不是把 `warp-insight` 定义成 Fluent Bit 封装层
- 第一版必须覆盖（下列各项在当前实现中均有落点，真实流水线见 §5.1）：
  - 启动读头/读尾策略（`startup_position = head | tail`）
  - `commit point`、本地 checkpoint 持久化与 crash 恢复
  - 文件 rotate / truncate 处理
  - per-`agent` 全局 `seq` 取号与去重（见 §10.1.1）
  - 长行截断提交 + 计数、多行拼装、buffer/spool 背压
  - record 来源字段注入（`input_id` / `source_path` / `file_offset` / `file_offset_end`）与 `seq` 取号（见 §10.1）
- 该清单**不包含**以下机制（代码中无落点，不作为已实现能力）：
  - resource 绑定与资源引用（`resource_refs`）注入
    （契约 `TelemetryRecord` 固定为 `schema_version / agent_id / observed_at / input_id / source_path / body / file_offset / file_offset_end / seq` 九个字段，无资源引用字段）
  - `file watcher` 与轮询 fallback
    （`src/` 下无 `inotify` / `native_notify` 相关代码；读取由主循环 tick 逐轮驱动，
    见 `src/runtime/daemon_telemetry.rs` 中逐 input 的 `process_once_async`）
  - 递归 glob（`**`）与 `~` 展开（W1 明确不支持，见 §2.1）
  - k8s API 标签选择（`namespace` / `label` 过滤器）：W2 的结构化 `filters`，今天只有
    `exclude_globs` 这一种选择手段
- **W1 起支持文件族（glob / 目录）**：见 §2.1。它是**同一个**读取器的一条输入形态，
  不是第二套实现。
- **单文件轮转不用通配表达**（这是**策略**，不是缺能力）：一个文件是不是“历史”，不看它叫什么名字，
  看它是不是**当前正在被写的那个**。所以单个轮转文件（`wifi.log` → `wifi.log.0` → `wifi.log.1`）
  应当写成**单个显式路径**（`/var/log/wifi.log`），轮转由采集器按 **inode** 跟踪：
  文件被改名后**只把剩余的尾巴读完**（不读完会丢数据），再跟到新建的主文件。
  写成 `wifi.log*` 是**错的** —— 它把轮转产物当成独立采集对象，而那些是历史
  （实测教训：按名字/扩展名过滤永远列不全，`wifi.log.0` 没压缩但同样是历史）。
  文件**族**（目录 / 同构造多文件的 glob，如容器日志、DB csvlog 目录）才用 glob，
  并用 `exclude_globs` 剔掉归档产物（见 §2.1）。
  落地见 `src/telemetry/logs/files/file_watcher.rs` 的 `decide_resume`（`rotated_from_path` / `rotated`）
  与 `src/telemetry/logs/files/checkpoint_support.rs` 的 `find_rotated_path_async`；
  测试：`tests/rotation.rs::rotate_keeps_draining_old_file_tail_and_tracks_new_file_separately`。
- 第一版不要求完全复刻 Fluent Bit 的全部历史兼容行为

一句话说：

- `wist-agentd` 需要做一个可对标 `Fluent Bit tail` 的文件日志输入器
- 但输出目标不是 Fluent Bit tag/chunk 模型，而是 `warp-insight` 的统一 record / buffer 模型

实施阶段边界固定为：

- `M4` 实现其受控子集，用于在 `managed` 下验证数据面替代切片（`standalone` 不运行数据面）
- `M4` 的实现边界收敛为：
  - 显式单路径输入（`input_id` + `path`），**以及 W1 加的文件族目标**（glob / 目录）
  - 最小 `parser / multiline / checkpoint / rotate / truncate / restart recovery` 链路
  - 最小 `buffer / spool -> warp-parse / file output` 主线
- 本文档旧版本中的通用能力描述（discovery、watcher 策略、完整调度、保护模式与自观测扩展）没有代码落点，不作为已实现能力引用

### 2.1 文件族（W1）的能力边界

`path` 可以是三种形态，**行为分流看 `is_family_target`**：

| `path` | 形态 | 处理器 |
|---|---|---|
| `/var/log/auth.log` | 显式单文件 | `FileInputProcessor`（**行为与 W1 前逐字不变**）|
| `/var/log/containers/*.log` | 单层 glob | `FileFamilyProcessor` |
| `/var/log/postgresql`（目录）| 目录 = **有界递归**（子目录按层下探）| `FileFamilyProcessor` |

**支持**（`src/telemetry/logs/files/glob_match.rs`）：

- 只支持**绝对路径**；`~` 不展开。
- `*` / `?` / `[` 是元字符，**`*` 不跨目录**（`literal_separator(true)`）。
- `**` **仍被拒**：目录目标已经提供有界的递归（见下条），glob 侧不需要任意深度展开；
  工作参数/目录装载期由 `wist_contracts::work::is_file_target` 拦住；本机配置由
  `unsupported_target()` 报成「目标形态不支持」；万一绕过两层，文件族解析也返回 `InvalidInput`。
- 目录目标 = 该目录下**有界递归**：按 `host/YYYY/MM/DD/access.log` 这种现场形状下探子目录，
  深度上限 8 层（`DEFAULT_MAX_DIR_DEPTH`；**超过会打 warn 并给出一个被剪目录的例子**，
  不让“9 层那个目录为什么没采”变成只能读代码才能回答）。边界：**不跟随目录 symlink**
  （防环 / 防跑出根），文件 symlink 照旧跟随；命中硬黑名单的目录整棵剪掉；单次扫描最多访问
  `DEFAULT_MAX_SCAN_ENTRIES`（5 万）个目录项，超出同样打 warn（否则每 15s 的遍历会被
  一个塞满 `.gz` 的目录拖成无底洞）。
- `exclude_globs`（绝对路径 glob，按**展开后的完整路径**匹配）从匹配集里剔掉来源。
  排除只影响**新发现**：已经在跟踪的文件会把剩下的尾巴读完再释放（改排除项不等于丢数据）。
- `suffixes`（字面后缀，如 `log` / `.txt`）：只收文件名命中后缀的普通文件。它是**加法**
  （目录里“哪些算日志”），与 `exclude_globs` 的减法互补 —— 归档产物的名字列不全时，用后缀
  比列排除项可靠。大小写敏感；`app.log.1` **不**命中 `log`（必须整段结尾）；
  显式单文件目标不按后缀筛（那是“我就要这个文件”而不是“在这个目录里挑”）。
  **只能来自网关下发的工作**（`ApplicationLog` 的单元 spec），**不能写在 agentd 配置里**：
  采哪个目录、目录里哪些算日志是策展结论，入口只有网关
  （`/api/v1/admin/agents/{id}/custom-log-sources`）。本机配置里写 `suffixes` 会被
  `deny_unknown_fields` 当场拒掉。
- **非普通文件永不采**：FIFO、socket、指向目录的 symlink、断链 symlink 一律跳过；
  文件 symlink 跟随到**普通文件**才算（glob 里的 `/var/log/containers/*.log` 就是 symlink）。
  与后缀无关，这是目录采集的固定语义。
- **非文本文件自动过滤**：按扩展名（`.gz` / `.tar` / `.zip` / `.pcap` / `.sqlite` / 可执行与媒体等）
  在**发现阶段**就跳过；读取前再按**首字节**兜底（NUL / gzip / ELF / zip 等魔数，
  包括不带后缀的 `core` 与被当成 `.log` 的压缩轮转）。两个轮转文件 `.log.1` / `.log.2`
  仍是纯文本，照常采。
- **硬黑名单（不可配，优先于一切选择规则）**：`.ssh` / `.gnupg` / `.aws` / `.kube` / `.docker` /
  `.password-store` 目录下的文件，`/proc` `/sys` `/dev` `/run/secrets`，以及
  `id_rsa*` / `id_ed25519*` / `*.pem` / `*.key` / `*.p12` / `*.pfx` / `*.env` / `.pgpass` 这类
  凭据材料，**永远不采** —— 即使显式点名这个文件。
  它和网关的目录级黑名单是**同一张表的两层**：网关判“目录在哪”，这里判“具体哪个文件”
  （一个目录里同时有 `app.log` 与 `id_rsa` 时，只有这一层能拦住后者）。
- 典型用法（自定义目录）：网关配置 `dir = "/data/logs/myproj"` + `suffixes = ["log"]`，
  工作 spec 下发后等价于 `path = "/data/logs/myproj/*.log"`，但后缀可以给多个
  （`["log", "out"]`），也不必把 glob 语法写进路径（目录本身就是个合法的绝对路径）。
- **同一个真实文件只读一次**：目录里同时有 `link.log` 与其真实文件（或两条指向同一 inode 的
  symlink）时，按 `realpath` 去重，只保留先遇到的那条。
- 无匹配**不是失败**（空集合）；目录不可读是失败（要能看见）；**目录不存在**按
  `MissingInput` 报（与显式单文件一致 —— 目标还不存在是配置问题，不是「暂时没匹配」）。

**起始位置与历史文件**（规则见 D5/D10；**已实现**）：

| 情形 | 判定 | 起点 |
|---|---|---|
| 首扫时就存在的文件，`mtime` 超过 **30 天**（一个月）| 历史存量，不再更新 | **不采**（不纳入跟踪，不 `open`）|
| 首扫时就存在的文件，`mtime` 在 30 天内 | 现有内容算历史 | `tail`（跳过已有内容，只采追加）|
| 首扫之后**新出现**的文件 | 靠周期性重扫**监视发现** | `head`（从文件头读全过程）|
| 已在跟踪的文件 | — | checkpoint 续读 |
| 轮转（inode 变了）| — | 先按 `real_path` 找到被改名的旧文件把尾巴读完，再跟新主文件 |

判定基准**不是墙钟**，而是**首扫水位**：首次扫描时记录现存文件里最新的 `mtime`
（`first_scan_watermark_ms`），之后用文件自己的 `mtime` 与它比较。三条按顺序判定：

1. `mtime > 首扫水位` → 首扫之后才出现 → `head`（**优先**，不看它有多老）；
   首扫时目录为空（没有水位）→ 之后出现的文件都算新；
2. 否则（首扫时就存在），`mtime < now - 30d` → **不采**；
3. 否则 → `startup_position`（默认 `tail`）。

顺序是有意的：水位可能已经是很久以前（输入装了很久），此时“首扫后出现、但本身
`mtime` 也超过 30 天”的文件仍属于**新文件**，按 `head` 读全过程才不丢内容。

**为什么不用墙钟比 `mtime`**：Linux 的文件 `mtime` 由**粗粒度时钟**按 tick（常见 1–10ms）
刷新，和 `SystemTime::now()` 有偏差。拿首扫的墙钟毫秒去比，刚创建的文件 `mtime` 会
看起来比扫描时间**早几毫秒**，被误判成存量 `tail` 掉 —— 新文件内容整段丢（Linux 上必现，
macOS 时间戳更细所以容易漏掉）。水位与待判文件的 `mtime` 同源（都是文件系统时钟），
不存在这个偏差，也不会把首扫前刚写过的活跃大文件误判成新文件。

`first_scan_at` 只作“首扫已经做过”的标记；判定基准是 `first_scan_watermark_ms`。
两者都在首次扫描时写进 checkpoint（`LogCheckpointState`），重启保留 ——
这样停机期间新出现的文件仍按 `head` 读（不丢停机期间的日志）。

**边界（已定）**：

- 老文件“复活”（首扫时 >30 天被跳过，之后又被写入）：`mtime` 变新 → 按 `head` 从 0 读整份。
- 30 天为**固定常量**，暂不做成来源可配字段。
- 已跟踪的文件**不受** 30 天过滤（避免活跃文件因静默被丢）；其资源占用（工作集名额 / fd）由
  “静默让位”另行处理：已读完且未变长的文件可移出工作集并释放 fd，但**保留 checkpoint**，
  再增长时从原位置续读。
- **残差窗口（可接受）**：首扫之后**同一个 mtime tick** 内创建的文件，`mtime` 可能恰好等于水位
  → 按存量 `tail`。窗口 = 文件系统 `mtime` 粒度（Linux 常见 1–10ms；1s 粒度的文件系统
  最多 1s），只在首扫那一刻存在，风险内容就是这几毫秒内写入的几行。要彻底消除需要持久化
  “首扫见过的路径集”，暂不做。
- **已接受的限制（按 `mtime` 判定的代价）**：首扫之后**拷入**、但保留了 >30 天旧 `mtime`
  的文件（`cp -p` / 解包保留时间戳）会被判为“首扫存量 + 过期”而**不采**。要识别“刚出现”
  需要 ctime/birthtime（Linux 需 `statx`）或持久化“首扫见过的路径集”，暂不做。

**实现要点**：

- `first_scan_at` / `first_scan_watermark_ms` 持久化在 `LogCheckpointState`（首次扫描时写入，重启保留）；
- 纳管循环对**未跟踪**文件 `stat` 取 `mtime`（`file.rs::new_file_admission`）：
  - `mtime` 晚于首扫水位 → 首扫之后新出现 → `head`，**无论 mtime 多老都读**；
    首扫时目录为空（无水位）→ 都算新；
  - 否则（首扫存量）→ 超过 30 天没更新则**不采**（不纳入、不 `open`），否则按 `startup_position`（默认 `tail`）。
- 已跟踪文件从 checkpoint 续读，与此无关。
- 被跳过的历史存量计入自观测：`SelectionFiltered` 的 `historical=N`（与 `excluded/sensitive/non_text` 并列）。

**保护与分页**：`max_files`（默认 512，跟踪上限）、`max_new_files`（默认 32/轮，
新发现上限）、`rescan_interval_ms`（默认 15s，目录重扫与 3s tick 解耦）。
按 30 天过滤后，`max_new_files` 只用于**纳管节奏**（真正的历史存量已被 mtime 排除在外）。

> 发现阶段的上限（`max_paths` / 目录项预算）**先于** 30 天 `mtime` 过滤生效：树特别大时，
> 可能有一批文件根本没被发现（不是被 30 天规则跳过）。看到“目录里很多文件、`historical` 却是 0”
> 时，先看日志里有没有深度 / 预算 warn，或把采集目录收窄（按站点拆来源）。
>
> **2026-12-03 更新（已落地）**：发现环节已改为**目录索引 + 增量扫描**（默认 `discovery_mode = indexed`）：
> 不再每 tick 遍历整棵树，而是按目录 `mtime` 判断「是否有新增/删除」，只对变化的目录 `readdir`；
> 文件读取再用活跃度分级（hot/warm/cool/cold）控制 `stat` 频率。设计见
> [`log-file-discovery-incremental-scan.md`](./log-file-discovery-incremental-scan.md)。
> 目录目标默认走 indexed；glob 目标与显式 `discovery_mode = "legacy"` 仍是旧的全量重扫。

单轮预算（行 / 字节）**跳文件递减**；预算耗尽时后面的文件留到下一轮，
且**不落 offset=0 的 checkpoint**（那会把内容当成“已读过”永久跳过）——
除非轮转 / 截断已确定起点就是 0。

**错误隔离**：某个文件读失败（权限 / IO）不会拖垮整族 —— 其余文件照常交付并提交
checkpoint，错误在本轮末尾报给上层（下一轮重试那个文件）。扫描（打开目录）失败则是
整个 input 失败，并且**不推进扫描时钟**（每轮都会重试、都会报，而不是 15s 才报一次）。

**触顶上报**：工作集（每 tick 同时读的文件数，`max_working_set`）满了会让最冷的文件让位
（保留 checkpoint），**不会因为历史文件占着名额而拒绝新文件**；只有**新文件自己**挤不下时
才报 `CapacityExceeded`（`detail` 稳定、`refused/tracked` 进 `magnitude`）。
checkpointed set 另有上限 `max_tracked_files`，超出时丢弃最久没增长的冷条目（目录扫描会重新发现）。

**状态写盘**：只有**真的变了**（位置推进 / 集合变化 / 扫描）才重写 checkpoint。
空闲 tick 不重写：512 个文件的全量状态每 3s 写一次是数 GB/天的写放大。

**多行与 checkpoint**：`pending_multiline` 下移到**每个文件一份**
（`TrackedFileCheckpoint.pending_multiline`）；旧 checkpoint 的 input 级块会在首轮
自动迁到对应文件，迁移不上（文件条目已不在）的那块按到期封口交出去，不丢。
`real_path` 持久化 symlink 解析结果（轮转发生在真实目录里）。一个 `path` 只保留一条
checkpoint（同一路径换了 inode 时旧条目让位，否则新文件永远读不到）。

**不做**（D1 的红线）：不解析正文、不拆 CRI 头、不按容器名分派 —— agentd 只搬原文。

---

## 3. 对标基线

### 3.1 参考对象

当前对标基线采用 Fluent Bit 官方 `Tail` 输入文档：

- `https://docs.fluentbit.io/manual/pipeline/inputs/tail`

按当前官方文档，Fluent Bit `tail` 已覆盖以下关键能力：

- `path` / `exclude_path`
- `read_from_head`
- `read_newly_discovered_files_from_head`
- `db` / `db.sync` / `db.compare_filename`
- `rotate_wait`
- `inotify_watcher`
- `buffer_chunk_size` / `buffer_max_size`
- `mem_buf_limit`
- `skip_long_lines` / `skip_empty_lines`
- `parser`
- `multiline.parser`
- `path_key` / `offset_key`
- `ignore_older`

### 3.2 对标口径

对标时要明确：

- 目标是达到同类成熟日志文件输入器应有的能力下限
- 不是要求配置名、内部状态文件格式、输出结构与 Fluent Bit 完全一致
- `warp-insight` 可以用更适合自身架构的对象模型替代 Fluent Bit 的 plugin/tag/chunk 习惯

### 3.3 我们应优于 Fluent Bit 的地方

第一版设计应明确争取在以下方面优于 Fluent Bit：

- `commit point`、checkpoint 与本地 spool / buffer 的关系更清晰
- record 自带来源定位字段（`source_path` / `file_offset` / `file_offset_end`）与归属字段 `input_id`，不依赖后置 filter 拼装
- 交付语义显式：per-`agent` 全局 `seq` + at-least-once（见 §10.1.1）
- spool 超限是显式的「暂停采集 + 工作状态通知」状态，而不是静默丢弃
- 仅在 `managed` 模式下运行；`standalone`（无网关）下不采集、不缓冲、不上送

---

## 4. 边界定义

### 4.1 它负责什么

文件日志输入负责：

- 读取配置指定的目标文件（`file_inputs[].path`，单个显式路径）
- 持续读取新增内容
- 进行按行切分
- 执行 parser / multiline 预处理
- 填充 record 来源字段（`input_id` / `source_path` / `file_offset` / `file_offset_end`）与 `seq`
- 把结果写入统一 telemetry pipeline
- 管理本地 checkpoint

### 4.2 它不负责什么

文件日志输入不负责：

- 远程文件内容读取
- 控制平面计划下发
- 复杂语义解析与 AI 推理
- 中心侧审计归档
- 取代 `warp-parse` 进行大规模规则解析

### 4.3 与 `file.tail` 的关系

必须明确区分：

- `logs.file_inputs[]`：
  常驻数据面输入
- `file.tail`：
  远程动作 opcode，用于临时诊断读取

两者都可能读取同一路径，但职责完全不同。

---

## 5. 运行模型

### 5.1 总体流水线

文件日志输入的流水线（由 daemon 的 telemetry tick 逐 input 轮询驱动，入口为 `src/runtime/daemon_telemetry.rs:167` 的 `FileInputProcessor::process_once_async`）固定为：

```text
按配置路径打开 -> 判定续读位置（resume / truncate / rotate）
-> 增量读取（预算内、长行截断）-> 按行切分 -> 多行拼装
-> 解析为 telemetry record -> 挂载来源字段与 seq
-> 入队本地 telemetry buffer/spool -> 到达 commit point -> 推进 checkpoint
```

各阶段对应的真实模块：

- 续读位置判定（`startup_position` / truncate / rename-rotate）：`src/telemetry/logs/files/file_watcher.rs` 的 `decide_resume_async`
- 增量读取与按行切分（`max_read_bytes_per_tick` / `max_lines_per_tick` / `max_line_bytes`）：`src/telemetry/logs/files/file_reader.rs` 的 `read_from_offset_async`
- 多行拼装：`src/telemetry/logs/multiline.rs`、`src/telemetry/logs/files/multiline_support.rs`
- 解析为 record（分配 `seq`）：`src/telemetry/logs/parser.rs` 的 `parse_folded_lines`
- buffer/spool 与 `commit point`：`src/telemetry/logs/files/delivery_support.rs`、`src/telemetry/buffer.rs`、`src/telemetry/spool.rs`
- checkpoint / `seq` 推进：`src/telemetry/logs/files/checkpoint_support.rs`、`src/state_store/log_checkpoints.rs`、`src/state_store/log_seq_state.rs`

驱动方式是**轮询 tick**：每个 tick 对每个 input 调用一次 `process_once_with_handles_async`（句柄表由调用方跨 tick 持有）；不存在事件驱动 `watcher`、多路径 `discover` 与扫描调度阶段。

### 5.2 读取模型

每个被跟踪文件应维护独立 reader 状态：

- 当前 `file identity`
- 当前 `read offset`
- 最近读取时间
- 当前行缓冲
- multiline 暂存状态

读取语义固定为：

- 只读取追加内容
- 默认按 `\n` 切分
- 对未完成尾行不提交，留待下次读取补齐（行边界结算见 §6.5）

#### 5.2.1 句柄跨 tick 复用（read offset 之外的状态）

文件句柄本身也是需要跨 tick 维护的状态（`src/telemetry/logs/files/file_handles.rs`）：

- 稳态下每批读完**不关句柄、不重新 `open()`**；续读靠 `seek(offset)`。
- “这个句柄还对不对得上路径”用路径 `stat` 与句柄打开时的 `(device, inode)` 比，
  只有轮转 / 文件被重建时才重开一次。
- checkpoint 探针（提交位置前 16 字节）与头部指纹都从**同一个句柄**读。
- 一轮 tick 结束时关掉本轮没用到的句柄（撤活 / 文件消失），并有总量上限（默认 512，
  与 service 的 `LimitNOFILE=65536` 同量级）。

为什么这不是优化题而是正确性题：`open()` 是能被审计规则看见的动作。若每次读都 `open()`
一次，在「审计日志自身也被审计」的主机上（`-w /var/log/audit/audit.log -p rwa -k auditlog`，
等保 / CIS 类基线常见）就会形成

```text
读 audit.log → 审计规则记下这次 open → audit.log 多出 4~6 行 → 下一批又有行可读 → 再 open
```

这个环会一直跑到追平时间片用尽（实测一台机 ~50 次 open/秒，10 分钟几十万条记录全是采集器自己踩出来的），
并且会顶高 auditd backlog、压掉真正的安全事件。

---

## 6. 配置骨架

第一版在 `AgentConfig.telemetry.logs`（契约 `LogsSection` / `LogFileInputSection`）下固定如下结构：

```text
LogsSection {                          # [telemetry.logs]，全局配置（非 per-input）
  file_inputs[]?                       # 或 file_inputs_file 指向外置清单（二选一）
  file_inputs_file?
  in_memory_buffer_bytes?
  max_line_bytes?
  max_read_bytes_per_tick?
  max_lines_per_tick?
  spool_max_bytes?
  spool_over_limit?                    # 当前仅 "pause"
  spool_dir?
  output {                             # kind = "file" | "tcp"
    kind
    file { path }
    tcp { addr, port, framing }
  }
}
```

```text
LogFileInputSection {                  # [[telemetry.logs.file_inputs]]
  input_id                             # 必填，唯一
  path                                 # 必填，单个显式路径 / 目录 / 单层 glob
  startup_position?                    # "tail"（默认）| "head"
  multiline_mode?                      # "none"（默认）| "indented" | …
  exclude_globs?                       # 绝对路径 glob，从文件族匹配集里剔掉
  # suffixes                          # **不在配置里**：只由网关的 ApplicationLog 工作下发
  filters?                             # 容器选源（namespace_in / pod_not_in / name_in / name_not_in）
  drop_if_contains?                    # 噪音行子串
}
```

实施阶段约束：

- `M4` 实现只要求其中的受控子集：
  - `input_id`
  - `path`（单路径目标字段）
  - 最小 `startup_position`
  - 最小 `multiline_mode`

字段归属：

- 归 `LogFileInputSection`（per-input）：`input_id`、`path`、`startup_position`、`multiline_mode`
- 归 `LogsSection`（**全局**）：`in_memory_buffer_bytes`、`max_line_bytes`、`max_read_bytes_per_tick`、`max_lines_per_tick`、`spool_max_bytes`、`spool_over_limit`、`spool_dir`、`file_inputs_file`、`output`

字段说明：

- `startup_position`
  - `tail`（**默认**）：只采启动之后的**新增**内容 —— 不重放历史（一个几百 MB 的存量文件
    不会在启动瞬间被灌进数据面）。与授权派活同口径（`AppliedWorkGrant::log_inputs` 写死 `tail`），
    也与 Fluent Bit 的 `read_from_head = false` 一致。
  - `head`：首次读到该文件时**从文件头读一遍**。要看历史才显式写它 —— 那是运维的
    一次性动作，不该由默认值顺带触发。
  - 取值只允许 `head` / `tail`（`wist-validate`：`invalid_log_startup_position`）。
  - **对文件族（目录 / glob）目标**：是否采历史、以及 tail / head，改由 §2「起始位置与历史文件」的
    `mtime` × `first_scan_at` 规则决定（30 天内的首扫存量 → `tail`；首扫后的新文件 → `head`；
    超过 30 天 → 不采）。本字段只对**显式单文件目标**与「首扫默认值」生效。

### 6.1 `parser`

不存在独立的 `parser` 配置项（契约里没有该字段）。解析阶段固定：
`src/telemetry/logs/parser.rs` 的 `parse_folded_lines` 把行直接映射为 `TelemetryRecord`
（不做结构化字段提取）。

### 6.2 `multiline`

配置项是 `LogFileInputSection.multiline_mode`（**不是** `multiline` 子结构），取值与
`wist_contracts::work::MULTILINE_MODES` 同源（校验层直接取词表，不另写一份）：

- `none`（默认）
- `indented`
- `mysql_slow`
- `postgres_csv`
- `container_cri`

### 6.3 长行保护（`max_line_bytes`）

**v1 决策（长行保护）**：超长行采用「**截断提交 + 计数**」——

- `max_line_bytes`（`[telemetry.logs]` 全局字段，默认 1 MiB）：单行超过上限时按上限截断后作为一条记录提交，不阻塞读取、不丢后续行；
- 每次截断计入 `truncated_lines` 计数（精确语义见 §6.5）；
- 目的：避免“无换行大文件”把内存拖垮或让读取永久不推进。

> 精确边界语义（行边界结算、恰等于上限不截断、EOF 截断提交、分块回放等）见 §6.5。

### 6.4 spool 超限（`spool_max_bytes` / `spool_over_limit`）

**v1 决策（spool 超限）**：spool（落盘待发队列，见 `src/telemetry/spool.rs`）必须有上限；
超限时「**暂停采集 + 工作状态通知**」——保完整、不丢数据：

```text
[telemetry.logs]               # 全局字段，不属于单个 input
spool_max_bytes?               # 全局 spool 上限（字节）
spool_over_limit = "pause"     # 当前仅 pause
```

超限（`pause`）语义：

1. 停止读取新行与 checkpoint 推进（已读未发数据留在 spool，源文件继续增长，恢复后从 checkpoint 续读）；
2. spool 保持不动，继续按 tick 回放；回放到清空后**自动恢复**采集；
3. 进入/退出该状态各产生一次**工作状态通知**（work-state notification，非告警/非失败）并**上报**：
   本地记 stderr（`src/runtime/daemon_runtime_state.rs:42-53`），开控制面时随 `AgentStatusReport.work_state_changes` 上报（`src/runtime/daemon.rs:226-233`）；
4. 若期间源文件被系统轮转/清理掉，属于系统侧行为，agent 不保证该部分（见 §11）。

### 6.5 边界语义与实现一致性（v1 实现，已由 5 轮 review 固化）

本节把 §6.3 / §6.4 的意图收敛成**可测试的精确语义**，与
`telemetry/logs/files/{file_reader,file}.rs`、`telemetry/spool.rs` 的实现一致。

**读取预算（`max_read_bytes_per_tick` / `max_lines_per_tick`）**

- 预算与行数只在**行边界**结算：`line_consumed == 0` 时才可能因预算停读；
- **行内不因预算中断**——单行可能超过 `max_read_bytes_per_tick`，但绝不会被切成两半；
  否则「行长 > 预算且跨多个缓冲块」会让每轮从行首重读、`committed_end_offset` 永不前进（已修，见下表）；
- 停读点保证下次从**行首**续读（`committed_end_offset` 落在行边界）。

**截断（`max_line_bytes`）**

- 只提交**完整行**；文件尾部的半行不提交（下次继续）；
- 单行**恰等于** `max_line_bytes`：不截断；**超出**即截断提交（保留前 `max_line_bytes`），
  跳过该行剩余到行尾后原子提交，并计入 `truncated_lines`；
- 截断行的 `end_offset` 指向**真实行尾**（checkpoint 不会卡住）；到 EOF 无换行时也提交截断行；
- `ReadLimits` 对上限做 `max(1)` 夹取，避免 0 预算导致零推进。

**背压 / 暂停（`spool_max_bytes` / `spool_over_limit`）**

- 触发：回放（replay）失败**且** `spool_bytes >= spool_max_bytes`（含恰好相等）；
- **回放优先**：只要 sink 能回放成功，即使 spool 已超限也先回放清空，不进入暂停；
- 暂停/恢复是**工作状态变化（work-state notification）**，不是告警、不是失败；
  命名不能用 “告警”。进入与退出（恢复）是同一类通知的两个事件：`paused` / `resumed`；
- 暂停期间：不读源、不推进 checkpoint、`spool` 保持不变；回放至清空后**自动恢复**；
- **应上报**：进入/退出各产生一次工作状态通知并上报（不能只落本地日志）；
  接收方与通道见 [`development-plan.md`](./development-plan.md) §W1「待办（follow-up）」。
- `drop_oldest` 已从校验收敛掉：**v1 仅接受 `pause`**（保完整优先），按 input 优先级丢弃留待后续。

**回放进度（`{spool}.ndjson.cursor`）**

- 回放逐批推进一个旁路游标（下一条待发记录在 spool 里的字节偏移），每批**完整送达**后前移；
  中途失败时游标停在已送达的最后一条之后，下一拍从那里继续；
- 只有整份读完才删 spool 与游标；已消费前缀超过 1 MiB 且超过文件一半时压缩一次（先归零游标、
  再原子替换文件，保证崩溃最多重复、不会跳过未发数据）；
- 不变量：**游标绝不越过未送达的记录**；游标缺失/损坏一律按 0 处理（宁重不丢）；
- `spool_max_bytes` 与 `diagnose` / `investigate` 的积压数都按**还没送出去**的字节判定
  （已回放前缀不计）——否则一次长故障后的前缀会把输入误判成超限、白停采集；
- 压缩失败（磁盘满 / 权限错）只告警，不阻断回放：压缩只是“回收空间”。
- 为什么需要它：没有游标时任何一次中途失败都会让下一拍从第 0 字节重来，已送达的数据被反复
  重发，下游背压时形成正反馈（issue #55）。

**配置校验**

- `spool_over_limit = pause`（仅此一值），否则 `invalid_logs_spool_over_limit`；
- `max_line_bytes` / `max_read_bytes_per_tick` / `max_lines_per_tick` / `spool_max_bytes`
  必须 > 0，否则分别返回 `invalid_logs_max_line_bytes` / `invalid_logs_max_read_bytes_per_tick` /
  `invalid_logs_max_lines_per_tick` / `invalid_logs_spool_max_bytes`（避免 0 值造成永久暂停或零预算）。

**review 固化的缺陷与修复（与用例对应）**

| # | 问题 | 类型 | 修复 | 测试 |
|---|---|---|---|---|
| 1 | 行长 > 预算且跨缓冲块时每轮从行首重读、永不推进 | 缺陷 | 预算只在行边界结算 | `long_line_larger_than_read_budget_still_completes`、`line_over_read_budget_is_delivered_without_loss` |
| 2 | （无新缺陷）分块/预算在 Processor 层行为 | 验证 | — | `chunked_read_by_max_lines_advances_checkpoint_each_tick_without_loss`、`resumes_from_line_start_after_byte_budget_stop` |
| 3 | （无新缺陷）截断边界语义 | 验证 | — | `line_exactly_at_max_line_bytes_is_not_truncated`、`line_one_byte_over_max_line_bytes_is_truncated_and_counted`、`truncated_line_without_trailing_newline_is_committed_at_eof`、`multiple_truncated_lines_are_each_counted`、`truncated_long_line_with_small_budget_still_completes`、`read_limits_clamp_zero_to_one_and_still_make_progress` |
| 4 | （无新缺陷）背压边界（相等即暂停、健康即回放） | 验证 | — | `spool_exactly_at_limit_pauses`、`spool_over_limit_with_healthy_sink_replays_without_pausing` |
| 5 | 上限为 `0` 被接受 → 永久暂停 / 零预算 | 健壮性 | 上限非零校验 | `config_with_zero_{spool_max_bytes,max_line_bytes,max_read_bytes_per_tick,max_lines_per_tick}_is_rejected`、`config_with_drop_oldest_spool_over_limit_is_rejected` |

> 表中「工作状态通知的上报」已落地、`drop_oldest` 已收敛为仅 `pause`，见
> [`development-plan.md`](./development-plan.md) §W1「待办（follow-up）」。

---

## 7. 本地状态与 checkpoint

字段级 schema 独立定义在：

- [`log-file-state-schema.md`](./log-file-state-schema.md)

本节只保留与运行语义直接相关的结论。

### 7.1 状态文件位置

第一版建议每个文件日志输入在本地维护：

- `state/logs/file_inputs/<id>/checkpoints.json`

### 7.2 `commit point` 与 checkpoint 推进规则

checkpoint 不能在“刚读到文件内容”时立即推进。

建议固定为：

- 读取内容并形成 record
- record 已成功进入本地 telemetry buffer
- 若启用了 spool，则以 durable spool 接纳成功为 `commit point`
- 若未启用 spool，则以 input 认可的本地 buffer 安全接纳点作为 `commit point`
- 之后再推进 checkpoint

**序号（`seq`）持久化**：`next_seq` 为 **per-`agent` 全局**计数器，存独立文件 `state/logs/seq.json`；每个 input 提交 checkpoint **前**把当时的全局值原子写回该文件（前移一位，见 §10.1.1），重启后从该文件续号，全局不回退。

这样可以保证：

- 正常运行与优雅退出时尽量不丢数据
- 异常崩溃时提供 at-least-once
- 允许小范围重复，不允许静默跳过

### 7.3 crash 恢复语义

第一版建议固定：

- 恢复时优先使用 checkpoint 中的最近已提交 `checkpoint offset`
- 如果 crash 发生在“已读取但未提交 checkpoint”窗口，允许重复少量记录
- 不允许因为 crash 把未持久化确认的数据视为已成功消费

---

## 8. rotate / truncate 语义

### 8.1 rotate

第一版必须支持最常见的 rename-rotate 场景：

1. 原路径文件被 rename 到新路径
2. 新文件在原路径重新创建
3. reader 继续读取旧文件剩余尾部
4. 同时开始跟踪新文件

### 8.2 truncate

第一版必须识别 truncate / copytruncate 这类场景。

建议规则：

- 同一 `file_id` 下，如果当前文件大小小于已提交 `checkpoint offset`
- 视为发生 truncate
- 将 `read offset` 重置到 `0`

### 8.3 inode 复用

inode 复用是 `file reader` / `tail reader` 的高风险边界。

第一版建议：

- 必要时结合 `fingerprint`
- 当身份判断不可靠时，宁可保守重读少量内容，也不要静默跳过

---

## 9. 多行日志

第一版必须把 multiline 作为一等能力，而不是后期补丁。

原因很直接：

- Java / Python / Go stacktrace 很常见
- Docker / CRI 容器日志天然存在拆分与重组需求
- 没有 multiline，文件日志输入很难达到 Fluent Bit 同等级可用性

### 9.1 第一版最小模式

当前实现支持的取值见 §6.2：`none` / `indented` / `mysql_slow` / `postgres_csv` / `container_cri`。

### 9.2 flush 规则

组装/收尾规则按当前实现固定（没有 `flush_timeout_ms` / `max_lines` / `max_bytes` 这三个配置项）：

- 组装形状：只有会折叠的读法（`indented` / `mysql_slow` / `container_cri`）挂起状态；
  `indented` 的续行判定是行首为空格或制表符；`container_cri` 先剥掉 CRI 封装头
  `<RFC3339> <stdout|stderr> <F|P> `，再按**应用自己的头部**开记录：glog（`I1105 …`）、
  行首时间戳（`yyyy-mm-dd hh:mm` / `yyyy/mm/dd hh:mm` / ISO `T…`）、方括号包住的
  行首时间戳（`[yyyy-mm-dd hh:mm:ss,SSS]`，log4j / logback）、**纯时刻**
  （`hh:mm:ss[.SSS|,SSS]`，logback 默认的 `%d{HH:mm:ss.SSS}`，含方括号写法
  `[hh:mm:ss.SSS]`；要求时刻之后紧跟日志级别或 `[` 线程名，否则 `09:08:07 count=3`
  这类正文会被当成头）、Doris `RuntimeLogger`、
  以及 k8s + Docker 的 `{"log":…}`（一行一条）。`at …` / `Caused by:` / SQL 续行跟随
  当前记录；CRI 的 `F` 只是行封装，不参与边界。正文仍原样保留 CRI 头（拆分归数据面）。
  挂起状态存于 checkpoint 的 `pending_multiline`
  （`source_path / body / start_offset / end_offset / last_updated_at`）。
- 收尾触发条件（四类）：
  1. 读到一条**非续行开头**的行：立刻收尾上一条（`multiline.rs:57-91`，不依赖超时）；
  2. **固定 1s idle flush**：本 tick 没有读到新行且 `observed_at - last_updated_at >= 1000ms`
     时收尾（`MULTILINE_IDLE_FLUSH_MS = 1000`，`src/telemetry/logs/files/multiline_support.rs:12`、
     同文件 `:98-112`，调用点 `src/telemetry/logs/files/file.rs:313-323`）；
  3. 源路径变化：挂起状态的 `source_path` 与当前源不一致时收尾（`multiline_support.rs:60-81`，调用点 `file.rs:275-284`）；
  4. 识别到 rotate / truncate：直接收尾挂起内容（`file.rs:266-273`）。
- `multiline_mode = none` 时不存在组装：每条已提交行直接成为一条 record（`multiline.rs:40-50`）。
- 文件尾部半行、长行截断等边界由读取阶段（`file_reader.rs`）决定，多行组装层不另行截断；
  当前也没有 `truncated` / `multiline_flush_reason` 这类多行诊断字段。

### 9.3 与 parser 的顺序

第一版固定顺序（与 §5.1 一致）：

- 先按 `multiline_mode` 做必要的拼装（`src/telemetry/logs/multiline.rs`）
- 再映射为统一 record（`src/telemetry/logs/parser.rs`），该步不做结构化字段解析
- 最后注入来源字段与 `seq`

不要让 parser 和 multiline 形成循环依赖。

---

## 10. 统一 record 与去重

### 10.1 record 字段

文件日志输入不定义自己的输出对象，直接产出契约
`wist_contracts::telemetry_record::TelemetryRecord`
（`wist-contracts-0.1.2/src/telemetry_record.rs`）；唯一构造点是
`src/telemetry/logs/parser.rs` 的 `parse_folded_lines`（只调用 `TelemetryRecord::new_log(...)`）。

record 字段固定为 9 个，不做扩展：

- `schema_version`
- `agent_id`
- `observed_at`
- `input_id`（记录所属 input，spool/路由用，不进帧）
- `source_path`
- `body`
- `file_offset`
- `file_offset_end`
- `seq`（per-`agent` 全局单调递增 `u64`，去重/缺口键，见 §10.1.1）

字段来源与语义：

- `input_id` 取配置 `LogFileInputSection.input_id`；`source_path` 取配置的显式 `path`；
- `file_offset` / `file_offset_end` 是解析前的行边界偏移（截断行的 `file_offset_end` 指向真实行尾，见 §6.5）；
- `observed_at` 为读取时刻；`body` 为原文（multiline 时为拼装后的正文）。

record **没有** `source_type`，也没有 `source.file_id` / `source.device_id` / `source.inode`
这类来源子结构，更没有 `resource_refs` 之类的资源引用字段。
文件身份信息（`file_id` / `device_id` / `inode` / `fingerprint`）只落在**本地 checkpoint**
（`src/state_store/log_checkpoint_state.rs` 的 `TrackedFileCheckpoint`），用于 rotate/truncate
判定与续读位置；这些字段**不进 record**，也不随数据帧上送
（帧信封只有 `schema` / `agent` / `ts` / `seq`，见 §10.1.1）。

### 10.1.1 `seq` 与去重规则

**为什么不用 offset 单键**：truncate 后 offset 会复用、文件被替换但路径不变，旧键会把新数据误判为重复，故用 `seq` 作为唯一去重/缺口键。

**`seq` 定义**：

- 粒度：`per agent`（全局）；形态：`u64` 单调递增；
- 分配：记录生成时取号；`next_seq` 为 agent 级全局计数器，存独立文件 `state/logs/seq.json`，提交 checkpoint 前原子写（前移一位）；崩溃重读沿用同一 `seq`，误删单个 checkpoint 不回退号源；
- 重启：从 state 续号，只要求**不回退**（不要求连续）。

**上送帧**：在信封中新增 `seq`（与 `agent` 等通用字段并列），原文仍在 `LOGRAW:` 之后。帧信号无关，不携带 `input`/文件路径/偏移等来源字段。

**下游去重（数据面规则）**：

1. 主键 `(agent_id, seq)` → 命中即丢弃。

> 不引入位置/世代辅助判据：崩溃窗口内「已 spool、未提交」的记录重读时沿用**同一个** `seq`，`seq` 去重已能覆盖崩溃窗口重复，无需 `(file_id, offset)` 位置判据。

**缺口检测**：同 `agent_id` 内 `seq` 不连续即为可疑丢行，由下游按需处理。

### 10.2 与 Fluent Bit 的差异

这里不要求照搬 Fluent Bit 的 `tag` / `tag_regex`：Fluent Bit 用 tag 做路由，而
`wist-agentd` 的 record 没有 tag 字段，归属信息由 `input_id` 承载
（契约注：`input_id` 记录所属 input，spool/路由用，不进帧）。

record 的可读内容是 `body`（原文）加来源定位字段
（`source_path` / `file_offset` / `file_offset_end`）；当前没有从文件名 regex
提取字段再挂到 labels / attrs 的机制（见 §10.1）。

---

## 11. 资源预算与 backpressure

文件日志输入属于“不可反馈输入”。

这意味着：

- 无法像 HTTP / OTLP push 一样把背压直接传回上游
- 只能靠本地 queue、spool 和限额来吸收

### 11.1 第一版必须具备的保护手段

- 读取与内存上限（`max_read_bytes_per_tick` / `max_lines_per_tick` / `in_memory_buffer_bytes`，均为 `[telemetry.logs]` 全局字段）
- 全局 telemetry spool 上限（超限**暂停采集 + 工作状态通知**，不丢数据）
- 长行**截断提交 + 计数**（见 §6.3 `max_line_bytes`）

### 11.2 超限时的行为

当前只有一种超限行为（代码里没有 protect / degrade 模式，也没有 drop reason）：

1. 达到 `spool_max_bytes` 且回放失败时，**暂停该 input 采集并发工作状态通知**（保完整，不丢数据）；
   暂停期间不读源、不推进 checkpoint，回放成功（spool 清空）后自动恢复（见 §6.4 / §6.5）
2. `drop_oldest` 按 input 优先级丢弃为未来备选（当前校验只接受 `pause`，无落地代码）

---

## 12. 验收标准

### 12.1 `M4` 受控子集验收

`M4` 只按受控子集验收，不以完整通用 `file input` 为交付门：

1. 在 `control_plane.enabled = true`（`managed`）时，能稳定读取一个显式配置的文件路径。
2. 能在 restart 后基于已提交 checkpoint 恢复，并满足 at-least-once。
3. 能正确处理 append、rename-rotate、truncate 与最小 multiline 基线。
4. 能把 `input_id`、`source_path`、`file_offset`、`file_offset_end` 与 `seq` 稳定挂入 `TelemetryRecord`。
5. 能通过 `warp-parse` 或本地 fallback 输出，验证至少一类 `managed` 数据面替代链路。
6. 单 input 只对应一个显式路径，且不提供事件驱动 watcher 与多路径发现（见 §5.1）。

---

## 13. 当前决定

当前阶段固定以下结论：

- **运行模式边界（2026-10-18 定）**：`standalone`（无网关）不采集、不缓冲、不上送；
  本文描述的 file input 只在 `managed` 下运行
- 文件日志输入必须进入 `wist-agentd` 第一版 logs 设计范围
- 其目标是对标 Fluent Bit `tail`，不是依赖 Fluent Bit
- 配置、checkpoint、rotate、multiline、budget 必须一起设计，不能拆成零散补丁
- `file.tail` 不能替代常驻文件日志采集
- `M4` 先落受控单路径替代切片（`managed`，单 `input_id` + 单 `path`，轮询 tick 驱动，见 §5.1）
- **长行策略**固定为“截断提交 + 计数”（`max_line_bytes`，默认 1 MiB，见 §6.3）
- **spool 有上限，超限策略**固定为“暂停采集 + 工作状态通知”（保完整，见 §6.4/§11）；`drop_oldest` 为未来备选（v1 校验只接受 `pause`）
- **交付语义**为 at-least-once（可能重复、不丢）：spool 接纳成功即推进 checkpoint；去重采用 per-`agent` 全局
  `seq`（`next_seq` 存独立文件、先于 checkpoint 前移原子写）+ 下游组合键去重（见 §10.1.1）
- **源日志默认不清理**（只读采集）：轮转/清理交给系统或中心策略；agent 自身的 spool 与本地输出必须有界并轮转

# 文件日志发现（增量扫描）实施计划

> **对应设计**：[`log-file-discovery-incremental-scan.md`](./log-file-discovery-incremental-scan.md)
> **状态**：实施计划（待评审）
> **原则**：一个批次一个 PR，可独立合并与回滚；行为切换靠开关，不靠「大爆炸替换」。

## 进度

> **P2 代码 review 修复（2026-12-03）**：首扫水位错误（会回放历史）、索引读写/落盘失败
> 会让输入停摆、单目录无条目上限、目标根缺失时的 forget/add 抖动、`state_dir` 相对路径导致
> 自采保护失效、默认 tick 预算与 10s SLO 不自洽、**深度上限 off-by-one（引擎比 legacy 浅一层）**、
> **扫描上限在单目录内未生效**、**时钟回拨无处理**、**目标根可能被容量淘汰** —— 均已修复并配回归测试。
> 未修：单目录 > 5 万条目仍只能看到前缀（与 legacy 同病，per-dir 游标留到 P4）；
> `max_tracked_files` / `max_working_set` / `max_dormant_files` 只解析、P4 才生效。

| 批次 | 状态 | 说明 |
|---|---|---|
| P0 | ✅ 已落地 | 指标基线 + `discovery` 模块骨架 + 配置字段（默认值 = 现行为） |
| P1 | ✅ 已落地 | `dir_index.bin` 编解码 / 原子写 / `.prev` 回退 / WAL（单测覆盖） |
| P2 | ✅ 已落地 | `discovery_mode=indexed`：目录 stat 驱动 + 变化才 readdir + 剪枝作用域；默认仍 `legacy` |
| P3 | ✅ 已落地 | checkpoint 能读 v1/v2、**仍写 v1**；未知 schema 拒绝；v2→v1 降级落盘 |
| P4 | ✅ 已落地 | `fileset`：分级 + 工作集/容量分层；冷文件让位、新文件不再被历史文件挡住 |
| P5 | ✅ 已落地 | checkpoint 写 v2；`next_stat_at` 驱动分级调度（hot 每 tick / warm 3s / cool·cold = SLO）；停期不读也保留 offset |
| P6 | ❌ 已撤销（删除） | 曾实现文件事件加速器（inotify/kqueue），后经评估 **整体删除**：非正确性必需、是日志链路唯一的平台分叉点、且没有配置 owner（见 §8） |
| P7 | ✅ 已落地（代码/文档） | `discovery_mode` 默认切 `indexed`（保留 `legacy`）；排障文档补 `discovery_metrics`；现场验收需部署后执行 |

> P2 已接线，`discovery` 模块的 `#![allow(dead_code)]` **已删除**：
> 现在没有生产调用点的只剩 `DIR_FLAG_ROOT`（容量淘汰保根）与 `save_snapshot`（P3/P5 用），
> 各自带针对性 allow。
>
> **P2 实现备注**（与初稿的差异 / 新增约束）：
> 1. **只对目录目标启用** `indexed`；glob 目标仍走 `resolve_family_paths`（没有可枚举的树，
>    索引无从建立），下一步可单独评估。
> 2. **采集状态目录（`state_dir`）永不进索引**：否则 `dir_index.wal` 会被当成日志采上来
>    （测试里已钉死）。
> 3. `persist::load` 在**没有快照但有 WAL** 时从空索引重放：首轮只写 WAL、还没 compact。
> 4. 剪枝改为 `FamilyPrune { All | OnlyScanned | Skip }`：indexed 只清「本轮 readdir 过的
>    目录」，杜绝“没扫到 = 不再匹配”。
> 5. WAL 只在**目录 mtime 变化 / 退避级别变化 / 新增 / 删除**时写：`next_scan_at` 每轮
>    都前移，全写等于每 tick 重写 67k 目录的调度表。
> 6. 引擎**每个 tick 新建**（与现有处理器生命周期一致），从磁盘恢复索引；后续可改为常驻
>    内存（P4/P7）。

---

## 0. 现状代码落点（改动前先认门）

| 设计概念 | 现有落点 | 说明 |
|---|---|---|
| 文件族扫描入口 | `src/telemetry/logs/files/glob_match.rs::resolve_family_paths`（L68） | 每次调用遍历整棵目标树 |
| 目录递归 | `glob_match.rs::walk_dir`（L635）/ `list_dir_files`（L596） | 受 `DEFAULT_MAX_SCAN_ENTRIES`（L544，5 万）与 `DEFAULT_MAX_DIR_DEPTH`（L537，8）约束 |
| 选择过滤 | `glob_match.rs::SelectionGate`（L241） | 每轮对全部命中项求值（`excluded` 计数来源） |
| 采集主循环 | `files/file.rs::FileFamilyProcessor::collect_family_batch`（L836） | `should_scan` 决定本轮是否扫描（`rescan_interval_ms`） |
| 纳管判定 | `file.rs::new_file_admission`（L1500） | `mtime × first_scan_at` 水位规则（保留，不改） |
| 常量 | `file.rs` L54–62：`DEFAULT_MAX_FILES_PER_INPUT=512`、`DEFAULT_MAX_NEW_FILES_PER_TICK=32`、`DEFAULT_RESCAN_INTERVAL_MS=15000`、`HISTORICAL_CUTOFF_MS` | `max_files` 就是事故里的 512 |
| 容量上报 | `runtime/daemon_telemetry_support.rs::capacity_failure`（L243）；`runtime/daemon_telemetry.rs::TelemetryFailureKind::CapacityExceeded` | `refused/tracked` 进 `magnitude` |
| checkpoint schema | `src/state_store/log_checkpoint_state.rs`（`LogCheckpointState` / `TrackedFileCheckpoint`） | `deny_unknown_fields` |
| checkpoint IO | `src/state_store/log_checkpoints.rs::path_for` / `load_or_default_from_path_async` | 原子写已有先例 |
| 本机配置 | `src/config/agent_config.rs::LogsSection`（L437）/ `LogFileInputSection`（L597） | 新增字段落这里；`file_inputs` 自 0.18.5 起不再采集 |
| fd 复用 | `files/file_handles.rs::LogFileHandles` | 稳态不重复 `open()`（保持） |

**不动的部分**：`file_watcher.rs::decide_resume_on_async`、`file_reader.rs`（含 `checkpoint_probe`）、
`multiline_support.rs`、`delivery_support.rs`、`spool` 与 `seq` 语义。

---

> 6. P4 实现**容量分层**（分级 → 让位优先级）；「按 tier 调度每个文件的 stat 间隔」
>    在 P5 与 v2 字段落盘一起完成（`next_stat_at` 驱动跳过）。

## 1. 批次总览

| 批次 | 内容 | 行为变化 | 依赖 | 体量 |
|---|---|---|---|---|
| **P0** | 观测骨架 + `discovery` 模块空壳 | 无 | — | S |
| **P1** | 目录索引：类型 + 序列化 + 原子写 + WAL | 无 | P0 | M |
| **P2** | 目录调度替换（`discovery_mode` 开关） | **有**（默认仍 legacy） | P1 | L |
| **P3** | checkpoint schema v2：**只读兼容** | 无 | — | S |
| **P4** | 文件分级 / 工作集 / 休眠集 / 容量 | 有（随 P2 开关） | P2 | L |
| **P5** | checkpoint schema v2：**开始写入** | 有（持久化格式） | P3 + 一个发布周期 | S |
| **P6** | 文件事件加速器（默认关） | 无（关闭时） | P2 | M |
| **P7** | 切换默认值 + 现场验证 + 文档收尾 | 有 | P2/P4 | M |

> 建议顺序：**P0 → P1 → P3（提前做，成本低）→ P2 → P4 → P5 → P6 → P7**。
> P3 提前是为了让 v1 兼容读有足够长的观察期，再等 P5 落盘。
> **P6 最终未采用（已删除）**：见 §8，日志链路保持纯轮询、两平台零差异。

---

## 2. P0 — 观测骨架 + 模块空壳

**目标**：先把「看得见」做好，后续每一批都能用数据验收。

### 改动

| 文件 | 动作 |
|---|---|
| `src/telemetry/logs/files/mod.rs` | 新增 `pub mod discovery;`（或 `pub(crate)`，按需） |
| `src/telemetry/logs/files/discovery/mod.rs` | 新建；只放类型与常量，不含逻辑 |
| `src/telemetry/logs/files/discovery/metrics.rs` | 新建：`DiscoveryMetrics` 原子计数器 |
| `src/runtime/self_observability.rs` | 接入新指标（沿用现有快照机制） |
| `src/config/agent_config.rs::LogsSection` | 新增配置字段（**默认值等于当时行为**）：`discovery_mode = "legacy"`、`discovery_slo_ms = 10000`、`scan_tick_budget_ms = 50`、`stat_rate_ceiling = 50000`、`max_tracked_files = 8192`（P7 由 100000 下调）、`max_working_set = 2048`、`max_dormant_files = 8192` |

### 关键点

- 所有新字段 `#[serde(default = ...)]`，**不改变现网行为**；
- 指标先只统计现路径（`resolve_family_paths` 前后打点：`scan_readdir_total` / `scan_readdir_entries_total` / `scan_duration_ms`），**这就是改造前的基线**；
- 本机配置带 `deny_unknown_fields`：**配置与二进制必须同版本部署**，在 `../usage/` 排障手册里写一句。

### 验收

- `cargo test` 全绿，无行为差异；
- 现场跑 10 分钟，能读到 `scan_readdir_entries_total ≈ 50000/15s`（复现事故基线）。

### 回滚

纯增量，删除字段即可（配置与代码一起回）。

---

## 3. P1 — 目录索引（类型 + 持久化）

**目标**：索引能读写、能恢复、能抗损坏；**但还没有代码用它做调度**。

### 新增

```
src/telemetry/logs/files/discovery/
  dir_index.rs      # DirEntry / DirIndex / ScanCursor + 编解码
  persist.rs        # 原子写、crc32、.prev 回退、WAL append / compact
```

### 类型（按设计 §5.3/§5.5/§9）

```rust
pub struct DirEntry {
    pub path: PathBuf,
    pub dir_mtime_ns: i64,
    pub last_scan_at_ms: i64,
    pub next_scan_at_ms: i64,
    pub backoff_level: u8,
    pub flags: u8, // ROOT | DIRTY | QUARANTINED | MISSING
}

pub struct ScanCursor { pub stack: Vec<(PathBuf, u32)>, pub started_at_ms: i64, pub epoch: u64 }

pub struct DirIndex { /* 有序 Vec<DirEntry> + StringTable + cursor + epoch */ }
```

### 函数级改动点

| 函数 | 职责 |
|---|---|
| `DirIndex::load(path) -> LoadOutcome` | `Ok(index)` / `Missing` / `Corrupt(fallback)`；**任何失败都不得冒泡成采集失败** |
| `DirIndex::save_atomic(dir)` | `tmp → fsync → rename → fsync(dir)`；成功后轮换 `.prev` |
| `DirIndex::append_wal(op)` | 每 tick 追加 `dir_update` / `cursor` |
| `DirIndex::compact()` | WAL 合并进快照；`compact_interval_ms` 触发 |
| `DirIndex::upsert_child(parent, name, mtime)` | readdir 后登记子目录 |
| `DirIndex::due(now) -> impl Iterator` | 时间轮取到期目录（内部用小顶堆，避免每 tick 全扫索引） |
| `ScanCursor::step(dir)` | 兜底扫推进一步 |

### 路径约定

```
<state_dir>/logs/file_inputs/<input_id>/dir_index.bin
<state_dir>/logs/file_inputs/<input_id>/dir_index.bin.prev
<state_dir>/logs/file_inputs/<input_id>/dir_index.wal
```

复用 `log_checkpoints::path_for` 的同级目录，避免与 execution state 混写。

### 测试（本批重点）

| 用例 | 断言 |
|---|---|
| 往返 | save → load 完全相等（含 cursor 与 epoch） |
| crc 损坏 | 回退 `.prev`；两者都坏 → `Missing`（触发兜底扫） |
| 版本不识别 | 视为 `Missing`，不 panic |
| 状态目录只读 | 返回错误但**不阻塞采集**（上层降级为内存索引） |
| `kill -9` 模拟 | WAL 落后 ≤ 1 个 compact 周期，重放后条目不丢 |
| 体量 | 67k 目录 ≈ 2–3 MB；序列化/反序列化 < 100ms |

### 验收

- 单测覆盖上述 6 项；
- 在测试里构造 67,370 个目录的索引，`load` + `save` 耗时与体积符合预期。

### 回滚

代码不被调用即无影响；文件删掉即可。

---

## 4. P2 — 目录调度替换（开关控制）

**目标**：把「每轮全树 `resolve_family_paths`」换成「按目录 stat + 变化才 readdir」，
**用 `discovery_mode` 开关切换**，默认仍是 `legacy`。

### 新增

```
src/telemetry/logs/files/discovery/
  engine.rs     # DiscoveryEngine：tick / due / scan_dir / emit selection
  select.rs     # 把 glob_match 的 SelectionGate 应用到「单个目录的 readdir 结果」
```

### 改动点

| 位置 | 改法 |
|---|---|
| `glob_match.rs` | 抽出 `SelectionGate` 的复用入口：`SelectionGate::judge_one(path) -> Keep/Drop(reason)`（现有 `keep()` 已是这个形状，改成 `pub(super)` 供 `select.rs` 复用）；`walk_dir` 保留给 legacy |
| `file.rs::collect_family_batch` | `should_scan` 分支改为调用 `self.discovery.scan_round(now)`；返回结构仍是 `FamilySelection`（**调用方零改动**） |
| `file.rs::should_scan`（实际是 `collect_family_batch` 内的局部判定，L870） | 不再用统一的 `rescan_interval_ms`，改由引擎的「到期目录」驱动 |
| `glob_match.rs::DEFAULT_MAX_SCAN_ENTRIES` | **legacy 模式保留**；indexed 模式不再使用（改为 tick 时间预算） |

### 关键约束

1. **`FamilySelection` 的字段语义不变**（`selected/deselected/filtered/sensitive/non_text/identity_unknown`），
   上层 `daemon_telemetry` 的统计口径不动；
2. `first_scan_at` / `first_scan_watermark_ms` 的时间点语义不变：仍然在**第一次成功扫描**时写入；
3. 目录不可读仍是**整个 input 失败**（沿用现有错误隔离语义）；
4. indexed 模式下 `excluded` 只在「变化的目录」里计数——**这会改变指标的绝对值**，
   在 CHANGELOG 里写明（不是缺陷，是口径变化）；
5. **`prune_family_state` 的判据必须同步改**（`file.rs` L1552）：现在它按「本轮未出现在
   `matched` 里」就删条目；而 indexed 模式**一轮只覆盖部分目录**，直接沿用会在第一轮
   把没扫到的文件全部剔除（checkpoint 与句柄一起丢，下次按 `tail` 重来）。
   新判据必须是「**该文件所在目录本轮已扫描，且 readdir 结果里没有这个条目**」；
6. 同理，喂给 `prune_family_state` 的 `matched_keys` / `deselected` 必须标识「已扫描目录范围」，
   而不是「本轮选中的文件」——**这是 P2 最容易改错的一处，必须有专测**。

### 差分测试（本批的验收核心）

```
同一份临时目录树（混合：时间编码 / hash 分片 / 随机名）
  跑 legacy → 得到集合 A
  跑 indexed → 得到集合 B
  断言 A == B（按路径排序后比较）
遍历 3 种命名 × 6 种变更事件（新增/删除/改名/建子目录/追加/truncate）
```

再加一条**规模基准**（可标 `#[ignore]`，CI 手动跑）：

```
构造 50,000 目录 / 1,000,000 文件（空文件）+ 1,000 个活跃文件
断言：indexed 模式下 60s 内 scan_readdir_entries_total < 100,000
```

### 验收

- 差分测试全绿（3 种命名 × 6 种事件）；
- 现场只读对比：`discovery_mode=indexed` 跑 10 分钟，CPU `%system` 与 `readdir` 数显著下降，
  且 `selected` 集合与 legacy 一致（用自观测对比）。

### 回滚

把 `discovery_mode` 改回 `legacy` 即可，无需回滚代码。

---

## 5. P3 — checkpoint schema v2：只读兼容（提前做）

**目标**：新版本**能读 v1 与 v2**，但**继续写 v1**。为 P5 铺路。

### 改动

| 位置 | 改法 |
|---|---|
| `src/state_store/log_checkpoint_state.rs` | `LogCheckpointState.schema_version` 接受 `"v1"`/`"v2"`；`TrackedFileCheckpoint` 新增 `tier?`、`last_growth_at?`、`next_stat_at?`（`Option` + `#[serde(default)]`） |
| 同上 | 写盘时 `schema_version` 仍输出 `"v1"` 且不输出新字段（`skip_serializing_if`） |
| `log_checkpoints.rs` | 读失败路径不变（读不动当没有） |

### 关键点

- `deny_unknown_fields` 保证「旧程序读 v2」会失败——所以本批**不能**写 v2；
- 新增字段全部 `Option`，反序列化 v1 时为 `None`，语义上等价于 `tier = hot`、`next_stat_at = now`；
- 加一条测试：**v1 文件 → 读 → 再写 → 字节级仍是 v1**（防止提前写 v2 造成机队回滚事故）。

### 验收

- v1 文件往返字节一致；
- 手工构造 v2 文件能被读入（字段齐全时）；
- 一个发布周期后再进 P5。

### 回滚

删掉新字段即可。

---

## 6. P4 — 文件分级 / 工作集 / 休眠集 / 容量

**目标**：让「容量」不再拒绝活跃文件；让「恢复追加」也能在 SLO 内被发现。

### 新增

```
src/telemetry/logs/files/discovery/
  fileset.rs    # WorkingSet / DormantSet / Tier 计算 / 让位与重纳管
```

### 改动点

| 位置 | 改法 |
|---|---|
| `file.rs::FileFamilyProcessor` | 纳管流程改为 `fileset.admit(path)`；拒绝时不再直接计入 `CapacityExceeded` |
| `runtime/daemon_telemetry_support.rs::capacity_failure` | 仅在 `tracked > max_tracked_files` 时触发；`detail` 文案改为区分 `tracked` / `working_set` |
| `file.rs::FamilyCapacity` + `daemon_telemetry_support::capacity_failure`（L235） | `FamilyCapacity` 是**进程内**结构；实际上送的是 `magnitude` **字符串**（`refused=… tracked=…`）。追加 `dormant=… evicted=…` 前先确认中心/网关对 `magnitude` 的解析（它是展示字段，但改了字符串格式仍需端到端验证） |
| `file.rs` 常量 | `DEFAULT_MAX_FILES_PER_INPUT` 语义一分为二：`max_tracked_files`（P7 定为 8192）、`max_working_set=2048` |
| `file_handles.rs` | 让位时释放句柄（复用现有释放路径），**保留 checkpoint** |

### 分级规则（按设计 §5.4/§6.5）

```
Hot   (增长 <60s)     -> 1s
Warm  (<10min)        -> 3s
Cool  (<1h)           -> discovery_slo_ms
Cold  (>=1h)          -> discovery_slo_ms（占用 dormant 名额）
Evicted               -> 不再 stat，仅靠目录变化重新发现
```

`max_dormant_files = 8192`；名额耗尽按 `last_growth_at` 升序淘汰到 `Evicted`，计 `dormant_evict_total`。

### 测试

| 用例 | 断言 |
|---|---|
| 工作集满 | 新文件必进，最冷的让位；`CapacityExceeded` 不出现 |
| 让位后再增长 | 从原 `checkpoint_offset` 续读（不重读、不丢） |
| dormant 名额耗尽 | 最老的进 `Evicted`，`dormant_evict_total` +1 |
| 恢复追加的时延 | `Cold` 文件追加后 ≤ `discovery_slo_ms` 被发现 |
| 已跟踪文件不被 30 天规则影响 | 保持现有行为（回归用例已有） |

### 验收

- 现场事故数据集：`refused = 0`，`tracked < max_tracked_files`；
- 让位/重纳管后**数据不重复、不丢失**（用 `seq` + offset 校验）。

### 回滚

`discovery_mode=legacy` 时该逻辑不参与。

---

## 7. P5 — checkpoint v2 落盘

**前提**：P3 已发布且机队跑满一个版本周期（保证没有 v1 程序会读到 v2 文件）。

### 改动

- `log_checkpoint_state.rs`：`WRITE_SCHEMA_VERSION = v2`，`new()` 默认写 v2；
- `log_checkpoints.rs::store_async` 删除 P3 的 v2→v1 归一化，直接落 v2；
  只有读进来的还是 v1 时才把**头部**升级成 v2（字段缺失就缺着，不伪造）；
- `checkpoint_support.rs::checkpoint_from_observation` 由「上一版 checkpoint + 本次观测」算：
  - `last_growth_at`：仅当 `checkpoint_offset` 前进时刷新；否则沿用上一版（v1 退回 `last_read_at`，
    避免长期不动的 v1 冷文件被算成 age=0 / hot）；
  - `tier`：按 `age = now - last_growth_at` 落一个可读标签（调度**不**消费它，重新算，避免两处口径）；
  - `next_stat_at = now + tier_interval`；
- `file.rs::collect_family_batch` 的已跟踪文件循环按 `next_stat_at` 决定本轮是否去看：
  未到期直接跳过（不占工作集、不 acquire fd），**仍保留在 `tracked_keys`** 里，
  杜绝它掉进「新文件」循环被按 `startup_position` 重新定位（会丢 offset / 重放）。

### 实现备注（与初稿的差异）

1. **hot 用「每 tick」（interval 0），不是固定 1s**：主循环 tick 是 3s，写 1s 只会在
   sub-second tick（单测）下把热文件莫名跳过；`next_stat_at = observed_at` 即等价于每 tick。
2. **分级值并不淘汰文件**：`next_stat_at` 只是「本轮是否 stat」，checkpoint 一直在；
   冷文件恢复写入后最多等一个 SLO（默认 10s）就能重新纳管。
3. **非文本占位不算积压**：`skip_non_text` 的 `checkpoint_offset` 恒为 0、`last_size` 是身份签名，
   若当积压会永远抢工作集名额。
4. **跳过计入自观测**：`discovery_metrics ... deferred=<n>` 每分钟一行。

### 回滚

P5 之后**不能回滚到 P3 之前的二进制**（旧版 `deny_unknown_fields` 读不动 v2 整份 checkpoint）。
回滚到 P3/P4 版本安全（它们能读 v2，只是会按 v1 字段口径处理）。

### 验收

- v1 → v2 就地升级：升级后第一轮 offset 不变；条目数不因升级变化；
- 停期（本轮未到期 / 冷文件让位）不推进 `last_growth_at`，恢复写入后 tier 回到 hot；
- `cargo test --lib` 全绿（含 rotation / 容量 / 空闲 tick 不重写盘）。

### Review 记录（P5，5 轮）

| 轮次 | 关注点 | 发现 / 处理 |
|---|---|---|
| 1 | 存储层 | 删除 P3 的 v2→v1 归一化；v1 只升级 header 不伪造字段；未知 schema 拒绝。补 `storing_preserves_v2_discovery_fields` / `storing_a_v1_state_upgrades_the_header_to_v2` |
| 2 | 分级计算 | `last_growth_at` 只在 offset 前进时刷新；v1 无该字段回退 `last_read_at`（否则长期不动的冷文件被算成 hot）；hot 间隔改 0（每 tick），否则 sub-second tick 会误跳过热文件。补 4 条 `checkpoint_from_observation` 单测 |
| 3 | 调度正确性 | 跳过的已跟踪文件必须用 `tracked_keys` 拦住，否则会在「新文件」循环里按 `startup_position` 重定位（offset 重置）。补 `a_tracked_file_that_is_not_due_is_skipped_without_losing_its_offset` |
| 4 | 容量 | **漏洞**：`admit` 用 `candidates.len()` 算 checkpointed set 上限，而 P5 把未到期从 candidates 剔了 → `max_tracked_files` 名存实亡。给 `Candidate` 加 `due` 字段：未到期不占工作集，但仍计入 tracked_cap。补 2 条 fileset 单测 |
| 5 | 老化与边界 | 冷文件“到期但无变化”必须续期 `next_stat_at`，否则永远到期 = 每 tick 读。补 `a_due_idle_cold_file_is_rescheduled_at_the_slo_then_skipped`。非文本占位不算积压（offset 恒 0），避免抢工作集名额 |

---

## 8. P6 — 文件事件加速器（已撤销）

曾实现过一个可选的 inotify（Linux）/ kqueue（macOS）加速器，用于把发现长尾
从 10s 压到 ~1s。**最终整体删除**，原因：

1. **不是正确性必需**：轮询已满足 ≤10s SLO，事件监听只影响延迟观感；
2. **它是日志链路唯一的平台分叉点**：inotify / kqueue 两套内核 API + 两套测试，
   而文件语义本身在两平台完全一致；
3. **没有配置 owner**：`watch_budget` 没人会为非必需的长尾优化逐台调，
   且网关下发不了、运行态 `configs/` 也不同步。

### 已删除的内容

- `discovery/watch.rs`（全部后端与注册表）、`DiscoveryConfig.watch_budget`、
  `FileInputConfig.watch_budget`、`LogsSection.watch_budget`、引擎里的
  `drain/observe/forget` 接线、`discovery_metrics` 的 `overflow=`、
  `DIR_FLAG_QUARANTINED/MISSING`；
- `platform_guard` 不再需要例外：`src/telemetry/logs/**` 做到 **0 个 `target_os`**。

### 保留的结论

- 文件语义（目录 `mtime`、文件 `size`）跨平台一致，两平台同一份实现；
- 若将来确实需要亚秒发现，应作为独立特性引入，先定 owner / 部署能力 / 资源上限，
  不再以“顺手加的开关”形式进入主链路。

---

## 9. P7 — 切换默认值 + 现场验证 + 文档

| 动作 | 内容 | 状态 |
|---|---|---|
| 默认值切换 | `discovery_mode` 默认改 `indexed`（保留 `legacy` 一个版本） | ✅ |
| 现场验证 | 按设计 §15 的 5 条验收，在事故机复跑 | ⏳ 需部署后执行（本机无法复现事故机） |
| 文档 | `log-file-input-spec.md` 去掉 supersede 注释、改为正式行为；`docs/usage/README.md` 增 §2.8.1（`discovery_metrics` 怎么读 / 怎么收窄 / 开 `watch_budget`） | ✅ |
| 清理 | 移除 `legacy` 分支与 `DEFAULT_MAX_SCAN_ENTRIES` 的预算告警文案 | ⏳ 保留 legacy 一个发布周期后再做 |

### Review 记录（P6/P7）

| 轮次 | 关注点 | 发现 / 处理 |
|---|---|---|
| 1 | 生命周期 | 引擎每 tick 重建，watch 必须跨 tick → 做成进程级注册表；待命 `release_all` 释放 fd |
| 2 | 平台 / 文件系统 | 无后端 → `NoopBackend`；初始化失败 → Noop；NFS/CIFS/SMB/AFS/FUSE 退回轮询。Linux inotify 与 macOS kqueue 各一个后端，注册表/预算/LRU 共用 |
| 3 | 事件语义 | 事件只标 DIRTY、不读文件；`IN_IGNORED` 清映射；溢出按「全部到期再 `stat`」恢复（不强行 `readdir`，避免 67k 条 WAL 风暴） |
| 4 | 预算 | 按「变化的目录」LRU 分配；受 `watch_budget` 与 `max_user_watches` 双上限；预算 0 时与纯轮询逐字等价 |
| 5 | P7 切默认 | `discovery_mode` 默认 `indexed`；`max_tracked_files` 由 10 万降到 `8192`（避免单个 `checkpoints.json` 膨胀与全量重写）；补排障文档 §2.8.1 |

### Review 记录（任务实现 10 轮复核，2026-12-03）

> 下表中与 `watch` / 事件加速器相关的条目，属于**已删除实现**的历史复核记录，保留备查。

| 轮次 | 审查面 | 结论 / 动作 |
|---|---|---|
| 1 | 指标触发点 | **修**：`discovery_metrics` 原先只在 `prune != Skip` 时输出；indexed 稳定态只 `stat` 不 `readdir`，`prune` 会是 `Skip` → 指标长时间不出现。改为无条件调用（自带 60s 节流）。 |
| 2 | watch 边界 | 补测：重复目录不重复 watch、未知 wd 忽略、forget 未 watch 是 no-op。 |
| 3 | watch 全局名额 | 补测：两个 input 共享 `max_user_watches` 上限，第二个不能再加。 |
| 4 | 冷文件续期 | 补测：`idle_reschedule_due` 只对 cool/cold 为真，hot/warm 不推后，缺字段按冷处理。 |
| 5 | 分级计算 | 补测：增长覆盖旧 cold、warm 间隔 = 3s。 |
| 6 | 容量分层 | 补测：hot 未到期不被 tracked_cap 淘汰；新文件仍能拿到工作集名额。 |
| 7 | 状态落盘 | 补测：同一 v2 状态重复落盘字节一致（不变相降级）。 |
| 8 | 配置校验 | **修**：`max_tracked_files = 0` 会被兜底成 1（只盯 1 个文件）——装载期拒掉。补测拒错码 + 默认值断言（indexed / 8192 / 2048 / watch=0 / SLO=10s）。 |
| 9 | 配置透传 | 补测：discovery 字段逐个进 `FileInputConfig`；`max_working_set = 0` 回退 512。 |
| 10 | 引擎回退 | 补测：`watch_budget > 0` 但后端不可用时仍能发现（macOS/Noop 与 Linux/inotify 同一路径）；修正 `scan_tick_budget` 注释 20ms→50ms。 |

> `watch.rs` 的 Linux/macOS 后端都用 `libc` 直写（inotify / kqueue），并各自在真机上跑过端到端用例；
> 注册表/预算/LRU/溢出逻辑平台无关，单测两边共用。

### 平台边界收口（2026-12-03）

文件语义（目录 `mtime` = 有增删、文件 `size` = 有追加）在 macOS/Linux 完全一致，
所以日志链路只应该有一份实现。收口两项：

1. **去重**：`file_reader.rs` 与 `checkpoint_support.rs` 各写了一份 `device_id/inode`
   （`cfg(unix)/cfg(not(unix))`）。macOS 与 Linux 都走 `unix` 分支，重复代码容易让人
   误以为“两个平台两套”。现统一到 `files/fs_ident.rs`。
2. **守卫**：新增 `logs/platform_guard.rs` 单测，递归扫 `src/telemetry/logs/**`，
   **不允许任何** `target_os` 分支（事件加速器已删除，不再有例外）。
   文件语义若被平台拆成两套，`cargo test` 会直接失败。

> 容器发现、`/proc` 探测、eBPF 流、指标采集确实要分平台，但它们不在文件处理链路里。

### 双平台实测（2026-12-03）

同一份源码在两个平台真编真跑（事件加速器删除后）：

| 平台 | fmt | clippy `-D warnings` | lib tests | config |
|---|---|---|---|---|
| Linux（Ubuntu 24.04 / Rust 1.100） | OK | OK | **2098 passed** | 20 passed |
| macOS（aarch64 / Rust 1.100） | OK | OK | **2108 passed** | 20 passed |

- 两边差异只来自 `cfg(unix)` 与平台专有的测试（如 `/proc`、eBPF）；日志链路本身零平台分支。
- Linux 上还修了 4 处 **Linux-only 的预存**编译/clippy 问题（macOS 不编译那些分支）：
  `discovery/container.rs` 的 `unused_mut`、`exec/opcode/process.rs` 的无效比较、
  `investigate_disk.rs` 的 `collapsible_if`、`telemetry/flows/linux.rs` 的 `type_complexity`。
  它们不属于本特性，但会让 Linux `-D warnings` 门禁变红，标在 PR 里单独说明。

---

## 10. 风险与对策

| 风险 | 影响 | 对策 |
|---|---|---|
| 本机配置带 `deny_unknown_fields`，新字段让旧二进制起不来 | 升级回滚会失败 | 配置与二进制同版本交付；CHANGELOG 写明；P0 只加字段不加行为 |
| checkpoint v2 被旧程序读到 | offset 全丢 → 重复上报 | P3/P5 分两次发布，中间隔一个版本周期 |
| NFS 属性缓存导致 `dir.mtime` 滞后 | 发现变慢 | 启动探测文件系统；NFS 下把 `discovery_slo_ms` 调大或强制周期 `readdir` |
| 单个目录里有百万条目 | 一次 `readdir` 打爆 tick | `readdir` 内部按批（`getdents`）推进 + 目录内游标；超预算下轮继续 |
| `dir.mtime` 粒度粗（1s） | 同秒创建漏发现 | racy 守卫（设计 §6.3）：mtime 落在上次扫描同一粒度内则强制再 `readdir` |
| 索引文件损坏 | 恢复变慢 | crc + `.prev` + 兜底扫；索引永不阻塞采集 |
| 时钟回拨 | 目录永不到期 | `epoch` 检测，全量重置 `next_scan_at` |
| 增量扫描一轮只覆盖部分目录，但 `prune_family_state` 仍按「本轮未匹配」删除 | **未扫到的文件被误删**（checkpoint/句柄丢失，重来按 `tail`） | P2 必改：判据改成「已扫描目录 + 条目缺失」；配专测（先扫 A 目录、再扫 B 目录，A 的文件不得被删） |
| `FamilySelection` 字段语义被无意改变 | 上层统计/上报口径静默漂移 | P2 差分测试同时断言 `FamilySelection` 各字段；`excluded` 口径变化写进 CHANGELOG |
| `max_tracked_files` 默认较大 → 单个 `checkpoints.json` 过大、频繁全量重写 | 状态盘写放大 | **已处理**：默认降为 8192（现场活跃 < 1000，留 8 倍余量）；若未来单机文件数真超过，再考虑按 input 分片落盘。 |
| inotify/kqueue 加速器引入平台分叉与无主配置 | 日志链路出现两套平台代码、`watch_budget` 没人调 | **已避免**：P6 整体删除；`src/telemetry/logs/**` 零平台分支（`platform_guard` 守住），纯轮询满足 10s SLO。 |

---

## 11. 交付物清单

- [x] P0：观测基线（`discovery_metrics` 每分钟一行）+ 模块空壳 + 配置字段
- [x] P1：`dir_index.bin` 读写/恢复/损坏回退（22 个单测）
- [x] P2：`discovery_mode` 双实现 + 差分测试（engine 级）+ 处理器接线测试
- [ ] P2 规模基准（5 万目录 / 100 万文件，`#[ignore]`）：留到 P7 与现场数据一起跑
- [x] P3：checkpoint v1/v2 兼容读（写仍 v1）
- [x] P4：分级 / 工作集 / 容量分层（冷文件让位，新文件优先）
- [x] P5：checkpoint v2 落盘 + `next_stat_at` 分级调度
- [x] P6：**已评估并删除**（不做文件事件加速器；日志链路纯轮询、两平台零差异）
- [x] P7：默认切换（`indexed`）+ 排障文档；现场验收待部署后执行

每个 PR 的合并条件：**本批测试全绿 + `discovery_mode=legacy` 行为零变化**（P0–P3），
或 **差分测试证明集合一致**（P2 起）。

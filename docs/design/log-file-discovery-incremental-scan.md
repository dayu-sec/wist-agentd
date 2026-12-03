# 文件日志发现：增量扫描与索引持久化

> **状态**：设计稿（待评审）
> **范围**：`src/telemetry/logs/files/` 的「发现 / 纳管」环节（读、checkpoint、rotate 语义不变）
> **配套**：[`log-file-input-spec.md`](./log-file-input-spec.md)（输入规格）、
> [`log-file-state-schema.md`](./log-file-state-schema.md)（checkpoint schema）、
> [`log-file-discovery-implementation-plan.md`](./log-file-discovery-implementation-plan.md)（**实施计划**：P0–P7 批次与 PR 边界）
> **本文取代**：`log-file-input-spec.md` §2.1 中「单次扫描 5 万目录项上限 → 超出则本轮漏发现」
> 与「`max_files` 触顶即拒绝纳管」两处行为（见 §12）。

---

## 1. 背景：一次现场事故

一台 CentOS 6（内核 2.6.32）采集机，nginx 日志目录形态为
`<域名>/<年>/<月>/<日>/access_<HH>.log`，小时级轮转。

现场事实：

| 指标 | 观测值 |
|---|---|
| `wist-agentd` 进程 CPU | 单核 `%system` **≈100%**，`%usr` ≈18% |
| 磁盘读 | `kB_rd/s = 0`（**完全没在读盘**） |
| 上下文切换 | `cswch/s ≈ 16,400` |
| `utime:stime` | 1 : 6（**内核态为主**） |
| 打开 fd | 531（其中 `.log` 文件 511） |
| 目录规模 | 1,692,214 个文件 / 67,370 个目录 / 56 GB |
| 7 天前的历史文件 | 1,617,275（95.6%） |

`agentd.err` 每 ~10–20 秒重复一次：

```text
WARN  glob_match: directory scan hit the 50000-entry budget under /home/logs/.../nginx;
      some files were not discovered this round (narrow the directory or raise the cap)
ERROR runtime_state_support: telemetry capacity exceeded input_id=work-ApplicationLog-...
      detail=file family reached max_files=512 ; new files are not tracked
      (raise the limit or narrow the pattern)  refused=262  tracked=512
INFO  runtime_state_support: telemetry selection filtered ...
      magnitude=excluded=47307 sensitive=0 non_text=0 historical=0 identity_unknown=0
```

结论：

1. **采集断流**：`max_files=512` 已顶格（`tracked=512`、`refused=262`），**新出现的
   `access_09.log` 不再纳管**。
2. **CPU 打满**：每一轮都要对整棵树重做「发现 + 选择」，而整棵树每轮不变、也不缩小，
   于是成本无法摊薄——`excluded=47307` 是**每轮**重算的。
3. **发现本身不可靠**：5 万条目预算 vs 169 万文件，**每轮最多覆盖 3%**，新文件是否被
   发现取决于遍历顺序。

这三件事是同一个根因的三个面：**发现环节是「无状态的全量扫描」，成本与文件总数成正比，
且没有可续用的位置**。

---

## 2. 结论摘要

把「发现」从**无状态全量扫描**改成**带索引的增量扫描**：

| 原行为 | 新行为 |
|---|---|
| 每轮遍历整棵树找文件 | 每轮只 `stat` 到期目录；**目录 mtime 没变就不 readdir** |
| 扫描被 5 万条目截断，本轮漏掉就靠运气 | **时间预算 + 游标续扫**：一轮扫不完就下轮接着扫，永不丢覆盖 |
| 只持久化 `checkpoint_offset` | 额外持久化**目录索引 + 扫描游标 + 文件分级**，重启不再全扫 |
| 触顶 `max_files` 直接拒绝新文件 | 区分「已 checkpoint 集合」与「工作集」；**工作集满时让最冷的让位，新文件必进** |
| 过期元素靠每轮逐文件判定 | 不需要判定：**没有变化的目录/文件天然不进热集** |

**核心是一句话**：只信任两条文件系统事实，不信任任何命名约定。

- **I1** 目录内容（新增/删除/重命名）变化 → `dir.mtime` 变；
- **I2** 文件被追加 → 只有 `file.mtime/size` 变，`dir.mtime` **不变**；
- **I3** 两者都没变 → 跳过，零成本。

---

## 3. 目标与非目标

### 3.1 目标

- **成本与「目录数」相关，与「文件总数」无关**。169 万文件与 1 千文件的稳态开销相同。
- **覆盖完整**：一轮扫不完没关系，游标保证最终覆盖全树，不再出现「本轮漏发现」。
- **重启不重扫**：索引与游标落盘，进程重启后从上次位置继续。
- **新文件必能纳管**：容量约束不得导致「活跃文件被拒」。
- **不依赖目录命名**：同一套代码适用于时间编码、Hash 分片、无规律目录。

### 3.2 非目标

- 不做正文解析、不改 record 结构（仍由 `parser.rs` 决定）。
- 不引入文件事件监听作为**必需**路径：它已被评估并放弃（§6.4），统一纯轮询，两平台零差异。
- 不改变 at-least-once 与 `seq` 去重语义。
- 不改变 rotate / truncate / 30 天历史规则（`log-file-input-spec.md` §2.1 保留）。
- 不做「按目录名推导当前时间窗口」的优化（见 §3.3）。

### 3.3 明确拒绝的方案：按布局分支

评审中讨论过、**决定不做**的方案：

| 被拒方案 | 拒绝理由 |
|---|---|
| `enum Layout { TimeEncoded, HashSharded, Opaque }` + 自动探测 | 探测误判 = 永久漏采且无法自愈；命名一变就是线上事故 |
| 按日期模板反推「当前应采的目录」 | 把命名语义引入核心循环；每多支持一种布局就多一条代码路径 |
| 按 `strategy` 分叉的枚举（`match`） | 分支组合爆炸，测试矩阵翻倍，回归面不可控 |
| 用祖先目录 mtime 做层级剪枝 | **前提就是错的**：祖先 mtime 不反映后代变化（跨天新建日目录不改域名目录 mtime） |

**判据**：核心循环里只允许出现「文件系统事实」（`stat` 结果、readdir 结果），
不允许出现「路径字符串的含义」。

> 时间编码布局在这个设计下**自动变便宜**（老日期目录 mtime 是旧的 → 只 stat 不 readdir），
> 但这是**结果**，不是**分支**。

---

## 4. 设计原则

| # | 原则 | 落地 |
|---|---|---|
| P1 | 发现与追量解耦 | 目录级负责「有没有新东西」，文件级负责「读多少」 |
| P2 | 一切成本有预算，时延有 SLO | 每 tick `scan_tick_budget_ms`；全局 `discovery_slo_ms` 定退避上限，`stat_rate_ceiling` 定硬顶 |
| P3 | 任何中断都可续 | 目录 `next_scan_at`、文件 `offset/tier`、兜底 `cursor` 全部持久化 |
| P4 | 索引是缓存，不是真值 | 索引损坏/丢失 → 回退到兜底扫，功能不降级 |
| P5 | 宁可多扫，不可漏采 | 所有优化都是「跳过」型，跳过条件不成立时必须回退到扫 |
| P6 | 容量不伤害活跃 | 只允许「冷的让位」，绝不允许「热的被拒」 |
| P7 | **日志链路没有任何平台分支** | 目录 `mtime`、文件 `size` 两条事实跨平台一致，发现/读取/checkpoint 只有一份实现；`src/telemetry/logs/**` 出现平台分支会被 `platform_guard` 测试判失败 |

> 例外自有解释：容器发现、`/proc` 探测、eBPF 流、指标采集确实要分平台，但它们
> 不在文件处理链路里。日志链路统一纯轮询，没有任何平台分支（`platform_guard` 守住）。

---

## 5. 状态模型

### 5.1 持久化状态（新增 `dir_index`，扩展 `checkpoints`）

```text
<agent_root>/
  state/
    logs/
      file_inputs/
        <input_id>/
          checkpoints.json      # 已有：文件身份 + offset + 首扫水位（§10 扩展）
          dir_index.bin         # 新增：目录索引 + 扫描游标
          dir_index.bin.prev    # 新增：上一代快照
```

### 5.2 运行时状态（不落盘）

- 打开的读句柄（fd）；
- 本轮已消费的行/字节预算；
- 多行组装配缓冲（已有 `pending_multiline` 语义）。

### 5.3 目录条目

```rust
struct DirEntry {
    path: PathBuf,          // 绝对路径
    dir_mtime_ns: i64,      // I1 的判据：上次 readdir 时观测到的目录 mtime
    last_scan_at: i64,      // 上次 stat/readdir 的墙钟
    next_scan_at: i64,      // 时间轮：下次到期时间
    backoff_level: u8,      // 连续无变化轮数（用于退避）
    flags: u8,              // ROOT | DIRTY | QUARANTINED（溢出后强制重扫）| MISSING
}
```

**注意：不存 `newest_file_mtime`、不存 `child_count`、不存 `strategy`。**
前两者是为「按布局优化」服务的，已按 §3.3 删除；`strategy` 不存在——只有一条路径。

### 5.4 文件条目

现有 `TrackedFileCheckpoint` 扩展（见 §10），运行期在上层维护：

```rust
enum Tier {
    Hot,       // 近 60s 有增长：每 tick 都看（主循环 tick ≥ 1s）
    Warm,      // 近 10min 有增长：stat 每 3s（tick 已是 3s 时即每 tick）
    Cool,      // 近 1h 有增长：stat 每 discovery_slo_ms（默认 10s）
    Cold,      // 超过 1h 无增长：stat 每 discovery_slo_ms（仍占 dormant 名额）
    Evicted,   // 超过 TTL 或 dormant 名额耗尽：不再 stat
}
```

> **hot 用「每 tick」而不是固定 1s**：主循环 tick 是 3s，写 1s 只会在 sub-second
> tick（单测）下把热文件莫名跳过。`next_stat_at` 对 hot 就是 `observed_at`。

> **SLO 对文件侧同样生效**：只要文件还在 `dormant_set` 内，恢复追加后的发现时延 ≤ 10s。
> 代价受 `max_dormant_files`（默认 8192）约束：`8192 / 10s ≈ 819 次 stat/s`，可忽略。
> 超出名额才进入 `Evicted`（不再 stat，只能靠目录变化重新发现）—— 这一条是**有意识的保留限制**，
> 并计入自观测告警。

### 5.5 扫描游标

```rust
struct ScanCursor {
    stack: Vec<(PathBuf, u32)>,  // (目录, 该目录已读到第几个条目)
    started_at: i64,
    epoch: u64,                  // 与索引同源，防时钟回拨
}
```

---

## 6. 调度

### 6.1 目录级：按活跃度分层的退避

> **2026-12-03 现场修正。** 早先把退避上限写成了 `discovery_slo_ms` 本身（`max = SLO`），
> 等价于退避永不生效：67,370 个目录**全部**每 10 秒到期。引擎的实际吞吐远低于
> 6,740 stat/s（冷 dentry 上每次 stat 是毫秒级），于是永远扫不完，新文件反而几小时
> 发现不了（`slo_breach` 还是 0——见 §6.3）。现在的规则是：
>
> **只有「有文件还在长」的目录按 SLO 轮，其余退到 30 分钟。**

```text
每 tick：
  hot  = 活跃目录 = 正在增长（或还有积压 / 未封口块）的文件的父目录
  warm = 温目录 = 所有已跟踪文件的父目录（含 hot）
  取 dir_index 中 next_scan_at <= now 的目录，按 (hot 优先, mtime 降序) 排序，
  上限由 scan_tick_budget_ms 截断
  对每个目录：
    st = stat(dir)
    if st 失败(ENOENT)          -> 标记 MISSING，从索引移除（父目录下次变化会重新发现）
    if st.mtime == dir.dir_mtime_ns and not racy(dir):
         no_change：backoff_level += 1
    else:
         changed：readdir(dir)，diff 出新增/删除的条目（§6.2）
                  dir.dir_mtime_ns = st.mtime；backoff_level = 0
    dir.next_scan_at = now + interval(backoff_level, cap(dir))
```

```text
cap(hot)    = discovery_slo_ms          # 默认 10,000ms
cap(warm)   = 60,000ms                  # 有已跟踪文件、但近期没长
cap(祖先链)  = 60,000ms                  # 新的一天/月/主机目录最多晚一分钟
cap(other)  = max(discovery_max_interval_ms, D * 1000 / stat_rate_ceiling, slo)
                                        # 默认 1,800,000ms（30 分钟）

interval(b, cap) = min(1,000 << b, cap)
```

三个性质：

1. **活跃目录的时延仍是 `discovery_slo_ms`**：真正需要 10 秒精度的就那几十个目录，
   它们在到期集合里**永远排第一**，不会因为树大而被挤掉。
2. **静默目录的负载与树大小无关**：67,370 个目录 / 1,800s ≈ **37 stat/s**；
   远低于 `stat_rate_ceiling`，也把 CPU 从「扫不完」变成「几乎不扫」。
3. **`mtime` 降序**：首次建索引时整棵树同时到期，按目录 `mtime` 从新到旧扫，
   最新的目录（今天 / 这个小时）先被扫到。**不依赖目录命名**（TimeEncoded / Hash
   布局一视同仁）。

「活跃」的界：checkpoint 里 `last_growth_at` 在 **1 小时**内、或 `last_size > checkpoint_offset`
（还有积压）、或 `pending_multiline` 非空。窗口取 1 小时是为了跨过整点：
按小时切分的日志里，本小时目录一直写到下一小时开头，新小时文件才能在 10 秒内被发现。
真的闲下来超过一小时后，目录变成 60s 的**温**周期（它还在 checkpoint 里）——
所以「低流量站点整点换文件」最坏晚一分钟，而不是 30 分钟；
30 分钟的静默周期只留给**连跟踪都没有**的目录。

### 6.2 变化的目录：readdir 后如何 diff

- 索引**不保存子项清单**（否则 169 万条会撑爆索引，等于把问题搬了个位置）。
- readdir 后对每个条目做一次 `stat`（`lstat` 语义：不跟随目录 symlink），按
  `log-file-input-spec.md` §2.1 的既有规则过滤（后缀 / 黑名单 / 非普通文件 / 首字节）。
- 通过过滤的文件：按 §10 的首扫水位规则决定 `head`/`tail`/不采，并进入纳管流程。
- **删除判定的范围必须是「本次 readdir 的目录」**：增量扫描一轮只覆盖部分目录，
  不能沿用「本轮未出现在匹配集里就删除」的旧语义（`prune_family_state` 当前正是后者），
  否则没扫到的文件会被整批剔除，checkpoint 与句柄一起丢。
- **这里不产生「排除列表」**：过滤规则是代码，不是数据。

### 6.3 racy timestamp 守卫

`dir.mtime` 粒度是文件系统 tick（Linux 常见 1–100ms，部分文件系统 1s）。守卫规则
（与 git index 同源）：

```text
if dir_mtime_ns >= (last_scan_at - granularity) {
    强制 readdir 一次   // 同一时间粒度内可能又有新条目
}
```

`granularity` 取该文件系统上 `mtime` 的实测粒度（首扫时用两次写入探测，或保守取 1s）。

### 6.4 不做文件事件监听（曾评估，已放弃）

曾设计过一个可选的 inotify（Linux）/ kqueue（macOS）加速器：把目录标 DIRTY，
把发现长尾从 10s 压到 ~1s。**最终决定不做**，原因：

1. **不是正确性必需**：轮询已经满足 ≤10s SLO，事件监听只影响延迟观感；
2. **它会把日志链路拆成两套平台代码**：inotify / kqueue 两套内核 API + 两套测试，
   而文件语义本身在两平台完全一致 —— 这是唯一人为制造的分叉点；
3. **没有明确 owner 的配置项**：没人会为一个非必需的长尾优化去逐台调开关。

因此日志链路统一纯轮询：`src/telemetry/logs/**` 不允许出现平台分支（`platform_guard`
测试守住）。若将来确实需要亚秒发现，应作为独立特性引入（先定 owner、部署能力、资源上限）。

### 6.5 文件级：分级衰减的 stat

> **这是「砍掉命名优化后」必须补上的正确性机制。**

`dir.mtime` 只覆盖 I1。**一个文件从活跃集让位后又恢复追加，`dir.mtime` 不会变**，
若「让位即遗忘」就会永久漏采。因此文件状态按活跃度分级衰减，而不是淘汰即忘：

```text
每 tick：
  for f in working_set ∪ dormant_set:
      if now >= f.next_stat_at:
          st = stat(f.path)
          if identity_changed(st)        -> 重新走 rotate/replace 判定
          else if st.size > f.offset     -> 读取增量；tier 升级，next_stat_at = now + tier_interval
          else if st.size < f.offset     -> truncate：offset = 0
          else                           -> 无增长：tier 降级，next_stat_at = now + tier_interval
      else:                              -> 本轮直接跳过（不 acquire fd、不占工作集）
```

`dormant_set` = 曾经进过工作集、当前无增长的文件。规模有界（`max_dormant_files`，默认 8192），
按你的现场量级（每天约 900–1000 个新文件）保留 7 天：

```text
7 × 1000 ≈ 7,000 个 @ 10s（= discovery_slo_ms）≈ 700 次 stat/s
```

**代价可忽略，但换回的是「恢复追加的文件也不会破 10s SLO」。**
名额耗尽时按 `idle` 从长到短淘汰到 `Evicted`，并计 `dormant_evict_total`（有意识的降级，可观测）。

### 6.6 兜底：有预算的游标全扫

用于：首扫、索引丢失/损坏、事件溢出、`QUARANTINED` 目录。

```text
每 tick 最多消耗 scan_tick_budget_ms（默认 50ms）：
    从 cursor 续读，一次推进一个条目；预算耗尽即停止并落盘 cursor
```

与前设计的差别：**不再有「本轮 5 万条目上限，超出就漏」**。
一轮完整覆盖可能需要几分钟，但每轮开销恒定，且**覆盖最终完整**。

---

## 7. 成本模型

`D` = 目录数，`A` = 活跃文件数，`C` = 每轮变化目录数，`B` = stat 预算。

| 项 | 每轮开销 | 与 N（文件总数）的关系 |
|---|---|---|
| 目录 stat | `min(D, B)` | 与 D 相关，**与 N 无关** |
| readdir | 仅 `C` 个变化目录 | 与变化率相关 |
| 文件 stat | `A / tier_interval` 之和 | 与 A 相关，**与 N 无关** |
| 兜底扫 | `scan_tick_budget_ms` 固定 | 常数 |

现场对照（`D=67,370`，`A≈1,000`，`discovery_slo_ms=10,000`）：

| 指标 | 现状 | 预期 |
|---|---|---|
| `stat`/s | 约等于「50,000 条目 / 15s」+ 47,307 次选择判定 | ≈ 6,740（目录）+ ≈700–800（活跃/休眠文件） |
| `readdir` 条目/s | ≈ 3,300（且每轮重复） | 仅变化目录 |
| 单核 `%system` | 100% | 目标 < 10% |
| `cswch/s` | 16,400 | 目标 < 1,000 |
| 新文件发现延迟（p95） | 不确定（取决于遍历顺序） | **≤ 10s**（纯轮询，两平台一致） |

> **SLO 的口径**：10s 指「文件创建 → 进入纳管并开始读取」。
> 突发新增 `K` 个文件时，纳管速率也必须跟上：`max_new_files` 的语义从
> 「每轮 32 个」改为**速率的秒级摊派**，即 `admission_rate >= K / 10`。
> 否则发现很快但排在队列里，端到端仍破 SLO。

> 说明：现状 100% 的具体热点（是 47,307 次选择判定的 identity/realpath，还是重复
> getdents+stat）需在实现前用 `perf` 复核一次。但无论热点落在哪，**结构性修复是同一个**：
> 让每轮工作量与 N 解耦。

---

## 8. 容量模型：区分「已 checkpoint」与「工作集」

现状把两件事混在一个数上（`max_files=512`）：**既限制并发读句柄，又限制可纳管文件数**。
于是「已采完的历史文件」会一直占着名额，把新文件挤掉——这就是事故里 `refused=262` 的来源。

拆成两层：

| 层 | 上限 | 内容 | 满了怎么办 |
|---|---|---|---|
| **checkpointed set** | `max_tracked_files`（默认 8,192） | 所有有 offset 的文件（含 `Evicted`） | 真满了报 `CapacityExceeded`（此时确实异常） |
| **working set** | `max_working_set`（默认 2,048，受 fd/ulimit 约束） | 当前需要读的文件（`Hot`/`Warm`） | **让最冷的让位**（保留 checkpoint），新文件必进 |
| **dormant set** | `max_dormant_files`（默认 8,192） | 无增长但仍需观测的文件（`Cool`/`Cold`） | 按 `idle` 最长的淘汰到 `Evicted`（保留 checkpoint），计 `dormant_evict_total` |

让位规则：

1. 只允许 `Cool` / `Cold` 让位，`Hot`/`Warm` 永不因容量被踢；
2. 让位 = 关闭 fd、移出 working set，**保留 `checkpoint_offset`**（已在 `checkpoints.json`）；
3. 让位文件由 §6.5 的分级 stat 继续观测，**一旦增长即重新纳管并从原 offset 续读**；
4. 每次让位/重纳管各记一次自观测计数（§13）。

**实现口径（P4）**：工作集分配按 **已跟踪活跃文件 → 本轮新文件 → 冷文件** 三档；
只有「新文件自己都挤不下」才计入 `CapacityExceeded`，冷文件让位、活跃文件让位都不算失败。
（按 tier 调度每个文件的 stat 间隔随 P5 与 v2 字段一起落。）

这条直接对齐 `log-file-input-spec.md` §2.1 已有的「静默让位」口径，只是把它从
「实现细节」提升为**显式容量模型**，并删掉「触顶即拒绝新文件」的行为。

---

## 9. `dir_index.bin` 文件格式

### 9.1 布局

```text
[Header]
  magic        = "WADI"          # Wist Agentd Dir Index
  schema_ver   = 1
  flags
  crc32        # 覆盖整个文件
  epoch        # 生成时的单调时钟（防时钟回拨）
  dir_count    u32
  cursor_len   u32
[StringTable]
  count        u32
  bytes        # NUL 分隔，路径前缀去重（/<域>/<年>/<月> 共享）
[DIRS]                              # 按 path 排序，便于二分与差分
  每条: path_off u32 | dir_mtime_ns i64 | last_scan_at i64
        | next_scan_at i64 | backoff_level u8 | flags u8
[CURSOR]
  stack: Vec<(path_off u32, entry_idx u32)>
```

### 9.2 体积

现场量级（67,370 目录，路径前缀去重后）：

```text
67,370 × ~34B ≈ 2.3 MB + 字符串表 ≈ 0.5 MB  →  < 3 MB
```

### 9.3 写入纪律

- 先写 `dir_index.bin.tmp` → `fsync` → `rename` 到 `dir_index.bin` → `fsync(dir)`；
- 保留 `dir_index.bin.prev`，加载失败时回退；
- **增量提交**：每 tick 只追加 WAL（`dir_update` / `cursor`），每 `compact_interval_ms`
  （默认 60s）或索引体积变化超过阈值时整体 compact 一次；
- 空闲 tick 不写（与 `checkpoint` 的「只有真的变了才写」同口径）；
- 目录上限 `dir_index_max_entries`（默认 500,000）；超出按 LRU 淘汰最久未变化的目录
  （被淘汰的目录由兜底扫重新发现，不会漏）。**目标根（`DIR_FLAG_ROOT`）永不淘汰**：
  否则索引触顶后根会消失、`ensure_root` 每轮重新加回，形成抖动。

---

## 10. `checkpoints.json` 扩展（schema v2）

### 10.1 新增字段（全部带默认值，可向后兼容读取）

`TrackedFileCheckpoint` 增加：

```text
tracked {
  tier?            # "hot" | "warm" | "cool" | "cold" | "evicted"，缺省 hot
  last_growth_at?  # 最近一次观测到 size 增长的时间
  next_stat_at?    # 下次 stat 时间（时间轮）
}
```

- `schema_version` 从 `v1` 升到 `v2`；
- 读 `v1` 时按缺省值补齐（`tier = hot`，`last_growth_at = last_read_at`，`next_stat_at = now`）；
- `#[serde(deny_unknown_fields)]` 保留：`v2` 程序读 `v2`；`v1` 程序读 `v2` 会拒——
  因此**必须走 §12 的升级顺序**（先兼容读，再写新版本）。

### 10.2 不变的部分

- `checkpoint_offset` 仍然是持久化真值，`read offset` 仍是内存态；
- `commit point` 规则不变（越过后才推进 offset）；
- `checkpoint_probe`（16 字节指纹）继续用于 copytruncate 判定；
- `file_id` / `device_id` / `inode` / `real_path` 语义不变。

> `dir_index.bin` 与 `checkpoints.json` **解耦**：前者的丢失只影响「下一轮多扫一点」，
> 后者丢失才是数据风险。两者的原子写互不依赖。
>
> **P3 落地口径（2026-12-03）**：能读 v1 与 v2；**写盘一律归一化成 v1**（并摘掉 v2 字段），
> 未知 `schema_version`（如 `v9`）在读取时直接报 `InvalidData`，由调用方当「读不动」
> 按 `startup_position` 重新定位。P5 才会切换写 v2。

---

## 11. 崩溃一致性

| 场景 | 行为 |
|---|---|
| 进程被 `kill -9` | 索引/WAL 落后一个 compact 周期；重启后从最近快照 + WAL 恢复，最多重扫一小段 |
| `dir_index.bin` 损坏（crc 失败） | 回退 `.prev`；再失败 → **删除索引，转为兜底全扫**（功能不降级，只是慢一拍） |
| `checkpoints.json` 损坏 | 沿用现有语义（`log-file-state-schema.md` §8）：回退/重建，offset 丢失则从 `tail` 重来 |
| 状态目录不可写 | 索引退化为内存态；**降级为全量扫描模式**并打一次 ERROR，不阻塞采集 |
| 时钟回拨 | `epoch` 检测到 `now < last_epoch` → 全部 `next_scan_at` 重置为 `now` |
| 状态目录与日志目录同盘 | 允许，但记一条 INFO 提示（索引写盘会被日志 I/O 拖慢） |

**次序要求**：`offset` 推进 → 落 `checkpoints.json` → 再更新索引里的文件 `tier`。
索引里的进度只是提示，**不得**成为跳过已读内容的依据。

---

## 12. 与现有实现的差异（Supersede 清单）

| 现有行为（`log-file-input-spec.md`） | 新行为 | 原因 |
|---|---|---|
| §2.1「单次扫描最多 5 万目录项，超出打 warn 并漏发现」 | 时间预算 + 游标续扫；warn 改为自观测指标 | 覆盖必须完整，不能靠顺序运气 |
| §2.1「`max_files` 触顶 → 不再接纳新文件、也不淘汰」 | 拆成 `max_tracked_files` / `max_working_set`；只踢冷文件 | 现状会把活跃文件挤掉（现场事故） |
| §2.1「每轮重新做选择过滤（excluded 计数）」 | 过滤只在 readdir 变化目录时做 | 每轮对 4.7 万文件重算是 CPU 主源 |
| 无目录索引，重启即全扫 | 索引 + 游标落盘，重启续扫 | 重启不应回到 169 万文件 |
| 无 watcher | 引入为可选加速器后又删除（§6.4） | 保持单一路径，两平台零差异 |

**保留不变**：30 天历史规则、首扫水位（`first_scan_watermark_ms`）、后缀/黑名单/
非普通文件规则、`realpath` 去重、rotate/truncate 语义、at-least-once 与 `seq`。

### 升级顺序（必须遵守）

1. 先发「能读 v1 与 v2」的版本（只新增字段，落盘仍写 v1）；
2. 观察一个版本周期；
3. 再发「落盘写 v2」的版本。

因为 `TrackedFileCheckpoint` 带 `deny_unknown_fields`，**旧程序读新文件会整份失败**，
顺序反了会造成重启后 offset 全丢。

---

## 13. 配置与自观测

### 13.1 新增配置（均为 `[telemetry.logs]` 全局，不进 per-input）

| 字段 | 默认 | 说明 |
|---|---|---|
| `scan_tick_budget_ms` | 50 | 每 tick 扫描时间预算（只影响「一轮能扫几个」，不影响谁先扫） |
| `discovery_slo_ms` | 10000 | **活跃目录**的重列上限（即新文件被发现的最大时延） |
| `discovery_max_interval_ms` | 1800000 | **静默目录**的退避上限；写到 SLO 以下会被运行期夹到 SLO |
| `stat_rate_ceiling` | 50000 | stat 速率硬上限（静默目录的退避不得比它反推出的间隔更密） |
| `dir_index_max_entries` | 500000 | 目录索引条目上限（LRU） |
| `dir_index_compact_interval_ms` | 60000 | 索引 compact 周期 |
| `max_tracked_files` | 8192 | checkpointed set 上限（与休眠集同量级；太大=状态盘暴涨） |
| `max_working_set` | 2048 | 并发读文件上限（已定） |
| `max_dormant_files` | 8192 | 休眠集名额；决定「恢复追加」的 SLO 覆盖范围 |
| ~~`watch_budget`~~ | — | **已删除**：事件加速器经评估不做（§6.4），统一纯轮询 |

> `suffixes` 仍然**只能来自网关工作**，不得写进本机配置（沿用现有 `deny_unknown_fields` 约束）。

### 13.2 自观测指标（替代现有 warn）

| 指标 | 含义 |
|---|---|
| `scan_stat_total` | 目录 stat 次数 |
| `scan_readdir_total` | readdir 调用次数 |
| `scan_readdir_entries_total` | readdir 产出条目数 |
| `scan_sweep_cursor_ratio` | 兜底扫进度（0–1），用于判断「一轮要多久」 |
| `dir_index_entries` / `dir_index_bytes` | 索引规模 |
| `dir_index_quarantined` | 因事件溢出/损坏被强制重扫的目录数 |
| `files_hot` / `files_dormant` / `files_evicted` | 分级文件数 |
| `working_set_admit_total` / `working_set_evict_total` | 让位/重纳管次数 |
| `dormant_evict_total` | 休眠集名额耗尽导致的降级次数（应长期为 0，非 0 则需调大 `max_dormant_files`） |
| `discovery_lag_ms` | 文件创建 → 开始读取的时延（按文件计时） |
| `discovery_slo_breach_total` | 活跃目录超过 `discovery_slo_ms` 没被重列的次数（应恒为 0） |

现有 `SelectionFiltered`（`historical` / `excluded` / `sensitive` / `non_text`）
与 `CapacityExceeded` 保持字段不变，只把触发条件收窄到「真的异常」。

---

## 14. 测试矩阵

不再需要「按布局跑一遍」——算法里没有布局这个概念。

| 维度 | 用例 |
|---|---|
| **目录变化** | 新增文件 / 删除文件 / 重命名 / 新建子目录 / 新建多层子目录 |
| **文件变化** | 追加 / truncate / rename-rotate / 原地替换（inode 变）/ 恢复追加（从 `Cold` 重新增长） |
| **时间戳** | racy（同 tick 创建）/ 时钟回拨 / `mtime` 被改旧（`cp -p` 恢复） |
| **资源** | `stat_rate_ceiling` 触顶 / watch 预算耗尽 / 事件溢出 / 目录数超 `dir_index_max_entries` |
| **持久化** | 正常恢复 / crc 损坏 / 版本不匹配 / `kill -9` / 状态目录只读 |
| **容量** | 工作集满 → 冷文件让位 → 新文件纳管 → 让位文件恢复增长后从原 offset 续读 |
| **规模** | 169 万文件 / 67,370 目录 / 1,000 活跃文件的稳态：CPU、延迟、索引体积 |
| **命名无关性** | 同一数据集分别用 `YYYY/MM/DD`、`<hex>/<hex>`、随机名三种布局跑同一套断言 |
| **边界** | 深度上限与 legacy 逐字一致；单目录扫描上限生效；凭据目录不下探；目录被换成文件后条目移除 |
| **恢复** | 索引文件全删后重新发现；WAL-only（无快照）可加载；时钟回拨后立即重扫 |

规模用例的断言（回归现场事故）：

```text
1. 单核 %system < 10%，cswch/s < 1,000（稳态）
2. 新文件出现 → 开始读取：p95 ≤ 10s
3. CapacityExceeded 出现次数 = 0
4. 重启后首轮 readdir 条目数 ≈ 0（从索引恢复）
5. 运行 24h 后索引体积增长 < 1 MB（无泄漏）
6. 突发新增 500 个文件时，最后一个文件进入纳管 ≤ 10s（验证纳管速率也跟着 SLO 走）
```

---

## 15. 验收标准

1. 现场事故数据（169 万文件）下，CPU 从单核 100% 降到 < 10%，采集恢复，
   新文件发现 p95 **≤ 10s**；
2. 删除 `dir_index.bin` 后功能自动降级但**不漏采**（只是发现变慢）；
3. 把同一批日志换成 Hash 目录布局，**不改一行代码**，指标与断言不变；
4. 升级顺序（先读兼容、后写新 schema）在测试中验证：旧程序读新 checkpoint 的失败路径有明确报错；
5. `refused` 在正常情况下恒为 0；只有 `max_tracked_files` 真满才报 `CapacityExceeded`。

---

## 16. 已决与未决

### 16.1 已决（2026-12-03）

| # | 问题 | 结论 |
|---|---|---|
| D1 | 新文件发现时延 SLO | **≤ 10s**（p95）；`discovery_slo_ms` 默认 10000 |
| D2 | `max_working_set` 默认值 | **2048**，确认可用 |
| D3 | checkpoint schema v1 → v2 升级顺序 | 接受「先发兼容读、再发写新版」两步走 |
| D4 | 是否引入布局分支/命名推导 | **不做**（§3.3） |

### 16.2 未决

| # | 问题 | 需要的决策 |
|---|---|---|
| Q1 | 索引是否需要按「目录组」分片（超大目录单文件 compact 变慢） | 目前 3 MB 量级不需要；> 50 MB 时再拆 |
| Q2 | 是否引入文件事件监听（inotify/kqueue） | **不引入**：非必需、会制造平台分叉、无配置 owner（§6.4） |
| Q3 | `stat_rate_ceiling = 50,000/s` 是否适合低配机 | 需按最小规格机型压测定档 |
| Q4 | 是否引入 `completed` Bloom（sealed 文件读一次即忘，省 checkpoint 条目） | 当前 `max_tracked_files` 足够，暂不做 |
| Q5 | 现状 100% CPU 的具体热点（`perf` 复核） | 实现前补一次 profile，写进本文件附录 |

---

## 17. 决策记录

| 日期 | 决策 | 理由 |
|---|---|---|
| 2026-12-03 | 不做 `Layout` 枚举与自动探测 | 误判即永久漏采；维护与测试成本不可控 |
| 2026-12-03 | 不按目录名推导时间窗口 | 命名语义不进核心循环 |
| 2026-12-03 | 目录发现用 `dir.mtime`，追量用文件 `size` | 二者都由文件系统保证，与命名无关 |
| 2026-12-03 | 文件状态分级衰减而非「让位即忘」 | 追加不改 `dir.mtime`，遗忘会永久漏采 |
| 2026-12-03 | 容量拆成 `max_tracked_files` 与 `max_working_set` | 现状把「已采完」与「正在采」混在一个上限里 |
| 2026-12-03 | 索引落盘、游标续扫 | 覆盖完整性不能依赖遍历顺序 |
| 2026-12-03 | **发现 SLO 定为 10s**，作为 `discovery_slo_ms` 一级约束 | 由它反推 stat 速率，而不是由速率被动决定时延 |
| 2026-12-03 | **`max_working_set` 默认 2048** | 容量评审通过 |
| 2026-12-03 | **checkpoint v1→v2 两步升级** | `deny_unknown_fields` 下必须先兼容读 |
| 2026-12-03 | **删除文件事件加速器（inotify/kqueue）** | 非正确性必需，是日志链路唯一的平台分叉点，且没有配置 owner（§6.4） |

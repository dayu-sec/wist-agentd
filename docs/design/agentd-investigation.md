# 一次性调查（`investigate`）

> 状态：已实现（`wist-agentd` 0.11.0-alpha）。代码：`src/investigate.rs`（题目无关的模型、
> 渲染与命令入口）、`src/investigate_disk.rs`（`disk` 题）。
>
> 关联：[`self-observability.md`](./self-observability.md)（`diagnose` 做什么）、
> [`../usage/README.md`](../usage/README.md) §2.7（日志吃满磁盘的现场处置）、
> **跨仓**：[`investigation-surfaces.md`](https://github.com/dayu-sec/wist-design/blob/main/doc/design/center/investigation-surfaces.md)
> （调查面的词表 / 三道闸 / 网关授权；本仓只实现执行侧）。

## 1. 要解决的问题

`diagnose` 回答的是「**agentd 自己**为什么不对」：配置、身份、服务、控制面连通、上送。
它的检查项是**固定**的，判定是红/绿。

现场还有另一类问句，`diagnose` 天然答不了：

> 「这台机器磁盘满了，**是哪几大文件、多大了**？」

这类问题的答案不是布尔值，而是**证据表**（路径 + 字节数 + 占比），而且题目随现场变
（磁盘、内存、连接、进程……）。所以它需要另一种工具：**一次性、按题目、给证据**。

三条边界是刻意的：

| | 常驻采集（`telemetry` / `metrics`） | 诊断（`diagnose`） | 调查（`investigate`） |
| --- | --- | --- | --- |
| 时机 | 周期性，3s tick | 一次性 | 一次性 |
| 范围 | 固定面，全量快照 | 固定检查项 | 按题目/参数，可窄可宽 |
| 输出 | 指标 / 事实 | 红绿检查 + 提示 | 证据表（路径 + 体量） |
| 谁来跑 | 守护进程 | 人 / 脚本 / AI | 人 / 脚本 / AI / **网关命令** |

调查**不替代**指标：指标告诉你「/ 96%」，调查告诉你「/var/lib/docker 里那 12 个容器层占了 60 GiB」。

## 2. 两条入口，一份实现

```
                       ┌──────────────────────────────┐
  wist-agentd          │                              │
  investigate disk ───►│  investigate::execute(req)   │──► Report { findings[] }
  --path /var          │        │                     │
  --top 10             │        ├─ investigate_disk::investigate
                       │        └─ investigate_load::investigate
  AgentCommand         │                              │
  kind="investigate" ─►│                              │
  params={...}         └──────────────────────────────┘
```

* **CLI**：`wist-agentd investigate [topic] [--path …] [--json]`，`execute` 在本地跑完直接打印。
* **网关命令**：搭在既有的**一次性命令**通道上（`AgentStatusAck.commands` → `AgentCommand`，
  结果随 `AgentStatusReport.command_acks` 回传，见 `wist-design` 的 `api-seam-inventory.md`）。
  执行完把完整报告落到 `state/investigations/<topic>.json`，ack 的 `detail` 里给结论摘要 + 报告路径。

**扫描独立跑，收尾回主循环**（`daemon::run_forever_async` 的命令处理）：

* 命令被拿到后只丢一个任务出去（`investigate::run_for_command`），主循环**不等**它 ——
  `disk` 默认扫 120s、封顶 300s，钉在主循环里会让 3s 心跳、命令认领、采集一起停摆，
  现场表现就是「一直等认领」（而命令其实早被取走了）。
* 扫描完成后由主循环收尾（回传 `IVSREP` 帧 + 回 ack）：数据面的 `seq` 只有一处分配者，
  报告帧才不会和日志/指标帧在同一段里撞号（撞号的那帧会被数据面当重复丢掉）。
* 同一 `command_id` 在跑时，网关每 3s 重发的同一条**不会再起第二个任务**；结果只有一份。
* 不同题目可以同时在跑（各自落各自的 `<topic>.json`）。
* 连点导致网关把旧命令标 `superseded` 时，旧扫描**不会被打断**（阻塞遍历停不下来），
  它跑完后回的 ack 会被网关按 `acked_at IS NULL` 条件更新丢掉；本机 `<topic>.json`
  则是“后写完的那份为准”（只在机上调试时相关，页面看到的是数据面逐条回传的报告）。

两条入口共用 `investigate::execute`，所以**「人在机器上跑出来的」与「网关拿到的」不会两套口径**
（与 `diagnose` 复用守护进程判定同一条理由）。

`kind` 取 `"investigate"`（`investigate::COMMAND_KIND`）。这是一个**新 kind**，不是复用
`refresh_facts`：旧 agentd 会如实回 `unsupported` —— 调查本来就该在「这台机器还没升级」时明确
失败，而不是假装查过。等网关侧接上后，这个常量应挪进 `wist_api::status::command_kind`（词表的家）。

`params` 是 JSON 文本，宽容解析（与采集预检同一条理由：网关版本会错位）：

```json
{ "topic": "disk", "path": "/var", "top": 10, "min_size": 8388608, "depth": 16, "max_seconds": 5 }
```

| 字段 | 缺省 | 约束 |
| --- | --- | --- |
| `topic` | `disk` | 只认词表里的值（`disk` / `load`）；**不认识就 `failed`**（不猜题目去扫盘） |
| `path` | 由题目挑 | 必须是**绝对路径**（相对路径取决于进程 cwd，换一种启动方式就翻面） |
| `top` | 10 | 夹到 1..=50 |
| `min_size` | 0 | 字节数 |
| `depth` | 16 | 夹到 1..=64 |
| `max_seconds` | 5 | 夹到 1..=30 |

未知字段忽略、类型不对的字段忽略、空 `params` = 默认磁盘调查。

## 3. `disk` 题给出什么

七节，顺序即「先看结论 → 再定位根因 → 再确认是不是我们自己 → 再解释对不上的部分」：

| 节 id | 内容 | 判定 |
| --- | --- | --- |
| `disk.filesystems` | 每个本地文件系统的已用/总量/可用 + **inode** 占比；每行注明 `[fstype device 介质]`（如 `[ext4 /dev/sda1 ssd]`，介质 ∈ `ssd`/`hdd`） | 空间或 inode ≥85% → WARN，≥95% → FAIL |
| `disk.largest_dirs` | **递归累计**最大的目录（任意深度）+ **热点下钻链** + **没扫完的一级目录** | 证据（不加判定） |
| `disk.top_dirs` | 扫描根下**一级目录**的合计与占比（粗粒度对账）；总数取**枚举全量**，没扫完的行逐行标注 | 证据（不加判定） |
| `disk.top_files` | 最大的 N 个文件（路径 + 体量 + 占比） | 证据（不加判定） |
| `disk.agent_dirs` | agent 自己的落点（root/state/log/run）各多大 | ≥1 GiB → WARN，≥10 GiB → FAIL |
| `disk.unattributed` | `df` 已用 − 扫描合计的**差量**（快照/保留块/已删除仍打开） | 扫描完成且差量 ≥5% 且 ≥512 MiB → WARN |
| `disk.scan` | 扫了多少、是否被预算截断、哪些目录读不了 | 被截断或有不可读 → WARN |

几条判据的理由：

* **为什么先看目录而不是文件**：**最大的文件不一定是根因**。现场最常见的形态是一堆中小文件
  堆在一个深层目录里（容器层、会话目录、百万小文件写满 inode），单个文件都不大。所以这里用
  经典的两步：
  1. **自底向上累计**（`du` 的做法）：每个文件把字节加到它所有祖先目录上，得到每个目录的
     递归体量；硬链接按 inode 只算一次（否则容器层会凭空多出一倍）。
  2. **逐层下钻**（`du -h --max-depth=1 | sort -h | tail -1` 重复做）：从扫描根开始，每层选
     占父级 ≥60% 的子目录，直到不再集中 —— 得到一条**热点路径**，直接告诉你“到底哪一层
     在长”。同体量的祖先目录不进列表（它们不提供新信息）。
* **inode 单独算**：inode 用满时盘上还有空间，但**建不了新文件** —— 也是「磁盘 full」。
  只看容量百分比会漏掉，而处置完全不同（删大文件没用，要清**数量**大的小文件）。
* **每行带设备与介质**：盘满时下一步是扩盘还是清文件，与「是哪块设备、SSD 还是 HDD」直接相关
  （`/data` 经常是另一块盘）。设备与介质来自同一个 `sysinfo::Disks` 快照，与指标
  `system_filesystem_info` 同源；介质判不出时写 `unknown`，不猜。
* **容器 / K8s 内部挂载不算宿主机文件系统**：`/var/lib/kubelet/**`（CSI globalmount、pod 卷
  bind mount）、`/var/lib/containerd/**`、`/var/lib/docker/**` 等不进 `disk.filesystems`，也不参与
  扫描根选择；它们随 Pod / 卷增长、由编排层与存储系统管理，列出来只会污染“哪块盘满了”的答案。
* **失败阈值 95%**：到 95% 基本已经在掉功能（日志写不进、临时文件建不了、数据库可能停写）。
* **agent 自己单独一节**：这些主机上「盘是谁写满的」最常见的答案就是我们自己（日志没轮转、
  spool 积压）。不先把这一项摆出来，运维会去翻半天别的目录。
* **未归因单独一节**：`df` 说满、`du` 却找不出来是经典事故（文件删了但进程还开着、快照、
  文件系统保留块、或者数据在另一个挂载点）。Linux 下会顺带扫 `/proc/<pid>/fd` 里
  “已删除但仍打开”的文件并给出合计；不给这块钱，人会以为“工具坏了”。
* **扫描边界单独一节**：「没有大文件」与「没扫到」是两回事。不把 `truncated` / `unreadable`
  说出来，上面那张「最大的文件」表会被当成本机的全部真相 —— 这是现场最容易踩的坑。
* **预算怎么花，决定了报告可不可信**：先花极小的代价把扫描根的**一级子目录列全**（这层只有
  几十条），再让这些一级目录**轮流**花剩下的预算（每个一级目录各自持有一个可续游标，
  每轮最多 4096 条）。理由来自现场：一台 macOS 上 `/Applications` 有 14 万条，深度优先
  一路走到底会把 200k 条目上限吃干，同级的 `/Users`（真正占了 200 GiB、里面 `~/.Trash` 就有
  150 GiB）连名字都没进报告，`disk.top_dirs` 只写了「共 3 个一级目录」——看起来像扫全了，
  实际上答案根本不在表里。轮流分配之后：
  * `disk.top_dirs` 的一级目录总数**总是完整的**；
  * 没扫完的目录**逐行标注**（`没扫完，实际更大`）并汇总到 `incomplete_dirs`；
  * 每条「没扫完」都配一条可直接复制的重扫命令（`--path <目录>`）。

  「没扫完」不是免责声明，而是**下一步该跑什么**：报告必须能自己指向下一条命令。
* **“没出现”有三种，不能混成一种**（同一个错误的三个变体）：
  * **没扫完**（预算不够）→ `incomplete_dirs`，处置 = 重扫 `--path`；
  * **读不了**（权限，如 macOS 的 `.Spotlight-V100`、`.DocumentRevisions-V100`）→
    `unreadable_dirs`，处置 = 以 root 重跑；它们在表里占一行且显式写 `—`（不是 `0 B`），
    因为“真的空”与“没看见”是两件事；
  * **深度到顶**（`--depth` 上限）→ `depth_limited` 计数，处置 = 加大 `--depth`；
    它不让状态变成 WARN（否则每台机器都永远 WARN），但 `disk.scan` 的标题会写成
    「扫描完成（部分目录深度到顶）」，正文明说数字是下界。

扫描根的选择：显式 `--path` 优先；否则取**占用率最高**的文件系统挂载点。理由：盘满的现场常常
是数据盘（`/data`、`/var/lib/docker` 单独挂）先报警，扫 `/` 只会在系统盘上浪费时间。

## 4. `load` 题给出什么

「负载 80」只是一条**排队长度**：同样 80，可能是 16 核跑满，也可能 CPU 闲着而一堆进程卡在磁盘上。
所以本题把「先分流 → 再点名」固定下来，八节：

| 节 id | 内容 | 判定 |
| --- | --- | --- |
| `load.summary` | 1/5/15 分钟负载 + 核数 + **每核负载** + 运行队列 / CPU 压力（Linux） | 每核 ≥ 1.0 → WARN，≥ 2.0 → FAIL |
| `load.cpu` | 总体与**每核**占用；Linux 还给 user/system/iowait/idle 去向 | 总体 ≥85% → WARN、≥95% → FAIL；**单个核打满也是 WARN**（单线程瓶颈） |
| `load.top_services` | 按**服务**聚合的 CPU/RSS（cgroup 归属 + 累加） | 服务 ≥1 核 → WARN，≥3 核 → FAIL |
| `load.top_processes` | 按 CPU 排的进程（pid + 名称 + RSS + 状态 + 运行时长） | 证据（不加判定） |
| `load.memory` | 物理内存与 swap | 内存 ≥85% → WARN、≥95% → FAIL；swap ≥50% → WARN |
| `load.io` | iowait / PSI io 压力 / **不可中断睡眠（D）进程数** | iowait ≥20% 或 D 状态 ≥3 且负载 > 核数 → WARN |
| `load.agent_processes` | agent 自己（agentd/exec/upgrader）的 CPU 与 RSS | CPU ≥1 核 → WARN、≥3 核 → FAIL；RSS ≥1 GiB → WARN、≥4 GiB → FAIL |
| `load.sample` | 采样窗口、进程数、平台能力（cgroup/iowait/PSI） | 进程数为 0 或窗口 < 300ms → WARN |

几条判据的理由：

* **为什么判据是每核负载**：负载不分平台都只是 runnable + uninterruptible 的**数量**，
  拿它跟核数比才有意义。`load 8` 在 32 核上是闲的，在 4 核上已经过载。
* **为什么必须有一节是「服务」**：磁盘题的教训是「最大的文件不是根因，目录才是」；CPU 一模一样 ——
  nginx/gunicorn/JVM/容器里的服务都是**多进程多 worker**，每个子进程单看都不大（8 个 worker × 12%
  在进程榜里一个都不显眼），加起来才是一个核。只给进程榜，现场会得出“没人忙”的错误结论。
* **服务归属从哪来**：Linux 读 `/proc/<pid>/cgroup` —— `system.slice/xxx.service`、
  `docker-<id>.scope`、`kubepods…/pod<uid>`，这才是“服务”的权威身份（进程名会重名，容器里处处是 `java`）。
  其它平台只能按**可执行名**聚合，渲染层会明说「同一服务的多个可执行文件可能被拆开」——
  不把局限写出来，那张表会被当成完整答案。
* **精确累计**：Linux 读 cgroup 的 `cpu.stat`（`usage_usec`）两次差值，得到**不依赖进程采样**的
  每服务 CPU；它包含「窗口内起落、采样时已经没了」的进程，这种服务在表里会出现（`进程数 = 0`，
  备注写「窗口内已退出」）。读不到（权限/非 Linux）就退回“进程采样加总”，并在正文标注。
* **为什么单列「不可中断睡眠」**：**负载高但 CPU 空闲**的头号原因是进程卡在磁盘/网络存储上
  （`D` 状态：杀不掉、也不吃 CPU）。只看 CPU 排行会得出“没有谁在忙”，然后去扩容 CPU —— 那不是根因。
  本节的 hint 会把下一步指向 `investigate disk`（是谁在写）而不是 CPU 扩容。
* **为什么单个核打满也要报**：总占用 20% 而某线程 100%，是“负载不高但服务慢”最常见的形态；
  判定放 WARN 而不是 FAIL（机器还活着），hint 直接点「单线程瓶颈、加核没用」。
* **为什么采样必须说窗口**：CPU% 是**两次刷新之间的增量**（sysinfo 需要 ≥200ms）。
  窗口 1s～3s（`--max-seconds` 可拉长到 3s）：1s 里周期性批处理/GC 的尖峰经常刚好躲过，
  多等 2s 是值得的。报告里写明 `window=…ms elapsed=…ms`；窗口异常短时本节判 WARN。
* **分母是“真实经过时间”，不是“想等多久”**：机器越忙 `sleep` 越容易超时，
  而那种机器恰好就是调查对象。用 `window` 当分母会把每个服务的 CPU 都算高，
  且是**同时抬高所有行**——看起来像“整机负载高”，实际只是分母错了。所以计时从基准读完开始，
  取 `Instant::elapsed()`；`window` 只用于报告和对账。
* **`/proc/stat` 只加前 8 项**：`guest` / `guest_nice` 已经含在 `user` / `nice` 里，
  再加一遍会让分母虚高、`load.cpu` 的时间去向全部偏低（跑虚拟机的机器上尤其明显）。
* **为什么 swap 要单独说**：swap 在用 = 已经在换页，延迟会抖、OOM killer 随时可能动手；
  而 macOS 的 swap 是动态的，`sysinfo` 常报 0 —— 这时只能写「读不到」，不能写「未启用」（那是没证据的断言）。
* **为什么先排除 agent 自己**：调查/采集本身也吃 CPU；不先把这一项摆出来，运维会去翻半天别的进程。

**脱敏**：`argv` 里经常有数据库密码、令牌、证书路径，所以报告**只给进程名**，
需要看完整命令行时由人对着 pid 自己 `ps`（hint 里给确切命令）。这条与
[`investigation-surfaces.md`](https://github.com/dayu-sec/wist-design/blob/main/doc/design/center/investigation-surfaces.md) §2.2 一致。

## 5. 扫描必须有界（三条「不」+ 三重上限）

调查是**在生产机上**跑的，不能变成新的故障源：

1. **不跟随符号链接**（`symlink_metadata`）：`/var/lib/docker/...` 里链接成环是常态，跟进去就是
   无限循环；链接本身也不计体量（目标可能不在本机）。
2. **不跨文件系统**：用 `st_dev` 判定。扫 `/` 时不能把 `/data`、`/proc`、`/sys`、网络盘一起算进来
   —— 既慢又错（「谁占了 **这个** 盘」才是问题）。跳过的条目数在 `disk.scan` 里如实报。
3. **三重上限**：条目 3M / 时长 `max_seconds`（默认 120s，上限 300s）/ 深度 `depth`（默认 16）。
   任一触顶 → `truncated=true`（深度到顶只记 `depth_limited`，见 §3），
   并把「扫描未完成，可能还漏了更大的」写进正文，**不猜**。
   触顶时预算按**一级目录轮流**分配（而非深度优先吃到底），并把没扫完的目录点名 ——
   见 §3「预算怎么花」。

   > 为什么条目上限从 200k 提到 3M：旧值在 5.9s 就撞上了，`--max-seconds` 再大也**无效**
   > （现场那台 macOS 的 `/Users` 有 200 万条，最大的目录永远扫不到）。条目上限改由
   > “目录 arena + 目录数封顶”来保证内存，而不是把条目数钉死：
   > 旧实现每个目录要 3~4 份完整路径（实测 ~1.4 KB/目录，200k 条就吃掉 66 MB），
   > 现在只存一份路径 + id 互指（~100B/目录，同样 200k 条只用 28 MB）。
   >
   > 默认预算从 5s 提到 **120s** 也是同一个原因：调查是**一次性、只读、人工触发**的，
   > 而真实机器的“哪个目录最大”就是需要一分多钟；扫完会提前结束，小盘上依旧毫秒级。

4. **体量口径 = 盘上实际占用**（`st_blocks * 512`），**不是** `len()`。
   稀疏文件（VM 磁盘镜像、容器层、数据库预分配文件）的 `len()` 可能是实际占用的几十倍：
   现场实测一个 OrbStack 镜像 `len()` = **927 GiB**、实际只占 **63 GiB** —— 用 `len()` 会让报告
   凭空多出 800 多 GiB（**超过整盘容量**），并把真正的元凶（104 GiB 的源码目录）挤出榜单。
   这也是 `du` 的口径：盘满了看的是“占了多少盘”。

另外：

* 同步目录遍历放在 `spawn_blocking` 里跑 —— 守护进程跑在单线程 tokio 运行时上，遍历留在
  async 线程里会把 3s 的状态上报一起拖住。所以「网关下发一次调查」最多晚一个 tick，而不是卡死守护循环。
* agent 落点那节每个目录单独给 **1s** 预算：它只是「顺带排除自己」，不该抢走主扫描预算；
  超了标「至少这么多（遍历未完成）」。
* 互相包含的目录（开发机布局里 `root` 包着 `state`/`log`）会合并成一行并标出角色，
  避免同一批字节算两遍。

## 6. 输出契约

**文本**（默认，TTY 上色）：与 `diagnose` 同一版式 —— `[OK]/[WARN]/[FAIL]` + 标题 + 正文 +
缩进的证据行 + `→` 提示 + 最后一行 `结论:`。`NO_COLOR` / 重定向 → 纯文本。

**JSON**（`--json`，与落盘报告同一份）：

```json
{
  "command": "investigate",
  "topic": "disk",
  "report_schema": "wist.investigation.disk/v1",
  "version": "0.18.0",
  "observed_at": "2026-10-30T09:50:33Z",
  "boot_id": "0f5d1f2e-9c4a-4a55-9b1e-6d2c3f7a8b10",
  "boot_time": "2026-10-28T03:12:41Z",
  "judged": true,
  "findings": [
    {
      "id": "disk.filesystems",
      "status": "fail",
      "title": "磁盘即将写满",
      "detail": "本机 2 个本地文件系统；最紧张的是 /data（96.8% 已用）",
      "hint": "…",
      "rows": [{ "label": "/data", "value": "96.8% 已用", "note": "…" }]
    }
  ],
  "summary": { "ok": 2, "warn": 1, "fail": 1, "unknown": 0, "overall": "fail" },
  "verdict": "2 项正常 / 1 项警告 / 1 项失败；首要问题：磁盘即将写满"
}
```

`finding.id` 是**稳定标识**，脚本/AI 按 id 取用；`rows` 是证据（`label` 路径、`value` 体量、
`note` 占比/设备/inode）；有具体来源文件的行还会带**可选**的 `source` / `mtime` / `ctime`
（RFC 3339 UTC）：安全证据靠它和告警/登录日志拼时间线，没有来源文件的行不填（旧形状不变）。
`report_schema` 是**带版本的契约 id**，网关按它选渲染/落库规则。
`boot_id` / `boot_time` 是**时间线锚点**：报告要与采集流拼到同一次开机上（见 §11.4），
读不到时省略。

**退出码**：有 FAIL → 1，其余 0（与 `diagnose` 同一条门禁语义）。

### 6.1 命令回传：ack 走控制面，报告走数据面

网关下发的一次性调查有**两条回程**，刻意分工：

| | 通道 | 内容 | 干什么 |
| --- | --- | --- | --- |
| ack | 控制面（`AgentStatusReport.command_acks`） | ≤600 字结论 + 报告去哪了 | 告诉管理面「查清了 / 没查成」 |
| 报告 | **数据面**（` IVSREP: ` 帧） | 完整证据（带 `command_id`） | 落库、回看、进 Atlas |

为什么报告不塞进 ack：状态上报是 3s 一次的控制报文，塞一张表会把整条控制面撑成批量通道；
而**数据面本来就有一条通道**（`LOGREC` / `METRICS` / `OBSFACT` / `DSNAP` 同一批帧），
它就是为「agent → 平台的结构化记录」建的。

帧形状（与事实/快照帧同构；信封多一个**可选**的 `command_id`）：

```
{"schema":"v1","agent":"<agent_id>","ts":"<RFC3339>","seq":<n>,"command_id":"<cmd>"} IVSREP: <Report JSON + command_id>
```

两条规矩：

* **`command_id` 是唯一关联键**：报告与 ack 走两条路，网关靠它 join（迟到/乱序都要容忍）。
  **信封里那份是给数据面用的**（证据服务的 `cmd_id` 幂等键）：正文是原样字符串，
  WPL/OML 解不了 JSON，而解析正文会丢掉网关用的 `body` 原文。
* **闸跟事实帧一致**：只有 `kind = tcp` 能承载；**待命（`enabled = false`）也发** —— 调查是诊断
  元数据，不是主机内容。`kind = file` 时静默跳过，ack 里写「报告只在本机」。
* **`seq` 与日志/指标/事实共用一个空间**（`(agent, seq)` 是数据面的去重键）。先落高水位再发。
* **单帧有上限**（`MAX_UPLINK_BODY_BYTES` = 64 KiB），超了**逐级退化**：
  ① 去掉 `rows` 并标 `rows_omitted`；② 再去 `hint`、把 `detail` 截到 240 字（`title`/`status`/`verdict`
  始终保留 —— 那是结论本身）。**绝不发半条 JSON**（`len` 分帧下凑不齐长度的尾巴会被接收端丢弃，
  这次调查等于白做）。
* **不重试、不进 spool**：报告是**一次提问的证据**，压在 spool 里过一会儿再送到没有意义；
  发失败就把原因写进 ack，人可以直接看本机那份。
* **回传失败不改变 outcome**：调查做成了就是 `succeeded`，通道问题单独写在 `detail`。

ack 的 `detail` 三句：`<结论摘要>` + `报告已回传（IVSREP，seq=n）| 无数据面上送通道…| 报告回传失败：…`
+ `完整报告：<path>`，整体截到 900 字（结论段本身再按 600 字截 —— ack 是状态上报里的短文本）。

完整报告另落 `state/investigations/<topic>.json`（**每个题目只留最新一份**，不会长）
—— 盘满时中心可能收不到帧，运维 SSH 上来还能读到它。**落盘失败不当作失败**：盘满正是要查的时候，
报告还在内存里，能回传就够了。

### 6.2 出口脱敏（策略即代码）

报告会进数据面 sink（可再分发到 Atlas / 外部），所以**掩码在 agentd 做**，不指望网关或前端事后清洗。
规则不是散在代码里，而是一份可评审、可校验的策略：

| 落点 | 作用 |
| --- | --- |
| `investigation/redaction-policy.toml` | 单一事实来源：字段白名单 + “永不回传”值规则（私钥、口令哈希、连接串口令、云/平台 token、`authorized_keys` 正文） |
| `src/investigate_safety.rs` | 编译并执行策略：`Row::new` / `Finding::new` 产出时脱敏，`Report::to_json` 整体兜底；`scan()` 检查结构（字段白名单 / 题目登记 / `finding.id` 前缀） |
| `tests/investigation_redaction_policy.rs` | CI 闸门：样本必须被声明的规则命中、普通证据不得误伤、真实形状的报告必须零违规 |

两条规矩：

* **整值替换**为 `[redacted:<rule>]`，不做部分打码（半个 token 也是 token），并保留命中的规则名；
* **具体规则在前、泛化规则在后**（`cred.env_assignment` 放最后，否则 `aws_secret_access_key = …` 会被它抢先命中）。

新题必须做两件事（缺一不可）：在策略里登记 `<topic>.` 前缀；往 `tests/fixtures/investigation/` 加一份该题的
`good-report-*.json`。前者保证“加题时有人看过输出”，后者保证“结构白名单不会误伤正常报告”。

策略是 `include_str!` 内嵌的，改完必须重新编译；CI 里有一条用例专门比对内嵌副本与仓库文件是否一致。

## 7. 怎么加一道新题目

1. 在 `investigate::TOPICS` 加常量（如 `mem`），在 `execute` 的 `match` 里加分支；
2. 新文件 `src/investigate_<topic>.rs`，导出
   `fn investigate(&InvestigateRequest, Option<&AgentConfig>) -> Result<Vec<Finding>, String>`；
3. 复用 `Finding::ok/warn/fail`（`id` 用 `<topic>.<section>`）与 `Row`；
4. 新的 `params` 字段加进 `InvestigateRequest::from_params`（宽容解析 + 夹紧）；
5. 在 `investigation/redaction-policy.toml` 的 `[topics]` 登记 `<topic>.` 前缀，并加一份
   `tests/fixtures/investigation/good-report-<topic>.json`（见 §6.2）。

**只加一行代码不算加完** —— 题目是**跨仓的词表**，漏一处现场就是“页面上看不见”或“一下发就失败”：

* `wist-gateway/src/api/investigations.rs` 的 `TOPICS`（网关自己的词表，不共用 agentd 的常量）；
* `wist-gateway-web` 里两处 `TOPICS` 与题目文案（授权页、调查页）；
* `wist-design` 的 `investigation-surfaces.md` §5 清单（敏感度/成本/特权）；
* 本仓 `investigation/redaction-policy.toml` 的 `[topics]` 与 `tests/fixtures/investigation/`（§6.2）；
* 本仓 README 与 `docs/usage/agentd-install-and-usage.md` 的用法示例。

**不要把题目做成通用命令执行器**：调查是**只读**的。需要改机器时走 `ActionPlan`（`wist-exec`）。

## 8. 升级与兼容

* **agentd 侧**：新命令 kind 加性与只读；不开 `managed` 也能用 CLI（`standalone` 下同样可用，
  因为它不依赖采集链路）。
* **网关侧**：需要能下发 `kind="investigate"`（回执里的 `commands[]` 是开放字符串，报文形状不用改）。
  在网关支持之前，这个能力只能在本机用 CLI 触发。
* **数据面也要认这个帧**：` IVSREP: ` 需要 `wp-rules` 的 WPL/OML 与 sink 分组（`business.d/agent_ivsrep.toml`）
  就位。没就位时记录**不会静默丢失**，而是落进兑底 sink `gateway-logs` —— 位置错了，能看见。
  在这之前，ack 摘要与本机报告仍然可用。
* **旧 agentd** 收到 `investigate` 会回 `unsupported` 并写明「尚未实现」，不会静默。

### 8.1 调查面与授权（跨仓，本仓只负责“能跑”与“跑得安全”）

“哪些题允许在**哪台机器**上跑”不是本仓说了算 —— 它是一道独立的授权轴，设计在
[`investigation-surfaces.md`](https://github.com/dayu-sec/wist-design/blob/main/doc/design/center/investigation-surfaces.md)。
本仓承担其中两条硬约束：

* **只读**：调查面永远不改机器（要改走 `ActionPlan` / `wist-exec`）；
* **有界**：每个题必须声明预算，超限如实标 `truncated`，不接受网关“放宽预算”的参数。

以及一条向网关提供的声明：

* **上报能力**：状态上报里的 `investigation_capabilities`（`{surfaces, privileged}`）**从实现处取**
  ——`surfaces` 就是 `TOPICS`、`privileged` 就是 `geteuid() == 0`，不另写一份名单（否则新增一道题
  时上报与实现会静默漂移，网关会把新题当成“这台机器不会”）。
* 网关侧对应地：**入队前**校验能力（不认识回 `409 investigation_unsupported`），并把
  `requested_by`（`admin:<token 指纹>`）写进命令台账 —— 调查读的是客户机上的路径/文件名，
  一次按需读取必须能回答“这是谁点的”。
  另两道网关侧闸（与能力闸正交、都在入队前）：**按面授权** `[investigations] allowed_topics`
  （被关掉的面回 `403 investigation_not_allowed`）与**配额** `max_per_agent_per_hour`
  （超了回 `429 investigation_quota_exceeded`）；报告的可见保留期是 `report_retention_days`
  （只过滤、不删文件）。本仓**不**参与这三件事：agentd 只保证“能跑、有界”，
  机器上能读什么、能读几次是控制面的策略。

## 9. 没做（留给后续）

* 其余题目（内存 / 连接 / 进程 / 日志增长速率）。
* 调查**历史**（只留最新一份；要对比「昨天 vs 今天」得另做归档）。
* 网关侧的展示与「从这里一键派调查」入口（本设计只覆盖 agentd）。
* 大目录的增量扫描（现在是每次从头遍历；对「刚才查过」的场景没有缓存）。

## 10. 安全向三题（`accounts` / `persistence` / `exposure`）

先只做 Linux：三题都要读 `/etc`、`/proc`、`/etc/systemd`；macOS 的用户库（DirectoryService）、
launchd 域与 `netstat` 走的是另一套“只读查询命令白名单”，不在这版里假装支持。
`capabilities()` 因此**按平台过滤**：macOS 上只报 `disk` / `load`，不会把答不了的题报上去。

### 10.1 为什么是这三题

它们回答的是**属性**（一次枚举就是全集），不是**行为**（要连续观测才准）。
出站流量因此明确**不做**：`NetworkFlow` 那类数据源在观测层就有结构性缺口
（短连接、`NOTRACK`、offload、netns），放进采集面会用“零丢失”的措辞包装一份残缺数据。

| 题 | 一句话 | 主要来源 |
| --- | --- | --- |
| `accounts` | 谁能在本机登录、谁能提权 | `/etc/passwd`、`/etc/shadow`、`/etc/sudoers{,.d}`、`~/.ssh/authorized_keys`、`sshd_config`（含 `Include`） |
| `persistence` | 重启后还有什么会自己跑 | `/etc/systemd/system/*.wants`、cron/at、`ld.so.preload`、`rc.local`、`profile.d`、登录账号家目录的 shell rc 文件 |
| `exposure` | 谁在听、绑在哪 | Linux `/proc/net/{tcp,tcp6,udp,udp6}` + `/proc/<pid>/fd`；Windows `GetExtendedTcpTable` + 防火墙/SMB 共享；macOS libproc 逐进程读 socket fd（`discovery::endpoint`，只取 LISTEN / 已绑定 UDP） |

### 10.2 三条契约（跨题，且对所有题成立）

| 字段 | 作用 | 为什么不能省 |
| --- | --- | --- |
| `Status::Unknown` | 整节“无法判定” | 非 root 读不到 `/etc/shadow` 时，显示 `OK` 等于说“这台机器很安全”——安全题的假阴性 |
| `finding.coverage` | `checked` / `denied` / `skipped` | 让“端口可见但属主不可见”这种**半可见**能被表达出来 |
| `report.judged` | 这一题做不做安全判定 | `exposure` 只列事实；若不标 `false`，`verdict` 会输出“全部正常” |
| `report.limits` | 能力边界（人话，各节并集） | 前端不能把“只快照 / 未覆盖容器 netns”渲染成结论 |

`unknown` **不让退出码变非零**（缺权限不该把 CI 变红），它只影响 verdict 与页面。
`overall` 的优先级：`Fail > Warn > Unknown > Ok`。

### 10.3 各题节与判定

**`accounts`**：`uids`（uid 0 别名 → FAIL；系统账号带登录 shell → WARN）、
`passwords`（空口令且可登录 → FAIL；只分类 `none/locked/set`，**哈希永不回传**）、
`sudoers`（非 root 的 `NOPASSWD: ALL` → WARN；别名不展开要写进 limits；行带来源文件与 mtime）、
`keys`（每把公钥一行：`SHA256:` 指纹与 `ssh-keygen -lf` / sshd 日志一致，附类型、注释、
`command=` / `from=` 与来源文件的 mtime/ctime，**正文永不回传**；符号链接 / 近 7 天新增 → WARN）、
`ssh`（`PermitEmptyPasswords yes` → FAIL；`PermitRootLogin yes` → WARN）。

`sshd_config` 按 sshd_config(5) 的**首个取值生效**求值，`Include` 在原位置展开，`Match` 之后不求值。
这一点极容易写反（大多数配置是后者覆盖），代码与单测都钉住了它。

**`persistence`**：`units`（本地/非包管理单元优先列；enable 状态 = `.wants` 符号链接，
不调 `systemctl`；已启用行的时间是链接的启用时刻，不是单元文件内容；附 `ExecStart` /
`ExecStartPre` 并过脱敏策略）、
`scheduled`（cron/at/anacron；给出完整命令行（已脱敏），`program` 字段保留；用户 crontab
读不到时标 `denied`，区分“没有用户 crontab”与“读不到”）、
`shell_rc`（`/etc/passwd` 中可登录账号家目录下的 `.bashrc` / `.bash_profile` / `.bash_login` /
`.profile` / `.zshrc` / `.zprofile`，以及 `/etc/bash.bashrc`、`/etc/profile`；每项给路径、属主、
权限、大小、mtime/ctime 与 sha256，**不回传正文**；近 7 天变更同时进 `recent`）、
`hooks`（`ld.so.preload` 非空 → FAIL；`rc.local` 与 `profile.d` **每个脚本一行**）、
`recent`（近 7 天新增汇总）。各节中能对到文件的证据行都带 `source` / `mtime` / `ctime`，
超过 7 天的项也带绝对时间。

**非 root 读用户 crontab**（`/var/spool/cron/crontabs` / `/var/spool/cron`）：不要为了调查把
agentd 整机提成 root，二选一即可：

* 给 systemd 服务加 `AmbientCapabilities=CAP_DAC_READ_SEARCH`（并设 `CapabilityBoundingSet=CAP_DAC_READ_SEARCH`）；
* 或给 agentd 运行用户对 `/var/spool/cron*` 只读 ACL（`setfacl -R -m u:<user>:rX /var/spool/cron`）。

未授予时 `persistence.scheduled` 的 `coverage.denied > 0`（状态 `unknown`，不是“没有用户 crontab”）。

**`exposure`**：`listeners`（`bind_scope` 分 `all` / `specific` / `loopback`）。
它是 `EVIDENCE_ONLY_TOPICS` 里唯一的题：`0.0.0.0` 是好是坏取决于拓扑与漏洞，主机答不了。

可选节 **`exposure.reachability`**（D16）：只有 center 随命令下发了灯塔通道字段时才执行：
中心下发 `probe_token` + `lighthouses: [{lighthouse_id, vantage_id, kind, endpoint, probe_id, network?, ca_pem?}]`
（`network` 为可选灯塔侧网段 CIDR，必须合法；旧中心不带时省略。旧单灯塔形态 `probe_id` +
`probe_token` 兼容：地址/信任锚回落 `[light].endpoint` / `[light].ca_file`）。
agentd 用既有客户端证书（mTLS）逐台向 `endpoint` 的 `POST /api/v1/agent/probe-tasks:claim`
认领（`{probe_id, token}`），把逐目标 `(协议, 地址族, 端口)` × vantage × 时刻结果写进报告；
**每台灯塔各自一节** `exposure.reachability`（按 vantage 分栏）。某台灯塔不可访问 / 认领失败 /
未配置 `[light]` 只把该 vantage 记 `unknown`（**不是「未暴露」**），不影响其它 vantage、
本机 `listeners` 节与 `judged=false`。目标地址由灯塔取认证会话观测到的源 IP，agentd 不扫端口、
不能扩大范围。

**认领失败分类（2026-12-27）**：认领失败时 findings 的 `title` 写成
`外部可访问性实测未完成：<人话摘要>`，`detail` 写成
`结论：灯塔 <vantage>（kind=…）<人话摘要>，本次未完成外部可访问性实测（class=<分类>）。` +
`\n原因：probe_id=… <错误链>`，并追加一条 `失败分类 <分类>：<下一步查什么>` 的 limit。分类固定为
`config` / `dns` / `connect` / `timeout` / `tls` / `http_rejected` / `response` / `other`。
错误链补齐 reqwest 的 `source()`（reqwest 0.13 的 `Display` 只给 kind + url，DNS / 建连 /
TLS / 超时原本长得一模一样）；同一次失败还会打 `event=LightClaimFailed lighthouse=…
probe_id=… class=… detail=…` 的 warn 日志（detail 过调查脱敏策略、折单行、限 512 字符）；
分类只影响可诊断性，**不改变** `unknown` 口径（失败/未测仍不是「未暴露」，`judged` 仍为 `false`）。

**结论先行（2026-12-27）**：成功实测的 `exposure.reachability` 以**结论**作为 `title`
（如 `外部可访问性实测：3 个目标均超时`），`detail` 改成多行可读结构：
`结论：…` / `观测：…` / `目标：N 个 → 可访问 X / 超时 Y / 拒绝 Z / 其它 W；…` /
`本机侧判断：…`（有 timeout 时）/ `声明：网络暴露等级 …；威胁等级 …`（有声明等级时）。
`结论` 第一行单独可读，且超长上行退化（`to_uplink_body` 截 `detail`）时仍先保住它；
`Report::render_text` 逐行缩进，`Report::summary` 折成单行。
行级证据 `note` 保持 `key=value; …` 机器串（旧消费者与测试不变），网关前端按 key 拆成
中文标签展示。上述格式不改变 `judged=false` 与「失败/未测 ≠ 未暴露」的口径。

**端口提交上限（2026-12-27）**：agentd 对完整 LISTEN 集合去重后最多提交前 256 个端口
（与 light-ctrl 输入上限 / 默认 `max_targets_per_task` 对齐，同时保证认领请求体不超灯塔 8KB）；
超出时在 `exposure.reachability` 的 `limits` 里写明未探测数量，不静默丢端口。
目标数超过 32 时 `detail` 另给一行紧凑的 `端口结果：port=outcome,...`：256 行完整 `rows` 会超
单帧 64 KiB 上限（上行退化去掉 `rows` 标 `rows_omitted`），紧凑行保证退化后仍有完整端口清单。
监听扫描不完整（`exposure.listeners` 非 `OK`）时不向灯塔认领；灯塔响应里的目标端口必须落在
本次提交的端口集合内，否则按 `class=response` 落 `unknown`、不写进报告。

**方向性结论（2026-12-27）**：成功实测与认领失败的 `exposure.reachability` 都在 `title` 与
`结论：` 首句先给「与 <vantage> 网络：可出/可入」的方向判断：

- 出向（`agentd → 灯塔`）：`probe-tasks:claim` 认领请求本身就走这条流，认领成功即「可出」；
  认领失败按 `class` 区分——`dns`/`connect`/`timeout` → 不可出（入向未测）；`tls` →
  出向网络可访问但 TLS/证书校验失败（入向未测）；`http_rejected`/`response` → 已收到灯塔 HTTP 响应
  （可出，入向未测）；`config`/`other` → 方向未确认；
- 入向（`灯塔 → agentd`）：`reachable`/`refused` 都证明包能到主机；全 timeout 且验证端口也为
  `timeout`/`unreachable` → 入向不可访问；验证端口 `verified` → 仅该端口入向可访问（部分可访问）；
  已有目标收到响应 → 按端口差异归因（部分可访问）；未做路径绑定验证 → 入向未确认（不断言
  主机级不可入）。

方向结论只归纳本次两条流的观测，不改变 `judged=false`、不把 `timeout` 读成「未暴露」，
也不区分云安全组与中间防火墙。

**灯塔侧网段展示（2026-12-27）**：报告标签优先带灯塔侧网段与本机观测源 IP：
`internal-DAYU01（灯塔侧 10.168.0.0/24 → 本机 10.158.0.10）`；无网段时回落
`internal-DAYU01（10.168.0.193:19600 → 本机 10.158.0.10）`（endpoint 去 scheme / 末尾 `/`）；
两者都无时只显示 vantage id（旧任务兼容）。认领失败没有观测源 IP 时显示
`internal-DAYU01（灯塔侧 10.168.0.0/24）`。`network` 非法（非 CIDR / 超长 / 非字符串）会让命令参数解析拒绝。

**方向结论进扩展事实（v2/v3）**：`wist.extfact.exposure/v3` 的 `reachability[]` 每行带 `vantage_network?` 与
`direction?`（稳定 token：`bidirectional` / `outbound_only` / `outbound_partial_inbound` /
`outbound_inbound_unconfirmed` / `outbound_inbound_unmeasured` / `outbound_blocked` /
`outbound_tls_failed` / `unknown`）；顶层 `reachability_directions[]` 每台灯塔一条（含认领失败 /
无目标灯塔，带 `observed_source_ip?` / `binding_outcome?` / `binding_port?` / `failure_class?`），
保证即使没有逐端口行也能在 Atlas 回答「与哪个网络之间可出/可入」。值域向闭集收口，脏值不漏进契约。

**timeout 本机侧判断（2026-12-27）**：`exposure.reachability` 的每条目标 row 标
`local_listener=listen_at_scan|not_in_scan`（目标端口是否在本次 `exposure.listeners` 的
LISTEN 快照中）；存在 `timeout` 目标时，finding `detail` 追加「本机侧判断」：
- 全部 timeout 目标在 LISTEN 快照中 → 快照时服务在监听（非端口未监听）；
- 临时验证端口（agentd 自己监听）也 `timeout` / `unreachable`，且本次尚无目标收到响应
  （`reachable` / `refused` 都算收到响应）→ 主机级入向路径不通（防火墙/安全组/路由）
  比单服务未启动更可能；
- 已有目标收到响应时，验证端口 timeout/unreachable → 入向按端口差异归因，不归主机级全不通；
- 验证端口 `verified` → 入向能到达 agentd，更像逐端口过滤；
- 非 TCP IPv4 的超时目标不在本机发现范围，标 `local_listener=unscoped`，不声称“listen_at_scan”。

这是对已观测事实的归因提示，不是安全判定；`timeout` 仍不得读成「未暴露」，且不区分
云安全组与中间防火墙（那需要主机/网络侧抓包或灯塔侧观测）。

**本机入站观测（2026-12-28）**：`terminated_at_host` 不再只靠事后关联，而是在本次灯塔认领
（`probe-tasks:claim`）期间当场做本机观测：每次认领前启动、认领返回后结束。Linux 下用
`AF_PACKET / SOCK_RAW / ETH_P_IP` 链路层抓包（需 root 或 `CAP_NET_RAW`；剥掉 Ethernet 与
VLAN 标签），Windows 下用 `SOCK_RAW / SIO_RCVALL`（需管理员）只读解析 IPv4/TCP 头，识别
「目的地址为本机地址、目的端口属于本次提交的探测端口集合、SYN=1 且 ACK=0」的入站包；不读取、
不落盘应用层载荷，窗口内最多保留 512 条且去重（重传不挤占其它端口名额）。
**为什么 Linux 不直接用 `AF_INET / SOCK_RAW / IPPROTO_TCP`（2027-01-02 修正）**：该套接字只收到
送到本机协议栈的包副本，而 `docker-proxy` / iptables 端口发布在 PREROUTING 就把目的地址改写成
容器地址（随后转发，不再送给本机协议栈）。宿主上大量容器发布端口（如 `0.0.0.0:443 docker-proxy`）
因此在入站观测里完全看不到 SYN → 可到达的自身公网 IP:端口被误判成 `terminated_at_host=not_exposed`
并输出「本机无暴露面」。`AF_PACKET` 在 netfilter / DNAT 之前取包，目的地址仍是本机地址，可确认
这类经转发到本机 container netns 的入站 SYN；`AF_PACKET` 不可用时退回 `AF_INET` raw 套接字。

**时钟偏差（2027-01-02）**：灯塔的逐目标 `started_at..finished_at` 是**灯塔时钟**，而本机命中时刻是
本机时钟；可访问目标的窗口常常只有几毫秒，两边时钟只要差几毫秒，真实到达的 SYN 就会被挤出窗口，
被当成 0 条候选面输出 `not_exposed`。现在源元组/探测信标（本次认领内唯一）除了目标窗口，也接受
**本机观测窗口**（认领前启动观测到认领结束，本机时钟）内的命中；旧灯塔（无 `source_ip`/`probe_marker`）
无法唯一归属，仍只按灯塔目标窗口匹配。

**`not_exposed` 收紧与同地址探针交叉确认（2027-01-02）**：`exposure.external_reachability` 里
外部目标地址就是灯塔观测到的本机地址（`observed_source_ip`，即同一认领里探针目标 `targets[]` 探测的地址，
按归一化 IP 比较、容错 IPv4-mapped IPv6）时，如果探针目标已在该端口（或映射后本地端口）确认本机入站 SYN
（`result.targets` 有端口命中且本机观测到该端口 SYN），外部探测 `reachable` 直接
`terminated_at_host=confirmed`（行 note 标 `probe_target_confirmed=true`，`inbound_match` 仍省略，
不新增 wire token；已有唯一信标/源元组命中时保留原 `inbound_match`）。这条交叉确认不依赖信标，
优先于外部候选的歧义。另外，探测窗口内存在端口（或映射端口）匹配、
但源元组/信标未匹配、也不属于探针目标已认领的入站 SYN 时，只能 `unconfirmed` 并标
`port_matched_syn_unattributed=true`（并输出观测到的 `hit_ttl` / `hit_tos` 与目标信标对比），
不得判 `not_exposed`：「本机无暴露面」现在要求窗口内不存在任何端口匹配的入站 SYN。
`sharing=shared` 的同地址目标不直接确认，但也保持 `unconfirmed` 而不是 `not_exposed`。
**本机地址外部探测的预期连接数（2027-01-02 二轮）**：灯塔外部探测对每个外部地址:端口单独
发起 connect，本机地址的外部探测 SYN 也落在本机同端口。其它主机地址的目标先按端口扣除
「本机地址外部探测预期连接数」（每个本机地址外部结果一条），超过预算的未归属 SYN 才算未归属
证据；本机地址目标自身保留该 SYN 证据。`证伪：「源 IP + 源端口可用于归属本机」`只统计非
交叉确认项（交叉确认的 hit 来自探针目标连接，不是外部探测连接）。

行级证据（仅 `tcp/v4` 且结果为 `reachable` / `refused` 的目标）：

- 探测窗内观察到该端口入站 SYN：`terminated_at_host=confirmed`，并附
  `local_inbound=syn_from_<src_ip>:<src_port>`；
- 观测正常运行但未看到该端口入站 SYN：保持 `terminated_at_host=unconfirmed`，附
  `local_inbound=not_observed`；
- 非 Linux/Windows / 无权限 / 取不到本机地址：保持 `unconfirmed`，附 `local_inbound=unavailable`，
  并在 `limits` 写明本机入站观测不可用（不做事后流量库关联，也不伪造成「未观察到」）。

存在 `reachable` / `refused` 目标时，`detail` 追加一行「本机入站观测：…」列出已确认的端口与
来源；全 `timeout` 报告不追加该行。`detail` 面向人读：`mode` / `出口归属` / `路径绑定` /
`terminated_at_host` 等枚举值翻成中文短语（如「模式：探测现有监听端口」「出口归属：源 IP 在本机网卡」
「路径绑定：超时（验证端口 8443）」「已确认 TCP 到达本机」），机器 token 仍保留在 rows note 供消费方解析。
`terminated_at_host=confirmed` 只证明 TCP SYN 到达本机，
不代表应用层协议 / 业务归属判定，也不改变 `judged=false` 与不出安全判定的口径。

**中英双语报告（2026-12-28）**：`exposure` 相关报告字段提供可选英文版，供国际化客户查看：
- finding：`title_en` / `detail_en` / `hint_en`；
- row：`note_en`（目前用于 `exposure.listeners` 的普通备注；`exposure.reachability` 的机器 note 仍由前端按 key 翻译）；
- 报告级：`limits_en`（与 `limits` 一一对应，缺配对时省略）与 `verdict_en`。
中文原字段保持不变；旧报告缺 `_en` 时英文页面回退中文。英文 `detail_en` 与中文 `detail` 同结构（`Conclusion:` / `Observation:` / `Targets:` /
`Local host analysis:` / `Local inbound observation:` / `Declaration:` 等），且使用英文枚举短语。

**网络暴露等级（2026-12-26）**：`exposure` 命令参数可选 `network_exposure_level`（0 互联网 /
1 办公网 / 2 开发网 / 3 生产网 / 4 机密网，由网关管理面设置并随调查命令注入，调用方不能自报；agentd
宽容解析，越界或非数字忽略）。带该参数时每条 `exposure.reachability` finding 额外写 `network_exposure_level`
与声明映射的 `threat_level`（`0→high` / `1→medium` / `2,3→low` / `4→none`；未配置 = `unknown`
且不写 `network_exposure_level`），`detail` 另起一行追加 `声明：网络暴露等级 Lx（zone，网关声明）；
威胁等级 <threat>`。这只是**声明映射**，不是实测危险判定（`judged` 仍为 `false`）；主机暴露节
`exposure.listeners` 不变，旧报告形状不变。

**暴露面扩展事实（`wist.extfact.exposure/v3`）**：`exposure` 调查结束后，除 `IVSREP` 报告外再向
数据面发一帧扩展事实（` DSNAP: ` 信封，`schema=atlas.in.extfact.v1`，topic `exposure`，与报告
共用 seq/sink），供 Atlas 入库并在主机视图展示。正文见 `wist-contracts` 的
`ExposureExtendedFact`：`host`、`network_exposure_level?`、`threat_level`、
`listeners[]`（本次扫描的**完整**监听集合，不受报告 `top` 截断）、`reachability[]`
（每个 vantage 的 `(proto, family, port)` 可访问性结果，含 `egress_attribution` 与
`binding_outcome`/`binding_port`，v2 另带 `vantage_network?` / `direction?`；缺省/越界值收敛到闭集）、
`reachability_directions[]`（逐灯塔方向结论，含认领失败 / 无目标灯塔）、
`external_reachability[]`（v3 的客户外部地址可访问性及本机入站归属证据）。旧消费方仍可按 v1 读取旧事实；
消费方必须同时接受 v1 / v2 / v3。扩展事实是**观测快照**，
不改变报告本身的形状与判定；发送失败只记 detail，不回滚已生成的报告。

### 10.4 只读与预算

* 不 exec：不跑 `systemctl` / `sshd -T` / `ss` / `netstat` / `dscl`；不碰网络；不写盘。
  定时任务与 `ExecStart` 命令行为证据元数据，只读文件后按出口脱敏策略整值替换。
* 单文件读上限（`authorized_keys` 1 MiB / 200 条）、`Include` 递归深度、
  `/proc/<pid>/fd` 扫描 20 万条上限。
* 出口仍走 §6.2 的脱敏策略；三题都已在 `investigation/redaction-policy.toml` 登记，
  并各有一份 `tests/fixtures/investigation/good-report-*.json`。
* 真机验收：`sudo dev/verify-investigate-security.sh`（root + non-root 两轮；
  macOS 上可用 OrbStack 的 Docker 跑，命令见 README）。它验单测证明不了的三件事：
  “非 root → `unknown` 而不是 `ok`”、`ld.so.preload` 真的会 FAIL、报告里搜不到 `$6$`。

## 11. 遥测健康（`telemetry-health`）：我们瞎了多久

前面几题回答“这台机器有什么”，这一题回答“**我们的眼睛还在不在**”。
`accounts` / `persistence` 在最坏的情况下也照样能给出漂亮报告 —— 越漂亮越危险，
因为它掩盖了“这 6 小时一条日志都没采到”。

两平台都实现（判据全部来自 agentd 自己的状态文件，不依赖 `/proc` 或系统命令）。

### 11.1 三节

| 节 | 证据 | 判定 |
| --- | --- | --- |
| `telemetry.sources` | 每个配置输入：源路径在不在、有没有 checkpoint、最近一次**提交**多久前、积压未读字节 | 静默 ≥ 15 分钟 → WARN；≥ 24 小时 → FAIL；无 checkpoint / 读不到 → UNKNOWN |
| `telemetry.backlog` | 每个输入的 spool 文件大小与最后写入时间 | 有积压 → WARN；到 `spool_max_bytes` → FAIL（运行时会把该输入 `pause`） |
| `telemetry.pipeline` | 输出闸门（`[telemetry.logs.output] enabled/kind`）、全局 `seq` 高水位（`state/logs/seq.json`）的写入时间 | 输出关闭 → WARN；从未产出 → UNKNOWN |

为什么静默分两档：15 分钟是“该看一眼”，24 小时是“这个源基本不会再有数据了”。
只有一档阈值时，要么天天误报（低流量源），要么在真正的停摆上保持沉默。

### 11.2 数据来源与口径

* checkpoint：`state/logs/file_inputs/<input_id>/checkpoints.json`，取 `files[].last_commit_point_at`
  的最大值。**宽容解析**（只认用到的字段）：真实结构体是 `deny_unknown_fields`，
  但调查工具不该因为状态里多了一个键就整节失效。
* spool：与采集器**同一个函数**算路径（`daemon_telemetry::spool_path_for`），
  调查按另一套路径去猜，只会得到“报告说没积压、采集其实在 pause”。
* `seq.json` 只在确实处理过记录时推进（`ran_any`），所以它的写入时间≈“最后一次见到任何记录”。
* 只对**字面路径**做存在性检查；glob / 目录按 `is_family_target` 交给 checkpoint 判断，不展开匹配。

### 11.3 不做什么

* 不读日志正文：只看 checkpoint / spool / seq 的元数据。
* checkpoint 单文件读取上限 16 MiB：超过就明确报 `unknown`，不把内存吃光（JSON 要整份解析，“读一半”没意义）。
* 不 exec、不连网络、不写盘；控制面连通性仍归 `diagnose`。
* “静默”不等于“采集坏了”：报告给的是**时长**，结论仍需结合业务（低流量源本来就安静）。
* 不是证据型题目：`judged = true`。静默是采集面的故障，不是“好坏取决于拓扑”的事实。

已在 `investigation/redaction-policy.toml` 登记（`[topics."telemetry-health"] id_prefixes = ["telemetry."]`），
样本：`tests/fixtures/investigation/good-report-telemetry.json`。

### 11.4 报告头的时间线锚点

`to_json` / 数据面 `IVSREP` 正文多了两个字段：

| 字段 | 来源 | 为什么 |
| --- | --- | --- |
| `boot_id` | Linux `/proc/sys/kernel/random/boot_id`；其它平台省略 | 报告要和采集流拼**同一次开机**的时间线：重启前的事件不该和重启后的报告混在一起 |
| `boot_time` | `sysinfo::System::boot_time()` | 只有 `observed_at` 时，时钟被改过就再也对不上 |

两者都可能缺失（非 Linux / 读不到）—— 缺失时如实省略，不编一个数。

## 12. 登录历史（`logins`）：登录成功过没有、现在还在不在

SSH 爆破、口令喷洒、异常登录告警最常问的是「告警来源 IP 有没有登录成功过？用的哪个账号、
什么时候、会话现在还在不在？」`accounts` 只看当前配置，认证日志的采集面又因客户而异。
`logins` 直接读本机的登录记账文件（Linux），自己解析 utmp 二进制结构，**不 exec**
`last` / `lastb` / `who`：

| 节 | 内容 | 来源 |
| --- | --- | --- |
| `logins.recent` | 最近 N 条成功登录：用户、来源、终端、登录/登出或 `still logged in` | `/var/log/wtmp`（含 `wtmp.1`） |
| `logins.failed` | 最近 N 条失败登录按来源 IP 聚合（次数、首末时间、尝试过的用户名） | `/var/log/btmp` |
| `logins.last` | 每个可登录账号的最后一次登录时间与来源 | `/var/log/lastlog` + `/etc/passwd` |
| `logins.sessions` | 当前会话：用户、来源、登录时间、空闲时长、会话首进程 pid | `/var/run/utmp` |
| `logins.integrity` | `wtmp` 存在但为空，或最早记录晚于系统启动时间 | 单独一条 finding |

参数：`since`（unix 秒，可选）、`limit`（每节条数，默认 50，上限 200）、`source`（IP 或 CIDR，可选，
非法值返回参数错误）。

四条边界：**只读**（R1）；非 root 读不到 `btmp` 时 `logins.failed` 是 `unknown` 并写明需要 root；
来源 IP 是证据本身、不掩码（用户名按 `identities` 档处理）；单文件上限 8 MiB，截断如实写进 `limits`。
轮转后的 `wtmp.1` 与当前 `wtmp` 一起配对（登录/登出按终端匹配，重启时未闭合会话记到 `BOOT_TIME`）。

已在 `investigation/redaction-policy.toml` 登记（`[topics.logins] id_prefixes = ["logins."]`），
样本：`tests/fixtures/investigation/good-report-logins.json`。

## 13. 弱口令（`weak-passwords`）：字典随独立字典库下发，本机比对

问题：哪些可登录账号的口令**命中常见弱口令字典**。不读明文、不做在线尝试，
只在本机把字典逐条算成哈希与 `/etc/shadow` 里的哈希比对。

### 13.1 字典怎么下来（Center → Gateway → agentd）

* 字典是**独立字典库** `wist-weak-passwords` 的制品（`wist-weak-passwords-<版本>.tar.gz`，
  含 `weak-passwords.txt` + `manifest.json`），**不随 `wist-knowledge` 发布**。
  字典正文为 SecLists（MIT）`Passwords/Common-Credentials/xato-net-10-million-passwords-10000.txt`
  的固定 commit（10,000 条按出现频率从高到低，见该仓库 `scripts/update.sh`）。
  中心发布组件 `wist-weak-passwords` 后，用 rollout 动作 `push-weak-password-dictionary`
  下发：gwlinkd 取包（持中心信任）→ 落投放目录 → 环回 `POST /api/v1/gateway/weak-password-dictionary`
  → 网关校验摘要并解析 `weak-passwords.txt`，落到 `<state>/weak-password-dictionary/<sha256>.txt`
  + `current.json`（含制品 `version`）成为当前生效字典。
* 网关经 `POST /api/v1/agent/weak-password-dictionary:poll` 下发给 agentd：
  agentd 带本地缓存的 `known_sha256` 去问，摘要一致则 `unchanged=true` 不下发正文；
  不同才回 `content`。sha256 是内容身份，`version` 是制品版本，两者都随响应返回
  （`unchanged=true` 也回 `version`）。网关还没收到字典时 `available=false`（不是错误）。
* agentd 在**调查启动时**向网关查最新版本（`control::weak_password_dictionary::resolve`），
  校验 sha256 后落盘到 `<state_dir>/weak-passwords/<sha256>.txt`（`current.json` 同时记 `version`）；
  网关不可访问/旧网关 404/无网络时回退本地缓存并在报告里写明。连缓存都没有 →
  `weak-passwords.accounts` 是 `Unknown`（缺字典不能被读成“没有弱口令”）。

### 13.2 三节

| 节 | 内容 | 判定 |
| --- | --- | --- |
| `weak-passwords.dictionary` | 字典来源（`gateway` / `cache`）、sha256（内容身份）、制品版本、条目数、大小 | 可用 → OK；不可用 → WARN |
| `weak-passwords.accounts` | 每个可登录账号：`weak` / `not-weak` / `empty` / `locked` / `no-record` / `unsupported_hash` / `not_checked` | 命中或空口令 → FAIL；有账号未核对 → WARN；全部核对且未命中 → OK |
| `weak-passwords.scan` | 比对候选数、耗时、预算是否截断、受支持/不支持哈希算法分布 | 被 `max_seconds` 截断 → WARN |

命中的候选口令在账号行 note 里以**脱敏形式**展示：首尾字符 + 位数 + 常见弱口令排名
（如 `p******d（共 8 位，常见弱口令第 2 名）`）；不出现明文、不出现哈希。

### 13.3 边界

* **只在本机比对**（R1 只读）：不 exec、不尝试在线登录、不写系统文件。
* **不回传敏感原文**：`/etc/shadow` 哈希与字典正文都不出现在报告里；命中口令只以脱敏形式展示
  （首尾字符 + 位数 + 常见弱口令排名）。
* **读不到 / 查不完 ≠ 安全**：非 root 读不到 `/etc/shadow` → `Unknown`；
  预算截断或哈希算法不支持 → `not_checked` / `unsupported_hash` 并标 WARN；
  每账号候选上限 `MAX_CANDIDATES_PER_ACCOUNT=10000`（覆盖当前 SecLists 10k 字典），全局时长用
  `max_seconds`（默认 120s）；yescrypt / bcrypt / argon2 单条耗时长，每条候选前都检查预算。
  某些哈希参数会超出调查资源上限（bcrypt cost >18、argon2 内存 >512MiB / 迭代 >8 / 并行 >16、
  sha-crypt `rounds=` >1,000,000、yescrypt 内存 >512MiB），这些账号标 `unsupported_hash`（未比对），
  避免单条校验长时间卡住或吃光内存。
* **算法覆盖**：`$1$`(md5crypt) / `$5$`(sha256crypt) / `$6$`(sha512crypt) 自实现；
  yescrypt（`$y$`，含 `$y$j9T$` 默认参数）/ bcrypt（`$2a/$2b/$2x/$2y$`）/
  argon2（`argon2id/argon2i/argon2d`）用纯 Rust crate（musl 静态产物可用，不依赖 libcrypt）。
  其余算法（如 `$7$` scrypt、明文、未知格式）标 `unsupported_hash` 并在 `limits` 点名
  （不能当“未命中=强”）。
* 平台：首版仅 Linux。

已在 `investigation/redaction-policy.toml` 登记（`[topics."weak-passwords"] id_prefixes = ["weak-passwords."]`），
样本：`tests/fixtures/investigation/good-report-weak-passwords.json`。

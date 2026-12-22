# 指标数据规范（v1 草案）

> 规范性用语：**必须**（MUST）、**不得**（MUST NOT）、**应当**（SHOULD）、**可以**（MAY）。
> 命名体系：Prometheus 形态线名 + OTel 语义映射（§2.1）。
> 版本：**v1**。v1 内指标名、label 键、单位不得变更；加性变更不升版本；破坏性变更按 §0.1 执行。
> `wist-metrics` 的 `spec` 模块是本规范的机器可读副本；两者不一致时以本文为准并要求同步。

## 0. 版本与兼容规则

### 0.1 破坏性变更

改名、删名、改单位、改值类型、改 label 键、缩窄 label 值域均为破坏性变更。
**直接切换，不做双写**：新名入注册表的同时删除旧名，采集侧与查询侧同一个版本窗口内一起换。

理由：序列名是时间序列的连接键，双写只是把迁移成本延后，却换来写入量翻倍、按名字求和时双计、
以及「两套口径并存多久」这类永远没人敢结的尾巴。接受历史曲线断档后，一次切干净是唯一能让
线上只剩一套口径的做法；注册表只登记规范名，也不识别 `legacy.*` fact。

指标名与 label 的切换**必须**在同一个版本完成：两者同属查询面，分两次改会让消费方付两次迁移成本。

改 `instance` 的**编码**（§3.1）也属破坏性变更：它是时间序列的连接键，同时是**跨仓 join 键**
（§3.1.1）。改一次等于历史断代一次，且所有存了旧编码的外部实体表都要跟着迁移。

### 0.2 加性变更

新增 `app` / `disk_role` / `state` / `outcome` 等枚举值、放宽数值范围，为加性变更，不升版本。

### 0.3 注册表唯一性

指标名、单位、值类型、label 键**只能**在注册表（§10）定义一次。采集实现**不得**自行生成指标名——采集侧只产 `fact_key`，名由注册表决定。

---

## 1. 目的与范围

本规范定义边缘指标从采集到入库的数据契约：指标叫什么、单位是什么、值怎么表示、身份怎么表达、时间取哪一刻、丢了怎么算。目标是让采集端、传输链、存储与消费端各自独立演进，而数据契约保持稳定。

数据流：发现快照 → 采集候选 → 采集侧产出 `fact` → 注册表映射为样本 → uplink 帧 → 存储 → 查询。采集侧只产 `fact`，指标名、单位、类型由注册表决定。

**范围**

- 主机指标（`system_*`）、进程/容器指标（`process_*` / `container_*`）、agent 自观测指标（`agent_*`）；
- uplink 指标帧的正文、VM JSON line、本地落盘文件（若启用）。

**非目标**

- 存储的保留策略、分片、告警规则、看板口径；
- 日志帧、事实帧、调查帧的契约；
- 采集调度周期（由工作授权决定，见 §7.6）。

---

## 2. 命名规范

### 2.1 命名体系

**线上指标名使用 Prometheus 形态（下划线分隔 + 单位后缀）；语义与单位沿用 OpenTelemetry 语义约定，记入注册表 `semconv_ref` 列。**

理由：

1. 线上名的唯一消费者是查询语言：只有合法裸名才能进 `rate` / 告警 / 录制规则 / 自动补全。
2. 存储是 name + labels 模型，没有 OTel 的直方图与资源属性；以点号名为 canonical 只会形成「文档与数据两套名字」。
3. 单位后缀把单位变成静态不变量，可与注册表 `unit` 双向校验。
4. 上游 OTel 约定仍在演进，线名不应随其改名而断裂。

若将来需要 OTLP 出口，由注册表生成 OTel 名即可，线名不变。

### 2.2 语法

```text
name    = ns "_" subject { "_" field } [ unit_suffix ] [ "_total" ]
ns      = "system" | "process" | "container" | "agent" | "kafka"   // 可扩展，须先入规范
segment = 1*( %x61-7A / %x30-39 )                          // [a-z0-9]；首段必须字母开头，窗口段（如 `1m`）允许数字开头
```

- 全小写；分隔符只有 `_`；**不得**出现 `.` / `-` / `:` / 空格 / 驼峰；**不得**以 `_` 开头或结尾；**不得**出现连续 `__`。
- 首段是命名空间，表示**数据主体**：`system`（主机）、`process`（进程）、`container`（容器）、`agent`（agent 自身）、`kafka`（Kafka broker，协议探针采集）。
- 第二段起描述「对象 + 字段」，用名词而不是动词，也不写实现：**不得**出现 `procfs` / `ps` / `sysinfo` / `gather` / `scrape`。
- **窗口**用独立指标名（`system_load_average_1m` / `_5m` / `_15m`）：不同窗口是同时存在的三条曲线，与 `node_load1` 一类主流口径一致。
- **磁盘角色**用 `disk_role` label（`system_disk_usage_ratio{disk_role="data"}`）：角色是同一量的分组维度，用 label 才能聚合与过滤。
- 名字**不得**编码聚合方式（`_max` / `_avg` / `_p99`）；聚合属于查询表达式。

### 2.3 单位后缀

| 单位类别 | 后缀 | 例 |
|---|---|---|
| 字节 | `_bytes` | `system_memory_total_bytes` |
| 秒 | `_seconds` | `agent_admin_latency_seconds` |
| 无量纲比例（0–1） | `_ratio` | `system_filesystem_usage_ratio` |
| 无量纲计数/编号/版本 | 无后缀 | `agent_cpu_cores`、`container_pid` |
| 每秒操作数（速率） | `_iops` | `system_disk_read_iops` |
| 累计计数器 | `_total`（在单位后缀之后） | `agent_uplink_metrics_failed_total` |

单位后缀集合封闭，新增单位必须同时新增后缀规则。毫秒、百分比、页、KiBy **不得**出现在名字里（见 §5）。

窗口后缀（`_1m` / `_5m` / `_15m`）不属于单位后缀：它是同一物理量的时间窗标识，与单位正交。

### 2.4 label 命名

snake_case，闭集（§3 给出值域与准入规则）。**不得**出现 `_ref` / `_id` 之类实现味后缀：label 名表达语义角色，不表达数据结构的拼装方式。

主流（node_exporter / kube-state-metrics / OTel 语义约定）已有**同名同义**的 label **必须**直接采用；自造名只允许在主流无对应概念时使用。

---

## 3. 指标身份

一条序列由「指标名 + label 集合」唯一确定，身份公式：

```text
(name, agent, instance, 按需 label)
```

| label | 必需 | 值域 | 语义 | 主流依据 |
|---|---|---|---|---|
| `agent` | 必须 | agent_id | 采集者身份；跨实例、跨升级不变 | 自造（无歧义；`instance` 已被被采对象占用） |
| `instance` | 目标类指标（`process` / `container`）与主机指标必须 | §3.1 | 被监控对象的**稳定身份** | Prometheus 的「被采对象」位 |
| `disk_role` | 按需 | `system` / `data` | 磁盘角色 | 自造（主流无对应，值域闭集） |
| `mountpoint` | 按需 | 绝对路径 | 文件系统挂载点 | node_exporter / OTel |
| `fstype` | 按需 | 文件系统类型；空则不写 | 文件系统类型 | node_exporter |
| `state` | 按需 | 闭集（§4.3） | 状态类指标的一热维度 | node_exporter |
| `cpu` | 按需 | 逻辑核编号（`0`、`1`…） | CPU 分核维度 | node_exporter |
| `mode` | 按需 | `user` / `system` / `idle` / `iowait` / `nice` / `irq` / `softirq` / `steal` | CPU 时间分类 | node_exporter |
| `target_kind` | 按需 | `host` / `process` / `container` | 计数类指标的统计对象 | 自造（主流无对应，值域闭集） |
| `outcome` | 按需 | `succeeded` / `partial` / `failed` / `dropped` | 采集结果 | 自造（主流无对应，值域闭集） |
| `device` | 按需 | 内核设备名（块 I/O：`sda` / `nvme0n1`）；文件系统挂载源（`/dev/sda1` / `/dev/mapper/vg-lv`） | 块设备 I/O 的整盘维度；文件系统身份里的挂载源 | node_exporter |
| `disk_kind` | 按需 | `ssd` / `hdd` / `unknown` | 磁盘介质类型（只看**旋转介质**；bus 类型由 `device` 体现） | 自造（主流无对应，值域闭集） |
| `host_name` | 按需 | 系统主机名；空则不写 | 机器可读名（**只**出现在 `system_host_info`） | OTel `host.name` |
| `host_ip` | 按需 | 非回环 IPv4；取不到不写 | 机器主 IP（**只**出现在 `system_host_info`） | OTel `host.ip` |
| `os` / `arch` | 按需 | `linux` / `darwin` / `x86_64` / `aarch64` … | 操作系统与 CPU 架构 | OTel `os.type` / `host.arch` |
| `kernel` | 按需 | 内核版本；空则不写 | 内核版本 | OTel `os.build_id`（近似） |
| `namespace` / `pod` / `container` | 预留 | k8s 原始值 | 容器身份维度 | kube-state-metrics |

### 3.1 `instance` 的取值

```text
主机      →  <host_resource_id>                       例: host-1
进程      →  <host_resource_id>:proc:<identity>       例: host-1:proc:/usr/sbin/nginx@1690000000
容器      →  <host_resource_id>:ctr:<container_id>    例: host-1:ctr:3f9a2b
agent 自身 →  <host_resource_id>（与主机指标同一值，用于关联 `system_host_info`）
```

- `identity` 是「可执行文件 + 启动时间」或等价的稳定标识；**不得**含 PID。PID 会被回收，同一个 PID 在不同时刻属于不同进程。
- 容器用容器 id，不用容器名：名字可复用，id 在一个容器生命周期内稳定。
- 主机用资源 id，不用主机名：主机名会改，资源 id 不变。

主机与 `agent` 通常一一对应，但仍保留 `instance`：agent 重新注册会变，主机不变。

**身份由 `instance` 承载，可读属性不进测量序列**：主机名 / IP / 系统 / 架构 / 内核只出现在一条
`system_host_info` 的 info 指标上（值恒为 1）。它们会变（改名、DHCP 换 IP、内核升级），平铺到
`system_cpu_seconds_total` 一类测量序列上会让历史在变化时断成两段；集中在 info 指标上，变化只替换
这一条序列。查询侧靠 `by (agent)` 或 `* on(agent) group_left(host_ip) system_host_info` 关联。

`host_ip` 的取值口径与日志链路同一份定义：**非回环 IPv4，按接口名排序取第一条**；取不到就不写
（不写空串、不补 `127.0.0.1`），多网卡机器也不会裂出多条 info 序列。
**全量网卡地址列表**仍由控制面注册表 `ip_addresses` 承载（形如 `en0 192.168.1.5/24`）；
采集时机、失败语义与样例帧见 §7.7。

### 3.1.1 跨仓契约：外部实体表如何对齐这条串

`instance` 不只是序列内部的分组键 —— **它是与外部实体表 join 的唯一键**。任何要「拿实体 + 查最新读数」
的消费方（当前是 `wist-atlas`）**必须**存下这条串本身，不能存自己的第二套编码。

| 项 | 值 |
|---|---|
| join 键 | `instance` 的 `process` 形态：`<host_resource_id>:proc:<identity>` |
| 生产侧 | agentd `stable_instance`（`src/telemetry/metrics/samples.rs`） |
| 消费侧 | atlas 需新增一列 `metric_instance`，值由 `{machine_id}:proc:{identity}` 拼出 |
| 为什么不能自己拼另一套 | 两套编码之间的差（例如多一个 `pid:42`）不会报错，只会让 join **永久为空** |

**现状差异（2026-11-21）**：atlas 的 `ProcessRuntimeState.external_ref` 是
`{machine}:pid:{pid}:{identity}`，与本节不一致。用它对 join 会一条也对不上，且不报错。
该差异由 `key-process-metrics.md` §12.3.1 跟踪，不在本仓修。

**纪律**：这条串一旦发布就是历史数据的分界线。要改就按 §0.1 当破坏性变更处理
（同一个版本窗口内切干净，不做双写），并**同步改所有存了它的实体表**。

### 3.2 label 准入规则

1. 主流有**同名同义** → 直接采用（`mountpoint` / `fstype` / `state` / `device` / `instance`）。
2. 主流有**同名异义** → 禁用（`resource` 在 kube-state-metrics 指 cpu/memory；`node` 指节点；`target` 是抓取目标概念）。
3. 主流无对应 → 可以自造，但必须同时满足：值域闭集、不与主流同名、不冗余。

### 3.3 规则

1. **唯一性**：同一批次内，`(name, agent, instance, 按需 label)` 必须唯一。重复即为缺陷。
2. **白名单**：label 键集合封闭；采集实现**不得**注入未登记的 label。未登记 label 必须被丢弃并记为自观测事件。
3. **禁止高基数**：时间戳、错误文本、命令行、动态路径、PID 数值**不得**作为 label。PID 只能作为指标值（`process_pid` / `container_pid`）。
4. **保留名**：`__name__` 为存储保留键，任何 label **不得**与之冲突；`job` 属采集编排层，本规范不使用。
5. `agent` 自观测指标（`agent_*`）使用**与主机指标相同的 `instance`**（host resource id）：它们描述 agent 进程自身，但挂在「哪台机器」上，才能与 `system_host_info` 关联出 `host_ip` 等身份；没有主机目标时回退到本机 host id。
6. 目标类指标的 `instance` **必须**是稳定身份：同一对象在连续批次、agent 重启前后取值一致。

### 3.4 选择类 label

用途：把「一组机器 / 一组对象」一次选出来，服务查询与告警的范围。与身份无关。

| 键 | 必需 | 语义 | 取值 |
|---|---|---|---|
| `app` | 可空 | 用途标识：软件名或基础设施职能 | 只在高置信度来源命中注册表时写入，否则留空 |
| `env` | 必须 | 环境 | 闭集：`prod` / `staging` / `dev` / `test` |
| `cluster` | 必须 | 部署单元；单机部署取该单元标识（可与机器名相同） | 不含环境与应用名 |
| `role` | 可选 | 部署期确定的**主**角色 | 词表见下 |
| `shard` | 场景 | 分片/池序号 | 短标识；仅分片系统 |
| `tier` | 场景 | 存储层 | `hot` / `warm` / `cold`；仅分层存储 |
| `region` / `zone` | 场景 | 机房 | 短标识 |

`role` 词表（**闭集**）：`arbiter` / `broker` / `config` / `control-plane` / `controller` / `coordinator` /
`data` / `ingest` / `keeper` / `learner` / `mongos` / `observer` / `pd` / `primary` / `proxy` / `replica` /
`sentinel` / `tidb` / `tikv` / `worker`。新增角色 = 改规范 + 改实现（见规则 6）。

规则：

1. **能由其他字段唯一推导的维度不设**：域已由名字首段承载，不再用 label 重复；`cluster` 在单机取值与机器名相同时仍是登记事实，不属于重复。
2. **跨域选择例外**：`app` 在 `<app>_*` 域指标上与名字首段重合，但它的作用是**跨域选择**（一次选出同一台机器的 `system_*`、`process_*`、`kafka_*`），名字做不到——因此保留，不属于冗余。
3. **取值来源**：`env` / `cluster` 由控制面下发并继承 agent；`app` 优先用控制面指定，缺失时按高置信度来源本地判定，判不出就**留空**。`app` 在主机指标上表示机器用途，在进程/容器指标上表示目标自身用途。
   - **可自动判定（白名单）**：systemd unit 名（含模板实例，如 `kafka@broker-1`）、容器名
     （k8s 下即 pod spec 的容器名）、k8s `app.kubernetes.io/name`、容器镜像名 —— 且必须先把值
     规范化并**命中注册表闭集**，否则视为判不出。
   - **为什么当前以「容器名」为主而不是「镜像名」**：镜像名要读运行时的私有元数据
     （docker `config.v2.json` / containerd content store），权限与格式随运行时和版本漂移；
     而容器名在 k8s 下来自 pod spec、由部署者显式命名，稳定性与可读性等价且零额外权限。
     镜像名保留为白名单来源之一，等有稳定的采集源再接入。
   - **不得用于填写**：可执行名、cmdline、监听端口、日志路径——这些只能作发现证据，不能作 label 取值。
   - **留空的写法**：不写该 label（不是空串、不是 `unknown`）；控制面可随时补登记并下发，写入后以控制面值为准。
   - **补登记的后果**：该机器的序列从补登记时点才开始带 `app`，历史不回填；按 `{app=…}` 查询在这之前为空，不带 `app` 的查询不受影响。
4. **禁止动态**：选举结果（leader/follower）、切换后的实际主从、版本、归属团队均**不得**进入选择类 label。动态角色用 one-hot 指标（§4.3），版本用 `*_info` 指标，归属放控制面注册表。
5. **单值限制**：一机多用途无法用选择类 label 表达；此时机器级选择不可用，改用进程/容器口径。
6. **每 app 登记允许键集**：`shard` 只允许出现在分片系统、`tier` 只允许出现在分层存储；未登记的键组合校验失败。`app` 缺失时**不得**写 `role` / `shard` / `tier`（无登记表可校验），只能带 `env` / `cluster` / `region` / `zone`。
   - `role` 的**词表**仍是闭集（规则 4 的上一行）：让一份策展文件引入任意词，等于让
     `{role=…}` 静默分裂（`broker` / `brokers` 各成一条线），所以新增角色走「改规范 + 改实现」，
     登记表只决定**某个 app 允许哪几个**已存在的词。
7. **数量上限**：一条序列上同时出现的选择类 label 不得超过 6 对。
8. **不使用 `job`**：Prometheus 里 `job` 标识抓取任务，推送模型没有对应物；用途与归属由 `app` / `cluster` 表达。
9. **校验归属**：agent 只校验“写出去的值合法”（键闭集、值文法、`env` 闭集、≤ 6 对）；`env` / `cluster` 是否齐全由控制面注册校验。
   - 理由：部署单元只有控制面知道，agent 本地拿机器名或路径猜一个 `cluster` 会让不同部署单元静默合流；缺失会在查询侧表现为 `{cluster=""}`，可见且可补。
10. **值的来源**：全部由控制面下发，agent 不写配置。来源优先级（手工 > 推断 > 部署默认）、接口、agent 缓存与手工刷新见 [`metrics-selection-labels.md`](./metrics-selection-labels.md)。

```toml
[metrics.labels]
app     = "kafka"
env     = "prod"
cluster = "orders"
role    = "broker"
```

```promql
# 一次选出该部署单元下的全部机器，每台一行：整机 CPU 利用率
1 - avg by (agent) (
  rate(system_cpu_seconds_total{app="kafka", env="prod", cluster="orders", mode="idle"}[5m])
)
```

### 3.5 键集合结论

- **必选 2**：`env` / `cluster`——任何机器都能给出，任何查询与告警都要先限定；缺失会让不同环境、不同部署单元静默混进同一聚合。
- **可空 1**：`app`——只在能准确判定时写入；未判定时留空，用 `{app=""}` 能显式查出来，比写 `unknown` 或猜一个安全。
- **按需 4**：`role` / `shard` / `tier` / `region` + `zone`——只登记部署期确定、数月不变的信息。
- **不进 label 的五类**：动态状态与选举结果（→ one-hot 指标）、版本（→ `*_info`）、归属（→ 控制面）、分片内副本序号（→ `instance`）、一机多用途（→ 进程/容器口径）。
- **判据**：可由其他字段唯一推导 → 不设；变更会断档 → 不入 label；非单值 → 用指标。
- **边界与治理**：主机口径只适用于专用机器；`env` / `cluster` 由控制面下发，`app` 允许在白名单来源上本地判定（规则 3），取值一律按 `app` 登记允许键集（§13）。

---

## 4. 值类型与数值表示

### 4.1 类型闭集

| 类型 | 语义 | 线上表示 |
|---|---|---|
| `gauge_i64` | 可上可下的整数 | JSON 整数 |
| `gauge_f64` | 可上可下的实数 | JSON 浮点 |
| `counter_i64` | 单调不减的累计量 | JSON 整数 |
| `counter_f64` | 单调不减的累计实数 | JSON 浮点 |

**`counter` 存的是累计量**（内核或进程启动以来的总量，如 CPU 秒、字节数），**不是**本周期内的增量。周期增量与比例一律由查询层的 `rate` / `increase` 派生，采集侧**不得**预先求差。理由：预求差把采集周期写死进数据（周期抖动、丢批、重放都会算错），而累计量的任意窗口都可重算，丢失批次也不丢信息。

**例外（与 `system_cpu_usage_ratio` 同类，见 §5.2 规则 6）**：`system_disk_{read,write}_iops` —— 采集端按固定 **60s** 窗口从 `system_disk_{reads,writes}_total` 求出的每秒操作数（只是给不写 PromQL 的调用方的便利值）。累计量仍是权威源，查询层仍可用 `rate(...[1m])` 重算，两者不得互相替代（单位见 §5.1）。

```promql
# 累计量 → 每个核的使用率（0–1），与采集周期无关
rate(system_cpu_seconds_total{agent="a-7f2", cpu="0", mode="user"}[5m])
```

**指标通道不承载字符串值**：状态、模式、枚举一律转为数值（一热 label，见 §4.3）或计数指标——存储只收数值，字符串会在链路上被静默丢弃。

### 4.2 数值规则

- 数字**不加引号**；整数不写成 `1.0`；**不得**输出 `NaN` / `±Inf`。
- 布尔量用 `0` / `1`。
- 解析失败**不得**降级为字符串：样本丢弃并记 `event=MetricValueInvalid`——混型会让下游无法稳定解析。
- `gauge_i64` 表达精确整数（字节、核数、PID）；超过 `2^53` 的量若用浮点会丢精度，必须用 `gauge_i64`。

### 4.3 枚举量

状态类量用**一热 label**，只发当前值：

```text
process_state{state="running"} 1
```

- 每个目标每条 `state` 只发当前状态的一条序列，值为 `1`；
- `state` 值域必须是注册表登记的闭集（进程：`running` / `sleeping` / `disk_sleep` / `stopped` / `zombie` / `dead` / `idle` / `unknown`）；
- 未识别的状态值映射为 `unknown`，**不得**新增未登记取值。
- **可叠加的角色**不用 `state` label（它只能表达单值），改为每个角色一条布尔指标：`es_node_role_is_master 1`、`kafka_node_role_is_controller 1`。理由：一个节点可以同时承担多个角色，`state` 单值会让其中一部分丢失。

理由：一热 label 让「某状态的目标数」可以直接用 `count by (state)` 得到，同时避免引入字符串样本。

---

## 5. 单位

### 5.1 单位闭集

| 单位 | 含义 | 名字后缀 | 约束 |
|---|---|---|---|
| `By` | 字节，基单位 | `_bytes` | 非负整数 |
| `s` | 秒，基单位 | `_seconds` | 非负 |
| `1` | 无量纲（计数、核数、版本号、负载） | 无 | 整数或实数 |
| `1`（比例） | 0–1 的比例 | `_ratio` | `0 ≤ v ≤ 1` |
| `1/s` | 每秒操作数（速率） | `_iops` | 非负；仅用于采集端已按固定窗口派生的便利值（§4.1） |

**禁止**作为存储单位：`KiBy` / `MiBy` / `%` / `ms` / `pages` / `state`。

### 5.2 规则

1. **只用基单位**：容量一律 `By`（采集侧完成 `KiB×1024`、页×页大小的换算），时长一律 `s`（展示层再换算 ms）；速率一律由查询层从累计量派生，唯一例外是已按固定窗口派生的 `_iops`（§4.1）。
2. **比例只用 0–1**：`0.9` 表示 90%，`percent` 只属于展示层——跨指标计算不需要随机 ÷100，也不会出现 0–1 与 0–100 混用。
3. **同名同单位**：同一指标名在所有平台、所有采集路径下只有一个单位。跨平台差异（页/字节、不同文件系统类型）必须在采集侧换算完毕。
4. **单位不进 label**：单位由名字后缀承载；样本**不得**携带 `unit` label——单位进入序列身份会让同名不同单位裂成两条序列，单位修正也会断档。
5. **单位与后缀双向校验**：注册表 `unit` 与名字后缀必须互相印证（§12 门禁）。
6. **ratio 必须声明分母**：任何 `*_ratio` 指标必须在注册表备注分母口径（整机容量 / 单核 / cgroup 配额）；同一物量的比例默认不落库，由查询层从累计量派生（窗口选择见 §9.1）。
   **唯一例外**：`system_cpu_usage_ratio` —— 采集端按固定 60s 窗口从 `system_cpu_seconds_total{mode="idle"}` 算好的整机使用率（分母 = 经过时间 × 核数，先算 idle 比例再取 `1 -`）。累计量仍是权威源，查询层仍可用 `rate()` 重算；比例只是给不写 PromQL 的调用方的便利值，两者不得互相替代（见 §10.1）。

```promql
# 整机 CPU 利用率：累计秒 → 比例，分母由核数隐含（avg 就是除以核数）
1 - avg by (agent) (rate(system_cpu_seconds_total{mode="idle"}[5m]))
```

---

## 6. 时间语义

| 时间点 | 定义 | 用途 |
|---|---|---|
| 采集完成时刻 | provider 本轮采集结束的时刻（UTC，毫秒精度） | **样本时间** |
| 帧 `ts` | 帧发出的时刻（RFC3339，UTC） | 传输元数据，排查延迟 |
| 信封 `seq` | 该 agent 全局单调递增序号 | 缺口检测、去重 |

规则：

1. **样本时间 = 采集完成时刻**。VM `timestamps`（epoch ms）与样本 `collected_at`（RFC3339）必须表示同一时刻、同一批次共用一个时间戳。
2. 帧 `ts` **不得**被当作样本时间；消费方对齐曲线时只用样本时间。
3. 重发/补发（若启用）**必须**沿用原采集时刻，**不得**用重发时刻。
4. 去重键是 `(agent, seq)`；批次内序号**不得**作为去重键（进程重启后归零）。
5. 同一 agent 的 `seq` 必须单调递增、不得回退；到达顺序不做要求。
6. 时钟不可信时以 agent 本地时钟为准，接受偏差；消费方按样本时间排序，不按到达顺序。
7. **样本时间是点采样**（采集完成时刻），不承诺对齐整分，也不是 60s 窗口的结束时刻。
   消费方做分钟级聚合时自行定义桶标记（区间起点 vs 区间终点），但与对照源显示时必须统一一种
   约定；采集侧不得把样本时间整体前移/后移到桶边界（会产生未来时间戳或篡改 `rate()` 语义）。
   主机采集周期 3s、上送周期由 `MetricInterval` 决定，不对齐整分钟。

理由：把发送时刻当样本时间会在网络抖动、重连、补发时把曲线整体右移，而这恰好发生在最需要看清趋势的故障窗口。

---

## 7. 采集语义

### 7.1 作用域

- **主机级指标**：每 agent 每批次**只发一次**，`instance` 指向该 agent 的主机资源。
- **目标级指标**：每个目标一组，`instance` 指向该目标。
- 主机级指标**不得**按目标数量复制：复制会产生数值相同、身份不同的多条序列，既浪费存储又会让「按 instance 去重」的查询失真。

### 7.2 基数与选样

1. 每批次每个采集域的目标采样上限必须显式登记在 capability 的 `limits` 中（`max_targets_per_domain`），不得是隐含常量。
2. 超出上限的目标**必须**计入 `agent_collect_targets{target_kind,outcome="dropped"}`，不得静默丢弃。
3. 选样规则必须**确定性**：按 `instance` 字典序；**不得**依赖遍历顺序或哈希顺序。
4. 上限值以「目标数 × 每目标序列数」后的总序列数不超过单 agent 预算为准，预算随容量测试更新。

理由：静默截断无法从数据侧发现（「一千个进程、图里只有三个」），确定性选样保证跨批次可比。

### 7.3 失败与部分成功

| outcome | 含义 | 是否发样本 |
|---|---|---|
| `succeeded` | 目标全部字段采集成功 | 发 |
| `partial` | 目标部分字段采集成功 | 只发成功字段 |
| `failed` | 目标无可信读数 | **不发** |
| `dropped` | 超出采样上限、本批次未保留样本 | 不发 |

- 失败目标**不得**发送任何样本，也**不得**用 0、上次值或默认值填充。
- 目标级记账 `agent_collect_targets{target_kind,outcome}` 的 `outcome` 只取 `succeeded` / `failed` / `dropped`；
  `partial` 目标已经产出了可用字段，计入 `succeeded`，不单独立账（否则三项之和会超过目标数）。
- 批次级状态 `status` 取最差：有任一 `failed` 即 `partial`；全部 `failed` 即 `failed`。

理由：旧值与新鲜值无法区分，会把故障伪装成正常；缺失本身可识别，补 0 则会伪造 0 读数。

### 7.4 平台归一

| 量 | 归一输出 | 采集侧必须完成 |
|---|---|---|
| 进程/容器内存 | `*_memory_rss_bytes`（`By`） | 页数 × 页大小；`ps -o rss` 的 KiB × 1024 |
| 进程状态 | `*_state{state}` 一热 | 状态字符 → 闭集枚举 |
| 主机容量 | `system_filesystem_*{mountpoint,fstype}` | 只保留本地真实文件系统；虚拟/网络/临时挂载排除；**容器 / K8s 内部挂载**（`/var/lib/kubelet/**`、`/var/lib/containerd/**`、`/var/lib/docker/**`、`/var/lib/containers/**`、`/var/lib/rancher/**`、`/var/snap/microk8s/**`）也排除（恰好挂在这些目录本身的数据盘仍保留）；Windows 只枚举 `DRIVE_FIXED` 固定卷（`C:\` 等），网络盘/光驱/可移动盘不进入 |
| 磁盘角色 | `system_disk_*{disk_role}` | 根文件系统 = `system`；其余本地块设备汇总 = `data`，同一设备的多挂载点只计一次 |
| 块设备 I/O | `system_disk_{read,written}_bytes_total{device}` | Linux 读 `/proc/diskstats` 并过滤分区；macOS 的 IOKit 计数挂在整盘上，APFS 多卷共享同一组计数，必须按整盘 bsd 名去重后取一次（逐卷相加会按卷数放大）；Windows 按固定卷反查 `PhysicalDriveN` 读 `IOCTL_DISK_PERFORMANCE`，按物理盘去重 |
| 网卡累计计数 | `system_network_nic_{receive,transmit}_*_total{device}` | Windows 读 `GetIfTable2` / `MIB_IF_ROW2`，按接口 GUID（不可得时名称）拆序列；只收上线、硬件且非过滤接口（`HardwareInterface` / 非 `FilterInterface`）、非 loopback/隧道/PPP、非虚拟适配器；与 `internet_*` / `interface_*` 流口径隔离 |
| 主机主 IP | `system_host_info{host_ip}` | 只取**非回环 IPv4**：排除 IPv6 / 回环 / IPv4 自分配（`169.254/16`），剥掉 `/prefix`，按接口名排序取第一条（§7.7） |
| 可用量 | `*_available_bytes` | 必须夹取到 `[0, total]` |

- `available` 必须满足 `available ≤ total`；违反时夹取并记一次自观测事件。
- 文件系统挂载点过滤规则属于采集实现，但**不得**改变指标语义（同一 `mountpoint` 在不同平台含义一致）。

### 7.5 覆盖完整性

每个采集域（`system` / `process` / `container` / `agent`）产出的 `fact_key` 必须三选一，并在注册表或 ignore 表登记：

1. 映射成指标；
2. 明确忽略（ignore 表必须写理由，如 `process.executable.name`：身份信息，属发现域而非指标域）；
3. 从采集侧删除。

未登记的 fact **不得**上送，且首次出现时**必须**记一条自观测事件（`event=MetricFactUnmapped`）。

理由：不登记就无法区分「这个量不重要」与「忘了加注册表」，后者会让新采集能力永远不可见。

### 7.6 触发与周期

- 采集与上送的周期由工作授权的 `MetricInterval` 决定；没有指标工作即不采集、不上送。
- 每批次产出一份采集快照，上送内容由该快照规范化得到。
- 无有效样本时**整批跳过**，不发空帧。
- 目标视图缺失时**可以**沿用上一次缓存的采集快照，但必须让该批次在自观测中可见（`used_cached_snapshot=true`）。

### 7.7 主机身份（`system_host_info`）

`host_name` / `host_ip` / `os` / `arch` / `kernel` 是「这是哪台机器」的可读属性，统一走一条 info 指标，
**不进测量序列**（理由见 §3.1、D18）。

**采集源**：本机网卡枚举（`getifaddrs`）+ 系统主机名 / OS / 架构 / 内核版本。不读网关下发配置，
不使用发现快照里的过期值。

**产出与周期**：

- 每批主机指标**只发一条** `system_host_info`（值恒为 `1`），与同批测量样本共用同一个 `collected_at`；
- 它没有独立周期：周期 = `MetricInterval`（§7.6）。没有指标授权就没有这条序列；
- 主机级事实只挂在该批第一个主机目标上（§7.1），**不得**按目标复制。

**`host_ip` 取值规则**（唯一实现：agentd `primary_host_ip`）：

1. 枚举本机地址，排除 IPv6、回环、IPv4 自分配（`169.254/16`）；
2. 只保留 IPv4，并剥掉 `/prefix`；
3. 按接口名字典序排序（同名接口再按地址排序）；
4. 取第一条；
5. 没有可用地址 → **不写** `host_ip`（不写空串、不补回环、不沿用上批值）。

**为什么只取一个 IP**：多网卡若按地址拆成多条 info 序列，`count by (host_ip)` 之类的查询会把一台
机器数成多台；全量地址列表属于注册表（`ip_addresses`）而不是指标。

**变化与缺失语义**：IP / 主机名 / 内核版本变化**只影响这条 info 序列**，测量序列身份不变；info
序列自身会因 label 变化而断成两条 —— 这是 info 指标的预期行为（§3.1）。拿不到就不写，不补 `0`、
不沿用旧值（§7.3）。

样例帧：

```text
{"schema":"v1","agent":"agent-1","ts":"2026-01-01T00:00:00Z","seq":42} METRICS: {"metric":{"__name__":"system_host_info","agent":"agent-1","instance":"host-1","host_name":"web-01","host_ip":"10.0.0.5","os":"linux","arch":"x86_64","kernel":"6.8.0"},"values":[1],"timestamps":[1767225600000]}
```

---

## 8. 传输与投递

### 8.1 帧格式

```text
{"schema":"v1","agent":"<agent_id>","ts":"<RFC3339>","seq":<n>} METRICS: {"metric":{"__name__":"system_filesystem_usage_ratio","agent":"<agent_id>","instance":"host-1","mountpoint":"/data","fstype":"xfs"},"values":[0.88],"timestamps":[1767225600000]}
```

- **一条样本一帧**；`metric.__name__` 是指标名，其余字段是 label。
- `values` / `timestamps` 为数组是存储协议要求，长度恒为 1。
- 分帧与日志帧同规则：TCP 上送固定 `len`（`{字节长度} {帧内容}`），接收端按长度校验；凑不齐长度的尾巴直接丢弃，不会变成半条记录。
- 指标帧与日志帧共用同一连接与同一 agent 级全局 `seq`；取号后先持久化高水位再发送，保证跨重启不回退。

### 8.2 投递保证

- **至多一次**：指标不进入持久化补偿队列。发送失败时该批次丢弃，下个周期重新采集。
- 失败**必须**计入 `agent_uplink_metrics_failed_total`（`counter_i64`，每轮**中断** +1）。
  同一轮中断里的退避重试不重复计数：一次网关 / 数据面重启会让我们每 15s 重试一次，
  按批次计数会把一次中断放大成十几条，查询侧（网关总览）根本分不清“一次重启”与“持续故障”。
  成功上送一次即关闭当前轮次，下次失败重新 +1。
  该计数器不持久化：进程重启后从 0 开始，查询侧按 Prometheus 重置语义（`rate` / `increase`）处理。
- 消费方**必须**容忍时间缺口，不得把「缺一批」当作故障。

理由：指标可重采，重传预算应留给不可重采的信号；前提是失败可观测。

### 8.3 本地落盘（若启用）

本地落盘文件**必须**与线格式同构（同样的 `metric` / `values` / `timestamps` 结构，同样的 label 集合）。**不得**存在第二套字段定义。

理由：两套格式必然漂移；同构后本地文件可直接用于离线回放与线上核对。

---

## 9. 消费约定

1. **按精确名查询**：`system_memory_available_bytes{agent="..."}`；不得依赖正则匹配名字。
2. **不依赖 label 顺序**，不依赖同一批次样本在时间上完全对齐。
3. **缺失即缺失**：图表与告警**不得**补 0 或前向填充。
4. **比例换算属于展示层**：`*_ratio × 100` 得到百分比；存储层不做 0–100 转换。
5. **单位不在 label 中**，查询方从名字后缀判定单位。
6. **身份过滤用 `instance`**；PID 不进 label，需要 PID 时读 `process_pid` / `container_pid`。
7. 新增消费方**必须**只使用 §10 注册表内的名字与 label。
8. **按机器看趋势用 `by (agent)`**；按用途/环境/部署单元圈定范围用 `app` / `env` / `cluster`；不得用正则匹配 `agent`。`app` 可能缺失（未判定）：未分类机器用 `{app=""}` 统计，总量类查询不要加 `app` 过滤，否则未分类机器会被静默排除。
9. 选择类 label 的值变更会断开历史，看板**不得**把它当可变维度（如按归属团队过滤）；归属类信息从控制面注册表 join。
10. **主机可读身份用 `system_host_info` join**：`host_ip` / `host_name` 只在 info 序列上，消费方按
    `* on(agent) group_left(host_ip) last_over_time(system_host_info[2m])` 关联；**不得**假设测量序列自带 IP。
    join 窗口 ≥ 4×采集间隔（§9.1）；info 缺失时查询结果退化为「无 host_ip」，不得回填旧值。

### 9.1 派生量与查询窗口

累计量（`counter`）的派生值全部在查询层算，公式只由**样本时间戳**决定，与采集间隔无关：

```text
单核口径  ρ₁ = ΔC / ΔT          // 单位「核」，多线程可 > 1
整机口径  ρN = ρ₁ / N           // 0–1，N 取 agent_cpu_cores 或主机核数
查询形式  ρ₁ = rate(<name>[W])  // W 为窗口，不是采集间隔
```

**窗口必须 ≥ 4 × 采集间隔**（Prometheus 对 `rate()` 的建议；低于 2× 会直接算不出值）：

| 采集间隔 | `[30s]` 内的点数 | 最小窗口（4×） | 建议窗口 |
|---|---|---|---|
| 15s | 2（不满足 4×，丢一批就空） | 60s | 1m–2m |
| 5s | 6 | 20s | 30s–1m |
| 60s | 0–1（**失效**） | 4m | 5m–10m |

例：`rate(process_cpu_seconds_total{instance="…"}[30s])` 在 15s 采集下只有两个点，应当写成 `[2m]`；采集改为 5s 后同一个 `[30s]` 自然变成 6 个点，公式与看板都无需修改。

连带规则：

1. **采集间隔变更只影响分辨率**，不影响派生公式与历史可比性——这是存 `counter` 而非存比例的直接收益。
2. **告警的 `rate` 窗口与 `for` 时长必须一起复核**：间隔变短后同样时长内的点数变多，噪声更容易触发。
3. **不得因为间隔变短改用 `irate`**：它只吃最后两个点（等于一个采集间隔的窗口），只适合排障瞬时观察，不适合告警与趋势。
4. **计数器粒度给窗口定下限**：`/proc` 的 jiffies 为 10ms，5s 窗口有 500 个 tick（误差 0.2%），1s 窗口只剩 100 个 tick，量化误差开始可见。
5. **本地计算的短窗口不能小于采集间隔**：本地 ρ₁ 用实测 `ΔT` 作分母，但 `ΔT ≥ 采集间隔`；要 3s 占用率就必须 ≤ 3s 采样，与查询层窗口无关。

---

## 10. 指标注册表

> 注册表是 `(采集域, fact_key) → (name, type, unit, labels)` 的唯一映射。`semconv_ref` 仅供理解与未来导出，不影响线名。
>
> 面向运维的「当前采了什么、多久采一次、什么条件下不出值」见 [`metrics-inventory.md`](./metrics-inventory.md)；
> 两处冲突时以本节（及 `wist-metrics::METRIC_SPECS`）为准。
>
> 四条登记规则：
>
> 1. **fact 值必须已处于注册表声明的单位**：KiB→By、页×页大小、0–100→0–1 的换算在采集侧完成，注册表不做数值变换。
> 2. **常量 label**（如 `disk_role=system`）由规范化层写入；**动态 label**（如 `mountpoint`）取自采集事实。
> 3. **枚举类 fact**（如 `process.state`）的取值写入 `state` label，样本值恒为 `1`（§4.3）。
> 4. **选择类 label**（§3.4）由代理层统一附加到该 agent 的全部序列，注册表不逐行声明；主机指标的 `app` 为机器用途，进程/容器指标的 `app` 为目标用途（`app` 可空，见 §3.4）。

### 10.1 主机（域 `system`）

| fact_key | 指标名 | 类型 | 单位 | 常量 label | 动态 label | semconv_ref |
|---|---|---|---|---|---|---|
| `host.loadavg.1m` | `system_load_average_1m` | gauge_f64 | 1 | — | — | `system.cpu.load_average.1m` |
| `host.loadavg.5m` | `system_load_average_5m` | gauge_f64 | 1 | — | — | `system.cpu.load_average.5m` |
| `host.loadavg.15m` | `system_load_average_15m` | gauge_f64 | 1 | — | — | `system.cpu.load_average.15m` |
| `host.uptime.seconds` | `system_uptime_seconds` | gauge_f64 | s | — | — | `system.uptime` |
| `host.cpu.seconds` | `system_cpu_seconds_total` | counter_f64 | s | — | `cpu`,`mode` | `system.cpu.time` |
| `host.cpu.usage_ratio` | `system_cpu_usage_ratio` | gauge_f64 | 1 | — | — | `system.cpu.utilization` |
| `host.memory.total_bytes` | `system_memory_total_bytes` | gauge_i64 | By | — | — | `system.memory.limit` |
| `host.memory.available_bytes` | `system_memory_available_bytes` | gauge_i64 | By | — | — | `system.memory.usage`（state=free，近似） |
| `host.memory.usage_ratio` | `system_memory_usage_ratio` | gauge_f64 | 1 | — | — | `system.memory.utilization` |
| `host.memory.swap_total_bytes` | `system_memory_swap_total_bytes` | gauge_i64 | By | — | — | `system.paging.limit` |
| `host.memory.swap_free_bytes` | `system_memory_swap_free_bytes` | gauge_i64 | By | — | — | `system.paging.usage`（state=free，近似） |
| `host.disk.system.usage_ratio` | `system_disk_usage_ratio` | gauge_f64 | 1 | `disk_role=system` | — | — |
| `host.disk.system.total_bytes` | `system_disk_total_bytes` | gauge_i64 | By | `disk_role=system` | — | — |
| `host.disk.system.available_bytes` | `system_disk_available_bytes` | gauge_i64 | By | `disk_role=system` | — | — |
| `host.disk.data.usage_ratio` | `system_disk_usage_ratio` | gauge_f64 | 1 | `disk_role=data` | — | — |
| `host.disk.data.total_bytes` | `system_disk_total_bytes` | gauge_i64 | By | `disk_role=data` | — | — |
| `host.disk.data.available_bytes` | `system_disk_available_bytes` | gauge_i64 | By | `disk_role=data` | — | — |
| `host.disk.data.mounts` | `system_disk_mounts` | gauge_i64 | 1 | `disk_role=data` | — | — |
| `host.disk.read_bytes` | `system_disk_read_bytes_total` | counter_i64 | By | — | `device` | `system.disk.io`（direction=read） |
| `host.disk.written_bytes` | `system_disk_written_bytes_total` | counter_i64 | By | — | `device` | `system.disk.io`（direction=write） |
| `host.disk.reads` | `system_disk_reads_total` | counter_i64 | 1 | — | `device` | `system.disk.operations`（direction=read） |
| `host.disk.writes` | `system_disk_writes_total` | counter_i64 | 1 | — | `device` | `system.disk.operations`（direction=write） |
| `host.disk.io_time_seconds` | `system_disk_io_time_seconds_total` | counter_f64 | s | — | `device` | `system.disk.io_time` |
| `host.disk.read_iops` | `system_disk_read_iops` | gauge_f64 | 1/s | — | `device` | `system.disk.operations` |
| `host.disk.write_iops` | `system_disk_write_iops` | gauge_f64 | 1/s | — | `device` | `system.disk.operations` |
| `host.filesystem.usage_ratio` | `system_filesystem_usage_ratio` | gauge_f64 | 1 | — | `mountpoint`,`fstype` | `system.filesystem.utilization` |
| `host.filesystem.total_bytes` | `system_filesystem_total_bytes` | gauge_i64 | By | — | `mountpoint`,`fstype` | — |
| `host.filesystem.available_bytes` | `system_filesystem_available_bytes` | gauge_i64 | By | — | `mountpoint`,`fstype` | `system.filesystem.usage`（state=free，近似） |
| `host.filesystem.inodes` | `system_filesystem_inodes` | gauge_i64 | 1 | — | `mountpoint`,`fstype` | — |
| `host.filesystem.inodes_free` | `system_filesystem_inodes_free` | gauge_i64 | 1 | — | `mountpoint`,`fstype` | — |
| `host.filesystem.info` | `system_filesystem_info` | gauge_i64 | 1 | — | `mountpoint`,`fstype`,`device`,`disk_kind` | — |
| `host.net.internet_receive_bytes` | `system_network_internet_receive_bytes_total` | counter_i64 | By | — | `device` | `system.network.io`（direction=receive） |
| `host.net.internet_transmit_bytes` | `system_network_internet_transmit_bytes_total` | counter_i64 | By | — | `device` | `system.network.io`（direction=transmit） |
| `host.net.interface_receive_bytes` | `system_network_interface_receive_bytes_total` | counter_i64 | By | — | `device` | `system.network.io`（direction=receive） |
| `host.net.interface_transmit_bytes` | `system_network_interface_transmit_bytes_total` | counter_i64 | By | — | `device` | `system.network.io`（direction=transmit） |
| `host.net.nic.receive_bytes` | `system_network_nic_receive_bytes_total` | counter_i64 | By | — | `device` | `system.network.io`（direction=receive） |
| `host.net.nic.transmit_bytes` | `system_network_nic_transmit_bytes_total` | counter_i64 | By | — | `device` | `system.network.io`（direction=transmit） |
| `host.net.nic.receive_packets` | `system_network_nic_receive_packets_total` | counter_i64 | 1 | — | `device` | `system.network.packets`（direction=receive） |
| `host.net.nic.transmit_packets` | `system_network_nic_transmit_packets_total` | counter_i64 | 1 | — | `device` | `system.network.packets`（direction=transmit） |
| `host.net.nic.receive_errors` | `system_network_nic_receive_errors_total` | counter_i64 | 1 | — | `device` | `system.network.errors`（direction=receive） |
| `host.net.nic.transmit_errors` | `system_network_nic_transmit_errors_total` | counter_i64 | 1 | — | `device` | `system.network.errors`（direction=transmit） |
| `host.net.nic.receive_discards` | `system_network_nic_receive_discards_total` | counter_i64 | 1 | — | `device` | `system.network.dropped`（direction=receive） |
| `host.net.nic.transmit_discards` | `system_network_nic_transmit_discards_total` | counter_i64 | 1 | — | `device` | `system.network.dropped`（direction=transmit） |
| `host.info` | `system_host_info` | gauge_i64 | 1 | — | `host_name`,`host_ip`,`os`,`arch`,`kernel` | `host.name` / `host.ip` |

- `system_cpu_usage_ratio` 不带 `cpu` / `mode`：核维度已在窗口内取平均，留下任一维度都会让「整机一个值」裂成多条序列。
- `internet_*` 与 `interface_*` 两族**不是**可相加的分解项：同一张卡两面都授权时同一批字节两族各计一次
  （见 [`host-flow-data-spec.md`](./host-flow-data-spec.md) §8.5）。做总量请用 `interface_*`（它不做地址过滤）。
- `system_network_nic_*` 是 Windows `GetIfTable2` 的 NIC 自开机累计计数（字节/包/错误/丢弃），
  **不是** `internet_*` 的公网流口径，也不是 `interface_*` 的 eBPF 全流量口径；三者不能相加或互相替代。
- `disk_role=system` 的磁盘序列**必须**存在；`disk_role=data` 仅在存在数据盘时出现。
- `system_disk_*{disk_role}` 是角色汇总，`system_filesystem_*{mountpoint}` 是逐挂载点明细；两者对同一角色必须一致。
- Windows 上角色汇总与逐卷明细使用同一份固定卷枚举（`DRIVE_FIXED`）：`host.disk.system/data` 是角色汇总，`host.filesystem.*` 是逐卷明细；不是两套口径，也不重复采集网络盘/光驱/可移动盘。
- **CPU**：核数不上报，由 `count by (agent) (system_cpu_seconds_total{mode="idle"})` 派生。
  `system_cpu_usage_ratio` 由采集端按 **60s 窗口**从 `mode="idle"` 派生：
  `usage = 1 - idle 增量 / (经过时间 × 核数)`，取值夹在 0–1。首轮、计数器回退（重启/热插拔）、
  核数变化时**不出值**（不伪造 0）；窗口内不足以形成两个点时同样不出。累计量仍是权威源，
  查询层需要更长/更短窗口时仍用 `rate()` 重算（§5.2 规则 6）。
  业务归属（`tenant_id`）**不由 agentd 写入**：下游按业务单元附加，不改变本指标的口径。
  口径注意：`1 - idle 占比` 把 `iowait` / `steal` / `irq` / `softirq` 都计为非 idle；
  若对照源（云监控）不含 `iowait`，比较时请用 `1 - (rate(idle)+rate(iowait)) / 总核时间`，
  低负载下 ~1% 的固定差可先看 `agent_cpu_ratio` 与各 mode 分量确认来源。
- **内存**：`system_memory_usage_ratio` 与 `available` 同批采集，保证互不矛盾；swap 只报总量与剩余，使用率在查询层算。
- **磁盘**：容量（total / available / usage）按挂载点表达，供 `mountpoint` 下钻；`device` 维度只承载 I/O 计数，不重复报容量；`disk_role` 保留为角色汇总的快速视图。
  IOPS 是上述累计计数的固定窗口便利值（§4.1）：Linux 从 `/proc/diskstats` 的读写操作数派生；macOS 拿不到操作数，**不出** IOPS。累计量始终可用 `rate()` 重算。
  `disk_role=data` 只汇总宿主盘，**不包含**容器 / K8s 内部挂载（kubelet CSI globalmount、pod 卷、运行时快照目录）—— 它们随 Pod / 卷增长、由存储系统管理，混进来会让网络存储被算成数据盘，一个卷满载还会触发主机盘告警。
  `system_disk_io_time_seconds_total` 在 Linux 取自 `/proc/diskstats` 第 13 列 `io_ticks`（ms）÷ 1000，**不是**第 14 列 weighted time_in_queue；后者与 sector 均按 `/proc/diskstats` 官方字段定义解析。该值由内核统计，采集侧不做补偿：空闲主机仍高应直接比对主机 `/proc/diskstats`。Windows 没有 `io_ticks` 直接等价字段，取 `IOCTL_DISK_PERFORMANCE` 的 `(ReadTime + WriteTime) / 10_000_000` 秒（100ns 单位），属于“读写耗时之和”口径，不是 Linux `io_ticks` 的改名；设备 label 为 `PhysicalDriveN`。
- **inodes**：使用率在查询层派生 `1 - inodes_free / inodes`；inode 总数命名为 `system_filesystem_inodes`（**不带** `_total`，避免与计数器后缀混淆）。
- **文件系统身份**：`system_filesystem_info{mountpoint,fstype,device,disk_kind}` 是一条 1 值序列，回答「这个挂载点是哪块盘、什么介质」。容量 / inode 测量序列**不**带 `device` / `disk_kind`（加 label 会断历史，且与 I/O 的整盘 `device` 粒度不同）；读取侧用 `* on(mountpoint) group_left(device, disk_kind) system_filesystem_info` 关联。`disk_kind ∈ {ssd,hdd,unknown}`：只判旋转介质（Linux `/sys/block/*/queue/rotational`；macOS 由 IOKit 判定），判不出就是 `unknown`，不猜。容器 / K8s 内部挂载（`/var/lib/kubelet/**` 等）**不采集**（§7.4）。
- **网络**：只统计「**一端是公网**」的流量（与流采集的 `FlowScope::Internet` 同一口径，东西向不采）；按 `device`（**被观测网卡**：默认路由出口，多默认路由/ECMP 会有多张；首版不观测 vlan 子接口，记在父接口上；bond 记 bond 本身；不是主机全部网卡）拆序列，多网卡合计用 `sum by (agent)`。方向相对被观测网卡：`receive` = 进入，`transmit` = 离开。数据源是 BPF 按 `(60s 窗口, 网卡, 方向, 面)` 独立累计的 L3 字节（Σ `skb->len`，**L3 字节、不含 L2**，也不是线缆字节），**不经过五元组 LRU 聚合表/FLOW 记录**，因此高连接数主机上五元组表淘汰、FLOW 批量上限都不会让带宽指标偏低；字节累计覆盖所有正常 IP 报文（含 GRE / ESP；链路本地/组播与 ICMPv6 ND/MLD 等噪声仍排除），窗口仍等 `FLUSH_LAG_WINDOWS = 2` 个窗口 settle 后才导出 —— 指标最多滞后约 2 分钟，查询用 `rate(...[5m])`（§9.1）。云侧 EIP/CLB 网段隐藏了公网地址（主机看到的都是内网地址）时，按地址口径这些流量会被判为东西向而不计入；网关/多网卡主机需要这类口径请授权 `InterfaceFlow:iface:<name>` 并读 `interface_*`。流采集没运行（无授权 / 内核不支持 / 权限不足）或还没有 settled 窗口时**没有序列**（不补 0）；**采集停止后也不再重发冻结值**（否则 `rate()` 会把「没在采」读成「0 带宽」）；网卡被热插拔后旧网卡的序列同样停止；进程重启计数器归零。**流记录**仍只认 **TCP / UDP / ICMP / ICMPv6**；带宽指标计入其它 IP 协议，所以与 FLOW 记录求和只在无淘汰、无协议差额时对得上。生产口径固定为 `internet`；将来若开放 `FlowScope` 下发（`all` 含东西向），指标必须随 scope 改名或新增 `scope` label，**不得**在 `internet` 名下混入东西向流量。

  **与流记录的对账口径**：两者同一次 BPF 解析、同一套范围/方向/字节口径，但指标走独立的
  `(窗口, 网卡, 方向, 面)` 字节计数表，不依赖五元组表淘汰与记录投递成功。因此：
  - 一般情况下同一窗口内，某 `(device, direction)` 的指标增量 ≈ 该窗口 FLOW 记录按
    `device`/`direction` 求和；差额来自指标计入而记录不产出的部分（GRE/ESP 等协议、
    五元组 LRU 淘汰/推迟、记录上送丢失）；
  - 指标是**累计量**且样本时间在窗口之后，不能用单点值与某一窗口的记录逐条对齐；
    对账要按区间 `increase()` / 求和来比；
  - 指标帧上送失败只丢**一个采样点**（下一次快照仍带累计值，`rate()` 自动补上）；
    FLOW 记录是至多一次，上送失败即永久丢；
  - **暂停 / 停机边界**：`stop()` 会把在途窗口强制 flush 并计入累计，但 `collecting = false`
    之后**不再导出**；恢复后计数器接续累加，跨空窗会出现一次跳变。那一窗的 FLOW 记录
    照常发出（`partial = paused | shutdown`），所以暂停点上的「记录有、指标没导出」是预期行为。
- **`system_host_info`**：一条 1 值序列回答「这是哪台机器」。只承载会随环境变化的可读属性，
  **不参与测量序列身份**；`agent` 与 `instance` 仍是唯一的身份位。`host_ip` 单值（多网卡取主 IP），
  全量地址列表由控制面注册表承载。取值规则、周期与样例帧见 §7.7。

### 10.2 进程（域 `process`）

| fact_key | 指标名 | 类型 | 单位 | 常量 label | 动态 label | semconv_ref |
|---|---|---|---|---|---|---|
| `process.memory.rss_bytes` | `process_memory_rss_bytes` | gauge_i64 | By | — | — | `process.memory.usage` |
| `process.cpu.seconds` | `process_cpu_seconds_total` | counter_f64 | s | — | — | `process.cpu.time` |
| `process.state` | `process_state` | gauge_i64 | 1 | — | `state` | — |
| `process.pid` | `process_pid` | gauge_i64 | 1 | — | — | — |

### 10.3 容器（域 `container`）

| fact_key | 指标名 | 类型 | 单位 | 常量 label | 动态 label | semconv_ref |
|---|---|---|---|---|---|---|
| `process.memory.rss_bytes` | `container_memory_rss_bytes` | gauge_i64 | By | — | — | `container.memory.usage` |
| `process.cpu.seconds` | `container_cpu_seconds_total` | counter_f64 | s | — | — | `container.cpu.time` |
| `process.state` | `container_state` | gauge_i64 | 1 | — | `state` | — |
| `container.pid` | `container_pid` | gauge_i64 | 1 | — | — | — |

### 10.4 agent 自观测（域 `agent`，无 fact_key，由 agent 运行时直接产出）

| 指标名 | 类型 | 单位 | 动态 label | 语义 |
|---|---|---|---|---|
| `agent_memory_bytes` | gauge_i64 | By | — | agent 进程自身内存占用；口径跟随平台工具：macOS = `phys_footprint`（`top` 的 `MEM` 列 / 活动监视器），Linux = `VmRSS`（`top` 的 `RES`） |
| `agent_cpu_ratio` | gauge_f64 | 1 | — | 单核口径（1.0 = 占满一个核；分母声明）；窗口 = 相邻两批的间隔 |
| `agent_cpu_cores` | gauge_i64 | 1 | — | 逻辑核数，用于把单核口径换算成整机占比 |
| `agent_admin_latency_seconds` | gauge_f64 | s | — | 最近一次成功的管理面交互耗时 |
| `agent_discovery_policy_version` | gauge_i64 | 1 | — | 已生效的发现策略版本 |
| `agent_collect_targets` | gauge_i64 | 1 | `target_kind`,`outcome` | 本批次各结果的目标计数；`target_kind` ∈ {`host`,`process`,`container`}，`outcome` ∈ {`succeeded`,`failed`,`dropped`} |
| `agent_uplink_metrics_failed_total` | counter_i64 | 1 | — | 指标上送失败累计次数（每轮中断 +1） |
| `agent_uplink_dropped_samples_total` | counter_i64 | 1 | — | 指标帧失败时没送出去的采样条数（与「中断轮次」分开计） |
| `agent_flow_uplink_dropped_records_total` | counter_i64 | 1 | — | FLOW 记录**最终丢弃**的条数（= 溢出 + 过期 + 无法重发；重发救回的不算） |
| `agent_flow_kernel_dropped_packets_total` | counter_i64 | 1 | — | 内核侧丢弃的包数（BPF `drops`：噪声地址 / 不支持协议 / 聚合表更新失败） |
| `agent_flow_records_collected_total` | counter_i64 | 1 | — | 采集到的 FLOW 记录条数（**重发不入账**） |
| `agent_flow_records_sent_total` | counter_i64 | 1 | — | 送达的 FLOW 记录条数（含重发成功） |
| `agent_flow_pending_records` | gauge_i64 | 1 | — | 待发队列里的记录条数（状态量，0 也发） |
| `agent_flow_pending_bytes` | gauge_i64 | 1 | — | 待发队列占用的字节数 |
| `agent_flow_pending_oldest_age_seconds` | gauge_i64 | s | — | 待发队列里最老一条的年龄 |
| `agent_flow_uplink_retried_records_total` | counter_i64 | 1 | — | 重发救回的记录条数（只用于观测，不进采集量） |
| `agent_flow_overflow_dropped_records_total` | counter_i64 | 1 | — | 队列达上限而丢掉**最旧**记录的条数 |
| `agent_flow_expired_dropped_records_total` | counter_i64 | 1 | — | 超存活时间（或主动放弃）丢弃的条数 |
| `agent_flow_unretryable_dropped_records_total` | counter_i64 | 1 | — | 写了一半等无法安全重发而丢弃的条数 |

规则：

1. **拿不到就不发**：字段无值时不写该序列，**不补 0**。只有 `*_total` 计数器是真实计数器，0 也发（0 是有意义的历史值）。
2. **窗口声明**：`agent_cpu_ratio` 是单核口径，窗口取**相邻两次样本的间隔**；首轮没有基线不发。换算整机占比 = `agent_cpu_ratio / agent_cpu_cores`，换算在查询侧做。
3. **计数器重置**：`*_total` 在进程重启后从 0 开始，不做持久化；查询用 `rate` / `increase`，不直接对原始值做差。
4. **`instance` 与主机指标一致**（host resource id）：自观测与 `agent_collect_targets` 共享同一组身份，可直接
   `* on(instance) group_left(host_ip) system_host_info` 关联主机身份。取值优先用本批主机目标的
   `resource_ref`，没有主机目标时回退到本机 host id；不写空串。

### 10.5 ignore 表（登记但不产出指标）

| fact_key | 理由 |
|---|---|
| `process.executable.name` | 身份信息，属发现域。**两端都发**（macOS `ps comm`、Linux `/proc/<pid>/exe`，读不到时回退 `/proc/<pid>/comm`），保证 fact 集合一致；不进指标 |
| `process.identity` | 身份信息，用于 `instance` 取值 |
| `container.runtime` / `cgroup.path` / `k8s.*` | 身份信息，属发现域；k8s 身份经 `namespace` / `pod` / `container` label 表达 |
| `host.name` | 身份信息，由 `agent` / `instance` / `system_host_info` 承载 |

---

## 11. 决策记录

| 编号 | 议题 | 决定 | 理由 |
|---|---|---|---|
| D1 | 命名体系 | Prometheus 形态为线名，OTel 约定作 `semconv_ref` | 详见 §2.1 |
| D2 | 单位口径 | 只用基单位；比例 0–1 | 跳过隐式 ÷100 与 ×1024，避开口径不一 |
| D3 | 字符串样本 | 通道只收数值；枚举转 label | 字符串会被链路静默丢弃 |
| D4 | `unit` label | 不发 | 单位由名字后缀承载，重复且易断档 |
| D5 | 内存单位 | 统一 `_bytes` | 页大小不确定，`pages` 无法跨机比较 |
| D6 | 失败目标 | 不发样本，只记 `outcome` | 旧值/0 与新鲜值不可区分 |
| D7 | 采样上限 | 显式登记 + `dropped` 记账 + 确定性选样 | 静默截断无法从数据侧发现 |
| D8 | 主机级指标 | 每 agent 每批只发一次 | 重复序列会污染按 `instance` 的查询 |
| D9 | 身份位 | 只用 `instance`；PID 降为指标值 | PID 会被回收，不能作身份 |
| D10 | 补偿队列 | 指标不进；至多一次 + 失败计数 | 指标可重采，重传预算留给不可重采的信号 |
| D11 | 本地落盘 | 与线格式同构 | 两套格式必然漂移 |
| D12 | label 键命名 | 只用主流权威名；不与主流同名异义 | 避免误读，避免无信息位的重复 |
| D13 | 覆盖完整性 | 每个 fact 必须登记 | 否则「不重要」与「漏登记」无法区分 |
| D14 | 选择类 label | `env` / `cluster` 必选；`app` 可空；`role` / `shard` / `tier` / `region` / `zone` 按需；≤ 6 对；动态状态与版本不进 label | 缺失会让环境/部署单元混进同一聚合；会变的维度一改就断档 |
| D16 | `app` 的判定 | 高置信度来源（k8s label / 镜像名 / systemd unit）规范化后命中注册表才写入，其余留空，由网关补判 | 推断值会变、误判且静默；留空可被 `{app=""}` 显式发现，比写 `unknown` 或猜一个安全 |
| D15 | CPU 表示 | 只存累计秒，比例在查询层派生 | 比例必须带分母口径，落库即固化 |
| D17 | 网关与注册表的关系 | 网关**不依赖** `wist-metrics`，按线上名字字符串查询；名字契约由规范 + 测试守 | 加依赖会把网关绑进 crate 发布链（每次改注册表都要重发网关）；代价是名字写错编译期不报错，用白名单常量 + 真实 VM 校验兜底 |
| D18 | 主机可读身份（`host_ip` / `host_name` / `os` / `arch` / `kernel`） | 单独一条 `system_host_info` info 指标；测量序列不带这些 label | IP / 主机名会随 DHCP、改名、迁移变化，平铺会在变化时切断全部 `system_*` 历史；info 指标只让这一条换 label。代价是查询需要 `group_left` join（§9 第 10 条） |
| D19 | FLOW 记录的投递语义 | 有界内存队列 + 重发（`drop_oldest`），**采集量与送达量分开记账** | FLOW 不能像日志那样落盘 + 暂停采集：BPF 的 LRU 聚合表会被新流量挤爆 → 内核侧静默丢流。有界队列 + 明账比「停下来」好：丢的是可数的，且丢的是最旧的。重发只在 `pending → sent` 移动，`collected` 不变 —— 否则「丢了多少」会被重发骗成负值 |

---

## 12. 扩展规程与校验门禁

### 12.1 新增一个指标的步骤

1. 先查 OTel 语义约定是否有对应条目，有则记 `semconv_ref`；
2. 在注册表加一行：`fact_key` / `name` / `type` / `unit` / 常量 label / 动态 label / `semconv_ref`；`fact_key` 必须单位中立（不得带 `_kb` / `_pages` / `_percent`），且其值必须已经是注册表声明的单位；
3. 需要新 label 时，先改 §3 的闭集，再改注册表；
4. 需要新单位时，先改 §5 的闭集与 §2.3 的后缀规则；
5. 采集侧只增加 `fact_key` 产出，不得生成指标名；
6. 更新 §10 表与本文相关章节。

### 12.2 校验门禁（规范要求，须由测试固化）

| 门禁 | 规则 |
|---|---|
| 名字语法 | 匹配 §2.2 文法；无 `.` / `-` / `:` / 连续 `__` / 首尾 `_` |
| 命名空间 | 名字第一段 ∈ 命名空间闭集；label **不得**重复表达域（由名字首段承载） |
| 单位后缀 | §2.3 的映射双向成立：`unit=By` ⇔ 名字以 `_bytes` 结尾，`unit=s` ⇔ 以 `_seconds` 结尾，比例 ⇔ `_ratio`，`unit=1/s` ⇔ `_iops`；计数器允许在单位后缀后再接 `_total`；窗口后缀（`_1m`/`_5m`/`_15m`）不参与判定 |
| fact 契约 | `fact_key` 单位中立；fact 值的单位等于注册表 `unit`；常量 label 与注册表声明一致 |
| 单位闭集 | `unit` ∈ {`By`,`s`,`1`,`1/s`}；比例指标取值恒在 `[0,1]`，唯一例外是**单核口径**（分母声明为“一个核”）的 `agent_cpu_ratio`，可 >1 |
| 类型闭集 | `type` ∈ {`gauge_i64`,`gauge_f64`,`counter_i64`,`counter_f64`} |
| 数值 | 不得出现字符串值；不得出现 `NaN` / `±Inf`；容量类非负；`available ≤ total` |
| 注册表唯一性 | `(采集域, fact_key)` 唯一；`(name, 常量 label)` 唯一（同名可按 `disk_role` 分行） |
| label 白名单 | 样本 label 键 ⊆ §3 闭集；未登记键必须被丢弃并记事件 |
| 身份唯一性 | 同一批次内 `(name, agent, instance, 按需 label)` 无重复 |
| 身份稳定性 | 目标类指标的 `instance` 不得含 PID；进程/容器身份必须由稳定标识构成，连续批次取值不变 |
| 选择类 label | 键 ⊆ §3.4 闭集；值合法（小写、≤ 32 字符、`env` ∈ 闭集）；`env` / `cluster` 的存在性与每 app 允许键集由控制面注册校验保证（agent 不猜部署单元）；`app` 允许缺失，若存在则必须来自白名单来源且命中注册表 |
| 选择类取值 | 值小写、无空格；`env` ∈ 闭集；值不得编码其他维度（不含环境名、应用名）；不得含动态状态、版本、归属、IP/PID |
| 覆盖完整性 | 每个采集域的 fact 产出集合 ⊆ 注册表 ∪ ignore 表 |
| info 指标 | 每批 `(name, agent, instance)` 至多一条；值恒为 `1`；`host_name` / `host_ip` / `os` / `arch` / `kernel` **只**出现在 `system_host_info`，测量序列不得携带 |
| 投递可观测 | 每轮中断至少反映在 `agent_uplink_metrics_failed_total`；**丢了多少数据**分别反映在 `agent_uplink_dropped_samples_total`（指标采样）与 `agent_flow_uplink_dropped_records_total`（FLOW 记录）上。FLOW 侧还有一个**不变量**（同一拍末读）：`agent_flow_records_collected_total = agent_flow_records_sent_total + agent_flow_pending_records + agent_flow_uplink_dropped_records_total`；重发只在 `pending → sent` 之间移动，绝不回流到 `collected`（D19） |

---

## 13. 常见系统的选择类取值

以下为「每 `app` 登记允许键集与 `role` 词表」的基准表。新增系统时照此登记，不得自创键。

| 系统 | `app` | `cluster` 表示 | `role`（仅静态） | 额外键 | 不进 label、用指标表达 |
|---|---|---|---|---|---|
| 业务 API / 微服务 | 服务名（`api` / `orders`） | 部署单元 | — | — | 实例健康 |
| 定时任务 worker | `worker` | 部署单元 | — | — | 队列深度、失败数 |
| 接入层（Nginx/HAProxy/网关） | `gateway` / `nginx` | 部署单元 | `proxy` | — | VIP 主备状态 |
| Kafka（KRaft） | `kafka` | 集群 | `broker` / `controller` | — | controller 选举、ISR |
| RabbitMQ | `rabbitmq` | 集群 | — | — | queue master |
| Redis Cluster | `redis` | 集群 | **不写**（主从随时切换） | `shard` | 主从关系 |
| Redis Sentinel | `redis` | 集群 | `sentinel` | — | 当前主节点 |
| MySQL 主从 | `mysql` | 集群 | 静态部署才写 `primary` / `replica` | — | 只读状态 |
| MySQL MGR | `mysql` | 集群 | **不写**（角色随选举变） | — | 成员状态、primary 标记 |
| PostgreSQL（Patroni） | `postgres` | 集群 | **不写** | — | primary/standby 标记 |
| MongoDB 副本集 | `mongodb` | 副本集 | `arbiter` | — | primary/secondary |
| MongoDB 分片 | `mongodb` | 集群 | `mongos` / `config` | `shard` | 分片均衡状态 |
| Elasticsearch | `elasticsearch` | 集群 | 主角色（多角色用 one-hot 指标） | `tier` | master 选举 |
| ZooKeeper / etcd | `zookeeper` / `etcd` | 集群 | `observer` / `learner` | — | leader |
| ClickHouse | `clickhouse` | 集群 | `keeper` | `shard` | 副本同步状态 |
| TiDB | `tidb` | 集群 | `tidb` / `tikv` / `pd`（按 app 扩展） | — | PD leader |
| MinIO / 对象存储 | `minio` | 集群 | — | — | 盘与池状态 |
| k8s 节点 | `kubernetes` | 集群 | `worker` / `control-plane` | `zone` | — |
| 跳板机 / 备份机等 | `bastion` / `backup` | 部署单元 | — | — | — |

补充约定：

1. **分片内副本序号**（ClickHouse replica、MongoDB member index）不新增键，用 `instance` 区分。
2. **多角色节点**（KRaft 同机 broker+controller、ES master+data）的 `role` 只写主角色，其余角色用 one-hot 指标（`*_role_is_* 1`）。
3. **主机口径只适用于专用机器**；混跑机器上主机级选择不可用，按进程/容器口径选（指标的 `app` 取目标自身用途）。
4. 上表未列的系统，先在此表登记再接入：没有登记表的 `app` 不得上送指标。

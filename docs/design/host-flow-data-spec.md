# 主机流记录上行格式（`wist.host_flow/v1`）

本文定义 **agentd → 数据面** 这条链路上"一条流记录长什么样、怎么装在帧里"。
实现方（数据面 WPL/OML、平台解析、网关看板）只应依赖本文与
[`host-ebpf-flow-collection.md`](./host-ebpf-flow-collection.md) §6 的字段表。

两份文档的分工（**改字段时两处一起改**）：

| 文档 | 负责 |
|---|---|
| 本文 | 线上**字节格式**：分帧、帧标记、信封、正文编码规则、出现规则、闭集、幂等键、校验清单 |
| [设计文档](./host-ebpf-flow-collection.md) | **为什么是这些字段/为什么没有那些字段**、采集语义、覆盖与缺口、非目标 |

字段类型定义只有一处：`wist_contracts::host_flow::HostFlowRecord`（`wist-contracts`）。
agentd 只负责构造与序列化，不重建形状。

---

## 0. 版本与兼容

| 项 | 规则 |
|---|---|
| 版本闸门 | 正文自带 `record_schema = "wist.host_flow/v1"`。**加字段 / 改语义 = 升 `v2`**，不悄悄改 v1 |
| 未知键 | 正文是 `deny_unknown_fields` 的：多一个键就是契约被改了（或拼错），消费端应当**当场失败**，而不是继续读 |
| 信封 | 信封是**加性**的：新键必须是可选且"为空时不出现"，否则旧读取方（`deny_unknown_fields`）会整份拒收 |
| 消费者 | 数据面只按帧标记分派 + 保留 `body` 原文，不建模；富化与判定在平台（设计文档 §4） |
| 第二个闸门 | `record_schema = "wist.nic_flow/v1"` 是**同一份记录形状**的第二个采集面（§8.4）。分面**只看这个值**：两个面的信封相同、帧标记相同，靠信封或 `ifname` 猜面一定错 |

## 1. 范围

- **产出**：`wist-agentd` 的 tc/eBPF 采集器（Linux，root）。非 Linux / 未编入 BPF 对象时为 `unsupported`，不产帧。
- **接收端**：数据面（warp-parse）的 `tcp_1` 入口，见 §3。本文描述的是从 agentd 写到线上字节，到 wparse 接住、落到 `agent-flows.jsonl` 的全链。
- **一条记录** = 一个 60s 窗口内、某一方向、一个五元组（+ ICMP type/code）的聚合量。
- **不含**：进程/socket 归属、原始报文、云侧身份（VPC/ENI/instance）、放行/拒绝判定（`action`）。

## 2. 线上帧

### 2.1 分帧：`len`

上送链路（TCP）**固定**用长度前缀分帧，配置里的 `line` 只兼容旧配置并在启动时提示一次
（`SinkIdentity::resolve`）。

```text
<十进制字节数><一个空格><帧字节>
```

- 长度是**帧的字节数**（UTF-8 编码后），**不含**长度前缀自身，也不含任何换行；
- 接收端按长度切帧；半帧（连接中途断掉）长度凑不齐，天然可丢弃；
- **不写 `\n`**：不要按行切。`line` 分帧（`{帧}\n`）只用于测试与旧配置兼容。

### 2.2 帧 = 信封 + 标记 + 正文

```text
{信封 JSON} FLOW: {正文 JSON}
```

- 标记是 **7 个 ASCII 字节**：`空格` `F` `L` `O` `W` `:` `空格` —— 两侧各一个空格，不可省、不可换成制表符；
- 信封与正文**字节原样拼接**，中间除标记外无任何字符；
- 一条记录一帧，正文内部不含换行（紧凑 JSON）；
- 正文不转义、不 base64：数据面可以直接 `json(...)` 解，也可以只保留原文；
- **只有数据面 TCP sink 承载**：本地 `file` 输出静默跳过（`file` 只承载日志），
  此时采集器不启动并在 `collection-status` 里报 `target_not_ready`（授权了但没处送，必须可见）。
- **标记被两个采集面共用**：` HostFlow`（`wist.host_flow/v1`）与 `InterfaceFlow`（`wist.nic_flow/v1`）
  都写 ` FLOW: `。标记的判据是「**载荷形态**」（信封 + 结构化正文），不是「哪个采集面」——
  再开一个同形态的面也不新增标记。分面靠正文的 `record_schema`，见 §0 与 §8.4。

### 2.3 信封

流记录复用 agent 级数据帧信封（`wist_contracts::telemetry_record::DataFrame`）。
流记录**只会出现这四个键**（其余可选键为空即不出现）：

| 键 | 类型 | 值 |
|---|---|---|
| `schema` | string | 固定 `"v1"` |
| `agent` | string | `agent_id`（与正文 `collector_instance_id` 同源） |
| `ts` | string | **上送时刻**，RFC 3339 UTC；带非零亚秒时按纳秒精度输出小数（如 `2026-11-28T04:16:42.123456789Z`）。**不是**窗口时间 |
| `seq` | number | agent 级全局单调序号（uint64），见 §2.4 |

> `ts` 只回答"什么时候发的"；窗口时间看正文 `start` / `end`。按 `ts` 做窗口聚合是错的。

### 2.4 `seq` 语义

- **agent 级全局**：与 ` LOGRAW: ` / ` METRICS: ` / ` OBSFACT: ` 等共用同一个计数器
  （`state/logs/seq.json`），所以 `(agent, seq)` 跨帧类型唯一；
- 取号 → **先持久化高水位** → 再发送：崩溃只浪费号，**绝不回退撞号**；
- 消费端用 `(agent, seq)` 去重/查缺；缺口可能来自崩溃（正常，见上）或投递失败（一条记录只发一次，不重发）。

### 2.5 同批发送与顺序

- 一拍最多上送 **4096** 条（`MAX_FLOWS_PER_FLUSH`），其余桶留在 BPF 表里下一拍照着取（最老的先走）；
- 同一批内按 flush 顺序发送，`seq` 单调递增；**跨窗口不保证全局有序**（并发窗口可在同一拍一起 flush）；
- 平台按正文 `start` 归窗，不要依赖到达顺序。

## 3. 接收端（wparse）侧定义

看完上面才知道 agentd 往线上写什么；这一节是**对端怎么把它接住**。两份合起来才是完整的"数据包定义"。

### 3.1 入口 source

`wist-gateway-stack/sys/data-plane/topology/sources/tcp_1.toml`：

```toml
key = "tcp_1"
connect = "tcp_src"

[params]
addr = "0.0.0.0"
port = 9000
framing = "len"      # 与 §2.1 同一套：<十进制字节数><空格><帧>
data_format = "ndjson"
instances = 2        # 读循环按连接串行：agent 上送与 harvest 快照各一个实例
```

于是 **wparse 眼里的"一条记录"** 就是去掉长度前缀后的那串字节：

```text
{"schema":"v1",...,"seq":100231} FLOW: {"record_schema":"wist.host_flow/v1",...}
```

无换行、无 NUL、无长度前缀（前缀是分帧层吃掉的，不进记录）。

> 这条 source 同时承载 agent 上送与其他生产者，**靠帧标记 + WPL 规则路由**，
> 不为流记录另开端口。中间是否经过 `gwlinkd` 转发取决于部署，分帧与帧内容一致。

### 3.2 WPL 规则

`sys/data-plane/models/wpl/agent_uplink/parse.wpl`：

```wpl
#[tag(dev_type: "主机流记录", log_desc: "Agent 主机流记录帧", log_type: "agent_uplink_flow")]
rule agent_uplink_flow {
    (
        json(
            chars@schema,
            chars@agent,
            chars@ts,
            digit@seq,
        ),
        symbol(FLOW:),
        chars:body\0
    )
}
```

三件事必须同时成立：

| 元素 | 含义 |
|---|---|
| `json(chars@schema, chars@agent, chars@ts, digit@seq)` | 只声明信封这四个键（流帧信封里本来就没有别的键，见 §2.3） |
| `symbol(FLOW:)` | 匹配标记。写规则时**不写两边的空格**，线上字节里仍然是 ` FLOW: `（§2.2） |
| `chars:body\0` | 正文**原样**吞到记录结束（`\0` 是 WPL 的记录结束符语法，不是线上字节）。不拆字段 |

**为什么正文不拆**：形状只在 `wist-contracts::host_flow` 定义一份，数据面再拆一遂必然漂；
五元组/字节数的字段建模与入库是下一期（设计 §4 第②层）。

**没有这条规则会怎样**：帧会落到包级 `copy_event_parse` 的 `raw_log` 兰截里，被当成
一路日志搬 —— 占日志保留期，下游也抽不出五元组。那才是真正的"静默丢"。

### 3.3 OML 与 sink

| 项 | 值 |
|---|---|
| OML 模型 | `sys/data-plane/models/oml/agent_uplink/agent_uplink_flow/adm.oml` |
| sink 分组 | `sys/data-plane/topology/sinks/business.d/agent_flows.toml`（`name = "agent-flows"`，`oml = ["agent_uplink_flow"]`） |
| 落点 | `connect = "file_json_sink"`，`file = "agent-flows.jsonl"`，`batch_size = 1` |
| 未接 | http-gateway：网关还没有 `agent-flows` 入库端点（与 `agent-facts` 并列的那个） |

### 3.4 落库后的记录形态

`agent-flows.jsonl` 的一行（**真实输出**，非手写）：

```jsonl
{"schema":"v1","agent":"agent-host-d97e23da6111","ts":"2026-11-26T04:16:42Z","seq":100231,"event_id":"2421314885982222495","now":1795858848892,"dev_vendor":"Wist Agent","dev_name":"Wist Agent","dev_type":"主机流记录","log_type":"agent_uplink_flow","log_desc":"Agent 主机流记录帧","body":"{\"record_schema\":\"wist.host_flow/v1\",\"source\":\"host_ebpf\",\"coverage\":\"host_partial\",\"capture\":\"tc_egress\",\"direction\":\"out\",\"protocol\":\"6\",\"srcaddr\":\"10.118.0.14\",\"dstaddr\":\"88.214.25.121\",\"srcport\":\"50123\",\"dstport\":\"443\",\"start\":1789469760,\"end\":1789469820,\"window_seconds\":60,\"packets\":13,\"bytes\":1460}","biz":"agent-flows","env":"dev","sink":"json","tenant_id":"unbound","wp_oml_name":"agent_uplink_flow"}
```

读这一行时必须知道两件事：

1. **`body` 是一个 JSON 字符串**（引号被转义），下游要**二次解析**才能拿到五元组；
2. `dev_ip` 是**上送连接的对端地址**（来自 `wp_src_ip`），不是流里的地址；文件源回放时没有这个键。

## 4. 正文编码规则

这些规则是**契约的一部分**（不是实现细节），改它们等于改 `record_schema`：

| 项 | 规则 | 理由 / 反例 |
|---|---|---|
| JSON 形态 | 紧凑（无多余空白）、键名 `snake_case`、UTF-8 | 数据面按原文保留，体积敏感 |
| 全部键 | 只允许设计文档 §6 列出的键 | `deny_unknown_fields` |
| **数值 vs 字符串** | 计数/时间/端口号之外的量一律 JSON number；**只有** `protocol` / `srcport` / `dstport` / `icmp_type` / `icmp_code` 是字符串 | 与云侧词表一致，下游不必为"有的源是数字有的是字符串"写两次转换 |
| **缺失 vs 0** | 取不到就用**键不出现**表达，**绝不**写 `null`，也不写 0 冒充 | `wire_bytes` 缺失 ≠ 0 字节；`partial` 缺失 ≠ 未截断为假 |
| 可选布尔 | 只在为 `true` 时出现（`port_unavailable`、`partial`），**从不出现 `false`** | 出现 `false` 会让"缺失"与"明确不成立"混淆 |
| 数组 | `local_addrs` 恒出现，可为 `[]`，绝不为 `null` | 空数组表示"这张网卡当时没有可路由地址" |
| IP 文本 | v4 点分十进制；v6 用 RFC 5952 压缩小写（`fd00::14`，不是 `FD00:0:0::14`） | 幂等键里含地址字符串，格式不一致 = 同一会话两条记录 |
| 端口 | 十进制、无前导零；ICMP 或取不到时为 `"0"` | 与云侧口径一致 |
| 时间 | Unix **秒**（整数，无毫秒）；窗口是**半开区间** `[start, end)` | `end - start == window_seconds` |
| 窗口对齐 | `start` 对齐 UTC 整分（`start % 60 == 0`） | 桶号 = UTC 整分序号，`start = bucket * 60`，见设计文档 §7.3；`partial` 时长度变短但仍整分对齐 |
| 协议号 | IANA 数字的**十进制字符串**：`"6"` TCP / `"17"` UDP / `"1"` ICMP / `"58"` ICMPv6 | 只采这四种，其它协议不产记录 |

## 5. 字段出现规则

字段清单与含义见设计文档 §6。这里只补"什么时候出现"这张表（实现时必须逐条成立）：

| 字段 | 何时出现 |
|---|---|
| 全部除下表之外 | **恒出现** |
| `host_name` | 只有拿到主机名时 |
| `if_mac` | 只有读得到网卡 MAC 时 |
| `icmp_type` / `icmp_code` | **仅** `protocol ∈ {"1","58"}`；TCP/UDP 不出现这两个键 |
| `port_unavailable` | 分片 / v6 扩展头导致端口取不到时（值为 `true`）；此时端口为 `"0"` |
| `wire_bytes` | **当前恒不出现**：基线内核（5.4+）没有 `skb->wire_len`，不估算、不伪造精度 |
| `skb_count` / `gso_skb_count` | 当前恒出现（诊断用）；契约上可选 |
| `partial` / `partial_reason` | 窗口被提前截断时成对出现；`partial_reason` ∈ §6 的闭集 |

## 6. 闭集常量

任何一项新增都是契约变更；消费端对未知值应当**忽略该维度**而不是崩溃。

| 字段 | 取值 | 含义 |
|---|---|---|
| `record_schema` | `wist.host_flow/v1` / `wist.nic_flow/v1` | 记录版本 **+ 采集面**（前者是人类流，后者是网卡全流量，见 §8.4） |
| `source` | `host_ebpf` | 观测来源（主机侧 eBPF）。下游据此与云侧流日志**择一**使用，不相加 |
| `coverage` | `host_partial` | 主机视角有缺口（见 §8.2） |
| `capture` | `tc_egress` / `tc_ingress` | hook 位置；与 `direction` 一一对应 |
| `direction` | `in` / `out` | **相对被观测网卡**；用云侧词表，不是 `ingress`/`egress` |
| `protocol` | `6` / `17` / `1` / `58` | IANA 协议号 |
| `wire_bytes_source` | `wire_len` / `unavailable` | `wire_bytes` 的来源；当前恒为 `unavailable` |
| `partial_reason` | `agent_start` / `paused` / `interface_changed` / `shutdown` / `clock_changed` | 窗口为什么被截断 |

## 7. 幂等键

平台侧去重与 upsert 的唯一键：

```text
(record_schema, collector_instance_id, ifname, direction, protocol,
 srcaddr, srcport, dstaddr, dstport, icmp_type, icmp_code, start)
```

- **`record_schema` 打头**：两个采集面可能**同时**观测同一张网卡上同一批包
  （§8.4），它们产出的记录形状相同、五元组相同、窗口相同 —— 只靠后 10 项会互相覆盖。
  面是幂等键的一部分，不是可加可不加的前缀；
- **不含** `seq`（`seq` 是传输层的去重/查缺键，重发同一条记录时 `seq` 会变、业务键不会）；
- **不含** `end` / `window_seconds`（它们由 `start` + 是否 `partial` 决定）；
- 含 **`icmp_type`/`icmp_code`**：echo 与 unreachable 相加没有意义，不同类型不能落进同一条记录；
- 含 `ifname` **与** `ifindex` 中的 `ifname`：接口重建后 `ifindex` 可能复用，用 `ifname` 更稳；
  记录里仍带 `ifindex` 供现场对账。

## 8. 采集口径对数据的影响（读数据的人必须知道）

### 8.1 只含「一端是公网」的流量（0.46.0+）

| 场景 | `src` | `dst` | 是否上送 |
|---|---|---|---|
| 本机主动连公网 | 私网 | 公网 | 是 |
| 公网连进来 / 公网回包 | 公网 | 私网 | 是 |
| 本机有公网 IP，公网直连 | 公网 | 公网 | 是 |
| 内网东西向（k8s / service mesh / 同 VPC） | 私网 | 私网 | **否**（设计如此，不是丢数据） |

由此：

- 一台只跑东西向的机器会**持续零记录**，这是 `success`，不是故障；
- 与云侧 VPC 流日志对账时，**先按对端是否为公网过滤云侧记录**再比；
- 本机被口径丢弃的包数只进本机诊断（`state/flows/status.json` 的 `filtered`，
  以及 `agentd diagnose` 的 `flows.status`），**不上行**；
- BPF 还按 `(窗口, 网卡, 方向, 面)` 独立累计 L3 字节，导出主机指标
  `system_network_internet_{receive,transmit}_bytes_total`；它不经过五元组表，
  因此不受 `truncated` / FLOW 批量上限影响，并计入 GRE/ESP 等不产出流记录的正常 IP 报文（链路本地/组播/ICMPv6 ND·MLD 仍排除）。
  两者的对账口径（一般同窗口求和、差额来源、暂停/停机边界、指标帧失败可自愈）见
  [`metrics-data-spec.md`](./metrics-data-spec.md) §10.1。
  全流量面的另一族指标**不可与这一族相加**，见 §8.5。

### 8.2 `coverage = host_partial` 覆盖的两类缺口

1. **看不到**在到达网卡之前就被云侧策略丢弃的流量（主机侧无从观测）；
2. **按口径不采**东西向（§8.1）。

两者都在"记录缺失"里，但原因不同：前者要归因到云侧策略，后者是设计口径。
第 2 类**只属于 `wist.host_flow/v1`**：全流量面（§8.4）没有这个缺口。

### 8.3 缺口字段怎么读

| 字段 | 读法 |
|---|---|
| `truncated=true` | 本窗口聚合表被 LRU 淘汰过，量偏小 —— 这一窗**不能**当完整数据 |
| `dropped>0` | 本窗口有事件没计入（表满 / 读表竞态 / 迟到落进已 flush 窗口）；**不补发** |
| `partial=true` + `partial_reason` | 窗口被截断（重启 / 暂停 / 换网卡 / 关机 / 墙钟跳变），`window_seconds` 是实际秒数 |
| 零记录 | 窗口内没有符合口径的流量 —— 正常态 |

### 8.4 第二个面：`wist.nic_flow/v1`（网卡全流量，0.61.0+）

由**另一个采集面**产出（授权 `InterfaceFlow:iface:<name>`，见设计文档 §6.7），
字段集与 `wist.host_flow/v1` **完全相同**，只有 `record_schema` 不同。读数据时要知道：

| 项 | 口径 |
|---|---|
| 地址过滤 | **无**。§8.1 那张表对它不成立：东西向、同 VPC、`wt0` 上的覆盖网流量都在内 |
| `filtered` | 恒为 `0`（没有过滤）。面级计数器分开计（`counters_by_plane`），不要拿两面的 `filtered` 相加 |
| 同一张卡被两个面授权 | BPF 只 attach 一次，包按位掩码进两个面 → **两条记录**（`record_schema` 不同），不是一条合并记录 |
| 与 `host_flow` 相加 | **不得相加**（§8.5） |
| L3 设备（`tun` / `wireguard`） | 无以太头：`bytes` = IP 总长；`if_mac` 在 sysfs 里不存在，按 §5 **省略**，不写空串/全 0 |
| 仍会丢的 | 多播/广播、IPv6 链路本地、ICMPv6 ND/MLD、不支持的 L4 → 只进 `dropped` |
| 接口不存在 | 不产记录；状态里是 `source_not_ready` + `subject = "iface:<name>"`（不是 `unsupported`，网卡插回来就会自己恢复） |

### 8.5 两族主机指标不得相加

| 指标族 | 来自 |
|---|---|
| `system_network_internet_{receive,transmit}_bytes_total`（事实键 `host.net.internet_*`） | `internet` 面的 BPF 字节计数器（与 `wist.host_flow/v1` 同解析、同范围/字节口径，不受五元组表淘汰影响） |
| `system_network_interface_{receive,transmit}_bytes_total`（事实键 `host.net.interface_*`） | `full` 面的 BPF 字节计数器（同上，按网卡 label） |

同一张网卡同时被两个面授权时，**同一批字节会被计两次** —— 这是刻意的：两族各自回答
「这台机器跟公网传了多少」与「这张卡上一共走了多少」，**不是**两个可以求和的分解项。
求和、求差、做比率都不成立；要做总量请直接用全流量族（它不含地址过滤）。

## 9. 完整示例

### 9.1 TCP 出向（一条记录 + 真实分帧）

线上字节（`len` 分帧，长度是帧字节数；为可读这里断行，实际是一整段字节）：

```text
718 {"schema":"v1","agent":"agent-host-d97e23da6111","ts":"2026-11-28T04:16:42Z","seq":100231} FLOW: {"record_schema":"wist.host_flow/v1","source":"host_ebpf","coverage":"host_partial","capture":"tc_egress","collector_instance_id":"agent-host-d97e23da6111","host_id":"host-d97e23da6111","host_name":"vm-web-01","kernel":"5.15.0-91-generic","ifname":"eth0","ifindex":2,"if_mac":"52:54:00:aa:bb:cc","local_addrs":["10.118.0.14"],"direction":"out","protocol":"6","srcaddr":"10.118.0.14","dstaddr":"88.214.25.121","srcport":"50123","dstport":"443","start":1789470120,"end":1789470180,"window_seconds":60,"packets":13,"bytes":1460,"wire_bytes_source":"unavailable","skb_count":4,"gso_skb_count":1,"truncated":false,"dropped":0}
```

要点：`ts` 是上送时刻（`04:16:42`），窗口是 `1789470120`（整分对齐）；
`protocol`/`srcport`/`dstport` 是字符串；`wire_bytes` 整键不出现；`partial` 不出现（= 未截断）。

### 9.2 ICMP（正文，省略信封）

```json
{"record_schema":"wist.host_flow/v1","source":"host_ebpf","coverage":"host_partial","capture":"tc_egress","collector_instance_id":"agent-host-d97e23da6111","host_id":"host-d97e23da6111","kernel":"5.15.0-91-generic","ifname":"eth0","ifindex":2,"local_addrs":["10.118.0.14"],"direction":"out","protocol":"1","srcaddr":"10.118.0.14","dstaddr":"10.118.0.1","srcport":"0","dstport":"0","icmp_type":"8","icmp_code":"0","start":1789470120,"end":1789470180,"window_seconds":60,"packets":3,"bytes":252,"wire_bytes_source":"unavailable","skb_count":3,"gso_skb_count":0,"truncated":false,"dropped":0}
```

### 9.3 被截断的窗口（暂停后恢复，正文，省略信封）

```json
{"record_schema":"wist.host_flow/v1","source":"host_ebpf","coverage":"host_partial","capture":"tc_ingress","collector_instance_id":"agent-host-d97e23da6111","host_id":"host-d97e23da6111","kernel":"5.15.0-91-generic","ifname":"eth0","ifindex":2,"local_addrs":["10.118.0.14"],"direction":"in","protocol":"17","srcaddr":"88.214.25.121","dstaddr":"10.118.0.14","srcport":"443","dstport":"51000","start":1789470120,"end":1789470145,"window_seconds":25,"packets":7,"bytes":980,"wire_bytes_source":"unavailable","truncated":false,"dropped":0,"partial":true,"partial_reason":"paused"}
```

## 10. 校验清单（实现方断言）

数据面 / 平台解析落地时，这些应当有测试或断言，而不是靠 review：

- [ ] 帧能被 `<len><空格>` 切出来，且 `len == 帧字节数`；
- [ ] 帧里恰好一处 ` FLOW: `（两侧各一空格），信封只含 `schema`/`agent`/`ts`/`seq`；
- [ ] 正文能反序列化成 `HostFlowRecord`（`deny_unknown_fields` 生效：多键即失败）；
- [ ] `record_schema` ∈ {`wist.host_flow/v1`, `wist.nic_flow/v1`}；**分面只按它**，不按 `ifname`、不按信封；
- [ ] 同一张网卡同时被两面授权时，同一窗口产出**两条** `record_schema` 不同的记录，幂等键（§7）不同；
- [ ] 未知的 `partial_reason` / `capture` / `coverage` 不让解析崩溃；
- [ ] 幂等键（§7）重复 upsert 不产生两条；
- [ ] `end - start == window_seconds`，且 `start % 60 == 0`；
- [ ] 端口为 `"0"` 时：要么 `protocol ∈ {1,58}`，要么 `port_unavailable=true`；
- [ ] `wire_bytes` 不出现时 `wire_bytes_source == "unavailable"`；
- [ ] 拒绝类视图在只有主机来源时显示"不覆盖"，不是 0（设计文档 §3 硬规则 2）。

接收端（§3）另有一套，落地时可以直接跑：

```bash
# 在 wist-gateway-stack 仓根；没有 wparse 二进制时用例会 skip，不假绿
bash dev/tests/agent-uplink-flow.test.sh
```

- [ ] 一帧进 → **一条**记录出（不是 0，也不是 2）；
- [ ] `log_type == "agent_uplink_flow"`（路由命中，**没有被 `raw_log` 兰截**）；
- [ ] 信封 `agent` / `seq` / `ts` 原样保留；
- [ ] `body` 是**转义后的 JSON 字符串**，二次解析后等于原始正文；
- [ ] 删掉 `business.d/agent_flows.toml` 时**一个文件都不产生**（而不是落到别的分组里）。

## 11. 下一步（未定）

- **v2：连接发起方（已实现，默认 v1，配置 `[telemetry.flows] record_version = "v2"` 开启）** —— 在 `wist.host_flow/v2` / `wist.nic_flow/v2` 增加 `traffic_role`、`instigated_by`、`initiated_direction`（恒出现）与可选 `tcp_flags`（证据串 `syn` / `syn+ack`），采集侧用 `conn_state` + TCP 握手包方向判定，`unknown` 不折叠。详见 [`host-flow-initiator.md`](./host-flow-initiator.md)；v1 记录无此字段，下游一律按 `unknown` 处理。
- `coverage` 目前表达不了"东西向按口径不采"（§8.2 第 2 类）。**已用第二个采集面绕过去**：
  要看东西向就直接授权 `InterfaceFlow:iface:<name>`（§8.4），不改现有字段的语义。
  `coverage` 本身仍保留 `host_partial`（两个面都看不到到卡之前被丢的流量），
  所以「要不要给 coverage 加取值」降级为文案问题 —— 见设计文档 §13 #12；
- 采集范围若要按站点/主机下发，走平台策略通道（设计文档 §13 #10），届时**记录格式不变**，
  只是"哪些流量会进来"变了。

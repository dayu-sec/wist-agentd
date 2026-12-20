# 主机流连接发起方判定（TCP `instigated_by` / `tcp_flags`，v2 设计稿）

> 状态：**已实现**（2026-12-17）。契约：`wist.host_flow/v2` / `wist.nic_flow/v2`（`wist_contracts::host_flow::HostFlowV2Record`）；
> 采集侧：`conn_state` BPF 表 + `origin::resolve_v2_origin`；agentd 恒输出 v2（`wist.host_flow/v2` /
> `wist.nic_flow/v2`；`[telemetry.flows] record_version` 配置已废除）。`wist.internal_flow/v1` 已按同一套词表落地。
>
> 上游：[`host-ebpf-flow-collection.md`](./host-ebpf-flow-collection.md)（采集语义、v1 字段、`§10.2` 范围过滤）、
> [`host-flow-data-spec.md`](./host-flow-data-spec.md)（线上字节格式）。
>
> 下游：[wist-design 的 center 设计目录](https://github.com/dayu-sec/wist-design/tree/main/doc/design/center)（流量图 v1 不声称“谁发起”，v2 才启用发起方过滤）。

## 0. 结论

1. **v1 的 `direction=in/out` 不是连接发起方**。它是相对被观测网卡的方向：本机主动外连后的**回包**方向也是 `in`，公网连进来的发起包方向也是 `in`。因此 v1 记录（含 `internet` 面）区分不了“主动外连”与“回包/入站”。
2. **先判本机是不是连接端点，再谈发起方**：v2 用 `traffic_role = endpoint | forwarded | unknown` 区分「本机是端点」与「本机只是转发」；`forwarded`（routing peer / NAT 网关 / k8s Node / Docker 宿主机等两端均非本机的流量）**不能**因为 egress 看到 SYN 就算本机发起。
3. **v2 用 TCP 握手包的方向判定连接发起方**：仅 `traffic_role=endpoint` 时结果记在 `instigated_by = local | remote | unknown`；`forwarded` / `unknown` 恒为 `unknown`。另记 `initiated_direction = in | out | unknown`（发起包相对被观测网卡的方向，对 `forwarded` 同样有效）。
4. **发起方是连接级事实，不是单包/单窗口事实**：在 tc hook 看到 SYN（或 SYN+ACK）时写入独立的连接来源表 `conn_state`，按**方向无关的规范化五元组**跨窗口保留；窗口记录 flush 时查表填入。
5. **`unknown` 是一等状态**：没看到握手（agent 启动晚于建连、LRU 淘汰、NAT 导致方向元组对不上等）就记 `unknown`，不得折叠成 `local` 或 `remote`。
6. **只在采集侧判定**，不靠下游端口/流量大小启发式；不改变 `internet` 面的范围过滤规则（仍按“任一端是公网”保留，不按发起方过滤）。

## 1. 问题定义

对一条 TCP 连接，“谁发起”与“包往哪个方向走”是两件独立的事：

| 场景 | 首包方向 | 数据包方向 | v1 `direction` 看到的是 |
|---|---|---|---|
| 本机主动连公网 HTTP | 出（SYN） | 出请求、入回包 | 两条记录：`out` + `in`（`in` 是回包） |
| 公网主动连本机服务 | 入（SYN） | 入请求、出回包 | 两条记录：`in` + `out` |
| 本机连内网（`full` 面） | 出（SYN） | 出请求、入回包 | `out` + `in` |

因此：

- 不能把 `direction=in` 当“入站连接/别人连我”；
- 不能把“对端是 `srcaddr`”当“对方发起”（`/api/flows/peers` 的 `flows_in` 只是包方向口径）；
- 不能把“主动外连的回包”当成本机暴露面的入站证据或“有服务在听”的证据。

**目标字段**（v2）：`instigated_by` 回答“这条连接是谁先发起的 SYN”。

## 2. 判定规则（TCP）

在 tc clsact 的 egress / ingress hook 上解析 TCP 标志位。**前提是先用本机地址归属判 `traffic_role`**（见 §3.2）；下表只适用于 `traffic_role=endpoint`：

| 看到的握手包 | hook 方向 | 判定 `instigated_by` | `initiated_direction` | 说明 |
|---|---|---|---|---|
| `SYN=1, ACK=0` | egress（`direction=out`） | `local` | `out` | 本机发 SYN → 本机发起 |
| `SYN=1, ACK=0` | ingress（`direction=in`） | `remote` | `in` | 对端发 SYN → 对端发起 |
| `SYN=1, ACK=1`（SYN+ACK） | egress（`direction=out`） | `remote` | `in` | 本机是应答方 → 对端发起（用于漏采 SYN 的补救） |
| `SYN=1, ACK=1`（SYN+ACK） | ingress（`direction=in`） | `local` | `out` | 对端是应答方 → 本机发起（用于漏采 SYN 的补救） |
| 其它（ACK/PSH/FIN/RST） | 任意 | 不产生结论 | `unknown` | 只能沿用已有连接状态；无状态 → `unknown` |

规则：

- **先到先得**：一条连接首次观察到纯 `SYN` 时写入来源并锁定；之后重复 SYN（重传）不改变结论。
- **纯 SYN 与 SYN+ACK 冲突，或双向都看到纯 SYN**（同时打开等异常/五元组复用）→ 记 `unknown`。
- **仅在握手包上判定**，不能用数据包大小、方向或端口猜；UDP/ICMP 无握手，v2 口径为 `unknown`（`tcp_flags` 不出现）。
- **`traffic_role=forwarded/unknown`**：握手包仍可给出 `initiated_direction`（纯 SYN 同方向、SYN+ACK 反方向），但 `instigated_by` 恒为 `unknown`。
- **`tcp_flags` 只作证据/排障**：记录命中判定时那个包的规范标志串（`"syn"` / `"syn+ack"`）；没有证据时不出现。消费方必须读 `instigated_by` / `initiated_direction`，不得自己解析 `tcp_flags` 做判定。

## 3. 连接来源表（BPF 侧状态）

当前 v1 聚合表 key 含 `window_id` 与 `direction`，两者都会破坏“连接级”状态；而且转发场景没有 `local/remote` 之分。必须新增一张方向无关的连接来源表（独立于窗口聚合表）：

```text
key   = (protocol, canonical_endpoint_low, canonical_endpoint_high)   // 两端排序，方向无关
value = (initiator_endpoint_side, evidence_kind, handshake_ns)
         // 实现存「发起方端点侧 + 握手证据（syn/syn+ack）+ 时间戳」，
         // initiated_direction / traffic_role / instigated_by 在记录组装时按本机地址集合与
         // 本条记录的 direction 换算（跨接口共享也成立；与 BPF 的存储一一对应）
```

- **规范化 key**：把两端 `(addr, port)` 排序，转发场景（两端都不是本机）同样可查；同一连接的
  `out` / `in`、`SYN` / `SYN+ACK` 都落到同一个 key。
- **写入**：只由 §2 的握手规则触发（SYN / SYN+ACK，频率天然低）；role 由本机地址归属判定
  （§3.2）；新纯 SYN 覆盖旧值（处理五元组复用）。
- **清理**：RST 后清；或用户态按 `last_seen` TTL 回收（注意 5.4 基线没有 `bpf_timer`，
  如果只在握手包更新 `last_seen`，TTL 不能反映长连接活跃度，不能把它写成会生效的语义）；
  容量满时 LRU 淘汰。被淘汰后仍在传输的连接，后续窗口的结果如实退化为 `unknown`
  （不沿用猜测），并计入 `conn_state` 淘汰计数。
- **窗口 flush**：窗口记录组装时按规范化五元组查表；查不到 → `unknown`。

### 3.1 表结构与容量判据

判断哪些状态可以共用一张 BPF 表，用下面几条判据（而不是“看起来字段差不多就合并”）：

| 判据 | 结论 |
|---|---|
| 生命周期是否一致（临时观测结束 / 常驻面继续） | 不一致 → **分表** |
| 一个面的淘汰是否会让另一个面的精度/语义退化 | 会 → **分表**或独立容量预算 |
| 写路径 / key-value 形态是否相同（握手才写 vs 每包累加） | 不同 → **分表** |
| 清理语义是否相同（RST/空闲 vs 会话结束） | 不同 → **分表** |
| 失败语义是否相同（淘汰后 `unknown` vs `truncated/dropped`） | 不同 → **分表** |
| 是否超过总 BPF map 内存预算 / 5.4 `RLIMIT_MEMLOCK` | 超了 → **先降容量，不靠共享语义不同的表省内存** |
| 可观测性（表满/淘汰是否可计数） | 不可计数 → **不能上线** |

按此：`conn_state` 由 `host_flow/v2` 与 `nic_flow/v2` 共享（同生命周期、同语义）；
`internal_session`（#68 内网关注会话表）**单独一张**，不挤占 `conn_state`。
`conn_state` 容量起步 65536，`internal_session` 起步 32768；总 BPF map 内存目标 ≤ 32 MiB
（现有两张 65536 窗口表约 18 MiB），上线前用真机 `bpftool map show` 按 5.4 `RLIMIT_MEMLOCK` 校准。
每张表都要暴露 entries / evicted / dropped 计数。

### 3.2 本机端点判定（`traffic_role`）

- 用户态维护**本机所有接口的本地地址集合**（不是只看被观测网卡），写进 BPF 的
  地址归属表（LPM/trie）；地址变化时刷新。
- `src` 或 `dst` 属于本机 → `endpoint`；两端都不属于本机 → `forwarded`；
  地址集合不可用/无法判断 → `unknown`（不默认 `endpoint`）。
- 典型 `forwarded`：NetBird routing peer 的 `wt0` ↔ 内网、k8s Node 的 Pod/Service 转发、
  Docker 宿主机 bridge/NAT、堡垒机/NAT 网关。
- 地址被 NAT/SNAT/DNAT 改写导致观察不一致时，宁可 `unknown`，不猜。

### 3.3 与 NAT / 观测点的关系

`host-ebpf-flow-collection.md` §7.1 / §12 Q1 明确了观测点语义待实测：egress 在 POSTROUTING 后、ingress 在 PREROUTING 前。若主机自身对同一条连接做了 SNAT/DNAT，出方向与入方向看到的地址可能不是镜像五元组，此时跨方向查表失败 → 该方向记录记 `unknown`（失败方向是保守的 `unknown`，不是错判）。云侧 EIP/NAT 在宿主之外时通常不受影响；实现前需按 Q1 真机探针确认。

## 4. v2 记录形状（草案）

`record_schema` 升为 `wist.host_flow/v2`（同一份记录形状的第二个采集面同步升为 `wist.nic_flow/v2`）。v1 字段全部保留，只新增：

| 字段 | 类型 | 出现规则 | 取值 / 说明 |
|---|---|---|---|
| `traffic_role` | string | v2 **恒出现** | 闭集 `endpoint` / `forwarded` / `unknown`；本机是连接端点还是转发者 |
| `instigated_by` | string | v2 **恒出现** | 闭集 `local` / `remote` / `unknown`；仅 `traffic_role=endpoint` 时可为 `local`/`remote`，UDP/ICMP 固定 `unknown` |
| `initiated_direction` | string | v2 **恒出现** | 闭集 `in` / `out` / `unknown`；发起握手包相对被观测网卡的方向，`forwarded` 同样可用 |
| `tcp_flags` | string | 仅当有握手证据时出现 | 证据包的规范标志串：`syn` / `syn+ack`；无证据或非 TCP 不出现 |

- **缺失即 `unknown`**：下游遇到 v1 记录（没有 `instigated_by`）或 v2 的 `unknown`，都按“未证实发起方”处理，不折叠到任何一侧。
- **幂等键**：字段语义仍是同一五元组/方向/窗口，键维度不新增；由 `record_schema` 区分 v1/v2（旧记录与新记录不混算同一版本）。
- **计数与范围过滤不变**：`internet` 面仍按“任一端是公网”保留，不因 `instigated_by` 丢弃记录；被范围过滤的包不进聚合表，也不进来源表（或来源表按需写入，口径保持一致）。
- `wist.internal_flow/v1` 已按同一套词表落地（`wist_contracts::internal_flow`）；`host_flow/v2` 与 `host-flow-data-spec.md` 的同步以实际实现为准。

## 5. 备选方案与不选原因

| 方案 | 能回答什么 | 为什么不作为 v2 主路径 |
|---|---|---|
| **握手标志方向（采用）** | TCP 连接谁先发 SYN | 复用现有 tc hook，改动最小、纯采集侧事实 |
| 内核 socket 事件（`tcp_connect` / `inet_csk_accept` / conntrack original tuple） | 更精确的发起方；可带 pid/uid/cgroup；可覆盖 UDP | hook 更多、需与 tc 观测按五元组 join，复杂度和验证面大；作为后续补强（尤其是进程归属/UDP） |
| v1 下游启发式（本地端口是否监听 / 临时端口 / 字节比） | 弱提示 | 只说明“可能”，NAT/固定源端口/复用连接会误判；不能写成“谁发起/暴露” |
| 只看 `direction` | 包方向 | 与发起方无关，回包同样为 `in`（本设计要解决的问题） |

## 6. 覆盖与失败模式（必须如实展示为 `unknown`）

- 采集器启动晚于连接建立；或抓包丢失握手包；
- 连接来源表条目被 LRU 淘汰 / 进程重启；
- 本机地址集合不可用 / 过期，无法判定 `endpoint` 还是 `forwarded`；
- 主机 NAT 导致出/入方向五元组不镜像，跨方向查表失败；
- 同时打开 / 双向纯 SYN 冲突 / 五元组复用边界；
- UDP / ICMP（无 TCP 握手，`instigated_by`/`initiated_direction` 为 `unknown`；
  `traffic_role` 仍可按地址判 `endpoint`/`forwarded`）；
- v1 历史数据（没有新增字段，下游按 `unknown` 处理）。

`unknown` 不是“未暴露”，也不是“对方发起”；下游展示与统计必须单独保留。
`forwarded` 也不是“本机发起”：它只表示两端都不是本机、包经过本机转发。

## 7. 下游使用（流量图 / API / 文案）

- `flow-topology-graph.md` §4 的预留字段落地：
  - 新增过滤：`traffic_role=forwarded`（经本机转发）、`instigated_by=local` / `remote` / `unknown`、`initiated_direction=in|out|unknown`；
  - “隐藏回包”= 只保留发起方向：优先用 `initiated_direction`（对 `forwarded` 也有效）；
    `endpoint` 记录也可用 `(local && direction=out) || (remote && direction=in)`；`unknown` 单列，不参与回包折叠；
  - UI 仍不得写“暴露/攻击/访问来源”；`instigated_by=remote` 只表示“对端先发起了这条 TCP 连接”，不等于“本机服务暴露”（还需要监听快照/灯塔实测/云侧入口 join）；
  - `traffic_role=forwarded` 的文案只能是“经本机转发（两端均非本机）”，不得写成“本机发起/暴露/访问”。
- 流量图 v1（当前）继续按无向 + 分向流量展示，明确标注无法区分发起方。

## 8. 验收与测试（实现时）

- 本机主动连公网：egress SYN → `traffic_role=endpoint`、`instigated_by=local`、`initiated_direction=out`、`tcp_flags=syn`；
- 公网/对端连本机：ingress SYN → `traffic_role=endpoint`、`instigated_by=remote`、`initiated_direction=in`；
- 开启 `ip_forward` / routing peer 转发：两端均非本机的 egress SYN → `traffic_role=forwarded`、
  `instigated_by=unknown`、`initiated_direction=out`，**不得出现 `local`**；反方向记录共享同一判定；
- 只采到 SYN+ACK（模拟漏 SYN）→ 能按方向推断出正确 `initiated_direction` 与 endpoint 下的 `instigated_by`；
- 只采到 ACK/数据包（中途中止或启动晚）→ `unknown`；
- 转发 UDP/ICMP → `traffic_role=forwarded`、`instigated_by=unknown`；
- 本地地址集合缺失/过期 → `traffic_role=unknown`，不误报 `local`；
- 来源表淘汰/重启后后续窗口 → `unknown`；RST 后同五元组新 SYN → 正确重置；
- 来源表满/淘汰计数可见；与 #68 的 `internal_session` 分表，互不挤占；
- 与云侧流日志 / 真机探针对账时，单独列出 `unknown`、`forwarded` 与 NAT 导致的对不上项，不做笼统计入误差。

## 9. 未决 / 已定

1. ~~v2 契约字段名与类型~~：已定 `traffic_role` / `instigated_by` / `initiated_direction` / 可选 `tcp_flags`（字符串闭集，见 `wist-contracts::flow_origin`）；`wist.nic_flow/v2` 与 `host_flow/v2` 同升。
2. ~~连接来源表结构~~：已定独立 `conn_state` 表 + 规范化无序五元组 key；与 #68 的 `internal_session` **分表**（见 §3.1 判据）。容量起步 `conn_state` 65536、`internal_session` 32768，总 map 内存目标 ≤ 32 MiB（真机校准）。
3. 是否/何时引入 socket tracepoint 补 UDP 与进程归属（可作为 v3 或独立扩展面）。
4. `conn_state` 的 TTL 回收是否要做、按什么活跃度锚点（当前 5.4 基线无 `bpf_timer`，若只靠握手更新 `last_seen`，TTL 只作容量回收，不对活跃度作承诺）；上线前定默认值并真机校准。
5. 转发场景下的 `traffic_role=forwarded` 已纳入契约；NAT/地址集合不可用的失败方向统一 `unknown`。

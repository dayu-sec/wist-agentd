# Doris 指标采集（P0：BE 存活 / 容量 / tablet）

> 状态：**P0 已落地**（2026-11-05）。域 `doris_metrics` 已在 `wist-metrics 0.17.0` 注册。
> 运行时与凭据 key 的规则见 [mysql-metrics.md](./mysql-metrics.md) §3 —— 与 MySQL 同一套。

## 1. 能力边界（重要）

| 本机有什么 | 能不能采 | 说明 |
|---|---|---|
| FE（含单机 FE+BE 混部） | ✅ | 连 FE 的 MySQL 协议口（默认 9030），读 `SHOW BACKENDS` |
| 只有 BE | ❌ | `SHOW BACKENDS` 是 **FE** 的命令；连 BE 拿不到集群视图 |

这条边界是**故意的**：与其在只有 BE 的机器上猜一个远端 FE 地址（会把「猜地址」的活搬回
控制面、也打开 SSRF 面），不如老实不出指标 —— `doctor` 的 `discovery.doris` 和
`event=DorisProbeNoEndpoint` 都会说清楚。

## 2. 采什么

| 指标 | 事实键 | 类型 | label |
|---|---|---|---|
| `doris_be_up` | `doris.be.up` | gauge | `be` |
| `doris_be_capacity_bytes` | `doris.be.capacity_bytes` | gauge | `be` |
| `doris_be_available_bytes` | `doris.be.available_bytes` | gauge | `be` |
| `doris_be_tablets` | `doris.be.tablets` | gauge | `be` |

`be` = `IP:HeartbeatPort`（BE 没了端口就退回 IP）。

**为什么按 BE 拆**：一台 FE 管多台 BE。只报合计会把「一台写满、其余空闲」看成
「整体还有 60%」，而这正是最需要被看见的时刻。

**掉线的 BE 只出 `up=0`**，不出容量与 tablet：那几个列此时是上一轮的残留或 0，
按 0 报等于伪造。

### 2.1 P1：BE 饱和度（2026-12-05）

仍然只用 `SHOW BACKENDS`，按 BE 拆；**列不存在就静默跳过**（兼容旧版本），存在但解析不了才记 warning。

| 指标 | 事实键 | 类型 | 来源列 |
|---|---|---|---|
| `doris_be_data_used_bytes` | `doris.be.data_used_bytes` | gauge | `DataUsedCapacity` |
| `doris_be_used_ratio` | `doris.be.used_ratio` | gauge | `UsedPct`（`47.7 %` → `0.477`） |
| `doris_be_max_disk_used_ratio` | `doris.be.max_disk_used_ratio` | gauge | `MaxDiskUsedPct` |
| `doris_be_mem_used_bytes` | `doris.be.mem_used_bytes` | gauge | `MemUsed` |
| `doris_be_mem_limit_bytes` | `doris.be.mem_limit_bytes` | gauge | `MemLimit` |
| `doris_be_cpu_cores` | `doris.be.cpu_cores` | gauge | `CpuCores` |
| `doris_be_running_queries` | `doris.be.running_queries` | gauge | `NumRunningQueries` |

## 3. 怎么连

```
用户：wist-probe
密码：/etc/wist-agentd/secrets/doris/<key>/password
CA  ：/etc/wist-agentd/secrets/doris/<key>/ca.pem（可选）
```

FE 上创建一个只读账号即可。采集器**只用** `SHOW BACKENDS`，所以按版本取最小权限：

- **Doris 4.x**：只 `CREATE USER`（默认的 `information_schema` / `mysql` 只读即可），不要再加 GRANT；
- **Doris 2.x / 3.x**：`SHOW BACKENDS` 需要节点级特权，用 `NODE_PRIV`（能看节点、但不能建删用户/库表）；
- **不要用 `ADMIN_PRIV`**：它等同集群管理员（建删用户、DROP 库表、GRANT），对只读探针是严重过权。

```sql
-- 账号名必须和 agentd 发送的完全一致：`wist-probe`（连字符）
CREATE USER 'wist-probe' IDENTIFIED BY '<随机密码>';
-- 仅 2.x / 3.x 需要；4.x 不需要任何 GRANT
GRANT NODE_PRIV ON *.*.* TO 'wist-probe';
```

> 内置的「采集审批 → 自动开通」（`db.provision.apply`）只 `CREATE USER`（4.x 默认权限
> 即可），**不授任何特权**，更不会授 `ADMIN_PRIV`。2.x/3.x 需要 `SHOW BACKENDS` 时，
> 由运维手工补：`GRANT NODE_PRIV ON *.*.* TO 'wist-probe';`。

## 4. 失败怎么表现

| 情况 | 表现 |
|---|---|
| 本机没有 FE | 不出现 `doris_metrics` 域（`doctor` 里一行说明） |
| `SHOW BACKENDS` 失败 / 返回空 | 整轮 `attempted=1 / failed=1`，不造样本 |
| 某台 BE `Alive=false` | 该 BE 只出 `doris_be_up=0`，并留一条「N / M 台 BE 未存活」warning |
| 容量列解析不了（非数字/未知单位） | 丢那一条 + warning，不猜 |

容量列在 `SHOW BACKENDS` 里是**带单位的人类可读串**（`1.000 TB`），
采集侧按 1024 进制换算成字节。

## 5. 测试

- 采集：假 `SqlTransport` 注入 `SHOW BACKENDS` 结果，覆盖按 BE 拆分、掉线 BE 只报 up、
  空列表、查询失败、容量单位解析；
- 自探：假 `DbProc` + 假握手，覆盖 FE 识别、BE 排除、HTTP 端口被握手筛掉；
- **真集群未跑**：本机没有 Doris；有环境时补 `#[ignore]` live 用例。

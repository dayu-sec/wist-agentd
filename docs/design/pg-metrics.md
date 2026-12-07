# PostgreSQL 指标采集（SQL 直采）

> 状态：**P0 已落地**（2026-11-05）。域 `pg_metrics` 已在 `wist-metrics 0.16.0` 注册。
> 运行时（host / docker-compose / k8s）与凭据 key 的规则见
> [mysql-metrics.md](./mysql-metrics.md) §3 —— 两个域**完全同一套**，本文只说 PG 自己的部分。

## 1. 与 MySQL 的关系

| 维度 | MySQL | PostgreSQL |
|---|---|---|
| 自探运行时（netns / 地址 / 凭据 key） | 共用 `discovery/db_source.rs` | 同上 |
| 传输 | `sqlx` mysql | `sqlx` postgres（同一个 crate、同一套 rustls） |
| 握手（"端口上真的是它吗"） | 读 Protocol 10 问候包 | 发 `SSLRequest`，收 `S` / `N` |
| 证据 | `[mysqld] port=` / `--port=` | `postgresql.conf port=` / `-p` |
| 查询通道 | `SqlTransport`（共用 trait） | 同上 |
| 凭据根目录 | `secrets/mysql/` | `secrets/postgres/` |

## 2. 采什么（P0 子集）

| 指标 | 事实键 | 类型 | 为什么在 P0 |
|---|---|---|---|
| `pg_up` | `pg.up` | gauge | 先知道库是活的 |
| `pg_uptime_seconds` | `pg.uptime.seconds` | gauge | 掉 0 = 刚重启，其它读数要重新解读 |
| `pg_connections_current` | `pg.connections.current` | gauge | 连接打满是「忽然全站慢」的头号原因 |
| `pg_connections_max` | `pg.connections.max` | gauge | 单看 current 判断不了余量 |
| `pg_database_size_bytes` | `pg.database.size_bytes` | gauge | 增长失控 / 归档没生效 |
| `pg_xact_commit_total` | `pg.xact.commit.total` | counter | TPS 分子 |
| `pg_xact_rollback_total` | `pg.xact.rollback.total` | counter | 回滚比例 = 业务在报错 |
| `pg_deadlocks_total` | `pg.deadlocks.total` | counter | 应用层并发写模式的直接证据 |
| `pg_temp_bytes_total` | `pg.temp.bytes.total` | counter | 临时文件暴涨 = 排序/哈希溢出，内存不足 |
| `pg_disk_read_bytes_total` | `pg.disk.read_bytes.total` | counter | 冷读突增 = 缓存失效或数据集变大 |
| `pg_cache_hit_bytes_total` | `pg.cache.hit_bytes.total` | counter | 与上一条配合算命中率 |
| `pg_replication_lag_seconds` | `pg.replication.lag_seconds` | gauge | 读写分离里唯一的「跟不跟得上」 |
| `pg_replication_running` | `pg.replication.running` | gauge | 延迟读数此时可能不可信 |

`blks_read` / `blks_hit` 是**块**计数，采集侧按 8 KiB 换算成字节上报：
消费方不需要知道 `BLCKSZ`，也不会因为哪天块大小变了而读到错量级。

**没进 P0 的**：`pg_stat_statements`（要装扩展）、autovacuum 进度（要
`pg_stat_progress_vacuum`，版本差异大）。其中锁等待、WAL、checkpoint 已在 P1 补上。

## 2.1 P1 诊断指标（2026-12-05）

P0 只回答「活着 / 大概多少」；P1 回答「为什么慢 / 会不会崩」。全部来自 `pg_stat_*`，
**不依赖扩展**；某组查询不可读时只丢该组指标并记 warning。

| 指标 | 事实键 | 类型 | 数据源 / 口径 |
|---|---|---|---|
| `pg_connections_client` | `pg.connections.client` | gauge `{state}` | `pg_stat_activity` **只数 `client backend`**；后台进程不算连接 |
| `pg_locks_blocked_sessions` | `pg.locks.blocked_sessions` | gauge | `pg_locks` 里 `granted = false` 的 distinct pid |
| `pg_locks_max_blocked_query_seconds` | `pg.locks.max_blocked_query_seconds` | gauge | 被阻塞会话里最久的 `query_start`（是查询总时长，不是纯锁等待） |
| `pg_xact_longest_seconds` | `pg.xact.longest_seconds` | gauge | 最久活动事务 |
| `pg_xact_idle_in_transaction_seconds` | `pg.xact.idle_in_transaction_seconds` | gauge | 最久 `idle in transaction` |
| `pg_wait_sessions` | `pg.wait.sessions` | gauge `{wait_type}` | `wait_event_type` 聚合（TopN 20） |
| `pg_checkpoint_requested_total` | `pg.checkpoint.requested.total` | counter | `pg_stat_bgwriter` |
| `pg_checkpoint_buffers_backend_total` | `pg.checkpoint.buffers_backend.total` | counter | 同上（后端被迫刷脏页） |
| `pg_wal_bytes_total` | `pg.wal.bytes.total` | counter By | `pg_stat_wal`（PG14+） |
| `pg_wal_buffers_full_total` | `pg.wal.buffers_full.total` | counter | 同上 |
| `pg_io_bytes_total` | `pg.io.bytes.total` | counter By `{op,backend}` | `pg_stat_io`（PG16+），`次数 × op_bytes` |
| `pg_temp_files_total` | `pg.temp.files.total` | counter | `pg_stat_database.temp_files` |
| `pg_dead_tuples` | `pg.dead_tuples` | gauge `{table}` | `pg_stat_user_tables`，**TopN 20** |
| `pg_xid_age` | `pg.xid.age` | gauge | `max(age(datfrozenxid))` |
| `pg_replication_slot_retained_bytes` | `pg.replication.slot_retained_bytes` | gauge By `{slot}` | `pg_replication_slots` |
| `pg_replication_slots_inactive` | `pg.replication.slots_inactive` | gauge | 同上 |
| `pg_archive_failed_total` | `pg.archive.failed.total` | counter | `pg_stat_archiver` |

两条纪律：**表级只出 TopN**；等待事件只到 `wait_event_type`。

版本与口径：

- `backend_type` 需要 PG10+；`pg_stat_wal` 需要 14+；`pg_stat_io` 需要 16+。
  低版本只**降级不出**对应指标（记一条 warning），不会伪造 0。
- `pg.connections.client` 的 `state` 已归一成 snake_case（`idle_in_transaction`）。
- `pg_connections_current` 只数 `client backend`，**不含 walsender**；
  如果“连接打满”也要覆盖复制连接，需要另行扩展口径。
- P1 每轮多了约 10 条查询；默认 5s 单轮超时在慢库/远端库上可能偏紧，
  可按现场调 `[postgres] timeout_ms`。

> `pg_connections_current` 保留，但口径已修正为 **client backend**（原来把 checkpointer /
> bgwriter 等后台进程也算进去，实测会把 2 个真实连接报成 7）。

## 3. 怎么连

```
用户：wist-probe
密码：/etc/wist-agentd/secrets/postgres/<key>/password   （0400，属主 root）
CA  ：/etc/wist-agentd/secrets/postgres/<key>/ca.pem      （可选）
```

`<key>` 与 MySQL 同一套（`port-5432` / `pod-<ns>-<pg>` / `container-<name>`；容器名拿不到退 `container-<id>`）。

只读账号与 `pg_hba.conf`：

```sql
-- 账号名必须和 agentd 发送的完全一致（`wist-probe`，带连字符，所以要加引号）
CREATE ROLE "wist-probe" LOGIN PASSWORD '<随机密码>';
GRANT pg_monitor TO "wist-probe";
-- pg_monitor 覆盖 pg_stat_* 与 pg_read_all_settings，不需要 superuser
```

> 内置的「采集审批 → 自动开通」（`db.provision.apply`）不会发送明文密码：agentd 在本地
> 计算 `SCRAM-SHA-256$<iter>:<salt>$<stored>:<server>` verifier，直接
> `ALTER ROLE ... PASSWORD '<verifier>'`。这样 `log_statement=all`、`pg_stat_statements`、
> `pg_stat_activity` 只看得到 verifier，明文只留在本机 `0400` 的密码文件里。
>
> **前提**：该实例的 `pg_hba.conf` 对 `wist-probe` 用 `scram-sha-256`（PG14+ 默认）。
> 若站点仍是 `md5`，SCRAM verifier 无法参与 md5 认证 —— 要么把这条 hba 改成 `scram-sha-256`，
> 要么改用手工投放明文密码（自动开通会拒）。

```
# pg_hba.conf：host 上走近回环；容器 / k8s 走节点地址
host    all    "wist-probe"    127.0.0.1/32    scram-sha-256
host    all    "wist-probe"    10.0.0.0/8      scram-sha-256   # 按你的节点 / pod CIDR 收窄
```

> 容器 / k8s 下 agentd 从**宿主侧**连 pod IP，PG 看到的来源不是 `127.0.0.1`。
> 只写 `127.0.0.1/32` 会出现「密码对、还是连不上」——和 MySQL 那边是同一类坑。

两点实现口径（真库跑出来的，别改回去）：

- **连接库固定为 `postgres`（维护库）**：探针账号不属于任何业务库，不指定 `dbname` 时
  libpq / sqlx 会按**用户名**找库，直接 `database "wist-probe" does not exist` 整轮失败；
- **事务 / IO / 库大小按实例汇总**（`pg_stat_database` 里除 `template0/1` 的行求和）：
  指标名没有 `database` label，若只看 `current_database()`（= 维护库），读数会少一个量级。
  `sum(bigint)` 在 PG 里是 `numeric`，SQL 里必须显式 `::bigint`，否则采集侧的类型解析会丢列。

## 4. 证据与握手

- 证据：`-D <datadir>/postgresql.conf` 的 `port =`（最权威）→ 常见发行版路径
  （`/etc/postgresql/*/main/postgresql.conf`、`/var/lib/pgsql/data/…`）→ 命令行 `-p` → 监听端口；
- 握手：发 `SSLRequest`（长度 8 + 魔数 80877103），收一个 `S`（支持 TLS）或 `N`（不支持）。
  两种都是 PG，其它响应直接判「不是」；
- 排除项：`pgbouncer` / `psql` / `pg_dump` / `pg_basebackup` / `pg_ctl` / `postgres_exporter`
  —— 它们说 PG 协议，采它们会把「池子的统计」当成「数据库的统计」。

## 5. 失败怎么表现

与 MySQL 同一张表（见 [mysql-metrics.md](./mysql-metrics.md) §5），PG 侧额外两条：

| 情况 | 表现 |
|---|---|
| 主库（不在恢复中） | **不出** `pg_replication_*`（不补 0） |
| 备库但还没回放过事务 | `pg_replication_running = 0`，**不出**延迟（NULL ≠ 0） |
| `pg_stat_database` 无权限 | 只丢事务/IO 那几条 + warning，其余照出 |

## 6. 测试

- 采集逻辑：假 `SqlTransport` 注入结果集，覆盖主库 / 备库 / 未回放 / 状态查询失败 /
  统计查询失败 / 缺列（`max_connections`）/ 密码文件缺失；
- 自探：假 `DbProc` + 假握手，覆盖 `-D` 配置端口、argv 端口、pod IP + pod key、pooler 排除、
  conf 解析（注释 / 引号）；
- **真库 live**（`src/telemetry/metrics/postgres_live.rs`，默认 `#[ignore]`）：一条命令起库、
  建只读账号、跑三条用例（实采指标 / 错误密码不伪造 0 / SSLRequest 指纹）：

  ```bash
  dev/verify-pg-metrics.sh                  # 用完保留容器，WIST_PG_KEEP=0 自动删
  ```

  `2026-11-07` 实测（Docker `postgres:16`，账号 `wist-probe` + `pg_monitor`）：3/3 通过；
  采集层只需要能连到 PG，**不需要 Linux、不需要网关、不需要安装包**。
- **未覆盖**：自探读 `/proc/<pid>/net/tcp`，只有 Linux 有 —— 在 macOS 上跑 agentd 时
  PG 不会被自探发现（采集逻辑本身没问题，是「找不到候选」）。

//! PostgreSQL 指标采集：SQL 直采，只读。
//!
//! 与 [`super::mysql`] 共用查询通道与事实收集器（[`super::mysql::SqlTransport`]），
//! 差别只在 SQL 与指标映射：PG 没有 `SHOW GLOBAL STATUS`，读数来自
//! `pg_stat_activity` / `pg_stat_database` / `pg_settings` / 恢复状态函数。
//!
//! 目标身份：`postgres:<host>:<port>`（host 实例）或 `postgres:<凭据 key>`
//! （容器，pod 重建换 IP 不断档）。凭据与 MySQL 同一套规则，只是根目录换成
//! `secrets/postgres/`。
//!
//! 三条不变量与 MySQL 一致：**不伪造 0**、不是备库就不出复制序列、整轮失败记
//! `attempted = 1 / failed = 1`。

use std::collections::BTreeMap;
use std::time::Duration;

use wist_contracts::discovery::StringKeyValue;

use super::collection::ProbeResult;
use super::mysql::{BoxFuture, Facts, Row, SqlTransport};
use super::runtime::{MetricsCollectionTargetSample, MetricsLabeledFact};

/// 采集域：与 `wist_metrics::spec` 里 `pg_metrics` 对应。
pub const COLLECTION_KIND: &str = "pg_metrics";

/// 只读账号名：与其它探针一致。
pub const PG_PROBE_USERNAME: &str = "wist-probe";

/// 凭据根目录（Secret / 配置文件挂载点）。
pub const PG_SECRET_ROOT: &str = "/etc/wist-agentd/secrets/postgres";

const DEFAULT_TIMEOUT_MS: u64 = 5_000;

/// PostgreSQL 的块大小（`blks_read` / `blks_hit` 的单位），换算成字节上报。
const PG_BLOCK_BYTES: i64 = 8192;

pub fn secret_dir_for_key(key: &str) -> String {
    format!("{PG_SECRET_ROOT}/{key}")
}

pub fn password_file_for_key(key: &str) -> String {
    format!("{}/password", secret_dir_for_key(key))
}

pub fn ca_file_for_key(key: &str) -> String {
    format!("{}/ca.pem", secret_dir_for_key(key))
}

/// 一套实例的连接库名：探针账号不带任何业务库，连维护库（每套 PG 都有）。
///
/// 不指定 `dbname` 时 libpq / sqlx 会按**用户名**找库，而 `wist-probe` 不是业务库，
/// 于是每次采集都会以 `database "wist-probe" does not exist` 整轮失败。
const DEFAULT_CONNECT_DATABASE: &str = "postgres";

/// TLS 策略（与 MySQL 同义）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsMode {
    Prefer,
    VerifyCa,
}

/// 一个待采的 PostgreSQL 实例。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgProbeConfig {
    pub host: String,
    pub port: u16,
    /// 连接库名：只作为「登进去的入口」，读数按实例汇总（见 `DATABASE_SQL`）。
    pub database: String,
    pub timeout: Duration,
    pub interval: Duration,
    pub tls: TlsMode,
    pub password_file: String,
    pub ca_file: Option<String>,
    pub credential_key: String,
    instance_id: String,
}

impl PgProbeConfig {
    pub fn new(host: impl Into<String>, port: u16, timeout_ms: u64, interval_ms: u64) -> Self {
        let host = host.into();
        let key = format!("port-{port}");
        Self {
            tls: TlsMode::Prefer,
            password_file: password_file_for_key(&key),
            ca_file: None,
            credential_key: key,
            instance_id: format!("postgres:{host}:{port}"),
            port,
            host,
            database: DEFAULT_CONNECT_DATABASE.to_string(),
            timeout: Duration::from_millis(timeout_ms.max(1)),
            interval: Duration::from_millis(interval_ms.max(1)),
        }
    }

    pub fn with_identity(mut self, credential_key: &str, instance_id: String) -> Self {
        self.credential_key = credential_key.to_string();
        self.password_file = password_file_for_key(credential_key);
        self.ca_file = None;
        self.instance_id = instance_id;
        self
    }

    pub fn instance(&self) -> String {
        self.instance_id.clone()
    }

    fn addr(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

/// 自探结果的调优参数。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgTargetSettings {
    pub timeout: Duration,
    pub interval: Duration,
}

impl Default for PgTargetSettings {
    fn default() -> Self {
        Self {
            timeout: Duration::from_millis(DEFAULT_TIMEOUT_MS),
            interval: Duration::from_secs(30),
        }
    }
}

/// 把自探结果翻译成采集配置。
pub fn targets_from_discovery(
    snapshot: Option<&wist_contracts::discovery::DiscoverySnapshot>,
    settings: &PgTargetSettings,
) -> Vec<PgProbeConfig> {
    let Some(snapshot) = snapshot else {
        return Vec::new();
    };
    targets_from_instances(
        crate::discovery::pg_source::resolve_from_snapshot(snapshot),
        settings,
    )
}

pub fn targets_from_instances(
    instances: Vec<crate::discovery::pg_source::PgInstanceEntry>,
    settings: &PgTargetSettings,
) -> Vec<PgProbeConfig> {
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    for instance in instances {
        if !seen.insert(instance.instance()) {
            continue;
        }
        let mut config = PgProbeConfig::new(
            &instance.host,
            instance.port,
            settings.timeout.as_millis() as u64,
            settings.interval.as_millis() as u64,
        )
        .with_identity(&instance.credential_key, instance.instance());
        let ca = ca_file_for_key(&instance.credential_key);
        if std::path::Path::new(&ca).is_file() {
            config.tls = TlsMode::VerifyCa;
            config.ca_file = Some(ca);
        }
        log::debug!(
            "event=PgTargetResolved target=\"{}\" addr=\"{}\" credential=\"{}\" evidence={} confidence={}",
            config.instance(),
            config.addr(),
            instance.credential_key,
            instance.evidence,
            instance.confidence
        );
        out.push(config);
    }
    out
}

// ---------------------------------------------------------------------------
// 查询
// ---------------------------------------------------------------------------

/// 一台实例一轮要跑的三条查询。刻意都用 `pg_stat_*`，不依赖任何扩展。
const SERVER_SQL: &str = "SELECT extract(epoch from now() - pg_postmaster_start_time())::bigint AS uptime, \
     current_setting('max_connections') AS max_connections, pg_is_in_recovery() AS in_recovery";
const ACTIVITY_SQL: &str = "SELECT count(*) AS connections FROM pg_stat_activity \
     WHERE backend_type = 'client backend'";
/// 连接按状态拆开：`idle in transaction` 是「拿着事务不提交」的直接证据。
const ACTIVITY_STATE_SQL: &str = "SELECT COALESCE(state, 'unknown') AS state, count(*) AS count \
     FROM pg_stat_activity WHERE backend_type = 'client backend' GROUP BY 1 ORDER BY 2 DESC";
/// 被锁阻塞的会话数与最久等待：`pg_locks` 里 `granted = false` 的行。
const LOCK_SQL: &str = "SELECT count(DISTINCT l.pid) AS blocked, \
     COALESCE(max(EXTRACT(EPOCH FROM now() - a.query_start)), 0)::bigint AS max_blocked_query \
     FROM pg_locks l JOIN pg_stat_activity a ON a.pid = l.pid WHERE NOT l.granted";
/// 最久事务 / 最久 `idle in transaction`。
const XACT_SQL: &str = "SELECT COALESCE(max(EXTRACT(EPOCH FROM now() - xact_start)), 0)::bigint AS longest, \
     COALESCE(max(EXTRACT(EPOCH FROM now() - state_change)) \
       FILTER (WHERE state = 'idle in transaction'), 0)::bigint AS idle_in_tx \
     FROM pg_stat_activity WHERE backend_type = 'client backend' AND xact_start IS NOT NULL";
/// 等待事件只到 `wait_event_type`；TopN 防止异常分布把基数拉高。
const WAIT_SQL: &str = "SELECT wait_event_type, count(*) AS count FROM pg_stat_activity \
     WHERE backend_type = 'client backend' AND wait_event_type IS NOT NULL \
     GROUP BY 1 ORDER BY 2 DESC LIMIT 20";
/// PG17+：`checkpoints_req` 拆到 `pg_stat_checkpointer`（`num_requested`），
/// 「后端自己写的 buffer 数」从 `pg_stat_bgwriter.buffers_backend` 挪到
/// `pg_stat_io`（client backend / relation / normal 的 `writes`）。
/// 列名仍别名为老名字，映射与单测不用跟着版本分叉。
const CHECKPOINTER_SQL: &str = "SELECT \
     (SELECT num_requested FROM pg_stat_checkpointer) AS checkpoints_req, \
     COALESCE((SELECT sum(writes) FROM pg_stat_io \
       WHERE backend_type = 'client backend' AND object = 'relation' \
         AND context = 'normal'), 0)::bigint AS buffers_backend";
/// PG16 及以前：两个都在 `pg_stat_bgwriter`。
const BGWRITER_SQL: &str = "SELECT checkpoints_req, buffers_backend FROM pg_stat_bgwriter";
const WAL_SQL: &str = "SELECT wal_bytes::bigint AS wal_bytes, wal_buffers_full FROM pg_stat_wal";
/// PG17+：`pg_stat_io` 直接给字节列（`op_bytes` 在 18 已被移除）。
/// `evictions` 在 17+ 只有次数、没有字节口径，所以这里不出 `evict_bytes`。
const IO_BYTES_SQL: &str = "SELECT backend_type, \
     COALESCE(sum(read_bytes), 0)::bigint AS read_bytes, \
     COALESCE(sum(write_bytes), 0)::bigint AS write_bytes, \
     COALESCE(sum(extend_bytes), 0)::bigint AS extend_bytes \
     FROM pg_stat_io GROUP BY backend_type";
/// PG16：只有块计数 + `op_bytes`（块大小）。
const IO_SQL: &str = "SELECT backend_type, \
     COALESCE(sum(reads * op_bytes), 0)::bigint AS read_bytes, \
     COALESCE(sum(writes * op_bytes), 0)::bigint AS write_bytes, \
     COALESCE(sum(extends * op_bytes), 0)::bigint AS extend_bytes, \
     COALESCE(sum(evictions * op_bytes), 0)::bigint AS evict_bytes \
     FROM pg_stat_io GROUP BY backend_type";
/// 死元组 TopN：只对 TopN 打 `table` label，避免几千张表的基数。
const DEAD_TUPLE_SQL: &str = "SELECT schemaname || '.' || relname AS table_name, n_dead_tup \
     FROM pg_stat_user_tables WHERE n_dead_tup > 0 ORDER BY n_dead_tup DESC LIMIT 20";
const XID_SQL: &str =
    "SELECT COALESCE(max(age(datfrozenxid)), 0)::bigint AS xid_age FROM pg_database";
const SLOT_SQL: &str = "SELECT slot_name, active, \
     COALESCE(pg_wal_lsn_diff(pg_current_wal_lsn(), restart_lsn), 0)::bigint AS retained_bytes \
     FROM pg_replication_slots";
const ARCHIVE_SQL: &str = "SELECT failed_count FROM pg_stat_archiver";
/// 事务 / IO / 库大小：按**实例**汇总（除模板库外），不带库 label。
///
/// 探针账号不属于任何业务库，指标也没有 `database` label；若只看 `current_database()`
/// （就是连接用的维护库），事务与 IO 会变成 `postgres` 这个小库的读数 —— 看着正常、
/// 实际错了一个量级。列名保持不变，映射与单测不用动。
const DATABASE_SQL: &str = "SELECT COALESCE(sum(xact_commit), 0)::bigint AS xact_commit, \
     COALESCE(sum(xact_rollback), 0)::bigint AS xact_rollback, \
     COALESCE(sum(deadlocks), 0)::bigint AS deadlocks, \
     COALESCE(sum(temp_bytes), 0)::bigint AS temp_bytes, \
     COALESCE(sum(blks_read), 0)::bigint AS blks_read, \
     COALESCE(sum(blks_hit), 0)::bigint AS blks_hit, \
     COALESCE(sum(temp_files), 0)::bigint AS temp_files, \
     COALESCE(sum(pg_database_size(datname)), 0)::bigint AS size_bytes \
     FROM pg_stat_database WHERE datname NOT IN ('template0', 'template1')";
const REPLICA_SQL: &str =
    "SELECT extract(epoch from now() - pg_last_xact_replay_timestamp()) AS lag_seconds";

pub(super) async fn collect_with(
    transport: &mut dyn SqlTransport,
    config: &PgProbeConfig,
) -> ProbeResult {
    let mut warnings = Vec::new();

    let server = match transport.query(SERVER_SQL).await {
        Ok(rows) => first_row(rows),
        Err(err) => {
            return ProbeResult {
                targets: Vec::new(),
                attempted: 1,
                failed: 1,
                last_error: Some(format!("状态查询失败：{err}")),
                warnings,
            };
        }
    };
    let Some(server) = server else {
        return ProbeResult {
            targets: Vec::new(),
            attempted: 1,
            failed: 1,
            last_error: Some("状态查询没有返回行".to_string()),
            warnings,
        };
    };

    let (activity, activity_missing) = match transport.query(ACTIVITY_SQL).await {
        // 0 行与“读失败”同一个后果（本轮没有连接数），但原因不同：只说一句，
        // 不要留给逐列的 `查询结果缺少 connections`。
        Ok(rows) if rows.is_empty() => {
            warnings.push("pg_stat_activity 没有返回行（连接数本轮缺失）".to_string());
            (Row::new(), true)
        }
        Ok(rows) => (first_row(rows).unwrap_or_default(), false),
        Err(err) => {
            warnings.push(format!("pg_stat_activity 不可读：{err}（连接数本轮缺失）"));
            (Row::new(), true)
        }
    };
    let (database, database_missing) = match transport.query(DATABASE_SQL).await {
        Ok(rows) if rows.is_empty() => {
            warnings.push("pg_stat_database 没有返回行（事务 / IO / 库大小本轮缺失）".to_string());
            (Row::new(), true)
        }
        Ok(rows) => (first_row(rows).unwrap_or_default(), false),
        Err(err) => {
            warnings.push(format!(
                "pg_stat_database 不可读：{err}（事务与 IO 指标本轮缺失）"
            ));
            (Row::new(), true)
        }
    };

    let mut facts = Facts::default();
    let mut labeled_facts: Vec<MetricsLabeledFact> = Vec::new();
    facts.push("pg.up", "1");
    int_fact(&mut facts, &server, "uptime", "pg.uptime.seconds");
    int_fact(&mut facts, &server, "max_connections", "pg.connections.max");
    if !activity_missing {
        int_fact(
            &mut facts,
            &activity,
            "connections",
            "pg.connections.current",
        );
    }
    if !database_missing {
        int_fact(&mut facts, &database, "xact_commit", "pg.xact.commit.total");
        int_fact(
            &mut facts,
            &database,
            "xact_rollback",
            "pg.xact.rollback.total",
        );
        int_fact(&mut facts, &database, "deadlocks", "pg.deadlocks.total");
        int_fact(&mut facts, &database, "temp_bytes", "pg.temp.bytes.total");
        // 临时文件**个数**：大量小排序落盘会被字节总量稀释，个数更敏感。
        int_fact(&mut facts, &database, "temp_files", "pg.temp.files.total");
        int_fact(
            &mut facts,
            &database,
            "size_bytes",
            "pg.database.size_bytes",
        );
        // 块计数换算成字节：消费方不需要知道 `BLCKSZ`。
        bytes_from_blocks(
            &mut facts,
            &database,
            "blks_read",
            "pg.disk.read_bytes.total",
        );
        bytes_from_blocks(
            &mut facts,
            &database,
            "blks_hit",
            "pg.cache.hit_bytes.total",
        );
    }

    collect_diagnostics(transport, &mut facts, &mut labeled_facts, &mut warnings).await;

    // 复制：只在备库上有意义。主库不出这两条（不补 0）。
    let in_recovery = match server.get("in_recovery") {
        Some(value) => value.eq_ignore_ascii_case("true") || value.trim() == "1",
        None => {
            // 缺这一列时绝不能默认「主库」了事：那会让备库的复制断掉静默消失。
            warnings.push("状态查询缺少 in_recovery：本轮不出复制指标".to_string());
            false
        }
    };
    if in_recovery {
        match transport.query(REPLICA_SQL).await {
            Ok(rows) => match first_row(rows).and_then(|row| row.get("lag_seconds").cloned()) {
                Some(lag) if !lag.trim().is_empty() => {
                    facts.push("pg.replication.running", "1");
                    facts.push("pg.replication.lag_seconds", lag.trim());
                }
                _ => {
                    // 备库但还没有可用的回放位点：如实说「在恢复、但没有延迟读数」。
                    facts.push("pg.replication.running", "0");
                    warnings.push("备库尚未回放过事务：本轮不出复制延迟".to_string());
                }
            },
            Err(err) => {
                facts.push("pg.replication.running", "0");
                warnings.push(format!("复制状态不可读：{err}"));
            }
        }
    }

    warnings.extend(facts.warnings);
    ProbeResult {
        targets: vec![sample(config, facts.facts, labeled_facts)],
        attempted: 1,
        failed: 0,
        last_error: None,
        warnings,
    }
}

/// P1 诊断面：每一组独立降级 —— 某条查询不可读只丢它自己的指标。
async fn collect_diagnostics(
    transport: &mut dyn SqlTransport,
    facts: &mut Facts,
    labeled: &mut Vec<MetricsLabeledFact>,
    warnings: &mut Vec<String>,
) {
    // 1) 连接按状态
    for row in optional_rows(
        transport,
        ACTIVITY_STATE_SQL,
        "连接状态（pg_stat_activity）",
        warnings,
    )
    .await
    {
        let (Some(state), Some(count)) = (row.get("state"), int_of(&row, "count")) else {
            warnings.push("连接状态行的 state/count 读不出来".to_string());
            continue;
        };
        // PG 的状态里有空格 / 括号：收敛成闭集，别把原始文本直接塞进 label。
        let state = normalize_connection_state(state);
        if state.is_empty() {
            continue;
        }
        labeled.push(labeled_fact(
            "pg.connections.client",
            &count.to_string(),
            &[("state", state)],
        ));
    }

    // 2) 锁阻塞 + 最久等待
    if let Some(row) =
        first_row(optional_rows(transport, LOCK_SQL, "锁等待（pg_locks）", warnings).await)
    {
        int_fact(facts, &row, "blocked", "pg.locks.blocked_sessions");
        int_fact(
            facts,
            &row,
            "max_blocked_query",
            "pg.locks.max_blocked_query_seconds",
        );
    }

    // 3) 长事务 / idle in transaction
    if let Some(row) = first_row(
        optional_rows(
            transport,
            XACT_SQL,
            "事务时长（pg_stat_activity）",
            warnings,
        )
        .await,
    ) {
        int_fact(facts, &row, "longest", "pg.xact.longest_seconds");
        int_fact(
            facts,
            &row,
            "idle_in_tx",
            "pg.xact.idle_in_transaction_seconds",
        );
    }

    // 4) 等待事件分布
    for row in optional_rows(
        transport,
        WAIT_SQL,
        "等待事件（pg_stat_activity）",
        warnings,
    )
    .await
    {
        let (Some(kind), Some(count)) = (row.get("wait_event_type"), int_of(&row, "count")) else {
            continue;
        };
        if kind.trim().is_empty() {
            continue;
        }
        labeled.push(labeled_fact(
            "pg.wait.sessions",
            &count.to_string(),
            &[("wait_type", kind.clone())],
        ));
    }

    // 5) checkpoint / WAL
    if let Some(row) = first_row(
        optional_rows_any(
            transport,
            &[CHECKPOINTER_SQL, BGWRITER_SQL],
            "检查点（pg_stat_checkpointer / pg_stat_bgwriter）",
            warnings,
        )
        .await,
    ) {
        int_fact(
            facts,
            &row,
            "checkpoints_req",
            "pg.checkpoint.requested.total",
        );
        int_fact(
            facts,
            &row,
            "buffers_backend",
            "pg.checkpoint.buffers_backend.total",
        );
    }
    if let Some(row) =
        first_row(optional_rows(transport, WAL_SQL, "WAL（pg_stat_wal）", warnings).await)
    {
        int_fact(facts, &row, "wal_bytes", "pg.wal.bytes.total");
        int_fact(facts, &row, "wal_buffers_full", "pg.wal.buffers_full.total");
    }

    // 6) IO 按进程类型（PG16 块计数×块大小；PG17+ 直接给字节）
    for row in optional_rows_any(
        transport,
        &[IO_BYTES_SQL, IO_SQL],
        "IO（pg_stat_io）",
        warnings,
    )
    .await
    {
        let Some(backend) = row.get("backend_type") else {
            continue;
        };
        for (column, op) in [
            ("read_bytes", "read"),
            ("write_bytes", "write"),
            ("extend_bytes", "extend"),
            ("evict_bytes", "evict"),
        ] {
            if let Some(value) = int_of(&row, column) {
                labeled.push(labeled_fact(
                    "pg.io.bytes.total",
                    &value.to_string(),
                    &[("op", op.to_string()), ("backend", backend.clone())],
                ));
            }
        }
    }

    // 7) 死元组 TopN
    for row in optional_rows(
        transport,
        DEAD_TUPLE_SQL,
        "死元组（pg_stat_user_tables）",
        warnings,
    )
    .await
    {
        let (Some(table), Some(dead)) = (row.get("table_name"), int_of(&row, "n_dead_tup")) else {
            continue;
        };
        labeled.push(labeled_fact(
            "pg.dead_tuples",
            &dead.to_string(),
            &[("table", table.clone())],
        ));
    }

    // 8) xid age
    if let Some(row) =
        first_row(optional_rows(transport, XID_SQL, "xid age（pg_database）", warnings).await)
    {
        int_fact(facts, &row, "xid_age", "pg.xid.age");
    }

    // 9) 复制槽：保留字节 + inactive 个数
    let slots = optional_rows(
        transport,
        SLOT_SQL,
        "复制槽（pg_replication_slots）",
        warnings,
    )
    .await;
    let mut inactive = 0i64;
    for row in &slots {
        let Some(slot) = row.get("slot_name") else {
            continue;
        };
        if let Some(bytes) = int_of(row, "retained_bytes") {
            labeled.push(labeled_fact(
                "pg.replication.slot_retained_bytes",
                &bytes.to_string(),
                &[("slot", slot.clone())],
            ));
        }
        let active = row
            .get("active")
            .map(|value| value.eq_ignore_ascii_case("true") || value.trim() == "1")
            .unwrap_or(false);
        if !active {
            inactive += 1;
        }
    }
    if !slots.is_empty() {
        facts.push("pg.replication.slots_inactive", &inactive.to_string());
    }

    // 10) 归档失败
    if let Some(row) =
        first_row(optional_rows(transport, ARCHIVE_SQL, "归档（pg_stat_archiver）", warnings).await)
    {
        int_fact(facts, &row, "failed_count", "pg.archive.failed.total");
    }
}

/// 可选查询：失败只记 warning 并返回空集，不影响其它指标。
async fn optional_rows(
    transport: &mut dyn SqlTransport,
    sql: &'static str,
    label: &str,
    warnings: &mut Vec<String>,
) -> Vec<Row> {
    match transport.query(sql).await {
        Ok(rows) => rows,
        Err(err) => {
            warnings.push(format!("{label} 不可读：{err}（相关指标本轮缺失）"));
            Vec::new()
        }
    }
}

fn int_of(row: &Row, column: &str) -> Option<i64> {
    row.get(column)?.trim().parse().ok()
}

/// 同一指标在**不同大版本**上换了表 / 列名时的取数：按顺序试，第一个能跑的就用。
///
/// 全部失败才记一条 warning，且把**每条**错误都带上 —— 只留最后一条会让告警指向错方向
/// （PG 18 上「`checkpoints_req` 不存在」比「关系不存在」难读得多，而真正要改的是前者）。
async fn optional_rows_any(
    transport: &mut dyn SqlTransport,
    sqls: &[&'static str],
    label: &str,
    warnings: &mut Vec<String>,
) -> Vec<Row> {
    let mut errors = Vec::new();
    for sql in sqls {
        match transport.query(sql).await {
            Ok(rows) => return rows,
            Err(err) => errors.push(err),
        }
    }
    if !errors.is_empty() {
        warnings.push(format!(
            "{label} 不可读：{}（相关指标本轮缺失）",
            errors.join("；")
        ));
    }
    Vec::new()
}

/// `pg_stat_activity.state` → 闭集（值里有空格/括号，不适合直接做 label）。
fn normalize_connection_state(raw: &str) -> String {
    match raw.trim() {
        "active" => "active".to_string(),
        "idle" => "idle".to_string(),
        "idle in transaction" => "idle_in_transaction".to_string(),
        "idle in transaction (aborted)" => "idle_in_transaction_aborted".to_string(),
        "fastpath function call" => "fastpath_function_call".to_string(),
        "disabled" => "disabled".to_string(),
        other => other.replace(' ', "_"),
    }
}

fn labeled_fact(key: &str, value: &str, labels: &[(&str, String)]) -> MetricsLabeledFact {
    MetricsLabeledFact {
        key: key.to_string(),
        value: value.to_string(),
        labels: labels
            .iter()
            .map(|(key, value)| StringKeyValue::new(*key, value.clone()))
            .collect(),
    }
}

fn first_row(rows: Vec<Row>) -> Option<Row> {
    rows.into_iter().next()
}

fn int_fact(facts: &mut Facts, row: &Row, column: &str, fact_key: &str) {
    let Some(raw) = row.get(column) else {
        facts.warnings.push(format!("查询结果缺少 {column}"));
        return;
    };
    match raw.trim().parse::<i64>() {
        Ok(value) => facts.push(fact_key, &value.to_string()),
        Err(_) => facts.warnings.push(format!("{column} 不是整数：{raw}")),
    }
}

fn bytes_from_blocks(facts: &mut Facts, row: &Row, column: &str, fact_key: &str) {
    let Some(raw) = row.get(column) else {
        facts.warnings.push(format!("查询结果缺少 {column}"));
        return;
    };
    match raw.trim().parse::<i64>() {
        Ok(blocks) => facts.push(
            fact_key,
            &(blocks.saturating_mul(PG_BLOCK_BYTES)).to_string(),
        ),
        Err(_) => facts.warnings.push(format!("{column} 不是整数：{raw}")),
    }
}

fn sample(
    config: &PgProbeConfig,
    facts: Vec<StringKeyValue>,
    labeled: Vec<MetricsLabeledFact>,
) -> MetricsCollectionTargetSample {
    let instance = config.instance();
    MetricsCollectionTargetSample {
        candidate_id: instance.clone(),
        target_ref: instance.clone(),
        status: "succeeded".to_string(),
        last_error: None,
        resource_ref: instance,
        execution_hints: Vec::new(),
        runtime_facts: facts,
        labeled_facts: labeled,
    }
}

// ---------------------------------------------------------------------------
// 真传输：sqlx
// ---------------------------------------------------------------------------

use sqlx::Connection as _;

pub(super) async fn probe_once(config: &PgProbeConfig) -> ProbeResult {
    let password = match tokio::fs::read_to_string(&config.password_file).await {
        Ok(text) => text.trim().to_string(),
        Err(err) => {
            return failed(
                config,
                format!(
                    "读不到密码文件 {}：{err}（该实例未投放凭据）",
                    config.password_file
                ),
            );
        }
    };

    let mut options = sqlx::postgres::PgConnectOptions::new()
        .host(&config.host)
        .port(config.port)
        .database(&config.database)
        .username(PG_PROBE_USERNAME)
        .password(&password)
        .application_name("wist-agentd");
    options = match (config.tls, config.ca_file.as_deref()) {
        (TlsMode::VerifyCa, Some(ca)) => options
            .ssl_mode(sqlx::postgres::PgSslMode::VerifyCa)
            .ssl_root_cert(std::path::Path::new(ca)),
        (TlsMode::VerifyCa, None) => {
            return failed(
                config,
                format!(
                    "实例 {} 要求校验服务端证书，但没有配置 ca.pem",
                    config.instance()
                ),
            );
        }
        (TlsMode::Prefer, _) => options.ssl_mode(sqlx::postgres::PgSslMode::Prefer),
    };

    let connect = sqlx::PgConnection::connect_with(&options);
    let mut conn = match tokio::time::timeout(config.timeout, connect).await {
        Ok(Ok(conn)) => conn,
        Ok(Err(err)) => return failed(config, format!("连接 {} 失败：{err}", config.addr())),
        Err(_) => {
            return failed(
                config,
                format!(
                    "连接 {} 超时（{}ms）",
                    config.addr(),
                    config.timeout.as_millis()
                ),
            );
        }
    };

    // 会话级超时：`SET` 不接受绑定参数，用 `set_config`。
    if let Err(err) = sqlx::query("SELECT set_config('statement_timeout', $1, false)")
        .bind(format!("{}ms", config.timeout.as_millis()))
        .execute(&mut conn)
        .await
    {
        log::debug!("event=PgSessionGuardIgnored detail=\"{err}\"");
    }

    let mut transport = PgTransport { conn };
    match tokio::time::timeout(config.timeout, collect_with(&mut transport, config)).await {
        Ok(result) => result,
        Err(_) => failed(
            config,
            format!(
                "采集 {} 超时（{}ms）",
                config.addr(),
                config.timeout.as_millis()
            ),
        ),
    }
}

/// 整轮失败时也要留下一条逐目标结果：网关按 `target_ref` 把结果 join 回实例，
/// 否则页面只能显示一句采集面级的聚合错误，定位不到是哪个实例。
fn failed(config: &PgProbeConfig, error: String) -> ProbeResult {
    ProbeResult {
        targets: vec![super::collection::failed_target(&config.instance(), &error)],
        attempted: 1,
        failed: 1,
        last_error: Some(error),
        warnings: Vec::new(),
    }
}

struct PgTransport {
    conn: sqlx::PgConnection,
}

impl SqlTransport for PgTransport {
    fn query(&mut self, sql: &'static str) -> BoxFuture<'_, Result<Vec<Row>, String>> {
        Box::pin(async move {
            let rows = sqlx::query(sql)
                .fetch_all(&mut self.conn)
                .await
                .map_err(|err| err.to_string())?;
            Ok(rows.iter().map(to_row).collect())
        })
    }
}

fn to_row(row: &sqlx::postgres::PgRow) -> Row {
    use sqlx::{Column, Row as _};
    let mut out = BTreeMap::new();
    for (index, column) in row.columns().iter().enumerate() {
        if let Some(value) = cell(row, index) {
            out.insert(column.name().to_string(), value);
        }
    }
    out
}

/// PG 的列类型随版本/查询而变（bigint / numeric / bool / text），按「谁解析得动用谁」。
fn cell(row: &sqlx::postgres::PgRow, index: usize) -> Option<String> {
    use sqlx::Row as _;
    if let Ok(value) = row.try_get::<Option<String>, _>(index) {
        return value;
    }
    if let Ok(value) = row.try_get::<Option<i64>, _>(index) {
        return value.map(|value| value.to_string());
    }
    if let Ok(value) = row.try_get::<Option<f64>, _>(index) {
        return value.map(|value| value.to_string());
    }
    if let Ok(value) = row.try_get::<Option<bool>, _>(index) {
        return value.map(|value| value.to_string());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Fake {
        answers: std::sync::Mutex<BTreeMap<&'static str, Result<Vec<Row>, String>>>,
    }

    impl Fake {
        fn with(mut self, sql: &'static str, answer: Result<Vec<Row>, String>) -> Self {
            self.answers.get_mut().unwrap().insert(sql, answer);
            self
        }
    }

    impl SqlTransport for Fake {
        fn query(&mut self, sql: &'static str) -> BoxFuture<'_, Result<Vec<Row>, String>> {
            Box::pin(async move {
                self.answers
                    .lock()
                    .unwrap()
                    .get(sql)
                    .cloned()
                    .unwrap_or(Ok(Vec::new()))
            })
        }
    }

    fn row(pairs: &[(&str, &str)]) -> Row {
        pairs
            .iter()
            .map(|(key, value)| (key.to_string(), value.to_string()))
            .collect()
    }

    fn config() -> PgProbeConfig {
        PgProbeConfig::new("127.0.0.1", 5432, 1_000, 30_000)
    }

    fn fact_value<'a>(result: &'a ProbeResult, key: &str) -> Option<&'a str> {
        result.targets[0]
            .runtime_facts
            .iter()
            .find(|fact| fact.key == key)
            .map(|fact| fact.value.as_str())
    }

    fn primary() -> (Result<Vec<Row>, String>, Result<Vec<Row>, String>) {
        (
            Ok(vec![row(&[
                ("uptime", "3600"),
                ("max_connections", "100"),
                ("in_recovery", "false"),
            ])]),
            Ok(vec![row(&[("connections", "7")])]),
        )
    }

    fn database() -> Result<Vec<Row>, String> {
        Ok(vec![row(&[
            ("xact_commit", "1000"),
            ("xact_rollback", "3"),
            ("deadlocks", "1"),
            ("temp_bytes", "4096"),
            ("blks_read", "10"),
            ("blks_hit", "90"),
            ("temp_files", "2"),
            ("size_bytes", "8192"),
        ])])
    }

    #[tokio::test]
    async fn maps_a_primary_to_the_documented_facts() {
        let (server, activity) = primary();
        let mut transport = Fake::default()
            .with(SERVER_SQL, server)
            .with(ACTIVITY_SQL, activity)
            .with(DATABASE_SQL, database());

        let result = collect_with(&mut transport, &config()).await;

        assert_eq!(result.attempted, 1);
        assert_eq!(result.failed, 0);
        assert_eq!(result.targets[0].resource_ref, "postgres:127.0.0.1:5432");
        for (key, expected) in [
            ("pg.up", "1"),
            ("pg.uptime.seconds", "3600"),
            ("pg.connections.max", "100"),
            ("pg.connections.current", "7"),
            ("pg.xact.commit.total", "1000"),
            ("pg.xact.rollback.total", "3"),
            ("pg.deadlocks.total", "1"),
            ("pg.temp.bytes.total", "4096"),
            ("pg.disk.read_bytes.total", "81920"),
            ("pg.cache.hit_bytes.total", "737280"),
            ("pg.database.size_bytes", "8192"),
        ] {
            assert_eq!(fact_value(&result, key), Some(expected), "fact `{key}`");
        }
        assert_eq!(
            fact_value(&result, "pg.replication.running"),
            None,
            "主库不出复制序列"
        );
        assert!(result.warnings.is_empty(), "{:?}", result.warnings);
    }

    fn labeled_value<'a>(
        result: &'a ProbeResult,
        key: &str,
        labels: &[(&str, &str)],
    ) -> Option<&'a str> {
        result.targets[0]
            .labeled_facts
            .iter()
            .find(|fact| {
                fact.key == key
                    && labels.iter().all(|(key, value)| {
                        fact.labels
                            .iter()
                            .any(|label| label.key == *key && label.value == *value)
                    })
            })
            .map(|fact| fact.value.as_str())
    }

    #[tokio::test]
    async fn p1_diagnostics_map_to_the_documented_facts() {
        let (server, activity) = primary();
        let mut transport = Fake::default()
            .with(SERVER_SQL, server)
            .with(ACTIVITY_SQL, activity)
            .with(DATABASE_SQL, database())
            .with(
                ACTIVITY_STATE_SQL,
                Ok(vec![
                    row(&[("state", "active"), ("count", "2")]),
                    row(&[("state", "idle in transaction"), ("count", "1")]),
                ]),
            )
            .with(
                LOCK_SQL,
                Ok(vec![row(&[("blocked", "1"), ("max_blocked_query", "42")])]),
            )
            .with(
                XACT_SQL,
                Ok(vec![row(&[("longest", "300"), ("idle_in_tx", "120")])]),
            )
            .with(
                WAIT_SQL,
                Ok(vec![row(&[("wait_event_type", "Lock"), ("count", "1")])]),
            )
            .with(
                // PG16 及以前：没有 `pg_stat_checkpointer`，也没有字节列。
                CHECKPOINTER_SQL,
                Err("relation pg_stat_checkpointer does not exist".to_string()),
            )
            .with(
                BGWRITER_SQL,
                Ok(vec![row(&[
                    ("checkpoints_req", "5"),
                    ("buffers_backend", "100"),
                ])]),
            )
            .with(
                WAL_SQL,
                Ok(vec![row(&[
                    ("wal_bytes", "1000"),
                    ("wal_buffers_full", "3"),
                ])]),
            )
            .with(
                // PG16：只有块计数×`op_bytes`。
                IO_BYTES_SQL,
                Err("column read_bytes does not exist".to_string()),
            )
            .with(
                IO_SQL,
                Ok(vec![row(&[
                    ("backend_type", "client backend"),
                    ("read_bytes", "4096"),
                    ("write_bytes", "8192"),
                    ("extend_bytes", "0"),
                    ("evict_bytes", "0"),
                ])]),
            )
            .with(
                DEAD_TUPLE_SQL,
                Ok(vec![row(&[
                    ("table_name", "public.orders"),
                    ("n_dead_tup", "55"),
                ])]),
            )
            .with(XID_SQL, Ok(vec![row(&[("xid_age", "12345")])]))
            .with(
                SLOT_SQL,
                Ok(vec![row(&[
                    ("slot_name", "replica_a"),
                    ("active", "false"),
                    ("retained_bytes", "2048"),
                ])]),
            )
            .with(ARCHIVE_SQL, Ok(vec![row(&[("failed_count", "2")])]));

        let result = collect_with(&mut transport, &config()).await;

        assert_eq!(result.failed, 0);
        for (key, expected) in [
            ("pg.locks.blocked_sessions", "1"),
            ("pg.locks.max_blocked_query_seconds", "42"),
            ("pg.xact.longest_seconds", "300"),
            ("pg.xact.idle_in_transaction_seconds", "120"),
            ("pg.checkpoint.requested.total", "5"),
            ("pg.checkpoint.buffers_backend.total", "100"),
            ("pg.wal.bytes.total", "1000"),
            ("pg.wal.buffers_full.total", "3"),
            ("pg.xid.age", "12345"),
            ("pg.replication.slots_inactive", "1"),
            ("pg.archive.failed.total", "2"),
        ] {
            assert_eq!(fact_value(&result, key), Some(expected), "fact `{key}`");
        }
        assert_eq!(
            labeled_value(&result, "pg.connections.client", &[("state", "active")]),
            Some("2")
        );
        assert_eq!(
            labeled_value(
                &result,
                "pg.connections.client",
                &[("state", "idle_in_transaction")]
            ),
            Some("1")
        );
        assert_eq!(
            labeled_value(&result, "pg.wait.sessions", &[("wait_type", "Lock")]),
            Some("1")
        );
        assert_eq!(
            labeled_value(
                &result,
                "pg.io.bytes.total",
                &[("op", "write"), ("backend", "client backend")]
            ),
            Some("8192")
        );
        assert_eq!(
            labeled_value(&result, "pg.dead_tuples", &[("table", "public.orders")]),
            Some("55")
        );
        assert_eq!(
            labeled_value(
                &result,
                "pg.replication.slot_retained_bytes",
                &[("slot", "replica_a")]
            ),
            Some("2048")
        );
        // 每个带 label 的事实都必须有声明，且 label 集合与声明**恰好一致**：
        // 少一个维度会把多台/多状态叠成一条线，多一个维度上游会静默丢弃。
        for fact in &result.targets[0].labeled_facts {
            let spec = wist_metrics::spec::find_metric_spec(COLLECTION_KIND, &fact.key)
                .unwrap_or_else(|| panic!("fact `{}` 没有指标声明", fact.key));
            let mut declared: Vec<&str> = spec.dynamic_labels.to_vec();
            let mut produced: Vec<&str> =
                fact.labels.iter().map(|label| label.key.as_str()).collect();
            declared.sort_unstable();
            produced.sort_unstable();
            assert_eq!(produced, declared, "`{}` 的 label 与声明不一致", spec.name);
        }
        assert!(result.warnings.is_empty(), "{:?}", result.warnings);
    }

    /// PG17+ 的分支：`checkpoints_req` 在 `pg_stat_checkpointer`，IO 直接给字节列。
    ///
    /// 现场（PG 18.3）旧 SQL 报 `column "checkpoints_req" does not exist` 与
    /// `column "op_bytes" does not exist` —— 检查点与 IO 两组指标整组缺失。
    #[tokio::test]
    async fn pg17_checkpoint_and_io_sources_win_when_they_exist() {
        let (server, activity) = primary();
        let mut transport = Fake::default()
            .with(SERVER_SQL, server)
            .with(ACTIVITY_SQL, activity)
            .with(DATABASE_SQL, database())
            .with(
                CHECKPOINTER_SQL,
                Ok(vec![row(&[
                    ("checkpoints_req", "7"),
                    ("buffers_backend", "9"),
                ])]),
            )
            .with(
                IO_BYTES_SQL,
                Ok(vec![row(&[
                    ("backend_type", "client backend"),
                    ("read_bytes", "4096"),
                    ("write_bytes", "0"),
                    ("extend_bytes", "2048"),
                ])]),
            );

        let result = collect_with(&mut transport, &config()).await;

        assert_eq!(
            fact_value(&result, "pg.checkpoint.requested.total"),
            Some("7")
        );
        assert_eq!(
            fact_value(&result, "pg.checkpoint.buffers_backend.total"),
            Some("9")
        );
        assert_eq!(
            labeled_value(
                &result,
                "pg.io.bytes.total",
                &[("op", "read"), ("backend", "client backend")]
            ),
            Some("4096")
        );
        assert_eq!(
            labeled_value(
                &result,
                "pg.io.bytes.total",
                &[("op", "extend"), ("backend", "client backend")]
            ),
            Some("2048")
        );
        // 17+ 的 `evictions` 只有次数、没有字节口径：不能编一个 0 出来。
        assert_eq!(
            labeled_value(
                &result,
                "pg.io.bytes.total",
                &[("op", "evict"), ("backend", "client backend")]
            ),
            None
        );
    }

    #[tokio::test]
    async fn diagnostics_failures_only_drop_their_own_facts() {
        let (server, activity) = primary();
        let denied = || Err("permission denied".to_string());
        let mut transport = Fake::default()
            .with(SERVER_SQL, server)
            .with(ACTIVITY_SQL, activity)
            .with(DATABASE_SQL, database())
            .with(ACTIVITY_STATE_SQL, denied())
            .with(LOCK_SQL, denied())
            .with(XACT_SQL, denied())
            .with(WAIT_SQL, denied())
            .with(CHECKPOINTER_SQL, denied())
            .with(BGWRITER_SQL, denied())
            .with(WAL_SQL, denied())
            .with(IO_BYTES_SQL, denied())
            .with(IO_SQL, denied())
            .with(DEAD_TUPLE_SQL, denied())
            .with(XID_SQL, denied())
            .with(SLOT_SQL, denied())
            .with(ARCHIVE_SQL, denied());

        let result = collect_with(&mut transport, &config()).await;

        assert_eq!(result.failed, 0, "诊断查询失败不能拖垮整轮");
        assert_eq!(fact_value(&result, "pg.up"), Some("1"));
        assert_eq!(fact_value(&result, "pg.uptime.seconds"), Some("3600"));
        assert_eq!(fact_value(&result, "pg.temp.files.total"), Some("2"));
        for key in [
            "pg.locks.blocked_sessions",
            "pg.xact.longest_seconds",
            "pg.checkpoint.requested.total",
            "pg.wal.bytes.total",
            "pg.xid.age",
            "pg.archive.failed.total",
        ] {
            assert_eq!(fact_value(&result, key), None, "{key} 不该伪造 0");
        }
        assert!(result.targets[0].labeled_facts.is_empty());
        assert!(
            result.warnings.len() >= 10,
            "每组失败都要留痕：{:?}",
            result.warnings
        );
    }

    #[tokio::test]
    async fn no_replication_slots_does_not_fake_zero() {
        let (server, activity) = primary();
        let mut transport = Fake::default()
            .with(SERVER_SQL, server)
            .with(ACTIVITY_SQL, activity)
            .with(DATABASE_SQL, database());

        let result = collect_with(&mut transport, &config()).await;

        assert_eq!(fact_value(&result, "pg.replication.slots_inactive"), None);
    }

    #[tokio::test]
    async fn blank_connection_states_are_not_labelled() {
        let (server, activity) = primary();
        let mut transport = Fake::default()
            .with(SERVER_SQL, server)
            .with(ACTIVITY_SQL, activity)
            .with(DATABASE_SQL, database())
            .with(
                ACTIVITY_STATE_SQL,
                Ok(vec![
                    row(&[("state", ""), ("count", "3")]),
                    row(&[("state", "active"), ("count", "2")]),
                ]),
            );

        let result = collect_with(&mut transport, &config()).await;

        assert_eq!(
            labeled_value(&result, "pg.connections.client", &[("state", "active")]),
            Some("2")
        );
        assert!(
            !result.targets[0]
                .labeled_facts
                .iter()
                .any(|fact| fact.labels.iter().any(|label| label.value.is_empty())),
            "空状态不能落成空 label"
        );
    }

    #[tokio::test]
    async fn every_emitted_fact_has_a_metric_spec() {
        let (server, activity) = primary();
        let mut primary_transport = Fake::default()
            .with(SERVER_SQL, server)
            .with(ACTIVITY_SQL, activity)
            .with(DATABASE_SQL, database());
        let mut replica_transport = Fake::default()
            .with(
                SERVER_SQL,
                Ok(vec![row(&[
                    ("uptime", "10"),
                    ("max_connections", "100"),
                    ("in_recovery", "true"),
                ])]),
            )
            .with(ACTIVITY_SQL, Ok(vec![row(&[("connections", "1")])]))
            .with(DATABASE_SQL, database())
            .with(REPLICA_SQL, Ok(vec![row(&[("lag_seconds", "2.5")])]));

        for (tag, transport) in [
            ("primary", &mut primary_transport),
            ("replica", &mut replica_transport),
        ] {
            let result = collect_with(transport, &config()).await;
            assert_eq!(result.failed, 0, "{tag}");
            for fact in &result.targets[0].runtime_facts {
                let spec = wist_metrics::spec::find_metric_spec(COLLECTION_KIND, &fact.key)
                    .unwrap_or_else(|| panic!("{tag}: fact `{}` 没有指标声明", fact.key));
                assert!(
                    spec.name.starts_with("pg_"),
                    "`{}` 必须落在 pg 命名空间",
                    spec.name
                );
            }
        }
    }

    #[tokio::test]
    async fn a_replica_reports_lag_and_running() {
        let mut transport = Fake::default()
            .with(
                SERVER_SQL,
                Ok(vec![row(&[
                    ("uptime", "10"),
                    ("max_connections", "100"),
                    ("in_recovery", "true"),
                ])]),
            )
            .with(ACTIVITY_SQL, Ok(vec![row(&[("connections", "1")])]))
            .with(DATABASE_SQL, database())
            .with(REPLICA_SQL, Ok(vec![row(&[("lag_seconds", "4.5")])]));

        let result = collect_with(&mut transport, &config()).await;

        assert_eq!(fact_value(&result, "pg.replication.running"), Some("1"));
        assert_eq!(
            fact_value(&result, "pg.replication.lag_seconds"),
            Some("4.5")
        );
    }

    #[tokio::test]
    async fn a_replica_without_a_replay_point_does_not_fake_zero_lag() {
        let mut transport = Fake::default()
            .with(
                SERVER_SQL,
                Ok(vec![row(&[
                    ("uptime", "10"),
                    ("max_connections", "100"),
                    ("in_recovery", "true"),
                ])]),
            )
            .with(ACTIVITY_SQL, Ok(vec![row(&[("connections", "1")])]))
            .with(DATABASE_SQL, database())
            .with(REPLICA_SQL, Ok(vec![row(&[("lag_seconds", "")])]));

        let result = collect_with(&mut transport, &config()).await;

        assert_eq!(fact_value(&result, "pg.replication.running"), Some("0"));
        assert_eq!(fact_value(&result, "pg.replication.lag_seconds"), None);
        assert!(result.warnings.iter().any(|w| w.contains("回放")));
    }

    #[tokio::test]
    async fn a_failed_status_query_fails_the_whole_round() {
        let mut transport = Fake::default().with(SERVER_SQL, Err("denied".to_string()));

        let result = collect_with(&mut transport, &config()).await;

        assert_eq!(result.attempted, 1);
        assert_eq!(result.failed, 1);
        assert!(result.targets.is_empty());
        assert!(result.last_error.unwrap().contains("denied"));
    }

    #[tokio::test]
    async fn a_failed_stats_query_only_drops_those_facts() {
        let (server, activity) = primary();
        let mut transport = Fake::default()
            .with(SERVER_SQL, server)
            .with(ACTIVITY_SQL, activity)
            .with(DATABASE_SQL, Err("permission denied".to_string()));

        let result = collect_with(&mut transport, &config()).await;

        assert_eq!(result.failed, 0);
        assert_eq!(fact_value(&result, "pg.uptime.seconds"), Some("3600"));
        assert_eq!(fact_value(&result, "pg.xact.commit.total"), None);
        assert!(
            result.warnings.iter().any(|w| w.contains("permission")),
            "{:?}",
            result.warnings
        );
    }

    #[tokio::test]
    async fn a_missing_in_recovery_column_is_reported() {
        let mut transport = Fake::default()
            .with(
                SERVER_SQL,
                Ok(vec![row(&[("uptime", "10"), ("max_connections", "100")])]),
            )
            .with(ACTIVITY_SQL, Ok(vec![row(&[("connections", "1")])]))
            .with(DATABASE_SQL, database());

        let result = collect_with(&mut transport, &config()).await;

        assert_eq!(fact_value(&result, "pg.replication.running"), None);
        assert!(
            result.warnings.iter().any(|w| w.contains("in_recovery")),
            "{:?}",
            result.warnings
        );
    }

    #[tokio::test]
    async fn a_missing_column_is_reported_not_zeroed() {
        let mut transport = Fake::default()
            .with(
                SERVER_SQL,
                Ok(vec![row(&[("uptime", "10"), ("in_recovery", "false")])]),
            )
            .with(ACTIVITY_SQL, Ok(vec![row(&[("connections", "1")])]))
            .with(DATABASE_SQL, database());

        let result = collect_with(&mut transport, &config()).await;

        assert_eq!(fact_value(&result, "pg.connections.max"), None);
        assert!(
            result
                .warnings
                .iter()
                .any(|w| w.contains("max_connections"))
        );
    }

    #[tokio::test]
    async fn verify_ca_without_a_ca_file_fails_fast_instead_of_downgrading() {
        let mut config = config();
        config.tls = TlsMode::VerifyCa;
        config.ca_file = None;
        let path = std::env::temp_dir().join(format!(
            "wist-agentd-pg-test-{}.password",
            std::process::id()
        ));
        std::fs::write(&path, "secret\n").expect("write");
        config.password_file = path.to_string_lossy().to_string();

        let result = probe_once(&config).await;

        assert_eq!(result.failed, 1);
        assert!(
            result.last_error.unwrap().contains("没有配置 ca.pem"),
            "不能静默降级到明文"
        );
        // 这条失败走的是与「读不到密码」不同的分支，同样要点名目标。
        let sample = result.targets.first().expect("失败也要留下逐目标结果");
        assert_eq!(sample.status, "failed");
        assert_eq!(sample.target_ref, "postgres:127.0.0.1:5432");
        assert!(
            sample
                .last_error
                .as_deref()
                .unwrap_or_default()
                .contains("ca.pem")
        );
    }

    /// 失败的那一轮**也必须点名目标**。
    ///
    /// 网关按 `target_ref` 把逐目标结果 join 回关键服务实例；空的 `targets[]` 只能显示
    /// 一句采集面级的聚合错误 —— 现场表现就是「N 个实例 0 采集中，但指不出是哪一个」。
    /// 同时守住原来的约束：失败**不补 0 值**（否则会被读成「库很空」）。
    #[tokio::test]
    async fn a_missing_password_file_fails_the_round_but_still_names_the_target() {
        let mut config = config();
        config.password_file = "/nonexistent/wist-agentd/pg-password".to_string();

        let result = probe_once(&config).await;

        assert_eq!((result.attempted, result.failed), (1, 1));
        let sample = result.targets.first().expect("失败也要留下逐目标结果");
        assert_eq!(sample.status, "failed");
        assert_eq!(sample.target_ref, "postgres:127.0.0.1:5432");
        assert_eq!(sample.resource_ref, "postgres:127.0.0.1:5432");
        assert!(sample.runtime_facts.is_empty(), "失败不能补 0 值");
        assert!(sample.labeled_facts.is_empty());
        assert!(
            sample
                .last_error
                .as_deref()
                .unwrap_or_default()
                .contains("未投放凭据")
        );
        assert!(result.last_error.unwrap().contains("未投放凭据"));
    }

    /// 容器实例的 `target_ref` 必须与网关口径逐字一致（`postgres:container-<容器名>`）：
    /// 这是「采集中 / 未采」能不能对到具体实例上的唯一依据。
    #[tokio::test]
    async fn a_container_target_keeps_the_joinable_identity_on_failure() {
        let mut config = config().with_identity(
            "container-warp-hub-dev-pg",
            "postgres:container-warp-hub-dev-pg".to_string(),
        );
        config.password_file =
            "/nonexistent/secrets/postgres/container-warp-hub-dev-pg/password".to_string();

        let result = probe_once(&config).await;

        let sample = result.targets.first().expect("失败也要留下逐目标结果");
        assert_eq!(sample.target_ref, "postgres:container-warp-hub-dev-pg");
        assert!(
            sample
                .last_error
                .as_deref()
                .unwrap_or_default()
                .contains("container-warp-hub-dev-pg")
        );
    }

    #[test]
    fn connection_states_are_normalized_to_a_closed_set() {
        assert_eq!(
            normalize_connection_state("idle in transaction"),
            "idle_in_transaction"
        );
        assert_eq!(
            normalize_connection_state("idle in transaction (aborted)"),
            "idle_in_transaction_aborted"
        );
        assert_eq!(
            normalize_connection_state("fastpath function call"),
            "fastpath_function_call"
        );
        assert_eq!(normalize_connection_state(" active "), "active");
    }

    #[test]
    fn credential_paths_follow_the_key_rule() {
        assert_eq!(
            password_file_for_key("port-5432"),
            "/etc/wist-agentd/secrets/postgres/port-5432/password"
        );
        assert_eq!(
            ca_file_for_key("pod-data-pg-0"),
            "/etc/wist-agentd/secrets/postgres/pod-data-pg-0/ca.pem"
        );
        assert_eq!(config().instance(), "postgres:127.0.0.1:5432");
    }

    #[tokio::test]
    async fn an_empty_stats_row_does_not_fake_zeroes() {
        // `pg_stat_database` 没有行（权限被拒 / 视图为空）时不补 0：
        // 那些序列必须**消失**，而不是变成看着像“库很空”的 0；告警也要按原因聚合成一条。
        let mut transport = Fake::default()
            .with(
                SERVER_SQL,
                Ok(vec![row(&[
                    ("uptime", "10"),
                    ("max_connections", "100"),
                    ("in_recovery", "false"),
                ])]),
            )
            .with(ACTIVITY_SQL, Ok(vec![row(&[("connections", "3")])]))
            .with(DATABASE_SQL, Ok(Vec::new()));

        let result = collect_with(&mut transport, &config()).await;

        assert_eq!(result.failed, 0);
        assert_eq!(fact_value(&result, "pg.up"), Some("1"));
        assert_eq!(fact_value(&result, "pg.connections.current"), Some("3"));
        assert_eq!(fact_value(&result, "pg.xact.commit.total"), None);
        assert_eq!(fact_value(&result, "pg.database.size_bytes"), None);
        assert_eq!(result.warnings.len(), 1, "{:?}", result.warnings);
        assert!(
            result.warnings[0].contains("pg_stat_database"),
            "{:?}",
            result.warnings
        );
    }
}

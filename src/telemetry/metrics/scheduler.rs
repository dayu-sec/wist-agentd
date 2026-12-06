//! 采集调度器：一条专属线程管所有采集目标。
//!
//! 为什么单独一条线程：采集里有网络（Kafka，将来还有数据库），而主循环是 3s 节奏的
//! 控制面 —— 采集的等待不能算到它头上。主循环只做两件事：投递目标集合、读最近快照。
//!
//! ## 执行模型
//!
//! 线程自带一个 `current_thread` tokio runtime，调度循环用 `JoinSet` 并发跑采集作业，
//! 全局并发上限由 `Semaphore` 控制。每个作业都是 `async`（`collection::Collector`）：
//!
//! - 同步实现（主机三域、Kafka）在作业里走 `spawn_blocking`，不霸住执行器；
//! - P1 的 async 采集器（MySQL / Doris）直接在 future 里跑。
//!
//! 阻塞作业**不可取消**：预算到了只是看门狗（`CollectorTargetStalled`）报出来，
//! 在飞标记一直保留到作业真正返回，不会给一个还卡着的目标重复排轮次。
//!
//! 设计见 `docs/design/metrics-collection-runtime.md`。

use std::collections::{BTreeMap, VecDeque};
use std::panic::AssertUnwindSafe;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use super::collection::{Collector, CollectorOutput, ProbeResult, WarningGate};
use super::kafka::{self, GroupCache, KafkaProbeConfig, KafkaTargetSettings};
use super::mysql::MysqlProbeConfig;
use super::runtime::MetricsCollectionOutcome;
use super::target_view::{MetricsTargetView, MetricsTargetViewEntry};

/// 主机三域一轮的周期。它们原来跟 3s tick 跑，这里保持同一量级。
const HOST_ROUND_INTERVAL: Duration = Duration::from_secs(3);

/// 主机一轮的看门狗阈值（读 `/proc`，正常是毫秒级）。
const HOST_ROUND_BUDGET: Duration = Duration::from_secs(30);

/// Kafka 一轮的看门狗阈值：比内部预算（容量 10s + 消费组 20s）宽裕一档。
const KAFKA_ROUND_BUDGET: Duration = Duration::from_secs(60);

/// SQL 一轮的看门狗阈值：内部已经按 `timeout`（默认 5s）包了三层超时，
/// 到 30s 说明连接卡在 TCP 层（ASYNC 采集器本该可取消，这里先报出来）。
const SQL_ROUND_BUDGET: Duration = Duration::from_secs(30);

/// 同时在跑的采集作业上限（一个目标一轮算一个）。
///
/// 现在只有「主机三域 + 每个集群」这么几个目标，上限只是防将来域变多时把
/// blocking 池打满；异步采集器接进来后它同时是它们的并发闸门。
const MAX_CONCURRENT_ROUNDS: usize = 8;

/// 没有到期工作时的空转间隔（拿一次锁 + 扫几个目标，成本可忽略）。
const IDLE_POLL: Duration = Duration::from_millis(100);

/// 线程 panic 后的重启退避（避免坏状态下的忙循环）。
const RESTART_BACKOFF: Duration = Duration::from_secs(1);

#[derive(Default)]
struct HostState {
    /// 最近一次投递的目标视图（来自发现策略）。
    view: Option<MetricsTargetView>,
    /// 产出当前 `outcomes` 的那批目标。**不含 `generated_at`**：它每 tick 都变，
    /// 拿整体比较会让「目标集合变没变」永远为真。
    used: Option<Vec<MetricsTargetViewEntry>>,
    outcomes: Vec<MetricsCollectionOutcome>,
    next_at: Option<Instant>,
    inflight: bool,
    started_at: Option<Instant>,
    stalled_logged: bool,
}

struct KafkaState {
    config: KafkaProbeConfig,
    next_at: Instant,
    /// 消费组面自己的缓存（周期比拓扑面慢）。采集时跟着作业走，回来交还。
    groups: GroupCache,
    /// warnings 的日志闸门（内容变了才打）。
    gate: WarningGate,
    latest: Option<ProbeResult>,
    /// `latest` 的写出时刻。用来判断「这伤结果是不是已经过期」——
    /// 探针停摆（panic / 卡死 / 结果被丢弃）时 `latest` 会停在很早的那一刻，
    /// 没有它就只能把旧结果当成「现在的状态」无限重放。
    latest_at: Option<Instant>,
    inflight: bool,
    started_at: Option<Instant>,
    stalled_logged: bool,
}

/// 一个待采的 SQL 实例（MySQL / PostgreSQL 共用）。
///
/// 与 Kafka 的区别只有一处：作业里不再带缓存（每轮独立），因为连接在作业内部开、
/// 作业内部关，卡住时不会把状态带脏。
struct SqlState<C> {
    config: C,
    next_at: Instant,
    gate: WarningGate,
    latest: Option<ProbeResult>,
    /// 同 [`KafkaState::latest_at`]。
    latest_at: Option<Instant>,
    inflight: bool,
    started_at: Option<Instant>,
    stalled_logged: bool,
}

impl<C> SqlState<C> {
    fn new(config: C) -> Self {
        Self {
            next_at: Instant::now(),
            config,
            gate: WarningGate::default(),
            latest: None,
            latest_at: None,
            inflight: false,
            started_at: None,
            stalled_logged: false,
        }
    }
}

/// 一次待执行的自探扫描。
///
/// 自探要读 `/proc` 并做有界 TCP 探测（每端点 ≤300ms），不能在 3s 主循环里跑：
/// 主循环只把请求丢进来，真正的解析 + 探测在这条线程上做。
struct PendingScan {
    /// 投递时的代号；期间撤过授权 / 又投递了新扫描就对不上，结果直接丢弃。
    epoch: u64,
    snapshot: Option<wist_contracts::discovery::DiscoverySnapshot>,
    kind: ScanKind,
}

/// 这次扫描探的是哪个域。
///
/// 两个域共用一套扫描机制（同一个 epoch、同一个在飞标记）：它们都只是「读 `/proc` +
/// 有界握手」，一套就够，多一套只会多一处代号不同步的机会。
enum ScanKind {
    Kafka(KafkaTargetSettings),
    Mysql(super::mysql::MysqlTargetSettings),
    Postgres(super::postgres::PgTargetSettings),
    Doris(super::doris::DorisTargetSettings),
}

/// SQL 类域的标识（三个域共用一套扫描机制，但**扫描槽与代次各管各的**）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SqlDomain {
    Mysql,
    Postgres,
    Doris,
}

fn same_scan_domain(left: &ScanKind, right: &ScanKind) -> bool {
    matches!(
        (left, right),
        (ScanKind::Kafka(_), ScanKind::Kafka(_))
            | (ScanKind::Mysql(_), ScanKind::Mysql(_))
            | (ScanKind::Postgres(_), ScanKind::Postgres(_))
            | (ScanKind::Doris(_), ScanKind::Doris(_))
    )
}

fn scan_matches_sql_domain(kind: &ScanKind, domain: SqlDomain) -> bool {
    matches!(
        (kind, domain),
        (ScanKind::Mysql(_), SqlDomain::Mysql)
            | (ScanKind::Postgres(_), SqlDomain::Postgres)
            | (ScanKind::Doris(_), SqlDomain::Doris)
    )
}

/// 扫描作业的产物。
enum ScanProduct {
    Kafka(Vec<KafkaProbeConfig>),
    Mysql(Vec<MysqlProbeConfig>),
    Postgres(Vec<super::postgres::PgProbeConfig>),
    Doris(Vec<super::doris::DorisProbeConfig>),
}

/// 调度器状态。一个进程一份（见 [`scheduler`]）；测试可以自己造一份。
#[derive(Default)]
struct Scheduler {
    host: HostState,
    /// key = bootstrap 列表的稳定串（目前就是自探出来的那一个端点地址）。
    kafka: BTreeMap<String, KafkaState>,
    /// key = `mysql:<host>:<port>` / `mysql:<凭据 key>`（与指标 `instance` 同形）。
    sql: BTreeMap<String, SqlState<MysqlProbeConfig>>,
    /// key = `postgres:<host>:<port>` / `postgres:<凭据 key>`。
    pg: BTreeMap<String, SqlState<super::postgres::PgProbeConfig>>,
    /// key = `doris:<host>:<port>` / `doris:<凭据 key>`。
    doris: BTreeMap<String, SqlState<super::doris::DorisProbeConfig>>,
    /// 自探扫描队列：**按域去重**，一个域不覆盖另一个域。
    ///
    /// 主循环在同一 tick 里会依次投递 MySQL / PostgreSQL / Doris；原来共用一个
    /// `Option` 槽，后投的会覆盖先投的 —— PG/MySQL 永远轮不到 Doris 之外的域。
    /// 现在每个域各留一条，调度循环按 FIFO 逐个跑。
    pending_scans: VecDeque<PendingScan>,
    scan_inflight: bool,
    /// 自探代次：每次投递 / 撤授权 +1，用来丢弃晚到的扫描结果。
    ///
    /// Kafka 与 SQL 各自一份；SQL 三个域**再各记一个最新代次** —— 共用一个代次
    /// 会让先投的域结果永远「过期」。
    scan_epoch: u64,
    sql_scan_epoch: u64,
    mysql_scan_epoch: u64,
    pg_scan_epoch: u64,
    doris_scan_epoch: u64,
    /// 已授权但本机没有可达端点：只打一条，端点回来时复位。
    no_endpoint_logged: bool,
    /// SQL 侧的同一条口径（MySQL）。
    sql_no_endpoint_logged: bool,
    /// PostgreSQL 侧的同一条口径。
    pg_no_endpoint_logged: bool,
    /// Doris 侧的同一条口径。
    doris_no_endpoint_logged: bool,
    /// 上一次对账后生效的集群集合（变化才打日志）。
    log_signature: String,
    /// 采集线程是否已经拉起（由**调用方**维护，线程自己不碰）。
    worker_started: bool,
}

impl Scheduler {
    // -----------------------------------------------------------------------
    // 投递入口
    // -----------------------------------------------------------------------

    /// 投递最新目标视图；返回 `true` 表示调用方该把线程拉起来。
    fn apply_host_view(&mut self, view: &MetricsTargetView) -> bool {
        self.host.view = Some(view.clone());
        // 目标集合变了就立刻排一轮（`generated_at` 变化不算）。
        if self.host.used.as_deref() != Some(view.targets.as_slice()) {
            self.host.next_at = Some(Instant::now());
        }
        self.start_worker()
    }

    /// 投递一次自探扫描（不在这里做探测）。
    fn request_scan(
        &mut self,
        snapshot: Option<wist_contracts::discovery::DiscoverySnapshot>,
        kind: ScanKind,
    ) -> bool {
        let epoch = match &kind {
            ScanKind::Kafka(_) => {
                self.scan_epoch = self.scan_epoch.wrapping_add(1);
                self.scan_epoch
            }
            ScanKind::Mysql(_) => {
                self.sql_scan_epoch = self.sql_scan_epoch.wrapping_add(1);
                self.mysql_scan_epoch = self.sql_scan_epoch;
                self.sql_scan_epoch
            }
            ScanKind::Postgres(_) => {
                self.sql_scan_epoch = self.sql_scan_epoch.wrapping_add(1);
                self.pg_scan_epoch = self.sql_scan_epoch;
                self.sql_scan_epoch
            }
            ScanKind::Doris(_) => {
                self.sql_scan_epoch = self.sql_scan_epoch.wrapping_add(1);
                self.doris_scan_epoch = self.sql_scan_epoch;
                self.sql_scan_epoch
            }
        };
        // 同一域只留最新一条（revision 变化会重复投递）；不同域互不覆盖。
        self.pending_scans
            .retain(|scan| !same_scan_domain(&scan.kind, &kind));
        self.pending_scans.push_back(PendingScan {
            epoch,
            snapshot,
            kind,
        });
        self.start_worker()
    }

    /// 投递 SQL 目标集合（自探 + 授权对账后才调）。幂等、非阻塞。
    ///
    /// 与 Kafka 不同，这里**不保留**已撤销实例的任何读数：连接断了就是断了，
    /// 拿旧值接着上报会让「库已经停了」看不出来。
    fn apply_sql_targets(&mut self, targets: Vec<MysqlProbeConfig>) -> bool {
        apply_probe_targets(
            &mut self.sql,
            targets,
            "mysql",
            |config| config.instance(),
            |config| config.interval,
        );
        self.start_worker()
    }

    /// MySQL 撤授权。
    fn revoke_sql(&mut self) {
        self.cancel_sql_scan(SqlDomain::Mysql);
        self.sql_no_endpoint_logged = false;
        revoke_probe_targets(&mut self.sql, "mysql");
    }

    /// 投递 PostgreSQL 目标集合（与 MySQL 同一套）。
    fn apply_pg_targets(&mut self, targets: Vec<super::postgres::PgProbeConfig>) -> bool {
        apply_probe_targets(
            &mut self.pg,
            targets,
            "postgres",
            |config| config.instance(),
            |config| config.interval,
        );
        self.start_worker()
    }

    /// PostgreSQL 撤授权。
    fn revoke_pg(&mut self) {
        self.cancel_sql_scan(SqlDomain::Postgres);
        self.pg_no_endpoint_logged = false;
        revoke_probe_targets(&mut self.pg, "postgres");
    }

    /// 投递 Doris FE 目标集合。
    fn apply_doris_targets(&mut self, targets: Vec<super::doris::DorisProbeConfig>) -> bool {
        apply_probe_targets(
            &mut self.doris,
            targets,
            "doris",
            |config| config.instance(),
            |config| config.interval,
        );
        self.start_worker()
    }

    /// Doris 撤授权。
    fn revoke_doris(&mut self) {
        self.cancel_sql_scan(SqlDomain::Doris);
        self.doris_no_endpoint_logged = false;
        revoke_probe_targets(&mut self.doris, "doris");
    }

    /// 撤授权：停采、作废待执行 / 在途的扫描。
    fn revoke(&mut self) {
        self.scan_epoch = self.scan_epoch.wrapping_add(1);
        self.pending_scans
            .retain(|scan| !matches!(scan.kind, ScanKind::Kafka(_)));
        self.no_endpoint_logged = false;
        self.reconcile(Vec::new());
    }

    fn start_worker(&mut self) -> bool {
        !std::mem::replace(&mut self.worker_started, true)
    }

    // -----------------------------------------------------------------------
    // 作业起停（调度循环调用）
    // -----------------------------------------------------------------------

    fn host_can_start(&self) -> bool {
        !self.host.inflight && self.host.view.is_some() && self.host_due()
    }

    fn host_due(&self) -> bool {
        match (&self.host.view, self.host.next_at) {
            (Some(_), Some(at)) => at <= Instant::now(),
            (Some(_), None) => true,
            (None, _) => false,
        }
    }

    /// 取一轮主机采集作业（排好下一轮时间、置在飞标记）。
    fn begin_host_round(&mut self) -> Option<Collector> {
        let view = self.host.view.clone()?;
        self.host.next_at = Some(Instant::now() + HOST_ROUND_INTERVAL);
        self.host.inflight = true;
        self.host.started_at = Some(Instant::now());
        self.host.stalled_logged = false;
        Some(Collector::Host(view))
    }

    fn scan_can_start(&self) -> bool {
        !self.scan_inflight && !self.pending_scans.is_empty()
    }

    /// 取一个到期的 SQL 实例（排好下一轮时间、置在飞标记）。
    fn begin_next_due_sql(&mut self) -> Option<(String, Collector)> {
        let (key, config) = begin_due(&mut self.sql, |config| config.interval)?;
        Some((key, Collector::Mysql(Box::new(config))))
    }

    /// 取一个到期的 PostgreSQL 实例。
    fn begin_next_due_pg(&mut self) -> Option<(String, Collector)> {
        let (key, config) = begin_due(&mut self.pg, |config| config.interval)?;
        Some((key, Collector::Postgres(Box::new(config))))
    }

    /// 取一个到期的 Doris FE。
    fn begin_next_due_doris(&mut self) -> Option<(String, Collector)> {
        let (key, config) = begin_due(&mut self.doris, |config| config.interval)?;
        Some((key, Collector::Doris(Box::new(config))))
    }

    /// 作废在途 / 待执行的 SQL 扫描（三个 SQL 类域共用一个在飞槽）。
    ///
    /// 只作废**本域**的那一次：撤 MySQL 授权不该连带丢掉一个刚投递的 PG / Doris 扫描。
    fn cancel_sql_scan(&mut self, domain: SqlDomain) {
        self.sql_scan_epoch = self.sql_scan_epoch.wrapping_add(1);
        match domain {
            SqlDomain::Mysql => self.mysql_scan_epoch = self.sql_scan_epoch,
            SqlDomain::Postgres => self.pg_scan_epoch = self.sql_scan_epoch,
            SqlDomain::Doris => self.doris_scan_epoch = self.sql_scan_epoch,
        }
        self.pending_scans
            .retain(|scan| !scan_matches_sql_domain(&scan.kind, domain));
    }

    fn begin_scan(&mut self) -> Option<PendingScan> {
        let scan = self.pending_scans.pop_front()?;
        self.scan_inflight = true;
        Some(scan)
    }

    /// 取一个到期的 Kafka 集群（排好下一轮时间、置在飞标记、把组缓存交给作业）。
    fn begin_next_due_kafka(&mut self) -> Option<(String, Collector)> {
        let now = Instant::now();
        let key = self
            .kafka
            .iter()
            .find(|(_, state)| !state.inflight && state.next_at <= now)
            .map(|(key, _)| key.clone())?;
        let state = self.kafka.get_mut(&key)?;
        state.next_at = now + state.config.interval;
        state.inflight = true;
        state.started_at = Some(now);
        state.stalled_logged = false;
        let groups = std::mem::take(&mut state.groups);
        let config = state.config.clone();
        Some((
            key,
            Collector::Kafka {
                config: Box::new(config),
                groups,
            },
        ))
    }

    /// 回填一轮主机结果。
    ///
    /// 采集期间目标集合被换掉就丢弃本轮（并立刻重排）：否则会把旧目标的数据
    /// 挂到新目标上，那是比晚一拍更糟的错误。
    fn finish_host_round(
        &mut self,
        used: Vec<MetricsTargetViewEntry>,
        outcomes: Vec<MetricsCollectionOutcome>,
    ) {
        self.host.inflight = false;
        self.host.started_at = None;
        self.host.stalled_logged = false;
        let unchanged = self
            .host
            .view
            .as_ref()
            .map(|view| view.targets == used)
            .unwrap_or(false);
        if unchanged {
            self.host.used = Some(used);
            self.host.outcomes = outcomes;
        } else {
            // 目标已经换了：让下一轮马上跑（不要在旧结果上多等一个周期）。
            self.host.next_at = Some(Instant::now());
        }
    }

    fn finish_kafka(&mut self, key: &str, result: ProbeResult, groups: GroupCache) {
        let Some(state) = self.kafka.get_mut(key) else {
            // 集群在采集期间被撤销：结果直接丢弃。
            return;
        };
        state.inflight = false;
        state.started_at = None;
        state.stalled_logged = false;
        state.groups = groups;
        if state.gate.changed(&result.warnings) {
            for warning in &result.warnings {
                log::warn!("event=KafkaProbeWarning endpoint=\"{key}\" detail=\"{warning}\"");
            }
        }
        state.latest = Some(result);
        state.latest_at = Some(Instant::now());
    }

    fn finish_sql(&mut self, key: &str, result: ProbeResult) {
        finish_probe(&mut self.sql, key, result, "MysqlProbeWarning");
    }

    fn finish_pg(&mut self, key: &str, result: ProbeResult) {
        finish_probe(&mut self.pg, key, result, "PgProbeWarning");
    }

    fn finish_doris(&mut self, key: &str, result: ProbeResult) {
        finish_probe(&mut self.doris, key, result, "DorisProbeWarning");
    }

    /// 作业异常（JoinError）：清掉所有在飞标记，下一轮重新排。
    ///
    /// 宁可多采一轮，也不要让一个目标因为一次意外永远不再被调度。
    fn clear_inflight(&mut self) {
        self.host.inflight = false;
        self.host.started_at = None;
        self.scan_inflight = false;
        for state in self.kafka.values_mut() {
            state.inflight = false;
            state.started_at = None;
        }
        for state in self.sql.values_mut() {
            state.inflight = false;
            state.started_at = None;
        }
        for state in self.pg.values_mut() {
            state.inflight = false;
            state.started_at = None;
        }
        for state in self.doris.values_mut() {
            state.inflight = false;
            state.started_at = None;
        }
    }

    /// 看门狗：作业超过预算只报一次，不终止它（阻塞调用本来也停不下来）。
    fn log_stalled(&mut self) {
        let now = Instant::now();
        if self.host.inflight
            && !self.host.stalled_logged
            && self
                .host
                .started_at
                .is_some_and(|at| now.duration_since(at) > HOST_ROUND_BUDGET)
        {
            self.host.stalled_logged = true;
            log::warn!(
                "event=CollectorTargetStalled domain=host_metrics budget_ms={}",
                HOST_ROUND_BUDGET.as_millis()
            );
        }
        for (key, state) in self.kafka.iter_mut() {
            if state.inflight
                && !state.stalled_logged
                && state
                    .started_at
                    .is_some_and(|at| now.duration_since(at) > KAFKA_ROUND_BUDGET)
            {
                state.stalled_logged = true;
                log::warn!(
                    "event=CollectorTargetStalled domain={} target=\"{key}\" budget_ms={}",
                    kafka::COLLECTION_KIND,
                    KAFKA_ROUND_BUDGET.as_millis()
                );
            }
        }
        for (key, state) in self.sql.iter_mut() {
            stalled(
                state,
                now,
                super::mysql::COLLECTION_KIND,
                key,
                SQL_ROUND_BUDGET,
            );
        }
        for (key, state) in self.pg.iter_mut() {
            stalled(
                state,
                now,
                super::postgres::COLLECTION_KIND,
                key,
                SQL_ROUND_BUDGET,
            );
        }
        for (key, state) in self.doris.iter_mut() {
            stalled(
                state,
                now,
                super::doris::COLLECTION_KIND,
                key,
                SQL_ROUND_BUDGET,
            );
        }
    }

    /// 保证读到的 outcomes 与**传入的**目标集合对得上。
    ///
    /// 为什么带参数而不是只看自己存的 view：主循环每个 tick 投递一份新视图，
    /// 两份视图之间可能夹着采集线程的一轮（甚至测试里的并发调用）。用**调用方**这份
    /// 目标做比较，才能保证「这次返回的结果一定对应这份目标」。
    ///
    /// `target_view` 里 `generated_at` 每 tick 都变、目标集合平时不变，所以这里通常
    /// 什么都不做。目标集合真的变了时先同步补一轮（主机侧读 `/proc`，毫秒级）。
    fn ensure_host_for(&mut self, view: &MetricsTargetView) {
        if self.host.used.as_deref() == Some(view.targets.as_slice()) {
            return;
        }
        let outcomes = super::collection::host_outcomes(view);
        self.host.outcomes = outcomes;
        self.host.used = Some(view.targets.clone());
        self.host.next_at = Some(Instant::now() + HOST_ROUND_INTERVAL);
    }

    // -----------------------------------------------------------------------
    // Kafka 对账
    // -----------------------------------------------------------------------

    /// 把采集面授权 + 自探结果**对账**成当前要采的集群集合。
    ///
    /// - 新出现的集群：立即采第一轮；
    /// - 已有的集群：换配置（协议/周期变了），保留调度与上一轮结果；
    /// - 不在列表里的：停止采集（撤授权就是传空列表），结果从快照里消失。
    fn reconcile(&mut self, configs: Vec<KafkaProbeConfig>) {
        let desired: BTreeMap<String, KafkaProbeConfig> = configs
            .into_iter()
            .map(|config| (probe_key(&config), config))
            .collect();

        let removed: Vec<String> = self
            .kafka
            .keys()
            .filter(|key| !desired.contains_key(*key))
            .cloned()
            .collect();
        for key in removed {
            self.kafka.remove(&key);
        }
        for (key, config) in desired {
            match self.kafka.get_mut(&key) {
                Some(state) => state.config = config,
                None => {
                    self.kafka.insert(
                        key,
                        KafkaState {
                            config,
                            next_at: Instant::now(),
                            groups: GroupCache::default(),
                            gate: WarningGate::default(),
                            latest: None,
                            latest_at: None,
                            inflight: false,
                            started_at: None,
                            stalled_logged: false,
                        },
                    );
                }
            }
        }

        let signature = self.kafka.keys().cloned().collect::<Vec<_>>().join(",");
        if signature != self.log_signature {
            if signature.is_empty() {
                log::info!("event=KafkaProbeRevoked detail=\"no kafka collection grant\"");
            } else {
                log::info!("event=KafkaProbeEnabled endpoints=\"{signature}\"");
            }
            self.log_signature = signature;
        }
    }

    /// 把扫描结果落到运行态。
    ///
    /// 代号对不上（期间撤过授权 / 又投递了新扫描）就 **丢弃**：否则撤授权后晚一步
    /// 回来的扫描会把集群加回去，而主循环不会再调一次撤授权（它只在状态切换时调）。
    fn finish_scan(&mut self, epoch: u64, product: Option<ScanProduct>) {
        self.scan_inflight = false;
        let Some(product) = product else {
            // 扫描作业异常（panic / JoinError）：留一行，别把「没扫到」当成「没有端点」。
            log::warn!("event=DiscoveryScanFailed detail=\"扫描作业异常，本轮不更新端点\"");
            return;
        };
        // 代号按域比对：Kafka 的扫描结果不能拿 SQL 的代次来判有效；
        // SQL 的三个域也必须各比各的 —— 共用一个代次会让先投的域被后投的顶掉。
        let current = match &product {
            ScanProduct::Kafka(_) => self.scan_epoch,
            ScanProduct::Mysql(_) => self.mysql_scan_epoch,
            ScanProduct::Postgres(_) => self.pg_scan_epoch,
            ScanProduct::Doris(_) => self.doris_scan_epoch,
        };
        if epoch != current {
            return;
        }
        match product {
            ScanProduct::Kafka(targets) => {
                if targets.is_empty() {
                    if !self.no_endpoint_logged {
                        log::info!(
                            "event=KafkaProbeNoEndpoint detail=\"已授权，但本机没有可达的 Kafka 端点（非 broker 节点，或端点不可达）\""
                        );
                        self.no_endpoint_logged = true;
                    }
                } else {
                    self.no_endpoint_logged = false;
                }
                self.reconcile(targets);
            }
            ScanProduct::Mysql(targets) => {
                if targets.is_empty() {
                    if !self.sql_no_endpoint_logged {
                        log::info!(
                            "event=MysqlProbeNoEndpoint detail=\"已授权，但本机没有通过握手的 MySQL 实例\""
                        );
                        self.sql_no_endpoint_logged = true;
                    }
                } else {
                    self.sql_no_endpoint_logged = false;
                    log::debug!("event=MysqlDiscoveryResolved targets={}", targets.len());
                }
                self.apply_sql_targets(targets);
            }
            ScanProduct::Postgres(targets) => {
                if targets.is_empty() {
                    if !self.pg_no_endpoint_logged {
                        log::info!(
                            "event=PgProbeNoEndpoint detail=\"已授权，但本机没有通过握手的 PostgreSQL 实例\""
                        );
                        self.pg_no_endpoint_logged = true;
                    }
                } else {
                    self.pg_no_endpoint_logged = false;
                    log::debug!("event=PgDiscoveryResolved targets={}", targets.len());
                }
                self.apply_pg_targets(targets);
            }
            ScanProduct::Doris(targets) => {
                if targets.is_empty() {
                    if !self.doris_no_endpoint_logged {
                        log::info!(
                            "event=DorisProbeNoEndpoint detail=\"已授权，但本机没有通过握手的 Doris FE（只有 BE 的机器采不了 SHOW BACKENDS）\""
                        );
                        self.doris_no_endpoint_logged = true;
                    }
                } else {
                    self.doris_no_endpoint_logged = false;
                    log::debug!("event=DorisDiscoveryResolved targets={}", targets.len());
                }
                self.apply_doris_targets(targets);
            }
        }
    }

    fn kafka_outcome(&self) -> Option<MetricsCollectionOutcome> {
        let (fresh, stale) = split_stale(self.kafka.values().filter_map(|state| {
            let latest = state.latest.as_ref()?;
            Some((
                latest,
                state.latest_at,
                staleness_window(state.config.interval),
            ))
        }));
        super::collection::probe_outcome(
            kafka::COLLECTION_KIND,
            !self.kafka.is_empty(),
            fresh.into_iter(),
            stale,
        )
    }

    fn sql_outcome(&self) -> Option<MetricsCollectionOutcome> {
        let (fresh, stale) = split_stale(self.sql.values().filter_map(|state| {
            let latest = state.latest.as_ref()?;
            Some((
                latest,
                state.latest_at,
                staleness_window(state.config.interval),
            ))
        }));
        super::collection::probe_outcome(
            super::mysql::COLLECTION_KIND,
            !self.sql.is_empty(),
            fresh.into_iter(),
            stale,
        )
    }

    fn pg_outcome(&self) -> Option<MetricsCollectionOutcome> {
        let (fresh, stale) = split_stale(self.pg.values().filter_map(|state| {
            let latest = state.latest.as_ref()?;
            Some((
                latest,
                state.latest_at,
                staleness_window(state.config.interval),
            ))
        }));
        super::collection::probe_outcome(
            super::postgres::COLLECTION_KIND,
            !self.pg.is_empty(),
            fresh.into_iter(),
            stale,
        )
    }

    fn doris_outcome(&self) -> Option<MetricsCollectionOutcome> {
        let (fresh, stale) = split_stale(self.doris.values().filter_map(|state| {
            let latest = state.latest.as_ref()?;
            Some((
                latest,
                state.latest_at,
                staleness_window(state.config.interval),
            ))
        }));
        super::collection::probe_outcome(
            super::doris::COLLECTION_KIND,
            !self.doris.is_empty(),
            fresh.into_iter(),
            stale,
        )
    }

    /// 快照读取：主机三域 + Kafka + SQL。没有授权的域不出现。
    fn collect_all_for(&mut self, view: &MetricsTargetView) -> Vec<MetricsCollectionOutcome> {
        self.ensure_host_for(view);
        let mut outcomes = self.host.outcomes.clone();
        if let Some(kafka) = self.kafka_outcome() {
            outcomes.push(kafka);
        }
        if let Some(sql) = self.sql_outcome() {
            outcomes.push(sql);
        }
        if let Some(pg) = self.pg_outcome() {
            outcomes.push(pg);
        }
        if let Some(doris) = self.doris_outcome() {
            outcomes.push(doris);
        }
        outcomes
    }
}

/// 一条探针结果的**保鲜期**：3 个采集周期（下限 30s）。
///
/// 为什么是 3 轮而不是 1 轮：慢一轮是正常抖动（大库的慢查询、机器负载），
/// 连坏三轮才说明探针本身停摆了。
///
/// 为什么必须有它：`latest` 一旦停止更新（panic / 卡死 / 结果被丢弃），旧结果
/// 会被无限重放成「现在的状态」—— 现场看到的就是「错误文本一字不变、快照时间戳
/// 却一直新」。那是拿旧结论去制造一个新的“当前故障”。
fn staleness_window(interval: Duration) -> Duration {
    interval.saturating_mul(3).max(Duration::from_secs(30))
}

/// 把最近结果分成「还新鲜」与「已停摆」两组，并回报后者的目标数。
///
/// `latest_at` 缺失只在两种情况下成立：状态刚建好（还没有 `latest`）或者
/// 升级前的老进程——两者都按新鲜处理，避免升级瞬间把所有目标误判成停摆。
fn split_stale<'a>(
    entries: impl Iterator<Item = (&'a ProbeResult, Option<Instant>, Duration)>,
) -> (Vec<&'a ProbeResult>, usize) {
    let now = Instant::now();
    let mut fresh = Vec::new();
    let mut stale = 0usize;
    for (latest, latest_at, window) in entries {
        match latest_at {
            Some(at) if now.duration_since(at) > window => stale += 1,
            _ => fresh.push(latest),
        }
    }
    (fresh, stale)
}

/// 集群的稳定键：bootstrap 列表拼起来。
fn probe_key(config: &KafkaProbeConfig) -> String {
    config.bootstrap_servers.join(",")
}

// ---------------------------------------------------------------------------
// SQL 域的公共实现（MySQL / PostgreSQL 各自一份状态，逻辑共用）
// ---------------------------------------------------------------------------

fn apply_probe_targets<C>(
    current: &mut BTreeMap<String, SqlState<C>>,
    targets: Vec<C>,
    domain: &str,
    key_of: impl Fn(&C) -> String,
    interval_of: impl Fn(&C) -> Duration,
) {
    let before: Vec<String> = current.keys().cloned().collect();
    let mut next = BTreeMap::new();
    for config in targets {
        let key = key_of(&config);
        match current.remove(&key) {
            // 保留周期 / 闸门 / 在飞状态：目标集合刷新不等于重启采集。
            Some(existing) => {
                next.insert(key, SqlState { config, ..existing });
            }
            None => {
                log::info!(
                    "event=DbTargetAdded domain={domain} target=\"{key}\" interval_ms={}",
                    interval_of(&config).as_millis()
                );
                next.insert(key, SqlState::new(config));
            }
        }
    }
    for removed in &before {
        if !next.contains_key(removed) {
            log::info!("event=DbTargetRemoved domain={domain} target=\"{removed}\"");
        }
    }
    *current = next;
}

fn revoke_probe_targets<C>(current: &mut BTreeMap<String, SqlState<C>>, domain: &str) {
    if !current.is_empty() {
        log::info!(
            "event=DbTargetRemoved domain={domain} targets={}",
            current.len()
        );
    }
    current.clear();
}

fn begin_due<C: Clone>(
    map: &mut BTreeMap<String, SqlState<C>>,
    interval_of: impl Fn(&C) -> Duration,
) -> Option<(String, C)> {
    let now = Instant::now();
    let key = map
        .iter()
        .find(|(_, state)| !state.inflight && state.next_at <= now)
        .map(|(key, _)| key.clone())?;
    let state = map.get_mut(&key)?;
    state.next_at = now + interval_of(&state.config);
    state.inflight = true;
    state.started_at = Some(now);
    state.stalled_logged = false;
    Some((key, state.config.clone()))
}

fn finish_probe<C>(
    map: &mut BTreeMap<String, SqlState<C>>,
    key: &str,
    result: ProbeResult,
    warning_event: &str,
) {
    let Some(state) = map.get_mut(key) else {
        // 实例在采集期间被撤销：结果直接丢弃。
        return;
    };
    state.inflight = false;
    state.started_at = None;
    state.stalled_logged = false;
    if state.gate.changed(&result.warnings) {
        for warning in &result.warnings {
            log::warn!("event={warning_event} target=\"{key}\" detail=\"{warning}\"");
        }
    }
    state.latest = Some(result);
    state.latest_at = Some(Instant::now());
}

fn stalled<C>(state: &mut SqlState<C>, now: Instant, domain: &str, key: &str, budget: Duration) {
    if state.inflight
        && !state.stalled_logged
        && state
            .started_at
            .is_some_and(|at| now.duration_since(at) > budget)
    {
        state.stalled_logged = true;
        log::warn!(
            "event=CollectorTargetStalled domain={domain} target=\"{key}\" budget_ms={}",
            budget.as_millis()
        );
    }
}

/// 采集作业的产物（由 `JoinSet` 送回调度循环）。
enum JobOutcome {
    Scan {
        epoch: u64,
        product: Option<ScanProduct>,
    },
    /// `key` 为目标身份。
    Collected {
        key: JobKey,
        output: CollectorOutput,
    },
}

/// 作业的目标身份：主机轮次 / 某个 Kafka 集群 / 某个 SQL 实例。
enum JobKey {
    Host,
    Kafka(String),
    Sql(String),
    Pg(String),
    Doris(String),
}

impl Scheduler {
    /// 把一个完成的作业落到状态里。
    fn apply(&mut self, outcome: JobOutcome) {
        match outcome {
            JobOutcome::Scan { epoch, product } => self.finish_scan(epoch, product),
            JobOutcome::Collected { key, output } => match (key, output) {
                (JobKey::Host, CollectorOutput::Host { used, outcomes }) => {
                    self.finish_host_round(used, outcomes)
                }
                (JobKey::Kafka(key), CollectorOutput::Kafka { result, groups }) => {
                    self.finish_kafka(&key, result, groups)
                }
                (JobKey::Sql(key), CollectorOutput::Mysql { result }) => {
                    self.finish_sql(&key, result)
                }
                (JobKey::Pg(key), CollectorOutput::Postgres { result }) => {
                    self.finish_pg(&key, result)
                }
                (JobKey::Doris(key), CollectorOutput::Doris { result }) => {
                    self.finish_doris(&key, result)
                }
                (key, output) => {
                    // 分派错了（只可能是改代码时接错分支）：留痕并清标记，别把目标卡死。
                    let domain = output.domain_name();
                    let expected = match key {
                        JobKey::Host => "host_metrics",
                        JobKey::Kafka(_) => kafka::COLLECTION_KIND,
                        JobKey::Sql(_) => super::mysql::COLLECTION_KIND,
                        JobKey::Pg(_) => super::postgres::COLLECTION_KIND,
                        JobKey::Doris(_) => super::doris::COLLECTION_KIND,
                    };
                    log::error!(
                        "event=CollectorOutputMismatch expected={expected} actual={domain}"
                    );
                    self.clear_inflight();
                }
            },
        }
    }
}

// ---------------------------------------------------------------------------
// 进程级入口
// ---------------------------------------------------------------------------

static SCHEDULER: OnceLock<Mutex<Scheduler>> = OnceLock::new();

/// 拿锁；线程 panic 导致中毒时继续用（采集状态坏一格可以，主循环不能因此停摆）。
fn scheduler() -> MutexGuard<'static, Scheduler> {
    SCHEDULER
        .get_or_init(|| Mutex::new(Scheduler::default()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// 投递最新目标视图（发现策略每次刷新后调）。幂等、非阻塞。
pub fn apply_host_view(view: &MetricsTargetView) {
    let start = scheduler().apply_host_view(view);
    if start {
        spawn_worker();
    }
}

/// 投递一次自探扫描（**不等结果**）：主循环只决定何时探。
pub fn request_scan(
    snapshot: Option<wist_contracts::discovery::DiscoverySnapshot>,
    settings: KafkaTargetSettings,
) {
    let start = scheduler().request_scan(snapshot, ScanKind::Kafka(settings));
    if start {
        spawn_worker();
    }
}

/// 投递一次 SQL 自探扫描（**不等结果**）。
pub fn request_sql_scan(
    snapshot: Option<wist_contracts::discovery::DiscoverySnapshot>,
    settings: super::mysql::MysqlTargetSettings,
) {
    let start = scheduler().request_scan(snapshot, ScanKind::Mysql(settings));
    if start {
        spawn_worker();
    }
}

/// 撤授权：停采（下个 tick 内序列消失），并作废待执行 / 在途的自探扫描。
pub fn revoke() {
    scheduler().revoke();
}

/// 撤 SQL 授权：停采（下个 tick 内序列消失），并作废在途的 SQL 扫描。
pub fn revoke_sql() {
    scheduler().revoke_sql();
}

/// 投递一次 PostgreSQL 自探扫描（**不等结果**）。
pub fn request_pg_scan(
    snapshot: Option<wist_contracts::discovery::DiscoverySnapshot>,
    settings: super::postgres::PgTargetSettings,
) {
    let start = scheduler().request_scan(snapshot, ScanKind::Postgres(settings));
    if start {
        spawn_worker();
    }
}

/// 撤 PostgreSQL 授权：停采（下个 tick 内序列消失），并作废在途的扫描。
pub fn revoke_pg() {
    scheduler().revoke_pg();
}

/// 投递一次 Doris FE 自探扫描（**不等结果**）。
pub fn request_doris_scan(
    snapshot: Option<wist_contracts::discovery::DiscoverySnapshot>,
    settings: super::doris::DorisTargetSettings,
) {
    let start = scheduler().request_scan(snapshot, ScanKind::Doris(settings));
    if start {
        spawn_worker();
    }
}

/// 撤 Doris 授权：停采（下个 tick 内序列消失）。
pub fn revoke_doris() {
    scheduler().revoke_doris();
}

/// 最近一次完成的采集结果：主机三域 + Kafka（没有授权就没有 Kafka）。
///
/// 主机部分会对照**传入的**目标视图：目标集合变了就先同步补一轮（毫秒级）。
pub fn collect_all(view: &MetricsTargetView) -> Vec<MetricsCollectionOutcome> {
    scheduler().collect_all_for(view)
}

// ---------------------------------------------------------------------------
// 线程与调度循环
// ---------------------------------------------------------------------------

/// 拉起采集线程（只在第一次投递时调；线程 panic 会在内部自愈）。
fn spawn_worker() {
    let spawned = std::thread::Builder::new()
        .name("collector".to_string())
        .spawn(|| {
            loop {
                let outcome = std::panic::catch_unwind(AssertUnwindSafe(run_forever));
                match outcome {
                    // `run_forever` 是死循环，正常不会返回；返回即视为「该收工了」。
                    Ok(()) => return,
                    Err(_) => {
                        log::error!(
                            "event=CollectorThreadRestarted detail=\"采集线程 panic，已重新拉起\""
                        );
                        std::thread::sleep(RESTART_BACKOFF);
                    }
                }
            }
        });
    if let Err(err) = spawned {
        log::warn!("event=CollectorThreadFailed detail=\"{err}\"");
    }
}

/// 采集线程专用的 runtime。
///
/// **必须同时启用 `io` 与 `time`**：SQL（MySQL / PostgreSQL / Doris）与 Kafka 探针都要
/// 建 TCP 连接，只要缺 `enable_io()`，`sqlx` 在创建 socket 时就会 panic（
/// `A Tokio 1.x context was found, but IO is disabled`）。
///
/// 为什么这个 bug 很难看见：panic 被调度循环当成「作业失败」处理（`clear_inflight`），
/// 下一轮重试再 panic；`latest` 永远不更新，上报就一直重放上一轮的错误 —— 现场看起来
/// 像「密码文件读不到」，实际是「探针根本没跑成功过一轮」。只有主机三域（不碰网络）
/// 不受影响，所以页面上一半指标是好的。
fn collector_runtime() -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
}

fn run_forever() {
    loop {
        let runtime = match collector_runtime() {
            Ok(runtime) => runtime,
            Err(err) => {
                log::warn!("event=CollectorRuntimeFailed detail=\"{err}\"");
                std::thread::sleep(RESTART_BACKOFF);
                continue;
            }
        };
        // `block_on` 里的调度循环不会返回；真要返回了，重新建一个继续跑。
        runtime.block_on(supervise());
    }
}

/// 调度循环：收结果 → 起作业 → 等一个完成或超时空转。
async fn supervise() {
    let permits = Arc::new(Semaphore::new(MAX_CONCURRENT_ROUNDS));
    let mut jobs: JoinSet<JobOutcome> = JoinSet::new();

    loop {
        while let Some(joined) = jobs.try_join_next() {
            handle_join(joined);
        }
        scheduler().log_stalled();

        start_due(&mut jobs, &permits);
        if jobs.is_empty() {
            // 没有在飞的：慢轮询，成本可忽略。
            tokio::time::sleep(IDLE_POLL).await;
        } else {
            tokio::select! {
                joined = jobs.join_next() => {
                    if let Some(joined) = joined {
                        handle_join(joined);
                    }
                }
                _ = tokio::time::sleep(IDLE_POLL) => {}
            }
        }
    }
}

fn handle_join(joined: Result<JobOutcome, tokio::task::JoinError>) {
    match joined {
        Ok(outcome) => scheduler().apply(outcome),
        Err(err) => {
            log::warn!("event=CollectorJobFailed detail=\"{err}\"");
            // 作业在返回结果前就没了（async 代码 panic）：清标记，下一轮重新排。
            scheduler().clear_inflight();
        }
    }
}

/// 起所有能起的作业；返回是否起了至少一个。
fn start_due(jobs: &mut JoinSet<JobOutcome>, permits: &Arc<Semaphore>) -> bool {
    let mut started = false;

    // 自探最优先：新挂上的集群要尽快可用。
    if scheduler().scan_can_start()
        && let Ok(permit) = permits.clone().try_acquire_owned()
        && let Some(scan) = scheduler().begin_scan()
    {
        let epoch = scan.epoch;
        jobs.spawn(async move {
            let _permit = permit;
            let product = tokio::task::spawn_blocking(move || match &scan.kind {
                ScanKind::Kafka(settings) => ScanProduct::Kafka(kafka::targets_from_discovery(
                    scan.snapshot.as_ref(),
                    settings,
                )),
                ScanKind::Mysql(settings) => ScanProduct::Mysql(
                    super::mysql::targets_from_discovery(scan.snapshot.as_ref(), settings),
                ),
                ScanKind::Postgres(settings) => ScanProduct::Postgres(
                    super::postgres::targets_from_discovery(scan.snapshot.as_ref(), settings),
                ),
                ScanKind::Doris(settings) => ScanProduct::Doris(
                    super::doris::targets_from_discovery(scan.snapshot.as_ref(), settings),
                ),
            })
            .await
            .ok();
            JobOutcome::Scan { epoch, product }
        });
        started = true;
    }

    // 主机三域。
    if scheduler().host_can_start()
        && let Ok(permit) = permits.clone().try_acquire_owned()
        && let Some(collector) = scheduler().begin_host_round()
    {
        jobs.spawn(async move {
            let _permit = permit;
            JobOutcome::Collected {
                key: JobKey::Host,
                output: collector.collect().await,
            }
        });
        started = true;
    }

    // Kafka：按各自周期，能起几个起几个（受总并发闸门约束）。
    loop {
        let Ok(permit) = permits.clone().try_acquire_owned() else {
            break;
        };
        let Some((key, collector)) = scheduler().begin_next_due_kafka() else {
            break;
        };
        jobs.spawn(async move {
            let _permit = permit;
            JobOutcome::Collected {
                key: JobKey::Kafka(key),
                output: collector.collect().await,
            }
        });
        started = true;
    }

    // SQL：同 Kafka，但作业本身是 async（不占阻塞池）。
    loop {
        let Ok(permit) = permits.clone().try_acquire_owned() else {
            break;
        };
        let Some((key, collector)) = scheduler().begin_next_due_sql() else {
            break;
        };
        jobs.spawn(async move {
            let _permit = permit;
            JobOutcome::Collected {
                key: JobKey::Sql(key),
                output: collector.collect().await,
            }
        });
        started = true;
    }

    // Doris。
    loop {
        let Ok(permit) = permits.clone().try_acquire_owned() else {
            break;
        };
        let Some((key, collector)) = scheduler().begin_next_due_doris() else {
            break;
        };
        jobs.spawn(async move {
            let _permit = permit;
            JobOutcome::Collected {
                key: JobKey::Doris(key),
                output: collector.collect().await,
            }
        });
        started = true;
    }

    // PostgreSQL：与 MySQL 并行（同一个并发闸门）。
    loop {
        let Ok(permit) = permits.clone().try_acquire_owned() else {
            break;
        };
        let Some((key, collector)) = scheduler().begin_next_due_pg() else {
            break;
        };
        jobs.spawn(async move {
            let _permit = permit;
            JobOutcome::Collected {
                key: JobKey::Pg(key),
                output: collector.collect().await,
            }
        });
        started = true;
    }

    started
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::telemetry::metrics::runtime::MetricsCollectionTargetSample;
    use wist_contracts::discovery::StringKeyValue;

    /// 采集线程的 runtime **必须**启用 IO driver。
    ///
    /// 只用 `enable_time()` 时，`sqlx` 建连会在创建 socket 的那一步 panic
    /// （`A Tokio 1.x context was found, but IO is disabled`）。panic 被调度循环
    /// 当成一次作业失败清掉在飞标记，下一轮再 panic —— 结果是探针永远产出不了
    /// 新的 `latest`，上报一直重放上一轮的错误（现场表现：密码文件已经就位，
    /// 页面却一直报「读不到密码文件」）。
    #[test]
    fn the_collector_runtime_enables_io() {
        let runtime = collector_runtime().expect("collector runtime");
        let bound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            runtime.block_on(async { tokio::net::TcpListener::bind("127.0.0.1:0").await.is_ok() })
        }));
        assert!(
            matches!(bound, Ok(true)),
            "采集 runtime 缺少 enable_io()：SQL 探针建 TCP 连接会 panic，结果永不刷新"
        );
    }

    /// `enable_time()` 也不能丢：所有探针都用 `tokio::time::timeout` 兜超时，
    /// 缺 time driver 同样会 panic（只是文案换成 "time is disabled"）。
    #[test]
    fn the_collector_runtime_enables_time() {
        let runtime = collector_runtime().expect("collector runtime");
        let slept = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            runtime.block_on(async { tokio::time::sleep(Duration::from_millis(1)).await })
        }));
        assert!(
            slept.is_ok(),
            "采集 runtime 缺少 enable_time()：探针的超时包装会 panic"
        );
    }

    /// 作业 panic 后目标必须能重新排上，而不是永远卡在「在飞」。
    ///
    /// 这是本次现场 bug 的第二半：runtime 缺 IO 时每轮作业都 panic，
    /// `clear_inflight` 虽然每轮清一次，但 `latest` 仍是上一轮的旧结果。
    #[test]
    fn a_crashed_round_is_rescheduled_instead_of_stuck_in_flight() {
        let mut runtime = Scheduler::default();
        runtime.apply_pg_targets(vec![pg_config(5432)]);
        let key = "postgres:127.0.0.1:5432".to_string();

        assert!(runtime.begin_next_due_pg().is_some(), "首轮到期");
        assert!(
            runtime.begin_next_due_pg().is_none(),
            "在飞期间不得重复排同一条目标"
        );

        // 作业 panic：调度循环走 `clear_inflight`。把下一轮时间拨回来，它必须还能被选中。
        runtime.clear_inflight();
        runtime.pg.get_mut(&key).expect("目标仍在").next_at =
            Instant::now() - Duration::from_millis(1);
        assert_eq!(
            runtime.begin_next_due_pg().map(|(key, _)| key),
            Some(key),
            "清掉在飞标记后必须能重新排上"
        );
    }

    /// 探针停摆后，旧结果**不得**继续当作「当前状态」上报。
    ///
    /// 现场症状：错误文本一字不变、`observed_at` 却一直新 —— 因为 `latest` 停在很早
    /// 那一刻，而上报每拍都要重建快照。超过保鲜期就该退回 `pending` 并说明原因，
    /// 而不是把一个多小时前的结论报成「现在」。
    #[test]
    fn a_probe_result_older_than_the_staleness_window_is_not_reported_as_current() {
        let mut runtime = Scheduler::default();
        runtime.apply_pg_targets(vec![pg_config(5432)]);
        let key = "postgres:127.0.0.1:5432".to_string();

        let (_key, _collector) = runtime.begin_next_due_pg().expect("首轮到期");
        runtime.finish_pg(&key, probe_result(1, 1, &key));
        assert_eq!(
            runtime.pg_outcome().expect("域存在").status,
            "failed",
            "新鲜的结果照旧上报"
        );

        // 模拟停摆：结果还在，但已经超过 3 个采集周期（interval = 30s）没有更新。
        runtime.pg.get_mut(&key).expect("目标仍在").latest_at =
            Some(Instant::now() - Duration::from_secs(91));

        let outcome = runtime.pg_outcome().expect("授权没撤，域仍在");
        assert_eq!(outcome.status, "pending", "过期的旧结果不得再当作当前状态");
        assert!(
            outcome
                .last_error
                .as_deref()
                .unwrap_or_default()
                .contains("停摆"),
            "要说明为什么暂不判定：{:?}",
            outcome.last_error
        );
        assert!(outcome.sample_targets.is_empty());
    }

    fn cluster_config(addr: &str) -> KafkaProbeConfig {
        KafkaProbeConfig::new(
            vec![addr.to_string()],
            "wist-agentd-test".to_string(),
            200,
            1_000,
        )
    }

    fn target_settings() -> KafkaTargetSettings {
        KafkaTargetSettings {
            client_id: "wist-agentd-test".to_string(),
            timeout: Duration::from_millis(500),
            interval: Duration::from_secs(30),
            group_interval: Duration::from_secs(60),
            groups: crate::telemetry::metrics::kafka_groups::GroupPolicy::default(),
        }
    }

    fn probe_result(attempted: usize, failed: usize, resource: &str) -> ProbeResult {
        let mut result = ProbeResult {
            targets: Vec::new(),
            attempted,
            failed,
            last_error: None,
            warnings: Vec::new(),
        };
        if failed == 0 {
            result.targets = vec![MetricsCollectionTargetSample {
                candidate_id: resource.to_string(),
                target_ref: resource.to_string(),
                status: "succeeded".to_string(),
                last_error: None,
                resource_ref: resource.to_string(),
                execution_hints: Vec::new(),
                runtime_facts: vec![StringKeyValue::new("kafka.broker.up", "1")],
                labeled_facts: Vec::new(),
            }];
        } else {
            result.last_error = Some("metadata failed".to_string());
        }
        result
    }

    fn empty_view() -> MetricsTargetView {
        MetricsTargetView {
            generated_at: "2026-11-05T00:00:00Z".to_string(),
            targets: Vec::new(),
            process_selection_error: None,
            container_scan_error: None,
        }
    }

    #[test]
    fn reconcile_is_idempotent_and_revocation_removes_the_domain() {
        let mut runtime = Scheduler::default();
        let config = cluster_config("a:9092");

        runtime.reconcile(vec![config.clone()]);
        runtime.reconcile(vec![config.clone()]);
        assert_eq!(runtime.kafka.len(), 1, "幂等，不会多出集群");

        runtime.revoke();
        assert!(runtime.kafka.is_empty(), "撤授权要停采");
        assert!(runtime.kafka_outcome().is_none(), "域从快照里消失");
    }

    #[test]
    fn collect_all_merges_host_and_kafka_domains() {
        let mut runtime = Scheduler::default();
        runtime.reconcile(vec![cluster_config("a:9092")]);

        let (key, _collector) = runtime.begin_next_due_kafka().expect("a 到期");
        runtime.finish_kafka(
            &key,
            probe_result(1, 0, "kafka:cluster-a:0"),
            GroupCache::default(),
        );

        let outcomes = runtime.collect_all_for(&empty_view());
        let kafka = outcomes
            .iter()
            .find(|outcome| outcome.collection_kind == kafka::COLLECTION_KIND)
            .expect("Kafka 域");
        assert_eq!(kafka.status, "succeeded");
        assert_eq!(kafka.attempted_targets, 1);
        assert_eq!(kafka.succeeded_targets, 1);
    }

    #[test]
    fn duplicate_targets_across_clusters_are_collapsed() {
        let mut runtime = Scheduler::default();
        runtime.reconcile(vec![cluster_config("a:9092"), cluster_config("b:9092")]);

        // 两个集群的 Metadata 都会给出同一台 broker（同一 resource_ref）。
        for _ in 0..2 {
            let (key, _) = runtime.begin_next_due_kafka().expect("到期");
            runtime.finish_kafka(
                &key,
                probe_result(1, 0, "kafka:same:0"),
                GroupCache::default(),
            );
        }

        let outcome = runtime.kafka_outcome().expect("域存在");
        assert_eq!(
            outcome.sample_targets.len(),
            1,
            "同一个 broker 不能出两条序列：{:?}",
            outcome
                .sample_targets
                .iter()
                .map(|target| &target.resource_ref)
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn a_finished_probe_for_a_revoked_cluster_is_dropped() {
        let mut runtime = Scheduler::default();
        runtime.reconcile(vec![cluster_config("a:9092")]);
        let (key, _) = runtime.begin_next_due_kafka().expect("到期");
        // 探测过程中授权被撤销。
        runtime.revoke();
        runtime.finish_kafka(&key, probe_result(1, 0, "kafka:x:0"), GroupCache::default());
        assert!(runtime.kafka_outcome().is_none());
    }

    #[test]
    fn a_scan_is_queued_and_starts_the_worker_even_without_clusters() {
        let mut runtime = Scheduler::default();
        assert!(
            runtime.request_scan(None, ScanKind::Kafka(target_settings())),
            "没有集群也要拉采集线程"
        );
        assert!(
            !runtime.request_scan(None, ScanKind::Kafka(target_settings())),
            "线程不重复起"
        );

        let scan = runtime.begin_scan().expect("有可执行的扫描");
        assert!(scan.snapshot.is_none());
        assert!(runtime.begin_scan().is_none(), "在飞时不能重复起");
    }

    #[test]
    fn an_empty_scan_reports_no_endpoint_once_and_recovers() {
        let mut runtime = Scheduler::default();
        let epoch = runtime.scan_epoch;

        runtime.finish_scan(epoch, Some(ScanProduct::Kafka(Vec::new())));
        assert!(runtime.no_endpoint_logged);
        runtime.finish_scan(epoch, Some(ScanProduct::Kafka(Vec::new())));
        assert!(runtime.no_endpoint_logged, "同一状态不重复说");

        runtime.finish_scan(
            epoch,
            Some(ScanProduct::Kafka(vec![cluster_config("a:9092")])),
        );
        assert!(!runtime.no_endpoint_logged, "端点回来要复位");
        assert_eq!(runtime.kafka.len(), 1);
    }

    #[test]
    fn a_scan_result_that_arrives_after_revocation_is_dropped() {
        let mut runtime = Scheduler::default();
        runtime.request_scan(None, ScanKind::Kafka(target_settings()));
        let scan = runtime.begin_scan().expect("scan");

        runtime.revoke();
        runtime.finish_scan(
            scan.epoch,
            Some(ScanProduct::Kafka(vec![cluster_config("a:9092")])),
        );

        assert!(
            runtime.kafka.is_empty(),
            "撤授权后晚一步回来的扫描不能把集群加回去"
        );
        assert!(runtime.kafka_outcome().is_none());
    }

    #[test]
    fn only_the_latest_scan_result_is_applied() {
        let mut runtime = Scheduler::default();
        runtime.request_scan(None, ScanKind::Kafka(target_settings()));
        let first = runtime.begin_scan().expect("first");
        runtime.request_scan(None, ScanKind::Kafka(target_settings()));
        let second = runtime.begin_scan().expect("second");
        assert!(second.epoch > first.epoch);

        runtime.finish_scan(
            first.epoch,
            Some(ScanProduct::Kafka(vec![cluster_config("a:9092")])),
        );
        assert!(runtime.kafka.is_empty(), "旧扫描要丢弃");

        runtime.finish_scan(
            second.epoch,
            Some(ScanProduct::Kafka(vec![cluster_config("b:9092")])),
        );
        assert_eq!(runtime.kafka.len(), 1, "最新扫描生效");
        assert!(runtime.kafka.contains_key("b:9092"));
    }

    #[test]
    fn a_scan_job_failure_does_not_look_like_no_endpoint() {
        let mut runtime = Scheduler::default();
        runtime.finish_scan(runtime.scan_epoch, None);
        assert!(!runtime.no_endpoint_logged, "异常不是「没有端点」");
        assert!(!runtime.scan_inflight);
    }

    #[test]
    fn a_stalled_round_keeps_the_target_in_flight() {
        // 阻塞作业不可取消：超预算只报一次，标记保留到作业真正返回。
        let mut runtime = Scheduler::default();
        runtime.reconcile(vec![cluster_config("a:9092")]);
        let (_key, _) = runtime.begin_next_due_kafka().expect("到期");
        runtime
            .kafka
            .values_mut()
            .for_each(|state| state.started_at = Some(Instant::now() - KAFKA_ROUND_BUDGET * 2));

        runtime.log_stalled();
        assert!(
            runtime.kafka.values().all(|state| state.stalled_logged),
            "超预算要留痕"
        );
        assert!(
            runtime.begin_next_due_kafka().is_none(),
            "在飞时不能给同一个目标再排一轮"
        );
    }

    fn sql_config(port: u16) -> super::super::mysql::MysqlProbeConfig {
        super::super::mysql::MysqlProbeConfig::new("127.0.0.1", port, 1_000, 30_000)
    }

    #[test]
    fn a_sql_instance_is_scheduled_and_reported() {
        let mut runtime = Scheduler::default();
        runtime.apply_sql_targets(vec![sql_config(3306)]);

        let (key, _collector) = runtime.begin_next_due_sql().expect("到期");
        assert_eq!(key, "mysql:127.0.0.1:3306");
        runtime.finish_sql(&key, probe_result(1, 0, "mysql:127.0.0.1:3306"));

        let outcome = runtime.sql_outcome().expect("域存在");
        assert_eq!(
            outcome.collection_kind,
            super::super::mysql::COLLECTION_KIND
        );
        assert_eq!(outcome.status, "succeeded");
        assert_eq!(outcome.succeeded_targets, 1);
    }

    #[test]
    fn revoking_sql_drops_the_domain_instead_of_freezing_it() {
        let mut runtime = Scheduler::default();
        runtime.apply_sql_targets(vec![sql_config(3306)]);
        runtime.finish_sql(
            "mysql:127.0.0.1:3306",
            probe_result(1, 0, "mysql:127.0.0.1:3306"),
        );
        assert!(runtime.sql_outcome().is_some());

        runtime.revoke_sql();

        assert!(runtime.sql_outcome().is_none(), "撤授权后域消失");
        assert!(runtime.begin_next_due_sql().is_none(), "不再安排新的轮次");
    }

    #[test]
    fn an_in_flight_sql_round_is_not_scheduled_twice() {
        let mut runtime = Scheduler::default();
        runtime.apply_sql_targets(vec![sql_config(3306)]);

        let _ = runtime.begin_next_due_sql().expect("到期");

        assert!(runtime.begin_next_due_sql().is_none(), "在飞时不重复排轮");
    }

    #[test]
    fn refreshing_sql_targets_keeps_the_in_flight_state() {
        let mut runtime = Scheduler::default();
        runtime.apply_sql_targets(vec![sql_config(3306)]);
        let _ = runtime.begin_next_due_sql().expect("到期");

        // 目标集合正在被重复投递（每次发现刷新都会投一次）。
        runtime.apply_sql_targets(vec![sql_config(3306)]);

        assert!(
            runtime.begin_next_due_sql().is_none(),
            "刷新目标集合不等于重启采集"
        );
    }

    /// 同一 tick 依次投递三个 SQL 域：三个都要真正扫到。
    ///
    /// 回归：原来共用一个 `pending_scan`（后投覆盖先投）+ 一个 `sql_scan_epoch`，
    /// 现场只看到 Doris 的扫描，PG/MySQL 永远不出 `DbTargetAdded`。
    #[test]
    fn every_sql_domain_requested_in_one_tick_is_scanned() {
        let mut runtime = Scheduler::default();
        runtime.request_scan(None, ScanKind::Mysql(Default::default()));
        runtime.request_scan(None, ScanKind::Postgres(Default::default()));
        runtime.request_scan(None, ScanKind::Doris(Default::default()));

        let mut applied = Vec::new();
        while let Some(scan) = runtime.begin_scan() {
            runtime.scan_inflight = false;
            match scan.kind {
                ScanKind::Mysql(_) => {
                    applied.push("mysql");
                    runtime
                        .finish_scan(scan.epoch, Some(ScanProduct::Mysql(vec![sql_config(3306)])));
                }
                ScanKind::Postgres(_) => {
                    applied.push("postgres");
                    runtime.finish_scan(
                        scan.epoch,
                        Some(ScanProduct::Postgres(vec![pg_config(5432)])),
                    );
                }
                ScanKind::Doris(_) => {
                    applied.push("doris");
                    runtime.finish_scan(
                        scan.epoch,
                        Some(ScanProduct::Doris(vec![doris_config(9030)])),
                    );
                }
                ScanKind::Kafka(_) => unreachable!(),
            }
        }

        assert_eq!(applied, ["mysql", "postgres", "doris"]);
        assert_eq!(runtime.sql.len(), 1);
        assert_eq!(runtime.pg.len(), 1);
        assert_eq!(runtime.doris.len(), 1);
    }

    #[test]
    fn a_second_request_for_the_same_domain_replaces_the_pending_one() {
        let mut runtime = Scheduler::default();
        runtime.request_scan(None, ScanKind::Postgres(Default::default()));
        let first_epoch = runtime.pg_scan_epoch;
        runtime.request_scan(None, ScanKind::Postgres(Default::default()));
        let second_epoch = runtime.pg_scan_epoch;
        assert!(second_epoch > first_epoch);

        let scan = runtime.begin_scan().expect("pending");
        assert_eq!(scan.epoch, second_epoch, "同域只保留最新一条");
        assert!(runtime.begin_scan().is_none());
    }

    #[test]
    fn revoking_pg_keeps_other_sql_scans_pending() {
        let mut runtime = Scheduler::default();
        runtime.request_scan(None, ScanKind::Postgres(Default::default()));
        runtime.request_scan(None, ScanKind::Doris(Default::default()));

        runtime.revoke_pg();

        let scan = runtime.begin_scan().expect("Doris 仍待扫");
        assert!(matches!(scan.kind, ScanKind::Doris(_)));
    }

    #[test]
    fn a_stale_doris_result_is_dropped_after_a_newer_request() {
        let mut runtime = Scheduler::default();
        runtime.request_scan(None, ScanKind::Doris(Default::default()));
        let first = runtime.begin_scan().expect("first");
        runtime.request_scan(None, ScanKind::Doris(Default::default()));
        let second = runtime.begin_scan().expect("second");
        assert!(second.epoch > first.epoch);

        runtime.finish_scan(
            first.epoch,
            Some(ScanProduct::Doris(vec![doris_config(9030)])),
        );
        assert!(runtime.doris.is_empty(), "旧代次的结果必须丢弃");

        runtime.finish_scan(
            second.epoch,
            Some(ScanProduct::Doris(vec![doris_config(9031)])),
        );
        assert_eq!(runtime.doris.len(), 1);
    }

    #[test]
    fn a_mysql_scan_product_lands_in_the_sql_domain() {
        let mut runtime = Scheduler::default();
        runtime.request_scan(None, ScanKind::Mysql(Default::default()));
        let epoch = runtime.sql_scan_epoch;

        runtime.finish_scan(epoch, Some(ScanProduct::Mysql(vec![sql_config(3307)])));

        assert_eq!(runtime.sql.len(), 1);
        assert!(runtime.sql.contains_key("mysql:127.0.0.1:3307"));
    }

    #[test]
    fn a_stale_mysql_scan_result_is_dropped_after_revocation() {
        let mut runtime = Scheduler::default();
        runtime.request_scan(None, ScanKind::Mysql(Default::default()));
        let epoch = runtime.sql_scan_epoch;

        runtime.revoke_sql();
        runtime.finish_scan(epoch, Some(ScanProduct::Mysql(vec![sql_config(3306)])));

        assert!(
            runtime.sql.is_empty(),
            "撤授权后晚一步回来的扫描不能把实例加回去"
        );
    }

    #[test]
    fn a_kafka_revocation_does_not_cancel_a_pending_sql_scan() {
        let mut runtime = Scheduler::default();
        runtime.request_scan(None, ScanKind::Mysql(Default::default()));

        runtime.revoke();

        assert!(
            runtime.begin_scan().is_some(),
            "撤 Kafka 授权不该连带丢掉 SQL 扫描"
        );
    }

    fn pg_config(port: u16) -> super::super::postgres::PgProbeConfig {
        super::super::postgres::PgProbeConfig::new("127.0.0.1", port, 1_000, 30_000)
    }

    fn doris_config(port: u16) -> super::super::doris::DorisProbeConfig {
        super::super::doris::DorisProbeConfig::new("127.0.0.1", port, 1_000, 30_000)
    }

    #[test]
    fn a_pg_instance_is_scheduled_and_reported() {
        let mut runtime = Scheduler::default();
        runtime.apply_pg_targets(vec![pg_config(5432)]);

        let (key, _collector) = runtime.begin_next_due_pg().expect("到期");
        assert_eq!(key, "postgres:127.0.0.1:5432");
        runtime.finish_pg(&key, probe_result(1, 0, "postgres:127.0.0.1:5432"));

        let outcome = runtime.pg_outcome().expect("域存在");
        assert_eq!(
            outcome.collection_kind,
            super::super::postgres::COLLECTION_KIND
        );
        assert_eq!(outcome.status, "succeeded");
        assert!(runtime.sql_outcome().is_none(), "MySQL 域不该被 PG 带出来");
    }

    #[test]
    fn a_doris_fe_is_scheduled_and_reported() {
        let mut runtime = Scheduler::default();
        runtime.apply_doris_targets(vec![doris_config(9030)]);

        let (key, _collector) = runtime.begin_next_due_doris().expect("到期");
        assert_eq!(key, "doris:127.0.0.1:9030");
        runtime.finish_doris(&key, probe_result(1, 0, "doris:127.0.0.1:9030"));

        let outcome = runtime.doris_outcome().expect("域存在");
        assert_eq!(
            outcome.collection_kind,
            super::super::doris::COLLECTION_KIND
        );
        assert_eq!(outcome.status, "succeeded");
    }

    #[test]
    fn the_snapshot_carries_every_authorized_domain() {
        let mut runtime = Scheduler::default();
        runtime.apply_host_view(&empty_view());
        runtime.reconcile(vec![cluster_config("a:9092")]);
        runtime.apply_sql_targets(vec![sql_config(3306)]);
        runtime.apply_pg_targets(vec![pg_config(5432)]);
        runtime.apply_doris_targets(vec![doris_config(9030)]);

        let view = empty_view();
        // 主机三域由 `apply_host_view` 同步补一轮；其余三域还没跑过 = pending。
        let outcomes = runtime.collect_all_for(&view);
        let kinds: Vec<&str> = outcomes
            .iter()
            .map(|outcome| outcome.collection_kind.as_str())
            .collect();

        for kind in [
            "host_metrics",
            "process_metrics",
            "container_metrics",
            super::super::kafka::COLLECTION_KIND,
            super::super::mysql::COLLECTION_KIND,
            super::super::postgres::COLLECTION_KIND,
            super::super::doris::COLLECTION_KIND,
        ] {
            assert!(kinds.contains(&kind), "快照缺少 {kind}：{kinds:?}");
        }
    }

    #[test]
    fn revoking_mysql_keeps_a_pending_doris_scan() {
        let mut runtime = Scheduler::default();
        runtime.request_scan(None, ScanKind::Doris(Default::default()));

        runtime.revoke_sql();

        assert!(
            runtime.begin_scan().is_some(),
            "撤 MySQL 授权不该丢掉 Doris 的扫描"
        );
    }

    #[test]
    fn revoking_doris_cancels_its_pending_scan() {
        let mut runtime = Scheduler::default();
        runtime.request_scan(None, ScanKind::Doris(Default::default()));

        runtime.revoke_doris();

        assert!(
            runtime.begin_scan().is_none(),
            "撤 Doris 授权要作废它自己的扫描"
        );
    }

    #[test]
    fn revoking_every_domain_stops_all_rounds() {
        let mut runtime = Scheduler::default();
        runtime.apply_sql_targets(vec![sql_config(3306)]);
        runtime.apply_pg_targets(vec![pg_config(5432)]);
        runtime.apply_doris_targets(vec![doris_config(9030)]);

        runtime.revoke_sql();
        runtime.revoke_pg();
        runtime.revoke_doris();

        assert!(runtime.begin_next_due_sql().is_none());
        assert!(runtime.begin_next_due_pg().is_none());
        assert!(runtime.begin_next_due_doris().is_none());
        assert!(runtime.sql_outcome().is_none());
        assert!(runtime.pg_outcome().is_none());
        assert!(runtime.doris_outcome().is_none());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn the_host_collector_runs_as_a_job() {
        let view = empty_view();
        let output = Collector::Host(view).collect().await;
        let CollectorOutput::Host { used, outcomes } = output else {
            panic!("主机分支必须返回 Host 产物");
        };
        assert!(used.is_empty());
        assert_eq!(outcomes.len(), 3, "host / process / container 各一条");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn the_kafka_collector_hands_the_group_cache_back() {
        let config = KafkaProbeConfig::new(
            vec!["127.0.0.1:1".to_string()],
            "wist-agentd-test".to_string(),
            50,
            1_000,
        );
        let output = Collector::Kafka {
            config: Box::new(config),
            groups: GroupCache::default(),
        }
        .collect()
        .await;
        let CollectorOutput::Kafka { result, .. } = output else {
            panic!("Kafka 分支必须返回 Kafka 产物");
        };
        assert_eq!(result.attempted, 1);
        assert_eq!(result.failed, 1, "连不上就是整轮失败");
        assert!(result.targets.is_empty(), "连不上不造样本");
    }
}

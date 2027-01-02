//! `AgentConfig` contract types.

use serde::{Deserialize, Serialize};

use wist_contracts::SCHEMA_VERSION_V1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Discovery", module = "Discovery.Config")]
#[serde(deny_unknown_fields)]
pub struct AgentConfig {
    pub schema_version: String,
    #[serde(default)]
    pub agent: AgentSection,
    #[serde(default)]
    pub control_plane: ControlPlaneSection,
    #[serde(default)]
    pub paths: PathsSection,
    #[serde(default)]
    pub execution: ExecutionSection,
    #[serde(default)]
    pub telemetry: TelemetrySection,
    #[serde(default)]
    pub discovery: DiscoverySection,
    /// 指标的选择类 label（`[metrics.labels]`）：用途 / 环境 / 部署单元。
    #[serde(default)]
    pub metrics: MetricsSection,
    /// Kafka 应用指标（`[kafka]`）：协议探针，不依赖任何 exporter。
    ///
    /// 设计见 `wist-design/doc/design/telemetry/kafka-broker-metrics-spec.md`。
    #[serde(default)]
    pub kafka: KafkaSection,
    /// MySQL / TiDB 应用指标（`[mysql]`）：SQL 直采，只读。
    ///
    /// 这里**只有调优旋钮**：采集开关由采集面授权决定，端口由自探决定，
    /// 凭据在 `/etc/wist-agentd/secrets/mysql/<key>/`。
    #[serde(default)]
    pub mysql: MysqlSection,
    /// PostgreSQL 应用指标（`[postgres]`）：与 `[mysql]` 同形。
    #[serde(default)]
    pub postgres: PgSection,
    /// Doris 应用指标（`[doris]`）：与 `[mysql]` 同形。
    #[serde(default)]
    pub doris: PgSection,
    /// 本进程**运行日志**的 `[log]` 段（与 `telemetry.logs` 的“被采集日志”不同）。
    ///
    /// 直接内嵌共享 crate 的单类型 [`wist_log::LogSection`]（同名同义，单一事实来源），
    /// 在 daemon 启动早期交给 `wist_log::init`。
    #[serde(default)]
    pub log: wist_log::LogSection,
    /// 计划签发证明（`[attestation]`）的本地信任锚与强制开关。
    ///
    /// 单列一段而不是塞进 `[execution]`：它回答的是「本机凭什么相信这份计划」，
    /// 与 `max_running_actions` 这类执行调优旋钮不是一件事；改它意味着换信任锚。
    #[serde(default)]
    pub attestation: AttestationSection,
    /// 暴露面外部可访问性实测（`[light]`）：agentd 用既有客户端证书去灯塔认领任务。
    #[serde(default)]
    pub light: LightSection,
}

impl AgentConfig {
    pub fn new(
        agent: AgentSection,
        control_plane: ControlPlaneSection,
        paths: PathsSection,
        execution: ExecutionSection,
    ) -> Self {
        Self {
            schema_version: SCHEMA_VERSION_V1.to_string(),
            agent,
            control_plane,
            paths,
            execution,
            telemetry: TelemetrySection::default(),
            discovery: DiscoverySection::default(),
            metrics: MetricsSection::default(),
            kafka: KafkaSection::default(),
            mysql: MysqlSection::default(),
            postgres: PgSection::default(),
            doris: PgSection::default(),
            log: wist_log::LogSection::default(),
            attestation: AttestationSection::default(),
            light: LightSection::default(),
        }
    }

    pub fn with_telemetry(mut self, telemetry: TelemetrySection) -> Self {
        self.telemetry = telemetry;
        self
    }
}

/// 指标的选择类 label：只圈定范围，不参与身份判定。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Discovery", module = "Discovery.Config")]
#[serde(deny_unknown_fields)]
pub struct MetricsSection {
    /// 允许的键：`app` / `env` / `cluster` / `role` / `shard` / `tier` / `region` / `zone`。
    #[serde(default)]
    pub labels: std::collections::BTreeMap<String, String>,
}

/// `[kafka]`：Kafka 协议探针的**调优旋钮**。
///
/// 采集不再由本段启停：授权来自采集面（`collect_metrics` + `KafkaCluster/auto`），
/// 端点 / 协议由本机自探（`discovery::kafka_source`），凭据固定在
/// `/etc/wist-agentd/secrets/kafka`。下面的连通性字段**能加载但不生效**
/// （见 [`KafkaSection::ignored_legacy_fields`]），保留只为旧配置不至于启动失败。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Discovery", module = "Discovery.Config")]
#[serde(deny_unknown_fields)]
pub struct KafkaSection {
    /// 兼容字段：**不再**决定是否采集（采集由采集面授权驱动）。
    #[serde(default)]
    pub enabled: bool,
    /// 兼容字段：端点由自探决定（这里写了也不会有任何效果）。
    #[serde(default)]
    pub bootstrap_servers: Vec<String>,
    /// 兼容字段：协议由自探的监听器决定（这里写了也不会有任何效果）。
    #[serde(default = "default_kafka_security_protocol")]
    pub security_protocol: String,
    /// 兼容字段：机制固定为 `auto`（同一加密等级内由 broker 的列表选）。
    #[serde(default = "default_kafka_sasl_mechanism")]
    pub sasl_mechanism: String,
    /// 兼容字段：用户名固定为 `wist-probe`。
    #[serde(default)]
    pub username: Option<String>,
    /// 兼容字段：密码固定从 `/etc/wist-agentd/secrets/kafka/probe` 读。
    #[serde(default)]
    pub password_file: Option<String>,
    /// 兼容字段：私有 CA 固定从 `/etc/wist-agentd/secrets/kafka/ca.pem` 读（存在才用）。
    #[serde(default)]
    pub tls_ca_file: Option<String>,
    /// 采集周期（毫秒）。默认 30s：metadata 一次拿全集群，很便宜。
    #[serde(default = "default_kafka_interval_ms")]
    pub interval_ms: u64,
    /// 单次请求超时（毫秒）。默认 5s。
    #[serde(default = "default_kafka_timeout_ms")]
    pub timeout_ms: u64,
    /// 消费组采集周期（毫秒）。默认 60s（规范 §6 建议 60–300s）。
    ///
    /// lag 是成本主项（每个组要 `DescribeGroups` + `OffsetFetch` + 每 leader 一次
    /// `ListOffsets`），所以它有自己的节奏，不跟拓扑面（30s）跑。
    #[serde(default = "default_kafka_lag_interval_ms")]
    pub lag_interval_ms: u64,
    /// 只发这些组（非空时忽略阈值）。空 = 按阈值过滤（规范 §5）。
    #[serde(default)]
    pub lag_group_allowlist: Vec<String>,
    /// 单轮最多查多少个组。默认 200（超出按组名稳定截断，丢弃数计入 warnings）。
    #[serde(default = "default_kafka_max_groups")]
    pub max_groups: usize,
    /// 白名单为空时，只发总 lag 超过该值的组。默认 1000。
    #[serde(default = "default_kafka_lag_threshold")]
    pub lag_threshold: i64,
}

impl Default for KafkaSection {
    fn default() -> Self {
        Self {
            enabled: false,
            bootstrap_servers: Vec::new(),
            security_protocol: default_kafka_security_protocol(),
            sasl_mechanism: default_kafka_sasl_mechanism(),
            username: None,
            password_file: None,
            tls_ca_file: None,
            interval_ms: default_kafka_interval_ms(),
            timeout_ms: default_kafka_timeout_ms(),
            lag_interval_ms: default_kafka_lag_interval_ms(),
            lag_group_allowlist: Vec::new(),
            max_groups: default_kafka_max_groups(),
            lag_threshold: default_kafka_lag_threshold(),
        }
    }
}

impl KafkaSection {
    /// 旧版 `[kafka]` 里**已经不起作用**的字段。
    ///
    /// 端点 / 协议 / 凭据全部由自探与固定约定（`secrets/kafka/probe`）决定，这几个
    /// 字段仍然能加载（不能让旧配置把 agentd 拦在门外），但改了也不会有任何效果。
    /// 启动日志据此点名，避免「一处配置、两处真相」。
    pub fn ignored_legacy_fields(&self) -> Vec<&'static str> {
        let mut ignored = Vec::new();
        if !self.bootstrap_servers.is_empty() {
            ignored.push("bootstrap_servers");
        }
        if self.security_protocol != default_kafka_security_protocol() {
            ignored.push("security_protocol");
        }
        if self.sasl_mechanism != default_kafka_sasl_mechanism() {
            ignored.push("sasl_mechanism");
        }
        if self.username.is_some() {
            ignored.push("username");
        }
        if self.password_file.is_some() {
            ignored.push("password_file");
        }
        if self.tls_ca_file.is_some() {
            ignored.push("tls_ca_file");
        }
        ignored
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Discovery", module = "Discovery.Config")]
#[serde(deny_unknown_fields)]
pub struct MysqlSection {
    /// 采集周期（毫秒）。默认 30s：三条 `SHOW` 很便宜，但没必要更快。
    #[serde(default = "default_mysql_interval_ms")]
    pub interval_ms: u64,
    /// 单轮总超时（毫秒）。默认 5s：连接 + 三条 `SHOW` 超这个数就是库忙或网络不通。
    #[serde(default = "default_mysql_timeout_ms")]
    pub timeout_ms: u64,
}

impl Default for MysqlSection {
    fn default() -> Self {
        Self {
            interval_ms: default_mysql_interval_ms(),
            timeout_ms: default_mysql_timeout_ms(),
        }
    }
}

/// PostgreSQL 的调优旋钮（与 [`MysqlSection`] 同形）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Discovery", module = "Discovery.Config")]
#[serde(deny_unknown_fields)]
pub struct PgSection {
    #[serde(default = "default_mysql_interval_ms")]
    pub interval_ms: u64,
    #[serde(default = "default_mysql_timeout_ms")]
    pub timeout_ms: u64,
}

impl Default for PgSection {
    fn default() -> Self {
        Self {
            interval_ms: default_mysql_interval_ms(),
            timeout_ms: default_mysql_timeout_ms(),
        }
    }
}

/// 发现相关的**运行参数**。
///
/// 五个探针（host / network / endpoint / process / container）**恒开、无开关**：
/// 发现是产品本体 —— 「要不要发现」不该由部署方决定。这里只剩上送（egress）
/// 与周期的调优旋钮。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Discovery", module = "Discovery.Config")]
#[serde(deny_unknown_fields)]
pub struct DiscoverySection {
    /// 是否把完整发现快照作为 `DSNAP:` 帧上送数据面（消费者是中心侧资产目录）。
    ///
    /// 默认**开**：资产清单（进程 / 端口 / 容器明细）只有原文快照里有，关掉等于中心看不到资产。
    /// 成本按周期线性：一台 100 资源的机器一帧约 100 KB，1 小时一帧 ≈ 2.7 MB/天。
    /// 确实不需要的部署显式写 `snapshot_uplink_enabled = false`。
    #[serde(default = "default_discovery_snapshot_uplink_enabled")]
    pub snapshot_uplink_enabled: bool,
    /// 快照上送周期（秒）。默认 **1 小时**；低于 60s 会被夹到 60s，避免误配把机器打满。
    ///
    /// 不同机器可以不同（本机配置即生效域）：资产变化快的关键主机 300~900，
    /// 容器/进程密集的机器 1800~3600。改完重启守护进程生效。
    #[serde(default = "default_discovery_snapshot_uplink_interval_seconds")]
    pub snapshot_uplink_interval_seconds: u64,
}

impl Default for DiscoverySection {
    fn default() -> Self {
        Self {
            snapshot_uplink_enabled: default_discovery_snapshot_uplink_enabled(),
            snapshot_uplink_interval_seconds: default_discovery_snapshot_uplink_interval_seconds(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Discovery", module = "Discovery.Config")]
#[serde(deny_unknown_fields)]
pub struct AgentSection {
    #[serde(default)]
    pub agent_id: Option<String>,
    #[serde(default)]
    pub environment_id: Option<String>,
    #[serde(default)]
    pub instance_name: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Discovery", module = "Discovery.Config")]
#[serde(deny_unknown_fields)]
pub struct ControlPlaneSection {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub enrollment_token: Option<String>,
    #[serde(default)]
    pub credential_request: Option<String>,
    #[serde(default)]
    pub credential_id: Option<String>,
    #[serde(default)]
    pub credential_expires_at: Option<String>,
    #[serde(default)]
    pub tls_mode: Option<String>,
    #[serde(default)]
    pub trust_bundle: Option<String>,
    #[serde(default)]
    pub auth_mode: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Discovery", module = "Discovery.Config")]
#[serde(deny_unknown_fields)]
pub struct PathsSection {
    #[serde(default = "default_root_dir")]
    pub root_dir: String,
    #[serde(default = "default_run_dir")]
    pub run_dir: String,
    #[serde(default = "default_state_dir")]
    pub state_dir: String,
    #[serde(default = "default_log_dir")]
    pub log_dir: String,
}

impl Default for PathsSection {
    fn default() -> Self {
        Self {
            root_dir: default_root_dir(),
            run_dir: default_run_dir(),
            state_dir: default_state_dir(),
            log_dir: default_log_dir(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Discovery", module = "Discovery.Config")]
#[serde(deny_unknown_fields)]
pub struct ExecutionSection {
    #[serde(default = "default_max_running_actions")]
    pub max_running_actions: u32,
    #[serde(default = "default_cancel_grace_ms")]
    pub cancel_grace_ms: u64,
    #[serde(default = "default_stdout_limit_bytes")]
    pub default_stdout_limit_bytes: u64,
    #[serde(default = "default_stderr_limit_bytes")]
    pub default_stderr_limit_bytes: u64,
}

impl Default for ExecutionSection {
    fn default() -> Self {
        Self {
            max_running_actions: default_max_running_actions(),
            cancel_grace_ms: default_cancel_grace_ms(),
            default_stdout_limit_bytes: default_stdout_limit_bytes(),
            default_stderr_limit_bytes: default_stderr_limit_bytes(),
        }
    }
}

/// 计划签发证明的本地策略（`[attestation]`）。
///
/// **验签强制，没有开关**：R2/R3 计划（以及无条件强制的 `db.provision.apply`）必须带
/// 可信签发证明，验不过就拒绝执行。理由：验证失败只在“仅记录”模式下就是**静默降级**；
/// 而灰度不能靠逐台翻一个关掉授权的开关，那开关本身也是个风险面。
///
/// 这里只剩「信谁」：运维可以在配置里**显式钉死**公钥（优先），否则用网关登记后
/// 自动同步到 `<config-dir>/attestation/keys/` 的锚。
///
/// **被控主机 root 挡不住**：拿到 root 的人可以换公钥、甚至绕过 agentd 直接删文件。
/// 本段的语义是「在 agentd 正常运行时，计划必须由持有私钥的那一方签发」，
/// 它不是对抗本机 root 的机制。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Discovery", module = "Discovery.Config")]
#[serde(deny_unknown_fields)]
pub struct AttestationSection {
    /// 信任锚（显式钉死，**优先于**网关自动下发的同名 key）。
    ///
    /// 空表不报错：锚可以从 `<config-dir>/attestation/keys/` 异步同步而来。
    /// 两边都没有 ⇒ 所有 R2/R3 计划会被拒（`unknown_signing_key`），doctor 会报出来。
    #[serde(default)]
    pub trusted_keys: Vec<AttestationKeySection>,
}

/// 暴露面实测灯塔客户端（`[light]`）。
///
/// 只用于 `exposure` 调查带灯塔取件号时的认领：agentd 用**既有**客户端证书（mTLS）
/// 连灯塔，不新增长期凭据。未配置 `endpoint` 时不发起任何网络请求。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Discovery", module = "Discovery.Config")]
#[serde(deny_unknown_fields)]
pub struct LightSection {
    /// 灯塔入口（如 `https://light.example.com`）；`None` / 空 = 未启用。
    #[serde(default)]
    pub endpoint: Option<String>,
    /// 灯塔服务端证书信任锚（PEM，相对路径按配置目录解析）；缺省 = 系统根。
    #[serde(default)]
    pub ca_file: Option<String>,
    /// 单次认领请求超时（秒），默认 15。
    #[serde(default = "default_light_timeout_seconds")]
    pub timeout_seconds: u64,
    /// 开发开关：允许明文 `http://` 灯塔地址（默认 `false`，只收 `https://`）。
    /// 取件号与发现端口会走这条连接，生产不得开启。
    #[serde(default)]
    pub allow_insecure_http: bool,
    /// 路径绑定验证端口候选（按顺序尝试第一个未占用/未在发现端口里的；空 = 关闭验证）。
    /// 默认 `[443, 80, 8443, 8080]`：常见入向放行端口优先。
    #[serde(default = "default_light_binding_port_candidates")]
    pub binding_port_candidates: Vec<u16>,
}

impl Default for LightSection {
    fn default() -> Self {
        Self {
            endpoint: None,
            ca_file: None,
            timeout_seconds: default_light_timeout_seconds(),
            allow_insecure_http: false,
            binding_port_candidates: default_light_binding_port_candidates(),
        }
    }
}

fn default_light_timeout_seconds() -> u64 {
    15
}

fn default_light_binding_port_candidates() -> Vec<u16> {
    vec![443, 80, 8443, 8080]
}

/// 一把可信的公钥。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Discovery", module = "Discovery.Config")]
#[serde(deny_unknown_fields)]
pub struct AttestationKeySection {
    /// 与签发方 `attestation.key_id` 对应。换锚时新旧两把可并存，靠它区分。
    pub key_id: String,
    /// Ed25519 公钥（SPKI PEM）文件。**必须绝对路径** —— 信任锚不允许随配置目录漂移。
    pub public_key_pem_file: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Discovery", module = "Discovery.Config")]
#[serde(deny_unknown_fields)]
pub struct TelemetrySection {
    #[serde(default)]
    pub logs: LogsSection,
    /// 主机流记录（`FLOW:` 帧）的上送队列。
    ///
    /// 只给**上送失败之后的重发**划边界：采集开关由采集面授权决定，不在这里。
    #[serde(default)]
    pub flows: FlowsSection,
}

/// `[telemetry.flows]`：流记录上送队列的上限。
///
/// 为什么需要这道闸：上送失败（网关重启 / 数据面抖动）时记录不能像日志那样落盘暂停采集 ——
/// flow 一停采，BPF 的 LRU 聚合表会被新流量挤爆，变成**内核侧静默丢流**，反而更糟。
/// 所以改成在内存里攒一段（能救回来就重发），并把边界明写下来。
///
/// 满了的行为是 `drop_oldest`（丢最旧、留最新）：越新的记录越可能落在下游的聚合窗口里。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Discovery", module = "Discovery.Config")]
#[serde(deny_unknown_fields)]
pub struct FlowsSection {
    /// 待发队列的字节上限。默认 16 MiB（约为日志 spool 的 1/16）。
    #[serde(default = "default_flows_uplink_max_bytes")]
    pub uplink_max_bytes: u64,
    /// 待发队列的记录条数上限。默认 5 万条（字节上限之外的第二道闸，防小包场景算不准）。
    #[serde(default = "default_flows_uplink_max_records")]
    pub uplink_max_records: u64,
    /// 待发记录的最长存活时间（秒）。默认 30 分钟。
    ///
    /// **必须远小于下游的回看窗口**（批任务 `--lookback-hours 3`）：超过就丢，
    /// 否则重发出去也不会被聚合进 `flow_peer_stat`，白占内存还骗自己「救回来了」。
    #[serde(default = "default_flows_uplink_max_age_secs")]
    pub uplink_max_age_secs: u64,
}

impl Default for FlowsSection {
    fn default() -> Self {
        Self {
            uplink_max_bytes: default_flows_uplink_max_bytes(),
            uplink_max_records: default_flows_uplink_max_records(),
            uplink_max_age_secs: default_flows_uplink_max_age_secs(),
        }
    }
}

fn default_flows_uplink_max_bytes() -> u64 {
    16 * 1024 * 1024
}

fn default_flows_uplink_max_records() -> u64 {
    50_000
}

fn default_flows_uplink_max_age_secs() -> u64 {
    1800
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Discovery", module = "Discovery.Config")]
#[serde(deny_unknown_fields)]
pub struct LogsSection {
    /// **已废弃（0.18.5+）**：本机手工源不再采集。
    ///
    /// 采集面由网关派活下发（`units.file_sources`），这里配的条目**不会被读取**：
    /// 不采集、不上报 `local_inputs`、也不参与 `telemetry-health` 的判定。
    /// 字段保留**只是为了让旧 `agentd.toml` 还能启动**（`deny_unknown_fields` 下删字段 = 旧配置直接起不来）。
    ///
    /// 为什么废弃：规模化部署不可能一台台手配路径，而网关按“采集面 + 平台单元”已经
    /// 能把同几条路径（install.log / launchd.log / wifi.log …）派下来；两处都能配
    /// 只会制造“配了、以为在采、实际没人管”的错觉。
    #[serde(default)]
    pub file_inputs: Vec<LogFileInputSection>,
    /// **已废弃（0.18.5+）**：外置采集任务清单，同样不再读取（理由见 [`Self::file_inputs`]）。
    #[serde(default)]
    pub file_inputs_file: Option<String>,
    #[serde(default = "default_logs_buffer_bytes")]
    pub in_memory_buffer_bytes: u64,
    /// 单行最大字节数：超过则截断提交（并计数），避免无换行大文件拖垮内存。
    #[serde(default = "default_max_line_bytes")]
    pub max_line_bytes: u64,
    /// 单次 tick 最多读取的字节数（大文件回放分块）。
    #[serde(default = "default_max_read_bytes_per_tick")]
    pub max_read_bytes_per_tick: u64,
    /// 单次 tick 最多读取的行数（大文件回放分块）。
    ///
    /// **这是单批上限，不是单 tick 上限**：一轮 tick 里会按 [`Self::catchup_slice_ms`]
    /// 反复读多批，直到追平或时间片用完。
    #[serde(default = "default_max_lines_per_tick")]
    pub max_lines_per_tick: u64,
    /// 每条输入在一轮 tick 里最多追多久（毫秒）。`0` = 关闭追平（回到「每 tick 一批」）。
    ///
    /// 为什么需要：`max_lines_per_tick` / `max_read_bytes_per_tick` 只是**一批**的上限，
    /// 而主循环 3s 一拍。只读一批的话，单输入上限就是 `4096 行 / 3s ≈ 1365 行/秒` ——
    /// 一条 IDS 的 `eve.json` 或高频应用日志会把 checkpoint 永远甩在文件尾后面，
    /// spool 一路涨到上限后 `pause`。追平把上限从「tick 周期」变回「磁盘 / 出口的实际速度」。
    ///
    /// 取值是**让位粒度**：一个疯长的输入吃满自己这一片就停，别的输入照常跑。
    #[serde(default = "default_catchup_slice_ms")]
    pub catchup_slice_ms: u64,
    /// 一轮 tick 里所有输入合计最多追多久（毫秒）。`0` = 关闭追平。
    ///
    /// 为什么还要一个全局上限：每条输入各 400ms，十条输入就能把一拍拉到 4s，
    /// 发现 / 指标 / 控制面都会被顺延。全局预算把采集段封在拍长的一个比例内
    /// （默认 1800ms = 3s 拍的 60%）。
    #[serde(default = "default_catchup_budget_ms")]
    pub catchup_budget_ms: u64,
    /// 文件发现模式：`indexed`（默认，目录索引 + 增量扫描）| `legacy`（整树重扫）。
    ///
    /// 未知取值按 `legacy` 处理（见 `files::discovery::DiscoveryMode::parse`）：
    /// 一个拼写错误不应该把采集切到未验证的路径上。
    ///
    /// `indexed` 只对**目录目标**生效；glob 目标仍走 `legacy`。
    ///
    /// 设计：`docs/design/log-file-discovery-incremental-scan.md`；
    /// 实施：`docs/design/log-file-discovery-implementation-plan.md`。
    #[serde(default = "default_discovery_mode")]
    pub discovery_mode: String,
    /// 新文件被发现的最大时延（SLO，毫秒）。决定**活跃目录**的重列上限。
    #[serde(default = "default_discovery_slo_ms")]
    pub discovery_slo_ms: u64,
    /// 静默目录（近期没有文件增长）的退避上限（毫秒）。默认 30 分钟。
    ///
    /// 不能设成接近 `discovery_slo_ms`：那样所有目录又变回每 10 秒轮一遍，
    /// 6.7 万目录的树永远扫不完，新文件反而几小时发现不了。
    #[serde(default = "default_discovery_max_interval_ms")]
    pub discovery_max_interval_ms: u64,
    /// 每 tick 留给扫描的时间预算（毫秒）。
    #[serde(default = "default_scan_tick_budget_ms")]
    pub scan_tick_budget_ms: u64,
    /// `stat` 速率硬上限（次/秒）：树大到反推值超过它时按它限速并计破线。
    #[serde(default = "default_stat_rate_ceiling")]
    pub stat_rate_ceiling: u64,
    /// checkpointed set 上限（含已让位但保留 offset 的文件）。
    #[serde(default = "default_max_tracked_files")]
    pub max_tracked_files: usize,
    /// 并发读文件上限（fd 预算）。
    #[serde(default = "default_max_working_set")]
    pub max_working_set: usize,
    /// 休眠集名额（决定“恢复追加”的 SLO 覆盖范围）。
    #[serde(default = "default_max_dormant_files")]
    pub max_dormant_files: usize,
    /// 落盘待发队列（spool）上限（字节）。
    #[serde(default = "default_spool_max_bytes")]
    pub spool_max_bytes: u64,
    /// spool 超限行为：当前仅 `pause`（默认，暂停采集+告警，保完整）。
    /// `drop_oldest` 留待后续按 input 优先级丢弃落地（校验层暂不接收）。
    #[serde(default = "default_spool_over_limit")]
    pub spool_over_limit: String,
    #[serde(default = "default_logs_spool_dir")]
    pub spool_dir: String,
    #[serde(default)]
    pub output: LogsOutputSection,
}

impl Default for LogsSection {
    fn default() -> Self {
        Self {
            file_inputs: Vec::new(),
            file_inputs_file: None,
            in_memory_buffer_bytes: default_logs_buffer_bytes(),
            max_line_bytes: default_max_line_bytes(),
            max_read_bytes_per_tick: default_max_read_bytes_per_tick(),
            max_lines_per_tick: default_max_lines_per_tick(),
            catchup_slice_ms: default_catchup_slice_ms(),
            catchup_budget_ms: default_catchup_budget_ms(),
            discovery_mode: default_discovery_mode(),
            discovery_slo_ms: default_discovery_slo_ms(),
            discovery_max_interval_ms: default_discovery_max_interval_ms(),
            scan_tick_budget_ms: default_scan_tick_budget_ms(),
            stat_rate_ceiling: default_stat_rate_ceiling(),
            max_tracked_files: default_max_tracked_files(),
            max_working_set: default_max_working_set(),
            max_dormant_files: default_max_dormant_files(),
            spool_max_bytes: default_spool_max_bytes(),
            spool_over_limit: default_spool_over_limit(),
            spool_dir: default_logs_spool_dir(),
            output: LogsOutputSection::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Discovery", module = "Discovery.Config")]
#[serde(deny_unknown_fields)]
pub struct LogsOutputSection {
    /// 采集输出总闸：`false` = **不产出主机内容**（不写本地文件、不上送日志/指标帧）。
    ///
    /// 与 `kind` **正交**，不要混用：
    ///   * `kind` 回答「写到哪」（`file` / `tcp`）；
    ///   * `enabled` 回答「要不要写」。
    ///
    /// **但事实摘要不受这个闸门管**：待命期仍会上报（它是让平台能推断「这台机器是什么」的
    /// 最小元数据 —— 进程列表 / 监听端口 / os / arch；没有它，新装机器在网关侧一片空白，
    /// 连「该派什么活」都定不下来）。详见 `doc/design/telemetry/agent-uplink-authorization.md`。
    ///
    /// 之所以要拆开：此前用 `kind = "file"` 表达「待命」，于是待命态下事实帧走 file
    /// 分支返回 `Err`，让默认配置持续打印 `fact summary uplink failed` —— 把正常状态
    /// 报成了故障。待命是一种开关状态，不该由「写到哪」来表达。
    ///
    /// 默认 `true`：本地配置不写这个键时行为与从前一致（dev / standalone 不受影响）。
    /// 「待命」由签发方（网关初始配置）显式写 `enabled = false` 表达。
    #[serde(default = "default_logs_output_enabled")]
    pub enabled: bool,
    #[serde(default = "default_logs_output_kind")]
    pub kind: String,
    #[serde(default)]
    pub file: LogsFileOutputSection,
    #[serde(default)]
    pub tcp: LogsTcpOutputSection,
}

impl Default for LogsOutputSection {
    fn default() -> Self {
        Self {
            enabled: default_logs_output_enabled(),
            kind: default_logs_output_kind(),
            file: LogsFileOutputSection::default(),
            tcp: LogsTcpOutputSection::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Discovery", module = "Discovery.Config")]
#[serde(deny_unknown_fields)]
pub struct LogsFileOutputSection {
    #[serde(default = "default_logs_output_file")]
    pub path: String,
}

impl Default for LogsFileOutputSection {
    fn default() -> Self {
        Self {
            path: default_logs_output_file(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Discovery", module = "Discovery.Config")]
#[serde(deny_unknown_fields)]
pub struct LogsTcpOutputSection {
    #[serde(default = "default_logs_output_tcp_addr")]
    pub addr: String,
    #[serde(default = "default_logs_output_tcp_port")]
    pub port: u16,
    #[serde(default = "default_logs_output_tcp_framing")]
    pub framing: String,
}

impl Default for LogsTcpOutputSection {
    fn default() -> Self {
        Self {
            addr: default_logs_output_tcp_addr(),
            port: default_logs_output_tcp_port(),
            framing: default_logs_output_tcp_framing(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Discovery", module = "Discovery.Config")]
#[serde(deny_unknown_fields)]
pub struct LogFileInputSection {
    pub input_id: String,
    /// 采集目标：显式绝对路径、目录，或文件族 glob（绝对路径，`*` 不跨目录，不支持 `**`）。
    pub path: String,
    /// 首次读到这个文件时从哪里开始：`tail`（默认，只采新增）| `head`（从文件头读一遍）。
    #[serde(default = "default_startup_position")]
    pub startup_position: String,
    #[serde(default = "default_multiline_mode")]
    pub multiline_mode: String,
    /// 从文件族匹配集里剔掉的**绝对路径** glob（默认空，只对 glob / 目录目标有意义）。
    ///
    /// 容器日志的选源就是一条 glob + 若干排除项：`/var/log/containers/*.log` 里同时有
    /// init / sidecar / 平台自身的容器，不该只能靠把业务名写进 pattern 来避开。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude_globs: Vec<String>,
    /// 只采文件名以这些**后缀**结尾的文件（默认空 = 不按后缀筛）。
    ///
    /// 只对**文件族**（目录 / glob）目标有意义：目录里通常混着归档、锁文件、socket。
    /// 显式单文件目标不按后缀筛 —— 那是“我就要这个文件”。后缀的形状与匹配语义取自
    /// 契约（[`wist_contracts::work::validate_suffixes`] / `file_name_matches_suffixes`）。
    ///
    /// **不从本机配置读**：采哪个目录、目录里哪些算日志是**策展结论**，配置入口只有
    /// 网关（`/api/v1/admin/agents/{id}/custom-log-sources`），随工作 spec 下发。
    /// 所以这里 `skip_deserializing` —— 配置文件里写 `suffixes` 会被
    /// `deny_unknown_fields` 当场拒掉，而不是“配了不生效”。
    #[serde(default, skip_deserializing, skip_serializing_if = "Vec::is_empty")]
    pub suffixes: Vec<String>,
    /// 容器选源的结构化过滤器（默认空，只对容器选源有意义）。
    ///
    /// 与 `exclude_globs` 的区别：它是**结构化**的（namespace / pod），不随集群漂移；
    /// 求值在发现阶段，读取器不参与。空的时候**不序列化**（与目录里空排除项同一条纪律）。
    #[serde(
        default,
        skip_serializing_if = "wist_contracts::work::ContainerFilters::is_empty"
    )]
    pub filters: wist_contracts::work::ContainerFilters,
    /// 含这些**精确子串**的记录整条丢弃（默认空 = 不丢）。
    ///
    /// 只对文件来源有意义；与 `multiline_mode` 正交（先在记录层面折叠，再整条丢）。
    /// 空的时候**不序列化**（与 `exclude_globs` / `filters` 同一条纪律）。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub drop_if_contains: Vec<String>,
}

/// 外置采集任务清单文件的顶层结构（`[telemetry.logs] file_inputs_file` 指向的文件）。
/// 内容为 `[[file_inputs]]` 数组；字段语义与内联 `[[telemetry.logs.file_inputs]]` 一致。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogFileInputsFile {
    pub file_inputs: Vec<LogFileInputSection>,
}

fn default_logs_buffer_bytes() -> u64 {
    1_048_576
}

/// 1 MiB：超过此长度的单行截断提交（见 log-file-input-spec §7.3）。
fn default_max_line_bytes() -> u64 {
    1_048_576
}

/// 4 MiB / tick：大文件回放分块读取。
fn default_max_read_bytes_per_tick() -> u64 {
    4_194_304
}

/// 4096 行 / tick：大文件回放分块读取。
fn default_max_lines_per_tick() -> u64 {
    4096
}

/// 单条输入的追平时间片：400ms。
///
/// 取 400ms 而不是「一拍到底」：它比一次合理的批量读（几 MB）长得多，又足够短 ——
/// 同一拍里排在前面的输入最多占掉 400ms，后面的输入还剩时间。
fn default_catchup_slice_ms() -> u64 {
    400
}

/// 一轮 tick 的采集总预算：1800ms（3s 拍长的 60%）。
///
/// 留 40% 给发现 / 指标 / 控制面：采集排在它们之后的路径不能把一拍吃干净。
fn default_catchup_budget_ms() -> u64 {
    1800
}

/// 默认发现模式：`indexed`（目录索引 + 增量扫描）。
///
/// `legacy`（整树重扫）保留至少一个版本，可通过配置显式回退；
/// `indexed` 只对**目录目标**生效，glob 目标仍走 legacy。
fn default_discovery_mode() -> String {
    crate::telemetry::logs::files::discovery::DISCOVERY_MODE_INDEXED.to_string()
}

/// 发现 SLO：10s（已评审）。
fn default_discovery_slo_ms() -> u64 {
    crate::telemetry::logs::files::discovery::DEFAULT_DISCOVERY_SLO_MS
}

/// 静默目录的退避上限：30 分钟（见 `DEFAULT_QUIET_INTERVAL_MS`）。
fn default_discovery_max_interval_ms() -> u64 {
    crate::telemetry::logs::files::discovery::DEFAULT_QUIET_INTERVAL_MS
}

/// 每 tick 的扫描时间预算：50ms（见 `DEFAULT_SCAN_TICK_BUDGET_MS`）。
fn default_scan_tick_budget_ms() -> u64 {
    crate::telemetry::logs::files::discovery::DEFAULT_SCAN_TICK_BUDGET_MS
}

/// `stat` 速率硬上限：5 万次/秒。
fn default_stat_rate_ceiling() -> u64 {
    crate::telemetry::logs::files::discovery::DEFAULT_STAT_RATE_CEILING
}

/// checkpointed set 上限：8192（与休眠集同量级，避免状态盘过大）。
fn default_max_tracked_files() -> usize {
    crate::telemetry::logs::files::discovery::DEFAULT_MAX_TRACKED_FILES
}

/// 并发读文件上限：2048（已评审）。
fn default_max_working_set() -> usize {
    crate::telemetry::logs::files::discovery::DEFAULT_MAX_WORKING_SET
}

/// 休眠集名额：8192。
fn default_max_dormant_files() -> usize {
    crate::telemetry::logs::files::discovery::DEFAULT_MAX_DORMANT_FILES
}

/// 256 MiB：落盘待发队列上限（见 log-file-input-spec §7.5）。
fn default_spool_max_bytes() -> u64 {
    268_435_456
}

fn default_spool_over_limit() -> String {
    "pause".to_string()
}

fn default_root_dir() -> String {
    ".".to_string()
}

fn default_run_dir() -> String {
    "run".to_string()
}

fn default_state_dir() -> String {
    "state".to_string()
}

fn default_log_dir() -> String {
    "log".to_string()
}

fn default_max_running_actions() -> u32 {
    1
}

fn default_cancel_grace_ms() -> u64 {
    5_000
}

fn default_stdout_limit_bytes() -> u64 {
    1_048_576
}

fn default_stderr_limit_bytes() -> u64 {
    1_048_576
}

fn default_logs_spool_dir() -> String {
    "state/spool/logs".to_string()
}

fn default_logs_output_file() -> String {
    "log/wist-records.ndjson".to_string()
}

/// 采集输出默认**开**：不写这个键的既有本地配置行为不变。
fn default_logs_output_enabled() -> bool {
    true
}

fn default_logs_output_kind() -> String {
    "file".to_string()
}

fn default_logs_output_tcp_addr() -> String {
    "127.0.0.1".to_string()
}

fn default_logs_output_tcp_port() -> u16 {
    9000
}

fn default_logs_output_tcp_framing() -> String {
    // `len` 是唯一安全的上送分帧：`line` 无法区分「完整记录」与「连接在帧中途断掉留下的残行」。
    "len".to_string()
}

fn default_multiline_mode() -> String {
    "none".to_string()
}

/// 本地配置（`[[telemetry.logs.file_inputs]]`）里 `startup_position` 不写时的默认值：**`tail`**（只采新增）。
///
/// 与授权派活同口径（agentd 折算工作时写死 `tail`，见 `AppliedWorkGrant::log_inputs`）：
/// 默认**不重放历史** —— 从文件头读会把几百 MB 的存量日志在启动瞬间灌进数据面，
/// 而“想看历史”是运维的一次性动作，应当显式写 `startup_position = "head"`。
///
/// 同类工具也是这个方向：Fluent Bit 的 `read_from_head` 默认为 false。
fn default_startup_position() -> String {
    "tail".to_string()
}

fn default_discovery_snapshot_uplink_enabled() -> bool {
    true
}

fn default_discovery_snapshot_uplink_interval_seconds() -> u64 {
    3600
}

fn default_kafka_interval_ms() -> u64 {
    30_000
}

fn default_kafka_timeout_ms() -> u64 {
    5_000
}

fn default_mysql_interval_ms() -> u64 {
    30_000
}

fn default_mysql_timeout_ms() -> u64 {
    5_000
}

fn default_kafka_lag_interval_ms() -> u64 {
    60_000
}

fn default_kafka_max_groups() -> usize {
    200
}

fn default_kafka_lag_threshold() -> i64 {
    1_000
}

fn default_kafka_security_protocol() -> String {
    "PLAINTEXT".to_string()
}

fn default_kafka_sasl_mechanism() -> String {
    "auto".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ignored_legacy_kafka_fields_are_named() {
        // 端点 / 协议 / 凭据现在全由自探与固定约定决定；旧配置仍能加载，
        // 但启动日志必须把「写了也不生效」的键点名，否则就是一处配置两处真相。
        assert!(KafkaSection::default().ignored_legacy_fields().is_empty());

        let legacy = KafkaSection {
            enabled: true,
            bootstrap_servers: vec!["kafka-0:9093".to_string()],
            security_protocol: "SASL_SSL".to_string(),
            sasl_mechanism: "SCRAM-SHA-512".to_string(),
            username: Some("wist-probe".to_string()),
            password_file: Some("/etc/wist-agentd/kafka-password".to_string()),
            tls_ca_file: Some("/etc/wist-agentd/kafka-ca.pem".to_string()),
            ..KafkaSection::default()
        };
        assert_eq!(
            legacy.ignored_legacy_fields(),
            vec![
                "bootstrap_servers",
                "security_protocol",
                "sasl_mechanism",
                "username",
                "password_file",
                "tls_ca_file",
            ]
        );

        // 只调旋钮时不应误报。
        let tuning = KafkaSection {
            max_groups: 50,
            lag_interval_ms: 120_000,
            ..KafkaSection::default()
        };
        assert!(tuning.ignored_legacy_fields().is_empty());
    }

    #[test]
    fn a_file_input_without_startup_position_starts_from_the_tail() {
        // 契约默认值：不写 = **tail**（只采新增）。它决定了「运维本地加一条输入，
        // 第一次跑会不会把整个历史文件灌进数据面」，所以在这里钉住。
        let input: LogFileInputSection =
            serde_json::from_str(r#"{"input_id":"app","path":"/var/log/app.log"}"#)
                .expect("decode");
        assert_eq!(input.startup_position, "tail");
        assert_eq!(input.multiline_mode, "none");
    }

    #[test]
    fn logs_output_rejects_unknown_keys() {
        // 「旧 agentd 读不了含 enabled 的新初始配置」这个部署风险（见设计文档 §10）的**前提**
        // 就在这里：本结构是 deny_unknown_fields，所以任何一端多写一个键，另一端（旧版）
        // 会硬失败而不是忽略。钉住它 —— 免得有人把它改成宽松解析，以为「这样就兼容旧版了」
        // （实际后果是旧版忽略 enabled、拿着 kind="tcp" 直接外发）。
        assert!(serde_json::from_str::<LogsOutputSection>(r#"{"enabled":true,"nope":1}"#).is_err());
    }

    #[test]
    fn an_output_section_without_enabled_is_on() {
        // 向后兼容钉在这里：老配置没有 `enabled` 键时必须仍然产出。
        // 若默认值被改成 false，所有既有 dev / standalone 安装会在升级后静默停采。
        let output: LogsOutputSection = serde_json::from_str(r#"{"kind":"tcp"}"#).expect("decode");
        assert!(output.enabled);
        assert!(LogsOutputSection::default().enabled);
    }

    #[test]
    fn an_explicit_disabled_output_is_respected() {
        // 待命由签发方显式写出来，显式值不能被默认值盖掉。
        let output: LogsOutputSection =
            serde_json::from_str(r#"{"enabled":false,"kind":"tcp"}"#).expect("decode");
        assert!(!output.enabled);
        assert_eq!(output.kind, "tcp");
    }

    #[test]
    fn an_explicit_startup_position_still_wins() {
        // 要看历史得自己写出来 —— 显式值不能被默认值盖掉。
        let input: LogFileInputSection = serde_json::from_str(
            r#"{"input_id":"app","path":"/var/log/app.log","startup_position":"head"}"#,
        )
        .expect("decode");
        assert_eq!(input.startup_position, "head");
    }

    #[test]
    fn every_discovery_probe_is_always_on() {
        // 发现是产品本体：五个探针（host / network / endpoint / process / container）
        // 不再有开关。这里钉死两件事：
        //   * 结构体上确实没有这些键（写了就是未知字段）；
        //   * 加载器会先摘掉存量配置里的旧开关行（见 `config_runtime`）。
        for key in [
            "host_enabled",
            "network_enabled",
            "endpoint_enabled",
            "process_enabled",
            "container_enabled",
            "source_resolve",
            "kafka_discovery",
        ] {
            let err = serde_json::from_str::<DiscoverySection>(&format!(r#"{{"{key}":false}}"#))
                .expect_err("发现开关已从契约里移除");
            assert!(err.to_string().contains(key), "{key}: {err}");
        }
    }

    #[test]
    fn the_attestation_enforced_switch_is_gone_from_the_typed_schema() {
        // 验签恒强制；存量配置里的 `enforced = …` 由 `config_runtime` 加载时摘掉。
        let err = serde_json::from_str::<AttestationSection>(r#"{"enforced":false}"#)
            .expect_err("enforced 已从契约里移除");
        assert!(err.to_string().contains("enforced"), "{err}");

        // 只剩「信谁」：空表合法（锚可以异步同步）。
        let section: AttestationSection = serde_json::from_str("{}").expect("decode");
        assert!(section.trusted_keys.is_empty());
    }

    #[test]
    fn discovery_snapshot_uplink_defaults_on_and_hourly() {
        // 资产清单只有原文快照里有 → 默认开；周期默认 1 小时（约 100 KB/帧）。
        assert!(DiscoverySection::default().snapshot_uplink_enabled);
        assert_eq!(
            DiscoverySection::default().snapshot_uplink_interval_seconds,
            3600
        );

        let inline: DiscoverySection = serde_json::from_str("{}").expect("decode");
        assert!(inline.snapshot_uplink_enabled);
        assert_eq!(inline.snapshot_uplink_interval_seconds, 3600);

        // 显式关闭仍是显式关闭：默认值变化不得翻转用户的明确选择。
        let off: DiscoverySection =
            serde_json::from_str(r#"{"snapshot_uplink_enabled": false}"#).expect("decode");
        assert!(!off.snapshot_uplink_enabled);
    }

    #[test]
    fn light_section_defaults_off_and_decodes_endpoint() {
        assert_eq!(LightSection::default().endpoint, None);
        assert_eq!(LightSection::default().timeout_seconds, 15);
        assert!(!LightSection::default().allow_insecure_http);
        assert_eq!(
            LightSection::default().binding_port_candidates,
            vec![443, 80, 8443, 8080]
        );
        let section: LightSection = serde_json::from_str(
            r#"{"endpoint":"https://light.example","ca_file":"/etc/wist-agentd/light-ca.pem","timeout_seconds":5}"#,
        )
        .expect("decode");
        assert_eq!(section.endpoint.as_deref(), Some("https://light.example"));
        assert_eq!(section.timeout_seconds, 5);
        assert!(!section.allow_insecure_http);
        assert_eq!(section.binding_port_candidates, vec![443, 80, 8443, 8080]);
        let insecure: LightSection = serde_json::from_str(
            r#"{"endpoint":"http://127.0.0.1:19500","allow_insecure_http":true,"binding_port_candidates":[8443,8080]}"#,
        )
        .expect("decode");
        assert!(insecure.allow_insecure_http);
        assert_eq!(insecure.binding_port_candidates, vec![8443, 8080]);
        assert!(serde_json::from_str::<LightSection>(r#"{"nope":1}"#).is_err());
    }

    #[test]
    fn agent_config_rejects_unknown_fields() {
        // 合同是两侧共用的字节：多出来的键必须硬失败。
        assert!(
            serde_json::from_str::<AgentConfig>(r#"{"schema_version":"v1","nope":1}"#).is_err()
        );
    }

    #[test]
    fn agent_config_new_fills_the_version_and_default_sections() {
        let config = AgentConfig::new(
            AgentSection::default(),
            ControlPlaneSection::default(),
            PathsSection::default(),
            ExecutionSection::default(),
        );
        assert_eq!(config.schema_version, SCHEMA_VERSION_V1);
        assert_eq!(config.telemetry, TelemetrySection::default());
        assert_eq!(config.discovery, DiscoverySection::default());
        assert_eq!(config.log, wist_log::LogSection::default());
    }

    #[test]
    fn a_log_section_omitted_whole_defaults_to_stderr_text() {
        // 运行日志段整段不写 = 写 stderr / text / info，交给 journald 或容器 runtime。
        let config: AgentConfig =
            serde_json::from_str(r#"{"schema_version":"v1"}"#).expect("decode");
        assert_eq!(config.log.format, wist_log::LogFormat::Text);
        assert!(config.log.file.is_none());
        assert!(config.log.level.is_none());
    }

    #[test]
    fn a_log_section_decodes_every_documented_field() {
        let config: AgentConfig = serde_json::from_str(
            r#"{"schema_version":"v1","log":{"level":"wist_agentd=debug","format":"json",
               "file":"/var/log/agentd.log","max_bytes":1048576,"keep_files":3,
               "max_age_seconds":86400}}"#,
        )
        .expect("decode");
        let log = &config.log;
        assert_eq!(log.level.as_deref(), Some("wist_agentd=debug"));
        assert_eq!(log.format, wist_log::LogFormat::Json);
        assert_eq!(
            log.file.as_deref(),
            Some(std::path::Path::new("/var/log/agentd.log"))
        );
        assert_eq!(log.max_bytes, Some(1_048_576));
        assert_eq!(log.keep_files, Some(3));
        // 旧名 `max_age_seconds` 仍映射到 `max_seconds`。
        assert_eq!(log.max_seconds, Some(86_400));
    }

    #[test]
    fn a_log_section_rejects_an_unknown_format() {
        // 格式是枚举：拼错（如 `xml`）在反序列化时就硬失败，不静默回落到 text。
        assert!(
            serde_json::from_str::<AgentConfig>(
                r#"{"schema_version":"v1","log":{"format":"xml"}}"#
            )
            .is_err()
        );
    }
}

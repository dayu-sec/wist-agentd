//! `wist-agentd investigate`：**一次性调查** —— 问一件具体的事，当场给答案。
//!
//! 与 [`crate::doctor`]（`diagnose`）的分工是刻意的：
//!
//! * `diagnose` 回答「**它自己**为什么不对」：配置 / 身份 / 服务 / 连通 / 上送，检查项固定、有红绿判定。
//! * `investigate` 回答「**这台机器**现在怎么了」：题目按现场来（磁盘满、谁占的、多大），
//!   输出是**证据表**（路径 + 字节数 + 占比），不是布尔检查。
//!
//! 三条取舍：
//!
//! 1. **一次性**：不起守护进程、不等 tick、不写配置。有 `--path` 就查那里，没有就查**最紧张的
//!    那个文件系统**的挂载点 —— 磁盘满的时候人想知道的就是「这台机器上哪儿大」，不是「agent 的
//!    配置对不对」。读不到 `/etc/wist-agentd` 也能跑（只是少一节「agent 自己占了多少」）。
//! 2. **有界**：扫描有**条目 / 时长 / 深度**三重上限（默认 200k 条目 / 5s / 16 层）。超了就如实标
//!    `truncated`，而不是为了答案把一台已经在扛业务的机器再压一遍。
//! 3. **同一条实现两处用**：CLI（`wist-agentd investigate disk`）与网关下发的一次性命令
//!    （`AgentCommand.kind = "investigate"`）都走 [`execute`] —— 「人在机器上跑出来的」与
//!    「网关拿到的」不会两套口径。
//!
//! 判定语义与 `diagnose` 一致：**有 FAIL 退出码非零**，脚本/AI 可以直接当门禁。

use std::fmt::Write as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use orion_error::conversion::ToStructError;
use wist_shared::time::now_rfc3339;

use crate::config::agent_config::AgentConfig;
use crate::doctor::Status;
use crate::error::{AgentdReason, AgentdResult};
use crate::investigate_safety;

/// 调查题目的词表。加一个题目 = 加一个常量 + 一个 `match` 分支（见 [`execute`]）。
pub const TOPIC_DISK: &str = "disk";
/// 负载过高：谁在吃 CPU / 内存 / IO。
pub const TOPIC_LOAD: &str = "load";
/// 账号与授权：谁能在本机登录、谁能提权（Linux 先行）。
pub const TOPIC_ACCOUNTS: &str = "accounts";
/// 持久化：重启后还有什么会自己跑起来。
pub const TOPIC_PERSISTENCE: &str = "persistence";
/// 会话面：**此刻有谁在这台机器上、从哪进来的**（Windows）。
pub const TOPIC_SESSIONS: &str = "sessions";
/// 软件清单：装了什么，**可分页翻**（发现面有 200 条上限，这里按需取全量）。
pub const TOPIC_PACKAGES: &str = "packages";
/// 暴露面：谁在听、绑在哪（**只出证据，不做安全判定**）。
pub const TOPIC_EXPOSURE: &str = "exposure";
/// 遥测健康：配好的安全日志源还活着吗（“我们瞎了多久”）。
pub const TOPIC_TELEMETRY: &str = "telemetry-health";
/// 登录历史：成功登录、失败登录、每个账号的最后登录与当前会话（Linux）。
pub const TOPIC_LOGINS: &str = "logins";
/// 全量本机诊断：`wist-agentd diagnose` 的那一套检查，搬成网关可下发的调查。
///
/// 为什么要它：`diagnose` 只能在目标机上跑，而排障的人常常只有网关 Web；
/// v1 状态报文是 `deny_unknown_fields` 的，加字段会让旧读取方整份拒收，所以走调查通道。
pub const TOPIC_DIAGNOSE: &str = "diagnose";
/// 进程面：产出扩展事实（`wist.extfact.process/v1`），合并进 Atlas 进程视图。
/// 值取自契约常量，避免两处字面量漂移。
pub const TOPIC_PROCESS: &str = wist_contracts::extended_fact::TOPIC_PROCESS;
/// 限时流量观测（WatchFlow）：按规则在一段时间内采内网会话，到期自动停止。
pub const TOPIC_FLOW_WATCH: &str = "flow-watch";

pub const TOPICS: &[&str] = &[
    TOPIC_DISK,
    TOPIC_LOAD,
    TOPIC_ACCOUNTS,
    TOPIC_PERSISTENCE,
    TOPIC_SESSIONS,
    TOPIC_PACKAGES,
    TOPIC_EXPOSURE,
    TOPIC_TELEMETRY,
    TOPIC_LOGINS,
    TOPIC_DIAGNOSE,
    TOPIC_PROCESS,
    TOPIC_FLOW_WATCH,
];

/// 只出证据、不做安全判定的题：`verdict` 必须说“N 项证据”，不能说“全部正常”。
///
/// 名单显式维护：漏登记一道这类题，报告就会把“我只是列了几行事实”说成“全正常”——
/// 而那正好是安全类报告最不能给的那句话。
pub const EVIDENCE_ONLY_TOPICS: &[&str] = &[TOPIC_EXPOSURE, TOPIC_PROCESS, TOPIC_FLOW_WATCH];

/// 网关下发的一次性命令 `kind`（词表的家在 `wist_api::status::command_kind`）。
///
/// 与采集预检（`refresh_facts` + `params.scope=paths`）不同，这是一条**独立 kind**：旧 agentd 会
/// 如实回 `unsupported`，正好等于「这台机器还没升级，调查做不了」—— 调查本来就不该在旧版本上
/// 假装成功。这里只做别名，**不再写一份字面量**（两处字面量迟早会漂）。
pub const COMMAND_KIND: &str = wist_api::status::command_kind::INVESTIGATE;

/// 列前多少条（文件 / 目录）。默认 10，上限 50：再多就不是「一眼看出谁大」而是让人自己 `du`。
pub const DEFAULT_TOP: usize = 10;
pub const MAX_TOP: usize = 50;

/// 扫描深度上限（相对扫描根）。默认 16 层：`/var/lib/docker/overlay2/<id>/diff/...` 能数到。
pub const DEFAULT_DEPTH: usize = 16;
pub const MAX_DEPTH: usize = 64;

/// `logins` 等清单类题目的每节条数：默认 50，上限 200。
pub const DEFAULT_LIMIT: usize = 50;
pub const MAX_LIMIT: usize = 200;

/// 单次扫描的时长上限（秒）。
///
/// 默认 **120s**：调查是**一次性、只读、人工触发**的，而“盘满了到底是哪个目录”
/// 在真实机器上就需要这么久 —— 实测：macOS 上 `~/devspace` 单是它自己就有 1.6M 条，
/// 本机约 24k 条/秒，扫完它要一分多钟。用小默认值换来的“快”只是“没扫到”的假象
/// （现场反馈：最大的目录根本进不了表）。扫完就提前结束，小盘上依旧毫秒级。
pub const DEFAULT_MAX_SCAN_SECONDS: u64 = 120;
/// 上限 300s：留给“整盘几十万个目录”的极端现场。
pub const MAX_SCAN_SECONDS: u64 = 300;

/// 扫描条目上限（个）：挡住「几百万小文件」把时间吃掉的情况。
///
/// 这个值**不能小**：以前钉在 200k，结果 5.9s 就撞上限，`--max-seconds` 再大也无效
/// （现场那台 macOS 的 `/Users` 就是 200 万条，永远扫不到 `devspace`）。
/// 内存靠 [`crate::investigate_disk`] 的目录 arena + 目录数封顶来控制（每目录 ~100B），
/// 而不是靠把条目数钉死。
pub const SCAN_ENTRY_LIMIT: u64 = 3_000_000;

/// `flow-watch` 的默认观测时长（秒）与上限。
pub const DEFAULT_FLOW_WATCH_SECONDS: u64 = 600;
pub const MAX_FLOW_WATCH_SECONDS: u64 = 1800;
/// `flow-watch` 未指定关注网段/端口时的策展默认（与知识库 `linux-watch-flow` 同口径）。
pub const DEFAULT_FLOW_WATCH_CIDRS: &[&str] =
    &["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"];
pub const DEFAULT_FLOW_WATCH_PORTS: &[u16] = &[22, 135, 445, 3306, 3389, 5432, 5985, 5986, 6379];

/// 报告契约前缀：完整报告与数据面 `IVSREP` 帧共用一个带版本的 id
/// （`wist.investigation.<topic>/v1`）。网关按它选渲染/落库规则，未知版本降级为原文展示。
pub const REPORT_SCHEMA_PREFIX: &str = "wist.investigation";

/// 数据面回传单帧正文的上限。
///
/// 为什么必须有：一帧就是**一整条记录**（`len` 分帧），塞不下会被截断成半条 —— 那比不发更糟。
/// 典型的 `disk` 报告（10 行文件 + 10 行目录）只有几 KB；64 KiB 足够装下 `--top 50`。
/// 再大的时侯**逐级退化**（去 `rows` → 去 `hint` + 截 `detail`），见 [`Report::to_uplink_body`]：
/// 永远不发半条 JSON，也永远不把结论（`title` / `status` / `verdict`）丢掉。
pub const MAX_UPLINK_BODY_BYTES: usize = 64 * 1024;

/// 一次调查的请求（CLI 参数与网关 `params` 都收敛到它）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvestigateRequest {
    pub topic: String,
    /// 扫描根；`None` = 由题目自己挑（磁盘题：最紧张的文件系统挂载点）。
    pub path: Option<PathBuf>,
    pub top: usize,
    /// 分页起点（用于"清单类"题目：一轮只给一页，翻页靠它）。
    pub offset: usize,
    /// 只列不小于这个字节数的文件（目录合计不受影响）。
    pub min_size: u64,
    pub depth: usize,
    pub max_seconds: u64,
    /// 只看该 unix 秒（含）之后的事件（`logins` 用）。
    pub since: Option<u64>,
    /// 每节最多返回多少条（`logins` 用；默认 50，上限 200）。
    pub limit: usize,
    /// 只看来源命中的记录：IP 或 CIDR（`logins` 用）。
    pub source: Option<String>,
    /// `flow-watch`：观测时长（秒，1..=1800，缺省 600）。
    pub duration_seconds: u64,
    /// `flow-watch`：关注网段（空 = 默认 RFC1918 + IPv6 ULA）。
    pub cidrs: Vec<String>,
    /// `flow-watch`：关注端口（空 = 默认常见横向移动端口）。
    pub ports: Vec<u16>,
    /// `flow-watch`：限定网卡名（`None` = 全部物理网卡）。
    pub ifname: Option<String>,
}

impl Default for InvestigateRequest {
    fn default() -> Self {
        Self {
            topic: TOPIC_DISK.to_string(),
            path: None,
            top: DEFAULT_TOP,
            offset: 0,
            min_size: 0,
            depth: DEFAULT_DEPTH,
            max_seconds: DEFAULT_MAX_SCAN_SECONDS,
            since: None,
            limit: DEFAULT_LIMIT,
            source: None,
            duration_seconds: DEFAULT_FLOW_WATCH_SECONDS,
            cidrs: Vec::new(),
            ports: Vec::new(),
            ifname: None,
        }
    }
}

impl InvestigateRequest {
    /// 按题目名建一份默认请求；空题目 = `disk`。
    pub fn for_topic(topic: &str) -> Result<Self, String> {
        let topic = topic.trim();
        if topic.is_empty() {
            return Ok(Self::default());
        }
        if !TOPICS.contains(&topic) {
            return Err(format!(
                "unknown investigation topic `{topic}` (supported: {})",
                TOPICS.join(" | ")
            ));
        }
        Ok(Self {
            topic: topic.to_string(),
            ..Self::default()
        })
    }

    /// 把参数夹到安全区间。CLI 在解析后、命令在执行前都调一次（幂等）。
    pub fn normalize(&mut self) {
        self.top = self.top.clamp(1, MAX_TOP);
        self.depth = self.depth.clamp(1, MAX_DEPTH);
        self.max_seconds = self.max_seconds.clamp(1, MAX_SCAN_SECONDS);
        self.limit = self.limit.clamp(1, MAX_LIMIT);
        self.duration_seconds = self.duration_seconds.clamp(1, MAX_FLOW_WATCH_SECONDS);
    }

    /// 按 `flow-watch` 参数构造 WatchFlow 规则（rule_id 由调用方给定）。
    ///
    /// 缺省网段/端口取策展默认；非法字段会返回契约解析器的稳定错误说明。
    pub fn watch_flow_target(
        &self,
        rule_id: &str,
    ) -> Result<wist_contracts::work::WatchFlowTarget, String> {
        let mut parts = vec![format!("rule:{rule_id}")];
        let cidrs: Vec<&str> = if self.cidrs.is_empty() {
            DEFAULT_FLOW_WATCH_CIDRS.to_vec()
        } else {
            self.cidrs.iter().map(String::as_str).collect()
        };
        for cidr in cidrs {
            parts.push(format!("cidr:{cidr}"));
        }
        let ports: Vec<u16> = if self.ports.is_empty() {
            DEFAULT_FLOW_WATCH_PORTS.to_vec()
        } else {
            self.ports.clone()
        };
        for port in ports {
            parts.push(format!("port:{port}"));
        }
        if let Some(ifname) = self.ifname.as_deref() {
            parts.push(format!("iface:{ifname}"));
        }
        wist_contracts::work::parse_watch_flow_target(&parts.join("|"))
            .map_err(|err| err.as_message().to_string())
    }

    /// 解析网关下发的 `params`（JSON 文本）。
    ///
    /// 宽容解析是刻意的（与采集预检同一条理由）：`params` 是网关写的，版本会错位。空串 = 默认
    /// 题目（磁盘）；认不出的字段忽略；**只有题目本身不认识**才报错 —— 那是唯一会让这次调查
    /// 完全做不成的东西，应当明确回 `failed` 而不是猜一个题目去扫盘。
    pub fn from_params(params: &str) -> Result<Self, String> {
        let params = params.trim();
        if params.is_empty() {
            return Ok(Self::default());
        }
        let value: serde_json::Value = serde_json::from_str(params)
            .map_err(|err| format!("investigate params 不是合法 JSON：{err}"))?;
        let Some(object) = value.as_object() else {
            return Err("investigate params 必须是 JSON 对象".to_string());
        };
        let topic = object
            .get("topic")
            .and_then(serde_json::Value::as_str)
            .unwrap_or(TOPIC_DISK);
        let mut request = Self::for_topic(topic)?;
        if let Some(path) = object.get("path").and_then(serde_json::Value::as_str) {
            let path = path.trim();
            // 只认绝对路径：相对路径取决于进程 cwd，同一台机器换一种启动方式就翻面。
            if path.starts_with('/') {
                request.path = Some(PathBuf::from(path));
            }
        }
        if let Some(top) = object.get("top").and_then(serde_json::Value::as_u64) {
            request.top = top as usize;
        }
        if let Some(min_size) = object.get("min_size").and_then(serde_json::Value::as_u64) {
            request.min_size = min_size;
        }
        if let Some(depth) = object.get("depth").and_then(serde_json::Value::as_u64) {
            request.depth = depth as usize;
        }
        if let Some(max_seconds) = object
            .get("max_seconds")
            .and_then(serde_json::Value::as_u64)
        {
            request.max_seconds = max_seconds;
        }
        if let Some(since) = object.get("since").and_then(serde_json::Value::as_u64) {
            request.since = Some(since);
        }
        if let Some(limit) = object.get("limit").and_then(serde_json::Value::as_u64) {
            request.limit = limit as usize;
        }
        if let Some(source) = object.get("source").and_then(serde_json::Value::as_str) {
            let source = source.trim();
            crate::investigate_logins::SourceFilter::parse(source)?;
            request.source = Some(source.to_string());
        }
        if let Some(duration) = object
            .get("duration_seconds")
            .and_then(serde_json::Value::as_u64)
        {
            request.duration_seconds = duration;
        }
        if let Some(cidrs) = object.get("cidrs").and_then(serde_json::Value::as_array) {
            let mut parsed = Vec::new();
            for value in cidrs {
                let Some(cidr) = value.as_str() else {
                    return Err("cidrs 必须是字符串数组".to_string());
                };
                let cidr = cidr.trim();
                if cidr.is_empty() {
                    return Err("cidrs 不能包含空项".to_string());
                }
                parsed.push(cidr.to_string());
            }
            request.cidrs = parsed;
        }
        if let Some(ports) = object.get("ports").and_then(serde_json::Value::as_array) {
            let mut parsed = Vec::new();
            for value in ports {
                let Some(port) = value.as_u64() else {
                    return Err("ports 必须是整数数组".to_string());
                };
                let port =
                    u16::try_from(port).map_err(|_| format!("port {port} 超出 1..=65535"))?;
                parsed.push(port);
            }
            request.ports = parsed;
        }
        if let Some(ifname) = object.get("ifname").and_then(serde_json::Value::as_str) {
            let ifname = ifname.trim();
            if !ifname.is_empty() {
                request.ifname = Some(ifname.to_string());
            }
        }
        request.normalize();
        if request.topic == TOPIC_FLOW_WATCH {
            request.watch_flow_target("flow-watch")?;
        }
        Ok(request)
    }
}

/// 证据表里的一行：`label` 是路径 / 挂载点，`value` 是体量，`note` 是补充（占比、inode…）。
///
/// `source` / `mtime` / `ctime` 是**来源文件的时间证据**：安全调查要把“这个变化发生在告警之前
/// 还是之后”对到时间线上，相对天数（`note` 里的“6 天前”）只够人看，拼不了机器时间线。
/// 三个字段都可缺省 —— 没有具体来源文件的行（盘占用、监听端口…）不填，报告形状与旧版一致。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub label: String,
    pub value: String,
    pub note: String,
    /// 这一行证据对应的来源文件（绝对路径）。
    pub source: Option<String>,
    /// 来源文件的 mtime（RFC 3339 UTC）。读不到就是 `None`，不编造。
    pub mtime: Option<String>,
    /// 来源文件的 ctime（RFC 3339 UTC）。Linux 上是 inode 变更时间，见 [`FileStamp`]。
    pub ctime: Option<String>,
}

/// 一个来源文件的“时间证据”：路径 + mtime / ctime。
///
/// 走 `std::os::unix::fs::MetadataExt::ctime`，**不是** `Metadata::created()`：后者在 Linux 上是
/// statx 的 btime（很多文件系统根本没有），和“`touch` 改不了 ctime”说的不是同一个东西。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FileStamp {
    pub(crate) source: String,
    pub(crate) mtime: Option<String>,
    pub(crate) ctime: Option<String>,
}

impl Row {
    pub fn new(
        label: impl Into<String>,
        value: impl Into<String>,
        note: impl Into<String>,
    ) -> Self {
        Self {
            label: investigate_safety::sanitize_owned(label.into()),
            value: investigate_safety::sanitize_owned(value.into()),
            note: investigate_safety::sanitize_owned(note.into()),
            source: None,
            mtime: None,
            ctime: None,
        }
    }

    /// 附上来源文件与它的时间戳。时间由 `investigate_probe` 统一取（`stat` 一次）。
    pub(crate) fn stamped(mut self, stamp: FileStamp) -> Self {
        self.source = Some(investigate_safety::sanitize_owned(stamp.source));
        self.mtime = stamp.mtime.map(investigate_safety::sanitize_owned);
        self.ctime = stamp.ctime.map(investigate_safety::sanitize_owned);
        self
    }
}

/// 一节调查的**覆盖三态**：读到多少、被拒多少、跳过多少。
///
/// 只记数字，不记原因（原因在 [`Finding::limits`]）：数字给机器对账，人话给人看。
/// 全部为 0 时不上报 —— `disk` / `load` 没有“读不到”的概念，报告形状因此不变。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Coverage {
    pub checked: usize,
    pub denied: usize,
    pub skipped: usize,
}

impl Coverage {
    pub fn new(checked: usize, denied: usize, skipped: usize) -> Self {
        Self {
            checked,
            denied,
            skipped,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.checked == 0 && self.denied == 0 && self.skipped == 0
    }
}

/// 一节调查结果。`id` 稳定（供脚本/AI 按项取用），`rows` 是可选的证据表。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub id: &'static str,
    pub status: Status,
    pub title: String,
    pub detail: String,
    pub hint: Option<String>,
    pub rows: Vec<Row>,
    /// 这一节的覆盖三态。读不到的数据**不能**表现为“没有”（见 [`Status::Unknown`]）。
    pub coverage: Coverage,
    /// 这一节的能力边界（人话）。报告级 `limits` 是各节并集，去重保序。
    pub limits: Vec<String>,
}

impl Finding {
    pub fn new(
        id: &'static str,
        status: Status,
        title: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            id,
            status,
            title: investigate_safety::sanitize_owned(title.into()),
            detail: investigate_safety::sanitize_owned(detail.into()),
            hint: None,
            rows: Vec::new(),
            coverage: Coverage::default(),
            limits: Vec::new(),
        }
    }

    pub fn ok(id: &'static str, title: impl Into<String>, detail: impl Into<String>) -> Self {
        Self::new(id, Status::Ok, title, detail)
    }

    pub fn warn(id: &'static str, title: impl Into<String>, detail: impl Into<String>) -> Self {
        Self::new(id, Status::Warn, title, detail)
    }

    pub fn fail(id: &'static str, title: impl Into<String>, detail: impl Into<String>) -> Self {
        Self::new(id, Status::Fail, title, detail)
    }

    pub fn hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(investigate_safety::sanitize_owned(hint.into()));
        self
    }

    pub fn rows(mut self, rows: Vec<Row>) -> Self {
        self.rows = rows;
        self
    }

    /// 标记这一节读到/被拒/跳过多少（安全类题目必须给）。
    pub fn coverage(mut self, coverage: Coverage) -> Self {
        self.coverage = coverage;
        self
    }

    /// 加一条能力边界（人话）。报告级 `limits` 是它们的并集。
    pub fn limit(mut self, text: impl Into<String>) -> Self {
        self.limits.push(text.into());
        self
    }
}

/// 一次调查的完整结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub topic: String,
    pub observed_at: String,
    pub findings: Vec<Finding>,
}

impl Report {
    fn counts(&self) -> (usize, usize, usize, usize) {
        let count = |status: Status| self.findings.iter().filter(|f| f.status == status).count();
        (
            count(Status::Ok),
            count(Status::Warn),
            count(Status::Fail),
            count(Status::Unknown),
        )
    }

    /// 这一题是否给出安全判定。
    ///
    /// `false` 的题（如 `exposure`）只列事实：它的 `verdict` 只能说“N 项证据”，
    /// 绝不能说“全部正常”—— 那会把“我只是把端口列了一遍”读成“这台机器没问题”。
    pub fn judged(&self) -> bool {
        !EVIDENCE_ONLY_TOPICS.contains(&self.topic.as_str())
    }

    /// 各节能力边界的并集（去重保序）。
    pub fn limits(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for limit in self
            .findings
            .iter()
            .flat_map(|finding| finding.limits.iter())
        {
            if !out.iter().any(|existing| existing == limit) {
                out.push(limit.clone());
            }
        }
        out
    }

    /// 报告总状态。优先级：失败 > 警告 > 无法判定 > 正常。
    pub fn overall(&self) -> Status {
        let (_, warn, fail, unknown) = self.counts();
        if fail > 0 {
            Status::Fail
        } else if warn > 0 {
            Status::Warn
        } else if unknown > 0 {
            Status::Unknown
        } else {
            Status::Ok
        }
    }

    /// 有 FAIL → 1；其余 0（与 `diagnose` 同一口径，脚本可直接当门禁）。
    ///
    /// `unknown` **不让退出码变非零**：缺权限不该把 CI 变红；它只影响 verdict 与页面展示。
    pub fn exit_code(&self) -> i32 {
        i32::from(self.counts().2 > 0)
    }

    pub fn verdict(&self) -> String {
        let (ok, warn, fail, unknown) = self.counts();
        if !self.judged() {
            // 证据型题目也要把 warn/fail/unknown 说出来：不说，读者就只会看到
            // “N 项证据”，而把其中唯一一条 unknown 当成“也没什么”。
            let total = self.findings.len();
            let mut verdict = format!("{total} 项证据");
            let mut extra: Vec<String> = Vec::new();
            if warn > 0 {
                extra.push(format!("{warn} 项警告"));
            }
            if fail > 0 {
                extra.push(format!("{fail} 项失败"));
            }
            if unknown > 0 {
                extra.push(format!("{unknown} 项无法判定"));
            }
            if !extra.is_empty() {
                let _ = write!(verdict, "，其中 {}", extra.join(" / "));
            }
            verdict.push_str("（本调查不做安全判定）");
            return verdict;
        }
        if fail == 0 && warn == 0 && unknown == 0 {
            return format!("全部正常（{ok} 项）");
        }
        let mut verdict = format!("{ok} 项正常 / {warn} 项警告 / {fail} 项失败");
        // “无法判定”只在真的发生时出现 —— 否则老报告/老测试的文案会无缘无故多一截。
        if unknown > 0 {
            let _ = write!(verdict, " / {unknown} 项无法判定");
        }
        if let Some(first) = self.findings.iter().find(|f| f.status == Status::Fail) {
            let _ = write!(verdict, "；首要问题：{}", first.title);
        }
        verdict
    }

    /// 一段话摘要（回传网关的 `AgentCommandAck.detail` 用它）。
    ///
    /// 为什么不是整份报告：ack 的 `detail` 是一条状态上报里的短文本，塞不进一张表；完整报告
    /// 落到 `state/investigations/<topic>.json`，这里只给「结论 + 最要紧的几条证据」。
    pub fn summary(&self) -> String {
        let mut out = format!("{} 调查：{}", self.topic, self.verdict());
        for finding in &self.findings {
            if finding.status != Status::Ok {
                let _ = write!(out, "；{}（{}）", finding.title, finding.detail);
            }
        }
        if let Some(finding) = self.evidence() {
            let rows: Vec<String> = finding
                .rows
                .iter()
                .take(3)
                .map(|row| format!("{} {}", row.label, row.value))
                .collect();
            if !rows.is_empty() {
                let _ = write!(out, "；{}：{}", finding.title, rows.join("，"));
            }
        }
        truncate_chars(out, 600)
    }

    /// 挑**最像证据**的一节：题目无关。
    ///
    /// 优先 `*.largest_dirs`（盘满时“哪个目录”才是根因，单个大文件常常不是），
    /// 其次 `*.top_files`（最具体：哪个文件、多大），再次 `*.top_dirs`，最后退到第一个带表的节。
    /// 为什么不写死 id：`summary` 是题目无关的 —— 写死 `disk.top_files` 会让加第二道题时，
    /// 摘要静默只剩结论、没有任何证据（而且不会报错）。
    fn evidence(&self) -> Option<&Finding> {
        for suffix in [".largest_dirs", ".top_files", ".top_dirs"] {
            if let Some(finding) = self
                .findings
                .iter()
                .find(|finding| finding.id.ends_with(suffix) && !finding.rows.is_empty())
            {
                return Some(finding);
            }
        }
        self.findings
            .iter()
            .find(|finding| !finding.rows.is_empty())
    }

    /// 人读文本。`color = false` 时输出**纯文本**，逐字节可断言（与 `diagnose` 同一版式）。
    pub fn render_text(&self, color: bool) -> String {
        let paint = |code: &str, text: &str| -> String {
            if color {
                format!("\x1b[{code}m{text}{RESET}")
            } else {
                text.to_string()
            }
        };

        let mut out = String::new();
        let header = format!(
            "wist-agentd investigate {}  ({})  observed_at={}",
            self.topic,
            env!("CARGO_PKG_VERSION"),
            self.observed_at
        );
        let _ = writeln!(out, "{}", paint(BOLD, &header));
        for finding in &self.findings {
            let tag = paint(
                &format!("1;{}", finding.status.color()),
                finding.status.tag(),
            );
            let title = paint(BOLD, &finding.title);
            let _ = writeln!(out, "{tag} {title}\n       {}", finding.detail);
            for row in &finding.rows {
                // 绝对时间跟随在行尾：JSON 里它是独立字段，人读输出也得看得到。
                let stamp = row
                    .mtime
                    .as_deref()
                    .map(|mtime| format!("   mtime {mtime}"))
                    .unwrap_or_default();
                let line = if row.note.is_empty() {
                    format!("{:<52} {:>12}{stamp}", row.label, row.value)
                } else {
                    format!("{:<52} {:>12}   {}{stamp}", row.label, row.value, row.note)
                };
                let _ = writeln!(out, "         {line}");
            }
            if let Some(hint) = &finding.hint {
                for (index, line) in hint.lines().enumerate() {
                    let marker = if index == 0 { "→ " } else { "  " };
                    let _ = writeln!(out, "       {}", paint(CYAN, &format!("{marker}{line}")));
                }
            }
            // 覆盖三态只在“有被拒/跳过”时打一行：全读到就不嘩噪。
            // 但只要有缺口就必须出现在**人读输出**里 —— 否则终端用户看不到“这节其实没看全”。
            let coverage = finding.coverage;
            if coverage.denied > 0 || coverage.skipped > 0 {
                let _ = writeln!(
                    out,
                    "         （覆盖：读到 {} / 被拒 {} / 跳过 {}）",
                    coverage.checked, coverage.denied, coverage.skipped
                );
            }
        }

        let limits = self.limits();
        if !limits.is_empty() {
            let _ = writeln!(out, "\n{}", paint(BOLD, "边界:"));
            for limit in &limits {
                let _ = writeln!(out, "       - {limit}");
            }
        }
        let verdict = paint(&format!("1;{}", self.overall().color()), &self.verdict());
        let _ = writeln!(out, "\n{} {verdict}", paint(BOLD, "结论:"));
        out
    }

    /// 机器可读形态（CLI `--json` 与落盘报告同一份）。
    pub fn to_json(&self) -> serde_json::Value {
        let (ok, warn, fail, unknown) = self.counts();
        let findings: Vec<serde_json::Value> = self
            .findings
            .iter()
            .map(|finding| {
                let mut value = serde_json::json!({
                    "id": finding.id,
                    "status": finding.status.as_str(),
                    "title": finding.title,
                    "detail": finding.detail,
                    "hint": finding.hint,
                    "rows": finding
                        .rows
                        .iter()
                        .map(|row| {
                            let mut cell = serde_json::json!({
                                "label": row.label,
                                "value": row.value,
                                "note": row.note,
                            });
                            // 来源与时间只在有时才出现：没有具体来源文件的行（`disk` / `exposure`…）
                            // 因此保持旧形状，与 `coverage` / `limits` 的加法同一条纪律。
                            if let Some(object) = cell.as_object_mut() {
                                for (key, value) in [
                                    ("source", &row.source),
                                    ("mtime", &row.mtime),
                                    ("ctime", &row.ctime),
                                ] {
                                    if let Some(value) = value {
                                        object.insert(
                                            key.to_string(),
                                            serde_json::Value::String(value.clone()),
                                        );
                                    }
                                }
                            }
                            cell
                        })
                        .collect::<Vec<_>>(),
                });
                // 覆盖三态只在有内容时出现：`disk` / `load` 没有“读不到”的节，报告形状不变。
                if !finding.coverage.is_empty()
                    && let Some(object) = value.as_object_mut()
                {
                    object.insert(
                        "coverage".to_string(),
                        serde_json::json!({
                            "checked": finding.coverage.checked,
                            "denied": finding.coverage.denied,
                            "skipped": finding.coverage.skipped,
                        }),
                    );
                }
                value
            })
            .collect();
        let mut value = serde_json::json!({
            "command": "investigate",
            "topic": self.topic,
            "report_schema": self.report_schema(),
            "version": env!("CARGO_PKG_VERSION"),
            "observed_at": self.observed_at,
            // 与采集流拼时间线用的锚点：见 `boot_id` / `boot_time_rfc3339`。
            "boot_id": boot_id(),
            "boot_time": boot_time_rfc3339(),
            // 这一题有没有做安全判定：`false` 时前端不能说“正常”。
            "judged": self.judged(),
            "findings": findings,
            "summary": {
                "ok": ok,
                "warn": warn,
                "fail": fail,
                "unknown": unknown,
                "overall": self.overall().as_str(),
            },
            "verdict": self.verdict(),
        });
        // 边界只在有的时候出现（老报告形状不变）：它是“这份东西不能当结论”的依据。
        let limits = self.limits();
        if !limits.is_empty()
            && let Some(object) = value.as_object_mut()
        {
            object.insert("limits".to_string(), serde_json::json!(limits));
        }
        // 兜底：即使某个题漏了在构造处脱敏，出口这一层也不会把凭据带出去
        // （策略与规则见 `investigate_safety` / `investigation/redaction-policy.toml`）。
        investigate_safety::sanitize_value(&mut value);
        value
    }

    /// 报告契约 id（带版本）：`wist.investigation.<topic>/v1`。
    pub fn report_schema(&self) -> String {
        format!("{REPORT_SCHEMA_PREFIX}.{}/v1", self.topic)
    }

    /// 数据面回传用的正文（` IVSREP: ` 帧的 body）。
    ///
    /// 与 [`Self::to_json`] 的差别只有两处，都是为了**关联与体积**：
    /// * 带 `command_id` —— 报告走数据面、ack 走控制面，两者靠它 join；
    /// * 超 [`MAX_UPLINK_BODY_BYTES`] 时**逐级退化**（去 `rows` → 去 `hint` + 截 `detail`），
    ///   宁可只给结论，也不发半条 JSON（`len` 分帧下凑不齐长度的尾巴会被接收端丢弃，
    ///   这次调查就等于白做）。
    ///   退化分两级是刻意的：第一次只丢证据表（典型大报告），第二次才动“结论文本”——
    ///   而结论才是这张报告存在的理由。
    pub fn to_uplink_body(&self, command_id: &str) -> Vec<u8> {
        let mut value = self.to_json();
        if let Some(object) = value.as_object_mut() {
            object.insert(
                "command_id".to_string(),
                serde_json::Value::String(command_id.to_string()),
            );
        }
        let body = serde_json::to_vec(&value).unwrap_or_default();
        if body.len() <= MAX_UPLINK_BODY_BYTES {
            return body;
        }

        // 一级退化：去掉证据表。
        if let Some(object) = value.as_object_mut() {
            if let Some(findings) = object.get_mut("findings").and_then(|f| f.as_array_mut()) {
                for finding in findings {
                    if let Some(finding) = finding.as_object_mut() {
                        finding.remove("rows");
                    }
                }
            }
            object.insert("rows_omitted".to_string(), serde_json::Value::Bool(true));
        }
        let body = serde_json::to_vec(&value).unwrap_or_default();
        if body.len() <= MAX_UPLINK_BODY_BYTES {
            return body;
        }

        // 二级退化：再去提示、截短正文（仍保留 title/status/verdict —— 那是结论本身）。
        if let Some(findings) = value.get_mut("findings").and_then(|f| f.as_array_mut()) {
            for finding in findings {
                if let Some(finding) = finding.as_object_mut() {
                    finding.remove("hint");
                    if let Some(detail) = finding.get("detail").and_then(|d| d.as_str()) {
                        finding.insert(
                            "detail".to_string(),
                            serde_json::Value::String(truncate_chars(detail.to_string(), 240)),
                        );
                    }
                }
            }
        }
        serde_json::to_vec(&value).unwrap_or_default()
    }

    /// 单行 JSON（`--json` 用；与 `diagnose --json` 同样紧凑可控）。
    pub fn render_json(&self) -> String {
        self.to_json().to_string()
    }
}

const BOLD: &str = "1";
const CYAN: &str = "36";
const RESET: &str = "\x1b[0m";

/// 一次调查的执行结果：报告 + 可选的扩展事实草稿（目前只有 `process` 题有）。
#[derive(Debug, Clone)]
pub(crate) struct InvestigationExecution {
    pub report: Report,
    pub extended_fact: Option<crate::investigate_process::ProcessExtendedFactDraft>,
}

/// 守护进程收尾回传用的完整产出：报告 + 落盘路径 + 可选扩展事实草稿。
pub(crate) struct InvestigationOutcome {
    pub report: Report,
    pub path: PathBuf,
    pub extended_fact: Option<crate::investigate_process::ProcessExtendedFactDraft>,
}

/// 跑一次调查（**不含 IO 输出**）。CLI 与一次性命令都从这里进。
pub async fn execute(
    request: &InvestigateRequest,
    config: Option<&AgentConfig>,
    config_dir: Option<&Path>,
) -> Result<Report, String> {
    Ok(execute_with_extended_fact(request, config, config_dir)
        .await?
        .report)
}

/// 跑一次调查并带回扩展事实草稿（只有 `process` 题产出）。
///
/// 与 [`execute`] 分开，避免把扩展事实塞进会被 redaction policy 校验的 `Report` 字段：
/// 报告仍是纯 evidence，扩展事实是随调查任务完成的结构化资产事实。
pub(crate) async fn execute_with_extended_fact(
    request: &InvestigateRequest,
    config: Option<&AgentConfig>,
    config_dir: Option<&Path>,
) -> Result<InvestigationExecution, String> {
    let mut request = request.clone();
    request.normalize();
    let topic = request.topic.clone();
    if topic == TOPIC_FLOW_WATCH {
        // 限时观测的启停要驱动守护进程的 WatchFlow 采集器（tc/eBPF + 主循环 tick），
        // 不是一次性只读扫描；`execute` 这条 CLI / 通用路径不承载它。
        return Err(
            "flow-watch 需要守护进程的 WatchFlow 采集会话，只能通过网关调查命令下发".to_string(),
        );
    }
    if topic == TOPIC_DIAGNOSE {
        // 诊断是**异步**的（网络探测 / TLS 握手）：不能扔进 `spawn_blocking`，
        // 否则会在阻塞池里拿一个没有 reactor 的线程去 await。
        let Some(config) = config else {
            return Err("`diagnose` 需要本机配置：配置没读出来就无从诊断".to_string());
        };
        let findings = crate::investigate_diagnose::investigate(config, config_dir).await?;
        return Ok(InvestigationExecution {
            report: Report {
                topic,
                observed_at: now_rfc3339(),
                findings,
            },
            extended_fact: None,
        });
    }
    let topic_for_task = topic.clone();
    let config_for_task = config.cloned();
    // 扫描是**同步阻塞**的（目录遍历 + stat），而守护进程跑在同一套 tokio 运行时上：
    // 留在 async 线程里会把 3s 的心跳/上报一起拖住。丢到 blocking 池，tick 照常走。
    let (findings, extended_fact) =
        tokio::task::spawn_blocking(move || match topic_for_task.as_str() {
            TOPIC_DISK => crate::investigate_disk::investigate(&request, config_for_task.as_ref())
                .map(|findings| (findings, None)),
            TOPIC_LOAD => crate::investigate_load::investigate(&request, config_for_task.as_ref())
                .map(|findings| (findings, None)),
            TOPIC_ACCOUNTS => {
                #[cfg(windows)]
                {
                    crate::investigate_accounts_windows::investigate(
                        &request,
                        config_for_task.as_ref(),
                    )
                    .map(|findings| (findings, None))
                }
                #[cfg(not(windows))]
                {
                    crate::investigate_accounts::investigate(&request, config_for_task.as_ref())
                        .map(|findings| (findings, None))
                }
            }
            TOPIC_PACKAGES => {
                #[cfg(windows)]
                {
                    crate::investigate_packages_windows::investigate(
                        &request,
                        config_for_task.as_ref(),
                    )
                    .map(|findings| (findings, None))
                }
                #[cfg(not(windows))]
                {
                    Err("packages 这一题只在 Windows 上实现".to_string())
                }
            }
            TOPIC_SESSIONS => {
                #[cfg(windows)]
                {
                    crate::investigate_sessions_windows::investigate(
                        &request,
                        config_for_task.as_ref(),
                    )
                    .map(|findings| (findings, None))
                }
                #[cfg(not(windows))]
                {
                    Err("sessions 这一题只在 Windows 上实现".to_string())
                }
            }
            TOPIC_PERSISTENCE => {
                #[cfg(windows)]
                {
                    crate::investigate_persistence_windows::investigate(
                        &request,
                        config_for_task.as_ref(),
                    )
                    .map(|findings| (findings, None))
                }
                #[cfg(not(windows))]
                {
                    crate::investigate_persistence::investigate(&request, config_for_task.as_ref())
                        .map(|findings| (findings, None))
                }
            }
            TOPIC_EXPOSURE => {
                #[cfg(windows)]
                {
                    crate::investigate_exposure_windows::investigate(
                        &request,
                        config_for_task.as_ref(),
                    )
                    .map(|findings| (findings, None))
                }
                #[cfg(not(windows))]
                {
                    crate::investigate_exposure::investigate(&request, config_for_task.as_ref())
                        .map(|findings| (findings, None))
                }
            }
            TOPIC_TELEMETRY => {
                crate::investigate_telemetry::investigate(&request, config_for_task.as_ref())
                    .map(|findings| (findings, None))
            }
            TOPIC_LOGINS => {
                #[cfg(windows)]
                {
                    crate::investigate_logins_windows::investigate(
                        &request,
                        config_for_task.as_ref(),
                    )
                    .map(|findings| (findings, None))
                }
                #[cfg(not(windows))]
                {
                    crate::investigate_logins::investigate(&request, config_for_task.as_ref())
                        .map(|findings| (findings, None))
                }
            }
            TOPIC_PROCESS => {
                crate::investigate_process::investigate(&request, config_for_task.as_ref())
                    .map(|(findings, draft)| (findings, Some(draft)))
            }
            other => Err(format!("unknown investigation topic `{other}`")),
        })
        .await
        .map_err(|err| format!("调查任务执行失败：{err}"))??;
    Ok(InvestigationExecution {
        report: Report {
            topic,
            observed_at: now_rfc3339(),
            findings,
        },
        extended_fact,
    })
}

/// CLI 入口：`wist-agentd investigate [topic] [--path …] [--json]`。
///
/// 返回进程退出码：**有 FAIL = 1**（与 `diagnose` 一致，可直接 `|| 处理`）。
pub async fn run(
    config_root: Option<&Path>,
    request: InvestigateRequest,
    json: bool,
) -> AgentdResult<i32> {
    let config = config_root.and_then(load_optional_config);
    let report = execute(&request, config.as_ref(), config_root)
        .await
        .map_err(|detail| AgentdReason::system_error().to_err().with_detail(detail))?;
    let text = if json {
        // JSON 永不上色：它是给机器/脚本读的。
        report.render_json()
    } else {
        report.render_text(crate::doctor::should_color())
    };
    // 保证恰好一个结尾换行；不用 `println!`：下游提前关管道（如 `| head`）时它会 panic。
    let mut text = text;
    if !text.ends_with('\n') {
        text.push('\n');
    }
    let _ = write!(std::io::stdout(), "{text}");
    Ok(report.exit_code())
}

/// 网关下发的一次性命令：跑完调查并落一份完整报告，返回 `(report, 报告路径)`。
///
/// **不在这里回传**：数据面的回传由 daemon 做（它才持有 sink / seq）。`outcome` 的语义
/// （调查做成了没有）也由 daemon 组装 —— 本函数只回答「调查跑完了没有」。
///
/// 守护进程路径下它跑在**独立任务**里（disk 默认 120s，不能占着主循环），
/// 扫描完成后由主循环收尾回传 + 回 ack；CLI 路径则是直接 `await` 它。
///
/// 落盘失败**不当作失败**：盘满正是最需要调查的时候，报告还在内存里，能回传就够了。
pub(crate) async fn run_for_command(
    config: &AgentConfig,
    request: &InvestigateRequest,
    // 配置目录（不是数据目录）：`diagnose` 题需要它才能检查服务定义与信任锚。
    config_dir: Option<&Path>,
) -> Result<InvestigationOutcome, String> {
    let execution = execute_with_extended_fact(request, Some(config), config_dir).await?;
    let path = report_path(Path::new(&config.paths.state_dir), &execution.report.topic);
    if let Err(err) =
        crate::fs_async::write_json_atomic_async(&path, &execution.report.to_json()).await
    {
        log::warn!(
            "event=InvestigationReportStoreFailed path={} detail=\"{err}\"",
            path.display()
        );
    }
    Ok(InvestigationOutcome {
        report: execution.report,
        path,
        extended_fact: execution.extended_fact,
    })
}

/// `flow-watch` 的结束报告：只有观测事实，不做安全判定（在 `EVIDENCE_ONLY_TOPICS`）。
pub(crate) fn flow_watch_report(
    request: &InvestigateRequest,
    rule_id: &str,
    capture_started: bool,
    records: u64,
    ended_reason: &str,
) -> Report {
    let mut scope_rows = vec![
        Row::new("rule_id", rule_id, "命中的 WatchFlow 规则标识"),
        Row::new(
            "duration_seconds",
            request.duration_seconds.to_string(),
            "请求的观测时长",
        ),
        Row::new("ended_reason", ended_reason, "本次观测的结束原因"),
    ];
    let cidrs = if request.cidrs.is_empty() {
        DEFAULT_FLOW_WATCH_CIDRS.to_vec()
    } else {
        request.cidrs.iter().map(String::as_str).collect()
    };
    scope_rows.push(Row::new("cidrs", cidrs.join(","), "关注网段"));
    let ports = if request.ports.is_empty() {
        DEFAULT_FLOW_WATCH_PORTS.to_vec()
    } else {
        request.ports.clone()
    };
    scope_rows.push(Row::new(
        "ports",
        ports
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(","),
        "关注端口",
    ));
    scope_rows.push(Row::new(
        "ifname",
        request.ifname.as_deref().unwrap_or("*"),
        "限定网卡（* = 全部物理网卡）",
    ));
    let capture = if capture_started {
        Finding::ok(
            "flow-watch.capture",
            "WatchFlow 采集",
            format!("观测期间采集器已运行，上送会话记录 {records} 条"),
        )
    } else {
        Finding::new(
            "flow-watch.capture",
            Status::Unknown,
            "WatchFlow 采集",
            "观测窗口内采集器未启动（检查流上送出口 / 权限 / 所选网卡是否就绪）",
        )
    };
    Report {
        topic: TOPIC_FLOW_WATCH.to_string(),
        observed_at: now_rfc3339(),
        findings: vec![
            Finding::ok(
                "flow-watch.rule",
                "观测规则",
                format!(
                    "rule_id={rule_id}，{} 个网段，{} 个端口",
                    cidrs.len(),
                    ports.len()
                ),
            )
            .rows(scope_rows),
            Finding::ok(
                "flow-watch.window",
                "观测窗口",
                format!(
                    "时长 {} 秒，结束原因：{ended_reason}",
                    request.duration_seconds
                ),
            ),
            capture,
        ],
    }
}

/// 完整报告的落点：`state/investigations/<topic>.json`（每个题目只留最新一份，不会长）。
pub fn report_path(state_dir: &Path, topic: &str) -> PathBuf {
    state_dir
        .join("investigations")
        .join(format!("{topic}.json"))
}

/// 本机**调查能力**：能跑哪些面、是不是 root。
///
/// 与 `declared_logs_capabilities`（采集能力）同一条纪律：**从实现处取**，不另写一份名单
/// ——否则新增一道题时，上报与实现在这里静默漂移，网关会把新题当成“这台机器不会”。
///
/// `privileged` 单独一轴的原因：同一个面在非 root 下**能跑但答不全**（读不到
/// `/var/lib/docker`、`/root`），网关用它在界面上区分“完整答案”与“部分答案”。
pub fn capabilities() -> wist_contracts::capability_report::InvestigationCapabilities {
    wist_contracts::capability_report::InvestigationCapabilities {
        // 只报**这台机器当前平台**真能跑的题：三类安全题先只做 Linux，
        // 在 macOS 上报上去只会换来一串“下发即失败”的 ack 噪声。
        surfaces: TOPICS
            .iter()
            .filter(|topic| topic_supported_here(topic))
            .map(|topic| topic.to_string())
            .collect(),
        privileged: running_as_root(),
    }
}

/// 当前平台是否实现了这道题。
///
/// 与各题内部的第一行检查（`if !cfg!(target_os = "linux") { Err(...) }`）**必须一致**；
/// 不一致就会出现“上报说会、下发就失败”。两者都改在同一处时最安全。
pub(crate) fn topic_supported_here(topic: &str) -> bool {
    /// 先只做 Linux 的题（macOS 的用户库 / launchd 域需要另一条只读查询白名单）。
    // 目前只剩这些题仍仅 Linux（其余在 Linux + Windows 都有实现）。
    const LINUX_ONLY: &[&str] = &[];
    if LINUX_ONLY.contains(&topic) {
        return cfg!(target_os = "linux");
    }
    // accounts / exposure / logins：Windows 版走 Win32（NetUserEnum / GetExtendedTcpTable /
    // Security 通道），Linux 版是原有实现；macOS 仍未实现。
    if [TOPIC_ACCOUNTS, TOPIC_EXPOSURE, TOPIC_LOGINS].contains(&topic) {
        return cfg!(target_os = "linux") || cfg!(target_os = "windows");
    }
    // persistence 两平台各有实现：Linux 看 systemd/cron，Windows 看注册表/计划任务/服务。
    if topic == TOPIC_PERSISTENCE {
        return cfg!(target_os = "linux") || cfg!(target_os = "windows");
    }
    // 会话面目前只有 Windows 实现（WTS）；其它平台明确不支持。
    if topic == TOPIC_SESSIONS {
        return cfg!(target_os = "windows");
    }
    // 软件清单目前只有 Windows 实现（Win32 注册表 + Appx + Get-HotFix）。
    if topic == TOPIC_PACKAGES {
        return cfg!(target_os = "windows");
    }
    // 限时流量观测依赖 Linux eBPF 流采集器（WatchFlow）。
    if topic == TOPIC_FLOW_WATCH {
        return cfg!(target_os = "linux");
    }
    true
}

#[cfg(unix)]
pub(crate) fn running_as_root() -> bool {
    // SAFETY: `geteuid` 无参数、无副作用，永远成功。
    unsafe { libc::geteuid() == 0 }
}

#[cfg(not(unix))]
pub(crate) fn running_as_root() -> bool {
    false
}

/// 读配置；**读不到不是错误**：磁盘调查不依赖 agentd 配置，只是少一节「agent 自己占多少」。
fn load_optional_config(config_root: &Path) -> Option<AgentConfig> {
    let path = crate::config_runtime::resolve_config_path(config_root);
    crate::config_runtime::load_from_path(&path).ok()
}

/// 本机这次开机的唯一标识（Linux 从 `/proc` 读；其它平台没有同语义的稳定值，返回 `None`）。
///
/// 为什么要它：调查报告与采集流必须能拼到**同一次开机**上 —— 重启前的事件不该和
/// 重启后的报告混在一起，而 `observed_at` 只给了墙钟（时钟被改过就对不上）。
pub fn boot_id() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .ok()
            .map(|id| id.trim().to_string())
            .filter(|id| !id.is_empty())
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// 开机时刻（RFC3339）。取自 `sysinfo`，跨平台；读不到就给 `None`，不编一个数。
pub fn boot_time_rfc3339() -> Option<String> {
    let seconds = i64::try_from(sysinfo::System::boot_time()).ok()?;
    let boot = time::OffsetDateTime::from_unix_timestamp(seconds).ok()?;
    boot.format(&time::format_description::well_known::Rfc3339)
        .ok()
}

/// 人类可读的体量（二进制单位，一位小数）：`12.3 GiB`。
pub fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut value = bytes as f64;
    let mut unit = 0usize;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.1} {}", UNITS[unit])
}

/// 占比文案：`68.2%`；分母为 0 时给 `-`（**不是** 0%，那会被读成「一点没占」）。
pub fn percent(part: u64, total: u64) -> String {
    if total == 0 {
        return "-".to_string();
    }
    format!("{:.1}%", part as f64 / total as f64 * 100.0)
}

/// 解析 `--min-size`：`0` / `1024` / `512k` / `8MiB` / `2G`（二进制单位，大小写不敏感）。
pub fn parse_size(text: &str) -> Result<u64, String> {
    let text = text.trim();
    if text.is_empty() {
        return Err("missing size value".to_string());
    }
    let digits_end = text
        .find(|character: char| !character.is_ascii_digit())
        .unwrap_or(text.len());
    if digits_end == 0 {
        return Err(format!(
            "invalid size `{text}` (expected e.g. 1024, 512k, 8MiB)"
        ));
    }
    let (number, unit) = text.split_at(digits_end);
    let number: u64 = number
        .parse()
        .map_err(|_| format!("invalid size `{text}` (expected e.g. 1024, 512k, 8MiB)"))?;
    let multiplier: u64 = match unit.trim().to_ascii_lowercase().as_str() {
        "" | "b" => 1,
        "k" | "kb" | "kib" => 1024,
        "m" | "mb" | "mib" => 1024 * 1024,
        "g" | "gb" | "gib" => 1024 * 1024 * 1024,
        "t" | "tb" | "tib" => 1024u64.pow(4),
        other => {
            return Err(format!(
                "unknown size unit `{other}` in `{text}` (use B / K / M / G / T)"
            ));
        }
    };
    number
        .checked_mul(multiplier)
        .ok_or_else(|| format!("size `{text}` is too large"))
}

/// 按字符截断（不切坏 UTF-8），尾部给 `…`。
pub fn truncate_chars(text: String, limit: usize) -> String {
    if text.chars().count() <= limit {
        return text;
    }
    let mut truncated: String = text.chars().take(limit.saturating_sub(1)).collect();
    truncated.push('…');
    truncated
}

/// 扫描的时长预算（秒 → `Duration`）。
pub fn scan_budget(max_seconds: u64) -> Duration {
    Duration::from_secs(max_seconds.clamp(1, MAX_SCAN_SECONDS))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding_with(id: &'static str, status: Status, title: &str) -> Finding {
        Finding::new(id, status, title, "detail")
    }

    #[test]
    fn sizes_are_binary_units_with_one_decimal() {
        assert_eq!(human_bytes(0), "0 B");
        assert_eq!(human_bytes(1023), "1023 B");
        assert_eq!(human_bytes(1024), "1.0 KiB");
        assert_eq!(human_bytes(1536), "1.5 KiB");
        assert_eq!(human_bytes(12 * 1024 * 1024 * 1024), "12.0 GiB");
        assert_eq!(human_bytes(3 * 1024u64.pow(4)), "3.0 TiB");
        // 大到 PiB 就停在 PiB，不越界到不存在的单位。
        assert_eq!(human_bytes(u64::MAX), "16384.0 PiB");
    }

    #[test]
    fn percent_never_reports_zero_for_an_empty_denominator() {
        assert_eq!(percent(0, 0), "-");
        assert_eq!(percent(1, 2), "50.0%");
        assert_eq!(percent(460, 460), "100.0%");
    }

    #[test]
    fn size_parser_accepts_plain_and_unit_suffixed_values() {
        assert_eq!(parse_size("0"), Ok(0));
        assert_eq!(parse_size("1024"), Ok(1024));
        assert_eq!(parse_size("512k"), Ok(512 * 1024));
        assert_eq!(parse_size("8 MiB"), Ok(8 * 1024 * 1024));
        assert_eq!(parse_size("2G"), Ok(2 * 1024 * 1024 * 1024));
        assert_eq!(parse_size("1TB"), Ok(1024u64.pow(4)));
    }

    #[test]
    fn size_parser_rejects_nonsense() {
        for bad in ["", "k", "-1", "1.5G", "12x", "99999999999999999999999T"] {
            assert!(parse_size(bad).is_err(), "should reject `{bad}`");
        }
    }

    #[test]
    fn topics_are_validated_against_the_vocabulary() {
        assert_eq!(
            InvestigateRequest::for_topic("").expect("default").topic,
            TOPIC_DISK
        );
        assert_eq!(
            InvestigateRequest::for_topic("  disk  ")
                .expect("disk")
                .topic,
            TOPIC_DISK
        );
        let err = InvestigateRequest::for_topic("memory").expect_err("unknown topic");
        assert!(err.contains("memory"), "{err}");
        assert!(err.contains(TOPIC_DISK), "{err}");
    }

    #[test]
    fn params_default_to_a_disk_investigation() {
        let request = InvestigateRequest::from_params("").expect("default");
        assert_eq!(request, InvestigateRequest::default());
        let request = InvestigateRequest::from_params("{}").expect("empty object");
        assert_eq!(request.topic, TOPIC_DISK);
        assert!(request.path.is_none());
    }

    #[test]
    fn params_only_carry_known_well_typed_fields() {
        let request = InvestigateRequest::from_params(
            r#"{"topic":"disk","path":"/var","top":3,"min_size":1048576,"depth":4,"max_seconds":2,"unknown":1}"#,
        )
        .expect("params");
        assert_eq!(request.path, Some(PathBuf::from("/var")));
        assert_eq!(request.top, 3);
        assert_eq!(request.min_size, 1_048_576);
        assert_eq!(request.depth, 4);
        assert_eq!(request.max_seconds, 2);
    }

    #[test]
    fn params_ignore_relative_paths_and_clamp_ranges() {
        let request = InvestigateRequest::from_params(
            r#"{"path":"relative/dir","top":9999,"depth":0,"max_seconds":9999}"#,
        )
        .expect("params");
        assert!(request.path.is_none(), "相对路径不认");
        assert_eq!(request.top, MAX_TOP);
        assert_eq!(request.depth, 1);
        assert_eq!(request.max_seconds, MAX_SCAN_SECONDS);
    }

    #[test]
    fn logins_params_parse_and_validate_source() {
        let request = InvestigateRequest::from_params(
            r#"{"topic":"logins","since":1800000000,"limit":9999,"source":"10.0.0.0/24"}"#,
        )
        .expect("logins params");
        assert_eq!(request.topic, TOPIC_LOGINS);
        assert_eq!(request.since, Some(1_800_000_000));
        assert_eq!(request.limit, MAX_LIMIT);
        assert_eq!(request.source.as_deref(), Some("10.0.0.0/24"));

        let err = InvestigateRequest::from_params(r#"{"topic":"logins","source":"bad"}"#)
            .expect_err("invalid source");
        assert!(err.contains("source"), "{err}");

        let clamped = InvestigateRequest::from_params(
            r#"{"topic":"logins","limit":0,"source":"2001:db8::/32"}"#,
        )
        .expect("ipv6 source");
        assert_eq!(clamped.limit, 1);
        assert_eq!(clamped.source.as_deref(), Some("2001:db8::/32"));
    }

    #[test]
    fn flow_watch_params_default_and_validate_the_rule() {
        let defaults =
            InvestigateRequest::from_params(r#"{"topic":"flow-watch"}"#).expect("defaults");
        assert_eq!(defaults.topic, TOPIC_FLOW_WATCH);
        assert_eq!(defaults.duration_seconds, DEFAULT_FLOW_WATCH_SECONDS);
        let target = defaults
            .watch_flow_target("flow-watch")
            .expect("default rule");
        assert_eq!(target.cidrs.len(), DEFAULT_FLOW_WATCH_CIDRS.len());
        assert_eq!(target.ports.len(), DEFAULT_FLOW_WATCH_PORTS.len());
        assert!(target.ifname.is_none());

        let explicit = InvestigateRequest::from_params(
            r#"{"topic":"flow-watch","duration_seconds":9999,"cidrs":["10.0.0.0/8"],"ports":[22,3389],"ifname":"eth0"}"#,
        )
        .expect("explicit flow-watch");
        assert_eq!(explicit.duration_seconds, MAX_FLOW_WATCH_SECONDS);
        assert_eq!(explicit.cidrs, vec!["10.0.0.0/8"]);
        assert_eq!(explicit.ports, vec![22, 3389]);
        assert_eq!(explicit.ifname.as_deref(), Some("eth0"));
        let target = explicit.watch_flow_target("cmd-1").expect("explicit rule");
        assert_eq!(target.rule_id, "cmd-1");
        assert_eq!(target.cidrs.len(), 1);
        assert_eq!(target.ports, vec![22, 3389]);
        assert_eq!(target.ifname.as_deref(), Some("eth0"));

        for bad in [
            r#"{"topic":"flow-watch","cidrs":["10.0.0.1/8"]}"#,
            r#"{"topic":"flow-watch","ports":[0]}"#,
            r#"{"topic":"flow-watch","ifname":"auto"}"#,
        ] {
            assert!(
                InvestigateRequest::from_params(bad).is_err(),
                "非法 flow-watch 参数必须被拒: {bad}"
            );
        }
    }

    #[tokio::test]
    async fn flow_watch_is_not_executed_as_a_one_shot_scan() {
        let request = InvestigateRequest::for_topic(TOPIC_FLOW_WATCH).expect("topic");
        let err = execute(&request, None, None)
            .await
            .expect_err("flow-watch 只能经网关调查命令走守护进程");
        assert!(err.contains("flow-watch"), "{err}");
    }

    #[test]
    fn flow_watch_report_is_evidence_only_and_uses_its_id_prefix() {
        let request = InvestigateRequest::for_topic(TOPIC_FLOW_WATCH).expect("topic");
        let report = flow_watch_report(&request, "cmd-1", true, 8, "duration_elapsed");
        assert_eq!(report.topic, TOPIC_FLOW_WATCH);
        assert!(!report.judged());
        assert!(
            report
                .findings
                .iter()
                .all(|finding| finding.id.starts_with("flow-watch."))
        );
        // 走一遍脱敏/结构校验：新增题目必须在 policy 里登记且报告形状合规。
        let value = report.to_json();
        assert_eq!(value["topic"], TOPIC_FLOW_WATCH);
        assert_eq!(value["report_schema"], "wist.investigation.flow-watch/v1");
    }

    #[test]
    fn params_that_are_not_json_objects_are_rejected() {
        assert!(InvestigateRequest::from_params("not json").is_err());
        assert!(InvestigateRequest::from_params("[1,2]").is_err());
        // 未知题目必须报错：猜一个题目去扫盘比明确说「不认识」更糟。
        let err = InvestigateRequest::from_params(r#"{"topic":"memory"}"#).expect_err("unknown");
        assert!(err.contains("memory"), "{err}");
    }

    #[test]
    fn a_single_fail_makes_the_exit_code_nonzero() {
        let report = Report {
            topic: TOPIC_DISK.to_string(),
            observed_at: "t".to_string(),
            findings: vec![
                finding_with("a", Status::Ok, "ok"),
                finding_with("b", Status::Fail, "full"),
            ],
        };
        assert_eq!(report.exit_code(), 1);
        assert_eq!(report.overall(), Status::Fail);
        assert!(report.verdict().contains("首要问题：full"));
    }

    #[test]
    fn evidence_only_topics_are_registered() {
        // 名单与词表必须同步：否则 `judged=false` 可能永远不会生效。
        for topic in EVIDENCE_ONLY_TOPICS {
            assert!(
                TOPICS.contains(topic),
                "证据型题目 `{topic}` 不在 TOPICS 里"
            );
        }
    }

    #[test]
    fn an_unjudged_topic_states_counts_but_never_claims_health() {
        let report = Report {
            topic: TOPIC_EXPOSURE.to_string(),
            observed_at: "t".to_string(),
            findings: vec![
                finding_with("a", Status::Ok, "ok"),
                finding_with("b", Status::Warn, "warn"),
                finding_with("c", Status::Unknown, "unknown"),
            ],
        };
        let verdict = report.verdict();
        assert!(verdict.contains("3 项证据"), "{verdict}");
        assert!(verdict.contains("1 项警告"), "{verdict}");
        assert!(verdict.contains("1 项无法判定"), "{verdict}");
        assert!(verdict.contains("不做安全判定"), "{verdict}");
        // 不应当把证据说成健康结论。
        assert!(!verdict.contains("全部正常"), "{verdict}");
    }

    #[test]
    fn unknown_never_turns_into_a_nonzero_exit_code() {
        let report = Report {
            topic: TOPIC_ACCOUNTS.to_string(),
            observed_at: "t".to_string(),
            findings: vec![finding_with("a", Status::Unknown, "unknown")],
        };
        assert_eq!(report.exit_code(), 0);
        assert_eq!(report.overall(), Status::Unknown);
        assert!(
            report.verdict().contains("1 项无法判定"),
            "{}",
            report.verdict()
        );
    }

    #[test]
    fn oversized_uplink_body_keeps_limits_and_judged() {
        // 退化的只能是“体积”，不能是“边界”：一份丢了 `limits` 的报告会被当成结论。
        let long = format!("/var/log/{}", "x".repeat(2000));
        let rows: Vec<Row> = (0..50)
            .map(|index| Row::new(format!("{long}-{index}"), "tcp / uid 0", "all"))
            .collect();
        let report = Report {
            topic: TOPIC_EXPOSURE.to_string(),
            observed_at: "t".to_string(),
            findings: vec![
                Finding::new("exposure.listeners", Status::Ok, "t", "d")
                    .rows(rows)
                    .limit("仅快照")
                    .coverage(Coverage::new(4, 0, 0)),
            ],
        };
        let body = report.to_uplink_body("cmd-1");
        assert!(body.len() <= MAX_UPLINK_BODY_BYTES);
        let value: serde_json::Value = serde_json::from_slice(&body).expect("valid json");
        assert_eq!(value["rows_omitted"], true);
        assert_eq!(value["judged"], false);
        assert_eq!(value["limits"][0], "仅快照");
        // 退化到第二级会丢 `coverage` 吗？不应该 —— 它描述的是“看到多少”。
        assert!(value["findings"][0].get("coverage").is_some());
    }

    #[test]
    fn text_rendering_shows_limits_and_coverage_gaps() {
        // 终端用户看不到 `limits` = 又把“快照/未覆盖”读成结论。
        let report = Report {
            topic: TOPIC_EXPOSURE.to_string(),
            observed_at: "t".to_string(),
            findings: vec![
                Finding::new("exposure.listeners", Status::Ok, "监听端口已列出", "d")
                    .rows(vec![Row::new("0.0.0.0:22", "tcp / uid 0", "all")])
                    .limit("仅快照")
                    .coverage(Coverage::new(4, 1, 0)),
            ],
        };
        let text = report.render_text(false);
        assert!(text.contains("边界:"), "{text}");
        assert!(text.contains("仅快照"), "{text}");
        assert!(text.contains("被拒 1"), "{text}");
    }

    #[test]
    fn limits_are_deduplicated_and_ordered() {
        let report = Report {
            topic: TOPIC_ACCOUNTS.to_string(),
            observed_at: "t".to_string(),
            findings: vec![
                Finding::new("accounts.uids", Status::Ok, "a", "a").limit("L1"),
                Finding::new("accounts.keys", Status::Ok, "b", "b")
                    .limit("L2")
                    .limit("L1"),
            ],
        };
        assert_eq!(report.limits(), vec!["L1".to_string(), "L2".to_string()]);
    }

    #[test]
    fn reports_without_coverage_keep_the_old_json_shape() {
        // `disk` / `load` 不该因为新契约多出一个空 `coverage` 字段。
        let report = Report {
            topic: TOPIC_DISK.to_string(),
            observed_at: "t".to_string(),
            findings: vec![Finding::ok("disk.filesystems", "正常", "ok")],
        };
        let value = report.to_json();
        assert!(value["findings"][0].get("coverage").is_none());
        assert!(value.get("limits").is_none());
    }

    #[test]
    fn warnings_do_not_fail_the_exit_code() {
        let report = Report {
            topic: TOPIC_DISK.to_string(),
            observed_at: "t".to_string(),
            findings: vec![
                finding_with("a", Status::Ok, "ok"),
                finding_with("b", Status::Warn, "tight"),
            ],
        };
        assert_eq!(report.exit_code(), 0);
        assert_eq!(report.overall(), Status::Warn);
    }

    #[test]
    fn text_rendering_is_plain_and_lists_rows() {
        let report = Report {
            topic: TOPIC_DISK.to_string(),
            observed_at: "2026-10-30T00:00:00Z".to_string(),
            findings: vec![
                Finding::fail("disk.filesystems", "磁盘占用", "/ 96.4% 已用")
                    .hint("先看一级目录")
                    .rows(vec![Row::new("/", "96.4% 已用", "443 GiB / 460 GiB")]),
            ],
        };
        let text = report.render_text(false);
        assert!(!text.contains('\u{1b}'), "纯文本里不该有颜色码");
        assert!(text.contains("investigate disk"), "{text}");
        assert!(text.contains("[FAIL] 磁盘占用"), "{text}");
        assert!(text.contains("443 GiB / 460 GiB"), "{text}");
        assert!(text.contains("→ 先看一级目录"), "{text}");
        assert!(
            text.contains("结论: 0 项正常 / 0 项警告 / 1 项失败"),
            "{text}"
        );
    }

    #[test]
    fn json_carries_rows_and_the_overall_status() {
        let report = Report {
            topic: TOPIC_DISK.to_string(),
            observed_at: "2026-10-30T00:00:00Z".to_string(),
            findings: vec![
                Finding::warn("disk.filesystems", "磁盘占用", "tight").rows(vec![Row::new(
                    "/",
                    "88.0% 已用",
                    "",
                )]),
            ],
        };
        let value = report.to_json();
        assert_eq!(value["command"], "investigate");
        assert_eq!(value["topic"], TOPIC_DISK);
        assert_eq!(value["report_schema"], "wist.investigation.disk/v1");
        assert_eq!(value["summary"]["overall"], "warn");
        assert_eq!(value["summary"]["warn"], 1);
        assert_eq!(value["findings"][0]["id"], "disk.filesystems");
        assert_eq!(value["findings"][0]["rows"][0]["label"], "/");
        // 落盘报告必须能再读回来（网关那份完整报告就是它）。
        let _: serde_json::Value = serde_json::from_str(&report.render_json()).expect("valid json");
    }

    #[test]
    fn rows_without_a_stamp_keep_the_old_json_shape() {
        // 没有具体来源文件的行不该凭空多出 `source` / `mtime` / `ctime`。
        let report = Report {
            topic: TOPIC_DISK.to_string(),
            observed_at: "2026-10-30T00:00:00Z".to_string(),
            findings: vec![
                Finding::ok("disk.filesystems", "正常", "ok")
                    .rows(vec![Row::new("/", "1.0 GiB", "占 1.0%")]),
            ],
        };
        let value = report.to_json();
        let row = &value["findings"][0]["rows"][0];
        assert!(row.get("source").is_none(), "{row}");
        assert!(row.get("mtime").is_none(), "{row}");
        assert!(row.get("ctime").is_none(), "{row}");
    }

    #[test]
    fn stamped_rows_carry_the_source_and_absolute_times() {
        let row = Row::new("root", "SHA256:abc", "ssh-ed25519").stamped(FileStamp {
            source: "/root/.ssh/authorized_keys".to_string(),
            mtime: Some("2026-12-10T04:17:59Z".to_string()),
            ctime: Some("2026-12-10T04:18:02Z".to_string()),
        });
        let report = Report {
            topic: TOPIC_ACCOUNTS.to_string(),
            observed_at: "2026-12-10T04:20:00Z".to_string(),
            findings: vec![Finding::ok("accounts.keys", "ok", "ok").rows(vec![row])],
        };
        let value = report.to_json();
        let row = &value["findings"][0]["rows"][0];
        assert_eq!(row["source"], "/root/.ssh/authorized_keys");
        assert_eq!(row["mtime"], "2026-12-10T04:17:59Z");
        assert_eq!(row["ctime"], "2026-12-10T04:18:02Z");
    }

    #[test]
    fn stamped_rows_omit_times_that_could_not_be_read() {
        // 读不到就缺省，不能编一个时间；`source` 有、`ctime` 没有时只出现前者。
        let row = Row::new("root", "SHA256:abc", "ssh-ed25519").stamped(FileStamp {
            source: "/root/.ssh/authorized_keys".to_string(),
            mtime: Some("2026-12-10T04:17:59Z".to_string()),
            ctime: None,
        });
        let report = Report {
            topic: TOPIC_ACCOUNTS.to_string(),
            observed_at: "2026-12-10T04:20:00Z".to_string(),
            findings: vec![Finding::ok("accounts.keys", "ok", "ok").rows(vec![row])],
        };
        let value = report.to_json();
        let row = &value["findings"][0]["rows"][0];
        assert_eq!(row["source"], "/root/.ssh/authorized_keys");
        assert_eq!(row["mtime"], "2026-12-10T04:17:59Z");
        assert!(row.get("ctime").is_none(), "{row}");
    }

    #[test]
    fn text_rendering_shows_the_source_mtime() {
        let report = Report {
            topic: TOPIC_ACCOUNTS.to_string(),
            observed_at: "2026-12-10T04:20:00Z".to_string(),
            findings: vec![
                Finding::ok("accounts.keys", "授权密钥已列出", "共 1 条").rows(vec![
                    Row::new("root", "SHA256:abc", "ssh-ed25519").stamped(FileStamp {
                        source: "/root/.ssh/authorized_keys".to_string(),
                        mtime: Some("2026-12-10T04:17:59Z".to_string()),
                        ctime: None,
                    }),
                ]),
            ],
        };
        let text = report.render_text(false);
        assert!(text.contains("mtime 2026-12-10T04:17:59Z"), "{text}");
    }

    #[test]
    fn the_uplink_body_carries_the_command_id_for_correlation() {
        // 报告走数据面、ack 走控制面：`command_id` 是两者唯一的关联键。
        let report = Report {
            topic: TOPIC_DISK.to_string(),
            observed_at: "2026-10-30T00:00:00Z".to_string(),
            findings: vec![Finding::ok("disk.filesystems", "磁盘占用正常", "ok")],
        };
        let body = report.to_uplink_body("cmd_agent_1_refresh_123");
        let value: serde_json::Value = serde_json::from_slice(&body).expect("valid json");
        assert_eq!(value["command_id"], "cmd_agent_1_refresh_123");
        assert_eq!(value["report_schema"], "wist.investigation.disk/v1");
        assert!(value.get("rows_omitted").is_none(), "小报告不该退化");
        // 正文是 JSON，序列化天然无换行；`len` 分帧不要求正文单行，但保持单行便于在
        // 日志里肉眼核对（这里钉住的是正文契约，不是分帧约束）。
        assert!(!body.contains(&b'\n'), "body must stay single-line");
    }

    #[test]
    fn an_oversized_uplink_body_drops_rows_instead_of_being_truncated() {
        // 50 行超长路径 x 2 节，很容易超 64 KiB；超了就去掉 rows，而不是发半条 JSON。
        let long = format!("/var/log/{}", "x".repeat(2000));
        let rows: Vec<Row> = (0..50)
            .map(|index| Row::new(format!("{long}-{index}"), "1.0 GiB", "占 1.0%"))
            .collect();
        let report = Report {
            topic: TOPIC_DISK.to_string(),
            observed_at: "t".to_string(),
            findings: vec![
                Finding::ok("disk.top_files", "最大的文件", "d").rows(rows.clone()),
                Finding::ok("disk.top_dirs", "一级目录占用", "d").rows(rows),
            ],
        };

        let body = report.to_uplink_body("cmd-1");
        assert!(
            body.len() <= MAX_UPLINK_BODY_BYTES,
            "body must stay bounded"
        );
        let value: serde_json::Value = serde_json::from_slice(&body).expect("still valid json");
        assert_eq!(value["rows_omitted"], true);
        assert_eq!(value["command_id"], "cmd-1");
        // 结论仍在：退化的只是证据表。
        assert_eq!(value["findings"][0]["id"], "disk.top_files");
        assert!(value["findings"][0].get("rows").is_none());
    }

    #[test]
    fn the_summary_picks_evidence_from_any_topic() {
        // 摘要不能用“id == disk.top_files”写死：换一道题也应有证据行、而不是只剩结论。
        let report = Report {
            topic: "mem".to_string(),
            observed_at: "t".to_string(),
            findings: vec![
                Finding::ok("mem.processes", "进程概览", "共 210 个进程"),
                Finding::ok("mem.top_procs", "内存占用前 3", "按 RSS").rows(vec![
                    Row::new("postgres", "1.2 GiB", "占 12%"),
                    Row::new("java", "900.0 MiB", "占 9%"),
                ]),
            ],
        };
        let summary = report.summary();
        assert!(summary.contains("内存占用前 3"), "{summary}");
        assert!(summary.contains("postgres 1.2 GiB"), "{summary}");
        // 第一个带证据表的节也会被用上（题目只给了非 top_* 的节时）。
        let fallback = Report {
            topic: "mem".to_string(),
            observed_at: "t".to_string(),
            findings: vec![
                Finding::ok("mem.processes", "进程概览", "共 3 个")
                    .rows(vec![Row::new("pid 1", "init", "")]),
            ],
        };
        assert!(
            fallback.summary().contains("进程概览：pid 1 init"),
            "{}",
            fallback.summary()
        );
    }

    #[test]
    fn the_summary_leads_with_the_verdict_and_names_bad_findings() {
        let report =
            Report {
                topic: TOPIC_DISK.to_string(),
                observed_at: "t".to_string(),
                findings: vec![
                    Finding::fail("disk.filesystems", "磁盘占用", "/ 96.4% 已用"),
                    Finding::ok("disk.top_files", "最大的文件", "列出前 1 个")
                        .rows(vec![Row::new("/var/log/a.log", "12.3 GiB", "")]),
                ],
            };
        let summary = report.summary();
        assert!(summary.starts_with("disk 调查："), "{summary}");
        assert!(summary.contains("磁盘占用"), "{summary}");
        assert!(summary.contains("/var/log/a.log 12.3 GiB"), "{summary}");
        assert!(summary.chars().count() <= 600);
    }

    #[test]
    fn truncate_keeps_chars_intact() {
        let text = "磁盘已经写满写满写满";
        let truncated = truncate_chars(text.to_string(), 5);
        assert_eq!(truncated.chars().count(), 5);
        assert!(truncated.ends_with('…'));
    }

    #[test]
    fn capabilities_come_from_the_topic_registry() {
        // 上报与实现**同源**：新增一道题时，这里自动跟上；网关不会把新题当成“不会”。
        // 唯一例外是**平台**：只报本平台真能跑的题（安全三题先只做 Linux）。
        let capabilities = capabilities();
        assert_eq!(
            capabilities.surfaces,
            TOPICS
                .iter()
                .filter(|topic| topic_supported_here(topic))
                .map(|topic| topic.to_string())
                .collect::<Vec<_>>()
        );
        // `privileged` 取决于跑测试的身份：只要求它与 `geteuid` 一致，不假设是 root。
        #[cfg(unix)]
        // SAFETY: 同 `running_as_root`。
        assert_eq!(capabilities.privileged, unsafe { libc::geteuid() == 0 });
    }

    /// 平台相关的题只能在它支持的平台上上报：报了却跑不了，网关会下发注定失败的题，
    /// 现场只看到一串"下发即失败"的回执噪声。
    ///
    /// 这条在**所有平台**都跑：Linux 上验证"该报的都报了"，Windows/macOS 上验证
    /// "不该报的没报"，同一个断言两个方向。
    #[test]
    fn platform_only_topics_are_advertised_only_where_supported() {
        let surfaces = capabilities().surfaces;
        for topic in [
            TOPIC_ACCOUNTS,
            TOPIC_PERSISTENCE,
            TOPIC_EXPOSURE,
            TOPIC_LOGINS,
        ] {
            // persistence / accounts / exposure / logins 两平台各有实现（Linux + Windows）
            let supported = if topic == TOPIC_PERSISTENCE
                || topic == TOPIC_ACCOUNTS
                || topic == TOPIC_EXPOSURE
                || topic == TOPIC_LOGINS
            {
                cfg!(target_os = "linux") || cfg!(target_os = "windows")
            } else {
                cfg!(target_os = "linux")
            };
            assert_eq!(
                surfaces.iter().any(|surface| surface == topic),
                supported,
                "题 {topic} 的上报状态必须与平台支持一致"
            );
            assert_eq!(topic_supported_here(topic), supported, "{topic}");
        }
    }

    /// 平台闸的**第二个方向**：能力表说"不做"之外，真发起时也必须**明确失败**。
    ///
    /// 如果这里返回一份空报告，网关和现场都会把"没实现"读成"这台机器没问题"——
    /// 空集冒充"查过了、没有"，正是本仓一直在防的那类失败。
    #[tokio::test]
    async fn unsupported_topics_fail_loudly_instead_of_returning_an_empty_report() {
        for topic in [
            TOPIC_ACCOUNTS,
            TOPIC_PERSISTENCE,
            TOPIC_EXPOSURE,
            TOPIC_LOGINS,
        ] {
            let request = InvestigateRequest::for_topic(topic).expect("known topic");
            match execute(&request, None, None).await {
                Ok(_report) => assert!(
                    topic_supported_here(topic),
                    "{topic} 在本平台没实现，却返回了一份报告（空报告会被读成「没问题」）"
                ),
                Err(err) => {
                    assert!(
                        !topic_supported_here(topic),
                        "{topic} 在本平台是支持的，却报了错：{err}"
                    );
                    assert!(
                        err.contains("Linux"),
                        "{topic} 的错误里要说清平台边界，现场才看得懂：{err}"
                    );
                }
            }
        }
    }

    #[test]
    fn a_pathological_detail_degrades_all_the_way_down_to_the_cap() {
        // 一级退化（去 rows）救不了“单条 detail 就 80 KB”这种病态输入：
        // 二级退化必须把它截到 240 字，且**结论**（title/status/verdict）仍在。
        let report = Report {
            topic: TOPIC_DISK.to_string(),
            observed_at: "t".to_string(),
            findings: vec![
                Finding::fail("disk.filesystems", "磁盘即将写满", "x".repeat(80_000))
                    .hint("y".repeat(20_000)),
            ],
        };

        let body = report.to_uplink_body("cmd-1");
        assert!(
            body.len() <= MAX_UPLINK_BODY_BYTES,
            "body must stay under the frame cap: {}",
            body.len()
        );
        let value: serde_json::Value = serde_json::from_slice(&body).expect("valid json");
        assert_eq!(value["rows_omitted"], true);
        let finding = &value["findings"][0];
        assert_eq!(finding["status"], "fail", "结论不能一起丢");
        assert_eq!(finding["title"], "磁盘即将写满");
        assert!(finding.get("hint").is_none(), "二级退化要去掉提示");
        let detail = finding["detail"].as_str().expect("detail");
        assert!(
            detail.chars().count() <= 240,
            "detail must be truncated: {}",
            detail.chars().count()
        );
        assert!(value["verdict"].as_str().is_some_and(|v| !v.is_empty()));
    }

    #[tokio::test]
    async fn an_unknown_topic_fails_before_touching_the_disk() {
        let request = InvestigateRequest {
            topic: "memory".to_string(),
            ..InvestigateRequest::default()
        };
        let err = execute(&request, None, None)
            .await
            .expect_err("unknown topic");
        assert!(err.contains("memory"), "{err}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn the_disk_topic_produces_findings_without_a_config() {
        let request = InvestigateRequest {
            path: Some(PathBuf::from(env!("CARGO_MANIFEST_DIR"))),
            top: 2,
            max_seconds: 5,
            ..InvestigateRequest::default()
        };
        let report = execute(&request, None, None).await.expect("report");
        assert_eq!(report.topic, TOPIC_DISK);
        assert!(report.findings.iter().any(|f| f.id == "disk.filesystems"));
        assert!(report.findings.iter().any(|f| f.id == "disk.top_files"));
        assert!(
            !report.findings.iter().any(|f| f.id == "disk.agent_dirs"),
            "没有配置时不该编一节 agent 目录出来"
        );
    }

    /// 网关下发路径的完整回路：跑完 → 完整报告落盘 → ack 里带结论与落点。
    #[cfg(unix)]
    #[tokio::test]
    async fn the_command_path_stores_a_full_report_and_acks_with_the_verdict() {
        let suffix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let state_dir = std::env::temp_dir().join(format!("wist-agentd-investigate-{suffix}"));
        std::fs::create_dir_all(&state_dir).expect("state dir");

        let config = AgentConfig::new(
            crate::config::agent_config::AgentSection::default(),
            crate::config::agent_config::ControlPlaneSection::default(),
            crate::config::agent_config::PathsSection {
                state_dir: state_dir.display().to_string(),
                ..crate::config::agent_config::PathsSection::default()
            },
            crate::config::agent_config::ExecutionSection::default(),
        );
        let request = InvestigateRequest {
            path: Some(PathBuf::from(env!("CARGO_MANIFEST_DIR"))),
            top: 2,
            max_seconds: 2,
            ..InvestigateRequest::default()
        };

        let outcome = run_for_command(&config, &request, None)
            .await
            .expect("investigation ran");
        let report = &outcome.report;
        assert_eq!(report.topic, TOPIC_DISK);
        assert!(
            outcome.extended_fact.is_none(),
            "非 process 题不应产出扩展事实"
        );
        // 报告落盘：盘满时中心可能收不到帧，运维 SSH 上来还能读到它。
        assert_eq!(outcome.path, report_path(&state_dir, TOPIC_DISK));
        let text = std::fs::read_to_string(&outcome.path).expect("report file");
        let value: serde_json::Value = serde_json::from_str(&text).expect("valid json");
        assert_eq!(value["command"], "investigate");
        assert_eq!(value["topic"], TOPIC_DISK);
        assert_eq!(value["report_schema"], "wist.investigation.disk/v1");
        assert!(value["findings"].as_array().is_some_and(|f| !f.is_empty()));

        let _ = std::fs::remove_dir_all(&state_dir);
    }

    /// 网关发起的 `process` 题：证据型（不做安全判定）+ 产出通过契约校验的扩展事实草稿。
    #[tokio::test]
    async fn the_process_topic_is_evidence_only_and_returns_a_valid_extended_fact() {
        let request =
            InvestigateRequest::for_topic(TOPIC_PROCESS).expect("process topic registered");
        let InvestigationExecution {
            report,
            extended_fact,
        } = execute_with_extended_fact(&request, None, None)
            .await
            .expect("process investigation ran");
        assert_eq!(report.topic, TOPIC_PROCESS);
        assert!(!report.judged(), "process 只出证据，不做安全判定");
        assert!(
            report
                .findings
                .iter()
                .all(|finding| finding.id.starts_with("process.")),
            "finding id 必须落在 process. 前缀内"
        );
        let draft = extended_fact.expect("process 题必须产出扩展事实草稿");
        let fact = draft.into_fact("cmd-process-1");
        fact.validate().expect("扩展事实必须通过契约校验");
        let violations = crate::investigate_safety::scan(&report.to_json());
        assert!(violations.is_empty(), "报告违反脱敏策略：{violations:?}");
        assert!(
            capabilities()
                .surfaces
                .iter()
                .any(|topic| topic == TOPIC_PROCESS),
            "process 在所有平台都可上报"
        );
    }

    /// `run_for_command` 必须保留 `process` 题的扩展事实草稿，并把策略干净的完整报告落盘。
    #[tokio::test]
    async fn run_for_command_keeps_the_process_extended_fact_and_stores_a_policy_clean_report() {
        let suffix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let state_dir = std::env::temp_dir().join(format!("wist-agentd-process-{suffix}"));
        std::fs::create_dir_all(&state_dir).expect("state dir");

        let config = AgentConfig::new(
            crate::config::agent_config::AgentSection::default(),
            crate::config::agent_config::ControlPlaneSection::default(),
            crate::config::agent_config::PathsSection {
                state_dir: state_dir.display().to_string(),
                ..crate::config::agent_config::PathsSection::default()
            },
            crate::config::agent_config::ExecutionSection::default(),
        );
        let request =
            InvestigateRequest::for_topic(TOPIC_PROCESS).expect("process topic registered");

        let outcome = run_for_command(&config, &request, None)
            .await
            .expect("process investigation ran");
        assert_eq!(outcome.report.topic, TOPIC_PROCESS);
        assert_eq!(outcome.path, report_path(&state_dir, TOPIC_PROCESS));
        assert!(
            outcome.extended_fact.is_some(),
            "run_for_command 必须把扩展事实草稿交回 daemon"
        );

        let text = std::fs::read_to_string(&outcome.path).expect("report file");
        let value: serde_json::Value = serde_json::from_str(&text).expect("valid json");
        assert_eq!(value["topic"], TOPIC_PROCESS);
        assert_eq!(value["report_schema"], "wist.investigation.process/v1");
        assert_eq!(value["judged"], serde_json::json!(false));
        let violations = crate::investigate_safety::scan(&value);
        assert!(
            violations.is_empty(),
            "落盘报告违反脱敏策略：{violations:?}"
        );
        let fact = outcome
            .extended_fact
            .expect("extended fact")
            .into_fact("cmd-process-1");
        fact.validate().expect("扩展事实必须通过契约校验");

        let _ = std::fs::remove_dir_all(&state_dir);
    }

    /// 网关发起的 `diagnose` 题：
    /// - 报告必须过脱敏策略（题目已登记、finding id 落在 `diagnose.` 前缀内）；
    /// - 「拿不到配置目录」必须**如实出现**，而不是静默少两项；
    /// - 有 FAIL 才能把页面切成故障，所以 `judged` 必须是 true。
    #[tokio::test]
    async fn the_diagnose_topic_is_policy_clean_and_admits_what_it_skipped() {
        let suffix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let state_dir = std::env::temp_dir().join(format!("wist-agentd-diagnose-{suffix}"));
        std::fs::create_dir_all(&state_dir).expect("state dir");

        let config = AgentConfig::new(
            crate::config::agent_config::AgentSection::default(),
            crate::config::agent_config::ControlPlaneSection::default(),
            crate::config::agent_config::PathsSection {
                state_dir: state_dir.display().to_string(),
                ..crate::config::agent_config::PathsSection::default()
            },
            crate::config::agent_config::ExecutionSection::default(),
        );
        let request = InvestigateRequest {
            topic: TOPIC_DIAGNOSE.to_string(),
            max_seconds: 4,
            ..InvestigateRequest::default()
        };

        let report = execute(&request, Some(&config), None)
            .await
            .expect("diagnose investigation ran");
        assert_eq!(report.topic, TOPIC_DIAGNOSE);
        assert_eq!(report.report_schema(), "wist.investigation.diagnose/v1");
        assert!(!report.findings.is_empty(), "至少要有一节");
        assert!(
            report
                .findings
                .iter()
                .all(|finding| finding.id.starts_with("diagnose.")),
            "finding id 必须落在脱敏策略允许的前缀下"
        );
        assert!(
            report
                .findings
                .iter()
                .any(|finding| finding.id == "diagnose.service"),
            "拿不到配置目录时也要报「服务定义未检查」，不能静默消失"
        );

        let value = report.to_json();
        let violations = crate::investigate_safety::scan(&value);
        assert!(violations.is_empty(), "报告违反脱敏策略：{violations:?}");
        assert_eq!(value["judged"], serde_json::json!(true));
        assert_eq!(value["report_schema"], "wist.investigation.diagnose/v1");

        let _ = std::fs::remove_dir_all(&state_dir);
    }
}

#[cfg(all(windows, test))]
mod windows_topic_gate_tests {
    use super::*;

    /// Windows 上三题必须出现在能力表里且 `topic_supported_here` 为真
    /// （对应范围文档 §7.5：三题已补齐 Windows 版）。
    #[test]
    fn windows_advertises_accounts_exposure_logins() {
        let surfaces = capabilities().surfaces;
        for topic in [TOPIC_ACCOUNTS, TOPIC_EXPOSURE, TOPIC_LOGINS] {
            assert!(
                surfaces.iter().any(|surface| surface == topic),
                "能力表缺 {topic}: {surfaces:?}"
            );
            assert!(topic_supported_here(topic), "{topic} 应在本平台受支持");
        }
    }
}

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
/// 历史题面 id：会话面（已迁出调查并并入 discovery 的 `session` 方向，不再可执行）。
pub const TOPIC_SESSIONS: &str = "sessions";
/// 历史题面 id：软件清单（已迁出调查并并入 discovery 的 `package` 方向，不再可执行）。
pub const TOPIC_PACKAGES: &str = "packages";
/// 暴露面：谁在听、绑在哪（**只出证据，不做安全判定**）。
pub const TOPIC_EXPOSURE: &str = "exposure";
/// 遥测健康：配好的安全日志源还活着吗（“我们瞎了多久”）。
pub const TOPIC_TELEMETRY: &str = "telemetry-health";
/// 登录历史：成功登录、失败登录、每个账号的最后登录与当前会话（Linux）。
pub const TOPIC_LOGINS: &str = "logins";
/// 弱口令：用随独立弱口令字典库下发的弱口令字典核对本机账号口令（Linux；只在本机比对）。
pub const TOPIC_WEAK_PASSWORDS: &str = "weak-passwords";
/// 历史题面 id：自检（已迁出自检通道 `command_kind=diagnose`，不再可执行）。
pub const TOPIC_DIAGNOSE: &str = "diagnose";
/// 历史题面 id：进程事实（已迁出事实抽取通道 `command_kind=extract_fact`，不再可执行）。
pub const TOPIC_PROCESS: &str = wist_contracts::extended_fact::TOPIC_PROCESS;
/// 历史题面 id：限时流量观测（已迁出限时观测通道 `command_kind=watch_flow`，不再可执行）。
pub const TOPIC_FLOW_WATCH: &str = "flow-watch";

/// 调查题面词表：直接引用 `wist-contracts` 注册表（不再手写第二份）。
/// 迁出题面（`diagnose` / `process` / `flow-watch`）与并入 discovery 的
/// `sessions` / `packages` 均不在词表里，也不可执行。
pub const TOPICS: &[&str] = wist_contracts::investigation::INVESTIGATION_TOPIC_IDS;

/// 已退场的旧题面对应的新入口提示（参数拒绝时指路）。
pub fn retired_topic_hint(topic: &str) -> Option<&'static str> {
    match topic {
        TOPIC_SESSIONS | TOPIC_PACKAGES => {
            Some("已并入发现/主机清单（discovery 的 session / package 方向），不再经调查通道")
        }
        TOPIC_DIAGNOSE => Some("请改用自检通道 command_kind=diagnose"),
        TOPIC_PROCESS => Some("请改用事实抽取通道 command_kind=extract_fact"),
        TOPIC_FLOW_WATCH => Some("请改用限时观测通道 command_kind=watch_flow"),
        _ => None,
    }
}

/// 只出证据、不做安全判定的题：`verdict` 必须说“N 项证据”，不能说“全部正常”。
///
/// 名单显式维护：漏登记一道这类题，报告就会把“我只是列了几行事实”说成“全正常”——
/// 而那正好是安全类报告最不能给的那句话。
pub const EVIDENCE_ONLY_TOPICS: &[&str] = &[TOPIC_EXPOSURE];

/// 网关下发的一次性命令 `kind`（词表的家在 `wist_api::status::command_kind`）。
///
/// 与采集预检（`refresh_facts` + `params.scope=paths`）不同，这是一条**独立 kind**：旧 agentd 会
/// 如实回 `unsupported`，正好等于「这台机器还没升级，调查做不了」—— 调查本来就不该在旧版本上
/// 假装成功。这里只做别名，**不再写一份字面量**（两处字面量迟早会漂）。
pub const COMMAND_KIND: &str = wist_api::status::command_kind::INVESTIGATE;

/// 列前多少条（文件 / 目录）。默认 10，上限 50：再多就不是「一眼看出谁大」而是让人自己 `du`。
pub const DEFAULT_TOP: usize = wist_contracts::investigation::INVESTIGATION_DEFAULT_TOP as usize;
pub const MAX_TOP: usize = wist_contracts::investigation::INVESTIGATION_MAX_TOP as usize;

/// 扫描深度上限（相对扫描根）。默认 16 层：`/var/lib/docker/overlay2/<id>/diff/...` 能数到。
pub const DEFAULT_DEPTH: usize =
    wist_contracts::investigation::INVESTIGATION_DEFAULT_DEPTH as usize;
pub const MAX_DEPTH: usize = wist_contracts::investigation::INVESTIGATION_MAX_DEPTH as usize;

/// `logins` 等清单类题目的每节条数：默认 50，上限 200。
pub const DEFAULT_LIMIT: usize =
    wist_contracts::investigation::INVESTIGATION_DEFAULT_LIMIT as usize;
pub const MAX_LIMIT: usize = wist_contracts::investigation::INVESTIGATION_MAX_LIMIT as usize;

/// 单次扫描的时长上限（秒）。默认 120s、上限 300s（边界真源在 contracts）。
pub const DEFAULT_MAX_SCAN_SECONDS: u64 =
    wist_contracts::investigation::INVESTIGATION_DEFAULT_MAX_SECONDS;
pub const MAX_SCAN_SECONDS: u64 = wist_contracts::investigation::INVESTIGATION_MAX_SECONDS;

/// 扫描条目上限（个）：挡住「几百万小文件」把时间吃掉的情况。
///
/// 这个值**不能小**：以前钉在 200k，结果 5.9s 就撞上限，`--max-seconds` 再大也无效
/// （现场那台 macOS 的 `/Users` 就是 200 万条，永远扫不到 `devspace`）。
/// 内存靠 [`crate::investigate_disk`] 的目录 arena + 目录数封顶来控制（每目录 ~100B），
/// 而不是靠把条目数钉死。
pub const SCAN_ENTRY_LIMIT: u64 = 3_000_000;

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
    /// 暴露面灯塔取件号（仅 `exposure`）：由中心登记后随命令下发。
    pub probe: Option<crate::investigate_reachability::ProbeTask>,
}

/// 调查的扫描路径是否绝对：Unix 的 `/...` 与 Windows 的 `C:\...`/UNC 都算。
///
/// Unix 测试/调用方仍可能传 `/var`（Windows 上是当前盘根路径），保留 `/` 开头兼容；
/// Windows 盘符路径由 `Path::is_absolute` 判定。
pub(crate) fn is_absolute_path_text(text: &str) -> bool {
    text.starts_with('/') || Path::new(text).is_absolute()
}

impl Default for InvestigateRequest {
    fn default() -> Self {
        Self {
            topic: TOPIC_DISK.to_string(),
            path: None,
            top: DEFAULT_TOP,
            min_size: 0,
            depth: DEFAULT_DEPTH,
            max_seconds: DEFAULT_MAX_SCAN_SECONDS,
            since: None,
            limit: DEFAULT_LIMIT,
            source: None,
            probe: None,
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
            let hint = retired_topic_hint(topic)
                .map(|hint| format!("；{hint}"))
                .unwrap_or_default();
            return Err(format!(
                "unknown investigation topic `{topic}` (supported: {}){hint}",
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
            if is_absolute_path_text(path) {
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
            request.source =
                Some(wist_contracts::investigation::normalize_investigation_source(source)?);
        }
        let probe_id = object
            .get("probe_id")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty());
        let probe_token = object
            .get("probe_token")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty());
        let has_lighthouses = object
            .get("lighthouses")
            .is_some_and(|value| !value.is_null());
        if probe_id.is_some() || probe_token.is_some() || has_lighthouses {
            if request.topic != TOPIC_EXPOSURE {
                return Err("probe_id/probe_token/lighthouses 只适用于 exposure 调查".to_string());
            }
            let probe_token = probe_token.ok_or_else(|| {
                "probe_token 必填（与 lighthouses 或 probe_id 一起出现）".to_string()
            })?;
            if probe_token.len() > 512 {
                return Err("probe_token 过长（上限 512 字节）".to_string());
            }
            let mut lighthouses = Vec::new();
            match object.get("lighthouses") {
                None | Some(serde_json::Value::Null) => {}
                Some(serde_json::Value::Array(items)) => {
                    if items.is_empty() {
                        return Err("lighthouses 不能为空数组".to_string());
                    }
                    for item in items {
                        lighthouses.push(parse_probe_lighthouse(item)?);
                    }
                }
                Some(_) => return Err("lighthouses 必须是数组".to_string()),
            }
            if lighthouses.is_empty() {
                // 旧单灯塔形态：`probe_id` + `probe_token`；地址/信任锚回落配置 `[light]`。
                let probe_id = probe_id.ok_or_else(|| {
                    "probe_id 与 probe_token 必须成对出现（或给 lighthouses）".to_string()
                })?;
                if probe_id.len() > 512 {
                    return Err("probe_id 过长（上限 512 字节）".to_string());
                }
                lighthouses.push(crate::investigate_reachability::ProbeLighthouse {
                    lighthouse_id: String::new(),
                    vantage_id: String::new(),
                    kind: String::new(),
                    network: None,
                    endpoint: String::new(),
                    probe_id: probe_id.to_string(),
                    ca_pem: None,
                });
            }
            let network_exposure_level = object
                .get("network_exposure_level")
                .and_then(serde_json::Value::as_u64)
                .and_then(|value| u8::try_from(value).ok())
                .filter(|level| *level <= 4);
            request.probe = Some(crate::investigate_reachability::ProbeTask {
                probe_token: probe_token.to_string(),
                lighthouses,
                network_exposure_level,
            });
        }
        request.normalize();
        Ok(request)
    }
}

/// 解析中心/网关下发的 `lighthouses[]` 单项（与 center/gateway 同口径；多餘字段忽略）。
fn parse_probe_lighthouse(
    value: &serde_json::Value,
) -> Result<crate::investigate_reachability::ProbeLighthouse, String> {
    use crate::investigate_reachability::ProbeLighthouse;
    let Some(object) = value.as_object() else {
        return Err("lighthouses[] 必须是对象".to_string());
    };
    let bounded = |key: &str, label: &str, max: usize| -> Result<String, String> {
        let raw = object
            .get(key)
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .unwrap_or_default();
        if raw.is_empty() || raw.len() > max {
            return Err(format!("{label} 必须是非空字符串（上限 {max} 字节）"));
        }
        Ok(raw.to_string())
    };
    let lighthouse_id = bounded("lighthouse_id", "lighthouses[].lighthouse_id", 128)?;
    let vantage_id = bounded("vantage_id", "lighthouses[].vantage_id", 128)?;
    let probe_id = bounded("probe_id", "lighthouses[].probe_id", 512)?;
    let kind = bounded("kind", "lighthouses[].kind", 32)?;
    if kind != "internet" && kind != "internal" {
        return Err("lighthouses[].kind 只能是 internet 或 internal".to_string());
    }
    let endpoint = bounded("endpoint", "lighthouses[].endpoint", 512)?;
    if !(endpoint.starts_with("https://") || endpoint.starts_with("http://")) {
        return Err("lighthouses[].endpoint 必须以 http:// 或 https:// 开头".to_string());
    }
    let ca_pem = match object.get("ca_pem") {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(pem)) => {
            if pem.len() > 32 * 1024 {
                return Err("lighthouses[].ca_pem 过长".to_string());
            }
            Some(pem.clone())
        }
        Some(_) => return Err("lighthouses[].ca_pem 必须是字符串".to_string()),
    };
    let network = match object.get("network") {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(raw)) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err("lighthouses[].network 不能为空字符串".to_string());
            }
            if trimmed.len() > 128 || !valid_cidr(trimmed) {
                return Err("lighthouses[].network 必须是合法 CIDR（如 10.0.0.0/24）".to_string());
            }
            Some(trimmed.to_string())
        }
        Some(_) => return Err("lighthouses[].network 必须是字符串".to_string()),
    };
    Ok(ProbeLighthouse {
        lighthouse_id,
        vantage_id,
        kind,
        network,
        endpoint,
        probe_id,
        ca_pem,
    })
}

fn valid_cidr(value: &str) -> bool {
    if value.chars().any(char::is_whitespace) {
        return false;
    }
    let Some((addr, prefix)) = value.split_once('/') else {
        return false;
    };
    let Ok(ip) = addr.parse::<std::net::IpAddr>() else {
        return false;
    };
    let Ok(prefix) = prefix.parse::<u8>() else {
        return false;
    };
    let max = match ip {
        std::net::IpAddr::V4(_) => 32,
        std::net::IpAddr::V6(_) => 128,
    };
    prefix <= max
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
    /// 证据备注的英文版（可选；中文 `note` 保持不变，供旧消费方/默认中文展示）。
    pub note_en: Option<String>,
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
            note_en: None,
            source: None,
            mtime: None,
            ctime: None,
        }
    }

    /// 附上英文备注（可选，仅双语报告用）。
    pub fn note_en(mut self, note: impl Into<String>) -> Self {
        self.note_en = Some(investigate_safety::sanitize_owned(note.into()));
        self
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
    /// 英文版标题/正文/提示（可选；`None` 时英文页面回退中文）。
    pub title_en: Option<String>,
    pub detail_en: Option<String>,
    pub hint: Option<String>,
    pub hint_en: Option<String>,
    pub rows: Vec<Row>,
    /// 这一节的覆盖三态。读不到的数据**不能**表现为“没有”（见 [`Status::Unknown`]）。
    pub coverage: Coverage,
    /// 这一节的能力边界（人话）。报告级 `limits` 是各节并集，去重保序。
    pub limits: Vec<String>,
    /// 与 `limits` 一一对应的英文版；长度不一致时英文报告回退中文 `limits`。
    pub limits_en: Vec<String>,
    /// 威胁等级（由网关声明的网络暴露等级映射）：`high` / `medium` / `low` / `none` / `unknown`。
    /// 仅暴露面网络节（`exposure.reachability`）有值；不是实测危险判定。
    pub threat_level: Option<String>,
    /// 网关声明的网络暴露等级（0 互联网 / 1 办公网 / 2 开发网 / 3 生产网 / 4 机密网）；未配置 = None。
    pub network_exposure_level: Option<u8>,
    /// 仅 `exposure` 的 `exposure.listeners` 节用：从**完整扫描集合**算出的可测监听端口
    /// （TCP IPv4、非 loopback、去重），不受 `rows` 展示截断（`top`）影响；
    /// 不参与报告 JSON，只供灯塔探测通道把“发现的端口”提交给灯塔。
    pub discovered_ports: Vec<u16>,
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
            title_en: None,
            detail_en: None,
            hint: None,
            hint_en: None,
            rows: Vec::new(),
            coverage: Coverage::default(),
            limits: Vec::new(),
            limits_en: Vec::new(),
            threat_level: None,
            network_exposure_level: None,
            discovered_ports: Vec::new(),
        }
    }

    /// 附上本次暴露面调查发现到的可测端口（不序列化，仅内部传给灯塔探测通道）。
    pub fn with_discovered_ports(mut self, ports: Vec<u16>) -> Self {
        self.discovered_ports = ports;
        self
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

    /// 英文版标题 / 正文 / 提示（可选；双语报告用）。
    pub fn title_en(mut self, title: impl Into<String>) -> Self {
        self.title_en = Some(investigate_safety::sanitize_owned(title.into()));
        self
    }

    pub fn detail_en(mut self, detail: impl Into<String>) -> Self {
        self.detail_en = Some(investigate_safety::sanitize_owned(detail.into()));
        self
    }

    pub fn hint_en(mut self, hint: impl Into<String>) -> Self {
        self.hint_en = Some(investigate_safety::sanitize_owned(hint.into()));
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

    /// 加一条能力边界，同时给出英文版（`limits` 与 `limits_en` 一一对应）。
    pub fn limit_en(mut self, zh: impl Into<String>, en: impl Into<String>) -> Self {
        self.limits.push(zh.into());
        self.limits_en.push(en.into());
        self
    }
}

/// 报告文档视图：把「章节 + 判定模式 + 头字段」从调查题目里解耦。
///
/// 调查（[`Report`]）、自检、限时观测共用 Finding/Verdict/序列化/体积退化逻辑，
/// 但头字段与 `judged` 规则不同：迁出通道不该借用旧调查 `topic` 来冒充
/// `judged` 语义。
#[derive(Debug, Clone)]
pub(crate) struct ReportDoc<'a> {
    /// 线上报告的命令名：`investigate` / `diagnose` / `watch_flow`。
    pub(crate) command: &'a str,
    /// 只有调查通道才有 `topic`；迁出通道为 `None`（JSON 里也不出现该字段）。
    pub(crate) topic: Option<&'a str>,
    pub(crate) report_schema: String,
    pub(crate) observed_at: &'a str,
    pub(crate) findings: &'a [Finding],
    pub(crate) judged: bool,
    /// 证据型报告 `verdict` 括号里的说明（含括号）。
    pub(crate) unjudged_note: &'a str,
}

impl<'a> ReportDoc<'a> {
    pub(crate) fn counts(&self) -> (usize, usize, usize, usize) {
        let count = |status: Status| self.findings.iter().filter(|f| f.status == status).count();
        (
            count(Status::Ok),
            count(Status::Warn),
            count(Status::Fail),
            count(Status::Unknown),
        )
    }

    /// 各节能力边界的并集（去重保序）。
    pub(crate) fn limits(&self) -> Vec<String> {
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

    /// 与 [`Self::limits`] 一一对应的英文并集；任一 finding 缺少英文配对时返回 `None`
    /// （宁可让英文页面回退中文，也不输出中英混排的半份边界）。
    pub(crate) fn limits_en(&self) -> Option<Vec<String>> {
        let mut out: Vec<String> = Vec::new();
        for finding in self.findings {
            if finding.limits.is_empty() {
                continue;
            }
            if finding.limits_en.len() != finding.limits.len() {
                return None;
            }
            for limit in &finding.limits_en {
                if !out.iter().any(|existing| existing == limit) {
                    out.push(limit.clone());
                }
            }
        }
        Some(out)
    }

    /// 报告总状态。优先级：失败 > 警告 > 无法判定 > 正常。
    pub(crate) fn overall(&self) -> Status {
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

    pub(crate) fn verdict(&self) -> String {
        let (ok, warn, fail, unknown) = self.counts();
        if !self.judged {
            // 证据型报告也要把 warn/fail/unknown 说出来：不说，读者就只会看到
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
            verdict.push_str(self.unjudged_note);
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

    /// 报告总状态的人话英文版（与 [`Self::verdict`] 同口径；不判定的题同样直说）。
    pub(crate) fn verdict_en(&self) -> String {
        let (ok, warn, fail, unknown) = self.counts();
        if !self.judged {
            let total = self.findings.len();
            let item_word = if total == 1 { "item" } else { "items" };
            let mut verdict = format!("{total} {item_word} of evidence");
            let mut extra: Vec<String> = Vec::new();
            if warn > 0 {
                let unit = if warn == 1 { "warning" } else { "warnings" };
                extra.push(format!("{warn} {unit}"));
            }
            if fail > 0 {
                let unit = if fail == 1 { "failure" } else { "failures" };
                extra.push(format!("{fail} {unit}"));
            }
            if unknown > 0 {
                extra.push(format!("{unknown} undetermined"));
            }
            if !extra.is_empty() {
                let _ = write!(verdict, ", including {}", extra.join(" / "));
            }
            verdict.push_str(" (no security judgment)");
            return verdict;
        }
        if fail == 0 && warn == 0 && unknown == 0 {
            let item_word = if ok == 1 { "item" } else { "items" };
            return format!("All normal ({ok} {item_word})");
        }
        let mut verdict = format!("{ok} normal / {warn} warnings / {fail} failed");
        if unknown > 0 {
            let _ = write!(verdict, " / {unknown} undetermined");
        }
        if let Some(first) = self.findings.iter().find(|f| f.status == Status::Fail) {
            let _ = write!(verdict, "; primary issue: {}", first.title);
        }
        verdict
    }

    /// 机器可读形态（落盘报告与 `--json` 同一份）。
    pub(crate) fn to_json(&self) -> serde_json::Value {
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
                                if let Some(note_en) = row.note_en.as_deref() {
                                    object.insert(
                                        "note_en".to_string(),
                                        serde_json::Value::String(note_en.to_string()),
                                    );
                                }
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
                if let Some(object) = value.as_object_mut() {
                    if let Some(title_en) = finding.title_en.as_deref() {
                        object.insert(
                            "title_en".to_string(),
                            serde_json::Value::String(title_en.to_string()),
                        );
                    }
                    if let Some(detail_en) = finding.detail_en.as_deref() {
                        object.insert(
                            "detail_en".to_string(),
                            serde_json::Value::String(detail_en.to_string()),
                        );
                    }
                    if let Some(hint_en) = finding.hint_en.as_deref() {
                        object.insert(
                            "hint_en".to_string(),
                            serde_json::Value::String(hint_en.to_string()),
                        );
                    }
                    if let Some(threat_level) = finding.threat_level.as_deref() {
                        object.insert(
                            "threat_level".to_string(),
                            serde_json::Value::String(threat_level.to_string()),
                        );
                    }
                    if let Some(level) = finding.network_exposure_level {
                        object.insert(
                            "network_exposure_level".to_string(),
                            serde_json::json!(level),
                        );
                    }
                }
                value
            })
            .collect();
        let mut value = serde_json::json!({
            "command": self.command,
            "report_schema": self.report_schema,
            "version": env!("CARGO_PKG_VERSION"),
            "observed_at": self.observed_at,
            // 与采集流拼时间线用的锚点：见 `boot_id` / `boot_time_rfc3339`。
            "boot_id": boot_id(),
            "boot_time": boot_time_rfc3339(),
            // 有没有做安全判定：`false` 时前端不能说“正常”。
            "judged": self.judged,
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
        if let Some(object) = value.as_object_mut() {
            if let Some(topic) = self.topic {
                object.insert(
                    "topic".to_string(),
                    serde_json::Value::String(topic.to_string()),
                );
                object.insert(
                    "verdict_en".to_string(),
                    serde_json::Value::String(self.verdict_en()),
                );
            }
            // 边界只在有的时候出现（老报告形状不变）：它是“这份东西不能当结论”的依据。
            let limits = self.limits();
            if !limits.is_empty() {
                object.insert("limits".to_string(), serde_json::json!(limits));
                if let Some(limits_en) = self.limits_en() {
                    object.insert("limits_en".to_string(), serde_json::json!(limits_en));
                }
            }
        }
        // 兜底：即使某个题漏了在构造处脱敏，出口这一层也不会把凭据带出去
        // （策略与规则见 `investigate_safety` / `investigation/redaction-policy.toml`）。
        investigate_safety::sanitize_value(&mut value);
        value
    }

    /// 数据面回传用的正文（` IVSREP: ` 帧的 body）。
    ///
    /// 与 `to_json` 的差别只有两处，都是为了**关联与体积**：
    /// * 带 `command_id` —— 报告走数据面、ack 走控制面，两者靠它 join；
    /// * 超 [`MAX_UPLINK_BODY_BYTES`] 时**逐级退化**（去 `rows` → 去 `hint` + 截 `detail`），
    ///   宁可只给结论，也不发半条 JSON（`len` 分帧下凑不齐长度的尾巴会被接收端丢弃）。
    pub(crate) fn to_uplink_body(&self, command_id: &str) -> Vec<u8> {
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
                    finding.remove("hint_en");
                    for key in ["detail", "detail_en"] {
                        if let Some(detail) = finding.get(key).and_then(|d| d.as_str()) {
                            finding.insert(
                                key.to_string(),
                                serde_json::Value::String(truncate_chars(detail.to_string(), 240)),
                            );
                        }
                    }
                }
            }
        }
        serde_json::to_vec(&value).unwrap_or_default()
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
    fn doc(&self) -> ReportDoc<'_> {
        ReportDoc {
            command: "investigate",
            topic: Some(&self.topic),
            report_schema: self.report_schema(),
            observed_at: &self.observed_at,
            findings: &self.findings,
            judged: self.judged(),
            unjudged_note: "（本调查不做安全判定）",
        }
    }

    fn counts(&self) -> (usize, usize, usize, usize) {
        self.doc().counts()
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
        self.doc().limits()
    }

    /// 报告总状态。优先级：失败 > 警告 > 无法判定 > 正常。
    pub fn overall(&self) -> Status {
        self.doc().overall()
    }

    /// 有 FAIL → 1；其余 0（与 `diagnose` 同一口径，脚本可直接当门禁）。
    ///
    /// `unknown` **不让退出码变非零**：缺权限不该把 CI 变红；它只影响 verdict 与页面展示。
    pub fn exit_code(&self) -> i32 {
        i32::from(self.counts().2 > 0)
    }

    pub fn verdict(&self) -> String {
        self.doc().verdict()
    }

    /// 一段话摘要（回传网关的 `AgentCommandAck.detail` 用它）。
    ///
    /// 为什么不是整份报告：ack 的 `detail` 是一条状态上报里的短文本，塞不进一张表；完整报告
    /// 落到 `state/investigations/<topic>.json`，这里只给「结论 + 最要紧的几条证据」。
    pub fn summary(&self) -> String {
        let mut out = format!("{} 调查：{}", self.topic, self.verdict());
        for finding in &self.findings {
            if finding.status != Status::Ok {
                let detail = finding.detail.replace(['\n', '\r'], " ");
                let _ = write!(out, "；{}（{}）", finding.title, detail);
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
            let _ = writeln!(out, "{tag} {title}");
            for line in finding.detail.lines() {
                let _ = writeln!(out, "       {line}");
            }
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

    /// 机器可读形态（落盘报告与 `--json` 同一份）。
    pub fn to_json(&self) -> serde_json::Value {
        self.doc().to_json()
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
        self.doc().to_uplink_body(command_id)
    }

    /// 单行 JSON（`--json` 用；与 `diagnose --json` 同样紧凑可控）。
    pub fn render_json(&self) -> String {
        self.to_json().to_string()
    }
}

const BOLD: &str = "1";
const CYAN: &str = "36";
const RESET: &str = "\x1b[0m";

/// 守护进程收尾回传用的完整产出：报告 + 落盘路径 + （可选）暴露面扩展事实草稿。
pub(crate) struct InvestigationOutcome {
    pub report: Report,
    pub path: PathBuf,
    pub extended_fact: Option<crate::exposure_extended_fact::ExposureExtendedFactDraft>,
}

/// 跑一次调查（**不含 IO 输出**）。CLI 与一次性命令都从这里进。
pub async fn execute(
    request: &InvestigateRequest,
    config: Option<&AgentConfig>,
) -> Result<Report, String> {
    execute_with_extended_fact(request, config)
        .await
        .map(|(report, _)| report)
}

/// 与 [`execute`] 同一次执行，额外返回暴露面扩展事实草稿（非 `exposure` 题为 `None`）。
pub(crate) async fn execute_with_extended_fact(
    request: &InvestigateRequest,
    config: Option<&AgentConfig>,
) -> Result<
    (
        Report,
        Option<crate::exposure_extended_fact::ExposureExtendedFactDraft>,
    ),
    String,
> {
    let mut request = request.clone();
    request.normalize();
    let topic = request.topic.clone();
    let probe = request.probe.clone();
    let config_for_task = config.cloned();
    let config_for_claim = config.cloned();
    // `weak-passwords` 启动时向网关查最新字典（异步，必须在进 blocking 池之前）。
    let weak_password_dictionary = if topic == TOPIC_WEAK_PASSWORDS {
        Some(crate::control::weak_password_dictionary::resolve(config_for_task.as_ref()).await)
    } else {
        None
    };
    // 扫描是**同步阻塞**的（目录遍历 + stat），而守护进程跑在同一套 tokio 运行时上：
    // 留在 async 线程里会把 3s 心跳/上报一起拖住。丢到 blocking 池，tick 照常走。
    let topic_for_task = topic.clone();
    let (mut findings, exposure_listeners) = tokio::task::spawn_blocking(move || {
        let outcome: Result<
            (
                Vec<Finding>,
                Vec<wist_contracts::extended_fact::ExposureListenerFact>,
            ),
            String,
        > = match topic_for_task.as_str() {
            TOPIC_DISK => crate::investigate_disk::investigate(&request, config_for_task.as_ref())
                .map(|findings| (findings, Vec::new())),
            TOPIC_LOAD => crate::investigate_load::investigate(&request, config_for_task.as_ref())
                .map(|findings| (findings, Vec::new())),
            TOPIC_ACCOUNTS => {
                #[cfg(windows)]
                {
                    crate::investigate_accounts_windows::investigate(
                        &request,
                        config_for_task.as_ref(),
                    )
                    .map(|findings| (findings, Vec::new()))
                }
                #[cfg(not(windows))]
                {
                    crate::investigate_accounts::investigate(&request, config_for_task.as_ref())
                        .map(|findings| (findings, Vec::new()))
                }
            }
            TOPIC_PERSISTENCE => {
                #[cfg(windows)]
                {
                    crate::investigate_persistence_windows::investigate(
                        &request,
                        config_for_task.as_ref(),
                    )
                    .map(|findings| (findings, Vec::new()))
                }
                #[cfg(not(windows))]
                {
                    crate::investigate_persistence::investigate(&request, config_for_task.as_ref())
                        .map(|findings| (findings, Vec::new()))
                }
            }
            TOPIC_EXPOSURE => {
                #[cfg(windows)]
                {
                    crate::investigate_exposure_windows::investigate(
                        &request,
                        config_for_task.as_ref(),
                    )
                    .map(|scan| (scan.findings, scan.listeners))
                }
                #[cfg(target_os = "macos")]
                {
                    crate::investigate_exposure_macos::investigate(
                        &request,
                        config_for_task.as_ref(),
                    )
                    .map(|scan| (scan.findings, scan.listeners))
                }
                #[cfg(not(any(windows, target_os = "macos")))]
                {
                    crate::investigate_exposure::investigate(&request, config_for_task.as_ref())
                        .map(|scan| (scan.findings, scan.listeners))
                }
            }
            TOPIC_TELEMETRY => {
                crate::investigate_telemetry::investigate(&request, config_for_task.as_ref())
                    .map(|findings| (findings, Vec::new()))
            }
            TOPIC_LOGINS => {
                #[cfg(windows)]
                {
                    crate::investigate_logins_windows::investigate(
                        &request,
                        config_for_task.as_ref(),
                    )
                    .map(|findings| (findings, Vec::new()))
                }
                #[cfg(not(windows))]
                {
                    crate::investigate_logins::investigate(&request, config_for_task.as_ref())
                        .map(|findings| (findings, Vec::new()))
                }
            }
            TOPIC_WEAK_PASSWORDS => crate::investigate_weak_passwords::investigate(
                &request,
                weak_password_dictionary
                    .unwrap_or_else(|| Err("内部错误：未预取弱口令字典".to_string())),
            )
            .map(|findings| (findings, Vec::new())),
            other => Err(format!("unknown investigation topic `{other}`")),
        };
        outcome
    })
    .await
    .map_err(|err| format!("调查任务执行失败：{err}"))??;
    let network_exposure_level = probe
        .as_ref()
        .and_then(|probe| probe.network_exposure_level);
    let mut reachability_facts = Vec::new();
    let mut reachability_directions = Vec::new();
    let mut external_reachability_facts = Vec::new();
    let mut external_probes = Vec::new();
    let mut external_targets = Vec::new();
    let mut external_claims = Vec::new();
    // `exposure.reachability` 是可选节：只有命令里带了灯塔取件号才执行/上报（D16）。
    // 每台灯塔各自成一节（按 vantage 分栏）；认领失败的那台落成 `unknown`，不影响其它 vantage
    // 与本机调查（D8）。
    if let Some(probe) = probe
        && crate::investigate_reachability::supports_topic(&topic)
    {
        // 灯塔要探测的端口就是本次调查**发现到**的监听端口（完整扫描结果，不受 rows 截断影响）。
        let discovered_ports =
            crate::investigate_reachability::discovered_listener_ports(&findings);
        // 监听扫描是否可用（status=Ok）：读不到/非 root 不完整时不能把“没发现”当成“没有”。
        let listener_scan_ok = findings
            .iter()
            .any(|finding| finding.id == "exposure.listeners" && finding.status == Status::Ok);
        let (reachability_findings, facts, directions, external_facts) =
            crate::investigate_reachability::investigate_with_facts(
                config_for_claim.as_ref(),
                &probe,
                &discovered_ports,
                listener_scan_ok,
            )
            .await;
        findings.extend(reachability_findings);
        reachability_facts = facts;
        reachability_directions = directions;
        external_reachability_facts = external_facts.results;
        external_probes = external_facts.probes;
        external_targets = external_facts.targets;
        external_claims = external_facts.claims;
    }
    let observed_at = now_rfc3339();
    let extended_fact = (topic == TOPIC_EXPOSURE).then(|| {
        crate::exposure_extended_fact::ExposureExtendedFactDraft {
            host: crate::investigate_process::local_host(),
            network_exposure_level,
            threat_level: wist_contracts::extended_fact::network_exposure_threat_level(
                network_exposure_level,
            )
            .to_string(),
            listeners: exposure_listeners,
            reachability: reachability_facts,
            reachability_directions,
            external_reachability: external_reachability_facts,
            external_probes,
            external_targets,
            external_claims,
        }
    });
    Ok((
        Report {
            topic,
            observed_at,
            findings,
        },
        extended_fact,
    ))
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
    let report = execute(&request, config.as_ref())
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
) -> Result<InvestigationOutcome, String> {
    let (report, extended_fact) = execute_with_extended_fact(request, Some(config)).await?;
    let path = report_path(Path::new(&config.paths.state_dir), &report.topic);
    if let Err(err) = crate::fs_async::write_json_atomic_async(&path, &report.to_json()).await {
        log::warn!(
            "event=InvestigationReportStoreFailed path={} detail=\"{err}\"",
            path.display()
        );
    }
    Ok(InvestigationOutcome {
        report,
        path,
        extended_fact,
    })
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
    // accounts / logins：Windows 版走 Win32（NetUserEnum / 安全通道），Linux 版是原有实现；
    // macOS 仍未实现。exposure 已补齐 macOS 版（libproc 逐进程枚举监听 socket）。
    if [TOPIC_ACCOUNTS, TOPIC_LOGINS].contains(&topic) {
        return cfg!(target_os = "linux") || cfg!(target_os = "windows");
    }
    if topic == TOPIC_WEAK_PASSWORDS {
        return cfg!(target_os = "linux");
    }
    if topic == TOPIC_EXPOSURE {
        return cfg!(target_os = "linux")
            || cfg!(target_os = "windows")
            || cfg!(target_os = "macos");
    }
    // persistence 两平台各有实现：Linux 看 systemd/cron，Windows 看注册表/计划任务/服务。
    if topic == TOPIC_PERSISTENCE {
        return cfg!(target_os = "linux") || cfg!(target_os = "windows");
    }
    true
}

#[cfg(unix)]
pub(crate) fn running_as_root() -> bool {
    // SAFETY: `geteuid` 无参数、无副作用，永远成功。
    unsafe { libc::geteuid() == 0 }
}

/// Windows：当前进程是否以**提权令牌**运行（管理员身份运行 / 系统服务）。
///
/// 不能只看用户名或是否属于 Administrators 组：UAC 下普通启动的进程也是
/// Administrators 成员但拿的是受限令牌（读不到受保护资源）。`TokenElevation`
/// 才区分「真正提权」与「只是组员」；LocalSystem 服务同样为提权。
#[cfg(windows)]
pub(crate) fn running_as_root() -> bool {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::Security::{
        GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    // SAFETY: 只查询当前进程令牌的 TokenElevation；句柄在返回前关闭，
    // 缓冲区大小与 TOKEN_ELEVATION 一致。
    unsafe {
        let mut token = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation: TOKEN_ELEVATION = std::mem::zeroed();
        let mut returned: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned,
        );
        CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
    }
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn running_as_root() -> bool {
    false
}

/// 读配置；**读不到不是错误**：磁盘调查不依赖 agentd 配置，只是少一节「agent 自己占多少」。
///
/// 同时像守护进程 / `diagnose` / 升级器那样从 state 注入运行时身份（`agent_id` + 凭据）。
/// 身份从不写进 `agentd.toml`；不注入时 `weak-passwords` 向网关 `:poll` 的请求体
/// `agent_id` 为空，会被 mTLS 证书认证拒成 401（工具与进程口径不一致）。
fn load_optional_config(config_root: &Path) -> Option<AgentConfig> {
    let path = crate::config_runtime::resolve_config_path(config_root);
    let mut config = crate::config_runtime::load_from_path(&path).ok()?;
    let state_dir = PathBuf::from(&config.paths.state_dir);
    let _ = crate::enrollment::restore_runtime_identity(&mut config, &state_dir);
    Some(config)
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

    /// CLI 调查必须先注入 state 里的身份：否则 `weak-passwords` 向网关 `:poll`
    /// 时 `agent_id` 为空，会撞上证书认证的 `certificate_mismatch`（401）。
    #[test]
    fn load_optional_config_restores_runtime_identity_from_state() {
        let suffix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let root = std::env::temp_dir().join(format!("wist-agentd-investigate-cfg-{suffix}"));
        let config_root = root.join("conf");
        let state_dir = root.join("state");
        // `state_dir.display()` on Windows contains backslashes; escape them for TOML.
        let state_dir_toml = state_dir.display().to_string().replace('\\', "\\\\");
        std::fs::create_dir_all(&config_root).expect("config dir");
        std::fs::create_dir_all(&state_dir).expect("state dir");
        std::fs::write(
            config_root.join("agentd.toml"),
            format!(
                "schema_version = \"v1\"\n[paths]\nstate_dir = \"{}\"\n",
                state_dir_toml
            ),
        )
        .expect("write config");
        let runtime = wist_contracts::agent_state::AgentRuntimeState::new(
            "agent-state".to_string(),
            "instance-state".to_string(),
            "0.1.0".to_string(),
            wist_contracts::agent_state::RuntimeMode::Normal,
            "2026-07-27T00:00:00Z".to_string(),
        );
        let runtime_path = crate::state_store::agent_runtime::path_for(&state_dir);
        crate::state_store::agent_runtime::store(&runtime_path, &runtime).expect("store state");

        let config = load_optional_config(&config_root).expect("config");
        assert_eq!(config.agent.agent_id.as_deref(), Some("agent-state"));
        assert_eq!(
            config.agent.instance_name.as_deref(),
            Some("instance-state")
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn exposure_probe_fields_bound_sizes_and_prefer_lighthouses() {
        // 极长 token 超过上限。
        let long_token = "t".repeat(513);
        let raw = serde_json::json!({
            "topic": "exposure",
            "probe_token": long_token,
            "probe_id": "prb_1",
        })
        .to_string();
        let err = InvestigateRequest::from_params(&raw).expect_err("long token");
        assert!(err.contains("512"), "{err}");

        // 极长 ca_pem 超过上限。
        let long_ca = "A".repeat(32 * 1024 + 1);
        let raw = serde_json::json!({
            "topic": "exposure",
            "probe_token": "plt_1",
            "lighthouses": [{
                "lighthouse_id": "internal-X4",
                "vantage_id": "internal-X4",
                "kind": "internal",
                "endpoint": "https://internal.example:19600",
                "probe_id": "prb_1",
                "ca_pem": long_ca,
            }],
        })
        .to_string();
        assert!(InvestigateRequest::from_params(&raw).is_err());

        // 同时给了旧 `probe_id` 与 `lighthouses`：以 lighthouses 为准（不丢新协议）。
        let raw = r#"{"topic":"exposure","probe_token":"plt_1","probe_id":"prb_legacy","lighthouses":[{"lighthouse_id":"internet","vantage_id":"internet","kind":"internet","endpoint":"https://light.example","probe_id":"prb_new"}]}"#;
        let request = InvestigateRequest::from_params(raw).expect("both fields");
        let probe = request.probe.expect("probe task");
        assert_eq!(probe.lighthouses.len(), 1);
        assert_eq!(probe.lighthouses[0].probe_id, "prb_new");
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
    fn exposure_probe_fields_are_parsed_only_for_exposure_and_as_a_pair() {
        // 旧单灯塔形态：`probe_id` + `probe_token`（地址/信任锚回落配置 `[light]`）。
        let request = InvestigateRequest::from_params(
            r#"{"topic":"exposure","probe_id":" prb_1 ","probe_token":" plt_1 "}"#,
        )
        .expect("probe params");
        assert_eq!(request.topic, TOPIC_EXPOSURE);
        let probe = request.probe.expect("probe task");
        assert_eq!(probe.probe_token, "plt_1");
        assert_eq!(probe.lighthouses.len(), 1);
        assert_eq!(probe.lighthouses[0].probe_id, "prb_1");
        assert!(probe.lighthouses[0].endpoint.is_empty());

        let unpaired =
            InvestigateRequest::from_params(r#"{"topic":"exposure","probe_id":"prb_1"}"#)
                .expect_err("probe fields must be paired");
        assert!(unpaired.contains("probe_token"), "{unpaired}");

        let wrong_topic = InvestigateRequest::from_params(
            r#"{"topic":"disk","probe_id":"prb_1","probe_token":"plt_1"}"#,
        )
        .expect_err("probe fields are exposure-only");
        assert!(wrong_topic.contains("exposure"), "{wrong_topic}");

        // 多灯塔形态：共用 `probe_token` + `lighthouses[]`。
        let multi = InvestigateRequest::from_params(
            r#"{"topic":"exposure","probe_token":"plt_1","lighthouses":[{"lighthouse_id":"internal-X4","vantage_id":"internal-X4","kind":"internal","endpoint":"https://internal.example:19600","probe_id":"prb_1","network":"10.168.0.0/24","ca_pem":"PEM"},{"lighthouse_id":"internet","vantage_id":"internet","kind":"internet","endpoint":"https://light.example","probe_id":"prb_2"}]}"#,
        )
        .expect("multi lighthouse params");
        let probe = multi.probe.expect("probe task");
        assert_eq!(probe.probe_token, "plt_1");
        assert_eq!(probe.lighthouses.len(), 2);
        assert_eq!(probe.lighthouses[0].lighthouse_id, "internal-X4");
        assert_eq!(probe.lighthouses[0].kind, "internal");
        assert_eq!(
            probe.lighthouses[0].network.as_deref(),
            Some("10.168.0.0/24")
        );
        assert_eq!(probe.lighthouses[0].ca_pem.as_deref(), Some("PEM"));
        assert_eq!(probe.lighthouses[1].endpoint, "https://light.example");
        assert!(probe.lighthouses[1].network.is_none());

        // 缺 probe_token / 空列表 / 非法 kind / 非 http(s) endpoint → 都得拒。
        for bad in [
            r#"{"topic":"exposure","lighthouses":[{"lighthouse_id":"l","vantage_id":"v","kind":"internal","endpoint":"https://e","probe_id":"p"}]}"#,
            r#"{"topic":"exposure","probe_token":"t","lighthouses":[]}"#,
            r#"{"topic":"exposure","probe_token":"t","lighthouses":[{"lighthouse_id":"l","vantage_id":"v","kind":"weird","endpoint":"https://e","probe_id":"p"}]}"#,
            r#"{"topic":"exposure","probe_token":"t","lighthouses":[{"lighthouse_id":"l","vantage_id":"v","kind":"internal","endpoint":"ftp://e","probe_id":"p"}]}"#,
            r#"{"topic":"exposure","probe_token":"t","lighthouses":[{"lighthouse_id":"l","vantage_id":"v","kind":"internal","endpoint":"https://e","probe_id":"p","network":"bad"}]}"#,
            r#"{"topic":"exposure","probe_token":"t","lighthouses":[{"lighthouse_id":"l","vantage_id":"v","kind":"internal","endpoint":"https://e","probe_id":"p","network":123}]}"#,
        ] {
            assert!(
                InvestigateRequest::from_params(bad).is_err(),
                "must reject {bad}"
            );
        }
    }

    #[test]
    fn network_exposure_level_is_clamped_to_known_levels_and_exposure_only() {
        // 网关声明的网络暴露等级：0..=4 接受；越界/负数/字符串/布尔一律忽略（None）。
        for (raw, expected) in [
            (r#"0"#, Some(0)),
            (r#"1"#, Some(1)),
            (r#"2"#, Some(2)),
            (r#"3"#, Some(3)),
            (r#"4"#, Some(4)),
            (r#"5"#, None),
            (r#"-1"#, None),
            (r#""1""#, None),
            (r#"true"#, None),
            (r#"null"#, None),
            // 非整数 / u8 溢出 / 数组 / 对象 一律忽略，不猜。
            (r#"1.0"#, None),
            (r#"4294967296"#, None),
            (r#"[]"#, None),
            (r#"{}"#, None),
        ] {
            let params = format!(
                r#"{{"topic":"exposure","probe_id":"prb_1","probe_token":"plt_1","network_exposure_level":{raw}}}"#
            );
            let request = InvestigateRequest::from_params(&params).expect("params");
            let probe = request.probe.expect("probe task");
            assert_eq!(
                probe.network_exposure_level, expected,
                "network_exposure_level={raw}"
            );
        }

        // 旧网关不注入该字段：探针任务存在但等级为 None（报告里写 unknown）。
        let legacy = InvestigateRequest::from_params(
            r#"{"topic":"exposure","probe_id":"prb_1","probe_token":"plt_1"}"#,
        )
        .expect("legacy params");
        assert_eq!(
            legacy.probe.expect("probe task").network_exposure_level,
            None
        );

        // 多灯塔形态同样读入等级（之前只测了旧单灯塔形态）。
        let mut multi = InvestigateRequest::from_params(
            r#"{"topic":"exposure","probe_token":"plt_1","network_exposure_level":3,"lighthouses":[{"lighthouse_id":"internal-X4","vantage_id":"internal-X4","kind":"internal","endpoint":"https://internal.example:19600","probe_id":"prb_1"}]}"#,
        )
        .expect("multi lighthouse params");
        assert_eq!(
            multi
                .probe
                .as_ref()
                .expect("probe task")
                .network_exposure_level,
            Some(3)
        );
        // normalize() 只夹数值，不丢探针任务里的等级。
        multi.normalize();
        assert_eq!(
            multi
                .probe
                .as_ref()
                .expect("probe task")
                .network_exposure_level,
            Some(3)
        );

        // 没有探针任务时不会生成 `exposure.reachability`，等级也就不该被读入。
        let request =
            InvestigateRequest::from_params(r#"{"topic":"exposure","network_exposure_level":1}"#)
                .expect("exposure without probe");
        assert!(request.probe.is_none());

        // 非 exposure 题目带这个字段也不认（未知字段被忽略，不报错也不生效）。
        let request =
            InvestigateRequest::from_params(r#"{"topic":"disk","network_exposure_level":1}"#)
                .expect("disk with unknown field");
        assert!(request.probe.is_none());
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

    #[cfg(target_os = "windows")]
    #[test]
    fn params_accept_windows_absolute_paths() {
        let request = InvestigateRequest::from_params(
            r#"{"topic":"disk","path":"C:\\Windows\\Temp","top":2}"#,
        )
        .expect("params");
        assert_eq!(request.path, Some(PathBuf::from(r"C:\Windows\Temp")));
        assert_eq!(request.top, 2);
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

    fn network_tagged_finding() -> Finding {
        Finding {
            threat_level: Some("high".to_string()),
            network_exposure_level: Some(0),
            ..Finding::new(
                "exposure.reachability",
                Status::Unknown,
                "外部可访问性实测未执行",
                "未发现端口；网络暴露等级 L0（internet，网关声明）；威胁等级 high",
            )
        }
    }

    #[test]
    fn network_threat_fields_survive_report_serialization_and_scan() {
        let report = Report {
            topic: TOPIC_EXPOSURE.to_string(),
            observed_at: "t".to_string(),
            findings: vec![
                network_tagged_finding(),
                Finding::new("exposure.listeners", Status::Ok, "a", "b"),
            ],
        };
        let value = report.to_json();
        assert_eq!(value["findings"][0]["threat_level"], "high");
        assert_eq!(value["findings"][0]["network_exposure_level"], 0);
        assert!(value["findings"][1].get("threat_level").is_none());
        assert!(value["findings"][1].get("network_exposure_level").is_none());

        // 出口白名单：新增字段在 `finding_keys` 里，不得被判违规。
        assert!(
            investigate_safety::scan(&value).is_empty(),
            "scan: {:?}",
            investigate_safety::scan(&value)
        );
        // 兜底脱敏不能误伤常量等级值。
        let mut clone = value.clone();
        assert_eq!(investigate_safety::sanitize_value(&mut clone), 0);
        assert_eq!(clone["findings"][0]["threat_level"], "high");

        // 人话版报告已通过 detail 后缀带上威胁等级。
        let text = report.render_text(false);
        assert!(text.contains("威胁等级 high"), "{text}");

        // 数据面回传正文同样带结构化字段。
        let body = report.to_uplink_body("cmd-net");
        let value: serde_json::Value = serde_json::from_slice(&body).expect("valid json");
        assert_eq!(value["command_id"], "cmd-net");
        assert_eq!(value["findings"][0]["threat_level"], "high");
        assert_eq!(value["findings"][0]["network_exposure_level"], 0);
    }

    #[test]
    fn bilingual_finding_fields_survive_report_serialization_and_scan() {
        let finding = Finding::new(
            "exposure.reachability",
            Status::Ok,
            "中文标题",
            "中文正文\n第二行",
        )
        .title_en("English title")
        .detail_en("English body\nsecond line")
        .hint("中文提示")
        .hint_en("English hint")
        .limit_en("中文边界", "English limit")
        .rows(vec![
            Row::new("tcp/v4/443", "reachable", "vantage=v1").note_en("vantage=v1"),
        ]);
        let report = Report {
            topic: TOPIC_EXPOSURE.to_string(),
            observed_at: "t".to_string(),
            findings: vec![finding],
        };
        let value = report.to_json();
        assert_eq!(
            value["verdict_en"],
            "1 item of evidence (no security judgment)"
        );
        assert_eq!(value["limits"][0], "中文边界");
        assert_eq!(value["limits_en"][0], "English limit");
        let serialized = &value["findings"][0];
        assert_eq!(serialized["title_en"], "English title");
        assert_eq!(serialized["detail_en"], "English body\nsecond line");
        assert_eq!(serialized["hint_en"], "English hint");
        assert_eq!(serialized["rows"][0]["note_en"], "vantage=v1");
        assert!(
            investigate_safety::scan(&value).is_empty(),
            "scan: {:?}",
            investigate_safety::scan(&value)
        );

        // 超长退化时英文正文同样截短、英文提示同样移除。
        let big = Report {
            topic: TOPIC_EXPOSURE.to_string(),
            observed_at: "t".to_string(),
            findings: vec![
                Finding::new(
                    "exposure.reachability",
                    Status::Ok,
                    "中文",
                    "d".repeat(70_000),
                )
                .detail_en("e".repeat(70_000))
                .hint_en("English hint"),
            ],
        };
        let body = big.to_uplink_body("cmd-bilingual");
        let value: serde_json::Value = serde_json::from_slice(&body).expect("valid json");
        assert!(value["findings"][0].get("detail_en").is_some());
        assert!(value["findings"][0].get("hint_en").is_none());
        assert!(
            value["findings"][0]["detail_en"]
                .as_str()
                .is_some_and(|detail| detail.chars().count() <= 240),
            "detail_en should be truncated"
        );
    }

    #[test]
    fn oversized_exposure_uplink_body_keeps_network_threat_fields() {
        // 超长 detail 逼出两级退化（丢 rows -> 丢 hint + 截 detail）：结构化威胁字段必须保留。
        let report = Report {
            topic: TOPIC_EXPOSURE.to_string(),
            observed_at: "t".to_string(),
            findings: vec![Finding {
                detail: "d".repeat(70_000),
                ..network_tagged_finding()
            }],
        };
        let body = report.to_uplink_body("cmd-net-big");
        assert!(
            body.len() <= MAX_UPLINK_BODY_BYTES,
            "body must stay bounded"
        );
        let value: serde_json::Value = serde_json::from_slice(&body).expect("still valid json");
        assert_eq!(value["rows_omitted"], true);
        assert_eq!(value["findings"][0]["threat_level"], "high");
        assert_eq!(value["findings"][0]["network_exposure_level"], 0);
        assert!(
            value["findings"][0]["detail"]
                .as_str()
                .is_some_and(|detail| detail.chars().count() <= 240),
            "detail 应被截短: {}",
            value["findings"][0]["detail"]
        );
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

    /// 迁出的旧题面已退场：不在词表/能力上报里，也不可再经调查通道执行，
    /// 但参数拒绝时仍要给出新通道提示。
    #[test]
    fn retired_topics_are_rejected_with_a_migration_hint() {
        let surfaces = capabilities().surfaces;
        for topic in [TOPIC_DIAGNOSE, TOPIC_PROCESS, TOPIC_FLOW_WATCH] {
            assert!(!TOPICS.contains(&topic), "{topic} 不应在调查词表里");
            assert!(
                !surfaces.iter().any(|item| item == topic),
                "{topic} 不应被上报"
            );
            let err = InvestigateRequest::for_topic(topic).expect_err("must be rejected");
            assert!(err.contains(topic), "{topic}: {err}");
            assert!(err.contains("command_kind"), "{topic} 应指向新通道: {err}");
            assert!(
                retired_topic_hint(topic).is_some(),
                "{topic} 应有新通道提示"
            );
        }
    }

    /// `sessions` / `packages` 已彻底并入 discovery：不再作为调查 alias 可执行，
    /// 但参数拒绝时仍要给出迁移提示。
    #[test]
    fn sessions_and_packages_are_not_executable_investigate_aliases() {
        for topic in [TOPIC_SESSIONS, TOPIC_PACKAGES] {
            assert!(!TOPICS.contains(&topic), "{topic} 不应在调查词表里");
            let err = InvestigateRequest::for_topic(topic).expect_err("must be rejected");
            assert!(err.contains("discovery"), "{topic}: {err}");
            assert!(
                retired_topic_hint(topic).is_some_and(|hint| hint.contains("discovery")),
                "{topic} 应有 discovery 提示"
            );
        }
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
            TOPIC_WEAK_PASSWORDS,
        ] {
            // persistence / accounts / exposure / logins 各平台实现情况：
            // exposure：Linux + Windows + macOS；其余三题：Linux + Windows；weak-passwords：Linux。
            let supported = match topic {
                TOPIC_PERSISTENCE | TOPIC_ACCOUNTS | TOPIC_LOGINS => {
                    cfg!(target_os = "linux") || cfg!(target_os = "windows")
                }
                TOPIC_EXPOSURE => {
                    cfg!(target_os = "linux")
                        || cfg!(target_os = "windows")
                        || cfg!(target_os = "macos")
                }
                TOPIC_WEAK_PASSWORDS => cfg!(target_os = "linux"),
                _ => cfg!(target_os = "linux"),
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
            TOPIC_WEAK_PASSWORDS,
        ] {
            let request = InvestigateRequest::for_topic(topic).expect("known topic");
            match execute(&request, None).await {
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
        let err = execute(&request, None).await.expect_err("unknown topic");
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
        let report = execute(&request, None).await.expect("report");
        assert_eq!(report.topic, TOPIC_DISK);
        assert!(report.findings.iter().any(|f| f.id == "disk.filesystems"));
        assert!(report.findings.iter().any(|f| f.id == "disk.top_files"));
        assert!(
            !report.findings.iter().any(|f| f.id == "disk.agent_dirs"),
            "没有配置时不该编一节 agent 目录出来"
        );
    }

    /// 参数 → 执行 → 打标 的胶水：`exposure` 带灯塔取件号 + 网关等级时，
    /// 只有 `exposure.reachability` 节带网络威胁等级，主机暴露与 `judged=false` 不变。
    #[tokio::test]
    async fn exposure_execute_tags_reachability_with_declared_network_level() {
        let request = InvestigateRequest::from_params(
            r#"{"topic":"exposure","probe_token":"plt_1","network_exposure_level":1,"lighthouses":[{"lighthouse_id":"internal-X4","vantage_id":"internal-X4","kind":"internal","endpoint":"https://internal.example:19600","probe_id":"prb_1"}]}"#,
        )
        .expect("params");
        // 没有配置：认领失败是 `unknown`，不影响等级标签与报告结构。
        let report = execute(&request, None).await.expect("exposure report");
        let reachability: Vec<&Finding> = report
            .findings
            .iter()
            .filter(|finding| finding.id == "exposure.reachability")
            .collect();
        assert_eq!(reachability.len(), 1);
        assert_eq!(reachability[0].threat_level.as_deref(), Some("medium"));
        assert_eq!(reachability[0].network_exposure_level, Some(1));
        assert!(
            reachability[0]
                .detail
                .ends_with("声明：网络暴露等级 L1（office，网关声明）；威胁等级 medium"),
            "{}",
            reachability[0].detail
        );

        // 主机暴露节不挂网络等级；`judged` 仍为 false。
        for finding in report
            .findings
            .iter()
            .filter(|finding| finding.id == "exposure.listeners")
        {
            assert!(finding.threat_level.is_none());
            assert!(finding.network_exposure_level.is_none());
        }
        let value = report.to_json();
        assert_eq!(value["judged"], false);
    }

    /// 暴露面调查同时产出扩展事实草稿：无灯塔时威胁等级为 unknown、reachability 为空，
    /// 注入 command_id/observed_at 后能通过契约校验。
    #[tokio::test]
    async fn exposure_execute_returns_a_contract_valid_extended_fact_draft() {
        let request = InvestigateRequest::from_params(r#"{"topic":"exposure"}"#).expect("params");
        let (report, extended_fact) = execute_with_extended_fact(&request, None)
            .await
            .expect("exposure report");
        let draft = extended_fact.expect("exposure should carry an extended fact draft");
        assert_eq!(draft.threat_level, "unknown");
        assert!(draft.network_exposure_level.is_none());
        assert!(draft.reachability.is_empty());
        let fact = draft.into_fact("cmd-exposure-extfact", &report.observed_at);
        fact.validate()
            .expect("extended fact must be contract-valid");
        assert_eq!(fact.schema, "wist.extfact.exposure/v4");
        assert_eq!(fact.topic, "exposure");
        assert_eq!(fact.command_id, "cmd-exposure-extfact");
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

        let outcome = run_for_command(&config, &request)
            .await
            .expect("investigation ran");
        let report = &outcome.report;
        assert_eq!(report.topic, TOPIC_DISK);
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

    /// Windows 的 disk 调查现在有固定盘卷枚举实现；能力表不能再只声明、执行时报空。
    #[test]
    fn windows_advertises_disk() {
        let surfaces = capabilities().surfaces;
        assert!(
            surfaces.iter().any(|surface| surface == TOPIC_DISK),
            "能力表缺 {TOPIC_DISK}: {surfaces:?}"
        );
        assert!(topic_supported_here(TOPIC_DISK));
    }
}

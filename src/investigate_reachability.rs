//! 暴露面外部可访问性实测（`exposure.reachability`）：认领灯塔任务并把结果写进调查报告。
//!
//! 设计：`wist-design/doc/design/center/exposure-reachability-lighthouse.md`（D15/D16/D17）。
//!
//! ## 角色
//!
//! 灯塔（`wist-light-ctrl`）才是**发起回连探测**的一方；agentd 只做三件事：
//! 1. 用既有客户端证书（mTLS）去灯塔 `POST /api/v1/agent/probe-tasks:claim` 认领；
//! 2. 把灯塔返回的逐目标结果作为报告的可选节 `exposure.reachability` 上报；
//! 3. 认领失败 / 灯塔不可访问 / 未配置时写 `unknown` 证据节 —— **不是「未暴露」**。
//!
//! 目标地址由灯塔取认证会话观测到的源 IP；范围只在灯塔登记记录里，agentd 不能扩大。
//! 本模块不在本机扫描、不触碰目标端口，也不新增第二套长期凭据。

use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use serde::Deserialize;

use crate::config::agent_config::AgentConfig;
use crate::doctor::Status;
use crate::investigate::{Coverage, Finding, Row, TOPIC_EXPOSURE};
use crate::investigate_binding;
use crate::investigate_inbound::{self, InboundSyn};

/// 单次认领提交给灯塔的端口上限：与 light-ctrl `MAX_DISCOVERED_PORTS_INPUT` /
/// 默认 `max_targets_per_task` 对齐，同时把请求体控制在灯塔 8KB 上限内。
const MAX_SUBMITTED_PORTS: usize = 256;

/// 目标数超过这个值时，在 `detail` 另给一行紧凑的「端口结果」：
/// 256 行完整 `rows` 会超单帧 64 KiB 上限（上行去 rows 标 `rows_omitted`），
/// 紧凑行不受影响，保证退化后仍能看到完整端口清单。
const COMPACT_PORT_SUMMARY_THRESHOLD: usize = 32;

/// 去重并截到单任务上限；返回 `(提交端口, 原始唯一端口数)`。
fn bounded_submitted_ports(discovered_ports: &[u16]) -> (Vec<u16>, usize) {
    let mut unique: Vec<u16> = Vec::new();
    for &port in discovered_ports {
        if port != 0 && !unique.contains(&port) {
            unique.push(port);
        }
    }
    let total = unique.len();
    unique.truncate(MAX_SUBMITTED_PORTS);
    (unique, total)
}

/// 中心随 `exposure` 调查命令下发的灯塔通道信息：一次调查共用一个取件号，
/// 每个目标灯塔各自一个取件号（`lighthouses[]`）。
///
/// 取件号不承载范围；范围在中心队列里签发给各灯塔的许可中。
#[derive(Clone, PartialEq, Eq)]
pub struct ProbeTask {
    pub probe_token: String,
    pub lighthouses: Vec<ProbeLighthouse>,
    /// 网关声明的网络暴露等级（0 互联网 / 1 办公网 / 2 开发网 / 3 生产网 / 4 机密网）；无/未配 = `None`。
    pub network_exposure_level: Option<u8>,
}

impl std::fmt::Debug for ProbeTask {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProbeTask")
            .field("probe_token", &"<redacted>")
            .field("lighthouses", &self.lighthouses)
            .field("network_exposure_level", &self.network_exposure_level)
            .finish()
    }
}

/// 网关网络暴露等级 → 区域名（报告人话用）。
pub(crate) fn network_zone(level: Option<u8>) -> &'static str {
    match level {
        Some(0) => "internet",
        Some(1) => "office",
        Some(2) => "dev",
        Some(3) => "prod",
        Some(4) => "classified",
        _ => "unknown",
    }
}

/// 网关网络暴露等级 → 威胁等级（仅声明映射，不是实测危险判定）。
pub(crate) fn network_threat_level(level: Option<u8>) -> &'static str {
    match level {
        Some(0) => "high",
        Some(1) => "medium",
        Some(2) | Some(3) => "low",
        Some(4) => "none",
        _ => "unknown",
    }
}

/// 给暴露面网络节（`exposure.reachability`）挂上网关声明的威胁等级与等级值。
fn tag_network_exposure(mut finding: Finding, level: Option<u8>) -> Finding {
    let threat = network_threat_level(level);
    let zone = network_zone(level);
    finding.threat_level = Some(threat.to_string());
    finding.network_exposure_level = level;
    // 声明单独成行：它是网关配置的映射，不是本次观测的证据，别混进结论/观测行里。
    finding.detail = format!(
        "{}\n声明：网络暴露等级 {}（{}，网关声明）；威胁等级 {}",
        finding.detail.trim_end(),
        level
            .map(|value| format!("L{value}"))
            .unwrap_or_else(|| "未配置".to_string()),
        zone,
        threat,
    );
    if let Some(detail_en) = finding.detail_en.take() {
        let level_en = level
            .map(|value| format!("L{value}"))
            .unwrap_or_else(|| "unconfigured".to_string());
        finding.detail_en = Some(format!(
            "{}\nDeclaration: network exposure level {} ({}; declared by gateway); threat level {}",
            detail_en.trim_end(),
            level_en,
            zone,
            threat,
        ));
    }
    finding
}

/// 一台要关联的灯塔（互联网灯塔 / 办公灯塔）。
///
/// `endpoint` / `ca_pem` 为空时回落配置 `[light].endpoint` / `[light].ca_file`
/// （兼容旧版「单灯塔 + 中心只下发 probe_id/probe_token」的命令）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeLighthouse {
    /// 灯塔节点 id（旧单灯塔兼容为空）。
    pub lighthouse_id: String,
    /// vantage 标识（`internet` / `internal-<gateway_id>`）；旧单灯塔兼容为空。
    pub vantage_id: String,
    /// vantage 类型：`internet` / `internal`；旧单灯塔兼容为空。
    pub kind: String,
    /// 灯塔侧所在网段 CIDR（如 `10.168.0.0/24`）；旧中心/旧灯塔兼容为空。
    pub network: Option<String>,
    /// 灯塔 API 基址（`https://host:port`）；空 = 用配置 `[light].endpoint`。
    pub endpoint: String,
    pub probe_id: String,
    /// 灯塔服务端信任锚 PEM（可选）；空 = 用配置 `[light].ca_file`。
    pub ca_pem: Option<String>,
}

/// 生效的灯塔侧网段：仅 `internal` 灯塔展示/入库；`internet` 灯塔忽略。
///
/// 互联网灯塔的「侧」就是公网，宿主默认路由网卡通常是云 VPC 私网，不能代表灯塔侧网络；
/// 旧 center 残留的 network 也不应误导报告。
fn effective_vantage_network(lighthouse: &ProbeLighthouse) -> Option<&str> {
    if lighthouse.kind.trim().eq_ignore_ascii_case("internet") {
        return None;
    }
    lighthouse
        .network
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

/// 认领失败的分类（写进报告 detail 的 `class=` 与 limits 的下一步提示）。
///
/// 目的：reqwest 0.13 的 `Display` 只给 kind + url，DNS / 建连 / TLS / 超时
/// 原本长得一模一样；把分类写进报告，现场不用重跑也能看出断在哪一层。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClaimFailureKind {
    /// 本机配置 / 命令参数问题（未配 `[light]`、地址非法、信任锚不可读等）。
    Config,
    /// 域名解析失败。
    Dns,
    /// TCP 连不上（拒绝 / 路由不通 / 被策略丢弃）。
    Connect,
    /// 请求超时。
    Timeout,
    /// TLS / 证书阶段失败（服务端信任锚、主机名、客户端身份、时钟）。
    Tls,
    /// 灯塔明确拒绝认领（HTTP 非 2xx，如任务过期 / 身份不符）。
    Rejected,
    /// 灯塔响应解析或身份字段校验失败。
    Response,
    /// 其它传输失败。
    Other,
}

impl ClaimFailureKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Config => "config",
            Self::Dns => "dns",
            Self::Connect => "connect",
            Self::Timeout => "timeout",
            Self::Tls => "tls",
            Self::Rejected => "http_rejected",
            Self::Response => "response",
            Self::Other => "other",
        }
    }

    /// 报告结论里的一短语（人话；详细原因与下一步见 detail / limit）。
    fn summary(self) -> &'static str {
        match self {
            Self::Config => "灯塔配置或地址不可用",
            Self::Dns => "域名解析失败",
            Self::Connect => "TCP 连接被拒绝或不可访问",
            Self::Timeout => "请求超时",
            Self::Tls => "TLS 握手失败",
            Self::Rejected => "认领被灯塔拒绝",
            Self::Response => "响应解析或身份校验失败",
            Self::Other => "请求失败",
        }
    }

    fn summary_en(self) -> &'static str {
        match self {
            Self::Config => "lighthouse configuration or address unavailable",
            Self::Dns => "DNS resolution failed",
            Self::Connect => "TCP connection refused or unreachable",
            Self::Timeout => "request timed out",
            Self::Tls => "TLS handshake failed",
            Self::Rejected => "claim rejected by lighthouse",
            Self::Response => "response parsing or identity verification failed",
            Self::Other => "request failed",
        }
    }

    /// 报告给人看的一句「下一步查什么」（不是安全判定）。
    fn next_step(self) -> &'static str {
        match self {
            Self::Config => {
                "检查 `[light]` 配置与任务下发的灯塔地址（endpoint / ca_pem）；明文 http 需 `[light].allow_insecure_http = true`"
            }
            Self::Dns => {
                "域名解析失败：检查本机 DNS / hosts 能否解析该灯塔域名（可与能认领成功的灯塔地址对照）"
            }
            Self::Connect => {
                "TCP 连不上灯塔：检查本机出向策略 / 路由 / 云安全组 ACL 是否放行到灯塔 endpoint 的端口"
            }
            Self::Timeout => "请求超时：检查到灯塔的延迟 / 丢包与 `[light].timeout_seconds`",
            Self::Tls => {
                "TLS / 证书阶段失败：核对任务下发的 ca_pem 或 `[light].ca_file` 是否该灯塔信任锚、服务端证书 SAN 与有效期、本机客户端证书（<state_dir>/identity/client.crt.pem）是否存在且未过期、本机时钟"
            }
            Self::Rejected => {
                "灯塔明确拒绝认领：核对取件号/任务是否过期或撤销、客户端证书身份与 probe_id/vantage_id 是否匹配"
            }
            Self::Response => {
                "灯塔响应解析或身份校验失败：核对灯塔与 agentd 协议版本、响应里的 probe_id / vantage_id / agent_id / env_id"
            }
            Self::Other => "查看 detail 里的错误链，并对照灯塔侧日志",
        }
    }

    fn next_step_en(self) -> &'static str {
        match self {
            Self::Config => {
                "Check `[light]` configuration and the lighthouse endpoint/ca_pem from the task; plaintext http requires `[light].allow_insecure_http = true`"
            }
            Self::Dns => {
                "DNS resolution failed: check local DNS/hosts for the lighthouse domain (compare with a lighthouse that claims successfully)"
            }
            Self::Connect => {
                "Cannot reach the lighthouse over TCP: check outbound policy / routing / cloud security group ACL to the lighthouse endpoint port"
            }
            Self::Timeout => {
                "Request timed out: check latency/packet loss to the lighthouse and `[light].timeout_seconds`"
            }
            Self::Tls => {
                "TLS/certificate stage failed: verify task ca_pem or `[light].ca_file` trust anchor, server certificate SAN/expiry, local client certificate (<state_dir>/identity/client.crt.pem) presence/expiry, and local clock"
            }
            Self::Rejected => {
                "Lighthouse explicitly rejected the claim: check probe token/task expiry or revocation, client certificate identity, and probe_id/vantage_id match"
            }
            Self::Response => {
                "Lighthouse response parsing or identity verification failed: check lighthouse/agentd protocol versions and probe_id / vantage_id / agent_id / env_id in the response"
            }
            Self::Other => "See the error chain in detail and check lighthouse-side logs",
        }
    }
}

/// 认领失败：分类 + 人可读 detail（含 reqwest 的 `source()` 链）。
#[derive(Debug, Clone, PartialEq, Eq)]
struct ClaimError {
    kind: ClaimFailureKind,
    detail: String,
    /// 英文 error detail（可选；旧测试/外部构造没有时英文报告回退中文 detail）。
    detail_en: Option<String>,
}

impl ClaimError {
    #[cfg(test)]
    fn new(kind: ClaimFailureKind, detail: impl Into<String>) -> Self {
        Self {
            kind,
            detail: detail.into(),
            detail_en: None,
        }
    }

    fn new_en(
        kind: ClaimFailureKind,
        detail: impl Into<String>,
        detail_en: impl Into<String>,
    ) -> Self {
        Self {
            kind,
            detail: detail.into(),
            detail_en: Some(detail_en.into()),
        }
    }

    /// `reqwest::Error` → 保留 `source()` 链并分类。
    fn transport(err: &reqwest::Error) -> Self {
        Self::transport_with("灯塔认领请求失败", err)
    }

    /// 同 [`Self::transport`]，带自定义动作前缀（如读取响应体失败）。
    fn transport_with(prefix: &str, err: &reqwest::Error) -> Self {
        let prefix_en = if prefix == "读取灯塔响应失败" {
            "failed to read lighthouse response"
        } else {
            "lighthouse claim request failed"
        };
        let detail = format!("{prefix}：{}", describe_error_chain(err));
        let detail_en = format!("{prefix_en}: {}", describe_error_chain(err));
        Self {
            kind: classify_reqwest_error(err),
            detail,
            detail_en: Some(detail_en),
        }
    }
}

/// 按 reqwest 错误分类：先看 `source()` 链，再看 reqwest 自带的 kind 提示。
///
/// 分类只看 `source()` 链（不含最外层带 URL 的 Display，避免 hostname 里的字面量误判）。
fn classify_reqwest_error(err: &reqwest::Error) -> ClaimFailureKind {
    let kind = classify_transport_failure(&error_source_chain(err));
    if kind != ClaimFailureKind::Other {
        return kind;
    }
    if err.is_dns() {
        ClaimFailureKind::Dns
    } else if err.is_timeout() {
        ClaimFailureKind::Timeout
    } else if err.is_connect() {
        ClaimFailureKind::Connect
    } else {
        ClaimFailureKind::Other
    }
}

/// 日志用的 `detail`：过调查脱敏策略 + 折成单行 + 限长，避免把灯塔响应原文整段抬进日志。
const MAX_LOG_DETAIL_CHARS: usize = 512;

fn log_safe_detail(detail: &str) -> String {
    let sanitized = crate::investigate_safety::sanitize_owned(detail.to_string());
    let single = sanitized.replace(['\n', '\r', '\t'], " ");
    if single.chars().count() > MAX_LOG_DETAIL_CHARS {
        let mut out: String = single.chars().take(MAX_LOG_DETAIL_CHARS).collect();
        out.push('…');
        out
    } else {
        single
    }
}

/// `source()` 原因链最多展开层数（防自引用/超长链把调查卡住）。
const MAX_ERROR_CHAIN_DEPTH: usize = 16;

/// 沿 `source()` 展开错误原因（去空串、去重复片段，深度封顶）。
fn error_chain_segments(err: &(dyn std::error::Error + 'static)) -> Vec<String> {
    let mut segments: Vec<String> = Vec::new();
    let mut cause = std::error::Error::source(err);
    while let Some(current) = cause {
        if segments.len() >= MAX_ERROR_CHAIN_DEPTH {
            break;
        }
        let detail = current.to_string();
        if !detail.is_empty() && !segments.contains(&detail) {
            segments.push(detail);
        }
        cause = std::error::Error::source(current);
    }
    segments
}

/// 把错误连同 `source()` 链写成一串。
///
/// reqwest 0.13 的 `Display` **只给 kind + url**，不带底层原因 —— DNS / 建连 / TLS /
/// 超时全长得一模一样（同 `wist-artifact/src/source.rs` 的 `describe_chain`）。
/// 原因链本来就在 `source()` 里，这里补出来；重复片段不重复拼。
fn describe_error_chain(err: &(dyn std::error::Error + 'static)) -> String {
    let mut text = err.to_string();
    for detail in error_chain_segments(err) {
        if !text.contains(&detail) {
            text.push_str(" -> ");
            text.push_str(&detail);
        }
    }
    text
}

/// 只拼 `source()` 链（不含最外层消息）：给失败分类用，避免把 URL / hostname 当关键词。
fn error_source_chain(err: &(dyn std::error::Error + 'static)) -> String {
    error_chain_segments(err).join(" -> ")
}

/// 按 `source()` 链文本判定失败阶段（纯函数，便于单测）。
fn classify_transport_failure(source_chain: &str) -> ClaimFailureKind {
    let lower = source_chain.to_lowercase();
    if lower.contains("dns error")
        || lower.contains("failed to lookup address")
        || lower.contains("name or service not known")
        || lower.contains("nodename nor servname")
        || lower.contains("no such host")
        || lower.contains("temporary failure in name resolution")
    {
        return ClaimFailureKind::Dns;
    }
    if lower.contains("certificate")
        || lower.contains("handshake")
        || lower.contains("fatal alert")
        || lower.contains("rustls")
        || lower.contains("unknown ca")
        || lower.contains("tls error")
        || lower.contains("tls alert")
        || lower.contains("tls connection")
    {
        return ClaimFailureKind::Tls;
    }
    if lower.contains("timed out") || lower.contains("timeout") {
        return ClaimFailureKind::Timeout;
    }
    if lower.contains("tcp connect")
        || lower.contains("connection refused")
        || lower.contains("connection reset")
        || lower.contains("network is unreachable")
        || lower.contains("no route to host")
        || lower.contains("connect error")
    {
        return ClaimFailureKind::Connect;
    }
    ClaimFailureKind::Other
}

/// 灯塔 `ProbeResult` 的最小投影（只取报告需要的字段；新增字段不影响解析）。
#[derive(Debug, Clone, Deserialize)]
struct LightProbeResult {
    probe_id: String,
    #[serde(default)]
    tenant_id: String,
    #[serde(default)]
    env_id: String,
    #[serde(default)]
    agent_id: String,
    vantage_id: String,
    #[serde(default)]
    mode: String,
    observed_source_ip: String,
    #[serde(default)]
    targets: Vec<LightTargetResult>,
    /// 路径绑定验证结果（旧灯塔不返回时缺省为空）。
    #[serde(default)]
    binding: Option<LightBindingResult>,
    /// 客户外部地址扫描/探测结果（旧灯塔不返回时缺省为空）。
    #[serde(default)]
    external_targets: Vec<LightExternalTarget>,
    started_at: String,
    finished_at: String,
}

#[derive(Debug, Clone, Deserialize)]
struct LightBindingResult {
    #[serde(default)]
    port: u16,
    #[serde(default)]
    outcome: String,
    #[serde(default)]
    #[allow(dead_code)] // 灯塔响应的路径绑定说明；报告当前只用 port/outcome。
    detail: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct LightTargetResult {
    #[serde(default)]
    proto: String,
    #[serde(default)]
    family: String,
    port: u16,
    outcome: String,
    #[serde(default)]
    latency_ms: u64,
    #[serde(default)]
    detail: Option<String>,
}

/// 灯塔返回的外部地址探测单元（§18.4 `ProbeResult.external_targets[]`）。
#[derive(Debug, Clone, Deserialize)]
struct LightExternalTarget {
    #[serde(default)]
    ip: String,
    #[serde(default)]
    family: String,
    #[serde(default)]
    kind: String,
    #[serde(default)]
    sharing: String,
    #[serde(default)]
    port_source: String,
    #[serde(default)]
    scan: Option<LightExternalTargetScan>,
    #[serde(default)]
    port_mappings: Vec<LightPortMapping>,
    #[serde(default)]
    results: Vec<LightExternalTargetResult>,
}

#[derive(Debug, Clone, Deserialize)]
struct LightExternalTargetScan {
    #[serde(default)]
    state: String,
    #[serde(default)]
    scanned_at: String,
    #[serde(default)]
    expires_at: String,
    #[serde(default)]
    open_ports_count: usize,
    #[serde(default)]
    truncated: bool,
    #[serde(default)]
    detail: String,
}

#[derive(Debug, Clone, Deserialize)]
struct LightPortMapping {
    #[serde(default)]
    proto: String,
    #[serde(default)]
    external_port: u16,
    #[serde(default)]
    internal_port: u16,
}

#[derive(Debug, Clone, Deserialize)]
struct LightProbeMarker {
    #[serde(default)]
    ttl: u8,
    #[serde(default)]
    tos: u8,
}

#[derive(Debug, Clone, Deserialize)]
struct LightExternalTargetResult {
    #[serde(default)]
    proto: String,
    #[serde(default)]
    family: String,
    port: u16,
    #[serde(default)]
    outcome: String,
    #[serde(default)]
    latency_ms: u64,
    #[serde(default)]
    detail: Option<String>,
    #[serde(default)]
    source_port: Option<u16>,
    /// 灯塔本地源 IP（NAT 前；旧灯塔不返回）。
    #[serde(default)]
    source_ip: Option<String>,
    /// 本次探测信标（TTL/DSCP）；旧灯塔不返回。
    #[serde(default)]
    probe_marker: Option<LightProbeMarker>,
    #[serde(default)]
    started_at: String,
    #[serde(default)]
    finished_at: String,
}

/// 跑一次外部可访问性认领：**不返回 `Err`** —— 每台灯塔各自成一节 `exposure.reachability`
/// （按 vantage 分栏）：成功写实测 rows；失败 / 不可访问 / 未配置落 `unknown` 证据节，
/// 不影响其它 vantage 与本机 `listeners` 节（D8：失败/未测 ≠ 未暴露）。
#[cfg(test)]
pub async fn investigate(
    config: Option<&AgentConfig>,
    task: &ProbeTask,
    discovered_ports: &[u16],
    listener_scan_ok: bool,
) -> Vec<Finding> {
    investigate_with_facts(config, task, discovered_ports, listener_scan_ok)
        .await
        .0
}

/// 外部地址实测的扩展事实集合（v4）：探测会话元信息 + 地址清单 + 逐端口结果 + 命题。
#[derive(Debug, Clone, Default)]
pub(crate) struct ExternalReachabilityFacts {
    pub probes: Vec<wist_contracts::extended_fact::ExposureExternalProbeFact>,
    pub targets: Vec<wist_contracts::extended_fact::ExposureExternalTargetFact>,
    pub results: Vec<wist_contracts::extended_fact::ExposureExternalReachabilityFact>,
    pub claims: Vec<wist_contracts::extended_fact::ExposureExternalClaimFact>,
}

/// 与 [`investigate`] 同一次执行，额外返回结构化可访问性事实（扩展事实用）。
pub(crate) async fn investigate_with_facts(
    config: Option<&AgentConfig>,
    task: &ProbeTask,
    discovered_ports: &[u16],
    listener_scan_ok: bool,
) -> (
    Vec<Finding>,
    Vec<wist_contracts::extended_fact::ExposureReachabilityFact>,
    Vec<wist_contracts::extended_fact::ExposureReachabilityDirectionFact>,
    ExternalReachabilityFacts,
) {
    // 监听扫描不完整（读不到 / 非 root / 部分行解析失败）：不能拿部分发现的端口去认领，
    // 也不能写成“没有端口”；按设计统一写未执行 + unknown。
    if !listener_scan_ok {
        let findings = task
            .lighthouses
            .iter()
            .map(|lighthouse| {
                tag_network_exposure(
                    listener_scan_unavailable_finding(lighthouse),
                    task.network_exposure_level,
                )
            })
            .collect();
        return (
            findings,
            Vec::new(),
            Vec::new(),
            ExternalReachabilityFacts::default(),
        );
    }

    let (submitted_ports, unique_port_count) = bounded_submitted_ports(discovered_ports);
    if submitted_ports.is_empty() {
        // 没发现可测监听端口：不向灯塔认领（不能把“没东西可测”做成“认领失败”）。
        let findings = task
            .lighthouses
            .iter()
            .map(|lighthouse| {
                tag_network_exposure(
                    no_listener_ports_finding(lighthouse),
                    task.network_exposure_level,
                )
            })
            .collect();
        return (
            findings,
            Vec::new(),
            Vec::new(),
            ExternalReachabilityFacts::default(),
        );
    }
    let truncated_ports = unique_port_count.saturating_sub(submitted_ports.len());
    // 一次调查只开一个临时验证监听（同端口 + 同 nonce），所有灯塔认领共用；
    // 调查结束（包括中途失败）Drop 即关闭。
    let binding_listener = match config {
        Some(config) => {
            let listener =
                investigate_binding::start(&config.light.binding_port_candidates, discovered_ports)
                    .await;
            match listener.as_ref() {
                Some(listener) => log::info!(
                    "event=LightBindingListening port={} lighthouses={}",
                    listener.port,
                    task.lighthouses.len()
                ),
                None => log::info!(
                    "event=LightBindingSkipped candidates={:?} discovered={} reason=no_free_candidate_or_disabled",
                    config.light.binding_port_candidates,
                    discovered_ports.len()
                ),
            }
            listener
        }
        None => None,
    };
    let mut findings = Vec::with_capacity(task.lighthouses.len());
    let mut facts = Vec::new();
    let mut directions = Vec::new();
    let mut external_facts = ExternalReachabilityFacts::default();
    for lighthouse in &task.lighthouses {
        // 认领期间开关本机入站 SYN 观测：灯塔的探针就在这次请求的处理期间发出，
        // 同窗口内本机看到的入站 SYN 才能把 `terminated_at_host` 升成 confirmed。
        // 全端口模式：外部地址经端口映射后的本地端口不在提交端口集合里。
        let capture_started_at = time::OffsetDateTime::now_utc();
        let inbound_observer = investigate_inbound::start_all();
        let claim_result = claim(
            config,
            lighthouse,
            &task.probe_token,
            &submitted_ports,
            binding_listener.as_ref(),
        )
        .await;
        let observed_inbound = inbound_observer.and_then(|observer| observer.finish());
        let capture_finished_at = time::OffsetDateTime::now_utc();
        // 本机观测窗口（本机时钟）：灯塔的逐目标窗口是灯塔时钟，跨主机时钟偏差会让
        // 真实到达的 SYN 落到窗口外；信标/源元组仍在本机窗口内可归属。
        let capture_window = Some((capture_started_at, capture_finished_at));
        let inbound_observer_available = observed_inbound.is_some();
        let inbound_hits = observed_inbound.unwrap_or_default();
        let (finding, target_facts, direction_fact, external_section) = match claim_result {
            Ok(result) => {
                let mut finding = finding_from_result_with_inbound(
                    lighthouse,
                    &result,
                    &submitted_ports,
                    &inbound_hits,
                    inbound_observer_available,
                );
                // 灯塔按许可 `max_targets` / 本地安全上限可能截断：提交 N 个、只回 M 个时
                // 明确写出未测端口数，不把截断后的列表当作完整清单。
                let returned_ports: std::collections::HashSet<u16> =
                    result.targets.iter().map(|target| target.port).collect();
                let missing = submitted_ports
                    .iter()
                    .filter(|port| !returned_ports.contains(port))
                    .count();
                if missing > 0 {
                    finding.coverage.skipped = finding.coverage.skipped.saturating_add(missing);
                    finding = finding.limit_en(
                            format!(
                                "本次提交 {} 个端口，灯塔只返回 {} 个探测结果；其余 {missing} 个未探测（可能被许可 max_targets 或灯塔单任务上限截断）",
                                submitted_ports.len(),
                                result.targets.len()
                            ),
                            format!(
                                "Submitted {} ports; the lighthouse returned only {} probe results; the remaining {missing} were not probed (possibly truncated by permission max_targets or lighthouse per-task limits)",
                                submitted_ports.len(),
                                result.targets.len()
                            ),
                        );
                }
                let tally = outcome_tally(&result);
                let verdict = direction_conclusion(&result, &tally).verdict;
                let target_facts = reachability_facts(lighthouse, &result, verdict.token());
                let direction = lighthouse_direction_fact(
                    lighthouse,
                    Some(result.vantage_id.as_str()),
                    verdict,
                    Some(result.observed_source_ip.as_str()),
                    result.binding.as_ref(),
                    None,
                );
                let external_section = external_section(
                    lighthouse,
                    &result,
                    &inbound_hits,
                    inbound_observer_available,
                    capture_window,
                );
                (finding, target_facts, direction, external_section)
            }
            Err(error) => {
                log::warn!(
                    "event=LightClaimFailed lighthouse={} kind={} probe_id={} class={} detail={}",
                    lighthouse_label(lighthouse),
                    lighthouse.kind.trim(),
                    lighthouse.probe_id,
                    error.kind.as_str(),
                    log_safe_detail(&error.detail),
                );
                let verdict = claim_failure_direction(&error).verdict;
                let direction = lighthouse_direction_fact(
                    lighthouse,
                    None,
                    verdict,
                    None,
                    None,
                    Some(error.kind.as_str()),
                );
                (
                    unavailable_finding(lighthouse, &error),
                    Vec::new(),
                    direction,
                    None,
                )
            }
        };
        facts.extend(target_facts);
        let mut external_finding = None;
        if let Some(section) = external_section {
            external_facts.probes.push(section.probe);
            external_facts.targets.extend(section.targets);
            external_facts.claims.extend(section.claims);
            external_facts.results.extend(section.results);
            external_finding = Some(section.finding);
        }
        if let Some(direction) = direction_fact {
            directions.push(direction);
        }
        let mut finding = tag_network_exposure(finding, task.network_exposure_level);
        if truncated_ports > 0 {
            finding = finding.limit_en(
                format!(
                    "本机发现 {unique_port_count} 个可测 TCP IPv4 监听端口，本次按单任务上限提交前 {} 个；其余 {truncated_ports} 个未探测",
                    submitted_ports.len()
                ),
                format!(
                    "Found {unique_port_count} testable TCP IPv4 listening ports; submitted the first {} under the per-task limit; the remaining {truncated_ports} were not probed",
                    submitted_ports.len()
                ),
            );
        }
        findings.push(finding);
        if let Some(external_finding) = external_finding {
            findings.push(tag_network_exposure(
                external_finding,
                task.network_exposure_level,
            ));
        }
    }
    (findings, facts, directions, external_facts)
}

/// 把一次灯塔实测结果转成结构化可访问性事实（逐目标）。
///
/// 值域向契约闭集收口：outcome / binding_outcome 不在闭集内时分别回落 `unknown` / 省略，
/// 端口 0 或无 vantage 的条目直接跳过 —— 不让一条脏数据拖死整份扩展事实。
fn reachability_facts(
    lighthouse: &ProbeLighthouse,
    result: &LightProbeResult,
    direction: &str,
) -> Vec<wist_contracts::extended_fact::ExposureReachabilityFact> {
    use wist_contracts::extended_fact::{
        BINDING_OUTCOMES, ExposureReachabilityFact, REACHABILITY_OUTCOMES,
    };
    let vantage_id = if !result.vantage_id.trim().is_empty() {
        result.vantage_id.trim().to_string()
    } else {
        lighthouse.vantage_id.trim().to_string()
    };
    if vantage_id.is_empty() {
        return Vec::new();
    }
    let local_ipv4 = local_ipv4_addresses();
    let attribution = classify_attribution(
        &result.observed_source_ip,
        &local_ipv4,
        result.binding.as_ref(),
    );
    let vantage_kind = Some(lighthouse.kind.trim())
        .filter(|value| !value.is_empty())
        .map(str::to_string);
    let lighthouse_id = Some(lighthouse.lighthouse_id.trim())
        .filter(|value| !value.is_empty())
        .map(str::to_string);
    let observed_source_ip = Some(result.observed_source_ip.trim())
        .filter(|value| !value.is_empty())
        .map(str::to_string);
    let vantage_network = effective_vantage_network(lighthouse).map(str::to_string);
    let binding = result.binding.as_ref();
    let binding_outcome = binding.and_then(|binding| {
        let outcome = binding.outcome.trim();
        BINDING_OUTCOMES
            .contains(&outcome)
            .then(|| outcome.to_string())
    });
    let binding_port = binding.map(|binding| binding.port).filter(|port| *port > 0);
    result
        .targets
        .iter()
        .filter_map(|target| {
            if target.port == 0 {
                return None;
            }
            let proto = if target.proto.trim().is_empty() {
                "tcp".to_string()
            } else {
                target.proto.trim().to_string()
            };
            let family = if target.family.trim().is_empty() {
                "v4".to_string()
            } else {
                target.family.trim().to_string()
            };
            let outcome = if REACHABILITY_OUTCOMES.contains(&target.outcome.trim()) {
                target.outcome.trim().to_string()
            } else {
                "unknown".to_string()
            };
            Some(ExposureReachabilityFact {
                vantage_id: vantage_id.clone(),
                vantage_kind: vantage_kind.clone(),
                lighthouse_id: lighthouse_id.clone(),
                proto,
                family,
                port: target.port,
                outcome,
                observed_source_ip: observed_source_ip.clone(),
                egress_attribution: Some(attribution.to_string()),
                binding_outcome: binding_outcome.clone(),
                binding_port,
                vantage_network: vantage_network.clone(),
                direction: Some(direction.to_string()),
            })
        })
        .collect()
}

/// 入站 SYN 命中本机的归属依据。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InboundMatchKind {
    /// 灯塔本地源 IP + 源端口完全匹配（NAT 未改写源元组）。
    SourceTuple,
    /// 探测信标匹配（TTL 跳数 + DSCP）。
    ProbeMarker,
    /// 旧灯塔（无信标）：源端口/端口+时间窗兼容匹配。
    Legacy,
}

impl InboundMatchKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::SourceTuple => "source_tuple",
            Self::ProbeMarker => "probe_marker",
            Self::Legacy => "legacy",
        }
    }
}

/// 本机观测窗口（本机时钟）：灯塔认领前启动观测 → 认领结束。用于避开灯塔/本机时钟偏差。
type CaptureWindow = Option<(time::OffsetDateTime, time::OffsetDateTime)>;

/// 外部目标与时间窗内本机入站 SYN 的匹配结果。
#[derive(Debug, Clone)]
struct ExternalInboundMatch {
    /// `confirmed` / `unconfirmed` / `not_exposed`。
    terminated_at_host: &'static str,
    /// 命中无法唯一归属（多条候选，或同一 SYN 被多个外部目标共享）。
    ambiguous: bool,
    /// 结果本身可验证（TCP IPv4、时间窗合法、新灯塔已落实信标）；不可验证时不能往
    /// `not_exposed` 靠。
    verifiable: bool,
    match_kind: Option<InboundMatchKind>,
    marker_hops: Option<u8>,
    dscp_cleared: bool,
    local_port: Option<u16>,
    local_inbound: String,
    /// 命中入站 SYN 的观测 TTL / TOS（证明/证伪证据用）。
    hit_ttl: Option<u8>,
    hit_tos: Option<u8>,
    /// 命中入站 SYN 的源 `ip:port`（识别 NAT 改写用）。
    hit_src: Option<String>,
    /// 同一认领的探针目标探测地址就是灯塔观测到的本机地址（`observed_source_ip`），
    /// 外部目标地址与之相同且该端口已被探针目标确认本机入站 SYN：
    /// 外部地址:端口就是已确认终止在本机的地址:端口。
    probe_target_confirmed: bool,
    /// 窗口内存在端口（或映射端口）匹配、但未被源元组/信标归属的入站 SYN；
    /// 此时不能判 `not_exposed`，保持 `unconfirmed` 并记录观测到的 TTL/TOS。
    port_hit_unattributed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ExternalCandidateHit {
    index: usize,
    kind: InboundMatchKind,
    /// 目的端口命中候选端口集合（来自 port_mappings 或外部端口本身）。
    /// 同一 SYN 优先归属到端口命中的结果，避免同 IP 多端口结果互相争抢。
    port_matched: bool,
    marker_hops: Option<u8>,
    dscp_cleared: bool,
}

fn parse_rfc3339_utc(value: &str) -> Option<time::OffsetDateTime> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }
    time::OffsetDateTime::parse(trimmed, &time::format_description::well_known::Rfc3339).ok()
}

/// 某个外部端口对应的本机候选端口（来自 `port_mappings` 提示；无映射时为空）。
fn external_mapping_ports(target: &LightExternalTarget, external_port: u16) -> Vec<u16> {
    let mut ports: Vec<u16> = target
        .port_mappings
        .iter()
        .filter(|mapping| {
            mapping.proto.trim().is_empty() || mapping.proto.trim().eq_ignore_ascii_case("tcp")
        })
        .filter(|mapping| mapping.external_port == external_port)
        .map(|mapping| mapping.internal_port)
        .filter(|port| *port != 0)
        .collect();
    ports.sort_unstable();
    ports.dedup();
    ports
}

#[derive(Debug, Clone)]
struct ExternalCandidateSearch {
    hits: Vec<ExternalCandidateHit>,
    /// 结果本身可验证（TCP IPv4、时间窗合法、新灯塔已应用信标）。
    /// 不可验证时不能因 0 命中就判定 `not_exposed`。
    verifiable: bool,
    /// 窗口内目的端口命中候选端口集合、但未被源元组/信标归属的入站 SYN 索引。
    port_matched_hits: Vec<usize>,
}

/// 计算某条外部目标结果在时间窗内的候选本机入站 SYN。
///
/// 判定规则：
/// 1. 灯塔本地源 IP + 源端口完全匹配 → 归属（`SourceTuple`，NAT 保留源元组）；
/// 2. 探测信标：`1 ≤ marker.ttl − hit.ttl ≤ 64`（跳数）且 DSCP 高 6 位相等 → 归属
///    （`ProbeMarker`；DSCP 被清零时退回 TTL 并标记 `dscp_cleared`）；
/// 3. 旧灯塔（无 `source_ip`/`probe_marker`）：维持源端口/目的端口+时间窗兼容匹配（`Legacy`）。
///
/// 时间窗对齐：灯塔的 `started_at`/`finished_at` 是**灯塔时钟**，与本机 `observed_at` 的时钟偏差
/// 可能把真实到达的 SYN 挤出只有几毫秒的窗口。信标 / 源元组都是本次认领内唯一的值，因此它们
/// 还接受本机观测窗口（`capture_window`：认领前启动观测到认领结束）内的命中；旧灯塔无法唯一
/// 归属，仍只按目标窗口匹配。
///
/// 三种候选都带 `port_matched`：信标匹配不强制目的端口命中（端口映射未知时也能到达），
/// 但后续全局归属会优先保留端口命中的候选（见 [`external_inbound_matches`]）。
fn external_candidate_hits(
    target: &LightExternalTarget,
    result: &LightExternalTargetResult,
    inbound_hits: &[InboundSyn],
    capture_window: CaptureWindow,
) -> ExternalCandidateSearch {
    let mapping_ports = external_mapping_ports(target, result.port);
    let proto = result.proto.trim();
    let family = result.family.trim();
    let tcp_ipv4 = (proto.is_empty() || proto == "tcp") && (family.is_empty() || family == "v4");
    if !tcp_ipv4 || result.port == 0 {
        // 非 TCP IPv4 目标 / 无效端口：本机 SYN 观测不适用，不能判「未到达」。
        return ExternalCandidateSearch {
            hits: Vec::new(),
            verifiable: false,
            port_matched_hits: Vec::new(),
        };
    }
    let candidates: Vec<u16> = if mapping_ports.is_empty() {
        vec![result.port]
    } else {
        mapping_ports
    };
    let Some((start, end)) = parse_rfc3339_utc(&result.started_at)
        .zip(parse_rfc3339_utc(&result.finished_at))
        .filter(|(start, end)| start <= end)
    else {
        // 时间窗缺失/非法：无法对齐入站 SYN，保底不确认。
        return ExternalCandidateSearch {
            hits: Vec::new(),
            verifiable: false,
            port_matched_hits: Vec::new(),
        };
    };
    let source_ip = result
        .source_ip
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let has_marker = result.probe_marker.is_some();
    let legacy = !has_marker && source_ip.is_none();
    // 新灯塔（带 source_ip）但信标未落实：无法可靠区分 NAT 改写，不判定 not_exposed。
    let verifiable = !(source_ip.is_some() && !has_marker);
    let mut matched: Vec<ExternalCandidateHit> = Vec::new();
    // 端口匹配但未被归属的入站 SYN：用于阻止把「窗口内确有该端口的入站 SYN，只是
    // 信标/源元组没对上」误判成 `not_exposed`（本机无暴露面）。
    let mut port_matched_hits: Vec<usize> = Vec::new();
    for (index, hit) in inbound_hits.iter().enumerate() {
        let in_target_window = hit.observed_at >= start && hit.observed_at <= end;
        let in_capture_window = capture_window
            .is_some_and(|(from, to)| hit.observed_at >= from && hit.observed_at <= to);
        if !in_target_window && !in_capture_window {
            continue;
        }
        let port_matched = candidates.contains(&hit.dst_port);
        if port_matched {
            port_matched_hits.push(index);
        }
        let source_tuple = source_ip.is_some_and(|ip| hit.src_ip.to_string() == ip)
            && result.source_port == Some(hit.src_port);
        if source_tuple {
            matched.push(ExternalCandidateHit {
                index,
                kind: InboundMatchKind::SourceTuple,
                port_matched,
                marker_hops: None,
                dscp_cleared: false,
            });
            continue;
        }
        if let Some(marker) = result.probe_marker.as_ref() {
            let hops = i16::from(marker.ttl) - i16::from(hit.ttl);
            if (1..=64).contains(&hops) {
                let expected_dscp = marker.tos & 0xFC;
                let observed_dscp = hit.tos & 0xFC;
                if expected_dscp != 0 && observed_dscp == expected_dscp {
                    matched.push(ExternalCandidateHit {
                        index,
                        kind: InboundMatchKind::ProbeMarker,
                        port_matched,
                        marker_hops: Some(hops as u8),
                        dscp_cleared: false,
                    });
                    continue;
                }
                if expected_dscp != 0 && observed_dscp == 0 {
                    // DSCP 被中间设备清零：退回 TTL 信标（低置信，报告标注）。
                    matched.push(ExternalCandidateHit {
                        index,
                        kind: InboundMatchKind::ProbeMarker,
                        port_matched,
                        marker_hops: Some(hops as u8),
                        dscp_cleared: true,
                    });
                    continue;
                }
            }
        }
        // 旧灯塔兼容：没有 source_ip/probe_marker 时维持原匹配（只认灯塔目标时间窗）。
        if legacy && in_target_window {
            let source_matches = result
                .source_port
                .is_none_or(|source_port| hit.src_port == source_port);
            if source_matches && port_matched {
                matched.push(ExternalCandidateHit {
                    index,
                    kind: InboundMatchKind::Legacy,
                    port_matched: true,
                    marker_hops: None,
                    dscp_cleared: false,
                });
            }
        }
    }
    let port_matched_hits: Vec<usize> = port_matched_hits
        .into_iter()
        .filter(|index| !matched.iter().any(|candidate| candidate.index == *index))
        .collect();
    ExternalCandidateSearch {
        hits: matched,
        verifiable,
        port_matched_hits,
    }
}

/// 把 IP 文本归一化为可比较形式（去除空白；IPv4-mapped IPv6 还原为 IPv4）。
fn normalized_ip(text: &str) -> Option<IpAddr> {
    let parsed: IpAddr = text.trim().parse().ok()?;
    Some(match parsed {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        other => other,
    })
}

/// 两个地址文本是否同一主机地址（容错 IPv4-mapped IPv6 / 空白；都解析不了时退回字符串相等）。
fn is_same_host_address(left: &str, right: &str) -> bool {
    let left = left.trim();
    let right = right.trim();
    if left.is_empty() || right.is_empty() {
        return false;
    }
    match (normalized_ip(left), normalized_ip(right)) {
        (Some(a), Some(b)) => a == b,
        _ => left == right,
    }
}

/// 本机地址（`external_ip == observed_source_ip`）的外部探测预期连接数（按本机候选端口计数）。
///
/// 灯塔 `probe_external_targets` 对每个外部地址:端口单独发起 TCP connect；其中地址就是本机的
/// 那些结果，其 SYN 也会落在本机同端口的入站观测里（即使信标被路径改写/未匹配）。
/// 这些 SYN 不能再被拿去当作其它主机地址外部目标的「端口匹配未归属入站 SYN」。
fn self_external_probe_port_counts(result: &LightProbeResult) -> Vec<(u16, usize)> {
    let observed_source_ip = result.observed_source_ip.trim();
    let mut counts: Vec<(u16, usize)> = Vec::new();
    for target in &result.external_targets {
        if !is_same_host_address(target.ip.trim(), observed_source_ip) {
            continue;
        }
        for item in &target.results {
            let proto = item.proto.trim();
            let family = item.family.trim();
            if !(proto.is_empty() || proto == "tcp") || !(family.is_empty() || family == "v4") {
                continue;
            }
            if item.port == 0 {
                continue;
            }
            let mapping_ports = external_mapping_ports(target, item.port);
            let candidates: Vec<u16> = if mapping_ports.is_empty() {
                vec![item.port]
            } else {
                mapping_ports
            };
            for port in candidates {
                if let Some(entry) = counts.iter_mut().find(|(existing, _)| *existing == port) {
                    entry.1 += 1;
                } else {
                    counts.push((port, 1));
                }
            }
        }
    }
    counts
}

/// 同一认领里被探针目标（灯塔探测 `observed_source_ip`）确认到达本机的端口与命中索引。
fn probe_target_confirmed_hits(
    result: &LightProbeResult,
    inbound_hits: &[InboundSyn],
) -> Vec<(u16, usize)> {
    let mut confirmed: Vec<(u16, usize)> = Vec::new();
    for target in &result.targets {
        if !target_is_tcp_ipv4(target) {
            continue;
        }
        let outcome = target.outcome.trim();
        if !matches!(outcome, "reachable" | "refused") {
            continue;
        }
        if confirmed.iter().any(|(port, _)| *port == target.port) {
            continue;
        }
        if let Some(index) = inbound_hits
            .iter()
            .position(|hit| hit.dst_port == target.port)
        {
            confirmed.push((target.port, index));
        }
    }
    confirmed
}

/// 把整份外部目标结果与本机入站 SYN 对齐（§18.5），做全局唯一归属。
///
/// - 恰好 1 条候选（且未被其它外部目标共享）+ `outcome=reachable` → `confirmed`；
/// - 外部目标地址与 `observed_source_ip` 相同（同一主机地址）、且该端口已被同认领的
///   探针目标确认本机入站 SYN + `outcome=reachable`（且不是 shared）→ `confirmed`
///   （探针目标确认优先于外部候选的歧义；`probe_target_confirmed=true`）；
/// - 多条候选 / 被共享 / 命中存在但 outcome 非 reachable → `unconfirmed`；
/// - 窗口内有端口（或映射端口）匹配、但未被源元组/信标归属、也不是探针目标已认领的入站 SYN
///   （或 shared 地址已有探针目标确认）→ `unconfirmed`（不得判 `not_exposed`）；其它主机地址的
///   目标先扣除本机地址外部探测的预期连接数（按端口），超过预算的才算未归属 SYN；
/// - 其它 0 候选 + 观测器可用 + 时间窗可验证 → `not_exposed`；
/// - 观测不可用或时间窗不可验证 → `unconfirmed`。
fn external_inbound_matches(
    result: &LightProbeResult,
    inbound_hits: &[InboundSyn],
    observer_available: bool,
    capture_window: CaptureWindow,
) -> Vec<Vec<ExternalInboundMatch>> {
    let mut candidates: Vec<Vec<ExternalCandidateSearch>> = result
        .external_targets
        .iter()
        .map(|target| {
            target
                .results
                .iter()
                .map(|item| external_candidate_hits(target, item, inbound_hits, capture_window))
                .collect()
        })
        .collect();
    let probe_target_hits = probe_target_confirmed_hits(result, inbound_hits);
    let claimed_by_probe_target: Vec<usize> =
        probe_target_hits.iter().map(|(_, index)| *index).collect();
    let self_probe_port_counts = self_external_probe_port_counts(result);
    let observed_source_ip = result.observed_source_ip.trim();
    let mut claim_counts = vec![0usize; inbound_hits.len()];
    // 同一 SYN 若被端口命中的候选认领，则丢弃仅信标命中（端口未命中）的认领：
    // 同 IP 多端口结果共享同一信标，靠目的端口优先区分，避免互相争抢导致全歧义。
    let mut port_claimed = vec![false; inbound_hits.len()];
    for target_candidates in &candidates {
        for search in target_candidates {
            for hit in &search.hits {
                if hit.port_matched {
                    port_claimed[hit.index] = true;
                }
            }
        }
    }
    for target_candidates in candidates.iter_mut() {
        for search in target_candidates {
            search
                .hits
                .retain(|hit| hit.port_matched || !port_claimed[hit.index]);
        }
    }
    for target_candidates in &candidates {
        for search in target_candidates {
            for hit in &search.hits {
                claim_counts[hit.index] += 1;
            }
        }
    }
    let explained_by_claims: Vec<bool> = (0..inbound_hits.len())
        .map(|index| claimed_by_probe_target.contains(&index) || claim_counts[index] > 0)
        .collect();
    result
        .external_targets
        .iter()
        .zip(candidates.drain(..))
        .map(|(target, target_candidates)| {
            target
                .results
                .iter()
                .zip(target_candidates)
                .map(|(item, search)| {
                    let mapping_ports = external_mapping_ports(target, item.port);
                    let local_port_hint = (mapping_ports.len() == 1).then(|| mapping_ports[0]);
                    let candidate_ports: Vec<u16> = if mapping_ports.is_empty() {
                        vec![item.port]
                    } else {
                        mapping_ports.clone()
                    };
                    let verifiable = search.verifiable;
                    let port_matched_hits = search.port_matched_hits;
                    let hit_candidates = search.hits;
                    let first = hit_candidates.first().copied();
                    let unique = hit_candidates.len() == 1;
                    let reachable = item.outcome.trim() == "reachable";
                    let confirmed_terminated = reachable
                        && unique
                        && first.is_some_and(|candidate| claim_counts[candidate.index] == 1);
                    // 同一认领的探针目标探测的是灯塔观测到的本机地址（`observed_source_ip`）：
                    // 外部目标地址与之相同、且该端口已被探针目标确认本机入站 SYN 时，
                    // 外部地址:端口就是已确认终止在本机的地址:端口（不能判 not_exposed，
                    // 否则同一报告里 `exposure.reachability` confirmed 与外部节矛盾）。
                    // 这条交叉确认不依赖源元组/信标，优先于外部候选的歧义。
                    let external_ip = target.ip.trim();
                    let same_host_address = is_same_host_address(external_ip, observed_source_ip);
                    let sharing_shared = target.sharing.trim() == "shared";
                    let probe_target_hit = same_host_address
                        .then(|| {
                            probe_target_hits
                                .iter()
                                .find(|(port, _)| candidate_ports.contains(port))
                                .map(|(_, index)| *index)
                        })
                        .flatten();
                    let cross_confirmed =
                        reachable && !sharing_shared && probe_target_hit.is_some();
                    // 已有唯一候选直接确认时保留原归属依据（信标/源元组）；其余情况用
                    // 探针目标交叉确认（`probe_target_confirmed=true`）。
                    let probe_target_confirmed = cross_confirmed && !confirmed_terminated;
                    let ambiguous = !probe_target_confirmed
                        && (hit_candidates.len() > 1
                            || (unique
                                && first
                                    .is_some_and(|candidate| claim_counts[candidate.index] > 1)));
                    // 端口（或映射后本地端口）匹配、但未被源元组/信标归属、也不是探针目标
                    // 或其它外部候选已认领的入站 SYN：窗口内确实出现过该端口的入站 SYN，
                    // 只是归属依据没对上 → 只能 unconfirmed，不得判未到达本机。
                    // - 本机地址的外部目标：这些 SYN 就是它自己的探测连接（信标被改写），
                    //   保留了就是本机地址:端口有入站 SYN 的证据；
                    // - 其它主机地址的外部目标：先扣除本机地址外部探测的预期连接数
                    //   （按端口），超过预算的才算真的无法解释。
                    let port_matched_unclaimed: Vec<usize> = port_matched_hits
                        .iter()
                        .copied()
                        .filter(|index| !explained_by_claims[*index])
                        .collect();
                    let unexplained_port_hit = if !hit_candidates.is_empty() {
                        None
                    } else if same_host_address {
                        port_matched_unclaimed.first().copied()
                    } else {
                        let allowance: usize = candidate_ports
                            .iter()
                            .map(|port| {
                                self_probe_port_counts
                                    .iter()
                                    .find(|(existing, _)| existing == port)
                                    .map(|(_, count)| *count)
                                    .unwrap_or(0)
                            })
                            .sum();
                        port_matched_unclaimed.get(allowance).copied()
                    };
                    let probe_target_reachable_hit =
                        reachable.then_some(probe_target_hit).flatten();
                    // sharing=shared：不推断该 IP 独占属于本机；但同地址:端口已有本机
                    // 入站 SYN（探针目标确认）时也不能读成「未暴露」，保持 unconfirmed。
                    let port_hit_unattributed = !cross_confirmed
                        && hit_candidates.is_empty()
                        && (unexplained_port_hit.is_some()
                            || (sharing_shared && probe_target_reachable_hit.is_some()));
                    let not_exposed = observer_available
                        && verifiable
                        && hit_candidates.is_empty()
                        && !cross_confirmed
                        && !port_hit_unattributed;
                    let terminated_at_host = if confirmed_terminated || cross_confirmed {
                        "confirmed"
                    } else if not_exposed {
                        "not_exposed"
                    } else {
                        "unconfirmed"
                    };
                    let evidence_hit_index = first
                        .filter(|_| !probe_target_confirmed)
                        .map(|candidate| candidate.index)
                        .or_else(|| {
                            if probe_target_confirmed {
                                probe_target_hit
                            } else if port_hit_unattributed {
                                unexplained_port_hit.or(probe_target_reachable_hit)
                            } else {
                                None
                            }
                        });
                    let hit = evidence_hit_index.map(|index| &inbound_hits[index]);
                    let local_port = hit.map(|hit| hit.dst_port).or(local_port_hint);
                    let local_inbound = if !observer_available {
                        "unavailable".to_string()
                    } else if let Some(hit) = hit {
                        format!("syn_from_{}:{}", hit.src_ip, hit.src_port)
                    } else {
                        "not_observed".to_string()
                    };
                    ExternalInboundMatch {
                        terminated_at_host,
                        ambiguous,
                        verifiable,
                        match_kind: (!probe_target_confirmed && unique)
                            .then(|| first.map(|candidate| candidate.kind))
                            .flatten(),
                        marker_hops: (!probe_target_confirmed && unique)
                            .then(|| first.and_then(|candidate| candidate.marker_hops))
                            .flatten(),
                        dscp_cleared: !probe_target_confirmed
                            && unique
                            && first.is_some_and(|candidate| candidate.dscp_cleared),
                        local_port,
                        local_inbound,
                        hit_ttl: hit.map(|hit| hit.ttl),
                        hit_tos: hit.map(|hit| hit.tos),
                        hit_src: hit.map(|hit| format!("{}:{}", hit.src_ip, hit.src_port)),
                        probe_target_confirmed,
                        port_hit_unattributed,
                    }
                })
                .collect()
        })
        .collect()
}

/// 外部地址可访问性报告节（`exposure.external_reachability`）；无外部目标时省略。
/// 报告正文超出时需要收敛的列表长度（完整逐目标证据仍在 `rows`）。
const EXTERNAL_DETAIL_LIST_LIMIT: usize = 8;

/// 外部目标实测的证明/证伪素材（只在报告正文里用）。
#[derive(Debug, Clone)]
struct ExternalEvidenceItem {
    label: String,
    outcome: String,
    terminated_at_host: &'static str,
    ambiguous: bool,
    verifiable: bool,
    match_kind: Option<InboundMatchKind>,
    marker_hops: Option<u8>,
    dscp_cleared: bool,
    local_port: Option<u16>,
    local_inbound: String,
    hit_ttl: Option<u8>,
    hit_tos: Option<u8>,
    hit_src: Option<String>,
    /// 同一认领的探针目标已在相同本机地址:端口确认入站 SYN（归因依据不是 wire token）。
    probe_target_confirmed: bool,
    /// 窗口内存在端口匹配但未被归属的入站 SYN（保持 unconfirmed，不得读作未暴露）。
    port_hit_unattributed: bool,
    marker: Option<(u8, u8)>,
    source_ip: Option<String>,
    source_port: Option<u16>,
    latency_ms: u64,
    started_at: String,
    finished_at: String,
}

fn nonempty_string(value: &str) -> Option<String> {
    let trimmed = value.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

fn external_join_limited(items: &[String]) -> String {
    if items.len() <= EXTERNAL_DETAIL_LIST_LIMIT {
        items.join("、")
    } else {
        format!(
            "{} 等 {} 个",
            items[..EXTERNAL_DETAIL_LIST_LIMIT].join("、"),
            items.len()
        )
    }
}

fn external_marker_text(marker: Option<(u8, u8)>) -> String {
    match marker {
        Some((ttl, tos)) => format!("ttl={ttl} tos={tos}（DSCP {}）", tos >> 2),
        None => "无（旧灯塔）".to_string(),
    }
}

fn external_marker_text_en(marker: Option<(u8, u8)>) -> String {
    match marker {
        Some((ttl, tos)) => format!("ttl={ttl} tos={tos} (DSCP {})", tos >> 2),
        None => "none (legacy lighthouse)".to_string(),
    }
}

/// 归属依据一句话（含观测到的 TTL/TOS 与跳数）。
fn external_match_text(item: &ExternalEvidenceItem, english: bool) -> String {
    if item.probe_target_confirmed {
        return if english {
            "same-claim probe target on the same host address confirmed an inbound SYN for this port (probe_target_confirmed=true)".to_string()
        } else {
            "同一认领的探针目标（同本机地址）在该端口已确认本机入站 SYN（probe_target_confirmed=true）".to_string()
        };
    }
    match item.match_kind {
        Some(InboundMatchKind::SourceTuple) => {
            if english {
                "source IP+port fully matched (NAT kept the source tuple); inbound_match=source_tuple"
                    .to_string()
            } else {
                "源 IP+源端口完全匹配（NAT 未改写源元组）；inbound_match=source_tuple".to_string()
            }
        }
        Some(InboundMatchKind::ProbeMarker) => {
            let mut parts: Vec<String> = Vec::new();
            if let (Some((base_ttl, _)), Some(hit_ttl), Some(hops)) =
                (item.marker, item.hit_ttl, item.marker_hops)
            {
                if english {
                    parts.push(format!(
                        "inbound TTL={hit_ttl} (hops {hops} = {base_ttl} - {hit_ttl})"
                    ));
                } else {
                    parts.push(format!(
                        "入站 TTL={hit_ttl}（跳数 {hops} = {base_ttl} − {hit_ttl}）"
                    ));
                }
            }
            if item.dscp_cleared {
                parts.push(if english {
                    "DSCP cleared by an intermediate device, fell back to the TTL marker"
                        .to_string()
                } else {
                    "DSCP 被中间设备清零，退回 TTL 信标".to_string()
                });
            } else if let Some(hit_tos) = item.hit_tos {
                parts.push(if english {
                    format!("TOS={hit_tos} (DSCP {})", hit_tos >> 2)
                } else {
                    format!("TOS={hit_tos}（DSCP {}）", hit_tos >> 2)
                });
            }
            let suffix = if english {
                "probe marker matched, unique in window (inbound_match=probe_marker)"
            } else {
                "探测信标匹配，窗口内唯一（inbound_match=probe_marker）"
            };
            if parts.is_empty() {
                suffix.to_string()
            } else if english {
                format!("{}, {suffix}", parts.join(", "))
            } else {
                format!("{}；{suffix}", parts.join("、"))
            }
        }
        Some(InboundMatchKind::Legacy) => {
            if english {
                "legacy lighthouse: time window + destination port match; inbound_match=legacy"
                    .to_string()
            } else {
                "旧灯塔：时间窗 + 目的端口匹配；inbound_match=legacy".to_string()
            }
        }
        None => {
            if english {
                "uniquely attributed in window".to_string()
            } else {
                "窗口内唯一归属".to_string()
            }
        }
    }
}

/// 无法确认（`terminated_at_host=unconfirmed`）的原因。
fn external_unconfirmed_reason(
    item: &ExternalEvidenceItem,
    observer_available: bool,
    english: bool,
) -> String {
    if !observer_available {
        return if english {
            "local inbound observation unavailable (requires elevated raw-socket capture: root/CAP_NET_RAW on Linux or Administrator on Windows), inbound SYN could not be compared".to_string()
        } else {
            "本机入站观测不可用（需要提权原始套接字：Linux root/CAP_NET_RAW 或 Windows 管理员），无法比对入站 SYN".to_string()
        };
    }
    if item.ambiguous {
        return if english {
            "multiple inbound SYN candidates or shared with another external target, cannot be uniquely attributed (inbound_ambiguous=true)".to_string()
        } else {
            "多条入站 SYN 候选或与其它外部目标共享同一条 SYN，无法唯一归属（inbound_ambiguous=true）".to_string()
        };
    }
    if !item.verifiable {
        return if english {
            "target is not verifiable (non-TCP/IPv4, missing or invalid time window, or new lighthouse without a probe marker)".to_string()
        } else {
            "目标不可验证（非 TCP/IPv4、时间窗缺失或非法，或新灯塔未落实探测信标）".to_string()
        };
    }
    if item.outcome != "reachable" {
        if item.port_hit_unattributed {
            return if english {
                format!(
                    "outcome={} is not reachable; a port-matched inbound SYN was observed but not attributed, so it is not evidence of termination",
                    item.outcome
                )
            } else {
                format!(
                    "outcome={} 非 reachable；虽然观测到端口匹配的入站 SYN 但无法归属，不作为终止本机证据",
                    item.outcome
                )
            };
        }
        return if item.match_kind.is_some() {
            if english {
                format!(
                    "an inbound SYN matched, but outcome={} is not reachable, so it is not evidence of termination",
                    item.outcome
                )
            } else {
                format!(
                    "已匹配到入站 SYN，但 outcome={} 非 reachable，不作为终止本机证据",
                    item.outcome
                )
            }
        } else if english {
            format!(
                "outcome={} is not reachable and no attributable inbound SYN was observed",
                item.outcome
            )
        } else {
            format!(
                "outcome={} 非 reachable，且未观测到可归属的入站 SYN",
                item.outcome
            )
        };
    }
    if item.port_hit_unattributed {
        let hit = match (item.hit_src.as_deref(), item.hit_ttl, item.hit_tos) {
            (Some(src), Some(ttl), Some(tos)) => format!("{src}（ttl={ttl} tos={tos}）"),
            (Some(src), _, _) => src.to_string(),
            _ => "源未知".to_string(),
        };
        let hit_en = match (item.hit_src.as_deref(), item.hit_ttl, item.hit_tos) {
            (Some(src), Some(ttl), Some(tos)) => format!("{src} (ttl={ttl} tos={tos})"),
            (Some(src), _, _) => src.to_string(),
            _ => "source unknown".to_string(),
        };
        return if english {
            format!(
                "a port-matched inbound SYN was observed in the probe window ({hit_en}), but neither the source tuple nor the probe marker ({}) matched: cannot attribute, stays unconfirmed (must not be read as not exposed)",
                external_marker_text_en(item.marker)
            )
        } else {
            format!(
                "探测窗口内观测到端口匹配的入站 SYN（{hit}），但源元组与探测信标（{}）均未匹配：无法归属，保持 unconfirmed（不得读作未暴露）",
                external_marker_text(item.marker)
            )
        };
    }
    if english {
        "no uniquely attributable inbound SYN matched in the probe window".to_string()
    } else {
        "探测窗口内未匹配到可唯一归属的入站 SYN".to_string()
    }
}

fn push_claim_section(
    out: &mut String,
    heading: &str,
    claim_prefix: &str,
    evidence_prefix: &str,
    items: &[(String, String)],
) {
    if items.is_empty() {
        return;
    }
    out.push('\n');
    out.push_str(heading);
    for (claim, evidence) in items {
        out.push_str(&format!(
            "\n- {claim_prefix}{claim}\n  {evidence_prefix}{evidence}"
        ));
    }
}

/// 一次灯塔的外部地址实测投影：报告节 + v4 结构化事实素材。
struct ExternalSection {
    finding: Finding,
    probe: wist_contracts::extended_fact::ExposureExternalProbeFact,
    targets: Vec<wist_contracts::extended_fact::ExposureExternalTargetFact>,
    results: Vec<wist_contracts::extended_fact::ExposureExternalReachabilityFact>,
    claims: Vec<wist_contracts::extended_fact::ExposureExternalClaimFact>,
}

/// 报告节（只取 finding）；测试与报告路径使用。
#[cfg(test)]
fn finding_from_external_targets(
    lighthouse: &ProbeLighthouse,
    result: &LightProbeResult,
    inbound_hits: &[InboundSyn],
    observer_available: bool,
) -> Option<Finding> {
    external_section(lighthouse, result, inbound_hits, observer_available, None).map(|s| s.finding)
}

/// 外部地址实测：报告节 + 扩展事实（v4）。
fn external_section(
    lighthouse: &ProbeLighthouse,
    result: &LightProbeResult,
    inbound_hits: &[InboundSyn],
    observer_available: bool,
    capture_window: CaptureWindow,
) -> Option<ExternalSection> {
    if result.external_targets.is_empty() {
        return None;
    }
    let vantage_kind = lighthouse.kind.trim();
    let mut rows: Vec<Row> = Vec::new();
    let mut total_results = 0usize;
    let mut reachable = 0usize;
    let mut confirmed = 0usize;
    let mut not_exposed = 0usize;
    let mut targets_without_results = 0usize;
    let mut unmeasured_targets = 0usize;
    let mut scan_summaries: Vec<String> = Vec::new();
    let mut has_partial_scan = false;
    let mut ambiguous_matches = 0usize;
    let mut evidence_items: Vec<ExternalEvidenceItem> = Vec::new();
    let mut zero_open_port_addresses: Vec<(String, String)> = Vec::new();
    let mut unmeasured_addresses: Vec<(String, String)> = Vec::new();
    let inbound_matches =
        external_inbound_matches(result, inbound_hits, observer_available, capture_window);
    for (target_index, target) in result.external_targets.iter().enumerate() {
        let ip = target.ip.trim();
        let external_kind = if target.kind.trim().is_empty() {
            "unknown"
        } else {
            target.kind.trim()
        };
        let sharing = if target.sharing.trim().is_empty() {
            "unknown"
        } else {
            target.sharing.trim()
        };
        let port_source = if target.port_source.trim().is_empty() {
            "unknown"
        } else {
            target.port_source.trim()
        };
        if let Some(scan) = target.scan.as_ref() {
            if matches!(scan.state.trim(), "partial" | "failed" | "pending") || scan.truncated {
                has_partial_scan = true;
            }
            let detail = scan.detail.trim();
            scan_summaries.push(format!(
                "external_ip={ip}; port_source={port_source}; scan_state={}; truncated={}; open_ports_count={}; scanned_at={}; scan_expires_at={}{}",
                scan.state.trim(),
                scan.truncated,
                scan.open_ports_count,
                scan.scanned_at.trim(),
                scan.expires_at.trim(),
                if detail.is_empty() {
                    String::new()
                } else {
                    format!("; detail={detail}")
                },
            ));
        } else if target.results.is_empty() {
            scan_summaries.push(format!(
                "external_ip={ip}; port_source={port_source}; scan_state=none"
            ));
        }
        if target.results.is_empty() {
            targets_without_results += 1;
            // 扫描已完成且确认无开放端口 → 没东西可测，不算“缺失结果”；
            // 其余空结果（pending/partial/failed/无扫描/有端口却无结果）属于未测，
            // 存在未测地址时不能下“本机无暴露面”结论。
            let confirmed_no_open_ports = target.scan.as_ref().is_some_and(|scan| {
                matches!(scan.state.trim(), "cache_hit" | "scanned")
                    && scan.open_ports_count == 0
                    && !scan.truncated
            });
            if !confirmed_no_open_ports {
                unmeasured_targets += 1;
                let state = target
                    .scan
                    .as_ref()
                    .map(|scan| scan.state.trim().to_string())
                    .filter(|state| !state.is_empty())
                    .unwrap_or_else(|| "none".to_string());
                unmeasured_addresses.push((ip.to_string(), state));
            } else {
                let state = target
                    .scan
                    .as_ref()
                    .map(|scan| scan.state.trim().to_string())
                    .unwrap_or_default();
                zero_open_port_addresses.push((ip.to_string(), state));
            }
        }
        for (result_index, item) in target.results.iter().enumerate() {
            total_results += 1;
            let outcome = if item.outcome.trim().is_empty() {
                "unknown"
            } else {
                item.outcome.trim()
            };
            let matched = &inbound_matches[target_index][result_index];
            if matched.ambiguous {
                ambiguous_matches += 1;
            }
            let terminated_at_host = matched.terminated_at_host;
            if outcome == "reachable" {
                reachable += 1;
            }
            if terminated_at_host == "confirmed" {
                confirmed += 1;
            }
            if terminated_at_host == "not_exposed" {
                not_exposed += 1;
            }
            let proto = if item.proto.trim().is_empty() {
                "tcp"
            } else {
                item.proto.trim()
            };
            let family = if item.family.trim().is_empty() {
                "v4"
            } else {
                item.family.trim()
            };
            let local_port = matched
                .local_port
                .map(|port| port.to_string())
                .unwrap_or_else(|| "unknown".to_string());
            let mut note = format!(
                "external_ip={ip}; external_port={}; external_kind={external_kind}; external_sharing={sharing}; local_port={local_port}; terminated_at_host={terminated_at_host}; local_inbound={}; port_source={port_source}",
                item.port, matched.local_inbound,
            );
            if let Some(kind) = matched.match_kind {
                note.push_str(&format!("; inbound_match={}", kind.as_str()));
            }
            if matched.probe_target_confirmed {
                note.push_str("; probe_target_confirmed=true");
            }
            if matched.port_hit_unattributed {
                note.push_str("; port_matched_syn_unattributed=true");
                if let Some(ttl) = matched.hit_ttl {
                    note.push_str(&format!("; hit_ttl={ttl}"));
                }
                if let Some(tos) = matched.hit_tos {
                    note.push_str(&format!("; hit_tos={tos}"));
                }
            }
            if let Some(hops) = matched.marker_hops {
                note.push_str(&format!("; marker_hops={hops}"));
            }
            if matched.dscp_cleared {
                note.push_str("; dscp_cleared=true");
            }
            if let Some(scan) = target.scan.as_ref() {
                if !scan.state.trim().is_empty() {
                    note.push_str(&format!("; scan_state={}", scan.state.trim()));
                }
                if !scan.scanned_at.trim().is_empty() {
                    note.push_str(&format!("; scanned_at={}", scan.scanned_at.trim()));
                }
                if !scan.expires_at.trim().is_empty() {
                    note.push_str(&format!("; scan_expires_at={}", scan.expires_at.trim()));
                }
            }
            note.push_str(&format!("; vantage={}", result.vantage_id.trim()));
            if !vantage_kind.is_empty() {
                note.push_str(&format!("; vantage_kind={vantage_kind}"));
            }
            if !lighthouse.lighthouse_id.trim().is_empty() {
                note.push_str(&format!(
                    "; lighthouse_id={}",
                    lighthouse.lighthouse_id.trim()
                ));
            }
            if matched.ambiguous {
                note.push_str("; inbound_ambiguous=true");
            }
            note.push_str(&format!(
                "; observed_source_ip={}; latency_ms={}; started_at={}; finished_at={}; side_effect=tcp_handshake_only",
                result.observed_source_ip.trim(),
                item.latency_ms,
                item.started_at.trim(),
                item.finished_at.trim(),
            ));
            if let Some(detail) = item
                .detail
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
            {
                note.push_str(&format!("; detail={detail}"));
            }
            let note_en = note.clone();
            rows.push(
                Row::new(
                    format!("{proto}/{family}/{ip}:{}", item.port),
                    outcome,
                    note,
                )
                .note_en(note_en),
            );
            evidence_items.push(ExternalEvidenceItem {
                label: format!("{proto}/{family}/{ip}:{}", item.port),
                outcome: outcome.to_string(),
                terminated_at_host,
                ambiguous: matched.ambiguous,
                verifiable: matched.verifiable,
                match_kind: matched.match_kind,
                marker_hops: matched.marker_hops,
                dscp_cleared: matched.dscp_cleared,
                local_port: matched.local_port,
                local_inbound: matched.local_inbound.clone(),
                hit_ttl: matched.hit_ttl,
                hit_tos: matched.hit_tos,
                hit_src: matched.hit_src.clone(),
                probe_target_confirmed: matched.probe_target_confirmed,
                port_hit_unattributed: matched.port_hit_unattributed,
                marker: item.probe_marker.as_ref().map(|m| (m.ttl, m.tos)),
                source_ip: item.source_ip.clone(),
                source_port: item.source_port,
                latency_ms: item.latency_ms,
                started_at: item.started_at.trim().to_string(),
                finished_at: item.finished_at.trim().to_string(),
            });
        }
    }
    let network = lighthouse_display_label(
        lighthouse,
        Some(result.vantage_id.as_str()),
        Some(result.observed_source_ip.as_str()),
    );
    let network_en = lighthouse_display_label_en(
        lighthouse,
        Some(result.vantage_id.as_str()),
        Some(result.observed_source_ip.as_str()),
    );
    let all_not_exposed = total_results > 0
        && confirmed == 0
        && not_exposed == total_results
        && !has_partial_scan
        && unmeasured_targets == 0
        && observer_available;
    let (status, title, title_en) = if total_results == 0 {
        (
            Status::Unknown,
            format!(
                "外部地址可访问性实测未返回结果（{network}，{} 个外部地址）",
                result.external_targets.len()
            ),
            format!(
                "External address reachability not measured: no probe results ({network_en}, {} external addresses)",
                result.external_targets.len()
            ),
        )
    } else if all_not_exposed {
        (
            Status::Ok,
            format!(
                "外部地址可访问性实测（{network}）：{total_results} 个目标可访问 {reachable}，本机无暴露面"
            ),
            format!(
                "External address reachability ({network_en}): {total_results} targets, {reachable} reachable, no host exposure"
            ),
        )
    } else {
        (
            Status::Ok,
            format!(
                "外部地址可访问性实测（{network}）：{total_results} 个目标可访问 {reachable}（确认到达本机 {confirmed}）"
            ),
            format!(
                "External address reachability ({network_en}): {total_results} targets, {reachable} reachable ({confirmed} confirmed at host)"
            ),
        )
    };
    let unconfirmed_results = total_results
        .saturating_sub(confirmed)
        .saturating_sub(not_exposed);
    let vantage_label = {
        let id = result.vantage_id.trim();
        if id.is_empty() {
            lighthouse_label(lighthouse).to_string()
        } else {
            id.to_string()
        }
    };
    let observed_source = result.observed_source_ip.trim();
    let mut proof: Vec<(String, String)> = Vec::new();
    let mut proof_en: Vec<(String, String)> = Vec::new();
    let mut disproof: Vec<(String, String)> = Vec::new();
    let mut disproof_en: Vec<(String, String)> = Vec::new();
    let mut undecided: Vec<(String, String)> = Vec::new();
    let mut undecided_en: Vec<(String, String)> = Vec::new();
    let confirmed_items: Vec<&ExternalEvidenceItem> = evidence_items
        .iter()
        .filter(|item| item.terminated_at_host == "confirmed")
        .collect();
    for item in &confirmed_items {
        let local_port = item
            .local_port
            .map(|port| port.to_string())
            .unwrap_or_else(|| "unknown".to_string());
        let (inbound, inbound_en) = match item.local_inbound.strip_prefix("syn_from_") {
            Some(rest) => (
                format!("本机入站 SYN {rest} → 本机:{local_port}"),
                format!("local inbound SYN {rest} -> host:{local_port}"),
            ),
            None => (
                "本机入站 SYN 观测缺失".to_string(),
                "local inbound SYN observation missing".to_string(),
            ),
        };
        proof.push((
            format!(
                "{} 经 NAT/转发终止在本机（terminated_at_host=confirmed）",
                item.label
            ),
            format!(
                "灯塔 {vantage_label}（观测源 {observed_source}）窗口 {}..{} 探测 {}（{} ms）；目标信标 {}；{inbound}，{}",
                item.started_at,
                item.finished_at,
                item.outcome,
                item.latency_ms,
                external_marker_text(item.marker),
                external_match_text(item, false),
            ),
        ));
        proof_en.push((
            format!(
                "{} terminates on this host via NAT/forwarding (terminated_at_host=confirmed)",
                item.label
            ),
            format!(
                "lighthouse {vantage_label} (observed source {observed_source}) window {}..{} probe {} ({} ms); target marker {}; {inbound_en}, {}",
                item.started_at,
                item.finished_at,
                item.outcome,
                item.latency_ms,
                external_marker_text_en(item.marker),
                external_match_text(item, true),
            ),
        ));
    }
    let reachable_not_exposed: Vec<&ExternalEvidenceItem> = evidence_items
        .iter()
        .filter(|item| item.terminated_at_host == "not_exposed" && item.outcome == "reachable")
        .collect();
    if !reachable_not_exposed.is_empty() {
        let labels: Vec<String> = reachable_not_exposed
            .iter()
            .map(|item| match item.marker {
                Some((_, tos)) => format!("{}（DSCP {}）", item.label, tos >> 2),
                None => item.label.clone(),
            })
            .collect();
        let labels_en: Vec<String> = reachable_not_exposed
            .iter()
            .map(|item| match item.marker {
                Some((_, tos)) => format!("{} (DSCP {})", item.label, tos >> 2),
                None => item.label.clone(),
            })
            .collect();
        disproof.push((
            format!(
                "其余 {} 个可访问的外部 IP:端口 终止在本机",
                reachable_not_exposed.len()
            ),
            format!(
                "{}在各自探测窗口内均无可归属本机入站 SYN（也没有未被探针目标解释的端口匹配入站 SYN）→ terminated_at_host=not_exposed（可访问 ≠ 终止在本机，可能停在客户其他主机 / LB / 反代 / NAT）",
                external_join_limited(&labels)
            ),
        ));
        disproof_en.push((
            format!(
                "The remaining {} reachable external IP:port(s) terminate on this host",
                reachable_not_exposed.len()
            ),
            format!(
                "no attributable inbound SYN (and no port-matched inbound SYN unexplained by the probe targets) was observed for {} within each probe window -> terminated_at_host=not_exposed (reachable does not mean terminated on this host; it may stop at another customer host, LB, reverse proxy or NAT)",
                external_join_limited(&labels_en)
            ),
        ));
    }
    let unreachable_not_exposed: Vec<&ExternalEvidenceItem> = evidence_items
        .iter()
        .filter(|item| item.terminated_at_host == "not_exposed" && item.outcome != "reachable")
        .collect();
    if !unreachable_not_exposed.is_empty() {
        let labels: Vec<String> = unreachable_not_exposed
            .iter()
            .map(|item| format!("{}({})", item.label, item.outcome))
            .collect();
        disproof.push((
            format!(
                "其余 {} 个探测不可访问的外部 IP:端口 终止在本机",
                unreachable_not_exposed.len()
            ),
            format!(
                "{} outcome 非 reachable 且窗口内无可归属入站 SYN → terminated_at_host=not_exposed",
                external_join_limited(&labels)
            ),
        ));
        disproof_en.push((
            format!(
                "The remaining {} unreachable external IP:port(s) terminate on this host",
                unreachable_not_exposed.len()
            ),
            format!(
                "{} had a non-reachable outcome and no attributable inbound SYN -> terminated_at_host=not_exposed",
                external_join_limited(&labels)
            ),
        ));
    }
    let nat_rewrites: Vec<String> = confirmed_items
        .iter()
        .filter(|item| !item.probe_target_confirmed)
        .filter(|item| item.match_kind != Some(InboundMatchKind::SourceTuple))
        .filter_map(|item| {
            let source_ip = item.source_ip.as_deref()?.trim();
            let source_port = item.source_port?;
            let hit_src = item.hit_src.as_deref()?;
            Some(format!(
                "灯塔 {source_ip}:{source_port} → 本机观测 {hit_src}"
            ))
        })
        .collect();
    let nat_rewrites_en: Vec<String> = confirmed_items
        .iter()
        .filter(|item| !item.probe_target_confirmed)
        .filter(|item| item.match_kind != Some(InboundMatchKind::SourceTuple))
        .filter_map(|item| {
            let source_ip = item.source_ip.as_deref()?.trim();
            let source_port = item.source_port?;
            let hit_src = item.hit_src.as_deref()?;
            Some(format!(
                "lighthouse {source_ip}:{source_port} -> local observation {hit_src}"
            ))
        })
        .collect();
    if !nat_rewrites.is_empty() {
        disproof.push((
            "源 IP + 源端口可用于归属本机".to_string(),
            format!(
                "{} 个确认目标的灯塔源元组与本机观测不一致（{}），源端口/IP 经 NAT 改写 → 源元组不能作为通用归属依据，改用探测信标（TTL 跳数 + DSCP）",
                nat_rewrites.len(),
                external_join_limited(&nat_rewrites)
            ),
        ));
        disproof_en.push((
            "Source IP + source port can attribute traffic to this host".to_string(),
            format!(
                "{} confirmed target(s) show a lighthouse source tuple that differs from the local observation ({}); the source port/IP was rewritten by NAT -> the source tuple cannot attribute traffic in general; the TTL hop + DSCP probe marker is used instead",
                nat_rewrites_en.len(),
                external_join_limited(&nat_rewrites_en)
            ),
        ));
    }
    if !zero_open_port_addresses.is_empty() {
        let entries: Vec<String> = zero_open_port_addresses
            .iter()
            .map(|(ip, state)| format!("{ip}（{state}）"))
            .collect();
        let entries_en: Vec<String> = zero_open_port_addresses
            .iter()
            .map(|(ip, state)| format!("{ip} ({state})"))
            .collect();
        disproof.push((
            format!(
                "{} 个扫描无开放端口的外部地址存在暴露",
                zero_open_port_addresses.len()
            ),
            format!(
                "{} 扫描状态 open_ports_count=0、truncated=false，未提交端口探测",
                external_join_limited(&entries)
            ),
        ));
        disproof_en.push((
            format!(
                "{} external address(es) with no open ports are exposed",
                zero_open_port_addresses.len()
            ),
            format!(
                "{} scan state open_ports_count=0, truncated=false, no port probe submitted",
                external_join_limited(&entries_en)
            ),
        ));
    }
    if total_results > 0 {
        disproof.push((
            "本机其他端口无暴露、且归属已确认到应用层".to_string(),
            "端口集有界（外部端口来自扫描缓存 / 资产提示或端口映射，未做全端口扫描）；仅观测 TCP SYN 握手，无应用层验证；本报告只出证据，不做安全判定".to_string(),
        ));
        disproof_en.push((
            "No other port on this host is exposed, and exposure is confirmed at the application layer"
                .to_string(),
            "the port set is bounded (external ports come from the scan cache / asset hints / port mappings; no full port scan); only the TCP SYN handshake is observed with no application-layer validation; this report provides evidence only and makes no security judgment"
                .to_string(),
        ));
    }
    for item in evidence_items
        .iter()
        .filter(|item| item.terminated_at_host == "unconfirmed")
    {
        undecided.push((
            format!(
                "{} 是否终止在本机（terminated_at_host=unconfirmed）",
                item.label
            ),
            format!(
                "{}；outcome={}；目标信标 {}",
                external_unconfirmed_reason(item, observer_available, false),
                item.outcome,
                external_marker_text(item.marker),
            ),
        ));
        undecided_en.push((
            format!(
                "whether {} terminates on this host (terminated_at_host=unconfirmed)",
                item.label
            ),
            format!(
                "{}; outcome={}; target marker {}",
                external_unconfirmed_reason(item, observer_available, true),
                item.outcome,
                external_marker_text_en(item.marker),
            ),
        ));
    }
    if !unmeasured_addresses.is_empty() {
        let entries: Vec<String> = unmeasured_addresses
            .iter()
            .map(|(ip, state)| format!("{ip}（{state}）"))
            .collect();
        undecided.push((
            format!(
                "{} 个外部地址是否有暴露面（未测）",
                unmeasured_addresses.len()
            ),
            format!(
                "{} 没有可探测结果且扫描未确认无开放端口（scan_state=pending/partial/failed、truncated 或无扫描）",
                external_join_limited(&entries)
            ),
        ));
        undecided_en.push((
            format!(
                "whether {} external address(es) are exposed (not measured)",
                unmeasured_addresses.len()
            ),
            format!(
                "{} have no probe results and the scan did not confirm zero open ports (scan_state=pending/partial/failed, truncated, or no scan)",
                external_join_limited(&entries)
            ),
        ));
    }
    if has_partial_scan {
        undecided.push((
            "部分外部地址的端口扫描已完整完成".to_string(),
            "存在 scan_state=pending/partial/failed 或 truncated=true 的地址，其端口集不代表全部开放端口".to_string(),
        ));
        undecided_en.push((
            "All external address port scans completed".to_string(),
            "some addresses have scan_state=pending/partial/failed or truncated=true, so their port set does not represent all open ports".to_string(),
        ));
    }
    let mut detail = String::new();
    let mut detail_en = String::new();
    if total_results == 0 {
        detail.push_str(&format!(
            "结论：灯塔返回了 {} 个外部地址但没有可探测结果（扫描失败/无开放端口/无端口提示）；这不是「未暴露」。",
            result.external_targets.len()
        ));
        detail_en.push_str(&format!(
            "Conclusion: the lighthouse returned {} external address(es) but no probe results (scan failed / no open ports / no port hints); this is not 'not exposed'.",
            result.external_targets.len()
        ));
    } else if all_not_exposed {
        detail.push_str(&format!(
            "结论：{total_results} 个外部地址端口实测结果中 {reachable} 个 reachable；本机入站观测（观测器可用）未收到可归属到本机的入站 SYN（0 条匹配）；判定这些可访问连接未终止在本机（可能停在客户其他主机 / LB / 反代 / NAT），本机在这些外部地址:端口上无暴露面。"
        ));
        detail_en.push_str(&format!(
            "Conclusion: of {total_results} external address port probe results, {reachable} were reachable; local inbound observation (observer available) saw no attributable inbound SYN (0 matches); the reachable connections did not terminate on this host (likely another customer host, LB, reverse proxy or NAT); this host has no exposure on these external address:ports."
        ));
    } else if confirmed > 0 {
        let exposed_labels = confirmed_items
            .iter()
            .map(|item| item.label.clone())
            .collect::<Vec<_>>()
            .join("、");
        detail.push_str(&format!(
            "结论：本机对互联网暴露面：确认暴露 {confirmed} 个端口（{exposed_labels}）；{total_results} 个外部地址端口实测结果中 {reachable} 个 reachable：确认到达本机 {confirmed} 个、判定未到达本机 {not_exposed} 个、无法确认 {unconfirmed_results} 个；可访问不等于终止在本机（可能是客户其他主机 / LB / 反代 / NAT）。"
        ));
        detail_en.push_str(&format!(
            "Conclusion: this host's internet exposure: {confirmed} port(s) confirmed exposed ({exposed_labels}); of {total_results} external address port probe results, {reachable} were reachable: {confirmed} confirmed at host, {not_exposed} judged not reaching this host, {unconfirmed_results} unconfirmed; reachability does not prove termination on this host (could be another customer host, LB, reverse proxy or NAT)."
        ));
    } else {
        detail.push_str(&format!(
            "结论：{total_results} 个外部地址端口实测结果中 {reachable} 个 reachable：确认到达本机 {confirmed} 个、判定未到达本机 {not_exposed} 个、无法确认 {unconfirmed_results} 个；可访问不等于终止在本机（可能是客户其他主机 / LB / 反代 / NAT）。"
        ));
        detail_en.push_str(&format!(
            "Conclusion: of {total_results} external address port probe results, {reachable} were reachable: {confirmed} confirmed at host, {not_exposed} judged not reaching this host, {unconfirmed_results} unconfirmed; reachability does not prove termination on this host (could be another customer host, LB, reverse proxy or NAT)."
        ));
    }
    push_claim_section(&mut detail, "证明：", "命题：", "证据：", &proof);
    push_claim_section(&mut detail, "证伪：", "命题：", "证据：", &disproof);
    push_claim_section(&mut detail, "未决：", "命题：", "证据：", &undecided);
    push_claim_section(&mut detail_en, "Proof:", "Claim: ", "Evidence: ", &proof_en);
    push_claim_section(
        &mut detail_en,
        "Disproof:",
        "Claim: ",
        "Evidence: ",
        &disproof_en,
    );
    push_claim_section(
        &mut detail_en,
        "Undecided:",
        "Claim: ",
        "Evidence: ",
        &undecided_en,
    );
    detail.push_str(&format!(
        "\n观测：灯塔 {}（模式：{}，任务号 {}）；外部地址 {} 个；结果 {} 个（确认到达本机 {} 个，未到达本机 {} 个）；窗口 {} .. {}",
        result.vantage_id.trim(),
        human_mode(result.mode.trim()),
        result.probe_id,
        result.external_targets.len(),
        total_results,
        confirmed,
        not_exposed,
        result.started_at.trim(),
        result.finished_at.trim(),
    ));
    detail_en.push_str(&format!(
        "\nObservation: lighthouse {} (mode: {}, task {}); {} external address(es); {} result(s) ({} confirmed at host, {} not reaching host); window {} .. {}",
        result.vantage_id.trim(),
        human_mode_en(result.mode.trim()),
        result.probe_id,
        result.external_targets.len(),
        total_results,
        confirmed,
        not_exposed,
        result.started_at.trim(),
        result.finished_at.trim(),
    ));
    if !observer_available && total_results > 0 {
        detail.push_str("\n本机入站观测：不可用（需要提权原始套接字：Linux root/CAP_NET_RAW 或 Windows 管理员）→ terminated_at_host 保持 unconfirmed");
        detail_en.push_str("\nLocal inbound observation: unavailable (requires elevated raw-socket capture: root/CAP_NET_RAW on Linux or Administrator on Windows) → terminated_at_host stays unconfirmed");
    }
    if ambiguous_matches > 0 {
        detail.push_str(&format!(
            "\n本机入站观测：{ambiguous_matches} 个目标端口的本机 SYN 候选重叠或与其它外部目标共享，无法唯一归属 → terminated_at_host 保持 unconfirmed"
        ));
        detail_en.push_str(&format!(
            "\nLocal inbound observation: {ambiguous_matches} target result(s) had overlapping or shared inbound SYN candidates that cannot be uniquely attributed → terminated_at_host stays unconfirmed"
        ));
    }
    if !scan_summaries.is_empty() {
        let summary = scan_summaries.join(" | ");
        detail.push_str("\n扫描：");
        detail.push_str(&summary);
        detail_en.push_str("\nScan: ");
        detail_en.push_str(&summary);
    }
    if total_results > COMPACT_PORT_SUMMARY_THRESHOLD {
        let summary = rows
            .iter()
            .map(|row| format!("{}={}", row.label, row.value))
            .collect::<Vec<_>>()
            .join(",");
        detail.push_str("\n外部地址结果：");
        detail.push_str(&summary);
        detail_en.push_str("\nExternal address results: ");
        detail_en.push_str(&summary);
    }
    let mut finding = Finding::new("exposure.external_reachability", status, title, detail)
        .title_en(title_en)
        .detail_en(detail_en)
        .rows(rows)
        .coverage(Coverage::new(total_results, 0, targets_without_results))
        .limit_en(
            "外部地址来自客户资产快照（Atlas），可能不全；端口集有界（常见候选端口集或映射提示），不代表全端口扫描",
            "External addresses come from the customer asset snapshot (Atlas) and may be incomplete; the port set is bounded (common candidate ports or hints) and does not represent a full port scan",
        )
        .limit_en(
            "外部端口扫描缓存有 TTL；scan_state=pending/partial/failed 或 truncated=true 不得读成「未暴露」",
            "The external port scan cache has a TTL; scan_state=pending/partial/failed or truncated=true must not be read as 'not exposed'",
        )
        .limit_en(
            "端口映射仅作本机端口匹配提示，不是归属证明；无映射时按外部端口匹配本机入站 SYN 目的端口",
            "Port mappings are only local-port matching hints, not proof of ownership; without a mapping the external port is matched against the inbound SYN destination port",
        )
        .limit_en(
            "可访问不等于终止在本机：只有 reachable 且唯一匹配到本机入站 SYN（目标时间窗内，唯一信标/源元组还可用本机观测窗口避开时钟偏差）才 terminated_at_host=confirmed；同一认领的探针目标已在相同本机地址:端口确认入站 SYN 时同样 confirmed；存在端口匹配但信标/源元组未匹配的入站 SYN 时保持 unconfirmed；只有不存在任何端口匹配入站 SYN、观测器可用且时间窗可验证时才 terminated_at_host=not_exposed；多条候选/观测不可用保持 unconfirmed",
            "Reachable does not mean terminated on this host: only reachable plus a unique matching inbound SYN (within the target time window; the unique probe marker/source tuple may also use the local capture window to tolerate clock skew) is terminated_at_host=confirmed; a same-claim probe target that already confirmed an inbound SYN on the same host address:port also confirms it; a port-matched inbound SYN whose source tuple/probe marker did not match stays unconfirmed; only zero port-matched inbound SYN with the observer available and a verifiable window is terminated_at_host=not_exposed; multiple candidates or an unavailable observer stays unconfirmed",
        )
        .limit_en(
            "sharing=shared 的地址不推断该 IP 独占属于本机；时间窗缺失/非法或旧灯塔无信标时保持 unconfirmed（时钟偏差由本机观测窗口兜底）",
            "For sharing=shared, this host does not claim exclusive ownership of the IP; a missing/invalid time window or a legacy lighthouse without a probe marker keeps it unconfirmed (clock skew is covered by the local capture window)",
        )
        .limit_en(
            "探测方式 tcp_handshake_only：只发起 TCP 连接，成功则握手后立即关闭，不发送应用层数据",
            "Probe method tcp_handshake_only: only initiates a TCP connection; on success the handshake is closed immediately with no application data sent",
        )
        .hint("外部地址可访问性按源元组或探测信标（TTL+DSCP）归属本机；同一认领的探针目标已在相同本机地址:端口确认时直接确认；存在端口匹配但未归属的入站 SYN 时不判「未到达本机」；本报告只出证据，不做安全判定")
        .hint_en("Combine external address reachability with the customer external address snapshot, scan state and local inbound SYN evidence; the same-claim probe target confirming the same host address:port confirms it; a port-matched but unattributed inbound SYN is never judged as not reaching this host; this report provides evidence only and makes no security judgment");
    if has_partial_scan {
        finding = finding.limit_en(
            "存在扫描不完整/尚未完成/失败/截断的外部地址：scan_state 与 scan.truncated 如实标记，不代表该地址未暴露",
            "Some external addresses have partial/pending/failed/truncated scans: scan_state and scan.truncated are reported as observed and do not mean the address is not exposed",
        );
    }
    let mut claims = Vec::new();
    for (claim, evidence) in &proof {
        claims.push(wist_contracts::extended_fact::ExposureExternalClaimFact {
            verdict: "proof".to_string(),
            claim: claim.clone(),
            evidence: evidence.clone(),
        });
    }
    for (claim, evidence) in &disproof {
        claims.push(wist_contracts::extended_fact::ExposureExternalClaimFact {
            verdict: "disproof".to_string(),
            claim: claim.clone(),
            evidence: evidence.clone(),
        });
    }
    for (claim, evidence) in &undecided {
        claims.push(wist_contracts::extended_fact::ExposureExternalClaimFact {
            verdict: "undecided".to_string(),
            claim: claim.clone(),
            evidence: evidence.clone(),
        });
    }
    let nonempty = |value: &str| {
        let trimmed = value.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_string())
    };
    let mode = {
        let raw = result.mode.trim();
        wist_contracts::extended_fact::EXTERNAL_PROBE_MODES
            .contains(&raw)
            .then(|| raw.to_string())
    };
    let probe = wist_contracts::extended_fact::ExposureExternalProbeFact {
        vantage_id: vantage_label.clone(),
        vantage_kind: nonempty(vantage_kind),
        lighthouse_id: nonempty(lighthouse.lighthouse_id.as_str()),
        lighthouse_label: lighthouse_endpoint_display(lighthouse).map(str::to_string),
        vantage_network: effective_vantage_network(lighthouse).map(str::to_string),
        observed_source_ip: nonempty(observed_source),
        probe_id: nonempty(result.probe_id.as_str()),
        mode,
        started_at: nonempty(result.started_at.as_str()),
        finished_at: nonempty(result.finished_at.as_str()),
        coverage: wist_contracts::extended_fact::ExposureCoverageFact {
            read: total_results as u32,
            rejected: 0,
            skipped: targets_without_results as u32,
        },
    };
    Some(ExternalSection {
        finding,
        probe,
        targets: external_target_facts(result),
        results: external_reachability_facts_with_capture(
            lighthouse,
            result,
            inbound_hits,
            observer_available,
            capture_window,
        ),
        claims,
    })
}

/// 外部地址清单（地址粒度，含 0 开放端口被跳过的地址）。
fn external_target_facts(
    result: &LightProbeResult,
) -> Vec<wist_contracts::extended_fact::ExposureExternalTargetFact> {
    use wist_contracts::extended_fact::ExposureExternalTargetFact;
    use wist_contracts::investigation::{
        ADDRESS_SHARING_VALUES, EXTERNAL_ADDRESS_KINDS, EXTERNAL_PORT_SOURCES, EXTERNAL_SCAN_STATES,
    };
    let mut facts = Vec::new();
    for target in &result.external_targets {
        let external_ip = target.ip.trim();
        if external_ip.parse::<Ipv4Addr>().is_err() {
            continue;
        }
        let family = target.family.trim();
        if !family.is_empty() && family != "v4" {
            continue;
        }
        let kind = target.kind.trim();
        let kind = if EXTERNAL_ADDRESS_KINDS.contains(&kind) {
            kind.to_string()
        } else {
            "unknown".to_string()
        };
        let sharing = Some(target.sharing.trim())
            .filter(|value| ADDRESS_SHARING_VALUES.contains(value))
            .map(str::to_string);
        let port_source = target.port_source.trim();
        if !EXTERNAL_PORT_SOURCES.contains(&port_source) {
            continue;
        }
        let scan = target.scan.as_ref();
        let scan_state = scan
            .map(|scan| scan.state.trim())
            .filter(|state| EXTERNAL_SCAN_STATES.contains(state))
            .map(str::to_string);
        let scan_scanned_at = scan
            .map(|scan| scan.scanned_at.trim())
            .filter(|value| !value.is_empty())
            .map(str::to_string);
        let scan_expires_at = scan
            .map(|scan| scan.expires_at.trim())
            .filter(|value| !value.is_empty())
            .map(str::to_string);
        let scan_open_ports_count = scan.map(|scan| scan.open_ports_count as u32);
        let scan_truncated = scan.map(|scan| scan.truncated);
        facts.push(ExposureExternalTargetFact {
            external_ip: external_ip.to_string(),
            family: "v4".to_string(),
            kind,
            sharing,
            port_source: port_source.to_string(),
            scan_state,
            scan_scanned_at,
            scan_expires_at,
            scan_open_ports_count,
            scan_truncated,
        });
    }
    facts
}

/// 把外部地址实测结果转成扩展事实 `external_reachability[]`（v3 起；v4 补逐目标证据）。
/// 测试与旧调用方使用：无本机观测窗口（只按灯塔目标时间窗匹配）。
#[cfg(test)]
fn external_reachability_facts(
    lighthouse: &ProbeLighthouse,
    result: &LightProbeResult,
    inbound_hits: &[InboundSyn],
    observer_available: bool,
) -> Vec<wist_contracts::extended_fact::ExposureExternalReachabilityFact> {
    external_reachability_facts_with_capture(
        lighthouse,
        result,
        inbound_hits,
        observer_available,
        None,
    )
}

fn external_reachability_facts_with_capture(
    lighthouse: &ProbeLighthouse,
    result: &LightProbeResult,
    inbound_hits: &[InboundSyn],
    observer_available: bool,
    capture_window: CaptureWindow,
) -> Vec<wist_contracts::extended_fact::ExposureExternalReachabilityFact> {
    use wist_contracts::extended_fact::{ExposureExternalReachabilityFact, REACHABILITY_OUTCOMES};
    use wist_contracts::investigation::{
        ADDRESS_SHARING_VALUES, EXTERNAL_ADDRESS_KINDS, EXTERNAL_PORT_SOURCES,
        EXTERNAL_SCAN_STATES, EXTERNAL_TERMINATED_AT_HOST,
    };
    let vantage_id = if !result.vantage_id.trim().is_empty() {
        result.vantage_id.trim().to_string()
    } else {
        lighthouse.vantage_id.trim().to_string()
    };
    if vantage_id.is_empty() {
        return Vec::new();
    }
    let vantage_kind = Some(lighthouse.kind.trim())
        .filter(|value| !value.is_empty())
        .map(str::to_string);
    let lighthouse_id = Some(lighthouse.lighthouse_id.trim())
        .filter(|value| !value.is_empty())
        .map(str::to_string);
    let observed_source_ip = Some(result.observed_source_ip.trim())
        .filter(|value| !value.is_empty())
        .map(str::to_string);
    let mut facts = Vec::new();
    let inbound_matches =
        external_inbound_matches(result, inbound_hits, observer_available, capture_window);
    for (target_index, target) in result.external_targets.iter().enumerate() {
        let external_ip = target.ip.trim();
        if external_ip.parse::<Ipv4Addr>().is_err() {
            continue;
        }
        let family = target.family.trim();
        if !family.is_empty() && family != "v4" {
            continue;
        }
        let kind = target.kind.trim();
        let kind = if EXTERNAL_ADDRESS_KINDS.contains(&kind) {
            kind.to_string()
        } else {
            "unknown".to_string()
        };
        let sharing = Some(target.sharing.trim())
            .filter(|value| ADDRESS_SHARING_VALUES.contains(value))
            .map(str::to_string);
        let port_source = target.port_source.trim();
        if !EXTERNAL_PORT_SOURCES.contains(&port_source) {
            continue;
        }
        let scan_state = target
            .scan
            .as_ref()
            .map(|scan| scan.state.trim())
            .filter(|state| EXTERNAL_SCAN_STATES.contains(state))
            .map(str::to_string);
        let scan_expires_at = target
            .scan
            .as_ref()
            .map(|scan| scan.expires_at.trim())
            .filter(|value| !value.is_empty())
            .map(str::to_string);
        for (result_index, item) in target.results.iter().enumerate() {
            if item.port == 0 {
                continue;
            }
            let proto = if item.proto.trim().is_empty() {
                "tcp".to_string()
            } else {
                item.proto.trim().to_string()
            };
            let outcome = if REACHABILITY_OUTCOMES.contains(&item.outcome.trim()) {
                item.outcome.trim().to_string()
            } else {
                "unknown".to_string()
            };
            let matched = &inbound_matches[target_index][result_index];
            let terminated_at_host = matched.terminated_at_host;
            if !EXTERNAL_TERMINATED_AT_HOST.contains(&terminated_at_host) {
                continue;
            }
            let local_port = matched.local_port.filter(|port| *port != 0);
            let marker = item.probe_marker.as_ref().map(|m| (m.ttl, m.tos));
            facts.push(ExposureExternalReachabilityFact {
                vantage_id: vantage_id.clone(),
                vantage_kind: vantage_kind.clone(),
                lighthouse_id: lighthouse_id.clone(),
                external_ip: external_ip.to_string(),
                family: "v4".to_string(),
                kind: kind.clone(),
                sharing: sharing.clone(),
                proto,
                port: item.port,
                outcome,
                local_port,
                terminated_at_host: terminated_at_host.to_string(),
                local_inbound: Some(matched.local_inbound.clone()),
                port_source: port_source.to_string(),
                scan_state: scan_state.clone(),
                scan_expires_at: scan_expires_at.clone(),
                observed_source_ip: observed_source_ip.clone(),
                inbound_match: matched.match_kind.map(|kind| kind.as_str().to_string()),
                marker_ttl: marker.map(|(ttl, _)| ttl),
                marker_tos: marker.map(|(_, tos)| tos),
                marker_hops: matched.marker_hops,
                dscp_cleared: (matched.match_kind == Some(InboundMatchKind::ProbeMarker))
                    .then_some(matched.dscp_cleared),
                inbound_ambiguous: matched.ambiguous.then_some(true),
                latency_ms: Some(item.latency_ms),
                started_at: nonempty_string(item.started_at.trim()),
                finished_at: nonempty_string(item.finished_at.trim()),
                hit_ttl: matched.hit_ttl,
                hit_tos: matched.hit_tos,
                source_ip: item
                    .source_ip
                    .as_deref()
                    .map(str::trim)
                    .filter(|value| value.parse::<std::net::IpAddr>().is_ok())
                    .map(str::to_string),
                source_port: item.source_port.filter(|port| *port > 0),
            });
        }
    }
    facts
}

/// 逐灯塔方向结论事实（认领成功、认领失败都产；无 vantage 标识时跳过）。
fn lighthouse_direction_fact(
    lighthouse: &ProbeLighthouse,
    vantage_override: Option<&str>,
    verdict: DirectionVerdict,
    observed_source_ip: Option<&str>,
    binding: Option<&LightBindingResult>,
    failure_class: Option<&str>,
) -> Option<wist_contracts::extended_fact::ExposureReachabilityDirectionFact> {
    use wist_contracts::extended_fact::{
        BINDING_OUTCOMES, ExposureReachabilityDirectionFact, FAILURE_CLASSES,
    };
    let vantage_id = vantage_override
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| lighthouse.vantage_id.trim());
    if vantage_id.is_empty() {
        return None;
    }
    let nonempty = |value: &str| {
        let trimmed = value.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_string())
    };
    let binding_outcome = binding.and_then(|binding| {
        let outcome = binding.outcome.trim();
        BINDING_OUTCOMES
            .contains(&outcome)
            .then(|| outcome.to_string())
    });
    let binding_port = binding.map(|binding| binding.port).filter(|port| *port > 0);
    let failure_class = failure_class
        .map(str::trim)
        .filter(|value| FAILURE_CLASSES.contains(value))
        .map(str::to_string);
    Some(ExposureReachabilityDirectionFact {
        vantage_id: vantage_id.to_string(),
        vantage_kind: nonempty(&lighthouse.kind),
        lighthouse_id: nonempty(&lighthouse.lighthouse_id),
        vantage_network: effective_vantage_network(lighthouse).map(str::to_string),
        direction: verdict.token().to_string(),
        observed_source_ip: observed_source_ip.and_then(nonempty),
        binding_outcome,
        binding_port,
        failure_class,
    })
}

/// 灯塔标签（报告人话用）：优先 vantage_id，其次 lighthouse_id，旧单灯塔兼容两者为空。
fn lighthouse_label(lighthouse: &ProbeLighthouse) -> &str {
    let vantage = lighthouse.vantage_id.trim();
    if !vantage.is_empty() {
        return vantage;
    }
    let id = lighthouse.lighthouse_id.trim();
    if !id.is_empty() {
        return id;
    }
    "unknown"
}

/// 报告展示用 endpoint：去掉 scheme 与末尾 `/`（如 `https://10.168.0.193:19600` → `10.168.0.193:19600`）。
fn lighthouse_endpoint_display(lighthouse: &ProbeLighthouse) -> Option<&str> {
    let trimmed = lighthouse.endpoint.trim();
    if trimmed.is_empty() {
        return None;
    }
    let trimmed = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed)
        .trim_end_matches('/');
    (!trimmed.is_empty()).then_some(trimmed)
}

/// 灯塔展示标签：带灯塔侧网段与本机观测源 IP，让「与某个网络之间」的方向结论能直接读懂。
///
/// 优先级（用户确认的方案）：
/// 1. 有网段（仅 internal 灯塔生效；internet 忽略）：
///    `internal-DAYU01（灯塔侧 10.168.0.0/24 → 本机 10.158.0.10）`；
/// 2. 无网段有 endpoint：`internal-DAYU01（10.168.0.193:19600 → 本机 10.158.0.10）`；
/// 3. 两者都无：只显示 `internal-DAYU01`（旧任务兼容）。
fn lighthouse_display_label(
    lighthouse: &ProbeLighthouse,
    vantage_override: Option<&str>,
    observed_source_ip: Option<&str>,
) -> String {
    let base = vantage_override
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| lighthouse_label(lighthouse));
    let network = effective_vantage_network(lighthouse);
    let endpoint = lighthouse_endpoint_display(lighthouse);
    let ip = observed_source_ip
        .map(str::trim)
        .filter(|value| !value.is_empty());
    match (network, endpoint, ip) {
        (Some(network), _, Some(ip)) => format!("{base}（灯塔侧 {network} → 本机 {ip}）"),
        (Some(network), _, None) => format!("{base}（灯塔侧 {network}）"),
        (None, Some(endpoint), Some(ip)) => format!("{base}（{endpoint} → 本机 {ip}）"),
        (None, Some(endpoint), None) => format!("{base}（{endpoint}）"),
        (None, None, _) => base.to_string(),
    }
}

/// 灯塔展示标签的英文版（内容与 [`lighthouse_display_label`] 对应）。
fn lighthouse_display_label_en(
    lighthouse: &ProbeLighthouse,
    vantage_override: Option<&str>,
    observed_source_ip: Option<&str>,
) -> String {
    let base = vantage_override
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| lighthouse_label(lighthouse));
    let network = effective_vantage_network(lighthouse);
    let endpoint = lighthouse_endpoint_display(lighthouse);
    let ip = observed_source_ip
        .map(str::trim)
        .filter(|value| !value.is_empty());
    match (network, endpoint, ip) {
        (Some(network), _, Some(ip)) => {
            format!("{base} (lighthouse side {network} → host {ip})")
        }
        (Some(network), _, None) => format!("{base} (lighthouse side {network})"),
        (None, Some(endpoint), Some(ip)) => format!("{base} ({endpoint} → host {ip})"),
        (None, Some(endpoint), None) => format!("{base} ({endpoint})"),
        (None, None, _) => base.to_string(),
    }
}

/// 生成本次认领的探测信标基准 `(ttl_base, tos_base)`。
///
/// TTL base 取 190–205：主机观测值 = base − 跳数，落在常见初始 TTL（64/128/255）
/// 观测区间之间的空档；`tos_base` 在 1–63 内随机，light 按目标序号派生逐目标唯一 DSCP。
fn new_probe_marker() -> Option<(u8, u8)> {
    use ring::rand::{SecureRandom, SystemRandom};
    let rng = SystemRandom::new();
    let mut bytes = [0u8; 2];
    rng.fill(&mut bytes).ok()?;
    let ttl_base = 190 + (bytes[0] % 16);
    let tos_base = (bytes[1] % 63) + 1;
    Some((ttl_base, tos_base))
}

/// 向一台灯塔认领并执行探测（取件号 + 灯塔地址/信任锚）。
async fn claim(
    config: Option<&AgentConfig>,
    lighthouse: &ProbeLighthouse,
    probe_token: &str,
    discovered_ports: &[u16],
    binding_listener: Option<&investigate_binding::BindingListener>,
) -> Result<LightProbeResult, ClaimError> {
    let Some(config) = config else {
        return Err(ClaimError::new_en(
            ClaimFailureKind::Config,
            "没有加载到 agentd 配置，无法识别 [light]",
            "agentd configuration not loaded; cannot find [light]",
        ));
    };
    // 灯塔地址：任务/命令里的优先（多灯塔），否则回落配置 `[light].endpoint`（旧单灯塔）。
    let endpoint = if lighthouse.endpoint.trim().is_empty() {
        config
            .light
            .endpoint
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                ClaimError::new_en(
                    ClaimFailureKind::Config,
                    "任务未带灯塔地址，且未配置 [light].endpoint",
                    "task has no lighthouse endpoint and [light].endpoint is not configured",
                )
            })?
            .to_string()
    } else {
        lighthouse.endpoint.trim().to_string()
    };
    if !(endpoint.starts_with("https://") || endpoint.starts_with("http://")) {
        return Err(ClaimError::new_en(
            ClaimFailureKind::Config,
            format!("灯塔地址必须以 http:// 或 https:// 开头：{endpoint}"),
            format!("lighthouse endpoint must start with http:// or https://: {endpoint}"),
        ));
    }
    if endpoint.starts_with("http://") && !config.light.allow_insecure_http {
        return Err(ClaimError::new_en(
            ClaimFailureKind::Config,
            format!(
                "灯塔地址必须使用 https://（明文 http:// 仅在 [light].allow_insecure_http = true 时允许）：{endpoint}"
            ),
            format!(
                "lighthouse endpoint must use https:// (plaintext http:// is allowed only when [light].allow_insecure_http = true): {endpoint}"
            ),
        ));
    }
    let endpoint = endpoint.trim_end_matches('/');
    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(config.light.timeout_seconds.max(1)))
        .connect_timeout(Duration::from_secs(3))
        // 灯塔响应不应把取件号 / 客户端证书带到另一个地址：不跟随重定向。
        .redirect(reqwest::redirect::Policy::none());
    // 信任锚：任务下发的 `ca_pem` 优先，否则配置 `[light].ca_file`。
    let ca_pem_from_task = lighthouse
        .ca_pem
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    if let Some(ca_pem) = ca_pem_from_task {
        for cert in split_pem_certificates(ca_pem) {
            let certificate = reqwest::Certificate::from_pem(cert.as_bytes()).map_err(|err| {
                ClaimError::new_en(
                    ClaimFailureKind::Config,
                    format!("解析任务下发的灯塔信任锚失败：{err}"),
                    format!("failed to parse task-provided lighthouse trust anchor: {err}"),
                )
            })?;
            builder = builder.add_root_certificate(certificate);
        }
    } else if let Some(ca_file) = config.light.ca_file.as_deref() {
        let pem = fs::read(ca_file).map_err(|err| {
            ClaimError::new_en(
                ClaimFailureKind::Config,
                format!("读取 [light].ca_file {ca_file} 失败：{err}"),
                format!("failed to read [light].ca_file {ca_file}: {err}"),
            )
        })?;
        let certificate = reqwest::Certificate::from_pem(&pem).map_err(|err| {
            ClaimError::new_en(
                ClaimFailureKind::Config,
                format!("解析 [light].ca_file 失败：{err}"),
                format!("failed to parse [light].ca_file: {err}"),
            )
        })?;
        builder = builder.add_root_certificate(certificate);
    }
    // 既有身份体系：有本地客户端证书就出示（灯塔按 URI SAN 核对登记对象 == 认领人）。
    if let Some(identity) = crate::control::enrollment::local_client_identity(config) {
        builder = builder.identity(identity);
    }
    let http = builder.build().map_err(|err| {
        ClaimError::new_en(
            ClaimFailureKind::Other,
            format!("construct light http client failed: {err}"),
            format!("construct light http client failed: {err}"),
        )
    })?;
    let url = format!("{endpoint}/api/v1/agent/probe-tasks:claim");
    let mut claim_body = serde_json::json!({
        "probe_id": lighthouse.probe_id,
        "token": probe_token,
    });
    // 端口是本次暴露面调查发现的：非空时随认领提交（许可没有预置目标端口时灯塔只探测这些）。
    // 空数组不发送，保留与旧版灯塔的兼容（旧版 `ClaimRequest` 是 deny_unknown_fields）。
    if !discovered_ports.is_empty() {
        claim_body["ports"] = serde_json::json!(discovered_ports);
    }
    if let Some(listener) = binding_listener {
        claim_body["binding"] = serde_json::json!({
            "port": listener.port,
            "nonce": listener.nonce,
        });
    }
    // 探测信标基准：light 按外部目标序号派生逐目标唯一的 TTL/DSCP。
    // 旧灯塔 `ClaimRequest` 是 deny_unknown_fields，会拒绝未知字段；
    // 下面对 400/422 去掉该字段重试一次，保证 agentd 先升级也能认领（退回旧归属逻辑）。
    let probe_marker = new_probe_marker();
    if let Some((ttl_base, tos_base)) = probe_marker {
        claim_body["probe_marker"] = serde_json::json!({
            "ttl_base": ttl_base,
            "tos_base": tos_base,
        });
    }
    let mut response = http
        .post(url.as_str())
        .json(&claim_body)
        .send()
        .await
        .map_err(|err| ClaimError::transport(&err))?;
    let mut status = response.status();
    let mut text = response
        .text()
        .await
        .map_err(|err| ClaimError::transport_with("读取灯塔响应失败", &err))?;
    if !status.is_success() && probe_marker.is_some() && matches!(status.as_u16(), 400 | 422) {
        if let Some(object) = claim_body.as_object_mut() {
            object.remove("probe_marker");
        }
        response = http
            .post(url.as_str())
            .json(&claim_body)
            .send()
            .await
            .map_err(|err| ClaimError::transport(&err))?;
        status = response.status();
        text = response
            .text()
            .await
            .map_err(|err| ClaimError::transport_with("读取灯塔响应失败", &err))?;
    }
    if !status.is_success() {
        let detail = serde_json::from_str::<serde_json::Value>(&text)
            .ok()
            .and_then(|value| {
                let code = value.pointer("/error/code").and_then(|v| v.as_str());
                let message = value.pointer("/error/message").and_then(|v| v.as_str());
                match (code, message) {
                    (Some(code), Some(message)) => Some(format!("{code}: {message}")),
                    (None, Some(message)) => Some(message.to_string()),
                    (Some(code), None) => Some(code.to_string()),
                    (None, None) => None,
                }
            })
            .unwrap_or_else(|| text.trim().to_string());
        let body = if detail.is_empty() {
            "no body"
        } else {
            &detail
        };
        return Err(ClaimError::new_en(
            ClaimFailureKind::Rejected,
            format!("灯塔拒绝认领（HTTP {}）：{}", status.as_u16(), body),
            format!(
                "lighthouse rejected claim (HTTP {}): {}",
                status.as_u16(),
                body
            ),
        ));
    }
    let result = serde_json::from_str::<LightProbeResult>(&text).map_err(|err| {
        ClaimError::new_en(
            ClaimFailureKind::Response,
            format!("灯塔认领响应解析失败：{err}"),
            format!("failed to parse lighthouse claim response: {err}"),
        )
    })?;
    validate_probe_result_pair(config, lighthouse, &result).map_err(|(detail, detail_en)| {
        ClaimError::new_en(ClaimFailureKind::Response, detail, detail_en)
    })?;
    // 响应中的目标必须落在本次提交的端口集合内：防止灯塔返回未提交端口的“实测结果”
    // 被写进报告（agentd 不能扩大探测范围）。
    if let Some(unexpected) = result
        .targets
        .iter()
        .map(|target| target.port)
        .find(|port| !discovered_ports.contains(port))
    {
        return Err(ClaimError::new_en(
            ClaimFailureKind::Response,
            format!("灯塔响应包含未提交端口：{unexpected}"),
            format!("lighthouse response contains unsubmitted port: {unexpected}"),
        ));
    }
    Ok(result)
}

/// 灯塔响应的身份字段必须与本次请求对齐（防错配 / 冒充其他灯塔或别的 agent 的结果）。
#[cfg(test)]
fn validate_probe_result(
    config: &AgentConfig,
    lighthouse: &ProbeLighthouse,
    result: &LightProbeResult,
) -> Result<(), String> {
    validate_probe_result_pair(config, lighthouse, result).map_err(|(detail, _)| detail)
}

fn validate_probe_result_pair(
    config: &AgentConfig,
    lighthouse: &ProbeLighthouse,
    result: &LightProbeResult,
) -> Result<(), (String, String)> {
    let expected_probe = lighthouse.probe_id.trim();
    if !expected_probe.is_empty() && result.probe_id.trim() != expected_probe {
        return Err((
            format!(
                "灯塔响应 probe_id 不匹配：期望 {expected_probe}，收到 {}",
                result.probe_id
            ),
            format!(
                "lighthouse response probe_id mismatch: expected {expected_probe}, got {}",
                result.probe_id
            ),
        ));
    }
    let expected_vantage = lighthouse.vantage_id.trim();
    if !expected_vantage.is_empty() && result.vantage_id.trim() != expected_vantage {
        return Err((
            format!(
                "灯塔响应 vantage_id 不匹配：期望 {expected_vantage}，收到 {}",
                result.vantage_id
            ),
            format!(
                "lighthouse response vantage_id mismatch: expected {expected_vantage}, got {}",
                result.vantage_id
            ),
        ));
    }
    if let Some(expected_agent) = config
        .agent
        .agent_id
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        && result.agent_id.trim() != expected_agent
    {
        return Err((
            format!(
                "灯塔响应 agent_id 不匹配：期望 {expected_agent}，收到 {}",
                result.agent_id
            ),
            format!(
                "lighthouse response agent_id mismatch: expected {expected_agent}, got {}",
                result.agent_id
            ),
        ));
    }
    if let Some(expected_env) = config
        .agent
        .environment_id
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        && result.env_id.trim() != expected_env
    {
        return Err((
            format!(
                "灯塔响应 env_id 不匹配：期望 {expected_env}，收到 {}",
                result.env_id
            ),
            format!(
                "lighthouse response env_id mismatch: expected {expected_env}, got {}",
                result.env_id
            ),
        ));
    }
    Ok(())
}

/// 把 PEM bundle 拆成单个证书（每段保留 BEGIN/END）。
fn split_pem_certificates(pem: &str) -> Vec<String> {
    let mut certs = Vec::new();
    for chunk in pem.split("-----END CERTIFICATE-----") {
        let chunk = chunk.trim();
        if chunk.is_empty() {
            continue;
        }
        // 前一段的尾噪（注释/空行）不保留：从 BEGIN 起重新拼。
        if let Some(start) = chunk.find("-----BEGIN CERTIFICATE-----") {
            certs.push(format!("{}\n-----END CERTIFICATE-----\n", &chunk[start..]));
        }
    }
    certs
}

fn local_ipv4_addresses() -> Vec<String> {
    parse_local_ipv4_addresses(&crate::discovery::network::local_ip_addresses())
}

fn parse_local_ipv4_addresses(entries: &[String]) -> Vec<String> {
    entries
        .iter()
        .filter_map(|entry| {
            let cidr = entry.split_whitespace().last()?;
            let ip = cidr.split('/').next()?;
            ip.parse::<Ipv4Addr>().ok().map(|value| value.to_string())
        })
        .collect()
}

/// 出口归属判定（四态）：
/// - `direct_interface`：灯塔观测到的源 IP 在本机地址集合里；
/// - `verified_path`：验证端口挑战应答成功（仅证明该端口上的回程路径）；
/// - `reachable_but_unauthenticated`：验证端口 TCP 可访问但不是 agentd（A 上是另一个服务）；
/// - `egress_only`：只有出站观测，未验证回程归属（NAT/代理/未尝试验证）。
fn classify_attribution(
    observed_source_ip: &str,
    local_ipv4: &[String],
    binding: Option<&LightBindingResult>,
) -> &'static str {
    if local_ipv4.iter().any(|ip| ip == observed_source_ip) {
        return "direct_interface";
    }
    match binding.map(|item| item.outcome.as_str()) {
        Some("verified") => "verified_path",
        Some("unauthenticated") => "reachable_but_unauthenticated",
        _ => "egress_only",
    }
}

/// detail 是给人读的：把枚举 token 翻成中文短语；未知值原样返回。
fn human_egress_attribution(value: &str) -> &str {
    match value {
        "direct_interface" => "源 IP 在本机网卡",
        "verified_path" => "验证端口挑战成功",
        "reachable_but_unauthenticated" => "可访问但非 agentd",
        "egress_only" => "仅出站观测（未验证本机归属）",
        other => other,
    }
}

fn human_binding_outcome(value: &str) -> &str {
    match value {
        "verified" => "验证成功",
        "unauthenticated" => "可访问但非 agentd",
        "timeout" => "超时",
        "unreachable" => "不可访问",
        "unsupported" => "不支持",
        "unknown" => "未知",
        other => other,
    }
}

fn human_mode(value: &str) -> &str {
    match value {
        "existing_listener" => "探测现有监听端口",
        "test_listener" => "探测指定端口",
        other => other,
    }
}

fn human_vantage_kind(value: &str) -> &str {
    match value {
        "internal" => "内网",
        "internet" => "互联网",
        other => other,
    }
}

fn human_egress_attribution_en(value: &str) -> &str {
    match value {
        "direct_interface" => "source IP on host interface",
        "verified_path" => "binding challenge verified",
        "reachable_but_unauthenticated" => "reachable but not agentd",
        "egress_only" => "egress observation only (host ownership unverified)",
        other => other,
    }
}

fn human_binding_outcome_en(value: &str) -> &str {
    match value {
        "verified" => "verified",
        "unauthenticated" => "reachable but not agentd",
        "timeout" => "timed out",
        "unreachable" => "unreachable",
        "unsupported" => "unsupported",
        "unknown" => "unknown",
        other => other,
    }
}

fn human_mode_en(value: &str) -> &str {
    match value {
        "existing_listener" => "probe existing listeners",
        "test_listener" => "probe specified ports",
        other => other,
    }
}

fn human_vantage_kind_en(value: &str) -> &str {
    value
}

/// 逐目标结果计数（灯塔返回的 `outcome` 闭集：reachable / refused / timeout / unreachable / unknown）。
#[derive(Debug, Default, PartialEq, Eq)]
struct OutcomeTally {
    total: usize,
    reachable: usize,
    timeout: usize,
    refused: usize,
    other: usize,
}

fn outcome_tally(result: &LightProbeResult) -> OutcomeTally {
    let mut tally = OutcomeTally {
        total: result.targets.len(),
        ..OutcomeTally::default()
    };
    for target in &result.targets {
        match target.outcome.trim() {
            "reachable" => tally.reachable += 1,
            "timeout" => tally.timeout += 1,
            "refused" => tally.refused += 1,
            _ => tally.other += 1,
        }
    }
    tally
}

/// 与某台灯塔（vantage）所在网络之间的**方向性结论**。
///
/// - 出向（agentd → 灯塔）：认领请求 `probe-tasks:claim` 本身就走这条流，成功即证明能到灯塔网络；
/// - 入向（灯塔 → agentd）：用回连目标与临时验证端口的结果判断。
///
/// 这只是对本次两条流观测的归纳，不是安全判定；`timeout` 仍不等于「未暴露」。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DirectionVerdict {
    /// 出向可访问，入向也能到达（目标可访问 / 端口拒绝说明到达主机）。
    Bidirectional,
    /// 出向可访问，入向整体不通（目标全无响应且验证端口也被挡）。
    OutboundOnly,
    /// 出向可访问，入向仅部分目标/仅验证端口可访问。
    OutboundPartialInbound,
    /// 出向可访问，入向未能确认（未做路径绑定或结果无法归因）。
    OutboundInboundUnconfirmed,
    /// 出向可访问，灯塔未返回目标或认领已到达 HTTP 但未完成实测。
    OutboundInboundUnmeasured,
    /// 出向请求失败（超时 / 建连 / DNS），入向未测。
    OutboundBlocked,
    /// 出向能建连但 TLS / 证书校验失败，入向未测。
    OutboundTlsFailed,
    /// 配置错误 / 未归类失败，方向未确认。
    Unknown,
}

impl DirectionVerdict {
    fn label(self) -> &'static str {
        match self {
            Self::Bidirectional => "可出可入",
            Self::OutboundOnly => "可出不可入",
            Self::OutboundPartialInbound => "可出，入向部分可访问",
            Self::OutboundInboundUnconfirmed => "可出，入向未确认",
            Self::OutboundInboundUnmeasured => "可出，入向未测",
            Self::OutboundBlocked => "不可出，入向未测",
            Self::OutboundTlsFailed => "出向网络可访问但 TLS 失败，入向未测",
            Self::Unknown => "方向未确认",
        }
    }

    fn label_en(self) -> &'static str {
        match self {
            Self::Bidirectional => "outbound and inbound reachable",
            Self::OutboundOnly => "outbound reachable, inbound blocked",
            Self::OutboundPartialInbound => "outbound reachable, inbound partially reachable",
            Self::OutboundInboundUnconfirmed => "outbound reachable, inbound unconfirmed",
            Self::OutboundInboundUnmeasured => "outbound reachable, inbound not measured",
            Self::OutboundBlocked => "outbound blocked, inbound not measured",
            Self::OutboundTlsFailed => {
                "outbound network reachable but TLS failed, inbound not measured"
            }
            Self::Unknown => "direction unconfirmed",
        }
    }

    /// 写入结构化扩展事实的稳定 token。
    fn token(self) -> &'static str {
        use wist_contracts::extended_fact::{
            DIRECTION_BIDIRECTIONAL, DIRECTION_OUTBOUND_BLOCKED,
            DIRECTION_OUTBOUND_INBOUND_UNCONFIRMED, DIRECTION_OUTBOUND_INBOUND_UNMEASURED,
            DIRECTION_OUTBOUND_ONLY, DIRECTION_OUTBOUND_PARTIAL_INBOUND,
            DIRECTION_OUTBOUND_TLS_FAILED, DIRECTION_UNKNOWN,
        };
        match self {
            Self::Bidirectional => DIRECTION_BIDIRECTIONAL,
            Self::OutboundOnly => DIRECTION_OUTBOUND_ONLY,
            Self::OutboundPartialInbound => DIRECTION_OUTBOUND_PARTIAL_INBOUND,
            Self::OutboundInboundUnconfirmed => DIRECTION_OUTBOUND_INBOUND_UNCONFIRMED,
            Self::OutboundInboundUnmeasured => DIRECTION_OUTBOUND_INBOUND_UNMEASURED,
            Self::OutboundBlocked => DIRECTION_OUTBOUND_BLOCKED,
            Self::OutboundTlsFailed => DIRECTION_OUTBOUND_TLS_FAILED,
            Self::Unknown => DIRECTION_UNKNOWN,
        }
    }
}

/// 方向结论：判定 + 一句依据（写进 `结论：` 行）。
#[derive(Debug, Clone, PartialEq, Eq)]
struct DirectionConclusion {
    verdict: DirectionVerdict,
    detail: String,
    detail_en: String,
}

impl DirectionConclusion {
    fn render(&self, network: &str) -> String {
        // 带括号补充（如 `internal-DAYU01（灯塔侧 … → 本机 …）`）时不再额外插空格。
        let space = if network.ends_with('）') { "" } else { " " };
        format!(
            "与 {network}{space}网络：{} —— {}",
            self.verdict.label(),
            self.detail
        )
    }

    fn render_en(&self, network: &str) -> String {
        format!(
            "Network {network}: {} — {}",
            self.verdict.label_en(),
            self.detail_en
        )
    }
}

/// 认领成功时的方向结论：出向已达；入向按目标与验证端口归因。
fn direction_conclusion(result: &LightProbeResult, tally: &OutcomeTally) -> DirectionConclusion {
    let outbound = "出向（agentd→灯塔）认领成功=可访问";
    let outbound_en = "outbound (agentd→lighthouse) claim succeeded = reachable";
    if tally.total == 0 {
        return DirectionConclusion {
            verdict: DirectionVerdict::OutboundInboundUnmeasured,
            detail: format!("{outbound}；入向（灯塔→agentd）灯塔未返回目标，未测"),
            detail_en: format!(
                "{outbound_en}; inbound (lighthouse→agentd): lighthouse returned no targets, not measured"
            ),
        };
    }
    if tally.reachable == tally.total {
        return DirectionConclusion {
            verdict: DirectionVerdict::Bidirectional,
            detail: format!(
                "{outbound}；入向（灯塔→agentd）全部 {} 个目标可访问",
                tally.total
            ),
            detail_en: format!(
                "{outbound_en}; inbound (lighthouse→agentd): all {} targets reachable",
                tally.total
            ),
        };
    }
    // `reachable` / `refused` 都证明灯塔发出的包能到主机（握手成功 / 主机回 RST）。
    let host_answered = result
        .targets
        .iter()
        .any(|target| matches!(target.outcome.trim(), "reachable" | "refused"));
    if host_answered {
        if tally.refused == tally.total {
            return DirectionConclusion {
                verdict: DirectionVerdict::Bidirectional,
                detail: format!(
                    "{outbound}；入向（灯塔→agentd）全部 {} 个目标被拒绝（能到主机，端口未监听或被拒）",
                    tally.total
                ),
                detail_en: format!(
                    "{outbound_en}; inbound (lighthouse→agentd): all {} targets refused (host reachable, port not listening or rejected)",
                    tally.total
                ),
            };
        }
        let answered = tally.reachable + tally.refused;
        let unanswered = tally.total - answered;
        return DirectionConclusion {
            verdict: DirectionVerdict::OutboundPartialInbound,
            detail: format!(
                "{outbound}；入向（灯塔→agentd）{} 个目标中 {} 个可访问/拒绝、{} 个未建立连接（入向按端口差异，不是主机级全不通）",
                tally.total, answered, unanswered
            ),
            detail_en: format!(
                "{outbound_en}; inbound (lighthouse→agentd): {answered} of {} targets reachable/refused, {unanswered} did not connect (inbound differs by port; not host-level inbound blockage)",
                tally.total
            ),
        };
    }
    // 没有目标收到响应（超时 / 不可访问 / 其它），再看临时验证端口能否到达 agentd。
    let binding = result.binding.as_ref();
    let binding_port = binding.map(|binding| binding.port).unwrap_or(0);
    let binding_outcome = binding.map(|binding| binding.outcome.trim()).unwrap_or("");
    match binding_outcome {
        "timeout" | "unreachable" => DirectionConclusion {
            verdict: DirectionVerdict::OutboundOnly,
            detail: format!(
                "{outbound}；入向（灯塔→agentd）全部 {} 个目标均未收到响应，且验证端口 {} 也为 {binding_outcome}（主机级入向路径不通更可能）",
                tally.total, binding_port
            ),
            detail_en: format!(
                "{outbound_en}; inbound (lighthouse→agentd): all {} targets got no response, and binding port {binding_port} was also {binding_outcome} (host-level inbound path blockage more likely)",
                tally.total
            ),
        },
        "verified" => DirectionConclusion {
            verdict: DirectionVerdict::OutboundPartialInbound,
            detail: format!(
                "{outbound}；入向（灯塔→agentd）目标端口均未收到响应，但验证端口 {} 可从灯塔挑战成功（仅该端口入向可访问，目标端口更像逐端口过滤）",
                binding_port
            ),
            detail_en: format!(
                "{outbound_en}; inbound (lighthouse→agentd): target ports got no response, but binding port {binding_port} challenge verified from the lighthouse (only that port inbound reachable; target ports more like per-port filtering)"
            ),
        },
        "unauthenticated" => DirectionConclusion {
            verdict: DirectionVerdict::OutboundInboundUnconfirmed,
            detail: format!(
                "{outbound}；入向（灯塔→agentd）目标端口均未收到响应；验证端口 {} 可访问但不是 agentd，无法据此确认入向",
                binding_port
            ),
            detail_en: format!(
                "{outbound_en}; inbound (lighthouse→agentd): target ports got no response; binding port {binding_port} reachable but not agentd, cannot confirm inbound from it"
            ),
        },
        "" => DirectionConclusion {
            verdict: DirectionVerdict::OutboundInboundUnconfirmed,
            detail: format!(
                "{outbound}；入向（灯塔→agentd）目标端口均未收到响应，未做路径绑定验证，主机级入向是否被挡未确认"
            ),
            detail_en: format!(
                "{outbound_en}; inbound (lighthouse→agentd): target ports got no response; no binding verification performed, host-level inbound blockage unconfirmed"
            ),
        },
        other => DirectionConclusion {
            verdict: DirectionVerdict::OutboundInboundUnconfirmed,
            detail: format!(
                "{outbound}；入向（灯塔→agentd）目标端口均未收到响应，验证端口 {} 结果 {}，入向未确认",
                binding_port, other
            ),
            detail_en: format!(
                "{outbound_en}; inbound (lighthouse→agentd): target ports got no response; binding port {binding_port} outcome {other}; inbound unconfirmed"
            ),
        },
    }
}

/// 认领失败时的方向结论：按失败分类判断出向是否可访问，入向未测。
fn claim_failure_direction(error: &ClaimError) -> DirectionConclusion {
    match error.kind {
        ClaimFailureKind::Config => DirectionConclusion {
            verdict: DirectionVerdict::Unknown,
            detail: "未发起认领请求（配置/参数问题），无法判断与灯塔网络的方向可访问性".to_string(),
            detail_en: "No claim request was sent (configuration/parameter issue); direction reachability to the lighthouse network cannot be judged".to_string(),
        },
        ClaimFailureKind::Dns | ClaimFailureKind::Connect | ClaimFailureKind::Timeout => {
            DirectionConclusion {
                verdict: DirectionVerdict::OutboundBlocked,
                detail: format!(
                    "出向（agentd→灯塔）认领请求失败（class={}），本机到灯塔网络不可访问；入向（灯塔→agentd）未实测",
                    error.kind.as_str()
                ),
                detail_en: format!(
                    "outbound (agentd→lighthouse) claim request failed (class={}); host cannot reach the lighthouse network; inbound (lighthouse→agentd) not measured",
                    error.kind.as_str()
                ),
            }
        }
        ClaimFailureKind::Tls => DirectionConclusion {
            verdict: DirectionVerdict::OutboundTlsFailed,
            detail: format!(
                "出向（agentd→灯塔）已能建连但 TLS/证书校验失败（class={}），不能说网络不可访问；入向（灯塔→agentd）未实测",
                error.kind.as_str()
            ),
            detail_en: format!(
                "outbound (agentd→lighthouse) connected but TLS/certificate verification failed (class={}); cannot conclude network unreachable; inbound (lighthouse→agentd) not measured",
                error.kind.as_str()
            ),
        },
        ClaimFailureKind::Rejected | ClaimFailureKind::Response => DirectionConclusion {
            verdict: DirectionVerdict::OutboundInboundUnmeasured,
            detail: format!(
                "出向（agentd→灯塔）已到达灯塔并收到 HTTP 响应（class={}），本机到灯塔网络可访问；入向（灯塔→agentd）未实测",
                error.kind.as_str()
            ),
            detail_en: format!(
                "outbound (agentd→lighthouse) reached the lighthouse and received an HTTP response (class={}); host can reach the lighthouse network; inbound (lighthouse→agentd) not measured",
                error.kind.as_str()
            ),
        },
        ClaimFailureKind::Other => DirectionConclusion {
            verdict: DirectionVerdict::Unknown,
            detail: format!(
                "认领请求失败原因未归类（class={}），方向可访问性未确认；入向未实测",
                error.kind.as_str()
            ),
            detail_en: format!(
                "claim request failed for an unclassified reason (class={}); direction reachability unconfirmed; inbound not measured",
                error.kind.as_str()
            ),
        },
    }
}

/// 这次回连的**结论**（一句话，写在 detail 第一行）：先说看到了什么，再给归因提示。
///
/// 不往前写安全判定（`judged=false`）：“全部超时”不等于“未暴露”，只是本次没建立连接。
fn result_conclusion(result: &LightProbeResult, tally: &OutcomeTally) -> String {
    if tally.total == 0 {
        return "灯塔返回空目标列表，本次无可访问性结论".to_string();
    }
    if tally.reachable == tally.total {
        return format!("本次回连的 {} 个目标全部可访问。", tally.total);
    }
    if tally.reachable > 0 {
        return format!(
            "{} 个目标中 {} 个可访问、{} 个未建立连接；入向并非全不通，更像逐端口过滤或对应服务未监听。",
            tally.total,
            tally.reachable,
            tally.total - tally.reachable
        );
    }
    if tally.timeout == tally.total {
        return match result
            .binding
            .as_ref()
            .map(|binding| binding.outcome.trim())
        {
            Some("timeout") | Some("unreachable") => format!(
                "全部 {} 个目标均超时，且 agentd 自身验证端口也被挡：更像主机级入向路径不通（防火墙/安全组/路由），而不是单个服务未启动。",
                tally.total
            ),
            Some("verified") => format!(
                "全部 {} 个目标均超时，但验证端口从灯塔侧可到达 agentd：更像逐端口过滤，不是主机级入向不可访问。",
                tally.total
            ),
            Some("unauthenticated") => format!(
                "全部 {} 个目标均超时；验证端口可访问但不是 agentd，无法据此归因。",
                tally.total
            ),
            _ => format!(
                "全部 {} 个目标均超时，未执行路径验证：入向是否被挡尚未确认。",
                tally.total
            ),
        };
    }
    if tally.refused > 0 {
        return format!(
            "{} 个目标均未建立可访问连接：超时 {} 个、拒绝 {} 个（拒绝说明能到主机，端口未监听或被拒）。",
            tally.total, tally.timeout, tally.refused
        );
    }
    format!(
        "{} 个目标均未建立可访问连接：超时 {} 个、其它 {} 个。",
        tally.total, tally.timeout, tally.other
    )
}

fn result_conclusion_en(result: &LightProbeResult, tally: &OutcomeTally) -> String {
    if tally.total == 0 {
        return "Lighthouse returned an empty target list; no reachability conclusion for this run"
            .to_string();
    }
    if tally.reachable == tally.total {
        return format!(
            "All {} targets probed in this run were reachable.",
            tally.total
        );
    }
    if tally.reachable > 0 {
        return format!(
            "{} targets: {} reachable, {} did not connect; inbound is not completely blocked, more like per-port filtering or the service is not listening.",
            tally.total,
            tally.reachable,
            tally.total - tally.reachable
        );
    }
    if tally.timeout == tally.total {
        return match result
            .binding
            .as_ref()
            .map(|binding| binding.outcome.trim())
        {
            Some("timeout") | Some("unreachable") => format!(
                "All {} targets timed out, and agentd's own binding port was blocked too: host-level inbound path blockage (firewall/security group/routing) is more likely than a single stopped service.",
                tally.total
            ),
            Some("verified") => format!(
                "All {} targets timed out, but the binding port was reachable from the lighthouse to agentd: more like per-port filtering than host-level inbound blockage.",
                tally.total
            ),
            Some("unauthenticated") => format!(
                "All {} targets timed out; the binding port is reachable but is not agentd, so it cannot be used to attribute this.",
                tally.total
            ),
            _ => format!(
                "All {} targets timed out; no binding verification was performed, so whether inbound is blocked is unconfirmed.",
                tally.total
            ),
        };
    }
    if tally.refused > 0 {
        return format!(
            "None of the {} targets established a connection: {} timed out, {} refused (refused means the host was reached, but the port is not listening or is rejected).",
            tally.total, tally.timeout, tally.refused
        );
    }
    format!(
        "None of the {} targets established a connection: {} timed out, {} other.",
        tally.total, tally.timeout, tally.other
    )
}

/// title 也写结论（页面上标题比 detail 更先被扫到），不用「已记录」这种空话。
///
/// 标题先给方向结论（与哪台灯塔所在网络、可出/可入），再给逐目标计数。
fn result_title(tally: &OutcomeTally, verdict: DirectionVerdict, network: &str) -> String {
    if tally.total == 0 {
        return "外部可访问性实测无目标结果".to_string();
    }
    let counts = if tally.reachable == tally.total {
        format!("{} 个目标可访问", tally.total)
    } else if tally.reachable > 0 {
        format!("{}/{} 个目标可访问", tally.reachable, tally.total)
    } else if tally.timeout == tally.total {
        format!("{} 个目标均超时", tally.total)
    } else if tally.refused == tally.total {
        format!("{} 个目标均被拒绝", tally.total)
    } else {
        format!("{} 个目标均未建立连接", tally.total)
    };
    format!(
        "外部可访问性实测（{network}）：{}（{counts}）",
        verdict.label()
    )
}

fn result_title_en(tally: &OutcomeTally, verdict: DirectionVerdict, network: &str) -> String {
    if tally.total == 0 {
        return "External reachability not measured: no target results".to_string();
    }
    let counts = if tally.reachable == tally.total {
        format!("{} targets reachable", tally.total)
    } else if tally.reachable > 0 {
        format!("{}/{} targets reachable", tally.reachable, tally.total)
    } else if tally.timeout == tally.total {
        format!("{} targets all timed out", tally.total)
    } else if tally.refused == tally.total {
        format!("{} targets all refused", tally.total)
    } else {
        format!("{} targets did not connect", tally.total)
    };
    format!(
        "External reachability ({network}): {} ({counts})",
        verdict.label_en()
    )
}

#[cfg(test)]
fn finding_from_result(
    lighthouse: &ProbeLighthouse,
    result: &LightProbeResult,
    discovered_ports: &[u16],
) -> Finding {
    finding_from_result_with_inbound(lighthouse, result, discovered_ports, &[], false)
}

/// 目标是否为本次本机入站观测能覆盖的范围（TCP IPv4；空字段按默认值 tcp/v4 处理）。
fn target_is_tcp_ipv4(target: &LightTargetResult) -> bool {
    let proto = target.proto.trim();
    let family = target.family.trim();
    (proto.is_empty() || proto == "tcp") && (family.is_empty() || family == "v4")
}

/// 某个目标是否被本次探测窗内的本机入站 SYN 确认。
/// 只认 TCP IPv4 且灯塔结果收到响应的目标（`reachable` / `refused`）。
fn inbound_hit_for<'a>(
    target: &LightTargetResult,
    inbound_hits: &'a [InboundSyn],
) -> Option<&'a InboundSyn> {
    if !target_is_tcp_ipv4(target) {
        return None;
    }
    let outcome = target.outcome.trim();
    if !matches!(outcome, "reachable" | "refused") {
        return None;
    }
    inbound_hits.iter().find(|hit| hit.dst_port == target.port)
}

fn finding_from_result_with_inbound(
    lighthouse: &ProbeLighthouse,
    result: &LightProbeResult,
    discovered_ports: &[u16],
    inbound_hits: &[InboundSyn],
    inbound_observer_available: bool,
) -> Finding {
    let local_ipv4 = local_ipv4_addresses();
    let attribution = classify_attribution(
        &result.observed_source_ip,
        &local_ipv4,
        result.binding.as_ref(),
    );
    let mut rows: Vec<Row> = Vec::with_capacity(result.targets.len());
    let vantage_kind = lighthouse.kind.trim();
    for target in &result.targets {
        let proto = if target.proto.trim().is_empty() {
            "tcp"
        } else {
            target.proto.trim()
        };
        let family = if target.family.trim().is_empty() {
            "v4"
        } else {
            target.family.trim()
        };
        let outcome = target.outcome.trim();
        let inbound_hit = inbound_hit_for(target, inbound_hits);
        let terminated_at_host = if inbound_hit.is_some() {
            "confirmed"
        } else {
            "unconfirmed"
        };
        let mut note = format!(
            "terminated_at_host={terminated_at_host}; side_effect=tcp_handshake_only; vantage={}",
            result.vantage_id
        );
        if !vantage_kind.is_empty() {
            note.push_str(&format!("; vantage_kind={vantage_kind}"));
        }
        if !lighthouse.lighthouse_id.trim().is_empty() {
            note.push_str(&format!(
                "; lighthouse_id={}",
                lighthouse.lighthouse_id.trim()
            ));
        }
        note.push_str(&format!(
            "; observed_source_ip={}; started_at={}; finished_at={}; latency_ms={}",
            result.observed_source_ip, result.started_at, result.finished_at, target.latency_ms,
        ));
        note.push_str(&format!("; egress_attribution={attribution}"));
        // 本机侧佐证：目标端口是否来自本次 exposure.listeners 的 LISTEN 快照（区分服务未启动）。
        // `discovered_ports` 只含 TCP IPv4 非 loopback（v1 范围），其他协议/地址族标 unscoped。
        let local_listener = if proto == "tcp" && family == "v4" {
            if discovered_ports.contains(&target.port) {
                "listen_at_scan"
            } else {
                "not_in_scan"
            }
        } else {
            "unscoped"
        };
        note.push_str(&format!("; local_listener={local_listener}"));
        if target_is_tcp_ipv4(target) && matches!(outcome, "reachable" | "refused") {
            match inbound_hit {
                Some(hit) => note.push_str(&format!(
                    "; local_inbound=syn_from_{}:{}",
                    hit.src_ip, hit.src_port
                )),
                None if inbound_observer_available => note.push_str("; local_inbound=not_observed"),
                None => note.push_str("; local_inbound=unavailable"),
            }
        }
        if let Some(binding) = result.binding.as_ref() {
            note.push_str(&format!(
                "; binding_port={}; binding_outcome={}",
                binding.port, binding.outcome
            ));
        }
        if let Some(detail) = target.detail.as_deref().filter(|value| !value.is_empty()) {
            note.push_str(&format!("; detail={detail}"));
        }
        rows.push(Row::new(
            format!("{proto}/{family}/{}", target.port),
            target.outcome.clone(),
            note,
        ));
    }
    let kind_text = if vantage_kind.is_empty() {
        String::new()
    } else {
        format!("类型：{}，", human_vantage_kind(vantage_kind))
    };
    let kind_text_en = if vantage_kind.is_empty() {
        String::new()
    } else {
        format!("type: {}, ", human_vantage_kind_en(vantage_kind))
    };
    let tally = outcome_tally(result);
    let network = lighthouse_display_label(
        lighthouse,
        Some(result.vantage_id.as_str()),
        Some(result.observed_source_ip.as_str()),
    );
    let network_en = lighthouse_display_label_en(
        lighthouse,
        Some(result.vantage_id.as_str()),
        Some(result.observed_source_ip.as_str()),
    );
    let direction = direction_conclusion(result, &tally);
    let conclusion = format!(
        "{}。{}",
        direction.render(&network),
        result_conclusion(result, &tally)
    );
    let conclusion_en = format!(
        "{}. {}",
        direction.render_en(&network_en),
        result_conclusion_en(result, &tally)
    );
    let binding_note = match result.binding.as_ref() {
        Some(binding) => format!(
            "路径绑定：{}（验证端口 {}）",
            human_binding_outcome(binding.outcome.trim()),
            binding.port
        ),
        None => "路径绑定：未执行".to_string(),
    };
    let binding_note_en = match result.binding.as_ref() {
        Some(binding) => format!(
            "Binding: {} (binding port {})",
            human_binding_outcome_en(binding.outcome.trim()),
            binding.port
        ),
        None => "Binding: not performed".to_string(),
    };
    let local_analysis = local_timeout_analysis(result, discovered_ports);
    let mut inbound_scope_ports: Vec<u16> = Vec::new();
    let mut inbound_confirmed: Vec<(u16, Ipv4Addr, u16)> = Vec::new();
    for target in &result.targets {
        if !target_is_tcp_ipv4(target)
            || !matches!(target.outcome.trim(), "reachable" | "refused")
            || inbound_scope_ports.contains(&target.port)
        {
            continue;
        }
        inbound_scope_ports.push(target.port);
        if let Some(hit) = inbound_hit_for(target, inbound_hits) {
            inbound_confirmed.push((target.port, hit.src_ip, hit.src_port));
        }
    }
    let has_inbound_outcome = !inbound_scope_ports.is_empty();
    let inbound_unconfirmed: Vec<u16> = inbound_scope_ports
        .iter()
        .copied()
        .filter(|port| !inbound_hits.iter().any(|hit| hit.dst_port == *port))
        .collect();
    let format_port_list = |ports: &[u16]| {
        ports
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join("、")
    };
    let format_port_list_en = |ports: &[u16]| {
        ports
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    };
    let confirmed_zh: Vec<String> = inbound_confirmed
        .iter()
        .map(|(port, ip, src_port)| format!("{port}（来自 {ip}:{src_port}）"))
        .collect();
    let confirmed_en: Vec<String> = inbound_confirmed
        .iter()
        .map(|(port, ip, src_port)| format!("{port} (from {ip}:{src_port})"))
        .collect();
    // 结论先行：第一行必须能单独读懂；观测/本机侧判断/声明各占一行，
    // 超长上行被截断时（`to_uplink_body`）也能保住结论。
    let mut detail = format!(
        "结论：{conclusion}\n观测：灯塔 {}（{kind_text}模式：{}，任务号 {}）\n目标：{} 个 → 可访问 {} / 超时 {} / 拒绝 {} / 其它 {}；观测源 IP {}（出口归属：{}）；{}；窗口 {} .. {}",
        result.vantage_id,
        human_mode(result.mode.trim()),
        result.probe_id,
        tally.total,
        tally.reachable,
        tally.timeout,
        tally.refused,
        tally.other,
        result.observed_source_ip,
        human_egress_attribution(attribution),
        binding_note,
        result.started_at,
        result.finished_at,
    );
    let mut detail_en = format!(
        "Conclusion: {conclusion_en}\nObservation: lighthouse {} ({kind_text_en}mode: {}, task {})\nTargets: {} → reachable {} / timeout {} / refused {} / other {}; observed source IP {} (egress attribution: {}); {}; window {} .. {}",
        result.vantage_id,
        human_mode_en(result.mode.trim()),
        result.probe_id,
        tally.total,
        tally.reachable,
        tally.timeout,
        tally.refused,
        tally.other,
        result.observed_source_ip,
        human_egress_attribution_en(attribution),
        binding_note_en,
        result.started_at,
        result.finished_at,
    );
    if let Some((analysis, analysis_en)) = local_analysis.as_ref() {
        detail.push('\n');
        detail.push_str(analysis);
        detail_en.push('\n');
        detail_en.push_str(analysis_en);
    }
    if has_inbound_outcome {
        let inbound_line = if !inbound_observer_available {
            format!(
                "本机入站观测：本机观测不可用（需要提权原始套接字：Linux root/CAP_NET_RAW 或 Windows 管理员）→ 端口 {} 是否到达本机未确认",
                format_port_list(&inbound_scope_ports)
            )
        } else if inbound_confirmed.is_empty() {
            format!(
                "本机入站观测：探测窗内未观察到端口 {} 的入站 TCP SYN → TCP 是否到达本机未确认",
                format_port_list(&inbound_unconfirmed)
            )
        } else if inbound_unconfirmed.is_empty() {
            format!(
                "本机入站观测：探测窗内观察到入站 TCP SYN 的端口：{} → 已确认 TCP 到达本机",
                confirmed_zh.join("、")
            )
        } else {
            format!(
                "本机入站观测：探测窗内观察到入站 TCP SYN 的端口：{} → 已确认 TCP 到达本机；端口 {} 未观察到入站 TCP SYN，是否到达本机未确认",
                confirmed_zh.join("、"),
                format_port_list(&inbound_unconfirmed)
            )
        };
        detail.push('\n');
        detail.push_str(&inbound_line);
        let inbound_line_en = if !inbound_observer_available {
            format!(
                "Local inbound observation: local observation unavailable (requires elevated raw-socket capture: root/CAP_NET_RAW on Linux or Administrator on Windows) → whether port(s) {} reached this host is unconfirmed",
                format_port_list_en(&inbound_scope_ports)
            )
        } else if inbound_confirmed.is_empty() {
            format!(
                "Local inbound observation: no inbound TCP SYN observed for port(s) {} during the probe window → whether TCP reached this host is unconfirmed",
                format_port_list_en(&inbound_unconfirmed)
            )
        } else if inbound_unconfirmed.is_empty() {
            format!(
                "Local inbound observation: inbound TCP SYN observed for port(s): {} → TCP reached this host confirmed",
                confirmed_en.join(", ")
            )
        } else {
            format!(
                "Local inbound observation: inbound TCP SYN observed for port(s): {} → TCP reached this host confirmed; no inbound TCP SYN observed for port(s) {}, whether it reached this host is unconfirmed",
                confirmed_en.join(", "),
                format_port_list_en(&inbound_unconfirmed)
            )
        };
        detail_en.push('\n');
        detail_en.push_str(&inbound_line_en);
    }
    if result.targets.len() > COMPACT_PORT_SUMMARY_THRESHOLD {
        let summary = result
            .targets
            .iter()
            .map(|target| {
                let proto = if target.proto.trim().is_empty() {
                    "tcp"
                } else {
                    target.proto.trim()
                };
                let family = if target.family.trim().is_empty() {
                    "v4"
                } else {
                    target.family.trim()
                };
                let outcome = if target.outcome.trim().is_empty() {
                    "unknown"
                } else {
                    target.outcome.trim()
                };
                format!("{proto}/{family}/{}={outcome}", target.port)
            })
            .collect::<Vec<_>>()
            .join(",");
        detail.push_str("\n端口结果：");
        detail.push_str(&summary);
        detail_en.push_str("\nPort results: ");
        detail_en.push_str(&summary);
    }
    let _ = (&result.tenant_id, &result.env_id, &result.agent_id);
    let mut finding = Finding::new(
        "exposure.reachability",
        Status::Ok,
        result_title(&tally, direction.verdict, &network),
        detail,
    )
    .title_en(result_title_en(&tally, direction.verdict, &network_en))
    .detail_en(detail_en)
    .rows(rows)
    .coverage(Coverage::new(result.targets.len(), 0, 0))
    .limit_en(
        "只测 TCP IPv4；单 vantage 的单次测量，结论有有效期",
        "TCP IPv4 only; a single measurement from one vantage, conclusions expire",
    )
    .limit_en(
        "只有 `reachable` 是暴露证据；refused/timeout/unreachable/unknown 不得读成「未暴露」",
        "Only `reachable` is exposure evidence; refused/timeout/unreachable/unknown must not be read as 'not exposed'",
    )
    .limit_en(
        "terminated_at_host=confirmed：目标为 reachable/refused 且探测窗内本机入站观测到该端口的入站 TCP SYN；仅证明 TCP SYN 到达本机，不代表应用层协议/业务归属判定",
        "terminated_at_host=confirmed: target is reachable/refused and an inbound TCP SYN for that port was observed locally during the probe window; proves only that the TCP SYN reached this host, not the application protocol or service ownership",
    )
    .limit_en(
        "terminated_at_host=unconfirmed：未在本机入站观测中匹配到该端口的入站 SYN（或本机观测不可用）；握手成功不等于终止在本机服务（可能 LB/反代/NAT/hairpin）",
        "terminated_at_host=unconfirmed: no matching inbound SYN for that port was observed locally (or local observation was unavailable); a successful handshake does not prove termination at a local service (could be LB/reverse proxy/NAT/hairpin)",
    )
    .limit_en(
        "出口归属 egress_attribution：direct_interface=源 IP 在本机地址；verified_path=验证端口挑战成功（仅证明该端口路径）；reachable_but_unauthenticated=A 上另有服务；egress_only=仅有出站观测，主机归属未验证",
        "egress_attribution: direct_interface = source IP is on this host; verified_path = binding port challenge verified (proves only that port path); reachable_but_unauthenticated = another service on A; egress_only = outbound observation only, host ownership unverified",
    )
    .limit_en(
        "探测方式 tcp_handshake_only：只发起 TCP 连接；成功则握手后立即关闭，不发送应用层数据",
        "Probe method tcp_handshake_only: only initiates a TCP connection; on success the handshake is closed immediately with no application data sent",
    );
    if has_inbound_outcome && !inbound_observer_available {
        finding = finding.limit_en(
            "本机入站观测不可用：原始套接字观测需要提权（Linux root/CAP_NET_RAW 或 Windows 管理员）；本报告不做事后流量库关联",
            "Local inbound observation unavailable: raw socket observation requires elevated privileges (root/CAP_NET_RAW on Linux or Administrator on Windows); this report does not correlate with flow data after the fact",
        );
    }
    if result
        .targets
        .iter()
        .any(|target| target.outcome.trim() == "timeout")
    {
        finding = finding.limit_en(
            "本机侧判断依据：目标端口来自本次 exposure.listeners 的 LISTEN 快照（local_listener=listen_at_scan）；验证端口由 agentd 临时监听（0.0.0.0）；只区分「本机服务未启动 / 主机级入向不通 / 逐端口过滤」，不区分云安全组与中间防火墙",
            "Local-side analysis basis: target ports come from this run's exposure.listeners LISTEN snapshot (local_listener=listen_at_scan); the binding port is temporarily listened on by agentd (0.0.0.0); distinguishes 'local service not started / host-level inbound blocked / per-port filtering', but not cloud security groups vs intermediate firewalls",
        );
    }
    finding = finding
        .hint("外部可访问性要结合本机监听快照、云侧入口与入站流联合判断；本报告只出证据，不做安全判定")
        .hint_en("Combine external reachability with the local listener snapshot, cloud-side ingress and inbound flow evidence; this report provides evidence only and makes no security judgment");
    if result.targets.is_empty() {
        finding = Finding::new(
            "exposure.reachability",
            Status::Unknown,
            "外部可访问性实测无目标结果",
            format!("灯塔 {} 返回了空目标列表", result.vantage_id),
        )
        .title_en("External reachability not measured: no target results")
        .detail_en(format!(
            "Lighthouse {} returned an empty target list",
            result.vantage_id
        ))
        .limit_en(
            "空结果不是「未暴露」",
            "An empty result is not 'not exposed'",
        );
    }
    finding
}

/// 本机侧对 `timeout` 的佐证分析（不是安全判定，也不能推出「未暴露」）。
///
/// 用两件 agentd 自己能确认的事：
/// - 超时目标是否在本次 `exposure.listeners` 的 LISTEN 快照中（在 → 快照时服务在监听，不是端口没监听）；
/// - 临时验证端口（agentd 自己绑定、必在 LISTEN）在灯塔侧的绑定结果：
///   它也 timeout/unreachable 且本次无其他目标收到响应 → 主机级入向路径被挡；
///   它 verified → 入向能到达 agentd，更像逐端口过滤。
fn local_timeout_analysis(
    result: &LightProbeResult,
    discovered_ports: &[u16],
) -> Option<(String, String)> {
    let timeouts: Vec<&LightTargetResult> = result
        .targets
        .iter()
        .filter(|target| target.outcome.trim() == "timeout")
        .collect();
    if timeouts.is_empty() {
        return None;
    }
    let format_ports = |ports: &[u16]| {
        ports
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(",")
    };
    let mut listening: Vec<u16> = Vec::new();
    let mut unknown: Vec<u16> = Vec::new();
    let mut unscoped: Vec<u16> = Vec::new();
    for target in &timeouts {
        let proto = if target.proto.trim().is_empty() {
            "tcp"
        } else {
            target.proto.trim()
        };
        let family = if target.family.trim().is_empty() {
            "v4"
        } else {
            target.family.trim()
        };
        if proto != "tcp" || family != "v4" {
            unscoped.push(target.port);
        } else if discovered_ports.contains(&target.port) {
            listening.push(target.port);
        } else {
            unknown.push(target.port);
        }
    }
    let mut parts: Vec<String> = Vec::new();
    let mut parts_en: Vec<String> = Vec::new();
    // 已有目标收到响应（reachable / refused 都证明到主机的 TCP 路径通）：
    // 此时不可能是“主机级入向全不通”，只能按端口差异归因。
    let host_answered = result
        .targets
        .iter()
        .any(|target| matches!(target.outcome.trim(), "reachable" | "refused"));
    let head = if unknown.is_empty() && unscoped.is_empty() {
        format!(
            "本机侧判断：超时目标 {} 均在本次本机 LISTEN 快照中（快照时服务在监听，非端口未监听）",
            format_ports(&listening)
        )
    } else if listening.is_empty() && !unknown.is_empty() && unscoped.is_empty() {
        format!(
            "本机侧判断：超时目标 {} 不在本次本机监听发现里（服务是否在听无法证实）",
            format_ports(&unknown)
        )
    } else {
        let mut observations: Vec<String> = Vec::new();
        if !listening.is_empty() {
            observations.push(format!(
                "{} 在本次本机 LISTEN 快照中",
                format_ports(&listening)
            ));
        }
        if !unknown.is_empty() {
            observations.push(format!("{} 不在本次本机监听发现里", format_ports(&unknown)));
        }
        if !unscoped.is_empty() {
            observations.push(format!(
                "{} 不在本机监听发现范围（仅 TCP IPv4）",
                format_ports(&unscoped)
            ));
        }
        format!("本机侧判断：超时目标 {}", observations.join("，"))
    };
    let head_en = if unknown.is_empty() && unscoped.is_empty() {
        format!(
            "Local host analysis: timed-out target(s) {} are all in this run's local LISTEN snapshot (services were listening at snapshot time)",
            format_ports(&listening)
        )
    } else if listening.is_empty() && !unknown.is_empty() && unscoped.is_empty() {
        format!(
            "Local host analysis: timed-out target(s) {} are not in this run's local listener discovery (whether the services listen cannot be proven)",
            format_ports(&unknown)
        )
    } else {
        let mut observations: Vec<String> = Vec::new();
        if !listening.is_empty() {
            observations.push(format!(
                "{} in this run's local LISTEN snapshot",
                format_ports(&listening)
            ));
        }
        if !unknown.is_empty() {
            observations.push(format!(
                "{} not in this run's local listener discovery",
                format_ports(&unknown)
            ));
        }
        if !unscoped.is_empty() {
            observations.push(format!(
                "{} outside local listener discovery scope (TCP IPv4 only)",
                format_ports(&unscoped)
            ));
        }
        format!(
            "Local host analysis: timed-out target(s) {}",
            observations.join(", ")
        )
    };
    parts.push(head);
    parts_en.push(head_en);
    let binding_outcome = result
        .binding
        .as_ref()
        .map(|binding| binding.outcome.trim())
        .unwrap_or("");
    match result.binding.as_ref() {
        Some(binding) if binding_outcome == "timeout" && host_answered => {
            parts.push(format!(
                "agentd 自身的临时验证端口 {} 也被灯塔回连 timeout，但本次已有目标收到响应（reachable/refused）→ 入向按端口差异（{} 被过滤/映射差异），非主机级入向全不通",
                binding.port, binding.port
            ));
            parts_en.push(format!(
                "agentd's own temporary binding port {} also timed out from the lighthouse, but some targets answered (reachable/refused) in this run → inbound differs by port ({} filtered/mapped), not host-level inbound blockage",
                binding.port, binding.port
            ));
        }
        Some(binding) if binding_outcome == "timeout" => {
            parts.push(format!(
                "agentd 自身的临时验证端口 {} 也被灯塔回连 timeout → 主机级入向路径不通（防火墙/安全组/路由丢弃）比单个服务未启动更可能",
                binding.port
            ));
            parts_en.push(format!(
                "agentd's own temporary binding port {} also timed out from the lighthouse → host-level inbound path blockage (firewall/security group/routing drop) is more likely than a single service not started",
                binding.port
            ));
        }
        Some(binding) if binding_outcome == "verified" => {
            parts.push(format!(
                "验证端口 {} 从灯塔侧挑战成功（入向能到达 agentd），超时目标更像逐端口过滤，而非主机级入向不可访问",
                binding.port
            ));
            parts_en.push(format!(
                "binding port {} challenge verified from the lighthouse (inbound can reach agentd); timed-out targets are more like per-port filtering than host-level inbound blockage",
                binding.port
            ));
        }
        Some(binding) if binding_outcome == "unauthenticated" => {
            parts.push(format!(
                "验证端口 {} 在灯塔侧可访问但不是 agentd（可能到达 NAT/其它服务），超时目标无法据此归因",
                binding.port
            ));
            parts_en.push(format!(
                "binding port {} is reachable from the lighthouse but is not agentd (could be NAT/another service); timed-out targets cannot be attributed from it",
                binding.port
            ));
        }
        Some(binding) if binding_outcome == "unreachable" && host_answered => {
            parts.push(format!(
                "验证端口 {} 在灯塔侧不可访问，但本次已有目标收到响应（reachable/refused）→ 入向按端口差异（{} 被过滤/映射差异）",
                binding.port, binding.port
            ));
            parts_en.push(format!(
                "binding port {} is unreachable from the lighthouse, but some targets answered (reachable/refused) in this run → inbound differs by port ({} filtered/mapped)",
                binding.port, binding.port
            ));
        }
        Some(binding) if binding_outcome == "unreachable" => {
            parts.push(format!(
                "验证端口 {} 在灯塔侧不可访问 → 更像本机入向路径被挡（路由/防火墙/安全组）",
                binding.port
            ));
            parts_en.push(format!(
                "binding port {} is unreachable from the lighthouse → more like host inbound path blocked (routing/firewall/security group)",
                binding.port
            ));
        }
        Some(binding) => {
            parts.push(format!(
                "验证端口 {} 结果 {}，回程路径未验证",
                binding.port, binding.outcome
            ));
            parts_en.push(format!(
                "binding port {} outcome {}, return path unverified",
                binding.port, binding.outcome
            ));
        }
        None => {
            parts
                .push("未执行路径绑定验证，回程路径未验证；timeout 仍不等于「未暴露」".to_string());
            parts_en.push(
                "no binding verification performed; return path unverified; timeout still does not mean 'not exposed'"
                    .to_string(),
            );
        }
    }
    Some((parts.join("；"), parts_en.join("; ")))
}

fn unavailable_finding(lighthouse: &ProbeLighthouse, error: &ClaimError) -> Finding {
    let label = lighthouse_display_label(lighthouse, None, None);
    let label_en = lighthouse_display_label_en(lighthouse, None, None);
    let kind_note = if lighthouse.kind.trim().is_empty() {
        String::new()
    } else {
        format!("（kind={}）", lighthouse.kind.trim())
    };
    let kind_note_en = if lighthouse.kind.trim().is_empty() {
        String::new()
    } else {
        format!(" (kind={})", lighthouse.kind.trim())
    };
    let summary = error.kind.summary();
    let summary_en = error.kind.summary_en();
    let direction = claim_failure_direction(error);
    let detail_en = error.detail_en.as_deref().unwrap_or(&error.detail);
    Finding::new(
        "exposure.reachability",
        Status::Unknown,
        format!(
            "外部可访问性实测未完成：{summary}（{}）",
            direction.verdict.label()
        ),
        format!(
            "结论：{}。灯塔 {label}{kind_note}{summary}，本次未完成外部可访问性实测（class={}）。\n原因：probe_id={} {}",
            direction.render(&label),
            error.kind.as_str(),
            lighthouse.probe_id,
            error.detail
        ),
    )
    .title_en(format!(
        "External reachability not measured: {summary_en} ({})",
        direction.verdict.label_en()
    ))
    .detail_en(format!(
        "Conclusion: {}. Lighthouse {label_en}{kind_note_en}{summary_en}; external reachability was not measured this time (class={}).\nReason: probe_id={} {detail_en}",
        direction.render_en(&label_en),
        error.kind.as_str(),
        lighthouse.probe_id,
    ))
    .limit_en(
        "未测 / 失败记为 unknown，不是「未暴露」",
        "Not measured / failed is recorded as unknown, not 'not exposed'",
    )
    .limit_en(
        "原因可能是灯塔不可访问、任务已过期/撤销、身份不匹配或本机未配置 [light]",
        "Possible causes: lighthouse unreachable, task expired/revoked, identity mismatch, or [light] not configured locally",
    )
    .limit_en(
        format!(
            "失败分类 {}：{}",
            error.kind.as_str(),
            error.kind.next_step()
        ),
        format!(
            "Failure class {}: {}",
            error.kind.as_str(),
            error.kind.next_step_en()
        ),
    )
}

/// 该模块只服务 `exposure` 题面（与 `investigate` 的题面词表保持一致）。
pub fn supports_topic(topic: &str) -> bool {
    topic == TOPIC_EXPOSURE
}

/// 从本次暴露面调查的发现结果中取出可做外部可访问性实测的端口。
///
/// 端口来自 `exposure.listeners` 节在**完整监听集合**上算出的 `discovered_ports`
/// （TCP IPv4、非 loopback、去重），不受报告 `rows` 展示截断（`top`）影响。
pub fn discovered_listener_ports(findings: &[Finding]) -> Vec<u16> {
    let mut ports: Vec<u16> = Vec::new();
    for finding in findings {
        if finding.id != "exposure.listeners" {
            continue;
        }
        for port in &finding.discovered_ports {
            if *port == 0 || ports.contains(port) {
                continue;
            }
            ports.push(*port);
        }
    }
    ports
}

/// 本次调查未发现可测监听端口：不认领灯塔任务，也不写“未暴露”。
fn no_listener_ports_finding(lighthouse: &ProbeLighthouse) -> Finding {
    let label = lighthouse_display_label(lighthouse, None, None);
    let label_en = lighthouse_display_label_en(lighthouse, None, None);
    let kind_note = if lighthouse.kind.trim().is_empty() {
        String::new()
    } else {
        format!(" kind={}", lighthouse.kind.trim())
    };
    Finding::new(
        "exposure.reachability",
        Status::Unknown,
        "外部可访问性实测未执行",
        format!(
            "结论：未发现非回环 TCP IPv4 监听端口，没有可测目标；灯塔 {}{} probe_id={} 未认领",
            label, kind_note, lighthouse.probe_id
        ),
    )
    .title_en("External reachability not measured")
    .detail_en(format!(
        "Conclusion: no non-loopback TCP IPv4 listening port found; no target to test. Lighthouse {}{} probe_id={} was not claimed",
        label_en, kind_note, lighthouse.probe_id
    ))
    .limit_en(
        "没有可测端口不是「未暴露」；外部可访问性未被证明",
        "No testable port is not 'not exposed'; external reachability is not proven",
    )
    .limit_en(
        "端口由本次暴露面调查的本机监听发现而来；UDP 与 IPv6 不在 v1 范围",
        "Ports come from local listener discovery in this exposure investigation; UDP and IPv6 are outside v1",
    )
}

/// 监听扫描不可用/不完整（无法判定是否有可测端口）：不认领灯塔，写“未执行”而不是“没有端口”。
fn listener_scan_unavailable_finding(lighthouse: &ProbeLighthouse) -> Finding {
    let label = lighthouse_display_label(lighthouse, None, None);
    let label_en = lighthouse_display_label_en(lighthouse, None, None);
    let kind_note = if lighthouse.kind.trim().is_empty() {
        String::new()
    } else {
        format!(" kind={}", lighthouse.kind.trim())
    };
    Finding::new(
        "exposure.reachability",
        Status::Unknown,
        "外部可访问性实测未执行",
        format!(
            "结论：监听扫描不可用或不完整（exposure.listeners 无法判定），不能确定可测端口；灯塔 {}{} probe_id={} 未认领",
            label, kind_note, lighthouse.probe_id
        ),
    )
    .title_en("External reachability not measured")
    .detail_en(format!(
        "Conclusion: listener scan unavailable or incomplete (exposure.listeners cannot be determined); testable ports cannot be determined. Lighthouse {}{} probe_id={} was not claimed",
        label_en, kind_note, lighthouse.probe_id
    ))
    .limit_en(
        "扫描失败/不完整不是「未暴露」；外部可访问性未被证明",
        "Scan failure/incompleteness is not 'not exposed'; external reachability is not proven",
    )
    .limit_en(
        "端口由本次暴露面调查的本机监听发现而来；需先让监听扫描可用（如以 root 重跑）",
        "Ports come from local listener discovery in this exposure investigation; make the listener scan available first (e.g. rerun as root)",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn result() -> LightProbeResult {
        LightProbeResult {
            probe_id: "prb_1".into(),
            tenant_id: "tenant-a".into(),
            env_id: "env-dev".into(),
            agent_id: "agent-1".into(),
            vantage_id: "vantage-1".into(),
            mode: "existing_listener".into(),
            observed_source_ip: "203.0.113.10".into(),
            targets: vec![
                LightTargetResult {
                    proto: "tcp".into(),
                    family: "v4".into(),
                    port: 443,
                    outcome: "reachable".into(),
                    latency_ms: 12,
                    detail: None,
                },
                LightTargetResult {
                    proto: "tcp".into(),
                    family: "v4".into(),
                    port: 8080,
                    outcome: "timeout".into(),
                    latency_ms: 2000,
                    detail: Some("connect timed out".into()),
                },
            ],
            binding: None,
            external_targets: Vec::new(),
            started_at: "2026-12-25T00:00:00Z".into(),
            finished_at: "2026-12-25T00:00:02Z".into(),
        }
    }

    fn light(
        lighthouse_id: &str,
        vantage_id: &str,
        kind: &str,
        endpoint: &str,
        probe_id: &str,
    ) -> ProbeLighthouse {
        ProbeLighthouse {
            lighthouse_id: lighthouse_id.into(),
            vantage_id: vantage_id.into(),
            kind: kind.into(),
            endpoint: endpoint.into(),
            probe_id: probe_id.into(),
            ca_pem: None,
            network: None,
        }
    }

    fn task(lighthouses: Vec<ProbeLighthouse>) -> ProbeTask {
        ProbeTask {
            probe_token: "plt_secret".into(),
            lighthouses,
            network_exposure_level: None,
        }
    }

    #[test]
    fn successful_probe_becomes_reachability_evidence_section() {
        let finding = finding_from_result(
            &light("internet", "vantage-1", "internet", "", "prb_1"),
            &result(),
            &[443, 8080],
        );
        assert_eq!(finding.id, "exposure.reachability");
        assert_eq!(finding.status, Status::Ok);
        assert_eq!(finding.rows.len(), 2);
        assert_eq!(finding.rows[0].label, "tcp/v4/443");
        assert_eq!(finding.rows[0].value, "reachable");
        assert!(
            finding.rows[0]
                .note
                .contains("terminated_at_host=unconfirmed")
        );
        assert!(
            finding.rows[0]
                .note
                .contains("side_effect=tcp_handshake_only")
        );
        assert!(finding.rows[0].note.contains("vantage_kind=internet"));
        assert_eq!(finding.rows[1].label, "tcp/v4/8080");
        assert_eq!(finding.rows[1].value, "timeout");
        assert!(finding.limits.iter().any(|limit| limit.contains("未暴露")));
        assert!(
            finding.limits.iter().any(|limit| {
                limit == "探测方式 tcp_handshake_only：只发起 TCP 连接；成功则握手后立即关闭，不发送应用层数据"
            }),
            "limits 要说明探测方式，不把超时误读成已握手：{:?}",
            finding.limits
        );
        // token 不能进报告。
        assert!(!finding.detail.contains("plt_secret"));
        assert!(
            finding
                .rows
                .iter()
                .all(|row| !row.note.contains("plt_secret"))
        );
    }

    #[test]
    fn local_inbound_syn_confirms_terminated_at_host() {
        let lighthouse = light(
            "internal-DAYU01",
            "internal-DAYU01",
            "internal",
            "https://10.168.0.193:19600",
            "prb_1",
        );
        let mut reachable = result();
        reachable.targets = vec![target(443, "reachable"), target(80, "timeout")];
        let hit = InboundSyn {
            src_ip: Ipv4Addr::new(1, 2, 3, 4),
            src_port: 51000,
            dst_port: 443,
            ttl: 64,
            tos: 0,
            observed_at: time::OffsetDateTime::UNIX_EPOCH,
        };
        let finding =
            finding_from_result_with_inbound(&lighthouse, &reachable, &[443, 80], &[hit], true);
        let row = &finding.rows[0];
        assert!(
            row.note.contains("terminated_at_host=confirmed"),
            "{}",
            row.note
        );
        assert!(
            row.note.contains("local_inbound=syn_from_1.2.3.4:51000"),
            "{}",
            row.note
        );
        assert!(
            finding.rows[1]
                .note
                .contains("terminated_at_host=unconfirmed"),
            "{}",
            finding.rows[1].note
        );
        assert!(
            finding.detail.contains(
                "本机入站观测：探测窗内观察到入站 TCP SYN 的端口：443（来自 1.2.3.4:51000） → 已确认 TCP 到达本机"
            ),
            "{}",
            finding.detail
        );
        assert!(
            !finding.detail.contains("terminated_at_host="),
            "detail 面向人读，不直接堆机器 token：{}",
            finding.detail
        );

        // 观测在跑但没看到入站 SYN：保持 unconfirmed，并区分“未观察到”和“观测不可用”。
        let not_observed =
            finding_from_result_with_inbound(&lighthouse, &reachable, &[443, 80], &[], true);
        assert!(
            not_observed.rows[0]
                .note
                .contains("local_inbound=not_observed"),
            "{}",
            not_observed.rows[0].note
        );
        assert!(
            not_observed.detail.contains(
                "本机入站观测：探测窗内未观察到端口 443 的入站 TCP SYN → TCP 是否到达本机未确认"
            ),
            "{}",
            not_observed.detail
        );
        let unavailable =
            finding_from_result_with_inbound(&lighthouse, &reachable, &[443, 80], &[], false);
        assert!(
            unavailable.rows[0]
                .note
                .contains("local_inbound=unavailable"),
            "{}",
            unavailable.rows[0].note
        );
        assert!(
            unavailable.detail.contains(
                "本机入站观测：本机观测不可用（需要提权原始套接字：Linux root/CAP_NET_RAW 或 Windows 管理员）→ 端口 443 是否到达本机未确认"
            ),
            "{}",
            unavailable.detail
        );
    }

    #[test]
    fn inbound_confirmation_covers_refused_and_only_tcp_ipv4() {
        let lighthouse = light(
            "internal-DAYU01",
            "internal-DAYU01",
            "internal",
            "https://10.168.0.193:19600",
            "prb_1",
        );
        let mut refused = result();
        refused.targets = vec![target(80, "refused")];
        let hit = InboundSyn {
            src_ip: Ipv4Addr::new(1, 2, 3, 4),
            src_port: 51000,
            dst_port: 80,
            ttl: 64,
            tos: 0,
            observed_at: time::OffsetDateTime::UNIX_EPOCH,
        };
        let finding = finding_from_result_with_inbound(&lighthouse, &refused, &[80], &[hit], true);
        assert!(
            finding.rows[0]
                .note
                .contains("terminated_at_host=confirmed"),
            "{}",
            finding.rows[0].note
        );

        // 非 TCP IPv4 的目标即使端口号相同，也不能拿 TCP SYN 归到本机。
        let mut udp = result();
        let mut udp_target = target(53, "reachable");
        udp_target.proto = "udp".into();
        udp.targets = vec![udp_target];
        let udp_hit = InboundSyn {
            src_ip: Ipv4Addr::new(1, 2, 3, 4),
            src_port: 51000,
            dst_port: 53,
            ttl: 64,
            tos: 0,
            observed_at: time::OffsetDateTime::UNIX_EPOCH,
        };
        let finding = finding_from_result_with_inbound(&lighthouse, &udp, &[53], &[udp_hit], true);
        assert!(
            finding.rows[0]
                .note
                .contains("terminated_at_host=unconfirmed"),
            "{}",
            finding.rows[0].note
        );
        assert!(
            !finding.rows[0].note.contains("local_inbound="),
            "{}",
            finding.rows[0].note
        );
        // 非 TCP IPv4 目标全部存在时，不应输出 TCP 入站观测行/不可用限制。
        assert!(
            !finding.detail.contains("本机入站观测"),
            "{}",
            finding.detail
        );
        assert!(
            finding
                .limits
                .iter()
                .all(|limit| !limit.contains("本机入站观测不可用")),
            "{:?}",
            finding.limits
        );
        assert!(!target_is_tcp_ipv4(&LightTargetResult {
            proto: "udp".into(),
            family: "v4".into(),
            ..target(53, "reachable")
        }));
        assert!(!target_is_tcp_ipv4(&LightTargetResult {
            proto: "tcp".into(),
            family: "v6".into(),
            ..target(443, "reachable")
        }));
        assert!(target_is_tcp_ipv4(&LightTargetResult {
            proto: String::new(),
            family: String::new(),
            ..target(443, "reachable")
        }));
    }

    #[test]
    fn mixed_inbound_result_lists_confirmed_and_unconfirmed_ports() {
        let lighthouse = light(
            "internal-DAYU01",
            "internal-DAYU01",
            "internal",
            "https://10.168.0.193:19600",
            "prb_1",
        );
        let mut mixed = result();
        mixed.targets = vec![
            target(443, "reachable"),
            target(8443, "reachable"),
            target(22, "timeout"),
        ];
        let hit = InboundSyn {
            src_ip: Ipv4Addr::new(1, 2, 3, 4),
            src_port: 51000,
            dst_port: 443,
            ttl: 64,
            tos: 0,
            observed_at: time::OffsetDateTime::UNIX_EPOCH,
        };
        let finding =
            finding_from_result_with_inbound(&lighthouse, &mixed, &[443, 8443, 22], &[hit], true);
        assert!(
            finding.rows[0]
                .note
                .contains("terminated_at_host=confirmed"),
            "{}",
            finding.rows[0].note
        );
        assert!(
            finding.rows[1].note.contains("local_inbound=not_observed"),
            "{}",
            finding.rows[1].note
        );
        assert!(
            finding.detail.contains(
                "本机入站观测：探测窗内观察到入站 TCP SYN 的端口：443（来自 1.2.3.4:51000） → 已确认 TCP 到达本机；端口 8443 未观察到入站 TCP SYN，是否到达本机未确认"
            ),
            "{}",
            finding.detail
        );

        // 同端口重复目标只汇总一次，不重复列出。
        let mut duplicated = result();
        duplicated.targets = vec![target(443, "reachable"), target(443, "reachable")];
        let finding = finding_from_result_with_inbound(&lighthouse, &duplicated, &[443], &[], true);
        assert!(
            finding.detail.matches("端口 443").count() == 1,
            "{}",
            finding.detail
        );
    }

    #[test]
    fn all_timeout_report_does_not_add_inbound_observation_line() {
        let lighthouse = light(
            "internal-DAYU01",
            "internal-DAYU01",
            "internal",
            "https://10.168.0.193:19600",
            "prb_1",
        );
        let mut all_timeout = result();
        all_timeout.targets = vec![target(22, "timeout"), target(2379, "timeout")];
        let finding =
            finding_from_result_with_inbound(&lighthouse, &all_timeout, &[22, 2379], &[], true);
        assert!(
            !finding.detail.contains("本机入站观测"),
            "{}",
            finding.detail
        );
        // 全 timeout 且观测不可用：也不追加无意义的不可用限制。
        let unavailable =
            finding_from_result_with_inbound(&lighthouse, &all_timeout, &[22, 2379], &[], false);
        assert!(
            unavailable
                .limits
                .iter()
                .all(|limit| !limit.contains("本机入站观测不可用")),
            "{:?}",
            unavailable.limits
        );
    }

    #[test]
    fn reachability_finding_carries_english_version() {
        let lighthouse = light(
            "internal-DAYU01",
            "internal-DAYU01",
            "internal",
            "https://10.168.0.193:19600",
            "prb_1",
        );
        let mut with_network = lighthouse;
        with_network.network = Some("10.168.0.0/24".into());
        let finding =
            finding_from_result_with_inbound(&with_network, &result(), &[443, 8080], &[], true);
        let detail_en = finding.detail_en.as_deref().expect("detail_en");
        assert!(
            finding
                .title_en
                .as_deref()
                .is_some_and(|title| title.starts_with("External reachability")),
            "{:?}",
            finding.title_en
        );
        assert!(detail_en.starts_with("Conclusion:"), "{detail_en}");
        assert!(
            detail_en.contains("lighthouse side 10.168.0.0/24 → host 203.0.113.10"),
            "{detail_en}"
        );
        assert!(
            detail_en
                .contains("Local inbound observation: no inbound TCP SYN observed for port(s) 443"),
            "{detail_en}"
        );
        assert!(detail_en.contains("Local host analysis:"), "{detail_en}");
        assert!(
            finding
                .hint_en
                .as_deref()
                .is_some_and(|hint| hint.contains("no security judgment")),
            "{:?}",
            finding.hint_en
        );
        assert_eq!(
            finding.limits_en.len(),
            finding.limits.len(),
            "每条中文 limit 都要有英文配对"
        );
        assert!(
            finding
                .limits_en
                .iter()
                .any(|limit| limit.contains("tcp_handshake_only")),
            "{:?}",
            finding.limits_en
        );
        assert!(!detail_en.contains("结论："), "{detail_en}");

        let mut empty = result();
        empty.targets.clear();
        let finding = finding_from_result_with_inbound(&with_network, &empty, &[], &[], true);
        assert!(
            finding
                .title_en
                .as_deref()
                .is_some_and(|title| title.contains("no target results")),
            "{:?}",
            finding.title_en
        );
        assert!(
            finding
                .detail_en
                .as_deref()
                .is_some_and(|detail| detail.contains("empty target list")),
            "{:?}",
            finding.detail_en
        );
    }

    #[test]
    fn unavailable_and_not_measured_findings_have_english_versions() {
        let lighthouse = light(
            "internal-DAYU01",
            "internal-DAYU01",
            "internal",
            "https://10.168.0.193:19600",
            "prb_1",
        );
        let error = ClaimError::new_en(
            ClaimFailureKind::Timeout,
            "灯塔认领请求失败：超时",
            "lighthouse claim request failed: timed out",
        );
        let finding = tag_network_exposure(unavailable_finding(&lighthouse, &error), Some(2));
        assert!(
            finding
                .title_en
                .as_deref()
                .is_some_and(|title| title.starts_with("External reachability not measured")),
            "{:?}",
            finding.title_en
        );
        let detail_en = finding.detail_en.as_deref().expect("detail_en");
        assert!(detail_en.starts_with("Conclusion:"), "{detail_en}");
        assert!(detail_en.contains("request timed out"), "{detail_en}");
        assert!(
            detail_en.contains("lighthouse claim request failed: timed out"),
            "{detail_en}"
        );
        assert!(
            detail_en.ends_with(
                "Declaration: network exposure level L2 (dev; declared by gateway); threat level low"
            ),
            "{detail_en}"
        );
        assert_eq!(finding.limits_en.len(), finding.limits.len());
        assert!(
            finding
                .limits_en
                .iter()
                .any(|limit| limit.starts_with("Failure class timeout:")),
            "{:?}",
            finding.limits_en
        );

        for finding in [
            no_listener_ports_finding(&lighthouse),
            listener_scan_unavailable_finding(&lighthouse),
        ] {
            assert!(
                finding.title_en.as_deref().is_some(),
                "{:?}",
                finding.title_en
            );
            assert!(
                finding
                    .detail_en
                    .as_deref()
                    .is_some_and(|detail| detail.starts_with("Conclusion:")),
                "{:?}",
                finding.detail_en
            );
            assert_eq!(finding.limits_en.len(), finding.limits.len());
        }
    }

    #[test]
    fn result_detail_leads_with_a_conclusion_and_readable_lines() {
        let finding = finding_from_result(
            &light("internet", "vantage-1", "internet", "", "prb_1"),
            &result(),
            &[443, 8080],
        );
        let lines: Vec<&str> = finding.detail.lines().collect();
        assert!(lines[0].starts_with("结论："), "{:?}", lines);
        assert!(lines[0].contains("2 个目标中 1 个可访问"), "{:?}", lines);
        assert!(
            lines.iter().any(|line| line.starts_with("观测：")),
            "{:?}",
            lines
        );
        assert!(
            lines.iter().any(|line| line.starts_with("目标：")),
            "{:?}",
            lines
        );
        assert!(
            lines.iter().any(|line| line.starts_with("本机侧判断：")),
            "{:?}",
            lines
        );
        assert!(
            finding.title.contains("1/2 个目标可访问"),
            "{}",
            finding.title
        );
    }

    fn target(port: u16, outcome: &str) -> LightTargetResult {
        LightTargetResult {
            proto: "tcp".into(),
            family: "v4".into(),
            port,
            outcome: outcome.into(),
            latency_ms: if outcome == "timeout" { 2000 } else { 12 },
            detail: if outcome == "timeout" {
                Some("connect timed out".into())
            } else {
                None
            },
        }
    }

    fn binding(port: u16, outcome: &str) -> LightBindingResult {
        LightBindingResult {
            port,
            outcome: outcome.into(),
            detail: None,
        }
    }

    #[test]
    fn parse_local_ipv4_addresses_handles_iface_cidr_lines() {
        let lines: Vec<String> = [
            "eth0 10.158.0.10/24",
            "eth1 203.0.113.7/32",
            "eth2 2001:db8::1/64",
            "weird",
        ]
        .into_iter()
        .map(str::to_string)
        .collect();
        assert_eq!(
            parse_local_ipv4_addresses(&lines),
            vec!["10.158.0.10", "203.0.113.7"]
        );
    }

    /// 目标多时 detail 带紧凑端口结果，作为 `rows` 被上行退化掉时的备份清单。
    #[test]
    fn many_targets_get_compact_port_summary_in_detail() {
        let mut many = result();
        many.targets = (1..=40).map(|port| target(port, "timeout")).collect();
        let finding = finding_from_result(
            &light("internet", "vantage-1", "internet", "", "prb_1"),
            &many,
            &(1..=40).collect::<Vec<u16>>(),
        );
        assert!(
            finding.detail.contains("\n端口结果："),
            "{}",
            finding.detail
        );
        assert!(
            finding.detail.contains("tcp/v4/1=timeout")
                && finding.detail.contains("tcp/v4/40=timeout"),
            "{}",
            finding.detail
        );

        // 目标少时保持原有报告形状，不额外加行。
        let small = finding_from_result(
            &light("internet", "vantage-1", "internet", "", "prb_1"),
            &result(),
            &[443, 8080],
        );
        assert!(!small.detail.contains("端口结果："), "{}", small.detail);
    }

    #[test]
    fn bounded_submitted_ports_dedupes_caps_and_counts() {
        let mut ports = vec![443, 443, 0];
        ports.extend(1..=300);
        let (submitted, total) = bounded_submitted_ports(&ports);
        assert_eq!(total, 301);
        assert_eq!(submitted.len(), MAX_SUBMITTED_PORTS);
        assert_eq!(submitted[0], 443);
        assert_eq!(*submitted.last().unwrap(), 255);

        let (small, total) = bounded_submitted_ports(&[0, 22, 22, 443]);
        assert_eq!(small, vec![22, 443]);
        assert_eq!(total, 2);
    }

    /// 本机监听端口超过单任务上限：只提交前 256 个（请求体不超灯塔 8KB 限制），
    /// 并在报告 limits 里明确写出未探测数量，不静默丢端口。
    #[tokio::test]
    async fn claim_body_caps_ports_to_256_and_notes_truncation() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buffer = vec![0u8; 16 * 1024];
                let read = socket.read(&mut buffer).await.unwrap_or(0);
                let _ = tx.send(String::from_utf8_lossy(&buffer[..read]).to_string());
                let body = r#"{"probe_id":"prb_1","vantage_id":"vantage-1","observed_source_ip":"203.0.113.10","targets":[{"proto":"tcp","family":"v4","port":1,"outcome":"reachable","latency_ms":1}],"started_at":"2026-12-25T00:00:00Z","finished_at":"2026-12-25T00:00:01Z"}"#;
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.flush().await;
            }
        });
        let config = test_config(format!("http://{addr}"));
        let task = task(vec![light("", "", "", "", "prb_1")]);
        let ports: Vec<u16> = (1..=300).collect();
        let findings = investigate(Some(&config), &task, &ports, true).await;
        let finding = &findings[0];
        assert_eq!(finding.rows.len(), 1);
        assert_eq!(
            finding.coverage.skipped, 255,
            "灯塔只回 1 个：其余 255 个记 skipped"
        );
        assert!(
            finding
                .limits
                .iter()
                .any(|limit| limit.contains("其余 44 个未探测")),
            "{:?}",
            finding.limits
        );
        assert!(
            finding
                .limits
                .iter()
                .any(|limit| limit.contains("灯塔只返回 1 个探测结果；其余 255 个未探测")),
            "{:?}",
            finding.limits
        );
        let request = rx.await.expect("request captured");
        let (_, body) = request
            .split_once("\r\n\r\n")
            .expect("request has header/body split");
        let body: serde_json::Value = serde_json::from_str(body).expect("request json");
        let submitted = body["ports"].as_array().expect("ports array");
        assert_eq!(submitted.len(), MAX_SUBMITTED_PORTS);
        assert_eq!(submitted[0], 1);
        assert_eq!(submitted[255], 256);
        assert!(!submitted.iter().any(|port| port == 257));
    }

    /// 方向性结论：与灯塔所在网络「可出 / 可入」分开表述。
    #[test]
    fn direction_verdict_distinguishes_outbound_and_inbound() {
        let light = light(
            "internal-DAYU01",
            "internal-DAYU01",
            "internal",
            "",
            "prb_1",
        );

        // 认领成功 + 目标全超时 + 验证端口也被挡 → 可出不可入。
        let mut blocked = result();
        blocked.vantage_id = "internal-DAYU01".into();
        blocked.targets = vec![target(22, "timeout"), target(2379, "timeout")];
        blocked.binding = Some(binding(8443, "timeout"));
        let finding = finding_from_result(&light, &blocked, &[22, 2379]);
        assert!(
            finding
                .title
                .starts_with("外部可访问性实测（internal-DAYU01）：可出不可入"),
            "{}",
            finding.title
        );
        assert!(
            finding
                .detail
                .starts_with("结论：与 internal-DAYU01 网络：可出不可入"),
            "{}",
            finding.detail
        );
        assert!(
            finding
                .detail
                .contains("出向（agentd→灯塔）认领成功=可访问"),
            "{}",
            finding.detail
        );
        assert!(
            finding.detail.contains("验证端口 8443"),
            "{}",
            finding.detail
        );

        // 任一项能收到响应（reachable / refused）→ 不能再说「不可入」。
        let mut reachable = blocked.clone();
        reachable.targets = vec![target(22, "timeout"), target(443, "reachable")];
        let finding = finding_from_result(&light, &reachable, &[22, 443]);
        assert!(
            finding
                .detail
                .contains("与 internal-DAYU01 网络：可出，入向部分可访问"),
            "{}",
            finding.detail
        );
        assert!(!finding.title.contains("可出不可入"), "{}", finding.title);

        let mut refused = blocked.clone();
        refused.targets = vec![target(22, "refused"), target(443, "refused")];
        let finding = finding_from_result(&light, &refused, &[22, 443]);
        assert!(
            finding.detail.contains("网络：可出可入"),
            "{}",
            finding.detail
        );
        assert!(
            finding.detail.contains("端口未监听或被拒"),
            "{}",
            finding.detail
        );

        // 验证端口可从灯塔到达 → 入向存在可访问路径，不是主机级不可入。
        let mut verified = blocked.clone();
        verified.binding = Some(binding(8443, "verified"));
        let finding = finding_from_result(&light, &verified, &[22, 2379]);
        assert!(
            finding.detail.contains("网络：可出，入向部分可访问"),
            "{}",
            finding.detail
        );
        assert!(!finding.title.contains("可出不可入"), "{}", finding.title);

        // 未做路径绑定验证：只能写「入向未确认」，不能断言主机级不可入。
        let mut unverified = blocked.clone();
        unverified.binding = None;
        let finding = finding_from_result(&light, &unverified, &[22, 2379]);
        assert!(
            finding.detail.contains("网络：可出，入向未确认"),
            "{}",
            finding.detail
        );
        assert!(!finding.detail.contains("可出不可入"), "{}", finding.detail);
    }

    /// 认领失败也给出方向结论：出向失败分类区分不可出 / TLS 失败 / 已到达 HTTP。
    #[test]
    fn claim_failure_direction_uses_failure_class() {
        let light = light(
            "internal-dysec-hk",
            "internal-dysec-hk",
            "internal",
            "",
            "prb_1",
        );
        let cases = [
            (
                ClaimFailureKind::Timeout,
                "不可出，入向未测",
                "class=timeout",
            ),
            (ClaimFailureKind::Dns, "不可出，入向未测", "class=dns"),
            (
                ClaimFailureKind::Connect,
                "不可出，入向未测",
                "class=connect",
            ),
            (
                ClaimFailureKind::Tls,
                "出向网络可访问但 TLS 失败，入向未测",
                "class=tls",
            ),
            (
                ClaimFailureKind::Rejected,
                "可出，入向未测",
                "class=http_rejected",
            ),
            (
                ClaimFailureKind::Response,
                "可出，入向未测",
                "class=response",
            ),
            (ClaimFailureKind::Config, "方向未确认", "class=config"),
            (ClaimFailureKind::Other, "方向未确认", "class=other"),
        ];
        for (kind, verdict, class) in cases {
            let finding = unavailable_finding(&light, &ClaimError::new(kind, "灯塔认领请求失败"));
            let expected = format!("与 internal-dysec-hk 网络：{verdict}");
            assert!(
                finding.detail.contains(&expected),
                "{kind:?}: {}",
                finding.detail
            );
            assert!(
                finding.title.contains(verdict),
                "{kind:?}: {}",
                finding.title
            );
            assert!(
                finding.detail.contains(class),
                "{kind:?}: {}",
                finding.detail
            );
            assert!(finding.detail.starts_with("结论："), "{}", finding.detail);
        }
    }

    #[test]
    fn timeout_analysis_distinguishes_local_service_states_via_binding() {
        let light = light(
            "internal-DAYU01",
            "internal-DAYU01",
            "internal",
            "",
            "prb_1",
        );
        let mut timed_out = result();
        timed_out.targets = vec![
            LightTargetResult {
                proto: "tcp".into(),
                family: "v4".into(),
                port: 22,
                outcome: "timeout".into(),
                latency_ms: 2000,
                detail: Some("connect timed out".into()),
            },
            LightTargetResult {
                proto: "tcp".into(),
                family: "v4".into(),
                port: 2379,
                outcome: "timeout".into(),
                latency_ms: 2000,
                detail: Some("connect timed out".into()),
            },
        ];
        timed_out.binding = Some(LightBindingResult {
            port: 8443,
            outcome: "timeout".into(),
            detail: None,
        });
        let finding = finding_from_result(&light, &timed_out, &[22, 2379, 2380]);
        assert!(finding.detail.contains("本机侧判断"), "{}", finding.detail);
        assert!(
            finding.detail.contains("均在本次本机 LISTEN 快照中"),
            "{}",
            finding.detail
        );
        assert!(
            finding.detail.contains("主机级入向路径不通"),
            "{}",
            finding.detail
        );
        assert!(
            finding
                .rows
                .iter()
                .all(|row| row.note.contains("local_listener=listen_at_scan"))
        );

        // 同一结果里已有 reachable 目标：不能归因为主机级入向全不通，应归为端口差异。
        let mut mixed = timed_out.clone();
        mixed.targets.push(LightTargetResult {
            proto: "tcp".into(),
            family: "v4".into(),
            port: 2380,
            outcome: "reachable".into(),
            latency_ms: 12,
            detail: None,
        });
        let finding = finding_from_result(&light, &mixed, &[22, 2379, 2380]);
        assert!(
            finding.detail.contains("入向按端口差异"),
            "{}",
            finding.detail
        );
        assert!(
            !finding.detail.contains("主机级入向路径不通"),
            "{}",
            finding.detail
        );

        // 验证端口验证成功：入向能到 agentd，更像逐端口过滤。
        timed_out.binding = Some(LightBindingResult {
            port: 8443,
            outcome: "verified".into(),
            detail: None,
        });
        let finding = finding_from_result(&light, &timed_out, &[22, 2379, 2380]);
        assert!(finding.detail.contains("逐端口过滤"), "{}", finding.detail);

        // 端口不在本次本机监听快照里：不声称「服务已启动」。
        let finding = finding_from_result(&light, &timed_out, &[22]);
        assert!(
            finding.detail.contains("不在本次本机监听发现里"),
            "{}",
            finding.detail
        );
        assert!(finding.rows[1].note.contains("local_listener=not_in_scan"));
    }

    #[test]
    fn reachable_only_result_has_no_timeout_analysis() {
        let mut ok = result();
        ok.targets.retain(|target| target.outcome == "reachable");
        let finding = finding_from_result(
            &light("internet", "vantage-1", "internet", "", "prb_1"),
            &ok,
            &[443],
        );
        assert!(!finding.detail.contains("本机侧判断"), "{}", finding.detail);
        assert!(
            finding
                .limits
                .iter()
                .all(|limit| !limit.contains("本机侧判断依据")),
            "{:?}",
            finding.limits
        );
    }

    /// `refused`（主机回 RST）同样证明到主机的 TCP 路径可访问：不能算“主机级入向全不通”。
    #[test]
    fn timeout_analysis_treats_refused_as_host_answered() {
        let light = light(
            "internal-DAYU01",
            "internal-DAYU01",
            "internal",
            "",
            "prb_1",
        );
        let mut mixed = result();
        mixed.targets = vec![
            LightTargetResult {
                proto: "tcp".into(),
                family: "v4".into(),
                port: 22,
                outcome: "timeout".into(),
                latency_ms: 2000,
                detail: Some("connect timed out".into()),
            },
            LightTargetResult {
                proto: "tcp".into(),
                family: "v4".into(),
                port: 2379,
                outcome: "refused".into(),
                latency_ms: 3,
                detail: Some("connection refused".into()),
            },
        ];
        mixed.binding = Some(LightBindingResult {
            port: 8443,
            outcome: "timeout".into(),
            detail: None,
        });
        let finding = finding_from_result(&light, &mixed, &[22, 2379]);
        assert!(
            finding.detail.contains("入向按端口差异"),
            "{}",
            finding.detail
        );
        assert!(
            !finding.detail.contains("主机级入向路径不通"),
            "{}",
            finding.detail
        );
    }

    /// 非 TCP IPv4 目标不在 `discovered_ports` 的覆盖范围：不能声称“listen_at_scan”。
    #[test]
    fn timeout_analysis_labels_non_tcp_v4_targets_as_unscoped() {
        let light = light(
            "internal-DAYU01",
            "internal-DAYU01",
            "internal",
            "",
            "prb_1",
        );
        let mut result = result();
        result.targets = vec![LightTargetResult {
            proto: "tcp".into(),
            family: "v6".into(),
            port: 22,
            outcome: "timeout".into(),
            latency_ms: 2000,
            detail: None,
        }];
        let finding = finding_from_result(&light, &result, &[22]);
        assert!(
            finding.rows[0].note.contains("local_listener=unscoped"),
            "{}",
            finding.rows[0].note
        );
        assert!(
            finding
                .detail
                .contains("不在本机监听发现范围（仅 TCP IPv4）"),
            "{}",
            finding.detail
        );
    }

    #[test]
    fn log_safe_detail_folds_newlines_and_caps_length() {
        let text = format!("line1\nline2\r\n{}", "x".repeat(2000));
        let safe = log_safe_detail(&text);
        assert!(!safe.contains('\n'), "{safe}");
        assert!(!safe.contains('\r'), "{safe}");
        assert_eq!(safe.chars().count(), MAX_LOG_DETAIL_CHARS + 1);
        assert!(safe.ends_with('…'), "{safe}");
        assert_eq!(log_safe_detail("plain detail"), "plain detail");
    }

    #[test]
    fn claim_failure_kinds_have_unique_tokens_and_next_steps() {
        let kinds = [
            ClaimFailureKind::Config,
            ClaimFailureKind::Dns,
            ClaimFailureKind::Connect,
            ClaimFailureKind::Timeout,
            ClaimFailureKind::Tls,
            ClaimFailureKind::Rejected,
            ClaimFailureKind::Response,
            ClaimFailureKind::Other,
        ];
        let mut tokens = std::collections::BTreeSet::new();
        for kind in kinds {
            assert!(
                tokens.insert(kind.as_str()),
                "duplicate token {}",
                kind.as_str()
            );
            assert!(
                !kind.next_step().is_empty(),
                "{} has no next_step",
                kind.as_str()
            );
        }
        assert_eq!(tokens.len(), kinds.len());
    }

    #[test]
    fn claim_failure_is_unknown_not_not_exposed() {
        let light = light("internal-X4", "internal-X4", "internal", "", "prb_1");
        let error = ClaimError::new(
            ClaimFailureKind::Connect,
            "灯塔认领请求失败：connect refused",
        );
        let finding = unavailable_finding(&light, &error);
        assert_eq!(finding.id, "exposure.reachability");
        assert_eq!(finding.status, Status::Unknown);
        assert!(
            finding.title.starts_with("外部可访问性实测未完成："),
            "{}",
            finding.title
        );
        assert!(finding.detail.starts_with("结论："), "{}", finding.detail);
        assert!(finding.detail.contains("internal-X4"), "{}", finding.detail);
        assert!(
            finding.detail.contains("class=connect"),
            "{}",
            finding.detail
        );
        assert!(
            finding
                .limits
                .iter()
                .any(|limit| limit.contains("不是「未暴露」"))
        );
        assert!(
            finding
                .limits
                .iter()
                .any(|limit| limit.contains("失败分类 connect")),
            "{:?}",
            finding.limits
        );
        assert!(!finding.detail.contains("plt_secret"));
    }

    #[test]
    fn describe_error_chain_appends_sources_without_duplicates() {
        #[derive(Debug)]
        struct Inner(String);
        impl std::fmt::Display for Inner {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(&self.0)
            }
        }
        impl std::error::Error for Inner {}

        #[derive(Debug)]
        struct Outer(String, Inner);
        impl std::fmt::Display for Outer {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(&self.0)
            }
        }
        impl std::error::Error for Outer {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                Some(&self.1)
            }
        }

        let err = Outer(
            "error sending request".into(),
            Inner("dns error: failed to lookup address information".into()),
        );
        let text = describe_error_chain(&err);
        assert_eq!(
            text,
            "error sending request -> dns error: failed to lookup address information"
        );

        // 原因碎片已经在头部文本里时不再重复拼。
        let dup = Outer("outer mentions dns error".into(), Inner("dns error".into()));
        assert_eq!(describe_error_chain(&dup), "outer mentions dns error");

        // 分类只用 source() 链：外层 URL 里的 dns / tls 字面量不参与。
        let url = Outer(
            "error sending request for url (https://dns.tls.example:19600/api)".into(),
            Inner("tcp connect error: Connection refused".into()),
        );
        assert_eq!(
            error_source_chain(&url),
            "tcp connect error: Connection refused"
        );
        assert_eq!(
            classify_transport_failure(&error_source_chain(&url)),
            ClaimFailureKind::Connect
        );
    }

    /// 超长 source() 链深度封顶，不会无限展开。
    #[test]
    fn error_chain_depth_is_bounded() {
        #[derive(Debug)]
        struct Layer {
            level: usize,
            next: Option<Box<Layer>>,
        }
        impl std::fmt::Display for Layer {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "layer {}", self.level)
            }
        }
        impl std::error::Error for Layer {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                self.next
                    .as_deref()
                    .map(|next| next as &(dyn std::error::Error + 'static))
            }
        }
        let mut layer = Layer {
            level: 0,
            next: None,
        };
        for level in 1..=32 {
            layer = Layer {
                level,
                next: Some(Box::new(layer)),
            };
        }
        let chain = error_source_chain(&layer);
        let segments = chain.split(" -> ").count();
        assert_eq!(segments, MAX_ERROR_CHAIN_DEPTH);
        let described = describe_error_chain(&layer);
        assert_eq!(described.matches(" -> ").count() + 1, segments + 1);
    }

    #[test]
    fn transport_failure_classification_covers_stages() {
        assert_eq!(
            classify_transport_failure(
                "error sending request for url (https://l:1) -> dns error: failed to lookup address information: nodename nor servname provided"
            ),
            ClaimFailureKind::Dns
        );
        assert_eq!(
            classify_transport_failure(
                "error sending request -> client error (Connect) -> invalid peer certificate: UnknownIssuer"
            ),
            ClaimFailureKind::Tls
        );
        assert_eq!(
            classify_transport_failure(
                "error sending request -> client error (Connect) -> connection error -> received fatal alert: CertificateUnknown"
            ),
            ClaimFailureKind::Tls
        );
        assert_eq!(
            classify_transport_failure(
                "error sending request -> operation timed out -> connect timed out"
            ),
            ClaimFailureKind::Timeout
        );
        assert_eq!(
            classify_transport_failure(
                "error sending request -> client error (Connect) -> tcp connect error: Connection refused (os error 111)"
            ),
            ClaimFailureKind::Connect
        );
        assert_eq!(
            classify_transport_failure("error sending request for url (https://l:1)"),
            ClaimFailureKind::Other
        );
        // URL / hostname 里的 dns / tls 字面量不应误分类（分类只看 source() 链，且关键词收紧）。
        assert_eq!(
            classify_transport_failure("tcp connect error: Connection refused (dns.example:19600)"),
            ClaimFailureKind::Connect
        );
        assert_eq!(
            classify_transport_failure("connection error: Connection refused to tls.example:19600"),
            ClaimFailureKind::Connect
        );
    }

    /// 连死口得到的失败节带失败分类（connect），不是只有一句 `unknown`。
    #[tokio::test]
    async fn connection_failure_reports_failure_class_in_finding() {
        let dead = {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            l.local_addr().unwrap()
        };
        let config = test_config(String::new());
        let task = task(vec![light(
            "internal-X4",
            "internal-X4",
            "internal",
            &format!("http://{dead}"),
            "prb_1",
        )]);
        let findings = investigate(Some(&config), &task, &[443], true).await;
        let finding = &findings[0];
        assert_eq!(finding.status, Status::Unknown);
        assert!(
            finding.detail.contains("class=connect"),
            "{}",
            finding.detail
        );
        assert!(
            finding
                .limits
                .iter()
                .any(|limit| limit.contains("失败分类 connect")),
            "{:?}",
            finding.limits
        );
    }

    #[test]
    fn split_pem_certificates_keeps_each_block() {
        let bundle = "comment\n-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nBBB\n-----END CERTIFICATE-----\n";
        let certs = split_pem_certificates(bundle);
        assert_eq!(certs.len(), 2);
        assert!(certs[0].starts_with("-----BEGIN CERTIFICATE-----\nAAA"));
        assert!(certs[1].contains("BBB"));
        assert!(split_pem_certificates("not a pem").is_empty());
    }

    fn test_config(endpoint: String) -> AgentConfig {
        let mut config = AgentConfig::new(
            crate::config::agent_config::AgentSection::default(),
            crate::config::agent_config::ControlPlaneSection::default(),
            crate::config::agent_config::PathsSection::default(),
            crate::config::agent_config::ExecutionSection::default(),
        );
        config.light.endpoint = Some(endpoint);
        config.light.timeout_seconds = 5;
        // 测试里的本地 mock 灯塔是明文 http；显式开启开发开关。
        config.light.allow_insecure_http = true;
        // 单元测试不临时监听候选端口（避免绑定 443/80 等真实端口）；
        // 专门验证 binding 的用例自行指定空闲端口。
        config.light.binding_port_candidates.clear();
        config
    }

    /// 认领请求带 `probe_id` / `token`，成功结果转成 `exposure.reachability` 证据节。
    #[tokio::test]
    async fn claim_round_trips_against_a_light_http_mock() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buffer = vec![0u8; 8 * 1024];
                let read = socket.read(&mut buffer).await.unwrap_or(0);
                let _ = tx.send(String::from_utf8_lossy(&buffer[..read]).to_string());
                let body = r#"{"probe_id":"prb_1","tenant_id":"tenant-a","env_id":"env-dev","agent_id":"agent-1","vantage_id":"vantage-1","mode":"existing_listener","observed_source_ip":"203.0.113.10","targets":[{"proto":"tcp","family":"v4","port":443,"outcome":"reachable","latency_ms":12}],"started_at":"2026-12-25T00:00:00Z","finished_at":"2026-12-25T00:00:01Z"}"#;
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.flush().await;
            }
        });
        let config = test_config(format!("http://{addr}"));
        // 旧单灯塔形态：任务不带地址，回落 `[light].endpoint`。
        let task = task(vec![light("", "", "", "", "prb_1")]);
        let findings = investigate(Some(&config), &task, &[443], true).await;
        assert_eq!(findings.len(), 1);
        let finding = &findings[0];
        assert_eq!(finding.id, "exposure.reachability");
        assert_eq!(finding.status, Status::Ok);
        assert_eq!(finding.rows[0].label, "tcp/v4/443");
        assert_eq!(finding.rows[0].value, "reachable");
        let request = rx.await.expect("request captured");
        assert!(
            request.starts_with("POST /api/v1/agent/probe-tasks:claim "),
            "{request}"
        );
        assert!(request.contains("\"probe_id\":\"prb_1\""), "{request}");
        assert!(request.contains("\"token\":\"plt_secret\""), "{request}");
        assert!(
            request.contains("\"ports\":[443]"),
            "发现到的端口要随认领提交：{request}"
        );
        assert!(!format!("{finding:?}").contains("plt_secret"));
    }

    /// 灯塔不可访问 / 拒绝认领：落 `unknown` 证据节，不把整份 exposure 报告打失败。
    #[tokio::test]
    async fn claim_rejection_becomes_unknown_evidence() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buffer = [0u8; 4096];
                let _ = socket.read(&mut buffer).await;
                let body = r#"{"error":{"code":"task_expired","message":"task expired"}}"#;
                let response = format!(
                    "HTTP/1.1 409 Conflict\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.flush().await;
            }
        });
        let config = test_config(String::new());
        let task = task(vec![light(
            "internal-X4",
            "internal-X4",
            "internal",
            &format!("http://{addr}"),
            "prb_1",
        )]);
        let findings = investigate(Some(&config), &task, &[443], true).await;
        let finding = &findings[0];
        assert_eq!(finding.id, "exposure.reachability");
        assert_eq!(finding.status, Status::Unknown);
        assert!(
            finding.detail.contains("task_expired"),
            "{}",
            finding.detail
        );
        assert!(
            finding.detail.contains("class=http_rejected"),
            "{}",
            finding.detail
        );
        assert!(!finding.detail.contains("plt_secret"));
    }

    /// 灯塔返回的 probe_id 与预期不一致：落 `unknown`，分类为 response（响应校验失败）。
    #[tokio::test]
    async fn mismatched_claim_response_reports_response_class() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buffer = [0u8; 4096];
                let _ = socket.read(&mut buffer).await;
                let body = r#"{"probe_id":"prb_other","vantage_id":"internal-X4","observed_source_ip":"203.0.113.10","targets":[{"proto":"tcp","family":"v4","port":443,"outcome":"timeout","latency_ms":2000}],"started_at":"2026-12-25T00:00:00Z","finished_at":"2026-12-25T00:00:02Z"}"#;
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.flush().await;
            }
        });
        let config = test_config(String::new());
        let task = task(vec![light(
            "internal-X4",
            "internal-X4",
            "internal",
            &format!("http://{addr}"),
            "prb_1",
        )]);
        let findings = investigate(Some(&config), &task, &[443], true).await;
        let finding = &findings[0];
        assert_eq!(finding.status, Status::Unknown);
        assert!(
            finding.detail.contains("class=response"),
            "{}",
            finding.detail
        );
        assert!(
            finding.detail.contains("probe_id 不匹配"),
            "{}",
            finding.detail
        );
    }

    /// 灯塔响应里出现未提交的端口：按 response 错误落 unknown，不能写进报告（不能扩大范围）。
    #[tokio::test]
    async fn claim_response_with_unsubmitted_port_is_rejected() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buffer = [0u8; 4096];
                let _ = socket.read(&mut buffer).await;
                let body = r#"{"probe_id":"prb_1","vantage_id":"internal-X4","observed_source_ip":"203.0.113.10","targets":[{"proto":"tcp","family":"v4","port":999,"outcome":"reachable","latency_ms":1}],"started_at":"2026-12-25T00:00:00Z","finished_at":"2026-12-25T00:00:01Z"}"#;
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
            }
        });
        let config = test_config(String::new());
        let task = task(vec![light(
            "internal-X4",
            "internal-X4",
            "internal",
            &format!("http://{addr}"),
            "prb_1",
        )]);
        let findings = investigate(Some(&config), &task, &[443], true).await;
        let finding = &findings[0];
        assert_eq!(finding.status, Status::Unknown);
        assert!(
            finding.detail.contains("class=response"),
            "{}",
            finding.detail
        );
        assert!(
            finding.detail.contains("未提交端口：999"),
            "{}",
            finding.detail
        );
        assert!(finding.rows.is_empty(), "不能把未提交端口写进报告");
    }

    #[tokio::test]
    async fn missing_light_endpoint_is_unknown_not_panic() {
        let task = task(vec![light("", "", "", "", "prb_1")]);
        let findings = investigate(None, &task, &[443], true).await;
        let finding = &findings[0];
        assert_eq!(finding.status, Status::Unknown);
        assert!(finding.detail.contains("[light]"), "{}", finding.detail);
        assert!(
            finding.detail.contains("class=config"),
            "{}",
            finding.detail
        );
    }

    /// 多灯塔：一台失败不影响另一台；各自一节 `exposure.reachability`（按 vantage 分栏）。
    #[tokio::test]
    async fn multiple_lighthouses_produce_one_section_per_vantage() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            for _ in 0..2 {
                if let Ok((mut socket, _)) = listener.accept().await {
                    let mut buffer = vec![0u8; 8 * 1024];
                    let _ = socket.read(&mut buffer).await;
                    let body = r#"{"probe_id":"prb_1","tenant_id":"tenant-a","env_id":"env-dev","agent_id":"agent-1","vantage_id":"internal-X4","mode":"existing_listener","observed_source_ip":"203.0.113.10","targets":[{"proto":"tcp","family":"v4","port":443,"outcome":"reachable","latency_ms":12}],"started_at":"2026-12-25T00:00:00Z","finished_at":"2026-12-25T00:00:01Z"}"#;
                    let response = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = socket.write_all(response.as_bytes()).await;
                    let _ = socket.flush().await;
                }
            }
        });
        // 另一个端口立刻关掉：保证拒绝连接（失败那一台）。
        let dead = {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            l.local_addr().unwrap()
        };
        let config = test_config(String::new());
        let task = task(vec![
            light(
                "internal-X4",
                "internal-X4",
                "internal",
                &format!("http://{addr}"),
                "prb_1",
            ),
            light(
                "internet",
                "internet",
                "internet",
                &format!("http://{dead}"),
                "prb_2",
            ),
        ]);
        let findings = investigate(Some(&config), &task, &[443], true).await;
        assert_eq!(findings.len(), 2);
        assert!(findings.iter().all(|f| f.id == "exposure.reachability"));
        assert_eq!(findings[0].status, Status::Ok);
        assert!(findings[0].detail.contains("internal-X4"));
        assert_eq!(findings[1].status, Status::Unknown);
        assert!(findings[1].detail.contains("internet"));
    }

    /// 灯塔响应里的身份字段必须与请求对齐：错配落 `unknown`，不得写进报告。
    #[test]
    fn binding_result_marks_attribution_states() {
        assert_eq!(
            classify_attribution("192.168.1.10", &["192.168.1.10".to_string()], None),
            "direct_interface"
        );
        assert_eq!(
            classify_attribution("203.0.113.10", &[], None),
            "egress_only"
        );
        let verified = LightBindingResult {
            port: 443,
            outcome: "verified".into(),
            detail: None,
        };
        assert_eq!(
            classify_attribution("203.0.113.10", &[], Some(&verified)),
            "verified_path"
        );
        let unauthenticated = LightBindingResult {
            port: 443,
            outcome: "unauthenticated".into(),
            detail: None,
        };
        assert_eq!(
            classify_attribution("203.0.113.10", &[], Some(&unauthenticated)),
            "reachable_but_unauthenticated"
        );

        let mut with_binding = result();
        with_binding.binding = Some(verified);
        let finding = finding_from_result(
            &light("internet", "vantage-1", "internet", "", "prb_1"),
            &with_binding,
            &[443, 8080],
        );
        assert!(
            finding.detail.contains("出口归属：验证端口挑战成功"),
            "{}",
            finding.detail
        );
        assert!(
            finding
                .detail
                .contains("路径绑定：验证成功（验证端口 443）"),
            "{}",
            finding.detail
        );
        assert!(
            finding.rows[0]
                .note
                .contains("egress_attribution=verified_path"),
            "{}",
            finding.rows[0].note
        );
    }

    #[test]
    fn mismatched_claim_response_identity_is_rejected() {
        let config = test_config(String::new());
        let expected = light("internal-X4", "vantage-1", "internal", "https://l", "prb_1");
        let mut outcome = result();
        assert!(validate_probe_result(&config, &expected, &outcome).is_ok());

        outcome.probe_id = "prb_other".into();
        assert!(
            validate_probe_result(&config, &expected, &outcome)
                .expect_err("probe_id mismatch")
                .contains("probe_id")
        );

        let mut outcome = result();
        outcome.vantage_id = "internet".into();
        assert!(
            validate_probe_result(&config, &expected, &outcome)
                .expect_err("vantage mismatch")
                .contains("vantage_id")
        );

        let mut outcome = result();
        let mut with_agent = test_config(String::new());
        with_agent.agent.agent_id = Some("agent-1".into());
        outcome.agent_id = "agent-other".into();
        assert!(
            validate_probe_result(&with_agent, &expected, &outcome)
                .expect_err("agent mismatch")
                .contains("agent_id")
        );
    }

    #[test]
    fn probe_task_debug_never_prints_the_token() {
        let mut task = task(vec![light("", "", "", "", "prb_1")]);
        task.network_exposure_level = Some(2);
        let debug = format!("{task:?}");
        assert!(!debug.contains("plt_secret"), "{debug}");
        assert!(debug.contains("<redacted>"), "{debug}");
        assert!(debug.contains("network_exposure_level: Some(2)"), "{debug}");
    }

    /// 灯塔返回重定向时不能跟随（取件号 / 客户端证书不得带到另一个地址）。
    #[tokio::test]
    async fn claim_does_not_follow_redirects() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let redirect_to = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind target")
            .local_addr()
            .expect("target addr");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buffer = [0u8; 4096];
                let _ = socket.read(&mut buffer).await;
                let response = format!(
                    "HTTP/1.1 302 Found\r\nlocation: http://{redirect_to}/steal\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                );
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.flush().await;
            }
        });
        let config = test_config(String::new());
        let task = task(vec![light(
            "internal-X4",
            "internal-X4",
            "internal",
            &format!("http://{addr}"),
            "prb_1",
        )]);
        let findings = investigate(Some(&config), &task, &[443], true).await;
        let finding = &findings[0];
        assert_eq!(finding.status, Status::Unknown);
        assert!(finding.detail.contains("302"), "{}", finding.detail);
    }

    /// 发现的端口来自本次 exposure.listeners 的发现行：TCP IPv4 非 loopback、去重保序。
    #[test]
    fn discovered_listener_ports_come_from_full_exposure_scan() {
        // 展示行只列了 1 条，但完整扫描发现 2 个端口：以 discovered_ports 为准。
        let listeners = Finding::new("exposure.listeners", Status::Ok, "监听端口已列出", "d")
            .rows(vec![Row::new("0.0.0.0:443", "tcp / uid 0", "all")])
            .with_discovered_ports(vec![443, 22, 443]);
        let other = Finding::new("exposure.firewall", Status::Ok, "t", "d").rows(vec![Row::new(
            "0.0.0.0:9999",
            "tcp",
            "not listeners",
        )]);
        assert_eq!(
            discovered_listener_ports(&[other, listeners]),
            vec![443, 22]
        );
    }

    #[tokio::test]
    async fn no_discovered_ports_does_not_claim_lighthouse() {
        let config = test_config("http://127.0.0.1:1".to_string());
        let task = task(vec![light(
            "internal-X4",
            "internal-X4",
            "internal",
            "http://127.0.0.1:1",
            "prb_1",
        )]);
        let findings = investigate(Some(&config), &task, &[], true).await;
        assert_eq!(findings.len(), 1);
        let finding = &findings[0];
        assert_eq!(finding.id, "exposure.reachability");
        assert_eq!(finding.status, Status::Unknown);
        assert_eq!(finding.title, "外部可访问性实测未执行");
        assert!(finding.detail.contains("未发现非回环 TCP IPv4 监听端口"));
        assert!(!finding.detail.contains("认领失败"));
    }

    /// 默认只收 `https://`：明文 http 灯塔地址必须在配置里显式开 dev 开关。
    #[tokio::test]
    async fn plaintext_http_endpoint_is_rejected_unless_explicitly_allowed() {
        let mut config = test_config("http://127.0.0.1:1".to_string());
        config.light.allow_insecure_http = false;
        let task = task(vec![light(
            "internal-X4",
            "internal-X4",
            "internal",
            "http://127.0.0.1:1",
            "prb_1",
        )]);
        let findings = investigate(Some(&config), &task, &[443], true).await;
        let finding = &findings[0];
        assert_eq!(finding.status, Status::Unknown);
        assert!(finding.detail.contains("https://"), "{}", finding.detail);
        assert!(
            finding.detail.contains("class=config"),
            "{}",
            finding.detail
        );
    }

    /// 认领请求带上临时验证端口的 `binding{port,nonce}`；响应里的路径绑定结果写进报告归属。
    #[tokio::test]
    async fn claim_body_carries_binding_listener_and_reports_attribution() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let http_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = http_listener.local_addr().expect("addr");
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            if let Ok((mut socket, _)) = http_listener.accept().await {
                let mut buf = [0u8; 8 * 1024];
                let read = socket.read(&mut buf).await.unwrap_or(0);
                let _ = tx.send(String::from_utf8_lossy(&buf[..read]).to_string());
                let body = r#"{"probe_id":"prb_bind","tenant_id":"tenant-a","env_id":"env-dev","agent_id":"agent-1","vantage_id":"internal-X4","mode":"existing_listener","observed_source_ip":"203.0.113.10","targets":[{"proto":"tcp","family":"v4","port":443,"outcome":"reachable","latency_ms":1}],"binding":{"port":8443,"outcome":"verified"},"started_at":"2026-12-25T00:00:00Z","finished_at":"2026-12-25T00:00:01Z"}"#;
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
            }
        });
        let probe = std::net::TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
        let bind_port = probe.local_addr().unwrap().port();
        drop(probe);
        let mut config = test_config(String::new());
        config.light.binding_port_candidates = vec![bind_port];
        let task = task(vec![light(
            "internal-X4",
            "internal-X4",
            "internal",
            &format!("http://{addr}"),
            "prb_bind",
        )]);
        let findings = investigate(Some(&config), &task, &[443], true).await;
        let request = rx.await.expect("request captured");
        assert!(request.contains("\"binding\""), "{request}");
        assert!(
            request.contains(&bind_port.to_string()),
            "request should carry binding port {bind_port}: {request}"
        );
        assert!(
            request.contains("\"probe_marker\"") && request.contains("\"ttl_base\""),
            "request should carry probe_marker base: {request}"
        );
        assert!(
            findings[0]
                .detail
                .contains("路径绑定：验证成功（验证端口 8443）"),
            "{}",
            findings[0].detail
        );
        assert!(
            findings[0].detail.contains("出口归属：验证端口挑战成功"),
            "{}",
            findings[0].detail
        );
    }

    /// 旧灯塔 `ClaimRequest` 是 deny_unknown_fields：带 `probe_marker` 被 400 拒绝时
    /// 去掉该字段重试一次，保证 agentd 先行升级也能认领。
    #[tokio::test]
    async fn claim_retries_without_probe_marker_when_old_light_rejects_unknown_field() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            for attempt in 0..2 {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let mut buf = vec![0u8; 8 * 1024];
                let read = socket.read(&mut buf).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..read]).to_string();
                let _ = tx.send(request);
                if attempt == 0 {
                    let body = r#"{"error":{"code":"invalid_request","message":"unknown field `probe_marker`"}}"#;
                    let response = format!(
                        "HTTP/1.1 400 Bad Request\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = socket.write_all(response.as_bytes()).await;
                } else {
                    let body = r#"{"probe_id":"prb_retry","tenant_id":"tenant-a","env_id":"env-dev","agent_id":"agent-1","vantage_id":"vantage-1","mode":"existing_listener","observed_source_ip":"203.0.113.10","targets":[{"proto":"tcp","family":"v4","port":443,"outcome":"reachable","latency_ms":1}],"started_at":"2026-12-25T00:00:00Z","finished_at":"2026-12-25T00:00:01Z"}"#;
                    let response = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = socket.write_all(response.as_bytes()).await;
                }
            }
        });
        let config = test_config(String::new());
        let task = task(vec![light(
            "",
            "",
            "",
            &format!("http://{addr}"),
            "prb_retry",
        )]);
        let findings = investigate(Some(&config), &task, &[443], true).await;
        let first = rx.recv().await.expect("first request");
        let second = rx.recv().await.expect("retry request");
        assert!(first.contains("\"probe_marker\""), "{first}");
        assert!(!second.contains("\"probe_marker\""), "{second}");
        assert!(second.contains("\"probe_id\":\"prb_retry\""), "{second}");
        assert_eq!(findings[0].status, Status::Ok);
        assert_eq!(findings[0].rows[0].value, "reachable");
    }

    #[tokio::test]
    async fn unavailable_listener_scan_does_not_claim_or_claim_no_ports() {
        let config = test_config("http://127.0.0.1:1".to_string());
        let task = task(vec![light(
            "internal-X4",
            "internal-X4",
            "internal",
            "http://127.0.0.1:1",
            "prb_1",
        )]);
        let findings = investigate(Some(&config), &task, &[], false).await;
        assert_eq!(findings.len(), 1);
        let finding = &findings[0];
        assert_eq!(finding.status, Status::Unknown);
        assert_eq!(finding.title, "外部可访问性实测未执行");
        assert!(finding.detail.contains("监听扫描不可用或不完整"));
        assert!(!finding.detail.contains("未发现非回环 TCP IPv4 监听端口"));

        // 即使部分扫描已经读到一些端口，扫描不完整时也不能向灯塔认领。
        let findings = investigate(Some(&config), &task, &[443, 8443], false).await;
        let finding = &findings[0];
        assert_eq!(finding.status, Status::Unknown);
        assert_eq!(finding.title, "外部可访问性实测未执行");
        assert!(finding.detail.contains("监听扫描不可用或不完整"));
        assert!(
            !finding.detail.contains("class="),
            "不完整扫描不应发起认领：{}",
            finding.detail
        );
    }

    #[test]
    fn network_exposure_level_maps_to_zone_and_threat_level() {
        assert_eq!(network_zone(Some(0)), "internet");
        assert_eq!(network_zone(Some(1)), "office");
        assert_eq!(network_zone(Some(2)), "dev");
        assert_eq!(network_zone(Some(3)), "prod");
        assert_eq!(network_zone(Some(4)), "classified");
        assert_eq!(network_zone(None), "unknown");
        // 越界值防御性落到 unknown（网关配置校验会拒 >4）。
        assert_eq!(network_zone(Some(9)), "unknown");

        assert_eq!(network_threat_level(Some(0)), "high");
        assert_eq!(network_threat_level(Some(1)), "medium");
        assert_eq!(network_threat_level(Some(2)), "low");
        assert_eq!(network_threat_level(Some(3)), "low");
        assert_eq!(network_threat_level(Some(4)), "none");
        assert_eq!(network_threat_level(None), "unknown");
        assert_eq!(network_threat_level(Some(9)), "unknown");
    }

    #[test]
    fn network_findings_carry_declared_threat_level_in_report_json() {
        let tagged = tag_network_exposure(
            finding_from_result(
                &light("internet", "vantage-1", "internet", "", "prb_1"),
                &result(),
                &[443, 8080],
            ),
            Some(1),
        );
        assert_eq!(tagged.threat_level.as_deref(), Some("medium"));
        assert_eq!(tagged.network_exposure_level, Some(1));
        assert!(
            tagged
                .detail
                .ends_with("声明：网络暴露等级 L1（office，网关声明）；威胁等级 medium"),
            "{}",
            tagged.detail
        );

        let report = crate::investigate::Report {
            topic: crate::investigate::TOPIC_EXPOSURE.to_string(),
            observed_at: "t".to_string(),
            findings: vec![
                tagged,
                Finding::new("exposure.listeners", Status::Ok, "a", "b"),
            ],
        };
        let value = report.to_json();
        assert_eq!(value["findings"][0]["threat_level"], "medium");
        assert_eq!(value["findings"][0]["network_exposure_level"], 1);
        // 主机暴露节（exposure.listeners）不挂网络威胁等级，旧 JSON 形状不变。
        assert!(value["findings"][1].get("threat_level").is_none());
        assert!(value["findings"][1].get("network_exposure_level").is_none());
    }

    #[test]
    fn unknown_network_exposure_level_is_marked_unknown_not_high() {
        let tagged = tag_network_exposure(
            unavailable_finding(
                &light("internal-X4", "internal-X4", "internal", "", "prb_1"),
                &ClaimError::new(
                    ClaimFailureKind::Connect,
                    "灯塔认领请求失败：connect refused",
                ),
            ),
            None,
        );
        assert_eq!(tagged.threat_level.as_deref(), Some("unknown"));
        assert_eq!(tagged.network_exposure_level, None);
        assert!(
            tagged
                .detail
                .ends_with("声明：网络暴露等级 未配置（unknown，网关声明）；威胁等级 unknown"),
            "{}",
            tagged.detail
        );
    }

    #[tokio::test]
    async fn no_discovered_ports_finding_carries_network_exposure_tag() {
        let config = test_config("http://127.0.0.1:1".to_string());
        let mut task = task(vec![light(
            "internal-X4",
            "internal-X4",
            "internal",
            "http://127.0.0.1:1",
            "prb_1",
        )]);
        task.network_exposure_level = Some(2);
        let findings = investigate(Some(&config), &task, &[], true).await;
        assert_eq!(findings.len(), 1);
        let finding = &findings[0];
        assert_eq!(finding.threat_level.as_deref(), Some("low"));
        assert_eq!(finding.network_exposure_level, Some(2));
        assert!(
            finding
                .detail
                .ends_with("声明：网络暴露等级 L2（dev，网关声明）；威胁等级 low"),
            "{}",
            finding.detail
        );
    }

    #[test]
    fn tagging_maps_every_declared_level_to_expected_threat() {
        for (level, zone, threat) in [
            (0u8, "internet", "high"),
            (1, "office", "medium"),
            (2, "dev", "low"),
            (3, "prod", "low"),
            (4, "classified", "none"),
        ] {
            let tagged = tag_network_exposure(
                Finding::new("exposure.reachability", Status::Unknown, "t", "d"),
                Some(level),
            );
            assert_eq!(tagged.network_exposure_level, Some(level));
            assert_eq!(tagged.threat_level.as_deref(), Some(threat));
            assert!(
                tagged.detail.ends_with(&format!(
                    "声明：网络暴露等级 L{level}（{zone}，网关声明）；威胁等级 {threat}"
                )),
                "{}",
                tagged.detail
            );
        }
    }

    #[test]
    fn tagging_preserves_rows_hint_status_and_limits() {
        let before = finding_from_result(
            &light("internet", "vantage-1", "internet", "", "prb_1"),
            &result(),
            &[443, 8080],
        );
        let rows = before.rows.clone();
        let hint = before.hint.clone();
        let limits = before.limits.clone();
        let title = before.title.clone();
        let coverage = before.coverage;
        let tagged = tag_network_exposure(before, Some(3));
        assert_eq!(tagged.id, "exposure.reachability");
        assert_eq!(tagged.status, Status::Ok);
        assert_eq!(tagged.title, title);
        assert_eq!(tagged.rows, rows);
        assert_eq!(tagged.hint, hint);
        assert_eq!(tagged.limits, limits);
        assert_eq!(tagged.coverage, coverage);
        assert!(
            tagged.rows.iter().all(|row| !row.note.contains("威胁等级")),
            "威胁等级只写 detail，不污染证据行"
        );
    }

    #[tokio::test]
    async fn listener_scan_unavailable_finding_carries_network_exposure_tag() {
        let config = test_config("http://127.0.0.1:1".to_string());
        let mut task = task(vec![light(
            "internal-X4",
            "internal-X4",
            "internal",
            "http://127.0.0.1:1",
            "prb_1",
        )]);
        task.network_exposure_level = Some(0);
        let findings = investigate(Some(&config), &task, &[], false).await;
        assert_eq!(findings.len(), 1);
        let finding = &findings[0];
        assert_eq!(finding.status, Status::Unknown);
        assert!(finding.detail.contains("监听扫描不可用或不完整"));
        assert_eq!(finding.threat_level.as_deref(), Some("high"));
        assert_eq!(finding.network_exposure_level, Some(0));
        assert!(
            finding
                .detail
                .ends_with("声明：网络暴露等级 L0（internet，网关声明）；威胁等级 high"),
            "{}",
            finding.detail
        );
    }

    #[tokio::test]
    async fn zero_ports_with_unset_level_reports_unknown_threat_in_json() {
        let config = test_config("http://127.0.0.1:1".to_string());
        let task = task(vec![light(
            "internal-X4",
            "internal-X4",
            "internal",
            "http://127.0.0.1:1",
            "prb_1",
        )]);
        let findings = investigate(Some(&config), &task, &[], true).await;
        assert_eq!(findings.len(), 1);
        let finding = &findings[0];
        assert_eq!(finding.status, Status::Unknown);
        assert_eq!(finding.threat_level.as_deref(), Some("unknown"));
        assert_eq!(finding.network_exposure_level, None);

        let report = crate::investigate::Report {
            topic: crate::investigate::TOPIC_EXPOSURE.to_string(),
            observed_at: "t".to_string(),
            findings,
        };
        let value = report.to_json();
        assert_eq!(value["findings"][0]["threat_level"], "unknown");
        assert!(
            value["findings"][0].get("network_exposure_level").is_none(),
            "未配置等级时不应出现 network_exposure_level 字段"
        );
    }

    #[tokio::test]
    async fn multi_lighthouse_failures_all_carry_network_exposure_tag() {
        let mut task = task(vec![
            light(
                "internal-X4",
                "internal-X4",
                "internal",
                "https://internal.example:19600",
                "prb_1",
            ),
            light(
                "internet",
                "internet",
                "internet",
                "https://light.example",
                "prb_2",
            ),
        ]);
        task.network_exposure_level = Some(3);
        // 没加载到配置：两台灯塔都失败，但每节都必须带上网关声明的等级。
        let findings = investigate(None, &task, &[443], true).await;
        assert_eq!(findings.len(), 2);
        for finding in &findings {
            assert_eq!(finding.id, "exposure.reachability");
            assert_eq!(finding.status, Status::Unknown);
            assert_eq!(finding.threat_level.as_deref(), Some("low"));
            assert_eq!(finding.network_exposure_level, Some(3));
            assert!(
                finding
                    .detail
                    .ends_with("声明：网络暴露等级 L3（prod，网关声明）；威胁等级 low"),
                "{}",
                finding.detail
            );
        }
    }

    #[test]
    fn reachability_facts_map_targets_and_clamp_closed_sets() {
        let mut light = light("internal-X4", "vantage-1", "internal", "", "prb_1");
        light.network = Some("10.168.0.0/24".into());
        let facts = reachability_facts(&light, &result(), "outbound_partial_inbound");
        assert_eq!(facts.len(), 2);
        assert_eq!(facts[0].vantage_id, "vantage-1");
        assert_eq!(facts[0].vantage_kind.as_deref(), Some("internal"));
        assert_eq!(facts[0].lighthouse_id.as_deref(), Some("internal-X4"));
        assert_eq!(facts[0].proto, "tcp");
        assert_eq!(facts[0].family, "v4");
        assert_eq!(facts[0].port, 443);
        assert_eq!(facts[0].outcome, "reachable");
        assert_eq!(facts[0].observed_source_ip.as_deref(), Some("203.0.113.10"));
        assert_eq!(facts[0].egress_attribution.as_deref(), Some("egress_only"));
        assert_eq!(facts[0].vantage_network.as_deref(), Some("10.168.0.0/24"));
        assert_eq!(
            facts[0].direction.as_deref(),
            Some("outbound_partial_inbound")
        );
        assert_eq!(facts[1].port, 8080);
        assert_eq!(facts[1].outcome, "timeout");

        // 未知 outcome / binding outcome 向闭集收口；0 端口条目跳过。
        let mut odd = result();
        odd.targets.push(LightTargetResult {
            proto: "".into(),
            family: "".into(),
            port: 443,
            outcome: "open".into(),
            latency_ms: 1,
            detail: None,
        });
        odd.targets.push(LightTargetResult {
            proto: "tcp".into(),
            family: "v4".into(),
            port: 0,
            outcome: "reachable".into(),
            latency_ms: 1,
            detail: None,
        });
        odd.binding = Some(LightBindingResult {
            port: 0,
            outcome: "weird".into(),
            detail: None,
        });
        let facts = reachability_facts(&light, &odd, "outbound_inbound_unconfirmed");
        assert_eq!(facts.len(), 3, "port 0 entry is skipped");
        let mapped = facts.last().expect("mapped target");
        assert_eq!(mapped.proto, "tcp");
        assert_eq!(mapped.family, "v4");
        assert_eq!(mapped.outcome, "unknown");
        assert!(mapped.binding_outcome.is_none());
        assert!(mapped.binding_port.is_none());
    }

    /// 扩展事实草稿的连通性：发现端口为空时不认领灯塔，但仍返回空 reachability 列表。
    #[tokio::test]
    async fn investigate_with_facts_returns_empty_reachability_when_no_ports() {
        let config = test_config("http://127.0.0.1:1".to_string());
        let task = task(vec![light(
            "internal-X4",
            "internal-X4",
            "internal",
            "http://127.0.0.1:1",
            "prb_1",
        )]);
        let (findings, facts, directions, external_facts) =
            investigate_with_facts(Some(&config), &task, &[], true).await;
        assert_eq!(findings.len(), 1);
        assert!(facts.is_empty());
        assert!(directions.is_empty());
        assert!(external_facts.results.is_empty());
        assert!(external_facts.probes.is_empty());
        assert!(external_facts.targets.is_empty());
        assert!(external_facts.claims.is_empty());
    }

    #[test]
    fn direction_tokens_cover_every_verdict_and_stay_in_contract_vocabulary() {
        use wist_contracts::extended_fact::DIRECTION_VERDICTS;
        let cases = [
            (DirectionVerdict::Bidirectional, "bidirectional"),
            (DirectionVerdict::OutboundOnly, "outbound_only"),
            (
                DirectionVerdict::OutboundPartialInbound,
                "outbound_partial_inbound",
            ),
            (
                DirectionVerdict::OutboundInboundUnconfirmed,
                "outbound_inbound_unconfirmed",
            ),
            (
                DirectionVerdict::OutboundInboundUnmeasured,
                "outbound_inbound_unmeasured",
            ),
            (DirectionVerdict::OutboundBlocked, "outbound_blocked"),
            (DirectionVerdict::OutboundTlsFailed, "outbound_tls_failed"),
            (DirectionVerdict::Unknown, "unknown"),
        ];
        for (verdict, token) in cases {
            assert_eq!(verdict.token(), token);
            assert!(DIRECTION_VERDICTS.contains(&token), "{token}");
        }
        // 认领失败分类的 token 也必须在契约闭集内。
        use wist_contracts::extended_fact::FAILURE_CLASSES;
        for kind in [
            ClaimFailureKind::Config,
            ClaimFailureKind::Dns,
            ClaimFailureKind::Connect,
            ClaimFailureKind::Timeout,
            ClaimFailureKind::Tls,
            ClaimFailureKind::Rejected,
            ClaimFailureKind::Response,
            ClaimFailureKind::Other,
        ] {
            assert!(
                FAILURE_CLASSES.contains(&kind.as_str()),
                "{:?} -> {}",
                kind,
                kind.as_str()
            );
        }
    }

    #[test]
    fn finding_and_unavailable_report_show_lighthouse_network_label() {
        let mut light = light(
            "internal-DAYU01",
            "internal-DAYU01",
            "internal",
            "https://10.168.0.193:19600",
            "prb_1",
        );
        light.network = Some("10.168.0.0/24".into());
        let mut blocked = result();
        blocked.vantage_id = "internal-DAYU01".into();
        blocked.observed_source_ip = "10.158.0.10".into();
        blocked.targets = vec![target(22, "timeout"), target(2379, "timeout")];
        blocked.binding = Some(binding(8443, "timeout"));
        let finding = finding_from_result(&light, &blocked, &[22, 2379]);
        assert!(
            finding.title.starts_with(
                "外部可访问性实测（internal-DAYU01（灯塔侧 10.168.0.0/24 → 本机 10.158.0.10））：可出不可入"
            ),
            "{}",
            finding.title
        );
        assert!(
            finding.detail.starts_with(
                "结论：与 internal-DAYU01（灯塔侧 10.168.0.0/24 → 本机 10.158.0.10）网络：可出不可入"
            ),
            "{}",
            finding.detail
        );

        // 缺网段时回落 endpoint（去 scheme），再缺只显示标签。
        light.network = None;
        let finding = finding_from_result(&light, &blocked, &[22, 2379]);
        assert!(
            finding.detail.starts_with(
                "结论：与 internal-DAYU01（10.168.0.193:19600 → 本机 10.158.0.10）网络：可出不可入"
            ),
            "{}",
            finding.detail
        );
        light.endpoint.clear();
        let finding = finding_from_result(&light, &blocked, &[22, 2379]);
        assert!(
            finding
                .detail
                .starts_with("结论：与 internal-DAYU01 网络：可出不可入"),
            "{}",
            finding.detail
        );

        // 认领失败：无观测源 IP，仍带灯塔侧网段。
        light.network = Some("10.168.0.0/24".into());
        let unavailable =
            unavailable_finding(&light, &ClaimError::new(ClaimFailureKind::Timeout, "t"));
        assert!(
            unavailable.detail.starts_with(
                "结论：与 internal-DAYU01（灯塔侧 10.168.0.0/24）网络：不可出，入向未测"
            ),
            "{}",
            unavailable.detail
        );
    }

    #[test]
    fn investigate_with_facts_emits_row_and_direction_facts_on_success() {
        // 使用最小 HTTP mock 验证成功路径同时产出逐目标行与逐灯塔方向事实。
        let runtime = tokio::runtime::Runtime::new().expect("runtime");
        runtime.block_on(async {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            let addr = listener.local_addr().expect("addr");
            tokio::spawn(async move {
                if let Ok((mut socket, _)) = listener.accept().await {
                    let mut buffer = [0u8; 4096];
                    let _ = socket.read(&mut buffer).await;
                    let body = r#"{"probe_id":"prb_1","tenant_id":"tenant-a","env_id":"env-dev","agent_id":"agent-1","vantage_id":"internal-DAYU01","mode":"existing_listener","observed_source_ip":"10.158.0.10","targets":[{"proto":"tcp","family":"v4","port":22,"outcome":"timeout","latency_ms":2000}],"binding":{"port":8443,"outcome":"timeout"},"started_at":"2026-12-25T00:00:00Z","finished_at":"2026-12-25T00:00:02Z"}"#;
                    let response = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = socket.write_all(response.as_bytes()).await;
                    let _ = socket.flush().await;
                }
            });
            let config = test_config(String::new());
            let mut labeled = light(
                "internal-DAYU01",
                "internal-DAYU01",
                "internal",
                &format!("http://{addr}"),
                "prb_1",
            );
            labeled.network = Some("10.168.0.0/24".into());
            let task = task(vec![labeled]);
            let (findings, rows, directions, _external_facts) =
                investigate_with_facts(Some(&config), &task, &[22], true).await;
            assert_eq!(findings.len(), 1);
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].port, 22);
            assert_eq!(rows[0].outcome, "timeout");
            assert_eq!(rows[0].vantage_network.as_deref(), Some("10.168.0.0/24"));
            assert_eq!(rows[0].direction.as_deref(), Some("outbound_only"));
            assert_eq!(directions.len(), 1);
            assert_eq!(directions[0].vantage_id, "internal-DAYU01");
            assert_eq!(directions[0].direction, "outbound_only");
            assert_eq!(directions[0].observed_source_ip.as_deref(), Some("10.158.0.10"));
            assert_eq!(directions[0].binding_outcome.as_deref(), Some("timeout"));
            assert_eq!(directions[0].binding_port, Some(8443));
        });
    }

    #[test]
    fn display_label_prefers_network_then_endpoint_then_bare_id() {
        let mut labeled = light(
            "internal-DAYU01",
            "internal-DAYU01",
            "internal",
            "https://10.168.0.193:19600",
            "prb_1",
        );
        // 无网段 → 回落 endpoint
        assert_eq!(
            lighthouse_display_label(&labeled, None, Some("10.158.0.10")),
            "internal-DAYU01（10.168.0.193:19600 → 本机 10.158.0.10）"
        );
        // 有网段 → 网段优先
        labeled.network = Some("10.168.0.0/24".into());
        assert_eq!(
            lighthouse_display_label(&labeled, None, Some("10.158.0.10")),
            "internal-DAYU01（灯塔侧 10.168.0.0/24 → 本机 10.158.0.10）"
        );
        // 认领失败没有观测源 IP
        assert_eq!(
            lighthouse_display_label(&labeled, None, None),
            "internal-DAYU01（灯塔侧 10.168.0.0/24）"
        );
        // 网段与 endpoint 都没有 → 裸标签（旧任务兼容）
        let bare = light(
            "internal-DAYU01",
            "internal-DAYU01",
            "internal",
            "",
            "prb_1",
        );
        assert_eq!(
            lighthouse_display_label(&bare, None, Some("10.158.0.10")),
            "internal-DAYU01"
        );
    }

    #[test]
    fn internet_lighthouse_ignores_vantage_network() {
        let mut internet = light(
            "internet",
            "internet",
            "internet",
            "https://light.example:2034",
            "prb_1",
        );
        internet.network = Some("10.168.0.0/24".into());
        assert_eq!(
            lighthouse_display_label(&internet, None, Some("1.14.157.44")),
            "internet（light.example:2034 → 本机 1.14.157.44）"
        );
        let mut res = result();
        res.vantage_id = "internet".into();
        res.observed_source_ip = "1.14.157.44".into();
        let finding = finding_from_result(&internet, &res, &[443]);
        assert!(
            finding
                .title
                .contains("internet（light.example:2034 → 本机 1.14.157.44）"),
            "{}",
            finding.title
        );
        let facts = reachability_facts(&internet, &res, "outbound_only");
        assert!(!facts.is_empty());
        assert!(facts.iter().all(|fact| fact.vantage_network.is_none()));
        let direction = lighthouse_direction_fact(
            &internet,
            None,
            DirectionVerdict::OutboundOnly,
            Some("1.14.157.44"),
            None,
            None,
        )
        .expect("direction fact");
        assert!(direction.vantage_network.is_none());
        assert_eq!(direction.vantage_kind.as_deref(), Some("internet"));
    }

    #[test]
    fn direction_fact_tokens_and_failure_class_are_capped_to_contract() {
        let mut labeled = light(
            "internal-DAYU01",
            "internal-DAYU01",
            "internal",
            "https://10.168.0.193:19600",
            "prb_1",
        );
        labeled.network = Some(" 10.168.0.0/24 ".into());
        let fact = lighthouse_direction_fact(
            &labeled,
            Some("internal-DAYU01"),
            DirectionVerdict::OutboundBlocked,
            None,
            None,
            Some("timeout"),
        )
        .expect("direction fact");
        assert_eq!(fact.vantage_id, "internal-DAYU01");
        assert_eq!(fact.direction, "outbound_blocked");
        assert_eq!(fact.vantage_network.as_deref(), Some("10.168.0.0/24"));
        assert_eq!(fact.failure_class.as_deref(), Some("timeout"));

        let success = lighthouse_direction_fact(
            &labeled,
            Some("internal-DAYU01"),
            DirectionVerdict::OutboundOnly,
            Some("10.158.0.10"),
            Some(&LightBindingResult {
                port: 8443,
                outcome: "timeout".into(),
                detail: None,
            }),
            None,
        )
        .expect("direction fact");
        assert_eq!(success.direction, "outbound_only");
        assert_eq!(success.observed_source_ip.as_deref(), Some("10.158.0.10"));
        assert_eq!(success.binding_outcome.as_deref(), Some("timeout"));
        assert_eq!(success.binding_port, Some(8443));
        assert!(success.failure_class.is_none());

        // 非法 failure_class / 空 vantage 不产出。
        let odd = lighthouse_direction_fact(
            &labeled,
            None,
            DirectionVerdict::Unknown,
            None,
            None,
            Some("weird"),
        )
        .expect("direction fact");
        assert!(odd.failure_class.is_none());
        let empty = light("", "", "", "", "prb_1");
        assert!(
            lighthouse_direction_fact(&empty, None, DirectionVerdict::Unknown, None, None, None)
                .is_none()
        );
    }

    #[tokio::test]
    async fn investigate_with_facts_emits_direction_facts_even_on_claim_failure() {
        let config = test_config("http://127.0.0.1:1".to_string());
        let mut labeled = light(
            "internal-dysec-hk",
            "internal-dysec-hk",
            "internal",
            "http://127.0.0.1:1",
            "prb_1",
        );
        labeled.network = Some("10.11.0.0/24".into());
        let task = task(vec![labeled]);
        let (findings, rows, directions, _external_facts) =
            investigate_with_facts(Some(&config), &task, &[443], true).await;
        assert_eq!(findings.len(), 1);
        assert!(rows.is_empty());
        assert_eq!(directions.len(), 1);
        assert_eq!(directions[0].vantage_id, "internal-dysec-hk");
        assert_eq!(
            directions[0].vantage_network.as_deref(),
            Some("10.11.0.0/24")
        );
        assert!(directions[0].failure_class.is_some());
    }

    fn external_scan(state: &str, truncated: bool) -> Option<LightExternalTargetScan> {
        Some(LightExternalTargetScan {
            state: state.into(),
            scanned_at: "2026-12-28T07:00:00Z".into(),
            expires_at: "2026-12-28T08:00:00Z".into(),
            open_ports_count: 1,
            truncated,
            detail: String::new(),
        })
    }

    fn external_http_result(
        port: u16,
        outcome: &str,
        started_at: &str,
        finished_at: &str,
    ) -> LightExternalTargetResult {
        LightExternalTargetResult {
            proto: "tcp".into(),
            family: "v4".into(),
            port,
            outcome: outcome.into(),
            latency_ms: 3,
            detail: None,
            source_port: None,
            source_ip: None,
            probe_marker: None,
            started_at: started_at.into(),
            finished_at: finished_at.into(),
        }
    }

    fn external_target(
        ip: &str,
        kind: &str,
        sharing: &str,
        port_source: &str,
        scan: Option<LightExternalTargetScan>,
        port_mappings: Vec<LightPortMapping>,
        results: Vec<LightExternalTargetResult>,
    ) -> LightExternalTarget {
        LightExternalTarget {
            ip: ip.into(),
            family: "v4".into(),
            kind: kind.into(),
            sharing: sharing.into(),
            port_source: port_source.into(),
            scan,
            port_mappings,
            results,
        }
    }

    fn external_result_with_targets(targets: Vec<LightExternalTarget>) -> LightProbeResult {
        let mut res = result();
        res.vantage_id = "vantage-1".into();
        res.external_targets = targets;
        res.started_at = "2026-12-28T07:00:00Z".into();
        res.finished_at = "2026-12-28T07:00:05Z".into();
        res
    }

    fn syn_at(dst_port: u16, src_port: u16, at: &str) -> InboundSyn {
        InboundSyn {
            src_ip: Ipv4Addr::new(198, 51, 100, 7),
            src_port,
            dst_port,
            ttl: 64,
            tos: 0,
            observed_at: parse_rfc3339_utc(at).expect("timestamp"),
        }
    }

    #[test]
    fn external_reachability_section_confirms_local_port_mapping() {
        let lighthouse = light(
            "internet-lh1",
            "vantage-1",
            "internet",
            "https://lighthouse.example",
            "prb_1",
        );
        let res = external_result_with_targets(vec![external_target(
            "203.0.113.10",
            "eip",
            "dedicated",
            "scan_fresh",
            external_scan("scanned", false),
            vec![LightPortMapping {
                proto: "tcp".into(),
                external_port: 443,
                internal_port: 8443,
            }],
            vec![external_http_result(
                443,
                "reachable",
                "2026-12-28T07:00:01Z",
                "2026-12-28T07:00:02Z",
            )],
        )]);
        let hits = vec![syn_at(8443, 51000, "2026-12-28T07:00:01Z")];
        let finding = finding_from_external_targets(&lighthouse, &res, &hits, true)
            .expect("external section");
        assert_eq!(finding.id, "exposure.external_reachability");
        assert_eq!(finding.status, Status::Ok);
        assert_eq!(finding.rows.len(), 1);
        let row = &finding.rows[0];
        assert_eq!(row.label, "tcp/v4/203.0.113.10:443");
        assert_eq!(row.value, "reachable");
        for token in [
            "external_ip=203.0.113.10",
            "external_port=443",
            "external_kind=eip",
            "external_sharing=dedicated",
            "local_port=8443",
            "terminated_at_host=confirmed",
            "local_inbound=syn_from_198.51.100.7:51000",
            "port_source=scan_fresh",
            "scan_state=scanned",
            "scanned_at=2026-12-28T07:00:00Z",
            "scan_expires_at=2026-12-28T08:00:00Z",
            "vantage=vantage-1",
            "vantage_kind=internet",
            "lighthouse_id=internet-lh1",
            "observed_source_ip=203.0.113.10",
            "latency_ms=3",
            "side_effect=tcp_handshake_only",
        ] {
            assert!(row.note.contains(token), "missing {token}: {}", row.note);
        }
        assert_eq!(row.note_en.as_deref(), Some(row.note.as_str()));
        assert!(finding.detail.contains("确认到达本机"));
        assert!(finding.detail.contains("可访问不等于终止在本机"));
        let detail_en = finding.detail_en.as_deref().expect("detail_en");
        assert!(detail_en.contains("reachability does not prove termination on this host"));
        assert!(
            finding
                .limits
                .iter()
                .any(|limit| limit.contains("端口集有界"))
        );
        assert!(
            finding
                .limits_en
                .iter()
                .any(|limit| limit.contains("port set is bounded"))
        );

        let facts = external_reachability_facts(&lighthouse, &res, &hits, true);
        assert_eq!(facts.len(), 1);
        let fact = &facts[0];
        assert_eq!(fact.vantage_id, "vantage-1");
        assert_eq!(fact.external_ip, "203.0.113.10");
        assert_eq!(fact.kind, "eip");
        assert_eq!(fact.sharing.as_deref(), Some("dedicated"));
        assert_eq!(fact.port, 443);
        assert_eq!(fact.outcome, "reachable");
        assert_eq!(fact.local_port, Some(8443));
        assert_eq!(fact.terminated_at_host, "confirmed");
        assert_eq!(
            fact.local_inbound.as_deref(),
            Some("syn_from_198.51.100.7:51000")
        );
        assert_eq!(fact.port_source, "scan_fresh");
        assert_eq!(fact.scan_state.as_deref(), Some("scanned"));
        assert_eq!(
            fact.scan_expires_at.as_deref(),
            Some("2026-12-28T08:00:00Z")
        );
    }

    #[test]
    fn external_shared_syn_is_not_reused_across_targets() {
        let lighthouse = light(
            "internet-lh1",
            "vantage-1",
            "internet",
            "https://lighthouse.example",
            "prb_1",
        );
        let started = "2026-12-28T07:00:01Z";
        let finished = "2026-12-28T07:00:02Z";
        let res = external_result_with_targets(vec![
            external_target(
                "198.51.100.20",
                "eip",
                "dedicated",
                "scan_cache",
                external_scan("cache_hit", false),
                Vec::new(),
                vec![external_http_result(443, "reachable", started, finished)],
            ),
            external_target(
                "198.51.100.21",
                "eip",
                "dedicated",
                "scan_cache",
                external_scan("cache_hit", false),
                Vec::new(),
                vec![external_http_result(443, "reachable", started, finished)],
            ),
        ]);
        // 同一时间窗、同一本地端口只有一个 SYN：不能同时归属两个外部目标。
        let hits = vec![syn_at(443, 1897, "2026-12-28T07:00:01Z")];
        let finding = finding_from_external_targets(&lighthouse, &res, &hits, true)
            .expect("external section");
        assert_eq!(finding.rows.len(), 2);
        for row in &finding.rows {
            assert!(row.note.contains("terminated_at_host=unconfirmed"));
            assert!(row.note.contains("inbound_ambiguous=true"));
        }
        assert!(finding.detail.contains("无法唯一归属"));
        let facts = external_reachability_facts(&lighthouse, &res, &hits, true);
        assert_eq!(facts.len(), 2);
        assert!(
            facts
                .iter()
                .all(|fact| fact.terminated_at_host == "unconfirmed")
        );
    }

    #[test]
    fn external_source_port_pins_each_syn_to_one_target() {
        let lighthouse = light(
            "internet-lh1",
            "vantage-1",
            "internet",
            "https://lighthouse.example",
            "prb_1",
        );
        let started = "2026-12-28T07:00:01Z";
        let finished = "2026-12-28T07:00:02Z";
        let mut first = external_http_result(443, "reachable", started, finished);
        first.source_port = Some(51001);
        let mut second = external_http_result(443, "reachable", started, finished);
        second.source_port = Some(51002);
        let res = external_result_with_targets(vec![
            external_target(
                "203.0.113.10",
                "eip",
                "dedicated",
                "scan_cache",
                external_scan("cache_hit", false),
                Vec::new(),
                vec![first],
            ),
            external_target(
                "203.0.113.11",
                "eip",
                "dedicated",
                "scan_cache",
                external_scan("cache_hit", false),
                Vec::new(),
                vec![second],
            ),
        ]);
        let hits = vec![
            syn_at(443, 51001, "2026-12-28T07:00:01Z"),
            syn_at(443, 51002, "2026-12-28T07:00:01Z"),
        ];
        let finding = finding_from_external_targets(&lighthouse, &res, &hits, true)
            .expect("external section");
        assert_eq!(finding.rows.len(), 2);
        assert!(
            finding.rows[0]
                .note
                .contains("local_inbound=syn_from_198.51.100.7:51001")
        );
        assert!(
            finding.rows[0]
                .note
                .contains("terminated_at_host=confirmed")
        );
        assert!(
            finding.rows[1]
                .note
                .contains("local_inbound=syn_from_198.51.100.7:51002")
        );
        assert!(
            finding.rows[1]
                .note
                .contains("terminated_at_host=confirmed")
        );
        assert!(!finding.rows[0].note.contains("inbound_ambiguous=true"));
    }

    #[test]
    fn external_source_port_mismatch_stays_unconfirmed() {
        let lighthouse = light(
            "internet-lh1",
            "vantage-1",
            "internet",
            "https://lighthouse.example",
            "prb_1",
        );
        let started = "2026-12-28T07:00:01Z";
        let finished = "2026-12-28T07:00:02Z";
        let mut item = external_http_result(443, "reachable", started, finished);
        item.source_port = Some(51001);
        let res = external_result_with_targets(vec![external_target(
            "198.51.100.20",
            "eip",
            "dedicated",
            "scan_cache",
            external_scan("cache_hit", false),
            Vec::new(),
            vec![item],
        )]);
        // NAT 改写源端口：只看到 51002，不匹配灯塔报告的 51001，不得确认。
        // 用非本机观测源地址的外部 IP，避免同一认领探针目标（本机地址:端口）的确认规则介入。
        let hits = vec![syn_at(443, 51002, "2026-12-28T07:00:01Z")];
        let finding = finding_from_external_targets(&lighthouse, &res, &hits, true)
            .expect("external section");
        assert_eq!(finding.rows.len(), 1);
        let note = &finding.rows[0].note;
        assert!(note.contains("terminated_at_host=not_exposed"), "{note}");
        assert!(note.contains("local_inbound=not_observed"), "{note}");
        assert!(!note.contains("syn_from_"), "{note}");
        assert!(!note.contains("inbound_ambiguous=true"), "{note}");
        let facts = external_reachability_facts(&lighthouse, &res, &hits, true);
        assert_eq!(facts.len(), 1);
        assert_eq!(facts[0].terminated_at_host, "not_exposed");
        assert_eq!(facts[0].local_inbound.as_deref(), Some("not_observed"));
    }

    #[test]
    fn external_source_tuple_confirms_without_marker() {
        let lighthouse = light(
            "internet-lh1",
            "vantage-1",
            "internet",
            "https://lighthouse.example",
            "prb_1",
        );
        let mut item = external_http_result(
            443,
            "reachable",
            "2026-12-28T07:00:01Z",
            "2026-12-28T07:00:02Z",
        );
        // 新灯塔带 source_ip/source_port，但信标未落实（probe_marker None）时源元组仍可确认。
        item.source_ip = Some("198.51.100.7".into());
        item.source_port = Some(51000);
        let res = external_result_with_targets(vec![external_target(
            "203.0.113.10",
            "eip",
            "dedicated",
            "scan_cache",
            external_scan("cache_hit", false),
            Vec::new(),
            vec![item],
        )]);
        let hit = syn_at(443, 51000, "2026-12-28T07:00:01Z");
        let finding =
            finding_from_external_targets(&lighthouse, &res, &[hit], true).expect("external");
        let note = &finding.rows[0].note;
        assert!(note.contains("terminated_at_host=confirmed"), "{note}");
        assert!(note.contains("inbound_match=source_tuple"), "{note}");
    }

    #[test]
    fn external_marker_matches_across_unknown_port_mapping() {
        let lighthouse = light(
            "internet-lh1",
            "vantage-1",
            "internet",
            "https://lighthouse.example",
            "prb_1",
        );
        let mut item = external_http_result(
            443,
            "reachable",
            "2026-12-28T07:00:01Z",
            "2026-12-28T07:00:02Z",
        );
        item.probe_marker = Some(LightProbeMarker {
            ttl: 200,
            tos: 0x28,
        });
        let res = external_result_with_targets(vec![external_target(
            "203.0.113.10",
            "eip",
            "dedicated",
            "scan_cache",
            external_scan("cache_hit", false),
            Vec::new(),
            vec![item],
        )]);
        // 外部端口 443 被映到本机 8443（无 port_mappings 提示）：信标命中仍可归属。
        let mut hit = syn_at(8443, 51000, "2026-12-28T07:00:01Z");
        hit.ttl = 198;
        hit.tos = 0x28;
        let finding =
            finding_from_external_targets(&lighthouse, &res, &[hit], true).expect("external");
        let note = &finding.rows[0].note;
        assert!(note.contains("terminated_at_host=confirmed"), "{note}");
        assert!(note.contains("inbound_match=probe_marker"), "{note}");
        assert!(note.contains("local_port=8443"), "{note}");
    }

    #[test]
    fn external_same_ip_multiple_ports_prefer_port_matched_marker() {
        let lighthouse = light(
            "internet-lh1",
            "vantage-1",
            "internet",
            "https://lighthouse.example",
            "prb_1",
        );
        let marker = Some(LightProbeMarker {
            ttl: 200,
            tos: 0x28,
        });
        let mut first = external_http_result(
            443,
            "reachable",
            "2026-12-28T07:00:01Z",
            "2026-12-28T07:00:02Z",
        );
        first.probe_marker = marker.clone();
        let mut second = external_http_result(
            8443,
            "reachable",
            "2026-12-28T07:00:01Z",
            "2026-12-28T07:00:02Z",
        );
        second.probe_marker = marker;
        let res = external_result_with_targets(vec![external_target(
            "203.0.113.10",
            "eip",
            "dedicated",
            "scan_cache",
            external_scan("cache_hit", false),
            Vec::new(),
            vec![first, second],
        )]);
        let mut hit = syn_at(443, 51000, "2026-12-28T07:00:01Z");
        hit.ttl = 198;
        hit.tos = 0x28;
        let finding =
            finding_from_external_targets(&lighthouse, &res, &[hit], true).expect("external");
        assert!(
            finding.rows[0]
                .note
                .contains("terminated_at_host=confirmed"),
            "{}",
            finding.rows[0].note
        );
        assert!(
            finding.rows[1]
                .note
                .contains("terminated_at_host=not_exposed"),
            "{}",
            finding.rows[1].note
        );
    }

    #[test]
    fn new_probe_marker_stays_in_safe_ranges() {
        for _ in 0..64 {
            let (ttl, tos) = new_probe_marker().expect("marker");
            assert!((190..=205).contains(&ttl), "ttl={ttl}");
            assert!((1..=63).contains(&tos), "tos={tos}");
        }
    }

    #[test]
    fn external_dscp_cleared_multi_target_ambiguity_is_unconfirmed() {
        let lighthouse = light(
            "internet-lh1",
            "vantage-1",
            "internet",
            "https://lighthouse.example",
            "prb_1",
        );
        let marker = Some(LightProbeMarker {
            ttl: 200,
            tos: 0x28,
        });
        let make = |ip: &str| {
            let mut item = external_http_result(
                443,
                "reachable",
                "2026-12-28T07:00:01Z",
                "2026-12-28T07:00:02Z",
            );
            item.probe_marker = marker.clone();
            external_target(
                ip,
                "eip",
                "dedicated",
                "scan_cache",
                external_scan("cache_hit", false),
                Vec::new(),
                vec![item],
            )
        };
        let res = external_result_with_targets(vec![make("198.51.100.20"), make("198.51.100.21")]);
        let mut hit = syn_at(443, 51000, "2026-12-28T07:00:01Z");
        hit.ttl = 198;
        hit.tos = 0; // DSCP 被清零 → 退回 TTL，两个目标都会命中同一条 SYN
        let finding =
            finding_from_external_targets(&lighthouse, &res, &[hit], true).expect("external");
        for row in &finding.rows {
            assert!(
                row.note.contains("terminated_at_host=unconfirmed"),
                "{}",
                row.note
            );
            assert!(row.note.contains("inbound_ambiguous=true"), "{}", row.note);
        }
    }

    #[test]
    fn external_marker_ttl_boundaries_and_ecn_bits() {
        let lighthouse = light(
            "internet-lh1",
            "vantage-1",
            "internet",
            "https://lighthouse.example",
            "prb_1",
        );
        let mut item = external_http_result(
            443,
            "reachable",
            "2026-12-28T07:00:01Z",
            "2026-12-28T07:00:02Z",
        );
        item.probe_marker = Some(LightProbeMarker {
            ttl: 200,
            tos: 0x28,
        });
        let res = external_result_with_targets(vec![external_target(
            "198.51.100.20",
            "eip",
            "dedicated",
            "scan_cache",
            external_scan("cache_hit", false),
            Vec::new(),
            vec![item],
        )]);
        let with_ttl = |ttl: u8, tos: u8| {
            let mut hit = syn_at(443, 51000, "2026-12-28T07:00:01Z");
            hit.ttl = ttl;
            hit.tos = tos;
            hit
        };
        // hops=0（TTL 未递减）不认；hops=64 认；hops=65 不认。
        let finding =
            finding_from_external_targets(&lighthouse, &res, &[with_ttl(200, 0x28)], true)
                .expect("external");
        assert!(
            finding.rows[0]
                .note
                .contains("terminated_at_host=not_exposed")
        );
        let finding =
            finding_from_external_targets(&lighthouse, &res, &[with_ttl(136, 0x28)], true)
                .expect("external");
        assert!(
            finding.rows[0]
                .note
                .contains("terminated_at_host=confirmed")
        );
        let finding =
            finding_from_external_targets(&lighthouse, &res, &[with_ttl(135, 0x28)], true)
                .expect("external");
        assert!(
            finding.rows[0]
                .note
                .contains("terminated_at_host=not_exposed")
        );
        // ECN 低 2 位被改写（0x28 -> 0x2A）仍按 DSCP 高 6 位匹配。
        let finding =
            finding_from_external_targets(&lighthouse, &res, &[with_ttl(198, 0x2A)], true)
                .expect("external");
        assert!(
            finding.rows[0]
                .note
                .contains("terminated_at_host=confirmed")
        );
        assert!(!finding.rows[0].note.contains("dscp_cleared"));
    }

    #[test]
    fn external_probe_marker_ttl_and_dscp_confirms_host() {
        let lighthouse = light(
            "internet-lh1",
            "vantage-1",
            "internet",
            "https://lighthouse.example",
            "prb_1",
        );
        let started = "2026-12-28T07:00:01Z";
        let finished = "2026-12-28T07:00:02Z";
        let mut item = external_http_result(443, "reachable", started, finished);
        // 灯塔本地源元组被 NAT 改写，但信标（TTL/DSCP）保留。
        item.source_ip = Some("10.0.0.5".into());
        item.source_port = Some(51001);
        item.probe_marker = Some(LightProbeMarker {
            ttl: 200,
            tos: 0x28,
        });
        let res = external_result_with_targets(vec![external_target(
            "203.0.113.10",
            "eip",
            "dedicated",
            "scan_cache",
            external_scan("cache_hit", false),
            Vec::new(),
            vec![item],
        )]);
        let mut hit = syn_at(443, 40000, "2026-12-28T07:00:01Z");
        hit.src_ip = Ipv4Addr::new(198, 51, 100, 9);
        hit.ttl = 194; // hops = 200 - 194 = 6
        hit.tos = 0x28;
        let finding =
            finding_from_external_targets(&lighthouse, &res, &[hit], true).expect("external");
        let note = &finding.rows[0].note;
        assert!(note.contains("terminated_at_host=confirmed"), "{note}");
        assert!(note.contains("inbound_match=probe_marker"), "{note}");
        assert!(note.contains("marker_hops=6"), "{note}");
        assert!(!note.contains("dscp_cleared"), "{note}");
        let facts = external_reachability_facts(&lighthouse, &res, &[], true);
        assert_eq!(facts.len(), 1);
        assert_eq!(facts[0].terminated_at_host, "not_exposed");
    }

    #[test]
    fn external_probe_marker_matches_capture_window_under_clock_skew() {
        let lighthouse = light(
            "internet-lh1",
            "vantage-1",
            "internet",
            "https://lighthouse.example",
            "prb_1",
        );
        // 灯塔时钟比本机快 10s：灯塔窗口 07:00:01..07:00:02，本机观测到的 SYN 在 06:59:51。
        let mut item = external_http_result(
            443,
            "reachable",
            "2026-12-28T07:00:01Z",
            "2026-12-28T07:00:02Z",
        );
        item.source_ip = Some("10.0.0.5".into());
        item.source_port = Some(51001);
        item.probe_marker = Some(LightProbeMarker {
            ttl: 200,
            tos: 0x28,
        });
        let res = external_result_with_targets(vec![external_target(
            "198.51.100.20",
            "eip",
            "dedicated",
            "scan_cache",
            external_scan("cache_hit", false),
            Vec::new(),
            vec![item],
        )]);
        let mut hit = syn_at(443, 40000, "2026-12-28T06:59:51Z");
        hit.src_ip = Ipv4Addr::new(198, 51, 100, 9);
        hit.ttl = 194;
        hit.tos = 0x28;
        // 无本机窗口：只按灯塔时钟窗口匹配 → 时钟偏差把命中挤出窗口。
        let finding = finding_from_external_targets(&lighthouse, &res, &[hit.clone()], true)
            .expect("external");
        assert!(
            finding.rows[0]
                .note
                .contains("terminated_at_host=not_exposed"),
            "{}",
            finding.rows[0].note
        );
        // 本机观测窗口（本机时钟）覆盖该 SYN：信标唯一，直接归属本机。
        let from = parse_rfc3339_utc("2026-12-28T06:59:49Z").expect("from");
        let to = parse_rfc3339_utc("2026-12-28T06:59:53Z").expect("to");
        let section = external_section(&lighthouse, &res, &[hit], true, Some((from, to)))
            .expect("external section");
        let note = &section.finding.rows[0].note;
        assert!(note.contains("terminated_at_host=confirmed"), "{note}");
        assert!(note.contains("inbound_match=probe_marker"), "{note}");
        assert_eq!(section.results[0].terminated_at_host, "confirmed");
    }

    #[test]
    fn external_capture_window_only_attributes_with_unique_marker_or_source_tuple() {
        let lighthouse = light(
            "internet-lh1",
            "vantage-1",
            "internet",
            "https://lighthouse.example",
            "prb_1",
        );
        let started = "2026-12-28T07:00:01Z";
        let finished = "2026-12-28T07:00:02Z";
        let from = parse_rfc3339_utc("2026-12-28T06:59:49Z").expect("from");
        let to = parse_rfc3339_utc("2026-12-28T06:59:53Z").expect("to");
        let window = Some((from, to));

        // 旧灯塔（无 source_ip / probe_marker）：本机窗口内的命中不能归属（legacy 只认目标窗口）。
        let legacy = external_result_with_targets(vec![external_target(
            "198.51.100.20",
            "eip",
            "dedicated",
            "scan_cache",
            external_scan("cache_hit", false),
            Vec::new(),
            vec![external_http_result(443, "reachable", started, finished)],
        )]);
        let legacy_hit = syn_at(443, 40000, "2026-12-28T06:59:51Z");
        let section = external_section(&lighthouse, &legacy, &[legacy_hit], true, window)
            .expect("legacy section");
        assert!(
            section.finding.rows[0]
                .note
                .contains("terminated_at_host=not_exposed"),
            "{}",
            section.finding.rows[0].note
        );

        // 新灯塔 + 信标：本机窗口内命中但 DSCP 不匹配 → 仍 0 候选（not_exposed）。
        let mut marker_item = external_http_result(443, "reachable", started, finished);
        marker_item.source_ip = Some("10.0.0.5".into());
        marker_item.source_port = Some(51001);
        marker_item.probe_marker = Some(LightProbeMarker {
            ttl: 200,
            tos: 0x28,
        });
        let marked = external_result_with_targets(vec![external_target(
            "198.51.100.20",
            "eip",
            "dedicated",
            "scan_cache",
            external_scan("cache_hit", false),
            Vec::new(),
            vec![marker_item],
        )]);
        let mut mismatched = syn_at(443, 40000, "2026-12-28T06:59:51Z");
        mismatched.ttl = 194; // hops = 6
        mismatched.tos = 0x10; // DSCP 不匹配
        let section = external_section(&lighthouse, &marked, &[mismatched], true, window)
            .expect("mismatched marker section");
        assert!(
            section.finding.rows[0]
                .note
                .contains("terminated_at_host=not_exposed"),
            "{}",
            section.finding.rows[0].note
        );

        // 新灯塔 + 信标：命中但 outcome=timeout → unconfirmed（本机窗口不放宽 outcome 条件）。
        let mut timeout_item = external_http_result(443, "timeout", started, finished);
        timeout_item.source_ip = Some("10.0.0.5".into());
        timeout_item.source_port = Some(51001);
        timeout_item.probe_marker = Some(LightProbeMarker {
            ttl: 200,
            tos: 0x28,
        });
        let timeout_res = external_result_with_targets(vec![external_target(
            "203.0.113.10",
            "eip",
            "dedicated",
            "scan_cache",
            external_scan("cache_hit", false),
            Vec::new(),
            vec![timeout_item],
        )]);
        let mut marker_hit = syn_at(443, 40000, "2026-12-28T06:59:51Z");
        marker_hit.ttl = 194;
        marker_hit.tos = 0x28;
        let section = external_section(
            &lighthouse,
            &timeout_res,
            &[marker_hit.clone()],
            true,
            window,
        )
        .expect("timeout outcome section");
        assert!(
            section.finding.rows[0]
                .note
                .contains("terminated_at_host=unconfirmed"),
            "{}",
            section.finding.rows[0].note
        );

        // 新灯塔未落实信标：源 IP+端口完全匹配时，本机窗口内仍可确认。
        let mut tuple_item = external_http_result(443, "reachable", started, finished);
        tuple_item.source_ip = Some("198.51.100.7".into());
        tuple_item.source_port = Some(40000);
        let tuple_res = external_result_with_targets(vec![external_target(
            "203.0.113.10",
            "eip",
            "dedicated",
            "scan_cache",
            external_scan("cache_hit", false),
            Vec::new(),
            vec![tuple_item],
        )]);
        let section = external_section(&lighthouse, &tuple_res, &[marker_hit], true, window)
            .expect("source tuple section");
        let note = &section.finding.rows[0].note;
        assert!(note.contains("terminated_at_host=confirmed"), "{note}");
        assert!(note.contains("inbound_match=source_tuple"), "{note}");
    }

    #[test]
    fn external_capture_window_multiple_candidates_stay_unconfirmed() {
        let lighthouse = light(
            "internet-lh1",
            "vantage-1",
            "internet",
            "https://lighthouse.example",
            "prb_1",
        );
        let started = "2026-12-28T07:00:01Z";
        let finished = "2026-12-28T07:00:02Z";
        let mut item = external_http_result(443, "reachable", started, finished);
        item.source_ip = Some("10.0.0.5".into());
        item.source_port = Some(51001);
        item.probe_marker = Some(LightProbeMarker {
            ttl: 200,
            tos: 0x28,
        });
        let res = external_result_with_targets(vec![external_target(
            "198.51.100.20",
            "eip",
            "dedicated",
            "scan_cache",
            external_scan("cache_hit", false),
            Vec::new(),
            vec![item],
        )]);
        let mut first = syn_at(443, 40000, "2026-12-28T06:59:51Z");
        first.ttl = 194;
        first.tos = 0x28;
        let mut second = syn_at(443, 40001, "2026-12-28T06:59:52Z");
        second.ttl = 194;
        second.tos = 0x28;
        let from = parse_rfc3339_utc("2026-12-28T06:59:49Z").expect("from");
        let to = parse_rfc3339_utc("2026-12-28T06:59:53Z").expect("to");
        let section = external_section(&lighthouse, &res, &[first, second], true, Some((from, to)))
            .expect("ambiguous section");
        let note = &section.finding.rows[0].note;
        assert!(note.contains("terminated_at_host=unconfirmed"), "{note}");
        assert!(note.contains("inbound_ambiguous=true"), "{note}");
        assert!(section.finding.detail.contains("无法唯一归属"));
        assert_eq!(section.results[0].terminated_at_host, "unconfirmed");
    }

    #[test]
    fn same_host_address_compares_normalized_ipv4_and_mapped_ipv6() {
        assert!(is_same_host_address("203.0.113.10", "203.0.113.10"));
        assert!(is_same_host_address("203.0.113.10", "::ffff:203.0.113.10"));
        assert!(is_same_host_address(" 203.0.113.10 ", "203.0.113.10"));
        assert!(!is_same_host_address("203.0.113.10", "203.0.113.11"));
        assert!(!is_same_host_address("", "203.0.113.10"));
    }

    /// 同地址交叉确认不依赖源元组/信标，优先于外部候选的歧义。
    #[test]
    fn external_same_host_address_cross_confirm_overrides_ambiguous_legacy_candidates() {
        let lighthouse = light(
            "internet-lh1",
            "vantage-1",
            "internet",
            "https://lighthouse.example",
            "prb_1",
        );
        let started = "2026-12-28T07:00:01Z";
        let finished = "2026-12-28T07:00:02Z";
        // 旧灯塔（无 source_ip / probe_marker）：两条同端口 SYN 都满足 legacy 匹配 → 外部候选歧义；
        // 但外部目标地址就是本机观测源地址，且同认领探针目标已确认 443，应直接 confirmed。
        let res = external_result_with_targets(vec![external_target(
            "203.0.113.10",
            "wan_ip",
            "dedicated",
            "scan_cache",
            external_scan("cache_hit", false),
            Vec::new(),
            vec![external_http_result(443, "reachable", started, finished)],
        )]);
        let hits = vec![syn_at(443, 40000, started), syn_at(443, 40001, started)];
        let finding = finding_from_external_targets(&lighthouse, &res, &hits, true)
            .expect("external section");
        let note = &finding.rows[0].note;
        assert!(note.contains("terminated_at_host=confirmed"), "{note}");
        assert!(note.contains("probe_target_confirmed=true"), "{note}");
        assert!(!note.contains("inbound_ambiguous=true"), "{note}");
        assert!(!note.contains("inbound_match="), "{note}");
        assert!(
            finding.title.contains("确认到达本机 1"),
            "{}",
            finding.title
        );
        assert!(!finding.title.contains("本机无暴露面"), "{}", finding.title);
    }

    /// 端口映射（外部 443 → 本机 8443）：探针目标探测的是本机端口 8443，同样交叉确认。
    #[test]
    fn external_same_host_mapped_local_port_confirmed_by_probe_target() {
        let lighthouse = light(
            "internet-lh1",
            "vantage-1",
            "internet",
            "https://lighthouse.example",
            "prb_1",
        );
        let started = "2026-12-28T07:00:01Z";
        let finished = "2026-12-28T07:00:02Z";
        let mut item = external_http_result(443, "reachable", started, finished);
        item.source_ip = Some("172.19.0.3".into());
        item.source_port = Some(56157);
        item.probe_marker = Some(LightProbeMarker { ttl: 192, tos: 4 });
        let mut res = external_result_with_targets(vec![external_target(
            "203.0.113.10",
            "eip",
            "dedicated",
            "scan_fresh",
            external_scan("scanned", false),
            vec![LightPortMapping {
                proto: "tcp".into(),
                external_port: 443,
                internal_port: 8443,
            }],
            vec![item],
        )]);
        res.targets = vec![LightTargetResult {
            proto: "tcp".into(),
            family: "v4".into(),
            port: 8443,
            outcome: "reachable".into(),
            latency_ms: 5,
            detail: None,
        }];
        let mut hit = syn_at(8443, 17332, started);
        hit.ttl = 63;
        hit.tos = 0;
        let finding = finding_from_external_targets(&lighthouse, &res, &[hit], true)
            .expect("external section");
        let note = &finding.rows[0].note;
        assert!(note.contains("terminated_at_host=confirmed"), "{note}");
        assert!(note.contains("probe_target_confirmed=true"), "{note}");
        assert!(note.contains("local_port=8443"), "{note}");
        assert!(
            note.contains("local_inbound=syn_from_198.51.100.7:17332"),
            "{note}"
        );
    }

    /// `observed_source_ip` 是 IPv4-mapped IPv6 时，仍与外部目标的 IPv4 地址视为同一主机地址。
    #[test]
    fn external_same_host_mapped_ipv6_observation_ip_confirmed() {
        let lighthouse = light(
            "internet-lh1",
            "vantage-1",
            "internet",
            "https://lighthouse.example",
            "prb_1",
        );
        let started = "2026-12-28T07:00:01Z";
        let finished = "2026-12-28T07:00:02Z";
        let mut item = external_http_result(443, "reachable", started, finished);
        item.probe_marker = Some(LightProbeMarker { ttl: 192, tos: 4 });
        let mut res = external_result_with_targets(vec![external_target(
            "203.0.113.10",
            "eip",
            "dedicated",
            "scan_cache",
            external_scan("cache_hit", false),
            Vec::new(),
            vec![item],
        )]);
        res.observed_source_ip = "::ffff:203.0.113.10".into();
        let mut hit = syn_at(443, 12485, started);
        hit.ttl = 63;
        hit.tos = 0;
        let finding = finding_from_external_targets(&lighthouse, &res, &[hit], true)
            .expect("external section");
        let note = &finding.rows[0].note;
        assert!(note.contains("terminated_at_host=confirmed"), "{note}");
        assert!(note.contains("probe_target_confirmed=true"), "{note}");
    }

    /// 探针目标超时（未确认）时不做同地址交叉确认；但端口匹配的入站 SYN 仍在，
    /// 保持 `unconfirmed` 而不是 `not_exposed`。
    #[test]
    fn external_probe_target_timeout_does_not_cross_confirm() {
        let lighthouse = light(
            "internet-lh1",
            "vantage-1",
            "internet",
            "https://lighthouse.example",
            "prb_1",
        );
        let started = "2026-12-28T07:00:01Z";
        let finished = "2026-12-28T07:00:02Z";
        let mut item = external_http_result(443, "reachable", started, finished);
        item.probe_marker = Some(LightProbeMarker { ttl: 192, tos: 4 });
        let mut res = external_result_with_targets(vec![external_target(
            "203.0.113.10",
            "wan_ip",
            "dedicated",
            "scan_cache",
            external_scan("cache_hit", false),
            Vec::new(),
            vec![item],
        )]);
        res.targets = vec![LightTargetResult {
            proto: "tcp".into(),
            family: "v4".into(),
            port: 443,
            outcome: "timeout".into(),
            latency_ms: 2000,
            detail: Some("connect timed out".into()),
        }];
        let mut hit = syn_at(443, 17332, started);
        hit.ttl = 63;
        hit.tos = 0;
        let finding = finding_from_external_targets(&lighthouse, &res, &[hit], true)
            .expect("external section");
        let note = &finding.rows[0].note;
        assert!(note.contains("terminated_at_host=unconfirmed"), "{note}");
        assert!(!note.contains("probe_target_confirmed=true"), "{note}");
        assert!(
            note.contains("port_matched_syn_unattributed=true"),
            "{note}"
        );
    }

    /// outcome=timeout + 端口匹配但未归属的入站 SYN：不得掊成 `not_exposed`。
    #[test]
    fn external_timeout_with_unattributed_port_syn_stays_unconfirmed() {
        let lighthouse = light(
            "internet-lh1",
            "vantage-1",
            "internet",
            "https://lighthouse.example",
            "prb_1",
        );
        let started = "2026-12-28T07:00:01Z";
        let finished = "2026-12-28T07:00:02Z";
        let mut item = external_http_result(443, "timeout", started, finished);
        item.probe_marker = Some(LightProbeMarker {
            ttl: 200,
            tos: 0x28,
        });
        let mut res = external_result_with_targets(vec![external_target(
            "198.51.100.20",
            "eip",
            "dedicated",
            "scan_cache",
            external_scan("cache_hit", false),
            Vec::new(),
            vec![item],
        )]);
        res.targets = Vec::new();
        let mut hit = syn_at(443, 52000, started);
        hit.ttl = 63;
        hit.tos = 0;
        let finding = finding_from_external_targets(&lighthouse, &res, &[hit], true)
            .expect("external section");
        let note = &finding.rows[0].note;
        assert!(note.contains("terminated_at_host=unconfirmed"), "{note}");
        assert!(
            note.contains("port_matched_syn_unattributed=true"),
            "{note}"
        );
        assert!(!note.contains("terminated_at_host=not_exposed"), "{note}");
        assert!(!finding.title.contains("本机无暴露面"), "{}", finding.title);
        assert!(
            finding.detail.contains("非 reachable"),
            "{}",
            finding.detail
        );
    }

    /// 本机观测窗口兜底：时钟偏差把命中挤出灯塔窗口时，端口匹配但未归属仍保持 unconfirmed。
    #[test]
    fn external_unattributed_port_syn_in_capture_window_stays_unconfirmed() {
        let lighthouse = light(
            "internet-lh1",
            "vantage-1",
            "internet",
            "https://lighthouse.example",
            "prb_1",
        );
        let started = "2026-12-28T07:00:01Z";
        let finished = "2026-12-28T07:00:02Z";
        let mut item = external_http_result(443, "reachable", started, finished);
        item.probe_marker = Some(LightProbeMarker {
            ttl: 200,
            tos: 0x28,
        });
        let mut res = external_result_with_targets(vec![external_target(
            "198.51.100.20",
            "eip",
            "dedicated",
            "scan_cache",
            external_scan("cache_hit", false),
            Vec::new(),
            vec![item],
        )]);
        res.targets = Vec::new();
        // 灯塔/本机时钟偏差：命中落在本机观测窗口内、目标窗口外；信标不匹配。
        let mut hit = syn_at(443, 52000, "2026-12-28T06:59:51Z");
        hit.ttl = 63;
        hit.tos = 0;
        let finding =
            finding_from_external_targets(&lighthouse, &res, std::slice::from_ref(&hit), true)
                .expect("external section");
        assert!(
            finding.rows[0]
                .note
                .contains("terminated_at_host=not_exposed"),
            "{}",
            finding.rows[0].note
        );
        let from = parse_rfc3339_utc("2026-12-28T06:59:49Z").expect("from");
        let to = parse_rfc3339_utc("2026-12-28T06:59:53Z").expect("to");
        let section = external_section(&lighthouse, &res, &[hit], true, Some((from, to)))
            .expect("capture window section");
        let note = &section.finding.rows[0].note;
        assert!(note.contains("terminated_at_host=unconfirmed"), "{note}");
        assert!(
            note.contains("port_matched_syn_unattributed=true"),
            "{note}"
        );
    }

    /// 同一地址:端口已有唯一信标/源元组命中时，保留原归属依据（`inbound_match`），
    /// 不重复标 `probe_target_confirmed`。
    #[test]
    fn external_cross_confirm_keeps_unique_marker_attribution() {
        let lighthouse = light(
            "internet-lh1",
            "vantage-1",
            "internet",
            "https://lighthouse.example",
            "prb_1",
        );
        let started = "2026-12-28T07:00:01Z";
        let finished = "2026-12-28T07:00:02Z";
        let mut item = external_http_result(443, "reachable", started, finished);
        item.probe_marker = Some(LightProbeMarker {
            ttl: 200,
            tos: 0x28,
        });
        let res = external_result_with_targets(vec![external_target(
            "203.0.113.10",
            "wan_ip",
            "dedicated",
            "scan_cache",
            external_scan("cache_hit", false),
            Vec::new(),
            vec![item],
        )]);
        let mut hit = syn_at(443, 12485, started);
        hit.ttl = 194; // hops = 200 - 194 = 6
        hit.tos = 0x28;
        let finding =
            finding_from_external_targets(&lighthouse, &res, std::slice::from_ref(&hit), true)
                .expect("external section");
        let note = &finding.rows[0].note;
        assert!(note.contains("terminated_at_host=confirmed"), "{note}");
        assert!(note.contains("inbound_match=probe_marker"), "{note}");
        assert!(note.contains("marker_hops=6"), "{note}");
        assert!(!note.contains("probe_target_confirmed=true"), "{note}");
        let facts =
            external_reachability_facts(&lighthouse, &res, std::slice::from_ref(&hit), true);
        assert_eq!(facts[0].inbound_match.as_deref(), Some("probe_marker"));
        assert_eq!(facts[0].marker_hops, Some(6));
    }

    /// 97 现场回归（0.93.2 后）：本机地址的外部探测 SYN 即使信标未匹配，也只算本机地址:端口的
    /// 入站证据；其它主机地址的同端口目标不能被它拖成 `unconfirmed`。
    #[test]
    fn external_self_address_probe_syn_does_not_make_other_host_unconfirmed() {
        let lighthouse = light(
            "internet-lh1",
            "vantage-1",
            "internet",
            "https://lighthouse.example",
            "prb_1",
        );
        let started = "2026-12-28T07:00:01Z";
        let finished = "2026-12-28T07:00:02Z";
        let make = |port: u16, marker_tos: u8| {
            let mut item = external_http_result(port, "reachable", started, finished);
            item.probe_marker = Some(LightProbeMarker {
                ttl: 200,
                tos: marker_tos,
            });
            item
        };
        let mut self_443 = make(443, 116);
        self_443.source_ip = Some("172.19.0.3".into());
        self_443.source_port = Some(39625);
        let mut res = external_result_with_targets(vec![
            external_target(
                "203.0.113.10", // 本机观测源地址
                "wan_ip",
                "dedicated",
                "scan_cache",
                external_scan("cache_hit", false),
                Vec::new(),
                vec![self_443, make(80, 116)],
            ),
            external_target(
                "198.51.100.20",
                "wan_ip",
                "dedicated",
                "scan_cache",
                external_scan("cache_hit", false),
                Vec::new(),
                vec![make(443, 128)],
            ),
            external_target(
                "198.51.100.21",
                "wan_ip",
                "dedicated",
                "scan_cache",
                external_scan("cache_hit", false),
                Vec::new(),
                vec![make(80, 128)],
            ),
        ]);
        res.targets = vec![
            LightTargetResult {
                proto: "tcp".into(),
                family: "v4".into(),
                port: 443,
                outcome: "reachable".into(),
                latency_ms: 5,
                detail: None,
            },
            LightTargetResult {
                proto: "tcp".into(),
                family: "v4".into(),
                port: 80,
                outcome: "reachable".into(),
                latency_ms: 5,
                detail: None,
            },
        ];
        // 探针目标命中各 1 条；本机地址外部探测的 2 条 SYN 信标被改写（TOS=104/TTL 也不符），
        // 但应被本机地址的预期连接数解释掉。
        let mut target_443 = syn_at(443, 28547, started);
        target_443.src_ip = Ipv4Addr::new(1, 14, 157, 44);
        target_443.ttl = 43;
        target_443.tos = 0;
        let mut self_443_hit = syn_at(443, 33637, started);
        self_443_hit.src_ip = Ipv4Addr::new(1, 14, 157, 44);
        self_443_hit.ttl = 43;
        self_443_hit.tos = 0x68;
        let mut target_80 = syn_at(80, 54861, started);
        target_80.src_ip = Ipv4Addr::new(1, 14, 157, 44);
        target_80.ttl = 43;
        target_80.tos = 0;
        let mut self_80_hit = syn_at(80, 6777, started);
        self_80_hit.src_ip = Ipv4Addr::new(1, 14, 157, 44);
        self_80_hit.ttl = 179;
        self_80_hit.tos = 0x68;
        let hits = vec![target_443, self_443_hit, target_80, self_80_hit];
        let finding = finding_from_external_targets(&lighthouse, &res, &hits, true)
            .expect("external section");
        assert_eq!(finding.rows.len(), 4);
        for row in &finding.rows[..2] {
            assert!(
                row.note.contains("terminated_at_host=confirmed"),
                "{}",
                row.note
            );
            assert!(
                row.note.contains("probe_target_confirmed=true"),
                "{}",
                row.note
            );
        }
        for row in &finding.rows[2..] {
            assert!(
                row.note.contains("terminated_at_host=not_exposed"),
                "{}",
                row.note
            );
            assert!(
                !row.note.contains("port_matched_syn_unattributed=true"),
                "{}",
                row.note
            );
        }
        assert!(
            finding.title.contains("确认到达本机 2"),
            "{}",
            finding.title
        );
        assert!(!finding.title.contains("本机无暴露面"), "{}", finding.title);
        assert!(
            finding.detail.contains("确认暴露 2 个端口"),
            "{}",
            finding.detail
        );
        // 交叉确认项不参与「源元组可用于归属本机」证伪条（两者不是同一条连接）。
        assert!(
            !finding.detail.contains("源 IP + 源端口可用于归属本机"),
            "{}",
            finding.detail
        );
    }

    /// 超出「本机地址外部探测预期连接数」的额外同端口 SYN，仍应让其它主机地址目标保持 unconfirmed。
    #[test]
    fn external_extra_port_syn_beyond_self_probe_budget_stays_unconfirmed() {
        let lighthouse = light(
            "internet-lh1",
            "vantage-1",
            "internet",
            "https://lighthouse.example",
            "prb_1",
        );
        let started = "2026-12-28T07:00:01Z";
        let finished = "2026-12-28T07:00:02Z";
        let mut self_item = external_http_result(443, "reachable", started, finished);
        self_item.probe_marker = Some(LightProbeMarker { ttl: 200, tos: 116 });
        let mut other_item = external_http_result(443, "reachable", started, finished);
        other_item.probe_marker = Some(LightProbeMarker { ttl: 200, tos: 128 });
        let res = external_result_with_targets(vec![
            external_target(
                "203.0.113.10",
                "wan_ip",
                "dedicated",
                "scan_cache",
                external_scan("cache_hit", false),
                Vec::new(),
                vec![self_item],
            ),
            external_target(
                "198.51.100.20",
                "wan_ip",
                "dedicated",
                "scan_cache",
                external_scan("cache_hit", false),
                Vec::new(),
                vec![other_item],
            ),
        ]);
        let mut probe_target = syn_at(443, 28547, started);
        probe_target.src_ip = Ipv4Addr::new(1, 14, 157, 44);
        probe_target.ttl = 43;
        probe_target.tos = 0;
        let mut self_hit = syn_at(443, 33637, started);
        self_hit.src_ip = Ipv4Addr::new(1, 14, 157, 44);
        self_hit.ttl = 43;
        self_hit.tos = 0x68;
        let mut extra_hit = syn_at(443, 40002, started);
        extra_hit.src_ip = Ipv4Addr::new(1, 14, 157, 44);
        extra_hit.ttl = 63;
        extra_hit.tos = 0;
        let hits = vec![probe_target, self_hit, extra_hit];
        let finding = finding_from_external_targets(&lighthouse, &res, &hits, true)
            .expect("external section");
        assert_eq!(finding.rows.len(), 2);
        assert!(
            finding.rows[0]
                .note
                .contains("terminated_at_host=confirmed"),
            "{}",
            finding.rows[0].note
        );
        let other = &finding.rows[1].note;
        assert!(other.contains("terminated_at_host=unconfirmed"), "{other}");
        assert!(
            other.contains("port_matched_syn_unattributed=true"),
            "{other}"
        );
        assert!(
            other.contains("local_inbound=syn_from_1.14.157.44:40002"),
            "{other}"
        );
        assert!(!finding.title.contains("本机无暴露面"), "{}", finding.title);
    }

    /// 97 回归：外部目标地址就是灯塔观测到的本机地址（`observed_source_ip`），
    /// 同一认领的探针目标已在该端口确认本机入站 SYN（即使外部探测的信标/源元组对不上），
    /// 必须 `confirmed`，不得写「本机无暴露面」。
    #[test]
    fn external_same_host_address_confirmed_by_probe_target() {
        let lighthouse = light(
            "internet-lh1",
            "vantage-1",
            "internet",
            "https://lighthouse.example",
            "prb_1",
        );
        let started = "2026-12-28T07:00:01Z";
        let finished = "2026-12-28T07:00:02Z";
        // 灯塔观测源 IP = 203.0.113.10（本机公网地址）；探针目标（targets）探测的就是它。
        let mut same_host = external_http_result(443, "reachable", started, finished);
        same_host.source_ip = Some("172.19.0.3".into()); // 灯塔 NAT 前私有地址
        same_host.source_port = Some(56157);
        same_host.probe_marker = Some(LightProbeMarker { ttl: 192, tos: 4 });
        let mut other_host = external_http_result(443, "reachable", started, finished);
        other_host.probe_marker = Some(LightProbeMarker { ttl: 192, tos: 8 });
        let res = external_result_with_targets(vec![
            external_target(
                "203.0.113.10",
                "wan_ip",
                "dedicated",
                "scan_cache",
                external_scan("cache_hit", false),
                Vec::new(),
                vec![same_host],
            ),
            external_target(
                "198.51.100.30",
                "wan_ip",
                "dedicated",
                "scan_cache",
                external_scan("cache_hit", false),
                Vec::new(),
                vec![other_host],
            ),
        ]);
        // 本机只抓到探针目标连接（默认 TTL/TOS=0，外部探测信标不匹配）；
        // 探针目标 443 已确认入站 SYN。
        let hit = {
            let mut hit = syn_at(443, 12485, started);
            hit.src_ip = Ipv4Addr::new(1, 14, 157, 44);
            hit.ttl = 63;
            hit.tos = 0;
            hit
        };
        let finding =
            finding_from_external_targets(&lighthouse, &res, std::slice::from_ref(&hit), true)
                .expect("external section");
        let same = &finding.rows[0].note;
        assert!(same.contains("terminated_at_host=confirmed"), "{same}");
        assert!(same.contains("probe_target_confirmed=true"), "{same}");
        assert!(
            same.contains("local_inbound=syn_from_1.14.157.44:12485"),
            "{same}"
        );
        assert!(!same.contains("inbound_match="), "{same}");
        // 不同地址:端口的外部目标不得被探针目标命中借用。
        let other = &finding.rows[1].note;
        assert!(other.contains("terminated_at_host=not_exposed"), "{other}");
        assert!(!finding.title.contains("本机无暴露面"), "{}", finding.title);
        assert!(
            finding.detail.starts_with(
                "结论：本机对互联网暴露面：确认暴露 1 个端口（tcp/v4/203.0.113.10:443）"
            ),
            "{}",
            finding.detail
        );
        let facts =
            external_reachability_facts(&lighthouse, &res, std::slice::from_ref(&hit), true);
        assert_eq!(facts[0].terminated_at_host, "confirmed");
        assert!(facts[0].inbound_match.is_none());
        assert_eq!(
            facts[0].local_inbound.as_deref(),
            Some("syn_from_1.14.157.44:12485")
        );
        assert_eq!(facts[1].terminated_at_host, "not_exposed");
    }

    #[test]
    fn external_same_host_shared_address_stays_unconfirmed_not_not_exposed() {
        let lighthouse = light(
            "internet-lh1",
            "vantage-1",
            "internet",
            "https://lighthouse.example",
            "prb_1",
        );
        let started = "2026-12-28T07:00:01Z";
        let finished = "2026-12-28T07:00:02Z";
        let mut item = external_http_result(443, "reachable", started, finished);
        item.probe_marker = Some(LightProbeMarker { ttl: 192, tos: 4 });
        let res = external_result_with_targets(vec![external_target(
            "203.0.113.10",
            "wan_ip",
            "shared",
            "scan_cache",
            external_scan("cache_hit", false),
            Vec::new(),
            vec![item],
        )]);
        let mut hit = syn_at(443, 12485, started);
        hit.ttl = 63;
        hit.tos = 0;
        let finding = finding_from_external_targets(&lighthouse, &res, &[hit], true)
            .expect("external section");
        let note = &finding.rows[0].note;
        assert!(note.contains("terminated_at_host=unconfirmed"), "{note}");
        assert!(
            note.contains("port_matched_syn_unattributed=true"),
            "{note}"
        );
        assert!(!note.contains("terminated_at_host=not_exposed"), "{note}");
        assert!(!finding.title.contains("本机无暴露面"), "{}", finding.title);
    }

    /// 端口匹配的入站 SYN 存在、但信标/源元组不匹配 → `unconfirmed`（不是 `not_exposed`），
    /// 并输出观测到的 TTL/TOS 与目标信标供定位。
    #[test]
    fn external_marker_mismatch_with_port_matched_syn_stays_unconfirmed() {
        let lighthouse = light(
            "internet-lh1",
            "vantage-1",
            "internet",
            "https://lighthouse.example",
            "prb_1",
        );
        let started = "2026-12-28T07:00:01Z";
        let finished = "2026-12-28T07:00:02Z";
        let mut item = external_http_result(443, "reachable", started, finished);
        item.source_ip = Some("10.0.0.5".into());
        item.source_port = Some(51001);
        item.probe_marker = Some(LightProbeMarker {
            ttl: 200,
            tos: 0x28,
        });
        let mut res = external_result_with_targets(vec![external_target(
            "198.51.100.20",
            "eip",
            "dedicated",
            "scan_cache",
            external_scan("cache_hit", false),
            Vec::new(),
            vec![item],
        )]);
        // 没有探针目标确认这端口；窗口内只有一条端口匹配、但信标不匹配的入站 SYN。
        res.targets = Vec::new();
        let mut hit = syn_at(443, 52000, started);
        hit.ttl = 63;
        hit.tos = 0; // hops=137 超出 1..=64，DSCP 也不匹配
        let finding =
            finding_from_external_targets(&lighthouse, &res, std::slice::from_ref(&hit), true)
                .expect("external section");
        let note = &finding.rows[0].note;
        assert!(note.contains("terminated_at_host=unconfirmed"), "{note}");
        assert!(
            note.contains("port_matched_syn_unattributed=true"),
            "{note}"
        );
        assert!(note.contains("hit_ttl=63"), "{note}");
        assert!(note.contains("hit_tos=0"), "{note}");
        assert!(
            note.contains("local_inbound=syn_from_198.51.100.7:52000"),
            "{note}"
        );
        assert!(note.contains("local_port=443"), "{note}");
        assert!(!note.contains("terminated_at_host=not_exposed"), "{note}");
        assert!(!finding.title.contains("本机无暴露面"), "{}", finding.title);
        assert!(!finding.detail.contains("无暴露面"), "{}", finding.detail);
        assert!(finding.detail.contains("未决："), "{}", finding.detail);
        assert!(
            finding.detail.contains("端口匹配的入站 SYN"),
            "{}",
            finding.detail
        );
        assert!(
            finding.detail.contains("不得读作未暴露"),
            "{}",
            finding.detail
        );
        let facts =
            external_reachability_facts(&lighthouse, &res, std::slice::from_ref(&hit), true);
        assert_eq!(facts.len(), 1);
        assert_eq!(facts[0].terminated_at_host, "unconfirmed");
        assert_eq!(
            facts[0].local_inbound.as_deref(),
            Some("syn_from_198.51.100.7:52000")
        );
        assert_eq!(facts[0].hit_ttl, Some(63));
        assert_eq!(facts[0].hit_tos, Some(0));
    }

    /// 同一端口第二条入站 SYN 未被探针目标认领且信标不匹配 → 不能判未到达本机。
    #[test]
    fn external_second_port_matched_syn_unexplained_stays_unconfirmed() {
        let lighthouse = light(
            "internet-lh1",
            "vantage-1",
            "internet",
            "https://lighthouse.example",
            "prb_1",
        );
        let started = "2026-12-28T07:00:01Z";
        let finished = "2026-12-28T07:00:02Z";
        let mut item = external_http_result(443, "reachable", started, finished);
        item.source_ip = Some("10.0.0.5".into());
        item.source_port = Some(51001);
        item.probe_marker = Some(LightProbeMarker {
            ttl: 200,
            tos: 0x28,
        });
        let res = external_result_with_targets(vec![external_target(
            "198.51.100.20",
            "eip",
            "dedicated",
            "scan_cache",
            external_scan("cache_hit", false),
            Vec::new(),
            vec![item],
        )]);
        // 第一条 443 SYN 被探针目标（result.targets 443 reachable）解释；第二条同端口 SYN
        // 信标不匹配且未被探针目标认领。
        let mut claimed = syn_at(443, 40000, started);
        claimed.ttl = 63;
        claimed.tos = 0;
        let mut unattributed = syn_at(443, 40001, started);
        unattributed.ttl = 63;
        unattributed.tos = 0;
        let finding =
            finding_from_external_targets(&lighthouse, &res, &[claimed, unattributed], true)
                .expect("external section");
        let note = &finding.rows[0].note;
        assert!(note.contains("terminated_at_host=unconfirmed"), "{note}");
        assert!(
            note.contains("port_matched_syn_unattributed=true"),
            "{note}"
        );
        assert!(
            note.contains("local_inbound=syn_from_198.51.100.7:40001"),
            "{note}"
        );
    }

    #[test]
    fn external_report_body_uses_proof_and_disproof_structure() {
        let lighthouse = light(
            "internet-lh1",
            "vantage-1",
            "internet",
            "https://lighthouse.example",
            "prb_1",
        );
        let started = "2026-12-28T07:00:01Z";
        let finished = "2026-12-28T07:00:02Z";
        let mut confirmed = external_http_result(443, "reachable", started, finished);
        confirmed.source_ip = Some("10.0.0.5".into());
        confirmed.source_port = Some(51001);
        confirmed.probe_marker = Some(LightProbeMarker {
            ttl: 200,
            tos: 0x28,
        });
        let mut other = external_http_result(80, "reachable", started, finished);
        other.probe_marker = Some(LightProbeMarker {
            ttl: 200,
            tos: 0x10,
        });
        let res = external_result_with_targets(vec![
            external_target(
                "203.0.113.10",
                "eip",
                "dedicated",
                "scan_cache",
                external_scan("cache_hit", false),
                Vec::new(),
                vec![confirmed, other],
            ),
            external_target(
                "203.0.113.11",
                "eip",
                "dedicated",
                "scan_cache",
                Some(LightExternalTargetScan {
                    state: "cache_hit".into(),
                    scanned_at: "2026-12-28T07:00:00Z".into(),
                    expires_at: "2026-12-28T08:00:00Z".into(),
                    open_ports_count: 0,
                    truncated: false,
                    detail: String::new(),
                }),
                Vec::new(),
                Vec::new(),
            ),
        ]);
        let mut hit = syn_at(443, 40000, started);
        hit.src_ip = Ipv4Addr::new(198, 51, 100, 9);
        hit.ttl = 194; // hops = 200 - 194 = 6
        hit.tos = 0x28;
        let hits = std::slice::from_ref(&hit);
        let finding =
            finding_from_external_targets(&lighthouse, &res, hits, true).expect("external");
        let detail = &finding.detail;
        assert!(
            detail.starts_with(
                "结论：本机对互联网暴露面：确认暴露 1 个端口（tcp/v4/203.0.113.10:443）"
            ),
            "{detail}"
        );
        assert!(detail.contains("\n证明："), "{detail}");
        assert!(
            detail.contains("\n- 命题：tcp/v4/203.0.113.10:443 经 NAT/转发终止在本机"),
            "{detail}"
        );
        assert!(
            detail.contains("\n  证据：灯塔 vantage-1（观测源 203.0.113.10）"),
            "{detail}"
        );
        assert!(
            detail.contains("目标信标 ttl=200 tos=40（DSCP 10）"),
            "{detail}"
        );
        assert!(
            detail.contains("本机入站 SYN 198.51.100.9:40000 → 本机:443"),
            "{detail}"
        );
        assert!(
            detail.contains("入站 TTL=194（跳数 6 = 200 − 194）、TOS=40（DSCP 10）"),
            "{detail}"
        );
        assert!(detail.contains("inbound_match=probe_marker"), "{detail}");
        assert!(detail.contains("\n证伪："), "{detail}");
        assert!(
            detail.contains("其余 1 个可访问的外部 IP:端口 终止在本机"),
            "{detail}"
        );
        assert!(detail.contains("源 IP + 源端口可用于归属本机"), "{detail}");
        assert!(
            detail.contains("灯塔 10.0.0.5:51001 → 本机观测 198.51.100.9:40000"),
            "{detail}"
        );
        assert!(
            detail.contains("1 个扫描无开放端口的外部地址存在暴露"),
            "{detail}"
        );
        assert!(
            detail.contains("本机其他端口无暴露、且归属已确认到应用层"),
            "{detail}"
        );
        assert!(!detail.contains("未决："), "{detail}");
        let detail_en = finding.detail_en.as_deref().expect("detail_en");
        assert!(detail_en.contains("Proof:"), "{detail_en}");
        assert!(detail_en.contains("Disproof:"), "{detail_en}");
        assert!(
            detail_en.contains("Claim: tcp/v4/203.0.113.10:443"),
            "{detail_en}"
        );
        assert!(detail_en.contains("Evidence: "), "{detail_en}");
        assert!(
            detail_en.contains("lighthouse 10.0.0.5:51001 -> local observation 198.51.100.9:40000"),
            "{detail_en}"
        );
        let facts = external_reachability_facts(&lighthouse, &res, hits, true);
        let confirmed_fact = facts
            .iter()
            .find(|fact| fact.port == 443)
            .expect("443 fact");
        assert_eq!(
            confirmed_fact.inbound_match.as_deref(),
            Some("probe_marker")
        );
        assert_eq!(confirmed_fact.marker_ttl, Some(200));
        assert_eq!(confirmed_fact.marker_tos, Some(0x28));
        assert_eq!(confirmed_fact.marker_hops, Some(6));
        assert_eq!(confirmed_fact.dscp_cleared, Some(false));
        let unconfirmed_fact = facts.iter().find(|fact| fact.port == 80).expect("80 fact");
        assert_eq!(unconfirmed_fact.terminated_at_host, "not_exposed");
        assert!(unconfirmed_fact.inbound_match.is_none());
    }

    #[test]
    fn external_report_body_marks_ambiguous_targets_undecided() {
        let lighthouse = light(
            "internet-lh1",
            "vantage-1",
            "internet",
            "https://lighthouse.example",
            "prb_1",
        );
        let mut item = external_http_result(
            443,
            "reachable",
            "2026-12-28T07:00:01Z",
            "2026-12-28T07:00:02Z",
        );
        item.probe_marker = Some(LightProbeMarker {
            ttl: 200,
            tos: 0x28,
        });
        let res = external_result_with_targets(vec![external_target(
            "198.51.100.20",
            "eip",
            "dedicated",
            "scan_cache",
            external_scan("cache_hit", false),
            Vec::new(),
            vec![item],
        )]);
        let mut first = syn_at(443, 51000, "2026-12-28T07:00:01Z");
        first.ttl = 198;
        first.tos = 0x28;
        let mut second = syn_at(443, 51001, "2026-12-28T07:00:01Z");
        second.ttl = 198;
        second.tos = 0x28;
        let hits = vec![first, second];
        let finding =
            finding_from_external_targets(&lighthouse, &res, &hits, true).expect("external");
        let detail = &finding.detail;
        assert!(detail.contains("\n未决："), "{detail}");
        assert!(
            detail.contains(
                "- 命题：tcp/v4/198.51.100.20:443 是否终止在本机（terminated_at_host=unconfirmed）"
            ),
            "{detail}"
        );
        assert!(
            detail.contains("多条入站 SYN 候选或与其它外部目标共享同一条 SYN"),
            "{detail}"
        );
        assert!(!detail.contains("\n证明："), "{detail}");
        let facts = external_reachability_facts(&lighthouse, &res, &hits, true);
        assert_eq!(facts[0].inbound_ambiguous, Some(true));
    }

    #[test]
    fn external_probe_marker_dscp_cleared_falls_back_to_ttl() {
        let lighthouse = light(
            "internet-lh1",
            "vantage-1",
            "internet",
            "https://lighthouse.example",
            "prb_1",
        );
        let mut item = external_http_result(
            443,
            "reachable",
            "2026-12-28T07:00:01Z",
            "2026-12-28T07:00:02Z",
        );
        item.probe_marker = Some(LightProbeMarker {
            ttl: 200,
            tos: 0x28,
        });
        let res = external_result_with_targets(vec![external_target(
            "203.0.113.10",
            "eip",
            "dedicated",
            "scan_cache",
            external_scan("cache_hit", false),
            Vec::new(),
            vec![item],
        )]);
        let mut hit = syn_at(443, 51000, "2026-12-28T07:00:01Z");
        hit.ttl = 199;
        hit.tos = 0; // DSCP 被中间设备清零
        let finding =
            finding_from_external_targets(&lighthouse, &res, &[hit], true).expect("external");
        let note = &finding.rows[0].note;
        assert!(note.contains("terminated_at_host=confirmed"), "{note}");
        assert!(note.contains("dscp_cleared=true"), "{note}");
        assert!(note.contains("inbound_match=probe_marker"), "{note}");
    }

    #[test]
    fn external_source_tuple_match_takes_priority() {
        let lighthouse = light(
            "internet-lh1",
            "vantage-1",
            "internet",
            "https://lighthouse.example",
            "prb_1",
        );
        let mut item = external_http_result(
            443,
            "reachable",
            "2026-12-28T07:00:01Z",
            "2026-12-28T07:00:02Z",
        );
        item.source_ip = Some("198.51.100.7".into());
        item.source_port = Some(51000);
        item.probe_marker = Some(LightProbeMarker {
            ttl: 200,
            tos: 0x28,
        });
        let res = external_result_with_targets(vec![external_target(
            "203.0.113.10",
            "eip",
            "dedicated",
            "scan_cache",
            external_scan("cache_hit", false),
            Vec::new(),
            vec![item],
        )]);
        // 源 IP/端口完全匹配，TTL/TOS 即使被改也按源元组确认。
        let mut hit = syn_at(443, 51000, "2026-12-28T07:00:01Z");
        hit.ttl = 60;
        hit.tos = 0;
        let finding =
            finding_from_external_targets(&lighthouse, &res, &[hit], true).expect("external");
        let note = &finding.rows[0].note;
        assert!(note.contains("terminated_at_host=confirmed"), "{note}");
        assert!(note.contains("inbound_match=source_tuple"), "{note}");
    }

    #[test]
    fn external_multiple_marker_matches_are_ambiguous_and_no_hit_concludes_no_exposure() {
        let lighthouse = light(
            "internet-lh1",
            "vantage-1",
            "internet",
            "https://lighthouse.example",
            "prb_1",
        );
        let mut item = external_http_result(
            443,
            "reachable",
            "2026-12-28T07:00:01Z",
            "2026-12-28T07:00:02Z",
        );
        item.probe_marker = Some(LightProbeMarker {
            ttl: 200,
            tos: 0x28,
        });
        let res = external_result_with_targets(vec![external_target(
            "198.51.100.20",
            "eip",
            "dedicated",
            "scan_cache",
            external_scan("cache_hit", false),
            Vec::new(),
            vec![item],
        )]);
        let mut first = syn_at(443, 51000, "2026-12-28T07:00:01Z");
        first.ttl = 198;
        first.tos = 0x28;
        let mut second = syn_at(443, 51001, "2026-12-28T07:00:01Z");
        second.ttl = 197;
        second.tos = 0x28;
        let finding = finding_from_external_targets(&lighthouse, &res, &[first, second], true)
            .expect("external");
        let note = &finding.rows[0].note;
        assert!(note.contains("terminated_at_host=unconfirmed"), "{note}");
        assert!(note.contains("inbound_ambiguous=true"), "{note}");

        // 0 条候选 + 观测器可用 → 未到达本机；整节结论写「无暴露面」。
        let finding =
            finding_from_external_targets(&lighthouse, &res, &[], true).expect("external");
        let note = &finding.rows[0].note;
        assert!(note.contains("terminated_at_host=not_exposed"), "{note}");
        assert!(finding.title.contains("本机无暴露面"), "{}", finding.title);
        assert!(finding.detail.contains("无暴露面"), "{}", finding.detail);
    }

    #[test]
    fn external_new_light_without_marker_stays_unconfirmed() {
        let lighthouse = light(
            "internet-lh1",
            "vantage-1",
            "internet",
            "https://lighthouse.example",
            "prb_1",
        );
        let mut item = external_http_result(
            443,
            "reachable",
            "2026-12-28T07:00:01Z",
            "2026-12-28T07:00:02Z",
        );
        // 新灯塔（带 source_ip/source_port）但信标未落实：无命中不能判 not_exposed。
        item.source_ip = Some("10.0.0.5".into());
        item.source_port = Some(51001);
        let res = external_result_with_targets(vec![external_target(
            "203.0.113.10",
            "eip",
            "dedicated",
            "scan_cache",
            external_scan("cache_hit", false),
            Vec::new(),
            vec![item],
        )]);
        let finding =
            finding_from_external_targets(&lighthouse, &res, &[], true).expect("external");
        let note = &finding.rows[0].note;
        assert!(note.contains("terminated_at_host=unconfirmed"), "{note}");
        assert!(!finding.title.contains("本机无暴露面"), "{}", finding.title);
    }

    #[test]
    fn external_zero_open_port_addresses_still_conclude_no_exposure() {
        let lighthouse = light(
            "internet-lh1",
            "vantage-1",
            "internet",
            "https://lighthouse.example",
            "prb_1",
        );
        let no_ports_scan = Some(LightExternalTargetScan {
            state: "scanned".into(),
            scanned_at: "2026-12-28T07:00:00Z".into(),
            expires_at: "2026-12-28T08:00:00Z".into(),
            open_ports_count: 0,
            truncated: false,
            detail: String::new(),
        });
        let res = external_result_with_targets(vec![
            external_target(
                "203.0.113.10",
                "eip",
                "dedicated",
                "scan_cache",
                external_scan("cache_hit", false),
                Vec::new(),
                vec![external_http_result(
                    443,
                    "reachable",
                    "2026-12-28T07:00:01Z",
                    "2026-12-28T07:00:02Z",
                )],
            ),
            external_target(
                "203.0.113.11",
                "eip",
                "dedicated",
                "scan_cache",
                no_ports_scan.clone(),
                Vec::new(),
                Vec::new(),
            ),
        ]);
        let finding =
            finding_from_external_targets(&lighthouse, &res, &[], true).expect("external");
        assert!(finding.title.contains("本机无暴露面"), "{}", finding.title);
        assert!(finding.detail.contains("无暴露面"), "{}", finding.detail);

        // 未扫描/无开放端口确认失败的空结果地址 → 不能下无暴露面结论。
        let pending_scan = Some(LightExternalTargetScan {
            state: "pending".into(),
            scanned_at: "2026-12-28T07:00:00Z".into(),
            expires_at: "2026-12-28T08:00:00Z".into(),
            open_ports_count: 0,
            truncated: false,
            detail: String::new(),
        });
        let res = external_result_with_targets(vec![external_target(
            "203.0.113.12",
            "eip",
            "dedicated",
            "scan_fresh",
            pending_scan,
            Vec::new(),
            Vec::new(),
        )]);
        let finding =
            finding_from_external_targets(&lighthouse, &res, &[], true).expect("external");
        assert!(!finding.title.contains("本机无暴露面"), "{}", finding.title);
    }

    #[test]
    fn external_reachable_without_syn_is_unconfirmed_and_mentions_lb_nat() {
        let lighthouse = light(
            "internet-lh1",
            "vantage-1",
            "internet",
            "https://lighthouse.example",
            "prb_1",
        );
        let res = external_result_with_targets(vec![external_target(
            "203.0.113.20",
            "load_balancer_vip",
            "shared",
            "scan_cache",
            external_scan("cache_hit", false),
            Vec::new(),
            vec![external_http_result(
                443,
                "reachable",
                "2026-12-28T07:00:01Z",
                "2026-12-28T07:00:02Z",
            )],
        )]);
        let finding =
            finding_from_external_targets(&lighthouse, &res, &[], true).expect("external section");
        let row = &finding.rows[0];
        assert!(row.note.contains("external_sharing=shared"));
        assert!(row.note.contains("local_port=unknown"));
        assert!(row.note.contains("terminated_at_host=not_exposed"));
        assert!(row.note.contains("local_inbound=not_observed"));
        assert!(finding.detail.contains("客户其他主机 / LB / 反代 / NAT"));
        assert!(finding.detail.contains("无暴露面"));
        let detail_en = finding.detail_en.as_deref().expect("detail_en");
        assert!(detail_en.contains("another customer host, LB, reverse proxy or NAT"));
    }

    #[test]
    fn external_observer_unavailable_marks_unavailable_and_unconfirmed() {
        let lighthouse = light(
            "internet-lh1",
            "vantage-1",
            "internet",
            "https://lighthouse.example",
            "prb_1",
        );
        let res = external_result_with_targets(vec![external_target(
            "203.0.113.10",
            "eip",
            "dedicated",
            "atlas_hint",
            None,
            Vec::new(),
            vec![external_http_result(
                443,
                "reachable",
                "2026-12-28T07:00:01Z",
                "2026-12-28T07:00:02Z",
            )],
        )]);
        let finding =
            finding_from_external_targets(&lighthouse, &res, &[], false).expect("external section");
        let row = &finding.rows[0];
        assert!(row.note.contains("terminated_at_host=unconfirmed"));
        assert!(row.note.contains("local_inbound=unavailable"));
        assert!(row.note.contains("port_source=atlas_hint"));
        assert!(!row.note.contains("scan_state="));
        assert!(finding.detail.contains("本机入站观测：不可用"));
        let facts = external_reachability_facts(&lighthouse, &res, &[], false);
        assert_eq!(facts[0].terminated_at_host, "unconfirmed");
        assert_eq!(facts[0].local_inbound.as_deref(), Some("unavailable"));
        assert!(facts[0].scan_state.is_none());
    }

    #[test]
    fn external_no_targets_omits_section_and_failed_scan_is_unknown() {
        let lighthouse = light(
            "internet-lh1",
            "vantage-1",
            "internet",
            "https://lighthouse.example",
            "prb_1",
        );
        let empty = external_result_with_targets(Vec::new());
        assert!(finding_from_external_targets(&lighthouse, &empty, &[], true).is_none());
        assert!(external_reachability_facts(&lighthouse, &empty, &[], true).is_empty());

        let failed = external_result_with_targets(vec![external_target(
            "203.0.113.10",
            "eip",
            "dedicated",
            "scan_fresh",
            Some(LightExternalTargetScan {
                state: "failed".into(),
                scanned_at: "2026-12-28T07:00:00Z".into(),
                expires_at: "2026-12-28T08:00:00Z".into(),
                open_ports_count: 0,
                truncated: false,
                detail: "scan tasks failed: 2".into(),
            }),
            Vec::new(),
            Vec::new(),
        )]);
        let finding = finding_from_external_targets(&lighthouse, &failed, &[], true)
            .expect("failed scan section");
        assert_eq!(finding.status, Status::Unknown);
        assert!(finding.rows.is_empty());
        assert!(finding.detail.contains("不是「未暴露」"));
        assert!(finding.detail.contains("scan_state=failed"));
        assert!(finding.detail.contains("scan tasks failed: 2"));
        assert!(
            finding
                .limits
                .iter()
                .any(|limit| limit.contains("partial/failed"))
        );
        assert!(external_reachability_facts(&lighthouse, &failed, &[], true).is_empty());
    }

    #[test]
    fn external_out_of_window_or_ambiguous_syn_stays_unconfirmed() {
        let lighthouse = light(
            "internet-lh1",
            "vantage-1",
            "internet",
            "https://lighthouse.example",
            "prb_1",
        );
        let res = external_result_with_targets(vec![external_target(
            "198.51.100.20",
            "eip",
            "dedicated",
            "scan_fresh",
            external_scan("scanned", false),
            Vec::new(),
            vec![external_http_result(
                443,
                "reachable",
                "2026-12-28T07:00:01Z",
                "2026-12-28T07:00:02Z",
            )],
        )]);
        // 时间窗外的 SYN 不算，且观测器可用 → 未到达本机。
        let outside = vec![syn_at(443, 51000, "2026-12-28T07:00:00Z")];
        let finding = finding_from_external_targets(&lighthouse, &res, &outside, true)
            .expect("external section");
        assert!(
            finding.rows[0]
                .note
                .contains("terminated_at_host=not_exposed")
        );
        assert!(finding.rows[0].note.contains("local_inbound=not_observed"));
        // 窗口内多条 SYN = 有歧义，不确认终止。
        let ambiguous = vec![
            syn_at(443, 51001, "2026-12-28T07:00:01Z"),
            syn_at(443, 51002, "2026-12-28T07:00:01Z"),
        ];
        let finding = finding_from_external_targets(&lighthouse, &res, &ambiguous, true)
            .expect("external section");
        assert!(
            finding.rows[0]
                .note
                .contains("terminated_at_host=unconfirmed")
        );
        let facts = external_reachability_facts(&lighthouse, &res, &ambiguous, true);
        assert_eq!(facts[0].terminated_at_host, "unconfirmed");
    }

    #[test]
    fn external_large_result_set_keeps_compact_summary() {
        let lighthouse = light(
            "internet-lh1",
            "vantage-1",
            "internet",
            "https://lighthouse.example",
            "prb_1",
        );
        let results: Vec<LightExternalTargetResult> = (1..=40u16)
            .map(|port| {
                external_http_result(
                    port,
                    "reachable",
                    "2026-12-28T07:00:01Z",
                    "2026-12-28T07:00:02Z",
                )
            })
            .collect();
        let res = external_result_with_targets(vec![external_target(
            "203.0.113.10",
            "eip",
            "dedicated",
            "scan_fresh",
            Some(LightExternalTargetScan {
                state: "partial".into(),
                scanned_at: "2026-12-28T07:00:00Z".into(),
                expires_at: "2026-12-28T08:00:00Z".into(),
                open_ports_count: 40,
                truncated: true,
                detail: "candidate ports truncated".into(),
            }),
            Vec::new(),
            results,
        )]);
        let finding =
            finding_from_external_targets(&lighthouse, &res, &[], true).expect("external section");
        assert_eq!(finding.rows.len(), 40);
        assert!(finding.detail.contains("外部地址结果："));
        assert!(finding.detail.contains("tcp/v4/203.0.113.10:1=reachable"));
        assert!(
            finding
                .limits
                .iter()
                .any(|limit| limit.contains("扫描不完整"))
        );
        assert_eq!(finding.coverage.checked, 40);
    }

    #[test]
    fn light_probe_result_decodes_p3_external_targets_payload() {
        let payload = r#"{
            "probe_id": "prb_1",
            "tenant_id": "tenant-a",
            "env_id": "env-dev",
            "agent_id": "agent-1",
            "vantage_id": "internet-lh1",
            "mode": "existing_listener",
            "observed_source_ip": "198.51.100.7",
            "targets": [],
            "started_at": "2026-12-28T07:00:00Z",
            "finished_at": "2026-12-28T07:00:05Z",
            "external_targets": [{
                "ip": "203.0.113.10",
                "family": "v4",
                "kind": "eip",
                "sharing": "dedicated",
                "provider": "tencentcloud",
                "external_ref": "eip-1",
                "port_source": "scan_fresh",
                "scan": {
                    "state": "scanned",
                    "scanned_at": "2026-12-28T07:00:00Z",
                    "expires_at": "2026-12-28T08:00:00Z",
                    "open_ports_count": 1,
                    "truncated": false,
                    "detail": ""
                },
                "port_mappings": [{
                    "proto": "tcp",
                    "external_port": 443,
                    "internal_ip": "10.0.0.5",
                    "internal_port": 8443
                }],
                "results": [{
                    "proto": "tcp",
                    "family": "v4",
                    "port": 443,
                    "outcome": "reachable",
                    "latency_ms": 3,
                    "detail": null,
                    "started_at": "2026-12-28T07:00:01Z",
                    "finished_at": "2026-12-28T07:00:02Z"
                }]
            }]
        }"#;
        let parsed: LightProbeResult = serde_json::from_str(payload).expect("decode p3 payload");
        assert_eq!(parsed.external_targets.len(), 1);
        let target = &parsed.external_targets[0];
        assert_eq!(target.ip, "203.0.113.10");
        assert_eq!(target.kind, "eip");
        assert_eq!(target.sharing, "dedicated");
        assert_eq!(target.port_source, "scan_fresh");
        let scan = target.scan.as_ref().expect("scan");
        assert_eq!(scan.state, "scanned");
        assert_eq!(scan.expires_at, "2026-12-28T08:00:00Z");
        assert_eq!(target.port_mappings.len(), 1);
        assert_eq!(target.port_mappings[0].external_port, 443);
        assert_eq!(target.port_mappings[0].internal_port, 8443);
        assert_eq!(target.results.len(), 1);
        assert_eq!(target.results[0].outcome, "reachable");
        assert_eq!(target.results[0].started_at, "2026-12-28T07:00:01Z");
        assert_eq!(target.results[0].finished_at, "2026-12-28T07:00:02Z");

        // 旧灯塔载荷没有 external_targets：缺省为空，不按错误处理。
        let legacy = r#"{
            "probe_id": "prb_old",
            "vantage_id": "vantage-1",
            "observed_source_ip": "203.0.113.10",
            "targets": [],
            "started_at": "2026-12-25T00:00:00Z",
            "finished_at": "2026-12-25T00:00:02Z"
        }"#;
        let legacy: LightProbeResult = serde_json::from_str(legacy).expect("decode legacy");
        assert!(legacy.external_targets.is_empty());
    }

    #[test]
    fn external_local_port_hints_and_multiple_mapping_ports() {
        let lighthouse = light(
            "internet-lh1",
            "vantage-1",
            "internet",
            "https://lighthouse.example",
            "prb_1",
        );
        // 单个映射提示且未观察到 SYN：local_port 取提示值，仍为 unconfirmed。
        let hinted = external_result_with_targets(vec![external_target(
            "203.0.113.10",
            "eip",
            "dedicated",
            "scan_fresh",
            external_scan("scanned", false),
            vec![LightPortMapping {
                proto: "tcp".into(),
                external_port: 443,
                internal_port: 8443,
            }],
            vec![external_http_result(
                443,
                "reachable",
                "2026-12-28T07:00:01Z",
                "2026-12-28T07:00:02Z",
            )],
        )]);
        let finding = finding_from_external_targets(&lighthouse, &hinted, &[], true)
            .expect("external section");
        assert!(finding.rows[0].note.contains("local_port=8443"));
        assert!(
            finding.rows[0]
                .note
                .contains("terminated_at_host=not_exposed")
        );
        assert!(finding.rows[0].note.contains("local_inbound=not_observed"));

        // 多条映射端口时，命中唯一一条仍可确认；只认匹配到的那个端口。
        let multi = external_result_with_targets(vec![external_target(
            "203.0.113.11",
            "load_balancer_vip",
            "shared",
            "scan_cache",
            external_scan("cache_hit", false),
            vec![
                LightPortMapping {
                    proto: "tcp".into(),
                    external_port: 443,
                    internal_port: 8443,
                },
                LightPortMapping {
                    proto: "tcp".into(),
                    external_port: 443,
                    internal_port: 9443,
                },
            ],
            vec![external_http_result(
                443,
                "reachable",
                "2026-12-28T07:00:01Z",
                "2026-12-28T07:00:02Z",
            )],
        )]);
        let hits = vec![syn_at(9443, 52000, "2026-12-28T07:00:01Z")];
        let finding = finding_from_external_targets(&lighthouse, &multi, &hits, true)
            .expect("external section");
        assert!(finding.rows[0].note.contains("local_port=9443"));
        assert!(
            finding.rows[0]
                .note
                .contains("terminated_at_host=confirmed")
        );

        // refused 即使看到入站 SYN 也不能升成 confirmed（契约只让 reachable 确认）。
        let refused = external_result_with_targets(vec![external_target(
            "203.0.113.12",
            "eip",
            "dedicated",
            "scan_fresh",
            external_scan("scanned", false),
            Vec::new(),
            vec![external_http_result(
                443,
                "refused",
                "2026-12-28T07:00:01Z",
                "2026-12-28T07:00:02Z",
            )],
        )]);
        let hits = vec![syn_at(443, 53000, "2026-12-28T07:00:01Z")];
        let finding = finding_from_external_targets(&lighthouse, &refused, &hits, true)
            .expect("external section");
        assert!(
            finding.rows[0]
                .note
                .contains("terminated_at_host=unconfirmed")
        );
        assert!(finding.rows[0].note.contains("local_port=443"));
        assert!(finding.rows[0].note.contains("local_inbound=syn_from_"));

        // 时间窗缺失/不可解析时不确认（防止时钟/字段异常造成假确认）。
        let no_window = external_result_with_targets(vec![external_target(
            "203.0.113.13",
            "eip",
            "dedicated",
            "scan_fresh",
            external_scan("scanned", false),
            Vec::new(),
            vec![external_http_result(
                443,
                "reachable",
                "not-a-timestamp",
                "2026-12-28T07:00:02Z",
            )],
        )]);
        let hits = vec![syn_at(443, 54000, "2026-12-28T07:00:01Z")];
        let finding = finding_from_external_targets(&lighthouse, &no_window, &hits, true)
            .expect("external section");
        assert!(
            finding.rows[0]
                .note
                .contains("terminated_at_host=unconfirmed")
        );
    }

    #[test]
    fn external_facts_clamp_unknown_values_and_skip_invalid_targets() {
        let lighthouse = light(
            "internet-lh1",
            "vantage-1",
            "internet",
            "https://lighthouse.example",
            "prb_1",
        );
        let res = external_result_with_targets(vec![
            external_target(
                "2001:db8::1",
                "eip",
                "dedicated",
                "scan_fresh",
                None,
                Vec::new(),
                vec![external_http_result(
                    443,
                    "reachable",
                    "2026-12-28T07:00:01Z",
                    "2026-12-28T07:00:02Z",
                )],
            ),
            external_target(
                "203.0.113.10",
                "weird",
                "sometimes",
                "scan_fresh",
                None,
                Vec::new(),
                vec![external_http_result(
                    443,
                    "open",
                    "2026-12-28T07:00:01Z",
                    "2026-12-28T07:00:02Z",
                )],
            ),
            external_target(
                "203.0.113.11",
                "eip",
                "dedicated",
                "mixed",
                None,
                Vec::new(),
                vec![external_http_result(
                    443,
                    "reachable",
                    "2026-12-28T07:00:01Z",
                    "2026-12-28T07:00:02Z",
                )],
            ),
        ]);
        let facts = external_reachability_facts(&lighthouse, &res, &[], true);
        assert_eq!(facts.len(), 1, "非法 IP / port_source 条目跳过");
        let fact = &facts[0];
        assert_eq!(fact.external_ip, "203.0.113.10");
        assert_eq!(fact.kind, "unknown");
        assert!(fact.sharing.is_none());
        assert_eq!(fact.outcome, "unknown");
        assert_eq!(fact.terminated_at_host, "not_exposed");
    }

    #[tokio::test]
    async fn investigate_with_facts_emits_external_section_and_v3_facts() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buffer = [0u8; 4096];
                let _ = socket.read(&mut buffer).await;
                let body = r#"{
                    "probe_id":"prb_1",
                    "tenant_id":"tenant-a",
                    "env_id":"env-dev",
                    "agent_id":"agent-1",
                    "vantage_id":"vantage-1",
                    "mode":"existing_listener",
                    "observed_source_ip":"198.51.100.7",
                    "targets":[],
                    "started_at":"2026-12-28T07:00:00Z",
                    "finished_at":"2026-12-28T07:00:05Z",
                    "external_targets":[{
                        "ip":"203.0.113.10",
                        "family":"v4",
                        "kind":"eip",
                        "sharing":"dedicated",
                        "port_source":"scan_fresh",
                        "scan":{
                            "state":"scanned",
                            "scanned_at":"2026-12-28T07:00:00Z",
                            "expires_at":"2026-12-28T08:00:00Z",
                            "open_ports_count":1,
                            "truncated":false,
                            "detail":""
                        },
                        "results":[{
                            "proto":"tcp",
                            "family":"v4",
                            "port":443,
                            "outcome":"reachable",
                            "latency_ms":3,
                            "started_at":"2026-12-28T07:00:01Z",
                            "finished_at":"2026-12-28T07:00:02Z"
                        }]
                    }]
                }"#;
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.flush().await;
            }
        });
        let config = test_config(String::new());
        let lighthouse = light(
            "internet-lh1",
            "vantage-1",
            "internet",
            &format!("http://{addr}"),
            "prb_1",
        );
        let task = task(vec![lighthouse]);
        let (findings, _rows, _directions, external_facts) =
            investigate_with_facts(Some(&config), &task, &[22], true).await;
        let external = findings
            .iter()
            .find(|finding| finding.id == "exposure.external_reachability")
            .expect("external section");
        assert_eq!(external.rows.len(), 1);
        assert_eq!(external.rows[0].label, "tcp/v4/203.0.113.10:443");
        assert_eq!(external.rows[0].value, "reachable");
        let note = &external.rows[0].note;
        // 观测器能力随平台/权限而变：Linux 非 root 是 unconfirmed；Windows 管理员下新入站观测
        // 可用（0 条可归属 SYN）则是 not_exposed。两种都不能错写成 confirmed。
        assert!(
            note.contains("terminated_at_host=unconfirmed")
                || note.contains("terminated_at_host=not_exposed"),
            "{note}"
        );
        assert!(external.rows[0].note.contains("external_ip=203.0.113.10"));
        assert_eq!(external_facts.results.len(), 1);
        assert_eq!(external_facts.results[0].external_ip, "203.0.113.10");
        assert_eq!(external_facts.results[0].outcome, "reachable");
        assert_eq!(external_facts.results[0].port_source, "scan_fresh");
        assert_eq!(
            external_facts.results[0].scan_state.as_deref(),
            Some("scanned")
        );
        assert_eq!(external_facts.probes.len(), 1);
        let probe = &external_facts.probes[0];
        assert_eq!(probe.vantage_id, "vantage-1");
        assert_eq!(probe.vantage_kind.as_deref(), Some("internet"));
        assert_eq!(probe.lighthouse_id.as_deref(), Some("internet-lh1"));
        assert_eq!(probe.observed_source_ip.as_deref(), Some("198.51.100.7"));
        assert_eq!(probe.probe_id.as_deref(), Some("prb_1"));
        assert_eq!(probe.mode.as_deref(), Some("existing_listener"));
        assert_eq!(probe.started_at.as_deref(), Some("2026-12-28T07:00:00Z"));
        assert_eq!(probe.finished_at.as_deref(), Some("2026-12-28T07:00:05Z"));
        assert_eq!(probe.coverage.read, 1);
        assert_eq!(probe.coverage.rejected, 0);
        assert_eq!(probe.coverage.skipped, 0);
        assert_eq!(external_facts.targets.len(), 1);
        let target = &external_facts.targets[0];
        assert_eq!(target.external_ip, "203.0.113.10");
        assert_eq!(target.kind, "eip");
        assert_eq!(target.sharing.as_deref(), Some("dedicated"));
        assert_eq!(target.port_source, "scan_fresh");
        assert_eq!(target.scan_state.as_deref(), Some("scanned"));
        assert_eq!(
            target.scan_scanned_at.as_deref(),
            Some("2026-12-28T07:00:00Z")
        );
        assert_eq!(
            target.scan_expires_at.as_deref(),
            Some("2026-12-28T08:00:00Z")
        );
        assert_eq!(target.scan_open_ports_count, Some(1));
        assert_eq!(target.scan_truncated, Some(false));
        assert_eq!(external_facts.results[0].latency_ms, Some(3));
        assert_eq!(
            external_facts.results[0].started_at.as_deref(),
            Some("2026-12-28T07:00:01Z")
        );
        assert_eq!(
            external_facts.results[0].finished_at.as_deref(),
            Some("2026-12-28T07:00:02Z")
        );
        assert!(!external_facts.claims.is_empty());
        assert!(
            external_facts
                .claims
                .iter()
                .all(|claim| !claim.claim.trim().is_empty() && !claim.evidence.trim().is_empty())
        );
        // 从真实 mock 产出的 v4 事实素材拼成完整扩展事实，必须过契约校验并可往返。
        let draft = crate::exposure_extended_fact::ExposureExtendedFactDraft {
            host: wist_contracts::extended_fact::ExtendedFactHost {
                host_name: "node-02".into(),
                machine_id: None,
            },
            network_exposure_level: None,
            threat_level: "unknown".into(),
            listeners: Vec::new(),
            reachability: Vec::new(),
            reachability_directions: Vec::new(),
            external_reachability: external_facts.results.clone(),
            external_probes: external_facts.probes.clone(),
            external_targets: external_facts.targets.clone(),
            external_claims: external_facts.claims.clone(),
        };
        let fact = draft.into_fact("cmd-exposure-v4", "2026-12-28T07:00:05Z");
        fact.validate()
            .expect("mock v4 fact must be contract-valid");
        let wire = serde_json::to_value(&fact).expect("encode v4 fact");
        let back: wist_contracts::extended_fact::ExposureExtendedFact =
            serde_json::from_value(wire).expect("decode v4 fact");
        assert_eq!(back, fact);
        assert!(back.external_reachability[0].started_at.is_some());
    }

    #[test]
    fn external_section_v4_keeps_skipped_addresses_and_applies_closed_sets() {
        let lighthouse = light(
            "internet-lh1",
            "vantage-1",
            "internet",
            "https://light.example:2034",
            "prb_1",
        );
        let mut zero_ports = external_scan("cache_hit", false).expect("scan");
        zero_ports.open_ports_count = 0;
        let res = external_result_with_targets(vec![
            external_target(
                "203.0.113.10",
                "eip",
                "dedicated",
                "scan_fresh",
                external_scan("scanned", false),
                Vec::new(),
                vec![external_http_result(
                    443,
                    "reachable",
                    "2026-12-28T07:00:01Z",
                    "2026-12-28T07:00:02Z",
                )],
            ),
            // 扫描完成且无开放端口：0 条结果，但必须进入 external_targets[]。
            external_target(
                "203.0.113.11",
                "wan_ip",
                "unknown",
                "scan_cache",
                Some(zero_ports),
                Vec::new(),
                Vec::new(),
            ),
            // 非 IPv4：不进入事实，也不能拖死整份事实。
            external_target(
                "2001:db8::1",
                "eip",
                "dedicated",
                "scan_fresh",
                external_scan("scanned", false),
                Vec::new(),
                vec![external_http_result(
                    80,
                    "reachable",
                    "2026-12-28T07:00:01Z",
                    "2026-12-28T07:00:02Z",
                )],
            ),
        ]);
        let section = external_section(&lighthouse, &res, &[], true, None).expect("section");
        // probe：灯塔展示名 / 模式 / 任务号 / 窗口 / 覆盖（读到 1、跳过 2）。
        assert_eq!(
            section.probe.lighthouse_label.as_deref(),
            Some("light.example:2034")
        );
        assert_eq!(section.probe.mode.as_deref(), Some("existing_listener"));
        assert_eq!(section.probe.probe_id.as_deref(), Some("prb_1"));
        assert_eq!(section.probe.coverage.read, 2);
        assert_eq!(section.probe.coverage.rejected, 0);
        assert_eq!(section.probe.coverage.skipped, 1);
        // targets：两个合法 IPv4 地址（含无开放端口的那个），非法 IPv6 被丢弃。
        assert_eq!(section.targets.len(), 2);
        assert_eq!(section.targets[0].external_ip, "203.0.113.10");
        assert_eq!(section.targets[1].external_ip, "203.0.113.11");
        assert_eq!(section.targets[1].scan_open_ports_count, Some(0));
        assert_eq!(section.targets[1].scan_state.as_deref(), Some("cache_hit"));
        // results：只保留 IPv4 可访问结果。
        assert_eq!(section.results.len(), 1);
        assert_eq!(section.results[0].external_ip, "203.0.113.10");
        // claims：至少有未决/证伪一条。
        assert!(!section.claims.is_empty());
        assert!(
            section
                .claims
                .iter()
                .all(|claim| ["proof", "disproof", "undecided"].contains(&claim.verdict.as_str()))
        );
    }
}

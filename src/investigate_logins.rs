//! 登录历史（`wist-agentd investigate logins`）：**谁从哪来过、失败过、现在还在不在**。
//!
//! SSH 爆破 / 口令喷洒 / 异常登录告警最常问的一句是：告警里的来源 IP 有没有登录成功过？
//! 用的哪个账号、什么时候、会话现在还在不在？`accounts` 只看当前配置，答不了“发生过什么”；
//! 认证日志有没有开采集又因客户而异。所以这一题直接读本机的登录记账文件：
//!
//! | 节 | 来源 |
//! | --- | --- |
//! | `logins.recent` | `/var/log/wtmp`（含轮转的 `wtmp.1`） |
//! | `logins.failed` | `/var/log/btmp`（按来源 IP 聚合） |
//! | `logins.last` | `/var/log/lastlog` + `/etc/passwd` |
//! | `logins.sessions` | `/var/run/utmp` |
//! | `logins.integrity` | `wtmp` 是否被清空 / 最早记录是否晚于本次开机 |
//!
//! 四条边界：
//!
//! 1. **只读、不 exec**：自己解析 utmp 二进制结构（384 字节记录），不跑 `last` / `lastb` / `who`。
//! 2. **读不到 = `unknown`**：非 root 读不到 `btmp` 时，`logins.failed` 整节记 `unknown`
//!    并写明需要 root，不能显示成“没有失败登录”（安全题的假阴性）。
//! 3. **有界**：每个记账文件最多读最近 8 MiB（外加首条记录用于完整性判断），
//!    被截断时如实写进 `limits`；`lastlog` 按 uid 偏移定位，不整份读入。
//! 4. **来源 IP 是证据本身，不掩码**；用户名按现有 `identities` 敏感度档处理（与 `accounts` 一致）。

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use crate::config::agent_config::AgentConfig;
use crate::doctor::Status;
use crate::investigate::{Coverage, FileStamp, Finding, InvestigateRequest, Row, truncate_chars};
use crate::investigate_probe::{Tally, rfc3339_utc, stamp, truncate_rows};

const WTMP: &str = "/var/log/wtmp";
const WTMP_ROTATED: &str = "/var/log/wtmp.1";
const BTMP: &str = "/var/log/btmp";
const LASTLOG: &str = "/var/log/lastlog";
const UTMP: &str = "/var/run/utmp";
const UTMP_FALLBACK: &str = "/run/utmp";
const PASSWD: &str = "/etc/passwd";

/// Linux `struct utmp` 在 x86_64 / aarch64 glibc 上的固定大小（见 bits/utmp.h）。
const UTMP_RECORD_SIZE: usize = 384;
/// Linux `struct lastlog`（`int32_t ll_time` + 32 字符终端 + 256 字符来源）的固定大小。
const LASTLOG_RECORD_SIZE: u64 = 292;
/// 单个记账文件最多读多少条记录（约 8 MiB；必须是记录大小的整数倍，否则尾部对齐会丢尾巴）。
const MAX_UTMP_RECORDS: u64 = 21_845;
const MAX_UTMP_BYTES: u64 = UTMP_RECORD_SIZE as u64 * MAX_UTMP_RECORDS;

/// 最多看多少个可登录账号（防止异常大的 passwd 拖慢/撑大报告）。
const MAX_ACCOUNTS: usize = 4096;

const UT_TYPE_BOOT_TIME: i16 = 2;
const UT_TYPE_LOGIN_PROCESS: i16 = 6;
const UT_TYPE_USER_PROCESS: i16 = 7;
const UT_TYPE_DEAD_PROCESS: i16 = 8;

/// 最早记录与系统启动时间的比较容差（秒）。
///
/// `BOOT_TIME` 记录由 init 在开机后若干秒写入，/proc 的 btime 也可能有几秒舍入；
/// 没这点容差会把每次正常开机都报成“wtmp 被清空”。真正被清空的 wtmp 只会留下
/// 开机之后很久的记录。
const BOOT_TOLERANCE_SECS: i64 = 60;

/// `source` 参数：IP 或 CIDR，只返回命中的来源。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SourceFilter {
    Net { addr: IpAddr, prefix: u8 },
}

impl SourceFilter {
    pub(crate) fn parse(text: &str) -> Result<Self, String> {
        let text = text.trim();
        if text.is_empty() {
            return Err("source needs an IP address or CIDR (e.g. 10.0.0.5 or 10.0.0.0/24)".into());
        }
        let (address_text, prefix_text) = match text.split_once('/') {
            Some((address, prefix)) => (address, Some(prefix)),
            None => (text, None),
        };
        let addr: IpAddr = address_text.parse().map_err(|_| {
            format!("invalid source `{text}`: expected an IP address or CIDR (e.g. 10.0.0.0/24)")
        })?;
        let max_prefix = match addr {
            IpAddr::V4(_) => 32u8,
            IpAddr::V6(_) => 128u8,
        };
        let prefix = match prefix_text {
            None => max_prefix,
            Some(raw) => {
                if raw.is_empty() || !raw.bytes().all(|byte| byte.is_ascii_digit()) {
                    return Err(format!(
                        "invalid source `{text}`: prefix length must be an integer 0..={max_prefix}"
                    ));
                }
                let value: u16 = raw.parse().map_err(|_| {
                    format!("invalid source `{text}`: prefix length must be 0..={max_prefix}")
                })?;
                if value > u16::from(max_prefix) {
                    return Err(format!(
                        "invalid source `{text}`: prefix length must be 0..={max_prefix}"
                    ));
                }
                value as u8
            }
        };
        // IPv4-mapped IPv6 的 CIDR（例如 ::ffff:10.0.0.0/120）等价于 IPv4 /24：
        // 归一化地址时前缀也要一起减去 96，否则 /120 会被当成 IPv4 的前缀上限处理。
        let (addr, prefix) = match (addr, canonical_ip(addr)) {
            (IpAddr::V6(_), IpAddr::V4(mapped)) if prefix >= 96 => {
                (IpAddr::V4(mapped), prefix - 96)
            }
            (addr, _) => (addr, prefix),
        };
        Ok(Self::Net { addr, prefix })
    }

    pub(crate) fn matches(&self, ip: IpAddr) -> bool {
        let Self::Net { addr, prefix } = self;
        // 过滤器是 IPv4 时，把候选的 IPv4-mapped IPv6 归一成 IPv4；
        // 过滤器是 IPv6 时保留候选原样（否则 `::ffff:0:0/80` 这类前缀会被错误压成 IPv4 /32）。
        let candidate = match addr {
            IpAddr::V4(_) => canonical_ip(ip),
            IpAddr::V6(_) => ip,
        };
        match (*addr, candidate) {
            (IpAddr::V4(network), IpAddr::V4(candidate)) => {
                ipv4_matches(network, candidate, *prefix)
            }
            (IpAddr::V6(network), IpAddr::V6(candidate)) => {
                ipv6_matches(network, candidate, *prefix)
            }
            _ => false,
        }
    }
}

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => {
            let octets = v6.octets();
            if octets[..10] == [0; 10] && octets[10] == 0xff && octets[11] == 0xff {
                IpAddr::V4(Ipv4Addr::new(
                    octets[12], octets[13], octets[14], octets[15],
                ))
            } else {
                IpAddr::V6(v6)
            }
        }
        other => other,
    }
}

fn ipv4_matches(network: Ipv4Addr, candidate: Ipv4Addr, prefix: u8) -> bool {
    let mask = if prefix == 0 {
        0
    } else if prefix >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - u32::from(prefix))
    };
    (u32::from(network) & mask) == (u32::from(candidate) & mask)
}

fn ipv6_matches(network: Ipv6Addr, candidate: Ipv6Addr, prefix: u8) -> bool {
    let mask = if prefix == 0 {
        0
    } else if prefix >= 128 {
        u128::MAX
    } else {
        u128::MAX << (128 - u32::from(prefix))
    };
    (u128::from(network) & mask) == (u128::from(candidate) & mask)
}

#[derive(Debug, Clone)]
struct UtmpRecord {
    kind: i16,
    pid: i32,
    line: String,
    user: String,
    host: String,
    ip: Option<IpAddr>,
    time: i64,
}

/// 解析一条 384 字节的 Linux `struct utmp`。
///
/// 偏移来自 glibc `bits/utmp.h`（x86_64/aarch64）：
/// `type@0(2) pad pid@4(4) line@8(32) id@40(4) user@44(32) host@76(256)
/// exit@332(4) session@336(4) tv_sec@340(4) tv_usec@344(4) addr_v6@348(16) unused@364(20)`。
fn parse_utmp_record(raw: &[u8]) -> Option<UtmpRecord> {
    if raw.len() < UTMP_RECORD_SIZE {
        return None;
    }
    let kind = i16::from_le_bytes([raw[0], raw[1]]);
    let pid = i32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
    let line = c_string(&raw[8..40]);
    let user = c_string(&raw[44..76]);
    let host = c_string(&raw[76..332]);
    let time = i64::from(i32::from_le_bytes([raw[340], raw[341], raw[342], raw[343]]));
    let ip = host
        .parse::<IpAddr>()
        .ok()
        .or_else(|| ip_from_ut_addr_v6(&raw[348..364]));
    Some(UtmpRecord {
        kind,
        pid,
        line,
        user,
        host,
        ip,
        time,
    })
}

fn parse_utmp_records(bytes: &[u8]) -> Vec<UtmpRecord> {
    bytes
        .chunks_exact(UTMP_RECORD_SIZE)
        .filter_map(parse_utmp_record)
        .collect()
}

fn c_string(raw: &[u8]) -> String {
    let end = raw.iter().position(|byte| *byte == 0).unwrap_or(raw.len());
    let text = String::from_utf8_lossy(&raw[..end]).trim().to_string();
    // 控制字符不进报告（畸形记录可能把终端转义序列塞进来）。
    text.chars().filter(|ch| !ch.is_control()).collect()
}

/// 从 `ut_addr_v6[4]` 解出来源 IP。
///
/// OpenSSH 把 `sin_addr` / `in6_addr` 的**网络字节序**原样 memcpy 进这个字段；
/// 对 IPv4 来说只有前 4 字节非零（其余 12 字节为 0），与 IPv6 的 `2001:db8::`
/// 在字节层面有歧义 —— 所以优先用 `ut_host` 里能解析成 IP 的写法，再退到这里。
fn ip_from_ut_addr_v6(raw: &[u8]) -> Option<IpAddr> {
    let octets: [u8; 16] = raw.get(..16)?.try_into().ok()?;
    if octets.iter().all(|byte| *byte == 0) {
        return None;
    }
    if octets[4..].iter().all(|byte| *byte == 0) {
        return Some(IpAddr::V4(Ipv4Addr::new(
            octets[0], octets[1], octets[2], octets[3],
        )));
    }
    Some(IpAddr::V6(Ipv6Addr::from(octets)))
}

struct FileRecords {
    path: PathBuf,
    stamp: Option<FileStamp>,
    len: u64,
    truncated: bool,
    records: Vec<UtmpRecord>,
}

/// 有界读取一个 utmp/btmp/wtmp 文件。
///
/// 文件超过 [`MAX_UTMP_BYTES`] 时只读**首条记录**（给完整性判断拿最早时间）与**尾部**
/// （对齐到记录边界，给“最近 N 条”用），中间部分不读并标 `truncated`。
fn read_utmp_file(path: &Path, tally: &mut Tally) -> Option<FileRecords> {
    let metadata = match fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(err) => {
            tally.observe_error(&err);
            return None;
        }
    };
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(err) => {
            tally.observe_error(&err);
            return None;
        }
    };
    tally.checked += 1;
    let len = metadata.len();
    let file_stamp = stamp(path, &metadata);
    if len == 0 {
        return Some(FileRecords {
            path: path.to_path_buf(),
            stamp: Some(file_stamp),
            len,
            truncated: false,
            records: Vec::new(),
        });
    }
    let mut bytes = Vec::new();
    let mut truncated = false;
    if len <= MAX_UTMP_BYTES {
        if file.read_to_end(&mut bytes).is_err() {
            tally.skipped += 1;
            return None;
        }
    } else {
        truncated = true;
        let mut head = [0u8; UTMP_RECORD_SIZE];
        if file.read_exact(&mut head).is_err() {
            tally.skipped += 1;
            return None;
        }
        let record_size = UTMP_RECORD_SIZE as u64;
        let tail_start = ((len - MAX_UTMP_BYTES) / record_size) * record_size;
        let read_len = usize::try_from(len - tail_start).ok()?;
        if file.seek(SeekFrom::Start(tail_start)).is_err() {
            tally.skipped += 1;
            return None;
        }
        let mut tail = vec![0u8; read_len];
        if file.read_exact(&mut tail).is_err() {
            tally.skipped += 1;
            return None;
        }
        if tail_start == 0 {
            bytes = tail;
        } else {
            bytes.extend_from_slice(&head);
            bytes.extend_from_slice(&tail);
        }
    }
    let records = parse_utmp_records(&bytes);
    Some(FileRecords {
        path: path.to_path_buf(),
        stamp: Some(file_stamp),
        len,
        truncated,
        records,
    })
}

fn format_unix(seconds: i64) -> String {
    u64::try_from(seconds)
        .ok()
        .and_then(|seconds| {
            SystemTime::UNIX_EPOCH
                .checked_add(std::time::Duration::from_secs(seconds))
                .and_then(rfc3339_utc)
        })
        .unwrap_or_else(|| format!("unix:{seconds}"))
}

fn source_display(ip: Option<IpAddr>, host: &str) -> String {
    match (ip, host.trim()) {
        (Some(ip), host) if !host.is_empty() && host != ip.to_string() => {
            format!("{ip} ({host})")
        }
        (Some(ip), _) => ip.to_string(),
        (None, host) if !host.is_empty() => host.to_string(),
        (None, _) => "(unknown)".to_string(),
    }
}

fn source_key(ip: Option<IpAddr>, host: &str) -> String {
    match ip {
        Some(ip) => ip.to_string(),
        None if !host.trim().is_empty() => host.trim().to_string(),
        None => "(unknown)".to_string(),
    }
}

fn source_matches(ip: Option<IpAddr>, filter: Option<&SourceFilter>) -> bool {
    match filter {
        None => true,
        Some(filter) => ip.is_some_and(|ip| filter.matches(ip)),
    }
}

/// 把 USER_PROCESS / DEAD_PROCESS 记录配对成“登录 → 登出（或仍在登录）”。
///
/// 按时间升序喂进来，再按时间重排，所以轮转文件与当前文件混在一起也能对上。
/// 登出按终端（`ut_line`）匹配，优先同 pid；遇到 BOOT_TIME 时把还开着的会话
/// 记到那次开机时刻（重启意味着会话已经结束，不能一直报 `still logged in`）。
#[derive(Debug, Clone)]
struct LoginEvent {
    user: String,
    line: String,
    pid: i32,
    source: String,
    ip: Option<IpAddr>,
    login_at: i64,
    logout_at: Option<i64>,
    source_index: usize,
}

fn pair_logins(sources: &[FileRecords]) -> Vec<LoginEvent> {
    let mut order: Vec<(usize, usize)> = Vec::new();
    for (source_index, source) in sources.iter().enumerate() {
        for (record_index, _) in source.records.iter().enumerate() {
            order.push((source_index, record_index));
        }
    }
    order.sort_by_key(|(source_index, record_index)| {
        sources[*source_index].records[*record_index].time
    });

    let mut events: Vec<LoginEvent> = Vec::new();
    let mut open: Vec<usize> = Vec::new();
    for (source_index, record_index) in order {
        let record = &sources[source_index].records[record_index];
        match record.kind {
            UT_TYPE_USER_PROCESS => {
                if record.user.is_empty() && record.line.is_empty() {
                    continue;
                }
                let event_index = events.len();
                events.push(LoginEvent {
                    user: if record.user.is_empty() {
                        "(unknown)".to_string()
                    } else {
                        record.user.clone()
                    },
                    line: record.line.clone(),
                    pid: record.pid,
                    source: source_display(record.ip, &record.host),
                    ip: record.ip,
                    login_at: record.time,
                    logout_at: None,
                    source_index,
                });
                open.push(event_index);
            }
            UT_TYPE_DEAD_PROCESS => {
                let position = open
                    .iter()
                    .rposition(|index| {
                        !record.line.is_empty()
                            && events[*index].line == record.line
                            && (record.pid == 0
                                || events[*index].pid == record.pid
                                || events[*index].pid == 0)
                    })
                    .or_else(|| {
                        if record.line.is_empty() {
                            None
                        } else {
                            open.iter()
                                .rposition(|index| events[*index].line == record.line)
                        }
                    })
                    .or_else(|| {
                        if record.pid == 0 {
                            None
                        } else {
                            open.iter()
                                .rposition(|index| events[*index].pid == record.pid)
                        }
                    });
                if let Some(position) = position {
                    let event_index = open.remove(position);
                    events[event_index].logout_at = Some(record.time);
                }
            }
            UT_TYPE_BOOT_TIME => {
                for event_index in open.drain(..) {
                    events[event_index].logout_at = Some(record.time);
                }
            }
            _ => {}
        }
    }
    events
}

fn apply_filters(
    time: i64,
    ip: Option<IpAddr>,
    since: Option<i64>,
    filter: Option<&SourceFilter>,
) -> bool {
    if let Some(since) = since
        && time < since
    {
        return false;
    }
    source_matches(ip, filter)
}

fn parse_since(request: &InvestigateRequest) -> Option<i64> {
    request
        .since
        .and_then(|seconds| i64::try_from(seconds).ok())
}

fn effective_filter(request: &InvestigateRequest) -> Result<Option<SourceFilter>, String> {
    request
        .source
        .as_deref()
        .map(SourceFilter::parse)
        .transpose()
}

fn filter_limit_note(request: &InvestigateRequest) -> String {
    let mut parts = Vec::new();
    if let Some(since) = request.since {
        parts.push(format!("since={since} (unix)"));
    }
    if let Some(source) = &request.source {
        parts.push(format!("source={source}"));
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!("；已按 {} 过滤", parts.join(" / "))
    }
}

pub(crate) fn investigate(
    request: &InvestigateRequest,
    _config: Option<&AgentConfig>,
) -> Result<Vec<Finding>, String> {
    if !cfg!(target_os = "linux") {
        return Err("logins 调查暂只支持 Linux（utmp/wtmp/btmp/lastlog 是 Linux 记账文件）".into());
    }
    let filter = effective_filter(request)?;
    let since = parse_since(request);

    let mut wtmp_tally = Tally::default();
    let mut wtmp_sources = Vec::new();
    for path in [WTMP_ROTATED, WTMP] {
        if let Some(source) = read_utmp_file(Path::new(path), &mut wtmp_tally) {
            wtmp_sources.push(source);
        }
    }

    let mut btmp_tally = Tally::default();
    let btmp_source = read_utmp_file(Path::new(BTMP), &mut btmp_tally);

    let mut utmp_tally = Tally::default();
    let mut utmp_source = read_utmp_file(Path::new(UTMP), &mut utmp_tally);
    if utmp_source.is_none() && utmp_tally.denied == 0 {
        utmp_source = read_utmp_file(Path::new(UTMP_FALLBACK), &mut utmp_tally);
    }

    Ok(vec![
        recent_finding(&wtmp_sources, &wtmp_tally, request, filter.as_ref(), since),
        failed_finding(
            btmp_source.as_ref(),
            &btmp_tally,
            request,
            filter.as_ref(),
            since,
        ),
        last_finding(request, filter.as_ref(), since),
        sessions_finding(
            utmp_source.as_ref(),
            &utmp_tally,
            request,
            filter.as_ref(),
            since,
        ),
        integrity_finding(&wtmp_sources, &wtmp_tally),
    ])
}

fn recent_finding(
    sources: &[FileRecords],
    tally: &Tally,
    request: &InvestigateRequest,
    filter: Option<&SourceFilter>,
    since: Option<i64>,
) -> Finding {
    if sources.is_empty() {
        let detail = if tally.denied > 0 {
            "读取 /var/log/wtmp 失败（权限不足）"
        } else {
            "读取 /var/log/wtmp 失败（文件不存在或不可读）"
        };
        return Finding::new("logins.recent", Status::Unknown, "登录历史无法判定", detail)
            .coverage(tally.coverage())
            .limit("只解析 wtmp 二进制记录，不执行 last/who；记录只保留到轮转策略允许的范围");
    }

    let events = pair_logins(sources);
    let mut matched: Vec<&LoginEvent> = events
        .iter()
        .filter(|event| apply_filters(event.login_at, event.ip, since, filter))
        .collect();
    matched.sort_by(|left, right| right.login_at.cmp(&left.login_at));

    let total = matched.len();
    let limit = request.limit;
    let mut rows = Vec::new();
    for event in matched.iter().take(limit) {
        let logout = match event.logout_at {
            Some(logout_at) => format!("logout {}", format_unix(logout_at)),
            None => "still logged in".to_string(),
        };
        let line = if event.line.is_empty() {
            "-"
        } else {
            event.line.as_str()
        };
        let note = format!("from {} · tty {line} · {logout}", event.source);
        let mut row = Row::new(event.user.clone(), format_unix(event.login_at), note);
        if let Some(stamp) = sources
            .get(event.source_index)
            .and_then(|source| source.stamp.clone())
        {
            row = row.stamped(stamp);
        }
        rows.push(row);
    }
    let omitted = total.saturating_sub(rows.len());

    let mut detail = format!(
        "成功登录记录 {total} 条{}；展示最近 {} 条",
        filter_limit_note(request),
        rows.len()
    );
    if omitted > 0 {
        detail.push_str(&format!("；另有 {omitted} 条未列出（用 --limit 调大）"));
    }
    let truncated_files = sources.iter().any(|source| source.truncated);
    let mut finding = Finding::new(
        "logins.recent",
        Status::Ok,
        if rows.is_empty() {
            "没有匹配的成功登录".to_string()
        } else {
            format!("最近 {} 条成功登录", rows.len())
        },
        detail,
    )
    .rows(rows)
    .coverage(tally.coverage())
    .limit("只解析 wtmp 二进制记录，不执行 last/who；只覆盖 wtmp 与轮转后的 wtmp.1");
    if truncated_files {
        finding = finding.limit("wtmp 超过 8 MiB：只读取首条与最近部分，中间记录可能缺失");
    }
    finding
}

#[derive(Default)]
struct FailedAggregate {
    count: usize,
    first: i64,
    last: i64,
    users: BTreeSet<String>,
}

fn failed_finding(
    source: Option<&FileRecords>,
    tally: &Tally,
    request: &InvestigateRequest,
    filter: Option<&SourceFilter>,
    since: Option<i64>,
) -> Finding {
    let Some(source) = source else {
        let detail = if tally.denied > 0 {
            "读取 /var/log/btmp 失败（需要 root）"
        } else {
            "读取 /var/log/btmp 失败（文件不存在或不可读）"
        };
        return Finding::new("logins.failed", Status::Unknown, "失败登录无法判定", detail)
            .coverage(tally.coverage())
            .limit("btmp 通常只有 root 可读；以 root 重跑才看得到失败登录")
            .hint("以 root 重跑才看得到失败登录与按来源的聚合");
    };

    let mut matched: Vec<&UtmpRecord> = source
        .records
        .iter()
        .filter(|record| matches!(record.kind, UT_TYPE_USER_PROCESS | UT_TYPE_LOGIN_PROCESS))
        .filter(|record| apply_filters(record.time, record.ip, since, filter))
        .collect();
    matched.sort_by(|left, right| right.time.cmp(&left.time));
    let recent: Vec<&UtmpRecord> = matched.iter().copied().take(request.limit).collect();

    let mut aggregates: BTreeMap<String, FailedAggregate> = BTreeMap::new();
    for record in &recent {
        let key = source_key(record.ip, &record.host);
        let entry = aggregates.entry(key).or_insert_with(|| FailedAggregate {
            count: 0,
            first: record.time,
            last: record.time,
            users: BTreeSet::new(),
        });
        entry.count += 1;
        entry.first = entry.first.min(record.time);
        entry.last = entry.last.max(record.time);
        if !record.user.is_empty() {
            entry.users.insert(record.user.clone());
        }
    }

    let mut aggregated: Vec<(String, FailedAggregate)> = aggregates.into_iter().collect();
    aggregated.sort_by(|(left_key, left), (right_key, right)| {
        right
            .count
            .cmp(&left.count)
            .then_with(|| right.last.cmp(&left.last))
            .then_with(|| left_key.cmp(right_key))
    });

    let mut rows: Vec<Row> = aggregated
        .iter()
        .map(|(key, aggregate)| {
            let users = if aggregate.users.is_empty() {
                "(unknown)".to_string()
            } else {
                truncate_chars(
                    aggregate
                        .users
                        .iter()
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", "),
                    200,
                )
            };
            let note = format!(
                "首次 {}；末次 {}；用户名 {}",
                format_unix(aggregate.first),
                format_unix(aggregate.last),
                users
            );
            let mut row = Row::new(key.clone(), format!("{} 次", aggregate.count), note);
            if let Some(stamp) = source.stamp.clone() {
                row = row.stamped(stamp);
            }
            row
        })
        .collect();
    let (rows_truncated, omitted) = truncate_rows(rows, request.limit);
    rows = rows_truncated;

    let status = if recent.is_empty() {
        Status::Ok
    } else {
        Status::Warn
    };
    let title = if recent.is_empty() {
        "没有匹配的失败登录".to_string()
    } else {
        format!(
            "{} 条失败登录来自 {} 个来源",
            recent.len(),
            aggregated.len()
        )
    };
    let mut detail = format!(
        "btmp 记录 {} 条{}；取最近 {} 条按来源聚合为 {} 个来源{}",
        matched.len(),
        filter_limit_note(request),
        recent.len(),
        aggregated.len(),
        if omitted > 0 {
            format!("；另有 {omitted} 个来源未列出")
        } else {
            String::new()
        }
    );
    if source.truncated {
        detail.push_str("；btmp 超过 8 MiB，只读取最近部分");
    }
    let mut finding = Finding::new("logins.failed", status, title, detail)
        .rows(rows)
        .coverage(tally.coverage())
        .limit("只解析 btmp 二进制记录，不执行 lastb、不读 auth.log/secure 正文；轮转后的 btmp.* 未覆盖")
        .limit("按来源聚合的是最近 limit 条失败记录（次数/首末时间/尝试过的用户名）");
    if source.truncated {
        finding = finding.limit("btmp 超过 8 MiB：只读取最近部分，较早失败记录可能缺失");
    }
    if !recent.is_empty() {
        finding = finding.hint(
            "同一来源连续失败是 SSH 爆破/口令喷洒的信号：核对告警来源 IP 是否在 recent 里成功登录过",
        );
    }
    finding
}

// ---------------------------------------------------------------------------
// /var/log/lastlog + /etc/passwd
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct PasswdAccount {
    name: String,
    uid: u32,
}

fn parse_passwd_accounts(text: &str) -> Vec<PasswdAccount> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim_end();
        if line.is_empty()
            || line.starts_with('#')
            || line.starts_with('+')
            || line.starts_with('-')
        {
            continue;
        }
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() < 7 {
            continue;
        }
        let name = fields[0].trim();
        let Ok(uid) = fields[2].trim().parse::<u32>() else {
            continue;
        };
        if name.is_empty() {
            continue;
        }
        let shell = fields[6].trim().to_string();
        if !is_login_shell(&shell) {
            continue;
        }
        out.push(PasswdAccount {
            name: name.to_string(),
            uid,
        });
    }
    out
}

fn is_login_shell(shell: &str) -> bool {
    const NON_LOGIN: &[&str] = &[
        "",
        "/bin/false",
        "/usr/bin/false",
        "/bin/true",
        "/usr/bin/true",
        "/bin/nologin",
        "/usr/bin/nologin",
        "/sbin/nologin",
        "/usr/sbin/nologin",
        "/bin/sync",
        "/sbin/sync",
        "/sbin/shutdown",
        "/sbin/halt",
    ];
    !NON_LOGIN.contains(&shell)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LastlogRecord {
    time: i64,
    line: String,
    host: String,
}

fn parse_lastlog_record(raw: &[u8]) -> Option<LastlogRecord> {
    if raw.len() < LASTLOG_RECORD_SIZE as usize {
        return None;
    }
    let time = i64::from(i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]));
    let line = c_string(&raw[4..36]);
    let host = c_string(&raw[36..292]);
    Some(LastlogRecord { time, line, host })
}

fn read_lastlog_record(
    file: &mut File,
    len: u64,
    uid: u32,
) -> Result<Option<LastlogRecord>, std::io::Error> {
    let Some(offset) = u64::from(uid).checked_mul(LASTLOG_RECORD_SIZE) else {
        return Ok(None);
    };
    if offset.saturating_add(LASTLOG_RECORD_SIZE) > len {
        return Ok(None);
    }
    file.seek(SeekFrom::Start(offset))?;
    let mut raw = [0u8; LASTLOG_RECORD_SIZE as usize];
    file.read_exact(&mut raw)?;
    Ok(parse_lastlog_record(&raw))
}

fn last_finding(
    request: &InvestigateRequest,
    filter: Option<&SourceFilter>,
    since: Option<i64>,
) -> Finding {
    let mut passwd_tally = Tally::default();
    let Some(passwd_text) = passwd_tally.read(Path::new(PASSWD)) else {
        return Finding::new(
            "logins.last",
            Status::Unknown,
            "最后登录记录无法判定",
            "读取 /etc/passwd 失败",
        )
        .coverage(passwd_tally.coverage())
        .limit("只覆盖 /etc/passwd 中的本地可登录账号；LDAP/SSSD/NIS 账号不在其中");
    };
    let mut accounts = parse_passwd_accounts(&passwd_text);
    accounts.sort_by(|left, right| left.name.cmp(&right.name));
    let total_accounts = accounts.len();
    let mut skipped_accounts = 0usize;
    if accounts.len() > MAX_ACCOUNTS {
        skipped_accounts = accounts.len() - MAX_ACCOUNTS;
        accounts.truncate(MAX_ACCOUNTS);
    }

    let mut lastlog_tally = Tally::default();
    let metadata = match fs::metadata(Path::new(LASTLOG)) {
        Ok(metadata) => metadata,
        Err(err) => {
            lastlog_tally.observe_error(&err);
            let detail = if err.kind() == std::io::ErrorKind::PermissionDenied {
                "读取 /var/log/lastlog 失败（权限不足）"
            } else {
                "读取 /var/log/lastlog 失败（文件不存在或不可读）"
            };
            return Finding::new(
                "logins.last",
                Status::Unknown,
                "最后登录记录无法判定",
                detail,
            )
            .coverage(lastlog_tally.coverage())
            .limit("只覆盖 /etc/passwd 中的本地可登录账号；LDAP/SSSD/NIS 账号不在其中");
        }
    };
    let mut file = match File::open(Path::new(LASTLOG)) {
        Ok(file) => file,
        Err(err) => {
            lastlog_tally.observe_error(&err);
            let detail = if err.kind() == std::io::ErrorKind::PermissionDenied {
                "读取 /var/log/lastlog 失败（权限不足）"
            } else {
                "读取 /var/log/lastlog 失败（文件不存在或不可读）"
            };
            return Finding::new(
                "logins.last",
                Status::Unknown,
                "最后登录记录无法判定",
                detail,
            )
            .coverage(lastlog_tally.coverage())
            .limit("只覆盖 /etc/passwd 中的本地可登录账号；LDAP/SSSD/NIS 账号不在其中");
        }
    };
    let len = metadata.len();
    let lastlog_stamp = stamp(Path::new(LASTLOG), &metadata);

    #[derive(Debug)]
    struct LastRow {
        account: String,
        login_at: Option<i64>,
        line: String,
        host: String,
    }
    let mut entries: Vec<LastRow> = Vec::new();
    let mut read_skipped = 0usize;
    for account in &accounts {
        let record = match read_lastlog_record(&mut file, len, account.uid) {
            Ok(record) => record,
            Err(_) => {
                read_skipped += 1;
                continue;
            }
        };
        let Some(record) = record else {
            // 文件里没有这个 uid 的位置 = 从未登录（稀疏文件通常如此）。
            if since.is_some() || filter.is_some() {
                continue;
            }
            entries.push(LastRow {
                account: account.name.clone(),
                login_at: None,
                line: String::new(),
                host: String::new(),
            });
            continue;
        };
        let login_at = (record.time > 0).then_some(record.time);
        let ip = record.host.parse::<IpAddr>().ok();
        if let Some(login_at) = login_at {
            if !apply_filters(login_at, ip, since, filter) {
                continue;
            }
        } else if since.is_some() || filter.is_some() {
            continue;
        }
        entries.push(LastRow {
            account: account.name.clone(),
            login_at,
            line: record.line,
            host: record.host,
        });
    }

    entries.sort_by(|left, right| {
        right
            .login_at
            .cmp(&left.login_at)
            .then_with(|| left.account.cmp(&right.account))
    });
    let total_entries = entries.len();
    let never_total = entries
        .iter()
        .filter(|entry| entry.login_at.is_none())
        .count();
    let limit = request.limit;
    let rows: Vec<Row> = entries
        .into_iter()
        .take(limit)
        .map(|entry| {
            let (value, note) = match entry.login_at {
                Some(time) => {
                    let host = if entry.host.is_empty() {
                        "-"
                    } else {
                        entry.host.as_str()
                    };
                    let line = if entry.line.is_empty() {
                        "-"
                    } else {
                        entry.line.as_str()
                    };
                    (format_unix(time), format!("from {host} · tty {line}"))
                }
                None => ("never".to_string(), "从未登录".to_string()),
            };
            let mut row = Row::new(entry.account, value, note);
            row = row.stamped(lastlog_stamp.clone());
            row
        })
        .collect();
    let omitted = total_entries.saturating_sub(rows.len());

    let mut detail = format!(
        "可登录账号 {total_accounts} 个；匹配 {} 个（其中从未登录 {never_total} 个）{}",
        total_entries,
        filter_limit_note(request)
    );
    if omitted > 0 {
        detail.push_str(&format!("；另有 {omitted} 个账号未列出"));
    }
    let coverage = Coverage::new(total_accounts, 0, skipped_accounts + read_skipped);
    let mut finding = Finding::new(
        "logins.last",
        Status::Ok,
        format!("{} 个可登录账号的最后登录", total_entries),
        detail,
    )
    .rows(rows)
    .coverage(coverage)
    .limit("只覆盖 /etc/passwd 中的本地可登录账号；LDAP/SSSD/NIS 账号不在其中")
    .limit("lastlog 的 ll_time 是 32 位秒数；ll_host 可能是主机名而不是 IP")
    .limit("从未登录的账号在 lastlog 稀疏文件里没有记录（值记作 never）");
    if skipped_accounts + read_skipped > 0 {
        finding = finding.limit(format!(
            "{} 个账号超出上限或未能读取，未纳入本节",
            skipped_accounts + read_skipped
        ));
    }
    finding
}

// ---------------------------------------------------------------------------
// /var/run/utmp（当前会话）
// ---------------------------------------------------------------------------

fn tty_device_path(line: &str) -> Option<PathBuf> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('/') {
        return None;
    }
    let relative = Path::new(line);
    let mut path = PathBuf::from("/dev");
    for component in relative.components() {
        match component {
            std::path::Component::Normal(part) => path.push(part),
            _ => return None,
        }
    }
    (path != Path::new("/dev")).then_some(path)
}

fn idle_seconds(line: &str) -> Option<u64> {
    let path = tty_device_path(line)?;
    let metadata = fs::metadata(path).ok()?;
    let modified = metadata.modified().ok();
    let accessed = metadata.accessed().ok();
    let latest = match (modified, accessed) {
        (Some(left), Some(right)) => Some(left.max(right)),
        (Some(time), None) | (None, Some(time)) => Some(time),
        (None, None) => None,
    }?;
    SystemTime::now()
        .duration_since(latest)
        .ok()
        .map(|duration| duration.as_secs())
}

fn format_idle(seconds: u64) -> String {
    if seconds < 60 {
        format!("{seconds}s")
    } else if seconds < 3600 {
        format!("{}m", seconds / 60)
    } else if seconds < 86_400 {
        format!("{}h{}m", seconds / 3600, (seconds % 3600) / 60)
    } else {
        format!("{}d{}h", seconds / 86_400, (seconds % 86_400) / 3600)
    }
}

fn sessions_finding(
    source: Option<&FileRecords>,
    tally: &Tally,
    request: &InvestigateRequest,
    filter: Option<&SourceFilter>,
    since: Option<i64>,
) -> Finding {
    let Some(source) = source else {
        let detail = if tally.denied > 0 {
            "读取 /var/run/utmp 失败（权限不足）"
        } else {
            "读取 /var/run/utmp 失败（文件不存在或不可读）"
        };
        return Finding::new(
            "logins.sessions",
            Status::Unknown,
            "当前会话无法判定",
            detail,
        )
        .coverage(tally.coverage())
        .limit("只解析 /var/run/utmp 快照；短于一次读取的会话不会出现");
    };

    let mut sessions: Vec<&UtmpRecord> = source
        .records
        .iter()
        .filter(|record| record.kind == UT_TYPE_USER_PROCESS)
        .filter(|record| apply_filters(record.time, record.ip, since, filter))
        .collect();
    sessions.sort_by(|left, right| right.time.cmp(&left.time));

    let total = sessions.len();
    let limit = request.limit;
    let mut rows = Vec::new();
    for session in sessions.iter().take(limit) {
        let user = if session.user.is_empty() {
            "(unknown)".to_string()
        } else {
            session.user.clone()
        };
        let line = if session.line.is_empty() {
            "-"
        } else {
            session.line.as_str()
        };
        let idle = idle_seconds(line)
            .map(|seconds| format_idle(seconds))
            .unwrap_or_else(|| "unknown".to_string());
        let note = format!(
            "from {} · tty {line} · idle {idle} · pid {}",
            source_display(session.ip, &session.host),
            session.pid
        );
        let mut row = Row::new(user, format_unix(session.time), note);
        if let Some(stamp) = source.stamp.clone() {
            row = row.stamped(stamp);
        }
        rows.push(row);
    }
    let omitted = total.saturating_sub(rows.len());

    let mut detail = format!(
        "当前会话 {total} 个{}；展示 {} 个",
        filter_limit_note(request),
        rows.len()
    );
    if omitted > 0 {
        detail.push_str(&format!("；另有 {omitted} 个未列出"));
    }
    let mut finding = Finding::new(
        "logins.sessions",
        Status::Ok,
        format!("当前 {total} 个会话"),
        detail,
    )
    .rows(rows)
    .coverage(tally.coverage())
    .limit("只解析 /var/run/utmp 快照，不执行 who；空闲时长取自终端设备（/dev/<line>）的访问时间，取不到时为 unknown")
    .limit("只覆盖 agent 所在 netns；容器里的会话不在其中");
    if source.truncated {
        finding = finding.limit("utmp 超过 8 MiB：只读取首条与最近部分");
    }
    finding
}

// ---------------------------------------------------------------------------
// logins.integrity：wtmp 被清空 / 最早记录晚于本次开机
// ---------------------------------------------------------------------------

fn integrity_finding(sources: &[FileRecords], tally: &Tally) -> Finding {
    let current = sources.iter().find(|source| source.path == Path::new(WTMP));
    let Some(current) = current else {
        return Finding::new(
            "logins.integrity",
            Status::Unknown,
            "当前 wtmp 无法判定完整性",
            if sources.is_empty() {
                "没有可读的 /var/log/wtmp（文件不存在或权限不足）"
            } else {
                "找不到可读的当前 /var/log/wtmp（只读到了轮转文件）"
            },
        )
        .coverage(tally.coverage())
        .limit("完整性只比较 wtmp 文件大小与最早记录时间，不做哈希基线");
    };
    if current.len == 0 {
        return Finding::new(
            "logins.integrity",
            Status::Warn,
            "/var/log/wtmp 存在但为空",
            "wtmp 大小为 0：登录历史可能被清空，或本机从未写入过登录记录",
        )
        .hint("清空 wtmp 是常见的痕迹清理动作：结合告警时间线与其他日志核对")
        .coverage(tally.coverage())
        .limit("完整性只比较 wtmp 文件大小与最早记录时间，不做哈希基线");
    }
    if current.len % UTMP_RECORD_SIZE as u64 != 0 {
        return Finding::new(
            "logins.integrity",
            Status::Warn,
            "wtmp 末尾有残缺记录",
            format!(
                "wtmp 大小 {} 字节不是 {} 字节记录的整数倍（余 {} 字节）：文件可能被截断",
                current.len,
                UTMP_RECORD_SIZE,
                current.len % UTMP_RECORD_SIZE as u64
            ),
        )
        .hint("文件被截断本身是信号：核对是否有异常截断或痕迹清理")
        .coverage(tally.coverage())
        .limit("完整性只比较 wtmp 文件大小与最早记录时间，不做哈希基线");
    }

    let earliest = sources
        .iter()
        .flat_map(|source| source.records.iter())
        .map(|record| record.time)
        .filter(|time| *time > 0)
        .min();
    let boot_time = i64::try_from(sysinfo::System::boot_time()).ok();
    if let (Some(earliest), Some(boot_time)) = (earliest, boot_time)
        && boot_time > 0
        && earliest > boot_time.saturating_add(BOOT_TOLERANCE_SECS)
    {
        let detail = format!(
            "最早的登录记录 {}（unix {earliest}）晚于本次系统启动时间 {}（unix {boot_time}）：本次开机前或开机初期的记录缺失，wtmp 可能被清空或轮转过度",
            format_unix(earliest),
            format_unix(boot_time)
        );
        return Finding::new(
            "logins.integrity",
            Status::Warn,
            "最早登录记录晚于系统启动时间",
            detail,
        )
        .hint("wtmp 记录被截断/清空本身是信号：核对是否有轮转异常或痕迹清理")
        .coverage(tally.coverage())
        .limit("完整性只比较 wtmp 文件大小与最早记录时间，不做哈希基线")
        .limit("与系统启动时间比较时留了 60 秒容差（boot_time 记录与内核 btime 可能有几秒偏差）");
    }

    let detail = match earliest {
        Some(earliest) => match boot_time {
            Some(boot_time) if boot_time > 0 => format!(
                "最早记录 {}；本次系统启动于 {}",
                format_unix(earliest),
                format_unix(boot_time)
            ),
            _ => format!("最早记录 {}；系统启动时间不可读", format_unix(earliest)),
        },
        None => "wtmp 存在但没有任何带时间戳的记录".to_string(),
    };
    Finding::new("logins.integrity", Status::Ok, "登录记录时间线完整", detail)
        .coverage(tally.coverage())
        .limit("完整性只比较 wtmp 文件大小与最早记录时间，不做哈希基线")
        .limit("与系统启动时间比较时留了 60 秒容差（boot_time 记录与内核 btime 可能有几秒偏差）")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;
    use std::time::{Duration, UNIX_EPOCH};

    const BASE_TIME: i64 = 1_800_000_000;

    fn record(kind: i16, user: &str, line: &str, pid: i32, host: &str, time: i64) -> UtmpRecord {
        UtmpRecord {
            kind,
            pid,
            line: line.to_string(),
            user: user.to_string(),
            host: host.to_string(),
            ip: host.parse::<IpAddr>().ok(),
            time,
        }
    }

    fn source_with(records: Vec<UtmpRecord>) -> FileRecords {
        FileRecords {
            path: PathBuf::from(WTMP),
            stamp: None,
            len: (records.len() * UTMP_RECORD_SIZE) as u64,
            truncated: false,
            records,
        }
    }

    fn request(limit: usize) -> InvestigateRequest {
        InvestigateRequest {
            topic: crate::investigate::TOPIC_LOGINS.to_string(),
            limit,
            ..InvestigateRequest::default()
        }
    }

    #[test]
    fn utmp_record_offsets_round_trip() {
        let mut raw = [0u8; UTMP_RECORD_SIZE];
        raw[0..2].copy_from_slice(&UT_TYPE_USER_PROCESS.to_le_bytes());
        raw[4..8].copy_from_slice(&4321i32.to_le_bytes());
        raw[8..13].copy_from_slice(b"pts/0");
        raw[44..49].copy_from_slice(b"alice");
        raw[76..84].copy_from_slice(b"10.0.0.7");
        raw[340..344].copy_from_slice(&1_800_000_000i32.to_le_bytes());
        let parsed = parse_utmp_record(&raw).expect("record");
        assert_eq!(parsed.kind, UT_TYPE_USER_PROCESS);
        assert_eq!(parsed.pid, 4321);
        assert_eq!(parsed.line, "pts/0");
        assert_eq!(parsed.user, "alice");
        assert_eq!(parsed.host, "10.0.0.7");
        assert_eq!(parsed.ip, Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 7))));
        assert_eq!(parsed.time, 1_800_000_000);
    }

    #[test]
    fn ut_addr_v6_falls_back_to_ipv4_and_ipv6() {
        let mut ipv4 = [0u8; 16];
        ipv4[0..4].copy_from_slice(&[192, 0, 2, 10]);
        assert_eq!(
            ip_from_ut_addr_v6(&ipv4),
            Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)))
        );
        let ipv6 = Ipv6Addr::from_str("2001:db8::1").expect("v6");
        assert_eq!(ip_from_ut_addr_v6(&ipv6.octets()), Some(IpAddr::V6(ipv6)));
        assert_eq!(ip_from_ut_addr_v6(&[0u8; 16]), None);
    }

    #[test]
    fn source_filter_accepts_ips_and_cidr_and_rejects_junk() {
        let exact = SourceFilter::parse("10.0.0.5").expect("ip");
        assert!(exact.matches("10.0.0.5".parse().expect("ip")));
        assert!(!exact.matches("10.0.0.6".parse().expect("ip")));

        let cidr = SourceFilter::parse("10.0.0.0/24").expect("cidr");
        assert!(cidr.matches("10.0.0.1".parse().expect("ip")));
        assert!(cidr.matches("10.0.0.255".parse().expect("ip")));
        assert!(!cidr.matches("10.0.1.1".parse().expect("ip")));

        let v6 = SourceFilter::parse("2001:db8::/32").expect("v6 cidr");
        assert!(v6.matches("2001:db8::1".parse().expect("v6")));
        assert!(!v6.matches("2001:db9::1".parse().expect("v6")));
        // IPv4-mapped IPv6 与 IPv4 视为同一地址。
        assert!(exact.matches("::ffff:10.0.0.5".parse().expect("mapped")));

        for bad in [
            "",
            "not-an-ip",
            "10.0.0.0/33",
            "10.0.0.0/abc",
            "10.0.0.0/-1",
            "2001:db8::/129",
        ] {
            assert!(SourceFilter::parse(bad).is_err(), "should reject `{bad}`");
        }
    }

    #[test]
    fn pairing_marks_logout_and_still_logged_in() {
        let sources = vec![source_with(vec![
            record(
                UT_TYPE_USER_PROCESS,
                "alice",
                "pts/0",
                100,
                "10.0.0.5",
                BASE_TIME,
            ),
            record(
                UT_TYPE_USER_PROCESS,
                "bob",
                "pts/1",
                101,
                "10.0.0.6",
                BASE_TIME + 10,
            ),
            record(UT_TYPE_DEAD_PROCESS, "", "pts/0", 100, "", BASE_TIME + 20),
        ])];
        let events = pair_logins(&sources);
        assert_eq!(events.len(), 2);
        let alice = events
            .iter()
            .find(|event| event.user == "alice")
            .expect("alice");
        assert_eq!(alice.logout_at, Some(BASE_TIME + 20));
        let bob = events
            .iter()
            .find(|event| event.user == "bob")
            .expect("bob");
        assert_eq!(bob.logout_at, None);
    }

    #[test]
    fn pairing_closes_sessions_at_boot_time() {
        let sources = vec![source_with(vec![
            record(
                UT_TYPE_USER_PROCESS,
                "alice",
                "pts/0",
                100,
                "10.0.0.5",
                BASE_TIME,
            ),
            record(UT_TYPE_BOOT_TIME, "", "~", 0, "", BASE_TIME + 100),
        ])];
        let events = pair_logins(&sources);
        assert_eq!(events[0].logout_at, Some(BASE_TIME + 100));
    }

    #[test]
    fn recent_finding_lists_newest_first_and_says_still_logged_in() {
        let sources = vec![source_with(vec![
            record(
                UT_TYPE_USER_PROCESS,
                "alice",
                "pts/0",
                100,
                "10.0.0.5",
                BASE_TIME,
            ),
            record(
                UT_TYPE_USER_PROCESS,
                "bob",
                "pts/1",
                101,
                "10.0.0.6",
                BASE_TIME + 30,
            ),
            record(UT_TYPE_DEAD_PROCESS, "", "pts/0", 100, "", BASE_TIME + 40),
        ])];
        let tally = Tally {
            checked: 1,
            denied: 0,
            skipped: 0,
        };
        let finding = recent_finding(&sources, &tally, &request(50), None, None);
        assert_eq!(finding.id, "logins.recent");
        assert_eq!(finding.rows.len(), 2);
        assert_eq!(finding.rows[0].label, "bob");
        assert!(finding.rows[0].note.contains("still logged in"));
        assert_eq!(finding.rows[1].label, "alice");
        assert!(finding.rows[1].note.contains("logout"));
        assert!(finding.rows[0].note.contains("10.0.0.6"));
    }

    #[test]
    fn recent_finding_applies_since_limit_and_source_cidr() {
        let sources = vec![source_with(vec![
            record(
                UT_TYPE_USER_PROCESS,
                "old",
                "pts/0",
                1,
                "10.0.0.5",
                BASE_TIME,
            ),
            record(
                UT_TYPE_USER_PROCESS,
                "new",
                "pts/1",
                2,
                "10.0.1.9",
                BASE_TIME + 100,
            ),
        ])];
        let tally = Tally {
            checked: 1,
            denied: 0,
            skipped: 0,
        };

        let mut req = request(1);
        let finding = recent_finding(&sources, &tally, &req, None, None);
        assert_eq!(finding.rows.len(), 1);
        assert_eq!(finding.rows[0].label, "new");

        req.since = Some((BASE_TIME + 50) as u64);
        let finding = recent_finding(&sources, &tally, &req, None, parse_since(&req));
        assert_eq!(finding.rows.len(), 1);
        assert_eq!(finding.rows[0].label, "new");

        let mut req2 = request(50);
        req2.source = Some("10.0.1.0/24".to_string());
        let filter = effective_filter(&req2).expect("filter").expect("some");
        let finding = recent_finding(&sources, &tally, &req2, Some(&filter), None);
        assert_eq!(finding.rows.len(), 1);
        assert_eq!(finding.rows[0].label, "new");
    }

    #[test]
    fn failed_finding_aggregates_by_source_with_count_first_last_and_users() {
        let source = source_with(vec![
            record(
                UT_TYPE_LOGIN_PROCESS,
                "root",
                "ssh",
                1,
                "10.0.0.9",
                BASE_TIME,
            ),
            record(
                UT_TYPE_LOGIN_PROCESS,
                "admin",
                "ssh",
                2,
                "10.0.0.9",
                BASE_TIME + 5,
            ),
            record(
                UT_TYPE_USER_PROCESS,
                "root",
                "ssh",
                3,
                "10.0.0.9",
                BASE_TIME + 10,
            ),
            record(
                UT_TYPE_LOGIN_PROCESS,
                "bob",
                "ssh",
                4,
                "10.0.0.8",
                BASE_TIME + 7,
            ),
        ]);
        let tally = Tally {
            checked: 1,
            denied: 0,
            skipped: 0,
        };
        let finding = failed_finding(Some(&source), &tally, &request(50), None, None);
        assert_eq!(finding.id, "logins.failed");
        assert_eq!(finding.status, Status::Warn);
        assert_eq!(finding.rows.len(), 2);
        let top = &finding.rows[0];
        assert_eq!(top.label, "10.0.0.9");
        assert_eq!(top.value, "3 次");
        assert!(top.note.contains("admin, root"));
        assert!(top.note.contains("首次"));
        assert!(top.note.contains("末次"));
    }

    #[test]
    fn failed_finding_is_unknown_when_btmp_is_denied() {
        let tally = Tally {
            checked: 1,
            denied: 1,
            skipped: 0,
        };
        let finding = failed_finding(None, &tally, &request(50), None, None);
        assert_eq!(finding.id, "logins.failed");
        assert_eq!(finding.status, Status::Unknown);
        assert!(finding.detail.contains("root"), "{}", finding.detail);
        assert_eq!(finding.coverage.denied, 1);

        let missing = Tally {
            checked: 1,
            denied: 0,
            skipped: 1,
        };
        let finding = failed_finding(None, &missing, &request(50), None, None);
        assert_eq!(finding.status, Status::Unknown);
        assert!(finding.detail.contains("不存在"), "{}", finding.detail);
    }

    #[test]
    fn sessions_finding_empty_utmp_is_ok_with_zero_rows() {
        let source = source_with(vec![]);
        let tally = Tally {
            checked: 1,
            denied: 0,
            skipped: 0,
        };
        let finding = sessions_finding(Some(&source), &tally, &request(50), None, None);
        assert_eq!(finding.status, Status::Ok);
        assert!(finding.rows.is_empty());
        assert!(finding.title.contains("0"), "{}", finding.title);
    }

    #[test]
    fn lastlog_record_offsets_round_trip() {
        let mut raw = [0u8; LASTLOG_RECORD_SIZE as usize];
        raw[0..4].copy_from_slice(&1_800_000_000i32.to_le_bytes());
        raw[4..9].copy_from_slice(b"pts/2");
        raw[36..47].copy_from_slice(b"203.0.113.7");
        let parsed = parse_lastlog_record(&raw).expect("record");
        assert_eq!(parsed.time, 1_800_000_000);
        assert_eq!(parsed.line, "pts/2");
        assert_eq!(parsed.host, "203.0.113.7");
    }

    #[test]
    fn passwd_filter_only_keeps_login_shells() {
        let accounts = parse_passwd_accounts(
            "root:x:0:0:root:/root:/bin/bash\n\
             daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n\
             deploy:x:1000:1000::/home/deploy:/bin/sh\n",
        );
        assert_eq!(accounts.len(), 2);
        assert!(accounts.iter().any(|account| account.name == "root"));
        assert!(accounts.iter().any(|account| account.name == "deploy"));
        assert!(!accounts.iter().any(|account| account.name == "daemon"));
    }

    #[test]
    fn integrity_warns_on_an_empty_wtmp() {
        let sources = vec![FileRecords {
            path: PathBuf::from(WTMP),
            stamp: None,
            len: 0,
            truncated: false,
            records: Vec::new(),
        }];
        let tally = Tally {
            checked: 2,
            denied: 0,
            skipped: 1,
        };
        let finding = integrity_finding(&sources, &tally);
        assert_eq!(finding.id, "logins.integrity");
        assert_eq!(finding.status, Status::Warn);
        assert!(finding.title.contains("为空"), "{}", finding.title);
    }

    #[test]
    fn integrity_warns_when_earliest_record_is_after_boot_time() {
        let now = std::time::SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_secs() as i64;
        let boot = sysinfo::System::boot_time() as i64;
        let latest = now.max(boot + 3600);
        let sources = vec![source_with(vec![record(
            UT_TYPE_USER_PROCESS,
            "alice",
            "pts/0",
            1,
            "10.0.0.5",
            latest,
        )])];
        let tally = Tally {
            checked: 1,
            denied: 0,
            skipped: 0,
        };
        let finding = integrity_finding(&sources, &tally);
        assert_eq!(finding.status, Status::Warn, "{}", finding.detail);
        assert!(finding.title.contains("晚于"), "{}", finding.title);
    }

    #[test]
    fn sessions_finding_lists_source_idle_and_pid() {
        let source = source_with(vec![
            record(
                UT_TYPE_USER_PROCESS,
                "alice",
                "pts/0",
                4321,
                "203.0.113.7",
                BASE_TIME,
            ),
            record(UT_TYPE_DEAD_PROCESS, "", "pts/0", 4321, "", BASE_TIME + 10),
        ]);
        let tally = Tally {
            checked: 1,
            denied: 0,
            skipped: 0,
        };
        let finding = sessions_finding(Some(&source), &tally, &request(50), None, None);
        assert_eq!(finding.id, "logins.sessions");
        assert_eq!(finding.rows.len(), 1);
        assert_eq!(finding.rows[0].label, "alice");
        assert!(finding.rows[0].note.contains("203.0.113.7"));
        assert!(
            finding.rows[0].note.contains("pid 4321"),
            "{}",
            finding.rows[0].note
        );
        assert!(
            finding.rows[0].note.contains("idle"),
            "{}",
            finding.rows[0].note
        );
    }

    #[test]
    fn idle_duration_formats_compactly() {
        assert_eq!(format_idle(12), "12s");
        assert_eq!(format_idle(125), "2m");
        assert_eq!(format_idle(3720), "1h2m");
        assert_eq!(format_idle(90_000), "1d1h");
    }

    #[test]
    fn source_filter_normalizes_ipv4_mapped_cidr_prefix() {
        let mapped = SourceFilter::parse("::ffff:10.0.0.0/120").expect("mapped cidr");
        assert!(mapped.matches("10.0.0.42".parse().expect("ip")));
        assert!(!mapped.matches("10.0.1.1".parse().expect("ip")));
        // /0 与 /32 边界也要正确。
        let all = SourceFilter::parse("0.0.0.0/0").expect("all");
        assert!(all.matches("203.0.113.1".parse().expect("ip")));
        let single = SourceFilter::parse("203.0.113.1/32").expect("single");
        assert!(single.matches("203.0.113.1".parse().expect("ip")));
        assert!(!single.matches("203.0.113.2".parse().expect("ip")));
        let all_v6 = SourceFilter::parse("::/0").expect("all v6");
        assert!(all_v6.matches("2001:db8::1".parse().expect("v6")));

        // 前缀 < 96 的 mapped IPv6 过滤器保持 IPv6 语义，不被压成 IPv4 /32。
        let mapped_wide = SourceFilter::parse("::ffff:0:0/80").expect("mapped wide");
        assert!(mapped_wide.matches("::ffff:1.2.3.4".parse().expect("mapped")));
        assert!(mapped_wide.matches("::fffe:1.2.3.4".parse().expect("v6")));
    }

    fn encode_record(
        kind: i16,
        pid: i32,
        user: &str,
        line: &str,
        host: &str,
        time: i32,
    ) -> [u8; UTMP_RECORD_SIZE] {
        let mut raw = [0u8; UTMP_RECORD_SIZE];
        raw[0..2].copy_from_slice(&kind.to_le_bytes());
        raw[4..8].copy_from_slice(&pid.to_le_bytes());
        raw[8..8 + line.len()].copy_from_slice(line.as_bytes());
        raw[44..44 + user.len()].copy_from_slice(user.as_bytes());
        raw[76..76 + host.len()].copy_from_slice(host.as_bytes());
        raw[340..344].copy_from_slice(&time.to_le_bytes());
        raw
    }

    #[test]
    fn parse_utmp_records_ignores_short_and_trailing_partial_bytes() {
        assert!(parse_utmp_record(&[0u8; UTMP_RECORD_SIZE - 1]).is_none());
        let mut bytes = encode_record(
            UT_TYPE_USER_PROCESS,
            1,
            "alice",
            "pts/0",
            "10.0.0.5",
            1_800_000_000,
        )
        .to_vec();
        bytes.extend_from_slice(&[0u8; 17]);
        let records = parse_utmp_records(&bytes);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].user, "alice");
    }

    #[test]
    fn c_string_handles_full_buffers_and_strips_control_characters() {
        assert_eq!(c_string(&[b'\x1b', b'a', b'b', 0, b'x']), "ab");
        assert_eq!(c_string(b"abcdef"), "abcdef");
        assert_eq!(c_string(b"a\x00b"), "a");
    }

    #[test]
    fn parse_utmp_record_prefers_host_ip_and_falls_back_to_addr_v6() {
        let mut raw = encode_record(
            UT_TYPE_USER_PROCESS,
            1,
            "alice",
            "pts/0",
            "host.example",
            1_800_000_000,
        );
        raw[348..352].copy_from_slice(&[10, 1, 2, 3]);
        let parsed = parse_utmp_record(&raw).expect("record");
        assert_eq!(parsed.host, "host.example");
        assert_eq!(parsed.ip, Some(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))));

        let mut raw = encode_record(
            UT_TYPE_USER_PROCESS,
            1,
            "alice",
            "pts/0",
            "2001:db8::9",
            1_800_000_000,
        );
        raw[348..352].copy_from_slice(&[10, 1, 2, 3]);
        let parsed = parse_utmp_record(&raw).expect("record");
        assert_eq!(
            parsed.ip,
            Some("2001:db8::9".parse::<IpAddr>().expect("v6"))
        );
    }

    #[test]
    fn pairing_prefers_pid_then_line_and_ignores_empty_line_dead_records() {
        let sources = vec![source_with(vec![
            record(
                UT_TYPE_USER_PROCESS,
                "alice",
                "pts/0",
                10,
                "10.0.0.5",
                BASE_TIME,
            ),
            record(
                UT_TYPE_USER_PROCESS,
                "bob",
                "pts/0",
                20,
                "10.0.0.6",
                BASE_TIME + 10,
            ),
            record(UT_TYPE_DEAD_PROCESS, "", "pts/0", 20, "", BASE_TIME + 20),
            record(UT_TYPE_DEAD_PROCESS, "", "", 10, "", BASE_TIME + 30),
            record(UT_TYPE_DEAD_PROCESS, "", "pts/0", 99, "", BASE_TIME + 40),
        ])];
        let events = pair_logins(&sources);
        let bob = events
            .iter()
            .find(|event| event.user == "bob")
            .expect("bob");
        assert_eq!(bob.logout_at, Some(BASE_TIME + 20));
        let alice = events
            .iter()
            .find(|event| event.user == "alice")
            .expect("alice");
        assert_eq!(alice.logout_at, Some(BASE_TIME + 30));
    }

    #[test]
    fn recent_finding_reads_rotated_wtmp_and_applies_source_filter() {
        let old = FileRecords {
            path: PathBuf::from(WTMP_ROTATED),
            stamp: None,
            len: (UTMP_RECORD_SIZE) as u64,
            truncated: false,
            records: vec![record(
                UT_TYPE_USER_PROCESS,
                "olduser",
                "pts/0",
                1,
                "10.0.0.1",
                BASE_TIME,
            )],
        };
        let current = FileRecords {
            path: PathBuf::from(WTMP),
            stamp: None,
            len: (UTMP_RECORD_SIZE * 2) as u64,
            truncated: false,
            records: vec![
                record(
                    UT_TYPE_USER_PROCESS,
                    "newuser",
                    "pts/1",
                    2,
                    "10.0.1.5",
                    BASE_TIME + 100,
                ),
                record(UT_TYPE_DEAD_PROCESS, "", "pts/1", 2, "", BASE_TIME + 110),
            ],
        };
        let tally = Tally {
            checked: 2,
            denied: 0,
            skipped: 0,
        };
        let finding = recent_finding(
            &[old, current],
            &tally,
            &request(50),
            Some(&SourceFilter::parse("10.0.1.0/24").expect("filter")),
            None,
        );
        assert_eq!(finding.rows.len(), 1);
        assert_eq!(finding.rows[0].label, "newuser");
        assert!(finding.rows[0].note.contains("logout"));
    }

    #[test]
    fn recent_finding_is_unknown_when_wtmp_is_denied() {
        let tally = Tally {
            checked: 1,
            denied: 1,
            skipped: 0,
        };
        let finding = recent_finding(&[], &tally, &request(50), None, None);
        assert_eq!(finding.id, "logins.recent");
        assert_eq!(finding.status, Status::Unknown);
        assert!(finding.detail.contains("权限"), "{}", finding.detail);
        assert_eq!(finding.coverage.denied, 1);
    }

    #[test]
    fn failed_finding_applies_filters_limit_and_empty_is_ok() {
        let source = source_with(vec![
            record(
                UT_TYPE_LOGIN_PROCESS,
                "root",
                "ssh",
                1,
                "10.0.0.9",
                BASE_TIME,
            ),
            record(
                UT_TYPE_LOGIN_PROCESS,
                "root",
                "ssh",
                2,
                "10.0.0.9",
                BASE_TIME + 5,
            ),
            record(
                UT_TYPE_LOGIN_PROCESS,
                "admin",
                "ssh",
                3,
                "10.0.1.9",
                BASE_TIME + 10,
            ),
        ]);
        let tally = Tally {
            checked: 1,
            denied: 0,
            skipped: 0,
        };
        let mut req = request(1);
        let filter = SourceFilter::parse("10.0.0.0/24").expect("filter");
        let finding = failed_finding(Some(&source), &tally, &req, Some(&filter), None);
        assert_eq!(finding.rows.len(), 1);
        assert_eq!(finding.rows[0].label, "10.0.0.9");
        assert_eq!(finding.rows[0].value, "1 次");

        req.since = Some((BASE_TIME + 8) as u64);
        let finding = failed_finding(Some(&source), &tally, &req, None, parse_since(&req));
        assert_eq!(finding.rows.len(), 1);
        assert_eq!(finding.rows[0].label, "10.0.1.9");

        let empty = source_with(vec![]);
        let finding = failed_finding(Some(&empty), &tally, &request(50), None, None);
        assert_eq!(finding.status, Status::Ok);
        assert!(finding.rows.is_empty());
    }

    #[test]
    fn sessions_finding_unknown_filters_and_limit() {
        let denied = Tally {
            checked: 1,
            denied: 1,
            skipped: 0,
        };
        let finding = sessions_finding(None, &denied, &request(50), None, None);
        assert_eq!(finding.status, Status::Unknown);
        assert!(finding.detail.contains("权限"), "{}", finding.detail);

        let source = source_with(vec![
            record(
                UT_TYPE_USER_PROCESS,
                "alice",
                "pts/0",
                10,
                "10.0.0.5",
                BASE_TIME,
            ),
            record(
                UT_TYPE_USER_PROCESS,
                "bob",
                "pts/1",
                20,
                "10.0.1.6",
                BASE_TIME + 10,
            ),
            record(UT_TYPE_DEAD_PROCESS, "", "pts/0", 10, "", BASE_TIME + 20),
        ]);
        let tally = Tally {
            checked: 1,
            denied: 0,
            skipped: 0,
        };
        let finding = sessions_finding(Some(&source), &tally, &request(1), None, None);
        assert_eq!(finding.rows.len(), 1);
        assert_eq!(finding.rows[0].label, "bob");
        let filter = SourceFilter::parse("10.0.0.0/24").expect("filter");
        let finding = sessions_finding(Some(&source), &tally, &request(50), Some(&filter), None);
        assert_eq!(finding.rows.len(), 1);
        assert_eq!(finding.rows[0].label, "alice");
    }

    #[test]
    fn tty_device_path_is_built_safely() {
        assert_eq!(tty_device_path("pts/0"), Some(PathBuf::from("/dev/pts/0")));
        assert_eq!(tty_device_path("tty1"), Some(PathBuf::from("/dev/tty1")));
        assert_eq!(tty_device_path(""), None);
        assert_eq!(tty_device_path("/etc/passwd"), None);
        assert_eq!(tty_device_path("../etc/passwd"), None);
    }

    #[test]
    fn lastlog_reader_uses_uid_offset_and_missing_uid_is_never() {
        let path = std::env::temp_dir().join(format!("wist-lastlog-test-{}", std::process::id()));
        let mut data = vec![0u8; (LASTLOG_RECORD_SIZE * 3) as usize];
        let record = &mut data[LASTLOG_RECORD_SIZE as usize..LASTLOG_RECORD_SIZE as usize * 2];
        record[0..4].copy_from_slice(&1_800_000_000i32.to_le_bytes());
        record[4..9].copy_from_slice(b"pts/0");
        record[36..47].copy_from_slice(b"203.0.113.5");
        fs::write(&path, &data).expect("write lastlog");
        let mut file = File::open(&path).expect("open");
        let len = fs::metadata(&path).expect("meta").len();
        let uid_one = read_lastlog_record(&mut file, len, 1)
            .expect("read")
            .expect("some");
        assert_eq!(uid_one.time, 1_800_000_000);
        assert_eq!(uid_one.line, "pts/0");
        assert_eq!(uid_one.host, "203.0.113.5");
        let uid_zero = read_lastlog_record(&mut file, len, 0)
            .expect("read")
            .expect("record");
        assert_eq!(uid_zero.time, 0);
        assert!(
            read_lastlog_record(&mut file, len, 10)
                .expect("read")
                .is_none()
        );
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn read_utmp_file_handles_empty_and_truncated_large_files() {
        let dir = std::env::temp_dir().join(format!("wist-utmp-test-{}", std::process::id()));
        fs::create_dir_all(&dir).expect("dir");
        let empty = dir.join("empty");
        fs::write(&empty, b"").expect("write empty");
        let mut tally = Tally::default();
        let source = read_utmp_file(&empty, &mut tally).expect("empty file");
        assert!(source.records.is_empty());
        assert_eq!(source.len, 0);
        assert!(!source.truncated);

        let large = dir.join("large");
        let mut file = File::create(&large).expect("create large");
        let head = encode_record(
            UT_TYPE_USER_PROCESS,
            1,
            "head",
            "pts/0",
            "10.0.0.1",
            BASE_TIME as i32,
        );
        std::io::Write::write_all(&mut file, &head).expect("head");
        let tail_start = MAX_UTMP_BYTES + 4 * UTMP_RECORD_SIZE as u64;
        file.seek(SeekFrom::Start(tail_start)).expect("seek");
        let tail = encode_record(
            UT_TYPE_USER_PROCESS,
            2,
            "tail",
            "pts/1",
            "10.0.0.2",
            (BASE_TIME + 100) as i32,
        );
        std::io::Write::write_all(&mut file, &tail).expect("tail");
        drop(file);
        let mut tally = Tally::default();
        let source = read_utmp_file(&large, &mut tally).expect("large file");
        assert!(source.truncated);
        assert!(source.records.iter().any(|record| record.user == "head"));
        assert!(source.records.iter().any(|record| record.user == "tail"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn integrity_ok_unknown_and_partial_record_warning() {
        let tally = Tally {
            checked: 1,
            denied: 0,
            skipped: 0,
        };
        let missing = integrity_finding(&[], &tally);
        assert_eq!(missing.status, Status::Unknown);

        let rotated_only = FileRecords {
            path: PathBuf::from(WTMP_ROTATED),
            stamp: None,
            len: UTMP_RECORD_SIZE as u64,
            truncated: false,
            records: vec![record(
                UT_TYPE_USER_PROCESS,
                "alice",
                "pts/0",
                1,
                "10.0.0.5",
                BASE_TIME,
            )],
        };
        let rotated = integrity_finding(&[rotated_only], &tally);
        assert_eq!(rotated.status, Status::Unknown);
        assert!(rotated.detail.contains("轮转"), "{}", rotated.detail);

        let now = std::time::SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_secs() as i64;
        let boot = sysinfo::System::boot_time() as i64;
        let earliest = (boot - 3600).min(now);
        let ok_source = FileRecords {
            path: PathBuf::from(WTMP),
            stamp: None,
            len: UTMP_RECORD_SIZE as u64,
            truncated: false,
            records: vec![record(
                UT_TYPE_USER_PROCESS,
                "alice",
                "pts/0",
                1,
                "10.0.0.5",
                earliest,
            )],
        };
        let ok = integrity_finding(&[ok_source], &tally);
        assert_eq!(ok.status, Status::Ok, "{}", ok.detail);

        let partial = FileRecords {
            path: PathBuf::from(WTMP),
            stamp: None,
            len: (UTMP_RECORD_SIZE as u64) + 7,
            truncated: false,
            records: vec![record(
                UT_TYPE_USER_PROCESS,
                "alice",
                "pts/0",
                1,
                "10.0.0.5",
                earliest,
            )],
        };
        let warning = integrity_finding(&[partial], &tally);
        assert_eq!(warning.status, Status::Warn);
        assert!(warning.title.contains("残缺"), "{}", warning.title);
    }

    #[test]
    fn format_unix_handles_epoch_and_negative_values() {
        assert_eq!(format_unix(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_unix(-1), "unix:-1");
    }

    #[test]
    fn unused_import_guard() {
        // `Coverage` / `Duration` 在非 Linux 构建下也要用得到。
        let _ = Coverage::new(0, 0, 0);
        let _ = Duration::from_secs(0);
    }
}

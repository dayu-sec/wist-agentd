//! 弱口令（`wist-agentd investigate weak-passwords`）：用**网关下发的弱口令字典**核对本机账号口令。
//!
//! 为什么单独一题而不是塞进 `accounts`：`accounts` 是毫秒级、无参数、只做哈希分类；
//! 弱口令核对是 CPU 密集型（`$6$` 每条候选 5000 轮）、依赖字典、有预算，而且命中结果
//! 本身比 `accounts` 更敏感（命中 ≈ 可直接登录）。
//!
//! 四条刻意的边界：
//!
//! 1. **只在本机比对**：读 `/etc/passwd` + `/etc/shadow`（root），用字典逐条算哈希对比；
//!    **不**做在线登录尝试，不读明文口令，不 exec 任何宿主二进制。
//! 2. **永不回传哈希或口令明文**：报告给账号名、判定（`weak` / `not-weak` / ...）与字典条目
//!    序号/字典 sha256；命中的候选口令只以**脱敏形式**展示（首尾字符 + 位数 + 常见弱口令排名，
//!    如 `p******d（共 8 位，常见弱口令第 2 名）`），不给明文。出口仍由 `investigate_safety` 兜底。
//! 3. **读不到 / 查不完 ≠ 安全**：非 root、算法不支持（yescrypt / bcrypt / argon2）、预算
//!    截断都必须标 `Unknown` / `unsupported_hash` / `not_checked`，绝不能写成“未命中=强”。
//! 4. **平台先只做 Linux**：`/etc/shadow` 的哈希格式与算法只在这边有共识实现。
//!
//! 三节：`weak-passwords.accounts` / `.dictionary` / `.scan`。

use std::collections::BTreeMap;
use std::path::Path;
use std::time::{Duration, Instant};

use md5::{Digest as _, Md5};
use sha2::{Sha256, Sha512};

use crate::control::weak_password_dictionary::ResolvedDictionary;
use crate::doctor::Status;
use crate::investigate::{Coverage, Finding, InvestigateRequest, Row};
use crate::investigate_accounts::{is_login_shell, parse_passwd};
use crate::investigate_probe::{Tally, truncate_rows};

/// 单个账号最多尝试的候选数（字典可能更大；靠前的更常见）。预算兜底由 `max_seconds` 管。
pub(crate) const MAX_CANDIDATES_PER_ACCOUNT: usize = 5000;

/// 题目入口：CLI 与网关命令共用。
pub(crate) fn investigate(
    request: &InvestigateRequest,
    dictionary: Result<ResolvedDictionary, String>,
) -> Result<Vec<Finding>, String> {
    if !cfg!(target_os = "linux") {
        return Err(
            "weak-passwords 调查暂只支持 Linux（需要 /etc/shadow 与 Linux 口令哈希）".into(),
        );
    }
    let mut passwd_tally = Tally::default();
    let passwd_text = passwd_tally.read(Path::new("/etc/passwd"));
    let mut shadow_tally = Tally::default();
    let shadow_text = shadow_tally.read(Path::new("/etc/shadow"));
    let coverage = Coverage::new(
        passwd_tally.checked + shadow_tally.checked,
        passwd_tally.denied + shadow_tally.denied,
        passwd_tally.skipped + shadow_tally.skipped,
    );
    Ok(evaluate(
        request,
        &dictionary,
        passwd_text.as_deref(),
        shadow_text.as_deref(),
        coverage,
    ))
}

/// 纯逻辑入口（测试直接喂 `/etc/passwd`、`/etc/shadow` 文本）。
pub(crate) fn evaluate(
    request: &InvestigateRequest,
    dictionary: &Result<ResolvedDictionary, String>,
    passwd_text: Option<&str>,
    shadow_text: Option<&str>,
    coverage: Coverage,
) -> Vec<Finding> {
    let dictionary_finding = dictionary_finding(dictionary);
    let (accounts_finding, scan_finding) =
        account_findings(request, dictionary, passwd_text, shadow_text, coverage);
    vec![dictionary_finding, accounts_finding, scan_finding]
}

fn dictionary_finding(dictionary: &Result<ResolvedDictionary, String>) -> Finding {
    match dictionary {
        Ok(dict) => {
            let short = &dict.sha256[..dict.sha256.len().min(12)];
            let mut detail = format!(
                "sha256={}; 来源={}; 条目={}；大小={} 字节",
                dict.sha256,
                dict.source,
                dict.entries.len(),
                dict.size
            );
            if let Some(note) = &dict.note {
                detail.push_str(&format!("；{note}"));
            }
            let mut rows = vec![
                Row::new("source", dict.source.clone(), ""),
                Row::new("sha256", dict.sha256.clone(), "字典内容摘要（= 版本）"),
                Row::new("entries", dict.entries.len().to_string(), "有效候选口令数"),
            ];
            if let Some(note) = &dict.note {
                rows.push(Row::new("note", "note", note.clone()));
            }
            Finding::new(
                "weak-passwords.dictionary",
                Status::Ok,
                format!("弱口令字典 {short}（{} 条）", dict.entries.len()),
                detail,
            )
            .rows(rows)
            .limit("字典只在具体账号哈希上逐条比对；字典会随独立字典库更新")
        }
        Err(reason) => Finding::new(
            "weak-passwords.dictionary",
            Status::Warn,
            "弱口令字典不可用",
            reason.clone(),
        )
        .hint("确认中心已把 wist-weak-passwords 字典制品下发到网关；本机已有缓存时会自动回退到缓存")
        .limit("没有字典时无法判定任何账号的口令强度"),
    }
}

fn account_findings(
    request: &InvestigateRequest,
    dictionary: &Result<ResolvedDictionary, String>,
    passwd_text: Option<&str>,
    shadow_text: Option<&str>,
    coverage: Coverage,
) -> (Finding, Finding) {
    let Some(passwd_text) = passwd_text else {
        return (
            Finding::new(
                "weak-passwords.accounts",
                Status::Unknown,
                "弱口令无法判定",
                "读取 /etc/passwd 失败",
            )
            .coverage(coverage)
            .limit("读不到账号列表就无法判定口令强度"),
            scan_unexecuted("读取 /etc/passwd 失败"),
        );
    };
    let Some(shadow_text) = shadow_text else {
        return (
            Finding::new(
                "weak-passwords.accounts",
                Status::Unknown,
                "弱口令无法判定",
                "读取 /etc/shadow 失败（需要 root）",
            )
            .coverage(coverage)
            .limit("以 root 重跑才能核对弱口令"),
            scan_unexecuted("读取 /etc/shadow 失败（需要 root）"),
        );
    };
    let dictionary = match dictionary {
        Ok(dict) => dict,
        Err(reason) => {
            return (
                Finding::new(
                    "weak-passwords.accounts",
                    Status::Unknown,
                    "弱口令无法判定",
                    format!("缺少弱口令字典：{reason}"),
                )
                .coverage(coverage)
                .hint("先让中心把 wist-weak-passwords 字典制品下发到网关，再重跑本调查")
                .limit("没有字典时不能把“未比对”当成“没有弱口令”"),
                scan_unexecuted("缺少弱口令字典"),
            );
        }
    };

    let passwd = parse_passwd(passwd_text);
    let shadow = parse_shadow_hashes(shadow_text);
    let mut login_accounts: Vec<_> = passwd
        .into_iter()
        .filter(|entry| is_login_shell(&entry.shell))
        .collect();
    login_accounts.sort_by(|left, right| left.name.cmp(&right.name));

    let deadline = Instant::now() + Duration::from_secs(request.max_seconds.max(1));
    let started = Instant::now();
    let mut rows: Vec<Row> = Vec::new();
    let mut weak = 0usize;
    let mut empty = 0usize;
    let mut locked = 0usize;
    let mut no_record = 0usize;
    let mut unsupported = 0usize;
    let mut not_checked = 0usize;
    let mut checked_accounts = 0usize;
    let mut candidates_checked = 0usize;
    let mut budget_exhausted = false;
    let mut unsupported_algos: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut supported_algos: BTreeMap<&'static str, usize> = BTreeMap::new();

    for entry in &login_accounts {
        let Some(hash) = shadow.get(&entry.name) else {
            no_record += 1;
            rows.push(Row::new(
                entry.name.clone(),
                "no-record",
                "本机 shadow 里没有条目（可能由 LDAP/SSSD 提供）",
            ));
            continue;
        };
        if hash.is_empty() {
            empty += 1;
            rows.push(Row::new(
                entry.name.clone(),
                "empty",
                "空口令字段且可登录（等同弱口令）",
            ));
            continue;
        }
        if hash.starts_with('!') || hash.starts_with('*') {
            locked += 1;
            rows.push(Row::new(
                entry.name.clone(),
                "locked",
                "不可口令登录（未比对）",
            ));
            continue;
        }
        let Some(parsed) = parse_hash(hash) else {
            let algo = algo_label(hash);
            unsupported += 1;
            *unsupported_algos.entry(algo).or_default() += 1;
            rows.push(Row::new(
                entry.name.clone(),
                "unsupported_hash",
                format!("不支持的哈希算法 {algo}（未比对）"),
            ));
            continue;
        };
        let algo = parsed.algo.label();
        *supported_algos.entry(algo).or_default() += 1;

        let cap = dictionary.entries.len().min(MAX_CANDIDATES_PER_ACCOUNT);
        let mut checked = 0usize;
        let mut hit: Option<usize> = None;
        let mut budget_stopped = false;
        for (index, candidate) in dictionary.entries.iter().take(cap).enumerate() {
            if index % 16 == 0 && Instant::now() >= deadline {
                budget_stopped = true;
                budget_exhausted = true;
                break;
            }
            checked += 1;
            candidates_checked += 1;
            if verify_parsed(&parsed, candidate) {
                hit = Some(index);
                break;
            }
        }
        if let Some(index) = hit {
            weak += 1;
            let candidate = dictionary
                .entries
                .get(index)
                .map(String::as_str)
                .unwrap_or_default();
            rows.push(Row::new(
                entry.name.clone(),
                "weak",
                format!(
                    "命中弱口令：{}（共 {} 位，常见弱口令第 {} 名）",
                    mask_candidate(candidate),
                    candidate.chars().count(),
                    index + 1
                ),
            ));
        } else if budget_stopped || checked < dictionary.entries.len() {
            not_checked += 1;
            rows.push(Row::new(
                entry.name.clone(),
                "not_checked",
                format!(
                    "未完成核对：已比对 {checked}/{} 条（未命中不等于强口令）",
                    dictionary.entries.len().min(MAX_CANDIDATES_PER_ACCOUNT)
                ),
            ));
        } else {
            checked_accounts += 1;
            rows.push(Row::new(
                entry.name.clone(),
                "not-weak",
                format!("已比对 {checked} 条候选（未命中）"),
            ));
        }
    }

    let elapsed_ms = started.elapsed().as_millis() as u64;
    let incomplete = unsupported + not_checked + no_record;
    let (rows, omitted) = truncate_rows(rows, request.limit);

    let mut detail = format!(
        "可登录账号 {} 个：已核对 {}、命中弱口令 {}、空口令 {}、未核对 {}（算法不支持 {} / 预算或上限 {} / 无记录 {}）、锁定 {}；共比对 {} 条候选，耗时 {} ms",
        login_accounts.len(),
        checked_accounts,
        weak,
        empty,
        incomplete,
        unsupported,
        not_checked,
        no_record,
        locked,
        candidates_checked,
        elapsed_ms
    );
    if omitted > 0 {
        let _ = std::fmt::Write::write_fmt(&mut detail, format_args!("；另有 {omitted} 条未列出"));
    }

    let (status, title) = if weak + empty > 0 {
        (
            Status::Fail,
            format!("{} 个账号命中弱口令或空口令", weak + empty),
        )
    } else if incomplete > 0 {
        (Status::Warn, format!("{incomplete} 个账号未完成弱口令核对"))
    } else {
        (
            Status::Ok,
            format!("已核对 {} 个账号，未命中弱口令字典", checked_accounts),
        )
    };
    let mut finding = Finding::new("weak-passwords.accounts", status, title, detail)
        .rows(rows)
        .coverage(coverage)
        .limit("只核对弱口令字典内的候选；字典不完整，未命中不等于强口令")
        .limit("不尝试在线登录、不读明文口令、不回传哈希");
    if unsupported > 0 {
        finding =
            finding.limit("yescrypt（$y$）/ bcrypt / argon2 哈希暂未实现比对，相关账号标为未核对");
    }
    if weak + empty > 0 {
        finding = finding.hint(
            "先改密（优先命中字典靠前的账号），并确认是否允许口令登录（sshd PasswordAuthentication）",
        );
    } else if incomplete > 0 {
        finding = finding.hint(
            "有账号未完成核对：确认哈希算法/读取权限；可调大 max_seconds 或使用更靠前的字典条目",
        );
    }

    let mut scan_rows = vec![
        Row::new(
            "budget_exhausted",
            if budget_exhausted { "true" } else { "false" },
            "是否被 max_seconds 截断",
        ),
        Row::new(
            "candidates_checked",
            candidates_checked.to_string(),
            format!("每账号上限 {MAX_CANDIDATES_PER_ACCOUNT} 条"),
        ),
        Row::new(
            "dictionary_entries",
            dictionary.entries.len().to_string(),
            "",
        ),
        Row::new("elapsed_ms", elapsed_ms.to_string(), ""),
    ];
    for (algo, count) in &supported_algos {
        scan_rows.push(Row::new(
            format!("hash:{algo}"),
            count.to_string(),
            "可登录账号的受支持哈希数",
        ));
    }
    for (algo, count) in &unsupported_algos {
        scan_rows.push(Row::new(
            format!("hash:{algo}"),
            count.to_string(),
            "未实现的哈希算法（未比对）",
        ));
    }
    let (scan_rows, scan_omitted) = truncate_rows(scan_rows, request.limit);
    let mut scan_detail = format!(
        "字典 {} 条；比对候选 {} 条；耗时 {} ms；预算 {}s；每账号上限 {} 条",
        dictionary.entries.len(),
        candidates_checked,
        elapsed_ms,
        request.max_seconds,
        MAX_CANDIDATES_PER_ACCOUNT
    );
    if scan_omitted > 0 {
        let _ = std::fmt::Write::write_fmt(
            &mut scan_detail,
            format_args!("；另有 {scan_omitted} 条未列出"),
        );
    }
    let scan_status = if budget_exhausted {
        Status::Warn
    } else {
        Status::Ok
    };
    let scan_title = if budget_exhausted {
        "比对被时长预算截断"
    } else if not_checked > 0 {
        "比对有条目上限截断"
    } else {
        "比对完成"
    };
    let mut scan_finding =
        Finding::new("weak-passwords.scan", scan_status, scan_title, scan_detail)
            .rows(scan_rows)
            .limit("比对只在本机进行，只与字典逐条比对哈希，不做在线登录尝试");
    if budget_exhausted {
        scan_finding =
            scan_finding.hint("调大 max_seconds 或使用更靠前的字典条目重新核对未完成账号");
    }
    (finding, scan_finding)
}

/// 命中候选的脱敏展示：保留首尾字符与位数（如 `p******d`），中间打码。
///
/// 给用户「看得懂、能信」的凭据，但报告不出现口令明文；长度 ≤ 3 时只保留第一个字符。
fn mask_candidate(candidate: &str) -> String {
    let chars: Vec<char> = candidate.chars().collect();
    let len = chars.len();
    match len {
        0 => String::new(),
        1 => "*".to_string(),
        2 => format!("{}*", chars[0]),
        3 => format!("{}**", chars[0]),
        _ => {
            let mut out = String::new();
            out.push(chars[0]);
            for _ in 1..len - 1 {
                out.push('*');
            }
            out.push(chars[len - 1]);
            out
        }
    }
}

fn scan_unexecuted(reason: &str) -> Finding {
    Finding::new(
        "weak-passwords.scan",
        Status::Ok,
        "未执行比对",
        format!("未比对：{reason}"),
    )
    .limit("没有执行比对时，任何账号都不能被判定为强口令")
}

/// 解析 `/etc/shadow` 的 `name:hash` 两列（跳过注释/NIS 兼容行）。
fn parse_shadow_hashes(text: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for line in text.lines() {
        let line = line.trim_end();
        if line.is_empty()
            || line.starts_with('#')
            || line.starts_with('+')
            || line.starts_with('-')
        {
            continue;
        }
        let mut fields = line.split(':');
        let (Some(name), Some(hash)) = (fields.next(), fields.next()) else {
            continue;
        };
        let name = name.trim();
        if name.is_empty() {
            continue;
        }
        out.insert(name.to_string(), hash.trim().to_string());
    }
    out
}

// ---------------------------------------------------------------------------
// 哈希算法：只实现 `$1$` / `$5$` / `$6$`（纯 Rust，musl 静态产物可用）
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HashAlgo {
    Md5,
    Sha256,
    Sha512,
}

impl HashAlgo {
    fn label(self) -> &'static str {
        match self {
            Self::Md5 => "md5crypt",
            Self::Sha256 => "sha256crypt",
            Self::Sha512 => "sha512crypt",
        }
    }
}

#[derive(Debug)]
struct ParsedHash {
    algo: HashAlgo,
    salt: String,
    /// `$5$` / `$6$` 的 `rounds=`（缺省 5000）。
    rounds: u32,
    expected: String,
}

/// 不支持 / 不认识的哈希算法名（给人看 + 报告里点名）。
fn algo_label(hash: &str) -> &'static str {
    if hash.starts_with("$y$") {
        "yescrypt"
    } else if hash.starts_with("$2a$") || hash.starts_with("$2b$") || hash.starts_with("$2y$") {
        "bcrypt"
    } else if hash.starts_with("$argon2") {
        "argon2"
    } else {
        "unknown"
    }
}

fn parse_hash(hash: &str) -> Option<ParsedHash> {
    if let Some(rest) = hash.strip_prefix("$1$") {
        let (salt, expected) = rest.split_once('$')?;
        if salt.is_empty() || expected.is_empty() {
            return None;
        }
        return Some(ParsedHash {
            algo: HashAlgo::Md5,
            salt: salt.chars().take(8).collect(),
            rounds: 0,
            expected: expected.to_string(),
        });
    }
    let (algo, rest) = if let Some(rest) = hash.strip_prefix("$5$") {
        (HashAlgo::Sha256, rest)
    } else {
        (HashAlgo::Sha512, hash.strip_prefix("$6$")?)
    };
    let mut rounds = 5000u32;
    let mut rest = rest;
    if let Some(after) = rest.strip_prefix("rounds=") {
        let (value, tail) = after.split_once('$')?;
        let parsed = value.parse::<u32>().ok()?;
        rounds = parsed.clamp(1000, 999_999_999);
        rest = tail;
    }
    let (salt, expected) = rest.split_once('$')?;
    if salt.is_empty() || expected.is_empty() {
        return None;
    }
    Some(ParsedHash {
        algo,
        salt: salt.chars().take(16).collect(),
        rounds,
        expected: expected.to_string(),
    })
}

/// 用一条候选口令对已解析的哈希做验证。
fn verify_parsed(parsed: &ParsedHash, candidate: &str) -> bool {
    let encoded = match parsed.algo {
        HashAlgo::Md5 => md5_crypt(candidate.as_bytes(), parsed.salt.as_bytes()),
        HashAlgo::Sha256 => {
            sha_crypt_256(candidate.as_bytes(), parsed.salt.as_bytes(), parsed.rounds)
        }
        HashAlgo::Sha512 => {
            sha_crypt_512(candidate.as_bytes(), parsed.salt.as_bytes(), parsed.rounds)
        }
    };
    encoded == parsed.expected
}

/// 公开给测试的验证入口：`None` = 不支持的算法。
#[cfg(test)]
pub(crate) fn verify_candidate_hash(candidate: &str, hash: &str) -> Option<bool> {
    let parsed = parse_hash(hash)?;
    Some(verify_parsed(&parsed, candidate))
}

const B64_CHARS: &[u8; 64] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

fn b64_from_24bit(out: &mut String, b2: u8, b1: u8, b0: u8, count: usize) {
    let mut word = ((b2 as u32) << 16) | ((b1 as u32) << 8) | b0 as u32;
    for _ in 0..count {
        out.push(B64_CHARS[(word & 0x3f) as usize] as char);
        word >>= 6;
    }
}

/// SHA-crypt（`$5$` / `$6$`）的通用核心；参考 glibc/OpenSSL 的 SHA-crypt 规范。
fn sha_crypt_inner(
    digest_len: usize,
    rounds: u32,
    password: &[u8],
    salt: &[u8],
    init: impl Fn() -> ShaCtx,
) -> Vec<u8> {
    // B = H(P || S || P)
    let alt = {
        let mut ctx = init();
        ctx.update(password);
        ctx.update(salt);
        ctx.update(password);
        ctx.finish()
    };
    // A 上下文：P || S || B repeated to len(P) || bit loop
    let mut a = {
        let mut ctx = init();
        ctx.update(password);
        ctx.update(salt);
        let mut remaining = password.len();
        while remaining > digest_len {
            ctx.update(&alt);
            remaining -= digest_len;
        }
        ctx.update(&alt[..remaining]);
        let mut cnt = password.len();
        while cnt > 0 {
            if cnt & 1 != 0 {
                ctx.update(&alt);
            } else {
                ctx.update(password);
            }
            cnt >>= 1;
        }
        ctx.finish()
    };
    // P sequence: H(P repeated len(P) times), repeated cyclically to len(P)
    let temp = {
        let mut ctx = init();
        for _ in 0..password.len() {
            ctx.update(password);
        }
        ctx.finish()
    };
    let mut p_bytes = Vec::with_capacity(password.len());
    while p_bytes.len() < password.len() {
        for byte in &temp {
            if p_bytes.len() < password.len() {
                p_bytes.push(*byte);
            }
        }
    }
    // S sequence: H(S repeated (16 + A[0]) times), repeated cyclically to len(S)
    let temp = {
        let mut ctx = init();
        for _ in 0..(16usize + a.first().copied().unwrap_or(0) as usize) {
            ctx.update(salt);
        }
        ctx.finish()
    };
    let mut s_bytes = Vec::with_capacity(salt.len());
    while s_bytes.len() < salt.len() {
        for byte in &temp {
            if s_bytes.len() < salt.len() {
                s_bytes.push(*byte);
            }
        }
    }
    for index in 0..rounds {
        let mut ctx = init();
        if index & 1 != 0 {
            ctx.update(&p_bytes);
        } else {
            ctx.update(&a);
        }
        if index % 3 != 0 {
            ctx.update(&s_bytes);
        }
        if index % 7 != 0 {
            ctx.update(&p_bytes);
        }
        if index & 1 != 0 {
            ctx.update(&a);
        } else {
            ctx.update(&p_bytes);
        }
        a = ctx.finish();
    }
    a
}

enum ShaCtx {
    Sha256(Sha256),
    Sha512(Sha512),
}

impl ShaCtx {
    fn update(&mut self, data: &[u8]) {
        match self {
            Self::Sha256(ctx) => ctx.update(data),
            Self::Sha512(ctx) => ctx.update(data),
        }
    }

    fn finish(self) -> Vec<u8> {
        match self {
            Self::Sha256(ctx) => ctx.finalize().to_vec(),
            Self::Sha512(ctx) => ctx.finalize().to_vec(),
        }
    }
}

fn sha_crypt_256(password: &[u8], salt: &[u8], rounds: u32) -> String {
    let digest = sha_crypt_inner(32, rounds, password, salt, || ShaCtx::Sha256(Sha256::new()));
    let mut out = String::new();
    let groups: [(usize, usize, usize); 10] = [
        (0, 10, 20),
        (21, 1, 11),
        (12, 22, 2),
        (3, 13, 23),
        (24, 4, 14),
        (15, 25, 5),
        (6, 16, 26),
        (27, 7, 17),
        (18, 28, 8),
        (9, 19, 29),
    ];
    for (a, b, c) in groups {
        b64_from_24bit(&mut out, digest[a], digest[b], digest[c], 4);
    }
    b64_from_24bit(&mut out, 0, digest[31], digest[30], 3);
    out
}

fn sha_crypt_512(password: &[u8], salt: &[u8], rounds: u32) -> String {
    let digest = sha_crypt_inner(64, rounds, password, salt, || ShaCtx::Sha512(Sha512::new()));
    let mut out = String::new();
    let groups: [(usize, usize, usize); 21] = [
        (0, 21, 42),
        (22, 43, 1),
        (44, 2, 23),
        (3, 24, 45),
        (25, 46, 4),
        (47, 5, 26),
        (6, 27, 48),
        (28, 49, 7),
        (50, 8, 29),
        (9, 30, 51),
        (31, 52, 10),
        (53, 11, 32),
        (12, 33, 54),
        (34, 55, 13),
        (56, 14, 35),
        (15, 36, 57),
        (37, 58, 16),
        (59, 17, 38),
        (18, 39, 60),
        (40, 61, 19),
        (62, 20, 41),
    ];
    for (a, b, c) in groups {
        b64_from_24bit(&mut out, digest[a], digest[b], digest[c], 4);
    }
    b64_from_24bit(&mut out, 0, 0, digest[63], 2);
    out
}

/// md5crypt（`$1$`）。
fn md5_crypt(password: &[u8], salt: &[u8]) -> String {
    let salt = &salt[..salt.len().min(8)];
    let alt = {
        let mut ctx = Md5::new();
        ctx.update(password);
        ctx.update(salt);
        ctx.update(password);
        ctx.finalize()
    };
    let mut ctx = Md5::new();
    ctx.update(password);
    ctx.update(b"$1$");
    ctx.update(salt);
    let mut remaining = password.len();
    while remaining > 0 {
        let chunk = remaining.min(16);
        ctx.update(&alt[..chunk]);
        remaining -= chunk;
    }
    let mut bits = password.len();
    while bits > 0 {
        if bits & 1 != 0 {
            ctx.update([0u8]);
        } else {
            ctx.update(&password[..1]);
        }
        bits >>= 1;
    }
    let mut result = ctx.finalize();
    for index in 0..1000 {
        let mut ctx = Md5::new();
        if index & 1 != 0 {
            ctx.update(password);
        } else {
            ctx.update(result.as_slice());
        }
        if index % 3 != 0 {
            ctx.update(salt);
        }
        if index % 7 != 0 {
            ctx.update(password);
        }
        if index & 1 != 0 {
            ctx.update(result.as_slice());
        } else {
            ctx.update(password);
        }
        result = ctx.finalize();
    }
    let mut out = String::new();
    let groups: [(usize, usize, usize); 5] =
        [(0, 6, 12), (1, 7, 13), (2, 8, 14), (3, 9, 15), (4, 10, 5)];
    for (a, b, c) in groups {
        b64_from_24bit(&mut out, result[a], result[b], result[c], 4);
    }
    b64_from_24bit(&mut out, 0, 0, result[11], 2);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dict(entries: &[&str]) -> Result<ResolvedDictionary, String> {
        Ok(ResolvedDictionary {
            source: "gateway".to_string(),
            sha256: "a".repeat(64),
            entries: entries.iter().map(|value| value.to_string()).collect(),
            size: 100,
            note: None,
        })
    }

    fn request() -> InvestigateRequest {
        let mut request = InvestigateRequest::for_topic("weak-passwords").expect("topic");
        request.max_seconds = 10;
        request.limit = 50;
        request
    }

    #[test]
    fn verifies_crypt_vectors_from_openssl() {
        let vectors = [
            (
                "Hello world!",
                "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1",
            ),
            (
                "Hello world!",
                "$5$saltstring$5B8vYYiY.CVt1RlTTf8KbXBH3hsxY/GNooZaBBGWEc5",
            ),
            ("Hello world!", "$1$saltstri$YMyguxXMBpd2TEZ.vS/3q1"),
        ];
        for (password, hash) in vectors {
            assert_eq!(verify_candidate_hash(password, hash), Some(true), "{hash}");
            assert_eq!(
                verify_candidate_hash("wrong-password", hash),
                Some(false),
                "{hash}"
            );
        }
        // 不支持的算法显式返回 None（不能当“未命中”）。
        assert_eq!(verify_candidate_hash("x", "$y$j9T$abc$def"), None);
        assert_eq!(
            verify_candidate_hash("x", "$2b$12$abcdefghijklmnopqrstuv"),
            None
        );
        assert_eq!(
            verify_candidate_hash("x", "$argon2id$v=19$m=1,t=1,p=1$x$y"),
            None
        );
    }

    #[test]
    fn sha_crypt_rounds_are_honored_and_clamped() {
        // openssl passwd -6 -salt 'rounds=10000$saltstring' (password)
        let hash = "$6$rounds=10000$saltstring$t8jRkZue4ZqkvRTF6Ly63E8QTtoCevHn5vWVdXcomlAvhV8iTse.xlPFOmGov1eQRZLufNVYaEFrHVyRed8gC/";
        assert_eq!(verify_candidate_hash("password", hash), Some(true));
        assert_eq!(verify_candidate_hash("Password", hash), Some(false));
    }

    #[test]
    fn masks_candidates_keeping_first_last_and_length() {
        assert_eq!(mask_candidate("password"), "p******d");
        assert_eq!(mask_candidate("123456"), "1****6");
        assert_eq!(mask_candidate("abc"), "a**");
        assert_eq!(mask_candidate("ab"), "a*");
        assert_eq!(mask_candidate("a"), "*");
        assert_eq!(mask_candidate(""), "");
        assert_eq!(mask_candidate("密码密码"), "密**码");
    }

    #[test]
    fn account_findings_report_weak_without_leaking_hash_or_candidate() {
        let passwd =
            "root:x:0:0:root:/root:/bin/bash\nnobody:x:65534:65534:nobody:/nonexistent:/bin/sh\n";
        // 固定向量：口令 `Hello world!` + salt `saltstring`（openssl passwd -6 验证过）。
        let shadow = format!(
            "root:{}:20000:0:99999:7:::\nnobody:!:20000:0:99999:7:::\n",
            "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1"
        );
        let findings = evaluate(
            &request(),
            &dict(&["123456", "Hello world!"]),
            Some(passwd),
            Some(&shadow),
            Coverage::default(),
        );
        let accounts = findings
            .iter()
            .find(|finding| finding.id == "weak-passwords.accounts")
            .expect("accounts");
        assert_eq!(accounts.status, Status::Fail);
        let text = format!("{:?}", accounts);
        assert!(text.contains("\"weak\""), "{text}");
        assert!(
            text.contains("H**********!"),
            "masked candidate with first/last and length should be shown: {text}"
        );
        assert!(
            text.contains("共 12 位，常见弱口令第 2 名"),
            "length and rank should be shown: {text}"
        );
        assert!(!text.contains("$6$"), "hash must never appear: {text}");
        assert!(
            !text.contains("Hello world!"),
            "candidate must never appear: {text}"
        );
        assert!(
            accounts
                .rows
                .iter()
                .any(|row| row.label == "nobody" && row.value == "locked")
        );
    }

    #[test]
    fn no_dictionary_marks_accounts_unknown_not_ok() {
        let findings = evaluate(
            &request(),
            &Err("gateway unreachable".to_string()),
            Some("root:x:0:0:root:/root:/bin/bash\n"),
            Some(
                "root:$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1:1::::::\n",
            ),
            Coverage::default(),
        );
        let accounts = findings
            .iter()
            .find(|finding| finding.id == "weak-passwords.accounts")
            .expect("accounts");
        assert_eq!(accounts.status, Status::Unknown);
        let dictionary = findings
            .iter()
            .find(|finding| finding.id == "weak-passwords.dictionary")
            .expect("dictionary");
        assert_eq!(dictionary.status, Status::Warn);
    }

    #[test]
    fn unreadable_shadow_is_unknown_not_ok_and_yescrypt_is_not_checked() {
        let passwd = "root:x:0:0:root:/root:/bin/bash\n";
        let findings = evaluate(
            &request(),
            &dict(&["123456"]),
            Some(passwd),
            None,
            Coverage::new(2, 1, 0),
        );
        let accounts = findings
            .iter()
            .find(|finding| finding.id == "weak-passwords.accounts")
            .expect("accounts");
        assert_eq!(accounts.status, Status::Unknown);
        assert_eq!(accounts.coverage.denied, 1);

        let findings = evaluate(
            &request(),
            &dict(&["123456"]),
            Some(passwd),
            Some("root:$y$j9T$abcdefghijklmnopqrstuv$xyz:1::::::\n"),
            Coverage::default(),
        );
        let accounts = findings
            .iter()
            .find(|finding| finding.id == "weak-passwords.accounts")
            .expect("accounts");
        assert_eq!(accounts.status, Status::Warn);
        assert!(
            accounts
                .rows
                .iter()
                .any(|row| row.value == "unsupported_hash")
        );
    }

    #[test]
    fn not_weak_when_dictionary_does_not_match() {
        let passwd = "root:x:0:0:root:/root:/bin/bash\n";
        let shadow = "root:$1$saltstri$YMyguxXMBpd2TEZ.vS/3q1:1::::::\n"; // Hello world!
        let findings = evaluate(
            &request(),
            &dict(&["123456", "password"]),
            Some(passwd),
            Some(shadow),
            Coverage::default(),
        );
        let accounts = findings
            .iter()
            .find(|finding| finding.id == "weak-passwords.accounts")
            .expect("accounts");
        assert_eq!(accounts.status, Status::Ok);
        assert!(accounts.rows.iter().any(|row| row.value == "not-weak"));
    }
}

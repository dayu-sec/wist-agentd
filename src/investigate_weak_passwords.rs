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
//! 3. **读不到 / 查不完 ≠ 安全**：非 root、算法不支持、预算截断都必须标
//!    `Unknown` / `unsupported_hash` / `not_checked`，绝不能写成“未命中=强”。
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

/// 单个账号最多尝试的候选数（覆盖当前 SecLists 10k 字典；字典更大时靠前条目优先）。
/// 预算兜底由 `max_seconds` 管。
pub(crate) const MAX_CANDIDATES_PER_ACCOUNT: usize = 10_000;

// 单条哈希校验的资源上限：超出上限的哈希标 `unsupported_hash`（未比对），
// 避免一条损坏/恶意参数让调查长时间卡住或吃光内存（预算只能在候选之间检查）。
const MAX_CRYPT_ROUNDS: u32 = 1_000_000;
const MAX_BCRYPT_COST: u32 = 18;
const MAX_ARGON2_M_COST_KIB: u32 = 512 * 1024;
const MAX_ARGON2_T_COST: u32 = 8;
const MAX_ARGON2_P_COST: u32 = 16;
const MAX_YESCRYPT_BYTES: u64 = 512 * 1024 * 1024;
const MAX_YESCRYPT_P: u32 = 64;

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
            let version = dict
                .version
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .unwrap_or("unknown")
                .to_string();
            let mut detail = format!(
                "sha256={}; 来源={}; 版本={}; 条目={}；大小={} 字节",
                dict.sha256,
                dict.source,
                version,
                dict.entries.len(),
                dict.size
            );
            if let Some(note) = &dict.note {
                detail.push_str(&format!("；{note}"));
            }
            let mut rows = vec![
                Row::new("source", dict.source.clone(), ""),
                Row::new("sha256", dict.sha256.clone(), "字典内容摘要（= 内容身份）"),
                Row::new("version", version, "字典制品版本"),
                Row::new("entries", dict.entries.len().to_string(), "有效候选口令数"),
            ];
            if let Some(note) = &dict.note {
                rows.push(Row::new("note", note.clone(), ""));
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

        let cap = dictionary.entries.len().min(MAX_CANDIDATES_PER_ACCOUNT);
        let mut checked = 0usize;
        let mut hit: Option<usize> = None;
        let mut budget_stopped = false;
        let mut verify_unsupported = false;
        for (index, candidate) in dictionary.entries.iter().take(cap).enumerate() {
            // yescrypt / bcrypt / argon2 单条就要几十~几百毫秒，每条前都查一次预算。
            if Instant::now() >= deadline {
                budget_stopped = true;
                budget_exhausted = true;
                break;
            }
            match verify_parsed(&parsed, candidate) {
                VerifyOutcome::Match => {
                    checked += 1;
                    candidates_checked += 1;
                    hit = Some(index);
                    break;
                }
                VerifyOutcome::Mismatch => {
                    checked += 1;
                    candidates_checked += 1;
                }
                VerifyOutcome::Unsupported => {
                    verify_unsupported = true;
                    break;
                }
            }
        }
        if verify_unsupported {
            unsupported += 1;
            *unsupported_algos.entry(algo).or_default() += 1;
            rows.push(Row::new(
                entry.name.clone(),
                "unsupported_hash",
                format!("不支持的哈希算法 {algo}（哈希参数无法校验，未比对）"),
            ));
            continue;
        }
        *supported_algos.entry(algo).or_default() += 1;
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
            let reason = if budget_stopped {
                "时长预算用尽".to_string()
            } else {
                format!("达到每账号上限 {MAX_CANDIDATES_PER_ACCOUNT} 条")
            };
            rows.push(Row::new(
                entry.name.clone(),
                "not_checked",
                format!(
                    "未完成核对：已比对 {checked}/{} 条（{reason}；未命中不等于强口令）",
                    dictionary.entries.len()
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
        finding = finding.limit("不支持的哈希算法标为 unsupported_hash（未比对）；不能当作未命中");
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
            "不支持或无法校验的哈希算法（未比对）",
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
// 哈希算法：`$1$` / `$5$` / `$6$` 自实现；yescrypt / bcrypt / argon2 走纯 Rust crate
//（musl 静态产物可用，不依赖 libcrypt）
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HashAlgo {
    Md5,
    Sha256,
    Sha512,
    Yescrypt,
    Bcrypt,
    Argon2id,
    Argon2i,
    Argon2d,
}

impl HashAlgo {
    fn label(self) -> &'static str {
        match self {
            Self::Md5 => "md5crypt",
            Self::Sha256 => "sha256crypt",
            Self::Sha512 => "sha512crypt",
            Self::Yescrypt => "yescrypt",
            Self::Bcrypt => "bcrypt",
            Self::Argon2id => "argon2id",
            Self::Argon2i => "argon2i",
            Self::Argon2d => "argon2d",
        }
    }
}

#[derive(Debug)]
struct ParsedHash {
    algo: HashAlgo,
    salt: String,
    /// `$5$` / `$6$` 的 `rounds=`（缺省 5000）；bcrypt 为 cost。
    rounds: u32,
    expected: String,
    /// 原样保存的完整哈希串（MCF 类算法交给对应库校验）。
    raw: String,
}

/// 不支持 / 不认识的哈希算法名（给人看 + 报告里点名）。
fn algo_label(hash: &str) -> &'static str {
    if hash.starts_with("$y$") {
        "yescrypt"
    } else if hash.starts_with("$2a$")
        || hash.starts_with("$2b$")
        || hash.starts_with("$2x$")
        || hash.starts_with("$2y$")
        || hash.starts_with("$2$")
    {
        "bcrypt"
    } else if hash.starts_with("$argon2id$") {
        "argon2id"
    } else if hash.starts_with("$argon2i$") {
        "argon2i"
    } else if hash.starts_with("$argon2d$") {
        "argon2d"
    } else if hash.starts_with("$argon2") {
        "argon2"
    } else if hash.starts_with("$1$") {
        "md5crypt"
    } else if hash.starts_with("$5$") {
        "sha256crypt"
    } else if hash.starts_with("$6$") {
        "sha512crypt"
    } else if hash.starts_with("$7$") {
        "scrypt"
    } else {
        "unknown"
    }
}

fn parse_hash(hash: &str) -> Option<ParsedHash> {
    // MCF 类算法：语法交给库校验，失败就归到 unsupported_hash（不能当“未命中”）。
    if hash.starts_with("$y$") {
        let parsed = yescrypt::PasswordHashRef::new(hash).ok()?;
        let mut fields = parsed.fields();
        let params = fields.next()?;
        let params = params.as_str().parse::<yescrypt::Params>().ok()?;
        let salt = fields.next()?;
        let expected = fields.next()?;
        let salt_text = salt.as_str();
        let expected_text = expected.as_str();
        // crypt(3) 的 yescrypt 固定 32 字节输出 → 43 个 crypt base64 字符；
        // 长度/字符集/参数都不对的哈希不能当成“未命中”。
        if fields.next().is_some()
            || salt_text.len() > 22
            || salt_text.len() % 4 == 1
            || expected_text.len() != 43
            || !is_crypt_b64(salt_text)
            || !is_crypt_b64(expected_text)
        {
            return None;
        }
        if params.n() <= 1 || params.r() < 1 || params.p() < 1 || params.p() > MAX_YESCRYPT_P {
            return None;
        }
        let blocks = params.n().checked_add(u64::from(params.p()))?;
        let memory = 32u64
            .checked_mul(u64::from(params.r()))
            .and_then(|bytes| bytes.checked_mul(blocks))?;
        if memory > MAX_YESCRYPT_BYTES {
            return None;
        }
        return Some(ParsedHash {
            algo: HashAlgo::Yescrypt,
            salt: salt.as_str().to_string(),
            rounds: 0,
            expected: expected.as_str().to_string(),
            raw: hash.to_string(),
        });
    }
    if hash.starts_with("$2a$")
        || hash.starts_with("$2b$")
        || hash.starts_with("$2x$")
        || hash.starts_with("$2y$")
    {
        // bcrypt：`$2[abxy]$` + 2 位 cost + `$` + 22 位 salt + 31 位 hash，固定 60 字节。
        let bytes = hash.as_bytes();
        if bytes.len() != 60 || !bytes.is_ascii() || bytes[6] != b'$' {
            return None;
        }
        let cost_text = &hash[4..6];
        if !cost_text.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        let cost = cost_text.parse::<u32>().ok()?;
        if !(4..=MAX_BCRYPT_COST).contains(&cost) || !is_crypt_b64(&hash[7..]) {
            return None;
        }
        return Some(ParsedHash {
            algo: HashAlgo::Bcrypt,
            salt: hash[7..29].to_string(),
            rounds: cost,
            expected: hash[29..60].to_string(),
            raw: hash.to_string(),
        });
    }
    let argon_algo = if hash.starts_with("$argon2id$") {
        Some(HashAlgo::Argon2id)
    } else if hash.starts_with("$argon2i$") {
        Some(HashAlgo::Argon2i)
    } else if hash.starts_with("$argon2d$") {
        Some(HashAlgo::Argon2d)
    } else {
        None
    };
    if let Some(algo) = argon_algo {
        let parsed = argon2::PasswordHash::new(hash).ok()?;
        let params = argon2::Params::try_from(&parsed).ok()?;
        if parsed.salt.is_none() || parsed.hash.is_none() {
            return None;
        }
        if let Some(version) = parsed.version
            && version != 16
            && version != 19
        {
            return None;
        }
        if params.m_cost() > MAX_ARGON2_M_COST_KIB
            || params.t_cost() > MAX_ARGON2_T_COST
            || params.p_cost() > MAX_ARGON2_P_COST
        {
            return None;
        }
        return Some(ParsedHash {
            algo,
            salt: String::new(),
            rounds: 0,
            expected: String::new(),
            raw: hash.to_string(),
        });
    }
    if let Some(rest) = hash.strip_prefix("$1$") {
        let (salt, expected) = rest.split_once('$')?;
        if salt.is_empty()
            || salt.len() > 8
            || !is_crypt_b64(salt)
            || expected.len() != 22
            || !is_crypt_b64(expected)
        {
            return None;
        }
        return Some(ParsedHash {
            algo: HashAlgo::Md5,
            salt: salt.to_string(),
            rounds: 0,
            expected: expected.to_string(),
            raw: hash.to_string(),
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
        if rounds > MAX_CRYPT_ROUNDS {
            return None;
        }
        rest = tail;
    }
    let (salt, expected) = rest.split_once('$')?;
    let expected_len = match algo {
        HashAlgo::Sha256 => 43,
        HashAlgo::Sha512 => 86,
        _ => return None,
    };
    if salt.is_empty()
        || salt.len() > 16
        || !is_crypt_b64(salt)
        || expected.len() != expected_len
        || !is_crypt_b64(expected)
    {
        return None;
    }
    Some(ParsedHash {
        algo,
        salt: salt.to_string(),
        rounds,
        expected: expected.to_string(),
        raw: hash.to_string(),
    })
}

/// crypt(3) / yescrypt 的 base64 字符集（`./0-9A-Za-z`）。
fn is_crypt_b64(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|byte| B64_CHARS.contains(&byte))
}

/// 一次哈希校验的结果：库报错不能当成“未命中”（否则畸形哈希会被判成强口令）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VerifyOutcome {
    Match,
    Mismatch,
    Unsupported,
}

/// 用一条候选口令对已解析的哈希做验证。
fn verify_parsed(parsed: &ParsedHash, candidate: &str) -> VerifyOutcome {
    match parsed.algo {
        HashAlgo::Md5 => {
            outcome(md5_crypt(candidate.as_bytes(), parsed.salt.as_bytes()) == parsed.expected)
        }
        HashAlgo::Sha256 => outcome(
            sha_crypt_256(candidate.as_bytes(), parsed.salt.as_bytes(), parsed.rounds)
                == parsed.expected,
        ),
        HashAlgo::Sha512 => outcome(
            sha_crypt_512(candidate.as_bytes(), parsed.salt.as_bytes(), parsed.rounds)
                == parsed.expected,
        ),
        HashAlgo::Yescrypt => {
            use yescrypt::PasswordVerifier as _;
            match yescrypt::Yescrypt::default()
                .verify_password(candidate.as_bytes(), parsed.raw.as_str())
            {
                Ok(()) => VerifyOutcome::Match,
                Err(yescrypt::password_hash::Error::PasswordInvalid) => VerifyOutcome::Mismatch,
                Err(_) => VerifyOutcome::Unsupported,
            }
        }
        HashAlgo::Bcrypt => match bcrypt::verify(candidate.as_bytes(), &parsed.raw) {
            Ok(true) => VerifyOutcome::Match,
            Ok(false) => VerifyOutcome::Mismatch,
            Err(_) => VerifyOutcome::Unsupported,
        },
        HashAlgo::Argon2id | HashAlgo::Argon2i | HashAlgo::Argon2d => {
            use argon2::password_hash::PasswordVerifier as _;
            match argon2::PasswordHash::new(&parsed.raw) {
                Ok(hash) => {
                    match argon2::Argon2::default().verify_password(candidate.as_bytes(), &hash) {
                        Ok(()) => VerifyOutcome::Match,
                        Err(argon2::password_hash::Error::Password) => VerifyOutcome::Mismatch,
                        Err(_) => VerifyOutcome::Unsupported,
                    }
                }
                Err(_) => VerifyOutcome::Unsupported,
            }
        }
    }
}

fn outcome(matched: bool) -> VerifyOutcome {
    if matched {
        VerifyOutcome::Match
    } else {
        VerifyOutcome::Mismatch
    }
}

/// 公开给测试的验证入口：`None` = 不支持的算法/参数（未比对）。
#[cfg(test)]
pub(crate) fn verify_candidate_hash(candidate: &str, hash: &str) -> Option<bool> {
    let parsed = parse_hash(hash)?;
    match verify_parsed(&parsed, candidate) {
        VerifyOutcome::Match => Some(true),
        VerifyOutcome::Mismatch => Some(false),
        VerifyOutcome::Unsupported => None,
    }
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

    fn dict_with_version(
        entries: &[&str],
        version: Option<&str>,
    ) -> Result<ResolvedDictionary, String> {
        Ok(ResolvedDictionary {
            source: "gateway".to_string(),
            sha256: "a".repeat(64),
            entries: entries.iter().map(|value| value.to_string()).collect(),
            size: 100,
            version: version.map(str::to_string),
            note: None,
        })
    }

    fn dict(entries: &[&str]) -> Result<ResolvedDictionary, String> {
        dict_with_version(entries, Some("0.1.0"))
    }

    fn request() -> InvestigateRequest {
        let mut request = InvestigateRequest::for_topic("weak-passwords").expect("topic");
        request.max_seconds = 10;
        request.limit = 50;
        request
    }

    #[test]
    fn verifies_supported_hash_vectors() {
        // 向量来源：`$6$`/`$5$`/`$1$` 来自 openssl passwd；yescrypt 来自 libcrypt
        // （Ubuntu 24.04 perl crypt `$y$j9T$`）；bcrypt 来自 python bcrypt / htpasswd -B；
        // argon2 来自 python argon2-cffi。都不由被测实现生成。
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
            (
                "password",
                "$y$j9T$somesalt$iGhRMnaJJNPsNZRwyoexFRuhykT.PdjzaRbLRzfugFD",
            ),
            (
                "Hello world!",
                "$y$j9T$somesalt$g10EAXXJRxL86lHk1Cx8hIQ2SunQAIwVQMGcD/I0H8C",
            ),
            (
                "password",
                "$y$j9T$0123456789abcdef$2HqTDVqYS1PkSGZ.JdxiCgwMLbrKg1zxzoK.Qe0Qf09",
            ),
            (
                "password",
                "$2b$04$VUE23Jhl5NhWEh0ZQU7DKull0IKRk2ePB3Ky/ZPRGqHlC1WgqG8NG",
            ),
            (
                "password",
                "$2a$04$huQPAJgik.pR7LcnTOPOF.sROIs9n5Xa.tIK/2kqPSLmb1npKk8mW",
            ),
            (
                "password",
                "$2y$04$YJJMIdT5UMGnJ21DlV.OJeujwsg1W8D0WrwvFVJzJO1c9vleRVCGO",
            ),
            (
                "Hello world!",
                "$2b$04$WUBA5Y.E14YYA06J5f.Qj.y8abJa8VrW1yBf/Y1oAt5HOn/6YCdda",
            ),
            (
                "password",
                "$argon2id$v=19$m=1024,t=1,p=1$MDEyMzQ1Njc4OWFiY2RlZg$k/CHwIHWN/DMFIpEWqAKaG0QDKyrb3t8OfGqTiLnC3E",
            ),
            (
                "password",
                "$argon2i$v=19$m=1024,t=1,p=1$MDEyMzQ1Njc4OWFiY2RlZg$LaHpEfDrjgLR2TvrEl0Xj4F9roryCcfSJRKM9M3+53w",
            ),
            (
                "password",
                "$argon2d$v=19$m=1024,t=1,p=1$MDEyMzQ1Njc4OWFiY2RlZg$6c4KHI1pv848M9A/B54YVzatnk8LpATGcLn+AlyeGaM",
            ),
        ];
        for (password, hash) in vectors {
            assert_eq!(verify_candidate_hash(password, hash), Some(true), "{hash}");
            assert_eq!(
                verify_candidate_hash("wrong-password", hash),
                Some(false),
                "{hash}"
            );
        }
        // 不支持的 / 格式非法的哈希显式返回 None（不能当“未命中”）。
        assert_eq!(verify_candidate_hash("x", "$7$abc$def"), None);
        assert_eq!(
            verify_candidate_hash("x", "$2b$12$abcdefghijklmnopqrstuv"),
            None
        );
        assert_eq!(
            verify_candidate_hash("x", "$argon2id$v=19$m=1,t=1,p=1$x$y"),
            None
        );
        assert_eq!(verify_candidate_hash("x", "$y$j9T$abc"), None);
        assert_eq!(verify_candidate_hash("x", "$y$!!!!$abc$def"), None);
    }

    #[test]
    fn rejects_malformed_and_over_limit_hashes() {
        // 旧 crypt 哈希必须连长度/字符集都对，否则不能当“未命中”。
        assert!(parse_hash(&format!("$1$saltstri${}", "a".repeat(22))).is_some());
        assert!(parse_hash(&format!("$1$saltstri${}", "a".repeat(21))).is_none());
        assert!(parse_hash(&format!("$1$saltstri${}", "!".repeat(22))).is_none());
        assert!(parse_hash(&format!("$5$saltstring${}", "a".repeat(43))).is_some());
        assert!(parse_hash(&format!("$5$saltstring${}", "a".repeat(42))).is_none());
        assert!(parse_hash(&format!("$6$saltstring${}", "a".repeat(86))).is_some());
        assert!(parse_hash(&format!("$6$saltstring${}", "a".repeat(85))).is_none());
        assert!(parse_hash(&format!("$6$rounds=1000000$saltstring${}", "a".repeat(86))).is_some());
        assert!(parse_hash(&format!("$6$rounds=1000001$saltstring${}", "a".repeat(86))).is_none());

        // bcrypt：cost 上限、字符集、长度。
        let b64_22 = "a".repeat(22);
        let b64_31 = "a".repeat(31);
        assert!(parse_hash(&format!("$2b$18${b64_22}{b64_31}")).is_some());
        assert!(parse_hash(&format!("$2b$19${b64_22}{b64_31}")).is_none());
        assert!(parse_hash(&format!("$2b$03${b64_22}{b64_31}")).is_none());
        assert!(parse_hash(&format!("$2b$04$!{}{}", "a".repeat(21), b64_31)).is_none());
        assert!(parse_hash(&format!("$2b$04${b64_22}{}", "a".repeat(30))).is_none());

        // yescrypt：长度/字符集/参数解码/内存上限。
        assert!(parse_hash("$y$j9T$abc$def").is_none());
        assert!(parse_hash(&format!("$y$j9T$abc${}", "!".repeat(43))).is_none());
        assert!(parse_hash(&format!("$y$j9T$somesalt${}", "a".repeat(42))).is_none());
        assert!(parse_hash("$y$!!!!$somesalt$").is_none());
        let huge = yescrypt::Params::new(yescrypt::Mode::default(), 1u64 << 40, 8, 1)
            .expect("huge params");
        let huge_hash = format!("$y${huge}$somesalt${}", "a".repeat(43));
        assert!(parse_hash(&huge_hash).is_none(), "{huge_hash}");

        // argon2：版本/内存/迭代/并行度上限。
        let salt = "MDEyMzQ1Njc4OWFiY2RlZg";
        let digest = "k/CHwIHWN/DMFIpEWqAKaG0QDKyrb3t8OfGqTiLnC3E";
        let argon = |m: u32, t: u32, p: u32, v: u32| {
            format!("$argon2id$v={v}$m={m},t={t},p={p}${salt}${digest}")
        };
        assert!(parse_hash(&argon(1024, 1, 1, 19)).is_some());
        assert!(parse_hash(&argon(1024, 1, 1, 16)).is_some());
        assert!(parse_hash(&argon(1024, 8, 16, 19)).is_some());
        assert!(parse_hash(&argon(512 * 1024, 8, 16, 19)).is_some());
        assert!(parse_hash(&argon(512 * 1024 + 1, 1, 1, 19)).is_none());
        assert!(parse_hash(&argon(1024, 9, 1, 19)).is_none());
        assert!(parse_hash(&argon(1024, 1, 17, 19)).is_none());
        assert!(parse_hash(&argon(1024, 1, 1, 99)).is_none());
        assert!(parse_hash(&argon(1, 1, 1, 19)).is_none());

        // 畸形前缀也要给出可读的算法名（不是 unknown）。
        assert_eq!(algo_label("$1$bad"), "md5crypt");
        assert_eq!(algo_label("$5$bad"), "sha256crypt");
        assert_eq!(algo_label("$6$bad"), "sha512crypt");
        assert_eq!(algo_label("$2$bad"), "bcrypt");
    }

    #[test]
    fn runtime_verify_errors_are_unsupported_not_not_weak() {
        // 能通过解析但库里校验失败的哈希（salt 解码后不足 8 字节）不能当“未命中”。
        let short_salt =
            "$argon2id$v=19$m=1024,t=1,p=1$YWJj$k/CHwIHWN/DMFIpEWqAKaG0QDKyrb3t8OfGqTiLnC3E";
        assert!(parse_hash(short_salt).is_some());
        assert_eq!(verify_candidate_hash("password", short_salt), None);
    }

    #[test]
    fn malformed_or_unverifiable_hash_is_reported_unsupported_hash() {
        let passwd = "root:x:0:0:root:/root:/bin/bash\nbad:x:1000:1000:bad:/home/bad:/bin/bash\n";
        let shadow = [
            // 解析阶段就拒绝（版本 99）。
            "root:$argon2id$v=99$m=1024,t=1,p=1$MDEyMzQ1Njc4OWFiY2RlZg$k/CHwIHWN/DMFIpEWqAKaG0QDKyrb3t8OfGqTiLnC3E:1::::::",
            // 解析通过但校验时报错（salt 太短）。
            "bad:$argon2id$v=19$m=1024,t=1,p=1$YWJj$k/CHwIHWN/DMFIpEWqAKaG0QDKyrb3t8OfGqTiLnC3E:1::::::",
        ]
        .join("\n");
        let findings = evaluate(
            &request(),
            &dict(&["123456"]),
            Some(passwd),
            Some(&shadow),
            Coverage::default(),
        );
        let accounts = findings
            .iter()
            .find(|finding| finding.id == "weak-passwords.accounts")
            .expect("accounts");
        assert_eq!(accounts.status, Status::Warn);
        let text = format!("{:?}", accounts);
        assert_eq!(
            accounts
                .rows
                .iter()
                .filter(|row| row.value == "unsupported_hash")
                .count(),
            2,
            "{text}"
        );
        assert!(!text.contains("$argon2"), "hash must never appear: {text}");
        assert!(accounts.detail.contains("算法不支持 2"), "{text}");

        let scan = findings
            .iter()
            .find(|finding| finding.id == "weak-passwords.scan")
            .expect("scan");
        let argon_rows: Vec<_> = scan
            .rows
            .iter()
            .filter(|row| row.label == "hash:argon2id")
            .collect();
        assert_eq!(argon_rows.len(), 1, "{scan:?}");
        assert_eq!(argon_rows[0].value, "2");
        assert!(argon_rows[0].note.contains("无法校验"), "{scan:?}");
    }

    #[test]
    fn dictionary_finding_shows_note_as_row_value() {
        let mut dict = dict(&["123456"]);
        if let Ok(dict) = &mut dict {
            dict.note = Some("网关不可达；使用本地缓存".to_string());
        }
        let finding = dictionary_finding(&dict);
        let row = finding
            .rows
            .iter()
            .find(|row| row.label == "note")
            .expect("note row");
        assert_eq!(row.value, "网关不可达；使用本地缓存");
        assert!(row.note.is_empty(), "{}", row.note);
    }

    #[test]
    fn dictionary_finding_reports_artifact_version() {
        let finding = dictionary_finding(&dict(&["123456"]));
        assert_eq!(finding.status, Status::Ok);
        assert!(
            finding
                .rows
                .iter()
                .any(|row| row.label == "version" && row.value == "0.1.0"),
            "dictionary version should be shown: {:?}",
            finding
        );

        // 旧缓存/旧网关没有版本（或只有空白）：展示 unknown，不能留空。
        for version in [None, Some("   ")] {
            let finding = dictionary_finding(&dict_with_version(&["123456"], version));
            assert!(
                finding
                    .rows
                    .iter()
                    .any(|row| row.label == "version" && row.value == "unknown"),
                "missing version should be unknown: {:?}",
                finding
            );
        }
        let finding = dictionary_finding(&dict_with_version(&["123456"], Some(" 0.2.0 ")));
        assert!(
            finding
                .rows
                .iter()
                .any(|row| row.label == "version" && row.value == "0.2.0"),
            "version should be trimmed: {:?}",
            finding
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
    fn empty_password_is_fail_and_locked_is_not_confused_with_weak() {
        let passwd = "\
root:x:0:0:root:/root:/bin/bash\n\
deploy:x:1000:1000:deploy:/home/deploy:/bin/bash\n\
admin:x:1001:1001:admin:/home/admin:/bin/bash\n";
        let shadow = "\
root::1::::::\n\
deploy:!:1::::::\n\
admin:$1$saltstri$YMyguxXMBpd2TEZ.vS/3q1:1::::::\n";
        let findings = evaluate(
            &request(),
            &dict(&["123456"]),
            Some(passwd),
            Some(shadow),
            Coverage::default(),
        );
        let accounts = findings
            .iter()
            .find(|finding| finding.id == "weak-passwords.accounts")
            .expect("accounts");
        assert_eq!(accounts.status, Status::Fail);
        assert!(
            accounts
                .rows
                .iter()
                .any(|row| row.label == "root" && row.value == "empty")
        );
        assert!(
            accounts
                .rows
                .iter()
                .any(|row| row.label == "deploy" && row.value == "locked")
        );
        assert!(
            accounts
                .rows
                .iter()
                .any(|row| row.label == "admin" && row.value == "not-weak")
        );
        assert!(accounts.detail.contains("空口令 1"), "{}", accounts.detail);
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
    fn unreadable_shadow_is_unknown_not_ok_and_unsupported_hash_is_not_checked() {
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
            Some("root:$7$abcdefghijklmnop$xyz:1::::::\n"),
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
    fn modern_hash_accounts_are_checked_and_weak_hits_are_masked() {
        let passwd = "root:x:0:0:root:/root:/bin/bash\ndeploy:x:1000:1000:deploy:/home/deploy:/bin/bash\nbackup:x:1001:1001:backup:/home/backup:/bin/bash\n";
        let shadow = [
            "root:$y$j9T$somesalt$iGhRMnaJJNPsNZRwyoexFRuhykT.PdjzaRbLRzfugFD:1::::::",
            "deploy:$2b$04$VUE23Jhl5NhWEh0ZQU7DKull0IKRk2ePB3Ky/ZPRGqHlC1WgqG8NG:1::::::",
            "backup:$argon2id$v=19$m=1024,t=1,p=1$MDEyMzQ1Njc4OWFiY2RlZg$k/CHwIHWN/DMFIpEWqAKaG0QDKyrb3t8OfGqTiLnC3E:1::::::",
        ]
        .join("\n");
        let findings = evaluate(
            &request(),
            &dict(&["123456", "password"]),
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
        for account in ["root", "deploy", "backup"] {
            assert!(
                accounts
                    .rows
                    .iter()
                    .any(|row| row.label == account && row.value == "weak"),
                "{account} should be weak: {text}"
            );
        }
        assert!(text.contains("p******d"), "candidate masked: {text}");
        assert!(!text.contains("$y$"), "hash must never appear: {text}");
        assert!(!text.contains("$2b$"), "hash must never appear: {text}");
        assert!(!text.contains("$argon2"), "hash must never appear: {text}");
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

//! 账号与授权（`wist-agentd investigate accounts`）：**谁能在本机登录、谁能提权**。
//!
//! 为什么这题必须由主机自己答：登录/提权**事件**在采集面（`LoginSession` / `PrivilegeExecution`），
//! 但"现在这台机器允许谁进来"是**状态**，事件流永远答不了。它也解释不了"为什么这条事件不存在"——
//! 而账号配置正是那类"没人再检查过"的东西。
//!
//! 四条刻意划死的边界：
//!
//! 1. **只读、只 stat / 只读小文件**：不 exec（不跑 `sshd -T`、不调 `dscl`、不跑 `sudo -l`），
//!    不碰网络，不写盘。
//! 2. **永不回传正文**：口令只分类成 `none` / `locked` / `set`，哈希不出现；`authorized_keys`
//!    只给条数与类型，密钥正文不出现；`sudoers` 只给归一化后的规则行。出口还有
//!    `investigate_safety` 的整值替换兜底（策略见 `investigation/redaction-policy.toml`）。
//! 3. **读不到 = `unknown`**：非 root 时 `/etc/shadow` 与 `sudoers` 读不到，那两节必须
//!    如实说"无法判定"，**不能**显示成"正常"（安全题的假阴性就是这么来的）。
//! 4. **平台先只做 Linux**：macOS 的用户库是 DirectoryService（`dscl` + TCC），
//!    要走"只读查询命令白名单"那条讨论，不在这版里假装支持。
//!
//! 五节：`accounts.uids` / `.passwords` / `.sudoers` / `.keys` / `.ssh`。

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use crate::config::agent_config::AgentConfig;
use crate::doctor::Status;
use crate::investigate::{Finding, InvestigateRequest, Row};
use crate::investigate_probe::{
    RECENT_DAYS, Tally, age_days, metadata_of, stamp, stamp_of, truncate_rows,
};

/// 单个 `authorized_keys` 最多读多少条（再多就截断并说明）。
const MAX_KEY_ENTRIES: usize = 200;
/// 单个 `authorized_keys` 的文件大小上限：超过就不读（避免把一份异常大的文件拖进内存）。
const MAX_KEY_FILE_BYTES: u64 = 1 << 20;
/// `Include` 递归深度上限（sshd_config 正常只有一层）。
const MAX_INCLUDE_DEPTH: usize = 8;
/// 系统账号的 uid 上界（Debian / RHEL 都在 1000 以下；高于它的当普通账号）。
const SYSTEM_UID_MAX: u32 = 1000;

pub(crate) fn investigate(
    request: &InvestigateRequest,
    _config: Option<&AgentConfig>,
) -> Result<Vec<Finding>, String> {
    if !cfg!(target_os = "linux") {
        return Err("accounts 调查暂只支持 Linux（macOS 的用户库需要只读查询命令白名单）".into());
    }
    let top = request.top;
    Ok(vec![
        uids_finding(top),
        passwords_finding(top),
        sudoers_finding(top),
        keys_finding(top),
        ssh_finding(),
    ])
}

// ---------------------------------------------------------------------------
// /etc/passwd
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PasswdEntry {
    pub(crate) name: String,
    pub(crate) uid: u32,
    pub(crate) home: String,
    pub(crate) shell: String,
}

/// 解析 `/etc/passwd`。跳过注释与 NIS 兼容行（`+` / `-` 开头），字段坏的行直接丢。
pub(crate) fn parse_passwd(text: &str) -> Vec<PasswdEntry> {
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
        let mut fields = line.split(':');
        let (
            Some(name),
            Some(_password),
            Some(uid),
            Some(_gid),
            Some(_gecos),
            Some(home),
            Some(shell),
        ) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        )
        else {
            continue;
        };
        let Ok(uid) = uid.trim().parse::<u32>() else {
            continue;
        };
        let name = name.trim();
        if name.is_empty() {
            continue;
        }
        out.push(PasswdEntry {
            name: name.to_string(),
            uid,
            home: home.trim().to_string(),
            shell: shell.trim().to_string(),
        });
    }
    out
}

/// 能交互登录的 shell。空 shell 与 `nologin` / `false` 一类都算不能登录。
pub(crate) fn is_login_shell(shell: &str) -> bool {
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

fn uids_finding(top: usize) -> Finding {
    let mut tally = Tally::default();
    let Some(text) = tally.read(Path::new("/etc/passwd")) else {
        return Finding::new(
            "accounts.uids",
            Status::Unknown,
            "账号列表无法判定",
            "读取 /etc/passwd 失败",
        )
        .coverage(tally.coverage())
        .limit("以 root 重跑才完整");
    };
    let entries = parse_passwd(&text);
    let aliases: Vec<&PasswdEntry> = entries
        .iter()
        .filter(|entry| entry.uid == 0 && entry.name != "root")
        .collect();
    let system_shells: Vec<&PasswdEntry> = entries
        .iter()
        .filter(|entry| {
            entry.uid != 0 && entry.uid < SYSTEM_UID_MAX && is_login_shell(&entry.shell)
        })
        .collect();

    let mut rows: Vec<Row> = Vec::new();
    for entry in aliases.iter().chain(system_shells.iter()) {
        let note = if entry.uid == 0 {
            "uid 0 别名（与 root 等价）".to_string()
        } else {
            format!("系统账号（uid {}）却可登录", entry.uid)
        };
        rows.push(Row::new(
            entry.name.clone(),
            format!("uid {}", entry.uid),
            note,
        ));
    }
    let (rows, omitted) = truncate_rows(rows, top);

    let (status, title) = if !aliases.is_empty() {
        (
            Status::Fail,
            format!("发现 {} 个 uid 0 别名", aliases.len()),
        )
    } else if !system_shells.is_empty() {
        (
            Status::Warn,
            format!("{} 个系统账号仍可登录", system_shells.len()),
        )
    } else {
        (Status::Ok, "账号 uid 分布正常".to_string())
    };
    let mut detail = format!(
        "共 {} 个本地账号；uid 0 别名 {} 个；系统账号带登录 shell {} 个",
        entries.len(),
        aliases.len(),
        system_shells.len()
    );
    if omitted > 0 {
        let _ = std::fmt::Write::write_fmt(&mut detail, format_args!("；另有 {omitted} 条未列出"));
    }
    let mut finding = Finding::new("accounts.uids", status, title, detail)
        .rows(rows)
        .coverage(tally.coverage());
    if !aliases.is_empty() {
        finding = finding.hint("`uid 0 别名` 等于多了一个 root：先确认它是不是基线/堡垒机留下的");
    }
    finding.limit("只看 /etc/passwd；LDAP/SSSD/NIS 提供的账号不在其中")
}

// ---------------------------------------------------------------------------
// /etc/shadow（只分类，不碰哈希）
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PasswordKind {
    /// 空口令字段：**谁都能登录**。
    None,
    /// `!` / `*` 开头：锁定或不可登录。
    Locked,
    Set,
}

fn classify_password(hash: &str) -> PasswordKind {
    if hash.is_empty() {
        PasswordKind::None
    } else if hash.starts_with('!') || hash.starts_with('*') {
        PasswordKind::Locked
    } else {
        PasswordKind::Set
    }
}

fn parse_shadow(text: &str) -> BTreeMap<String, PasswordKind> {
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
        out.insert(name.to_string(), classify_password(hash));
    }
    out
}

fn passwords_finding(top: usize) -> Finding {
    let mut passwd_tally = Tally::default();
    let Some(passwd_text) = passwd_tally.read(Path::new("/etc/passwd")) else {
        return Finding::new(
            "accounts.passwords",
            Status::Unknown,
            "口令状态无法判定",
            "读取 /etc/passwd 失败",
        )
        .coverage(passwd_tally.coverage());
    };
    let entries = parse_passwd(&passwd_text);

    let mut tally = Tally::default();
    let Some(shadow_text) = tally.read(Path::new("/etc/shadow")) else {
        return Finding::new(
            "accounts.passwords",
            Status::Unknown,
            "口令状态无法判定",
            "读取 /etc/shadow 失败（需要 root）",
        )
        .coverage(tally.coverage())
        .limit("以 root 重跑才能看到口令是否为空");
    };
    let shadow = parse_shadow(&shadow_text);

    let mut empty: Vec<&PasswdEntry> = Vec::new();
    let mut no_record: Vec<&PasswdEntry> = Vec::new();
    let mut locked: Vec<&PasswdEntry> = Vec::new();
    let mut set: Vec<&PasswdEntry> = Vec::new();
    for entry in &entries {
        if !is_login_shell(&entry.shell) {
            continue;
        }
        match shadow.get(&entry.name) {
            Some(PasswordKind::None) => empty.push(entry),
            Some(PasswordKind::Locked) => locked.push(entry),
            Some(PasswordKind::Set) => set.push(entry),
            None => no_record.push(entry),
        }
    }

    // 行的 `value` 用**机器稳定的 token**（`none` / `no-record` / `locked` / `set`），
    // 文案放 `note`：脚本与网关按 value 判定，不靠中文字符串。
    let mut rows: Vec<Row> = Vec::new();
    for entry in &empty {
        rows.push(Row::new(entry.name.clone(), "none", "空口令字段且可登录"));
    }
    for entry in &no_record {
        rows.push(Row::new(
            entry.name.clone(),
            "no-record",
            "本机 shadow 里没有条目（可能由 LDAP/SSSD 提供）",
        ));
    }
    for entry in &locked {
        rows.push(Row::new(entry.name.clone(), "locked", "不可口令登录"));
    }
    for entry in &set {
        rows.push(Row::new(entry.name.clone(), "set", "可口令登录"));
    }
    let (rows, omitted) = truncate_rows(rows, top);

    let (status, title) = if !empty.is_empty() {
        (Status::Fail, format!("{} 个账号口令为空", empty.len()))
    } else {
        (Status::Ok, "口令状态正常".to_string())
    };
    let mut detail = format!(
        "可登录账号 {} 个：已设口令 {}、锁定 {}、空口令 {}、无本机记录 {}",
        empty.len() + no_record.len() + locked.len() + set.len(),
        set.len(),
        locked.len(),
        empty.len(),
        no_record.len()
    );
    if omitted > 0 {
        let _ = std::fmt::Write::write_fmt(&mut detail, format_args!("；另有 {omitted} 条未列出"));
    }
    let mut finding = Finding::new("accounts.passwords", status, title, detail)
        .rows(rows)
        .coverage(tally.coverage());
    if !empty.is_empty() {
        finding = finding.hint("空口令一旦配上可达的 ssh/tty 就是直接入口：先 `passwd -l <用户>`");
    }
    finding
        .limit("只分类口令状态（none/locked/set），口令哈希永不回传")
        .limit("不连认证后端：LDAP/SSSD 账号在本机 shadow 里没有记录属正常")
}

// ---------------------------------------------------------------------------
// sudoers
// ---------------------------------------------------------------------------

/// 一条能提权的 sudo 规则（已归一化，不含注释）。
#[derive(Debug, Clone, PartialEq, Eq)]
struct SudoSpec {
    who: String,
    /// 去掉多余空白后的一句话规则（给证据表用）。
    raw: String,
    nopasswd: bool,
    all_commands: bool,
    /// 规则来自哪个文件（`/etc/sudoers` 或 `sudoers.d` 里的某个 drop-in）。
    source: String,
}

#[derive(Debug, Default)]
struct SudoersDoc {
    specs: Vec<SudoSpec>,
    includes: Vec<String>,
    includedirs: Vec<String>,
    /// 含别名定义的行数：别名不展开，必须作为边界说出来（否则“没有 NOPASSWD”可能是假的）。
    aliases: usize,
}

/// 解析 sudoers 文本。只做**词法级**识别：不展开别名、不做主机/命令匹配求值。
fn parse_sudoers(text: &str, source: &str) -> SudoersDoc {
    let mut doc = SudoersDoc::default();
    let mut joined = String::new();
    for line in text.lines() {
        let line = line.trim_end();
        if joined.is_empty() {
            let trimmed = line.trim_start();
            if let Some(path) = directive_arg(trimmed, "#includedir")
                .or_else(|| directive_arg(trimmed, "@includedir"))
            {
                doc.includedirs.push(path.to_string());
                continue;
            }
            if let Some(path) =
                directive_arg(trimmed, "#include").or_else(|| directive_arg(trimmed, "@include"))
            {
                doc.includes.push(path.to_string());
                continue;
            }
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
        }
        // 续行：行尾 `\` 拼下一行（sudoers(5) 的规矩）。
        let continued = line.ends_with('\\');
        let piece = line.trim_end_matches('\\').trim();
        if !joined.is_empty() {
            joined.push(' ');
        }
        joined.push_str(piece);
        if continued {
            continue;
        }
        let statement = std::mem::take(&mut joined);
        parse_sudo_statement(&statement, &mut doc, source);
    }
    doc
}

/// 取 `#include <path>` 这类指令的参数。
///
/// 必须**要求关键字后跟空白**，否则 `#includedir` 会被 `#include` 前缀吃掉 ——
/// 这是实现时实际踩到的坑（单测钉住）。
fn directive_arg<'a>(line: &'a str, keyword: &str) -> Option<&'a str> {
    let rest = line.strip_prefix(keyword)?;
    if !rest.starts_with(char::is_whitespace) {
        return None;
    }
    let arg = rest.trim();
    (!arg.is_empty()).then_some(arg)
}

fn parse_sudo_statement(statement: &str, doc: &mut SudoersDoc, source: &str) {
    let Some((left, right)) = statement.split_once('=') else {
        return;
    };
    let left = left.trim();
    if left.starts_with("Defaults")
        || left.starts_with("User_Alias")
        || left.starts_with("Runas_Alias")
        || left.starts_with("Host_Alias")
        || left.starts_with("Cmnd_Alias")
    {
        if left.contains("_Alias") {
            doc.aliases += 1;
        }
        return;
    }
    let Some(who) = left.split_whitespace().next() else {
        return;
    };
    let mut right = right.trim();
    // `(runas)` 部分不参与判定，但要从命令列表里去掉。
    if right.starts_with('(')
        && let Some(close) = right.find(')')
    {
        right = right[close + 1..].trim();
    }
    let nopasswd = right.to_ascii_uppercase().contains("NOPASSWD:");
    // `NOPASSWD:` / `PASSWD:` 之类的标签去掉后再看命令。
    let commands = right
        .split(',')
        .map(|item| item.trim())
        .map(|item| {
            item.rsplit_once(':')
                .map(|(_, command)| command.trim())
                .unwrap_or(item)
        })
        .collect::<Vec<_>>();
    let all_commands = commands.iter().any(|command| {
        let command = command.to_ascii_uppercase();
        command == "ALL" || command.starts_with("ALL ")
    });
    let raw = statement.split_whitespace().collect::<Vec<_>>().join(" ");
    doc.specs.push(SudoSpec {
        who: who.to_string(),
        raw,
        nopasswd,
        all_commands,
        source: source.to_string(),
    });
}

fn sudoers_finding(top: usize) -> Finding {
    let mut tally = Tally::default();
    let Some(main_text) = tally.read(Path::new("/etc/sudoers")) else {
        // 不存在（未装 sudo）与读不到（非 root 的 0440）是两件事。
        let status = if Path::new("/etc/sudoers").exists() {
            Status::Unknown
        } else {
            Status::Ok
        };
        let detail = if Path::new("/etc/sudoers").exists() {
            "读取 /etc/sudoers 失败（需要 root）"
        } else {
            "未发现 /etc/sudoers（可能未安装 sudo）"
        };
        let mut finding = Finding::new("accounts.sudoers", status, "sudo 授权无法判定", detail)
            .coverage(tally.coverage());
        if status == Status::Unknown {
            finding = finding.limit("以 root 重跑才能看到 sudo 授权");
        }
        return finding;
    };

    let merged = expand_sudoers(&main_text, &mut FsSudoersReader { tally: &mut tally });

    let risky: Vec<&SudoSpec> = merged
        .specs
        .iter()
        .filter(|spec| spec.nopasswd && spec.all_commands && spec.who != "root")
        .collect();
    let all_specs: Vec<&SudoSpec> = merged
        .specs
        .iter()
        .filter(|spec| spec.all_commands)
        .collect();

    let mut rows: Vec<Row> = Vec::new();
    for spec in &risky {
        rows.push(sudoers_row(spec, "NOPASSWD: ALL", "无需口令即可提权"));
    }
    for spec in all_specs
        .iter()
        .filter(|spec| !risky.iter().any(|r| std::ptr::eq(*r, **spec)))
    {
        rows.push(sudoers_row(spec, "ALL", "证据"));
    }
    let (rows, omitted) = truncate_rows(rows, top);

    let (status, title) = if !risky.is_empty() {
        (
            Status::Warn,
            format!("{} 条 NOPASSWD: ALL 授权", risky.len()),
        )
    } else {
        (Status::Ok, "未发现 NOPASSWD 全权授权".to_string())
    };
    let mut detail = format!(
        "规则 {} 条；全权（ALL）{} 条；NOPASSWD 全权 {} 条",
        merged.specs.len(),
        all_specs.len(),
        risky.len()
    );
    if omitted > 0 {
        let _ = std::fmt::Write::write_fmt(&mut detail, format_args!("；另有 {omitted} 条未列出"));
    }
    let mut finding = Finding::new("accounts.sudoers", status, title, detail)
        .rows(rows)
        .coverage(tally.coverage());
    if !risky.is_empty() {
        finding = finding.hint("NOPASSWD: ALL 等于把这台机器的 root 交给该用户：确认是否必须");
    }
    if merged.aliases > 0 {
        finding = finding.limit(format!(
            "含 {} 行别名（User_Alias/Cmnd_Alias）未展开，“没有全权授权”可能是下界",
            merged.aliases
        ));
    }
    finding
}

/// 一条 sudo 规则 → 一行证据，附上它来自哪个文件与那个文件的绝对时间。
fn sudoers_row(spec: &SudoSpec, value: &str, note: &str) -> Row {
    let row = Row::new(spec.raw.clone(), value, note);
    match stamp_of(Path::new(&spec.source)) {
        Some(stamp) => row.stamped(stamp),
        None => row,
    }
}

fn merge_sudoers(into: &mut SudoersDoc, from: SudoersDoc) {
    into.specs.extend(from.specs);
    into.includes.extend(from.includes);
    into.includedirs.extend(from.includedirs);
    into.aliases += from.aliases;
}

/// 读 sudoers 的依赖（`#include` 文件、`#includedir` 目录）。
///
/// 抽成 trait 的目的：**嵌套 include**（sudoers.d 里的文件再 include 另一个文件）
/// 必须用工作队列展开，而队列逻辑要能在不碰真实文件的前提下被测试。
trait SudoersReader {
    fn read(&mut self, path: &str) -> Option<String>;
    fn list(&mut self, dir: &str) -> Vec<String>;
}

struct FsSudoersReader<'a> {
    tally: &'a mut Tally,
}

impl SudoersReader for FsSudoersReader<'_> {
    fn read(&mut self, path: &str) -> Option<String> {
        self.tally.read(Path::new(path))
    }

    fn list(&mut self, dir: &str) -> Vec<String> {
        let Some(entries) = self.tally.list(Path::new(dir)) else {
            return Vec::new();
        };
        let mut files: Vec<String> = entries
            .into_iter()
            .filter(|path| {
                // sudo 忽略带 `.` 的文件名与 `~` 备份（sudoers(5)）。
                let name = path
                    .file_name()
                    .map(|name| name.to_string_lossy().to_string())
                    .unwrap_or_default();
                !name.contains('.') && !name.ends_with('~')
            })
            .map(|path| path.display().to_string())
            .collect();
        files.sort();
        files
    }
}

/// 展开 sudoers 及其 include（多层、防环）。
///
/// `seen` 同时防两件事：同一文件被 include 两次（规则重复）与**环**
/// （`a` include `b`、`b` 又 include `a`）—— 后者会让一个只会读一次的实现永远停不下来。
fn expand_sudoers(main: &str, reader: &mut dyn SudoersReader) -> SudoersDoc {
    let mut merged = parse_sudoers(main, "/etc/sudoers");
    let mut pending_includes: Vec<String> = std::mem::take(&mut merged.includes);
    let mut pending_dirs: Vec<String> = std::mem::take(&mut merged.includedirs);
    let mut seen: BTreeSet<String> = BTreeSet::new();

    // 两个队列必须在**同一个循环**里交替消费：处理目录时新发现的 include 也要接着展开
    // （先跑完 include 队列、再跑目录队列的写法，会漏掉“目录里的文件又 include 别人”）。
    loop {
        if let Some(path) = pending_includes.pop() {
            if !seen.insert(format!("file:{path}")) {
                continue;
            }
            let Some(text) = reader.read(&path) else {
                continue;
            };
            let doc = parse_sudoers(&text, &path);
            pending_includes.extend(doc.includes.iter().cloned());
            pending_dirs.extend(doc.includedirs.iter().cloned());
            merge_sudoers(&mut merged, doc);
            continue;
        }
        if let Some(dir) = pending_dirs.pop() {
            if !seen.insert(format!("dir:{dir}")) {
                continue;
            }
            for file in reader.list(&dir) {
                if !seen.insert(format!("file:{file}")) {
                    continue;
                }
                let Some(text) = reader.read(&file) else {
                    continue;
                };
                let doc = parse_sudoers(&text, &file);
                pending_includes.extend(doc.includes.iter().cloned());
                pending_dirs.extend(doc.includedirs.iter().cloned());
                merge_sudoers(&mut merged, doc);
            }
            continue;
        }
        break;
    }

    merged
}

// ---------------------------------------------------------------------------
// authorized_keys
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
struct KeyEntry {
    key_type: String,
    /// `SHA256:<base64>`，与 `ssh-keygen -lf` / sshd 日志一致；正文解码失败时是 `None`。
    fingerprint: Option<String>,
    comment: String,
    /// 选项里带了 `command=`（登录后只能跑指定命令）。
    option_command: bool,
    /// 选项里带了 `from=`（限制来源地址）。
    option_from: bool,
}

/// key type 的共同前缀（含证书类型与 FIDO 的 `sk-` 类型）。
const KEY_TYPE_PREFIXES: &[&str] = &["ssh-", "ecdsa-", "sk-"];
/// 注释最多回传多少个字符（注释是文件里任意文本，可能是攻击者写的）。
const MAX_COMMENT_CHARS: usize = 60;

/// 解析 `authorized_keys`。**正文只在解析过程中存在**，算完指纹立刻丢弃。
fn parse_authorized_keys(text: &str) -> Vec<KeyEntry> {
    text.lines().filter_map(parse_key_line).collect()
}

/// 解析一行：`[选项] <类型> <正文> [注释]`。
///
/// 为什么不用 `split_whitespace` 的下标：选项值里可以带空格（`command="/bin/sh -c …"`），
/// 而正文是**类型之后第一个 token**（旧实现用“长度 > 20”猜正文，会把长注释当正文丢掉）。
fn parse_key_line(line: &str) -> Option<KeyEntry> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let (options, key_type, rest) = split_key_line(line)?;
    let (body, comment) = rest.split_once(char::is_whitespace).unwrap_or((rest, ""));
    if body.is_empty() {
        return None;
    }
    Some(KeyEntry {
        key_type: key_type.to_string(),
        fingerprint: key_fingerprint(body),
        comment: clean_comment(comment),
        option_command: has_option(options, "command"),
        option_from: has_option(options, "from"),
    })
}

/// 切出 `(选项前缀, 类型, 类型之后的剩余)`。
///
/// 只在**引号外**的行首/空白之后认类型：选项值里可能出现 `ssh-…` 之类的字样。
fn split_key_line(line: &str) -> Option<(&str, &str, &str)> {
    let mut at_boundary = true;
    let mut quoted = false;
    let mut escaped = false;
    for (index, character) in line.char_indices() {
        match character {
            '\\' if quoted => {
                escaped = true;
                at_boundary = false;
            }
            '"' if !escaped => {
                quoted = !quoted;
                at_boundary = false;
            }
            _ if escaped => {
                escaped = false;
                at_boundary = false;
            }
            _ => {
                if !quoted && at_boundary && !character.is_whitespace() {
                    let rest = &line[index..];
                    if KEY_TYPE_PREFIXES
                        .iter()
                        .any(|prefix| rest.starts_with(prefix))
                    {
                        // 类型后面必须还有正文；没有就不是一行合法的 key。
                        let end = rest.find(char::is_whitespace)?;
                        return Some((
                            line[..index].trim(),
                            &rest[..end],
                            rest[end..].trim_start(),
                        ));
                    }
                }
                at_boundary = character.is_whitespace();
            }
        }
    }
    None
}

/// 公钥指纹：`SHA256:<base64(sha256(正文解码后的 blob))>`（无 padding）。
///
/// 与 `ssh-keygen -lf`、sshd 的 `Accepted publickey … SHA256:…` 完全一致。
fn key_fingerprint(body: &str) -> Option<String> {
    use base64::Engine as _;
    use sha2::Digest as _;
    let blob = base64::engine::general_purpose::STANDARD
        .decode(body)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(body))
        .ok()?;
    let digest = sha2::Sha256::digest(&blob);
    Some(format!(
        "SHA256:{}",
        base64::engine::general_purpose::STANDARD_NO_PAD.encode(digest)
    ))
}

/// 选项前缀里有没有 `name=…`。
///
/// 按**引号外的逗号**切选项，避免 `environment="X=command=…"` 这种值里的关键字被误判。
fn has_option(options: &str, name: &str) -> bool {
    let is_match = |piece: &str| {
        piece
            .trim()
            .strip_prefix(name)
            .is_some_and(|rest| rest.trim_start().starts_with('='))
    };
    let mut start = 0usize;
    let mut quoted = false;
    let mut escaped = false;
    for (index, character) in options.char_indices() {
        match character {
            '\\' if quoted => escaped = true,
            '"' if !escaped => quoted = !quoted,
            _ if escaped => escaped = false,
            ',' if !quoted => {
                if is_match(&options[start..index]) {
                    return true;
                }
                start = index + 1;
            }
            _ => {}
        }
    }
    is_match(&options[start..])
}

/// 注释是文件里的任意文本（可能是攻击者写的）：截断并去掉控制字符，
/// 否则会被原样写进终端（转义序列注入）。
fn clean_comment(comment: &str) -> String {
    comment
        .chars()
        .filter(|character| !character.is_control())
        .take(MAX_COMMENT_CHARS)
        .collect()
}

/// 读一个 `authorized_keys`。`checked` 由“检查过的家目录数”计（见 [`keys_finding`]），
/// 所以这里只记 `denied` / `skipped`，避免同一个文件被计两次。
fn read_key_file(path: &Path, tally: &mut Tally) -> Option<String> {
    match fs::read_to_string(path) {
        Ok(text) => Some(text),
        Err(err) => {
            if err.kind() == io::ErrorKind::PermissionDenied {
                tally.denied += 1;
            } else if err.kind() != io::ErrorKind::NotFound {
                tally.skipped += 1;
            }
            None
        }
    }
}

/// `accounts.keys` 的一行 + 排序键。
struct KeyRow {
    /// 符号链接本身是 WARN 证据：不能因为 `top` 截断而排在普通 key 后面被丢掉。
    symlink: bool,
    /// 文件 mtime（同一文件里的 key 相同）；`authorized_keys` 没有逐条时间戳。
    mtime: Option<SystemTime>,
    row: Row,
}

impl KeyRow {
    /// 符号链接优先，其余按文件 mtime 倒序（追加 key 会改文件 mtime）。
    fn sort_key(
        &self,
    ) -> (
        std::cmp::Reverse<bool>,
        std::cmp::Reverse<Option<SystemTime>>,
    ) {
        (
            std::cmp::Reverse(self.symlink),
            std::cmp::Reverse(self.mtime),
        )
    }
}

fn sort_key_rows(rows: &mut [KeyRow]) {
    rows.sort_by_key(KeyRow::sort_key);
}

fn keys_finding(top: usize) -> Finding {
    let mut tally = Tally::default();
    let Some(passwd_text) = tally.read(Path::new("/etc/passwd")) else {
        return Finding::new(
            "accounts.keys",
            Status::Unknown,
            "授权密钥无法判定",
            "读取 /etc/passwd 失败",
        )
        .coverage(tally.coverage());
    };
    let users = parse_passwd(&passwd_text);

    // 每把公钥一行。`mtime` 只用来排序（不是回传值）：`authorized_keys`
    // 没有逐条时间戳，同一文件里的 key 只能共享文件时间。
    let mut rows: Vec<KeyRow> = Vec::new();
    let mut homes = 0usize;
    let mut users_with_keys = 0usize;
    let mut total_keys = 0usize;
    let mut capped = 0usize;
    let mut recent_files = 0usize;
    let mut symlinks = 0usize;

    for user in &users {
        if !user.home.starts_with('/') || user.home == "/" {
            continue;
        }
        homes += 1;
        let path = Path::new(&user.home).join(".ssh/authorized_keys");
        let Some(metadata) = metadata_of(&path) else {
            // 大多数用户没有 `.ssh/authorized_keys` —— 这是常态，不是“跳过”。
            continue;
        };
        if metadata.is_symlink() {
            // 符号链接本身是证据（可以指向别处，或成为跨用户的跳板）。
            symlinks += 1;
            rows.push(KeyRow {
                symlink: true,
                mtime: None,
                row: Row::new(user.name.clone(), "符号链接", "authorized_keys 是符号链接")
                    .stamped(stamp(&path, &metadata)),
            });
            tally.checked += 1;
            continue;
        }
        if metadata.len() > MAX_KEY_FILE_BYTES {
            tally.skipped += 1;
            continue;
        }
        let Some(text) = read_key_file(&path, &mut tally) else {
            continue;
        };
        let entries = parse_authorized_keys(&text);
        if entries.is_empty() {
            continue;
        }
        users_with_keys += 1;
        total_keys += entries.len();
        capped += entries.len().saturating_sub(MAX_KEY_ENTRIES);
        if age_days(&metadata).is_some_and(|days| days <= RECENT_DAYS) {
            recent_files += 1;
        }
        let modified = metadata.modified().ok();
        let stamp = stamp(&path, &metadata);
        for entry in entries.iter().take(MAX_KEY_ENTRIES) {
            rows.push(KeyRow {
                symlink: false,
                mtime: modified,
                row: key_row(&user.name, entry, &stamp),
            });
        }
    }

    sort_key_rows(&mut rows);
    let rows: Vec<Row> = rows.into_iter().map(|item| item.row).collect();
    let (rows, omitted_by_top) = truncate_rows(rows, top);
    let omitted = capped + omitted_by_top;

    let (status, title) = if symlinks > 0 {
        (
            Status::Warn,
            format!("{symlinks} 个 authorized_keys 是符号链接"),
        )
    } else if recent_files > 0 {
        (
            Status::Warn,
            format!("{recent_files} 个 authorized_keys 近 {RECENT_DAYS} 天有变更"),
        )
    } else if total_keys > 0 {
        (Status::Ok, "授权密钥已列出".to_string())
    } else {
        (Status::Ok, "未发现 authorized_keys".to_string())
    };
    let mut detail = format!(
        "{users_with_keys} 个用户配置了授权密钥，共 {total_keys} 条；近 {RECENT_DAYS} 天有变更 {recent_files} 个"
    );
    if omitted > 0 {
        let _ = std::fmt::Write::write_fmt(&mut detail, format_args!("；另有 {omitted} 条未列出"));
    }
    let mut finding = Finding::new("accounts.keys", status, title, detail)
        .rows(rows)
        .coverage(crate::investigate::Coverage::new(
            homes,
            tally.denied,
            tally.skipped,
        ));
    if recent_files > 0 {
        finding = finding.hint("新增 key 常是合法运维，也常是后门：确认每个新 key 的来源");
    }
    finding
        .limit("只读 `~/.ssh/authorized_keys`；sshd 的自定义 AuthorizedKeysFile 未覆盖")
        .limit("密钥正文永不回传（只给类型、注释与 `SHA256:` 指纹）")
        .limit("`authorized_keys` 没有逐条时间戳：mtime/ctime 是文件的（追加一把 key 就会变）")
        .limit(format!("单个文件超过 {MAX_KEY_ENTRIES} 条已截断"))
}

/// 一把公钥 → 一行证据：用户 / `SHA256:` 指纹 / 类型·注释·选项 / 来源文件与时间。
fn key_row(user: &str, entry: &KeyEntry, stamp: &crate::investigate::FileStamp) -> Row {
    let mut note = entry.key_type.clone();
    if !entry.comment.is_empty() {
        note.push_str(" · ");
        note.push_str(&entry.comment);
    }
    if entry.option_command {
        note.push_str(" · command=");
    }
    if entry.option_from {
        note.push_str(" · from=");
    }
    let value = match &entry.fingerprint {
        Some(fingerprint) => fingerprint.clone(),
        None => {
            note.push_str(" · 正文无法解码（指纹缺失）");
            "unparsable".to_string()
        }
    };
    Row::new(user, value, note).stamped(stamp.clone())
}

// ---------------------------------------------------------------------------
// sshd 生效配置
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
struct SshdValues {
    /// 指令名（小写）→ (值, 来源文件)。
    values: BTreeMap<String, (String, String)>,
}

/// 按 sshd_config(5) 的语义求值：**首个取值生效**（不是“后者覆盖”），
/// `Include` 在原位置展开，遇到 `Match` 即停止取全局值。
///
/// 这一点很容易写反：大多数配置是“后者覆盖”，OpenSSH 恰恰相反。
/// 发行版把 `Include /etc/ssh/sshd_config.d/*.conf` 放在文件顶部，于是 drop-in 优先。
fn collect_sshd(
    path: &Path,
    values: &mut SshdValues,
    tally: &mut Tally,
    seen: &mut HashSet<PathBuf>,
    depth: usize,
) {
    if depth > MAX_INCLUDE_DEPTH || !seen.insert(path.to_path_buf()) {
        return;
    }
    let Some(text) = tally.read(path) else {
        return;
    };
    apply_sshd_text(&text, path, values, tally, seen, depth);
}

/// 把一个 sshd 配置文件的行并入生效值。抽成独立函数是为了能直接测“首个取值生效”
/// 与“`Match` 之后停”这两条语义，不用造临时文件。
fn apply_sshd_text(
    text: &str,
    source: &Path,
    values: &mut SshdValues,
    tally: &mut Tally,
    seen: &mut HashSet<PathBuf>,
    depth: usize,
) {
    let base = source.parent().unwrap_or_else(|| Path::new("/"));
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.splitn(2, char::is_whitespace);
        let Some(key) = parts.next() else { continue };
        let key = key.to_ascii_lowercase();
        let value = parts.next().unwrap_or("").trim();
        if key == "match" {
            // 之后是条件块：不属于“全局生效值”，本版不求值。
            return;
        }
        if key == "include" {
            for included in expand_include(value, base) {
                collect_sshd(&included, values, tally, seen, depth + 1);
            }
            continue;
        }
        let source = source.display().to_string();
        values
            .values
            .entry(key)
            .or_insert_with(|| (value.to_string(), source));
    }
}

/// `Include` 的路径可以是相对 `/etc/ssh` 的（sshd_config(5)）；相对路径按**当前文件所在目录**解。
fn resolve_include(pattern: &str, base: &Path) -> PathBuf {
    let path = Path::new(pattern.trim());
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    }
}

/// 单星号通配（sshd/sudo 目录里的现实形态：`dir/*.conf`）。
fn glob_matches(pattern: &str, name: &str) -> bool {
    match pattern.split_once('*') {
        None => pattern == name,
        Some((prefix, suffix)) => {
            name.len() >= prefix.len() + suffix.len()
                && name.starts_with(prefix)
                && name.ends_with(suffix)
        }
    }
}

/// 展开 `Include`：只支持“目录 + 单星号”这种现实形态（如 `/etc/ssh/sshd_config.d/*.conf`）。
fn expand_include(pattern: &str, base: &Path) -> Vec<PathBuf> {
    let path = resolve_include(pattern, base);
    let path = path.as_path();
    let Some(parent) = path.parent() else {
        return Vec::new();
    };
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return Vec::new();
    };
    if !name.contains('*') {
        return vec![path.to_path_buf()];
    }
    let Ok(entries) = fs::read_dir(parent) else {
        return Vec::new();
    };
    let mut out: Vec<PathBuf> = entries
        .flatten()
        .filter(|entry| glob_matches(name, &entry.file_name().to_string_lossy()))
        .map(|entry| entry.path())
        .collect();
    out.sort();
    out
}

fn ssh_finding() -> Finding {
    let mut tally = Tally::default();
    let main = Path::new("/etc/ssh/sshd_config");
    if !main.exists() {
        // “没装 sshd”是一项**检查结果**，不是“零覆盖”：记一次 checked，
        // 否则这一节的 coverage 会因为全 0 而被省略，前端就看不出“这节到底看没看过”。
        tally.checked += 1;
        return Finding::new(
            "accounts.ssh",
            Status::Ok,
            "未安装 OpenSSH 服务端",
            "/etc/ssh/sshd_config 不存在",
        )
        .coverage(tally.coverage());
    }
    let mut values = SshdValues::default();
    let mut seen = HashSet::new();
    collect_sshd(main, &mut values, &mut tally, &mut seen, 0);
    if values.values.is_empty() {
        return Finding::new(
            "accounts.ssh",
            Status::Unknown,
            "SSH 配置无法判定",
            "读取 /etc/ssh/sshd_config 失败",
        )
        .coverage(tally.coverage())
        .limit("以 root 重跑才完整");
    }

    let lookup = |key: &str, default: &str| -> (String, String) {
        values
            .values
            .get(key)
            .cloned()
            .unwrap_or_else(|| (default.to_string(), "默认值".to_string()))
    };
    let (root_login, root_source) = lookup("permitrootlogin", "prohibit-password");
    let (passwords, password_source) = lookup("passwordauthentication", "yes");
    let (empty, empty_source) = lookup("permitemptypasswords", "no");
    let (pubkey, pubkey_source) = lookup("pubkeyauthentication", "yes");

    let root_allows_login = matches!(
        root_login.as_str(),
        "yes" | "without-password" | "prohibit-password"
    );
    let (status, title) = if empty.eq_ignore_ascii_case("yes") {
        (Status::Fail, "允许空口令登录".to_string())
    } else if root_login.eq_ignore_ascii_case("yes") {
        (Status::Warn, "允许 root 直接登录".to_string())
    } else {
        (Status::Ok, "SSH 登录策略未发现高风险项".to_string())
    };

    let rows = vec![
        Row::new("PermitRootLogin", root_login.clone(), root_source),
        Row::new("PasswordAuthentication", passwords.clone(), password_source),
        Row::new("PermitEmptyPasswords", empty.clone(), empty_source),
        Row::new("PubkeyAuthentication", pubkey, pubkey_source),
    ];
    let detail = format!(
        "root 登录：{}；口令登录：{}；空口令：{}",
        root_login, passwords, empty
    );
    let mut finding = Finding::new("accounts.ssh", status, title, detail)
        .rows(rows)
        .coverage(tally.coverage());
    if root_allows_login && root_login.eq_ignore_ascii_case("yes") {
        finding = finding.limit("root 直接登录 + 口令登录同时开启时，暴力破解就是直达 root 的路径");
    }
    if status == Status::Fail {
        finding = finding.hint("空口令 + 可达的 22 端口 = 直接接管：先 `PermitEmptyPasswords no`");
    }
    finding
        .limit("按 sshd_config(5) 的“首个取值生效”求值；`Match` 块未求值")
        .limit("不 exec `sshd -T`：运行时生效值可能被命令行参数覆盖")
}

// ---------------------------------------------------------------------------
// 工具
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passwd_parsing_skips_comments_and_nis_lines() {
        let text = "# comment\n+\n-\nroot:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1::/usr/sbin:/usr/sbin/nologin\n";
        let entries = parse_passwd(text);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].name, "root");
        assert_eq!(entries[0].uid, 0);
        assert!(is_login_shell(&entries[0].shell));
        assert!(!is_login_shell(&entries[1].shell));
    }

    #[test]
    fn password_classification_never_needs_the_hash() {
        assert_eq!(classify_password(""), PasswordKind::None);
        assert_eq!(classify_password("!"), PasswordKind::Locked);
        assert_eq!(classify_password("*"), PasswordKind::Locked);
        assert_eq!(
            classify_password("$6$abcdefgh$0123456789abcdefghijklmnopqrstuvwxyz"),
            PasswordKind::Set
        );
    }

    #[test]
    fn shadow_lines_map_to_kinds() {
        let shadow = parse_shadow(
            "root:$6$abcdefgh$0123:19000:0:99999:7:::\n\
             empty::19000:0:99999:7:::\n\
             locked:!$6$abcdefgh$0123:19000:0:99999:7:::\n",
        );
        assert_eq!(shadow["root"], PasswordKind::Set);
        assert_eq!(shadow["empty"], PasswordKind::None);
        assert_eq!(shadow["locked"], PasswordKind::Locked);
    }

    #[test]
    fn non_login_shells_are_recognised() {
        for shell in [
            "",
            "/bin/false",
            "/usr/bin/false",
            "/bin/nologin",
            "/usr/sbin/nologin",
            "/sbin/nologin",
            "/bin/sync",
        ] {
            assert!(!is_login_shell(shell), "{shell} 不应算可登录 shell");
        }
        for shell in ["/bin/bash", "/bin/zsh", "/usr/bin/fish"] {
            assert!(is_login_shell(shell), "{shell} 应算可登录 shell");
        }
    }

    #[test]
    fn sudoers_finds_nopasswd_all_but_not_plain_all() {
        let doc = parse_sudoers(
            "Defaults env_reset\n\
             User_Alias OPS = alice\n\
             deploy ALL=(ALL) NOPASSWD: ALL\n\
             alice ALL=(ALL) /usr/bin/systemctl\n\
             %wheel ALL=(ALL) ALL\n",
            "/etc/sudoers",
        );
        assert_eq!(doc.aliases, 1);
        let risky: Vec<&SudoSpec> = doc
            .specs
            .iter()
            .filter(|spec| spec.nopasswd && spec.all_commands)
            .collect();
        assert_eq!(risky.len(), 1);
        assert_eq!(risky[0].who, "deploy");
        // `%wheel ALL=(ALL) ALL` 是全权但不需要口令 —— 不算 NOPASSWD。
        assert_eq!(doc.specs.iter().filter(|spec| spec.all_commands).count(), 2);
    }

    #[test]
    fn sudoers_honours_line_continuations_and_includes() {
        let doc = parse_sudoers(
            "#includedir /etc/sudoers.d\n\
             deploy ALL=(ALL) \\\n   NOPASSWD: ALL\n",
            "/etc/sudoers",
        );
        assert_eq!(doc.includedirs, vec!["/etc/sudoers.d".to_string()]);
        assert_eq!(doc.specs.len(), 1);
        assert!(doc.specs[0].nopasswd && doc.specs[0].all_commands);
    }

    const TEST_KEY: &str = "AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";
    /// `ssh-keygen -lf` 对 `TEST_KEY` 的输出（去掉长度与注释）。
    const TEST_FINGERPRINT: &str = "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU";
    /// 另一把 RSA 公钥：指纹格式对非 ed25519 类型同样成立。
    const TEST_RSA_KEY: &str = "AAAAB3NzaC1yc2EAAAADAQABAAABAQDXg9bG1WjkYn411sPBpxVh3m096a7JOakwkFcE9Wq69vDU5OYvut6chmjKgBHTl7bTTznCB349fkyWpgvZzVRuCnOaiQNbc4StZhHzoButLL9na51t2D7ECRP37ng6S6lM+ee9AVZ1bUgdw8YTd/TioArvg0BapgUNNT64lvaGsOEysKQDVR6iuhY5lzqKD2kfYQhTZIlCU+j3rDRZcKSakQSoU27403/Pwz5QACXs21wcpMy2tfc2qMUUoJuqX3+7RVdiftDP3qBxBqRPIsjRmJNFmn0/1bviFqjaExCYlU2GQB6gCmV2Dxx45DscVmfs3nkk3MPcMrxLoWj4Av+L";
    /// `ssh-keygen -lf` 对 `TEST_RSA_KEY` 的输出。
    const TEST_RSA_FINGERPRINT: &str = "SHA256:ewx1p2xXcU73Jy+ghoOFGGPpd6dTmj42w3d/Wg1Q+ao";

    #[test]
    fn authorized_keys_rows_keep_type_comment_and_fingerprint_but_never_the_body() {
        let text = format!(
            "# comment\n\
             ssh-ed25519 {TEST_KEY} dev@laptop\n\
             from=\"10.0.0.0/8\",command=\"/bin/true\" ssh-ed25519 {TEST_KEY} ops@jump\n"
        );
        let entries = parse_authorized_keys(&text);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].key_type, "ssh-ed25519");
        assert_eq!(entries[0].comment, "dev@laptop");
        assert_eq!(entries[0].fingerprint.as_deref(), Some(TEST_FINGERPRINT));
        assert!(!entries[0].option_command && !entries[0].option_from);
        assert!(entries[1].option_command && entries[1].option_from);
        assert_eq!(entries[1].comment, "ops@jump");
        // 正文永远不进结构（含 `Debug` 输出）。
        assert!(!format!("{entries:?}").contains(TEST_KEY));
    }

    #[test]
    fn fingerprint_matches_ssh_keygen_for_a_known_key() {
        // `ssh-keygen -lf`：256 SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU … (ED25519)
        let entries = parse_authorized_keys(&format!("ssh-ed25519 {TEST_KEY} dev@laptop\n"));
        assert_eq!(entries[0].fingerprint.as_deref(), Some(TEST_FINGERPRINT));
    }

    #[test]
    fn fingerprint_works_for_rsa_keys_too() {
        // `ssh-keygen -lf`：2048 SHA256:ewx1p2xXcU73Jy+ghoOFGGPpd6dTmj42w3d/Wg1Q+ao … (RSA)
        let entries = parse_authorized_keys(&format!("ssh-rsa {TEST_RSA_KEY} rsa@test\n"));
        assert_eq!(entries[0].key_type, "ssh-rsa");
        assert_eq!(
            entries[0].fingerprint.as_deref(),
            Some(TEST_RSA_FINGERPRINT)
        );
    }

    #[test]
    fn long_single_word_comments_are_kept_and_truncated() {
        // 旧实现用“长度 > 20 且全是正文合法字符”猜正文，会把这类注释当正文丢掉。
        let comment = "deploy-key-for-ci-runner-".repeat(8);
        let entries = parse_authorized_keys(&format!("ssh-ed25519 {TEST_KEY} {comment}\n"));
        assert_eq!(entries.len(), 1);
        assert!(entries[0].comment.starts_with("deploy-key-for-ci-runner-"));
        assert_eq!(entries[0].comment.chars().count(), MAX_COMMENT_CHARS);
    }

    #[test]
    fn undecodable_bodies_keep_the_row_without_a_fingerprint() {
        let entries = parse_authorized_keys("ssh-rsa !!!not-base64!!! ops@jump\n");
        assert_eq!(entries.len(), 1, "解析不了的正文也是证据，不能静默丢行");
        assert_eq!(entries[0].fingerprint, None);
        assert_eq!(entries[0].comment, "ops@jump");
    }

    #[test]
    fn options_are_split_outside_quotes_only() {
        let text = format!(
            "command=\"/bin/sh -c 'a,b'\",from=\"10.0.0.0/8\" ssh-ed25519 {TEST_KEY} ops@jump\n"
        );
        let entries = parse_authorized_keys(&text);
        assert!(entries[0].option_command, "引号里的逗号不能把选项切开");
        assert!(entries[0].option_from);

        // 选项值里的关键字不是选项本身。
        let text = format!("environment=\"X=command=y\" ssh-ed25519 {TEST_KEY} ops@jump\n");
        let entries = parse_authorized_keys(&text);
        assert!(!entries[0].option_command);
    }

    #[test]
    fn option_names_must_match_exactly() {
        // `no-from` 不是 `from`；关键字与 `=` 之间有空格仍算这个选项。
        let text = format!("no-pty,no-from=1,command =\"/bin/true\" ssh-ed25519 {TEST_KEY} a\n");
        let entries = parse_authorized_keys(&text);
        assert!(entries[0].option_command);
        assert!(!entries[0].option_from);
    }

    #[test]
    fn comments_drop_control_characters() {
        // 注释是文件里的任意文本：ESC / tab 不能原样进终端。
        let text = format!("ssh-ed25519 {TEST_KEY} good\u{1b}[31mbad\tend\n");
        let entries = parse_authorized_keys(&text);
        assert_eq!(entries[0].comment, "good[31mbadend");
    }

    #[test]
    fn a_key_without_a_comment_or_body_boundary_is_handled() {
        let entries = parse_authorized_keys(&format!("ssh-ed25519 {TEST_KEY}\n"));
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].comment, "");

        // 只有类型、没有正文：不是一行合法 key，不能凭空造一条。
        assert!(parse_authorized_keys("ssh-ed25519\n").is_empty());
        assert!(parse_authorized_keys("ssh-ed25519   \n").is_empty());
    }

    #[test]
    fn key_rows_carry_fingerprint_options_and_stamp() {
        let stamp = crate::investigate::FileStamp {
            source: "/root/.ssh/authorized_keys".to_string(),
            mtime: Some("2026-12-10T04:17:59Z".to_string()),
            ctime: None,
        };
        let entry = KeyEntry {
            key_type: "ssh-ed25519".to_string(),
            fingerprint: Some(TEST_FINGERPRINT.to_string()),
            comment: "ops@laptop".to_string(),
            option_command: true,
            option_from: false,
        };
        let row = key_row("root", &entry, &stamp);
        assert_eq!(row.label, "root");
        assert_eq!(row.value, TEST_FINGERPRINT);
        assert!(row.note.contains("ssh-ed25519 · ops@laptop"));
        assert!(row.note.contains("command="));
        assert!(!row.note.contains("from="));
        assert_eq!(row.source.as_deref(), Some("/root/.ssh/authorized_keys"));
        assert_eq!(row.mtime.as_deref(), Some("2026-12-10T04:17:59Z"));
        assert_eq!(row.ctime, None);
    }

    #[test]
    fn undecodable_keys_are_marked_in_the_row() {
        let entry = KeyEntry {
            key_type: "ssh-rsa".to_string(),
            fingerprint: None,
            comment: String::new(),
            option_command: false,
            option_from: false,
        };
        let stamp = crate::investigate::FileStamp {
            source: "/home/ops/.ssh/authorized_keys".to_string(),
            mtime: None,
            ctime: None,
        };
        let row = key_row("ops", &entry, &stamp);
        assert_eq!(row.value, "unparsable");
        assert!(row.note.contains("正文无法解码（指纹缺失）"));
        assert_eq!(
            row.source.as_deref(),
            Some("/home/ops/.ssh/authorized_keys")
        );
        assert_eq!(row.mtime, None);
    }

    #[test]
    fn symlink_rows_sort_before_keys_and_newer_files_first() {
        fn row(label: &str) -> Row {
            Row::new(label, "v", "n")
        }
        let at = |secs: u64| Some(std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs));
        let mut rows = vec![
            KeyRow {
                symlink: false,
                mtime: None,
                row: row("no-time"),
            },
            KeyRow {
                symlink: true,
                mtime: None,
                row: row("link"),
            },
            KeyRow {
                symlink: false,
                mtime: at(10),
                row: row("new"),
            },
            KeyRow {
                symlink: false,
                mtime: at(5),
                row: row("old"),
            },
        ];
        sort_key_rows(&mut rows);
        let labels: Vec<&str> = rows.iter().map(|item| item.row.label.as_str()).collect();
        assert_eq!(labels, ["link", "new", "old", "no-time"]);
    }

    #[test]
    fn sudoers_rules_keep_the_file_they_came_from() {
        let mut files = BTreeMap::new();
        files.insert(
            "/etc/sudoers.d/10-deploy".to_string(),
            "deploy ALL=(ALL) NOPASSWD: ALL\n".to_string(),
        );
        let mut dirs = BTreeMap::new();
        dirs.insert(
            "/etc/sudoers.d".to_string(),
            vec!["/etc/sudoers.d/10-deploy".to_string()],
        );
        let mut reader = MapReader { files, dirs };
        let doc = expand_sudoers("#includedir /etc/sudoers.d\n", &mut reader);
        let spec = doc
            .specs
            .iter()
            .find(|spec| spec.who == "deploy")
            .expect("include 里的规则必须被展开");
        assert_eq!(spec.source, "/etc/sudoers.d/10-deploy");

        let doc = parse_sudoers("deploy ALL=(ALL) ALL\n", "/etc/sudoers");
        assert_eq!(doc.specs[0].source, "/etc/sudoers");
    }

    #[test]
    fn sshd_first_value_wins_and_match_stops_the_global_scope() {
        let mut values = SshdValues::default();
        let mut tally = Tally::default();
        let mut seen = HashSet::new();
        let text = "PermitRootLogin no\n\
                    PermitRootLogin yes\n\
                    Match User backup\n\
                    PermitRootLogin yes\n";
        apply_sshd_text(
            text,
            Path::new("/etc/ssh/sshd_config"),
            &mut values,
            &mut tally,
            &mut seen,
            0,
        );
        // 首个取值生效（不是“后者覆盖”），Match 之后的 `yes` 不算全局值。
        assert_eq!(values.values["permitrootlogin"].0, "no");
        assert_eq!(values.values["permitrootlogin"].1, "/etc/ssh/sshd_config");
    }

    #[test]
    fn sshd_relative_include_is_resolved_from_the_config_dir() {
        assert_eq!(
            resolve_include("sshd_config.d/*.conf", Path::new("/etc/ssh")),
            PathBuf::from("/etc/ssh/sshd_config.d/*.conf")
        );
        assert_eq!(
            resolve_include("/etc/ssh/sshd_config.d/*.conf", Path::new("/etc/ssh")),
            PathBuf::from("/etc/ssh/sshd_config.d/*.conf")
        );
    }

    #[test]
    fn sshd_reports_the_default_when_nothing_is_configured() {
        let mut values = SshdValues::default();
        let mut tally = Tally::default();
        let mut seen = HashSet::new();
        apply_sshd_text(
            "# empty\n",
            Path::new("/etc/ssh/sshd_config"),
            &mut values,
            &mut tally,
            &mut seen,
            0,
        );
        assert!(values.values.is_empty());
    }

    struct MapReader {
        files: BTreeMap<String, String>,
        dirs: BTreeMap<String, Vec<String>>,
    }

    impl SudoersReader for MapReader {
        fn read(&mut self, path: &str) -> Option<String> {
            self.files.get(path).cloned()
        }

        fn list(&mut self, dir: &str) -> Vec<String> {
            self.dirs.get(dir).cloned().unwrap_or_default()
        }
    }

    #[test]
    fn sudoers_expands_nested_includes_and_survives_cycles() {
        let mut files = BTreeMap::new();
        files.insert(
            "/etc/sudoers.d/10-a".to_string(),
            "#include /etc/sudoers.d/20-b\n".to_string(),
        );
        files.insert(
            "/etc/sudoers.d/20-b".to_string(),
            "deploy ALL=(ALL) NOPASSWD: ALL\n#include /etc/sudoers.d/10-a\n".to_string(),
        );
        let mut dirs = BTreeMap::new();
        dirs.insert(
            "/etc/sudoers.d".to_string(),
            vec!["/etc/sudoers.d/10-a".to_string()],
        );
        let mut reader = MapReader { files, dirs };
        let doc = expand_sudoers("#includedir /etc/sudoers.d\n", &mut reader);
        assert!(
            doc.specs
                .iter()
                .any(|spec| spec.who == "deploy" && spec.nopasswd && spec.all_commands),
            "嵌套 include 里的规则必须被展开: {:?}",
            doc.specs
        );
    }

    #[test]
    fn include_globs_match_one_star() {
        assert!(glob_matches("*.conf", "10-hardening.conf"));
        assert!(glob_matches("sshd_config.d_*", "sshd_config.d_50"));
        assert!(!glob_matches("*.conf", "10-hardening.conf.disabled"));
        assert!(!glob_matches("*.conf", "10-hardening"));
    }
}

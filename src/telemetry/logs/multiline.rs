//! 行 → 记录的折叠：把**读法**翻成边界信号，算法本体在 `wist_shared::records`。
//!
//! 边界界定（"最后一条悬着""起点不发半条""到限封口"）是可复用的，**不在本仓**：
//! 见 `wist_shared::records`。这里只留两件本仓特有的事：
//!
//! 1. **把读法翻成信号**：[`delimiter_policy`]（`indented` / `mysql_slow` / `container_cri`）；
//! 2. **管时序**：什么时候该到期封口 —— 那要接读取循环的节奏，所以在
//!    `files/multiline_support.rs` 里（空闲到点 / 轮转 / 截断 / 停机）。
//!
//! `postgres_csv` 是个例外：它的边界取决于**跨行的引号状态**，不是“这一行长什么样”，
//! 所以它没有 [`records::Boundary`] 信号，走 `multiline_support.rs` 里的 CSV 状态机。
//!
//! 为什么 `none` 不走界定器：一行一条**根本不用推断边界**，也就没有"最后一条悬着"
//! 那半拍到一秒的延迟、也不必存一份未封口状态。让它也过界定器只是白白给每条日志加上这些。

use wist_shared::records;

/// 单条记录的累积上限（行数 / 字节数，先到者胜）。
///
/// 取值依据实测：`/var/log/install.log` 上最长的一条多行记录 **190 行 / 9079 字节**，
/// 多行记录行数 p99 = 32 / p999 = 56。这里留了足够余量，同时给"永不结束的缩进块"一个上界 ——
/// 不给上界就等于把内存交给日志内容决定。
pub const MAX_RECORD_LINES: usize = 1000;
pub const MAX_RECORD_BYTES: usize = 1 << 20;

/// 折叠用的上限（给界定器）。
pub const FOLD_LIMITS: records::Limits = records::Limits {
    max_lines: MAX_RECORD_LINES,
    max_bytes: MAX_RECORD_BYTES,
};

/// 采集来源声明的**读法**（目录里 `[[units.sources]] multiline`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MultilineMode {
    /// 一行一条（默认）。
    None,
    /// 行首缩进/制表符是上一条的续行。
    IndentedContinuation,
    /// MySQL slow log：`# Time:` 起块，下一条 `# Time:` 或空闲超时封口。
    MysqlSlow,
    /// PostgreSQL csvlog：一条记录是一行 CSV，**引号外**的换行才切。
    PostgresCsv,
    /// kubelet `/var/log/containers` 的 CRI 容器日志：按**应用自己的头部**切记录。
    ///
    /// 为什么不能用 CRI 的 `F`：`F` 只说“这一行写完了”，一次事务状态输出会被写成
    /// 很多条 `F` 行（`code: OK` / `msg: ""` / `}` …），按 `F` 切会把一条日志切成几十条。
    ContainerCri,
}

/// 读法词表：配置名 → 读法。
///
/// 词表只在这里写一遍，[`MultilineMode::parse`] 与测试都从它出发 —— 加一种读法只改一处，
/// 不会出现“解析认得、词表没有”的半边状态；与 `wist_contracts::work::MULTILINE_MODES`
/// 的一致性由测试守住。
const MODE_NAMES: &[(&str, MultilineMode)] = &[
    ("none", MultilineMode::None),
    ("indented", MultilineMode::IndentedContinuation),
    ("mysql_slow", MultilineMode::MysqlSlow),
    ("postgres_csv", MultilineMode::PostgresCsv),
    ("container_cri", MultilineMode::ContainerCri),
];

impl MultilineMode {
    /// 目录 / 配置里的字符串 → 读法。认不出的返回 `None`（调用方按 `none` 处理并已在校验期拒过）。
    pub fn parse(mode: &str) -> Option<Self> {
        MODE_NAMES
            .iter()
            .find(|(name, _)| *name == mode)
            .map(|(_, read_mode)| *read_mode)
    }

    /// 这种读法会不会折叠出**含换行**的正文（读法词表的语义钉子，供测试使用）。
    ///
    /// 上送已固定 `len` 分帧，所以生产路径不再需要这个判定。
    #[cfg(test)]
    pub fn folds_records(self) -> bool {
        !matches!(self, Self::None)
    }
}

/// 界定器配置：起点状态 + 边界信号。
///
/// 抽成别名不只是为了少写几个字：它是"一种读法的两件套"，对调用方是一个概念。
pub type DelimiterPolicy = (records::Start, fn(&str) -> records::Boundary);

/// MySQL slow log 的边界信号：`# Time:` 开一条新记录。
///
/// slow log 的其余行（`# User@Host:` / `# Query_time:` / SQL 本身）都是续行；
/// 同一行里可能还带 `SET timestamp=…;` —— 位置无关，只看行首。
/// `#` 是 MySQL 的行注释符，SQL 正文里也可能出现一行以 `# Time:` 开头的注释；
/// 真正的头部后面紧跟时间戳，所以要求冒号后第一个非空字符是数字。
pub fn mysql_slow(line: &str) -> records::Boundary {
    let is_header = line
        .strip_prefix("# Time:")
        .map(str::trim_start)
        .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_digit()));
    if is_header {
        records::Boundary::Starts
    } else {
        records::Boundary::Neither
    }
}

/// CRI 容器日志的边界信号：**应用自己的头部**决定一条记录何时开始。
///
/// 行首 `2026-11-05T15:12:56.967547835+08:00 stderr F ` 是运行时加的封装头，先剥掉；
/// 正文仍原样上送（头部由数据面拆，见 `docker-container-logs.md` §5.1）。剥完只剩
/// 〔应用正文〕，四种开头开新条：
///
/// * glog：`I` / `W` / `E` / `F` + `mmdd` + 空格（`I1105 15:12:56.967547 …`）；
/// * 行首时间戳：`yyyy-mm-dd hh:mm` / `yyyy/mm/dd hh:mm`（issue 里的 `[INFO ]` 变体是它的子集，
///   也盖住了 Go 标准库与不带方括号的 log4j / Python）；
/// * **方括号包住**的行首时间戳 `[yyyy-mm-dd hh:mm:ss,SSS]`：log4j / logback 的 `[%d] %p`
///   形态，Kafka 的 LogCleaner 与不少 Java 服务这样写（issue #49 第 2 条）；
/// * Doris 的 `RuntimeLogger <时间戳> LEVEL …`；
/// * Docker 运行时节点上的 `{"log":…}`（见下）。
///
/// 其余一律算续行 —— 包括 Java 堆栈的 `at …` / `Caused by:`：它们属于当前条，不另起一条。
/// 堆栈正文里也常常长得像日期或带 `[ERROR]`，但都不在**行首**，所以不会被误切。
///
/// `{"log":…}` 是**另一种现场**：k8s + Docker（dockershim / cri-dockerd）时
/// `/var/log/containers/*.log` 指向的就是 docker 的 `json-file`，一行一条完整 JSON。
/// 不认它就会把整台机器的容器日志当成“没有头”全部丢掉 —— 一行一条正是它的事实形态，
/// 解包归数据面，与现状（`none`）一致。
pub fn container_cri(line: &str) -> records::Boundary {
    let payload = strip_cri_header(line).unwrap_or(line);
    if starts_container_record(payload) {
        records::Boundary::Starts
    } else {
        records::Boundary::Neither
    }
}

/// 剥掉 CRI 封装头 `<RFC3339 时间戳> <stdout|stderr> <F|P> `，返回应用正文。
///
/// 形状不对（不是 CRI 文本）就返回 `None`：调用方按原样子判断 —— 不硬剥一个不存在的头。
fn strip_cri_header(line: &str) -> Option<&str> {
    let mut rest = line;
    let timestamp = take_token(&mut rest)?;
    if !looks_like_timestamp(timestamp) {
        return None;
    }
    let stream = take_token(&mut rest)?;
    if stream != "stdout" && stream != "stderr" {
        return None;
    }
    // `F` = 这一行已写完，`P` = 还有后续（被截断的一行）。两者都是**行封装**，不是记录边界。
    let tag = take_token(&mut rest)?;
    if tag != "F" && tag != "P" {
        return None;
    }
    Some(rest)
}

/// 取行首第一段（到空格为止），并把它从 `rest` 里去掉。
fn take_token<'a>(rest: &mut &'a str) -> Option<&'a str> {
    let (token, tail) = rest.split_once(' ')?;
    *rest = tail;
    Some(token)
}

/// RFC3339 时间戳的**形状**校验（不解析时区，只看 `yyyy-mm-ddThh`）。
///
/// 不引日期库：这里只用来辨认 CRI 头，认错了也不会偷偷改正文。
fn looks_like_timestamp(token: &str) -> bool {
    let bytes = token.as_bytes();
    bytes.len() >= 20
        && bytes[..4].iter().all(u8::is_ascii_digit)
        && bytes[4] == b'-'
        && bytes[5..7].iter().all(u8::is_ascii_digit)
        && bytes[7] == b'-'
        && bytes[8..10].iter().all(u8::is_ascii_digit)
        && bytes[10] == b'T'
}

/// 应用正文是否开了新记录。
fn starts_container_record(payload: &str) -> bool {
    is_glog_header(payload)
        || has_timestamp_prefix(payload)
        || has_bracketed_timestamp_prefix(payload)
        || has_clock_time_header(payload)
        || is_runtime_logger_header(payload)
        || payload.starts_with("{\"log\":")
}

/// `[yyyy-mm-dd hh:mm:ss,SSS]` 开头的行（log4j / logback 的 `[%d] %p` 形态）。
///
/// 为什么单独一条：[`has_timestamp_prefix`] 只看**行首第一列**，方括号把它挡在外面，
/// 于是 Kafka LogCleaner 这类日志的每一行都“没有头” —— 按 [`records::Start::WaitForStart`]
/// 整块丢弃，一条也发不出去。
///
/// 时间之后要求 `]` 在**很短的距离内**闭合（见 [`BRACKETED_TIMESTAMP_TAIL_BYTES`]）：
/// 正文里引用时间（`at [2026-11-25 09:08:07]`）不会因此变成新记录。
fn has_bracketed_timestamp_prefix(value: &str) -> bool {
    let Some(rest) = value.strip_prefix('[') else {
        return false;
    };
    if !has_timestamp_prefix(rest) {
        return false;
    }
    // `has_timestamp_prefix` 已保证到 `hh:mm`；`]` 要出现在它之后的有限窗口里
    // （`:ss,SSS` / `:ss.SSS` / `T…Z` / `T…+08:00` 都远短于这个窗口）。
    rest.as_bytes().get(16..).is_some_and(|tail| {
        tail.iter()
            .take(BRACKETED_TIMESTAMP_TAIL_BYTES)
            .any(|byte| *byte == b']')
    })
}

/// 方括号时间戳里，`]` 允许出现在 `hh:mm` 之后的字节数。
const BRACKETED_TIMESTAMP_TAIL_BYTES: usize = 32;

/// 纯时刻开头的行：`hh:mm:ss[.SSS|,SSS]`，**不带日期**。
///
/// 为什么需要：logback 的默认 pattern 是 `%d{HH:mm:ss.SSS} [%thread] %-5level %logger{36} - %msg%n`，
/// 头部只有时刻。认不出来时每一行都“没有头”，按 [`records::Start::WaitForStart`] 整块丢弃 ——
/// 和方括号日期那次的现场事故同一种失效（静默、一条也发不出去）。
///
/// 两种写法：裸时刻 `09:08:07.962 …`，以及方括号包住的时刻 `[09:08:07.962] …`。
/// 光有“行首像时间”还不够，后面必须紧跟日志级别或 `[`（线程名），见 [`level_or_thread_follows`]：
/// 否则正文里的时长 / 计数（`09:08:07 count=3`）会变成新记录头。
fn has_clock_time_header(payload: &str) -> bool {
    if let Some(rest) = clock_time_tail(payload) {
        return level_or_thread_follows(rest);
    }
    // `[hh:mm:ss.SSS] LEVEL …`：括号必须紧贴时刻闭合。这里不放宽成窗口 ——
    // 时刻本身就定长到秒，多给字节只会让 `[09:08:07.962]` 这类正文引用混进来。
    let Some(rest) = payload.strip_prefix('[') else {
        return false;
    };
    let Some(rest) = clock_time_tail(rest) else {
        return false;
    };
    let Some(rest) = rest.strip_prefix(']') else {
        return false;
    };
    level_or_thread_follows(rest)
}

/// 小数秒最多认到 9 位（纳秒）。再长就不是小数秒了，不猜。
const MAX_FRACTION_DIGITS: usize = 9;

/// `value` 以 `hh:mm:ss[.SSS|,SSS]` 开头时，返回时刻之后的那段；否则 `None`。
fn clock_time_tail(value: &str) -> Option<&str> {
    let bytes = value.as_bytes();
    let digits = |range: std::ops::Range<usize>| {
        bytes
            .get(range)
            .is_some_and(|slice| slice.iter().all(u8::is_ascii_digit))
    };
    if !digits(0..2)
        || bytes.get(2) != Some(&b':')
        || !digits(3..5)
        || bytes.get(5) != Some(&b':')
        || !digits(6..8)
    {
        return None;
    }
    let mut end = 8;
    if matches!(bytes.get(end).copied(), Some(b'.') | Some(b',')) {
        let fraction_start = end + 1;
        let mut fraction_end = fraction_start;
        while bytes.get(fraction_end).is_some_and(u8::is_ascii_digit) {
            fraction_end += 1;
            if fraction_end - fraction_start > MAX_FRACTION_DIGITS {
                return None;
            }
        }
        // `09:08:07.` 后面没数字：是正文里的标点，不是时刻。
        if fraction_end == fraction_start {
            return None;
        }
        end = fraction_end;
    }
    value.get(end..)
}

/// 时刻之后：空白 + （日志级别 | `[` 开头的线程名）。
///
/// 这是收窄误判的关键 —— 只看“行首像时间”会把 `09:08:07 count=3`、`09:08:07 elapsed=12ms`
/// 这类正文切成新记录，把一条日志劈成两半。
fn level_or_thread_follows(value: &str) -> bool {
    // 时刻与后面的内容之间必须有分隔，`09:08:07ERROR` 是正文不是头。
    let Some(rest) = value.strip_prefix([' ', '\t']) else {
        return false;
    };
    let rest = rest.trim_start_matches([' ', '\t']);
    // logback 默认 pattern 把线程名放在级别前面：`[main] INFO …`。
    if rest.starts_with('[') {
        return true;
    }
    // 级别词表按实际写日志的库收：`WARN` 是 logback / log4j 的写法，`WARNING` 是 Python
    // `logging` 的写法（`datefmt="%H:%M:%S"` 时头部也只有时刻）。
    const LEVELS: &[&str] = &[
        "TRACE", "DEBUG", "INFO", "WARN", "WARNING", "ERROR", "FATAL",
    ];
    LEVELS.iter().any(|level| {
        rest.strip_prefix(level).is_some_and(|tail| {
            tail.is_empty()
                || tail.starts_with([' ', '\t'])
                // `INFO[main]` 不是常见写法，但级别后紧跟方括号也不该被否掉。
                || tail.starts_with('[')
        })
    })
}

/// glog：`I` / `W` / `E` / `F` + 日期 + 空格。
///
/// 日期认两种写法：glog 原生的 `mmdd`（`I1105 15:12:56…`）与 8 位的 `yyyymmdd`
/// （部分接入层会把它展开）。两者后面都必须跟空格，否则 `ERROR` 之类的正文也会命中。
fn is_glog_header(payload: &str) -> bool {
    let bytes = payload.as_bytes();
    let Some(level) = bytes.first() else {
        return false;
    };
    if !matches!(level, b'I' | b'W' | b'E' | b'F') {
        return false;
    }
    [4usize, 8].iter().any(|width| {
        let end = 1 + width;
        bytes.len() > end && bytes[1..end].iter().all(u8::is_ascii_digit) && bytes[end] == b' '
    })
}

/// `yyyy-mm-dd` / `yyyy/mm/dd` 开头的行，且后面紧跟时间（`hh:mm`）。
///
/// 这是 issue 第 2 条（`yyyy-mm-dd … [LEVEL]`）的**超集**：行首时间戳本身就是“应用自己的
/// 记录头”。为什么要放宽：容器里跑的不只有 Doris —— Go 标准库默认写
/// `2009/01/23 01:23:23 msg`、log4j 写 `2026-11-05 15:12:56,967 ERROR …`（不带方括号）。
/// 只认那几种方括号写法的话，这些容器的**每一行**都会因为“没有头”被丢掉，而且不报错。
///
/// 要求到 `hh:mm` 是为了收窄误判：正文里恰好以日期开头、但没有时间的行不算头。
fn has_timestamp_prefix(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() < 16 {
        return false;
    }
    let separator = bytes[4];
    if !(separator == b'-' || separator == b'/') || bytes[7] != separator {
        return false;
    }
    let digits = |range: std::ops::Range<usize>| bytes[range].iter().all(u8::is_ascii_digit);
    if !digits(0..4) || !digits(5..7) || !digits(8..10) {
        return false;
    }
    // 日期与时间之间是空格 / 制表符，或 ISO 的 `T`。
    let mut index = 10;
    if !matches!(bytes[index], b' ' | b'\t' | b'T') {
        return false;
    }
    index += 1;
    bytes.len() >= index + 5
        && digits(index..index + 2)
        && bytes[index + 2] == b':'
        && digits(index + 3..index + 5)
}

/// Doris `RuntimeLogger <时间戳> LEVEL …`。
fn is_runtime_logger_header(payload: &str) -> bool {
    let Some(rest) = payload.strip_prefix("RuntimeLogger ") else {
        return false;
    };
    has_timestamp_prefix(rest)
        && [" INFO", " WARN", " ERROR", " DEBUG"]
            .iter()
            .any(|level| rest.contains(level))
}

/// 这份读法对应的界定器配置。
///
/// `None` = **不需要**逐行界定器，两种原因不同但结论相同：
/// * [`MultilineMode::None`]：一行一条，根本不用推断边界；
/// * [`MultilineMode::PostgresCsv`]：边界取决于**跨行的引号状态**，不是“这一行长什么样”，
///   由 `multiline_support.rs` 的 CSV 状态机处理。
///
/// 调用方据此分两条路，而不是给 csvlog 造一个恒真的信号 —— 那样会把"不需要推断"
/// 伪装成"推断结果恰好是一行一条"。
pub fn delimiter_policy(mode: MultilineMode) -> Option<DelimiterPolicy> {
    // 走界定器的读法起点相同：等第一个带锚的行。从记录中间落地时，那一截没有头
    // （缩进续行没有起始行，slow log 没有 `# Time:`，CRI 落在堆栈中间），不发半条。
    let start = records::Start::WaitForStart;
    match mode {
        MultilineMode::IndentedContinuation => Some((start, records::indented)),
        MultilineMode::MysqlSlow => Some((start, mysql_slow)),
        MultilineMode::ContainerCri => Some((start, container_cri)),
        MultilineMode::None | MultilineMode::PostgresCsv => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_contract_mode_parses_to_its_own_read_mode() {
        let mut seen: Vec<MultilineMode> = Vec::new();
        for name in wist_contracts::work::MULTILINE_MODES {
            let mode = MultilineMode::parse(name).expect("vocabulary and parser must agree");
            // 两种读法不能撞到同一个名字上：否则一种读法会静默地顶掉另一种。
            assert!(!seen.contains(&mode), "{name} reuses another read mode");
            seen.push(mode);
            // 折叠出的正文含不含换行，与“是不是一行一条”是同一个问题。
            assert_eq!(mode.folds_records(), *name != "none", "{name}");
        }
        assert_eq!(seen.len(), wist_contracts::work::MULTILINE_MODES.len());
    }

    #[test]
    fn the_name_table_holds_exactly_the_contract_vocabulary() {
        // 校验期放行（契约词表）与运行期认得（解析表）必须是同一份：
        // 多出一个名字就是“配置能写但跑不起来”，少一个就是“配置写不了”。
        for (name, _) in MODE_NAMES {
            assert!(
                wist_contracts::work::MULTILINE_MODES.contains(name),
                "{name} is not in the contract vocabulary"
            );
        }
        let mut names: Vec<&str> = MODE_NAMES.iter().map(|(name, _)| *name).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), MODE_NAMES.len(), "table has duplicate names");
        assert_eq!(
            names.len(),
            wist_contracts::work::MULTILINE_MODES.len(),
            "table and vocabulary differ in size"
        );
    }

    #[test]
    fn unknown_names_are_not_guessed() {
        // 逐字比较：大小写 / 多余的空白都不认，猜错会把读法悄悄降级成 `none`。
        for unknown in [
            "",
            "None",
            "INDENTED",
            "indented ",
            " postgres_csv",
            "postgres-csv",
            "guessed",
        ] {
            assert_eq!(MultilineMode::parse(unknown), None, "{unknown:?}");
        }
    }

    #[test]
    fn only_the_single_line_read_mode_keeps_records_unfolded() {
        assert!(!MultilineMode::None.folds_records());
        for mode in [
            MultilineMode::IndentedContinuation,
            MultilineMode::MysqlSlow,
            MultilineMode::PostgresCsv,
            MultilineMode::ContainerCri,
        ] {
            assert!(mode.folds_records(), "{mode:?}");
        }
    }

    #[test]
    fn only_the_read_modes_that_infer_boundaries_need_a_delimiter() {
        // 一行一条不需要界定器：给它造一个恒真的信号会把"不需要推断"伪装成"推断过了"。
        // csvlog 有边界，但不是逐行信号（引号状态跨行），所以也不走界定器。
        for mode in [MultilineMode::None, MultilineMode::PostgresCsv] {
            assert!(delimiter_policy(mode).is_none(), "{mode:?}");
        }

        let (start, signal) =
            delimiter_policy(MultilineMode::IndentedContinuation).expect("policy");
        assert_eq!(start, records::Start::WaitForStart);
        assert_eq!(signal("  frame\n"), records::Boundary::Neither);
        assert_eq!(signal("ERROR first\n"), records::Boundary::Starts);

        // slow log 与缩进同一取舍：落在一个块中间时，那一截没有 `# Time:` 头，不发半条。
        // 下面两条用例同时把“配的是 `mysql_slow` 而不是 `indented`”钉住：
        // 缩进读法会把 `SELECT 1;` 当起始行，slow log 读法不会。
        let (start, signal) = delimiter_policy(MultilineMode::MysqlSlow).expect("policy");
        assert_eq!(start, records::Start::WaitForStart);
        assert_eq!(signal("SELECT 1;\n"), records::Boundary::Neither);
        assert_eq!(signal("# Time: 1\n"), records::Boundary::Starts);
    }

    #[test]
    fn the_slow_log_anchor_is_the_time_header() {
        // 经 `delimiter_policy` 取信号：保证“配给界定器的那一个”就是 slow log 的边界信号。
        let (_, signal) = delimiter_policy(MultilineMode::MysqlSlow).expect("policy");
        assert_eq!(
            signal("# Time: 2026-10-24T01:02:03\n"),
            records::Boundary::Starts
        );
        assert_eq!(
            signal("# User@Host: app[app] @ localhost\n"),
            records::Boundary::Neither
        );
        assert_eq!(signal("SELECT 1;\n"), records::Boundary::Neither);
        // 只认行首：正文里出现 `# Time:` 不算新块。
        assert_eq!(
            signal("  # Time: not a header\n"),
            records::Boundary::Neither
        );
        // SQL 的 `#` 行注释也能以 `# Time:` 开头：真正的头部后面是时间戳。
        assert_eq!(
            signal("# Time: the report runs daily\n"),
            records::Boundary::Neither
        );
    }

    #[test]
    fn the_slow_log_header_needs_a_timestamp_after_the_colon() {
        // 冒号后第一个非空字符不是数字 ⇒ 不是块头（行注释 / 缺时间戳 / 缺空格都走这里）。
        for line in [
            "# Time:\n",
            "# Time: \t\n",
            "# Time: not a timestamp\n",
            "#Time: 2026-10-24\n",
            " # Time: 2026-10-24\n",
            "# Time: T2026-10-24\n",
            "",
        ] {
            assert_eq!(mysql_slow(line), records::Boundary::Neither, "{line:?}");
        }
        // 冒号后允许多个空白；行尾没有换行（末行）也要认。
        for line in [
            "# Time: 2026-10-24T01:02:03\n",
            "# Time:   42\n",
            "# Time:\t42\n",
            "# Time:0",
        ] {
            assert_eq!(mysql_slow(line), records::Boundary::Starts, "{line:?}");
        }
    }

    /// 带 CRI 封装头的一行（现场形态：`<ts> stderr F <正文>`）。
    fn cri(payload: &str) -> String {
        format!("2026-11-05T15:12:56.967547835+08:00 stderr F {payload}\n")
    }

    /// 用真的界定器跑一遍，返回封口出的记录与未封口的那条。
    fn fold(lines: &[String]) -> (Vec<records::Record>, Option<records::Record>) {
        let mut delimiter = records::Delimiter::new(FOLD_LIMITS, records::Start::WaitForStart);
        let mut sealed = Vec::new();
        let mut offset = 0u64;
        for text in lines {
            let end = offset + text.len() as u64;
            if let Some(record) = delimiter.push(
                records::Line {
                    text,
                    start_offset: offset,
                    end_offset: end,
                },
                container_cri,
            ) {
                sealed.push(record);
            }
            offset = end;
        }
        (sealed, delimiter.into_pending())
    }

    #[test]
    fn the_issue_transaction_dump_is_one_record() {
        // 每一次 `F` 都是“这一行写完了”，不是“这条日志完了”：7 行仍然是一条记录。
        let lines = [
            cri(
                "RuntimeLogger 2026-11-05 15:12:56,967 INFO (Routine load task scheduler|40) getTxnResponse: status {",
            ),
            cri("  code: OK"),
            cri("  msg: empty"),
            cri("}"),
            cri("txn_info {"),
            cri("  db_id: 1793352857343"),
            cri("    }"),
        ];
        let (sealed, pending) = fold(&lines);
        assert!(sealed.is_empty(), "没有下一条的头，就不该封口");
        let pending = pending.expect("整块悬在未封口的那一条上");
        assert_eq!(pending.lines, 7);
        assert!(
            pending
                .body
                .starts_with("2026-11-05T15:12:56.967547835+08:00 stderr F RuntimeLogger"),
            "正文原样保留 CRI 头"
        );
        // 每一行都原样带着自己的 CRI 头（头部由数据面拆），但仍然是**同一条**记录。
        assert!(
            pending.body.contains("stderr F   code: OK\n"),
            "续行用换行连上，没被丢掉: {:?}",
            pending.body
        );
    }

    #[test]
    fn the_issue_49_five_container_shapes_keep_their_boundaries() {
        // issue #49 的原料：同一台机器上五种容器日志形态。CRI 的每一行都带 `stdout F`，
        // 但记录边界只看**应用自己的头部**。每一种后面都补一条真头部，把上一条逼出来封口。

        // 1) Forest 请求 + 多行 Header：第 1 行是头，缩进的 Header 行是续行；Response 另起。
        let (forest, pending) = fold(&[
            cri(
                "2026-11-25 17:16:22.042 [] [scheduling-1] INFO  com.dtflys.forest.logging.DefaultLogHandler.[info] Line: 22 - [Forest] Keycloak交互日志, Request: ",
            ),
            cri(
                "   GET http://10.168.1.145:30281/auth/admin/realms/dayu-sec/clients/x/authz/resource-server/resource?max=1000 HTTP",
            ),
            cri("    Header: "),
            cri("           User-Agent: forest/1.6.3"),
            cri("            Accept: */*"),
            cri("            Authorization: Bearer [REDACTED]"),
            cri(
                "2026-11-25 17:16:22.043 [] [scheduling-1] INFO  com.dtflys.forest.logging.DefaultLogHandler.[info] Line: 25 - [Forest] Keycloak交互日志, Response: ",
            ),
        ]);
        assert_eq!(forest.len(), 1, "Forest 请求 6 行是一条");
        assert_eq!(forest[0].lines, 6);
        assert!(forest[0].body.contains("Authorization: Bearer [REDACTED]"));
        assert!(!forest[0].body.contains("Response:"), "Response 另起一条");
        assert_eq!(pending.expect("Response 悬着").lines, 1);

        // 2) Kafka LogCleaner：时间戳被方括号包住（log4j 的 `[%d] %p`），10 行是一条。
        let (kafka, pending) = fold(&[
            cri("[2026-11-25 09:08:07,962] INFO [kafka-log-cleaner-thread-0]: "),
            cri(
                "   Log cleaner thread 0 cleaned log __consumer_offsets-26 (dirty section = [68640, 68875])",
            ),
            cri("   0.0 MB of log processed in 0.0 seconds (1.9 MB/sec)."),
            cri("   Indexed 0.0 MB in 0.0 seconds (7.5 Mb/sec, 25.0% of total time)"),
            cri("   Buffer utilization: 0.0%"),
            cri("   Cleaned 0.0 MB in 0.0 seconds (2.5 Mb/sec, 75.0% of total time)"),
            cri("   Start size: 0.0 MB (236 messages)"),
            cri("   End size: 0.0 MB (1 messages)"),
            cri("   99.6% size reduction (99.6% fewer messages)"),
            cri(" (kafka.log.LogCleaner)"),
            cri("[2026-11-25 09:08:08,000] INFO [kafka-log-cleaner-thread-0]: second"),
        ]);
        assert_eq!(kafka.len(), 1, "Kafka 清理统计 10 行是一条");
        assert_eq!(kafka[0].lines, 10);
        assert!(kafka[0].body.contains("(kafka.log.LogCleaner)"));
        assert!(!kafka[0].body.contains("thread-0]: second"));
        assert_eq!(pending.expect("second 悬着").lines, 1);

        // 3) Hibernate 多行 SQL：第 16 行是**新的** DEBUG 头，按起始行拆成两条。
        let (hibernate, pending) = fold(&[
            cri(
                "2026-11-25 17:16:02.664 [477d1039dfdb4a759af4ac6d2ab4a1b1] [XNIO-1 task-11] DEBUG org.hibernate.orm.sql.exec.[resolveJdbcValuesSource] Line: 318 - Skipping reading Query result cache data: cache-enabled = false, cache-mode = NORMAL",
            ),
            cri("Hibernate: "),
            cri("    select"),
            cri("        dnt1_0.id,"),
            cri("        dnt1_0.locale=?"),
            cri(
                "2026-11-25 17:16:02.664 [477d1039dfdb4a759af4ac6d2ab4a1b1] [XNIO-1 task-11] DEBUG org.hibernate.SQL.[logStatement] Line: 135 - ",
            ),
            cri("    select"),
            cri("        dnt1_0.id,"),
            cri("        dnt1_0.locale=?"),
            cri(
                "2026-11-25 17:16:02.665 [477d1039dfdb4a759af4ac6d2ab4a1b1] [XNIO-1 task-11] DEBUG org.hibernate.SQL.[logStatement] Line: 135 - third",
            ),
        ]);
        assert_eq!(hibernate.len(), 2, "第二个 DEBUG 头处拆成两条");
        assert_eq!(hibernate[0].lines, 5);
        assert!(hibernate[0].body.contains("resolveJdbcValuesSource"));
        assert_eq!(hibernate[1].lines, 4);
        assert!(hibernate[1].body.contains("org.hibernate.SQL"));
        assert!(!hibernate[1].body.contains("third"));
        assert_eq!(pending.expect("third 悬着").lines, 1);

        // 4) 普通 Java 异常堆栈：空行与 `at …` 都是续行，整段一条。
        let (java_stack, pending) = fold(&[
            cri(
                "2026-12-02T10:58:53.813+08:00 ERROR 1 --- [bpmi2-process-console] [  XNIO-1 task-3] c.d.s.b.s.GlobalExceptionHandler         : /process-console/v3/api-docs",
            ),
            cri(""),
            cri(
                "org.springframework.web.servlet.resource.NoResourceFoundException: No static resource v3/api-docs.",
            ),
            cri(
                "\tat org.springframework.web.servlet.resource.ResourceHttpRequestHandler.handleRequest(ResourceHttpRequestHandler.java:585) ~[spring-webmvc-6.2.6.jar!/:6.2.6]",
            ),
            cri(
                "\tat org.springframework.web.servlet.DispatcherServlet.doDispatch(DispatcherServlet.java:1089) [spring-webmvc-6.2.6.jar!/:6.2.6]",
            ),
            cri("\tat java.base/java.lang.Thread.run(Thread.java:1595) [?:?]"),
            cri(""),
            cri(
                "2026-12-02T10:58:53.818+08:00 ERROR 1 --- [bpmi2-process-console] [  XNIO-1 task-3] c.d.s.b.s.GlobalExceptionHandler         : next",
            ),
        ]);
        assert_eq!(java_stack.len(), 1, "ERROR + 堆栈 + 尾部空行是一条");
        assert_eq!(java_stack[0].lines, 7);
        assert!(java_stack[0].body.contains("NoResourceFoundException"));
        assert!(java_stack[0].body.contains("java.lang.Thread.run"));
        assert_eq!(pending.expect("next 悬着").lines, 1);

        // 5) 带 SQL 与 `Caused by` 的嵌套异常：SQL 续行 / at / Caused by / … 21 more 都跟着走。
        let (nested, pending) = fold(&[
            cri(
                "2026-11-30T10:38:14.794Z ERROR 1 --- [report-service] [   scheduling-1] o.s.s.s.TaskUtils$LoggingErrorHandler    : Unexpected error occurred in scheduled task",
            ),
            cri(""),
            cri(
                "org.springframework.jdbc.UncategorizedSQLException: StatementCallback; uncategorized SQLException for SQL [select j.* from report_generation_jobs j join periodic_reports r on r.report_id=j.report_id",
            ),
            cri("where j.status='QUEUED' or (j.status='RUNNING' and j.lease_until<now())"),
            cri("order by j.created_at,j.job_id for update of r skip locked limit 1"),
            cri(
                "]; SQL state [25006]; error code [0]; ERROR: cannot execute SELECT FOR UPDATE in a read-only transaction",
            ),
            cri(
                "\tat org.springframework.jdbc.core.JdbcTemplate.translateException(JdbcTemplate.java:1557) ~[spring-jdbc-6.2.6.jar!/:6.2.6]",
            ),
            cri(
                "Caused by: org.postgresql.util.PSQLException: ERROR: cannot execute SELECT FOR UPDATE in a read-only transaction",
            ),
            cri(
                "\tat org.postgresql.core.v3.QueryExecutorImpl.receiveErrorResponse(QueryExecutorImpl.java:2733) ~[postgresql-42.7.5.jar!/:42.7.5]",
            ),
            cri("\t... 21 more"),
            cri(""),
            cri(
                "2026-11-30T10:38:15.000Z ERROR 1 --- [report-service] [   scheduling-1] o.s.s.s.TaskUtils$LoggingErrorHandler    : next",
            ),
        ]);
        assert_eq!(nested.len(), 1, "嵌套异常整段是一条");
        assert_eq!(nested[0].lines, 11);
        assert!(
            nested[0]
                .body
                .contains("Caused by: org.postgresql.util.PSQLException")
        );
        assert!(nested[0].body.contains("... 21 more"));
        assert!(
            !nested[0]
                .body
                .contains("scheduling-1] o.s.s.s.TaskUtils$LoggingErrorHandler    : next")
        );
        assert_eq!(pending.expect("next 悬着").lines, 1);
    }

    #[test]
    fn the_next_header_seals_the_previous_record() {
        let lines = [
            cri("RuntimeLogger 2026-11-05 15:12:56,967 INFO first"),
            cri("  code: OK"),
            cri("2026-11-05 15:12:56,968 [WARN ] wp-station heartbeat slow"),
            cri("  detail still warn"),
        ];
        let (sealed, pending) = fold(&lines);
        assert_eq!(sealed.len(), 1);
        assert_eq!(sealed[0].lines, 2, "第一行 + 一条续行");
        assert!(sealed[0].body.contains("code: OK"));
        assert_eq!(pending.expect("WARN 那条还悬着").lines, 2);
    }

    #[test]
    fn java_stack_lines_are_continuations_until_the_next_header() {
        let lines = [
            cri("2026-11-05 15:12:56,967 [ERROR] request failed"),
            cri("java.lang.IllegalStateException: boom"),
            cri("\tat com.acme.Foo.bar(Foo.java:10)"),
            cri("Caused by: java.io.IOException: disk"),
            cri("\t... 3 more"),
            cri("2026-11-05 15:12:57,001 [WARN ] next record"),
        ];
        let (sealed, pending) = fold(&lines);
        assert_eq!(sealed.len(), 1);
        assert_eq!(sealed[0].lines, 5, "ERROR + 堆栈四行");
        assert!(sealed[0].body.contains("Caused by: java.io.IOException"));
        assert_eq!(pending.expect("下一条已开头").lines, 1);
    }

    #[test]
    fn glog_and_timestamped_lines_open_records_with_or_without_the_cri_header() {
        for line in [
            // glog（`mmdd` 与 8 位日期两种写法）。
            "I1105 15:12:56.967547 12345 handler.go:42] ready",
            "W1105 15:12:56.967547 12345 handler.go:42] slow",
            "E1105 15:12:56.967547 12345 handler.go:42] failed",
            "F1105 15:12:56.967547 12345 handler.go:42] fatal",
            "E20261105 15:12:56.967547 12345 handler.go:42] failed",
            // issue 列的带方括号级别（时间戳是真正的头部）。
            "2026-11-05 15:12:56,967 [DEBUG] heart",
            "2026-11-05 15:12:56,967 [INFO ] heart",
            "2026-11-05 15:12:56,967 [WARN ] heart",
            "2026-11-05 15:12:56,967 [ERROR] heart",
            // 同样是“行首时间戳”，但没有方括号：Go 标准库 / log4j / Python 都这样写。
            "2026/11/05 10:00:00 go default logger",
            // 方括号包住的行首时间戳（log4j / logback 的 `[%d] %p`）：Kafka LogCleaner 的形态。
            "[2026-11-25 09:08:07,962] INFO [kafka-log-cleaner-thread-0]: ",
            "[2026-11-25T09:08:07.962+08:00] DEBUG bracketed iso",
            "2026-11-05 15:12:56,967 ERROR log4j without brackets",
            "2026-11-05 15:12:56.967 - root - WARNING - python",
            "2026-11-05T15:12:56.123456Z structured",
            // Doris。
            "RuntimeLogger 2026-11-05 15:12:56,967 INFO x",
            "RuntimeLogger 2026-11-05 15:12:56,967 WARN x",
            "RuntimeLogger 2026-11-05 15:12:56,967 ERROR x",
            "RuntimeLogger 2026-11-05 15:12:56,967 DEBUG x",
            // k8s + Docker 运行时：一行一条 JSON。
            "{\"log\":\"docker json line\\n\",\"stream\":\"stdout\",\"time\":\"2026-11-05T15:12:56Z\"}",
        ] {
            // 有封装头 / 无封装头都要认：剥头失败时按原样子判断。
            assert_eq!(container_cri(line), records::Boundary::Starts, "{line}");
            let wrapped = cri(line);
            assert_eq!(
                container_cri(&wrapped),
                records::Boundary::Starts,
                "{wrapped}"
            );
        }
    }

    #[test]
    fn lines_without_an_application_header_are_continuations() {
        for line in [
            "  code: OK",
            "}",
            "txn_info {",
            "\tat com.acme.Foo.bar(Foo.java:10)",
            "Caused by: java.io.IOException",
            "[CloudGlobalTransactionMgr.getTransactionState():2369] status {",
            // 日期不在行首就不算头。
            "code: OK at 2026-11-05 15:12:56",
            // 行首只有日期、没有到 `hh:mm` 的时间：不够当记录头。
            "2026-11-05 not a header",
            "2026-11-05",
            "2026-11-05 1x:00 nope",
            // 方括号里没有时间、或时间之后迟迟不闭合：都不算头。
            "[2026-11-25] INFO no time",
            "[2026-11-25 09:08:07,962 no closing bracket",
            // 方括号时间戳不在行首（缩进 / 引在正文里）也是续行。
            "  [2026-11-25 09:08:07,962] indented bracket",
            "code: OK at [2026-11-25 09:08:07,962]",
            "20261105 15:12:56 no separators",
            // glog 形状缺 mmdd。
            "E 2026-11-05 failed",
            // RuntimeLogger 没带级别。
            "RuntimeLogger 2026-11-05 15:12:56,967 (scheduler|40) status {",
            // Docker JSON 的续行不是一条新记录（只有行首的 `{\"log\":` 才是）。
            "  \"stream\": \"stdout\"}",
        ] {
            assert_eq!(container_cri(line), records::Boundary::Neither, "{line}");
        }
    }

    /// 方括号时间戳的 `]` 必须在 `hh:mm` 之后**有限窗口**内闭合（见 [`BRACKETED_TIMESTAMP_TAIL_BYTES`]）。
    ///
    /// 这条钉住的是窗口语义本身：窗口内闭合才算记录头，窗口外不算 ——
    /// 「正文里引用了时间、但括号隔很远才闭合」不会被当成新记录。
    #[test]
    fn the_bracketed_timestamp_must_close_within_the_window() {
        // 改窗口大小就是改现场语义：先改这里，不要静默放宽。
        assert_eq!(BRACKETED_TIMESTAMP_TAIL_BYTES, 32);

        // `hh:mm` 之后紧跟 `]`：最紧的合法形态。
        assert_eq!(
            container_cri("[2026-11-25 09:08] INFO no seconds"),
            records::Boundary::Starts
        );

        // 31 个填充字节 + `]`：`]` 是 `hh:mm` 之后第 32 个字节（偏移 47），窗口内。
        let inside = format!("[2026-11-25 09:08{}] INFO", " ".repeat(31));
        assert_eq!(container_cri(&inside), records::Boundary::Starts);

        // 32 个填充字节 + `]`：第 33 个字节（偏移 48），已经出了窗口。
        let outside = format!("[2026-11-25 09:08{}] INFO", " ".repeat(32));
        assert_eq!(container_cri(&outside), records::Boundary::Neither);

        // 窗口内没有 `]`（更远处才有）：不算头。
        let closes_late = format!("[2026-11-25 09:08{} INFO ]", " ".repeat(40));
        assert_eq!(container_cri(&closes_late), records::Boundary::Neither);
    }

    /// logback 默认 pattern 的头部只有时刻（`%d{HH:mm:ss.SSS}`），没有日期。
    ///
    /// 认不出来时整块丢弃（`WaitForStart`），所以两种写法 + CRI 封装头都要钉住。
    #[test]
    fn clock_time_headers_open_records_with_or_without_the_cri_header() {
        for line in [
            // 默认 pattern：时刻 + `[线程]` + 级别。
            "09:08:07.962 [main] INFO c.e.App - started",
            // 没有线程名：时刻 + 级别。
            "09:08:07,962 ERROR boom",
            "09:08:07.962 WARN slow",
            // Python `logging` 用 `datefmt="%H:%M:%S"` 时也只写时刻，级别是 `WARNING`。
            "09:08:07,962 WARNING app - disk full",
            // 时刻与级别之间用制表符分隔。
            "09:08:07.962\tINFO tabbed",
            // 微秒 / 纳秒精度。
            "09:08:07.123456 DEBUG us",
            "09:08:07.123456789 TRACE ns",
            // 方括号包住时刻（log4j / 手写 pattern 的变体）。
            "[09:08:07.962] INFO started",
            "[09:08:07,962] [worker-1] DEBUG tick",
        ] {
            assert_eq!(container_cri(line), records::Boundary::Starts, "{line}");
            let wrapped = cri(line);
            assert_eq!(
                container_cri(&wrapped),
                records::Boundary::Starts,
                "{wrapped}"
            );
        }
    }

    /// 端到端：logback 默认头部开记录，堆栈跟着它走，下一条头部才封口。
    #[test]
    fn clock_time_headers_fold_a_logback_record_with_its_stack() {
        let lines = [
            cri("09:08:07.962 [main] ERROR c.e.App - request failed"),
            cri("\tat com.acme.Foo.bar(Foo.java:10)"),
            cri("Caused by: java.io.IOException: disk"),
            cri("09:08:08.101 [main] INFO c.e.App - recovered"),
        ];
        let (sealed, pending) = fold(&lines);
        assert_eq!(sealed.len(), 1);
        assert_eq!(sealed[0].lines, 3, "ERROR + 两行堆栈");
        assert!(sealed[0].body.contains("Caused by: java.io.IOException"));
        assert_eq!(pending.expect("下一条已开头").lines, 1);
    }

    /// 光有“行首像时刻”不够：后面必须紧跟级别或 `[`（线程名）。
    ///
    /// 否则正文里的时长 / 计数（`09:08:07 count=3`）会把一条日志劈成两半。
    #[test]
    fn a_clock_time_alone_does_not_open_a_record() {
        // 改精度上限就是改现场语义：先改这里，不要静默放宽。
        assert_eq!(MAX_FRACTION_DIGITS, 9);

        for line in [
            // 缺秒。
            "09:08 data",
            "09:08:07",
            // 时刻后面的第一段既不是级别也不是线程名。
            "09:08:07 count=3",
            "09:08:07 elapsed=12ms",
            "09:08:07 ERROR_CODE=5",
            // 不在行首。
            "at 09:08:07.962 INFO x",
            " 09:08:07.962 INFO x",
            "1x:08:07.962 INFO x",
            // 时刻与级别之间没有分隔。
            "09:08:07.962INFO x",
            // 小数秒超过 9 位：不猜。
            "09:08:07.1234567890 INFO x",
            // 方括号没紧贴时刻闭合 / 闭合后没内容。
            "[09:08:07.962 INFO x]",
            "[09:08:07.962]",
        ] {
            assert_eq!(container_cri(line), records::Boundary::Neither, "{line}");
        }
    }

    #[test]
    fn landing_in_the_middle_of_a_stack_does_not_emit_a_half_record() {
        // 起点等第一个带锚的行：落在一段堆栈中间时，那几行没有头，不发半条。
        let lines = [
            cri("\tat com.acme.Foo.bar(Foo.java:10)"),
            cri("Caused by: java.io.IOException"),
            cri("2026-11-05 15:12:56,967 [ERROR] real record"),
        ];
        let (sealed, pending) = fold(&lines);
        assert!(sealed.is_empty());
        assert_eq!(pending.expect("从头开始的那条").lines, 1);
    }

    #[test]
    fn a_cri_partial_line_tag_is_judged_like_a_full_one() {
        // `P`（部分行）与 `F` 一样只是行封装，不是记录边界。
        assert_eq!(
            container_cri(
                "2026-11-05T15:12:56.967547835+08:00 stdout P 2026-11-05 15:12:56,967 [WARN ] half"
            ),
            records::Boundary::Starts
        );
        assert_eq!(
            container_cri("2026-11-05T15:12:56.967547835+08:00 stdout P e rest of the line"),
            records::Boundary::Neither
        );
        // 只有封装头、正文为空：不另起一条。
        assert_eq!(
            container_cri("2026-11-05T15:12:56.967547835+08:00 stdout F \n"),
            records::Boundary::Neither
        );
    }

    #[test]
    fn docker_json_lines_are_each_their_own_record() {
        // k8s + Docker：一行就是一条完整 JSON，不能拼。
        let lines = [
            "{\"log\":\"first\\n\",\"stream\":\"stdout\",\"time\":\"t\"}\n".to_string(),
            "{\"log\":\"second\\n\",\"stream\":\"stderr\",\"time\":\"t\"}\n".to_string(),
        ];
        let (sealed, pending) = fold(&lines);
        assert_eq!(sealed.len(), 1);
        assert_eq!(sealed[0].lines, 1, "上一条只有一行");
        assert_eq!(pending.expect("第二条还悬着").lines, 1);
    }

    #[test]
    fn an_unrecognized_header_means_the_lines_wait_for_a_real_one() {
        // 已知取舍：完全认不出头的容器不发半条（宁可丢，不可发假记录）。
        // 这条用例把取舍钉住：以后要改，得先把这个断言改掉。
        let lines = [
            cri("plain text without any header"),
            cri("2026-11-05 15:12:56,967 [ERROR] real record"),
        ];
        let (sealed, pending) = fold(&lines);
        assert!(sealed.is_empty());
        assert_eq!(pending.expect("只从真头开始").lines, 1);
    }

    #[test]
    fn the_fold_limits_are_the_declared_record_limits() {
        // 界定器拿到的上限必须与本身声明的常量同源，否则“到限封口”的边界会两份各说各话。
        assert_eq!(FOLD_LIMITS.max_lines, MAX_RECORD_LINES);
        assert_eq!(FOLD_LIMITS.max_bytes, MAX_RECORD_BYTES);
    }
}

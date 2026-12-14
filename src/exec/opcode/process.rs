//! 进程类 opcode：`process.list` / `process.tree` / `process.open_files`。
//!
//! 四条共同纪律：
//!
//! 1. **不含 argv**：只给可执行文件路径 / pid / ppid / uid / 状态 / CPU / RSS；
//! 2. 取数复用 `investigate_load` 的同一份映射（`ProcessSample`），不另写一套；
//! 3. 都有预算与条数上限，结果里的 `truncated` 必须如实；
//! 4. **读不到的写 `null` 并说出来**：`exe` 读不到不回退 comm，`exe_deleted` 不知道就是
//!    `null`，`notes` 里说明原因（与 `socket.list` 的 `owners_visible` 同一口径）。
//!
//! 为什么要 `exe` / `exe_deleted`：挖矿木马常把进程起名成 `kworker`、`systemd-cache`，
//! 但二进制落在 `/tmp`、`/dev/shm`，或者跑起来之后就把文件删了。只看 `name` 看不出来 ——
//! `comm` 是进程自己可以随便改的。
//!
//! 另一件必须先说清楚的事：进程表里**混着线程行**（`refresh_processes` 开了 `with_tasks()`，
//! `/proc/<pid>/task/*` 各占一行，`ppid` 是**所属进程**）。`process.list` 保留它们
//! （`load` 也要靠线程看 D 状态），但行上标 `thread: true`；`process.tree` 的 `descendants`
//! **只走进程**，否则「nginx 下面挂了个 sh」会被同一进程的几十个线程淹掉。

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use serde::Deserialize;
use serde_json::{Value, json};
use wist_contracts::action_plan::RiskLevel;

use super::{OpBudget, OpError, OpInput, OpOutput, OpSpec, codes, parse_args};
use crate::investigate::running_as_root;
use crate::investigate_load::{self, ProcessSample};

const SCHEMA_LIST: &str = "wist.opcode.process_list/v1";
const SCHEMA_TREE: &str = "wist.opcode.process_tree/v1";
const SCHEMA_OPEN_FILES: &str = "wist.opcode.process_open_files/v1";

const DEFAULT_TOP: usize = 10;
const MAX_TOP: usize = 50;
const MAX_TREE_DEPTH: usize = 32;
/// `process.tree` 的条数预算（只约束子树；父链另有 [`MAX_TREE_DEPTH`] 层上限）。
/// 32 行的总量装不下一个 java / 容器进程的子进程，会把「有两百个」说成「只有 32 个」。
const MAX_TREE_ITEMS: usize = 256;
/// 子树默认深度：只看直接子进程往往不够（nginx → sh → curl），再往深基本是噪声。
const DEFAULT_SUBTREE_DEPTH: usize = 4;
const DEFAULT_SUBTREE_LIMIT: usize = 100;
const MAX_FD_ENTRIES: usize = 200_000;

pub const LIST_SPEC: OpSpec = OpSpec {
    id: "process.list",
    risk: RiskLevel::R0,
    platforms: &["linux", "macos", "windows"],
    budget: OpBudget::new(5_000, MAX_TOP, 0),
    handler: list,
};

pub const TREE_SPEC: OpSpec = OpSpec {
    id: "process.tree",
    risk: RiskLevel::R0,
    platforms: &["linux", "macos", "windows"],
    budget: OpBudget::new(5_000, MAX_TREE_ITEMS, 0),
    handler: tree,
};

/// 结束一个**其它进程**（不是 agentd 自己）。
///
/// R2：危险动作，走审批 / 预算 / 审计同一道闸门。
/// 拒绝：pid 0、agentd 自己的 pid、Windows 的系统 pid（≤4）。
/// 语义：先请求终止（Windows 即 TerminateProcess；unix 是 SIGTERM），
/// 等待最多 `wait_ms` 仍未退出且 `force=true` 时强杀。
pub const KILL_SPEC: OpSpec = OpSpec {
    id: "process.kill",
    risk: RiskLevel::R2,
    platforms: &["linux", "macos", "windows"],
    budget: OpBudget::new(10_000, 1, 0),
    handler: kill,
};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct KillArgs {
    pid: u32,
    #[serde(default)]
    force: bool,
}

fn kill(input: &OpInput<'_>) -> Result<OpOutput, OpError> {
    let args: KillArgs = parse_args(input.args)?;
    let pid = args.pid;

    // 安全阀：0、自己、Windows 的系统 pid 一律拒绝
    if pid == 0 {
        return Err(OpError::new(codes::INVALID_ARGS, "pid 0 不是可结束的进程"));
    }
    if pid == std::process::id() {
        return Err(OpError::new(
            codes::INVALID_ARGS,
            "拒绝结束 agentd 自身（自升级要停自己请走 upgrade 流程）",
        ));
    }
    #[cfg(windows)]
    if pid <= 4 {
        return Err(OpError::new(
            codes::INVALID_ARGS,
            "拒绝结束 Windows 系统 pid（Idle/System，≤4）",
        ));
    }

    let existed = crate::exec::process_control::process_exists(pid)
        .map_err(|err| OpError::new(codes::OP_FAILED, format!("查询进程是否存在失败：{err}")))?;
    if !existed {
        return Ok(OpOutput {
            value: json!({ "pid": pid, "killed": false, "forced": false, "was_running": false }),
        });
    }

    crate::exec::process_control::send_terminate(pid)
        .map_err(|err| OpError::new(codes::OP_FAILED, format!("请求终止失败：{err}")))?;

    // 等最多 2s 看它是否自己退出；再决定是否强杀
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(2_000);
    let mut still_alive = true;
    while std::time::Instant::now() < deadline {
        match crate::exec::process_control::process_exists(pid) {
            Ok(false) => {
                still_alive = false;
                break;
            }
            Ok(true) => std::thread::sleep(std::time::Duration::from_millis(50)),
            Err(_) => break,
        }
    }

    if still_alive && args.force {
        crate::exec::process_control::force_kill(pid)
            .map_err(|err| OpError::new(codes::OP_FAILED, format!("强杀失败：{err}")))?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(1_000);
        while std::time::Instant::now() < deadline {
            match crate::exec::process_control::process_exists(pid) {
                Ok(false) => {
                    still_alive = false;
                    break;
                }
                Ok(true) => std::thread::sleep(std::time::Duration::from_millis(50)),
                Err(_) => break,
            }
        }
    }

    Ok(OpOutput {
        value: json!({
            "pid": pid,
            "killed": !still_alive,
            "forced": args.force && still_alive == false,
            "was_running": true,
        }),
    })
}

pub const OPEN_FILES_SPEC: OpSpec = OpSpec {
    id: "process.open_files",
    risk: RiskLevel::R1,
    platforms: &["linux"],
    budget: OpBudget::new(2_000, 1_000, 0),
    handler: open_files,
};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ListArgs {
    #[serde(default)]
    top: Option<usize>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    uid: Option<u32>,
    /// 账号过滤（新形态）：按 `account.id` 精确匹配，例如 `S-1-5-18` / `1000`。
    #[serde(default)]
    account: Option<String>,
    #[serde(default)]
    state: Option<String>,
}

fn sample_all() -> Result<(Vec<ProcessSample>, u64), OpError> {
    investigate_load::sample_processes_for_opcode(None)
        .map_err(|detail| OpError::new(codes::OP_FAILED, detail))
}

/// 账号字段（v1 定稿形态）。
///
/// `kind` 区分平台；`id` 是外部键（Windows=SID，一律大写；Linux=uid）；
/// `name` 解析不出来就是 null —— 不填 "unknown"（那会把"确实不知道"和"没去解析"混在一起）。
///
/// P0：Windows 侧还没有 SID 取数（`GetTokenInformation` + `ConvertSidToStringSidW` 在
/// 采集层落地前），这里如实给 null，而不是编一个值。
pub(crate) fn account_value(kind: &'static str, id: Option<String>, name: Option<String>) -> Value {
    match id {
        Some(id) => json!({ "kind": kind, "id": id, "name": name }),
        None => Value::Null,
    }
}

fn row_account(process: &ProcessSample) -> Value {
    #[cfg(unix)]
    {
        return account_value("unix-uid", process.uid.map(|uid| uid.to_string()), None);
    }
    #[cfg(not(unix))]
    {
        // Windows 上还没有 SID 取数（P2 事件日志之后），如实给 null；
        // 走同一个构造函数是为了让"空值也是 account 形状"这件事留在代码里。
        let _ = process;
        account_value("windows-sid", None, None)
    }
}

fn row(process: &ProcessSample) -> Value {
    json!({
        "pid": process.pid,
        "ppid": process.ppid,
        "name": process.name,
        // true = 同一进程的线程（`ppid` 是所属进程）。
        "thread": process.thread,
        // 内核线程 / 读不到就是 null：不能拿 comm 冒充（那正是冒名进程要混淆的）。
        "exe": process.exe,
        // null = 不知道（读不到，或本平台没有这个标记），不等于「没被删」。
        "exe_deleted": process.exe_deleted,
        "service": process.service,
        "service_source": process.service_source,
        "state": process.state,
        // 一个版本内与 `account` 双写；下一版删 `uid`（见设计文档 §5.1）。
        "uid": process.uid,
        "account": row_account(process),
        "cpu_percent": process.cpu,
        "rss_bytes": process.rss,
        "run_time_seconds": process.run_time,
        "agent": process.agent,
    })
}

/// 子树里的行：比 `process.list` 的行多一个 `depth`（1 = 直接子进程）。
fn row_with_depth(process: &ProcessSample, depth: usize) -> Value {
    let mut value = row(process);
    if let Some(object) = value.as_object_mut() {
        object.insert("depth".to_string(), json!(depth));
    }
    value
}

/// 输出里必须**说出来**的边界：看不到的东西不能长得像「没有」。
///
/// `counts_rows`：这个 op 的输出里有没有「行数」字段（`total` / `matched`）需要澄清。
fn boundary_notes(
    process_count: usize,
    thread_count: usize,
    counts_rows: bool,
    extra: Vec<String>,
) -> Vec<String> {
    let mut notes = extra;
    if thread_count > 0 {
        // 不标一下，`total` 会被读成「进程数」—— 实测一台普通机器上线程行能占到大半。
        notes.push(if counts_rows {
            format!(
                "进程表里有 {thread_count} 行是线程（`thread: true`）：`total` / `matched` 计的是行数，\
                 不是进程数"
            )
        } else {
            format!("进程表里有 {thread_count} 行是线程（`thread: true`），它们不是独立进程")
        });
    }
    if !running_as_root() {
        notes.push(
            "非 root：其它用户的进程 `exe` 读不到（`null`）—— 那不等于「没有可执行文件」\
             （内核线程本来就没有）"
                .to_string(),
        );
    }
    if !cfg!(target_os = "linux") {
        notes.push(
            "本平台拿不到「可执行文件已被删除」的标记：`exe_deleted` 恒为 `null`（不知道）"
                .to_string(),
        );
    }
    // cgroup 归属只在 Linux 上有，所以这个降级也只在那里有意义（macOS 本来就只有 exe 口径）。
    if cfg!(target_os = "linux")
        && let Some(limit) = investigate_load::service_attribution_degraded(process_count)
    {
        notes.push(format!(
            "进程数超过服务归属的读取预算（{limit}）：超出部分的 `service_source` 退化为按可执行名 / \
             进程名，不是「没有 cgroup」"
        ));
    }
    notes
}

fn list(input: &OpInput<'_>) -> Result<OpOutput, OpError> {
    let args: ListArgs = parse_args(input.args)?;
    let max_top = MAX_TOP.min(input.budget.max_items.max(1));
    let top = args.top.unwrap_or(DEFAULT_TOP).clamp(1, max_top);
    if let Some(name) = args.name.as_deref() {
        if name.chars().count() > 128 {
            return Err(OpError::new(codes::INVALID_ARGS, "name 超过 128 个字符"));
        }
        if name.trim().is_empty() {
            return Err(OpError::new(codes::INVALID_ARGS, "name 不能是空串"));
        }
    }
    if let Some(state) = args.state.as_deref()
        && state.chars().count() != 1
    {
        return Err(OpError::new(
            codes::INVALID_ARGS,
            "state 必须是单个状态字母（R/S/D/Z…）",
        ));
    }

    let (mut processes, window_ms) = sample_all()?;
    let total = processes.len() as u64;
    let threads = processes.iter().filter(|process| process.thread).count();
    if let Some(name) = args.name.as_deref() {
        let needle = name.to_lowercase();
        processes.retain(|process| process.name.to_lowercase().contains(&needle));
    }
    if let Some(account) = args.account.as_deref() {
        processes.retain(|process| {
            row_account(process)
                .get("id")
                .and_then(Value::as_str)
                .is_some_and(|id| id == account)
        });
    }
    if let Some(uid) = args.uid {
        processes.retain(|process| process.uid == Some(uid));
    }
    if let Some(state) = args.state.as_deref() {
        processes.retain(|process| process.state == state);
    }
    let matched = processes.len() as u64;
    let rows: Vec<Value> = processes.iter().take(top).map(row).collect();

    Ok(OpOutput {
        value: json!({
            "schema": SCHEMA_LIST,
            "window_ms": window_ms,
            "total": total,
            "matched": matched,
            "returned": rows.len(),
            "truncated": matched > rows.len() as u64,
            // 非 root 时别人的 exe 读不到：这是「看不见」而不是「没有」。
            "exe_visible": running_as_root(),
            "processes": rows,
            // 服务归属按**全量**进程表算，所以用 `total` 而不是过滤后的条数。
            "notes": boundary_notes(total as usize, threads, true, Vec::new()),
        }),
    })
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TreeArgs {
    #[serde(default)]
    pid: Option<u32>,
    #[serde(default)]
    name: Option<String>,
    /// 往下展开子树；缺省只向上追父链（旧行为）。
    #[serde(default)]
    descendants: bool,
    /// 子树深度上限（1 = 只看直接子进程）。只在 `descendants=true` 时有意义。
    #[serde(default)]
    depth: Option<usize>,
    /// 子树最多返回多少行。只在 `descendants=true` 时有意义。
    #[serde(default)]
    limit: Option<usize>,
}

fn tree(input: &OpInput<'_>) -> Result<OpOutput, OpError> {
    let args: TreeArgs = parse_args(input.args)?;
    let selector_name = args.name.as_deref().filter(|name| !name.trim().is_empty());
    if args.pid.is_some() == selector_name.is_some() {
        return Err(OpError::new(
            codes::INVALID_ARGS,
            "process.tree 需要且只能给一个：pid 或 name",
        ));
    }
    if !args.descendants && (args.depth.is_some() || args.limit.is_some()) {
        // 静默忽略等于让调用方以为「配了但没生效」，与 `deny_unknown_fields` 同一条道理。
        return Err(OpError::new(
            codes::INVALID_ARGS,
            "depth / limit 只在 descendants=true 时有意义",
        ));
    }

    // 只采一次：按名字解析、向上追链、往下展开用同一份快照，否则会白跑几个 1s 窗口，
    // 而且父子关系会在两次采样之间漂移。
    let (processes, window_ms) = sample_all()?;
    let (pid, resolved_by) = match (args.pid, selector_name) {
        (Some(pid), None) => (pid, "pid"),
        (None, Some(name)) => {
            let needle = name.to_lowercase();
            let found = processes
                .iter()
                .filter(|process| process.name.to_lowercase().contains(&needle))
                .min_by_key(|process| process.pid)
                .map(|process| process.pid)
                .ok_or_else(|| {
                    OpError::new(
                        codes::TARGET_NOT_FOUND,
                        format!("没有名字匹配 `{name}` 的进程"),
                    )
                })?;
            (found, "name")
        }
        _ => unreachable!("selector shape is checked above"),
    };

    let max_depth = MAX_TREE_DEPTH.min(input.budget.max_items.max(1));
    let mut by_pid: BTreeMap<u32, &ProcessSample> = processes
        .iter()
        .map(|process| (process.pid, process))
        .collect();
    let mut chain = Vec::new();
    let mut current = pid;
    let mut chain_truncated = false;
    loop {
        let Some(process) = by_pid.remove(&current) else {
            if chain.is_empty() {
                return Err(OpError::new(
                    codes::TARGET_NOT_FOUND,
                    format!("进程 {current} 不存在或已退出"),
                ));
            }
            break;
        };
        chain.push(row(process));
        match process.ppid {
            Some(parent) if parent != 0 && parent != current => current = parent,
            _ => break,
        }
        if chain.len() >= max_depth {
            chain_truncated = true;
            break;
        }
    }

    let subtree_depth = args
        .depth
        .unwrap_or(DEFAULT_SUBTREE_DEPTH)
        .clamp(1, MAX_TREE_DEPTH.min(input.budget.max_items.max(1)));
    // `limit` 只约束子树行数；父链另外算（≤ MAX_TREE_DEPTH 层，而且本来就在 `chain` 里）。
    let subtree_limit = args
        .limit
        .unwrap_or(DEFAULT_SUBTREE_LIMIT)
        .clamp(1, input.budget.max_items.max(1));
    let subtree = args
        .descendants
        .then(|| subtree_of(&processes, pid, subtree_depth, subtree_limit));

    let mut truncated = chain_truncated;
    let mut notes = Vec::new();
    if chain.first().and_then(|row| row["thread"].as_bool()) == Some(true) {
        // 传入的是 tid：父链上一级是**所属进程**（不是进程的父进程），
        // 子进程要看那个进程自己的 pid。
        notes.push(
            "目标是线程（tid）而不是进程：父链上一级是它所属的进程；要看子进程请用那个进程的 pid"
                .to_string(),
        );
    }
    if chain_truncated {
        notes.push(format!(
            "父链只追到第 {max_depth} 层：更上面的父进程没列出来"
        ));
    }
    if let Some(subtree) = &subtree {
        truncated |= subtree.depth_truncated || subtree.items_truncated;
        if subtree.depth_truncated {
            notes.push(format!(
                "子树只展开到第 {subtree_depth} 层：更深的子进程没列出来（`depth` 可以调大）"
            ));
        }
        if subtree.items_truncated {
            notes.push(format!(
                "子树只列了前 {subtree_limit} 个进程：还有没列出来的（`limit` 可以调大）"
            ));
        }
    }
    // null = 没要求展开（不是「没有子进程」）；[] = 要求了，但真的没有。
    let descendants = subtree.as_ref().map(|subtree| {
        Value::Array(
            subtree
                .rows
                .iter()
                .map(|(process, depth)| row_with_depth(process, *depth))
                .collect(),
        )
    });

    Ok(OpOutput {
        value: json!({
            "schema": SCHEMA_TREE,
            "window_ms": window_ms,
            "root_pid": pid,
            "resolved_by": resolved_by,
            "truncated": truncated,
            "chain": chain,
            "descendants_requested": args.descendants,
            "descendants": descendants,
            "limits": if args.descendants {
                json!({ "depth": subtree_depth, "items": subtree_limit })
            } else {
                Value::Null
            },
            "exe_visible": running_as_root(),
            "notes": boundary_notes(
                processes.len(),
                processes.iter().filter(|process| process.thread).count(),
                false,
                notes,
            ),
        }),
    })
}

/// 一次子树展开的结果。
struct Subtree<'a> {
    /// `(子进程, 深度)`，BFS 顺序（同层按 pid 升序）；**不含线程**。
    rows: Vec<(&'a ProcessSample, usize)>,
    /// 到了深度上限，还有更深的没展开。
    depth_truncated: bool,
    /// 到了条数上限，还有子进程没列出来。
    items_truncated: bool,
}

/// 从 `root` 往下展开子树（**不含 root 自己**，它在 `chain[0]` 里）。
///
/// 用**同一份快照**里的 ppid 建索引，所以父子关系是自洽的 —— 这正是不靠
/// `process.list` 逐层翻 `ppid` 的原因：每翻一层都是一次 1s 采样窗口，而且树可能已经变了。
///
/// 线程不参与：它们的 ppid 是**所属进程**，收进来就成了假的子进程。
fn subtree_of(
    processes: &[ProcessSample],
    root: u32,
    depth_cap: usize,
    limit: usize,
) -> Subtree<'_> {
    let mut children: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    for process in processes {
        // 线程不是「子进程」：它们的 ppid 指向所属进程的父进程，收进来只会把
        // 「nginx 底下有没有 sh」的答案淹在几十个线程里。
        if process.thread {
            continue;
        }
        if let Some(ppid) = process.ppid {
            children.entry(ppid).or_default().push(process.pid);
        }
    }
    // `system.processes()` 的遍历顺序是不保证的：不排序，同一台机器两次调用的行序会不一样。
    for kids in children.values_mut() {
        kids.sort_unstable();
    }
    let by_pid: HashMap<u32, &ProcessSample> = processes
        .iter()
        .map(|process| (process.pid, process))
        .collect();

    let mut rows = Vec::new();
    let mut depth_truncated = false;
    let mut items_truncated = false;
    // pid 会被复用，ppid 也可能成环（内核线程、坏掉的 pid 命名空间）：
    // 没有 visited，BFS 会在同一圈里绕不完。
    let mut visited = HashSet::from([root]);
    let mut queue = VecDeque::from([(root, 1usize)]);

    'walk: while let Some((parent, depth)) = queue.pop_front() {
        let Some(kids) = children.get(&parent) else {
            continue;
        };
        for &kid in kids {
            if !visited.insert(kid) {
                continue;
            }
            if rows.len() >= limit {
                items_truncated = true;
                break 'walk;
            }
            let Some(process) = by_pid.get(&kid).copied() else {
                continue;
            };
            rows.push((process, depth));
            // 「还有下一层没展开」要按**没访问过**的孩子判：成环时（pid 复用）
            // 孩子早就访问过了，那就不算被截断，不能报一个假的 truncated。
            let deeper = children
                .get(&kid)
                .is_some_and(|grand| grand.iter().any(|pid| !visited.contains(pid)));
            if deeper {
                if depth >= depth_cap {
                    depth_truncated = true;
                } else {
                    queue.push_back((kid, depth + 1));
                }
            }
        }
    }

    Subtree {
        rows,
        depth_truncated,
        items_truncated,
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct OpenFilesArgs {
    pid: u32,
    #[serde(default)]
    limit: Option<usize>,
}

fn open_files(input: &OpInput<'_>) -> Result<OpOutput, OpError> {
    let args: OpenFilesArgs = parse_args(input.args)?;
    let limit = args
        .limit
        .unwrap_or(100)
        .clamp(1, input.budget.max_items.max(1));
    let fd_dir = format!("/proc/{}/fd", args.pid);
    let entries = std::fs::read_dir(&fd_dir).map_err(|err| {
        OpError::new(
            codes::TARGET_NOT_FOUND,
            format!("进程 {} 的 fd 目录不可读：{err}", args.pid),
        )
    })?;

    let mut files = Vec::new();
    let mut file_paths = 0u64;
    let mut deleted_paths = 0u64;
    let mut sockets = 0u64;
    let mut pipes = 0u64;
    let mut anon = 0u64;
    let mut other = 0u64;
    let mut seen = 0usize;
    let mut truncated = false;

    for entry in entries.flatten() {
        if seen >= MAX_FD_ENTRIES {
            truncated = true;
            break;
        }
        seen += 1;
        let Ok(target) = std::fs::read_link(entry.path()) else {
            continue;
        };
        let text = target.to_string_lossy();
        if text.starts_with("socket:[") {
            sockets += 1;
        } else if text.starts_with("pipe:[") {
            pipes += 1;
        } else if text.starts_with("anon_inode:") || text.starts_with("/memfd:") {
            anon += 1;
        } else if let Some(path) = text.strip_suffix(" (deleted)") {
            // 计数与明细分开：明细受 `limit` 截断，计数必须仍然是全量。
            deleted_paths += 1;
            if files.len() < limit {
                files.push(json!({ "path": path, "deleted": true }));
            } else {
                truncated = true;
            }
        } else if text.starts_with('/') {
            file_paths += 1;
            if files.len() < limit {
                files.push(json!({ "path": text, "deleted": false }));
            } else {
                truncated = true;
            }
        } else {
            other += 1;
        }
    }

    Ok(OpOutput {
        value: json!({
            "schema": SCHEMA_OPEN_FILES,
            "pid": args.pid,
            "limit": limit,
            "files": files,
            "counts": {
                "files": file_paths,
                "deleted": deleted_paths,
                "sockets": sockets,
                "pipes": pipes,
                "anon": anon,
                "other": other,
            },
            "fd_seen": seen,
            "truncated": truncated,
        }),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input<'a>(args: &'a serde_json::Value) -> OpInput<'a> {
        OpInput {
            args,
            requested_by: "tester",
            config: None,
            allow_paths: &[],
            budget: OpBudget::new(60_000, 50, 0),
            step_timeout_ms: 60_000,
            backups: None,
        }
    }

    #[test]
    fn list_args_are_validated_before_sampling() {
        for bad in [
            json!({"state": "RUN"}),
            json!({"name": "   "}),
            json!({"name": "x".repeat(200)}),
        ] {
            let err = list(&input(&bad)).expect_err("bad args");
            assert_eq!(err.code, codes::INVALID_ARGS);
        }
    }

    #[test]
    fn tree_needs_exactly_one_selector() {
        for bad in [json!({}), json!({"pid": 1, "name": "init"})] {
            let err = tree(&input(&bad)).expect_err("ambiguous");
            assert_eq!(err.code, codes::INVALID_ARGS);
        }
    }

    #[test]
    fn tree_of_a_missing_pid_is_target_not_found() {
        let err = tree(&input(&json!({"pid": 4_000_000_000u32}))).expect_err("missing");
        assert_eq!(err.code, codes::TARGET_NOT_FOUND);
    }

    fn sample(pid: u32, ppid: Option<u32>) -> ProcessSample {
        ProcessSample {
            pid,
            name: format!("p{pid}"),
            ppid,
            uid: Some(0),
            cpu: 0.0,
            rss: 0,
            state: "S".to_string(),
            run_time: 1,
            agent: false,
            thread: false,
            exe: Some(format!("/usr/bin/p{pid}")),
            exe_deleted: Some(false),
            service: format!("p{pid}"),
            service_source: "exe",
        }
    }

    /// 同一进程的线程：sysinfo 把它的 `ppid` 设成所属进程。
    fn thread_sample(pid: u32, ppid: Option<u32>) -> ProcessSample {
        ProcessSample {
            thread: true,
            ..sample(pid, ppid)
        }
    }

    #[test]
    fn depth_and_limit_need_descendants() {
        // 静默忽略等于「配了但没生效」：必须在采样前就拒。
        for bad in [json!({"pid": 1, "depth": 2}), json!({"pid": 1, "limit": 5})] {
            let err = tree(&input(&bad)).expect_err("depth/limit without descendants");
            assert_eq!(err.code, codes::INVALID_ARGS);
        }
    }

    #[test]
    fn the_subtree_is_breadth_first_and_says_what_it_cut() {
        // 1 → 2,3；2 → 4；4 → 5；3 → 6
        let processes = vec![
            sample(1, None),
            sample(2, Some(1)),
            sample(3, Some(1)),
            sample(4, Some(2)),
            sample(5, Some(4)),
            sample(6, Some(3)),
        ];

        let full = subtree_of(&processes, 1, 8, 100);
        let pids: Vec<u32> = full.rows.iter().map(|(process, _)| process.pid).collect();
        assert_eq!(pids, vec![2, 3, 4, 6, 5], "BFS + 同层按 pid 升序");
        assert_eq!(full.rows[2].1, 2, "4 是孙子辈");
        assert!(!full.depth_truncated && !full.items_truncated);

        let shallow = subtree_of(&processes, 1, 1, 100);
        assert_eq!(shallow.rows.len(), 2);
        assert!(shallow.depth_truncated, "还有更深的没展开，必须如实报");
        assert!(!shallow.items_truncated);

        let capped = subtree_of(&processes, 1, 8, 3);
        assert_eq!(capped.rows.len(), 3);
        assert!(capped.items_truncated);

        // 刚好装下全部 5 行时不能报截断。
        assert!(!subtree_of(&processes, 1, 8, 5).items_truncated);
    }

    #[test]
    fn a_cycle_of_ppids_does_not_hang_the_walk() {
        let processes = vec![sample(1, Some(2)), sample(2, Some(1))];
        let subtree = subtree_of(&processes, 1, 8, 100);
        let pids: Vec<u32> = subtree
            .rows
            .iter()
            .map(|(process, _)| process.pid)
            .collect();
        assert_eq!(pids, vec![2], "visited 集合必须挡住 pid 环");
    }

    #[test]
    fn a_cycle_does_not_claim_a_false_depth_truncation() {
        // 1 ↔ 2 成环：从 1 看下去只有 2，而 2 的「孩子」1 已经访问过了。
        // 这里必须不能说 truncated —— 报一个假的截断，读报告的人会以为下面还有东西。
        let processes = vec![sample(1, Some(2)), sample(2, Some(1))];
        let subtree = subtree_of(&processes, 1, 1, 100);
        assert_eq!(subtree.rows.len(), 1);
        assert!(!subtree.depth_truncated, "孩子全访问过，不算截断");
        assert!(!subtree.items_truncated);
    }

    #[test]
    fn threads_are_not_children() {
        // 1 下面：真子进程 2，以及 1 自己的两个线程 3 / 4（ppid 指向所属进程 1）。
        let processes = vec![
            sample(1, None),
            sample(2, Some(1)),
            thread_sample(3, Some(1)),
            thread_sample(4, Some(1)),
        ];
        let subtree = subtree_of(&processes, 1, 4, 100);
        let pids: Vec<u32> = subtree
            .rows
            .iter()
            .map(|(process, _)| process.pid)
            .collect();
        assert_eq!(pids, vec![2], "线程不是子进程，不能混进来");
    }

    #[test]
    fn a_limit_of_one_returns_exactly_one_child_and_says_so() {
        let processes = vec![sample(1, None), sample(2, Some(1)), sample(3, Some(1))];
        let subtree = subtree_of(&processes, 1, 4, 1);
        assert_eq!(subtree.rows.len(), 1);
        assert!(subtree.items_truncated, "还有第二个孩子，必须报截断");
        assert!(!subtree.depth_truncated);
    }

    #[test]
    fn a_process_without_children_is_silent_not_truncated() {
        let processes = vec![sample(1, None), sample(2, Some(1))];
        let subtree = subtree_of(&processes, 2, 4, 100);
        assert!(subtree.rows.is_empty());
        assert!(!subtree.depth_truncated && !subtree.items_truncated);
    }

    #[test]
    fn a_row_keeps_unknown_exe_as_null() {
        let mut process = sample(42, Some(1));
        let value = row(&process);
        assert_eq!(value["exe"], json!("/usr/bin/p42"));
        assert_eq!(value["exe_deleted"], json!(false));
        assert_eq!(value["thread"], json!(false));
        assert_eq!(value["service"], json!("p42"));
        assert_eq!(value["service_source"], json!("exe"));

        // 读不到 exe（内核线程 / 没权限）：两个字段都是 null，不能写成 false。
        process.exe = None;
        process.exe_deleted = None;
        let value = row(&process);
        assert!(value["exe"].is_null());
        assert!(value["exe_deleted"].is_null());
    }

    #[test]
    fn a_subtree_row_carries_its_depth_without_losing_the_rest() {
        let value = row_with_depth(&sample(42, Some(1)), 3);
        assert_eq!(value["depth"], json!(3));
        assert_eq!(value["pid"], json!(42));
        assert_eq!(value["exe"], json!("/usr/bin/p42"));
    }

    #[test]
    fn tree_without_descendants_says_it_did_not_expand() {
        let output = tree(&input(&json!({ "pid": std::process::id() }))).expect("tree");
        assert_eq!(output.value["descendants_requested"], json!(false));
        // `null` = 没要求展开，必须与「要求了但没有子进程」的 `[]` 能分开。
        assert!(output.value["descendants"].is_null());
        assert!(output.value["limits"].is_null());
        assert!(output.value["notes"].is_array());
        assert!(output.value["exe_visible"].is_boolean());
    }

    #[test]
    fn list_rows_carry_the_new_fields() {
        let output = list(&input(&json!({ "top": 1 }))).expect("list");
        assert!(output.value["exe_visible"].is_boolean());
        assert!(output.value["notes"].is_array());
        let row = &output.value["processes"][0];
        for key in ["exe", "exe_deleted", "service", "service_source"] {
            assert!(row.get(key).is_some(), "缺少 {key}：{row}");
        }
        assert!(row["thread"].is_boolean(), "{row}");
        // exe 要么是路径、要么是 null（内核线程 / 没权限），不能是空串。
        assert!(
            row["exe"].is_null() || row["exe"].as_str().is_some_and(|exe| !exe.is_empty()),
            "{row}"
        );
        assert!(
            row["exe_deleted"].is_null() || row["exe_deleted"].is_boolean(),
            "{row}"
        );
    }

    #[test]
    fn notes_say_how_many_rows_are_threads() {
        let notes = boundary_notes(10, 3, true, Vec::new());
        assert!(
            notes.iter().any(|note| note.contains("3 行是线程")),
            "{notes:?}"
        );
        // 有 `total` / `matched` 的 op 要顺带澄清「计的是行数」；
        // 没有这两个字段的 `process.tree` 不能提它们。
        assert!(notes[0].contains("total"), "{notes:?}");
        let tree_notes = boundary_notes(10, 3, false, Vec::new());
        assert!(!tree_notes[0].contains("total"), "{tree_notes:?}");

        // 没有线程行时不加这条噪声（macOS 本来就不列线程）。
        let quiet = boundary_notes(10, 0, true, Vec::new());
        assert!(
            !quiet.iter().any(|note| note.contains("行是线程")),
            "{quiet:?}"
        );
    }

    #[test]
    fn the_service_budget_note_only_appears_where_cgroup_exists() {
        // cgroup 只在 Linux 上有：macOS 上提「服务归属退化为可执行名」是废话。
        let notes = boundary_notes(usize::MAX, 0, true, Vec::new());
        let mentioned = notes.iter().any(|note| note.contains("服务归属的读取预算"));
        assert_eq!(mentioned, cfg!(target_os = "linux"), "{notes:?}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_live_process_reports_an_exe_that_is_not_deleted() {
        let output = tree(&input(&json!({ "pid": std::process::id() }))).expect("tree");
        let root = &output.value["chain"][0];
        let exe = root["exe"].as_str().expect("exe");
        assert!(exe.starts_with('/'), "{exe}");
        assert_eq!(root["exe_deleted"], json!(false));
        assert!(root["service_source"].is_string());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn open_files_of_the_current_process_lists_real_fds() {
        let pid = std::process::id();
        let output = open_files(&input(&json!({ "pid": pid, "limit": 10 }))).expect("list fds");
        assert_eq!(output.value["pid"], pid);
        assert!(output.value["fd_seen"].as_u64().unwrap_or(0) >= 1);
        // 进程至少有 0/1/2 三个标准 fd（测试运行时一定在）。
        assert!(output.value["counts"]["files"].is_u64());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn open_files_counts_stay_complete_when_the_listing_is_capped() {
        use std::time::{SystemTime, UNIX_EPOCH};

        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("wist-open-files-{suffix}"));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let a = dir.join("a.txt");
        let b = dir.join("b.txt");
        std::fs::write(&a, b"a").expect("write a");
        std::fs::write(&b, b"b").expect("write b");
        let held_a = std::fs::File::open(&a).expect("open a");
        let held_b = std::fs::File::open(&b).expect("open b");

        let output = open_files(&input(&json!({
            "pid": std::process::id(),
            "limit": 1
        })))
        .expect("list fds");

        assert_eq!(output.value["files"].as_array().expect("files").len(), 1);
        assert!(
            output.value["counts"]["files"].as_u64().unwrap_or(0) >= 2,
            "counts must not be capped by the listing limit: {}",
            output.value["counts"]
        );
        assert_eq!(output.value["truncated"], true);

        drop(held_a);
        drop(held_b);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn open_files_of_a_missing_pid_is_target_not_found() {
        let err = open_files(&input(&json!({ "pid": 4_000_000_000u32 }))).expect_err("missing");
        assert_eq!(err.code, codes::TARGET_NOT_FOUND);
    }
}

#[cfg(all(windows, test))]
mod windows_kill_tests {
    use super::*;

    fn input(args: &serde_json::Value) -> OpInput<'_> {
        OpInput {
            args,
            requested_by: "tester",
            config: None,
            allow_paths: &[],
            budget: KILL_SPEC.budget,
            step_timeout_ms: 10_000,
            backups: None,
        }
    }

    /// 真机：结束 agentd 自己拉起的子进程（安全目标），确认 terminat 生效。
    #[test]
    fn kill_terminates_a_child_process() {
        let mut child = std::process::Command::new("cmd")
            .args(["/c", "ping", "-n", "20", "127.0.0.1"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn child");
        let pid = child.id();

        let output = kill(&input(&json!({ "pid": pid, "force": true })))
            .expect("kill")
            .value;
        assert_eq!(output["was_running"], json!(true));
        assert_eq!(output["killed"], json!(true), "{output}");

        // 进程确实不在了（最多等 2s）
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        let mut alive = true;
        while std::time::Instant::now() < deadline {
            alive = crate::exec::process_control::process_exists(pid).unwrap_or(false);
            if !alive {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert!(!alive, "进程仍存活 pid={pid}");
        let _ = child.wait();
    }

    /// 拒绝结束 agentd 自身与 pid 0。
    #[test]
    fn kill_refuses_self_and_zero() {
        for args in [json!({"pid": 0}), json!({"pid": std::process::id()})] {
            let err = kill(&input(&args)).expect_err("must refuse");
            assert_eq!(err.code, codes::INVALID_ARGS, "{args}");
        }
    }

    /// R2：危险动作必须带风险等级（审批/审计走同一道闸门）。
    #[test]
    fn kill_spec_is_r2_and_covers_windows() {
        assert_eq!(crate::exec::opcode::risk_rank(KILL_SPEC.risk), 2);
        assert!(KILL_SPEC.platforms.contains(&"windows"));
    }
}

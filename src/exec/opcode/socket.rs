//! `socket.list`：本机监听（或全部）套接字。只读 `/proc/net/{tcp,tcp6,udp,udp6}` 与
//! `/proc/<pid>/fd`，**不 exec `ss` / `netstat`**。解析与调查面共用 `crate::sys_sockets`。
//!
//! 三条边界必须在输出里说出来，否则「没看到 8080」会被读成「没有 8080」：
//!
//! 1. **一次快照**：寿命短于一次读取的连接不会出现；
//! 2. **只覆盖 agent 所在 netns**：容器里的端口不在本结果里；
//! 3. **非 root 时属主不可见**（`owners_visible=false`），那不是「没有属主」。
//!
//! 另外：`listening_only=false` 会把已建立/其它状态的连接也列出来，这时 `state` 才有意义
//! （`established` / `time_wait` / …）。默认只给「在等连接」的那些。
//!
//! # 连接行（`listening_only=false`）
//!
//! 连接行带 `remote_addr` / `remote_port`：安全调查最常见的一问是「告警里的那个 IP **现在**
//! 是否还连着、是哪个进程连的」，只有本地地址回答不了。所以：
//!
//! * 分组键是 `(proto, 本地 addr/port, uid, state, 对端 addr/port)` —— 同一个本地端口上的
//!   多条连接各占一行，不再按本地端口合并；监听行没有对端，分组与以前一致（`remote_*` 为 `null`）；
//! * `remote`（IP / CIDR）与 `pid` 两个可选过滤，让繁忙主机不必把上千条连接全拉回来再筛；
//!   两者同时给出时是 **AND**（既要这个对端、又要这个进程）。
//!
//! 两个刻意的归一化，都在 `RemoteFilter` 里写明了：
//!
//! * `remote` 只接受 IP / CIDR（不做 DNS、不猜主机名），非法值直接 `INVALID_ARGS`；
//! * IPv4 条件会命中双栈监听下 `/proc/net/tcp6` 里的 `::ffff:a.b.c.d`（否则就是
//!   「明明连着却说没连着」）；反方向的 IPv6 条件不命中 IPv4。
//!
//! `skipped` 里的计数是「第一个没过上的过滤条件」（顺序：`proto` → `listening_only` →
//! 内核内部 socket → `pid` → `remote`），因此各计数之和 ≤ 扫到的 socket 数；
//! 而 `sources.unreadable` / `sources.unparsable_lines` 计的是「根本没看到的东西」——
//! 它们不为 0 时，零结果不能当成「没有」。
//!
//! `schema` 仍是 `wist.opcode.socket_list/v1`：只增字段与过滤参数，不删不改既有字段
//! （与 `wist.investigation.*/v1` 的「只增字段」口径一致）；读取方按字段有无降级即可。
//! 注意参数本身是 `deny_unknown_fields` 的：新版 wist-mcp 把 `remote` / `pid` 发给旧版
//! agentd 会得到 `INVALID_ARGS`（不会静默少数据），调用方要么容忍，要么先看 agentd 版本。

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::time::Instant;

use serde::Deserialize;
use serde_json::{Value, json};
use wist_contracts::action_plan::RiskLevel;

use super::{OpBudget, OpError, OpInput, OpOutput, OpSpec, codes, parse_args};
use crate::investigate::running_as_root;
use crate::sys_sockets::{self, Socket};

const SCHEMA: &str = "wist.opcode.socket_list/v1";
const DEFAULT_LIMIT: usize = 100;
const MAX_LIMIT: usize = 500;
const MAX_INODES: usize = 8;
const MAX_PIDS: usize = 20;

pub const LIST_SPEC: OpSpec = OpSpec {
    id: "socket.list",
    risk: RiskLevel::R0,
    platforms: &["linux"],
    budget: OpBudget::new(5_000, MAX_LIMIT, 0),
    handler: list,
};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ListArgs {
    /// `tcp` / `udp`；缺省 = 两种都列（各自含 v4/v6）。
    #[serde(default)]
    proto: Option<String>,
    /// 默认 `true`：只要在等连接的那些。给了 `remote` 又没给这个时默认 `false`
    /// （监听行没有对端，否则结果必然是空）。
    #[serde(default)]
    listening_only: Option<bool>,
    /// 只返回对端命中的连接：单个 IP 或 CIDR。
    #[serde(default)]
    remote: Option<String>,
    /// 只返回该进程持有的 socket。非 root 时不可用（见 `list`）。
    #[serde(default)]
    pid: Option<u32>,
    #[serde(default)]
    limit: Option<usize>,
}

/// `tcp` 覆盖 `tcp` + `tcp6`；`udp` 同理。闭集，别的值直接拒。
fn parse_proto(value: Option<&str>) -> Result<Option<&'static str>, OpError> {
    match value {
        None => Ok(None),
        Some("tcp") => Ok(Some("tcp")),
        Some("udp") => Ok(Some("udp")),
        Some(other) => Err(OpError::new(
            codes::INVALID_ARGS,
            format!("proto 只能是 tcp | udp，收到 `{other}`"),
        )),
    }
}

/// `remote` 的默认口径：只看连接（监听行没有对端）。显式给了 `listening_only` 时听调用方的。
fn default_listening_only(listening_only: Option<bool>, remote: Option<RemoteFilter>) -> bool {
    listening_only.unwrap_or(remote.is_none())
}

/// `remote` 过滤条件：单地址或 CIDR，只做前缀比较 —— 不做 DNS，不做「IPv4 映射到 IPv6」这类猜测。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RemoteFilter {
    base: IpAddr,
    prefix: u8,
}

impl RemoteFilter {
    fn parse(value: &str) -> Result<Self, OpError> {
        let (addr, prefix) = match value.split_once('/') {
            Some((addr, prefix)) => (addr, Some(prefix)),
            None => (value, None),
        };
        let base = addr.parse::<IpAddr>().map_err(|_| invalid_remote(value))?;
        let width: u8 = if base.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            None => width,
            Some(text) => match text.parse::<u8>() {
                Ok(prefix) if prefix <= width => prefix,
                _ => return Err(invalid_remote(value)),
            },
        };
        Ok(Self { base, prefix })
    }

    /// 地址解不出来（`/proc` 里不该出现）就算不命中 —— 过滤只回答「命中/不命中」。
    fn matches(&self, addr: &str) -> bool {
        let Ok(addr) = addr.parse::<IpAddr>() else {
            return false;
        };
        match (self.base, addr) {
            (IpAddr::V4(base), IpAddr::V4(addr)) => same_prefix(
                u128::from(u32::from(base)),
                u128::from(u32::from(addr)),
                32,
                self.prefix,
            ),
            (IpAddr::V6(base), IpAddr::V6(addr)) => {
                same_prefix(u128::from(base), u128::from(addr), 128, self.prefix)
            }
            // 双栈监听下 `/proc/net/tcp6` 把 IPv4 对端写成 `::ffff:a.b.c.d`。
            // IPv4 过滤条件命中这种形式（前缀按 IPv4 算）：问题问的是「这个 IP 现在还在不在」，
            // 在这里回「没有」是最坏的结果。反方向不做 —— IPv6 条件不命中 IPv4 地址。
            (IpAddr::V4(base), IpAddr::V6(addr)) => addr.to_ipv4_mapped().is_some_and(|mapped| {
                same_prefix(
                    u128::from(u32::from(base)),
                    u128::from(u32::from(mapped)),
                    32,
                    self.prefix,
                )
            }),
            (IpAddr::V6(_), IpAddr::V4(_)) => false,
        }
    }
}

impl std::fmt::Display for RemoteFilter {
    /// 回显归一化后的形式（`10.0.0.0/8`、单地址补成 `/32`），让调用方能复原过滤口径。
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.base, self.prefix)
    }
}

fn same_prefix(left: u128, right: u128, width: u32, prefix: u8) -> bool {
    let prefix = u32::from(prefix);
    if prefix == 0 {
        // 0 位前缀 = 整个地址族都命中；右移 32/128 位是 UB，先挡掉。
        return true;
    }
    let shift = width - prefix;
    (left >> shift) == (right >> shift)
}

fn invalid_remote(value: &str) -> OpError {
    OpError::new(
        codes::INVALID_ARGS,
        format!("remote 只能是 IP 或 CIDR（如 `203.0.113.10` / `10.0.0.0/8`），收到 `{value}`"),
    )
}

/// 调用方给的证据面（单测可以直接构造）。
struct Evidence<'a> {
    owners: &'a BTreeMap<u64, (u32, String)>,
    owners_visible: bool,
    owners_complete: bool,
    sources: Sources,
}

/// 套接字表的可读性：请求了几个来源、几个读不到、几行形状不认识。
///
/// 三个数都是「没看到的东西」：`unreadable` 是整张表没读到，`unparsable` 是读到了但不认识，
/// 后者不为 0 时结果的「没有这条连接」就不能当结论用。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Sources {
    /// `SOURCES` 里尝试读了几张表（四个 `/proc/net/*` 都读，所以恒等于来源数）。
    requested: usize,
    unreadable: usize,
    unparsable: usize,
}

/// 展示口径（已由调用方按预算解析好）。
struct Options {
    proto: Option<&'static str>,
    listening_only: bool,
    remote: Option<RemoteFilter>,
    pid: Option<u32>,
    limit: usize,
}

#[derive(Debug)]
struct Group {
    proto: String,
    addr: String,
    port: u16,
    /// 只有连接行有对端；监听行是 `None`。
    remote: Option<(String, u16)>,
    uid: u32,
    state: String,
    inodes: Vec<u64>,
    pids: BTreeSet<u32>,
    names: BTreeSet<String>,
}

fn row(group: &Group) -> Value {
    let remote_addr = group.remote.as_ref().map(|(addr, _)| addr.as_str());
    let remote_port = group.remote.as_ref().map(|(_, port)| *port);
    json!({
        "proto": group.proto,
        "family": sys_sockets::family_of(&group.proto),
        "addr": group.addr,
        "port": group.port,
        "remote_addr": remote_addr,
        "remote_port": remote_port,
        "scope": sys_sockets::bind_scope(&group.addr),
        "state": sys_sockets::state_name(&group.state, &group.proto),
        "uid": group.uid,
        "inodes": group.inodes,
        "pids": group.pids.iter().take(MAX_PIDS).collect::<Vec<_>>(),
        "processes": group.names.iter().take(MAX_PIDS).collect::<Vec<_>>(),
    })
}

/// 纯逻辑：套接字表与属主都由调用方给（单测因此不依赖本机的 `/proc`）。
///
/// 过滤按固定顺序短路：`proto` → `listening_only` → 内核内部 socket → `pid` → `remote`；
/// `skipped` 里的计数是「第一个没过的条件」，所以各计数之和 ≤ 扫到的 socket 数。
fn build(sockets: &[Socket], evidence: &Evidence<'_>, options: &Options) -> Value {
    type Key = (String, String, u16, u32, String, Option<(String, u16)>);

    let mut grouped: BTreeMap<Key, Group> = BTreeMap::new();
    let mut non_listening = 0u64;
    let mut kernel_internal = 0u64;
    let mut other_proto = 0u64;
    let mut other_pid = 0u64;
    let mut other_remote = 0u64;

    for socket in sockets {
        if let Some(only) = options.proto
            && !socket.proto.starts_with(only)
        {
            other_proto += 1;
            continue;
        }
        if options.listening_only && !sys_sockets::is_listening(socket) {
            non_listening += 1;
            continue;
        }
        if socket.inode == 0 {
            // 内核内部 socket（如 ICMP），没有可归属的进程。
            kernel_internal += 1;
            continue;
        }

        let owner = evidence.owners.get(&socket.inode);
        if let Some(want) = options.pid {
            match owner {
                Some((pid, _)) if *pid == want => {}
                // 含「这条 socket 没有属主」：过滤问的是「该 pid 持有它吗」，答案是「不是」。
                _ => {
                    other_pid += 1;
                    continue;
                }
            }
        }

        // 监听行没有对端：既命中不了 `remote`，也不能被算成一条「到这个对端的连接」。
        let remote = if sys_sockets::is_listening(socket) {
            None
        } else {
            Some((socket.remote_addr.clone(), socket.remote_port))
        };
        if let Some(filter) = options.remote
            && !remote
                .as_ref()
                .is_some_and(|(addr, _)| filter.matches(addr))
        {
            other_remote += 1;
            continue;
        }

        let key: Key = (
            socket.proto.clone(),
            socket.addr.clone(),
            socket.port,
            socket.uid,
            socket.state.clone(),
            remote.clone(),
        );
        let group = grouped.entry(key).or_insert_with(|| Group {
            proto: socket.proto.clone(),
            addr: socket.addr.clone(),
            port: socket.port,
            remote,
            uid: socket.uid,
            state: socket.state.clone(),
            inodes: Vec::new(),
            pids: BTreeSet::new(),
            names: BTreeSet::new(),
        });
        // `SO_REUSEPORT` 会让同一组出现多个 socket：留几个 inode 供与
        // `process.open_files` 对账，但不要无限长。
        if group.inodes.len() < MAX_INODES && !group.inodes.contains(&socket.inode) {
            group.inodes.push(socket.inode);
        }
        if let Some((pid, name)) = owner {
            group.pids.insert(*pid);
            if !name.is_empty() {
                group.names.insert(name.clone());
            }
        }
    }

    let mut groups: Vec<Group> = grouped.into_values().collect();
    // 对外的排前面：`all` → `specific` → `loopback`，再按端口、对端。
    // 比较时只借不拷：繁忙主机上（`listening_only=false`）组数可以上万，
    // 每次比较克隆 4 个 String 会白白分配 O(n log n) 次。
    groups.sort_by(|a, b| {
        (
            sys_sockets::scope_rank(&a.addr),
            a.port,
            a.proto.as_str(),
            a.addr.as_str(),
            a.state.as_str(),
            a.remote.as_ref().map(|(addr, port)| (addr.as_str(), *port)),
        )
            .cmp(&(
                sys_sockets::scope_rank(&b.addr),
                b.port,
                b.proto.as_str(),
                b.addr.as_str(),
                b.state.as_str(),
                b.remote.as_ref().map(|(addr, port)| (addr.as_str(), *port)),
            ))
    });

    let total = groups.len();
    let rows: Vec<Value> = groups.iter().take(options.limit).map(row).collect();

    let mut notes: Vec<String> = vec![
        "一次快照：寿命短于一次读取的连接不会出现在这里".to_string(),
        "只覆盖 agent 所在 netns；容器里的监听端口不在本结果里".to_string(),
    ];
    if options.remote.is_some() {
        notes.push(
            "`remote` 只匹配连接行；监听行没有对端，已被过滤（计入 skipped.other_remote）"
                .to_string(),
        );
        if options.listening_only {
            notes.push(
                "`remote` 与 `listening_only=true` 同时给：监听行没有对端，结果必然是空"
                    .to_string(),
            );
        }
    }
    if evidence.sources.unreadable > 0 {
        notes.push(format!(
            "{} 张套接字表读不到（/proc/net 受限？）：缺失的部分不在结果里",
            evidence.sources.unreadable
        ));
    }
    if evidence.sources.unparsable > 0 {
        notes.push(format!(
            "套接字表有 {} 行结构不认识（内核格式变了？），已跳过 —— 结果可能不完整",
            evidence.sources.unparsable
        ));
    }
    if !evidence.owners_visible {
        notes.push(
            "非 root：端口可见，但属主（pid / 进程名）不可见 —— 这不是「没有属主」".to_string(),
        );
    } else if !evidence.owners_complete {
        notes.push(format!(
            "进程表超过扫描预算（{} 个 fd 或本步预算）：部分端口没有属主",
            sys_sockets::MAX_FDS
        ));
        if options.pid.is_some() {
            // 「该 pid 没有连接」在这里可能是「没扫到它的 fd」，不能当成结论。
            notes
                .push("`pid` 过滤可能漏：进程表没扫完，只能保证「扫到的那部分里没有」".to_string());
        }
    }

    json!({
        "schema": SCHEMA,
        "proto": options.proto,
        "listening_only": options.listening_only,
        "remote": options.remote.map(|filter| filter.to_string()),
        "pid": options.pid,
        "sources": {
            "requested": evidence.sources.requested,
            "unreadable": evidence.sources.unreadable,
            "unparsable_lines": evidence.sources.unparsable,
        },
        "owners_visible": evidence.owners_visible,
        "owners_complete": evidence.owners_complete,
        "total": total,
        "returned": rows.len(),
        "truncated": total > rows.len(),
        "listeners": rows,
        "skipped": {
            "non_listening": non_listening,
            "kernel_internal": kernel_internal,
            "other_proto": other_proto,
            "other_pid": other_pid,
            "other_remote": other_remote,
        },
        "limits": { "inodes_per_socket_group": MAX_INODES, "pids_per_socket_group": MAX_PIDS },
        "notes": notes,
    })
}

fn list(input: &OpInput<'_>) -> Result<OpOutput, OpError> {
    let args: ListArgs = parse_args(input.args)?;
    let proto = parse_proto(args.proto.as_deref())?;
    let remote = args
        .remote
        .as_deref()
        .map(RemoteFilter::parse)
        .transpose()?;
    let listening_only = default_listening_only(args.listening_only, remote);
    let limit = args
        .limit
        .unwrap_or(DEFAULT_LIMIT)
        .clamp(1, input.budget.max_items.clamp(1, MAX_LIMIT));

    let owners_visible = running_as_root();
    if args.pid.is_some() && !owners_visible {
        // 不给空结果：非 root 下「没有这个 pid 的 socket」与「看不到别人的 fd」长得一样。
        return Err(OpError::new(
            codes::OP_FAILED,
            "非 root：看不到其它进程打开的 socket，pid 过滤只会得到空结果（请以 root 运行 agentd）",
        ));
    }

    let mut sockets: Vec<Socket> = Vec::new();
    let mut sources = Sources::default();
    // 四张表都读，再在 `build` 里按 `proto` 过滤：否则 `skipped.other_proto` 在真实路径上
    // 永远是 0（没读到的东西没法数），那个字段就是在骗读取方。四张表都是几百 KB 的小文件，
    // 多读两张的代价远小于「同一台机器上 `proto=tcp` 时看不到 udp 存在」。
    for (path, source_proto) in sys_sockets::SOURCES {
        sources.requested += 1;
        match std::fs::read_to_string(path) {
            Ok(text) => {
                let table = sys_sockets::parse_proc_net(&text, source_proto);
                sockets.extend(table.sockets);
                sources.unparsable += table.unparsable;
            }
            Err(_) => sources.unreadable += 1,
        }
    }
    if sources.requested > 0 && sources.unreadable == sources.requested {
        return Err(OpError::new(
            codes::OP_FAILED,
            format!(
                "读不到套接字表（{} 个来源全部不可读）；本机可能是受限容器（/proc/net 被隐藏）",
                sources.requested
            ),
        ));
    }

    let (owners, owners_complete) = if owners_visible {
        // 时间与 fd 条数双预算：`socket_owners` 会把「没扫完」如实报回来。
        sys_sockets::socket_owners(
            sys_sockets::MAX_FDS,
            Some(Instant::now() + input.budget.duration()),
        )
    } else {
        (BTreeMap::new(), true)
    };

    let evidence = Evidence {
        owners: &owners,
        owners_visible,
        owners_complete,
        sources,
    };
    Ok(OpOutput {
        value: build(
            &sockets,
            &evidence,
            &Options {
                proto,
                listening_only,
                remote,
                pid: args.pid,
                limit,
            },
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 监听 / 未连接的一条：对端是通配。
    fn socket(proto: &str, addr: &str, port: u16, uid: u32, inode: u64, state: &str) -> Socket {
        Socket {
            proto: proto.to_string(),
            addr: addr.to_string(),
            port,
            remote_addr: "0.0.0.0".to_string(),
            remote_port: 0,
            uid,
            inode,
            state: state.to_string(),
        }
    }

    /// 一条已建立的连接：本地 `addr:port` ↔ 对端 `remote_addr:remote_port`。
    fn conn(
        proto: &str,
        addr: &str,
        port: u16,
        remote_addr: &str,
        remote_port: u16,
        uid: u32,
        inode: u64,
    ) -> Socket {
        Socket {
            proto: proto.to_string(),
            addr: addr.to_string(),
            port,
            remote_addr: remote_addr.to_string(),
            remote_port,
            uid,
            inode,
            state: "01".to_string(),
        }
    }

    fn evidence(owners: &BTreeMap<u64, (u32, String)>) -> Evidence<'_> {
        Evidence {
            owners,
            owners_visible: true,
            owners_complete: true,
            sources: Sources {
                requested: 4,
                unreadable: 0,
                unparsable: 0,
            },
        }
    }

    fn opts(proto: Option<&'static str>, listening_only: bool, limit: usize) -> Options {
        Options {
            proto,
            listening_only,
            remote: None,
            pid: None,
            limit,
        }
    }

    fn filtering(mut options: Options, remote: Option<&str>, pid: Option<u32>) -> Options {
        options.remote = remote.map(|value| RemoteFilter::parse(value).expect("合法 remote"));
        options.pid = pid;
        options
    }

    fn names(value: &Value) -> Vec<String> {
        value["listeners"]
            .as_array()
            .expect("listeners")
            .iter()
            .map(|row| {
                format!(
                    "{}:{}",
                    row["addr"].as_str().unwrap_or_default(),
                    row["port"]
                )
            })
            .collect()
    }

    fn remotes(value: &Value) -> Vec<String> {
        value["listeners"]
            .as_array()
            .expect("listeners")
            .iter()
            .filter_map(|row| {
                row["remote_addr"]
                    .as_str()
                    .map(|addr| format!("{addr}:{}", row["remote_port"]))
            })
            .collect()
    }

    #[test]
    fn proto_is_a_closed_set() {
        assert_eq!(parse_proto(None).unwrap(), None);
        assert_eq!(parse_proto(Some("tcp")).unwrap(), Some("tcp"));
        assert_eq!(parse_proto(Some("udp")).unwrap(), Some("udp"));
        for bad in ["tcp6", "sctp", "TCP", ""] {
            assert_eq!(
                parse_proto(Some(bad)).unwrap_err().code,
                codes::INVALID_ARGS
            );
        }
    }

    #[test]
    fn default_listing_keeps_only_listeners_and_says_how_many_were_dropped() {
        let sockets = vec![
            socket("tcp", "0.0.0.0", 22, 0, 11, "0A"),
            socket("tcp", "10.0.0.5", 51234, 1000, 22, "01"),
            socket("udp", "0.0.0.0", 53, 0, 33, "07"),
            socket("tcp", "127.0.0.1", 6379, 0, 0, "0A"),
        ];
        let owners = BTreeMap::new();
        let value = build(&sockets, &evidence(&owners), &opts(None, true, 100));

        assert_eq!(
            value["total"], 2,
            "sshd 与 dns；redis 那条 inode=0 的内核内部 socket 被跳过"
        );
        assert_eq!(value["skipped"]["non_listening"], 1);
        assert_eq!(value["skipped"]["kernel_internal"], 1);
        assert_eq!(names(&value), vec!["0.0.0.0:22", "0.0.0.0:53"]);
        assert_eq!(value["listeners"][0]["scope"], "all");
        assert_eq!(value["listeners"][0]["family"], "ipv4");
        assert_eq!(value["listeners"][0]["state"], "listen");
        assert_eq!(value["listeners"][1]["state"], "unconnected");
    }

    #[test]
    fn listening_only_false_keeps_established_connections_with_state() {
        let sockets = vec![
            socket("tcp", "0.0.0.0", 22, 0, 11, "0A"),
            socket("tcp", "10.0.0.5", 51234, 1000, 22, "01"),
        ];
        let owners = BTreeMap::new();
        let value = build(&sockets, &evidence(&owners), &opts(None, false, 100));
        assert_eq!(value["total"], 2);
        let states: Vec<&str> = value["listeners"]
            .as_array()
            .expect("listeners")
            .iter()
            .map(|row| row["state"].as_str().unwrap_or_default())
            .collect();
        assert!(states.contains(&"established"));
        assert_eq!(value["skipped"]["non_listening"], 0);
    }

    #[test]
    fn listening_rows_carry_no_remote_and_connections_do() {
        let sockets = vec![
            socket("tcp", "0.0.0.0", 22, 0, 11, "0A"),
            conn("tcp", "10.0.0.5", 22, "203.0.113.7", 51515, 0, 12),
        ];
        let owners = BTreeMap::new();
        let value = build(&sockets, &evidence(&owners), &opts(None, false, 100));

        let rows = value["listeners"].as_array().expect("listeners");
        assert_eq!(rows.len(), 2);
        // 监听行：对端是 null，不是 `0.0.0.0:0` 那种「看起来像真地址」的值。
        assert_eq!(rows[0]["state"], "listen");
        assert_eq!(rows[0]["remote_addr"], json!(null));
        assert_eq!(rows[0]["remote_port"], json!(null));
        // 连接行：两端都在。
        assert_eq!(rows[1]["state"], "established");
        assert_eq!(rows[1]["addr"], "10.0.0.5");
        assert_eq!(rows[1]["port"], 22);
        assert_eq!(rows[1]["remote_addr"], "203.0.113.7");
        assert_eq!(rows[1]["remote_port"], 51515);
    }

    #[test]
    fn connections_on_one_local_port_get_one_row_each() {
        let sockets = vec![
            socket("tcp", "0.0.0.0", 22, 0, 11, "0A"),
            conn("tcp", "10.0.0.5", 22, "203.0.113.7", 51515, 0, 12),
            conn("tcp", "10.0.0.5", 22, "198.51.100.9", 40404, 0, 13),
        ];
        let mut owners = BTreeMap::new();
        owners.insert(12, (3296786, "sshd".to_string()));
        owners.insert(13, (3296786, "sshd".to_string()));

        let value = build(&sockets, &evidence(&owners), &opts(None, false, 100));
        assert_eq!(value["total"], 3, "同一个 sshd:22 上的两个会话必须是两行");
        assert_eq!(
            remotes(&value),
            vec!["198.51.100.9:40404", "203.0.113.7:51515"]
        );
        let rows = value["listeners"].as_array().expect("listeners");
        for row in &rows[1..] {
            assert_eq!(row["port"], 22);
            assert_eq!(row["processes"], json!(["sshd"]));
        }
    }

    #[test]
    fn remote_filter_takes_an_address_or_a_cidr() {
        let sockets = vec![
            socket("tcp", "0.0.0.0", 22, 0, 11, "0A"),
            conn("tcp", "10.0.0.5", 22, "203.0.113.7", 51515, 0, 12),
            conn("tcp", "10.0.0.5", 22, "198.51.100.9", 40404, 0, 13),
        ];
        let owners = BTreeMap::new();

        let cidr = build(
            &sockets,
            &evidence(&owners),
            &filtering(opts(None, false, 100), Some("203.0.113.0/24"), None),
        );
        assert_eq!(cidr["total"], 1);
        assert_eq!(remotes(&cidr), vec!["203.0.113.7:51515"]);
        assert_eq!(cidr["remote"], "203.0.113.0/24");
        assert_eq!(cidr["skipped"]["other_remote"], 2, "监听行 + 另一条连接");

        let single = build(
            &sockets,
            &evidence(&owners),
            &filtering(opts(None, false, 100), Some("198.51.100.9"), None),
        );
        assert_eq!(remotes(&single), vec!["198.51.100.9:40404"]);
        assert_eq!(single["remote"], "198.51.100.9/32", "回显归一化后的形式");
    }

    #[test]
    fn remote_defaults_to_connections_only_unless_listening_only_is_given() {
        // 监听行没有对端：`remote` 单独出现时若还开着 `listening_only`，结果必然是空。
        let remote = RemoteFilter::parse("203.0.113.0/24").unwrap();
        assert!(!default_listening_only(None, Some(remote)));
        assert!(default_listening_only(Some(true), Some(remote)));
        assert!(default_listening_only(None, None));
        assert!(!default_listening_only(Some(false), None));
    }

    #[test]
    fn pid_filter_keeps_only_that_processes_sockets() {
        let sockets = vec![
            socket("tcp", "0.0.0.0", 22, 0, 11, "0A"),
            conn("tcp", "10.0.0.5", 22, "203.0.113.7", 51515, 0, 12),
        ];
        let mut owners = BTreeMap::new();
        owners.insert(11, (421, "nginx".to_string()));
        owners.insert(12, (430, "sshd".to_string()));

        let value = build(
            &sockets,
            &evidence(&owners),
            &filtering(opts(None, false, 100), None, Some(430)),
        );
        assert_eq!(value["total"], 1);
        assert_eq!(value["listeners"][0]["processes"], json!(["sshd"]));
        assert_eq!(value["skipped"]["other_pid"], 1);
        assert_eq!(value["pid"], 430);
    }

    #[test]
    fn remote_is_a_closed_set_of_addresses_and_cidrs() {
        for bad in [
            "",
            "not-an-ip",
            "10.0.0.0/33",
            "::/129",
            "10.0.0.0/",
            "10.0.0.0/-1",
            "10.0.0.0/8/8",
        ] {
            assert_eq!(
                RemoteFilter::parse(bad).unwrap_err().code,
                codes::INVALID_ARGS,
                "{bad}"
            );
        }
        for good in [
            "10.0.0.5",
            "10.0.0.0/8",
            "0.0.0.0/0",
            "::1",
            "2001:db8::/32",
        ] {
            assert!(RemoteFilter::parse(good).is_ok(), "{good}");
        }
    }

    #[test]
    fn cidr_prefixes_match_only_inside_their_range() {
        let lan = RemoteFilter::parse("10.0.0.0/8").unwrap();
        assert!(lan.matches("10.255.1.2"));
        assert!(!lan.matches("11.0.0.1"));
        // 唯一的跨族归一化：双栈监听下 IPv4 对端会以 `::ffff:a.b.c.d` 出现。
        assert!(lan.matches("::ffff:10.0.0.1"));
        assert!(!lan.matches("2001:db8::1"));
        assert!(
            RemoteFilter::parse("0.0.0.0/0")
                .unwrap()
                .matches("203.0.113.7")
        );

        let doc = RemoteFilter::parse("2001:db8::/32").unwrap();
        assert!(doc.matches("2001:db8::1"));
        assert!(!doc.matches("2001:db9::1"));
    }

    #[test]
    fn remote_and_pid_are_combined_with_and() {
        let sockets = vec![
            conn("tcp", "10.0.0.5", 22, "203.0.113.7", 51515, 0, 12),
            conn("tcp", "10.0.0.5", 22, "203.0.113.7", 51516, 0, 13),
        ];
        let mut owners = BTreeMap::new();
        owners.insert(12, (430, "sshd".to_string()));
        owners.insert(13, (999, "curl".to_string()));

        let value = build(
            &sockets,
            &evidence(&owners),
            &filtering(opts(None, false, 100), Some("203.0.113.7"), Some(430)),
        );
        assert_eq!(value["total"], 1, "既要这个对端，又要这个进程");
        assert_eq!(value["listeners"][0]["remote_port"], 51515);
        assert_eq!(value["listeners"][0]["processes"], json!(["sshd"]));
    }

    #[test]
    fn a_v4_filter_matches_a_v4_mapped_v6_peer() {
        // 双栈监听下 `/proc/net/tcp6` 把 IPv4 对端写成 `::ffff:a.b.c.d`。
        let sockets = vec![conn(
            "tcp6",
            "::ffff:10.0.0.5",
            22,
            "::ffff:203.0.113.7",
            51515,
            0,
            12,
        )];
        let owners = BTreeMap::new();
        let value = build(
            &sockets,
            &evidence(&owners),
            &filtering(opts(None, false, 100), Some("203.0.113.0/24"), None),
        );
        assert_eq!(value["total"], 1, "IPv4 条件要能命中 v4-mapped 地址");
        // 输出保持内核原样，不做重写。
        assert_eq!(value["listeners"][0]["remote_addr"], "::ffff:203.0.113.7");
        assert_eq!(value["listeners"][0]["family"], "ipv6");

        let v6 = build(
            &sockets,
            &evidence(&owners),
            &filtering(opts(None, false, 100), Some("2001:db8::/32"), None),
        );
        assert_eq!(v6["total"], 0, "IPv6 条件不反向命中 IPv4");
    }

    #[test]
    fn remote_with_listening_only_says_the_result_must_be_empty() {
        let sockets = vec![socket("tcp", "0.0.0.0", 22, 0, 11, "0A")];
        let owners = BTreeMap::new();
        let value = build(
            &sockets,
            &evidence(&owners),
            &filtering(opts(None, true, 100), Some("203.0.113.7"), None),
        );
        assert_eq!(value["total"], 0);
        assert_eq!(value["skipped"]["other_remote"], 1);
        let notes = value["notes"].as_array().expect("notes");
        assert!(
            notes
                .iter()
                .any(|note| note.as_str().unwrap_or_default().contains("必然是空")),
            "{notes:?}"
        );
    }

    #[test]
    fn an_unreadable_source_is_reported() {
        let sockets: Vec<Socket> = Vec::new();
        let owners = BTreeMap::new();
        let mut evidence = evidence(&owners);
        evidence.sources.unreadable = 2;
        let value = build(&sockets, &evidence, &opts(None, true, 100));
        assert_eq!(value["sources"]["unreadable"], 2);
        let notes = value["notes"].as_array().expect("notes");
        assert!(
            notes
                .iter()
                .any(|note| note.as_str().unwrap_or_default().contains("读不到")),
            "{notes:?}"
        );
    }

    #[test]
    fn unparsable_rows_are_reported_with_the_count() {
        let sockets = vec![socket("tcp", "0.0.0.0", 22, 0, 11, "0A")];
        let owners = BTreeMap::new();
        let mut evidence = evidence(&owners);
        evidence.sources.unparsable = 3;
        let value = build(&sockets, &evidence, &opts(None, true, 100));
        assert_eq!(value["sources"]["unparsable_lines"], 3);
        let notes = value["notes"].as_array().expect("notes");
        assert!(
            notes
                .iter()
                .any(|note| note.as_str().unwrap_or_default().contains("结构不认识")),
            "{notes:?}"
        );
    }

    #[test]
    fn pid_filter_says_it_may_miss_when_the_owner_scan_is_incomplete() {
        let sockets = vec![conn("tcp", "10.0.0.5", 22, "203.0.113.7", 51515, 0, 12)];
        let owners = BTreeMap::new();
        let mut evidence = evidence(&owners);
        evidence.owners_complete = false;
        let value = build(
            &sockets,
            &evidence,
            &filtering(opts(None, false, 100), None, Some(430)),
        );
        // 扫不完整时，没拿到属主的 socket 一律算不命中（`other_pid`），所以要明说可能漏。
        assert_eq!(value["total"], 0);
        assert_eq!(value["skipped"]["other_pid"], 1);
        let notes = value["notes"].as_array().expect("notes");
        assert!(
            notes
                .iter()
                .any(|note| note.as_str().unwrap_or_default().contains("可能漏")),
            "{notes:?}"
        );
    }

    #[test]
    fn proto_filter_covers_v4_and_v6_of_the_same_protocol() {
        let sockets = vec![
            socket("tcp", "0.0.0.0", 80, 0, 1, "0A"),
            socket("tcp6", "::", 80, 0, 2, "0A"),
            socket("udp", "0.0.0.0", 53, 0, 3, "07"),
        ];
        let owners = BTreeMap::new();
        let value = build(&sockets, &evidence(&owners), &opts(Some("tcp"), true, 100));
        assert_eq!(value["proto"], "tcp");
        assert_eq!(value["total"], 2);
        assert_eq!(value["skipped"]["other_proto"], 1);
        let families: Vec<&str> = value["listeners"]
            .as_array()
            .expect("listeners")
            .iter()
            .map(|row| row["family"].as_str().unwrap_or_default())
            .collect();
        assert_eq!(families, vec!["ipv4", "ipv6"]);
    }

    #[test]
    fn reuseport_sockets_collapse_into_one_row_with_several_inodes() {
        let sockets = vec![
            socket("tcp", "0.0.0.0", 8080, 0, 100, "0A"),
            socket("tcp", "0.0.0.0", 8080, 0, 101, "0A"),
        ];
        let mut owners = BTreeMap::new();
        owners.insert(100, (4242, "java".to_string()));
        owners.insert(101, (4243, "java".to_string()));

        let value = build(&sockets, &evidence(&owners), &opts(None, true, 100));
        assert_eq!(value["total"], 1);
        let row = &value["listeners"][0];
        assert_eq!(row["inodes"], json!([100, 101]));
        assert_eq!(row["pids"], json!([4242, 4243]));
        assert_eq!(row["processes"], json!(["java"]));
    }

    #[test]
    fn non_root_output_says_owners_are_invisible() {
        let sockets = vec![socket("tcp", "0.0.0.0", 22, 0, 11, "0A")];
        let owners = BTreeMap::new();
        let mut evidence = evidence(&owners);
        evidence.owners_visible = false;
        let value = build(&sockets, &evidence, &opts(None, true, 100));
        assert_eq!(value["owners_visible"], false);
        assert!(
            value["listeners"][0]["pids"]
                .as_array()
                .expect("pids")
                .is_empty()
        );
        let notes = value["notes"].as_array().expect("notes");
        assert!(
            notes
                .iter()
                .any(|note| note.as_str().unwrap_or_default().contains("非 root")),
            "{notes:?}"
        );
    }

    #[test]
    fn an_exhausted_owner_scan_is_reported_not_hidden() {
        let sockets = vec![socket("tcp", "0.0.0.0", 22, 0, 11, "0A")];
        let owners = BTreeMap::new();
        let mut evidence = evidence(&owners);
        evidence.owners_complete = false;
        let value = build(&sockets, &evidence, &opts(None, true, 100));
        assert_eq!(value["owners_complete"], false);
        let notes = value["notes"].as_array().expect("notes");
        assert!(
            notes
                .iter()
                .any(|note| note.as_str().unwrap_or_default().contains("扫描预算")),
            "{notes:?}"
        );
    }

    #[test]
    fn listing_is_truncated_by_limit_but_total_stays_exact() {
        let sockets: Vec<Socket> = (0..5)
            .map(|index| {
                socket(
                    "tcp",
                    "0.0.0.0",
                    8000 + index,
                    0,
                    100 + u64::from(index),
                    "0A",
                )
            })
            .collect();
        let owners = BTreeMap::new();
        let value = build(&sockets, &evidence(&owners), &opts(None, true, 2));
        assert_eq!(value["total"], 5);
        assert_eq!(value["returned"], 2);
        assert_eq!(value["truncated"], true);
    }

    #[test]
    fn op_metadata_is_read_only_and_linux_only() {
        assert_eq!(LIST_SPEC.risk, RiskLevel::R0);
        assert_eq!(LIST_SPEC.platforms, &["linux"]);
    }
}

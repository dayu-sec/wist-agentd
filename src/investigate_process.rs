//! 进程事实抽取（`extract_fact` 通道 `fact_kind=process`）：把本机进程采样成结构化**扩展事实**
//! （`wist.extfact.process/v1`，见 `wist-design/doc/design/center/investigation-surfaces.md` §8）。
//!
//! 为什么单开一条通道而不是复用 `load` / `process.list`：
//! * `load` 是"谁在吃 CPU/内存"的现场排查，报告带 CPU 窗口，不产出资产事实；
//! * `process.list` 是 exec 的按需查询通道，每次调用都写 Atlas 会把资产表变成遥测量；
//! * 扩展事实只在专门的 `extract_fact` 通道完成时产出，由 daemon 经 `DSNAP` 回传，
//!   交给 Atlas 合并进进程视图（只 enrich 已存在的 discovery 进程）。
//!
//! 边界（与契约一致）：
//! * `identity` 必须与 discovery 的进程身份令牌**同源**（Linux `linux_proc_start:`、
//!   macOS `ps_lstart:`、Windows `start_time.to_string()`）；取不到的进程不产出条目。
//! * `executable` 必填非空：取不到 exe 的进程（内核线程 / 非 root 读不到别人）不产出条目。
//! * **不带 `command_line` / `process_state` / `memory_rss`**：`command_line` 留在调查报告/
//!   按需通道并走脱敏策略；state/rss 属于遥测链路。
//! * 本模块只做只读采样（`snapshot_processes_once` + 身份/账号查询），不写盘、不 exec。

use std::collections::BTreeMap;

#[cfg(any(unix, test))]
use wist_contracts::extended_fact::ACCOUNT_KIND_UNIX_UID;
#[cfg(windows)]
use wist_contracts::extended_fact::ACCOUNT_KIND_WINDOWS_SID;
use wist_contracts::extended_fact::{
    EXTFACT_PROCESS_SCHEMA_V1, ExtendedFactAccount, ExtendedFactHost, ExtendedFactProcess,
    ProcessExtendedFact, TOPIC_PROCESS as EXTFACT_TOPIC_PROCESS,
};
use wist_shared::time::now_rfc3339;

use crate::config::agent_config::AgentConfig;
use crate::investigate_load::{ProcessSample, snapshot_processes_once};

/// 调查任务完成时产出的扩展事实草稿。
///
/// `command_id` 在 daemon 收尾回传时注入（扫描任务不知道命令 id 的解包时机也可以不关心），
/// 其余字段（host / observed_at / processes）在调查执行时定下来。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProcessExtendedFactDraft {
    pub observed_at: String,
    pub host: ExtendedFactHost,
    pub processes: Vec<ExtendedFactProcess>,
}

impl ProcessExtendedFactDraft {
    /// 注入触发本次调查的命令 id，得到可校验/可上行的 `wist.extfact.process/v1`。
    pub(crate) fn into_fact(self, command_id: &str) -> ProcessExtendedFact {
        ProcessExtendedFact {
            schema: EXTFACT_PROCESS_SCHEMA_V1.to_string(),
            observed_at: self.observed_at,
            command_id: command_id.to_string(),
            topic: EXTFACT_TOPIC_PROCESS.to_string(),
            host: self.host,
            processes: self.processes,
        }
    }
}

/// 只产出进程扩展事实草稿（`extract_fact` 通道用；不构造调查报告）。
pub(crate) fn extract_draft(
    config: Option<&AgentConfig>,
) -> Result<ProcessExtendedFactDraft, String> {
    let samples = snapshot_processes_once(config)?;
    let identities = IdentityLookup::load();
    let uid_names = unix_uid_names();
    let observed_at = now_rfc3339();
    let entries = collect_entries(
        &samples,
        |sample| identities.identity_of(sample),
        |sample| account_of(sample, &uid_names),
    );
    Ok(ProcessExtendedFactDraft {
        observed_at,
        host: local_host(),
        processes: entries,
    })
}

/// 把采样表收敛成扩展事实条目：先排掉线程 / 无 exe 的进程，再去查身份与账号。
///
/// 为什么先过滤再查：身份在 Linux 上要读 `/proc/<pid>/stat`，Windows 账号要逐进程开令牌；
/// 线程与无 exe 的进程（内核线程 / 权限不足）怎么查都不会产出条目。
fn collect_entries<F, G>(
    samples: &[ProcessSample],
    mut identity_of: F,
    mut account_of: G,
) -> Vec<ExtendedFactProcess>
where
    F: FnMut(&ProcessSample) -> Option<String>,
    G: FnMut(&ProcessSample) -> Option<ExtendedFactAccount>,
{
    let mut entries = Vec::new();
    for sample in samples {
        if candidate_process(sample).is_err() {
            continue;
        }
        let identity = identity_of(sample);
        let account = account_of(sample);
        if let Ok(entry) = process_entry(sample, identity, account) {
            entries.push(entry);
        }
    }
    // 按 pid 稳定排序：扩展事实保持确定性顺序。
    entries.sort_by_key(|entry| entry.pid);
    entries
}

/// 一条进程样本不产出扩展事实的原因。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SkipReason {
    Thread,
    BadPid,
    NoExecutable,
    NoIdentity,
}

/// 不需要查身份/账号就能判定的候选资格：线程、无效 pid、无 executable。
struct ProcessCandidate<'a> {
    pid: i32,
    executable: &'a str,
}

fn candidate_process(sample: &ProcessSample) -> Result<ProcessCandidate<'_>, SkipReason> {
    if sample.thread {
        return Err(SkipReason::Thread);
    }
    let pid = i32::try_from(sample.pid)
        .ok()
        .filter(|pid| *pid > 0)
        .ok_or(SkipReason::BadPid)?;
    let executable = sample
        .exe
        .as_deref()
        .map(str::trim)
        .filter(|path| !path.is_empty())
        .ok_or(SkipReason::NoExecutable)?;
    Ok(ProcessCandidate { pid, executable })
}

/// 把一条采样映射成扩展事实条目。纯函数：字段缺失就按契约跳过，不编造。
fn process_entry(
    sample: &ProcessSample,
    identity: Option<String>,
    account: Option<ExtendedFactAccount>,
) -> Result<ExtendedFactProcess, SkipReason> {
    let candidate = candidate_process(sample)?;
    let identity = identity
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .ok_or(SkipReason::NoIdentity)?;
    Ok(ExtendedFactProcess {
        pid: candidate.pid,
        identity,
        executable: candidate.executable.to_string(),
        ppid: sample.ppid.and_then(|ppid| i32::try_from(ppid).ok()),
        account,
        start_time: sample.start_time_unix,
    })
}

/// 主机定位：与 discovery 主机面同源（`host.name` / `host.id`）。
///
/// `machine_id` 只在 `host.id` 是真实机器标识时给：`hostname:<name>` 是读不到
/// machine-id 时的回退名，Atlas 适配器不会把它当 `machine_id`（见 `is_real_machine_id`），
/// 这里跟着同一个口径，否则会带着一个 Atlas 不存在的主机键去匹配。
pub(crate) fn local_host() -> ExtendedFactHost {
    let host_name = crate::discovery::host::default_host_name();
    let host_id = crate::discovery::host::default_host_id();
    let machine_id = (!host_id.starts_with("hostname:")).then_some(host_id);
    ExtendedFactHost {
        host_name,
        machine_id,
    }
}

/// Windows 身份令牌规则：与 discovery 进程面同源（`start_time > 0 → start_time.to_string()`）。
///
/// 抽成纯函数是为了在非 Windows 上也能锁定这条规则：它一旦漂移，Atlas 按
/// `(host, pid, identity)` 就永远匹配不上 discovery 进程。
#[cfg(any(windows, test))]
fn windows_identity_from_start_time(start_time_unix: Option<u64>) -> Option<String> {
    start_time_unix
        .filter(|start| *start > 0)
        .map(|start| start.to_string())
}

/// 身份令牌查询：三个平台的令牌规则必须与 discovery 的进程面一致。
struct IdentityLookup {
    #[cfg(all(unix, not(target_os = "linux")))]
    tokens: BTreeMap<u32, String>,
}

impl IdentityLookup {
    fn load() -> Self {
        #[cfg(all(unix, not(target_os = "linux")))]
        {
            // macOS 没有 /proc：与 discovery 一样用一轮 `ps -axo` 的进程表，不按 pid 逐个 fork。
            let snapshot = crate::sys_proc::snapshot();
            let tokens = snapshot
                .iter()
                .filter_map(|row| row.start_token.clone().map(|token| (row.pid, token)))
                .collect();
            Self { tokens }
        }
        #[cfg(not(all(unix, not(target_os = "linux"))))]
        {
            Self {}
        }
    }

    fn identity_of(&self, sample: &ProcessSample) -> Option<String> {
        #[cfg(target_os = "linux")]
        {
            let _ = self;
            crate::process_control::process_identity(sample.pid)
                .ok()
                .flatten()
        }
        #[cfg(all(unix, not(target_os = "linux")))]
        {
            self.tokens.get(&sample.pid).cloned()
        }
        #[cfg(windows)]
        {
            let _ = self;
            windows_identity_from_start_time(sample.start_time_unix)
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = self;
            let _ = sample;
            None
        }
    }
}

#[cfg(unix)]
fn unix_uid_names() -> BTreeMap<u32, String> {
    std::fs::read_to_string("/etc/passwd")
        .map(|text| {
            crate::investigate_accounts::parse_passwd(&text)
                .into_iter()
                .map(|entry| (entry.uid, entry.name))
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(not(unix))]
fn unix_uid_names() -> BTreeMap<u32, String> {
    BTreeMap::new()
}

#[cfg(unix)]
fn unix_account(uid: Option<u32>, names: &BTreeMap<u32, String>) -> Option<ExtendedFactAccount> {
    let uid = uid?;
    Some(ExtendedFactAccount {
        kind: ACCOUNT_KIND_UNIX_UID.to_string(),
        id: uid.to_string(),
        name: names.get(&uid).cloned(),
    })
}

#[cfg(windows)]
fn account_of(
    sample: &ProcessSample,
    _names: &BTreeMap<u32, String>,
) -> Option<ExtendedFactAccount> {
    let sid = crate::discovery::process::process_account_sid(sample.pid)?;
    Some(ExtendedFactAccount {
        kind: ACCOUNT_KIND_WINDOWS_SID.to_string(),
        id: sid,
        name: None,
    })
}

#[cfg(not(any(unix, windows)))]
fn account_of(
    sample: &ProcessSample,
    _names: &BTreeMap<u32, String>,
) -> Option<ExtendedFactAccount> {
    let _ = sample;
    None
}

#[cfg(unix)]
fn account_of(
    sample: &ProcessSample,
    names: &BTreeMap<u32, String>,
) -> Option<ExtendedFactAccount> {
    unix_account(sample.uid, names)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(pid: u32) -> ProcessSample {
        ProcessSample {
            pid,
            name: "nginx".to_string(),
            ppid: Some(1),
            uid: Some(0),
            cpu: 0.0,
            rss: 1024,
            state: "S".to_string(),
            run_time: 10,
            start_time_unix: Some(1_765_790_000),
            container_id: None,
            agent: false,
            thread: false,
            exe: Some("/usr/bin/nginx".to_string()),
            exe_deleted: None,
            service: String::new(),
            service_source: "exe",
        }
    }

    #[test]
    fn process_entry_maps_all_extended_fields() {
        let account = ExtendedFactAccount {
            kind: ACCOUNT_KIND_UNIX_UID.to_string(),
            id: "0".to_string(),
            name: Some("root".to_string()),
        };
        let entry = process_entry(
            &sample(1234),
            Some("linux_proc_start:99".to_string()),
            Some(account.clone()),
        )
        .expect("eligible process");
        assert_eq!(entry.pid, 1234);
        assert_eq!(entry.ppid, Some(1));
        assert_eq!(entry.identity, "linux_proc_start:99");
        assert_eq!(entry.executable, "/usr/bin/nginx");
        assert_eq!(entry.account, Some(account));
        assert_eq!(entry.start_time, Some(1_765_790_000));
    }

    #[test]
    fn process_entry_treats_out_of_range_pid_and_ppid_conservatively() {
        let overflow_pid = sample(u32::MAX);
        assert_eq!(
            process_entry(&overflow_pid, Some("id".into()), None),
            Err(SkipReason::BadPid),
            "pid 超出 i32 不能截断后发出去"
        );

        let mut overflow_ppid = sample(7);
        overflow_ppid.ppid = Some(u32::MAX);
        let entry = process_entry(&overflow_ppid, Some("id".into()), None).expect("eligible");
        assert_eq!(entry.ppid, None, "ppid 超出 i32 时省略，不编造");
    }

    #[test]
    fn process_entry_skips_threads_missing_exe_and_missing_identity() {
        let mut thread = sample(10);
        thread.thread = true;
        assert_eq!(
            process_entry(&thread, Some("linux_proc_start:1".into()), None),
            Err(SkipReason::Thread)
        );

        let mut no_exe = sample(11);
        no_exe.exe = None;
        assert_eq!(
            process_entry(&no_exe, Some("linux_proc_start:1".into()), None),
            Err(SkipReason::NoExecutable)
        );

        let mut blank_exe = sample(12);
        blank_exe.exe = Some("   ".to_string());
        assert_eq!(
            process_entry(&blank_exe, Some("linux_proc_start:1".into()), None),
            Err(SkipReason::NoExecutable)
        );

        assert_eq!(
            process_entry(&sample(13), None, None),
            Err(SkipReason::NoIdentity)
        );
        assert_eq!(
            process_entry(&sample(13), Some("  ".into()), None),
            Err(SkipReason::NoIdentity)
        );
        assert_eq!(
            process_entry(&sample(0), Some("x".into()), None),
            Err(SkipReason::BadPid)
        );
    }

    #[test]
    fn collect_entries_filters_before_identity_and_account_lookup_and_sorts_by_pid() {
        let mut thread = sample(20);
        thread.thread = true;
        let mut no_exe = sample(40);
        no_exe.exe = None;
        let mut bad_pid = sample(0);
        bad_pid.exe = Some("/usr/bin/kernel".to_string());
        let samples = vec![no_exe, sample(30), thread, sample(50), bad_pid, sample(10)];
        let mut identity_calls = Vec::new();
        let mut account_calls = Vec::new();
        let entries = collect_entries(
            &samples,
            |sample| {
                identity_calls.push(sample.pid);
                (sample.pid != 50).then(|| format!("id-{}", sample.pid))
            },
            |sample| {
                account_calls.push(sample.pid);
                Some(ExtendedFactAccount {
                    kind: ACCOUNT_KIND_UNIX_UID.to_string(),
                    id: sample.pid.to_string(),
                    name: None,
                })
            },
        );
        assert_eq!(
            entries.iter().map(|entry| entry.pid).collect::<Vec<_>>(),
            vec![10, 30],
            "应按 pid 稳定排序"
        );
        assert_eq!(
            identity_calls,
            vec![30, 50, 10],
            "线程 / 无 exe / 无效 pid 不应触发身份查询"
        );
        assert_eq!(
            account_calls,
            vec![30, 50, 10],
            "线程 / 无 exe / 无效 pid 不应触发账号查询"
        );
    }

    #[test]
    fn extended_fact_draft_is_contract_valid() {
        let entry = process_entry(&sample(42), Some("linux_proc_start:4242".to_string()), None)
            .expect("eligible");
        let draft = ProcessExtendedFactDraft {
            observed_at: "2026-12-16T15:40:00Z".to_string(),
            host: ExtendedFactHost {
                host_name: "node-02".to_string(),
                machine_id: Some("machine-abc".to_string()),
            },
            processes: vec![entry],
        };
        let fact = draft.into_fact("cmd-process-1");
        assert_eq!(fact.schema, EXTFACT_PROCESS_SCHEMA_V1);
        assert_eq!(fact.topic, "process");
        assert_eq!(fact.command_id, "cmd-process-1");
        fact.validate().expect("契约校验必须通过");
    }

    #[cfg(unix)]
    #[test]
    fn unix_account_uses_passwd_name_or_omits_it() {
        let names = BTreeMap::from([(0, "root".to_string())]);
        let root = unix_account(Some(0), &names).expect("uid 0 has account");
        assert_eq!(root.kind, "unix-uid");
        assert_eq!(root.id, "0");
        assert_eq!(root.name.as_deref(), Some("root"));

        let unknown = unix_account(Some(424242), &names).expect("uid still carried");
        assert_eq!(unknown.id, "424242");
        assert_eq!(unknown.name, None, "查不到用户名不编造");
        assert_eq!(unix_account(None, &names), None);
    }

    #[test]
    fn local_host_machine_id_follows_discovery_and_atlas_rule() {
        let host = local_host();
        assert!(!host.host_name.is_empty());
        let discovery_id = crate::discovery::host::default_host_id();
        if discovery_id.starts_with("hostname:") {
            assert_eq!(host.machine_id, None, "hostname 回退不能冒充 machine_id");
        } else {
            assert_eq!(host.machine_id.as_deref(), Some(discovery_id.as_str()));
        }
    }

    #[test]
    fn extract_draft_produces_a_valid_fact() {
        let draft = extract_draft(None).expect("process extraction runs");
        // 当前测试进程应能拿到 identity + exe（否则这台机器的采样一定有权限问题）。
        assert!(
            draft
                .processes
                .iter()
                .any(|entry| entry.pid == std::process::id() as i32),
            "当前测试进程应出现在扩展事实里"
        );
        for entry in &draft.processes {
            assert!(!entry.identity.trim().is_empty());
            assert!(!entry.executable.trim().is_empty());
        }
        let fact = draft.into_fact("cmd-test");
        fact.validate().expect("扩展事实必须通过契约校验");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn identity_lookup_matches_discovery_token_source() {
        let pid = std::process::id();
        let sample = sample(pid);
        let lookup = IdentityLookup::load();
        assert_eq!(
            lookup.identity_of(&sample),
            crate::process_control::process_identity(pid).ok().flatten()
        );
        assert!(
            lookup.identity_of(&sample).is_some(),
            "当前进程的 /proc/<pid>/stat 必须能取到启动令牌"
        );
    }

    #[test]
    fn windows_identity_uses_start_time_seconds_like_discovery() {
        assert_eq!(
            windows_identity_from_start_time(Some(1_700_000_000)),
            Some("1700000000".to_string())
        );
        assert_eq!(
            windows_identity_from_start_time(None),
            None,
            "没有启动时刻不能编造 identity"
        );
        assert_eq!(
            windows_identity_from_start_time(Some(0)),
            None,
            "start_time = 0 与 discovery 同口径视为不可用"
        );
    }
}

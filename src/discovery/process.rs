//! Process discovery probe skeleton.

#[cfg(windows)]
#[path = "process_windows.rs"]
mod process_windows;

#[cfg(target_os = "linux")]
use std::fs;
use std::io;

use std::collections::BTreeMap;

use wist_contracts::discovery::{DiscoveredResource, DiscoveredTarget, DiscoveryOrigin};
use wist_shared::time::now_rfc3339;

// 身份令牌：Linux 走 `/proc/<pid>/stat`；macOS 由 `sys_proc` 的进程表提供。
#[cfg(target_os = "linux")]
use crate::process_control::process_identity;

use super::host::default_host_id;
use super::{DiscoveryError, DiscoveryProbe, DiscoverySourceKind, ProbeOutput};

#[derive(::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Discovery", module = "Discovery.Probe")]
pub struct ProcessDiscoveryProbe;

impl DiscoveryProbe for ProcessDiscoveryProbe {
    fn name(&self) -> &'static str {
        "process"
    }

    fn source(&self) -> DiscoverySourceKind {
        DiscoverySourceKind::LocalRuntime
    }

    fn refresh_interval(&self) -> std::time::Duration {
        // 这是**内建默认值**：与策展数据 `wist-knowledge/aspect-policies.toml` 里的
        // `default_interval_seconds` 同值，只在拿不到平台下发的策略表（断网 / 网关未配表）时生效。
        // 拿得到表就由表盖过（见 `DiscoveryRuntime` 的到期判定）；改策展值不必改这里。

        std::time::Duration::from_secs(300)
    }

    fn refresh(&self, _now: std::time::SystemTime) -> Result<ProbeOutput, DiscoveryError> {
        let discovered_at = now_rfc3339();
        let host_id = default_host_id();
        let source = self.source().as_str().to_string();
        let observed_at = discovered_at.clone();
        let origin_id = format!("{}:{}:{}", source, self.name(), observed_at);
        let (processes, extras) = list_processes_with_extras().map_err(|err| {
            super::probe_failed(
                self.name(),
                self.source(),
                format!("process discovery failed: {err}"),
            )
        })?;

        let mut resources = Vec::with_capacity(processes.len());
        let mut targets = Vec::with_capacity(processes.len());
        for process in processes {
            let resource_id = process.resource_id(&host_id);
            let target_id = process.target_id(&host_id);
            let attributes = process_attributes(&process, extras.get(&process.pid));
            let mut execution_hints = BTreeMap::new();
            execution_hints.insert("process.pid".to_string(), process.pid.to_string());
            if let Some(identity) = &process.identity {
                execution_hints.insert("process.identity".to_string(), identity.clone());
            }
            if process.identity.is_none() {
                execution_hints.insert(
                    "discovery.identity_strength".to_string(),
                    "weak".to_string(),
                );
            }
            if process.identity_unavailable {
                execution_hints.insert(
                    "discovery.identity_status".to_string(),
                    "unavailable".to_string(),
                );
            }

            resources.push(DiscoveredResource {
                resource_id: resource_id.clone(),
                kind: "process".to_string(),
                origin_idx: 0,
                attributes,
                discovered_at: discovered_at.clone(),
                last_seen_at: discovered_at.clone(),
                health: "healthy".to_string(),
                source: self.name().to_string(),
            });
            targets.push(DiscoveredTarget {
                target_id,
                kind: "process".to_string(),
                origin_idx: 0,
                resource_ref: resource_id,
                execution_hints,
                state: "active".to_string(),
            });
        }

        Ok(ProbeOutput {
            probe: self.name().to_string(),
            source: self.source(),
            refreshed_at: discovered_at,
            origin: DiscoveryOrigin {
                origin_id,
                probe: self.name().to_string(),
                source,
                observed_at,
            },
            resources,
            targets,
            unobserved: Vec::new(),
        })
    }
}

/// 进程表里**额外**取到的字段（目前只有 Windows 填）。
///
/// 为什么不并进 [`ObservedProcess`]：那是跨平台的实体结构，unix 两个实现没有这些字段；
/// 为它们造一堆 `None` 常量只会让每个构造点都变长。这里做成"可选的一层"，属性拼装时
/// 有就带上。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ProcessExtras {
    pub ppid: Option<u32>,
    /// 映像的**绝对路径**（Windows 上 `sysinfo` 已把 `\??\C:\...` 规范成 `C:\...`）。
    pub executable_path: Option<String>,
    pub command_line: Option<String>,
    pub start_time: Option<u64>,
    /// 账户 SID（`S-1-5-21-...`）；取不到时见 `account_status`。
    pub account_sid: Option<String>,
    /// 账户查询结果：`ok` / `denied`（PPL 等） / `failed`。
    pub account_status: Option<&'static str>,
}

/// 命令行上送的**上限**：一条超长命令行能把记录撑爆，且这层只需要"看得出在跑什么"。
const MAX_COMMAND_LINE_CHARS: usize = 1024;

#[derive(Debug, Clone, PartialEq, Eq, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Observed", module = "Observed.Entity")]
struct ObservedProcess {
    pid: u32,
    identity: Option<String>,
    name: Option<String>,
    identity_unavailable: bool,
    /// `/proc/<pid>/cgroup` 推出来的容器 id。非 Linux / 不在容器里时是 `None`。
    container_id: Option<String>,
    /// `/proc/<pid>/cgroup` 推出来的 systemd 单元（已归一，如 `kafka`）。
    /// 非 Linux / 不在 systemd 单元里时是 `None`。
    service_unit: Option<String>,
    /// JVM 主类（如 `kafka.Kafka`、`org.apache.zookeeper...`）；只在可执行是 java 时填。
    ///
    /// 中间件用 JVM 跑时，可执行名永远是 `java`；不把主类带出来，
    /// 治理规则只能看到一个没有语义的 `java`。
    jvm_main: Option<String>,
    /// `java -jar` 的 jar 文件名（如 `kafka_2.13.jar`）。
    jvm_jar: Option<String>,
}

impl ObservedProcess {
    fn resource_id(&self, host_id: &str) -> String {
        match &self.identity {
            Some(identity) => format!("{host_id}:pid:{}:{identity}", self.pid),
            None => format!("{host_id}:pid:{}", self.pid),
        }
    }

    fn target_id(&self, host_id: &str) -> String {
        match &self.identity {
            Some(identity) => format!("{host_id}:pid:{}:{identity}:process", self.pid),
            None => format!("{host_id}:pid:{}:process", self.pid),
        }
    }
}

/// 进程资源的属性。
///
/// 抽成纯函数有两个原因：一是能在非 Linux 上单测，二是中心侧依赖这些 key 的**准确拼写**
/// （`container.id` 必须与 container 探针同名，否则进程永远挂不上容器）。
fn process_attributes(
    process: &ObservedProcess,
    extras: Option<&ProcessExtras>,
) -> BTreeMap<String, String> {
    let mut attributes = BTreeMap::new();
    attributes.insert("process.pid".to_string(), process.pid.to_string());
    if let Some(extras) = extras {
        if let Some(ppid) = extras.ppid {
            attributes.insert("process.ppid".to_string(), ppid.to_string());
        }
        if let Some(path) = &extras.executable_path {
            attributes.insert("process.executable.path".to_string(), path.clone());
        }
        if let Some(cmdline) = &extras.command_line {
            let text: String = cmdline.chars().take(MAX_COMMAND_LINE_CHARS).collect();
            attributes.insert("process.command_line".to_string(), text);
        }
        if let Some(start) = extras.start_time {
            attributes.insert("process.start_time".to_string(), start.to_string());
        }
        if let Some(sid) = &extras.account_sid {
            // 账号契约：kind + id（SID），与 `docs/design/windows-account-identity.md` 一致。
            attributes.insert(
                "process.account.kind".to_string(),
                "windows-sid".to_string(),
            );
            attributes.insert("process.account.id".to_string(), sid.clone());
        }
        if let Some(status) = extras.account_status {
            attributes.insert("process.account.status".to_string(), status.to_string());
        }
    }
    if let Some(name) = &process.name {
        attributes.insert("process.executable.name".to_string(), name.clone());
    }
    // 进程所属容器：中心侧靠它与 `containers[].id` 对齐，把进程挂到容器上 ——
    // 不监听端口的容器化进程（批处理、sidecar）拿不到端口证据，只能靠这里。
    if let Some(container_id) = &process.container_id {
        attributes.insert("container.id".to_string(), container_id.clone());
        // 与端点探针保持同一组 key：消费方习惯先找 `*.ref` 当引用字段。
        attributes.insert("container.ref".to_string(), container_id.clone());
    }
    // 服务管理器单元：选择类 label `app` 的**高置信度证据**（部署者命名的，
    // 不是从可执行名/端口猜的）。只在真有 systemd 单元时出现。
    if let Some(unit) = &process.service_unit {
        attributes.insert("service.unit".to_string(), unit.clone());
    }
    // JVM 应用身份：中间件（Kafka / ZooKeeper / Nacos）用 java 跑，
    // 可执行名本身没有语义，主类和 jar 名才是。
    if let Some(main) = &process.jvm_main {
        attributes.insert("process.jvm.main".to_string(), main.clone());
    }
    if let Some(jar) = &process.jvm_jar {
        attributes.insert("process.jvm.jar".to_string(), jar.clone());
    }
    attributes
}

#[cfg(target_os = "linux")]
fn list_processes() -> io::Result<Vec<ObservedProcess>> {
    let mut processes = Vec::new();
    for entry in fs::read_dir("/proc")? {
        let entry = entry?;
        let Some(file_name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        let Ok(pid) = file_name.parse::<u32>() else {
            continue;
        };
        // 内核线程与僵尸没有可执行实体：既推不出用途，名字还会随调度漂移。
        let Some(name) = linux_process_name(pid) else {
            continue;
        };
        let (identity, identity_unavailable) = match process_identity(pid) {
            Ok(identity) => (identity, false),
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::PermissionDenied | io::ErrorKind::NotFound
                ) =>
            {
                (None, true)
            }
            Err(err) => return Err(err),
        };
        // cgroup 只读一次：容器归属与 systemd 单元都从同一条路径推出来
        // （两次读会让发现 tick 的 `/proc` 读取量翻倍）。
        let cgroup_path = crate::discovery::cgroup::process_cgroup_path(pid);
        let (jvm_main, jvm_jar) = linux_jvm_identity(pid, Some(name.as_str()));
        processes.push(ObservedProcess {
            pid,
            identity,
            name: Some(name),
            identity_unavailable,
            container_id: cgroup_path
                .as_deref()
                .and_then(crate::discovery::cgroup::container_id_from_cgroup_path),
            service_unit: cgroup_path
                .as_deref()
                .and_then(crate::discovery::cgroup::unit_from_cgroup_path),
            jvm_main,
            jvm_jar,
        });
    }
    Ok(processes)
}

/// 取进程的可执行标识：优先 `/proc/<pid>/exe` 的**完整路径**。
///
/// 为什么不再用 `comm`：它是 15 字符截断的 basename（`victoria-logs-p` 这种），
/// 既会撞名也会丢路径 —— 而 `process_path` 类规则（`/opt/homebrew`、`/Docker.app`…）
/// 要的正是路径。
///
/// 返回 `None` = 这条 `/proc` 记录没有可执行实体（内核线程 / 僵尸），整条跳过：
/// 内核线程的名字还会随工作队列绑定漂移（`kworker/0:1-cgroup_destroy`），
/// 把它们放进事实只会让内容摘要永远不稳定。
#[cfg(target_os = "linux")]
fn linux_process_name(pid: u32) -> Option<String> {
    match fs::read_link(format!("/proc/{pid}/exe")) {
        Ok(path) => Some(path.to_string_lossy().into_owned()),
        // 内核线程与僵尸都没有 `exe` 链接（ENOENT）。内核线程的 cmdline 也是空，
        // 两者都会被 `first_cmdline_arg` 判成 None；真出现「无 exe 但有 argv」仍按 argv 保留。
        Err(err) if err.kind() == io::ErrorKind::NotFound => read_cmdline_argv(pid),
        // 读不到别人的 `exe`（权限）不等于不存在：退回 argv，再退回 comm。
        Err(_) => read_cmdline_argv(pid).or_else(|| read_process_comm(pid)),
    }
}

#[cfg(target_os = "linux")]
fn read_cmdline_argv(pid: u32) -> Option<String> {
    let content = fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    first_cmdline_arg(&content)
}

/// 取 `argv[0]`：`/proc/<pid>/cmdline` 是 NUL 分隔的字节串，内核线程与僵尸是空文件。
///
/// `cfg` 带上 `test` 是为了在 macOS 上也能单测这个纯函数（生产构建里它只在 Linux 存在）。
#[cfg(any(target_os = "linux", test))]
fn first_cmdline_arg(content: &[u8]) -> Option<String> {
    let first = content.split(|byte| *byte == 0).next()?;
    let value = String::from_utf8_lossy(first).trim().to_string();
    (!value.is_empty()).then_some(value)
}

#[cfg(target_os = "linux")]
fn read_process_comm(pid: u32) -> Option<String> {
    fs::read_to_string(format!("/proc/{pid}/comm"))
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

/// JVM 应用身份：`java -jar kafka.jar` 或 `java -cp ... kafka.Kafka`。
///
/// 只看主类与 jar 名，**不看整条命令行**：参数里出现 `kafka` 字样
/// （`--bootstrap-server`）不代表这台机在跑 Kafka。
#[cfg(any(target_os = "linux", target_os = "windows", test))]
fn jvm_identity(command_line: &str) -> (Option<String>, Option<String>) {
    let tokens: Vec<&str> = command_line.split_whitespace().collect();
    let mut jar: Option<String> = None;
    let mut main: Option<String> = None;
    // `-cp` 的值**本身不是应用身份**；相对 classpath（`conf:libs/a.b:c`）里带点，
    // 不显式跳过就会被误当成主类。
    let mut skip_next = false;
    for (index, token) in tokens.iter().enumerate() {
        if skip_next {
            skip_next = false;
            continue;
        }
        if *token == "-jar" {
            if let Some(path) = tokens.get(index + 1) {
                jar = path.rsplit(['/', '\\']).next().map(str::to_string);
            }
            continue;
        }
        // classpath 本身不是应用身份；它后面跟的主类才是。
        if matches!(*token, "-cp" | "-classpath" | "--class-path") {
            skip_next = true;
            continue;
        }
        if main.is_none()
            && jar.is_none()
            && !token.starts_with('-')
            && !token.starts_with('/')
            && !token.contains('\\')
            && !token.contains(':')
            && token.contains('.')
            && !token.ends_with(".jar")
            && !token.ends_with(".properties")
            && !token.ends_with(".xml")
            && !token.ends_with(".yml")
            && !token.ends_with(".yaml")
        {
            main = Some((*token).to_string());
        }
    }
    (main, jar)
}

#[cfg(any(target_os = "windows", test))]
fn is_java_executable(executable: Option<&str>, name: &str) -> bool {
    let base = executable
        .or(Some(name))
        .and_then(|value| value.rsplit(['/', '\\']).next())
        .unwrap_or("")
        .to_ascii_lowercase();
    matches!(base.as_str(), "java.exe" | "javaw.exe" | "java")
}

/// Windows 的 JVM 身份：从磁盘上的 `java.exe` + 已拿到的命令行推主类/jar（与 Linux 同口径）。
#[cfg(any(target_os = "windows", test))]
fn jvm_identity_for_command_line(
    executable: Option<&str>,
    name: &str,
    command_line: &str,
) -> (Option<String>, Option<String>) {
    if !is_java_executable(executable, name) {
        return (None, None);
    }
    jvm_identity(command_line)
}

#[cfg(target_os = "linux")]
fn linux_jvm_identity(pid: u32, executable: Option<&str>) -> (Option<String>, Option<String>) {
    let Some(executable) = executable else {
        return (None, None);
    };
    if executable.rsplit('/').next() != Some("java") {
        return (None, None);
    }
    let Ok(bytes) = fs::read(format!("/proc/{pid}/cmdline")) else {
        return (None, None);
    };
    if bytes.is_empty() {
        return (None, None);
    }
    let text = String::from_utf8_lossy(&bytes).replace('\0', " ");
    jvm_identity(&text)
}

#[cfg(all(unix, not(target_os = "linux")))]
fn list_processes() -> io::Result<Vec<ObservedProcess>> {
    // 一次 `ps -axo` 拿到全表：进程名与身份令牌（`lstart`）来自同一行。
    // 以前是「1 次 `ps -axo pid=,comm=` + 每个 pid 一次 `ps -o lstart=`」，
    // 900 个进程的机器上一次刷新≈ 900 次 fork。
    let table = crate::sys_proc::snapshot();
    if table.is_empty() {
        return Err(io::Error::other(match table.error() {
            Some(err) => format!("process table unavailable: {err}"),
            None => "process table returned no rows".to_string(),
        }));
    }

    Ok(table
        .iter()
        .map(|row| ObservedProcess {
            pid: row.pid,
            identity: row.start_token.clone(),
            name: row.comm.clone(),
            // 令牌缺失（内核线程等）≠ 读不到：`ps` 已经给了全表。
            identity_unavailable: row.start_token.is_none(),
            // macOS 的容器跑在虚拟机里，宿主 `ps` 看不到它们的归属。
            container_id: None,
            // macOS 没有 systemd；launchd 的 label 需要 `launchctl` 子进程，
            // 本阶段不采（`app` 在 macOS 上留空，符合规范 §3.4「判不出就留空」）。
            service_unit: None,
            // macOS 的进程表来自 `ps`，本阶段不带完整命令行。
            jvm_main: None,
            jvm_jar: None,
        })
        .collect())
}

/// 列进程 + 额外字段。非 Windows 平台没有额外字段这一层。
#[cfg(not(windows))]
fn list_processes_with_extras() -> io::Result<(Vec<ObservedProcess>, BTreeMap<u32, ProcessExtras>)>
{
    Ok((list_processes()?, BTreeMap::new()))
}

#[cfg(not(unix))]
fn list_processes() -> io::Result<Vec<ObservedProcess>> {
    Ok(Vec::new())
}

/// 进程调查（扩展事实）用：取进程执行账号 SID；打不开令牌（PPL / 系统进程）返回 `None`。
///
/// 与 discovery 的 `ProcessExtras.account_sid` 同一条取数路径（`process_windows::process_sid`），
/// 不另写一份 Windows 令牌查询。
#[cfg(windows)]
pub(crate) fn process_account_sid(pid: u32) -> Option<String> {
    process_windows::process_sid(pid).ok()
}

/// 发现面（进程表 + 扩展字段）实际用到的 sysinfo 刷新字段：`exe` 与 `cmd`。
///
/// 不要退回 `refresh_processes`（等于 `everything()`）：那会把每个进程的 `environ` /
/// `cwd` / `root` / `user` 也读一遍，Windows 上这些都要逐进程开句柄 + 读 PEB。
#[cfg(windows)]
fn process_extras_refresh_kind() -> sysinfo::ProcessRefreshKind {
    use sysinfo::{ProcessRefreshKind, UpdateKind};
    ProcessRefreshKind::nothing()
        .with_exe(UpdateKind::OnlyIfNotSet)
        .with_cmd(UpdateKind::OnlyIfNotSet)
}

/// 端点面回填身份只需要 `start_time` 与 `name`：两者由进程句柄 / Toolhelp 快照直接给出。
#[cfg(windows)]
fn process_identities_refresh_kind() -> sysinfo::ProcessRefreshKind {
    sysinfo::ProcessRefreshKind::nothing()
}

/// Windows 进程表：`sysinfo` 一次刷新同时拿基础字段与额外字段。
///
/// 为什么**同一趟**里把 SID 一起取：两次刷新等于把进程表枚举两遍，而 SID 要逐进程开令牌，
/// 真正贵的是后者；分开写只会让人以为"列进程很便宜"。
#[cfg(windows)]
fn list_processes_with_extras() -> io::Result<(Vec<ObservedProcess>, BTreeMap<u32, ProcessExtras>)>
{
    use sysinfo::{ProcessesToUpdate, System};

    let mut system = System::new();
    system.refresh_processes_specifics(ProcessesToUpdate::All, true, process_extras_refresh_kind());

    let mut processes = Vec::with_capacity(system.processes().len());
    let mut extras = BTreeMap::new();
    for (pid, process) in system.processes() {
        let pid = pid.as_u32();
        if pid == 0 {
            // pid 0 是"空闲进程"，不是实体。
            continue;
        }
        let start_time = process.start_time();
        let name = process.name().to_string_lossy().to_string();
        let cmd: Vec<String> = process
            .cmd()
            .iter()
            .map(|arg| arg.to_string_lossy().to_string())
            .collect();
        let executable_path = process.exe().map(|exe| exe.display().to_string());
        let (jvm_main, jvm_jar) =
            jvm_identity_for_command_line(executable_path.as_deref(), &name, &cmd.join(" "));
        processes.push(ObservedProcess {
            pid,
            // 身份令牌用启动时刻：pid 会被复用，启动时刻不会。
            identity: (start_time > 0).then(|| start_time.to_string()),
            name: (!name.is_empty()).then_some(name),
            identity_unavailable: start_time == 0,
            container_id: None,
            // 服务归属由 P4 的服务面单独采；这里不猜。
            service_unit: None,
            jvm_main,
            jvm_jar,
        });

        let (account_sid, account_status) = match process_windows::process_sid(pid) {
            Ok(sid) => (Some(sid), Some("ok")),
            // 打不开不是错误：PPL / 系统进程本来就不允许查令牌。
            Err(err) => (None, Some(err.as_str())),
        };
        extras.insert(
            pid,
            ProcessExtras {
                ppid: process.parent().map(|parent| parent.as_u32()),
                executable_path,
                command_line: (!cmd.is_empty()).then(|| cmd.join(" ")),
                start_time: (start_time > 0).then_some(start_time),
                account_sid,
                account_status,
            },
        );
    }
    Ok((processes, extras))
}

/// Windows 端点面回填进程身份用：`pid → (身份令牌, 进程名)`。
///
/// 令牌必须与 [`list_processes_with_extras`] **同一条规则**（`start_time > 0 →
/// start_time.to_string()`）：`process.ref` 是精确 join 键，两个面各写一份就会对不上，
/// 在 Windows 上表现出来就是“端点挂不到进程”（Linux / macOS 两端用的是同一份令牌）。
#[cfg(windows)]
pub(crate) fn process_identities_by_pid()
-> std::collections::BTreeMap<u32, (Option<String>, Option<String>)> {
    use sysinfo::{ProcessesToUpdate, System};

    let mut system = System::new();
    system.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        process_identities_refresh_kind(),
    );
    system
        .processes()
        .iter()
        // pid 0 是“空闲进程”，不是实体（与进程面同一口径）。
        .filter(|(pid, _)| pid.as_u32() != 0)
        .map(|(pid, process)| {
            let start_time = process.start_time();
            let name = process.name().to_string_lossy().to_string();
            (
                pid.as_u32(),
                (
                    (start_time > 0).then(|| start_time.to_string()),
                    (!name.is_empty()).then_some(name),
                ),
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    #[cfg(any(target_os = "linux", test))]
    use super::first_cmdline_arg;
    use super::{ObservedProcess, process_attributes};

    #[test]
    fn first_cmdline_arg_stops_at_the_first_nul() {
        assert_eq!(
            first_cmdline_arg(b"/usr/sbin/nginx\0-g\0daemon off;\0"),
            Some("/usr/sbin/nginx".to_string())
        );
        // 内核线程 / 僵尸：空文件，或第一个参数就是空串。
        assert_eq!(first_cmdline_arg(b""), None);
        assert_eq!(first_cmdline_arg(b"\0later-arg\0"), None);
    }

    /// Linux 侧的可执行标识必须是**路径**（`process_path` 规则与网关资产清单都靠它）。
    #[cfg(target_os = "linux")]
    #[test]
    fn own_process_has_an_absolute_executable_path() {
        let name = super::linux_process_name(std::process::id()).expect("own process");
        assert!(name.starts_with('/'), "not a path: {name}");
    }

    /// JVM 身份的两个 key 是跨组件契约（网关/atlas 按这两个名字读）；改名必须在这里挂掉。
    #[test]
    fn a_java_process_reports_its_jvm_identity() {
        let observed = ObservedProcess {
            pid: 4200,
            identity: Some("linux_proc_start:1".to_string()),
            name: Some("/usr/bin/java".to_string()),
            identity_unavailable: false,
            container_id: None,
            service_unit: Some("kafka.service".to_string()),
            jvm_main: Some("kafka.Kafka".to_string()),
            jvm_jar: None,
        };
        let attributes = process_attributes(&observed, None);
        assert_eq!(
            attributes.get("process.jvm.main").map(String::as_str),
            Some("kafka.Kafka")
        );
        assert!(!attributes.contains_key("process.jvm.jar"));
    }

    /// 探针名就是契约里的"方向"（aspect）：拼错了网关侧策略表就永远挂不上。
    #[test]
    fn probe_names_are_contract_aspects() {
        use crate::discovery::DiscoveryProbe;
        let names: [&str; 5] = [
            crate::discovery::host::HostDiscoveryProbe.name(),
            crate::discovery::network::NetworkDiscoveryProbe.name(),
            crate::discovery::endpoint::EndpointDiscoveryProbe.name(),
            super::ProcessDiscoveryProbe.name(),
            crate::discovery::container::ContainerDiscoveryProbe.name(),
        ];
        for name in names {
            assert!(
                wist_contracts::discovery_policy::DISCOVERY_ASPECTS.contains(&name),
                "{name} 不是契约里的方向"
            );
        }
    }

    /// Windows 的额外字段要落到约定的 key 上；命令行超长要截断（一条命令行能撑爆记录）。
    #[test]
    fn windows_extras_land_on_the_agreed_keys() {
        let observed = ObservedProcess {
            pid: 1234,
            identity: Some("1700000000".to_string()),
            name: Some("svchost.exe".to_string()),
            identity_unavailable: false,
            container_id: None,
            service_unit: None,
            jvm_main: None,
            jvm_jar: None,
        };
        let extras = super::ProcessExtras {
            ppid: Some(900),
            executable_path: Some(r"C:\Windows\System32\svchost.exe".to_string()),
            command_line: Some("x".repeat(super::MAX_COMMAND_LINE_CHARS + 500)),
            start_time: Some(1_700_000_000),
            account_sid: Some("S-1-5-18".to_string()),
            account_status: Some("ok"),
        };
        let attributes = process_attributes(&observed, Some(&extras));
        assert_eq!(
            attributes.get("process.ppid").map(String::as_str),
            Some("900")
        );
        assert_eq!(
            attributes
                .get("process.executable.path")
                .map(String::as_str),
            Some(r"C:\Windows\System32\svchost.exe")
        );
        assert_eq!(
            attributes.get("process.account.kind").map(String::as_str),
            Some("windows-sid")
        );
        assert_eq!(
            attributes.get("process.account.id").map(String::as_str),
            Some("S-1-5-18")
        );
        assert_eq!(
            attributes.get("process.account.status").map(String::as_str),
            Some("ok")
        );
        let cmd = attributes
            .get("process.command_line")
            .expect("command_line");
        assert_eq!(
            cmd.chars().count(),
            super::MAX_COMMAND_LINE_CHARS,
            "超长命令行必须截断"
        );
    }

    #[test]
    fn a_containerized_process_reports_the_container_attributes() {
        let observed = ObservedProcess {
            pid: 4100,
            identity: Some("linux_proc_start:1".to_string()),
            name: Some("/usr/bin/worker".to_string()),
            identity_unavailable: false,
            container_id: Some("3f2c9f3c1b8e".to_string()),
            service_unit: None,
            jvm_main: None,
            jvm_jar: None,
        };

        let attributes = process_attributes(&observed, None);
        // 中心侧按这两个 key 把进程挂到容器上；改名必须在这里挂掉。
        assert_eq!(
            attributes.get("container.id").map(String::as_str),
            Some("3f2c9f3c1b8e")
        );
        assert_eq!(
            attributes.get("container.ref").map(String::as_str),
            Some("3f2c9f3c1b8e")
        );
        assert_eq!(
            attributes
                .get("process.executable.name")
                .map(String::as_str),
            Some("/usr/bin/worker")
        );
    }

    #[test]
    fn a_host_process_has_no_container_attribute() {
        let observed = ObservedProcess {
            pid: 4200,
            identity: None,
            name: Some("/usr/sbin/sshd".to_string()),
            identity_unavailable: false,
            container_id: None,
            service_unit: Some("ssh".to_string()),
            jvm_main: None,
            jvm_jar: None,
        };

        let attributes = process_attributes(&observed, None);
        // 宿主进程不能写出空的容器引用：中心侧会把空串当成「采到了但为空」。
        assert!(!attributes.contains_key("container.id"));
        assert!(!attributes.contains_key("container.ref"));
        assert_eq!(
            attributes.get("process.pid").map(String::as_str),
            Some("4200")
        );
        // 服务管理器单元是 `app` 推断的高置信度证据：有就带上，没有就不出现。
        assert_eq!(
            attributes.get("service.unit").map(String::as_str),
            Some("ssh")
        );
    }

    #[test]
    fn process_identity_uses_identity_when_present() {
        let observed = ObservedProcess {
            pid: 42,
            identity: Some("linux_proc_start:123".to_string()),
            name: Some("demo".to_string()),
            identity_unavailable: false,
            container_id: Some("3f2c9f3c1b8e".to_string()),
            service_unit: None,
            jvm_main: None,
            jvm_jar: None,
        };

        assert_eq!(
            observed.resource_id("host-1"),
            "host-1:pid:42:linux_proc_start:123"
        );
        assert_eq!(
            observed.target_id("host-1"),
            "host-1:pid:42:linux_proc_start:123:process"
        );
    }

    #[test]
    fn process_identity_falls_back_to_pid_when_missing() {
        let observed = ObservedProcess {
            pid: 42,
            identity: None,
            name: Some("demo".to_string()),
            identity_unavailable: false,
            container_id: None,
            service_unit: None,
            jvm_main: None,
            jvm_jar: None,
        };

        assert_eq!(observed.resource_id("host-1"), "host-1:pid:42");
        assert_eq!(observed.target_id("host-1"), "host-1:pid:42:process");
    }

    #[test]
    fn jvm_identity_reads_main_class_or_jar() {
        // Kafka 的典型启动方式：classpath 里很多路径，真正的身份是最后的 launcher 类。
        assert_eq!(
            super::jvm_identity(
                "java -Xmx4g -cp /opt/kafka/libs/* kafka.Kafka /opt/kafka/config/server.properties"
            ),
            (Some("kafka.Kafka".to_string()), None)
        );
        assert_eq!(
            super::jvm_identity("java -jar /opt/kafka/libs/kafka_2.13.jar --override x=y"),
            (None, Some("kafka_2.13.jar".to_string()))
        );
        // `-Dkafka...` 是系统属性，不是应用身份；`-jar` 一旦出现就不再取主类。
        assert_eq!(
            super::jvm_identity("java -Dkafka.bootstrap.servers=x -jar /opt/tool.jar"),
            (None, Some("tool.jar".to_string()))
        );
    }

    #[test]
    fn jvm_identity_handles_windows_paths_and_java_exe_names() {
        assert_eq!(
            super::jvm_identity(r"java -jar D:\Seeyon\SearchService\app.jar"),
            (None, Some("app.jar".to_string()))
        );
        assert_eq!(
            super::jvm_identity(r"java -cp D:\app\lib\* com.seeyon.Main"),
            (Some("com.seeyon.Main".to_string()), None)
        );
        assert_eq!(
            super::jvm_identity_for_command_line(
                Some(r"D:\Seeyon\A8\jdk\bin\javaw.exe"),
                "javaw.exe",
                r"javaw -Xmx2g -jar D:\Seeyon\A8\app\seeyon.jar"
            ),
            (None, Some("seeyon.jar".to_string()))
        );
        assert_eq!(
            super::jvm_identity_for_command_line(
                Some(r"C:\Windows\System32\notepad.exe"),
                "notepad.exe",
                "notepad java.class.Name"
            ),
            (None, None)
        );
        // Windows 路径参数（带盘符/反斜杠）不能被当成主类。
        assert_eq!(
            super::jvm_identity(r"java -cp D:\app\lib\* D:\app\conf\server.cfg com.seeyon.Main"),
            (Some("com.seeyon.Main".to_string()), None)
        );
        assert_eq!(
            super::jvm_identity_for_command_line(
                Some(r"D:\Seeyon\A8\jdk\bin\java.exe"),
                "java.exe",
                r"java -Dseeyon.home=D:\Seeyon\A8 -Dfile.encoding=UTF-8 com.seeyon.Main"
            ),
            (Some("com.seeyon.Main".to_string()), None)
        );
    }

    #[test]
    fn jvm_identity_skips_relative_classpath_values() {
        // 相对 classpath 里带点（`libs/a.b`）—— 不能被当成主类。
        assert_eq!(
            super::jvm_identity("java -cp conf:libs/a.b:c kafka.Kafka"),
            (Some("kafka.Kafka".to_string()), None)
        );
        assert_eq!(
            super::jvm_identity("java --class-path app.jar:libs/* com.example.Main"),
            (Some("com.example.Main".to_string()), None)
        );
    }

    /// Windows 发现面的刷新字段必须保持「只用 exe + cmd」：
    /// 退回 `everything()` 会把每个进程的 `environ` / `cwd` / `root` / `user` 全读一遍
    /// （逐进程开句柄 + 读 PEB），Windows 上的常驻内存与句柄抖动会明显变高。
    #[cfg(windows)]
    #[test]
    fn windows_discovery_refresh_reads_only_needed_fields() {
        use sysinfo::UpdateKind;

        let extras = super::process_extras_refresh_kind();
        assert_eq!(extras.exe(), UpdateKind::OnlyIfNotSet);
        assert_eq!(extras.cmd(), UpdateKind::OnlyIfNotSet);
        assert_eq!(extras.environ(), UpdateKind::Never);
        assert_eq!(extras.cwd(), UpdateKind::Never);
        assert_eq!(extras.root(), UpdateKind::Never);
        assert_eq!(extras.user(), UpdateKind::Never);
        assert!(!extras.memory());
        assert!(!extras.cpu());
        assert!(!extras.disk_usage());

        let identities = super::process_identities_refresh_kind();
        assert_eq!(identities.exe(), UpdateKind::Never);
        assert_eq!(identities.cmd(), UpdateKind::Never);
        assert_eq!(identities.environ(), UpdateKind::Never);
        assert_eq!(identities.cwd(), UpdateKind::Never);
        assert_eq!(identities.root(), UpdateKind::Never);
        assert_eq!(identities.user(), UpdateKind::Never);
        assert!(!identities.memory());
        assert!(!identities.cpu());
        assert!(!identities.disk_usage());
    }

    /// 收窄字段后，Windows 发现面实际用到的取值仍须齐全
    /// （身份令牌 start_time、名称、ppid、exe、cmd）。
    #[cfg(windows)]
    #[test]
    fn windows_discovery_refresh_still_yields_identity_and_extras() {
        use sysinfo::{ProcessesToUpdate, System};

        let pid = sysinfo::get_current_pid().expect("current pid");
        let pids = [pid];

        let mut extras_system = System::new();
        extras_system.refresh_processes_specifics(
            ProcessesToUpdate::Some(&pids),
            true,
            super::process_extras_refresh_kind(),
        );
        let extras = extras_system.process(pid).expect("own process");
        assert!(extras.start_time() > 0, "start_time 是发现面的进程身份令牌");
        assert!(!extras.name().is_empty());
        assert!(extras.parent().is_some(), "ppid 来自 Toolhelp 快照");
        assert!(extras.exe().is_some(), "发现面要 executable_path");
        assert!(!extras.cmd().is_empty(), "发现面要 command_line");

        let mut identities_system = System::new();
        identities_system.refresh_processes_specifics(
            ProcessesToUpdate::Some(&pids),
            true,
            super::process_identities_refresh_kind(),
        );
        let identities = identities_system.process(pid).expect("own process");
        assert!(identities.start_time() > 0);
        assert!(!identities.name().is_empty());
    }
}

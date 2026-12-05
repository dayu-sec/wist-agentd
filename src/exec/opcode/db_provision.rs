//! 数据库采集账号开通：`db.provision.preview` / `db.provision.apply`。
//!
//! ## 权限来源
//!
//! 不是「预先建好的 provisioning 账号」，而是**本机特权入口**：
//!
//! - 容器里的库：`docker exec` 进容器，PG 走容器内 Unix socket（官方镜像的
//!   `local all all trust`），MySQL / Doris 走本机 root 与容器配置里的 root 密码；
//! - 宿主上的库：`sudo -n -u postgres psql` / `sudo -n mysql`。
//!
//! 因此不需要数据库管理员凭据，也不需要提前投放任何密码 —— 这是本机既有的
//! root / sudo 权限的复用。
//!
//! ## 安全边界
//!
//! 1. **目标只能来自本机自探**：`service_key` 必须能在本地发现结果里找到，否则
//!    `target_not_discovered`。调用方不能传容器 ID / 地址 / SQL；
//! 2. SQL 是**固定模板**，角色名固定 `wist-probe`，权限按引擎白名单（PG `pg_monitor`、
//!    MySQL `PROCESS`/`REPLICATION CLIENT`、Doris 不加任何 GRANT —— 4.x 默认权限够用，
//!    2.x/3.x 需运维手工补 `NODE_PRIV`）；
//! 3. 生成的密码只通过 **stdin** 交给 psql / mysql：不进 argv、不进日志、不进回执；
//!    PG 进一步只把 **SCRAM verifier** 交给服务端 —— 明文不会出现在 `log_statement` /
//!    `pg_stat_statements` / `pg_stat_activity` 里；
//! 4. 回执只带 `sha256(密码)` 与写入路径；失败时的 stderr 也先洗掉密码再截断；
//! 5. `wist-probe` 已存在时默认**拒绝**（不静默接管同名账号）；只有计划显式带
//!    `rotate_existing`（网关在该实例此前签发过开通计划时才会置）才轮换密码；
//! 6. 两个 op 都是 R1 / R2，`db.provision.apply` 走既有审批（attestation）链路；
//!    agentd 对 `db.provision.apply` 还**强制要求**可信签发证明（不受 `[attestation]
//!    enforced` 开关影响）。

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use wist_contracts::action_plan::RiskLevel;

use super::{OpBudget, OpError, OpInput, OpOutput, OpSpec, codes, parse_args};
use crate::discovery::db_source::InstanceScope;

/// 采集账号名：与各采集器里的常量一致。
const PROBE_USER: &str = "wist-probe";

pub const PREVIEW_SPEC: OpSpec = OpSpec {
    id: "db.provision.preview",
    risk: RiskLevel::R1,
    platforms: &["linux", "macos"],
    budget: OpBudget::new(15_000, 1, 0),
    handler: preview,
};

pub const APPLY_SPEC: OpSpec = OpSpec {
    id: "db.provision.apply",
    risk: RiskLevel::R2,
    platforms: &["linux", "macos"],
    budget: OpBudget::new(30_000, 1, 0),
    handler: apply,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Engine {
    Postgres,
    Mysql,
    Doris,
}

impl Engine {
    fn as_str(self) -> &'static str {
        match self {
            Self::Postgres => "postgres",
            Self::Mysql => "mysql",
            Self::Doris => "doris",
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProvisionArgs {
    engine: Engine,
    /// 自探得到的凭据 key（`port-5432` / `container-<id>` / `pod-...`）。
    service_key: String,
    /// 允许轮换/接管一个已存在的同名账号。
    ///
    /// 默认 `false`：`wist-probe` 已存在时拒绝 —— 否则会把一个人工/其它工具建的
    /// 同名账号**静默**重置密码并授予监控权限。网关在「该实例此前签发过开通计划」
    /// 时置 `true`，所以重试与主动轮换不会卡住。
    #[serde(default)]
    rotate_existing: bool,
}

#[derive(Debug)]
enum Target {
    Container {
        container: String,
        host: String,
        port: u16,
    },
    Host {
        port: u16,
    },
}

struct Resolved {
    engine: Engine,
    /// **自探结果里的**凭据 key（不是调用方传的字符串）。
    ///
    /// 密码路径与回执都用它：避免请求里的空白/大小写差异落到本地目录。
    service_key: String,
    target: Target,
    /// PG 容器里的超级用户名（`POSTGRES_USER`）。
    superuser: Option<String>,
    /// MySQL / Doris root 密码（从容器配置读；宿主形态通常为空）。
    root_password: Option<String>,
}

/// `Debug` 手动实现：`root_password` 永远不打印。
impl std::fmt::Debug for Resolved {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Resolved")
            .field("engine", &self.engine)
            .field("service_key", &self.service_key)
            .field("target", &self.target)
            .field("superuser", &self.superuser)
            .field(
                "root_password",
                &self.root_password.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

impl Resolved {
    fn describe(&self) -> String {
        match &self.target {
            Target::Container {
                container,
                host,
                port,
            } => format!("container:{container} ({host}:{port})"),
            Target::Host { port } => format!("host:127.0.0.1:{port}"),
        }
    }

    fn port(&self) -> u16 {
        match &self.target {
            Target::Container { port, .. } | Target::Host { port } => *port,
        }
    }
}

fn invalid(detail: impl Into<String>) -> OpError {
    OpError::new(codes::INVALID_ARGS, detail)
}

/// 从本机自探结果里找到这个 `service_key` 对应的实例。
///
/// **这是唯一的目标来源**：解析不到就拒绝，不接受调用方给的容器 / 地址。
fn resolve(engine: Engine, service_key: &str) -> Result<Resolved, OpError> {
    let key = service_key.trim();
    if key.is_empty() {
        return Err(invalid("service_key 不能是空串"));
    }
    let entries: Vec<(String, u16, InstanceScope)> = match engine {
        Engine::Postgres => crate::discovery::pg_source::resolve_live()
            .into_iter()
            .map(|entry| (entry.credential_key, entry.port, entry.scope))
            .collect(),
        Engine::Mysql => crate::discovery::mysql_source::resolve_live()
            .into_iter()
            .map(|entry| (entry.credential_key, entry.port, entry.scope))
            .collect(),
        Engine::Doris => crate::discovery::doris_source::resolve_live()
            .into_iter()
            .map(|entry| (entry.credential_key, entry.port, entry.scope))
            .collect(),
    };
    select_target(engine, key, entries).map(hydrate)
}

/// 容器目标需要读一次容器配置（超级用户名 / root 密码）；单测的纯函数不碰 docker。
fn hydrate(mut resolved: Resolved) -> Resolved {
    let Target::Container { container, .. } = &resolved.target else {
        return resolved;
    };
    let container = container.clone();
    match resolved.engine {
        Engine::Postgres => {
            resolved.superuser =
                Some(docker_env(&container, "POSTGRES_USER").unwrap_or_else(|| "postgres".into()));
        }
        Engine::Mysql => {
            resolved.root_password = docker_env(&container, "MYSQL_ROOT_PASSWORD");
        }
        Engine::Doris => {
            resolved.root_password = docker_env(&container, "DORIS_ROOT_PASSWORD")
                .or_else(|| docker_env(&container, "ROOT_PASSWORD"));
        }
    }
    resolved
}

/// 纯函数：把自探条目翻译成可执行目标（单测覆盖，不依赖真机）。
fn select_target(
    engine: Engine,
    service_key: &str,
    entries: Vec<(String, u16, InstanceScope)>,
) -> Result<Resolved, OpError> {
    let Some((credential_key, port, scope)) = entries
        .into_iter()
        .find(|(credential_key, _, _)| credential_key == service_key)
    else {
        return Err(OpError::new(
            codes::TARGET_NOT_DISCOVERED,
            format!("本机自探没有 {service_key}（确认实例在线、端口可达后再申请）"),
        ));
    };

    match scope {
        InstanceScope::Host => Ok(Resolved {
            engine,
            service_key: credential_key,
            target: Target::Host { port },
            superuser: None,
            root_password: None,
        }),
        InstanceScope::Container => {
            let Some(container) = credential_key.strip_prefix("container-") else {
                return Err(OpError::new(
                    codes::UNSUPPORTED_TARGET,
                    format!(
                        "{credential_key} 不是本机 docker 容器身份（k8s pod / addr- 形态暂不支持本机开通）"
                    ),
                ));
            };
            let container = container.trim().to_string();
            if container.is_empty() {
                return Err(invalid("容器身份为空"));
            }
            Ok(Resolved {
                engine,
                service_key: credential_key,
                target: Target::Container {
                    container,
                    host: "127.0.0.1".to_string(),
                    port,
                },
                // 由 `hydrate` 在真正执行前补齐（单测不碰 docker）。
                superuser: None,
                root_password: None,
            })
        }
    }
}

/// 读容器配置里的环境变量（只接受 `KEY=VALUE` 行，值不回显给调用方）。
fn docker_env(container: &str, key: &str) -> Option<String> {
    let output = Command::new("docker")
        .args([
            "inspect",
            "-f",
            "{{range .Config.Env}}{{println .}}{{end}}",
            container,
        ])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once('=')?;
            (name.trim() == key && !value.is_empty()).then(|| value.to_string())
        })
}

fn preview(input: &OpInput<'_>) -> Result<OpOutput, OpError> {
    let args: ProvisionArgs = parse_args(input.args)?;
    let resolved = resolve(args.engine, &args.service_key)?;
    let run = execute_sql(&resolved, &preview_sql(args.engine), timeout_of(input))?;
    if !run.success {
        return Err(OpError::new(
            codes::PROVISION_FAILED,
            format!("预检失败：{}", run.detail()),
        ));
    }
    let role_exists = parse_role_exists(&run.stdout);

    Ok(OpOutput {
        value: json!({
            "schema": "wist.opcode.db_provision_preview/v1",
            "engine": args.engine.as_str(),
            "service_key": &resolved.service_key,
            "target": resolved.describe(),
            "role": PROBE_USER,
            "role_exists": role_exists,
            "would_create": !role_exists,
        }),
    })
}

fn apply(input: &OpInput<'_>) -> Result<OpOutput, OpError> {
    let args: ProvisionArgs = parse_args(input.args)?;
    let resolved = resolve(args.engine, &args.service_key)?;

    // 先查一次：`wist-probe` 已存在且没有显式允许轮换时拒绝。
    // 否则 apply 会把一个人工/其它工具建的同名账号静默接管（重置密码 + 授 pg_monitor）。
    let pre = execute_sql(&resolved, &preview_sql(args.engine), timeout_of(input))?;
    if !pre.success {
        return Err(OpError::new(
            codes::PROVISION_FAILED,
            format!("开通前预检失败：{}", pre.detail()),
        ));
    }
    let role_existed = parse_role_exists(&pre.stdout);
    ensure_rotation_allowed(role_existed, args.rotate_existing)?;

    let password = generate_password()?;
    // PG：把 SCRAM verifier 交给服务端，明文密码**不出本进程** —— 不会进
    // `log_statement` / `pg_stat_statements` / `pg_stat_activity`。
    // MySQL / Doris 的 `IDENTIFIED BY` 只能收明文，只能靠本机边界保证。
    let credential = match args.engine {
        Engine::Postgres => scram_verifier(&password)?,
        Engine::Mysql | Engine::Doris => password.clone(),
    };
    let sql = apply_sql(args.engine, &credential);
    let run = execute_sql(&resolved, &sql, timeout_of(input))?;
    if !run.success {
        // **先**在全文上洗掉密码/verifier，再截断：反过来会让跨截断边界的密码成为半截。
        let detail = truncate(
            &redact(&redact(&run.raw_detail(), &password), &credential),
            4_096,
        );
        return Err(OpError::new(
            codes::PROVISION_FAILED,
            format!("开通 SQL 失败：{detail}"),
        ));
    }

    let path = secret_path(args.engine, &resolved.service_key);
    // 本地落的是**明文**：客户端做 SCRAM 认证需要它（服务端只存 verifier）。
    write_secret(&path, &password)?;

    Ok(OpOutput {
        value: json!({
            "schema": "wist.opcode.db_provision_apply/v1",
            "engine": args.engine.as_str(),
            "service_key": &resolved.service_key,
            "target": resolved.describe(),
            "role": PROBE_USER,
            // 审计：这次是新建还是轮换了一个已存在的账号。
            "role_existed": role_existed,
            "secret_path": path.display().to_string(),
            // 只给指纹：运维能核对「文件里是不是这份」，但拿不到密码本身。
            "password_fingerprint": fingerprint(&password),
        }),
    })
}

// ---------------------------------------------------------------------------
// SQL 模板（固定，不接受调用方传 SQL）
// ---------------------------------------------------------------------------

fn preview_sql(engine: Engine) -> String {
    match engine {
        Engine::Postgres => {
            "SELECT CASE WHEN EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'wist-probe') \
             THEN 'true' ELSE 'false' END;\n"
                .to_string()
        }
        Engine::Mysql | Engine::Doris => {
            "SELECT COUNT(*) FROM mysql.user WHERE user = 'wist-probe';\n".to_string()
        }
    }
}

/// `credential`：PG 传的是 **SCRAM verifier**，MySQL / Doris 传的是明文密码。
fn apply_sql(engine: Engine, credential: &str) -> String {
    match engine {
        Engine::Postgres => format!(
            "DO $$\n\
             BEGIN\n\
               IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{PROBE_USER}') THEN\n\
                 CREATE ROLE \"{PROBE_USER}\" LOGIN PASSWORD '{credential}';\n\
               ELSE\n\
                 ALTER ROLE \"{PROBE_USER}\" PASSWORD '{credential}';\n\
               END IF;\n\
             END $$;\n\
             GRANT pg_monitor TO \"{PROBE_USER}\";\n"
        ),
        Engine::Mysql => format!(
            "CREATE USER IF NOT EXISTS '{PROBE_USER}'@'%' IDENTIFIED BY '{credential}';\n\
             ALTER USER '{PROBE_USER}'@'%' IDENTIFIED BY '{credential}';\n\
             GRANT PROCESS, REPLICATION CLIENT ON *.* TO '{PROBE_USER}'@'%';\n"
        ),
        // Doris：采集器只用 `SHOW BACKENDS`（见 `telemetry/metrics/doris.rs`）。
        // 4.x 实测**不需要任何 GRANT**（默认的 `information_schema`/`mysql` 只读即可），
        // 所以这里只建账号。2.x/3.x 的 `SHOW BACKENDS` 需要 NODE 级特权，由运维按需
        // 手工补 `GRANT NODE_PRIV`；自动开通**不**臆测版本去授特权，更不授 `ADMIN_PRIV`
        // （后者能建/删用户与库表，等于集群接管）。
        Engine::Doris => {
            format!("CREATE USER IF NOT EXISTS '{PROBE_USER}' IDENTIFIED BY '{credential}';\n")
        }
    }
}

// ---------------------------------------------------------------------------
// 执行
// ---------------------------------------------------------------------------

/// 刻意不实现 `Debug`：stderr 可能回显 SQL（里面带密码），测试失败时也不该被打印。
struct Run {
    success: bool,
    stdout: String,
    stderr: String,
}

impl Run {
    /// 未截断的详情。密码类错误必须**先在全文上**做替换再截断，否则密码恰好跨过
    /// 截断点时会被截成半截，`replace` 就再也匹配不到了。
    fn raw_detail(&self) -> String {
        let text = if self.stderr.trim().is_empty() {
            self.stdout.trim()
        } else {
            self.stderr.trim()
        };
        text.to_string()
    }

    fn detail(&self) -> String {
        truncate(&self.raw_detail(), 4_096)
    }
}

/// 单次本机命令的上限：取 op 预算与 step 限额的较小值，至少 1ms。
fn timeout_of(input: &OpInput<'_>) -> Duration {
    Duration::from_millis(
        input
            .step_timeout_ms
            .min(input.budget.max_duration_ms)
            .max(1),
    )
}

fn execute_sql(resolved: &Resolved, sql: &str, timeout: Duration) -> Result<Run, OpError> {
    match resolved.engine {
        Engine::Postgres => {
            let mut command = Command::new("docker");
            match &resolved.target {
                Target::Container { container, .. } => {
                    command.args([
                        "exec",
                        "-i",
                        // 用镜像里的 postgres OS 用户跑 psql：`local ... peer` 的镜像也能连，
                        // 不依赖默认用户是 root 还是 postgres。
                        "-u",
                        "postgres",
                        container,
                        "psql",
                        "-U",
                        resolved.superuser.as_deref().unwrap_or("postgres"),
                        "-d",
                        "postgres",
                        "-v",
                        "ON_ERROR_STOP=1",
                    ]);
                }
                Target::Host { port } => {
                    command = Command::new("sudo");
                    command.args([
                        "-n",
                        "-u",
                        "postgres",
                        "psql",
                        "-p",
                        &port.to_string(),
                        "-d",
                        "postgres",
                        "-v",
                        "ON_ERROR_STOP=1",
                    ]);
                }
            }
            run_with_stdin(command, sql, timeout)
        }
        Engine::Mysql | Engine::Doris => match &resolved.target {
            Target::Container { container, .. } => {
                let script = mysql_script(resolved, sql)?;
                let mut command = Command::new("docker");
                command.args(["exec", "-i", container, "sh", "-s"]);
                run_with_stdin(command, &script, timeout)
            }
            Target::Host { .. } => {
                let mut command = Command::new("sudo");
                if resolved.engine == Engine::Doris {
                    command.args([
                        "-n",
                        "mysql",
                        "--protocol=TCP",
                        "-h127.0.0.1",
                        "-P",
                        &resolved.port().to_string(),
                        "-uroot",
                        "-N",
                        "-B",
                    ]);
                } else {
                    command.args(["-n", "mysql", "--protocol=socket", "-N", "-B"]);
                }
                run_with_stdin(command, sql, timeout)
            }
        },
    }
}

/// MySQL / Doris 容器里用一份临时 cnf 喂 root 密码，SQL 走另一个 heredoc。
///
/// 密码在 **stdin 的脚本**里，不在 `docker exec` 的 argv 里（`ps` 看不到）。
fn mysql_script(resolved: &Resolved, sql: &str) -> Result<String, OpError> {
    let password = resolved.root_password.as_deref().unwrap_or("");
    // 临时 cnf 是行分隔的：密码里带换行会把配置写坏（而且可能是注入）。
    if password.contains(['\n', '\r']) {
        return Err(OpError::new(
            codes::PROVISION_FAILED,
            "容器 root 密码含有换行，无法安全写入临时配置".to_string(),
        ));
    }
    // `$$` 是 sh 的 PID：并发开通同一个容器时不会互相覆盖临时 cnf。
    let cnf = "/tmp/.wist-provision-$$.cnf";
    let mut script = String::new();
    script.push_str("umask 077\n");
    script.push_str(&format!("cat > {cnf} <<'WIST_CNF'\n[client]\nuser=root\n"));
    if !password.is_empty() {
        script.push_str("password=");
        script.push_str(password);
        script.push('\n');
    }
    script.push_str(&format!(
        "WIST_CNF\nmysql --defaults-extra-file={cnf} --protocol=TCP -h127.0.0.1"
    ));
    if resolved.engine == Engine::Doris {
        script.push_str(" -P");
        script.push_str(&resolved.port().to_string());
    }
    script.push_str(" -N -B <<'WIST_SQL'\n");
    script.push_str(sql);
    script.push_str(&format!("\nWIST_SQL\nrc=$?\nrm -f {cnf}\nexit $rc\n"));
    Ok(script)
}

fn run_with_stdin(
    mut command: Command,
    stdin_text: &str,
    timeout: Duration,
) -> Result<Run, OpError> {
    // 子进程独立成组：超时时连它派生的孙进程一起杀。否则 `sh -c "sleep 5"` /
    // `sudo psql` 这类会留下孤儿孙进程，它们仍持有 stdout/stderr 管道，读线程会
    // 一直阻塞到孙进程自己退出 —— 超时就形同虚设（Linux CI 实测到）。
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }

    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| {
            OpError::new(
                codes::PROVISION_FAILED,
                format!("启动本机命令失败（需要 root / docker / sudo）：{err}"),
            )
        })?;
    let pid = child.id();
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(stdin_text.as_bytes()).map_err(|err| {
            OpError::new(
                codes::PROVISION_FAILED,
                format!("写入命令 stdin 失败：{err}"),
            )
        })?;
    }

    // 先起读线程再等：子进程输出填满管道时会阻塞，不能等它退出后才读。
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let out_reader = std::thread::spawn(move || stdout.map(read_pipe).unwrap_or_default());
    let err_reader = std::thread::spawn(move || stderr.map(read_pipe).unwrap_or_default());

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {}
            Err(err) => {
                kill_tree(&mut child, pid);
                let _ = out_reader.join();
                let _ = err_reader.join();
                return Err(OpError::new(
                    codes::PROVISION_FAILED,
                    format!("等待本机命令结束失败：{err}"),
                ));
            }
        }
        if Instant::now() >= deadline {
            // 超时必须杀掉子进程与它的进程组：否则 `docker exec` / `sudo psql` 派生
            // 的孙进程会继续持有管道，读线程 join 会等到它自己退出。
            kill_tree(&mut child, pid);
            let _ = out_reader.join();
            let _ = err_reader.join();
            return Err(OpError::new(
                codes::PROVISION_FAILED,
                format!("本机命令超时（{}ms）", timeout.as_millis()),
            ));
        }
        std::thread::sleep(Duration::from_millis(20));
    };

    Ok(Run {
        success: status.success(),
        stdout: out_reader.join().unwrap_or_default(),
        stderr: err_reader.join().unwrap_or_default(),
    })
}

/// 杀掉子进程及其进程组。
///
/// 只杀直接子进程不够：`sh -c …` / `sudo …` 派生的孙进程仍持有 stdout/stderr 管道，
/// 读线程的 `join` 会一直等到孙进程退出。`process_group(0)` 已让子进程当组长，
/// 这里用负 pid 给整组发 SIGKILL。
fn kill_tree(child: &mut std::process::Child, pid: u32) {
    if pid != 0 {
        #[cfg(unix)]
        // SAFETY: `pid` 是本进程刚 spawn 的子进程 id；信号只影响该进程组，不涉及
        // Rust 内存安全。
        unsafe {
            libc::kill(-(pid as i32), libc::SIGKILL);
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

fn read_pipe<R: Read>(mut pipe: R) -> String {
    let mut buf = Vec::new();
    let _ = pipe.read_to_end(&mut buf);
    String::from_utf8_lossy(&buf).to_string()
}

// ---------------------------------------------------------------------------
// 秘密
// ---------------------------------------------------------------------------

fn secret_path(engine: Engine, service_key: &str) -> PathBuf {
    let root = match engine {
        Engine::Postgres => crate::telemetry::metrics::postgres::PG_SECRET_ROOT,
        Engine::Mysql => crate::telemetry::metrics::mysql::MYSQL_SECRET_ROOT,
        Engine::Doris => crate::telemetry::metrics::doris::DORIS_SECRET_ROOT,
    };
    Path::new(root).join(service_key).join("password")
}

fn write_secret(path: &Path, password: &str) -> Result<(), OpError> {
    let Some(dir) = path.parent() else {
        return Err(OpError::new(
            codes::SECRET_WRITE_FAILED,
            "密码路径没有父目录",
        ));
    };
    std::fs::create_dir_all(dir).map_err(|err| {
        OpError::new(
            codes::SECRET_WRITE_FAILED,
            format!("创建凭据目录 {} 失败：{err}", dir.display()),
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }

    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        // 0400：只有 root 能读；采集器与 opcode 都以 root 跑。
        .mode(0o400)
        .open(path)
        .map_err(|err| {
            OpError::new(
                codes::SECRET_WRITE_FAILED,
                format!("写密码文件 {} 失败：{err}", path.display()),
            )
        })?;
    file.write_all(password.as_bytes()).map_err(|err| {
        OpError::new(
            codes::SECRET_WRITE_FAILED,
            format!("写密码文件 {} 失败：{err}", path.display()),
        )
    })?;
    file.sync_all().map_err(|err| {
        OpError::new(
            codes::SECRET_WRITE_FAILED,
            format!("落盘密码文件 {} 失败：{err}", path.display()),
        )
    })?;
    // `mode(0o400)` 只在**新建**时生效；已存在的文件（上一次开通 / 人手改过）
    // 可能还是 0644，必须显式收紧。
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o400)).map_err(|err| {
            OpError::new(
                codes::SECRET_WRITE_FAILED,
                format!("收紧密码文件 {} 权限失败：{err}", path.display()),
            )
        })?;
    }
    Ok(())
}

fn generate_password() -> Result<String, OpError> {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut bytes = [0u8; 24];
    SystemRandom::new().fill(&mut bytes).map_err(|_| {
        OpError::new(
            codes::PROVISION_FAILED,
            "本机随机源不可用，无法生成密码".to_string(),
        )
    })?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

fn fingerprint(password: &str) -> String {
    let digest = Sha256::digest(password.as_bytes());
    let hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    format!("sha256:{hex}")
}

fn redact(text: &str, password: &str) -> String {
    if password.is_empty() {
        return text.to_string();
    }
    text.replace(password, "***")
}

fn truncate(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max_chars).collect();
    out.push('…');
    out
}

/// PG 预检返回 `true`/`false`；MySQL / Doris 返回 `COUNT(*)`。
///
/// 不能统一用 `parse_bool`：`COUNT(*) = 2`（多 host 的同名账号）会被判成
/// `false`，于是 `would_create = true`，审批人看到的与实际相反。
fn parse_role_exists(raw: &str) -> bool {
    let text = raw.trim();
    if let Ok(count) = text.parse::<i64>() {
        return count > 0;
    }
    matches!(
        text.to_ascii_lowercase().as_str(),
        "true" | "t" | "1" | "yes"
    )
}

/// 已存在的同名账号默认不动；只有显式 `rotate_existing` 才允许改它的密码。
fn ensure_rotation_allowed(role_existed: bool, rotate_existing: bool) -> Result<(), OpError> {
    if role_existed && !rotate_existing {
        return Err(OpError::new(
            codes::PROVISION_FAILED,
            format!(
                "账号 `{PROBE_USER}` 已存在；为避免接管既有账号，本次不修改它。\
                 如需轮换密码，请重新发起采集申请并显式确认轮换"
            ),
        ));
    }
    Ok(())
}

/// PostgreSQL 的 SCRAM-SHA-256 verifier：`SCRAM-SHA-256$<iter>:<salt>$<stored>:<server>`。
///
/// 直接把 verifier 交给 PG，明文密码就**不会**被服务端记录（`log_statement=all` /
/// `pg_stat_statements` / `pg_stat_activity` 都只看得到 verifier）。客户端认证仍需
/// 明文，所以明文只写进本机 0400 的密码文件。
fn scram_verifier(password: &str) -> Result<String, OpError> {
    use base64::Engine as _;
    use hmac::{Hmac, Mac};
    use ring::rand::SecureRandom as _;
    use sha2::{Digest, Sha256};

    // PG 默认 4096 轮；verifier 里自带轮数，服务端按它校验。
    const ITERATIONS: u32 = 4096;
    let mut salt = [0u8; 16];
    ring::rand::SystemRandom::new()
        .fill(&mut salt)
        .map_err(|_| {
            OpError::new(
                codes::PROVISION_FAILED,
                "本机随机源不可用，无法生成 SCRAM salt",
            )
        })?;

    let mut salted = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<Sha256>(password.as_bytes(), &salt, ITERATIONS, &mut salted);

    let mut mac = Hmac::<Sha256>::new_from_slice(&salted)
        .map_err(|_| OpError::new(codes::PROVISION_FAILED, "HMAC 初始化失败"))?;
    mac.update(b"Client Key");
    let client_key = mac.finalize().into_bytes();
    let stored_key = Sha256::digest(client_key);

    let mut mac = Hmac::<Sha256>::new_from_slice(&salted)
        .map_err(|_| OpError::new(codes::PROVISION_FAILED, "HMAC 初始化失败"))?;
    mac.update(b"Server Key");
    let server_key = mac.finalize().into_bytes();

    let b64 = base64::engine::general_purpose::STANDARD;
    // PostgreSQL 的格式是 `SCRAM-SHA-256$<iter>:<salt>$<stored>:<server>`
    // （注意迭代数与 salt 之间是冒号）。
    Ok(format!(
        "SCRAM-SHA-256${ITERATIONS}:{}${}:{}",
        b64.encode(salt),
        b64.encode(stored_key),
        b64.encode(server_key)
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host_entry(key: &str, port: u16) -> (String, u16, InstanceScope) {
        (key.to_string(), port, InstanceScope::Host)
    }

    fn container_entry(key: &str, port: u16) -> (String, u16, InstanceScope) {
        (key.to_string(), port, InstanceScope::Container)
    }

    #[test]
    fn a_host_target_uses_sudo_and_the_discovered_port() {
        let resolved = select_target(
            Engine::Postgres,
            "port-5432",
            vec![host_entry("port-5432", 5432)],
        )
        .expect("resolved");
        assert!(matches!(resolved.target, Target::Host { port: 5432 }));
        assert_eq!(resolved.describe(), "host:127.0.0.1:5432");
        assert_eq!(resolved.service_key, "port-5432");
    }

    #[test]
    fn a_container_target_uses_the_discovered_container_identity() {
        let resolved = select_target(
            Engine::Postgres,
            "container-abc123",
            vec![container_entry("container-abc123", 5432)],
        )
        .expect("resolved");
        match resolved.target {
            Target::Container {
                container, port, ..
            } => {
                assert_eq!(container, "abc123");
                assert_eq!(port, 5432);
            }
            _ => panic!("expected container target"),
        }
        // 纯解析阶段不读 docker；超级用户在执行前由 `hydrate` 补齐。
        assert!(resolved.superuser.is_none());
        // 密码路径与回执必须用自探结果里的 key，而不是调用方原字符串。
        assert_eq!(resolved.service_key, "container-abc123");
    }

    #[test]
    fn an_unknown_key_is_rejected_instead_of_guessed() {
        let err = select_target(
            Engine::Postgres,
            "container-does-not-exist",
            vec![container_entry("container-abc123", 5432)],
        )
        .expect_err("must reject");
        assert_eq!(err.code, codes::TARGET_NOT_DISCOVERED);
    }

    #[test]
    fn pod_and_addr_keys_are_not_silently_mapped_to_docker() {
        for key in ["pod-prod-pg-0", "addr-172-18-0-2-5432"] {
            let err = select_target(Engine::Postgres, key, vec![container_entry(key, 5432)])
                .expect_err("must reject");
            assert_eq!(err.code, codes::UNSUPPORTED_TARGET);
        }
    }

    #[test]
    fn passwords_are_hex_and_do_not_need_sql_quoting() {
        for _ in 0..32 {
            let password = generate_password().expect("password");
            assert_eq!(password.len(), 48);
            assert!(password.chars().all(|ch| ch.is_ascii_hexdigit()));
        }
    }

    #[test]
    fn apply_sql_is_fixed_and_grants_only_what_the_probe_needs() {
        let pg = apply_sql(
            Engine::Postgres,
            "SCRAM-SHA-256$4096:c2FsdA==$c3RvcmVk:c2VydmVy",
        );
        assert!(pg.contains(r#"CREATE ROLE "wist-probe" LOGIN PASSWORD 'SCRAM-SHA-256$"#));
        assert!(pg.contains(r#"GRANT pg_monitor TO "wist-probe""#));
        assert!(!pg.to_ascii_uppercase().contains("SUPERUSER"));

        let mysql = apply_sql(Engine::Mysql, "abc");
        assert!(mysql.contains("'wist-probe'@'%'"));
        assert!(mysql.contains("GRANT PROCESS, REPLICATION CLIENT ON *.*"));
        assert!(!mysql.contains("ALL PRIVILEGES"));

        let doris = apply_sql(Engine::Doris, "abc");
        // Doris 4.x 默认权限就够：只建账号，不授任何特权。
        assert!(!doris.contains("GRANT"), "{doris}");
        // 回归：只读探针不得拿到集群管理员 / 节点级特权。
        assert!(!doris.contains("ADMIN_PRIV"));
        assert!(!doris.contains("NODE_PRIV"));
    }

    #[test]
    fn scram_verifier_has_the_pg_format_and_hides_the_password() {
        let password = generate_password().expect("password");
        let verifier = scram_verifier(&password).expect("verifier");
        assert!(verifier.starts_with("SCRAM-SHA-256$4096:"), "{verifier}");
        assert!(!verifier.contains(&password), "verifier 不能包含明文密码");
        assert!(
            verifier.chars().all(|ch| ch != '\''),
            "必须能安全地放进 SQL 单引号"
        );

        let body = verifier
            .strip_prefix("SCRAM-SHA-256$4096:")
            .expect("prefix");
        let (salt, keys) = body.split_once('$').expect("salt separator");
        let (stored, server) = keys.split_once(':').expect("key separator");
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::STANDARD;
        assert_eq!(b64.decode(salt).expect("salt").len(), 16);
        assert_eq!(b64.decode(stored).expect("stored").len(), 32);
        assert_eq!(b64.decode(server).expect("server").len(), 32);
    }

    #[test]
    fn the_pg_sql_never_contains_the_plaintext_password() {
        let password = generate_password().expect("password");
        let verifier = scram_verifier(&password).expect("verifier");
        let sql = apply_sql(Engine::Postgres, &verifier);
        assert!(!sql.contains(&password));
    }

    #[test]
    fn role_existence_parses_counts_and_booleans() {
        assert!(!parse_role_exists("0"));
        assert!(parse_role_exists("1"));
        assert!(parse_role_exists("2\n"), "多 host 同名账号也是存在");
        assert!(parse_role_exists("true"));
        assert!(!parse_role_exists("false"));
        assert!(!parse_role_exists(""));
    }

    #[test]
    fn an_existing_role_is_not_taken_over_without_rotation() {
        let err = ensure_rotation_allowed(true, false).expect_err("must refuse");
        assert_eq!(err.code, codes::PROVISION_FAILED);
        assert!(err.detail.contains("已存在"));
        ensure_rotation_allowed(true, true).expect("explicit rotation is allowed");
        ensure_rotation_allowed(false, false).expect("fresh create is allowed");
    }

    #[test]
    fn redaction_happens_before_truncation() {
        // 密码横跨 4096 边界：先截断再 redact 会漏出半截密码。
        let password = "p".repeat(64);
        let raw = format!("{}{}{}", "x".repeat(4_080), password, "y".repeat(200));
        let cleaned = truncate(&redact(&raw, &password), 4_096);
        assert!(!cleaned.contains(&password));
        assert!(!cleaned.contains(&password[..8]), "半截密码也不能出现");
        assert!(cleaned.contains("***"));
    }

    #[test]
    fn preview_never_contains_a_password() {
        assert!(!preview_sql(Engine::Postgres).contains("PASSWORD"));
        assert!(!preview_sql(Engine::Mysql).contains("IDENTIFIED"));
    }

    #[test]
    fn fingerprints_are_stable_and_hide_the_secret() {
        let fp = fingerprint("abc");
        assert_eq!(fp, fingerprint("abc"));
        assert!(fp.starts_with("sha256:"));
        assert!(!fp.contains("abc"));
    }

    #[test]
    fn error_details_redact_the_generated_password() {
        let detail = "ERROR: syntax error\nLINE 1: ... PASSWORD 'topsecret'";
        assert!(!redact(detail, "topsecret").contains("topsecret"));
    }

    #[test]
    fn mysql_script_keeps_the_password_on_stdin_not_in_argv() {
        let resolved = Resolved {
            engine: Engine::Mysql,
            service_key: "container-c1".to_string(),
            target: Target::Container {
                container: "c1".to_string(),
                host: "127.0.0.1".to_string(),
                port: 3306,
            },
            superuser: None,
            root_password: Some("rootpass".to_string()),
        };
        let script = mysql_script(&resolved, "SELECT 1;").expect("script");
        assert!(script.contains("password=rootpass"));
        assert!(script.contains("mysql --defaults-extra-file="));
        assert!(script.contains("rm -f /tmp/.wist-provision-$$.cnf"));
        // 命令 argv 只有固定部分；密码不在 `docker exec` 的参数里。
        assert!(!script.contains("docker exec"));
    }

    #[test]
    fn a_root_password_with_a_newline_is_rejected() {
        let resolved = Resolved {
            engine: Engine::Mysql,
            service_key: "container-c1".to_string(),
            target: Target::Container {
                container: "c1".to_string(),
                host: "127.0.0.1".to_string(),
                port: 3306,
            },
            superuser: None,
            root_password: Some("root\npassword".to_string()),
        };
        let err = mysql_script(&resolved, "SELECT 1;").expect_err("must reject");
        assert_eq!(err.code, codes::PROVISION_FAILED);
    }

    #[test]
    fn mysql_script_uses_a_per_process_temp_file() {
        let resolved = Resolved {
            engine: Engine::Doris,
            service_key: "container-c1".to_string(),
            target: Target::Container {
                container: "c1".to_string(),
                host: "127.0.0.1".to_string(),
                port: 9030,
            },
            superuser: None,
            root_password: None,
        };
        let script = mysql_script(&resolved, "SELECT 1;").expect("script");
        assert!(script.contains(".wist-provision-$$.cnf"));
        assert!(script.contains("-P9030"));
    }

    #[test]
    fn a_hung_command_is_killed_at_the_deadline() {
        let mut command = Command::new("sh");
        // 刻意让 shell 再派一个孙进程（`& wait`）：只杀直接子进程时，孙进程会继续
        // 持有 stdout/stderr 管道，读线程的 join 会一直等到它自己退出。
        command.args(["-c", "sleep 5 & wait"]);
        let started = Instant::now();

        let result = run_with_stdin(command, "", Duration::from_millis(100));
        assert!(result.is_err(), "must time out");
        let err = result.err().expect("timeout error");

        assert_eq!(err.code, codes::PROVISION_FAILED);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "超时后必须尽快返回，不能等子进程自己结束"
        );
    }

    #[test]
    fn write_secret_forces_0400_even_when_the_file_already_existed() {
        let dir = std::env::temp_dir().join(format!(
            "wist-provision-secret-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let path = dir.join("password");
        std::fs::create_dir_all(&dir).expect("create dir");
        std::fs::write(&path, "old").expect("seed");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("widen");
        }

        write_secret(&path, "new-secret").expect("write");

        assert_eq!(std::fs::read_to_string(&path).expect("read"), "new-secret");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).expect("stat").permissions().mode() & 0o777;
            assert_eq!(mode, 0o400, "已存在的文件也必须收紧到 0400");
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn secret_paths_follow_the_collector_layout() {
        assert_eq!(
            secret_path(Engine::Postgres, "port-5432")
                .display()
                .to_string(),
            "/etc/wist-agentd/secrets/postgres/port-5432/password"
        );
        assert_eq!(
            secret_path(Engine::Mysql, "container-c1")
                .display()
                .to_string(),
            "/etc/wist-agentd/secrets/mysql/container-c1/password"
        );
        assert_eq!(
            secret_path(Engine::Doris, "port-9030")
                .display()
                .to_string(),
            "/etc/wist-agentd/secrets/doris/port-9030/password"
        );
    }
}

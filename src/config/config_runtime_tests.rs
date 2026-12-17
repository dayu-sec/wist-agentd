use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use super::support::{apply_path_defaults, default_paths_for, is_system_config_dir};
use super::{
    ConfigReason, default_config_template, ensure_default_config, load_from_path, load_or_init,
    resolve_config_path, rewritten_text_without_obsolete_keys,
};
// 三个系统级目录是**按平台**定义的常量（unix `/etc/...`，Windows `C:\ProgramData\...`）。
// 测试跟着常量走，才能两个平台都跑，而不是把 POSIX 路径写成期望值。
use crate::config::config_runtime::{SYSTEM_CONFIG_DIR, SYSTEM_DATA_ROOT, SYSTEM_LOG_DIR};

fn temp_dir(name: &str) -> PathBuf {
    let suffix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("duration")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("wist-agentd-{name}-{suffix}"));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn load_or_init_creates_default_config() {
    let root = temp_dir("init");
    let config = load_or_init(&root).expect("load or init");

    assert!(root.join("agentd.toml").exists());
    assert_eq!(config.paths.root_dir, root.display().to_string());
    assert_eq!(config.paths.run_dir, root.join("run").display().to_string());
    assert_eq!(config.paths.log_dir, root.join("log").display().to_string());
    // 未声明的采集输出路径属数据：跟随数据根目录（非系统级 = 配置目录下的 data/）。
    assert_eq!(
        config.telemetry.logs.output.file.path,
        root.join("data")
            .join("wist-records.ndjson")
            .display()
            .to_string()
    );
    assert_eq!(
        config.telemetry.logs.spool_dir,
        root.join("state")
            .join("spool")
            .join("logs")
            .display()
            .to_string()
    );
    assert!(config.agent.instance_name.is_none());
    assert_eq!(config.execution.max_running_actions, 1);
}

#[test]
fn ensure_default_config_reports_created_then_existing() {
    let root = temp_dir("ensure-default");

    let first = ensure_default_config(&root).expect("create default config");
    let second = ensure_default_config(&root).expect("reuse existing config");

    assert!(first.created);
    assert_eq!(first.path, root.join("agentd.toml"));
    assert!(!second.created);
    assert_eq!(second.path, first.path);
}

#[test]
fn ensure_default_config_reuses_legacy_agent_toml_when_present() {
    let root = temp_dir("ensure-default-legacy");
    let legacy = root.join("agent.toml");
    fs::write(&legacy, "schema_version = \"v1\"\n").expect("write legacy config");

    let ensured = ensure_default_config(&root).expect("reuse legacy config");

    assert!(!ensured.created);
    assert_eq!(ensured.path, legacy);
    assert!(!root.join("agentd.toml").exists());
}

#[test]
fn default_config_template_does_not_teach_local_file_inputs() {
    let template = default_config_template();

    assert!(template.contains("[telemetry.logs]"));
    assert!(template.contains("[telemetry.logs.output]"));
    assert!(template.contains("[discovery]"));
    assert!(template.contains("snapshot_uplink_enabled = true"));
    // 发现探针恒开：模板里**不再**出现任何开关（写了也会在加载时被摘掉）。
    for key in [
        "host_enabled",
        "network_enabled",
        "endpoint_enabled",
        "process_enabled",
        "container_enabled",
        "source_resolve",
        "kafka_discovery",
        "enforced",
    ] {
        assert!(!template.contains(key), "模板不应再写已废弃的开关：{key}");
    }
    // 采集面由网关派活下发，模板不再教人手工配源（0.18.5 起 `file_inputs` 已废弃）：
    // 模板里再留示例，等于把人往“逐台手配”的错路上引。
    assert!(
        !template.contains("[[telemetry.logs.file_inputs]]"),
        "模板不应再出现 file_inputs 示例"
    );
    assert!(
        !template.contains("# file_inputs_file"),
        "外置清单示例也要删（说明文字里提到废弃不算示例）"
    );
    assert!(
        template.contains("网关派活"),
        "要说明采集面由网关下发，而不是本机配"
    );
    // 采集输出路径不再硬编码：未声明时按“数据”落 <数据根>/data。
    assert!(template.contains("# path = \"/var/lib/wist-agentd/data/wist-records.ndjson\""));
    assert!(template.contains("数据（run/state/spool + 采集输出 data/）落 /var/lib/wist-agentd"));
    assert!(template.contains("日志落 /var/log/wist-agentd"));
    assert!(template.contains("# kind = \"tcp\""));
    // 本进程运行日志段（默认注释示例）。
    assert!(template.contains("# [log]"));
    assert!(template.contains("# format = \"text\""));
    assert!(!template.contains("max_running_actions = 1"));
    assert!(!template.contains("instance_name = \"local\""));
}

#[cfg(unix)]
#[test]
fn load_from_path_expands_env_and_resolves_paths() {
    let root = temp_dir("load");
    let config_path = root.join("agentd.toml");
    let home = std::env::var("HOME").expect("HOME");
    fs::write(
        &config_path,
        r#"
schema_version = "v1"

[agent]
environment_id = "prod"
instance_name = "${HOME}/instance"

[control_plane]
enabled = false
endpoint = "https://control.local"
enrollment_token = "${HOME}/enroll-token"
credential_request = "csr:${HOME}"
credential_id = "cred-${HOME}"
credential_expires_at = "${HOME}/credential-expires-at"

[paths]
root_dir = "${HOME}/agent-root"
run_dir = "run"
state_dir = "state"
log_dir = "log"

[execution]
max_running_actions = 1
cancel_grace_ms = 5000
default_stdout_limit_bytes = 1048576
default_stderr_limit_bytes = 1048576

[telemetry.logs]
spool_dir = "state/spool/logs"

[telemetry.logs.output]
kind = "file"

[telemetry.logs.output.file]
path = "log/out.ndjson"

[[telemetry.logs.file_inputs]]
input_id = "app"
path = "${HOME}/logs/app.log"
multiline_mode = "indented"
"#,
    )
    .expect("write config");

    let config = load_from_path(&config_path).expect("load config");

    assert_eq!(
        config.paths.root_dir,
        Path::new(&home).join("agent-root").display().to_string()
    );
    assert_eq!(
        config.paths.state_dir,
        Path::new(&home)
            .join("agent-root")
            .join("state")
            .display()
            .to_string()
    );
    assert_eq!(
        config.agent.instance_name.as_deref(),
        Some(format!("{home}/instance").as_str())
    );
    assert_eq!(
        config.control_plane.enrollment_token.as_deref(),
        Some(format!("{home}/enroll-token").as_str())
    );
    assert_eq!(
        config.control_plane.credential_request.as_deref(),
        Some(format!("csr:{home}").as_str())
    );
    assert_eq!(
        config.control_plane.credential_id.as_deref(),
        Some(format!("cred-{home}").as_str())
    );
    assert_eq!(
        config.control_plane.credential_expires_at.as_deref(),
        Some(format!("{home}/credential-expires-at").as_str())
    );
    assert_eq!(
        config.telemetry.logs.output.file.path,
        Path::new(&home)
            .join("agent-root")
            .join("log")
            .join("out.ndjson")
            .display()
            .to_string()
    );
    assert_eq!(
        config.telemetry.logs.file_inputs[0].path,
        Path::new(&home)
            .join("logs")
            .join("app.log")
            .display()
            .to_string()
    );
}

#[cfg(unix)]
#[test]
fn load_from_path_expands_tcp_output_env_without_path_resolution() {
    let root = temp_dir("load-tcp-output");
    let config_path = root.join("agentd.toml");
    fs::write(
        &config_path,
        r#"
schema_version = "v1"

[telemetry.logs]
spool_dir = "state/spool/logs"

[telemetry.logs.output]
kind = "tcp"

[telemetry.logs.output.tcp]
addr = "${HOME}/warp-parse.local"
port = 9001
framing = "len"
"#,
    )
    .expect("write config");

    let config = load_from_path(&config_path).expect("load config");
    let home = std::env::var("HOME").expect("HOME");

    assert_eq!(config.telemetry.logs.output.kind, "tcp");
    assert_eq!(
        config.telemetry.logs.output.tcp.addr,
        format!("{home}/warp-parse.local")
    );
    assert_eq!(config.telemetry.logs.output.tcp.port, 9001);
    assert_eq!(config.telemetry.logs.output.tcp.framing, "len");
}

#[test]
fn load_from_path_rejects_unsupported_max_running_actions() {
    let root = temp_dir("unsupported-max-running-actions");
    let config_path = root.join("agentd.toml");
    fs::write(
        &config_path,
        r#"
schema_version = "v1"

[agent]
instance_name = "local"

[control_plane]
enabled = false

[paths]
root_dir = "."
run_dir = "run"
state_dir = "state"
log_dir = "log"

[execution]
max_running_actions = 2
cancel_grace_ms = 5000
default_stdout_limit_bytes = 1048576
default_stderr_limit_bytes = 1048576
"#,
    )
    .expect("write config");

    let err = load_from_path(&config_path).expect_err("unsupported max running actions");
    assert!(err.to_string().contains("unsupported_max_running_actions"));
}

#[test]
fn load_from_path_uses_defaults_for_missing_paths_and_execution() {
    let root = temp_dir("missing-defaultable-sections");
    let config_path = root.join("agentd.toml");
    fs::write(
        &config_path,
        r#"
schema_version = "v1"

[telemetry.logs]
spool_dir = "state/spool/logs"

[telemetry.logs.output.file]
path = "log/out.ndjson"
"#,
    )
    .expect("write config");

    let config = load_from_path(&config_path).expect("load config");

    assert_eq!(config.paths.root_dir, root.display().to_string());
    assert_eq!(config.paths.run_dir, root.join("run").display().to_string());
    assert_eq!(
        config.paths.state_dir,
        root.join("state").display().to_string()
    );
    assert_eq!(config.paths.log_dir, root.join("log").display().to_string());
    assert_eq!(config.execution.max_running_actions, 1);
    assert_eq!(config.execution.cancel_grace_ms, 5_000);
    assert!(config.agent.instance_name.is_none());
    assert_eq!(config.telemetry.logs.output.kind, "file");
    // 发现探针恒开，没有开关可断言：只剩上送旋钮的默认值。
    assert!(config.discovery.snapshot_uplink_enabled);
    assert_eq!(config.discovery.snapshot_uplink_interval_seconds, 3600);
}

#[test]
fn default_paths_separate_data_from_system_config_dir() {
    let system = default_paths_for(Path::new(SYSTEM_CONFIG_DIR));
    assert_eq!(system.root_dir, SYSTEM_DATA_ROOT);
    assert_eq!(system.run_dir, "run");
    assert_eq!(system.state_dir, "state");
    assert_eq!(system.log_dir, SYSTEM_LOG_DIR);

    // 非系统位置（开发机 / 自定义配置目录）保持“数据就在配置目录下”。
    let local = default_paths_for(Path::new("/home/dev/wist-agentd-conf"));
    assert_eq!(local.root_dir, ".");
    assert_eq!(local.log_dir, "log");
}

#[cfg(unix)]
#[test]
fn apply_path_defaults_routes_collected_output_to_data_dir() {
    let text = "schema_version = \"v1\"\n";
    let raw: toml::Value = toml::from_str(text).expect("parse raw toml");

    let mut system: crate::config::agent_config::AgentConfig =
        toml::from_str(text).expect("parse config");
    apply_path_defaults(
        &mut system,
        &std::path::Path::new(SYSTEM_CONFIG_DIR).join("agentd.toml"),
        &raw,
    );
    assert_eq!(system.paths.log_dir, SYSTEM_LOG_DIR);
    // 采集输出是数据，不属于日志。
    assert_eq!(
        system.telemetry.logs.output.file.path,
        "/var/lib/wist-agentd/data/wist-records.ndjson"
    );

    let mut local: crate::config::agent_config::AgentConfig =
        toml::from_str(text).expect("parse config");
    apply_path_defaults(&mut local, Path::new("/tmp/dev/agentd.toml"), &raw);
    assert_eq!(local.paths.log_dir, "log");
    assert_eq!(
        local.telemetry.logs.output.file.path,
        "data/wist-records.ndjson"
    );
}

#[test]
fn apply_path_defaults_keeps_declared_keys_and_fills_the_rest() {
    let text = r#"
schema_version = "v1"

[paths]
root_dir = "/srv/wist"
"#;
    let raw: toml::Value = toml::from_str(text).expect("parse raw toml");
    let mut config: crate::config::agent_config::AgentConfig =
        toml::from_str(text).expect("parse config");

    apply_path_defaults(
        &mut config,
        &std::path::Path::new(SYSTEM_CONFIG_DIR).join("agentd.toml"),
        &raw,
    );

    // 显式声明的 root_dir 保留；未声明的 run/state 相对 root、log 仍按系统级绝对路径。
    assert_eq!(config.paths.root_dir, "/srv/wist");
    assert_eq!(config.paths.run_dir, "run");
    assert_eq!(config.paths.state_dir, "state");
    assert_eq!(config.paths.log_dir, SYSTEM_LOG_DIR);
}

#[test]
fn is_system_config_dir_only_matches_the_system_tree() {
    assert!(is_system_config_dir(Path::new(SYSTEM_CONFIG_DIR)));
    assert!(is_system_config_dir(
        &Path::new(SYSTEM_CONFIG_DIR).join("sub")
    ));
    assert!(!is_system_config_dir(Path::new(&format!(
        "{SYSTEM_CONFIG_DIR}-dev"
    ))));
    assert!(!is_system_config_dir(Path::new("/tmp/etc/wist-agentd")));
    assert!(!is_system_config_dir(Path::new(
        "/home/dev/wist-agentd-conf"
    )));
}

#[test]
fn apply_path_defaults_only_fills_undeclared_keys() {
    let text = r#"
schema_version = "v1"

[paths]
state_dir = "custom-state"
"#;
    let raw: toml::Value = toml::from_str(text).expect("parse raw toml");
    let mut config: crate::config::agent_config::AgentConfig =
        toml::from_str(text).expect("parse config");

    apply_path_defaults(
        &mut config,
        &std::path::Path::new(SYSTEM_CONFIG_DIR).join("agentd.toml"),
        &raw,
    );

    assert_eq!(config.paths.root_dir, SYSTEM_DATA_ROOT);
    assert_eq!(config.paths.run_dir, "run");
    assert_eq!(config.paths.log_dir, SYSTEM_LOG_DIR);
    // 显式声明的键不被覆盖。
    assert_eq!(config.paths.state_dir, "custom-state");
}

#[test]
fn a_legacy_discovery_section_with_every_switch_still_loads() {
    // 现场存量配置的形状：五个探针 + 两个子发现全写出来（且可能有 false）。
    // 现在它们恒开：必须能加载，并且落盘清理后仍然是一份合法配置。
    let root = temp_dir("legacy-discovery-section");
    let config_path = root.join("agentd.toml");
    fs::write(
        &config_path,
        r#"
schema_version = "v1"

[discovery]
host_enabled = true
network_enabled = true
endpoint_enabled = true
process_enabled = false
container_enabled = false
source_resolve = true
kafka_discovery = true

[telemetry.logs]
spool_dir = "state/spool/logs"

[telemetry.logs.output.file]
path = "log/out.ndjson"
"#,
    )
    .expect("write config");

    let config = load_from_path(&config_path).expect("load config");
    assert!(config.discovery.snapshot_uplink_enabled);
    assert_eq!(config.telemetry.logs.output.kind, "file");
}

#[test]
fn load_from_path_strips_switches_from_an_all_disabled_legacy_discovery_section() {
    // 老配置里「把所有探针都关掉」曾经是直接报错（missing_discovery_probe）。
    // 现在这些开关恒开：加载器摘掉它们后，这就是一份普通合法配置。
    let root = temp_dir("no-discovery-probes");
    let config_path = root.join("agentd.toml");
    fs::write(
        &config_path,
        r#"
schema_version = "v1"

[discovery]
host_enabled = false
network_enabled = false
endpoint_enabled = false
process_enabled = false
"#,
    )
    .expect("write config");

    let config = load_from_path(&config_path).expect("obsolete switches must not block startup");
    assert!(config.discovery.snapshot_uplink_enabled);
    let cleaned = fs::read_to_string(&config_path).expect("read config");
    assert!(!cleaned.contains("host_enabled"), "{cleaned}");
}

#[test]
fn load_or_init_loads_legacy_agent_toml_without_creating_new_file() {
    let root = temp_dir("load-or-init-legacy");
    let legacy = root.join("agent.toml");
    fs::write(
        &legacy,
        r#"
schema_version = "v1"

[telemetry.logs]
spool_dir = "state/spool/logs"

[telemetry.logs.output.file]
path = "log/out.ndjson"
"#,
    )
    .expect("write legacy config");

    let config = load_or_init(&root).expect("load legacy config");

    assert_eq!(config.paths.root_dir, root.display().to_string());
    assert_eq!(config.telemetry.logs.output.kind, "file");
    assert!(!root.join("agentd.toml").exists());
}

#[test]
fn resolve_config_path_prefers_new_name_over_legacy_name() {
    let root = temp_dir("resolve-config-path-prefers-new");
    let preferred = root.join("agentd.toml");
    let legacy = root.join("agent.toml");
    fs::write(&preferred, "schema_version = \"v1\"\n").expect("write preferred config");
    fs::write(&legacy, "schema_version = \"v1\"\n").expect("write legacy config");

    assert_eq!(resolve_config_path(&root), preferred);
}

#[cfg(unix)]
#[test]
fn load_from_path_loads_file_inputs_from_external_task_file() {
    let root = temp_dir("ext-task-file");
    let tasks_dir = root.join("tasks");
    fs::create_dir_all(&tasks_dir).expect("create tasks dir");
    fs::write(
        tasks_dir.join("apps.toml"),
        r#"
[[file_inputs]]
input_id = "app"
path = "/var/log/app.log"
startup_position = "head"
multiline_mode = "none"

[[file_inputs]]
input_id = "web"
path = "${HOME}/logs/web.log"
"#,
    )
    .expect("write tasks file");

    let config_path = root.join("agentd.toml");
    fs::write(
        &config_path,
        r#"
schema_version = "v1"

[telemetry.logs]
spool_dir = "state/spool/logs"
file_inputs_file = "tasks/apps.toml"
"#,
    )
    .expect("write config");

    let config = load_from_path(&config_path).expect("load config");
    let inputs = &config.telemetry.logs.file_inputs;

    assert_eq!(inputs.len(), 2);
    assert_eq!(inputs[0].input_id, "app");
    assert_eq!(inputs[0].path, "/var/log/app.log");
    assert_eq!(inputs[0].startup_position, "head");
    assert_eq!(inputs[0].multiline_mode, "none");
    let home = std::env::var("HOME").expect("HOME");
    assert_eq!(inputs[1].input_id, "web");
    assert_eq!(
        inputs[1].path,
        Path::new(&home)
            .join("logs")
            .join("web.log")
            .display()
            .to_string()
    );
    // 省略字段走契约默认值：startup_position 默认 **tail**（不重放历史，与授权派活同口径），
    // multiline_mode 默认 none。
    assert_eq!(inputs[1].startup_position, "tail");
    assert_eq!(inputs[1].multiline_mode, "none");
}

#[test]
fn load_from_path_rejects_inline_and_external_file_inputs_together() {
    let root = temp_dir("ext-task-conflict");
    let tasks_dir = root.join("tasks");
    fs::create_dir_all(&tasks_dir).expect("create tasks dir");
    fs::write(
        tasks_dir.join("apps.toml"),
        "[[file_inputs]]\ninput_id = \"app\"\npath = \"/var/log/app.log\"\n",
    )
    .expect("write tasks file");

    let config_path = root.join("agentd.toml");
    fs::write(
        &config_path,
        r#"
schema_version = "v1"

[telemetry.logs]
file_inputs_file = "tasks/apps.toml"

[[telemetry.logs.file_inputs]]
input_id = "inline"
path = "/var/log/inline.log"
"#,
    )
    .expect("write config");

    let err = load_from_path(&config_path).expect_err("config should be rejected");
    assert!(
        err.to_string().contains("conflicts with inline"),
        "unexpected error: {err}"
    );
}

#[test]
fn load_from_path_reports_missing_external_task_file() {
    let root = temp_dir("ext-task-missing");
    let config_path = root.join("agentd.toml");
    fs::write(
        &config_path,
        r#"
schema_version = "v1"

[telemetry.logs]
file_inputs_file = "tasks/missing.toml"
"#,
    )
    .expect("write config");

    let err = load_from_path(&config_path).expect_err("config should be rejected");
    assert!(
        err.to_string().contains("read file_inputs_file"),
        "unexpected error: {err}"
    );
}

#[test]
fn load_from_path_strips_obsolete_flow_record_version_and_cleans_up() {
    // 旧配置里写过 `record_version`（升级前为了开 v2 而加）—— 0.67.1 已废除该键，
    // 不能因为 `deny_unknown_fields` 让机器起不来。加载时摘行并落盘清理。
    let root = temp_dir("obsolete-flow-record-version");
    let path = root.join("agentd.toml");
    fs::write(
        &path,
        r#"schema_version = "v1"

[telemetry.flows]
record_version = "v1"
uplink_max_bytes = 1048576
"#,
    )
    .expect("write config");

    let config = load_from_path(&path).expect("obsolete record_version must not block startup");
    assert_eq!(config.telemetry.flows.uplink_max_bytes, 1_048_576);

    let cleaned = fs::read_to_string(&path).expect("read config");
    assert!(!cleaned.contains("record_version"), "{cleaned}");
    assert!(cleaned.contains("uplink_max_bytes = 1048576"), "{cleaned}");
}

#[test]
fn stripping_a_config_without_obsolete_keys_is_a_no_op() {
    assert!(
        rewritten_text_without_obsolete_keys("schema_version = \"v1\"\n").is_none(),
        "没有废弃键时不应改写文件"
    );
}

/// 纯函数：删行以外**逐字节**保留（含 CRLF、空行、段头）。
#[test]
fn stripping_keeps_everything_else_byte_for_byte() {
    let text = "schema_version = \"v1\"\r\n\r\n[discovery]\r\nprocess_enabled = false\r\nsnapshot_uplink_interval_seconds = 300\r\n\r\n[attestation]\r\nenforced = false\r\ntrusted_keys = []\r\n";
    let (stripped, removed, wrote_false) =
        rewritten_text_without_obsolete_keys(text).expect("strip");
    assert_eq!(removed, vec!["process_enabled", "enforced"]);
    assert!(wrote_false, "两个旧值都是 false");
    assert_eq!(
        stripped,
        "schema_version = \"v1\"\r\n\r\n[discovery]\r\nsnapshot_uplink_interval_seconds = 300\r\n\r\n[attestation]\r\ntrusted_keys = []\r\n"
    );
}

/// 值不是布尔就不摘：让它像以前一样在解析阶段报错，不静默吞掉坏配置。
#[test]
fn a_non_boolean_enforced_value_still_fails_loudly() {
    let root = temp_dir("non-bool-enforced");
    let path = root.join("agentd.toml");
    fs::write(
        &path,
        "schema_version = \"v1\"\n\n[attestation]\nenforced = 1\n",
    )
    .expect("write config");

    let err = load_from_path(&path).expect_err("non-boolean switch must not be swallowed");
    assert_eq!(err.reason(), &ConfigReason::ParseToml);
    assert!(
        fs::read_to_string(&path)
            .expect("read config")
            .contains("enforced = 1"),
        "非布尔值不应被摘掉"
    );
}

/// 配置文件（或它所在目录）不可写时，清理失败**不能**阻断启动。
#[cfg(unix)]
#[test]
fn an_unwritable_config_dir_does_not_block_startup() {
    use std::os::unix::fs::PermissionsExt;

    let root = temp_dir("readonly-config-dir");
    let path = root.join("agentd.toml");
    fs::write(
        &path,
        "schema_version = \"v1\"\n\n[discovery]\nprocess_enabled = false\n",
    )
    .expect("write config");

    let mut perms = fs::metadata(&root).expect("dir metadata").permissions();
    perms.set_mode(0o500);
    fs::set_permissions(&root, perms.clone()).expect("make dir read-only");

    let result = load_from_path(&path);

    // 先恢复目录权限，再断言/清理（失败时 yaml 也要能删掉临时目录）。
    perms.set_mode(0o700);
    fs::set_permissions(&root, perms).expect("restore dir perms");

    let config = result.expect("只读配置目录不能阻断启动");
    assert!(config.discovery.snapshot_uplink_enabled);
    // 清理失败时文件保持原样（下次启动再试）—— 不要求一定被摘掉。
    let text = fs::read_to_string(&path).expect("read config");
    assert!(text.contains("schema_version"));
}
#[test]
fn every_example_config_parses_with_the_current_schema() {
    // 示例配置也是契约的一部分：删字段时最容易漏掉它们（`examples/e2e-agentd.toml`
    // 就曾带着已删除的 `[attestation] enforced`）。这里按结构体解一遍，不加环境解析。
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples");
    let mut parsed = 0usize;
    for entry in fs::read_dir(&dir).expect("read examples dir") {
        let path = entry.expect("dir entry").path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("toml") {
            continue;
        }
        let text = fs::read_to_string(&path).expect("read example");
        toml::from_str::<crate::config::agent_config::AgentConfig>(&text)
            .unwrap_or_else(|err| panic!("{} 与当前配置契约不一致：{err}", path.display()));
        parsed += 1;
    }
    assert!(parsed > 0, "examples/ 下应该至少有一份 TOML 样例");
}

// ── 已废弃的行为开关：五个探针 + 两个子发现 + 签发强制 ──
//
// 存量配置里还带着这些行（网关早期初始模板挨个写出来，其中 container_enabled / source_resolve /
// kafka_discovery / enforced 还可能是 false）。结构体是 `deny_unknown_fields` 的 ——
// 不摘掉它们，升级后老机器会直接解析失败、起不来。所以加载时摘行并清理落盘；
// 清理失败（只读挂载）也不能阻断启动。

#[test]
fn obsolete_discovery_switches_are_removed_and_the_file_cleaned_up() {
    let root = temp_dir("obsolete-discovery-switches");
    let path = root.join("agentd.toml");
    fs::write(
        &path,
        r#"schema_version = "v1"

[discovery]
host_enabled = true
network_enabled = true
endpoint_enabled = true
process_enabled = false
container_enabled = false
source_resolve = false
kafka_discovery = false
snapshot_uplink_enabled = true
snapshot_uplink_interval_seconds = 300

[attestation]
enforced = false
"#,
    )
    .expect("write config");

    let config = load_from_path(&path).expect("load config");
    // 行为：探针恒开、验签恒强制，不再有字段可读；保留的旋钮仍在。
    assert!(config.discovery.snapshot_uplink_enabled);
    assert_eq!(config.discovery.snapshot_uplink_interval_seconds, 300);

    let cleaned = fs::read_to_string(&path).expect("read config");
    for key in [
        "host_enabled",
        "network_enabled",
        "endpoint_enabled",
        "process_enabled",
        "container_enabled",
        "source_resolve",
        "kafka_discovery",
        "enforced",
    ] {
        assert!(!cleaned.contains(key), "{key} 应被摘掉：{cleaned}");
    }
    // 保留的旋钮不动，段头也不删（它还是有效的配置段）。
    assert!(cleaned.contains("[discovery]"));
    assert!(cleaned.contains("snapshot_uplink_enabled = true"));
    assert!(cleaned.contains("snapshot_uplink_interval_seconds = 300"));

    // 幂等：再加载一次不应该再改文件。
    load_from_path(&path).expect("reload config");
    assert_eq!(fs::read_to_string(&path).expect("read config"), cleaned);
}

#[test]
fn a_commented_discovery_switch_is_left_alone() {
    // 注释里的示例不能动：那只是文档，不是配置。
    let root = temp_dir("commented-discovery-switch");
    let path = root.join("agentd.toml");
    let text = r#"schema_version = "v1"

[discovery]
# process_enabled = false
snapshot_uplink_interval_seconds = 300
"#;
    fs::write(&path, text).expect("write config");

    load_from_path(&path).expect("load config");
    assert_eq!(fs::read_to_string(&path).expect("read config"), text);
}

#[test]
fn a_malformed_discovery_switch_still_fails_loudly() {
    // 值不是布尔时不要静默吞掉：不像合法键那样被摘掉，而是像以前一样在解析阶段报错。
    let root = temp_dir("malformed-discovery-switch");
    let path = root.join("agentd.toml");
    let text = "schema_version = \"v1\"\n\n[discovery]\nprocess_enabled = \"maybe\"\n";
    fs::write(&path, text).expect("write config");

    let err = load_from_path(&path).expect_err("malformed flag must not be ignored");
    assert_eq!(err.reason(), &ConfigReason::ParseToml);
    // 行还在：没被当成合法键摘掉（否则会变成静默忽略一个残缺配置）。
    assert_eq!(fs::read_to_string(&path).expect("read config"), text);
}

#[test]
fn a_legacy_metrics_labels_section_still_loads_but_never_reaches_the_wire() {
    // `[metrics.labels]` 已废弃：**必须还能解析**（否则旧 toml 升上来就起不来）。
    // 但值不再生效 —— 运行时快照会被网关缓存整体替换。
    let root = temp_dir("legacy-metrics-labels");
    let config_path = root.join("agentd.toml");
    fs::write(
        &config_path,
        r#"
schema_version = "v1"

[metrics.labels]
app = "kafka"
env = "prod"
cluster = "kafka-prod"

[telemetry.logs]
spool_dir = "state/spool/logs"
output = { kind = "file" }
"#,
    )
    .expect("write config");

    let mut config = load_from_path(&config_path).expect("旧配置必须还能启动");
    // 解析保留（便于诊断「你配了但没生效」），且**不再校验**：值非法也照收。
    assert_eq!(config.metrics.labels.len(), 3);

    // 运行时用网关给的那份**整体替换**（不是合并）。
    let cached = crate::control::metrics_labels::CachedMetricsLabels {
        revision: 4,
        labels: [("env".to_string(), "dev".to_string())]
            .into_iter()
            .collect(),
        ..Default::default()
    };
    crate::control::metrics_labels::apply(&mut config, &cached);
    assert_eq!(
        config.metrics.labels,
        [("env".to_string(), "dev".to_string())]
            .into_iter()
            .collect(),
        "本机配置里的 app/cluster 不得残留到指标上"
    );
}

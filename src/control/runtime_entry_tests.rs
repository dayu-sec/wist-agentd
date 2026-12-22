use super::{
    Command, MetricsLabelsAction, enrollment_report_lines, init_config_message,
    initialize_runtime_state_async, parse_command, refresh_runtime_version, resolve_config_dir_arg,
    resolve_exec_bin_from, run_from_args, run_refresh_facts, sync_runtime_identity, usage_message,
};
use crate::config::agent_config::{
    AgentConfig, AgentSection, ControlPlaneSection, ExecutionSection, PathsSection,
};
use crate::enrollment::EnrollmentDecision;
use crate::state_store::agent_runtime;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use wist_contracts::agent_state::{AgentRuntimeState, RuntimeMode};

fn temp_dir(name: &str) -> PathBuf {
    let suffix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("duration")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("wist-agentd-lib-{name}-{suffix}"));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn block_on<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build tokio runtime")
        .block_on(future)
}

#[test]
fn resolve_exec_bin_uses_env_override_when_present() {
    let root = temp_dir("override");
    let current_exe = root.join("bin").join("wist-agentd");
    let override_path = root.join("custom").join("wist-exec");
    fs::create_dir_all(current_exe.parent().expect("current_exe parent"))
        .expect("create current_exe parent");
    fs::create_dir_all(override_path.parent().expect("override parent"))
        .expect("create override parent");
    fs::write(&override_path, b"#!/bin/sh\n").expect("write override");
    #[cfg(unix)]
    {
        let mut perms = fs::metadata(&override_path)
            .expect("override metadata")
            .permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&override_path, perms).expect("set override permissions");
    }

    let resolved = resolve_exec_bin_from(&current_exe, Some(Path::new(&override_path)), None)
        .expect("resolve");

    assert_eq!(resolved, override_path);
}

#[cfg(unix)]
#[test]
fn resolve_exec_bin_uses_path_when_sibling_is_missing() {
    let root = temp_dir("path-fallback");
    let current_exe = root.join("bin").join("wist-agentd");
    let path_dir = root.join("path-bin");
    let path_exec = path_dir.join("wist-exec");
    fs::create_dir_all(current_exe.parent().expect("current_exe parent"))
        .expect("create current_exe parent");
    fs::create_dir_all(&path_dir).expect("create path dir");
    fs::write(&path_exec, b"#!/bin/sh\n").expect("write path exec");
    let mut perms = fs::metadata(&path_exec)
        .expect("path exec metadata")
        .permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&path_exec, perms).expect("set path exec permissions");

    let path_env = std::ffi::OsString::from(path_dir.display().to_string());
    let resolved = resolve_exec_bin_from(&current_exe, None, Some(path_env.as_os_str()))
        .expect("resolve via path");

    assert_eq!(resolved, path_exec);
}

#[cfg(unix)]
#[test]
fn resolve_exec_bin_prefers_sibling_before_path() {
    let root = temp_dir("sibling-before-path");
    let current_exe = root.join("bin").join("wist-agentd");
    let sibling = root.join("bin").join("wist-exec");
    let path_dir = root.join("path-bin");
    let path_exec = path_dir.join("wist-exec");
    fs::create_dir_all(current_exe.parent().expect("current_exe parent"))
        .expect("create current_exe parent");
    fs::create_dir_all(&path_dir).expect("create path dir");
    fs::write(&sibling, b"#!/bin/sh\n").expect("write sibling");
    fs::write(&path_exec, b"#!/bin/sh\n").expect("write path exec");
    for path in [&sibling, &path_exec] {
        let mut perms = fs::metadata(path).expect("exec metadata").permissions();
        perms.set_mode(0o755);
        fs::set_permissions(path, perms).expect("set exec permissions");
    }

    let path_env = std::ffi::OsString::from(path_dir.display().to_string());
    let resolved = resolve_exec_bin_from(&current_exe, None, Some(path_env.as_os_str()))
        .expect("resolve sibling before path");

    assert_eq!(resolved, sibling);
}

#[test]
fn parse_command_defaults_to_run() {
    assert_eq!(
        parse_command(Vec::<&str>::new()).expect("parse"),
        super::ParsedArgs {
            command: super::Command::Run,
            config_dir: None,
        }
    );
}

#[test]
fn parse_command_accepts_help_variants() {
    assert_eq!(
        parse_command(["help"]).expect("parse"),
        super::ParsedArgs {
            command: super::Command::Help,
            config_dir: None,
        }
    );
    assert_eq!(
        parse_command(["--help"]).expect("parse"),
        super::ParsedArgs {
            command: super::Command::Help,
            config_dir: None,
        }
    );
    assert_eq!(
        parse_command(["-h"]).expect("parse"),
        super::ParsedArgs {
            command: super::Command::Help,
            config_dir: None,
        }
    );
}

#[test]
fn parse_command_accepts_init_config() {
    assert_eq!(
        parse_command(["init-config"]).expect("parse"),
        super::ParsedArgs {
            command: super::Command::InitConfig { stdout_only: false },
            config_dir: None,
        }
    );
}

#[test]
fn parse_command_accepts_init_config_stdout() {
    assert_eq!(
        parse_command(["init-config", "--stdout"]).expect("parse"),
        super::ParsedArgs {
            command: super::Command::InitConfig { stdout_only: true },
            config_dir: None,
        }
    );
}

#[test]
fn parse_command_accepts_global_config_dir() {
    assert_eq!(
        parse_command(["--config-dir", "conf", "init-config"]).expect("parse"),
        super::ParsedArgs {
            command: super::Command::InitConfig { stdout_only: false },
            config_dir: Some(PathBuf::from("conf")),
        }
    );
}

#[test]
fn parse_command_accepts_init_config_stdout_after_config_dir() {
    assert_eq!(
        parse_command(["init-config", "--config-dir", "conf", "--stdout"]).expect("parse"),
        super::ParsedArgs {
            command: super::Command::InitConfig { stdout_only: true },
            config_dir: Some(PathBuf::from("conf")),
        }
    );
}

#[test]
fn parse_command_rejects_unknown_command() {
    let err = parse_command(["bad-command"]).expect_err("unknown command");
    assert!(err.to_string().contains("unknown argument or command"));
    assert!(err.to_string().contains("--config-dir"));
}

#[test]
fn parse_command_suggests_the_closest_command_on_typo() {
    for (typed, expected) in [
        ("diagose", "diagnose"),
        ("servce", "service"),
        ("verison", "version"),
        ("initconfig", "init-config"),
    ] {
        let err = parse_command([typed]).expect_err("typo'd command");
        assert!(
            err.to_string()
                .contains(&format!("did you mean `{expected}`?")),
            "{typed}: {err}"
        );
    }
}

#[test]
fn parse_command_does_not_suggest_for_unrelated_gibberish() {
    let err = parse_command(["zzzzzzzz"]).expect_err("gibberish");
    assert!(!err.to_string().contains("did you mean"), "{err}");
}

#[test]
fn parse_command_rejects_missing_config_dir_value() {
    let err = parse_command(["--config-dir"]).expect_err("missing config dir");
    assert!(err.to_string().contains("missing value for --config-dir"));
}

#[test]
fn parse_command_rejects_config_dir_followed_by_option() {
    let err =
        parse_command(["init-config", "--config-dir", "--stdout"]).expect_err("invalid config dir");
    assert!(err.to_string().contains("missing value for --config-dir"));
}

#[test]
fn parse_command_rejects_stdout_without_init_config() {
    let err = parse_command(["--stdout"]).expect_err("stdout without init-config");
    assert!(
        err.to_string()
            .contains("--stdout is only supported with init-config")
    );
}

#[test]
fn run_from_args_init_config_creates_config_without_exec_bin() {
    let root = temp_dir("cli-init-config");

    run_from_args(root.clone(), ["init-config", "--config-dir", "wist-agentd"])
        .expect("init config command");

    assert!(root.join("wist-agentd").join("agentd.toml").exists());
}

#[test]
fn run_from_args_init_config_honors_custom_config_dir() {
    let root = temp_dir("cli-init-config-custom-dir");

    run_from_args(root.clone(), ["init-config", "--config-dir", "conf"])
        .expect("init config with custom dir");

    assert!(root.join("conf").join("agentd.toml").exists());
}

#[test]
fn run_doctor_exits_nonzero_when_config_is_missing() {
    let root = temp_dir("cli-doctor-missing-config");

    let code = run_from_args(
        root.clone(),
        ["diagnose", "--offline", "--config-dir", "absent"],
    )
    .expect("diagnose runs");

    // 配置都读不出来 ⇒ 必有 FAIL ⇒ 退出码非零（脚本/AI 的门禁就是看这个）。
    assert_eq!(code, 1, "missing config should be reported as a failure");
    let _ = fs::remove_dir_all(root);
}

#[test]
fn init_config_message_mentions_config_directory_when_created() {
    let path = Path::new("/tmp/project/wist-agentd/agentd.toml");

    let message = init_config_message(path, true, None);

    assert!(message.contains("initialized config directory"));
    assert!(message.contains("/tmp/project/wist-agentd"));
    assert!(message.contains("/tmp/project/wist-agentd/agentd.toml"));
    assert!(!message.contains("run/state/log/spool default to"));
}

#[cfg(unix)]
#[test]
fn init_config_message_explains_data_separation_for_system_config_dir() {
    let path = Path::new("/etc/wist-agentd/agentd.toml");

    let message = init_config_message(path, true, Some(Path::new("/var/lib/wist-agentd")));

    assert!(message.contains(
        "data (run/state/spool + collected output data/) defaults to /var/lib/wist-agentd"
    ));
    assert!(message.contains("logs to /var/log/wist-agentd"));
    assert!(message.contains("declare [paths] to override"));
}

#[test]
fn usage_message_lists_supported_commands() {
    let message = usage_message();

    assert!(message.contains("wist-agentd init-config [--stdout]"));
    assert!(message.contains("wist-agentd help"));
    assert!(message.contains("wist-agentd version"));
    assert!(message.contains("wist-agentd service <print|install|uninstall|status>"));
    assert!(message.contains("wist-agentd diagnose [--json] [--offline]"));
    assert!(message.contains("wist-agentd refresh-facts [--wait <secs> | --no-wait]"));
    assert!(message.contains("telemetry-health"));
    assert!(message.contains("Show this help message"));
    assert!(message.contains("--config-dir <path>"));
}

#[test]
fn parse_command_accepts_diagnose() {
    let expected = super::ParsedArgs {
        command: super::Command::Doctor {
            json: false,
            offline: false,
        },
        config_dir: None,
    };
    assert_eq!(parse_command(["diagnose"]).expect("parse"), expected);
}

#[test]
fn parse_command_rejects_the_old_doctor_spelling() {
    // `doctor` 已不再是命令名（只留 `diagnose`）。
    let err = parse_command(["doctor"]).expect_err("doctor is no longer accepted");
    assert!(err.to_string().contains("unknown argument or command"));
}

#[test]
fn parse_command_accepts_diagnose_with_flags() {
    assert_eq!(
        parse_command(["diagnose", "--json", "--offline"]).expect("parse"),
        super::ParsedArgs {
            command: super::Command::Doctor {
                json: true,
                offline: true,
            },
            config_dir: None,
        }
    );
}

#[test]
fn parse_command_accepts_diagnose_flags_in_any_order() {
    let expected = super::ParsedArgs {
        command: super::Command::Doctor {
            json: true,
            offline: true,
        },
        config_dir: Some(PathBuf::from("conf")),
    };
    assert_eq!(
        parse_command(["diagnose", "--json", "--offline", "--config-dir", "conf"]).expect("parse"),
        expected
    );
    assert_eq!(
        parse_command(["--config-dir", "conf", "diagnose", "--offline", "--json"]).expect("parse"),
        expected
    );
}

#[test]
fn parse_command_rejects_doctor_flags_without_doctor() {
    for flag in ["--json", "--offline"] {
        let err = parse_command([flag]).expect_err("flag without diagnose");
        assert!(
            err.to_string().contains("only supported with diagnose"),
            "{flag}: {err}"
        );
    }
}

#[test]
fn parse_command_rejects_doctor_combined_with_another_command() {
    let err = parse_command(["diagnose", "version"]).expect_err("diagnose + version");
    assert!(err.to_string().contains("cannot be combined"));
}

#[test]
fn parse_command_rejects_config_dir_followed_by_doctor_flag() {
    let err = parse_command(["--config-dir", "--json"]).expect_err("config dir followed by flag");
    assert!(err.to_string().contains("missing value for --config-dir"));
}

#[test]
fn parse_command_accepts_version_variants() {
    for arg in ["version", "--version", "-V"] {
        assert_eq!(
            parse_command([arg]).expect("parse"),
            super::ParsedArgs {
                command: super::Command::Version,
                config_dir: None,
            }
        );
    }
}

#[test]
fn parse_command_accepts_service_action() {
    let parsed = parse_command(["service", "print"]).expect("parse");
    assert_eq!(parsed.config_dir, None);
    assert_eq!(
        parsed.command,
        super::Command::Service(super::ServiceRequest {
            action: super::ServiceAction::Print,
            platform: None,
            bin: None,
            force: false,
            activate: true,
            enrollment_token: None,
        })
    );
}

#[test]
fn parse_command_accepts_service_install_flags() {
    let parsed = parse_command([
        "service",
        "install",
        "--bin",
        "/opt/wist/bin/wist-agentd",
        "--force",
        "--no-activate",
        "--config-dir",
        "/etc/wist-agentd",
    ])
    .expect("parse");

    assert_eq!(parsed.config_dir, Some(PathBuf::from("/etc/wist-agentd")));
    assert_eq!(
        parsed.command,
        super::Command::Service(super::ServiceRequest {
            action: super::ServiceAction::Install,
            platform: None,
            bin: Some(PathBuf::from("/opt/wist/bin/wist-agentd")),
            force: true,
            activate: false,
            enrollment_token: None,
        })
    );
}

#[test]
fn parse_command_rejects_invalid_service_arguments() {
    let err = parse_command(["service"]).expect_err("missing action");
    assert!(err.to_string().contains("missing service action"));

    let err = parse_command(["service", "restart"]).expect_err("unknown action");
    assert!(err.to_string().contains("unknown service action"));

    let err = parse_command(["service", "status", "--force"]).expect_err("flag misuse");
    assert!(
        err.to_string()
            .contains("--force is only supported with `service install`")
    );

    let err = parse_command(["service", "install", "--bin", "--force"]).expect_err("no value");
    assert!(err.to_string().contains("missing value for --bin"));
}

#[test]
fn parse_command_rejects_removed_scope_flags() {
    // 作用域旗标已彻底移除：`--user` 与 `--system` 现在都是未知参数。
    let err = parse_command(["service", "install", "--user"]).expect_err("removed --user");
    assert!(err.to_string().contains("unknown argument"), "{err}");

    let err = parse_command(["service", "status", "--system"]).expect_err("removed --system");
    assert!(err.to_string().contains("unknown argument"), "{err}");
}

#[test]
fn parse_command_accepts_service_flags_after_config_dir() {
    // 真正的调用顺序（脚本/文档里）：子命令参数跟在 --config-dir 后面也必须能解析。
    let parsed = parse_command([
        "service",
        "install",
        "--bin",
        "/usr/local/bin/wist-agentd",
        "--config-dir",
        "/etc/wist-agentd",
        "--force",
        "--enrollment-token",
        "tok-7",
    ])
    .expect("parse");

    assert_eq!(parsed.config_dir, Some(PathBuf::from("/etc/wist-agentd")));
    assert_eq!(
        parsed.command,
        super::Command::Service(super::ServiceRequest {
            action: super::ServiceAction::Install,
            platform: None,
            bin: Some(PathBuf::from("/usr/local/bin/wist-agentd")),
            force: true,
            activate: true,
            enrollment_token: Some("tok-7".to_string()),
        })
    );
}

#[test]
fn parse_command_accepts_enroll_flags_after_config_dir() {
    let parsed =
        parse_command(["enroll", "--config-dir", "conf", "--token", "tok-1"]).expect("parse");
    assert_eq!(parsed.config_dir, Some(PathBuf::from("conf")));
    assert_eq!(
        parsed.command,
        super::Command::Enroll(super::EnrollRequest {
            token: Some("tok-1".to_string()),
            token_stdin: false,
            force: false,
        })
    );
}

#[test]
fn parse_command_rejects_conflicting_config_dir_values() {
    let err = parse_command(["service", "print", "--config-dir", "a", "--config-dir", "b"])
        .expect_err("conflicting config dir");

    assert!(
        err.to_string().contains("conflicting --config-dir"),
        "{err}"
    );
}

#[test]
fn parse_command_accepts_cross_platform_render_target() {
    let parsed = parse_command(["service", "print", "--for", "launchd"]).expect("parse");
    assert_eq!(
        parsed.command,
        super::Command::Service(super::ServiceRequest {
            action: super::ServiceAction::Print,
            platform: Some(super::ServicePlatform::Launchd),
            bin: None,
            force: false,
            activate: true,
            enrollment_token: None,
        })
    );

    // upstart（CentOS 6 / RHEL 6）与它的别名 `init` 都必须能渲染。
    for alias in ["upstart", "init"] {
        match parse_command(["service", "print", "--for", alias])
            .expect("parse")
            .command
        {
            super::Command::Service(request) => {
                assert_eq!(
                    request.platform,
                    Some(super::ServicePlatform::Upstart),
                    "{alias}"
                );
            }
            other => panic!("{alias}: unexpected command {other:?}"),
        }
    }

    let err = parse_command(["service", "status", "--for", "systemd"]).expect_err("flag misuse");
    assert!(
        err.to_string()
            .contains("--for is only supported with `service print`")
    );

    let err = parse_command(["service", "print", "--for", "windows"]).expect_err("bad target");
    assert!(err.to_string().contains("unknown platform for --for"));
    // 报错里要把新平台列出来，否则运维不知道有 upstart 这个选项。
    assert!(err.to_string().contains("upstart"), "{err}");
}

#[test]
fn parse_command_accepts_enroll_with_token_forms() {
    let parsed = parse_command(["enroll", "--token", "tok-1"]).expect("parse");
    assert_eq!(
        parsed.command,
        super::Command::Enroll(super::EnrollRequest {
            token: Some("tok-1".to_string()),
            token_stdin: false,
            force: false,
        })
    );

    let parsed = parse_command([
        "enroll",
        "--token-stdin",
        "--config-dir",
        "/etc/wist-agentd",
    ])
    .expect("parse");
    assert_eq!(parsed.config_dir, Some(PathBuf::from("/etc/wist-agentd")));
    assert_eq!(
        parsed.command,
        super::Command::Enroll(super::EnrollRequest {
            token: None,
            token_stdin: true,
            force: false,
        })
    );

    // 不给 token = 用配置/环境变量里的（等价于守护进程启动时的注册）。
    assert_eq!(
        parse_command(["enroll"]).expect("parse"),
        super::ParsedArgs {
            command: super::Command::Enroll(super::EnrollRequest {
                token: None,
                token_stdin: false,
                force: false,
            }),
            config_dir: None,
        }
    );
}

#[test]
fn parse_command_accepts_enroll_force() {
    let parsed = parse_command(["enroll", "--force", "--token", "tok-1"]).expect("parse");
    assert_eq!(
        parsed.command,
        super::Command::Enroll(super::EnrollRequest {
            token: Some("tok-1".to_string()),
            token_stdin: false,
            force: true,
        })
    );
}

#[test]
fn parse_command_rejects_bad_enroll_arguments() {
    let err = parse_command(["enroll", "--token"]).expect_err("missing token value");
    assert!(err.to_string().contains("missing value for --token"));

    let err = parse_command(["enroll", "--token", "a", "--token-stdin"]).expect_err("both forms");
    assert!(err.to_string().contains("mutually exclusive"));

    let err = parse_command(["enroll", "--token", "   "]).expect_err("blank token");
    assert!(err.to_string().contains("non-empty UTF-8"));
}

#[test]
fn parse_command_accepts_service_install_enrollment_token() {
    let parsed = parse_command([
        "service",
        "install",
        "--enrollment-token",
        "tok-9",
        "--no-activate",
    ])
    .expect("parse");

    assert_eq!(
        parsed.command,
        super::Command::Service(super::ServiceRequest {
            action: super::ServiceAction::Install,
            platform: None,
            bin: None,
            force: false,
            activate: false,
            enrollment_token: Some("tok-9".to_string()),
        })
    );

    let err = parse_command(["service", "status", "--enrollment-token", "tok-9"])
        .expect_err("flag misuse");
    assert!(
        err.to_string()
            .contains("--enrollment-token is only supported with `service install`")
    );
}

#[test]
fn run_service_install_does_not_write_a_definition_when_enrollment_fails() {
    let root = temp_dir("cli-install-enroll-fail");
    // 配置目录里没有 agentd.toml → 注册失败 → 不应留下服务定义。
    let spec =
        crate::service::ServiceSpec::new(root.join("bin/wist-agentd"), root.join("missing-conf"));
    let layout = crate::service::ServiceLayout::for_paths(
        crate::service::ServicePlatform::Systemd,
        root.join("wist-agentd.service"),
        None,
    );
    let request = super::ServiceRequest {
        action: super::ServiceAction::Install,
        platform: None,
        bin: Some(spec.bin.clone()),
        force: false,
        activate: false,
        enrollment_token: Some("tok-x".to_string()),
    };

    let result = block_on(super::run_service_install(&layout, &spec, &request));

    assert!(result.is_err(), "enrollment failure must abort the install");
    assert!(!layout.definition_path.exists());
}

#[test]
fn parse_command_rejects_token_flags_outside_enroll() {
    let err = parse_command(["init-config", "--token", "tok"]).expect_err("unknown argument");
    assert!(err.to_string().contains("unknown argument or command"));

    let err = parse_command(["service", "print", "--token", "tok"]).expect_err("unknown argument");
    assert!(err.to_string().contains("unknown argument or command"));

    let err =
        parse_command(["service", "install", "--enrollment-token", "  "]).expect_err("blank token");
    assert!(err.to_string().contains("non-empty UTF-8"));
}

#[cfg(unix)]
#[test]
fn run_service_print_renders_without_side_effects() {
    let root = temp_dir("cli-service-print");
    let config_dir = root.join("etc/wist-agentd");
    let definition = crate::service::ServiceLayout::resolve(
        crate::service::ServicePlatform::current().expect("linux or macos"),
    )
    .expect("layout")
    .definition_path;

    let result = block_on(super::run_service(
        root.clone(),
        Some(&config_dir),
        super::ServiceRequest {
            action: super::ServiceAction::Print,
            platform: None,
            bin: Some(PathBuf::from("/usr/local/bin/wist-agentd")),
            force: false,
            activate: false,
            enrollment_token: None,
        },
    ));

    assert!(result.is_ok());
    // print 只输出定义，既不改动真实定义文件，也不创建配置目录。
    assert!(definition.is_absolute());
    assert!(!config_dir.exists());
}

#[test]
fn init_config_message_mentions_existing_config_file_and_directory() {
    let path = Path::new("/tmp/project/wist-agentd/agentd.toml");

    let message = init_config_message(path, false, None);

    assert!(message.contains("config file already exists"));
    assert!(message.contains("/tmp/project/wist-agentd"));
    assert!(message.contains("/tmp/project/wist-agentd/agentd.toml"));
}

#[test]
fn run_from_args_init_config_stdout_does_not_create_config_file() {
    let root = temp_dir("cli-init-config-stdout");

    run_from_args(root.clone(), ["init-config", "--stdout"]).expect("init config stdout");

    assert!(!root.join("wist-agentd").join("agentd.toml").exists());
}

#[test]
fn default_config_root_is_the_system_dir() {
    assert_eq!(
        super::default_config_root(),
        PathBuf::from(crate::config_runtime::SYSTEM_CONFIG_DIR)
    );
}

#[test]
fn resolve_config_dir_arg_uses_relative_override_from_root() {
    let root = temp_dir("requested-config-root-relative");

    assert_eq!(
        resolve_config_dir_arg(&root, Path::new("conf")),
        root.join("conf")
    );
}

#[test]
fn resolve_config_dir_arg_preserves_absolute_override() {
    let root = temp_dir("requested-config-root-absolute");
    let absolute = root.join("external-conf");

    assert_eq!(resolve_config_dir_arg(&root, &absolute), absolute);
}

#[test]
fn resolve_exec_bin_rejects_missing_candidate() {
    let root = temp_dir("missing");
    let current_exe = root.join("bin").join("wist-agentd");
    fs::create_dir_all(current_exe.parent().expect("current_exe parent"))
        .expect("create current_exe parent");

    let err =
        resolve_exec_bin_from(&current_exe, None, None).expect_err("missing exec should fail");
    assert!(err.to_string().contains("wist-exec was not found"));
}

#[cfg(unix)]
#[test]
fn resolve_exec_bin_rejects_non_executable_file() {
    let root = temp_dir("not-executable");
    let current_exe = root.join("bin").join("wist-agentd");
    let candidate = root.join("bin").join("wist-exec");
    fs::create_dir_all(current_exe.parent().expect("current_exe parent"))
        .expect("create current_exe parent");
    fs::write(&candidate, b"#!/bin/sh\n").expect("write candidate");
    let mut perms = fs::metadata(&candidate)
        .expect("candidate metadata")
        .permissions();
    perms.set_mode(0o644);
    fs::set_permissions(&candidate, perms).expect("set candidate permissions");

    let err = resolve_exec_bin_from(&current_exe, None, None)
        .expect_err("non executable candidate should fail");

    assert!(err.to_string().contains("not executable"));
}

#[test]
fn sync_runtime_identity_prefers_config_identity_when_present() {
    let mut runtime = AgentRuntimeState::new(
        "local-agent".to_string(),
        "local-instance".to_string(),
        "0.1.0".to_string(),
        RuntimeMode::Normal,
        "2026-04-12T10:00:00Z".to_string(),
    );
    let config = AgentConfig::new(
        AgentSection {
            agent_id: Some("agent-from-config".to_string()),
            environment_id: Some("prod".to_string()),
            instance_name: Some("instance-from-config".to_string()),
        },
        ControlPlaneSection {
            enabled: false,
            endpoint: None,
            enrollment_token: None,
            credential_request: None,
            credential_id: None,
            credential_expires_at: None,
            tls_mode: None,
            trust_bundle: None,
            auth_mode: None,
        },
        PathsSection {
            root_dir: ".".to_string(),
            run_dir: "run".to_string(),
            state_dir: "state".to_string(),
            log_dir: "log".to_string(),
        },
        ExecutionSection {
            max_running_actions: 1,
            cancel_grace_ms: 5_000,
            default_stdout_limit_bytes: 1,
            default_stderr_limit_bytes: 1,
        },
    );

    sync_runtime_identity(&mut runtime, &config).expect("sync identity");

    assert_eq!(runtime.agent_id, "agent-from-config");
    assert_eq!(runtime.instance_id, "instance-from-config");
}

#[test]
fn sync_runtime_identity_rejects_config_agent_id_conflicting_with_enrolled_identity() {
    let mut runtime = AgentRuntimeState::new(
        "agent-a".to_string(),
        "instance-a".to_string(),
        "0.1.0".to_string(),
        RuntimeMode::Normal,
        "2026-04-12T10:00:00Z".to_string(),
    );
    let config = AgentConfig::new(
        AgentSection {
            agent_id: Some("agent-b".to_string()),
            environment_id: None,
            instance_name: Some("instance-from-config".to_string()),
        },
        ControlPlaneSection {
            enabled: false,
            endpoint: None,
            enrollment_token: None,
            credential_request: None,
            credential_id: None,
            credential_expires_at: None,
            tls_mode: None,
            trust_bundle: None,
            auth_mode: None,
        },
        PathsSection {
            root_dir: ".".to_string(),
            run_dir: "run".to_string(),
            state_dir: "state".to_string(),
            log_dir: "log".to_string(),
        },
        ExecutionSection {
            max_running_actions: 1,
            cancel_grace_ms: 5_000,
            default_stdout_limit_bytes: 1,
            default_stderr_limit_bytes: 1,
        },
    );

    let err = sync_runtime_identity(&mut runtime, &config).expect_err("conflict rejected");

    assert!(err.to_string().contains("conflicts"));
    assert_eq!(runtime.agent_id, "agent-a");
}

// ---- 启动时把运行态版本刷成当前二进制版本 ----

// ---- 启动时把运行态版本刷成当前二进制版本 ----

#[test]
fn refresh_runtime_version_reports_the_running_binary_and_keeps_credentials() {
    // 陈旧值与「比当前还新」的值都要被刷成当前版本：写的是「现在在跑哪一版」，不是取最大。
    for persisted in ["0.0.1-stale", "9.9.9-newer"] {
        let mut state = AgentRuntimeState::new(
            "agent-a".to_string(),
            "instance-a".to_string(),
            persisted.to_string(),
            RuntimeMode::Normal,
            "2026-09-21T00:00:00Z".to_string(),
        );
        state.credential_id = Some("cred-1".to_string());

        refresh_runtime_version(&mut state);

        assert_eq!(state.version, env!("CARGO_PKG_VERSION"));
        // 刷新版本不该动身份与凭据（注册结果就存在这份状态里）。
        assert_eq!(state.agent_id, "agent-a");
        assert_eq!(state.instance_id, "instance-a");
        assert_eq!(state.credential_id.as_deref(), Some("cred-1"));
    }
}

#[test]
fn initialize_runtime_state_refreshes_the_running_version() {
    let root = temp_dir("refresh-version");
    let state_dir = root.join("state");
    fs::create_dir_all(&state_dir).expect("create state dir");
    // 预置一份「首次注册时写下的」运行态：启动时应把它刷成当前二进制版本。不刷新的话，
    // 升级器的就绪判据会永远读到旧版本，导致合法升级被回滚。
    let runtime_path = agent_runtime::path_for(&state_dir);
    let stale = AgentRuntimeState::new(
        "agent-a".to_string(),
        "instance-a".to_string(),
        "0.0.1-stale".to_string(),
        RuntimeMode::Normal,
        "2026-09-21T00:00:00Z".to_string(),
    );
    agent_runtime::store(&runtime_path, &stale).expect("store stale state");

    let config = AgentConfig::new(
        AgentSection {
            agent_id: None,
            environment_id: None,
            instance_name: None,
        },
        ControlPlaneSection {
            enabled: false,
            endpoint: None,
            enrollment_token: None,
            credential_request: None,
            credential_id: None,
            credential_expires_at: None,
            tls_mode: None,
            trust_bundle: None,
            auth_mode: None,
        },
        PathsSection {
            root_dir: ".".to_string(),
            run_dir: "run".to_string(),
            state_dir: "state".to_string(),
            log_dir: "log".to_string(),
        },
        ExecutionSection {
            max_running_actions: 1,
            cancel_grace_ms: 5_000,
            default_stdout_limit_bytes: 1,
            default_stderr_limit_bytes: 1,
        },
    );

    block_on(initialize_runtime_state_async(&state_dir, &config))
        .expect("initialize runtime state");

    let refreshed = agent_runtime::load_or_default(&runtime_path).expect("load runtime state");
    assert_eq!(refreshed.version, env!("CARGO_PKG_VERSION"));
    // 刷新版本不该动已注册的身份。
    assert_eq!(refreshed.agent_id, "agent-a");
    assert_eq!(refreshed.instance_id, "instance-a");
}

// ---- 注册结果报告：`agent_id=` 只在本安装真已注册时出现 ----

fn write_agent_config(root: &Path, agent_id: Option<&str>) {
    let mut text = String::from("schema_version = \"v1\"\n");
    if let Some(agent_id) = agent_id {
        text.push_str(&format!("\n[agent]\nagent_id = \"{agent_id}\"\n"));
    }
    fs::write(root.join("agentd.toml"), text).expect("write config");
}

fn write_state_identity(root: &Path, agent_id: &str) {
    let state = AgentRuntimeState::new(
        agent_id.to_string(),
        "instance-a".to_string(),
        "0.1.0".to_string(),
        RuntimeMode::Normal,
        "2026-09-21T00:00:00Z".to_string(),
    );
    agent_runtime::store(&agent_runtime::path_for(&root.join("state")), &state)
        .expect("store runtime state");
}

fn report_agent_id_line(root: &Path) -> Option<String> {
    enrollment_report_lines(root, EnrollmentDecision::Enrolled)
        .into_iter()
        .find_map(|line| line.strip_prefix("agent_id=").map(str::to_string))
}

#[test]
fn enrollment_report_uses_config_identity() {
    let root = temp_dir("report-config-identity");
    write_agent_config(&root, Some("agent-from-config"));

    let lines = enrollment_report_lines(&root, EnrollmentDecision::Enrolled);

    assert_eq!(lines[0], "enrolled");
    assert_eq!(lines[1], "agent_id=agent-from-config");
    assert!(
        lines
            .iter()
            .any(|line| line.starts_with("credential_file="))
    );
    assert_eq!(lines.last().expect("last line"), "token_persisted=false");
    let _ = fs::remove_dir_all(root);
}

#[test]
fn enrollment_report_uses_state_identity() {
    let root = temp_dir("report-state-identity");
    write_agent_config(&root, None);
    write_state_identity(&root, "agent-from-state");

    assert_eq!(
        report_agent_id_line(&root).as_deref(),
        Some("agent-from-state")
    );
    let _ = fs::remove_dir_all(root);
}

#[test]
fn enrollment_report_omits_agent_id_before_enrollment() {
    let root = temp_dir("report-unregistered");
    write_agent_config(&root, None);

    let lines = enrollment_report_lines(&root, EnrollmentDecision::Enrolled);

    // 没身份就不打这行：`agent_id=-` 会被读成“没注册上”。
    assert!(report_agent_id_line(&root).is_none());
    // 这种“还没注册”是正常状态，不该报 warning。
    assert!(!lines.iter().any(|line| line.starts_with("warning:")));
    // 但凭据落点与 token 不落盘仍要说清楚。
    let credential = lines
        .iter()
        .find(|line| line.starts_with("credential_file="))
        .expect("credential line");
    assert!(credential.contains("agent_runtime.json"));
    let _ = fs::remove_dir_all(root);
}

#[test]
fn enrollment_report_ignores_placeholder_config_identity() {
    let root = temp_dir("report-placeholder-config");
    // `local-agent` 是 agentd 自己生成的占位身份，不算“已注册”。
    write_agent_config(&root, Some("local-agent"));
    assert!(report_agent_id_line(&root).is_none());

    // 同目录下已有 state 身份时，应报 state 里那个，而不是配置里的占位值。
    write_state_identity(&root, "agent-from-state");
    assert_eq!(
        report_agent_id_line(&root).as_deref(),
        Some("agent-from-state")
    );
    let _ = fs::remove_dir_all(root);
}

#[test]
fn enrollment_report_trims_config_identity() {
    let root = temp_dir("report-trim-config");
    write_agent_config(&root, Some("  agent-padded  "));

    assert_eq!(report_agent_id_line(&root).as_deref(), Some("agent-padded"));
    let _ = fs::remove_dir_all(root);
}

#[test]
fn enrollment_report_warns_when_state_identity_unreadable() {
    let root = temp_dir("report-corrupt-state");
    write_agent_config(&root, None);
    let state_dir = root.join("state");
    fs::create_dir_all(&state_dir).expect("create state dir");
    fs::write(agent_runtime::path_for(&state_dir), b"{ not json").expect("write corrupt state");

    let lines = enrollment_report_lines(&root, EnrollmentDecision::Enrolled);

    // 行序：label → warning → credential_file → token_persisted。
    assert_eq!(lines[0], "enrolled");
    assert!(lines[1].starts_with("warning: "), "{lines:?}");
    assert_eq!(lines.last().expect("last line"), "token_persisted=false");
    // 坏文件不能让安装收尾报告崩掉，也不该报一个读不出来的身份。
    assert!(report_agent_id_line(&root).is_none());
    // 但也不能静默：这份文件是 daemon 启动的必需品，读不出来就是起不来。
    let warning = lines
        .iter()
        .find(|line| line.starts_with("warning: "))
        .expect("warning line");
    assert!(warning.contains("agent_runtime.json"), "{warning}");
    assert!(warning.contains("will not start"), "{warning}");
    let _ = fs::remove_dir_all(root);
}

#[test]
fn enrollment_report_stays_quiet_for_placeholder_state_identity() {
    let root = temp_dir("report-placeholder-state");
    write_agent_config(&root, None);
    // 占位身份是“还没注册”的正常形态，不是要提示的故障。
    write_state_identity(&root, "local-agent");

    let lines = enrollment_report_lines(&root, EnrollmentDecision::Enrolled);

    assert!(report_agent_id_line(&root).is_none());
    assert!(!lines.iter().any(|line| line.starts_with("warning:")));
    let _ = fs::remove_dir_all(root);
}

#[test]
fn enrollment_report_without_config_reports_outcome_only() {
    let root = temp_dir("report-no-config");

    let lines = enrollment_report_lines(&root, EnrollmentDecision::ExistingStateIdentity);

    assert_eq!(
        lines,
        vec![
            "already enrolled (state identity, no request sent)".to_string(),
            "token_persisted=false".to_string(),
        ]
    );
    let _ = fs::remove_dir_all(root);
}

#[test]
fn parse_command_accepts_refresh_facts() {
    assert_eq!(
        parse_command(["refresh-facts"]).expect("parse"),
        super::ParsedArgs {
            command: super::Command::RefreshFacts {
                wait_secs: super::REFRESH_FACTS_DEFAULT_WAIT_SECS,
            },
            config_dir: None,
        }
    );
}

#[test]
fn parse_command_accepts_refresh_facts_wait_flags_in_any_order() {
    let expected = super::ParsedArgs {
        command: super::Command::RefreshFacts { wait_secs: 5 },
        config_dir: Some(PathBuf::from("conf")),
    };
    assert_eq!(
        parse_command(["refresh-facts", "--wait", "5", "--config-dir", "conf"]).expect("parse"),
        expected
    );
    assert_eq!(
        parse_command(["--config-dir", "conf", "refresh-facts", "--wait", "5"]).expect("parse"),
        expected
    );

    assert_eq!(
        parse_command(["refresh-facts", "--no-wait"]).expect("parse"),
        super::ParsedArgs {
            command: super::Command::RefreshFacts { wait_secs: 0 },
            config_dir: None,
        }
    );
}

#[test]
fn parse_command_clamps_refresh_facts_wait() {
    let parsed = parse_command(["refresh-facts", "--wait", "9999"]).expect("parse");
    assert_eq!(
        parsed.command,
        super::Command::RefreshFacts {
            wait_secs: super::REFRESH_FACTS_MAX_WAIT_SECS,
        }
    );
}

#[test]
fn parse_command_rejects_invalid_refresh_facts_arguments() {
    let err = parse_command(["refresh-facts", "--wait", "soon"]).expect_err("not a number");
    assert!(err.to_string().contains("non-negative integer"), "{err}");

    let err = parse_command(["refresh-facts", "--wait"]).expect_err("missing value");
    assert!(
        err.to_string().contains("missing value for --wait"),
        "{err}"
    );

    for flag in ["--wait", "--no-wait"] {
        let err = parse_command([flag]).expect_err("flag without refresh-facts");
        assert!(
            err.to_string().contains("only supported with refresh"),
            "{flag}: {err}"
        );
    }
}

#[test]
fn parse_command_accepts_investigate_with_its_defaults() {
    let parsed = parse_command(["investigate"]).expect("parse");
    assert_eq!(
        parsed.command,
        super::Command::Investigate {
            request: crate::investigate::InvestigateRequest::default(),
            json: false,
        }
    );
    assert_eq!(parsed.config_dir, None);

    // 显式写出题目与默认题目等价。
    assert_eq!(
        parse_command(["investigate", "disk"]).expect("parse"),
        parsed
    );
}

#[test]
fn parse_command_accepts_investigate_options_in_any_order() {
    let expected = super::ParsedArgs {
        command: super::Command::Investigate {
            request: crate::investigate::InvestigateRequest {
                topic: crate::investigate::TOPIC_DISK.to_string(),
                path: Some(PathBuf::from("/var")),
                top: 5,
                min_size: 8 * 1024 * 1024,
                depth: 4,
                max_seconds: 2,
                ..crate::investigate::InvestigateRequest::default()
            },
            json: true,
        },
        config_dir: Some(PathBuf::from("conf")),
    };
    assert_eq!(
        parse_command([
            "investigate",
            "disk",
            "--path",
            "/var",
            "--top",
            "5",
            "--min-size",
            "8MiB",
            "--depth",
            "4",
            "--max-seconds",
            "2",
            "--json",
            "--config-dir",
            "conf",
        ])
        .expect("parse"),
        expected
    );
    assert_eq!(
        parse_command([
            "--config-dir",
            "conf",
            "investigate",
            "disk",
            "--json",
            "--max-seconds",
            "2",
            "--depth",
            "4",
            "--min-size",
            "8MiB",
            "--top",
            "5",
            "--path",
            "/var",
        ])
        .expect("parse"),
        expected
    );
}

#[test]
fn parse_command_clamps_investigate_ranges() {
    let parsed = parse_command([
        "investigate",
        "--top",
        "9999",
        "--depth",
        "0",
        "--max-seconds",
        "9999",
    ])
    .expect("parse");
    let super::Command::Investigate { request, .. } = parsed.command else {
        panic!("expected investigate");
    };
    assert_eq!(request.top, crate::investigate::MAX_TOP);
    assert_eq!(request.depth, 1);
    assert_eq!(request.max_seconds, crate::investigate::MAX_SCAN_SECONDS);
}

#[test]
fn parse_command_accepts_logins_options_and_rejects_bad_source() {
    let parsed = parse_command([
        "investigate",
        "logins",
        "--since",
        "1800000000",
        "--limit",
        "9999",
        "--source",
        "10.0.0.0/24",
    ])
    .expect("parse");
    let super::Command::Investigate { request, .. } = parsed.command else {
        panic!("expected investigate");
    };
    assert_eq!(request.topic, crate::investigate::TOPIC_LOGINS);
    assert_eq!(request.since, Some(1_800_000_000));
    assert_eq!(request.limit, crate::investigate::MAX_LIMIT);
    assert_eq!(request.source.as_deref(), Some("10.0.0.0/24"));

    let err =
        parse_command(["investigate", "logins", "--source", "not-an-ip"]).expect_err("bad source");
    assert!(err.to_string().contains("--source"), "{err}");
}

#[test]
fn parse_command_rejects_invalid_investigate_arguments() {
    let err = parse_command(["investigate", "memory"]).expect_err("unknown topic");
    assert!(
        err.to_string().contains("unknown investigation topic"),
        "{err}"
    );
    assert!(err.to_string().contains("disk"), "{err}");

    let err = parse_command(["investigate", "--top", "many"]).expect_err("not a number");
    assert!(err.to_string().contains("--top"), "{err}");

    let err = parse_command(["investigate", "--min-size", "12x"]).expect_err("bad unit");
    assert!(err.to_string().contains("--min-size"), "{err}");

    let err = parse_command(["investigate", "--path", "relative"]).expect_err("relative path");
    assert!(err.to_string().contains("absolute"), "{err}");

    let err = parse_command(["investigate", "--path"]).expect_err("missing value");
    assert!(
        err.to_string().contains("missing value for --path"),
        "{err}"
    );

    // 选项不能脱离 investigate 使用（与 --wait / --no-wait 同一道门）。
    for flag in [
        "--path",
        "--top",
        "--min-size",
        "--depth",
        "--max-seconds",
        "--since",
        "--limit",
        "--source",
    ] {
        let err = parse_command([flag, "1"]).expect_err("flag without investigate");
        assert!(
            err.to_string().contains("only supported with investigate"),
            "{flag}: {err}"
        );
    }
}

#[cfg(target_os = "windows")]
#[test]
fn parse_command_accepts_windows_absolute_investigate_path() {
    let command = parse_command(["investigate", "disk", "--path", r"C:\Windows\Temp"])
        .expect("windows absolute path");
    match command.command {
        super::Command::Investigate { request, .. } => {
            assert_eq!(request.path, Some(PathBuf::from(r"C:\Windows\Temp")));
        }
        other => panic!("unexpected command: {other:?}"),
    }
}

#[cfg(unix)]
#[test]
fn refresh_facts_queues_a_request_under_the_configured_state_dir() {
    let root = temp_dir("refresh-facts-queue");
    let state = root.join("state");
    fs::write(
        root.join("agentd.toml"),
        format!(
            "schema_version = \"v1\"\n\n[paths]\nroot_dir = \"{}\"\nrun_dir = \"{}\"\nstate_dir = \"{}\"\nlog_dir = \"{}\"\n",
            root.display(),
            root.join("run").display(),
            state.display(),
            root.join("log").display()
        ),
    )
    .expect("write config");

    let code = block_on(run_refresh_facts(root.clone(), Some(&root), 0)).expect("queue request");
    assert_eq!(code, 0);

    let command = block_on(crate::state_store::commands::read_request_async(&state))
        .expect("read")
        .expect("command queued");
    assert!(command.command_id.starts_with("local_refresh_"));
    assert_eq!(command.kind, wist_api::status::command_kind::REFRESH_FACTS);
    assert!(command.requested_at_ms > 0);
    let _ = fs::remove_dir_all(root);
}

#[test]
fn refresh_facts_does_not_create_a_config() {
    let root = temp_dir("refresh-facts-no-config");

    let err = block_on(run_refresh_facts(root.clone(), Some(&root), 0))
        .expect_err("must not silently init a config");
    let detail = err.display_chain().to_string();
    assert!(detail.contains("no agentd config"), "{detail}");
    assert!(
        !root.join("agentd.toml").exists(),
        "a read-ish command must not create the config it needs"
    );
    let _ = fs::remove_dir_all(root);
}

#[test]
fn enrollment_report_labels_each_decision() {
    let root = temp_dir("report-labels");
    write_agent_config(&root, None);

    let label = |decision| enrollment_report_lines(&root, decision)[0].clone();
    assert_eq!(label(EnrollmentDecision::Enrolled), "enrolled");
    assert_eq!(
        label(EnrollmentDecision::ExistingStateIdentity),
        "already enrolled (state identity, no request sent)"
    );
    assert_eq!(
        label(EnrollmentDecision::ExistingConfigIdentity),
        "already enrolled (config identity, no request sent)"
    );
    assert_eq!(label(EnrollmentDecision::Disabled), "enrollment disabled");
    let _ = fs::remove_dir_all(root);
}

// ── `refresh`（手工刷新来源）与 `metrics-labels` ─────────────────────────────

#[test]
fn refresh_all_covers_the_repeatable_sources_only() {
    let parsed = parse_command(["refresh", "--all"]).expect("parse");
    let Command::Refresh { what, .. } = parsed.command else {
        panic!("expected refresh");
    };
    assert_eq!(
        what,
        vec![
            "facts".to_string(),
            "policies".to_string(),
            "work".to_string(),
            "metrics-labels".to_string(),
        ],
        "--all 不能带上 uplink / credentials：前者决定发不发，后者是排障动作"
    );
}

#[test]
fn refresh_only_parses_a_comma_separated_list_and_dedupes() {
    let parsed = parse_command(["refresh", "--only", "work, metrics-labels,work"]).expect("parse");
    let Command::Refresh { what, .. } = parsed.command else {
        panic!("expected refresh");
    };
    assert_eq!(what, vec!["work".to_string(), "metrics-labels".to_string()]);
}

#[test]
fn refresh_only_accepts_uplink_when_it_is_explicitly_named() {
    // `uplink` 不在 `--all` 里，但**允许**被点名 —— 这是它与“永不刷新”的区别。
    let parsed = parse_command(["refresh", "--only", "uplink"]).expect("parse");
    let Command::Refresh { what, .. } = parsed.command else {
        panic!("expected refresh");
    };
    assert_eq!(what, vec!["uplink".to_string()]);
}

#[test]
fn refresh_rejects_an_unknown_source_and_an_empty_scope() {
    let err = parse_command(["refresh", "--only", "everything"]).expect_err("unknown source");
    assert!(err.to_string().contains("unknown refresh source"), "{err}");

    // 不给范围就报错，而不是默认全刷。
    let err = parse_command(["refresh"]).expect_err("scope is mandatory");
    assert!(err.to_string().contains("--all or --only"), "{err}");

    // 空列表同样不成立。
    let err = parse_command(["refresh", "--only", " , "]).expect_err("empty list");
    assert!(err.to_string().contains("comma-separated"), "{err}");
}

#[test]
fn metrics_labels_subcommands_parse_and_misparses_are_explained() {
    for (text, expected) in [
        ("show", MetricsLabelsAction::Show),
        ("refresh", MetricsLabelsAction::Refresh),
        ("clear-cache", MetricsLabelsAction::ClearCache),
    ] {
        let parsed = parse_command(["metrics-labels", text]).expect("parse");
        assert_eq!(parsed.command, Command::MetricsLabels { action: expected });
    }

    let err = parse_command(["metrics-labels"]).expect_err("missing action");
    assert!(err.to_string().contains("needs an action"), "{err}");

    let err = parse_command(["metrics-labels", "delete"]).expect_err("unknown action");
    assert!(
        err.to_string().contains("unknown metrics-labels action"),
        "{err}"
    );
}

#[test]
fn probe_parses_domain_and_value_flags() {
    use crate::telemetry::metrics::probe_cli::{ProbeDomain, ProbeRequest};

    let parsed = parse_command([
        "probe",
        "pg",
        "--addr",
        "127.0.0.1:55439",
        "--password-file",
        "/tmp/pw",
        "--out",
        "/tmp/out/",
        "--timeout-ms",
        "3000",
        "--json",
    ])
    .expect("parse");

    assert_eq!(
        parsed.command,
        Command::Probe(ProbeRequest {
            domain: ProbeDomain::Postgres,
            addr: Some("127.0.0.1:55439".to_string()),
            password_file: Some(PathBuf::from("/tmp/pw")),
            out: Some(PathBuf::from("/tmp/out/")),
            timeout_ms: 3000,
            json: true,
            ..ProbeRequest::new(ProbeDomain::Postgres)
        })
    );
    assert_eq!(parsed.config_dir, None);
}

#[test]
fn probe_accepts_list_and_all_and_kafka_security_flags() {
    use crate::telemetry::metrics::probe_cli::{ProbeDomain, ProbeRequest};

    let parsed = parse_command(["probe", "pg", "--list"]).expect("parse");
    let Command::Probe(request) = parsed.command else {
        panic!("expected probe");
    };
    assert!(request.list && !request.all);

    let parsed = parse_command(["probe", "kafka", "--all"]).expect("parse");
    let Command::Probe(request) = parsed.command else {
        panic!("expected probe");
    };
    assert!(request.all && !request.list);

    let parsed = parse_command([
        "probe",
        "kafka",
        "--addr",
        "10.0.0.1:9092",
        "--security-protocol",
        "SASL_SSL",
        "--username",
        "wist-probe",
        "--ca-file",
        "/tmp/ca.pem",
    ])
    .expect("parse");
    assert_eq!(
        parsed.command,
        Command::Probe(ProbeRequest {
            addr: Some("10.0.0.1:9092".to_string()),
            security_protocol: Some("SASL_SSL".to_string()),
            username: Some("wist-probe".to_string()),
            ca_file: Some(PathBuf::from("/tmp/ca.pem")),
            ..ProbeRequest::new(ProbeDomain::Kafka)
        })
    );
}

#[test]
fn probe_rejects_addr_with_list_or_all() {
    for argv in [
        ["probe", "pg", "--list", "--addr", "127.0.0.1:5432"],
        ["probe", "pg", "--addr", "127.0.0.1:5432", "--all"],
    ] {
        let err = parse_command(argv).expect_err("should reject");
        assert!(err.to_string().contains("--addr"), "{err}");
    }
}

#[test]
fn probe_misparses_are_explained() {
    let err = parse_command(["probe"]).expect_err("missing domain");
    assert!(err.to_string().contains("probe needs a domain"), "{err}");

    let err = parse_command(["probe", "elasticsearch"]).expect_err("unknown domain");
    assert!(err.to_string().contains("unknown probe domain"), "{err}");

    let err = parse_command(["probe", "pg", "--timeout-ms", "0"]).expect_err("zero timeout");
    assert!(err.to_string().contains("--timeout-ms"), "{err}");

    let err = parse_command(["diagnose", "--addr", "127.0.0.1:5432"]).expect_err("wrong command");
    assert!(
        err.to_string()
            .contains("--addr is only supported with probe"),
        "{err}"
    );
}

#[test]
fn probe_accepts_kafka_group_policy_flags() {
    let parsed = parse_command([
        "probe",
        "kafka",
        "--addr",
        "10.0.0.1:9092",
        "--group",
        "a,b",
        "--group",
        "c",
        "--max-groups",
        "50",
        "--lag-threshold",
        "0",
    ])
    .expect("parse");

    let Command::Probe(request) = parsed.command else {
        panic!("expected probe");
    };
    assert_eq!(request.group_allowlist, vec!["a", "b", "c"]);
    assert_eq!(request.max_groups, Some(50));
    assert_eq!(request.lag_threshold, Some(0));
}

#[test]
fn run_plan_needs_a_plan_file() {
    let err = parse_command(["run-plan"]).expect_err("missing --plan");
    assert!(err.to_string().contains("--plan"), "{err}");
}

/// 配置**存在但坏了**时必须失败退出，而不是 `.ok()` 吞掉后跳过本地终审。
/// 否则「改坏配置」就成了绕过验签的捷径。
#[test]
fn a_broken_config_is_fatal_instead_of_skipping_local_review() {
    let root = temp_dir("broken-config");
    let conf = root.join("conf");
    fs::create_dir_all(&conf).expect("mkdir");
    // `schema_version` 不合法 ⇒ `validate_config` 失败。
    fs::write(conf.join("agentd.toml"), "schema_version = \"v9\"\n").expect("write config");

    let err = block_on(super::run_local_plan(
        &root,
        Some(&conf),
        root.join("plan.json"),
        Some(root.join("run")),
        Some(root.join("state")),
        Some(root.join("wist-exec")),
        true,
    ))
    .expect_err("broken config must not be ignored");

    let text = format!("{err:?}");
    assert!(text.contains("加载失败"), "{text}");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn run_plan_parses_its_flags() {
    let parsed = parse_command([
        "run-plan",
        "--plan",
        "/tmp/p.json",
        "--run-dir",
        "/tmp/run",
        "--state-dir",
        "/tmp/state",
        "--exec-bin",
        "/tmp/wist-exec",
        "--json",
    ])
    .expect("parse run-plan");

    let Command::RunPlan {
        plan_path,
        run_dir,
        state_dir,
        exec_bin,
        json,
    } = parsed.command
    else {
        panic!("expected run-plan");
    };
    assert_eq!(plan_path.as_deref(), Some(Path::new("/tmp/p.json")));
    assert_eq!(run_dir.as_deref(), Some(Path::new("/tmp/run")));
    assert_eq!(state_dir.as_deref(), Some(Path::new("/tmp/state")));
    assert_eq!(exec_bin.as_deref(), Some(Path::new("/tmp/wist-exec")));
    assert!(json);
}

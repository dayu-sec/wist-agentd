//! E0 端到端：清理计划的真实执行。
//!
//! 只读部分（`preview`）在所有平台上都跑真二进制；写入部分（`apply`）只在
//! `test-cleanup-roots` 特性下用沙箱目录跑（Linux / macOS 都跑，避免删到开发机的临时文件）。

use wist_agentd::bootstrap;
use wist_agentd::scheduler::{
    DrainOutcome, DrainRequest, SchedulerRequest, drain_next_with_report, submit_local_plan,
};
use wist_contracts::action_plan::{
    ActionPlan, ActionPlanAllow, ActionPlanConstraints, ActionPlanMeta, ActionPlanProgram,
    ActionPlanStep, ActionPlanTarget, ApprovalMode, RiskLevel,
};
use wist_contracts::action_result::FinalStatus;

use super::common::{temp_dir, test_exec_bin};

fn plan_with(name: &str, risk: RiskLevel, steps: Vec<ActionPlanStep>) -> ActionPlan {
    ActionPlan::new(
        ActionPlanMeta {
            action_id: format!("act_{name}"),
            request_id: format!("req_{name}"),
            template_id: None,
            tenant_id: "tenant_a".to_string(),
            environment_id: "dev".to_string(),
            plan_version: 1,
            compiled_at: "2026-01-01T00:00:00Z".to_string(),
            expires_at: "2036-01-01T00:00:00Z".to_string(),
        },
        ActionPlanTarget {
            agent_id: "agent-001".to_string(),
            instance_id: Some("instance-001".to_string()),
            node_id: "node-001".to_string(),
            host_name: None,
            platform: "linux".to_string(),
            arch: "x86_64".to_string(),
            selectors: Default::default(),
        },
        ActionPlanConstraints {
            risk_level: risk,
            approval_ref: None,
            approval_mode: ApprovalMode::NotRequired,
            requested_by: "tester@example.com".to_string(),
            reason: Some("E0 cleanup test".to_string()),
            max_total_duration_ms: 30_000,
            step_timeout_default_ms: 15_000,
            execution_profile: "agent_exec_v1".to_string(),
            required_capabilities: Vec::new(),
            allow: None,
        },
        ActionPlanProgram {
            entry: steps
                .first()
                .map(|step| step.id.clone())
                .unwrap_or_default(),
            steps,
        },
    )
}

fn invoke(id: &str, op: &str, args: serde_json::Value) -> ActionPlanStep {
    ActionPlanStep {
        id: id.to_string(),
        kind: "invoke".to_string(),
        op: Some(op.to_string()),
        args: Some(args),
    }
}

fn output(id: &str) -> ActionPlanStep {
    ActionPlanStep {
        id: id.to_string(),
        kind: "output".to_string(),
        op: None,
        args: None,
    }
}

fn run_plan(name: &str, plan: ActionPlan) -> DrainOutcome {
    let root = temp_dir(name);
    let run_dir = root.join("run");
    let state_dir = root.join("state");
    let log_dir = root.join("log");
    bootstrap::initialize(&root, &run_dir, &state_dir, &log_dir).expect("bootstrap");

    submit_local_plan(&SchedulerRequest {
        run_dir: run_dir.clone(),
        state_dir: state_dir.clone(),
        plan,
    })
    .expect("submit plan");

    drain_next_with_report(&DrainRequest {
        run_dir,
        state_dir,
        exec_bin: test_exec_bin(&root),
        instance_id: "instance-001".to_string(),
        cancel_grace_ms: 5_000,
        stdout_limit_bytes: 1_048_576,
        stderr_limit_bytes: 1_048_576,
    })
    .expect("drain queue")
    .expect("drain outcome")
}

#[cfg(unix)]
#[test]
fn preview_plan_produces_structured_evidence() {
    let outcome = run_plan(
        "preview",
        plan_with(
            "preview",
            RiskLevel::R0,
            vec![
                invoke(
                    "s1",
                    "disk.cleanup.preview",
                    serde_json::json!({"target": "tmp"}),
                ),
                output("s2"),
            ],
        ),
    );

    assert_eq!(outcome.report.result.final_status, FinalStatus::Succeeded);
    assert_eq!(outcome.report.result.step_records.len(), 2);
    // 真执行过：结果里必须有结构化证据（skeleton 只回空 outputs）。
    assert_eq!(outcome.report.result.outputs.items.len(), 1);
    assert_eq!(outcome.report.result.outputs.items[0].name, "s1");

    let value = &outcome.report.result.outputs.items[0].value;
    assert_eq!(value["schema"], "wist.opcode.disk_cleanup_preview/v1");
    assert_eq!(value["target"], "tmp");
    assert_eq!(value["min_age_hours"], 24);
    assert!(value["candidates"]["files"].is_u64());
    assert!(value["candidates"]["bytes"].is_u64());
    assert!(value["items"].is_array());
}

#[cfg(unix)]
#[test]
fn unknown_op_is_rejected_with_a_stable_code_and_no_outputs() {
    let outcome = run_plan(
        "unknown-op",
        plan_with(
            "unknown-op",
            RiskLevel::R1,
            vec![invoke("s1", "nope.nope", serde_json::json!({}))],
        ),
    );

    // 计划里引用了一个执行器不认识的 op：整份计划没跑，属计划级拒绝而不是执行失败。
    assert_eq!(outcome.report.result.final_status, FinalStatus::Rejected);
    assert_eq!(
        outcome.report.result.exit_reason.as_deref(),
        Some("unknown_op")
    );
    assert!(outcome.report.result.outputs.items.is_empty());
}

#[cfg(unix)]
#[test]
fn branch_and_guard_steps_are_rejected_instead_of_faked() {
    let outcome = run_plan(
        "branch",
        plan_with(
            "branch",
            RiskLevel::R0,
            vec![ActionPlanStep {
                id: "s1".to_string(),
                kind: "branch".to_string(),
                op: None,
                args: None,
            }],
        ),
    );

    assert_eq!(outcome.report.result.final_status, FinalStatus::Rejected);
    assert_eq!(
        outcome.report.result.exit_reason.as_deref(),
        Some("unsupported_step_kind")
    );
}

#[cfg(unix)]
#[test]
fn a_read_only_plan_cannot_smuggle_in_a_write_op() {
    // 计划声明 R0，却塞了 R2 的 apply：必须被本地终审挡住（而不是先删再报错）。
    let outcome = run_plan(
        "risk",
        plan_with(
            "risk",
            RiskLevel::R0,
            vec![invoke(
                "s1",
                "disk.cleanup.apply",
                serde_json::json!({"target": "tmp", "max_files": 1, "max_bytes": 1024}),
            )],
        ),
    );

    assert_eq!(outcome.report.result.final_status, FinalStatus::Rejected);
    assert_eq!(
        outcome.report.result.exit_reason.as_deref(),
        Some("risk_understated")
    );
    assert!(outcome.report.result.outputs.items.is_empty());
}

#[cfg(unix)]
#[test]
fn process_list_reports_real_rows() {
    let outcome = run_plan(
        "process-list",
        plan_with(
            "process-list",
            RiskLevel::R0,
            vec![invoke(
                "s1",
                "process.list",
                serde_json::json!({ "top": 3 }),
            )],
        ),
    );

    assert_eq!(outcome.report.result.final_status, FinalStatus::Succeeded);
    let value = &outcome.report.result.outputs.items[0].value;
    assert_eq!(value["schema"], "wist.opcode.process_list/v1");
    assert!(value["total"].as_u64().unwrap_or(0) >= 1);
    let rows = value["processes"].as_array().expect("process rows");
    assert!(!rows.is_empty());
    assert!(rows[0]["pid"].is_u64());
    // 默认输出永远不带 argv；但便宜的绝对时间与容器归属始终在。
    assert!(rows[0].get("cmdline").is_none());
    assert!(rows[0].get("cmdline_truncated").is_none());
    assert!(rows[0].get("start_time_unix").is_some(), "{rows:?}");
    assert!(rows[0].get("container_id").is_some(), "{rows:?}");
}

#[cfg(target_os = "linux")]
fn run_invoke(name: &str, op: &str, args: serde_json::Value) -> serde_json::Value {
    let outcome = run_plan(
        name,
        plan_with(name, RiskLevel::R0, vec![invoke("s1", op, args)]),
    );
    assert_eq!(
        outcome.report.result.final_status,
        FinalStatus::Succeeded,
        "{:?}",
        outcome.report.result
    );
    outcome.report.result.outputs.items[0].value.clone()
}

#[cfg(target_os = "linux")]
fn find_process_row(value: &serde_json::Value, pid: u32) -> serde_json::Value {
    value["processes"]
        .as_array()
        .expect("process rows")
        .iter()
        .find(|row| row["pid"].as_u64() == Some(u64::from(pid)))
        .unwrap_or_else(|| panic!("pid {pid} 不在结果里：{value}"))
        .clone()
}

/// issue dayu-sec/wist-agentd#58 的验收前三条：冒名的 `exe`、被删掉的二进制、子进程。
///
/// 每一行都靠 **pid** 从结果里挑（`name` 只是个粗筛）：这样即使镜像里有别的 `sleep`
/// 也不会串行，也不用拿 `kworker` 这种会被几十条内核线程命中、把测试进程挤掉默认条数的名字。
#[cfg(target_os = "linux")]
#[test]
fn process_ops_name_the_exe_and_flag_a_deleted_binary() {
    use std::fs;
    use std::process::{Command, Stdio};

    let dir = temp_dir("process-exe");
    // 文件名必须叫 `sleep`：CI 镜像的 `/bin/sleep` 是 **coreutils 单二进制**（multicall），
    // 它按 argv[0] / 文件名的 basename 选 applet —— 改名成别的就会
    // `coreutils: unknown program '...'` 立刻退出 1（本机是拆分版 coreutils，复现不出来）。
    // 唯一性由目录保证（`temp_dir` 带纳秒），`exe` 断言看的是完整路径。
    let binary = dir.join("sleep");
    fs::copy("/bin/sleep", &binary).expect("copy a real binary");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&binary)
            .expect("metadata")
            .permissions()
            .mode();
        assert!(mode & 0o111 != 0, "复制出来的二进制不可执行：{mode:o}");
    }
    let stderr_path = dir.join("child-stderr.log");
    let mut child = {
        let mut attempts = 0;
        loop {
            match Command::new(&binary)
                .arg("60")
                .stdout(Stdio::null())
                // stderr 落盘：子进程要是提前退了，没这句话就只能看到「exe 是 null」的哑谜。
                .stderr(Stdio::from(
                    fs::File::create(&stderr_path).expect("create stderr log"),
                ))
                .spawn()
            {
                Ok(child) => break child,
                // 刚复制完的二进制偶尔会被判定 `ExecutableFileBusy`（ETXTBSY），稍等重试。
                Err(err)
                    if err.kind() == std::io::ErrorKind::ExecutableFileBusy && attempts < 50 =>
                {
                    attempts += 1;
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                Err(err) => panic!("spawn the copied binary: {err}"),
            }
        }
    };
    let path = binary.to_string_lossy().to_string();

    // 子进程要是提前退了，「exe 是 null」会变成一个看不懂的哑谜（僵尸进程读不到 exe）。
    // 先把退出状态和它自己的 stderr 说出来。
    let ensure_alive = |child: &mut std::process::Child| {
        if let Some(status) = child.try_wait().expect("try_wait") {
            let stderr = fs::read_to_string(&stderr_path).unwrap_or_default();
            let size = fs::metadata(&binary).map(|meta| meta.len()).unwrap_or(0);
            panic!(
                "复制出来的二进制提前退出了：{status}（没有 wait，不可能是我们自己杀的）；\
                 文件 {path} 大小 {size} 字节；stderr={stderr:?}"
            );
        }
    };
    ensure_alive(&mut child);

    // 1) 还活着：exe 指向 /tmp 下的副本（而不是 comm 里的名字）。
    //    comm 现在是 `sleep`（文件名），所以按名字抓再用 pid 精确挑。
    let value = run_invoke(
        "proc-exe-live",
        "process.list",
        serde_json::json!({ "name": "sleep", "top": 50 }),
    );
    ensure_alive(&mut child);
    let row = find_process_row(&value, child.id());
    assert_eq!(row["exe"], serde_json::json!(path), "{row}");
    assert_eq!(row["exe_deleted"], serde_json::json!(false), "{row}");
    assert!(row["service"].is_string(), "{row}");
    assert!(
        ["cgroup", "exe", "name"].contains(&row["service_source"].as_str().unwrap_or("")),
        "{row}"
    );

    // 2) 子进程：一次采样展开子树就能看到它（不用逐层翻 ppid），而且是 depth=1。
    let value = run_invoke(
        "proc-exe-tree",
        "process.tree",
        serde_json::json!({ "pid": std::process::id(), "descendants": true, "depth": 2 }),
    );
    assert_eq!(value["descendants_requested"], serde_json::json!(true));
    let found = value["descendants"]
        .as_array()
        .expect("descendants")
        .iter()
        .find(|row| row["pid"].as_u64() == Some(u64::from(child.id())))
        .unwrap_or_else(|| panic!("pid {} 不在子树里：{value}", child.id()));
    assert_eq!(
        found["depth"],
        serde_json::json!(1),
        "直接子进程就是第 1 层"
    );
    assert_eq!(found["thread"], serde_json::json!(false), "线程不该进子树");

    // 3) 把文件删掉：进程还在，但 exe_deleted 必须变成 true（路径仍是原路径）。
    fs::remove_file(&binary).expect("remove the binary");
    let value = run_invoke(
        "proc-exe-deleted",
        "process.list",
        serde_json::json!({ "name": "sleep", "top": 50 }),
    );
    let row = find_process_row(&value, child.id());
    assert_eq!(row["exe"], serde_json::json!(path), "删了也要给出原路径");
    assert_eq!(row["exe_deleted"], serde_json::json!(true), "{row}");

    let _ = child.kill();
    let _ = child.wait();
    let _ = fs::remove_dir_all(&dir);
}

/// issue dayu-sec/wist-agentd#66：with_cmdline=true 才给脱敏后的命令行，
/// 且保留参数上下文；同时给出绝对启动时间与容器归属。
#[cfg(target_os = "linux")]
#[test]
fn process_tree_with_cmdline_reports_redacted_argv_script_and_start_time() {
    use std::fs;
    use std::process::{Command, Stdio};

    let dir = temp_dir("process-cmdline");
    // 用 `sleep 600; true # --password=abc` 让 sh 在前台等子进程（避免 dash 优化成 exec sleep），
    // 这样 /proc/<sh>/cmdline 里才会留下 shell 参数与密码选项。
    let mut shell = Command::new("/bin/sh")
        .arg("-c")
        .arg("sleep 600; true # --password=abc")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn sh");
    let value = run_invoke(
        "proc-cmdline",
        "process.tree",
        serde_json::json!({ "pid": shell.id(), "with_cmdline": true }),
    );
    let row = &value["chain"][0];
    let cmdline = row["cmdline"].as_str().expect("cmdline");
    assert!(cmdline.contains("sleep 600"), "{cmdline}");
    assert!(cmdline.contains("[redacted:cred.flag]"), "{cmdline}");
    assert!(!cmdline.contains("abc"), "{cmdline}");
    assert_eq!(row["cmdline_truncated"], serde_json::json!(false));
    let start = row["start_time_unix"]
        .as_u64()
        .expect("start_time_unix 必须是绝对 Unix 秒");
    assert!(start > 1_600_000_000, "start_time_unix={start}");
    assert!(
        row["container_id"].is_null() || row["container_id"].is_string(),
        "{row}"
    );
    let _ = shell.kill();
    let _ = shell.wait();

    // 解释器进程：cmdline 要包含脚本路径与参数。
    let script = dir.join("worker.sh");
    fs::write(&script, "sleep 600; true\n").expect("write script");
    let mut interpreter = Command::new("/bin/sh")
        .arg(&script)
        .arg("arg-one")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn interpreter");
    let value = run_invoke(
        "proc-cmdline-interp",
        "process.tree",
        serde_json::json!({ "pid": interpreter.id(), "with_cmdline": true }),
    );
    let row = &value["chain"][0];
    let cmdline = row["cmdline"].as_str().expect("cmdline");
    assert!(
        cmdline.contains(&script.to_string_lossy().to_string()),
        "{cmdline}"
    );
    assert!(cmdline.contains("arg-one"), "{cmdline}");
    let _ = interpreter.kill();
    let _ = interpreter.wait();
    let _ = fs::remove_dir_all(&dir);
}

/// 超长命令行必须截断并标 `cmdline_truncated`。
#[cfg(target_os = "linux")]
#[test]
fn process_tree_with_cmdline_marks_truncation() {
    use std::process::{Command, Stdio};

    let huge = "x".repeat(5000);
    let mut big = Command::new("/bin/sh")
        .arg("-c")
        .arg("sleep 600; true")
        .arg(&huge)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn process with huge arg");
    let value = run_invoke(
        "proc-cmdline-truncated",
        "process.tree",
        serde_json::json!({ "pid": big.id(), "with_cmdline": true }),
    );
    let row = &value["chain"][0];
    assert_eq!(row["cmdline_truncated"], serde_json::json!(true), "{row}");
    let cmdline = row["cmdline"].as_str().expect("cmdline");
    assert!(cmdline.contains("sleep 600"), "{cmdline}");
    assert!(cmdline.len() <= 4096, "{} > 4096", cmdline.len());
    let _ = big.kill();
    let _ = big.wait();
}

#[cfg(unix)]
#[test]
fn file_stat_denies_without_an_allow_list() {
    let dir = temp_dir("file-deny");
    let file = dir.join("a.txt");
    std::fs::write(&file, b"hello").expect("write");

    let outcome = run_plan(
        "file-deny",
        plan_with(
            "file-deny",
            RiskLevel::R0,
            vec![invoke(
                "s1",
                "file.stat",
                serde_json::json!({ "path": file.display().to_string() }),
            )],
        ),
    );

    assert_eq!(outcome.report.result.final_status, FinalStatus::Rejected);
    assert_eq!(
        outcome.report.result.exit_reason.as_deref(),
        Some("path_not_allowed")
    );
}

#[cfg(unix)]
#[test]
fn file_stat_reads_inside_the_allow_list() {
    let dir = temp_dir("file-allow");
    let file = dir.join("a.txt");
    std::fs::write(&file, b"hello").expect("write");

    let mut plan = plan_with(
        "file-allow",
        RiskLevel::R0,
        vec![invoke(
            "s1",
            "file.stat",
            serde_json::json!({ "path": file.display().to_string() }),
        )],
    );
    plan.constraints.allow = Some(ActionPlanAllow {
        paths: vec![dir.display().to_string()],
    });

    let outcome = run_plan("file-allow", plan);
    assert_eq!(outcome.report.result.final_status, FinalStatus::Succeeded);
    let value = &outcome.report.result.outputs.items[0].value;
    assert_eq!(value["schema"], "wist.opcode.file_stat/v1");
    assert_eq!(value["size_bytes"], 5);
}

#[cfg(unix)]
#[test]
fn the_same_plan_is_not_executed_twice() {
    let root = temp_dir("duplicate");
    let run_dir = root.join("run");
    let state_dir = root.join("state");
    let log_dir = root.join("log");
    bootstrap::initialize(&root, &run_dir, &state_dir, &log_dir).expect("bootstrap");

    let plan = plan_with(
        "duplicate",
        RiskLevel::R0,
        vec![invoke(
            "s1",
            "disk.cleanup.preview",
            serde_json::json!({"target": "tmp"}),
        )],
    );

    submit_local_plan(&SchedulerRequest {
        run_dir: run_dir.clone(),
        state_dir: state_dir.clone(),
        plan: plan.clone(),
    })
    .expect("first submit");

    let second = submit_local_plan(&SchedulerRequest {
        run_dir,
        state_dir,
        plan,
    });
    assert!(second.is_err(), "duplicate plan must be rejected");
}

#[cfg(feature = "test-cleanup-roots")]
mod sandbox {
    use std::fs;
    use std::os::unix::fs::MetadataExt;
    use std::path::PathBuf;
    use std::sync::Mutex;
    use std::time::{Duration, SystemTime};

    use super::*;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    fn write_old(path: &PathBuf, bytes: usize, age: Duration) {
        fs::write(path, vec![7u8; bytes]).expect("write");
        let file = fs::OpenOptions::new().write(true).open(path).expect("open");
        let times = std::fs::FileTimes::new().set_modified(SystemTime::now() - age);
        file.set_times(times).expect("set mtime");
    }

    #[test]
    fn apply_deletes_only_eligible_files_and_reports_freed_bytes() {
        let _guard = ENV_LOCK.lock().expect("env lock");
        let root = temp_dir("sandbox-apply");

        let old = root.join("old.tmp");
        let young = root.join("young.tmp");
        let open = root.join("open.tmp");
        let hard_a = root.join("hard-a.tmp");
        let hard_b = root.join("hard-b.tmp");

        write_old(&old, 100, Duration::from_secs(48 * 3600));
        write_old(&young, 100, Duration::from_secs(60));
        write_old(&open, 100, Duration::from_secs(48 * 3600));
        write_old(&hard_a, 100, Duration::from_secs(48 * 3600));
        fs::hard_link(&hard_a, &hard_b).expect("hardlink");
        std::os::unix::fs::symlink(&old, root.join("link.tmp")).expect("symlink");

        // 让 `open.tmp` 真被本进程占用：扫描会读 `/proc/<pid>/fd`（Linux）
        // 或 libproc 的 vnode fd（macOS）。
        let _held = fs::File::open(&open).expect("hold open");

        // SAFETY: 由 `ENV_LOCK` 串行化；测试进程内没有其它线程读这个变量。
        unsafe { std::env::set_var("WIST_CLEANUP_ROOT", &root) };
        let outcome = run_plan(
            "sandbox",
            plan_with(
                "sandbox",
                RiskLevel::R2,
                vec![invoke(
                    "s1",
                    "disk.cleanup.apply",
                    serde_json::json!({
                        "target": "tmp",
                        "max_files": 10,
                        "max_bytes": 1_048_576,
                    }),
                )],
            ),
        );
        // SAFETY: 同上，仍在 `ENV_LOCK` 内。
        unsafe { std::env::remove_var("WIST_CLEANUP_ROOT") };

        assert_eq!(outcome.report.result.final_status, FinalStatus::Succeeded);
        let value = &outcome.report.result.outputs.items[0].value;
        assert_eq!(value["schema"], "wist.opcode.disk_cleanup_apply/v1");
        assert_eq!(value["deleted"]["files"], 1);
        assert_eq!(value["freed_bytes"], 100);
        assert_eq!(value["skipped"]["open"], 1);
        assert_eq!(value["skipped"]["hardlink"], 2);
        assert_eq!(value["skipped"]["symlink"], 1);
        assert_eq!(value["skipped"]["young"], 1);

        assert!(!old.exists(), "the only eligible file must be gone");
        assert!(young.exists());
        assert!(open.exists(), "open files are skipped");
        assert!(hard_a.exists() && hard_b.exists(), "hardlinks are skipped");
        assert!(
            fs::symlink_metadata(root.join("link.tmp")).is_ok(),
            "symlinks are never followed or deleted"
        );
        // 硬链接计数与 inode 一致（防止误判成普通文件）。
        assert_eq!(fs::metadata(&hard_a).expect("meta").nlink(), 2);
    }
}

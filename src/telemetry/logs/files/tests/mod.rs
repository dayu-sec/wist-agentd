use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use wist_shared::fs::{read_json, write_json_atomic};

use super::{FileInputConfig, FileInputProcessor, upsert_checkpoint};
use crate::state_store::log_checkpoint_state::{
    LogCheckpointState, PendingMultilineState, TrackedFileCheckpoint,
};
use crate::state_store::log_checkpoints;
use crate::telemetry::logs::files::file_reader::{ObservedFileIdentity, ReadLimits};
use crate::telemetry::logs::files::file_watcher::StartupPosition;
use crate::telemetry::logs::multiline::MultilineMode;
use crate::telemetry::spool;
use crate::telemetry::warp_parse::RecordSink;

mod basic;
mod checkpoint_state;
mod family;
mod missing;
mod multiline;
#[cfg(unix)]
mod permissions;
mod record_boundaries;
mod rotation;
mod spool_replay;

fn temp_dir(name: &str) -> PathBuf {
    let suffix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("duration")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("wist-agentd-file-input-{name}-{suffix}"));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

/// 同步跑一段 async：验证「跨 tick 句柄表」的用例必须多批共用一个 `LogFileHandles`。
fn block_on<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build tokio runtime")
        .block_on(future)
}

#[derive(Default)]
struct TestSink {
    records: Vec<wist_contracts::telemetry_record::TelemetryRecord>,
    fail_writes: bool,
}

impl RecordSink for TestSink {
    async fn write_records(
        &mut self,
        records: &[wist_contracts::telemetry_record::TelemetryRecord],
    ) -> crate::telemetry::warp_parse::RecordWrite {
        if self.fail_writes {
            return crate::telemetry::warp_parse::RecordWrite::partial(
                0,
                io::Error::other("sink unavailable"),
            );
        }
        self.records.extend_from_slice(records);
        crate::telemetry::warp_parse::RecordWrite::complete(records.len())
    }
}

fn config(root: &Path, source_path: &Path) -> FileInputConfig {
    FileInputConfig {
        agent_id: "agent-test".to_string(),
        input_id: "input-app".to_string(),
        node_name: "node-test".to_string(),
        // 采集输入必须带来源身份（D8 配套）；测试用一个固定的面/单元。
        origin: crate::telemetry::logs::InputOrigin::new("ApplicationLog", "application-log-test"),
        source_path: source_path.to_path_buf(),
        exclude_globs: Vec::new(),
        suffixes: Vec::new(),
        filters: Default::default(),
        drop_if_contains: Vec::new(),
        max_files: super::DEFAULT_MAX_FILES_PER_INPUT,
        max_new_files: super::DEFAULT_MAX_NEW_FILES_PER_TICK,
        max_tracked_files: 100_000,
        rescan_interval_ms: super::DEFAULT_RESCAN_INTERVAL_MS,
        discovery_mode: "legacy".to_string(),
        discovery_slo_ms: 10_000,
        discovery_max_interval_ms: 1_800_000,
        scan_tick_budget_ms: 20,
        stat_rate_ceiling: 50_000,
        state_dir: root.join("state"),
        spool_path: root.join("state").join("spool").join("input-app.ndjson"),
        startup_position: StartupPosition::Head,
        multiline_mode: MultilineMode::None,
        in_memory_budget_bytes: 4096,
        read_limits: ReadLimits::new(1_048_576, 4_194_304, 4096),
        spool_max_bytes: 268_435_456,
    }
}

fn read_output_records(path: &Path) -> Vec<wist_contracts::telemetry_record::TelemetryRecord> {
    fs::read_to_string(path)
        .expect("read output")
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).expect("parse record"))
        .collect()
}

/// 构造一条 checkpoint 条目：只填与「活跃目录」判定相关的字段。
fn tracked_entry(
    path: &str,
    checkpoint_offset: u64,
    last_size: Option<u64>,
    last_growth_at: Option<&str>,
    pending: bool,
) -> TrackedFileCheckpoint {
    TrackedFileCheckpoint {
        file_id: path.to_string(),
        path: path.to_string(),
        device_id: None,
        inode: None,
        fingerprint: None,
        checkpoint_offset,
        checkpoint_probe: None,
        last_size,
        last_read_at: None,
        last_commit_point_at: None,
        rotated_from_path: None,
        real_path: String::new(),
        pending_multiline: pending.then(|| PendingMultilineState {
            source_path: path.to_string(),
            last_updated_at: "2026-12-03T08:50:00Z".to_string(),
            record: wist_shared::records::Record {
                body: "line\n".to_string(),
                start_offset: 0,
                end_offset: 5,
                lines: 1,
                completion: wist_shared::records::Completion::Boundary,
            },
        }),
        skip_non_text: false,
        tier: None,
        last_growth_at: last_growth_at.map(str::to_string),
        next_stat_at: None,
    }
}

/// 活跃目录 = 正在增长（或还有积压 / 未封口块）的文件的父目录；
/// 温目录 = 所有已跟踪文件的父目录。
///
/// 发现层只认目录：hot 按 SLO 轮，warm 按 60s 轮，其余退避到 30 分钟。
#[test]
fn hot_and_warm_dirs_come_from_the_tracked_files() {
    let now =
        super::super::discovery::fileset::parse_rfc3339_ms("2026-12-03T09:00:00Z").expect("now");
    let window = super::HOT_DIR_WINDOW_MS;

    let mut state = LogCheckpointState::new("input-app".to_string(), "t".to_string());
    state.files = vec![
        // 2 分钟前还在长：活跃。
        tracked_entry(
            "/logs/a/2026/12/03/access_16.log",
            100,
            Some(100),
            Some("2026-12-03T08:58:00Z"),
            false,
        ),
        // 3 小时前长过、也没有积压：温，不是 hot。
        tracked_entry(
            "/logs/b/2026/12/03/access_13.log",
            100,
            Some(100),
            Some("2026-12-03T06:00:00Z"),
            false,
        ),
        // 很早就没长过，但 offset 落后 size（还有积压）：仍算活跃。
        tracked_entry(
            "/logs/c/2026/11/30/access_03.log",
            40,
            Some(900),
            Some("2026-12-01T00:00:00Z"),
            false,
        ),
        // 手里还有未封口块：仍算活跃。
        tracked_entry(
            "/logs/d/2026/12/03/access_16.log",
            100,
            Some(100),
            Some("2026-12-01T00:00:00Z"),
            true,
        ),
    ];

    let (hot, warm) = super::hot_and_warm_dirs_from_state(&state, now, window);
    let dirs: Vec<String> = hot.iter().map(|path| path.display().to_string()).collect();
    let warm_dirs: Vec<String> = warm.iter().map(|path| path.display().to_string()).collect();

    assert!(
        dirs.contains(&"/logs/a/2026/12/03".to_string()),
        "刚长过的文件：{dirs:?}"
    );
    assert!(
        !dirs.contains(&"/logs/b/2026/12/03".to_string()),
        "早就静下来的文件不该按 SLO 轮：{dirs:?}"
    );
    assert!(
        dirs.contains(&"/logs/c/2026/11/30".to_string()),
        "还有积压的文件必须继续追：{dirs:?}"
    );
    assert!(
        dirs.contains(&"/logs/d/2026/12/03".to_string()),
        "有未封口块的文件必须继续追：{dirs:?}"
    );
    assert_eq!(hot.len(), 3, "只应挑出三个活跃目录：{dirs:?}");

    // 静下来的目录也要按 60s 看：新整点文件才能在 60s 内被发现。
    assert!(
        warm_dirs.contains(&"/logs/b/2026/12/03".to_string()),
        "已跟踪文件的目录都算温：{warm_dirs:?}"
    );
    assert_eq!(warm.len(), 4, "四个目录都在跟踪集里：{warm_dirs:?}");
}

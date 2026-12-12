use std::collections::BTreeSet;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use super::super::{FamilyPrune, new_file_admission, prune_family_state};
use super::{config, log_checkpoints, read_json, read_output_records, temp_dir};
use crate::state_store::log_checkpoint_state::{
    LogCheckpointState, PendingMultilineState, TrackedFileCheckpoint,
};
use crate::telemetry::logs::files::LogFileHandles;
use crate::telemetry::logs::files::file_reader::ReadLimits;
use crate::telemetry::logs::files::file_watcher::StartupPosition;
use crate::telemetry::logs::files::{FileFamilyProcessor, FileInputConfig};
use crate::telemetry::logs::multiline::MultilineMode;
use crate::telemetry::warp_parse::FileRecordSink;
use wist_shared::fs::write_json_atomic;
use wist_shared::records::{self, Record};

fn family_config(root: &Path, pattern: &Path) -> FileInputConfig {
    let mut cfg = config(root, pattern);
    // 测试里每轮都要重新扫目录；生产默认 15s（见 DEFAULT_RESCAN_INTERVAL_MS）。
    cfg.rescan_interval_ms = 0;
    cfg
}

fn output_path(root: &Path) -> PathBuf {
    let log_dir = root.join("log");
    fs::create_dir_all(&log_dir).expect("create log dir");
    log_dir.join("records.ndjson")
}

fn checkpoint_path(root: &Path) -> PathBuf {
    log_checkpoints::path_for(&root.join("state"), "input-app")
}

/// 文件族也要走同一份跨 tick 句柄表：N 个文件第二批 **一个都不再 open**。
///
/// 为什么单拎一条：这条面才是个数会堆起来的地方（容器日志动辄上百个文件），
/// 每批各 open 一次就是每秒上百次无谓的 `open()`。
#[test]
fn a_second_family_batch_reuses_every_open_handle() {
    let root = temp_dir("family-handle-reuse");
    fs::create_dir_all(root.join("state")).expect("create state");
    let a = root.join("a.log");
    let b = root.join("b.log");
    fs::write(&a, "a1\n").expect("write a");
    fs::write(&b, "b1\n").expect("write b");
    let output = output_path(&root);

    let mut cfg = family_config(&root, &root.join("*.log"));
    cfg.startup_position = StartupPosition::Head;
    let mut handles = LogFileHandles::new();
    let mut next_seq = 0;

    let mut first = FileFamilyProcessor::new(cfg.clone(), FileRecordSink::new(output.clone()));
    super::block_on(first.process_once_with_handles_async(&mut next_seq, &mut handles))
        .expect("first batch");
    let opened = handles.open_count();
    assert_eq!(opened, 2, "两个文件各开一次");

    fs::write(&a, "a1\na2\n").expect("append a");
    let mut second = FileFamilyProcessor::new(cfg, FileRecordSink::new(output.clone()));
    super::block_on(second.process_once_with_handles_async(&mut next_seq, &mut handles))
        .expect("second batch");

    assert_eq!(
        handles.open_count(),
        opened,
        "第二批必须全部复用句柄（每批重开就是审计反馈环的燃料）"
    );
}

/// 非文本兜底只判一次：首字节是 gzip 的 `.log` 被跳过并记进 checkpoint，下一批不再 `open`。
///
/// 名字是 `.log`（发现期放行），但内容是真 gzip —— 只有读取期首字节兜底能拦。
#[cfg(unix)]
#[test]
fn a_binary_file_is_skipped_once_and_not_reopened() {
    let root = temp_dir("family-binary-skip");
    fs::create_dir_all(root.join("state")).expect("create state");
    let text = root.join("a.log");
    let blob = root.join("blob.log");
    fs::write(&text, "ok\n").expect("write text");
    fs::write(&blob, [0x1f, 0x8b, 0x08, 0x00, 0x00]).expect("write gzip");
    let output = output_path(&root);

    let mut cfg = family_config(&root, &root.join("*.log"));
    cfg.startup_position = StartupPosition::Head;
    let mut handles = LogFileHandles::new();
    let mut next_seq = 0;

    let mut first = FileFamilyProcessor::new(cfg.clone(), FileRecordSink::new(output.clone()));
    super::block_on(first.process_once_with_handles_async(&mut next_seq, &mut handles))
        .expect("first batch");
    // 正文只有 a.log 的一条；二进制不进账。
    let records = read_output_records(&output);
    assert_eq!(records.len(), 1, "只有 a.log 的正文被采");
    assert_eq!(records[0].source_path, text.display().to_string());
    let opened = handles.open_count();
    assert_eq!(opened, 2, "两个文件首次各 open 一次");

    let state = read_state(&root);
    let blob_entry = state
        .files
        .iter()
        .find(|entry| entry.path == blob.display().to_string())
        .expect("二进制应有一条 skip 条目");
    assert!(blob_entry.skip_non_text, "二进制应被标记为非文本跳过");

    // 第二批：文本句柄复用；二进制靠 checkpoint 直接跳过，不再 open。
    let mut second = FileFamilyProcessor::new(cfg, FileRecordSink::new(output.clone()));
    super::block_on(second.process_once_with_handles_async(&mut next_seq, &mut handles))
        .expect("second batch");
    assert_eq!(
        handles.open_count(),
        opened,
        "被判定为非文本的文件第二批不能再 open"
    );
}

/// 把文件 mtime 改成「`days` 天前」，用于验证 30 天历史过滤。
fn set_mtime_days_ago(path: &Path, days: u64) {
    let file = fs::OpenOptions::new()
        .write(true)
        .open(path)
        .expect("open for mtime");
    let when = std::time::SystemTime::now() - std::time::Duration::from_secs(days * 24 * 60 * 60);
    file.set_times(fs::FileTimes::new().set_modified(when))
        .expect("set mtime");
}

/// 首扫时就存在、且 `mtime` 超过 30 天的文件：不纳管、不读（不产生任何记录）。
#[cfg(unix)]
#[test]
fn historical_files_older_than_30_days_are_not_collected() {
    let root = temp_dir("family-historical-cutoff");
    fs::create_dir_all(root.join("state")).expect("create state");
    let old = root.join("old.log");
    let recent = root.join("recent.log");
    fs::write(&old, "old-history\n").expect("write old");
    fs::write(&recent, "recent-history\n").expect("write recent");
    set_mtime_days_ago(&old, 40);
    // 首扫前 1 天就写好：明确是“首扫存量”，不落在 [首扫时刻 - 容差] 的新文件窗口里。
    set_mtime_days_ago(&recent, 1);
    let output = output_path(&root);

    let mut cfg = family_config(&root, &root.join("*.log"));
    cfg.startup_position = StartupPosition::Tail;
    let mut processor = FileFamilyProcessor::new(cfg, FileRecordSink::new(output.clone()));
    let outcome = processor.process_once().expect("process");

    assert_eq!(
        outcome.records_processed, 0,
        "40 天前的文件不采；近期文件首扫 tail 也不采历史"
    );
    assert_eq!(
        outcome.selection_historical, 1,
        "被 30 天过滤掉的文件应计入 historical"
    );
    let state = read_state(&root);
    assert!(
        state
            .files
            .iter()
            .any(|entry| entry.path == recent.display().to_string()),
        "近期文件应被跟踪"
    );
    assert!(
        !state
            .files
            .iter()
            .any(|entry| entry.path == old.display().to_string()),
        "超过 30 天的历史文件不应被跟踪"
    );
}

/// 首扫时因 >30 天被跳过的老文件，之后被写入（mtime 变新）→ 按首扫后新文件 `head` 读整份。
#[test]
fn a_resurrected_old_file_is_read_from_head() {
    let root = temp_dir("family-resurrected");
    fs::create_dir_all(root.join("state")).expect("create state");
    let old = root.join("old.log");
    fs::write(&old, "old-history\n").expect("write old");
    set_mtime_days_ago(&old, 40);
    let output = output_path(&root);

    let mut cfg = family_config(&root, &root.join("*.log"));
    cfg.startup_position = StartupPosition::Tail;
    let mut first = FileFamilyProcessor::new(cfg.clone(), FileRecordSink::new(output.clone()));
    let first_outcome = first.process_once().expect("first");
    assert_eq!(first_outcome.records_processed, 0, "40 天前的文件首次不采");

    // 老文件被写入（复活）：mtime 变新 → 首扫之后才出现 → head 从 0 读整份。
    fs::write(&old, "old-history\nnew-line\n").expect("rewrite old");
    let mut second = FileFamilyProcessor::new(cfg, FileRecordSink::new(output.clone()));
    second.process_once().expect("second");
    let records = read_output_records(&output);
    let bodies: Vec<&str> = records.iter().map(|record| record.body.as_str()).collect();
    assert_eq!(
        bodies,
        vec!["old-history\n", "new-line\n"],
        "复活的老文件按 head 从 0 读整份"
    );
}

/// `first_scan_at` 首次扫描写入、之后重扫不重写（它是“首扫存量”与“新文件”的分界基准）。
#[test]
fn first_scan_at_is_persisted_once() {
    let root = temp_dir("family-first-scan-at");
    fs::create_dir_all(root.join("state")).expect("create state");
    fs::write(root.join("a.log"), "a\n").expect("write a");
    let output = output_path(&root);

    let mut cfg = family_config(&root, &root.join("*.log"));
    cfg.startup_position = StartupPosition::Tail;
    let mut first = FileFamilyProcessor::new(cfg.clone(), FileRecordSink::new(output.clone()));
    first.process_once().expect("first");
    let persisted = read_state(&root).first_scan_at;
    assert!(persisted.is_some(), "首次扫描应写入 first_scan_at");
    let watermark = read_state(&root).first_scan_watermark_ms;
    assert!(
        watermark.is_some(),
        "首次扫描应写入首扫水位（现存文件最新 mtime）"
    );

    let mut second = FileFamilyProcessor::new(cfg, FileRecordSink::new(output.clone()));
    second.process_once().expect("second");
    assert_eq!(
        read_state(&root).first_scan_at,
        persisted,
        "first_scan_at 只写一次，不随重扫变化"
    );
    assert_eq!(
        read_state(&root).first_scan_watermark_ms,
        watermark,
        "首扫水位只写一次，后续重扫不重算"
    );
}

/// 30 天过滤只作用于**未跟踪**文件：已跟踪文件即使 mtime 变老也不会被踢。
#[cfg(unix)]
#[test]
fn a_tracked_file_is_not_dropped_when_its_mtime_ages_past_the_cutoff() {
    let root = temp_dir("family-tracked-aged");
    fs::create_dir_all(root.join("state")).expect("create state");
    let a = root.join("a.log");
    fs::write(&a, "a-old\n").expect("write");
    set_mtime_days_ago(&a, 1);
    let output = output_path(&root);

    let mut cfg = family_config(&root, &root.join("*.log"));
    cfg.startup_position = StartupPosition::Tail;
    let mut first = FileFamilyProcessor::new(cfg.clone(), FileRecordSink::new(output.clone()));
    let first_outcome = first.process_once().expect("first");
    assert_eq!(first_outcome.records_processed, 0, "首扫 tail 不读历史");

    set_mtime_days_ago(&a, 40);
    let mut second = FileFamilyProcessor::new(cfg, FileRecordSink::new(output.clone()));
    let second_outcome = second.process_once().expect("second");
    assert_eq!(second_outcome.records_processed, 0, "没有新数据");
    assert!(
        read_state(&root)
            .files
            .iter()
            .any(|entry| entry.path == a.display().to_string()),
        "已跟踪文件不因 mtime 变老被丢（30 天过滤只作用于未跟踪文件）"
    );
}

/// 老 / 近期存量 / 首扫后新文件混在一个目录：只有「近期存量 tail」与「新文件 head」会被采。
#[cfg(unix)]
#[test]
fn old_recent_and_new_files_are_classified_together() {
    let root = temp_dir("family-mixed-admission");
    fs::create_dir_all(root.join("state")).expect("create state");
    let old = root.join("old.log");
    let recent = root.join("recent.log");
    fs::write(&old, "old-line\n").expect("write old");
    fs::write(&recent, "recent-old\n").expect("write recent");
    set_mtime_days_ago(&old, 40);
    set_mtime_days_ago(&recent, 1);
    let output = output_path(&root);

    let mut cfg = family_config(&root, &root.join("*.log"));
    cfg.startup_position = StartupPosition::Tail;
    let mut first = FileFamilyProcessor::new(cfg.clone(), FileRecordSink::new(output.clone()));
    let first_outcome = first.process_once().expect("first");
    assert_eq!(
        first_outcome.records_processed, 0,
        "首扫：old 跳过、recent tail 不读历史"
    );

    let fresh = root.join("fresh.log");
    fs::write(&fresh, "fresh-line\n").expect("write fresh");
    let mut second = FileFamilyProcessor::new(cfg, FileRecordSink::new(output.clone()));
    second.process_once().expect("second");
    let bodies: Vec<String> = read_output_records(&output)
        .into_iter()
        .map(|record| record.body)
        .collect();
    assert_eq!(
        bodies,
        vec!["fresh-line\n".to_string()],
        "只有首扫之后的新文件按 head 读"
    );

    let state = read_state(&root);
    let tracked = |path: &Path| {
        state
            .files
            .iter()
            .any(|entry| entry.path == path.display().to_string())
    };
    assert!(!tracked(&old), "40 天历史文件不跟踪");
    assert!(tracked(&recent), "近期存量文件被跟踪");
    assert!(tracked(&fresh), "新文件被跟踪");
}

/// 纯函数：位置判定与文档规则一致（存量 / 新出现 / 空首扫 / 超 30 天 / 读不到 mtime）。
#[test]
fn new_file_admission_matches_the_documented_rule() {
    let day = 24 * 60 * 60 * 1000i64;
    let first_scan_at = 1_000_000_000_000i64;
    // 首扫时现存文件里最新 mtime = 水位；文件自己的时钟，不需要墙钟容差。
    let watermark = first_scan_at;
    let now = first_scan_at + 60_000;
    let configured = StartupPosition::Tail;

    // 首扫存量、近期 → 配置值（tail）。
    assert_eq!(
        new_file_admission(
            configured,
            Some(watermark - day),
            Some(first_scan_at),
            Some(watermark),
            now
        ),
        Some(StartupPosition::Tail)
    );
    // 定义水位的那份文件（mtime == 水位）也是首扫存量，不是新文件。
    assert_eq!(
        new_file_admission(
            configured,
            Some(watermark),
            Some(first_scan_at),
            Some(watermark),
            now
        ),
        Some(StartupPosition::Tail),
        "mtime 等于水位 = 首扫时已经存在"
    );
    // 首扫之后新出现（mtime 晚于水位）→ head。
    assert_eq!(
        new_file_admission(
            configured,
            Some(watermark + 1),
            Some(first_scan_at),
            Some(watermark),
            now
        ),
        Some(StartupPosition::Head)
    );
    // 首扫时目录为空（没有水位）→ 之后出现的都算新文件。
    assert_eq!(
        new_file_admission(
            configured,
            Some(watermark - day),
            Some(first_scan_at),
            None,
            now
        ),
        Some(StartupPosition::Head),
        "空首扫：任何后来出现的文件都从 head 读"
    );
    // 首扫存量、超过 30 天 → 不采。
    assert_eq!(
        new_file_admission(
            configured,
            Some(first_scan_at - 31 * day),
            Some(first_scan_at),
            Some(first_scan_at),
            now
        ),
        None
    );
    // 读不到 mtime → 按存量 → 配置值。
    assert_eq!(
        new_file_admission(configured, None, Some(first_scan_at), Some(watermark), now),
        Some(StartupPosition::Tail)
    );
}

/// “首扫之后出现”优先于“超过 30 天”：输入装了很久（水位在 40 天前）时，
/// 一个 35 天前出现、却一直没被纳管的文件仍是**新文件**，要 `head` 读全过程。
///
/// 旧实现按“第几轮被纳入”判定，这种文件会被当成存量 tail（或直接跳过）→ 整份内容丢。
#[test]
fn a_file_that_appeared_after_the_first_scan_is_read_even_if_it_is_old() {
    let day = 24 * 60 * 60 * 1000i64;
    let first_scan_at = 1_000_000_000_000i64;
    let watermark = first_scan_at;
    let now = first_scan_at + 40 * day;

    assert_eq!(
        new_file_admission(
            StartupPosition::Tail,
            Some(watermark + 5 * day),
            Some(first_scan_at),
            Some(watermark),
            now
        ),
        Some(StartupPosition::Head),
        "mtime 晚于首扫水位 = 首扫之后出现 → head，即使它已经 35 天没更新"
    );
}

/// 历史文件不占用 `max_new_files` 的每轮纳管节奏：老文件再多样，也不会把新文件挤出本轮。
#[test]
fn historical_files_do_not_consume_the_new_file_rhythm() {
    let root = temp_dir("family-historical-not-rhythm");
    fs::create_dir_all(root.join("state")).expect("create state");
    // 字典序：老文件在前，只有走完它们才轮到新文件 —— 历史被误算成“新发现”时一测就露。
    for index in 1..=3 {
        let path = root.join(format!("a-old-{index}.log"));
        fs::write(&path, "old\n").expect("write old");
        set_mtime_days_ago(&path, 40);
    }
    for index in 1..=5 {
        fs::write(root.join(format!("b-new-{index}.log")), "new\n").expect("write new");
    }
    let output = output_path(&root);

    let mut cfg = family_config(&root, &root.join("*.log"));
    cfg.startup_position = StartupPosition::Tail;
    cfg.max_files = 32;
    cfg.max_new_files = 3;

    let mut first = FileFamilyProcessor::new(cfg.clone(), FileRecordSink::new(output.clone()));
    let first_outcome = first.process_once().expect("first");
    assert_eq!(
        first_outcome.selection_historical, 3,
        "三个老文件都计入 historical"
    );
    assert_eq!(
        read_state(&root).files.len(),
        3,
        "每轮 3 个的节奏全给了新文件，没有被历史文件占掉"
    );

    let mut second = FileFamilyProcessor::new(cfg, FileRecordSink::new(output.clone()));
    second.process_once().expect("second");
    assert_eq!(
        read_state(&root).files.len(),
        5,
        "下一轮把剩下的 2 个新文件纳管（历史仍不占名额）"
    );
}

/// 历史文件（>30 天）不采，但也不能被算成 `max_files` 触顶的 `refused`。
#[test]
fn historical_files_do_not_count_as_capacity_refused() {
    let root = temp_dir("family-refused-excludes-historical");
    fs::create_dir_all(root.join("state")).expect("create state");
    for name in ["a.log", "b.log", "c.log"] {
        fs::write(root.join(name), "x\n").expect("write recent");
    }
    let old = root.join("z-old.log");
    fs::write(&old, "old\n").expect("write old");
    set_mtime_days_ago(&old, 40);
    let output = output_path(&root);

    let mut cfg = family_config(&root, &root.join("*.log"));
    cfg.startup_position = StartupPosition::Tail;
    cfg.max_files = 3;
    cfg.max_new_files = 10;
    let mut processor = FileFamilyProcessor::new(cfg, FileRecordSink::new(output.clone()));
    let outcome = processor.process_once().expect("process");

    assert_eq!(outcome.selection_historical, 1);
    assert!(
        outcome.capacity.is_none(),
        "历史文件不该被算成 max_files 触顶（refused 应排除它们）"
    );
    assert!(
        !read_state(&root)
            .files
            .iter()
            .any(|entry| entry.path == old.display().to_string()),
        "历史文件不跟踪"
    );
}

/// 真正因 `max_files` 被挡的近期文件才算 `refused`。
#[test]
fn capacity_refused_counts_only_admissible_files() {
    let root = temp_dir("family-refused-exact");
    fs::create_dir_all(root.join("state")).expect("create state");
    for name in ["a.log", "b.log", "c.log", "d.log"] {
        fs::write(root.join(name), "x\n").expect("write");
    }
    let output = output_path(&root);

    let mut cfg = family_config(&root, &root.join("*.log"));
    cfg.startup_position = StartupPosition::Tail;
    cfg.max_files = 3;
    cfg.max_new_files = 10;
    let mut processor = FileFamilyProcessor::new(cfg, FileRecordSink::new(output.clone()));
    let outcome = processor.process_once().expect("process");

    let capacity = outcome.capacity.expect("应触发 max_files 触顶");
    assert_eq!(capacity.tracked, 3);
    assert_eq!(capacity.max_files, 3);
    assert_eq!(
        capacity.refused, 1,
        "4 个近期文件、上限 3：只有 1 个真的因上限被拒"
    );
    assert_eq!(outcome.selection_historical, 0);
}

fn read_state(root: &Path) -> LogCheckpointState {
    read_json(&checkpoint_path(root)).expect("read checkpoint")
}

#[cfg(unix)]
#[test]
fn processes_all_matched_files_with_per_file_checkpoints() {
    let root = temp_dir("family-all");
    fs::create_dir_all(root.join("state")).expect("create state");
    let a = root.join("a.log");
    let b = root.join("b.log");
    fs::write(&a, "a1\na2\n").expect("write a");
    fs::write(&b, "b1\n").expect("write b");
    fs::write(root.join("ignore.txt"), "x\n").expect("write ignore");
    let output = output_path(&root);

    let mut cfg = family_config(&root, &root.join("*.log"));
    cfg.startup_position = StartupPosition::Head;
    let mut processor = FileFamilyProcessor::new(cfg, FileRecordSink::new(output.clone()));
    let outcome = processor.process_once().expect("process");

    let records = read_output_records(&output);
    let state = read_state(&root);
    let mut sources: Vec<&str> = records
        .iter()
        .map(|record| record.source_path.as_str())
        .collect();
    sources.sort();
    sources.dedup();

    assert_eq!(outcome.records_processed, 3);
    assert_eq!(records.len(), 3);
    assert_eq!(
        sources,
        vec![a.display().to_string(), b.display().to_string()]
    );
    assert_eq!(state.files.len(), 2);
    assert_eq!(
        state
            .files
            .iter()
            .find(|entry| entry.path == a.display().to_string())
            .expect("a checkpoint")
            .checkpoint_offset,
        "a1\na2\n".len() as u64
    );
    assert_eq!(
        state
            .files
            .iter()
            .find(|entry| entry.path == b.display().to_string())
            .expect("b checkpoint")
            .checkpoint_offset,
        "b1\n".len() as u64
    );
}

#[test]
fn first_scan_tail_skips_existing_content_then_reads_new_lines() {
    let root = temp_dir("family-first-tail");
    fs::create_dir_all(root.join("state")).expect("create state");
    let file = root.join("a.log");
    fs::write(&file, "old\n").expect("write");
    let output = output_path(&root);

    let mut cfg = family_config(&root, &root.join("*.log"));
    cfg.startup_position = StartupPosition::Tail;
    let mut first = FileFamilyProcessor::new(cfg.clone(), FileRecordSink::new(output.clone()));
    let first_outcome = first.process_once().expect("first");
    assert_eq!(first_outcome.records_processed, 0);
    assert_eq!(
        read_state(&root).files[0].checkpoint_offset,
        "old\n".len() as u64
    );

    fs::write(&file, "old\nnew\n").expect("append");
    let mut second = FileFamilyProcessor::new(cfg, FileRecordSink::new(output.clone()));
    let second_outcome = second.process_once().expect("second");
    let records = read_output_records(&output);
    assert_eq!(second_outcome.records_processed, 1);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].body, "new\n");
}

#[test]
fn a_file_discovered_after_the_first_scan_is_read_from_head() {
    // D10：重启 / 运行中新出现的文件从 head 读，停机期间的日志不能整段丢。
    let root = temp_dir("family-new-head");
    fs::create_dir_all(root.join("state")).expect("create state");
    fs::write(root.join("a.log"), "a-old\n").expect("write a");
    // a.log 是首扫时唯一的文件 → 它是首扫水位。
    // 把它的 mtime 拉开，否则测试里 a/b 两个写入落在同一个粗粒度 mtime tick（Linux 常见
    // 1–10ms），水位相等会把“后来出现的 b.log”判成存量 —— 那是测试自己撞边界，不是语义。
    set_mtime_days_ago(&root.join("a.log"), 1);
    let output = output_path(&root);

    let mut cfg = family_config(&root, &root.join("*.log"));
    cfg.startup_position = StartupPosition::Tail;
    let mut first = FileFamilyProcessor::new(cfg.clone(), FileRecordSink::new(output.clone()));
    first.process_once().expect("first");
    assert_eq!(read_state(&root).files.len(), 1);

    // 模拟“停机期间新建的文件”：它没有 checkpoint，但 input 已经跑过。
    fs::write(root.join("b.log"), "b-existing\n").expect("write b");
    let mut second = FileFamilyProcessor::new(cfg, FileRecordSink::new(output.clone()));
    let outcome = second.process_once().expect("second");
    let records = read_output_records(&output);
    assert_eq!(outcome.records_processed, 1);
    assert_eq!(records.last().expect("record").body, "b-existing\n");
}

#[cfg(unix)]
#[test]
fn symlink_rotation_drains_real_tail_and_follows_new_file() {
    let root = temp_dir("family-symlink-rotate");
    fs::create_dir_all(root.join("state")).expect("create state");
    let pods = root.join("pods");
    let containers = root.join("containers");
    fs::create_dir_all(&pods).expect("create pods");
    fs::create_dir_all(&containers).expect("create containers");
    let real = pods.join("0.log");
    let rotated = pods.join("0.log.1");
    fs::write(&real, "first\n").expect("write real");
    let link = containers.join("app.log");
    std::os::unix::fs::symlink(&real, &link).expect("symlink");
    let output = output_path(&root);

    let mut cfg = family_config(&root, &containers.join("*.log"));
    cfg.startup_position = StartupPosition::Head;
    let mut first = FileFamilyProcessor::new(cfg.clone(), FileRecordSink::new(output.clone()));
    first.process_once().expect("first");

    // 真实路径要落盘：轮转发生在 pods/，不是 containers/。
    let state = read_state(&root);
    let entry = state
        .files
        .iter()
        .find(|entry| entry.path == link.display().to_string())
        .expect("symlink checkpoint");
    // `real_path` 是 **canonicalize 之后**的路径：macOS 上 `/var` 是 `/private/var` 的软链，
    // 断言必须比真实路径，不能比 `temp_dir()` 拼出来的字面量。
    assert_eq!(
        entry.real_path,
        fs::canonicalize(&real)
            .expect("canonicalize real")
            .display()
            .to_string()
    );

    // kubelet 风格的轮转：真实文件改名，symlink 仍指向原路径（现在指向新文件）。
    fs::rename(&real, &rotated).expect("rotate real");
    fs::write(&rotated, "first\nold-tail\n").expect("append old tail");
    fs::write(&real, "second\n").expect("write new active");
    let mut second = FileFamilyProcessor::new(cfg, FileRecordSink::new(output.clone()));
    let outcome = second.process_once().expect("second");

    let records = read_output_records(&output);
    assert!(outcome.rotated);
    assert_eq!(
        records
            .iter()
            .map(|record| record.body.as_str())
            .collect::<Vec<_>>(),
        vec!["first\n", "old-tail\n", "second\n"]
    );
    // 旧文件读完即释放；活动文件仍按 symlink 路径记账。
    let state = read_state(&root);
    let active = state
        .files
        .iter()
        .find(|entry| entry.path == link.display().to_string())
        .expect("active checkpoint");
    assert_eq!(active.checkpoint_offset, "second\n".len() as u64);
}

#[test]
fn per_file_multiline_pending_does_not_cross_files() {
    let root = temp_dir("family-multiline");
    fs::create_dir_all(root.join("state")).expect("create state");
    let a = root.join("a.log");
    let b = root.join("b.log");
    fs::write(&a, "a1\n  a-cont\n").expect("write a");
    fs::write(&b, "b1\n  b-cont\n").expect("write b");
    let output = output_path(&root);

    let mut cfg = family_config(&root, &root.join("*.log"));
    cfg.startup_position = StartupPosition::Head;
    cfg.multiline_mode = MultilineMode::IndentedContinuation;
    let mut first = FileFamilyProcessor::new(cfg.clone(), FileRecordSink::new(output.clone()));
    first.process_once().expect("first");

    // 两个文件各自挂着一个未封口块，不能共用一份。
    let state = read_state(&root);
    assert_eq!(state.files.len(), 2);
    assert!(
        state
            .files
            .iter()
            .all(|entry| entry.pending_multiline.is_some())
    );

    // 各追加一条非缩进行：两个块分别封口，不能粘成一条。
    fs::write(&a, "a1\n  a-cont\na-next\n").expect("append a");
    fs::write(&b, "b1\n  b-cont\nb-next\n").expect("append b");
    let mut second = FileFamilyProcessor::new(cfg, FileRecordSink::new(output.clone()));
    let outcome = second.process_once().expect("second");
    let records = read_output_records(&output);
    let mut bodies: Vec<&str> = records.iter().map(|record| record.body.as_str()).collect();
    bodies.sort();

    assert_eq!(outcome.records_processed, 2);
    assert_eq!(bodies, vec!["a1\n  a-cont\n", "b1\n  b-cont\n"]);
}

#[test]
fn max_new_files_caps_discovery_per_tick() {
    let root = temp_dir("family-max-new");
    fs::create_dir_all(root.join("state")).expect("create state");
    for index in 0..5 {
        fs::write(root.join(format!("{index}.log")), "x\n").expect("write");
    }
    let output = output_path(&root);

    let mut cfg = family_config(&root, &root.join("*.log"));
    cfg.startup_position = StartupPosition::Head;
    cfg.max_new_files = 2;
    cfg.max_files = 10;

    let mut first = FileFamilyProcessor::new(cfg.clone(), FileRecordSink::new(output.clone()));
    assert_eq!(first.process_once().expect("first").records_processed, 2);
    assert_eq!(read_state(&root).files.len(), 2);

    let mut second = FileFamilyProcessor::new(cfg.clone(), FileRecordSink::new(output.clone()));
    assert_eq!(second.process_once().expect("second").records_processed, 2);
    assert_eq!(read_state(&root).files.len(), 4);

    let mut third = FileFamilyProcessor::new(cfg, FileRecordSink::new(output.clone()));
    assert_eq!(third.process_once().expect("third").records_processed, 1);
    assert_eq!(read_state(&root).files.len(), 5);
}

#[test]
fn max_files_keeps_tracked_files_and_refuses_new_ones() {
    let root = temp_dir("family-max-files");
    fs::create_dir_all(root.join("state")).expect("create state");
    for index in 0..3 {
        fs::write(root.join(format!("{index}.log")), "x\n").expect("write");
    }
    let output = output_path(&root);

    let mut cfg = family_config(&root, &root.join("*.log"));
    cfg.startup_position = StartupPosition::Head;
    cfg.max_files = 2;
    cfg.max_new_files = 10;

    let mut first = FileFamilyProcessor::new(cfg.clone(), FileRecordSink::new(output.clone()));
    let first_outcome = first.process_once().expect("first");
    assert_eq!(first_outcome.records_processed, 2);
    // 触顶要如实报出来：拒绝了多少、当前跟踪多少、上限多少。
    let capacity = first_outcome.capacity.as_ref().expect("capacity report");
    assert_eq!(capacity.max_files, 2);
    assert_eq!(capacity.tracked, 2);
    assert_eq!(capacity.refused, 1);

    let mut second = FileFamilyProcessor::new(cfg, FileRecordSink::new(output.clone()));
    let second_outcome = second.process_once().expect("second");
    assert_eq!(second_outcome.records_processed, 0);
    assert_eq!(
        second_outcome
            .capacity
            .as_ref()
            .expect("still over the cap")
            .refused,
        1
    );
    assert_eq!(read_state(&root).files.len(), 2);
}

#[test]
fn no_match_is_not_an_error() {
    let root = temp_dir("family-no-match");
    fs::create_dir_all(root.join("state")).expect("create state");
    let output = output_path(&root);

    let cfg = family_config(&root, &root.join("*.log"));
    let mut processor = FileFamilyProcessor::new(cfg, FileRecordSink::new(output));
    let outcome = processor.process_once().expect("must not fail");
    assert_eq!(outcome.records_processed, 0);
    assert!(read_state(&root).files.is_empty());
}

#[test]
fn a_directory_target_reads_nested_files() {
    // 目录目标递归：`host/YYYY/MM/DD/*.log` 这种现场形状要能整棵采到。
    let root = temp_dir("family-dir");
    fs::create_dir_all(root.join("state")).expect("create state");
    let nested = root
        .join("api.example.com")
        .join("2026")
        .join("12")
        .join("02");
    fs::create_dir_all(&nested).expect("create nested");
    fs::write(root.join("a.log"), "a\n").expect("write a");
    fs::write(nested.join("b.log"), "b\n").expect("write b");
    let output = output_path(&root);

    let mut cfg = family_config(&root, &root);
    cfg.startup_position = StartupPosition::Head;
    let mut processor = FileFamilyProcessor::new(cfg, FileRecordSink::new(output.clone()));
    let outcome = processor.process_once().expect("process");

    assert_eq!(outcome.records_processed, 2);
    let bodies: Vec<String> = read_output_records(&output)
        .into_iter()
        .map(|record| record.body)
        .collect();
    assert_eq!(bodies, vec!["a\n".to_string(), "b\n".to_string()]);
}

#[test]
fn a_directory_target_with_suffixes_reads_only_matching_regular_files() {
    // 自定义采集目录（`/data/logs/myproj` 那种）：目录里混着非日志文件与子目录，
    // 递归后只采命中后缀的**普通文件**；FIFO / 断链一律不采、也不报错。
    let root = temp_dir("family-dir-suffixes");
    fs::create_dir_all(root.join("state")).expect("create state");
    fs::create_dir_all(root.join("archive")).expect("create archive");
    fs::write(root.join("app.log"), "app\n").expect("write app");
    fs::write(root.join("worker.LOG"), "upper\n").expect("write upper");
    fs::write(root.join("app.log.1"), "rotated\n").expect("write rotated");
    fs::write(root.join("dump.bin"), "bin\n").expect("write bin");
    fs::write(root.join("archive").join("old.log"), "old\n").expect("write old");
    #[cfg(unix)]
    {
        let fifo = root.join("pipe.log");
        let c_path = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        // SAFETY: 只创建一个临时目录里的 FIFO。
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
        std::os::unix::fs::symlink(root.join("missing.log"), root.join("broken.log"))
            .expect("symlink broken");
    }
    let output = output_path(&root);

    let mut cfg = family_config(&root, &root);
    cfg.startup_position = StartupPosition::Head;
    cfg.suffixes = vec!["log".to_string()];
    let mut processor = FileFamilyProcessor::new(cfg, FileRecordSink::new(output.clone()));
    let outcome = processor.process_once().expect("process");

    // `app.log` 与子目录里的 `archive/old.log`；`worker.LOG` 大小写不命中，
    // `app.log.1` 不是完整后缀，FIFO / 断链都不是普通文件。
    assert_eq!(outcome.records_processed, 2);
    let bodies: Vec<String> = read_output_records(&output)
        .into_iter()
        .map(|record| record.body)
        .collect();
    assert_eq!(bodies, vec!["app\n".to_string(), "old\n".to_string()]);
    // checkpoint 里也只该有这两条：后缀剔掉的不管是不是普通文件，都不进跟踪集。
    let tracked: Vec<String> = read_state(&root)
        .files
        .iter()
        .map(|entry| entry.path.clone())
        .collect();
    assert_eq!(
        tracked,
        vec![
            root.join("app.log").display().to_string(),
            root.join("archive").join("old.log").display().to_string(),
        ]
    );
}

/// 递归出来的文件走同一条 30 天规则：旧的跳过并计入 `historical`，近的 tail。
#[test]
fn nested_historical_files_are_skipped_and_counted() {
    let root = temp_dir("family-nested-historical");
    fs::create_dir_all(root.join("state")).expect("create state");
    let data = root.join("data");
    let old_dir = data.join("host-a").join("2026").join("01").join("01");
    let recent_dir = data.join("host-b").join("2026").join("12").join("02");
    fs::create_dir_all(&old_dir).expect("create old dir");
    fs::create_dir_all(&recent_dir).expect("create recent dir");
    let old = old_dir.join("access.log");
    let recent = recent_dir.join("access.log");
    fs::write(&old, "old\n").expect("write old");
    fs::write(&recent, "recent\n").expect("write recent");
    set_mtime_days_ago(&old, 40);
    set_mtime_days_ago(&recent, 1);
    let output = output_path(&root);

    let mut cfg = family_config(&root, &data);
    cfg.startup_position = StartupPosition::Tail;
    let outcome = FileFamilyProcessor::new(cfg, FileRecordSink::new(output))
        .process_once()
        .expect("process");

    assert_eq!(outcome.records_processed, 0, "首扫 tail 不读存量");
    assert_eq!(
        outcome.selection_historical, 1,
        "40 天前的嵌套文件必须计入 historical"
    );
    let tracked: Vec<String> = read_state(&root)
        .files
        .iter()
        .map(|entry| entry.path.clone())
        .collect();
    assert_eq!(tracked, vec![recent.display().to_string()]);
}

/// 首扫之后在同一日期目录里新出现的文件 → 首扫后新文件 → 从 head 读。
#[test]
fn a_new_file_in_a_nested_directory_is_read_from_head() {
    let root = temp_dir("family-nested-new");
    fs::create_dir_all(root.join("state")).expect("create state");
    let data = root.join("data");
    let day_dir = data
        .join("api.example.com")
        .join("2026")
        .join("12")
        .join("02");
    fs::create_dir_all(&day_dir).expect("create day dir");
    let first = day_dir.join("access_15.log");
    fs::write(&first, "old\n").expect("write first");
    // 拉开 mtime：避免两个写入落在同一个粗粒度 tick（见首扫水位用例）。
    set_mtime_days_ago(&first, 1);
    let output = output_path(&root);

    let mut cfg = family_config(&root, &data);
    cfg.startup_position = StartupPosition::Tail;
    let mut first_run = FileFamilyProcessor::new(cfg.clone(), FileRecordSink::new(output.clone()));
    assert_eq!(
        first_run.process_once().expect("first").records_processed,
        0
    );

    // 回归现场的关键路径：同一天里轮转出来的新文件，必须能发现并从 head 读。
    fs::write(day_dir.join("access_16.log"), "new\n").expect("write new");
    let mut second_run = FileFamilyProcessor::new(cfg, FileRecordSink::new(output.clone()));
    assert_eq!(
        second_run.process_once().expect("second").records_processed,
        1
    );
    assert_eq!(read_output_records(&output)[0].body, "new\n");
}

#[test]
fn tightening_suffixes_stops_reading_an_already_tracked_growing_file() {
    // 与 `tightening_filters_...` 同一条纪律：后缀收紧后，已跟踪且**还在增长**的文件
    // 必须当轮就停 —— 靠“排空到 EOF”永远排不完（日志一直在写）。
    let root = temp_dir("family-suffix-drop");
    fs::create_dir_all(root.join("state")).expect("create state");
    let kept = root.join("app.log");
    let dropped = root.join("app.txt");
    fs::write(&kept, "k1\n").expect("write kept");
    fs::write(&dropped, "d1\n").expect("write dropped");
    let output = output_path(&root);

    let mut cfg = family_config(&root, &root);
    cfg.startup_position = StartupPosition::Head;
    // 第一轮：不筛后缀 → 两个都进跟踪集。
    let mut first = FileFamilyProcessor::new(cfg.clone(), FileRecordSink::new(output.clone()));
    assert_eq!(first.process_once().expect("first").records_processed, 2);
    assert_eq!(read_state(&root).files.len(), 2);

    // 第二轮：收紧后缀，同时被剔的那个文件**又长了**。
    cfg.suffixes = vec!["log".to_string()];
    fs::write(&dropped, "d1\nd2\n").expect("append dropped");
    let mut second = FileFamilyProcessor::new(cfg.clone(), FileRecordSink::new(output.clone()));
    let outcome = second.process_once().expect("second");
    assert_eq!(outcome.records_processed, 0, "后缀不再命中后不该再读它");
    let bodies: Vec<String> = read_output_records(&output)
        .into_iter()
        .map(|record| record.body)
        .collect();
    assert!(!bodies.iter().any(|body| body == "d2\n"), "{bodies:?}");

    // checkpoint 也要放掉：否则状态里永远挂着一条没人读的文件。
    let tracked: Vec<String> = read_state(&root)
        .files
        .iter()
        .map(|entry| entry.path.clone())
        .collect();
    assert_eq!(tracked, vec![kept.display().to_string()]);
}

#[cfg(unix)]
#[test]
fn a_deleted_tracked_file_is_skipped_not_failed() {
    let root = temp_dir("family-deleted");
    fs::create_dir_all(root.join("state")).expect("create state");
    let file = root.join("a.log");
    fs::write(&file, "a\n").expect("write");
    let output = output_path(&root);

    let mut cfg = family_config(&root, &root.join("*.log"));
    cfg.startup_position = StartupPosition::Head;
    let mut first = FileFamilyProcessor::new(cfg.clone(), FileRecordSink::new(output.clone()));
    first.process_once().expect("first");

    fs::remove_file(&file).expect("remove");
    let mut second = FileFamilyProcessor::new(cfg, FileRecordSink::new(output));
    let outcome = second.process_once().expect("deleted file must not fail");
    assert_eq!(outcome.records_processed, 0);
}

/// 站点现场（`10.168.1.145`）：`ContainerWorkload` 面恒 `failed`，
/// detail 是 `/var/log/containers/*.log: No such file or directory`。
///
/// 根因不是「容器日志读不了」：checkpoint 里留着几条指向**已被 k8s 回收的 pod 目录**
/// 的轮转日志（带未封口块 → 每轮都进工作集）→ `read_dir(父目录)` 抛 `ENOENT` →
/// 被当成整个文件族的失败。本机确实没有这个文件，不该报错，条目也不该留着。
#[test]
fn a_checkpoint_under_a_deleted_directory_is_flushed_and_forgotten() {
    let root = temp_dir("family-gone-dir");
    fs::create_dir_all(root.join("state")).expect("create state");
    let output = output_path(&root);

    // pod 目录已经不在了，checkpoint 还指着它里面的轮转日志。
    let gone = root
        .join("pods")
        .join("default_wparse-0")
        .join("wparse")
        .join("0.log.20261202-161910");
    let mut state =
        LogCheckpointState::new("input-app".to_string(), "2026-12-03T00:00:00Z".to_string());
    state.files.push(tracked(
        &gone.display().to_string(),
        0,
        Some(4096),
        true,
        None,
    ));
    write_json_atomic(&checkpoint_path(&root), &state).expect("seed");

    let mut cfg = family_config(&root, &root.join("*.log"));
    cfg.startup_position = StartupPosition::Head;
    let mut processor = FileFamilyProcessor::new(cfg.clone(), FileRecordSink::new(output.clone()));
    let outcome = processor
        .process_once()
        .expect("a vanished directory must not fail the whole family");

    // 手里那条未封口块按到期封口交出去，不能跟着丢。
    let records = read_output_records(&output);
    assert_eq!(
        records
            .iter()
            .map(|record| record.body.as_str())
            .collect::<Vec<_>>(),
        vec!["line\n"]
    );
    assert_eq!(outcome.records_processed, 1);

    // 条目必须被摘掉：留着它下一轮还会因为「有未封口块」重新进工作集，
    // 每轮对着一个不存在的路径白读一次 —— 现场就是在这里每轮红一次。
    let state = read_state(&root);
    assert!(state.files.is_empty(), "{:?}", state.files);

    // 再跑一轮：同一个现场必须彻底安静。
    let mut second = FileFamilyProcessor::new(cfg, FileRecordSink::new(output.clone()));
    let outcome = second.process_once().expect("second round must be quiet");
    assert_eq!(outcome.records_processed, 0);
    assert_eq!(read_output_records(&output).len(), 1, "不得重复投递");

    let _ = fs::remove_dir_all(&root);
}

/// 同上，但条目是「有积压」（`offset < last_size`）而不是未封口块。
///
/// 两种标记都会让条目**每轮必读**（见 `collect_family_batch` 的 `protected`），
/// 所以两条路径都得验：不报错、且条目被清掉。
#[test]
fn a_checkpoint_under_a_deleted_directory_with_backlog_is_forgotten() {
    let root = temp_dir("family-gone-dir-backlog");
    fs::create_dir_all(root.join("state")).expect("create state");
    let output = output_path(&root);

    let gone = root.join("pods").join("gone").join("0.log.1");
    let mut state =
        LogCheckpointState::new("input-app".to_string(), "2026-12-03T00:00:00Z".to_string());
    state.files.push(tracked(
        &gone.display().to_string(),
        0,
        Some(4096),
        false,
        None,
    ));
    write_json_atomic(&checkpoint_path(&root), &state).expect("seed");

    let mut cfg = family_config(&root, &root.join("*.log"));
    cfg.startup_position = StartupPosition::Head;
    let mut processor = FileFamilyProcessor::new(cfg, FileRecordSink::new(output.clone()));
    let outcome = processor
        .process_once()
        .expect("a vanished directory must not fail the whole family");

    assert_eq!(outcome.records_processed, 0);
    let state = read_state(&root);
    assert!(state.files.is_empty(), "{:?}", state.files);

    let _ = fs::remove_dir_all(&root);
}

#[cfg(unix)]
#[test]
fn exclude_globs_keep_matching_files_out_of_the_family() {
    let root = temp_dir("family-exclude");
    fs::create_dir_all(root.join("state")).expect("create state");
    let a = root.join("a.log");
    let b = root.join("b.log");
    let skipped = root.join("skip-1.log");
    fs::write(&a, "a\n").expect("write a");
    fs::write(&b, "b\n").expect("write b");
    fs::write(&skipped, "skipped\n").expect("write skipped");
    let output = output_path(&root);

    let mut cfg = family_config(&root, &root.join("*.log"));
    cfg.startup_position = StartupPosition::Head;
    cfg.exclude_globs = vec![format!("{}/skip-*.log", root.display())];

    let mut first = FileFamilyProcessor::new(cfg.clone(), FileRecordSink::new(output.clone()));
    let outcome = first.process_once().expect("first");
    assert_eq!(outcome.records_processed, 2);

    let state = read_state(&root);
    let mut tracked: Vec<&str> = state
        .files
        .iter()
        .map(|entry| entry.path.as_str())
        .collect();
    tracked.sort();
    assert_eq!(
        tracked,
        vec![a.display().to_string(), b.display().to_string()]
    );

    // 被排除的文件不仅本轮不读，也不会在后续轮次里“补”回来。
    let mut second = FileFamilyProcessor::new(cfg, FileRecordSink::new(output.clone()));
    assert_eq!(second.process_once().expect("second").records_processed, 0);
    let bodies: Vec<String> = read_output_records(&output)
        .into_iter()
        .map(|record| record.body)
        .collect();
    assert!(!bodies.iter().any(|body| body == "skipped\n"), "{bodies:?}");
}

#[cfg(unix)]
#[test]
fn an_input_level_pending_block_is_migrated_onto_its_file() {
    // 旧状态（单文件 input）把未封口块存在 input 级；文件族接管后要把它接到对应文件，
    // 否则那条块会在第一次 `commit_family_state` 里被清掉。
    let root = temp_dir("family-migrate-pending");
    fs::create_dir_all(root.join("state")).expect("create state");
    let file = root.join("a.log");
    fs::write(&file, "a1\n  a-cont\n").expect("write");
    let output = output_path(&root);

    let mut cfg = family_config(&root, &root.join("*.log"));
    cfg.startup_position = StartupPosition::Head;
    cfg.multiline_mode = MultilineMode::IndentedContinuation;
    let mut first = FileFamilyProcessor::new(cfg.clone(), FileRecordSink::new(output.clone()));
    assert_eq!(first.process_once().expect("first").records_processed, 0);

    // 把逐文件的块搬回 input 级，模拟旧版 checkpoint 的存储形式。
    let mut state = read_state(&root);
    let pending = state
        .files
        .iter_mut()
        .find(|entry| entry.path == file.display().to_string())
        .expect("file checkpoint")
        .pending_multiline
        .take()
        .expect("pending block");
    state.pending_multiline = Some(pending);
    write_json_atomic(&checkpoint_path(&root), &state).expect("write legacy state");

    fs::write(&file, "a1\n  a-cont\na-next\n").expect("append");
    let mut second = FileFamilyProcessor::new(cfg, FileRecordSink::new(output.clone()));
    let outcome = second.process_once().expect("second");
    let records = read_output_records(&output);

    assert_eq!(outcome.records_processed, 1);
    assert_eq!(records[0].body, "a1\n  a-cont\n");
    // 迁移后 input 级不再持有块；新的未封口块挂回文件。
    let state = read_state(&root);
    assert!(state.pending_multiline.is_none());
    assert!(
        state
            .files
            .iter()
            .find(|entry| entry.path == file.display().to_string())
            .expect("file checkpoint")
            .pending_multiline
            .is_some()
    );
}

#[cfg(unix)]
#[test]
fn the_read_budget_is_shared_across_files_in_one_tick() {
    // 本轮预算耗尽时，后面的文件一轮不读、也**不能**留下 offset=0 的 checkpoint，
    // 否则那些文件的内容会被当成“已读过”永久跳过。
    let root = temp_dir("family-budget");
    fs::create_dir_all(root.join("state")).expect("create state");
    for index in 0..3 {
        fs::write(root.join(format!("{index}.log")), "x\n").expect("write");
    }
    let output = output_path(&root);

    let mut cfg = family_config(&root, &root.join("*.log"));
    cfg.startup_position = StartupPosition::Head;
    cfg.read_limits = ReadLimits::new(1_048_576, 4_194_304, 2);

    let mut first = FileFamilyProcessor::new(cfg.clone(), FileRecordSink::new(output.clone()));
    assert_eq!(first.process_once().expect("first").records_processed, 2);
    let state = read_state(&root);
    assert_eq!(state.files.len(), 2);
    assert!(
        !state
            .files
            .iter()
            .any(|entry| entry.path == root.join("2.log").display().to_string()),
        "预算耗尽的文件不得留下 checkpoint"
    );

    let mut second = FileFamilyProcessor::new(cfg, FileRecordSink::new(output.clone()));
    assert_eq!(second.process_once().expect("second").records_processed, 1);
    let state = read_state(&root);
    assert_eq!(state.files.len(), 3);
    assert_eq!(
        state
            .files
            .iter()
            .find(|entry| entry.path == root.join("2.log").display().to_string())
            .expect("2.log checkpoint")
            .checkpoint_offset,
        "x\n".len() as u64
    );
}

#[test]
fn a_file_appearing_after_an_empty_first_scan_is_read_from_head() {
    // 首次扫描时目录还是空的（新装的机器、容器目录还没建）：那不是「首装 tail」的场景，
    // 之后出现的文件属于 D10 的「运行中/重启后新文件」，要从 head 读。
    let root = temp_dir("family-empty-first-scan");
    fs::create_dir_all(root.join("state")).expect("create state");
    let output = output_path(&root);

    let mut cfg = family_config(&root, &root.join("*.log"));
    cfg.startup_position = StartupPosition::Tail;
    let mut first = FileFamilyProcessor::new(cfg.clone(), FileRecordSink::new(output.clone()));
    assert_eq!(first.process_once().expect("first").records_processed, 0);

    fs::write(root.join("a.log"), "existing\n").expect("write");
    let mut second = FileFamilyProcessor::new(cfg, FileRecordSink::new(output.clone()));
    assert_eq!(second.process_once().expect("second").records_processed, 1);
    assert_eq!(read_output_records(&output)[0].body, "existing\n");
}

#[test]
fn an_idle_tick_does_not_rewrite_the_checkpoint_file() {
    // 未被扫描、也没有新行的 tick 不应该重写状态盘：
    // 512 个文件的全量状态每 3s 重写一次是数 GB/天的写放大。
    let root = temp_dir("family-idle-no-rewrite");
    fs::create_dir_all(root.join("state")).expect("create state");
    fs::write(root.join("a.log"), "a1\n").expect("write");
    let output = output_path(&root);

    let mut cfg = family_config(&root, &root.join("*.log"));
    cfg.startup_position = StartupPosition::Head;
    // 不让第 2/3 个 tick 重扫：只有「扫描」本身才会改状态。
    cfg.rescan_interval_ms = 60_000;
    let mut first = FileFamilyProcessor::new(cfg.clone(), FileRecordSink::new(output.clone()));
    assert_eq!(first.process_once().expect("first").records_processed, 1);
    let after_first = fs::read(checkpoint_path(&root)).expect("read checkpoint");

    let mut second = FileFamilyProcessor::new(cfg.clone(), FileRecordSink::new(output.clone()));
    assert_eq!(second.process_once().expect("second").records_processed, 0);
    let after_second = fs::read(checkpoint_path(&root)).expect("read checkpoint");
    assert_eq!(after_first, after_second, "空闲 tick 不应重写 checkpoint");

    // 真的追加了内容才写。
    fs::write(root.join("a.log"), "a1\na2\n").expect("append");
    let mut third = FileFamilyProcessor::new(cfg, FileRecordSink::new(output.clone()));
    assert_eq!(third.process_once().expect("third").records_processed, 1);
    let after_third = fs::read(checkpoint_path(&root)).expect("read checkpoint");
    assert_ne!(after_second, after_third, "有进展就要落盘");
}

#[cfg(unix)]
#[test]
fn a_rotation_while_stopped_is_drained_on_the_next_start() {
    // 停机期间发生轮转：checkpoint 指着旧 inode。重启后必须先按真实路径把旧文件尾巴读完。
    let root = temp_dir("family-rotation-while-stopped");
    fs::create_dir_all(root.join("state")).expect("create state");
    let active = root.join("app.log");
    let rotated = root.join("app.log.1");
    fs::write(&active, "first\n").expect("write");
    let output = output_path(&root);

    let mut cfg = family_config(&root, &root.join("app.log"));
    cfg.startup_position = StartupPosition::Head;
    let mut first = FileFamilyProcessor::new(cfg.clone(), FileRecordSink::new(output.clone()));
    assert_eq!(first.process_once().expect("first").records_processed, 1);

    // 停机期间：改名 + 新主文件（文件名不匹配 glob，只有 app.log 在跟踪集里）。
    fs::rename(&active, &rotated).expect("rotate");
    fs::write(&rotated, "first\nold-tail\n").expect("write old tail");
    fs::write(&active, "second\n").expect("write new active");

    let mut second = FileFamilyProcessor::new(cfg, FileRecordSink::new(output.clone()));
    let outcome = second.process_once().expect("second");
    assert!(outcome.rotated);
    let bodies: Vec<String> = read_output_records(&output)
        .into_iter()
        .map(|record| record.body)
        .collect();
    assert_eq!(bodies, vec!["first\n", "old-tail\n", "second\n"]);
}

#[test]
fn a_truncated_file_flushes_its_pending_block_before_reading_from_zero() {
    // copytruncate：文件被截断后同一个 inode 从头写。旧块要先封口，再从 0 读新内容。
    // 前 32 字节保持不变（= 指纹相同），尾部变化靠 checkpoint probe 判定为「截断」。
    const PREFIX: &str = "0123456789abcdef0123456789abcde\n"; // 32 字节
    let root = temp_dir("family-truncate");
    fs::create_dir_all(root.join("state")).expect("create state");
    let file = root.join("a.log");
    fs::write(&file, format!("{PREFIX}  cont\n")).expect("write");
    let output = output_path(&root);

    let mut cfg = family_config(&root, &root.join("*.log"));
    cfg.startup_position = StartupPosition::Head;
    cfg.multiline_mode = MultilineMode::IndentedContinuation;
    let mut first = FileFamilyProcessor::new(cfg.clone(), FileRecordSink::new(output.clone()));
    assert_eq!(first.process_once().expect("first").records_processed, 0);

    fs::write(&file, format!("{PREFIX}  cont2\n")).expect("truncate and rewrite");
    let mut second = FileFamilyProcessor::new(cfg, FileRecordSink::new(output.clone()));
    let outcome = second.process_once().expect("second");
    assert!(outcome.truncated, "{outcome:?}");
    // 旧块封口交出去；新内容成为新的未封口块。
    let records = read_output_records(&output);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].body, format!("{PREFIX}  cont\n"));
    let state = read_state(&root);
    assert_eq!(state.files.len(), 1);
    assert_eq!(
        state.files[0]
            .pending_multiline
            .as_ref()
            .expect("new pending")
            .record
            .body,
        format!("{PREFIX}  cont2\n")
    );
}

#[test]
fn an_orphan_input_level_pending_block_is_flushed_not_dropped() {
    // 旧状态里 input 级块指向的文件条目已经不在（被清过）：不能只是把它丢掉，
    // 否则那段日志会随着本轮 `commit_family_state` 的清理无声消失。
    let root = temp_dir("family-orphan-pending");
    fs::create_dir_all(root.join("state")).expect("create state");
    let output = output_path(&root);

    let mut state = LogCheckpointState::new("input-app".to_string(), "2026-04-13T00:00:00Z".into());
    state.pending_multiline = Some(PendingMultilineState {
        source_path: root.join("gone.log").display().to_string(),
        last_updated_at: "2026-04-13T00:00:00Z".to_string(),
        record: Record {
            body: "orphan\n".to_string(),
            start_offset: 0,
            end_offset: 7,
            lines: 1,
            completion: records::Completion::Boundary,
        },
    });
    write_json_atomic(&checkpoint_path(&root), &state).expect("write legacy state");

    let mut cfg = family_config(&root, &root.join("*.log"));
    cfg.startup_position = StartupPosition::Head;
    let mut processor = FileFamilyProcessor::new(cfg, FileRecordSink::new(output.clone()));
    let outcome = processor.process_once().expect("process");

    assert_eq!(outcome.records_processed, 1);
    let records = read_output_records(&output);
    assert_eq!(records[0].body, "orphan\n");
    assert_eq!(
        records[0].source_path,
        root.join("gone.log").display().to_string()
    );
    let state = read_state(&root);
    assert!(state.pending_multiline.is_none());
}

#[cfg(unix)]
#[test]
fn one_unreadable_file_does_not_block_the_rest_of_the_family() {
    // 一个 000 权限的文件读不了，不能把同目录其它文件一起卡住：
    // 本轮读写得到的那些照常交付 + 提交 checkpoint，错误在最后报上去。
    let root = temp_dir("family-unreadable");
    fs::create_dir_all(root.join("state")).expect("create state");
    let blocked = root.join("a.log");
    let readable = root.join("b.log");
    fs::write(&blocked, "blocked\n").expect("write blocked");
    fs::write(&readable, "readable\n").expect("write readable");
    fs::set_permissions(&blocked, fs::Permissions::from_mode(0o000)).expect("chmod 000");
    if fs::read(&blocked).is_ok() {
        // 以 root 等特权运行时 0o000 仍可读，跳过该用例。
        fs::set_permissions(&blocked, fs::Permissions::from_mode(0o644)).ok();
        return;
    }
    let output = output_path(&root);

    let mut cfg = family_config(&root, &root.join("*.log"));
    cfg.startup_position = StartupPosition::Head;
    let mut first = FileFamilyProcessor::new(cfg.clone(), FileRecordSink::new(output.clone()));
    let err = first.process_once().expect_err("unreadable file must fail");
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
    // 面级失败只有一个名额：detail 必须点名是哪个文件，否则现场只能猜。
    assert!(
        err.to_string().contains(&blocked.display().to_string()),
        "面级失败必须带上具体文件：{err}"
    );

    // 可读的那个已经交付并提交了 checkpoint。
    let records = read_output_records(&output);
    assert_eq!(
        records
            .iter()
            .map(|record| record.body.as_str())
            .collect::<Vec<_>>(),
        vec!["readable\n"]
    );
    let state = read_state(&root);
    let tracked: Vec<&str> = state
        .files
        .iter()
        .map(|entry| entry.path.as_str())
        .collect();
    assert_eq!(tracked, vec![readable.display().to_string()]);

    // 修好权限后，两个文件都能读，且可读的那个不会重放。
    fs::set_permissions(&blocked, fs::Permissions::from_mode(0o644)).expect("chmod 644");
    let mut second = FileFamilyProcessor::new(cfg, FileRecordSink::new(output.clone()));
    assert_eq!(second.process_once().expect("second").records_processed, 1);
    assert_eq!(read_output_records(&output).len(), 2);
}

#[cfg(unix)]
#[test]
fn a_symlink_alias_of_a_collected_file_is_not_read_twice() {
    // 目录里同时有真实文件与指向它的 symlink：两者是**同一批字节**，
    // 各读一遍就是同一批行上送两次。按真实路径去重，保留先遇到的那条。
    let root = temp_dir("family-alias");
    fs::create_dir_all(root.join("state")).expect("create state");
    let real = root.join("a.log");
    let alias = root.join("b.log");
    fs::write(&real, "only-once\n").expect("write real");
    std::os::unix::fs::symlink(&real, &alias).expect("symlink");
    let output = output_path(&root);

    let mut cfg = family_config(&root, &root.join("*.log"));
    cfg.startup_position = StartupPosition::Head;
    let mut first = FileFamilyProcessor::new(cfg.clone(), FileRecordSink::new(output.clone()));
    assert_eq!(first.process_once().expect("first").records_processed, 1);

    let state = read_state(&root);
    assert_eq!(state.files.len(), 1, "{:?}", state.files);

    // 后续轮次也不应该把别名补进来。
    let mut second = FileFamilyProcessor::new(cfg, FileRecordSink::new(output.clone()));
    assert_eq!(second.process_once().expect("second").records_processed, 0);
    assert_eq!(read_output_records(&output).len(), 1);
}

#[cfg(unix)]
#[test]
fn a_deleted_file_flushes_its_pending_block_instead_of_keeping_it_forever() {
    // 文件被删、也找不到轮转目标时，手里那条未封口块要按到期封口交出去；
    // 留着不清的话，`prune_family_state` 会因为「有 pending 就保留」而把它当成一个
    // 既不封口也不会过期的死块。
    let root = temp_dir("family-deleted-pending");
    fs::create_dir_all(root.join("state")).expect("create state");
    let file = root.join("a.log");
    fs::write(&file, "a1\n  a-cont\n").expect("write");
    let output = output_path(&root);

    let mut cfg = family_config(&root, &root.join("*.log"));
    cfg.startup_position = StartupPosition::Head;
    cfg.multiline_mode = MultilineMode::IndentedContinuation;
    let mut first = FileFamilyProcessor::new(cfg.clone(), FileRecordSink::new(output.clone()));
    assert_eq!(first.process_once().expect("first").records_processed, 0);
    assert!(
        read_state(&root).files[0].pending_multiline.is_some(),
        "首轮应留下未封口块"
    );

    fs::remove_file(&file).expect("remove");
    let mut second = FileFamilyProcessor::new(cfg.clone(), FileRecordSink::new(output.clone()));
    assert_eq!(second.process_once().expect("second").records_processed, 1);
    assert_eq!(read_output_records(&output)[0].body, "a1\n  a-cont\n");

    // 块已封口、pending 清空 → 条目不再被「有 pending 就保留」钉住。
    let state = read_state(&root);
    assert!(state.files.is_empty(), "{:?}", state.files);
}

#[cfg(unix)]
#[test]
fn a_rotation_without_a_target_does_not_drop_the_pending_block() {
    // 文件被替换（inode 变了）但旧文件已被删/压缩搬走：旧块不能丢。
    let root = temp_dir("family-rotate-gone");
    fs::create_dir_all(root.join("state")).expect("create state");
    let file = root.join("a.log");
    fs::write(&file, "a1\n  a-cont\n").expect("write");
    let output = output_path(&root);

    let mut cfg = family_config(&root, &root.join("*.log"));
    cfg.startup_position = StartupPosition::Head;
    cfg.multiline_mode = MultilineMode::IndentedContinuation;
    let mut first = FileFamilyProcessor::new(cfg.clone(), FileRecordSink::new(output.clone()));
    assert_eq!(first.process_once().expect("first").records_processed, 0);

    // 删掉原文件再新建同名文件（inode 不同 = 轮转），旧文件无处可寻。
    fs::remove_file(&file).expect("remove");
    fs::write(&file, "b1\na-next\n").expect("write new");
    let mut second = FileFamilyProcessor::new(cfg, FileRecordSink::new(output.clone()));
    let outcome = second.process_once().expect("second");
    let records = read_output_records(&output);
    assert!(outcome.rotated);
    assert_eq!(
        records
            .iter()
            .map(|record| record.body.as_str())
            .collect::<Vec<_>>(),
        vec!["a1\n  a-cont\n", "b1\n"]
    );
    let state = read_state(&root);
    let entry = state
        .files
        .iter()
        .find(|entry| entry.path == file.display().to_string())
        .expect("新文件的 checkpoint");
    assert_eq!(
        entry
            .pending_multiline
            .as_ref()
            .expect("新文件的未封口块")
            .record
            .body,
        "a-next\n"
    );
}

#[cfg(unix)]
#[test]
fn a_rotation_drain_that_eats_the_budget_does_not_skip_the_new_file() {
    // 排空旧文件吃满预算时，新文件必须留下 offset=0 的 checkpoint；
    // 否则下一轮它没有 checkpoint，会被当成新文件从 head 读，轮转后写入的内容全丢。
    let root = temp_dir("family-budget-rotate");
    fs::create_dir_all(root.join("state")).expect("create state");
    let pods = root.join("pods");
    let containers = root.join("containers");
    fs::create_dir_all(&pods).expect("create pods");
    fs::create_dir_all(&containers).expect("create containers");
    let real = pods.join("0.log");
    let rotated = pods.join("0.log.1");
    fs::write(&real, "first\n").expect("write real");
    let link = containers.join("app.log");
    std::os::unix::fs::symlink(&real, &link).expect("symlink");
    let output = output_path(&root);

    let mut cfg = family_config(&root, &containers.join("*.log"));
    cfg.startup_position = StartupPosition::Head;
    cfg.read_limits = ReadLimits::new(1_048_576, 4_194_304, 2);

    let mut first = FileFamilyProcessor::new(cfg.clone(), FileRecordSink::new(output.clone()));
    assert_eq!(first.process_once().expect("first").records_processed, 1);

    fs::rename(&real, &rotated).expect("rotate real");
    fs::write(&rotated, "first\nold-1\nold-2\n").expect("append old tail");
    fs::write(&real, "second\n").expect("write new active");

    // 旧文件尾巴 2 行恰好用完整轮预算。
    let mut second = FileFamilyProcessor::new(cfg.clone(), FileRecordSink::new(output.clone()));
    assert_eq!(second.process_once().expect("second").records_processed, 2);
    let active = read_state(&root)
        .files
        .into_iter()
        .find(|entry| entry.path == link.display().to_string())
        .expect("新文件要留下起点 checkpoint");
    assert_eq!(active.checkpoint_offset, 0);

    let mut third = FileFamilyProcessor::new(cfg, FileRecordSink::new(output.clone()));
    assert_eq!(third.process_once().expect("third").records_processed, 1);
    let records = read_output_records(&output);
    assert_eq!(
        records
            .iter()
            .map(|record| record.body.as_str())
            .collect::<Vec<_>>(),
        vec!["first\n", "old-1\n", "old-2\n", "second\n"]
    );
}

fn tracked(
    path: &str,
    checkpoint_offset: u64,
    last_size: Option<u64>,
    pending: bool,
    last_commit_point_at: Option<&str>,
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
        last_commit_point_at: last_commit_point_at.map(str::to_string),
        rotated_from_path: None,
        real_path: String::new(),
        pending_multiline: pending.then(|| PendingMultilineState {
            source_path: path.to_string(),
            last_updated_at: "2026-04-13T00:00:00Z".to_string(),
            record: Record {
                body: "line\n".to_string(),
                start_offset: 0,
                end_offset: 5,
                lines: 1,
                completion: records::Completion::Boundary,
            },
        }),
        skip_non_text: false,
        tier: None,
        last_growth_at: None,
        next_stat_at: None,
    }
}

#[test]
fn prune_keeps_unmatched_entries_only_when_they_still_matter() {
    let now = "2026-04-13T00:00:00Z";
    let stale = "2026-03-01T00:00:00Z";
    let mut state = LogCheckpointState::new("input-app".to_string(), now.to_string());
    state.files = vec![
        // 仍匹配：无论读没读完、新不新，一律保留。
        tracked("/var/log/matched.log", 10, Some(10), false, Some(stale)),
        // 不匹配但还有未封口块：块在等空闲封口，不能丢。
        tracked("/var/log/pending.log", 10, Some(10), true, Some(stale)),
        // 不匹配、已读完、无块：立即释放。
        tracked("/var/log/read-fully.log", 10, Some(10), false, Some(now)),
        // 不匹配、没读完、最近还在读：留着等尾巴（轮转 / 延迟写入）。
        tracked("/var/log/unfinished.log", 3, Some(10), false, Some(now)),
        // 不匹配、没读完、但已经 7 天没动：过期。
        tracked("/var/log/abandoned.log", 3, Some(10), false, Some(stale)),
    ];
    let matched: BTreeSet<String> = ["/var/log/matched.log".to_string()].into_iter().collect();

    prune_family_state(
        &mut state,
        &matched,
        &BTreeSet::new(),
        now,
        &FamilyPrune::All,
    );

    let mut kept: Vec<&str> = state
        .files
        .iter()
        .map(|entry| entry.path.as_str())
        .collect();
    kept.sort();
    assert_eq!(
        kept,
        vec![
            "/var/log/matched.log",
            "/var/log/pending.log",
            "/var/log/unfinished.log",
        ]
    );
}

#[test]
fn prune_drops_a_deselected_entry_immediately() {
    // 策展人取消了选择（filters / exclude_globs / target 变了）：**没读完也停**。
    // 与“轮转/删除”不同 —— 那些旧名字已不在枚举结果里，不属于 deselected，仍照旧排空。
    let now = "2026-04-13T00:00:00Z";
    let mut state = LogCheckpointState::new("input-app".to_string(), now.to_string());
    state.files = vec![
        tracked(
            "/var/log/containers/web-1_prod_nginx-a1.log",
            3,
            Some(10),
            false,
            Some(now),
        ),
        // 未封口块也挡不住取消选择（否则那个块永远等不到下一轮）。
        tracked(
            "/var/log/containers/dbg-1_prod_dbg-b1.log",
            3,
            Some(10),
            true,
            Some(now),
        ),
        // 仅轮转离场（不在 deselected 里）：仍旧保留着排空尾巴。
        tracked("/var/log/rotated-away.log", 3, Some(10), false, Some(now)),
    ];
    let matched: BTreeSet<String> = BTreeSet::new();
    let deselected: BTreeSet<String> = [
        "/var/log/containers/web-1_prod_nginx-a1.log".to_string(),
        "/var/log/containers/dbg-1_prod_dbg-b1.log".to_string(),
    ]
    .into_iter()
    .collect();

    prune_family_state(&mut state, &matched, &deselected, now, &FamilyPrune::All);

    let kept: Vec<&str> = state
        .files
        .iter()
        .map(|entry| entry.path.as_str())
        .collect();
    assert_eq!(kept, vec!["/var/log/rotated-away.log"]);
}

#[test]
fn indexed_prune_only_touches_directories_scanned_this_round() {
    // 增量扫描一轮只覆盖部分目录：没扫到的目录里的 checkpoint **必须原样保留**，
    // 否则“本轮没出现”会被当成“不再匹配”，把 95% 的历史文件整批剔除。
    let now = "2026-04-13T00:00:00Z";
    let mut state = LogCheckpointState::new("input-app".to_string(), now.to_string());
    state.files = vec![
        // 所在目录本轮扫过、文件已读完、且不再出现 → 清理。
        tracked("/root/scanned/gone.log", 10, Some(10), false, Some(now)),
        // 所在目录本轮**没扫过** → 绝不动（哪怕已经读完）。
        tracked("/root/unscanned/keep.log", 10, Some(10), false, Some(now)),
    ];
    let matched: BTreeSet<String> = BTreeSet::new();
    let scanned: BTreeSet<String> = ["/root/scanned".to_string()].into_iter().collect();

    prune_family_state(
        &mut state,
        &matched,
        &BTreeSet::new(),
        now,
        &FamilyPrune::OnlyScanned(scanned),
    );

    let kept: Vec<&str> = state
        .files
        .iter()
        .map(|entry| entry.path.as_str())
        .collect();
    assert_eq!(kept, vec!["/root/unscanned/keep.log"]);
}

#[test]
fn skip_prune_changes_nothing() {
    let now = "2026-04-13T00:00:00Z";
    let mut state = LogCheckpointState::new("input-app".to_string(), now.to_string());
    state.files = vec![tracked("/root/gone.log", 10, Some(10), false, Some(now))];

    prune_family_state(
        &mut state,
        &BTreeSet::new(),
        &BTreeSet::new(),
        now,
        &FamilyPrune::Skip,
    );

    assert_eq!(state.files.len(), 1);
}

#[cfg(unix)]
#[test]
fn tightening_filters_stops_reading_an_already_tracked_growing_file() {
    // 容器日志一直在增长：靠“排空到 EOF”永远排不完。
    // 把某个 pod 从 filters 里剔掉之后，必须**当轮**就停（而不是继续往里进）。
    let root = temp_dir("family-filter-drop");
    fs::create_dir_all(root.join("state")).expect("create state");
    let kept = root.join("web-1_prod_nginx-a1.log");
    let dropped = root.join("debug-1_prod_debug-b1.log");
    fs::write(&kept, "k1\n").expect("write kept");
    fs::write(&dropped, "d1\n").expect("write dropped");
    let output = output_path(&root);

    let mut cfg = family_config(&root, &root.join("*.log"));
    cfg.startup_position = StartupPosition::Head;
    // 第一轮：没有过滤器 → 两个都进跟踪集。
    let mut first = FileFamilyProcessor::new(cfg.clone(), FileRecordSink::new(output.clone()));
    assert_eq!(first.process_once().expect("first").records_processed, 2);
    assert_eq!(read_state(&root).files.len(), 2);

    // 第二轮：策展人收紧 filters，同时被剔的那个文件**又长了**。
    cfg.filters = wist_contracts::work::ContainerFilters {
        namespace_in: vec!["prod".to_string()],
        pod_not_in: vec!["debug-1".to_string()],
        ..Default::default()
    };
    fs::write(&dropped, "d1\nd2\n").expect("append dropped");
    let mut second = FileFamilyProcessor::new(cfg.clone(), FileRecordSink::new(output.clone()));
    let outcome = second.process_once().expect("second");
    assert_eq!(outcome.records_processed, 0, "取消选择后不该再读它");
    let bodies: Vec<String> = read_output_records(&output)
        .into_iter()
        .map(|record| record.body)
        .collect();
    assert!(!bodies.iter().any(|body| body == "d2\n"), "{bodies:?}");

    // checkpoint 也要放掉：否则状态里永远挂着一条没人读的文件。
    let tracked: Vec<String> = read_state(&root)
        .files
        .iter()
        .map(|entry| entry.path.clone())
        .collect();
    assert_eq!(tracked, vec![kept.display().to_string()]);
}

#[test]
fn a_deselected_file_that_comes_back_is_read_from_head_like_a_new_file() {
    // 已知取舍（与 W1 对“曾排除的文件”同一语义）：取消选择会释放 checkpoint，
    // 之后再选上时它就是一个“新文件” —— 从 head 读。这条测试把这个取舍钉住，
    // 以免以后有人以为“重新选上能续读”而踩到重复数据。
    let root = temp_dir("family-filter-return");
    fs::create_dir_all(root.join("state")).expect("create state");
    let file = root.join("dbg-1_prod_dbg-b1.log");
    fs::write(&file, "d1\n").expect("write");
    let output = output_path(&root);

    let mut cfg = family_config(&root, &root.join("*.log"));
    cfg.startup_position = StartupPosition::Head;
    cfg.filters = wist_contracts::work::ContainerFilters {
        namespace_in: vec!["prod".to_string()],
        pod_not_in: vec!["dbg-1".to_string()],
        ..Default::default()
    };
    let mut excluded = FileFamilyProcessor::new(cfg.clone(), FileRecordSink::new(output.clone()));
    assert_eq!(
        excluded.process_once().expect("excluded").records_processed,
        0
    );

    // 再选上：按新文件从 head 读（重新产出一条 d1）。
    cfg.filters = Default::default();
    let mut included = FileFamilyProcessor::new(cfg, FileRecordSink::new(output.clone()));
    assert_eq!(
        included.process_once().expect("included").records_processed,
        1
    );
}

/// issue #32 的验收：任意一条 `linux-container-stdout` 都能还原身份。
#[cfg(unix)]
#[test]
fn kubelet_container_logs_carry_namespace_pod_container_and_node() {
    const ID: &str = "ca018a1ea97ad12934aa236df87fc3c2816ea70c41a07134b1f3298c9d73e217";
    const POD_DIR: &str = "default_doriscluster-helm-ms-2_98af449f-af1b-4a19-8f82-f5f82a198794";

    let root = temp_dir("family-k8s-identity");
    fs::create_dir_all(root.join("state")).expect("create state");
    // 现场就是 kubelet 的两层目录：真实文件在 `pods/`，`containers/` 下只有软链接。
    let real = root
        .join("pods")
        .join(POD_DIR)
        .join("metaservice")
        .join("0.log");
    fs::create_dir_all(real.parent().unwrap()).expect("create pods dir");
    fs::write(
        &real,
        "2026-11-05T15:12:56.967547835+08:00 stderr F RuntimeLogger 2026-11-05 15:12:56,967 INFO getTxnResponse: status {\n\
         2026-11-05T15:12:56.967554075+08:00 stderr F   code: OK\n\
         2026-11-05T15:12:56.967559535+08:00 stderr F }\n\
         2026-11-05T15:12:57.000001000+08:00 stderr F RuntimeLogger 2026-11-05 15:12:57,000 ERROR next record\n",
    )
    .expect("write real log");
    let links = root.join("containers");
    fs::create_dir_all(&links).expect("create links dir");
    std::os::unix::fs::symlink(
        &real,
        links.join(format!(
            "doriscluster-helm-ms-2_default_metaservice-{ID}.log"
        )),
    )
    .expect("symlink");

    let output = output_path(&root);
    let mut cfg = family_config(&root, &links.join("*.log"));
    cfg.startup_position = StartupPosition::Head;
    cfg.multiline_mode = MultilineMode::ContainerCri;
    let mut processor = FileFamilyProcessor::new(cfg, FileRecordSink::new(output.clone()));
    let outcome = processor.process_once().expect("process");
    assert_eq!(outcome.read_lines, 4);
    assert_eq!(outcome.headless_lines, 0, "都是有头的行");

    // 第二条（ERROR）还悬着等下一个边界 / 到点封口；第一条已封口。
    let records = read_output_records(&output);
    assert_eq!(records.len(), 1, "三行 CRI 日志是同一条记录");
    let record = &records[0];
    assert_eq!(record.body.lines().count(), 3, "正文保留换行与 CRI 头");
    let pod = record.pod_log.as_ref().expect("身份必须随记录走");
    assert_eq!(pod.node_name, "node-test");
    assert_eq!(pod.namespace, "default");
    assert_eq!(pod.pod_name, "doriscluster-helm-ms-2");
    assert_eq!(pod.pod_uid, "98af449f-af1b-4a19-8f82-f5f82a198794");
    assert_eq!(pod.service, "metaservice");
    assert_eq!(
        pod.log_path,
        real.display().to_string(),
        "真实文件，不是软链接"
    );
    assert_eq!(pod.container.name, "metaservice");
    assert_eq!(pod.container.id, ID);
    assert_eq!(pod.container.image, "", "镜像不在路径里");
    assert_eq!(record.container, None, "容器身份只留一份");
}

/// 每个文件自己一份未封口状态：同一个 pod 的两个容器各自缓冲，尾巴不会粘到一起。
#[cfg(unix)]
#[test]
fn pending_records_never_mix_across_container_files() {
    const ID_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const ID_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const POD_DIR: &str = "default_multictr_11111111-2222-3333-4444-555555555555";

    let root = temp_dir("family-k8s-two-containers");
    fs::create_dir_all(root.join("state")).expect("create state");
    let pod_dir = root.join("pods").join(POD_DIR);
    let links = root.join("containers");
    fs::create_dir_all(&links).expect("create links");

    let mut reals = Vec::new();
    for (container, id, tag) in [("ctr-a", ID_A, "a"), ("ctr-b", ID_B, "b")] {
        let dir = pod_dir.join(container);
        fs::create_dir_all(&dir).expect("create container dir");
        let real = dir.join("0.log");
        fs::write(
            &real,
            format!(
                "2026-11-05T15:12:56.967547835+08:00 stderr F 2026-11-05 15:12:56,967 [ERROR] {tag}-start\n\
                 2026-11-05T15:12:56.967554075+08:00 stderr F   {tag}-continuation\n\
                 2026-11-05T15:12:57.000001000+08:00 stderr F 2026-11-05 15:12:57,000 [WARN ] {tag}-next\n"
            ),
        )
        .expect("write log");
        std::os::unix::fs::symlink(
            &real,
            links.join(format!("multictr_default_{container}-{id}.log")),
        )
        .expect("symlink");
        reals.push((container, real));
    }

    let output = output_path(&root);
    let mut cfg = family_config(&root, &links.join("*.log"));
    cfg.startup_position = StartupPosition::Head;
    cfg.multiline_mode = MultilineMode::ContainerCri;
    let mut processor = FileFamilyProcessor::new(cfg, FileRecordSink::new(output.clone()));
    processor.process_once().expect("process");

    let records = read_output_records(&output);
    assert_eq!(records.len(), 2, "每个容器各封口一条");
    for (container, real) in &reals {
        let tag = container.trim_start_matches("ctr-");
        let record = records
            .iter()
            .find(|record| {
                record
                    .pod_log
                    .as_ref()
                    .is_some_and(|pod| pod.service == *container)
            })
            .unwrap_or_else(|| panic!("missing record for {container}"));
        let pod = record.pod_log.as_ref().expect("identity");
        assert_eq!(pod.pod_name, "multictr");
        assert_eq!(pod.log_path, real.display().to_string());
        assert!(
            record.body.contains(&format!("{tag}-continuation")),
            "{}",
            record.body
        );
        let other = if tag == "a" { "b" } else { "a" };
        assert!(
            !record.body.contains(&format!("{other}-")),
            "两个文件的内容不得混在一起: {}",
            record.body
        );
    }
}

#[test]
fn indexed_discovery_collects_nested_files_without_scanning_state() {
    // P2 接线：`discovery_mode = "indexed"` 时，嵌套目录里的文件必须被采到；
    // 采集状态目录（`state/`）绝不能被当成日志源。
    let root = temp_dir("family-indexed");
    fs::create_dir_all(root.join("state")).expect("create state");
    let day = root.join("a").join("2026").join("12").join("03");
    fs::create_dir_all(&day).expect("create day");
    fs::write(day.join("access_09.log"), "line-1\n").expect("write log");
    let output = output_path(&root);

    let mut cfg = family_config(&root, &root);
    cfg.startup_position = StartupPosition::Head;
    cfg.discovery_mode = "indexed".to_string();
    cfg.scan_tick_budget_ms = 100;
    cfg.discovery_slo_ms = 10_000;

    let mut handles = LogFileHandles::new();
    let mut next_seq = 0;
    let mut records = Vec::new();
    for _ in 0..32 {
        let mut processor =
            FileFamilyProcessor::new(cfg.clone(), FileRecordSink::new(output.clone()));
        super::block_on(processor.process_once_with_handles_async(&mut next_seq, &mut handles))
            .expect("batch");
        records = if output.exists() {
            read_output_records(&output)
        } else {
            Vec::new()
        };
        if !records.is_empty() {
            break;
        }
    }

    let bodies: Vec<&str> = records.iter().map(|record| record.body.as_str()).collect();
    assert_eq!(bodies, vec!["line-1\n"]);
    assert!(
        read_state(&root)
            .files
            .iter()
            .all(|entry| !entry.path.contains("/state/")),
        "采集状态目录不能被当成日志源"
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn indexed_mode_does_not_replay_existing_history_on_first_run() {
    // 回归：第一轮引擎只看得见根目录，若用它算首扫水位，水位会是 None，
    // 之后发现的存量文件会被当成“首扫后新出现”，从 0 读整份历史。
    let root = temp_dir("family-indexed-watermark");
    fs::create_dir_all(root.join("state")).expect("create state");
    let day = root.join("a").join("2026").join("12").join("03");
    fs::create_dir_all(&day).expect("create day");
    let log = day.join("access_09.log");
    fs::write(&log, "old-1\nold-2\n").expect("write history");
    let output = output_path(&root);

    let mut cfg = family_config(&root, &root);
    cfg.startup_position = StartupPosition::Tail;
    cfg.discovery_mode = "indexed".to_string();
    cfg.scan_tick_budget_ms = 100;

    let mut handles = LogFileHandles::new();
    let mut next_seq = 0;
    let mut records = Vec::new();

    // 前几轮：只建立首扫水位，存量内容一律不读。
    for _ in 0..6 {
        let mut processor =
            FileFamilyProcessor::new(cfg.clone(), FileRecordSink::new(output.clone()));
        super::block_on(processor.process_once_with_handles_async(&mut next_seq, &mut handles))
            .expect("batch");
        if output.exists() {
            records = read_output_records(&output);
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(
        records.is_empty(),
        "首轮不得回放存量历史: {:?}",
        records
            .iter()
            .map(|record| record.body.as_str())
            .collect::<Vec<_>>()
    );

    // 追加：只读新增部分（目录 mtime 变化后，引擎最多在 base interval 内重新 readdir）。
    fs::write(&log, "old-1\nold-2\nnew-3\n").expect("append");
    for _ in 0..60 {
        let mut processor =
            FileFamilyProcessor::new(cfg.clone(), FileRecordSink::new(output.clone()));
        super::block_on(processor.process_once_with_handles_async(&mut next_seq, &mut handles))
            .expect("batch");
        records = if output.exists() {
            read_output_records(&output)
        } else {
            Vec::new()
        };
        if !records.is_empty() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }

    let bodies: Vec<&str> = records.iter().map(|record| record.body.as_str()).collect();
    assert_eq!(bodies, vec!["new-3\n"]);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn switching_from_legacy_to_indexed_keeps_checkpoints() {
    // 灰度切换路径：同一 input 先跑 legacy、再切 indexed。
    // 必须复用已有 checkpoint：不回放历史，只读切换后新增的内容。
    let root = temp_dir("family-mode-switch");
    fs::create_dir_all(root.join("state")).expect("create state");
    let log = root.join("a").join("app.log");
    fs::create_dir_all(log.parent().unwrap()).expect("mkdir");
    fs::write(&log, "old\n").expect("write history");
    let output = output_path(&root);

    let mut cfg = family_config(&root, &root);
    cfg.startup_position = StartupPosition::Tail;

    let mut handles = LogFileHandles::new();
    let mut next_seq = 0;
    {
        let mut processor =
            FileFamilyProcessor::new(cfg.clone(), FileRecordSink::new(output.clone()));
        super::block_on(processor.process_once_with_handles_async(&mut next_seq, &mut handles))
            .expect("legacy batch");
    }
    assert!(
        !output.exists() || read_output_records(&output).is_empty(),
        "legacy 首扫 tail 不得读历史"
    );

    fs::write(&log, "old\nnew\n").expect("append");
    cfg.discovery_mode = "indexed".to_string();
    cfg.scan_tick_budget_ms = 100;

    let mut records = Vec::new();
    for _ in 0..60 {
        let mut processor =
            FileFamilyProcessor::new(cfg.clone(), FileRecordSink::new(output.clone()));
        super::block_on(processor.process_once_with_handles_async(&mut next_seq, &mut handles))
            .expect("indexed batch");
        records = if output.exists() {
            read_output_records(&output)
        } else {
            Vec::new()
        };
        if !records.is_empty() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }

    let bodies: Vec<&str> = records.iter().map(|record| record.body.as_str()).collect();
    assert_eq!(bodies, vec!["new\n"], "切换模式不得回放历史");

    let _ = fs::remove_dir_all(&root);
}

#[cfg(unix)]
#[test]
fn cold_tracked_files_yield_their_working_set_slot_to_a_new_file() {
    // 回归现场事故：工作集被「历史/冷文件」占满时，新文件必须能让最冷的让位，
    // 而不是像旧的 max_files 那样直接把新文件拒之门外。
    let root = temp_dir("family-cold-yield");
    fs::create_dir_all(root.join("state")).expect("create state");
    let names = ["a.log", "b.log", "c.log"];
    for name in names {
        fs::write(root.join(name), "old\n").expect("write old");
    }
    fs::write(root.join("d.log"), "new\n").expect("write new");

    let now = 1_700_000_000_000i64;
    let mut state =
        LogCheckpointState::new("input-app".to_string(), "2026-12-03T00:00:00Z".to_string());
    state.first_scan_at = Some(now);
    state.first_scan_watermark_ms = Some(now - 60_000);
    for name in names {
        // `last_read_at = None` → 冷文件（从没读到过）。
        state.files.push(tracked(
            &root.join(name).display().to_string(),
            4,
            Some(4),
            false,
            None,
        ));
    }
    write_json_atomic(&checkpoint_path(&root), &state).expect("write checkpoint");

    let output = output_path(&root);
    let mut cfg = family_config(&root, &root.join("*.log"));
    cfg.startup_position = StartupPosition::Tail;
    cfg.max_files = 3;
    cfg.max_new_files = 10;
    let mut processor = FileFamilyProcessor::new(cfg, FileRecordSink::new(output.clone()));
    let outcome = processor.process_once().expect("process");

    assert_eq!(
        outcome.records_processed, 1,
        "新文件必须被读，不能被冷文件挡住"
    );
    assert!(
        outcome.capacity.is_none(),
        "冷文件让位不算容量触顶（refused 应为 0）"
    );
    assert_eq!(
        read_state(&root).files.len(),
        4,
        "让位的冷文件仍保留 checkpoint（只是这一轮不读）"
    );

    let _ = fs::remove_dir_all(&root);
}

/// `next_stat_at` 没到期：这一轮直接跳过，不占工作集、不读。
///
/// 最关键的回归点：跳过的文件**仍算已跟踪**，绝不能掉进「新文件」循环被按
/// `startup_position` 重新定位（offset 被重置成 0 = 重放或漏采）。
#[test]
fn a_tracked_file_that_is_not_due_is_skipped_without_losing_its_offset() {
    let root = temp_dir("family-not-due");
    fs::create_dir_all(root.join("state")).expect("create state");
    let file = root.join("a.log");
    fs::write(&file, "a1\n").expect("write");
    let output = output_path(&root);

    let mut cfg = family_config(&root, &root.join("*.log"));
    cfg.startup_position = StartupPosition::Head;
    let mut first = FileFamilyProcessor::new(cfg.clone(), FileRecordSink::new(output.clone()));
    assert_eq!(first.process_once().expect("first").records_processed, 1);

    // 把 next_stat_at 推到很远的未来：这一轮不该去读，也不该被当成新文件重置 offset。
    let mut state = read_state(&root);
    assert_eq!(state.files.len(), 1);
    state.files[0].next_stat_at = Some("2999-01-01T00:00:00Z".to_string());
    write_json_atomic(&checkpoint_path(&root), &state).expect("seed");
    fs::write(&file, "a1\na2\n").expect("append");

    let mut second = FileFamilyProcessor::new(cfg.clone(), FileRecordSink::new(output.clone()));
    let outcome = second.process_once().expect("second");
    assert_eq!(outcome.records_processed, 0, "未到期不得读取");

    let after = read_state(&root);
    assert_eq!(after.files.len(), 1, "不得因为跳过而复制出一条新条目");
    assert_eq!(
        after.files[0].checkpoint_offset,
        "a1\n".len() as u64,
        "offset 不得被当成新文件重置为 0"
    );

    // 到期（拉回过去）后能续读追加内容。
    let mut state = read_state(&root);
    state.files[0].next_stat_at = Some("2000-01-01T00:00:00Z".to_string());
    write_json_atomic(&checkpoint_path(&root), &state).expect("seed due");
    let mut third = FileFamilyProcessor::new(cfg, FileRecordSink::new(output.clone()));
    assert_eq!(third.process_once().expect("third").records_processed, 1);

    let _ = fs::remove_dir_all(&root);
}

/// 冷文件到期看了一眼、发现没增长：必须把 `next_stat_at` 推到 ~SLO 之后，
/// 否则它永远“已到期” → 每 tick 都读一遍，分级调度等于没生效。
#[test]
fn a_due_idle_cold_file_is_rescheduled_at_the_slo_then_skipped() {
    let root = temp_dir("family-cold-reschedule");
    fs::create_dir_all(root.join("state")).expect("create state");
    let file = root.join("a.log");
    fs::write(&file, "a1\n").expect("write");
    let output = output_path(&root);

    let mut cfg = family_config(&root, &root.join("*.log"));
    cfg.startup_position = StartupPosition::Head;
    // 第一轮：纳管 + 读完，拿到一份身份 / real_path 都正确的 checkpoint。
    let mut first = FileFamilyProcessor::new(cfg.clone(), FileRecordSink::new(output.clone()));
    assert_eq!(first.process_once().expect("first").records_processed, 1);

    // 改成“冷且已到期”（很久没长、offset 已到文件尾）：这一轮应当只看不读，并续期。
    let mut state = read_state(&root);
    assert_eq!(state.files.len(), 1);
    state.files[0].last_growth_at = Some("2000-01-01T00:00:00Z".to_string());
    state.files[0].last_read_at = Some("2000-01-01T00:00:00Z".to_string());
    state.files[0].tier = Some("cold".to_string());
    state.files[0].next_stat_at = None; // 已到期
    assert_eq!(state.files[0].checkpoint_offset, "a1\n".len() as u64);
    write_json_atomic(&checkpoint_path(&root), &state).expect("seed cold");

    let before = wist_shared::time::now_ts_ms();
    let mut second = FileFamilyProcessor::new(cfg.clone(), FileRecordSink::new(output.clone()));
    assert_eq!(second.process_once().expect("second").records_processed, 0);

    let state = read_state(&root);
    let entry = &state.files[0];
    assert_eq!(entry.tier.as_deref(), Some("cold"));
    let next = crate::telemetry::logs::files::discovery::fileset::parse_rfc3339_ms(
        entry.next_stat_at.as_deref().expect("next_stat_at"),
    )
    .expect("parse next_stat_at");
    assert!(
        next >= before && next <= before + 11_000,
        "冷文件空闲后应把下次 stat 推到 ~SLO 之后（next={next} before={before}）"
    );

    // 紧接着的下一轮：还没到期，不该再读，也不该改动调度时间。
    let mut third = FileFamilyProcessor::new(cfg, FileRecordSink::new(output.clone()));
    assert_eq!(third.process_once().expect("third").records_processed, 0);
    let after = read_state(&root);
    assert_eq!(
        after.files[0].next_stat_at, entry.next_stat_at,
        "未到期不得改动调度时间"
    );

    let _ = fs::remove_dir_all(&root);
}

/// 冷文件「没变化也续期」只对 cool/cold 生效；hot/warm 不该被推后（它们本来就每 tick 看）。
#[test]
fn idle_reschedule_only_applies_to_cold_tiers() {
    let now = "2026-12-03T00:00:00Z";

    let mut hot = tracked("/hot.log", 1, Some(1), false, None);
    hot.last_growth_at = Some("2026-12-03T00:00:00Z".to_string());
    assert!(!super::super::idle_reschedule_due(&hot, now), "hot 不续期");

    let mut warm = tracked("/warm.log", 1, Some(1), false, None);
    warm.last_growth_at = Some("2026-12-02T23:55:00Z".to_string()); // 5 分钟 → warm
    assert!(
        !super::super::idle_reschedule_due(&warm, now),
        "warm 不续期"
    );

    let mut cool = tracked("/cool.log", 1, Some(1), false, None);
    cool.last_growth_at = Some("2026-12-02T23:30:00Z".to_string()); // 30 分钟 → cool
    assert!(super::super::idle_reschedule_due(&cool, now), "cool 要续期");

    // 没有 `last_growth_at`（v1）：用 `last_read_at` 当基准；两天前 → cold。
    let mut v1 = tracked("/v1.log", 1, Some(1), false, None);
    v1.last_read_at = Some("2026-12-01T00:00:00Z".to_string());
    assert!(super::super::idle_reschedule_due(&v1, now));
}

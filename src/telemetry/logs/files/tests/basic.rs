use std::fs;

use super::{
    FileInputProcessor, ReadLimits, TestSink, block_on, config, log_checkpoints, read_json,
    read_output_records, temp_dir,
};
use crate::telemetry::logs::files::LogFileHandles;
use crate::telemetry::logs::files::file_watcher::StartupPosition;
use crate::telemetry::logs::multiline::MultilineMode;
use crate::telemetry::warp_parse::FileRecordSink;

/// 稳态下**第二批不再 open 源文件**：句柄跨批复用。
///
/// 订的就是那条真实故障：审计规则盯读 `audit.log` 时，「每读一批就 open 一次」会形成
/// 「读日志 → 产生审计记录 → 再读」的反馈环（实测一台机 ~50 次 open/秒，
/// 10 分钟几十万条记录全是采集器自己踩出来的）。
#[test]
fn a_second_batch_reuses_the_open_handle_instead_of_reopening_the_file() {
    let root = temp_dir("handle-reuse");
    let source_path = root.join("app.log");
    let output_path = root.join("log").join("records.ndjson");
    fs::create_dir_all(root.join("state")).expect("create state");
    fs::create_dir_all(root.join("log")).expect("create log");
    fs::write(&source_path, "first\n").expect("write log");

    let mut handles = LogFileHandles::new();
    let mut next_seq = 0;
    let mut first = FileInputProcessor::new(
        config(&root, &source_path),
        FileRecordSink::new(output_path.clone()),
    );
    let first_outcome =
        block_on(first.process_once_with_handles_async(&mut next_seq, &mut handles))
            .expect("first batch");
    assert_eq!(first_outcome.records_processed, 1);
    assert_eq!(handles.open_count(), 1, "首批开一次");

    fs::write(&source_path, "first\nsecond\n").expect("append");
    let mut second = FileInputProcessor::new(
        config(&root, &source_path),
        FileRecordSink::new(output_path.clone()),
    );
    let second_outcome =
        block_on(second.process_once_with_handles_async(&mut next_seq, &mut handles))
            .expect("second batch");

    assert_eq!(second_outcome.records_processed, 1, "新行照常采到");
    assert_eq!(
        handles.open_count(),
        1,
        "第二批必须复用第一批的句柄：每批再 open 一次就是审计反馈环的燃料"
    );
}

#[test]
fn lines_without_a_record_header_are_counted_not_emitted() {
    // 启动时落在一条记录中间：那几行没有头，不能当记录发，但**必须可对数** ——
    // 否则“这个容器怎么一条都没有”只能靠猜。
    let root = temp_dir("headless");
    let source_path = root.join("app.log");
    fs::create_dir_all(root.join("state")).expect("create state");
    fs::write(
        &source_path,
        "  orphan-tail-1\nCaused by: orphan-tail-2\n\
         2026-11-05 15:12:56,967 [ERROR] real record\ncontinuation\n",
    )
    .expect("write log");
    let mut cfg = config(&root, &source_path);
    cfg.multiline_mode = MultilineMode::ContainerCri;
    let mut processor = FileInputProcessor::new(cfg, TestSink::default());

    let outcome = processor.process_once().expect("process");
    assert_eq!(outcome.headless_lines, 2, "只有没头的那两行");
    assert_eq!(
        outcome.records_processed, 0,
        "真记录还悬在未封口块里，本批不发"
    );
}

/// 显式单路径（不经 glob）也要带 k8s 身份：身份跟**路径**走，与读法 / 输入形态无关。
#[cfg(unix)]
#[test]
fn an_explicit_container_symlink_carries_the_pod_identity() {
    const ID: &str = "ca018a1ea97ad12934aa236df87fc3c2816ea70c41a07134b1f3298c9d73e217";
    let root = temp_dir("explicit-container");
    fs::create_dir_all(root.join("state")).expect("create state");
    let real_dir = root
        .join("pods")
        .join("default_app-0_98af449f-af1b-4a19-8f82-f5f82a198794")
        .join("app");
    fs::create_dir_all(&real_dir).expect("create pod dir");
    let real = real_dir.join("0.log");
    fs::write(
        &real,
        "2026-11-05T15:12:56.967547835+08:00 stderr F 2026-11-05 15:12:56,967 [ERROR] boom\n\
         2026-11-05T15:12:57.000001000+08:00 stderr F 2026-11-05 15:12:57,000 [WARN ] next\n",
    )
    .expect("write log");
    let links = root.join("containers");
    fs::create_dir_all(&links).expect("create links");
    let link = links.join(format!("app-0_default_app-{ID}.log"));
    std::os::unix::fs::symlink(&real, &link).expect("symlink");

    let mut cfg = config(&root, &link);
    cfg.startup_position = StartupPosition::Head;
    // NDJSON 输出：读回来就是一次 spool 同构的序列化往返。
    cfg.multiline_mode = MultilineMode::ContainerCri;
    let output = root.join("log").join("records.ndjson");
    fs::create_dir_all(output.parent().unwrap()).expect("create log dir");
    FileInputProcessor::new(cfg, FileRecordSink::new(output.clone()))
        .process_once()
        .expect("process");

    let records = read_output_records(&output);
    assert_eq!(records.len(), 1, "第二条还悬着等边界");
    let record = &records[0];
    let pod = record.pod_log.as_ref().expect("identity");
    assert_eq!(pod.namespace, "default");
    assert_eq!(pod.pod_name, "app-0");
    assert_eq!(pod.service, "app");
    assert_eq!(pod.node_name, "node-test");
    assert_eq!(pod.log_path, real.display().to_string());
    assert_eq!(record.container, None);
}

#[test]
fn processes_new_lines_and_advances_checkpoint_after_successful_commit() {
    let root = temp_dir("success");
    let source_path = root.join("app.log");
    fs::create_dir_all(root.join("state")).expect("create state");
    fs::write(&source_path, "first\nsecond\n").expect("write log");
    let mut processor = FileInputProcessor::new(config(&root, &source_path), TestSink::default());

    let outcome = processor.process_once().expect("process");
    let checkpoint_path = log_checkpoints::path_for(&root.join("state"), "input-app");
    let state: crate::state_store::log_checkpoint_state::LogCheckpointState =
        read_json(&checkpoint_path).expect("read checkpoint");

    assert_eq!(outcome.records_processed, 2);
    assert_eq!(outcome.emitted_directly, 2);
    assert_eq!(outcome.spooled, 0);
    assert_eq!(
        state.files[0].checkpoint_offset,
        "first\nsecond\n".len() as u64
    );
}

#[test]
fn does_not_advance_to_partial_line_tail() {
    let root = temp_dir("partial");
    let source_path = root.join("app.log");
    fs::create_dir_all(root.join("state")).expect("create state");
    fs::write(&source_path, "first\nsecond").expect("write log");
    let mut processor = FileInputProcessor::new(config(&root, &source_path), TestSink::default());

    let outcome = processor.process_once().expect("process");

    assert_eq!(outcome.records_processed, 1);
    assert_eq!(outcome.checkpoint_offset, "first\n".len() as u64);
}

#[test]
fn restart_recovery_reads_only_appended_lines_after_checkpoint() {
    let root = temp_dir("restart");
    let source_path = root.join("app.log");
    let first_line = "abcdefghijklmnopqrstuvwxyz123456\n";
    fs::create_dir_all(root.join("state")).expect("create state");
    fs::write(&source_path, first_line).expect("write log");
    let mut first = FileInputProcessor::new(config(&root, &source_path), TestSink::default());
    first.process_once().expect("first process");

    fs::write(&source_path, format!("{first_line}second\n")).expect("append log");
    let mut second = FileInputProcessor::new(config(&root, &source_path), TestSink::default());
    let outcome = second.process_once().expect("second process");

    assert_eq!(outcome.records_processed, 1);
    assert_eq!(
        outcome.checkpoint_offset,
        (first_line.len() + "second\n".len()) as u64
    );
}

#[test]
fn short_file_append_keeps_checkpoint_and_reads_only_new_line() {
    let root = temp_dir("short-restart");
    let source_path = root.join("app.log");
    fs::create_dir_all(root.join("state")).expect("create state");
    fs::write(&source_path, "abc\n").expect("write log");
    let mut first = FileInputProcessor::new(config(&root, &source_path), TestSink::default());
    first.process_once().expect("first process");

    fs::write(&source_path, "abc\ndef\n").expect("append log");
    let mut second = FileInputProcessor::new(config(&root, &source_path), TestSink::default());
    let outcome = second.process_once().expect("second process");

    assert_eq!(outcome.records_processed, 1);
    assert_eq!(outcome.checkpoint_offset, "abc\ndef\n".len() as u64);
}

#[test]
fn detects_truncate_and_restarts_from_zero() {
    let root = temp_dir("truncate");
    let source_path = root.join("app.log");
    fs::create_dir_all(root.join("state")).expect("create state");
    fs::write(&source_path, "first\nsecond\n").expect("write log");
    let mut first = FileInputProcessor::new(config(&root, &source_path), TestSink::default());
    first.process_once().expect("first process");

    fs::write(&source_path, "short\n").expect("truncate log");
    let mut second = FileInputProcessor::new(config(&root, &source_path), TestSink::default());
    let outcome = second.process_once().expect("second process");

    assert!(outcome.truncated || outcome.rotated);
    assert_eq!(outcome.records_processed, 1);
    assert_eq!(outcome.checkpoint_offset, "short\n".len() as u64);
}

/// 真机：写方独占打开日志时，采集端得到的必须是 sharing violation（32），
/// 并且分类成 `SharingViolation`（提权没用，要请对方放开共享）。
#[cfg(windows)]
#[test]
fn an_exclusively_opened_log_reports_sharing_violation() {
    use std::os::windows::fs::OpenOptionsExt;

    let root = temp_dir("exclusive-open");
    let source_path = root.join("app.log");
    fs::create_dir_all(root.join("state")).expect("create state");
    fs::write(&source_path, b"hidden\n").expect("write log");

    // share_mode(0)：不允许别人读/写/删 = 独占打开。
    let _exclusive = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(&source_path)
        .expect("exclusive open");

    let mut processor = FileInputProcessor::new(config(&root, &source_path), TestSink::default());
    let err = processor.process_once().expect_err("必须打不开");
    assert_eq!(
        err.raw_os_error(),
        Some(32),
        "独占打开应得到 ERROR_SHARING_VIOLATION，实际 {err:?}"
    );
    assert_eq!(
        crate::runtime::daemon::telemetry_support::io_failure_kind(&err),
        crate::runtime::daemon::telemetry_support::TelemetryFailureKind::SharingViolation
    );
    drop(_exclusive);
}

/// UTF-16 的断点续采：偏移是**原始字节**，续读既不重复也不丢半行。
#[test]
fn utf16_checkpoint_resumes_on_byte_offsets() {
    let root = temp_dir("utf16-resume");
    let source_path = root.join("app.log");
    fs::create_dir_all(root.join("state")).expect("create state");
    let mut bytes = vec![0xFF, 0xFE];
    bytes.extend("first\n".encode_utf16().flat_map(u16::to_le_bytes));
    fs::write(&source_path, &bytes).expect("write log");

    let mut first = FileInputProcessor::new(config(&root, &source_path), TestSink::default());
    let outcome = first.process_once().expect("first");
    assert_eq!(outcome.records_processed, 1);
    assert_eq!(
        outcome.checkpoint_offset,
        bytes.len() as u64,
        "checkpoint 必须是原始字节偏移"
    );

    // 追加一行（整体重写文件内容 + 新行，模拟追加）
    let mut more = bytes.clone();
    more.extend("second\n".encode_utf16().flat_map(u16::to_le_bytes));
    fs::write(&source_path, &more).expect("append");

    let mut second = FileInputProcessor::new(config(&root, &source_path), TestSink::default());
    let outcome = second.process_once().expect("second");
    assert_eq!(outcome.records_processed, 1, "只该读到新增那一行");
    let bodies: Vec<String> = second.sink.records.iter().map(|r| r.body.clone()).collect();
    assert_eq!(bodies, vec!["second\n".to_string()]);
    assert_eq!(outcome.checkpoint_offset, more.len() as u64);
}

/// CRLF 日志：行尾 `\r` 要归一成 `\n`，否则每条记录都带一个尾 `\r`。
#[test]
fn crlf_lines_are_normalized_to_lf() {
    let root = temp_dir("crlf");
    let source_path = root.join("app.log");
    fs::create_dir_all(root.join("state")).expect("create state");
    fs::write(&source_path, b"first\r\nsecond\r\n").expect("write log");

    let mut processor = FileInputProcessor::new(config(&root, &source_path), TestSink::default());
    let outcome = processor.process_once().expect("process");
    assert_eq!(outcome.records_processed, 2);
    let bodies: Vec<String> = processor
        .sink
        .records
        .iter()
        .map(|r| r.body.clone())
        .collect();
    assert_eq!(bodies, vec!["first\n".to_string(), "second\n".to_string()]);
}

/// UTF-16LE（带 BOM）日志：不能被"含 NUL = 二进制"跳过，且要解码成正常文本。
#[test]
fn utf16le_logs_are_decoded_not_skipped_as_binary() {
    let root = temp_dir("utf16");
    let source_path = root.join("app.log");
    fs::create_dir_all(root.join("state")).expect("create state");
    let mut bytes = vec![0xFF, 0xFE];
    for line in ["第一条\n", "第二条\n"] {
        bytes.extend(line.encode_utf16().flat_map(u16::to_le_bytes));
    }
    fs::write(&source_path, &bytes).expect("write log");

    let mut processor = FileInputProcessor::new(config(&root, &source_path), TestSink::default());
    let outcome = processor.process_once().expect("process");
    assert_eq!(outcome.records_processed, 2, "UTF-16 文本不是二进制");
    let bodies: Vec<String> = processor
        .sink
        .records
        .iter()
        .map(|r| r.body.clone())
        .collect();
    assert_eq!(bodies, vec!["第一条\n".to_string(), "第二条\n".to_string()]);
}

/// GBK 日志（中文 Windows 存量程序最常见）：解成正常中文，不是一排替换字符。
#[test]
fn gbk_logs_are_decoded_to_readable_chinese() {
    let root = temp_dir("gbk");
    let source_path = root.join("app.log");
    fs::create_dir_all(root.join("state")).expect("create state");
    // "中文日志\n" 的 GBK 编码
    let mut bytes = vec![0xD6, 0xD0, 0xCE, 0xC4, 0xC8, 0xD5, 0xD6, 0xBE];
    bytes.push(b'\n');
    fs::write(&source_path, &bytes).expect("write log");

    let mut processor = FileInputProcessor::new(config(&root, &source_path), TestSink::default());
    let outcome = processor.process_once().expect("process");
    assert_eq!(outcome.records_processed, 1);
    let bodies: Vec<String> = processor
        .sink
        .records
        .iter()
        .map(|r| r.body.clone())
        .collect();
    assert_eq!(bodies, vec!["中文日志\n".to_string()]);
}

#[test]
fn startup_position_tail_skips_existing_content_until_new_append() {
    let root = temp_dir("startup-tail");
    let source_path = root.join("app.log");
    let output_path = root.join("log").join("records.ndjson");
    fs::create_dir_all(root.join("state")).expect("create state");
    fs::create_dir_all(root.join("log")).expect("create log");
    fs::write(&source_path, "existing\n").expect("write log");
    let mut cfg = config(&root, &source_path);
    cfg.startup_position = StartupPosition::Tail;

    let mut first = FileInputProcessor::new(cfg.clone(), FileRecordSink::new(output_path.clone()));
    let first_outcome = first.process_once().expect("first process");

    assert_eq!(first_outcome.records_processed, 0);
    assert_eq!(first_outcome.checkpoint_offset, "existing\n".len() as u64);
    assert!(!output_path.exists());

    fs::write(&source_path, "existing\nnew\n").expect("append log");
    let mut second = FileInputProcessor::new(cfg, FileRecordSink::new(output_path.clone()));
    let second_outcome = second.process_once().expect("second process");
    let records = read_output_records(&output_path);

    assert_eq!(second_outcome.records_processed, 1);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].body, "new\n");
}

#[test]
fn over_long_line_is_truncated_committed_and_counted() {
    let root = temp_dir("truncate-long-line");
    let source_path = root.join("app.log");
    fs::create_dir_all(root.join("state")).expect("create state");
    let long_line = "x".repeat(2048);
    let content = format!("{long_line}\nnext\n");
    fs::write(&source_path, &content).expect("write log");
    let mut cfg = config(&root, &source_path);
    cfg.read_limits = ReadLimits::new(1024, 1_048_576, 64);
    let mut processor = FileInputProcessor::new(cfg, TestSink::default());

    let outcome = processor.process_once().expect("process");

    assert_eq!(outcome.truncated_lines, 1);
    assert_eq!(outcome.records_processed, 2);
    assert_eq!(outcome.checkpoint_offset, content.len() as u64);
}

#[test]
fn chunked_read_by_max_lines_advances_checkpoint_each_tick_without_loss() {
    let root = temp_dir("chunked-process");
    let source_path = root.join("app.log");
    fs::create_dir_all(root.join("state")).expect("create state");
    fs::write(&source_path, "one\ntwo\nthree\n").expect("write log");
    let mut cfg = config(&root, &source_path);
    cfg.read_limits = ReadLimits::new(1_048_576, 1_048_576, 1);

    let mut first = FileInputProcessor::new(cfg.clone(), TestSink::default());
    let a = first.process_once().expect("first");
    assert_eq!(a.records_processed, 1);
    assert_eq!(a.checkpoint_offset, "one\n".len() as u64);

    let mut second = FileInputProcessor::new(cfg.clone(), TestSink::default());
    let b = second.process_once().expect("second");
    assert_eq!(b.records_processed, 1);
    assert_eq!(b.checkpoint_offset, "one\ntwo\n".len() as u64);

    let mut third = FileInputProcessor::new(cfg, TestSink::default());
    let c = third.process_once().expect("third");
    assert_eq!(c.records_processed, 1);
    assert_eq!(c.checkpoint_offset, "one\ntwo\nthree\n".len() as u64);
}

#[test]
fn line_over_read_budget_is_delivered_without_loss() {
    let root = temp_dir("over-budget-line");
    let source_path = root.join("app.log");
    fs::create_dir_all(root.join("state")).expect("create state");
    let long_line = "z".repeat(20_000);
    let content = format!("{long_line}\nnext\n");
    fs::write(&source_path, &content).expect("write log");
    let mut cfg = config(&root, &source_path);
    // 预算 16 字节 << 行长；单行上限 64KiB 不截断。
    cfg.read_limits = ReadLimits::new(65_536, 16, 64);

    let mut processor = FileInputProcessor::new(cfg, TestSink::default());
    let outcome = processor.process_once().expect("process");

    assert_eq!(outcome.truncated_lines, 0);
    assert_eq!(outcome.records_processed, 1);
    assert_eq!(outcome.checkpoint_offset, (long_line.len() + 1) as u64);
}

#[test]
fn assigns_monotonic_seq_and_persists_next_seq() {
    let root = temp_dir("seq-persist");
    let source_path = root.join("app.log");
    let output_path = root.join("log").join("records.ndjson");
    fs::create_dir_all(root.join("state")).expect("create state");
    fs::create_dir_all(root.join("log")).expect("create log");
    fs::write(&source_path, "first\nsecond\n").expect("write log");

    let mut processor = FileInputProcessor::new(
        config(&root, &source_path),
        FileRecordSink::new(output_path.clone()),
    );
    let outcome = processor.process_once().expect("process");

    assert_eq!(outcome.records_processed, 2);
    let records = read_output_records(&output_path);
    assert_eq!(records.len(), 2);
    assert_eq!(records[0].seq, 0);
    assert_eq!(records[1].seq, 1);

    let global_seq_path = crate::state_store::log_seq_state::path_for(&root.join("state"));
    let seq_state: crate::state_store::log_seq_state::LogSeqState =
        read_json(&global_seq_path).expect("read global seq");
    assert_eq!(seq_state.next_seq, 2);
}

#[test]
fn restart_resumes_seq_from_persisted_next_seq() {
    let root = temp_dir("seq-restart");
    let source_path = root.join("app.log");
    let output_path = root.join("log").join("records.ndjson");
    fs::create_dir_all(root.join("state")).expect("create state");
    fs::create_dir_all(root.join("log")).expect("create log");
    fs::write(&source_path, "first\nsecond\n").expect("write log");

    let mut first = FileInputProcessor::new(
        config(&root, &source_path),
        FileRecordSink::new(output_path.clone()),
    );
    first.process_once().expect("first process");

    // 重启：追加新行，seq 应从持久化的 next_seq=2 续号。
    fs::write(&source_path, "first\nsecond\nthird\n").expect("append log");
    let mut second = FileInputProcessor::new(
        config(&root, &source_path),
        FileRecordSink::new(output_path.clone()),
    );
    second.process_once().expect("second process");

    let records = read_output_records(&output_path);
    assert_eq!(records.len(), 3);
    assert_eq!(records[2].seq, 2);
}

#[test]
fn deleting_checkpoint_does_not_regress_global_seq() {
    let root = temp_dir("seq-checkpoint-deleted");
    let source_path = root.join("app.log");
    let output_path = root.join("log").join("records.ndjson");
    fs::create_dir_all(root.join("state")).expect("create state");
    fs::create_dir_all(root.join("log")).expect("create log");
    fs::write(&source_path, "first\nsecond\n").expect("write log");

    let mut first = FileInputProcessor::new(
        config(&root, &source_path),
        FileRecordSink::new(output_path.clone()),
    );
    first.process_once().expect("first process");

    // 误删该 input 的 checkpoint：全局 seq 应仍保存在独立文件里，不回退。
    let checkpoint_path = log_checkpoints::path_for(&root.join("state"), "input-app");
    fs::remove_file(&checkpoint_path).expect("delete checkpoint");

    // 追加新行后重启（新 processor，head 重读全部内容）。
    fs::write(&source_path, "first\nsecond\nthird\n").expect("append log");
    let mut second = FileInputProcessor::new(
        config(&root, &source_path),
        FileRecordSink::new(output_path.clone()),
    );
    second.process_once().expect("second process");

    let records = read_output_records(&output_path);
    // head 重读全部 3 行，seq 从全局高水位 2 续号（而不是回退到 0 撞号）。
    let seqs: Vec<u64> = records.iter().map(|record| record.seq).collect();
    assert_eq!(seqs, vec![0, 1, 2, 3, 4]);
}

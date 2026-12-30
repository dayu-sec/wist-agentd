//! 通用文件指标来源：周期增量读取本地文件里的指标记录，原样透传指标名、值、
//! 时间戳与白名单 label。
//!
//! 这里刻意**不做** wparse 或任何具体来源的语义特判：
//! - 不改名、不累加、不查 `METRIC_SPECS`；
//! - 字段名、label 白名单来自网关下发的 `FileMetricsSource`；
//! - 只做机制校验（数值有限、字段缺失跳过、label 保留键保护、基数/行长度上限）。

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use wist_contracts::discovery::StringKeyValue;
use wist_contracts::work::{FileMetricsSource, UnitSensitivity, parse_interval_seconds};

use super::samples::{MetricsSampleGroup, MetricsSampleRecord};

const MAX_LINE_BYTES: usize = 1024 * 1024;
const MAX_READ_BYTES_PER_POLL: u64 = 4 * 1024 * 1024;
const MAX_SERIES_PER_SOURCE: usize = 2048;
const MAX_LABELS_PER_SAMPLE: usize = 32;
const MAX_LABEL_KEY_BYTES: usize = 128;
const MAX_LABEL_VALUE_BYTES: usize = 512;
const IDLE_POLL: Duration = Duration::from_millis(200);

const RESERVED_LABEL_KEYS: &[&str] = &["__name__", "agent", "instance"];

/// 网关下发到本机的一条文件指标采集目标。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileMetricsTarget {
    pub source: FileMetricsSource,
    pub family: String,
    pub unit_id: String,
    pub sensitivity: Option<UnitSensitivity>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct Checkpoint {
    offset: u64,
    #[serde(default)]
    dev: u64,
    #[serde(default)]
    ino: u64,
}

struct SourceState {
    target: FileMetricsTarget,
    next_at: Instant,
    checkpoint: Option<Checkpoint>,
    /// 最新一条记录按「指标名 + 排序后的 label」聚合出的样本，避免无新记录时丢失上一条。
    latest: BTreeMap<String, MetricsSampleRecord>,
    last_error: Option<String>,
}

struct Runtime {
    state_dir: PathBuf,
    sources: Vec<SourceState>,
    applied_key: String,
}

static RUNTIME: OnceLock<Mutex<Runtime>> = OnceLock::new();
static WORKER_STARTED: Mutex<bool> = Mutex::new(false);

/// 应用网关下发的文件指标目标集合；幂等。
pub fn apply(targets: Vec<FileMetricsTarget>, state_dir: &Path) {
    let key = apply_key(&targets, state_dir);
    let runtime = runtime();
    let mut guard = runtime.lock().unwrap_or_else(|p| p.into_inner());
    if guard.applied_key == key {
        return;
    }
    guard.state_dir = state_dir.to_path_buf();
    guard.applied_key = key;

    let mut existing: HashMap<String, SourceState> = std::mem::take(&mut guard.sources)
        .into_iter()
        .map(|state| (target_key(&state.target), state))
        .collect();
    let mut next = Vec::with_capacity(targets.len());
    for target in targets {
        // agentd 是最后一道：即使网关校验失效，也不读硬黑名单里的凭据/系统文件，
        // 且只接受机制上合法的路径（绝对、显式、非通配）。
        if let Err(reason) = target.source.validate() {
            log::warn!(
                "event=FileMetricsSourceRejected path={} detail=\"{reason}\"",
                target.source.path
            );
            continue;
        }
        if let Some(reason) = crate::telemetry::logs::files::glob_match::sensitive_path_reason(
            Path::new(&target.source.path),
        ) {
            log::warn!(
                "event=FileMetricsSourceRejected path={} detail=\"命中硬黑名单（{reason}）\"",
                target.source.path
            );
            continue;
        }
        let key = target_key(&target);
        if let Some(mut state) = existing.remove(&key) {
            let same_source = state.target.source == target.source;
            let same_origin = state.target.family == target.family
                && state.target.unit_id == target.unit_id
                && state.target.sensitivity == target.sensitivity;
            state.target = target;
            if !same_source {
                state.checkpoint = None;
                state.latest.clear();
            }
            if !same_source || !same_origin {
                state.next_at = Instant::now();
            }
            next.push(state);
        } else {
            next.push(SourceState {
                target,
                next_at: Instant::now(),
                checkpoint: None,
                latest: BTreeMap::new(),
                last_error: None,
            });
        }
    }
    guard.sources = next;
    drop(guard);
    ensure_worker();
}

/// 供 `collection_health` / 指标运行时上报的文件源状态（不参与样本本身）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FileMetricsHealth {
    pub active_sources: usize,
    pub failed_sources: usize,
    pub last_error: Option<String>,
}

/// 当前已应用的文件源健康快照。
pub fn health() -> FileMetricsHealth {
    let runtime = runtime();
    let guard = runtime.lock().unwrap_or_else(|p| p.into_inner());
    let mut failed_sources = 0usize;
    let mut last_error = None;
    for state in &guard.sources {
        if let Some(error) = &state.last_error {
            failed_sources += 1;
            if last_error.is_none() {
                last_error = Some(error.clone());
            }
        }
    }
    FileMetricsHealth {
        active_sources: guard.sources.len(),
        failed_sources,
        last_error,
    }
}

/// 当前活跃文件源的样本组，追加到指标样本快照。
pub fn snapshot_groups() -> Vec<MetricsSampleGroup> {
    let runtime = runtime();
    let guard = runtime.lock().unwrap_or_else(|p| p.into_inner());
    let mut groups = Vec::new();
    for state in &guard.sources {
        if state.latest.is_empty() {
            continue;
        }
        groups.push(MetricsSampleGroup {
            instance: crate::discovery::host::default_host_id(),
            samples: state.latest.values().cloned().collect(),
            family: state.target.family.clone(),
            unit: state.target.unit_id.clone(),
            sensitivity: state.target.sensitivity.clone(),
        });
    }
    groups
}

/// 撤掉所有文件源（测试 / 进程退出用）。
#[cfg(test)]
#[allow(dead_code)]
pub fn clear() {
    let runtime = runtime();
    let mut guard = runtime.lock().unwrap_or_else(|p| p.into_inner());
    guard.sources.clear();
    guard.applied_key.clear();
    guard.state_dir.clear();
}

fn runtime() -> &'static Mutex<Runtime> {
    RUNTIME.get_or_init(|| {
        Mutex::new(Runtime {
            state_dir: PathBuf::new(),
            sources: Vec::new(),
            applied_key: String::new(),
        })
    })
}

fn ensure_worker() {
    let mut started = WORKER_STARTED.lock().unwrap_or_else(|p| p.into_inner());
    if *started {
        return;
    }
    *started = true;
    let spawned = std::thread::Builder::new()
        .name("file-metrics".to_string())
        .spawn(|| {
            loop {
                std::thread::sleep(IDLE_POLL);
                poll_due();
            }
        });
    if let Err(err) = spawned {
        log::warn!("event=FileMetricsWorkerFailed detail=\"{err}\"");
        *started = false;
    }
}

fn poll_due() {
    let runtime = runtime();
    let mut guard = runtime.lock().unwrap_or_else(|p| p.into_inner());
    if guard.sources.is_empty() {
        return;
    }
    let now = Instant::now();
    let state_dir = guard.state_dir.clone();
    for state in &mut guard.sources {
        if state.next_at > now {
            continue;
        }
        let interval = parse_interval_seconds(&state.target.source.interval)
            .map(|secs| Duration::from_secs(secs.max(1) as u64))
            .unwrap_or(Duration::from_secs(15));
        state.next_at = now + interval;
        poll_one(state, &state_dir);
    }
}

fn poll_one(state: &mut SourceState, state_dir: &Path) {
    let source = &state.target.source;
    let path = Path::new(&source.path);
    let metadata = match fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(err) => {
            let message = format!("stat {}: {err}", source.path);
            if state.last_error.as_deref() != Some(message.as_str()) {
                log::warn!(
                    "event=FileMetricsSourceUnavailable path={} detail=\"{message}\"",
                    source.path
                );
                state.last_error = Some(message);
            }
            return;
        }
    };
    if !metadata.is_file() {
        state.last_error = Some(format!("{} 不是普通文件", source.path));
        return;
    }
    let len = metadata.len();
    let (dev, ino) = file_identity(&metadata);
    let checkpoint_path = checkpoint_path_for(state_dir, &source.path);
    let checkpoint = state
        .checkpoint
        .clone()
        .or_else(|| load_checkpoint(&checkpoint_path));
    let mut offset = match &checkpoint {
        Some(saved) if saved.dev == dev && saved.ino == ino && saved.offset <= len => saved.offset,
        Some(_) => 0,
        None => {
            if source.startup_position == "head" {
                0
            } else {
                len
            }
        }
    };
    if len <= offset {
        save_checkpoint(&checkpoint_path, &Checkpoint { offset, dev, ino });
        state.checkpoint = Some(Checkpoint { offset, dev, ino });
        state.last_error = None;
        return;
    }

    let mut file = match OpenOptions::new().read(true).open(path) {
        Ok(file) => file,
        Err(err) => {
            state.last_error = Some(format!("open {}: {err}", source.path));
            return;
        }
    };
    if let Err(err) = file.seek(SeekFrom::Start(offset)) {
        state.last_error = Some(format!("seek {}: {err}", source.path));
        return;
    }
    let remaining = len.saturating_sub(offset).min(MAX_READ_BYTES_PER_POLL);
    let mut buf = vec![0u8; remaining as usize];
    let read = match file.read(&mut buf) {
        Ok(read) => read,
        Err(err) => {
            state.last_error = Some(format!("read {}: {err}", source.path));
            return;
        }
    };
    buf.truncate(read);
    let Some(last_newline) = buf.iter().rposition(|byte| *byte == b'\n') else {
        // 还没读到完整的一行：不推进 offset，等下一次。
        return;
    };
    let complete = &buf[..=last_newline];
    let mut dropped = 0usize;
    for line in complete.split(|byte| *byte == b'\n') {
        if line.is_empty() {
            continue;
        }
        if line.len() > MAX_LINE_BYTES {
            dropped += 1;
            continue;
        }
        let Ok(value) = serde_json::from_slice::<Value>(line) else {
            dropped += 1;
            continue;
        };
        match sample_from_record(source, &value) {
            Some(sample) => {
                let key = sample_series_key(&sample);
                if state.latest.len() >= MAX_SERIES_PER_SOURCE && !state.latest.contains_key(&key) {
                    dropped += 1;
                    continue;
                }
                state.latest.insert(key, sample);
            }
            None => dropped += 1,
        }
    }
    if dropped > 0 {
        log::warn!(
            "event=FileMetricsRecordDropped path={} dropped={dropped}",
            source.path
        );
    }
    offset += complete.len() as u64;
    let saved = Checkpoint { offset, dev, ino };
    save_checkpoint(&checkpoint_path, &saved);
    state.checkpoint = Some(saved);
    state.last_error = None;
}

fn sample_from_record(source: &FileMetricsSource, record: &Value) -> Option<MetricsSampleRecord> {
    let object = record.as_object()?;
    let name = scalar_text(object.get(&source.name_field)?)?;
    if name.trim().is_empty() {
        return None;
    }
    let raw_value = object.get(&source.value_field)?;
    let value = value_from_field(raw_value)?;
    let value_type = if value.is_i64() || value.is_u64() {
        "gauge_i64"
    } else {
        "gauge_f64"
    };
    let timestamp_ms = source
        .timestamp_field
        .as_deref()
        .and_then(|field| object.get(field))
        .and_then(timestamp_from_field);
    let mut labels = Vec::new();
    for key in &source.label_fields {
        if labels.len() >= MAX_LABELS_PER_SAMPLE {
            break;
        }
        if key.is_empty()
            || key.len() > MAX_LABEL_KEY_BYTES
            || RESERVED_LABEL_KEYS.contains(&key.as_str())
        {
            continue;
        }
        let Some(field) = object.get(key) else {
            continue;
        };
        let Some(value) = scalar_text(field) else {
            continue;
        };
        if value.is_empty() || value.len() > MAX_LABEL_VALUE_BYTES {
            continue;
        }
        labels.push(StringKeyValue::new(key.as_str(), value));
    }
    Some(MetricsSampleRecord {
        name,
        value,
        value_type: value_type.to_string(),
        const_labels: Vec::new(),
        labels,
        timestamp_ms,
    })
}

fn scalar_text(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        Value::Bool(flag) => Some(flag.to_string()),
        _ => None,
    }
}

fn value_from_field(value: &Value) -> Option<Value> {
    let value = match value {
        Value::Array(items) if items.len() == 1 => &items[0],
        other => other,
    };
    match value {
        Value::Number(number) => Some(Value::Number(number.clone())),
        Value::String(text) => {
            let trimmed = text.trim();
            if let Ok(integer) = trimmed.parse::<i64>() {
                Some(Value::Number(integer.into()))
            } else {
                let float = trimmed.parse::<f64>().ok()?;
                if !float.is_finite() {
                    return None;
                }
                Some(Value::Number(serde_json::Number::from_f64(float)?))
            }
        }
        _ => None,
    }
}

fn timestamp_from_field(value: &Value) -> Option<i64> {
    match value {
        Value::Number(number) => number
            .as_i64()
            .or_else(|| number.as_f64().map(|v| v as i64)),
        Value::String(text) => text.trim().parse::<i64>().ok(),
        _ => None,
    }
}

fn sample_series_key(sample: &MetricsSampleRecord) -> String {
    let mut labels: Vec<&StringKeyValue> = sample.labels.iter().collect();
    labels.sort_by(|a, b| a.key.cmp(&b.key).then_with(|| a.value.cmp(&b.value)));
    let mut key = sample.name.clone();
    for label in labels {
        key.push('|');
        key.push_str(&label.key);
        key.push('=');
        key.push_str(&label.value);
    }
    key
}

fn target_key(target: &FileMetricsTarget) -> String {
    format!("{}/{}", target.family, target.unit_id)
}

fn apply_key(targets: &[FileMetricsTarget], state_dir: &Path) -> String {
    let mut value = state_dir.display().to_string();
    for target in targets {
        value.push('\n');
        value.push_str(&target_key(target));
        value.push('\n');
        if let Ok(text) = serde_json::to_string(&target.source) {
            value.push_str(&text);
        }
    }
    value
}

fn checkpoint_path_for(state_dir: &Path, path: &str) -> PathBuf {
    let hash = fnv1a64(path.as_bytes());
    state_dir
        .join("file-metrics")
        .join(format!("{hash:016x}.json"))
}

fn load_checkpoint(path: &Path) -> Option<Checkpoint> {
    let bytes = fs::read(path).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn save_checkpoint(path: &Path, checkpoint: &Checkpoint) {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let Ok(bytes) = serde_json::to_vec(checkpoint) else {
        return;
    };
    let temp = path.with_extension("json.tmp");
    if fs::write(&temp, bytes).is_ok() {
        let _ = fs::rename(&temp, path);
    }
}

fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf29ce484222325u64;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

#[cfg(unix)]
fn file_identity(metadata: &fs::Metadata) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    (metadata.dev(), metadata.ino())
}

#[cfg(not(unix))]
fn file_identity(_metadata: &fs::Metadata) -> (u64, u64) {
    (0, 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn source(path: &Path) -> FileMetricsSource {
        FileMetricsSource {
            path: path.display().to_string(),
            interval: "15s".to_string(),
            format: "jsonl".to_string(),
            name_field: "__name__".to_string(),
            value_field: "values".to_string(),
            timestamp_field: Some("ts".to_string()),
            label_fields: vec!["sink_group".to_string(), "instance".to_string()],
            startup_position: "head".to_string(),
        }
    }

    fn target(path: &Path) -> FileMetricsTarget {
        FileMetricsTarget {
            source: source(path),
            family: "ApplicationMetrics".to_string(),
            unit_id: "file-metrics-test".to_string(),
            sensitivity: None,
        }
    }

    #[test]
    fn parses_record_without_renaming_or_accumulating() {
        let line = r#"{"__name__":"wparse_send_to_sink","values":42,"ts":1700000000123,"sink_group":"demo","instance":"123"}"#;
        let record: Value = serde_json::from_str(line).unwrap();
        let sample = sample_from_record(&source(Path::new("/tmp/x.jsonl")), &record).unwrap();
        assert_eq!(sample.name, "wparse_send_to_sink");
        assert_eq!(sample.value, Value::Number(42.into()));
        assert_eq!(sample.timestamp_ms, Some(1700000000123));
        assert_eq!(
            sample.labels,
            vec![StringKeyValue::new("sink_group", "demo")]
        );
    }

    #[test]
    fn reads_incrementally_from_tail_and_keeps_series() {
        let dir = std::env::temp_dir().join(format!(
            "wist-file-metrics-test-{}-{}",
            std::process::id(),
            now_for_test()
        ));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("monitor.jsonl");
        let mut file = fs::File::create(&path).unwrap();
        writeln!(
            file,
            r#"{{"__name__":"wparse_receive_data","values":10,"ts":1000,"sink_group":"a"}}"#
        )
        .unwrap();
        writeln!(
            file,
            r#"{{"__name__":"wparse_send_to_sink","values":5,"ts":1001,"sink_group":"a"}}"#
        )
        .unwrap();
        drop(file);

        let mut state = SourceState {
            target: target(&path),
            next_at: Instant::now(),
            checkpoint: None,
            latest: BTreeMap::new(),
            last_error: None,
        };
        let state_dir = dir.join("state");
        poll_one(&mut state, &state_dir);
        assert_eq!(state.latest.len(), 2);
        assert_eq!(state.last_error, None);

        // 追加一行：只读新增部分，旧序列仍在。
        let mut file = OpenOptions::new().append(true).open(&path).unwrap();
        writeln!(
            file,
            r#"{{"__name__":"wparse_send_to_sink","values":7,"ts":1002,"sink_group":"a"}}"#
        )
        .unwrap();
        drop(file);
        poll_one(&mut state, &state_dir);
        assert_eq!(state.latest.len(), 2);
        let updated = state
            .latest
            .values()
            .find(|sample| sample.name == "wparse_send_to_sink")
            .unwrap();
        assert_eq!(updated.value, Value::Number(7.into()));
        assert_eq!(updated.timestamp_ms, Some(1002));
        let _ = fs::remove_dir_all(&dir);
    }

    fn now_for_test() -> u128 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0)
    }
}

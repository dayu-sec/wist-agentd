//! Durable local spool for structured telemetry records.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use tokio::fs::{File, OpenOptions};
use tokio::io::{AsyncBufReadExt, AsyncSeekExt, AsyncWriteExt, BufReader, SeekFrom};
use wist_contracts::telemetry_record::TelemetryRecord;
use wist_shared::fs::ensure_parent;

use crate::telemetry::warp_parse::RecordSink;

/// 回放游标旁路文件的后缀：`{spool}.ndjson.cursor`。
///
/// 内容是**下一条待发记录在 spool 里的字节偏移**。为什么必须有：回放逐批发送，一批成功
/// 就该被消费掉；但 spool 是追加文件，删前缀要重写整份，所以旧实现只能「整份读完才清空」。
/// 于是中途任何一批失败，下一拍就从第 0 字节重来 —— 已送达的数据被反复重发，下游背压时
/// 形成正反馈（issue #55，同一条日志被放大数百倍）。游标记账把重试从「重发全前缀」降到
/// 「只发剩下的」。
const CURSOR_EXTENSION: &str = "ndjson.cursor";
/// 已消费前缀超过这个量、且超过文件一半时，做一次压缩（重写剩余部分）。
///
/// 不压缩也能正确工作（积压按**还没送出去**的字节算，见 [`size_async`]），压缩是为了
/// 长故障期间不让已消费前缀在磁盘上无限堆积。
const COMPACT_MIN_BYTES: u64 = 1024 * 1024;

fn cursor_path(path: &Path) -> PathBuf {
    path.with_extension(CURSOR_EXTENSION)
}

/// 压缩临时文件：必须与 spool 同一目录（同一文件系统），`rename` 才是原子的。
fn compact_path(path: &Path) -> PathBuf {
    path.with_extension("ndjson.compact")
}

/// 以「只追加」方式打开路径，父目录按需创建；append 与隔离区共用同一份写入约定。
async fn open_append(path: &Path) -> io::Result<File> {
    ensure_parent(path)?;
    OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .await
}

pub async fn append_records_async(path: &Path, records: &[TelemetryRecord]) -> io::Result<()> {
    if records.is_empty() {
        return Ok(());
    }

    let mut file = open_append(path).await?;
    // 新文件 = 之前那份 spool 已经不在了（正常路径会连游标一起删）：游标随之失效，
    // 不清掉会让下一轮回放从旧偏移「跳读」新数据。
    if file.metadata().await?.len() == 0 {
        clear_cursor(path).await?;
    }
    let mut buffer = Vec::new();
    for record in records {
        buffer.clear();
        serde_json::to_writer(&mut buffer, record).map_err(io::Error::other)?;
        buffer.push(b'\n');
        file.write_all(&buffer).await?;
    }
    file.sync_all().await
}

#[cfg(test)]
pub fn append_records(path: &Path, records: &[TelemetryRecord]) -> io::Result<()> {
    block_on_io(append_records_async(path, records))
}

#[cfg(test)]
pub fn load_records(path: &Path) -> io::Result<Vec<TelemetryRecord>> {
    if !path.exists() {
        return Ok(Vec::new());
    }

    let content = fs::read_to_string(path)?;
    content
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(parse_record_line)
        .collect()
}

/// 文件字节数；文件不存在按 `None` 处理（spool 还没产生数据 = 不存在，不是错误）。
async fn metadata_len(path: &Path) -> io::Result<Option<u64>> {
    match tokio::fs::metadata(path).await {
        Ok(metadata) => Ok(Some(metadata.len())),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

/// spool 文件里有没有可读内容（**含已回放的前缀**）。
///
/// 注意：它回答的是“文件还在吗”，不是“还有没有要发的”。要后者用 [`size_async`]；
/// 已消费前缀的清理由回放负责（读完就删文件）。
pub async fn has_records_async(path: &Path) -> io::Result<bool> {
    Ok(metadata_len(path).await?.is_some_and(|len| len > 0))
}

#[cfg(test)]
pub fn has_records(path: &Path) -> io::Result<bool> {
    block_on_io(has_records_async(path))
}

/// spool 中**还没送出去**的字节数（已回放的前缀不计）；文件不存在视为 0。
///
/// 为什么不是文件大小：回放用游标增量消费，一次长故障期间文件里大部分可能已经是
/// 送达过的前缀。按文件大小判定会让一个“实际上只剩几十 KB 没发”的输入被判成超限、
/// 源端停采集（issue #55 的游标改造后必须这么算）。
pub async fn size_async(path: &Path) -> io::Result<u64> {
    let Some(len) = metadata_len(path).await? else {
        return Ok(0);
    };
    Ok(len.saturating_sub(load_cursor(path).await))
}

#[cfg(test)]
pub fn size(path: &Path) -> io::Result<u64> {
    block_on_io(size_async(path))
}

pub async fn replay_records_async<S: RecordSink>(
    path: &Path,
    sink: &mut S,
    batch_size: usize,
) -> io::Result<usize> {
    replay_records_with_compaction_min(path, sink, batch_size, COMPACT_MIN_BYTES).await
}

/// [`replay_records_async`] 的实现；压缩阈值可传，供测试把“大前缀”场景缩到几行。
async fn replay_records_with_compaction_min<S: RecordSink>(
    path: &Path,
    sink: &mut S,
    batch_size: usize,
    compact_min_bytes: u64,
) -> io::Result<usize> {
    let len = match tokio::fs::metadata(path).await {
        Ok(metadata) => metadata.len(),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            // spool 没了，游标也就没意义（正常路径是「删 spool 再删游标」）。
            clear_cursor_best_effort(path).await;
            return Ok(0);
        }
        Err(err) => return Err(err),
    };

    // 游标越界（文件被外部截断过）：按文件尾处理，宁重不丢。
    let start = load_cursor(path).await.min(len);
    let start = match compact_consumed_prefix(path, start, len, compact_min_bytes).await {
        Ok(true) => 0,
        Ok(false) => start,
        // 压缩只是“回收空间”，失败不能拖死回放：磁盘满 / 权限错时仍按游标继续发。
        Err(err) => {
            log::warn!(
                "telemetry spool: failed to compact {}: {err}; replaying from the cursor",
                path.display()
            );
            start
        }
    };

    let file = match File::open(path).await {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            clear_cursor_best_effort(path).await;
            return Ok(0);
        }
        Err(err) => return Err(err),
    };
    let mut reader = BufReader::new(file);
    if start > 0 {
        reader.seek(SeekFrom::Start(start)).await?;
    }

    let replayed = replay_batches(path, reader, sink, batch_size, start).await?;
    clear_async(path).await?;
    clear_cursor_best_effort(path).await;
    Ok(replayed)
}

/// 顺序读 spool 并按批交给 sink，返回本轮成功发出的记录数。
///
/// 只有全部送完才清空 spool；中途失败时 spool 必须留着，下次从游标继续。
async fn replay_batches<S: RecordSink>(
    path: &Path,
    mut reader: BufReader<File>,
    sink: &mut S,
    batch_size: usize,
    start: u64,
) -> io::Result<usize> {
    let capacity = batch_size.max(1);
    let mut batch = Vec::with_capacity(capacity);
    // 每条记录在 spool 里的结束偏移：一批只送达前 k 条时，游标必须停在 `ends[k-1]`。
    let mut ends: Vec<u64> = Vec::with_capacity(capacity);
    let mut raw = Vec::new();
    let mut offset = start;
    let mut replayed = 0usize;

    loop {
        match next_line(path, &mut reader, &mut raw, &mut offset).await? {
            SpoolLine::Eof => break,
            SpoolLine::Quarantined => {
                // 批内还有未送达的记录时不能把游标推过它们 —— 只在批次边界上记账。
                if batch.is_empty() {
                    store_cursor(path, offset).await?;
                }
            }
            SpoolLine::Record(record) => {
                batch.push(*record);
                ends.push(offset);
                if batch.len() >= capacity {
                    replayed += flush_batch(path, sink, &mut batch, &mut ends).await?;
                }
            }
        }
    }
    replayed += flush_batch(path, sink, &mut batch, &mut ends).await?;
    Ok(replayed)
}

/// 一行 spool 的解读。
///
/// 记录用 `Box` 装：一个 `TelemetryRecord` 五百多字节，而这个枚举在回放循环里
/// 每行就要过一次栈，大体积内联变体会把枚举整体撑大（clippy 的 `large_enum_variant`）。
enum SpoolLine {
    /// 一条可回放的记录。
    Record(Box<TelemetryRecord>),
    /// 读不动的行（已隔离）。
    Quarantined,
    /// 读到文件尾。
    Eof,
}

/// 取下一条可回放的记录：空行跳过，读不动的行隔离后跳过，并推进 `offset`。
///
/// **按字节读**，不按 `read_line`（String）：非法 UTF-8 时 `read_line` 会先把字节
/// 从流里取走再报错，字节既丢了、`offset` 也没前进 —— 游标停在原地，这个输入从此
/// 每拍都在同一处失败、再也不投递（正是隔离机制本来要防的“行永不消失”）。
async fn next_line(
    path: &Path,
    reader: &mut BufReader<File>,
    raw: &mut Vec<u8>,
    offset: &mut u64,
) -> io::Result<SpoolLine> {
    loop {
        raw.clear();
        if reader.read_until(b'\n', raw).await? == 0 {
            return Ok(SpoolLine::Eof);
        }
        *offset += raw.len() as u64;
        if raw.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        // 一行读不动的 JSON 不能让整个输入**永久卡死**：过去它会让回放永远失败、spool 永不清空，
        // 该输入从此既不产出、也报不出新东西（唯一一种“行永不消失”的故障）。
        // 把坏行**隔离**到 `{spool}.ndjson.bad`（留证，不静默丢）后跳过，队列才能继续往前排。
        match parse_record_bytes(raw) {
            Ok(record) => return Ok(SpoolLine::Record(Box::new(record))),
            Err(err) => {
                // 隔离保留**原始字节**：坏行可能就是唯一的证据（磁盘损坏 / 写入端 bug）。
                quarantine_line(path, raw).await?;
                log::warn!(
                    "telemetry spool: quarantined an unreadable record from {}: {err}",
                    path.display()
                );
                return Ok(SpoolLine::Quarantined);
            }
        }
    }
}

/// 把攒好的一批记录交给 sink，并把游标推进到**已完整送达**的最后一条。
///
/// 失败时游标只走到实际送达的位置：剩下的留在 spool 里，下次从这里继续 —— 既不重发前缀，
/// 也不丢未送达的数据（issue #55）。
async fn flush_batch<S: RecordSink>(
    path: &Path,
    sink: &mut S,
    batch: &mut Vec<TelemetryRecord>,
    ends: &mut Vec<u64>,
) -> io::Result<usize> {
    if batch.is_empty() {
        return Ok(0);
    }
    let outcome = sink.write_records(batch).await;
    let total = batch.len();
    let delivered = outcome.delivered().min(total);
    if delivered > 0 {
        // 先落游标再返回：批成功而游标没写下去，最坏是重发这一批（重复），不会丢。
        store_cursor(path, ends[delivered - 1]).await?;
    }
    batch.clear();
    ends.clear();
    match outcome.into_error() {
        None if delivered == total => Ok(delivered),
        // “没报错但只送达一部分”是破坏契约的：按失败处理，否则尾巴会被静默丢掉。
        None => Err(io::Error::other(format!(
            "record sink reported success after {delivered}/{total} records"
        ))),
        Some(err) => Err(err),
    }
}

/// 读回放游标；缺失 / 损坏一律当 0（宁重不丢）。
async fn load_cursor(path: &Path) -> u64 {
    let cursor = cursor_path(path);
    match tokio::fs::read_to_string(&cursor).await {
        Ok(raw) => raw.trim().parse().unwrap_or_else(|err| {
            log::warn!(
                "telemetry spool: unreadable replay cursor {}: {err}; replaying from the start",
                cursor.display()
            );
            0
        }),
        Err(err) if err.kind() == io::ErrorKind::NotFound => 0,
        Err(err) => {
            log::warn!(
                "telemetry spool: failed to read replay cursor {}: {err}; replaying from the start",
                cursor.display()
            );
            0
        }
    }
}

async fn store_cursor(path: &Path, offset: u64) -> io::Result<()> {
    let cursor = cursor_path(path);
    ensure_parent(&cursor)?;
    tokio::fs::write(&cursor, offset.to_string()).await
}

async fn clear_cursor(path: &Path) -> io::Result<()> {
    match tokio::fs::remove_file(cursor_path(path)).await {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

/// 删游标；失败只告警。
///
/// spool 已经排空 / 已经不在了的时候，游标只是个残留物：下一拍会被 NotFound 分支兜住。
/// 让清理失败把一轮“实际上已经成功”的回放报成失败，只会制造假故障。
async fn clear_cursor_best_effort(path: &Path) {
    if let Err(err) = clear_cursor(path).await {
        log::warn!(
            "telemetry spool: failed to remove replay cursor {}: {err}",
            cursor_path(path).display()
        );
    }
}

/// 回放游标文件路径（诊断侧也要它：积压应当按“还没送出去”的字节算）。
pub(crate) fn replay_cursor_path(path: &Path) -> PathBuf {
    cursor_path(path)
}

/// 已回放（已送达）的前缀字节数；游标缺失或损坏按 0。
pub(crate) fn consumed_prefix_bytes(path: &Path) -> u64 {
    fs::read_to_string(replay_cursor_path(path))
        .ok()
        .and_then(|raw| raw.trim().parse().ok())
        .unwrap_or(0)
}

/// 把已消费的前缀从 spool 里去掉（只在 `consumed` 足够大时做，避免每拍重写整份）。
///
/// 顺序是**先把游标写回 0，再原子替换文件**：中途崩溃最坏是重发一遍（重复），绝不会出现
/// 「游标指向已不存在的偏移」而跳过未发数据。返回是否真的压缩了。
async fn compact_consumed_prefix(
    path: &Path,
    consumed: u64,
    len: u64,
    min_bytes: u64,
) -> io::Result<bool> {
    if consumed < min_bytes || consumed.saturating_mul(2) < len {
        return Ok(false);
    }
    let mut source = File::open(path).await?;
    source.seek(SeekFrom::Start(consumed)).await?;
    let temp_path = compact_path(path);
    let mut temp = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&temp_path)
        .await?;
    tokio::io::copy(&mut source, &mut temp).await?;
    temp.sync_all().await?;
    drop(temp);
    drop(source);
    store_cursor(path, 0).await?;
    tokio::fs::rename(&temp_path, path).await?;
    Ok(true)
}

/// 把一行读不动的 spool 记录挪到 `{spool}.ndjson.bad`：留证，但不再挡着后面的记录。
///
/// 为什么不是丢掉：这一行可能就是唯一的证据（写入端 bug / 磁盘损坏）。
/// 为什么不直接失败：失败会把整个输入钉死（回放永远不过 → spool 永不清空 → 不再产出）。
/// 参数是**原始字节**：非法 UTF-8 的残行也要原样留下。
async fn quarantine_line(path: &Path, line: &[u8]) -> io::Result<()> {
    let mut file = open_append(&path.with_extension("ndjson.bad")).await?;
    file.write_all(line).await?;
    if line.ends_with(b"\n") {
        return Ok(());
    }
    file.write_all(b"\n").await
}

#[cfg(test)]
pub fn replay_records<S: RecordSink>(
    path: &Path,
    sink: &mut S,
    batch_size: usize,
) -> io::Result<usize> {
    block_on_io(replay_records_async(path, sink, batch_size))
}

pub async fn clear_async(path: &Path) -> io::Result<()> {
    match tokio::fs::remove_file(path).await {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

#[cfg(test)]
pub fn clear(path: &Path) -> io::Result<()> {
    block_on_io(clear_async(path))
}

#[cfg(test)]
fn parse_record_line(line: &str) -> io::Result<TelemetryRecord> {
    parse_record_bytes(line.as_bytes())
}

/// 按字节解析一行记录：非法 UTF-8 只让**这一行**读不动（进隔离），不会变成 IO 错误。
fn parse_record_bytes(raw: &[u8]) -> io::Result<TelemetryRecord> {
    let mut body = raw;
    // 行尾可能是 `\r\n`：两者都要剥，否则 serde 会把 `\r` 算进最后一个字段。
    while let Some(stripped) = body
        .strip_suffix(b"\n")
        .or_else(|| body.strip_suffix(b"\r"))
    {
        body = stripped;
    }
    serde_json::from_slice::<TelemetryRecord>(body).map_err(io::Error::other)
}

#[cfg(test)]
fn block_on_io<T>(future: impl std::future::Future<Output = io::Result<T>>) -> io::Result<T> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(future)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io;
    use std::path::{Path, PathBuf};
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::{
        append_records, append_records_async, clear, cursor_path, has_records, has_records_async,
        load_records, replay_records, replay_records_async, size,
    };
    use crate::telemetry::warp_parse::{RecordSink, RecordWrite};
    use wist_contracts::telemetry_record::TelemetryRecord;

    fn temp_file(name: &str) -> PathBuf {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("duration")
            .as_nanos();
        std::env::temp_dir().join(format!("wist-agentd-spool-{name}-{suffix}.ndjson"))
    }

    fn record(body: &str) -> TelemetryRecord {
        TelemetryRecord::new_log(
            "agent-a".to_string(),
            "2026-04-13T00:00:00Z".to_string(),
            "input-a".to_string(),
            "/tmp/app.log".to_string(),
            body.to_string(),
            0,
            body.len() as u64,
            0,
        )
    }

    fn encoded(record: &TelemetryRecord) -> String {
        serde_json::to_string(record).expect("encode")
    }

    fn bad_path(spool: &Path) -> PathBuf {
        spool.with_extension("ndjson.bad")
    }

    fn bodies(records: &[TelemetryRecord]) -> Vec<&str> {
        records.iter().map(|record| record.body.as_str()).collect()
    }

    #[test]
    fn append_and_load_round_trip_records() {
        let path = temp_file("round-trip");
        append_records(&path, &[record("a"), record("b")]).expect("append");

        let loaded = load_records(&path).expect("load");

        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[0].body, "a");
        assert_eq!(loaded[1].body, "b");
        fs::remove_file(path).ok();
    }

    #[test]
    fn clear_removes_spool_file() {
        let path = temp_file("clear");
        append_records(&path, &[record("a")]).expect("append");

        clear(&path).expect("clear");

        assert!(!path.exists());
    }

    #[test]
    fn size_is_zero_when_missing_and_bytes_when_present() {
        let path = temp_file("size");

        assert_eq!(size(&path).expect("size missing"), 0);

        append_records(&path, &[record("a")]).expect("append");

        assert!(size(&path).expect("size present") > 0);
        fs::remove_file(path).ok();
    }

    #[tokio::test]
    async fn append_without_records_is_a_noop_and_creates_no_file() {
        let path = temp_file("append-empty");

        append_records_async(&path, &[])
            .await
            .expect("append empty");

        assert!(!path.exists(), "空批次不该凭空造出 spool 文件");
        assert!(!has_records_async(&path).await.expect("has records"));
        assert_eq!(super::size_async(&path).await.expect("size"), 0);
    }

    #[test]
    fn has_records_is_false_when_spool_is_missing() {
        let path = temp_file("has-records-missing");

        assert!(!has_records(&path).expect("has records missing"));
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn replay_missing_spool_reports_nothing_to_do() {
        let path = temp_file("replay-missing");

        let mut sink = TestSink::default();
        let replayed = replay_records_async(&path, &mut sink, 8)
            .await
            .expect("replay missing spool");

        assert_eq!(replayed, 0);
        assert!(sink.records.is_empty());
        assert!(!path.exists(), "不存在的 spool 不能被凭空创建");
    }

    #[tokio::test]
    async fn replay_empty_spool_clears_it() {
        let path = temp_file("replay-empty");
        fs::write(&path, "").expect("seed empty");

        let mut sink = TestSink::default();
        let replayed = replay_records_async(&path, &mut sink, 4)
            .await
            .expect("replay empty spool");

        assert_eq!(replayed, 0);
        assert!(!path.exists(), "空 spool 也要清掉，否则会一直占着队列");
    }

    #[tokio::test]
    async fn replay_skips_blank_lines() {
        let path = temp_file("replay-blank");
        fs::write(
            &path,
            format!(
                "\n{}\n   \n{}\n\n",
                encoded(&record("a")),
                encoded(&record("b"))
            ),
        )
        .expect("seed");

        let mut sink = TestSink::default();
        let replayed = replay_records_async(&path, &mut sink, 8)
            .await
            .expect("replay");

        assert_eq!(replayed, 2, "空行既不算记录，也不该被当成坏行");
        assert_eq!(sink.records.len(), 2);
        assert!(!path.exists());
        assert!(!bad_path(&path).exists(), "空行不该进隔离区");
    }

    #[tokio::test]
    async fn replay_sends_everything_when_batch_size_is_zero() {
        // batch_size 0 会被夹到 1：契约是「至少一批一条」，不是「一条都不发」。
        let path = temp_file("replay-zero-batch");
        fs::write(
            &path,
            format!(
                "{}\n{}\n{}\n",
                encoded(&record("a")),
                encoded(&record("b")),
                encoded(&record("c"))
            ),
        )
        .expect("seed");

        let mut sink = TestSink::default();
        let replayed = replay_records_async(&path, &mut sink, 0)
            .await
            .expect("replay");

        assert_eq!(replayed, 3);
        assert_eq!(sink.records.len(), 3);
        assert_eq!(sink.batches, 3, "batch_size 0 等价于逐条发送");
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn a_corrupt_spool_line_is_quarantined_instead_of_wedging_the_input() {
        // 过去：一行坏 JSON 让回放永远失败 ⇒ spool 永不清空 ⇒ 该输入从此既不产出、
        // 也报不出新东西（唯一一种「行永不消失」的故障）。
        // 现在：坏行挪到 `{spool}.ndjson.bad`（留证）后跳过，后面的记录照常发出。
        let path = temp_file("corrupt");
        let good_before = encoded(&record("before"));
        let good_after = encoded(&record("after"));
        fs::write(&path, format!("{good_before}\n{{ not json\n{good_after}\n")).expect("seed");

        let mut sink = TestSink::default();
        let replayed = replay_records_async(&path, &mut sink, 128)
            .await
            .expect("replay must not fail on a corrupt line");

        assert_eq!(replayed, 2, "坏行之外的两条要照常发出");
        assert!(sink.records.len() == 2);
        assert!(
            !has_records_async(&path).await.expect("has records"),
            "队列要能排空，否则这个输入被一行坏数据钉死"
        );

        let quarantined = fs::read_to_string(bad_path(&path)).expect("quarantine file");
        assert!(
            quarantined.contains("not json"),
            "坏行要留证：{quarantined:?}"
        );

        fs::remove_file(&path).ok();
        fs::remove_file(bad_path(&path)).ok();
    }

    #[tokio::test]
    async fn quarantine_keeps_earlier_evidence_and_terminates_the_new_line() {
        // 坏行可能没有结尾换行（例如被截断的尾行）：隔离区必须自己补上，
        // 否则下一条证据会和它粘成一行、从此再也分不开。
        let path = temp_file("quarantine-append");
        fs::write(&path, "{ broken tail").expect("seed spool");
        fs::write(bad_path(&path), "{\"earlier\":true}\n").expect("seed evidence");

        let mut sink = TestSink::default();
        let replayed = replay_records_async(&path, &mut sink, 8)
            .await
            .expect("replay");

        assert_eq!(replayed, 0);
        let evidence = fs::read_to_string(bad_path(&path)).expect("quarantine file");
        assert_eq!(
            evidence, "{\"earlier\":true}\n{ broken tail\n",
            "旧证据要留着，新证据要单独成行"
        );

        fs::remove_file(&path).ok();
        fs::remove_file(bad_path(&path)).ok();
    }

    #[test]
    fn replay_records_streams_batches_and_clears_spool_on_success() {
        let path = temp_file("replay");
        append_records(&path, &[record("a"), record("b"), record("c")]).expect("append");
        let mut sink = TestSink::default();

        let replayed = replay_records(&path, &mut sink, 2).expect("replay");

        assert_eq!(replayed, 3);
        assert_eq!(sink.records.len(), 3);
        assert_eq!(sink.batches, 2, "3 条 / 每批 2 条 = 2 批");
        assert!(!has_records(&path).expect("spool presence"));
        assert!(!cursor_path(&path).exists(), "游标要跟 spool 一起清掉");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn replay_records_leaves_spool_when_sink_fails() {
        let path = temp_file("replay-fail");
        append_records_async(&path, &[record("a"), record("b"), record("c")])
            .await
            .expect("append");
        let mut sink = TestSink {
            fail_after_batches: Some(1),
            ..Default::default()
        };

        let err = replay_records_async(&path, &mut sink, 2)
            .await
            .expect_err("replay should fail");

        assert_eq!(err.kind(), io::ErrorKind::Other);
        assert!(has_records_async(&path).await.expect("spool presence"));
        fs::remove_file(&path).ok();
        fs::remove_file(cursor_path(&path)).ok();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn replay_resumes_after_the_delivered_prefix() {
        // issue #55：第 2 批停住时，第 1 批与第 2 批开头已经送达；下一轮只能从断点继续，
        // 不能把前 3 条重发一遍（下游背压时的正反馈就是从这里来的）。
        let path = temp_file("replay-resume");
        append_records_async(&path, &[record("a"), record("b"), record("c"), record("d")])
            .await
            .expect("append");

        let mut stalled = TestSink {
            fail_after_batches: Some(1),
            partial: Some(1),
            ..Default::default()
        };
        let err = replay_records_async(&path, &mut stalled, 2)
            .await
            .expect_err("second batch stalls");
        assert_eq!(err.kind(), io::ErrorKind::Other);
        assert_eq!(
            bodies(&stalled.records),
            ["a", "b", "c"],
            "第一批整批 + 第二批送达的头一条"
        );

        let mut recovered = TestSink::default();
        let replayed = replay_records_async(&path, &mut recovered, 2)
            .await
            .expect("resume from cursor");

        assert_eq!(replayed, 1);
        assert_eq!(
            bodies(&recovered.records),
            ["d"],
            "已送达的前缀不许重发（这就是 350 倍放大的根源）"
        );
        assert!(!has_records_async(&path).await.expect("spool presence"));
        assert!(
            !cursor_path(&path).exists(),
            "排空后游标也要删掉，不能留下脏游标"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_recreated_spool_drops_the_stale_cursor_instead_of_skipping_data() {
        // 外部把 spool 删了但游标还在（例如运维清积压）：新记录不能被旧偏移跳掉。
        let path = temp_file("cursor-stale");
        append_records_async(&path, &[record("old")])
            .await
            .expect("append old");
        fs::write(cursor_path(&path), "4096").expect("seed stale cursor");
        fs::remove_file(&path).expect("drop spool");

        append_records_async(&path, &[record("new")])
            .await
            .expect("append new");

        let mut sink = TestSink::default();
        let replayed = replay_records_async(&path, &mut sink, 8)
            .await
            .expect("replay");

        assert_eq!(replayed, 1);
        assert_eq!(bodies(&sink.records), ["new"], "新记录不能被旧游标跳过");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn an_invalid_utf8_line_is_quarantined_instead_of_wedging_the_input() {
        // 旧实现按 `read_line`（String）读：非法 UTF-8 会先把字节从流里取走再报错，
        // 游标不前进 → 每拍在同一处失败，这个输入再也不投递。现在只让这一行进隔离。
        let path = temp_file("bad-utf8");
        let mut seeded = Vec::new();
        seeded.extend_from_slice(encoded(&record("before")).as_bytes());
        seeded.push(b'\n');
        seeded.extend_from_slice(&[b'{', 0xff, 0xfe, b'x']);
        seeded.push(b'\n');
        seeded.extend_from_slice(encoded(&record("after")).as_bytes());
        seeded.push(b'\n');
        fs::write(&path, &seeded).expect("seed");

        let mut sink = TestSink::default();
        let replayed = replay_records_async(&path, &mut sink, 8)
            .await
            .expect("replay must not fail on invalid utf-8");

        assert_eq!(replayed, 2, "好坏行之外的两条要照常发出");
        assert_eq!(bodies(&sink.records), ["before", "after"]);
        assert!(
            !has_records_async(&path).await.expect("has records"),
            "队列要能排空，否则这个输入被一行坏字节钉死"
        );

        let evidence = fs::read(bad_path(&path)).expect("quarantine file");
        assert!(
            evidence.windows(2).any(|window| window == [0xff, 0xfe]),
            "隔离区要保留原始字节：{evidence:?}"
        );

        fs::remove_file(bad_path(&path)).ok();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_bad_line_inside_a_pending_batch_never_moves_the_cursor_past_undelivered_records() {
        // 批内还有未送达的记录时，坏行被隔离了也不能把游标推过去 —— 否则被跳过的就是
        // 一条**没送到**的记录（丢数据）。代价是这条坏行会被再次隔离（只多一行证据）。
        let path = temp_file("cursor-bad-line");
        fs::write(
            &path,
            format!(
                "{}\n{{ not json\n{}\n",
                encoded(&record("a")),
                encoded(&record("b"))
            ),
        )
        .expect("seed");

        let mut stalled = TestSink {
            fail_after_batches: Some(0),
            partial: Some(1),
            ..Default::default()
        };
        let _ = replay_records_async(&path, &mut stalled, 2).await;
        assert_eq!(bodies(&stalled.records), ["a"]);

        let mut recovered = TestSink::default();
        let replayed = replay_records_async(&path, &mut recovered, 2)
            .await
            .expect("resume");

        assert_eq!(
            bodies(&recovered.records),
            ["b"],
            "已送达的 a 不能重发，未送达的 b 不能丢"
        );
        assert_eq!(replayed, 1);
        let evidence = fs::read_to_string(bad_path(&path)).expect("quarantine file");
        assert!(evidence.contains("not json"), "坏行仍然要留证");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn compaction_preserves_the_undelivered_tail() {
        // 压缩发生在回放前：换文件后游标归零，但**未送达的部分必须一字不少**。
        let path = temp_file("compact-resume");
        append_records_async(
            &path,
            &[record("r1"), record("r2"), record("r3"), record("r4")],
        )
        .await
        .expect("append");
        let second_end = (encoded(&record("r1")).len() + encoded(&record("r2")).len() + 2) as u64;
        super::store_cursor(&path, second_end)
            .await
            .expect("seed cursor");

        let mut sink = TestSink::default();
        let replayed = super::replay_records_with_compaction_min(&path, &mut sink, 8, 1)
            .await
            .expect("replay");

        assert_eq!(replayed, 2);
        assert_eq!(
            bodies(&sink.records),
            ["r3", "r4"],
            "压缩后仍应只补发未送达的两条"
        );
        assert!(!has_records_async(&path).await.expect("spool presence"));
        assert!(!cursor_path(&path).exists());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_failed_compaction_does_not_block_replay() {
        // 压缩只是“回收空间”：磁盘满 / 权限错时跳过它，该发的还要发。
        let path = temp_file("compact-failure");
        append_records_async(&path, &[record("a"), record("b")])
            .await
            .expect("append");
        let first_end = encoded(&record("a")).len() as u64 + 1;
        super::store_cursor(&path, first_end)
            .await
            .expect("seed cursor");
        // 压缩临时路径被一个目录占着 → 压缩一定失败。
        let blocker = super::compact_path(&path);
        fs::create_dir(&blocker).expect("block compact path");

        let mut sink = TestSink::default();
        let replayed = super::replay_records_with_compaction_min(&path, &mut sink, 8, 1)
            .await
            .expect("compaction failure must not fail the replay");

        assert_eq!(replayed, 1);
        assert_eq!(bodies(&sink.records), ["b"]);

        fs::remove_dir(&blocker).ok();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_fully_consumed_spool_is_deleted_without_resending() {
        // 崩溃在“全部送达”与“删文件”之间：下一拍只能删文件，不能重发。
        let path = temp_file("cursor-at-eof");
        append_records_async(&path, &[record("a"), record("b")])
            .await
            .expect("append");
        let len = super::size_async(&path).await.expect("size");
        super::store_cursor(&path, len).await.expect("seed cursor");

        let mut sink = TestSink::default();
        let replayed = replay_records_async(&path, &mut sink, 8)
            .await
            .expect("replay");

        assert_eq!(replayed, 0, "已经全部送达，不该再发");
        assert!(sink.records.is_empty());
        assert!(!has_records_async(&path).await.expect("spool presence"));
        assert!(!cursor_path(&path).exists());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn size_counts_only_the_undelivered_tail() {
        // 积压判定用“还没送出去”的字节：否则长故障后的已消费前缀会把输入误判成超限。
        let path = temp_file("size-pending");
        append_records_async(&path, &[record("a"), record("b")])
            .await
            .expect("append");
        let len = super::size_async(&path).await.expect("size");
        let first_end = encoded(&record("a")).len() as u64 + 1;
        super::store_cursor(&path, first_end)
            .await
            .expect("seed cursor");

        assert_eq!(
            super::size_async(&path).await.expect("size"),
            len - first_end,
            "已回放的前缀不能算成积压"
        );

        super::store_cursor(&path, len)
            .await
            .expect("cursor at eof");
        assert_eq!(
            super::size_async(&path).await.expect("size"),
            0,
            "全部送达后积压为 0（即使文件还没删）"
        );

        fs::remove_file(&path).ok();
        fs::remove_file(cursor_path(&path)).ok();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_sink_that_claims_success_without_delivering_everything_keeps_the_tail() {
        // 契约：没报错就等于整批送达。破坏契约时不能静默丢尾巴 —— 按失败保留剩余。
        let path = temp_file("silent-partial");
        append_records_async(&path, &[record("a"), record("b")])
            .await
            .expect("append");

        let mut liar = TestSink {
            silent_partial: Some(1),
            ..Default::default()
        };
        let err = replay_records_async(&path, &mut liar, 2)
            .await
            .expect_err("contract violation must surface as a failure");
        assert!(err.to_string().contains("1/2"), "要能看出送达了几条：{err}");
        assert_eq!(bodies(&liar.records), ["a"]);

        let mut recovered = TestSink::default();
        let replayed = replay_records_async(&path, &mut recovered, 2)
            .await
            .expect("resume");
        assert_eq!(replayed, 1);
        assert_eq!(bodies(&recovered.records), ["b"], "尾巴不能丢");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn repeated_stalls_deliver_each_record_exactly_once() {
        // issue #55 的回归锁：旧实现每轮从第 0 字节重发（1+2+3+… 条），下游被放大；
        // 新实现每轮只前进一条，总投递量 = 记录数。
        let path = temp_file("replay-no-amplification");
        let records: Vec<TelemetryRecord> =
            (0..10).map(|index| record(&format!("r{index}"))).collect();
        append_records_async(&path, &records).await.expect("append");

        let mut delivered = Vec::new();
        for attempt in 0..20 {
            let mut stalled = TestSink {
                fail_after_batches: Some(0),
                partial: Some(1),
                ..Default::default()
            };
            let _ = replay_records_async(&path, &mut stalled, 1).await;
            delivered.extend(stalled.records);
            if !has_records_async(&path).await.expect("spool presence") {
                break;
            }
            assert!(attempt < 19, "spool 应逐步排空，而不是原地打转");
        }

        let expected: Vec<String> = (0..10).map(|index| format!("r{index}")).collect();
        assert_eq!(
            bodies(&delivered),
            expected.iter().map(String::as_str).collect::<Vec<_>>(),
            "每条记录恰好投递一次（350 倍放大的回归）"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_corrupt_cursor_replays_from_the_start_instead_of_skipping_data() {
        let path = temp_file("cursor-corrupt");
        append_records_async(&path, &[record("a"), record("b")])
            .await
            .expect("append");
        fs::write(cursor_path(&path), "not-a-number").expect("seed cursor");

        let mut sink = TestSink::default();
        let replayed = replay_records_async(&path, &mut sink, 8)
            .await
            .expect("replay");

        assert_eq!(replayed, 2, "游标坏了只能重复，不能跳过未发数据");
        assert_eq!(bodies(&sink.records), ["a", "b"]);
        assert!(!cursor_path(&path).exists());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn compaction_drops_the_consumed_prefix_and_resets_the_cursor() {
        let path = temp_file("compact");
        append_records_async(&path, &[record("a"), record("b")])
            .await
            .expect("append");
        let len = super::size_async(&path).await.expect("size");
        let first_end = encoded(&record("a")).len() as u64 + 1;

        let compacted = super::compact_consumed_prefix(&path, first_end, len, 1)
            .await
            .expect("compact");

        assert!(compacted);
        assert_eq!(
            bodies(&load_records(&path).expect("load")),
            ["b"],
            "已消费的前缀要被去掉"
        );
        assert_eq!(super::load_cursor(&path).await, 0, "文件换了，游标归零");

        // 前缀太小时不压缩（否则每拍都在重写整份 spool）。
        assert!(
            !super::compact_consumed_prefix(&path, 1, len, 1024)
                .await
                .expect("no compact"),
            "低于阈值不该重写文件"
        );

        fs::remove_file(&path).ok();
        fs::remove_file(cursor_path(&path)).ok();
    }

    #[derive(Default)]
    struct TestSink {
        records: Vec<TelemetryRecord>,
        fail_after_batches: Option<usize>,
        /// 失败的那一批里先送达多少条（模拟写停住：前缀已经到对端了）。
        partial: Option<usize>,
        /// 破坏契约的 sink：声称成功但只送达这么多条。
        silent_partial: Option<usize>,
        batches: usize,
    }

    impl RecordSink for TestSink {
        async fn write_records(&mut self, records: &[TelemetryRecord]) -> RecordWrite {
            self.batches += 1;
            if let Some(limit) = self.silent_partial {
                let delivered = limit.min(records.len());
                self.records.extend_from_slice(&records[..delivered]);
                return RecordWrite::complete(delivered);
            }
            if self
                .fail_after_batches
                .is_some_and(|limit| self.batches > limit)
            {
                let delivered = self.partial.unwrap_or(0).min(records.len());
                self.records.extend_from_slice(&records[..delivered]);
                return RecordWrite::partial(delivered, io::Error::other("sink unavailable"));
            }
            self.records.extend_from_slice(records);
            RecordWrite::complete(records.len())
        }
    }
}

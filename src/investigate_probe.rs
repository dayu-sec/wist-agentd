//! 安全向调查题共用的小工具：**有界读取 + 覆盖三态 + 时间**。
//!
//! 三个题（`accounts` / `persistence` / `exposure`）都要回答同一件事的三种形态：
//! “这个文件我读到了吗？”——读到、被拒（权限）、还是不存在。把它们混成一种，
//! 就会出现“读不到 = 没有 = 安全”，这是安全类报告最危险的失败方式。
//!
//! 这里只放**没有题目语义**的东西；判定规则留在各自的 `investigate_<topic>.rs`。

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use time::format_description::well_known::Rfc3339;

use crate::investigate::{Coverage, FileStamp, Row};

/// 近多少天内的变更加一条警告（新增授权 / 新单元 / 新 key 是最值得人看一眼的变化）。
pub(crate) const RECENT_DAYS: u64 = 7;

/// 覆盖三态的计数器。只在“读一个具体来源”时用：`checked` 读到了，`denied` 权限不足，
/// `skipped` 不存在 / 类型不对 / 超出预算。
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct Tally {
    pub(crate) checked: usize,
    pub(crate) denied: usize,
    pub(crate) skipped: usize,
}

impl Tally {
    /// 读一个来源。
    ///
    /// `checked` 记的是**检查次数**（包含不存在与读不了的）：这样一节只要看过任意一个来源，
    /// 就必然带 `coverage`，不会出现“零计数被当成没有边界”。`denied` / `skipped` 再细分原因。
    pub(crate) fn read(&mut self, path: &Path) -> Option<String> {
        self.checked += 1;
        match fs::read_to_string(path) {
            Ok(text) => Some(text),
            Err(err) => {
                self.count_error(&err);
                None
            }
        }
    }

    pub(crate) fn list(&mut self, path: &Path) -> Option<Vec<PathBuf>> {
        self.checked += 1;
        match fs::read_dir(path) {
            Ok(entries) => Some(entries.flatten().map(|entry| entry.path()).collect()),
            Err(err) => {
                self.count_error(&err);
                None
            }
        }
    }

    /// 记录一次自己打开的失败（需要 stat / seek / open 的自定义读取路径用）。
    pub(crate) fn observe_error(&mut self, err: &io::Error) {
        self.checked += 1;
        self.count_error(err);
    }

    pub(crate) fn count_error(&mut self, err: &io::Error) {
        if err.kind() == io::ErrorKind::PermissionDenied {
            self.denied += 1;
        } else {
            self.skipped += 1;
        }
    }

    pub(crate) fn coverage(self) -> Coverage {
        Coverage::new(self.checked, self.denied, self.skipped)
    }
}

/// `symlink_metadata`：不跟随符号链接（“这个文件是链接”本身就是证据）。
pub(crate) fn metadata_of(path: &Path) -> Option<fs::Metadata> {
    fs::symlink_metadata(path).ok()
}

/// 文件距今多少天。读不到时间戳时返回 `None`（不是 0 天，也不是“很旧”）。
pub(crate) fn age_days(metadata: &fs::Metadata) -> Option<u64> {
    let modified = metadata.modified().ok()?;
    let age = SystemTime::now().duration_since(modified).ok()?;
    Some(age.as_secs() / 86_400)
}

/// 一个时间点 → RFC 3339 UTC（如 `2026-12-10T04:17:59Z`）。失败返回 `None`。
///
/// 安全证据需要**绝对时间**才能和告警/登录日志拼到一条时间线上；`age_days` 的“6 天前”
/// 只够人看，且超过 `RECENT_DAYS` 就会消失。
pub(crate) fn rfc3339_utc(time: SystemTime) -> Option<String> {
    time::OffsetDateTime::from(time).format(&Rfc3339).ok()
}

/// 把已经 `stat` 过的元数据变成证据行的“来源 + 时间”（不再重复 stat）。
pub(crate) fn stamp(path: &Path, metadata: &fs::Metadata) -> FileStamp {
    FileStamp {
        source: path.display().to_string(),
        mtime: metadata.modified().ok().and_then(rfc3339_utc),
        ctime: ctime_of(metadata).and_then(rfc3339_utc),
    }
}

/// `stat` 一次并取时间；不存在 / 读不到时返回 `None`。
pub(crate) fn stamp_of(path: &Path) -> Option<FileStamp> {
    metadata_of(path).map(|metadata| stamp(path, &metadata))
}

/// inode 变更时间（ctime）。
///
/// **不是** `Metadata::created()`：Linux 上那是 statx 的 btime（很多文件系统没有），
/// 而这里要的是“inode 上一次被改”。ctime 不能被直接指定，但 `touch -d` 改 mtime 时
/// 内核会同时把 ctime 置为当前时间 —— 所以两者差很大本身就是“时间被回拨过”的线索。
#[cfg(unix)]
fn ctime_of(metadata: &fs::Metadata) -> Option<SystemTime> {
    use std::os::unix::fs::MetadataExt;
    let seconds = u64::try_from(metadata.ctime()).ok()?;
    let nanos = u32::try_from(metadata.ctime_nsec()).ok()?;
    Some(SystemTime::UNIX_EPOCH + Duration::new(seconds, nanos))
}

#[cfg(not(unix))]
fn ctime_of(_: &fs::Metadata) -> Option<SystemTime> {
    None
}

/// 截到 `top` 行，返回被截掉的数量（调用方必须把这个数字说出来）。
pub(crate) fn truncate_rows(mut rows: Vec<Row>, top: usize) -> (Vec<Row>, usize) {
    let total = rows.len();
    rows.truncate(top);
    (rows, total.saturating_sub(top))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_epoch_formats_as_rfc3339_utc() {
        assert_eq!(
            rfc3339_utc(SystemTime::UNIX_EPOCH).as_deref(),
            Some("1970-01-01T00:00:00Z")
        );
    }

    #[cfg(unix)]
    #[test]
    fn stamp_reports_mtime_and_ctime_independently() {
        let path = std::env::temp_dir().join(format!("wist-stamp-{}", std::process::id()));
        fs::write(&path, "x").expect("write temp file");
        fs::File::open(&path)
            .expect("open temp file")
            .set_times(fs::FileTimes::new().set_modified(SystemTime::UNIX_EPOCH))
            .expect("set mtime");

        let stamp = stamp_of(&path).expect("stat temp file");
        assert_eq!(stamp.source, path.display().to_string());
        assert_eq!(stamp.mtime.as_deref(), Some("1970-01-01T00:00:00Z"));
        // `touch`/`utimensat` 改 mtime 时内核会把 ctime 置为当前时间：两者不一致
        // 本身就是“时间被回拨过”的线索，不是“ctime 不变”。
        assert!(stamp.ctime.is_some(), "Linux 上必须给 ctime");
        assert_ne!(stamp.mtime, stamp.ctime);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn stamp_of_a_missing_path_is_none() {
        let path = std::env::temp_dir().join(format!("wist-missing-{}", std::process::id()));
        let _ = fs::remove_file(&path);
        assert!(stamp_of(&path).is_none(), "读不到就不该造一个时间");
    }
}

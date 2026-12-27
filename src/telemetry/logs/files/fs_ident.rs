//! 文件身份原语：跨平台 `(device, inode)`。
//!
//! 日志链路只把 `(device, inode, size)` 当作「还是不是同一个文件」的判据
//! （轮转 / 截断 / 同路径换 inode）。
//!
//! * unix：`fstat` 的 `(dev, ino)`；
//! * Windows：**没有 inode**，等价物是 `GetFileInformationByHandle` 给的
//!   `(卷序列号, 文件索引)`。代价是必须持有**句柄**——所以 Windows 上这个模块
//!   的函数都要么收 `&File`，要么自己开一次句柄。

#[cfg(unix)]
use std::fs;
#[cfg(windows)]
use std::fs;
#[cfg(not(unix))]
use std::os::windows::fs::OpenOptionsExt;
#[cfg(windows)]
use std::path::Path;

/// 从已打开的句柄取身份。
#[cfg(unix)]
#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn identity_from_file(file: &fs::File) -> (Option<u64>, Option<u64>) {
    match file.metadata() {
        Ok(metadata) => identity_from_metadata(&metadata),
        Err(_) => (None, None),
    }
}

/// 从已打开的句柄取身份：`(卷序列号, 文件索引)`。
///
/// 两者合成 `(device, inode)`：卷序列号当 `device`，`nFileIndexHigh<<32 | nFileIndexLow`
/// 当 `inode`。NTFS 上文件索引在卷内唯一且**跨轮转稳定**，正是我们要的语义。
#[cfg(windows)]
pub(super) fn identity_from_file(file: &fs::File) -> (Option<u64>, Option<u64>) {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
    };

    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: 句柄由 `file` 持有，调用期间有效；`info` 是本栈上的输出缓冲。
    let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle() as _, &mut info) };
    if ok == 0 {
        return (None, None);
    }
    let index = ((info.nFileIndexHigh as u64) << 32) | info.nFileIndexLow as u64;
    (Some(info.dwVolumeSerialNumber as u64), Some(index))
}

#[cfg(all(not(unix), not(windows)))]
pub(super) fn identity_from_file(_file: &std::fs::File) -> (Option<u64>, Option<u64>) {
    (None, None)
}

/// 只有 `metadata`（拿不到句柄）时的退化：unix 取得到，其它平台返回 `(None, None)`。
///
/// Windows 上调用方应尽量用 [`identity_from_file`]，否则句柄缓存会永远不命中。
#[cfg(unix)]
pub(super) fn identity_from_metadata(metadata: &fs::Metadata) -> (Option<u64>, Option<u64>) {
    use std::os::unix::fs::MetadataExt;
    (Some(metadata.dev()), Some(metadata.ino()))
}

#[cfg(not(unix))]
pub(super) fn identity_from_metadata(_metadata: &fs::Metadata) -> (Option<u64>, Option<u64>) {
    (None, None)
}

/// 允许打开**目录**句柄（否则 `File::open(目录)` 在 Windows 上直接拒绝访问）。
#[cfg(not(unix))]
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;

/// 从路径取身份。
///
/// Unix 上只 `stat`；Windows 上**必须开一次句柄**（没有句柄就没有文件索引）。
/// 日志链路本身就是 IO 密集，这一次 `CreateFile` 相比后面的读取可以忽略。
#[cfg(unix)]
pub(super) fn identity_from_path(
    path: &std::path::Path,
) -> std::io::Result<(Option<u64>, Option<u64>)> {
    let metadata = fs::metadata(path)?;
    Ok(identity_from_metadata(&metadata))
}

#[cfg(not(unix))]
pub(super) fn identity_from_path(
    path: &std::path::Path,
) -> std::io::Result<(Option<u64>, Option<u64>)> {
    // 目录也要能取身份：Windows 的 `File::open(目录)` 直接报"拒绝访问"（os error 5），
    // 必须带 `FILE_FLAG_BACKUP_SEMANTICS` 才能打开目录句柄。
    // 谁会传目录进来：目录签名/目录身份（发现层用它判断"这个目录变过没有"）。
    // 不要用 `io::Error::new(...)` 把路径拼进消息：那会把 raw_os_error 变成 None，
    // 而失败分类（permission / sharing_violation）按错误码判。路径由失败记录携带。
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)?;
    Ok(identity_from_file(&file))
}

#[cfg(test)]
mod tests {

    /// 目录也要能取身份（Windows 上 `File::open(目录)` 会拒绝访问，必须带
    /// `FILE_FLAG_BACKUP_SEMANTICS`）。这条是那条修复的回归锁。
    #[test]
    fn identity_from_path_works_for_directories() {
        let dir = unique_dir("dir-identity");
        std::fs::create_dir_all(&dir).expect("create dir");
        let identity = identity_from_path(&dir).expect("目录身份");
        assert!(identity.0.is_some() && identity.1.is_some(), "{identity:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn identity_from_path_reports_missing_files_as_not_found() {
        let dir = unique_dir("missing-identity");
        let err = identity_from_path(&dir.join("nope.log")).expect_err("必须报错");
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 同一个文件重开后身份必须不变——轮转识别、断点续采都靠它。
    #[test]
    fn identity_is_stable_across_reopen() {
        let dir = unique_dir("stable-identity");
        std::fs::create_dir_all(&dir).expect("create dir");
        let path = dir.join("app.log");
        std::fs::write(&path, b"x\n").expect("write");
        let first = identity_from_path(&path).expect("first");
        let second = identity_from_path(&path).expect("second");
        assert_eq!(first, second, "同一文件两次取身份必须一致");
        // 另一个文件必须不同（否则轮转会误配）。
        let other = dir.join("other.log");
        std::fs::write(&other, b"x\n").expect("write other");
        assert_ne!(first, identity_from_path(&other).expect("other"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    use super::*;

    fn unique_dir(tag: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!("wist-agentd-fsid-{tag}-{nanos}"))
    }

    /// Windows：必须有"卷序列号 + 文件索引"；同一文件的两条取法必须一致；
    /// 追加内容不能改变身份（否则每次写入都会被判成"轮转"）。
    #[test]
    fn identity_is_stable_across_appends() {
        let dir = unique_dir("append");
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("app.log");
        std::fs::write(&path, b"hello\n").expect("write");

        let (device, inode) = identity_from_path(&path).expect("identity");
        assert!(
            device.is_some() && inode.is_some(),
            "这个平台必须能给出文件身份，否则句柄缓存与轮转判据全部失效"
        );

        let file = std::fs::File::open(&path).expect("open");
        assert_eq!(identity_from_file(&file), (device, inode));

        std::fs::write(&path, b"hello\nworld\n").expect("append");
        assert_eq!(
            identity_from_path(&path).expect("identity after append"),
            (device, inode)
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 两个不同文件必须有不同身份——否则轮转判据会把它们当成同一个文件。
    #[test]
    fn different_files_have_different_identity() {
        let dir = unique_dir("distinct");
        std::fs::create_dir_all(&dir).expect("dir");
        let a = dir.join("a.log");
        let b = dir.join("b.log");
        std::fs::write(&a, b"same\n").expect("write a");
        std::fs::write(&b, b"same\n").expect("write b");

        let ida = identity_from_path(&a).expect("identity a");
        let idb = identity_from_path(&b).expect("identity b");
        assert_ne!(ida, idb);

        let _ = std::fs::remove_dir_all(&dir);
    }
}

//! 文件身份原语：跨平台取 `(device, inode)`。
//!
//! 日志链路只把 `(device, inode, size)` 当作「还是不是同一个文件」的判据
//! （轮转 / 截断 / 同路径换 inode）。**Linux 与 macOS 走同一份实现**：
//! 两者都是 unix，都用 `std::os::unix::fs::MetadataExt`；只有非 unix 平台返回
//! `None`，上层退化为 size / fingerprint 判据。
//!
//! 这里集中一份，避免 `file_reader` 与 `checkpoint_support` 各写一份看起来像
//! 「两个平台两套」的重复代码。

use std::fs;

#[cfg(unix)]
pub(super) fn device_id(metadata: &fs::Metadata) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    Some(metadata.dev())
}

#[cfg(not(unix))]
pub(super) fn device_id(_metadata: &fs::Metadata) -> Option<u64> {
    None
}

#[cfg(unix)]
pub(super) fn inode(metadata: &fs::Metadata) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    Some(metadata.ino())
}

#[cfg(not(unix))]
pub(super) fn inode(_metadata: &fs::Metadata) -> Option<u64> {
    None
}

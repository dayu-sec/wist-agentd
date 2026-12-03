//! 守卫：**日志文件处理链路不允许出现任何平台分支**。
//!
//! 文件语义只有两条、且 macOS 与 Linux 完全一致：
//! 目录 `mtime` 变 = 有新增/删除；文件 `size` 变 = 有追加。
//! 所以发现（`files/discovery`）、读取（`file_reader`）、checkpoint、多行、预算
//! 都必须只有一份实现，也不再有“事件加速器”那种按平台实现的例外。
//!
//! 系统能力差异（`/proc`、cgroup、eBPF、容器运行时、指标采集）确实要分平台，
//! 但它们不在日志文件处理链路里；这条守卫保证以后也不会被带进来。

use std::path::{Path, PathBuf};

#[test]
fn the_log_pipeline_has_no_platform_branches() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/telemetry/logs");
    let mut offenders = Vec::new();
    visit(&root, &root, &mut offenders);
    assert!(
        offenders.is_empty(),
        "日志链路不得出现平台分支，否则文件语义会被平台拆成两套：{offenders:?}"
    );
}

fn visit(root: &Path, dir: &Path, offenders: &mut Vec<String>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            visit(root, &path, offenders);
            continue;
        }
        if path.extension().and_then(|ext| ext.to_str()) != Some("rs") {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        // 用 `concat!` 拼 needle：这样守卫文件自己的源码里不会出现那个连续的
        // needle 字面量，否则它会把自己判成违规。
        if text.contains(concat!("cfg(", "target_os"))
            || text.contains(concat!("cfg!(", "target_os"))
        {
            let relative = path
                .strip_prefix(root)
                .unwrap_or(path.as_path())
                .to_string_lossy()
                .replace('\\', "/");
            offenders.push(relative);
        }
    }
}

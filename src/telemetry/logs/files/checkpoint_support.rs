use std::io;
use std::path::{Path, PathBuf};

use crate::state_store::log_checkpoint_state::{
    LogCheckpointState, PendingMultilineState, TrackedFileCheckpoint,
};

use super::super::discovery::fileset;
use super::super::fs_ident::{device_id, inode};
#[cfg(test)]
use crate::telemetry::logs::files::file_reader::checkpoint_probe_async;
use crate::telemetry::logs::files::file_reader::{
    ObservedFileIdentity, inspect_path_async, stable_file_id_async,
};

pub(super) fn checkpoint_for_path(
    state: &LogCheckpointState,
    source_path: &Path,
) -> Option<TrackedFileCheckpoint> {
    let source_path = source_path.display().to_string();
    state
        .files
        .iter()
        .find(|entry| entry.path == source_path)
        .cloned()
}

pub(super) fn relocate_checkpoint_path(
    state: &mut LogCheckpointState,
    previous: &TrackedFileCheckpoint,
    rotated_path: &Path,
) {
    let rotated_path = rotated_path.display().to_string();
    if let Some(existing) = state
        .files
        .iter_mut()
        .find(|entry| entry.file_id == previous.file_id || entry.path == previous.path)
    {
        existing.path = rotated_path;
    }
}

pub(super) async fn find_rotated_path_async(
    source_path: &Path,
    previous: &TrackedFileCheckpoint,
) -> io::Result<Option<PathBuf>> {
    let Some(parent) = source_path.parent() else {
        return Ok(None);
    };
    // 父目录已经不在了（k8s 回收 pod 目录、轮转后整目录被清）：旧文件随之消失，
    // 没有尾巴可排空。这是「本机没有这个文件」，不是采集故障 —— 别把底层的
    // `ENOENT` 抛出去，那会一路冒泡成一个文件族的面级失败。
    let mut dir = match tokio::fs::read_dir(parent).await {
        Ok(dir) => dir,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err),
    };
    loop {
        let entry = match dir.next_entry().await {
            Ok(Some(entry)) => entry,
            Ok(None) => return Ok(None),
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err),
        };
        let path = entry.path();
        if path == source_path {
            continue;
        }
        match rotated_entry_matches(previous, &path, &entry).await {
            Ok(true) => return Ok(Some(path)),
            Ok(false) => {}
            // 条目在扫描途中被删：跳过它，继续看剩下的。
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
    }
}

/// 判断目录中的某个条目是否为 `previous` 轮转后的文件：优先按 device/inode 精确匹配，
/// 缺失 inode 时退化为按 fingerprint 匹配。
async fn rotated_entry_matches(
    previous: &TrackedFileCheckpoint,
    path: &Path,
    entry: &tokio::fs::DirEntry,
) -> io::Result<bool> {
    let metadata = entry.metadata().await?;
    if inode_pair_matches(
        previous.device_id,
        previous.inode,
        device_id(&metadata),
        inode(&metadata),
    ) {
        return Ok(true);
    }
    Ok(matches_by_fingerprint(previous, path).await)
}

async fn matches_by_fingerprint(previous: &TrackedFileCheckpoint, path: &Path) -> bool {
    if previous.device_id.is_some() || previous.inode.is_some() {
        return false;
    }
    let Some(fingerprint) = previous.fingerprint.as_deref() else {
        return false;
    };
    match inspect_path_async(path).await {
        Ok(identity) => identity.fingerprint.as_deref() == Some(fingerprint),
        Err(_) => false,
    }
}

/// 当两侧 device/inode 均存在且相等时返回 true，否则 false。
fn inode_pair_matches(
    left_device: Option<u64>,
    left_inode: Option<u64>,
    right_device: Option<u64>,
    right_inode: Option<u64>,
) -> bool {
    match (left_device, left_inode, right_device, right_inode) {
        (Some(left_device), Some(left_inode), Some(right_device), Some(right_inode)) => {
            left_device == right_device && left_inode == right_inode
        }
        _ => false,
    }
}

/// 一次 checkpoint 写入中与「观测事实」无关的载荷。
///
/// 文件族输入要给每个文件单独落 `real_path`（symlink 解析结果）与未封口的多行块，
/// 显式单文件输入这两项固定为空；把它们收进结构体，避免参数列表越滚越长。
pub(super) struct CheckpointUpdate<'a> {
    pub(super) checkpoint_offset: u64,
    pub(super) observed_at: &'a str,
    pub(super) real_path: &'a str,
    pub(super) pending_multiline: Option<&'a PendingMultilineState>,
    pub(super) rotated_from_path: Option<String>,
    /// 提交位置前 16 字节的探针（copytruncate 探针）：**读的时候从同一个句柄取好**。
    ///
    /// 它不能在这里再按路径读一次：那是一次 `open()`，在审计规则盯读的主机上就是一条
    /// 自己造出来的审计记录（见 `files::file_handles` 模块注释）。
    /// `None` = 这个位置没有可比的探针（`checkpoint_offset == 0` / 读失败）。
    pub(super) checkpoint_probe: Option<String>,
    /// 发现时延 SLO：用于算 `next_stat_at`（cool/cold 的再见间隔）。
    pub(super) discovery_slo_ms: u64,
}

pub(super) async fn upsert_checkpoint_async(
    state: &mut LogCheckpointState,
    source_path: &Path,
    identity: &ObservedFileIdentity,
    update: CheckpointUpdate<'_>,
) {
    let source_path = source_path.display().to_string();
    let file_id = stable_file_id_async(Path::new(&source_path), identity).await;
    let checkpoint_probe = update.checkpoint_probe.clone();
    // 先找到「要写哪一条」：同一文件（file_id / inode / path+fingerprint）就地更新，
    // 否则新增一条。轮转时旧文件已经用 `relocate_checkpoint_path` 换了 path，所以两边互不抢。
    let existing_index = state.files.iter().position(|entry| {
        entry.file_id == file_id || stored_identity_matches(entry, identity, &source_path)
    });
    let path = existing_index
        .map(|index| state.files[index].path.clone())
        .unwrap_or_else(|| source_path.clone());
    let dedupe_path = path.clone();
    // v2：活跃度分级要拿“上一版 checkpoint”算（增长时间 / 上次 offset）。
    let previous = existing_index.map(|index| state.files[index].clone());
    let checkpoint = checkpoint_from_observation(
        file_id,
        path,
        identity,
        checkpoint_probe,
        update,
        previous.as_ref(),
    );
    let keep_index = match existing_index {
        Some(index) => {
            state.files[index] = checkpoint;
            index
        }
        None => {
            state.files.push(checkpoint);
            state.files.len() - 1
        }
    };
    // 一个路径只能留一条 checkpoint：同 `path` 上旧文件留下的条目（inode / 指纹都已变化，
    // 所以上面没匹配上）必须让位。否则 `checkpoint_for_path` 只取第一条，新文件永远读不到。
    keep_only_newest_at_path(state, &dedupe_path, keep_index);
}

/// 保留 `keep_index` 这一条，删掉同一 `path` 的其它条目。
fn keep_only_newest_at_path(state: &mut LogCheckpointState, path: &str, keep_index: usize) {
    let mut index = 0usize;
    state.files.retain(|entry| {
        let keep = index == keep_index || entry.path != path;
        index += 1;
        keep
    });
}

/// 一个 checkpoint 对应的**真实路径**：旧状态 / 普通文件没有 `real_path`，就用 `path`。
pub(super) fn checkpoint_real_path(checkpoint: &TrackedFileCheckpoint) -> &str {
    if checkpoint.real_path.is_empty() {
        &checkpoint.path
    } else {
        &checkpoint.real_path
    }
}

/// 由一次观测结果构造/更新 checkpoint：除 `file_id`/`path` 外全部取观测值。
fn checkpoint_from_observation(
    file_id: String,
    path: String,
    identity: &ObservedFileIdentity,
    checkpoint_probe: Option<String>,
    update: CheckpointUpdate<'_>,
    previous: Option<&TrackedFileCheckpoint>,
) -> TrackedFileCheckpoint {
    // 增长判定：offset 前进才算“文件在长”。新文件（没有上一版）视为刚有活动。
    let grew = previous.is_none_or(|before| update.checkpoint_offset > before.checkpoint_offset);
    // 没有增长时沿用「上次增长时间」；v1 checkpoint 没这个字段，退回上次读数时间
    // （否则一个长期不动的 v1 冷文件会每轮被算成 age=0 / hot）。
    let last_growth_at = if grew {
        Some(update.observed_at.to_string())
    } else {
        previous.and_then(|before| {
            before
                .last_growth_at
                .clone()
                .or_else(|| before.last_read_at.clone())
        })
    };
    let age_ms = last_growth_at
        .as_deref()
        .and_then(fileset::parse_rfc3339_ms)
        .and_then(|growth| {
            fileset::parse_rfc3339_ms(update.observed_at).map(|now| now.saturating_sub(growth))
        })
        .unwrap_or(0);
    let tier = fileset::tier_for_age_ms(Some(age_ms));
    let next_stat_at = fileset::rfc3339_after_ms(
        update.observed_at,
        fileset::tier_interval_ms(tier, update.discovery_slo_ms),
    );

    TrackedFileCheckpoint {
        file_id,
        path,
        device_id: identity.device_id,
        inode: identity.inode,
        fingerprint: identity.fingerprint.clone(),
        checkpoint_offset: update.checkpoint_offset,
        checkpoint_probe,
        last_size: Some(identity.file_len),
        last_read_at: Some(update.observed_at.to_string()),
        last_commit_point_at: Some(update.observed_at.to_string()),
        rotated_from_path: update.rotated_from_path,
        real_path: update.real_path.to_string(),
        pending_multiline: update.pending_multiline.cloned(),
        skip_non_text: false,
        tier: Some(tier.as_str().to_string()),
        last_growth_at,
        next_stat_at,
    }
}

/// 把一个“非文本”文件的判定记进 checkpoint。
///
/// 之后 `read_one_file` 看到 `skip_non_text` 且 `(device, inode, size)` 没变，就直接跳过：
/// 不 `open`、不读首字节、不占 fd。只有轮转 / 截断 / 被改写（签名变了）才重新探测。
/// `last_size` 存的就是探测时的 `file_len`，用作“还是同一个文件”的尺寸判据。
pub(super) async fn mark_non_text_async(
    state: &mut LogCheckpointState,
    source_path: &Path,
    identity: &ObservedFileIdentity,
) {
    let source_path = source_path.display().to_string();
    let file_id = stable_file_id_async(Path::new(&source_path), identity).await;
    let entry = TrackedFileCheckpoint {
        file_id,
        path: source_path.clone(),
        device_id: identity.device_id,
        inode: identity.inode,
        fingerprint: identity.fingerprint.clone(),
        checkpoint_offset: 0,
        checkpoint_probe: None,
        last_size: Some(identity.file_len),
        last_read_at: None,
        last_commit_point_at: None,
        rotated_from_path: None,
        real_path: String::new(),
        pending_multiline: None,
        skip_non_text: true,
        tier: None,
        last_growth_at: None,
        next_stat_at: None,
    };
    // 同一路径上已有条目（之前当文本读过 / 探测过）：就地替换，避免同一路径两份。
    if let Some(existing) = state
        .files
        .iter_mut()
        .find(|entry| entry.path == source_path)
    {
        *existing = entry;
    } else {
        state.files.push(entry);
    }
}

/// 单测用的同步包装：探针按旧行为（按路径读）取得，保证“按路径读”的行为基线仍被钉住。
#[cfg(test)]
pub(super) fn upsert_checkpoint(
    state: &mut LogCheckpointState,
    source_path: &Path,
    identity: &ObservedFileIdentity,
    checkpoint_offset: u64,
    observed_at: &str,
    rotated_from_path: Option<String>,
) {
    block_on(async {
        let checkpoint_probe = checkpoint_probe_async(source_path, checkpoint_offset)
            .await
            .ok()
            .flatten();
        upsert_checkpoint_async(
            state,
            source_path,
            identity,
            CheckpointUpdate {
                checkpoint_offset,
                observed_at,
                real_path: "",
                pending_multiline: None,
                rotated_from_path,
                checkpoint_probe,
                discovery_slo_ms: 10_000,
            },
        )
        .await
    })
}

#[cfg(test)]
fn block_on<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build tokio runtime")
        .block_on(future)
}

fn stored_identity_matches(
    checkpoint: &TrackedFileCheckpoint,
    identity: &ObservedFileIdentity,
    source_path: &str,
) -> bool {
    if inode_pair_matches(
        checkpoint.device_id,
        checkpoint.inode,
        identity.device_id,
        identity.inode,
    ) {
        return true;
    }
    checkpoint.path == source_path
        && checkpoint.fingerprint.is_some()
        && checkpoint.fingerprint == identity.fingerprint
}

#[cfg(test)]
mod tests {
    use super::{
        CheckpointUpdate, checkpoint_for_path, checkpoint_from_observation,
        find_rotated_path_async, relocate_checkpoint_path, stored_identity_matches,
        upsert_checkpoint,
    };
    use crate::state_store::log_checkpoint_state::{LogCheckpointState, TrackedFileCheckpoint};
    use crate::telemetry::logs::files::file_reader::{ObservedFileIdentity, inspect_path_async};
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(name: &str) -> PathBuf {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("duration")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("wist-agentd-checkpoint-{name}-{suffix}"));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn checkpoint() -> TrackedFileCheckpoint {
        TrackedFileCheckpoint {
            file_id: String::new(),
            path: String::new(),
            device_id: None,
            inode: None,
            fingerprint: None,
            checkpoint_offset: 0,
            checkpoint_probe: None,
            last_size: None,
            last_read_at: None,
            last_commit_point_at: None,
            rotated_from_path: None,
            real_path: String::new(),
            pending_multiline: None,
            skip_non_text: false,
            tier: None,
            last_growth_at: None,
            next_stat_at: None,
        }
    }

    fn identity(
        device_id: Option<u64>,
        inode: Option<u64>,
        fingerprint: Option<&str>,
    ) -> ObservedFileIdentity {
        ObservedFileIdentity {
            device_id,
            inode,
            fingerprint: fingerprint.map(str::to_string),
            file_len: 0,
        }
    }

    fn update<'a>(offset: u64, observed_at: &'a str) -> CheckpointUpdate<'a> {
        CheckpointUpdate {
            checkpoint_offset: offset,
            observed_at,
            real_path: "/a.log",
            pending_multiline: None,
            rotated_from_path: None,
            checkpoint_probe: None,
            discovery_slo_ms: 10_000,
        }
    }

    fn observe(
        offset: u64,
        observed_at: &str,
        previous: Option<&TrackedFileCheckpoint>,
    ) -> TrackedFileCheckpoint {
        checkpoint_from_observation(
            "dev:1:ino:2".to_string(),
            "/a.log".to_string(),
            &identity(Some(1), Some(2), Some("aa")),
            None,
            update(offset, observed_at),
            previous,
        )
    }

    #[test]
    fn growth_marks_the_file_hot_and_checks_it_every_tick() {
        let previous = TrackedFileCheckpoint {
            checkpoint_offset: 4,
            last_growth_at: Some("2026-12-03T00:00:00Z".to_string()),
            ..checkpoint()
        };

        let entry = observe(12, "2026-12-03T00:00:10Z", Some(&previous));

        assert_eq!(
            entry.last_growth_at.as_deref(),
            Some("2026-12-03T00:00:10Z"),
            "增长时要刷新 last_growth_at"
        );
        assert_eq!(entry.tier.as_deref(), Some("hot"));
        assert_eq!(
            entry.next_stat_at.as_deref(),
            Some("2026-12-03T00:00:10Z"),
            "hot 的 next_stat_at = 本次观测时刻（每 tick 都看）"
        );
    }

    #[test]
    fn no_growth_keeps_the_growth_time_and_cools_down() {
        let previous = TrackedFileCheckpoint {
            checkpoint_offset: 12,
            last_growth_at: Some("2026-12-03T00:00:00Z".to_string()),
            ..checkpoint()
        };

        // 20 分钟没长：> WARM_WINDOW(10min)、< COOL_WINDOW(60min) → cool。
        let entry = observe(12, "2026-12-03T00:20:00Z", Some(&previous));

        assert_eq!(
            entry.last_growth_at.as_deref(),
            Some("2026-12-03T00:00:00Z"),
            "没增长不得把 last_growth_at 往前推"
        );
        assert_eq!(entry.tier.as_deref(), Some("cool"));
        assert_eq!(
            entry.next_stat_at.as_deref(),
            Some("2026-12-03T00:20:10Z"),
            "cool 按 discovery_slo_ms 再来看"
        );
    }

    #[test]
    fn a_v1_entry_without_growth_time_falls_back_to_last_read() {
        // v1 checkpoint 没有 last_growth_at：不能因为缺字段就把长期不动的文件算成 hot，
        // 否则它会被每 tick 读一遍。
        let previous = TrackedFileCheckpoint {
            checkpoint_offset: 12,
            last_read_at: Some("2026-12-03T00:00:00Z".to_string()),
            last_growth_at: None,
            ..checkpoint()
        };

        let entry = observe(12, "2026-12-03T02:00:00Z", Some(&previous));

        assert_eq!(
            entry.last_growth_at.as_deref(),
            Some("2026-12-03T00:00:00Z"),
            "回退到 last_read_at 作为增长基准"
        );
        assert_eq!(entry.tier.as_deref(), Some("cold"));
        assert_eq!(entry.next_stat_at.as_deref(), Some("2026-12-03T02:00:10Z"));
    }

    #[test]
    fn a_brand_new_file_starts_hot() {
        let entry = observe(0, "2026-12-03T00:00:00Z", None);

        assert_eq!(
            entry.last_growth_at.as_deref(),
            Some("2026-12-03T00:00:00Z")
        );
        assert_eq!(entry.tier.as_deref(), Some("hot"));
        assert_eq!(entry.next_stat_at.as_deref(), Some("2026-12-03T00:00:00Z"));
    }

    #[test]
    fn growth_overrides_a_previously_cold_file() {
        // 两天没长 = cold，但本轮 offset 前进了：必须马上回到 hot（不能被旧 age 卡住）。
        let previous = TrackedFileCheckpoint {
            checkpoint_offset: 4,
            last_growth_at: Some("2026-12-01T00:00:00Z".to_string()),
            ..checkpoint()
        };

        let entry = observe(10, "2026-12-03T00:00:00Z", Some(&previous));

        assert_eq!(
            entry.last_growth_at.as_deref(),
            Some("2026-12-03T00:00:00Z"),
            "增长要刷新 last_growth_at"
        );
        assert_eq!(entry.tier.as_deref(), Some("hot"));
        assert_eq!(entry.next_stat_at.as_deref(), Some("2026-12-03T00:00:00Z"));
    }

    #[test]
    fn a_warm_file_schedules_the_next_stat_three_seconds_out() {
        let previous = TrackedFileCheckpoint {
            checkpoint_offset: 4,
            last_growth_at: Some("2026-12-02T23:55:00Z".to_string()),
            ..checkpoint()
        };

        // 没增长；5 分钟前长过 → warm，间隔 3s。
        let entry = observe(4, "2026-12-03T00:00:00Z", Some(&previous));

        assert_eq!(entry.tier.as_deref(), Some("warm"));
        assert_eq!(entry.next_stat_at.as_deref(), Some("2026-12-03T00:00:03Z"));
    }

    #[test]
    fn checkpoint_for_path_returns_matching_entry() {
        let mut state =
            LogCheckpointState::new("input-app".to_string(), "2026-04-13T00:00:00Z".to_string());
        state.files.push(TrackedFileCheckpoint {
            path: "/tmp/a.log".to_string(),
            ..checkpoint()
        });
        state.files.push(TrackedFileCheckpoint {
            path: "/tmp/b.log".to_string(),
            ..checkpoint()
        });

        let found = checkpoint_for_path(&state, Path::new("/tmp/b.log"));
        assert_eq!(found.map(|entry| entry.path).as_deref(), Some("/tmp/b.log"));
        assert!(checkpoint_for_path(&state, Path::new("/tmp/missing.log")).is_none());
    }

    #[test]
    fn relocate_checkpoint_path_updates_entry_by_file_id() {
        let mut state =
            LogCheckpointState::new("input-app".to_string(), "2026-04-13T00:00:00Z".to_string());
        state.files.push(TrackedFileCheckpoint {
            file_id: "dev:1:ino:2".to_string(),
            path: "/tmp/a.log".to_string(),
            ..checkpoint()
        });

        let previous = TrackedFileCheckpoint {
            file_id: "dev:1:ino:2".to_string(),
            path: "/tmp/a.log".to_string(),
            ..checkpoint()
        };
        relocate_checkpoint_path(&mut state, &previous, Path::new("/tmp/a.log.1"));

        assert_eq!(state.files[0].path, "/tmp/a.log.1");
    }

    #[test]
    fn relocate_checkpoint_path_updates_entry_by_path() {
        let mut state =
            LogCheckpointState::new("input-app".to_string(), "2026-04-13T00:00:00Z".to_string());
        state.files.push(TrackedFileCheckpoint {
            file_id: "dev:1:ino:2".to_string(),
            path: "/tmp/a.log".to_string(),
            ..checkpoint()
        });

        // previous 的 file_id 与条目不同，但 path 相同 → 仍应命中并按 path 迁移。
        let previous = TrackedFileCheckpoint {
            file_id: "dev:9:ino:9".to_string(),
            path: "/tmp/a.log".to_string(),
            ..checkpoint()
        };
        relocate_checkpoint_path(&mut state, &previous, Path::new("/tmp/a.log.2"));

        assert_eq!(state.files[0].path, "/tmp/a.log.2");
    }

    #[tokio::test]
    async fn find_rotated_path_matches_by_fingerprint() {
        let dir = temp_dir("rotated-fingerprint");
        let source = dir.join("app.log");
        let rotated = dir.join("app.log.1");
        fs::write(&source, "new content").expect("write source");
        fs::write(&rotated, "old content").expect("write rotated");

        let rotated_identity = inspect_path_async(&rotated).await.expect("inspect rotated");
        let previous = TrackedFileCheckpoint {
            path: source.display().to_string(),
            fingerprint: rotated_identity.fingerprint,
            ..checkpoint()
        };

        let found = find_rotated_path_async(&source, &previous)
            .await
            .expect("find");
        assert_eq!(found.as_deref(), Some(rotated.as_path()));

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn find_rotated_path_returns_none_when_no_entry_matches() {
        let dir = temp_dir("rotated-none");
        let source = dir.join("app.log");
        fs::write(&source, "content").expect("write source");

        let previous = TrackedFileCheckpoint {
            path: source.display().to_string(),
            device_id: Some(1),
            inode: Some(1),
            ..checkpoint()
        };

        let found = find_rotated_path_async(&source, &previous)
            .await
            .expect("find");
        assert_eq!(found, None);

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn find_rotated_path_returns_none_when_source_has_no_parent() {
        let previous = checkpoint();
        let found = find_rotated_path_async(Path::new("/"), &previous)
            .await
            .expect("find");
        assert_eq!(found, None);
    }

    /// 父目录已被回收（k8s 删 pod 目录）：没尾巴可排空，也**不是** IO 错误。
    ///
    /// 回归点：这里曾把 `read_dir` 的 `ENOENT` 原样往上抛，
    /// 于是一个已经不存在的 pod 目录能把整个 `ContainerWorkload` 面拖成 `failed`。
    #[tokio::test]
    async fn find_rotated_path_returns_none_when_parent_directory_is_gone() {
        let dir = temp_dir("rotated-gone");
        let source = dir.join("gone-pod").join("0.log");

        let previous = TrackedFileCheckpoint {
            path: source.display().to_string(),
            device_id: Some(1),
            inode: Some(1),
            ..checkpoint()
        };

        let found = find_rotated_path_async(&source, &previous)
            .await
            .expect("a missing parent directory must not be an error");
        assert_eq!(found, None);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn stored_identity_matches_prefers_inode_when_present() {
        let checkpoint = TrackedFileCheckpoint {
            device_id: Some(1),
            inode: Some(2),
            fingerprint: Some("old".to_string()),
            ..checkpoint()
        };
        let same = identity(Some(1), Some(2), Some("new"));
        assert!(stored_identity_matches(&checkpoint, &same, "/tmp/app.log"));

        let different_inode = identity(Some(1), Some(3), Some("new"));
        assert!(!stored_identity_matches(
            &checkpoint,
            &different_inode,
            "/tmp/app.log"
        ));
    }

    #[test]
    fn stored_identity_matches_falls_back_to_path_and_fingerprint() {
        let checkpoint = TrackedFileCheckpoint {
            path: "/tmp/app.log".to_string(),
            fingerprint: Some("abc".to_string()),
            ..checkpoint()
        };
        let same = identity(None, None, Some("abc"));
        assert!(stored_identity_matches(&checkpoint, &same, "/tmp/app.log"));

        // path 不同 → 不匹配。
        assert!(!stored_identity_matches(
            &checkpoint,
            &same,
            "/tmp/other.log"
        ));
        // fingerprint 不同 → 不匹配。
        let different_fingerprint = identity(None, None, Some("def"));
        assert!(!stored_identity_matches(
            &checkpoint,
            &different_fingerprint,
            "/tmp/app.log"
        ));
    }

    #[test]
    fn upsert_checkpoint_merges_entries_with_same_inode() {
        let observed_at = "2026-04-13T00:00:00Z";
        let mut state = LogCheckpointState::new("input-app".to_string(), observed_at.to_string());

        upsert_checkpoint(
            &mut state,
            Path::new("/tmp/app.log"),
            &identity(Some(1), Some(2), Some("abc")),
            0,
            observed_at,
            None,
        );
        // 同 inode、不同路径（轮转后）→ 合并为一条，保留原 path，更新 offset。
        upsert_checkpoint(
            &mut state,
            Path::new("/tmp/app.log.1"),
            &identity(Some(1), Some(2), Some("abc")),
            5,
            observed_at,
            Some("/tmp/app.log".to_string()),
        );

        assert_eq!(state.files.len(), 1);
        assert_eq!(state.files[0].path, "/tmp/app.log");
        assert_eq!(state.files[0].checkpoint_offset, 5);
        assert_eq!(
            state.files[0].rotated_from_path.as_deref(),
            Some("/tmp/app.log")
        );
    }

    #[test]
    fn upsert_checkpoint_replaces_the_stale_entry_at_the_same_path() {
        // 同一个 `path` 上旧文件留下的条目（inode / 指纹都变了）必须让位：
        // `checkpoint_for_path` 只取第一条，旧条目占着位置会让新文件永远读不到。
        let observed_at = "2026-04-13T00:00:00Z";
        let mut state = LogCheckpointState::new("input-app".to_string(), observed_at.to_string());

        upsert_checkpoint(
            &mut state,
            Path::new("/tmp/app.log"),
            &identity(Some(1), Some(2), Some("old")),
            10,
            observed_at,
            None,
        );
        upsert_checkpoint(
            &mut state,
            Path::new("/tmp/app.log"),
            &identity(Some(1), Some(3), Some("new")),
            0,
            observed_at,
            None,
        );

        assert_eq!(state.files.len(), 1, "{:?}", state.files);
        assert_eq!(state.files[0].inode, Some(3));
        assert_eq!(state.files[0].checkpoint_offset, 0);
    }

    #[test]
    fn upsert_checkpoint_keeps_a_relocated_entry_and_a_new_file_at_the_old_path() {
        // 轮转：旧条目已被 `relocate_checkpoint_path` 换到 `.1`，新文件占回原路径 —— 两条共存。
        let observed_at = "2026-04-13T00:00:00Z";
        let mut state = LogCheckpointState::new("input-app".to_string(), observed_at.to_string());

        upsert_checkpoint(
            &mut state,
            Path::new("/tmp/app.log"),
            &identity(Some(1), Some(2), Some("old")),
            10,
            observed_at,
            None,
        );
        let previous = state.files[0].clone();
        relocate_checkpoint_path(&mut state, &previous, Path::new("/tmp/app.log.1"));

        upsert_checkpoint(
            &mut state,
            Path::new("/tmp/app.log"),
            &identity(Some(1), Some(3), Some("new")),
            0,
            observed_at,
            None,
        );

        let mut paths: Vec<&str> = state
            .files
            .iter()
            .map(|entry| entry.path.as_str())
            .collect();
        paths.sort();
        assert_eq!(paths, vec!["/tmp/app.log", "/tmp/app.log.1"]);
    }

    #[test]
    fn upsert_checkpoint_keeps_distinct_inodes_separate() {
        let observed_at = "2026-04-13T00:00:00Z";
        let mut state = LogCheckpointState::new("input-app".to_string(), observed_at.to_string());

        upsert_checkpoint(
            &mut state,
            Path::new("/tmp/app.log"),
            &identity(Some(1), Some(2), None),
            0,
            observed_at,
            None,
        );
        upsert_checkpoint(
            &mut state,
            Path::new("/tmp/app.log.1"),
            &identity(Some(1), Some(3), None),
            0,
            observed_at,
            None,
        );

        assert_eq!(state.files.len(), 2);
    }
}

use std::collections::BTreeSet;
use std::io;
use std::path::Path;

use crate::config::agent_config::AgentConfig;
use wist_shared::paths::REPORT_ENVELOPE_SUFFIX;
use wist_shared::time::now_rfc3339;

use super::telemetry_support::{
    TelemetryFailure, TelemetryFailureKind, TelemetryWorkState, WorkState,
};

pub(super) fn emit_telemetry_failures(failures: &[TelemetryFailure]) {
    for failure in failures {
        emit_telemetry_failure(failure);
    }
}

pub(super) fn emit_telemetry_failure(failure: &TelemetryFailure) {
    match failure.kind {
        // 本机没有这个路径：**正常态**（跨发行版清单 / 未安装），打 `info`。
        // 它仍然进上报，但面级不算失败。
        TelemetryFailureKind::SourceAbsent => log::info!(
            "telemetry source not present input_id={} path={}",
            failure.input_id,
            failure.path
        ),
        TelemetryFailureKind::MissingInput => log::error!(
            "telemetry input missing input_id={} path={}",
            failure.input_id,
            failure.path
        ),
        // 打不开文件的两条：动作不同（提权 vs 放开共享），日志里分开写。
        TelemetryFailureKind::Permission => log::error!(
            "telemetry input permission denied input_id={} path={} err={}",
            failure.input_id,
            failure.path,
            failure.detail
        ),
        TelemetryFailureKind::SharingViolation => log::error!(
            "telemetry input sharing violation input_id={} path={} err={}",
            failure.input_id,
            failure.path,
            failure.detail
        ),
        TelemetryFailureKind::ProcessingFailed => log::error!(
            "telemetry input failed input_id={} path={} err={}",
            failure.input_id,
            failure.path,
            failure.detail
        ),
        TelemetryFailureKind::InvalidOutput => log::error!(
            "telemetry output invalid input_id={} path={} err={}",
            failure.input_id,
            failure.path,
            failure.detail
        ),
        TelemetryFailureKind::RecordWithheld => {
            let magnitude = failure.magnitude.as_deref().unwrap_or("n/a");
            log::error!(
                "telemetry record withheld input_id={} path={} detail={} magnitude={magnitude}",
                failure.input_id,
                failure.path,
                failure.detail
            );
        }
        // 文件族触顶：不是"没有数据"，而是"匹配到的比上限多"。
        // 量（拒绝数 / 跟踪数）放 magnitude，去重按稳定的 detail。
        TelemetryFailureKind::CapacityExceeded => {
            let magnitude = failure.magnitude.as_deref().unwrap_or("n/a");
            log::error!(
                "telemetry capacity exceeded input_id={} path={} detail={} magnitude={magnitude}",
                failure.input_id,
                failure.path,
                failure.detail
            );
        }
        // 噪音行丢弃：**正常态**，但要让运维能回答“为什么这个 input 少了很多行”。
        // 打 `info`（不是 `error`）：它不对应任何故障。
        TelemetryFailureKind::NoiseDropped => {
            let magnitude = failure.magnitude.as_deref().unwrap_or("n/a");
            log::info!(
                "telemetry noise dropped input_id={} path={} detail={} magnitude={magnitude}",
                failure.input_id,
                failure.path,
                failure.detail
            );
        }
        // “没有头”被丢掉的行：启动 / 轮转时落在记录中间是正常代价，持续出现就是
        // **读法没认出现场格式** —— 这时重写一行已经晚了，必须让人看到。打 `warn`。
        TelemetryFailureKind::HeadlessLinesDropped => {
            let magnitude = failure.magnitude.as_deref().unwrap_or("n/a");
            log::warn!(
                "telemetry headless lines dropped input_id={} path={} detail={} magnitude={magnitude}",
                failure.input_id,
                failure.path,
                failure.detail
            );
        }
        // 超长行被截断：对纯文本只是“少了一点尾巴”，对 JSON Lines 就是产出一条
        // 下游永远解析不了的记录。打 `warn`：采集本身没停，但数据完整性已经受损。
        TelemetryFailureKind::TruncatedLine => {
            let magnitude = failure.magnitude.as_deref().unwrap_or("n/a");
            log::warn!(
                "telemetry line truncated input_id={} path={} detail={} magnitude={magnitude}",
                failure.input_id,
                failure.path,
                failure.detail
            );
        }
        // 选源过滤：同样是**正常态**。`identity_unknown` 不为 0 时要能看出
        // “不是没选中，而是身份没读出来”——否则排除式看起来像没生效。
        TelemetryFailureKind::SelectionFiltered => {
            let magnitude = failure.magnitude.as_deref().unwrap_or("n/a");
            log::info!(
                "telemetry selection filtered input_id={} path={} detail={} magnitude={magnitude}",
                failure.input_id,
                failure.path,
                failure.detail
            );
        }
        // 读得比写得慢：采集没停、也没报错，但这条面一直落在文件尾后面。
        // 打 `warn`（不是 `error`）：它不是故障 —— 代价是滞后与 spool 压力，
        // 但如果一直不处理，最后会以 `pause` 的形式变成故障，所以不能打 `info`。
        TelemetryFailureKind::CatchupStalled => {
            let magnitude = failure.magnitude.as_deref().unwrap_or("n/a");
            log::warn!(
                "telemetry input lagging input_id={} path={} detail={} magnitude={magnitude}",
                failure.input_id,
                failure.path,
                failure.detail
            );
        }
        // 出口写失败：`magnitude` 里带目标地址与底层原因（`TcpRecordSink` 已挂 `host:port`）——
        // 运维看到这一行就该知道是哪个数据面目标连不上。
        TelemetryFailureKind::OutputWriteFailed => {
            let magnitude = failure.magnitude.as_deref().unwrap_or("n/a");
            log::error!(
                "telemetry output write failed input_id={} path={} detail={} magnitude={magnitude}",
                failure.input_id,
                failure.path,
                failure.detail
            );
        }
    }
}

pub(super) fn emit_work_state_notifications(notifications: &[TelemetryWorkState]) {
    for notification in notifications {
        emit_work_state_notification(notification);
    }
}

pub(super) fn emit_work_state_notification(notification: &TelemetryWorkState) {
    match notification.state {
        WorkState::Paused => log::warn!(
            "telemetry work-state paused input_id={} reason={} at={}",
            notification.input_id,
            notification.reason,
            notification.at
        ),
        WorkState::Resumed => log::info!(
            "telemetry work-state resumed input_id={} reason={} at={}",
            notification.input_id,
            notification.reason,
            notification.at
        ),
    }
}

pub(super) fn paused_input_signatures(notifications: &[TelemetryWorkState]) -> BTreeSet<String> {
    notifications
        .iter()
        .map(|notification| notification.input_id.clone())
        .collect()
}

pub(super) fn work_state_changes(
    previous: &BTreeSet<String>,
    current_notifications: &[TelemetryWorkState],
    current: &BTreeSet<String>,
) -> Vec<TelemetryWorkState> {
    let mut changes = Vec::new();

    // 进入暂停：当前有、上次没有。
    for notification in current_notifications {
        if !previous.contains(&notification.input_id) {
            changes.push(notification.clone());
        }
    }

    // 恢复：上次有、当前没有。
    for input_id in previous.difference(current) {
        changes.push(TelemetryWorkState {
            input_id: input_id.clone(),
            state: WorkState::Resumed,
            reason: "spool replay recovered".to_string(),
            at: now_rfc3339(),
        });
    }

    changes
}

pub(super) fn failure_signatures(failures: &[TelemetryFailure]) -> BTreeSet<String> {
    failures.iter().map(failure_signature).collect()
}

pub(super) fn filter_new_failures<'a>(
    failures: &'a [TelemetryFailure],
    previous: &BTreeSet<String>,
) -> Vec<&'a TelemetryFailure> {
    failures
        .iter()
        .filter(|failure| !previous.contains(&failure_signature(failure)))
        .collect()
}

fn failure_signature(failure: &TelemetryFailure) -> String {
    format!(
        "{:?}|{}|{}|{}",
        failure.kind, failure.input_id, failure.path, failure.detail
    )
}

pub(super) async fn count_running_entries_async(state_dir: &Path) -> io::Result<usize> {
    let running_dir = state_dir.join("running");
    match tokio::fs::metadata(&running_dir).await {
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(err) => return Err(err),
    }

    let mut count = 0usize;
    let mut entries = tokio::fs::read_dir(running_dir).await?;
    while let Some(entry) = entries.next_entry().await? {
        if entry.path().extension().and_then(|ext| ext.to_str()) == Some("json") {
            count += 1;
        }
    }
    Ok(count)
}

pub(super) async fn count_reporting_entries_async(state_dir: &Path) -> io::Result<usize> {
    let reporting_dir = state_dir.join("reporting");
    match tokio::fs::metadata(&reporting_dir).await {
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(err) => return Err(err),
    }

    let mut count = 0usize;
    let mut entries = tokio::fs::read_dir(reporting_dir).await?;
    while let Some(entry) = entries.next_entry().await? {
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("json") {
            continue;
        }
        let Some(file_name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        if file_name.ends_with(REPORT_ENVELOPE_SUFFIX) {
            continue;
        }
        count += 1;
    }
    Ok(count)
}

pub(super) fn instance_id(config: &AgentConfig) -> String {
    config
        .agent
        .instance_name
        .clone()
        .unwrap_or_else(|| "local-instance".to_string())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::{
        TelemetryFailure, TelemetryFailureKind, TelemetryWorkState, WorkState, failure_signatures,
        filter_new_failures, paused_input_signatures, work_state_changes,
    };

    fn failure(
        kind: TelemetryFailureKind,
        input_id: &str,
        path: &str,
        detail: &str,
    ) -> TelemetryFailure {
        TelemetryFailure {
            kind,
            input_id: input_id.to_string(),
            path: path.to_string(),
            detail: detail.to_string(),
            magnitude: None,
        }
    }

    fn work_state(input_id: &str, state: WorkState, reason: &str) -> TelemetryWorkState {
        TelemetryWorkState {
            input_id: input_id.to_string(),
            state,
            reason: reason.to_string(),
            at: "now".to_string(),
        }
    }

    #[test]
    fn failure_signatures_use_all_failure_identity_fields() {
        let signatures = failure_signatures(&[
            failure(
                TelemetryFailureKind::MissingInput,
                "app",
                "/tmp/a.log",
                "missing",
            ),
            failure(
                TelemetryFailureKind::MissingInput,
                "app",
                "/tmp/a.log",
                "missing",
            ),
            failure(
                TelemetryFailureKind::ProcessingFailed,
                "app",
                "/tmp/a.log",
                "failed",
            ),
        ]);

        assert_eq!(
            signatures,
            BTreeSet::from([
                "MissingInput|app|/tmp/a.log|missing".to_string(),
                "ProcessingFailed|app|/tmp/a.log|failed".to_string(),
            ])
        );
    }

    #[test]
    fn filter_new_failures_only_returns_entries_missing_from_previous_snapshot() {
        let failures = vec![
            failure(
                TelemetryFailureKind::MissingInput,
                "app",
                "/tmp/a.log",
                "missing",
            ),
            failure(
                TelemetryFailureKind::ProcessingFailed,
                "app",
                "/tmp/a.log",
                "failed",
            ),
        ];
        let previous = BTreeSet::from(["MissingInput|app|/tmp/a.log|missing".to_string()]);

        let filtered = filter_new_failures(&failures, &previous);

        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].detail, "failed");
    }

    #[test]
    fn a_persistent_headless_drop_reports_once_even_as_the_count_grows() {
        // 量（lines=N）与身份分离：同一 input 上 3 → 40 仍是同一个签名，不刷屏；
        // 换一个 input 就是另一件事；消失过一轮之后再出现要重新报。
        let detail = "lines had no record header and were not sent";
        let mut first = failure(
            TelemetryFailureKind::HeadlessLinesDropped,
            "app",
            "/var/log/a.log",
            detail,
        );
        first.magnitude = Some("lines=3".to_string());
        let mut later = first.clone();
        later.magnitude = Some("lines=40".to_string());
        let other_input = failure(
            TelemetryFailureKind::HeadlessLinesDropped,
            "db",
            "/var/log/a.log",
            detail,
        );

        let previous = failure_signatures(&[first]);
        assert!(
            filter_new_failures(&[later.clone()], &previous).is_empty(),
            "量变了不是新问题"
        );
        assert_eq!(
            filter_new_failures(&[other_input], &previous).len(),
            1,
            "换 input 是另一件事"
        );

        // 消失过一轮（上一轮没有这条）后再出现：重新报一次 —— 否则运维只能在
        // 首次出现时看到，后续复发彻底静默。
        let quiet = failure_signatures(&[]);
        assert_eq!(filter_new_failures(&[later], &quiet).len(), 1);
    }

    #[test]
    fn work_state_changes_reports_enter_exit_once_and_skips_middle_ticks() {
        let empty = BTreeSet::new();

        // 进入暂停：当前有、上次没有 → paused 一次。
        let entered = work_state_changes(
            &empty,
            &[work_state("app", WorkState::Paused, "over")],
            &BTreeSet::from(["app".to_string()]),
        );
        assert_eq!(entered.len(), 1);
        assert_eq!(entered[0].state, WorkState::Paused);
        assert_eq!(entered[0].input_id, "app");

        // 中间 tick：仍暂停，不重复产生 paused。
        let previous = BTreeSet::from(["app".to_string()]);
        let middle = work_state_changes(
            &previous,
            &[work_state("app", WorkState::Paused, "over")],
            &previous,
        );
        assert!(middle.is_empty());

        // 恢复：上次有、当前没有 → resumed 一次。
        let resumed = work_state_changes(&previous, &[], &empty);
        assert_eq!(resumed.len(), 1);
        assert_eq!(resumed[0].state, WorkState::Resumed);
        assert_eq!(resumed[0].input_id, "app");
    }

    #[test]
    fn paused_input_signatures_key_on_input_id() {
        let signatures = paused_input_signatures(&[
            work_state("app", WorkState::Paused, "over"),
            work_state("db", WorkState::Paused, "over"),
        ]);

        assert_eq!(
            signatures,
            BTreeSet::from(["app".to_string(), "db".to_string()])
        );
    }

    #[test]
    fn work_state_changes_reports_mixed_enter_and_exit_in_same_tick() {
        let previous = BTreeSet::from(["resuming".to_string()]);
        let current_notifications = [work_state("pausing", WorkState::Paused, "over")];
        let current = BTreeSet::from(["pausing".to_string()]);

        let changes = work_state_changes(&previous, &current_notifications, &current);

        // 同一 tick：一个恢复 + 一个进入暂停。
        assert_eq!(changes.len(), 2);
        assert!(
            changes.iter().any(|change| {
                change.input_id == "resuming" && change.state == WorkState::Resumed
            })
        );
        assert!(
            changes.iter().any(|change| {
                change.input_id == "pausing" && change.state == WorkState::Paused
            })
        );
    }

    #[test]
    fn work_state_changes_returns_empty_when_no_paused_inputs() {
        let changes = work_state_changes(&BTreeSet::new(), &[], &BTreeSet::new());
        assert!(changes.is_empty());
    }
}

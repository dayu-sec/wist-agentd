//! 容器域采集：复用进程探测，再按容器身份收敛标签。

use wist_contracts::discovery::StringKeyValue;

use super::process::{facts_from_row, missing_row_error};
use super::push_fact_if_absent;
use super::{MetricsCollectionTargetSample, MetricsTargetViewEntry};
use crate::sys_proc::ProcSnapshot;

/// 没有 pid 提示时的失败原因（**不是**「采到了空的」）。
///
/// 为什么单独成一条：容器身份 hints（`container.runtime` / `cgroup.path` / `k8s.*`）
/// 在注册表里**没有**对应的指标，只带着它们返回 `succeeded` 会让这一面在页面上是绿的、
/// 实际一条序列都没有 —— Docker 缺 `init.pid` 的现场就是这么静默的。
pub(super) const NO_PID_HINT: &str = "container target has no pid hint (init.pid / state.json pid unreadable): cannot read runtime facts";

pub(super) fn probe_container_target(
    target: &MetricsTargetViewEntry,
    table: &ProcSnapshot,
) -> MetricsCollectionTargetSample {
    let mut sample = MetricsCollectionTargetSample {
        candidate_id: target.candidate_id.clone(),
        target_ref: target.target_ref.clone(),
        status: "failed".to_string(),
        last_error: None,
        resource_ref: target.resource_ref.clone(),
        execution_hints: target.execution_hints.clone(),
        runtime_facts: Vec::new(),
        labeled_facts: Vec::new(),
    };

    let Some(pid) = target
        .execution_hints
        .iter()
        .find(|hint| hint.key == "pid")
        .and_then(|hint| hint.value.parse::<u32>().ok())
    else {
        sample.last_error = Some(NO_PID_HINT.to_string());
        return sample;
    };

    // 进程已退出 / 整表取数失败：两种情况都要说出来，别混成「采到了空的」。
    let Some(row) = table.get(pid) else {
        sample.status = "partial".to_string();
        sample.last_error = Some(missing_row_error(pid, table));
        sample.runtime_facts = identity_facts(&sample.execution_hints);
        return sample;
    };

    let mut facts = identity_facts(&sample.execution_hints);
    push_fact_if_absent(
        &mut facts,
        StringKeyValue::new("container.pid", pid.to_string()),
    );
    for fact in facts_from_row(row, &[]) {
        // pid 在容器域由 `container.pid` 表达；`process.pid` 在此域没有登记，直接丢弃。
        if fact.key == "process.pid" {
            continue;
        }
        push_fact_if_absent(&mut facts, fact);
    }

    sample.status = "succeeded".to_string();
    sample.runtime_facts = facts;
    sample
}

/// 身份类 hint 的转接：发现侧给什么就转什么，采集侧不发明值。
fn identity_facts(hints: &[StringKeyValue]) -> Vec<StringKeyValue> {
    let mut facts = Vec::new();
    for hint in hints {
        if matches!(
            hint.key.as_str(),
            "container.runtime"
                | "container.runtime.namespace"
                | "cgroup.path"
                | "k8s.namespace.name"
                | "k8s.pod.uid"
                | "k8s.pod.name"
                | "k8s.container.name"
        ) {
            push_fact_if_absent(&mut facts, hint.clone());
        }
    }
    facts
}

pub(super) fn container_probe_mode() -> &'static str {
    "discovery_hints"
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys_proc::ProcRow;

    fn target(hints: &[(&str, &str)]) -> MetricsTargetViewEntry {
        MetricsTargetViewEntry {
            candidate_id: "ctr-1:container_metrics".to_string(),
            collection_kind: "container_metrics".to_string(),
            target_ref: "ctr-1".to_string(),
            resource_ref: "ctr-1".to_string(),
            execution_hints: hints
                .iter()
                .map(|(key, value)| StringKeyValue::new(*key, *value))
                .collect(),
        }
    }

    fn row(pid: u32) -> ProcRow {
        ProcRow {
            pid,
            state: 'S',
            rss_bytes: 4096,
            cpu_seconds: 2.5,
            start_token: None,
            comm: Some("/usr/local/bin/demo".to_string()),
        }
    }

    /// Docker 容器曾经就是这样「绿着但没有数据」：只有身份 hints、没有 pid。
    #[test]
    fn a_target_without_a_pid_is_failed_not_succeeded() {
        let entry = target(&[
            ("container.runtime", "docker"),
            ("cgroup.path", "/docker/abc123"),
        ]);
        let table = ProcSnapshot::from_rows(Vec::new());

        let sample = probe_container_target(&entry, &table);

        assert_eq!(sample.status, "failed");
        assert_eq!(sample.last_error.as_deref(), Some(NO_PID_HINT));
        assert!(sample.runtime_facts.is_empty());
    }

    #[test]
    fn a_non_numeric_pid_hint_is_the_same_as_no_pid() {
        let entry = target(&[("container.runtime", "docker"), ("pid", "not-a-pid")]);
        let table = ProcSnapshot::from_rows(vec![row(42)]);

        let sample = probe_container_target(&entry, &table);

        assert_eq!(sample.status, "failed");
        assert_eq!(sample.last_error.as_deref(), Some(NO_PID_HINT));
    }

    #[test]
    fn a_pid_hit_yields_container_pid_and_process_facts() {
        let entry = target(&[("container.runtime", "docker"), ("pid", "42")]);
        let table = ProcSnapshot::from_rows(vec![row(42)]);

        let sample = probe_container_target(&entry, &table);

        assert_eq!(sample.status, "succeeded");
        assert!(sample.last_error.is_none());
        let fact = |key: &str| {
            sample
                .runtime_facts
                .iter()
                .find(|fact| fact.key == key)
                .map(|fact| fact.value.as_str())
        };
        assert_eq!(fact("container.pid"), Some("42"));
        assert_eq!(fact("container.runtime"), Some("docker"));
        assert_eq!(fact("process.state"), Some("sleeping"));
        assert_eq!(fact("process.memory.rss_bytes"), Some("4096"));
        // 容器域不重复发 `process.pid`（由 `container.pid` 表达）。
        assert_eq!(fact("process.pid"), None);
    }

    /// 进程已退出：带上身份 hints 但状态是 partial，且原因说清「表里没有」。
    #[test]
    fn a_vanished_pid_is_partial_and_says_why() {
        let entry = target(&[("container.runtime", "docker"), ("pid", "99")]);
        let table = ProcSnapshot::from_rows(vec![row(42)]);

        let sample = probe_container_target(&entry, &table);

        assert_eq!(sample.status, "partial");
        let error = sample.last_error.unwrap_or_default();
        assert!(error.contains("not found in snapshot"), "got: {error}");
        assert_eq!(sample.runtime_facts.len(), 1, "身份 hints 仍要转接");
    }

    /// 整表取数失败与「进程不在」分开讲：一次 `ps` 失败不能被报成多个容器消失。
    #[test]
    fn an_unreadable_process_table_is_partial_and_says_so() {
        let entry = target(&[("container.runtime", "docker"), ("pid", "42")]);
        let table = ProcSnapshot::from_error("ps exited with exit status: 1");

        let sample = probe_container_target(&entry, &table);

        assert_eq!(sample.status, "partial");
        let error = sample.last_error.unwrap_or_default();
        assert!(error.contains("process table unavailable"), "got: {error}");
        assert!(error.contains("ps exited"), "原因要带上去：{error}");
    }
}

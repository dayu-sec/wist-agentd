//! Metrics runtime scaffolding.

pub mod collection;
pub mod cpu;
/// Doris 指标采集（连 FE 的 MySQL 协议口，读 BE 视图）。
pub mod doris;
/// 通用文件指标来源（按网关下发的 `FileMetrics` 来源周期读取并原样透传）。
pub mod file_metrics;
pub mod kafka;
pub mod kafka_auth;
pub mod kafka_groups;
/// 真 broker 验收（`dev/kafka-sasl`）：全部 `#[ignore]`，只在起了 broker 时才跑。
#[cfg(test)]
mod kafka_live;
/// 关键进程指标的选目标（`KeyProcessMetrics` 授权 → 采集候选）。
pub mod key_process;
/// MySQL / TiDB 指标采集（SQL 直采，只读）。
pub mod mysql;
/// PostgreSQL 指标采集（SQL 直采，只读；与 mysql 共用查询通道）。
pub mod postgres;
/// 真 PostgreSQL 验收：全部 `#[ignore]`，只有给了 `WIST_PG_LIVE*` 才跑。
#[cfg(test)]
mod postgres_live;
/// `wist-agentd probe`：单次采集 + 落文件，给「装服务之前先验采集」用。
pub(crate) mod probe_cli;
pub mod runtime;
pub mod samples;

/// **只进资产、不进指标**的 fact 白名单（生产与测试共用同一份）。
///
/// 为什么需要它：采集侧会产出一些"结构性事实"——比如 `host.disk.data.volumes`
/// （数据盘有几块）、`process.identity`（进 instance）、容器/编排身份（属发现域）。
/// 这些在 `wist-metrics` 注册表里**故意没有**对应的指标，于是样本会被丢弃。
///
/// 但"故意没有指标"和"忘了登记指标"在运行时长得一模一样：原来两者都会打
/// `MetricsFactUnregistered` 告警。结果每台机器都会报一条**假告警**，
/// 真正的发版错位反而被噪声淹没。这份名单把两者分开：
/// - 名单内：静默丢弃（预期行为）；
/// - 名单外：告警一次（真错位）。
pub(crate) const ASSET_ONLY_FACTS: &[&str] = &[
    // 身份信息：进 instance，不进指标
    "process.identity",
    "discovery.identity_strength",
    "discovery.identity_status",
    "process.executable.name",
    // Windows 的卷口径：`volumes` 是"数据盘有几块"，与 `mounts` 同属结构性事实，
    // 进资产不进指标（指标侧只有容量三件套）。
    "host.disk.data.volumes",
    // 容器/编排身份：属发现域
    "container.runtime",
    "container.runtime.namespace",
    "cgroup.path",
    "k8s.namespace.name",
    "k8s.pod.uid",
    "k8s.pod.name",
    "k8s.container.name",
];

/// 这个 fact 是不是"只进资产"的。
pub(crate) fn is_asset_only_fact(fact_key: &str) -> bool {
    ASSET_ONLY_FACTS.contains(&fact_key)
}

#[cfg(test)]
mod asset_only_tests {
    use super::*;

    /// 资产类 fact 必须被识别；**不能**把真·未登记 fact 也吞掉。
    #[test]
    fn asset_only_list_separates_asset_facts_from_real_misses() {
        // 已知的资产类事实
        for key in [
            "host.disk.data.volumes",
            "process.identity",
            "container.runtime",
            "k8s.pod.uid",
        ] {
            assert!(is_asset_only_fact(key), "{key} 应当被认作资产类");
        }
        // 真实指标 fact 不该在名单里（否则它的样本会被静默丢弃）
        for key in [
            "host.cpu.usage_ratio",
            "host.mem.used_bytes",
            "host.disk.used_bytes",
        ] {
            assert!(!is_asset_only_fact(key), "{key} 是真实指标，不能进资产名单");
        }
        // 明显不存在的键也不该被吞掉
        assert!(!is_asset_only_fact("host.this.does.not.exist"));
    }
}
pub mod scheduler;
pub mod self_obs;
pub mod spec;
pub mod target_view;

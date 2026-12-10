//! 主机流记录的**运行态快照**（`state/flows/status.json`）。
//!
//! 为什么落盘：`agentd diagnose` 是**另一个进程**，它得能回答「这台机器的流采集现在怎么样」。
//!
//! 为什么不是状态报文：agentd → 网关的 v1 报文是 `deny_unknown_fields` 的（加字段 =
//! 旧读取方整份拒收，见 `wist-contracts` 里的同类注释），而流记录自观测是新能力，
//! 不值得为它开一个新端点。一份几行的 JSON 同时满足两个消费者：`diagnose` 直接读，
//! 现场也能 `cat`。
//!
//! 写入节流在调用方（`FlowRuntime`）：稳态每 30s 一次，失败面变化时立刻写 ——
//! 这条路径不能变成「每 3s 一次 fsync」。

use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::fs_async::write_json_atomic_async;

/// 快照格式版本。改字段语义要升它（`diagnose` 只读自己这版）。
///
/// v2：`scope` 换成 `planes`（两个采集面），并新增按面的采集侧计数。
/// 旧文件（v1）会被 `diagnose` 报「版本不认识」而不是按新字段名错着渲染。
pub(crate) const SCHEMA_VERSION: &str = "agentd.flow_status/v2";

/// 自观测计数器（累计值，随进程生命周期；重启归零 —— 它们是「这次运行表现如何」）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowCounters {
    /// 累计上送成功的窗口记录数（= 实际送达的 FLOW 记录条数，**含重发成功**的）。
    #[serde(default)]
    pub windows_sent: u64,
    /// 累计 flush 出的窗口记录数（上送前，**不含** `lost_records`）。
    ///
    /// 采集量只在这里计**一次**：重发不会让它变大。
    /// 不变量：`records_flushed == windows_sent + records_pending + uplink_dropped_records`
    /// （三个量必须在**同一个拍末**读才成立）。
    #[serde(default)]
    pub records_flushed: u64,
    /// 待上送队列里此刻的记录条数（状态量，不是累计值）。
    #[serde(default)]
    pub records_pending: u64,
    /// 待上送队列占用的字节数（状态量）。
    #[serde(default)]
    pub pending_bytes: u64,
    /// 队列里最老一条的年龄秒数（状态量；空队列 = 0）。
    #[serde(default)]
    pub pending_oldest_age_secs: u64,
    /// 重发**成功**的记录条数（只用于观测「救回了多少」，**不进** `records_flushed`）。
    #[serde(default)]
    pub uplink_retried_records: u64,
    /// 队列达到上限、丢掉最旧记录的条数。
    #[serde(default)]
    pub overflow_dropped_records: u64,
    /// 超过存活时间（或采集/上送已停而主动放弃）丢弃的条数。
    #[serde(default)]
    pub expired_dropped_records: u64,
    /// 无法安全重发而丢弃的条数（写了一半 / 编码或取号失败）。
    #[serde(default)]
    pub unretryable_dropped_records: u64,
    /// 到达批量上限（剩下的桶留到下一拍）的拍数。
    #[serde(default)]
    pub flush_capped: u64,
    /// 落在已 flush 窗口、只能计丢的包数（迟到，不补发）。
    #[serde(default)]
    pub late_dropped: u64,
    /// 带 `truncated=true` 的窗口记录数（聚合表淘汰过）。
    #[serde(default)]
    pub truncated_windows: u64,
    /// 因观测上下文丢失（网卡在窗口结束前消失）丢弃的记录数。
    #[serde(default)]
    pub lost_records: u64,
    /// 采集器起不来的次数（内核太老 / 缺 CAP / qdisc 冲突 / 对象加载失败）。
    #[serde(default)]
    pub load_failures: u64,
    /// 被观测网卡集合变化的次数（切窗重挂）。
    #[serde(default)]
    pub interface_changes: u64,
    /// 墙钟跳变次数（按旧锚点归窗 + `partial=clock_changed`）。
    #[serde(default)]
    pub clock_jumps: u64,
    /// 上送**写失败**的次数（每次尝试一条；失败后会留在队列重发）。
    #[serde(default)]
    pub uplink_failures: u64,
    /// **最终丢弃**的记录条数 = `overflow` + `expired` + `unretryable`。
    ///
    /// 与 `uplink_failures` 的批数分开：一批可能几十上百条；也与「暂时发不出去」分开：
    /// 那些还躺在待发队列里（`records_pending`），不算丢。
    #[serde(default)]
    pub uplink_dropped_records: u64,
    /// 内核侧丢弃的包数累计（BPF `drops`：噪声地址 / 不支持协议 / 聚合表更新失败）。
    #[serde(default)]
    pub kernel_dropped_packets: u64,
    /// 被采集范围（`scope`）过滤掉的包数：开着 `internet` 却一条流都没有时，
    /// 它回答“是被过滤了”还是“真的没流量”。
    #[serde(default)]
    pub filtered: u64,
}

/// 一个面的采集侧计数（**只含采集侧**）。
///
/// 上送相关（delivered / pending / 最终丢弃）是 agent 级的：两种 schema 混在同一条
/// TCP 上、共用一条待发队列，按面拆只能是估算 —— 所以那些只在上面的 [`FlowCounters`] 里。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlaneFlowCounters {
    /// 本面累计 flush 出的窗口记录数。
    #[serde(default)]
    pub records_flushed: u64,
    /// 带 `truncated=true` 的窗口记录数。
    #[serde(default)]
    pub truncated_windows: u64,
    /// 迟到丢弃的包数（不补发）。
    #[serde(default)]
    pub late_dropped: u64,
    /// 被范围过滤掉的包数（只有公网面有意义）。
    #[serde(default)]
    pub filtered: u64,
    /// 内核侧丢弃（表满 / 噪声地址 / 不支持的协议）。
    #[serde(default)]
    pub kernel_dropped_packets: u64,
    /// 因观测上下文丢失而丢的记录数。
    #[serde(default)]
    pub lost_records: u64,
    /// 到达批量上限的拍数。
    #[serde(default)]
    pub flush_capped: u64,
}

/// 一份运行态快照。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowStatus {
    pub schema_version: String,
    /// 这份快照是什么时候写的（本机时钟，RFC 3339）。
    pub updated_at: String,
    /// 采集器当前是否在跑。
    pub collecting: bool,
    /// 正在采哪几个面：`internet`（只留一端是公网）| `full`（不做地址过滤）。
    /// 两个都在 = 同一批网卡同时出两种记录。
    #[serde(default)]
    pub planes: Vec<String>,
    /// 走哪条 attach 路径：`tcx`（≥6.6，内核自动摘）| `netlink`（<6.6，需自己清残留）。
    pub attach_path: String,
    /// 运行内核版本。
    pub kernel: String,
    /// 正在观测的网卡。
    #[serde(default)]
    pub ifaces: Vec<String>,
    #[serde(default)]
    pub counters: FlowCounters,
    /// 按面的采集侧计数（键 = `internet` / `full`）。
    #[serde(default)]
    pub counters_by_plane: std::collections::BTreeMap<String, PlaneFlowCounters>,
    /// 最近一次失败的一句话（没有失败就没有这个键）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

pub(crate) fn path_for(state_dir: &Path) -> PathBuf {
    state_dir.join("flows").join("status.json")
}

/// 读快照；文件不存在 = 从未运行过（`Ok(None)`，不是错误）。
pub(crate) fn load(path: &Path) -> io::Result<Option<FlowStatus>> {
    match std::fs::read(path) {
        Ok(bytes) => {
            let status: FlowStatus = serde_json::from_slice(&bytes).map_err(|err| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{}: {err}", path.display()),
                )
            })?;
            Ok(Some(status))
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

pub(crate) async fn store_async(path: &Path, status: &FlowStatus) -> io::Result<()> {
    write_json_atomic_async(path, status).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status() -> FlowStatus {
        FlowStatus {
            schema_version: SCHEMA_VERSION.to_string(),
            updated_at: "2026-11-27T00:00:00Z".to_string(),
            collecting: true,
            planes: vec!["internet".to_string()],
            attach_path: "tcx".to_string(),
            kernel: "6.8.0-138-generic".to_string(),
            ifaces: vec!["eth0".to_string()],
            counters: FlowCounters {
                windows_sent: 42,
                late_dropped: 3,
                ..Default::default()
            },
            counters_by_plane: Default::default(),
            last_error: None,
        }
    }

    #[test]
    fn planes_and_per_plane_counters_are_written() {
        let mut status = status();
        status.planes = vec!["internet".to_string(), "full".to_string()];
        status.counters_by_plane.insert(
            "full".to_string(),
            PlaneFlowCounters {
                records_flushed: 9,
                truncated_windows: 1,
                ..Default::default()
            },
        );
        let text = serde_json::to_string(&status).expect("json");
        assert!(
            text.contains("\"planes\":[\"internet\",\"full\"]"),
            "{text}"
        );
        assert!(text.contains("counters_by_plane"), "{text}");
        // 回读后按面的计数不能串。
        let back: FlowStatus = serde_json::from_str(&text).expect("from");
        assert_eq!(back.planes, status.planes);
        assert_eq!(
            back.counters_by_plane
                .get("full")
                .map(|c| c.records_flushed),
            Some(9)
        );
        assert!(
            !back.counters_by_plane.contains_key("internet"),
            "没采过的面不写"
        );
    }

    #[test]
    fn a_missing_file_is_not_an_error() {
        let dir = std::env::temp_dir().join(format!("wist-flow-status-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        assert!(load(&path_for(&dir)).expect("load").is_none());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn status_roundtrips_and_keeps_counters() {
        let dir = std::env::temp_dir().join(format!(
            "wist-flow-status-rt-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let path = path_for(&dir);
        store_async(&path, &status()).await.expect("store");
        let loaded = load(&path).expect("load").expect("present");
        assert_eq!(loaded, status());
        assert_eq!(loaded.counters.windows_sent, 42);
        // `last_error` 为空时不写这个键（cat / 下游不用区分 null 与缺失）。
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(!text.contains("last_error"), "{text}");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// 损坏的快照**不是**「从没跑过」：后者是 `Ok(None)`（本来就这么判），
    /// 前者必须是一个带路径的错误 —— 否则 `diagnose` 会把「文件写坏了」报成
    /// 「agent 没跑过流采集」，现场会去查版本/授权。
    #[test]
    fn a_corrupt_file_is_an_error_not_an_absent_status() {
        let dir = std::env::temp_dir().join(format!(
            "wist-flow-status-corrupt-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let path = path_for(&dir);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("dir");
        std::fs::write(&path, b"{not json").expect("write");

        let err = load(&path).expect_err("corrupt snowflake must not read as absent");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("status.json"), "{err}");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// 旧版本写的快照少几个计数器键时按 0 读（`#[serde(default)]`）：
    /// 升级不能被一份旧文件卡住 —— 这些计数本来就是“本进程这次运行”的统计，
    /// 缺就是 0。
    #[test]
    fn an_old_snapshot_without_newer_counters_still_loads() {
        let dir = std::env::temp_dir().join(format!(
            "wist-flow-status-old-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let path = path_for(&dir);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("dir");
        std::fs::write(
            &path,
            br#"{"schema_version":"agentd.flow_status/v1","updated_at":"t","collecting":false,
                 "attach_path":"netlink","kernel":"5.4.0","ifaces":["eth0"],
                 "counters":{"windows_sent":7}}"#,
        )
        .expect("write");

        let status = load(&path).expect("load").expect("present");
        assert_eq!(status.counters.windows_sent, 7);
        // 旧文件里没有的计数器 = 0，而不是解析失败。
        assert_eq!(status.counters.clock_jumps, 0);
        assert_eq!(status.counters.uplink_failures, 0);
        assert_eq!(status.counters.records_flushed, 0);
        assert_eq!(status.counters.uplink_dropped_records, 0);
        assert_eq!(status.counters.kernel_dropped_packets, 0);
        assert_eq!(status.counters.filtered, 0);
        // 旧文件（v1）里没有 `planes` / `counters_by_plane`：解析成空，而不是报错。
        // 注意 `schema_version` 仍是 v1，`diagnose` 会把它当「版本不认识」而不解释字段。
        assert!(status.planes.is_empty());
        assert!(status.counters_by_plane.is_empty());
        assert_eq!(status.last_error, None);
        std::fs::remove_dir_all(&dir).ok();
    }
}

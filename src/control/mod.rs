//! 控制面：agent 注册（enrollment）与运行入口。

pub mod enrollment;
// 网关授权的工作（agentd 侧的应用视图与折算）。
mod runtime_entry;
/// 服务模式（Windows SCM）要复用与命令行**同一个**入口，别另写一套参数解析。
#[cfg(windows)]
pub(crate) use runtime_entry::run_from_args_async;
// 数据面上送启用的拉取与应用（网关授予，agentd 侧生效）。
pub mod uplink;
// 原文快照上送周期（网关下发，可按机器不同；没下发时用本机 [discovery]）。
pub mod discovery_snapshot;
// 采集预检：网关让机器**自己**探一次路径（远程维护时不用人登录客户机）。
pub mod preflight;
// 日志源候选上报（agentd 解析 → 网关判定）。与预检同一姿态：**尽力而为**，
// 送不出去只进日志，不把发现 tick 弄成故障。
pub mod log_sources;
// L3 搜索范围（知识库 ∩ 网关 roots 的**交集**，由网关下发；本机无配置）。
// 拿不到 = 不搜索，行为与 L2b 一致。
/// 导出器运行参数（二进制搜索目录 / 周期 / 超时）：网关下发、落盘、回落到内置表。
pub mod exporter_policy;
/// agent 面向知识库模式表的统一实现（server-software / security-libraries / governed-software）：
/// 网关下发、落盘、刷新、内置兜底。
pub mod pattern_table;
// 审批人签发公钥（信任锚）的自动下发：网关登记一次 → agentd 拉到本地目录 → 验签只读本地。
pub mod attestation_keys;
pub mod source_search_policy;
// 选择类 label（env / cluster / app / …）：网关下发、本机只缓存。
// 合并与准入都在网关，agentd 复核后贴到指标上（[metrics.labels] 已废弃）。
pub mod action_results;
pub mod metrics_labels;
// 弱口令字典（知识包 `weak-passwords.txt`）：调查启动时向网关查最新版本并缓存。
pub mod weak_password_dictionary;
pub mod work;

pub(crate) use runtime_entry::run;

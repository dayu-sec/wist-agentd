//! Telemetry runtime building blocks.

#[cfg(windows)]
pub mod audit_policy_windows;
pub mod buffer;
pub mod container_ref;
/// Windows 事件日志的记录映射与游标推进（纯函数层；FFI 在 `cfg(windows)` 模块里）。
pub mod eventlog;
#[cfg(windows)]
pub mod eventlog_windows;
pub mod exporters;
pub mod flows;
pub mod logs;
pub mod metrics;
pub mod pod_log_ref;
pub mod secret_guard;
pub mod spool;
pub(crate) mod uplink_tls;
pub mod warp_parse;

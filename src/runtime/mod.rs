//! 常驻运行循环（daemon 主循环、调度器、自观测）。

pub mod daemon;
pub mod scheduler;
pub mod self_observability;
pub(crate) mod steady_log;
/// 进程级停止请求（Windows 服务模式用）：SCM 处理器置位、主循环轮询。
#[cfg(not(unix))]
pub(crate) mod stop_request;

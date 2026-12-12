//! 本地执行/守护进程的端到端测试：**只在 unix 上跑**。
//!
//! Windows 上 exec 面还没实现（`exec::opcode` 的能力表为空），这些用例测的是
//! 一条不存在的链路；把它们编进来只会得到一堆"没有 test_exec_bin"的编译错误。
#![cfg(unix)]

#[path = "local_exec/cleanup_execution.rs"]
mod cleanup_execution;
#[path = "local_exec/common.rs"]
mod common;
#[path = "local_exec/config_change.rs"]
mod config_change;
#[path = "local_exec/daemon_file_input.rs"]
mod daemon_file_input;
#[path = "local_exec/e1_readonly.rs"]
mod e1_readonly;
#[path = "local_exec/exec_runtime.rs"]
mod exec_runtime;
#[path = "local_exec/log_rotate.rs"]
mod log_rotate;
#[path = "local_exec/recovery_daemon.rs"]
mod recovery_daemon;
#[path = "local_exec/scheduler_reporting.rs"]
mod scheduler_reporting;

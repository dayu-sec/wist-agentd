//! Edge daemon skeleton.

pub mod bootstrap;
pub mod config;
pub mod control;
pub mod discovery;
pub(crate) mod doctor;
pub mod error;
pub mod exec;
/// 暴露面扩展事实草稿（`wist.extfact.exposure/v4`）。
pub(crate) mod exposure_extended_fact;
/// 事实抽取通道（`command_kind=extract_fact`，首期 `fact_kind=process`）。
pub(crate) mod extract_fact;
pub(crate) mod fs_async;
pub(crate) mod investigate;
/// 账号与授权（谁能在本机登录、谁能提权）。
pub(crate) mod investigate_accounts;
#[cfg(windows)]
pub(crate) mod investigate_accounts_windows;
/// 暴露面外部可访问性实测（向灯塔认领任务并把结果写成 `exposure.reachability` 节）。
pub(crate) mod investigate_binding;
pub(crate) mod investigate_diagnose;
pub(crate) mod investigate_disk;
/// 暴露面（谁在听）。只出证据，不做安全判定。
pub(crate) mod investigate_exposure;
#[cfg(target_os = "macos")]
pub(crate) mod investigate_exposure_macos;
#[cfg(windows)]
pub(crate) mod investigate_exposure_windows;
/// 暴露面调查的认领窗口内本机入站观测（入站 TCP SYN → terminated_at_host）。
pub(crate) mod investigate_inbound;
pub(crate) mod investigate_load;
/// 登录历史（成功 / 失败 / 最后登录 / 当前会话）。
pub(crate) mod investigate_logins;
#[cfg(windows)]
pub(crate) mod investigate_logins_windows;
pub(crate) mod investigate_persistence;
#[cfg(windows)]
pub(crate) mod investigate_persistence_windows;
/// 安全向题目共用的小工具（有界读取 / 覆盖三态 / 时间）。
pub(crate) mod investigate_probe;
/// 进程面（调查任务产出扩展事实 `wist.extfact.process/v1`）。
pub(crate) mod investigate_process;
pub(crate) mod investigate_reachability;
/// 调查报告的出口脱敏与结构校验（策略：`investigation/redaction-policy.toml`）。
pub mod investigate_safety;
/// 遥测健康（我们瞎了多久）：源还在产出吗、积压送得出去吗。
pub(crate) mod investigate_telemetry;
/// 弱口令（用随知识库下发的弱口令字典核对本机账号口令）。
pub(crate) mod investigate_weak_passwords;
/// 死亡遗言兜底：致命错误同时写内核环形缓冲（磁盘写满时 journald 也写不了盘）。
pub mod kmsg;
pub mod reporting;
pub mod runtime;
/// 自检通道（`command_kind=diagnose`：agent 自身检查）。
pub(crate) mod self_check;
pub mod service;
pub(crate) mod single_instance;
pub mod state_store;
/// 老内核（< 3.17）上没有 `getrandom(2)` 时的熵源回退（仅 Linux + 静态 musl）。
pub mod sys_compat;
/// macOS `libproc` 公共层（进程表 / fd 表 / vnode 路径）：发现侧与清理侧共用。
#[cfg(target_os = "macos")]
pub(crate) mod sys_libproc;
/// 本机进程事实（一轮一张表）：指标采集与发现侧共用同一个取数入口。
pub(crate) mod sys_proc;
/// 本机套接字事实（`/proc/net/*` + `/proc/<pid>/fd`）：调查面与 `socket.list` 共用解析。
pub(crate) mod sys_sockets;
pub(crate) mod telemetry;
/// 升级执行体（`wist-upgrader` 二进制的全部逻辑；见模块注释里的取向说明）。
pub mod upgrade;
/// 限时观测通道（`command_kind=watch_flow`：按规则在时间窗内采内网会话）。
pub(crate) mod watch_flow;
/// Windows 私有目录/文件 ACL 加固（私钥不能被本地用户读走）。
#[cfg(windows)]
pub(crate) mod win_acl;
/// 持久化（重启后还有什么会自己跑起来）。
/// Windows 控制台输出编码（UTF-8 → 控制台代码页，避免中文乱码）。
#[cfg(windows)]
pub mod win_console;
/// Windows 进程空闲工作集回收（每轮工作后归还，避免把历史峰值当成常驻）。
///
/// 模块本身全平台可编译（节流逻辑有单测），Win32 调用仅 Windows 分支存在。
pub(crate) mod win_mem;

pub use config::config_runtime;
pub use control::enrollment;
pub use exec::{
    execution_support, local_exec, planner_bridge, process_control, quarantine, recovery,
};
pub use reporting::{exporter, reporting_pipeline};
pub use runtime::{daemon, scheduler, self_observability};
pub use service::{ServicePlatform, ServiceSpec};

/// 进程入口：返回值是**进程退出码**（`doctor` 有 FAIL 时为 1，其余命令为 0）。
pub async fn run() -> error::AgentdResult<i32> {
    control::run().await
}

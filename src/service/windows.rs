//! Windows 服务托管（SCM）。
//!
//! 与 unix 的差别不只是"换个文件"：systemd / launchd 的托管物是**一个配置文件**，
//! 而 SCM 的托管物是**注册表里的一条记录** —— 没有文件可写、没有 `systemctl enable`。
//! 所以这里不复用 `ServiceLayout`，直接调 SCM：
//!
//! * `print`    —— 打印 `sc.exe create` 等价命令（不落地任何东西）；
//! * `install`  —— `CreateServiceW`（自动启动、LocalSystem、失败重启）+ `StartServiceW`；
//! * `uninstall`—— 先 `ControlService(STOP)` 等它停，再 `DeleteService`；
//! * `status`   —— `QueryServiceStatusEx` 读状态与 PID；
//! * `--service`—— 由 SCM 拉起时的入口：`StartServiceCtrlDispatcherW`，
//!   daemon 跑在独立线程的 tokio runtime 上，SCM 的 Stop 通过
//!   `runtime::stop_request` 置位，主循环轮询后按既有顺序收尾。
//!
//! 为什么服务模式下 daemon 必须跑在**另一个线程**：`StartServiceCtrlDispatcherW` 会
//! 阻塞调用线程直到服务结束，而 SCM 的 Stop 回调也走 dispatcher 的线程 —— 主线程被
//! dispatcher 占着，daemon 只能在别处跑。

use std::ffi::{OsString, c_void};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicIsize, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    ERROR_INVALID_SERVICE_CONTROL, ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_CANNOT_ACCEPT_CTRL,
    ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_EXISTS, ERROR_SERVICE_NOT_ACTIVE,
    ERROR_SERVICE_SPECIFIC_ERROR,
};
use windows_sys::Win32::System::Services::{
    ChangeServiceConfig2W, CloseServiceHandle, ControlService, CreateServiceW, DeleteService,
    OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, RegisterServiceCtrlHandlerExW, SC_ACTION,
    SC_ACTION_RESTART, SC_HANDLE, SC_MANAGER_CONNECT, SC_MANAGER_CREATE_SERVICE,
    SC_STATUS_PROCESS_INFO, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_ALL_ACCESS,
    SERVICE_AUTO_START, SERVICE_CONFIG_DESCRIPTION, SERVICE_CONFIG_FAILURE_ACTIONS,
    SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_DESCRIPTIONW, SERVICE_ERROR_NORMAL,
    SERVICE_FAILURE_ACTIONSW, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START,
    SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_PROCESS, SERVICE_STOP,
    SERVICE_STOP_PENDING, SERVICE_STOPPED, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
    SetServiceStatus, StartServiceCtrlDispatcherW, StartServiceW,
};

use orion_error::{conversion::ToStructError, prelude::*};

use crate::error::{AgentdReason, AgentdResult};

pub const SERVICE_NAME: &str = "wist-agentd";
const SERVICE_DISPLAY_NAME: &str = "Wist Agent";
const SERVICE_DESCRIPTION: &str = "Wist 主机采集代理（agentd）";
/// 服务停止的最长等待。超过就报错，不假装成功。
const STOP_TIMEOUT: Duration = Duration::from_secs(30);

static STATUS_HANDLE: AtomicIsize = AtomicIsize::new(0);
static SERVICE_ARGS: OnceLock<Vec<OsString>> = OnceLock::new();

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

/// SCM 里那条记录的等价 `sc.exe` 命令（`service print` 用）。
pub fn print_text(bin: &Path, config_dir: &Path) -> String {
    let image = image_path(bin, config_dir);
    format!(
        "# Windows 服务定义（SCM）。落地等价命令：\n\
         #   sc.exe create {SERVICE_NAME} binPath= \"{image}\" start= auto obj= LocalSystem\n\
         #   sc.exe description {SERVICE_NAME} \"{SERVICE_DESCRIPTION}\"\n\
         #   sc.exe failure {SERVICE_NAME} reset= 86400 actions= restart/5000/restart/30000/restart/60000\n\
         #\n\
         # 服务名:     {SERVICE_NAME}\n\
         # 显示名:     {SERVICE_DISPLAY_NAME}\n\
         # 启动类型:   auto（随系统启动）\n\
         # 账户:       LocalSystem（采集需要读安全日志与内核设备）\n\
         # 失败动作:   5s / 30s / 60s 各重启一次，24h 复位计数\n\
         # 映像路径:   {image}\n\
         #\n\
         # 注意：安装/卸载需要管理员权限；`wist-agentd service install` 会直接调 SCM，\n\
         # 不等价于写一个文件。\n"
    )
}

/// `binPath`：带引号的绝对路径 + 服务模式参数。
///
/// 路径要按 SCM 的习惯来：**去掉 `\\?\` 前缀**（那是 Rust 规范化出来的 verbatim 形式，
/// `sc.exe` 与 SCM 都不认），分隔符统一成 `\`。
fn image_path(bin: &Path, config_dir: &Path) -> String {
    format!(
        "\"{}\" --service --config-dir \"{}\"",
        scm_path(bin),
        scm_path(config_dir)
    )
}

fn scm_path(path: &Path) -> String {
    let text = path.to_string_lossy().replace('/', "\\");
    text.strip_prefix(r"\\?\")
        .or_else(|| text.strip_prefix("//?/"))
        .unwrap_or(&text)
        .to_string()
}

/// 安装服务并启动。
pub fn install(bin: &Path, config_dir: &Path, force: bool) -> AgentdResult<()> {
    let image = image_path(bin, config_dir);
    let name = wide(SERVICE_NAME);
    let display = wide(SERVICE_DISPLAY_NAME);
    let image_wide = wide(&image);
    unsafe {
        let scm = OpenSCManagerW(
            std::ptr::null(),
            std::ptr::null(),
            SC_MANAGER_CREATE_SERVICE | SC_MANAGER_CONNECT,
        );
        if scm.is_null() {
            return Err(scm_error(
                "打开服务管理器（需要管理员权限）",
                io::Error::last_os_error(),
            ));
        }
        let result = create_and_start(scm, &name, &display, &image_wide, force);
        CloseServiceHandle(scm);
        result?;
    }
    println!("已安装服务 {SERVICE_NAME}（auto / LocalSystem）并尝试启动");
    println!("  映像: {image}");
    println!("  查看状态: wist-agentd service status");
    Ok(())
}

unsafe fn create_and_start(
    scm: SC_HANDLE,
    name: &[u16],
    display: &[u16],
    image: &[u16],
    force: bool,
) -> AgentdResult<()> {
    let mut service = CreateServiceW(
        scm,
        name.as_ptr(),
        display.as_ptr(),
        SERVICE_ALL_ACCESS,
        SERVICE_WIN32_OWN_PROCESS,
        SERVICE_AUTO_START,
        SERVICE_ERROR_NORMAL,
        image.as_ptr(),
        std::ptr::null(),
        std::ptr::null_mut(),
        std::ptr::null(),
        std::ptr::null(),
        std::ptr::null(),
    );
    if service.is_null() {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(ERROR_SERVICE_EXISTS as i32) {
            if !force {
                return Err(AgentdReason::ServiceAlreadyInstalled
                    .to_err()
                    .with_detail("服务已存在；用 `service install --force` 覆盖"));
            }
            // 覆盖：先删后建（比逐字段 ChangeServiceConfig 简单且不易漏项）
            let existing = OpenServiceW(scm, name.as_ptr(), SERVICE_ALL_ACCESS);
            if !existing.is_null() {
                DeleteService(existing);
                CloseServiceHandle(existing);
            }
            service = CreateServiceW(
                scm,
                name.as_ptr(),
                display.as_ptr(),
                SERVICE_ALL_ACCESS,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_AUTO_START,
                SERVICE_ERROR_NORMAL,
                image.as_ptr(),
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
            );
        }
        if service.is_null() {
            return Err(scm_error("创建服务", io::Error::last_os_error()));
        }
    }

    // 描述
    let description = wide(SERVICE_DESCRIPTION);
    let mut desc = SERVICE_DESCRIPTIONW {
        lpDescription: description.as_ptr() as *mut u16,
    };
    ChangeServiceConfig2W(
        service,
        SERVICE_CONFIG_DESCRIPTION,
        &mut desc as *mut _ as *mut c_void,
    );

    // 失败动作：5s / 30s / 60s 各重启一次
    let mut actions = [
        SC_ACTION {
            Type: SC_ACTION_RESTART,
            Delay: 5_000,
        },
        SC_ACTION {
            Type: SC_ACTION_RESTART,
            Delay: 30_000,
        },
        SC_ACTION {
            Type: SC_ACTION_RESTART,
            Delay: 60_000,
        },
    ];
    let mut failures = SERVICE_FAILURE_ACTIONSW {
        dwResetPeriod: 86_400,
        lpRebootMsg: std::ptr::null_mut(),
        lpCommand: std::ptr::null_mut(),
        cActions: actions.len() as u32,
        lpsaActions: actions.as_mut_ptr(),
    };
    ChangeServiceConfig2W(
        service,
        SERVICE_CONFIG_FAILURE_ACTIONS,
        &mut failures as *mut _ as *mut c_void,
    );

    // 启动（已是运行态不算错）
    if let Err(err) = start_service(service) {
        CloseServiceHandle(service);
        return Err(err);
    }
    CloseServiceHandle(service);
    Ok(())
}

unsafe fn start_service(service: SC_HANDLE) -> AgentdResult<()> {
    if StartServiceW(service, 0, std::ptr::null()) == 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(ERROR_SERVICE_ALREADY_RUNNING as i32) {
            return Err(scm_error("启动服务", err));
        }
    }
    Ok(())
}

/// 停止并删除服务。
pub fn uninstall() -> AgentdResult<()> {
    let name = wide(SERVICE_NAME);
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return Err(scm_error(
                "打开服务管理器（需要管理员权限）",
                io::Error::last_os_error(),
            ));
        }
        let service = OpenServiceW(
            scm,
            name.as_ptr(),
            SERVICE_STOP | SERVICE_QUERY_STATUS | SERVICE_ALL_ACCESS,
        );
        if service.is_null() {
            let err = io::Error::last_os_error();
            CloseServiceHandle(scm);
            if err.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) {
                return Err(AgentdReason::ServiceCommandFailed
                    .to_err()
                    .with_detail(format!("服务 {SERVICE_NAME} 未安装")));
            }
            return Err(scm_error("打开服务", err));
        }

        let result = stop_then_delete(service);
        CloseServiceHandle(service);
        CloseServiceHandle(scm);
        result?;
    }
    println!("已停止并删除服务 {SERVICE_NAME}");
    Ok(())
}

unsafe fn stop_then_delete(service: SC_HANDLE) -> AgentdResult<()> {
    request_stop_and_wait(service)?;
    if DeleteService(service) == 0 {
        return Err(scm_error("删除服务", io::Error::last_os_error()));
    }
    Ok(())
}

/// `ControlService(STOP)` 在服务已停止 / 当前状态不接受控制时返回的错误码：
/// 这些不是失败，状态轮询与重试会给出确定结论。
fn is_tolerated_stop_error(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(code)
            if code == ERROR_INVALID_SERVICE_CONTROL as i32
                || code == ERROR_SERVICE_CANNOT_ACCEPT_CTRL as i32
                || code == ERROR_SERVICE_NOT_ACTIVE as i32
    )
}

/// 发出 Stop 控制并等到 `SERVICE_STOPPED`。
///
/// 已经停着（`ERROR_SERVICE_NOT_ACTIVE`）或当前状态暂不接受控制，不算失败 ——
/// 下面的状态轮询与重试会给出确定结论；只有真的超时或查询失败才报错。
unsafe fn request_stop_and_wait(service: SC_HANDLE) -> AgentdResult<()> {
    let deadline = Instant::now() + STOP_TIMEOUT;
    loop {
        let state = query_state(service)?;
        if state == SERVICE_STOPPED {
            return Ok(());
        }
        // 已在停止过程就不用重复发；其它状态（含启动中暂时不接受控制的）继续尝试。
        if state != SERVICE_STOP_PENDING {
            let mut status: SERVICE_STATUS = std::mem::zeroed();
            if ControlService(service, SERVICE_CONTROL_STOP, &mut status) == 0 {
                let err = io::Error::last_os_error();
                if !is_tolerated_stop_error(&err) {
                    return Err(scm_error("停止服务", err));
                }
            }
        }
        if Instant::now() >= deadline {
            return Err(AgentdReason::ServiceCommandFailed
                .to_err()
                .with_detail("服务在 30s 内没有停下来；先看 `service status`"));
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

unsafe fn query_state(service: SC_HANDLE) -> AgentdResult<u32> {
    let mut buffer = [0u64; 64];
    let mut needed: u32 = 0;
    let ok = QueryServiceStatusEx(
        service,
        SC_STATUS_PROCESS_INFO,
        buffer.as_mut_ptr() as *mut u8,
        (buffer.len() * std::mem::size_of::<u64>()) as u32,
        &mut needed,
    );
    if ok == 0 {
        return Err(scm_error("查询服务状态", io::Error::last_os_error()));
    }
    let process = &*(buffer.as_ptr() as *const SERVICE_STATUS_PROCESS);
    Ok(process.dwCurrentState)
}

/// 重启服务：先停（等到 `SERVICE_STOPPED`）再起。
///
/// 不能只 `StartServiceW` / `sc.exe start`：升级换件时旧进程还映射着旧映像、仍在运行，
/// SCM 会返回 1056（`ERROR_SERVICE_ALREADY_RUNNING`），新版本永远不会真正被启动。
/// 先停也顺带让旧进程释放被换下来的 `.old` 映像。
pub fn restart_service(service_name: &str) -> AgentdResult<()> {
    let name = wide(service_name);
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return Err(scm_error(
                "打开服务管理器（需要管理员权限）",
                io::Error::last_os_error(),
            ));
        }
        let service = OpenServiceW(
            scm,
            name.as_ptr(),
            SERVICE_STOP | SERVICE_START | SERVICE_QUERY_STATUS,
        );
        if service.is_null() {
            let err = io::Error::last_os_error();
            CloseServiceHandle(scm);
            if err.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) {
                return Err(AgentdReason::ServiceCommandFailed
                    .to_err()
                    .with_detail(format!("服务 {service_name} 未安装")));
            }
            return Err(scm_error("打开服务", err));
        }
        let result = request_stop_and_wait(service).and_then(|()| start_service(service));
        CloseServiceHandle(service);
        CloseServiceHandle(scm);
        result
    }
}

/// 打印服务状态（未安装也是一种明确状态，不是错误地假装"已停止"）。
pub fn status() -> AgentdResult<()> {
    let name = wide(SERVICE_NAME);
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return Err(scm_error("打开服务管理器", io::Error::last_os_error()));
        }
        let service = OpenServiceW(scm, name.as_ptr(), SERVICE_QUERY_STATUS);
        if service.is_null() {
            let err = io::Error::last_os_error();
            CloseServiceHandle(scm);
            if err.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) {
                println!("服务 {SERVICE_NAME}: 未安装");
                return Ok(());
            }
            return Err(scm_error("打开服务", err));
        }

        let mut buffer = [0u64; 64];
        let mut needed: u32 = 0;
        let ok = QueryServiceStatusEx(
            service,
            SC_STATUS_PROCESS_INFO,
            buffer.as_mut_ptr() as *mut u8,
            (buffer.len() * std::mem::size_of::<u64>()) as u32,
            &mut needed,
        );
        CloseServiceHandle(service);
        CloseServiceHandle(scm);
        if ok == 0 {
            return Err(scm_error("查询服务状态", io::Error::last_os_error()));
        }
        let process = &*(buffer.as_ptr() as *const SERVICE_STATUS_PROCESS);
        println!(
            "服务 {SERVICE_NAME}: {}（pid {}）",
            state_name(process.dwCurrentState),
            process.dwProcessId
        );
        Ok(())
    }
}

/// 服务是否已安装且可查询（升级重启时用来决定走 SCM 还是直接拉二进制）。
pub(crate) fn service_installed() -> bool {
    let name = wide(SERVICE_NAME);
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return false;
        }
        let service = OpenServiceW(scm, name.as_ptr(), SERVICE_QUERY_STATUS);
        let installed = !service.is_null();
        if installed {
            CloseServiceHandle(service);
        }
        CloseServiceHandle(scm);
        installed
    }
}

/// 升级后的重启手段：装了服务交给 SCM（先停后起），没装就直接拉新二进制。
///
/// 为什么不一律 `sc.exe start`：手工托管（前台跑、计划任务）的机器上没有服务，
/// 硬发 start 会让升级停在"换完件但没起来"；而服务模式下旧进程还在跑，
/// 只 start 会得到 1056（`ERROR_SERVICE_ALREADY_RUNNING`）。反过来，装了服务的
/// 机器上直接拉二进制会**绕过 SCM** —— 之后再 stop 就找不到它了。
pub(crate) fn restart_plan(bin: &Path, config_dir: &Path) -> crate::upgrade::RestartPlan {
    crate::upgrade::windows_restart_plan(service_installed(), SERVICE_NAME, bin, config_dir)
}

fn state_name(state: u32) -> &'static str {
    match state {
        SERVICE_STOPPED => "stopped",
        SERVICE_START_PENDING => "start_pending",
        SERVICE_STOP_PENDING => "stop_pending",
        SERVICE_RUNNING => "running",
        4 => "continue_pending",
        5 => "pause_pending",
        7 => "paused",
        _ => "unknown",
    }
}

fn scm_error(what: &str, err: io::Error) -> crate::error::AgentdError {
    AgentdReason::ServiceCommandFailed
        .to_err()
        .with_detail(format!("{what}: {err}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stop_errors_for_already_stopped_or_not_controllable_are_tolerated() {
        for code in [
            ERROR_INVALID_SERVICE_CONTROL as i32,
            ERROR_SERVICE_CANNOT_ACCEPT_CTRL as i32,
            ERROR_SERVICE_NOT_ACTIVE as i32,
        ] {
            assert!(is_tolerated_stop_error(&io::Error::from_raw_os_error(code)));
        }
        assert!(!is_tolerated_stop_error(&io::Error::from_raw_os_error(
            ERROR_SERVICE_DOES_NOT_EXIST as i32
        )));
    }
}

// ---------------------------------------------------------------------------
// 服务模式（由 SCM 拉起）
// ---------------------------------------------------------------------------

/// `--service` 模式入口：把控制权交给 SCM 的 dispatcher。
///
/// 返回非零表示"不是由 SCM 启动的"（手动跑 `wist-agentd --service` 会看到这条）。
pub fn run_service_mode() -> i32 {
    let args: Vec<OsString> = std::env::args_os()
        .skip(1)
        .filter(|arg| arg != "--service")
        .collect();
    let _ = SERVICE_ARGS.set(args);

    let name = wide(SERVICE_NAME);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name.as_ptr() as *mut u16,
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: std::ptr::null_mut(),
            lpServiceProc: None,
        },
    ];

    let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
    if ok == 0 {
        let err = io::Error::last_os_error();
        eprintln!(
            "wist-agentd: 无法连接到服务管理器（{err}）；\
             `--service` 只能由 SCM 启动，交互式运行请用 `wist-agentd run`"
        );
        return 1;
    }
    0
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
    let name = wide(SERVICE_NAME);
    let handle =
        RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(control_handler), std::ptr::null_mut());
    if handle.is_null() {
        return;
    }
    STATUS_HANDLE.store(handle as isize, Ordering::SeqCst);
    report_status(handle, SERVICE_START_PENDING, 0);

    let args = SERVICE_ARGS.get().cloned().unwrap_or_default();
    let (tx, rx) = mpsc::channel::<i32>();
    std::thread::spawn(move || {
        let runtime = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(runtime) => runtime,
            Err(err) => {
                eprintln!("wist-agentd: 无法创建运行时: {err}");
                tx.send(1).ok();
                return;
            }
        };
        let root = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        let code = runtime.block_on(async move {
            match crate::control::run_from_args_async(root, args).await {
                Ok(code) => code,
                Err(err) => {
                    eprintln!("wist-agentd failed: {}", err.display_chain());
                    1
                }
            }
        });
        tx.send(code).ok();
    });

    report_status(handle, SERVICE_RUNNING, 0);
    let code = rx.recv().unwrap_or(1);
    // 进程退出码走 service-specific 字段，SCM 的"崩溃重启"才看得懂
    report_status(handle, SERVICE_STOPPED, code as u32);
}

unsafe extern "system" fn control_handler(
    control: u32,
    _event_type: u32,
    _event_data: *mut c_void,
    _context: *mut c_void,
) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            crate::runtime::stop_request::request();
            let handle = STATUS_HANDLE.load(Ordering::SeqCst) as SC_HANDLE;
            if !handle.is_null() {
                report_status(handle, SERVICE_STOP_PENDING, 0);
            }
        }
        _ => {}
    }
    0
}

unsafe fn report_status(handle: SC_HANDLE, state: u32, exit_code: u32) {
    let running = state == SERVICE_RUNNING;
    let mut status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if running {
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
        } else {
            0
        },
        dwWin32ExitCode: if exit_code == 0 {
            0
        } else {
            ERROR_SERVICE_SPECIFIC_ERROR
        },
        dwServiceSpecificExitCode: exit_code,
        dwCheckPoint: 0,
        dwWaitHint: 0,
    };
    SetServiceStatus(handle, &mut status);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_image_path_quotes_both_paths() {
        let image = image_path(
            Path::new(r"C:\Program Files\Wist\WistAgent\wist-agentd.exe"),
            Path::new(r"C:\ProgramData\wist-agentd\conf"),
        );
        assert!(image.starts_with('"'));
        assert!(image.contains("--service"));
        assert!(image.contains(r#"--config-dir "C:\ProgramData\wist-agentd\conf""#));
        // 路径里有空格，两段都必须带引号，否则 SCM 会把路径切断
        assert!(image.contains(r#""C:\Program Files\Wist\WistAgent\wist-agentd.exe""#));
    }

    #[test]
    fn the_printed_definition_matches_what_install_creates() {
        let text = print_text(
            Path::new(r"C:\wist\wist-agentd.exe"),
            Path::new(r"C:\wist\conf"),
        );
        // 服务名/启动类型/账户/失败动作必须在打印里，否则运维照着做会和 install 不一致
        for needle in [
            "sc.exe create wist-agentd",
            "start= auto",
            "obj= LocalSystem",
            "reset= 86400",
            "restart/5000",
            "restart/30000",
            "restart/60000",
            "--service",
            "Wist Agent",
            "Wist 主机采集代理（agentd）",
        ] {
            assert!(text.contains(needle), "定义里缺少 {needle}:\n{text}");
        }
    }

    #[test]
    fn state_names_are_stable_tokens() {
        assert_eq!(state_name(SERVICE_RUNNING), "running");
        assert_eq!(state_name(SERVICE_STOPPED), "stopped");
        assert_eq!(state_name(SERVICE_START_PENDING), "start_pending");
        assert_eq!(state_name(SERVICE_STOP_PENDING), "stop_pending");
        assert_eq!(state_name(9999), "unknown");
    }
}

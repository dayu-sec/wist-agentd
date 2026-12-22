//! Windows 上"跑一条命令、带超时、带缓存"的小工具。
//!
//! 为什么独立一个模块：BitLocker / 域加入 / Appx 三处都要起 PowerShell，
//! 而这三件事都是"一年变一次"的事实，每个 tick 都去问纯属浪费——
//! 缓存策略（成功 1h / 失败 5min）与超时（杀进程，别挂住发现 tick）必须**同一套**，
//! 各写各的迟早漂。

use std::io;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// 成功结果缓存 1 小时。
pub(crate) const TTL_OK: Duration = Duration::from_secs(3600);
/// 失败缓存 5 分钟：权限/组件问题要能较快恢复。
pub(crate) const TTL_FAILED: Duration = Duration::from_secs(300);

/// 跑一条命令并收集 stdout；**超时就 kill 并返回 `Ok(None)`**。
///
/// 用 `try_wait` 轮询而不是 `output()`：后者没有超时，一条挂住的 PowerShell
/// 会把整个发现 tick 拖死，而 tick 一停，所有面都停。
pub(crate) fn run_with_timeout(
    program: &str,
    args: &[&str],
    timeout: Duration,
) -> io::Result<Option<String>> {
    use std::io::Read;

    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    // 必须在**轮询之前**把管道拿走：`try_wait` 会收掉子进程，
    // 之后再 `wait_with_output()` 读到的是空串（实测 len=0）。
    // 这条 bug 曾让 BitLocker / 域加入 / Appx / KB 的 PowerShell 输出全为空，
    // 而"降级"测试恰好接受失败，于是被掩盖了很久。
    drop(child.stdin.take()); // PowerShell 在 stdin 完全为 null 时行为反常；给一个立即关闭的管道
    let mut stdout_pipe = child.stdout.take().expect("stdout piped");
    let mut stderr_pipe = child.stderr.take().expect("stderr piped");
    let stdout_reader = std::thread::spawn(move || {
        let mut buffer = Vec::new();
        let _ = stdout_pipe.read_to_end(&mut buffer);
        buffer
    });
    let stderr_reader = std::thread::spawn(move || {
        let mut buffer = Vec::new();
        let _ = stderr_pipe.read_to_end(&mut buffer);
        buffer
    });

    let deadline = Instant::now() + timeout;
    let mut timed_out = false;
    loop {
        if child.try_wait()?.is_some() {
            break;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            timed_out = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    if timed_out {
        // 超时：不 join 读取线程。被 kill 的直接子进程若还有孙进程握着管道，
        // join 会一直等到孙进程结束（实测 cmd /c ping 要等 19s），那就等于没超时。
        // 线程随进程退出而消失，这里是可接受的丢弃。
        return Ok(None);
    }
    let stdout = stdout_reader.join().unwrap_or_default();
    let _stderr = stderr_reader.join().unwrap_or_default();
    Ok(Some(String::from_utf8_lossy(&stdout).into_owned()))
}

/// 带缓存的取数：`Err` 结果也缓存（但 TTL 更短），失败恢复不必等到下一小时。
pub(crate) fn cached_result<T: Clone>(
    cache: &Mutex<Option<(Instant, Result<T, String>)>>,
    collect: impl FnOnce() -> Result<T, String>,
) -> Result<T, String> {
    if let Ok(guard) = cache.lock()
        && let Some((at, value)) = guard.as_ref()
    {
        let ttl = if value.is_ok() { TTL_OK } else { TTL_FAILED };
        if at.elapsed() < ttl {
            return value.clone();
        }
    }
    let fresh = collect();
    if let Ok(mut guard) = cache.lock() {
        *guard = Some((Instant::now(), fresh.clone()));
    }
    fresh
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 超时必须真的 kill，而不是把调用方挂住。
    #[test]
    fn timeout_kills_the_child() {
        // cmd /c ping 是一个稳定的"长时间运行"命令（-n 20 ≈ 19s）
        let started = Instant::now();
        let output = run_with_timeout(
            "cmd",
            &["/c", "ping", "-n", "20", "127.0.0.1"],
            Duration::from_millis(300),
        )
        .expect("spawn");
        assert!(output.is_none(), "超时应返回 None");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "超时后应当立刻返回，实际 {:?}",
            started.elapsed()
        );
    }

    /// 正常命令要能拿到 stdout。
    #[test]
    fn a_fast_command_returns_stdout() {
        let output = run_with_timeout("cmd", &["/c", "echo hello"], Duration::from_secs(5))
            .expect("spawn")
            .expect("not timed out");
        assert!(output.contains("hello"), "{output}");
    }

    #[test]
    fn cached_result_reuses_success_and_failure_within_ttl() {
        let success_cache = Mutex::new(None);
        let mut success_calls = 0;
        for _ in 0..2 {
            let value = cached_result(&success_cache, || {
                success_calls += 1;
                Ok("stable".to_string())
            });
            assert_eq!(value, Ok("stable".to_string()));
        }
        assert_eq!(success_calls, 1, "成功结果在 TTL 内只能真正执行一次");

        let failure_cache = Mutex::new(None);
        let mut failure_calls = 0;
        for _ in 0..2 {
            let value = cached_result(&failure_cache, || {
                failure_calls += 1;
                Err::<String, _>("permission".to_string())
            });
            assert_eq!(value, Err("permission".to_string()));
        }
        assert_eq!(failure_calls, 1, "失败结果在短 TTL 内也应被缓存");
    }

    #[test]
    fn cached_result_refetches_after_ttl_expiry() {
        let stale_success = Mutex::new(Some((
            Instant::now() - TTL_OK - Duration::from_secs(1),
            Ok::<String, String>("old".to_string()),
        )));
        let mut calls = 0;
        let value = cached_result(&stale_success, || {
            calls += 1;
            Ok("fresh".to_string())
        });
        assert_eq!(value, Ok("fresh".to_string()));
        assert_eq!(calls, 1);

        let stale_failure = Mutex::new(Some((
            Instant::now() - TTL_FAILED - Duration::from_secs(1),
            Err::<String, String>("old-failure".to_string()),
        )));
        let mut calls = 0;
        let value = cached_result(&stale_failure, || {
            calls += 1;
            Err("new-failure".to_string())
        });
        assert_eq!(value, Err("new-failure".to_string()));
        assert_eq!(calls, 1);
    }
}

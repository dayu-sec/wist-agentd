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
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let deadline = Instant::now() + timeout;
    loop {
        if child.try_wait()?.is_some() {
            let output = child.wait_with_output()?;
            return Ok(Some(String::from_utf8_lossy(&output.stdout).into_owned()));
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Ok(None);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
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
}

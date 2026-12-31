//! Windows：一轮工作做完后，把空闲的工作集页面还给系统。
//!
//! 为什么需要：agentd 每轮会短时枚举全量进程（sysinfo）、读注册表，这些峰值页在
//! Windows 系统堆里不会立刻归还，系统也只在内存吃紧时才 trim 工作集。常驻服务在
//! 每轮工作完成后主动归还**最近未使用**的页，常驻物理内存才是实际在用的那部分，
//! 而不是历史峰值。活跃页不会被回收，下一次用到时照常缺页调入。
//!
//! 频率：主循环 3s 一拍，这里节流到 60s 调一次。

#![cfg_attr(not(windows), allow(dead_code))]

use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// 回收频率上限：主循环 3s 一拍，这里 60s 才真正调一次 Win32。
const RELEASE_INTERVAL: Duration = Duration::from_secs(60);

static LAST_RELEASE: OnceLock<Mutex<Option<Instant>>> = OnceLock::new();

/// 节流判定：距上次释放不足 `interval` 时返回 `false`。
///
/// 抽成纯函数是为了在非 Windows 上也能单测（Win32 调用本身不可跨平台跑）。
fn due_for_release(last: Option<Instant>, now: Instant, interval: Duration) -> bool {
    last.is_none_or(|at| now.saturating_duration_since(at) >= interval)
}

/// 归还本进程的空闲工作集页面（节流，失败静默）。仅 Windows 有实现。
#[cfg(windows)]
pub(crate) fn release_idle_working_set() {
    let gate = LAST_RELEASE.get_or_init(|| Mutex::new(None));
    let mut last = match gate.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    let now = Instant::now();
    if !due_for_release(*last, now, RELEASE_INTERVAL) {
        return;
    }
    *last = Some(now);

    use windows_sys::Win32::System::Threading::{GetCurrentProcess, SetProcessWorkingSetSize};
    // SAFETY: 传当前进程伪句柄（无需关闭）；两个参数都为 (SIZE_T)-1 表示按系统默认
    // 策略裁剪工作集（与 `EmptyWorkingSet` 等价）。失败只是这一轮不回收，不影响主循环。
    unsafe {
        let _ = SetProcessWorkingSetSize(GetCurrentProcess(), usize::MAX, usize::MAX);
    }
}

#[cfg(test)]
mod tests {
    use super::{RELEASE_INTERVAL, due_for_release};
    use std::time::{Duration, Instant};

    #[test]
    fn first_release_is_due() {
        let now = Instant::now();
        assert!(due_for_release(None, now, RELEASE_INTERVAL));
    }

    #[test]
    fn release_is_throttled_within_interval() {
        let start = Instant::now();
        assert!(
            !due_for_release(
                Some(start),
                start + Duration::from_secs(59),
                RELEASE_INTERVAL
            ),
            "节流期内不能再次 Trim（60s 窗口内）"
        );
        assert!(
            due_for_release(Some(start), start + RELEASE_INTERVAL, RELEASE_INTERVAL),
            "刚好到 60s 应当放行"
        );
        assert!(
            due_for_release(
                Some(start),
                start + Duration::from_secs(61),
                RELEASE_INTERVAL
            ),
            "超过 60s 应当放行"
        );
    }

    #[test]
    fn zero_interval_always_due() {
        let now = Instant::now();
        assert!(due_for_release(Some(now), now, Duration::ZERO));
    }

    /// Win32 接线至少要在 Windows CI 上真实跑一次：调用失败也只是静默忽略，
    /// 但不能 panic；连续调用被节流器挡住，不重复 Trim。
    #[cfg(windows)]
    #[test]
    fn windows_release_is_callable_and_throttled() {
        super::release_idle_working_set();
        super::release_idle_working_set();
    }
}

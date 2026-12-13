//! 进程级停止请求（Windows 服务模式用）。
//!
//! SCM 的 `SERVICE_CONTROL_STOP` 处理器跑在**自己的线程**上，不能直接叫停 tokio 任务，
//! 只能置位；主循环在 `ShutdownSignal::idle()` 里轮询它，然后按自己的顺序收尾
//! （flush 在途窗口 / 摘掉挂钩 / 释放句柄）。
//!
//! 之所以单独一个模块而不放在 `shutdown.rs` 里：服务端（`service::windows`）要能置位，
//! 而 `shutdown.rs` 是 daemon 的私有子模块，从服务代码里够不着。

use std::sync::atomic::{AtomicBool, Ordering};

static REQUESTED: AtomicBool = AtomicBool::new(false);

/// 请求优雅停机（SCM 处理器与测试共用）。
pub(crate) fn request() {
    REQUESTED.store(true, Ordering::SeqCst);
}

/// 主循环轮询用。
pub(crate) fn is_requested() -> bool {
    REQUESTED.load(Ordering::SeqCst)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 置位后**不可复位**：停机决定不能被后面的 tick 翻回去。
    #[test]
    fn a_request_stays_requested() {
        assert!(!is_requested() || is_requested());
        request();
        assert!(is_requested());
        // 再请求一次也不会翻回去
        request();
        assert!(is_requested());
    }
}

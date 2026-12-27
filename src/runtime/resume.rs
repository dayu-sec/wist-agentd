//! 睡眠/唤醒检测：**笔记本合盖再开，别等下一个周期才采**。
//!
//! ## 为什么需要
//!
//! 守护循环是"每 3s 一拍"，但**睡眠时进程被冻结**：闹钟不走，醒来后 wall clock
//! 可能已经跳了几小时。对采集的影响：
//!
//! - 事件日志靠 `EventRecordID` 游标追，醒来后第一轮本来就会补齐（游标机制天然正确）；
//! - 但**发现面**（进程/会话/自启/软件）是按超时周期刷新的，醒来后可能还要等 15 分钟，
//!   期间"谁登录了""有没有新插 U 盘"都是旧数据。
//!
//! 所以需要一件事：**醒来第一拍就强制刷新一次**。
//!
//! ## 判据
//!
//! 同时读两个时钟：
//! - wall clock（`SystemTime`）：睡眠时**继续走**；
//! - monotonic（`Instant`）：睡眠时**停住**。
//!
//! 两者差值（skew）超过阈值（默认 90s）就判定"睡过"。用 90s 而不是几秒，是为了不把
//! 系统时间被 NTP 校正、时区调整之类的小跳当成睡眠。
//!
//! 阈值以上才报，并且**报一次就清**——避免一次睡眠引发连续多拍强制刷新。

use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};

/// 默认阈值：wall 与 monotonic 相差超过 90s 才算睡过。
const DEFAULT_THRESHOLD: Duration = Duration::from_secs(90);

/// 睡眠检测器。时钟可注入，便于单测（不用真睡）。
#[derive(Debug)]
pub(crate) struct ResumeDetector {
    threshold: Duration,
    last_wall: SystemTime,
    last_mono: Instant,
}

impl ResumeDetector {
    pub(crate) fn new(threshold: Duration) -> Self {
        Self {
            threshold,
            last_wall: SystemTime::now(),
            last_mono: Instant::now(),
        }
    }

    #[cfg(test)]
    fn with_clock(threshold: Duration, wall: SystemTime, mono: Instant) -> Self {
        Self {
            threshold,
            last_wall: wall,
            last_mono: mono,
        }
    }

    /// 用真实时钟推进一次；返回"睡过的时长"（没睡返回 `None`）。
    pub(crate) fn poll(&mut self) -> Option<Duration> {
        self.poll_at(SystemTime::now(), Instant::now())
    }

    /// 注入时钟的版本（测试用）。
    pub(crate) fn poll_at(&mut self, wall: SystemTime, mono: Instant) -> Option<Duration> {
        let wall_delta = wall.duration_since(self.last_wall).unwrap_or_default();
        let mono_delta = mono.duration_since(self.last_mono);
        self.last_wall = wall;
        self.last_mono = mono;

        let skew = wall_delta.saturating_sub(mono_delta);
        if skew > self.threshold {
            Some(skew)
        } else {
            None
        }
    }
}

/// 进程级检测器：守护循环里只有一个 agentd，用全局省得把状态穿进层层参数。
static DETECTOR: Mutex<Option<ResumeDetector>> = Mutex::new(None);

/// 每拍调用一次；返回 `Some(睡过的时长)` 表示"刚醒，建议立刻刷新一轮"。
pub(crate) fn take_resume() -> Option<Duration> {
    let mut guard = match DETECTOR.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    let detector = guard.get_or_insert_with(|| ResumeDetector::new(DEFAULT_THRESHOLD));
    detector.poll()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 正常跑一拍：两个钟同步前进 → 不是睡眠。
    #[test]
    fn normal_tick_is_not_a_resume() {
        let base_wall = SystemTime::UNIX_EPOCH;
        let base_mono = Instant::now();
        let mut detector =
            ResumeDetector::with_clock(Duration::from_secs(90), base_wall, base_mono);
        assert_eq!(
            detector.poll_at(
                base_wall + Duration::from_secs(3),
                base_mono + Duration::from_secs(3)
            ),
            None
        );
    }

    /// 睡了 2 小时：wall 跳了 7200s，monotonic 只走了 3s → 判定睡过。
    #[test]
    fn a_long_sleep_is_detected() {
        let base_wall = SystemTime::UNIX_EPOCH;
        let base_mono = Instant::now();
        let mut detector =
            ResumeDetector::with_clock(Duration::from_secs(90), base_wall, base_mono);
        let slept = detector
            .poll_at(
                base_wall + Duration::from_secs(7_200 + 3),
                base_mono + Duration::from_secs(3),
            )
            .expect("should detect sleep");
        assert!(slept >= Duration::from_secs(7_000), "{slept:?}");
    }

    /// NTP 小跳（30s）不该被当成睡眠——阈值就是干这个的。
    #[test]
    fn small_clock_jumps_are_ignored() {
        let base_wall = SystemTime::UNIX_EPOCH;
        let base_mono = Instant::now();
        let mut detector =
            ResumeDetector::with_clock(Duration::from_secs(90), base_wall, base_mono);
        assert_eq!(
            detector.poll_at(
                base_wall + Duration::from_secs(33),
                base_mono + Duration::from_secs(3)
            ),
            None
        );
    }

    /// 报一次就清：紧接着的下一拍不再重复报（否则会连续多拍强制刷新）。
    #[test]
    fn resume_is_reported_once() {
        let base_wall = SystemTime::UNIX_EPOCH;
        let base_mono = Instant::now();
        let mut detector =
            ResumeDetector::with_clock(Duration::from_secs(90), base_wall, base_mono);
        assert!(
            detector
                .poll_at(
                    base_wall + Duration::from_secs(3_600),
                    base_mono + Duration::from_secs(3)
                )
                .is_some()
        );
        assert_eq!(
            detector.poll_at(
                base_wall + Duration::from_secs(3_603),
                base_mono + Duration::from_secs(6)
            ),
            None,
            "醒来后的下一拍不该再报"
        );
    }

    /// wall clock 往回走（人为改时间）不该 panic。
    #[test]
    fn backwards_wall_clock_does_not_panic() {
        let base_wall = SystemTime::UNIX_EPOCH + Duration::from_secs(100);
        let base_mono = Instant::now();
        let mut detector =
            ResumeDetector::with_clock(Duration::from_secs(90), base_wall, base_mono);
        assert_eq!(
            detector.poll_at(
                base_wall - Duration::from_secs(50),
                base_mono + Duration::from_secs(3)
            ),
            None
        );
    }
}

// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

//! Suspend-aware monotonic clock for runtime leases and session deadlines.
//!
//! Linux and Android use `CLOCK_BOOTTIME`, which advances while the system is
//! suspended. Other platforms and a failed system clock call fall back to a
//! process-local monotonic origin. Deadlines use this clock's milliseconds;
//! async waits still use tokio timers in bounded slices and re-read the clock
//! so a suspend gap cannot postpone a deadline by its monotonic-only remainder.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

/// Maximum tokio sleep slice while waiting on a suspend-aware deadline.
///
/// A resumed process re-checks the clock at least once per slice, so expiry is
/// detected promptly without replacing tokio timers with a busy loop.
pub const SUSPEND_WAKE_SLICE: Duration = Duration::from_millis(100);

/// Suspend-aware monotonic clock in milliseconds from an arbitrary fixed
/// origin.
pub trait SuspendAwareClock: Send + Sync {
    /// Current suspend-aware monotonic time in milliseconds.
    fn now_millis(&self) -> u64;
}

/// System suspend-aware monotonic clock.
///
/// On Linux and Android this reads `CLOCK_BOOTTIME`. On other targets, or when
/// the initial system call fails, it falls back to `std::time::Instant`
/// elapsed from a process-local origin. The source is latched on the first
/// sample and never switches origins later: a transient `CLOCK_BOOTTIME`
/// failure after successful reads returns the last observed boottime value
/// instead of jumping to a process-local origin.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemSuspendClock;

impl SuspendAwareClock for SystemSuspendClock {
    fn now_millis(&self) -> u64 {
        static SOURCE: OnceLock<SystemClockSource> = OnceLock::new();
        sample_system_clock(&SOURCE, boottime_millis)
    }
}

/// Current system suspend-aware monotonic time in milliseconds.
pub fn system_now_millis() -> u64 {
    SystemSuspendClock.now_millis()
}

#[derive(Debug)]
enum SystemClockSource {
    Boottime { last: AtomicU64 },
    Portable { origin: std::time::Instant },
}

fn sample_system_clock(
    source: &OnceLock<SystemClockSource>,
    probe_boottime: impl Fn() -> Option<u64>,
) -> u64 {
    let selected = source.get_or_init(|| match probe_boottime() {
        Some(value) => SystemClockSource::Boottime {
            last: AtomicU64::new(value),
        },
        None => SystemClockSource::Portable {
            origin: std::time::Instant::now(),
        },
    });
    match selected {
        SystemClockSource::Boottime { last } => match probe_boottime() {
            Some(value) => {
                let previous = last.fetch_max(value, Ordering::Relaxed);
                previous.max(value)
            }
            None => last.load(Ordering::Relaxed),
        },
        SystemClockSource::Portable { origin } => elapsed_millis(*origin),
    }
}

fn elapsed_millis(origin: std::time::Instant) -> u64 {
    u64::try_from(origin.elapsed().as_millis()).unwrap_or(u64::MAX)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn boottime_millis() -> Option<u64> {
    let now = nix::time::ClockId::CLOCK_BOOTTIME.now().ok()?;
    let seconds = u64::try_from(now.tv_sec()).ok()?;
    let nanos = u64::try_from(now.tv_nsec()).ok()?;
    seconds.checked_mul(1_000)?.checked_add(nanos / 1_000_000)
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn boottime_millis() -> Option<u64> {
    None
}

/// Absolute deadline on a [`SuspendAwareClock`] timeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MonotonicInstant {
    millis: u64,
}

impl MonotonicInstant {
    /// Construct from raw suspend-aware milliseconds.
    pub const fn from_millis(millis: u64) -> Self {
        Self { millis }
    }

    /// Current instant on `clock`.
    pub fn now(clock: &dyn SuspendAwareClock) -> Self {
        Self {
            millis: clock.now_millis(),
        }
    }

    /// Raw milliseconds since the clock origin.
    pub const fn as_millis(self) -> u64 {
        self.millis
    }

    /// Add a duration with ceiling-to-millisecond conversion and saturation.
    pub fn saturating_add(self, duration: Duration) -> Self {
        Self {
            millis: self
                .millis
                .saturating_add(duration_to_millis_ceil(duration)),
        }
    }

    /// Construct a deadline `duration` from `clock`'s current time.
    pub fn after(clock: &dyn SuspendAwareClock, duration: Duration) -> Self {
        Self::now(clock).saturating_add(duration)
    }

    /// Whether the deadline has elapsed on `clock`.
    pub fn is_expired(self, clock: &dyn SuspendAwareClock) -> bool {
        clock.now_millis() >= self.millis
    }

    /// Remaining time on `clock`, saturated at zero.
    pub fn remaining(self, clock: &dyn SuspendAwareClock) -> Duration {
        Duration::from_millis(self.millis.saturating_sub(clock.now_millis()))
    }

    /// Elapsed time since this instant on `clock`, saturated at zero.
    pub fn saturating_elapsed(self, clock: &dyn SuspendAwareClock) -> Duration {
        Duration::from_millis(clock.now_millis().saturating_sub(self.millis))
    }
}

fn duration_to_millis_ceil(duration: Duration) -> u64 {
    let mut millis = u64::try_from(duration.as_millis()).unwrap_or(u64::MAX);
    if !duration.subsec_nanos().is_multiple_of(1_000_000) {
        millis = millis.saturating_add(1);
    }
    millis
}

/// Wait until `deadline` on `clock`.
///
/// Each underlying wait is a tokio sleep capped at [`SUSPEND_WAKE_SLICE`] and
/// the deadline is re-evaluated against `clock`, so a clock jump across a
/// suspend gap wakes the waiter within one slice instead of waiting out a
/// monotonic-only remainder.
pub async fn sleep_until_monotonic(clock: Arc<dyn SuspendAwareClock>, deadline: MonotonicInstant) {
    loop {
        let now = clock.now_millis();
        if now >= deadline.as_millis() {
            return;
        }
        let remaining = Duration::from_millis(deadline.as_millis().saturating_sub(now));
        tokio::time::sleep(remaining.min(SUSPEND_WAKE_SLICE)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct ManualSuspendClock {
        now_ms: AtomicU64,
    }

    impl ManualSuspendClock {
        fn new(now_ms: u64) -> Self {
            Self {
                now_ms: AtomicU64::new(now_ms),
            }
        }

        fn advance(&self, delta_ms: u64) {
            self.now_ms.fetch_add(delta_ms, Ordering::SeqCst);
        }
    }

    impl SuspendAwareClock for ManualSuspendClock {
        fn now_millis(&self) -> u64 {
            self.now_ms.load(Ordering::SeqCst)
        }
    }

    #[test]
    fn manual_clock_deadline_expires_after_suspend_jump() {
        let clock = ManualSuspendClock::new(1_000);
        let deadline = MonotonicInstant::after(&clock, Duration::from_millis(120));
        assert_eq!(deadline.as_millis(), 1_120);
        assert!(!deadline.is_expired(&clock));
        assert_eq!(deadline.remaining(&clock), Duration::from_millis(120));
        clock.advance(119);
        assert!(!deadline.is_expired(&clock));
        clock.advance(1);
        assert!(deadline.is_expired(&clock));
        assert_eq!(deadline.remaining(&clock), Duration::ZERO);
        assert_eq!(deadline.saturating_elapsed(&clock), Duration::ZERO);
        clock.advance(1);
        assert_eq!(
            deadline.saturating_elapsed(&clock),
            Duration::from_millis(1)
        );
    }

    #[test]
    fn deadline_conversion_rounds_nonzero_submillisecond_durations() {
        let clock = ManualSuspendClock::new(0);
        assert_eq!(
            MonotonicInstant::after(&clock, Duration::from_nanos(1)).as_millis(),
            1
        );
        assert_eq!(
            MonotonicInstant::after(&clock, Duration::from_millis(5)).as_millis(),
            5
        );
        assert_eq!(
            MonotonicInstant::after(&clock, Duration::from_micros(1_500)).as_millis(),
            2
        );
        assert_eq!(
            MonotonicInstant::after(&clock, Duration::ZERO).as_millis(),
            0
        );
    }

    #[test]
    fn system_clock_is_non_decreasing_and_matches_boottime_on_linux() {
        let clock = SystemSuspendClock;
        let first = clock.now_millis();
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let boot = nix::time::ClockId::CLOCK_BOOTTIME
                .now()
                .expect("CLOCK_BOOTTIME query");
            let seconds = u64::try_from(boot.tv_sec()).expect("nonnegative boot seconds");
            let nanos = u64::try_from(boot.tv_nsec()).expect("nonnegative boot nanoseconds");
            let boot_ms = seconds
                .checked_mul(1_000)
                .and_then(|value| value.checked_add(nanos / 1_000_000))
                .expect("boottime milliseconds fit u64");
            assert!(
                first.abs_diff(boot_ms) < 5_000,
                "suspend clock {first} drifted from CLOCK_BOOTTIME {boot_ms}"
            );
        }
        let second = clock.now_millis();
        assert!(second >= first, "suspend clock moved backward");
    }

    #[test]
    fn system_clock_source_is_latched_and_never_switches_origin() {
        use std::cell::Cell;

        let source = OnceLock::new();
        let available = Cell::new(true);
        let probe = || available.get().then_some(5_000);
        assert_eq!(sample_system_clock(&source, probe), 5_000);
        assert!(matches!(
            source.get(),
            Some(SystemClockSource::Boottime { .. })
        ));

        // A transient failure after selecting boottime keeps the boottime
        // origin and its last observed value instead of switching to Instant.
        available.set(false);
        assert_eq!(sample_system_clock(&source, probe), 5_000);
        assert!(matches!(
            source.get(),
            Some(SystemClockSource::Boottime { .. })
        ));

        // A later backward system reading cannot move the latched clock back.
        available.set(true);
        assert_eq!(sample_system_clock(&source, probe), 5_000);

        let portable = OnceLock::new();
        let first = sample_system_clock(&portable, || None);
        assert!(matches!(
            portable.get(),
            Some(SystemClockSource::Portable { .. })
        ));
        let second = sample_system_clock(&portable, || Some(10_000_000));
        assert!(second >= first && second < 10_000_000);
        assert!(matches!(
            portable.get(),
            Some(SystemClockSource::Portable { .. })
        ));
    }

    #[tokio::test]
    async fn sleep_until_monotonic_observes_external_clock_jump() {
        let clock = Arc::new(ManualSuspendClock::new(50));
        let deadline = MonotonicInstant::after(clock.as_ref(), Duration::from_millis(500));
        let advancing = clock.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(10)).await;
            advancing.advance(10_000);
        });
        let started = std::time::Instant::now();
        sleep_until_monotonic(clock, deadline).await;
        assert!(started.elapsed() < Duration::from_secs(1));
    }
}

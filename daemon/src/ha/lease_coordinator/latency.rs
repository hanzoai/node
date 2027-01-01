// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Per-step monotonic timing. Measure only the coordinator's wait, never
//! attribute it to peer CPU or disk without independent evidence. Detached
//! repairs or advisory writes cannot update a later step's measurements.

use std::cell::Cell;
use std::future::Future;
use std::time::Duration;
use tokio::time::Instant;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Wait {
    pub phase: &'static str,
    pub elapsed: Duration,
}

tokio::task_local! {
    static LONGEST: Cell<Option<Wait>>;
}

/// No work queue, timers or allocations. Each elector runs in its own task.
/// Grants and other callers outside this scope have no sample to update.
pub(super) async fn measure<T>(step: impl Future<Output = T>) -> (T, Option<Wait>) {
    LONGEST
        .scope(Cell::new(None), async {
            let result = step.await;
            (result, LONGEST.with(Cell::get))
        })
        .await
}

struct Timer(&'static str, Instant);

impl Drop for Timer {
    fn drop(&mut self) {
        // Also capture the phase interrupted by the existing position timeout.
        let elapsed = self.1.elapsed();
        let _ = LONGEST.try_with(|slot| {
            if slot.get().is_none_or(|prior| elapsed > prior.elapsed) {
                slot.set(Some(Wait {
                    phase: self.0,
                    elapsed,
                }));
            }
        });
    }
}

pub(super) async fn timed<T>(phase: &'static str, op: impl Future<Output = T>) -> T {
    let _timer = Timer(phase, Instant::now());
    op.await
}

/// Wake lag excludes the preceding reconciliation and the requested sleep.
/// A policy notification that interrupts the sleep early has zero lag.
pub(super) fn slow_step(
    began: Instant,
    scheduled: Option<Instant>,
    elapsed: Duration,
    every: Duration,
    longest: Option<Wait>,
) -> Option<String> {
    let lag = scheduled.map_or(Duration::ZERO, |due| began.saturating_duration_since(due));
    if lag.max(elapsed) < every.min(Duration::from_secs(1)) {
        return None;
    }
    let wait = longest.unwrap_or(Wait {
        phase: "none",
        elapsed: Duration::ZERO,
    });
    Some(format!(
        "wake_lag_ms={} step_ms={} interval_ms={} longest_wait={} wait_ms={}",
        lag.as_millis(),
        elapsed.as_millis(),
        every.as_millis(),
        wait.phase,
        wait.elapsed.as_millis(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn scheduler_lag_excludes_requested_sleep_and_early_wake() {
        let every = Duration::from_secs(5);
        let now = Instant::now();
        let due = now + every;
        let quick = Duration::from_millis(3);
        assert!(slow_step(now, None, quick, every, None).is_none());
        assert!(slow_step(now, Some(due), quick, every, None).is_none());
        assert!(slow_step(due, Some(due), quick, every, None).is_none());
        tokio::time::advance(Duration::from_secs(65)).await;
        assert_eq!(
            slow_step(Instant::now(), Some(due), quick, every, None).unwrap(),
            "wake_lag_ms=60000 step_ms=3 interval_ms=5000 longest_wait=none wait_ms=0"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn overlapping_steps_retain_only_their_own_longest_wait() {
        let (a, b) = tokio::join!(
            measure(async {
                timed("state-lock", tokio::time::sleep(Duration::from_millis(5))).await;
                timed("lease-read", tokio::time::sleep(Duration::from_secs(2))).await;
                timed("lease-cas", tokio::time::sleep(Duration::from_millis(7))).await;
            }),
            measure(timed(
                "keepalive-hook",
                tokio::time::sleep(Duration::from_secs(3))
            ))
        );
        assert_eq!(
            a.1.unwrap(),
            Wait {
                phase: "lease-read",
                elapsed: Duration::from_secs(2)
            }
        );
        assert_eq!(
            b.1.unwrap(),
            Wait {
                phase: "keepalive-hook",
                elapsed: Duration::from_secs(3)
            }
        );
        assert!(measure(async {}).await.1.is_none());
    }
}

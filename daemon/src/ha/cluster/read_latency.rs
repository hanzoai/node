// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! One fixed-size sample per linearizable read. No peer, key, payload, or
//! error labels. All timings are wall durations on the local monotonic clock.
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;
use tokio::time::Instant;

pub(super) struct ReadLatency {
    start: Instant,
    threshold: Duration,
    needed: usize,
    last_acks: usize,
    attempts: u32,
    expired_admissions: AtomicU32,
    fanout: Duration,
    overrun: Duration,
    catchup: Duration,
    probe: Duration,
}

impl ReadLatency {
    pub(super) fn new(start: Instant, timeout: Duration, needed: usize) -> Self {
        Self {
            start,
            threshold: timeout.min(Duration::from_secs(1)),
            needed,
            last_acks: 0,
            attempts: 0,
            expired_admissions: AtomicU32::new(0),
            fanout: Duration::ZERO,
            overrun: Duration::ZERO,
            catchup: Duration::ZERO,
            probe: Duration::ZERO,
        }
    }

    // Only timed-out acquisitions count. Dropping a queued minority after a
    // successful quorum is normal and is deliberately not counted.
    pub(super) fn admission_expired(&self) {
        self.expired_admissions.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn round(&mut self, started: Instant, timeout: Duration, acks: usize) {
        let elapsed = started.elapsed();
        self.attempts += 1;
        self.last_acks = acks;
        self.fanout += elapsed;
        self.overrun += elapsed.saturating_sub(timeout);
    }

    pub(super) fn caught_up(&mut self, started: Instant) {
        self.catchup += started.elapsed();
    }

    pub(super) fn probed(&mut self, started: Instant) {
        self.probe += started.elapsed();
    }

    // Called only at barrier exit, after queued admissions have been dropped.
    // Check the limiter before any formatting when many requests are overdue.
    pub(super) fn report(&self, ok: bool) {
        let elapsed = self.start.elapsed();
        if elapsed < self.threshold {
            return;
        }
        if let Some(suppressed) =
            crate::proc::should_log_signature("quasar.read-index", Duration::from_secs(1))
        {
            use std::io::Write;
            let _ = writeln!(
                std::io::stderr(),
                "{} suppressed={suppressed}",
                self.summary(elapsed, ok)
            );
        }
    }

    fn summary(&self, elapsed: Duration, ok: bool) -> String {
        format!(
            "quasar phase=read-index ok={ok} elapsed_ms={} rounds={} last_acks={} needed={} admission_timeouts={} fanout_ms={} fanout_overrun_ms={} catchup_ms={} probe_ms={}",
            elapsed.as_millis(),
            self.attempts,
            self.last_acks,
            self.needed,
            self.expired_admissions.load(Ordering::Relaxed),
            self.fanout.as_millis(),
            self.overrun.as_millis(),
            self.catchup.as_millis(),
            self.probe.as_millis(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn read_index_separates_admission_timeout_runtime_overrun_probe_and_pull() {
        let started = Instant::now();
        let budget = Duration::from_secs(2);
        let mut sample = ReadLatency::new(started, budget, 1);
        tokio::time::advance(Duration::from_secs(60)).await;
        sample.admission_expired();
        sample.round(started, budget, 0);
        assert_eq!(sample.summary(started.elapsed(), false),
            "quasar phase=read-index ok=false elapsed_ms=60000 rounds=1 last_acks=0 needed=1 admission_timeouts=1 fanout_ms=60000 fanout_overrun_ms=58000 catchup_ms=0 probe_ms=0");

        let mut sample = ReadLatency::new(Instant::now(), budget, 1);
        let round = Instant::now();
        tokio::time::advance(Duration::from_millis(100)).await;
        sample.round(round, budget, 0);
        let probe = Instant::now();
        tokio::time::advance(Duration::from_secs(2)).await;
        sample.probed(probe);
        let round = Instant::now();
        tokio::time::advance(Duration::from_millis(15)).await;
        sample.round(round, budget, 1);
        let pull = Instant::now();
        tokio::time::advance(Duration::from_secs(3)).await;
        sample.caught_up(pull);
        assert_eq!(sample.summary(sample.start.elapsed(), true),
            "quasar phase=read-index ok=true elapsed_ms=5115 rounds=2 last_acks=1 needed=1 admission_timeouts=0 fanout_ms=115 fanout_overrun_ms=0 catchup_ms=3000 probe_ms=2000");
    }
}

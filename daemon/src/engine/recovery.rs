//! What hanzod owes an engine that stopped serving without being asked to, and how soon.

use std::time::{Duration, Instant};

/// An engine that served this long before failing starts a new count.
const STEADY: Duration = Duration::from_secs(600);
const FIRST_DELAY: Duration = Duration::from_secs(10);
const MAX_DELAY: Duration = Duration::from_secs(300);

#[derive(Default)]
pub(super) struct Recovery {
    failures: u32,
    due: Option<Instant>,
    serving_since: Option<Instant>,
    /// The model to bring back, as it was asked for.
    owed: Option<Option<String>>,
}

impl Recovery {
    /// A serving engine exited or stopped answering.
    pub(super) fn fell(&mut self, now: Instant, model: Option<String>) {
        if self.serving_since.is_some_and(|t| now.duration_since(t) >= STEADY) {
            self.failures = 0;
        }
        self.serving_since = None;
        self.owed = Some(model);
        self.failed(now);
    }

    /// One more failure in a row: the first is retried at once, then 10 s doubling to 5 min.
    pub(super) fn failed(&mut self, now: Instant) {
        self.failures = self.failures.saturating_add(1);
        let delay = match self.failures {
            1 => Duration::ZERO,
            n => FIRST_DELAY
                .saturating_mul(1 << (n - 2).min(16))
                .min(MAX_DELAY),
        };
        self.due = Some(now + delay);
    }

    /// What held the next start back is gone: it may be tried now.
    pub(super) fn at_once(&mut self) {
        self.due = None;
    }

    /// An engine serves again.
    pub(super) fn ready(&mut self, now: Instant) {
        self.serving_since = Some(now);
        self.owed = None;
        self.due = None;
    }

    /// How long until the next start may be tried; `None` when it may be now.
    pub(super) fn wait(&self, now: Instant) -> Option<Duration> {
        self.due
            .and_then(|due| due.checked_duration_since(now))
            .filter(|left| !left.is_zero())
    }

    pub(super) fn owed(&self) -> Option<Option<String>> {
        self.owed.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_failure_retries_at_once_and_later_ones_back_off_to_a_cap() {
        let now = Instant::now();
        let mut r = Recovery::default();
        r.fell(now, Some("m".into()));
        assert_eq!(r.wait(now), None);
        assert_eq!(r.owed(), Some(Some("m".into())));

        for seconds in [10, 20, 40, 80, 160, 300, 300] {
            r.failed(now);
            assert_eq!(r.wait(now), Some(Duration::from_secs(seconds)));
        }
        assert_eq!(r.wait(now + MAX_DELAY), None);
    }

    #[test]
    fn a_short_life_keeps_the_count_and_a_steady_one_clears_it() {
        let now = Instant::now();
        let mut r = Recovery::default();
        r.fell(now, None);
        r.ready(now);
        assert_eq!((r.owed(), r.wait(now)), (None, None));

        let soon = now + Duration::from_secs(5);
        r.fell(soon, None);
        assert_eq!(r.wait(soon), Some(FIRST_DELAY));

        r.ready(soon);
        let later = soon + STEADY;
        r.fell(later, None);
        assert_eq!(r.wait(later), None);
    }
}

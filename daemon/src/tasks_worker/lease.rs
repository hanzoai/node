// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! A claimed job's lease as this worker may rely on it. The control plane gives a job to
//! somebody else once a lease runs out there, and it may be unreachable when it does, so the
//! worker times the lease itself: it counts only heartbeats that were accepted, from the
//! moment each was sent, and stops one heartbeat interval before the lease can end. That
//! interval is what stopping the command takes (`SIGTERM`, grace, `SIGKILL`) with room to
//! spare.

use super::config::parse_rfc3339_utc_secs;
use super::delivery::ClaimedActivity;
use super::{rfc3339_now, CLAIM_LEASE_SECS, HEARTBEAT_LEASE_SECS, JOB_HEARTBEAT_SECS};
use serde_json::Value;
use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio::time::{sleep_until, timeout_at, Instant};

/// What one heartbeat came to.
pub(super) enum Beat {
    /// Accepted, with how long the lease now runs when the answer says.
    Accepted(Option<Duration>),
    Paused,
    Terminal,
    /// The control plane says this worker does not hold the job.
    Refused(String),
    /// Nothing was learned: try again at the next tick.
    Failed(String),
}

/// Why heartbeating ended, and with it the job.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Stop {
    Paused,
    Canceled,
    Lost(String),
}

struct State {
    accepted: Instant,
    /// The wall-clock time of `accepted`, for the report.
    accepted_at: String,
    granted: Duration,
}

/// Shared by the task that keeps the lease and the one that runs the job.
#[derive(Clone)]
pub(super) struct Lease(Arc<Mutex<State>>);

impl Lease {
    pub(super) fn new(granted: Duration) -> Self {
        Self(Arc::new(Mutex::new(State {
            accepted: Instant::now(),
            accepted_at: rfc3339_now(),
            granted,
        })))
    }

    /// The claim is the first accepted heartbeat.
    pub(super) fn claimed(act: &ClaimedActivity) -> Self {
        Self::new(
            granted(&act.lease_expiry, &act.last_heartbeat)
                .unwrap_or(Duration::from_secs(CLAIM_LEASE_SECS)),
        )
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Four beats to a lease, and never slower than `JOB_HEARTBEAT_SECS`.
    fn interval(&self) -> Duration {
        (self.state().granted / 4).min(Duration::from_secs(JOB_HEARTBEAT_SECS))
    }

    /// From here on the lease may be somebody else's.
    fn deadline(&self) -> Instant {
        let margin = self.interval();
        let state = self.state();
        state.accepted + (state.granted - margin)
    }

    pub(super) fn expired(&self) -> bool {
        Instant::now() >= self.deadline()
    }

    fn accept(&self, sent: Instant, granted: Option<Duration>) {
        let mut state = self.state();
        state.accepted = sent;
        state.accepted_at = rfc3339_now();
        state.granted = granted.unwrap_or(state.granted);
    }

    /// A heartbeat went unanswered: the control plane may have taken it, and so cut a
    /// longer lease down to what a heartbeat grants.
    fn doubt(&self) {
        let mut state = self.state();
        state.granted = state.granted.min(Duration::from_secs(HEARTBEAT_LEASE_SECS));
    }

    /// The cause a job is failed with once its lease is gone.
    pub(super) fn lost(&self, why: &str) -> String {
        let state = self.state();
        format!(
            "lease lost: {why}; last heartbeat accepted at {} ({}s before the job was stopped)",
            state.accepted_at,
            state.accepted.elapsed().as_secs()
        )
    }
}

/// Heartbeats until the job has to stop. A beat that hangs does not hold up the deadline.
pub(super) async fn keep<F, Fut>(lease: Lease, mut beat: F) -> Stop
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Beat>,
{
    const SILENT: &str = "no heartbeat was accepted in time";
    let mut tried = Instant::now();
    loop {
        let deadline = lease.deadline();
        sleep_until((tried + lease.interval()).min(deadline)).await;
        if lease.expired() {
            return Stop::Lost(lease.lost(SILENT));
        }
        tried = Instant::now();
        match timeout_at(lease.deadline(), beat()).await {
            Ok(Beat::Accepted(granted)) => lease.accept(tried, granted),
            Ok(Beat::Paused) => return Stop::Paused,
            Ok(Beat::Terminal) => return Stop::Canceled,
            Ok(Beat::Refused(answer)) => {
                return Stop::Lost(lease.lost(&format!("heartbeat refused ({answer})")))
            }
            Ok(Beat::Failed(error)) => {
                eprintln!("hanzod tasks_worker: heartbeat failed: {error}");
                lease.doubt();
            }
            Err(_) => return Stop::Lost(lease.lost(SILENT)),
        }
    }
}

/// What the job may report. A job told to stop has no result, whatever its command did:
/// one that exits 0 during the grace has not succeeded. A paused job reports nothing.
pub(super) fn verdict(stop: Option<&Stop>, run: Result<Value, String>) -> Result<Value, String> {
    match stop {
        None => run,
        Some(Stop::Paused) => Err("paused".to_string()),
        Some(Stop::Canceled) => Err("canceled".to_string()),
        Some(Stop::Lost(cause)) => Err(cause.clone()),
    }
}

/// The length of a lease from the two times the engine stamps on an activity.
fn granted(expiry: &str, heartbeat: &str) -> Option<Duration> {
    let secs = parse_rfc3339_utc_secs(expiry)?.checked_sub(parse_rfc3339_utc_secs(heartbeat)?)?;
    (secs > 0).then(|| Duration::from_secs(secs))
}

/// Reads the answer to a heartbeat (`http_json_post`'s result). An accepted one is the
/// activity. A refusal is 403, 404 or 409 carrying the control plane's own envelope,
/// `{"error": .., "code": <status>}`; a proxy's page under the same status is not one.
pub(super) fn judge(answer: Result<Value, String>) -> Beat {
    let error = match answer {
        Ok(activity) if activity.is_object() => {
            let field = |k: &str| activity.get(k).and_then(Value::as_str).unwrap_or("");
            return Beat::Accepted(granted(field("leaseExpiry"), field("lastHeartbeatTime")));
        }
        Ok(_) => return Beat::Failed("the answer is not an activity".to_string()),
        Err(error) => error,
    };
    if error.contains("activity conflict: paused") || error.contains("activity paused") {
        Beat::Paused
    } else if error.contains("activity terminal") {
        Beat::Terminal
    } else if refusal(&error) {
        Beat::Refused(error)
    } else {
        Beat::Failed(error)
    }
}

fn refusal(error: &str) -> bool {
    let status = error
        .strip_prefix("HTTP ")
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|code| code.parse::<u64>().ok());
    let Some(status @ (403 | 404 | 409)) = status else {
        return false;
    };
    error
        .find('{')
        .and_then(|at| serde_json::from_str::<Value>(&error[at..]).ok())
        .is_some_and(|body| body.get("code").and_then(Value::as_u64) == Some(status))
}

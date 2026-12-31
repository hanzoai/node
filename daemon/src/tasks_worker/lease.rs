// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! A claimed job's lease as this worker may rely on it. The control plane gives a job to
//! somebody else once a lease runs out there, and it may be unreachable when it does, so the
//! worker times the lease itself: it counts only heartbeats that were accepted, from the
//! moment each was sent, and stops one heartbeat interval before the lease can end. That
//! interval is what stopping the command takes (`SIGTERM`, grace, `SIGKILL`) with room to
//! spare. The wall clock is read beside the monotonic one, which stands still while a
//! machine sleeps.

use super::config::parse_rfc3339_utc_secs;
use super::delivery::ClaimedActivity;
use super::{rfc3339_now, CLAIM_LEASE_SECS, HEARTBEAT_LEASE_SECS, JOB_HEARTBEAT_SECS};
use serde_json::Value;
use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime};
use tokio::task::JoinHandle;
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
    /// The same moment on the wall clock.
    accepted_wall: SystemTime,
    /// And as the report writes it.
    accepted_at: String,
    granted: Duration,
    /// What an accepted heartbeat grants this job.
    beat: Duration,
}

/// Shared by the task that keeps the lease and the one that runs the job.
#[derive(Clone)]
pub(super) struct Lease(Arc<Mutex<State>>);

impl Lease {
    /// A lease of `granted`, asked for at `sent`.
    pub(super) fn new(sent: (Instant, SystemTime), granted: Duration, beat: Duration) -> Self {
        Self(Arc::new(Mutex::new(State {
            accepted: sent.0,
            accepted_wall: sent.1,
            accepted_at: rfc3339_now(),
            granted,
            beat,
        })))
    }

    /// The claim is the first accepted heartbeat, timed from before it was sent: the
    /// control plane granted it no earlier than that.
    pub(super) fn claimed(act: &ClaimedActivity, sent: (Instant, SystemTime)) -> Self {
        let own = parse_duration(&act.heartbeat_timeout);
        Self::new(
            sent,
            granted(&act.lease_expiry, &act.last_heartbeat)
                .or(own)
                .unwrap_or(Duration::from_secs(CLAIM_LEASE_SECS)),
            own.unwrap_or(Duration::from_secs(HEARTBEAT_LEASE_SECS)),
        )
    }

    /// The lease of a job an earlier hanzod held. How much of it is left is not known, so it is
    /// taken for one beat old, and beaten at once.
    pub(super) fn resumed(act: &ClaimedActivity) -> Self {
        let beat = parse_duration(&act.heartbeat_timeout)
            .unwrap_or(Duration::from_secs(HEARTBEAT_LEASE_SECS));
        let old = (beat / 4).min(Duration::from_secs(JOB_HEARTBEAT_SECS));
        let (now, wall) = (Instant::now(), SystemTime::now());
        let sent = (
            now.checked_sub(old).unwrap_or(now),
            wall.checked_sub(old).unwrap_or(wall),
        );
        Self::new(sent, beat, beat)
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Four beats to a lease, and never slower than `JOB_HEARTBEAT_SECS`.
    fn interval(&self) -> Duration {
        (self.state().granted / 4).min(Duration::from_secs(JOB_HEARTBEAT_SECS))
    }

    /// How long after an accepted heartbeat the job may still run.
    fn limit(&self) -> Duration {
        let margin = self.interval();
        self.state().granted - margin
    }

    /// From here on the lease may be somebody else's.
    fn deadline(&self) -> Instant {
        let limit = self.limit();
        self.state().accepted + limit
    }

    /// Since the last accepted heartbeat, by whichever clock has seen more time.
    fn age(&self) -> Duration {
        let state = self.state();
        let wall = state.accepted_wall.elapsed().unwrap_or_default();
        state.accepted.elapsed().max(wall)
    }

    pub(super) fn expired(&self) -> bool {
        self.age() >= self.limit()
    }

    fn accept(&self, sent: (Instant, SystemTime), granted: Option<Duration>) {
        let mut state = self.state();
        state.accepted = sent.0;
        state.accepted_wall = sent.1;
        state.accepted_at = rfc3339_now();
        state.granted = granted.unwrap_or(state.granted);
    }

    /// A heartbeat went unanswered: the control plane may have taken it, and so cut a
    /// longer lease down to what a heartbeat grants.
    fn doubt(&self) {
        let mut state = self.state();
        state.granted = state.granted.min(state.beat);
    }

    /// The cause a job is failed with once its lease is gone.
    pub(super) fn lost(&self, why: &str) -> String {
        let age = self.age().as_secs();
        format!(
            "lease lost: {why}; last heartbeat accepted at {} ({age}s before the job was stopped)",
            self.state().accepted_at,
        )
    }
}

/// The task that keeps one job's lease, ended when this is dropped, however the job ends.
pub(super) struct Keeper {
    lease: Lease,
    task: JoinHandle<Stop>,
}

impl Keeper {
    pub(super) fn start<F, Fut>(lease: Lease, beat: F) -> Self
    where
        F: FnMut() -> Fut + Send + 'static,
        Fut: Future<Output = Beat> + Send + 'static,
    {
        let task = tokio::spawn(keep(lease.clone(), beat));
        Self { lease, task }
    }

    pub(super) fn lease(&self) -> &Lease {
        &self.lease
    }

    /// Why the job has to stop; to be awaited once.
    pub(super) async fn stopped(&mut self) -> Stop {
        (&mut self.task).await.unwrap_or_else(|e| {
            Stop::Lost(self.lease.lost(&format!("the heartbeat task failed: {e}")))
        })
    }

    pub(super) fn has_stopped(&self) -> bool {
        self.task.is_finished()
    }
}

impl Drop for Keeper {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Heartbeats until the job has to stop. A beat that hangs does not hold up the deadline.
pub(super) async fn keep<F, Fut>(lease: Lease, mut beat: F) -> Stop
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Beat>,
{
    const SILENT: &str = "no heartbeat was accepted in time";
    let mut tried = lease.state().accepted;
    loop {
        let deadline = lease.deadline();
        sleep_until((tried + lease.interval()).min(deadline)).await;
        if lease.expired() {
            return Stop::Lost(lease.lost(SILENT));
        }
        tried = Instant::now();
        let sent = (tried, SystemTime::now());
        match timeout_at(lease.deadline(), beat()).await {
            Ok(Beat::Accepted(granted)) => lease.accept(sent, granted),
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

/// A duration as the engine reads one (`45s`, `20m`, `1h30m`, `1.5h`).
pub(crate) fn parse_duration(text: &str) -> Option<Duration> {
    let mut rest = text.trim();
    let mut secs = 0.0;
    while !rest.is_empty() {
        let digits = rest.find(|c: char| !c.is_ascii_digit() && c != '.')?;
        let value: f64 = rest[..digits].parse().ok()?;
        rest = &rest[digits..];
        let unit = rest
            .find(|c: char| c.is_ascii_digit() || c == '.')
            .unwrap_or(rest.len());
        secs += value
            * match &rest[..unit] {
                "h" => 3600.0,
                "m" => 60.0,
                "s" => 1.0,
                "ms" => 0.001,
                _ => return None,
            };
        rest = &rest[unit..];
    }
    Duration::try_from_secs_f64(secs)
        .ok()
        .filter(|d| !d.is_zero())
}

/// The length of a lease from the two times the engine stamps on an activity.
fn granted(expiry: &str, heartbeat: &str) -> Option<Duration> {
    let secs = parse_rfc3339_utc_secs(expiry)?.checked_sub(parse_rfc3339_utc_secs(heartbeat)?)?;
    (secs > 0).then(|| Duration::from_secs(secs))
}

/// Reads the answer to a heartbeat (`http_json_post`'s result). An accepted one is the
/// activity. A refusal is 403, 404 or 409 carrying the control plane's own envelope,
/// `{"error": .., "code": <status>}`; a proxy's page under the same status is not one.
/// The gate answers a paused job like a lost lease, so a paused job is stopped: the safe reading.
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
    // Transient identity/token rejections (e.g. HTTP 403 {"error":"identity required","code":403}
    // during Cloud/IAM pod rollouts) are auth failures to retry within the lease window, not
    // authoritative lease revocations.
    if crate::me::is_http_401(error) {
        return false;
    }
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

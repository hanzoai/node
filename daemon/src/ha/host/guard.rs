// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Drain and restart, in that order, one server at a time.

use super::check::{evaluate, safe, Condition, Opts, Stage, State};
use super::snapshot::{Cluster, Snapshot};
use super::{pending, DrainOrder, RestartLock, DRAIN_PREFIX, RESTART_KEY};
use crate::ha::lease_coordinator::system_time_to_rfc3339;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::time::{Duration, SystemTime};

const POLL: Duration = Duration::from_secs(2);
/// How long a check waits for heartbeats and replicas to show themselves.
const WINDOW: Duration = Duration::from_secs(45);

#[derive(Debug, Clone)]
pub struct Options {
    pub accept: BTreeSet<String>,
    pub min_age: Duration,
    /// Bound on the hand-off of the writer leases.
    pub drain: Duration,
    /// Bound on this server coming back after the restart.
    pub rejoin: Duration,
    /// Who is asking.
    pub by: String,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            accept: BTreeSet::new(),
            min_age: Duration::from_secs(15 * 60),
            drain: Duration::from_secs(180),
            rejoin: Duration::from_secs(15 * 60),
            by: String::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    pub why: String,
    pub checks: Vec<Condition>,
}

impl Refused {
    fn new(why: impl Into<String>) -> Self {
        Refused { why: why.into(), checks: Vec::new() }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Moved {
    pub service: String,
    pub from: String,
    pub to: String,
    pub epoch: u64,
}

/// Reads until the check passes, cannot pass, or the window closes.
pub async fn assess<C: Cluster>(
    c: &C,
    accept: &BTreeSet<String>,
    min_age: Duration,
    stage: Stage,
) -> (Option<Snapshot>, Vec<Condition>) {
    let unreadable =
        |e: String| (None, vec![Condition { name: "state".into(), state: State::Fail, settles: false, detail: e }]);
    let first = match Snapshot::take(c).await {
        Ok(s) => s,
        Err(e) => return unreadable(e),
    };
    let until = c.now() + WINDOW;
    loop {
        c.sleep(POLL).await;
        let next = match Snapshot::take(c).await {
            Ok(s) => s,
            Err(e) => return unreadable(e),
        };
        let opts = Opts { now: c.now(), min_age, accept: accept.clone(), stage };
        let checks = evaluate(&first, &next, &opts);
        // Returned only once nothing more would settle, so no line fails for want of time.
        let waiting = checks.iter().any(|x| x.state == State::Fail && x.settles);
        if !waiting || c.now() >= until {
            return (Some(next), checks);
        }
    }
}

fn lines(checks: &[Condition]) -> Vec<String> {
    checks.iter().map(Condition::to_string).collect()
}

async fn require<C: Cluster>(
    c: &C,
    o: &Options,
    stage: Stage,
    why: &str,
) -> Result<(Snapshot, Vec<Condition>), Refused> {
    match assess(c, &o.accept, o.min_age, stage).await {
        (Some(s), checks) if safe(&checks) => Ok((s, checks)),
        (_, checks) => Err(Refused { why: why.into(), checks }),
    }
}

async fn put<C: Cluster>(c: &C, key: &str, value: Value) -> Result<(), Refused> {
    let rev = c.read(key).await.map_err(Refused::new)?.map(|(r, _)| r);
    match c.write(key, &value, rev).await {
        Ok(true) => Ok(()),
        Ok(false) => Err(Refused::new(format!("{key} changed while it was being written"))),
        Err(e) => Err(Refused::new(format!("cannot write {key}: {e}"))),
    }
}

/// Takes, or renews, the one right to restart. A compare-and-swap: of two
/// servers asking at once, one is refused.
pub async fn lock<C: Cluster>(c: &C, node: &str, o: &Options, why: &str, checks: &[Condition]) -> Result<(), Refused> {
    let cur = c.read(RESTART_KEY).await.map_err(Refused::new)?;
    let rev = match cur {
        None => None,
        Some((rev, v)) => {
            let l: RestartLock = serde_json::from_value(v)
                .map_err(|e| Refused::new(format!("the restart record cannot be read: {e}")))?;
            if l.holder != node && pending(&l.until, c.now()) {
                return Err(Refused::new(format!("{} holds the restart right ({}) until {}", l.holder, l.by, l.until)));
            }
            Some(rev)
        }
    };
    let l = RestartLock {
        holder: node.into(),
        by: o.by.clone(),
        why: why.into(),
        checks: lines(checks),
        until: system_time_to_rfc3339(c.now() + o.drain + o.rejoin),
    };
    match c.write(RESTART_KEY, &json!(l), rev).await {
        Ok(true) => Ok(()),
        Ok(false) => Err(Refused::new("another server took the restart right first")),
        Err(e) => Err(Refused::new(format!("cannot take the restart right: {e}"))),
    }
}

/// Gives the right back. Best effort: it also lapses by itself.
async fn release<C: Cluster>(c: &C, node: &str) {
    let Ok(Some((rev, v))) = c.read(RESTART_KEY).await else { return };
    let Ok(mut l) = serde_json::from_value::<RestartLock>(v) else { return };
    if l.holder == node {
        l.until = system_time_to_rfc3339(SystemTime::UNIX_EPOCH);
        let _ = c.write(RESTART_KEY, &json!(l), Some(rev)).await;
    }
}

/// The coordinated leases this server holds.
fn held(s: &Snapshot) -> Vec<String> {
    let now_held = |svc: &String| s.leases.get(svc).is_some_and(|l| l.node == s.health.node_id);
    s.declared().into_keys().filter(|svc| now_held(svc)).collect()
}

/// The new holder of `svc`, once it holds a live lease and, where a hook
/// reports, its engine is a ready primary at that epoch.
fn taken_over(s: &Snapshot, svc: &str, from: &str, now: SystemTime) -> Option<Moved> {
    let l = s.leases.get(svc).filter(|l| l.node != from && !l.is_expired(now))?;
    if s.declared().get(svc)?.hooked {
        let p = s.positions.get(&(svc.to_string(), l.node.clone()))?;
        if p.role != "primary" || !p.ready || p.fenced_epoch != l.epoch {
            return None;
        }
    }
    Some(Moved { service: svc.into(), from: from.into(), to: l.node.clone(), epoch: l.epoch })
}

/// Hands this server's writer leases to peers and waits until they stand.
/// Holding none, it writes nothing. A hand-over that does not finish in time
/// ends in an error with nothing further written: the order lapses at the same
/// instant and the election is normal again.
pub async fn drain<C: Cluster>(c: &C, o: &Options) -> Result<Vec<Moved>, Refused> {
    let (s, checks) = require(c, o, Stage::BeforeDrain, "not safe to drain; nothing changed").await?;
    let node = s.health.node_id.clone();
    let services = held(&s);
    let mut moved = Vec::new();
    if !services.is_empty() {
        lock(c, &node, o, "drain", &checks).await?;
        let deadline = c.now() + o.drain;
        let order = DrainOrder { services: services.clone(), until: system_time_to_rfc3339(deadline) };
        c.journal(&format!("drain: {node} hands over {} ({})", services.join(", "), o.by));
        put(c, &format!("{DRAIN_PREFIX}{node}"), json!(order)).await?;
        loop {
            c.sleep(POLL).await;
            let now = c.now();
            // A read that fails while the writer changes is read again.
            if let Ok(s) = Snapshot::take(c).await {
                moved = services.iter().filter_map(|svc| taken_over(&s, svc, &node, now)).collect();
            }
            if moved.len() == services.len() {
                break;
            }
            if now >= deadline {
                let left: Vec<&str> = services
                    .iter()
                    .filter(|svc| !moved.iter().any(|m| m.service == **svc))
                    .map(String::as_str)
                    .collect();
                return Err(Refused::new(format!(
                    "the hand-over of {} did not complete in {}s; the order has lapsed, nothing else was changed",
                    left.join(", "),
                    o.drain.as_secs()
                )));
            }
        }
        for m in &moved {
            c.journal(&format!("drain: {} moved from {} to {} at epoch {}", m.service, m.from, m.to, m.epoch));
        }
    }
    require(c, o, Stage::Now, "drained, but the server is still not safe to restart").await?;
    Ok(moved)
}

/// Check, drain, check again, restart, and wait for this server to be back.
pub async fn restart<C: Cluster>(c: &C, o: &Options) -> Result<Vec<Condition>, Refused> {
    let refused = |r: Refused| {
        c.journal(&format!("restart refused for {}: {}; {}", o.by, r.why, lines(&r.checks).join("; ")));
        r
    };
    let (s, checks) =
        require(c, o, Stage::BeforeDrain, "not safe to restart; nothing changed").await.map_err(refused)?;
    let node = s.health.node_id.clone();
    lock(c, &node, o, "restart", &checks).await.map_err(refused)?;
    let after = async {
        drain(c, o).await?;
        require(c, o, Stage::Now, "the second check failed; the service was not restarted").await
    };
    let (_, checks) = match after.await {
        Ok(x) => x,
        Err(r) => {
            release(c, &node).await;
            return Err(refused(r));
        }
    };
    lock(c, &node, o, "restart", &checks).await.map_err(refused)?;
    let marker = c.service_marker().map_err(Refused::new)?;
    let since = c.now();
    c.journal(&format!(
        "restart of {node} by {} (accept={:?} min-age={}s): {}",
        o.by,
        o.accept,
        o.min_age.as_secs(),
        lines(&checks).join("; ")
    ));
    c.restart_service().await.map_err(Refused::new)?;

    let deadline = since + o.rejoin;
    let mut last = Vec::new();
    while c.now() < deadline {
        c.sleep(POLL).await;
        if c.service_marker().map_err(Refused::new)? == marker {
            continue;
        }
        let (_, checks) = assess(c, &o.accept, o.min_age, Stage::Rejoin(since)).await;
        if safe(&checks) {
            release(c, &node).await;
            c.journal(&format!("restart of {node} complete: it has rejoined"));
            return Ok(checks);
        }
        last = checks;
    }
    let why = format!("restarted, but {node} has not rejoined in {}s; the restart right is kept", o.rejoin.as_secs());
    Err(refused(Refused { why, checks: last }))
}

/// Restart with no check, for a platform that is already down.
pub async fn force<C: Cluster>(c: &C, o: &Options, reason: &str) -> Result<(), Refused> {
    if reason.trim().is_empty() {
        return Err(Refused::new("--force needs a reason"));
    }
    let (_, checks) = assess(c, &o.accept, o.min_age, Stage::Now).await;
    c.journal(&format!("FORCED restart by {}: {reason}; {}", o.by, lines(&checks).join("; ")));
    // The record the next daemon ledgers; the platform being down, it may not be writable.
    if let Ok(h) = c.health().await {
        let why = format!("forced: {reason}");
        if let Err(e) = lock(c, &h.node_id, o, &why, &checks).await {
            c.journal(&format!("forced restart not recorded in the quorum: {}", e.why));
        }
    }
    c.restart_service().await.map_err(Refused::new)
}

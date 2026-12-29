// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Is restarting this server safe now? A pure judgement of two readings taken
//! apart in time: what only the second shows (a heartbeat, a replica that
//! received what the primary had at the first) is proof, and what a reading does
//! not hold is a failure.

use super::pending;
use super::snapshot::Snapshot;
use crate::ha::lease_coordinator::{parse_rfc3339_utc, HaWriterLease};
use std::collections::BTreeSet;
use std::fmt;
use std::time::{Duration, SystemTime};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Ok,
    /// Passes, but something about it was not or could not be verified.
    Note,
    Fail,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Condition {
    pub name: String,
    pub state: State,
    /// A failure that waiting may clear.
    pub settles: bool,
    pub detail: String,
}

impl fmt::Display for Condition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = match self.state {
            State::Ok => "ok  ",
            State::Note => "note",
            State::Fail => "FAIL",
        };
        write!(f, "{state} {}: {}", self.name, self.detail)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    /// The server as it stands: it must hold no writer lease.
    Now,
    /// Before a drain: a lease it holds must be one that can be handed over.
    BeforeDrain,
    /// After the restart, which began at this instant.
    Rejoin(SystemTime),
}

#[derive(Debug, Clone)]
pub struct Opts {
    pub now: SystemTime,
    /// How long ago another server's daemon must have started.
    pub min_age: Duration,
    /// Services whose loss on this server the operator accepts by name.
    pub accept: BTreeSet<String>,
    pub stage: Stage,
}

pub fn safe(all: &[Condition]) -> bool {
    all.iter().all(|c| c.state != State::Fail)
}

struct Out(Vec<Condition>);

impl Out {
    fn push(&mut self, name: impl Into<String>, state: State, settles: bool, detail: impl Into<String>) {
        self.0.push(Condition { name: name.into(), state, settles, detail: detail.into() });
    }
    fn ok(&mut self, name: impl Into<String>, detail: impl Into<String>) {
        self.push(name, State::Ok, false, detail);
    }
    fn note(&mut self, name: impl Into<String>, detail: impl Into<String>) {
        self.push(name, State::Note, false, detail);
    }
    fn fail(&mut self, name: impl Into<String>, detail: impl Into<String>) {
        self.push(name, State::Fail, false, detail);
    }
    fn wait(&mut self, name: impl Into<String>, detail: impl Into<String>) {
        self.push(name, State::Fail, true, detail);
    }
}

fn live(l: Option<&HaWriterLease>, now: SystemTime) -> Option<&HaWriterLease> {
    l.filter(|l| !l.is_expired(now))
}

/// (a): the lease service stands without this server.
fn quorum(b: &Snapshot, out: &mut Out) {
    let h = &b.health;
    let me = &h.node_id;
    let others: Vec<&String> = h.members.iter().filter(|m| *m != me).collect();
    let dead: Vec<&str> = others.iter().filter(|m| !h.alive_peers.contains(m)).map(|m| m.as_str()).collect();
    if !h.has_quorum {
        out.wait("quorum", "the lease service has no quorum");
    } else if me.is_empty() || !h.members.contains(me) || h.members.len() < 3 {
        out.fail("quorum", format!("need at least 3 members including this server, have {:?}", h.members));
    } else if !dead.is_empty() {
        out.wait("quorum", format!("not alive: {}", dead.join(", ")));
    } else if others.len() < h.quorum.max(1) {
        out.fail("quorum", format!("{} other servers cannot make a quorum of {}", others.len(), h.quorum));
    } else {
        out.ok("quorum", format!("{} others alive, quorum {}", others.len(), h.quorum));
    }
}

/// (d): every daemon answers, and no other server has just restarted.
fn peers(a: &Snapshot, b: &Snapshot, o: &Opts, out: &mut Out) {
    let me = &b.health.node_id;
    for n in &b.health.members {
        let name = format!("peer:{n}");
        let (Some(first), Some(last)) = (a.hosts.get(n), b.hosts.get(n)) else {
            out.wait(name, "publishes no host record (daemon down, restarting, or without the guard)");
            continue;
        };
        if last.updated_at == first.updated_at {
            out.wait(name, format!("no heartbeat since {}", last.updated_at));
            continue;
        }
        let Some(started) = parse_rfc3339_utc(&last.started_at) else {
            out.fail(name, format!("start time {:?} cannot be read", last.started_at));
            continue;
        };
        let age = o.now.duration_since(started).unwrap_or_default();
        match o.stage {
            Stage::Rejoin(since) if n == me && started <= since => {
                out.wait(name, "still the process from before the restart")
            }
            Stage::Now | Stage::BeforeDrain if n != me && age < o.min_age => out.fail(
                name,
                format!("started {}s ago; one server at a time, wait {}s", age.as_secs(), o.min_age.as_secs()),
            ),
            _ => out.ok(name, format!("answering, up {}s", age.as_secs())),
        }
    }
}

/// (b): no writer lease is held here, or each can be handed over.
fn leases(b: &Snapshot, o: &Opts, out: &mut Out) {
    let me = &b.health.node_id;
    let declared = b.declared();
    let names: BTreeSet<&String> = declared.keys().chain(b.leases.keys()).collect();
    for svc in names {
        let name = format!("lease:{svc}");
        let coordinated = declared.contains_key(svc);
        let accepted = o.accept.contains(svc);
        let Some(l) = live(b.leases.get(svc), o.now) else {
            let why =
                if b.leases.contains_key(svc) { "the lease has expired: no live writer" } else { "no writer lease" };
            if accepted && !coordinated {
                out.note(name, format!("accepted: {why}"));
            } else {
                out.wait(name, why);
            }
            continue;
        };
        if &l.node != me {
            if b.health.members.contains(&l.node) {
                out.ok(name, format!("held by {} at epoch {}", l.node, l.epoch));
            } else {
                out.note(
                    name,
                    format!(
                        "held by {}; which server runs it and whether it has a copy elsewhere is not verified",
                        l.node
                    ),
                );
            }
            continue;
        }
        match o.stage {
            Stage::Rejoin(_) => out.ok(name, format!("held here at epoch {}", l.epoch)),
            Stage::Now if accepted && !coordinated => {
                out.note(name, "accepted: held here and goes down with this server")
            }
            Stage::Now => out.fail(name, format!("this server holds it at epoch {}; drain first", l.epoch)),
            Stage::BeforeDrain if !coordinated && accepted => {
                out.note(name, "accepted: held here and goes down with this server")
            }
            Stage::BeforeDrain if !coordinated => {
                out.fail(name, format!("held here and hanzod cannot move it (--accept {svc} takes the outage)"))
            }
            Stage::BeforeDrain if svc == "pg" && !accepted => out.fail(
                name,
                "held here; a hand-over leaves this server's copy needing a re-seed (--accept pg takes that)",
            ),
            Stage::BeforeDrain => out.ok(name, "held here; will be handed over"),
        }
    }
}

/// (c): each hooked service has a healthy primary and every replica received
/// what the primary held at the first reading.
fn replicas(a: &Snapshot, b: &Snapshot, o: &Opts, out: &mut Out) {
    let me = &b.health.node_id;
    for (svc, d) in b.declared() {
        if !d.hooked {
            out.note(format!("primary:{svc}"), "no engine hook: replicas are not verified");
            continue;
        }
        let name = format!("primary:{svc}");
        let Some(l) = live(b.leases.get(&svc), o.now).filter(|l| b.health.members.contains(&l.node)) else {
            out.wait(name, "no server holds a live writer lease");
            continue;
        };
        let at = |s: &'_ Snapshot, n: &str| s.positions.get(&(svc.clone(), n.to_string())).cloned();
        let (Some(first), Some(p)) = (at(a, &l.node), at(b, &l.node)) else {
            out.wait(name, format!("the position of {} cannot be read", l.node));
            continue;
        };
        if p.role != "primary" || !p.ready || p.fenced_epoch != l.epoch {
            out.wait(
                name,
                format!(
                    "{} is {} ready={} at epoch {}, lease epoch {}",
                    l.node, p.role, p.ready, p.fenced_epoch, l.epoch
                ),
            );
            continue;
        }
        if p.updated_at == first.updated_at {
            out.wait(name, format!("the position of {} is stale ({})", l.node, p.updated_at));
            continue;
        }
        out.ok(name, format!("{} at {}", l.node, p.position));
        let mut standbys = 0;
        for n in b.health.members.iter().filter(|n| **n != l.node) {
            let name = format!("replica:{svc}@{n}");
            if n == me && o.accept.contains(&svc) {
                out.note(name, "accepted: this server's copy is not required");
                continue;
            }
            let (Some(before), Some(r)) = (at(a, n), at(b, n)) else {
                out.wait(name, "its position cannot be read");
                continue;
            };
            if r.role != "replica" || !r.ready {
                out.wait(name, format!("it is {} ready={}", r.role, r.ready));
            } else if r.detached {
                out.wait(name, "it is detached: it follows no writer");
            } else if r.linked == Some(false) {
                out.wait(name, "its link to the writer is down");
            } else if n != me && r.reseeded != Some(true) {
                out.fail(name, "it was superseded and not re-seeded: it cannot take over");
            } else if r.timeline != p.timeline {
                out.wait(name, format!("timeline {:?}, primary {:?}", r.timeline, p.timeline));
            } else if r.position <= before.position {
                out.wait(name, format!("not proven attached: its position has not advanced from {}", before.position));
            } else if r.position < first.position {
                out.wait(name, format!("behind: at {}, the primary was at {}", r.position, first.position));
            } else {
                standbys += usize::from(r.reseeded == Some(true));
                out.ok(name, format!("attached and caught up at {}", r.position));
            }
        }
        if svc == "pg" && standbys == 0 && !matches!(o.stage, Stage::Rejoin(_)) {
            let only = if l.node == *me {
                "this server holds the only live copy of the database".to_string()
            } else {
                format!("the only live copy of the database is on {}", l.node)
            };
            out.wait(
                "standbys:pg",
                format!("{only}: no standby is attached and caught up. Repair or re-seed a standby before any restart"),
            );
        }
    }
}

/// The durability floor of the database's writer. Handing that writer over, or
/// restarting it, with the floor off or unknown can lose acknowledged commits,
/// so its server is refused unless the operator accepts `pg-floor` by name.
fn floor(a: &Snapshot, b: &Snapshot, o: &Opts, out: &mut Out) {
    if !b.declared().get("pg").is_some_and(|d| d.hooked) {
        return;
    }
    let holder = live(b.leases.get("pg"), o.now).map(|l| l.node.clone());
    let read = holder.as_ref().and_then(|n| {
        let key = ("pg".to_string(), n.clone());
        let (first, last) = (a.positions.get(&key)?, b.positions.get(&key)?);
        last.floor.filter(|_| last.role == "primary" && last.updated_at != first.updated_at)
    });
    let held_here = holder.as_deref() == Some(b.health.node_id.as_str()) && !matches!(o.stage, Stage::Rejoin(_));
    let detail = match read {
        Some(true) => return out.ok("floor:pg", "on: a commit is acknowledged only with a standby"),
        Some(false) => "off: commits are acknowledged without a standby, and a hand-over can lose them",
        None => "unknown: the writer does not say whether a commit waits for a standby",
    };
    if !held_here {
        out.note("floor:pg", detail);
    } else if o.accept.contains("pg-floor") {
        out.note("floor:pg", format!("accepted: {detail}"));
    } else {
        let detail = format!("{detail}. Turn the floor on, or take the loss with --accept pg-floor");
        out.push("floor:pg", State::Fail, read.is_none(), detail);
    }
}

/// An engine that was not confirmed fenced, this server's or another's, holds
/// elections: a writer that goes down now may have no successor.
fn unfenced(b: &Snapshot, out: &mut Out) {
    for key in &b.unfenced {
        let mut path = key.rsplit('/');
        let node = path.next().unwrap_or_default();
        let svc = path.nth(1).unwrap_or_default();
        out.wait(format!("unfenced:{svc}@{node}"), format!("this engine was not confirmed fenced ({key})"));
    }
}

/// (e): nothing else holds this server still.
fn holds(b: &Snapshot, o: &Opts, out: &mut Out) {
    let me = &b.health.node_id;
    let before = out.0.len();
    if let Some(l) = b.lock.as_ref().filter(|l| &l.holder != me && pending(&l.until, o.now)) {
        out.fail("hold:restart", format!("{} is restarting ({}), until {}", l.holder, l.by, l.until));
    }
    for (n, d) in b.drains.iter().filter(|(n, d)| *n != me && pending(&d.until, o.now)) {
        out.fail("hold:drain", format!("{n} is draining until {}", d.until));
    }
    if b.permit {
        out.fail("hold:permit", "a restart permit is in place, the guard is open: remove it and daemon-reload");
    }
    if let Some(why) = &b.upgrade {
        out.fail("hold:upgrade", why.clone());
    }
    for (svc, p) in &b.policies {
        if !(p.enabled && p.takeover && p.fencing) {
            out.fail(
                format!("hold:policy:{svc}"),
                format!("enabled={} takeover={} fencing={}", p.enabled, p.takeover, p.fencing),
            );
        }
    }
    if out.0.len() == before {
        out.ok("hold", "no restart, drain, upgrade or policy hold");
    }
}

pub fn evaluate(a: &Snapshot, b: &Snapshot, o: &Opts) -> Vec<Condition> {
    let mut out = Out(Vec::new());
    quorum(b, &mut out);
    peers(a, b, o, &mut out);
    leases(b, o, &mut out);
    replicas(a, b, o, &mut out);
    floor(a, b, o, &mut out);
    unfenced(b, &mut out);
    holds(b, o, &mut out);
    out.0
}

// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! What the local engine is told after a step, and what the quorum is told
//! when a writer could not be shown to be fenced.
//!
//! A writer whose hook does not answer may still be accepting writes. Its node
//! then holds an `unfenced` record in the quorum, with whether the engine's
//! durability floor was on: a write is acknowledged only with a replica. The
//! node removes the record once its engine confirms a fence or a keepalive.
//! Until then another member is elected only when the floor was on and every
//! other member has detached from that engine; otherwise an operator deletes
//! the record after proving the engine is down.

use super::*;
use crate::ha::host::{pending, DRAIN_PREFIX};
use crate::ha::promoter::{positions_prefix, prefix_end, unfenced_prefix, HookError, Position};

#[derive(Debug, Serialize, Deserialize)]
struct Unfenced {
    epoch: u64,
    #[serde(default)]
    floor: bool,
    /// When its writer last wrote it.
    #[serde(default)]
    at: String,
    /// Which write of its writer this is: no two are the same value, so each
    /// write moves the record's revision and a delete sent before it misses.
    #[serde(default)]
    write: u64,
}

/// What this node knows of its own engine.
#[derive(Debug, Default)]
pub(super) struct Engine {
    /// The floor as last read, while nothing has shown the engine alive since.
    floor: bool,
    /// This step's position reading: `Some(false)` when the hook answered with
    /// an error, `None` when the reading was cut off or not made.
    read: Option<bool>,
    /// Whether this step's probe found the engine writable, or could not
    /// tell what answered; `None` when no probe ran.
    writable: Option<bool>,
    /// After a promotion that did not take, this node neither takes nor keeps
    /// the lease until then.
    stand_back: Option<SystemTime>,
    /// Unfenced records written so far.
    writes: u64,
    /// A fence was confirmed and nothing has opened the engine since.
    fenced: bool,
}

impl Elector {
    fn unfenced_key(&self) -> String {
        format!("{}{}", unfenced_prefix(self.service.key), self.node_id)
    }

    pub(super) fn stand_back(&self, until: Option<SystemTime>) {
        self.engine.lock().unwrap().stand_back = until;
    }

    /// Whether this node gives the lease up: a drain orders it (`ha::host`), or
    /// its engine just failed to become the writer. A quorum that does not answer
    /// in time leaves the last order read standing, so a node that has begun to
    /// give a writer up does not reopen it.
    pub(super) async fn yields(&self, backend: &Arc<dyn StorageBackend>, now: SystemTime, deadline: Instant) -> bool {
        let (reader, key) = (Arc::clone(backend), format!("{DRAIN_PREFIX}{}", self.node_id));
        let read = self
            .bounded(&self.aux_slots, "drain-read", deadline, async move { reader.get(&key, 0, false).await })
            .await;
        let stood_back = self.engine.lock().unwrap().stand_back.is_some_and(|until| now < until);
        let mut order = self.order.lock().unwrap();
        if let Ok((_, kv)) = read {
            *order = kv.and_then(|kv| serde_json::from_slice(&kv.value).ok());
        }
        stood_back
            || order
                .as_ref()
                .is_some_and(|o| pending(&o.until, now) && o.services.iter().any(|s| s == self.service.name))
    }

    /// Whether the holder's engine has been writable under this lease, by what it
    /// last published. A promotion that has not taken reads as a standby.
    async fn opened(&self, backend: &Arc<dyn StorageBackend>, lease: &HaWriterLease) -> bool {
        let key = format!("{}{}", positions_prefix(self.service.key), lease.node);
        let reader = Arc::clone(backend);
        let read = self
            .bounded(&self.aux_slots, "holder-read", self.read_deadline(), async move {
                reader.get(&key, 0, false).await
            })
            .await;
        read.ok()
            .and_then(|(_, kv)| serde_json::from_slice::<PositionRecord>(&kv?.value).ok())
            .is_some_and(|r| r.role == "primary" && r.fenced_epoch >= lease.epoch)
    }

    /// A fenced postgres primary takes another node's lapsed lease only when no
    /// member can have opened since: each one is read, now, as a standby on this
    /// engine's own timeline. One that opened may hold writes this engine lacks,
    /// and the lease may have passed on from it to one that did not.
    pub(super) fn never_opened(
        &self,
        holder: &str,
        members: &[String],
        records: &[(PositionRecord, bool)],
    ) -> Result<(), String> {
        let fresh = |node: &str| records.iter().find(|(r, fresh)| *fresh && r.node == node).map(|(r, _)| r);
        let Some(mine) = fresh(&self.node_id).filter(|r| r.role == "primary") else { return Ok(()) };
        if self.service.name != "pg" || holder == self.node_id {
            return Ok(());
        }
        let stayed = |m: &&String| {
            fresh(m).is_some_and(|r| r.role == "replica" && r.timeline == mine.timeline)
        };
        let unknown: Vec<&str> =
            members.iter().filter(|m| **m != self.node_id && !stayed(m)).map(String::as_str).collect();
        if unknown.is_empty() {
            return Ok(());
        }
        Err(format!(
            "{holder} held the lease and {} not shown to have stayed a standby since; bring its hanzod and engine back",
            unknown.join(", ")
        ))
    }

    /// A step begins: nothing has been heard from the engine yet.
    pub(super) fn listening(&self) {
        let mut engine = self.engine.lock().unwrap();
        (engine.read, engine.writable) = (None, None);
    }

    /// The position could not be read: the hook answered with an error.
    pub(super) fn unread_position(&self) {
        self.engine.lock().unwrap().read = Some(false);
    }

    /// The floor counts only as this step read it. The one reading carried over
    /// is for an engine nothing shows to be writing: the hook answered that it
    /// cannot read it, and the probe got no answer or found no writer. A step
    /// that was cut off, or that found the engine writable and did not read it,
    /// forgets the floor until it is read again.
    pub(super) fn settle_floor(&self) {
        let mut engine = self.engine.lock().unwrap();
        let lost = engine.read == Some(false) && engine.writable == Some(false);
        engine.floor &= engine.read == Some(true) || lost;
    }

    /// Verify the local service once, retrying once after 250ms on a transient
    /// `Verdict::Unreachable` (e.g. brief CPU/IO stall under load).
    /// NEVER retries `Verdict::NotPrimary` or `Verdict::Misconfigured`: another
    /// look at the same certificate sees the same thing.
    pub(super) async fn verify_local(&self) -> Verdict {
        let verdict = match (self.verify)().await {
            Verdict::Unreachable => {
                tokio::time::sleep(TRANSIENT_RETRY_DELAY).await;
                (self.verify)().await
            }
            answer => answer,
        };
        self.probed(verdict);
        verdict
    }

    /// [`Self::verify_local`], retry included, waiting no longer than `budget`.
    pub(super) async fn verified(&self, budget: Duration) -> Verdict {
        tokio::time::timeout(budget, self.verify_local()).await.unwrap_or_else(|_| {
            self.probed(Verdict::Unreachable);
            Verdict::Unreachable
        })
    }

    fn probed(&self, verdict: Verdict) {
        let mut engine = self.engine.lock().unwrap();
        let writes = matches!(verdict, Verdict::Primary | Verdict::Misconfigured);
        engine.writable = Some(engine.writable == Some(true) || writes);
    }

    /// `floor` is the engine's own, and nobody but members can satisfy it.
    pub(super) fn observed(&self, p: &Position, floor: bool) {
        let mut engine = self.engine.lock().unwrap();
        engine.floor = floor;
        engine.read = Some(true);
        // A primary that would acknowledge a write alone is not the engine
        // that was confirmed fenced.
        if p.role == "primary" && !p.floor && !p.sealed {
            engine.fenced = false;
        }
    }

    /// Before the engine is asked to open. `rewrites` says the engine is
    /// opened from fenced or promoted, which rewrites the floor: until it is
    /// read again it is not known to be on.
    pub(super) fn opening(&self, rewrites: bool) {
        let mut engine = self.engine.lock().unwrap();
        engine.fenced = false;
        engine.floor &= !rewrites;
    }

    /// Records that this node's engine may be writable beyond the lease's reach.
    /// Never for an engine whose fence is confirmed. A quorum that does not
    /// answer in time does not hold up the fence that follows.
    pub(super) async fn hold_elections(&self, backend: &Arc<dyn StorageBackend>, epoch: u64, now: SystemTime) {
        let record = {
            let mut engine = self.engine.lock().unwrap();
            if engine.fenced {
                return;
            }
            engine.writes += 1;
            Unfenced { epoch, floor: engine.floor, at: system_time_to_rfc3339(now), write: engine.writes }
        };
        let (key, value) = (self.unfenced_key(), serde_json::to_vec(&record).unwrap_or_default());
        let (slots, deadline) = (&self.record_slots, self.read_deadline());
        // A delete or a write sent earlier may land between the read and the
        // swap: it is read again once, inside the same deadline.
        let mut written = Ok(());
        for _ in 0..2 {
            written = self.put_if_changed(slots, "unfenced-write", deadline, backend, key.clone(), value.clone()).await;
            if written.is_ok() {
                return;
            }
        }
        if let Err(e) = written {
            crate::proc::rate_limited_eprintln(
                "ha.unfenced",
                &format!("hanzod ha {}: cannot record that this engine is unfenced: {e}", self.service.name),
            );
        }
    }

    /// This node's own record, when the quorum answers in time.
    async fn own_record(&self, backend: &Arc<dyn StorageBackend>, deadline: Instant) -> Option<i64> {
        let (reader, key) = (Arc::clone(backend), self.unfenced_key());
        self.bounded(&self.record_slots, "unfenced-read", deadline, async move { reader.get(&key, 0, false).await })
            .await
            .ok()?
            .1
            .map(|kv| kv.mod_revision)
    }

    /// Removes the record read, at its revision: a later one is not touched.
    pub(super) async fn release_elections(&self, backend: &Arc<dyn StorageBackend>) {
        let deadline = self.read_deadline();
        if let Some(rev) = self.own_record(backend, deadline).await {
            let (writer, key) = (Arc::clone(backend), self.unfenced_key());
            let _ = self
                .bounded(&self.record_slots, "unfenced-delete", deadline, async move {
                    writer.delete(&key, rev).await
                })
                .await;
        }
    }

    /// Other members' records, as `(member, key, floor was on)`. A record its
    /// writer has not renewed for a lease says nothing of the floor any more.
    async fn records_elsewhere(
        &self,
        backend: &Arc<dyn StorageBackend>,
        now: SystemTime,
        ttl: Duration,
    ) -> Result<Vec<(String, String, bool)>, BackendError> {
        let prefix = unfenced_prefix(self.service.key);
        let (reader, start) = (Arc::clone(backend), prefix.clone());
        let (_, kvs) = self
            .bounded(&self.record_slots, "unfenced-list", self.read_deadline(), async move {
                reader.list(&start, &prefix_end(&start), 0, 0, false).await
            })
            .await?;
        let own = self.unfenced_key();
        Ok(kvs
            .into_iter()
            .filter(|kv| kv.key != own)
            .map(|kv| {
                let floor = serde_json::from_slice::<Unfenced>(&kv.value).is_ok_and(|u| {
                    u.floor
                        && parse_rfc3339_utc(&u.at)
                            .is_some_and(|t| now.duration_since(t).unwrap_or_default() <= ttl)
                });
                (kv.key.strip_prefix(&prefix).unwrap_or(&kv.key).to_string(), kv.key.clone(), floor)
            })
            .collect())
    }

    pub(super) async fn floored_elsewhere(&self, backend: &Arc<dyn StorageBackend>, now: SystemTime, ttl: Duration) -> bool {
        self.records_elsewhere(backend, now, ttl).await.is_ok_and(|r| r.iter().any(|(_, _, floor)| *floor))
    }

    /// Why no one else may be elected: another member's engine was not
    /// confirmed fenced, and can not be shown to be unable to acknowledge a
    /// write. It can not when its floor was on and every other member is, by a
    /// position published since the lease lapsed, a primary or a replica that
    /// follows no one. `Ok` names the members whose record was passed so.
    pub(super) async fn unfenced_elsewhere(
        &self,
        backend: &Arc<dyn StorageBackend>,
        members: &[String],
        positions: &[(PositionRecord, bool)],
        now: SystemTime,
        ttl: Duration,
    ) -> Result<Vec<String>, String> {
        let mut passed = Vec::new();
        for (member, key, floor) in self.records_elsewhere(backend, now, ttl).await.map_err(|e| e.to_string())? {
            let held = format!("member {member}'s engine was not confirmed fenced");
            if !floor {
                return Err(format!(
                    "{held} and its durability floor is not known to have been on within the last lease; once it is proven stopped, delete {key}"
                ));
            }
            let attached: Vec<&str> = members
                .iter()
                .filter(|m| **m != member)
                .filter(|m| {
                    !positions.iter().any(|(r, fresh)| *fresh && &r.node == *m && (r.role == "primary" || r.detached))
                })
                .map(String::as_str)
                .collect();
            if !attached.is_empty() {
                return Err(format!(
                    "{held} and {} not shown to have detached from it; once it is proven stopped, delete {key}",
                    attached.join(", ")
                ));
            }
            passed.push(member);
        }
        Ok(passed)
    }

    /// A record that appeared between the check and the swap, or could not be
    /// read after it: the lease just won is given back at once. The holder it
    /// was taken from is its holder again, expired, so that engine counts as
    /// the writer's own. The epoch stays: it never goes back.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn give_back(
        &self,
        backend: &Arc<dyn StorageBackend>,
        state: &mut ElectorState,
        now: SystemTime,
        rev: i64,
        lease: HaWriterLease,
        previous: Option<HaWriterLease>,
        won: Outcome,
        why: String,
    ) -> Decision {
        let previous = previous.unwrap_or_else(|| lease.clone());
        let back = HaWriterLease {
            node: previous.node,
            addr: previous.addr,
            ip: previous.ip,
            expires_at: system_time_to_rfc3339(now),
            ..lease.clone()
        };
        self.hand_back(backend, state, rev, back).await;
        let outcome = if won == Outcome::Granted { Outcome::Refused } else { Outcome::Withheld };
        // The engine here is fenced under the lease as it was won.
        self.decide(outcome, Some(HaWriterLease { expires_at: system_time_to_rfc3339(now), ..lease }), why)
    }

    /// Writes `back` over the lease at `rev`. One that does not commit is kept,
    /// and written again by the next step.
    pub(super) async fn hand_back(
        &self,
        backend: &Arc<dyn StorageBackend>,
        state: &mut ElectorState,
        rev: i64,
        back: HaWriterLease,
    ) {
        let written = match serde_json::to_vec(&back) {
            Ok(value) => matches!(backend.update(self.service.key, value, rev, 0).await, Ok((_, _, true))),
            Err(_) => false,
        };
        state.unreturned = (!written).then_some(back);
    }

    /// Demotes the engine and says whether it is confirmed fenced. `writer`
    /// means it may be accepting writes, so elections are held from before the
    /// attempt until the fence is confirmed.
    pub(super) async fn demote_confirmed(
        &self,
        backend: &Arc<dyn StorageBackend>,
        hook: &Hook,
        epoch: u64,
        holder: &str,
        follow: Option<&str>,
        writer: bool,
        now: SystemTime,
    ) -> bool {
        let (name, key) = (self.service.name, self.service.key);
        if writer {
            self.hold_elections(backend, epoch, now).await;
        }
        let mut done = hook.demote(name, epoch, holder, key, follow).await;
        // A Postgres primary is fenced and then refuses to follow: the fence
        // alone is asked again, and its answer is what counts.
        if done.is_err() && follow.is_some() {
            if let Err(e) = &done {
                self.hook_failed("demote", e);
            }
            done = hook.demote(name, epoch, holder, key, None).await;
        }
        match done {
            Ok(()) => {
                self.engine.lock().unwrap().fenced = true;
                self.release_elections(backend).await;
                true
            }
            Err(e) => {
                self.hook_failed("demote", &e);
                false
            }
        }
    }

    /// Promotes the local engine under a lease just won, and demotes it again if
    /// it does not come up as the writer. The caller holds the elector state, so
    /// no step of this node reads the lease as one whose engine should be open.
    pub(super) async fn open_won(
        &self,
        backend: &Arc<dyn StorageBackend>,
        hook: &Hook,
        won: Decision,
        unread: &[String],
        ttl: Duration,
        now: SystemTime,
    ) -> Decision {
        let Some(committed) = won.lease.clone().filter(|_| won.authorized) else { return won };
        let (name, key) = (self.service.name, self.service.key);
        self.opening(true);
        let failure = match hook.notify_holder(name, &committed, key, ttl, Some(unread)).await {
            Err(e) => format!("promote failed: {e}"),
            Ok(()) if self.verify_local().await != Verdict::Primary => "the engine is not primary after promote".into(),
            Ok(()) => {
                self.stand_back(None);
                // Said at once, not a step later: the old writer is marked on this.
                let (policy, mut phase) = (self.runtime_policy(), "position-hook");
                let deadline = self.read_deadline();
                let said = self.publish_position(backend, hook, now, policy, deadline, &mut phase);
                let _ = tokio::time::timeout_at(deadline, said).await;
                return won;
            }
        };
        self.demote_confirmed(backend, hook, committed.epoch, &self.node_id, None, true, now).await;
        self.decide(Outcome::Withheld, Some(committed), failure)
    }

    /// Whether a grant may reopen this node's fenced postgres primary: it was the
    /// last writer and no newer one has superseded it. `Err` says which case this
    /// is and what the operator does next.
    pub(super) async fn reopenable(&self, hook: &Hook, last: Option<&HaWriterLease>) -> Result<(), String> {
        let p = hook
            .position()
            .await
            .map_err(|e| format!("the pg hook does not answer ({e}): restore it, then grant again"))?;
        if p.role != "primary" {
            return Err("this engine is a standby, not a primary: grant on the node whose engine is the fenced primary, \
                        or leave takeover enabled so a standby is promoted"
                .into());
        }
        if p.reseeded != Some(true) {
            return Err("this primary was superseded: its fence record carries reseed_above at or above its timeline, so \
                        it lacks what the newer writer wrote. Re-seed it from that writer (pg_basebackup or pg_rewind). \
                        Only if no other copy was ever writable after it: prove that, stop hanzod, remove reseed_above \
                        from HANZO_HA_PG_FENCE_FILE, start hanzod and grant again"
                .into());
        }
        if let Some(other) = last.filter(|l| l.node != self.node_id) {
            return Err(format!(
                "the lease names {} as the last writer, not this node: grant on {0}. If {0} is lost, prove it takes no \
                 write. If it also never opened, delete the lease key and grant here; otherwise restore this copy \
                 from the newest backup or standby",
                other.node
            ));
        }
        if !p.sealed {
            return Err("this primary is read-only, but not by hanzod's fence: find who set default_transaction_read_only, \
                        then ALTER SYSTEM RESET default_transaction_read_only, SELECT pg_reload_conf() and grant again"
                .into());
        }
        Ok(())
    }

    /// Promotes the local engine at the lease's epoch, telling its fence record
    /// whom the decision was made without.
    async fn promote_at(&self, hook: &Hook, lease: &HaWriterLease, ttl: Duration) -> Result<(), HookError> {
        let state = tokio::time::timeout_at(self.read_deadline(), self.state.lock())
            .await
            .map_err(|_| HookError::Failed("elector state lock timed out".into()))?;
        let unread = match &state.unread {
            (at, unread) if *at == lease.epoch => unread.clone(),
            _ => Vec::new(),
        };
        drop(state);
        self.opening(true);
        hook.notify_holder(self.service.name, lease, self.service.key, ttl, Some(&unread)).await
    }

    /// What the engine is told after a step: kept alive while this node holds
    /// the lease, demoted the moment it is refused or loses it, and demoted
    /// when a lease held elsewhere finds it still writable, fenced below that
    /// epoch, or unreadable.
    pub(super) async fn fence(
        &self,
        backend: &Arc<dyn StorageBackend>,
        hook: &Hook,
        d: &Decision,
        ttl: Duration,
        clock: &(dyn Fn() -> SystemTime + Send + Sync),
    ) {
        let Some(lease) = d.lease.as_ref() else { return };
        let name = self.service.name;
        let key = self.service.key;
        match d.outcome {
            Outcome::Renewed
            | Outcome::Held
            | Outcome::Reacquired
            | Outcome::TookOver
            | Outcome::Granted
            | Outcome::Misconfigured
                if d.authorized =>
            {
                // The engine's dead-man switch ends when the lease does: what
                // is left of it, counted now, never a whole ttl counted from
                // whenever a slow probe answered.
                let expires = lease.expiry().unwrap_or(UNIX_EPOCH);
                let left = || expires.duration_since(clock()).unwrap_or_default().min(ttl);
                if left().is_zero() {
                    self.demote_confirmed(backend, hook, lease.epoch, &lease.node, None, true, clock()).await;
                    return;
                }
                self.opening(false);
                let ka = || hook.notify_holder(name, lease, key, left(), None);
                let kept = match ka().await {
                    // The lease is this node's at an epoch the engine has not
                    // yet been promoted at (a re-acquisition, or an engine that
                    // was already primary): promote at the lease epoch, which
                    // is idempotent for the holder, then keep alive.
                    Err(HookError::Stale) => match self.promote_at(hook, lease, left()).await {
                        Ok(()) => ka().await.map_err(|e| ("keepalive", e)),
                        Err(e) => Err(("promote at lease epoch", e)),
                    },
                    other => other.map_err(|e| ("keepalive", e)),
                };
                // An engine that cannot be renewed cannot be assumed to fence
                // itself either.
                match kept {
                    Ok(()) => self.release_elections(backend).await,
                    Err((what, e)) => {
                        self.hook_failed(what, &e);
                        self.hold_elections(backend, lease.epoch, clock()).await;
                    }
                }
            }
            Outcome::Withheld => {
                self.demote_confirmed(backend, hook, lease.epoch, &lease.node, None, true, clock()).await;
            }
            Outcome::Follower => {
                let follow_addr = lease.effective_addr(self.service.default_port);
                let follow = (!follow_addr.is_empty() && lease.node != self.node_id)
                    .then_some(follow_addr.as_str());
                let position = hook.position().await;
                let replica = matches!(&position, Ok(p) if p.role == "replica");
                let writer = match position {
                    Ok(p) if p.role == "primary" => true,
                    // A replica whose link is down may have restarted with
                    // nobody to follow: it is pointed at the holder again, which
                    // an engine already following it answers without starting
                    // over.
                    Ok(p) if p.fenced_epoch < lease.epoch || p.linked == Some(false) || p.detached => false,
                    // A replica at this epoch takes no writes.
                    Ok(_) => return self.release_elections(backend).await,
                    // What it is cannot be read: it is told to stop all the same.
                    Err(e) => {
                        self.hook_failed("position", &e);
                        false
                    }
                };
                // A postgres primary is marked superseded only once the new holder
                // has been writable. Until then it is fenced under its own name,
                // so a holder that cannot promote leaves a writer to go back to.
                let early = self.service.name == "pg" && !replica && !self.opened(backend, lease).await;
                let (holder, follow) = match early {
                    true => (self.node_id.as_str(), None),
                    false => (lease.node.as_str(), follow),
                };
                self.demote_confirmed(backend, hook, lease.epoch, holder, follow, writer, clock()).await;
            }
            // A step that says nothing about this engine, taken by a node whose
            // engine is not confirmed fenced: it is told to fence again, and a
            // fence that takes ends the record.
            _ => {
                if self.own_record(backend, self.read_deadline()).await.is_some() {
                    self.demote_confirmed(backend, hook, lease.epoch, &lease.node, None, false, clock()).await;
                }
            }
        }
    }
}

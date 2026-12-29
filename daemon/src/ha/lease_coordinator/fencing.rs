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
use crate::ha::promoter::{prefix_end, unfenced_prefix, HookError, Position};

#[derive(Debug, Serialize, Deserialize)]
struct Unfenced {
    epoch: u64,
    #[serde(default)]
    floor: bool,
    /// When its writer last wrote it.
    #[serde(default)]
    at: String,
}

/// What this node knows of its own engine.
#[derive(Debug, Default)]
pub(super) struct Engine {
    /// The floor as last read.
    floor: bool,
    /// A fence was confirmed and nothing has opened the engine since.
    fenced: bool,
}

impl Elector {
    fn unfenced_key(&self) -> String {
        format!("{}{}", unfenced_prefix(self.service.key), self.node_id)
    }

    /// `floor` is the engine's own, and nobody but members can satisfy it.
    pub(super) fn observed(&self, p: &Position, floor: bool) {
        let mut engine = self.engine.lock().unwrap();
        engine.floor = floor;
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
    /// Never for an engine whose fence is confirmed.
    async fn hold_elections(&self, backend: &Arc<dyn StorageBackend>, epoch: u64, now: SystemTime) {
        let record = {
            let engine = self.engine.lock().unwrap();
            if engine.fenced {
                return;
            }
            Unfenced { epoch, floor: engine.floor, at: system_time_to_rfc3339(now) }
        };
        let (key, value) = (self.unfenced_key(), serde_json::to_vec(&record).unwrap_or_default());
        let written = match backend.get(&key, 0, false).await {
            Ok((_, None)) => backend.create(&key, value, 0).await.map(|_| ()),
            Ok((_, Some(kv))) => backend.update(&key, value, kv.mod_revision, 0).await.map(|_| ()),
            Err(e) => Err(e),
        };
        match written {
            Ok(()) | Err(BackendError::KeyExists) => {}
            Err(e) => crate::proc::rate_limited_eprintln(
                "ha.unfenced",
                &format!("hanzod ha {}: cannot record that this engine is unfenced: {e}", self.service.name),
            ),
        }
    }

    async fn release_elections(&self, backend: &Arc<dyn StorageBackend>) {
        let key = self.unfenced_key();
        if let Ok((_, Some(kv))) = backend.get(&key, 0, false).await {
            let _ = backend.delete(&key, kv.mod_revision).await;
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
        let (_, kvs) = backend.list(&prefix, &prefix_end(&prefix), 0, 0, false).await?;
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

    /// Promotes the local engine at `epoch`, telling its fence record whom the
    /// decision was made without.
    async fn promote_at(&self, hook: &Hook, epoch: u64, ttl: Duration) -> Result<(), HookError> {
        let unread = match &self.state.lock().await.unread {
            (at, unread) if *at == epoch => unread.clone(),
            _ => Vec::new(),
        };
        self.opening(true);
        hook.promote_unread(self.service.name, epoch, &self.node_id, self.service.key, &unread, ttl).await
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
                let expires = parse_rfc3339_utc(&lease.expires_at).unwrap_or(UNIX_EPOCH);
                let left = || expires.duration_since(clock()).unwrap_or_default();
                if left().is_zero() {
                    self.demote_confirmed(backend, hook, lease.epoch, &lease.node, None, true, clock()).await;
                    return;
                }
                self.opening(false);
                let ka = || hook.keepalive(name, lease.epoch, &self.node_id, key, left());
                let kept = match ka().await {
                    // The lease is this node's at an epoch the engine has not
                    // yet been promoted at (a re-acquisition, or an engine that
                    // was already primary): promote at the lease epoch, which
                    // is idempotent for the holder, then keep alive.
                    Err(HookError::Stale) => match self.promote_at(hook, lease.epoch, left()).await {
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
                let writer = match hook.position().await {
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
                self.demote_confirmed(backend, hook, lease.epoch, &lease.node, follow, writer, clock()).await;
            }
            // A step that says nothing about this engine, taken by a node whose
            // engine is not confirmed fenced: it is told to fence again, and a
            // fence that takes ends the record.
            _ => {
                if matches!(backend.get(&self.unfenced_key(), 0, true).await, Ok((_, Some(_)))) {
                    self.demote_confirmed(backend, hook, lease.epoch, &lease.node, None, false, clock()).await;
                }
            }
        }
    }
}

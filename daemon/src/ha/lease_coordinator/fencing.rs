// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! What the local engine is told after a step, and what the quorum is told
//! when a writer could not be shown to be fenced.
//!
//! A writer whose hook does not answer may still be accepting writes. Its node
//! then holds an `unfenced` record in the quorum, and no other member is
//! elected while it stands. The record has no expiry: the node removes it once
//! its engine confirms a fence or a keepalive, or an operator deletes it after
//! confirming the engine is down.

use super::*;
use crate::ha::promoter::{prefix_end, unfenced_prefix, HookError};

impl Elector {
    fn unfenced_key(&self) -> String {
        format!("{}{}", unfenced_prefix(self.service.key), self.node_id)
    }

    /// Records that this node's engine may be writable beyond the lease's reach.
    async fn hold_elections(&self, backend: &Arc<dyn StorageBackend>, epoch: u64) {
        let value = epoch.to_string().into_bytes();
        match backend.create(&self.unfenced_key(), value, 0).await {
            Ok(_) | Err(BackendError::KeyExists) => {}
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

    /// Why no one else may be elected: another member's engine was not
    /// confirmed fenced.
    pub(super) async fn unfenced_elsewhere(&self, backend: &Arc<dyn StorageBackend>) -> Option<String> {
        let prefix = unfenced_prefix(self.service.key);
        let kvs = match backend.list(&prefix, &prefix_end(&prefix), 0, 0, false).await {
            Ok((_, kvs)) => kvs,
            Err(e) => return Some(e.to_string()),
        };
        let own = self.unfenced_key();
        kvs.iter().find(|kv| kv.key != own).map(|kv| {
            let key = kv.key.as_str();
            format!(
                "member {}'s engine was not confirmed fenced; if it is down for good, delete {key}",
                key.strip_prefix(&prefix).unwrap_or(key)
            )
        })
    }

    /// A record that appeared between the check and the swap: the lease just
    /// won is ended at once, so that nothing renews it or opens an engine on it.
    pub(super) async fn give_back(
        &self,
        backend: &Arc<dyn StorageBackend>,
        now: SystemTime,
        rev: i64,
        mut lease: HaWriterLease,
        won: Outcome,
        why: String,
    ) -> Decision {
        lease.expires_at = system_time_to_rfc3339(now);
        if let Ok(value) = serde_json::to_vec(&lease) {
            // Should this not commit, the lease lapses by itself: its holder's
            // engine is fenced by this step either way.
            let _ = backend.update(self.service.key, value, rev, 0).await;
        }
        let outcome = if won == Outcome::Granted { Outcome::Refused } else { Outcome::Withheld };
        self.decide(outcome, Some(lease), why)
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
    ) -> bool {
        let (name, key) = (self.service.name, self.service.key);
        if writer {
            self.hold_elections(backend, epoch).await;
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
                    self.demote_confirmed(backend, hook, lease.epoch, &lease.node, None, true).await;
                    return;
                }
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
                        self.hold_elections(backend, lease.epoch).await;
                    }
                }
            }
            Outcome::Withheld => {
                self.demote_confirmed(backend, hook, lease.epoch, &lease.node, None, true).await;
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
                    Ok(p) if p.fenced_epoch < lease.epoch || p.linked == Some(false) => false,
                    // A replica at this epoch takes no writes.
                    Ok(_) => return self.release_elections(backend).await,
                    // What it is cannot be read: it is told to stop all the same.
                    Err(e) => {
                        self.hook_failed("position", &e);
                        false
                    }
                };
                self.demote_confirmed(backend, hook, lease.epoch, &lease.node, follow, writer).await;
            }
            // A step that says nothing about this engine, taken by a node whose
            // engine is not confirmed fenced: it is told to fence again, and a
            // fence that takes ends the record.
            _ => {
                if matches!(backend.get(&self.unfenced_key(), 0, true).await, Ok((_, Some(_)))) {
                    self.demote_confirmed(backend, hook, lease.epoch, &lease.node, None, false).await;
                }
            }
        }
    }
}

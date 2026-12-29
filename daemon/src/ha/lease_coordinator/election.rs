// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! What an election reads: every member's position, and which of them were
//! published after the old writer's lease had lapsed and its grace had passed.
//!
//! Neither step compares two nodes' clocks. A lease has lapsed for a member
//! once it has watched that one record for the lease's ttl and grace, by its own
//! clock: the holder sent it before the member first saw it. The first member to
//! judge so writes a mark, and only a position written after the mark, by the
//! store's revision, counts.

use super::*;
use crate::ha::promoter::{behind, positions_prefix, prefix_end, Position};

/// `/hanzo/ha/pg/writer` -> `/hanzo/ha/pg/lapse`.
fn lapse_key(lease_key: &str) -> String {
    let dir = lease_key.rsplit_once('/').map(|(d, _)| d).unwrap_or(lease_key);
    format!("{dir}/lapse")
}

impl Elector {
    /// The lapsed lease, after making sure the store holds the mark for that
    /// lease record. It has lapsed when its expiry and grace have passed and this
    /// node has watched the record for its whole ttl and grace.
    pub(super) async fn mark_lapse(
        &self,
        backend: &Arc<dyn StorageBackend>,
        now: SystemTime,
        grace: Duration,
    ) -> Option<HaWriterLease> {
        let Ok(Read::Valid(rev, lease)) = self.read(backend).await else { return None };
        let expires = parse_rfc3339_utc(&lease.expires_at)?;
        let since = {
            let mut watched = self.watched.lock().unwrap();
            if watched.0 != rev {
                *watched = (rev, now);
            }
            watched.1
        };
        let whole = Duration::from_secs(lease.ttl_seconds) + grace;
        if now < expires + grace || now.duration_since(since).unwrap_or_default() < whole {
            return None;
        }
        let (key, value) = (lapse_key(self.service.key), rev.to_string().into_bytes());
        let written = match backend.get(&key, 0, false).await {
            Ok((_, None)) => backend.create(&key, value, 0).await.map(|_| ()),
            Ok((_, Some(kv))) if kv.value != value => {
                backend.update(&key, value, kv.mod_revision, 0).await.map(|_| ())
            }
            Ok(_) => Ok(()),
            Err(e) => Err(e),
        };
        // Without the mark no position counts, so a failure elects nobody.
        if let Err(e) = written {
            if e != BackendError::KeyExists {
                crate::proc::rate_limited_eprintln("ha.lapse", &format!("hanzod ha {}: cannot mark the lapsed lease: {e}", self.service.name));
            }
        }
        Some(lease)
    }

    /// The members whose record was passed, once the lease is already won; see
    /// [`Elector::unfenced_elsewhere`].
    pub(super) async fn blocked_after_swap(
        &self,
        backend: &Arc<dyn StorageBackend>,
        now: SystemTime,
        replaced: Option<i64>,
        won: &HaWriterLease,
    ) -> Result<Vec<String>, String> {
        let ttl = Duration::from_secs(won.ttl_seconds);
        let records = self.read_positions(backend, now, replaced, ttl).await.map_err(|e| e.to_string())?;
        self.unfenced_elsewhere(backend, &self.active_members(backend), &records, now, ttl).await
    }

    /// A member's record stands and its engine's floor was on: a replica here is
    /// told to follow no one, so that engine has nobody to acknowledge a write
    /// with. It follows again when a new lease names a writer.
    pub(super) async fn detach_for_election(
        &self,
        backend: &Arc<dyn StorageBackend>,
        hook: &Hook,
        lease: &HaWriterLease,
        now: SystemTime,
        ttl: Duration,
    ) {
        if lease.node == self.node_id || !self.floored_elsewhere(backend, now, ttl).await {
            return;
        }
        match hook.position().await {
            Ok(p) if p.role == "replica" && !p.detached => {}
            _ => return,
        }
        let (name, key) = (self.service.name, self.service.key);
        if let Err(e) = hook.detach(name, lease.epoch, &lease.node, key).await {
            self.hook_failed("detach", &e);
        }
    }

    /// Every member's last published position and whether it is fresh: inside
    /// the lease ttl and, when the lease record at `lapsed` has ended, written
    /// after that lease's mark. One written before may predate its last commits.
    pub(super) async fn read_positions(
        &self,
        backend: &Arc<dyn StorageBackend>,
        now: SystemTime,
        lapsed: Option<i64>,
        lease_ttl: Duration,
    ) -> Result<Vec<(PositionRecord, bool)>, BackendError> {
        let after = match lapsed {
            None => 0,
            Some(rev) => match backend.get(&lapse_key(self.service.key), 0, false).await?.1 {
                Some(mark) if mark.value == rev.to_string().into_bytes() => mark.mod_revision,
                _ => i64::MAX,
            },
        };
        let prefix = positions_prefix(self.service.key);
        let (_, kvs) = backend.list(&prefix, &prefix_end(&prefix), 0, 0, false).await?;
        Ok(kvs
            .into_iter()
            .filter_map(|kv| {
                let r = serde_json::from_slice::<PositionRecord>(&kv.value).ok()?;
                // The age bound only drops a member that stopped publishing.
                let fresh = kv.mod_revision > after
                    && parse_rfc3339_utc(&r.updated_at)
                        .and_then(|t| now.duration_since(t).ok().or(Some(Duration::ZERO)))
                        .is_some_and(|age| age <= lease_ttl);
                Some((r, fresh))
            })
            .collect())
    }

    pub(super) fn active_members(&self, backend: &Arc<dyn StorageBackend>) -> Vec<String> {
        let live = backend.members();
        if live.len() <= 1 && !self.promotion.members.is_empty() {
            self.promotion.members.clone()
        } else {
            live
        }
    }

    /// Whether an engine that already answers as a primary may take the lapsed
    /// lease: the holder taking its own back must be behind no fresh member, and
    /// any other node must pass the same test as a promotion. `Ok` names the
    /// members it was decided without, `Err` why it may not.
    pub(super) async fn unfit_primary(
        &self,
        backend: &Arc<dyn StorageBackend>,
        lease: &HaWriterLease,
        rev: i64,
        now: SystemTime,
        policy: RuntimePolicy,
    ) -> Result<Vec<String>, String> {
        if self.hook().is_none() {
            return Ok(Vec::new());
        }
        let expires = parse_rfc3339_utc(&lease.expires_at).unwrap_or(UNIX_EPOCH);
        if now < expires + policy.renew_interval {
            return Err("waiting out the old holder's fencing grace".into());
        }
        let records = match self.read_positions(backend, now, Some(rev), policy.lease_ttl).await {
            Ok(r) => r,
            Err(e) => return Err(e.to_string()),
        };
        let members = self.active_members(backend);
        self.unfenced_elsewhere(backend, &members, &records, now, policy.lease_ttl).await?;
        if lease.node == self.node_id {
            behind(&self.node_id, lease.epoch, &members, &records).map_or(Ok(()), Err)?;
        } else {
            eligible(&self.node_id, &lease.node, lease.epoch, &members, &records)?;
        }
        if let Some(why) = self.reporting_soon(&members, &records, now, policy.renew_interval) {
            return Err(why);
        }
        Ok(unread_among(&members, &records))
    }

    /// A member that was publishing a moment ago and has not yet done so since
    /// the lease lapsed: it is alive, so it is read before anything is decided
    /// without it. One that stopped is not waited for past two steps.
    pub(super) fn reporting_soon(
        &self,
        members: &[String],
        records: &[(PositionRecord, bool)],
        now: SystemTime,
        renew: Duration,
    ) -> Option<String> {
        records
            .iter()
            .filter(|(r, fresh)| !fresh && r.node != self.node_id && members.contains(&r.node))
            .find(|(r, _)| {
                parse_rfc3339_utc(&r.updated_at)
                    .is_some_and(|t| now.duration_since(t).unwrap_or_default() < 2 * renew)
            })
            .map(|(r, _)| format!("waiting for member {} to publish since the lease lapsed", r.node))
    }

    /// Whether only members can satisfy the engine's floor: every standby it
    /// names is one, and it feeds no more replicas than there are members
    /// publishing that they are attached.
    async fn only_members(&self, backend: &Arc<dyn StorageBackend>, p: &Position, now: SystemTime, ttl: Duration) -> bool {
        let members = self.active_members(backend);
        if !p.standbys.iter().all(|s| members.contains(s)) {
            return false;
        }
        if p.replicas == 0 {
            return true;
        }
        let Ok(records) = self.read_positions(backend, now, None, ttl).await else { return false };
        let attached = records
            .iter()
            .filter(|(r, fresh)| *fresh && r.node != self.node_id && members.contains(&r.node))
            .filter(|(r, _)| r.role == "replica" && !r.detached && r.linked != Some(false))
            .count();
        p.replicas <= attached as u64
    }

    /// Writes this node's engine position into the quorum, where every member
    /// reads it before deciding who may promote. A hook that does not answer
    /// publishes nothing, so the record goes stale and this node is passed over.
    pub(super) async fn publish_position(
        &self,
        backend: &Arc<dyn StorageBackend>,
        hook: &Hook,
        now: SystemTime,
        ttl: Duration,
    ) {
        let p = match hook.position().await {
            Ok(p) => p,
            Err(e) => return self.hook_failed("position", &e),
        };
        let floor = p.floor && self.only_members(backend, &p, now, ttl).await;
        self.observed(&p, floor);
        let key = format!("{}{}", positions_prefix(self.service.key), self.node_id);
        // No position is unread: the record from before must not stand in for it.
        let Some(position) = p.position else {
            if let Ok((_, Some(kv))) = backend.get(&key, 0, false).await {
                let _ = backend.delete(&key, kv.mod_revision).await;
            }
            return;
        };
        let rec = PositionRecord {
            node: self.node_id.clone(),
            role: p.role,
            position,
            timeline: p.timeline,
            fenced_epoch: p.fenced_epoch,
            ready: p.ready,
            reseeded: p.reseeded,
            detached: p.detached,
            linked: p.linked,
            updated_at: system_time_to_rfc3339(now),
        };
        let Ok(value) = serde_json::to_vec(&rec) else { return };
        match backend.get(&key, 0, false).await {
            Ok((_, None)) => {
                let _ = backend.create(&key, value, 0).await;
            }
            Ok((_, Some(kv))) => {
                let _ = backend.update(&key, value, kv.mod_revision, 0).await;
            }
            Err(_) => {}
        }
    }
}

/// The members with no position that counts.
pub(super) fn unread_among(members: &[String], records: &[(PositionRecord, bool)]) -> Vec<String> {
    members
        .iter()
        .filter(|m| !records.iter().any(|(r, fresh)| *fresh && &r.node == *m))
        .cloned()
        .collect()
}

/// Each member's position as this election reads it, to see which copy is fullest.
pub(super) fn positions_of(members: &[String], records: &[(PositionRecord, bool)]) -> String {
    let said: Vec<String> = members
        .iter()
        .map(|m| match records.iter().find(|(r, fresh)| *fresh && &r.node == m) {
            Some((r, _)) => format!("{m} {} {}", r.role, r.position),
            None => format!("{m} none"),
        })
        .collect();
    format!("positions: {}", said.join(", "))
}

/// What an operator does when every KV copy came back as a replica. The choice
/// of copy is theirs: a restarted copy reports no offset until it links, so the
/// positions alone may not say which is fullest.
pub(super) fn replicas_advice(members: &[String], records: &[(PositionRecord, bool)]) -> String {
    format!(
        "If every copy restarted as a replica, pick the fullest one, run REPLICAOF NO ONE on it, then grant on that \
         node. A copy shown as none restarted and has not linked: compare DBSIZE and its files on disk. {}",
        positions_of(members, records)
    )
}

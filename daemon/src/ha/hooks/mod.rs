// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Per-engine writer hooks for the shared Quasar group.
//!
//! The group decides who writes and mints the fencing epoch; each hook does
//! what only the engine can: report its position, refuse writes below an epoch
//! (`demote`), and become the writer (`promote`). Every call is idempotent and
//! answers 200 only after the effect is verified on the engine itself.
//!
//! - `GET  /position` -> `{role, position, timeline, fenced_epoch, ready, reseeded}`
//! - `POST /demote  {service, epoch, holder, key[, follow]}`
//! - `POST /promote {service, epoch, holder, key}`
//!
//! The fenced epoch is persisted before the engine is touched, so a crash
//! between the two leaves the engine fenced, never writable under a stale epoch.
//!
//! A primary engine that a newer writer supersedes keeps writes that writer never
//! saw. Where the engine cannot follow from there (Postgres), the demote marks the
//! fence record with the engine's timeline (the last one the hook saw, when the
//! engine cannot be read; a timeline nothing can exceed, when it has seen none);
//! the engine reports `reseeded: false` and refuses to promote until it is a
//! standby on a later timeline whose volume was restored from a base backup taken
//! on one. The timeline alone proves nothing: an old primary that replays an
//! archive reaches the new timeline with its own tail still in its files. A promote
//! clears the mark.

mod command;
mod fence;
mod kv;
mod pg;
mod server;
#[cfg(unix)]
pub(super) mod wire;

pub use command::{run_fence, FENCE_USAGE};
pub use fence::{Fence, FenceRecord};
pub use kv::KvBackend;
pub use pg::{writer_addr, FollowTemplate, PgBackend, Sql};
#[allow(unused_imports)]
pub use server::{
    decode_hook_zap_request, encode_hook_zap_request, fence_local, serve, spawn_from_env, HookBind, HookConfig,
    HookHandle, HookOp, DEFAULT_KV_HOOK_URL, DEFAULT_PG_HOOK_URL, MAX_HOOK_ZAP_PAYLOAD,
};

use serde::{Deserialize, Serialize};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use tokio::sync::Mutex;
use tokio::time::{Duration, Instant};

pub type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Primary,
    Replica,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HookError {
    /// Epoch below the persisted fence, or the same epoch from another holder.
    Stale(String),
    /// The engine refused or could not be verified. Fails closed.
    Engine(String),
    /// The operation does not apply to the engine in its current state.
    Unsupported(String),
}

impl HookError {
    pub fn status(&self) -> u16 {
        match self {
            HookError::Stale(_) => 409,
            HookError::Engine(_) => 502,
            HookError::Unsupported(_) => 501,
        }
    }
    pub fn message(&self) -> &str {
        match self {
            HookError::Stale(m) | HookError::Engine(m) | HookError::Unsupported(m) => m,
        }
    }
}

/// What a hook is asked to do. `holder` is the lease holder's node name.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct Call {
    #[serde(default, alias = "domain")]
    pub service: String,
    pub epoch: u64,
    pub holder: String,
    #[serde(default)]
    pub key: String,
    /// `host:port` of the new writer, for a demoted engine that should follow it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub follow: Option<String>,
    /// How long the engine may stay writable without another keepalive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_ms: Option<u64>,
    /// Members whose position a promotion was decided without.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unread: Vec<String>,
    /// For a demote: a replica is told to follow no writer at all.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub detach: bool,
    /// Optional same-host deadline from the local coordinator. The wire
    /// envelope is unchanged for both ZAP/Unix and loopback HTTP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deadline_unix_ms: Option<u64>,
}

impl Call {
    /// When a call that arrives now stops being good. Taken on receipt: the
    /// time spent waiting and opening the engine is not added to the lease.
    fn deadline(&self) -> Result<Instant, HookError> {
        let start = Instant::now();
        let mut ttl = Duration::from_millis(self.ttl_ms.unwrap_or(DEFAULT_TTL_MS).max(1));
        if let Some(ms) = self.deadline_unix_ms {
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
                .map_err(|_| HookError::Engine("invalid local clock".into()))?;
            ttl = ttl.min(Duration::from_millis(ms).saturating_sub(now));
        }
        start.checked_add(ttl).filter(|t| *t > start)
            .ok_or_else(|| HookError::Engine("invalid or expired lease deadline".into()))
    }
}

/// Writable-for-this-long after a promote that names no ttl.
pub const DEFAULT_TTL_MS: u64 = 30_000;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Position {
    pub role: Role,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub position: Option<u64>,
    /// The engine's history, which a promotion forks; `None` for an engine without one.
    pub timeline: Option<u64>,
    pub fenced_epoch: u64,
    pub ready: bool,
    /// False while the engine holds writes a newer writer never saw and has not
    /// been re-seeded from that writer.
    pub reseeded: bool,
    /// Whether a replica's link to its writer is up; `None` where the engine does not tell.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub linked: Option<bool>,
    /// The configured durability floor is on: a write is acknowledged only with a replica.
    pub floor: bool,
    /// The engine reads as fenced: it acknowledges no write.
    pub sealed: bool,
    /// A replica configured to follow no writer.
    pub detached: bool,
    /// The standby names a commit waits for, where the engine names them.
    pub standbys: Vec<String>,
    /// How many replicas are attached, where the engine only counts them.
    pub replicas: u64,
}

/// Source metadata read from `backup_label.old` on a Postgres volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackupLabel {
    /// Volume restored via `pg_basebackup` / streaming base backup with explicit `START TIMELINE`.
    BaseBackup { timeline: u64 },
    /// Volume resynchronized via `pg_rewind`: records the divergence ancestor timeline
    /// from `START WAL LOCATION (file <8-hex-tli>...)` and optional `START TIME` UNIX seconds.
    Rewind {
        branch_timeline: u64,
        started_at_unix: Option<u64>,
    },
}

fn unix_now_secs() -> Option<u64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
}

/// What one reading of the engine says, all of it from the same reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reading {
    pub role: Role,
    /// `None` when the engine cannot say how far its data goes, which is
    /// unread to every member, never a small number.
    pub position: Option<u64>,
    /// The engine's history, which a promotion forks; `None` for an engine without one.
    pub timeline: Option<u64>,
    /// Whether a replica's link to its writer is up; `None` where the engine does not tell.
    pub linked: Option<bool>,
    pub floor: bool,
    pub sealed: bool,
    pub detached: bool,
    pub standbys: Vec<String>,
    pub replicas: u64,
}

/// The engine-specific primitives. Each verifies its own effect before returning.
pub trait Backend: Send + Sync {
    fn role_position(&self) -> BoxFut<'_, Result<Reading, HookError>>;
    /// Whether a primary that a newer writer supersedes keeps a tail it cannot
    /// shed by following, so it must be re-seeded before it may write again.
    fn reseed_on_demotion(&self) -> bool;
    /// Source backup/rewind metadata read from the volume label (`backup_label.old`),
    /// or `None` when the volume has none.
    fn restored_from(&self) -> BoxFut<'_, Result<Option<BackupLabel>, HookError>>;
    /// Combined single-round-trip position + backup-label query used when `reseed_above` is set.
    fn role_position_and_backup(
        &self,
    ) -> BoxFut<'_, Result<(Reading, Result<Option<BackupLabel>, HookError>), HookError>> {
        Box::pin(async move {
            let reading = self.role_position().await?;
            let backup = self.restored_from().await;
            Ok((reading, backup))
        })
    }
    /// Refuse every write and drop writers. Returns once a write is refused.
    fn fence_writes(&self) -> BoxFut<'_, Result<(), HookError>>;
    /// Become a writable primary. Returns once the engine is a primary that accepts writes.
    fn make_writable<'a>(&'a self, call: &'a Call) -> BoxFut<'a, Result<(), HookError>>;
    /// Stop following any writer, and stay that way until told to follow one.
    /// Returns once the engine reports it.
    fn detach(&self) -> BoxFut<'_, Result<(), HookError>>;
    /// Follow a new writer.
    fn follow<'a>(&'a self, addr: &'a str) -> BoxFut<'a, Result<(), HookError>>;
}

pub struct Hook<B: Backend> {
    node: String,
    fence: Fence,
    backend: B,
    gate: Mutex<()>,
    ready: AtomicBool,
    /// The newest timeline the hook has seen the engine on; 0 when it has seen none.
    seen: AtomicU64,
    /// The engine is writable only until this instant; `None` means fenced.
    until: std::sync::Mutex<Option<Instant>>,
    /// hanzod is stopping: nothing opens the engine again.
    retired: AtomicBool,
    /// An open began and did not complete: the engine may be writable without its floor.
    half_open: AtomicBool,
}

impl<B: Backend> Hook<B> {
    pub fn new(node: impl Into<String>, fence: Fence, backend: B) -> Self {
        Hook { node: node.into(), fence, backend, gate: Mutex::new(()), ready: AtomicBool::new(true), seen: AtomicU64::new(0), until: std::sync::Mutex::new(None), retired: AtomicBool::new(false), half_open: AtomicBool::new(false) }
    }

    /// Start fenced. A hook that has just started knows no lease; the engine is
    /// read-only until a promote or a keepalive says this node holds it.
    pub async fn init(&self) -> Result<(), HookError> {
        self.read_fence()?;
        self.backend.fence_writes().await?;
        *self.until.lock().unwrap() = None;
        Ok(())
    }

    // Never grant a fresh TTL after waiting on the gate or engine. Keep
    // the watchdog armed for retry even if immediate re-fencing fails. An
    // open that fails part way may leave the engine writable without its
    // floor, so it is fenced again and reads as floorless until one completes.
    async fn authorize(&self, call: &Call, deadline: Instant, reopen: bool) -> Result<(), HookError> {
        if Instant::now() >= deadline {
            return Err(HookError::Engine("lease expired before engine authorization".into()));
        }
        if reopen {
            // Cancellation during an engine transition must leave a retry due.
            *self.until.lock().unwrap() = Some(Instant::now());
            self.half_open.store(true, Ordering::SeqCst);
            if let Err(e) = self.backend.make_writable(call).await {
                match self.backend.fence_writes().await {
                    Ok(()) => *self.until.lock().unwrap() = None,
                    Err(f) => eprintln!("hanzod ha hook: not fenced after a failed open: {}", f.message()),
                }
                return Err(e);
            }
            self.half_open.store(false, Ordering::SeqCst);
        }
        *self.until.lock().unwrap() = Some(deadline);
        if Instant::now() >= deadline {
            self.backend.fence_writes().await?;
            *self.until.lock().unwrap() = None;
            return Err(HookError::Engine("lease expired during engine authorization".into()));
        }
        Ok(())
    }

    /// The dead-man switch: fence once the last keepalive's ttl has lapsed.
    pub async fn watchdog(&self) -> Result<bool, HookError> {
        let lapsed = matches!(*self.until.lock().unwrap(), Some(t) if Instant::now() >= t);
        if !lapsed {
            return Ok(false);
        }
        let _g = self.gate.lock().await;
        // Re-check under the gate: a keepalive may have landed while waiting.
        if !matches!(*self.until.lock().unwrap(), Some(t) if Instant::now() >= t) {
            return Ok(false);
        }
        self.backend.fence_writes().await?;
        *self.until.lock().unwrap() = None;
        Ok(true)
    }

    /// Called on an orderly stop, after which nothing is left to fence this
    /// engine: fenced now if this node holds the lease, or if the engine is open
    /// or a fence is still due, whoever the record names. On failure the
    /// dead-man switch stays armed and the call may be repeated.
    pub async fn retire(&self) -> Result<(), HookError> {
        self.retired.store(true, Ordering::SeqCst);
        let _g = self.gate.lock().await;
        if self.read_fence()?.holder != self.node && self.until.lock().unwrap().is_none() {
            return Ok(());
        }
        self.backend.fence_writes().await?;
        *self.until.lock().unwrap() = None;
        Ok(())
    }

    fn refuse_if_retired(&self) -> Result<(), HookError> {
        if self.retired.load(Ordering::SeqCst) {
            return Err(HookError::Engine("hanzod is stopping; the engine stays fenced".into()));
        }
        Ok(())
    }

    /// Renew the writer's lease on the engine. Only the holder of the current
    /// epoch may; a lapsed engine reopens here, and any other epoch needs a promote.
    pub async fn keepalive(&self, call: &Call) -> Result<Position, HookError> {
        let deadline = call.deadline()?;
        let _g = self.gate.lock().await;
        let rec = self.read_fence()?;
        if call.epoch < rec.epoch {
            return Err(HookError::Stale(format!("epoch {} is below fenced epoch {}", call.epoch, rec.epoch)));
        }
        if call.epoch > rec.epoch || rec.holder != call.holder || call.holder != self.node {
            return Err(HookError::Stale(format!(
                "epoch {} held by {:?} is not promoted here; promote first",
                call.epoch, call.holder
            )));
        }
        // Lapsed and not yet fenced is not open: it is opened again.
        let unfenced = *self.until.lock().unwrap();
        // A stopping hook that has fenced answers the holder without reopening:
        // the caller learns the engine is safe. One that could not is an error.
        if self.retired.load(Ordering::SeqCst) {
            if unfenced.is_some() {
                self.refuse_if_retired()?;
            }
            drop(_g);
            return self.position().await;
        }
        let was_open = unfenced.is_some_and(|t| t > Instant::now()) && !self.half_open.load(Ordering::SeqCst);
        self.authorize(call, deadline, !was_open).await?;
        drop(_g);
        self.position().await
    }

    pub async fn position(&self) -> Result<Position, HookError> {
        let rec = self.fence.read().map_err(|e| HookError::Engine(format!("fence unreadable: {e}")))?;
        let (reading, reseeded) = if rec.reseed_above.is_some() {
            let (reading, backup) = self.backend.role_position_and_backup().await?;
            let reseeded = evaluate_reseeded(&rec, reading.role, reading.timeline, backup);
            (reading, reseeded)
        } else {
            (self.backend.role_position().await?, true)
        };
        self.observe(reading.timeline);
        let Reading { role, position, timeline, linked, floor, sealed, detached, standbys, replicas } = reading;
        Ok(Position {
            linked: linked.filter(|_| role == Role::Replica),
            role,
            position,
            timeline,
            fenced_epoch: rec.epoch,
            ready: self.ready.load(Ordering::SeqCst),
            reseeded,
            floor: floor && !self.half_open.load(Ordering::SeqCst),
            sealed,
            detached: detached && role == Role::Replica,
            standbys,
            replicas,
        })
    }

    /// Answers whether the fence took. The engine is read back afterwards where
    /// it can be, and a read that fails says nothing against the fence.
    pub async fn demote(&self, call: &Call) -> Result<Option<Position>, HookError> {
        let _g = self.gate.lock().await;
        self.ready.store(false, Ordering::SeqCst);
        let r = self.demote_locked(call).await;
        self.ready.store(true, Ordering::SeqCst);
        drop(_g);
        r?;
        Ok(self.position().await.ok())
    }

    async fn demote_locked(&self, call: &Call) -> Result<(), HookError> {
        let rec = self.read_fence()?;
        if call.epoch < rec.epoch {
            return Err(HookError::Stale(format!("epoch {} is below fenced epoch {}", call.epoch, rec.epoch)));
        }
        // Once a demotion is accepted, any error or cancellation leaves an
        // immediate fence due. A stale request above must not arm it, and a
        // retry must never move an already elapsed deadline forward.
        {
            let mut until = self.until.lock().unwrap();
            let now = Instant::now();
            *until = Some(until.map_or(now, |previous| previous.min(now)));
        }
        // Persist first: if the engine step fails the fence still stands.
        let reseed_above = self.superseded(&rec, call).await;
        let fenced_at_unix = match reseed_above {
            None => None,
            Some(_) if rec.reseed_above.is_some() && rec.reseed_above == reseed_above => rec.fenced_at_unix,
            Some(_) => unix_now_secs(),
        };
        self.fence
            .persist(FenceRecord {
                epoch: call.epoch,
                holder: call.holder.clone(),
                reseed_above,
                fenced_at_unix,
                unread: if call.epoch == rec.epoch { rec.unread.clone() } else { Vec::new() },
            })
            .map_err(|e| HookError::Engine(format!("fence not persisted: {e}")))?;
        self.backend.fence_writes().await?;
        *self.until.lock().unwrap() = None;
        if call.detach && self.backend.role_position().await?.role == Role::Replica {
            self.backend.detach().await?;
        }
        if let Some(addr) = call.follow.as_deref().filter(|_| call.holder != self.node) {
            self.backend.follow(addr).await?;
        }
        Ok(())
    }

    /// The mark a demote leaves. A primary that another node's lease supersedes
    /// holds writes the new writer never saw, so it is marked with its timeline
    /// (the larger of that and any earlier mark); a standby holds none. An engine
    /// that cannot be read is marked with the last timeline the hook saw it on, and
    /// with one nothing can exceed when the hook has seen none.
    async fn superseded(&self, rec: &FenceRecord, call: &Call) -> Option<u64> {
        if call.holder == self.node || !self.backend.reseed_on_demotion() {
            return rec.reseed_above;
        }
        let on = match self.backend.role_position().await {
            Ok(Reading { role: Role::Replica, .. }) => return rec.reseed_above,
            Ok(Reading { timeline, .. }) => {
                self.observe(timeline);
                timeline
            }
            Err(_) => None,
        };
        let known = Some(self.seen.load(Ordering::SeqCst)).filter(|t| *t > 0);
        Some(rec.reseed_above.map_or(0, threshold).max(on.or(known).unwrap_or(UNPROVABLE)))
    }

    fn observe(&self, timeline: Option<u64>) {
        if let Some(t) = timeline {
            self.seen.fetch_max(t, Ordering::SeqCst);
        }
    }

    pub async fn promote(&self, call: &Call) -> Result<Position, HookError> {
        let deadline = call.deadline()?;
        let _g = self.gate.lock().await;
        self.ready.store(false, Ordering::SeqCst);
        let r = self.promote_locked(call, deadline).await;
        self.ready.store(true, Ordering::SeqCst);
        drop(_g);
        r?;
        self.position().await
    }

    async fn promote_locked(&self, call: &Call, deadline: Instant) -> Result<(), HookError> {
        let rec = self.read_fence()?;
        if call.epoch < rec.epoch {
            return Err(HookError::Stale(format!("epoch {} is below fenced epoch {}", call.epoch, rec.epoch)));
        }
        if call.epoch == rec.epoch && !rec.holder.is_empty() && rec.holder != call.holder {
            return Err(HookError::Stale(format!(
                "epoch {} is already held by {}, not {}",
                call.epoch, rec.holder, call.holder
            )));
        }
        if call.holder != self.node {
            return Err(HookError::Stale(format!("this node is {}, not {}", self.node, call.holder)));
        }
        self.refuse_if_retired()?;
        if rec.reseed_above.is_some() {
            let (reading, backup) = self.backend.role_position_and_backup().await?;
            if !evaluate_reseeded(&rec, reading.role, reading.timeline, backup) {
                return Err(HookError::Unsupported(
                    "this engine was superseded by a newer writer and must be re-seeded from it before it promotes".into(),
                ));
            }
        }
        if Instant::now() >= deadline {
            return Err(HookError::Engine("lease expired before promotion".into()));
        }
        self.fence
            .persist(FenceRecord {
                epoch: call.epoch,
                holder: call.holder.clone(),
                reseed_above: None,
                fenced_at_unix: None,
                // A promote repeated at its epoch does not forget what the first one said.
                unread: if call.unread.is_empty() && call.epoch == rec.epoch {
                    rec.unread.clone()
                } else {
                    call.unread.clone()
                },
            })
            .map_err(|e| HookError::Engine(format!("fence not persisted: {e}")))?;
        // position() observes the timeline after releasing the gate. Never
        // hold up the watchdog on an extra diagnostic query.
        self.authorize(call, deadline, true).await
    }

    fn read_fence(&self) -> Result<FenceRecord, HookError> {
        self.fence.read().map_err(|e| HookError::Engine(format!("fence unreadable: {e}")))
    }
}

/// The mark of an engine whose timeline was never known: no timeline is later than it.
const UNPROVABLE: u64 = u64::MAX;

/// A timeline is never 0, so a mark of 0 (an older hanzod's mark of an engine it could not
/// read) is a mark of an unknown timeline.
fn threshold(mark: u64) -> u64 {
    if mark == 0 {
        UNPROVABLE
    } else {
        mark
    }
}

/// An unmarked engine has nothing to shed. A marked one is re-seeded once it is a
/// standby on a timeline later than the mark whose volume was restored from a base
/// backup taken on a later timeline OR resynchronized via `pg_rewind` (with `START TIME`
/// at/after the fence, or for legacy fence files without `fenced_at_unix`, with common
/// divergence ancestor timeline `branch_timeline >= mark`). An engine that cannot say is not.
fn evaluate_reseeded(
    rec: &FenceRecord,
    role: Role,
    timeline: Option<u64>,
    backup: Result<Option<BackupLabel>, HookError>,
) -> bool {
    let Some(mark) = rec.reseed_above.map(threshold) else {
        return true;
    };
    let Some(cur_tli) = timeline.filter(|&t| t > mark) else {
        return false;
    };
    if role != Role::Replica {
        return false;
    }
    match backup {
        Ok(Some(BackupLabel::BaseBackup { timeline })) => timeline > mark,
        Ok(Some(BackupLabel::Rewind { branch_timeline, started_at_unix })) => {
            if branch_timeline > cur_tli {
                return false;
            }
            match (rec.fenced_at_unix, started_at_unix) {
                // Allow 1s sub-second truncation margin between SystemTime::now() and pg_rewind START TIME.
                (Some(fenced_at), Some(started_at)) => started_at + 1 >= fenced_at,
                (Some(_), None) | (None, _) => branch_timeline >= mark,
            }
        }
        Ok(None) => false,
        Err(e) => {
            crate::proc::rate_limited_eprintln(
                "ha.hook.restored_from",
                &format!("hanzod ha hook: cannot tell whether the volume was re-seeded: {}", e.message()),
            );
            false
        }
    }
}

/// What the HTTP surface needs, so one server serves any engine.
pub trait Api: Send + Sync {
    /// Refuse every write, whatever the fence record says.
    fn fence(&self) -> BoxFut<'_, Result<(), HookError>>;
    fn init(&self) -> BoxFut<'_, Result<(), HookError>>;
    fn position(&self) -> BoxFut<'_, Result<Position, HookError>>;
    fn demote<'a>(&'a self, c: &'a Call) -> BoxFut<'a, Result<Option<Position>, HookError>>;
    fn promote<'a>(&'a self, c: &'a Call) -> BoxFut<'a, Result<Position, HookError>>;
    fn keepalive<'a>(&'a self, c: &'a Call) -> BoxFut<'a, Result<Position, HookError>>;
    fn watchdog(&self) -> BoxFut<'_, Result<bool, HookError>>;
    fn retire(&self) -> BoxFut<'_, Result<(), HookError>>;
}

impl<B: Backend> Api for Hook<B> {
    fn fence(&self) -> BoxFut<'_, Result<(), HookError>> {
        self.backend.fence_writes()
    }
    fn init(&self) -> BoxFut<'_, Result<(), HookError>> {
        Box::pin(Hook::init(self))
    }
    fn position(&self) -> BoxFut<'_, Result<Position, HookError>> {
        Box::pin(Hook::position(self))
    }
    fn demote<'a>(&'a self, c: &'a Call) -> BoxFut<'a, Result<Option<Position>, HookError>> {
        Box::pin(Hook::demote(self, c))
    }
    fn promote<'a>(&'a self, c: &'a Call) -> BoxFut<'a, Result<Position, HookError>> {
        Box::pin(Hook::promote(self, c))
    }
    fn keepalive<'a>(&'a self, c: &'a Call) -> BoxFut<'a, Result<Position, HookError>> {
        Box::pin(Hook::keepalive(self, c))
    }
    fn watchdog(&self) -> BoxFut<'_, Result<bool, HookError>> {
        Box::pin(Hook::watchdog(self))
    }
    fn retire(&self) -> BoxFut<'_, Result<(), HookError>> {
        Box::pin(Hook::retire(self))
    }
}

/// The fake Postgres and the hook server, for tests that drive real hooks
/// from the lease coordinator.
#[cfg(test)]
pub(crate) mod fixture {
    pub(crate) use super::pg::tests::{fake, follow, Fake};
    pub(crate) use super::kv::tests::{fake as kv, FakeKv};
    pub(crate) use super::server::serve_on;
}

#[cfg(test)]
mod tests;

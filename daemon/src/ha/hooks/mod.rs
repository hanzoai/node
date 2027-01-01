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

mod fence;
mod kv;
mod pg;
mod server;
#[cfg(unix)]
pub(super) mod wire;

pub use fence::{Fence, FenceRecord};
pub use kv::KvBackend;
pub use pg::{ensure_same_arch_for_physical, writer_addr, FollowTemplate, PgBackend, Sql};
#[allow(unused_imports)]
pub use server::{
    decode_hook_zap_request, encode_hook_zap_request, serve, spawn_from_env, HookBind, HookConfig,
    HookHandle, HookOp, DEFAULT_KV_HOOK_URL, DEFAULT_PG_HOOK_URL, MAX_HOOK_ZAP_PAYLOAD,
};

use serde::{Deserialize, Serialize};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use tokio::sync::Mutex;
use tokio::time::{Duration, Instant};

pub type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Normalize CPU architecture strings across Rust (`aarch64`/`x86_64`) and Go
/// (`arm64`/`amd64`) into canonical `"arm64"` / `"amd64"` labels.
pub fn normalize_arch(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" => String::new(),
        "arm64" | "aarch64" => "arm64".to_string(),
        "amd64" | "x86_64" | "x64" => "amd64".to_string(),
        other => other.to_string(),
    }
}

/// Normalized CPU architecture of the current `hanzod` process (`"arm64"` or `"amd64"`).
pub fn local_arch() -> String {
    normalize_arch(std::env::consts::ARCH)
}

/// True when both `writer_arch` and `local_arch` are known and distinct.
/// Physical PostgreSQL replication (`primary_conninfo` / `standby.signal` / `pg_rewind`)
/// is strictly forbidden across distinct CPU architectures.
pub fn is_cross_arch(writer_arch: Option<&str>, local_arch: &str) -> bool {
    let Some(writer) = writer_arch.map(normalize_arch).filter(|s| !s.is_empty()) else {
        return false;
    };
    let local = normalize_arch(local_arch);
    !local.is_empty() && writer != local
}

/// Replication mode used by a PostgreSQL HA hook.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ReplicationMode {
    #[default]
    Physical,
    Logical,
}

impl ReplicationMode {
    fn require_physical(self) -> Result<(), HookError> {
        match self {
            Self::Physical => Ok(()),
            Self::Logical => Err(HookError::Unsupported(
                "logical replication does not establish database and DDL parity for writer authority".into(),
            )),
        }
    }
}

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
    /// Optional same-host deadline from the local coordinator. The wire
    /// envelope is unchanged for both ZAP/Unix and loopback HTTP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deadline_unix_ms: Option<u64>,
    /// Optional normalized CPU architecture (`"arm64"` / `"amd64"`) of the writer/holder.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
}

impl Call {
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
    pub position: u64,
    /// The engine's history, which a promotion forks; `None` for an engine without one.
    pub timeline: Option<u64>,
    pub fenced_epoch: u64,
    pub ready: bool,
    /// False while the engine holds writes a newer writer never saw and has not
    /// been re-seeded from that writer.
    pub reseeded: bool,
    /// Normalized CPU architecture of this engine host (`"arm64"` / `"amd64"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    /// Active replication mode (`physical` for same-arch streaming, `logical` for cross-arch).
    #[serde(default)]
    pub replication_mode: ReplicationMode,
    /// Aggregate logical replication lag in bytes when running in `ReplicationMode::Logical`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logical_lag_bytes: Option<u64>,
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

/// The engine-specific primitives. Each verifies its own effect before returning.
pub trait Backend: Send + Sync {
    fn role_position(&self) -> BoxFut<'_, Result<(Role, u64, Option<u64>), HookError>>;
    /// Whether a primary that a newer writer supersedes keeps a tail it cannot
    /// shed by following, so it must be re-seeded before it may write again.
    fn reseed_on_demotion(&self) -> bool;
    /// Source backup/rewind metadata read from the volume label (`backup_label.old`),
    /// or `None` when the volume has none.
    fn restored_from(&self) -> BoxFut<'_, Result<Option<BackupLabel>, HookError>>;
    /// Combined single-round-trip position + backup-label query used when `reseed_above` is set.
    fn role_position_and_backup(
        &self,
    ) -> BoxFut<'_, Result<(Role, u64, Option<u64>, Result<Option<BackupLabel>, HookError>), HookError>> {
        Box::pin(async move {
            let (role, position, timeline) = self.role_position().await?;
            let backup = self.restored_from().await;
            Ok((role, position, timeline, backup))
        })
    }
    /// Refuse every write and drop writers. Returns once a write is refused.
    fn fence_writes(&self) -> BoxFut<'_, Result<(), HookError>>;
    /// Become a writable primary. Returns once the engine is a primary that accepts writes.
    fn make_writable<'a>(&'a self, call: &'a Call) -> BoxFut<'a, Result<(), HookError>>;
    /// Follow a new writer.
    fn follow<'a>(&'a self, addr: &'a str) -> BoxFut<'a, Result<(), HookError>>;
    /// Normalized CPU architecture of the host running this engine.
    fn local_arch(&self) -> String {
        local_arch()
    }
    /// Current replication mode (`Physical` vs `Logical`).
    fn replication_mode(&self) -> ReplicationMode {
        ReplicationMode::Physical
    }
    /// Aggregate logical replication lag in bytes when in `ReplicationMode::Logical`.
    fn logical_lag_bytes(&self) -> Option<u64> {
        None
    }
    /// Follow a new writer, carrying the writer's optional normalized CPU architecture.
    /// Backends that cannot replicate physically across CPU architectures (PostgreSQL)
    /// MUST refuse physical `primary_conninfo` / `standby.signal` / `pg_rewind` and use
    /// `ReplicationMode::Logical` instead.
    fn follow_with_arch<'a>(
        &'a self,
        addr: &'a str,
        writer_arch: Option<&'a str>,
    ) -> BoxFut<'a, Result<(), HookError>> {
        let _ = writer_arch;
        self.follow(addr)
    }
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
    /// This hook took over a lease it did not grant: the next keepalive makes
    /// the engine writable again rather than believe that it still is.
    resumed: AtomicBool,
}

impl<B: Backend> Hook<B> {
    pub fn new(node: impl Into<String>, fence: Fence, backend: B) -> Self {
        Hook { node: node.into(), fence, backend, gate: Mutex::new(()), ready: AtomicBool::new(true), seen: AtomicU64::new(0), until: std::sync::Mutex::new(None), resumed: AtomicBool::new(false) }
    }

    /// Start under the lease the last hook held, when it has not lapsed: the
    /// engine kept its clients while hanzod restarted, and the watchdog fences it
    /// when that lease ends. With no such lease start fenced; the engine is
    /// read-only until a promote or a keepalive says this node holds it.
    pub async fn init(&self) -> Result<(), HookError> {
        let rec = self.read_fence()?;
        if rec.holder == self.node && rec.reseed_above.is_none() {
            if let Some(left) = self.fence.leased(rec.epoch) {
                self.resumed.store(true, Ordering::SeqCst);
                *self.until.lock().unwrap() = Some(Instant::now() + left);
                return Ok(());
            }
        }
        self.fence_engine().await
    }

    async fn fence_engine(&self) -> Result<(), HookError> {
        self.fence.release();
        self.backend.fence_writes().await?;
        *self.until.lock().unwrap() = None;
        Ok(())
    }

    // Never grant a fresh TTL after waiting on the gate or engine. Keep
    // the watchdog armed for retry even if immediate re-fencing fails.
    async fn authorize(&self, call: &Call, deadline: Instant, reopen: bool) -> Result<(), HookError> {
        if Instant::now() >= deadline {
            return Err(HookError::Engine("lease expired before engine authorization".into()));
        }
        if reopen {
            // Cancellation during an engine transition must leave a retry due.
            *self.until.lock().unwrap() = Some(Instant::now());
            if let Err(e) = self.backend.make_writable(call).await {
                self.fence_engine().await?;
                return Err(e);
            }
        }
        *self.until.lock().unwrap() = Some(deadline);
        if Instant::now() >= deadline {
            self.fence_engine().await?;
            return Err(HookError::Engine("lease expired during engine authorization".into()));
        }
        self.fence.lease(call.epoch, deadline.saturating_duration_since(Instant::now()));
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
        self.fence_engine().await?;
        Ok(true)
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
        self.backend.replication_mode().require_physical()?;
        if rec.reseed_above.is_some() {
            return Err(HookError::Unsupported("keepalive cannot clear a reseed fence".into()));
        }
        let was_open = self.until.lock().unwrap().is_some_and(|t| t > Instant::now());
        let resumed = self.resumed.swap(false, Ordering::SeqCst);
        self.authorize(call, deadline, !was_open || resumed).await?;
        drop(_g);
        self.position().await
    }

    pub async fn position(&self) -> Result<Position, HookError> {
        let rec = self.fence.read().map_err(|e| HookError::Engine(format!("fence unreadable: {e}")))?;
        let mode = self.backend.replication_mode();
        let (role, position, timeline, reseeded) = if mode == ReplicationMode::Logical {
            // A subscriber's receive position cannot establish physical replay.
            let (role, position, timeline) = self.backend.role_position().await?;
            (role, position, timeline, false)
        } else if rec.reseed_above.is_some() {
            let (role, position, timeline, backup) = self.backend.role_position_and_backup().await?;
            self.observe(timeline);
            let reseeded = evaluate_reseeded(&rec, role, timeline, backup);
            (role, position, timeline, reseeded)
        } else {
            let (role, position, timeline) = self.backend.role_position().await?;
            self.observe(timeline);
            (role, position, timeline, true)
        };
        let arch = self.backend.local_arch();
        Ok(Position {
            role,
            position,
            timeline,
            fenced_epoch: rec.epoch,
            ready: mode == ReplicationMode::Physical && self.ready.load(Ordering::SeqCst),
            reseeded,
            arch: (!arch.is_empty()).then_some(arch),
            replication_mode: mode,
            logical_lag_bytes: self.backend.logical_lag_bytes(),
        })
    }

    pub async fn demote(&self, call: &Call) -> Result<Position, HookError> {
        let _g = self.gate.lock().await;
        self.ready.store(false, Ordering::SeqCst);
        let r = self.demote_locked(call).await;
        self.ready.store(true, Ordering::SeqCst);
        drop(_g);
        r?;
        self.position().await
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
            })
            .map_err(|e| HookError::Engine(format!("fence not persisted: {e}")))?;
        self.fence_engine().await?;
        if let Some(addr) = call.follow.as_deref().filter(|_| call.holder != self.node) {
            self.backend.follow_with_arch(addr, call.arch.as_deref()).await?;
        }
        Ok(())
    }

    /// The mark a demote leaves. A primary that another node's lease supersedes
    /// holds writes the new writer never saw, so it is marked with its timeline
    /// (the larger of that and any earlier mark); a standby holds none. An engine
    /// that cannot be read is marked with the last timeline the hook saw it on, and
    /// with one nothing can exceed when the hook has seen none.
    ///
    /// Logical follow cannot erase a previous fence. Without a comparable
    /// physical timeline keep an unprovable mark across process restarts.
    async fn superseded(&self, rec: &FenceRecord, call: &Call) -> Option<u64> {
        if call.holder == self.node || !self.backend.reseed_on_demotion() {
            return rec.reseed_above;
        }
        if self.backend.replication_mode() == ReplicationMode::Logical
            || is_cross_arch(call.arch.as_deref(), &self.backend.local_arch())
        {
            return rec.reseed_above.or(Some(UNPROVABLE));
        }
        let on = match self.backend.role_position().await {
            Ok((Role::Replica, ..)) => return rec.reseed_above,
            Ok((Role::Primary, _, timeline)) => {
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
        self.backend.replication_mode().require_physical()?;
        if rec.reseed_above.is_some() {
            let (role, _, timeline, backup) = self.backend.role_position_and_backup().await?;
            if !evaluate_reseeded(&rec, role, timeline, backup) {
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
    fn init(&self) -> BoxFut<'_, Result<(), HookError>>;
    fn position(&self) -> BoxFut<'_, Result<Position, HookError>>;
    fn demote<'a>(&'a self, c: &'a Call) -> BoxFut<'a, Result<Position, HookError>>;
    fn promote<'a>(&'a self, c: &'a Call) -> BoxFut<'a, Result<Position, HookError>>;
    fn keepalive<'a>(&'a self, c: &'a Call) -> BoxFut<'a, Result<Position, HookError>>;
    fn watchdog(&self) -> BoxFut<'_, Result<bool, HookError>>;
}

impl<B: Backend> Api for Hook<B> {
    fn init(&self) -> BoxFut<'_, Result<(), HookError>> {
        Box::pin(Hook::init(self))
    }
    fn position(&self) -> BoxFut<'_, Result<Position, HookError>> {
        Box::pin(Hook::position(self))
    }
    fn demote<'a>(&'a self, c: &'a Call) -> BoxFut<'a, Result<Position, HookError>> {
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
}

/// The fake Postgres and the hook server, for tests that drive real hooks
/// from the lease coordinator.
#[cfg(test)]
pub(crate) mod fixture {
    pub(crate) use super::pg::tests::{fake, Fake};
    pub(crate) use super::server::serve_on;
}

#[cfg(test)]
mod tests {
    use super::kv::tests as kvt;
    use super::pg::tests as pgt;
    use super::*;

    fn call(epoch: u64, holder: &str) -> Call {
        Call { service: "kv".into(), epoch, holder: holder.into(), key: "/hanzo/ha/kv/master".into(), follow: None, ttl_ms: Some(10_000), deadline_unix_ms: None, arch: None }
    }

    async fn kv_hook(node: &str, master: bool, offset: u64) -> (Hook<KvBackend>, std::sync::Arc<std::sync::Mutex<kvt::FakeKv>>, tempfile::TempDir) {
        let d = tempfile::tempdir().unwrap();
        let (addr, st) = kvt::fake(master, offset).await;
        let h = Hook::new(node, Fence::new(d.path().join("fence")), KvBackend::new(addr, None, 1));
        (h, st, d)
    }

    #[tokio::test]
    async fn kv_promote_makes_a_replica_the_writer_at_the_epoch() {
        let (h, st, _d) = kv_hook("evo", false, 100).await;
        let p = h.promote(&call(7, "evo")).await.unwrap();
        assert_eq!((p.role, p.fenced_epoch, p.ready), (Role::Primary, 7, true));
        let s = st.lock().unwrap();
        assert_eq!(s.min_replicas, 1);
        assert_eq!(s.data.get("hanzo:fenced_epoch").map(String::as_str), Some("7:evo"));
    }

    #[tokio::test]
    async fn kv_promote_is_idempotent_and_refuses_stale_or_foreign_epochs() {
        let (h, _st, _d) = kv_hook("evo", false, 100).await;
        h.promote(&call(7, "evo")).await.unwrap();
        h.promote(&call(7, "evo")).await.unwrap(); // same call, still 200
        assert_eq!(h.promote(&call(6, "evo")).await.unwrap_err().status(), 409);
        assert_eq!(h.promote(&call(7, "dgx")).await.unwrap_err().status(), 409);
        h.promote(&call(8, "evo")).await.unwrap();
    }

    #[tokio::test]
    async fn kv_demote_refuses_writes_and_a_stale_promote_cannot_undo_it() {
        let (h, st, _d) = kv_hook("dgx", true, 500).await;
        let mut c = call(9, "evo");
        c.follow = Some("10.0.0.57:6380".into());
        let p = h.demote(&c).await.unwrap();
        assert_eq!(p.fenced_epoch, 9);
        {
            let s = st.lock().unwrap();
            assert_eq!(s.following.as_deref(), Some("10.0.0.57:6380"));
        }
        // The old writer's own stale epoch cannot reopen the engine.
        assert_eq!(h.promote(&call(8, "dgx")).await.unwrap_err().status(), 409);
        assert_eq!(h.promote(&call(9, "dgx")).await.unwrap_err().status(), 409);
        assert!(st.lock().unwrap().following.is_some());
    }

    #[tokio::test]
    async fn kv_demote_fences_before_it_returns() {
        let (h, st, _d) = kv_hook("dgx", true, 500).await;
        h.demote(&call(3, "evo")).await.unwrap();
        assert_eq!(st.lock().unwrap().min_replicas, 99);
        assert!(st.lock().unwrap().data.get("hanzo:fence_probe").is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn failed_demote_keeps_the_watchdog_due_until_fencing_succeeds() {
        let (h, pg, _d) = pg_hook("evo", true, 100);
        h.promote(&call(7, "evo")).await.unwrap();
        let original = *h.until.lock().unwrap();
        assert_eq!(h.demote(&call(6, "van")).await.unwrap_err().status(), 409);
        assert_eq!(*h.until.lock().unwrap(), original);
        pg.0.lock().unwrap().down = true;
        assert!(h.demote(&call(8, "van")).await.is_err());
        let due = h.until.lock().unwrap().expect("demotion must leave a retry due");
        assert!(due <= Instant::now() && due <= original.unwrap());
        assert!(h.watchdog().await.is_err());
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(h.demote(&call(8, "van")).await.is_err());
        assert_eq!(*h.until.lock().unwrap(), Some(due));
        assert_eq!(h.keepalive(&call(7, "evo")).await.unwrap_err().status(), 409);
        pg.0.lock().unwrap().down = false;
        assert!(h.watchdog().await.unwrap());
        assert_eq!(pg.0.lock().unwrap().live["default_transaction_read_only"], "on");
        assert!(!h.watchdog().await.unwrap());
    }

    #[tokio::test]
    async fn cancelling_demote_releases_a_waiting_watchdog_to_retry() {
        struct PausedFence(AtomicU64);
        impl Backend for PausedFence {
            fn role_position(&self) -> BoxFut<'_, Result<(Role, u64, Option<u64>), HookError>> {
                Box::pin(async { Ok((Role::Primary, 1, None)) })
            }
            fn reseed_on_demotion(&self) -> bool { false }
            fn restored_from(&self) -> BoxFut<'_, Result<Option<BackupLabel>, HookError>> {
                Box::pin(async { Ok(None) })
            }
            fn fence_writes(&self) -> BoxFut<'_, Result<(), HookError>> {
                Box::pin(async {
                    if self.0.fetch_add(1, Ordering::SeqCst) == 0 {
                        std::future::pending::<()>().await;
                    }
                    Ok(())
                })
            }
            fn make_writable<'a>(&'a self, _: &'a Call) -> BoxFut<'a, Result<(), HookError>> {
                Box::pin(async { Ok(()) })
            }
            fn follow<'a>(&'a self, _: &'a str) -> BoxFut<'a, Result<(), HookError>> {
                unreachable!()
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let h = Hook::new("evo", Fence::new(dir.path().join("fence")), PausedFence(AtomicU64::new(0)));
        h.promote(&call(7, "evo")).await.unwrap();
        let demotion = call(8, "van");
        let mut demote = Box::pin(h.demote(&demotion));
        let mut watchdog = Box::pin(h.watchdog());
        // Poll each once, in order. The first fence is now pending inside
        // the gate and the watchdog must queue behind it, never run twice.
        tokio::select! {
            biased;
            _ = &mut demote => panic!("demotion should still be fencing"),
            _ = &mut watchdog => panic!("watchdog should wait on the gate"),
            _ = std::future::ready(()) => {}
        }
        assert_eq!(h.backend.0.load(Ordering::SeqCst), 1);
        assert_eq!(h.read_fence().unwrap().epoch, 8);
        drop(demote);
        assert!(tokio::time::timeout(Duration::from_secs(1), watchdog).await.unwrap().unwrap());
        assert_eq!(h.backend.0.load(Ordering::SeqCst), 2);
        assert!(!h.watchdog().await.unwrap());
    }

    #[tokio::test]
    async fn a_restarted_hook_fences_the_engine_until_promote_or_keepalive() {
        let d = tempfile::tempdir().unwrap();
        Fence::new(d.path().join("fence")).persist(FenceRecord { epoch: 4, holder: "dgx".into(), reseed_above: None, fenced_at_unix: None }).unwrap();
        let (addr, st) = kvt::fake(true, 10).await;
        let h = Hook::new("dgx", Fence::new(d.path().join("fence")), KvBackend::new(addr, None, 1));
        h.init().await.unwrap();
        assert_eq!(st.lock().unwrap().min_replicas, 99, "read-only after restart even for the recorded holder");
        h.keepalive(&call(4, "dgx")).await.unwrap();
        assert_eq!(st.lock().unwrap().min_replicas, 1, "the holder's keepalive reopens it");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_hook_restarted_inside_its_lease_leaves_the_engine_writable_until_it_ends() {
        let (addr, st) = kvt::fake(false, 10).await;
        let d = tempfile::tempdir().unwrap();
        let open = |node: &str| Hook::new(node, Fence::new(d.path().join("fence")), KvBackend::new(addr.clone(), None, 1));
        let mut c = call(4, "dgx");
        c.ttl_ms = Some(700);
        open("dgx").promote(&c).await.unwrap();

        let h = open("dgx");
        h.init().await.unwrap();
        assert_eq!(st.lock().unwrap().min_replicas, 1, "a restart inside the lease fenced the writer");
        assert!(!h.watchdog().await.unwrap());

        // The engine restarted too, and came up fenced: the first keepalive reopens it.
        st.lock().unwrap().min_replicas = 99;
        h.keepalive(&c).await.unwrap();
        assert_eq!(st.lock().unwrap().min_replicas, 1);

        // Nobody renews: the restarted hook still fences when the lease ends.
        let h = open("dgx");
        h.init().await.unwrap();
        tokio::time::sleep(Duration::from_millis(800)).await;
        assert!(h.watchdog().await.unwrap());
        assert_eq!(st.lock().unwrap().min_replicas, 99);

        // A lease that ended while no hook ran, or that a newer epoch overtook, is no lease.
        c.epoch = 5;
        open("dgx").promote(&c).await.unwrap();
        tokio::time::sleep(Duration::from_millis(800)).await;
        open("dgx").init().await.unwrap();
        assert_eq!(st.lock().unwrap().min_replicas, 99);
        c.epoch = 6;
        open("dgx").promote(&c).await.unwrap();
        open("dgx").demote(&call(7, "evo")).await.unwrap();
        open("dgx").init().await.unwrap();
        assert_eq!(st.lock().unwrap().min_replicas, 99);
    }

    #[tokio::test]
    async fn the_dead_man_switch_fences_when_keepalives_stop() {
        let (h, st, _d) = kv_hook("evo", false, 100).await;
        let mut c = call(7, "evo");
        c.ttl_ms = Some(600);
        h.promote(&c).await.unwrap();
        assert_eq!(st.lock().unwrap().min_replicas, 1);
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!h.watchdog().await.unwrap());
        h.keepalive(&c).await.unwrap(); // renews to now+600ms
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(!h.watchdog().await.unwrap(), "still inside the renewed ttl");
        assert_eq!(st.lock().unwrap().min_replicas, 1);
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(h.watchdog().await.unwrap(), "lapsed: fenced on its own");
        assert_eq!(st.lock().unwrap().min_replicas, 99);
        assert!(!h.watchdog().await.unwrap(), "already fenced, nothing to do");
    }

    #[tokio::test]
    async fn keepalive_is_refused_for_a_stale_epoch_a_foreign_holder_or_an_unpromoted_epoch() {
        let (h, _st, _d) = kv_hook("evo", false, 100).await;
        h.promote(&call(7, "evo")).await.unwrap();
        assert_eq!(h.keepalive(&call(6, "evo")).await.unwrap_err().status(), 409);
        assert_eq!(h.keepalive(&call(7, "dgx")).await.unwrap_err().status(), 409);
        assert_eq!(h.keepalive(&call(8, "evo")).await.unwrap_err().status(), 409, "a newer epoch needs a promote");
        h.demote(&call(9, "dgx")).await.unwrap();
        assert_eq!(h.keepalive(&call(7, "evo")).await.unwrap_err().status(), 409, "a demoted engine cannot be renewed");
    }

    #[tokio::test]
    async fn position_reports_offset_role_and_fence() {
        let (h, _st, _d) = kv_hook("van", false, 12345).await;
        let p = h.position().await.unwrap();
        assert_eq!((p.role, p.position, p.fenced_epoch), (Role::Replica, 12345, 0));
    }

    fn pg_hook(node: &str, recovery: bool, lsn: u64) -> (Hook<PgBackend<pgt::Fake>>, pgt::Fake, tempfile::TempDir) {
        let d = tempfile::tempdir().unwrap();
        let f = pgt::fake(recovery, lsn);
        let b = PgBackend::new(f.clone(), "ANY 1 (evo_standby, van_standby)", Some(pgt::follow()));
        (Hook::new(node, Fence::new(d.path().join("fence")), b), f, d)
    }

    #[tokio::test(start_paused = true)]
    async fn queued_lease_calls_cannot_restart_the_deadline() {
        let (h, f, _d) = pg_hook("evo", true, 100);
        let mut c = call(7, "evo");
        c.ttl_ms = Some(200);
        let guard = h.gate.lock().await;
        let (result, ()) = tokio::join!(h.promote(&c), async {
            tokio::time::sleep(Duration::from_millis(250)).await;
            drop(guard);
        });
        assert!(result.is_err());
        assert!(f.0.lock().unwrap().recovery);
        assert_eq!(h.read_fence().unwrap().epoch, 0);
        h.promote(&c).await.unwrap();
        let old = *h.until.lock().unwrap();
        let guard = h.gate.lock().await;
        let (result, ()) = tokio::join!(h.keepalive(&c), async {
            tokio::time::sleep(Duration::from_millis(250)).await;
            drop(guard);
        });
        assert!(result.is_err());
        assert_eq!(*h.until.lock().unwrap(), old);
        f.0.lock().unwrap().down = true;
        assert!(h.watchdog().await.is_err());
        f.0.lock().unwrap().down = false;
        assert!(h.watchdog().await.unwrap(), "retry an unsuccessful fence");
        assert!(f.0.lock().unwrap().live["synchronous_standby_names"].contains("hanzo_fenced"));
    }

    #[tokio::test(start_paused = true)]
    async fn same_host_deadline_caps_relative_ttl_and_legacy_calls_still_work() {
        let (h, _, _d) = pg_hook("evo", true, 100);
        let mut c: Call = serde_json::from_str(
            r#"{"service":"pg","holder":"evo","epoch":7,"ttl_ms":30000}"#
        ).unwrap();
        h.promote(&c).await.unwrap();
        let now_ms = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
        c.deadline_unix_ms = Some(now_ms + 2_000);
        h.keepalive(&c).await.unwrap();
        tokio::time::advance(Duration::from_secs(3)).await;
        assert!(h.watchdog().await.unwrap());
        c.deadline_unix_ms = Some(now_ms);
        assert!(h.keepalive(&c).await.is_err());
        assert!(h.until.lock().unwrap().is_none());
    }

    #[tokio::test]
    async fn pg_promote_opens_the_standby_with_the_durability_floor() {
        let (h, f, _d) = pg_hook("evo", true, 5000);
        let p = h.promote(&call(12, "evo")).await.unwrap();
        assert_eq!((p.role, p.fenced_epoch), (Role::Primary, 12));
        let s = f.0.lock().unwrap();
        assert_eq!(s.live["synchronous_standby_names"], "ANY 1 (evo_standby, van_standby)");
        assert_eq!(s.live["default_transaction_read_only"], "off");
    }

    #[tokio::test]
    async fn pg_demote_blocks_acknowledgement_and_refuses_writes() {
        let (h, f, _d) = pg_hook("dgx", false, 9000);
        h.demote(&call(13, "evo")).await.unwrap();
        let s = f.0.lock().unwrap();
        assert_eq!(s.live["default_transaction_read_only"], "on");
        assert!(s.live["synchronous_standby_names"].contains("hanzo_fenced"));
        assert!(s.log.iter().any(|l| l == "SELECT hanzo_ha.drop_writers()"));
        assert!(!s.log.iter().any(|l| l.contains("pg_terminate_backend")), "the hook ends sessions through the function alone");
    }

    #[tokio::test]
    async fn a_pg_role_that_is_a_superuser_is_fenced_at_start_on_a_lapsed_lease_and_by_a_demote() {
        // A hook that starts with a conninfo naming a superuser still fences the engine.
        let (h, f, _d) = pg_hook("evo", false, 100);
        f.0.lock().unwrap().superuser = true;
        h.init().await.unwrap();
        assert_eq!(f.0.lock().unwrap().live["default_transaction_read_only"], "on");

        // The conninfo is re-rendered under a running hook, and the lease then lapses: the dead-man switch fences.
        let (h, f, _d) = pg_hook("evo", true, 100);
        let mut c = call(7, "evo");
        c.ttl_ms = Some(150);
        h.promote(&c).await.unwrap();
        assert_eq!(f.0.lock().unwrap().live["default_transaction_read_only"], "off");
        f.0.lock().unwrap().superuser = true;
        tokio::time::sleep(Duration::from_millis(220)).await;
        assert!(h.watchdog().await.unwrap());
        let s = f.0.lock().unwrap();
        assert_eq!(s.live["default_transaction_read_only"], "on");
        assert!(s.live["synchronous_standby_names"].contains("hanzo_fenced"));
        drop(s);

        // A demote fences and persists the new epoch; its answer is an error because the position cannot be read.
        let (h, f, d) = pg_hook("dgx", false, 9000);
        f.0.lock().unwrap().superuser = true;
        assert_eq!(h.demote(&call(13, "evo")).await.unwrap_err().status(), 502);
        assert_eq!(f.0.lock().unwrap().live["default_transaction_read_only"], "on");
        assert_eq!(Fence::new(d.path().join("fence")).read().unwrap().epoch, 13);
        assert_eq!(mark(&d), Some(UNPROVABLE), "an engine that cannot be read is marked with a timeline nothing exceeds");

        // Promoting as a superuser is still refused, and touches nothing.
        let (h, f, _d) = pg_hook("evo", true, 100);
        f.0.lock().unwrap().superuser = true;
        assert_eq!(h.promote(&call(14, "evo")).await.unwrap_err().status(), 502);
        assert!(f.0.lock().unwrap().log.is_empty());
    }

    #[tokio::test]
    async fn pg_stale_promote_is_refused_before_the_engine_is_touched() {
        let (h, f, _d) = pg_hook("dgx", false, 9000);
        h.demote(&call(13, "evo")).await.unwrap();
        let before = f.0.lock().unwrap().log.len();
        assert_eq!(h.promote(&call(12, "dgx")).await.unwrap_err().status(), 409);
        assert_eq!(f.0.lock().unwrap().log.len(), before);
    }

    #[tokio::test]
    async fn pg_standby_repoints_without_a_restart_and_a_primary_does_not() {
        let (h, f, _d) = pg_hook("van", true, 100);
        let mut c = call(14, "evo");
        c.follow = Some("10.0.0.57:5432".into());
        c.arch = Some(local_arch());
        h.demote(&c).await.unwrap();
        assert!(f.0.lock().unwrap().live["primary_conninfo"].contains("hostaddr='10.0.0.57' port='5432'"));
        let (h2, _f2, _d2) = pg_hook("dgx", false, 100);
        assert_eq!(h2.demote(&c).await.unwrap_err().status(), 501);
    }

    #[tokio::test]
    async fn pg_position_is_the_lsn_and_the_timeline() {
        let (h, _f, _d) = pg_hook("evo", true, 77);
        let p = h.position().await.unwrap();
        assert_eq!((p.role, p.position, p.timeline, p.reseeded), (Role::Replica, 77, Some(1), true));
    }

    fn mark(d: &tempfile::TempDir) -> Option<u64> {
        Fence::new(d.path().join("fence")).read().unwrap().reseed_above
    }

    #[tokio::test]
    async fn a_primary_superseded_by_a_newer_writer_must_be_reseeded_before_it_promotes() {
        let (h, f, d) = pg_hook("dgx", false, 9000);
        h.demote(&call(13, "evo")).await.unwrap();
        assert_eq!(mark(&d), Some(1), "marked with the timeline it was superseded on");
        let p = h.position().await.unwrap();
        assert_eq!((p.role, p.timeline, p.reseeded), (Role::Primary, Some(1), false));

        let before = f.0.lock().unwrap().log.len();
        assert_eq!(h.promote(&call(14, "dgx")).await.unwrap_err().status(), 501);
        assert_eq!(f.0.lock().unwrap().log.len(), before, "refused before the engine is touched");

        // Re-seeded from the new writer: a standby on a later timeline, restored from a base backup taken on it.
        {
            let mut p = f.0.lock().unwrap();
            p.recovery = true;
            p.timeline = 2;
            p.backup = Some(2);
        }
        let p = h.position().await.unwrap();
        assert_eq!((p.role, p.timeline, p.reseeded), (Role::Replica, Some(2), true));
        let p = h.promote(&call(14, "dgx")).await.unwrap();
        assert_eq!((p.role, p.reseeded), (Role::Primary, true));
        assert_eq!(mark(&d), None, "a promote clears the mark");
    }

    #[tokio::test]
    async fn a_standby_on_the_same_timeline_is_not_reseeded() {
        let (h, f, _d) = pg_hook("dgx", false, 9000);
        h.demote(&call(13, "evo")).await.unwrap();
        f.0.lock().unwrap().recovery = true; // standby.signal alone changes nothing
        assert!(!h.position().await.unwrap().reseeded);
        assert_eq!(h.promote(&call(14, "dgx")).await.unwrap_err().status(), 501);
    }

    #[tokio::test]
    async fn a_standby_demoted_by_a_newer_writer_carries_no_mark() {
        let (h, _f, d) = pg_hook("van", true, 100);
        h.demote(&call(14, "evo")).await.unwrap();
        assert_eq!(mark(&d), None);
        assert!(h.position().await.unwrap().reseeded);
        h.promote(&call(15, "van")).await.unwrap();
    }

    #[tokio::test]
    async fn fencing_oneself_does_not_mark_the_engine() {
        let (h, _f, d) = pg_hook("dgx", false, 9000);
        h.promote(&call(7, "dgx")).await.unwrap();
        h.demote(&call(8, "dgx")).await.unwrap(); // a withheld renewal or a rolled-back promote
        assert_eq!(mark(&d), None);
        assert!(h.position().await.unwrap().reseeded);
    }

    #[tokio::test]
    async fn the_mark_survives_a_later_demote_and_a_restart() {
        let (h, f, d) = pg_hook("dgx", false, 9000);
        h.demote(&call(13, "evo")).await.unwrap();
        h.demote(&call(15, "van")).await.unwrap();
        assert_eq!(mark(&d), Some(1));
        let again = Hook::new("dgx", Fence::new(d.path().join("fence")), PgBackend::new(f, "ANY 1 (*)", None));
        assert!(!again.position().await.unwrap().reseeded);
    }

    /// The engine as a standby on `timeline`, restored from a base backup that began on `backup`.
    fn standby(f: &pgt::Fake, timeline: u64, backup: Option<u64>) {
        let mut p = f.0.lock().unwrap();
        p.recovery = true;
        p.timeline = timeline;
        p.backup = backup;
    }

    #[tokio::test]
    async fn an_engine_that_cannot_be_read_when_demoted_is_marked_on_the_last_timeline_seen() {
        let (h, f, d) = pg_hook("dgx", false, 9000);
        assert_eq!(h.position().await.unwrap().timeline, Some(1));
        f.0.lock().unwrap().down = true;
        assert_eq!(h.demote(&call(13, "evo")).await.unwrap_err().status(), 502);
        assert_eq!(mark(&d), Some(1), "the timeline it was last seen on, not none");
        f.0.lock().unwrap().down = false;
        assert!(!h.position().await.unwrap().reseeded, "still a primary");
        standby(&f, 1, Some(1));
        assert!(!h.position().await.unwrap().reseeded, "a standby on the same timeline is not re-seeded");
        standby(&f, 2, Some(2));
        assert!(h.position().await.unwrap().reseeded);
    }

    #[tokio::test]
    async fn an_engine_never_seen_and_unreadable_when_demoted_is_re_seeded_on_no_timeline() {
        let (h, f, d) = pg_hook("dgx", false, 9000);
        f.0.lock().unwrap().down = true;
        assert_eq!(h.demote(&call(13, "evo")).await.unwrap_err().status(), 502);
        assert_eq!(mark(&d), Some(u64::MAX));
        f.0.lock().unwrap().down = false;
        standby(&f, 9, Some(9));
        let p = h.position().await.unwrap();
        assert_eq!((p.role, p.timeline, p.reseeded), (Role::Replica, Some(9), false), "no timeline is later than an unknown one");
        assert_eq!(h.promote(&call(14, "dgx")).await.unwrap_err().status(), 501);
    }

    #[tokio::test]
    async fn a_mark_an_older_hanzod_left_on_no_timeline_is_not_one_any_timeline_exceeds() {
        let (h, f, d) = pg_hook("dgx", true, 9000);
        Fence::new(d.path().join("fence")).persist(FenceRecord { epoch: 13, holder: "evo".into(), reseed_above: Some(0), fenced_at_unix: None }).unwrap();
        standby(&f, 1, Some(1));
        assert!(!h.position().await.unwrap().reseeded);
    }

    #[tokio::test]
    async fn a_standby_on_the_new_timeline_is_re_seeded_only_by_a_base_backup_taken_on_it() {
        let (h, f, d) = pg_hook("dgx", false, 9000);
        h.demote(&call(13, "evo")).await.unwrap();
        assert_eq!(mark(&d), Some(1));
        // An old primary that replayed an archive onto the new timeline: its files still hold its tail.
        standby(&f, 2, None);
        let p = h.position().await.unwrap();
        assert_eq!((p.role, p.timeline, p.reseeded), (Role::Replica, Some(2), false), "no base backup");
        assert_eq!(h.promote(&call(14, "dgx")).await.unwrap_err().status(), 501);
        // A base backup of the old lineage, restored.
        standby(&f, 2, Some(1));
        assert!(!h.position().await.unwrap().reseeded, "a backup taken before the new writer is no proof");
        // A role that cannot read the label cannot say.
        {
            let mut p = f.0.lock().unwrap();
            p.backup = Some(2);
            p.no_files = true;
        }
        assert!(!h.position().await.unwrap().reseeded);
        assert_eq!(h.promote(&call(14, "dgx")).await.unwrap_err().status(), 501);
        f.0.lock().unwrap().no_files = false;
        assert!(h.position().await.unwrap().reseeded, "restored from a backup taken on the new timeline");
        h.promote(&call(14, "dgx")).await.unwrap();
        assert_eq!(mark(&d), None);
    }

    #[tokio::test]
    async fn the_label_is_read_only_of_an_engine_that_is_marked() {
        let (h, f, _d) = pg_hook("dgx", true, 100);
        f.0.lock().unwrap().no_files = true;
        assert!(h.position().await.unwrap().reseeded, "an unmarked engine has nothing to shed and nothing is read");
    }

    #[tokio::test]
    async fn pg_rewind_standby_on_later_timeline_is_reseeded_and_stale_rewind_is_refused() {
        // Real sql-0 / sql-1 case: legacy fence (fenced_at_unix = None) with reseed_above = 6,
        // pg_rewind divergence at timeline 6 (hex 00000006), standby now streaming on timeline 11.
        let (h, f, d) = pg_hook("van", true, 9000);
        Fence::new(d.path().join("fence"))
            .persist(FenceRecord {
                epoch: 20,
                holder: "dgx".into(),
                reseed_above: Some(6),
                fenced_at_unix: None,
            })
            .unwrap();
        {
            let mut p = f.0.lock().unwrap();
            p.recovery = true;
            p.timeline = 11;
            p.backup_raw = Some("rewind:0x00000006:1797899246".into());
        }
        let pos = h.position().await.unwrap();
        assert_eq!((pos.role, pos.timeline, pos.reseeded), (Role::Replica, Some(11), true));
        let promoted = h.promote(&call(21, "van")).await.unwrap();
        assert_eq!((promoted.role, promoted.reseeded), (Role::Primary, true));
        assert_eq!(mark(&d), None);

        // Stale pg_rewind case (e.g. sql-2 carrying an old 2026-12-24 rewind from branch TLI 9 when fenced at TLI 11):
        let (h, f, d) = pg_hook("dgx", true, 9000);
        Fence::new(d.path().join("fence"))
            .persist(FenceRecord {
                epoch: 25,
                holder: "evo".into(),
                reseed_above: Some(11),
                fenced_at_unix: Some(1_798_500_000),
            })
            .unwrap();
        {
            let mut p = f.0.lock().unwrap();
            p.recovery = true;
            p.timeline = 12;
            // Old rewind from before the fence timestamp: must remain unreseeded=false.
            p.backup_raw = Some("rewind:0x00000009:1798073757".into());
        }
        assert!(!h.position().await.unwrap().reseeded);
        assert_eq!(h.promote(&call(26, "dgx")).await.unwrap_err().status(), 501);

        // Re-rewound AFTER fenced_at_unix, even with branch_timeline < mark: reseeded = true.
        f.0.lock().unwrap().backup_raw = Some("rewind:0x00000009:1798500005".into());
        assert!(h.position().await.unwrap().reseeded);
        assert_eq!(h.promote(&call(26, "dgx")).await.unwrap().role, Role::Primary);
    }

    #[tokio::test]
    async fn a_kv_master_resyncs_instead_of_being_marked() {
        let (h, _st, d) = kv_hook("dgx", true, 500).await;
        h.demote(&call(9, "evo")).await.unwrap();
        assert_eq!(mark(&d), None);
        let p = h.position().await.unwrap();
        assert_eq!((p.timeline, p.reseeded), (None, true));
    }

    #[tokio::test]
    async fn pg_cross_arch_demote_keeps_a_durable_fence() {
        let d = tempfile::tempdir().unwrap();
        let f = pgt::fake(false, 9000);
        {
            let mut p = f.0.lock().unwrap();
            p.logical_active_subs = 1;
            p.logical_received_lsn = 123_456;
            p.logical_lag_bytes = 512;
        }
        let b = PgBackend::new(f.clone(), "ANY 1 (evo_standby, van_standby)", Some(pgt::follow()))
            .with_arch("amd64");
        let h = Hook::new("evo", Fence::new(d.path().join("fence")), b);

        // The two databases have no comparable physical timeline.
        let mut dem = call(13, "dgx");
        dem.service = "pg".into();
        dem.follow = Some("10.0.0.19:5432".into());
        dem.arch = Some("arm64".into());
        let p = h.demote(&dem).await.unwrap();
        assert_eq!(p.role, Role::Replica);
        assert_eq!(p.arch.as_deref(), Some("amd64"));
        assert_eq!(p.replication_mode, ReplicationMode::Logical);
        assert_eq!(p.logical_lag_bytes, Some(512));
        assert_eq!(p.position, 123_456);
        assert!(!p.ready && !p.reseeded);
        assert_eq!(mark(&d), Some(UNPROVABLE));
        assert_eq!(f.0.lock().unwrap().live["primary_conninfo"], "");
        assert_eq!(f.0.lock().unwrap().live["default_transaction_read_only"], "on");

        // A stopped worker and zero measured lag prove nothing about apply.
        f.0.lock().unwrap().logical_active_subs = 0;
        let mut prom = call(14, "evo");
        prom.service = "pg".into();
        prom.arch = Some("amd64".into());
        let before = h.read_fence().unwrap();
        assert_eq!(h.promote(&prom).await.unwrap_err().status(), 501);
        assert_eq!(h.read_fence().unwrap(), before);
        assert!(!h.position().await.unwrap().reseeded);

        // Restarting in physical mode cannot clear the persisted refusal.
        drop(h);
        let b = PgBackend::new(f.clone(), "ANY 1 (*)", None).with_arch("amd64");
        let h = Hook::new("evo", Fence::new(d.path().join("fence")), b);
        assert_eq!(h.promote(&prom).await.unwrap_err().status(), 501);
        assert_eq!(h.read_fence().unwrap(), before);
        assert_eq!(f.0.lock().unwrap().live["default_transaction_read_only"], "on");
        assert!(!f.0.lock().unwrap().log.iter().any(|q| q.contains("pg_promote")));
    }

    #[tokio::test]
    async fn logical_keepalive_and_promotion_cannot_reopen_a_fenced_holder() {
        let (h, f, _d) = pg_hook("evo", false, 100);
        let own = call(9, "evo");
        h.demote(&own).await.unwrap();
        h.backend.set_replication_mode(ReplicationMode::Logical);
        let before = h.read_fence().unwrap();
        assert_eq!(h.keepalive(&own).await.unwrap_err().status(), 501);
        assert_eq!(h.promote(&own).await.unwrap_err().status(), 501);
        assert_eq!(h.read_fence().unwrap(), before);
        let pos = h.position().await.unwrap();
        assert!(!pos.reseeded && !pos.ready);
        assert_eq!(f.0.lock().unwrap().live["default_transaction_read_only"], "on");
    }

    #[tokio::test]
    async fn logical_demotion_preserves_an_earlier_physical_fence() {
        let (h, _, d) = pg_hook("evo", false, 100);
        h.demote(&call(9, "van")).await.unwrap();
        assert_eq!(mark(&d), Some(1));
        let before = h.read_fence().unwrap();
        h.backend.set_replication_mode(ReplicationMode::Logical);
        let pos = h.demote(&call(10, "dgx")).await.unwrap();
        assert!(!pos.reseeded && !pos.ready);
        assert_eq!(mark(&d), Some(1));
        assert_eq!(h.read_fence().unwrap().fenced_at_unix, before.fenced_at_unix);
    }
}

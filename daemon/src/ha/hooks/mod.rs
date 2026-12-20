// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Per-engine writer hooks for the shared Quasar group.
//!
//! The group decides who writes and mints the fencing epoch; each hook does
//! what only the engine can: report its position, refuse writes below an epoch
//! (`demote`), and become the writer (`promote`). Every call is idempotent and
//! answers 200 only after the effect is verified on the engine itself.
//!
//! - `GET  /position` -> `{role, position, fenced_epoch, ready}`
//! - `POST /demote  {service, epoch, holder, key[, follow]}`
//! - `POST /promote {service, epoch, holder, key}`
//!
//! The fenced epoch is persisted before the engine is touched, so a crash
//! between the two leaves the engine fenced, never writable under a stale epoch.

mod fence;
mod kv;
mod pg;
mod server;

pub use fence::{Fence, FenceRecord};
pub use kv::KvBackend;
pub use pg::{PgBackend, PgRewindConfig, Sql};
pub use server::{serve, spawn_from_env, HookConfig, HookHandle};

use serde::{Deserialize, Serialize};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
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
#[derive(Debug, Clone, Deserialize)]
pub struct Call {
    #[serde(default, alias = "domain")]
    pub service: String,
    pub epoch: u64,
    pub holder: String,
    #[serde(default)]
    pub key: String,
    /// `host:port` of the new writer, for a demoted engine that should follow it.
    #[serde(default)]
    pub follow: Option<String>,
    /// How long the engine may stay writable without another keepalive.
    #[serde(default)]
    pub ttl_ms: Option<u64>,
}

/// Writable-for-this-long after a promote that names no ttl.
pub const DEFAULT_TTL_MS: u64 = 30_000;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Position {
    pub role: Role,
    pub position: u64,
    pub fenced_epoch: u64,
    pub ready: bool,
}

/// The engine-specific primitives. Each verifies its own effect before returning.
pub trait Backend: Send + Sync {
    fn role_position(&self) -> BoxFut<'_, Result<(Role, u64), HookError>>;
    /// Refuse every write and drop writers. Returns once a write is refused.
    fn fence_writes(&self) -> BoxFut<'_, Result<(), HookError>>;
    /// Become a writable primary. Returns once the engine is a primary that accepts writes.
    fn make_writable<'a>(&'a self, call: &'a Call) -> BoxFut<'a, Result<(), HookError>>;
    /// Follow a new writer.
    fn follow<'a>(&'a self, addr: &'a str) -> BoxFut<'a, Result<(), HookError>>;
}

pub struct Hook<B: Backend> {
    node: String,
    fence: Fence,
    backend: B,
    gate: Mutex<()>,
    ready: AtomicBool,
    /// The engine is writable only until this instant; `None` means fenced.
    until: std::sync::Mutex<Option<Instant>>,
}

impl<B: Backend> Hook<B> {
    pub fn new(node: impl Into<String>, fence: Fence, backend: B) -> Self {
        Hook { node: node.into(), fence, backend, gate: Mutex::new(()), ready: AtomicBool::new(true), until: std::sync::Mutex::new(None) }
    }

    /// Start fenced. A hook that has just started knows no lease; the engine is
    /// read-only until a promote or a keepalive says this node holds it.
    pub async fn init(&self) -> Result<(), HookError> {
        self.read_fence()?;
        self.backend.fence_writes().await?;
        *self.until.lock().unwrap() = None;
        Ok(())
    }

    fn arm(&self, ttl_ms: Option<u64>) {
        let ttl = Duration::from_millis(ttl_ms.unwrap_or(DEFAULT_TTL_MS).max(1));
        *self.until.lock().unwrap() = Some(Instant::now() + ttl);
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

    /// Renew the writer's lease on the engine. Only the holder of the current
    /// epoch may; a lapsed engine reopens here, and any other epoch needs a promote.
    pub async fn keepalive(&self, call: &Call) -> Result<Position, HookError> {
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
        let was_open = self.until.lock().unwrap().is_some();
        if !was_open {
            self.backend.make_writable(call).await?;
        }
        self.arm(call.ttl_ms);
        drop(_g);
        self.position().await
    }

    pub async fn position(&self) -> Result<Position, HookError> {
        let rec = self.fence.read().map_err(|e| HookError::Engine(format!("fence unreadable: {e}")))?;
        let (role, position) = self.backend.role_position().await?;
        Ok(Position { role, position, fenced_epoch: rec.epoch, ready: self.ready.load(Ordering::SeqCst) })
    }

    pub async fn demote(&self, call: &Call) -> Result<Position, HookError> {
        let _g = self.gate.lock().await;
        self.ready.store(false, Ordering::SeqCst);
        let r = self.demote_locked(call).await;
        self.ready.store(true, Ordering::SeqCst);
        r?;
        self.position().await
    }

    async fn demote_locked(&self, call: &Call) -> Result<(), HookError> {
        let rec = self.read_fence()?;
        if call.epoch < rec.epoch {
            return Err(HookError::Stale(format!("epoch {} is below fenced epoch {}", call.epoch, rec.epoch)));
        }
        // Persist first: if the engine step fails the fence still stands.
        self.fence
            .persist(FenceRecord { epoch: call.epoch, holder: call.holder.clone() })
            .map_err(|e| HookError::Engine(format!("fence not persisted: {e}")))?;
        *self.until.lock().unwrap() = None;
        self.backend.fence_writes().await?;
        if let Some(addr) = call.follow.as_deref().filter(|_| call.holder != self.node) {
            self.backend.follow(addr).await?;
        }
        Ok(())
    }

    pub async fn promote(&self, call: &Call) -> Result<Position, HookError> {
        let _g = self.gate.lock().await;
        self.ready.store(false, Ordering::SeqCst);
        let r = self.promote_locked(call).await;
        self.ready.store(true, Ordering::SeqCst);
        r?;
        self.position().await
    }

    async fn promote_locked(&self, call: &Call) -> Result<(), HookError> {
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
        self.fence
            .persist(FenceRecord { epoch: call.epoch, holder: call.holder.clone() })
            .map_err(|e| HookError::Engine(format!("fence not persisted: {e}")))?;
        self.backend.make_writable(call).await?;
        self.arm(call.ttl_ms);
        Ok(())
    }

    fn read_fence(&self) -> Result<FenceRecord, HookError> {
        self.fence.read().map_err(|e| HookError::Engine(format!("fence unreadable: {e}")))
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

#[cfg(test)]
mod tests {
    use super::kv::tests as kvt;
    use super::pg::tests as pgt;
    use super::*;

    fn call(epoch: u64, holder: &str) -> Call {
        Call { service: "kv".into(), epoch, holder: holder.into(), key: "/hanzo/ha/kv/master".into(), follow: None, ttl_ms: Some(10_000) }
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

    #[tokio::test]
    async fn a_restarted_hook_fences_the_engine_until_promote_or_keepalive() {
        let d = tempfile::tempdir().unwrap();
        Fence::new(d.path().join("fence")).persist(FenceRecord { epoch: 4, holder: "dgx".into() }).unwrap();
        let (addr, st) = kvt::fake(true, 10).await;
        let h = Hook::new("dgx", Fence::new(d.path().join("fence")), KvBackend::new(addr, None, 1));
        h.init().await.unwrap();
        assert_eq!(st.lock().unwrap().min_replicas, 99, "read-only after restart even for the recorded holder");
        h.keepalive(&call(4, "dgx")).await.unwrap();
        assert_eq!(st.lock().unwrap().min_replicas, 1, "the holder's keepalive reopens it");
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
        let b = PgBackend::new(f.clone(), "ANY 1 (evo_standby, van_standby)", Some("host={host} port={port} user=repl".into()));
        (Hook::new(node, Fence::new(d.path().join("fence")), b), f, d)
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
        assert!(s.log.iter().any(|l| l.contains("pg_terminate_backend")));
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
        h.demote(&c).await.unwrap();
        assert_eq!(f.0.lock().unwrap().live["primary_conninfo"], "host=10.0.0.57 port=5432 user=repl");
        let (h2, _f2, _d2) = pg_hook("dgx", false, 100);
        assert_eq!(h2.demote(&c).await.unwrap_err().status(), 501);
    }

    #[tokio::test]
    async fn pg_position_is_the_lsn() {
        let (h, _f, _d) = pg_hook("evo", true, 77);
        let p = h.position().await.unwrap();
        assert_eq!((p.role, p.position), (Role::Replica, 77));
    }
}

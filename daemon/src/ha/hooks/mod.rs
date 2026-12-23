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

pub use fence::{Fence, FenceRecord};
pub use kv::KvBackend;
pub use pg::{writer_addr, FollowTemplate, PgBackend, Sql};
pub use server::{serve, spawn_from_env, HookConfig, HookHandle};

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
    /// The deadline the call names has passed: nothing is opened on it.
    Late(String),
}

impl HookError {
    pub fn status(&self) -> u16 {
        match self {
            HookError::Stale(_) => 409,
            HookError::Engine(_) => 502,
            HookError::Unsupported(_) => 501,
            HookError::Late(_) => 408,
        }
    }
    pub fn message(&self) -> &str {
        match self {
            HookError::Stale(m) | HookError::Engine(m) | HookError::Unsupported(m) | HookError::Late(m) => m,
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
    /// When the engine must be read-only again unless another keepalive moves it, in milliseconds on this host's
    /// boot clock (`boot_ms`), read before the store write that earned the time. A promote or keepalive whose
    /// deadline has passed, or that names none, opens nothing.
    #[serde(default)]
    pub until_ms: u64,
}

/// Milliseconds on this host's boot clock: it keeps counting through suspend and is not set by NTP, so a deadline
/// read in one process on this host means the same in another.
pub fn boot_ms() -> u64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: `ts` is a valid timespec and CLOCK_BOOTTIME is a clock every Linux kernel here has.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) };
    if rc != 0 {
        return 0;
    }
    (ts.tv_sec as u64).saturating_mul(1000).saturating_add(ts.tv_nsec as u64 / 1_000_000)
}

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
    /// Whether the engine accepts writes now under a deadline this hook holds; `None` for an engine whose
    /// restarts the hook does not tell apart (see [`Backend::fences_unarmed_opens`]).
    pub open: Option<bool>,
    /// The engine holds nothing but the hook's own marks: its volume was lost, or the cluster is new.
    pub empty: bool,
}

/// The engine-specific primitives. Each verifies its own effect before returning.
pub trait Backend: Send + Sync {
    fn role_position(&self) -> BoxFut<'_, Result<(Role, u64, Option<u64>), HookError>>;
    /// Whether a primary that a newer writer supersedes keeps a tail it cannot
    /// shed by following, so it must be re-seeded before it may write again.
    fn reseed_on_demotion(&self) -> bool;
    /// The timeline the base backup this engine's volume was restored from was taken on;
    /// `None` when the volume was not restored from one.
    fn restored_from(&self) -> BoxFut<'_, Result<Option<u64>, HookError>>;
    /// Refuse every write and drop writers. Returns once a write is refused.
    fn fence_writes(&self) -> BoxFut<'_, Result<(), HookError>>;
    /// Become a writable primary. Returns once the engine is a primary that accepts writes.
    fn make_writable<'a>(&'a self, call: &'a Call) -> BoxFut<'a, Result<(), HookError>>;
    /// Follow a new writer.
    fn follow<'a>(&'a self, addr: &'a str) -> BoxFut<'a, Result<(), HookError>>;
    /// Whether the engine accepts writes now, read from the engine itself: a primary at its declared durability
    /// floor. An engine a restart or an operator left at another floor is not open, whatever deadline the hook holds.
    fn open(&self) -> BoxFut<'_, Result<bool, HookError>>;
    /// Whether the watchdog fences an engine that is open while the hook holds no deadline for it. An engine that
    /// comes up writable on its own, before any lease says so, is such a one; the default leaves it to the operator.
    fn fences_unarmed_opens(&self) -> bool {
        false
    }
    /// Whether the engine holds what a writer acknowledged, as far as it can tell: a replica that has followed a
    /// writer since it started, or a primary. A replica that has not may hold a stale or empty dataset and is not
    /// ready to be promoted.
    fn synced(&self) -> bool {
        true
    }
    /// Whether the engine holds no data of its own: only the marks this hook writes. A restarted holder whose
    /// volume is gone is such an engine, and so is the first member of a new cluster; neither may become the source
    /// the others resync from unless an operator grants it.
    fn empty(&self) -> BoxFut<'_, Result<bool, HookError>> {
        Box::pin(async { Ok(false) })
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
}

impl<B: Backend> Hook<B> {
    pub fn new(node: impl Into<String>, fence: Fence, backend: B) -> Self {
        Hook { node: node.into(), fence, backend, gate: Mutex::new(()), ready: AtomicBool::new(true), seen: AtomicU64::new(0), until: std::sync::Mutex::new(None) }
    }

    /// Start fenced. A hook that has just started knows no lease; the engine is
    /// read-only until a promote or a keepalive says this node holds it.
    pub async fn init(&self) -> Result<(), HookError> {
        self.read_fence()?;
        self.backend.fence_writes().await?;
        *self.until.lock().unwrap() = None;
        Ok(())
    }

    /// The instant a call's deadline falls at, or an error when it has passed.
    fn deadline(call: &Call) -> Result<Instant, HookError> {
        let left = call.until_ms.saturating_sub(boot_ms());
        if left == 0 {
            return Err(HookError::Late(format!("the deadline {} has passed (boot clock {})", call.until_ms, boot_ms())));
        }
        Ok(Instant::now() + Duration::from_millis(left))
    }

    fn arm(&self, until: Instant) {
        *self.until.lock().unwrap() = Some(until);
    }

    /// Reads the engine back to read-only after a failed step that may have opened it. Only a fence that
    /// succeeded disarms the dead-man: when it fails the deadline stands and the watchdog tries again.
    async fn refence(&self) {
        if self.backend.fence_writes().await.is_ok() {
            *self.until.lock().unwrap() = None;
        }
    }

    /// An open that ran past its deadline is read back to read-only before the call returns: the watchdog cannot
    /// act while a call holds the gate.
    async fn not_past(&self, until: Instant) -> Result<(), HookError> {
        if Instant::now() < until {
            return Ok(());
        }
        self.refence().await;
        Err(HookError::Late("the deadline passed while the engine was opening".into()))
    }

    /// The dead-man switch: fence once the armed deadline has passed.
    pub async fn watchdog(&self) -> Result<bool, HookError> {
        let until = *self.until.lock().unwrap();
        if until.is_none() && self.backend.fences_unarmed_opens() {
            return self.fence_unarmed_open().await;
        }
        let lapsed = matches!(until, Some(t) if Instant::now() >= t);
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

    /// An engine that is open while the hook holds no deadline for it was not opened by this hook: it is fenced.
    async fn fence_unarmed_open(&self) -> Result<bool, HookError> {
        let _g = self.gate.lock().await;
        // Re-check under the gate: a call may have armed the engine while this waited.
        if self.until.lock().unwrap().is_some() || !self.backend.open().await? {
            return Ok(false);
        }
        self.backend.fence_writes().await?;
        Ok(true)
    }

    /// Renew the writer's lease on the engine. Only the holder of the current
    /// epoch may; a lapsed engine reopens here, and any other epoch needs a promote.
    pub async fn keepalive(&self, call: &Call) -> Result<Position, HookError> {
        let _g = self.gate.lock().await;
        let until = Self::deadline(call)?;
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
        // The engine is read, not assumed: one that is not open at its floor is opened again under the new deadline.
        let armed = self.until.lock().unwrap().is_some();
        let was_open = armed && self.backend.open().await.unwrap_or(false);
        // The dead-man is armed before anything is opened: an error part-way through leaves the engine on a timer.
        self.arm(until);
        if !was_open {
            if let Err(e) = self.backend.make_writable(call).await {
                self.refence().await;
                return Err(e);
            }
            self.not_past(until).await?;
        }
        drop(_g);
        self.position().await
    }

    pub async fn position(&self) -> Result<Position, HookError> {
        let rec = self.fence.read().map_err(|e| HookError::Engine(format!("fence unreadable: {e}")))?;
        let (role, position, timeline) = self.backend.role_position().await?;
        self.observe(timeline);
        let armed = self.until.lock().unwrap().is_some();
        let open = if self.backend.fences_unarmed_opens() { Some(armed && self.backend.open().await.unwrap_or(false)) } else { None };
        Ok(Position {
            role,
            position,
            timeline,
            fenced_epoch: rec.epoch,
            ready: self.ready.load(Ordering::SeqCst) && self.backend.synced(),
            reseeded: self.reseeded(&rec, role, timeline).await,
            open,
            empty: self.backend.empty().await?,
        })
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
        let reseed_above = self.superseded(&rec, call).await;
        self.fence
            .persist(FenceRecord { epoch: call.epoch, holder: call.holder.clone(), reseed_above })
            .map_err(|e| HookError::Engine(format!("fence not persisted: {e}")))?;
        self.backend.fence_writes().await?;
        *self.until.lock().unwrap() = None;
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

    /// An unmarked engine has nothing to shed. A marked one is re-seeded once it is a
    /// standby on a timeline later than the mark whose volume was restored from a base
    /// backup taken on a later timeline too. An engine that cannot say is not.
    async fn reseeded(&self, rec: &FenceRecord, role: Role, timeline: Option<u64>) -> bool {
        let Some(mark) = rec.reseed_above.map(threshold) else { return true };
        if role != Role::Replica || !timeline.is_some_and(|t| t > mark) {
            return false;
        }
        match self.backend.restored_from().await {
            Ok(backup) => backup.is_some_and(|t| t > mark),
            Err(e) => {
                crate::proc::rate_limited_eprintln(
                    "ha.hook.restored_from",
                    &format!("hanzod ha hook: cannot tell whether the volume was re-seeded: {}", e.message()),
                );
                false
            }
        }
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
        let until = Self::deadline(call)?;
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
        if rec.reseed_above.is_some() {
            let (role, _, timeline) = self.backend.role_position().await?;
            if !self.reseeded(&rec, role, timeline).await {
                return Err(HookError::Unsupported(
                    "this engine was superseded by a newer writer and must be re-seeded from it before it promotes".into(),
                ));
            }
        }
        self.fence
            .persist(FenceRecord { epoch: call.epoch, holder: call.holder.clone(), reseed_above: None })
            .map_err(|e| HookError::Engine(format!("fence not persisted: {e}")))?;
        self.arm(until);
        if let Err(e) = self.backend.make_writable(call).await {
            self.refence().await;
            return Err(e);
        }
        self.not_past(until).await?;
        if let Ok((_, _, timeline)) = self.backend.role_position().await {
            self.observe(timeline);
        }
        Ok(())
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
        Call { service: "kv".into(), epoch, holder: holder.into(), key: "/hanzo/ha/kv/master".into(), follow: None, until_ms: boot_ms() + 10_000 }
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
        Fence::new(d.path().join("fence")).persist(FenceRecord { epoch: 4, holder: "dgx".into(), reseed_above: None }).unwrap();
        let (addr, st) = kvt::fake(true, 10).await;
        let h = Hook::new("dgx", Fence::new(d.path().join("fence")), KvBackend::new(addr, None, 1));
        h.init().await.unwrap();
        assert_eq!(st.lock().unwrap().min_replicas, 99, "read-only after restart even for the recorded holder");
        h.keepalive(&call(4, "dgx")).await.unwrap();
        assert_eq!(st.lock().unwrap().min_replicas, 1, "the holder's keepalive reopens it");
    }

    #[tokio::test]
    async fn the_position_says_whether_a_kv_engine_is_open_and_whether_it_holds_data() {
        // A master the hook has not opened is a master that accepts no writes, and a volume with nothing on it is empty.
        let (h, st, _d) = kv_hook("evo", true, 100).await;
        let fenced = h.position().await.unwrap();
        assert_eq!((fenced.role, fenced.open, fenced.empty), (Role::Primary, Some(false), true));
        // A key of the engine's own makes it non-empty; the hook's marks do not.
        st.lock().unwrap().data.insert("hanzo:fence_probe".into(), "1".into());
        assert!(h.position().await.unwrap().empty, "the hook's own marks are not data");
        st.lock().unwrap().keys = 200;
        h.promote(&call(7, "evo")).await.unwrap();
        let open = h.position().await.unwrap();
        assert_eq!((open.open, open.empty), (Some(true), false));
        // An engine left at another floor under a held deadline is not open.
        st.lock().unwrap().min_replicas = 99;
        assert_eq!(h.position().await.unwrap().open, Some(false));
    }

    #[tokio::test]
    async fn a_pg_position_reports_no_open_state() {
        let (h, _f, _d) = pg_hook("evo", false, 100);
        let p = h.position().await.unwrap();
        assert_eq!((p.open, p.empty), (None, false));
    }

    #[tokio::test]
    async fn a_keepalive_opens_an_engine_that_is_not_at_the_declared_floor() {
        let (h, st, _d) = kv_hook("evo", false, 100).await;
        h.promote(&call(7, "evo")).await.unwrap();
        for _ in 0..3 {
            h.keepalive(&call(7, "evo")).await.unwrap();
        }
        assert_eq!(st.lock().unwrap().opened, 1, "an engine at its floor is renewed, not opened again");
        // A restart on the template's floor, or an operator's fence, under the live deadline.
        for floor in [0, 2, 99] {
            st.lock().unwrap().min_replicas = floor;
            h.keepalive(&call(7, "evo")).await.unwrap();
            let s = st.lock().unwrap();
            assert_eq!(s.min_replicas, 1, "floor {floor} is put back to the declared one");
            assert_eq!(s.data.get("hanzo:fenced_epoch").map(String::as_str), Some("7:evo"));
        }
    }

    #[tokio::test]
    async fn a_keepalive_whose_deadline_has_passed_does_not_open_an_engine_at_another_floor() {
        let (h, st, _d) = kv_hook("evo", false, 100).await;
        h.promote(&call(7, "evo")).await.unwrap();
        st.lock().unwrap().min_replicas = 99;
        let mut late = call(7, "evo");
        late.until_ms = boot_ms().saturating_sub(1);
        assert_eq!(h.keepalive(&late).await.unwrap_err().status(), 408);
        assert_eq!(st.lock().unwrap().min_replicas, 99);
        assert_eq!(st.lock().unwrap().opened, 1);
    }

    #[tokio::test]
    async fn the_watchdog_fences_a_master_that_came_up_at_its_floor_with_no_lease() {
        let (h, st, _d) = kv_hook("evo", true, 100).await;
        st.lock().unwrap().min_replicas = 1;
        assert!(h.watchdog().await.unwrap());
        assert_eq!(st.lock().unwrap().min_replicas, 99);
        assert!(!h.watchdog().await.unwrap(), "fenced, nothing to do");
    }

    #[tokio::test]
    async fn the_watchdog_leaves_a_replica_at_the_floor_and_an_engine_the_hook_opened_alone() {
        let (h, st, _d) = kv_hook("van", false, 100).await;
        st.lock().unwrap().min_replicas = 1;
        assert!(!h.watchdog().await.unwrap(), "a replica at the template's floor is not open");
        assert_eq!(st.lock().unwrap().min_replicas, 1);

        let (h, st, _d) = kv_hook("evo", false, 100).await;
        h.promote(&call(7, "evo")).await.unwrap();
        assert!(!h.watchdog().await.unwrap(), "the hook's own open stands until its deadline");
        assert_eq!(st.lock().unwrap().min_replicas, 1);
    }

    #[tokio::test]
    async fn the_dead_man_switch_fences_when_keepalives_stop() {
        let (h, st, _d) = kv_hook("evo", false, 100).await;
        let mut c = call(7, "evo");
        c.until_ms = boot_ms() + 600;
        h.promote(&c).await.unwrap();
        assert_eq!(st.lock().unwrap().min_replicas, 1);
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!h.watchdog().await.unwrap());
        let mut renewed = c.clone();
        renewed.until_ms = boot_ms() + 600;
        h.keepalive(&renewed).await.unwrap(); // renews to now+600ms
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(!h.watchdog().await.unwrap(), "still inside the renewed ttl");
        assert_eq!(st.lock().unwrap().min_replicas, 1);
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(h.watchdog().await.unwrap(), "lapsed: fenced on its own");
        assert_eq!(st.lock().unwrap().min_replicas, 99);
        assert!(!h.watchdog().await.unwrap(), "already fenced, nothing to do");
    }

    #[tokio::test]
    async fn a_deadline_that_has_passed_opens_nothing_and_leaves_the_armed_one_alone() {
        let (h, st, _d) = kv_hook("evo", false, 100).await;
        let closed = st.lock().unwrap().min_replicas;
        let mut passed = call(7, "evo");
        passed.until_ms = boot_ms().saturating_sub(1);
        let mut unnamed = call(7, "evo");
        unnamed.until_ms = 0;
        for c in [&passed, &unnamed] {
            assert_eq!(h.promote(c).await.unwrap_err().status(), 408);
        }
        assert_eq!(st.lock().unwrap().min_replicas, closed, "nothing was opened");
        assert_eq!(h.position().await.unwrap().fenced_epoch, 0, "and no fence was written");

        h.promote(&call(7, "evo")).await.unwrap();
        let armed = *h.until.lock().unwrap();
        assert!(armed.is_some());
        assert_eq!(h.keepalive(&passed).await.unwrap_err().status(), 408);
        assert_eq!(*h.until.lock().unwrap(), armed, "a refused keepalive moves nothing");
        assert_eq!(st.lock().unwrap().min_replicas, 1);
    }

    #[tokio::test]
    async fn an_open_that_fails_leaves_the_dead_man_armed_until_a_fence_succeeds() {
        let (h, f, _d) = pg_hook("evo", true, 100);
        let mut c = call(7, "evo");
        c.until_ms = boot_ms() + 50;
        f.0.lock().unwrap().down = true;
        assert!(h.promote(&c).await.is_err());
        assert!(h.until.lock().unwrap().is_some(), "the engine may be half open and cannot be fenced: the deadline stands");
        tokio::time::sleep(Duration::from_millis(120)).await;
        f.0.lock().unwrap().down = false;
        assert!(h.watchdog().await.unwrap(), "the watchdog fences it once it can");
        assert!(h.until.lock().unwrap().is_none());
        assert_eq!(f.0.lock().unwrap().live["default_transaction_read_only"], "on");
    }

    #[tokio::test]
    async fn a_demote_that_cannot_fence_leaves_the_dead_man_armed() {
        let (h, f, _d) = pg_hook("evo", true, 100);
        h.promote(&call(7, "evo")).await.unwrap();
        f.0.lock().unwrap().down = true;
        assert!(h.demote(&call(8, "dgx")).await.is_err());
        assert!(h.until.lock().unwrap().is_some(), "the engine is not known to be fenced");
    }

    /// A backend that takes `.1` to open: the watchdog cannot act while the open holds the gate.
    struct Slow(KvBackend, Duration);
    impl Backend for Slow {
        fn role_position(&self) -> BoxFut<'_, Result<(Role, u64, Option<u64>), HookError>> {
            self.0.role_position()
        }
        fn reseed_on_demotion(&self) -> bool {
            self.0.reseed_on_demotion()
        }
        fn restored_from(&self) -> BoxFut<'_, Result<Option<u64>, HookError>> {
            self.0.restored_from()
        }
        fn fence_writes(&self) -> BoxFut<'_, Result<(), HookError>> {
            self.0.fence_writes()
        }
        fn make_writable<'a>(&'a self, call: &'a Call) -> BoxFut<'a, Result<(), HookError>> {
            Box::pin(async move {
                tokio::time::sleep(self.1).await;
                self.0.make_writable(call).await
            })
        }
        fn follow<'a>(&'a self, addr: &'a str) -> BoxFut<'a, Result<(), HookError>> {
            self.0.follow(addr)
        }
        fn open(&self) -> BoxFut<'_, Result<bool, HookError>> {
            self.0.open()
        }
    }

    #[tokio::test]
    async fn an_open_that_outlives_its_deadline_is_fenced_before_the_call_returns() {
        let d = tempfile::tempdir().unwrap();
        let (addr, st) = kvt::fake(false, 100).await;
        let h = Hook::new("evo", Fence::new(d.path().join("fence")), Slow(KvBackend::new(addr, None, 1), Duration::from_millis(150)));
        let mut c = call(7, "evo");
        c.until_ms = boot_ms() + 50;
        assert_eq!(h.promote(&c).await.unwrap_err().status(), 408);
        assert_eq!(st.lock().unwrap().min_replicas, 99, "fenced again");
        assert!(h.until.lock().unwrap().is_none());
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
    async fn a_pg_keepalive_opens_a_primary_that_refuses_writes() {
        let (h, f, _d) = pg_hook("evo", true, 100);
        h.promote(&call(7, "evo")).await.unwrap();
        f.0.lock().unwrap().live.insert("default_transaction_read_only".into(), "on".into());
        h.keepalive(&call(7, "evo")).await.unwrap();
        assert_eq!(f.0.lock().unwrap().live["default_transaction_read_only"], "off");
    }

    #[tokio::test]
    async fn a_pg_keepalive_leaves_the_synchronous_standby_names_an_operator_set() {
        let (h, f, _d) = pg_hook("evo", true, 100);
        h.promote(&call(7, "evo")).await.unwrap();
        f.0.lock().unwrap().live.insert("synchronous_standby_names".into(), "FIRST 1 (by_hand)".into());
        let before = f.0.lock().unwrap().log.len();
        h.keepalive(&call(7, "evo")).await.unwrap();
        let p = f.0.lock().unwrap();
        assert_eq!(p.live["synchronous_standby_names"], "FIRST 1 (by_hand)");
        assert!(p.log[before..].iter().all(|s| !s.starts_with("ALTER SYSTEM")), "{:?}", &p.log[before..]);
    }

    #[tokio::test]
    async fn the_watchdog_does_not_fence_a_pg_primary_the_hook_holds_no_deadline_for() {
        let (h, f, _d) = pg_hook("evo", false, 100);
        assert!(!h.watchdog().await.unwrap());
        assert!(f.0.lock().unwrap().log.iter().all(|s| !s.starts_with("ALTER SYSTEM")));
    }

    #[tokio::test]
    async fn a_replica_is_ready_once_its_link_has_been_up_under_this_process() {
        let (h, st, _d) = kv_hook("van", false, 100).await;
        st.lock().unwrap().link_down = true;
        assert!(!h.position().await.unwrap().ready, "never followed a writer since it started");
        st.lock().unwrap().link_down = false;
        assert!(h.position().await.unwrap().ready, "its link is up");
        st.lock().unwrap().link_down = true;
        assert!(h.position().await.unwrap().ready, "it holds what it synced when the link drops");
        // A new process has synced nothing.
        {
            let mut s = st.lock().unwrap();
            s.run_id = "r2".into();
        }
        assert!(!h.position().await.unwrap().ready);
        st.lock().unwrap().link_down = false;
        assert!(h.position().await.unwrap().ready);
    }

    #[tokio::test]
    async fn a_master_is_ready_and_a_demoted_one_is_not_until_it_follows() {
        let (h, st, _d) = kv_hook("dgx", true, 500).await;
        st.lock().unwrap().run_id = "r9".into();
        assert!(h.position().await.unwrap().ready, "a master holds what it acknowledged");
        let mut c = call(9, "evo");
        c.follow = Some("10.0.0.57:6380".into());
        st.lock().unwrap().link_down = true;
        h.demote(&c).await.unwrap();
        assert!(!h.position().await.unwrap().ready, "following a new writer, not yet linked to it");
        st.lock().unwrap().link_down = false;
        assert!(h.position().await.unwrap().ready);
    }

    #[tokio::test]
    async fn a_hook_that_restarts_beside_a_replica_whose_link_is_up_reports_it_ready() {
        let d = tempfile::tempdir().unwrap();
        let (addr, st) = kvt::fake(false, 100).await;
        let h = Hook::new("van", Fence::new(d.path().join("fence")), KvBackend::new(addr.clone(), None, 1));
        assert!(h.position().await.unwrap().ready);
        st.lock().unwrap().link_down = true;
        let restarted = Hook::new("van", Fence::new(d.path().join("fence")), KvBackend::new(addr, None, 1));
        assert!(!restarted.position().await.unwrap().ready, "a hook that never saw the link up cannot say the replica synced");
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
        c.until_ms = boot_ms() + 50;
        h.promote(&c).await.unwrap();
        assert_eq!(f.0.lock().unwrap().live["default_transaction_read_only"], "off");
        f.0.lock().unwrap().superuser = true;
        tokio::time::sleep(Duration::from_millis(120)).await;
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
        Fence::new(d.path().join("fence")).persist(FenceRecord { epoch: 13, holder: "evo".into(), reseed_above: Some(0) }).unwrap();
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
    async fn a_kv_master_resyncs_instead_of_being_marked() {
        let (h, _st, d) = kv_hook("dgx", true, 500).await;
        h.demote(&call(9, "evo")).await.unwrap();
        assert_eq!(mark(&d), None);
        let p = h.position().await.unwrap();
        assert_eq!((p.timeline, p.reseeded), (None, true));
    }
}

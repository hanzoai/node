// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Reader-Writer GPU lease coordinator for `TasksWorker`.
//!
//! Coordinates two classes of GPU jobs against a single host's unified memory and
//! `hanzod`'s managed resident `hanzo-engine`:
//!
//! 1. **Shared inference readers** (refcounted, up to `max_shared_readers_per_model`,
//!    default `4`, configurable via `tasks_worker.max_shared_readers_per_model` or
//!    `HANZO_MAX_SHARED_READERS` up to `64`): multiple compatible jobs/benchmarks
//!    targeting the *already-loaded* resident weights run concurrently against the
//!    same loaded engine with zero duplicate weight allocation, injecting
//!    `HANZO_ENGINE_URL` and holding an engine [`Flight`] so the weights cannot be
//!    unloaded mid-run.
//! 2. **Exclusive GPU writers**: jobs requiring different weights, a standalone
//!    engine, or training take a writer-preference lock — immediately halting new
//!    shared readers so writers never starve — wait for active shared readers to
//!    drain to `0`, cleanly unload an idle managed resident engine (if needed for
//!    headroom or the `max_concurrent_large_models=1` slot), run exclusively, and
//!    restore the resident engine on completion, failure, cancellation, or timeout.

use crate::engine::{Engine, Target};
use crate::memory_admission::{self, LARGE_MODEL_THRESHOLD_BYTES};
use serde_json::{json, Value};
use std::path::Path;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};
use tokio::sync::Notify;

/// Default concurrent shared inference readers allowed against one loaded model.
pub const DEFAULT_MAX_SHARED_READERS_PER_MODEL: usize = 4;

/// Hard upper bound on `max_shared_readers_per_model`.
pub const MAX_SHARED_READERS_CAP: usize = 64;

/// Default maximum time an exclusive writer waits for active shared readers to drain.
pub const DEFAULT_READER_DRAIN_SECS: u64 = 30;

const GIB: usize = 1024 * 1024 * 1024;
const LARGE_MODEL_THRESHOLD_GIB: u64 = (LARGE_MODEL_THRESHOLD_BYTES >> 30) as u64;

/// Reads `HANZO_MAX_SHARED_READERS` env override if set and valid.
pub fn env_max_shared_readers() -> Option<usize> {
    std::env::var("HANZO_MAX_SHARED_READERS")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|&n| n >= 1)
        .map(|n| n.clamp(1, MAX_SHARED_READERS_CAP))
}

/// Classification of a GPU job relative to `hanzod`'s currently loaded resident model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GpuJobMode {
    /// Job targets the already-loaded resident model and takes a shared reader slot.
    SharedReader { engine_url: String },
    /// Job explicitly requested a shared resident model that is unavailable or mismatched.
    Defer(&'static str),
    /// Job needs exclusive GPU ownership (different weights, standalone engine, or training).
    Exclusive,
}

#[derive(Debug)]
struct LeaseState {
    active_readers: usize,
    max_readers: usize,
    writer_active: bool,
    waiting_writers: usize,
}

/// Writer-preference reader-writer coordinator for GPU jobs on one node.
pub struct GpuLeaseCoordinator {
    state: StdMutex<LeaseState>,
    changed: Notify,
}

/// Refcounted shared reader slot held for the lifetime of a compatible inference job.
pub struct SharedReaderGuard {
    coord: Arc<GpuLeaseCoordinator>,
    port: u16,
    _target: Option<Target>,
}

impl SharedReaderGuard {
    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn engine_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }
}

impl Drop for SharedReaderGuard {
    fn drop(&mut self) {
        // Drop the engine Flight (inside Target) before notifying waiters so an awaiting
        // writer observes zero in-flight engine requests immediately upon wakeup.
        self._target = None;
        let mut st = self.coord.state.lock().unwrap();
        st.active_readers = st.active_readers.saturating_sub(1);
        drop(st);
        self.coord.changed.notify_waiters();
    }
}

/// RAII guard for a daemon-managed resident engine suspended for an exclusive GPU job.
/// Call [`Self::restore`] after the job finishes (or fails/times out); dropping without
/// restoring spawns a background restore task as a safety net.
pub struct SuspendedEngineGuard {
    engine: Arc<Engine>,
    token: Option<u64>,
}

impl SuspendedEngineGuard {
    pub fn new(engine: Arc<Engine>, token: u64) -> Self {
        Self {
            engine,
            token: Some(token),
        }
    }

    pub async fn restore(mut self) -> std::io::Result<Option<u16>> {
        if let Some(tok) = self.token.take() {
            self.engine.restore_suspended(tok).await
        } else {
            Ok(self.engine.port())
        }
    }
}

impl Drop for SuspendedEngineGuard {
    fn drop(&mut self) {
        if let Some(tok) = self.token.take() {
            let engine = Arc::clone(&self.engine);
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    let _ = engine.restore_suspended(tok).await;
                });
            }
        }
    }
}

/// Exclusive GPU writer lock held for the lifetime of an exclusive job (and any
/// resident-engine unload + restore bracketing it).
pub struct ExclusiveWriterGuard {
    coord: Arc<GpuLeaseCoordinator>,
}

impl Drop for ExclusiveWriterGuard {
    fn drop(&mut self) {
        let mut st = self.coord.state.lock().unwrap();
        st.writer_active = false;
        drop(st);
        self.coord.changed.notify_waiters();
    }
}

/// Ensures `waiting_writers` is decremented if `acquire_exclusive` is cancelled or times out.
struct WriterWaitGuard<'a> {
    coord: &'a GpuLeaseCoordinator,
    armed: bool,
}

impl Drop for WriterWaitGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let mut st = self.coord.state.lock().unwrap();
            st.waiting_writers = st.waiting_writers.saturating_sub(1);
            drop(st);
            self.coord.changed.notify_waiters();
        }
    }
}

impl GpuLeaseCoordinator {
    pub fn new(max_readers: usize) -> Arc<Self> {
        Arc::new(Self {
            state: StdMutex::new(LeaseState {
                active_readers: 0,
                max_readers: max_readers.clamp(1, MAX_SHARED_READERS_CAP),
                writer_active: false,
                waiting_writers: 0,
            }),
            changed: Notify::new(),
        })
    }

    pub fn set_max_readers(&self, max_readers: usize) {
        let clamped = max_readers.clamp(1, MAX_SHARED_READERS_CAP);
        self.state.lock().unwrap().max_readers = clamped;
        self.changed.notify_waiters();
    }

    pub fn max_readers(&self) -> usize {
        self.state.lock().unwrap().max_readers
    }

    pub fn active_readers(&self) -> usize {
        self.state.lock().unwrap().active_readers
    }

    pub fn writer_active(&self) -> bool {
        self.state.lock().unwrap().writer_active
    }

    pub fn waiting_writers(&self) -> usize {
        self.state.lock().unwrap().waiting_writers
    }

    /// True if a new shared inference reader could currently be admitted.
    pub fn can_admit_shared(&self) -> bool {
        let st = self.state.lock().unwrap();
        !st.writer_active && st.waiting_writers == 0 && st.active_readers < st.max_readers
    }

    pub fn snapshot_json(&self) -> Value {
        let st = self.state.lock().unwrap();
        json!({
            "active_readers": st.active_readers,
            "max_readers": st.max_readers,
            "writer_active": st.writer_active,
            "waiting_writers": st.waiting_writers,
        })
    }

    /// Acquires a shared reader slot against `engine`, taking an engine [`Flight`] so the
    /// loaded weights stay pinned while this reader runs. Writer-preference: fails cleanly
    /// if a writer is active or waiting, or if `max_readers` is reached.
    pub fn try_acquire_shared(
        self: &Arc<Self>,
        engine: &Engine,
    ) -> Result<SharedReaderGuard, &'static str> {
        let mut st = self.state.lock().unwrap();
        if st.writer_active {
            return Err("gpu_exclusive_active");
        }
        if st.waiting_writers > 0 {
            return Err("gpu_writer_waiting");
        }
        if st.active_readers >= st.max_readers {
            return Err("shared_readers_at_cap");
        }
        let Some(target) = engine.serving_target() else {
            return Err("resident_engine_not_serving");
        };
        let port = target.port;
        st.active_readers += 1;
        Ok(SharedReaderGuard {
            coord: Arc::clone(self),
            port,
            _target: Some(target),
        })
    }

    /// Low-level shared reader acquisition with an explicit port and optional [`Target`].
    #[cfg(test)]
    pub fn try_acquire_shared_with(
        self: &Arc<Self>,
        port: u16,
        target: Option<Target>,
    ) -> Result<SharedReaderGuard, &'static str> {
        let mut st = self.state.lock().unwrap();
        if st.writer_active {
            return Err("gpu_exclusive_active");
        }
        if st.waiting_writers > 0 {
            return Err("gpu_writer_waiting");
        }
        if st.active_readers >= st.max_readers {
            return Err("shared_readers_at_cap");
        }
        st.active_readers += 1;
        Ok(SharedReaderGuard {
            coord: Arc::clone(self),
            port,
            _target: target,
        })
    }

    /// Acquires the exclusive GPU writer lock. Immediately blocks new shared readers
    /// (writer-preference) and waits up to `drain_timeout` for active readers (and any
    /// prior writer) to finish.
    pub async fn acquire_exclusive(
        self: &Arc<Self>,
        drain_timeout: Duration,
    ) -> Result<ExclusiveWriterGuard, &'static str> {
        {
            let mut st = self.state.lock().unwrap();
            st.waiting_writers += 1;
        }
        let mut wait_guard = WriterWaitGuard {
            coord: self,
            armed: true,
        };
        let deadline = Instant::now() + drain_timeout;
        loop {
            let notified = self.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut st = self.state.lock().unwrap();
                if !st.writer_active && st.active_readers == 0 {
                    st.waiting_writers = st.waiting_writers.saturating_sub(1);
                    st.writer_active = true;
                    wait_guard.armed = false;
                    return Ok(ExclusiveWriterGuard {
                        coord: Arc::clone(self),
                    });
                }
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() || tokio::time::timeout(left, notified).await.is_err() {
                let reason = {
                    let st = self.state.lock().unwrap();
                    if st.writer_active {
                        "gpu_exclusive_active"
                    } else {
                        "gpu_readers_active"
                    }
                };
                return Err(reason);
            }
        }
    }
}

/// Decides whether a GPU job can run as a shared reader against `engine`'s already-loaded
/// resident model, must defer due to a requested resident model mismatch, or needs an
/// exclusive GPU writer lock.
pub fn classify_gpu_job(
    input: &Value,
    engine: &Engine,
    live_identity: Option<&Value>,
) -> GpuJobMode {
    if input
        .get("exclusive_gpu")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return GpuJobMode::Exclusive;
    }

    let mem_gb = input.get("memory_gb").and_then(Value::as_u64).unwrap_or(0);
    let shared_model_bool = input.get("shared_model").and_then(Value::as_bool);
    let shared_model_name = input
        .get("shared_model")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let reuse_loaded = input
        .get("reuse_loaded_model")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let explicit_shared =
        shared_model_bool == Some(true) || shared_model_name.is_some() || reuse_loaded;

    if shared_model_bool == Some(false) {
        return GpuJobMode::Exclusive;
    }

    let requested_model = shared_model_name.or_else(|| {
        input
            .get("model_id")
            .or_else(|| input.get("model"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
    });
    let requested_sha = input
        .get("checkpoint_sha256")
        .and_then(Value::as_str)
        .or_else(|| {
            input
                .pointer("/required_identity/base_model_sha256")
                .and_then(Value::as_str)
        })
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let Some(port) = engine.port() else {
        return if explicit_shared {
            GpuJobMode::Defer("resident_engine_not_loaded")
        } else {
            GpuJobMode::Exclusive
        };
    };

    let model_matches = requested_model.map_or(true, |m| engine.serves_model(m));
    let sha_matches = requested_sha.map_or(true, |sha| {
        live_identity
            .and_then(|v| v.get("base_model_sha256"))
            .and_then(Value::as_str)
            == Some(sha)
    });

    if explicit_shared {
        if model_matches && sha_matches {
            return GpuJobMode::SharedReader {
                engine_url: format!("http://127.0.0.1:{port}"),
            };
        }
        return GpuJobMode::Defer("resident_model_mismatch");
    }

    if (requested_model.is_some() || requested_sha.is_some())
        && model_matches
        && sha_matches
        && mem_gb < LARGE_MODEL_THRESHOLD_GIB
    {
        return GpuJobMode::SharedReader {
            engine_url: format!("http://127.0.0.1:{port}"),
        };
    }

    GpuJobMode::Exclusive
}

/// Checks `/run/hanzo/memory-admission.json` (or `ledger_path`) for unmanaged peer large
/// models (`>= 8 GiB` weights) whose PID is NOT `managed_engine_pid`.
///
/// When an exclusive GPU job could launch a large model (`need_gb == 0` or `>= 8 GiB`) and
/// unmanaged peer large models already saturate `max_concurrent_large_models`, returns
/// `Some("large_model_active")` so `tasks_worker` defers cleanly instead of admitting a job
/// into an immediate `ERR_UNIFIED_MEMORY_ADMISSION_DENIED`.
pub fn unmanaged_large_model_conflict(
    ledger_path: &Path,
    managed_engine_pid: Option<u32>,
    need_gb: u64,
) -> Option<&'static str> {
    let may_load_large = need_gb == 0 || need_gb >= LARGE_MODEL_THRESHOLD_GIB;
    if !may_load_large {
        return None;
    }
    let unmanaged =
        memory_admission::unmanaged_large_model_leases_at(ledger_path, managed_engine_pid)
            .unwrap_or_default();
    if unmanaged.len() >= memory_admission::max_concurrent_large_models() {
        return Some("large_model_active");
    }
    None
}

/// Determines whether `hanzod`'s managed resident engine should be cleanly unloaded before
/// running an exclusive GPU job, and estimates the bytes unloading it would reclaim.
pub fn resident_unload_plan(
    ledger_path: &Path,
    engine: &Engine,
    exclusive_requested: bool,
    need_gb: u64,
    keep_gb: u64,
) -> (bool, usize) {
    if engine.port().is_none() {
        return (false, 0);
    }
    let reclaimable = engine
        .child_pid()
        .map(|pid| memory_admission::pid_reclaimable_bytes_at(ledger_path, pid))
        .unwrap_or(0);
    let may_load_large = need_gb == 0 || need_gb >= LARGE_MODEL_THRESHOLD_GIB;
    let holds_large_slot = engine.child_pid().is_some_and(|pid| {
        memory_admission::active_leases_at(ledger_path)
            .ok()
            .is_some_and(|leases| {
                leases
                    .iter()
                    .any(|l| l.pid == pid && l.weights_bytes >= LARGE_MODEL_THRESHOLD_BYTES)
            })
    });
    let need_bytes = (need_gb as usize)
        .saturating_add(keep_gb as usize)
        .saturating_mul(GIB);
    let tight_headroom = need_bytes > 0
        && memory_admission::measured_available_at(ledger_path)
            .ok()
            .is_some_and(|avail| avail < need_bytes);
    let unload = exclusive_requested || may_load_large || holds_large_slot || tight_headroom;
    (unload, reclaimable)
}

// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Outbound `hanzoai/tasks` linked-machine worker embedded inside `hanzod`.
//!
//! Registers machine presence in `/v1/workflow/namespaces/fleet/activities` and
//! claims queued work from `/v1/workflow/namespaces/gpu/activities/claim`
//! (with rolling transition fallback to `gpu-jobs` when `compat_legacy_gpu_jobs`
//! is enabled) reactively via outbound SSE (`/v1/workflow/events`) and
//! in-process `Notify` busy-to-idle transitions — with zero fragile polling timers.

mod admin;
mod authz;
mod claim;
mod config;
mod delivery;
mod eval;
mod exec;
pub(crate) mod gpu_lease;
#[cfg(test)]
mod gpu_lease_tests;
mod hardware;
mod heartbeat;
mod placement;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_authz;
#[cfg(test)]
mod tests_authz_extra;
#[cfg(test)]
mod tests_core;
#[cfg(test)]
mod tests_grants;
#[cfg(test)]
mod tests_queue;
#[cfg(test)]
mod tests_queue_extra;

pub use config::{GrantOpError, TrustedGrant, WorkerConfig, WorkerConfigPatch, WorkerMetrics};
#[cfg(test)]
pub use hardware::GpuInventory;
pub use hardware::{
    canonical_arch, canonical_os, ci_labels_for, detect_hardware, gpu_backend, parse_memory_gb,
    sanitize_hostname, HardwareInventory,
};

use crate::bot::Bot;
use crate::cluster::ClusterCore;
use crate::dev::Dev;
use crate::engine::Engine;
use crate::me;
use crate::research::Research;
use crate::team::Team;
#[cfg(test)]
pub(crate) use config::normalize_trusted_grants;
pub(crate) use config::{
    accepts_org_members, accepts_others, normalize_trusted_submitters, parse_rfc3339_utc_secs,
    parse_trusted_submitters, targeted_by_default,
};
use config::{load_worker_config, WorkerLiveState};
#[cfg(test)]
use config::{load_worker_config_at, persist_worker_config_at};
pub(crate) use delivery::safe_id;
pub(crate) use hardware::companion_hanzo_link_running;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};

pub(super) const DEFAULT_CLOUD_API: &str = "https://api.hanzo.ai";
pub(super) const ENGINE_API: &str = "/v1/workflow";
pub(super) const FLEET_NS: &str = "fleet";
pub(super) const JOBS_NS: &str = "gpu";
pub(super) const LEGACY_JOBS_NS: &str = "gpu-jobs";
const HEARTBEAT_SECS: u64 = 30;
const IDLE_HEARTBEAT_SECS: u64 = 45;
pub(super) const FLEET_HTTP_KEEPALIVE_SECS: u64 = 90;
pub(super) const JOB_HEARTBEAT_SECS: u64 = 15;
pub(super) const CLAIM_LEASE_SECS: u64 = 180;
/// CPU jobs a worker runs at once unless `tasks_worker.cpu_slots` says otherwise.
pub(super) const DEFAULT_CPU_SLOTS: usize = 4;
const MAX_CPU_SLOTS: usize = 64;

/// What a held GPU lock is: the open lock file on unix.
#[cfg(unix)]
pub(super) type GpuLock = std::fs::File;
#[cfg(not(unix))]
pub(super) type GpuLock = ();

/// The jobs one worker runs at once: up to `cpu_slots` CPU jobs, and up to
/// `gpu_limit` exclusive GPU jobs (`1` on single-GPU/0-GPU hosts, `N` on N-GPU hosts).
pub(super) struct Slots {
    cpu: Arc<Semaphore>,
    gpu: Arc<Semaphore>,
    cpu_limit: usize,
    gpu_limit: usize,
}

impl Slots {
    fn new(cpu_slots: usize, gpu_count: usize) -> Self {
        let cpu_limit = cpu_slots.clamp(1, MAX_CPU_SLOTS);
        let gpu_limit = gpu_count.max(1);
        Self {
            cpu: Arc::new(Semaphore::new(cpu_limit)),
            gpu: Arc::new(Semaphore::new(gpu_limit)),
            cpu_limit,
            gpu_limit,
        }
    }

    pub(super) fn any_free(&self) -> bool {
        self.cpu.available_permits() > 0 || self.gpu.available_permits() > 0
    }

    pub(super) fn take(&self, gpu: bool) -> Option<OwnedSemaphorePermit> {
        let slot = if gpu { &self.gpu } else { &self.cpu };
        Arc::clone(slot).try_acquire_owned().ok()
    }

    pub(super) fn gpu_running(&self) -> usize {
        self.gpu_limit.saturating_sub(self.gpu.available_permits())
    }

    fn json(&self) -> Value {
        json!({
            "cpu": { "limit": self.cpu_limit, "running": self.cpu_limit - self.cpu.available_permits() },
            "gpu": { "limit": self.gpu_limit, "running": self.gpu_limit - self.gpu.available_permits() },
        })
    }
}

/// Counts one of this worker's own runs for as long as it is held.
pub(super) struct Own<'a>(&'a AtomicUsize);

impl<'a> Own<'a> {
    pub(super) fn hold(count: &'a AtomicUsize) -> Self {
        count.fetch_add(1, Ordering::SeqCst);
        Self(count)
    }
}

impl Drop for Own<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

pub(super) fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub(super) fn rfc3339_now() -> String {
    let secs = now_secs();
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let ss = rem % 60;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

pub struct TasksWorker {
    pub(super) cfg: Mutex<WorkerConfig>,
    pub(super) hw: HardwareInventory,
    pub(in crate::tasks_worker) state: Mutex<WorkerLiveState>,
    pub metrics: WorkerMetrics,
    pub(super) dev: Arc<Dev>,
    pub(super) research: Arc<Research>,
    pub(super) bot: Arc<Bot>,
    pub(super) team: Arc<Team>,
    pub(super) engine: Arc<Engine>,
    pub(super) cluster: Arc<ClusterCore>,
    pub(super) idle_notify: Arc<Notify>,
    pub(super) wake_notify: Arc<Notify>,
    pub(super) zap_wake_notify: Arc<Notify>,
    pub(super) stopped: AtomicBool,
    token_override: Mutex<Option<String>>,
    /// Who this machine is signed in as, asked at each job: the person whose jobs it runs.
    owner: fn() -> Option<String>,
    /// The org this machine is signed in or linked under (e.g. `"hanzo"`), asked at each
    /// job to authorize cloud-vouched same-org members when `accept_org_members` is on.
    org: fn() -> Option<String>,
    /// The id the cloud registry issued this host when it linked, asked each time
    /// the queues are listed: the one address its work arrives at.
    device: fn() -> Option<String>,
    storage: fn(&str, u64) -> Result<(), String>,
    cached_cli_token: Mutex<Option<(String, i64)>>,
    gpu_lock_path: PathBuf,
    pub(super) ledger_path: PathBuf,
    pub(super) gpu_lease: Arc<gpu_lease::GpuLeaseCoordinator>,
    pub(super) reader_drain_timeout: Duration,
    gpu_util_cache: Mutex<Option<(Instant, Option<f64>)>>,
    pub(super) forbidden_queues: Mutex<HashMap<String, (u32, Instant)>>,
    pub(super) slots: Slots,
    /// Research runs this worker started, so its own jobs do not read as
    /// someone else's work on the host and stop it claiming the next one.
    pub(super) own_research: AtomicUsize,
    /// Optional daemon-wide shared multiplexed `/v1/zap` client (`ZapClient`).
    shared_zap: Mutex<Option<Arc<crate::zap_client::ZapClient>>>,
    /// Last time `/namespaces/fleet/activities/{wid}/{wid}/heartbeat` succeeded via HTTP,
    /// used to throttle redundant idle HTTP POSTs to `FLEET_HTTP_KEEPALIVE_SECS` when ZAP is connected.
    pub(super) last_fleet_http_hb: Mutex<Option<Instant>>,
}

/// One bad device reading makes the host load unknown.
fn gpu_load(readings: &str) -> Option<f64> {
    let mut peak = None;
    for line in readings.lines() {
        let load = line.trim().parse::<f64>().ok()?;
        if !(0.0..=100.0).contains(&load) {
            return None;
        }
        peak = Some(peak.map_or(load, |p: f64| p.max(load)));
    }
    peak
}

/// The sub of the identity this machine is signed in as, if any.
fn signed_in() -> Option<String> {
    crate::me::owner().map(|o| o.sub)
}

/// The org this machine is signed in or linked under, if any.
fn signed_in_org() -> Option<String> {
    crate::me::active_org()
}

/// The registry id of this host while the key on disk is the one that linked it.
fn linked_device() -> Option<String> {
    let key = crate::machine::key_path()?;
    crate::machine::advertised(&crate::engine::config_path(), &key).map(|l| l.id)
}

/// A registry device id: `dev_` and 32 lowercase hex digits (`src_` for a record
/// the registry minted under its former name). Nothing else is put in a queue name.
pub(crate) fn is_device_id(id: &str) -> bool {
    let Some(hex) = id.strip_prefix("dev_").or_else(|| id.strip_prefix("src_")) else {
        return false;
    };
    hex.len() == 32 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Parses a per-GPU id `<device_id>-gpu<index>` into `(device_id, index)`.
pub(crate) fn parse_gpu_id(id: &str) -> Option<(&str, usize)> {
    let (dev, idx_str) = id.rsplit_once("-gpu")?;
    if !is_device_id(dev) || idx_str.is_empty() || !idx_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let idx = idx_str.parse::<usize>().ok()?;
    Some((dev, idx))
}

#[cfg(test)]
pub(crate) fn is_gpu_id(id: &str) -> bool {
    parse_gpu_id(id).is_some()
}

impl TasksWorker {
    pub fn new(
        dev: Arc<Dev>,
        research: Arc<Research>,
        bot: Arc<Bot>,
        team: Arc<Team>,
        engine: Arc<Engine>,
        cluster: Arc<ClusterCore>,
        idle_notify: Arc<Notify>,
    ) -> Arc<Self> {
        let hw = detect_hardware();
        let cfg = load_worker_config(&hw);
        let slots = Slots::new(cfg.cpu_slots, hw.gpus.len());
        let gpu_lease = gpu_lease::GpuLeaseCoordinator::new(cfg.max_shared_readers_per_model);
        let gpu_lock_path = match cfg.gpu_lock_path.as_deref() {
            Some(p) => PathBuf::from(p),
            None => dirs::home_dir()
                .unwrap_or_else(|| PathBuf::from("."))
                .join(".hanzo")
                .join("research")
                .join("controller")
                .join("gpu.lock"),
        };
        let ledger_path = crate::memory_admission::default_ledger_path();
        Arc::new(Self {
            cfg: Mutex::new(cfg),
            hw,
            state: Mutex::new(WorkerLiveState::default()),
            metrics: WorkerMetrics::default(),
            dev,
            research,
            bot,
            team,
            engine,
            cluster,
            idle_notify,
            wake_notify: Arc::new(Notify::new()),
            zap_wake_notify: Arc::new(Notify::new()),
            stopped: AtomicBool::new(false),
            token_override: Mutex::new(None),
            owner: signed_in,
            org: signed_in_org,
            device: linked_device,
            storage: crate::storage_admission::check_workload_admission,
            cached_cli_token: Mutex::new(None),
            gpu_lock_path,
            ledger_path,
            gpu_lease,
            reader_drain_timeout: Duration::from_secs(gpu_lease::DEFAULT_READER_DRAIN_SECS),
            gpu_util_cache: Mutex::new(None),
            forbidden_queues: Mutex::new(HashMap::new()),
            slots,
            own_research: AtomicUsize::new(0),
            shared_zap: Mutex::new(None),
            last_fleet_http_hb: Mutex::new(None),
        })
    }

    /// Attaches the daemon-wide shared multiplexed `/v1/zap` client so workflow
    /// wake pushes and ready updates share one authenticated connection with
    /// `network_worker` and other subsystems.
    pub fn set_shared_zap(&self, client: Arc<crate::zap_client::ZapClient>) {
        *self.shared_zap.lock().unwrap() = Some(client);
        self.wake();
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub fn for_test(
        cfg: WorkerConfig,
        hw: HardwareInventory,
        dev: Arc<Dev>,
        research: Arc<Research>,
        bot: Arc<Bot>,
        team: Arc<Team>,
        engine: Arc<Engine>,
        cluster: Arc<ClusterCore>,
        idle_notify: Arc<Notify>,
        token: &str,
        gpu_lock_path: PathBuf,
    ) -> Arc<Self> {
        let slots = Slots::new(cfg.cpu_slots, hw.gpus.len());
        let gpu_lease = gpu_lease::GpuLeaseCoordinator::new(cfg.max_shared_readers_per_model);
        let ledger_path = gpu_lock_path
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."))
            .join("memory-admission.json");
        Arc::new(Self {
            cfg: Mutex::new(cfg),
            hw,
            state: Mutex::new(WorkerLiveState::default()),
            metrics: WorkerMetrics::default(),
            dev,
            research,
            bot,
            team,
            engine,
            cluster,
            idle_notify,
            wake_notify: Arc::new(Notify::new()),
            zap_wake_notify: Arc::new(Notify::new()),
            stopped: AtomicBool::new(false),
            token_override: Mutex::new(Some(token.to_string())),
            owner: || Some("sub-test-owner".to_string()),
            org: || Some("hanzo".to_string()),
            device: || Some(tests::DEVICE.to_string()),
            storage: tests::storage,
            cached_cli_token: Mutex::new(None),
            gpu_lock_path,
            ledger_path,
            gpu_lease,
            reader_drain_timeout: Duration::from_secs(5),
            gpu_util_cache: Mutex::new(None),
            forbidden_queues: Mutex::new(HashMap::new()),
            slots,
            own_research: AtomicUsize::new(0),
            shared_zap: Mutex::new(None),
            last_fleet_http_hb: Mutex::new(None),
        })
    }

    pub fn wake(&self) {
        self.wake_notify.notify_one();
        self.zap_wake_notify.notify_one();
    }

    /// This machine as detected: GPUs, CPUs, memory.
    pub fn physical(&self) -> crate::capacity::Capacity {
        crate::capacity::Capacity::of(&self.hw)
    }

    /// What the node capacity policy leaves to this worker now.
    pub(super) fn effective(&self) -> crate::capacity::Capacity {
        crate::capacity::effective(self.physical())
    }

    /// True while the policy holds back a GPU this machine has: GPU work waits,
    /// and the GPU's lock and utilisation are not this worker's to watch.
    pub(super) fn gpu_withheld(&self) -> bool {
        !self.hw.gpus.is_empty() && self.effective().gpus == 0
    }

    pub fn shutdown(&self) {
        self.stopped.store(true, Ordering::SeqCst);
        self.wake_notify.notify_waiters();
        self.zap_wake_notify.notify_waiters();
        self.idle_notify.notify_waiters();
    }

    pub fn active_token(&self) -> Option<String> {
        if let Some(ref tok) = *self.token_override.lock().unwrap() {
            let trimmed = tok.trim();
            return if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            };
        }
        if let Some(cmd) = me::token_command() {
            return me::command_token(&cmd);
        }
        if let Ok(env_tok) = std::env::var("HANZOD_TASKS_TOKEN") {
            if !env_tok.trim().is_empty() {
                return Some(env_tok.trim().to_string());
            }
        }
        let now = now_secs() as i64;
        if let Some((_, t)) = me::tokens() {
            let tok = t.access_token.trim();
            if !tok.is_empty() && me::expiry(tok).map_or(true, |exp| exp > now + 30) {
                return Some(tok.to_string());
            }
        }
        if let Some((ref tok, exp)) = *self.cached_cli_token.lock().unwrap() {
            if exp > now + 60 {
                return Some(tok.clone());
            }
        }
        let refreshed = me::refresh_token()?;
        let exp = me::expiry(&refreshed).unwrap_or(now + 900);
        *self.cached_cli_token.lock().unwrap() = Some((refreshed.clone(), exp));
        Some(refreshed)
    }

    /// Reactively force-mint a fresh worker token on demand (e.g. after HTTP 401
    /// or expired credential), clearing any in-memory token cache first. Zero
    /// timers, loops, or watchers.
    pub fn refresh_active_token(&self) -> Option<String> {
        if self.token_override.lock().unwrap().is_some() {
            return None;
        }
        *self.cached_cli_token.lock().unwrap() = None;
        let now = now_secs() as i64;
        let refreshed = me::force_refresh_token()?;
        let exp = me::expiry(&refreshed).unwrap_or(now + 900);
        *self.cached_cli_token.lock().unwrap() = Some((refreshed.clone(), exp));
        Some(refreshed)
    }

    pub fn capabilities(&self) -> Vec<String> {
        let mut caps = vec![
            "hanzod.run".to_string(),
            "gen.run".to_string(),
            "coding.run".to_string(),
            "research.bench".to_string(),
            "research.tick".to_string(),
            "bot.run".to_string(),
            "team.task".to_string(),
            "fn.run".to_string(),
            eval::TYPE.to_string(),
        ];
        if self.engine.port().is_some() {
            caps.push("engine.serve".to_string());
            if let Some(m) = self.engine.active_model_id() {
                if m.to_ascii_lowercase().contains("zen7") {
                    caps.push("zen7.serve".to_string());
                }
            }
        }
        if self.cluster.is_ready() {
            caps.push("k3s.ready".to_string());
        }
        caps
    }

    /// Switches this worker to queue-only mode (see [`Self::claim_queues`]).
    pub fn queue_only(&self) {
        let mut c = self.cfg.lock().unwrap();
        c.queue_only = true;
        c.worker_id = format!("{}-queue", self.hw.hostname);
        if c.min_free_memory_gb == 0 {
            c.min_free_memory_gb =
                crate::memory_admission::default_os_safety_floor_gib(self.hw.memory_bytes as usize)
                    .max(4);
        }
    }

    pub fn claim_queues(&self) -> Vec<String> {
        self.claim_queues_for((self.device)().as_deref())
    }

    pub(super) fn claim_queues_for(&self, device: Option<&str>) -> Vec<String> {
        self.claim_queues_for_namespace(device, JOBS_NS)
    }

    pub(super) fn claim_queues_for_namespace(
        &self,
        device: Option<&str>,
        namespace: &str,
    ) -> Vec<String> {
        let cfg = self.cfg.lock().unwrap().clone();
        let device = device.filter(|id| is_device_id(id));

        let mut queue_bases = Vec::with_capacity(2);
        if let Some(id) = device {
            queue_bases.push(format!("queue:{id}"));
        }
        if cfg.queue_only || !cfg.targeted_only {
            queue_bases.push("queue:any".to_string());
        }

        let mut q = Vec::new();
        for tier in ["p1", "p2", "p3", "p4"] {
            if !cfg.tiers.is_empty() && !cfg.tiers.iter().any(|t| t == tier) {
                continue;
            }
            for b in &queue_bases {
                q.push(format!("{b}.{tier}"));
            }
        }

        if cfg.queue_only {
            return q;
        }

        let mut embedded_bases = Vec::with_capacity(4);
        if let Some(id) = device {
            embedded_bases.push(format!("gpu:{id}"));
            embedded_bases.push(format!("hanzod:{id}"));
        }
        if !cfg.targeted_only {
            embedded_bases.push(namespace.to_string());
        }

        for tier in ["high", "", "low"] {
            let name = if tier.is_empty() { "normal" } else { tier };
            if !cfg.tiers.is_empty() && !cfg.tiers.iter().any(|t| t == name) {
                continue;
            }
            for b in &embedded_bases {
                q.push(if tier.is_empty() {
                    b.clone()
                } else {
                    format!("{b}.{tier}")
                });
            }
        }
        q
    }

    pub(super) fn gpu_lock_path_for(&self, gpu_index: Option<usize>) -> PathBuf {
        gpu_lock_path_for_count(&self.gpu_lock_path, self.hw.gpus.len(), gpu_index)
    }

    #[cfg(unix)]
    #[allow(dead_code)]
    pub(super) fn hold_gpu_lock(&self) -> Result<Option<std::fs::File>, ()> {
        let require = self.cfg.lock().unwrap().queue_only;
        self.hold_gpu_lock_for_index(require, None)
    }

    #[cfg(unix)]
    pub(super) fn hold_gpu_lock_for_index(
        &self,
        require: bool,
        gpu_index: Option<usize>,
    ) -> Result<Option<std::fs::File>, ()> {
        use std::os::unix::io::AsRawFd;
        if !require || self.gpu_withheld() {
            return Ok(None);
        }
        if self.hw.gpus.len() > 1 {
            match gpu_index {
                Some(_) => {
                    if is_lock_file_held(&self.gpu_lock_path) {
                        return Err(());
                    }
                }
                None => {
                    if (0..self.hw.gpus.len())
                        .any(|i| is_lock_file_held(&self.gpu_lock_path_for(Some(i))))
                    {
                        return Err(());
                    }
                }
            }
        }
        let lock_path = self.gpu_lock_path_for(gpu_index);
        if let Some(dir) = lock_path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&lock_path)
            .map_err(|_| ())?;
        if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            Ok(Some(f))
        } else {
            Err(())
        }
    }

    #[cfg(not(unix))]
    #[allow(dead_code)]
    pub(super) fn hold_gpu_lock(&self) -> Result<Option<()>, ()> {
        Ok(None)
    }

    #[cfg(not(unix))]
    pub(super) fn hold_gpu_lock_for_index(
        &self,
        _require: bool,
        _gpu_index: Option<usize>,
    ) -> Result<Option<()>, ()> {
        Ok(None)
    }

    fn gpu_lock_held_for_host_poll(&self) -> bool {
        if is_lock_file_held(&self.gpu_lock_path) {
            return true;
        }
        let count = self.hw.gpus.len();
        if count > 1 {
            return (0..count).all(|i| is_lock_file_held(&self.gpu_lock_path_for(Some(i))));
        }
        false
    }

    fn gpu_lock_held_externally_for(&self, gpu_index: Option<usize>) -> bool {
        if is_lock_file_held(&self.gpu_lock_path) {
            return true;
        }
        let count = self.hw.gpus.len();
        if count <= 1 {
            return false;
        }
        match gpu_index {
            Some(idx) => is_lock_file_held(&self.gpu_lock_path_for(Some(idx))),
            None => (0..count).any(|i| is_lock_file_held(&self.gpu_lock_path_for(Some(i)))),
        }
    }

    async fn sample_gpu_util(&self, enabled: bool) -> Option<f64> {
        if !enabled {
            return None;
        }
        if let Some((at, cached)) = *self.gpu_util_cache.lock().unwrap() {
            if at.elapsed() < Duration::from_secs(2) {
                return cached;
            }
        }
        self.probe_gpu_util().await
    }

    async fn probe_gpu_util(&self) -> Option<f64> {
        let has_cuda = self.hw.backends.iter().any(|b| b == "CUDA");
        let has_rocm = self.hw.backends.iter().any(|b| b == "ROCM");
        let has_metal = cfg!(target_os = "macos") && self.hw.backends.iter().any(|b| b == "METAL");
        if !has_cuda && !has_rocm && !has_metal {
            return None;
        }
        let parsed = if has_cuda {
            match crate::proc::run_nvidia_smi_async(
                &[
                    "--query-gpu=utilization.gpu",
                    "--format=csv,noheader,nounits",
                ],
                Duration::from_secs(2),
            )
            .await
            {
                crate::proc::NvidiaSmiOutcome::Output(o) if o.status.success() => {
                    gpu_load(&String::from_utf8_lossy(&o.stdout))
                }
                crate::proc::NvidiaSmiOutcome::Skipped => {
                    return self
                        .gpu_util_cache
                        .lock()
                        .unwrap()
                        .and_then(|(_, cached)| cached);
                }
                _ => None,
            }
        } else if has_rocm {
            hardware::read_rocm_gpu_busy_pct()
        } else {
            let out = tokio::time::timeout(
                Duration::from_secs(2),
                crate::proc::bg_tokio_cmd("/usr/sbin/ioreg")
                    .args(["-r", "-c", "IOAccelerator", "-d", "1", "-l", "-w", "0"])
                    .kill_on_drop(true)
                    .output(),
            )
            .await
            .ok()
            .and_then(Result::ok)?;
            if !out.status.success() {
                return None;
            }
            hardware::metal_busy_pct(&String::from_utf8_lossy(&out.stdout))
        };
        *self.gpu_util_cache.lock().unwrap() = Some((Instant::now(), parsed));
        parsed
    }

    pub async fn busy_status(&self) -> (Option<String>, Option<f64>) {
        self.busy_status_inner(true, None, true).await
    }

    pub async fn busy_status_for(&self, gpu: bool) -> (Option<String>, Option<f64>) {
        self.busy_status_inner(gpu, None, false).await
    }

    pub async fn busy_status_for_gpu(
        &self,
        gpu: bool,
        gpu_index: Option<usize>,
    ) -> (Option<String>, Option<f64>) {
        self.busy_status_inner(gpu, gpu_index, false).await
    }

    pub(super) async fn telemetry_busy_status(
        &self,
    ) -> (Option<String>, bool, Option<String>, Option<f64>) {
        let cfg = self.cfg.lock().unwrap().clone();
        let watch_gpu = !self.gpu_withheld();
        let claim_busy = self.busy_status_inner(true, None, true).await;
        let util = match claim_busy.1 {
            Some(u) => Some(u),
            None => self.sample_gpu_util(cfg.probe_gpu_util && watch_gpu).await,
        };
        let gpu_busy_reason = claim_busy
            .0
            .clone()
            .or_else(|| self.detect_local_gpu_activity(watch_gpu, &cfg, util));
        let gpu_busy = gpu_busy_reason.is_some();
        (claim_busy.0, gpu_busy, gpu_busy_reason, util)
    }

    fn detect_local_gpu_activity(
        &self,
        watch_gpu: bool,
        cfg: &WorkerConfig,
        util: Option<f64>,
    ) -> Option<String> {
        if self.dev.active_sessions_count() > 0 {
            return Some("active_dev_session".into());
        }
        if self.research.active_runs() > 0 {
            return Some("active_research_run".into());
        }
        if self.slots.gpu_running() > 0 {
            return Some("active_gpu_slot".into());
        }
        if watch_gpu && self.gpu_lock_held_for_host_poll() {
            return Some("local_gpu_lock_held".into());
        }
        let util_threshold = cfg.max_gpu_util_pct.min(15.0);
        if let Some(u) = util {
            if u >= util_threshold {
                return Some("gpu_utilization_high".into());
            }
        }
        None
    }

    async fn busy_status_inner(
        &self,
        gpu: bool,
        gpu_index: Option<usize>,
        host_poll: bool,
    ) -> (Option<String>, Option<f64>) {
        let cfg = self.cfg.lock().unwrap().clone();
        if let Some(forced) = cfg
            .force_busy_reason
            .clone()
            .filter(|s| !s.trim().is_empty())
        {
            return (Some(forced), None);
        }
        let cap = self.effective();
        if cap.cpus == 0 || (cap.memory_bytes == 0 && self.hw.memory_bytes > 0) {
            return (Some("capacity: no cpus or memory scheduled".into()), None);
        }
        let watch_gpu = gpu && !self.gpu_withheld();
        if let Err(reason) = (self.storage)("tasks_worker_claim", 0) {
            return (Some(format!("storage_admission: {reason}")), None);
        }
        if cfg.min_free_memory_gb > 0 || cfg.min_free_disk_gb.is_some() {
            let reclaimable = self.idle_resident_reclaimable_bytes();
            if let Err(why) =
                crate::admit::check_at(&self.ledger_path, 0, 0, floors(&cfg), false, reclaimable)
            {
                return (Some(format!("headroom: {why}")), None);
            }
        }
        if !cfg.when_idle_only {
            let util = self.sample_gpu_util(cfg.probe_gpu_util && watch_gpu).await;
            return (None, util);
        }
        if self.dev.active_sessions_count() > 0 {
            return (Some("active_dev_session".into()), None);
        }
        if self.research.active_runs() > self.own_research.load(Ordering::SeqCst) {
            return (Some("active_research_run".into()), None);
        }
        if watch_gpu {
            let locked = if host_poll {
                self.gpu_lock_held_for_host_poll()
            } else {
                self.gpu_lock_held_externally_for(gpu_index)
            };
            if locked {
                return (Some("local_gpu_lock_held".into()), None);
            }
        }
        let util = self.sample_gpu_util(cfg.probe_gpu_util && watch_gpu).await;
        if let Some(u) = util {
            if u > cfg.max_gpu_util_pct {
                return (Some("gpu_utilization_high".into()), Some(u));
            }
        }
        (None, util)
    }

    pub(super) fn idle_resident_reclaimable_bytes(&self) -> u64 {
        if self.engine.port().is_none() || self.engine.inflight_requests() > 0 {
            return 0;
        }
        self.engine
            .child_pid()
            .map(|pid| {
                crate::memory_admission::pid_reclaimable_bytes_at(&self.ledger_path, pid) as u64
            })
            .unwrap_or(0)
    }

    pub(super) fn is_zap_push_active(&self) -> bool {
        if !self.state.lock().unwrap().sse_connected {
            return false;
        }
        self.shared_zap
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|c| c.is_connected())
    }

    /// Maintains ONE persistent zero-JSON native bidirectional ZAP stream
    /// (`ZapTransport`: QUIC WebTransport ML-KEM-1024 primary -> binary ZAP WS fallback)
    /// to `/v1/workflow/zap/<worker_id>` (zero HTTP SSE threads, zero polling, zero JSON).
    fn spawn_zap_listener(self: &Arc<Self>) {
        use crate::zap_ws::{
            decode_wf_wake_push_view, encode_wf_attach_bin, encode_wf_ready_bin,
            METHOD_WF_ATTACH, METHOD_WF_READY, METHOD_WF_WAKE_PUSH,
        };

        let me = Arc::clone(self);
        tokio::spawn(async move {
            let mut backoff = Duration::from_secs(1);
            while !me.stopped.load(Ordering::Relaxed) {
                let cfg = me.cfg.lock().unwrap().clone();
                if !cfg.enabled {
                    me.state.lock().unwrap().sse_connected = false;
                    tokio::select! {
                        _ = me.zap_wake_notify.notified() => {}
                        _ = tokio::time::sleep(Duration::from_secs(30)) => {}
                    }
                    continue;
                }
                let Some(_tok) = me.active_token() else {
                    me.state.lock().unwrap().sse_connected = false;
                    tokio::select! {
                        _ = me.zap_wake_notify.notified() => {}
                        _ = tokio::time::sleep(Duration::from_secs(30)) => {}
                    }
                    continue;
                };
                if let Err(err) = delivery::validate_transport_endpoint(
                    &cfg.cloud_api,
                    cfg.zap_pq_configured(),
                ) {
                    me.state.lock().unwrap().last_error = Some(err);
                    me.state.lock().unwrap().sse_connected = false;
                    tokio::select! {
                        _ = me.zap_wake_notify.notified() => {}
                        _ = tokio::time::sleep(Duration::from_secs(30)) => {}
                    }
                    continue;
                }

                // ONE transport path: strictly the shared multiplexed `ZapClient`
                // (`/v1/zap` QUIC WebTransport primary -> `/v1/ws` binary WS fallback).
                let zap_client = {
                    let mut guard = me.shared_zap.lock().unwrap();
                    if let Some(ref c) = *guard {
                        Arc::clone(c)
                    } else {
                        let me_tok = Arc::clone(&me);
                        let endpoint = cfg
                            .zap_pq_endpoint
                            .clone()
                            .filter(|s| !s.trim().is_empty())
                            .unwrap_or_else(|| cfg.cloud_api.clone());
                        let c = crate::zap_client::ZapClient::spawn(
                            endpoint,
                            Arc::new(move || me_tok.active_token()),
                        );
                        *guard = Some(Arc::clone(&c));
                        c
                    }
                };

                let Some(epoch) = zap_client.wait_connected().await else {
                    break;
                };
                let queues = me.claim_queues();
                let (busy, _) = me.busy_status().await;
                let attach_body =
                    encode_wf_attach_bin(&cfg.worker_id, &queues, busy.is_none());
                let attached = matches!(
                    zap_client
                        .call_ack(METHOD_WF_ATTACH, &attach_body, Duration::from_secs(10))
                        .await,
                    Ok((200, _))
                );
                if !attached {
                    me.state.lock().unwrap().sse_connected = false;
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(Duration::from_secs(30));
                    continue;
                }
                backoff = Duration::from_secs(1);
                me.state.lock().unwrap().sse_connected = true;
                me.wake();

                let mut wake_rx = zap_client.subscribe_opcode(METHOD_WF_WAKE_PUSH);
                let state_notify = zap_client.state_notify();
                while !me.stopped.load(Ordering::Relaxed)
                    && zap_client.is_connected()
                    && zap_client.connect_epoch() == epoch
                {
                    tokio::select! {
                        Some(payload) = wake_rx.recv() => {
                            if decode_wf_wake_push_view(&payload).is_ok() {
                                me.metrics.sse_events.fetch_add(1, Ordering::Relaxed);
                                me.wake();
                            }
                        }
                        _ = me.idle_notify.notified() => {
                            let ready_body = encode_wf_ready_bin(&me.claim_queues(), true);
                            if zap_client.call_ack(METHOD_WF_READY, &ready_body, Duration::from_secs(10)).await.is_err() {
                                break;
                            }
                            me.wake();
                        }
                        _ = state_notify.notified() => {}
                    }
                }
                me.state.lock().unwrap().sse_connected = false;
            }
        });
    }

    pub fn spawn(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        self.spawn_zap_listener();
        let me = Arc::clone(self);
        tokio::spawn(async move {
            let hb_period = Duration::from_secs(IDLE_HEARTBEAT_SECS);
            let mut hb_tick = tokio::time::interval_at(
                tokio::time::Instant::now() + hb_period,
                hb_period,
            );
            hb_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut registered = false;
            let mut should_drain = true;

            while !me.stopped.load(Ordering::Relaxed) {
                let enabled = me.cfg.lock().unwrap().enabled;
                if !enabled {
                    me.state.lock().unwrap().linked = false;
                    registered = false;
                    should_drain = true;
                    let woken = me.wake_notify.notified();
                    tokio::pin!(woken);
                    if me.stopped.load(Ordering::Relaxed) || me.cfg.lock().unwrap().enabled {
                        continue;
                    }
                    woken.await;
                    continue;
                }

                let Some(mut tok) = me.active_token() else {
                    me.state.lock().unwrap().linked = false;
                    registered = false;
                    should_drain = true;
                    tokio::select! {
                        _ = me.wake_notify.notified() => {}
                        _ = hb_tick.tick() => {}
                    }
                    continue;
                };

                if !registered {
                    match me.register_and_heartbeat(&tok).await {
                        Ok(()) => {
                            registered = true;
                            should_drain = true;
                        }
                        Err(e) if me::is_http_401(&e) => {
                            if let Some(fresh) = me.refresh_active_token() {
                                if fresh != tok {
                                    tok = fresh;
                                    if me.register_and_heartbeat(&tok).await.is_ok() {
                                        registered = true;
                                        should_drain = true;
                                    }
                                }
                            }
                        }
                        Err(_) => {}
                    }
                }

                // Pure push-triggered non-blocking drain (wait_secs = 0; zero long-polling).
                // When ZAP push (`METHOD_WF_WAKE_PUSH`) is active, only initial boot,
                // wake_notify, and idle_notify drain `/activities/claim`.
                if should_drain {
                    let mut refreshed_on_401 = false;
                    while !me.stopped.load(Ordering::Relaxed) {
                        match me.poll_and_dispatch(&tok, 0).await {
                            Ok(true) => {
                                refreshed_on_401 = false;
                                match me.active_token() {
                                    Some(next) => tok = next,
                                    None => break,
                                }
                            }
                            Err(e) if !refreshed_on_401 && me::is_http_401(&e) => {
                                refreshed_on_401 = true;
                                match me.refresh_active_token() {
                                    Some(fresh) if fresh != tok => tok = fresh,
                                    _ => break,
                                }
                            }
                            _ => break,
                        }
                    }
                }

                tokio::select! {
                    _ = me.wake_notify.notified() => {
                        should_drain = true;
                    }
                    _ = me.idle_notify.notified() => {
                        should_drain = true;
                    }
                    _ = hb_tick.tick() => {
                        if let Some(t) = me.active_token() {
                            let _ = me.heartbeat_only(&t).await;
                        }
                        should_drain = !me.is_zap_push_active();
                    }
                }
            }
        })
    }
}

/// Computes the GPU lock file path for a given base lock path, host GPU count,
/// and optional targeted GPU index. Single-GPU (and 0-GPU) hosts preserve
/// `gpu.lock`; multi-GPU hosts use `gpu-<index>.lock` when an index is given.
pub(super) fn gpu_lock_path_for_count(
    base_lock_path: &std::path::Path,
    gpu_count: usize,
    gpu_index: Option<usize>,
) -> PathBuf {
    if gpu_count <= 1 {
        return base_lock_path.to_path_buf();
    }
    let Some(idx) = gpu_index else {
        return base_lock_path.to_path_buf();
    };
    let stem = base_lock_path
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("gpu");
    let ext = base_lock_path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let file_name = if ext.is_empty() {
        format!("{stem}-{idx}")
    } else {
        format!("{stem}-{idx}.{ext}")
    };
    match base_lock_path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(file_name),
        _ => PathBuf::from(file_name),
    }
}

fn is_lock_file_held(path: &std::path::Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        if !path.is_file() {
            return false;
        }
        let Ok(f) = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
        else {
            return false;
        };
        let rc = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            unsafe {
                libc::flock(f.as_raw_fd(), libc::LOCK_UN);
            }
            false
        } else {
            true
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        false
    }
}

pub(super) fn floors(cfg: &WorkerConfig) -> crate::admit::Floors {
    crate::admit::Floors {
        min_free_memory_gb: cfg.min_free_memory_gb,
        min_free_disk_gb: cfg.min_free_disk_gb,
        p1_reserve_gb: cfg.p1_reserve_gb,
    }
}

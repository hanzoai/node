// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Outbound `hanzoai/tasks` linked-machine worker embedded inside `hanzod`.
//!
//! Registers machine presence in `/v1/workflow/namespaces/fleet/activities` and
//! claims queued work from `/v1/workflow/namespaces/gpu/activities/claim`
//! (with rolling transition fallback to `gpu-jobs` when `compat_legacy_gpu_jobs`
//! is enabled) reactively via outbound SSE (`/v1/workflow/events`) and
//! in-process `Notify` busy-to-idle transitions — with zero fragile polling timers.

mod claim;
mod eval;
mod hardware;
mod placement;
#[cfg(test)]
mod tests;

#[cfg(test)]
pub use hardware::GpuInventory;
pub use hardware::{
    canonical_arch, canonical_os, detect_hardware, gpu_backend, parse_memory_gb,
    sanitize_hostname, uname_arch, HardwareInventory,
};

use crate::bot::Bot;
use crate::cluster::ClusterCore;
use crate::dev::Dev;
use crate::engine::Engine;
use crate::me;
use crate::paths;
use crate::research::Research;
use crate::team::Team;
pub(crate) use claim::safe_id;
pub(crate) use hardware::companion_hanzo_link_running;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};

pub(super) const DEFAULT_CLOUD_API: &str = "https://api.hanzo.ai";
pub(super) const ENGINE_API: &str = "/v1/workflow";
pub(super) const FLEET_NS: &str = "fleet";
pub(super) const JOBS_NS: &str = "gpu";
pub(super) const LEGACY_JOBS_NS: &str = "gpu-jobs";
const HEARTBEAT_SECS: u64 = 30;
pub(super) const JOB_HEARTBEAT_SECS: u64 = 15;
pub(super) const CLAIM_LEASE_SECS: u64 = 180;
/// CPU jobs a worker runs at once unless `tasks_worker.cpu_slots` says otherwise.
const DEFAULT_CPU_SLOTS: usize = 4;
const MAX_CPU_SLOTS: usize = 64;

/// What a held GPU lock is: the open lock file on unix.
#[cfg(unix)]
pub(super) type GpuLock = std::fs::File;
#[cfg(not(unix))]
pub(super) type GpuLock = ();

/// The jobs one worker runs at once: up to `cpu_slots` CPU jobs, and up to
/// `gpu_limit` GPU jobs (`1` on single-GPU/0-GPU hosts, `N` on N-GPU hosts).
/// A claimed job takes its slot before it starts and gives it back with its
/// permit when its result is delivered, so a short CPU job never waits behind
/// a long GPU one, and distinct GPUs on a multi-GPU host run concurrently.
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

fn now_secs() -> u64 {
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

/// A scoped, time-bounded, immediately revocable GPU/compute-job permission grant
/// for a cloud-vouched IAM subject (`sub`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrustedGrant {
    /// Exact trimmed cloud-vouched IAM subject (`sub`).
    pub sub: String,
    /// Scoped queue patterns, named by device id: exact match like `"gpu:dev_<id>"` or suffix wildcard
    /// like `"queue:dev_<id>.*"`. Empty list denies all queues (fail-closed).
    #[serde(default)]
    pub queues: Vec<String>,
    /// Scoped activity types (e.g. `["hanzod.run", "research.bench", "fn.run"]`).
    /// When empty, defaults to safe compute `COMMANDS` only (`hanzod.run`,
    /// `research.bench`, `research.tick`, `fn.run`), never `gen.run`,
    /// `coding.run`, `bot.run`, or `team.task` unless explicitly listed.
    #[serde(default)]
    pub act_types: Vec<String>,
    /// Optional RFC3339 UTC timestamp; if set and `now >= expires_at`, the grant
    /// is expired and refused with `"grant_expired"`.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub expires_at: Option<String>,
    /// Immediate kill-switch; when `true`, refused with `"grant_revoked"`
    /// immediately without daemon restart.
    #[serde(default)]
    pub revoked: bool,
    /// Optional human-readable audit label.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub label: Option<String>,
    /// Optional operator identity that issued or updated the grant.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub granted_by: Option<String>,
    /// Optional RFC3339 UTC creation timestamp.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub created_at: Option<String>,
}

/// Error returned by operator grant management operations (`upsert_grant` / `revoke_grant`).
#[derive(Debug)]
pub enum GrantOpError {
    Invalid(String),
    NotFound(String),
    Io(std::io::Error),
}

impl std::fmt::Display for GrantOpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(msg) | Self::NotFound(msg) => f.write_str(msg),
            Self::Io(err) => write!(f, "{err}"),
        }
    }
}

/// Parses a strict RFC3339 timestamp (`YYYY-MM-DDTHH:MM:SS[.fff](Z|+HH:MM|-HH:MM)`)
/// into Unix epoch seconds. Returns `None` for non-RFC3339 or invalid dates.
pub(crate) fn parse_rfc3339_utc_secs(raw: &str) -> Option<u64> {
    let s = raw.trim();
    let bytes = s.as_bytes();
    if bytes.len() < 20
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || !(bytes[10] == b'T' || bytes[10] == b't')
    {
        return None;
    }
    let secs = crate::app_services::license::parse_timestamp_secs(s)?;
    u64::try_from(secs).ok()
}

fn normalize_optional_str(opt: Option<String>) -> Option<String> {
    opt.and_then(|s| {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_owned())
        }
    })
}

impl TrustedGrant {
    /// Trims fields, drops empty/duplicate scope entries, and returns `None` if `sub` is empty.
    pub(crate) fn normalized(self) -> Option<Self> {
        let sub = self.sub.trim().to_owned();
        if sub.is_empty() {
            return None;
        }
        Some(Self {
            sub,
            queues: normalize_trusted_submitters(self.queues),
            act_types: normalize_trusted_submitters(self.act_types),
            expires_at: normalize_optional_str(self.expires_at),
            revoked: self.revoked,
            label: normalize_optional_str(self.label),
            granted_by: normalize_optional_str(self.granted_by),
            created_at: normalize_optional_str(self.created_at),
        })
    }

    /// Validates a grant submitted by an operator before upserting and persisting.
    pub(crate) fn validate_for_upsert(&self) -> Result<(), String> {
        if self.sub.trim().is_empty() {
            return Err("grant sub is required".to_string());
        }
        if let Some(ts) = self.expires_at.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            if parse_rfc3339_utc_secs(ts).is_none() {
                return Err(format!("invalid expires_at RFC3339 timestamp: {ts}"));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerConfig {
    pub enabled: bool,
    pub cloud_api: String,
    pub worker_id: String,
    pub when_idle_only: bool,
    /// Take only work addressed to this machine. Off, the worker also polls
    /// `queue:any` and the shared `gpu-jobs` lane, where anyone in the org may leave
    /// work. On unless `tasks_worker.targeted_only` is false.
    pub targeted_only: bool,
    pub max_gpu_util_pct: f64,
    pub probe_gpu_util: bool,
    /// Largest `memory_gb` a job may declare on this device. A job above it is
    /// released unfailed so it can wait for a device that can hold it.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub max_job_memory_gb: Option<u64>,
    /// Available physical memory that must remain after a job takes its share.
    pub min_free_memory_gb: u64,
    /// Queue-only worker: claims just the `queue:` families, never the legacy
    /// `gpu:`/`hanzod:`/`gpu-jobs` queues the embedded worker drains.
    #[serde(default)]
    pub queue_only: bool,
    /// Priority tiers this device serves, in claim order. Empty means all three.
    #[serde(default)]
    pub tiers: Vec<String>,
    /// Memory only P1 (release qualification) may use, held back from P2-P4.
    #[serde(default)]
    pub p1_reserve_gb: u64,
    /// Shared GPU lock file. Default: `~/.hanzo/research/controller/gpu.lock`, the
    /// one the embedded worker and `hanzo-research` already honour. A worker under
    /// another user sets this to the same file.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub gpu_lock_path: Option<String>,
    /// Free data-mount space that must remain after a job's writes; off when unset.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub min_free_disk_gb: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub force_busy_reason: Option<String>,
    /// Run a claimed job on this host when cloud stamped it as submitted by the
    /// person this machine is signed in as (`_submitter` == the vault's `sub`).
    /// Anyone else's job keeps the isolated runtime. `tasks_worker.owner_runs`
    /// in `hanzod.json`; on unless set to false.
    #[serde(default = "default_true")]
    pub owner_runs: bool,
    /// CPU jobs run at once, beside the one GPU job. `tasks_worker.cpu_slots`;
    /// read when hanzod starts.
    #[serde(default = "default_cpu_slots")]
    pub cpu_slots: usize,
    /// Accept cloud-vouched jobs from any member of this machine's linked org
    /// (`vouched.org == worker_org` with a non-empty `vouched.submitter`). On by
    /// default so org queues work out of the box for every org member; set to
    /// `false` in `hanzod.json` (`tasks_worker.accept_org_members`) to restrict
    /// strictly to the signed-in owner, `trusted_submitters`, and `trusted_grants`.
    #[serde(default = "default_true")]
    pub accept_org_members: bool,
    /// Run a claimed job that cloud did not stamp as submitted by the person this
    /// machine is signed in as. Off, such a job is released for another machine and
    /// never run here: a job for this machine is the owner's, or the owner said
    /// otherwise. A fleet machine that serves the org turns it on.
    /// `tasks_worker.accept_others` in `hanzod.json`.
    #[serde(default)]
    pub accept_others: bool,
    /// Additional IAM `sub`s whose cloud-vouched jobs are trusted on this host
    /// alongside the signed-in owner (e.g. named org admins/co-founders on fleet
    /// GPU machines). Empty by default: only the signed-in owner is trusted.
    /// `tasks_worker.trusted_submitters` in `hanzod.json`.
    #[serde(default)]
    pub trusted_submitters: Vec<String>,
    /// Scoped, time-bounded, immediately revocable GPU/compute-job grants keyed
    /// by exact cloud-vouched IAM `sub`. Empty by default.
    /// `tasks_worker.trusted_grants` in `hanzod.json`.
    #[serde(default)]
    pub trusted_grants: Vec<TrustedGrant>,
    /// Rolling fleet migration compatibility: claim from canonical `"gpu"` first,
    /// falling back to legacy `"gpu-jobs"` only when enabled (default `true` for
    /// one transition release; zero env vars needed).
    #[serde(default = "default_true")]
    pub compat_legacy_gpu_jobs: bool,
}

fn default_cpu_slots() -> usize {
    DEFAULT_CPU_SLOTS
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize, Default)]
pub struct WorkerConfigPatch {
    pub enabled: Option<bool>,
    pub cloud_api: Option<String>,
    pub worker_id: Option<String>,
    pub when_idle_only: Option<bool>,
    pub targeted_only: Option<bool>,
    pub accept_org_members: Option<bool>,
    pub accept_others: Option<bool>,
    pub trusted_submitters: Option<Vec<String>>,
    pub trusted_grants: Option<Vec<TrustedGrant>>,
    pub max_gpu_util_pct: Option<f64>,
    pub max_job_memory_gb: Option<Option<u64>>,
    pub min_free_memory_gb: Option<u64>,
    pub min_free_disk_gb: Option<Option<u64>>,
    pub p1_reserve_gb: Option<u64>,
    pub force_busy_reason: Option<Option<String>>,
    pub compat_legacy_gpu_jobs: Option<bool>,
}

#[derive(Debug, Default)]
pub struct WorkerMetrics {
    pub polls: AtomicU64,
    pub busy_skips: AtomicU64,
    pub jobs_claimed: AtomicU64,
    pub jobs_completed: AtomicU64,
    pub jobs_failed: AtomicU64,
    pub deferred_busy: AtomicU64,
    pub heartbeats: AtomicU64,
    pub sse_events: AtomicU64,
}

#[derive(Debug, Default, Clone)]
pub(super) struct WorkerLiveState {
    pub linked: bool,
    pub sse_connected: bool,
    pub busy: bool,
    pub busy_reason: Option<String>,
    pub gpu_util_pct: Option<f64>,
    pub last_heartbeat: Option<String>,
    pub idle_queue: Option<(String, Instant)>,
    pub last_error: Option<String>,
}

pub struct TasksWorker {
    pub(super) cfg: Mutex<WorkerConfig>,
    pub(super) hw: HardwareInventory,
    pub(super) state: Mutex<WorkerLiveState>,
    pub metrics: WorkerMetrics,
    pub(super) dev: Arc<Dev>,
    pub(super) research: Arc<Research>,
    pub(super) bot: Arc<Bot>,
    pub(super) team: Arc<Team>,
    pub(super) engine: Arc<Engine>,
    pub(super) cluster: Arc<ClusterCore>,
    pub(super) idle_notify: Arc<Notify>,
    pub(super) wake_notify: Arc<Notify>,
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
    gpu_util_cache: Mutex<Option<(Instant, Option<f64>)>>,
    pub(super) forbidden_queues: Mutex<HashMap<String, (u32, Instant)>>,
    pub(super) slots: Slots,
    /// Research runs this worker started, so its own jobs do not read as
    /// someone else's work on the host and stop it claiming the next one.
    pub(super) own_research: AtomicUsize,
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
    if !is_device_id(dev)
        || idx_str.is_empty()
        || !idx_str.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let idx = idx_str.parse::<usize>().ok()?;
    Some((dev, idx))
}

#[cfg(test)]
pub(crate) fn is_gpu_id(id: &str) -> bool {
    parse_gpu_id(id).is_some()
}

fn load_worker_config(hw: &HardwareInventory) -> WorkerConfig {
    load_worker_config_at(&paths::data().join("hanzod.json"), hw)
}

fn load_worker_config_at(path: &std::path::Path, hw: &HardwareInventory) -> WorkerConfig {
    let file_cfg: Value = std::fs::read(path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    let tw = file_cfg.get("tasks_worker").cloned().unwrap_or_default();

    let env_enabled = std::env::var("HANZOD_TASKS_WORKER")
        .ok()
        .map(|v| !matches!(v.trim().to_ascii_lowercase().as_str(), "0" | "false" | "off" | "no"));
    let enabled = env_enabled
        .or_else(|| tw.get("enabled").and_then(Value::as_bool))
        .unwrap_or(true);

    let cloud_api = tw
        .get("cloud_api")
        .and_then(Value::as_str)
        .or_else(|| file_cfg.get("cloud_api").and_then(Value::as_str))
        .map(str::to_owned)
        .or_else(|| std::env::var("HANZO_API_URL").ok())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_CLOUD_API.to_string())
        .trim_end_matches('/')
        .to_string();

    let explicit_id = std::env::var("HANZOD_WORKER_ID")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            std::env::var("HANZO_WORKER_NAME")
                .ok()
                .filter(|s| !s.trim().is_empty())
        })
        .or_else(|| {
            tw.get("worker_id")
                .or_else(|| file_cfg.get("worker_id"))
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .map(str::to_owned)
        });
    // One device == one hanzod: always default to the canonical hostname rather than
    // minting synthetic `<host>-hanzod` duplicate machine rows.
    let worker_id = match explicit_id {
        Some(id) => sanitize_hostname(&id),
        None => hw.hostname.clone(),
    };

    let when_idle_only = tw
        .get("when_idle_only")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let targeted_only = targeted_by_default(&tw);
    let max_gpu_util_pct = tw
        .get("max_gpu_util_pct")
        .and_then(Value::as_f64)
        .unwrap_or(75.0);

    WorkerConfig {
        enabled,
        cloud_api,
        worker_id,
        when_idle_only,
        targeted_only,
        max_gpu_util_pct,
        probe_gpu_util: true,
        max_job_memory_gb: tw.get("max_job_memory_gb").and_then(Value::as_u64),
        min_free_memory_gb: tw
            .get("min_free_memory_gb")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        min_free_disk_gb: tw.get("min_free_disk_gb").and_then(Value::as_u64),
        queue_only: false,
        p1_reserve_gb: tw.get("p1_reserve_gb").and_then(Value::as_u64).unwrap_or(0),
        gpu_lock_path: tw
            .get("gpu_lock_path")
            .and_then(Value::as_str)
            .filter(|p| !p.trim().is_empty())
            .map(str::to_owned),
        tiers: tw
            .get("tiers")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).map(str::to_owned).collect())
            .unwrap_or_default(),
        force_busy_reason: None,
        owner_runs: tw.get("owner_runs").and_then(Value::as_bool).unwrap_or(true),
        cpu_slots: tw
            .get("cpu_slots")
            .and_then(Value::as_u64)
            .map_or(DEFAULT_CPU_SLOTS, |n| n as usize),
        accept_org_members: accepts_org_members(&tw),
        accept_others: accepts_others(&tw),
        trusted_submitters: parse_trusted_submitters(&tw),
        trusted_grants: parse_trusted_grants(&tw),
        compat_legacy_gpu_jobs: tw
            .get("compat_legacy_gpu_jobs")
            .and_then(Value::as_bool)
            .unwrap_or(true),
    }
}

/// Trims, drops empty entries, and deduplicates trusted submitter IAM `sub`s while preserving order.
pub(crate) fn normalize_trusted_submitters(raw: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut out = Vec::new();
    for entry in raw {
        let trimmed = entry.trim();
        if !trimmed.is_empty() && !out.iter().any(|existing: &String| existing == trimmed) {
            out.push(trimmed.to_owned());
        }
    }
    out
}

/// Reads `tasks_worker.trusted_submitters` from config JSON; defaults to empty.
pub(crate) fn parse_trusted_submitters(tw: &Value) -> Vec<String> {
    tw.get("trusted_submitters")
        .and_then(Value::as_array)
        .map(|arr| {
            normalize_trusted_submitters(
                arr.iter().filter_map(Value::as_str).map(str::to_owned),
            )
        })
        .unwrap_or_default()
}

/// Normalizes a list of scoped grants, dropping entries with blank `sub`.
pub(crate) fn normalize_trusted_grants(
    raw: impl IntoIterator<Item = TrustedGrant>,
) -> Vec<TrustedGrant> {
    raw.into_iter().filter_map(TrustedGrant::normalized).collect()
}

/// Reads `tasks_worker.trusted_grants` from config JSON; defaults to empty and
/// skips malformed entries rather than dropping valid grants.
pub(crate) fn parse_trusted_grants(tw: &Value) -> Vec<TrustedGrant> {
    tw.get("trusted_grants")
        .and_then(Value::as_array)
        .map(|arr| {
            normalize_trusted_grants(
                arr.iter()
                    .filter_map(|v| serde_json::from_value::<TrustedGrant>(v.clone()).ok()),
            )
        })
        .unwrap_or_default()
}

/// Whether the machine takes only work addressed to it: unless the file says
/// otherwise it does, so a new machine does not poll the lane every member of the org
/// can leave work on.
pub(crate) fn targeted_by_default(tw: &Value) -> bool {
    tw.get("targeted_only").and_then(Value::as_bool).unwrap_or(true)
}

/// Whether the machine runs cloud-vouched jobs from members of the same org:
/// on by default, opt-out via `tasks_worker.accept_org_members: false`.
pub(crate) fn accepts_org_members(tw: &Value) -> bool {
    tw.get("accept_org_members").and_then(Value::as_bool).unwrap_or(true)
}

/// Whether the machine runs work its owner did not send: only when the file says so.
pub(crate) fn accepts_others(tw: &Value) -> bool {
    tw.get("accept_others").and_then(Value::as_bool).unwrap_or(false)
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
        let gpu_lock_path = match cfg.gpu_lock_path.as_deref() {
            Some(p) => PathBuf::from(p),
            None => dirs::home_dir()
                .unwrap_or_else(|| PathBuf::from("."))
                .join(".hanzo")
                .join("research")
                .join("controller")
                .join("gpu.lock"),
        };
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
            stopped: AtomicBool::new(false),
            token_override: Mutex::new(None),
            owner: signed_in,
            org: signed_in_org,
            device: linked_device,
            storage: crate::storage_admission::check_workload_admission,
            cached_cli_token: Mutex::new(None),
            gpu_lock_path,
            gpu_util_cache: Mutex::new(None),
            forbidden_queues: Mutex::new(HashMap::new()),
            slots,
            own_research: AtomicUsize::new(0),
        })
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
            stopped: AtomicBool::new(false),
            token_override: Mutex::new(Some(token.to_string())),
            owner: || Some("sub-test-owner".to_string()),
            org: || Some("hanzo".to_string()),
            device: || Some(tests::DEVICE.to_string()),
            storage: tests::storage,
            cached_cli_token: Mutex::new(None),
            gpu_lock_path,
            gpu_util_cache: Mutex::new(None),
            forbidden_queues: Mutex::new(HashMap::new()),
            slots,
            own_research: AtomicUsize::new(0),
        })
    }

    pub fn wake(&self) {
        self.wake_notify.notify_one();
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
        // Claim as the same principal that linked this device. A configured
        // fleet command failing must not turn this process into a desktop worker.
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
        // Its own fleet identity, so it never overwrites the embedded worker's
        // registration (which carries the engine block).
        c.worker_id = format!("{}-queue", self.hw.hostname);
        if c.min_free_memory_gb == 0 {
            c.min_free_memory_gb = 24;
        }
    }

    /// Queues in claim order for the canonical `"gpu"` namespace. Priority is the
    /// order itself: ordered P1-P4 `queue:*` tiers drain highest priority first
    /// (FIFO within a tier), ahead of embedded `gpu:<gpu_id>` / `gpu:<device_id>` /
    /// `hanzod:<device_id>` / `gpu:any` / `gpu` lanes (`high`, normal, `low`).
    ///
    /// A machine is addressed by the device id the cloud registry issued it when
    /// it linked (`dev_` and 32 hex digits), never by what it is called. Each GPU
    /// on the host (`0..N`) also exposes `gpu:<device_id>-gpu<index>`. Until this
    /// host is linked it serves the shared lanes only: `queue:any.p1..p4` and,
    /// unless it takes targeted work only, `gpu:any` and `gpu`. A standalone
    /// `queue_only` worker serves ONLY `queue:*` tiers (see [`Self::queue_only`]).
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

        // 1. Ordered P1-P4 queues: P1 release qualification, P2 alignment
        // evaluation, P3 training, P4 research.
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

        // 2. Embedded GPU / host queues (`gpu:<gpu_id>`, `gpu:<device_id>`,
        // `hanzod:<device_id>`, `gpu:any`, and the namespace shared lane),
        // high -> normal -> low.
        let mut embedded_bases = Vec::with_capacity(4 + self.hw.gpus.len());
        if let Some(id) = device {
            if namespace == JOBS_NS {
                for index in 0..self.hw.gpus.len() {
                    embedded_bases.push(format!("gpu:{}", crate::machine::gpu_id(id, index)));
                }
            }
            embedded_bases.push(format!("gpu:{id}"));
            embedded_bases.push(format!("hanzod:{id}"));
        }
        if !cfg.targeted_only {
            if namespace == JOBS_NS {
                embedded_bases.push("gpu:any".to_string());
            }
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

    /// Lock file path for a GPU index.
    ///
    /// Single-GPU (and 0-GPU) hosts preserve `gpu.lock` so existing local tools
    /// stay compatible. Multi-GPU hosts (`hw.gpus.len() > 1`) isolate each GPU
    /// into a sibling `gpu-<index>.lock` file when a specific index is targeted.
    pub(super) fn gpu_lock_path_for(&self, gpu_index: Option<usize>) -> PathBuf {
        gpu_lock_path_for_count(&self.gpu_lock_path, self.hw.gpus.len(), gpu_index)
    }

    /// Takes the shared GPU lock for the length of one queue job.
    /// `Ok(None)` when not needed, `Err` when someone else holds it: the embedded
    /// worker and `hanzo-research` already defer while it is held, so holding it
    /// here keeps them off the GPU and a job off theirs.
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

    /// A resident evaluation needs a reading taken after the preceding request.
    async fn probe_gpu_util(&self) -> Option<f64> {
        let has_cuda = self.hw.backends.iter().any(|b| b == "CUDA");
        let has_rocm = self.hw.backends.iter().any(|b| b == "ROCM");
        let has_metal = cfg!(target_os = "macos") && self.hw.backends.iter().any(|b| b == "METAL");
        if !has_cuda && !has_rocm && !has_metal {
            return None;
        }
        let parsed = if has_cuda {
            match crate::proc::run_nvidia_smi_async(
                &["--query-gpu=utilization.gpu", "--format=csv,noheader,nounits"],
                Duration::from_secs(2),
            )
            .await
            {
                crate::proc::NvidiaSmiOutcome::Output(o) if o.status.success() => {
                    gpu_load(&String::from_utf8_lossy(&o.stdout))
                }
                crate::proc::NvidiaSmiOutcome::Skipped => {
                    // Another nvidia-smi is still in flight (e.g. blocked in kernel D state);
                    // return last cached/stale telemetry without spawning an overlapping child.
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

    /// [`busy_status`] for work that does (`gpu`) or does not use the GPU. A
    /// CPU-only job does not wait for the GPU to idle or for its lock: those
    /// gates are left out, every other one holds.
    pub async fn busy_status_for(&self, gpu: bool) -> (Option<String>, Option<f64>) {
        self.busy_status_inner(gpu, None, false).await
    }

    /// [`busy_status_for`] scoped to a specific GPU index on a multi-GPU host.
    pub async fn busy_status_for_gpu(
        &self,
        gpu: bool,
        gpu_index: Option<usize>,
    ) -> (Option<String>, Option<f64>) {
        self.busy_status_inner(gpu, gpu_index, false).await
    }

    async fn busy_status_inner(
        &self,
        gpu: bool,
        gpu_index: Option<usize>,
        host_poll: bool,
    ) -> (Option<String>, Option<f64>) {
        let cfg = self.cfg.lock().unwrap().clone();
        if let Some(forced) = cfg.force_busy_reason.clone().filter(|s| !s.trim().is_empty()) {
            return (Some(forced), None);
        }
        let cap = self.effective();
        if cap.cpus == 0 || (cap.memory_bytes == 0 && self.hw.memory_bytes > 0) {
            return (Some("capacity: no cpus or memory scheduled".into()), None);
        }
        // A withheld GPU is someone else's: CPU work runs whatever it is doing.
        let watch_gpu = gpu && !self.gpu_withheld();
        if let Err(reason) = (self.storage)("tasks_worker_claim", 0) {
            return (Some(format!("storage_admission: {reason}")), None);
        }
        if cfg.min_free_memory_gb > 0 || cfg.min_free_disk_gb.is_some() {
          if let Err(why) = crate::admit::check(0, 0, floors(&cfg), false) {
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

    pub fn status_json(&self) -> Value {
        let cfg = self.cfg.lock().unwrap().clone();
        let st = self.state.lock().unwrap().clone();
        let engine = json!({
            "running": self.engine.port().is_some(),
            "port": self.engine.port(),
            "active_model": self.engine.active_model_id(),
        });
        let metrics = json!({
            "polls": self.metrics.polls.load(Ordering::Relaxed),
            "busy_skips": self.metrics.busy_skips.load(Ordering::Relaxed),
            "jobs_claimed": self.metrics.jobs_claimed.load(Ordering::Relaxed),
            "jobs_completed": self.metrics.jobs_completed.load(Ordering::Relaxed),
            "jobs_failed": self.metrics.jobs_failed.load(Ordering::Relaxed),
            "deferred_busy": self.metrics.deferred_busy.load(Ordering::Relaxed),
            "heartbeats": self.metrics.heartbeats.load(Ordering::Relaxed),
            "sse_events": self.metrics.sse_events.load(Ordering::Relaxed),
        });
        json!({
            "ok": true,
            "enabled": cfg.enabled,
            "linked": st.linked,
            "sse_connected": st.sse_connected,
            "worker_id": cfg.worker_id,
            "hostname": self.hw.hostname,
            "cloud_api": cfg.cloud_api,
            "namespace": JOBS_NS,
            "compat_legacy_gpu_jobs": cfg.compat_legacy_gpu_jobs,
            "device": (self.device)(),
            "queues": self.claim_queues(),
            "capabilities": self.capabilities(),
            "os": self.hw.os,
            "arch": self.hw.arch,
            "cpus": self.hw.cpus,
            "cpu_model": self.hw.cpu_model,
            "memory": self.hw.memory_bytes,
            "gpus": self.hw.gpus,
            "backends": self.hw.backends,
            "engine": engine,
            "busy": st.busy,
            "busy_reason": st.busy_reason,
            "gpu_util_pct": st.gpu_util_pct,
            "when_idle_only": cfg.when_idle_only,
            "targeted_only": cfg.targeted_only,
            "accept_org_members": cfg.accept_org_members,
            "accept_others": cfg.accept_others,
            "trusted_submitters": cfg.trusted_submitters,
            "trusted_grants": cfg.trusted_grants,
            "max_gpu_util_pct": cfg.max_gpu_util_pct,
            "max_job_memory_gb": cfg.max_job_memory_gb,
            "min_free_memory_gb": cfg.min_free_memory_gb,
            "min_free_disk_gb": cfg.min_free_disk_gb,
            "active_dev_sessions": self.dev.active_sessions_count(),
            "active_research_runs": self.research.active_runs(),
            "slots": self.slots.json(),
            "last_heartbeat": st.last_heartbeat,
            "last_error": st.last_error,
            "metrics": metrics,
        })
    }

    pub fn summary_json(&self) -> Value {
        let cfg = self.cfg.lock().unwrap().clone();
        let st = self.state.lock().unwrap().clone();
        json!({
            "enabled": cfg.enabled,
            "linked": st.linked,
            "sse_connected": st.sse_connected,
            "worker_id": cfg.worker_id,
            "device": (self.device)(),
            "queues": self.claim_queues(),
            "busy": st.busy,
            "busy_reason": st.busy_reason,
            "capabilities": self.capabilities(),
            "active_model": self.engine.active_model_id(),
        })
    }

    pub fn apply_patch(&self, patch: WorkerConfigPatch, persist: bool) -> std::io::Result<Value> {
        {
            let mut cfg = self.cfg.lock().unwrap();
            if let Some(en) = patch.enabled {
                cfg.enabled = en;
            }
            if let Some(api) = patch.cloud_api.filter(|s| !s.trim().is_empty()) {
                cfg.cloud_api = api.trim_end_matches('/').to_string();
            }
            if let Some(id) = patch.worker_id.filter(|s| !s.trim().is_empty()) {
                cfg.worker_id = sanitize_hostname(&id);
            }
            if let Some(idle) = patch.when_idle_only {
                cfg.when_idle_only = idle;
            }
            if let Some(targeted) = patch.targeted_only {
                cfg.targeted_only = targeted;
            }
            if let Some(org_members) = patch.accept_org_members {
                cfg.accept_org_members = org_members;
            }
            if let Some(others) = patch.accept_others {
                cfg.accept_others = others;
            }
            if let Some(trusted) = patch.trusted_submitters {
                cfg.trusted_submitters = normalize_trusted_submitters(trusted);
            }
            if let Some(grants) = patch.trusted_grants {
                cfg.trusted_grants = normalize_trusted_grants(grants);
            }
            if let Some(m) = patch.p1_reserve_gb {
                cfg.p1_reserve_gb = m;
            }
            if let Some(m) = patch.min_free_memory_gb {
                cfg.min_free_memory_gb = m;
            }
            if let Some(d) = patch.min_free_disk_gb {
                cfg.min_free_disk_gb = d;
            }
            if let Some(cap) = patch.max_job_memory_gb {
                cfg.max_job_memory_gb = cap;
            }
            if let Some(max_u) = patch.max_gpu_util_pct {
                cfg.max_gpu_util_pct = max_u.clamp(1.0, 100.0);
            }
            if let Some(force) = patch.force_busy_reason {
                cfg.force_busy_reason = force;
            }
            if let Some(compat) = patch.compat_legacy_gpu_jobs {
                cfg.compat_legacy_gpu_jobs = compat;
            }
            if persist {
                persist_worker_config(&cfg)?;
            }
        }
        self.wake();
        Ok(self.status_json())
    }

    /// Returns a snapshot of all configured scoped `trusted_grants`.
    pub fn list_grants(&self) -> Vec<TrustedGrant> {
        self.cfg.lock().unwrap().trusted_grants.clone()
    }

    /// Adds or upserts a scoped grant keyed by exact trimmed `sub` and optionally persists
    /// the updated config to `hanzod.json`. Takes effect immediately without daemon restart.
    pub fn upsert_grant(
        &self,
        grant: TrustedGrant,
        actor: &str,
        persist: bool,
    ) -> Result<(TrustedGrant, Vec<TrustedGrant>), GrantOpError> {
        grant.validate_for_upsert().map_err(GrantOpError::Invalid)?;
        let mut normalized = grant
            .normalized()
            .ok_or_else(|| GrantOpError::Invalid("grant sub is required".to_string()))?;
        if normalized.granted_by.is_none() {
            let trimmed_actor = actor.trim();
            if !trimmed_actor.is_empty() {
                normalized.granted_by = Some(trimmed_actor.to_owned());
            }
        }
        let (saved, all) = {
            let mut cfg = self.cfg.lock().unwrap();
            let existing_pos = cfg
                .trusted_grants
                .iter()
                .position(|g| g.sub == normalized.sub);
            if let Some(pos) = existing_pos {
                if normalized.created_at.is_none() {
                    normalized.created_at = cfg.trusted_grants[pos]
                        .created_at
                        .clone()
                        .or_else(|| Some(rfc3339_now()));
                }
                cfg.trusted_grants[pos] = normalized.clone();
                // Remove any duplicate entries for the same sub so only the upserted grant remains.
                let sub = normalized.sub.clone();
                let mut idx = 0usize;
                cfg.trusted_grants.retain(|g| {
                    let keep = idx == pos || g.sub != sub;
                    idx += 1;
                    keep
                });
            } else {
                if normalized.created_at.is_none() {
                    normalized.created_at = Some(rfc3339_now());
                }
                cfg.trusted_grants.push(normalized.clone());
            }
            if persist {
                persist_worker_config(&cfg).map_err(GrantOpError::Io)?;
            }
            (normalized, cfg.trusted_grants.clone())
        };
        self.wake();
        Ok((saved, all))
    }

    /// Immediately revokes all grants for `sub` by setting `revoked: true` (preserving the
    /// audit record so subsequent jobs from `sub` fail immediately with `"grant_revoked"`
    /// without daemon restart) and optionally persists to `hanzod.json`.
    pub fn revoke_grant(
        &self,
        sub: &str,
        persist: bool,
    ) -> Result<(TrustedGrant, Vec<TrustedGrant>), GrantOpError> {
        let target = sub.trim();
        if target.is_empty() {
            return Err(GrantOpError::Invalid("grant sub is required".to_string()));
        }
        let (revoked_entry, all) = {
            let mut cfg = self.cfg.lock().unwrap();
            let mut found: Option<TrustedGrant> = None;
            for g in &mut cfg.trusted_grants {
                if g.sub.trim() == target {
                    g.revoked = true;
                    if found.is_none() {
                        found = Some(g.clone());
                    }
                }
            }
            let Some(entry) = found else {
                return Err(GrantOpError::NotFound(format!(
                    "grant not found for sub: {target}"
                )));
            };
            if persist {
                persist_worker_config(&cfg).map_err(GrantOpError::Io)?;
            }
            (entry, cfg.trusted_grants.clone())
        };
        self.wake();
        Ok((revoked_entry, all))
    }

    /// The fleet registration advertises what the capacity policy allows now;
    /// `physical` is the machine as detected.
    pub(super) fn registration_payload(&self, worker_id: &str) -> Value {
        let cap = self.effective();
        let gpus: &[hardware::GpuInventory] = if cap.gpus == 0 { &[] } else { &self.hw.gpus };
        let mut reg = json!({
            "hostname": worker_id,
            "os": self.hw.os,
            "arch": self.hw.arch,
            "cpus": cap.cpus,
            "cpuModel": self.hw.cpu_model,
            "memory": cap.memory_bytes,
            "physical": self.physical(),
            "version": format!("hanzod/{}", env!("CARGO_PKG_VERSION")),
            "jobQueue": JOBS_NS,
            "gpus": gpus,
            "capabilities": self.capabilities(),
        });
        if !self.hw.cuda.is_empty() {
            reg["cuda"] = json!(self.hw.cuda);
        }
        if !self.hw.driver.is_empty() {
            reg["driver"] = json!(self.hw.driver);
        }
        if !self.hw.rocm.is_empty() {
            reg["rocm"] = json!(self.hw.rocm);
        }
        // Why this host is or is not on `/v1/devices`, so the fleet can show a
        // machine that dials in but never links (dgx, evo, isis, van on 0.6.8).
        if let Some(link) = crate::sync::device_link_summary() {
            reg["deviceLink"] = link;
        }
        if let Some(port) = self.engine.port() {
            reg["engine"] = json!({
                "url": format!("http://127.0.0.1:{port}"),
                "apis": ["openai"],
                "status": "ready",
                "model": self.engine.active_model_id(),
            });
        }
        reg
    }

    fn spawn_sse_listener(self: &Arc<Self>) {
        let me = Arc::clone(self);
        std::thread::Builder::new()
            .name("hanzod-tasks-sse".into())
            .spawn(move || {
                while !me.stopped.load(Ordering::Relaxed) {
                    let cfg = me.cfg.lock().unwrap().clone();
                    let Some(tok) = me.active_token() else {
                        std::thread::sleep(Duration::from_secs(5));
                        continue;
                    };
                    if !cfg.enabled {
                        std::thread::sleep(Duration::from_secs(3));
                        continue;
                    }
                    let url = format!("{}{ENGINE_API}/events", cfg.cloud_api);
                    let req = ureq::get(&url)
                        .set("Authorization", &format!("Bearer {tok}"))
                        .set("Accept", "text/event-stream")
                        .timeout(Duration::from_secs(300));
                    match req.call() {
                        Ok(resp) => {
                            me.state.lock().unwrap().sse_connected = true;
                            me.wake();
                            let mut pending_kind = false;
                            let mut saw_data = false;
                            let reader = BufReader::new(resp.into_reader());
                            for line in reader.lines() {
                                if me.stopped.load(Ordering::Relaxed) {
                                    break;
                                }
                                let Ok(l) = line else {
                                    break;
                                };
                                if let Some(ev_name) = l.strip_prefix("event:") {
                                    let kind = ev_name.trim();
                                    pending_kind = matches!(
                                        kind,
                                        "activity.scheduled"
                                            | "activity.deferred"
                                            | "activity.retrying"
                                            | "activity.timedout"
                                            | "workflow.started"
                                            | "schedule.triggered"
                                    );
                                    saw_data = false;
                                } else if pending_kind {
                                    if let Some(raw_data) = l.strip_prefix("data:") {
                                        saw_data = true;
                                        if sse_data_matches_job_namespace(raw_data.trim()) {
                                            me.metrics.sse_events.fetch_add(1, Ordering::Relaxed);
                                            me.wake();
                                        }
                                        pending_kind = false;
                                    } else if l.is_empty() {
                                        if !saw_data {
                                            me.metrics.sse_events.fetch_add(1, Ordering::Relaxed);
                                            me.wake();
                                        }
                                        pending_kind = false;
                                    }
                                }
                            }
                            me.state.lock().unwrap().sse_connected = false;
                        }
                        Err(_) => {
                            me.state.lock().unwrap().sse_connected = false;
                        }
                    }
                    if !me.stopped.load(Ordering::Relaxed) {
                        std::thread::sleep(Duration::from_secs(3));
                    }
                }
            })
            .ok();
    }

    pub fn spawn(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        self.spawn_sse_listener();
        let me = Arc::clone(self);
        tokio::spawn(async move {
            let mut hb_tick = tokio::time::interval(Duration::from_secs(HEARTBEAT_SECS));
            let mut registered = false;

            while !me.stopped.load(Ordering::Relaxed) {
                let enabled = me.cfg.lock().unwrap().enabled;
                if !enabled {
                    me.state.lock().unwrap().linked = false;
                    registered = false;
                    tokio::select! {
                        _ = me.wake_notify.notified() => {}
                        _ = hb_tick.tick() => {}
                    }
                    continue;
                }

                let Some(mut tok) = me.active_token() else {
                    me.state.lock().unwrap().linked = false;
                    registered = false;
                    tokio::select! {
                        _ = me.wake_notify.notified() => {}
                        _ = hb_tick.tick() => {}
                    }
                    continue;
                };

                if !registered && me.register_and_heartbeat(&tok).await.is_ok() {
                    registered = true;
                }

                while !me.stopped.load(Ordering::Relaxed) {
                    let sse_up = me.state.lock().unwrap().sse_connected;
                    let wait_secs = if sse_up { 0 } else { 2 };
                    match me.poll_and_dispatch(&tok, wait_secs).await {
                        Ok(true) => match me.active_token() {
                            Some(next) => tok = next,
                            None => break,
                        },
                        _ => break,
                    }
                }

                tokio::select! {
                    _ = me.wake_notify.notified() => {}
                    _ = me.idle_notify.notified() => {}
                    _ = hb_tick.tick() => {
                        if let Some(t) = me.active_token() {
                            let _ = me.heartbeat_only(&t).await;
                        }
                    }
                }
            }
        })
    }
}

/// Returns true when an SSE `data:` payload belongs to a job-worker namespace
/// (`gpu` or `gpu-jobs`), or carries no namespace field (fail-open). Filtering out
/// unrelated namespaces (`fleet`, `default`, etc.) stops every machine in the fleet
/// from firing a multi-queue `/activities/claim` storm on heartbeats and cron ticks.
pub(super) fn sse_data_matches_job_namespace(raw: &str) -> bool {
    if raw.is_empty() {
        return true;
    }
    let Ok(val) = serde_json::from_str::<Value>(raw) else {
        return true;
    };
    let ns = val
        .get("namespace")
        .and_then(Value::as_str)
        .or_else(|| val.get("ns").and_then(Value::as_str));
    match ns {
        Some(n) if !n.is_empty() => n == JOBS_NS || n == LEGACY_JOBS_NS,
        _ => true,
    }
}

/// Keeps the worker's settings in `hanzod.json` `tasks_worker`, beside any other
/// key there.
fn persist_worker_config(cfg: &WorkerConfig) -> std::io::Result<()> {
    persist_worker_config_at(&crate::engine::config_path(), cfg)
}

fn persist_worker_config_at(path: &std::path::Path, cfg: &WorkerConfig) -> std::io::Result<()> {
    crate::engine::persist_at(
        path,
        "tasks_worker",
        &[
            ("enabled", json!(cfg.enabled)),
            ("cloud_api", json!(cfg.cloud_api)),
            ("worker_id", json!(cfg.worker_id)),
            ("when_idle_only", json!(cfg.when_idle_only)),
            ("targeted_only", json!(cfg.targeted_only)),
            ("accept_org_members", json!(cfg.accept_org_members)),
            ("accept_others", json!(cfg.accept_others)),
            ("trusted_submitters", json!(cfg.trusted_submitters)),
            ("trusted_grants", json!(cfg.trusted_grants)),
            ("max_gpu_util_pct", json!(cfg.max_gpu_util_pct)),
            ("compat_legacy_gpu_jobs", json!(cfg.compat_legacy_gpu_jobs)),
        ],
    )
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
        let Ok(f) = std::fs::OpenOptions::new().read(true).write(true).open(path) else {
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

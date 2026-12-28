// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Configuration, scoped grants, and runtime metrics/state for `TasksWorker`.

use super::gpu_lease::{
    env_max_shared_readers, DEFAULT_MAX_SHARED_READERS_PER_MODEL, MAX_SHARED_READERS_CAP,
};
use super::{sanitize_hostname, HardwareInventory, DEFAULT_CLOUD_API, DEFAULT_CPU_SLOTS};
use crate::paths;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::atomic::AtomicU64;
use std::time::Instant;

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
        if let Some(ts) = self
            .expires_at
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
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
    /// Optional Pure-PQ ZAP endpoint (`zap+pq://host:port`, ML-KEM-1024 + ML-DSA-65).
    /// When configured, the fail-closed transport guard rejects plain `zap://` and
    /// non-loopback `http://` links.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub zap_pq_endpoint: Option<String>,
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
    /// Maximum concurrent shared inference readers against the same loaded resident
    /// model weights. Configurable via `tasks_worker.max_shared_readers_per_model`
    /// or `HANZO_MAX_SHARED_READERS` (default `4`, clamped to `1..=64`).
    #[serde(default = "default_max_shared_readers")]
    pub max_shared_readers_per_model: usize,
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
    /// Optional explicit org served by this fleet worker (e.g. `"hanzo"` for a node
    /// linked under `app:admin/hanzo-grid`). When unset, resolved automatically from
    /// the active credential (`me::active_org()` / `me::token_org()`).
    #[serde(skip_serializing_if = "Option::is_none", default, alias = "org")]
    pub worker_org: Option<String>,
    /// Additional IAM `sub`s whose cloud-vouched jobs are trusted on this host
    /// alongside the signed-in owner (e.g. named org admins/co-founders on fleet
    /// GPU machines). Empty by default: only the signed-in owner is trusted.
    /// `tasks_worker.trusted_submitters` (alias `allowed_submitters`) in `hanzod.json`.
    #[serde(default, alias = "allowed_submitters")]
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

impl WorkerConfig {
    /// Returns `true` when Pure-PQ ZAP (`zap+pq://`) is configured for this worker.
    pub fn zap_pq_configured(&self) -> bool {
        self.zap_pq_endpoint
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
            || self
                .cloud_api
                .trim()
                .to_ascii_lowercase()
                .starts_with("zap+pq://")
    }
}

fn default_cpu_slots() -> usize {
    DEFAULT_CPU_SLOTS
}

pub(crate) fn default_max_shared_readers() -> usize {
    DEFAULT_MAX_SHARED_READERS_PER_MODEL
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize, Default)]
pub struct WorkerConfigPatch {
    pub enabled: Option<bool>,
    pub cloud_api: Option<String>,
    pub zap_pq_endpoint: Option<Option<String>>,
    pub worker_id: Option<String>,
    pub when_idle_only: Option<bool>,
    pub targeted_only: Option<bool>,
    pub accept_org_members: Option<bool>,
    pub accept_others: Option<bool>,
    #[serde(alias = "org")]
    pub worker_org: Option<Option<String>>,
    #[serde(alias = "allowed_submitters")]
    pub trusted_submitters: Option<Vec<String>>,
    pub trusted_grants: Option<Vec<TrustedGrant>>,
    pub max_gpu_util_pct: Option<f64>,
    pub max_job_memory_gb: Option<Option<u64>>,
    pub min_free_memory_gb: Option<u64>,
    pub min_free_disk_gb: Option<Option<u64>>,
    pub p1_reserve_gb: Option<u64>,
    pub max_shared_readers_per_model: Option<usize>,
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
    pub gpu_busy: bool,
    pub gpu_busy_reason: Option<String>,
    pub gpu_util_pct: Option<f64>,
    pub last_heartbeat: Option<String>,
    pub idle_queue: Option<(String, Instant)>,
    pub last_error: Option<String>,
    /// Why Cloud's wake-up stream could not be opened the last time; gone once it opens.
    /// Work is still found by asking, only later.
    pub stream_error: Option<String>,
}

pub(super) fn load_worker_config(hw: &HardwareInventory) -> WorkerConfig {
    load_worker_config_at(&paths::data().join("hanzod.json"), hw)
}

pub(super) fn load_worker_config_at(
    path: &std::path::Path,
    hw: &HardwareInventory,
) -> WorkerConfig {
    let file_cfg: Value = std::fs::read(path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    let tw = file_cfg.get("tasks_worker").cloned().unwrap_or_default();

    let env_enabled = std::env::var("HANZOD_TASKS_WORKER").ok().map(|v| {
        !matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "0" | "false" | "off" | "no"
        )
    });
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

    let zap_pq_endpoint = std::env::var("HANZOD_ZAP_PQ_ENDPOINT")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            tw.get("zap_pq_endpoint")
                .or_else(|| file_cfg.get("zap_pq_endpoint"))
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .map(str::to_owned)
        })
        .map(|s| s.trim().trim_end_matches('/').to_string());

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

    let max_shared_readers_per_model = env_max_shared_readers()
        .or_else(|| {
            tw.get("max_shared_readers_per_model")
                .and_then(Value::as_u64)
                .map(|n| (n as usize).clamp(1, MAX_SHARED_READERS_CAP))
        })
        .unwrap_or(DEFAULT_MAX_SHARED_READERS_PER_MODEL);

    WorkerConfig {
        enabled,
        cloud_api,
        zap_pq_endpoint,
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
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default(),
        force_busy_reason: None,
        owner_runs: tw
            .get("owner_runs")
            .and_then(Value::as_bool)
            .unwrap_or(true),
        cpu_slots: tw
            .get("cpu_slots")
            .and_then(Value::as_u64)
            .map_or(DEFAULT_CPU_SLOTS, |n| n as usize),
        max_shared_readers_per_model,
        accept_org_members: accepts_org_members(&tw),
        accept_others: accepts_others(&tw),
        worker_org: std::env::var("HANZOD_ORG")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                tw.get("worker_org")
                    .or_else(|| tw.get("org"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
            }),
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

/// Reads `tasks_worker.trusted_submitters` (and alias `allowed_submitters`) from
/// config JSON; merges, trims, and deduplicates while preserving order.
pub(crate) fn parse_trusted_submitters(tw: &Value) -> Vec<String> {
    let mut raw = Vec::new();
    for key in ["trusted_submitters", "allowed_submitters"] {
        if let Some(arr) = tw.get(key).and_then(Value::as_array) {
            raw.extend(arr.iter().filter_map(Value::as_str).map(str::to_owned));
        }
    }
    normalize_trusted_submitters(raw)
}

/// Normalizes a list of scoped grants, dropping entries with blank `sub`.
pub(crate) fn normalize_trusted_grants(
    raw: impl IntoIterator<Item = TrustedGrant>,
) -> Vec<TrustedGrant> {
    raw.into_iter()
        .filter_map(TrustedGrant::normalized)
        .collect()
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
    tw.get("targeted_only")
        .and_then(Value::as_bool)
        .unwrap_or(true)
}

/// Whether the machine runs cloud-vouched jobs from members of the same org:
/// on by default, opt-out via `tasks_worker.accept_org_members: false`.
pub(crate) fn accepts_org_members(tw: &Value) -> bool {
    tw.get("accept_org_members")
        .and_then(Value::as_bool)
        .unwrap_or(true)
}

/// Whether the machine runs work its owner did not send: only when the file says so.
pub(crate) fn accepts_others(tw: &Value) -> bool {
    tw.get("accept_others")
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

/// Keeps the worker's settings in `hanzod.json` `tasks_worker`, beside any other
/// key there.
pub(super) fn persist_worker_config(cfg: &WorkerConfig) -> std::io::Result<()> {
    persist_worker_config_at(&crate::engine::config_path(), cfg)
}

pub(super) fn persist_worker_config_at(
    path: &std::path::Path,
    cfg: &WorkerConfig,
) -> std::io::Result<()> {
    let mut fields = vec![
        ("enabled", json!(cfg.enabled)),
        ("cloud_api", json!(cfg.cloud_api)),
        ("zap_pq_endpoint", json!(cfg.zap_pq_endpoint)),
        ("worker_id", json!(cfg.worker_id)),
        ("when_idle_only", json!(cfg.when_idle_only)),
        ("targeted_only", json!(cfg.targeted_only)),
        ("accept_org_members", json!(cfg.accept_org_members)),
        ("accept_others", json!(cfg.accept_others)),
        ("worker_org", json!(cfg.worker_org)),
        ("trusted_submitters", json!(cfg.trusted_submitters)),
        ("trusted_grants", json!(cfg.trusted_grants)),
        ("max_gpu_util_pct", json!(cfg.max_gpu_util_pct)),
        ("max_job_memory_gb", json!(cfg.max_job_memory_gb)),
        ("min_free_disk_gb", json!(cfg.min_free_disk_gb)),
        ("p1_reserve_gb", json!(cfg.p1_reserve_gb)),
        (
            "max_shared_readers_per_model",
            json!(cfg.max_shared_readers_per_model),
        ),
        ("compat_legacy_gpu_jobs", json!(cfg.compat_legacy_gpu_jobs)),
    ];
    // A queue-only worker fills in a floor of its own, which nobody set.
    if !cfg.queue_only {
        fields.push(("min_free_memory_gb", json!(cfg.min_free_memory_gb)));
    }
    crate::engine::persist_at(path, "tasks_worker", &fields)
}

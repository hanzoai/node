// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! `/v1/sync`: Release auto-sync, atomic hot-reload, and mainnet AI compute
//! heartbeat for `hanzod`.
//!
//! Every machine running `hanzod` (`dgx`, `evo`, Linux/macOS/Windows nodes) can:
//! 1. Poll a release manifest (`{cloud_api}/v1/releases/manifest`, custom URL,
//!    or GitHub Releases fallback) to detect newer verified builds of `hanzod`,
//!    `hanzo`, and `hanzo-cloud`.
//! 2. Download artifacts into a hidden same-FS staging file, verify SHA-256
//!    checksums before touching any live binary, atomically swap binaries
//!    (preserving a rollback copy in hidden `.hanzo-rollback/`, never `.old`/`.new`
//!    siblings in `PATH`), and trigger a graceful reload when `hanzod` updates.
//! 3. Keep this host live on the cloud: a signed heartbeat to
//!    `{cloud_api}/v1/devices/{id}/heartbeat` under the host's one device key
//!    (`crate::machine`, shared with the `hanzo` CLI), so its device row says
//!    what is here now rather than what was last typed on it: its engine as a
//!    `local_ai` provider with the models it serves. The id is kept in
//!    `hanzod.json` beside the fingerprint of the key that linked it, and named
//!    on the mesh card as `device_id` while that key is the one on disk.

use crate::engine::Engine;
use crate::ledger::Ledger;
use crate::machine::Linked;
use crate::me;
use crate::mesh::MeshFabric;
use crate::paths;
use crate::pins;
use crate::table::{Fut, Reply, Subsystem};
use crate::tasks_worker::{detect_hardware, HardwareInventory};
use crate::zap::{Request, Response};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::future::Future;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const DEFAULT_CLOUD_API: &str = "https://api.hanzo.ai";
const DEFAULT_SYNC_INTERVAL_SECS: u64 = 300;
const DEFAULT_HEARTBEAT_INTERVAL_SECS: u64 = 30;
const MIN_SYNC_INTERVAL_SECS: u64 = 15;
const MAX_DOWNLOAD_BYTES: u64 = 512 * 1024 * 1024; // 512 MiB cap per binary
/// How long a heartbeat waits for the engine's model list before reporting the
/// engine `limited` with none.
const MODELS_WITHIN: Duration = Duration::from_secs(3);

/// The last device link-and-beat outcome, as the fleet registration reports it:
/// whether this host is on `/v1/devices`, the status the cloud answered and why
/// not when it is not. Kept apart from [`SyncCore`] so the task worker, which
/// registers this host on the fleet, can say why the device row is missing.
static DEVICE_LINK: std::sync::LazyLock<tokio::sync::watch::Sender<Option<Value>>> =
    std::sync::LazyLock::new(|| tokio::sync::watch::Sender::new(None));

/// What [`DEVICE_LINK`] holds now, if a link has been tried since start.
pub fn device_link_summary() -> Option<Value> {
    DEVICE_LINK.borrow().clone()
}

/// Told every time a link-and-beat is recorded.
pub fn link_changes() -> tokio::sync::watch::Receiver<Option<Value>> {
    DEVICE_LINK.subscribe()
}

/// Why this computer is not linked, in words a person reads; `None` while it is.
pub fn unlinked() -> Option<String> {
    why_unlinked(device_link_summary())
}

fn why_unlinked(link: Option<Value>) -> Option<String> {
    let Some(link) = link else {
        return Some("this computer has not linked yet".to_string());
    };
    if link["revoked"] == true {
        return Some(revoked_error());
    }
    if link["linked"] == true {
        return None;
    }
    let why = link["error"].as_str().unwrap_or("this computer is not linked");
    Some(why.to_string())
}

/// The summary the fleet sees of one link-and-beat: never a token or a body,
/// only the state, the HTTP status and a short scrubbed reason.
fn link_summary(st: &ComputeHeartbeatState) -> Value {
    let error = st.last_error.as_deref().map(|e| {
        let e = crate::research::scrub_secrets(e);
        e.chars().take(160).collect::<String>()
    });
    json!({
        "linked": st.machine_id.is_some(),
        "registered": st.registered,
        "status": st.last_status_code,
        "revoked": st.revoked,
        "error": error,
        "at": st.last_heartbeat_unix,
    })
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn env_bool(name: &str) -> Option<bool> {
    std::env::var(name).ok().map(|v| {
        !matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "0" | "false" | "off" | "no" | ""
        )
    })
}

pub(crate) fn resolve_cloud_api() -> String {
    if let Ok(env_url) = std::env::var("HANZO_API_URL") {
        if !env_url.trim().is_empty() {
            return env_url.trim().trim_end_matches('/').to_string();
        }
    }
    let file_cfg: Value = std::fs::read(paths::data().join("hanzod.json"))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    file_cfg
        .get("cloud_api")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(DEFAULT_CLOUD_API)
        .trim_end_matches('/')
        .to_string()
}

pub(crate) fn resolve_bearer_token() -> Option<String> {
    for var in [
        "HANZOD_SYNC_TOKEN",
        "HANZOD_MESH_TOKEN",
        "HANZOD_TASKS_TOKEN",
        "HANZO_API_KEY",
    ] {
        if let Ok(v) = std::env::var(var) {
            if !v.trim().is_empty() {
                return Some(v.trim().to_string());
            }
        }
    }
    let now = now_unix() as i64;
    if let Some((_, t)) = me::tokens() {
        let tok = t.access_token.trim();
        if !tok.is_empty() && me::expiry(tok).map_or(true, |exp| exp > now + 30) {
            return Some(tok.to_string());
        }
    }
    me::refresh_token()
}

/// The bearer this host links and beats with. With `HANZO_TOKEN_COMMAND` set it is
/// the command's token and nothing else: when the command yields none there is no
/// bearer, and the beat is skipped rather than sent with another credential. So a
/// host holding a fleet credential is always the fleet's `node` and never relinks
/// as a person's `desktop`. Without the command it is [`resolve_bearer_token`].
pub(crate) fn device_bearer() -> Option<String> {
    bearer(
        me::token_command().as_deref(),
        me::command_token,
        resolve_bearer_token,
    )
}

/// `run(command)` when a token command is configured, else `fallback()`.
fn bearer(
    command: Option<&str>,
    run: impl FnOnce(&str) -> Option<String>,
    fallback: impl FnOnce() -> Option<String>,
) -> Option<String> {
    match command {
        Some(cmd) => run(cmd),
        None => fallback(),
    }
}

/// Persistent operator configuration for release auto-sync and compute mining.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncConfig {
    /// Whether periodic release manifest polling is active.
    pub enabled: bool,
    /// Automatically download, SHA-256 verify, and atomically swap binaries when
    /// a newer release appears. Defaults to false unless `HANZOD_AUTO_SYNC=1` or
    /// enabled via `/v1/sync/config`.
    pub auto_apply: bool,
    /// Trigger graceful self-reload / restart when `hanzod` itself is replaced.
    pub auto_reload: bool,
    /// Release channel (`stable`, `main`, `canary`).
    pub channel: String,
    /// Optional explicit manifest URL (overrides `{cloud_api}/v1/releases/manifest`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_url: Option<String>,
    /// Cloud API base URL for manifest + compute heartbeats.
    pub cloud_api: String,
    /// Seconds between manifest checks.
    pub interval_secs: u64,
    /// Advertise this node's CPU/GPU/inference capacity to Hanzo Cloud for
    /// mainnet AI compute & mining dispatch.
    pub compute_mining: bool,
    /// Seconds between compute capacity heartbeats.
    pub heartbeat_interval_secs: u64,
    /// Network label (`mainnet`, `testnet`, `devnet`).
    pub network: String,
}

impl Default for SyncConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            auto_apply: false,
            auto_reload: true,
            channel: "stable".into(),
            manifest_url: None,
            cloud_api: resolve_cloud_api(),
            interval_secs: DEFAULT_SYNC_INTERVAL_SECS,
            compute_mining: true,
            heartbeat_interval_secs: DEFAULT_HEARTBEAT_INTERVAL_SECS,
            network: "mainnet".into(),
        }
    }
}

impl SyncConfig {
    pub fn config_path() -> PathBuf {
        paths::data().join("sync.json")
    }

    pub fn load() -> Self {
        let mut cfg = std::fs::read(Self::config_path())
            .ok()
            .and_then(|b| serde_json::from_slice::<Self>(&b).ok())
            .unwrap_or_default();
        if let Some(v) = env_bool("HANZOD_SYNC_ENABLED") {
            cfg.enabled = v;
        }
        if let Some(v) = env_bool("HANZOD_AUTO_SYNC") {
            cfg.auto_apply = v;
        }
        if let Some(v) = env_bool("HANZOD_AUTO_RELOAD") {
            cfg.auto_reload = v;
        }
        if let Ok(ch) = std::env::var("HANZOD_SYNC_CHANNEL") {
            if !ch.trim().is_empty() {
                cfg.channel = ch.trim().to_string();
            }
        }
        if let Ok(url) = std::env::var("HANZOD_SYNC_MANIFEST_URL") {
            if !url.trim().is_empty() {
                cfg.manifest_url = Some(url.trim().to_string());
            }
        }
        if let Ok(secs) = std::env::var("HANZOD_SYNC_INTERVAL_SECS") {
            if let Ok(n) = secs.trim().parse::<u64>() {
                cfg.interval_secs = n.max(MIN_SYNC_INTERVAL_SECS);
            }
        }
        if let Some(v) = env_bool("HANZOD_COMPUTE_MINING") {
            cfg.compute_mining = v;
        }
        if let Ok(net) = std::env::var("HANZO_NETWORK") {
            if !net.trim().is_empty() {
                cfg.network = net.trim().to_string();
            }
        }
        if cfg.cloud_api.trim().is_empty() {
            cfg.cloud_api = resolve_cloud_api();
        }
        cfg.interval_secs = cfg.interval_secs.max(MIN_SYNC_INTERVAL_SECS);
        cfg.heartbeat_interval_secs = cfg.heartbeat_interval_secs.max(10);
        cfg
    }

    pub fn save(&self) -> io::Result<()> {
        let path = Self::config_path();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let body = serde_json::to_vec_pretty(self).map_err(io::Error::other)?;
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, &body)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
        }
        std::fs::rename(&tmp, &path)
    }

    pub fn effective_manifest_url(&self, target: &str) -> String {
        if let Some(url) = &self.manifest_url {
            return url.clone();
        }
        format!(
            "{}/v1/releases/manifest?channel={}&target={}",
            self.cloud_api.trim_end_matches('/'),
            self.channel,
            target
        )
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct SyncConfigPatch {
    pub enabled: Option<bool>,
    pub auto_apply: Option<bool>,
    pub auto_reload: Option<bool>,
    pub channel: Option<String>,
    pub manifest_url: Option<Option<String>>,
    pub cloud_api: Option<String>,
    pub interval_secs: Option<u64>,
    pub compute_mining: Option<bool>,
    pub heartbeat_interval_secs: Option<u64>,
    pub network: Option<String>,
}

/// One component entry inside a release manifest.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReleaseArtifact {
    pub name: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub revision: String,
    pub url: String,
    pub sha256: String,
    /// Optional archive format (`raw`, `tar.gz`). Empty defaults to `raw` binary.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub format: String,
}

/// Desired-version manifest served by `{cloud_api}/v1/releases/manifest`.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ReleaseManifest {
    #[serde(default)]
    pub channel: String,
    #[serde(default)]
    pub generated_at: u64,
    #[serde(default)]
    pub revision: String,
    /// Artifacts keyed by component name (`hanzod`, `hanzo`, `hanzo-cloud`)
    /// or listed directly in `artifacts`.
    #[serde(default)]
    pub artifacts: Vec<ReleaseArtifact>,
}

/// One staged or completed update record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComponentSyncState {
    pub name: String,
    pub current_version: String,
    pub desired_version: String,
    pub update_available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_applied_unix: Option<u64>,
}

/// Live compute-provider & mainnet-mining heartbeat status.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ComputeHeartbeatState {
    pub registered: bool,
    pub endpoint: String,
    /// The cloud's id for this host, from `hanzod.json` when the key on disk linked
    /// it, else from this run's link; cleared when the link or a beat answers 404
    /// (the row is gone) or 410 (the key was revoked).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_id: Option<String>,
    /// The fingerprint of the key `machine_id` was linked with. A beat under any
    /// other key links again first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_key: Option<String>,
    /// The status `POST /v1/devices` last refused the link with, if the last
    /// heartbeat got no further than the link.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_refused: Option<u16>,
    pub last_heartbeat_unix: Option<u64>,
    pub last_status_code: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    pub hardware: Option<HardwareInventory>,
    pub mesh_peers: usize,
    /// The cloud answered 410: this host's key was revoked and cannot link again.
    /// The daemon stops linking and beating until a new key replaces it, then
    /// links again by itself.
    #[serde(default)]
    pub revoked: bool,
    /// The fingerprint of the revoked key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_key: Option<String>,
}

/// Runtime state exposed at `GET /v1/sync`.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SyncRuntimeState {
    pub target: String,
    pub daemon_version: String,
    pub last_check_unix: Option<u64>,
    pub last_manifest_revision: Option<String>,
    pub last_error: Option<String>,
    pub reload_pending: bool,
    pub components: BTreeMap<String, ComponentSyncState>,
    pub compute: ComputeHeartbeatState,
}

impl ComputeHeartbeatState {
    fn linked(&self) -> Option<Linked> {
        Some(Linked {
            id: self.machine_id.clone()?,
            key: self.machine_key.clone()?,
        })
    }
}

pub struct SyncCore {
    config: Mutex<SyncConfig>,
    state: Mutex<SyncRuntimeState>,
    mesh: Arc<MeshFabric>,
    engine: Arc<Engine>,
    ledger: Arc<Ledger>,
    ha: Mutex<Option<Arc<crate::ha::Ha>>>,
    /// The settings document the link is kept in (`hanzod.json`).
    settings: PathBuf,
    /// The device key this host links and signs with.
    key: Option<PathBuf>,
    /// The device id whose computer this process has published.
    #[cfg(unix)]
    published: Mutex<Option<String>>,
    stopped: AtomicBool,
}

impl SyncCore {
    pub fn new(mesh: Arc<MeshFabric>, ledger: Arc<Ledger>, engine: Arc<Engine>) -> Arc<Self> {
        Self::at(
            mesh,
            ledger,
            engine,
            crate::engine::config_path(),
            crate::machine::key_path(),
        )
    }

    /// [`SyncCore::new`] keeping the link in `settings` and signing with the key at `key`.
    fn at(
        mesh: Arc<MeshFabric>,
        ledger: Arc<Ledger>,
        engine: Arc<Engine>,
        settings: PathBuf,
        key: Option<PathBuf>,
    ) -> Arc<Self> {
        let config = SyncConfig::load();
        let target = pins::target();
        let mut state = SyncRuntimeState {
            target,
            daemon_version: env!("CARGO_PKG_VERSION").to_string(),
            ..Default::default()
        };
        // A kept link is named from the start, but only while the key on disk is
        // the one that made it.
        let kept = key
            .as_deref()
            .and_then(|k| crate::machine::advertised(&settings, k));
        mesh.set_device_id(kept.as_ref().map_or("", |l| l.id.as_str()));
        state.compute.machine_id = kept.as_ref().map(|l| l.id.clone());
        state.compute.machine_key = kept.map(|l| l.key);
        state.components.insert(
            "hanzod".into(),
            ComponentSyncState {
                name: "hanzod".into(),
                current_version: env!("CARGO_PKG_VERSION").to_string(),
                desired_version: env!("CARGO_PKG_VERSION").to_string(),
                update_available: false,
                installed_path: std::env::current_exe()
                    .ok()
                    .map(|p| p.display().to_string()),
                sha256: std::env::current_exe()
                    .ok()
                    .and_then(|p| pins::sha256_file(&p).ok()),
                last_applied_unix: None,
            },
        );
        Arc::new(Self {
            config: Mutex::new(config),
            state: Mutex::new(state),
            mesh,
            engine,
            ledger,
            ha: Mutex::new(None),
            settings,
            key,
            #[cfg(unix)]
            published: Mutex::new(None),
            stopped: AtomicBool::new(false),
        })
    }

    pub fn stop(&self) {
        self.stopped.store(true, Ordering::Relaxed);
    }

    pub fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::Relaxed)
    }

    /// Attach the local HA subsystem so auto-sync / `apply_now` never replaces or
    /// reloads `hanzod` simultaneously across nodes without passing the Quasar
    /// rolling-upgrade gate (`/v1/ha/upgrade`).
    pub fn attach_ha(&self, ha: Arc<crate::ha::Ha>) {
        *self.ha.lock().unwrap() = Some(ha);
    }

    /// The Quasar lock authorizes only the coordinator to swap its verified artifact.
    /// A concurrent manifest sync must defer hanzod even on the lock holder.
    pub fn ha_blocks_direct_hanzod_reload(&self) -> bool {
        let Some(ha) = self.ha.lock().unwrap().clone() else {
            return false;
        };
        ha.is_rolling_upgrade_gated()
    }

    /// Whether the cloud revoked this host's device key (a 410).
    pub fn revoked(&self) -> bool {
        self.state.lock().unwrap().compute.revoked
    }

    /// The status the last heartbeat's link was refused with, if it was.
    fn link_refused(&self) -> Option<u16> {
        self.state.lock().unwrap().compute.link_refused
    }

    pub fn config(&self) -> SyncConfig {
        self.config.lock().unwrap().clone()
    }

    pub fn apply_patch(&self, patch: SyncConfigPatch) -> io::Result<SyncConfig> {
        let mut cfg = self.config.lock().unwrap();
        if let Some(v) = patch.enabled {
            cfg.enabled = v;
        }
        if let Some(v) = patch.auto_apply {
            cfg.auto_apply = v;
        }
        if let Some(v) = patch.auto_reload {
            cfg.auto_reload = v;
        }
        if let Some(v) = patch.channel {
            if !v.trim().is_empty() {
                cfg.channel = v.trim().to_string();
            }
        }
        if let Some(v) = patch.manifest_url {
            cfg.manifest_url = v.filter(|s| !s.trim().is_empty());
        }
        if let Some(v) = patch.cloud_api {
            if !v.trim().is_empty() {
                cfg.cloud_api = v.trim().trim_end_matches('/').to_string();
            }
        }
        if let Some(v) = patch.interval_secs {
            cfg.interval_secs = v.max(MIN_SYNC_INTERVAL_SECS);
        }
        if let Some(v) = patch.compute_mining {
            cfg.compute_mining = v;
        }
        if let Some(v) = patch.heartbeat_interval_secs {
            cfg.heartbeat_interval_secs = v.max(10);
        }
        if let Some(v) = patch.network {
            if !v.trim().is_empty() {
                cfg.network = v.trim().to_string();
            }
        }
        let cloned = cfg.clone();
        drop(cfg);
        cloned.save()?;
        Ok(cloned)
    }

    pub fn status_json(&self) -> Value {
        let cfg = self.config();
        let st = self.state.lock().unwrap().clone();
        json!({
            "ok": st.last_error.is_none(),
            "config": cfg,
            "state": st,
        })
    }

    pub fn summary_json(&self) -> Value {
        let cfg = self.config();
        let st = self.state.lock().unwrap().clone();
        let pending: Vec<&str> = st
            .components
            .values()
            .filter(|c| c.update_available)
            .map(|c| c.name.as_str())
            .collect();
        json!({
            "enabled": cfg.enabled,
            "auto_apply": cfg.auto_apply,
            "channel": cfg.channel,
            "target": st.target,
            "daemon_version": st.daemon_version,
            "pending_updates": pending,
            "reload_pending": st.reload_pending,
            "compute_mining": cfg.compute_mining,
            "compute_registered": st.compute.registered,
            "machine_id": st.compute.machine_id,
            "last_check_unix": st.last_check_unix,
            "last_heartbeat_unix": st.compute.last_heartbeat_unix,
        })
    }

    /// Poll the configured manifest URL (or fallback) and refresh pending updates.
    pub fn check_now(&self) -> Result<ReleaseManifest, String> {
        let cfg = self.config();
        let target = pins::target();
        let url = cfg.effective_manifest_url(&target);
        let token = resolve_bearer_token();
        let manifest = fetch_manifest(&url, token.as_deref());
        let now = now_unix();
        match manifest {
            Ok(m) => {
                let mut st = self.state.lock().unwrap();
                st.last_check_unix = Some(now);
                st.last_manifest_revision = if m.revision.is_empty() {
                    None
                } else {
                    Some(m.revision.clone())
                };
                st.last_error = None;
                for art in &m.artifacts {
                    let (current_ver, current_path, current_sha) =
                        inspect_installed_component(&art.name);
                    let update_available =
                        artifact_needs_update(&current_ver, current_sha.as_deref(), art);
                    let prev_applied = st
                        .components
                        .get(&art.name)
                        .and_then(|prev| prev.last_applied_unix);
                    st.components.insert(
                        art.name.clone(),
                        ComponentSyncState {
                            name: art.name.clone(),
                            current_version: current_ver,
                            desired_version: art.version.clone(),
                            update_available,
                            installed_path: current_path.map(|p| p.display().to_string()),
                            sha256: current_sha,
                            last_applied_unix: prev_applied,
                        },
                    );
                }
                Ok(m)
            }
            Err(e) => {
                let mut st = self.state.lock().unwrap();
                st.last_check_unix = Some(now);
                st.last_error = Some(e.clone());
                Err(e)
            }
        }
    }

    /// Check manifest and apply any verified pending updates.
    ///
    /// When an HA backend is attached, `hanzod` itself is gated behind the Quasar
    /// rolling-upgrade coordinator (`/v1/ha/upgrade`) so cluster nodes never
    /// self-reload simultaneously and jeopardize quorum.
    pub fn apply_now(&self, who: &str, trigger_reload: bool) -> Result<Value, String> {
        let manifest = self.check_now()?;
        let token = resolve_bearer_token();
        let bin_dir = default_bin_dir();
        let ha_gated = self.ha_blocks_direct_hanzod_reload();
        let mut applied = Vec::new();
        let mut skipped = Vec::new();
        let mut deferred = Vec::new();
        let mut errors = Vec::new();
        let mut self_updated = false;

        for art in &manifest.artifacts {
            let (current_ver, current_path, current_sha) = inspect_installed_component(&art.name);
            if !artifact_needs_update(&current_ver, current_sha.as_deref(), art) {
                skipped.push(art.name.clone());
                continue;
            }
            if art.name == "hanzod" && ha_gated {
                deferred.push(json!({
                    "name": art.name,
                    "version": art.version,
                    "reason": "HA backend attached; hanzod rolling upgrades must pass Quasar /v1/ha/upgrade quorum gate",
                }));
                skipped.push(art.name.clone());
                continue;
            }
            let target_path =
                current_path.unwrap_or_else(|| component_bin_path(&bin_dir, &art.name));
            match download_verify_and_swap(art, &target_path, token.as_deref()) {
                Ok(installed_sha) => {
                    self.ledger.record(
                        who,
                        "sync.apply",
                        &format!("{} {} -> {}", art.name, current_ver, art.version),
                    );
                    let now = now_unix();
                    let mut st = self.state.lock().unwrap();
                    if let Some(entry) = st.components.get_mut(&art.name) {
                        entry.current_version = art.version.clone();
                        entry.update_available = false;
                        entry.sha256 = Some(installed_sha);
                        entry.installed_path = Some(target_path.display().to_string());
                        entry.last_applied_unix = Some(now);
                    }
                    if art.name == "hanzod" {
                        self_updated = true;
                        st.reload_pending = true;
                    }
                    applied.push(json!({
                        "name": art.name,
                        "version": art.version,
                        "path": target_path.display().to_string(),
                    }));
                }
                Err(e) => {
                    errors.push(format!("{}: {e}", art.name));
                }
            }
        }

        let cfg = self.config();
        let mut reload_scheduled = false;
        if self_updated && trigger_reload && cfg.auto_reload && !self.ha_blocks_direct_hanzod_reload() {
            reload_scheduled = schedule_self_reload();
        }

        if !errors.is_empty() && applied.is_empty() {
            return Err(errors.join("; "));
        }
        Ok(json!({
            "applied": applied,
            "skipped": skipped,
            "deferred": deferred,
            "ha_upgrade_gated": ha_gated,
            "errors": errors,
            "reload_scheduled": reload_scheduled,
        }))
    }

    /// Whether the revoked key has been replaced; if so the revocation is over.
    fn rekeyed(&self) -> bool {
        let now = self.key.as_deref().and_then(crate::machine::fingerprint_at);
        let mut st = self.state.lock().unwrap();
        let replaced = st.compute.revoked && now.is_some() && now != st.compute.revoked_key;
        if replaced {
            st.compute.revoked = false;
            st.compute.revoked_key = None;
            st.compute.last_error = None;
        }
        replaced
    }

    /// Waits until the revoked key is replaced.
    async fn new_key(&self) -> Result<(), String> {
        let key = self.key.as_deref().ok_or("no config directory for the machine key")?;
        let old = self.state.lock().unwrap().compute.revoked_key.clone();
        crate::rekey::replaced(key, old.as_deref().unwrap_or_default()).await
    }

    /// Keep this host live on the cloud: link it unless an id is held for the key
    /// on disk (linking is idempotent on the owner and the key) and send one signed heartbeat to
    /// `/v1/devices/{id}/heartbeat` reporting the engine as a `local_ai` provider
    /// with the models `GET /v1/ai/models` lists. After a 410 it does neither until
    /// the revoked key is replaced.
    /// The local hardware inventory still rides in the answer for `GET /v1/sync`.
    pub async fn heartbeat(self: &Arc<Self>) -> Result<Value, String> {
        if self.revoked() && !self.rekeyed() {
            return Err(revoked_error());
        }
        let provider =
            engine_provider(self.engine.models(), self.engine.live(), MODELS_WITHIN).await;
        let core = self.clone();
        tokio::task::spawn_blocking(move || core.beat_with(device_bearer(), &[provider]))
            .await
            .map_err(|e| format!("heartbeat task: {e}"))?
    }

    /// One link-and-beat with `token` as the bearer. Without one nothing is sent:
    /// the beat is skipped and the reason recorded.
    fn beat_with(&self, token: Option<String>, providers: &[Value]) -> Result<Value, String> {
        let cfg = self.config();
        let card = self.mesh.self_card();
        let mesh_peers = self.mesh.placement_plan().healthy_nodes.saturating_sub(1);
        let hw = detect_hardware();
        let api = cfg.cloud_api.trim_end_matches('/').to_string();
        let version = env!("CARGO_PKG_VERSION");
        let payload = build_compute_heartbeat_payload(&cfg, &card, &hw, mesh_peers);

        let post = |u: &str, b: &Value, t: Option<&str>| post_heartbeat(u, b, t);
        let prev = self.state.lock().unwrap().compute.linked();
        let gone = std::cell::Cell::new(false);
        let used = std::cell::RefCell::new(None);
        let outcome: Result<(u16, Value, Linked), (Option<u16>, String)> = (|| {
            let token = token.as_deref().ok_or((
                None,
                "no device credential: the token command yielded none, or none is configured; beat skipped".to_string(),
            ))?;
            let path = self
                .key
                .as_deref()
                .ok_or((None, "no config directory for the machine key".to_string()))?;
            let kp = crate::machine::load_or_create_keypair(path).map_err(|e| (None, e))?;
            let key = crate::machine::fingerprint(&kp);
            *used.borrow_mut() = Some(key.clone());
            let beat = |id: &str| {
                let gpus = crate::machine::gpu_descriptors(&hw, Some(id));
                crate::machine::beat(
                    &api,
                    Some(token),
                    &kp,
                    id,
                    version,
                    &crate::machine::zap(Some(token), id),
                    providers,
                    &gpus,
                    0,
                    &post,
                )
                .map_err(|e| (None, e))
            };
            // An id is good only with the key that linked it: a replaced key links again.
            if let Some(held) = prev.as_ref().filter(|l| l.key == key) {
                let (code, body) = beat(&held.id)?;
                if code != 404 {
                    return Ok((code, body, held.clone()));
                }
                // The row is gone: deleted, or the bearer now names another owner or
                // org. Link and beat again now, not a cycle later.
                gone.set(true);
            }
            let link_gpus = crate::machine::gpu_descriptors(&hw, None);
            let id = crate::machine::link(
                &api,
                Some(token),
                &kp,
                &crate::machine::host_name(),
                version,
                &link_gpus,
                &post,
            )?;
            let (code, body) = beat(&id)?;
            Ok((code, body, Linked { id, key }))
        })();

        // A link made under another key than the one on disk, or whose row a beat
        // found gone, is not this host's, whatever was answered after. 404 (the row
        // is gone) or 410 (the key was revoked), from the link or the beat, forgets
        // the link; no answer leaves it.
        let on_disk = self.key.as_deref().and_then(crate::machine::fingerprint_at);
        let prev =
            prev.filter(|l| !gone.get() && on_disk.as_deref() == Some(l.key.as_str()));
        let next = crate::machine::settle(
            prev,
            match &outcome {
                Ok((code, _, link)) => Ok((*code, link.clone())),
                Err((code, _)) => Err(*code),
            },
        );
        let now = now_unix();
        // record() also returns Ok for a refused HTTP response so callers can
        // inspect its status. Only an accepted beat can trigger publication.
        #[cfg(unix)]
        let accepted = matches!(&outcome, Ok((200..=299, _, _)));
        let result = {
            let mut st = self.state.lock().unwrap();
            st.compute.hardware = Some(hw);
            st.compute.mesh_peers = mesh_peers;
            st.compute.last_heartbeat_unix = Some(now);
            st.compute.machine_id = next.as_ref().map(|l| l.id.clone());
            st.compute.machine_key = next.as_ref().map(|l| l.key.clone());
            let r = Self::record(&mut st.compute, &api, payload, outcome);
            st.compute.revoked_key = used.take().filter(|_| st.compute.revoked);
            DEVICE_LINK.send_replace(Some(link_summary(&st.compute)));
            r
        };
        self.keep(next.as_ref());
        #[cfg(unix)]
        if let (true, Some(link), Some(token)) = (accepted, next.as_ref(), token.as_deref()) {
            self.publish(&api, token, &link.id);
        }
        result
    }

    /// After an accepted heartbeat, request publication under the same bearer.
    /// The overlay independently checks the caller's authority. A refusal leaves
    /// the link intact and publication pending until the next accepted beat.
    #[cfg(unix)]
    fn publish(&self, api: &str, token: &str, id: &str) {
        if self.published.lock().unwrap().as_deref() == Some(id) {
            return;
        }
        let name = format!("{}-computer", id.replace('_', "-"));
        let body = json!({"name": name, "host": "127.0.0.1", "port": crate::door::PORT});
        let why = match post_heartbeat(&format!("{api}/v1/network/services"), &body, Some(token)) {
            Ok((200..=299, _)) => {
                *self.published.lock().unwrap() = Some(id.to_string());
                return;
            }
            failure => publication_failure(failure),
        };
        crate::proc::rate_limited_eprintln(
            "sync.publish",
            &format!("hanzod sync: publishing computer service: {why}"),
        );
    }

    /// Name `link` on the mesh card and keep it in the settings document when what
    /// is kept there differs.
    fn keep(&self, link: Option<&Linked>) {
        self.mesh.set_device_id(link.map_or("", |l| l.id.as_str()));
        if crate::machine::saved(&self.settings).as_ref() != link {
            if let Err(e) = crate::machine::save(&self.settings, link) {
                eprintln!(
                    "hanzod sync: keeping the device link in {}: {e}",
                    self.settings.display()
                );
            }
        }
    }

    /// Record one link-and-beat's outcome on the heartbeat state.
    fn record(
        st: &mut ComputeHeartbeatState,
        api: &str,
        payload: Value,
        outcome: Result<(u16, Value, Linked), (Option<u16>, String)>,
    ) -> Result<Value, String> {
        match outcome {
            Ok((code, body, link)) => {
                let id = link.id;
                st.endpoint = format!("{api}/v1/devices/{id}/heartbeat");
                st.registered = (200..300).contains(&code);
                st.last_status_code = Some(code);
                st.revoked = code == 410;
                st.link_refused = None;
                st.last_error = if st.registered {
                    None
                } else if st.revoked {
                    Some(revoked_error())
                } else {
                    Some(format!("HTTP {code}"))
                };
                Ok(json!({
                    "registered": st.registered,
                    "status": code,
                    "machine_id": st.machine_id,
                    "response": body,
                    "payload": payload,
                }))
            }
            Err((code, e)) => {
                st.endpoint = format!("{api}/v1/devices");
                st.registered = false;
                st.last_status_code = code;
                st.revoked = code == Some(410);
                // Only the link answers an error with a status; a beat's answer is Ok.
                st.link_refused = code;
                st.last_error = Some(e.clone());
                Err(e)
            }
        }
    }

    /// Spawn background release-sync & compute-mining heartbeat loops.
    pub fn spawn_background(self: &Arc<Self>) {
        // Release auto-sync loop.
        let core_sync = self.clone();
        tokio::spawn(async move {
            // Brief startup settle so mesh/identity initialize first.
            tokio::time::sleep(Duration::from_secs(10)).await;
            while !core_sync.is_stopped() {
                let cfg = core_sync.config();
                if cfg.enabled {
                    let c = core_sync.clone();
                    let auto_apply = cfg.auto_apply;
                    let _ = tokio::task::spawn_blocking(move || {
                        if auto_apply {
                            let _ = c.apply_now("hanzod/auto-sync", true);
                        } else {
                            let _ = c.check_now();
                        }
                    })
                    .await;
                }
                let sleep_secs = core_sync.config().interval_secs.max(MIN_SYNC_INTERVAL_SECS);
                tokio::time::sleep(Duration::from_secs(sleep_secs)).await;
            }
        });

        // Compute-provider / mainnet-mining heartbeat loop.
        let core_hb = self.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(5)).await;
            let mut unsupported_logged = false;
            while !core_hb.is_stopped() {
                let cfg = core_hb.config();
                let base_secs = cfg.heartbeat_interval_secs.max(10);
                let mut sleep_secs = base_secs;
                if cfg.compute_mining {
                    let beaten = core_hb.heartbeat().await.is_ok();
                    if core_hb.revoked() {
                        eprintln!("hanzod sync: {}", revoked_error());
                        if let Err(e) = core_hb.new_key().await {
                            eprintln!("hanzod sync: watching for a new key: {e}");
                            break;
                        }
                        continue;
                    }
                    // Only a cloud whose link route is missing backs off; a beat's
                    // 404 was linked and beaten again inside the heartbeat.
                    let refused = core_hb.link_refused();
                    if refused.is_some_and(is_unsupported_heartbeat_status) {
                        if !unsupported_logged {
                            unsupported_logged = true;
                            eprintln!(
                                "hanzod sync: {}/v1/devices link returned HTTP {} (unsupported); backing off to {}s",
                                cfg.cloud_api.trim_end_matches('/'),
                                refused.unwrap_or_default(),
                                UNSUPPORTED_HEARTBEAT_BACKOFF_SECS
                            );
                        }
                    } else if beaten {
                        unsupported_logged = false;
                    }
                    sleep_secs = next_heartbeat_sleep_secs(base_secs, refused);
                }
                let mut remaining = sleep_secs;
                while remaining > 0 && !core_hb.is_stopped() {
                    let chunk = remaining.min(5);
                    tokio::time::sleep(Duration::from_secs(chunk)).await;
                    remaining -= chunk;
                }
            }
        });
    }
}

pub struct SyncSub {
    pub core: Arc<SyncCore>,
    pub ledger: Arc<Ledger>,
}

impl Subsystem for SyncSub {
    fn name(&self) -> &'static str {
        "sync"
    }
    fn prefix(&self) -> &'static str {
        "/v1/sync"
    }
    fn resident(&self) -> bool {
        true
    }
    fn start(&self) -> Fut<'_, io::Result<()>> {
        Box::pin(async { Ok(()) })
    }
    fn frame<'a>(&'a self, who: &'a str, req: Request) -> Fut<'a, io::Result<Reply>> {
        Box::pin(async move {
            let path = req.path().to_string();
            let method = req.method.clone();
            match (method.as_str(), path.as_str()) {
                ("GET", "/v1/sync") | ("GET", "/v1/sync/status") | ("GET", "/v1/sync/health") => {
                    Ok(Reply::Whole(Response::json(200, &self.core.status_json())))
                }
                ("PUT", "/v1/sync/config") | ("PATCH", "/v1/sync/config") => {
                    let patch: SyncConfigPatch = match serde_json::from_slice(&req.body) {
                        Ok(p) => p,
                        Err(e) => {
                            return Ok(Reply::Whole(Response::error(
                                400,
                                &format!("invalid JSON: {e}"),
                            )))
                        }
                    };
                    self.ledger.record(who, "sync.configure", "sync");
                    match self.core.apply_patch(patch) {
                        Ok(cfg) => Ok(Reply::Whole(Response::json(
                            200,
                            &serde_json::to_value(&cfg).unwrap_or_default(),
                        ))),
                        Err(e) => Ok(Reply::Whole(Response::error(500, &e.to_string()))),
                    }
                }
                ("POST", "/v1/sync/check") => {
                    let core = self.core.clone();
                    let res = tokio::task::spawn_blocking(move || core.check_now())
                        .await
                        .map_err(io::Error::other)?;
                    match res {
                        Ok(m) => Ok(Reply::Whole(Response::json(
                            200,
                            &json!({ "manifest": m, "status": self.core.status_json() }),
                        ))),
                        Err(e) => Ok(Reply::Whole(Response::error(502, &e))),
                    }
                }
                ("POST", "/v1/sync/apply") => {
                    let core = self.core.clone();
                    let actor = who.to_string();
                    let res = tokio::task::spawn_blocking(move || core.apply_now(&actor, true))
                        .await
                        .map_err(io::Error::other)?;
                    match res {
                        Ok(out) => Ok(Reply::Whole(Response::json(200, &out))),
                        Err(e) => Ok(Reply::Whole(Response::error(502, &e))),
                    }
                }
                ("POST", "/v1/sync/compute/heartbeat") => match self.core.heartbeat().await {
                    Ok(out) => Ok(Reply::Whole(Response::json(200, &out))),
                    Err(e) => Ok(Reply::Whole(Response::error(502, &e))),
                },
                _ => Ok(Reply::Whole(Response::error(
                    404,
                    "unknown /v1/sync endpoint",
                ))),
            }
        })
    }
    fn stop(&self) -> Fut<'_, ()> {
        Box::pin(async {
            self.core.stop();
        })
    }
}

pub(crate) fn default_bin_dir() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            return parent.to_path_buf();
        }
    }
    paths::bin()
}

pub(crate) fn component_bin_path(dir: &Path, name: &str) -> PathBuf {
    let exe = if cfg!(windows) && !name.ends_with(".exe") {
        format!("{name}.exe")
    } else {
        name.to_string()
    };
    dir.join(exe)
}

fn inspect_installed_component(name: &str) -> (String, Option<PathBuf>, Option<String>) {
    if name == "hanzod" {
        let p = std::env::current_exe().ok();
        let sha = p.as_ref().and_then(|path| pins::sha256_file(path).ok());
        return (env!("CARGO_PKG_VERSION").to_string(), p, sha);
    }
    let candidate = component_bin_path(&default_bin_dir(), name);
    if candidate.is_file() {
        let sha = pins::sha256_file(&candidate).ok();
        let ver = read_binary_version(&candidate).unwrap_or_else(|| "installed".into());
        return (ver, Some(candidate), sha);
    }
    ("not-installed".into(), None, None)
}

fn read_binary_version(path: &Path) -> Option<String> {
    let out = crate::proc::bg_std_cmd(path)
        .arg("--version")
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let line = String::from_utf8_lossy(&out.stdout);
    let trimmed = line.lines().next()?.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

/// Returns true when the desired artifact differs from the installed binary.
/// When a non-empty SHA-256 is present in both the manifest and local file,
/// digest equality is authoritative (handles rebuilt builds of the same semver).
pub fn artifact_needs_update(
    current_version: &str,
    current_sha256: Option<&str>,
    artifact: &ReleaseArtifact,
) -> bool {
    let want_sha = artifact.sha256.trim().to_ascii_lowercase();
    if !want_sha.is_empty() {
        if let Some(have_sha) = current_sha256 {
            return have_sha.trim().to_ascii_lowercase() != want_sha;
        }
        return true;
    }
    normalize_version(current_version) != normalize_version(&artifact.version)
}

fn normalize_version(v: &str) -> &str {
    v.trim().trim_start_matches('v')
}

fn fetch_manifest(url: &str, bearer: Option<&str>) -> Result<ReleaseManifest, String> {
    let mut req = crate::zap_client::shared_http_agent()
        .get(url)
        .timeout(Duration::from_secs(10));
    if let Some(tok) = bearer {
        req = req.set("Authorization", &format!("Bearer {tok}"));
    }
    let resp = req
        .call()
        .map_err(|e| format!("fetching manifest {url}: {e}"))?;
    let body = resp
        .into_string()
        .map_err(|e| format!("reading manifest {url}: {e}"))?;
    serde_json::from_str::<ReleaseManifest>(&body)
        .map_err(|e| format!("parsing release manifest from {url}: {e}"))
}

/// Hidden rollback directory & file path kept out of `PATH` (never `.old`/`.new`
/// siblings in `~/.local/bin/`).
pub fn rollback_path_for(dest: &Path) -> PathBuf {
    let parent = dest.parent().unwrap_or_else(|| Path::new("."));
    let name = dest
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("binary");
    parent.join(".hanzo-rollback").join(format!("{name}.prev"))
}

/// Hidden same-filesystem staging path so POSIX `rename(2)` is atomic without
/// dropping visible `.new`/`.staging` entries into `PATH`.
fn staging_path_for(dest: &Path) -> PathBuf {
    let parent = dest.parent().unwrap_or_else(|| Path::new("."));
    let name = dest
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("binary");
    parent.join(format!(".{name}.staging.{}", std::process::id()))
}

/// Download `artifact.url` into a hidden same-FS staging file and verify its exact
/// SHA-256 digest (failing closed on mismatch or invalid hex digest).
pub fn download_and_verify_to_staging(
    artifact: &ReleaseArtifact,
    dest: &Path,
    bearer: Option<&str>,
) -> Result<(PathBuf, String), String> {
    let expected_sha = artifact.sha256.trim().to_ascii_lowercase();
    if expected_sha.len() != 64 || !expected_sha.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!(
            "refusing unverified artifact {}: sha256 must be 64 hex chars",
            artifact.name
        ));
    }

    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("creating {}: {e}", parent.display()))?;
    }

    let staged = staging_path_for(dest);
    let mut req = crate::zap_client::shared_http_agent()
        .get(&artifact.url)
        .timeout(Duration::from_secs(120));
    if let Some(tok) = bearer {
        // Only send bearer token to Hanzo-owned hosts, never to external CDNs.
        if is_hanzo_host(&artifact.url) {
            req = req.set("Authorization", &format!("Bearer {tok}"));
        }
    }
    let resp = req
        .call()
        .map_err(|e| format!("downloading {}: {e}", artifact.url))?;

    let mut reader = resp.into_reader().take(MAX_DOWNLOAD_BYTES + 1);
    let mut file = std::fs::File::create(&staged)
        .map_err(|e| format!("creating {}: {e}", staged.display()))?;
    let mut hasher = Sha256::new();
    let mut total: u64 = 0;
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| format!("reading {}: {e}", artifact.url))?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > MAX_DOWNLOAD_BYTES {
            let _ = std::fs::remove_file(&staged);
            return Err(format!(
                "artifact {} exceeded maximum size ({MAX_DOWNLOAD_BYTES} bytes)",
                artifact.name
            ));
        }
        io::Write::write_all(&mut file, &buf[..n])
            .map_err(|e| format!("writing {}: {e}", staged.display()))?;
        hasher.update(&buf[..n]);
    }
    drop(file);

    let got_sha: String = hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    if got_sha != expected_sha {
        let _ = std::fs::remove_file(&staged);
        return Err(format!(
            "sha256 mismatch for {}: expected {expected_sha}, got {got_sha}",
            artifact.name
        ));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("chmod {}: {e}", staged.display()))?;
    }

    Ok((staged, got_sha))
}

/// Sanity-check that a staged executable is non-empty, executable, and exits 0
/// with non-empty version output when invoked with `--version`.
pub fn sanity_check_executable(staged: &Path) -> Result<String, String> {
    let meta = std::fs::metadata(staged)
        .map_err(|e| format!("stat {}: {e}", staged.display()))?;
    if !meta.is_file() || meta.len() == 0 {
        return Err(format!("{} is missing or empty", staged.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o111 == 0 {
            std::fs::set_permissions(staged, std::fs::Permissions::from_mode(0o755))
                .map_err(|e| format!("chmod {}: {e}", staged.display()))?;
        }
    }
    let mut child = crate::proc::bg_std_cmd(staged)
        .arg("--version")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn {} --version: {e}", staged.display()))?;

    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if std::time::Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(25));
            }
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("{} --version timed out after 5s", staged.display()));
            }
            Err(e) => {
                let _ = child.kill();
                return Err(format!("waiting for {} --version: {e}", staged.display()));
            }
        }
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("reading {} --version output: {e}", staged.display()))?;
    if !out.status.success() {
        return Err(format!(
            "{} --version exited with {}",
            staged.display(),
            out.status
        ));
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let first = stdout
        .lines()
        .chain(stderr.lines())
        .map(str::trim)
        .find(|l| !l.is_empty());
    match first {
        Some(line) => Ok(line.to_string()),
        None => Err(format!("{} --version produced empty output", staged.display())),
    }
}

/// Atomically replace `dest` with `staged` without leaving `.new`/`.old` clutter
/// in `PATH`. When `keep_backup` is true, retains the previous binary in the
/// hidden `.hanzo-rollback/<name>.prev` directory (`0700` on Unix).
///
/// On Unix, the rollback snapshot is hard-linked (or copied on cross-device FS)
/// before a single atomic `rename(staged, dest)`, eliminating any `ENOENT` window
/// where `dest` is absent from disk.
pub fn atomic_swap_binary(
    staged: &Path,
    dest: &Path,
    keep_backup: bool,
) -> Result<Option<PathBuf>, String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(staged, std::fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("chmod {}: {e}", staged.display()))?;
    }

    let backup = rollback_path_for(dest);
    if let Some(rb_dir) = backup.parent() {
        if keep_backup || !cfg!(unix) {
            std::fs::create_dir_all(rb_dir)
                .map_err(|e| format!("creating {}: {e}", rb_dir.display()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(rb_dir, std::fs::Permissions::from_mode(0o700));
            }
        }
    }

    #[cfg(unix)]
    {
        let mut backed_up = false;
        if keep_backup && dest.exists() {
            let _ = std::fs::remove_file(&backup);
            if std::fs::hard_link(dest, &backup).is_ok()
                || std::fs::copy(dest, &backup).is_ok()
            {
                backed_up = true;
            }
        }
        if let Err(e) = std::fs::rename(staged, dest) {
            let _ = std::fs::remove_file(staged);
            return Err(format!("installing {}: {e}", dest.display()));
        }
        if keep_backup && backed_up {
            Ok(Some(backup))
        } else {
            let _ = std::fs::remove_file(&backup);
            Ok(None)
        }
    }

    #[cfg(not(unix))]
    {
        let _ = std::fs::remove_file(&backup);
        let mut backed_up = false;
        if dest.exists() {
            std::fs::rename(dest, &backup)
                .map_err(|e| format!("moving {} aside: {e}", dest.display()))?;
            backed_up = true;
        }
        if let Err(e) = std::fs::rename(staged, dest) {
            if backed_up && backup.exists() {
                let _ = std::fs::rename(&backup, dest);
            }
            let _ = std::fs::remove_file(staged);
            return Err(format!("installing {}: {e}", dest.display()));
        }
        if keep_backup && backed_up {
            Ok(Some(backup))
        } else {
            let _ = std::fs::remove_file(&backup);
            Ok(None)
        }
    }
}

/// Atomically restore `dest` from its hidden rollback snapshot
/// (`.hanzo-rollback/<name>.prev`) with zero `ENOENT` window.
pub fn restore_rollback_binary(dest: &Path) -> Result<PathBuf, String> {
    let backup = rollback_path_for(dest);
    let meta = std::fs::metadata(&backup)
        .map_err(|e| format!("rollback snapshot {} unavailable: {e}", backup.display()))?;
    if !meta.is_file() || meta.len() == 0 {
        return Err(format!(
            "rollback snapshot {} is missing or empty",
            backup.display()
        ));
    }
    let staged = staging_path_for(dest);
    let _ = std::fs::remove_file(&staged);
    #[cfg(unix)]
    {
        if std::fs::hard_link(&backup, &staged).is_err() {
            std::fs::copy(&backup, &staged)
                .map_err(|e| format!("copying rollback {}: {e}", backup.display()))?;
        }
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("chmod {}: {e}", staged.display()))?;
    }
    #[cfg(not(unix))]
    {
        std::fs::copy(&backup, &staged)
            .map_err(|e| format!("copying rollback {}: {e}", backup.display()))?;
    }
    if let Err(e) = std::fs::rename(&staged, dest) {
        let _ = std::fs::remove_file(&staged);
        return Err(format!(
            "restoring {} from {}: {e}",
            dest.display(),
            backup.display()
        ));
    }
    Ok(backup)
}

/// Download `artifact.url` to a hidden same-FS staging file, verify its SHA-256
/// strictly against `artifact.sha256`, and atomically swap it into `dest`
/// (retaining a rollback copy under `.hanzo-rollback/`).
pub fn download_verify_and_swap(
    artifact: &ReleaseArtifact,
    dest: &Path,
    bearer: Option<&str>,
) -> Result<String, String> {
    let (staged, got_sha) = download_and_verify_to_staging(artifact, dest, bearer)?;
    atomic_swap_binary(&staged, dest, true)?;
    Ok(got_sha)
}

fn is_hanzo_host(url: &str) -> bool {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .unwrap_or(url);
    let host = rest
        .split(['/', ':'])
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    host == "hanzo.ai"
        || host.ends_with(".hanzo.ai")
        || host == "hanzo.sh"
        || host == "127.0.0.1"
        || host == "localhost"
}

/// The engine as a `local_ai` provider from `models`, if the list comes within
/// `bound`. Past it the engine is reported `limited` with no models, so a wedged
/// engine or runtime never stops the beat.
async fn engine_provider(
    models: impl Future<Output = Vec<Value>>,
    live: bool,
    bound: Duration,
) -> Value {
    match tokio::time::timeout(bound, models).await {
        Ok(models) => crate::machine::local_ai(&models, live),
        Err(_) => crate::machine::local_ai(&[], false),
    }
}

fn build_compute_heartbeat_payload(
    cfg: &SyncConfig,
    card: &crate::mesh::NodeCard,
    hw: &HardwareInventory,
    mesh_peers: usize,
) -> Value {
    json!({
        "node_id": card.node_id,
        "hostname": hw.hostname,
        "network": cfg.network,
        "daemon_version": env!("CARGO_PKG_VERSION"),
        "target": pins::target(),
        "mesh_addr": card.mesh_addr,
        "mesh_peers": mesh_peers,
        "mining_enabled": cfg.compute_mining,
        "capabilities": {
            "inference": true,
            "tasks_worker": true,
            "s3_storage": true,
            "chain_validator": true,
        },
        "hardware": hw,
        "timestamp": now_unix(),
    })
}

const UNSUPPORTED_HEARTBEAT_BACKOFF_SECS: u64 = 3600;

/// What a revoked host says, and the one way back: a new key.
fn revoked_error() -> String {
    let key = crate::machine::key_path()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "the machine key".to_string());
    format!("the cloud revoked this computer's device key; it takes no work until {key} is replaced (`hanzo link` does that), then links again by itself")
}

fn is_unsupported_heartbeat_status(status: u16) -> bool {
    matches!(status, 404 | 405 | 501)
}

/// The wait before the next heartbeat: the base interval, or the 1 h backoff when
/// the link route answered `link_refused` as missing (404, 405, 501).
fn next_heartbeat_sleep_secs(base_interval_secs: u64, link_refused: Option<u16>) -> u64 {
    let base = base_interval_secs.max(10);
    if link_refused.is_some_and(is_unsupported_heartbeat_status) {
        base.max(UNSUPPORTED_HEARTBEAT_BACKOFF_SECS)
    } else {
        base
    }
}

fn post_heartbeat(
    endpoint: &str,
    payload: &Value,
    bearer: Option<&str>,
) -> Result<(u16, Value), String> {
    let body = serde_json::to_string(payload).map_err(|e| e.to_string())?;
    let mut req = crate::zap_client::shared_http_agent()
        .post(endpoint)
        .set("Content-Type", "application/json")
        .timeout(Duration::from_secs(8));
    if let Some(tok) = bearer {
        req = req.set("Authorization", &format!("Bearer {tok}"));
    }
    match req.send_string(&body) {
        Ok(resp) => {
            let status = resp.status();
            let raw = resp.into_string().unwrap_or_default();
            let val = serde_json::from_str::<Value>(&raw).unwrap_or_else(|_| json!({ "raw": raw }));
            Ok((status, val))
        }
        Err(ureq::Error::Status(code, resp)) => {
            let raw = resp.into_string().unwrap_or_default();
            let val = serde_json::from_str::<Value>(&raw).unwrap_or_else(|_| json!({ "raw": raw }));
            Ok((code, val))
        }
        Err(ureq::Error::Transport(e)) => Err(format!("heartbeat to {endpoint}: {e}")),
    }
}

/// Render only the HTTP status and fixed categories. Even a Cloud problem
/// document can quote an upstream denial, and transport errors can include
/// the endpoint. Neither the name from the device response nor any incoming
/// text belongs in this diagnostic. The classification never controls a retry.
#[cfg(unix)]
fn publication_failure(outcome: Result<(u16, Value), String>) -> String {
    let Ok((status, body)) = outcome else {
        return "transport_error".to_string();
    };
    let code = body.get("code").and_then(Value::as_str);
    let detail = body.get("detail").and_then(Value::as_str);
    // The Cloud error handler emits an RFC 9457 document. Do not attribute
    // a denial to one layer when a proxy supplied a different status.
    let category = match (status, body.get("status").and_then(Value::as_u64), code) {
        (403, Some(403), Some("key_not_tenant")) => "code=key_not_tenant",
        (403, Some(403), Some("key_foreign_user")) => "code=key_foreign_user",
        (403, Some(403), Some("key_org_not_open")) => "code=key_org_not_open",
        (403, Some(403), Some("forbidden")) => match detail {
            Some("publishing a service is for an admin of the org or its own machine client") => {
                "code=forbidden reason=steward_required"
            }
            Some("an org scope is required") => "code=forbidden reason=org_required",
            Some("this API key may only read network; edit its permissions to write") => {
                "code=forbidden reason=network_read_only"
            }
            Some("this API key may not reach network; edit its permissions to allow it") => {
                "code=forbidden reason=network_not_allowed"
            }
            Some(msg) if msg.starts_with("zt: upstream 403: ") => {
                "code=forbidden reason=zt_upstream"
            }
            _ => "code=forbidden reason=unknown",
        },
        _ => "code=unknown",
    };
    format!("HTTP {status} {category}")
}

/// Schedule a graceful self-reload after `hanzod` replaces its own binary.
/// Under systemd (`INVOCATION_ID` present) on Unix, sends `SIGTERM` to self so
/// `hanzod`'s signal handler flushes Quasar WAL and drains sockets cleanly before
/// exiting 0 for systemd (`Restart=always`) to exec the newly swapped binary
/// (with a 15s failsafe exit). Outside systemd, spawns the updated executable in
/// a detached helper after a short delay so the current reply can flush.
pub(crate) fn schedule_self_reload() -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let args: Vec<String> = std::env::args().skip(1).collect();
    let under_systemd = std::env::var_os("INVOCATION_ID").is_some();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(750));
        #[cfg(unix)]
        if under_systemd {
            // SAFETY: delivering SIGTERM to our own PID triggers main()'s graceful shutdown loop.
            unsafe {
                libc::kill(libc::getpid(), libc::SIGTERM);
            }
            std::thread::sleep(Duration::from_secs(15));
            std::process::exit(0);
        }
        if !under_systemd {
            let _ = crate::proc::bg_std_cmd(&exe).args(&args).spawn();
        }
        std::process::exit(0);
    });
    true
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::proc::read_request;
    use std::io::Write;
    use std::net::TcpListener;

    /// A cloud answering one request per entry of `replies` (status, JSON body), in
    /// order; status 0 hangs up unanswered. Joining it gives the request lines it was
    /// sent; a request that does
    /// not come within 5 s ends it, so the caller's count assertion fails rather
    /// than the test hanging.
    fn cloud(replies: Vec<(u16, &'static str)>) -> (String, std::thread::JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let api = format!("http://{}", listener.local_addr().unwrap());
        let handle = std::thread::spawn(move || {
            let mut sent = Vec::new();
            for (code, body) in replies {
                let deadline = std::time::Instant::now() + Duration::from_secs(5);
                let mut stream = loop {
                    match listener.accept() {
                        Ok((stream, _)) => break stream,
                        Err(_) if std::time::Instant::now() < deadline => {
                            std::thread::sleep(Duration::from_millis(10))
                        }
                        Err(_) => return sent,
                    }
                };
                stream.set_nonblocking(false).unwrap();
                let raw = read_request(&mut stream);
                sent.push(raw.lines().next().unwrap_or_default().to_string());
                if code == 0 {
                    continue; // hang up without an answer
                }
                let resp = format!(
                    "HTTP/1.1 {code} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
            }
            sent
        });
        (api, handle)
    }

    fn sha256_bytes(bytes: &[u8]) -> String {
        let mut h = Sha256::new();
        h.update(bytes);
        h.finalize().iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn artifact_needs_update_prefers_sha256_and_falls_back_to_version() {
        let art = ReleaseArtifact {
            name: "hanzod".into(),
            version: "0.6.2".into(),
            revision: "abc".into(),
            url: "https://hanzo.sh/hanzod".into(),
            sha256: "a".repeat(64),
            format: "raw".into(),
        };
        assert!(artifact_needs_update("0.6.2", Some(&"b".repeat(64)), &art));
        assert!(!artifact_needs_update("0.6.1", Some(&"a".repeat(64)), &art));
        assert!(artifact_needs_update("0.6.1", None, &art));

        let no_sha = ReleaseArtifact {
            sha256: String::new(),
            ..art
        };
        assert!(!artifact_needs_update("v0.6.2", None, &no_sha));
        assert!(artifact_needs_update("0.6.1", None, &no_sha));
    }

    #[test]
    fn download_verify_and_swap_verifies_sha256_and_replaces_atomically() {
        let payload = b"new-verified-binary-payload-v0.6.2".to_vec();
        let good_sha = sha256_bytes(&payload);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let payload_srv = payload.clone();
        let handle = std::thread::spawn(move || {
            for _ in 0..2 {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut req_buf = [0u8; 512];
                let _ = stream.read(&mut req_buf);
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    payload_srv.len()
                );
                let _ = stream.write_all(header.as_bytes());
                let _ = stream.write_all(&payload_srv);
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("hanzod");
        std::fs::write(&dest, b"old-binary-v0.6.1").unwrap();

        // Tampered sha256 must be refused and leave the existing binary untouched.
        let bad_art = ReleaseArtifact {
            name: "hanzod".into(),
            version: "0.6.2".into(),
            revision: String::new(),
            url: format!("http://{addr}/hanzod"),
            sha256: "0".repeat(64),
            format: "raw".into(),
        };
        let err = download_verify_and_swap(&bad_art, &dest, None).unwrap_err();
        assert!(err.contains("sha256 mismatch"), "{err}");
        assert_eq!(std::fs::read(&dest).unwrap(), b"old-binary-v0.6.1");

        // Matching sha256 swaps atomically.
        let good_art = ReleaseArtifact {
            sha256: good_sha.clone(),
            ..bad_art
        };
        let installed = download_verify_and_swap(&good_art, &dest, None).unwrap();
        assert_eq!(installed, good_sha);
        assert_eq!(std::fs::read(&dest).unwrap(), payload);
        // Zero visible .old/.new/.staging siblings left in PATH directory.
        let visible: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|n| !n.starts_with('.'))
            .collect();
        assert_eq!(visible, vec!["hanzod".to_string()]);
        assert_eq!(std::fs::read(rollback_path_for(&dest)).unwrap(), b"old-binary-v0.6.1");

        let _ = handle.join();
    }

    #[test]
    fn compute_heartbeat_posts_hardware_and_network_capacity() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let raw = read_request(&mut stream);
            let resp_body = "{\"accepted\":true,\"ok\":1}";
            let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", resp_body.len(), resp_body);
            let _ = stream.write_all(resp.as_bytes());
            raw
        });

        let cfg = SyncConfig {
            cloud_api: format!("http://{addr}"),
            network: "mainnet".into(),
            compute_mining: true,
            ..Default::default()
        };
        let ledger = Arc::new(Ledger::open(
            tempfile::tempdir().unwrap().path().to_path_buf(),
        ));
        let fabric = MeshFabric::new(crate::mesh::MeshConfig::from_env_and_disk(), ledger);
        let card = fabric.self_card();
        let hw = detect_hardware();
        let payload = build_compute_heartbeat_payload(&cfg, &card, &hw, 2);

        let (code, body) = post_heartbeat(
            &format!("http://{addr}/v1/compute/nodes/heartbeat"),
            &payload,
            Some("test-token"),
        )
        .unwrap();
        assert_eq!(code, 200);
        assert_eq!(body.get("accepted").and_then(Value::as_bool), Some(true));

        let received = handle.join().unwrap();
        assert!(received.contains("POST /v1/compute/nodes/heartbeat"));
        assert!(received.contains("Authorization: Bearer test-token"));
        assert!(received.contains("\"network\":\"mainnet\""));
        assert!(received.contains("\"mining_enabled\":true"));
    }

    /// A core keeping its link in `dir/hanzod.json` and signing with the key at `key`.
    fn core_at(dir: &Path, key: &Path) -> Arc<SyncCore> {
        let ledger = Arc::new(Ledger::open(dir.join("ledger")));
        let pins = Arc::new(crate::pins::Pins::load(&dir.join("pins.json")));
        let fabric = MeshFabric::new(crate::mesh::MeshConfig::from_env_and_disk(), ledger.clone());
        SyncCore::at(
            fabric,
            ledger,
            Arc::new(Engine::new(pins)),
            dir.join("hanzod.json"),
            Some(key.to_path_buf()),
        )
    }

    pub(crate) fn test_core() -> (Arc<SyncCore>, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        (core_at(dir.path(), &dir.path().join("source-key.ed25519")), dir)
    }

    /// The link as the heartbeat state, `hanzod.json` and the mesh card hold it.
    fn held(core: &SyncCore) -> (Option<Linked>, Option<Linked>, String) {
        (
            core.state.lock().unwrap().compute.linked(),
            crate::machine::saved(&core.settings),
            core.mesh.self_card().device_id,
        )
    }

    #[test]
    fn the_link_is_kept_with_its_key_and_forgotten_when_the_cloud_says_gone() {
        let (core, dir) = test_core();
        let key = dir.path().join("source-key.ed25519");
        let tok = || Some("tok".to_string());
        let beat = |core: &SyncCore, replies: Vec<(u16, &'static str)>| {
            let (api, sent) = cloud(replies);
            core.config.lock().unwrap().cloud_api = api;
            let out = core.beat_with(tok(), &[]);
            (out, sent.join().unwrap())
        };
        let linked = |id: &str| {
            let l = Linked {
                id: id.into(),
                key: crate::machine::fingerprint_at(&key).unwrap(),
            };
            (Some(l.clone()), Some(l), id.to_string())
        };
        let none = (None, None, String::new());
        let waits = |core: &SyncCore| next_heartbeat_sleep_secs(30, core.link_refused());

        // Linked and beaten: the id is held in state, on disk and on the card.
        let (out, sent) = beat(&core, vec![(201, r#"{"id":"dev_a"}"#), (200, "{}")]);
        assert!(out.unwrap()["registered"].as_bool().unwrap());
        assert_eq!(sent.len(), 2, "{sent:?}");
        assert!(sent[0].starts_with("POST /v1/devices "), "{sent:?}");
        assert!(sent[1].starts_with("POST /v1/devices/dev_a/heartbeat "), "{sent:?}");
        assert_eq!(held(&core), linked("dev_a"));

        // The held id is beaten without linking.
        let (out, sent) = beat(&core, vec![(200, "{}")]);
        assert_eq!(out.unwrap()["status"], 200);
        assert_eq!(sent.len(), 1, "{sent:?}");
        assert!(sent[0].starts_with("POST /v1/devices/dev_a/heartbeat "), "{sent:?}");

        // A restart names it from the start while the key is the one that linked it,
        // and never under another key.
        let other = dir.path().join("other.ed25519");
        crate::machine::load_or_create_keypair(&other).unwrap();
        let rekeyed = core_at(dir.path(), &other);
        assert_eq!(rekeyed.mesh.self_card().device_id, "");
        assert_eq!(rekeyed.state.lock().unwrap().compute.linked(), None);
        let core = core_at(dir.path(), &key);
        assert_eq!(held(&core), linked("dev_a"));

        // The restarted host beats its kept id first. That row is gone (deleted while
        // it was down, or another owner signed in): the same heartbeat links and beats
        // under the new id, and the next one comes at the usual interval.
        let (out, sent) = beat(
            &core,
            vec![(404, "{}"), (201, r#"{"id":"dev_c"}"#), (200, "{}")],
        );
        assert!(out.unwrap()["registered"].as_bool().unwrap());
        assert_eq!(sent.len(), 3, "{sent:?}");
        assert!(sent[0].starts_with("POST /v1/devices/dev_a/heartbeat "), "{sent:?}");
        assert!(sent[1].starts_with("POST /v1/devices "), "{sent:?}");
        assert!(sent[2].starts_with("POST /v1/devices/dev_c/heartbeat "), "{sent:?}");
        assert_eq!(held(&core), linked("dev_c"));
        assert_eq!(waits(&core), 30);

        // A gone row whose link gets no answer is forgotten all the same, and is not
        // a reason to back off.
        let (out, sent) = beat(&core, vec![(404, "{}"), (0, "")]);
        assert!(out.is_err());
        assert_eq!(sent.len(), 2, "{sent:?}");
        assert_eq!(held(&core), none);
        assert_eq!(waits(&core), 30);

        // Only a link route the cloud does not have backs off for the hour.
        let (out, sent) = beat(&core, vec![(404, "{}")]);
        assert!(out.unwrap_err().contains("HTTP 404"));
        assert_eq!(sent.len(), 1, "{sent:?}");
        assert!(sent[0].starts_with("POST /v1/devices "), "{sent:?}");
        assert_eq!(held(&core), none);
        assert_eq!(waits(&core), UNSUPPORTED_HEARTBEAT_BACKOFF_SECS);

        // A replaced key links again before it beats, and its record is kept.
        let (_, sent) = beat(&core, vec![(201, r#"{"id":"dev_a"}"#), (200, "{}")]);
        assert_eq!(sent.len(), 2, "{sent:?}");
        assert_eq!(held(&core), linked("dev_a"));
        assert_eq!(waits(&core), 30);
        std::fs::remove_file(&key).unwrap();
        let (_, sent) = beat(&core, vec![(201, r#"{"id":"dev_b"}"#), (200, "{}")]);
        assert_eq!(sent.len(), 2, "{sent:?}");
        assert!(sent[0].starts_with("POST /v1/devices "), "{sent:?}");
        assert!(sent[1].starts_with("POST /v1/devices/dev_b/heartbeat "), "{sent:?}");
        assert_eq!(held(&core), linked("dev_b"));

        // A link answering 410 forgets the link everywhere and stops the host.
        std::fs::remove_file(&key).unwrap();
        let (out, sent) = beat(&core, vec![(410, "{}")]);
        assert!(out.unwrap_err().contains("HTTP 410"));
        assert_eq!(sent.len(), 1, "{sent:?}");
        assert_eq!(held(&core), none);
        assert!(core.revoked());
    }

    #[tokio::test]
    async fn a_wedged_engine_is_reported_limited_with_no_models() {
        let p = engine_provider(
            std::future::pending::<Vec<Value>>(),
            true,
            Duration::from_millis(20),
        )
        .await;
        assert_eq!(p["state"], "limited");
        assert!(p.get("models").is_none(), "{p}");
        // Within the bound the list is reported as it is.
        let served = vec![json!({"id": "zen5", "loaded": true})];
        let p = engine_provider(async { served }, false, Duration::from_secs(1)).await;
        assert_eq!(p["state"], "ready");
        assert_eq!(p["models"], json!(["zen5"]));
    }

    #[tokio::test]
    async fn a_revoked_host_neither_links_nor_beats() {
        let (core, _dir) = test_core();
        core.state.lock().unwrap().compute.revoked = true;
        let err = core.heartbeat().await.unwrap_err();
        assert!(err.contains("revoked"), "{err}");
        // Nothing was attempted: no beat time, no status, no id.
        let st = core.state.lock().unwrap();
        assert!(st.compute.last_heartbeat_unix.is_none());
        assert!(st.compute.last_status_code.is_none());
        assert!(st.compute.machine_id.is_none());
    }

    #[tokio::test]
    async fn a_revoked_host_links_again_once_its_key_is_replaced() {
        let (core, dir) = test_core();
        let key = dir.path().join("source-key.ed25519");
        let beat = |replies: Vec<(u16, &'static str)>| {
            let (api, sent) = cloud(replies);
            core.config.lock().unwrap().cloud_api = api;
            let out = core.beat_with(Some("tok".into()), &[]);
            (out, sent.join().unwrap())
        };
        let (out, _) = beat(vec![(410, r#"{"error":"this key was revoked: link with a new key"}"#)]);
        assert!(out.is_err());
        assert!(core.revoked() && !core.rekeyed());
        let why = why_unlinked(Some(link_summary(&core.state.lock().unwrap().compute)));
        assert!(why.unwrap().contains("revoked"));

        std::fs::remove_file(&key).unwrap();
        assert!(!core.rekeyed(), "no key is not a new key");
        crate::machine::load_or_create_keypair(&key).unwrap();
        tokio::time::timeout(Duration::from_secs(5), core.new_key())
            .await
            .unwrap()
            .unwrap();
        assert!(core.rekeyed() && !core.revoked());

        let (out, sent) = beat(vec![(201, r#"{"id":"dev_b"}"#), (200, "{}"), (201, "{}")]);
        out.unwrap();
        assert!(sent[1].starts_with("POST /v1/devices/dev_b/heartbeat "), "{sent:?}");
        // The id the task worker claims under.
        let claims = crate::machine::advertised(&core.settings, &key).unwrap();
        assert_eq!(claims.id, "dev_b");
        assert_eq!(why_unlinked(Some(link_summary(&core.state.lock().unwrap().compute))), None);
    }

    #[cfg(unix)]
    #[test]
    fn linking_publishes_the_computer_once() {
        let (core, _dir) = test_core();
        let tok = || Some("tok".to_string());
        let beat = |replies: Vec<(u16, &'static str)>| {
            let (api, sent) = cloud(replies);
            core.config.lock().unwrap().cloud_api = api;
            core.beat_with(tok(), &[]).unwrap();
            sent.join().unwrap()
        };
        let sent = beat(vec![(201, r#"{"id":"dev_a"}"#), (200, "{}"), (201, "{}")]);
        assert_eq!(sent.len(), 3, "{sent:?}");
        assert!(sent[2].starts_with("POST /v1/network/services "), "{sent:?}");
        assert_eq!(core.published.lock().unwrap().as_deref(), Some("dev_a"));
        let sent = beat(vec![(200, "{}")]);
        assert_eq!(sent.len(), 1, "{sent:?}");
    }

    #[cfg(unix)]
    #[test]
    fn only_an_accepted_beat_can_request_publication() {
        let (core, _dir) = test_core();
        let (api, sent) = cloud(vec![
            (201, r#"{"id":"dev_a"}"#),
            (403, "{}"), // refused beat
            (503, "{}"), // unavailable registry
            (200, "{}"),
            (403, "{}"), // declined publication after an accepted beat
            (200, "{}"),
            (201, "{}"), // publication succeeds
        ]);
        core.config.lock().unwrap().cloud_api = api;
        for (status, published) in [(403, None), (503, None), (200, None), (200, Some("dev_a"))] {
            let out = core.beat_with(Some("tok".into()), &[]).unwrap();
            assert_eq!(out["status"], status);
            assert_eq!(out["registered"], status == 200);
            assert_eq!(out["machine_id"], "dev_a");
            assert_eq!(core.published.lock().unwrap().as_deref(), published);
        }
        let sent = sent.join().unwrap();
        let beat = "POST /v1/devices/dev_a/heartbeat ";
        let publish = "POST /v1/network/services ";
        let expected = ["POST /v1/devices ", beat, beat, beat, publish, beat, publish];
        assert_eq!(sent.len(), expected.len(), "{sent:?}");
        for (line, prefix) in sent.iter().zip(expected) {
            assert!(line.starts_with(prefix), "{sent:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn publication_diagnostics_never_echo_the_response() {
        let report = |code: &str, detail: &str| {
            publication_failure(Ok((
                403,
                json!({
                    "status": 403, "code": code, "detail": detail, "extra": "private"
                }),
            )))
        };
        for (detail, reason) in [
            (
                "publishing a service is for an admin of the org or its own machine client",
                "steward_required",
            ),
            ("an org scope is required", "org_required"),
            (
                "this API key may only read network; edit its permissions to write",
                "network_read_only",
            ),
            (
                "this API key may not reach network; edit its permissions to allow it",
                "network_not_allowed",
            ),
            ("zt: upstream 403: private\nextra line", "zt_upstream"),
            ("prefix zt: upstream 403: private", "unknown"),
            ("an org scope is required\nprivate", "unknown"),
        ] {
            assert_eq!(
                report("forbidden", detail),
                format!("HTTP 403 code=forbidden reason={reason}")
            );
        }
        for code in ["key_not_tenant", "key_foreign_user", "key_org_not_open"] {
            assert_eq!(report(code, "private"), format!("HTTP 403 code={code}"));
        }
        assert_eq!(
            report("forbidden\nprivate", "private"),
            "HTTP 403 code=unknown"
        );
        let body = json!({"status":403,"code":"key_not_tenant","detail":"private"});
        assert_eq!(
            publication_failure(Ok((502, body))),
            "HTTP 502 code=unknown"
        );
        assert_eq!(
            publication_failure(Ok((403, json!({"raw":"private"})))),
            "HTTP 403 code=unknown"
        );
        assert_eq!(
            publication_failure(Err("private".into())),
            "transport_error"
        );
    }

    #[test]
    fn a_configured_token_command_is_the_only_bearer() {
        let person = || Some("person-token".to_string());
        assert_eq!(
            bearer(Some("cmd"), |_| Some("app-token".into()), person),
            Some("app-token".into())
        );
        // The command yielding nothing is no bearer, never another credential.
        assert_eq!(
            bearer(
                Some("cmd"),
                |_| None,
                || panic!("fell back past the command")
            ),
            None
        );
        assert_eq!(
            bearer(None, |_| panic!("ran a command none configured"), person),
            Some("person-token".into())
        );
    }

    #[cfg(unix)]
    #[test]
    fn command_token_is_what_the_command_prints_or_none() {
        assert_eq!(me::command_token("exit 1"), None);
        assert_eq!(me::command_token("true"), None);
        assert_eq!(me::command_token("printf ' tok \\n'"), Some("tok".into()));
        assert_eq!(me::command_token("exit 1"), None);
    }

    #[test]
    fn link_summary_carries_why_and_no_secret() {
        let mut st = ComputeHeartbeatState::default();
        st.registered = false;
        st.last_status_code = Some(409);
        // A JWT-shaped value assembled at run time, so no token sits in the source.
        let fake = ["eyJ", "hbGciOiJIUzI1NiJ9", ".", "eyJ", "zdWIiOiJ4In0", ".", "sig-not-real-0000"].concat();
        st.last_error = Some(format!("HTTP 409 Bearer {fake}"));
        let v = link_summary(&st);
        assert_eq!(v["registered"], false);
        assert_eq!(v["status"], 409);
        let err = v["error"].as_str().unwrap();
        assert!(err.starts_with("HTTP 409"));
        assert!(!err.contains("eyJhbGci"), "token leaked: {err}");
    }

    #[test]
    fn no_bearer_sends_nothing_and_keeps_the_id() {
        let (core, _dir) = test_core();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        core.config.lock().unwrap().cloud_api =
            format!("http://{}", listener.local_addr().unwrap());
        let key = crate::machine::fingerprint(
            &crate::machine::load_or_create_keypair(core.key.as_deref().unwrap()).unwrap(),
        );
        {
            let mut st = core.state.lock().unwrap();
            st.compute.machine_id = Some("dev_x".into());
            st.compute.machine_key = Some(key.clone());
        }
        let err = core.beat_with(None, &[]).unwrap_err();
        assert!(err.contains("beat skipped"), "{err}");
        assert!(
            listener.accept().is_err(),
            "a request was sent without a bearer"
        );
        let st = core.state.lock().unwrap();
        assert!(st.compute.last_status_code.is_none());
        assert!(!st.compute.registered && !st.compute.revoked);
        assert_eq!(st.compute.machine_id.as_deref(), Some("dev_x"));
        assert_eq!(st.compute.machine_key.as_deref(), Some(key.as_str()));
        drop(st);
        // A link held under a key that is no longer on disk is forgotten, answer or not.
        std::fs::remove_file(core.key.as_deref().unwrap()).unwrap();
        core.beat_with(None, &[]).unwrap_err();
        assert_eq!(core.state.lock().unwrap().compute.linked(), None);
        assert_eq!(core.mesh.self_card().device_id, "");
    }

    #[test]
    fn compute_heartbeat_backs_off_to_1h_on_404_405_501() {
        assert_eq!(
            next_heartbeat_sleep_secs(30, Some(404)),
            UNSUPPORTED_HEARTBEAT_BACKOFF_SECS
        );
        assert_eq!(
            next_heartbeat_sleep_secs(30, Some(405)),
            UNSUPPORTED_HEARTBEAT_BACKOFF_SECS
        );
        assert_eq!(
            next_heartbeat_sleep_secs(30, Some(501)),
            UNSUPPORTED_HEARTBEAT_BACKOFF_SECS
        );
        assert_eq!(next_heartbeat_sleep_secs(30, Some(200)), 30);
        assert_eq!(next_heartbeat_sleep_secs(30, Some(503)), 30);
        assert_eq!(next_heartbeat_sleep_secs(30, None), 30);
    }

    #[cfg(unix)]
    #[test]
    fn sanity_check_and_atomic_swap_preserve_old_backup() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("hanzod");
        std::fs::write(&dest, b"#!/bin/sh\necho old\n").unwrap();

        let bad = dir.path().join("bad.staging");
        std::fs::write(&bad, b"#!/bin/sh\nexit 2\n").unwrap();
        assert!(sanity_check_executable(&bad).is_err());
        let _ = std::fs::remove_file(&bad);

        let good = dir.path().join("hanzod.staging");
        std::fs::write(&good, b"#!/bin/sh\necho 'hanzod 0.6.21'\n").unwrap();
        let ver = sanity_check_executable(&good).unwrap();
        assert_eq!(ver, "hanzod 0.6.21");

        let backup = atomic_swap_binary(&good, &dest, true).unwrap().unwrap();
        assert_eq!(backup, rollback_path_for(&dest));
        assert_eq!(std::fs::read(&backup).unwrap(), b"#!/bin/sh\necho old\n");
        assert_eq!(std::fs::read(&dest).unwrap(), b"#!/bin/sh\necho 'hanzod 0.6.21'\n");
        // Zero visible .old/.new/.staging siblings left in PATH directory.
        assert!(!dest.with_extension("old").exists());
        assert!(!dest.with_extension("new").exists());
        assert!(!dest.with_extension("staging").exists());
        let visible: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|n| !n.starts_with('.'))
            .collect();
        assert_eq!(visible, vec!["hanzod".to_string()]);

        // Atomic rollback restores the previous binary cleanly with zero visible clutter.
        let restored = restore_rollback_binary(&dest).unwrap();
        assert_eq!(restored, backup);
        assert_eq!(std::fs::read(&dest).unwrap(), b"#!/bin/sh\necho old\n");
    }

    #[test]
    fn apply_now_gates_hanzod_reload_when_ha_backend_is_attached() {
        let (core, dir) = test_core();
        let ledger = Arc::new(Ledger::open(dir.path().join("ha-ledger")));
        let mut env = std::collections::HashMap::new();
        env.insert("HANZO_HA_NODE_ID".into(), "evo".into());
        env.insert(
            "HANZO_HA_PEERS".into(),
            "dgx@10.0.0.1:2380,evo@10.0.0.2:2380,van@10.0.0.3:2380".into(),
        );
        let ha_cfg = crate::ha::HaConfig::from_sources(&Value::Null, &env);
        let ha = crate::ha::Ha::with_config(ledger, ha_cfg);
        core.attach_ha(ha);
        assert!(core.ha_blocks_direct_hanzod_reload());

        let manifest_body = serde_json::to_string(&ReleaseManifest {
            channel: "stable".into(),
            generated_at: 1,
            revision: "rev-ha".into(),
            artifacts: vec![ReleaseArtifact {
                name: "hanzod".into(),
                version: "9.9.9".into(),
                revision: "rev-ha".into(),
                url: "http://127.0.0.1:1/never-fetched".into(),
                sha256: "e".repeat(64),
                format: "raw".into(),
            }],
        })
        .unwrap();
        let ln = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = ln.local_addr().unwrap();
        let srv = std::thread::spawn(move || {
            let (mut s, _) = ln.accept().unwrap();
            let _ = read_request(&mut s);
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                manifest_body.len(),
                manifest_body
            );
            let _ = s.write_all(resp.as_bytes());
        });
        core.config.lock().unwrap().manifest_url = Some(format!("http://{addr}/manifest"));
        let res = core.apply_now("hanzod/auto-sync", true).unwrap();
        assert_eq!(res["ha_upgrade_gated"], true);
        assert_eq!(res["reload_scheduled"], false);
        assert_eq!(res["applied"].as_array().unwrap().len(), 0);
        assert_eq!(res["deferred"].as_array().unwrap().len(), 1);
        let _ = srv.join();
    }
}

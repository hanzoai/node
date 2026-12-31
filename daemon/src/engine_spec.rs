// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Declarative bare-metal multi-model / multi-backend engine specification (`NodeEngineSpec`)
//! and supervised process pool (`ManagedEnginePool`).
//!
//! Bare-metal GPU/unified-memory hosts cannot run Metal, CUDA, or ROCm inference inside microVMs.
//! Instead, `hanzo-inc/universe/fleet/nodes/<node>.yaml` declares each node's `NodeEngineSpec`
//! (`engines[]`), `hanzo-cd` / `admin.hanzo.ai` pushes the signed spec via Pure-PQ `MLDSA65`
//! authenticated `PUT /v1/ha/config/engines/<node>` (or syncs `hanzod.json`), and `hanzod`
//! reconciles the pinned bare-metal processes on loopback, advertises each `*.zt` service via
//! `hanzozt`, and reports live health/VRAM/loaded-model telemetry through `GET /v1/engine/status`.

use crate::engine::LogBuffer;
use crate::paths;
use crate::pins;
use crate::proc::{self, held, Held, Name, Tail};
use crate::zap::Request;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;

pub const ENGINE_SPEC_API_V1ALPHA1: &str = "hanzo.ai/v1alpha1";
pub const ENGINE_SPEC_API_V1: &str = "hanzo.ai/v1";
pub const ENGINE_SPEC_KIND: &str = "NodeEngineSpec";

fn default_api_version() -> String {
    ENGINE_SPEC_API_V1ALPHA1.into()
}

fn default_kind() -> String {
    ENGINE_SPEC_KIND.into()
}

fn default_true() -> bool {
    true
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Hardware accelerator backend for a bare-metal managed engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EngineBackend {
    Metal,
    Cuda,
    Rocm,
    Cpu,
}

impl EngineBackend {
    pub const fn as_str(self) -> &'static str {
        match self {
            EngineBackend::Metal => "metal",
            EngineBackend::Cuda => "cuda",
            EngineBackend::Rocm => "rocm",
            EngineBackend::Cpu => "cpu",
        }
    }

    pub const fn requires_gpu(self) -> bool {
        !matches!(self, EngineBackend::Cpu)
    }
}

/// Pinned executable binary verified by SHA-256 before spawning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinnedBinary {
    /// Logical binary name resolved via `PATH`/`~/.local/bin` (e.g. `hanzo-engine`, `vllm`, `halogen`).
    pub name: String,
    /// Optional explicit executable path on the node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Required SHA-256 digest (`<64-hex>` or `sha256:<64-hex>`). Floating binaries are refused.
    pub sha256: String,
    /// Optional semver or release tag for audit readability.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

/// Pinned model artifact served by a managed engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinnedModel {
    /// Served model ID exposed over OpenAI/Anthropic/embed APIs (e.g. `zen7`, `kai-1`).
    pub id: String,
    /// Immutable artifact source URI (`hf://owner/repo` or `oci://registry/repo`).
    pub source: String,
    /// Pinned commit SHA / immutable release revision (never `main`, `master`, `latest`, or `HEAD`).
    pub revision: String,
    /// Required SHA-256 digest of the model manifest or weights bundle (`<64-hex>` or `sha256:<64-hex>`).
    pub sha256: String,
    /// Optional local filesystem override if pre-staged offline on the host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_path: Option<String>,
}

/// Quantized / sparse attention (QSA) runtime tuning.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QsaConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kv_bits: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_size: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sparse_ratio: Option<f32>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: BTreeMap<String, Value>,
}

/// Hardware capability declaration for a bare-metal inference node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeHardwareSpec {
    pub class: String,
    pub arch: String,
    pub memory_gb: u32,
    #[serde(default)]
    pub backends: Vec<EngineBackend>,
}

/// One declaratively supervised bare-metal engine instance on a node.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ManagedEngineSpec {
    pub id: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub binary: PinnedBinary,
    pub backend: EngineBackend,
    pub models: Vec<PinnedModel>,
    pub memory_budget_gb: u32,
    pub context_len: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qsa: Option<QsaConfig>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    /// Optional loopback bind port (always `127.0.0.1`). When unset, `hanzod` picks a free port.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// Zero-trust overlay service name advertised via `hanzozt` (e.g. `zen7.zt`, `kai.zt`, `embed.zt`).
    pub zt_service: String,
    /// Optional idle unload timeout in seconds (`Some(0)` = resident, never reaped).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_timeout_secs: Option<u64>,
}

/// Complete declarative engine specification for one bare-metal `hanzod` node.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NodeEngineSpec {
    #[serde(default = "default_api_version", alias = "apiVersion")]
    pub api_version: String,
    #[serde(default = "default_kind")]
    pub kind: String,
    pub node: String,
    #[serde(default)]
    pub generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hardware: Option<NodeHardwareSpec>,
    #[serde(default)]
    pub engines: Vec<ManagedEngineSpec>,
}

/// Normalize a SHA-256 string (`sha256:<64-hex>` or `<64-hex>`) to lowercase 64-hex.
pub fn normalize_sha256(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let hex = trimmed.strip_prefix("sha256:").unwrap_or(trimmed);
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "invalid sha256 digest {:?}: expected 64 hex chars (optional sha256: prefix)",
            raw
        ));
    }
    Ok(hex.to_ascii_lowercase())
}

fn is_valid_id(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 63 {
        return false;
    }
    if !b[0].is_ascii_lowercase() && !b[0].is_ascii_digit() {
        return false;
    }
    b.iter()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(*c, b'-' | b'_' | b'.'))
}

pub fn validate_node_name(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed == "*" {
        return Ok("*".into());
    }
    if !is_valid_id(trimmed) || trimmed.contains("..") {
        return Err(format!(
            "invalid node name {:?}: must be lowercase [a-z0-9][a-z0-9._-]{{0,62}} or '*'",
            raw
        ));
    }
    Ok(trimmed.to_string())
}

fn is_valid_zt_service(s: &str) -> bool {
    let Some(stem) = s.strip_suffix(".zt") else {
        return false;
    };
    if stem.is_empty() || stem.len() > 63 {
        return false;
    }
    stem.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            && !label.starts_with('-')
            && !label.ends_with('-')
    })
}

fn is_forbidden_secret_env_key(k: &str) -> bool {
    let u = k.to_ascii_uppercase();
    u.ends_with("_TOKEN")
        || u.ends_with("_SECRET")
        || u.ends_with("_PASSWORD")
        || u.ends_with("_API_KEY")
        || u.ends_with("_PRIVATE_KEY")
}

/// Detect RFC-1918 private IPv4 literals so node specs never embed raw LAN addresses.
fn contains_private_lan_ip(text: &str) -> bool {
    for token in text.split(|c: char| !c.is_ascii_digit() && c != '.') {
        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() != 4 {
            continue;
        }
        let Ok(a) = parts[0].parse::<u8>() else {
            continue;
        };
        let Ok(b) = parts[1].parse::<u8>() else {
            continue;
        };
        if parts[2].parse::<u8>().is_err() || parts[3].parse::<u8>().is_err() {
            continue;
        }
        if a == 10 || (a == 192 && b == 168) || (a == 172 && (16..=31).contains(&b)) {
            return true;
        }
    }
    false
}

impl ManagedEngineSpec {
    pub fn validate(&self) -> Result<(), String> {
        if !is_valid_id(&self.id) {
            return Err(format!("invalid engine id {:?}", self.id));
        }
        if self.binary.name.trim().is_empty() {
            return Err(format!("engine {:?}: binary.name must be non-empty", self.id));
        }
        normalize_sha256(&self.binary.sha256)
            .map_err(|e| format!("engine {:?} binary: {e}", self.id))?;
        if self.models.is_empty() {
            return Err(format!(
                "engine {:?}: models[] must declare at least one pinned model",
                self.id
            ));
        }
        let mut model_ids = BTreeSet::new();
        for m in &self.models {
            if m.id.trim().is_empty() {
                return Err(format!("engine {:?}: model id must be non-empty", self.id));
            }
            if !model_ids.insert(m.id.to_ascii_lowercase()) {
                return Err(format!(
                    "engine {:?}: duplicate model id {:?}",
                    self.id, m.id
                ));
            }
            if !(m.source.starts_with("hf://") || m.source.starts_with("oci://")) {
                return Err(format!(
                    "engine {:?} model {:?}: source must start with hf:// or oci://",
                    self.id, m.id
                ));
            }
            let rev = m.revision.trim();
            if rev.is_empty()
                || matches!(
                    rev.to_ascii_lowercase().as_str(),
                    "main" | "master" | "latest" | "head"
                )
            {
                return Err(format!(
                    "engine {:?} model {:?}: revision {:?} must be pinned (not floating)",
                    self.id, m.id, m.revision
                ));
            }
            normalize_sha256(&m.sha256)
                .map_err(|e| format!("engine {:?} model {:?}: {e}", self.id, m.id))?;
        }
        if self.memory_budget_gb == 0 {
            return Err(format!(
                "engine {:?}: memory_budget_gb must be > 0",
                self.id
            ));
        }
        if self.context_len == 0 {
            return Err(format!("engine {:?}: context_len must be > 0", self.id));
        }
        if let Some(ref qsa) = self.qsa {
            if let Some(bits) = qsa.kv_bits {
                if !matches!(bits, 2 | 4 | 8 | 16) {
                    return Err(format!(
                        "engine {:?}: qsa.kv_bits must be one of 2, 4, 8, 16",
                        self.id
                    ));
                }
            }
            if let Some(ratio) = qsa.sparse_ratio {
                if !(0.0..=1.0).contains(&ratio) {
                    return Err(format!(
                        "engine {:?}: qsa.sparse_ratio must be in [0.0, 1.0]",
                        self.id
                    ));
                }
            }
        }
        if !is_valid_zt_service(&self.zt_service) {
            return Err(format!(
                "engine {:?}: zt_service {:?} must be a valid *.zt service name",
                self.id, self.zt_service
            ));
        }
        if self.port == Some(0) {
            return Err(format!("engine {:?}: port cannot be 0", self.id));
        }
        for arg in &self.args {
            if contains_private_lan_ip(arg) {
                return Err(format!(
                    "engine {:?}: args must not contain private LAN IP addresses ({:?})",
                    self.id, arg
                ));
            }
        }
        for (k, v) in &self.env {
            if is_forbidden_secret_env_key(k) {
                return Err(format!(
                    "engine {:?}: secret-like env key {:?} is forbidden in declarative specs (use KMS)",
                    self.id, k
                ));
            }
            if contains_private_lan_ip(v) {
                return Err(format!(
                    "engine {:?}: env {:?} must not contain private LAN IP addresses",
                    self.id, k
                ));
            }
        }
        Ok(())
    }

    /// Deterministic SHA-256 digest of this engine entry for drift detection.
    pub fn canonical_digest(&self) -> String {
        let bytes = serde_json::to_vec(self).unwrap_or_default();
        let digest = Sha256::digest(&bytes);
        hex::encode(digest)
    }
}

impl NodeEngineSpec {
    pub fn validate(&self) -> Result<(), String> {
        if self.api_version != ENGINE_SPEC_API_V1ALPHA1 && self.api_version != ENGINE_SPEC_API_V1 {
            return Err(format!(
                "unsupported api_version {:?}: expected {} or {}",
                self.api_version, ENGINE_SPEC_API_V1ALPHA1, ENGINE_SPEC_API_V1
            ));
        }
        if self.kind != ENGINE_SPEC_KIND {
            return Err(format!(
                "unsupported kind {:?}: expected {}",
                self.kind, ENGINE_SPEC_KIND
            ));
        }
        validate_node_name(&self.node)?;

        let mut seen_ids = BTreeSet::new();
        let mut seen_ports = BTreeSet::new();
        let mut seen_zt = BTreeSet::new();
        let mut enabled_budget_gb: u64 = 0;

        for e in &self.engines {
            e.validate()?;
            if !seen_ids.insert(e.id.clone()) {
                return Err(format!("duplicate engine id {:?}", e.id));
            }
            if !seen_zt.insert(e.zt_service.clone()) {
                return Err(format!("duplicate zt_service {:?}", e.zt_service));
            }
            if let Some(p) = e.port {
                if !seen_ports.insert(p) {
                    return Err(format!("duplicate loopback port {p}"));
                }
            }
            if let Some(ref hw) = self.hardware {
                if !hw.backends.is_empty() && !hw.backends.contains(&e.backend) {
                    return Err(format!(
                        "engine {:?} requires backend {:?}, which node {:?} hardware does not declare",
                        e.id,
                        e.backend.as_str(),
                        self.node
                    ));
                }
            }
            if e.enabled {
                enabled_budget_gb = enabled_budget_gb.saturating_add(u64::from(e.memory_budget_gb));
            }
        }

        if let Some(ref hw) = self.hardware {
            if hw.memory_gb == 0 {
                return Err("hardware.memory_gb must be > 0".into());
            }
            if enabled_budget_gb > u64::from(hw.memory_gb) {
                return Err(format!(
                    "enabled engines request {enabled_budget_gb} GB > node hardware memory_gb {} GB",
                    hw.memory_gb
                ));
            }
        }
        Ok(())
    }

    pub fn canonical_digest(&self) -> String {
        let bytes = serde_json::to_vec(self).unwrap_or_default();
        hex::encode(Sha256::digest(&bytes))
    }

    /// Parse a `NodeEngineSpec` from `hanzod.json` (supports top-level `engine_spec`,
    /// `engine.spec`, or shorthand top-level/nested `engines[]`).
    pub fn from_hanzod_config(cfg: &Value) -> Option<Result<NodeEngineSpec, String>> {
        if let Some(raw) = cfg.get("engine_spec").or_else(|| cfg.pointer("/engine/spec")) {
            if !raw.is_null() {
                return Some(
                    serde_json::from_value::<NodeEngineSpec>(raw.clone())
                        .map_err(|e| format!("invalid engine_spec: {e}"))
                        .and_then(|s| s.validate().map(|()| s)),
                );
            }
        }
        if let Some(arr) = cfg
            .get("engines")
            .or_else(|| cfg.pointer("/engine/engines"))
            .and_then(Value::as_array)
        {
            if arr.is_empty() {
                return None;
            }
            let node = cfg
                .pointer("/node/name")
                .or_else(|| cfg.get("node_id"))
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("*")
                .to_string();
            let engines_res: Result<Vec<ManagedEngineSpec>, _> = arr
                .iter()
                .cloned()
                .map(serde_json::from_value::<ManagedEngineSpec>)
                .collect();
            return Some(
                engines_res
                    .map_err(|e| format!("invalid engines[] entry: {e}"))
                    .and_then(|engines| {
                        let spec = NodeEngineSpec {
                            api_version: ENGINE_SPEC_API_V1ALPHA1.into(),
                            kind: ENGINE_SPEC_KIND.into(),
                            node,
                            generation: 1,
                            hardware: None,
                            engines,
                        };
                        spec.validate().map(|()| spec)
                    }),
            );
        }
        None
    }
}

/// Live runtime status of one declaratively supervised bare-metal engine.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ManagedEngineStatus {
    pub id: String,
    pub enabled: bool,
    pub backend: EngineBackend,
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    pub zt_service: String,
    pub zt_advertised: bool,
    pub memory_budget_gb: u32,
    pub rss_bytes: u64,
    pub vram_bytes: u64,
    pub context_len: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qsa: Option<QsaConfig>,
    pub models: Vec<String>,
    pub loaded_models: Vec<String>,
    pub binary_sha256: String,
    pub spec_digest: String,
    pub uptime_seconds: f64,
    pub restarts: u64,
}

/// Result of reconciling a `NodeEngineSpec`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReconcileReport {
    pub source: String,
    pub node: String,
    pub generation: u64,
    pub spec_digest: String,
    pub reconciled_at: u64,
    pub started: Vec<String>,
    pub stopped: Vec<String>,
    pub unchanged: Vec<String>,
    pub refused: BTreeMap<String, String>,
    pub engines: Vec<ManagedEngineStatus>,
}

struct ManagedSlot {
    spec: ManagedEngineSpec,
    spec_digest: String,
    child: Option<Held>,
    pid: Option<u32>,
    port: Option<u16>,
    state: String,
    reason: Option<String>,
    started_at: Option<Instant>,
    last_used: Instant,
    restarts: u64,
    loaded_models: Vec<String>,
    zt_advertised: bool,
    zt_descriptor: Option<PathBuf>,
}

/// What is written down of a running engine for the next hanzod.
#[derive(Serialize, Deserialize)]
struct Record {
    name: Name,
    port: u16,
    spec: ManagedEngineSpec,
}

impl ManagedSlot {
    /// Notes the engine's end, if it has ended.
    fn look(&mut self) {
        let Some(code) = self.child.as_mut().and_then(Held::exited) else {
            return;
        };
        self.child = None;
        self.pid = None;
        self.started_at = None;
        self.zt_advertised = false;
        self.state = "stopped".into();
        self.reason = Some(format!("exited (code={code:?})"));
        remove_zt_descriptor(&mut self.zt_descriptor);
    }

    fn status(&self, vram_bytes: u64) -> ManagedEngineStatus {
        let rss_bytes = self.pid.map(process_rss_bytes).unwrap_or(0);
        let uptime_seconds = self
            .started_at
            .map(|t| (t.elapsed().as_secs_f64() * 10.0).round() / 10.0)
            .unwrap_or(0.0);
        let binary_sha256 =
            normalize_sha256(&self.spec.binary.sha256).unwrap_or_else(|_| self.spec.binary.sha256.clone());
        ManagedEngineStatus {
            id: self.spec.id.clone(),
            enabled: self.spec.enabled,
            backend: self.spec.backend,
            state: self.state.clone(),
            reason: self.reason.clone(),
            pid: self.pid,
            port: self.port,
            zt_service: self.spec.zt_service.clone(),
            zt_advertised: self.zt_advertised,
            memory_budget_gb: self.spec.memory_budget_gb,
            rss_bytes,
            vram_bytes,
            context_len: self.spec.context_len,
            qsa: self.spec.qsa.clone(),
            models: self.spec.models.iter().map(|m| m.id.clone()).collect(),
            loaded_models: self.loaded_models.clone(),
            binary_sha256,
            spec_digest: self.spec_digest.clone(),
            uptime_seconds,
            restarts: self.restarts,
        }
    }
}

/// Supervises declarative bare-metal engine processes for a single `hanzod` host.
/// Never touches processes that no hanzod here spawned.
pub struct ManagedEnginePool {
    logs: Arc<LogBuffer>,
    zt_dir: PathBuf,
    /// Where each engine writes, and is written down.
    dir: PathBuf,
    slots: Mutex<BTreeMap<String, ManagedSlot>>,
    last_spec: StdMutex<Option<(String, NodeEngineSpec)>>,
    last_report: StdMutex<Option<ReconcileReport>>,
}

impl ManagedEnginePool {
    pub fn new(logs: Arc<LogBuffer>) -> Self {
        let data = paths::data();
        let dir = data.join("engine").join("managed");
        Self::with_dirs(logs, data.join("zt").join("services"), dir)
    }

    pub fn with_dirs(logs: Arc<LogBuffer>, zt_dir: PathBuf, dir: PathBuf) -> Self {
        Self {
            logs,
            zt_dir,
            dir,
            slots: Mutex::new(BTreeMap::new()),
            last_spec: StdMutex::new(None),
            last_report: StdMutex::new(None),
        }
    }

    /// The engines an earlier hanzod left running, as it ran them.
    fn take_back(&self, slots: &mut BTreeMap<String, ManagedSlot>) {
        for entry in std::fs::read_dir(&self.dir).into_iter().flatten().flatten() {
            let path = entry.path();
            if path.extension().is_none_or(|e| e != "json") {
                continue;
            }
            let record = std::fs::read(&path)
                .ok()
                .and_then(|raw| serde_json::from_slice::<Record>(&raw).ok());
            let Some(Record { name, port, spec }) = record else {
                continue;
            };
            if slots.get(&spec.id).is_some_and(|s| s.child.is_some()) {
                continue;
            }
            let Some(child) = name.held() else {
                let _ = std::fs::remove_file(&path);
                continue;
            };
            let id = spec.id.clone();
            self.logs.push(
                "INFO",
                format!("took back engine `{id}` (pid {}) on 127.0.0.1:{port}", name.pid),
            );
            slots.insert(id, self.running(spec, child, port, 0, Some(64 << 10)));
        }
    }

    /// The slot of an engine that runs, its output followed from its last `back` bytes on.
    fn running(
        &self,
        spec: ManagedEngineSpec,
        child: Held,
        port: u16,
        restarts: u64,
        back: Option<u64>,
    ) -> ManagedSlot {
        let log = self.dir.join(format!("{}.log", spec.id));
        let logs = Arc::clone(&self.logs);
        tokio::spawn(follow(spec.id.clone(), log, back, child.over(), logs));
        let zt_descriptor = write_zt_descriptor(&self.zt_dir, &spec, port).ok();
        ManagedSlot {
            spec_digest: spec.canonical_digest(),
            pid: Some(child.pid()),
            child: Some(child),
            port: Some(port),
            state: "running".into(),
            reason: None,
            started_at: Some(Instant::now()),
            last_used: Instant::now(),
            restarts,
            loaded_models: spec.models.iter().map(|m| m.id.clone()).collect(),
            zt_advertised: zt_descriptor.is_some(),
            zt_descriptor,
            spec,
        }
    }

    /// hanzod is going and will be back: the engines run on.
    pub async fn leave(&self) {
        for slot in self.slots.lock().await.values_mut() {
            if let Some(child) = slot.child.take() {
                child.leave();
            }
        }
    }

    pub fn active_spec(&self) -> Option<(String, NodeEngineSpec)> {
        self.last_spec.lock().unwrap().clone()
    }

    pub fn last_report(&self) -> Option<ReconcileReport> {
        self.last_report.lock().unwrap().clone()
    }

    /// Snapshot live managed engine statuses (reaping any exited child without mutating specs).
    pub async fn status_snapshot(&self) -> Vec<ManagedEngineStatus> {
        let mut slots = self.slots.lock().await;
        let host_vram = host_gpu_vram_used_bytes();
        let active_gpu_count = slots
            .values()
            .filter(|s| s.state == "running" && s.spec.backend.requires_gpu())
            .count() as u64;

        let mut out = Vec::with_capacity(slots.len());
        for slot in slots.values_mut() {
            slot.look();
            if slot.state == "running" {
                if let Some(port) = slot.port {
                    if let Some(live) = probe_loopback_models(port).await {
                        if !live.is_empty() {
                            slot.loaded_models = live;
                        }
                    }
                }
            }
            let per_engine_vram = if slot.state == "running" && slot.spec.backend.requires_gpu() && active_gpu_count > 0 {
                host_vram / active_gpu_count
            } else {
                0
            };
            out.push(slot.status(per_engine_vram));
        }
        out
    }

    /// Reconcile live managed processes against `spec` using host memory & GPU policy.
    pub async fn reconcile(
        &self,
        spec: NodeEngineSpec,
        source: impl Into<String>,
    ) -> Result<ReconcileReport, String> {
        let host_mem = crate::catalog::memory();
        let gpu_allowed = crate::capacity::gpu_allowed();
        self.reconcile_with_limits(spec, source, host_mem, gpu_allowed)
            .await
    }

    /// Reconcile with explicit `host_memory_bytes` and `gpu_allowed` limits (used by both
    /// production reconciliation and deterministic unit tests).
    pub async fn reconcile_with_limits(
        &self,
        spec: NodeEngineSpec,
        source: impl Into<String>,
        host_memory_bytes: u64,
        gpu_allowed: bool,
    ) -> Result<ReconcileReport, String> {
        spec.validate()?;
        let source = source.into();
        let spec_digest = spec.canonical_digest();
        let mut slots = self.slots.lock().await;
        self.take_back(&mut slots);

        let desired_ids: BTreeSet<String> = spec.engines.iter().map(|e| e.id.clone()).collect();
        let mut started = Vec::new();
        let mut stopped = Vec::new();
        let mut unchanged = Vec::new();
        let mut refused: BTreeMap<String, String> = BTreeMap::new();

        // 1. Gracefully stop & remove engines no longer declared in `spec.engines`.
        let removed_ids: Vec<String> = slots
            .keys()
            .filter(|id| !desired_ids.contains(*id))
            .cloned()
            .collect();
        for id in removed_ids {
            if let Some(mut slot) = slots.remove(&id) {
                stop_slot(&mut slot, &self.logs, "removed from NodeEngineSpec").await;
                stopped.push(id);
            }
        }

        // 2. Refresh liveness on surviving slots and stop disabled or drifted engines first
        //    so their memory budget and loopback port are freed before starting replacements.
        let desired_map: BTreeMap<String, &ManagedEngineSpec> =
            spec.engines.iter().map(|e| (e.id.clone(), e)).collect();
        let mut reserved_budget_bytes: u64 = 0;

        for (id, slot) in slots.iter_mut() {
            slot.look();
            if let Some(want) = desired_map.get(id) {
                let want_digest = want.canonical_digest();
                if !want.enabled {
                    if slot.child.is_some() {
                        stop_slot(slot, &self.logs, "disabled in NodeEngineSpec").await;
                        stopped.push(id.clone());
                    }
                    slot.spec = (*want).clone();
                    slot.spec_digest = want_digest;
                    slot.state = "stopped".into();
                    slot.reason = Some("disabled".into());
                } else if want.backend.requires_gpu() && !gpu_allowed {
                    if slot.child.is_some() {
                        stop_slot(slot, &self.logs, "GPU offline by node capacity policy").await;
                        stopped.push(id.clone());
                    }
                    slot.spec = (*want).clone();
                    slot.spec_digest = want_digest;
                    slot.state = "gpu_offline".into();
                    slot.reason = Some("GPU offline by node capacity policy".into());
                } else if slot.spec_digest != want_digest && slot.child.is_some() {
                    stop_slot(slot, &self.logs, "spec changed; restarting").await;
                    stopped.push(id.clone());
                } else if slot.child.is_some() && slot.state == "running" {
                    reserved_budget_bytes = reserved_budget_bytes
                        .saturating_add(u64::from(slot.spec.memory_budget_gb) << 30);
                }
            }
        }

        // 3. Reconcile each declared engine in deterministic order.
        for want in &spec.engines {
            let want_digest = want.canonical_digest();
            if !want.enabled {
                slots.entry(want.id.clone()).or_insert_with(|| ManagedSlot {
                    spec: want.clone(),
                    spec_digest: want_digest.clone(),
                    child: None,
                    pid: None,
                    port: want.port,
                    state: "stopped".into(),
                    reason: Some("disabled".into()),
                    started_at: None,
                    last_used: Instant::now(),
                    restarts: 0,
                    loaded_models: Vec::new(),
                    zt_advertised: false,
                    zt_descriptor: None,
                });
                continue;
            }

            if let Some(existing) = slots.get(&want.id) {
                if existing.spec_digest == want_digest
                    && existing.child.is_some()
                    && existing.state == "running"
                {
                    unchanged.push(want.id.clone());
                    continue;
                }
            }

            // Capacity / GPU guard.
            if want.backend.requires_gpu() && !gpu_allowed {
                let why = "ERR_GPU_OFFLINE: node capacity policy has GPU offline".to_string();
                refused.insert(want.id.clone(), why.clone());
                upsert_refused_slot(&mut slots, want, want_digest, "gpu_offline", why);
                continue;
            }

            // Memory budget guard (prevents GTT / unified-memory OOM).
            let need_bytes = u64::from(want.memory_budget_gb) << 30;
            if host_memory_bytes > 0 && reserved_budget_bytes.saturating_add(need_bytes) > host_memory_bytes {
                let why = format!(
                    "memory_budget_gb {} GB exceeds available host memory budget ({} GB total, {} GB already reserved)",
                    want.memory_budget_gb,
                    host_memory_bytes >> 30,
                    reserved_budget_bytes >> 30
                );
                self.logs.push("WARN", format!("refused engine `{}`: {why}", want.id));
                refused.insert(want.id.clone(), why.clone());
                upsert_refused_slot(&mut slots, want, want_digest, "admission_denied", why);
                continue;
            }

            // Binary resolution & mandatory SHA-256 pin verification (fail-closed).
            let bin_path = match resolve_pinned_binary(&want.binary) {
                Ok(p) => p,
                Err(why) => {
                    self.logs.push("ERROR", format!("refused engine `{}`: {why}", want.id));
                    refused.insert(want.id.clone(), why.clone());
                    upsert_refused_slot(&mut slots, want, want_digest, "pin_mismatch", why);
                    continue;
                }
            };

            let port = match want.port {
                Some(p) => p,
                None => match proc::free_port() {
                    Ok(p) => p,
                    Err(e) => {
                        let why = format!("allocate loopback port: {e}");
                        refused.insert(want.id.clone(), why.clone());
                        upsert_refused_slot(&mut slots, want, want_digest, "error", why);
                        continue;
                    }
                },
            };

            let prev_restarts = slots.get(&want.id).map(|s| s.restarts).unwrap_or(0);
            let log = self.dir.join(format!("{}.log", want.id));
            match spawn_managed_child(want, &bin_path, port, &log) {
                Ok(child) => {
                    let pid = child.pid();
                    // One that cannot be written down ends with hanzod.
                    if let Some(name) = child.name() {
                        let record = Record {
                            name,
                            port,
                            spec: want.clone(),
                        };
                        let path = self.dir.join(format!("{}.json", want.id));
                        if let Err(e) = held::save(&path, &record) {
                            let why = format!("engine `{}` not written down: {e}", want.id);
                            self.logs.push("WARN", why);
                        }
                    }
                    reserved_budget_bytes = reserved_budget_bytes.saturating_add(need_bytes);
                    self.logs.push(
                        "INFO",
                        format!(
                            "started managed bare-metal engine `{}` ({}) on 127.0.0.1:{port} -> {} (pid={pid})",
                            want.id,
                            want.backend.as_str(),
                            want.zt_service
                        ),
                    );
                    let slot = self.running(want.clone(), child, port, prev_restarts, None);
                    slots.insert(want.id.clone(), slot);
                    started.push(want.id.clone());
                }
                Err(e) => {
                    let why = format!("spawn failed: {e}");
                    self.logs.push("ERROR", format!("managed engine `{}` {why}", want.id));
                    refused.insert(want.id.clone(), why.clone());
                    upsert_refused_slot(&mut slots, want, want_digest, "error", why);
                }
            }
        }

        let host_vram = host_gpu_vram_used_bytes();
        let active_gpu = slots
            .values()
            .filter(|s| s.state == "running" && s.spec.backend.requires_gpu())
            .count() as u64;
        let engines: Vec<ManagedEngineStatus> = slots
            .values()
            .map(|s| {
                let vram = if s.state == "running" && s.spec.backend.requires_gpu() && active_gpu > 0 {
                    host_vram / active_gpu
                } else {
                    0
                };
                s.status(vram)
            })
            .collect();

        let report = ReconcileReport {
            source: source.clone(),
            node: spec.node.clone(),
            generation: spec.generation,
            spec_digest,
            reconciled_at: now_unix(),
            started,
            stopped,
            unchanged,
            refused,
            engines,
        };
        *self.last_spec.lock().unwrap() = Some((source, spec));
        *self.last_report.lock().unwrap() = Some(report.clone());
        Ok(report)
    }

    /// Reap managed engines whose explicit `idle_timeout_secs > 0` has elapsed.
    /// Resident engines (`idle_timeout_secs == Some(0)` or `None`) are left running.
    pub async fn reap_idle(&self) -> Vec<String> {
        let mut slots = self.slots.lock().await;
        let mut reaped = Vec::new();
        for (id, slot) in slots.iter_mut() {
            let Some(secs) = slot.spec.idle_timeout_secs.filter(|&n| n > 0) else {
                continue;
            };
            if slot.child.is_some() && slot.last_used.elapsed() >= Duration::from_secs(secs) {
                stop_slot(slot, &self.logs, "idle timeout reached").await;
                slot.state = "idle".into();
                slot.reason = Some(format!("idle for >= {secs}s"));
                reaped.push(id.clone());
            }
        }
        reaped
    }

    /// Mark a managed engine active so the idle reaper delays unload.
    pub async fn touch(&self, id: &str) {
        let mut slots = self.slots.lock().await;
        if let Some(slot) = slots.get_mut(id) {
            slot.last_used = Instant::now();
        }
    }

    /// Gracefully stop all managed bare-metal engines on `hanzod` shutdown.
    pub async fn stop_all(&self) {
        let mut slots = self.slots.lock().await;
        for slot in slots.values_mut() {
            if slot.child.is_some() {
                stop_slot(slot, &self.logs, "daemon shutdown").await;
            }
        }
    }
}

fn upsert_refused_slot(
    slots: &mut BTreeMap<String, ManagedSlot>,
    want: &ManagedEngineSpec,
    spec_digest: String,
    state: &str,
    reason: String,
) {
    let restarts = slots.get(&want.id).map(|s| s.restarts).unwrap_or(0);
    slots.insert(
        want.id.clone(),
        ManagedSlot {
            spec: want.clone(),
            spec_digest,
            child: None,
            pid: None,
            port: want.port,
            state: state.into(),
            reason: Some(reason),
            started_at: None,
            last_used: Instant::now(),
            restarts,
            loaded_models: Vec::new(),
            zt_advertised: false,
            zt_descriptor: None,
        },
    );
}

async fn stop_slot(slot: &mut ManagedSlot, logs: &LogBuffer, why: &str) {
    remove_zt_descriptor(&mut slot.zt_descriptor);
    slot.zt_advertised = false;
    if let Some(c) = slot.child.take() {
        logs.push(
            "INFO",
            format!("stopping managed engine `{}` ({why})", slot.spec.id),
        );
        c.end(Duration::from_secs(10)).await;
    }
    slot.pid = None;
    slot.started_at = None;
    slot.loaded_models.clear();
    slot.state = "stopped".into();
}

fn resolve_pinned_binary(binary: &PinnedBinary) -> Result<PathBuf, String> {
    let want_sha = normalize_sha256(&binary.sha256)?;
    let path = match binary.path.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(p) => PathBuf::from(p),
        None => proc::find(&binary.name).ok_or_else(|| {
            format!("pinned binary {:?} not found on host", binary.name)
        })?,
    };
    if !path.is_file() {
        return Err(format!("pinned binary {} does not exist", path.display()));
    }
    proc::owned_by_us_alone(&path).map_err(|e| format!("binary ownership check failed: {e}"))?;
    let got_sha = pins::sha256_file(&path)
        .map_err(|e| format!("hash binary {}: {e}", path.display()))?;
    if got_sha != want_sha {
        return Err(format!(
            "binary {} sha256 mismatch: got {got_sha}, pinned {want_sha}",
            path.display()
        ));
    }
    Ok(path)
}

fn spawn_managed_child(
    spec: &ManagedEngineSpec,
    bin: &Path,
    port: u16,
    log: &Path,
) -> io::Result<Held> {
    let home = dirs::home_dir().unwrap_or_default();
    let default_path = format!(
        "{}:{}:/usr/local/cuda/bin:/opt/rocm/bin:/usr/local/bin:/usr/bin:/bin",
        paths::bin().display(),
        home.join(".local").join("bin").display(),
    );
    let mut cmd = proc::detached_tokio_cmd(bin);
    cmd.args(&spec.args)
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or(default_path))
        .env("HOME", &home)
        .env("HF_HUB_OFFLINE", "1")
        .env("HANZO_ENGINE_ID", &spec.id)
        .env("HANZO_ENGINE_BACKEND", spec.backend.as_str())
        .env("HANZO_ENGINE_HOST", "127.0.0.1")
        .env("HANZO_ENGINE_PORT", port.to_string())
        .env("HANZO_ENGINE_ZT_SERVICE", &spec.zt_service)
        .env("HANZO_ENGINE_CONTEXT_LEN", spec.context_len.to_string())
        .env(
            "HANZO_ENGINE_MEMORY_BUDGET_GB",
            spec.memory_budget_gb.to_string(),
        );
    if let Some(ref qsa) = spec.qsa {
        cmd.env("HANZO_QSA_ENABLED", if qsa.enabled { "1" } else { "0" });
        if let Some(bits) = qsa.kv_bits {
            cmd.env("HANZO_QSA_KV_BITS", bits.to_string());
        }
        if let Some(bs) = qsa.block_size {
            cmd.env("HANZO_QSA_BLOCK_SIZE", bs.to_string());
        }
        if let Some(sr) = qsa.sparse_ratio {
            cmd.env("HANZO_QSA_SPARSE_RATIO", format!("{sr}"));
        }
    }
    cmd.envs(
        [
            "HF_HOME",
            "HF_HUB_CACHE",
            "LD_LIBRARY_PATH",
            "CUDA_HOME",
            "CUDA_VISIBLE_DEVICES",
            "HIP_VISIBLE_DEVICES",
            "ROCR_VISIBLE_DEVICES",
            "HSA_OVERRIDE_GFX_VERSION",
            "XDG_RUNTIME_DIR",
        ]
        .iter()
        .filter_map(|k| std::env::var_os(k).map(|v| (*k, v))),
    );
    for (k, v) in &spec.env {
        cmd.env(k, v);
    }

    let out = held::private(log)?;
    let child = cmd
        .stdin(Stdio::null())
        .stdout(out.try_clone()?)
        .stderr(out)
        .spawn()?;
    Ok(child.into())
}

/// Copies what engine `id` writes to `log` into `logs` until it is `over`, from its last `back`
/// bytes on.
async fn follow(id: String, log: PathBuf, back: Option<u64>, over: Arc<AtomicBool>, logs: Arc<LogBuffer>) {
    let Ok(mut file) = Tail::open(&log, back).await else {
        return;
    };
    let mut rest = Vec::new();
    loop {
        // Asked before the read, so what it wrote last is read too.
        let ended = over.load(Ordering::Acquire);
        if file.more(&mut rest).await.is_err() {
            return;
        }
        let whole = match rest.iter().rposition(|&b| b == b'\n') {
            _ if ended => rest.len(),
            Some(at) => at + 1,
            None => 0,
        };
        for line in String::from_utf8_lossy(&rest.drain(..whole).collect::<Vec<_>>()).lines() {
            logs.push("ENGINE", format!("[{id}] {line}"));
        }
        if ended {
            return;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

/// Write a declarative `hanzozt` loopback service descriptor so `hanzozt` advertises
/// `spec.zt_service` -> `127.0.0.1:<port>` on the zero-trust overlay without opening LAN ports.
fn write_zt_descriptor(dir: &Path, spec: &ManagedEngineSpec, port: u16) -> io::Result<PathBuf> {
    std::fs::create_dir_all(dir)?;
    let path = dir.join(format!("{}.json", spec.id));
    let doc = json!({
        "id": spec.id,
        "service": spec.zt_service,
        "target": format!("127.0.0.1:{port}"),
        "backend": spec.backend.as_str(),
        "models": spec.models.iter().map(|m| m.id.as_str()).collect::<Vec<_>>(),
        "context_len": spec.context_len,
        "memory_budget_gb": spec.memory_budget_gb,
        "updated_at": now_unix(),
    });
    let bytes = serde_json::to_vec_pretty(&doc).map_err(io::Error::other)?;
    std::fs::write(&path, bytes)?;
    Ok(path)
}

fn remove_zt_descriptor(path: &mut Option<PathBuf>) {
    if let Some(p) = path.take() {
        let _ = std::fs::remove_file(p);
    }
}

async fn probe_loopback_models(port: u16) -> Option<Vec<String>> {
    let req = Request {
        method: "GET".into(),
        target: "/v1/models".into(),
        headers: vec![],
        body: vec![],
    };
    let resp = tokio::time::timeout(
        Duration::from_millis(200),
        crate::engine::fetch(([127, 0, 0, 1], port).into(), &req),
    )
    .await
    .ok()?
    .ok()?;
    if resp.status != 200 {
        return None;
    }
    let val: Value = serde_json::from_slice(&resp.body).ok()?;
    Some(crate::runtimes::parse_model_ids(&val))
}

fn process_rss_bytes(pid: u32) -> u64 {
    proc::bg_std_cmd("/bin/ps")
        .args(["-o", "rss=", "-p", &pid.to_string()])
        .output()
        .ok()
        .and_then(|o| {
            String::from_utf8_lossy(&o.stdout)
                .trim()
                .parse::<u64>()
                .ok()
        })
        .map(|kb| kb * 1024)
        .unwrap_or(0)
}

/// Best-effort bare-metal VRAM/GTT usage reading (Linux DRM sysfs for ROCm/APU;
/// `nvidia-smi` when present on CUDA hosts; 0 when unavailable).
fn host_gpu_vram_used_bytes() -> u64 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(entries) = std::fs::read_dir("/sys/class/drm") {
            let mut total: u64 = 0;
            for entry in entries.flatten() {
                let name = entry.file_name();
                let name = name.to_string_lossy();
                if !name.starts_with("card") || name.contains('-') {
                    continue;
                }
                let dev = entry.path().join("device");
                for metric in ["mem_info_vram_used", "mem_info_gtt_used"] {
                    if let Ok(s) = std::fs::read_to_string(dev.join(metric)) {
                        if let Ok(v) = s.trim().parse::<u64>() {
                            total = total.saturating_add(v);
                        }
                    }
                }
            }
            if total > 0 {
                return total;
            }
        }
        static LAST_NVIDIA_VRAM_USED_BYTES: std::sync::atomic::AtomicU64 =
            std::sync::atomic::AtomicU64::new(0);
        match proc::run_nvidia_smi_sync(
            &["--query-gpu=memory.used", "--format=csv,noheader,nounits"],
            std::time::Duration::from_secs(2),
        ) {
            proc::NvidiaSmiOutcome::Output(out) if out.status.success() => {
                let mib: u64 = String::from_utf8_lossy(&out.stdout)
                    .lines()
                    .filter_map(|l| l.trim().parse::<u64>().ok())
                    .sum();
                let bytes = mib << 20;
                LAST_NVIDIA_VRAM_USED_BYTES.store(bytes, std::sync::atomic::Ordering::Relaxed);
                return bytes;
            }
            proc::NvidiaSmiOutcome::Skipped => {
                // Another nvidia-smi is in flight; return stale cached reading instead of piling up children.
                return LAST_NVIDIA_VRAM_USED_BYTES.load(std::sync::atomic::Ordering::Relaxed);
            }
            _ => {}
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    fn sample_sha(ch: char) -> String {
        std::iter::repeat_n(ch, 64).collect()
    }

    fn sample_model(id: &str) -> PinnedModel {
        PinnedModel {
            id: id.into(),
            source: format!("hf://zenlm/{id}"),
            revision: "fc694b54fb0174e0913e6adf86691ef85a4ead47".into(),
            sha256: sample_sha('a'),
            local_path: None,
        }
    }

    fn sample_engine(id: &str, zt: &str, bin_path: Option<String>, sha: String) -> ManagedEngineSpec {
        ManagedEngineSpec {
            id: id.into(),
            enabled: true,
            binary: PinnedBinary {
                name: "hanzo-engine".into(),
                path: bin_path,
                sha256: sha,
                version: Some("1.8.0".into()),
            },
            backend: EngineBackend::Cpu,
            models: vec![sample_model(id)],
            memory_budget_gb: 8,
            context_len: 65536,
            qsa: Some(QsaConfig {
                enabled: true,
                kv_bits: Some(4),
                block_size: Some(128),
                sparse_ratio: Some(0.25),
                extra: BTreeMap::new(),
            }),
            args: vec![],
            env: BTreeMap::new(),
            port: None,
            zt_service: zt.into(),
            idle_timeout_secs: Some(0),
        }
    }

    #[test]
    fn validates_multi_engine_spec_and_rejects_drift_or_leaks() {
        let mut spec = NodeEngineSpec {
            api_version: ENGINE_SPEC_API_V1ALPHA1.into(),
            kind: ENGINE_SPEC_KIND.into(),
            node: "spark".into(),
            generation: 1,
            hardware: Some(NodeHardwareSpec {
                class: "gpu-blackwell-gb10".into(),
                arch: "arm64".into(),
                memory_gb: 128,
                backends: vec![EngineBackend::Cuda, EngineBackend::Cpu],
            }),
            engines: vec![
                {
                    let mut e = sample_engine("zen7", "zen7.zt", None, sample_sha('b'));
                    e.backend = EngineBackend::Cuda;
                    e.memory_budget_gb = 76;
                    e
                },
                {
                    let mut e = sample_engine("embed", "embed.zt", None, sample_sha('c'));
                    e.backend = EngineBackend::Cuda;
                    e.memory_budget_gb = 6;
                    e
                },
            ],
        };
        assert!(spec.validate().is_ok());

        // Floating model revision refused.
        let mut bad_rev = spec.clone();
        bad_rev.engines[0].models[0].revision = "main".into();
        assert!(bad_rev.validate().unwrap_err().contains("pinned"));

        // Private LAN IP in args refused.
        let mut bad_ip = spec.clone();
        bad_ip.engines[0].args.push("--host=10.0.0.19".into());
        assert!(bad_ip.validate().unwrap_err().contains("private LAN IP"));

        // Secret-like env key refused.
        let mut bad_env = spec.clone();
        bad_env.engines[0].env.insert("HF_TOKEN".into(), "x".into());
        assert!(bad_env.validate().unwrap_err().contains("secret-like"));

        // Non-.zt service name refused.
        let mut bad_zt = spec.clone();
        bad_zt.engines[0].zt_service = "zen7.local".into();
        assert!(bad_zt.validate().unwrap_err().contains("*.zt"));

        // Unsupported backend for declared hardware refused.
        let mut bad_backend = spec.clone();
        bad_backend.engines[0].backend = EngineBackend::Metal;
        assert!(bad_backend.validate().unwrap_err().contains("does not declare"));

        // Memory overcommit beyond node hardware refused.
        spec.engines[1].memory_budget_gb = 64; // 76 + 64 = 140 > 128
        assert!(spec.validate().unwrap_err().contains("hardware memory_gb"));
    }

    #[test]
    fn parses_hanzod_json_spec_and_shorthand_engines_array() {
        let cfg = json!({
            "node_id": "studio",
            "engines": [sample_engine("zen7", "zen7.zt", None, sample_sha('d'))]
        });
        let spec = NodeEngineSpec::from_hanzod_config(&cfg).unwrap().unwrap();
        assert_eq!(spec.node, "studio");
        assert_eq!(spec.engines.len(), 1);
        assert_eq!(spec.engines[0].zt_service, "zen7.zt");
    }

    #[cfg(unix)]
    fn write_sleep_script(dir: &Path, name: &str) -> (PathBuf, String) {
        let p = dir.join(name);
        std::fs::write(&p, "#!/bin/sh\nsleep 30\n").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700)).unwrap();
        let sha = pins::sha256_file(&p).unwrap();
        (p, sha)
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn reconciles_pinned_engines_enforces_sha256_memory_and_gpu_guards_and_cleans_up() {
        let dir = tempfile::tempdir().unwrap();
        let (bin_a, sha_a) = write_sleep_script(dir.path(), "eng-a.sh");
        let (bin_b, sha_b) = write_sleep_script(dir.path(), "eng-b.sh");
        let logs = Arc::new(LogBuffer::default());
        let pool = ManagedEnginePool::with_dirs(logs, dir.path().join("zt"), dir.path().join("run"));

        let mut e1 = sample_engine("kai", "kai.zt", Some(bin_a.display().to_string()), sha_a.clone());
        e1.memory_budget_gb = 4;
        let mut e2 = sample_engine("embed", "embed.zt", Some(bin_b.display().to_string()), sha_b.clone());
        e2.memory_budget_gb = 6;
        // Bad SHA-256 must fail closed without spawning.
        let mut e_bad = sample_engine("badpin", "badpin.zt", Some(bin_b.display().to_string()), sample_sha('f'));
        e_bad.memory_budget_gb = 2;

        let spec = NodeEngineSpec {
            api_version: ENGINE_SPEC_API_V1ALPHA1.into(),
            kind: ENGINE_SPEC_KIND.into(),
            node: "studio".into(),
            generation: 1,
            hardware: None,
            engines: vec![e1.clone(), e2.clone(), e_bad],
        };

        let rep = pool
            .reconcile_with_limits(spec, "ha-config", 64 << 30, true)
            .await
            .unwrap();
        assert_eq!(rep.started, vec!["kai".to_string(), "embed".to_string()]);
        assert!(rep.refused.contains_key("badpin"));
        assert!(rep.refused["badpin"].contains("sha256 mismatch"));
        assert!(dir.path().join("zt").join("kai.json").is_file());
        assert!(dir.path().join("zt").join("embed.json").is_file());
        assert!(!dir.path().join("zt").join("badpin.json").exists());

        // Reconciling the exact same spec is a no-op for running engines (zero restart).
        let kai_pid = rep.engines.iter().find(|e| e.id == "kai").unwrap().pid;
        let spec2 = NodeEngineSpec {
            api_version: ENGINE_SPEC_API_V1ALPHA1.into(),
            kind: ENGINE_SPEC_KIND.into(),
            node: "studio".into(),
            generation: 2,
            hardware: None,
            engines: vec![e1.clone()], // remove `embed` and `badpin`
        };
        let rep2 = pool
            .reconcile_with_limits(spec2, "ha-config", 64 << 30, true)
            .await
            .unwrap();
        assert_eq!(rep2.unchanged, vec!["kai".to_string()]);
        assert!(rep2.stopped.contains(&"embed".to_string()));
        assert_eq!(
            rep2.engines.iter().find(|e| e.id == "kai").unwrap().pid,
            kai_pid
        );
        assert!(!dir.path().join("zt").join("embed.json").exists());

        // GPU offline guard blocks GPU backends without disturbing CPU engines.
        let mut e_gpu = sample_engine("zen7", "zen7.zt", Some(bin_b.display().to_string()), sha_b);
        e_gpu.backend = EngineBackend::Metal;
        e_gpu.memory_budget_gb = 32;
        let spec3 = NodeEngineSpec {
            api_version: ENGINE_SPEC_API_V1ALPHA1.into(),
            kind: ENGINE_SPEC_KIND.into(),
            node: "studio".into(),
            generation: 3,
            hardware: None,
            engines: vec![e1, e_gpu],
        };
        let rep3 = pool
            .reconcile_with_limits(spec3, "ha-config", 64 << 30, false)
            .await
            .unwrap();
        assert_eq!(rep3.unchanged, vec!["kai".to_string()]);
        assert!(rep3.refused["zen7"].contains("ERR_GPU_OFFLINE"));

        // Memory budget guard refuses an engine that exceeds remaining host memory.
        let mut e_huge = sample_engine("huge", "huge.zt", Some(bin_a.display().to_string()), sha_a);
        e_huge.memory_budget_gb = 100;
        let spec4 = NodeEngineSpec {
            api_version: ENGINE_SPEC_API_V1ALPHA1.into(),
            kind: ENGINE_SPEC_KIND.into(),
            node: "studio".into(),
            generation: 4,
            hardware: None,
            engines: vec![e_huge],
        };
        let rep4 = pool
            .reconcile_with_limits(spec4, "ha-config", 64 << 30, true)
            .await
            .unwrap();
        assert!(rep4.refused["huge"].contains("exceeds available host memory"));

        pool.stop_all().await;
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn the_next_hanzod_takes_its_engines_back_and_stops_the_undeclared() {
        let dir = tempfile::tempdir().unwrap();
        let (bin, sha) = write_sleep_script(dir.path(), "eng.sh");
        let engine = |id: &str| {
            let mut e = sample_engine(id, &format!("{id}.zt"), Some(bin.display().to_string()), sha.clone());
            e.memory_budget_gb = 1;
            e
        };
        let spec = |engines| NodeEngineSpec {
            api_version: ENGINE_SPEC_API_V1ALPHA1.into(),
            kind: ENGINE_SPEC_KIND.into(),
            node: "studio".into(),
            generation: 1,
            hardware: None,
            engines,
        };
        let pool = || {
            let logs = Arc::new(LogBuffer::default());
            ManagedEnginePool::with_dirs(logs, dir.path().join("zt"), dir.path().join("run"))
        };
        let pid = |r: &ReconcileReport, id: &str| {
            r.engines.iter().find(|e| e.id == id).unwrap().pid.unwrap()
        };

        let first = pool();
        let both = spec(vec![engine("kai"), engine("embed")]);
        let was = first.reconcile_with_limits(both, "t", 64 << 30, true).await.unwrap();
        let (kai, embed) = (pid(&was, "kai"), pid(&was, "embed"));
        first.leave().await;
        drop(first);
        assert!(proc::process_alive(kai) && proc::process_alive(embed));

        let next = pool();
        let one = spec(vec![engine("kai")]);
        let now = next.reconcile_with_limits(one, "t", 64 << 30, true).await.unwrap();
        assert_eq!(now.unchanged, vec!["kai".to_string()]);
        assert_eq!(pid(&now, "kai"), kai);
        assert_eq!(now.stopped, vec!["embed".to_string()]);
        assert!(!proc::process_alive(embed));
        next.stop_all().await;
        assert!(!proc::process_alive(kai));
    }
}

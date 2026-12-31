// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! `/v1/engine/*` + top-level OpenAI/Anthropic local inference routes:
//!
//! Hanzo Engine (`hanzo-engine`, Metal/Rust) is the default local inference
//! engine, with clean multi-runtime federation/fallback to local oMLX, MLX-LM,
//! Ollama, LM Studio, llama.cpp, vLLM, and Splash when running/configured.
//!
//! Management & telemetry endpoints (answered natively by `hanzod`, zero 502s):
//! - `GET  /v1/engine/status`     live status, uptime, memory, throughput, runtimes, endpoints
//! - `GET  /v1/engine/stats`      alias of status / serving telemetry
//! - `GET  /v1/engine/models`     locally cached `~/.hanzo/models` + HF cache + catalog + federated models
//! - `GET  /v1/models`            OpenAI-compatible alias of `/v1/engine/models`
//! - `GET  /v1/engine/logs`       ring buffer of recent engine + daemon lifecycle logs
//! - `POST /v1/engine/load`       load a catalog or local model into `hanzo-engine`
//! - `POST /v1/engine/unload`     gracefully unload/stop `hanzo-engine` & pause autostart for maintenance (HTTP 200 even when idle)
//! - `POST /v1/engine/reload`     independently stop, re-resolve binary, and restart `hanzo-engine` without interrupting `hanzod` control plane
//! - `POST /v1/engine/bench`      quick synthetic prefill/decode latency & tok/s benchmark
//! - `GET  /v1/engine/runtimes`   discovered local runtimes & default runtime config
//! - `POST /v1/engine/runtimes`   configure default runtime or loopback runtime ports
//! - `POST /v1/engine/pull`       start non-blocking concurrent HF model pull into `~/.hanzo/models`
//! - `GET  /v1/engine/pulls`      live status/progress of all active & recent model pulls
//! - `DELETE /v1/engine/pulls/{repo}` / `POST /v1/engine/pull/cancel`  cancel a specific pull
//! - `GET  /v1/engine/health`     engine health (200 idle when no model loaded yet)
//! - `GET  /v1/engine/identity`   the digests the engine measured of the loaded model (`identity_sha256`, `base_model_sha256`, `binary_sha256`, `runtime_state`), read from the engine at load and after any change, never waiting on it past `attest::IDENTITY_TIMEOUT`
//!
//! OpenAI + Anthropic/Claude inference endpoints (both `/v1/*` and `/v1/engine/*`):
//! - `POST /v1/chat/completions`       & `/v1/engine/chat/completions`
//! - `POST /v1/completions`            & `/v1/engine/completions`
//! - `POST /v1/embeddings`             & `/v1/engine/embeddings`
//! - `POST /v1/responses`              & `/v1/engine/responses`
//! - `POST /v1/messages`               & `/v1/engine/messages`
//! - `POST /v1/messages/count_tokens`  & `/v1/engine/messages/count_tokens`

use crate::catalog::{self, Entry};
#[allow(unused_imports)]
pub use crate::engine_spec::{
    EngineBackend, ManagedEnginePool, ManagedEngineSpec, ManagedEngineStatus, NodeEngineSpec,
    NodeHardwareSpec, PinnedBinary, PinnedModel, QsaConfig, ReconcileReport,
};
use crate::local_models::{self, LocalModel};
use crate::memory_admission::MemoryLeaseRecord;
use crate::paths;
use crate::pins::Pins;
use crate::proc;
use crate::runtimes;
use crate::table::{Fut, Reply, Standing, Subsystem};
use crate::zap::{Request, Response};
use serde_json::{json, Value};
use std::collections::{HashSet, VecDeque};
use std::io;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::process::Child;
use tokio::sync::Mutex;

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod holders;
mod recovery;
mod swap;
pub use swap::Target;

const MAX_LOG_LINES: usize = 1000;

/// Environment variables forwarded from the daemon into child `hanzo-engine`
/// processes after `env_clear()`.
const ENGINE_ENV_PASSTHROUGH: &[&str] = &[
    "HF_HOME",
    "HF_HUB_CACHE",
    "XDG_RUNTIME_DIR",
    "CUDA_VISIBLE_DEVICES",
    "HIP_VISIBLE_DEVICES",
    "ROCR_VISIBLE_DEVICES",
    "HSA_OVERRIDE_GFX_VERSION",
    "HANZO_INFRA_RESERVE_GIB",
    "HANZO_INFRA_RESERVE_MIB",
    "HANZO_MAX_CONCURRENT_LARGE_MODELS",
    "HANZO_NO_MMAP_PREFETCH",
    "HANZO_PARALLEL_LOAD",
    "HANZO_RESIDENT_CONTENT_DEDUP",
    "IGPU_MEMORY_FRACTION",
];
const IDLE_TIMEOUT: Duration = Duration::from_secs(900);
pub const DEFAULT_ENGINE_PORT: u16 = 36900;

/// Resolve the loopback port where a standalone `hanzo-engine` may be listening.
/// Checks `HANZO_ENGINE_PORT`, then `engine.port` in `hanzod.json`, then `36900`.
pub fn configured_standalone_engine_port() -> u16 {
    if let Some(p) = std::env::var("HANZO_ENGINE_PORT")
        .ok()
        .and_then(|s| s.trim().parse::<u16>().ok())
        .filter(|p| *p > 0)
    {
        return p;
    }
    if let Some(p) = config()
        .pointer("/engine/port")
        .and_then(Value::as_u64)
        .and_then(|n| u16::try_from(n).ok())
        .filter(|p| *p > 0)
    {
        return p;
    }
    DEFAULT_ENGINE_PORT
}

/// Probe whether a standalone `hanzo-engine` is already healthy on the configured loopback port.
async fn probe_standalone_engine() -> Option<u16> {
    let port = configured_standalone_engine_port();
    let req = Request {
        method: "GET".into(),
        target: "/health".into(),
        headers: vec![],
        body: vec![],
    };
    let ok = tokio::time::timeout(
        Duration::from_millis(150),
        fetch(([127, 0, 0, 1], port).into(), &req),
    )
    .await
    .ok()
    .and_then(Result::ok)
    .is_some_and(|r| r.status == 200);
    ok.then_some(port)
}

/// Ring buffer of recent timestamped engine & lifecycle log lines.
#[derive(Default)]
pub struct LogBuffer {
    lines: StdMutex<VecDeque<String>>,
    total: AtomicU64,
}

impl LogBuffer {
    pub fn push(&self, level: &str, msg: impl AsRef<str>) {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let line = format!("[{ts}] [{level}] {}", msg.as_ref().trim_end());
        let mut q = self.lines.lock().unwrap();
        if q.len() >= MAX_LOG_LINES {
            q.pop_front();
        }
        q.push_back(line);
        self.total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn tail(&self, limit: usize) -> (Vec<String>, u64) {
        let q = self.lines.lock().unwrap();
        let n = limit.clamp(1, MAX_LOG_LINES);
        let start = q.len().saturating_sub(n);
        (
            q.iter().skip(start).cloned().collect(),
            self.total.load(Ordering::Relaxed),
        )
    }
}

/// Lightweight local counters when proxying through external runtimes or bench.
#[derive(Default)]
struct LocalMetrics {
    requests: AtomicU64,
    prompt_tokens: AtomicU64,
    completion_tokens: AtomicU64,
    cached_tokens: AtomicU64,
    avg_tps_milli: AtomicU64,
}

fn is_zen7_model_id(id: &str) -> bool {
    let lower = id.to_ascii_lowercase();
    lower.contains("zen7") || lower.contains("zen-7")
}

fn model_id_basename(s: &str) -> &str {
    let trimmed = s.trim().trim_end_matches(['/', '\\']);
    Path::new(trimmed)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(trimmed)
}

fn model_id_stem(s: &str) -> &str {
    let base = model_id_basename(s);
    for ext in [".gguf", ".safetensors", ".onnx", ".bin", ".pth", ".pt"] {
        if let Some(split) = base.len().checked_sub(ext.len()) {
            if split > 0
                && base.is_char_boundary(split)
                && base[split..].eq_ignore_ascii_case(ext)
            {
                return &base[..split];
            }
        }
    }
    base
}

/// Match a requested model hint against the list of models currently served by a running
/// `hanzo-engine` instance (exact, case-insensitive, basename, or model-file stem match).
fn served_model_matches_hint(served: &[String], hint: &str) -> Option<String> {
    let hint = hint.trim();
    if hint.is_empty() || served.is_empty() {
        return None;
    }
    if let Some(m) = served.iter().find(|s| s.as_str() == hint) {
        return Some(m.clone());
    }
    if let Some(m) = served.iter().find(|s| s.eq_ignore_ascii_case(hint)) {
        return Some(m.clone());
    }
    let hint_base = model_id_basename(hint);
    if !hint_base.is_empty() {
        if let Some(m) = served.iter().find(|s| {
            let base = model_id_basename(s);
            !base.is_empty() && base.eq_ignore_ascii_case(hint_base)
        }) {
            return Some(m.clone());
        }
    }
    let hint_stem = model_id_stem(hint);
    if !hint_stem.is_empty() {
        if let Some(m) = served.iter().find(|s| {
            let stem = model_id_stem(s);
            !stem.is_empty() && stem.eq_ignore_ascii_case(hint_stem)
        }) {
            return Some(m.clone());
        }
    }
    None
}

/// Why an engine did not start. A refusal for want of memory is `OutOfMemory`: that one can pass.
/// A line of an engine's own that names an error.
fn is_error(line: &str) -> bool {
    line.contains("rror")
}

fn not_started(why: String) -> io::Error {
    if why.contains(crate::memory_admission::DENIED) {
        io::Error::new(io::ErrorKind::OutOfMemory, why)
    } else {
        io::Error::other(why)
    }
}

/// Check whether an `engine.config_file` TOML declares `model_hint` via any `alias = "..."` or
/// `model_id = "..."` entry (matching exact, case-insensitive, basename, or model-file stem).
fn config_file_declares_model(cfg_path: &Path, model_hint: &str) -> bool {
    let hint = model_hint.trim();
    if hint.is_empty() {
        return true;
    }
    let Ok(raw) = std::fs::read_to_string(cfg_path) else {
        return false;
    };
    let mut declared = Vec::new();
    for line in raw.lines() {
        let t = line.split('#').next().unwrap_or("").trim();
        let Some((k, v)) = t.split_once('=') else {
            continue;
        };
        let key = k.trim();
        if key == "alias" || key == "model_id" || key == "default_model_id" {
            let val = v.trim().trim_matches('"').trim_matches('\'').trim();
            if !val.is_empty() {
                declared.push(val.to_string());
            }
        }
    }
    served_model_matches_hint(&declared, hint).is_some()
}

/// Resolve `engine.config_file` only when `model_hint` is omitted, points to an unmanaged
/// path (e.g. a temporary fixture file), or matches an entry declared inside that TOML.
/// Explicit requests for another installed/catalog model OR an unknown model name bypass
/// `config_file` so alternate models launch with per-model flags and unknown models fail `NotFound`.
fn config_file_for_launch(ecfg: &Value, model_hint: Option<&str>) -> Option<PathBuf> {
    let cfg = ecfg
        .get("config_file")
        .and_then(|v| v.as_str())
        .map(PathBuf::from)
        .filter(|p| p.is_file())?;
    let Some(hint) = model_hint.map(str::trim).filter(|s| !s.is_empty()) else {
        return Some(cfg);
    };
    if config_file_declares_model(&cfg, hint) {
        return Some(cfg);
    }
    let known_model = local_models::find(hint).is_some()
        || catalog::find(hint).is_some_and(|e| catalog::installed(&catalog::hub(), e).is_some());
    if !known_model && Path::new(hint).exists() {
        Some(cfg)
    } else {
        None
    }
}

/// True when `cfg_path` declares one or more local filesystem `model_id` paths and none of them
/// exist on disk (for instance after deleting an old local checkpoint referenced by a TOML).
fn config_file_local_weights_missing(cfg_path: &Path) -> bool {
    let Ok(raw) = std::fs::read_to_string(cfg_path) else {
        return false;
    };
    let mut local_paths = Vec::new();
    for line in raw.lines() {
        let t = line.split('#').next().unwrap_or("").trim();
        let Some((k, v)) = t.split_once('=') else {
            continue;
        };
        if k.trim() == "model_id" {
            let val = v.trim().trim_matches('"').trim_matches('\'').trim();
            if val.starts_with('/') || val.starts_with("./") || val.starts_with("../") {
                local_paths.push(PathBuf::from(val));
            }
        }
    }
    !local_paths.is_empty() && local_paths.iter().all(|p| !p.exists())
}

/// A start that worked, kept so it can be done again.
#[derive(Clone)]
struct Ran {
    plan: swap::Plan,
    bin: Option<PathBuf>,
    spec: Option<ModelLaunchSpec>,
}

/// What `hanzo-engine` is asked to launch.
#[derive(Clone, Debug)]
pub enum ModelLaunchSpec {
    Catalog(&'static Entry),
    Local(LocalModel),
}

impl ModelLaunchSpec {
    pub fn id(&self) -> &str {
        match self {
            ModelLaunchSpec::Catalog(e) => e.id,
            ModelLaunchSpec::Local(m) => &m.id,
        }
    }

    /// Whether the model generates text/chat and so must answer a one-token completion to be ready.
    fn is_llm(&self) -> bool {
        match self {
            ModelLaunchSpec::Catalog(e) => matches!(
                local_models::infer_model_type(e.id, None, false),
                "llm" | "vlm"
            ),
            ModelLaunchSpec::Local(m) => matches!(m.model_type, "llm" | "vlm") && !m.is_drafter,
        }
    }

    fn args(&self, bind_host: &str, port: u16, ecfg: &Value) -> Vec<String> {
        self.args_with_hint(bind_host, port, ecfg, None)
    }

    fn args_with_hint(
        &self,
        bind_host: &str,
        port: u16,
        ecfg: &Value,
        model_hint: Option<&str>,
    ) -> Vec<String> {
        // `engine.config_file`: a full engine TOML (several models, adapters, shared PLE) that
        // hanzod supervises as-is when its weights are present and not switching to another model.
        if let Some(cfg) = config_file_for_launch(ecfg, model_hint)
            .filter(|p| !config_file_local_weights_missing(p))
        {
            return vec![
                "from-config".into(),
                "--file".into(),
                cfg.to_string_lossy().to_string(),
            ];
        }
        self.per_model_args(bind_host, port, ecfg)
    }

    fn per_model_args(&self, bind_host: &str, port: u16, ecfg: &Value) -> Vec<String> {
        let max_seqs = ecfg.get("max_seqs").and_then(|v| v.as_u64()).unwrap_or(4);
        let prefix_cache_n = ecfg
            .get("prefix_cache_n")
            .and_then(|v| v.as_u64())
            .unwrap_or(16);
        let ctx_len = ecfg
            .get("context_len")
            .and_then(|v| v.as_u64())
            .unwrap_or(131072);
        let lsa = ecfg
            .get("lsa")
            .and_then(|v| v.as_bool())
            .unwrap_or_else(|| is_zen7_model_id(self.id()));
        let paged_attn = ecfg
            .get("paged_attn")
            .and_then(|v| v.as_bool())
            .unwrap_or(!cfg!(target_os = "macos"));

        let mut a: Vec<String> = vec![
            "serve".into(),
            "--port".into(),
            port.to_string(),
            "--host".into(),
            bind_host.to_string(),
            "--token-source".into(),
            "none".into(),
            "--no-ui".into(),
            "--no-advertise".into(),
            "--served-model-name".into(),
            self.id().to_string(),
            "--max-seqs".into(),
            max_seqs.to_string(),
            "--prefix-cache-n".into(),
            prefix_cache_n.to_string(),
        ];
        if lsa {
            a.push("--lsa".into());
        }

        let model_dir_opt = match self {
            ModelLaunchSpec::Catalog(_) => None,
            ModelLaunchSpec::Local(m) => Some(m.path.clone()),
        };

        let chat_tmpl = ecfg
            .get("chat_template")
            .and_then(|v| v.as_str())
            .map(PathBuf::from)
            .filter(|p| p.is_file())
            .or_else(|| {
                let d = model_dir_opt.as_ref()?;
                [
                    d.join("tokenizer-compat").join("chat_template.jinja"),
                    d.join("chat_template.jinja"),
                    d.join("hf-ref")
                        .join("tokenizer-compat")
                        .join("chat_template.jinja"),
                ]
                .into_iter()
                .find(|p| p.is_file())
            });
        if let Some(tmpl) = chat_tmpl {
            a.push("-c".into());
            a.push(tmpl.to_string_lossy().to_string());
        }

        if let Some(extra) = ecfg.get("extra_serve_args").and_then(|v| v.as_array()) {
            for item in extra.iter().filter_map(|x| x.as_str()) {
                a.push(item.to_string());
            }
        }

        match self {
            ModelLaunchSpec::Catalog(e) => {
                let files = e.gguf_files_arg();
                for s in ["text", "--format", "gguf", "-m", e.repo, "-f", files.as_str()] {
                    a.push(s.to_string());
                }
            }
            ModelLaunchSpec::Local(m) => {
                a.push(if m.model_type == "vlm" { "auto" } else { "text" }.into());
                let files = ecfg
                    .get("gguf_files")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.trim().is_empty() && names(ecfg, m))
                    .map(str::to_string)
                    .or_else(|| m.gguf_file.clone());
                if let Some(gfile) = files {
                    a.push("--format".into());
                    a.push("gguf".into());
                    a.push("-m".into());
                    a.push(m.path.to_string_lossy().to_string());
                    a.push("-f".into());
                    a.push(gfile);
                } else {
                    a.push("-m".into());
                    a.push(m.path.to_string_lossy().to_string());
                }

                let tok_path = ecfg
                    .get("tokenizer")
                    .and_then(|v| v.as_str())
                    .map(PathBuf::from)
                    .filter(|p| p.is_file())
                    .or_else(|| {
                        [
                            m.path.join("tokenizer-compat").join("tokenizer.json"),
                            m.path.join("tokenizer.json"),
                            m.path
                                .join("hf-ref")
                                .join("tokenizer-compat")
                                .join("tokenizer.json"),
                        ]
                        .into_iter()
                        .find(|p| p.is_file())
                    });
                if let Some(tok) = tok_path {
                    a.push("-t".into());
                    a.push(tok.to_string_lossy().to_string());
                }
            }
        }

        if paged_attn {
            a.push("--paged-attn".into());
            a.push("on".into());
            a.push("--pa-context-len".into());
            a.push(ctx_len.to_string());
        }
        a.push("--max-seq-len".into());
        a.push(ctx_len.to_string());
        a
    }
}

/// Whether `engine.model` in `hanzod.json` is `m`, by its id or its place on disk. The
/// files set beside it are that model's, and no other's.
fn names(ecfg: &Value, m: &LocalModel) -> bool {
    ecfg.get("model")
        .and_then(Value::as_str)
        .is_some_and(|set| set == m.id || Path::new(set).starts_with(&m.path))
}

pub struct Engine {
    pins: Arc<Pins>,
    child: Mutex<Option<Child>>,
    #[cfg(feature = "embedded-engine")]
    embedded: Mutex<Option<hanzo_cli::EmbeddedServerHandle>>,
    running_embedded: AtomicBool,
    embedded_models: StdMutex<Vec<String>>,
    /// Exact model IDs reported by the running child/embedded `hanzo-engine` via `GET /v1/models`.
    served_models: StdMutex<Vec<String>>,
    child_pid: StdMutex<Option<u32>>,
    port: StdMutex<Option<u16>>,
    active_model: StdMutex<Option<String>>,
    daemon_started: Instant,
    engine_started: StdMutex<Option<Instant>>,
    last_used: StdMutex<Instant>,
    reaper_active: StdMutex<bool>,
    logs: Arc<LogBuffer>,
    metrics: LocalMetrics,
    cached_engine_version: StdMutex<Option<String>>,
    pulls: Arc<local_models::PullManager>,
    /// The organisation's loaded model, for when none is loaded here.
    pub(crate) org: crate::org::Org,
    /// What the engine that last came up was started with.
    ran: StdMutex<Option<Ran>>,
    /// True while explicitly unloaded for maintenance/upgrade so the autostart supervisor
    /// keeps `:36900` offline without requiring operators to stop `hanzod` (Quasar/SQL/IAM/S3).
    maintenance_paused: AtomicBool,
    /// Bumped by every start/unload/reload *before* it waits for `lifecycle`. A start captures
    /// the value once it holds the lock and aborts (terminate + reap) when it changes, so a
    /// cancel can never be lost to a start that began after it, and is never left set.
    epoch: AtomicU64,
    /// Serializes all lifecycle mutations (`start_model`, `unload`, `reload`, `autostart`) so
    /// concurrent operator requests and supervisor ticks cannot race.
    lifecycle: Mutex<()>,
    /// Monotonic generation incremented on every engine spawn/reload.
    generation: AtomicU64,
    /// The hint the running engine was launched with; a reload without one reuses it (the
    /// served model id alone may not resolve, e.g. a model given by path).
    launch_hint: StdMutex<Option<String>>,
    /// Restarts owed after a failure, and their backoff.
    recovery: StdMutex<recovery::Recovery>,
    reload_count: AtomicU64,
    last_exit_code: StdMutex<Option<i32>>,
    /// One record per generation (HIP-1479).
    attest: crate::attest::Attestor,
    /// What the engine measured of the model it loaded, as `GET /v1/engine/identity` serves it.
    identity: StdMutex<Option<Known>>,
    /// Moves whenever the engine's state can have changed under the same generation (a
    /// forwarded request that is not a generation or a read); a `Known` read under another
    /// epoch is not served.
    identity_epoch: AtomicU64,
    /// Declarative bare-metal multi-engine supervisor (`NodeEngineSpec`).
    managed_pool: Arc<ManagedEnginePool>,
    /// Optional attached HA subsystem providing signed Quasar `/v1/ha/config/engines/<node>` specs.
    ha_source: StdMutex<Option<Arc<crate::ha::Ha>>>,
    /// Admission to the engine: requests hold a flight while it serves them, and a lifecycle
    /// change closes the gate and waits for them to end before it stops the engine.
    gate: Arc<swap::Gate>,
    /// What holds the lease on the GPU (the `lifecycle` lock) and what waits for it.
    lease: StdMutex<Option<swap::Holder>>,
    queued: AtomicUsize,
    /// The plan a swap is bringing up, until it is verified and persisted: merged over
    /// `engine` in `hanzod.json` wherever the engine is launched.
    staged: StdMutex<Option<Value>>,
    last_swap: StdMutex<Option<Value>>,
}

/// The identity read from the engine on `port` at `generation`, under `epoch`.
struct Known {
    port: u16,
    generation: u64,
    epoch: u64,
    identity: crate::attest::Identity,
}

impl Engine {
    pub fn new(pins: Arc<Pins>) -> Engine {
        Self::with_pull_manager(pins, Arc::new(local_models::PullManager::new()))
    }

    pub fn with_pull_manager(pins: Arc<Pins>, pulls: Arc<local_models::PullManager>) -> Engine {
        let logs = Arc::new(LogBuffer::default());
        logs.push(
            "INFO",
            format!(
                "hanzod {} engine manager initialized",
                env!("CARGO_PKG_VERSION")
            ),
        );
        let managed_pool = Arc::new(ManagedEnginePool::new(Arc::clone(&logs)));
        Engine {
            pins,
            child: Mutex::new(None),
            #[cfg(feature = "embedded-engine")]
            embedded: Mutex::new(None),
            running_embedded: AtomicBool::new(false),
            embedded_models: StdMutex::new(Vec::new()),
            served_models: StdMutex::new(Vec::new()),
            child_pid: StdMutex::new(None),
            port: StdMutex::new(None),
            active_model: StdMutex::new(None),
            daemon_started: Instant::now(),
            engine_started: StdMutex::new(None),
            last_used: StdMutex::new(Instant::now()),
            reaper_active: StdMutex::new(false),
            logs,
            metrics: LocalMetrics::default(),
            cached_engine_version: StdMutex::new(None),
            pulls,
            org: crate::org::Org::default(),
            maintenance_paused: AtomicBool::new(false),
            ran: StdMutex::new(None),
            epoch: AtomicU64::new(0),
            lifecycle: Mutex::new(()),
            generation: AtomicU64::new(0),
            launch_hint: StdMutex::new(None),
            recovery: StdMutex::default(),
            reload_count: AtomicU64::new(0),
            last_exit_code: StdMutex::new(None),
            attest: crate::attest::Attestor::new(crate::paths::data().join("attest")),
            identity: StdMutex::new(None),
            identity_epoch: AtomicU64::new(0),
            managed_pool,
            ha_source: StdMutex::new(None),
            gate: Arc::new(swap::Gate::default()),
            lease: StdMutex::new(None),
            queued: AtomicUsize::new(0),
            staged: StdMutex::new(None),
            last_swap: StdMutex::new(None),
        }
    }

    /// Attach the local HA subsystem so declarative `NodeEngineSpec`s stored via
    /// Pure-PQ authenticated `/v1/ha/config/engines/<node>` reconcile automatically.
    pub fn attach_ha(&self, ha: Arc<crate::ha::Ha>) {
        *self.ha_source.lock().unwrap() = Some(ha);
    }

    /// Reconcile a validated declarative `NodeEngineSpec` against bare-metal managed processes.
    pub async fn reconcile_declarative_spec(
        &self,
        spec: NodeEngineSpec,
        source: &str,
    ) -> Result<ReconcileReport, String> {
        self.managed_pool.reconcile(spec, source).await
    }

    /// Pull the authoritative `NodeEngineSpec` from Quasar `/v1/ha/config/engines/<node>`
    /// (when attached) or fall back to local `hanzod.json` (`engine_spec` / `engines[]`),
    /// and reconcile without disturbing unrelated host processes.
    pub async fn reconcile_from_configured_sources(&self) {
        let ha = self.ha_source.lock().unwrap().clone();
        if let Some(ha) = ha {
            let node_id = ha.local_node_id();
            if let Some(spec) = ha.node_engine_spec(&node_id).await {
                if let Err(e) = self.managed_pool.reconcile(spec, "ha-config").await {
                    self.logs.push(
                        "WARN",
                        format!("declarative engine spec reconcile from ha-config failed: {e}"),
                    );
                }
                return;
            }
        }
        let cfg = config();
        if let Some(res) = NodeEngineSpec::from_hanzod_config(&cfg) {
            match res {
                Ok(spec) => {
                    if let Err(e) = self.managed_pool.reconcile(spec, "hanzod.json").await {
                        self.logs.push(
                            "WARN",
                            format!("declarative engine spec reconcile from hanzod.json failed: {e}"),
                        );
                    }
                }
                Err(e) => {
                    self.logs.push(
                        "WARN",
                        format!("ignored invalid declarative engine_spec in hanzod.json: {e}"),
                    );
                }
            }
        }
    }

    /// True if an operator explicitly unloaded the engine for maintenance/upgrade.
    pub fn is_maintenance_paused(&self) -> bool {
        self.maintenance_paused.load(Ordering::Acquire)
    }

    /// Whether this engine serves now or is set to start: `hanzo-engine` running, or
    /// `engine.autostart` on and not paused for maintenance.
    pub fn live(&self) -> bool {
        let autostart = config()
            .pointer("/engine/autostart")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        self.port().is_some() || self.autostart_should_run(autostart)
    }

    /// True when the resident autostart supervisor is allowed to (re)start `hanzo-engine`.
    pub fn autostart_should_run(&self, config_autostart: bool) -> bool {
        config_autostart && !self.is_maintenance_paused()
    }

    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    pub fn reload_count(&self) -> u64 {
        self.reload_count.load(Ordering::Relaxed)
    }

    pub fn last_exit_code(&self) -> Option<i32> {
        *self.last_exit_code.lock().unwrap()
    }

    /// The private port the managed `hanzo-engine` child listens on, while running.
    pub fn port(&self) -> Option<u16> {
        *self.port.lock().unwrap()
    }

    /// True when this `hanzod` binary was compiled with `--features embedded-engine*`.
    pub fn is_embedded_build() -> bool {
        cfg!(feature = "embedded-engine")
    }

    /// True when the currently active engine instance is hosted in-process inside `hanzod`.
    pub fn is_running_embedded(&self) -> bool {
        self.running_embedded.load(Ordering::Acquire)
    }

    /// True when this start should run in-process rather than spawning an external `hanzo-engine`.
    fn should_use_embedded(&self, ecfg: &Value, bin_override: Option<&PathBuf>) -> bool {
        if !Self::is_embedded_build() || bin_override.is_some() {
            return false;
        }
        if std::env::var("HANZOD_ENGINE_EXTERNAL").as_deref() == Ok("1") {
            return false;
        }
        ecfg.get("bin")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .is_none()
    }

    /// Verify whether the managed child or in-process embedded engine is still alive and clear stale state on exit.
    pub async fn refresh_liveness(&self) -> Option<u16> {
        #[cfg(feature = "embedded-engine")]
        {
            let mut slot = self.embedded.lock().await;
            if let Some(handle) = slot.as_ref() {
                if handle.is_finished() {
                    let finished = slot.take();
                    drop(slot);
                    if let Some(h) = finished {
                        if let Err(err) = h.stop().await {
                            self.logs.push(
                                "WARN",
                                format!("embedded hanzo-engine exited with error: {err}"),
                            );
                        } else {
                            self.logs
                                .push("WARN", "embedded hanzo-engine task exited unexpectedly");
                        }
                    }
                    *self.port.lock().unwrap() = None;
                    *self.child_pid.lock().unwrap() = None;
                    *self.active_model.lock().unwrap() = None;
                    self.embedded_models.lock().unwrap().clear();
                    self.served_models.lock().unwrap().clear();
                    *self.engine_started.lock().unwrap() = None;
                    self.running_embedded.store(false, Ordering::Release);
                    return None;
                }
                let live_models = handle.models();
                if !live_models.is_empty() {
                    *self.embedded_models.lock().unwrap() = live_models;
                }
                return self.port();
            }
        }
        let exited = {
            let mut slot = self.child.lock().await;
            match slot.as_mut().map(|c| c.try_wait()) {
                Some(Ok(None)) => None,
                Some(Ok(Some(status))) => {
                    *slot = None;
                    Some(status.code())
                }
                Some(Err(_)) => {
                    *slot = None;
                    Some(None)
                }
                None => None,
            }
        };
        if let Some(code) = exited {
            // An exit during a start is that start's failure, counted by whoever asked for it.
            if self.port().is_some() {
                self.fell();
            }
            *self.port.lock().unwrap() = None;
            *self.child_pid.lock().unwrap() = None;
            *self.active_model.lock().unwrap() = None;
            self.embedded_models.lock().unwrap().clear();
            self.served_models.lock().unwrap().clear();
            *self.engine_started.lock().unwrap() = None;
            self.running_embedded.store(false, Ordering::Release);
            *self.last_exit_code.lock().unwrap() = code;
            self.logs.push(
                "WARN",
                format!("hanzo-engine child exited and reaped (code={code:?})"),
            );
        }
        self.port()
    }

    /// The serving engine is gone without being asked to go.
    fn fell(&self) {
        let model = self
            .launch_hint
            .lock()
            .unwrap()
            .clone()
            .or_else(|| self.active_model_id());
        self.recovery.lock().unwrap().fell(Instant::now(), model);
    }

    /// Why the engine on `port` says it cannot serve: alive, `/health` `engine_unresponsive`.
    async fn unresponsive(port: u16) -> Option<String> {
        let req = Request {
            method: "GET".into(),
            target: "/health".into(),
            headers: vec![],
            body: vec![],
        };
        let reply = tokio::time::timeout(
            Duration::from_secs(5),
            fetch(([127, 0, 0, 1], port).into(), &req),
        )
        .await
        .ok()?
        .ok()?;
        let body: Value = serde_json::from_slice(&reply.body).ok()?;
        (body["status"] == "engine_unresponsive").then(|| {
            body["engine"]["detail"]
                .as_str()
                .unwrap_or("no detail")
                .to_string()
        })
    }

    /// Stops a child that is alive and cannot serve, so it is no longer listed and can be
    /// started again.
    async fn stop_unresponsive(&self) {
        let Some(port) = self.port() else { return };
        if Self::unresponsive(port).await.is_none() {
            return;
        }
        let _lease = self.lease("recover", "hanzod").await;
        // The lease may have waited out a reload: ask the engine that serves now.
        if self.port() != Some(port) || self.child.lock().await.is_none() {
            return;
        }
        let Some(why) = Self::unresponsive(port).await else {
            return;
        };
        self.logs.push(
            "ERROR",
            format!("hanzo-engine on port {port} is unresponsive ({why}); stopping it"),
        );
        self.fell();
        self.unload_locked(false).await;
    }

    pub fn active_model_id(&self) -> Option<String> {
        self.active_model.lock().unwrap().clone()
    }

    /// All currently loaded model IDs (directly from in-process engine state when embedded,
    /// or the active managed model ID when running an external child process).
    pub fn loaded_model_ids(&self) -> Vec<String> {
        let embedded = self.embedded_models.lock().unwrap();
        if !embedded.is_empty() {
            return embedded.clone();
        }
        drop(embedded);
        self.active_model_id().into_iter().collect()
    }

    /// The models in memory now, by the engine's own `GET /v1/models`: id, what each
    /// accepts, and the bytes its memory lease holds. Empty when no engine answers.
    pub async fn loaded(&self) -> Vec<Value> {
        let Some(port) = self.port() else {
            return Vec::new();
        };
        let req = Request {
            method: "GET".into(),
            target: "/v1/models".into(),
            headers: vec![],
            body: vec![],
        };
        let list = match tokio::time::timeout(
            Duration::from_secs(5),
            fetch(([127, 0, 0, 1], port).into(), &req),
        )
        .await
        {
            Ok(Ok(r)) if r.status == 200 => serde_json::from_slice(&r.body).unwrap_or(Value::Null),
            _ => return Vec::new(),
        };
        // An embedded engine leases under hanzod's own pid.
        let pid = self
            .child_pid
            .lock()
            .unwrap()
            .unwrap_or_else(std::process::id);
        let mut leases = crate::memory_admission::active_leases_at(
            &crate::memory_admission::default_ledger_path(),
        )
        .unwrap_or_default();
        leases.retain(|l| l.pid == pid && !l.model_id.starts_with("job:"));
        loaded_entries(&list, &leases)
    }

    /// Touch activity timestamp so the idle reaper delays unload.
    pub fn touch(&self) {
        *self.last_used.lock().unwrap() = Instant::now();
    }

    /// The catalog model to serve (backward-compatible helper used by `catalog.rs`).
    pub fn model(&self) -> Option<&'static Entry> {
        let hub = catalog::hub();
        let on_disk = |e: &&Entry| catalog::installed(&hub, e).is_some();
        config()
            .get("engine")
            .and_then(|c| c.get("model")?.as_str().and_then(catalog::find))
            .filter(on_disk)
            .or_else(|| {
                let mem = catalog::memory();
                catalog::MODELS
                    .iter()
                    .rev()
                    .filter(on_disk)
                    .find(|m| mem >= m.memory << 30)
                    .or_else(|| catalog::MODELS.iter().find(on_disk))
            })
    }

    /// Resolve a launch spec from an explicit model hint, configured `engine.model`,
    /// catalog installed models, or discovered local models (`~/.hanzo/models` / HF cache).
    pub fn resolve_launch_spec(&self, hint: Option<&str>) -> Option<ModelLaunchSpec> {
        let hub = catalog::hub();
        if let Some(id) = hint.filter(|s| !s.trim().is_empty()) {
            if let Some(e) = catalog::find(id) {
                if catalog::installed(&hub, e).is_some() {
                    return Some(ModelLaunchSpec::Catalog(e));
                }
            }
            if let Some(m) = local_models::find(id) {
                return Some(ModelLaunchSpec::Local(m));
            }
            let p = PathBuf::from(id);
            if p.exists() {
                let is_gguf = p.is_file() && p.extension().and_then(|e| e.to_str()) == Some("gguf");
                let (dir, gguf_file) = if is_gguf {
                    (
                        p.parent().unwrap_or(&p).to_path_buf(),
                        p.file_name().and_then(|s| s.to_str()).map(str::to_owned),
                    )
                } else {
                    (p.clone(), None)
                };
                let model_id = p
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or(id)
                    .to_string();
                return Some(ModelLaunchSpec::Local(LocalModel {
                    title: local_models::derive_title(&model_id),
                    is_drafter: local_models::is_drafter_model(&model_id, None),
                    id: model_id,
                    object: "model",
                    created: 0,
                    owned_by: "local".into(),
                    path: dir,
                    gguf_file,
                    repo: None,
                    format: if is_gguf { "gguf" } else { "safetensors" },
                    model_type: "llm",
                    architecture: None,
                    quantization: None,
                    size_bytes: 0,
                    source: "hanzo",
                    runtime: "hanzo-engine",
                    loaded: false,
                }));
            }
            return None;
        }

        // Configured `engine.model` in hanzod.json.
        if let Some(cfg_id) = config()
            .get("engine")
            .and_then(|c| c.get("model")?.as_str())
            .map(str::to_owned)
        {
            if let Some(spec) = self.resolve_launch_spec(Some(&cfg_id)) {
                return Some(spec);
            }
        }

        // Installed catalog model.
        if let Some(e) = self.model() {
            return Some(ModelLaunchSpec::Catalog(e));
        }

        // Fallback to best compatible local GGUF or non-MLX safetensors LLM.
        let discovered = local_models::discover();
        discovered
            .iter()
            .find(|m| m.format == "gguf" && m.model_type == "llm")
            .or_else(|| {
                discovered
                    .iter()
                    .find(|m| m.format == "safetensors" && m.model_type == "llm")
            })
            .or_else(|| discovered.iter().find(|m| m.format == "gguf"))
            .cloned()
            .map(ModelLaunchSpec::Local)
    }

    /// Choose `id`, persist it, and move a running engine onto it.
    pub async fn select(&self, id: &str) -> io::Result<()> {
        persist_field("engine", "model", json!(id))?;
        if self.port().is_some() {
            self.start_model(Some(id)).await?;
        }
        Ok(())
    }

    /// Start (or restart) `hanzo-engine` on the specified or default model.
    pub async fn start_model(&self, model_hint: Option<&str>) -> io::Result<u16> {
        let _lease = self.lease("load", "operator").await;
        // An explicit operator start is the one thing that lifts a maintenance pause.
        self.maintenance_paused.store(false, Ordering::Release);
        if let Some(hint) = model_hint.map(str::trim).filter(|s| !s.is_empty()) {
            if let Some(port) = self.refresh_liveness().await {
                let live_handle = self.is_running_embedded() || self.child.lock().await.is_some();
                if live_handle {
                    let mut served = self.served_models.lock().unwrap().clone();
                    for id in self.embedded_models.lock().unwrap().iter() {
                        if !served.iter().any(|s| s == id) {
                            served.push(id.clone());
                        }
                    }
                    if let Some(matched) = served_model_matches_hint(&served, hint) {
                        *self.active_model.lock().unwrap() = Some(matched.clone());
                        *self.last_used.lock().unwrap() = Instant::now();
                        self.logs.push(
                            "INFO",
                            format!(
                                "instant zero-restart switch to `{matched}` inside running hanzo-engine on port {port}"
                            ),
                        );
                        return Ok(port);
                    }
                }
            }
        }
        let _shut = self.drain_default().await?;
        self.start_model_locked(model_hint, None, None, Self::start_timeout())
            .await
    }

    /// Internal serialized startup implementation supporting explicit binary/spec/timeout
    /// injection for process-level lifecycle tests without environment switches. An engine that
    /// came up has its identity read before the lock is released, so `GET /v1/engine/identity`
    /// answers from what was measured at this load.
    async fn start_model_locked(
        &self,
        model_hint: Option<&str>,
        bin_override: Option<PathBuf>,
        spec_override: Option<ModelLaunchSpec>,
        startup_timeout: Duration,
    ) -> io::Result<u16> {
        let port = self
            .launch_admitted(model_hint, bin_override.clone(), spec_override.clone(), startup_timeout)
            .await?;
        let mut plan = self.plan();
        plan.hint = model_hint.map(str::to_owned).or(plan.hint);
        *self.ran.lock().unwrap() = Some(Ran { plan, bin: bin_override, spec: spec_override });
        if let Err(why) = self.read_identity(port).await {
            self.logs.push("WARN", format!("hanzo-engine identity not read at load: {}", why.reason()));
        }
        self.recovery.lock().unwrap().ready(Instant::now());
        Ok(port)
    }

    async fn launch_locked(
        &self,
        model_hint: Option<&str>,
        bin_override: Option<PathBuf>,
        spec_override: Option<ModelLaunchSpec>,
        startup_timeout: Duration,
    ) -> io::Result<u16> {
        let my_epoch = self.epoch.load(Ordering::Acquire);
        self.unload_locked(false).await;

        let ecfg = self.engine_config();

        if self.should_use_embedded(&ecfg, bin_override.as_ref()) {
            return self
                .start_embedded_locked(model_hint, spec_override, &ecfg, my_epoch, startup_timeout)
                .await;
        }

        let (bin, skip_pin_check) = match bin_override {
            Some(p) => (p, true),
            None => {
                let p = ecfg
                    .get("bin")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(PathBuf::from)
                    .filter(|p| p.is_file())
                    .or_else(|| proc::find("hanzo-engine"))
                    .ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::NotFound,
                            "hanzo-engine (Hanzo Engine) is not installed",
                        )
                    })?;
                (p, false)
            }
        };
        proc::owned_by_us_alone(&bin)?;
        if !skip_pin_check {
            if let Err(why) = self.pins.verify("hanzo-engine", &bin) {
                let strict = std::env::var("HANZOD_STRICT_PINS").as_deref() == Ok("1");
                let home = dirs::home_dir().unwrap_or_default();
                let in_user_bin = bin.starts_with(paths::bin())
                    || bin.starts_with(home.join(".local").join("bin"));
                if strict || !in_user_bin {
                    self.logs
                        .push("ERROR", format!("refused hanzo-engine: {why}"));
                    return Err(proc::refuse(why));
                }
                self.logs.push(
                    "WARN",
                    format!(
                        "local user-owned hanzo-engine differs from compiled pin ({why}); proceeding"
                    ),
                );
            }
        }

        let spec = match spec_override {
            Some(s) => s,
            None => self.resolve_launch_spec(model_hint).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    "no compatible local model found; pull one via POST /v1/engine/catalog/pull or place weights in /data/models",
                )
            })?,
        };
        if !skip_pin_check {
            if !crate::capacity::gpu_allowed() {
                let why = "ERR_GPU_OFFLINE: the node capacity policy has the GPU offline; PUT /v1/node/capacity turns it on";
                self.logs.push("WARN", format!("refused hanzo-engine start: {why}"));
                return Err(io::Error::other(why));
            }
            crate::memory_admission::publish_ceiling()?;
        }

        let bind_host = if skip_pin_check {
            "127.0.0.1"
        } else {
            ecfg.get("bind_host")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("127.0.0.1")
        };
        let port = if skip_pin_check {
            proc::free_port()?
        } else {
            match ecfg
                .get("port")
                .and_then(|v| v.as_u64())
                .and_then(|p| u16::try_from(p).ok())
                .filter(|&p| p > 0)
            {
                Some(cfg_port) => cfg_port,
                None => proc::free_port()?,
            }
        };
        let launch_args = spec.args_with_hint(bind_host, port, &ecfg, model_hint);
        let probe_generation = ecfg
            .get("generation_probe")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        self.logs.push(
            "INFO",
            format!(
                "starting hanzo-engine on {bind_host}:{port} with model `{}`",
                spec.id()
            ),
        );

        let home = dirs::home_dir().unwrap_or_default();
        let default_path = format!(
            "{}:{}:/usr/local/cuda/bin:/opt/rocm/bin:/usr/local/bin:/usr/bin:/bin",
            paths::bin().display(),
            home.join(".local").join("bin").display(),
        );
        let default_ld = [
            "/usr/local/cuda/targets/sbsa-linux/lib",
            "/usr/local/cuda/lib64",
            "/opt/rocm/core-7.13/lib",
            "/opt/rocm/lib",
        ]
        .into_iter()
        .filter(|p| std::path::Path::new(p).is_dir())
        .collect::<Vec<_>>()
        .join(":");

        let active_profile = paths::data().join("profiles").join("active.json");
        let ledger_path = crate::memory_admission::default_ledger_path();
        let mut cmd = proc::bg_tokio_cmd(&bin);
        cmd.args(&launch_args)
            .env_clear()
            .env("PATH", std::env::var("PATH").unwrap_or(default_path))
            .env("HOME", &home)
            .env("HF_HUB_OFFLINE", "1")
            .env("HANZO_MEMORY_ADMISSION_PATH", &ledger_path);
        if let Ok(ld) = std::env::var("LD_LIBRARY_PATH") {
            if !ld.is_empty() {
                let merged = if default_ld.is_empty() {
                    ld
                } else {
                    format!("{default_ld}:{ld}")
                };
                cmd.env("LD_LIBRARY_PATH", merged);
            } else if !default_ld.is_empty() {
                cmd.env("LD_LIBRARY_PATH", &default_ld);
            }
        } else if !default_ld.is_empty() {
            cmd.env("LD_LIBRARY_PATH", &default_ld);
        }
        if std::path::Path::new("/usr/local/cuda").is_dir() {
            cmd.env("CUDA_HOME", "/usr/local/cuda");
        }
        if std::path::Path::new("/opt/rocm").is_dir() {
            cmd.env("ROCBLAS_USE_HIPBLASLT", "1");
            cmd.env("HSA_XNACK", "1");
        }
        cmd.envs(
            ENGINE_ENV_PASSTHROUGH
                .iter()
                .filter_map(|k| std::env::var_os(k).map(|v| (*k, v))),
        );
        if let Some(env_map) = ecfg.get("env").and_then(|v| v.as_object()) {
            for (k, v) in env_map {
                if let Some(s) = v.as_str() {
                    cmd.env(k, s);
                }
            }
        }
        if active_profile.is_file() {
            self.logs.push(
                "INFO",
                format!(
                    "applying active optimization profile {}",
                    active_profile.display()
                ),
            );
            cmd.env("HANZO_OPT_PROFILE", &active_profile);
        }
        let mut child = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;

        let pid = child.id();
        if let Some(stdout) = child.stdout.take() {
            let logs = self.logs.clone();
            tokio::spawn(async move {
                let mut lines = BufReader::new(stdout).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    logs.push("ENGINE", line);
                }
            });
        }
        // Why an engine that ends before it is ready says it did: its refusal for want of
        // memory, else the last error it wrote.
        let refusal = child.stderr.take().map(|stderr| {
            let logs = self.logs.clone();
            tokio::spawn(async move {
                let mut refusal = None;
                let mut error = None;
                let mut lines = BufReader::new(stderr).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    if let Some(at) = line.find(crate::memory_admission::DENIED) {
                        refusal = Some(line[at..].to_string());
                    } else if !line.trim().is_empty()
                        && (line.contains("rror") || !error.as_deref().is_some_and(is_error))
                    {
                        error = Some(line.trim().to_string());
                    }
                    logs.push("ENGINE", line);
                }
                refusal.or(error)
            })
        });

        {
            *self.child.lock().await = Some(child);
        }
        let gen = self.generation.fetch_add(1, Ordering::AcqRel) + 1;
        *self.cached_engine_version.lock().unwrap() = None;

        // Poll generation readiness up to startup_timeout, but:
        // 1. Cancel promptly (<=250ms) if an operator calls unload/reload during startup.
        // 2. Fail fast and reap immediately if the child exits early (no `<defunct>` zombie).
        // 3. Require both `/health` 200 AND a live 1-token generation probe on `/v1/chat/completions`
        //    (not `/health` or `/models` alone).
        let deadline = Instant::now() + startup_timeout;
        let mut up = false;
        let mut ready_models: Vec<String> = Vec::new();
        let mut cancelled = false;
        let mut early_exit: Option<Option<i32>> = None;
        while Instant::now() < deadline {
            if self.epoch.load(Ordering::Acquire) != my_epoch {
                cancelled = true;
                break;
            }
            {
                let mut slot = self.child.lock().await;
                let Some(c) = slot.as_mut() else {
                    // Whoever asked first whether it lives has reaped it.
                    early_exit = Some(*self.last_exit_code.lock().unwrap());
                    break;
                };
                if let Ok(Some(status)) = c.try_wait() {
                    *slot = None;
                    early_exit = Some(status.code());
                    break;
                }
            }
            if let Some(models) = probe_generation_ready(port, spec.is_llm(), probe_generation).await {
                if self.epoch.load(Ordering::Acquire) != my_epoch {
                    cancelled = true;
                    break;
                }
                ready_models = models;
                up = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }

        if !up {
            // Failed-start / cancel rollback: always terminate & reap child and clear state.
            if let Some(mut c) = self.child.lock().await.take() {
                proc::terminate(&mut c, Duration::from_secs(2)).await;
            }
            *self.port.lock().unwrap() = None;
            *self.child_pid.lock().unwrap() = None;
            *self.active_model.lock().unwrap() = None;
            self.served_models.lock().unwrap().clear();
            *self.engine_started.lock().unwrap() = None;

            if cancelled {
                self.logs.push(
                    "INFO",
                    format!("hanzo-engine startup cancelled cleanly (generation={gen})"),
                );
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "hanzo-engine startup cancelled by lifecycle operation",
                ));
            }
            if let Some(code) = early_exit {
                *self.last_exit_code.lock().unwrap() = code;
                self.logs.push(
                    "ERROR",
                    format!(
                        "hanzo-engine exited before becoming generation-ready on port {port} (generation={gen}, code={code:?})"
                    ),
                );
                let refusal = match refusal {
                    Some(said) => tokio::time::timeout(Duration::from_secs(2), said).await,
                    None => Ok(Ok(None)),
                };
                return Err(not_started(refusal.ok().and_then(Result::ok).flatten().unwrap_or_else(
                    || format!("hanzo-engine exited before becoming healthy (code={code:?}); check GET /v1/engine/logs"),
                )));
            }
            self.logs.push(
                "ERROR",
                format!(
                    "hanzo-engine failed generation readiness on port {port} (generation={gen})"
                ),
            );
            return Err(io::Error::other(
                "the engine did not come up; check GET /v1/engine/logs",
            ));
        }

        *self.port.lock().unwrap() = Some(port);
        *self.child_pid.lock().unwrap() = pid;
        *self.launch_hint.lock().unwrap() = model_hint.map(str::to_owned);
        *self.active_model.lock().unwrap() = Some(spec.id().to_string());
        *self.served_models.lock().unwrap() = ready_models;
        *self.engine_started.lock().unwrap() = Some(Instant::now());
        *self.last_used.lock().unwrap() = Instant::now();
        self.logs.push(
            "INFO",
            format!(
                "hanzo-engine ready on {bind_host}:{port} serving `{}` (generation={gen})",
                spec.id()
            ),
        );
        Ok(port)
    }

    #[cfg(feature = "embedded-engine")]
    async fn start_embedded_locked(
        &self,
        model_hint: Option<&str>,
        spec_override: Option<ModelLaunchSpec>,
        ecfg: &Value,
        my_epoch: u64,
        startup_timeout: Duration,
    ) -> io::Result<u16> {
        let config_file = config_file_for_launch(ecfg, model_hint)
            .filter(|p| !config_file_local_weights_missing(p));

        let spec = match spec_override {
            Some(s) => Some(s),
            None => self.resolve_launch_spec(model_hint),
        };
        if spec.is_none() && config_file.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "no compatible local model found; pull one via POST /v1/engine/catalog/pull or configure engine.config_file",
            ));
        }

        if !crate::capacity::gpu_allowed() {
            let why = "ERR_GPU_OFFLINE: the node capacity policy has the GPU offline; PUT /v1/node/capacity turns it on";
            self.logs
                .push("WARN", format!("refused embedded hanzo-engine start: {why}"));
            return Err(io::Error::other(why));
        }
        crate::memory_admission::publish_ceiling()?;

        let bind_host = ecfg
            .get("bind_host")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("127.0.0.1");
        let port = match ecfg
            .get("port")
            .and_then(|v| v.as_u64())
            .and_then(|p| u16::try_from(p).ok())
            .filter(|&p| p > 0)
        {
            Some(cfg_port) => cfg_port,
            None => proc::free_port()?,
        };

        let (label, is_llm, launch_args) = match (&spec, &config_file) {
            (_, Some(cfg)) => (
                spec.as_ref()
                    .map(|s| s.id().to_string())
                    .or_else(|| {
                        cfg.file_stem()
                            .and_then(|s| s.to_str())
                            .map(str::to_owned)
                    })
                    .unwrap_or_else(|| "from-config".to_string()),
                spec.as_ref().map_or(true, ModelLaunchSpec::is_llm),
                vec![
                    "from-config".into(),
                    "--file".into(),
                    cfg.to_string_lossy().to_string(),
                ],
            ),
            (Some(s), None) => (
                s.id().to_string(),
                s.is_llm(),
                s.per_model_args(bind_host, port, ecfg),
            ),
            (None, None) => unreachable!(),
        };

        let probe_generation = ecfg
            .get("generation_probe")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        let gen = self.generation.fetch_add(1, Ordering::AcqRel) + 1;
        *self.cached_engine_version.lock().unwrap() = Some(hanzo_cli::version().to_string());

        if std::env::var_os("HF_HUB_OFFLINE").is_none() {
            std::env::set_var("HF_HUB_OFFLINE", "1");
        }
        let active_profile = paths::data().join("profiles").join("active.json");
        if active_profile.is_file() {
            self.logs.push(
                "INFO",
                format!(
                    "applying active optimization profile {}",
                    active_profile.display()
                ),
            );
            std::env::set_var("HANZO_OPT_PROFILE", &active_profile);
        }
        if let Some(env_map) = ecfg.get("env").and_then(|v| v.as_object()) {
            for (k, v) in env_map {
                if let Some(s) = v.as_str() {
                    std::env::set_var(k, s);
                }
            }
        }

        self.logs.push(
            "INFO",
            format!(
                "starting embedded hanzo-engine in-process on {bind_host}:{port} with `{label}` (generation={gen})"
            ),
        );

        let argv: Vec<String> = std::iter::once("hanzo-engine".to_string())
            .chain(launch_args)
            .collect();
        let deadline = Instant::now() + startup_timeout;

        let handle = match tokio::time::timeout(startup_timeout, hanzo_cli::serve_from_args(argv))
            .await
        {
            Ok(Ok(h)) => h,
            Ok(Err(err)) => {
                self.logs.push(
                    "ERROR",
                    format!("embedded hanzo-engine failed to start (generation={gen}): {err:#}"),
                );
                return Err(not_started(format!(
                    "embedded hanzo-engine failed to start: {err:#}"
                )));
            }
            Err(_) => {
                self.logs.push(
                    "ERROR",
                    format!(
                        "embedded hanzo-engine timed out starting on {bind_host}:{port} (generation={gen})"
                    ),
                );
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "embedded hanzo-engine timed out starting; check GET /v1/engine/logs",
                ));
            }
        };

        if self.epoch.load(Ordering::Acquire) != my_epoch {
            let _ = handle.stop().await;
            self.logs.push(
                "INFO",
                format!("embedded hanzo-engine startup cancelled cleanly (generation={gen})"),
            );
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "hanzo-engine startup cancelled by lifecycle operation",
            ));
        }

        let bound_port = handle.port();
        let live_models = handle.models();
        let active_id = handle
            .default_model_id()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| label.clone());

        let mut up = false;
        let mut ready_models: Vec<String> = Vec::new();
        let mut cancelled = false;
        while Instant::now() < deadline {
            if self.epoch.load(Ordering::Acquire) != my_epoch {
                cancelled = true;
                break;
            }
            if handle.is_finished() {
                break;
            }
            if let Some(models) = probe_generation_ready(bound_port, is_llm, probe_generation).await {
                if self.epoch.load(Ordering::Acquire) != my_epoch {
                    cancelled = true;
                    break;
                }
                ready_models = models;
                up = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }

        if !up {
            let _ = handle.stop().await;
            *self.port.lock().unwrap() = None;
            *self.child_pid.lock().unwrap() = None;
            *self.active_model.lock().unwrap() = None;
            self.embedded_models.lock().unwrap().clear();
            self.served_models.lock().unwrap().clear();
            *self.engine_started.lock().unwrap() = None;
            self.running_embedded.store(false, Ordering::Release);
            if cancelled {
                self.logs.push(
                    "INFO",
                    format!("embedded hanzo-engine startup cancelled cleanly (generation={gen})"),
                );
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "hanzo-engine startup cancelled by lifecycle operation",
                ));
            }
            self.logs.push(
                "ERROR",
                format!(
                    "embedded hanzo-engine failed generation readiness on port {bound_port} (generation={gen})"
                ),
            );
            return Err(io::Error::other(
                "embedded engine did not become generation-ready; check GET /v1/engine/logs",
            ));
        }

        *self.embedded.lock().await = Some(handle);
        self.running_embedded.store(true, Ordering::Release);
        *self.port.lock().unwrap() = Some(bound_port);
        *self.child_pid.lock().unwrap() = Some(std::process::id());
        *self.launch_hint.lock().unwrap() = model_hint.map(str::to_owned);
        *self.active_model.lock().unwrap() = Some(active_id.clone());
        *self.embedded_models.lock().unwrap() = live_models;
        *self.served_models.lock().unwrap() = ready_models;
        *self.engine_started.lock().unwrap() = Some(Instant::now());
        *self.last_used.lock().unwrap() = Instant::now();
        self.logs.push(
            "INFO",
            format!(
                "embedded hanzo-engine ready in-process on {bind_host}:{bound_port} serving `{active_id}` (generation={gen})"
            ),
        );
        Ok(bound_port)
    }

    #[cfg(not(feature = "embedded-engine"))]
    async fn start_embedded_locked(
        &self,
        _model_hint: Option<&str>,
        _spec_override: Option<ModelLaunchSpec>,
        _ecfg: &Value,
        _my_epoch: u64,
        _startup_timeout: Duration,
    ) -> io::Result<u16> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "hanzod was built without `--features embedded-engine`",
        ))
    }

    /// Ensure `hanzo-engine` (in-process embedded or managed child) is running if not already alive.
    /// If a standalone `hanzo-engine` is already healthy on `127.0.0.1:36900`, reuse it.
    pub async fn ensure_native(&self, model_hint: Option<&str>) -> io::Result<u16> {
        // Reaps an engine that exited, so its failure is counted before another starts.
        self.refresh_liveness().await;
        // Check if embedded server or managed child is still alive on its port.
        if let Some(port) = self.port() {
            let alive = {
                #[cfg(feature = "embedded-engine")]
                let emb_alive = {
                    let guard = self.embedded.lock().await;
                    guard.as_ref().is_some_and(|h| !h.is_finished())
                };
                #[cfg(not(feature = "embedded-engine"))]
                let emb_alive = false;
                if emb_alive {
                    true
                } else {
                    let mut guard = self.child.lock().await;
                    matches!(guard.as_mut().map(|c| c.try_wait()), Some(Ok(None)))
                }
            };
            if alive {
                self.touch();
                return Ok(port);
            }
            *self.port.lock().unwrap() = None;
            *self.child_pid.lock().unwrap() = None;
            *self.active_model.lock().unwrap() = None;
            self.embedded_models.lock().unwrap().clear();
            *self.engine_started.lock().unwrap() = None;
            self.running_embedded.store(false, Ordering::Release);
        }
        if let Some(port) = probe_standalone_engine().await {
            self.touch();
            return Ok(port);
        }
        self.start_auto(model_hint).await
    }

    /// Start on behalf of inference demand. Queues behind any operator transition and never
    /// lifts a maintenance pause.
    async fn start_auto(&self, model_hint: Option<&str>) -> io::Result<u16> {
        let _lease = self.lease("start", "demand").await;
        if self.is_maintenance_paused() {
            return Err(io::Error::other(
                "hanzo-engine is paused for maintenance; POST /v1/engine/reload or /v1/engine/load resumes it",
            ));
        }
        if let Some(port) = self.port() {
            return Ok(port);
        }
        let (wait, owed) = {
            let recovery = self.recovery.lock().unwrap();
            (recovery.wait(Instant::now()), recovery.owed().is_some())
        };
        if let Some(left) = wait {
            return Err(io::Error::other(format!(
                "hanzo-engine keeps failing; the next start is in {}s",
                left.as_secs().max(1)
            )));
        }
        let started = self
            .start_model_locked(model_hint, None, None, Self::start_timeout())
            .await;
        if owed {
            self.count_failed_start(&started);
        }
        started
    }

    fn count_failed_start(&self, started: &io::Result<u16>) {
        if let Err(e) = started {
            if e.kind() != io::ErrorKind::Interrupted {
                self.recovery.lock().unwrap().failed(Instant::now());
            }
        }
    }

    /// Report engine mode (`managed` | `standalone` | `idle`) and active loopback port for `/health`.
    pub async fn health_engine_summary(&self) -> (&'static str, Option<u16>) {
        if let Some(port) = self.port() {
            return ("managed", Some(port));
        }
        if let Some(port) = probe_standalone_engine().await {
            return ("standalone", Some(port));
        }
        ("idle", None)
    }

    /// Gracefully unload/stop the running `hanzo-engine` child without touching `hanzod`'s
    /// control-plane subsystems (Quasar, SQL HA proxy, IAM, storage). Never fails or 502s.
    pub async fn unload(&self) -> bool {
        self.unload_with_pause(false).await
    }

    /// Gracefully unload/stop `hanzo-engine` and optionally pause `spawn_autostart_supervisor`
    /// so operators can upgrade the `hanzo-engine` binary or run isolated GPU qualification
    /// without stopping `hanzod`. Signals bounded cancellation if a startup is in progress.
    pub async fn unload_with_pause(&self, pause_autostart: bool) -> bool {
        if pause_autostart {
            self.maintenance_paused.store(true, Ordering::Release);
        }
        // Abort any in-progress start (bounded by one 250ms poll) before taking the lock.
        self.epoch.fetch_add(1, Ordering::AcqRel);
        let _lease = self.lease("unload", "operator").await;
        *self.recovery.lock().unwrap() = Default::default();
        self.unload_locked(pause_autostart).await
    }

    async fn unload_locked(&self, pause_autostart: bool) -> bool {
        if pause_autostart {
            self.maintenance_paused.store(true, Ordering::Release);
        }
        let was_running = self.port().is_some();
        self.forget_identity();
        *self.port.lock().unwrap() = None;
        *self.child_pid.lock().unwrap() = None;
        *self.active_model.lock().unwrap() = None;
        self.embedded_models.lock().unwrap().clear();
        self.served_models.lock().unwrap().clear();
        *self.engine_started.lock().unwrap() = None;
        self.running_embedded.store(false, Ordering::Release);
        #[cfg(feature = "embedded-engine")]
        if let Some(handle) = self.embedded.lock().await.take() {
            self.logs.push(
                "INFO",
                format!(
                    "unloading model and stopping embedded hanzo-engine (maintenance_paused={pause_autostart})"
                ),
            );
            let _ = handle.stop().await;
            return true;
        }
        if let Some(mut c) = self.child.lock().await.take() {
            self.logs.push(
                "INFO",
                format!(
                    "unloading model and stopping hanzo-engine (maintenance_paused={pause_autostart})"
                ),
            );
            proc::terminate(&mut c, Duration::from_secs(10)).await;
            return true;
        }
        if pause_autostart {
            self.logs.push(
                "INFO",
                "hanzo-engine autostart paused for independent maintenance",
            );
        }
        was_running
    }

    /// Independently reload (upgrade/restart) `hanzo-engine` in place without restarting `hanzod`
    /// or interrupting Quasar, SQL HA proxy, IAM, or storage. Serialized under `lifecycle` lock
    /// so concurrent unload/reload/autostart ticks cannot interleave.
    pub async fn reload_model(&self, model_hint: Option<&str>) -> io::Result<u16> {
        self.reload_model_with(model_hint, None, None, Self::start_timeout())
            .await
    }

    async fn reload_model_with(
        &self,
        model_hint: Option<&str>,
        bin_override: Option<PathBuf>,
        spec_override: Option<ModelLaunchSpec>,
        startup_timeout: Duration,
    ) -> io::Result<u16> {
        let _lease = self.lease("reload", "operator").await;
        let prev_model = model_hint
            .map(str::to_owned)
            .or_else(|| self.launch_hint.lock().unwrap().clone())
            .or_else(|| self.active_model_id());
        let _shut = self.drain_default().await?;
        *self.recovery.lock().unwrap() = Default::default();
        let was = self.port().and_then(|_| self.ran.lock().unwrap().clone());
        self.unload_locked(false).await;
        self.maintenance_paused.store(false, Ordering::Release);
        *self.cached_engine_version.lock().unwrap() = None;
        self.logs.push(
            "INFO",
            format!(
                "reloading hanzo-engine independently (reload_count={})",
                self.reload_count() + 1
            ),
        );
        let started = self
            .start_model_locked(
                prev_model.as_deref(),
                bin_override,
                spec_override,
                startup_timeout,
            )
            .await;
        let port = match (started, was) {
            (Ok(port), _) => port,
            // Cancelled by an operator, or nothing ran before: nothing to bring back.
            (Err(e), was) => {
                return Err(match was {
                    Some(was) if e.kind() != io::ErrorKind::Interrupted => {
                        self.bring_back(was, e, startup_timeout).await
                    }
                    _ => e,
                })
            }
        };
        // Counted only when the new engine is generation-ready.
        self.reload_count.fetch_add(1, Ordering::Relaxed);
        Ok(port)
    }

    /// Starts what ran before a reload that failed, and says both in the reload's error.
    async fn bring_back(&self, was: Ran, why: io::Error, startup_timeout: Duration) -> io::Error {
        self.logs.push(
            "ERROR",
            format!("engine reload failed ({why}); starting the previous one"),
        );
        self.stage(&was.plan, Duration::from_secs(30));
        let back = self
            .start_model_locked(was.plan.hint.as_deref(), was.bin, was.spec, startup_timeout)
            .await;
        *self.staged.lock().unwrap() = None;
        let after = match back {
            Ok(_) => "the previous engine runs again".to_string(),
            Err(e) => format!("the previous engine did not come back: {e}"),
        };
        io::Error::new(why.kind(), format!("{why}; {after}"))
    }

    /// How long a start may take to become generation-ready (`engine.start_timeout_secs`, 240s).
    fn start_timeout() -> Duration {
        let secs = config()
            .get("engine")
            .and_then(|c| c.get("start_timeout_secs"))
            .and_then(|v| v.as_u64())
            .filter(|&n| n > 0)
            .unwrap_or(240);
        Duration::from_secs(secs)
    }

    /// Configured idle timeout (`0` disables idle unloading for resident server GPUs).
    fn configured_idle_timeout() -> Option<Duration> {
        match config()
            .get("engine")
            .and_then(|c| c.get("idle_timeout_secs"))
            .and_then(|v| v.as_u64())
        {
            Some(0) => None,
            Some(secs) => Some(Duration::from_secs(secs)),
            None => Some(IDLE_TIMEOUT),
        }
    }

    /// Start the idle reaper once per daemon lifetime (skips unload when `engine.idle_timeout_secs == 0`).
    pub fn spawn_idle_reaper(self: &Arc<Self>) {
        let mut active = self.reaper_active.lock().unwrap();
        if *active {
            return;
        }
        *active = true;
        let engine = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(30)).await;
                let _ = engine.managed_pool.reap_idle().await;
                let Some(timeout) = Self::configured_idle_timeout() else {
                    continue;
                };
                if engine.port().is_some() && engine.gate.inflight() == 0 {
                    let idle = engine.last_used.lock().unwrap().elapsed();
                    if idle >= timeout {
                        engine
                            .logs
                            .push("INFO", "hanzo-engine idle timeout reached; unloading");
                        engine.unload_with_pause(false).await;
                    }
                }
            }
        });
    }

    /// Supervise resident `hanzo-engine`: every ten seconds, [`Self::supervise`].
    pub fn spawn_autostart_supervisor(self: &Arc<Self>) {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            let engine = Arc::clone(self);
            tokio::spawn(async move {
                let ledger = crate::memory_admission::default_ledger_path();
                if let Err(e) = Arc::clone(&engine).watch_holders(ledger).await {
                    engine
                        .logs
                        .push("WARN", format!("admission holders are not watched: {e}"));
                }
            });
        }
        let engine = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                engine.supervise().await;
                tokio::time::sleep(Duration::from_secs(10)).await;
            }
        });
    }

    /// One supervisor pass. An engine that is unresponsive is stopped. One that failed is started
    /// again, at once and then with backoff; with `engine.autostart` true in `hanzod.json`,
    /// `engine.model` (e.g. `zen7-35b-a3b`) is also started whenever none runs. A maintenance
    /// pause and `memory_admission` are respected. While the node capacity policy has the GPU
    /// offline the managed engine is stopped and not started.
    async fn supervise(&self) {
        let ecfg = config().get("engine").cloned().unwrap_or_default();
        let autostart = ecfg
            .get("autostart")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if !crate::capacity::gpu_allowed() {
            if self.port().is_some() {
                self.logs.push(
                    "INFO",
                    "GPU offline by the node capacity policy; stopping hanzo-engine",
                );
                self.unload().await;
            }
        } else {
            self.stop_unresponsive().await;
            self.refresh_liveness().await;
            let (wait, owed) = {
                let recovery = self.recovery.lock().unwrap();
                (recovery.wait(Instant::now()), recovery.owed())
            };
            let wanted = autostart || owed.is_some();
            if wait.is_none() && self.autostart_should_run(wanted) {
                // Serialize under lifecycle lock and re-check maintenance_paused to prevent
                // TOCTOU respawn races with concurrent unload/reload operations.
                let _lease = self.lease("autostart", "hanzod").await;
                if self.autostart_should_run(wanted) && self.refresh_liveness().await.is_none() {
                    let model = owed.flatten().or_else(|| {
                        ecfg.get("model")
                            .and_then(|v| v.as_str())
                            .map(str::to_string)
                    });
                    let started = self
                        .start_model_locked(model.as_deref(), None, None, Self::start_timeout())
                        .await;
                    self.count_failed_start(&started);
                    if let Err(e) = started {
                        self.logs.push(
                            "WARN",
                            format!("resident hanzo-engine start failed ({e}); will retry"),
                        );
                    }
                }
            }
        }
        self.reconcile_from_configured_sources().await;
    }

    /// True if `requested` refers to `active` directly or via canonical Zen7/default aliases.
    pub fn matches_active_or_alias(active: &str, requested: &str) -> bool {
        if active.eq_ignore_ascii_case(requested) {
            return true;
        }
        let req_low = requested.trim().to_ascii_lowercase();
        if req_low == "default" {
            return true;
        }
        let act_low = active.to_ascii_lowercase();
        if act_low.contains("zen7") {
            let norm = req_low
                .strip_prefix("zenlm/")
                .or_else(|| req_low.strip_prefix("hanzo/"))
                .unwrap_or(&req_low);
            if act_low.contains("zen7-mini")
                && matches!(
                    norm,
                    "zen7-mini" | "zen-7-mini" | "zen7-mini-35b" | "zen7-mini-35b-a3b" | "zen/zen7-mini"
                )
            {
                return true;
            }
            if matches!(
                norm,
                "zen7"
                    | "zen-7"
                    | "zen7-35b"
                    | "zen7-35b-a3b"
                    | "zen7-coder"
                    | "zen7-cyber"
                    | "zen/zen7"
            ) {
                return true;
            }
        }
        false
    }

    /// Rewrite `"model"` in a JSON inference payload to a model ID the running `hanzo-engine`
    /// actually serves. When `hanzo-engine` runs via `from-config` (serving e.g. `zen7`,
    /// `zen7-coder`, `zen7-cyber`), preserve any directly served model or adapter verbatim and map
    /// checkpoint/alias hints (e.g. `zen7-35b-a3b-v2l-evo-nvfp4`, `zenlm/zen7`) to the served ID
    /// instead of overwriting with an unserved `active_model_id`.
    pub fn normalize_body_for_active(&self, body: Vec<u8>) -> Vec<u8> {
        let active = self.active_model_id();
        let served = self.served_models.lock().unwrap().clone();
        if active.is_none() && served.is_empty() {
            return body;
        }
        let Ok(mut val) = serde_json::from_slice::<Value>(&body) else {
            return body;
        };
        let Some(req_m) = val.get("model").and_then(|v| v.as_str()) else {
            return body;
        };
        if !served.is_empty() {
            if req_m.eq_ignore_ascii_case("default") || served.iter().any(|s| s == req_m) {
                return body;
            }
            let exact_ci = served.iter().find(|s| s.eq_ignore_ascii_case(req_m));
            let target = exact_ci.or_else(|| {
                let matches_active = active
                    .as_deref()
                    .is_some_and(|a| req_m == a || Self::matches_active_or_alias(a, req_m));
                let matches_served = served.iter().any(|s| {
                    Self::matches_active_or_alias(s, req_m)
                        || Self::matches_active_or_alias(req_m, s)
                });
                if matches_active || matches_served {
                    served
                        .iter()
                        .find(|s| s.eq_ignore_ascii_case("zen7"))
                        .or_else(|| served.first())
                } else {
                    None
                }
            });
            if let Some(target_id) = target {
                val["model"] = json!(target_id);
                if let Ok(encoded) = serde_json::to_vec(&val) {
                    return encoded;
                }
            }
            return body;
        }
        if let Some(active) = active {
            if req_m != active && Self::matches_active_or_alias(&active, req_m) {
                val["model"] = json!(active);
                if let Ok(encoded) = serde_json::to_vec(&val) {
                    return encoded;
                }
            }
        }
        body
    }

    /// Resolve the loopback `(port, runtime_id)` to proxy an inference request to.
    /// Defaults to native `hanzo-engine` unless:
    /// - `default_runtime` is set to an external runtime that is running, OR
    /// - `model_hint` is served by a running external runtime (e.g., MLX model on oMLX / Ollama), OR
    /// - native `hanzo-engine` has no compatible model and an external runtime is running (fallback).
    pub async fn resolve_inference_target(
        &self,
        model_hint: Option<&str>,
    ) -> Result<Target, Response> {
        let default_rt = runtimes::default_runtime_id();
        let native = |port: u16| match self.gate.admit() {
            Some(flight) => Ok(Target { port, runtime: "hanzo-engine".into(), flight: Some(flight) }),
            None => Err(swap::changing()),
        };
        let external = |port: u16, runtime: String| Ok(Target { port, runtime, flight: None });

        // 0. Fast-path: if our native managed `hanzo-engine` is already running and serves
        //    `model_hint` (or its canonical Zen7/default alias), route straight to it with zero external probes!
        if default_rt == "hanzo-engine" {
            if let (Some(port), Some(active)) =
                (self.refresh_liveness().await, self.active_model_id())
            {
                if model_hint.map_or(true, |m| Self::matches_active_or_alias(&active, m)) {
                    self.touch();
                    return native(port);
                }
            }
        }

        // 1. If the user explicitly selected an external runtime as default, try it first.
        if default_rt != "hanzo-engine" {
            if let Some((rt_id, port)) =
                runtimes::find_running_upstream(model_hint, Some(&default_rt)).await
            {
                return external(port, rt_id);
            }
        }

        // 2. If the requested model is explicitly served by a running external runtime (and not active in hanzo-engine),
        //    route to that runtime cleanly (e.g., MLX 4-bit on oMLX or Ollama model).
        if let Some(m) = model_hint {
            let active = self.active_model_id();
            let covered_by_active = active
                .as_deref()
                .is_some_and(|act| Self::matches_active_or_alias(act, m));
            if !covered_by_active {
                let probed = runtimes::probe_external().await;
                let picked = probed
                    .iter()
                    .find(|r| {
                        r.running
                            && r.loaded_models
                                .iter()
                                .any(|id| id == m || id.eq_ignore_ascii_case(m))
                    })
                    .or_else(|| {
                        probed.iter().find(|r| {
                            r.running
                                && r.models
                                    .iter()
                                    .any(|id| id == m || id.eq_ignore_ascii_case(m))
                        })
                    });
                if let Some(rt) = picked {
                    return external(rt.port, rt.id.clone());
                }
            }
        }

        // Nothing loaded here: a computer of the organisation that has it answers.
        if default_rt == "hanzo-engine" && self.port().is_none() {
            if let Some(port) = self.org.port(model_hint.unwrap_or("zen7")).await {
                return external(port, "org".into());
            }
        }

        // 3. Default path: native `hanzo-engine` (Metal/CUDA/ROCm/Rust). While it changes, a
        //    request waits for no start: it is refused, or goes to a runtime that is up.
        let started = if self.gate.is_shut() {
            Err(io::Error::other("the engine is changing"))
        } else {
            self.ensure_native(model_hint).await
        };
        match started {
            Ok(port) => native(port),
            Err(native_err) => {
                // 4. Clean federation fallback: if any local runtime (oMLX / Ollama / LM Studio / llama.cpp)
                //    is already online, route to it rather than failing with 502.
                if let Some((rt_id, port)) = runtimes::find_running_upstream(model_hint, None).await
                {
                    self.logs.push(
                        "INFO",
                        format!("native hanzo-engine unavailable ({native_err}); routing to federated runtime `{rt_id}` on 127.0.0.1:{port}"),
                    );
                    return external(port, rt_id);
                }
                if self.gate.is_shut() {
                    return Err(swap::changing());
                }
                let status = if native_err.kind() == io::ErrorKind::PermissionDenied {
                    403
                } else {
                    503
                };
                Err(Response::error(status, &native_err.to_string()))
            }
        }
    }

    fn engine_version(&self) -> Option<String> {
        #[cfg(feature = "embedded-engine")]
        {
            return Some(hanzo_cli::version().to_string());
        }
        #[cfg(not(feature = "embedded-engine"))]
        {
            if let Some(v) = self.cached_engine_version.lock().unwrap().clone() {
                return Some(v);
            }
            let bin = proc::find("hanzo-engine")?;
            let out = proc::bg_std_cmd(&bin).arg("--version").output().ok()?;
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if s.is_empty() {
                return None;
            }
            *self.cached_engine_version.lock().unwrap() = Some(s.clone());
            Some(s)
        }
    }

    /// Build OpenAI-compatible `/v1/models` & `/v1/engine/models` response (always HTTP 200).
    async fn handle_models(&self) -> Response {
        let data = self.models().await;
        Response::json(200, &json!({ "object": "list", "data": data }))
    }

    /// The models `GET /v1/ai/models` lists: on disk, served by the engine, and served by
    /// any running local runtime, one entry per id.
    pub async fn models(&self) -> Vec<Value> {
        // The disk scan blocks; keep it off the runtime's workers.
        let mut models = tokio::task::spawn_blocking(local_models::discover)
            .await
            .unwrap_or_default();
        let active = self.active_model_id();
        let native_port = self.port();

        // Mark currently loaded native model.
        if let Some(ref act) = active {
            for m in &mut models {
                if &m.id == act {
                    m.loaded = true;
                }
            }
        }

        let mut seen: HashSet<String> = models.iter().map(|m| m.id.clone()).collect();
        let mut data: Vec<Value> = models
            .into_iter()
            .map(|m| serde_json::to_value(m).unwrap_or(Value::Null))
            .collect();

        // Merge any models currently reported by running `hanzo-engine` (managed child or standalone `:36900`).
        let effective_native_port = match native_port {
            Some(p) => Some(p),
            None => probe_standalone_engine().await,
        };
        if let Some(port) = effective_native_port {
            if let Ok(r) = fetch(
                ([127, 0, 0, 1], port).into(),
                &Request {
                    method: "GET".into(),
                    target: "/v1/models".into(),
                    headers: vec![],
                    body: vec![],
                },
            )
            .await
            {
                if r.status == 200 {
                    if let Ok(v) = serde_json::from_slice::<Value>(&r.body) {
                        for id in runtimes::parse_model_ids(&v) {
                            if id == "default" {
                                continue;
                            }
                            if seen.contains(&id) {
                                // The engine serves a model that is also on disk: mark that entry loaded.
                                for item in &mut data {
                                    if item.get("id").and_then(|v| v.as_str()) == Some(id.as_str()) {
                                        item["loaded"] = json!(true);
                                        item["runtime"] = json!("hanzo-engine");
                                    }
                                }
                                continue;
                            }
                            {
                                seen.insert(id.clone());
                                data.push(json!({
                                    "id": id,
                                    "object": "model",
                                    "created": 0,
                                    "owned_by": "hanzo",
                                    "title": local_models::derive_title(&id),
                                    "format": "gguf",
                                    "model_type": "llm",
                                    "size_bytes": 0,
                                    "source": "runtime:hanzo-engine",
                                    "runtime": "hanzo-engine",
                                    "is_drafter": local_models::is_drafter_model(&id, None),
                                    "loaded": true,
                                }));
                            }
                        }
                    }
                }
            }
        }

        // Merge models from any running federated external local runtimes (oMLX, Ollama, LM Studio, llama.cpp...).
        let ext = runtimes::probe_external().await;
        for rt in ext.into_iter().filter(|r| r.running) {
            let loaded_set: HashSet<String> = rt.loaded_models.into_iter().collect();
            for id in rt.models {
                let is_loaded = loaded_set.contains(&id);
                if seen.contains(&id) {
                    // Mark already-discovered local model as loaded if actively served by a live external runtime.
                    if is_loaded {
                        for item in &mut data {
                            if item.get("id").and_then(|v| v.as_str()) == Some(id.as_str()) {
                                item["loaded"] = json!(true);
                                item["runtime"] = json!(rt.id);
                            }
                        }
                    }
                    continue;
                }
                seen.insert(id.clone());
                let fmt = if rt.id == "omlx" || rt.id == "mlx-lm" {
                    "mlx"
                } else if rt.id == "ollama" {
                    "ollama"
                } else if rt.id.starts_with("llamacpp") {
                    "gguf"
                } else if id.to_ascii_lowercase().contains("mlx") {
                    "mlx"
                } else {
                    "gguf"
                };
                data.push(json!({
                    "id": id,
                    "object": "model",
                    "created": 0,
                    "owned_by": rt.id,
                    "title": local_models::derive_title(&id),
                    "repo": id,
                    "format": fmt,
                    "model_type": "llm",
                    "size_bytes": 0,
                    "source": format!("runtime:{}", rt.id),
                    "runtime": rt.id,
                    "is_drafter": local_models::is_drafter_model(&id, None),
                    "loaded": is_loaded,
                }));
            }
        }

        data
    }

    /// Build rich oMLX-grade `/v1/engine/status` & `/v1/engine/stats` response (always HTTP 200).
    async fn handle_status(&self) -> Response {
        let http_addr = http_addr();
        let base_url = format!("http://{http_addr}");
        let native_port = self.port();
        let native_running = native_port.is_some();
        let active_model = self.active_model_id();
        let daemon_uptime = round1(self.daemon_started.elapsed().as_secs_f64());
        let engine_uptime = self
            .engine_started
            .lock()
            .unwrap()
            .map(|t| round1(t.elapsed().as_secs_f64()))
            .unwrap_or(0.0);

        let bin_path = proc::find("hanzo-engine");
        let engine_version = self.engine_version();
        let local_list = local_models::discover();
        let ext_runtimes = runtimes::probe_external().await;

        // Pull live stats from running `hanzo-engine` via `/v1/stats` (or fallback `/metrics`).
        let mut live_stats = json!({
            "total_requests": self.metrics.requests.load(Ordering::Relaxed),
            "total_tokens_served": self.metrics.prompt_tokens.load(Ordering::Relaxed) + self.metrics.completion_tokens.load(Ordering::Relaxed),
            "total_prompt_tokens": self.metrics.prompt_tokens.load(Ordering::Relaxed),
            "total_completion_tokens": self.metrics.completion_tokens.load(Ordering::Relaxed),
            "total_cached_tokens": self.metrics.cached_tokens.load(Ordering::Relaxed),
            "cache_efficiency": 0.0,
            "avg_prefill_tps": 0.0,
            "avg_generation_tps": 0.0,
            "requests_processing": 0,
            "requests_deferred": 0,
            "kv_cache_tokens": 0,
            "kv_pool_positions": 0,
            "kv_cache_usage_ratio": 0.0,
        });
        let mut prefix_cache = Value::Null;
        if let Some(port) = native_port {
            if let Ok(r) = fetch(
                ([127, 0, 0, 1], port).into(),
                &Request {
                    method: "GET".into(),
                    target: "/v1/stats".into(),
                    headers: vec![],
                    body: vec![],
                },
            )
            .await
            {
                if r.status == 200 {
                    if let Ok(v) = serde_json::from_slice::<Value>(&r.body) {
                        if let Some(pc) = v.get("prefix_cache") {
                            prefix_cache = pc.clone();
                        }
                        live_stats = v;
                    }
                }
            }
            if prefix_cache.is_null() {
                if let Ok(r) = fetch(
                    ([127, 0, 0, 1], port).into(),
                    &Request {
                        method: "GET".into(),
                        target: "/cache".into(),
                        headers: vec![],
                        body: vec![],
                    },
                )
                .await
                {
                    if r.status == 200 {
                        if let Ok(v) = serde_json::from_slice::<Value>(&r.body) {
                            prefix_cache = v;
                        }
                    }
                }
            }
        }

        // Build active_models array across native (embedded or managed) + running external runtimes (deduped by id).
        let mut active_models = Vec::new();
        let mut seen_active = HashSet::new();
        let native_loaded = self.loaded_model_ids();
        for mid in &native_loaded {
            if !seen_active.insert(mid.to_ascii_lowercase()) {
                continue;
            }
            let meta = local_list.iter().find(|m| &m.id == mid);
            active_models.push(json!({
                "id": mid,
                "runtime": "hanzo-engine",
                "embedded": self.is_running_embedded(),
                "format": meta.map(|m| m.format).unwrap_or("gguf"),
                "model_type": meta.map(|m| m.model_type).unwrap_or("llm"),
                "size_bytes": meta.map(|m| m.size_bytes).unwrap_or(0),
                "loaded": true,
                "status": "loaded",
            }));
        }
        for rt in ext_runtimes.iter().filter(|r| r.running) {
            for mid in &rt.loaded_models {
                if !seen_active.insert(mid.to_ascii_lowercase()) {
                    continue;
                }
                active_models.push(json!({
                    "id": mid,
                    "runtime": rt.id,
                    "format": if rt.id == "omlx" || rt.id == "mlx-lm" { "mlx" } else if rt.id == "ollama" { "ollama" } else { "gguf" },
                    "model_type": "llm",
                    "size_bytes": 0,
                    "loaded": true,
                    "status": "loaded",
                }));
            }
        }

        let default_rt = runtimes::default_runtime_id();
        let active_runtime = if native_running {
            "hanzo-engine".to_string()
        } else if let Some(rt) = ext_runtimes
            .iter()
            .find(|r| r.running && !r.loaded_models.is_empty())
        {
            rt.id.clone()
        } else if let Some(rt) = ext_runtimes.iter().find(|r| r.running) {
            rt.id.clone()
        } else {
            default_rt.clone()
        };

        let hanzo_port = runtimes::parse_loopback_port(&base_url).unwrap_or(3690);
        let engine_installed = Self::is_embedded_build() || bin_path.is_some();
        let engine_mode = if self.is_running_embedded() || Self::is_embedded_build() {
            "embedded"
        } else {
            "managed"
        };
        let mut all_runtimes = vec![runtimes::RuntimeStatus {
            id: "hanzo-engine".into(),
            name: if Self::is_embedded_build() {
                "Hanzo Engine (Embedded In-Process)".into()
            } else {
                "Hanzo Engine (Metal/Rust)".into()
            },
            default: default_rt == "hanzo-engine",
            installed: engine_installed,
            running: native_running,
            port: hanzo_port,
            url: format!("{base_url}/v1/engine"),
            openai_url: format!("{base_url}/v1"),
            anthropic_url: Some(base_url.clone()),
            models: native_loaded.clone(),
            loaded_models: native_loaded,
            models_count: local_list.len(),
        }];
        all_runtimes.extend(ext_runtimes);

        let mem = memory_snapshot(*self.child_pid.lock().unwrap());
        let admission = crate::memory_admission::snapshot().ok();
        let storage_admission = crate::storage_admission::snapshot().ok();
        let resource_governance = crate::storage_admission::combined_governance_snapshot();
        let managed_engines = self.managed_pool.status_snapshot().await;
        let managed_running = managed_engines.iter().any(|e| e.state == "running");
        let engine_spec_summary = self.managed_pool.active_spec().map(|(source, spec)| {
            let last_reconciled_at = self.managed_pool.last_report().map(|r| r.reconciled_at);
            json!({
                "source": source,
                "api_version": spec.api_version,
                "kind": spec.kind,
                "node": spec.node,
                "generation": spec.generation,
                "spec_digest": spec.canonical_digest(),
                "declared_count": spec.engines.len(),
                "reconciled_at": last_reconciled_at,
            })
        });
        let status_label = if native_running || managed_running || !active_models.is_empty() {
            "running"
        } else {
            "idle"
        };
        let active_pulls = self.pulls.list();
        let versions = json!({
            "hanzod": env!("CARGO_PKG_VERSION"),
            "hanzo_engine": engine_version,
            "hanzo_engine_binary": bin_path.as_ref().map(|p| p.display().to_string()),
            "hanzo_engine_installed": engine_installed,
            "hanzo_engine_embedded": Self::is_embedded_build(),
            "hanzo_engine_mode": engine_mode,
        });
        let endpoints = json!({
            "base_url": base_url,
            "openai": format!("{base_url}/v1"),
            "openai_chat": format!("{base_url}/v1/chat/completions"),
            "anthropic": base_url,
            "anthropic_messages": format!("{base_url}/v1/messages"),
            "engine_openai": format!("{base_url}/v1/engine"),
            "models": format!("{base_url}/v1/models"),
            "pull": format!("{base_url}/v1/engine/pull"),
            "pulls": format!("{base_url}/v1/engine/pulls"),
        });

        Response::json(
            200,
            &json!({
                "status": status_label,
                "engine_running": native_running,
                "maintenance_paused": self.is_maintenance_paused(),
                "generation": self.generation(),
                "reload_count": self.reload_count(),
                "last_exit_code": self.last_exit_code(),
                "lease": self.lease_json(),
                "subsystem_isolation": "independent",
                "active_runtime": active_runtime,
                "default_runtime": default_rt,
                "active_model": active_model,
                "active_models": active_models,
                "models_available": local_list.len(),
                "pulls": active_pulls,
                "uptime_seconds": daemon_uptime,
                "engine_uptime_seconds": engine_uptime,
                "memory_bytes": mem.total_bytes,
                "memory": {
                    "total_bytes": mem.total_bytes,
                    "used_bytes": mem.used_bytes,
                    "available_bytes": mem.available_bytes,
                    "wired_limit_bytes": mem.wired_limit_bytes,
                    "engine_rss_bytes": mem.engine_rss_bytes,
                },
                "memory_admission": admission,
                "storage_admission": storage_admission,
                "resource_governance": resource_governance,
                "metrics": live_stats,
                "prefix_cache": prefix_cache,
                // Top-level convenience mirrors for dashboard cards.
                "total_requests": live_stats.get("total_requests").cloned().unwrap_or(json!(0)),
                "total_tokens_served": live_stats.get("total_tokens_served").cloned().unwrap_or(json!(0)),
                "total_prompt_tokens": live_stats.get("total_prompt_tokens").cloned().unwrap_or(json!(0)),
                "total_completion_tokens": live_stats.get("total_completion_tokens").cloned().unwrap_or(json!(0)),
                "total_cached_tokens": live_stats.get("total_cached_tokens").cloned().unwrap_or(json!(0)),
                "cache_efficiency": live_stats.get("cache_efficiency").cloned().unwrap_or(json!(0.0)),
                "avg_prefill_tps": live_stats.get("avg_prefill_tps").cloned().unwrap_or(json!(0.0)),
                "avg_generation_tps": live_stats.get("avg_generation_tps").cloned().unwrap_or(json!(0.0)),
                "versions": versions,
                "endpoints": endpoints,
                "runtimes": all_runtimes,
                "engine_spec": engine_spec_summary,
                "managed_engines": managed_engines,
            }),
        )
    }

    async fn handle_spec_get(&self) -> Response {
        let managed_engines = self.managed_pool.status_snapshot().await;
        let (source, spec) = match self.managed_pool.active_spec() {
            Some((src, s)) => (Some(src), Some(s)),
            None => match NodeEngineSpec::from_hanzod_config(&config()) {
                Some(Ok(s)) => (Some("hanzod.json".to_string()), Some(s)),
                _ => (None, None),
            },
        };
        Response::json(
            200,
            &json!({
                "source": source,
                "spec": spec,
                "last_report": self.managed_pool.last_report(),
                "managed_engines": managed_engines,
            }),
        )
    }

    async fn handle_spec_put(&self, who: &str, standing: Standing<'_>, req: &Request) -> Response {
        if let Err(resp) = authorize_lifecycle_caller(standing) {
            self.logs.push(
                "WARN",
                format!("rejected unauthorized engine spec update by `{who}`"),
            );
            return resp;
        }
        let spec: NodeEngineSpec = match serde_json::from_slice(&req.body) {
            Ok(s) => s,
            Err(e) => return Response::error(400, &format!("invalid NodeEngineSpec JSON: {e}")),
        };
        if let Err(e) = spec.validate() {
            return Response::error(400, &e);
        }
        if let Ok(val) = serde_json::to_value(&spec) {
            let _ = persist_field("engine", "spec", val);
        }
        match self.reconcile_declarative_spec(spec, "api").await {
            Ok(report) => Response::json(200, &json!(report)),
            Err(e) => Response::error(400, &e),
        }
    }

    fn handle_logs(&self, target: &str) -> Response {
        let lines_limit = parse_query_usize(target, "lines").unwrap_or(200);
        let (lines, total) = self.logs.tail(lines_limit);
        let text = lines.join("\n");
        Response::json(
            200,
            &json!({
                "logs": text,
                "lines": lines,
                "total_lines": total,
                "engine_running": self.port().is_some(),
            }),
        )
    }

    async fn handle_load(&self, who: &str, standing: Standing<'_>, req: &Request) -> Response {
        if let Err(resp) = authorize_lifecycle_caller(standing) {
            self.logs.push(
                "WARN",
                format!("rejected unauthorized engine load by `{who}`"),
            );
            return resp;
        }
        let body: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
        let model_id = body
            .get("model")
            .or_else(|| body.get("model_id"))
            .or_else(|| body.get("id"))
            .and_then(|v| v.as_str())
            .map(str::to_owned);

        match self.start_model(model_id.as_deref()).await {
            Ok(port) => {
                // Persisted only once the engine is generation-ready: a failed load must not
                // leave a bad model for the autostart supervisor to loop on.
                if let Some(ref id) = model_id {
                    let _ = persist_field("engine", "model", json!(id));
                }
                Response::json(
                    200,
                    &json!({
                        "status": "loaded",
                        "model": self.active_model_id(),
                        "runtime": "hanzo-engine",
                        "port": port,
                    }),
                )
            }
            Err(e) => {
                let code = match e.kind() {
                    io::ErrorKind::NotFound => 404,
                    io::ErrorKind::PermissionDenied => 403,
                    io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock => 409,
                    _ => 502,
                };
                Response::error(code, &e.to_string())
            }
        }
    }

    async fn handle_unload(&self, who: &str, standing: Standing<'_>, req: &Request) -> Response {
        if let Err(resp) = authorize_lifecycle_caller(standing) {
            self.logs.push(
                "WARN",
                format!("rejected unauthorized engine unload by `{who}`"),
            );
            return resp;
        }
        let body: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
        let resume_autostart = body
            .get("resume_autostart")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let pause_autostart = !resume_autostart;
        self.logs.push(
            "INFO",
            format!("engine unload requested by `{who}` (pause_autostart={pause_autostart})"),
        );
        let was_running = self.unload_with_pause(pause_autostart).await;
        Response::json(
            200,
            &json!({
                "status": "unloaded",
                "unloaded": true,
                "was_running": was_running,
                "generation": self.generation(),
                "maintenance_paused": self.is_maintenance_paused(),
                "subsystem_isolation": "independent",
            }),
        )
    }

    async fn handle_reload(&self, who: &str, standing: Standing<'_>, req: &Request) -> Response {
        if let Err(resp) = authorize_lifecycle_caller(standing) {
            self.logs.push(
                "WARN",
                format!("rejected unauthorized engine reload by `{who}`"),
            );
            return resp;
        }
        let body: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
        let model_id = body
            .get("model")
            .or_else(|| body.get("model_id"))
            .or_else(|| body.get("id"))
            .and_then(|v| v.as_str())
            .map(str::to_owned);
        self.logs.push(
            "INFO",
            format!("engine reload requested by `{who}` (model={model_id:?})"),
        );
        match self.reload_model(model_id.as_deref()).await {
            Ok(port) => {
                if let Some(ref id) = model_id {
                    let _ = persist_field("engine", "model", json!(id));
                }
                Response::json(
                    200,
                    &json!({
                        "status": "reloaded",
                        "model": self.active_model_id(),
                        "runtime": "hanzo-engine",
                        "port": port,
                        "generation": self.generation(),
                        "reload_count": self.reload_count(),
                        "maintenance_paused": self.is_maintenance_paused(),
                        "subsystem_isolation": "independent",
                    }),
                )
            }
            Err(e) => {
                let code = match e.kind() {
                    io::ErrorKind::NotFound => 404,
                    io::ErrorKind::PermissionDenied => 403,
                    io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock => 409,
                    _ => 502,
                };
                Response::error(code, &e.to_string())
            }
        }
    }

    async fn handle_runtimes(&self, req: &Request) -> Response {
        if req.method == "POST" || req.method == "PUT" {
            let body: Value = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(_) => return Response::error(400, "body must be valid JSON"),
            };
            if let Some(rt) = body.get("default_runtime").and_then(|v| v.as_str()) {
                if let Err(e) = persist_field("engine", "default_runtime", json!(rt)) {
                    return Response::error(500, &e.to_string());
                }
            }
            if let Some(map) = body.get("runtimes").and_then(|v| v.as_object()) {
                if let Err(e) = persist_field("engine", "runtimes", Value::Object(map.clone())) {
                    return Response::error(500, &e.to_string());
                }
            }
        }
        let default_rt = runtimes::default_runtime_id();
        let bin_path = proc::find("hanzo-engine");
        let base_url = format!("http://{}", http_addr());
        let hanzo_port = runtimes::parse_loopback_port(&base_url).unwrap_or(3690);
        let native_loaded: Vec<String> = self.active_model_id().into_iter().collect();
        let mut all = vec![runtimes::RuntimeStatus {
            id: "hanzo-engine".into(),
            name: "Hanzo Engine (Metal/Rust)".into(),
            default: default_rt == "hanzo-engine",
            installed: bin_path.is_some(),
            running: self.port().is_some(),
            port: hanzo_port,
            url: format!("{base_url}/v1/engine"),
            openai_url: format!("{base_url}/v1"),
            anthropic_url: Some(base_url),
            models: native_loaded.clone(),
            loaded_models: native_loaded,
            models_count: local_models::discover().len(),
        }];
        all.extend(runtimes::probe_external().await);
        Response::json(
            200,
            &json!({ "default_runtime": default_rt, "runtimes": all }),
        )
    }

    async fn handle_bench(&self, req: &Request) -> Response {
        let body: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
        let model_hint = body
            .get("model")
            .and_then(|v| v.as_str())
            .map(str::to_owned);
        let max_tokens = body
            .get("max_tokens")
            .and_then(|v| v.as_u64())
            .unwrap_or(64)
            .clamp(8, 512);
        let prompt_words = body
            .get("prompt_tokens")
            .and_then(|v| v.as_u64())
            .unwrap_or(64)
            .clamp(8, 2048);

        let (port, runtime, _flight) = match self.resolve_inference_target(model_hint.as_deref()).await {
            Ok(Target { port, runtime, flight }) => (port, runtime, flight),
            Err(r) => return r,
        };
        let model = model_hint
            .or_else(|| self.active_model_id())
            .unwrap_or_else(|| "default".into());

        let filler = "The quick brown fox jumps over the lazy dog. "
            .repeat((prompt_words as usize / 9).max(1));
        let prompt = format!("{filler}\nSummarize the sentence above in one short paragraph.");
        let payload = json!({
            "model": model,
            "messages": [{ "role": "user", "content": prompt }],
            "max_tokens": max_tokens,
            "temperature": 0.0,
            "stream": false,
        });
        let raw_body = serde_json::to_vec(&payload).unwrap_or_default();
        let t0 = Instant::now();
        let resp = match fetch(
            ([127, 0, 0, 1], port).into(),
            &Request {
                method: "POST".into(),
                target: "/v1/chat/completions".into(),
                headers: vec![("Content-Type".into(), "application/json".into())],
                body: raw_body,
            },
        )
        .await
        {
            Ok(r) => r,
            Err(e) => return Response::error(502, &e.to_string()),
        };
        let total_s = t0.elapsed().as_secs_f64();
        if resp.status >= 400 {
            return resp;
        }
        let parsed: Value = serde_json::from_slice(&resp.body).unwrap_or_default();
        let prompt_toks = parsed
            .pointer("/usage/prompt_tokens")
            .and_then(|v| v.as_u64())
            .unwrap_or(prompt_words);
        let comp_toks = parsed
            .pointer("/usage/completion_tokens")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let prefill_tps = parsed
            .pointer("/timings/prompt_per_second")
            .or_else(|| parsed.pointer("/usage/avg_prompt_tok_per_sec"))
            .and_then(|v| v.as_f64())
            .unwrap_or_else(|| {
                if total_s > 0.0 {
                    prompt_toks as f64 / total_s
                } else {
                    0.0
                }
            });
        let gen_tps = parsed
            .pointer("/timings/predicted_per_second")
            .or_else(|| parsed.pointer("/usage/avg_compl_tok_per_sec"))
            .and_then(|v| v.as_f64())
            .unwrap_or_else(|| {
                if total_s > 0.0 {
                    comp_toks as f64 / total_s
                } else {
                    0.0
                }
            });

        self.metrics.requests.fetch_add(1, Ordering::Relaxed);
        self.metrics
            .prompt_tokens
            .fetch_add(prompt_toks, Ordering::Relaxed);
        self.metrics
            .completion_tokens
            .fetch_add(comp_toks, Ordering::Relaxed);
        if gen_tps.is_finite() && gen_tps > 0.0 {
            let milli = (gen_tps * 1000.0).round().clamp(0.0, u32::MAX as f64) as u64;
            self.metrics.avg_tps_milli.store(milli, Ordering::Relaxed);
        }

        Response::json(
            200,
            &json!({
                "status": "ok",
                "model": parsed.get("model").and_then(|v| v.as_str()).unwrap_or(&model),
                "runtime": runtime,
                "prompt_tokens": prompt_toks,
                "completion_tokens": comp_toks,
                "total_ms": round1(total_s * 1000.0),
                "prefill_tps": round1(prefill_tps),
                "generation_tps": round1(gen_tps),
                "tokens_per_second": round1(gen_tps),
            }),
        )
    }

    /// The engine's identity can have changed: what was read is no longer served.
    fn forget_identity(&self) {
        self.identity_epoch.fetch_add(1, Ordering::AcqRel);
        *self.identity.lock().unwrap() = None;
    }

    /// Read the loaded model's identity from the engine on `port`, bounded, and keep it when it
    /// is the engine this daemon manages and nothing moved while the engine answered.
    async fn read_identity(&self, port: u16) -> Result<crate::attest::Identity, crate::attest::Refusal> {
        let epoch = self.identity_epoch.load(Ordering::Acquire);
        let generation = self.generation();
        let auth = runtimes::upstream_auth_header("hanzo-engine");
        let reply = crate::attest::engine_identity(port, auth.as_deref(), None).await?;
        let identity = crate::attest::Identity::read(&reply, generation)?;
        let mut kept = self.identity.lock().unwrap();
        if self.port() == Some(port)
            && self.generation() == generation
            && self.identity_epoch.load(Ordering::Acquire) == epoch
        {
            *kept = Some(Known { port, generation, epoch, identity: identity.clone() });
        }
        Ok(identity)
    }

    /// `GET /v1/engine/identity`: what the engine measured of the model it loaded, from the read
    /// made at load while nothing has changed it since, else read now. Never starts an engine
    /// and never waits on one past `attest::IDENTITY_TIMEOUT`.
    async fn handle_identity(&self) -> Response {
        use crate::attest::Refusal;
        let managed = self.refresh_liveness().await;
        let Some(port) = (match managed {
            Some(port) => Some(port),
            None => probe_standalone_engine().await,
        }) else {
            return Response::error(503, "no engine is loaded");
        };
        // Only the engine this daemon started has a read kept; a standalone one is read each time.
        let epoch = self.identity_epoch.load(Ordering::Acquire);
        let kept = self.identity.lock().unwrap().as_ref().and_then(|k| {
            (managed == Some(k.port) && k.generation == self.generation() && k.epoch == epoch)
                .then(|| k.identity.clone())
        });
        let read = match kept {
            Some(identity) => Ok(identity),
            None => self.read_identity(port).await,
        };
        match read {
            Ok(identity) => Response::json(200, &serde_json::to_value(&identity).unwrap_or_default()),
            Err(Refusal::Unmeasured) => Response::error(409, "the loaded model has no measured identity"),
            Err(e) => Response::error(502, &e.reason()),
        }
    }

    async fn handle_health(&self) -> Response {
        if let Some(port) = self.port() {
            if let Ok(r) = fetch(
                ([127, 0, 0, 1], port).into(),
                &Request {
                    method: "GET".into(),
                    target: "/health".into(),
                    headers: vec![],
                    body: vec![],
                },
            )
            .await
            {
                return r;
            }
        }
        Response::json(
            200,
            &json!({
                "status": if self.is_maintenance_paused() { "maintenance_paused" } else { "idle" },
                "engine_running": false,
                "generation": self.generation(),
                "maintenance_paused": self.is_maintenance_paused(),
                "reload_count": self.reload_count(),
                "subsystem_isolation": "independent",
                "active_model": self.active_model_id(),
                "version": env!("CARGO_PKG_VERSION"),
            }),
        )
    }

    fn handle_pull(&self, req: &Request) -> Response {
        let body: Value = match serde_json::from_slice(&req.body) {
            Ok(v) => v,
            Err(_) => {
                return Response::error(400, "body must be valid JSON: {\"repo\": \"owner/name\"}")
            }
        };
        let Some(repo) = body
            .get("repo")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Response::error(400, "body must include \"repo\": \"owner/name\"");
        };
        let file = body.get("file").and_then(|v| v.as_str()).map(str::to_owned);
        let revision = body
            .get("revision")
            .and_then(|v| v.as_str())
            .map(str::to_owned);
        match self
            .pulls
            .start_pull(repo, file.as_deref(), revision.as_deref())
        {
            Ok(progress) => {
                self.logs.push(
                    "INFO",
                    format!("queued concurrent model pull for `{}`", progress.repo),
                );
                Response::json(202, &json!(progress))
            }
            Err((code, msg)) => Response::error(code, &msg),
        }
    }

    fn handle_pulls(&self) -> Response {
        let pulls = self.pulls.list();
        Response::json(200, &json!({ "pulls": pulls }))
    }

    fn handle_pull_get(&self, path: &str) -> Response {
        let raw_repo = path
            .strip_prefix("/v1/ai/pulls/")
            .or_else(|| path.strip_prefix("/v1/engine/pulls/"))
            .unwrap_or("");
        let repo = percent_decode(raw_repo);
        match self.pulls.get(&repo) {
            Some(p) => Response::json(200, &json!(p)),
            None => Response::error(404, "no such pull"),
        }
    }

    fn handle_pull_cancel(&self, req: &Request) -> Response {
        let body: Value = match serde_json::from_slice(&req.body) {
            Ok(v) => v,
            Err(_) => {
                return Response::error(400, "body must be valid JSON: {\"repo\": \"owner/name\"}")
            }
        };
        let Some(repo) = body
            .get("repo")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Response::error(400, "body must include \"repo\": \"owner/name\"");
        };
        match self.pulls.cancel(repo) {
            Some(p) => {
                self.logs
                    .push("INFO", format!("cancelled model pull for `{repo}`"));
                Response::json(
                    200,
                    &json!({ "cancelled": true, "repo": p.repo, "pull": p }),
                )
            }
            None => Response::error(404, "no such pull"),
        }
    }

    fn handle_pull_delete(&self, path: &str) -> Response {
        let raw_repo = path
            .strip_prefix("/v1/ai/pulls/")
            .or_else(|| path.strip_prefix("/v1/engine/pulls/"))
            .unwrap_or("");
        let repo = percent_decode(raw_repo);
        if repo.is_empty() {
            return Response::error(400, "missing repo in path");
        }
        match self.pulls.cancel(&repo) {
            Some(p) => {
                self.logs
                    .push("INFO", format!("cancelled model pull for `{repo}`"));
                Response::json(
                    200,
                    &json!({ "cancelled": true, "repo": p.repo, "pull": p }),
                )
            }
            None => Response::error(404, "no such pull"),
        }
    }

    /// Dispatch any `/v1/ai/*`, `/v1/engine/*`, or aliased `/v1/{models,chat/completions,messages,...}` frame
    /// using the verified caller standing (`Standing`) from `daemon.rs`.
    pub async fn dispatch_with_standing(
        &self,
        who: &str,
        standing: Standing<'_>,
        req: Request,
    ) -> io::Result<Reply> {
        let path = req.path().to_string();
        let method = req.method.as_str();
        let sub = path
            .strip_prefix("/v1/ai")
            .or_else(|| path.strip_prefix("/v1/engine"));

        // Native management & observability endpoints — never 502.
        match (method, path.as_str(), sub) {
            ("GET", _, Some("/status")) | ("GET", _, Some("/stats")) => {
                return Ok(Reply::Whole(self.handle_status().await));
            }
            ("GET", "/v1/models", _) | ("GET", _, Some("/models")) => {
                return Ok(Reply::Whole(self.handle_models().await));
            }
            ("GET", _, Some("/logs")) => {
                return Ok(Reply::Whole(self.handle_logs(&req.target)));
            }
            ("POST", _, Some("/load")) => {
                return Ok(Reply::Whole(self.handle_load(who, standing, &req).await));
            }
            ("POST", _, Some("/unload")) => {
                return Ok(Reply::Whole(self.handle_unload(who, standing, &req).await));
            }
            ("POST", _, Some("/reload" | "/restart")) => {
                return Ok(Reply::Whole(self.handle_reload(who, standing, &req).await));
            }
            ("POST", _, Some("/swap")) => {
                return Ok(Reply::Whole(self.handle_swap(who, standing, &req).await));
            }
            ("POST", _, Some("/bench")) => {
                if let Err(resp) = authorize_lifecycle_caller(standing) {
                    return Ok(Reply::Whole(resp));
                }
                return Ok(Reply::Whole(self.handle_bench(&req).await));
            }
            ("GET", _, Some("/runtimes")) => {
                return Ok(Reply::Whole(self.handle_runtimes(&req).await));
            }
            ("POST" | "PUT", _, Some("/runtimes")) => {
                if let Err(resp) = authorize_lifecycle_caller(standing) {
                    return Ok(Reply::Whole(resp));
                }
                return Ok(Reply::Whole(self.handle_runtimes(&req).await));
            }
            ("POST", _, Some("/pull" | "/pulls")) => {
                if let Err(resp) = authorize_lifecycle_caller(standing) {
                    return Ok(Reply::Whole(resp));
                }
                return Ok(Reply::Whole(self.handle_pull(&req)));
            }
            ("GET", _, Some("/pulls")) => {
                return Ok(Reply::Whole(self.handle_pulls()));
            }
            ("POST", _, Some("/pull/cancel" | "/pulls/cancel")) => {
                if let Err(resp) = authorize_lifecycle_caller(standing) {
                    return Ok(Reply::Whole(resp));
                }
                return Ok(Reply::Whole(self.handle_pull_cancel(&req)));
            }
            ("GET", p, Some(s)) if s.starts_with("/pulls/") => {
                return Ok(Reply::Whole(self.handle_pull_get(p)));
            }
            ("DELETE", p, Some(s)) if s.starts_with("/pulls/") => {
                if let Err(resp) = authorize_lifecycle_caller(standing) {
                    return Ok(Reply::Whole(resp));
                }
                return Ok(Reply::Whole(self.handle_pull_delete(p)));
            }
            ("GET", _, Some("/health")) => {
                return Ok(Reply::Whole(self.handle_health().await));
            }
            ("GET", _, Some("/identity")) => {
                return Ok(Reply::Whole(self.handle_identity().await));
            }
            ("GET", _, Some("/spec")) => {
                return Ok(Reply::Whole(self.handle_spec_get().await));
            }
            ("PUT", _, Some("/spec")) => {
                return Ok(Reply::Whole(self.handle_spec_put(who, standing, &req).await));
            }
            _ => {}
        }

        self.forward(who, req, None).await
    }

    /// A pinned generation cannot load a model, rewrite its name, or fall back to a provider.
    pub(crate) async fn generate_resident(
        &self,
        who: &str,
        req: Request,
        port: u16,
        generation: u64,
    ) -> io::Result<Reply> {
        let check = || {
            if self.generation() == generation && self.port() == Some(port) {
                Ok(())
            } else {
                Err(io::Error::other("resident engine changed"))
            }
        };
        check()?;
        let reply = self.forward(who, req, Some(port)).await?;
        check()?;
        Ok(reply)
    }

    async fn forward(&self, who: &str, req: Request, resident: Option<u16>) -> io::Result<Reply> {
        let path = req.path();
        let method = req.method.as_str();
        let attests = crate::attest::lane(&req.method, path);
        // A forwarded request that is neither a read nor a generation can change what the
        // engine says of itself (`/v1/re_isq`, an adapter, a memory bank).
        let changes = !attests && !matches!(method, "GET" | "HEAD");
        let plan = crate::attest::plan_of(|k| req.header(k), &req.body);
        let model_hint = extract_model_from_body(&req.body);
        // A read never starts an engine: with none loaded there is nothing to read.
        if resident.is_none()
            && matches!(method, "GET" | "HEAD")
            && runtimes::default_runtime_id() == "hanzo-engine"
            && self.refresh_liveness().await.is_none()
            && probe_standalone_engine().await.is_none()
        {
            return Ok(Reply::Whole(Response::error(503, "no engine is loaded")));
        }
        let (port, rt, _flight) = if let Some(port) = resident {
            match self.gate.admit() {
                Some(flight) => (port, "hanzo-engine".to_owned(), Some(flight)),
                None => return Ok(Reply::Whole(swap::changing())),
            }
        } else {
            match self.resolve_inference_target(model_hint.as_deref()).await {
                Ok(Target { port, runtime, flight }) => (port, runtime, flight),
                Err(r) => return Ok(Reply::Whole(r)),
            }
        };
        let upstream_auth = runtimes::upstream_auth_header(&rt);
        let body = if resident.is_none() && rt == "hanzo-engine" {
            self.normalize_body_for_active(req.body)
        } else {
            req.body
        };
        let upstream_req = Request {
            target: upstream(&req.target),
            body,
            headers: req
                .headers
                .into_iter()
                .filter(|(k, _)| !crate::attest::is_nonce_header(k))
                .collect(),
            ..req
        };
        let fetched = fetch_with_auth(
            ([127, 0, 0, 1], port).into(),
            &upstream_req,
            upstream_auth.as_deref(),
        )
        .await;
        if changes {
            self.forget_identity();
        }
        let mut resp = fetched?;
        self.record_usage_from_response(&resp);
        if attests && resp.status < 400 {
            let outcome = self
                .attest_generation(who, model_hint.as_deref(), port, upstream_auth.as_deref(), &plan, &resp.body)
                .await;
            let ours = [crate::attest::RECORD_HEADER, crate::attest::REFUSED_HEADER];
            resp.headers.retain(|(k, _)| !ours.iter().any(|o| k.eq_ignore_ascii_case(o)));
            resp.headers.push(match outcome {
                Ok(id) => (crate::attest::RECORD_HEADER.into(), hex::encode(id)),
                Err(r) => (crate::attest::REFUSED_HEADER.into(), r.code().into()),
            });
        }
        Ok(Reply::Whole(resp))
    }

    /// Record the generation whose reply is `body` (the whole reply, or the tail of a stream).
    pub async fn attest_generation(
        &self,
        who: &str,
        model: Option<&str>,
        port: u16,
        auth: Option<&str>,
        plan: &Result<crate::attest::Plan, crate::attest::Refusal>,
        body: &[u8],
    ) -> Result<crate::attest::Hash, crate::attest::Refusal> {
        let origin = crate::attest::Origin { who, model, port, auth, generation: self.generation() };
        let outcome = self.attest.record(&origin, plan, body).await;
        if let Ok(id) = &outcome {
            crate::settle::observe(*id, self.attest.line(&hex::encode(id)), body).await;
        }
        outcome
    }

    /// What this engine measured of the model that serves `model` now, as the attest ledger
    /// would bind it to a generation.
    pub async fn measured(
        &self,
        who: &str,
        model: Option<&str>,
    ) -> Result<crate::attest::Measured, crate::attest::Refusal> {
        let Target { port, runtime: rt, flight: _flight } = self
            .resolve_inference_target(model)
            .await
            .map_err(|r| crate::attest::Refusal::Engine(format!("no engine answered: {}", r.status)))?;
        let auth = runtimes::upstream_auth_header(&rt);
        let origin = crate::attest::Origin { who, model, port, auth: auth.as_deref(), generation: self.generation() };
        self.attest.identity(&origin).await
    }

    /// The attest ledger line written for the generation whose record handle is `record`.
    pub fn attested_line(&self, record: &str) -> Option<Value> {
        self.attest.line(record)
    }

    /// Dispatch a frame without a verified token/socket standing (fails closed on all
    /// mutating management/lifecycle endpoints).
    pub async fn dispatch_as(&self, who: &str, req: Request) -> io::Result<Reply> {
        self.dispatch_with_standing(who, Standing::Open, req).await
    }

    /// Dispatch a top-level or internal inference/socket frame (local socket standing).
    pub async fn dispatch(&self, req: Request) -> io::Result<Reply> {
        let who = crate::me::effective_identity()
            .map(|id| crate::me::label(&id))
            .unwrap_or_default();
        self.dispatch_with_standing(&who, Standing::Socket, req).await
    }

    fn record_usage_from_response(&self, resp: &Response) {
        if resp.status >= 400 {
            return;
        }
        self.metrics.requests.fetch_add(1, Ordering::Relaxed);
        if let Ok(v) = serde_json::from_slice::<Value>(&resp.body) {
            if let Some(u) = v.get("usage") {
                if let Some(p) = u
                    .get("prompt_tokens")
                    .or_else(|| u.get("input_tokens"))
                    .and_then(|x| x.as_u64())
                {
                    self.metrics.prompt_tokens.fetch_add(p, Ordering::Relaxed);
                }
                if let Some(c) = u
                    .get("completion_tokens")
                    .or_else(|| u.get("output_tokens"))
                    .and_then(|x| x.as_u64())
                {
                    self.metrics
                        .completion_tokens
                        .fetch_add(c, Ordering::Relaxed);
                }
                if let Some(k) = u
                    .pointer("/prompt_tokens_details/cached_tokens")
                    .or_else(|| u.get("cache_read_input_tokens"))
                    .and_then(|x| x.as_u64())
                {
                    self.metrics.cached_tokens.fetch_add(k, Ordering::Relaxed);
                }
            }
            if let Some(tps) = v
                .pointer("/timings/predicted_per_second")
                .or_else(|| v.pointer("/usage/avg_compl_tok_per_sec"))
                .and_then(|x| x.as_f64())
                .filter(|x| x.is_finite() && *x > 0.0)
            {
                let milli = (tps * 1000.0).round().clamp(0.0, u32::MAX as f64) as u64;
                self.metrics.avg_tps_milli.store(milli, Ordering::Relaxed);
            }
        }
    }

    /// Lock-free / zero-HTTP binary telemetry summary for local ZAP push frames:
    /// `(engine_rss_bytes, avg_tps_milli, cache_hit_bps)`.
    pub fn binary_telemetry(&self) -> (u64, u32, u16) {
        let rss = self
            .child_pid
            .lock()
            .unwrap()
            .map(process_rss_bytes)
            .unwrap_or(0);
        let avg_tps_milli = self
            .metrics
            .avg_tps_milli
            .load(Ordering::Relaxed)
            .min(u32::MAX as u64) as u32;
        let prompt = self.metrics.prompt_tokens.load(Ordering::Relaxed);
        let cached = self.metrics.cached_tokens.load(Ordering::Relaxed);
        let cache_hit_bps = if prompt > 0 {
            cached
                .saturating_mul(10_000)
                .checked_div(prompt)
                .unwrap_or(0)
                .min(10_000) as u16
        } else {
            0
        };
        (rss, avg_tps_milli, cache_hit_bps)
    }
}

impl Subsystem for Engine {
    fn name(&self) -> &'static str {
        "ai"
    }
    fn prefix(&self) -> &'static str {
        "/v1/ai"
    }
    fn resident(&self) -> bool {
        true
    }
    fn idle(&self) -> Duration {
        IDLE_TIMEOUT
    }
    fn start(&self) -> Fut<'_, io::Result<()>> {
        Box::pin(async { Ok(()) })
    }
    fn frame<'a>(&'a self, who: &'a str, req: Request) -> Fut<'a, io::Result<Reply>> {
        Box::pin(async move { self.dispatch_with_standing(who, Standing::Open, req).await })
    }
    fn frame_for<'a>(
        &'a self,
        who: &'a str,
        standing: Standing<'a>,
        req: Request,
    ) -> Fut<'a, io::Result<Reply>> {
        Box::pin(async move { self.dispatch_with_standing(who, standing, req).await })
    }
    fn stop(&self) -> Fut<'_, ()> {
        Box::pin(async move {
            self.managed_pool.stop_all().await;
            self.unload().await;
        })
    }
    fn http_port(&self) -> Option<u16> {
        self.port()
    }
}

/// The local operator, `owner/name`, for a frame that carries no HTTP principal.
pub fn local_principal() -> String {
    crate::me::effective_identity()
        .map(|id| crate::me::label(&id))
        .unwrap_or_else(|| "local/key".into())
}

/// Top-level OpenAI & Anthropic/Claude route alias pointing to the local [`Engine`].
#[allow(dead_code)]
pub struct EngineAlias {
    name: &'static str,
    prefix: &'static str,
    engine: Arc<Engine>,
}

#[allow(dead_code)]
impl EngineAlias {
    pub fn new(name: &'static str, prefix: &'static str, engine: Arc<Engine>) -> Self {
        Self {
            name,
            prefix,
            engine,
        }
    }
}

impl Subsystem for EngineAlias {
    fn name(&self) -> &'static str {
        self.name
    }
    fn prefix(&self) -> &'static str {
        self.prefix
    }
    fn resident(&self) -> bool {
        true
    }
    fn start(&self) -> Fut<'_, io::Result<()>> {
        Box::pin(async { Ok(()) })
    }
    fn frame<'a>(&'a self, who: &'a str, req: Request) -> Fut<'a, io::Result<Reply>> {
        Box::pin(async move { self.engine.dispatch_with_standing(who, Standing::Open, req).await })
    }
    fn frame_for<'a>(
        &'a self,
        who: &'a str,
        standing: Standing<'a>,
        req: Request,
    ) -> Fut<'a, io::Result<Reply>> {
        Box::pin(async move { self.engine.dispatch_with_standing(who, standing, req).await })
    }
    fn stop(&self) -> Fut<'_, ()> {
        Box::pin(async {})
    }
    fn http_port(&self) -> Option<u16> {
        self.engine.port()
    }
}

/// Every top-level OpenAI + Anthropic inference prefix owned by local inference.
#[allow(dead_code)]
pub fn top_level_aliases(engine: &Arc<Engine>) -> Vec<Arc<dyn Subsystem>> {
    vec![
        Arc::new(EngineAlias::new("models", "/v1/models", engine.clone())),
        Arc::new(EngineAlias::new(
            "chat",
            "/v1/chat/completions",
            engine.clone(),
        )),
        Arc::new(EngineAlias::new(
            "completions",
            "/v1/completions",
            engine.clone(),
        )),
        Arc::new(EngineAlias::new(
            "embeddings",
            "/v1/embeddings",
            engine.clone(),
        )),
        Arc::new(EngineAlias::new(
            "responses",
            "/v1/responses",
            engine.clone(),
        )),
        Arc::new(EngineAlias::new("messages", "/v1/messages", engine.clone())),
    ]
}

/// Rewrite canonical `/v1/ai/<rest>` (and Wave-1 transitional alias `/v1/engine/<rest>`)
/// to the upstream engine's `/v1/<rest>` (or `/health` for `/health`);
/// top-level `/v1/<rest>` stays `/v1/<rest>`.
pub fn upstream(target: &str) -> String {
    let rest = target
        .strip_prefix("/v1/ai")
        .or_else(|| target.strip_prefix("/v1/engine"));
    match rest {
        Some("/health") => "/health".to_string(),
        Some(r) => format!("/v1{r}"),
        None => target.to_string(),
    }
}

/// Whether `path` is the inference engine itself, as opposed to hanzod's own catalog.
#[allow(dead_code)]
pub fn proxied(path: &str) -> bool {
    let is_ai = (path == "/v1/ai" || path.starts_with("/v1/ai/"))
        && !(path == "/v1/ai/catalog" || path.starts_with("/v1/ai/catalog/"));
    let is_legacy_engine = (path == "/v1/engine" || path.starts_with("/v1/engine/"))
        && !(path == "/v1/engine/catalog" || path.starts_with("/v1/engine/catalog/"));
    is_ai || is_legacy_engine
}

/// Whether `path` is a top-level OpenAI/Anthropic inference path routed to local [`Engine`].
pub fn is_top_level_inference_path(path: &str) -> bool {
    path == "/v1/models"
        || path == "/v1/chat/completions"
        || path == "/v1/completions"
        || path == "/v1/embeddings"
        || path == "/v1/responses"
        || path == "/v1/messages"
        || path.starts_with("/v1/messages/")
}

/// The loaded entries of an engine's model list, each with what it accepts and, where the
/// engine's leases say, its size in memory. A sole loaded model owns every lease.
fn loaded_entries(list: &Value, leases: &[MemoryLeaseRecord]) -> Vec<Value> {
    let loaded: Vec<(&str, &Value)> = list["data"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|m| m["status"] == "loaded")
        .filter_map(|m| Some((m["id"].as_str()?, m)))
        .filter(|(id, _)| *id != "default")
        .collect();
    let named = leases
        .iter()
        .any(|l| loaded.iter().any(|(id, _)| *id == l.model_id));
    loaded
        .iter()
        .map(|(id, m)| {
            let bytes: usize = leases
                .iter()
                .filter(|l| l.model_id == *id || (!named && loaded.len() == 1))
                .map(|l| l.total_bytes)
                .sum();
            let mut entry = json!({ "id": id });
            if let Some(accepts) = m.get("input_modalities") {
                entry["accepts"] = accepts.clone();
            }
            if bytes > 0 {
                entry["bytes"] = json!(bytes);
            }
            entry
        })
        .collect()
}

/// Verify the spawned engine child is truly generation-ready (not `/health` or `/models` alone):
/// 1. `GET /health` returns HTTP 200.
/// 2. A bounded 1-token `POST /v1/chat/completions` probe returns HTTP 200 with a JSON `choices` array.
async fn verify_generation_ready(port: u16, is_llm: bool, probe: bool) -> bool {
    probe_generation_ready(port, is_llm, probe).await.is_some()
}

/// Probe `hanzo-engine` readiness and return the live served model IDs from `GET /v1/models`.
async fn probe_generation_ready(port: u16, is_llm: bool, probe: bool) -> Option<Vec<String>> {
    let addr: std::net::SocketAddr = ([127, 0, 0, 1], port).into();
    let call = |method: &str, target: &str, body: Vec<u8>, secs: u64| {
        let req = Request {
            method: method.into(),
            target: target.into(),
            headers: if body.is_empty() {
                vec![]
            } else {
                vec![("Content-Type".into(), "application/json".into())]
            },
            body,
        };
        async move {
            tokio::time::timeout(Duration::from_secs(secs), fetch(addr, &req))
                .await
                .ok()
                .and_then(Result::ok)
        }
    };
    if !matches!(call("GET", "/health", vec![], 5).await, Some(r) if r.status == 200) {
        return None;
    }
    // The engine names its own served model(s); asking for one by that name cannot miss.
    let models = call("GET", "/v1/models", vec![], 5).await.filter(|r| r.status == 200)?;
    let served_ids: Vec<String> = serde_json::from_slice::<Value>(&models.body)
        .ok()
        .and_then(|v| {
            let arr = v.get("data")?.as_array()?;
            let ids: Vec<String> = arr
                .iter()
                .filter_map(|item| item.get("id")?.as_str().map(str::to_owned))
                .filter(|id| !id.is_empty())
                .collect();
            (!ids.is_empty()).then_some(ids)
        })?;
    let model = served_ids[0].clone();
    // Embedding, reranking and drafter models cannot chat: health + models is their readiness.
    if !(is_llm && probe) {
        return Some(served_ids);
    }
    let body = serde_json::to_vec(&json!({
        "model": model,
        "messages": [{ "role": "user", "content": "ping" }],
        "max_tokens": 1,
        "temperature": 0.0,
        "stream": false,
    }))
    .unwrap_or_default();
    match call("POST", "/v1/chat/completions", body, 30).await {
        Some(r) if r.status == 200 => {
            let ok = serde_json::from_slice::<Value>(&r.body)
                .ok()
                .and_then(|v| v.get("choices").and_then(|c| c.as_array()).map(|a| !a.is_empty()))
                .unwrap_or(false);
            ok.then_some(served_ids)
        }
        _ => None,
    }
}

/// Enforce authenticated admin or matching-org operator authorization on mutating
/// engine lifecycle/management endpoints (`/load`, `/unload`, `/reload`, `/restart`,
/// mutating `/runtimes`, `/pull*`, `/bench`).
/// SuperAdmin predicate matches Hanzo IAM canonical rule: `owner == "admin"`.
/// Never trusts unverified caller labels or magic strings like `"local/key"`.
fn authorize_lifecycle_caller(standing: Standing<'_>) -> Result<(), Response> {
    match standing {
        Standing::Socket => Ok(()),
        Standing::Token(p) => {
            if p.owner == "admin" {
                return Ok(());
            }
            if let Some(local_id) = crate::me::effective_identity() {
                if !local_id.owner.is_empty() && local_id.owner == p.owner {
                    return Ok(());
                }
            }
            Err(Response::error(
                403,
                "engine lifecycle requires admin or matching node organization scope",
            ))
        }
        Standing::Open => Err(Response::error(
            403,
            "engine lifecycle requires an authenticated admin or matching-org operator",
        )),
    }
}

/// Whether `path` is a mutating admin engine-lifecycle route that must NEVER bypass
/// bearer authentication on HTTP (always requires an authenticated principal on `Via::Http`).
pub fn is_engine_lifecycle_admin_path(path: &str) -> bool {
    matches!(
        path,
        "/v1/ai/load"
            | "/v1/ai/unload"
            | "/v1/ai/reload"
            | "/v1/ai/restart"
            | "/v1/ai/spec"
            | "/v1/ai/swap"
            | "/v1/engine/load"
            | "/v1/engine/unload"
            | "/v1/engine/reload"
            | "/v1/engine/restart"
            | "/v1/engine/spec"
            | "/v1/engine/swap"
    )
}

/// Whether `(method, path)` is a mutating engine management request that must require
/// verified bearer authentication on `Via::Http` (never exempt as local inference).
pub fn is_engine_mutating_admin_request(method: &str, path: &str) -> bool {
    if is_engine_lifecycle_admin_path(path) {
        return true;
    }
    if method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("HEAD") {
        return false;
    }
    let Some(sub) = path
        .strip_prefix("/v1/ai")
        .or_else(|| path.strip_prefix("/v1/engine"))
    else {
        return false;
    };
    matches!(
        sub,
        "/runtimes" | "/pull" | "/pulls" | "/pull/cancel" | "/pulls/cancel" | "/bench"
    ) || sub.starts_with("/pulls/")
}

/// Whether `path` is a local inference route exempt from bearer auth on loopback
/// (still guarded by Host + Origin checks in `http.rs`).
/// Catalog routes (`/v1/ai/catalog`, `/v1/engine/catalog`) and mutating lifecycle routes
/// (`/v1/ai/{unload,reload,restart}`, `/v1/engine/{unload,reload,restart}`) stay bearer-protected.
pub fn is_local_inference_path(path: &str) -> bool {
    if is_engine_lifecycle_admin_path(path) {
        return false;
    }
    let is_ai = (path == "/v1/ai" || path.starts_with("/v1/ai/"))
        && !(path == "/v1/ai/catalog" || path.starts_with("/v1/ai/catalog/"));
    let is_legacy_engine = (path == "/v1/engine" || path.starts_with("/v1/engine/"))
        && !(path == "/v1/engine/catalog" || path.starts_with("/v1/engine/catalog/"));
    is_ai || is_legacy_engine || is_top_level_inference_path(path)
}

/// Whether `path` is a streaming inference endpoint that should be proxied
/// byte-for-byte in `http.rs` (preserving SSE streams). Control/telemetry routes
/// return false so they are answered natively by `hanzod` with zero 502s.
pub fn is_streamed_inference(method: &str, path: &str) -> bool {
    if method != "POST" {
        return false;
    }
    matches!(
        path,
        "/v1/ai/chat/completions"
            | "/v1/ai/completions"
            | "/v1/ai/messages"
            | "/v1/ai/responses"
            | "/v1/engine/chat/completions"
            | "/v1/engine/completions"
            | "/v1/engine/messages"
            | "/v1/engine/responses"
            | "/v1/chat/completions"
            | "/v1/completions"
            | "/v1/messages"
            | "/v1/responses"
    )
}

/// `hanzod.json`, hanzod's own settings document.
pub(crate) fn config_path() -> PathBuf {
    paths::data().join("hanzod.json")
}

pub(crate) fn config() -> Value {
    config_at(&config_path())
}

/// The settings document at `path`; empty when it is absent or does not parse.
pub(crate) fn config_at(path: &Path) -> Value {
    std::fs::read(path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn http_addr() -> String {
    paths::resolve_http_addr(&config())
}

/// Sets `<section>.<key>` in `hanzod.json`.
pub(crate) fn persist_field(section: &str, key: &str, val: Value) -> io::Result<()> {
    persist_at(&config_path(), section, &[(key, val)])
}

/// Serializes this process's read-modify-write of settings documents, so two
/// writers never drop each other's field.
static PERSIST: StdMutex<()> = StdMutex::new(());
/// Numbers each temporary file, so no two writes share one.
static PERSIST_SEQ: AtomicU64 = AtomicU64::new(0);

/// Sets `<section>.<key>` for each of `fields` in the settings document at `path`:
/// written whole to a temporary file created with the document's mode (`0600` for
/// a new one), then renamed into place, so a reader sees the old document or the
/// new one, never a part. A document that exists and is not a JSON object is
/// refused, never replaced, so one bad edit does not cost every other setting; an
/// empty one counts as `{}`.
pub(crate) fn persist_at(path: &Path, section: &str, fields: &[(&str, Value)]) -> io::Result<()> {
    let _held = PERSIST.lock().unwrap_or_else(|e| e.into_inner());
    let mut cfg = match std::fs::read(path) {
        Ok(b) if b.iter().all(u8::is_ascii_whitespace) => json!({}),
        Ok(b) => match serde_json::from_slice::<Value>(&b) {
            Ok(v) if v.is_object() => v,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{} is not a JSON object; left as it is", path.display()),
                ))
            }
        },
        Err(e) if e.kind() == io::ErrorKind::NotFound => json!({}),
        Err(e) => return Err(e),
    };
    if !cfg.get(section).is_some_and(Value::is_object) {
        cfg[section] = json!({});
    }
    for (key, val) in fields {
        cfg[section][*key] = val.clone();
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let bytes = serde_json::to_vec_pretty(&cfg).map_err(io::Error::other)?;
    let tmp = path.with_extension(format!(
        "json.{}.{}.tmp",
        std::process::id(),
        PERSIST_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let written = write_with_mode(&tmp, &bytes, std::fs::metadata(path).ok())
        .and_then(|()| std::fs::rename(&tmp, path));
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written
}

/// Writes `bytes` to a file at `path` that holds the permissions of `like` (`0600`
/// when there is none) from its creation, before any byte is in it.
fn write_with_mode(path: &Path, bytes: &[u8], like: Option<std::fs::Metadata>) -> io::Result<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    let mode = {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mode = like.map_or(0o600, |m| m.permissions().mode() & 0o7777);
        opts.mode(mode);
        mode
    };
    #[cfg(not(unix))]
    let _ = like;
    let mut f = opts.open(path)?;
    // The umask may have narrowed the mode at creation; set it exactly, still empty.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        f.set_permissions(std::fs::Permissions::from_mode(mode))?;
    }
    f.write_all(bytes)?;
    f.sync_all()
}

pub fn extract_model_from_body(body: &[u8]) -> Option<String> {
    if body.is_empty() {
        return None;
    }
    let v: Value = serde_json::from_slice(body).ok()?;
    v.get("model")
        .and_then(|m| m.as_str())
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned)
}

fn parse_query_usize(target: &str, key: &str) -> Option<usize> {
    let (_, query) = target.split_once('?')?;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return v.parse::<usize>().ok();
            }
        }
    }
    None
}

fn round1(x: f64) -> f64 {
    (x * 10.0).round() / 10.0
}

struct MemorySnapshot {
    total_bytes: u64,
    used_bytes: u64,
    available_bytes: u64,
    wired_limit_bytes: u64,
    engine_rss_bytes: u64,
}

fn memory_snapshot(engine_pid: Option<u32>) -> MemorySnapshot {
    let total = catalog::memory();
    let wired_limit = wired_limit_bytes(total);
    let (used, available) = system_used_available(total);
    let engine_rss = engine_pid.map(process_rss_bytes).unwrap_or(0);
    MemorySnapshot {
        total_bytes: total,
        used_bytes: used,
        available_bytes: available,
        wired_limit_bytes: wired_limit,
        engine_rss_bytes: engine_rss,
    }
}

fn wired_limit_bytes(total: u64) -> u64 {
    #[cfg(target_os = "macos")]
    {
        let mut mb: u64 = 0;
        let mut n = std::mem::size_of::<u64>();
        if let Ok(name) = std::ffi::CString::new("iogpu.wired_limit_mb") {
            let rc = unsafe {
                libc::sysctlbyname(
                    name.as_ptr(),
                    &mut mb as *mut u64 as *mut _,
                    &mut n,
                    std::ptr::null_mut(),
                    0,
                )
            };
            if rc == 0 && mb > 0 {
                return mb * (1 << 20);
            }
        }
        // Apple Silicon default recommended Metal working set (~75% of unified memory).
        (total / 4) * 3
    }
    #[cfg(not(target_os = "macos"))]
    {
        (total / 4) * 3
    }
}

fn system_used_available(total: u64) -> (u64, u64) {
    let available = crate::memory_admission::PhysicalMemory::read_host()
        .map(|m| m.available_bytes as u64);
    // Unknown reads as all of it on macOS, as none of it elsewhere.
    let available = available
        .unwrap_or(if cfg!(target_os = "macos") { total } else { 0 })
        .min(total);
    (total.saturating_sub(available), available)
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

/// Decode `%XX` percent-encoded segments (e.g. `owner%2Fname` -> `owner/name`).
fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(b) = u8::from_str_radix(hex, 16) {
                    out.push(b);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// One HTTP/1.1 request to a loopback upstream, answered whole (a streamed reply is
/// gathered; callers that need the stream use the loopback view, which is
/// proxied byte for byte).
pub async fn fetch(addr: std::net::SocketAddr, req: &Request) -> io::Result<Response> {
    fetch_with_auth(addr, req, None).await
}

pub async fn fetch_with_auth(
    addr: std::net::SocketAddr,
    req: &Request,
    upstream_auth: Option<&str>,
) -> io::Result<Response> {
    let port = addr.port();
    let mut s = TcpStream::connect(addr).await?;
    let mut head = format!(
        "{} {} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\nContent-Length: {}\r\n",
        req.method,
        req.target,
        req.body.len()
    );
    if let Some(auth) = upstream_auth {
        if !auth.contains(['\r', '\n']) {
            head.push_str(&format!("Authorization: {auth}\r\n"));
        }
    }
    for (k, v) in &req.headers {
        if !matches!(
            k.to_ascii_lowercase().as_str(),
            "host" | "content-length" | "connection" | "transfer-encoding" | "authorization"
        ) {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    head.push_str("\r\n");
    s.write_all(head.as_bytes()).await?;
    s.write_all(&req.body).await?;
    let mut raw = Vec::new();
    s.take(64 << 20).read_to_end(&mut raw).await?;
    parse_http(&raw)
}

fn parse_http(raw: &[u8]) -> io::Result<Response> {
    let bad = || io::Error::new(io::ErrorKind::InvalidData, "malformed engine response");
    let end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(bad)?;
    let head = std::str::from_utf8(&raw[..end]).map_err(|_| bad())?;
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .and_then(|l| l.split(' ').nth(1))
        .and_then(|s| s.parse().ok())
        .ok_or_else(bad)?;
    let mut headers = Vec::new();
    let mut chunked = false;
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            let (k, v) = (k.trim(), v.trim());
            if k.eq_ignore_ascii_case("transfer-encoding") && v.eq_ignore_ascii_case("chunked") {
                chunked = true;
            } else if !k.eq_ignore_ascii_case("content-length")
                && !k.eq_ignore_ascii_case("connection")
            {
                headers.push((k.to_string(), v.to_string()));
            }
        }
    }
    let body = &raw[end + 4..];
    let body = if chunked {
        dechunk(body).ok_or_else(bad)?
    } else {
        body.to_vec()
    };
    Ok(Response {
        status,
        headers,
        body,
    })
}

fn dechunk(mut b: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let eol = b.windows(2).position(|w| w == b"\r\n")?;
        let n = usize::from_str_radix(
            std::str::from_utf8(&b[..eol])
                .ok()?
                .split(';')
                .next()?
                .trim(),
            16,
        )
        .ok()?;
        b = &b[eol + 2..];
        if n == 0 {
            return Some(out);
        }
        out.extend_from_slice(b.get(..n)?);
        b = b.get(n + 2..)?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_chunked_reply_is_gathered() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let r = parse_http(raw).unwrap();
        assert_eq!(
            (r.status, r.body.as_slice()),
            (200, b"hello world".as_slice())
        );
        assert!(parse_http(b"garbage").is_err());
    }

    #[test]
    fn log_buffer_caps_at_max_and_tails() {
        let buf = LogBuffer::default();
        for i in 0..(MAX_LOG_LINES + 25) {
            buf.push("INFO", format!("line-{i}"));
        }
        let (tail, total) = buf.tail(5);
        assert_eq!(total as usize, MAX_LOG_LINES + 25);
        assert_eq!(tail.len(), 5);
        assert!(tail[4].ends_with(&format!("line-{}", MAX_LOG_LINES + 24)));
    }

    #[test]
    fn route_classifiers_match_openai_and_anthropic_paths() {
        assert!(is_local_inference_path("/v1/models"));
        assert!(is_local_inference_path("/v1/chat/completions"));
        assert!(is_local_inference_path("/v1/messages"));
        assert!(is_local_inference_path("/v1/messages/count_tokens"));
        assert!(is_local_inference_path("/v1/engine/status"));
        assert!(!is_local_inference_path("/v1/functions"));

        assert!(is_streamed_inference("POST", "/v1/chat/completions"));
        assert!(is_streamed_inference("POST", "/v1/messages"));
        assert!(is_streamed_inference("POST", "/v1/engine/chat/completions"));
        assert!(is_streamed_inference("POST", "/v1/engine/messages"));
        assert!(!is_streamed_inference("GET", "/v1/engine/status"));
        assert!(!is_streamed_inference("GET", "/v1/engine/models"));
        assert!(!is_streamed_inference("GET", "/v1/models"));
        assert!(!is_streamed_inference("POST", "/v1/engine/unload"));
    }

    #[tokio::test]
    async fn status_logs_models_and_unload_return_200_when_idle() {
        let pins = Arc::new(Pins::of("{}", "{}"));
        let eng = Engine::new(pins);

        let status = eng.handle_status().await;
        assert_eq!(status.status, 200);
        let sv: Value = serde_json::from_slice(&status.body).unwrap();
        assert_eq!(sv["engine_running"], false);
        assert!(sv["endpoints"]["openai_chat"]
            .as_str()
            .unwrap()
            .ends_with("/v1/chat/completions"));
        assert!(sv["endpoints"]["anthropic_messages"]
            .as_str()
            .unwrap()
            .ends_with("/v1/messages"));
        assert!(sv["runtimes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["id"] == "hanzo-engine"));

        let logs = eng.handle_logs("/v1/engine/logs?lines=10");
        assert_eq!(logs.status, 200);
        let lv: Value = serde_json::from_slice(&logs.body).unwrap();
        assert!(lv["total_lines"].as_u64().unwrap() >= 1);

        let unload = eng
            .handle_unload(
                "admin/test",
                Standing::Socket,
                &Request {
                    method: "POST".into(),
                    target: "/v1/engine/unload".into(),
                    headers: vec![],
                    body: vec![],
                },
            )
            .await;
        assert_eq!(unload.status, 200);
        let uv: Value = serde_json::from_slice(&unload.body).unwrap();
        assert_eq!(uv["unloaded"], true);
        assert_eq!(uv["was_running"], false);
        assert_eq!(uv["maintenance_paused"], true);

        let models = eng.handle_models().await;
        assert_eq!(models.status, 200);
        let mv: Value = serde_json::from_slice(&models.body).unwrap();
        assert_eq!(mv["object"], "list");
        assert!(mv["data"].is_array());
    }

    #[tokio::test]
    async fn pull_endpoints_support_concurrent_pulls_listing_and_cancel() {
        use std::io::{Read as _, Write as _};

        let tmp = tempfile::tempdir().unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                std::thread::spawn(move || {
                    let mut s = stream;
                    let mut buf = [0u8; 4096];
                    let Ok(n) = s.read(&mut buf) else { return };
                    let req = String::from_utf8_lossy(&buf[..n]);
                    if req.contains("org/one/resolve/") {
                        let body = vec![b'X'; 4096];
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = s.write_all(head.as_bytes());
                        let _ = s.write_all(&body);
                    } else if req.contains("org/two/resolve/") {
                        let head =
                            "HTTP/1.1 200 OK\r\nContent-Length: 65536\r\nConnection: close\r\n\r\n";
                        let _ = s.write_all(head.as_bytes());
                        let chunk = vec![b'Y'; 4096];
                        for _ in 0..16 {
                            if s.write_all(&chunk).is_err() {
                                break;
                            }
                            std::thread::sleep(Duration::from_millis(50));
                        }
                    }
                });
            }
        });

        let mgr = Arc::new(local_models::PullManager::with_config(
            format!("http://127.0.0.1:{port}"),
            tmp.path().join("models"),
        ));
        let eng = Engine::with_pull_manager(Arc::new(Pins::of("{}", "{}")), mgr);

        // 1. POST /v1/engine/pull for two repos concurrently.
        let r1 = eng
            .dispatch(Request {
                method: "POST".into(),
                target: "/v1/engine/pull".into(),
                headers: vec![],
                body: serde_json::to_vec(&json!({ "repo": "org/one", "file": "m.gguf" })).unwrap(),
            })
            .await
            .unwrap();
        let Reply::Whole(resp1) = r1 else {
            panic!("expected whole reply")
        };
        assert_eq!(resp1.status, 202);

        let r2 = eng
            .dispatch(Request {
                method: "POST".into(),
                target: "/v1/engine/pull".into(),
                headers: vec![],
                body: serde_json::to_vec(&json!({ "repo": "org/two", "file": "m2.gguf" })).unwrap(),
            })
            .await
            .unwrap();
        let Reply::Whole(resp2) = r2 else {
            panic!("expected whole reply")
        };
        assert_eq!(resp2.status, 202);

        // 2. GET /v1/engine/pulls lists both.
        let list_reply = eng
            .dispatch(Request {
                method: "GET".into(),
                target: "/v1/engine/pulls".into(),
                headers: vec![],
                body: vec![],
            })
            .await
            .unwrap();
        let Reply::Whole(list_resp) = list_reply else {
            panic!("expected whole reply")
        };
        assert_eq!(list_resp.status, 200);
        let lv: Value = serde_json::from_slice(&list_resp.body).unwrap();
        assert_eq!(lv["pulls"].as_array().unwrap().len(), 2);

        // 3. DELETE /v1/engine/pulls/org%2Ftwo cancels repo two cleanly.
        let del_reply = eng
            .dispatch(Request {
                method: "DELETE".into(),
                target: "/v1/engine/pulls/org%2Ftwo".into(),
                headers: vec![],
                body: vec![],
            })
            .await
            .unwrap();
        let Reply::Whole(del_resp) = del_reply else {
            panic!("expected whole reply")
        };
        assert_eq!(del_resp.status, 200);
        let dv: Value = serde_json::from_slice(&del_resp.body).unwrap();
        assert_eq!(dv["cancelled"], true);
        assert_eq!(dv["pull"]["status"], "cancelled");

        // 4. POST /v1/engine/pull/cancel also works (404 on unknown repo).
        let cancel_404 = eng
            .dispatch(Request {
                method: "POST".into(),
                target: "/v1/engine/pull/cancel".into(),
                headers: vec![],
                body: serde_json::to_vec(&json!({ "repo": "org/missing" })).unwrap(),
            })
            .await
            .unwrap();
        let Reply::Whole(c_resp) = cancel_404 else {
            panic!("expected whole reply")
        };
        assert_eq!(c_resp.status, 404);
    }

    #[test]
    fn the_files_set_for_one_model_are_not_asked_of_another() {
        let dir = tempfile::tempdir().unwrap();
        let ModelLaunchSpec::Local(mini) = dummy_launch_spec(dir.path()) else {
            unreachable!()
        };
        let files = |set: Value, m: &LocalModel| {
            let args = ModelLaunchSpec::Local(m.clone()).args("127.0.0.1", 36900, &set);
            let at = args.iter().position(|a| a == "-f")?;
            Some(args[at + 1].clone())
        };
        let set = |model: &str| json!({ "model": model, "gguf_files": "main.gguf;ple.gguf" });
        let both = Some("main.gguf;ple.gguf".to_string());
        assert_eq!(files(set(&mini.id), &mini), both);
        assert_eq!(files(set(&dir.path().display().to_string()), &mini), both);

        let mut whole = mini.clone();
        whole.id = "zen7-nvfp4".into();
        whole.path = dir.path().join("nvfp4");
        whole.gguf_file = None;
        assert_eq!(files(set(&mini.id), &whole), None);
        let mut other = mini.clone();
        other.id = "zen-eco".into();
        other.path = dir.path().join("eco");
        assert_eq!(files(set(&mini.id), &other), mini.gguf_file);
        assert_eq!(files(json!({"gguf_files": "main.gguf"}), &whole), None);
    }

    #[test]
    fn catalog_launch_spec_passes_companion_ple_gguf() {
        let ecfg = json!({});

        let mini = catalog::find("zen7-mini").expect("zen7-mini in catalog");
        let spec = ModelLaunchSpec::Catalog(mini);
        let args = spec.args("127.0.0.1", 36900, &ecfg);
        let f_pos = args.iter().position(|a| a == "-f").expect("-f flag present");
        assert_eq!(
            args[f_pos + 1],
            "Zen7-Mini-35B-A3B-PQ2_0.gguf;Zen7-Mini-35B-A3B-PLE-Q4_0.gguf"
        );
        let m_pos = args.iter().position(|a| a == "-m").expect("-m flag present");
        assert_eq!(args[m_pos + 1], "zenlm/zen7-mini-35b-a3b-GGUF");
        assert!(Engine::matches_active_or_alias("zen7-mini-gguf", "zen7-mini"));
        assert!(Engine::matches_active_or_alias("zen7-mini-gguf", "zenlm/zen7-mini"));

        let full = catalog::find("zen7").expect("zen7 in catalog");
        let full_spec = ModelLaunchSpec::Catalog(full);
        let full_args = full_spec.args("127.0.0.1", 36900, &ecfg);
        let ff_pos = full_args.iter().position(|a| a == "-f").expect("-f flag present");
        assert_eq!(
            full_args[ff_pos + 1],
            "Zen7-35B-A3B-Q4_K_M.gguf;Zen7-35B-A3B-PLE-Q8_0.gguf"
        );

        let eco = catalog::find("zen-eco-3b-agent").expect("zen-eco-3b-agent in catalog");
        let eco_spec = ModelLaunchSpec::Catalog(eco);
        let eco_args = eco_spec.args("127.0.0.1", 36900, &ecfg);
        let ef_pos = eco_args.iter().position(|a| a == "-f").expect("-f flag present");
        assert_eq!(eco_args[ef_pos + 1], "zen-eco-3b-agent-q4_k_m.gguf");
    }

    #[test]
    fn canonical_ai_routes_rewrite_for_upstream_engine() {
        assert_eq!(upstream("/v1/ai/models"), "/v1/models");
        assert_eq!(upstream("/v1/ai/chat/completions"), "/v1/chat/completions");
        assert_eq!(upstream("/v1/ai/embeddings"), "/v1/embeddings");
        assert_eq!(upstream("/v1/ai/decisions"), "/v1/decisions");
        assert_eq!(upstream("/v1/ai/health"), "/health");
        assert_eq!(upstream("/v1/engine/models"), "/v1/models");
        assert!(proxied("/v1/ai/models"));
        assert!(proxied("/v1/ai/chat/completions"));
        assert!(!proxied("/v1/ai/catalog"));
        assert!(!proxied("/v1/ai/catalog/pull"));
        assert!(proxied("/v1/engine/models"));
        assert!(!proxied("/v1/engine/catalog"));
    }

    /// Spawn a lightweight loopback listener simulating continuous control-plane subsystems
    /// (Quasar, SQL HA proxy, IAM, storage) sharing the same `hanzod` Tokio runtime.
    async fn spawn_mock_control_plane() -> (u16, Arc<AtomicU64>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let served = Arc::new(AtomicU64::new(0));
        let served_bg = Arc::clone(&served);
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                served_bg.fetch_add(1, Ordering::Relaxed);
                tokio::spawn(async move {
                    let mut buf = [0u8; 256];
                    let _ = stream.read(&mut buf).await;
                    let _ = stream
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                        .await;
                });
            }
        });
        (port, served)
    }

    async fn probe_control_plane(port: u16) -> bool {
        let Ok(mut s) = TcpStream::connect(("127.0.0.1", port)).await else {
            return false;
        };
        if s.write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .is_err()
        {
            return false;
        }
        let mut out = vec![0u8; 64];
        matches!(s.read(&mut out).await, Ok(n) if n > 0 && String::from_utf8_lossy(&out[..n]).contains("200 OK"))
    }

    #[tokio::test]
    async fn engine_unload_pauses_autostart_without_interrupting_control_plane() {
        let (cp_port, cp_served) = spawn_mock_control_plane().await;
        assert!(probe_control_plane(cp_port).await);

        let eng = Engine::new(Arc::new(Pins::of("{}", "{}")));
        let child = proc::bg_tokio_cmd("sleep")
            .arg("60")
            .spawn()
            .expect("spawn sleep");
        let pid = child.id().expect("child pid");
        *eng.child.lock().await = Some(child);
        *eng.child_pid.lock().unwrap() = Some(pid);
        *eng.port.lock().unwrap() = Some(36998);
        *eng.active_model.lock().unwrap() = Some("zen7".into());

        assert!(eng.autostart_should_run(true));

        // Explicit POST /v1/engine/unload terminates & reaps child and pauses autostart.
        let reply = eng
            .dispatch(Request {
                method: "POST".into(),
                target: "/v1/engine/unload".into(),
                headers: vec![],
                body: vec![],
            })
            .await
            .unwrap();
        let Reply::Whole(resp) = reply else {
            panic!("expected whole reply")
        };
        assert_eq!(resp.status, 200);
        let body: Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(body["status"], "unloaded");
        assert_eq!(body["was_running"], true);
        assert_eq!(body["maintenance_paused"], true);
        assert_eq!(body["subsystem_isolation"], "independent");

        // Autostart supervisor stays paused during maintenance/upgrades; child is reaped (no zombie).
        assert!(!eng.autostart_should_run(true));
        assert!(eng.port().is_none());
        assert!(eng.child.lock().await.is_none());

        // GET /v1/engine/health reports maintenance_paused cleanly.
        let h_reply = eng
            .dispatch(Request {
                method: "GET".into(),
                target: "/v1/engine/health".into(),
                headers: vec![],
                body: vec![],
            })
            .await
            .unwrap();
        let Reply::Whole(h_resp) = h_reply else {
            panic!("expected whole reply")
        };
        assert_eq!(h_resp.status, 200);
        let hv: Value = serde_json::from_slice(&h_resp.body).unwrap();
        assert_eq!(hv["status"], "maintenance_paused");
        assert_eq!(hv["maintenance_paused"], true);
        assert_eq!(hv["subsystem_isolation"], "independent");

        // Control plane remained 100% uninterrupted throughout Engine unload.
        assert!(probe_control_plane(cp_port).await);
        assert!(cp_served.load(Ordering::Relaxed) >= 2);
    }

    #[tokio::test]
    async fn engine_crash_is_reaped_fast_without_zombie_or_control_plane_interruption() {
        let (cp_port, cp_served) = spawn_mock_control_plane().await;
        assert!(probe_control_plane(cp_port).await);

        let eng = Engine::new(Arc::new(Pins::of("{}", "{}")));
        let child = proc::bg_tokio_cmd("sh")
            .args(["-c", "exit 42"])
            .spawn()
            .expect("spawn crashing child");
        let pid = child.id().expect("child pid");
        *eng.child.lock().await = Some(child);
        *eng.child_pid.lock().unwrap() = Some(pid);
        *eng.port.lock().unwrap() = Some(36997);
        *eng.active_model.lock().unwrap() = Some("zen7".into());

        // Wait briefly for `sh -c "exit 42"` to terminate, then verify refresh_liveness reaps it fast.
        let mut reaped = false;
        for _ in 0..40 {
            if eng.refresh_liveness().await.is_none() {
                reaped = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(reaped, "crashed engine child must be reaped immediately");
        assert_eq!(eng.last_exit_code(), Some(42));
        assert!(eng.child.lock().await.is_none());
        assert!(eng.active_model_id().is_none());

        // Control plane remained 100% uninterrupted after Engine crash.
        assert!(probe_control_plane(cp_port).await);
        assert!(cp_served.load(Ordering::Relaxed) >= 2);
    }

    #[tokio::test]
    async fn engine_unload_opt_out_and_reload_metadata_preserve_isolation() {
        let eng = Engine::new(Arc::new(Pins::of("{}", "{}")));
        *eng.cached_engine_version.lock().unwrap() = Some("old-1.7.109".into());

        // Default unload pauses autostart.
        let _ = eng
            .dispatch(Request {
                method: "POST".into(),
                target: "/v1/engine/unload".into(),
                headers: vec![],
                body: vec![],
            })
            .await
            .unwrap();
        assert!(eng.is_maintenance_paused());

        // Unload with resume_autostart=true does NOT pause autostart when idle.
        eng.maintenance_paused.store(false, Ordering::Release);
        let r2 = eng
            .dispatch(Request {
                method: "POST".into(),
                target: "/v1/engine/unload".into(),
                headers: vec![],
                body: serde_json::to_vec(&json!({ "resume_autostart": true })).unwrap(),
            })
            .await
            .unwrap();
        let Reply::Whole(resp2) = r2 else {
            panic!("expected whole reply")
        };
        let v2: Value = serde_json::from_slice(&resp2.body).unwrap();
        assert_eq!(v2["maintenance_paused"], false);
        assert!(eng.autostart_should_run(true));

        // Status endpoint always exposes independent subsystem metadata without 502.
        let s_reply = eng
            .dispatch(Request {
                method: "GET".into(),
                target: "/v1/engine/status".into(),
                headers: vec![],
                body: vec![],
            })
            .await
            .unwrap();
        let Reply::Whole(s_resp) = s_reply else {
            panic!("expected whole reply")
        };
        assert_eq!(s_resp.status, 200);
        let sv: Value = serde_json::from_slice(&s_resp.body).unwrap();
        assert_eq!(sv["subsystem_isolation"], "independent");
        assert_eq!(sv["maintenance_paused"], false);
        assert_eq!(sv["reload_count"], 0);
    }

    #[tokio::test]
    async fn engine_admin_lifecycle_routes_require_bearer_and_org_scope() {
        // Mutating lifecycle routes must NEVER be exempt from HTTP bearer auth.
        for path in [
            "/v1/ai/unload",
            "/v1/ai/reload",
            "/v1/ai/restart",
            "/v1/engine/unload",
            "/v1/engine/reload",
            "/v1/engine/restart",
        ] {
            assert!(
                is_engine_lifecycle_admin_path(path),
                "expected admin lifecycle path: {path}"
            );
            assert!(
                !is_local_inference_path(path),
                "mutating lifecycle path must require bearer auth on HTTP: {path}"
            );
        }
        assert!(is_local_inference_path("/v1/ai/status"));
        assert!(is_local_inference_path("/v1/ai/health"));
        assert!(is_local_inference_path("/v1/ai/chat/completions"));

        let eng = Engine::new(Arc::new(Pins::of("{}", "{}")));

        // Anonymous / unverified string callers are always rejected with 403 (fail closed).
        for caller in ["", "invalid", "foreign-org/attacker", "local/key", "admin/operator", "/noname", "noowner/"] {
            let r = eng
                .dispatch_as(
                    caller,
                    Request {
                        method: "POST".into(),
                        target: "/v1/ai/unload".into(),
                        headers: vec![],
                        body: vec![],
                    },
                )
                .await
                .unwrap();
            let Reply::Whole(resp) = r else {
                panic!("expected whole reply");
            };
            assert_eq!(
                resp.status, 403,
                "unverified caller `{caller}` must be rejected with 403 on /v1/ai/unload"
            );

            let rr = eng
                .dispatch_as(
                    caller,
                    Request {
                        method: "POST".into(),
                        target: "/v1/ai/reload".into(),
                        headers: vec![],
                        body: vec![],
                    },
                )
                .await
                .unwrap();
            let Reply::Whole(rresp) = rr else {
                panic!("expected whole reply");
            };
            assert_eq!(
                rresp.status, 403,
                "unverified caller `{caller}` must be rejected with 403 on /v1/ai/reload"
            );
        }

        // Verified token for org="local", name="key" must NEVER bypass org ownership.
        let spoofed_local_key = crate::auth::Principal {
            owner: "local".into(),
            name: "key".into(),
            sub: "u-spoof".into(),
            aud: vec![],
            azp: String::new(),
            token_type: "access-token".into(),
            class: String::new(),
            scope: String::new(),
            imp: false,
            acted: false,
            orgs: vec![],
        };
        let Reply::Whole(spoof_resp) = eng
            .dispatch_with_standing(
                "local/key",
                Standing::Token(&spoofed_local_key),
                Request {
                    method: "POST".into(),
                    target: "/v1/ai/unload".into(),
                    headers: vec![],
                    body: vec![],
                },
            )
            .await
            .unwrap()
        else {
            panic!("expected whole reply");
        };
        assert_eq!(
            spoof_resp.status, 403,
            "verified token with owner=local name=key must be rejected (no magic local/key bypass)"
        );

        // Verified SuperAdmin (`owner == "admin"`) is authorized.
        let superadmin = crate::auth::Principal {
            owner: "admin".into(),
            name: "operator".into(),
            sub: "u-admin".into(),
            aud: vec![],
            azp: String::new(),
            token_type: "access-token".into(),
            class: String::new(),
            scope: String::new(),
            imp: false,
            acted: false,
            orgs: vec![],
        };
        let ok = eng
            .dispatch_with_standing(
                "admin/operator",
                Standing::Token(&superadmin),
                Request {
                    method: "POST".into(),
                    target: "/v1/ai/unload".into(),
                    headers: vec![],
                    body: vec![],
                },
            )
            .await
            .unwrap();
        let Reply::Whole(ok_resp) = ok else {
            panic!("expected whole reply");
        };
        assert_eq!(ok_resp.status, 200);

        // Mutating management endpoints require auth over HTTP (never exempt as local inference).
        for (method, path) in [
            ("POST", "/v1/engine/pull"),
            ("POST", "/v1/engine/pulls"),
            ("POST", "/v1/engine/pull/cancel"),
            ("DELETE", "/v1/engine/pulls/org%2Fmodel"),
            ("POST", "/v1/engine/runtimes"),
            ("PUT", "/v1/engine/runtimes"),
            ("POST", "/v1/engine/bench"),
        ] {
            assert!(
                is_engine_mutating_admin_request(method, path),
                "{method} {path} must require auth on HTTP"
            );
            let Reply::Whole(unauth) = eng
                .dispatch_with_standing(
                    "local/key",
                    Standing::Token(&spoofed_local_key),
                    Request {
                        method: method.into(),
                        target: path.into(),
                        headers: vec![],
                        body: b"{}".to_vec(),
                    },
                )
                .await
                .unwrap()
            else {
                panic!("expected whole reply");
            };
            assert_eq!(unauth.status, 403, "{method} {path} must reject local/key with 403");
        }
        assert!(!is_engine_mutating_admin_request("GET", "/v1/engine/pulls"));
        assert!(!is_engine_mutating_admin_request("GET", "/v1/engine/runtimes"));
        assert!(!is_engine_mutating_admin_request("POST", "/v1/ai/chat/completions"));
    }

    #[tokio::test]
    async fn engine_readiness_requires_generation_not_models_alone() {
        let ready_for_gen = Arc::new(AtomicBool::new(false));
        let ready_flag = Arc::clone(&ready_for_gen);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                let flag = Arc::clone(&ready_flag);
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    // Drain the request body: closing with unread bytes resets the connection.
                    let mut sink = [0u8; 2048];
                    while let Ok(Ok(k)) =
                        tokio::time::timeout(Duration::from_millis(30), s.read(&mut sink)).await
                    {
                        if k == 0 {
                            break;
                        }
                    }
                    let (status, body) = if req.starts_with("GET /health") {
                        ("200 OK", r#"{"status":"ok"}"#)
                    } else if req.starts_with("GET /v1/models") {
                        ("200 OK", r#"{"object":"list","data":[{"id":"m"}]}"#)
                    } else if req.starts_with("POST /v1/chat/completions") {
                        if flag.load(Ordering::Acquire) {
                            ("200 OK", r#"{"choices":[{"message":{"content":"pong"}}]}"#)
                        } else {
                            ("503 Service Unavailable", r#"{"error":"model loading"}"#)
                        }
                    } else {
                        ("404 Not Found", "")
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                });
            }
        });

        // `/health` and `/v1/models` return 200, but generation is 503 -> NOT ready.
        assert!(!verify_generation_ready(port, true, true).await);

        // Once `/v1/chat/completions` produces a valid `choices` payload -> ready.
        ready_for_gen.store(true, Ordering::Release);
        assert!(verify_generation_ready(port, true, true).await);
    }

    #[cfg(unix)]
    fn write_test_script(path: &std::path::Path, body: &str) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(path, body).expect("write test script");
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
            .expect("chmod 700 test script");
    }

    #[cfg(unix)]
    fn dummy_launch_spec(dir: &std::path::Path) -> ModelLaunchSpec {
        let model_file = dir.join("dummy.gguf");
        std::fs::write(&model_file, b"GGUF").expect("write dummy gguf");
        ModelLaunchSpec::Local(LocalModel {
            title: "Test Zen7".into(),
            is_drafter: false,
            id: "test-zen7".into(),
            object: "model",
            created: 0,
            owned_by: "local".into(),
            path: dir.to_path_buf(),
            gguf_file: Some("dummy.gguf".into()),
            repo: None,
            format: "gguf",
            model_type: "llm",
            architecture: None,
            quantization: None,
            size_bytes: 1024,
            source: "hanzo",
            runtime: "hanzo-engine",
            loaded: false,
        })
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn engine_unload_cancels_in_progress_startup_and_reaps_child() {
        let tmp = tempfile::tempdir().unwrap();
        let slow_bin = tmp.path().join("fake-slow-engine");
        write_test_script(&slow_bin, "#!/bin/sh\nexec sleep 60\n");
        let spec = dummy_launch_spec(tmp.path());

        let eng = Arc::new(Engine::new(Arc::new(Pins::of("{}", "{}"))));
        let eng_bg = Arc::clone(&eng);
        let bin_bg = slow_bin.clone();
        let start_handle = tokio::spawn(async move {
            let _guard = eng_bg.lifecycle.lock().await;
            eng_bg
                .start_model_locked(
                    Some("test-zen7"),
                    Some(bin_bg),
                    Some(spec),
                    Duration::from_secs(60),
                )
                .await
        });

        // Wait until child is spawned into `eng.child`.
        let mut child_pid = None;
        for _ in 0..40 {
            if let Some(pid) = eng.child.lock().await.as_ref().and_then(|c| c.id()) {
                child_pid = Some(pid);
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let child_pid = child_pid.expect("slow engine child spawned");

        // Concurrent unload must cancel the in-progress startup quickly (<5s, not 60s) and reap child.
        let t0 = Instant::now();
        let _ = eng.unload_with_pause(true).await;
        let start_res = start_handle.await.unwrap();
        assert!(start_res.is_err(), "in-progress startup must be cancelled");
        assert!(
            t0.elapsed() < Duration::from_secs(5),
            "bounded cancel exceeded 5s: {:?}",
            t0.elapsed()
        );
        assert!(eng.is_maintenance_paused());
        assert!(!eng.autostart_should_run(true));
        assert!(eng.port().is_none());
        assert!(eng.child.lock().await.is_none());

        // Confirm child process is gone (reaped, no zombie).
        let mut alive = true;
        for _ in 0..20 {
            if unsafe { libc::kill(child_pid as i32, 0) } != 0 {
                alive = false;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(!alive, "cancelled child pid {child_pid} must not survive");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn engine_process_level_reload_preserves_quasar_and_control_plane_uptime() {
        use crate::ha::backend::StorageBackend;
        use crate::ha::cluster::{QuasarBackend, QuasarConfig};

        let tmp = tempfile::tempdir().unwrap();
        let qdir = tempfile::tempdir().unwrap();

        // Real embedded Quasar backend + loopback HTTP control plane sharing hanzod's runtime.
        let quasar: Arc<dyn StorageBackend> = Arc::new(
            QuasarBackend::open(QuasarConfig {
                data_dir: qdir.path().to_path_buf(),
                node_id: "reload-continuity-node".into(),
                listen_addr: String::new(),
                advertise_addr: String::new(),
                peers: Vec::new(),
                quorum: 1,
                heartbeat_interval: Duration::from_millis(100),
                lease_timeout: Duration::from_secs(2),
                rpc_timeout: Duration::from_secs(2),
                sync_writes: false,
                bft: None,
                peer_tls: None,
            })
            .await
            .unwrap(),
        );
        let (cp_port, cp_served) = spawn_mock_control_plane().await;

        let stop_probes = Arc::new(AtomicBool::new(false));
        let cp_failures = Arc::new(AtomicU64::new(0));
        let quasar_ops = Arc::new(AtomicU64::new(0));
        let quasar_failures = Arc::new(AtomicU64::new(0));

        let stop_bg = Arc::clone(&stop_probes);
        let cp_fail_bg = Arc::clone(&cp_failures);
        let q_bg = Arc::clone(&quasar);
        let q_ops_bg = Arc::clone(&quasar_ops);
        let q_fail_bg = Arc::clone(&quasar_failures);
        let probe_task = tokio::spawn(async move {
            let mut seq = 0u64;
            while !stop_bg.load(Ordering::Acquire) {
                if !probe_control_plane(cp_port).await {
                    cp_fail_bg.fetch_add(1, Ordering::Relaxed);
                }
                let key = format!("/ha/reload-continuity/{seq}");
                match q_bg.create(&key, b"alive".to_vec(), 0).await {
                    Ok(rev) if rev > 0 => {
                        q_ops_bg.fetch_add(1, Ordering::Relaxed);
                    }
                    _ => {
                        q_fail_bg.fetch_add(1, Ordering::Relaxed);
                    }
                }
                seq += 1;
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        });

        // Real Python subprocess mimicking `hanzo-engine serve --host H --port P ...`.
        let mk_fake_engine = |version: &str| {
            format!(
                r#"#!/usr/bin/env python3
import http.server, json, sys
host, port = "127.0.0.1", 0
args = sys.argv[1:]
for i, a in enumerate(args):
    if a == "--host" and i + 1 < len(args): host = args[i + 1]
    if a == "--port" and i + 1 < len(args): port = int(args[i + 1])
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        if self.path == "/health":
            b = json.dumps({{"status": "ok", "version": "{version}"}}).encode()
        else:
            b = json.dumps({{"object": "list", "data": [{{"id": "test-zen7"}}]}}).encode()
        self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        if n: self.rfile.read(n)
        b = json.dumps({{"choices": [{{"message": {{"content": "{version}"}}}}]}}).encode()
        self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
http.server.HTTPServer((host, port), H).serve_forever()
"#
            )
        };

        let bin = tmp.path().join("fake-hanzo-engine");
        write_test_script(&bin, &mk_fake_engine("v1"));
        let eng = Engine::new(Arc::new(Pins::of("{}", "{}")));

        // Boot generation 1.
        let port1 = {
            let _guard = eng.lifecycle.lock().await;
            eng.start_model_locked(
                Some("test-zen7"),
                Some(bin.clone()),
                Some(dummy_launch_spec(tmp.path())),
                Duration::from_secs(15),
            )
            .await
            .expect("boot fake engine v1")
        };
        let pid1 = eng.child_pid.lock().unwrap().expect("v1 pid");
        assert_eq!(eng.generation(), 1);
        *eng.cached_engine_version.lock().unwrap() = Some("v1".into());

        // Upgrade binary on disk to v2 and perform in-place reload.
        write_test_script(&bin, &mk_fake_engine("v2"));
        let port2 = eng
            .reload_model_with(
                Some("test-zen7"),
                Some(bin.clone()),
                Some(dummy_launch_spec(tmp.path())),
                Duration::from_secs(15),
            )
            .await
            .expect("reload fake engine v2");
        let pid2 = eng.child_pid.lock().unwrap().expect("v2 pid");
        assert_ne!(pid1, pid2, "reload must spawn a fresh process");
        assert_eq!(eng.generation(), 2);
        assert_eq!(eng.reload_count(), 1);
        assert!(eng.cached_engine_version.lock().unwrap().is_none());

        // Confirm v2 serves generation responses on port2.
        let r = fetch(
            ([127, 0, 0, 1], port2).into(),
            &Request {
                method: "POST".into(),
                target: "/v1/chat/completions".into(),
                headers: vec![("Content-Type".into(), "application/json".into())],
                body: serde_json::to_vec(&json!({"model": "test-zen7", "messages": [{"role":"user","content":"hi"}], "max_tokens": 1})).unwrap(),
            },
        )
        .await
        .unwrap();
        assert_eq!(r.status, 200);
        assert!(String::from_utf8_lossy(&r.body).contains("v2"));
        assert!(port1 > 0 && port2 > 0);

        // Confirm old PID is dead & reaped (no zombie).
        let mut old_alive = true;
        for _ in 0..20 {
            if unsafe { libc::kill(pid1 as i32, 0) } != 0 {
                old_alive = false;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(!old_alive, "old engine pid {pid1} must be reaped after reload");

        // Now verify failed-start rollback: replace binary with crashing script (exit 77).
        write_test_script(&bin, "#!/bin/sh\nexit 77\n");
        let fail_res = eng
            .reload_model_with(
                Some("test-zen7"),
                Some(bin.clone()),
                Some(dummy_launch_spec(tmp.path())),
                Duration::from_secs(15),
            )
            .await;
        assert!(fail_res.is_err(), "crashing binary reload must fail");
        assert_eq!(eng.last_exit_code(), Some(77));
        assert!(eng.port().is_none(), "failed reload must roll back port");
        assert!(eng.active_model_id().is_none(), "failed reload must clear active model");
        assert!(eng.child.lock().await.is_none(), "failed reload must reap child");

        // Stop background probes and verify 0 control-plane or Quasar interruptions.
        stop_probes.store(true, Ordering::Release);
        probe_task.await.unwrap();
        assert_eq!(cp_failures.load(Ordering::Relaxed), 0, "control plane had failures during reload");
        assert_eq!(quasar_failures.load(Ordering::Relaxed), 0, "Quasar had failures during reload");
        assert!(cp_served.load(Ordering::Relaxed) >= 5, "expected continuous control-plane probes");
        assert!(quasar_ops.load(Ordering::Relaxed) >= 5, "expected continuous Quasar writes");
    }

    // ---- lifecycle: real child processes ------------------------------------------------
    //
    // The "engine" is this test binary re-executed through a shell shim at
    // `$HOME/.hanzo/bin/hanzo-engine`; `engine.env` selects its behaviour. Env and data dir
    // are process-wide, so every lifecycle test holds the data directory alone.

    struct Rig {
        _tmp: tempfile::TempDir,
        pins: Arc<Pins>,
        model: PathBuf,
        port: u16,
        _data: paths::TestData,
    }

    fn rig(mode: &str, extra: Value) -> Rig {
        let tmp = tempfile::tempdir().unwrap();
        let bin = tmp.path().join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let shim = bin.join("hanzo-engine");
        std::fs::write(
            &shim,
            format!(
                "#!/bin/sh\nv=${{0##*/}}\ncase $v in hanzo-engine-*) FAKE_ENGINE_VERSION=${{v#hanzo-engine-}};; *) FAKE_ENGINE_VERSION=base;; esac\nexport FAKE_ENGINE_VERSION FAKE_ENGINE_ARGS=\"$*\"\nexec \"{}\" --exact engine::tests::fake_engine_child --nocapture --test-threads=1\n",
                std::env::current_exe().unwrap().display()
            ),
        )
        .unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let data = tmp.path().join("data");
        std::fs::create_dir_all(&data).unwrap();
        let model = tmp.path().join("fake-model.gguf");
        std::fs::write(&model, b"").unwrap();
        let port = proc::free_port().unwrap();
        let mut engine = json!({
            "bin": shim,
            "port": port,
            "autostart": false,
            "start_timeout_secs": 4,
            "env": { "FAKE_ENGINE_MODE": mode, "FAKE_ENGINE_PORT": port.to_string() },
        });
        for (k, v) in extra.as_object().cloned().unwrap_or_default() {
            engine[k] = v;
        }
        std::fs::write(
            data.join("hanzod.json"),
            serde_json::to_vec(&json!({ "engine": engine })).unwrap(),
        )
        .unwrap();
        let held = paths::TestData::at(&data);
        // The shim is pinned by digest, so no HOME or pin-policy change is needed.
        let pins = Arc::new(Pins::of(
            "{}",
            &json!({ "programs": { "hanzo-engine": {
                crate::pins::target(): crate::pins::sha256_file(&shim).unwrap()
            } } })
            .to_string(),
        ));
        Rig { _tmp: tmp, pins, model, port, _data: held }
    }

    /// The fake engine. A no-op unless spawned by a rig through the shim.
    #[test]
    fn fake_engine_child() {
        use std::io::{Read as _, Write as _};
        let Ok(mode) = std::env::var("FAKE_ENGINE_MODE") else { return };
        let port: u16 = std::env::var("FAKE_ENGINE_PORT").unwrap().parse().unwrap();
        // A binary named `hanzo-engine-<version>` is that version. What a version says of
        // itself, and how it fails, is in its name.
        let version = std::env::var("FAKE_ENGINE_VERSION").unwrap_or_default();
        if version.contains("broken") {
            std::process::exit(3);
        }
        if version.contains("hang") {
            loop {
                std::thread::sleep(Duration::from_secs(60));
            }
        }
        // The checkpoint it loaded is the directory its config names; its digest is that
        // name's.
        let args = std::env::var("FAKE_ENGINE_ARGS").unwrap_or_default();
        let checkpoint = args
            .split_whitespace()
            .skip_while(|a| *a != "--file")
            .nth(1)
            .and_then(|f| std::fs::read_to_string(f).ok())
            .and_then(|t| {
                t.lines()
                    .find_map(|l| l.trim().strip_prefix("model_id = \"").map(|r| r.trim_end_matches('"').to_string()))
            });
        let base_sha = if version.contains("wrongsha") {
            "cd".repeat(32)
        } else if let Some(dir) = &checkpoint {
            use sha2::{Digest, Sha256};
            hex::encode(Sha256::digest(dir.as_bytes()))
        } else {
            "ab".repeat(32)
        };
        match mode.as_str() {
            "exit" => std::process::exit(3),
            "hang" => loop {
                std::thread::sleep(Duration::from_secs(60));
            },
            "slow" => std::thread::sleep(Duration::from_millis(1500)),
            // Refused for memory: always, or until asked a second time.
            "full" | "freed" => {
                let asked = std::env::temp_dir().join(format!("fake-engine-{port}"));
                if mode == "full" || std::fs::remove_file(&asked).is_err() {
                    if mode == "freed" {
                        std::fs::write(&asked, b"").unwrap();
                    }
                    eprintln!("Error: {}: short by 3.00 GiB", crate::memory_admission::DENIED);
                    std::process::exit(1);
                }
            }
            _ => {}
        }
        let l = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
        let mut moved = 0u64;
        let mut wedged = false;
        for c in l.incoming() {
            let Ok(mut c) = c else { continue };
            let mut buf = [0u8; 4096];
            let n = c.read(&mut buf).unwrap_or(0);
            let head = String::from_utf8_lossy(&buf[..n]).to_string();
            // Drain the body: closing with unread bytes resets the connection.
            let _ = c.set_read_timeout(Some(Duration::from_millis(30)));
            while matches!(c.read(&mut buf), Ok(k) if k > 0) {}
            let line = head.lines().next().unwrap_or("");
            if mode == "silent" && line.starts_with("GET /v1/learning/identity") {
                // Takes the request and never answers it.
                std::thread::spawn(move || {
                    let _held = c;
                    std::thread::sleep(Duration::from_secs(60));
                });
                continue;
            }
            let (status, body) = if line.starts_with("GET /health") && wedged {
                let body = json!({
                    "status": "engine_unresponsive",
                    "engine": { "detail": "the engine thread has exited" },
                });
                (503, body.to_string())
            } else if line.starts_with("POST /wedge") {
                wedged = true;
                (200, "{}".to_string())
            } else if line.starts_with("GET /health") {
                (200, "ok".to_string())
            } else if line.starts_with("POST /v1/re_isq") {
                // Moves what the engine says of itself under the same generation.
                moved += 1;
                (200, "{}".to_string())
            } else if line.starts_with("GET /v1/learning/identity") {
                if mode == "unmeasured" {
                    (409, r#"{"error":"unmeasured"}"#.to_string())
                } else {
                    let pid = u64::from(std::process::id()) + moved;
                    let body = json!({
                        "model_id": "fake",
                        "identity_sha256": format!("{pid:064x}"),
                        "base_model_sha256": base_sha,
                        "engine_version": version.split('-').next().unwrap_or(""),
                        "binary_sha256": null,
                        "runtime_state": ["unmeasured:imatrix"],
                    });
                    (200, body.to_string())
                }
            } else if line.starts_with("GET /v1/models") {
                if version.contains("fewer") {
                    (200, r#"{"data":[{"id":"other"}]}"#.to_string())
                } else {
                    (200, r#"{"data":[{"id":"fake"}]}"#.to_string())
                }
            } else if line.starts_with("POST /v1/chat/completions") {
                if mode == "nogen" {
                    (500, "no generation".to_string())
                } else {
                    (200, r#"{"choices":[{"message":{"content":"p"}}]}"#.to_string())
                }
            } else {
                (404, String::new())
            };
            let _ = write!(
                c,
                "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    }

    mod swapping;
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    mod holding;

    #[cfg(unix)]
    fn gone(pid: u32) -> bool {
        // A zombie still answers kill(pid, 0); only a reaped child is ESRCH.
        for _ in 0..50 {
            if unsafe { libc::kill(pid as i32, 0) } == -1 {
                return true;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        false
    }

    fn engine(r: &Rig) -> Arc<Engine> {
        Arc::new(Engine::new(r.pins.clone()))
    }

    fn model(r: &Rig) -> String {
        r.model.display().to_string()
    }

    #[test]
    fn lifecycle_mutations_are_all_bearer_protected_paths() {
        for sub in ["load", "unload", "reload", "restart"] {
            assert!(is_engine_lifecycle_admin_path(&format!("/v1/engine/{sub}")));
            assert!(is_engine_lifecycle_admin_path(&format!("/v1/ai/{sub}")));
            assert!(!is_local_inference_path(&format!("/v1/engine/{sub}")));
        }
        assert!(is_local_inference_path("/v1/engine/status"));
        assert!(is_local_inference_path("/v1/chat/completions"));
    }

    #[tokio::test]
    async fn a_reload_that_fails_brings_the_previous_engine_back() {
        let r = rig("ok", json!({}));
        let e = engine(&r);
        e.start_model(Some(&model(&r))).await.unwrap();
        let shim = r._tmp.path().join("bin").join("hanzo-engine");
        let broken = shim.with_file_name("hanzo-engine-broken");
        std::fs::copy(&shim, &broken).unwrap();
        let cfg = paths::data().join("hanzod.json");
        let text = std::fs::read_to_string(&cfg).unwrap();
        std::fs::write(&cfg, text.replace(&shim.display().to_string(), &broken.display().to_string()))
            .unwrap();

        let why = e.reload_model(None).await.unwrap_err().to_string();
        assert!(why.contains("the previous engine runs again"), "{why}");
        assert_eq!(e.port(), Some(r.port));
        assert_eq!(e.reload_count(), 0);
        e.unload().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_child_someone_else_reaps_ends_the_start_with_its_last_error() {
        let tmp = tempfile::tempdir().unwrap();
        let bin = tmp.path().join("fake-dying-engine");
        write_test_script(&bin, "#!/bin/sh\necho 'Error: the drafter is missing' >&2\nsleep 1\nexit 1\n");
        let spec = dummy_launch_spec(tmp.path());
        let eng = Arc::new(Engine::new(Arc::new(Pins::of("{}", "{}"))));
        let asking = eng.clone();
        let asker = tokio::spawn(async move {
            loop {
                asking.refresh_liveness().await;
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });
        let start = Instant::now();
        let why = eng
            .reload_model_with(None, Some(bin), Some(spec), Duration::from_secs(60))
            .await
            .unwrap_err()
            .to_string();
        asker.abort();
        assert!(start.elapsed() < Duration::from_secs(20), "{:?}", start.elapsed());
        assert!(why.contains("the drafter is missing"), "{why}");
    }

    #[tokio::test]
    async fn reload_swaps_the_child_reaps_the_old_one_and_bumps_generation() {
        let r = rig("ok", json!({}));
        let e = engine(&r);
        let m = model(&r);
        let p1 = e.start_model(Some(&m)).await.unwrap();
        assert_eq!(p1, r.port);
        let pid1 = e.child_pid.lock().unwrap().unwrap();
        assert_eq!(e.generation(), 1);

        let p2 = e.reload_model(None).await.unwrap();
        assert_eq!(p2, r.port);
        let pid2 = e.child_pid.lock().unwrap().unwrap();
        assert_ne!(pid1, pid2);
        assert!(gone(pid1), "old engine must be reaped, not left a zombie");
        assert_eq!((e.generation(), e.reload_count()), (2, 1));

        assert!(e.unload_with_pause(true).await);
        assert!(gone(pid2));
        assert!(e.is_maintenance_paused() && e.port().is_none());
    }

    fn identity_of(r: &Response) -> Value {
        serde_json::from_slice(&r.body).unwrap()
    }

    fn digest_of(pid: u64) -> String {
        format!("{pid:064x}")
    }

    #[tokio::test]
    async fn the_identity_is_read_at_load_and_again_after_a_reload() {
        let r = rig("ok", json!({}));
        let e = engine(&r);
        // Nothing is started to answer: a host that has a standalone engine on the default port
        // answers from that one.
        let standalone = probe_standalone_engine().await.is_some();
        assert_eq!(e.handle_identity().await.status == 503, !standalone, "no engine, no identity");
        assert!(e.port().is_none());

        e.start_model(Some(&model(&r))).await.unwrap();
        let pid1 = u64::from(e.child_pid.lock().unwrap().unwrap());
        {
            let kept = e.identity.lock().unwrap();
            let kept = kept.as_ref().expect("read at load");
            assert_eq!((kept.generation, &kept.identity.identity_sha256), (1, &digest_of(pid1)));
        }
        let served = e.handle_identity().await;
        assert_eq!(served.status, 200);
        assert_eq!(
            identity_of(&served),
            json!({
                "model_id": "fake", "generation": 1, "identity_sha256": digest_of(pid1),
                "base_model_sha256": "ab".repeat(32), "binary_sha256": null,
                "runtime_state": ["unmeasured:imatrix"],
            })
        );

        e.reload_model(None).await.unwrap();
        let pid2 = u64::from(e.child_pid.lock().unwrap().unwrap());
        assert_ne!(pid1, pid2);
        let served = identity_of(&e.handle_identity().await);
        assert_eq!((served["generation"].as_u64(), served["identity_sha256"].clone()), (Some(2), json!(digest_of(pid2))));

        e.unload().await;
        assert_eq!(e.handle_identity().await.status == 503, !standalone);
        assert!(e.identity.lock().unwrap().is_none(), "an unloaded engine's read is dropped");
    }

    #[tokio::test]
    async fn what_changes_the_engine_is_read_again_and_a_generation_is_not_such_a_change() {
        let r = rig("ok", json!({}));
        let e = engine(&r);
        e.start_model(Some(&model(&r))).await.unwrap();
        let pid = u64::from(e.child_pid.lock().unwrap().unwrap());
        let call = |method: &str, target: &str| {
            let req = Request { method: method.into(), target: target.into(), headers: vec![], body: b"{}".to_vec() };
            let e = e.clone();
            async move { e.dispatch_as("admin/test", req).await.unwrap() }
        };
        assert_eq!(identity_of(&e.handle_identity().await)["identity_sha256"], json!(digest_of(pid)));

        // A read and a generation leave what was read in place.
        call("GET", "/v1/engine/models").await;
        call("POST", "/v1/engine/chat/completions").await;
        assert!(e.identity.lock().unwrap().is_some());

        // `/v1/re_isq` moves the engine's identity under the same generation.
        call("POST", "/v1/engine/re_isq").await;
        assert!(e.identity.lock().unwrap().is_none());
        let served = identity_of(&e.handle_identity().await);
        assert_eq!((served["generation"].as_u64(), served["identity_sha256"].clone()), (Some(1), json!(digest_of(pid + 1))));
        assert!(e.identity.lock().unwrap().is_some(), "and the new read is kept");
        e.unload().await;
    }

    #[tokio::test]
    async fn an_engine_that_measured_nothing_declares_no_identity() {
        let r = rig("unmeasured", json!({}));
        let e = engine(&r);
        e.start_model(Some(&model(&r))).await.unwrap();
        assert!(e.identity.lock().unwrap().is_none());
        let served = e.handle_identity().await;
        assert_eq!(served.status, 409);
        assert!(identity_of(&served).get("identity_sha256").is_none());
        e.unload().await;
    }

    #[tokio::test]
    async fn an_engine_that_does_not_answer_is_an_error_within_the_bound_not_a_hang() {
        let r = rig("silent", json!({}));
        let e = engine(&r);
        let loaded = Instant::now();
        e.start_model(Some(&model(&r))).await.unwrap();
        let wait = crate::attest::IDENTITY_TIMEOUT;
        assert!(loaded.elapsed() < wait + Duration::from_secs(4), "the load did not wait on it");
        assert!(e.logs.tail(50).0.iter().any(|l| l.contains("identity not read at load")));

        let asked = Instant::now();
        let served = e.handle_identity().await;
        assert_eq!(served.status, 502);
        assert!(identity_of(&served)["error"].as_str().unwrap().contains("no answer"));
        assert!(asked.elapsed() < wait + Duration::from_secs(2));
        e.unload().await;
    }

    #[tokio::test]
    async fn models_alone_is_not_ready() {
        let r = rig("nogen", json!({}));
        let e = engine(&r);
        let err = e.start_model(Some(&model(&r))).await.unwrap_err();
        assert!(err.to_string().contains("did not come up"), "{err}");
        assert!(e.logs.tail(50).0.iter().any(|l| l.contains("failed generation readiness")));
        assert!(e.port().is_none() && e.child.lock().await.is_none());
        // The attempt consumed a generation number, but nothing was published as serving.
        assert_eq!((e.generation(), e.active_model_id()), (1, None));
    }

    #[tokio::test]
    async fn generation_probe_can_be_disabled_per_config() {
        let r = rig("nogen", json!({ "generation_probe": false }));
        let e = engine(&r);
        e.start_model(Some(&model(&r))).await.unwrap();
        assert_eq!(e.generation(), 1);
        e.unload().await;
    }

    #[tokio::test]
    async fn an_engine_refused_for_memory_says_why() {
        let r = rig("full", json!({}));
        let e = engine(&r);
        let err = e.start_model(Some(&model(&r))).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::OutOfMemory);
        assert!(err.to_string().ends_with("short by 3.00 GiB"), "{err}");
        assert!(e.port().is_none() && e.child.lock().await.is_none());
    }

    #[tokio::test]
    async fn a_start_may_wait_for_memory_and_then_serve() {
        let r = rig("freed", json!({ "admit_wait_secs": 1 }));
        let e = engine(&r);
        e.start_model(Some(&model(&r))).await.unwrap();
        assert!(e.logs.tail(50).0.iter().any(|l| l.contains("waiting for memory")));
        e.unload().await;
    }

    #[tokio::test]
    async fn failed_start_rolls_back_without_persisting_the_model() {
        let r = rig("exit", json!({ "model": "previous-model" }));
        let e = engine(&r);
        let t = Instant::now();
        let resp = e
            .handle_reload(
                "admin/root",
                Standing::Socket,
                &Request {
                    method: "POST".into(),
                    target: "/v1/engine/reload".into(),
                    headers: vec![],
                    body: serde_json::to_vec(&json!({ "model": model(&r) })).unwrap(),
                },
            )
            .await;
        assert_eq!(resp.status, 502);
        assert!(t.elapsed() < Duration::from_secs(10), "an early exit must fail fast");
        assert_eq!(e.last_exit_code(), Some(3));
        assert!(e.port().is_none() && e.child.lock().await.is_none());
        assert_eq!(config()["engine"]["model"], "previous-model");
        assert_eq!(e.reload_count(), 0);
    }

    #[tokio::test]
    async fn unload_during_startup_cancels_within_a_bound_and_reaps() {
        let r = rig("hang", json!({}));
        let e = engine(&r);
        let m = model(&r);
        let starting = tokio::spawn({
            let e = e.clone();
            async move { e.start_model(Some(&m)).await }
        });
        // Wait until the child exists.
        for _ in 0..100 {
            if e.logs.tail(50).0.iter().any(|l| l.contains("starting hanzo-engine")) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let t = Instant::now();
        e.unload_with_pause(true).await;
        assert!(t.elapsed() < Duration::from_secs(8), "unload took {:?}", t.elapsed());
        let err = starting.await.unwrap().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Interrupted);
        assert!(e.port().is_none() && e.child.lock().await.is_none());
        assert!(e.is_maintenance_paused());
    }

    #[tokio::test]
    async fn autostart_and_inference_cannot_override_a_maintenance_pause() {
        let r = rig("ok", json!({}));
        let e = engine(&r);
        e.unload_with_pause(true).await;
        let err = e.start_auto(Some(&model(&r))).await.unwrap_err();
        assert!(err.to_string().contains("paused for maintenance"), "{err}");
        assert!(e.port().is_none());
        // An operator reload resumes it.
        e.reload_model(Some(&model(&r))).await.unwrap();
        assert!(!e.is_maintenance_paused() && e.port().is_some());
        e.unload().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_reload_unload_autostart_leave_exactly_one_coherent_state() {
        let r = rig("slow", json!({}));
        let e = engine(&r);
        let m = model(&r);
        let mut seen_pids = Vec::new();
        for round in 0..3 {
            let mut tasks = Vec::new();
            for i in 0..6u32 {
                let (e, m) = (e.clone(), m.clone());
                tasks.push(tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(u64::from(i) * 120)).await;
                    match (round + i) % 3 {
                        0 => e.reload_model(Some(&m)).await.map(|_| ()),
                        1 => e.start_auto(Some(&m)).await.map(|_| ()),
                        _ => {
                            e.unload_with_pause(i % 2 == 0).await;
                            Ok(())
                        }
                    }
                }));
            }
            for t in tasks {
                // Each op either succeeds, is superseded, or is refused by the pause.
                if let Err(err) = t.await.unwrap() {
                    assert!(
                        err.kind() == io::ErrorKind::Interrupted
                            || err.to_string().contains("paused for maintenance"),
                        "unexpected failure: {err}"
                    );
                }
            }
            if let Some(pid) = *e.child_pid.lock().unwrap() {
                seen_pids.push(pid);
            }
            // Coherent: port and child agree.
            assert_eq!(e.port().is_some(), e.child.lock().await.is_some());
        }
        let live = *e.child_pid.lock().unwrap();
        e.unload_with_pause(false).await;
        assert!(e.port().is_none() && e.child.lock().await.is_none());
        for pid in seen_pids.into_iter().chain(live) {
            assert!(gone(pid), "engine pid {pid} leaked");
        }
    }

    #[tokio::test]
    async fn a_crashed_engine_is_reaped_by_liveness() {
        let r = rig("ok", json!({}));
        let e = engine(&r);
        e.start_model(Some(&model(&r))).await.unwrap();
        let pid = e.child_pid.lock().unwrap().unwrap();
        unsafe { libc::kill(pid as i32, libc::SIGKILL) };
        let mut cleared = false;
        for _ in 0..100 {
            if e.refresh_liveness().await.is_none() {
                cleared = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(cleared && gone(pid));
        assert_eq!(e.last_exit_code(), None); // signalled: no exit code
    }

    #[tokio::test]
    async fn an_unresponsive_engine_is_replaced_without_autostart() {
        let r = rig("ok", json!({}));
        let e = engine(&r);
        e.start_model(Some(&model(&r))).await.unwrap();
        let first = e.child_pid.lock().unwrap().unwrap();
        e.supervise().await;
        assert_eq!(e.child_pid.lock().unwrap().unwrap(), first, "a healthy engine stays");

        let wedge = Request {
            method: "POST".into(),
            target: "/wedge".into(),
            headers: vec![],
            body: vec![],
        };
        fetch(([127, 0, 0, 1], r.port).into(), &wedge).await.unwrap();
        e.supervise().await;
        assert!(gone(first), "the unresponsive engine is stopped and reaped");
        let second = e.child_pid.lock().unwrap().unwrap();
        assert_ne!(first, second);
        assert!(e.active_model_id().is_some());
        e.unload().await;
    }

    #[tokio::test]
    async fn a_crashed_engine_is_started_again_and_a_second_crash_backs_off() {
        let r = rig("ok", json!({}));
        let e = engine(&r);
        e.start_model(Some(&model(&r))).await.unwrap();
        let crash = |pid: u32| unsafe { libc::kill(pid as i32, libc::SIGKILL) };
        let exited = || async {
            while e.refresh_liveness().await.is_some() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };

        let first = e.child_pid.lock().unwrap().unwrap();
        crash(first);
        exited().await;
        assert!(e.loaded_model_ids().is_empty(), "a dead engine is not listed as loaded");
        e.supervise().await;
        let second = e.child_pid.lock().unwrap().unwrap();
        assert_ne!(first, second);

        crash(second);
        exited().await;
        e.supervise().await;
        assert!(e.port().is_none(), "the second failure in a row waits");
        let err = e.start_auto(Some(&model(&r))).await.unwrap_err();
        assert!(err.to_string().contains("keeps failing"), "{err}");

        // A deliberate unload ends the debt.
        e.unload().await;
        e.supervise().await;
        assert!(e.port().is_none() && e.recovery.lock().unwrap().owed().is_none());
    }

    #[tokio::test]
    async fn embedded_mode_selection_and_status_metadata() {
        let pins = Arc::new(Pins::load(&PathBuf::from("/nonexistent/pins.json")));
        let eng = Engine::new(pins);

        // Explicit external binary override always selects managed child path.
        let with_bin = json!({ "bin": "/usr/local/bin/hanzo-engine" });
        assert!(!eng.should_use_embedded(&with_bin, None));
        assert!(!eng.should_use_embedded(&json!({}), Some(&PathBuf::from("/tmp/shim"))));

        // Without overrides, embedded mode follows the compile-time feature flag.
        let prev_ext = std::env::var("HANZOD_ENGINE_EXTERNAL").ok();
        std::env::remove_var("HANZOD_ENGINE_EXTERNAL");
        assert_eq!(
            eng.should_use_embedded(&json!({}), None),
            Engine::is_embedded_build()
        );
        std::env::set_var("HANZOD_ENGINE_EXTERNAL", "1");
        assert!(!eng.should_use_embedded(&json!({}), None));
        match prev_ext {
            Some(v) => std::env::set_var("HANZOD_ENGINE_EXTERNAL", v),
            None => std::env::remove_var("HANZOD_ENGINE_EXTERNAL"),
        }

        // Status endpoint exposes embedded capability and multi-model in-process list.
        *eng.embedded_models.lock().unwrap() =
            vec!["zen7".into(), "zen7-coder".into(), "zen7-mini".into()];
        assert_eq!(
            eng.loaded_model_ids(),
            vec![
                "zen7".to_string(),
                "zen7-coder".to_string(),
                "zen7-mini".to_string(),
            ]
        );
        let resp = eng.handle_status().await;
        assert_eq!(resp.status, 200);
        let sv: Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(
            sv["versions"]["hanzo_engine_embedded"],
            Engine::is_embedded_build()
        );
        assert_eq!(
            sv["versions"]["hanzo_engine_mode"],
            if Engine::is_embedded_build() {
                "embedded"
            } else {
                "managed"
            }
        );
        if Engine::is_embedded_build() {
            assert_eq!(sv["versions"]["hanzo_engine_installed"], true);
            assert!(sv["versions"]["hanzo_engine"]
                .as_str()
                .is_some_and(|v| v.starts_with("hanzo ")));
        }
        let active_ids: Vec<&str> = sv["active_models"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|m| m["id"].as_str())
            .collect();
        assert!(active_ids.contains(&"zen7"));
        assert!(active_ids.contains(&"zen7-coder"));
        assert!(active_ids.contains(&"zen7-mini"));
    }

    #[test]
    fn normalize_body_preserves_from_config_served_models_and_maps_checkpoint_aliases() {
        let eng = Engine::new(Arc::new(Pins::of("{}", "{}")));
        *eng.active_model.lock().unwrap() = Some("zen7-35b-a3b-v2l-evo-nvfp4".into());
        *eng.served_models.lock().unwrap() = vec![
            "zen7".into(),
            "zen7-coder".into(),
            "zen7-cyber".into(),
        ];

        for model in ["zen7", "zen7-coder", "zen7-cyber", "default"] {
            let body = serde_json::to_vec(&json!({ "model": model, "messages": [] })).unwrap();
            let out: Value = serde_json::from_slice(&eng.normalize_body_for_active(body)).unwrap();
            assert_eq!(out["model"], model, "served alias {model} must pass through verbatim");
        }

        for alias in ["zen7-35b-a3b-v2l-evo-nvfp4", "zenlm/zen7"] {
            let body = serde_json::to_vec(&json!({ "model": alias, "messages": [] })).unwrap();
            let out: Value = serde_json::from_slice(&eng.normalize_body_for_active(body)).unwrap();
            assert_eq!(out["model"], "zen7", "alias {alias} should map to served zen7");
        }
    }

    #[test]
    fn served_model_matches_hint_handles_exact_case_and_paths() {
        let served = vec![
            "zen7".to_string(),
            "Zen7-Coder-35B-A3B-mlx-4bit".to_string(),
            "/Users/a/.hanzo/models/Zen7-Cyber-35B-A3B-mlx-4bit".to_string(),
            "/data/models/Zen7-Mini-35B-A3B-PQ2_0.gguf".to_string(),
        ];

        // Exact match
        assert_eq!(
            served_model_matches_hint(&served, "zen7").as_deref(),
            Some("zen7")
        );
        assert_eq!(
            served_model_matches_hint(&served, "Zen7-Coder-35B-A3B-mlx-4bit").as_deref(),
            Some("Zen7-Coder-35B-A3B-mlx-4bit")
        );

        // Case-insensitive match
        assert_eq!(
            served_model_matches_hint(&served, "ZEN7-CODER-35B-A3B-MLX-4BIT").as_deref(),
            Some("Zen7-Coder-35B-A3B-mlx-4bit")
        );

        // Path-to-basename match (hint is full path, served is basename)
        assert_eq!(
            served_model_matches_hint(
                &served,
                "/Users/a/.hanzo/models/Zen7-Coder-35B-A3B-mlx-4bit"
            )
            .as_deref(),
            Some("Zen7-Coder-35B-A3B-mlx-4bit")
        );
        assert_eq!(
            served_model_matches_hint(
                &served,
                "/Users/a/.hanzo/models/Zen7-Coder-35B-A3B-mlx-4bit/"
            )
            .as_deref(),
            Some("Zen7-Coder-35B-A3B-mlx-4bit")
        );

        // Basename-to-path match (served is full path, hint is basename)
        assert_eq!(
            served_model_matches_hint(&served, "Zen7-Cyber-35B-A3B-mlx-4bit").as_deref(),
            Some("/Users/a/.hanzo/models/Zen7-Cyber-35B-A3B-mlx-4bit")
        );

        // Path-stem match (.gguf stripped)
        assert_eq!(
            served_model_matches_hint(&served, "Zen7-Mini-35B-A3B-PQ2_0").as_deref(),
            Some("/data/models/Zen7-Mini-35B-A3B-PQ2_0.gguf")
        );

        // Mismatches & empty inputs
        assert_eq!(served_model_matches_hint(&served, "zen7-unknown"), None);
        assert_eq!(served_model_matches_hint(&served, ""), None);
        assert_eq!(served_model_matches_hint(&served, "   "), None);
        assert_eq!(served_model_matches_hint(&[], "zen7"), None);
    }

    #[test]
    fn zen7_launch_spec_args_defaults_and_overrides() {
        let ecfg = json!({});

        // Zen 7 catalog model: --lsa on by default, --prefix-cache-n 16, --no-advertise
        let zen7 = catalog::find("zen7").expect("zen7 in catalog");
        let zen7_args = ModelLaunchSpec::Catalog(zen7).args("127.0.0.1", 36900, &ecfg);
        assert!(zen7_args.iter().any(|a| a == "--lsa"));
        assert!(zen7_args.iter().any(|a| a == "--no-advertise"));
        let pc_pos = zen7_args
            .iter()
            .position(|a| a == "--prefix-cache-n")
            .expect("--prefix-cache-n present");
        assert_eq!(zen7_args[pc_pos + 1], "16");

        // Local Zen-7 hyphenated model also gets --lsa by default
        assert!(is_zen7_model_id("Zen7-Coder-35B-A3B-mlx-4bit"));
        assert!(is_zen7_model_id("zen-7-coder"));
        assert!(!is_zen7_model_id("zen-eco-3b-agent"));

        // Explicit lsa: false override disables --lsa even for Zen 7
        let lsa_off = json!({ "lsa": false, "prefix_cache_n": 32 });
        let overridden_args = ModelLaunchSpec::Catalog(zen7).args("127.0.0.1", 36900, &lsa_off);
        assert!(!overridden_args.iter().any(|a| a == "--lsa"));
        let pc_pos = overridden_args
            .iter()
            .position(|a| a == "--prefix-cache-n")
            .expect("--prefix-cache-n present");
        assert_eq!(overridden_args[pc_pos + 1], "32");

        // Non-Zen 7 model keeps --lsa off by default, still gets --prefix-cache-n 16
        let eco = catalog::find("zen-eco-3b-agent").expect("zen-eco-3b-agent in catalog");
        let eco_args = ModelLaunchSpec::Catalog(eco).args("127.0.0.1", 36900, &ecfg);
        assert!(!eco_args.iter().any(|a| a == "--lsa"));
        assert!(eco_args.iter().any(|a| a == "--no-advertise"));
        let pc_pos = eco_args
            .iter()
            .position(|a| a == "--prefix-cache-n")
            .expect("--prefix-cache-n present");
        assert_eq!(eco_args[pc_pos + 1], "16");
    }

    #[tokio::test]
    async fn start_model_instant_zero_restart_switches_within_running_engine() {
        let eng = Engine::new(Arc::new(Pins::of("{}", "{}")));
        let child = proc::bg_tokio_cmd("sleep")
            .arg("60")
            .spawn()
            .expect("spawn sleep");
        let pid = child.id().expect("child pid");
        *eng.child.lock().await = Some(child);
        *eng.child_pid.lock().unwrap() = Some(pid);
        *eng.port.lock().unwrap() = Some(36996);
        *eng.active_model.lock().unwrap() = Some("zen7".into());
        *eng.served_models.lock().unwrap() = vec![
            "zen7".into(),
            "Zen7-Coder-35B-A3B-mlx-4bit".into(),
        ];
        eng.maintenance_paused.store(true, Ordering::Release);
        let gen_before = eng.generation();

        let t0 = Instant::now();
        let port = eng
            .start_model(Some("/Users/a/.hanzo/models/Zen7-Coder-35B-A3B-mlx-4bit"))
            .await
            .expect("instant switch succeeds");
        let elapsed = t0.elapsed();

        assert_eq!(port, 36996);
        assert_eq!(eng.generation(), gen_before, "engine must not restart");
        assert_eq!(*eng.child_pid.lock().unwrap(), Some(pid));
        assert_eq!(
            eng.active_model_id().as_deref(),
            Some("Zen7-Coder-35B-A3B-mlx-4bit")
        );
        assert!(!eng.is_maintenance_paused());
        assert!(
            elapsed < Duration::from_millis(200),
            "hot switch took {elapsed:?}"
        );
        let (lines, _) = eng.logs.tail(10);
        assert!(
            lines.iter().any(|l| l.contains(
                "instant zero-restart switch to `Zen7-Coder-35B-A3B-mlx-4bit` inside running hanzo-engine on port 36996"
            )),
            "expected hot-switch log line, got: {lines:?}"
        );

        eng.unload().await;
    }

    #[test]
    fn engine_env_passthrough_includes_fast_load_tuning_vars() {
        for key in [
            "HANZO_NO_MMAP_PREFETCH",
            "HANZO_PARALLEL_LOAD",
            "HANZO_RESIDENT_CONTENT_DEDUP",
        ] {
            assert!(
                ENGINE_ENV_PASSTHROUGH.contains(&key),
                "missing fast-load env var {key} from ENGINE_ENV_PASSTHROUGH"
            );
        }
    }

    #[tokio::test]
    async fn loaded_models_come_from_the_engines_list_with_what_they_accept() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let stub = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = stub.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = stub.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf).await;
            let body = r#"{"object":"list","data":[
                {"id":"default","input_modalities":["text","image"]},
                {"id":"zen7","status":"loaded","input_modalities":["text","image"]},
                {"id":"kai","status":"loaded","input_modalities":["text"]},
                {"id":"idle","status":"unloaded"}]}"#;
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = s.write_all(format!("{head}{body}").as_bytes()).await;
        });
        let eng = Engine::new(Arc::new(Pins::of("{}", "{}")));
        assert!(eng.loaded().await.is_empty());
        *eng.port.lock().unwrap() = Some(port);
        assert_eq!(
            eng.loaded().await,
            vec![
                json!({ "id": "zen7", "accepts": ["text", "image"] }),
                json!({ "id": "kai", "accepts": ["text"] }),
            ]
        );
    }

    #[test]
    fn a_loaded_model_is_sized_by_its_leases() {
        let lease = |model: &str, bytes| MemoryLeaseRecord {
            lease_id: model.into(),
            pid: 1,
            process_start_ticks: None,
            model_id: model.into(),
            weights_bytes: bytes,
            kv_bytes: 0,
            overhead_bytes: 0,
            total_bytes: bytes,
            updated_at_unix: 0,
        };
        let entry = |id: &str| json!({ "id": id, "status": "loaded" });
        let two = json!({ "data": [entry("a"), entry("b")] });
        let sized = loaded_entries(&two, &[lease("a", 3), lease("a", 4), lease("b", 5)]);
        assert_eq!(
            sized,
            vec![
                json!({ "id": "a", "bytes": 7 }),
                json!({ "id": "b", "bytes": 5 })
            ]
        );
        // A lease under another name is the sole model's; between two it is nobody's.
        let one = json!({ "data": [entry("a")] });
        assert_eq!(loaded_entries(&one, &[lease("/w/a", 9)])[0]["bytes"], 9);
        assert!(loaded_entries(&two, &[lease("/w/a", 9)])[0]
            .get("bytes")
            .is_none());
    }

    #[test]
    fn local_vlm_spec_uses_auto_subcommand_is_llm_and_bypasses_from_config() {
        let tmp = tempfile::tempdir().unwrap();
        let toml_path = tmp.path().join("stale.toml");
        let missing_dir = tmp.path().join("missing-zen7-4bit");
        std::fs::write(
            &toml_path,
            format!(
                "[[models]]\nalias = \"Zen7-35B-A3B-v2g-mlx-4bit-clean\"\nmodel_id = \"{}\"\n",
                missing_dir.display()
            ),
        )
        .unwrap();
        assert!(config_file_local_weights_missing(&toml_path));

        let vlm = ModelLaunchSpec::Local(LocalModel {
            id: "zen6-nano-mlx".into(),
            object: "model",
            created: 1,
            owned_by: "local".into(),
            title: "Zen 6 Nano".into(),
            path: tmp.path().join("zen6-nano-mlx"),
            gguf_file: None,
            repo: None,
            format: "mlx",
            model_type: "vlm",
            architecture: None,
            quantization: Some("8bit".into()),
            size_bytes: 1_280_000_000,
            source: "hanzo",
            runtime: "hanzo-engine",
            is_drafter: false,
            loaded: false,
        });
        assert!(vlm.is_llm());

        let cfg_ecfg = json!({ "config_file": toml_path.display().to_string() });
        let args = vlm.per_model_args("127.0.0.1", 36900, &cfg_ecfg);
        assert_eq!(args[0], "serve");
        assert!(args.iter().any(|a| a == "auto"));
        assert!(!args.iter().any(|a| a == "text"));
        assert!(!args.iter().any(|a| a == "from-config"));

        let hinted = vlm.args_with_hint("127.0.0.1", 36900, &cfg_ecfg, Some("zen6-nano-mlx"));
        assert_eq!(hinted, args);

        assert_eq!(
            config_file_for_launch(&cfg_ecfg, Some("does-not-exist-model")),
            None
        );
    }
}

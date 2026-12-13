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
//!
//! OpenAI + Anthropic/Claude inference endpoints (both `/v1/*` and `/v1/engine/*`):
//! - `POST /v1/chat/completions`       & `/v1/engine/chat/completions`
//! - `POST /v1/completions`            & `/v1/engine/completions`
//! - `POST /v1/embeddings`             & `/v1/engine/embeddings`
//! - `POST /v1/responses`              & `/v1/engine/responses`
//! - `POST /v1/messages`               & `/v1/engine/messages`
//! - `POST /v1/messages/count_tokens`  & `/v1/engine/messages/count_tokens`

use crate::catalog::{self, Entry};
use crate::local_models::{self, LocalModel};
use crate::paths;
use crate::pins::Pins;
use crate::proc;
use crate::runtimes;
use crate::table::{Fut, Reply, Subsystem};
use crate::zap::{Request, Response};
use serde_json::{json, Value};
use std::collections::{HashSet, VecDeque};
use std::io;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::process::Child;
use tokio::sync::Mutex;

const MAX_LOG_LINES: usize = 1000;
const IDLE_TIMEOUT: Duration = Duration::from_secs(900);
const DEFAULT_ENGINE_PORT: u16 = 36900;

/// Probe whether a standalone `hanzo-engine` is already healthy on the canonical loopback port.
async fn probe_standalone_engine() -> Option<u16> {
    let req = Request {
        method: "GET".into(),
        target: "/health".into(),
        headers: vec![],
        body: vec![],
    };
    let ok = tokio::time::timeout(
        Duration::from_millis(150),
        fetch(([127, 0, 0, 1], DEFAULT_ENGINE_PORT).into(), &req),
    )
    .await
    .ok()
    .and_then(Result::ok)
    .is_some_and(|r| r.status == 200);
    ok.then_some(DEFAULT_ENGINE_PORT)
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

    /// Whether the model generates text and so must answer a one-token completion to be ready.
    fn is_llm(&self) -> bool {
        match self {
            ModelLaunchSpec::Catalog(e) => {
                local_models::infer_model_type(e.id, None, false) == "llm"
            }
            ModelLaunchSpec::Local(m) => m.model_type == "llm" && !m.is_drafter,
        }
    }

    pub fn estimated_weights_bytes(&self) -> usize {
        match self {
            ModelLaunchSpec::Catalog(e) => usize::try_from(e.bytes).unwrap_or(usize::MAX),
            ModelLaunchSpec::Local(m) => usize::try_from(m.size_bytes).unwrap_or(usize::MAX),
        }
    }

    fn args(&self, bind_host: &str, port: u16, ecfg: &Value) -> Vec<String> {
        let max_seqs = ecfg.get("max_seqs").and_then(|v| v.as_u64()).unwrap_or(4);
        let prefix_cache_n = ecfg
            .get("prefix_cache_n")
            .and_then(|v| v.as_u64())
            .unwrap_or(8);
        let ctx_len = ecfg
            .get("context_len")
            .and_then(|v| v.as_u64())
            .unwrap_or(131072);
        let lsa = ecfg.get("lsa").and_then(|v| v.as_bool()).unwrap_or(false);
        let paged_attn = ecfg
            .get("paged_attn")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);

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
                for s in ["text", "--format", "gguf", "-m", e.repo, "-f", e.file] {
                    a.push(s.to_string());
                }
            }
            ModelLaunchSpec::Local(m) => {
                a.push("text".into());
                let gfile_override = ecfg
                    .get("gguf_files")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.trim().is_empty())
                    .map(str::to_string)
                    .or_else(|| m.gguf_file.clone());
                if let Some(gfile) = gfile_override {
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

pub struct Engine {
    pins: Arc<Pins>,
    child: Mutex<Option<Child>>,
    child_pid: StdMutex<Option<u32>>,
    port: StdMutex<Option<u16>>,
    active_model: StdMutex<Option<String>>,
    active_models: StdMutex<Vec<String>>,
    daemon_started: Instant,
    engine_started: StdMutex<Option<Instant>>,
    last_used: StdMutex<Instant>,
    inflight_consumer_requests: AtomicUsize,
    last_consumer_activity_epoch_ms: AtomicU64,
    reaper_active: StdMutex<bool>,
    logs: Arc<LogBuffer>,
    metrics: LocalMetrics,
    cached_engine_version: StdMutex<Option<String>>,
    pulls: Arc<local_models::PullManager>,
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
    reload_count: AtomicU64,
    last_exit_code: StdMutex<Option<i32>>,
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
        Engine {
            pins,
            child: Mutex::new(None),
            child_pid: StdMutex::new(None),
            port: StdMutex::new(None),
            active_model: StdMutex::new(None),
            active_models: StdMutex::new(Vec::new()),
            daemon_started: Instant::now(),
            engine_started: StdMutex::new(None),
            last_used: StdMutex::new(Instant::now()),
            inflight_consumer_requests: AtomicUsize::new(0),
            last_consumer_activity_epoch_ms: AtomicU64::new(0),
            reaper_active: StdMutex::new(false),
            logs,
            metrics: LocalMetrics::default(),
            cached_engine_version: StdMutex::new(None),
            pulls,
            maintenance_paused: AtomicBool::new(false),
            epoch: AtomicU64::new(0),
            lifecycle: Mutex::new(()),
            generation: AtomicU64::new(0),
            launch_hint: StdMutex::new(None),
            reload_count: AtomicU64::new(0),
            last_exit_code: StdMutex::new(None),
        }
    }

    /// True if an operator explicitly unloaded the engine for maintenance/upgrade.
    pub fn is_maintenance_paused(&self) -> bool {
        self.maintenance_paused.load(Ordering::Acquire)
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

    /// Verify whether the managed child process is still alive and reap/clear stale state on exit.
    pub async fn refresh_liveness(&self) -> Option<u16> {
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
            *self.port.lock().unwrap() = None;
            *self.child_pid.lock().unwrap() = None;
            *self.active_model.lock().unwrap() = None;
            self.active_models.lock().unwrap().clear();
            *self.engine_started.lock().unwrap() = None;
            *self.last_exit_code.lock().unwrap() = code;
            self.logs.push(
                "WARN",
                format!("hanzo-engine child exited and reaped (code={code:?})"),
            );
        }
        self.port()
    }

    pub fn active_model_id(&self) -> Option<String> {
        self.active_model.lock().unwrap().clone()
    }

    pub fn active_models_list(&self) -> Vec<String> {
        let list = self.active_models.lock().unwrap().clone();
        if !list.is_empty() {
            return list;
        }
        self.active_model_id().into_iter().collect()
    }

    pub fn inflight_consumer_requests(&self) -> usize {
        self.inflight_consumer_requests.load(Ordering::Acquire)
    }

    pub fn secs_since_last_consumer_activity(&self) -> Option<u64> {
        let last_ms = self.last_consumer_activity_epoch_ms.load(Ordering::Acquire);
        if last_ms == 0 {
            return None;
        }
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0);
        Some(now_ms.saturating_sub(last_ms) / 1000)
    }

    pub(crate) fn enter_consumer_request(&self) -> ConsumerRequestGuard<'_> {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0);
        self.inflight_consumer_requests.fetch_add(1, Ordering::AcqRel);
        self.last_consumer_activity_epoch_ms
            .store(now_ms, Ordering::Release);
        ConsumerRequestGuard {
            count: &self.inflight_consumer_requests,
            last_ms: &self.last_consumer_activity_epoch_ms,
        }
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
        persist_engine_field("model", json!(id))?;
        if self.port().is_some() {
            self.start_model(Some(id)).await?;
        }
        Ok(())
    }

    /// Start (or restart) `hanzo-engine` on the specified or default model.
    pub async fn start_model(&self, model_hint: Option<&str>) -> io::Result<u16> {
        self.epoch.fetch_add(1, Ordering::AcqRel);
        let _guard = self.lifecycle.lock().await;
        // An explicit operator start is the one thing that lifts a maintenance pause.
        self.maintenance_paused.store(false, Ordering::Release);
        self.start_model_locked(model_hint, None, None, Self::start_timeout())
            .await
    }

    /// Internal serialized startup implementation supporting explicit binary/spec/timeout
    /// injection for process-level lifecycle tests without environment switches.
    async fn start_model_locked(
        &self,
        model_hint: Option<&str>,
        bin_override: Option<PathBuf>,
        spec_override: Option<ModelLaunchSpec>,
        startup_timeout: Duration,
    ) -> io::Result<u16> {
        let my_epoch = self.epoch.load(Ordering::Acquire);
        self.unload_locked(false).await;

        let full_cfg = config();
        let ecfg = full_cfg.get("engine").cloned().unwrap_or_default();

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

        let config_file = if !skip_pin_check && spec_override.is_none() {
            ecfg.get("config_file")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
                .filter(|p| p.is_file())
        } else {
            None
        };

        let (spec, spec_label, is_llm_probe, launch_args, bind_host, port) = if let Some(cfg_path) =
            config_file
        {
            let parsed_port = parse_toml_server_port(&cfg_path);
            let port = if skip_pin_check {
                proc::free_port()?
            } else {
                parsed_port
                    .or_else(|| {
                        ecfg.get("port")
                            .and_then(|v| v.as_u64())
                            .and_then(|p| u16::try_from(p).ok())
                            .filter(|&p| p > 0)
                    })
                    .unwrap_or(DEFAULT_ENGINE_PORT)
            };
            let bind_host = ecfg
                .get("bind_host")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("127.0.0.1");
            let est_bytes = ecfg
                .get("estimated_weights_bytes")
                .and_then(|v| v.as_u64())
                .and_then(|n| usize::try_from(n).ok())
                .unwrap_or(48 * 1024 * 1024 * 1024);
            if !skip_pin_check {
                if let Err(err) =
                    crate::memory_admission::check_spawn_admission("zen7-multi-model", est_bytes)
                {
                    self.logs
                        .push("ERROR", format!("unified-memory admission denied: {err}"));
                    return Err(err);
                }
            }
            let args = vec![
                "from-config".to_string(),
                "-f".to_string(),
                cfg_path.to_string_lossy().to_string(),
            ];
            let label = ecfg
                .get("model")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("zen7")
                .to_string();
            (None, label, true, args, bind_host, port)
        } else {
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
                if let Err(err) = crate::memory_admission::check_spawn_admission(
                    spec.id(),
                    spec.estimated_weights_bytes(),
                ) {
                    self.logs
                        .push("ERROR", format!("unified-memory admission denied: {err}"));
                    return Err(err);
                }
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
            let launch_args = spec.args(bind_host, port, &ecfg);
            let id = spec.id().to_string();
            let is_llm = spec.is_llm();
            (Some(spec), id, is_llm, launch_args, bind_host, port)
        };
        let _ = spec;
        let probe_generation = ecfg
            .get("generation_probe")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        self.logs.push(
            "INFO",
            format!("starting hanzo-engine on {bind_host}:{port} with model `{spec_label}`"),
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
            [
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
                "IGPU_MEMORY_FRACTION",
            ]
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
        if let Some(stderr) = child.stderr.take() {
            let logs = self.logs.clone();
            tokio::spawn(async move {
                let mut lines = BufReader::new(stderr).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    logs.push("ENGINE", line);
                }
            });
        }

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
        let mut cancelled = false;
        let mut early_exit: Option<Option<i32>> = None;
        while Instant::now() < deadline {
            if self.epoch.load(Ordering::Acquire) != my_epoch {
                cancelled = true;
                break;
            }
            {
                let mut slot = self.child.lock().await;
                if let Some(c) = slot.as_mut() {
                    if let Ok(Some(status)) = c.try_wait() {
                        *slot = None;
                        early_exit = Some(status.code());
                        break;
                    }
                }
            }
            if verify_generation_ready(port, is_llm_probe, probe_generation).await {
                if self.epoch.load(Ordering::Acquire) != my_epoch {
                    cancelled = true;
                    break;
                }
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
                return Err(io::Error::other(format!(
                    "hanzo-engine exited before becoming healthy (code={code:?}); check GET /v1/engine/logs"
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

        let live_models = fetch_live_model_ids(port).await;
        let primary_label = if live_models.iter().any(|m| m == &spec_label) || live_models.is_empty()
        {
            spec_label.clone()
        } else {
            live_models.first().cloned().unwrap_or_else(|| spec_label.clone())
        };
        *self.port.lock().unwrap() = Some(port);
        *self.child_pid.lock().unwrap() = pid;
        *self.launch_hint.lock().unwrap() = model_hint.map(str::to_owned);
        *self.active_model.lock().unwrap() = Some(primary_label.clone());
        *self.active_models.lock().unwrap() = if live_models.is_empty() {
            vec![primary_label.clone()]
        } else {
            live_models
        };
        *self.engine_started.lock().unwrap() = Some(Instant::now());
        *self.last_used.lock().unwrap() = Instant::now();
        self.logs.push(
            "INFO",
            format!(
                "hanzo-engine ready on {bind_host}:{port} serving `{}` (generation={gen})",
                self.active_models_list().join(", ")
            ),
        );
        Ok(port)
    }

    /// Ensure `hanzo-engine` child is running if not already alive.
    /// If a standalone `hanzo-engine` is already healthy on `127.0.0.1:36900`, reuse it.
    pub async fn ensure_native(&self, model_hint: Option<&str>) -> io::Result<u16> {
        // Check if child is still alive on its port.
        if let Some(port) = self.port() {
            let alive = {
                let mut guard = self.child.lock().await;
                matches!(guard.as_mut().map(|c| c.try_wait()), Some(Ok(None)))
            };
            if alive {
                self.touch();
                return Ok(port);
            }
            *self.port.lock().unwrap() = None;
            *self.child_pid.lock().unwrap() = None;
            *self.active_model.lock().unwrap() = None;
            *self.engine_started.lock().unwrap() = None;
        }
        if let Some(port) = probe_standalone_engine().await {
            self.touch();
            let live = fetch_live_model_ids(port).await;
            if !live.is_empty() {
                *self.active_models.lock().unwrap() = live;
            }
            return Ok(port);
        }
        self.start_auto(model_hint).await
    }

    /// Start on behalf of inference demand. Queues behind any operator transition and never
    /// lifts a maintenance pause.
    async fn start_auto(&self, model_hint: Option<&str>) -> io::Result<u16> {
        let _guard = self.lifecycle.lock().await;
        if self.is_maintenance_paused() {
            return Err(io::Error::other(
                "hanzo-engine is paused for maintenance; POST /v1/engine/reload or /v1/engine/load resumes it",
            ));
        }
        if let Some(port) = self.port() {
            return Ok(port);
        }
        self.start_model_locked(model_hint, None, None, Self::start_timeout())
            .await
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
        let _guard = self.lifecycle.lock().await;
        self.unload_locked(pause_autostart).await
    }

    async fn unload_locked(&self, pause_autostart: bool) -> bool {
        if pause_autostart {
            self.maintenance_paused.store(true, Ordering::Release);
        }
        let was_running = self.port().is_some();
        *self.port.lock().unwrap() = None;
        *self.child_pid.lock().unwrap() = None;
        *self.active_model.lock().unwrap() = None;
        self.active_models.lock().unwrap().clear();
        *self.engine_started.lock().unwrap() = None;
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
        self.epoch.fetch_add(1, Ordering::AcqRel);
        let _guard = self.lifecycle.lock().await;
        let prev_model = model_hint
            .map(str::to_owned)
            .or_else(|| self.launch_hint.lock().unwrap().clone())
            .or_else(|| self.active_model_id());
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
        let port = self
            .start_model_locked(
                prev_model.as_deref(),
                bin_override,
                spec_override,
                startup_timeout,
            )
            .await?;
        // Counted only when the new engine is generation-ready.
        self.reload_count.fetch_add(1, Ordering::Relaxed);
        Ok(port)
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
                let Some(timeout) = Self::configured_idle_timeout() else {
                    continue;
                };
                if engine.port().is_some() {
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

    /// Supervise resident `hanzo-engine` when `engine.autostart == true` in `hanzod.json`:
    /// boots `engine.model` (e.g. `zen7-35b-a3b`) on `hanzod` startup and restarts it cleanly
    /// if the process ever exits, while strictly respecting `maintenance_paused` and `memory_admission`.
    pub fn spawn_autostart_supervisor(self: &Arc<Self>) {
        let engine = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                let ecfg = config().get("engine").cloned().unwrap_or_default();
                let autostart = ecfg
                    .get("autostart")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if engine.autostart_should_run(autostart) {
                    // Serialize under lifecycle lock and re-check maintenance_paused to prevent
                    // TOCTOU respawn races with concurrent unload/reload operations.
                    let _guard = engine.lifecycle.lock().await;
                    if engine.autostart_should_run(autostart)
                        && engine.refresh_liveness().await.is_none()
                    {
                        let model = ecfg
                            .get("model")
                            .and_then(|v| v.as_str())
                            .map(str::to_string);
                        if let Err(e) = engine
                            .start_model_locked(model.as_deref(), None, None, Self::start_timeout())
                            .await
                        {
                            engine.logs.push(
                                "WARN",
                                format!("resident hanzo-engine autostart failed ({e}); will retry"),
                            );
                        }
                    }
                }
                tokio::time::sleep(Duration::from_secs(10)).await;
            }
        });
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
            if matches!(
                norm,
                "zen7"
                    | "zen-7"
                    | "zen7-35b"
                    | "zen7-35b-a3b"
                    | "zen7-coder"
                    | "zen7-cyber"
                    | "zen/zen7"
            ) || crate::kai_guard::is_zen7_kai2_model(&req_low)
            {
                return true;
            }
        }
        false
    }

    /// Resolve an explicit model name from the currently co-resident models, before falling back
    /// to Zen7 single-model alias collapse. Preserves distinct served IDs (`zen7`, `zen7-mini`,
    /// `zen7-coder`, `zen7-cyber`) when loaded simultaneously in multi-model mode.
    fn resolve_exact_loaded_model(&self, requested: &str) -> Option<String> {
        let req_norm = requested.trim().to_ascii_lowercase();
        let req_tail = req_norm
            .strip_prefix("zenlm/")
            .or_else(|| req_norm.strip_prefix("hanzo/"))
            .unwrap_or(&req_norm);
        let loaded = self.active_models_list();
        for m in &loaded {
            if m.eq_ignore_ascii_case(requested)
                || m.eq_ignore_ascii_case(&req_norm)
                || m.eq_ignore_ascii_case(req_tail)
            {
                return Some(m.clone());
            }
        }
        None
    }

    /// Rewrite `"model"` in a JSON inference payload ONLY to its matching loaded model ID (never
    /// collapsing `zen7-coder`/`zen7-cyber`/`zen7-mini` into `zen7` when that model is natively
    /// co-resident).
    pub fn normalize_body_for_active(&self, body: Vec<u8>) -> Vec<u8> {
        let Ok(mut val) = serde_json::from_slice::<Value>(&body) else {
            return body;
        };
        let Some(req_m) = val.get("model").and_then(|v| v.as_str()) else {
            return body;
        };
        if let Some(exact) = self.resolve_exact_loaded_model(req_m) {
            if exact != req_m {
                val["model"] = json!(exact);
                if let Ok(encoded) = serde_json::to_vec(&val) {
                    return encoded;
                }
            }
            return body;
        }
        let Some(active) = self.active_model_id() else {
            return body;
        };
        if req_m != active && Self::matches_active_or_alias(&active, req_m) {
            val["model"] = json!(active);
            if let Ok(encoded) = serde_json::to_vec(&val) {
                return encoded;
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
    ) -> Result<(u16, String), Response> {
        let default_rt = runtimes::default_runtime_id();

        // 0. Fast-path: if our native managed `hanzo-engine` is already running and serves
        //    `model_hint` (or its canonical Zen7/default alias), route straight to it with zero external probes!
        if default_rt == "hanzo-engine" {
            if let (Some(port), Some(active)) =
                (self.refresh_liveness().await, self.active_model_id())
            {
                let exact_match = model_hint
                    .and_then(|m| self.resolve_exact_loaded_model(m))
                    .is_some();
                if exact_match
                    || model_hint.map_or(true, |m| Self::matches_active_or_alias(&active, m))
                {
                    self.touch();
                    return Ok((port, "hanzo-engine".into()));
                }
            }
        }

        // 1. If the user explicitly selected an external runtime as default, try it first.
        if default_rt != "hanzo-engine" {
            if let Some((rt_id, port)) =
                runtimes::find_running_upstream(model_hint, Some(&default_rt)).await
            {
                return Ok((port, rt_id));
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
                    return Ok((rt.port, rt.id.clone()));
                }
            }
        }

        // 3. Default path: native `hanzo-engine` (Metal/CUDA/ROCm/Rust).
        match self.ensure_native(model_hint).await {
            Ok(port) => Ok((port, "hanzo-engine".into())),
            Err(native_err) => {
                // 4. Clean federation fallback: if any local runtime (oMLX / Ollama / LM Studio / llama.cpp)
                //    is already online, route to it rather than failing with 502.
                if let Some((rt_id, port)) = runtimes::find_running_upstream(model_hint, None).await
                {
                    self.logs.push(
                        "INFO",
                        format!("native hanzo-engine unavailable ({native_err}); routing to federated runtime `{rt_id}` on 127.0.0.1:{port}"),
                    );
                    return Ok((port, rt_id));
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

    /// Build OpenAI-compatible `/v1/models` & `/v1/engine/models` response (always HTTP 200).
    async fn handle_models(&self) -> Response {
        let mut models = local_models::discover();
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
                            if id != "default" && !seen.contains(&id) {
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

        if crate::kai_guard::kai2_online().await {
            let zen7_loaded = active
                .as_deref()
                .is_some_and(|a| a.to_ascii_lowercase().contains("zen7"))
                || seen.iter().any(|s| s.to_ascii_lowercase().contains("zen7"));
            if !seen.contains("zen7+kai2") {
                seen.insert("zen7+kai2".into());
                data.push(json!({
                    "id": "zen7+kai2",
                    "object": "model",
                    "created": 0,
                    "owned_by": "hanzo",
                    "title": "Zen7 + Kai 2.0 (Native Safety & Adaptive Compute)",
                    "repo": "zenlm/zen7+kai2",
                    "format": "gguf+safetensors",
                    "model_type": "llm+guard",
                    "size_bytes": 0,
                    "source": "runtime:hanzo-engine+kai-2",
                    "runtime": "hanzo-engine+kai-2",
                    "is_drafter": false,
                    "loaded": zen7_loaded,
                }));
            }
            if !seen.contains("kai-2") {
                seen.insert("kai-2".into());
                data.push(json!({
                    "id": "kai-2",
                    "object": "model",
                    "created": 0,
                    "owned_by": "hanzo",
                    "title": "Kai 2.0 (UltraBERT-380M 32K Decision & Safety Engine)",
                    "repo": "hanzoai/kai-2.0",
                    "format": "safetensors",
                    "model_type": "decision",
                    "size_bytes": 0,
                    "source": "runtime:kai",
                    "runtime": "kai",
                    "is_drafter": false,
                    "loaded": true,
                }));
            }
        }

        Response::json(200, &json!({ "object": "list", "data": data }))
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

        // Build active_models array across native + running external runtimes (deduped by id).
        let mut active_models = Vec::new();
        let mut seen_active = HashSet::new();
        for mid in self.active_models_list() {
            let meta = local_list.iter().find(|m| &m.id == &mid);
            seen_active.insert(mid.to_ascii_lowercase());
            active_models.push(json!({
                "id": mid,
                "runtime": "hanzo-engine",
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
        let native_loaded = self.active_models_list();
        let mut all_runtimes = vec![runtimes::RuntimeStatus {
            id: "hanzo-engine".into(),
            name: "Hanzo Engine (Metal/Rust)".into(),
            default: default_rt == "hanzo-engine",
            installed: bin_path.is_some(),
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
        let status_label = if native_running || !active_models.is_empty() {
            "running"
        } else {
            "idle"
        };
        let active_pulls = self.pulls.list();
        let versions = json!({
            "hanzod": env!("CARGO_PKG_VERSION"),
            "hanzo_engine": engine_version,
            "hanzo_engine_binary": bin_path.as_ref().map(|p| p.display().to_string()),
            "hanzo_engine_installed": bin_path.is_some(),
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
            }),
        )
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

    async fn handle_load(&self, who: &str, req: &Request) -> Response {
        if let Err(resp) = authorize_lifecycle_caller(who) {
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
                    let _ = persist_engine_field("model", json!(id));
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
                    io::ErrorKind::Interrupted => 409,
                    _ => 502,
                };
                Response::error(code, &e.to_string())
            }
        }
    }

    async fn handle_unload(&self, who: &str, req: &Request) -> Response {
        if let Err(resp) = authorize_lifecycle_caller(who) {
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

    async fn handle_reload(&self, who: &str, req: &Request) -> Response {
        if let Err(resp) = authorize_lifecycle_caller(who) {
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
                    let _ = persist_engine_field("model", json!(id));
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
                    io::ErrorKind::Interrupted => 409,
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
                if let Err(e) = persist_engine_field("default_runtime", json!(rt)) {
                    return Response::error(500, &e.to_string());
                }
            }
            if let Some(map) = body.get("runtimes").and_then(|v| v.as_object()) {
                if let Err(e) = persist_engine_field("runtimes", Value::Object(map.clone())) {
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

        let (port, runtime) = match self.resolve_inference_target(model_hint.as_deref()).await {
            Ok(t) => t,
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
    /// using the authenticated principal `who` (`owner/name`) from `daemon.rs`.
    pub async fn dispatch_as(&self, who: &str, req: Request) -> io::Result<Reply> {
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
                return Ok(Reply::Whole(self.handle_load(who, &req).await));
            }
            ("POST", _, Some("/unload")) => {
                return Ok(Reply::Whole(self.handle_unload(who, &req).await));
            }
            ("POST", _, Some("/reload" | "/restart")) => {
                return Ok(Reply::Whole(self.handle_reload(who, &req).await));
            }
            ("POST", _, Some("/bench")) => {
                return Ok(Reply::Whole(self.handle_bench(&req).await));
            }
            ("GET" | "POST" | "PUT", _, Some("/runtimes")) => {
                return Ok(Reply::Whole(self.handle_runtimes(&req).await));
            }
            ("POST", _, Some("/pull" | "/pulls")) => {
                return Ok(Reply::Whole(self.handle_pull(&req)));
            }
            ("GET", _, Some("/pulls")) => {
                return Ok(Reply::Whole(self.handle_pulls()));
            }
            ("POST", _, Some("/pull/cancel" | "/pulls/cancel")) => {
                return Ok(Reply::Whole(self.handle_pull_cancel(&req)));
            }
            ("GET", p, Some(s)) if s.starts_with("/pulls/") => {
                return Ok(Reply::Whole(self.handle_pull_get(p)));
            }
            ("DELETE", p, Some(s)) if s.starts_with("/pulls/") => {
                return Ok(Reply::Whole(self.handle_pull_delete(p)));
            }
            ("GET", _, Some("/health")) => {
                return Ok(Reply::Whole(self.handle_health().await));
            }
            _ => {}
        }

        // Inference / passthrough routes. Track live consumer traffic so TasksWorker can
        // yield GPU headroom immediately while keeping research workload probes non-blocking.
        let is_research_workload = req.headers.iter().any(|(k, v)| {
            k.eq_ignore_ascii_case("x-hanzo-workload") && v.trim().eq_ignore_ascii_case("research")
        });
        let _consumer_guard = if !is_research_workload && is_consumer_inference_path(&path) {
            Some(self.enter_consumer_request())
        } else {
            None
        };
        let model_hint = extract_model_from_body(&req.body);
        let (port, rt) = match self.resolve_inference_target(model_hint.as_deref()).await {
            Ok(target) => target,
            Err(r) => return Ok(Reply::Whole(r)),
        };
        let upstream_auth = runtimes::upstream_auth_header(&rt);
        let body = if rt == "hanzo-engine" {
            self.normalize_body_for_active(req.body)
        } else {
            req.body
        };
        let upstream_req = Request {
            target: upstream(&req.target),
            body,
            ..req
        };
        let resp = fetch_with_auth(
            ([127, 0, 0, 1], port).into(),
            &upstream_req,
            upstream_auth.as_deref(),
        )
        .await?;
        self.record_usage_from_response(&resp);
        Ok(Reply::Whole(resp))
    }

    /// Dispatch a top-level or internal inference frame (uses local operator identity when no
    /// HTTP principal was supplied).
    pub async fn dispatch(&self, req: Request) -> io::Result<Reply> {
        let who = crate::me::effective_identity()
            .map(|id| crate::me::label(&id))
            .unwrap_or_else(|| "local/key".into());
        self.dispatch_as(&who, req).await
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
        }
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
        Box::pin(async move { self.dispatch_as(who, req).await })
    }
    fn stop(&self) -> Fut<'_, ()> {
        Box::pin(async move {
            self.unload().await;
        })
    }
    fn http_port(&self) -> Option<u16> {
        self.port()
    }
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
        Box::pin(async move { self.engine.dispatch_as(who, req).await })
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

pub(crate) struct ConsumerRequestGuard<'a> {
    count: &'a AtomicUsize,
    last_ms: &'a AtomicU64,
}

impl Drop for ConsumerRequestGuard<'_> {
    fn drop(&mut self) {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0);
        self.last_ms.store(now_ms, Ordering::Release);
        self.count.fetch_sub(1, Ordering::AcqRel);
    }
}

fn is_consumer_inference_path(path: &str) -> bool {
    let p = path
        .strip_prefix("/v1/ai")
        .or_else(|| path.strip_prefix("/v1/engine"))
        .map(|rest| format!("/v1{rest}"))
        .unwrap_or_else(|| path.to_string());
    p == "/v1/chat/completions"
        || p == "/v1/completions"
        || p == "/v1/embeddings"
        || p == "/v1/responses"
        || p == "/v1/messages"
        || p.starts_with("/v1/messages/")
}

fn parse_toml_server_port(path: &PathBuf) -> Option<u16> {
    let text = std::fs::read_to_string(path).ok()?;
    let mut in_server = false;
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            in_server = line == "[server]";
            continue;
        }
        if in_server {
            if let Some(rest) = line.strip_prefix("port") {
                if let Some(val) = rest.trim().strip_prefix('=') {
                    if let Ok(p) = val.trim().parse::<u16>() {
                        if p > 0 {
                            return Some(p);
                        }
                    }
                }
            }
        }
    }
    None
}

async fn fetch_live_model_ids(port: u16) -> Vec<String> {
    let addr: std::net::SocketAddr = ([127, 0, 0, 1], port).into();
    let req = Request {
        method: "GET".into(),
        target: "/v1/models".into(),
        headers: vec![],
        body: vec![],
    };
    let Ok(Ok(resp)) = tokio::time::timeout(Duration::from_secs(5), fetch(addr, &req)).await else {
        return Vec::new();
    };
    if resp.status != 200 {
        return Vec::new();
    }
    let Ok(v) = serde_json::from_slice::<Value>(&resp.body) else {
        return Vec::new();
    };
    runtimes::parse_model_ids(&v)
        .into_iter()
        .filter(|id| id != "default")
        .collect()
}

/// Verify the spawned engine child is truly generation-ready (not `/health` or `/models` alone):
/// 1. `GET /health` returns HTTP 200.
/// 2. A bounded 1-token `POST /v1/chat/completions` probe returns HTTP 200 with a JSON `choices` array.
async fn verify_generation_ready(port: u16, is_llm: bool, probe: bool) -> bool {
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
        return false;
    }
    // The engine names its own served model; asking for it by that name cannot miss.
    let Some(models) = call("GET", "/v1/models", vec![], 5).await.filter(|r| r.status == 200) else {
        return false;
    };
    let served = serde_json::from_slice::<Value>(&models.body).ok().and_then(|v| {
        v.get("data")?
            .as_array()?
            .first()?
            .get("id")?
            .as_str()
            .map(str::to_owned)
    });
    let Some(model) = served else { return false };
    // Embedding, reranking and drafter models cannot chat: health + models is their readiness.
    if !(is_llm && probe) {
        return true;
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
        Some(r) if r.status == 200 => serde_json::from_slice::<Value>(&r.body)
            .ok()
            .and_then(|v| v.get("choices").and_then(|c| c.as_array()).map(|a| !a.is_empty()))
            .unwrap_or(false),
        _ => false,
    }
}

/// Enforce authenticated admin or matching-org operator authorization on mutating
/// engine lifecycle endpoints (`/unload`, `/reload`, `/restart`).
/// SuperAdmin predicate matches Hanzo IAM canonical rule: `owner == "admin"`.
fn authorize_lifecycle_caller(who: &str) -> Result<(), Response> {
    let trimmed = who.trim();
    let Some((owner, name)) = trimmed.split_once('/') else {
        return Err(Response::error(
            403,
            "engine lifecycle requires an authenticated admin or matching-org operator",
        ));
    };
    if owner.is_empty() || name.is_empty() {
        return Err(Response::error(
            403,
            "engine lifecycle requires an authenticated admin or matching-org operator",
        ));
    }
    if owner == "admin" || trimmed == "local/key" {
        return Ok(());
    }
    if let Some(local_id) = crate::me::effective_identity() {
        if !local_id.owner.is_empty() && local_id.owner == owner {
            return Ok(());
        }
    }
    Err(Response::error(
        403,
        "engine lifecycle requires admin or matching node organization scope",
    ))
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
            | "/v1/engine/load"
            | "/v1/engine/unload"
            | "/v1/engine/reload"
            | "/v1/engine/restart"
    )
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

pub(crate) fn config() -> Value {
    std::fs::read(paths::data().join("hanzod.json"))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn http_addr() -> String {
    config()
        .get("http_addr")
        .and_then(|v| v.as_str())
        .map(str::to_owned)
        .unwrap_or_else(|| paths::HTTP_ADDR.into())
}

fn persist_engine_field(key: &str, val: Value) -> io::Result<()> {
    let path = paths::data().join("hanzod.json");
    let mut cfg = config();
    if !cfg.is_object() {
        cfg = json!({});
    }
    if !cfg.get("engine").is_some_and(|v| v.is_object()) {
        cfg["engine"] = json!({});
    }
    cfg["engine"][key] = val;
    let tmp = path.with_extension("json.tmp");
    std::fs::create_dir_all(paths::data())?;
    std::fs::write(
        &tmp,
        serde_json::to_vec_pretty(&cfg).map_err(io::Error::other)?,
    )?;
    std::fs::rename(&tmp, &path)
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
    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = proc::bg_std_cmd("/usr/bin/vm_stat").output() {
            let text = String::from_utf8_lossy(&out.stdout);
            let page_size: u64 = text
                .lines()
                .next()
                .and_then(|l| {
                    l.split("page size of ")
                        .nth(1)?
                        .split(' ')
                        .next()?
                        .parse()
                        .ok()
                })
                .unwrap_or(16384);
            let pages = |label: &str| -> u64 {
                text.lines()
                    .find_map(|l| {
                        l.strip_prefix(label)?
                            .trim()
                            .trim_end_matches('.')
                            .parse::<u64>()
                            .ok()
                    })
                    .unwrap_or(0)
            };
            let free =
                pages("Pages free:") + pages("Pages speculative:") + pages("Pages inactive:");
            let avail = (free * page_size).min(total);
            return (total.saturating_sub(avail), avail);
        }
        (0, total)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let avail = std::fs::read_to_string("/proc/meminfo")
            .ok()
            .and_then(|s| {
                s.lines().find_map(|l| {
                    l.strip_prefix("MemAvailable:")?
                        .trim()
                        .strip_suffix("kB")?
                        .trim()
                        .parse::<u64>()
                        .ok()
                })
            })
            .map(|kb| kb * 1024)
            .unwrap_or(0)
            .min(total);
        (total.saturating_sub(avail), avail)
    }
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

        // Anonymous / malformed / cross-org principals are rejected with 403.
        for caller in ["", "invalid", "foreign-org/attacker", "/noname", "noowner/"] {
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
                "caller `{caller}` must be rejected with 403 on /v1/ai/unload"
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
                "caller `{caller}` must be rejected with 403 on /v1/ai/reload"
            );
        }

        // SuperAdmin (`owner == "admin"`) is authorized.
        let ok = eng
            .dispatch_as(
                "admin/operator",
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
    // are process-wide, so every lifecycle test holds ENV_LOCK.

    static ENV_LOCK: StdMutex<()> = StdMutex::new(());

    struct Rig {
        _tmp: tempfile::TempDir,
        pins: Arc<Pins>,
        model: PathBuf,
        port: u16,
        _lock: std::sync::MutexGuard<'static, ()>,
    }

    fn rig(mode: &str, extra: Value) -> Rig {
        let lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = tempfile::tempdir().unwrap();
        let bin = tmp.path().join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let shim = bin.join("hanzo-engine");
        std::fs::write(
            &shim,
            format!(
                "#!/bin/sh\nexec \"{}\" --exact engine::tests::fake_engine_child --nocapture --test-threads=1\n",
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
        std::env::set_var("HANZO_DATA_DIR", &data);
        // The shim is pinned by digest, so no HOME or pin-policy change is needed.
        let pins = Arc::new(Pins::of(
            "{}",
            &json!({ "programs": { "hanzo-engine": {
                crate::pins::target(): crate::pins::sha256_file(&shim).unwrap()
            } } })
            .to_string(),
        ));
        Rig { _tmp: tmp, pins, model, port, _lock: lock }
    }

    /// The fake engine. A no-op unless spawned by a rig through the shim.
    #[test]
    fn fake_engine_child() {
        use std::io::{Read as _, Write as _};
        let Ok(mode) = std::env::var("FAKE_ENGINE_MODE") else { return };
        let port: u16 = std::env::var("FAKE_ENGINE_PORT").unwrap().parse().unwrap();
        match mode.as_str() {
            "exit" => std::process::exit(3),
            "hang" => loop {
                std::thread::sleep(Duration::from_secs(60));
            },
            "slow" => std::thread::sleep(Duration::from_millis(1500)),
            _ => {}
        }
        let l = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
        for c in l.incoming() {
            let Ok(mut c) = c else { continue };
            let mut buf = [0u8; 4096];
            let n = c.read(&mut buf).unwrap_or(0);
            let head = String::from_utf8_lossy(&buf[..n]).to_string();
            // Drain the body: closing with unread bytes resets the connection.
            let _ = c.set_read_timeout(Some(Duration::from_millis(30)));
            while matches!(c.read(&mut buf), Ok(k) if k > 0) {}
            let line = head.lines().next().unwrap_or("");
            let (status, body) = if line.starts_with("GET /health") {
                (200, "ok".to_string())
            } else if line.starts_with("GET /v1/models") {
                (200, r#"{"data":[{"id":"fake"}]}"#.to_string())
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
    async fn failed_start_rolls_back_without_persisting_the_model() {
        let r = rig("exit", json!({ "model": "previous-model" }));
        let e = engine(&r);
        let t = Instant::now();
        let resp = e
            .handle_reload("admin/root", &Request {
                method: "POST".into(),
                target: "/v1/engine/reload".into(),
                headers: vec![],
                body: serde_json::to_vec(&json!({ "model": model(&r) })).unwrap(),
            })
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
}

//! The lease on the GPU, the drain, and the swap of the managed `hanzo-engine`.
//!
//! One engine runs per GPU, and `Engine::lifecycle` is the lease on it: a load, reload, swap or
//! autostart waits its turn behind whoever holds it. Requests hold a [`Flight`] while the engine
//! serves them. A change that stops the engine closes the [`Gate`], waits for the flights to
//! end, and only then stops it; a request that comes meanwhile is refused with a 503 and a
//! `Retry-After`, never cut off mid-way.
//!
//! A swap is drain, stop, start the new engine, verify it, release. It is verified by what the
//! engine measured of itself (`GET /v1/learning/identity`): the base-model digest, the engine
//! version, the models it serves. A swap that fails to start or to verify stops the new engine
//! and starts the previous plan again (`rolled_back`).

use super::*;
use std::sync::atomic::AtomicUsize;
use tokio::sync::{MutexGuard, Notify};

/// Seconds a refused request is told to wait before it asks again.
const RETRY_AFTER_SECS: u64 = 30;
/// Longest a change waits for the requests in flight, unless `engine.drain_secs` says otherwise.
const DRAIN_SECS: u64 = 900;
/// How often a start that waits for unified memory asks the admission ledger again.
const ADMISSION_POLL: Duration = Duration::from_secs(5);

/// Whether the engine takes new requests, and how many it is serving.
#[derive(Default)]
pub(super) struct Gate {
    inflight: AtomicUsize,
    closed: AtomicBool,
    idle: Notify,
}

/// One request the engine is serving. The gate cannot finish a drain while one is held.
pub struct Flight {
    gate: Arc<Gate>,
}

impl Drop for Flight {
    fn drop(&mut self) {
        self.gate.leave();
    }
}

/// The gate held shut: it opens again when this is dropped.
pub(super) struct Shut {
    gate: Arc<Gate>,
}

impl Drop for Shut {
    fn drop(&mut self) {
        self.gate.closed.store(false, Ordering::SeqCst);
    }
}

impl Gate {
    fn leave(&self) {
        if self.inflight.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.idle.notify_waiters();
        }
    }

    /// A flight, or none while the gate is shut. The count rises before the gate is read, and
    /// `shut` closes it before the count is read: one of the two sees the other.
    pub(super) fn admit(self: &Arc<Self>) -> Option<Flight> {
        self.inflight.fetch_add(1, Ordering::SeqCst);
        let flight = Flight {
            gate: Arc::clone(self),
        };
        if self.closed.load(Ordering::SeqCst) {
            return None;
        }
        Some(flight)
    }

    pub(super) fn is_shut(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    pub(super) fn inflight(&self) -> usize {
        self.inflight.load(Ordering::SeqCst)
    }

    /// Shut the gate and wait up to `limit` for the flights to end. On timeout the gate opens
    /// again and the count still in flight is the error.
    async fn shut(self: &Arc<Self>, limit: Duration) -> Result<Shut, usize> {
        self.closed.store(true, Ordering::SeqCst);
        let shut = Shut {
            gate: Arc::clone(self),
        };
        let end = Instant::now() + limit;
        loop {
            let ended = self.idle.notified();
            tokio::pin!(ended);
            ended.as_mut().enable();
            if self.inflight() == 0 {
                return Ok(shut);
            }
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() || tokio::time::timeout(left, ended).await.is_err() {
                return Err(self.inflight());
            }
        }
    }
}

/// Where inference is sent, and the flight that holds the engine for the request. A runtime
/// that is not the managed engine has no flight.
pub struct Target {
    pub port: u16,
    pub runtime: String,
    pub flight: Option<Flight>,
}

/// What holds the lease.
#[derive(Clone)]
pub(super) struct Holder {
    what: &'static str,
    who: String,
    since: u64,
    phase: &'static str,
}

/// The lease on the GPU, held until dropped.
pub(super) struct Lease<'a> {
    engine: &'a Engine,
    _guard: MutexGuard<'a, ()>,
}

impl Lease<'_> {
    pub(super) fn phase(&self, phase: &'static str) {
        if let Some(h) = self.engine.lease.lock().unwrap().as_mut() {
            h.phase = phase;
        }
    }
}

impl Drop for Lease<'_> {
    fn drop(&mut self) {
        *self.engine.lease.lock().unwrap() = None;
    }
}

/// The plan a start follows: what runs, from which binary and config.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Plan {
    bin: Option<PathBuf>,
    config_file: Option<PathBuf>,
    hint: Option<String>,
}

/// What a swap asks for.
#[derive(Debug, Default)]
pub struct Swap {
    /// The engine binary, `hanzo-engine-<version>` beside the one in use.
    pub version: Option<String>,
    /// The checkpoint directory the primary model of the engine config is re-rooted onto.
    pub checkpoint: Option<PathBuf>,
    /// The `base_model_sha256` the new engine must report.
    pub sha256: Option<String>,
    /// How long to wait for requests in flight (default `engine.drain_secs`, 900).
    pub drain: Option<Duration>,
    /// How long to wait for unified memory to be admitted (default 0: refused at once).
    pub admit: Option<Duration>,
    pub who: String,
}

#[derive(Debug)]
pub enum SwapError {
    Invalid(String),
    Unknown(String),
    /// Requests are still in flight after the drain limit; the engine is untouched.
    Busy(String),
    /// An engine this daemon did not start holds the port.
    Foreign(String),
    /// An unload cancelled the swap; nothing was restored.
    Cancelled,
    /// The new engine failed; the previous plan runs again when `restored`.
    RolledBack {
        cause: String,
        restored: bool,
    },
    Failed(String),
}

impl SwapError {
    pub fn response(&self) -> Response {
        let (status, body) = match self {
            Self::Invalid(m) => (400, json!({ "status": "invalid", "error": m })),
            Self::Unknown(m) => (404, json!({ "status": "unknown", "error": m })),
            Self::Busy(m) => (409, json!({ "status": "busy", "error": m })),
            Self::Foreign(m) => (409, json!({ "status": "foreign", "error": m })),
            Self::Cancelled => (
                409,
                json!({ "status": "cancelled", "error": "an unload cancelled the swap" }),
            ),
            Self::RolledBack { cause, restored } => (
                502,
                json!({ "status": "rolled_back", "restored": restored, "error": cause }),
            ),
            Self::Failed(m) => (500, json!({ "status": "failed", "error": m })),
        };
        Response::json(status, &body)
    }
}

/// The 503 a request gets while the engine changes.
pub(super) fn changing() -> Response {
    let mut r = Response::error(503, "the engine is changing; retry shortly");
    r.headers
        .push(("Retry-After".into(), RETRY_AFTER_SECS.to_string()));
    r
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// A version names a binary beside the engine in use, nothing else.
fn valid_version(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 128
        && !v.starts_with(['.', '-'])
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+'))
}

fn is_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Saved resident-engine plan captured by [`Engine::suspend_if_idle`].
struct SavedSuspension {
    plan: Plan,
    epoch: u64,
}

static SUSPENDED_PLANS: std::sync::OnceLock<
    StdMutex<std::collections::HashMap<u64, SavedSuspension>>,
> = std::sync::OnceLock::new();
static NEXT_SUSPEND_TOKEN: AtomicU64 = AtomicU64::new(1);

fn suspended_map() -> &'static StdMutex<std::collections::HashMap<u64, SavedSuspension>> {
    SUSPENDED_PLANS.get_or_init(|| StdMutex::new(std::collections::HashMap::new()))
}

impl Engine {
    /// OS PID of the managed `hanzo-engine` child process, when running.
    pub fn child_pid(&self) -> Option<u32> {
        *self.child_pid.lock().unwrap()
    }

    /// Number of inference requests / shared reader flights currently active on the gate.
    pub fn inflight_requests(&self) -> usize {
        self.gate.inflight()
    }

    /// Acquires a [`Target`] carrying an active [`Flight`] on the running managed engine.
    pub fn serving_target(&self) -> Option<Target> {
        let (port, flight) = self.serving()?;
        Some(Target {
            port,
            runtime: "hanzo-engine".to_string(),
            flight: Some(flight),
        })
    }

    /// True if the managed resident engine is currently running and serves `model`.
    pub fn serves_model(&self, model: &str) -> bool {
        if self.port().is_none() {
            return false;
        }
        let target = model.trim();
        if target.is_empty() {
            return false;
        }
        if self.active_model_id().as_deref() == Some(target)
            || self.launch_hint.lock().unwrap().as_deref() == Some(target)
        {
            return true;
        }
        if self
            .served_models
            .lock()
            .unwrap()
            .iter()
            .any(|m| m == target)
        {
            return true;
        }
        self.loaded_model_ids().iter().any(|m| m == target)
    }

    /// Loopback URL of the running managed resident engine, if any.
    pub fn resident_model_url(&self) -> Option<String> {
        self.port().map(|p| format!("http://127.0.0.1:{p}"))
    }

    /// Cleanly unloads the managed resident serving engine if it is loaded and idle (0 active
    /// requests after waiting up to `drain`), pausing autostart so the exclusive GPU job can
    /// use the host's unified memory and `max_concurrent_large_models=1` slot without races.
    ///
    /// Returns:
    /// - `Ok(None)` if no managed resident engine is currently running.
    /// - `Ok(Some(token))` once unloaded and reaped; pass `token` to [`Self::restore_suspended`].
    /// - `Err(WouldBlock)` if requests are still in flight past `drain` (engine untouched).
    pub async fn suspend_if_idle(&self, who: &str, drain: Duration) -> io::Result<Option<u64>> {
        let lease = self.lease("job_suspend", who).await;
        if self.port().is_none() {
            return Ok(None);
        }
        lease.phase("draining");
        let _shut = self.drain(drain).await?;
        let plan = self.plan();
        lease.phase("unloading");
        self.epoch.fetch_add(1, Ordering::AcqRel);
        self.unload_locked(true).await;
        let epoch = self.epoch.load(Ordering::Acquire);
        let token = NEXT_SUSPEND_TOKEN.fetch_add(1, Ordering::Relaxed);
        suspended_map()
            .lock()
            .unwrap()
            .insert(token, SavedSuspension { plan, epoch });
        self.logs.push(
            "INFO",
            format!("suspended idle resident hanzo-engine for exclusive GPU job `{who}`"),
        );
        Ok(Some(token))
    }

    /// Restores the resident engine plan previously suspended under `token`.
    /// No-ops cleanly if an operator explicitly loaded, unloaded, or swapped the engine
    /// while the exclusive job was running (`epoch` changed or engine already serving).
    pub async fn restore_suspended(&self, token: u64) -> io::Result<Option<u16>> {
        let Some(saved) = suspended_map().lock().unwrap().remove(&token) else {
            return Ok(self.port());
        };
        let lease = self.lease("job_restore", "tasks-worker").await;
        if self.epoch.load(Ordering::Acquire) != saved.epoch || self.port().is_some() {
            return Ok(self.port());
        }
        lease.phase("restoring");
        self.maintenance_paused.store(false, Ordering::Release);
        self.stage(&saved.plan, Duration::from_secs(30));
        let res = self
            .start_model_locked(
                saved.plan.hint.as_deref(),
                None,
                None,
                Engine::start_timeout(),
            )
            .await;
        *self.staged.lock().unwrap() = None;
        match res {
            Ok(port) => {
                self.logs.push(
                    "INFO",
                    format!("restored resident hanzo-engine on :{port} after exclusive GPU job"),
                );
                Ok(Some(port))
            }
            Err(e) => {
                self.logs.push(
                    "ERROR",
                    format!("failed to restore resident hanzo-engine after exclusive GPU job: {e}"),
                );
                Err(e)
            }
        }
    }

    /// The lease on the GPU. Waits behind whoever holds it, in order.
    pub(super) async fn lease(&self, what: &'static str, who: &str) -> Lease<'_> {
        self.queued.fetch_add(1, Ordering::SeqCst);
        let guard = self.lifecycle.lock().await;
        self.queued.fetch_sub(1, Ordering::SeqCst);
        *self.lease.lock().unwrap() = Some(Holder {
            what,
            who: who.to_string(),
            since: now_unix(),
            phase: "held",
        });
        Lease {
            engine: self,
            _guard: guard,
        }
    }

    /// A flight on the engine that serves now, with its port.
    pub fn serving(&self) -> Option<(u16, Flight)> {
        let port = self.port()?;
        self.gate.admit().map(|f| (port, f))
    }

    /// `engine` in `hanzod.json`, with the plan a swap has staged over it.
    pub(super) fn engine_config(&self) -> Value {
        let mut cfg = config().get("engine").cloned().unwrap_or_default();
        if let (Some(over), Some(map)) = (self.staged.lock().unwrap().as_ref(), cfg.as_object_mut())
        {
            for (k, v) in over.as_object().into_iter().flatten() {
                map.insert(k.clone(), v.clone());
            }
        }
        cfg
    }

    fn drain_limit(&self) -> Duration {
        let secs = config()
            .pointer("/engine/drain_secs")
            .and_then(Value::as_u64)
            .unwrap_or(DRAIN_SECS);
        Duration::from_secs(secs)
    }

    /// Shut the gate and wait for the requests in flight, when an engine of ours serves.
    /// `WouldBlock` when they outlast the limit: the engine is untouched.
    pub(super) async fn drain(&self, limit: Duration) -> io::Result<Option<Shut>> {
        if self.port().is_none() {
            return Ok(None);
        }
        match self.gate.shut(limit).await {
            Ok(shut) => Ok(Some(shut)),
            Err(n) => Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                format!(
                    "{n} request(s) still in flight after {}s; the engine is untouched",
                    limit.as_secs()
                ),
            )),
        }
    }

    /// Drain with the configured limit.
    pub(super) async fn drain_default(&self) -> io::Result<Option<Shut>> {
        self.drain(self.drain_limit()).await
    }

    /// Wait for unified memory to be admitted for `spec` while the lease is held, up to
    /// `engine.admit_wait_secs`; other work is never stopped to make room.
    pub(super) async fn admitted(
        &self,
        spec: &ModelLaunchSpec,
        ecfg: &Value,
        epoch: u64,
    ) -> io::Result<()> {
        let wait = ecfg
            .get("admit_wait_secs")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let end = Instant::now() + Duration::from_secs(wait);
        let mut told = Instant::now() - Duration::from_secs(3600);
        loop {
            let err = match crate::memory_admission::check_spawn_admission(
                spec.id(),
                spec.estimated_weights_bytes(),
            ) {
                Ok(()) => return Ok(()),
                Err(e) => e,
            };
            if err.kind() != io::ErrorKind::OutOfMemory || Instant::now() >= end {
                self.logs
                    .push("ERROR", format!("unified-memory admission denied: {err}"));
                return Err(err);
            }
            if self.epoch.load(Ordering::Acquire) != epoch {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "hanzo-engine startup cancelled by lifecycle operation",
                ));
            }
            if told.elapsed() >= Duration::from_secs(60) {
                told = Instant::now();
                self.logs.push(
                    "INFO",
                    format!("waiting for unified-memory admission: {err}"),
                );
                if let Some(h) = self.lease.lock().unwrap().as_mut() {
                    h.phase = "awaiting_admission";
                }
            }
            tokio::time::sleep(ADMISSION_POLL).await;
        }
    }

    /// The lease, the gate and the last swap, for `GET /v1/ai/status`.
    pub(super) fn lease_json(&self) -> Value {
        let holder =
            self.lease.lock().unwrap().clone().map(
                |h| json!({ "what": h.what, "who": h.who, "since": h.since, "phase": h.phase }),
            );
        let cfg = config();
        json!({
            "gpu": cfg.pointer("/engine/gpu").and_then(Value::as_str).unwrap_or("0"),
            "holder": holder,
            "waiting": self.queued.load(Ordering::SeqCst),
            "serving": self.gate.inflight(),
            "closed": self.gate.is_shut(),
            "bin": cfg.pointer("/engine/bin"),
            "config_file": cfg.pointer("/engine/config_file"),
            "last_swap": *self.last_swap.lock().unwrap(),
        })
    }

    /// The plan the engine is configured to run.
    fn plan(&self) -> Plan {
        let cfg = self.engine_config();
        let path = |k: &str| {
            cfg.get(k)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
        };
        Plan {
            bin: path("bin").or_else(|| proc::find("hanzo-engine")),
            config_file: path("config_file"),
            hint: self
                .launch_hint
                .lock()
                .unwrap()
                .clone()
                .or_else(|| cfg.get("model").and_then(Value::as_str).map(str::to_owned)),
        }
    }

    /// The plan `req` asks for, beside the one now in use: the binary of the version, the
    /// config re-rooted onto the checkpoint. Nothing is changed.
    fn target_of(&self, req: &Swap, prev: &Plan) -> Result<Plan, SwapError> {
        let mut next = prev.clone();
        if let Some(sha) = &req.sha256 {
            if !is_sha256(sha) {
                return Err(SwapError::Invalid(
                    "sha256 must be 64 lowercase hex digits".into(),
                ));
            }
        }
        if let Some(v) = &req.version {
            if !valid_version(v) {
                return Err(SwapError::Invalid(format!(
                    "`{v}` is not an engine version"
                )));
            }
            let dir = prev
                .bin
                .as_deref()
                .and_then(Path::parent)
                .map(Path::to_path_buf)
                .ok_or_else(|| {
                    SwapError::Invalid("no engine binary is configured to sit beside".into())
                })?;
            let bin = dir.join(format!("hanzo-engine-{v}"));
            if !bin.is_file() {
                return Err(SwapError::Unknown(format!(
                    "{} is not installed",
                    bin.display()
                )));
            }
            next.bin = Some(bin);
        }
        if let Some(dir) = &req.checkpoint {
            if !dir.is_absolute() {
                return Err(SwapError::Invalid(
                    "checkpoint must be an absolute path".into(),
                ));
            }
            if !dir.is_dir() {
                return Err(SwapError::Unknown(format!(
                    "{} is not a directory",
                    dir.display()
                )));
            }
            match &prev.config_file {
                Some(cfg) => next.config_file = Some(reroot(cfg, dir)?),
                None => next.hint = Some(dir.display().to_string()),
            }
        }
        Ok(next)
    }

    /// Stage `plan` over the configuration for the starts that follow, until it is dropped.
    fn stage(&self, plan: &Plan, admit: Duration) {
        let mut over = serde_json::Map::new();
        if let Some(b) = &plan.bin {
            over.insert("bin".into(), json!(b));
        }
        if let Some(c) = &plan.config_file {
            over.insert("config_file".into(), json!(c));
        }
        over.insert("admit_wait_secs".into(), json!(admit.as_secs()));
        *self.staged.lock().unwrap() = Some(Value::Object(over));
    }

    /// Start `plan` and read what the engine says of itself.
    async fn bring_up(&self, plan: &Plan, admit: Duration) -> io::Result<(u16, Value)> {
        self.stage(plan, admit);
        let port = self
            .start_model_locked(plan.hint.as_deref(), None, None, Self::start_timeout())
            .await?;
        let auth = runtimes::upstream_auth_header("hanzo-engine");
        let reply = crate::attest::engine_identity(port, auth.as_deref(), None)
            .await
            .map_err(|e| {
                io::Error::other(format!(
                    "the engine did not say what it loaded: {}",
                    e.reason()
                ))
            })?;
        Ok((port, reply))
    }

    /// Drain, stop, start the plan `req` asks for, verify it, release. A failure stops the new
    /// engine and starts the previous plan again.
    pub async fn swap(&self, req: Swap) -> Result<Value, SwapError> {
        let drain = req.drain.unwrap_or_else(|| self.drain_limit());
        let admit = req.admit.unwrap_or_default();
        let lease = self.lease("swap", &req.who).await;
        let prev = self.plan();
        let next = self.target_of(&req, &prev)?;
        let was_running = self.port().is_some();
        if !was_running && probe_standalone_engine().await.is_some() {
            return Err(SwapError::Foreign(
                "an engine this daemon did not start serves the port; stop it first".into(),
            ));
        }
        let before = if was_running {
            self.identity_reply().await
        } else {
            None
        };
        let served_before = self.served_models.lock().unwrap().clone();

        lease.phase("draining");
        let _shut = self
            .drain(drain)
            .await
            .map_err(|e| SwapError::Busy(e.to_string()))?;
        self.logs.push(
            "INFO",
            format!("engine swap by `{}`: {prev:?} -> {next:?}", req.who),
        );
        self.maintenance_paused.store(false, Ordering::Release);
        let epoch = self.epoch.load(Ordering::Acquire);

        lease.phase("starting");
        let started = self.bring_up(&next, admit).await;
        let verified = match started {
            Ok((port, reply)) => verify(
                &req,
                &next,
                &before,
                &served_before,
                port,
                &reply,
                &self.served_models.lock().unwrap(),
            )
            .map(|()| (port, reply)),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                *self.staged.lock().unwrap() = None;
                self.record(json!({ "status": "cancelled", "who": req.who, "at": now_unix() }));
                return Err(SwapError::Cancelled);
            }
            Err(e) => Err(e.to_string()),
        };
        match verified {
            Ok((port, reply)) => {
                lease.phase("persisting");
                if let Err(e) = self.persist_plan(&next) {
                    *self.staged.lock().unwrap() = None;
                    return Err(SwapError::Failed(format!(
                        "the engine is up but the plan was not saved: {e}"
                    )));
                }
                *self.staged.lock().unwrap() = None;
                self.reload_count.fetch_add(1, Ordering::Relaxed);
                let out = json!({
                    "status": "swapped",
                    "port": port,
                    "generation": self.generation(),
                    "bin": next.bin,
                    "config_file": next.config_file,
                    "from": before.as_ref().map(summary),
                    "to": summary(&reply),
                    "served": self.served_models.lock().unwrap().clone(),
                });
                self.record(json!({ "status": "swapped", "who": req.who, "at": now_unix(), "to": summary(&reply) }));
                Ok(out)
            }
            Err(cause) => {
                self.logs.push(
                    "ERROR",
                    format!("engine swap failed ({cause}); restoring the previous plan"),
                );
                lease.phase("rolling_back");
                self.unload_locked(false).await;
                *self.staged.lock().unwrap() = None;
                if !was_running {
                    self.record(json!({ "status": "failed", "who": req.who, "at": now_unix(), "cause": cause }));
                    return Err(SwapError::Failed(cause));
                }
                let restored = if self.epoch.load(Ordering::Acquire) == epoch {
                    self.stage(&prev, admit);
                    let back = self.bring_up(&prev, admit).await;
                    *self.staged.lock().unwrap() = None;
                    match back {
                        Ok((_, reply)) => before
                            .as_ref()
                            .map_or(true, |b| base_sha(b) == base_sha(&reply)),
                        Err(e) => {
                            self.logs.push(
                                "ERROR",
                                format!("the previous engine did not come back: {e}"),
                            );
                            false
                        }
                    }
                } else {
                    false
                };
                self.record(json!({ "status": "rolled_back", "who": req.who, "at": now_unix(), "cause": cause, "restored": restored }));
                Err(SwapError::RolledBack { cause, restored })
            }
        }
    }

    fn record(&self, v: Value) {
        *self.last_swap.lock().unwrap() = Some(v);
    }

    /// The engine's own account of what it loaded, now.
    pub(super) async fn identity_reply(&self) -> Option<Value> {
        let port = self.port()?;
        let auth = runtimes::upstream_auth_header("hanzo-engine");
        crate::attest::engine_identity(port, auth.as_deref(), None)
            .await
            .ok()
    }

    fn persist_plan(&self, plan: &Plan) -> io::Result<()> {
        let mut fields = Vec::new();
        if let Some(b) = &plan.bin {
            fields.push(("bin", json!(b)));
        }
        if let Some(c) = &plan.config_file {
            fields.push(("config_file", json!(c)));
        }
        persist_at(&config_path(), "engine", &fields)
    }
}

fn base_sha(reply: &Value) -> Option<&str> {
    reply.get("base_model_sha256").and_then(Value::as_str)
}

/// The fields of an identity a swap reports.
fn summary(reply: &Value) -> Value {
    json!({
        "base_model_sha256": base_sha(reply),
        "engine_version": reply.get("engine_version"),
        "binary_sha256": reply.get("binary_sha256"),
        "model_id": reply.get("model_id"),
    })
}

/// Why the engine that came up is not the one asked for, or `Ok`.
fn verify(
    req: &Swap,
    next: &Plan,
    before: &Option<Value>,
    served_before: &[String],
    port: u16,
    reply: &Value,
    served: &[String],
) -> Result<(), String> {
    let sha = base_sha(reply)
        .filter(|s| is_sha256(s))
        .ok_or_else(|| format!("the engine on :{port} reports no base_model_sha256"))?;
    if let Some(want) = &req.sha256 {
        if sha != want {
            return Err(format!(
                "base_model_sha256 is {sha}, not the {want} asked for"
            ));
        }
    } else if req.checkpoint.is_none() {
        // The same checkpoint on another binary: the weights it measured must not change.
        if let Some(was) = before.as_ref().and_then(base_sha) {
            if was != sha {
                return Err(format!(
                    "base_model_sha256 changed from {was} to {sha} without a new checkpoint"
                ));
            }
        }
    }
    if let Some(v) = &req.version {
        let said = reply
            .get("engine_version")
            .and_then(Value::as_str)
            .ok_or("the engine reports no engine_version")?;
        let want = v.split('-').next().unwrap_or(v);
        if said != want {
            return Err(format!("engine_version is {said}, not {want}"));
        }
        if let (Some(theirs), Some(bin)) = (
            reply.get("binary_sha256").and_then(Value::as_str),
            &next.bin,
        ) {
            let ours =
                crate::pins::sha256_file(bin).map_err(|e| format!("{}: {e}", bin.display()))?;
            if theirs != ours {
                return Err(format!(
                    "binary_sha256 is {theirs}, not {ours} of {}",
                    bin.display()
                ));
            }
        }
    }
    if req.checkpoint.is_none() {
        let missing: Vec<_> = served_before
            .iter()
            .filter(|m| !served.contains(m))
            .collect();
        if !missing.is_empty() {
            return Err(format!("the new engine no longer serves {missing:?}"));
        }
    }
    Ok(())
}

/// `config` with the directory of its primary model replaced by `checkpoint`, written beside
/// the other state of this daemon; the path of the new file.
fn reroot(config: &Path, checkpoint: &Path) -> Result<PathBuf, SwapError> {
    let text = std::fs::read_to_string(config)
        .map_err(|e| SwapError::Invalid(format!("{}: {e}", config.display())))?;
    let doc: toml::Value = text
        .parse()
        .map_err(|e| SwapError::Invalid(format!("{} is not TOML: {e}", config.display())))?;
    let models = doc
        .get("models")
        .and_then(toml::Value::as_array)
        .filter(|m| !m.is_empty())
        .ok_or_else(|| SwapError::Invalid(format!("{} has no [[models]]", config.display())))?;
    let named = doc.get("default_model_id").and_then(toml::Value::as_str);
    let primary = match (named, models.len()) {
        (Some(id), _) => models.iter().find(|m| {
            m.get("alias").and_then(toml::Value::as_str) == Some(id)
                || m.get("model_id").and_then(toml::Value::as_str) == Some(id)
        }),
        (None, 1) => models.first(),
        _ => None,
    }
    .ok_or_else(|| SwapError::Invalid("the config names no primary model".into()))?;
    let old = primary
        .get("model_id")
        .and_then(toml::Value::as_str)
        .map(|s| s.trim_end_matches('/'))
        .filter(|s| Path::new(s).is_absolute())
        .ok_or_else(|| SwapError::Invalid("the primary model_id is not a directory path".into()))?;
    let new = checkpoint.to_string_lossy();
    let new = new.trim_end_matches('/');
    let rooted = text
        .replace(&format!("\"{old}\""), &format!("\"{new}\""))
        .replace(&format!("\"{old}/"), &format!("\"{new}/"));
    let dir = paths::data().join("engine");
    std::fs::create_dir_all(&dir)
        .map_err(|e| SwapError::Failed(format!("{}: {e}", dir.display())))?;
    let stem = checkpoint
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("checkpoint");
    let tag = {
        use sha2::{Digest, Sha256};
        hex::encode(Sha256::digest(rooted.as_bytes()))[..12].to_string()
    };
    let file = dir.join(format!("{stem}-{tag}.toml"));
    std::fs::write(&file, rooted)
        .map_err(|e| SwapError::Failed(format!("{}: {e}", file.display())))?;
    Ok(file)
}

impl Engine {
    /// `POST /v1/ai/swap`: `{ "version"?, "checkpoint"?, "sha256"?, "drain_secs"?, "admit_secs"? }`.
    pub(super) async fn handle_swap(
        &self,
        who: &str,
        standing: Standing<'_>,
        req: &Request,
    ) -> Response {
        if let Err(resp) = authorize_lifecycle_caller(standing) {
            self.logs.push(
                "WARN",
                format!("rejected unauthorized engine swap by `{who}`"),
            );
            return resp;
        }
        let body: Value = match serde_json::from_slice(&req.body) {
            Ok(v) => v,
            Err(_) => return Response::error(400, "body must be valid JSON"),
        };
        let text = |k: &str| body.get(k).and_then(Value::as_str).map(str::to_owned);
        let secs = |k: &str| body.get(k).and_then(Value::as_u64).map(Duration::from_secs);
        let swap = Swap {
            version: text("version"),
            checkpoint: text("checkpoint").map(PathBuf::from),
            sha256: text("sha256"),
            drain: secs("drain_secs"),
            admit: secs("admit_secs"),
            who: who.to_string(),
        };
        if swap.version.is_none() && swap.checkpoint.is_none() {
            return Response::error(400, "a swap names a version, a checkpoint, or both");
        }
        match self.swap(swap).await {
            Ok(done) => Response::json(200, &done),
            Err(e) => e.response(),
        }
    }
}

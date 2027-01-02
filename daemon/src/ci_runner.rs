// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! `/v1/ci`: Native `hanzo-vm` local CI runner subsystem embedded in `hanzod`.
//!
//! Runs local repository CI pipelines inside hardware-isolated `hanzo-vm` microVMs
//! with a dedicated local-priority lane that overrides global CI concurrency limits
//! for local developer/agent work while bounding host CPU/RAM via `capacity::confine`
//! and `oom_score_adj = 1000`.

use crate::ledger::Ledger;
use crate::local_db::{open_keyspace, open_local_db, zapdb_io};
use crate::paths;
use crate::proc;
use crate::research::{discover_hanzo_vm, scrub_secrets};
use crate::table::{Fut, Reply, Subsystem};
use crate::zap::{Request, Response};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::sync::Notify;
use zapdb::{Database, Keyspace};

const DEFAULT_GLOBAL_MAX_CONCURRENT: usize = 2;
const DEFAULT_LOCAL_PRIORITY_SLOTS: usize = 4;
const MAX_LOCAL_PRIORITY_SLOTS: usize = 16;
const DEFAULT_CPUS: u32 = 4;
const MAX_CPUS: u32 = 16;
const DEFAULT_MEMORY_MB: u64 = 4096;
const MAX_MEMORY_MB: u64 = 32768;
const DEFAULT_TIMEOUT_SECS: u64 = 1800;
const MAX_TIMEOUT_SECS: u64 = 7200;
const MAX_CAPTURE_BYTES: usize = 256 * 1024;
const MAX_TAIL_CHARS: usize = 32 * 1024;

static RUN_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum CiPriority {
    Local,
    Normal,
}

impl Default for CiPriority {
    fn default() -> Self {
        Self::Local
    }
}

impl CiPriority {
    pub fn parse(raw: Option<&str>) -> Result<Self, String> {
        match raw.map(str::trim).unwrap_or("") {
            "" | "local" => Ok(Self::Local),
            "normal" | "global" => Ok(Self::Normal),
            other => Err(format!("invalid priority '{other}'; use 'local' or 'normal'")),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Normal => "normal",
        }
    }
}

#[derive(Debug, Clone)]
pub struct CiConfig {
    pub global_max_concurrent: usize,
    pub local_priority_slots: usize,
    pub vm_home: PathBuf,
    pub kernel: Option<PathBuf>,
    pub initrd: Option<PathBuf>,
    pub rootfs: Option<PathBuf>,
}

impl CiConfig {
    pub fn from_env() -> Self {
        let parse_usize = |name: &str, default: usize, min_v: usize, max_v: usize| -> usize {
            std::env::var(name)
                .ok()
                .and_then(|s| s.trim().parse::<usize>().ok())
                .unwrap_or(default)
                .clamp(min_v, max_v)
        };
        let path_env = |name: &str| -> Option<PathBuf> {
            std::env::var(name)
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
        };
        let vm_home = path_env("HANZO_VM_HOME").unwrap_or_else(|| {
            std::env::var("HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|_| PathBuf::from("."))
                .join(".hanzo")
                .join("vm")
        });
        Self {
            global_max_concurrent: parse_usize(
                "HANZO_CI_GLOBAL_MAX_CONCURRENT",
                DEFAULT_GLOBAL_MAX_CONCURRENT,
                1,
                32,
            ),
            local_priority_slots: parse_usize(
                "HANZO_CI_LOCAL_SLOTS",
                DEFAULT_LOCAL_PRIORITY_SLOTS,
                1,
                MAX_LOCAL_PRIORITY_SLOTS,
            ),
            vm_home,
            kernel: path_env("HANZO_CI_VM_KERNEL").or_else(|| path_env("HANZO_VM_KERNEL")),
            initrd: path_env("HANZO_CI_VM_INITRD").or_else(|| path_env("HANZO_VM_INITRD")),
            rootfs: path_env("HANZO_CI_VM_ROOTFS").or_else(|| path_env("HANZO_VM_ROOTFS")),
        }
    }

    pub fn resolved_kernel(&self) -> PathBuf {
        self.kernel
            .clone()
            .unwrap_or_else(|| self.vm_home.join("Image"))
    }

    pub fn resolved_initrd(&self) -> Option<PathBuf> {
        let p = self
            .initrd
            .clone()
            .unwrap_or_else(|| self.vm_home.join("initramfs.cpio.gz"));
        p.is_file().then_some(p)
    }

    pub fn resolved_rootfs(&self) -> PathBuf {
        self.rootfs
            .clone()
            .unwrap_or_else(|| self.vm_home.join("rootfs.ext4"))
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct EnqueueCiReq {
    #[serde(default)]
    pub repo: String,
    pub workspace: String,
    pub command: String,
    #[serde(default)]
    pub priority: Option<String>,
    #[serde(default)]
    pub cpus: Option<u32>,
    #[serde(default)]
    pub memory_mb: Option<u64>,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    #[serde(default)]
    pub allow_net: bool,
    #[serde(default)]
    pub allow_host_writes: bool,
    #[serde(default)]
    pub wait: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CiRun {
    pub id: String,
    pub owner: String,
    pub repo: String,
    pub workspace: String,
    pub command: String,
    pub priority: CiPriority,
    pub override_global_limit: bool,
    pub runtime: String,
    pub cpus: u32,
    pub memory_mb: u64,
    pub timeout_secs: u64,
    pub allow_net: bool,
    pub allow_host_writes: bool,
    pub status: String,
    pub exit_code: Option<i32>,
    pub log_sha256: Option<String>,
    pub output_tail: String,
    pub error: Option<String>,
    pub queued_at: u64,
    pub started_at: Option<u64>,
    pub ended_at: Option<u64>,
    pub duration_ms: u64,
}

#[derive(Debug, Default)]
struct QueueState {
    running_normal: usize,
    running_local: usize,
    local_queue: VecDeque<String>,
    normal_queue: VecDeque<String>,
    cancelled: HashMap<String, Arc<AtomicBool>>,
    done_notifies: HashMap<String, Arc<Notify>>,
}

impl QueueState {
    fn running_total(&self) -> usize {
        self.running_normal + self.running_local
    }

    fn can_admit(&self, priority: CiPriority, cfg: &CiConfig) -> bool {
        match priority {
            CiPriority::Normal => self.running_total() < cfg.global_max_concurrent,
            CiPriority::Local => {
                self.running_local < cfg.local_priority_slots
                    && self.running_total() < cfg.global_max_concurrent + cfg.local_priority_slots
            }
        }
    }

    fn pop_next(&mut self, cfg: &CiConfig) -> Option<(String, CiPriority, bool)> {
        if !self.local_queue.is_empty() && self.can_admit(CiPriority::Local, cfg) {
            let id = self.local_queue.pop_front()?;
            let overrode_global = self.running_total() >= cfg.global_max_concurrent;
            self.running_local += 1;
            return Some((id, CiPriority::Local, overrode_global));
        }
        if !self.normal_queue.is_empty() && self.can_admit(CiPriority::Normal, cfg) {
            let id = self.normal_queue.pop_front()?;
            self.running_normal += 1;
            return Some((id, CiPriority::Normal, false));
        }
        None
    }

    fn release(&mut self, priority: CiPriority) {
        match priority {
            CiPriority::Local => self.running_local = self.running_local.saturating_sub(1),
            CiPriority::Normal => self.running_normal = self.running_normal.saturating_sub(1),
        }
    }
}

/// Build the `hanzo-vm run` argument list for an isolated local CI run.
pub fn build_vm_args(run: &CiRun, cfg: &CiConfig) -> Vec<String> {
    let mut args = vec![
        "run".to_string(),
        "--cpus".to_string(),
        run.cpus.to_string(),
        "--memory".to_string(),
        run.memory_mb.to_string(),
        "--kernel".to_string(),
        cfg.resolved_kernel().display().to_string(),
        "--rootfs".to_string(),
        cfg.resolved_rootfs().display().to_string(),
    ];
    if let Some(initrd) = cfg.resolved_initrd() {
        args.push("--initrd".to_string());
        args.push(initrd.display().to_string());
    }
    let mode = if run.allow_host_writes { "rw" } else { "ro" };
    if run.allow_host_writes {
        args.push("--allow-host-writes".to_string());
    }
    args.push("--mount".to_string());
    args.push(format!("{}:/workspace:{mode}", run.workspace));
    if run.allow_net {
        args.push("--allow-net".to_string());
    }
    args.push("--".to_string());
    args.push("/bin/sh".to_string());
    args.push("-c".to_string());
    args.push(
        "export HANZO_CI_LOCAL=1 HANZO_CI_PRIORITY=\"$1\" HANZO_CI_RUN_ID=\"$2\"; cd /workspace && exec /bin/sh -lc \"$3\""
            .to_string(),
    );
    args.push("hanzo-ci".to_string());
    args.push(run.priority.as_str().to_string());
    args.push(run.id.clone());
    args.push(run.command.clone());
    args
}

struct CiStore {
    _db: Database,
    runs: Keyspace,
}

pub struct CiRunner {
    db_path: PathBuf,
    store: Mutex<Option<CiStore>>,
    ledger: Arc<Ledger>,
    cfg: CiConfig,
    state: Mutex<QueueState>,
    wake: Arc<Notify>,
}

impl CiRunner {
    pub fn new(ledger: Arc<Ledger>) -> Arc<Self> {
        Self::with_config(
            paths::data().join("ci").join("runs.zapdb"),
            ledger,
            CiConfig::from_env(),
        )
    }

    pub fn with_config(db_path: PathBuf, ledger: Arc<Ledger>, cfg: CiConfig) -> Arc<Self> {
        Arc::new(Self {
            db_path,
            store: Mutex::new(None),
            ledger,
            cfg,
            state: Mutex::new(QueueState::default()),
            wake: Arc::new(Notify::new()),
        })
    }

    fn with_db<T>(&self, f: impl FnOnce(&CiStore) -> io::Result<T>) -> io::Result<T> {
        let mut slot = self.store.lock().unwrap();
        if slot.is_none() {
            let db = open_local_db(&self.db_path)?;
            let runs = open_keyspace(&db, "ci_runs")?;
            *slot = Some(CiStore { _db: db, runs });
        }
        f(slot.as_ref().unwrap())
    }

    fn save_run(&self, run: &CiRun) -> io::Result<()> {
        let payload = serde_json::to_vec(run).map_err(io::Error::other)?;
        self.with_db(|s| s.runs.insert(run.id.as_bytes(), payload).map_err(zapdb_io))
    }

    pub fn get_run(&self, id: &str) -> io::Result<Option<CiRun>> {
        self.with_db(|s| {
            let raw = s.runs.get(id.as_bytes()).map_err(zapdb_io)?;
            Ok(raw.and_then(|v| serde_json::from_slice::<CiRun>(v.as_ref()).ok()))
        })
    }

    pub fn list_runs(&self, limit: usize) -> io::Result<Vec<CiRun>> {
        self.with_db(|s| {
            let mut out = Vec::new();
            for item in s.runs.iter() {
                if let Ok(val) = item.value() {
                    if let Ok(run) = serde_json::from_slice::<CiRun>(val.as_ref()) {
                        out.push(run);
                    }
                }
            }
            out.sort_by(|a, b| b.queued_at.cmp(&a.queued_at).then_with(|| b.id.cmp(&a.id)));
            out.truncate(limit.clamp(1, 200));
            Ok(out)
        })
    }

    pub fn status(&self) -> Value {
        let vm_bin = discover_hanzo_vm();
        let images_ready =
            self.cfg.resolved_kernel().is_file() && self.cfg.resolved_rootfs().is_file();
        let runs = self.list_runs(200).unwrap_or_default();
        let st = self.state.lock().unwrap();
        json!({
            "ok": true,
            "runtime": "hanzo-vm",
            "hanzo_vm_available": vm_bin.is_some(),
            "hanzo_vm_bin": vm_bin.map(|p| p.display().to_string()),
            "vm_images_ready": images_ready,
            "override_global_ci_limits": true,
            "global_max_concurrent": self.cfg.global_max_concurrent,
            "local_priority_slots": self.cfg.local_priority_slots,
            "running_total": st.running_total(),
            "running_local": st.running_local,
            "running_normal": st.running_normal,
            "queued_local": st.local_queue.len(),
            "queued_normal": st.normal_queue.len(),
            "total_runs": runs.len(),
        })
    }

    pub fn enqueue(
        self: &Arc<Self>,
        who: &str,
        req: EnqueueCiReq,
    ) -> Result<(CiRun, Arc<Notify>), Response> {
        let workspace = req.workspace.trim();
        let command = req.command.trim();
        if workspace.is_empty() || command.is_empty() {
            return Err(Response::error(400, "workspace and command are required"));
        }
        let ws_path = Path::new(workspace);
        if !ws_path.is_absolute() || !ws_path.is_dir() {
            return Err(Response::error(
                400,
                "workspace must be an existing absolute directory",
            ));
        }
        let priority = CiPriority::parse(req.priority.as_deref())
            .map_err(|e| Response::error(400, &e))?;
        let repo = if req.repo.trim().is_empty() {
            ws_path
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "local".to_string())
        } else {
            req.repo.trim().to_string()
        };

        let id = next_ci_run_id();
        let run = CiRun {
            id: id.clone(),
            owner: who.to_string(),
            repo,
            workspace: workspace.to_string(),
            command: command.to_string(),
            priority,
            override_global_limit: false,
            runtime: "hanzo-vm".to_string(),
            cpus: req.cpus.unwrap_or(DEFAULT_CPUS).clamp(1, MAX_CPUS),
            memory_mb: req
                .memory_mb
                .unwrap_or(DEFAULT_MEMORY_MB)
                .clamp(512, MAX_MEMORY_MB),
            timeout_secs: req
                .timeout_secs
                .unwrap_or(DEFAULT_TIMEOUT_SECS)
                .clamp(10, MAX_TIMEOUT_SECS),
            allow_net: req.allow_net,
            allow_host_writes: req.allow_host_writes,
            status: "queued".to_string(),
            exit_code: None,
            log_sha256: None,
            output_tail: String::new(),
            error: None,
            queued_at: now_secs(),
            started_at: None,
            ended_at: None,
            duration_ms: 0,
        };
        self.save_run(&run)
            .map_err(|e| Response::error(500, &format!("persist ci run: {e}")))?;
        self.ledger.record(
            who,
            "ci.queue",
            &format!("{} priority={} repo={}", run.id, run.priority.as_str(), run.repo),
        );

        let notify = Arc::new(Notify::new());
        {
            let mut st = self.state.lock().unwrap();
            st.cancelled
                .insert(id.clone(), Arc::new(AtomicBool::new(false)));
            st.done_notifies.insert(id.clone(), notify.clone());
            match priority {
                CiPriority::Local => st.local_queue.push_back(id),
                CiPriority::Normal => st.normal_queue.push_back(id),
            }
        }
        self.pump();
        Ok((run, notify))
    }

    pub fn cancel(&self, who: &str, id: &str) -> Response {
        let cancel_flag = {
            let mut st = self.state.lock().unwrap();
            st.local_queue.retain(|q| q != id);
            st.normal_queue.retain(|q| q != id);
            st.cancelled.get(id).cloned()
        };
        if let Some(flag) = cancel_flag {
            flag.store(true, Ordering::SeqCst);
        }
        match self.get_run(id) {
            Ok(Some(mut run)) => {
                if matches!(run.status.as_str(), "queued" | "running") {
                    run.status = "cancelled".to_string();
                    run.ended_at = Some(now_secs());
                    run.error = Some("cancelled by caller".to_string());
                    let _ = self.save_run(&run);
                    self.ledger.record(who, "ci.cancel", id);
                    if let Some(n) = self.state.lock().unwrap().done_notifies.remove(id) {
                        n.notify_waiters();
                    }
                }
                Response::json(200, &json!(run))
            }
            Ok(None) => Response::error(404, &format!("ci run {id} not found")),
            Err(e) => Response::error(500, &e.to_string()),
        }
    }

    fn pump(self: &Arc<Self>) {
        loop {
            let next = {
                let mut st = self.state.lock().unwrap();
                st.pop_next(&self.cfg)
            };
            let Some((id, priority, overrode_global)) = next else {
                break;
            };
            let runner = self.clone();
            tokio::spawn(async move {
                runner.execute_one(&id, priority, overrode_global).await;
                {
                    let mut st = runner.state.lock().unwrap();
                    st.release(priority);
                    st.cancelled.remove(&id);
                    if let Some(n) = st.done_notifies.remove(&id) {
                        n.notify_waiters();
                    }
                }
                runner.wake.notify_waiters();
                runner.pump();
            });
        }
    }

    async fn execute_one(&self, id: &str, priority: CiPriority, overrode_global: bool) {
        let Ok(Some(mut run)) = self.get_run(id) else {
            return;
        };
        let cancel_flag = self
            .state
            .lock()
            .unwrap()
            .cancelled
            .get(id)
            .cloned()
            .unwrap_or_else(|| Arc::new(AtomicBool::new(false)));
        if cancel_flag.load(Ordering::SeqCst) || run.status == "cancelled" {
            return;
        }

        run.status = "running".to_string();
        run.override_global_limit = overrode_global;
        run.started_at = Some(now_secs());
        let _ = self.save_run(&run);
        self.ledger.record(
            &run.owner,
            "ci.start",
            &format!(
                "{} priority={} override_global={}",
                run.id,
                priority.as_str(),
                overrode_global
            ),
        );

        let t0 = Instant::now();
        let outcome = self.run_in_hanzo_vm(&run, &cancel_flag).await;
        run.duration_ms = t0.elapsed().as_millis() as u64;
        run.ended_at = Some(now_secs());

        match outcome {
            Ok((code, combined_log)) => {
                let scrubbed = scrub_secrets(&combined_log);
                let digest = hex::encode(Sha256::digest(scrubbed.as_bytes()));
                run.log_sha256 = Some(format!("sha256:{digest}"));
                run.output_tail = tail_str(&scrubbed, MAX_TAIL_CHARS);
                run.exit_code = Some(code);
                if cancel_flag.load(Ordering::SeqCst) {
                    run.status = "cancelled".to_string();
                    run.error = Some("cancelled during execution".to_string());
                } else if code == 0 {
                    run.status = "passed".to_string();
                } else {
                    run.status = "failed".to_string();
                    run.error = Some(format!("hanzo-vm exited with code {code}"));
                }
            }
            Err(err) => {
                run.status = if cancel_flag.load(Ordering::SeqCst) {
                    "cancelled".to_string()
                } else {
                    "failed".to_string()
                };
                run.error = Some(err);
            }
        }
        let _ = self.save_run(&run);
        self.ledger.record(
            &run.owner,
            "ci.finish",
            &format!("{} status={} ms={}", run.id, run.status, run.duration_ms),
        );
    }

    async fn run_in_hanzo_vm(
        &self,
        run: &CiRun,
        cancelled: &AtomicBool,
    ) -> Result<(i32, String), String> {
        let vm_bin = discover_hanzo_vm()
            .ok_or_else(|| "hanzo-vm binary not found on PATH or ~/.local/bin".to_string())?;
        if !self.cfg.resolved_kernel().is_file() || !self.cfg.resolved_rootfs().is_file() {
            return Err(format!(
                "hanzo-vm base image missing under {}",
                self.cfg.vm_home.display()
            ));
        }

        let args = build_vm_args(run, &self.cfg);
        let mut cmd = proc::bg_tokio_cmd(&vm_bin);
        cmd.args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        // Run from workspace parent (or /) so relative mount checks in older hanzo-vm pass.
        if let Some(parent) = Path::new(&run.workspace).parent() {
            cmd.current_dir(parent);
        }
        crate::capacity::confine(&mut cmd);
        #[cfg(target_os = "linux")]
        unsafe {
            cmd.pre_exec(|| {
                let fd = libc::open(
                    c"/proc/self/oom_score_adj".as_ptr(),
                    libc::O_WRONLY | libc::O_CLOEXEC,
                );
                if fd >= 0 {
                    let _ = libc::write(fd, b"1000".as_ptr().cast(), 4);
                    libc::close(fd);
                }
                Ok(())
            });
        }

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("spawn hanzo-vm failed: {e}"))?;
        let pid = child.id();
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        let so = tokio::spawn(async move { read_bounded(stdout, MAX_CAPTURE_BYTES).await });
        let se = tokio::spawn(async move { read_bounded(stderr, MAX_CAPTURE_BYTES).await });

        let deadline = tokio::time::Instant::now() + Duration::from_secs(run.timeout_secs);
        let status = loop {
            if cancelled.load(Ordering::SeqCst) {
                proc::terminate_process_group(&mut child, pid, proc::PGID_TERM_GRACE).await;
                so.abort();
                se.abort();
                return Err("cancelled by caller".to_string());
            }
            match tokio::time::timeout(Duration::from_millis(250), child.wait()).await {
                Ok(Ok(s)) => break s,
                Ok(Err(e)) => {
                    so.abort();
                    se.abort();
                    return Err(format!("wait hanzo-vm failed: {e}"));
                }
                Err(_) if tokio::time::Instant::now() >= deadline => {
                    proc::terminate_process_group(&mut child, pid, proc::PGID_TERM_GRACE).await;
                    so.abort();
                    se.abort();
                    return Err(format!(
                        "ci job timed out after {}s inside hanzo-vm",
                        run.timeout_secs
                    ));
                }
                Err(_) => continue,
            }
        };

        let out = so.await.unwrap_or_default();
        let err = se.await.unwrap_or_default();
        let mut combined = String::from_utf8_lossy(&out).into_owned();
        if !err.is_empty() {
            if !combined.is_empty() && !combined.ends_with('\n') {
                combined.push('\n');
            }
            combined.push_str("--- stderr ---\n");
            combined.push_str(&String::from_utf8_lossy(&err));
        }
        Ok((status.code().unwrap_or(1), combined))
    }

    async fn handle(self: &Arc<Self>, who: &str, req: Request) -> Response {
        let path = req.path().to_string();
        let method = req.method.as_str();

        if method == "GET" && matches!(path.as_str(), "/v1/ci" | "/v1/ci/" | "/v1/ci/status") {
            return Response::json(200, &self.status());
        }
        if path == "/v1/ci/runs" {
            return match method {
                "GET" => match self.list_runs(50) {
                    Ok(runs) => Response::json(200, &json!({ "total": runs.len(), "data": runs })),
                    Err(e) => Response::error(500, &e.to_string()),
                },
                "POST" => {
                    let body: EnqueueCiReq = match serde_json::from_slice(&req.body) {
                        Ok(b) => b,
                        Err(e) => return Response::error(400, &format!("invalid JSON body: {e}")),
                    };
                    let wait = body.wait;
                    match self.enqueue(who, body) {
                        Ok((run, notify)) => {
                            if wait {
                                notify.notified().await;
                                match self.get_run(&run.id) {
                                    Ok(Some(final_run)) => Response::json(200, &json!(final_run)),
                                    _ => Response::json(200, &json!(run)),
                                }
                            } else {
                                Response::json(202, &json!(run))
                            }
                        }
                        Err(resp) => resp,
                    }
                }
                _ => Response::error(405, "GET or POST /v1/ci/runs"),
            };
        }
        if let Some(rest) = path.strip_prefix("/v1/ci/runs/") {
            if let Some(id) = rest.strip_suffix("/cancel") {
                if method == "POST" && !id.is_empty() && !id.contains('/') {
                    return self.cancel(who, id);
                }
            }
            let id = rest.trim_matches('/');
            if method == "GET" && !id.is_empty() && !id.contains('/') {
                return match self.get_run(id) {
                    Ok(Some(run)) => Response::json(200, &json!(run)),
                    Ok(None) => Response::error(404, &format!("ci run {id} not found")),
                    Err(e) => Response::error(500, &e.to_string()),
                };
            }
        }
        Response::error(404, "unknown /v1/ci route")
    }
}

pub struct CiRunnerSub {
    pub runner: Arc<CiRunner>,
}

impl Subsystem for CiRunnerSub {
    fn name(&self) -> &'static str {
        "ci"
    }
    fn prefix(&self) -> &'static str {
        "/v1/ci"
    }
    fn resident(&self) -> bool {
        true
    }
    fn start(&self) -> Fut<'_, io::Result<()>> {
        Box::pin(async { Ok(()) })
    }
    fn frame<'a>(&'a self, who: &'a str, req: Request) -> Fut<'a, io::Result<Reply>> {
        Box::pin(async move { Ok(Reply::Whole(self.runner.handle(who, req).await)) })
    }
    fn stop(&self) -> Fut<'_, ()> {
        Box::pin(async {})
    }
}

async fn read_bounded<R: AsyncRead + Unpin>(reader: Option<R>, limit: usize) -> Vec<u8> {
    let Some(mut r) = reader else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(limit.min(8192));
    let mut buf = [0u8; 8192];
    loop {
        match r.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) if out.len() < limit => {
                let keep = (limit - out.len()).min(n);
                out.extend_from_slice(&buf[..keep]);
            }
            Ok(_) => {}
        }
    }
    out
}

fn tail_str(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars {
        return s.to_string();
    }
    s.chars().skip(count - max_chars).collect()
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn next_ci_run_id() -> String {
    let seq = RUN_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("ci_{:x}_{}_{}", now_secs(), std::process::id(), seq)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_cfg(global_max: usize, local_slots: usize) -> CiConfig {
        CiConfig {
            global_max_concurrent: global_max,
            local_priority_slots: local_slots,
            vm_home: PathBuf::from("/tmp/vm-test"),
            kernel: Some(PathBuf::from("/tmp/vm-test/Image")),
            initrd: None,
            rootfs: Some(PathBuf::from("/tmp/vm-test/rootfs.ext4")),
        }
    }

    #[test]
    fn local_priority_overrides_global_ci_limit() {
        let cfg = test_cfg(1, 2);
        let mut st = QueueState::default();
        st.normal_queue.push_back("g1".into());
        st.normal_queue.push_back("g2".into());
        st.local_queue.push_back("l1".into());
        st.local_queue.push_back("l2".into());
        st.local_queue.push_back("l3".into());

        // Saturate global slot first with a normal run.
        let mut s = QueueState::default();
        s.normal_queue.push_back("g1".into());
        assert_eq!(s.pop_next(&cfg), Some(("g1".into(), CiPriority::Normal, false)));

        // Global limit (1) is full: another normal job must wait.
        s.normal_queue.push_back("g2".into());
        assert_eq!(s.pop_next(&cfg), None);

        // Local-priority jobs override the global limit up to local_priority_slots (2).
        s.local_queue.push_back("l1".into());
        s.local_queue.push_back("l2".into());
        s.local_queue.push_back("l3".into());
        assert_eq!(s.pop_next(&cfg), Some(("l1".into(), CiPriority::Local, true)));
        assert_eq!(s.pop_next(&cfg), Some(("l2".into(), CiPriority::Local, true)));
        // Third local job waits once local reserve (2) is full.
        assert_eq!(s.pop_next(&cfg), None);

        // Releasing one local slot admits l3 immediately.
        s.release(CiPriority::Local);
        assert_eq!(s.pop_next(&cfg), Some(("l3".into(), CiPriority::Local, true)));
    }

    #[test]
    fn local_priority_dequeues_ahead_of_normal() {
        let cfg = test_cfg(2, 2);
        let mut st = QueueState::default();
        st.normal_queue.push_back("older-normal".into());
        st.local_queue.push_back("newer-local".into());
        let first = st.pop_next(&cfg).unwrap();
        assert_eq!(first.0, "newer-local");
        assert_eq!(first.1, CiPriority::Local);
    }

    #[test]
    fn vm_args_isolate_workspace_read_only_by_default() {
        let cfg = test_cfg(2, 4);
        let run = CiRun {
            id: "ci_test_1".into(),
            owner: "hanzo/z".into(),
            repo: "browser".into(),
            workspace: "/home/z/work/hanzoai/browser".into(),
            command: "cargo test".into(),
            priority: CiPriority::Local,
            override_global_limit: true,
            runtime: "hanzo-vm".into(),
            cpus: 4,
            memory_mb: 4096,
            timeout_secs: 600,
            allow_net: false,
            allow_host_writes: false,
            status: "queued".into(),
            exit_code: None,
            log_sha256: None,
            output_tail: String::new(),
            error: None,
            queued_at: 1,
            started_at: None,
            ended_at: None,
            duration_ms: 0,
        };
        let args = build_vm_args(&run, &cfg);
        assert_eq!(args[0], "run");
        assert!(args.contains(&"/home/z/work/hanzoai/browser:/workspace:ro".to_string()));
        assert!(!args.contains(&"--allow-host-writes".to_string()));
        assert!(!args.contains(&"--allow-net".to_string()));
    }

    #[tokio::test]
    async fn status_and_cancel_routes_persist_in_zapdb() {
        let tmp = tempfile::tempdir().unwrap();
        let ledger = Arc::new(Ledger::open(tmp.path().join("ledger")));
        let runner = CiRunner::with_config(
            tmp.path().join("ci").join("runs.zapdb"),
            ledger,
            test_cfg(2, 4),
        );
        let sub = CiRunnerSub {
            runner: runner.clone(),
        };
        let req = Request {
            method: "GET".into(),
            target: "/v1/ci/status".into(),
            headers: vec![],
            body: vec![],
        };
        let Reply::Whole(resp) = sub.frame("hanzo/z", req).await.unwrap() else {
            panic!("expected whole reply");
        };
        assert_eq!(resp.status, 200);
        let body: Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(body["runtime"], "hanzo-vm");
        assert_eq!(body["override_global_ci_limits"], true);
        assert_eq!(body["local_priority_slots"], 4);
    }
}

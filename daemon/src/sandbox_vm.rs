// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! `/v1/sandbox`: Multi-tenant sibling `hanzo-vm` microVM subsystem.
//!
//! Spawns ephemeral or persistent `hanzo-vm` peers directly under host `hanzod`'s
//! `memory_admission` ledger:
//! - Fail-closed authentication: accepts only Cloud's verified machine/service
//!   credential (IAM `type: "application"` access token matching the configured
//!   allowlist, or constant-time `HANZO_SANDBOX_TOKEN_FILE` service bearer).
//!   Rejects unauthenticated callers, interactive user tokens, impersonated/actor
//!   tokens, and unauthorized applications.
//! - Enforces per-sandbox CPU, RAM, disk, concurrency, and network ceilings.
//! - Runs with `--zt` dark-network mode by default so sandboxes can never reach
//!   the host loopback or LAN.
//! - Prefers native binary ZAP (`zap+unix://<home>/vm.zap.sock`) for guest exec
//!   and control frames with zero shim layers.

use crate::ledger::Ledger;
use crate::memory_admission::{self, AdmissionPolicy, JobReservation, PhysicalMemory};
use crate::proc;
use crate::table::{Fut, Reply, Standing, Subsystem};
#[cfg(unix)]
use crate::vm_zap::VmZapClient;
use crate::zap::{Request, Response};
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout};
use tokio::sync::Mutex;

pub const DEFAULT_CPUS: u32 = 2;
pub const DEFAULT_MEMORY_MB: u64 = 1024;
pub const DEFAULT_DISK_MB: u64 = 4096;
pub const MIN_MEMORY_MB: u64 = 256;
pub const MIN_DISK_MB: u64 = 512;
pub const HARD_MAX_CPUS: u32 = 16;
pub const HARD_MAX_MEMORY_MB: u64 = 16384;
pub const HARD_MAX_DISK_MB: u64 = 65536;
pub const VMM_OVERHEAD_MB: u64 = 256;
pub const MAX_ZT_SERVICES: usize = 16;
pub const MAX_ALLOW_HOSTS: usize = 32;
pub const DEFAULT_EXEC_TIMEOUT_SECS: u64 = 120;
pub const MAX_EXEC_TIMEOUT_SECS: u64 = 600;
const BUSY_WAIT: Duration = Duration::from_secs(10);

static ID_SEQ: AtomicU64 = AtomicU64::new(1);

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn ms_since(t0: Instant) -> f64 {
    (t0.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0
}

fn refuse(status: u16, why: &str) -> Response {
    Response::error(status, why)
}

fn parse_bool(raw: Option<String>) -> bool {
    matches!(
        raw.as_deref().map(|s| s.trim().to_ascii_lowercase()).as_deref(),
        Some("1" | "true" | "yes" | "on")
    )
}

fn parse_csv(raw: Option<String>) -> Vec<String> {
    raw.unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

fn parse_json<T: DeserializeOwned + Default>(body: &[u8]) -> Result<T, Response> {
    if body.is_empty() {
        Ok(T::default())
    } else {
        serde_json::from_slice(body).map_err(|e| refuse(400, &format!("invalid JSON: {e}")))
    }
}

fn sanitize_id(raw: &str) -> Result<String, Response> {
    let trimmed = raw.trim();
    if trimmed.len() < 3 || trimmed.len() > 48 {
        return Err(refuse(400, "sandbox id must be 3..=48 characters of [a-z0-9-]"));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        || trimmed.starts_with('-')
        || trimmed.ends_with('-')
    {
        return Err(refuse(
            400,
            "sandbox id must use lowercase [a-z0-9-] and start/end with alphanumeric",
        ));
    }
    Ok(trimmed.to_string())
}

fn generate_id(tenant_id: &str) -> String {
    let seq = ID_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut h = Sha256::new();
    h.update(tenant_id.as_bytes());
    h.update(now_ms().to_le_bytes());
    h.update(std::process::id().to_le_bytes());
    h.update(seq.to_le_bytes());
    format!("sb-{}", hex::encode(&h.finalize()[..8]))
}

fn private_dir(path: &Path) -> io::Result<()> {
    std::fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

mod policy;
pub use policy::*;

pub struct SandboxHost {
    pub vmm: Arc<dyn Fn() -> Option<PathBuf> + Send + Sync>,
    pub reserve: Arc<dyn Fn(&str, usize) -> io::Result<JobReservation> + Send + Sync>,
    pub home: PathBuf,
    pub policy: SandboxPolicy,
    pub check_ownership: bool,
}

impl SandboxHost {
    pub fn local() -> Self {
        let vm_home = std::env::var("HANZO_VM_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|_| {
                dirs::home_dir()
                    .unwrap_or_else(|| PathBuf::from("/tmp"))
                    .join(".hanzo")
                    .join("vm")
            });
        Self {
            vmm: Arc::new(crate::research::discover_hanzo_vm),
            reserve: Arc::new(|id, bytes| {
                let phys = PhysicalMemory::read_host()?;
                let headroom = AdmissionPolicy::for_host(phys).infra_reserve_bytes;
                memory_admission::reserve_job(id, bytes, headroom)
            }),
            home: vm_home,
            policy: SandboxPolicy::from_env(),
            check_ownership: true,
        }
    }
}

struct ManagedSandbox {
    id: String,
    tenant_id: String,
    cpus: u32,
    memory_mb: u64,
    disk_mb: u64,
    persistent: bool,
    zt: bool,
    allow_net: bool,
    created_at_ms: u64,
    last_used_ms: u64,
    home_dir: PathBuf,
    zap_sock: PathBuf,
    #[cfg(unix)]
    zap_client: VmZapClient,
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_seq: u64,
    _memory: JobReservation,
}

impl ManagedSandbox {
    fn is_alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    /// Execute `argv` inside the sandbox over persistent Zero-Copy Native ZAP (`ZAP\0` v2,
    /// `zap+unix://`, zero HTTP, zero JSON on VMM wire, zero intermediate buffer copies)
    /// when `vm.zap.sock` exists, with stdio compatibility fallback.
    async fn exec_argv(&mut self, argv: &[String], timeout: Duration) -> Result<(Value, &'static str), String> {
        #[cfg(unix)]
        if self.zap_client.is_available() {
            let out = self
                .zap_client
                .exec_with(argv.iter().map(String::as_str), timeout, |exit_code, stdout, stderr| {
                    json!({
                        "stdout": String::from_utf8_lossy(stdout),
                        "stderr": String::from_utf8_lossy(stderr),
                        "exit_code": exit_code,
                    })
                })
                .await?;
            self.last_used_ms = now_ms();
            return Ok((out, "zap"));
        }

        let seq = self.next_seq;
        self.next_seq += 1;
        let line = serde_json::to_string(&json!({
            "jsonrpc": "2.0",
            "id": seq,
            "method": "exec",
            "params": { "argv": argv },
        }))
        .map_err(|e| format!("serialize exec: {e}"))?;

        self.stdin
            .write_all(line.as_bytes())
            .await
            .map_err(|e| format!("write sandbox stdin: {e}"))?;
        self.stdin
            .write_all(b"\n")
            .await
            .map_err(|e| format!("write sandbox newline: {e}"))?;
        self.stdin
            .flush()
            .await
            .map_err(|e| format!("flush sandbox stdin: {e}"))?;

        let read_fut = async {
            let mut buf = String::new();
            loop {
                buf.clear();
                let n = self
                    .stdout
                    .read_line(&mut buf)
                    .await
                    .map_err(|e| format!("read sandbox stdout: {e}"))?;
                if n == 0 {
                    return Err("sandbox closed stdio unexpectedly".into());
                }
                let Ok(v) = serde_json::from_str::<Value>(buf.trim()) else {
                    continue;
                };
                if v.get("id").and_then(|x| x.as_u64()) == Some(seq) {
                    if let Some(err) = v.get("error") {
                        let msg = err
                            .get("message")
                            .and_then(|m| m.as_str())
                            .unwrap_or("sandbox exec error");
                        return Err(msg.to_string());
                    }
                    return Ok(v.get("result").cloned().unwrap_or(Value::Null));
                }
            }
        };

        let res = tokio::time::timeout(timeout, read_fut)
            .await
            .map_err(|_| "sandbox exec timed out".to_string())??;
        self.last_used_ms = now_ms();
        Ok((res, "stdio"))
    }

    fn summary(&self) -> Value {
        #[cfg(unix)]
        let has_zap = self.zap_client.is_available();
        #[cfg(not(unix))]
        let has_zap = self.zap_sock.exists();
        let transport = if has_zap { "zap" } else { "stdio" };
        json!({
            "id": self.id,
            "tenant_id": self.tenant_id,
            "state": "running",
            "runtime": "hanzo-vm",
            "transport": transport,
            "zap_endpoint": format!("zap+unix://{}", self.zap_sock.display()),
            "cpus": self.cpus,
            "memory_mb": self.memory_mb,
            "disk_mb": self.disk_mb,
            "persistent": self.persistent,
            "zt": self.zt,
            "allow_net": self.allow_net,
            "created_at_ms": self.created_at_ms,
            "last_used_ms": self.last_used_ms,
            "pid": self.child.id(),
        })
    }

    async fn shutdown(mut self, remove_dir: bool) {
        #[cfg(unix)]
        if self.zap_client.is_available() {
            let _ = self.zap_client.shutdown(Duration::from_secs(2)).await;
        }
        drop(self.stdin);
        proc::terminate(&mut self.child, Duration::from_secs(5)).await;
        let _ = std::fs::remove_file(&self.zap_sock);
        if remove_dir {
            let _ = std::fs::remove_dir_all(&self.home_dir);
        }
    }
}

fn live_sandbox(g: &mut Option<ManagedSandbox>) -> Option<&mut ManagedSandbox> {
    if g.as_mut().is_some_and(|vm| !vm.is_alive()) {
        *g = None;
    }
    g.as_mut()
}

struct SandboxSlot {
    vm: Mutex<Option<ManagedSandbox>>,
    last: StdMutex<Value>,
}

pub struct SandboxManager {
    ledger: Arc<Ledger>,
    host: SandboxHost,
    slots: StdMutex<HashMap<String, Arc<SandboxSlot>>>,
}

impl SandboxManager {
    pub fn new(ledger: Arc<Ledger>) -> Arc<Self> {
        Self::with_host(ledger, SandboxHost::local())
    }

    pub fn with_host(ledger: Arc<Ledger>, host: SandboxHost) -> Arc<Self> {
        Arc::new(Self {
            ledger,
            host,
            slots: StdMutex::new(HashMap::new()),
        })
    }

    fn kernel_path(&self) -> PathBuf {
        self.host
            .policy
            .kernel
            .clone()
            .unwrap_or_else(|| self.host.home.join("Image"))
    }

    fn rootfs_path(&self) -> PathBuf {
        self.host
            .policy
            .rootfs
            .clone()
            .unwrap_or_else(|| self.host.home.join("rootfs.ext4"))
    }

    fn sandbox_home(&self, id: &str) -> PathBuf {
        self.host.home.join("sandboxes").join(id)
    }

    async fn reap_dead(&self) {
        let entries: Vec<(String, Arc<SandboxSlot>)> = self
            .slots
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let mut dead = Vec::new();
        for (id, slot) in entries {
            if let Ok(mut g) = slot.vm.try_lock() {
                let exited = g.as_mut().is_some_and(|vm| !vm.is_alive());
                if exited {
                    if let Some(vm) = g.take() {
                        let remove = !vm.persistent;
                        let home = vm.home_dir.clone();
                        let sock = vm.zap_sock.clone();
                        drop(vm);
                        let _ = std::fs::remove_file(&sock);
                        if remove {
                            let _ = std::fs::remove_dir_all(&home);
                        }
                    }
                    dead.push(id);
                } else if g.is_none() {
                    dead.push(id);
                }
            }
        }
        if !dead.is_empty() {
            let mut map = self.slots.lock().unwrap_or_else(|e| e.into_inner());
            for id in dead {
                map.remove(&id);
            }
        }
    }

    async fn create(&self, caller: &ServiceCaller, req: &Request) -> Result<Value, Response> {
        let body: CreateSandboxReq = parse_json(&req.body)?;
        let plan = SandboxPlan::from_req(&body, caller, &self.host.policy)?;
        self.reap_dead().await;

        {
            let map = self.slots.lock().unwrap_or_else(|e| e.into_inner());
            if map.contains_key(&plan.id) {
                return Err(refuse(409, &format!("sandbox '{}' already exists", plan.id)));
            }
            if map.len() >= self.host.policy.max_sandboxes {
                return Err(refuse(
                    429,
                    &format!("sandbox limit reached ({})", self.host.policy.max_sandboxes),
                ));
            }
        }

        let kernel = self.kernel_path();
        let rootfs = self.rootfs_path();
        if !kernel.is_file() || !rootfs.is_file() {
            return Err(refuse(
                503,
                "hanzo-vm base image is not installed (missing kernel or rootfs)",
            ));
        }
        let Some(vm_bin) = (self.host.vmm)() else {
            return Err(refuse(503, "hanzo-vm binary not found on PATH or ~/.local/bin"));
        };
        if self.host.check_ownership {
            if let Err(e) = proc::owned_by_us_alone(&vm_bin) {
                return Err(refuse(403, &e.to_string()));
            }
        }

        let reservation = (self.host.reserve)(
            &format!("sandbox:{}", plan.id),
            plan.reserved_bytes(),
        )
        .map_err(|e| refuse(503, &format!("host memory admission denied: {e}")))?;

        let sb_home = self.sandbox_home(&plan.id);
        private_dir(&self.host.home.join("sandboxes"))
            .and_then(|_| private_dir(&sb_home))
            .map_err(|e| refuse(500, &format!("sandbox home: {e}")))?;
        let zap_sock = sb_home.join("vm.zap.sock");
        let _ = std::fs::remove_file(&zap_sock);

        let args = build_sandbox_args(&plan, &kernel, &rootfs, &self.host.policy);
        let t0 = Instant::now();
        let mut cmd = proc::bg_tokio_cmd(&vm_bin);
        proc::reset_child_scheduling_priority(&mut cmd);
        cmd.env("HANZO_VM_HOME", &sb_home)
            .env("HANZO_VM_ZAP_SOCKET", &zap_sock)
            .args(&args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);

        let mut child = cmd
            .spawn()
            .map_err(|e| refuse(500, &format!("spawn sandbox hanzo-vm: {e}")))?;
        let (Some(stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
            proc::terminate(&mut child, Duration::from_secs(3)).await;
            return Err(refuse(500, "hanzo-vm stdio unavailable"));
        };

        let mut reader = BufReader::new(stdout);
        let stdio_ready = async {
            let mut line = String::new();
            loop {
                line.clear();
                let n = reader
                    .read_line(&mut line)
                    .await
                    .map_err(|e| format!("read ready: {e}"))?;
                if n == 0 {
                    return Err("hanzo-vm exited before ready".to_string());
                }
                if let Ok(v) = serde_json::from_str::<Value>(line.trim()) {
                    if v.get("method").and_then(|m| m.as_str()) == Some("ready") {
                        return Ok(());
                    }
                }
            }
        };

        #[cfg(unix)]
        let ready_fut = async {
            tokio::select! {
                c = VmZapClient::wait_until_healthy(zap_sock.clone()) => Ok(c),
                res = stdio_ready => {
                    res?;
                    let mut c = VmZapClient::new(zap_sock.clone());
                    if zap_sock.exists() {
                        let _ = c.ping(Duration::from_millis(250)).await;
                    }
                    Ok(c)
                }
            }
        };
        #[cfg(not(unix))]
        let ready_fut = stdio_ready;

        let zap_ready = match tokio::time::timeout(Duration::from_secs(30), ready_fut)
            .await
            .map_err(|_| "hanzo-vm timed out waiting for sandbox ready".to_string())
            .and_then(|r| r)
        {
            Ok(c) => c,
            Err(e) => {
                drop(stdin);
                proc::terminate(&mut child, Duration::from_secs(3)).await;
                if !plan.persistent {
                    let _ = std::fs::remove_dir_all(&sb_home);
                }
                return Err(refuse(500, &e));
            }
        };
        #[cfg(not(unix))]
        let _ = zap_ready;

        let now = now_ms();
        let sb = ManagedSandbox {
            id: plan.id.clone(),
            tenant_id: plan.tenant_id.clone(),
            cpus: plan.cpus,
            memory_mb: plan.memory_mb,
            disk_mb: plan.disk_mb,
            persistent: plan.persistent,
            zt: plan.zt,
            allow_net: plan.allow_net,
            created_at_ms: now,
            last_used_ms: now,
            home_dir: sb_home,
            zap_sock,
            #[cfg(unix)]
            zap_client: zap_ready,
            child,
            stdin,
            stdout: reader,
            next_seq: 1,
            _memory: reservation,
        };
        let mut summary = sb.summary();
        summary["boot_ms"] = json!(ms_since(t0));

        let slot = Arc::new(SandboxSlot {
            vm: Mutex::new(Some(sb)),
            last: StdMutex::new(summary.clone()),
        });
        let duplicate = {
            let mut map = self.slots.lock().unwrap_or_else(|e| e.into_inner());
            if map.contains_key(&plan.id) {
                true
            } else {
                map.insert(plan.id.clone(), slot.clone());
                false
            }
        };
        if duplicate {
            if let Some(vm) = slot.vm.lock().await.take() {
                vm.shutdown(!plan.persistent).await;
            }
            return Err(refuse(409, &format!("sandbox '{}' already exists", plan.id)));
        }

        self.ledger.record_with(
            &caller.label,
            "sandbox.create",
            &plan.id,
            json!({
                "tenant_id": plan.tenant_id,
                "cpus": plan.cpus,
                "memory_mb": plan.memory_mb,
                "disk_mb": plan.disk_mb,
                "persistent": plan.persistent,
                "zt": plan.zt,
            }),
        );
        Ok(json!({ "ok": true, "sandbox": summary }))
    }

    async fn exec(&self, caller: &ServiceCaller, id: &str, req: &Request) -> Result<Value, Response> {
        let id = sanitize_id(id)?;
        let body: ExecSandboxReq = parse_json(&req.body)?;
        if body.argv.is_empty() {
            return Err(refuse(400, "argv must not be empty"));
        }
        let timeout_secs = body
            .timeout_secs
            .unwrap_or(DEFAULT_EXEC_TIMEOUT_SECS)
            .clamp(1, MAX_EXEC_TIMEOUT_SECS);
        let slot = self
            .slots
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&id)
            .cloned()
            .ok_or_else(|| refuse(404, &format!("sandbox '{id}' not found")))?;

        let mut g = slot.vm.lock().await;
        let Some(sb) = live_sandbox(&mut g) else {
            return Err(refuse(404, &format!("sandbox '{id}' is not running")));
        };
        let t0 = Instant::now();
        let (res, transport) = sb
            .exec_argv(&body.argv, Duration::from_secs(timeout_secs))
            .await
            .map_err(|e| refuse(500, &e))?;
        let exec_ms = ms_since(t0);
        *slot.last.lock().unwrap_or_else(|e| e.into_inner()) = sb.summary();
        self.ledger.record_with(
            &caller.label,
            "sandbox.exec",
            &id,
            json!({
                "tenant_id": sb.tenant_id,
                "cmd": body.argv[0],
                "transport": transport,
                "exec_ms": exec_ms,
            }),
        );
        Ok(json!({
            "ok": true,
            "id": id,
            "transport": transport,
            "exec_ms": exec_ms,
            "result": res,
        }))
    }

    async fn list(&self) -> Value {
        self.reap_dead().await;
        let entries: Vec<Arc<SandboxSlot>> = self
            .slots
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect();
        let mut items = Vec::with_capacity(entries.len());
        for slot in entries {
            match slot.vm.try_lock() {
                Ok(mut g) => {
                    if let Some(sb) = live_sandbox(&mut g) {
                        items.push(sb.summary());
                    }
                }
                Err(_) => {
                    let mut last = slot.last.lock().unwrap_or_else(|e| e.into_inner()).clone();
                    if !last.is_null() {
                        last["state"] = json!("busy");
                        items.push(last);
                    }
                }
            }
        }
        json!({
            "ok": true,
            "runtime": "hanzo-vm",
            "hanzo_vm_installed": (self.host.vmm)().is_some(),
            "policy": {
                "max_cpus": self.host.policy.max_cpus,
                "max_memory_mb": self.host.policy.max_memory_mb,
                "max_disk_mb": self.host.policy.max_disk_mb,
                "max_sandboxes": self.host.policy.max_sandboxes,
                "default_zt": true,
                "allow_public_net": self.host.policy.allow_public_net,
            },
            "sandboxes": items,
        })
    }

    async fn get(&self, id: &str) -> Result<Value, Response> {
        let id = sanitize_id(id)?;
        let slot = self
            .slots
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&id)
            .cloned()
            .ok_or_else(|| refuse(404, &format!("sandbox '{id}' not found")))?;
        let res = match slot.vm.try_lock() {
            Ok(mut g) => {
                if let Some(sb) = live_sandbox(&mut g) {
                    Ok(json!({ "ok": true, "sandbox": sb.summary() }))
                } else {
                    Err(refuse(404, &format!("sandbox '{id}' is not running")))
                }
            }
            Err(_) => {
                let mut last = slot.last.lock().unwrap_or_else(|e| e.into_inner()).clone();
                last["state"] = json!("busy");
                Ok(json!({ "ok": true, "sandbox": last }))
            }
        };
        res
    }

    async fn delete(&self, caller: &ServiceCaller, id: &str) -> Result<Value, Response> {
        let id = sanitize_id(id)?;
        let slot = self
            .slots
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&id)
            .ok_or_else(|| refuse(404, &format!("sandbox '{id}' not found")))?;

        let mut g = tokio::time::timeout(BUSY_WAIT, slot.vm.lock())
            .await
            .map_err(|_| refuse(409, "sandbox has an active exec; retry delete shortly"))?;
        if let Some(sb) = g.take() {
            let ran_ms = now_ms().saturating_sub(sb.created_at_ms);
            let tenant_id = sb.tenant_id.clone();
            sb.shutdown(true).await;
            self.ledger.record_with(
                &caller.label,
                "sandbox.delete",
                &id,
                json!({ "tenant_id": tenant_id, "ran_ms": ran_ms }),
            );
        }
        Ok(json!({ "ok": true, "id": id, "deleted": true }))
    }

    /// Build a fail-closed async dispatcher for Pure-PQ ZAP `:9999` (`0x82` -> `0x83`)
    /// `/v1/sandbox*` requests. Enforces the same machine/service bearer credential
    /// verification as `Daemon::handle` (`HANZO_SANDBOX_TOKEN_FILE` constant-time
    /// comparison or verified IAM application JWT) with zero unauthenticated fallback.
    pub fn zap_dispatch(
        self: &Arc<Self>,
        verifier: Arc<crate::auth::Verifier>,
    ) -> crate::ha::quasar_zap::SandboxRpcDispatch {
        let mgr = Arc::clone(self);
        Arc::new(move |req: Request| {
            let mgr = Arc::clone(&mgr);
            let verifier = Arc::clone(&verifier);
            Box::pin(async move {
                let Some(bearer) = req.bearer().map(str::to_owned) else {
                    return refuse(401, "a bearer is required");
                };
                let principal =
                    if crate::daemon::file_token_matches("HANZO_SANDBOX_TOKEN_FILE", &bearer) {
                        service_principal()
                    } else {
                        let v = Arc::clone(&verifier);
                        let b = bearer.clone();
                        match tokio::task::spawn_blocking(move || v.verify(&b)).await {
                            Ok(Ok(p)) => p,
                            Ok(Err(e)) => return refuse(401, &e),
                            Err(e) => return refuse(500, &e.to_string()),
                        }
                    };
                let label = principal.label();
                mgr.serve(&label, Standing::Token(&principal), req).await
            })
        })
    }

    async fn serve(&self, who: &str, standing: Standing<'_>, req: Request) -> Response {
        let path = req.path().to_string();
        let method = req.method.to_ascii_uppercase();

        let caller = match admit_caller(&standing, &self.host.policy) {
            Ok(c) => c,
            Err(r) => {
                self.ledger
                    .record_with(who, "sandbox.denied", &path, json!({ "status": r.status }));
                return r;
            }
        };

        let sub = path
            .strip_prefix("/v1/sandbox")
            .unwrap_or("")
            .trim_matches('/');
        let segs: Vec<&str> = if sub.is_empty() {
            vec![]
        } else {
            sub.split('/').collect()
        };

        match (method.as_str(), segs.as_slice()) {
            ("GET", []) => Response::json(200, &self.list().await),
            ("POST", ["create"]) => match self.create(&caller, &req).await {
                Ok(v) => Response::json(201, &v),
                Err(r) => r,
            },
            ("GET", [id]) => match self.get(id).await {
                Ok(v) => Response::json(200, &v),
                Err(r) => r,
            },
            ("POST", [id, "exec"]) => match self.exec(&caller, id, &req).await {
                Ok(v) => Response::json(200, &v),
                Err(r) => r,
            },
            ("DELETE", [id]) => match self.delete(&caller, id).await {
                Ok(v) => Response::json(200, &v),
                Err(r) => r,
            },
            _ => refuse(
                404,
                "no such /v1/sandbox route (use GET /v1/sandbox, POST /v1/sandbox/create, POST /v1/sandbox/{id}/exec, DELETE /v1/sandbox/{id})",
            ),
        }
    }
}

impl Subsystem for SandboxManager {
    fn name(&self) -> &'static str {
        "sandbox"
    }

    fn prefix(&self) -> &'static str {
        "/v1/sandbox"
    }

    fn resident(&self) -> bool {
        true
    }

    fn start(&self) -> Fut<'_, io::Result<()>> {
        Box::pin(async { Ok(()) })
    }

    fn frame<'a>(&'a self, who: &'a str, req: Request) -> Fut<'a, io::Result<Reply>> {
        self.frame_for(who, Standing::Open, req)
    }

    fn frame_for<'a>(
        &'a self,
        who: &'a str,
        standing: Standing<'a>,
        req: Request,
    ) -> Fut<'a, io::Result<Reply>> {
        Box::pin(async move { Ok(Reply::Whole(self.serve(who, standing, req).await)) })
    }

    fn stop(&self) -> Fut<'_, ()> {
        Box::pin(async move {
            let slots: Vec<Arc<SandboxSlot>> = self
                .slots
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .drain()
                .map(|(_, s)| s)
                .collect();
            for slot in slots {
                if let Ok(mut g) = tokio::time::timeout(Duration::from_secs(5), slot.vm.lock()).await
                {
                    if let Some(sb) = g.take() {
                        let remove = !sb.persistent;
                        sb.shutdown(remove).await;
                    }
                }
            }
        })
    }
}

#[cfg(test)]
mod tests;

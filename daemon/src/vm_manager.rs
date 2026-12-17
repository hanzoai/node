// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! `/v1/vm`: Hanzo IAM-native per-user / per-org persistent microVM supervisor.
//!
//! Each verified Hanzo IAM principal (`owner/name`) maps deterministically to:
//! - one reusable persistent user VM (`scope = "user"`, default), and
//! - one reusable persistent org VM (`scope = "org"`).
//!
//! That single VM is reused across shells, terminal sessions, desktop/VNC ports,
//! builds, and coding runs via `hanzo-vm run --stdio --persist <vm_id>`, with
//! sub-millisecond `pause`/`resume`, live `snapshot`/disk `checkpoint`, and
//! zero-copy `--persist` cold restarts. Authorization is strictly derived from
//! `hanzod`'s OIDC JWKS-verified `who` principal — never caller-supplied tenant
//! fields or ad-hoc admin/lease scripts.

use crate::ledger::Ledger;
use crate::proc;
use crate::table::{Fut, Reply, Subsystem};
use crate::zap::{Request, Response};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout};
use tokio::sync::Mutex;

const DEFAULT_CPUS: u32 = 2;
const DEFAULT_MEMORY_MB: u64 = 1024;
const DEFAULT_DISK_MB: u64 = 8192;
const MAX_CPUS: u32 = 16;
const MAX_MEMORY_MB: u64 = 16384;
const MAX_DISK_MB: u64 = 131072;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmScope {
    User,
    Org,
}

impl VmScope {
    fn parse(raw: Option<&str>) -> Result<Self, &'static str> {
        match raw.map(str::trim).unwrap_or("user") {
            "" | "user" => Ok(VmScope::User),
            "org" => Ok(VmScope::Org),
            _ => Err("scope must be 'user' or 'org'"),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            VmScope::User => "user",
            VmScope::Org => "org",
        }
    }
}

/// Sanitize an IAM segment to `[a-z0-9-]` so it is safe as a `--persist` disk name.
fn sanitize_segment(s: &str) -> String {
    let mut out = String::with_capacity(s.len().min(28));
    for ch in s.trim().chars() {
        if out.len() >= 28 {
            break;
        }
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if ch == '-' || ch == '_' || ch == '.' {
            if !out.ends_with('-') && !out.is_empty() {
                out.push('-');
            }
        }
    }
    out.trim_matches('-').to_string()
}

/// Orgs that hold many unrelated self-serve users. They are pools, not tenants, so
/// no org-scoped VM exists for them.
const POOLED_ORGS: [&str; 2] = ["admin", "hanzo"];

/// Derive the persistent VM identifier from the IAM-verified principal (`owner/name`).
/// The id is a hash of the exact owner and name, so two principals never share one:
/// no spelling of one name (case, `-`, `_`, `.`, length) maps onto another.
pub fn derive_vm_id(who: &str, scope: VmScope) -> Result<(String, String, String), &'static str> {
    let trimmed = who.trim();
    if trimmed.is_empty() {
        return Err("Hanzo IAM identity is required");
    }
    let (org, user) = trimmed
        .split_once('/')
        .ok_or("Hanzo IAM principal must have owner/name form")?;
    if org.is_empty() || user.is_empty() || trimmed.chars().any(|c| c.is_control()) {
        return Err("Hanzo IAM principal contains invalid owner or name");
    }
    let mut digest = Sha256::new();
    digest.update(scope.as_str().as_bytes());
    digest.update([0]);
    digest.update(org.as_bytes());
    let prefix = match scope {
        VmScope::User => {
            digest.update([0]);
            digest.update(user.as_bytes());
            "u"
        }
        VmScope::Org => {
            if POOLED_ORGS.contains(&org) {
                return Err("org-scoped VMs are not available to pooled orgs");
            }
            "o"
        }
    };
    let vm_id = format!("{prefix}-{}", hex::encode(&digest.finalize()[..16]));
    Ok((vm_id, org.to_string(), user.to_string()))
}

fn validate_port_spec(spec: &str) -> Result<String, String> {
    let (h, g) = spec
        .trim()
        .split_once(':')
        .ok_or_else(|| format!("invalid port mapping '{spec}'; expected HOST:GUEST"))?;
    let host_port: u16 = h
        .parse()
        .map_err(|_| format!("invalid host port in '{spec}'"))?;
    let guest_port: u16 = g
        .parse()
        .map_err(|_| format!("invalid guest port in '{spec}'"))?;
    if host_port < 1024 || guest_port == 0 {
        return Err(format!(
            "port mapping '{spec}' rejected: host port must be >= 1024 and guest port >= 1"
        ));
    }
    Ok(format!("{host_port}:{guest_port}"))
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn vm_home_dir() -> PathBuf {
    if let Ok(d) = std::env::var("HANZO_VM_HOME") {
        return PathBuf::from(d);
    }
    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("/tmp"))
        .join(".hanzo")
        .join("vm")
}

#[derive(Debug, Deserialize, Default)]
struct EnsureReq {
    scope: Option<String>,
    cpus: Option<u32>,
    memory_mb: Option<u64>,
    disk_mb: Option<u64>,
    #[serde(default)]
    allow_net: bool,
    #[serde(default)]
    ports: Vec<String>,
    from: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
struct ScopeReq {
    scope: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ExecReq {
    scope: Option<String>,
    argv: Vec<String>,
}

#[derive(Debug, Deserialize, Default)]
struct SnapshotReq {
    scope: Option<String>,
    name: Option<String>,
}

struct ManagedVm {
    vm_id: String,
    owner: String,
    org: String,
    scope: VmScope,
    cpus: u32,
    memory_mb: u64,
    disk_mb: u64,
    allow_net: bool,
    ports: Vec<String>,
    state: String,
    created_at_ms: u64,
    last_used_ms: u64,
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_rpc_id: u64,
}

impl ManagedVm {
    fn is_alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    async fn rpc(&mut self, method: &str, params: Value, timeout: Duration) -> Result<Value, String> {
        let id = self.next_rpc_id;
        self.next_rpc_id += 1;
        let line = serde_json::to_string(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        }))
        .map_err(|e| format!("serialize rpc: {e}"))?;

        self.stdin
            .write_all(line.as_bytes())
            .await
            .map_err(|e| format!("write vm stdin: {e}"))?;
        self.stdin
            .write_all(b"\n")
            .await
            .map_err(|e| format!("write vm newline: {e}"))?;
        self.stdin
            .flush()
            .await
            .map_err(|e| format!("flush vm stdin: {e}"))?;

        let read_fut = async {
            let mut buf = String::new();
            loop {
                buf.clear();
                let n = self
                    .stdout
                    .read_line(&mut buf)
                    .await
                    .map_err(|e| format!("read vm stdout: {e}"))?;
                if n == 0 {
                    return Err("vm closed stdio unexpectedly".into());
                }
                let Ok(v) = serde_json::from_str::<Value>(buf.trim()) else {
                    continue;
                };
                if v.get("id").and_then(|x| x.as_u64()) == Some(id) {
                    if let Some(err) = v.get("error") {
                        let msg = err
                            .get("message")
                            .and_then(|m| m.as_str())
                            .unwrap_or("vm rpc error");
                        return Err(msg.to_string());
                    }
                    return Ok(v.get("result").cloned().unwrap_or(Value::Null));
                }
            }
        };

        let res = tokio::time::timeout(timeout, read_fut)
            .await
            .map_err(|_| format!("vm rpc '{method}' timed out"))??;
        self.last_used_ms = now_ms();
        Ok(res)
    }

    fn summary(&self) -> Value {
        json!({
            "vm_id": self.vm_id,
            "owner": self.owner,
            "org": self.org,
            "scope": self.scope.as_str(),
            "state": self.state,
            "cpus": self.cpus,
            "memory_mb": self.memory_mb,
            "disk_mb": self.disk_mb,
            "allow_net": self.allow_net,
            "ports": self.ports,
            "created_at_ms": self.created_at_ms,
            "last_used_ms": self.last_used_ms,
            "pid": self.child.id(),
        })
    }

    async fn shutdown(mut self) {
        drop(self.stdin);
        let _ = tokio::time::timeout(Duration::from_secs(5), self.child.wait()).await;
        let _ = self.child.kill().await;
    }
}

pub struct VmManager {
    ledger: Arc<Ledger>,
    vms: Mutex<HashMap<String, Arc<Mutex<ManagedVm>>>>,
}

impl VmManager {
    pub fn new(ledger: Arc<Ledger>) -> Arc<Self> {
        Arc::new(Self {
            ledger,
            vms: Mutex::new(HashMap::new()),
        })
    }

    async fn ensure_vm(
        &self,
        who: &str,
        req: EnsureReq,
    ) -> Result<(Arc<Mutex<ManagedVm>>, Value), Response> {
        let scope = VmScope::parse(req.scope.as_deref())
            .map_err(|e| Response::error(400, e))?;
        let (vm_id, org, _user) =
            derive_vm_id(who, scope).map_err(|e| Response::error(401, e))?;

        let existing = { self.vms.lock().await.get(&vm_id).cloned() };
        if let Some(handle) = existing {
            let mut guard = handle.lock().await;
            if guard.is_alive() {
                let mut resumed = false;
                if guard.state == "paused" {
                    let t0 = Instant::now();
                    guard
                        .rpc("resume", json!({}), Duration::from_secs(5))
                        .await
                        .map_err(|e| Response::error(500, &format!("resume failed: {e}")))?;
                    guard.state = "running".into();
                    resumed = true;
                    let resume_ms = (t0.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
                    let mut meta = guard.summary();
                    meta["reused"] = json!(true);
                    meta["resumed"] = json!(resumed);
                    meta["resume_ms"] = json!(resume_ms);
                    drop(guard);
                    return Ok((handle, meta));
                }
                let mut meta = guard.summary();
                meta["reused"] = json!(true);
                meta["resumed"] = json!(resumed);
                drop(guard);
                return Ok((handle, meta));
            }
            drop(guard);
            self.vms.lock().await.remove(&vm_id);
        }

        let Some(vm_bin) = crate::research::discover_hanzo_vm() else {
            return Err(Response::error(
                503,
                "hanzo-vm binary not found on PATH or ~/.local/bin",
            ));
        };
        if let Err(e) = proc::owned_by_us_alone(&vm_bin) {
            return Err(Response::error(403, &e.to_string()));
        }

        let cpus = req.cpus.unwrap_or(DEFAULT_CPUS).clamp(1, MAX_CPUS);
        let memory_mb = req
            .memory_mb
            .unwrap_or(DEFAULT_MEMORY_MB)
            .clamp(256, MAX_MEMORY_MB);
        let disk_mb = req
            .disk_mb
            .unwrap_or(DEFAULT_DISK_MB)
            .clamp(1024, MAX_DISK_MB);

        let mut ports = Vec::with_capacity(req.ports.len());
        for p in &req.ports {
            ports.push(validate_port_spec(p).map_err(|e| Response::error(400, &e))?);
        }

        let t0 = Instant::now();
        let mut cmd = proc::bg_tokio_cmd(&vm_bin);
        cmd.args([
            "run",
            "--stdio",
            "--persist",
            &vm_id,
            "--cpus",
            &cpus.to_string(),
            "--memory",
            &memory_mb.to_string(),
            "--disk-size",
            &disk_mb.to_string(),
        ]);
        if let Some(ref from) = req.from {
            let trimmed = from.trim();
            if !trimmed.is_empty() {
                cmd.args(["--from", trimmed]);
            }
        }
        if req.allow_net {
            cmd.arg("--allow-net");
        }
        for p in &ports {
            cmd.args(["-p", p]);
        }
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);

        let mut child = cmd
            .spawn()
            .map_err(|e| Response::error(500, &format!("spawn hanzo-vm: {e}")))?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| Response::error(500, "hanzo-vm stdin unavailable"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| Response::error(500, "hanzo-vm stdout unavailable"))?;
        let mut reader = BufReader::new(stdout);

        // Wait for guest `ready` notification over stdio JSON-RPC.
        let ready_fut = async {
            let mut line = String::new();
            loop {
                line.clear();
                let n = reader
                    .read_line(&mut line)
                    .await
                    .map_err(|e| format!("read ready: {e}"))?;
                if n == 0 {
                    return Err("hanzo-vm exited before ready".into());
                }
                if let Ok(v) = serde_json::from_str::<Value>(line.trim()) {
                    if v.get("method").and_then(|m| m.as_str()) == Some("ready") {
                        return Ok(());
                    }
                }
            }
        };
        if let Err(e) = tokio::time::timeout(Duration::from_secs(30), ready_fut)
            .await
            .map_err(|_| "hanzo-vm timed out waiting for guest ready".to_string())
            .and_then(|r| r)
        {
            let _ = child.kill().await;
            return Err(Response::error(500, &e));
        }

        let boot_ms = (t0.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
        let now = now_ms();
        let vm = ManagedVm {
            vm_id: vm_id.clone(),
            owner: who.to_string(),
            org,
            scope,
            cpus,
            memory_mb,
            disk_mb,
            allow_net: req.allow_net,
            ports,
            state: "running".into(),
            created_at_ms: now,
            last_used_ms: now,
            child,
            stdin,
            stdout: reader,
            next_rpc_id: 1,
        };
        let mut meta = vm.summary();
        meta["reused"] = json!(false);
        meta["resumed"] = json!(false);
        meta["boot_ms"] = json!(boot_ms);

        let handle = Arc::new(Mutex::new(vm));
        self.vms.lock().await.insert(vm_id.clone(), handle.clone());
        self.ledger.record(who, "vm.ensure", &vm_id);
        Ok((handle, meta))
    }

    async fn list_for_caller(&self, who: &str) -> Value {
        let caller_org = who
            .split_once('/')
            .map(|(o, _)| o.to_string())
            .unwrap_or_default();
        let handles: Vec<Arc<Mutex<ManagedVm>>> =
            self.vms.lock().await.values().cloned().collect();
        let mut items = Vec::new();
        for h in handles {
            let mut g = h.lock().await;
            if !g.is_alive() {
                g.state = "stopped".into();
            }
            let visible = !who.is_empty()
                && (g.owner == who || (g.scope == VmScope::Org && g.org == caller_org));
            if visible {
                items.push(g.summary());
            }
        }
        let vm_bin = crate::research::discover_hanzo_vm();
        let kvm_available = std::path::Path::new("/dev/kvm").exists();
        json!({
            "ok": true,
            "hanzo_vm_installed": vm_bin.is_some(),
            "kvm_available": kvm_available,
            "principal": who,
            "vms": items,
        })
    }
}

impl Subsystem for VmManager {
    fn name(&self) -> &'static str {
        "vm"
    }

    fn prefix(&self) -> &'static str {
        "/v1/vm"
    }

    fn resident(&self) -> bool {
        true
    }

    fn start(&self) -> Fut<'_, io::Result<()>> {
        Box::pin(async { Ok(()) })
    }

    fn stop(&self) -> Fut<'_, ()> {
        Box::pin(async {
            let drained: Vec<Arc<Mutex<ManagedVm>>> = {
                let mut map = self.vms.lock().await;
                map.drain().map(|(_, v)| v).collect()
            };
            for handle in drained {
                if let Ok(m) = Arc::try_unwrap(handle) {
                    m.into_inner().shutdown().await;
                }
            }
        })
    }

    fn frame<'a>(&'a self, who: &'a str, req: Request) -> Fut<'a, io::Result<Reply>> {
        Box::pin(async move {
            let path = req.path().to_string();
            let method = req.method.to_ascii_uppercase();

            if method == "GET" && (path == "/v1/vm" || path == "/v1/vm/health") {
                return Ok(Reply::Whole(Response::json(
                    200,
                    &self.list_for_caller(who).await,
                )));
            }

            if who.trim().is_empty() {
                return Ok(Reply::Whole(Response::error(
                    401,
                    "Hanzo IAM identity is required for VM operations",
                )));
            }

            match (method.as_str(), path.as_str()) {
                ("POST", "/v1/vm/ensure") => {
                    let body: EnsureReq = if req.body.is_empty() {
                        EnsureReq::default()
                    } else {
                        match serde_json::from_slice(&req.body) {
                            Ok(v) => v,
                            Err(e) => {
                                return Ok(Reply::Whole(Response::error(
                                    400,
                                    &format!("invalid JSON: {e}"),
                                )))
                            }
                        }
                    };
                    match self.ensure_vm(who, body).await {
                        Ok((_, meta)) => Ok(Reply::Whole(Response::json(
                            200,
                            &json!({ "ok": true, "vm": meta }),
                        ))),
                        Err(r) => Ok(Reply::Whole(r)),
                    }
                }

                ("POST", "/v1/vm/exec") => {
                    let body: ExecReq = match serde_json::from_slice(&req.body) {
                        Ok(v) => v,
                        Err(e) => {
                            return Ok(Reply::Whole(Response::error(
                                400,
                                &format!("invalid JSON (expected argv): {e}"),
                            )))
                        }
                    };
                    if body.argv.is_empty() {
                        return Ok(Reply::Whole(Response::error(400, "argv must not be empty")));
                    }
                    let (handle, meta) = match self
                        .ensure_vm(
                            who,
                            EnsureReq {
                                scope: body.scope,
                                ..Default::default()
                            },
                        )
                        .await
                    {
                        Ok(v) => v,
                        Err(r) => return Ok(Reply::Whole(r)),
                    };
                    let t0 = Instant::now();
                    let mut g = handle.lock().await;
                    match g
                        .rpc("exec", json!({ "argv": body.argv }), Duration::from_secs(300))
                        .await
                    {
                        Ok(res) => {
                            let exec_ms =
                                (t0.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
                            Ok(Reply::Whole(Response::json(
                                200,
                                &json!({
                                    "ok": true,
                                    "vm_id": g.vm_id,
                                    "reused": meta["reused"],
                                    "resumed": meta["resumed"],
                                    "exec_ms": exec_ms,
                                    "result": res,
                                }),
                            )))
                        }
                        Err(e) => Ok(Reply::Whole(Response::error(500, &e))),
                    }
                }

                ("POST", "/v1/vm/pause") => {
                    let body: ScopeReq = if req.body.is_empty() {
                        ScopeReq::default()
                    } else {
                        serde_json::from_slice(&req.body).unwrap_or_default()
                    };
                    let scope = match VmScope::parse(body.scope.as_deref()) {
                        Ok(s) => s,
                        Err(e) => return Ok(Reply::Whole(Response::error(400, e))),
                    };
                    let (vm_id, _, _) = match derive_vm_id(who, scope) {
                        Ok(v) => v,
                        Err(e) => return Ok(Reply::Whole(Response::error(401, e))),
                    };
                    let Some(handle) = self.vms.lock().await.get(&vm_id).cloned() else {
                        return Ok(Reply::Whole(Response::error(404, "vm is not running")));
                    };
                    let t0 = Instant::now();
                    let mut g = handle.lock().await;
                    match g.rpc("pause", json!({}), Duration::from_secs(5)).await {
                        Ok(_) => {
                            g.state = "paused".into();
                            let ms =
                                (t0.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
                            self.ledger.record(who, "vm.pause", &vm_id);
                            Ok(Reply::Whole(Response::json(
                                200,
                                &json!({ "ok": true, "vm_id": vm_id, "state": "paused", "pause_ms": ms }),
                            )))
                        }
                        Err(e) => Ok(Reply::Whole(Response::error(500, &e))),
                    }
                }

                ("POST", "/v1/vm/resume") => {
                    let body: ScopeReq = if req.body.is_empty() {
                        ScopeReq::default()
                    } else {
                        serde_json::from_slice(&req.body).unwrap_or_default()
                    };
                    let scope = match VmScope::parse(body.scope.as_deref()) {
                        Ok(s) => s,
                        Err(e) => return Ok(Reply::Whole(Response::error(400, e))),
                    };
                    let (vm_id, _, _) = match derive_vm_id(who, scope) {
                        Ok(v) => v,
                        Err(e) => return Ok(Reply::Whole(Response::error(401, e))),
                    };
                    let Some(handle) = self.vms.lock().await.get(&vm_id).cloned() else {
                        return Ok(Reply::Whole(Response::error(404, "vm is not running")));
                    };
                    let t0 = Instant::now();
                    let mut g = handle.lock().await;
                    match g.rpc("resume", json!({}), Duration::from_secs(5)).await {
                        Ok(_) => {
                            g.state = "running".into();
                            let ms =
                                (t0.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
                            self.ledger.record(who, "vm.resume", &vm_id);
                            Ok(Reply::Whole(Response::json(
                                200,
                                &json!({ "ok": true, "vm_id": vm_id, "state": "running", "resume_ms": ms }),
                            )))
                        }
                        Err(e) => Ok(Reply::Whole(Response::error(500, &e))),
                    }
                }

                ("POST", "/v1/vm/snapshot") => {
                    let body: SnapshotReq = if req.body.is_empty() {
                        SnapshotReq::default()
                    } else {
                        serde_json::from_slice(&req.body).unwrap_or_default()
                    };
                    let scope = match VmScope::parse(body.scope.as_deref()) {
                        Ok(s) => s,
                        Err(e) => return Ok(Reply::Whole(Response::error(400, e))),
                    };
                    let (vm_id, _, _) = match derive_vm_id(who, scope) {
                        Ok(v) => v,
                        Err(e) => return Ok(Reply::Whole(Response::error(401, e))),
                    };
                    let Some(handle) = self.vms.lock().await.get(&vm_id).cloned() else {
                        return Ok(Reply::Whole(Response::error(404, "vm is not running")));
                    };
                    let snap_name = body
                        .name
                        .as_deref()
                        .map(sanitize_segment)
                        .filter(|s| !s.is_empty())
                        .map(|n| format!("{vm_id}-{n}"))
                        .unwrap_or_else(|| format!("{vm_id}-{}", now_ms()));
                    let snap_dir = vm_home_dir().join("snapshots").join(&snap_name);
                    let t0 = Instant::now();
                    let mut g = handle.lock().await;
                    // Try live memory+device snapshot on x86_64; fall back to disk checkpoint on arm64.
                    let (kind, rpc_res) = match g
                        .rpc(
                            "snapshot",
                            json!({ "dir": snap_dir.display().to_string() }),
                            Duration::from_secs(30),
                        )
                        .await
                    {
                        Ok(_) => {
                            let _ = g.rpc("resume", json!({}), Duration::from_secs(5)).await;
                            g.state = "running".into();
                            ("memory+device", Ok(()))
                        }
                        Err(_) => match g
                            .rpc(
                                "checkpoint",
                                json!({ "name": snap_name }),
                                Duration::from_secs(60),
                            )
                            .await
                        {
                            Ok(_) => ("disk-checkpoint", Ok(())),
                            Err(e) => ("disk-checkpoint", Err(e)),
                        },
                    };
                    match rpc_res {
                        Ok(()) => {
                            let ms =
                                (t0.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
                            self.ledger.record(who, "vm.snapshot", &snap_name);
                            Ok(Reply::Whole(Response::json(
                                200,
                                &json!({
                                    "ok": true,
                                    "vm_id": vm_id,
                                    "snapshot": snap_name,
                                    "kind": kind,
                                    "snapshot_ms": ms,
                                }),
                            )))
                        }
                        Err(e) => Ok(Reply::Whole(Response::error(500, &e))),
                    }
                }

                ("POST", "/v1/vm/stop") => {
                    let body: ScopeReq = if req.body.is_empty() {
                        ScopeReq::default()
                    } else {
                        serde_json::from_slice(&req.body).unwrap_or_default()
                    };
                    let scope = match VmScope::parse(body.scope.as_deref()) {
                        Ok(s) => s,
                        Err(e) => return Ok(Reply::Whole(Response::error(400, e))),
                    };
                    let (vm_id, _, _) = match derive_vm_id(who, scope) {
                        Ok(v) => v,
                        Err(e) => return Ok(Reply::Whole(Response::error(401, e))),
                    };
                    let removed = self.vms.lock().await.remove(&vm_id);
                    if let Some(handle) = removed {
                        if let Ok(m) = Arc::try_unwrap(handle) {
                            m.into_inner().shutdown().await;
                        } else {
                            // Another request still holds the mutex; kill cleanly once unlocked.
                            // (Arc will drop when that request finishes.)
                        }
                        self.ledger.record(who, "vm.stop", &vm_id);
                    }
                    Ok(Reply::Whole(Response::json(
                        200,
                        &json!({ "ok": true, "vm_id": vm_id, "state": "stopped", "disk_preserved": true }),
                    )))
                }

                ("DELETE", "/v1/vm") => {
                    let body: ScopeReq = if req.body.is_empty() {
                        ScopeReq::default()
                    } else {
                        serde_json::from_slice(&req.body).unwrap_or_default()
                    };
                    let scope = match VmScope::parse(body.scope.as_deref()) {
                        Ok(s) => s,
                        Err(e) => return Ok(Reply::Whole(Response::error(400, e))),
                    };
                    let (vm_id, _, _) = match derive_vm_id(who, scope) {
                        Ok(v) => v,
                        Err(e) => return Ok(Reply::Whole(Response::error(401, e))),
                    };
                    if let Some(handle) = self.vms.lock().await.remove(&vm_id) {
                        if let Ok(m) = Arc::try_unwrap(handle) {
                            m.into_inner().shutdown().await;
                        }
                    }
                    let disk_path = vm_home_dir().join("disks").join(format!("{vm_id}.ext4"));
                    let _ = std::fs::remove_file(&disk_path);
                    self.ledger.record(who, "vm.delete", &vm_id);
                    Ok(Reply::Whole(Response::json(
                        200,
                        &json!({ "ok": true, "vm_id": vm_id, "deleted": true }),
                    )))
                }

                _ => Ok(Reply::Whole(Response::error(
                    404,
                    "no such /v1/vm route (use GET /v1/vm, POST /v1/vm/{ensure,exec,pause,resume,snapshot,stop}, DELETE /v1/vm)",
                ))),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vm_id_derives_strictly_from_verified_iam_principal() {
        let (uid, org, user) = derive_vm_id("acme/alice", VmScope::User).unwrap();
        assert!(uid.starts_with("u-") && uid.len() == 34);
        assert_eq!((org.as_str(), user.as_str()), ("acme", "alice"));
        assert_eq!(uid, derive_vm_id("acme/alice", VmScope::User).unwrap().0);

        let (oid, org2, _) = derive_vm_id("acme/alice", VmScope::Org).unwrap();
        assert!(oid.starts_with("o-"));
        assert_eq!(org2, "acme");
        assert_eq!(oid, derive_vm_id("acme/bob", VmScope::Org).unwrap().0);

        assert!(derive_vm_id("", VmScope::User).is_err());
        assert!(derive_vm_id("no-slash", VmScope::User).is_err());
        assert!(derive_vm_id("/alice", VmScope::User).is_err());
        assert!(derive_vm_id("acme/", VmScope::User).is_err());
        assert!(derive_vm_id("acme/al\nice", VmScope::User).is_err());
    }

    #[test]
    fn distinct_principals_never_share_a_vm() {
        let id = |w: &str, s| derive_vm_id(w, s).unwrap().0;
        // The hyphen is not a separator.
        assert_ne!(id("acme-x/bob", VmScope::User), id("acme/x-bob", VmScope::User));
        // Case, `-`, `_` and `.` are different names.
        let spellings = ["acme-x", "acme_x", "acme.x", "Acme-X", "ACME-X", "acme--x"];
        for (i, a) in spellings.iter().enumerate() {
            for b in &spellings[i + 1..] {
                assert_ne!(id(&format!("{a}/u"), VmScope::User), id(&format!("{b}/u"), VmScope::User));
                assert_ne!(id(&format!("{a}/u"), VmScope::Org), id(&format!("{b}/u"), VmScope::Org));
            }
        }
        // Names longer than any display limit stay distinct.
        let long = "x".repeat(40);
        assert_ne!(id(&format!("{long}a/u"), VmScope::Org), id(&format!("{long}b/u"), VmScope::Org));
        // A user VM is never an org VM.
        assert_ne!(id("acme/alice", VmScope::User), id("acme/alice", VmScope::Org));
    }

    #[test]
    fn pooled_orgs_have_no_org_vm() {
        assert!(derive_vm_id("hanzo/alice", VmScope::Org).is_err());
        assert!(derive_vm_id("admin/alice", VmScope::Org).is_err());
        assert!(derive_vm_id("hanzo/alice", VmScope::User).is_ok());
    }

    #[test]
    fn port_validation_blocks_privileged_and_malformed_ports() {
        assert_eq!(validate_port_spec("18080:8080").unwrap(), "18080:8080");
        assert!(validate_port_spec("80:80").is_err());
        assert!(validate_port_spec("8080:0").is_err());
        assert!(validate_port_spec("notaport").is_err());
    }
}

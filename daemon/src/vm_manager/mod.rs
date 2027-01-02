// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! `/v1/vm`: the machine owner's persistent microVMs.
//!
//! The VMM (`hanzo-vm`) is a host process (HIP-1146 §R6.1) and a guest belongs to
//! exactly one owner (§R1): `/v1/vm` serves the person signed in on this machine
//! and nobody else. A caller is served only when its verified token is an access
//! token for a person, minted for the owner's own sign-in client, whose `sub` is
//! the owner's `sub`. Any other principal, including another member of the same
//! org, is refused: serving a second tenant here would be a second sandbox path
//! that skips §R2 admission, which is what the `/v1/sandbox` lease is for.
//!
//! The owner has at most one user VM and one org VM, each keyed on a hash of an
//! IAM identifier that cannot alias: the person's `sub`, and the person's home
//! org (the first `orgs` entry; the `owner` claim names the org of the app the
//! token was minted through, not the person's). Each VM runs with its own
//! `HANZO_VM_HOME` at `<home>/tenants/<vm_id>`, so its disk, checkpoints and
//! snapshots live nowhere else and no name can reach another VM's files.

mod gpu;
mod host;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_running;

#[allow(unused_imports)]
pub use gpu::{
    detect_vm_gpu_profile, detect_vm_gpu_profile_with, resolve_vm_gpu_mode, ResolvedVmGpu,
    VmGpuProbe, VmGpuProfile,
};
#[allow(unused_imports)]
pub use host::{vm_id, Host, Space, VmScope};

use crate::ledger::Ledger;
use crate::memory_admission::JobReservation;
use crate::proc;
use crate::table::{Fut, Reply, Standing, Subsystem};
#[cfg(unix)]
use crate::vm_zap::VmZapClient;
use crate::zap::{Request, Response};
use host::{
    fits, group_gone, held, ms_since, now_ms, parse, port_is_free, private_dir, record_vmm, refuse,
    sanitize_segment, scope_of, snapshots_held, unfilled, vmm_group_alive, Caller, DiskLock,
    EnsureReq, ExecReq, Plan, PortLease, Ports, ScopeReq, SnapshotReq, BUSY, MAX_SNAPSHOTS,
};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout};
use tokio::sync::Mutex;

const DEFAULT_GPU_BRIDGE_ADDR: &str = "127.0.0.1:3690";

struct ManagedVm {
    vm_id: String,
    scope: VmScope,
    cpus: u32,
    memory_mb: u64,
    disk_mb: u64,
    allow_net: bool,
    gpu_mode: String,
    gpu_bridge: String,
    ports: PortLease,
    state: String,
    created_at_ms: u64,
    last_used_ms: u64,
    zap_sock: PathBuf,
    #[cfg(unix)]
    zap_client: VmZapClient,
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_rpc_id: u64,
    _disk: DiskLock,
    _memory: JobReservation,
}

impl ManagedVm {
    fn is_alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    async fn exec_argv(&mut self, argv: &[String], timeout: Duration) -> Result<Value, String> {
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
            return Ok(out);
        }
        self.rpc("exec", json!({ "argv": argv }), timeout).await
    }

    async fn pause_vm(&mut self, timeout: Duration) -> Result<(), String> {
        #[cfg(unix)]
        if self.zap_client.is_available() {
            self.zap_client.pause(timeout).await?;
            self.last_used_ms = now_ms();
            return Ok(());
        }
        self.rpc("pause", json!({}), timeout).await.map(|_| ())
    }

    async fn resume_vm(&mut self, timeout: Duration) -> Result<(), String> {
        #[cfg(unix)]
        if self.zap_client.is_available() {
            self.zap_client.resume(timeout).await?;
            self.last_used_ms = now_ms();
            return Ok(());
        }
        self.rpc("resume", json!({}), timeout).await.map(|_| ())
    }

    async fn snapshot_vm(&mut self, dir: &str, timeout: Duration) -> Result<(), String> {
        #[cfg(unix)]
        if self.zap_client.is_available() {
            self.zap_client.snapshot(dir, timeout).await?;
            self.last_used_ms = now_ms();
            return Ok(());
        }
        self.rpc("snapshot", json!({ "dir": dir }), timeout)
            .await
            .map(|_| ())
    }

    async fn checkpoint_vm(&mut self, name: &str, timeout: Duration) -> Result<(), String> {
        #[cfg(unix)]
        if self.zap_client.is_available() {
            self.zap_client.checkpoint(name, timeout).await?;
            self.last_used_ms = now_ms();
            return Ok(());
        }
        self.rpc("checkpoint", json!({ "name": name }), timeout)
            .await
            .map(|_| ())
    }

    async fn rpc(
        &mut self,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value, String> {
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
        let ports: Vec<Value> = self
            .ports
            .pairs
            .iter()
            .map(|(host, guest)| json!({ "addr": "127.0.0.1", "host": host, "guest": guest }))
            .collect();
        json!({
            "vm_id": self.vm_id,
            "scope": self.scope.as_str(),
            "state": self.state,
            "cpus": self.cpus,
            "memory_mb": self.memory_mb,
            "disk_mb": self.disk_mb,
            "allow_net": self.allow_net,
            "gpu": self.gpu_mode,
            "gpu_bridge": self.gpu_bridge,
            "ports": ports,
            "created_at_ms": self.created_at_ms,
            "last_used_ms": self.last_used_ms,
            "pid": self.child.id(),
        })
    }

    /// Close the VMM's stdio and wait for it to exit, killing its whole process
    /// group after five seconds, then wait for the group to empty. Its disk lock,
    /// host ports and memory are released after it is gone.
    async fn shutdown(mut self) {
        let pid = self.child.id();
        #[cfg(unix)]
        if self.zap_client.is_available() {
            let _ = self.zap_client.shutdown(Duration::from_secs(2)).await;
        }
        drop(self.stdin);
        if tokio::time::timeout(Duration::from_secs(5), self.child.wait())
            .await
            .is_err()
        {
            // The leader is not yet reaped, so its pid cannot belong to anyone else.
            #[cfg(unix)]
            if let Some(pid) = pid {
                unsafe { libc::kill(-(pid as i32), libc::SIGKILL) };
            }
            let _ = self.child.kill().await;
        }
        if let Some(pid) = pid {
            group_gone(pid, Duration::from_secs(3)).await;
        }
        let _ = std::fs::remove_file(&self.zap_sock);
    }
}

/// The one place a VM id's VMM lives. Its lock is held across boot, every command
/// and stop, so two requests for one VM never run a VMM each.
struct Slot {
    sub: String,
    vm: Mutex<Option<ManagedVm>>,
    /// The last summary, for a listing while a command holds the lock.
    last: StdMutex<Value>,
}

/// The running VM in `g`, dropping one whose VMM has exited.
fn live(g: &mut Option<ManagedVm>) -> Option<&mut ManagedVm> {
    if g.as_mut().is_some_and(|v| !v.is_alive()) {
        *g = None;
    }
    g.as_mut()
}

pub struct VmManager {
    ledger: Arc<Ledger>,
    host: Host,
    ports: Arc<Ports>,
    slots: StdMutex<HashMap<String, Arc<Slot>>>,
}

impl VmManager {
    pub fn new(ledger: Arc<Ledger>) -> Arc<Self> {
        Self::on(ledger, Host::local())
    }

    fn on(ledger: Arc<Ledger>, host: Host) -> Arc<Self> {
        Arc::new(Self {
            ledger,
            host,
            ports: Ports::new(),
            slots: StdMutex::new(HashMap::new()),
        })
    }

    fn slot(&self, vm_id: &str, sub: &str) -> Arc<Slot> {
        let mut slots = self.slots.lock().unwrap_or_else(|e| e.into_inner());
        slots
            .entry(vm_id.to_string())
            .or_insert_with(|| {
                Arc::new(Slot {
                    sub: sub.to_string(),
                    vm: Mutex::new(None),
                    last: StdMutex::new(Value::Null),
                })
            })
            .clone()
    }

    fn find(&self, vm_id: &str) -> Option<Arc<Slot>> {
        self.slots
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(vm_id)
            .cloned()
    }

    fn tenant_home(&self, vm_id: &str) -> PathBuf {
        self.host.home.join("tenants").join(vm_id)
    }

    /// Record usage: `who` is the caller's address, `owner` the person whose usage
    /// it is and `payer` the home org that pays for it.
    fn usage(&self, caller: &Caller, action: &str, vm_id: &str, scope: VmScope, extra: Value) {
        let mut detail =
            json!({ "owner": caller.sub, "payer": caller.home, "scope": scope.as_str() });
        if let (Some(d), Value::Object(e)) = (detail.as_object_mut(), extra) {
            d.extend(e);
        }
        self.ledger
            .record_with(&caller.label, action, vm_id, detail);
    }

    /// Refuse `need` more bytes of disk when they would leave the host's root
    /// filesystem, or the one under `tenant`, more than the fill limit.
    fn room(&self, tenant: &Path, need: u64) -> Result<(), Response> {
        let mut at = vec![tenant];
        if cfg!(unix) {
            at.push(Path::new("/"));
        }
        for path in at {
            let space =
                (self.host.space)(path).map_err(|e| refuse(503, &format!("host disk: {e}")))?;
            if !fits(space, need) {
                return Err(refuse(507, "the host disk would pass its fill limit"));
            }
        }
        Ok(())
    }

    /// The most the VM disks on this host may still grow by: this VM's image at
    /// `size` (its present size when `None`) plus every other VM's image.
    fn growth(&self, vm_id: &str, size: Option<u64>) -> u64 {
        let image = |id: &str| {
            self.tenant_home(id)
                .join("disks")
                .join(format!("{id}.ext4"))
        };
        let mine = image(vm_id);
        let present = std::fs::metadata(&mine).map(|m| m.len()).unwrap_or(0);
        let own = unfilled(&mine, size.unwrap_or(0).max(present));
        let others: u64 = std::fs::read_dir(self.host.home.join("tenants"))
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|id| id != vm_id)
            .map(|id| {
                let img = image(&id);
                let len = std::fs::metadata(&img).map(|m| m.len()).unwrap_or(0);
                unfilled(&img, len)
            })
            .sum();
        own.saturating_add(others)
    }

    /// Stop every VM that belongs to somebody other than `sub`: the machine has
    /// changed hands and a VM belongs to its owner alone.
    async fn reap_strangers(&self, sub: &str) {
        let strangers: Vec<Arc<Slot>> = self
            .slots
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|s| s.sub != sub)
            .cloned()
            .collect();
        for s in strangers {
            if let Ok(mut g) = tokio::time::timeout(Duration::from_secs(5), s.vm.lock()).await {
                if let Some(vm) = g.take() {
                    let id = vm.vm_id.clone();
                    let ran_ms = now_ms().saturating_sub(vm.created_at_ms);
                    vm.shutdown().await;
                    self.ledger.record_with(
                        &s.sub,
                        "vm.reap",
                        &id,
                        json!({ "owner": s.sub, "ran_ms": ran_ms }),
                    );
                }
            }
        }
    }

    /// Leave a running VM for `vm_id` in `g`, booting it when there is none.
    /// Every boot, whoever asks (ensure or exec), passes the same admission.
    async fn up(
        &self,
        g: &mut Option<ManagedVm>,
        caller: &Caller,
        scope: VmScope,
        vm_id: &str,
        req: &EnsureReq,
    ) -> Result<Value, Response> {
        let gpu_profile = (self.host.gpu_profile)();
        let plan = Plan::of(req, &gpu_profile).map_err(|e| refuse(400, &e))?;
        if let Some(vm) = live(g) {
            let mut meta;
            if vm.state == "paused" {
                let t0 = Instant::now();
                vm.resume_vm(Duration::from_secs(5))
                    .await
                    .map_err(|e| refuse(500, &format!("resume failed: {e}")))?;
                vm.state = "running".into();
                meta = vm.summary();
                meta["resumed"] = json!(true);
                meta["resume_ms"] = json!(ms_since(t0));
            } else {
                meta = vm.summary();
                meta["resumed"] = json!(false);
            }
            meta["reused"] = json!(true);
            return Ok(meta);
        }

        let kernel = self.host.home.join("Image");
        let rootfs = self.host.home.join("rootfs.ext4");
        if !kernel.is_file() || !rootfs.is_file() {
            return Err(refuse(
                503,
                "the hanzo-vm base image is not installed (run `hanzo-vm init`)",
            ));
        }
        let Some(vm_bin) = (self.host.vmm)() else {
            return Err(refuse(
                503,
                "hanzo-vm binary not found on PATH or ~/.local/bin",
            ));
        };
        if let Err(e) = proc::owned_by_us_alone(&vm_bin) {
            return Err(refuse(403, &e.to_string()));
        }
        self.reap_strangers(&caller.sub).await;

        let tenant = self.tenant_home(vm_id);
        private_dir(&self.host.home.join("tenants"))
            .and_then(|_| private_dir(&tenant))
            .map_err(|e| refuse(500, &format!("vm home: {e}")))?;
        let disk = DiskLock::acquire(&tenant.join("disk.lock")).map_err(|e| match e.kind() {
            io::ErrorKind::WouldBlock => refuse(409, "another process holds this VM's disk"),
            _ => refuse(503, &format!("vm disk lock: {e}")),
        })?;
        if vmm_group_alive(&tenant) {
            return Err(refuse(
                409,
                "a VMM from an earlier run still holds this VM's disk",
            ));
        }
        self.room(
            &tenant,
            self.growth(vm_id, Some(plan.disk_mb * 1024 * 1024)),
        )?;
        let ports = self
            .ports
            .lease(vm_id, &plan.guest_ports, port_is_free)
            .map_err(|e| refuse(409, &e))?;
        let memory = (self.host.reserve)(vm_id, plan.reserved_bytes())
            .map_err(|e| refuse(503, &format!("host memory: {e}")))?;

        let zap_sock = tenant.join("vm.zap.sock");
        let _ = std::fs::remove_file(&zap_sock);

        let t0 = Instant::now();
        let mut cmd = proc::bg_tokio_cmd(&vm_bin);
        proc::reset_child_scheduling_priority(&mut cmd);
        cmd.env("HANZO_VM_HOME", &tenant);
        cmd.env("HANZO_VM_ZAP_SOCKET", &zap_sock);
        // Pass GPU mode/bridge via child environment so older `hanzo-vm` binaries
        // never crash on an unrecognized `--gpu` flag.
        cmd.env("HANZO_VM_GPU", &plan.gpu_mode);
        cmd.env("HANZO_VM_GPU_BRIDGE", &plan.gpu_bridge);
        if plan.gpu_mode != "none" {
            let bridge_addr = std::env::var("HANZO_GPU_BRIDGE_ADDR")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| DEFAULT_GPU_BRIDGE_ADDR.to_string());
            cmd.env("HANZO_GPU_BRIDGE_ADDR", bridge_addr);
        } else {
            cmd.env_remove("HANZO_GPU_BRIDGE_ADDR");
        }
        cmd.args(["run", "--stdio"]);
        cmd.arg(format!("--persist={vm_id}"));
        cmd.arg(format!("--cpus={}", plan.cpus));
        cmd.arg(format!("--memory={}", plan.memory_mb));
        cmd.arg(format!("--disk-size={}", plan.disk_mb));
        cmd.arg(format!("--kernel={}", kernel.display()));
        cmd.arg(format!("--rootfs={}", rootfs.display()));
        if plan.allow_net {
            cmd.arg("--allow-net");
        }
        for (host, guest) in &ports.pairs {
            cmd.arg(format!("--port={host}:{guest}"));
        }
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);

        let mut child = cmd
            .spawn()
            .map_err(|e| refuse(500, &format!("spawn hanzo-vm: {e}")))?;
        let (Some(stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
            let _ = child.kill().await;
            return Err(refuse(500, "hanzo-vm stdio unavailable"));
        };
        if let Some(pid) = child.id() {
            if let Err(e) = record_vmm(&tenant, pid) {
                #[cfg(unix)]
                unsafe {
                    libc::kill(-(pid as i32), libc::SIGKILL);
                }
                let _ = child.kill().await;
                return Err(refuse(500, &format!("vm record: {e}")));
            }
        }
        let mut reader = BufReader::new(stdout);

        // Wait for guest readiness over Zero-Copy Native ZAP (`vm.zap.sock`) or legacy stdio.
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
            .map_err(|_| "hanzo-vm timed out waiting for guest ready".to_string())
            .and_then(|r| r)
        {
            Ok(c) => c,
            Err(e) => {
                let _ = child.kill().await;
                let _ = std::fs::remove_file(&zap_sock);
                return Err(refuse(500, &e));
            }
        };
        #[cfg(not(unix))]
        let _ = zap_ready;

        let now = now_ms();
        let vm = ManagedVm {
            vm_id: vm_id.to_string(),
            scope,
            cpus: plan.cpus,
            memory_mb: plan.memory_mb,
            disk_mb: plan.disk_mb,
            allow_net: plan.allow_net,
            gpu_mode: plan.gpu_mode.clone(),
            gpu_bridge: plan.gpu_bridge.clone(),
            ports,
            state: "running".into(),
            created_at_ms: now,
            last_used_ms: now,
            zap_sock,
            #[cfg(unix)]
            zap_client: zap_ready,
            child,
            stdin,
            stdout: reader,
            next_rpc_id: 1,
            _disk: disk,
            _memory: memory,
        };
        let mut meta = vm.summary();
        meta["reused"] = json!(false);
        meta["resumed"] = json!(false);
        meta["boot_ms"] = json!(ms_since(t0));
        *g = Some(vm);
        self.usage(
            caller,
            "vm.ensure",
            vm_id,
            scope,
            json!({
                "cpus": plan.cpus,
                "memory_mb": plan.memory_mb,
                "disk_mb": plan.disk_mb,
                "gpu": plan.gpu_mode,
                "gpu_bridge": plan.gpu_bridge,
            }),
        );
        Ok(meta)
    }

    async fn ensure(&self, caller: &Caller, req: &Request) -> Result<Value, Response> {
        let body: EnsureReq = parse(&req.body)?;
        let scope = scope_of(body.scope.as_deref())?;
        let id = caller.vm_id(scope)?;
        let slot = self.slot(&id, &caller.sub);
        let mut g = slot.vm.lock().await;
        let meta = self.up(&mut g, caller, scope, &id, &body).await?;
        *slot.last.lock().unwrap_or_else(|e| e.into_inner()) = meta.clone();
        Ok(json!({ "ok": true, "vm": meta }))
    }

    async fn exec(&self, caller: &Caller, req: &Request) -> Result<Value, Response> {
        let body: ExecReq = parse(&req.body)?;
        if body.argv.is_empty() {
            return Err(refuse(400, "argv must not be empty"));
        }
        let scope = scope_of(body.scope.as_deref())?;
        let id = caller.vm_id(scope)?;
        let slot = self.slot(&id, &caller.sub);
        let mut g = slot.vm.lock().await;
        let meta = self
            .up(&mut g, caller, scope, &id, &EnsureReq::default())
            .await?;
        let Some(vm) = g.as_mut() else {
            return Err(refuse(500, "vm is not running"));
        };
        let t0 = Instant::now();
        let res = vm
            .exec_argv(&body.argv, Duration::from_secs(300))
            .await
            .map_err(|e| refuse(500, &e))?;
        let exec_ms = ms_since(t0);
        self.usage(
            caller,
            "vm.exec",
            &id,
            scope,
            json!({ "exec_ms": exec_ms, "cmd": body.argv[0], "cpus": vm.cpus, "memory_mb": vm.memory_mb }),
        );
        Ok(json!({
            "ok": true,
            "vm_id": id,
            "reused": meta["reused"],
            "resumed": meta["resumed"],
            "exec_ms": exec_ms,
            "result": res,
        }))
    }

    async fn pause_or_resume(
        &self,
        caller: &Caller,
        req: &Request,
        pause: bool,
    ) -> Result<Value, Response> {
        let body: ScopeReq = parse(&req.body)?;
        let scope = scope_of(body.scope.as_deref())?;
        let id = caller.vm_id(scope)?;
        let Some(slot) = self.find(&id) else {
            return Err(refuse(404, "vm is not running"));
        };
        let mut g = slot.vm.lock().await;
        let Some(vm) = live(&mut g) else {
            return Err(refuse(404, "vm is not running"));
        };
        let (state, action) = if pause {
            ("paused", "vm.pause")
        } else {
            ("running", "vm.resume")
        };
        let t0 = Instant::now();
        let op_res = if pause {
            vm.pause_vm(Duration::from_secs(5)).await
        } else {
            vm.resume_vm(Duration::from_secs(5)).await
        };
        op_res.map_err(|e| refuse(500, &e))?;
        vm.state = state.into();
        let ms = ms_since(t0);
        self.usage(caller, action, &id, scope, json!({}));
        let key = if pause { "pause_ms" } else { "resume_ms" };
        Ok(json!({ "ok": true, "vm_id": id, "state": state, key: ms }))
    }

    async fn snapshot(&self, caller: &Caller, req: &Request) -> Result<Value, Response> {
        let body: SnapshotReq = parse(&req.body)?;
        let scope = scope_of(body.scope.as_deref())?;
        let id = caller.vm_id(scope)?;
        let Some(slot) = self.find(&id) else {
            return Err(refuse(404, "vm is not running"));
        };
        let mut g = slot.vm.lock().await;
        let Some(vm) = live(&mut g) else {
            return Err(refuse(404, "vm is not running"));
        };
        let tenant = self.tenant_home(&id);
        if snapshots_held(&tenant) >= MAX_SNAPSHOTS {
            return Err(refuse(
                409,
                &format!(
                    "a VM holds at most {MAX_SNAPSHOTS} snapshots and checkpoints; delete the VM to clear them"
                ),
            ));
        }
        let image = tenant.join("disks").join(format!("{id}.ext4"));
        let image_held = std::fs::metadata(&image).map(|m| held(&m)).unwrap_or(0);
        let snapshot = (vm.memory_mb * 1024 * 1024).max(image_held);
        self.room(&tenant, snapshot.saturating_add(self.growth(&id, None)))?;
        let name = body
            .name
            .as_deref()
            .map(sanitize_segment)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| now_ms().to_string());
        let snap_dir = tenant.join("snapshots").join(&name);
        private_dir(&tenant.join("snapshots"))
            .map_err(|e| refuse(500, &format!("snapshots dir: {e}")))?;
        let t0 = Instant::now();
        // Live memory+device snapshot where the backend has one; disk checkpoint otherwise.
        let snap_dir_str = snap_dir.display().to_string();
        let kind = match vm.snapshot_vm(&snap_dir_str, Duration::from_secs(30)).await {
            Ok(()) => {
                let _ = vm.resume_vm(Duration::from_secs(5)).await;
                vm.state = "running".into();
                "memory+device"
            }
            Err(_) => {
                vm.checkpoint_vm(&name, Duration::from_secs(60))
                    .await
                    .map_err(|e| refuse(500, &e))?;
                "disk-checkpoint"
            }
        };
        let ms = ms_since(t0);
        self.usage(
            caller,
            "vm.snapshot",
            &id,
            scope,
            json!({ "name": name, "kind": kind }),
        );
        Ok(json!({ "ok": true, "vm_id": id, "snapshot": name, "kind": kind, "snapshot_ms": ms }))
    }

    async fn stop(&self, caller: &Caller, req: &Request) -> Result<Value, Response> {
        let body: ScopeReq = parse(&req.body)?;
        let scope = scope_of(body.scope.as_deref())?;
        let id = caller.vm_id(scope)?;
        if let Some(slot) = self.find(&id) {
            let mut g = tokio::time::timeout(BUSY, slot.vm.lock())
                .await
                .map_err(|_| {
                    refuse(
                        409,
                        "a command is still running in the VM; stop it again when it ends",
                    )
                })?;
            if let Some(vm) = g.take() {
                let ran_ms = now_ms().saturating_sub(vm.created_at_ms);
                vm.shutdown().await;
                self.usage(caller, "vm.stop", &id, scope, json!({ "ran_ms": ran_ms }));
            }
        }
        Ok(json!({ "ok": true, "vm_id": id, "state": "stopped", "disk_preserved": true }))
    }

    /// Remove a VM and everything it holds: its disk, memory snapshots and
    /// checkpoints. The user VM is its person's to delete; the org VM, an admin's.
    async fn delete(&self, caller: &Caller, req: &Request) -> Result<Value, Response> {
        let body: ScopeReq = parse(&req.body)?;
        let scope = scope_of(body.scope.as_deref())?;
        let id = caller.vm_id(scope)?;
        if scope == VmScope::Org && !caller.org_admin {
            return Err(refuse(403, "only an org admin may delete the org VM"));
        }
        let slot = self.slot(&id, &caller.sub);
        let mut g = tokio::time::timeout(BUSY, slot.vm.lock())
            .await
            .map_err(|_| {
                refuse(
                    409,
                    "a command is still running in the VM; delete it again when it ends",
                )
            })?;
        if let Some(vm) = g.take() {
            vm.shutdown().await;
        }
        let tenant = self.tenant_home(&id);
        let existed = tenant.exists();
        if existed {
            let held =
                DiskLock::acquire(&tenant.join("disk.lock")).map_err(|e| match e.kind() {
                    io::ErrorKind::WouldBlock => {
                        refuse(409, "another process holds this VM's disk")
                    }
                    _ => refuse(500, &format!("vm disk lock: {e}")),
                })?;
            std::fs::remove_dir_all(&tenant)
                .map_err(|e| refuse(500, &format!("delete vm: {e}")))?;
            drop(held);
        }
        *slot.last.lock().unwrap_or_else(|e| e.into_inner()) = Value::Null;
        self.usage(
            caller,
            "vm.delete",
            &id,
            scope,
            json!({ "existed": existed }),
        );
        Ok(json!({ "ok": true, "vm_id": id, "deleted": existed }))
    }

    async fn list(&self, caller: &Caller) -> Value {
        let mut items = Vec::new();
        for scope in [VmScope::User, VmScope::Org] {
            let Ok(id) = caller.vm_id(scope) else {
                continue;
            };
            let Some(slot) = self.find(&id) else {
                continue;
            };
            let held = slot.vm.try_lock();
            match held {
                Ok(mut g) => {
                    if let Some(vm) = live(&mut g) {
                        items.push(vm.summary());
                    }
                }
                Err(_) => {
                    let mut last = slot.last.lock().unwrap_or_else(|e| e.into_inner()).clone();
                    if !last.is_null() {
                        last["state"] = json!("busy");
                        items.push(last);
                    }
                }
            };
        }
        let vm_gpu = (self.host.gpu_profile)();
        json!({
            "ok": true,
            "hanzo_vm_installed": (self.host.vmm)().is_some(),
            "vm_gpu": vm_gpu,
            "principal": caller.label,
            "vms": items,
        })
    }

    /// Who may call: the person signed in on this machine, nobody else.
    async fn admit(&self, who: &str, standing: &Standing<'_>) -> Result<Caller, Response> {
        if matches!(standing, Standing::Open) {
            return Err(refuse(401, "a bearer is required for VM operations"));
        }
        let owner = self.host.owner.clone();
        let owner = tokio::task::spawn_blocking(move || owner())
            .await
            .ok()
            .flatten();
        let Some(owner) = owner else {
            return Err(refuse(
                403,
                "nobody is signed in on this machine; /v1/vm serves the person who is",
            ));
        };
        match standing {
            Standing::Token(p) => Caller::of_token(p, &owner),
            Standing::Socket => Ok(Caller::of_socket(who, &owner)),
            Standing::Open => unreachable!("an open request is refused above"),
        }
    }

    async fn serve(&self, who: &str, standing: Standing<'_>, req: Request) -> Response {
        let path = req.path().to_string();
        let method = req.method.to_ascii_uppercase();

        if method == "GET" && path == "/v1/vm/health" {
            let vm_gpu = (self.host.gpu_profile)();
            return Response::json(
                200,
                &json!({
                    "ok": true,
                    "hanzo_vm_installed": (self.host.vmm)().is_some(),
                    "kvm_available": Path::new("/dev/kvm").exists(),
                    "vm_gpu": vm_gpu,
                }),
            );
        }

        let caller = match self.admit(who, &standing).await {
            Ok(c) => c,
            Err(r) => {
                self.ledger
                    .record_with(who, "vm.denied", &path, json!({ "status": r.status }));
                return r;
            }
        };

        let out = match (method.as_str(), path.as_str()) {
            ("GET", "/v1/vm") => Ok(self.list(&caller).await),
            ("POST", "/v1/vm") | ("POST", "/v1/vm/ensure") => self.ensure(&caller, &req).await,
            ("POST", "/v1/vm/exec") => self.exec(&caller, &req).await,
            ("POST", "/v1/vm/pause") => self.pause_or_resume(&caller, &req, true).await,
            ("POST", "/v1/vm/resume") => self.pause_or_resume(&caller, &req, false).await,
            ("POST", "/v1/vm/snapshot") => self.snapshot(&caller, &req).await,
            ("POST", "/v1/vm/stop") => self.stop(&caller, &req).await,
            ("DELETE", "/v1/vm") => self.delete(&caller, &req).await,
            _ => Err(refuse(
                404,
                "no such /v1/vm route (use GET /v1/vm, POST /v1/vm, POST /v1/vm/{ensure,exec,pause,resume,snapshot,stop}, DELETE /v1/vm)",
            )),
        };
        match out {
            Ok(v) => Response::json(200, &v),
            Err(r) => r,
        }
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
            let all: Vec<Arc<Slot>> = self
                .slots
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .values()
                .cloned()
                .collect();
            for slot in all {
                if let Ok(mut g) =
                    tokio::time::timeout(Duration::from_secs(5), slot.vm.lock()).await
                {
                    if let Some(vm) = g.take() {
                        vm.shutdown().await;
                    }
                }
            }
        })
    }

    /// A label alone does not say who stands behind a request; `/v1/vm` decides
    /// on the token's claims and answers only through `frame_for`.
    fn frame<'a>(&'a self, _who: &'a str, _req: Request) -> Fut<'a, io::Result<Reply>> {
        Box::pin(async {
            Ok(Reply::Whole(refuse(
                401,
                "a verified principal is required for VM operations",
            )))
        })
    }

    fn frame_for<'a>(
        &'a self,
        who: &'a str,
        standing: Standing<'a>,
        req: Request,
    ) -> Fut<'a, io::Result<Reply>> {
        Box::pin(async move { Ok(Reply::Whole(self.serve(who, standing, req).await)) })
    }
}

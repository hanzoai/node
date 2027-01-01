// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! `/v1/cluster` & `/v1/k3s`: Automated local/edge Kubernetes (`k3s`), unified
//! `hanzo-cloud`, and local `tasksd` orchestrator inside `hanzod`.

use crate::cloud::Upstream;
use crate::ha::Ha;
use crate::ledger::Ledger;
use crate::paths;
use crate::proc;
use crate::system_vm::SystemVm;
use crate::table::{Fut, Reply, Standing, Subsystem};
use crate::vm_node::{Env, VmNode};
use crate::zap::{Request, Response};
use serde::Deserialize;
use serde_json::{json, Value};
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;
use tokio::process::Child;
use tokio::sync::Mutex;

mod read;

#[derive(Debug, Deserialize, Default)]
pub struct ClusterUpReq {
    pub mode: Option<String>, // "auto" | "vm-k3s" | "vm-node" | "native-k3s" | "cloud-host" | "tasksd"
    pub cpus: Option<u32>,
    pub memory_mb: Option<u64>,
    pub cloud_image: Option<String>,
    pub join_server: Option<String>,
    pub join_token: Option<String>,
    pub upstream_port: Option<u16>,
    /// With `mode: "vm-node"`: replace a running node VM that runs another configuration.
    pub restart: Option<bool>,
}

#[derive(Debug, Deserialize, Default)]
pub struct ClusterDownReq {
    /// `"vm-node"` stops the node VM, which hanzod's own stop never does.
    pub mode: Option<String>,
}

pub struct ClusterCore {
    ledger: Arc<Ledger>,
    upstream: Upstream,
    system_vm: Arc<SystemVm>,
    ha: StdMutex<Option<Arc<Ha>>>,
    stop_vms_on_shutdown: AtomicBool,
    vm_transition: Mutex<()>,
    k3s_child: Mutex<Option<Child>>,
    tasksd_child: Mutex<Option<Child>>,
    state_label: StdMutex<String>,
    driver_label: StdMutex<String>,
    vm: Arc<VmNode>,
}

impl ClusterCore {
    pub fn new(ledger: Arc<Ledger>, upstream: Upstream) -> Arc<Self> {
        let system_vm = SystemVm::from_env(ledger.clone());
        let vm = VmNode::new(ledger.clone(), Env::machine(Self::existing_kubeconfig_path()));
        Self::with_vms(ledger, upstream, system_vm, vm)
    }

    pub fn with_system_vm(
        ledger: Arc<Ledger>,
        upstream: Upstream,
        system_vm: Arc<SystemVm>,
    ) -> Arc<Self> {
        let vm = VmNode::new(ledger.clone(), Env::machine(Self::existing_kubeconfig_path()));
        Self::with_vms(ledger, upstream, system_vm, vm)
    }

    pub fn with_vm(ledger: Arc<Ledger>, upstream: Upstream, vm: Arc<VmNode>) -> Arc<Self> {
        let system_vm = SystemVm::from_env(ledger.clone());
        Self::with_vms(ledger, upstream, system_vm, vm)
    }

    pub fn with_vms(
        ledger: Arc<Ledger>,
        upstream: Upstream,
        system_vm: Arc<SystemVm>,
        vm: Arc<VmNode>,
    ) -> Arc<Self> {
        Arc::new(Self {
            ledger,
            upstream,
            system_vm,
            ha: StdMutex::new(None),
            stop_vms_on_shutdown: AtomicBool::new(false),
            vm_transition: Mutex::new(()),
            k3s_child: Mutex::new(None),
            tasksd_child: Mutex::new(None),
            state_label: StdMutex::new("stopped".into()),
            driver_label: StdMutex::new("none".into()),
            vm,
        })
    }

    /// Attach the local HA subsystem so rolling VM upgrades verify live Quasar quorum
    /// and single-node lock admission before restarting a running `k3s-node` VM.
    pub fn attach_ha(&self, ha: Arc<Ha>) {
        *self.ha.lock().unwrap_or_else(|e| e.into_inner()) = Some(ha);
    }

    /// Expose the managed [`SystemVm`] supervisor so the HA rolling-upgrade coordinator
    /// can inspect VM readiness and coordinate single-node `hanzo-vm` upgrades.
    pub fn system_vm(&self) -> Arc<SystemVm> {
        Arc::clone(&self.system_vm)
    }

    /// Configure whether daemon shutdown (`SIGTERM`/`SIGINT`) terminates running
    /// `SystemVm` instances (`true` only for explicit `hanzod --stop-vms` / full node
    /// shutdown; default `false` keeps `k3s-node` alive across `hanzod` live-reloads).
    #[allow(dead_code)]
    pub fn set_stop_vms_on_shutdown(&self, stop: bool) {
        self.stop_vms_on_shutdown.store(stop, Ordering::Release);
    }

    async fn vm_upgrade_gate_state(&self) -> (bool, Option<String>, String) {
        let ha = self.ha.lock().unwrap_or_else(|e| e.into_inner()).clone();
        match ha {
            Some(h) => h.vm_upgrade_gate_state().await,
            None => (true, None, String::new()),
        }
    }

    /// Start the daemon-owned `SystemVm` (`k3s-node`) automatically on boot only when
    /// explicitly enabled and explicit (or auto-discovered host) config exists.
    pub async fn autostart_if_enabled(&self) {
        if !self.system_vm.is_enabled() || !self.system_vm.has_explicit_config() {
            return;
        }
        // Serialize both boot paths and explicit requests without holding
        // the child/status lock across systemd and Kubernetes calls.
        let _transition = self.vm_transition.lock().await;
        if self.k3s_child.lock().await.is_some() || self.system_vm.is_active() {
            return;
        }
        if let Err((_, why)) = self.vm.permit_direct().await {
            self.ledger.record("hanzod", "cluster.up", &format!("direct VM held: {why}"));
            return;
        }
        match self.system_vm.start("hanzod").await {
            Ok(_) => {
                *self.state_label.lock().unwrap() = "booting".into();
                *self.driver_label.lock().unwrap() = "system-vm-k3s".into();
            }
            Err(e) => {
                eprintln!("hanzod system_vm autostart failed: {e}");
            }
        }
    }

    /// Reads the node VM's unit and adopts, starts or reports it, once, at hanzod's start.
    pub fn spawn_vm_node(self: &Arc<Self>) {
        let core = Arc::clone(self);
        tokio::spawn(async move { core.boot_vm_node().await });
    }

    async fn boot_vm_node(&self) {
        let _transition = self.vm_transition.lock().await;
        if self.k3s_child.lock().await.is_none() && !self.system_vm.is_active() {
            let direct_auto = self.system_vm.is_enabled() && self.system_vm.has_explicit_config();
            self.vm.boot(!direct_auto).await;
        }
    }

    pub(crate) fn kubeconfig_path() -> PathBuf {
        dirs::home_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(".hanzo")
            .join("kube.yml")
    }

    fn legacy_kubeconfig_path() -> PathBuf {
        dirs::home_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(".kube")
            .join("hanzo.yaml")
    }

    pub(crate) fn existing_kubeconfig_path() -> PathBuf {
        let canonical = Self::kubeconfig_path();
        if canonical.is_file() {
            return canonical;
        }
        let legacy = Self::legacy_kubeconfig_path();
        if legacy.is_file() {
            return legacy;
        }
        canonical
    }

    fn tasksd_socket_path() -> PathBuf {
        paths::data().join("tasks.zap.sock")
    }

    pub(crate) fn find_bin(name: &str) -> Option<PathBuf> {
        if let Some(p) = proc::find(name) {
            return Some(p);
        }
        let home = dirs::home_dir().unwrap_or_default();
        for cand in [
            home.join(".local").join("bin").join(name),
            home.join(".cargo").join("bin").join(name),
            PathBuf::from("/usr/local/bin").join(name),
            PathBuf::from("/usr/bin").join(name),
            PathBuf::from("/opt/homebrew/bin").join(name),
        ] {
            if cand.is_file() {
                return Some(cand);
            }
        }
        None
    }

    fn pid_alive(path: &Path) -> bool {
        let Ok(txt) = std::fs::read_to_string(path) else {
            return false;
        };
        let Ok(pid) = txt.trim().parse::<i32>() else {
            return false;
        };
        #[cfg(unix)]
        {
            pid > 0 && unsafe { libc::kill(pid, 0) == 0 }
        }
        #[cfg(not(unix))]
        {
            let _ = pid;
            false
        }
    }

    fn detect_external_up() -> (Option<&'static str>, Option<&'static str>, bool) {
        let home = dirs::home_dir().unwrap_or_default();
        let up_dir = home.join(".hanzo").join("up");
        let attestation = up_dir.join("measure.json").is_file();
        if Self::pid_alive(&up_dir.join("vm.pid")) || Self::pid_alive(&up_dir.join("supervisor.pid")) {
            let st = std::fs::read_to_string(up_dir.join("state")).unwrap_or_default();
            let state = if st.trim() == "ready" || Self::existing_kubeconfig_path().is_file() {
                "ready"
            } else {
                "booting"
            };
            return (Some(state), Some("hanzo-vm-k3s"), attestation);
        }
        if Self::existing_kubeconfig_path().is_file()
            && std::net::TcpStream::connect_timeout(
                &"127.0.0.1:6443".parse().unwrap(),
                Duration::from_millis(120),
            )
            .is_ok()
        {
            return (Some("external"), Some("native-k3s"), attestation);
        }
        (None, None, attestation)
    }

    pub fn is_ready(&self) -> bool {
        if self.system_vm.is_ready() {
            return true;
        }
        let cur = self.state_label.lock().unwrap().clone();
        if cur == "ready" || cur == "external" {
            return true;
        }
        matches!(Self::detect_external_up().0, Some("ready" | "external"))
    }

    pub async fn status(&self) -> Value {
        let mut k3s_running = false;
        if let Some(child) = self.k3s_child.lock().await.as_mut() {
            k3s_running = matches!(child.try_wait(), Ok(None));
        }
        let mut tasksd_running = false;
        if let Some(child) = self.tasksd_child.lock().await.as_mut() {
            tasksd_running = matches!(child.try_wait(), Ok(None));
        }
        if !tasksd_running && Self::tasksd_socket_path().exists() {
            tasksd_running = true;
        }

        let sys_vm = self.system_vm.status();
        let (ext_state, ext_driver, attestation) = Self::detect_external_up();
        let vm_node = self.vm.status().await;
        let (state, driver) = if self.system_vm.is_active() {
            let s = if sys_vm.ready {
                "ready".to_string()
            } else if sys_vm.state == "starting" {
                "booting".to_string()
            } else {
                sys_vm.state.to_string()
            };
            (s, "system-vm-k3s".to_string())
        } else if k3s_running {
            let s = self.state_label.lock().unwrap().clone();
            let d = self.driver_label.lock().unwrap().clone();
            (if s == "stopped" { "booting".into() } else { s }, d)
        } else if vm_node["unit"] == "active" {
            let s = if vm_node["node_ready"] == true { "ready" } else { "booting" };
            (s.to_string(), "vm-node".to_string())
        } else if let (Some(s), Some(d)) = (ext_state, ext_driver) {
            (s.to_string(), d.to_string())
        } else if self.upstream.lock().unwrap().is_some() {
            ("ready".into(), "cloud-host".into())
        } else {
            ("stopped".into(), "none".into())
        };

        let kubeconfig = Self::existing_kubeconfig_path();
        let cloud_up = self.upstream.lock().unwrap().map(|a| a.to_string());
        json!({
            "ok": true,
            "state": state,
            "driver": driver,
            "kubeconfig": kubeconfig.display().to_string(),
            "kubeconfig_exists": kubeconfig.is_file(),
            "k3s_api": "https://127.0.0.1:6443",
            "cloud_upstream": cloud_up,
            "tasksd_running": tasksd_running,
            "tasksd_socket": Self::tasksd_socket_path().display().to_string(),
            "attestation_present": attestation,
            "vm_node": vm_node,
            "system_vm": sys_vm,
            "capabilities": {
                "system_vm": self.system_vm.is_enabled() && self.system_vm.vmm_available(),
                "vm_k3s": (self.system_vm.has_explicit_config() && self.system_vm.vmm_available())
                    || (Self::find_bin("hanzo").is_some() && crate::research::discover_hanzo_vm().is_some()),
                "native_k3s": Self::find_bin("k3s").is_some(),
                "cloud_host": Self::find_bin("hanzo-cloud").is_some(),
                "tasksd": Self::find_bin("tasksd").is_some(),
                "kubectl": Self::find_bin("kubectl").is_some(),
            }
        })
    }

    async fn ensure_tasksd(&self) -> io::Result<bool> {
        let mut slot = self.tasksd_child.lock().await;
        if let Some(cur) = slot.as_mut() {
            if cur.try_wait()?.is_none() {
                return Ok(true);
            }
        }
        let Some(bin) = Self::find_bin("tasksd") else {
            return Ok(false);
        };
        proc::owned_by_us_alone(&bin)?;
        let sock = Self::tasksd_socket_path();
        let data_dir = paths::data().join("tasks-data");
        std::fs::create_dir_all(&data_dir)?;
        let _ = std::fs::remove_file(&sock);
        let child = proc::bg_tokio_cmd(&bin)
            .args([
                "--zap",
                &sock.display().to_string(),
                "--data",
                &data_dir.display().to_string(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()?;
        *slot = Some(child);
        Ok(true)
    }

    async fn up(self: &Arc<Self>, who: &str, req: ClusterUpReq) -> Response {
        let requested = req.mode.as_deref().unwrap_or("auto");
        if requested == "vm-node" {
            let _transition = self.vm_transition.lock().await;
            if self.system_vm.is_active() || self.k3s_child.lock().await.as_mut()
                .is_some_and(|child| !matches!(child.try_wait(), Ok(Some(_)))) {
                return Response::error(409, "another cluster supervisor is active");
            }
            let result = self.vm.up(who, req.restart.unwrap_or(false)).await;
            return match result {
                Ok(started) => Response::json(if started { 202 } else { 200 }, &self.status().await),
                Err((code, why)) => Response::error(code, &why),
            };
        }
        let _ = self.ensure_tasksd().await;

        if requested == "tasksd" {
            return Response::json(200, &self.status().await);
        }

        let _transition = self.vm_transition.lock().await;
        let mut k3s_slot = self.k3s_child.lock().await;
        if let Some(cur) = k3s_slot.as_mut() {
            if matches!(cur.try_wait(), Ok(None)) {
                drop(k3s_slot);
                return Response::json(200, &self.status().await);
            }
        }

        let chosen = match requested {
            "auto" => {
                if self.system_vm.is_enabled() {
                    "vm-k3s"
                } else if Self::find_bin("hanzo").is_some()
                    && crate::research::discover_hanzo_vm().is_some()
                {
                    "vm-k3s"
                } else if Self::find_bin("k3s").is_some() {
                    "native-k3s"
                } else if Self::find_bin("hanzo-cloud").is_some() {
                    "cloud-host"
                } else {
                    "none"
                }
            }
            other => other,
        };

        if chosen == "vm-k3s" {
            if let Err((code, why)) = self.vm.permit_direct().await {
                return Response::error(code, &why);
            }
        }
        match chosen {
            "vm-k3s" if self.system_vm.is_enabled() || self.system_vm.has_explicit_config() => {
                self.system_vm.apply_overrides(req.cpus, req.memory_mb);
                if req.restart.unwrap_or(false) {
                    let (quorum_ok, lock_holder, local_id) = self.vm_upgrade_gate_state().await;
                    if let Err((code, why)) = self
                        .system_vm
                        .rolling_upgrade(who, quorum_ok, lock_holder.as_deref(), &local_id)
                        .await
                    {
                        return Response::error(code, &why);
                    }
                    *self.state_label.lock().unwrap() = "booting".into();
                    *self.driver_label.lock().unwrap() = "system-vm-k3s".into();
                    self.ledger.record(who, "cluster.upgrade", "system-vm-k3s");
                } else {
                    if let Err(e) = self.system_vm.start(who).await {
                        return Response::error(400, &format!("system vm start: {e}"));
                    }
                    *self.state_label.lock().unwrap() = "booting".into();
                    *self.driver_label.lock().unwrap() = "system-vm-k3s".into();
                    self.ledger.record(who, "cluster.up", "system-vm-k3s");
                }
            }
            "vm-k3s" => {
                let Some(hanzo_bin) = Self::find_bin("hanzo") else {
                    return Response::error(404, "hanzo CLI binary not found for vm-k3s");
                };
                if let Err(e) = proc::owned_by_us_alone(&hanzo_bin) {
                    return Response::error(403, &e.to_string());
                }
                let mut cmd = proc::bg_tokio_cmd(&hanzo_bin);
                proc::reset_child_scheduling_priority(&mut cmd);
                cmd.arg("up");
                if let Some(cpus) = req.cpus {
                    cmd.args(["--cpus", &cpus.to_string()]);
                }
                if let Some(mem) = req.memory_mb {
                    cmd.args(["--memory", &mem.to_string()]);
                }
                if let Some(ref img) = req.cloud_image {
                    cmd.args(["--image", img]);
                }
                cmd.stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .kill_on_drop(true);
                match cmd.spawn() {
                    Ok(child) => {
                        *k3s_slot = Some(child);
                        *self.state_label.lock().unwrap() = "booting".into();
                        *self.driver_label.lock().unwrap() = "hanzo-vm-k3s".into();
                        self.ledger.record(who, "cluster.up", "hanzo-vm-k3s");
                    }
                    Err(e) => return Response::error(500, &format!("spawn hanzo up: {e}")),
                }
            }
            "native-k3s" => {
                let Some(k3s_bin) = Self::find_bin("k3s") else {
                    return Response::error(404, "k3s binary is not installed on this machine");
                };
                if let Err(e) = proc::owned_by_us_alone(&k3s_bin) {
                    return Response::error(403, &e.to_string());
                }
                let k3s_dir = paths::data().join("k3s");
                let _ = std::fs::create_dir_all(&k3s_dir);
                let kube = Self::kubeconfig_path();
                if let Some(p) = kube.parent() {
                    let _ = std::fs::create_dir_all(p);
                }
                let mut cmd = proc::bg_tokio_cmd(&k3s_bin);
                proc::reset_child_scheduling_priority(&mut cmd);
                if let Some(ref server_url) = req.join_server {
                    cmd.args([
                        "agent",
                        "--server",
                        server_url,
                        "--data-dir",
                        &k3s_dir.display().to_string(),
                    ]);
                    // Never place join_token in argv or logs; pass via environment only.
                    if let Some(ref tok) = req.join_token {
                        cmd.env("K3S_TOKEN", tok);
                    }
                } else {
                    cmd.env("GOGC", crate::system_vm::DEFAULT_K3S_GOGC.to_string())
                        .env("GOMEMLIMIT", crate::system_vm::DEFAULT_K3S_GOMEMLIMIT)
                        .args([
                            "server",
                            "--data-dir",
                            &k3s_dir.display().to_string(),
                            "--write-kubeconfig",
                            &kube.display().to_string(),
                            "--https-listen-port",
                            "6443",
                        ])
                        .args(crate::vm_node::render::k3s_leader_elect_cli_args());
                }
                cmd.stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .kill_on_drop(true);
                match cmd.spawn() {
                    Ok(child) => {
                        *k3s_slot = Some(child);
                        *self.state_label.lock().unwrap() = "booting".into();
                        *self.driver_label.lock().unwrap() = "native-k3s".into();
                        self.ledger.record(who, "cluster.up", "native-k3s");
                    }
                    Err(e) => return Response::error(500, &format!("spawn k3s: {e}")),
                }
            }
            "cloud-host" => {
                let Some(cloud_bin) = Self::find_bin("hanzo-cloud") else {
                    return Response::error(404, "hanzo-cloud binary is not installed");
                };
                if let Err(e) = proc::owned_by_us_alone(&cloud_bin) {
                    return Response::error(403, &e.to_string());
                }
                let port = req.upstream_port.or_else(|| proc::free_port().ok()).unwrap_or(8000);
                let mut cmd = proc::bg_tokio_cmd(&cloud_bin);
                cmd.env("PORT", port.to_string())
                    .env("TASKS_ADDR", Self::tasksd_socket_path().display().to_string())
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .kill_on_drop(true);
                match cmd.spawn() {
                    Ok(child) => {
                        *k3s_slot = Some(child);
                        *self.state_label.lock().unwrap() = "booting".into();
                        *self.driver_label.lock().unwrap() = "cloud-host".into();
                        self.spawn_upstream_watcher(port);
                        self.ledger
                            .record(who, "cluster.up", &format!("cloud-host 127.0.0.1:{port}"));
                    }
                    Err(e) => return Response::error(500, &format!("spawn hanzo-cloud: {e}")),
                }
            }
            _ => {
                return Response::error(
                    404,
                    "no local cluster runtime installed (install `hanzo` + `hanzo-vm`, `k3s`, or `hanzo-cloud`)",
                );
            }
        }
        drop(k3s_slot);
        if let Some(port) = req.upstream_port {
            self.spawn_upstream_watcher(port);
        }
        Response::json(202, &self.status().await)
    }

    fn spawn_upstream_watcher(self: &Arc<Self>, port: u16) {
        let me = Arc::clone(self);
        tokio::spawn(async move {
            let addr: SocketAddr = ([127, 0, 0, 1], port).into();
            let probe_req = Request {
                method: "GET".into(),
                target: "/healthz".into(),
                headers: vec![],
                body: vec![],
            };
            let up = proc::until(Duration::from_secs(90), || async {
                matches!(crate::engine::fetch(addr, &probe_req).await, Ok(r) if r.status < 500)
            })
            .await;
            if up {
                *me.upstream.lock().unwrap() = Some(addr);
                *me.state_label.lock().unwrap() = "ready".into();
            }
        });
    }

    /// Daemon shutdown handler: by default detaches from any running `k3s-node` VM so
    /// routine `systemctl restart hanzo.service` and `hanzod` binary upgrades incur
    /// zero downtime to k3s or pods. Only stops the VM when `hanzod --stop-vms` was set.
    pub async fn shutdown_for_reload(&self, who: &str) {
        if self.stop_vms_on_shutdown.load(Ordering::Acquire) {
            let _ = self.down(who).await;
            return;
        }
        let _ = self.system_vm.detach(who).await;
        if let Some(mut c) = self.k3s_child.lock().await.take() {
            proc::terminate(&mut c, Duration::from_secs(10)).await;
        }
        if let Some(mut t) = self.tasksd_child.lock().await.take() {
            proc::terminate(&mut t, Duration::from_secs(5)).await;
        }
        *self.upstream.lock().unwrap() = None;
    }

    pub async fn down(&self, who: &str) -> Response {
        let _ = self.system_vm.stop(who).await;
        if let Some(mut c) = self.k3s_child.lock().await.take() {
            proc::terminate(&mut c, Duration::from_secs(10)).await;
        }
        if let Some(mut t) = self.tasksd_child.lock().await.take() {
            proc::terminate(&mut t, Duration::from_secs(5)).await;
        }
        *self.upstream.lock().unwrap() = None;
        *self.state_label.lock().unwrap() = "stopped".into();
        *self.driver_label.lock().unwrap() = "none".into();
        self.ledger.record(who, "cluster.down", "stopped");
        Response::json(200, &self.status().await)
    }

    async fn workloads(&self) -> Response {
        let kube = Self::existing_kubeconfig_path();
        if !kube.is_file() {
            return Response::json(
                200,
                &json!({ "ready": false, "items": [], "reason": "kubeconfig not present" }),
            );
        }
        let Some(kubectl) = Self::find_bin("kubectl") else {
            return Response::json(
                200,
                &json!({ "ready": false, "items": [], "reason": "kubectl not installed" }),
            );
        };
        let out = tokio::time::timeout(
            Duration::from_secs(5),
            proc::bg_tokio_cmd(&kubectl)
                .args([
                    "--kubeconfig",
                    &kube.display().to_string(),
                    "get",
                    "pods,svc",
                    "-n",
                    "hanzo",
                    "-o",
                    "json",
                ])
                .kill_on_drop(true)
                .output(),
        )
        .await;
        match out {
            Ok(Ok(o)) if o.status.success() => {
                let parsed: Value = serde_json::from_slice(&o.stdout).unwrap_or_else(|_| json!({}));
                Response::json(200, &json!({ "ready": true, "workloads": parsed }))
            }
            Ok(Ok(o)) => Response::json(
                200,
                &json!({
                    "ready": false,
                    "items": [],
                    "reason": String::from_utf8_lossy(&o.stderr).trim().to_string(),
                }),
            ),
            _ => Response::json(
                200,
                &json!({ "ready": false, "items": [], "reason": "kubectl probe timed out" }),
            ),
        }
    }

    async fn handle(self: &Arc<Self>, base: &str, who: &str, standing: &Standing<'_>, req: Request) -> Response {
        let path = req.path().to_string();
        let sub = path.strip_prefix(base).unwrap_or("").trim_matches('/');
        match (req.method.as_str(), sub) {
            ("GET", "" | "health") => Response::json(200, &self.status().await),
            ("GET", "workloads") => self.workloads().await,
            (_, "resources") => {
                let kubeconfig = Self::existing_kubeconfig_path();
                let kubectl = Self::find_bin("kubectl");
                self.read(who, standing, &req, kubectl.as_deref(), &kubeconfig).await
            }
            ("POST", "up") => {
                let up_req: ClusterUpReq = if req.body.is_empty() {
                    ClusterUpReq::default()
                } else {
                    match serde_json::from_slice(&req.body) {
                        Ok(r) => r,
                        Err(e) => return Response::error(400, &format!("invalid JSON: {e}")),
                    }
                };
                self.up(who, up_req).await
            }
            ("POST", "upgrade") => {
                let _transition = self.vm_transition.lock().await;
                let (quorum_ok, lock_holder, local_id) = self.vm_upgrade_gate_state().await;
                match self
                    .system_vm
                    .rolling_upgrade(who, quorum_ok, lock_holder.as_deref(), &local_id)
                    .await
                {
                    Ok(_) => {
                        *self.state_label.lock().unwrap() = "booting".into();
                        *self.driver_label.lock().unwrap() = "system-vm-k3s".into();
                        Response::json(202, &self.status().await)
                    }
                    Err((code, why)) => Response::error(code, &why),
                }
            }
            ("POST", "down") => {
                let down_req: ClusterDownReq = if req.body.is_empty() {
                    ClusterDownReq::default()
                } else {
                    match serde_json::from_slice(&req.body) {
                        Ok(r) => r,
                        Err(e) => return Response::error(400, &format!("invalid JSON: {e}")),
                    }
                };
                if down_req.mode.as_deref() == Some("vm-node") {
                    return match self.vm.down(who).await {
                        Ok(()) => Response::json(200, &self.status().await),
                        Err((code, why)) => Response::error(code, &why),
                    };
                }
                self.down(who).await
            }
            _ => Response::error(
                404,
                "use GET /health, GET /workloads, GET /resources, POST /up, POST /upgrade, or POST /down",
            ),
        }
    }
}

pub struct ClusterSub {
    pub core: Arc<ClusterCore>,
    pub prefix: &'static str,
    pub name: &'static str,
}

impl Subsystem for ClusterSub {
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
        self.frame_for(who, Standing::Open, req)
    }
    fn frame_for<'a>(
        &'a self,
        who: &'a str,
        standing: Standing<'a>,
        req: Request,
    ) -> Fut<'a, io::Result<Reply>> {
        Box::pin(async move {
            Ok(Reply::Whole(self.core.handle(self.prefix, who, &standing, req).await))
        })
    }
    fn stop(&self) -> Fut<'_, ()> {
        Box::pin(async move {
            self.core.shutdown_for_reload("hanzod").await;
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn post(path: &str, body: &str) -> Request {
        Request { method: "POST".into(), target: path.into(), headers: vec![], body: body.as_bytes().to_vec() }
    }

    #[tokio::test]
    async fn hanzod_stopping_leaves_the_node_vm_and_only_its_mode_stops_it() {
        let dir = tempfile::tempdir().unwrap();
        let ledger = Arc::new(Ledger::open(dir.path().join("ledger")));
        let upstream: Upstream = Arc::new(StdMutex::new(None));
        let (vm, calls) = crate::vm_node::tests::recorded(ledger.clone(), dir.path().join("node"), "active");
        let core = ClusterCore::with_vm(ledger, upstream, vm);
        let sub = ClusterSub { core: core.clone(), prefix: "/v1/cluster", name: "cluster" };
        let ran = || calls.lock().unwrap().iter().map(|c| c.args.join(" ")).collect::<Vec<_>>();

        // hanzod exits: the subsystem's stop, and a down that names no mode.
        sub.stop().await;
        let plain = core.handle("/v1/cluster", "t", &Standing::Socket, post("/v1/cluster/down", "")).await;
        assert_eq!(plain.status, 200);
        assert!(ran().is_empty(), "the node VM was touched: {:?}", ran());

        // An explicit down of the node VM stops the unit.
        let down = core.handle("/v1/cluster", "t", &Standing::Socket, post("/v1/cluster/down", r#"{"mode":"vm-node"}"#)).await;
        assert_eq!(down.status, 200);
        assert!(ran().contains(&"--user stop hanzo-node".to_string()), "{:?}", ran());
        assert_eq!(core.handle("/v1/cluster", "t", &Standing::Socket, post("/v1/cluster/down", "{")).await.status, 400);
    }

    #[tokio::test]
    async fn the_vm_node_mode_needs_its_section_and_status_carries_the_unit() {
        let dir = tempfile::tempdir().unwrap();
        let ledger = Arc::new(Ledger::open(dir.path().join("ledger")));
        let upstream: Upstream = Arc::new(StdMutex::new(None));
        let (vm, _) = crate::vm_node::tests::recorded(ledger.clone(), dir.path().join("node"), "inactive");
        let core = ClusterCore::with_vm(ledger, upstream, vm);
        let up = core.handle("/v1/cluster", "t", &Standing::Socket, post("/v1/cluster/up", r#"{"mode":"vm-node","restart":true}"#)).await;
        assert_eq!(up.status, 404);
        let st = core.status().await;
        assert_eq!(st["vm_node"], json!({"configured": false}));
        assert_ne!(st["driver"], "vm-node");
    }

    #[tokio::test]
    async fn cluster_and_k3s_health_report_capabilities_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let ledger = Arc::new(Ledger::open(dir.path().join("ledger")));
        let upstream: Upstream = Arc::new(StdMutex::new(None));
        let core = ClusterCore::new(ledger, upstream);
        let st = core.status().await;
        assert_eq!(st["ok"], true);
        assert!(st.get("capabilities").is_some());
        assert!(st.get("system_vm").is_some());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn cluster_vm_k3s_delegates_to_system_vm_when_enabled() {
        use crate::memory_admission;
        use crate::system_vm::{SystemVmConfig, SystemVmHost};
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("fake-hanzo-vm");
        std::fs::write(
            &script,
            "#!/bin/sh\nprintf '{\"method\":\"ready\"}\n'\nwhile IFS= read -r _l; do :; done\n",
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();

        let mem_ledger = dir.path().join("memory-admission.json");
        let ledger = Arc::new(Ledger::open(dir.path().join("ledger")));
        let mut cfg = SystemVmConfig::default();
        // A unique persist name: the default `k3s-node` collides with a live
        // system VM on a production host, whose external `--persist` holder
        // rightly refuses a second owner.
        cfg.name = format!("svm-test-delegate-{}", std::process::id());
        cfg.enabled = true;
        cfg.tap = Some("tap-k3s0".into());
        cfg.ready_timeout = Duration::from_secs(5);
        cfg.shutdown_grace = Duration::from_secs(3);

        let led_path = mem_ledger.clone();
        let host = SystemVmHost {
            vmm: Arc::new(move || Some(script.clone())),
            reserve: Arc::new(move |id, _| {
                memory_admission::reserve_job_at(led_path.clone(), id, 1024 * 1024, 0, None)
            }),
            home: dir.path().join("system"),
            check_ownership: true,
        };
        let svm = SystemVm::with_host(ledger.clone(), cfg, host);
        let upstream: Upstream = Arc::new(StdMutex::new(None));
        let (vm, calls) = crate::vm_node::tests::recorded(ledger.clone(), dir.path().join("node"), "inactive");
        let core = ClusterCore::with_vms(ledger, upstream, svm, vm);

        let resp = core
            .up(
                "hanzod",
                ClusterUpReq {
                    mode: Some("vm-k3s".into()),
                    cpus: Some(4),
                    memory_mb: Some(2048),
                    ..Default::default()
                },
            )
            .await;
        assert_eq!(resp.status, 202);

        let ready = proc::until(Duration::from_secs(3), || async { core.status().await["system_vm"]["ready"] == true }).await;
        assert!(ready, "cluster core must become ready via SystemVm");
        assert!(core.is_ready());
        let st = core.status().await;
        assert_eq!(st["driver"], "system-vm-k3s");
        assert_eq!(st["state"], "ready");
        assert_eq!(st["system_vm"]["ready"], true);
        assert_eq!(st["system_vm"]["cpus"], 4);
        core.boot_vm_node().await;
        let conflict = core.up("test", ClusterUpReq {
            mode: Some("vm-node".into()),
            restart: Some(true),
            ..Default::default()
        }).await;
        assert_eq!(conflict.status, 409);
        assert!(calls.lock().unwrap().is_empty());
        assert_eq!(core.status().await["system_vm"]["pid"], st["system_vm"]["pid"]);

        let down_resp = core.down("hanzod").await;
        assert_eq!(down_resp.status, 200);
        let st_after = core.status().await;
        assert_eq!(st_after["system_vm"]["state"], "stopped");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn autostart_if_enabled_requires_enabled_and_explicit_config() {
        use crate::memory_admission;
        use crate::system_vm::{SystemVmConfig, SystemVmHost};
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("fake-hanzo-vm");
        std::fs::write(
            &script,
            "#!/bin/sh\nprintf '{\"method\":\"ready\"}\n'\nwhile IFS= read -r _l; do :; done\n",
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();

        let make_core = |mut cfg: SystemVmConfig, sub: &str| {
            cfg.name = format!("svm-test-{sub}-{}", std::process::id());
            let mem_ledger = dir.path().join(format!("{sub}-mem.json"));
            let ledger = Arc::new(Ledger::open(dir.path().join(format!("{sub}-ledger"))));
            let vm_bin = script.clone();
            let host = SystemVmHost {
                vmm: Arc::new(move || Some(vm_bin.clone())),
                reserve: Arc::new(move |id, _| {
                    memory_admission::reserve_job_at(mem_ledger.clone(), id, 1024 * 1024, 0, None)
                }),
                home: dir.path().join(format!("{sub}-home")),
                check_ownership: true,
            };
            let svm = SystemVm::with_host(ledger.clone(), cfg, host);
            let upstream: Upstream = Arc::new(StdMutex::new(None));
            let (vm, _) = crate::vm_node::tests::recorded(ledger.clone(), dir.path().join("node"), "inactive");
            ClusterCore::with_vms(ledger, upstream, svm, vm)
        };

        // Disabled with explicit config must never start.
        let mut disabled = SystemVmConfig::default();
        disabled.tap = Some("tap-k3s0".into());
        let core_disabled = make_core(disabled, "disabled");
        core_disabled.autostart_if_enabled().await;
        assert_eq!(core_disabled.status().await["system_vm"]["state"], "stopped");

        // Enabled without explicit config must never surprise default hosts.
        let mut bare = SystemVmConfig::default();
        bare.enabled = true;
        assert!(!bare.has_explicit_config());
        let core_bare = make_core(bare, "bare");
        core_bare.autostart_if_enabled().await;
        assert_eq!(core_bare.status().await["system_vm"]["state"], "stopped");

        // Enabled with explicit config starts cleanly.
        let mut explicit = SystemVmConfig::default();
        explicit.enabled = true;
        explicit.kernel = Some(dir.path().join("vmlinux"));
        explicit.ready_timeout = Duration::from_secs(5);
        explicit.shutdown_grace = Duration::from_secs(3);
        let core_explicit = make_core(explicit, "explicit");
        core_explicit.autostart_if_enabled().await;
        let ready = proc::until(Duration::from_secs(3), || async {
            core_explicit.status().await["system_vm"]["ready"] == true
        })
        .await;
        assert!(ready, "explicitly enabled and configured SystemVm must autostart");
        let _ = core_explicit.down("test").await;
        assert_eq!(core_explicit.status().await["system_vm"]["state"], "stopped");
    }
}

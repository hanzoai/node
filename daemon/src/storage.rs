// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! `/v1/storage`: Intelligent redundant S3 storage orchestrator & smart multi-node
//! failover router over the `hanzod` mesh fabric (HIP-1165 / HIP-1344).
//!
//! Coordinates local/peer `hanzoai/s3` volume/master/filer daemons with
//! rack-diverse replication (`000` -> `010` -> `020`), protects low-disk nodes
//! automatically, and proxies `/v1/storage/s3/*` across healthy mesh replicas
//! with lowest-RTT local-first reads and automatic peer failover.

use crate::ledger::Ledger;
use crate::mesh::{disk_space, MeshFabric, S3NodeAdvertise};
use crate::paths;
use crate::proc;
use crate::table::{Fut, Reply, Subsystem};
use crate::zap::{Request, Response};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io;
use std::net::{SocketAddr, TcpStream as StdTcpStream};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::process::Child;
use tokio::sync::Mutex;

pub const DEFAULT_S3_PORT: u16 = 8333;
pub const DEFAULT_MASTER_PORT: u16 = 9333;
pub const DEFAULT_VOLUME_PORT: u16 = 9334;
pub const DEFAULT_FILER_PORT: u16 = 8888;

#[derive(Debug, Deserialize, Default)]
pub struct StorageUpReq {
    pub s3_port: Option<u16>,
    pub master_port: Option<u16>,
    pub volume_port: Option<u16>,
    pub filer_port: Option<u16>,
    pub data_dir: Option<String>,
    pub bind_lan: Option<bool>,
    /// Optional node role: `"lab-backup"` isolates the S3 server in single-node
    /// archive mode (`000` replication, `hanzo-lab` datacenter/filerGroup, no Raft
    /// quorum join) so a lab workstation/NAS can safely hold cold backups without
    /// coupling to production consensus.
    pub role: Option<String>,
    /// Explicit replication policy override (`"000"`, `"010"`, `"020"`).
    pub replication: Option<String>,
    /// Minimum free disk reserve in GiB (defaults to 100 GiB in `lab-backup` role).
    pub min_free_gib: Option<u64>,
    /// Optional path to a `hanzo-s3` SigV4 identity JSON file (`-s3.config=...`).
    pub s3_config: Option<String>,
    /// Optional datacenter / rack label overrides.
    pub datacenter: Option<String>,
    pub rack: Option<String>,
}

fn is_valid_replication(rep: &str) -> bool {
    rep.len() == 3 && rep.bytes().all(|b| b.is_ascii_digit())
}

pub(crate) fn build_s3_server_args(
    req: &StorageUpReq,
    dir: &Path,
    adv_ip: &str,
    bind_ip: &str,
    default_dc: &str,
    default_rack: &str,
    plan_replication: &str,
    plan_peers: &[String],
    default_min_free_gib: u64,
    max_vols: u32,
) -> (Vec<String>, String, String) {
    let is_lab = req
        .role
        .as_deref()
        .map(|r| r.trim().eq_ignore_ascii_case("lab-backup"))
        .unwrap_or(false);
    let s3_port = req.s3_port.unwrap_or(DEFAULT_S3_PORT);
    let master_port = req.master_port.unwrap_or(DEFAULT_MASTER_PORT);
    let volume_port = req.volume_port.unwrap_or(DEFAULT_VOLUME_PORT);
    let filer_port = req.filer_port.unwrap_or(DEFAULT_FILER_PORT);

    let dc = req
        .datacenter
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(if is_lab { "hanzo-lab" } else { default_dc })
        .to_string();
    let rack = req
        .rack
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(default_rack)
        .to_string();
    let replication = req
        .replication
        .as_deref()
        .map(str::trim)
        .filter(|s| is_valid_replication(s))
        .unwrap_or(if is_lab { "000" } else { plan_replication })
        .to_string();
    let filer_group = if is_lab { "hanzo-lab" } else { "hanzo-mesh" };
    let min_free_gib = req
        .min_free_gib
        .unwrap_or(if is_lab { default_min_free_gib.max(100) } else { default_min_free_gib })
        .max(1);

    let mut args = vec![
        "server".to_string(),
        format!("-dir={}", dir.display()),
        format!("-ip={adv_ip}"),
        format!("-ip.bind={bind_ip}"),
        format!("-dataCenter={dc}"),
        format!("-rack={rack}"),
        "-master=true".to_string(),
        format!("-master.port={master_port}"),
        format!("-master.defaultReplication={replication}"),
        "-volume=true".to_string(),
        format!("-volume.port={volume_port}"),
        format!("-volume.max={max_vols}"),
        format!("-volume.minFreeSpace={min_free_gib}GiB"),
        "-filer=true".to_string(),
        format!("-filer.port={filer_port}"),
        format!("-filer.filerGroup={filer_group}"),
        "-s3=true".to_string(),
        format!("-s3.port={s3_port}"),
    ];
    if let Some(cfg) = req.s3_config.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        args.push(format!("-s3.config={cfg}"));
    }
    if !is_lab && plan_peers.len() >= 3 {
        args.push(format!("-master.peers={}", plan_peers.join(",")));
        args.push("-master.raftHashicorp=true".to_string());
    }
    (args, rack, replication)
}

#[derive(Debug, Deserialize)]
pub struct StorageRestoreReq {
    pub source_dir: String,
    pub bucket_filter: Option<String>,
    pub dry_run: Option<bool>,
}

pub struct StorageCore {
    mesh: Arc<MeshFabric>,
    ledger: Arc<Ledger>,
    child: Mutex<Option<Child>>,
    stopped: AtomicBool,
    explicitly_stopped: AtomicBool,
    proxied_reads: AtomicU64,
    proxied_writes: AtomicU64,
    failovers: AtomicU64,
}

impl StorageCore {
    pub fn new(mesh: Arc<MeshFabric>, ledger: Arc<Ledger>) -> Arc<Self> {
        Arc::new(Self {
            mesh,
            ledger,
            child: Mutex::new(None),
            stopped: AtomicBool::new(false),
            explicitly_stopped: AtomicBool::new(false),
            proxied_reads: AtomicU64::new(0),
            proxied_writes: AtomicU64::new(0),
            failovers: AtomicU64::new(0),
        })
    }

    fn find_s3_bin() -> Option<PathBuf> {
        for name in ["hanzo-s3", "s3", "plugin-s3"] {
            if let Some(p) = proc::find(name) {
                return Some(p);
            }
            let cand = paths::bin().join(if cfg!(windows) {
                format!("{name}.exe")
            } else {
                name.to_string()
            });
            if cand.is_file() {
                return Some(cand);
            }
        }
        None
    }

    fn detect_local_s3(&self, port: u16) -> Option<S3NodeAdvertise> {
        let loop_addr: SocketAddr = ([127, 0, 0, 1], port).into();
        if StdTcpStream::connect_timeout(&loop_addr, Duration::from_millis(120)).is_err() {
            return None;
        }
        let lan_ip = self.mesh.advertise_ip();
        let lan_s3 = SocketAddr::new(lan_ip, port);
        // Advertise LAN address if bound on 0.0.0.0/LAN, otherwise loopback.
        let gw_addr = if !lan_ip.is_loopback()
            && StdTcpStream::connect_timeout(&lan_s3, Duration::from_millis(80)).is_ok()
        {
            lan_s3.to_string()
        } else {
            loop_addr.to_string()
        };
        let master_sock = SocketAddr::new(lan_ip, DEFAULT_MASTER_PORT);
        let master_addr = if StdTcpStream::connect_timeout(&master_sock, Duration::from_millis(60)).is_ok() {
            Some(master_sock.to_string())
        } else {
            None
        };
        let s3_dir = paths::data().join("s3");
        let (free, total) = disk_space(&s3_dir);
        let min_free = self.mesh.min_free_bytes();
        let pressure = self.mesh.assess_storage_pressure(free, total);
        let writable = free >= min_free && pressure.existing_writes_allowed();
        let rec_vols = if writable && pressure.new_allocs_allowed() {
            ((free.saturating_sub(min_free)) / (8 * 1024 * 1024 * 1024)).clamp(1, 64) as u32
        } else {
            0
        };
        Some(S3NodeAdvertise {
            gateway_addr: gw_addr,
            master_addr,
            filer_addr: None,
            volume_addr: None,
            writable,
            free_bytes: free,
            total_bytes: total,
            recommended_volumes: rec_vols,
        })
    }

    /// Background watcher: out of the box, adopts an existing local S3 gateway
    /// (`127.0.0.1:8333`) OR auto-boots managed `hanzo-s3` whenever disk capacity
    /// meets `min_free_bytes` and `HANZOD_S3_AUTO != false`.
    pub fn spawn_watcher(self: &Arc<Self>) {
        let me = Arc::clone(self);
        let auto_s3 = std::env::var("HANZOD_S3_AUTO")
            .ok()
            .map(|v| !matches!(v.trim().to_ascii_lowercase().as_str(), "0" | "false" | "off" | "no"))
            .unwrap_or(true);
        tokio::spawn(async move {
            let port = std::env::var("HANZOD_S3_PORT")
                .ok()
                .and_then(|s| s.trim().parse::<u16>().ok())
                .unwrap_or(DEFAULT_S3_PORT);
            let mut fail_streak: u32 = 0;
            let mut disk_paused = false;
            while !me.stopped.load(Ordering::Relaxed) {
                let running_managed = matches!(
                    me.child.lock().await.as_mut().map(|c| c.try_wait()),
                    Some(Ok(None))
                );
                let mut wait = Duration::from_secs(10);
                if running_managed {
                    fail_streak = 0;
                    disk_paused = false;
                } else if let Some(detected) = me.detect_local_s3(port) {
                    me.mesh.set_local_s3(Some(detected));
                    fail_streak = 0;
                    disk_paused = false;
                } else if auto_s3
                    && !me.explicitly_stopped.load(Ordering::Relaxed)
                    && Self::find_s3_bin().is_some()
                {
                    let (free, _) = disk_space(&paths::data().join("s3"));
                    let min_free = me.mesh.min_free_bytes();
                    // Hysteresis: once paused for low disk, require +10% headroom above
                    // min_free_bytes before auto-restarting S3 so boundary disk levels
                    // never cause a start/stop flap storm.
                    let resume_threshold = if disk_paused {
                        min_free.saturating_add(min_free / 10)
                    } else {
                        min_free
                    };
                    if free >= resume_threshold {
                        disk_paused = false;
                        let resp = me
                            .up(
                                "hanzod/auto",
                                StorageUpReq {
                                    s3_port: Some(port),
                                    ..StorageUpReq::default()
                                },
                            )
                            .await;
                        if resp.status >= 400 {
                            fail_streak = fail_streak.saturating_add(1);
                            let base_secs = (10u64 << fail_streak.min(5)).min(300);
                            let jitter_ms = (std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .map(|d| d.subsec_nanos() as u64)
                                .unwrap_or(fail_streak as u64))
                                % ((base_secs * 400).max(1));
                            let base_ms = base_secs * 1000;
                            wait = Duration::from_millis(base_ms - base_ms / 5 + jitter_ms);
                            crate::proc::rate_limited_eprintln(
                                "storage.auto_s3",
                                &format!(
                                    "hanzod storage: auto-start s3 failed (status={}, streak={}, retry in {}s)",
                                    resp.status,
                                    fail_streak,
                                    wait.as_secs()
                                ),
                            );
                        } else {
                            fail_streak = 0;
                        }
                    } else {
                        disk_paused = true;
                        me.mesh.set_local_s3(None);
                        wait = Duration::from_secs(30);
                    }
                } else {
                    me.mesh.set_local_s3(None);
                }
                tokio::time::sleep(wait).await;
            }
        });
    }

    pub async fn up(self: &Arc<Self>, who: &str, req: StorageUpReq) -> Response {
        self.explicitly_stopped.store(false, Ordering::SeqCst);
        let mut slot = self.child.lock().await;
        if let Some(cur) = slot.as_mut() {
            if matches!(cur.try_wait(), Ok(None)) {
                drop(slot);
                return Response::json(200, &self.status_json().await);
            }
        }

        let s3_port = req.s3_port.unwrap_or(DEFAULT_S3_PORT);
        // If an external S3 gateway (e.g. Cloud's plugin/s3) already owns the port, adopt it into mesh!
        if let Some(existing) = self.detect_local_s3(s3_port) {
            self.mesh.set_local_s3(Some(existing));
            drop(slot);
            return Response::json(200, &self.status_json().await);
        }

        let Some(bin) = Self::find_s3_bin() else {
            return Response::error(
                404,
                "hanzo-s3 binary not installed (place `hanzo-s3` in ~/.hanzo/bin or run Cloud plugin/s3)",
            );
        };
        if let Err(e) = proc::owned_by_us_alone(&bin) {
            return Response::error(403, &e.to_string());
        }

        let dir = req
            .data_dir
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| paths::data().join("s3"));
        if let Err(e) = std::fs::create_dir_all(&dir) {
            return Response::error(500, &format!("create s3 dir: {e}"));
        }

        let (free, total) = disk_space(&dir);
        let min_free = self.mesh.min_free_bytes();
        let pressure = self.mesh.assess_storage_pressure(free, total);
        let writable = free >= min_free && pressure.existing_writes_allowed();
        let max_vols = if writable && pressure.new_allocs_allowed() {
            ((free.saturating_sub(min_free)) / (8 * 1024 * 1024 * 1024)).clamp(1, 64) as u32
        } else {
            0
        };

        let default_bind_lan = std::env::var("HANZOD_S3_BIND_LAN")
            .ok()
            .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "on" | "yes"))
            .unwrap_or(false);
        let bind_lan = req.bind_lan.unwrap_or(default_bind_lan);
        let adv_ip = if bind_lan {
            self.mesh.advertise_ip().to_string()
        } else {
            "127.0.0.1".to_string()
        };
        let bind_ip = if bind_lan { "0.0.0.0" } else { "127.0.0.1" };
        let master_port = req.master_port.unwrap_or(DEFAULT_MASTER_PORT);
        let volume_port = req.volume_port.unwrap_or(DEFAULT_VOLUME_PORT);
        let filer_port = req.filer_port.unwrap_or(DEFAULT_FILER_PORT);

        let plan = self.mesh.placement_plan();
        let self_master = format!("{adv_ip}:{master_port}");
        let mut peers = plan.master_peers.clone();
        if !peers.contains(&self_master) && peers.len() < 3 {
            peers.push(self_master.clone());
        }
        peers.sort();
        peers.dedup();

        let min_free_gib = (min_free / (1024 * 1024 * 1024)).max(1);
        let (server_args, effective_rack, effective_rep) = build_s3_server_args(
            &req,
            &dir,
            &adv_ip,
            bind_ip,
            &self.mesh.datacenter(),
            &self.mesh.rack(),
            &plan.replication_policy,
            &peers,
            min_free_gib,
            max_vols,
        );
        let mut cmd = proc::bg_tokio_cmd(&bin);
        cmd.args(&server_args);
        let log_file = std::fs::File::create(paths::data().join("s3.log")).ok();
        cmd.stdin(Stdio::null()).kill_on_drop(true);
        if let Some(f) = log_file {
            if let Ok(f2) = f.try_clone() {
                cmd.stdout(Stdio::from(f)).stderr(Stdio::from(f2));
            }
        } else {
            cmd.stdout(Stdio::null()).stderr(Stdio::null());
        }

        match cmd.spawn() {
            Ok(child) => {
                *slot = Some(child);
                drop(slot);
                self.mesh.set_local_s3(Some(S3NodeAdvertise {
                    gateway_addr: format!("{adv_ip}:{s3_port}"),
                    master_addr: Some(self_master),
                    filer_addr: Some(format!("{adv_ip}:{filer_port}")),
                    volume_addr: Some(format!("{adv_ip}:{volume_port}")),
                    writable,
                    free_bytes: free,
                    total_bytes: total,
                    recommended_volumes: max_vols,
                }));
                self.ledger.record(
                    who,
                    "storage.up",
                    &format!("rack={effective_rack} rep={effective_rep}"),
                );
                Response::json(202, &self.status_json().await)
            }
            Err(e) => Response::error(500, &format!("spawn s3 server: {e}")),
        }
    }

    pub async fn down(&self, who: &str) -> Response {
        self.explicitly_stopped.store(true, Ordering::SeqCst);
        if let Some(mut c) = self.child.lock().await.take() {
            proc::terminate(&mut c, Duration::from_secs(8)).await;
        }
        self.mesh.set_local_s3(None);
        self.ledger.record(who, "storage.down", "stopped");
        Response::json(200, &self.status_json().await)
    }

    pub fn plan_env_json(&self) -> Value {
        let plan = self.mesh.placement_plan();
        json!({
            "ok": true,
            "S3_DATACENTER": plan.datacenter,
            "S3_RACK": plan.self_rack,
            "S3_REPLICATION": plan.replication_policy,
            "S3_MASTER_PEERS": plan.master_peers.join(","),
            "replication_copies": plan.replication_copies,
            "writable_racks": plan.writable_racks,
            "healthy_nodes": plan.healthy_nodes,
            "read_endpoints": plan.read_endpoints,
            "write_endpoints": plan.write_endpoints,
            "cluster_free_bytes": plan.cluster_free_bytes,
            "cluster_total_bytes": plan.cluster_total_bytes,
        })
    }

    pub async fn status_json(&self) -> Value {
        let managed_running = matches!(
            self.child.lock().await.as_mut().map(|c| c.try_wait()),
            Some(Ok(None))
        );
        let plan = self.mesh.placement_plan();
        let (free, total) = disk_space(&paths::data().join("s3"));
        let pressure = self.mesh.assess_storage_pressure(free, total);
        json!({
            "ok": true,
            "managed_running": managed_running,
            "binary_installed": Self::find_s3_bin().is_some(),
            "placement": plan,
            "storage_pressure": pressure,
            "metrics": {
                "proxied_reads": self.proxied_reads.load(Ordering::Relaxed),
                "proxied_writes": self.proxied_writes.load(Ordering::Relaxed),
                "failovers": self.failovers.load(Ordering::Relaxed),
            }
        })
    }

    /// Intelligent S3 request router: tries mesh S3 endpoints in health + RTT order,
    /// automatically failing over on transport errors, 5xx, or missing replica on GET/HEAD.
    pub async fn proxy_s3(&self, req: &Request, s3_subpath: &str) -> Response {
        let plan = self.mesh.placement_plan();
        let is_read = matches!(req.method.as_str(), "GET" | "HEAD");
        let endpoints = if is_read {
            self.proxied_reads.fetch_add(1, Ordering::Relaxed);
            if !plan.read_endpoints.is_empty() {
                plan.read_endpoints.clone()
            } else {
                plan.write_endpoints.clone()
            }
        } else {
            self.proxied_writes.fetch_add(1, Ordering::Relaxed);
            plan.write_endpoints.clone()
        };

        if endpoints.is_empty() {
            return Response::error(503, "no healthy S3 storage endpoints available on the mesh");
        }

        let query = req
            .target
            .split_once('?')
            .map(|(_, q)| format!("?{q}"))
            .unwrap_or_default();
        let target_path = format!("/{}{query}", s3_subpath.trim_start_matches('/'));

        let mut last_resp: Option<Response> = None;
        for (idx, ep) in endpoints.iter().enumerate() {
            match forward_http1(ep, &req.method, &target_path, &req.headers, &req.body).await {
                Ok(mut resp) => {
                    // On read 404 when multiple replicas exist, try the next replica in case async sync is catching up.
                    let retryable_miss = is_read && resp.status == 404 && idx + 1 < endpoints.len();
                    let server_err = resp.status >= 500 && idx + 1 < endpoints.len();
                    if retryable_miss || server_err {
                        self.failovers.fetch_add(1, Ordering::Relaxed);
                        last_resp = Some(resp);
                        continue;
                    }
                    if idx > 0 {
                        self.failovers.fetch_add(1, Ordering::Relaxed);
                    }
                    resp.headers.push(("x-hanzo-s3-node".into(), ep.clone()));
                    resp.headers
                        .push(("x-hanzo-s3-replication".into(), plan.replication_policy.clone()));
                    return resp;
                }
                Err(_) => {
                    self.failovers.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
            }
        }
        last_resp.unwrap_or_else(|| Response::error(502, "all S3 mesh replicas were unreachable"))
    }

    async fn handle(self: &Arc<Self>, who: &str, req: Request) -> Response {
        let raw_sub = req.path().strip_prefix("/v1/storage").unwrap_or("").trim_matches('/');
        if raw_sub == "s3" || raw_sub.starts_with("s3/") {
            let s3_key = raw_sub.strip_prefix("s3").unwrap_or("");
            return self.proxy_s3(&req, s3_key).await;
        }
        match (req.method.as_str(), raw_sub) {
            ("GET", "" | "health") => Response::json(200, &self.status_json().await),
            ("GET", "plan") => Response::json(200, &self.plan_env_json()),
            ("POST", "up") => {
                let up_req: StorageUpReq = if req.body.is_empty() {
                    StorageUpReq::default()
                } else {
                    match serde_json::from_slice(&req.body) {
                        Ok(r) => r,
                        Err(e) => return Response::error(400, &format!("invalid JSON: {e}")),
                    }
                };
                self.up(who, up_req).await
            }
            ("POST", "down") => self.down(who).await,
            ("POST", "restore") => {
                let rreq: StorageRestoreReq = match serde_json::from_slice(&req.body) {
                    Ok(r) => r,
                    Err(e) => return Response::error(400, &format!("invalid JSON: {e}")),
                };
                self.restore_from_dir(who, rreq, &req.headers).await
            }
            _ => Response::error(
                404,
                "use GET /v1/storage, GET /v1/storage/plan, POST /v1/storage/up, POST /v1/storage/down, POST /v1/storage/restore, or /v1/storage/s3/<bucket>/<key>",
            ),
        }
    }

    /// Stream `<source_dir>/<bucket>/<key...>` backups into the decentralized mesh S3 store.
    pub async fn restore_from_dir(
        &self,
        who: &str,
        req: StorageRestoreReq,
        auth_headers: &[(String, String)],
    ) -> Response {
        let root = PathBuf::from(req.source_dir.trim());
        if !root.is_dir() {
            return Response::error(400, &format!("source_dir {} does not exist", root.display()));
        }
        let dry_run = req.dry_run.unwrap_or(false);
        let passthrough: Vec<(String, String)> = auth_headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("authorization") || k.to_ascii_lowercase().starts_with("x-amz-"))
            .cloned()
            .collect();

        let entries = match std::fs::read_dir(&root) {
            Ok(e) => e,
            Err(e) => return Response::error(500, &format!("read source_dir: {e}")),
        };

        let mut buckets = 0u64;
        let mut objects = 0u64;
        let mut bytes_total = 0u64;
        let mut errors: Vec<String> = Vec::new();

        for entry in entries.flatten() {
            let bpath = entry.path();
            if !bpath.is_dir() {
                continue;
            }
            let Some(bucket) = bpath.file_name().and_then(|n| n.to_str()).map(str::to_owned) else {
                continue;
            };
            if let Some(ref filt) = req.bucket_filter {
                if !filt.trim().is_empty() && filt.trim() != bucket {
                    continue;
                }
            }
            let mut files = Vec::new();
            collect_files(&bpath, &bpath, &mut files);
            if !dry_run {
                let mk_resp = self
                    .proxy_s3(
                        &Request {
                            method: "PUT".into(),
                            target: format!("/v1/storage/s3/{bucket}"),
                            headers: passthrough.clone(),
                            body: vec![],
                        },
                        &bucket,
                    )
                    .await;
                if mk_resp.status >= 400 && mk_resp.status != 409 {
                    errors.push(format!("create bucket {bucket}: HTTP {}", mk_resp.status));
                    continue;
                }
            }
            buckets += 1;
            for (rel_key, full_path) in files {
                let Ok(data) = std::fs::read(&full_path) else {
                    errors.push(format!("read {}", full_path.display()));
                    continue;
                };
                let sz = data.len() as u64;
                if dry_run {
                    objects += 1;
                    bytes_total += sz;
                    continue;
                }
                let mut h = Sha256::new();
                h.update(&data);
                let mut sha_hex = String::with_capacity(64);
                for b in h.finalize() {
                    use std::fmt::Write;
                    let _ = write!(&mut sha_hex, "{b:02x}");
                }
                let mut hdrs = passthrough.clone();
                hdrs.push(("x-amz-content-sha256".into(), sha_hex));
                let s3_path = format!("{bucket}/{rel_key}");
                let put_resp = self
                    .proxy_s3(
                        &Request {
                            method: "PUT".into(),
                            target: format!("/v1/storage/s3/{s3_path}"),
                            headers: hdrs,
                            body: data,
                        },
                        &s3_path,
                    )
                    .await;
                if put_resp.status < 300 {
                    objects += 1;
                    bytes_total += sz;
                } else {
                    errors.push(format!("PUT {s3_path}: HTTP {}", put_resp.status));
                }
            }
        }

        let plan = self.mesh.placement_plan();
        self.ledger.record(
            who,
            "storage.restore",
            &format!("buckets={buckets} objects={objects} bytes={bytes_total} rep={}", plan.replication_policy),
        );
        Response::json(
            if errors.is_empty() { 200 } else { 207 },
            &json!({
                "ok": errors.is_empty(),
                "dry_run": dry_run,
                "buckets_restored": buckets,
                "objects_restored": objects,
                "bytes_restored": bytes_total,
                "replication_policy": plan.replication_policy,
                "writable_racks": plan.writable_racks,
                "errors": errors,
            }),
        )
    }
}

fn collect_files(base: &Path, cur: &Path, out: &mut Vec<(String, PathBuf)>) {
    let Ok(rd) = std::fs::read_dir(cur) else { return };
    for entry in rd.flatten() {
        let p = entry.path();
        if p.is_dir() {
            collect_files(base, &p, out);
        } else if p.is_file() {
            if let Ok(rel) = p.strip_prefix(base) {
                let key = rel
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
                    .join("/");
                out.push((key, p));
            }
        }
    }
}

async fn forward_http1(
    endpoint: &str,
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> io::Result<Response> {
    let mut conn = tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(endpoint))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "s3 dial timeout"))??;

    let mut req_head = format!(
        "{method} {path} HTTP/1.1\r\nHost: {endpoint}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        if !k.eq_ignore_ascii_case("host")
            && !k.eq_ignore_ascii_case("connection")
            && !k.eq_ignore_ascii_case("content-length")
            && !k.contains(['\r', '\n'])
            && !v.contains(['\r', '\n'])
        {
            req_head.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    req_head.push_str("\r\n");
    conn.write_all(req_head.as_bytes()).await?;
    if !body.is_empty() {
        conn.write_all(body).await?;
    }
    conn.flush().await?;

    let mut raw = Vec::with_capacity(4096);
    tokio::time::timeout(Duration::from_secs(15), conn.read_to_end(&mut raw))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "s3 read timeout"))??;

    let Some(split) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "malformed S3 HTTP reply"));
    };
    let head_str = std::str::from_utf8(&raw[..split])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid S3 header utf8"))?;
    let mut lines = head_str.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(502);
    let mut out_headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kn = k.trim();
            if !kn.eq_ignore_ascii_case("transfer-encoding")
                && !kn.eq_ignore_ascii_case("connection")
                && !kn.eq_ignore_ascii_case("content-length")
            {
                out_headers.push((kn.to_string(), v.trim().to_string()));
            }
        }
    }
    Ok(Response {
        status,
        headers: out_headers,
        body: raw[split + 4..].to_vec(),
    })
}

pub struct StorageSub {
    pub core: Arc<StorageCore>,
}

impl Subsystem for StorageSub {
    fn name(&self) -> &'static str {
        "storage"
    }
    fn prefix(&self) -> &'static str {
        "/v1/storage"
    }
    fn resident(&self) -> bool {
        true
    }
    fn start(&self) -> Fut<'_, io::Result<()>> {
        Box::pin(async { Ok(()) })
    }
    fn frame<'a>(&'a self, who: &'a str, req: Request) -> Fut<'a, io::Result<Reply>> {
        Box::pin(async move { Ok(Reply::Whole(self.core.handle(who, req).await)) })
    }
    fn stop(&self) -> Fut<'_, ()> {
        Box::pin(async move {
            self.core.stopped.store(true, Ordering::SeqCst);
            let _ = self.core.down("hanzod").await;
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mesh::MeshConfig;
    use std::net::{IpAddr, Ipv4Addr};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn smart_s3_proxy_fails_over_from_dead_primary_to_healthy_mesh_replica() {
        // Spawn a healthy replica S3 mock server.
        let replica = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let replica_addr = replica.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = replica.accept().await {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await;
                let body = b"mesh-redundant-object-bytes";
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                );
                let _ = s.write_all(head.as_bytes()).await;
                let _ = s.write_all(body).await;
            }
        });

        // Dead local primary port (bound then immediately dropped).
        let dead_port = {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            l.local_addr().unwrap().port()
        };

        let dir = tempfile::tempdir().unwrap();
        let ledger = Arc::new(Ledger::open(dir.path().join("ledger")));
        let fabric = MeshFabric::new(
            MeshConfig {
                bind_addr: "127.0.0.1:0".parse().unwrap(),
                advertise_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                datacenter: "dc1".into(),
                min_free_bytes: 1024,
                secret: None,
                seed_peers: vec![],
                udp_broadcast: false,
            },
            ledger.clone(),
        );

        // Local S3 gateway is dead, peer S3 gateway is alive!
        fabric.set_local_s3(Some(S3NodeAdvertise {
            gateway_addr: format!("127.0.0.1:{dead_port}"),
            master_addr: None,
            filer_addr: None,
            volume_addr: None,
            writable: true,
            free_bytes: 50 * 1024 * 1024 * 1024,
            total_bytes: 100 * 1024 * 1024 * 1024,
            recommended_volumes: 4,
        }));
        let mut peer_card = fabric.self_card();
        peer_card.node_id = "peer-van-node-99999999".into();
        peer_card.rack = "van-rack".into();
        peer_card.mesh_addr = "127.0.0.1:39999".into();
        peer_card.s3 = Some(S3NodeAdvertise {
            gateway_addr: replica_addr.clone(),
            master_addr: None,
            filer_addr: None,
            volume_addr: None,
            writable: true,
            free_bytes: 500 * 1024 * 1024 * 1024,
            total_bytes: 1000 * 1024 * 1024 * 1024,
            recommended_volumes: 32,
        });
        assert!(fabric.ingest_card(peer_card, Some(1.5)));

        let storage = StorageCore::new(fabric, ledger);
        let resp = storage
            .proxy_s3(
                &Request {
                    method: "GET".into(),
                    target: "/v1/storage/s3/artifacts/model.safetensors".into(),
                    headers: vec![],
                    body: vec![],
                },
                "artifacts/model.safetensors",
            )
            .await;

        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"mesh-redundant-object-bytes");
        assert!(resp
            .headers
            .iter()
            .any(|(k, v)| k == "x-hanzo-s3-node" && v == &replica_addr));
        assert!(resp
            .headers
            .iter()
            .any(|(k, v)| k == "x-hanzo-s3-replication" && v == "010"));
        assert!(storage.failovers.load(Ordering::Relaxed) >= 1);
    }

    #[tokio::test]
    async fn restore_from_dir_loads_backup_tree_into_decentralized_s3() {
        let received = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let sink = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sink_addr = sink.local_addr().unwrap().to_string();
        let rec_clone = Arc::clone(&received);
        tokio::spawn(async move {
            for _ in 0..3 {
                if let Ok((mut s, _)) = sink.accept().await {
                    let mut buf = [0u8; 2048];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let first = String::from_utf8_lossy(&buf[..n])
                        .lines()
                        .next()
                        .unwrap_or("")
                        .to_string();
                    rec_clone.lock().unwrap().push(first);
                    let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").await;
                }
            }
        });

        let backup = tempfile::tempdir().unwrap();
        let bdir = backup.path().join("hanzo-backups").join("sql");
        std::fs::create_dir_all(&bdir).unwrap();
        std::fs::write(bdir.join("cloud.dump"), b"pgdump-bytes").unwrap();
        std::fs::write(bdir.join("manifest.json"), b"{\"ok\":true}").unwrap();

        let dir = tempfile::tempdir().unwrap();
        let ledger = Arc::new(Ledger::open(dir.path().join("ledger")));
        let fabric = MeshFabric::new(
            MeshConfig {
                bind_addr: "127.0.0.1:0".parse().unwrap(),
                advertise_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                datacenter: "dc1".into(),
                min_free_bytes: 1024,
                secret: None,
                seed_peers: vec![],
                udp_broadcast: false,
            },
            ledger.clone(),
        );
        fabric.set_local_s3(Some(S3NodeAdvertise {
            gateway_addr: sink_addr,
            master_addr: None,
            filer_addr: None,
            volume_addr: None,
            writable: true,
            free_bytes: 100 * 1024 * 1024 * 1024,
            total_bytes: 200 * 1024 * 1024 * 1024,
            recommended_volumes: 8,
        }));

        let storage = StorageCore::new(fabric, ledger);
        let resp = storage
            .restore_from_dir(
                "admin",
                StorageRestoreReq {
                    source_dir: backup.path().display().to_string(),
                    bucket_filter: None,
                    dry_run: Some(false),
                },
                &[],
            )
            .await;
        assert_eq!(resp.status, 200);
        let v: Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["buckets_restored"], 1);
        assert_eq!(v["objects_restored"], 2);
        assert_eq!(received.lock().unwrap().len(), 3);
    }

    #[test]
    fn lab_backup_role_isolates_single_node_s3_with_000_and_auth() {
        let req = StorageUpReq {
            role: Some("lab-backup".into()),
            s3_config: Some("/Users/a/.hanzo/data/s3/s3-config.json".into()),
            min_free_gib: Some(150),
            rack: Some("isis-lab".into()),
            ..StorageUpReq::default()
        };
        let peers = vec![
            "10.0.0.19:9333".into(),
            "10.0.0.57:9333".into(),
            "10.0.0.235:9333".into(),
        ];
        let (args, rack, rep) = build_s3_server_args(
            &req,
            Path::new("/Users/a/.hanzo/data/s3"),
            "10.0.0.31",
            "0.0.0.0",
            "hanzo-mesh",
            "dbc-6deea1fd",
            "020",
            &peers,
            5,
            80,
        );
        assert_eq!(rack, "isis-lab");
        assert_eq!(rep, "000");
        assert!(args.iter().any(|a| a == "-dataCenter=hanzo-lab"));
        assert!(args.iter().any(|a| a == "-filer.filerGroup=hanzo-lab"));
        assert!(args.iter().any(|a| a == "-master.defaultReplication=000"));
        assert!(args.iter().any(|a| a == "-volume.minFreeSpace=150GiB"));
        assert!(args.iter().any(|a| a == "-s3.config=/Users/a/.hanzo/data/s3/s3-config.json"));
        // Must NEVER join production Raft peers in lab-backup role.
        assert!(!args.iter().any(|a| a.starts_with("-master.peers=")));
    }
}

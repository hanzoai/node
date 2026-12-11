// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! `/v1/ha`: Pure native Rust Hanzo HA Quasar+ZAP consensus subsystem with
//! pluggable `StorageBackend` trait (`quasar` default, `base` reserved) and
//! etcd v3 gRPC adapter (`kine`) for Kubernetes / k3s. Zero Go FFI.

pub mod backend;
pub mod cluster;
pub mod etcd_proto;
pub mod kine;
pub mod lease_coordinator;
pub mod proxy;
pub mod store;
pub mod zapdb_store;
pub mod wal;
pub mod zap;

use crate::ha::backend::{BackendKind, BackendStatus, StorageBackend};
use crate::ha::cluster::{parse_quasar_dsn, QuasarBackend};
use crate::ha::kine::{KineAdapter, KineServerHandle};
use crate::ha::lease_coordinator::{LeaseCoordinatorConfig, LeaseCoordinatorHandle};
use crate::ha::proxy::{HaProxyHandle, ProxyConfig};
use crate::ledger::Ledger;
use crate::paths;
use crate::table::{Fut, Reply, Subsystem};
use crate::zap::{Request, Response};
use serde_json::{json, Value};
use std::io;
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;
use tokio::sync::{Mutex as AsyncMutex, Notify};

pub const NATIVE_RUST_VERSION: &str = "hanzo-ha-rust-0.6.2";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HaConfig {
    pub disabled: bool,
    pub backend: BackendKind,
    pub adapter: String,
    pub node_id: String,
    pub listen_addr: String,
    pub metrics_addr: String,
    pub data_dir: PathBuf,
    pub quasar_listen: String,
    pub quasar_advertise: String,
    pub peers: String,
    pub quorum: u32,
    pub heartbeat_interval: String,
    pub lease_timeout: String,
    pub rpc_timeout: String,
    pub sync_writes: Option<bool>,
    pub endpoint_override: Option<String>,
    pub proxy: ProxyConfig,
}

impl HaConfig {
    pub fn load() -> Self {
        let raw = std::fs::read(paths::data().join("hanzod.json"))
            .ok()
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
            .unwrap_or_default();
        let json_cfg = raw
            .get("ha")
            .or_else(|| raw.get("kine"))
            .cloned()
            .unwrap_or_default();
        Self::from_sources(&json_cfg, |k| std::env::var(k).ok())
    }

    pub fn from_sources<F>(json_cfg: &Value, env_fn: F) -> Self
    where
        F: Fn(&str) -> Option<String>,
    {
        let str_opt = |keys: &[&str], json_key: &str| -> Option<String> {
            for k in keys {
                if let Some(v) = env_fn(k) {
                    let t = v.trim().to_string();
                    if !t.is_empty() {
                        return Some(t);
                    }
                }
            }
            json_cfg
                .get(json_key)
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        };

        let disabled = if let Some(v) = str_opt(&["HANZO_HA_ENABLED"], "enabled") {
            matches!(v.to_ascii_lowercase().as_str(), "0" | "false" | "no")
        } else {
            str_opt(&["HANZO_HA_DISABLE", "HANZO_KINE_DISABLE"], "disabled")
                .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
                .unwrap_or_else(|| {
                    json_cfg
                        .get("disabled")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false)
                })
        };

        let backend_raw =
            str_opt(&["HANZO_HA_BACKEND"], "backend").unwrap_or_else(|| "quasar".to_string());
        let backend = BackendKind::parse(&backend_raw).unwrap_or(BackendKind::Quasar);

        let adapter =
            str_opt(&["HANZO_HA_ADAPTER"], "adapter").unwrap_or_else(|| "kine".to_string());
        let peers = str_opt(&["HANZO_HA_PEERS", "HANZO_KINE_PEERS"], "peers").unwrap_or_default();
        let clustered = !peers.is_empty();

        let default_node_id = std::env::var("HOSTNAME")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "local".to_string());
        let node_id = str_opt(&["HANZO_HA_NODE_ID", "HANZO_KINE_NODE_ID"], "node_id")
            .unwrap_or(default_node_id);

        let listen_addr = str_opt(
            &[
                "HANZO_HA_LISTEN_ADDRESS",
                "HANZO_HA_LISTEN",
                "HANZO_KINE_LISTEN",
            ],
            "listen",
        )
        .unwrap_or_else(|| {
            if clustered {
                "0.0.0.0:2379".to_string()
            } else {
                "127.0.0.1:2379".to_string()
            }
        });

        let metrics_addr = str_opt(
            &[
                "HANZO_HA_METRICS_BIND_ADDRESS",
                "HANZO_HA_METRICS",
                "HANZO_KINE_METRICS",
            ],
            "metrics",
        )
        .unwrap_or_else(|| "127.0.0.1:2381".to_string());

        let data_dir = str_opt(&["HANZO_HA_DATA_DIR", "HANZO_KINE_DATA_DIR"], "data_dir")
            .map(PathBuf::from)
            .unwrap_or_else(|| paths::data().join("ha"));

        let quasar_listen = str_opt(
            &["HANZO_HA_QUASAR_LISTEN", "HANZO_KINE_QUASAR_LISTEN"],
            "quasar_listen",
        )
        .unwrap_or_else(|| {
            if clustered {
                "0.0.0.0:2380".to_string()
            } else {
                String::new()
            }
        });

        let quasar_advertise = str_opt(
            &["HANZO_HA_ADVERTISE", "HANZO_KINE_ADVERTISE"],
            "advertise",
        )
        .unwrap_or_default();

        let quorum = str_opt(&["HANZO_HA_QUORUM", "HANZO_KINE_QUORUM"], "quorum")
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or_else(|| {
                if clustered {
                    let n = peers
                        .split(',')
                        .filter(|p| !p.trim().is_empty())
                        .count() as u32;
                    (n / 2) + 1
                } else {
                    1
                }
            });

        let heartbeat_interval = str_opt(
            &[
                "HANZO_HA_HEARTBEAT_INTERVAL",
                "HANZO_KINE_HEARTBEAT_INTERVAL",
            ],
            "heartbeat_interval",
        )
        .unwrap_or_else(|| "500ms".to_string());

        let lease_timeout = str_opt(
            &["HANZO_HA_LEASE_TIMEOUT", "HANZO_KINE_LEASE_TIMEOUT"],
            "lease_timeout",
        )
        .unwrap_or_else(|| "15s".to_string());

        let rpc_timeout = str_opt(
            &["HANZO_HA_RPC_TIMEOUT", "HANZO_KINE_RPC_TIMEOUT"],
            "rpc_timeout",
        )
        .unwrap_or_else(|| "15s".to_string());

        let sync_writes = str_opt(&["HANZO_HA_SYNC", "HANZO_KINE_SYNC"], "sync")
            .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"));

        let endpoint_override = str_opt(&["HANZO_HA_ENDPOINT", "HANZO_KINE_ENDPOINT"], "endpoint");
        let (node_id, quasar_listen, peers, quorum) = if let Some(ref ep) = endpoint_override {
            if let Ok(parsed) = parse_quasar_dsn(ep) {
                let p_str = parsed
                    .peers
                    .iter()
                    .map(|p| format!("{}@{}", p.id, p.addr))
                    .collect::<Vec<_>>()
                    .join(",");
                (
                    if parsed.node_id.is_empty() { node_id } else { parsed.node_id },
                    if parsed.listen_addr.is_empty() { quasar_listen } else { parsed.listen_addr },
                    if p_str.is_empty() { peers } else { p_str },
                    parsed.quorum as u32,
                )
            } else {
                (node_id, quasar_listen, peers, quorum)
            }
        } else {
            (node_id, quasar_listen, peers, quorum)
        };

        let proxy = ProxyConfig::from_sources(json_cfg, &node_id, &env_fn);

        Self {
            disabled,
            backend,
            adapter,
            node_id,
            listen_addr,
            metrics_addr,
            data_dir,
            quasar_listen,
            quasar_advertise,
            peers,
            quorum,
            heartbeat_interval,
            lease_timeout,
            rpc_timeout,
            sync_writes,
            endpoint_override,
            proxy,
        }
    }

    pub fn client_endpoint(&self) -> String {
        if let Some(ep) = &self.endpoint_override {
            return ep.clone();
        }
        let mut params = vec![format!("node-id={}", self.node_id)];
        if !self.quasar_listen.is_empty() {
            params.push(format!("listen={}", self.quasar_listen));
        }
        if !self.quasar_advertise.is_empty() {
            params.push(format!("advertise={}", self.quasar_advertise));
        }
        if !self.peers.is_empty() {
            params.push(format!("peers={}", self.peers));
            params.push(format!("quorum={}", self.quorum));
            params.push(format!("heartbeat-interval={}", self.heartbeat_interval));
            params.push(format!("lease-timeout={}", self.lease_timeout));
            params.push(format!("rpc-timeout={}", self.rpc_timeout));
        }
        if let Some(sync) = self.sync_writes {
            params.push(format!("sync={sync}"));
        }
        format!(
            "quasar://{}?{}",
            self.data_dir.display(),
            params.join("&")
        )
    }

    pub fn probe_addr(&self) -> SocketAddr {
        let normalized = self
            .listen_addr
            .replace("0.0.0.0:", "127.0.0.1:")
            .replace("[::]:", "127.0.0.1:");
        normalized
            .parse()
            .unwrap_or_else(|_| SocketAddr::from(([127, 0, 0, 1], 2379)))
    }
}

struct DedicatedHaRuntime(Option<tokio::runtime::Runtime>);

impl DedicatedHaRuntime {
    fn take(&mut self) -> Option<tokio::runtime::Runtime> {
        self.0.take()
    }
}

impl Drop for DedicatedHaRuntime {
    fn drop(&mut self) {
        if let Some(rt) = self.0.take() {
            rt.shutdown_background();
        }
    }
}

struct RunningHa {
    backend: Arc<dyn StorageBackend>,
    server: KineServerHandle,
    lease_coord: Option<LeaseCoordinatorHandle>,
    #[allow(dead_code)]
    ha_handle: tokio::runtime::Handle,
    dedicated_rt: DedicatedHaRuntime,
}

pub struct Ha {
    ledger: Arc<Ledger>,
    cfg: HaConfig,
    running_flag: AtomicBool,
    shutdown_flag: AtomicBool,
    shutdown_notify: Notify,
    mode: StdMutex<String>,
    last_error: StdMutex<Option<String>>,
    backend_ref: StdMutex<Option<Arc<dyn StorageBackend>>>,
    runtime: AsyncMutex<Option<RunningHa>>,
    proxy_handle: StdMutex<Option<Arc<HaProxyHandle>>>,
    proxy_mode: StdMutex<String>,
    proxy_last_error: StdMutex<Option<String>>,
}

impl Ha {
    pub fn new(ledger: Arc<Ledger>) -> Arc<Self> {
        Self::with_config(ledger, HaConfig::load())
    }

    pub fn with_config(ledger: Arc<Ledger>, cfg: HaConfig) -> Arc<Self> {
        let initial_mode = if cfg.disabled { "disabled" } else { "idle" };
        let initial_proxy_mode = if cfg.disabled || !cfg.proxy.enabled {
            "disabled"
        } else {
            "idle"
        };
        Arc::new(Self {
            ledger,
            cfg,
            running_flag: AtomicBool::new(false),
            shutdown_flag: AtomicBool::new(false),
            shutdown_notify: Notify::new(),
            mode: StdMutex::new(initial_mode.to_string()),
            last_error: StdMutex::new(None),
            backend_ref: StdMutex::new(None),
            runtime: AsyncMutex::new(None),
            proxy_handle: StdMutex::new(None),
            proxy_mode: StdMutex::new(initial_proxy_mode.to_string()),
            proxy_last_error: StdMutex::new(None),
        })
    }

    async fn probe_addr_open(addr: SocketAddr) -> bool {
        tokio::time::timeout(
            Duration::from_millis(250),
            tokio::net::TcpStream::connect(addr),
        )
        .await
        .is_ok_and(|res| res.is_ok())
    }

    fn probe_addr_open_sync(addr: SocketAddr) -> bool {
        TcpStream::connect_timeout(&addr, Duration::from_millis(100)).is_ok()
    }

    pub fn is_native_running(&self) -> bool {
        self.running_flag.load(Ordering::Acquire)
    }

    pub async fn ensure_running(&self) -> io::Result<bool> {
        if self.cfg.disabled {
            *self.mode.lock().unwrap() = "disabled".into();
            return Ok(false);
        }
        if self.is_native_running() {
            return Ok(true);
        }

        let mut rt = self.runtime.lock().await;
        if rt.is_some() {
            return Ok(true);
        }

        if Self::probe_addr_open(self.cfg.probe_addr()).await {
            *self.mode.lock().unwrap() = "external".into();
            return Ok(true);
        }

        *self.mode.lock().unwrap() = "starting".into();

        if self.cfg.backend == BackendKind::Base {
            let msg = "HANZO_HA_BACKEND=base is gated until Hanzo Base passes the StorageBackend conformance suite".to_string();
            *self.last_error.lock().unwrap() = Some(msg.clone());
            *self.mode.lock().unwrap() = "error".into();
            return Err(io::Error::new(io::ErrorKind::Unsupported, msg));
        }

        let dsn = self.cfg.client_endpoint();
        let qcfg = parse_quasar_dsn(&dsn).map_err(|e| {
            *self.last_error.lock().unwrap() = Some(e.clone());
            *self.mode.lock().unwrap() = "error".into();
            io::Error::new(io::ErrorKind::InvalidInput, e)
        })?;

        // Run Quasar consensus + etcd v3 gRPC + metrics on a dedicated isolated Tokio
        // runtime so blocking I/O in other hanzod subsystems can never starve HA.
        let ha_rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .thread_name("hanzo-ha-rt")
            .enable_all()
            .build()
            .map_err(|e| {
                let msg = format!("ha runtime: {e}");
                *self.last_error.lock().unwrap() = Some(msg.clone());
                *self.mode.lock().unwrap() = "error".into();
                io::Error::other(msg)
            })?;
        let ha_handle = ha_rt.handle().clone();
        let listen_addr = self.cfg.listen_addr.clone();
        let metrics_addr = self.cfg.metrics_addr.clone();

        let boot_res: Result<(Arc<dyn StorageBackend>, KineServerHandle), String> = ha_handle
            .spawn(async move {
                let quasar = QuasarBackend::open(qcfg).await.map_err(|e| e.to_string())?;
                let backend: Arc<dyn StorageBackend> = Arc::new(quasar);
                if let Err(e) = backend.start().await {
                    backend.stop().await;
                    return Err(e.to_string());
                }
                let adapter = KineAdapter::new(Arc::clone(&backend));
                let server = match adapter.serve(&listen_addr, &metrics_addr).await {
                    Ok(h) => h,
                    Err(e) => {
                        backend.stop().await;
                        return Err(e);
                    }
                };
                Ok((backend, server))
            })
            .await
            .map_err(|e| format!("ha boot join: {e}"))
            .and_then(|r| r);

        let (backend, server) = match boot_res {
            Ok(pair) => pair,
            Err(msg) => {
                let _ = tokio::task::spawn_blocking(move || {
                    ha_rt.shutdown_timeout(Duration::from_secs(1));
                })
                .await;
                *self.last_error.lock().unwrap() = Some(msg.clone());
                *self.mode.lock().unwrap() = "error".into();
                return Err(io::Error::other(msg));
            }
        };

        let lease_coord = if std::env::var("HANZO_HA_LEASE_COORDINATOR")
            .map(|v| v != "0" && !v.eq_ignore_ascii_case("false"))
            .unwrap_or(true)
        {
            let lcfg = LeaseCoordinatorConfig::from_env(&self.cfg.node_id);
            Some(LeaseCoordinatorHandle::start(
                lcfg,
                Arc::clone(&backend),
                &ha_handle,
            ))
        } else {
            None
        };

        *self.backend_ref.lock().unwrap() = Some(Arc::clone(&backend));
        *rt = Some(RunningHa {
            backend,
            server,
            lease_coord,
            ha_handle,
            dedicated_rt: DedicatedHaRuntime(Some(ha_rt)),
        });
        drop(rt);
        self.running_flag.store(true, Ordering::Release);
        *self.mode.lock().unwrap() = "native-rust".into();
        *self.last_error.lock().unwrap() = None;
        self.ledger
            .record("hanzod", "ha.start", &format!("native-rust {}", dsn));
        if self.cfg.proxy.enabled {
            if let Err(e) = self.ensure_proxy_running().await {
                eprintln!("hanzod: native-rust ha-proxy start deferred: {e}");
            }
        }
        Ok(true)
    }

    pub fn is_proxy_running(&self) -> bool {
        self.proxy_handle
            .lock()
            .unwrap()
            .as_ref()
            .map(|h| h.is_running())
            .unwrap_or(false)
    }

    pub async fn ensure_proxy_running(&self) -> io::Result<bool> {
        if self.cfg.disabled || !self.cfg.proxy.enabled || self.shutdown_flag.load(Ordering::Acquire) {
            *self.proxy_mode.lock().unwrap() = "disabled".into();
            return Ok(false);
        }
        if self.is_proxy_running() {
            *self.proxy_mode.lock().unwrap() = "native-rust".into();
            return Ok(true);
        }
        if let Some(addr) = self.cfg.proxy.probe_addr() {
            if proxy::probe_addr_open(addr) {
                *self.proxy_mode.lock().unwrap() = "external".into();
                *self.proxy_last_error.lock().unwrap() = None;
                return Ok(true);
            }
        }
        let backend = {
            let rt = self.runtime.lock().await;
            let Some(ref running) = *rt else {
                return Ok(false);
            };
            Arc::clone(&running.backend)
        };
        let pcfg = self.cfg.proxy.clone();
        // HaProxyHandle::start creates and owns its own isolated `hanzo-ha-proxy-rt`
        // Tokio runtime so proxy listeners never share worker threads with `hanzo-ha-rt`.
        let res = HaProxyHandle::start(pcfg, backend).await;

        match res {
            Ok(handle) => {
                *self.proxy_handle.lock().unwrap() = Some(handle);
                *self.proxy_mode.lock().unwrap() = "native-rust".into();
                *self.proxy_last_error.lock().unwrap() = None;
                self.ledger
                    .record("hanzod", "ha.proxy.start", &self.cfg.node_id);
                Ok(true)
            }
            Err(e) => {
                *self.proxy_mode.lock().unwrap() = "error".into();
                *self.proxy_last_error.lock().unwrap() = Some(e.to_string());
                Err(e)
            }
        }
    }

    pub fn retry_backoff_with_jitter(attempt: u32, jitter_seed: u32) -> Duration {
        // Exponential backoff: 500ms, 1s, 2s, 4s, 8s, 16s, capped at 30s,
        // with deterministic +/-25% jitter to prevent synchronized peer storms.
        let shift = attempt.min(6);
        let base_ms = (500u64 << shift).min(30_000);
        let span = (base_ms / 2).max(1); // +/-25% = 50% total span
        let offset = (jitter_seed as u64) % span;
        let min_ms = base_ms.saturating_sub(base_ms / 4);
        Duration::from_millis(min_ms + offset)
    }

    pub fn spawn_supervisor(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let this = Arc::clone(self);
        tokio::spawn(async move {
            if this.cfg.disabled {
                return;
            }
            let mut consecutive_failures: u32 = 0;
            loop {
                if this.shutdown_flag.load(Ordering::Acquire) {
                    return;
                }
                let sleep_dur = if !this.is_native_running() {
                    match this.ensure_running().await {
                        Ok(_) => {
                            consecutive_failures = 0;
                            Duration::from_secs(5)
                        }
                        Err(e) => {
                            let seed = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .map(|d| d.subsec_nanos())
                                .unwrap_or(consecutive_failures);
                            let wait = Self::retry_backoff_with_jitter(consecutive_failures, seed);
                            consecutive_failures = consecutive_failures.saturating_add(1);
                            crate::proc::rate_limited_eprintln(
                                "ha.supervisor",
                                &format!(
                                    "hanzod ha supervisor: {e} (attempt {consecutive_failures}, retry in {}ms)",
                                    wait.as_millis()
                                ),
                            );
                            wait
                        }
                    }
                } else {
                    consecutive_failures = 0;
                    if this.cfg.proxy.enabled && !this.is_proxy_running() {
                        if let Err(e) = this.ensure_proxy_running().await {
                            eprintln!("hanzod ha-proxy supervisor: {e}");
                        }
                    }
                    Duration::from_secs(5)
                };
                if this.shutdown_flag.load(Ordering::Acquire) {
                    return;
                }
                let notified = this.shutdown_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if this.shutdown_flag.load(Ordering::Acquire) {
                    return;
                }
                tokio::select! {
                    _ = notified => return,
                    _ = tokio::time::sleep(sleep_dur) => {}
                }
            }
        })
    }

    pub async fn stop_embedded(&self) {
        self.shutdown_flag.store(true, Ordering::SeqCst);
        self.shutdown_notify.notify_waiters();
        let proxy = self.proxy_handle.lock().unwrap().take();
        if let Some(proxy) = proxy {
            proxy
                .stop_graceful(Duration::from_secs(self.cfg.proxy.drain_timeout_secs))
                .await;
            self.ledger
                .record("hanzod", "ha.proxy.stop", &self.cfg.node_id);
        }
        *self.proxy_mode.lock().unwrap() = "stopped".into();
        self.running_flag.store(false, Ordering::SeqCst);
        *self.backend_ref.lock().unwrap() = None;
        let running = match tokio::time::timeout(Duration::from_secs(2), self.runtime.lock()).await {
            Ok(mut guard) => guard.take(),
            Err(_) => None,
        };
        if let Some(mut r) = running {
            if let Some(lc) = r.lease_coord.take() {
                lc.stop();
            }
            if let Some(ha_rt) = r.dedicated_rt.take() {
                let server = r.server;
                let backend = r.backend;
                let stop_fut = ha_rt.handle().spawn(async move {
                    let _ = tokio::time::timeout(Duration::from_secs(2), server.stop()).await;
                    let _ = tokio::time::timeout(Duration::from_secs(2), backend.stop()).await;
                });
                let _ = tokio::time::timeout(Duration::from_secs(4), stop_fut).await;
                let _ = tokio::task::spawn_blocking(move || {
                    ha_rt.shutdown_timeout(Duration::from_millis(200));
                })
                .await;
            } else {
                let _ = tokio::time::timeout(Duration::from_secs(2), r.server.stop()).await;
                let _ = tokio::time::timeout(Duration::from_secs(2), r.backend.stop()).await;
            }
            self.ledger
                .record("hanzod", "ha.stop", &self.cfg.client_endpoint());
        }
        *self.mode.lock().unwrap() = "stopped".into();
    }

    #[cfg(test)]
    async fn ha_runtime_handle(&self) -> Option<tokio::runtime::Handle> {
        self.runtime
            .lock()
            .await
            .as_ref()
            .map(|r| r.ha_handle.clone())
    }

    pub fn proxy_status(&self) -> Value {
        let native = self.is_proxy_running();
        let detail = self
            .proxy_handle
            .lock()
            .unwrap()
            .as_ref()
            .map(|h| h.status_detail());
        let open = native
            || self
                .cfg
                .proxy
                .probe_addr()
                .map(proxy::probe_addr_open)
                .unwrap_or(false);
        let mode = if self.cfg.disabled || !self.cfg.proxy.enabled {
            "disabled".to_string()
        } else if native {
            "native-rust".to_string()
        } else if open {
            "external".to_string()
        } else {
            self.proxy_mode.lock().unwrap().clone()
        };
        json!({
            "ok": true,
            "enabled": self.cfg.proxy.enabled,
            "running": open,
            "mode": mode,
            "last_error": self.proxy_last_error.lock().unwrap().clone(),
            "detail": detail,
        })
    }

    pub fn status(&self) -> Value {
        let native = self.is_native_running();
        let open = native || Self::probe_addr_open_sync(self.cfg.probe_addr());
        let mode = if self.cfg.disabled {
            "disabled".to_string()
        } else if native {
            "native-rust".to_string()
        } else if open {
            "external".to_string()
        } else {
            self.mode.lock().unwrap().clone()
        };
        let bstat: BackendStatus = self
            .backend_ref
            .lock()
            .unwrap()
            .as_ref()
            .map(|b| b.status())
            .unwrap_or_default();

        json!({
            "ok": true,
            "running": open,
            "mode": mode,
            "backend": self.cfg.backend.as_str(),
            "storage_engine": if bstat.storage_engine.is_empty() {
                self.cfg.backend.storage_engine().to_string()
            } else {
                bstat.storage_engine
            },
            "adapter": self.cfg.adapter,
            "version": NATIVE_RUST_VERSION,
            "node_id": if bstat.node_id.is_empty() { self.cfg.node_id.clone() } else { bstat.node_id },
            "writer_id": bstat.writer_id,
            "has_quorum": bstat.has_quorum,
            "term": bstat.term,
            "current_revision": bstat.current_revision,
            "compact_revision": bstat.compact_revision,
            "alive_peers": bstat.alive_peers,
            "db_size": bstat.db_size,
            "listen": self.cfg.listen_addr,
            "metrics": self.cfg.metrics_addr,
            "quasar_listen": self.cfg.quasar_listen,
            "peers": self.cfg.peers,
            "quorum": self.cfg.quorum,
            "last_error": self.last_error.lock().unwrap().clone(),
            "proxy": self.proxy_status(),
        })
    }
}

impl Subsystem for Ha {
    fn name(&self) -> &'static str {
        "ha"
    }

    fn prefix(&self) -> &'static str {
        "/v1/ha"
    }

    fn resident(&self) -> bool {
        true
    }

    fn start(&self) -> Fut<'_, io::Result<()>> {
        Box::pin(async {
            let _ = self.ensure_running().await?;
            Ok(())
        })
    }

    fn frame<'a>(&'a self, _who: &'a str, req: Request) -> Fut<'a, io::Result<Reply>> {
        Box::pin(async move {
            let path = req.target.split('?').next().unwrap_or(&req.target);
            match (req.method.as_str(), path) {
                ("GET", "/v1/ha") | ("GET", "/v1/ha/health") => {
                    Ok(Reply::Whole(Response::json(200, &self.status())))
                }
                ("GET", "/v1/ha/proxy") => {
                    Ok(Reply::Whole(Response::json(200, &self.proxy_status())))
                }
                _ => Ok(Reply::Whole(Response::error(404, "not found"))),
            }
        })
    }

    fn stop(&self) -> Fut<'_, ()> {
        Box::pin(async move {
            self.stop_embedded().await;
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ha::backend::{run_conformance_suite, StorageBackend};
    use crate::ha::cluster::{PeerInfo, QuasarConfig};
    use crate::ha::etcd_proto::{
        CompactionRequest, CompactionResponse, Compare, CompareTargetUnion, DeleteRangeRequest,
        HealthCheckRequest, HealthCheckResponse, LeaseGrantRequest, LeaseGrantResponse,
        MemberListRequest, MemberListResponse, PutRequest, PutResponse, RangeRequest,
        RangeResponse, RequestOp, RequestOpKind, StatusRequest, StatusResponse, TxnRequest,
        TxnResponse, WatchCreateRequest, WatchProgressRequest, WatchRequest, WatchRequestUnion,
        WatchResponse, COMPARE_EQUAL, COMPARE_MOD, HEALTH_SERVING,
    };
    use crate::ha::store::MvccStore;
    use std::collections::HashMap;
    use std::net::TcpListener;
    use tokio_stream::wrappers::ReceiverStream;
    use tokio_stream::StreamExt;

    fn free_addr() -> String {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().to_string()
    }

    #[tokio::test]
    async fn watch_progress_advances_across_unrelated_prefixes() {
        let dir = tempfile::tempdir().unwrap();
        let dsn = format!("quasar://{}?node-id=prog-test&sync=false", dir.path().display());
        let qcfg = parse_quasar_dsn(&dsn).unwrap();
        let backend: Arc<dyn StorageBackend> = Arc::new(QuasarBackend::open(qcfg).await.unwrap());
        let adapter = KineAdapter::new(Arc::clone(&backend));
        let handle = adapter.serve("127.0.0.1:0", "0").await.unwrap();
        let endpoint = format!("http://{}", handle.grpc_addr);
        let ch = tonic::transport::Endpoint::from_shared(endpoint).unwrap().connect().await.unwrap();

        let mut kv_client = tonic::client::Grpc::new(ch.clone());
        let mut watch_client = tonic::client::Grpc::new(ch);

        // Open watch on /prefix-a/ with progress_notify=true
        let (req_tx, req_rx) = tokio::sync::mpsc::channel::<etcd_proto::WatchRequest>(8);
        let req_stream = tokio_stream::wrappers::ReceiverStream::new(req_rx);
        watch_client.ready().await.unwrap();
        let codec = tonic::codec::ProstCodec::<etcd_proto::WatchRequest, etcd_proto::WatchResponse>::default();
        let mut resp_stream = watch_client
            .streaming(
                tonic::Request::new(req_stream),
                tonic::codegen::http::uri::PathAndQuery::from_static("/etcdserverpb.Watch/Watch"),
                codec,
            )
            .await
            .unwrap()
            .into_inner();

        req_tx
            .send(etcd_proto::WatchRequest {
                request_union: Some(etcd_proto::WatchRequestUnion::CreateRequest(
                    etcd_proto::WatchCreateRequest {
                        key: b"/prefix-a/".to_vec(),
                        range_end: b"/prefix-a0".to_vec(),
                        progress_notify: true,
                        ..Default::default()
                    },
                )),
            })
            .await
            .unwrap();

        let created = tokio::time::timeout(Duration::from_secs(3), resp_stream.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(created.created);
        let rev_before = created.header.unwrap().revision;

        // Write to UNRELATED /prefix-b/ key
        kv_client.ready().await.unwrap();
        let put_codec = tonic::codec::ProstCodec::<etcd_proto::PutRequest, etcd_proto::PutResponse>::default();
        let put_resp = kv_client
            .unary(
                tonic::Request::new(etcd_proto::PutRequest {
                    key: b"/prefix-b/k1".to_vec(),
                    value: b"v1".to_vec(),
                    ..Default::default()
                }),
                tonic::codegen::http::uri::PathAndQuery::from_static("/etcdserverpb.KV/Put"),
                put_codec,
            )
            .await
            .unwrap()
            .into_inner();
        let rev_after = put_resp.header.unwrap().revision;
        assert!(rev_after > rev_before);

        // Request progress on the watch stream; must return >= rev_after, NOT stale rev_before
        req_tx
            .send(etcd_proto::WatchRequest {
                request_union: Some(etcd_proto::WatchRequestUnion::ProgressRequest(
                    etcd_proto::WatchProgressRequest {},
                )),
            })
            .await
            .unwrap();

        let mut got_rev = 0i64;
        for _ in 0..4 {
            let msg = tokio::time::timeout(Duration::from_secs(3), resp_stream.message())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            let r = msg.header.map_or(0, |h| h.revision);
            if r >= rev_after {
                got_rev = r;
                break;
            }
        }
        assert!(
            got_rev >= rev_after,
            "WatchProgressRequest returned stale rev {got_rev}, expected >= {rev_after}"
        );
        handle.stop().await;
    }

    #[test]
    fn config_prefers_hanzo_ha_over_legacy_kine_env() {
        let mut env = HashMap::new();
        env.insert("HANZO_HA_ENABLED", "1");
        env.insert("HANZO_HA_BACKEND", "quasar");
        env.insert("HANZO_HA_ADAPTER", "kine");
        env.insert("HANZO_HA_NODE_ID", "evo");
        env.insert("HANZO_KINE_NODE_ID", "stale");
        env.insert("HANZO_HA_LISTEN_ADDRESS", "0.0.0.0:2379");
        env.insert("HANZO_HA_METRICS_BIND_ADDRESS", "127.0.0.1:2381");
        env.insert(
            "HANZO_HA_PEERS",
            "dgx@10.0.0.19:2380,evo@10.0.0.57:2380,van@10.0.0.235:2380",
        );
        env.insert("HANZO_HA_ADVERTISE", "10.0.0.57:2380");
        env.insert("HANZO_HA_SYNC", "false");
        env.insert("HANZO_HA_DATA_DIR", "/tmp/ha-test");

        let cfg = HaConfig::from_sources(&Value::Null, |k| env.get(k).map(|v| v.to_string()));
        assert!(!cfg.disabled);
        assert_eq!(cfg.backend, BackendKind::Quasar);
        assert_eq!(cfg.node_id, "evo");
        assert_eq!(cfg.quorum, 2);
        assert_eq!(cfg.listen_addr, "0.0.0.0:2379");
        assert_eq!(cfg.metrics_addr, "127.0.0.1:2381");
        assert_eq!(cfg.sync_writes, Some(false));
    }

    #[tokio::test]
    async fn conformance_suite_quasar() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        run_conformance_suite(move || {
            let d = dir.clone();
            async move {
                let cfg = QuasarConfig {
                    data_dir: d,
                    node_id: "standalone".into(),
                    listen_addr: String::new(),
                    advertise_addr: String::new(),
                    peers: Vec::new(),
                    quorum: 1,
                    heartbeat_interval: Duration::from_millis(100),
                    lease_timeout: Duration::from_secs(2),
                    rpc_timeout: Duration::from_secs(2),
                    sync_writes: false,
                };
                let b = QuasarBackend::open(cfg).await.expect("open quasar");
                Arc::new(b)
            }
        })
        .await;
    }

    #[test]
    fn production_wal_replay() {
        let src = std::path::Path::new("/tmp/test-kine.zap.log");
        if !src.exists() {
            eprintln!("skipping production_wal_replay: /tmp/test-kine.zap.log not present");
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let dst = tmp.path().join("kine.zap.log");
        std::fs::copy(src, &dst).expect("copy test WAL");

        let store = MvccStore::open(tmp.path(), false).expect("replay production WAL");
        let (term, cur_rev, last_term, compact_rev) = store.meta();
        eprintln!(
            "PRODUCTION WAL REPLAY OK: frames={} snapshots={} entries={} compacts={} bytes={} truncated={} term={} current_rev={} compact_rev={} last_entry_term={}",
            store.replay_stats.frames,
            store.replay_stats.snapshots,
            store.replay_stats.log_entries,
            store.replay_stats.compacts,
            store.replay_stats.valid_bytes,
            store.replay_stats.truncated_tail,
            term,
            cur_rev,
            compact_rev,
            last_term,
        );
        assert!(
            !store.replay_stats.truncated_tail,
            "production WAL must replay with 0 decode errors"
        );
        assert!(cur_rev > 0, "replayed WAL must have current_revision > 0");
        assert!(store.replay_stats.frames > 0);
        let (_, kvs) = store.list("", "", 10, 0, true).expect("list replayed keys");
        assert!(!kvs.is_empty(), "replayed WAL must contain live keys");
    }

    #[tokio::test]
    async fn three_node_quasar_failover_and_catchup() {
        let d_a = tempfile::tempdir().unwrap();
        let d_b = tempfile::tempdir().unwrap();
        let d_c = tempfile::tempdir().unwrap();

        let addr_a = free_addr();
        let addr_b = free_addr();
        let addr_c = free_addr();
        let peers = vec![
            PeerInfo {
                id: "a".into(),
                addr: addr_a.clone(),
            },
            PeerInfo {
                id: "b".into(),
                addr: addr_b.clone(),
            },
            PeerInfo {
                id: "c".into(),
                addr: addr_c.clone(),
            },
        ];

        let mk_cfg = |id: &str, dir: PathBuf, addr: String| QuasarConfig {
            data_dir: dir,
            node_id: id.into(),
            listen_addr: addr.clone(),
            advertise_addr: addr,
            peers: peers.clone(),
            quorum: 2,
            heartbeat_interval: Duration::from_millis(80),
            lease_timeout: Duration::from_millis(600),
            rpc_timeout: Duration::from_secs(2),
            sync_writes: false,
        };

        let node_a = Arc::new(
            QuasarBackend::open(mk_cfg("a", d_a.path().to_path_buf(), addr_a.clone()))
                .await
                .unwrap(),
        );
        let node_b = Arc::new(
            QuasarBackend::open(mk_cfg("b", d_b.path().to_path_buf(), addr_b.clone()))
                .await
                .unwrap(),
        );
        let node_c = Arc::new(
            QuasarBackend::open(mk_cfg("c", d_c.path().to_path_buf(), addr_c.clone()))
                .await
                .unwrap(),
        );

        let (ra, rb, rc) = tokio::join!(node_a.start(), node_b.start(), node_c.start());
        ra.unwrap();
        rb.unwrap();
        rc.unwrap();

        // Wait for deterministic writer "a" to be recognized across cluster.
        for _ in 0..30 {
            if node_a.status().writer_id == "a" && node_c.status().writer_id == "a" {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(node_a.status().writer_id, "a");

        // Write via follower "c" -> forwarded to "a" -> replicated to quorum.
        let r1 = node_c
            .create("/cluster/k1", b"from-c".to_vec(), 0)
            .await
            .expect("forwarded create from c");
        let (_, kv_b) = node_b.get("/cluster/k1", 0, false).await.unwrap();
        assert_eq!(kv_b.unwrap().value, b"from-c");
        assert!(node_a.current_revision().await.unwrap() >= r1);

        // Fail node "a" and verify deterministic failover to "b".
        node_a.stop().await;
        drop(node_a);

        let mut failed_over = false;
        for _ in 0..30 {
            if node_b.status().writer_id == "b" && node_b.status().has_quorum {
                failed_over = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(80)).await;
        }
        assert!(failed_over, "node b must become writer after node a stops");

        let r2 = node_c
            .create("/cluster/k2", b"after-failover".to_vec(), 0)
            .await
            .expect("write during failover");
        assert!(r2 > r1);

        // Restart node "a" and verify it catches up to r2 without losing k2.
        let node_a2 = Arc::new(
            QuasarBackend::open(mk_cfg("a", d_a.path().to_path_buf(), addr_a))
                .await
                .unwrap(),
        );
        node_a2.start().await.unwrap();

        let mut caught_up = false;
        for _ in 0..40 {
            if let Ok((_, Some(kv))) = node_a2.get("/cluster/k2", 0, false).await {
                if kv.value == b"after-failover" {
                    caught_up = true;
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(80)).await;
        }
        assert!(caught_up, "restarted node a must catch up to k2");

        node_a2.stop().await;
        node_b.stop().await;
        node_c.stop().await;
    }

    #[tokio::test]
    async fn etcd_v3_grpc_end_to_end() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = QuasarConfig {
            data_dir: tmp.path().to_path_buf(),
            node_id: "grpc-test".into(),
            listen_addr: String::new(),
            advertise_addr: String::new(),
            peers: Vec::new(),
            quorum: 1,
            heartbeat_interval: Duration::from_millis(100),
            lease_timeout: Duration::from_secs(2),
            rpc_timeout: Duration::from_secs(2),
            sync_writes: false,
        };
        let quasar = Arc::new(QuasarBackend::open(cfg).await.unwrap());
        let backend: Arc<dyn StorageBackend> = quasar;
        backend.start().await.unwrap();

        let grpc_listen = free_addr();
        let metrics_listen = free_addr();
        let adapter = KineAdapter::new(Arc::clone(&backend));
        let handle = adapter.serve(&grpc_listen, &metrics_listen).await.unwrap();

        let channel = tonic::transport::Endpoint::from_shared(format!("http://{grpc_listen}"))
            .unwrap()
            .connect()
            .await
            .unwrap();
        let mut client = tonic::client::Grpc::new(channel);

        // 1. Health Check
        client.ready().await.unwrap();
        let health: HealthCheckResponse = client
            .unary(
                tonic::Request::new(HealthCheckRequest {
                    service: String::new(),
                }),
                "/grpc.health.v1.Health/Check".parse().unwrap(),
                tonic::codec::ProstCodec::default(),
            )
            .await
            .unwrap()
            .into_inner();
        assert_eq!(health.status, HEALTH_SERVING);

        // 2. Put + Range
        client.ready().await.unwrap();
        let put_resp: PutResponse = client
            .unary(
                tonic::Request::new(PutRequest {
                    key: b"/registry/pods/default/p1".to_vec(),
                    value: b"pod-v1".to_vec(),
                    lease: 0,
                    prev_kv: false,
                    ignore_value: false,
                    ignore_lease: false,
                }),
                "/etcdserverpb.KV/Put".parse().unwrap(),
                tonic::codec::ProstCodec::default(),
            )
            .await
            .unwrap()
            .into_inner();
        let r1 = put_resp.header.unwrap().revision;
        assert!(r1 > 0);

        client.ready().await.unwrap();
        let range_resp: RangeResponse = client
            .unary(
                tonic::Request::new(RangeRequest {
                    key: b"/registry/pods/default/p1".to_vec(),
                    ..Default::default()
                }),
                "/etcdserverpb.KV/Range".parse().unwrap(),
                tonic::codec::ProstCodec::default(),
            )
            .await
            .unwrap()
            .into_inner();
        assert_eq!(range_resp.kvs.len(), 1);
        assert_eq!(range_resp.kvs[0].value, b"pod-v1");

        // 3. Txn Create + Update + Delete
        client.ready().await.unwrap();
        let txn_create: TxnResponse = client
            .unary(
                tonic::Request::new(TxnRequest {
                    compare: vec![Compare {
                        result: COMPARE_EQUAL,
                        target: COMPARE_MOD,
                        key: b"/registry/cm/c1".to_vec(),
                        target_union: Some(CompareTargetUnion::ModRevision(0)),
                        range_end: Vec::new(),
                    }],
                    success: vec![RequestOp {
                        request: Some(RequestOpKind::RequestPut(PutRequest {
                            key: b"/registry/cm/c1".to_vec(),
                            value: b"cm-v1".to_vec(),
                            ..Default::default()
                        })),
                    }],
                    failure: Vec::new(),
                }),
                "/etcdserverpb.KV/Txn".parse().unwrap(),
                tonic::codec::ProstCodec::default(),
            )
            .await
            .unwrap()
            .into_inner();
        assert!(txn_create.succeeded);
        let cm_rev = txn_create.header.unwrap().revision;

        client.ready().await.unwrap();
        let txn_del: TxnResponse = client
            .unary(
                tonic::Request::new(TxnRequest {
                    compare: vec![Compare {
                        result: COMPARE_EQUAL,
                        target: COMPARE_MOD,
                        key: b"/registry/cm/c1".to_vec(),
                        target_union: Some(CompareTargetUnion::ModRevision(cm_rev)),
                        range_end: Vec::new(),
                    }],
                    success: vec![RequestOp {
                        request: Some(RequestOpKind::RequestDeleteRange(DeleteRangeRequest {
                            key: b"/registry/cm/c1".to_vec(),
                            range_end: Vec::new(),
                            prev_kv: true,
                        })),
                    }],
                    failure: vec![RequestOp {
                        request: Some(RequestOpKind::RequestRange(RangeRequest {
                            key: b"/registry/cm/c1".to_vec(),
                            ..Default::default()
                        })),
                    }],
                }),
                "/etcdserverpb.KV/Txn".parse().unwrap(),
                tonic::codec::ProstCodec::default(),
            )
            .await
            .unwrap()
            .into_inner();
        assert!(txn_del.succeeded);

        // 4. Watch + ProgressNotify Bookmark
        let (wtx, wrx) = tokio::sync::mpsc::channel::<WatchRequest>(8);
        wtx.send(WatchRequest {
            request_union: Some(WatchRequestUnion::CreateRequest(WatchCreateRequest {
                key: b"/registry/pods/".to_vec(),
                range_end: b"/registry/pods0".to_vec(),
                start_revision: r1,
                progress_notify: true,
                ..Default::default()
            })),
        })
        .await
        .unwrap();

        client.ready().await.unwrap();
        let mut watch_stream = client
            .streaming::<_, WatchRequest, WatchResponse, _>(
                tonic::Request::new(ReceiverStream::new(wrx)),
                "/etcdserverpb.Watch/Watch".parse().unwrap(),
                tonic::codec::ProstCodec::default(),
            )
            .await
            .unwrap()
            .into_inner();

        let created_msg = tokio::time::timeout(Duration::from_secs(2), watch_stream.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(created_msg.created);

        let init_events = tokio::time::timeout(Duration::from_secs(2), watch_stream.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(init_events
            .events
            .iter()
            .any(|e| e.kv.as_ref().is_some_and(|k| k.key == b"/registry/pods/default/p1")));

        // Request explicit bookmark progress notification.
        wtx.send(WatchRequest {
            request_union: Some(WatchRequestUnion::ProgressRequest(WatchProgressRequest {})),
        })
        .await
        .unwrap();
        let bookmark = tokio::time::timeout(Duration::from_secs(2), watch_stream.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(bookmark.events.is_empty());
        assert!(bookmark.header.unwrap().revision >= r1);
        drop(wtx);

        // 5. Lease, Maintenance, Cluster, Compact
        client.ready().await.unwrap();
        let lease: LeaseGrantResponse = client
            .unary(
                tonic::Request::new(LeaseGrantRequest { ttl: 30, id: 0 }),
                "/etcdserverpb.Lease/LeaseGrant".parse().unwrap(),
                tonic::codec::ProstCodec::default(),
            )
            .await
            .unwrap()
            .into_inner();
        assert_eq!(lease.ttl, 30);

        client.ready().await.unwrap();
        let status: StatusResponse = client
            .unary(
                tonic::Request::new(StatusRequest {}),
                "/etcdserverpb.Maintenance/Status".parse().unwrap(),
                tonic::codec::ProstCodec::default(),
            )
            .await
            .unwrap()
            .into_inner();
        assert!(status.version.contains("kine"));
        assert!(status.db_size > 0);

        client.ready().await.unwrap();
        let members: MemberListResponse = client
            .unary(
                tonic::Request::new(MemberListRequest { linearizable: true }),
                "/etcdserverpb.Cluster/MemberList".parse().unwrap(),
                tonic::codec::ProstCodec::default(),
            )
            .await
            .unwrap()
            .into_inner();
        assert_eq!(members.members.len(), 1);
        assert_eq!(members.members[0].name, "kine");

        client.ready().await.unwrap();
        let _: CompactionResponse = client
            .unary(
                tonic::Request::new(CompactionRequest {
                    revision: r1,
                    physical: false,
                }),
                "/etcdserverpb.KV/Compact".parse().unwrap(),
                tonic::codec::ProstCodec::default(),
            )
            .await
            .unwrap()
            .into_inner();

        // 6. Metrics + Healthz HTTP check
        let url = format!("http://{metrics_listen}/metrics");
        let metrics_body = tokio::task::spawn_blocking(move || {
            ureq::get(&url).call().unwrap().into_string().unwrap()
        })
        .await
        .unwrap();
        assert!(metrics_body.contains("hanzo_ha_current_revision"));

        handle.stop().await;
        backend.stop().await;
    }

    #[test]
    fn retry_backoff_with_jitter_is_exponential_and_bounded() {
        let d0_min = Ha::retry_backoff_with_jitter(0, 0);
        let d0_max = Ha::retry_backoff_with_jitter(0, u32::MAX);
        assert!(d0_min >= Duration::from_millis(375) && d0_min <= Duration::from_millis(625));
        assert!(d0_max >= Duration::from_millis(375) && d0_max <= Duration::from_millis(625));

        let d3 = Ha::retry_backoff_with_jitter(3, 123);
        assert!(d3 >= Duration::from_millis(3000) && d3 <= Duration::from_millis(5000));

        let capped = Ha::retry_backoff_with_jitter(20, 999_999);
        assert!(capped >= Duration::from_millis(22_500) && capped <= Duration::from_millis(37_500));
    }

    #[tokio::test]
    async fn graceful_stop_releases_ports_for_immediate_rebind() {
        let dir = tempfile::tempdir().unwrap();
        let grpc_port = crate::proc::free_port().unwrap();
        let quasar_port = crate::proc::free_port().unwrap();
        let metrics_port = crate::proc::free_port().unwrap();

        let make_cfg = || HaConfig {
            disabled: false,
            backend: BackendKind::Quasar,
            adapter: "kine".into(),
            node_id: "rebind-node".into(),
            listen_addr: format!("127.0.0.1:{grpc_port}"),
            metrics_addr: format!("127.0.0.1:{metrics_port}"),
            data_dir: dir.path().to_path_buf(),
            quasar_listen: format!("127.0.0.1:{quasar_port}"),
            quasar_advertise: format!("127.0.0.1:{quasar_port}"),
            peers: format!("rebind-node@127.0.0.1:{quasar_port}"),
            quorum: 1,
            heartbeat_interval: "200ms".into(),
            lease_timeout: "2s".into(),
            rpc_timeout: "2s".into(),
            sync_writes: Some(false),
            endpoint_override: None,
            proxy: ProxyConfig::default(),
        };

        let ledger = Arc::new(Ledger::open(dir.path().join("ledger.db")));
        let ha1 = Ha::with_config(Arc::clone(&ledger), make_cfg());
        let sup1 = ha1.spawn_supervisor();
        assert!(ha1.ensure_running().await.unwrap());

        let t0 = std::time::Instant::now();
        ha1.stop_embedded().await;
        let _ = tokio::time::timeout(Duration::from_secs(2), sup1).await;
        assert!(t0.elapsed() < Duration::from_secs(2), "stop_embedded took {:?}", t0.elapsed());

        // Immediate rebind on the exact same :2379/:2380/:2381 ports must succeed with SO_REUSEADDR
        let ha2 = Ha::with_config(ledger, make_cfg());
        assert!(ha2.ensure_running().await.unwrap());
        ha2.stop_embedded().await;
    }

    #[tokio::test]
    async fn grpc_health_reflects_quorum_and_peer_probes_backoff() {
        use crate::ha::etcd_proto::{
            GrpcHealthService, HealthCheckRequest, HEALTH_NOT_SERVING, HEALTH_SERVING,
        };
        use std::sync::atomic::AtomicUsize;

        // Bind a listener that counts incoming TCP connection attempts and immediately
        // closes them (simulating a peer failing RPC/handshake) so we can prove
        // exponential backoff bounds probe amplification during an outage.
        let blackhole = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = blackhole.local_addr().unwrap();
        let probe_count = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&probe_count);
        let bh_task = tokio::spawn(async move {
            loop {
                match blackhole.accept().await {
                    Ok((sock, _)) => {
                        counter.fetch_add(1, Ordering::Relaxed);
                        drop(sock);
                    }
                    Err(_) => break,
                }
            }
        });

        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let addr_a = free_addr();
        let addr_b = free_addr();
        let peers = vec![
            PeerInfo {
                id: "node-a".into(),
                addr: addr_a.clone(),
            },
            PeerInfo {
                id: "node-b".into(),
                addr: addr_b.clone(),
            },
            PeerInfo {
                id: "node-c".into(),
                addr: dead_addr.to_string(),
            },
        ];

        let mk_cfg = |id: &str, dir: PathBuf, addr: String| QuasarConfig {
            data_dir: dir,
            node_id: id.into(),
            listen_addr: addr.clone(),
            advertise_addr: addr,
            peers: peers.clone(),
            quorum: 2,
            heartbeat_interval: Duration::from_millis(50),
            lease_timeout: Duration::from_millis(300),
            rpc_timeout: Duration::from_millis(100),
            sync_writes: false,
        };

        let backend_a: Arc<dyn StorageBackend> = Arc::new(
            QuasarBackend::open(mk_cfg("node-a", dir_a.path().to_path_buf(), addr_a))
                .await
                .unwrap(),
        );
        let backend_b: Arc<dyn StorageBackend> = Arc::new(
            QuasarBackend::open(mk_cfg("node-b", dir_b.path().to_path_buf(), addr_b))
                .await
                .unwrap(),
        );

        let (ra, rb) = tokio::join!(backend_a.start(), backend_b.start());
        ra.unwrap();
        rb.unwrap();

        // With 2 of 3 nodes alive (quorum=2), gRPC health must report HEALTH_SERVING.
        let adapter_a = KineAdapter::new(Arc::clone(&backend_a));
        let health_ok = adapter_a
            .check(tonic::Request::new(HealthCheckRequest {
                service: String::new(),
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(health_ok.status, HEALTH_SERVING);

        // Stop node-b so node-a loses quorum (1 of 3 alive, quorum=2).
        backend_b.stop().await;
        // Wait past lease_timeout (300ms) so node-a marks node-b down, and also observe
        // probe count to dead node-c over ~1.0s (~20 heartbeat ticks at 50ms).
        probe_count.store(0, Ordering::Relaxed);
        tokio::time::sleep(Duration::from_millis(1000)).await;

        let health_lost = adapter_a
            .check(tonic::Request::new(HealthCheckRequest {
                service: String::new(),
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(health_lost.status, HEALTH_NOT_SERVING);

        // With exponential backoff, probe count to dead node-c over 1s (20 ticks)
        // must stay sharply bounded (<= 8 probes instead of ~20).
        let probes = probe_count.load(Ordering::Relaxed);
        assert!(
            probes <= 8,
            "expected bounded exponential backoff probes to dead peer over 1s, got {probes}"
        );

        backend_a.stop().await;
        bh_task.abort();
    }

    #[tokio::test]
    async fn kv_proxy_forwarding_isolated_from_hanzo_ha_rt_disk_stall() {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

        // Mock KV backend answering Redis PING -> +PONG on each accepted socket.
        let kv_backend_ln = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let kv_backend_port = kv_backend_ln.local_addr().unwrap().port();
        let kv_backend_task = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = kv_backend_ln.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let _ = s.set_nodelay(true);
                    let mut buf = [0u8; 256];
                    loop {
                        match s.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {
                                if s.write_all(b"+PONG\r\n").await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });

        // Mock Redis Sentinel replying with 127.0.0.1:<kv_backend_port>.
        let sentinel_ln = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sentinel_addr = sentinel_ln.local_addr().unwrap();
        let sentinel_task = tokio::spawn(async move {
            let port_s = kv_backend_port.to_string();
            let resp = format!(
                "*2\r\n$9\r\n127.0.0.1\r\n${}\r\n{}\r\n",
                port_s.len(),
                port_s
            );
            loop {
                let Ok((mut s, _)) = sentinel_ln.accept().await else {
                    break;
                };
                let reply = resp.clone();
                tokio::spawn(async move {
                    let mut r = BufReader::new(&mut s);
                    let mut line = String::new();
                    // Read "*3\r\n$8\r\nSENTINEL\r\n$23\r\nget-master-addr-by-name\r\n$<len>\r\n<name>\r\n"
                    for _ in 0..7 {
                        line.clear();
                        if r.read_line(&mut line).await.unwrap_or(0) == 0 {
                            return;
                        }
                    }
                    let _ = s.write_all(reply.as_bytes()).await;
                });
            }
        });

        // Mock local PostgreSQL answering SSLRequest with 'N'.
        let mock_pg_ln = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_pg_port = mock_pg_ln.local_addr().unwrap().port();
        let mock_pg_task = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = mock_pg_ln.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 8];
                    if s.read_exact(&mut buf).await.is_ok() {
                        let _ = s.write_all(b"N").await;
                    }
                });
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let grpc_port = crate::proc::free_port().unwrap();
        let quasar_port = crate::proc::free_port().unwrap();
        let metrics_port = crate::proc::free_port().unwrap();
        let pg_proxy_port = crate::proc::free_port().unwrap();
        let kv_proxy_port = crate::proc::free_port().unwrap();
        let kv_proxy_addr: SocketAddr = format!("127.0.0.1:{kv_proxy_port}").parse().unwrap();

        let mut proxy_cfg = ProxyConfig::default();
        proxy_cfg.enabled = true;
        proxy_cfg.node_id = "evo".into();
        proxy_cfg.peers = crate::ha::proxy::parse_peers(&format!("evo=127.0.0.1:{mock_pg_port}"));
        proxy_cfg.preferred_writer = "evo".into();
        proxy_cfg.writer_candidate = true;
        proxy_cfg.pg_local_addr = format!("127.0.0.1:{mock_pg_port}");
        proxy_cfg.pg_listen = format!("127.0.0.1:{pg_proxy_port}");
        proxy_cfg.pg_zap_listen = String::new();
        proxy_cfg.pg_read_listen = String::new();
        proxy_cfg.sentinels = vec![sentinel_addr.to_string()];
        proxy_cfg.kv_listen = kv_proxy_addr.to_string();
        proxy_cfg.s3_listen = String::new();
        proxy_cfg.s3_hosts = Vec::new();
        proxy_cfg.enso_listen = String::new();
        proxy_cfg.enso_hosts = Vec::new();
        proxy_cfg.zen_listen = String::new();
        proxy_cfg.zen_hosts = Vec::new();
        proxy_cfg.kai_listen = String::new();
        proxy_cfg.kai_hosts = Vec::new();

        let cfg = HaConfig {
            disabled: false,
            backend: BackendKind::Quasar,
            adapter: "kine".into(),
            node_id: "evo".into(),
            listen_addr: format!("127.0.0.1:{grpc_port}"),
            metrics_addr: format!("127.0.0.1:{metrics_port}"),
            data_dir: dir.path().to_path_buf(),
            quasar_listen: format!("127.0.0.1:{quasar_port}"),
            quasar_advertise: format!("127.0.0.1:{quasar_port}"),
            peers: format!("evo@127.0.0.1:{quasar_port}"),
            quorum: 1,
            heartbeat_interval: "200ms".into(),
            lease_timeout: "2s".into(),
            rpc_timeout: "2s".into(),
            sync_writes: Some(false),
            endpoint_override: None,
            proxy: proxy_cfg,
        };

        let ledger = Arc::new(Ledger::open(dir.path().join("ledger.db")));
        let ha = Ha::with_config(ledger, cfg);
        assert!(ha.ensure_running().await.unwrap());
        assert!(ha.is_proxy_running());
        assert_eq!(
            ha.proxy_status()["detail"]["runtime"],
            Value::String("hanzo-ha-proxy-rt".into())
        );

        // Warm up KV forwarding once before stalling hanzo-ha-rt.
        {
            let mut s = tokio::net::TcpStream::connect(kv_proxy_addr).await.unwrap();
            s.write_all(b"*1\r\n$4\r\nPING\r\n").await.unwrap();
            let mut resp = [0u8; 7];
            s.read_exact(&mut resp).await.unwrap();
            assert_eq!(&resp, b"+PONG\r\n");
        }

        // Saturate ALL 4 worker threads of `hanzo-ha-rt` with a deterministic >500ms
        // synchronous blocking stall (simulating slow NVMe/SATA commit/sync_all).
        let ha_rt_handle = ha
            .ha_runtime_handle()
            .await
            .expect("hanzo-ha-rt handle must exist");
        let barrier = Arc::new(std::sync::Barrier::new(5));
        let mut stall_tasks = Vec::with_capacity(4);
        for _ in 0..4 {
            let b = Arc::clone(&barrier);
            stall_tasks.push(ha_rt_handle.spawn(async move {
                b.wait();
                std::thread::sleep(Duration::from_millis(650));
            }));
        }
        // Wait until all 4 `hanzo-ha-rt` worker threads are simultaneously inside the 650ms stall.
        let stall_start = std::time::Instant::now();
        tokio::task::spawn_blocking(move || barrier.wait())
            .await
            .unwrap();

        // While every `hanzo-ha-rt` worker thread is blocked (>500ms), :6381 KV forwarding
        // on `hanzo-ha-proxy-rt` MUST complete in <50ms with zero timeout.
        for i in 0..5 {
            let t0 = std::time::Instant::now();
            let res = tokio::time::timeout(Duration::from_millis(50), async {
                let mut s = tokio::net::TcpStream::connect(kv_proxy_addr).await?;
                s.set_nodelay(true)?;
                s.write_all(b"*1\r\n$4\r\nPING\r\n").await?;
                let mut resp = [0u8; 7];
                s.read_exact(&mut resp).await?;
                Ok::<_, io::Error>(resp)
            })
            .await;
            let elapsed = t0.elapsed();
            let resp = res
                .unwrap_or_else(|_| panic!("kv :6381 forwarding timed out (>50ms) on iter {i} while hanzo-ha-rt stalled"))
                .unwrap_or_else(|e| panic!("kv :6381 io error on iter {i}: {e}"));
            assert_eq!(&resp, b"+PONG\r\n");
            assert!(
                elapsed < Duration::from_millis(50),
                "kv :6381 forwarding took {elapsed:?} (>=50ms) on iter {i}"
            );
        }

        for t in stall_tasks {
            t.await.unwrap();
        }
        assert!(
            stall_start.elapsed() >= Duration::from_millis(500),
            "simulated hanzo-ha-rt stall finished too early: {:?}",
            stall_start.elapsed()
        );

        ha.stop_embedded().await;
        kv_backend_task.abort();
        sentinel_task.abort();
        mock_pg_task.abort();
    }

    #[tokio::test]
    async fn quasar_commit_and_snapshot_offload_does_not_starve_worker_thread() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().to_path_buf();

        // Run QuasarBackend on a 1-worker Tokio runtime to prove open/commit/snapshot/close
        // disk I/O runs on Tokio's blocking pool rather than the async worker thread.
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .thread_name("test-ha-1w")
            .enable_all()
            .build()
            .unwrap();
        let mut rt_guard = DedicatedHaRuntime(Some(rt));
        let handle = rt_guard.0.as_ref().unwrap().handle().clone();

        handle
            .spawn(async move {
                let cfg = QuasarConfig {
                    data_dir,
                    node_id: "offload-test".into(),
                    listen_addr: String::new(),
                    advertise_addr: String::new(),
                    peers: Vec::new(),
                    quorum: 1,
                    heartbeat_interval: Duration::from_millis(100),
                    lease_timeout: Duration::from_secs(2),
                    rpc_timeout: Duration::from_secs(2),
                    sync_writes: false,
                };
                let backend = QuasarBackend::open(cfg).await.unwrap();
                let r1 = backend.create("/offload/k1", b"v1".to_vec(), 0).await.unwrap();
                assert_eq!(r1, 1);
                let (rev, kv, ok) = backend
                    .update("/offload/k1", b"v2".to_vec(), r1, 0)
                    .await
                    .unwrap();
                assert!(ok);
                assert_eq!(rev, 2);
                assert_eq!(kv.unwrap().value, b"v2");
                let snap = backend.store().sync_payload(0, true).snapshot.unwrap();
                backend.store().install_snapshot_async(snap).await.unwrap();
                backend.stop().await;
            })
            .await
            .unwrap();

        if let Some(rt) = rt_guard.take() {
            tokio::task::spawn_blocking(move || rt.shutdown_timeout(Duration::from_secs(1)))
                .await
                .unwrap();
        }
    }
}

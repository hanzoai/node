// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! `/v1/ha`: Native in-process Hanzo HA Quasar+ZAP consensus subsystem with
//! pluggable protocol adapters (default: `kine` etcd v3 API for k3s + HA leases).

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

#[cfg(feature = "embedded-ha")]
mod ffi {
    use std::ffi::{c_char, c_int};
    #[cfg(target_os = "linux")]
    #[link(name = "resolv")]
    extern "C" {}
    #[link(name = "hanzo_ha", kind = "static", modifiers = "-bundle")]
    extern "C" {
        pub fn hanzo_ha_start(
            adapter_name: *const c_char,
            listen_addr: *const c_char,
            metrics_addr: *const c_char,
            endpoint_dsn: *const c_char,
            err_buf: *mut c_char,
            err_buf_len: c_int,
        ) -> c_int;
        pub fn hanzo_ha_stop();
        pub fn hanzo_ha_running() -> c_int;
        pub fn hanzo_ha_proxy_start(
            config_json: *const c_char,
            err_buf: *mut c_char,
            err_buf_len: c_int,
        ) -> c_int;
        pub fn hanzo_ha_proxy_stop();
        pub fn hanzo_ha_proxy_running() -> c_int;
        pub fn hanzo_ha_proxy_status_json(out_buf: *mut c_char, out_buf_len: c_int) -> c_int;
        pub fn hanzo_ha_version() -> *const c_char;
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HaConfig {
    pub disabled: bool,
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
    pub proxy_enabled: bool,
    pub proxy_config_json: Option<String>,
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
        let str_opt = |ha_key: &str, kine_key: &str, json_key: &str| -> Option<String> {
            env_fn(ha_key)
                .or_else(|| if kine_key.is_empty() { None } else { env_fn(kine_key) })
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    json_cfg
                        .get(json_key)
                        .and_then(|v| v.as_str())
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                })
        };

        let disabled = str_opt("HANZO_HA_DISABLE", "HANZO_KINE_DISABLE", "disabled")
            .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or_else(|| {
                json_cfg
                    .get("disabled")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
            });

        let adapter =
            str_opt("HANZO_HA_ADAPTER", "", "adapter").unwrap_or_else(|| "kine".to_string());
        let peers = str_opt("HANZO_HA_PEERS", "HANZO_KINE_PEERS", "peers").unwrap_or_default();
        let clustered = !peers.is_empty();

        let default_node_id = std::env::var("HOSTNAME")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "local".to_string());
        let node_id =
            str_opt("HANZO_HA_NODE_ID", "HANZO_KINE_NODE_ID", "node_id").unwrap_or(default_node_id);

        let listen_addr = str_opt("HANZO_HA_LISTEN", "HANZO_KINE_LISTEN", "listen").unwrap_or_else(
            || {
                if clustered {
                    "0.0.0.0:2379".to_string()
                } else {
                    "127.0.0.1:2379".to_string()
                }
            },
        );

        let metrics_addr = str_opt("HANZO_HA_METRICS", "HANZO_KINE_METRICS", "metrics")
            .unwrap_or_else(|| "127.0.0.1:2381".to_string());

        let data_dir = str_opt("HANZO_HA_DATA_DIR", "HANZO_KINE_DATA_DIR", "data_dir")
            .map(PathBuf::from)
            .unwrap_or_else(|| paths::data().join("ha"));

        let quasar_listen = str_opt(
            "HANZO_HA_QUASAR_LISTEN",
            "HANZO_KINE_QUASAR_LISTEN",
            "quasar_listen",
        )
        .unwrap_or_else(|| {
            if clustered {
                "0.0.0.0:2380".to_string()
            } else {
                String::new()
            }
        });

        let quasar_advertise =
            str_opt("HANZO_HA_ADVERTISE", "HANZO_KINE_ADVERTISE", "advertise").unwrap_or_default();

        let default_quorum = if clustered {
            let n = peers
                .split(',')
                .filter(|s| !s.trim().is_empty())
                .count() as u32;
            (n / 2) + 1
        } else {
            1
        };
        let quorum = str_opt("HANZO_HA_QUORUM", "HANZO_KINE_QUORUM", "quorum")
            .and_then(|s| s.parse::<u32>().ok())
            .or_else(|| {
                json_cfg
                    .get("quorum")
                    .and_then(|v| v.as_u64())
                    .map(|v| v as u32)
            })
            .unwrap_or(default_quorum);

        let heartbeat_interval = str_opt(
            "HANZO_HA_HEARTBEAT_INTERVAL",
            "HANZO_KINE_HEARTBEAT_INTERVAL",
            "heartbeat_interval",
        )
        .unwrap_or_else(|| "500ms".to_string());
        let lease_timeout = str_opt(
            "HANZO_HA_LEASE_TIMEOUT",
            "HANZO_KINE_LEASE_TIMEOUT",
            "lease_timeout",
        )
        .unwrap_or_else(|| "15s".to_string());
        let rpc_timeout = str_opt(
            "HANZO_HA_RPC_TIMEOUT",
            "HANZO_KINE_RPC_TIMEOUT",
            "rpc_timeout",
        )
        .unwrap_or_else(|| "15s".to_string());

        let sync_writes = str_opt("HANZO_HA_SYNC", "HANZO_KINE_SYNC", "sync")
            .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"));

        let endpoint_override = str_opt("HANZO_HA_ENDPOINT", "HANZO_KINE_ENDPOINT", "endpoint");

        let proxy_disabled = env_fn("HANZO_HA_PROXY_DISABLE")
            .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(false);
        let proxy_enabled = if proxy_disabled || disabled {
            false
        } else if let Some(v) = env_fn("HANZO_HA_PROXY") {
            matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes")
        } else if let Some(b) = json_cfg
            .get("proxy")
            .and_then(|p| p.get("enabled"))
            .and_then(|v| v.as_bool())
        {
            b
        } else {
            clustered
        };

        let proxy_config_json = env_fn("HANZO_HA_PROXY_CONFIG")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                json_cfg
                    .get("proxy")
                    .filter(|v| v.is_object())
                    .and_then(|v| serde_json::to_string(v).ok())
            })
            .or_else(|| {
                if proxy_enabled && !node_id.is_empty() && node_id != "local" {
                    Some(json!({ "node_id": node_id }).to_string())
                } else {
                    None
                }
            });

        Self {
            disabled,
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
            proxy_enabled,
            proxy_config_json,
        }
    }

    pub fn quasar_dsn(&self) -> String {
        if let Some(ref ov) = self.endpoint_override {
            return ov.clone();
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
            params.push(format!("sync={}", if sync { "true" } else { "false" }));
        }
        format!("quasar://{}?{}", self.data_dir.display(), params.join("&"))
    }

    pub fn probe_addr(&self) -> SocketAddr {
        let raw = self.listen_addr.replace("0.0.0.0:", "127.0.0.1:");
        raw.parse()
            .unwrap_or_else(|_| "127.0.0.1:2379".parse().unwrap())
    }

    pub fn proxy_probe_addr(&self) -> Option<SocketAddr> {
        let raw = self
            .proxy_config_json
            .as_deref()
            .and_then(|s| serde_json::from_str::<Value>(s).ok())
            .and_then(|v| v.get("pg_listen").and_then(|p| p.as_str()).map(str::to_owned))
            .unwrap_or_else(|| "127.0.0.1:5435".to_string());
        let addr: SocketAddr = raw.replace("0.0.0.0:", "127.0.0.1:").parse().ok()?;
        (addr.port() != 0).then_some(addr)
    }

    pub fn client_endpoint(&self) -> String {
        format!("http://{}", self.probe_addr())
    }
}

pub struct Ha {
    ledger: Arc<Ledger>,
    cfg: HaConfig,
    mode: StdMutex<String>,
    last_error: StdMutex<Option<String>>,
    proxy_mode: StdMutex<String>,
    proxy_last_error: StdMutex<Option<String>>,
    stopping: AtomicBool,
    embedded_started: AtomicBool,
    proxy_started: AtomicBool,
}

impl Ha {
    pub fn new(ledger: Arc<Ledger>) -> Arc<Self> {
        Self::with_config(ledger, HaConfig::load())
    }

    pub fn with_config(ledger: Arc<Ledger>, cfg: HaConfig) -> Arc<Self> {
        Arc::new(Self {
            ledger,
            cfg,
            mode: StdMutex::new("stopped".into()),
            last_error: StdMutex::new(None),
            proxy_mode: StdMutex::new("stopped".into()),
            proxy_last_error: StdMutex::new(None),
            stopping: AtomicBool::new(false),
            embedded_started: AtomicBool::new(false),
            proxy_started: AtomicBool::new(false),
        })
    }

    pub fn probe_addr_open(addr: SocketAddr) -> bool {
        TcpStream::connect_timeout(&addr, Duration::from_millis(120)).is_ok()
    }

    #[allow(dead_code)]
    pub fn client_endpoint(&self) -> String {
        self.cfg.client_endpoint()
    }

    fn embedded_version() -> &'static str {
        #[cfg(feature = "embedded-ha")]
        {
            unsafe {
                let p = ffi::hanzo_ha_version();
                if !p.is_null() {
                    if let Ok(s) = std::ffi::CStr::from_ptr(p).to_str() {
                        return s;
                    }
                }
            }
            "embedded"
        }
        #[cfg(not(feature = "embedded-ha"))]
        {
            "external-only"
        }
    }

    fn is_embedded_running(&self) -> bool {
        #[cfg(feature = "embedded-ha")]
        {
            self.embedded_started.load(Ordering::Relaxed)
                && unsafe { ffi::hanzo_ha_running() == 1 }
        }
        #[cfg(not(feature = "embedded-ha"))]
        {
            let _ = &self.embedded_started;
            false
        }
    }

    fn is_embedded_proxy_running(&self) -> bool {
        #[cfg(feature = "embedded-ha")]
        {
            self.proxy_started.load(Ordering::Relaxed)
                && unsafe { ffi::hanzo_ha_proxy_running() == 1 }
        }
        #[cfg(not(feature = "embedded-ha"))]
        {
            let _ = &self.proxy_started;
            false
        }
    }

    fn embedded_proxy_status_detail(&self) -> Option<Value> {
        #[cfg(feature = "embedded-ha")]
        {
            if !self.is_embedded_proxy_running() {
                return None;
            }
            let mut buf = vec![0u8; 8192];
            let n = unsafe {
                ffi::hanzo_ha_proxy_status_json(
                    buf.as_mut_ptr() as *mut std::ffi::c_char,
                    buf.len() as std::ffi::c_int,
                )
            };
            if n <= 0 {
                return None;
            }
            let slice = &buf[..std::cmp::min(n as usize, buf.len())];
            serde_json::from_slice::<Value>(slice).ok()
        }
        #[cfg(not(feature = "embedded-ha"))]
        {
            None
        }
    }

    pub async fn ensure_proxy_running(&self) -> io::Result<bool> {
        if !self.cfg.proxy_enabled || self.cfg.disabled || self.stopping.load(Ordering::Relaxed) {
            *self.proxy_mode.lock().unwrap() = "disabled".into();
            return Ok(false);
        }
        if self.is_embedded_proxy_running() {
            *self.proxy_mode.lock().unwrap() = "embedded".into();
            return Ok(true);
        }
        if let Some(addr) = self.cfg.proxy_probe_addr() {
            if Self::probe_addr_open(addr) {
                *self.proxy_mode.lock().unwrap() = "external".into();
                *self.proxy_last_error.lock().unwrap() = None;
                return Ok(true);
            }
        }

        #[cfg(feature = "embedded-ha")]
        {
            let cfg_json = self.cfg.proxy_config_json.clone().unwrap_or_default();
            let res = tokio::task::spawn_blocking(move || -> io::Result<()> {
                let c_cfg = std::ffi::CString::new(cfg_json)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
                let mut err_buf = vec![0u8; 512];
                let rc = unsafe {
                    ffi::hanzo_ha_proxy_start(
                        c_cfg.as_ptr(),
                        err_buf.as_mut_ptr() as *mut std::ffi::c_char,
                        err_buf.len() as std::ffi::c_int,
                    )
                };
                if rc != 0 {
                    let msg = std::ffi::CStr::from_bytes_until_nul(&err_buf)
                        .ok()
                        .and_then(|c| c.to_str().ok())
                        .unwrap_or("hanzo_ha_proxy_start failed")
                        .to_string();
                    return Err(io::Error::other(msg));
                }
                Ok(())
            })
            .await
            .map_err(io::Error::other)?;

            match res {
                Ok(()) => {
                    self.proxy_started.store(true, Ordering::Relaxed);
                    *self.proxy_mode.lock().unwrap() = "embedded".into();
                    *self.proxy_last_error.lock().unwrap() = None;
                    eprintln!(
                        "hanzod: embedded hanzo-ha-proxy started in-process (node={})",
                        self.cfg.node_id
                    );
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

        #[cfg(not(feature = "embedded-ha"))]
        {
            *self.proxy_mode.lock().unwrap() = "unavailable".into();
            Ok(false)
        }
    }

    pub async fn ensure_running(&self) -> io::Result<bool> {
        if self.cfg.disabled || self.stopping.load(Ordering::Relaxed) {
            *self.mode.lock().unwrap() = "disabled".into();
            return Ok(false);
        }
        let ha_ok = if self.is_embedded_running() {
            *self.mode.lock().unwrap() = "embedded".into();
            true
        } else if Self::probe_addr_open(self.cfg.probe_addr()) {
            *self.mode.lock().unwrap() = "external".into();
            *self.last_error.lock().unwrap() = None;
            true
        } else {
            #[cfg(feature = "embedded-ha")]
            {
                std::fs::create_dir_all(&self.cfg.data_dir)?;
                let adapter = self.cfg.adapter.clone();
                let listen = self.cfg.listen_addr.clone();
                let metrics = self.cfg.metrics_addr.clone();
                let dsn = self.cfg.quasar_dsn();

                let res = tokio::task::spawn_blocking(move || -> io::Result<()> {
                    let c_adp = std::ffi::CString::new(adapter)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
                    let c_listen = std::ffi::CString::new(listen)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
                    let c_metrics = std::ffi::CString::new(metrics)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
                    let c_dsn = std::ffi::CString::new(dsn)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
                    let mut err_buf = vec![0u8; 512];
                    let rc = unsafe {
                        ffi::hanzo_ha_start(
                            c_adp.as_ptr(),
                            c_listen.as_ptr(),
                            c_metrics.as_ptr(),
                            c_dsn.as_ptr(),
                            err_buf.as_mut_ptr() as *mut std::ffi::c_char,
                            err_buf.len() as std::ffi::c_int,
                        )
                    };
                    if rc != 0 {
                        let msg = std::ffi::CStr::from_bytes_until_nul(&err_buf)
                            .ok()
                            .and_then(|c| c.to_str().ok())
                            .unwrap_or("hanzo_ha_start failed")
                            .to_string();
                        return Err(io::Error::other(msg));
                    }
                    Ok(())
                })
                .await
                .map_err(io::Error::other)?;

                match res {
                    Ok(()) => {
                        self.embedded_started.store(true, Ordering::Relaxed);
                        *self.mode.lock().unwrap() = "embedded".into();
                        *self.last_error.lock().unwrap() = None;
                        eprintln!(
                            "hanzod: embedded hanzo-ha started (adapter={} listen={} metrics={})",
                            self.cfg.adapter, self.cfg.listen_addr, self.cfg.metrics_addr
                        );
                        self.ledger
                            .record("hanzod", "ha.start", &self.cfg.client_endpoint());
                        true
                    }
                    Err(e) => {
                        *self.mode.lock().unwrap() = "error".into();
                        *self.last_error.lock().unwrap() = Some(e.to_string());
                        return Err(e);
                    }
                }
            }

            #[cfg(not(feature = "embedded-ha"))]
            {
                *self.mode.lock().unwrap() = "unavailable".into();
                false
            }
        };

        if ha_ok && self.cfg.proxy_enabled {
            if let Err(e) = self.ensure_proxy_running().await {
                eprintln!("hanzod: embedded hanzo-ha-proxy error: {e}");
            }
        }
        Ok(ha_ok)
    }

    pub fn spawn_supervisor(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let me = Arc::clone(self);
        tokio::spawn(async move {
            let mut backoff = Duration::from_secs(2);
            loop {
                if me.stopping.load(Ordering::Relaxed) || me.cfg.disabled {
                    break;
                }
                match me.ensure_running().await {
                    Ok(true) => backoff = Duration::from_secs(5),
                    Ok(false) => {}
                    Err(e) => {
                        eprintln!("hanzod: embedded hanzo-ha error: {e}");
                        *me.last_error.lock().unwrap() = Some(e.to_string());
                    }
                }
                tokio::time::sleep(backoff).await;
                if backoff < Duration::from_secs(15) {
                    backoff = (backoff * 2).min(Duration::from_secs(15));
                }
            }
        })
    }

    pub async fn stop_embedded(&self) {
        self.stopping.store(true, Ordering::Relaxed);
        #[cfg(feature = "embedded-ha")]
        if self.proxy_started.swap(false, Ordering::Relaxed) {
            let _ = tokio::task::spawn_blocking(|| unsafe {
                ffi::hanzo_ha_proxy_stop();
            })
            .await;
            self.ledger
                .record("hanzod", "ha.proxy.stop", &self.cfg.node_id);
        }
        *self.proxy_mode.lock().unwrap() = "stopped".into();
        #[cfg(feature = "embedded-ha")]
        if self.embedded_started.swap(false, Ordering::Relaxed) {
            let _ = tokio::task::spawn_blocking(|| unsafe {
                ffi::hanzo_ha_stop();
            })
            .await;
            self.ledger
                .record("hanzod", "ha.stop", &self.cfg.client_endpoint());
        }
        *self.mode.lock().unwrap() = "stopped".into();
    }

    pub fn proxy_status(&self) -> Value {
        let embedded = self.is_embedded_proxy_running();
        let open = self
            .cfg
            .proxy_probe_addr()
            .is_some_and(Self::probe_addr_open);
        let mode = if !self.cfg.proxy_enabled || self.cfg.disabled {
            "disabled".to_string()
        } else if embedded {
            "embedded".to_string()
        } else if open {
            "external".to_string()
        } else {
            self.proxy_mode.lock().unwrap().clone()
        };
        let running = embedded || open;
        json!({
            "ok": true,
            "enabled": self.cfg.proxy_enabled,
            "running": running,
            "mode": mode,
            "last_error": self.proxy_last_error.lock().unwrap().clone(),
            "detail": self.embedded_proxy_status_detail(),
        })
    }

    pub fn status(&self) -> Value {
        let embedded = self.is_embedded_running();
        let open = Self::probe_addr_open(self.cfg.probe_addr());
        let mode = if self.cfg.disabled {
            "disabled".to_string()
        } else if embedded {
            "embedded".to_string()
        } else if open {
            "external".to_string()
        } else {
            self.mode.lock().unwrap().clone()
        };
        let running = embedded || open;
        json!({
            "ok": true,
            "running": running,
            "mode": mode,
            "adapter": self.cfg.adapter,
            "version": Self::embedded_version(),
            "node_id": self.cfg.node_id,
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
    use std::collections::HashMap;

    #[test]
    fn config_prefers_hanzo_ha_over_legacy_kine_env() {
        let mut env = HashMap::new();
        env.insert("HANZO_HA_ADAPTER", "kine");
        env.insert("HANZO_HA_NODE_ID", "evo");
        env.insert("HANZO_KINE_NODE_ID", "old");
        env.insert(
            "HANZO_HA_PEERS",
            "dgx@10.0.0.19:2380,evo@10.0.0.57:2380,van@10.0.0.235:2380",
        );
        env.insert("HANZO_HA_ADVERTISE", "10.0.0.57:2380");
        env.insert("HANZO_HA_SYNC", "false");
        env.insert("HANZO_HA_DATA_DIR", "/tmp/ha-test");

        let cfg = HaConfig::from_sources(&Value::Null, |k| env.get(k).map(|v| v.to_string()));
        assert_eq!(cfg.adapter, "kine");
        assert_eq!(cfg.node_id, "evo");
        assert_eq!(cfg.quorum, 2);
        assert_eq!(cfg.sync_writes, Some(false));
        assert!(cfg.proxy_enabled, "clustered nodes enable embedded HA proxy by default");
        let dsn = cfg.quasar_dsn();
        assert!(dsn.starts_with("quasar:///tmp/ha-test?node-id=evo"));
        assert!(dsn.contains("quorum=2"));
        assert!(dsn.contains("sync=false"));
    }

    #[cfg(feature = "embedded-ha")]
    #[tokio::test]
    async fn embedded_ha_and_proxy_start_report_status_and_stop_cleanly() {
        let ln = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = ln.local_addr().unwrap();
        drop(ln);

        let tmp = tempfile::tempdir().unwrap();
        let proxy_cfg = json!({
            "node_id": "test-embed",
            "peers": "test-embed=127.0.0.1",
            "preferred_writer": "test-embed",
            "kine_endpoints": [addr.to_string()],
            "pg_listen": "127.0.0.1:0",
            "pg_zap_listen": "127.0.0.1:0",
            "pg_read_listen": "127.0.0.1:0",
            "kv_listen": "127.0.0.1:0",
            "s3_listen": "127.0.0.1:0",
            "enso_listen": "",
            "zen_listen": "",
            "kai_listen": "",
            "interval_secs": 1
        });
        let mut env = HashMap::new();
        env.insert("HANZO_HA_ADAPTER", "kine".to_string());
        env.insert("HANZO_HA_NODE_ID", "test-embed".to_string());
        env.insert("HANZO_HA_LISTEN", addr.to_string());
        env.insert("HANZO_HA_METRICS", "0".to_string());
        env.insert("HANZO_HA_DATA_DIR", tmp.path().display().to_string());
        env.insert("HANZO_HA_PROXY", "1".to_string());
        env.insert("HANZO_HA_PROXY_CONFIG", proxy_cfg.to_string());

        let cfg = HaConfig::from_sources(&Value::Null, |k| env.get(k).cloned());
        let ledger = Arc::new(Ledger::open(tmp.path().join("ledger.jsonl")));
        let ha = Ha::with_config(ledger, cfg);
        assert!(ha.ensure_running().await.unwrap());
        assert!(Ha::probe_addr_open(addr));
        let st = ha.status();
        assert_eq!(st["mode"], "embedded");
        assert_eq!(st["adapter"], "kine");
        assert_eq!(st["running"], true);
        assert_eq!(st["proxy"]["mode"], "embedded");
        assert_eq!(st["proxy"]["running"], true);
        assert_eq!(st["proxy"]["detail"]["node"], "test-embed");
        ha.stop_embedded().await;
    }
}

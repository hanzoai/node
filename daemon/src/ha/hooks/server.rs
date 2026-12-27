// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Loopback HTTP surface for one hook: bearer-authenticated, JSON, bounded.

use super::pg::{parse_replication_slots, FollowTemplate, PgSessions};
use super::{Api, Call, Fence, Hook, HookError, KvBackend, PgBackend};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

const MAX_BODY: usize = 8 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Debug, Clone)]
pub struct HookConfig {
    pub service: &'static str,
    pub bind: SocketAddr,
    pub token_file: PathBuf,
    pub node: String,
    pub fence_file: PathBuf,
}

impl HookConfig {
    /// `HANZO_HA_<SVC>_HOOK_URL` names the loopback address the hook binds
    /// (`http://127.0.0.1:9732`); a hook is declared only when it is set.
    pub fn from_env(service: &'static str, get: &dyn Fn(&str) -> Option<String>) -> Result<Option<Self>, String> {
        let svc = service.to_uppercase();
        let Some(url) = get(&format!("HANZO_HA_{svc}_HOOK_URL")).filter(|v| !v.trim().is_empty()) else {
            return Ok(None);
        };
        let hostport = url.trim().trim_start_matches("http://").trim_end_matches('/');
        let bind: SocketAddr = hostport.parse().map_err(|e| format!("HANZO_HA_{svc}_HOOK_URL: {e}"))?;
        if !bind.ip().is_loopback() {
            return Err(format!("HANZO_HA_{svc}_HOOK_URL must be loopback, not {bind}"));
        }
        let need = |k: String| get(&k).filter(|v| !v.trim().is_empty()).ok_or(format!("{k} is required"));
        Ok(Some(HookConfig {
            service,
            bind,
            token_file: PathBuf::from(need(format!("HANZO_HA_{svc}_HOOK_TOKEN_FILE"))?),
            node: need("HANZO_HA_NODE_ID".to_string())?,
            fence_file: PathBuf::from(need(format!("HANZO_HA_{svc}_FENCE_FILE"))?),
        }))
    }

    /// Build the engine hook this config names.
    pub fn build(&self, get: &dyn Fn(&str) -> Option<String>) -> Result<Arc<dyn Api>, String> {
        let svc = self.service.to_uppercase();
        let fence = Fence::new(&self.fence_file);
        match self.service {
            "kv" => {
                let addr = get("HANZO_HA_KV_PROBE_ADDR").or_else(|| get("HANZO_HA_KV_ADDR")).ok_or("HANZO_HA_KV_ADDR is required")?;
                let min = get("HANZO_HA_KV_MIN_REPLICAS").map(|v| v.parse::<u32>().map_err(|e| e.to_string())).transpose()?.unwrap_or(1);
                let pw_file = get("HANZO_HA_KV_HOOK_PASSWORD_FILE")
                    .or_else(|| get("HANZO_HA_KV_PASSWORD_FILE"))
                    .map(PathBuf::from);
                let user = get("HANZO_HA_KV_HOOK_USER").or_else(|| get("HANZO_HA_KV_USER"));
                Ok(Arc::new(Hook::new(&self.node, fence, KvBackend::new(addr, pw_file, min).with_user(user))))
            }
            "pg" => {
                let file = get("HANZO_HA_PG_CONNINFO_FILE").ok_or("HANZO_HA_PG_CONNINFO_FILE is required")?;
                let slots = parse_replication_slots(get("HANZO_HA_PG_REPLICATION_SLOTS"))?;
                let sync = match get("HANZO_HA_PG_SYNC_NAMES").map(|v| v.trim().to_string()).filter(|v| !v.is_empty()) {
                    Some(v) if v.eq_ignore_ascii_case("auto") || v.eq_ignore_ascii_case("majority") => {
                        super::pg::majority_sync_names(&slots)
                    }
                    Some(v) => v,
                    None => super::pg::majority_sync_names(&slots),
                };
                let follow = get("HANZO_HA_PG_FOLLOW_CONNINFO")
                    .map(|v| FollowTemplate::parse(&v).map_err(|e| format!("HANZO_HA_PG_FOLLOW_CONNINFO: {e}")))
                    .transpose()?;
                let sql = PgSessions { conninfo_file: PathBuf::from(file), timeout: Duration::from_secs(10) };
                Ok(Arc::new(Hook::new(
                    &self.node,
                    fence,
                    PgBackend::new(sql, sync, follow).with_replication_slots(slots),
                )))
            }
            s => Err(format!("no hook for service {s} (HANZO_HA_{svc}_HOOK_URL)")),
        }
    }
}

/// Dedicated Tokio runtime shared by the loopback HA hooks so stalls on the main
/// `hanzod` runtime cannot pause `:9731` / `:9732` keepalives or promotions.
struct HookRuntime(Option<Arc<tokio::runtime::Runtime>>);

impl HookRuntime {
    fn new() -> Result<Self, String> {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("hanzo-ha-hook")
            .enable_all()
            .build()
            .map(|rt| Self(Some(Arc::new(rt))))
            .map_err(|e| format!("ha hook runtime: {e}"))
    }

    fn share(&self) -> Self {
        Self(self.0.clone())
    }

    async fn shutdown(&mut self) {
        if let Some(rt) = self.0.take().and_then(Arc::into_inner) {
            let _ = tokio::task::spawn_blocking(move || {
                rt.shutdown_timeout(Duration::from_secs(2));
            })
            .await;
        }
    }
}

impl Drop for HookRuntime {
    fn drop(&mut self) {
        if let Some(rt) = self.0.take().and_then(Arc::into_inner) {
            rt.shutdown_background();
        }
    }
}

/// Handle to a running loopback HA hook server + its dead-man watchdog.
/// Dropping or calling [`Self::shutdown`] cleanly terminates both tasks.
pub struct HookHandle {
    service: &'static str,
    addr: SocketAddr,
    stop: watch::Sender<bool>,
    task: Option<tokio::task::JoinHandle<std::io::Result<()>>>,
    rt: HookRuntime,
}

impl HookHandle {
    #[allow(dead_code)]
    pub fn service(&self) -> &'static str {
        self.service
    }

    #[allow(dead_code)]
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub async fn shutdown(mut self) {
        let _ = self.stop.send(true);
        if let Some(task) = self.task.take() {
            let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
        }
        self.rt.shutdown().await;
    }
}

impl Drop for HookHandle {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
    }
}

/// Serve until the listener fails. The hook starts fenced when its record says another node writes.
pub async fn serve(cfg: HookConfig, api: Arc<dyn Api>) -> std::io::Result<()> {
    api.init().await.map_err(|e| std::io::Error::other(e.message().to_string()))?;
    let l = TcpListener::bind(cfg.bind).await?;
    serve_on(l, cfg, api).await
}

/// Declare and start every hook the environment names (`HANZO_HA_{KV,PG}_HOOK_URL`).
/// A hook whose config is invalid or cannot bind fails startup. When the local engine is
/// not yet reachable at boot (e.g. a containerized database that starts after `hanzod`
/// serves Quasar-kine for k3s), the hook binds and completes `init()` in the background
/// once the engine comes up so boot never deadlocks.
pub async fn spawn_from_env(get: &dyn Fn(&str) -> Option<String>) -> Result<Vec<HookHandle>, String> {
    let mut rt: Option<HookRuntime> = None;
    let mut out = Vec::new();
    for svc in ["pg", "kv"] {
        let Some(cfg) = HookConfig::from_env(svc, get)? else { continue };
        let api = cfg.build(get)?;
        let hook_rt = match &rt {
            Some(r) => r.share(),
            None => {
                let r = HookRuntime::new()?;
                let shared = r.share();
                rt = Some(r);
                shared
            }
        };
        let (init_tx, init_rx) = tokio::sync::oneshot::channel();
        let bind_addr = cfg.bind;
        let (stop, rx) = watch::channel(false);
        let task = hook_rt.0.as_ref().expect("hook runtime").spawn(async move {
            let l = match TcpListener::bind(bind_addr).await {
                Ok(l) => l,
                Err(e) => {
                    let _ = init_tx.send(Err(format!("{svc} hook bind {bind_addr}: {e}")));
                    return Ok(());
                }
            };
            let addr = match l.local_addr() {
                Ok(a) => a,
                Err(e) => {
                    let _ = init_tx.send(Err(format!("{svc} hook addr: {e}")));
                    return Ok(());
                }
            };
            let initialized = match api.init().await {
                Ok(()) => true,
                Err(HookError::Engine(m)) => {
                    eprintln!("hanzod ha hook: {svc} deferred init (waiting for local engine): {m}");
                    false
                }
                Err(e) => {
                    let _ = init_tx.send(Err(format!("{svc} hook init: {}", e.message())));
                    return Ok(());
                }
            };
            eprintln!("hanzod ha hook: serving {svc} on {addr}");
            if init_tx.send(Ok(addr)).is_err() {
                return Ok(());
            }
            serve_until_with_init(l, cfg, api, rx, Arc::new(AtomicBool::new(initialized))).await
        });
        let addr = init_rx
            .await
            .map_err(|_| format!("{svc} hook runtime exited during startup"))??;
        out.push(HookHandle { service: svc, addr, stop, task: Some(task), rt: hook_rt });
    }
    Ok(out)
}

pub(crate) async fn serve_on(l: TcpListener, cfg: HookConfig, api: Arc<dyn Api>) -> std::io::Result<()> {
    let (_tx, rx) = watch::channel(false);
    serve_until(l, cfg, api, rx).await
}

pub(crate) async fn serve_until(
    l: TcpListener,
    cfg: HookConfig,
    api: Arc<dyn Api>,
    stop: watch::Receiver<bool>,
) -> std::io::Result<()> {
    serve_until_with_init(l, cfg, api, stop, Arc::new(AtomicBool::new(true))).await
}

async fn serve_until_with_init(
    l: TcpListener,
    cfg: HookConfig,
    api: Arc<dyn Api>,
    mut stop: watch::Receiver<bool>,
    initialized: Arc<AtomicBool>,
) -> std::io::Result<()> {
    let cfg = Arc::new(cfg);
    // The dead-man switch: an engine whose keepalives stopped fences itself.
    // Also completes deferred init once a k3s-hosted engine comes online after boot.
    let wd = api.clone();
    let wd_init = initialized.clone();
    let wd_svc = cfg.service;
    let mut wd_stop = stop.clone();
    let wd_task = tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_millis(250));
        loop {
            if *wd_stop.borrow() {
                break;
            }
            tokio::select! {
                _ = wd_stop.changed() => {
                    if *wd_stop.borrow() {
                        break;
                    }
                }
                _ = tick.tick() => {
                    if !wd_init.load(Ordering::Acquire) {
                        if wd.init().await.is_ok() {
                            wd_init.store(true, Ordering::Release);
                            eprintln!("hanzod ha hook: {wd_svc} initialized after engine became reachable");
                        }
                    } else {
                        let _ = wd.watchdog().await;
                    }
                }
            }
        }
    });
    let res = loop {
        if *stop.borrow() {
            break Ok(());
        }
        tokio::select! {
            _ = stop.changed() => {
                if *stop.borrow() {
                    break Ok(());
                }
            }
            accepted = l.accept() => {
                let (s, peer) = match accepted {
                    Ok(v) => v,
                    Err(e) => break Err(e),
                };
                if !peer.ip().is_loopback() {
                    continue;
                }
                let _ = s.set_nodelay(true);
                let (api, cfg, init_flag) = (api.clone(), cfg.clone(), initialized.clone());
                tokio::spawn(async move {
                    let _ = tokio::time::timeout(IO_TIMEOUT, handle(s, &cfg, api.as_ref(), &init_flag)).await;
                });
            }
        }
    };
    wd_task.abort();
    let _ = wd_task.await;
    res
}

async fn handle(s: TcpStream, cfg: &HookConfig, api: &dyn Api, initialized: &AtomicBool) -> std::io::Result<()> {
    let (r, mut w) = s.into_split();
    let mut r = BufReader::new(r);
    let mut line = String::new();
    r.read_line(&mut line).await?;
    let mut parts = line.split_whitespace();
    let (method, path) = (parts.next().unwrap_or("").to_string(), parts.next().unwrap_or("").to_string());
    let (mut len, mut auth) = (0usize, String::new());
    loop {
        let mut h = String::new();
        if r.read_line(&mut h).await? == 0 || h.trim().is_empty() {
            break;
        }
        if let Some((k, v)) = h.split_once(':') {
            match k.trim().to_ascii_lowercase().as_str() {
                "content-length" => len = v.trim().parse().unwrap_or(usize::MAX),
                "authorization" => auth = v.trim().to_string(),
                _ => {}
            }
        }
    }
    let (status, body) = if !authorized(&cfg.token_file, &auth).await {
        (401, err("unauthorized"))
    } else if len > MAX_BODY {
        (413, err("body too large"))
    } else {
        let mut body = vec![0u8; len];
        r.read_exact(&mut body).await?;
        route(&method, &path, &body, cfg, api, initialized).await
    };
    let text = match status {
        200 => "OK",
        401 => "Unauthorized",
        400 => "Bad Request",
        404 => "Not Found",
        409 => "Conflict",
        413 => "Payload Too Large",
        501 => "Not Implemented",
        _ => "Error",
    };
    let resp = format!(
        "HTTP/1.1 {status} {text}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    );
    w.write_all(resp.as_bytes()).await?;
    w.write_all(&body).await?;
    w.shutdown().await
}

fn err(m: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({ "error": m })).unwrap()
}

async fn authorized(token_file: &PathBuf, header: &str) -> bool {
    let Some(given) = header.strip_prefix("Bearer ") else { return false };
    let Ok(want) = tokio::fs::read_to_string(token_file).await else { return false };
    let (a, b) = (given.trim().as_bytes(), want.trim().as_bytes());
    !b.is_empty() && a.len() == b.len() && a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

async fn route(
    method: &str,
    path: &str,
    body: &[u8],
    cfg: &HookConfig,
    api: &dyn Api,
    initialized: &AtomicBool,
) -> (u16, Vec<u8>) {
    let reply = |r: Result<super::Position, HookError>| match r {
        Ok(p) => (200, serde_json::to_vec(&p).unwrap()),
        Err(e) => (e.status(), err(e.message())),
    };
    match (method, path) {
        ("GET", "/position") => {
            if !initialized.load(Ordering::Acquire) {
                match api.init().await {
                    Ok(()) => initialized.store(true, Ordering::Release),
                    Err(e) => return (e.status(), err(e.message())),
                }
            }
            reply(api.position().await)
        }
        ("POST", "/demote") | ("POST", "/promote") | ("POST", "/keepalive") => {
            let call: Call = match serde_json::from_slice(body) {
                Ok(c) => c,
                Err(e) => return (400, err(&format!("bad body: {e}"))),
            };
            if !call.service.is_empty() && call.service != cfg.service {
                return (400, err("service does not match this hook"));
            }
            let res = match path {
                "/demote" => api.demote(&call).await,
                "/keepalive" => {
                    if !initialized.load(Ordering::Acquire) {
                        match api.init().await {
                            Ok(()) => initialized.store(true, Ordering::Release),
                            Err(e) => return (e.status(), err(e.message())),
                        }
                    }
                    api.keepalive(&call).await
                }
                _ => api.promote(&call).await,
            };
            if res.is_ok() {
                initialized.store(true, Ordering::Release);
            }
            reply(res)
        }
        _ => (404, err("not found")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ha::hooks::kv::tests as kvt;

    async fn http(addr: SocketAddr, method: &str, path: &str, token: Option<&str>, body: &str) -> (u16, serde_json::Value) {
        let mut s = TcpStream::connect(addr).await.unwrap();
        let auth = token.map(|t| format!("Authorization: Bearer {t}\r\n")).unwrap_or_default();
        let req = format!("{method} {path} HTTP/1.1\r\nhost: x\r\n{auth}content-length: {}\r\n\r\n{body}", body.len());
        s.write_all(req.as_bytes()).await.unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        let status = out.split_whitespace().nth(1).unwrap().parse().unwrap();
        let json = out.split("\r\n\r\n").nth(1).and_then(|b| serde_json::from_str(b).ok()).unwrap_or_default();
        (status, json)
    }

    #[tokio::test]
    async fn http_surface_authenticates_and_serves_the_three_calls() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("tok"), "s3cret\n").unwrap();
        let (kv, _st) = kvt::fake(false, 99).await;
        let cfg = HookConfig {
            service: "kv",
            bind: "127.0.0.1:0".parse().unwrap(),
            token_file: d.path().join("tok"),
            node: "evo".into(),
            fence_file: d.path().join("fence"),
        };
        let api: Arc<dyn Api> = Arc::new(Hook::new("evo", Fence::new(&cfg.fence_file), KvBackend::new(kv, None, 1)));
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(serve_on(l, cfg, api));

        assert_eq!(http(addr, "GET", "/position", None, "").await.0, 401);
        assert_eq!(http(addr, "GET", "/position", Some("wrong!"), "").await.0, 401);
        let (c, p) = http(addr, "GET", "/position", Some("s3cret"), "").await;
        assert_eq!((c, p["role"].as_str(), p["position"].as_u64(), p["ready"].as_bool()), (200, Some("replica"), Some(99), Some(true)));
        assert_eq!((p["reseeded"].as_bool(), p["timeline"].is_null()), (Some(true), true));
        let body = r#"{"service":"kv","epoch":5,"holder":"evo","key":"/hanzo/ha/kv/master"}"#;
        let (c, p) = http(addr, "POST", "/promote", Some("s3cret"), body).await;
        assert_eq!((c, p["role"].as_str(), p["fenced_epoch"].as_u64()), (200, Some("primary"), Some(5)));
        assert_eq!(http(addr, "POST", "/promote", Some("s3cret"), body).await.0, 200); // idempotent
        let stale = r#"{"service":"kv","epoch":4,"holder":"evo","key":"k"}"#;
        assert_eq!(http(addr, "POST", "/promote", Some("s3cret"), stale).await.0, 409);
        assert_eq!(http(addr, "POST", "/demote", Some("s3cret"), stale).await.0, 409);
        let wrong = r#"{"service":"pg","epoch":9,"holder":"evo","key":"k"}"#;
        assert_eq!(http(addr, "POST", "/promote", Some("s3cret"), wrong).await.0, 400);
        assert_eq!(http(addr, "GET", "/nope", Some("s3cret"), "").await.0, 404);
    }

    #[test]
    fn the_pg_follow_conninfo_must_verify_the_writer_or_the_hook_does_not_build() {
        let build = |follow: Option<&'static str>| {
            let get = move |k: &str| match k {
                "HANZO_HA_PG_CONNINFO_FILE" => Some("/run/hanzo/pg.conninfo".to_string()),
                "HANZO_HA_PG_FOLLOW_CONNINFO" => follow.map(String::from),
                _ => None,
            };
            let cfg = HookConfig {
                service: "pg",
                bind: "127.0.0.1:0".parse().unwrap(),
                token_file: "/t".into(),
                node: "evo".into(),
                fence_file: "/f".into(),
            };
            cfg.build(&get).map(|_| ())
        };
        assert!(build(None).is_ok(), "a node that never follows needs no template");
        let good = "host=sql.hanzo.svc hostaddr={host} port={port} sslmode=verify-full sslrootcert=/etc/sql-tls/ca.crt";
        assert!(build(Some(good)).is_ok());
        let err = build(Some("host={host} port={port} sslmode=require")).unwrap_err();
        assert!(err.contains("HANZO_HA_PG_FOLLOW_CONNINFO") && err.contains("verify-full"), "{err}");
    }

    #[test]
    fn config_requires_loopback_and_a_token_file() {
        let env = |pairs: &'static [(&str, &str)]| {
            move |k: &str| pairs.iter().find(|(n, _)| *n == k).map(|(_, v)| v.to_string())
        };
        assert!(HookConfig::from_env("kv", &env(&[])).unwrap().is_none());
        let bad = env(&[("HANZO_HA_KV_HOOK_URL", "http://10.0.0.5:9732")]);
        assert!(HookConfig::from_env("kv", &bad).is_err());
        let no_tok = env(&[("HANZO_HA_KV_HOOK_URL", "http://127.0.0.1:9732"), ("HANZO_HA_NODE_ID", "evo")]);
        assert!(HookConfig::from_env("kv", &no_tok).is_err());
        let ok = env(&[
            ("HANZO_HA_KV_HOOK_URL", "http://127.0.0.1:9732"),
            ("HANZO_HA_KV_HOOK_TOKEN_FILE", "/run/t"),
            ("HANZO_HA_NODE_ID", "evo"),
            ("HANZO_HA_KV_FENCE_FILE", "/var/f"),
        ]);
        assert_eq!(HookConfig::from_env("kv", &ok).unwrap().unwrap().bind.port(), 9732);
    }

    #[tokio::test]
    async fn spawn_from_env_is_noop_when_disabled_and_shuts_down_cleanly_when_enabled() {
        // Disabled: no hook env vars -> no-op.
        let empty = |_: &str| None;
        assert!(spawn_from_env(&empty).await.unwrap().is_empty());

        // Blank URL is also treated as disabled.
        let blank = |k: &str| (k == "HANZO_HA_PG_HOOK_URL").then(|| "   ".to_string());
        assert!(spawn_from_env(&blank).await.unwrap().is_empty());

        // Enabled: starts KV hook on an ephemeral loopback port, serves requests, then shuts down cleanly.
        let d = tempfile::tempdir().unwrap();
        let tok = d.path().join("tok");
        let fence = d.path().join("fence");
        std::fs::write(&tok, "hook-tok\n").unwrap();
        let (kv_addr, st) = kvt::fake(true, 42).await;
        let url = "http://127.0.0.1:0".to_string();
        let tok_s = tok.to_string_lossy().into_owned();
        let fence_s = fence.to_string_lossy().into_owned();
        let get = move |k: &str| match k {
            "HANZO_HA_KV_HOOK_URL" => Some(url.clone()),
            "HANZO_HA_KV_HOOK_TOKEN_FILE" => Some(tok_s.clone()),
            "HANZO_HA_NODE_ID" => Some("node-a".into()),
            "HANZO_HA_KV_FENCE_FILE" => Some(fence_s.clone()),
            "HANZO_HA_KV_ADDR" => Some(kv_addr.clone()),
            _ => None,
        };

        let mut handles = spawn_from_env(&get).await.unwrap();
        assert_eq!(handles.len(), 1);
        let h = handles.remove(0);
        assert_eq!(h.service(), "kv");
        let addr = h.addr();
        assert!(addr.ip().is_loopback() && addr.port() > 0);
        // Init fenced the primary KV on startup.
        assert_eq!(st.lock().unwrap().min_replicas, 99);

        let (code, pos) = http(addr, "GET", "/position", Some("hook-tok"), "").await;
        assert_eq!(code, 200);
        assert_eq!(pos["position"].as_u64(), Some(42));
        #[cfg(target_os = "linux")]
        {
            let has_hook_thread = std::fs::read_dir("/proc/self/task")
                .unwrap()
                .filter_map(|e| e.ok())
                .filter_map(|e| std::fs::read_to_string(e.path().join("comm")).ok())
                .any(|c| c.trim() == "hanzo-ha-hook");
            assert!(has_hook_thread, "expected dedicated hanzo-ha-hook worker thread");
        }

        // Clean shutdown closes the listener.
        h.shutdown().await;
        assert!(TcpStream::connect(addr).await.is_err());
    }

    #[tokio::test]
    async fn spawn_from_env_defers_init_when_engine_not_up_yet() {
        let d = tempfile::tempdir().unwrap();
        let tok = d.path().join("tok");
        let fence = d.path().join("fence");
        std::fs::write(&tok, "hook-tok\n").unwrap();
        // Reserve and immediately drop a loopback port so nothing listens there yet.
        let closed_port = {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            l.local_addr().unwrap().port()
        };
        let url = "http://127.0.0.1:0".to_string();
        let tok_s = tok.to_string_lossy().into_owned();
        let fence_s = fence.to_string_lossy().into_owned();
        let dead_addr = format!("127.0.0.1:{closed_port}");
        let get = move |k: &str| match k {
            "HANZO_HA_KV_HOOK_URL" => Some(url.clone()),
            "HANZO_HA_KV_HOOK_TOKEN_FILE" => Some(tok_s.clone()),
            "HANZO_HA_NODE_ID" => Some("node-a".into()),
            "HANZO_HA_KV_FENCE_FILE" => Some(fence_s.clone()),
            "HANZO_HA_KV_ADDR" => Some(dead_addr.clone()),
            _ => None,
        };
        let mut handles = spawn_from_env(&get).await.unwrap();
        assert_eq!(handles.len(), 1);
        let h = handles.remove(0);
        // Hook is listening and fails closed (502) while the engine is unreachable.
        let (code, _) = http(h.addr(), "GET", "/position", Some("hook-tok"), "").await;
        assert_eq!(code, 502);
        h.shutdown().await;
    }

    #[tokio::test]
    async fn kv_hook_prefers_dedicated_hook_acl_credentials_over_probe_credentials() {
        let d = tempfile::tempdir().unwrap();
        let tok = d.path().join("tok");
        let fence = d.path().join("fence");
        let probe_pw = d.path().join("probe.pass");
        let hook_pw = d.path().join("ha.pass");
        std::fs::write(&tok, "hook-tok\n").unwrap();
        std::fs::write(&probe_pw, "probe-only-pass\n").unwrap();
        std::fs::write(&hook_pw, "ha-hook-pass\n").unwrap();

        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let kv_addr = l.local_addr().unwrap().to_string();
        let seen_auth = Arc::new(std::sync::Mutex::new(Vec::<Vec<String>>::new()));
        let seen_c = seen_auth.clone();
        tokio::spawn(async move {
            loop {
                let Ok((sock, _)) = l.accept().await else { return };
                let seen_c = seen_c.clone();
                tokio::spawn(async move {
                    let (r, mut w) = sock.into_split();
                    let mut r = BufReader::new(r);
                    while let Ok(super::super::kv::tests::FakeKv { .. }) = Ok::<_, ()>(super::super::kv::tests::FakeKv::default()) {
                        let mut line = String::new();
                        if r.read_line(&mut line).await.unwrap_or(0) == 0 {
                            return;
                        }
                        let n: usize = line.trim().trim_start_matches('*').parse().unwrap_or(0);
                        let mut parts = Vec::with_capacity(n);
                        for _ in 0..n {
                            let mut len_line = String::new();
                            if r.read_line(&mut len_line).await.unwrap_or(0) == 0 {
                                return;
                            }
                            let len: usize = len_line.trim().trim_start_matches('$').parse().unwrap_or(0);
                            let mut buf = vec![0u8; len + 2];
                            if r.read_exact(&mut buf).await.is_err() {
                                return;
                            }
                            buf.truncate(len);
                            parts.push(String::from_utf8_lossy(&buf).into_owned());
                        }
                        let cmd = parts.first().map(|s| s.to_uppercase()).unwrap_or_default();
                        let reply = match cmd.as_str() {
                            "AUTH" => {
                                seen_c.lock().unwrap().push(parts.clone());
                                "+OK\r\n".to_string()
                            }
                            "INFO" => {
                                let t = "role:slave\r\nslave_repl_offset:77\r\n";
                                format!("${}\r\n{}\r\n", t.len(), t)
                            }
                            "CONFIG" => "+OK\r\n".to_string(),
                            "SET" => "-READONLY replica\r\n".to_string(),
                            "CLIENT" => ":0\r\n".to_string(),
                            _ => "+OK\r\n".to_string(),
                        };
                        if w.write_all(reply.as_bytes()).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });

        let tok_s = tok.to_string_lossy().into_owned();
        let fence_s = fence.to_string_lossy().into_owned();
        let probe_s = probe_pw.to_string_lossy().into_owned();
        let hook_s = hook_pw.to_string_lossy().into_owned();
        let get = move |k: &str| match k {
            "HANZO_HA_KV_HOOK_URL" => Some("http://127.0.0.1:0".into()),
            "HANZO_HA_KV_HOOK_TOKEN_FILE" => Some(tok_s.clone()),
            "HANZO_HA_NODE_ID" => Some("node-a".into()),
            "HANZO_HA_KV_FENCE_FILE" => Some(fence_s.clone()),
            "HANZO_HA_KV_ADDR" => Some(kv_addr.clone()),
            "HANZO_HA_KV_PASSWORD_FILE" => Some(probe_s.clone()),
            "HANZO_HA_KV_HOOK_USER" => Some("ha".into()),
            "HANZO_HA_KV_HOOK_PASSWORD_FILE" => Some(hook_s.clone()),
            _ => None,
        };

        let mut handles = spawn_from_env(&get).await.unwrap();
        let h = handles.remove(0);
        let (code, pos) = http(h.addr(), "GET", "/position", Some("hook-tok"), "").await;
        assert_eq!(code, 200);
        assert_eq!(pos["position"].as_u64(), Some(77));
        let auths = seen_auth.lock().unwrap().clone();
        assert!(!auths.is_empty());
        assert_eq!(auths[0], vec!["AUTH", "ha", "ha-hook-pass"]);
        h.shutdown().await;
    }
}

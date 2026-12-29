// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Local HA engine hook surface: native binary ZAP over Unix domain sockets
//! (`zap+unix:///run/hanzo/{pg,kv}-ha-hook.sock`), with legacy loopback HTTP
//! (`http://127.0.0.1:<port>`) retained for zero-downtime migration.
//! Both transports enforce bearer-token authentication, bounded bodies, and
//! local-only access (UID peer credentials on Unix sockets; loopback on TCP).

use super::pg::{parse_replication_slots, FollowTemplate, PgSessions};
use super::{Api, Call, Fence, Hook, HookError, KvBackend, PgBackend};
use crate::ha::zap::{
    read_frame_async_bounded, write_frame_async, ZapFrame, MSG_HOOK_REQ, MSG_HOOK_RESP,
};
use std::fmt;
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::watch;

const MAX_BODY: usize = 8 * 1024;
const MAX_TOKEN_BYTES: usize = 4 * 1024;
/// Maximum payload bytes on a `zap+unix://` hook request frame (op + token + body).
pub const MAX_HOOK_ZAP_PAYLOAD: usize = 1 + 2 + MAX_TOKEN_BYTES + 4 + MAX_BODY;
const IO_TIMEOUT: Duration = Duration::from_secs(120);
/// How long an orderly stop tries to fence a held engine: past two renew steps.
const RETIRE_BUDGET: Duration = Duration::from_secs(12);

/// Default `zap+unix://` endpoints for PG and KV HA hooks (zero TCP ports).
#[allow(dead_code)]
pub const DEFAULT_PG_HOOK_URL: &str = "zap+unix:///run/hanzo/pg-ha-hook.sock";
#[allow(dead_code)]
pub const DEFAULT_KV_HOOK_URL: &str = "zap+unix:///run/hanzo/kv-ha-hook.sock";

/// Binary ZAP operation code carried inside `MSG_HOOK_REQ`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum HookOp {
    Position = 1,
    Promote = 2,
    Demote = 3,
    Keepalive = 4,
}

impl HookOp {
    pub fn from_byte(b: u8) -> Option<Self> {
        match b {
            1 => Some(Self::Position),
            2 => Some(Self::Promote),
            3 => Some(Self::Demote),
            4 => Some(Self::Keepalive),
            _ => None,
        }
    }

    pub fn from_method_path(method: &str, path: &str) -> Option<Self> {
        match (method, path) {
            ("GET", "/position") => Some(Self::Position),
            ("POST", "/promote") => Some(Self::Promote),
            ("POST", "/demote") => Some(Self::Demote),
            ("POST", "/keepalive") => Some(Self::Keepalive),
            _ => None,
        }
    }

    pub fn method_path(self) -> (&'static str, &'static str) {
        match self {
            Self::Position => ("GET", "/position"),
            Self::Promote => ("POST", "/promote"),
            Self::Demote => ("POST", "/demote"),
            Self::Keepalive => ("POST", "/keepalive"),
        }
    }
}

/// Encode a `MSG_HOOK_REQ` ZAP1 payload:
/// `[op: u8][token_len: u16 LE][token bytes][body_len: u32 LE][body bytes]`.
pub fn encode_hook_zap_request(op: HookOp, token: &str, body: &[u8]) -> Result<Vec<u8>, String> {
    let tok = token.trim().as_bytes();
    if tok.len() > MAX_TOKEN_BYTES {
        return Err("hook token too large".into());
    }
    if body.len() > MAX_BODY {
        return Err("hook body too large".into());
    }
    let mut out = Vec::with_capacity(1 + 2 + tok.len() + 4 + body.len());
    out.push(op as u8);
    out.extend_from_slice(&(tok.len() as u16).to_le_bytes());
    out.extend_from_slice(tok);
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(body);
    Ok(out)
}

/// Decode a `MSG_HOOK_REQ` ZAP1 payload into `(op, token, body)`.
pub fn decode_hook_zap_request(payload: &[u8]) -> Result<(HookOp, &str, &[u8]), &'static str> {
    if payload.len() < 1 + 2 + 4 {
        return Err("truncated hook request");
    }
    let op = HookOp::from_byte(payload[0]).ok_or("unknown hook op")?;
    let tok_len = u16::from_le_bytes([payload[1], payload[2]]) as usize;
    if tok_len > MAX_TOKEN_BYTES || payload.len() < 3 + tok_len + 4 {
        return Err("invalid hook token length");
    }
    let tok = std::str::from_utf8(&payload[3..3 + tok_len]).map_err(|_| "non-utf8 hook token")?;
    let body_len_off = 3 + tok_len;
    let body_len = u32::from_le_bytes([
        payload[body_len_off],
        payload[body_len_off + 1],
        payload[body_len_off + 2],
        payload[body_len_off + 3],
    ]) as usize;
    let body_off = body_len_off + 4;
    if body_len > MAX_BODY || payload.len() != body_off + body_len {
        return Err("invalid hook body length");
    }
    Ok((op, tok, &payload[body_off..]))
}

/// Bind target for one HA hook server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HookBind {
    /// Native binary ZAP over a local Unix domain socket (`zap+unix:///...`).
    #[cfg(unix)]
    ZapUnix(PathBuf),
    /// Legacy loopback HTTP (`http://127.0.0.1:<port>`).
    Http(SocketAddr),
}

impl fmt::Display for HookBind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            #[cfg(unix)]
            Self::ZapUnix(p) => write!(f, "zap+unix://{}", p.display()),
            Self::Http(a) => write!(f, "http://{a}"),
        }
    }
}

impl From<SocketAddr> for HookBind {
    fn from(a: SocketAddr) -> Self {
        Self::Http(a)
    }
}

/// Validate and extract the filesystem path from a `zap+unix:///abs/path` URL.
pub(crate) fn parse_zap_unix_path(url: &str) -> Result<PathBuf, String> {
    let trimmed = url.trim();
    let rest = trimmed
        .strip_prefix("zap+unix://")
        .ok_or_else(|| format!("hook url {url:?} must start with zap+unix://"))?;
    if !rest.starts_with('/') || rest.len() <= 1 || rest.ends_with('/') {
        return Err(format!("hook url {url:?} must name an absolute socket file path"));
    }
    if rest.chars().any(|c| c.is_whitespace() || c == '?' || c == '#') {
        return Err(format!("hook url {url:?} must not contain whitespace, query, or fragment"));
    }
    let path = PathBuf::from(rest);
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(format!("hook url {url:?} must not contain '..'"));
    }
    Ok(path)
}

#[derive(Debug, Clone)]
pub struct HookConfig {
    pub service: &'static str,
    pub bind: HookBind,
    pub token_file: PathBuf,
    pub node: String,
    pub fence_file: PathBuf,
}

impl HookConfig {
    /// `HANZO_HA_<SVC>_HOOK_URL` names the local endpoint the hook binds
    /// (`zap+unix:///run/hanzo/pg-ha-hook.sock` or legacy `http://127.0.0.1:9731`);
    /// a hook is declared only when it is set.
    pub fn from_env(service: &'static str, get: &dyn Fn(&str) -> Option<String>) -> Result<Option<Self>, String> {
        let svc = service.to_uppercase();
        let Some(url) = get(&format!("HANZO_HA_{svc}_HOOK_URL")).filter(|v| !v.trim().is_empty()) else {
            return Ok(None);
        };
        let raw = url.trim();
        let bind = if raw.starts_with("zap+unix://") {
            let path = parse_zap_unix_path(raw)
                .map_err(|e| format!("HANZO_HA_{svc}_HOOK_URL: {e}"))?;
            #[cfg(unix)]
            {
                HookBind::ZapUnix(path)
            }
            #[cfg(not(unix))]
            {
                let _ = path;
                return Err(format!("HANZO_HA_{svc}_HOOK_URL: zap+unix:// hooks require Unix"));
            }
        } else {
            let hostport = raw.trim_start_matches("http://").trim_end_matches('/');
            let sa: SocketAddr = hostport.parse().map_err(|e| format!("HANZO_HA_{svc}_HOOK_URL: {e}"))?;
            if !sa.ip().is_loopback() {
                return Err(format!("HANZO_HA_{svc}_HOOK_URL must be loopback, not {sa}"));
            }
            HookBind::Http(sa)
        };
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
                let kv_addr = get("HANZO_HA_KV_ADDR");
                let raw_addr = get("HANZO_HA_KV_PROBE_ADDR")
                    .or_else(|| kv_addr.clone())
                    .ok_or("HANZO_HA_KV_ADDR is required")?;
                let force_pq = kv_addr
                    .as_deref()
                    .is_some_and(crate::ha::kv_zap::is_zap_kv_url);
                let min = get("HANZO_HA_KV_MIN_REPLICAS")
                    .map(|v| v.parse::<u32>().map_err(|e| e.to_string()))
                    .transpose()?
                    .unwrap_or(1);
                let pw_file = get("HANZO_HA_KV_HOOK_PASSWORD_FILE")
                    .or_else(|| get("HANZO_HA_KV_PASSWORD_FILE"))
                    .map(PathBuf::from);
                let user = get("HANZO_HA_KV_HOOK_USER").or_else(|| get("HANZO_HA_KV_USER"));
                let mut backend = KvBackend::new(raw_addr.clone(), pw_file, min).with_user(user);
                if let Some(zap_cfg) = crate::ha::kv_zap::resolve_kv_zap_config(
                    "HANZO_HA_KV_PROBE_ADDR",
                    &raw_addr,
                    force_pq,
                    get,
                )? {
                    backend = backend.with_zap(zap_cfg);
                }
                Ok(Arc::new(Hook::new(&self.node, fence, backend)))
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
                let sql = PgSessions { conninfo_file: PathBuf::from(file), timeout: Duration::from_secs(5) };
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

/// Handle to a running local HA hook server + its dead-man watchdog.
/// Dropping or calling [`Self::shutdown`] cleanly terminates both tasks and removes
/// any owned Unix domain socket.
pub struct HookHandle {
    service: &'static str,
    endpoint: HookBind,
    #[cfg(unix)]
    unix_cleanup: Option<(PathBuf, u64)>,
    stop: watch::Sender<bool>,
    api: Arc<dyn Api>,
    task: Option<tokio::task::JoinHandle<std::io::Result<()>>>,
    rt: HookRuntime,
}

impl HookHandle {
    #[allow(dead_code)]
    pub fn service(&self) -> &'static str {
        self.service
    }

    #[allow(dead_code)]
    pub fn endpoint(&self) -> &HookBind {
        &self.endpoint
    }

    #[allow(dead_code)]
    pub fn addr(&self) -> Option<SocketAddr> {
        match &self.endpoint {
            HookBind::Http(a) => Some(*a),
            #[cfg(unix)]
            HookBind::ZapUnix(_) => None,
        }
    }

    #[allow(dead_code)]
    pub fn socket_path(&self) -> Option<&Path> {
        match &self.endpoint {
            #[cfg(unix)]
            HookBind::ZapUnix(p) => Some(p.as_path()),
            HookBind::Http(_) => None,
        }
    }

    #[cfg(unix)]
    fn cleanup_unix_socket(&mut self) {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        if let Some((path, inode)) = self.unix_cleanup.take() {
            if std::fs::symlink_metadata(&path)
                .is_ok_and(|m| m.ino() == inode && m.file_type().is_socket())
            {
                let _ = std::fs::remove_file(&path);
            }
        }
    }

    /// Fences the engine if this node holds the lease, then stops serving. The
    /// hook and its dead-man switch keep running until the fence is confirmed
    /// or [`RETIRE_BUDGET`] is spent, so a coordinator still stepping finds it
    /// cannot renew and holds elections.
    pub async fn shutdown(mut self) {
        let api = Arc::clone(&self.api);
        let fenced = tokio::time::timeout(RETIRE_BUDGET, async {
            while let Err(e) = api.retire().await {
                eprintln!("hanzod ha hook: {} not fenced on stop: {}", self.service, e.message());
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        })
        .await;
        if fenced.is_err() {
            eprintln!(
                "hanzod ha hook: {} STOPPING WITH AN ENGINE THAT WAS NOT CONFIRMED FENCED; stop it before another member writes",
                self.service
            );
        }
        let _ = self.stop.send(true);
        if let Some(task) = self.task.take() {
            let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
        }
        #[cfg(unix)]
        self.cleanup_unix_socket();
        self.rt.shutdown().await;
    }
}

impl Drop for HookHandle {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
        #[cfg(unix)]
        self.cleanup_unix_socket();
    }
}

/// Bind a private `0600` Unix domain socket, safely replacing only a dead stale socket
/// owned by the current UID (never unlinking live sockets or arbitrary files).
#[cfg(unix)]
async fn bind_zap_unix(path: &Path) -> std::io::Result<(UnixListener, u64)> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    // SAFETY: geteuid takes no arguments and cannot fail.
    let owner = unsafe { libc::geteuid() };
    if let Ok(m) = std::fs::symlink_metadata(path) {
        if !m.file_type().is_socket() || m.uid() != owner {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                format!("refusing to replace non-socket or foreign path {}", path.display()),
            ));
        }
        match UnixStream::connect(path).await {
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::NotFound
                ) =>
            {
                std::fs::remove_file(path)?;
            }
            _ => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::AddrInUse,
                    format!("hook socket {} is already active", path.display()),
                ));
            }
        }
    }
    let listener = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    let inode = std::fs::symlink_metadata(path)?.ino();
    Ok((listener, inode))
}

/// Serve until the listener fails. The hook starts fenced when its record says another node writes.
pub async fn serve(cfg: HookConfig, api: Arc<dyn Api>) -> std::io::Result<()> {
    api.init().await.map_err(|e| std::io::Error::other(e.message().to_string()))?;
    match &cfg.bind {
        #[cfg(unix)]
        HookBind::ZapUnix(path) => {
            let (l, _inode) = bind_zap_unix(path).await?;
            serve_on_unix(l, cfg, api).await
        }
        HookBind::Http(addr) => {
            let l = TcpListener::bind(*addr).await?;
            serve_on(l, cfg, api).await
        }
    }
}

/// How long one engine has to confirm a fence asked from outside the daemon.
const FENCE_BUDGET: Duration = Duration::from_secs(20);

/// Fences every engine this environment declares a hook for, without the
/// daemon: what is run once `hanzod` has stopped, however it stopped. It needs
/// the hooks' own settings and no lease, and says which engines it confirmed.
pub async fn fence_local(get: &dyn Fn(&str) -> Option<String>) -> Vec<(&'static str, Result<(), String>)> {
    let mut out = Vec::new();
    for svc in ["pg", "kv"] {
        let cfg = match HookConfig::from_env(svc, get) {
            Ok(Some(cfg)) => cfg,
            Ok(None) => continue,
            Err(e) => {
                out.push((svc, Err(e)));
                continue;
            }
        };
        let fenced = match cfg.build(get) {
            Err(e) => Err(e),
            Ok(api) => match tokio::time::timeout(FENCE_BUDGET, api.fence()).await {
                Ok(r) => r.map_err(|e| e.message().to_string()),
                Err(_) => Err("timed out".into()),
            },
        };
        out.push((svc, fenced));
    }
    out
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
        let bind_target = cfg.bind.clone();
        let (stop, rx) = watch::channel(false);
        let served = Arc::clone(&api);
        let task = hook_rt.0.as_ref().expect("hook runtime").spawn(async move {
            let api = served;
            match bind_target {
                #[cfg(unix)]
                HookBind::ZapUnix(path) => {
                    let (l, inode) = match bind_zap_unix(&path).await {
                        Ok(v) => v,
                        Err(e) => {
                            let _ = init_tx.send(Err(format!("{svc} hook bind zap+unix://{}: {e}", path.display())));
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
                            let _ = std::fs::remove_file(&path);
                            let _ = init_tx.send(Err(format!("{svc} hook init: {}", e.message())));
                            return Ok(());
                        }
                    };
                    let endpoint = HookBind::ZapUnix(path.clone());
                    eprintln!("hanzod ha hook: serving {svc} on {endpoint}");
                    if init_tx.send(Ok((endpoint, Some((path, inode))))).is_err() {
                        return Ok(());
                    }
                    serve_unix_until_with_init(l, cfg, api, rx, Arc::new(AtomicBool::new(initialized))).await
                }
                HookBind::Http(bind_addr) => {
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
                    let endpoint = HookBind::Http(addr);
                    eprintln!("hanzod ha hook: serving {svc} on {endpoint}");
                    if init_tx.send(Ok((endpoint, None))).is_err() {
                        return Ok(());
                    }
                    serve_until_with_init(l, cfg, api, rx, Arc::new(AtomicBool::new(initialized))).await
                }
            }
        });
        #[cfg(unix)]
        let (endpoint, unix_cleanup) = init_rx
            .await
            .map_err(|_| format!("{svc} hook runtime exited during startup"))??;
        #[cfg(not(unix))]
        let (endpoint, _unix_cleanup): (HookBind, Option<(PathBuf, u64)>) = init_rx
            .await
            .map_err(|_| format!("{svc} hook runtime exited during startup"))??;
        out.push(HookHandle {
            service: svc,
            endpoint,
            #[cfg(unix)]
            unix_cleanup,
            stop,
            api,
            task: Some(task),
            rt: hook_rt,
        });
    }
    Ok(out)
}

pub(crate) async fn serve_on(l: TcpListener, cfg: HookConfig, api: Arc<dyn Api>) -> std::io::Result<()> {
    let (_tx, rx) = watch::channel(false);
    serve_until(l, cfg, api, rx).await
}

#[cfg(unix)]
pub(crate) async fn serve_on_unix(
    l: UnixListener,
    cfg: HookConfig,
    api: Arc<dyn Api>,
) -> std::io::Result<()> {
    let (_tx, rx) = watch::channel(false);
    serve_unix_until_with_init(l, cfg, api, rx, Arc::new(AtomicBool::new(true))).await
}

pub(crate) async fn serve_until(
    l: TcpListener,
    cfg: HookConfig,
    api: Arc<dyn Api>,
    stop: watch::Receiver<bool>,
) -> std::io::Result<()> {
    serve_until_with_init(l, cfg, api, stop, Arc::new(AtomicBool::new(true))).await
}

fn spawn_watchdog(
    api: Arc<dyn Api>,
    initialized: Arc<AtomicBool>,
    svc: &'static str,
    mut stop: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_millis(250));
        loop {
            if *stop.borrow() {
                break;
            }
            tokio::select! {
                _ = stop.changed() => {
                    if *stop.borrow() {
                        break;
                    }
                }
                _ = tick.tick() => {
                    if !initialized.load(Ordering::Acquire) {
                        if api.init().await.is_ok() {
                            initialized.store(true, Ordering::Release);
                            eprintln!("hanzod ha hook: {svc} initialized after engine became reachable");
                        }
                    } else {
                        match api.watchdog().await {
                            Ok(false) => {}
                            Ok(true) => eprintln!("hanzod ha hook: {svc} watchdog fenced after keepalive expiry"),
                            Err(e) => crate::proc::rate_limited_eprintln(
                                &format!("ha.hook.{svc}.watchdog"),
                                &format!("hanzod ha hook: {svc} watchdog fence failed: {}", e.message()),
                            ),
                        }
                    }
                }
            }
        }
    })
}

#[cfg(unix)]
async fn serve_unix_until_with_init(
    l: UnixListener,
    cfg: HookConfig,
    api: Arc<dyn Api>,
    mut stop: watch::Receiver<bool>,
    initialized: Arc<AtomicBool>,
) -> std::io::Result<()> {
    let cfg = Arc::new(cfg);
    // SAFETY: geteuid takes no arguments and cannot fail.
    let owner = unsafe { libc::geteuid() };
    let wd_task = spawn_watchdog(api.clone(), initialized.clone(), cfg.service, stop.clone());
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
                let (s, _peer) = match accepted {
                    Ok(v) => v,
                    Err(e) => break Err(e),
                };
                if !s.peer_cred().is_ok_and(|cred| cred.uid() == owner) {
                    continue;
                }
                let (api, cfg, init_flag) = (api.clone(), cfg.clone(), initialized.clone());
                tokio::spawn(async move {
                    let _ = tokio::time::timeout(
                        IO_TIMEOUT,
                        handle_zap_unix(s, &cfg, api.as_ref(), &init_flag),
                    )
                    .await;
                });
            }
        }
    };
    wd_task.abort();
    let _ = wd_task.await;
    res
}

#[cfg(unix)]
async fn handle_zap_unix(
    s: UnixStream,
    cfg: &HookConfig,
    api: &dyn Api,
    initialized: &AtomicBool,
) -> std::io::Result<()> {
    let (mut r, mut w) = s.into_split();
    while let Some((frame, _)) = read_frame_async_bounded(&mut r, MAX_HOOK_ZAP_PAYLOAD).await? {
        let typed = frame.flags == super::wire::VERSION;
        let reject = |why: &str| if typed { vec![super::wire::VERSION as u8] } else { err(why) };
        let (status, payload) = if frame.flags != 0 && !typed {
            (400, Vec::new())
        } else if frame.msg_type != MSG_HOOK_REQ {
            (400, reject("unexpected ZAP message type"))
        } else {
            match decode_hook_zap_request(&frame.payload) {
                Err(m) => (400, reject(m)),
                Ok((op, token, body)) => {
                    if !authorized_token(&cfg.token_file, token).await {
                        (401, reject("unauthorized"))
                    } else if typed {
                        typed_route(op, body, cfg, api, initialized).await
                    } else {
                        let (method, path) = op.method_path();
                        route(method, path, body, cfg, api, initialized).await
                    }
                }
            }
        };
        let resp = ZapFrame {
            msg_type: MSG_HOOK_RESP,
            flags: status,
            req_id: frame.req_id,
            payload,
        };
        write_frame_async(&mut w, &resp).await?;
        w.flush().await?;
    }
    Ok(())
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
    let wd_task = spawn_watchdog(api.clone(), initialized.clone(), cfg.service, stop.clone());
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
    authorized_token(token_file, given).await
}

async fn authorized_token(token_file: &PathBuf, given: &str) -> bool {
    let Ok(want) = tokio::fs::read_to_string(token_file).await else { return false };
    let (a, b) = (given.trim().as_bytes(), want.trim().as_bytes());
    !b.is_empty() && a.len() == b.len() && a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

// Keep initialization, validation and mutations identical for both codecs.
async fn invoke(
    op: HookOp, call: Option<Call>, api: &dyn Api, initialized: &AtomicBool,
) -> Result<Option<super::Position>, HookError> {
    if matches!(op, HookOp::Position | HookOp::Keepalive) && !initialized.load(Ordering::Acquire) {
        api.init().await?;
        initialized.store(true, Ordering::Release);
    }
    if op == HookOp::Position {
        return api.position().await.map(Some);
    }
    let c = call.ok_or_else(|| HookError::Engine("missing call".into()))?;
    let position = match op {
        HookOp::Demote => api.demote(&c).await?,
        HookOp::Keepalive => Some(api.keepalive(&c).await?),
        HookOp::Promote => Some(api.promote(&c).await?),
        HookOp::Position => unreachable!(),
    };
    initialized.store(true, Ordering::Release);
    Ok(position)
}

#[cfg(unix)]
async fn typed_route(
    op: HookOp, body: &[u8], cfg: &HookConfig, api: &dyn Api, initialized: &AtomicBool,
) -> (u16, Vec<u8>) {
    use super::wire;
    let reject = |code| (code, vec![wire::VERSION as u8]);
    let call = match op {
        HookOp::Position if body.is_empty() => None,
        _ => match wire::decode_call(op, body) {
            Ok(c) if c.service == cfg.service => Some(c),
            _ => return reject(400),
        },
    };
    match invoke(op, call, api, initialized).await {
        Ok(Some(p)) => (200, wire::encode_position(&p)),
        // A demote whose fence took and whose position could not be read after it.
        Ok(None) => (200, vec![wire::VERSION as u8]),
        // The reason follows the version byte, so the caller's log names it.
        Err(e) => (e.status(), [&[wire::VERSION as u8][..], e.message().as_bytes()].concat()),
    }
}

async fn route(
    method: &str,
    path: &str,
    body: &[u8],
    cfg: &HookConfig,
    api: &dyn Api,
    initialized: &AtomicBool,
) -> (u16, Vec<u8>) {
    let Some(op) = HookOp::from_method_path(method, path) else {
        return (404, err("not found"));
    };
    let call = if op == HookOp::Position {
        None
    } else {
        match serde_json::from_slice::<Call>(body) {
            Ok(c) if c.service.is_empty() || c.service == cfg.service => Some(c),
            Ok(_) => return (400, err("service does not match this hook")),
            Err(e) => return (400, err(&format!("bad body: {e}"))),
        }
    };
    match invoke(op, call, api, initialized).await {
        Ok(Some(p)) => (200, serde_json::to_vec(&p).unwrap()),
        Ok(None) => (200, b"{}".to_vec()),
        Err(e) => (e.status(), err(e.message())),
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
            bind: HookBind::Http("127.0.0.1:0".parse().unwrap()),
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

    /// The typed surface and the client's reading of it, without a socket.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_typed_call_and_its_answer_cross_both_halves() {
        use super::super::wire;
        use crate::ha::promoter::{typed_reply, HookError as Refusal};
        let d = tempfile::tempdir().unwrap();
        let (kv, _st) = kvt::fake(false, 99).await;
        let cfg = HookConfig {
            service: "kv",
            bind: HookBind::Http("127.0.0.1:0".parse().unwrap()),
            token_file: d.path().join("tok"),
            node: "evo".into(),
            fence_file: d.path().join("fence"),
        };
        let api = Hook::new("evo", Fence::new(&cfg.fence_file), KvBackend::new(kv, None, 1));
        let initialized = AtomicBool::new(false);
        let call = |epoch, ttl_ms| Call {
            service: "kv".into(),
            epoch,
            holder: "evo".into(),
            key: "/hanzo/ha/kv/master".into(),
            follow: None,
            ttl_ms,
            unread: Vec::new(),
            detach: false,
            deadline_unix_ms: None,
        };
        let send = |op: HookOp, c: Call| {
            let body = wire::encode_call(op, &c).unwrap();
            let (cfg, api, initialized) = (&cfg, &api, &initialized);
            async move { typed_route(op, &body, cfg, api, initialized).await }
        };
        let (status, body) = send(HookOp::Promote, Call { unread: vec!["van".into()], ..call(5, None) }).await;
        let p = typed_reply("/promote", status, &body).unwrap().unwrap();
        assert_eq!((p.role.as_str(), p.fenced_epoch, p.position), ("primary", 5, Some(99)));
        assert_eq!(api.read_fence().unwrap().unread, ["van"]);
        let (status, body) = send(HookOp::Keepalive, call(4, Some(5_000))).await;
        assert_eq!(typed_reply("/keepalive", status, &body), Err(Refusal::Stale));
        // A refusal says why, and an answer of another version says nothing.
        let gone = Hook::new("evo", Fence::new(d.path().join("other")), KvBackend::new("127.0.0.1:1", None, 1));
        let body = wire::encode_call(HookOp::Promote, &call(5, None)).unwrap();
        let (status, body) = typed_route(HookOp::Promote, &body, &cfg, &gone, &initialized).await;
        let why = typed_reply("/promote", status, &body).unwrap_err().to_string();
        assert!(status == 502 && why.len() > "hook /promote answered 502: ".len(), "{why}");
        assert!(matches!(typed_reply("/promote", 409, &[1]), Err(Refusal::Failed(_))));
        assert!(matches!(typed_reply("/keepalive", 200, &[wire::VERSION as u8]), Err(Refusal::Failed(_))));
        assert_eq!(typed_reply("/demote", 200, &[wire::VERSION as u8]), Ok(None));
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
                bind: HookBind::Http("127.0.0.1:0".parse().unwrap()),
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
        assert_eq!(
            HookConfig::from_env("kv", &ok).unwrap().unwrap().bind,
            HookBind::Http("127.0.0.1:9732".parse().unwrap())
        );

        #[cfg(unix)]
        {
            let zap_ok = env(&[
                ("HANZO_HA_PG_HOOK_URL", "zap+unix:///run/hanzo/pg-ha-hook.sock"),
                ("HANZO_HA_PG_HOOK_TOKEN_FILE", "/run/t"),
                ("HANZO_HA_NODE_ID", "dgx"),
                ("HANZO_HA_PG_FENCE_FILE", "/var/f"),
            ]);
            assert_eq!(
                HookConfig::from_env("pg", &zap_ok).unwrap().unwrap().bind,
                HookBind::ZapUnix(PathBuf::from("/run/hanzo/pg-ha-hook.sock"))
            );
            let zap_rel = env(&[
                ("HANZO_HA_PG_HOOK_URL", "zap+unix://relative.sock"),
                ("HANZO_HA_PG_HOOK_TOKEN_FILE", "/run/t"),
                ("HANZO_HA_NODE_ID", "dgx"),
                ("HANZO_HA_PG_FENCE_FILE", "/var/f"),
            ]);
            assert!(HookConfig::from_env("pg", &zap_rel).is_err());
            let zap_traversal = env(&[
                ("HANZO_HA_PG_HOOK_URL", "zap+unix:///run/hanzo/../etc/passwd"),
                ("HANZO_HA_PG_HOOK_TOKEN_FILE", "/run/t"),
                ("HANZO_HA_NODE_ID", "dgx"),
                ("HANZO_HA_PG_FENCE_FILE", "/var/f"),
            ]);
            assert!(HookConfig::from_env("pg", &zap_traversal).is_err());
        }
    }

    #[tokio::test]
    async fn the_local_engines_are_fenced_without_a_running_hook() {
        let d = tempfile::tempdir().unwrap();
        let (kv_addr, st) = kvt::fake(true, 42).await;
        let tok = d.path().join("tok").to_string_lossy().into_owned();
        let fence = d.path().join("fence").to_string_lossy().into_owned();
        let get = move |k: &str| match k {
            "HANZO_HA_KV_HOOK_URL" => Some("http://127.0.0.1:0".to_string()),
            "HANZO_HA_KV_HOOK_TOKEN_FILE" => Some(tok.clone()),
            "HANZO_HA_NODE_ID" => Some("node-a".into()),
            "HANZO_HA_KV_FENCE_FILE" => Some(fence.clone()),
            "HANZO_HA_KV_ADDR" => Some(kv_addr.clone()),
            _ => None,
        };
        assert_eq!(fence_local(&get).await, vec![("kv", Ok(()))]);
        assert_eq!(st.lock().unwrap().min_replicas, 99);
        // An engine that does not answer is reported, never passed over.
        let gone = |k: &str| if k == "HANZO_HA_KV_ADDR" { Some("127.0.0.1:1".into()) } else { get(k) };
        assert!(fence_local(&gone).await[0].1.is_err());
    }

    #[tokio::test]
    async fn spawn_from_env_is_noop_when_disabled_and_shuts_down_cleanly_when_enabled() {
        // Disabled: no hook env vars -> no-op.
        let empty = |_: &str| None;
        assert!(spawn_from_env(&empty).await.unwrap().is_empty());

        assert!(fence_local(&empty).await.is_empty());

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
        let addr = h.addr().unwrap();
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
        // An orderly stop fences the engine this node holds the lease for.
        let call = r#"{"service":"kv","epoch":3,"holder":"node-a","key":"/hanzo/ha/kv/master","ttl_ms":30000}"#;
        let (code, _) = http(addr, "POST", "/promote", Some("hook-tok"), call).await;
        assert_eq!(code, 200);
        assert_eq!(st.lock().unwrap().min_replicas, 1);
        h.shutdown().await;
        assert_eq!(st.lock().unwrap().min_replicas, 99);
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
        let (code, _) = http(h.addr().unwrap(), "GET", "/position", Some("hook-tok"), "").await;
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
        let (code, pos) = http(h.addr().unwrap(), "GET", "/position", Some("hook-tok"), "").await;
        assert_eq!(code, 200);
        assert_eq!(pos["position"].as_u64(), Some(77));
        let auths = seen_auth.lock().unwrap().clone();
        assert!(!auths.is_empty());
        assert_eq!(auths[0], vec!["AUTH", "ha", "ha-hook-pass"]);
        h.shutdown().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn zap_unix_surface_authenticates_serves_all_ops_and_cleans_up_without_tcp() {
        let d = tempfile::tempdir().unwrap();
        let tok = d.path().join("tok");
        let fence = d.path().join("fence");
        let sock = d.path().join("run").join("kv-ha-hook.sock");
        std::fs::write(&tok, "zap-s3cret\n").unwrap();
        let (kv_addr, st) = kvt::fake(false, 314).await;
        let url = format!("zap+unix://{}", sock.display());
        let tok_s = tok.to_string_lossy().into_owned();
        let fence_s = fence.to_string_lossy().into_owned();
        let get = move |k: &str| match k {
            "HANZO_HA_KV_HOOK_URL" => Some(url.clone()),
            "HANZO_HA_KV_HOOK_TOKEN_FILE" => Some(tok_s.clone()),
            "HANZO_HA_NODE_ID" => Some("dgx".into()),
            "HANZO_HA_KV_FENCE_FILE" => Some(fence_s.clone()),
            "HANZO_HA_KV_ADDR" => Some(kv_addr.clone()),
            _ => None,
        };

        let mut handles = spawn_from_env(&get).await.unwrap();
        assert_eq!(handles.len(), 1);
        let h = handles.remove(0);
        assert_eq!(h.service(), "kv");
        assert!(h.addr().is_none(), "zap+unix hook must open no TCP port");
        assert_eq!(h.socket_path(), Some(sock.as_path()));
        assert!(sock.exists());

        // Raw ZAP1 roundtrip helper over Unix socket.
        async fn zap_call(
            sock: &Path,
            op: HookOp,
            token: &str,
            body: &str,
            flags: u16,
        ) -> (u16, Vec<u8>) {
            let mut s = UnixStream::connect(sock).await.unwrap();
            let payload = encode_hook_zap_request(op, token, body.as_bytes()).unwrap();
            write_frame_async(
                &mut s,
                &ZapFrame { msg_type: MSG_HOOK_REQ, flags, req_id: 7, payload },
            )
            .await
            .unwrap();
            s.flush().await.unwrap();
            let (resp, _) = read_frame_async_bounded(&mut s, MAX_HOOK_ZAP_PAYLOAD)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(resp.msg_type, MSG_HOOK_RESP);
            assert_eq!(resp.req_id, 7);
            (resp.flags, resp.payload)
        }

        // Auth checks (missing / wrong token -> 401).
        assert_eq!(zap_call(&sock, HookOp::Position, "", "", 0).await.0, 401);
        assert_eq!(zap_call(&sock, HookOp::Position, "wrong!", "", 0).await.0, 401);
        assert_eq!(zap_call(&sock, HookOp::Position, "wrong!", "", 2).await, (401, vec![2]));

        // A version mismatch must never process a valid legacy mutation.
        let legacy = r#"{"service":"kv","epoch":90,"holder":"dgx","key":"/hanzo/ha/kv/master"}"#;
        assert_eq!(zap_call(&sock, HookOp::Promote, "zap-s3cret", legacy, 99).await.0, 400);
        assert_eq!(zap_call(&sock, HookOp::Promote, "zap-s3cret", legacy, 2).await, (400, vec![2]));
        let (code, bytes) = zap_call(&sock, HookOp::Position, "zap-s3cret", "", 0).await;
        assert_eq!(code, 200);
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()["role"], "replica");

        // Full promoter::Hook client roundtrip over zap+unix://!
        let client = crate::ha::promoter::Hook {
            base: format!("zap+unix://{}", sock.display()),
            token_file: tok.clone(),
        };
        let pos = client.position().await.unwrap();
        assert_eq!(pos.role, "replica");
        assert_eq!(pos.position, Some(314));
        assert!(pos.ready);

        // Promote -> primary at epoch 5, idempotent, keepalive, stale 409 rejected.
        client.promote("kv", 5, "dgx", "/hanzo/ha/kv/master").await.unwrap();
        client.promote("kv", 5, "dgx", "/hanzo/ha/kv/master").await.unwrap();
        assert_eq!(st.lock().unwrap().min_replicas, 1);
        client
            .keepalive("kv", 5, "dgx", "/hanzo/ha/kv/master", Duration::from_secs(15))
            .await
            .unwrap();
        let stale = client.promote("kv", 4, "dgx", "/hanzo/ha/kv/master").await;
        assert_eq!(stale, Err(crate::ha::promoter::HookError::Stale));

        // Demote at epoch 6 -> fenced.
        client.demote("kv", 6, "evo", "/hanzo/ha/kv/master", None).await.unwrap();
        assert_eq!(st.lock().unwrap().min_replicas, 99);

        // The unchanged v0 client can still mutate and receive its old position representation.
        let (code, body) = zap_call(&sock, HookOp::Promote, "zap-s3cret", legacy, 0).await;
        assert_eq!(code, 200);
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&body).unwrap()["fenced_epoch"], 90);
        assert_eq!(client.position().await.unwrap().fenced_epoch, 90);

        // Clean shutdown removes the Unix socket file.
        h.shutdown().await;
        assert!(!sock.exists(), "socket file should be cleaned up on shutdown");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn typed_hook_never_replays_a_mutation_on_legacy_response() {
        let d = tempfile::tempdir().unwrap();
        let sock = d.path().join("pg.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let token_file = d.path().join("token");
        std::fs::write(&token_file, "local-test").unwrap();
        let client = crate::ha::promoter::Hook {
            base: format!("zap+unix://{}", sock.display()),
            token_file,
        };
        let server = async {
            let (mut socket, _) = listener.accept().await.unwrap();
            let (frame, _) = read_frame_async_bounded(&mut socket, MAX_HOOK_ZAP_PAYLOAD).await.unwrap().unwrap();
            assert_eq!((frame.msg_type, frame.flags), (MSG_HOOK_REQ, 2));
            let (op, _, body) = decode_hook_zap_request(&frame.payload).unwrap();
            assert_eq!(op, HookOp::Promote);
            assert_eq!(body, [1,0,7,0,0,0,0,0,0,0,1,0,0,0,b'a']);
            write_frame_async(&mut socket, &ZapFrame {
                msg_type: MSG_HOOK_RESP, flags: 200, req_id: frame.req_id,
                payload: br#"{"role":"primary","position":7}"#.to_vec(),
            }).await.unwrap();
            drop(socket);
        };
        let (reply, ()) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(client.promote("pg", 7, "a", "/hanzo/ha/pg/writer"), server)
        }).await.unwrap();
        assert!(matches!(reply, Err(crate::ha::promoter::HookError::Failed(_))));
        assert!(tokio::time::timeout(Duration::from_millis(25), listener.accept()).await.is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn zap_unix_replaces_stale_socket_and_rejects_non_socket() {
        let d = tempfile::tempdir().unwrap();
        let tok = d.path().join("tok");
        let fence = d.path().join("fence");
        let stale_sock = d.path().join("pg-ha-hook.sock");
        std::fs::write(&tok, "t\n").unwrap();

        // Create and drop a dead Unix listener so the stale socket inode remains.
        {
            let _dead = UnixListener::bind(&stale_sock).unwrap();
        }
        assert!(stale_sock.exists());

        let (kv_addr, _st) = kvt::fake(false, 10).await;
        let url = format!("zap+unix://{}", stale_sock.display());
        let tok_s = tok.to_string_lossy().into_owned();
        let fence_s = fence.to_string_lossy().into_owned();
        let get = move |k: &str| match k {
            "HANZO_HA_KV_HOOK_URL" => Some(url.clone()),
            "HANZO_HA_KV_HOOK_TOKEN_FILE" => Some(tok_s.clone()),
            "HANZO_HA_NODE_ID" => Some("dgx".into()),
            "HANZO_HA_KV_FENCE_FILE" => Some(fence_s.clone()),
            "HANZO_HA_KV_ADDR" => Some(kv_addr.clone()),
            _ => None,
        };
        let mut handles = spawn_from_env(&get).await.unwrap();
        assert_eq!(handles.len(), 1);
        handles.remove(0).shutdown().await;

        // Regular file at socket path must NEVER be unlinked.
        let regular = d.path().join("not-a-socket");
        std::fs::write(&regular, "keep-me").unwrap();
        let err = bind_zap_unix(&regular).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read_to_string(&regular).unwrap(), "keep-me");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn kv_hook_over_zap_unix_drives_pure_pq_zap_kv_with_zero_resp_or_http() {
        use crate::ha::kv_zap::tests::{spawn_mock_pq_zap_kv, MockZapKvState};
        use crate::ha::quasar_zap::tests::generate_ephemeral_pure_pq_pki;
        use crate::ha::quasar_zap::QuasarZapTlsConfig;

        let pki = generate_ephemeral_pure_pq_pki("kv-hook-server-e2e");
        let d = tempfile::tempdir().unwrap();
        let tok = d.path().join("tok");
        let fence = d.path().join("fence");
        let sock = d.path().join("kv-ha-hook.sock");
        let tls_dir = d.path().join("pq-tls");
        let pw_file = d.path().join("ha.pass");
        std::fs::create_dir_all(&tls_dir).unwrap();
        std::fs::write(&tok, "zap-hook-tok\n").unwrap();
        std::fs::write(&pw_file, "kv-pq-secret\n").unwrap();
        std::fs::write(tls_dir.join("ca.crt"), &pki.ca_cert_pem).unwrap();
        std::fs::write(tls_dir.join("tls.crt"), &pki.client_cert_pem).unwrap();
        std::fs::write(tls_dir.join("tls.key"), &pki.client_key_pem).unwrap();

        let server_tls = QuasarZapTlsConfig {
            enabled: true,
            require_client_cert: true,
            cert_pem: Some(pki.server_cert_pem),
            key_pem: Some(pki.server_key_pem),
            ca_pem: Some(pki.ca_cert_pem),
            ..Default::default()
        };
        let (kv_addr, st) = spawn_mock_pq_zap_kv(
            server_tls,
            MockZapKvState {
                master: false,
                offset: 901,
                require_auth: Some((Some("ha".into()), "kv-pq-secret".into())),
                ..Default::default()
            },
        )
        .await;

        let url = format!("zap+unix://{}", sock.display());
        let tok_s = tok.to_string_lossy().into_owned();
        let fence_s = fence.to_string_lossy().into_owned();
        let tls_dir_s = tls_dir.to_string_lossy().into_owned();
        let pw_s = pw_file.to_string_lossy().into_owned();
        let probe_url = format!("zap+pq://{kv_addr}");
        let get = move |k: &str| match k {
            "HANZO_HA_KV_HOOK_URL" => Some(url.clone()),
            "HANZO_HA_KV_HOOK_TOKEN_FILE" => Some(tok_s.clone()),
            "HANZO_HA_NODE_ID" => Some("dgx".into()),
            "HANZO_HA_KV_FENCE_FILE" => Some(fence_s.clone()),
            "HANZO_HA_KV_ADDR" => Some(probe_url.clone()),
            "HANZO_HA_KV_ZAP_TLS_DIR" => Some(tls_dir_s.clone()),
            "HANZO_HA_KV_ZAP_SERVER_NAME" => Some("localhost".into()),
            "HANZO_HA_KV_HOOK_USER" => Some("ha".into()),
            "HANZO_HA_KV_HOOK_PASSWORD_FILE" => Some(pw_s.clone()),
            _ => None,
        };

        let mut handles = spawn_from_env(&get).await.unwrap();
        assert_eq!(handles.len(), 1);
        let h = handles.remove(0);
        assert!(h.addr().is_none(), "zap+unix hook must open zero TCP ports");

        let client = crate::ha::promoter::Hook {
            base: format!("zap+unix://{}", sock.display()),
            token_file: tok.clone(),
        };
        let pos = client.position().await.unwrap();
        assert_eq!((pos.role.as_str(), pos.position, pos.ready), ("replica", Some(901), true));

        // Promote -> REPLICAOF NO ONE over Pure-PQ binary ZAP
        client.promote("kv", 10, "dgx", "/hanzo/ha/kv/master").await.unwrap();
        assert!(st.lock().unwrap().master);

        // Demote + follow -> REPLICAOF <host> <port> over Pure-PQ binary ZAP
        client
            .demote("kv", 11, "evo", "/hanzo/ha/kv/master", Some("192.0.2.9:9653"))
            .await
            .unwrap();
        {
            let s = st.lock().unwrap();
            assert!(!s.master);
            assert_eq!(s.following.as_deref(), Some("192.0.2.9:9653"));
        }

        h.shutdown().await;
    }
}

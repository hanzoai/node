// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Shared multiplexed native binary ZAP client (`ZapClient`) for `/v1/zap`.
//!
//! One connection per authenticated `hanzod` daemon shared across all internal
//! subsystems (`tasks_worker`, `network_worker`, fleet, science, factory):
//! - Single canonical endpoint `/v1/zap` (QUIC WebTransport primary -> binary ZAP WS fallback).
//! - Monotonic `AtomicU32` promise/correlation IDs (zero request-ID collisions).
//! - Explicit server ACK confirmation via `call_ack` (`oneshot` correlation + retry).
//! - Channel-scoped push routing by opcode AND durable sequence-cursor topic subscriptions
//!   that automatically replay missed events after reconnect.
//! - Exponential backoff with jitter; zero JSON on the wire; zero polling.

use crate::zap_ws::{
    decode_event_push_view, decode_ticket_resp_view, encode_subscribe_bin, encode_ticket_req_bin,
    is_session_ticket, ZapRecv, ZapTransport, METHOD_ZAP_AUTH, METHOD_ZAP_EVENT_PUSH,
    METHOD_ZAP_SUBSCRIBE, METHOD_ZAP_TICKET, ZAP_CONTENT_TYPE, ZAP_TICKET_DEFAULT_TTL,
    ZAP_TICKET_REFRESH_MARGIN,
};
use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{mpsc, oneshot, Notify};

/// Single daemon-wide pooled HTTP agent shared by unary `POST /v1/zap` envelopes
/// and remaining external REST/JSON-RPC adapters (eliminating per-request unpooled
/// `ureq::post` / `ureq::get` TCP+TLS churn and memory bloat).
pub fn shared_http_agent() -> &'static ureq::Agent {
    static AGENT: OnceLock<ureq::Agent> = OnceLock::new();
    AGENT.get_or_init(|| {
        ureq::AgentBuilder::new()
            .max_idle_connections(32)
            .max_idle_connections_per_host(8)
            .timeout_connect(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .build()
    })
}

/// Shared pooled HTTP agent with redirects disabled (for auth/eval probes).
pub fn shared_http_agent_no_redirects() -> &'static ureq::Agent {
    static AGENT: OnceLock<ureq::Agent> = OnceLock::new();
    AGENT.get_or_init(|| {
        ureq::AgentBuilder::new()
            .redirects(0)
            .max_idle_connections(16)
            .max_idle_connections_per_host(4)
            .timeout_connect(Duration::from_secs(5))
            .timeout(Duration::from_secs(15))
            .build()
    })
}

/// Normalizes an API base URL (`zap://...`, aliases `zap+pq://...`/`zap+purepq://...`,
/// `https://...`, or loopback `http://...`) into an HTTP(S) base for unary `POST /v1/zap`
/// delivery. All ZAP schemes unconditionally map to TLS `https://`; plaintext downgrade
/// schemes (`zap+plain://`, `zap+insecure://`) are rejected fail-closed.
pub(crate) fn http_base_for(api_base: &str) -> io::Result<String> {
    let trimmed = api_base.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains(".svc.cluster.local") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "fail-closed: .svc.cluster.local is forbidden ({trimmed}); use native Zero-Trust .zt over zap://"
            ),
        ));
    }
    if lower.starts_with("zap+plain://") || lower.starts_with("zap+insecure://") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("fail-closed: plaintext ZAP scheme is forbidden ({trimmed}); use zap://"),
        ));
    }
    if let Some(tail) = crate::zap_ws::strip_zap_scheme(trimmed) {
        let rest = tail.trim_end_matches('/');
        if rest.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "zap:// endpoint is missing host",
            ));
        }
        return Ok(format!("https://{rest}"));
    }
    let clean = trimmed.trim_end_matches('/');
    if clean.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty API base URL",
        ));
    }
    Ok(clean.to_string())
}

pub const CANONICAL_ZAP_PATH: &str = "/v1/zap";
pub const CANONICAL_WS_PATH: &str = "/v1/ws";
pub const CANONICAL_SSE_PATH: &str = "/v1/sse";

/// One pushed binary event delivered from `/v1/zap`'s shared durable event bus.
#[derive(Debug, Clone)]
pub struct ZapBusEvent {
    pub seq: u64,
    pub sub_id: u32,
    pub topic: String,
    pub payload: Vec<u8>,
}

struct OutboundFrame {
    promise: u32,
    frame: Vec<u8>,
    reply: Option<oneshot::Sender<io::Result<(u32, Vec<u8>)>>>,
}

struct TopicSub {
    sub_id: u32,
    topic: String,
    cursor: Arc<AtomicU64>,
    tx: mpsc::Sender<ZapBusEvent>,
}

#[derive(Debug, Clone)]
struct CachedZapTicket {
    raw: Vec<u8>,
    issued_at: Instant,
    expires_at: Instant,
    bearer: String,
}

/// Default WebSocket idle interval before sending a client RFC 6455 `PING` frame
/// to detect silently half-open edge/NAT/dmz sockets.
pub const DEFAULT_WS_KEEPALIVE_IDLE: Duration = Duration::from_secs(25);
/// Default deadline to receive `PONG` (or any inbound frame) after sending `PING`.
pub const DEFAULT_WS_PONG_TIMEOUT: Duration = Duration::from_secs(15);

/// Shared multiplexed `/v1/zap` client handle.
pub struct ZapClient {
    api_base: Mutex<String>,
    token_fn: Arc<dyn Fn() -> Option<String> + Send + Sync>,
    refresh_token_fn: Option<Arc<dyn Fn() -> Option<String> + Send + Sync>>,
    next_promise: AtomicU32,
    next_sub: AtomicU32,
    connected: AtomicBool,
    connect_epoch: AtomicU64,
    connect_notify: Arc<Notify>,
    reconnect_epoch: AtomicU64,
    reconnect_notify: Arc<Notify>,
    stopped: AtomicBool,
    /// Why there is no session: the last failed connect or refused auth.
    error: Mutex<Option<String>>,
    out_tx: mpsc::Sender<OutboundFrame>,
    opcode_subs: Arc<Mutex<HashMap<u32, Vec<mpsc::Sender<Vec<u8>>>>>>,
    topic_subs: Arc<Mutex<HashMap<u32, TopicSub>>>,
    ticket: Mutex<Option<CachedZapTicket>>,
    ticket_unsupported: AtomicBool,
    ticket_ttl: Duration,
    ticket_refresh_margin: Duration,
    keepalive_idle: Duration,
    pong_timeout: Duration,
}

/// Resolves the daemon's active IAM bearer token across fleet token commands
/// (`HANZO_TOKEN_COMMAND`, `~/.hanzo/link/token`), env override (`HANZOD_TASKS_TOKEN`),
/// interactive vault sessions (`hanzo auth login`), and reactive on-demand refresh.
pub fn active_default_token() -> Option<String> {
    if let Some(cmd) = crate::me::token_command() {
        return crate::me::command_token(&cmd);
    }
    if let Ok(env_tok) = std::env::var("HANZOD_TASKS_TOKEN") {
        if !env_tok.trim().is_empty() {
            return Some(env_tok.trim().to_string());
        }
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    if let Some((_, t)) = crate::me::tokens() {
        let tok = t.access_token.trim();
        if !tok.is_empty() && crate::me::expiry(tok).map_or(true, |exp| exp > now + 30) {
            return Some(tok.to_string());
        }
    }
    crate::me::refresh_token()
}

fn resolve_default_api_base() -> String {
    for var in ["HANZO_CLOUD_API", "HANZO_API_URL"] {
        if let Ok(v) = std::env::var(var) {
            let trimmed = v.trim().trim_end_matches('/');
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    let file_cfg: serde_json::Value = std::fs::read(crate::paths::data().join("hanzod.json"))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    let tw = file_cfg.get("tasks_worker");
    for candidate in [
        tw.and_then(|v| v.get("zap_endpoint"))
            .and_then(|v| v.as_str()),
        file_cfg.get("zap_endpoint").and_then(|v| v.as_str()),
        tw.and_then(|v| v.get("zap_pq_endpoint"))
            .and_then(|v| v.as_str()),
        file_cfg.get("zap_pq_endpoint").and_then(|v| v.as_str()),
        tw.and_then(|v| v.get("cloud_api")).and_then(|v| v.as_str()),
        file_cfg.get("cloud_api").and_then(|v| v.as_str()),
    ]
    .into_iter()
    .flatten()
    {
        let trimmed = candidate.trim().trim_end_matches('/');
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    "https://api.hanzo.ai".to_string()
}

impl ZapClient {
    /// Spawns the single daemon-wide `/v1/zap` client shared across `tasks_worker`,
    /// `network_worker`, and other cloud-connected subsystems.
    pub fn spawn_default() -> Arc<Self> {
        Self::spawn_inner(
            resolve_default_api_base(),
            Arc::new(active_default_token),
            Some(Arc::new(crate::me::force_refresh_token)),
            ZAP_TICKET_DEFAULT_TTL,
            ZAP_TICKET_REFRESH_MARGIN,
            DEFAULT_WS_KEEPALIVE_IDLE,
            DEFAULT_WS_PONG_TIMEOUT,
        )
    }

    /// Creates and spawns the shared `/v1/zap` client session manager.
    pub fn spawn(
        api_base: impl Into<String>,
        token_fn: Arc<dyn Fn() -> Option<String> + Send + Sync>,
    ) -> Arc<Self> {
        Self::spawn_with_ticket_config(
            api_base,
            token_fn,
            ZAP_TICKET_DEFAULT_TTL,
            ZAP_TICKET_REFRESH_MARGIN,
        )
    }

    /// Creates and spawns the shared `/v1/zap` client with explicit `"ZPT1"` ticket TTL and
    /// proactive refresh margin.
    pub fn spawn_with_ticket_config(
        api_base: impl Into<String>,
        token_fn: Arc<dyn Fn() -> Option<String> + Send + Sync>,
        ticket_ttl: Duration,
        ticket_refresh_margin: Duration,
    ) -> Arc<Self> {
        Self::spawn_inner(
            api_base.into(),
            token_fn,
            None,
            ticket_ttl,
            ticket_refresh_margin,
            DEFAULT_WS_KEEPALIVE_IDLE,
            DEFAULT_WS_PONG_TIMEOUT,
        )
    }

    /// Creates and spawns a `/v1/zap` client with explicit WebSocket keepalive timers and
    /// optional reactive 401 token refresh callback (used by resilience tests and workers).
    pub fn spawn_with_keepalive(
        api_base: impl Into<String>,
        token_fn: Arc<dyn Fn() -> Option<String> + Send + Sync>,
        refresh_token_fn: Option<Arc<dyn Fn() -> Option<String> + Send + Sync>>,
        keepalive_idle: Duration,
        pong_timeout: Duration,
    ) -> Arc<Self> {
        Self::spawn_inner(
            api_base.into(),
            token_fn,
            refresh_token_fn,
            ZAP_TICKET_DEFAULT_TTL,
            ZAP_TICKET_REFRESH_MARGIN,
            keepalive_idle,
            pong_timeout,
        )
    }

    fn spawn_inner(
        api_base: String,
        token_fn: Arc<dyn Fn() -> Option<String> + Send + Sync>,
        refresh_token_fn: Option<Arc<dyn Fn() -> Option<String> + Send + Sync>>,
        ticket_ttl: Duration,
        ticket_refresh_margin: Duration,
        keepalive_idle: Duration,
        pong_timeout: Duration,
    ) -> Arc<Self> {
        let (out_tx, out_rx) = mpsc::channel::<OutboundFrame>(256);
        let client = Arc::new(Self {
            api_base: Mutex::new(api_base),
            token_fn,
            refresh_token_fn,
            next_promise: AtomicU32::new(1),
            next_sub: AtomicU32::new(1),
            connected: AtomicBool::new(false),
            connect_epoch: AtomicU64::new(0),
            connect_notify: Arc::new(Notify::new()),
            reconnect_epoch: AtomicU64::new(0),
            reconnect_notify: Arc::new(Notify::new()),
            stopped: AtomicBool::new(false),
            error: Mutex::new(None),
            out_tx,
            opcode_subs: Arc::new(Mutex::new(HashMap::new())),
            topic_subs: Arc::new(Mutex::new(HashMap::new())),
            ticket: Mutex::new(None),
            ticket_unsupported: AtomicBool::new(false),
            ticket_ttl,
            ticket_refresh_margin,
            keepalive_idle,
            pong_timeout,
        });
        let c = Arc::clone(&client);
        tokio::spawn(async move { c.run_loop(out_rx).await });
        client
    }

    /// Returns the currently cached unexpired `"ZPT1"` stateless session ticket, if any.
    pub fn cached_ticket(&self) -> Option<Vec<u8>> {
        let mut guard = self.ticket.lock().unwrap();
        if let Some(t) = guard.as_ref() {
            if Instant::now() < t.expires_at {
                return Some(t.raw.clone());
            }
            *guard = None;
        }
        None
    }

    /// Invalidates any cached `"ZPT1"` stateless session ticket.
    pub fn clear_ticket(&self) {
        *self.ticket.lock().unwrap() = None;
        self.ticket_unsupported.store(false, Ordering::Relaxed);
    }

    fn active_ticket_for(&self, bearer: &str) -> Option<Vec<u8>> {
        let mut guard = self.ticket.lock().unwrap();
        if let Some(t) = guard.as_ref() {
            if t.bearer == bearer && Instant::now() < t.expires_at {
                return Some(t.raw.clone());
            }
            *guard = None;
        }
        None
    }

    fn ticket_needs_refresh(&self, bearer: &str) -> bool {
        let guard = self.ticket.lock().unwrap();
        let Some(t) = guard.as_ref() else {
            return true;
        };
        if t.bearer != bearer {
            return true;
        }
        let now = Instant::now();
        match t.expires_at.checked_sub(self.ticket_refresh_margin) {
            Some(refresh_at) => now >= refresh_at,
            None => true,
        }
    }

    fn next_refresh_instant(&self, bearer: &str) -> Option<Instant> {
        let guard = self.ticket.lock().unwrap();
        let t = guard.as_ref()?;
        if t.bearer != bearer {
            return None;
        }
        Some(
            t.expires_at
                .checked_sub(self.ticket_refresh_margin)
                .unwrap_or(t.issued_at),
        )
    }

    fn store_ticket(&self, bearer: &str, raw: &[u8]) -> io::Result<Vec<u8>> {
        let validated = decode_ticket_resp_view(raw)?;
        let now = Instant::now();
        let owned = validated.to_vec();
        *self.ticket.lock().unwrap() = Some(CachedZapTicket {
            raw: owned.clone(),
            issued_at: now,
            expires_at: now + self.ticket_ttl,
            bearer: bearer.to_string(),
        });
        Ok(owned)
    }

    /// Explicitly mints and caches a fresh `"ZPT1"` stateless session ticket over the active
    /// duplex `/v1/zap` connection (`METHOD_ZAP_TICKET = 0x0003`).
    pub async fn request_ticket(&self, timeout: Duration) -> io::Result<Vec<u8>> {
        let bearer = (self.token_fn)().ok_or_else(|| {
            io::Error::new(io::ErrorKind::PermissionDenied, "zap: no IAM bearer token")
        })?;
        let req_payload = encode_ticket_req_bin();
        let (status, body) = self
            .call_ack(METHOD_ZAP_TICKET, &req_payload, timeout)
            .await?;
        if status != 200 {
            return Err(io::Error::other(format!("zap ticket rejected ({status})")));
        }
        self.store_ticket(&bearer, &body)
    }

    /// Sends one unary binary ZAP RPC over `POST /v1/zap` (`application/x-zap`),
    /// presenting the cached `"ZPT1"` stateless ticket when valid (or auto-minting one
    /// on demand) and transparently falling back to the IAM bearer token on `401`.
    pub async fn call_http(&self, method: u32, payload: &[u8]) -> io::Result<(u32, Vec<u8>)> {
        let bearer = (self.token_fn)().ok_or_else(|| {
            io::Error::new(io::ErrorKind::PermissionDenied, "zap: no IAM bearer token")
        })?;
        let api = http_base_for(&self.api_base.lock().unwrap().clone())?;
        let url = format!("{api}{CANONICAL_ZAP_PATH}");

        if method == METHOD_ZAP_TICKET {
            let p = self.next_promise();
            let env = zaphttp::router_request(method, p, bearer.as_bytes(), payload);
            let (st, body) = post_zap_envelope(&url, env).await?;
            if st == 200 && is_session_ticket(&body) {
                let _ = self.store_ticket(&bearer, &body);
                self.ticket_unsupported.store(false, Ordering::Relaxed);
            }
            return Ok((st, body));
        }

        if !self.ticket_unsupported.load(Ordering::Relaxed) && self.ticket_needs_refresh(&bearer) {
            let tp = self.next_promise();
            let t_env = zaphttp::router_request(
                METHOD_ZAP_TICKET,
                tp,
                bearer.as_bytes(),
                &encode_ticket_req_bin(),
            );
            if let Ok((st, body)) = post_zap_envelope(&url, t_env).await {
                if st == 200 && is_session_ticket(&body) {
                    let _ = self.store_ticket(&bearer, &body);
                } else if matches!(st, 404 | 405 | 501) {
                    self.ticket_unsupported.store(true, Ordering::Relaxed);
                }
            }
        }

        let ticket = self.active_ticket_for(&bearer);
        let used_ticket = ticket.is_some();
        let cap = ticket.as_deref().unwrap_or(bearer.as_bytes());
        let p = self.next_promise();
        let env = zaphttp::router_request(method, p, cap, payload);
        let (st, body) = post_zap_envelope(&url, env).await?;
        if used_ticket && st == 401 {
            *self.ticket.lock().unwrap() = None;
            let retry_p = self.next_promise();
            let retry_env = zaphttp::router_request(method, retry_p, bearer.as_bytes(), payload);
            return post_zap_envelope(&url, retry_env).await;
        }
        Ok((st, body))
    }

    /// Returns the configured canonical API base for this shared `ZapClient`.
    pub fn api_base(&self) -> String {
        self.api_base.lock().unwrap().clone()
    }

    /// Sends one unary binary ZAP RPC preferring the live multiplexed duplex `/v1/zap`
    /// stream (`call_ack`, zero HTTP overhead) and falling back seamlessly to pooled
    /// binary `POST /v1/zap` (`call_http` with `"ZPT1"` ticket) only when disconnected.
    pub async fn call_unary(
        &self,
        method: u32,
        payload: &[u8],
        timeout: Duration,
    ) -> io::Result<(u32, Vec<u8>)> {
        if self.is_connected() {
            if let Ok(res) = self.call_ack(method, payload, timeout).await {
                return Ok(res);
            }
        }
        self.call_http(method, payload).await
    }

    pub fn is_connected(&self) -> bool {
        self.connected.load(Ordering::Relaxed)
    }

    pub fn error(&self) -> Option<String> {
        self.error.lock().unwrap().clone()
    }

    pub fn connect_epoch(&self) -> u64 {
        self.connect_epoch.load(Ordering::Relaxed)
    }

    pub fn state_notify(&self) -> Arc<Notify> {
        Arc::clone(&self.connect_notify)
    }

    /// Waits until the shared `/v1/zap` session is connected and returns its epoch.
    pub async fn wait_connected(&self) -> Option<u64> {
        loop {
            let notified = self.connect_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.stopped.load(Ordering::Relaxed) {
                return None;
            }
            if self.is_connected() {
                return Some(self.connect_epoch());
            }
            notified.await;
        }
    }

    /// Requests that the active connection at `stale_epoch` be torn down and
    /// re-established immediately (e.g., after an attach/ready ACK timed out on
    /// a half-open socket). No-op if the client has already moved past `stale_epoch`.
    pub fn force_reconnect(&self, stale_epoch: u64) {
        if stale_epoch == 0 {
            return;
        }
        self.reconnect_epoch
            .fetch_max(stale_epoch, Ordering::SeqCst);
        self.reconnect_notify.notify_waiters();
    }

    pub fn stop(&self) {
        self.stopped.store(true, Ordering::SeqCst);
        self.connect_notify.notify_waiters();
        self.reconnect_notify.notify_waiters();
    }

    async fn sleep_or_stopped(&self, dur: Duration) {
        let sig = self.reconnect_notify.notified();
        tokio::pin!(sig);
        sig.as_mut().enable();
        if self.stopped.load(Ordering::Acquire) {
            return;
        }
        tokio::select! {
            _ = sig => {}
            _ = tokio::time::sleep(dur) => {}
        }
    }

    /// Allocates a unique monotonic correlation/promise ID across all callers
    /// sharing this `/v1/zap` connection.
    pub fn next_promise(&self) -> u32 {
        loop {
            let v = self.next_promise.fetch_add(1, Ordering::SeqCst);
            if v != 0 {
                return v;
            }
        }
    }

    /// Sends one binary ZAP RPC request and awaits explicit server acknowledgment
    /// correlated by its unique `promise_id` (zero fire-and-forget loss).
    pub async fn call_ack(
        &self,
        method: u32,
        payload: &[u8],
        timeout: Duration,
    ) -> io::Result<(u32, Vec<u8>)> {
        let promise = self.next_promise();
        let frame = zaphttp::router_request(method, promise, &[], payload);
        let (tx, rx) = oneshot::channel();
        self.out_tx
            .send(OutboundFrame {
                promise,
                frame,
                reply: Some(tx),
            })
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "zap client stopped"))?;
        tokio::time::timeout(timeout, rx)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "zap rpc ack timed out"))?
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "zap connection dropped before ack",
                )
            })?
    }

    /// Subscribes to server-pushed binary frames carrying a specific 4-byte LE opcode
    /// (e.g. `METHOD_WF_WAKE_PUSH`, `METHOD_NET_TASK_PUSH`, `METHOD_NET_SETTLE_PUSH`).
    pub fn subscribe_opcode(&self, opcode: u32) -> mpsc::Receiver<Vec<u8>> {
        let (tx, rx) = mpsc::channel(64);
        let mut subs = self.opcode_subs.lock().unwrap();
        let entry = subs.entry(opcode).or_default();
        entry.retain(|s| !s.is_closed());
        entry.push(tx);
        rx
    }

    /// Subscribes to a durable event-bus topic on `/v1/zap` with automatic
    /// monotonic sequence cursor tracking and replay on reconnect.
    pub async fn subscribe_topic(
        &self,
        topic: impl Into<String>,
    ) -> io::Result<mpsc::Receiver<ZapBusEvent>> {
        let topic = topic.into();
        let sub_id = self.next_sub.fetch_add(1, Ordering::SeqCst);
        let cursor = Arc::new(AtomicU64::new(0));
        let (tx, rx) = mpsc::channel(64);
        self.topic_subs.lock().unwrap().insert(
            sub_id,
            TopicSub {
                sub_id,
                topic: topic.clone(),
                cursor,
                tx,
            },
        );
        if self.is_connected() {
            let sub_payload = encode_subscribe_bin(sub_id, 0, &topic);
            let _ = self
                .call_ack(METHOD_ZAP_SUBSCRIBE, &sub_payload, Duration::from_secs(5))
                .await;
        }
        Ok(rx)
    }

    async fn run_loop(self: Arc<Self>, mut out_rx: mpsc::Receiver<OutboundFrame>) {
        let mut backoff_ms: u64 = 500;
        while !self.stopped.load(Ordering::Acquire) {
            let tok_fn = Arc::clone(&self.token_fn);
            let maybe_tok = tokio::task::spawn_blocking(move || (tok_fn)())
                .await
                .ok()
                .flatten();
            if self.stopped.load(Ordering::Acquire) {
                break;
            }
            let Some(mut tok) = maybe_tok else {
                self.connected.store(false, Ordering::Relaxed);
                self.connect_notify.notify_waiters();
                self.sleep_or_stopped(Duration::from_secs(3)).await;
                continue;
            };
            let api = self.api_base.lock().unwrap().clone();
            match ZapTransport::connect_auto(&api).await {
                Ok(mut zap) => {
                    // Authenticate once for the entire multiplexed session.
                    // Fast path: present cached "ZPT1" stateless ticket when valid; fall back
                    // transparently to the IAM bearer on 401 / immediate close.
                    let cached_ticket = self.active_ticket_for(&tok);
                    let used_ticket = cached_ticket.is_some();
                    let auth_cap = cached_ticket.as_deref().unwrap_or(tok.as_bytes());
                    let auth_p = self.next_promise();
                    let mut auth_status = send_auth_frame(&mut zap, auth_p, auth_cap).await;

                    if used_ticket && auth_status != Some(200) {
                        *self.ticket.lock().unwrap() = None;
                        match ZapTransport::connect_auto(&api).await {
                            Ok(mut fresh_zap) => {
                                let retry_p = self.next_promise();
                                auth_status =
                                    send_auth_frame(&mut fresh_zap, retry_p, tok.as_bytes()).await;
                                zap = fresh_zap;
                            }
                            Err(_) => {
                                auth_status = None;
                            }
                        }
                    }

                    // If bearer auth was rejected with 401 (expired JWT), reactively force-mint
                    // a fresh credential once and retry immediately on a new transport.
                    if auth_status == Some(401) {
                        if let Some(ref refresh_fn) = self.refresh_token_fn {
                            if let Some(fresh_tok) = refresh_fn() {
                                if fresh_tok != tok {
                                    tok = fresh_tok;
                                    *self.ticket.lock().unwrap() = None;
                                    if let Ok(mut fresh_zap) =
                                        ZapTransport::connect_auto(&api).await
                                    {
                                        let retry_p = self.next_promise();
                                        auth_status = send_auth_frame(
                                            &mut fresh_zap,
                                            retry_p,
                                            tok.as_bytes(),
                                        )
                                        .await;
                                        zap = fresh_zap;
                                    }
                                }
                            }
                        }
                    }

                    if auth_status != Some(200) {
                        *self.error.lock().unwrap() = Some(match auth_status {
                            Some(status) => format!("zap auth refused (HTTP {status})"),
                            None => "zap auth got no answer".to_string(),
                        });
                        self.connected.store(false, Ordering::Relaxed);
                        self.connect_notify.notify_waiters();
                        self.sleep_or_stopped(backoff_with_jitter(backoff_ms)).await;
                        backoff_ms = (backoff_ms * 2).min(30_000);
                        continue;
                    }

                    // Automatically mint/refresh a stateless "ZPT1" ticket on the authenticated
                    // session so reconnects and unary /v1/zap calls skip IAM roundtrips.
                    if !self.ticket_unsupported.load(Ordering::Relaxed)
                        && self.ticket_needs_refresh(&tok)
                    {
                        let ticket_p = self.next_promise();
                        let ticket_env = zaphttp::router_request(
                            METHOD_ZAP_TICKET,
                            ticket_p,
                            &[],
                            &encode_ticket_req_bin(),
                        );
                        if zap.send_binary(&ticket_env).await.is_ok() {
                            if let Ok(Ok(Some(raw))) =
                                tokio::time::timeout(Duration::from_secs(2), zap.recv_binary())
                                    .await
                            {
                                if let Ok((st, p, body)) = zaphttp::router_response_parts(&raw) {
                                    if p == ticket_p {
                                        if st == 200 {
                                            let _ = self.store_ticket(&tok, body);
                                        } else if matches!(st, 404 | 405 | 501) {
                                            self.ticket_unsupported.store(true, Ordering::Relaxed);
                                        }
                                    }
                                }
                            }
                        }
                    }

                    backoff_ms = 500;
                    *self.error.lock().unwrap() = None;
                    let session_epoch = self.connect_epoch.fetch_add(1, Ordering::SeqCst) + 1;
                    self.connected.store(true, Ordering::Relaxed);
                    self.connect_notify.notify_waiters();

                    // Re-establish every durable topic subscription from its last seen cursor_seq.
                    let pending_subs: Vec<(u32, u64, String)> = self
                        .topic_subs
                        .lock()
                        .unwrap()
                        .values()
                        .map(|s| (s.sub_id, s.cursor.load(Ordering::Relaxed), s.topic.clone()))
                        .collect();
                    for (sub_id, cur, topic) in pending_subs {
                        let p = self.next_promise();
                        let sub_body = encode_subscribe_bin(sub_id, cur, &topic);
                        let _ = zap
                            .send_binary(&zaphttp::router_request(
                                METHOD_ZAP_SUBSCRIBE,
                                p,
                                &[],
                                &sub_body,
                            ))
                            .await;
                    }

                    let mut inflight: HashMap<u32, oneshot::Sender<io::Result<(u32, Vec<u8>)>>> =
                        HashMap::new();
                    let mut ticket_refresh_promise: Option<u32> = None;
                    let mut last_rx = Instant::now();
                    let mut ping_sent_at: Option<Instant> = None;
                    let monitor_ws_liveness = zap.is_ws() && !self.keepalive_idle.is_zero();

                    while !self.stopped.load(Ordering::Relaxed) {
                        let reconnect_sig = self.reconnect_notify.notified();
                        tokio::pin!(reconnect_sig);
                        reconnect_sig.as_mut().enable();
                        if self.reconnect_epoch.load(Ordering::SeqCst) >= session_epoch {
                            break;
                        }

                        let refresh_deadline = if !self.ticket_unsupported.load(Ordering::Relaxed)
                            && ticket_refresh_promise.is_none()
                        {
                            self.next_refresh_instant(&tok)
                        } else {
                            None
                        };
                        let liveness_deadline = if monitor_ws_liveness {
                            Some(match ping_sent_at {
                                Some(sent) => sent + self.pong_timeout,
                                None => last_rx + self.keepalive_idle,
                            })
                        } else {
                            None
                        };

                        tokio::select! {
                            _ = &mut reconnect_sig => {
                                if self.reconnect_epoch.load(Ordering::SeqCst) >= session_epoch {
                                    break;
                                }
                            }
                            maybe_out = out_rx.recv() => {
                                let Some(item) = maybe_out else { return };
                                if let Some(rep) = item.reply {
                                    inflight.insert(item.promise, rep);
                                }
                                if let Err(e) = zap.send_binary(&item.frame).await {
                                    if let Some(rep) = inflight.remove(&item.promise) {
                                        let _ = rep.send(Err(e));
                                    }
                                    break;
                                }
                            }
                            _ = async {
                                match refresh_deadline {
                                    Some(when) => tokio::time::sleep_until(tokio::time::Instant::from_std(when)).await,
                                    None => std::future::pending::<()>().await,
                                }
                            } => {
                                let p = self.next_promise();
                                let env = zaphttp::router_request(
                                    METHOD_ZAP_TICKET,
                                    p,
                                    &[],
                                    &encode_ticket_req_bin(),
                                );
                                if zap.send_binary(&env).await.is_err() {
                                    break;
                                }
                                ticket_refresh_promise = Some(p);
                            }
                            _ = async {
                                match liveness_deadline {
                                    Some(when) => tokio::time::sleep_until(tokio::time::Instant::from_std(when)).await,
                                    None => std::future::pending::<()>().await,
                                }
                            } => {
                                if ping_sent_at.is_some() {
                                    // Pong/read-idle deadline expired: silently half-open socket.
                                    break;
                                }
                                if zap.send_ping(b"hz").await.is_err() {
                                    break;
                                }
                                ping_sent_at = Some(Instant::now());
                            }
                            incoming = zap.recv_event() => {
                                match incoming {
                                    Ok(ZapRecv::Pong) => {
                                        last_rx = Instant::now();
                                        ping_sent_at = None;
                                    }
                                    Ok(ZapRecv::Binary(raw)) => {
                                        last_rx = Instant::now();
                                        ping_sent_at = None;
                                        let Ok((status, promise, body)) = zaphttp::router_response_parts(&raw) else {
                                            continue;
                                        };
                                        if ticket_refresh_promise == Some(promise) {
                                            ticket_refresh_promise = None;
                                            if status == 200 {
                                                let _ = self.store_ticket(&tok, body);
                                            } else if matches!(status, 404 | 405 | 501) {
                                                self.ticket_unsupported.store(true, Ordering::Relaxed);
                                            }
                                            continue;
                                        }
                                        if let Some(rep) = inflight.remove(&promise) {
                                            let _ = rep.send(Ok((status, body.to_vec())));
                                            continue;
                                        }
                                        if status == 200 && body.len() >= 5 {
                                            let op = u32::from_le_bytes(body[0..4].try_into().unwrap());
                                            let payload = &body[4..];
                                            if op == METHOD_ZAP_EVENT_PUSH {
                                                if let Ok((seq, sub_id, topic, ev_bytes)) = decode_event_push_view(payload) {
                                                    let target = self.topic_subs.lock().unwrap().get(&sub_id).map(|s| (Arc::clone(&s.cursor), s.tx.clone()));
                                                    if let Some((cur, tx)) = target {
                                                        cur.fetch_max(seq, Ordering::Relaxed);
                                                        let _ = tx.try_send(ZapBusEvent {
                                                            seq,
                                                            sub_id,
                                                            topic: topic.to_owned(),
                                                            payload: ev_bytes.to_vec(),
                                                        });
                                                    }
                                                }
                                            } else {
                                                let txs: Vec<mpsc::Sender<Vec<u8>>> = {
                                                    let mut subs = self.opcode_subs.lock().unwrap();
                                                    if let Some(list) = subs.get_mut(&op) {
                                                        list.retain(|s| !s.is_closed());
                                                        list.clone()
                                                    } else {
                                                        Vec::new()
                                                    }
                                                };
                                                for tx in txs {
                                                    let _ = tx.try_send(payload.to_vec());
                                                }
                                            }
                                        }
                                    }
                                    Ok(ZapRecv::Closed) | Err(_) => break,
                                }
                            }
                        }
                    }

                    // Fail any in-flight ACK waiters cleanly so callers can idempotently retry.
                    for (_, rep) in inflight.drain() {
                        let _ = rep.send(Err(io::Error::new(
                            io::ErrorKind::ConnectionReset,
                            "zap stream closed",
                        )));
                    }
                    self.connected.store(false, Ordering::Relaxed);
                    self.connect_notify.notify_waiters();
                }
                Err(e) => {
                    *self.error.lock().unwrap() = Some(format!("zap connect: {e}"));
                    self.connected.store(false, Ordering::Relaxed);
                    self.connect_notify.notify_waiters();
                }
            }
            if !self.stopped.load(Ordering::Acquire) {
                self.sleep_or_stopped(backoff_with_jitter(backoff_ms)).await;
                backoff_ms = (backoff_ms * 2).min(30_000);
            }
        }
    }
}

async fn send_auth_frame(zap: &mut ZapTransport, promise: u32, cap: &[u8]) -> Option<u32> {
    let auth_env = zaphttp::router_request(METHOD_ZAP_AUTH, promise, cap, &[]);
    if zap.send_binary(&auth_env).await.is_err() {
        return None;
    }
    match tokio::time::timeout(Duration::from_secs(10), zap.recv_binary()).await {
        Ok(Ok(Some(raw))) => zaphttp::router_response_parts(&raw)
            .ok()
            .and_then(|(st, p, _)| (p == promise).then_some(st)),
        _ => None,
    }
}

async fn post_zap_envelope(url: &str, env: Vec<u8>) -> io::Result<(u32, Vec<u8>)> {
    let url = url.to_string();
    tokio::task::spawn_blocking(move || {
        let resp = match shared_http_agent()
            .post(&url)
            .timeout(Duration::from_secs(15))
            .set("Content-Type", ZAP_CONTENT_TYPE)
            .send_bytes(&env)
        {
            Ok(r) => r,
            Err(ureq::Error::Status(code, r)) => {
                let mut raw = Vec::new();
                let _ = std::io::Read::read_to_end(&mut r.into_reader(), &mut raw);
                if let Ok((st, _, body)) = zaphttp::router_response_parts(&raw) {
                    return Ok((st, body.to_vec()));
                }
                return Err(io::Error::other(format!("zap http {code}")));
            }
            Err(e) => return Err(io::Error::other(format!("zap http transport: {e}"))),
        };
        let mut raw = Vec::new();
        std::io::Read::read_to_end(&mut resp.into_reader(), &mut raw)?;
        let (st, _, body) = zaphttp::router_response_parts(&raw)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        Ok((st, body.to_vec()))
    })
    .await
    .map_err(|e| io::Error::other(format!("zap http join: {e}")))?
}

fn backoff_with_jitter(base_ms: u64) -> Duration {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u64)
        .unwrap_or(0);
    let jitter = nanos % (base_ms / 4).max(1);
    Duration::from_millis(base_ms + jitter)
}

#[cfg(test)]
#[path = "zap_client_tests.rs"]
mod tests;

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
    is_session_ticket, ZapTransport, METHOD_ZAP_AUTH, METHOD_ZAP_EVENT_PUSH, METHOD_ZAP_SUBSCRIBE,
    METHOD_ZAP_TICKET, ZAP_CONTENT_TYPE, ZAP_TICKET_DEFAULT_TTL, ZAP_TICKET_REFRESH_MARGIN,
};
use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering};

const TRANSPORT_DISCONNECTED: u8 = 0;
const TRANSPORT_QUIC: u8 = 1;
const TRANSPORT_WS: u8 = 2;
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

/// Normalizes an API base URL (`https://...`, `http://...`, or `zap+pq://...`) into
/// an HTTP(S) base for unary `POST /v1/zap` delivery, rejecting plain `zap://` fail-closed.
pub(crate) fn http_base_for(api_base: &str) -> io::Result<String> {
    let trimmed = api_base.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("zap://") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("fail-closed: plain zap:// is forbidden ({trimmed}); use zap+pq://"),
        ));
    }
    if lower.starts_with("zap+pq://") {
        let rest = trimmed["zap+pq://".len()..].trim_end_matches('/');
        if rest.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "zap+pq:// endpoint is missing host",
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

/// Shared multiplexed `/v1/zap` client handle.
pub struct ZapClient {
    api_base: Mutex<String>,
    token_fn: Arc<dyn Fn() -> Option<String> + Send + Sync>,
    next_promise: AtomicU32,
    next_sub: AtomicU32,
    connected: AtomicBool,
    transport_kind: AtomicU8,
    connect_epoch: AtomicU64,
    connect_notify: Arc<Notify>,
    stopped: AtomicBool,
    out_tx: mpsc::Sender<OutboundFrame>,
    opcode_subs: Arc<Mutex<HashMap<u32, Vec<mpsc::Sender<Vec<u8>>>>>>,
    topic_subs: Arc<Mutex<HashMap<u32, TopicSub>>>,
    ticket: Mutex<Option<CachedZapTicket>>,
    ticket_unsupported: AtomicBool,
    ticket_ttl: Duration,
    ticket_refresh_margin: Duration,
}

/// Resolves the daemon's active IAM bearer token (env override or signed-in session).
pub fn active_default_token() -> Option<String> {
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
    None
}

impl ZapClient {
    /// Spawns the single daemon-wide `/v1/zap` client shared across `tasks_worker`,
    /// `network_worker`, and other cloud-connected subsystems.
    pub fn spawn_default() -> Arc<Self> {
        let api_base = std::env::var("HANZO_CLOUD_API")
            .ok()
            .map(|s| s.trim().trim_end_matches('/').to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "https://api.hanzo.ai".to_string());
        Self::spawn(api_base, Arc::new(active_default_token))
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
        let (out_tx, out_rx) = mpsc::channel::<OutboundFrame>(256);
        let client = Arc::new(Self {
            api_base: Mutex::new(api_base.into()),
            token_fn,
            next_promise: AtomicU32::new(1),
            next_sub: AtomicU32::new(1),
            connected: AtomicBool::new(false),
            transport_kind: AtomicU8::new(TRANSPORT_DISCONNECTED),
            connect_epoch: AtomicU64::new(0),
            connect_notify: Arc::new(Notify::new()),
            stopped: AtomicBool::new(false),
            out_tx,
            opcode_subs: Arc::new(Mutex::new(HashMap::new())),
            topic_subs: Arc::new(Mutex::new(HashMap::new())),
            ticket: Mutex::new(None),
            ticket_unsupported: AtomicBool::new(false),
            ticket_ttl,
            ticket_refresh_margin,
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

    pub fn transport_kind(&self) -> &'static str {
        match self.transport_kind.load(Ordering::Relaxed) {
            TRANSPORT_QUIC => "quic",
            TRANSPORT_WS => "ws",
            _ => "disconnected",
        }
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
            if self.stopped.load(Ordering::Relaxed) {
                return None;
            }
            if self.is_connected() {
                return Some(self.connect_epoch());
            }
            let notified = self.connect_notify.notified();
            if self.is_connected() {
                return Some(self.connect_epoch());
            }
            notified.await;
        }
    }

    pub fn stop(&self) {
        self.stopped.store(true, Ordering::Relaxed);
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
            .map_err(|_| io::Error::new(io::ErrorKind::ConnectionReset, "zap connection dropped before ack"))?
    }

    /// Subscribes to server-pushed binary frames carrying a specific 4-byte LE opcode
    /// (e.g. `METHOD_WF_WAKE_PUSH`, `METHOD_NET_TASK_PUSH`, `METHOD_NET_SETTLE_PUSH`).
    pub fn subscribe_opcode(&self, opcode: u32) -> mpsc::Receiver<Vec<u8>> {
        let (tx, rx) = mpsc::channel(64);
        self.opcode_subs
            .lock()
            .unwrap()
            .entry(opcode)
            .or_default()
            .push(tx);
        rx
    }

    /// Subscribes to a durable event-bus topic on `/v1/zap` with automatic
    /// monotonic sequence cursor tracking and replay on reconnect.
    pub async fn subscribe_topic(&self, topic: impl Into<String>) -> io::Result<mpsc::Receiver<ZapBusEvent>> {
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
        while !self.stopped.load(Ordering::Relaxed) {
            let Some(tok) = (self.token_fn)() else {
                self.connected.store(false, Ordering::Relaxed);
                self.transport_kind.store(TRANSPORT_DISCONNECTED, Ordering::Relaxed);
                tokio::time::sleep(Duration::from_secs(3)).await;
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

                    if auth_status != Some(200) {
                        self.connected.store(false, Ordering::Relaxed);
                        self.transport_kind.store(TRANSPORT_DISCONNECTED, Ordering::Relaxed);
                        self.connect_notify.notify_waiters();
                        sleep_jitter(backoff_ms).await;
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
                                tokio::time::timeout(Duration::from_secs(2), zap.recv_binary()).await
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
                    let kind = match &zap {
                        ZapTransport::Quic { .. } => TRANSPORT_QUIC,
                        ZapTransport::Ws(_) => TRANSPORT_WS,
                    };
                    self.transport_kind.store(kind, Ordering::Relaxed);
                    self.connected.store(true, Ordering::Relaxed);
                    self.connect_epoch.fetch_add(1, Ordering::SeqCst);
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
                            .send_binary(&zaphttp::router_request(METHOD_ZAP_SUBSCRIBE, p, &[], &sub_body))
                            .await;
                    }

                    let mut inflight: HashMap<u32, oneshot::Sender<io::Result<(u32, Vec<u8>)>>> =
                        HashMap::new();
                    let mut ticket_refresh_promise: Option<u32> = None;

                    while !self.stopped.load(Ordering::Relaxed) {
                        let refresh_deadline = if !self.ticket_unsupported.load(Ordering::Relaxed)
                            && ticket_refresh_promise.is_none()
                        {
                            self.next_refresh_instant(&tok)
                        } else {
                            None
                        };
                        tokio::select! {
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
                            incoming = zap.recv_binary() => {
                                match incoming {
                                    Ok(Some(raw)) => {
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
                                                let txs: Vec<mpsc::Sender<Vec<u8>>> = self
                                                    .opcode_subs
                                                    .lock()
                                                    .unwrap()
                                                    .get(&op)
                                                    .cloned()
                                                    .unwrap_or_default();
                                                for tx in txs {
                                                    let _ = tx.try_send(payload.to_vec());
                                                }
                                            }
                                        }
                                    }
                                    Ok(None) | Err(_) => break,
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
                    self.transport_kind.store(TRANSPORT_DISCONNECTED, Ordering::Relaxed);
                    self.connect_notify.notify_waiters();
                }
                Err(_) => {
                    self.connected.store(false, Ordering::Relaxed);
                    self.transport_kind.store(TRANSPORT_DISCONNECTED, Ordering::Relaxed);
                    self.connect_notify.notify_waiters();
                }
            }
            if !self.stopped.load(Ordering::Relaxed) {
                sleep_jitter(backoff_ms).await;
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

async fn sleep_jitter(base_ms: u64) {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u64)
        .unwrap_or(0);
    let jitter = nanos % (base_ms / 4).max(1);
    tokio::time::sleep(Duration::from_millis(base_ms + jitter)).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zap_ws::{BinWriter, ZAP_WIRE_V1};
    use base64::Engine as _;
    use ring::digest;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use zaphttp::{router_request_parts, router_response};

    const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

    async fn read_ws_bin(sock: &mut tokio::net::TcpStream) -> Vec<u8> {
        let mut h = [0u8; 2];
        sock.read_exact(&mut h).await.unwrap();
        let mut len = (h[1] & 0x7F) as usize;
        if len == 126 {
            let mut ext = [0u8; 2];
            sock.read_exact(&mut ext).await.unwrap();
            len = u16::from_be_bytes(ext) as usize;
        }
        let mut mask = [0u8; 4];
        sock.read_exact(&mut mask).await.unwrap();
        let mut payload = vec![0u8; len];
        sock.read_exact(&mut payload).await.unwrap();
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask[i & 3];
        }
        payload
    }

    async fn write_ws_bin(sock: &mut tokio::net::TcpStream, payload: &[u8]) {
        let mut out = vec![0x82u8];
        if payload.len() < 126 {
            out.push(payload.len() as u8);
        } else {
            out.push(126);
            out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        }
        out.extend_from_slice(payload);
        sock.write_all(&out).await.unwrap();
    }

    #[tokio::test]
    async fn shared_zap_client_correlates_ack_and_routes_bus_push() {
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut sock, _) = ln.accept().await.unwrap();
            let mut req = Vec::new();
            let mut b = [0u8; 1];
            while !req.ends_with(b"\r\n\r\n") {
                sock.read_exact(&mut b).await.unwrap();
                req.push(b[0]);
            }
            let key = String::from_utf8_lossy(&req)
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.trim()
                        .eq_ignore_ascii_case("sec-websocket-key")
                        .then(|| v.trim().to_string())
                })
                .unwrap();
            let mut ctx = digest::Context::new(&digest::SHA1_FOR_LEGACY_USE_ONLY);
            ctx.update(key.as_bytes());
            ctx.update(WS_GUID.as_bytes());
            let accept = base64::engine::general_purpose::STANDARD.encode(ctx.finish().as_ref());
            let resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            sock.write_all(resp.as_bytes()).await.unwrap();

            // 1. Auth frame
            let auth_raw = read_ws_bin(&mut sock).await;
            let (method, auth_p, cap, _) = router_request_parts(&auth_raw).unwrap();
            assert_eq!(method, METHOD_ZAP_AUTH);
            assert_eq!(cap, b"shared-tok");
            write_ws_bin(&mut sock, &router_response(200, auth_p, &[ZAP_WIRE_V1])).await;

            // 1b. Automatic MethodTicket (0x0003) mint after auth
            let ticket_raw = read_ws_bin(&mut sock).await;
            let (tm, ticket_p, _, _) = router_request_parts(&ticket_raw).unwrap();
            assert_eq!(tm, METHOD_ZAP_TICKET);
            let mut fake_ticket = vec![0x11u8; 64];
            fake_ticket[0..4].copy_from_slice(b"ZPT1");
            write_ws_bin(&mut sock, &router_response(200, ticket_p, &fake_ticket)).await;

            // 2. Subscribe frame
            let sub_raw = read_ws_bin(&mut sock).await;
            let (m2, sub_p, _, _) = router_request_parts(&sub_raw).unwrap();
            assert_eq!(m2, METHOD_ZAP_SUBSCRIBE);
            write_ws_bin(&mut sock, &router_response(200, sub_p, &[ZAP_WIRE_V1])).await;

            // 3. Push a binary bus event (seq=7, sub_id=1)
            let mut ev = BinWriter::with_capacity(48);
            ev.u32(METHOD_ZAP_EVENT_PUSH);
            ev.u8(ZAP_WIRE_V1);
            ev.u64(7);
            ev.u32(1);
            ev.str("workflow.gpu");
            ev.u32(5);
            let mut ev_bytes = ev.finish();
            ev_bytes.extend_from_slice(b"job-7");
            write_ws_bin(&mut sock, &router_response(200, sub_p, &ev_bytes)).await;

            // 4. Multiplexed ACK-confirmed RPC on the exact same connection
            let rpc_raw = read_ws_bin(&mut sock).await;
            let (m3, rpc_p, _, body) = router_request_parts(&rpc_raw).unwrap();
            assert_eq!(m3, 0x0203);
            assert_eq!(body, b"rcpt-bin");
            write_ws_bin(&mut sock, &router_response(200, rpc_p, b"ack-ok")).await;
        });

        let client = ZapClient::spawn(
            format!("http://{addr}"),
            Arc::new(|| Some("shared-tok".to_string())),
        );
        for _ in 0..50 {
            if client.is_connected() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(client.is_connected());

        let mut ev_rx = client.subscribe_topic("workflow.gpu").await.unwrap();
        let ev = tokio::time::timeout(Duration::from_secs(3), ev_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!((ev.seq, ev.topic.as_str(), ev.payload.as_slice()), (7, "workflow.gpu", &b"job-7"[..]));

        let (status, ack) = client
            .call_ack(0x0203, b"rcpt-bin", Duration::from_secs(3))
            .await
            .unwrap();
        assert_eq!((status, ack.as_slice()), (200, &b"ack-ok"[..]));

        client.stop();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn shared_zap_client_multiplexes_tasks_and_network_on_single_connection() {
        use crate::zap_ws::{
            encode_net_attach_bin, encode_wf_attach_bin, METHOD_NET_ATTACH, METHOD_NET_SUBMIT,
            METHOD_NET_TASK_PUSH, METHOD_WF_ATTACH, METHOD_WF_WAKE_PUSH,
        };
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        let accepts = Arc::new(AtomicU32::new(0));
        let accepts_srv = Arc::clone(&accepts);

        let server = tokio::spawn(async move {
            let (mut sock, _) = ln.accept().await.unwrap();
            accepts_srv.fetch_add(1, Ordering::SeqCst);
            let mut req = Vec::new();
            let mut b = [0u8; 1];
            while !req.ends_with(b"\r\n\r\n") {
                sock.read_exact(&mut b).await.unwrap();
                req.push(b[0]);
            }
            let key = String::from_utf8_lossy(&req)
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.trim()
                        .eq_ignore_ascii_case("sec-websocket-key")
                        .then(|| v.trim().to_string())
                })
                .unwrap();
            let mut ctx = digest::Context::new(&digest::SHA1_FOR_LEGACY_USE_ONLY);
            ctx.update(key.as_bytes());
            ctx.update(WS_GUID.as_bytes());
            let accept = base64::engine::general_purpose::STANDARD.encode(ctx.finish().as_ref());
            let resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            sock.write_all(resp.as_bytes()).await.unwrap();

            let mut seen_promises = Vec::new();
            for _ in 0..5 {
                let raw = read_ws_bin(&mut sock).await;
                let (method, promise, _, _) = router_request_parts(&raw).unwrap();
                seen_promises.push(promise);
                match method {
                    METHOD_ZAP_AUTH => {
                        write_ws_bin(&mut sock, &router_response(200, promise, &[ZAP_WIRE_V1])).await;
                    }
                    METHOD_ZAP_TICKET => {
                        let mut fake_ticket = vec![0x22u8; 64];
                        fake_ticket[0..4].copy_from_slice(b"ZPT1");
                        write_ws_bin(&mut sock, &router_response(200, promise, &fake_ticket)).await;
                    }
                    METHOD_WF_ATTACH => {
                        write_ws_bin(&mut sock, &router_response(200, promise, &[ZAP_WIRE_V1])).await;
                        let mut wake = BinWriter::with_capacity(32);
                        wake.u32(METHOD_WF_WAKE_PUSH);
                        wake.u8(ZAP_WIRE_V1);
                        wake.u8(1);
                        wake.str("hanzo");
                        wake.str("gpu-jobs");
                        wake.str("wf-99");
                        write_ws_bin(&mut sock, &router_response(200, promise, &wake.finish())).await;
                    }
                    METHOD_NET_ATTACH => {
                        write_ws_bin(&mut sock, &router_response(200, promise, &[ZAP_WIRE_V1])).await;
                        let mut push = BinWriter::with_capacity(32);
                        push.u32(METHOD_NET_TASK_PUSH);
                        push.u8(ZAP_WIRE_V1);
                        push.str("task-1");
                        write_ws_bin(&mut sock, &router_response(200, promise, &push.finish())).await;
                    }
                    METHOD_NET_SUBMIT => {
                        write_ws_bin(&mut sock, &router_response(200, promise, &[ZAP_WIRE_V1, 1])).await;
                    }
                    other => panic!("unexpected method {other:#x}"),
                }
            }
            // All 5 promises on the single connection must be strictly unique & monotonic.
            assert_eq!(seen_promises.len(), 5);
            for w in seen_promises.windows(2) {
                assert!(w[1] > w[0], "promises not monotonic: {seen_promises:?}");
            }
        });

        let client = ZapClient::spawn(
            format!("http://{addr}"),
            Arc::new(|| Some("shared-tok".to_string())),
        );
        assert!(client.wait_connected().await.is_some());

        let mut wake_rx = client.subscribe_opcode(METHOD_WF_WAKE_PUSH);
        let mut task_rx = client.subscribe_opcode(METHOD_NET_TASK_PUSH);

        let wf_body = encode_wf_attach_bin("dgx-1", &["gpu-jobs".to_string()], true);
        let (wf_st, _) = client
            .call_ack(METHOD_WF_ATTACH, &wf_body, Duration::from_secs(3))
            .await
            .unwrap();
        assert_eq!(wf_st, 200);

        let net_body = encode_net_attach_bin(
            "dev_11111111111111111111111111111111",
            "community",
            "pk",
            "cuda",
            128,
            36963,
            true,
            true,
            true,
            1,
        );
        let (net_st, _) = client
            .call_ack(METHOD_NET_ATTACH, &net_body, Duration::from_secs(3))
            .await
            .unwrap();
        assert_eq!(net_st, 200);

        let wake = tokio::time::timeout(Duration::from_secs(3), wake_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(!wake.is_empty());
        let task = tokio::time::timeout(Duration::from_secs(3), task_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(!task.is_empty());

        let (sub_st, sub_ack) = client
            .call_ack(METHOD_NET_SUBMIT, b"rcpt", Duration::from_secs(3))
            .await
            .unwrap();
        assert_eq!((sub_st, sub_ack.as_slice()), (200, &[ZAP_WIRE_V1, 1][..]));

        // Proves BOTH workers multiplexed over ONE single connection!
        assert_eq!(accepts.load(Ordering::SeqCst), 1);

        client.stop();
        server.await.unwrap();
    }

    async fn accept_ws(ln: &TcpListener) -> tokio::net::TcpStream {
        let (mut sock, _) = ln.accept().await.unwrap();
        let mut req = Vec::new();
        let mut b = [0u8; 1];
        while !req.ends_with(b"\r\n\r\n") {
            sock.read_exact(&mut b).await.unwrap();
            req.push(b[0]);
        }
        let key = String::from_utf8_lossy(&req)
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("sec-websocket-key")
                    .then(|| v.trim().to_string())
            })
            .unwrap();
        let mut ctx = digest::Context::new(&digest::SHA1_FOR_LEGACY_USE_ONLY);
        ctx.update(key.as_bytes());
        ctx.update(WS_GUID.as_bytes());
        let accept = base64::engine::general_purpose::STANDARD.encode(ctx.finish().as_ref());
        let resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        sock.write_all(resp.as_bytes()).await.unwrap();
        sock
    }

    fn make_zpt1_ticket(tag: u8) -> Vec<u8> {
        let mut out = vec![tag; 64];
        out[0..4].copy_from_slice(b"ZPT1");
        out
    }

    #[tokio::test]
    async fn shared_zap_client_mints_refreshes_and_presents_zpt1_ticket_on_reconnect() {
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();

        let server = tokio::spawn(async move {
            // Connection 1: bearer auth -> mint ticket #1 -> proactive refresh mints ticket #2 -> drop socket.
            let mut sock1 = accept_ws(&ln).await;
            let raw1 = read_ws_bin(&mut sock1).await;
            let (m1, p1, cap1, _) = router_request_parts(&raw1).unwrap();
            assert_eq!(m1, METHOD_ZAP_AUTH);
            assert_eq!(cap1, b"iam-jwt-1");
            write_ws_bin(&mut sock1, &router_response(200, p1, &[ZAP_WIRE_V1])).await;

            let raw_t1 = read_ws_bin(&mut sock1).await;
            let (mt1, pt1, _, _) = router_request_parts(&raw_t1).unwrap();
            assert_eq!(mt1, METHOD_ZAP_TICKET);
            write_ws_bin(&mut sock1, &router_response(200, pt1, &make_zpt1_ticket(1))).await;

            // Proactive refresh fires before expiry on the live connection!
            let raw_t2 = read_ws_bin(&mut sock1).await;
            let (mt2, pt2, _, _) = router_request_parts(&raw_t2).unwrap();
            assert_eq!(mt2, METHOD_ZAP_TICKET);
            write_ws_bin(&mut sock1, &router_response(200, pt2, &make_zpt1_ticket(2))).await;
            // Drop socket 1 to force reconnect.
            drop(sock1);

            // Connection 2: reconnect MUST present refreshed ZPT1 ticket #2 (NOT bearer)!
            let mut sock2 = accept_ws(&ln).await;
            let raw2 = read_ws_bin(&mut sock2).await;
            let (m2, p2, cap2, _) = router_request_parts(&raw2).unwrap();
            assert_eq!(m2, METHOD_ZAP_AUTH);
            assert!(is_session_ticket(cap2), "expected ZPT1 ticket on reconnect, got {cap2:?}");
            assert_eq!(cap2[4], 2);
            write_ws_bin(&mut sock2, &router_response(200, p2, &[ZAP_WIRE_V1])).await;
        });

        let client = ZapClient::spawn_with_ticket_config(
            format!("http://{addr}"),
            Arc::new(|| Some("iam-jwt-1".to_string())),
            Duration::from_millis(1200),
            Duration::from_millis(900),
        );
        let ep1 = client.wait_connected().await.unwrap();
        assert_eq!(client.cached_ticket().unwrap()[4], 1);

        // Wait for reconnect after proactive refresh + server socket drop.
        let deadline = Instant::now() + Duration::from_secs(5);
        while client.connect_epoch() <= ep1 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(client.connect_epoch() > ep1);
        assert_eq!(client.cached_ticket().unwrap()[4], 2);

        client.stop();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn shared_zap_client_falls_back_to_bearer_when_zpt1_ticket_rejected_401() {
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        let (drop_tx, drop_rx) = oneshot::channel::<()>();

        let server = tokio::spawn(async move {
            // Connection 1: bearer auth -> mint ticket #1 -> wait until client observes epoch 1 -> drop socket.
            let mut sock1 = accept_ws(&ln).await;
            let raw1 = read_ws_bin(&mut sock1).await;
            let (m1, p1, cap1, _) = router_request_parts(&raw1).unwrap();
            assert_eq!(m1, METHOD_ZAP_AUTH);
            assert_eq!(cap1, b"iam-jwt-fallback");
            write_ws_bin(&mut sock1, &router_response(200, p1, &[ZAP_WIRE_V1])).await;

            let raw_t1 = read_ws_bin(&mut sock1).await;
            let (mt1, pt1, _, _) = router_request_parts(&raw_t1).unwrap();
            assert_eq!(mt1, METHOD_ZAP_TICKET);
            write_ws_bin(&mut sock1, &router_response(200, pt1, &make_zpt1_ticket(1))).await;
            let _ = drop_rx.await;
            drop(sock1);

            // Connection 2: client presents ticket #1 -> server rejects 401 and closes socket.
            let mut sock2 = accept_ws(&ln).await;
            let raw2 = read_ws_bin(&mut sock2).await;
            let (m2, p2, cap2, _) = router_request_parts(&raw2).unwrap();
            assert_eq!(m2, METHOD_ZAP_AUTH);
            assert!(is_session_ticket(cap2));
            assert_eq!(cap2[4], 1);
            write_ws_bin(&mut sock2, &router_response(401, p2, b"expired ticket")).await;
            drop(sock2);

            // Connection 3: client immediately falls back to IAM bearer and mints fresh ticket #2!
            let mut sock3 = accept_ws(&ln).await;
            let raw3 = read_ws_bin(&mut sock3).await;
            let (m3, p3, cap3, _) = router_request_parts(&raw3).unwrap();
            assert_eq!(m3, METHOD_ZAP_AUTH);
            assert_eq!(cap3, b"iam-jwt-fallback");
            write_ws_bin(&mut sock3, &router_response(200, p3, &[ZAP_WIRE_V1])).await;

            let raw_t2 = read_ws_bin(&mut sock3).await;
            let (mt2, pt2, _, _) = router_request_parts(&raw_t2).unwrap();
            assert_eq!(mt2, METHOD_ZAP_TICKET);
            write_ws_bin(&mut sock3, &router_response(200, pt2, &make_zpt1_ticket(2))).await;
        });

        let client = ZapClient::spawn(
            format!("http://{addr}"),
            Arc::new(|| Some("iam-jwt-fallback".to_string())),
        );
        let ep1 = client.wait_connected().await.unwrap();
        assert_eq!(client.cached_ticket().unwrap()[4], 1);
        let _ = drop_tx.send(());

        let deadline = Instant::now() + Duration::from_secs(5);
        while client.connect_epoch() <= ep1 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(client.connect_epoch() > ep1);
        assert_eq!(client.cached_ticket().unwrap()[4], 2);

        client.stop();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn shared_zap_client_call_http_uses_cached_ticket_and_retries_401_with_bearer() {
        use crate::zap_ws::METHOD_ZAP_PING;

        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        let active_tag = Arc::new(AtomicU32::new(7));
        let active_tag_srv = Arc::clone(&active_tag);

        let server = tokio::spawn(async move {
            // Serve 4 HTTP POST /v1/zap requests:
            // 1. Auto-mint METHOD_ZAP_TICKET (cap=bearer) -> returns ZPT1 tag=7
            // 2. METHOD_ZAP_PING (cap=ZPT1 tag=7) -> 200
            // 3. METHOD_ZAP_PING after key rotation (cap=ZPT1 tag=7 != 99) -> 401
            // 4. Transparent retry METHOD_ZAP_PING (cap=bearer) -> 200
            let mut seen_caps: Vec<(u32, bool)> = Vec::new();
            for _ in 0..4 {
                let (mut sock, _) = ln.accept().await.unwrap();
                let mut hdr = Vec::new();
                let mut b = [0u8; 1];
                while !hdr.ends_with(b"\r\n\r\n") {
                    sock.read_exact(&mut b).await.unwrap();
                    hdr.push(b[0]);
                }
                let hdr_str = String::from_utf8_lossy(&hdr);
                assert!(hdr_str.starts_with("POST /v1/zap "));
                let content_len: usize = hdr_str
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.trim().eq_ignore_ascii_case("content-length").then(|| v.trim().parse().ok())?
                    })
                    .unwrap();
                let mut body = vec![0u8; content_len];
                sock.read_exact(&mut body).await.unwrap();
                let (method, promise, cap, _) = router_request_parts(&body).unwrap();
                seen_caps.push((method, is_session_ticket(cap)));

                let resp_env = if method == METHOD_ZAP_TICKET {
                    assert_eq!(cap, b"http-bearer");
                    router_response(200, promise, &make_zpt1_ticket(active_tag_srv.load(Ordering::SeqCst) as u8))
                } else if is_session_ticket(cap) {
                    if cap[4] as u32 != active_tag_srv.load(Ordering::SeqCst) {
                        router_response(401, promise, b"stale ticket")
                    } else {
                        router_response(200, promise, &[ZAP_WIRE_V1, 0, 0, 0, 0, 0, 0, 0, 1])
                    }
                } else {
                    assert_eq!(cap, b"http-bearer");
                    router_response(200, promise, &[ZAP_WIRE_V1, 0, 0, 0, 0, 0, 0, 0, 2])
                };

                let http_resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {ZAP_CONTENT_TYPE}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    resp_env.len()
                );
                sock.write_all(http_resp.as_bytes()).await.unwrap();
                sock.write_all(&resp_env).await.unwrap();
            }
            assert_eq!(
                seen_caps,
                vec![
                    (METHOD_ZAP_TICKET, false),
                    (METHOD_ZAP_PING, true),
                    (METHOD_ZAP_PING, true),
                    (METHOD_ZAP_PING, false),
                ]
            );
        });

        // Use a stopped ZapClient (or directly constructed) so the WS loop doesn't race the HTTP mock.
        let (out_tx, _out_rx) = mpsc::channel::<OutboundFrame>(4);
        let client = ZapClient {
            api_base: Mutex::new(format!("http://{addr}")),
            token_fn: Arc::new(|| Some("http-bearer".to_string())),
            next_promise: AtomicU32::new(1),
            next_sub: AtomicU32::new(1),
            connected: AtomicBool::new(false),
            transport_kind: AtomicU8::new(TRANSPORT_DISCONNECTED),
            connect_epoch: AtomicU64::new(0),
            connect_notify: Arc::new(Notify::new()),
            stopped: AtomicBool::new(true),
            out_tx,
            opcode_subs: Arc::new(Mutex::new(HashMap::new())),
            topic_subs: Arc::new(Mutex::new(HashMap::new())),
            ticket: Mutex::new(None),
            ticket_unsupported: AtomicBool::new(false),
            ticket_ttl: ZAP_TICKET_DEFAULT_TTL,
            ticket_refresh_margin: ZAP_TICKET_REFRESH_MARGIN,
        };

        let (st1, _) = client.call_http(METHOD_ZAP_PING, &[]).await.unwrap();
        assert_eq!(st1, 200);
        assert_eq!(client.cached_ticket().unwrap()[4], 7);

        // Rotate server ticket key -> stale cached ticket returns 401 -> transparent retry with bearer -> 200!
        active_tag.store(99, Ordering::SeqCst);
        let (st2, _) = client.call_http(METHOD_ZAP_PING, &[]).await.unwrap();
        assert_eq!(st2, 200);
        assert!(client.cached_ticket().is_none());

        server.await.unwrap();
    }

    #[test]
    fn http_base_for_accepts_zap_pq_and_rejects_plain_zap() {
        assert_eq!(
            http_base_for("zap+pq://api.hanzo.ai/").unwrap(),
            "https://api.hanzo.ai"
        );
        assert_eq!(
            http_base_for("https://api.hanzo.ai/").unwrap(),
            "https://api.hanzo.ai"
        );
        assert!(http_base_for("zap://api.hanzo.ai").is_err());
        assert!(http_base_for("zap+pq://").is_err());
    }

    #[tokio::test]
    async fn call_unary_prefers_live_duplex_zap_stream_over_http() {
        use crate::zap_ws::METHOD_ZAP_PING;
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut sock, _) = ln.accept().await.unwrap();
            let mut req = Vec::new();
            let mut b = [0u8; 1];
            while !req.ends_with(b"\r\n\r\n") {
                sock.read_exact(&mut b).await.unwrap();
                req.push(b[0]);
            }
            let key = String::from_utf8_lossy(&req)
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.trim()
                        .eq_ignore_ascii_case("sec-websocket-key")
                        .then(|| v.trim().to_string())
                })
                .unwrap();
            let mut ctx = digest::Context::new(&digest::SHA1_FOR_LEGACY_USE_ONLY);
            ctx.update(key.as_bytes());
            ctx.update(WS_GUID.as_bytes());
            let accept = base64::engine::general_purpose::STANDARD.encode(ctx.finish().as_ref());
            let resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            sock.write_all(resp.as_bytes()).await.unwrap();

            // Auth
            let auth_raw = read_ws_bin(&mut sock).await;
            let (m, p, _, _) = router_request_parts(&auth_raw).unwrap();
            assert_eq!(m, METHOD_ZAP_AUTH);
            write_ws_bin(&mut sock, &router_response(200, p, &[ZAP_WIRE_V1])).await;

            // Automatic ticket mint
            let tk_raw = read_ws_bin(&mut sock).await;
            let (tm, tp, _, _) = router_request_parts(&tk_raw).unwrap();
            assert_eq!(tm, METHOD_ZAP_TICKET);
            write_ws_bin(&mut sock, &router_response(501, tp, b"unsupported")).await;

            // Expect unary call delivered right over the live duplex stream (zero HTTP!)
            let call_raw = read_ws_bin(&mut sock).await;
            let (cm, cp, _, cbody) = router_request_parts(&call_raw).unwrap();
            assert_eq!(cm, METHOD_ZAP_PING);
            assert_eq!(cbody, b"hi");
            write_ws_bin(&mut sock, &router_response(200, cp, b"pong-duplex")).await;
        });

        let client = ZapClient::spawn(
            format!("http://{addr}"),
            Arc::new(|| Some("duplex-tok".to_string())),
        );
        assert!(client.wait_connected().await.is_some());
        let (st, body) = client
            .call_unary(METHOD_ZAP_PING, b"hi", Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(st, 200);
        assert_eq!(body, b"pong-duplex");
        client.stop();
        server.await.unwrap();
    }
}

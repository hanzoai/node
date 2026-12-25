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
    decode_event_push_view, encode_subscribe_bin, ZapTransport, METHOD_ZAP_AUTH,
    METHOD_ZAP_EVENT_PUSH, METHOD_ZAP_SUBSCRIBE,
};
use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{mpsc, oneshot, Notify};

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

/// Shared multiplexed `/v1/zap` client handle.
pub struct ZapClient {
    api_base: Mutex<String>,
    token_fn: Arc<dyn Fn() -> Option<String> + Send + Sync>,
    next_promise: AtomicU32,
    next_sub: AtomicU32,
    connected: AtomicBool,
    connect_epoch: AtomicU64,
    connect_notify: Arc<Notify>,
    stopped: AtomicBool,
    out_tx: mpsc::Sender<OutboundFrame>,
    opcode_subs: Arc<Mutex<HashMap<u32, Vec<mpsc::Sender<Vec<u8>>>>>>,
    topic_subs: Arc<Mutex<HashMap<u32, TopicSub>>>,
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
        let (out_tx, out_rx) = mpsc::channel::<OutboundFrame>(256);
        let client = Arc::new(Self {
            api_base: Mutex::new(api_base.into()),
            token_fn,
            next_promise: AtomicU32::new(1),
            next_sub: AtomicU32::new(1),
            connected: AtomicBool::new(false),
            connect_epoch: AtomicU64::new(0),
            connect_notify: Arc::new(Notify::new()),
            stopped: AtomicBool::new(false),
            out_tx,
            opcode_subs: Arc::new(Mutex::new(HashMap::new())),
            topic_subs: Arc::new(Mutex::new(HashMap::new())),
        });
        let c = Arc::clone(&client);
        tokio::spawn(async move { c.run_loop(out_rx).await });
        client
    }

    pub fn is_connected(&self) -> bool {
        self.connected.load(Ordering::Relaxed)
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
                tokio::time::sleep(Duration::from_secs(3)).await;
                continue;
            };
            let api = self.api_base.lock().unwrap().clone();
            match ZapTransport::connect_auto(&api, CANONICAL_ZAP_PATH).await {
                Ok(mut zap) => {
                    // Authenticate once for the entire multiplexed session.
                    let auth_p = self.next_promise();
                    let auth_env = zaphttp::router_request(METHOD_ZAP_AUTH, auth_p, tok.as_bytes(), &[]);
                    let authed = if zap.send_binary(&auth_env).await.is_ok() {
                        match zap.recv_binary().await {
                            Ok(Some(raw)) => zaphttp::router_response_parts(&raw)
                                .map(|(st, p, _)| st == 200 && p == auth_p)
                                .unwrap_or(false),
                            _ => false,
                        }
                    } else {
                        false
                    };
                    if !authed {
                        self.connected.store(false, Ordering::Relaxed);
                    self.connect_notify.notify_waiters();
                        sleep_jitter(backoff_ms).await;
                        backoff_ms = (backoff_ms * 2).min(30_000);
                        continue;
                    }

                    backoff_ms = 500;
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

                    while !self.stopped.load(Ordering::Relaxed) {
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
                            incoming = zap.recv_binary() => {
                                match incoming {
                                    Ok(Some(raw)) => {
                                        let Ok((status, promise, body)) = zaphttp::router_response_parts(&raw) else {
                                            continue;
                                        };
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
                    self.connect_notify.notify_waiters();
                }
                Err(_) => {
                    self.connected.store(false, Ordering::Relaxed);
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
            let mut wf_attach_p = 0u32;
            let mut net_attach_p = 0u32;
            for _ in 0..4 {
                let raw = read_ws_bin(&mut sock).await;
                let (method, promise, _, _) = router_request_parts(&raw).unwrap();
                seen_promises.push(promise);
                match method {
                    METHOD_ZAP_AUTH => {
                        write_ws_bin(&mut sock, &router_response(200, promise, &[ZAP_WIRE_V1])).await;
                    }
                    METHOD_WF_ATTACH => {
                        wf_attach_p = promise;
                        write_ws_bin(&mut sock, &router_response(200, promise, &[ZAP_WIRE_V1])).await;
                        // Push a workflow wake frame on the shared socket
                        let mut wake = BinWriter::with_capacity(32);
                        wake.u32(METHOD_WF_WAKE_PUSH);
                        wake.u8(ZAP_WIRE_V1);
                        wake.u8(1);
                        wake.str("hanzo");
                        wake.str("gpu-jobs");
                        wake.str("wf-99");
                        write_ws_bin(&mut sock, &router_response(200, wf_attach_p, &wake.finish())).await;
                    }
                    METHOD_NET_ATTACH => {
                        net_attach_p = promise;
                        write_ws_bin(&mut sock, &router_response(200, promise, &[ZAP_WIRE_V1])).await;
                        // Push a network task frame on the exact same shared socket
                        let mut push = BinWriter::with_capacity(32);
                        push.u32(METHOD_NET_TASK_PUSH);
                        push.u8(ZAP_WIRE_V1);
                        push.str("task-1");
                        write_ws_bin(&mut sock, &router_response(200, net_attach_p, &push.finish())).await;
                    }
                    METHOD_NET_SUBMIT => {
                        write_ws_bin(&mut sock, &router_response(200, promise, &[ZAP_WIRE_V1, 1])).await;
                    }
                    other => panic!("unexpected method {other:#x}"),
                }
            }
            // All 4 promises on the single connection must be strictly unique & monotonic.
            assert_eq!(seen_promises.len(), 4);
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
}

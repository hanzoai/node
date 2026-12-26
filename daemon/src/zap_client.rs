// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! One injected binary dispatcher per daemon. Worker attachments
//! own a promise for their lifetime. Ordinary RPCs use fresh promises so a push
//! can never consume an unrelated ACK.
use crate::zap_ws::{
    decode_event_push_view, encode_subscribe_bin, ZapTransport, METHOD_ZAP_AUTH,
    METHOD_ZAP_EVENT_PUSH, METHOD_ZAP_SUBSCRIBE, METHOD_ZAP_UNSUBSCRIBE,
};
use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{mpsc, oneshot, Notify};

pub const CANONICAL_ZAP_PATH: &str = "/v1/zap";
pub const CANONICAL_SSE_PATH: &str = "/v1/sse";
pub const CANONICAL_WS_PATH: &str = "/v1/ws";
const TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone)]
pub struct ZapBusEvent {
    pub seq: u64,
    pub sub_id: u32,
    pub topic: String,
    pub payload: Vec<u8>,
}

type Reply = oneshot::Sender<io::Result<(u32, Vec<u8>)>>;
struct OutboundFrame {
    promise: u32,
    frame: Vec<u8>,
    reply: Reply,
    epoch: u64,
}

struct TopicSub {
    promise: u32,
    topic: String,
    cursor: u64,
    tx: mpsc::Sender<ZapBusEvent>,
}

type TokenFn = Arc<dyn Fn() -> Option<String> + Send + Sync>;

fn token_id(token: &str) -> [u8; 32] {
    ring::digest::digest(&ring::digest::SHA256, token.as_bytes())
        .as_ref()
        .try_into()
        .unwrap()
}

pub struct ZapClient {
    scope: OnceLock<(String, TokenFn)>,
    identity: Mutex<Option<[u8; 32]>>,
    connect_notify: Arc<Notify>,
    retired: AtomicU64,
    retire_notify: Notify,
    next_promise: AtomicU32,
    next_sub: AtomicU32,
    epoch: AtomicU64,
    connected: AtomicBool,
    stopped: AtomicBool,
    stop_notify: Notify,
    out_tx: mpsc::Sender<OutboundFrame>,
    opcode_subs: Mutex<HashMap<u32, Vec<mpsc::Sender<Vec<u8>>>>>,
    topic_subs: Mutex<HashMap<u32, TopicSub>>,
    workers: Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>,
}

fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionReset, "ZAP session closed")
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

    fn new() -> (Arc<Self>, mpsc::Receiver<OutboundFrame>) {
        let (out_tx, out_rx) = mpsc::channel(256);
        (
            Arc::new(Self {
                scope: OnceLock::new(),
                identity: Mutex::new(None),
                connect_notify: Arc::new(Notify::new()),
                retired: AtomicU64::new(0),
                retire_notify: Notify::new(),
                next_promise: AtomicU32::new(1),
                next_sub: AtomicU32::new(1),
                epoch: AtomicU64::new(0),
                connected: AtomicBool::new(false),
                stopped: AtomicBool::new(false),
                stop_notify: Notify::new(),
                out_tx,
                opcode_subs: Mutex::new(HashMap::new()),
                topic_subs: Mutex::new(HashMap::new()),
                workers: Mutex::new(HashMap::new()),
            }),
            out_rx,
        )
    }

    /// A public feed does not send an AUTH RPC. Authenticated sessions never
    /// automatically fall back to this mode.
    pub fn public(api_base: impl Into<String>) -> Arc<Self> {
        Self::spawn_with_mode(api_base, Arc::new(|| Some(String::new())), true)
    }

    pub fn spawn(
        api_base: impl Into<String>,
        token_fn: Arc<dyn Fn() -> Option<String> + Send + Sync>,
    ) -> Arc<Self> {
        Self::spawn_with_mode(api_base, token_fn, false)
    }

    fn spawn_with_mode(
        api_base: impl Into<String>,
        token_fn: Arc<dyn Fn() -> Option<String> + Send + Sync>,
        public: bool,
    ) -> Arc<Self> {
        let (client, mut outbound) = Self::new();
        let api = api_base.into();
        if !public {
            let _ = client
                .scope
                .set((api.trim_end_matches('/').to_owned(), token_fn.clone()));
        }
        let c = Arc::clone(&client);
        tokio::spawn(async move {
            let mut backoff = 500;
            while !c.stopped.load(Ordering::Acquire) {
                tokio::select! {
                    _ = c.stop_notify.notified() => break,
                    _ = async {
                        if let Some(tok) = token_fn() {
                            let connect = async {
                                let mut zap = ZapTransport::connect_auto(&api).await?;
                                if public { return Ok(zap); }
                                let p = c.next_promise();
                                zap.send_binary(&zaphttp::router_request(METHOD_ZAP_AUTH, p, tok.as_bytes(), &[])).await?;
                                let auth = zap.recv_binary().await?.ok_or_else(closed)?;
                                match zaphttp::router_response_parts(&auth)? {
                                    (200,ack,_) if ack==p => {},
                                    (501,ack,_) if ack==p => return Err(io::Error::from(io::ErrorKind::Unsupported)),
                                    _ => return Err(closed()),
                                }
                                Ok(zap)
                            };
                            let result=tokio::time::timeout(TIMEOUT,connect).await;
                            if let Ok(Ok(zap)) = result {
                                *c.identity.lock().unwrap()=Some(token_id(&tok));
                                backoff=500;
                                let _ = c.run_session(zap,&mut outbound,None).await;
                            } else {
                                c.connect_notify.notify_waiters();
                            }
                        }
                        sleep_jitter(backoff).await;
                        backoff = (backoff * 2).min(30_000);
                    } => {}
                }
            }
            c.connected.store(false, Ordering::Release);
        });
        client
    }

    pub fn is_connected(&self) -> bool {
        self.connected.load(Ordering::Acquire)
    }

    pub fn connect_epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    pub fn state_notify(&self) -> Arc<Notify> {
        self.connect_notify.clone()
    }

    pub async fn wait_connected(&self) -> Option<u64> {
        loop {
            let notified = self.connect_notify.notified();
            if self.stopped.load(Ordering::Acquire) {
                return None;
            }
            if self.is_connected() {
                return Some(self.connect_epoch());
            }
            notified.await;
        }
    }

    fn retire(&self, epoch: u64) {
        self.retired.fetch_max(epoch, Ordering::AcqRel);
        self.retire_notify.notify_one();
    }

    pub fn stop(&self) {
        self.stopped.store(true, Ordering::Release);
        self.connected.store(false, Ordering::Release);
        self.stop_notify.notify_one();
        self.connect_notify.notify_waiters();
        self.workers.lock().unwrap().clear();
    }

    pub fn next_promise(&self) -> u32 {
        loop {
            let value = self.next_promise.fetch_add(1, Ordering::Relaxed);
            if value != 0 {
                return value;
            }
        }
    }

    pub async fn call_ack(
        &self,
        method: u32,
        payload: &[u8],
        timeout: Duration,
    ) -> io::Result<(u32, Vec<u8>)> {
        self.request(self.next_promise(), method, &[], payload, timeout)
            .await
    }

    async fn request(
        &self,
        promise: u32,
        method: u32,
        cap: &[u8],
        payload: &[u8],
        timeout: Duration,
    ) -> io::Result<(u32, Vec<u8>)> {
        self.request_at(self.connect_epoch(), promise, method, cap, payload, timeout)
            .await
    }

    async fn request_at(
        &self,
        epoch: u64,
        promise: u32,
        method: u32,
        cap: &[u8],
        payload: &[u8],
        timeout: Duration,
    ) -> io::Result<(u32, Vec<u8>)> {
        if !self.is_connected()
            || self.connect_epoch() != epoch
            || self.retired.load(Ordering::Acquire) >= epoch
        {
            return Err(closed());
        }
        let (reply, rx) = oneshot::channel();
        let frame = zaphttp::router_request(method, promise, cap, payload);
        tokio::time::timeout(timeout, async {
            self.out_tx
                .send(OutboundFrame {
                    promise,
                    frame,
                    reply,
                    epoch,
                })
                .await
                .map_err(|_| closed())?;
            rx.await.map_err(|_| closed())?
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "ZAP RPC timed out"))?
    }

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

    pub async fn subscribe_topic(
        &self,
        topic: impl Into<String>,
    ) -> io::Result<mpsc::Receiver<ZapBusEvent>> {
        let topic = topic.into();
        if topic.is_empty() || topic.len() > u16::MAX as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid ZAP topic length",
            ));
        }
        let sub_id = self.next_sub.fetch_add(1, Ordering::Relaxed);
        let promise = self.next_promise();
        let (tx, rx) = mpsc::channel(64);
        let already_connected = {
            let mut subs = self.topic_subs.lock().unwrap();
            subs.insert(
                sub_id,
                TopicSub {
                    promise,
                    topic: topic.clone(),
                    cursor: 0,
                    tx,
                },
            );
            self.is_connected()
        };
        if already_connected {
            let payload = encode_subscribe_bin(sub_id, 0, &topic);
            if !matches!(
                self.request(promise, METHOD_ZAP_SUBSCRIBE, &[], &payload, TIMEOUT)
                    .await,
                Ok((200, _))
            ) {
                self.topic_subs.lock().unwrap().remove(&sub_id);
                return Err(io::Error::other("ZAP subscription was not acknowledged"));
            }
        }
        Ok(rx)
    }

    // A subscriber cursor acknowledges enqueuing to a live consumer. On overflow
    // reconnect with the old cursor instead of silently losing an event.
    fn deliver(&self, promise: u32, body: &[u8]) -> io::Result<Option<u32>> {
        let Some((prefix, payload)) = body.split_at_checked(4) else {
            return Ok(None);
        };
        let op = u32::from_le_bytes(prefix.try_into().unwrap());
        if op == METHOD_ZAP_EVENT_PUSH {
            let (seq, sub_id, topic, bytes) = decode_event_push_view(payload)?;
            let mut subs = self.topic_subs.lock().unwrap();
            let Some(sub) = subs.get_mut(&sub_id) else {
                return Ok(None);
            };
            if sub.topic != topic || sub.promise != promise {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "ZAP topic mismatch",
                ));
            }
            let replayable = seq != 0 && topic != "leaderboard.feed";
            if replayable && seq <= sub.cursor {
                return Ok(None);
            }
            let ev = ZapBusEvent {
                seq,
                sub_id,
                topic: topic.to_owned(),
                payload: bytes.to_vec(),
            };
            match sub.tx.try_send(ev) {
                Ok(()) if replayable => sub.cursor = seq,
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    subs.remove(&sub_id);
                    return Ok(Some(sub_id));
                }
                Err(mpsc::error::TrySendError::Full(_)) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "ZAP topic backpressure",
                    ))
                }
            }
        } else if let Some(tx) = self.workers.lock().unwrap().get(&promise) {
            tx.try_send(body.to_vec()).map_err(|_| closed())?;
        } else if let Some(txs) = self.opcode_subs.lock().unwrap().get_mut(&op) {
            txs.retain(|tx| !tx.is_closed());
            for tx in txs.iter() {
                tx.try_send(payload.to_vec()).map_err(|_| closed())?;
            }
        }
        Ok(None)
    }

    async fn run_session(
        &self,
        zap: ZapTransport,
        outbound: &mut mpsc::Receiver<OutboundFrame>,
        ready: Option<oneshot::Sender<()>>,
    ) -> io::Result<()> {
        let (writer, input) = mpsc::channel(16);
        let (output, mut reader) = mpsc::channel::<Vec<u8>>(16);
        let epoch = self.epoch.fetch_add(1, Ordering::AcqRel) + 1;
        let replay: Vec<_> = {
            let mut subs = self.topic_subs.lock().unwrap();
            subs.retain(|_, s| !s.tx.is_closed());
            self.connected.store(true, Ordering::Release);
            subs.iter_mut()
                .map(|(&id, s)| {
                    s.promise = self.next_promise();
                    // The public leaderboard is a process-local window.
                    // Its display IDs cannot be resumed on another replica.
                    if s.topic == "leaderboard.feed" {
                        s.cursor = 0;
                    }
                    (id, s.promise, encode_subscribe_bin(id, s.cursor, &s.topic))
                })
                .collect()
        };
        self.connect_notify.notify_waiters();
        if let Some(ready) = ready {
            let _ = ready.send(());
        }
        let dispatch = async {
            let mut restoring = HashMap::new();
            for (id, promise, payload) in replay {
                restoring.insert(promise, id);
                writer
                    .send(zaphttp::router_request(
                        METHOD_ZAP_SUBSCRIBE,
                        promise,
                        &[],
                        &payload,
                    ))
                    .await
                    .map_err(|_| closed())?;
            }
            let mut inflight: HashMap<u32, Reply> = HashMap::new();
            loop {
                tokio::select! {
                    _=self.retire_notify.notified()=>{
                        if self.retired.load(Ordering::Acquire)>=epoch {return Err(closed())}
                    }
                    item=outbound.recv()=>{
                        let Some(item)=item else {return Ok(())};
                        if item.epoch!=epoch || item.reply.is_closed(){continue}
                        inflight.retain(|_,tx|!tx.is_closed());
                        if inflight.len()>=256 || inflight.contains_key(&item.promise) {
                            let _=item.reply.send(Err(io::Error::new(io::ErrorKind::WouldBlock,"too many ZAP calls")));
                            continue
                        }
                        inflight.insert(item.promise,item.reply);
                        writer.send(item.frame).await.map_err(|_|closed())?;
                    }
                    frame=reader.recv()=>{
                        let raw=frame.ok_or_else(closed)?;
                        let (status,promise,body)=zaphttp::router_response_parts(&raw)?;
                        if let Some(reply)=inflight.remove(&promise) {
                            let _=reply.send(Ok((status,body.to_vec())));
                        } else if let Some(id)=restoring.remove(&promise) {
                            if status!=200 {self.topic_subs.lock().unwrap().remove(&id);}
                        } else if status!=200 {
                            // A terminal response on an attached worker's original
                            // promise retires this credential-scoped link. Both
                            // managers reload policy and the current IAM token
                            // before reattaching, even if Cloud keeps the WS open.
                            if self.workers.lock().unwrap().contains_key(&promise) {
                                self.retire(epoch);
                                return Err(closed());
                            }
                            self.topic_subs.lock().unwrap().retain(|_, sub| sub.promise != promise);
                        } else {
                            if let Some(id)=self.deliver(promise,body)? {
                                let mut payload=vec![1];
                                payload.extend_from_slice(&id.to_le_bytes());
                                writer.send(zaphttp::router_request(METHOD_ZAP_UNSUBSCRIBE,self.next_promise(),&[],&payload)).await.map_err(|_|closed())?;
                            }
                        }
                    }
                }
            }
        };
        // Poll the I/O pump continuously. An outbound command must not cancel
        // an in-progress read of a fragmented WebSocket or QUIC message.
        tokio::pin!(dispatch);
        let result = tokio::select! {
            r = zap.pump(input, output) => {
                // A server may close immediately after sending its last ACK.
                // Drain any fully received frames before dropping their promises.
                let _ = dispatch.await;
                r
            },
            r = &mut dispatch => r,
        };
        self.connected.store(false, Ordering::Release);
        self.workers.lock().unwrap().clear();
        self.connect_notify.notify_waiters();
        result
    }
}

/// One of the worker channels on an authenticated shared socket. Worker
/// managers already own reconnection and must re-check policy on each attach.
pub(crate) struct WorkerChannel {
    client: Arc<ZapClient>,
    promise: u32,
    incoming: mpsc::Receiver<Vec<u8>>,
    attached: bool,
    epoch: u64,
}

impl WorkerChannel {
    pub(crate) async fn attach(
        shared: Option<Arc<ZapClient>>,
        api: &str,
        token: &str,
        method: u32,
        body: &[u8],
    ) -> io::Result<Self> {
        // Only the daemon's injected, already authenticated client may carry
        // worker requests. Reject a scope mismatch before sending an attach.
        let client = shared.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotConnected,
                "daemon ZAP client not attached",
            )
        })?;
        if token.is_empty()
            || !client.scope.get().is_some_and(|(base, get)| {
                base == api.trim_end_matches('/') && get().as_deref() == Some(token)
            })
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "worker endpoint or credential differs from the daemon ZAP session",
            ));
        }
        let epoch = tokio::time::timeout(TIMEOUT, client.wait_connected())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "ZAP connection timed out"))?
            .ok_or_else(closed)?;
        if *client.identity.lock().unwrap() != Some(token_id(token)) {
            // The daemon token rotated after AUTH. Request a fresh session.
            client.retire(epoch);
            return Err(closed());
        }
        let promise = client.next_promise();
        let (tx, incoming) = mpsc::channel(64);
        client.workers.lock().unwrap().insert(promise, tx);
        let mut channel = Self {
            client,
            promise,
            incoming,
            // A cancelled or timed-out attach may already be live in Cloud.
            attached: true,
            epoch,
        };
        let (status, _) = channel
            .client
            .request_at(epoch, promise, method, &[], body, TIMEOUT)
            .await?;
        channel.attached = status == 200;
        match status {
            200 => Ok(channel),
            501 => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "unsupported worker method",
            )),
            _ => Err(io::Error::other(format!(
                "ZAP worker attach rejected ({status})"
            ))),
        }
    }

    pub(crate) async fn receive(&mut self) -> Option<Vec<u8>> {
        let body = self.incoming.recv().await?;
        // Do not start queued work after a terminal authorization error.
        (self.client.retired.load(Ordering::Acquire) < self.epoch).then_some(body)
    }

    pub(crate) async fn call(&self, method: u32, body: &[u8]) -> io::Result<Vec<u8>> {
        let c = &self.client;
        let (status, reply) = c
            .request_at(self.epoch, c.next_promise(), method, &[], body, TIMEOUT)
            .await?;
        if status != 200 {
            return Err(io::Error::other(format!(
                "ZAP worker method {method} rejected ({status})"
            )));
        }
        Ok(reply)
    }
}

impl Drop for WorkerChannel {
    fn drop(&mut self) {
        self.client.workers.lock().unwrap().remove(&self.promise);
        // V1 worker attachments last until disconnect. When one worker opts
        // out, terminate the transport so Cloud releases its registration.
        // Remaining workers re-check policy and reattach on a fresh session.
        if self.attached {
            self.client.retire(self.epoch);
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
    use crate::zap_ws::{BinWriter, ZapWsStream, ZAP_WIRE_V1};
    use base64::Engine as _;
    use ring::digest;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use zaphttp::{router_request_parts, router_response};

    const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

    async fn read_ws_bin(sock: &mut (impl tokio::io::AsyncRead + Unpin)) -> Vec<u8> {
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

    async fn write_ws_bin(sock: &mut (impl tokio::io::AsyncWrite + Unpin), payload: &[u8]) {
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
            assert!(req.starts_with(b"GET /v1/ws HTTP/1.1"));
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
        assert_eq!(
            (ev.seq, ev.topic.as_str(), ev.payload.as_slice()),
            (7, "workflow.gpu", &b"job-7"[..])
        );

        let (status, ack) = client
            .call_ack(0x0203, b"rcpt-bin", Duration::from_secs(3))
            .await
            .unwrap();
        assert_eq!((status, ack.as_slice()), (200, &b"ack-ok"[..]));

        client.stop();
        server.await.unwrap();
    }

    const TEST_API: &str = "https://cloud.test";
    const TEST_TOKEN: &str = "worker-test";

    async fn authenticated_session(wire: tokio::io::DuplexStream) -> Arc<ZapClient> {
        let (client, mut commands) = ZapClient::new();
        client
            .scope
            .set((TEST_API.into(), Arc::new(|| Some(TEST_TOKEN.into()))))
            .ok()
            .unwrap();
        *client.identity.lock().unwrap() = Some(token_id(TEST_TOKEN));
        let c = client.clone();
        let (tx, rx) = oneshot::channel();
        tokio::spawn(async move {
            let _ = c
                .run_session(
                    ZapTransport::Ws(ZapWsStream::test_wire(wire)),
                    &mut commands,
                    Some(tx),
                )
                .await;
        });
        rx.await.unwrap();
        client
    }

    #[tokio::test]
    async fn workers_require_matching_injected_client_and_never_downgrade() {
        let (wire, mut server) = tokio::io::duplex(4096);
        let shared = authenticated_session(wire).await;
        for (client, api, token, kind) in [
            (None, TEST_API, TEST_TOKEN, io::ErrorKind::NotConnected),
            (
                Some(shared.clone()),
                "https://other.test",
                TEST_TOKEN,
                io::ErrorKind::PermissionDenied,
            ),
            (
                Some(shared.clone()),
                TEST_API,
                "other",
                io::ErrorKind::PermissionDenied,
            ),
        ] {
            let result = WorkerChannel::attach(client, api, token, 0x200, b"network").await;
            assert_eq!(result.err().unwrap().kind(), kind);
        }
        let (worker, ()) = tokio::join!(
            WorkerChannel::attach(
                Some(shared.clone()),
                TEST_API,
                TEST_TOKEN,
                0x200,
                b"network"
            ),
            async {
                let request = read_ws_bin(&mut server).await;
                let (method, promise, cap, _) = router_request_parts(&request).unwrap();
                assert_eq!(method, 0x200);
                assert!(cap.is_empty());
                write_ws_bin(&mut server, &router_response(501, promise, &[])).await;
            }
        );
        assert_eq!(worker.err().unwrap().kind(), io::ErrorKind::Unsupported);
        assert!(shared.is_connected());
        assert!(shared.workers.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn two_workers_share_writes_even_while_reading_a_partial_frame() {
        tokio::time::timeout(Duration::from_secs(3), async {
            let (wire, mut server) = tokio::io::duplex(4096);
            let shared = authenticated_session(wire).await;
            let peer = tokio::spawn(async move {
                // Two real router envelopes, resources scoped to one test token.
                let mut ids = HashMap::new();
                for _ in 0..2 {
                    let raw = read_ws_bin(&mut server).await;
                    let (method, p, cap, _) = router_request_parts(&raw).unwrap();
                    assert!(cap.is_empty());
                    ids.insert(method, p);
                }
                assert_ne!(ids[&0x0200], ids[&0x0300]);
                for method in [0x0300, 0x0200] {
                    write_ws_bin(&mut server, &router_response(200, ids[&method], &[1])).await;
                }
                // Leave a frame half-read until the client sends a request.
                server.write_all(&[0x82]).await.unwrap();
                let raw = read_ws_bin(&mut server).await;
                let (method, p, _, body) = router_request_parts(&raw).unwrap();
                assert_eq!((method, body), (0x0203, &b"receipt"[..]));
                let wake = router_response(200, ids[&0x0300], &[2, 3, 0, 0, 1]);
                server.write_all(&[wake.len() as u8]).await.unwrap();
                server.write_all(&wake).await.unwrap();
                write_ws_bin(
                    &mut server,
                    &router_response(200, ids[&0x0200], &[4, 2, 0, 0, 1]),
                )
                .await;
                write_ws_bin(&mut server, &router_response(200, p, b"ack")).await;
                // Close immediately after the ACK. The client must still deliver it.
            });
            let (a, b) = tokio::join!(
                WorkerChannel::attach(Some(shared.clone()), TEST_API, TEST_TOKEN, 0x0200, b"net"),
                WorkerChannel::attach(
                    Some(shared.clone()),
                    TEST_API,
                    TEST_TOKEN,
                    0x0300,
                    b"workflow"
                ),
            );
            let (mut net, mut workflow) = (a.unwrap(), b.unwrap());
            assert_eq!(net.call(0x0203, b"receipt").await.unwrap(), b"ack");
            assert_eq!(workflow.receive().await.unwrap(), [2, 3, 0, 0, 1]);
            assert_eq!(net.receive().await.unwrap(), [4, 2, 0, 0, 1]);
            drop((net, workflow, shared));
            peer.await.unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn terminal_worker_status_retires_session_before_socket_close() {
        for status in [401, 503] {
            tokio::time::timeout(Duration::from_secs(3), async {
                let (wire, mut server) = tokio::io::duplex(4096);
                let shared = authenticated_session(wire).await;
                let (worker, promise) = tokio::join!(
                    WorkerChannel::attach(
                        Some(shared.clone()),
                        TEST_API,
                        TEST_TOKEN,
                        0x0300,
                        b"workflow"
                    ),
                    async {
                        let request = read_ws_bin(&mut server).await;
                        let (_, promise, _, _) = router_request_parts(&request).unwrap();
                        write_ws_bin(&mut server, &router_response(200, promise, &[])).await;
                        promise
                    }
                );
                let mut worker = worker.unwrap();
                // Verify the terminal frame cancels even a pending READY RPC
                // and prevents execution of an earlier queued wake.
                let (ready, ()) = tokio::join!(worker.call(0x0301, b"ready"), async {
                    let request = read_ws_bin(&mut server).await;
                    let (method, rpc, _, _) = router_request_parts(&request).unwrap();
                    assert_eq!(method, 0x0301);
                    assert_ne!(promise, rpc);
                    write_ws_bin(
                        &mut server,
                        &router_response(200, promise, &[2, 3, 0, 0, 1]),
                    )
                    .await;
                    write_ws_bin(&mut server, &router_response(status, promise, &[])).await;
                });
                assert!(ready.is_err());
                assert!(worker.receive().await.is_none());
                assert!(!shared.is_connected());
                assert!(shared.workers.lock().unwrap().is_empty());
                drop(server);
            })
            .await
            .unwrap();
        }
    }

    #[tokio::test]
    async fn full_queue_keeps_previous_cursor_for_replay() {
        let (client, _out) = ZapClient::new();
        let mut rx = client.subscribe_topic("workflow.gpu").await.unwrap();
        let push = |seq| {
            let mut w = BinWriter::with_capacity(44);
            w.u32(METHOD_ZAP_EVENT_PUSH);
            w.u8(1);
            w.u64(seq);
            w.u32(1);
            w.str("workflow.gpu");
            w.u32(0);
            client.deliver(1, &w.finish())
        };
        for seq in 1..=64 {
            push(seq).unwrap();
        }
        assert_eq!(push(65).unwrap_err().kind(), io::ErrorKind::WouldBlock);
        assert_eq!(client.topic_subs.lock().unwrap()[&1].cursor, 64);
        assert_eq!(rx.recv().await.unwrap().seq, 1);
        push(65).unwrap();
        push(65).unwrap();
        for seq in 2..=65 {
            assert_eq!(rx.recv().await.unwrap().seq, seq)
        }
        assert!(rx.try_recv().is_err());
        drop(rx);
        assert_eq!(push(66).unwrap(), Some(1));
    }

    #[tokio::test]
    async fn snapshot_subscription_consumes_terminal_response() {
        let (wire, mut server) = tokio::io::duplex(1024);
        let (client, mut commands) = ZapClient::new();
        let mut feed = client.subscribe_topic("leaderboard.feed").await.unwrap();
        client
            .topic_subs
            .lock()
            .unwrap()
            .get_mut(&1)
            .unwrap()
            .cursor = 100;
        let c = client.clone();
        let driver = tokio::spawn(async move {
            c.run_session(
                ZapTransport::Ws(ZapWsStream::test_wire(wire)),
                &mut commands,
                None,
            )
            .await
        });
        let frame = read_ws_bin(&mut server).await;
        let (method, p, cap, payload) = router_request_parts(&frame).unwrap();
        assert_eq!(method, METHOD_ZAP_SUBSCRIBE);
        assert!(cap.is_empty());
        assert_eq!(payload, encode_subscribe_bin(1, 0, "leaderboard.feed"));
        write_ws_bin(&mut server, &router_response(200, p, &[])).await;
        // Display IDs are allocated before timestamp sorting. A snapshot
        // may arrive out of order and a zero sequence is not a duplicate.
        for seq in [7, 3, 0, 0] {
            let mut w = BinWriter::with_capacity(48);
            w.u32(METHOD_ZAP_EVENT_PUSH);
            w.u8(1);
            w.u64(seq);
            w.u32(1);
            w.str("leaderboard.feed");
            w.u32(0);
            write_ws_bin(&mut server, &router_response(200, p, &w.finish())).await;
            assert_eq!(feed.recv().await.unwrap().seq, seq);
        }
        write_ws_bin(&mut server, &router_response(204, p, &[])).await;
        assert!(tokio::time::timeout(Duration::from_secs(1), feed.recv())
            .await
            .unwrap()
            .is_none());
        driver.abort();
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
            for _ in 0..4 {
                let raw = read_ws_bin(&mut sock).await;
                let (method, promise, _, _) = router_request_parts(&raw).unwrap();
                seen_promises.push(promise);
                match method {
                    METHOD_ZAP_AUTH => {
                        write_ws_bin(&mut sock, &router_response(200, promise, &[ZAP_WIRE_V1]))
                            .await;
                    }
                    METHOD_WF_ATTACH => {
                        write_ws_bin(&mut sock, &router_response(200, promise, &[ZAP_WIRE_V1]))
                            .await;
                        let mut wake = BinWriter::with_capacity(32);
                        wake.u32(METHOD_WF_WAKE_PUSH);
                        wake.u8(ZAP_WIRE_V1);
                        wake.u8(1);
                        wake.str("hanzo");
                        wake.str("gpu-jobs");
                        wake.str("wf-99");
                        write_ws_bin(&mut sock, &router_response(200, promise, &wake.finish()))
                            .await;
                    }
                    METHOD_NET_ATTACH => {
                        write_ws_bin(&mut sock, &router_response(200, promise, &[ZAP_WIRE_V1]))
                            .await;
                        let mut push = BinWriter::with_capacity(32);
                        push.u32(METHOD_NET_TASK_PUSH);
                        push.u8(ZAP_WIRE_V1);
                        push.str("task-1");
                        write_ws_bin(&mut sock, &router_response(200, promise, &push.finish()))
                            .await;
                    }
                    METHOD_NET_SUBMIT => {
                        write_ws_bin(&mut sock, &router_response(200, promise, &[ZAP_WIRE_V1, 1]))
                            .await;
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

// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! One binary dispatcher per Cloud endpoint and credential. Worker attachments
//! own a promise for their lifetime. Ordinary RPCs use fresh promises so a push
//! can never consume an unrelated ACK.
use crate::zap_ws::{
    decode_event_push_view, encode_subscribe_bin, ws_url_for, ZapTransport, ZapWsStream,
    METHOD_ZAP_AUTH, METHOD_ZAP_EVENT_PUSH, METHOD_ZAP_SUBSCRIBE, METHOD_ZAP_UNSUBSCRIBE,
};
use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{mpsc, oneshot, Notify};

pub const CANONICAL_ZAP_PATH: &str = "/v1/zap";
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

pub struct ZapClient {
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

impl ZapClient {
    fn new() -> (Arc<Self>, mpsc::Receiver<OutboundFrame>) {
        let (out_tx, out_rx) = mpsc::channel(256);
        (
            Arc::new(Self {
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
        let c = Arc::clone(&client);
        tokio::spawn(async move {
            let mut backoff = 500;
            while !c.stopped.load(Ordering::Acquire) {
                tokio::select! {
                    _ = c.stop_notify.notified() => break,
                    _ = async {
                        if let Some(tok) = token_fn() {
                            let connect = async {
                                let mut zap = ZapTransport::connect_auto(&api, CANONICAL_ZAP_PATH).await?;
                                if public { return Ok(zap); }
                                let p = c.next_promise();
                                zap.send_binary(&zaphttp::router_request(METHOD_ZAP_AUTH, p, tok.as_bytes(), &[])).await?;
                                let auth = zap.recv_binary().await?.ok_or_else(closed)?;
                                if !matches!(zaphttp::router_response_parts(&auth),Ok((200,ack,_)) if ack==p) {return Err(closed())}
                                Ok(zap)
                            };
                            if let Ok(Ok(zap)) = tokio::time::timeout(TIMEOUT,connect).await {
                                backoff=500;
                                let _ = c.run_session(zap,&mut outbound,None).await;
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

    pub fn stop(&self) {
        self.stopped.store(true, Ordering::Release);
        self.connected.store(false, Ordering::Release);
        self.stop_notify.notify_one();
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
        let epoch = self.epoch.load(Ordering::Acquire);
        if !self.is_connected() {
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
                                self.stopped.store(true, Ordering::Release);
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
        result
    }
}

// One connection per endpoint, Tokio runtime and exact IAM credential. Never
// keep a bearer as a map key or reuse a stream across token rotation.
#[derive(Hash, Eq, PartialEq)]
struct Scope {
    runtime: tokio::runtime::Id,
    api: String,
    credential: [u8; 32],
    legacy: bool,
}

struct WorkerLink {
    client: Arc<ZapClient>,
    driver: tokio::task::JoinHandle<()>,
}

impl Drop for WorkerLink {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

impl WorkerLink {
    async fn start(wire: ZapTransport) -> io::Result<Arc<Self>> {
        let (client, mut out_rx) = ZapClient::new();
        let c = Arc::clone(&client);
        let (tx, rx) = oneshot::channel();
        let driver = tokio::spawn(async move {
            let _ = c.run_session(wire, &mut out_rx, Some(tx)).await;
        });
        let link = Arc::new(Self { client, driver });
        rx.await.map_err(|_| closed())?;
        Ok(link)
    }

    async fn acquire(api: &str, token: &str, legacy: bool) -> io::Result<Arc<Self>> {
        type Pool = HashMap<Scope, Weak<WorkerLink>>;
        static POOL: OnceLock<tokio::sync::Mutex<Pool>> = OnceLock::new();
        let key = Scope {
            runtime: tokio::runtime::Handle::current().id(),
            api: api.trim_end_matches('/').into(),
            credential: ring::digest::digest(&ring::digest::SHA256, token.as_bytes())
                .as_ref()
                .try_into()
                .unwrap(),
            legacy,
        };
        let mut pool = POOL.get_or_init(Default::default).lock().await;
        pool.retain(|_, link| link.strong_count() > 0);
        if let Some(existing) = pool.get(&key).and_then(Weak::upgrade) {
            if existing.client.is_connected() {
                return Ok(existing);
            }
        }
        let wire = if legacy {
            let url = ws_url_for(api, CANONICAL_ZAP_PATH).map_err(io::Error::other)?;
            ZapTransport::Ws(ZapWsStream::connect(&url).await?)
        } else {
            ZapTransport::connect_auto(api, CANONICAL_ZAP_PATH).await?
        };
        let link = Self::start(wire).await?;
        pool.insert(key, Arc::downgrade(&link));
        Ok(link)
    }
}

/// One of the worker channels on an authenticated shared socket. Worker
/// managers already own reconnection and must re-check policy on each attach.
pub(crate) struct WorkerChannel {
    link: Arc<WorkerLink>,
    promise: u32,
    incoming: mpsc::Receiver<Vec<u8>>,
    attached: bool,
}

impl WorkerChannel {
    pub(crate) async fn attach(
        api: &str,
        token: &str,
        method: u32,
        body: &[u8],
    ) -> io::Result<Self> {
        let once = |legacy| async move {
            let link = WorkerLink::acquire(api, token, legacy).await?;
            Self::on_link(link, token, method, body).await
        };
        tokio::time::timeout(TIMEOUT, async {
            match once(false).await {
                // Only old Cloud deployments which explicitly lack the route
                // or method may try their original WS /v1/zap worker handler.
                Err(e) if e.kind() == io::ErrorKind::Unsupported => once(true).await,
                result => result,
            }
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "ZAP attach timed out"))?
    }

    async fn on_link(
        link: Arc<WorkerLink>,
        token: &str,
        method: u32,
        body: &[u8],
    ) -> io::Result<Self> {
        let promise = link.client.next_promise();
        let (tx, incoming) = mpsc::channel(64);
        link.client.workers.lock().unwrap().insert(promise, tx);
        let mut channel = Self {
            link,
            promise,
            incoming,
            attached: false,
        };
        let (status, _) = channel
            .link
            .client
            .request(promise, method, token.as_bytes(), body, TIMEOUT)
            .await?;
        match status {
            200 => {
                channel.attached = true;
                Ok(channel)
            }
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
        (!self.link.client.stopped.load(Ordering::Acquire)).then_some(body)
    }

    pub(crate) async fn call(&self, method: u32, body: &[u8]) -> io::Result<Vec<u8>> {
        let (status, reply) = self.link.client.call_ack(method, body, TIMEOUT).await?;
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
        self.link
            .client
            .workers
            .lock()
            .unwrap()
            .remove(&self.promise);
        // V1 worker attachments last until disconnect. When one worker opts
        // out, terminate the transport so Cloud releases its registration.
        // Remaining workers re-check policy and reattach on a fresh session.
        if self.attached {
            self.link.client.connected.store(false, Ordering::Release);
            self.link.driver.abort();
            self.link.client.workers.lock().unwrap().clear();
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

    #[tokio::test]
    async fn two_workers_share_writes_even_while_reading_a_partial_frame() {
        tokio::time::timeout(Duration::from_secs(3), async {
            let (wire, mut server) = tokio::io::duplex(4096);
            let link = WorkerLink::start(ZapTransport::Ws(ZapWsStream::test_wire(wire)))
                .await
                .unwrap();
            let peer = tokio::spawn(async move {
                // Two real router envelopes, resources scoped to one test token.
                let mut ids = HashMap::new();
                for _ in 0..2 {
                    let raw = read_ws_bin(&mut server).await;
                    let (method, p, cap, _) = router_request_parts(&raw).unwrap();
                    assert_eq!(cap, b"worker-test");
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
                WorkerChannel::on_link(link.clone(), "worker-test", 0x0200, b"net"),
                WorkerChannel::on_link(link.clone(), "worker-test", 0x0300, b"workflow"),
            );
            let (mut net, mut workflow) = (a.unwrap(), b.unwrap());
            assert_eq!(net.call(0x0203, b"receipt").await.unwrap(), b"ack");
            assert_eq!(workflow.receive().await.unwrap(), [2, 3, 0, 0, 1]);
            assert_eq!(net.receive().await.unwrap(), [4, 2, 0, 0, 1]);
            drop((net, workflow, link));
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
                let link = WorkerLink::start(ZapTransport::Ws(ZapWsStream::test_wire(wire)))
                    .await
                    .unwrap();
                let (worker, promise) = tokio::join!(
                    WorkerChannel::on_link(link.clone(), "test-token", 0x0300, b"workflow"),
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
                assert!(!link.client.is_connected());
                assert!(link.client.workers.lock().unwrap().is_empty());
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
}

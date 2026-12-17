// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! LP-0400 ZooKeeper / ClickHouse Keeper TCP Wire Protocol Server over Quasar.
//!
//! Speaks the standard Apache ZooKeeper / ClickHouse Keeper binary TCP protocol
//! (and four-letter-word admin commands `ruok`, `isro`, `stat`, `srvr`, `mntr`,
//! `conf`, `cons`, `wchs`) directly over [`KeeperAdapter`], which stores all
//! znodes, sessions, ephemeral ownership, and watch notifications in the
//! node's existing shared Quasar finalized log (`StorageBackend`).
//!
//! Zero standalone ClickHouse Keeper, zero NuRaft, zero second consensus group.

use crate::ha::backend::BackendError;
use crate::ha::keeper_adapter::{
    CreateMode, KeeperAdapter, KeeperError, KeeperOp, KeeperOpResult, KeeperWatchEvent,
    WatchEventType, WatchKind, ZNodeStat,
};
use serde_json::{json, Value};
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::{mpsc, oneshot, Notify};
use tokio::task::JoinHandle;

// ── ZooKeeper / ClickHouse Keeper Wire Constants ─────────────────────────────

const ZOOKEEPER_PROTOCOL_VERSION: i32 = 0;
const ZOOKEEPER_PROTOCOL_VERSION_WITH_COMPRESSION: i32 = 10;
const ZOOKEEPER_PROTOCOL_VERSION_WITH_XID_64: i32 = 11;
const ZOOKEEPER_PROTOCOL_VERSION_WITH_TRACING: i32 = 12;
const KEEPER_PROTOCOL_VERSION_CONNECTION_REJECT: i32 = 42;

const CLIENT_HANDSHAKE_LENGTH: i32 = 44;
const CLIENT_HANDSHAKE_LENGTH_WITH_READONLY: i32 = 45;
const SERVER_HANDSHAKE_LENGTH: i32 = 36;
const PASSWORD_LENGTH: usize = 16;

const WATCH_XID: i64 = -1;
const PING_XID: i64 = -2;
const AUTH_XID: i64 = -4;

const MAX_FRAME_BYTES: usize = 64 * 1024 * 1024; // 64 MiB

const MIN_SESSION_TIMEOUT_MS: i32 = 1_000;
const DEFAULT_SESSION_TIMEOUT_MS: i32 = 30_000;
const MAX_SESSION_TIMEOUT_MS: i32 = 100_000;

// ZooKeeper OpNum values (matching ClickHouse Coordination::OpNum)
const OP_CLOSE: i32 = -11;
const OP_ERROR: i32 = -1;
const OP_CREATE: i32 = 1;
const OP_REMOVE: i32 = 2;
const OP_EXISTS: i32 = 3;
const OP_GET: i32 = 4;
const OP_SET: i32 = 5;
const OP_GET_ACL: i32 = 6;
const OP_SET_ACL: i32 = 7;
const OP_SIMPLE_LIST: i32 = 8;
const OP_SYNC: i32 = 9;
const OP_HEARTBEAT: i32 = 11;
const OP_LIST: i32 = 12;
const OP_CHECK: i32 = 13;
const OP_MULTI: i32 = 14;
const OP_CREATE2: i32 = 15;
const OP_CHECK_WATCH: i32 = 17;
const OP_REMOVE_WATCH: i32 = 18;
const OP_CREATE_CONTAINER: i32 = 19;
const OP_MULTI_READ: i32 = 22;
const OP_AUTH: i32 = 100;
const OP_SET_WATCH: i32 = 101;
const OP_SET_WATCH2: i32 = 105;
const OP_ADD_WATCH: i32 = 106;

// ZooKeeper Error codes (matching ClickHouse Coordination::Error)
const ZOK: i32 = 0;
const ZSYSTEMERROR: i32 = -1;
const ZRUNTIMEINCONSISTENCY: i32 = -2;
const ZCONNECTIONLOSS: i32 = -4;
const ZMARSHALLINGERROR: i32 = -5;
const ZUNIMPLEMENTED: i32 = -6;
const ZBADARGUMENTS: i32 = -8;
const ZNONODE: i32 = -101;
const ZBADVERSION: i32 = -103;
const ZNOCHILDRENFOREPHEMERALS: i32 = -108;
const ZNODEEXISTS: i32 = -110;
const ZNOTEMPTY: i32 = -111;
const ZSESSIONEXPIRED: i32 = -112;
const ZNOWATCHER: i32 = -121;

// ZooKeeper Watch Event / State constants (matching ClickHouse Coordination::Event / State)
const EVENT_CREATED: i32 = 1;
const EVENT_DELETED: i32 = 2;
const EVENT_CHANGED: i32 = 3;
const EVENT_CHILD: i32 = 4;
const STATE_CONNECTED: i32 = 3;

// ZooKeeper ACL permission mask
const ACL_ALL: i32 = 0x1F;

fn keeper_err_to_zk(err: &KeeperError) -> i32 {
    match err {
        KeeperError::NoNode(_) => ZNONODE,
        KeeperError::NodeExists(_) => ZNODEEXISTS,
        KeeperError::NotEmpty(_) => ZNOTEMPTY,
        KeeperError::BadVersion { .. } => ZBADVERSION,
        KeeperError::NoChildrenForEphemerals(_) => ZNOCHILDRENFOREPHEMERALS,
        KeeperError::SessionExpired(_) => ZSESSIONEXPIRED,
        KeeperError::BadArguments(_) => ZBADARGUMENTS,
        KeeperError::Backend(BackendError::NoLeader) => ZCONNECTIONLOSS,
        KeeperError::Backend(_) => ZSYSTEMERROR,
    }
}

fn watch_event_to_zk_type(ev: WatchEventType) -> i32 {
    match ev {
        WatchEventType::NodeCreated => EVENT_CREATED,
        WatchEventType::NodeDeleted => EVENT_DELETED,
        WatchEventType::NodeDataChanged => EVENT_CHANGED,
        WatchEventType::NodeChildrenChanged => EVENT_CHILD,
    }
}

// ── Big-Endian Wire Codec Helpers ────────────────────────────────────────────

struct WireReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> WireReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn read_u8(&mut self) -> Result<u8, i32> {
        if self.pos + 1 > self.buf.len() {
            return Err(ZMARSHALLINGERROR);
        }
        let v = self.buf[self.pos];
        self.pos += 1;
        Ok(v)
    }

    fn read_bool(&mut self) -> Result<bool, i32> {
        Ok(self.read_u8()? != 0)
    }

    fn read_i32(&mut self) -> Result<i32, i32> {
        if self.pos + 4 > self.buf.len() {
            return Err(ZMARSHALLINGERROR);
        }
        let arr: [u8; 4] = self.buf[self.pos..self.pos + 4]
            .try_into()
            .map_err(|_| ZMARSHALLINGERROR)?;
        self.pos += 4;
        Ok(i32::from_be_bytes(arr))
    }

    fn read_i64(&mut self) -> Result<i64, i32> {
        if self.pos + 8 > self.buf.len() {
            return Err(ZMARSHALLINGERROR);
        }
        let arr: [u8; 8] = self.buf[self.pos..self.pos + 8]
            .try_into()
            .map_err(|_| ZMARSHALLINGERROR)?;
        self.pos += 8;
        Ok(i64::from_be_bytes(arr))
    }

    fn read_bytes(&mut self) -> Result<Vec<u8>, i32> {
        let len = self.read_i32()?;
        if len == -1 {
            return Ok(Vec::new());
        }
        if len < 0 || (len as usize) > MAX_FRAME_BYTES {
            return Err(ZMARSHALLINGERROR);
        }
        let len = len as usize;
        if self.pos + len > self.buf.len() {
            return Err(ZMARSHALLINGERROR);
        }
        let out = self.buf[self.pos..self.pos + len].to_vec();
        self.pos += len;
        Ok(out)
    }

    fn read_string(&mut self) -> Result<String, i32> {
        let bytes = self.read_bytes()?;
        String::from_utf8(bytes).map_err(|_| ZMARSHALLINGERROR)
    }

    fn read_string_vec(&mut self) -> Result<Vec<String>, i32> {
        let count = self.read_i32()?;
        if count < 0 || count > 1_000_000 {
            return Err(ZMARSHALLINGERROR);
        }
        let mut out = Vec::with_capacity(count as usize);
        for _ in 0..count {
            out.push(self.read_string()?);
        }
        Ok(out)
    }

    fn skip_acls(&mut self) -> Result<(), i32> {
        let count = self.read_i32()?;
        if count < 0 || count > 10_000 {
            return Err(ZMARSHALLINGERROR);
        }
        for _ in 0..count {
            let _perms = self.read_i32()?;
            let _scheme = self.read_bytes()?;
            let _id = self.read_bytes()?;
        }
        Ok(())
    }
}

struct WireWriter {
    buf: Vec<u8>,
}

impl WireWriter {
    fn with_capacity(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap),
        }
    }

    fn write_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    fn write_bool(&mut self, v: bool) {
        self.buf.push(if v { 1 } else { 0 });
    }

    fn write_i32(&mut self, v: i32) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    fn write_i64(&mut self, v: i64) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    fn write_bytes(&mut self, data: &[u8]) {
        self.write_i32(data.len() as i32);
        self.buf.extend_from_slice(data);
    }

    fn write_string(&mut self, s: &str) {
        self.write_bytes(s.as_bytes());
    }

    fn write_string_vec(&mut self, items: &[String]) {
        self.write_i32(items.len() as i32);
        for item in items {
            self.write_string(item);
        }
    }

    fn write_stat(&mut self, stat: &ZNodeStat) {
        self.write_i64(stat.czxid);
        self.write_i64(stat.mzxid);
        self.write_i64(stat.ctime);
        self.write_i64(stat.mtime);
        self.write_i32(stat.version);
        self.write_i32(stat.cversion);
        self.write_i32(stat.aversion);
        self.write_i64(stat.ephemeral_owner);
        self.write_i32(stat.data_length);
        self.write_i32(stat.num_children);
        self.write_i64(stat.pzxid);
    }

    fn write_default_acl(&mut self) {
        self.write_i32(1); // 1 ACL entry
        self.write_i32(ACL_ALL);
        self.write_string("world");
        self.write_string("anyone");
    }

    fn into_framed(self) -> Vec<u8> {
        let len = self.buf.len() as i32;
        let mut out = Vec::with_capacity(4 + self.buf.len());
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&self.buf);
        out
    }
}

fn encode_response(xid: i64, use_xid_64: bool, zxid: i64, err: i32, payload: &[u8]) -> Vec<u8> {
    let mut w = WireWriter::with_capacity(24 + payload.len());
    if use_xid_64 {
        w.write_i64(xid);
    } else {
        w.write_i32(xid as i32);
    }
    w.write_i64(zxid);
    w.write_i32(err);
    if err == ZOK {
        w.buf.extend_from_slice(payload);
    }
    w.into_framed()
}

fn encode_watch_event(ev: &KeeperWatchEvent, use_xid_64: bool) -> Vec<u8> {
    let mut payload = WireWriter::with_capacity(16 + ev.path.len());
    payload.write_i32(watch_event_to_zk_type(ev.event_type));
    payload.write_i32(STATE_CONNECTED);
    payload.write_string(&ev.path);
    // ZooKeeper watch notifications always carry xid = -1 and zxid = -1.
    encode_response(WATCH_XID, use_xid_64, -1, ZOK, &payload.buf)
}

fn parse_create_flags(flags: i32) -> Result<CreateMode, i32> {
    match flags {
        0 => Ok(CreateMode::Persistent),
        1 => Ok(CreateMode::Ephemeral),
        2 => Ok(CreateMode::PersistentSequential),
        3 => Ok(CreateMode::EphemeralSequential),
        // Container znodes behave as persistent znodes in LP-0400.
        4 => Ok(CreateMode::Persistent),
        _ => Err(ZBADARGUMENTS),
    }
}

// ── Server Metrics & Handle ──────────────────────────────────────────────────

pub struct KeeperServerMetrics {
    pub active_connections: AtomicUsize,
    pub total_requests: AtomicU64,
    pub total_watches_sent: AtomicU64,
    pub expired_sessions_reaped: AtomicU64,
}

impl KeeperServerMetrics {
    fn new() -> Self {
        Self {
            active_connections: AtomicUsize::new(0),
            total_requests: AtomicU64::new(0),
            total_watches_sent: AtomicU64::new(0),
            expired_sessions_reaped: AtomicU64::new(0),
        }
    }
}

pub struct KeeperServerHandle {
    pub listen_addr: SocketAddr,
    adapter: Arc<KeeperAdapter>,
    metrics: Arc<KeeperServerMetrics>,
    shutting_down: Arc<AtomicBool>,
    shutdown_notify: Arc<Notify>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    accept_task: JoinHandle<()>,
    reaper_task: JoinHandle<()>,
}

impl KeeperServerHandle {
    pub fn adapter(&self) -> &Arc<KeeperAdapter> {
        &self.adapter
    }

    pub fn status(&self) -> Value {
        let bstat = self.adapter.backend_status();
        json!({
            "running": !self.shutting_down.load(Ordering::Acquire),
            "listen": self.listen_addr.to_string(),
            "protocol": "lp0400-zookeeper-tcp",
            "consensus": "quasar",
            "has_quorum": bstat.has_quorum,
            "last_zxid": self.adapter.last_committed_index(),
            "active_connections": self.metrics.active_connections.load(Ordering::Relaxed),
            "active_watches": self.adapter.watch_count(),
            "total_requests": self.metrics.total_requests.load(Ordering::Relaxed),
            "total_watches_sent": self.metrics.total_watches_sent.load(Ordering::Relaxed),
            "expired_sessions_reaped": self.metrics.expired_sessions_reaped.load(Ordering::Relaxed),
        })
    }

    pub async fn stop(mut self) {
        self.shutting_down.store(true, Ordering::SeqCst);
        self.shutdown_notify.notify_waiters();
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let _ = tokio::time::timeout(Duration::from_secs(2), &mut self.accept_task).await;
        self.accept_task.abort();
        self.reaper_task.abort();
        self.adapter.stop();
    }
}

// ── KeeperServer ─────────────────────────────────────────────────────────────

pub struct KeeperServer;

async fn bind_reuseaddr(listen_addr: &str) -> Result<TcpListener, String> {
    let mut addrs = tokio::net::lookup_host(listen_addr)
        .await
        .map_err(|e| format!("resolve {listen_addr}: {e}"))?;
    let addr = addrs
        .next()
        .ok_or_else(|| format!("unresolvable bind address {listen_addr:?}"))?;
    let sock = if addr.is_ipv6() {
        TcpSocket::new_v6()
    } else {
        TcpSocket::new_v4()
    }
    .map_err(|e| format!("socket {listen_addr}: {e}"))?;
    sock.set_reuseaddr(true)
        .map_err(|e| format!("reuseaddr {listen_addr}: {e}"))?;
    sock.bind(addr)
        .map_err(|e| format!("bind {listen_addr}: {e}"))?;
    sock.listen(1024)
        .map_err(|e| format!("listen {listen_addr}: {e}"))
}

impl KeeperServer {
    /// Starts the LP-0400 ZooKeeper/ClickHouse Keeper TCP server on `listen_addr`,
    /// backed by the shared Quasar [`KeeperAdapter`].
    pub async fn serve(
        adapter: Arc<KeeperAdapter>,
        listen_addr: &str,
    ) -> Result<KeeperServerHandle, String> {
        Self::serve_with_reap_interval(adapter, listen_addr, Duration::from_secs(1)).await
    }

    pub async fn serve_with_reap_interval(
        adapter: Arc<KeeperAdapter>,
        listen_addr: &str,
        reap_interval: Duration,
    ) -> Result<KeeperServerHandle, String> {
        let ln = bind_reuseaddr(listen_addr)
            .await
            .map_err(|e| format!("keeper tcp {e}"))?;
        let bound_addr = ln
            .local_addr()
            .map_err(|e| format!("keeper tcp local_addr: {e}"))?;

        let metrics = Arc::new(KeeperServerMetrics::new());
        let shutting_down = Arc::new(AtomicBool::new(false));
        let shutdown_notify = Arc::new(Notify::new());
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

        // Background expired-session reaper (runs against the shared Quasar finalized log).
        let reaper_adapter = Arc::clone(&adapter);
        let reaper_metrics = Arc::clone(&metrics);
        let reaper_stop = Arc::clone(&shutting_down);
        let reaper_notify = Arc::clone(&shutdown_notify);
        let reaper_task = tokio::spawn(async move {
            loop {
                if reaper_stop.load(Ordering::Acquire) {
                    break;
                }
                if reaper_adapter.backend_status().has_quorum {
                    if let Ok(reaped) = reaper_adapter.reap_expired_sessions().await {
                        if !reaped.is_empty() {
                            reaper_metrics
                                .expired_sessions_reaped
                                .fetch_add(reaped.len() as u64, Ordering::Relaxed);
                        }
                    }
                }
                let notified = reaper_notify.notified();
                tokio::pin!(notified);
                tokio::select! {
                    _ = notified => break,
                    _ = tokio::time::sleep(reap_interval) => {}
                }
            }
        });

        let accept_adapter = Arc::clone(&adapter);
        let accept_metrics = Arc::clone(&metrics);
        let accept_stop = Arc::clone(&shutting_down);
        let accept_notify = Arc::clone(&shutdown_notify);
        let accept_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    res = ln.accept() => {
                        match res {
                            Ok((stream, _peer)) => {
                                let _ = stream.set_nodelay(true);
                                let a = Arc::clone(&accept_adapter);
                                let m = Arc::clone(&accept_metrics);
                                let s = Arc::clone(&accept_stop);
                                let n = Arc::clone(&accept_notify);
                                tokio::spawn(async move {
                                    handle_connection(stream, a, m, s, n).await;
                                });
                            }
                            Err(_) => {
                                if accept_stop.load(Ordering::Acquire) {
                                    break;
                                }
                                tokio::time::sleep(Duration::from_millis(25)).await;
                            }
                        }
                    }
                }
            }
        });

        Ok(KeeperServerHandle {
            listen_addr: bound_addr,
            adapter,
            metrics,
            shutting_down,
            shutdown_notify,
            shutdown_tx: Some(shutdown_tx),
            accept_task,
            reaper_task,
        })
    }
}

// ── Per-Connection Protocol Handler ──────────────────────────────────────────

async fn read_i32_be(stream: &mut TcpStream) -> io::Result<i32> {
    let mut b = [0u8; 4];
    stream.read_exact(&mut b).await?;
    Ok(i32::from_be_bytes(b))
}

async fn read_i64_be(stream: &mut TcpStream) -> io::Result<i64> {
    let mut b = [0u8; 8];
    stream.read_exact(&mut b).await?;
    Ok(i64::from_be_bytes(b))
}

async fn read_u8(stream: &mut TcpStream) -> io::Result<u8> {
    let mut b = [0u8; 1];
    stream.read_exact(&mut b).await?;
    Ok(b[0])
}

async fn handle_four_letter_word(
    stream: &mut TcpStream,
    cmd_bytes: [u8; 4],
    adapter: &Arc<KeeperAdapter>,
    metrics: &Arc<KeeperServerMetrics>,
) {
    let bstat = adapter.backend_status();
    let reply = match &cmd_bytes {
        b"ruok" => "imok".to_string(),
        b"isro" => {
            if bstat.has_quorum {
                "rw".to_string()
            } else {
                "ro".to_string()
            }
        }
        b"mntr" => {
            let (znodes, ephemerals) = adapter.znode_stats_summary().await.unwrap_or((0, 0));
            let state = if !bstat.has_quorum {
                "standalone"
            } else if bstat.writer_id == bstat.node_id && !bstat.node_id.is_empty() {
                "leader"
            } else {
                "follower"
            };
            format!(
                "zk_version\t3.9.0-hanzo-lp0400-quasar\n\
                 zk_avg_latency\t0\n\
                 zk_max_latency\t0\n\
                 zk_min_latency\t0\n\
                 zk_packets_received\t{}\n\
                 zk_packets_sent\t{}\n\
                 zk_num_alive_connections\t{}\n\
                 zk_outstanding_requests\t0\n\
                 zk_server_state\t{}\n\
                 zk_znode_count\t{}\n\
                 zk_watch_count\t{}\n\
                 zk_ephemerals_count\t{}\n\
                 zk_approximate_data_size\t{}\n\
                 zk_quasar_zxid\t{}\n\
                 zk_quasar_quorum\t{}\n",
                metrics.total_requests.load(Ordering::Relaxed),
                metrics.total_requests.load(Ordering::Relaxed),
                metrics.active_connections.load(Ordering::Relaxed),
                state,
                znodes,
                adapter.watch_count(),
                ephemerals,
                bstat.db_size,
                adapter.last_committed_index(),
                if bstat.has_quorum { 1 } else { 0 },
            )
        }
        b"stat" | b"srvr" => {
            let (znodes, _) = adapter.znode_stats_summary().await.unwrap_or((0, 0));
            let state = if !bstat.has_quorum {
                "standalone"
            } else if bstat.writer_id == bstat.node_id && !bstat.node_id.is_empty() {
                "leader"
            } else {
                "follower"
            };
            format!(
                "Hanzo LP-0400 Keeper over Quasar (zero NuRaft)\n\
                 Latency min/avg/max: 0/0/0\n\
                 Received: {}\n\
                 Sent: {}\n\
                 Connections: {}\n\
                 Outstanding: 0\n\
                 Zxid: {:#x}\n\
                 Mode: {}\n\
                 Node count: {}\n",
                metrics.total_requests.load(Ordering::Relaxed),
                metrics.total_requests.load(Ordering::Relaxed),
                metrics.active_connections.load(Ordering::Relaxed),
                adapter.last_committed_index(),
                state,
                znodes,
            )
        }
        b"conf" => format!(
            "backend=quasar\nnode_id={}\nwriter_id={}\nhas_quorum={}\n",
            bstat.node_id, bstat.writer_id, bstat.has_quorum
        ),
        b"wchs" => format!(
            "{} connections watching paths\nTotal watches:{}\n",
            metrics.active_connections.load(Ordering::Relaxed),
            adapter.watch_count()
        ),
        b"cons" => format!(
            "active_connections={}\n",
            metrics.active_connections.load(Ordering::Relaxed)
        ),
        _ => return,
    };
    let _ = stream.write_all(reply.as_bytes()).await;
    let _ = stream.flush().await;
}

async fn send_handshake_reply(
    stream: &mut TcpStream,
    protocol_version: i32,
    timeout_ms: i32,
    session_id: i64,
) -> io::Result<()> {
    let mut w = WireWriter::with_capacity(4 + SERVER_HANDSHAKE_LENGTH as usize);
    w.write_i32(SERVER_HANDSHAKE_LENGTH);
    w.write_i32(protocol_version);
    w.write_i32(timeout_ms);
    w.write_i64(session_id);
    w.write_bytes(&[0u8; PASSWORD_LENGTH]);
    stream.write_all(&w.buf).await?;
    stream.flush().await
}

struct ActiveConnGuard {
    metrics: Arc<KeeperServerMetrics>,
}

impl ActiveConnGuard {
    fn new(metrics: Arc<KeeperServerMetrics>) -> Self {
        metrics.active_connections.fetch_add(1, Ordering::Relaxed);
        Self { metrics }
    }
}

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.metrics
            .active_connections
            .fetch_sub(1, Ordering::Relaxed);
    }
}

async fn handle_connection(
    mut stream: TcpStream,
    adapter: Arc<KeeperAdapter>,
    metrics: Arc<KeeperServerMetrics>,
    shutting_down: Arc<AtomicBool>,
    shutdown_notify: Arc<Notify>,
) {
    let mut header_bytes = [0u8; 4];
    if stream.read_exact(&mut header_bytes).await.is_err() {
        return;
    }
    let header = i32::from_be_bytes(header_bytes);

    if header != CLIENT_HANDSHAKE_LENGTH && header != CLIENT_HANDSHAKE_LENGTH_WITH_READONLY {
        handle_four_letter_word(&mut stream, header_bytes, &adapter, &metrics).await;
        return;
    }

    // Parse ZooKeeper / ClickHouse Keeper handshake.
    let Ok(protocol_version) = read_i32_be(&mut stream).await else {
        return;
    };

    let mut use_xid_64 = false;
    let mut use_compression = false;
    let mut expect_tracing = false;

    match protocol_version {
        ZOOKEEPER_PROTOCOL_VERSION => {}
        ZOOKEEPER_PROTOCOL_VERSION_WITH_COMPRESSION => {
            use_compression = true;
        }
        ZOOKEEPER_PROTOCOL_VERSION_WITH_XID_64 => {
            use_xid_64 = true;
            let Ok(comp) = read_u8(&mut stream).await else {
                return;
            };
            use_compression = comp != 0;
        }
        ZOOKEEPER_PROTOCOL_VERSION_WITH_TRACING => {
            expect_tracing = true;
            let Ok(x64) = read_u8(&mut stream).await else {
                return;
            };
            let Ok(comp) = read_u8(&mut stream).await else {
                return;
            };
            use_xid_64 = x64 != 0;
            use_compression = comp != 0;
        }
        _ => return,
    }

    let Ok(last_zxid_seen) = read_i64_be(&mut stream).await else {
        return;
    };
    let Ok(raw_timeout_ms) = read_i32_be(&mut stream).await else {
        return;
    };
    let Ok(previous_session_id) = read_i64_be(&mut stream).await else {
        return;
    };
    let Ok(passwd_len) = read_i32_be(&mut stream).await else {
        return;
    };
    if passwd_len != PASSWORD_LENGTH as i32 {
        return;
    }
    let mut passwd_buf = [0u8; PASSWORD_LENGTH];
    if stream.read_exact(&mut passwd_buf).await.is_err() {
        return;
    }
    if header == CLIENT_HANDSHAKE_LENGTH_WITH_READONLY && read_u8(&mut stream).await.is_err() {
        return;
    }

    // ClickHouse client automatically falls back to uncompressed handshake when a server
    // closes/rejects a compressed handshake (see ZooKeeperImpl.cpp).
    if use_compression {
        return;
    }

    let timeout_ms = if raw_timeout_ms <= 0 {
        DEFAULT_SESSION_TIMEOUT_MS
    } else {
        raw_timeout_ms.clamp(MIN_SESSION_TIMEOUT_MS, MAX_SESSION_TIMEOUT_MS)
    };
    let session_ttl = Duration::from_millis(timeout_ms as u64);

    // Check cluster quorum and read-after-write freshness before accepting the session.
    if !adapter.backend_status().has_quorum {
        let _ = send_handshake_reply(
            &mut stream,
            KEEPER_PROTOCOL_VERSION_CONNECTION_REJECT,
            timeout_ms,
            0,
        )
        .await;
        return;
    }
    if last_zxid_seen > 0 && adapter.read_barrier(Some(last_zxid_seen)).await.is_err() {
        let _ = send_handshake_reply(
            &mut stream,
            KEEPER_PROTOCOL_VERSION_CONNECTION_REJECT,
            timeout_ms,
            0,
        )
        .await;
        return;
    }

    // Reuse valid session on reconnect, or allocate a new Quasar-backed session.
    let session_id = if previous_session_id > 0
        && adapter
            .is_session_alive(previous_session_id)
            .await
            .unwrap_or(false)
    {
        if adapter
            .heartbeat_session(previous_session_id, session_ttl)
            .await
            .is_ok()
        {
            previous_session_id
        } else {
            let _ = send_handshake_reply(
                &mut stream,
                KEEPER_PROTOCOL_VERSION_CONNECTION_REJECT,
                timeout_ms,
                0,
            )
            .await;
            return;
        }
    } else {
        match adapter.create_session(session_ttl).await {
            Ok(handle) => handle.session_id,
            Err(_) => {
                let _ = send_handshake_reply(
                    &mut stream,
                    KEEPER_PROTOCOL_VERSION_CONNECTION_REJECT,
                    timeout_ms,
                    0,
                )
                .await;
                return;
            }
        }
    };

    if send_handshake_reply(&mut stream, protocol_version, timeout_ms, session_id)
        .await
        .is_err()
    {
        let _ = adapter.close_session(session_id).await;
        return;
    }

    let _conn_guard = ActiveConnGuard::new(Arc::clone(&metrics));
    let (watch_tx, mut watch_rx) = mpsc::unbounded_channel::<KeeperWatchEvent>();
    let mut last_activity = Instant::now();
    let mut last_heartbeat_persist = Instant::now();
    let heartbeat_persist_interval = (session_ttl / 4).max(Duration::from_millis(250));

    let mut len_buf = [0u8; 4];

    loop {
        if shutting_down.load(Ordering::Acquire) {
            break;
        }
        let elapsed = last_activity.elapsed();
        if elapsed >= session_ttl {
            break;
        }
        let remaining = session_ttl - elapsed;

        let notified = shutdown_notify.notified();
        tokio::pin!(notified);

        tokio::select! {
            biased;
            _ = notified => break,
            Some(ev) = watch_rx.recv() => {
                let frame = encode_watch_event(&ev, use_xid_64);
                if stream.write_all(&frame).await.is_err() {
                    break;
                }
                metrics.total_watches_sent.fetch_add(1, Ordering::Relaxed);
                while let Ok(more) = watch_rx.try_recv() {
                    let f = encode_watch_event(&more, use_xid_64);
                    if stream.write_all(&f).await.is_err() {
                        adapter.unregister_session_watches(session_id);
                        return;
                    }
                    metrics.total_watches_sent.fetch_add(1, Ordering::Relaxed);
                }
                if stream.flush().await.is_err() {
                    break;
                }
            }
            read_res = tokio::time::timeout(remaining, stream.read_exact(&mut len_buf)) => {
                let Ok(Ok(_)) = read_res else {
                    break;
                };
                let frame_len = i32::from_be_bytes(len_buf);
                if frame_len <= 0 || (frame_len as usize) > MAX_FRAME_BYTES {
                    break;
                }
                let mut payload = vec![0u8; frame_len as usize];
                if stream.read_exact(&mut payload).await.is_err() {
                    break;
                }
                if expect_tracing && skip_tracing_context(&mut stream).await.is_err() {
                    break;
                }

                last_activity = Instant::now();
                metrics.total_requests.fetch_add(1, Ordering::Relaxed);

                // Refresh Quasar session lease periodically so active sessions never expire.
                if last_heartbeat_persist.elapsed() >= heartbeat_persist_interval {
                    if adapter.heartbeat_session(session_id, session_ttl).await.is_err() {
                        // Session already expired on cluster; terminate connection so client reconnects.
                        break;
                    }
                    last_heartbeat_persist = Instant::now();
                }

                let mut reader = WireReader::new(&payload);
                let xid = if use_xid_64 {
                    match reader.read_i64() {
                        Ok(v) => v,
                        Err(_) => break,
                    }
                } else {
                    match reader.read_i32() {
                        Ok(v) => v as i64,
                        Err(_) => break,
                    }
                };
                let Ok(op_num) = reader.read_i32() else {
                    break;
                };

                if op_num == OP_CLOSE {
                    adapter.unregister_session_watches(session_id);
                    let _ = adapter.close_session(session_id).await;
                    return;
                }

                let reply_frame = dispatch_request(
                    &adapter,
                    session_id,
                    session_ttl,
                    xid,
                    use_xid_64,
                    op_num,
                    &mut reader,
                    &watch_tx,
                    &mut last_heartbeat_persist,
                )
                .await;

                if stream.write_all(&reply_frame).await.is_err()
                    || stream.flush().await.is_err()
                {
                    break;
                }
            }
        }
    }

    // Unregister local watches on disconnect; leave Quasar session to expire after TTL
    // (or be reaped by background reaper) unless the client explicitly sent OP_CLOSE.
    adapter.unregister_session_watches(session_id);
}

async fn skip_tracing_context(stream: &mut TcpStream) -> io::Result<()> {
    let has_ctx = read_u8(stream).await?;
    if has_ctx == 0 {
        return Ok(());
    }
    // ClickHouse OpenTelemetry::TracingContext: trace_id(16) + span_id(8) + tracestate(len+bytes) + flags(1)
    let mut fixed = [0u8; 24];
    stream.read_exact(&mut fixed).await?;
    let state_len = read_i32_be(stream).await?;
    if state_len > 0 && (state_len as usize) <= 65536 {
        let mut s = vec![0u8; state_len as usize];
        stream.read_exact(&mut s).await?;
    }
    let _flags = read_u8(stream).await?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_request(
    adapter: &Arc<KeeperAdapter>,
    session_id: i64,
    session_ttl: Duration,
    xid: i64,
    use_xid_64: bool,
    op_num: i32,
    reader: &mut WireReader<'_>,
    watch_tx: &mpsc::UnboundedSender<KeeperWatchEvent>,
    last_heartbeat_persist: &mut Instant,
) -> Vec<u8> {
    let cur_zxid = adapter.last_committed_index();
    match op_num {
        OP_HEARTBEAT => {
            if last_heartbeat_persist.elapsed() >= Duration::from_millis(250) {
                if let Err(e) = adapter.heartbeat_session(session_id, session_ttl).await {
                    return encode_response(
                        PING_XID,
                        use_xid_64,
                        cur_zxid,
                        keeper_err_to_zk(&e),
                        &[],
                    );
                }
                *last_heartbeat_persist = Instant::now();
            }
            encode_response(PING_XID, use_xid_64, adapter.last_committed_index(), ZOK, &[])
        }
        OP_AUTH => {
            let _ = reader.read_i32(); // type
            let _ = reader.read_bytes(); // scheme
            let _ = reader.read_bytes(); // data
            encode_response(AUTH_XID, use_xid_64, cur_zxid, ZOK, &[])
        }
        OP_SYNC => {
            let path = match reader.read_string() {
                Ok(p) => p,
                Err(code) => return encode_response(xid, use_xid_64, cur_zxid, code, &[]),
            };
            match adapter.read_barrier(None).await {
                Ok(zxid) => {
                    let mut w = WireWriter::with_capacity(4 + path.len());
                    w.write_string(&path);
                    encode_response(xid, use_xid_64, zxid, ZOK, &w.buf)
                }
                Err(e) => encode_response(xid, use_xid_64, cur_zxid, keeper_err_to_zk(&e), &[]),
            }
        }
        OP_CREATE | OP_CREATE2 | OP_CREATE_CONTAINER => {
            let (path, data, mode) = match parse_create_body(reader) {
                Ok(v) => v,
                Err(code) => return encode_response(xid, use_xid_64, cur_zxid, code, &[]),
            };
            match adapter.create(&path, data, mode, Some(session_id)).await {
                Ok((created_path, stat, zxid)) => {
                    let mut w = WireWriter::with_capacity(80 + created_path.len());
                    w.write_string(&created_path);
                    if op_num == OP_CREATE2 {
                        w.write_stat(&stat);
                    }
                    encode_response(xid, use_xid_64, zxid, ZOK, &w.buf)
                }
                Err(e) => encode_response(xid, use_xid_64, cur_zxid, keeper_err_to_zk(&e), &[]),
            }
        }
        OP_REMOVE => {
            let path = match reader.read_string() {
                Ok(p) => p,
                Err(code) => return encode_response(xid, use_xid_64, cur_zxid, code, &[]),
            };
            let version = match reader.read_i32() {
                Ok(v) => v,
                Err(code) => return encode_response(xid, use_xid_64, cur_zxid, code, &[]),
            };
            match adapter.delete(&path, version).await {
                Ok(zxid) => encode_response(xid, use_xid_64, zxid, ZOK, &[]),
                Err(e) => encode_response(xid, use_xid_64, cur_zxid, keeper_err_to_zk(&e), &[]),
            }
        }
        OP_EXISTS => {
            let path = match reader.read_string() {
                Ok(p) => p,
                Err(code) => return encode_response(xid, use_xid_64, cur_zxid, code, &[]),
            };
            let watch = match reader.read_bool() {
                Ok(w) => w,
                Err(code) => return encode_response(xid, use_xid_64, cur_zxid, code, &[]),
            };
            let watch_arg = watch.then(|| (session_id, watch_tx.clone()));
            match adapter.exists_with_watch_tx(&path, watch_arg).await {
                Ok((Some(stat), zxid)) => {
                    let mut w = WireWriter::with_capacity(68);
                    w.write_stat(&stat);
                    encode_response(xid, use_xid_64, zxid, ZOK, &w.buf)
                }
                Ok((None, zxid)) => encode_response(xid, use_xid_64, zxid, ZNONODE, &[]),
                Err(e) => encode_response(xid, use_xid_64, cur_zxid, keeper_err_to_zk(&e), &[]),
            }
        }
        OP_GET => {
            let path = match reader.read_string() {
                Ok(p) => p,
                Err(code) => return encode_response(xid, use_xid_64, cur_zxid, code, &[]),
            };
            let watch = match reader.read_bool() {
                Ok(w) => w,
                Err(code) => return encode_response(xid, use_xid_64, cur_zxid, code, &[]),
            };
            let watch_arg = watch.then(|| (session_id, watch_tx.clone()));
            match adapter.get_with_watch_tx(&path, watch_arg).await {
                Ok((data, stat, zxid)) => {
                    let mut w = WireWriter::with_capacity(72 + data.len());
                    w.write_bytes(&data);
                    w.write_stat(&stat);
                    encode_response(xid, use_xid_64, zxid, ZOK, &w.buf)
                }
                Err(e) => encode_response(xid, use_xid_64, cur_zxid, keeper_err_to_zk(&e), &[]),
            }
        }
        OP_SET => {
            let path = match reader.read_string() {
                Ok(p) => p,
                Err(code) => return encode_response(xid, use_xid_64, cur_zxid, code, &[]),
            };
            let data = match reader.read_bytes() {
                Ok(d) => d,
                Err(code) => return encode_response(xid, use_xid_64, cur_zxid, code, &[]),
            };
            let version = match reader.read_i32() {
                Ok(v) => v,
                Err(code) => return encode_response(xid, use_xid_64, cur_zxid, code, &[]),
            };
            match adapter.set(&path, data, version).await {
                Ok((stat, zxid)) => {
                    let mut w = WireWriter::with_capacity(68);
                    w.write_stat(&stat);
                    encode_response(xid, use_xid_64, zxid, ZOK, &w.buf)
                }
                Err(e) => encode_response(xid, use_xid_64, cur_zxid, keeper_err_to_zk(&e), &[]),
            }
        }
        OP_SIMPLE_LIST | OP_LIST => {
            let path = match reader.read_string() {
                Ok(p) => p,
                Err(code) => return encode_response(xid, use_xid_64, cur_zxid, code, &[]),
            };
            let watch = match reader.read_bool() {
                Ok(w) => w,
                Err(code) => return encode_response(xid, use_xid_64, cur_zxid, code, &[]),
            };
            let watch_arg = watch.then(|| (session_id, watch_tx.clone()));
            match adapter.get_children_with_watch_tx(&path, watch_arg).await {
                Ok((children, stat, zxid)) => {
                    let mut w = WireWriter::with_capacity(80 + children.len() * 16);
                    w.write_string_vec(&children);
                    if op_num == OP_LIST {
                        w.write_stat(&stat);
                    }
                    encode_response(xid, use_xid_64, zxid, ZOK, &w.buf)
                }
                Err(e) => encode_response(xid, use_xid_64, cur_zxid, keeper_err_to_zk(&e), &[]),
            }
        }
        OP_CHECK => {
            let path = match reader.read_string() {
                Ok(p) => p,
                Err(code) => return encode_response(xid, use_xid_64, cur_zxid, code, &[]),
            };
            let version = match reader.read_i32() {
                Ok(v) => v,
                Err(code) => return encode_response(xid, use_xid_64, cur_zxid, code, &[]),
            };
            match adapter
                .multi_indexed(vec![KeeperOp::CheckVersion { path, version }], Some(session_id))
                .await
            {
                Ok((_, zxid)) => encode_response(xid, use_xid_64, zxid, ZOK, &[]),
                Err((_, e)) => encode_response(xid, use_xid_64, cur_zxid, keeper_err_to_zk(&e), &[]),
            }
        }
        OP_GET_ACL => {
            let path = match reader.read_string() {
                Ok(p) => p,
                Err(code) => return encode_response(xid, use_xid_64, cur_zxid, code, &[]),
            };
            match adapter.exists_with_watch_tx(&path, None).await {
                Ok((Some(stat), zxid)) => {
                    let mut w = WireWriter::with_capacity(100);
                    w.write_default_acl();
                    w.write_stat(&stat);
                    encode_response(xid, use_xid_64, zxid, ZOK, &w.buf)
                }
                Ok((None, zxid)) => encode_response(xid, use_xid_64, zxid, ZNONODE, &[]),
                Err(e) => encode_response(xid, use_xid_64, cur_zxid, keeper_err_to_zk(&e), &[]),
            }
        }
        OP_SET_ACL => {
            let path = match reader.read_string() {
                Ok(p) => p,
                Err(code) => return encode_response(xid, use_xid_64, cur_zxid, code, &[]),
            };
            if let Err(code) = reader.skip_acls() {
                return encode_response(xid, use_xid_64, cur_zxid, code, &[]);
            }
            let version = match reader.read_i32() {
                Ok(v) => v,
                Err(code) => return encode_response(xid, use_xid_64, cur_zxid, code, &[]),
            };
            match adapter.exists_with_watch_tx(&path, None).await {
                Ok((Some(stat), zxid)) => {
                    if version != -1 && stat.aversion != version {
                        return encode_response(xid, use_xid_64, zxid, ZBADVERSION, &[]);
                    }
                    let mut w = WireWriter::with_capacity(68);
                    w.write_stat(&stat);
                    encode_response(xid, use_xid_64, zxid, ZOK, &w.buf)
                }
                Ok((None, zxid)) => encode_response(xid, use_xid_64, zxid, ZNONODE, &[]),
                Err(e) => encode_response(xid, use_xid_64, cur_zxid, keeper_err_to_zk(&e), &[]),
            }
        }
        OP_MULTI => {
            dispatch_multi_write(adapter, session_id, xid, use_xid_64, reader).await
        }
        OP_MULTI_READ => {
            dispatch_multi_read(adapter, session_id, xid, use_xid_64, reader, watch_tx).await
        }
        OP_SET_WATCH | OP_SET_WATCH2 => {
            let _rel_zxid = match reader.read_i64() {
                Ok(v) => v,
                Err(code) => return encode_response(xid, use_xid_64, cur_zxid, code, &[]),
            };
            let data_w = reader.read_string_vec().unwrap_or_default();
            let exist_w = reader.read_string_vec().unwrap_or_default();
            let child_w = reader.read_string_vec().unwrap_or_default();
            if op_num == OP_SET_WATCH2 {
                let _ = reader.read_string_vec();
                let _ = reader.read_string_vec();
            }
            for p in data_w {
                adapter.register_session_watch(session_id, &p, WatchKind::Data, watch_tx.clone());
            }
            for p in exist_w {
                adapter.register_session_watch(session_id, &p, WatchKind::Exists, watch_tx.clone());
            }
            for p in child_w {
                adapter.register_session_watch(
                    session_id,
                    &p,
                    WatchKind::Children,
                    watch_tx.clone(),
                );
            }
            encode_response(xid, use_xid_64, adapter.last_committed_index(), ZOK, &[])
        }
        OP_CHECK_WATCH => {
            let path = match reader.read_string() {
                Ok(p) => p,
                Err(code) => return encode_response(xid, use_xid_64, cur_zxid, code, &[]),
            };
            let wtype = match reader.read_i32() {
                Ok(v) => v,
                Err(code) => return encode_response(xid, use_xid_64, cur_zxid, code, &[]),
            };
            let kind = match wtype {
                1 => Some(WatchKind::Children),
                2 => Some(WatchKind::Data),
                3 => Some(WatchKind::Exists),
                _ => None,
            };
            let err = if adapter.has_session_watch(session_id, &path, kind) {
                ZOK
            } else {
                ZNOWATCHER
            };
            encode_response(xid, use_xid_64, cur_zxid, err, &[])
        }
        OP_REMOVE_WATCH => {
            let path = match reader.read_string() {
                Ok(p) => p,
                Err(code) => return encode_response(xid, use_xid_64, cur_zxid, code, &[]),
            };
            let wtype = match reader.read_i32() {
                Ok(v) => v,
                Err(code) => return encode_response(xid, use_xid_64, cur_zxid, code, &[]),
            };
            let kind = match wtype {
                1 => Some(WatchKind::Children),
                2 => Some(WatchKind::Data),
                _ => None, // 3 = ANY
            };
            let err = if adapter.remove_session_watch(session_id, &path, kind) {
                ZOK
            } else {
                ZNOWATCHER
            };
            encode_response(xid, use_xid_64, cur_zxid, err, &[])
        }
        OP_ADD_WATCH => {
            let path = match reader.read_string() {
                Ok(p) => p,
                Err(code) => return encode_response(xid, use_xid_64, cur_zxid, code, &[]),
            };
            let _mode = reader.read_i32();
            adapter.register_session_watch(session_id, &path, WatchKind::Exists, watch_tx.clone());
            adapter.register_session_watch(
                session_id,
                &path,
                WatchKind::Children,
                watch_tx.clone(),
            );
            let mut w = WireWriter::with_capacity(4);
            w.write_i32(ZOK);
            encode_response(xid, use_xid_64, cur_zxid, ZOK, &w.buf)
        }
        _ => encode_response(xid, use_xid_64, cur_zxid, ZUNIMPLEMENTED, &[]),
    }
}

fn parse_create_body(reader: &mut WireReader<'_>) -> Result<(String, Vec<u8>, CreateMode), i32> {
    let path = reader.read_string()?;
    let data = reader.read_bytes()?;
    reader.skip_acls()?;
    let flags = reader.read_i32()?;
    let mode = parse_create_flags(flags)?;
    Ok((path, data, mode))
}

async fn dispatch_multi_write(
    adapter: &Arc<KeeperAdapter>,
    session_id: i64,
    xid: i64,
    use_xid_64: bool,
    reader: &mut WireReader<'_>,
) -> Vec<u8> {
    let cur_zxid = adapter.last_committed_index();
    let mut sub_ops = Vec::<KeeperOp>::new();
    let mut sub_op_nums = Vec::<i32>::new();

    loop {
        let sub_op = match reader.read_i32() {
            Ok(v) => v,
            Err(code) => return encode_response(xid, use_xid_64, cur_zxid, code, &[]),
        };
        let done = match reader.read_bool() {
            Ok(v) => v,
            Err(code) => return encode_response(xid, use_xid_64, cur_zxid, code, &[]),
        };
        let _err = match reader.read_i32() {
            Ok(v) => v,
            Err(code) => return encode_response(xid, use_xid_64, cur_zxid, code, &[]),
        };
        if done {
            break;
        }
        match sub_op {
            OP_CREATE | OP_CREATE2 | OP_CREATE_CONTAINER => {
                let (path, data, mode) = match parse_create_body(reader) {
                    Ok(v) => v,
                    Err(code) => return encode_response(xid, use_xid_64, cur_zxid, code, &[]),
                };
                sub_ops.push(KeeperOp::Create { path, data, mode });
                sub_op_nums.push(sub_op);
            }
            OP_SET => {
                let path = match reader.read_string() {
                    Ok(p) => p,
                    Err(code) => return encode_response(xid, use_xid_64, cur_zxid, code, &[]),
                };
                let data = match reader.read_bytes() {
                    Ok(d) => d,
                    Err(code) => return encode_response(xid, use_xid_64, cur_zxid, code, &[]),
                };
                let version = match reader.read_i32() {
                    Ok(v) => v,
                    Err(code) => return encode_response(xid, use_xid_64, cur_zxid, code, &[]),
                };
                sub_ops.push(KeeperOp::Set {
                    path,
                    data,
                    version,
                });
                sub_op_nums.push(OP_SET);
            }
            OP_REMOVE => {
                let path = match reader.read_string() {
                    Ok(p) => p,
                    Err(code) => return encode_response(xid, use_xid_64, cur_zxid, code, &[]),
                };
                let version = match reader.read_i32() {
                    Ok(v) => v,
                    Err(code) => return encode_response(xid, use_xid_64, cur_zxid, code, &[]),
                };
                sub_ops.push(KeeperOp::Delete { path, version });
                sub_op_nums.push(OP_REMOVE);
            }
            OP_CHECK => {
                let path = match reader.read_string() {
                    Ok(p) => p,
                    Err(code) => return encode_response(xid, use_xid_64, cur_zxid, code, &[]),
                };
                let version = match reader.read_i32() {
                    Ok(v) => v,
                    Err(code) => return encode_response(xid, use_xid_64, cur_zxid, code, &[]),
                };
                sub_ops.push(KeeperOp::CheckVersion { path, version });
                sub_op_nums.push(OP_CHECK);
            }
            _ => return encode_response(xid, use_xid_64, cur_zxid, ZBADARGUMENTS, &[]),
        }
    }

    let total = sub_ops.len();
    match adapter.multi_indexed(sub_ops, Some(session_id)).await {
        Ok((results, zxid)) => {
            let mut w = WireWriter::with_capacity(64 * (total + 1));
            for (res, orig_op) in results.iter().zip(sub_op_nums.iter()) {
                match res {
                    KeeperOpResult::Create { path, stat } => {
                        w.write_i32(*orig_op);
                        w.write_bool(false);
                        w.write_i32(ZOK);
                        w.write_string(path);
                        if *orig_op == OP_CREATE2 {
                            w.write_stat(stat);
                        }
                    }
                    KeeperOpResult::Set { stat } => {
                        w.write_i32(OP_SET);
                        w.write_bool(false);
                        w.write_i32(ZOK);
                        w.write_stat(stat);
                    }
                    KeeperOpResult::Delete => {
                        w.write_i32(OP_REMOVE);
                        w.write_bool(false);
                        w.write_i32(ZOK);
                    }
                    KeeperOpResult::Check => {
                        w.write_i32(OP_CHECK);
                        w.write_bool(false);
                        w.write_i32(ZOK);
                    }
                }
            }
            // Footer
            w.write_i32(OP_ERROR);
            w.write_bool(true);
            w.write_i32(-1);
            encode_response(xid, use_xid_64, zxid, ZOK, &w.buf)
        }
        Err((failed_idx, err)) => {
            let zk_err = keeper_err_to_zk(&err);
            // Hardware/session errors fail at the outer frame level.
            if matches!(
                err,
                KeeperError::SessionExpired(_) | KeeperError::Backend(_)
            ) {
                return encode_response(xid, use_xid_64, cur_zxid, zk_err, &[]);
            }
            // Standard ZooKeeper / ClickHouse Keeper multi user-error wire format:
            // Outer header err = ZOK; each sub-op is OpNum::Error with duplicated error body:
            //   [0..failed_idx) -> ZOK
            //   [failed_idx]    -> zk_err
            //   (failed_idx..n) -> ZRUNTIMEINCONSISTENCY
            let mut w = WireWriter::with_capacity(16 * (total + 1));
            for i in 0..total {
                let code = if i < failed_idx {
                    ZOK
                } else if i == failed_idx {
                    zk_err
                } else {
                    ZRUNTIMEINCONSISTENCY
                };
                w.write_i32(OP_ERROR);
                w.write_bool(false);
                w.write_i32(code);
                w.write_i32(code); // ZooKeeperErrorResponse::writeImpl duplicates error code
            }
            // Footer
            w.write_i32(OP_ERROR);
            w.write_bool(true);
            w.write_i32(-1);
            encode_response(xid, use_xid_64, cur_zxid, ZOK, &w.buf)
        }
    }
}

async fn dispatch_multi_read(
    adapter: &Arc<KeeperAdapter>,
    session_id: i64,
    xid: i64,
    use_xid_64: bool,
    reader: &mut WireReader<'_>,
    watch_tx: &mpsc::UnboundedSender<KeeperWatchEvent>,
) -> Vec<u8> {
    let cur_zxid = adapter.last_committed_index();
    let zxid = match adapter.read_barrier(None).await {
        Ok(z) => z,
        Err(e) => return encode_response(xid, use_xid_64, cur_zxid, keeper_err_to_zk(&e), &[]),
    };

    let mut w = WireWriter::with_capacity(256);
    loop {
        let sub_op = match reader.read_i32() {
            Ok(v) => v,
            Err(code) => return encode_response(xid, use_xid_64, zxid, code, &[]),
        };
        let done = match reader.read_bool() {
            Ok(v) => v,
            Err(code) => return encode_response(xid, use_xid_64, zxid, code, &[]),
        };
        let _err = match reader.read_i32() {
            Ok(v) => v,
            Err(code) => return encode_response(xid, use_xid_64, zxid, code, &[]),
        };
        if done {
            break;
        }
        let path = match reader.read_string() {
            Ok(p) => p,
            Err(code) => return encode_response(xid, use_xid_64, zxid, code, &[]),
        };
        let watch = match reader.read_bool() {
            Ok(b) => b,
            Err(code) => return encode_response(xid, use_xid_64, zxid, code, &[]),
        };
        let watch_arg = watch.then(|| (session_id, watch_tx.clone()));
        match sub_op {
            OP_GET => match adapter.get_with_watch_tx(&path, watch_arg).await {
                Ok((data, stat, _)) => {
                    w.write_i32(OP_GET);
                    w.write_bool(false);
                    w.write_i32(ZOK);
                    w.write_bytes(&data);
                    w.write_stat(&stat);
                }
                Err(e) => {
                    let code = keeper_err_to_zk(&e);
                    w.write_i32(OP_GET);
                    w.write_bool(false);
                    w.write_i32(code);
                }
            },
            OP_EXISTS => match adapter.exists_with_watch_tx(&path, watch_arg).await {
                Ok((Some(stat), _)) => {
                    w.write_i32(OP_EXISTS);
                    w.write_bool(false);
                    w.write_i32(ZOK);
                    w.write_stat(&stat);
                }
                Ok((None, _)) => {
                    w.write_i32(OP_EXISTS);
                    w.write_bool(false);
                    w.write_i32(ZNONODE);
                }
                Err(e) => {
                    w.write_i32(OP_EXISTS);
                    w.write_bool(false);
                    w.write_i32(keeper_err_to_zk(&e));
                }
            },
            OP_SIMPLE_LIST | OP_LIST => {
                match adapter.get_children_with_watch_tx(&path, watch_arg).await {
                    Ok((children, stat, _)) => {
                        w.write_i32(sub_op);
                        w.write_bool(false);
                        w.write_i32(ZOK);
                        w.write_string_vec(&children);
                        if sub_op == OP_LIST {
                            w.write_stat(&stat);
                        }
                    }
                    Err(e) => {
                        w.write_i32(sub_op);
                        w.write_bool(false);
                        w.write_i32(keeper_err_to_zk(&e));
                    }
                }
            }
            _ => return encode_response(xid, use_xid_64, zxid, ZBADARGUMENTS, &[]),
        }
    }

    w.write_i32(OP_ERROR);
    w.write_bool(true);
    w.write_i32(-1);
    encode_response(xid, use_xid_64, zxid, ZOK, &w.buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ha::backend::StorageBackend;
    use crate::ha::cluster::{parse_quasar_dsn, QuasarBackend};

    /// Minimal ZooKeeper binary TCP test client matching ClickHouse's wire framing.
    struct TestZkClient {
        stream: TcpStream,
        next_xid: i32,
        pub session_id: i64,
        pub timeout_ms: i32,
    }

    impl TestZkClient {
        async fn connect(addr: SocketAddr, timeout_ms: i32) -> io::Result<Self> {
            let mut stream = TcpStream::connect(addr).await?;
            stream.set_nodelay(true)?;
            let mut w = WireWriter::with_capacity(49);
            w.write_i32(CLIENT_HANDSHAKE_LENGTH_WITH_READONLY);
            w.write_i32(ZOOKEEPER_PROTOCOL_VERSION);
            w.write_i64(0); // last_zxid_seen
            w.write_i32(timeout_ms);
            w.write_i64(0); // previous_session_id
            w.write_bytes(&[0u8; PASSWORD_LENGTH]);
            w.write_bool(true); // read_only
            stream.write_all(&w.buf).await?;
            stream.flush().await?;

            let resp_len = read_i32_be(&mut stream).await?;
            assert_eq!(resp_len, SERVER_HANDSHAKE_LENGTH);
            let proto = read_i32_be(&mut stream).await?;
            assert_eq!(proto, ZOOKEEPER_PROTOCOL_VERSION);
            let neg_timeout = read_i32_be(&mut stream).await?;
            let session_id = read_i64_be(&mut stream).await?;
            let pw_len = read_i32_be(&mut stream).await?;
            assert_eq!(pw_len, PASSWORD_LENGTH as i32);
            let mut pw = [0u8; PASSWORD_LENGTH];
            stream.read_exact(&mut pw).await?;

            Ok(Self {
                stream,
                next_xid: 1,
                session_id,
                timeout_ms: neg_timeout,
            })
        }

        async fn send_op(&mut self, op_num: i32, body: &[u8]) -> (i32, i64, i32, Vec<u8>) {
            let xid = if op_num == OP_HEARTBEAT {
                PING_XID as i32
            } else {
                let x = self.next_xid;
                self.next_xid += 1;
                x
            };
            let mut w = WireWriter::with_capacity(8 + body.len());
            w.write_i32(xid);
            w.write_i32(op_num);
            w.buf.extend_from_slice(body);
            let frame = w.into_framed();
            self.stream.write_all(&frame).await.unwrap();
            self.stream.flush().await.unwrap();
            self.read_reply_for(xid).await
        }

        async fn read_frame(&mut self) -> (i32, i64, i32, Vec<u8>) {
            let len = read_i32_be(&mut self.stream).await.unwrap();
            let mut buf = vec![0u8; len as usize];
            self.stream.read_exact(&mut buf).await.unwrap();
            let mut r = WireReader::new(&buf);
            let xid = r.read_i32().unwrap();
            let zxid = r.read_i64().unwrap();
            let err = r.read_i32().unwrap();
            let rest = buf[r.pos..].to_vec();
            (xid, zxid, err, rest)
        }

        async fn read_reply_for(&mut self, expected_xid: i32) -> (i32, i64, i32, Vec<u8>) {
            loop {
                let (xid, zxid, err, rest) = self.read_frame().await;
                if xid == expected_xid {
                    return (xid, zxid, err, rest);
                }
                // Skip interleaved watch notifications if caller didn't expect them here.
                assert_eq!(xid, WATCH_XID as i32);
            }
        }

        async fn create(&mut self, path: &str, data: &[u8], flags: i32) -> (i32, String) {
            let mut b = WireWriter::with_capacity(64 + path.len() + data.len());
            b.write_string(path);
            b.write_bytes(data);
            b.write_default_acl();
            b.write_i32(flags);
            let (_, _, err, rest) = self.send_op(OP_CREATE, &b.buf).await;
            if err != ZOK {
                return (err, String::new());
            }
            let mut r = WireReader::new(&rest);
            (err, r.read_string().unwrap())
        }

        async fn get(&mut self, path: &str, watch: bool) -> (i32, Vec<u8>, i32) {
            let mut b = WireWriter::with_capacity(8 + path.len());
            b.write_string(path);
            b.write_bool(watch);
            let (_, _, err, rest) = self.send_op(OP_GET, &b.buf).await;
            if err != ZOK {
                return (err, Vec::new(), -1);
            }
            let mut r = WireReader::new(&rest);
            let data = r.read_bytes().unwrap();
            let _czxid = r.read_i64().unwrap();
            let _mzxid = r.read_i64().unwrap();
            let _ctime = r.read_i64().unwrap();
            let _mtime = r.read_i64().unwrap();
            let version = r.read_i32().unwrap();
            (err, data, version)
        }

        async fn set(&mut self, path: &str, data: &[u8], version: i32) -> i32 {
            let mut b = WireWriter::with_capacity(16 + path.len() + data.len());
            b.write_string(path);
            b.write_bytes(data);
            b.write_i32(version);
            let (_, _, err, _) = self.send_op(OP_SET, &b.buf).await;
            err
        }

        async fn list(&mut self, path: &str, watch: bool) -> (i32, Vec<String>) {
            let mut b = WireWriter::with_capacity(8 + path.len());
            b.write_string(path);
            b.write_bool(watch);
            let (_, _, err, rest) = self.send_op(OP_LIST, &b.buf).await;
            if err != ZOK {
                return (err, Vec::new());
            }
            let mut r = WireReader::new(&rest);
            (err, r.read_string_vec().unwrap())
        }

        async fn close(mut self) {
            let mut w = WireWriter::with_capacity(8);
            w.write_i32(i32::MAX);
            w.write_i32(OP_CLOSE);
            let _ = self.stream.write_all(&w.into_framed()).await;
            let _ = self.stream.flush().await;
        }
    }

    #[tokio::test]
    async fn wire_server_four_letter_crud_watches_multi_and_session_expiry() {
        let dir = tempfile::tempdir().unwrap();
        let dsn = format!(
            "quasar://{}?node-id=zk-wire&sync=false",
            dir.path().display()
        );
        let backend: Arc<dyn StorageBackend> =
            Arc::new(QuasarBackend::open(parse_quasar_dsn(&dsn).unwrap()).await.unwrap());
        let adapter = KeeperAdapter::start(Arc::clone(&backend)).await.unwrap();
        let server = KeeperServer::serve_with_reap_interval(
            adapter,
            "127.0.0.1:0",
            Duration::from_millis(150),
        )
        .await
        .unwrap();

        // 1. Four-letter commands (ruok, isro, mntr)
        {
            let mut s = TcpStream::connect(server.listen_addr).await.unwrap();
            s.write_all(b"ruok").await.unwrap();
            let mut out = String::new();
            s.read_to_string(&mut out).await.unwrap();
            assert_eq!(out, "imok");
        }
        {
            let mut s = TcpStream::connect(server.listen_addr).await.unwrap();
            s.write_all(b"isro").await.unwrap();
            let mut out = String::new();
            s.read_to_string(&mut out).await.unwrap();
            assert_eq!(out, "rw");
        }

        // 2. Connect two clients, CRUD + sequential + watches
        // c1 uses 1s TTL so we can observe automatic expiry; c2 uses 6s TTL so it stays alive while waiting.
        let mut c1 = TestZkClient::connect(server.listen_addr, 1000).await.unwrap();
        let mut c2 = TestZkClient::connect(server.listen_addr, 6000).await.unwrap();
        assert_ne!(c1.session_id, c2.session_id);

        // Heartbeat
        let (xid, _, err, _) = c1.send_op(OP_HEARTBEAT, &[]).await;
        assert_eq!(xid, PING_XID as i32);
        assert_eq!(err, ZOK);

        // Create parent + sequential child with trailing slash
        assert_eq!(c1.create("/ds", b"v0", 0).await, (ZOK, "/ds".to_string()));
        assert_eq!(
            c1.create("/ds/", b"seq0", 2).await,
            (ZOK, "/ds/0000000000".to_string())
        );

        // c2 registers Data watch on /ds and Children watch on /ds
        let (err, data, ver) = c2.get("/ds", true).await;
        assert_eq!(err, ZOK);
        assert_eq!(data, b"v0");
        assert_eq!(ver, 0);
        let (err, children) = c2.list("/ds", true).await;
        assert_eq!(err, ZOK);
        assert_eq!(children, vec!["0000000000"]);

        // c1 creates ephemeral child -> c2 MUST get NodeChildrenChanged (and NOT spurious NodeDataChanged!)
        assert_eq!(
            c1.create("/ds/eph", b"live", 1).await,
            (ZOK, "/ds/eph".to_string())
        );
        let (wxid, wzxid, werr, wrest) =
            tokio::time::timeout(Duration::from_secs(2), c2.read_frame())
                .await
                .unwrap();
        assert_eq!(wxid, WATCH_XID as i32);
        assert_eq!(wzxid, -1);
        assert_eq!(werr, ZOK);
        let mut wr = WireReader::new(&wrest);
        assert_eq!(wr.read_i32().unwrap(), EVENT_CHILD);
        assert_eq!(wr.read_i32().unwrap(), STATE_CONNECTED);
        assert_eq!(wr.read_string().unwrap(), "/ds");

        // c1 updates /ds data -> c2 gets NodeDataChanged
        assert_eq!(c1.set("/ds", b"v1", 0).await, ZOK);
        let (wxid, _, _, wrest) =
            tokio::time::timeout(Duration::from_secs(2), c2.read_frame())
                .await
                .unwrap();
        assert_eq!(wxid, WATCH_XID as i32);
        let mut wr = WireReader::new(&wrest);
        assert_eq!(wr.read_i32().unwrap(), EVENT_CHANGED);
        assert_eq!(wr.read_i32().unwrap(), STATE_CONNECTED);
        assert_eq!(wr.read_string().unwrap(), "/ds");

        // 3. Multi transaction failure returns exact failed_op_index + ZRUNTIMEINCONSISTENCY tail
        let mut multi_body = WireWriter::with_capacity(128);
        // op 0: Create /ds/tmp_ok (succeeds in overlay)
        multi_body.write_i32(OP_CREATE);
        multi_body.write_bool(false);
        multi_body.write_i32(-1);
        multi_body.write_string("/ds/tmp_ok");
        multi_body.write_bytes(b"ok");
        multi_body.write_default_acl();
        multi_body.write_i32(0);
        // op 1: Check /ds with wrong version 99 (fails with ZBADVERSION)
        multi_body.write_i32(OP_CHECK);
        multi_body.write_bool(false);
        multi_body.write_i32(-1);
        multi_body.write_string("/ds");
        multi_body.write_i32(99);
        // op 2: Create /ds/after_fail (gets ZRUNTIMEINCONSISTENCY)
        multi_body.write_i32(OP_CREATE);
        multi_body.write_bool(false);
        multi_body.write_i32(-1);
        multi_body.write_string("/ds/after_fail");
        multi_body.write_bytes(b"no");
        multi_body.write_default_acl();
        multi_body.write_i32(0);
        // footer
        multi_body.write_i32(OP_ERROR);
        multi_body.write_bool(true);
        multi_body.write_i32(-1);

        let (_, _, outer_err, rest) = c1.send_op(OP_MULTI, &multi_body.buf).await;
        assert_eq!(outer_err, ZOK);
        let mut mr = WireReader::new(&rest);
        // op 0 -> Error(ZOK)
        assert_eq!(mr.read_i32().unwrap(), OP_ERROR);
        assert!(!mr.read_bool().unwrap());
        assert_eq!(mr.read_i32().unwrap(), ZOK);
        assert_eq!(mr.read_i32().unwrap(), ZOK);
        // op 1 -> Error(ZBADVERSION)
        assert_eq!(mr.read_i32().unwrap(), OP_ERROR);
        assert!(!mr.read_bool().unwrap());
        assert_eq!(mr.read_i32().unwrap(), ZBADVERSION);
        assert_eq!(mr.read_i32().unwrap(), ZBADVERSION);
        // op 2 -> Error(ZRUNTIMEINCONSISTENCY)
        assert_eq!(mr.read_i32().unwrap(), OP_ERROR);
        assert!(!mr.read_bool().unwrap());
        assert_eq!(mr.read_i32().unwrap(), ZRUNTIMEINCONSISTENCY);
        assert_eq!(mr.read_i32().unwrap(), ZRUNTIMEINCONSISTENCY);
        // footer
        assert_eq!(mr.read_i32().unwrap(), OP_ERROR);
        assert!(mr.read_bool().unwrap());
        assert_eq!(mr.read_i32().unwrap(), -1);
        // Rollback verified: /ds/tmp_ok does NOT exist
        assert_eq!(c2.get("/ds/tmp_ok", false).await.0, ZNONODE);

        // 4. Abrupt disconnect of c1 triggers automatic background session reaping + ephemeral delete!
        let (err, _, _) = c2.get("/ds/eph", true).await;
        assert_eq!(err, ZOK);
        drop(c1); // abrupt drop without OP_CLOSE

        // Wait up to 4s for c1's 1.5s TTL to expire and background reaper to delete /ds/eph
        let (wxid, _, _, wrest) =
            tokio::time::timeout(Duration::from_secs(4), c2.read_frame())
                .await
                .expect("ephemeral delete watch must fire after session expiry");
        assert_eq!(wxid, WATCH_XID as i32);
        let mut wr = WireReader::new(&wrest);
        assert_eq!(wr.read_i32().unwrap(), EVENT_DELETED);
        assert_eq!(wr.read_i32().unwrap(), STATE_CONNECTED);
        assert_eq!(wr.read_string().unwrap(), "/ds/eph");
        assert_eq!(c2.get("/ds/eph", false).await.0, ZNONODE);

        c2.close().await;
        server.stop().await;
    }

    fn distinct_loopback_addrs(n: usize) -> Vec<String> {
        let listeners: Vec<std::net::TcpListener> = (0..n)
            .map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap())
            .collect();
        listeners
            .iter()
            .map(|l| l.local_addr().unwrap().to_string())
            .collect()
    }

    #[tokio::test]
    async fn wire_server_four_voter_quasar_bft_failover_and_restart_recovery() {
        use crate::ha::cluster::{PeerInfo, QuasarConfig};
        use crate::ha::quasar_bft::{
            bft_quorum_count, derive_chain_id, QuasarBftConfig, ValidatorIdentity,
            ValidatorKeypair,
        };

        let dirs: Vec<_> = (0..4).map(|_| tempfile::tempdir().unwrap()).collect();
        let quasar_addrs = distinct_loopback_addrs(4);
        let keeper_addrs = distinct_loopback_addrs(4);
        let names = ["zk0", "zk1", "zk2", "zk3"];
        let kps: Vec<ValidatorKeypair> = names
            .iter()
            .enumerate()
            .map(|(i, name)| {
                let mut seed = [0u8; 32];
                seed[0] = (i as u8) + 41;
                seed[1] = 0x77;
                ValidatorKeypair::from_seed(name, &seed).unwrap()
            })
            .collect();
        let validators: Vec<ValidatorIdentity> =
            kps.iter().map(|kp| kp.registration(1)).collect();
        let peers: Vec<PeerInfo> = names
            .iter()
            .zip(quasar_addrs.iter())
            .map(|(id, addr)| PeerInfo {
                id: (*id).to_string(),
                addr: addr.clone(),
            })
            .collect();
        let chain_id = derive_chain_id("lp0400-keeper-wire-bft-test");

        let make_cfg = |i: usize| QuasarConfig {
            data_dir: dirs[i].path().to_path_buf(),
            node_id: names[i].to_string(),
            listen_addr: quasar_addrs[i].clone(),
            advertise_addr: quasar_addrs[i].clone(),
            peers: peers.clone(),
            quorum: bft_quorum_count(names.len()),
            heartbeat_interval: Duration::from_millis(80),
            lease_timeout: Duration::from_millis(600),
            rpc_timeout: Duration::from_secs(3),
            sync_writes: false,
            bft: Some(QuasarBftConfig {
                chain_id,
                epoch_height: 1,
                local_node_id: kps[i].node_id,
                local_secret_key: kps[i].secret_key,
                validators: validators.clone(),
            }),
        };

        let mut backends = Vec::new();
        for i in 0..4 {
            backends.push(Arc::new(QuasarBackend::open(make_cfg(i)).await.unwrap()));
        }
        let (r0, r1, r2, r3) = tokio::join!(
            backends[0].start(),
            backends[1].start(),
            backends[2].start(),
            backends[3].start(),
        );
        r0.unwrap();
        r1.unwrap();
        r2.unwrap();
        r3.unwrap();

        let mut servers = Vec::new();
        for i in 0..4 {
            let ka = KeeperAdapter::start(Arc::clone(&backends[i]) as Arc<dyn StorageBackend>)
                .await
                .unwrap();
            servers.push(
                KeeperServer::serve_with_reap_interval(
                    ka,
                    &keeper_addrs[i],
                    Duration::from_millis(200),
                )
                .await
                .unwrap(),
            );
        }

        // Connect c0 to leader zk0 (1s TTL for ephemeral expiry test) and c2 to follower zk2.
        let mut c0 = TestZkClient::connect(servers[0].listen_addr, 1000)
            .await
            .unwrap();
        let mut c2 = TestZkClient::connect(servers[2].listen_addr, 15_000)
            .await
            .unwrap();

        assert_eq!(
            c0.create("/datastore", b"cluster-init", 0).await,
            (ZOK, "/datastore".to_string())
        );
        assert_eq!(
            c0.create("/datastore/tables", b"v1", 0).await,
            (ZOK, "/datastore/tables".to_string())
        );
        assert_eq!(
            c0.create("/datastore/is_active_0", b"node0", 1).await,
            (ZOK, "/datastore/is_active_0".to_string())
        );

        // Follower zk2 reads linearizably and sets a Data watch on /datastore/is_active_0.
        let (err, val, ver) = c2.get("/datastore/tables", false).await;
        assert_eq!(err, ZOK);
        assert_eq!(val, b"v1");
        assert_eq!(ver, 0);
        let (err, _, _) = c2.get("/datastore/is_active_0", true).await;
        assert_eq!(err, ZOK);

        // Failover: kill zk0 completely (drop client + stop KeeperServer + stop QuasarBackend).
        drop(c0);
        let srv0 = servers.remove(0);
        srv0.stop().await;
        backends[0].stop().await;

        // Wait for remaining 3 voters (zk1, zk2, zk3) to elect a new writer and accept writes.
        let mut failover_ok = false;
        for _ in 0..30 {
            if c2.set("/datastore/tables", b"v2-post-failover", 0).await == ZOK {
                failover_ok = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        assert!(
            failover_ok,
            "remaining 3 BFT voters must elect new leader and commit writes after zk0 failure"
        );

        // Reaped ephemeral znode from crashed zk0 client must disappear automatically.
        let mut ephem_gone = false;
        for _ in 0..25 {
            if c2.get("/datastore/is_active_0", false).await.0 == ZNONODE {
                ephem_gone = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        assert!(ephem_gone, "orphaned ephemeral znode must be reaped after failover");

        // Restart recovery: bring zk0 back from its durable Quasar state dir.
        let recovered_b0 = Arc::new(QuasarBackend::open(make_cfg(0)).await.unwrap());
        recovered_b0.start().await.unwrap();
        let recovered_ka0 =
            KeeperAdapter::start(Arc::clone(&recovered_b0) as Arc<dyn StorageBackend>)
                .await
                .unwrap();
        let recovered_srv0 = KeeperServer::serve_with_reap_interval(
            recovered_ka0,
            &keeper_addrs[0],
            Duration::from_millis(200),
        )
        .await
        .unwrap();

        // Connect a new client to recovered zk0 and verify it serves post-failover committed state.
        let mut c0_rec = TestZkClient::connect(recovered_srv0.listen_addr, 10_000)
            .await
            .unwrap();
        let (err, val, ver) = c0_rec.get("/datastore/tables", false).await;
        assert_eq!(err, ZOK);
        assert_eq!(val, b"v2-post-failover");
        assert_eq!(ver, 1);
        assert_eq!(c0_rec.get("/datastore/is_active_0", false).await.0, ZNONODE);

        c0_rec.close().await;
        c2.close().await;
        recovered_srv0.stop().await;
        recovered_b0.stop().await;
        for srv in servers {
            srv.stop().await;
        }
        for b in backends.iter().skip(1) {
            b.stop().await;
        }
    }
}

// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Pure native Rust Quasar+ZAP TCP peer mesh (`:2380`) and `QuasarBackend`.
//! Wire-compatible with `pkg/drivers/quasar/{config,transport,cluster,quasar}.go`.

use crate::ha::backend::{
    BackendError, BackendStatus, BatchOp, EventBatch, KeyValue, StorageBackend, WatchResult,
};
use crate::ha::hardstate::{self, Fault, HardState, MAX_TERM};
use crate::ha::promoter::majority_quorum;
use crate::ha::quasar_bft::{
    compute_records_digest, decode_quorum_cert, encode_quorum_cert, BftError, QuasarBftConfig,
    QuasarBftEngine, MIN_BFT_COMMITTEE,
};
use crate::ha::quasar_zap::{
    build_pure_pq_client_connector, build_pure_pq_server_acceptor, verify_negotiated_client_tls,
    verify_negotiated_server_tls, QuasarZapTlsConfig,
};
use crate::ha::store::{
    records_fit, snapshot_fits, GroupOp, GroupOut, GroupResult, LogCheck, MvccStore,
};
use crate::ha::zap::{
    code_to_error, configure_low_latency_tcp, decode_append_req, decode_append_resp,
    decode_batch_ops, decode_bft_commit_req, decode_bft_sync_req, decode_bft_sync_resp,
    decode_bft_vote_req, decode_bft_vote_resp, decode_forward_write_req, decode_forward_write_resp,
    decode_heartbeat, decode_position_bytes, decode_read_index_resp, decode_records_bundle,
    decode_snapshot_payload, decode_sync_req, decode_sync_resp, encode_append_req,
    encode_append_resp, encode_batch_ops, encode_bft_commit_req, encode_bft_sync_req,
    encode_bft_sync_resp, encode_bft_vote_req, encode_bft_vote_resp, encode_forward_write_req,
    encode_forward_write_resp, encode_heartbeat, encode_position_bytes, encode_read_index_resp,
    encode_records_bundle, encode_snapshot_payload, encode_sync_req, encode_sync_resp,
    error_to_code, read_frame_async, write_frame_async_with_buf, AppendReq, AppendResp,
    BftCommitReq, BftSyncReq, BftSyncResp, BftVoteReq, BftVoteResp, ForwardWriteReq,
    ForwardWriteResp, HeartbeatMsg, ReadIndexResp, SnapshotData, Stamp, SyncReq, SyncResp,
    WalRecord, ZapFrame, ERR_CODE_EXPIRED, ERR_CODE_NONE, ERR_CODE_NO_LEADER, MSG_APPEND_REQ,
    MSG_APPEND_RESP, MSG_BFT_COMMIT_REQ, MSG_BFT_COMMIT_RESP, MSG_BFT_SYNC_REQ, MSG_BFT_SYNC_RESP,
    MSG_BFT_VOTE_REQ, MSG_BFT_VOTE_RESP, MSG_COMPACT, MSG_FORWARD_WRITE_REQ,
    MSG_FORWARD_WRITE_RESP, MSG_HEARTBEAT_REQ, MSG_HEARTBEAT_RESP, MSG_READ_INDEX_REQ,
    MSG_READ_INDEX_RESP, MSG_SNAPSHOT, MSG_SYNC_REQ, MSG_SYNC_RESP, WRITE_OP_BATCH,
    WRITE_OP_COMPACT, WRITE_OP_CREATE, WRITE_OP_DELETE, WRITE_OP_UPDATE,
};
use futures_util::stream::{FuturesUnordered, StreamExt};
use lux_consensus::vote::SignedVote;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock as StdRwLock, Weak};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::{mpsc, oneshot, watch, Mutex as AsyncMutex, Notify, OwnedMutexGuard, Semaphore};
use tokio::task::JoinHandle;
use tokio_rustls::{TlsAcceptor, TlsConnector};

pub const HEALTH_KEY: &str = "/registry/health";
pub const HEALTH_VAL: &[u8] = br#"{"health":"true"}"#;
/// Consensus-replicated live Quasar cluster membership (`Vec<PeerInfo>` JSON).
/// Updating this key via `reconfigure_members` smoothly scales the cluster
/// (`3 <-> 4 <-> 5`, etc.) and recalculates strict >50% majority quorum (`n/2 + 1`).
pub const HA_CLUSTER_MEMBERS_KEY: &str = "/hanzo/ha/cluster/members";

/// Most writes one group commit takes; the rest wait for the next.
const GROUP_MAX: usize = 256;
/// Transfer budget for large monolithic Quasar snapshot / compacted sync frames (~150-200 MB over ZT links).
const SNAPSHOT_TRANSFER_TIMEOUT: Duration = Duration::from_secs(180);
/// Upper bound on how long a confirmed read-index or forwarded-write catch-up
/// waits for `pull_mu` / follower progress before returning retryable `NoLeader`.
const CATCH_UP_MAX_WAIT: Duration = Duration::from_secs(10);

type Admission = Option<tokio::time::Instant>;

// A heartbeat carries the writer's own monotonic time. Reopening a
// member invalidates earlier samples.
struct Clock {
    instance: u64,
    start: tokio::time::Instant,
}

impl Clock {
    fn open() -> Result<Self, BackendError> {
        use ring::rand::{SecureRandom, SystemRandom};

        let mut bytes = [0u8; 8];
        SystemRandom::new()
            .fill(&mut bytes)
            .map_err(|_| BackendError::Internal("quasar clock unavailable".into()))?;
        Ok(Self {
            instance: u64::from_le_bytes(bytes),
            start: tokio::time::Instant::now(),
        })
    }

    fn stamp(&self) -> Stamp {
        Stamp {
            instance: self.instance,
            tick_ms: self.start.elapsed().as_millis() as u64,
        }
    }

    fn receive(&self, limit: Stamp) -> tokio::time::Instant {
        let now = tokio::time::Instant::now();
        if limit.instance != self.instance {
            return now;
        }
        self.start
            .checked_add(Duration::from_millis(limit.tick_ms))
            .filter(|at| at.saturating_duration_since(now) <= MAX_ADMISSION)
            .unwrap_or(now)
    }
}

const MAX_ADMISSION: Duration =
    Duration::from_millis(crate::ha::lease_coordinator::MAX_POLICY_LEASE_TTL_MS);

impl Stamp {
    // Add only time still available at send. A stale sample may shorten
    // admission. It must never turn elapsed time into extra writer time.
    fn until(self, deadline: tokio::time::Instant) -> Result<Self, BackendError> {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        if left.as_millis() == 0 || left > MAX_ADMISSION {
            return Err(BackendError::NoLeader);
        }
        let tick_ms = self
            .tick_ms
            .checked_add(left.as_millis() as u64)
            .ok_or(BackendError::NoLeader)?;
        Ok(Self { tick_ms, ..self })
    }
}

fn expired(deadline: Admission) -> bool {
    deadline.is_some_and(|at| tokio::time::Instant::now() >= at)
}

// Only the lock wait can be cancelled. A ready lock can win at the
// deadline, so check again before using it.
async fn acquire_before<T>(
    deadline: Admission,
    lock: impl std::future::Future<Output = T>,
) -> Result<T, BackendError> {
    let Some(at) = deadline else {
        return Ok(lock.await);
    };
    let guard = tokio::time::timeout_at(at, lock)
        .await
        .map_err(|_| BackendError::NoLeader)?;
    if expired(deadline) {
        return Err(BackendError::NoLeader);
    }
    Ok(guard)
}

struct GroupSlot {
    id: u64,
    op: GroupOp,
    deadline: Admission,
    tx: oneshot::Sender<GroupResult>,
}

/// A member's run of writes that did not commit: how many, since when, and
/// until when it is passed over for the role.
struct Serving {
    failures: u32,
    since: Instant,
    until: Option<Instant>,
}

/// Takes a write back out of the queue if its caller goes away before a batch
/// has taken it: a write nobody waits for is never applied.
struct Queued<'a> {
    queue: Option<&'a StdMutex<Vec<GroupSlot>>>,
    id: u64,
}

impl Queued<'_> {
    /// False means a batch already took ownership, so its result must settle.
    fn withdraw(&mut self) -> bool {
        if let Some(queue) = self.queue.take() {
            let mut q = queue
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let n = q.len();
            q.retain(|s| s.id != self.id);
            return q.len() != n;
        }
        false
    }
}

impl Drop for Queued<'_> {
    fn drop(&mut self) {
        self.withdraw();
    }
}

const SERVER_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
// Opt-in so older requesters still receive a single ordinary response.
const SYNC_WANT_ACK: u16 = 0x4000;
const SYNC_ACCEPTED: u16 = 0x8000;
const MAX_POOL_IDLE: Duration = Duration::from_secs(20);
// Bound idle pooled `:2380` peer sockets to 4 per peer (down from 32) so
// follower write bursts cannot retain dozens of ESTAB Pure-PQ mTLS sockets.
// `MSG_HEARTBEAT_REQ` and `MSG_READ_INDEX_REQ` already share 1 `MuxPeerConn`
// per peer, `MSG_APPEND_REQ` is 1-in-flight via `PeerLimits::append`, and
// `MSG_SYNC_REQ`/`MSG_SNAPSHOT` serialize via `pull_mu`. Keeping pooled
// connections for disk/quorum RPCs preserves 100% rolling-upgrade wire
// compatibility with sequential `0.6.23` peers; once all fleet nodes run
// concurrent `serve_frame_loop`, `MSG_FORWARD_WRITE_REQ` can share a second
// `MuxPeerConn` over the same `req_id`-correlated framing with zero wire break.
const PEER_POOL_SIZE: usize = 4;
const POOL_EVICT_INTERVAL: Duration = Duration::from_secs(5);
// Idle pooling does not constrain concurrent RPCs. A slow minority must not
// accumulate a socket (and a Pure-PQ handshake) per read that already won
// quorum elsewhere. Read admission never consumes the append permit.
const READ_INDEX_PER_PEER: usize = 8;
const MAX_FORWARD_WRITES: usize = 32;

struct PeerLimits {
    append: Arc<Semaphore>,
    reads: Arc<Semaphore>,
}

impl Default for PeerLimits {
    fn default() -> Self {
        Self {
            append: Arc::new(Semaphore::new(1)),
            reads: Arc::new(Semaphore::new(READ_INDEX_PER_PEER)),
        }
    }
}

/// Refresh interval for the `:2380` peer source-IP allowlist (loopback is always
/// allowed without cache lookup).
const PEER_SOURCE_CACHE_TTL: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerInfo {
    pub id: String,
    pub addr: String,
}

#[derive(Debug, Clone)]
struct Membership {
    peers: Vec<PeerInfo>,
    quorum: usize,
    bft_quorum: Option<usize>,
}

impl Membership {
    fn from_peers(
        mut peers: Vec<PeerInfo>,
        explicit_quorum: Option<usize>,
        bft_quorum: Option<usize>,
    ) -> Self {
        peers.sort_by(|a, b| a.id.cmp(&b.id));
        let quorum = if let Some(bq) = bft_quorum {
            bq
        } else if let Some(eq) = explicit_quorum {
            eq
        } else if peers.len() > 1 {
            majority_quorum(peers.len())
        } else {
            1
        };
        Self {
            peers,
            quorum,
            bft_quorum,
        }
    }
}

/// Fail-closed Pure-PQ mTLS 1.3 (`MLKEM1024` + `ML-DSA-65/87/44`) settings
/// for the `:2380` Quasar consensus peer mesh. When enabled, BOTH inbound
/// `:2380` listeners and outbound peer dials enforce Pure-PQ mTLS 1.3 with
/// mandatory peer client certificates and zero plaintext fallback.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QuasarPeerTlsConfig {
    pub tls: QuasarZapTlsConfig,
    /// Optional SNI override for outbound peer mTLS handshakes; when `None`,
    /// the dialed peer's host/IP is used.
    pub server_name: Option<String>,
}

impl QuasarPeerTlsConfig {
    pub fn is_enabled(&self) -> bool {
        self.tls.is_enabled()
    }
}

#[derive(Debug, Clone)]
pub struct QuasarConfig {
    pub data_dir: PathBuf,
    pub node_id: String,
    pub listen_addr: String,
    pub advertise_addr: String,
    pub peers: Vec<PeerInfo>,
    pub quorum: usize,
    pub heartbeat_interval: Duration,
    pub lease_timeout: Duration,
    pub rpc_timeout: Duration,
    pub sync_writes: bool,
    /// Optional Full Lux Quasar 4-Voter BFT configuration (`lux-consensus`).
    /// When `Some`, enforces `MIN_BFT_COMMITTEE = 4`, BLS `QuorumCert::verify_weighted`,
    /// `PersistMode::SyncAll` before signing, and `PersistMode::SyncData` before commit ack.
    pub bft: Option<QuasarBftConfig>,
    /// Optional fail-closed Pure-PQ mTLS 1.3 transport configuration for `:2380`
    /// peer RPCs. When `Some(cfg)` with `cfg.is_enabled()`, plaintext peer traffic
    /// and non-PQ / unauthenticated handshakes are refused fail-closed.
    pub peer_tls: Option<QuasarPeerTlsConfig>,
}

impl QuasarConfig {
    pub fn is_clustered(&self) -> bool {
        self.peers.len() > 1 || !self.listen_addr.is_empty()
    }

    pub fn remote_peers(&self) -> Vec<PeerInfo> {
        self.peers
            .iter()
            .filter(|p| p.id != self.node_id)
            .cloned()
            .collect()
    }

    pub fn peer_addr(&self, id: &str) -> Option<String> {
        self.peers
            .iter()
            .find(|p| p.id == id)
            .map(|p| p.addr.clone())
    }
}

pub fn parse_go_duration(raw: &str) -> Result<Duration, String> {
    let s = raw.trim();
    if let Some(v) = s.strip_suffix("ms") {
        let n: u64 = v.parse().map_err(|_| format!("invalid duration: {raw}"))?;
        return Ok(Duration::from_millis(n));
    }
    if let Some(v) = s.strip_suffix("us") {
        let n: u64 = v.parse().map_err(|_| format!("invalid duration: {raw}"))?;
        return Ok(Duration::from_micros(n));
    }
    if let Some(v) = s.strip_suffix('s') {
        let n: f64 = v.parse().map_err(|_| format!("invalid duration: {raw}"))?;
        if n <= 0.0 {
            return Err(format!("invalid duration: {raw}"));
        }
        return Ok(Duration::from_secs_f64(n));
    }
    if let Some(v) = s.strip_suffix('m') {
        let n: u64 = v.parse().map_err(|_| format!("invalid duration: {raw}"))?;
        return Ok(Duration::from_secs(n * 60));
    }
    if let Some(v) = s.strip_suffix('h') {
        let n: u64 = v.parse().map_err(|_| format!("invalid duration: {raw}"))?;
        return Ok(Duration::from_secs(n * 3600));
    }
    let secs: u64 = s.parse().map_err(|_| format!("invalid duration: {raw}"))?;
    Ok(Duration::from_secs(secs))
}

/// Minimum idle heartbeat interval for production leases (`>= 250ms`).
/// When a caller configures a very tight `lease_timeout` (e.g. fast
/// leader-election tests with `lease_timeout < 1s`), cap the floor at
/// `lease_timeout / 4` so at least 4 heartbeats fit in one lease window.
const IDLE_HEARTBEAT_FLOOR: Duration = Duration::from_millis(250);

fn effective_heartbeat_interval(heartbeat: Duration, lease_timeout: Duration) -> Duration {
    let safe_floor = if lease_timeout.is_zero() {
        IDLE_HEARTBEAT_FLOOR
    } else {
        IDLE_HEARTBEAT_FLOOR.min(lease_timeout / 4)
    };
    heartbeat.max(safe_floor)
}

/// Parses a `quasar:///path/to/dir?node-id=...&listen=...&advertise=...&peers=...` DSN.
pub fn parse_quasar_dsn(dsn: &str) -> Result<QuasarConfig, String> {
    let rest = dsn
        .strip_prefix("quasar://")
        .ok_or_else(|| format!("invalid quasar endpoint: {dsn}"))?;
    let (path_part, query_part) = match rest.split_once('?') {
        Some((p, q)) => (p, q),
        None => (rest, ""),
    };
    let data_dir = if path_part.is_empty() {
        PathBuf::from("./db/quasar")
    } else {
        PathBuf::from(path_part)
    };

    let mut params: HashMap<String, String> = HashMap::new();
    for pair in query_part.split('&') {
        if pair.is_empty() {
            continue;
        }
        if let Some((k, v)) = pair.split_once('=') {
            params.insert(k.trim().to_string(), percent_decode(v.trim()));
        }
    }

    let node_id = params
        .get("node-id")
        .cloned()
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("HOSTNAME").ok().filter(|s| !s.is_empty()))
        .unwrap_or_else(|| "node-1".to_string());

    let listen_addr = params.get("listen").cloned().unwrap_or_default();
    let mut advertise_addr = params.get("advertise").cloned().unwrap_or_default();

    let mut peer_map: HashMap<String, String> = HashMap::new();
    if let Some(raw_peers) = params.get("peers") {
        for item in raw_peers.split(',') {
            let item = item.trim();
            if item.is_empty() {
                continue;
            }
            let Some((id, addr)) = item.split_once('@') else {
                return Err(format!(
                    "quasar: invalid peer entry {item:?} (expected id@host:port)"
                ));
            };
            let id = id.trim();
            let addr = addr.trim();
            if id.is_empty() || addr.is_empty() {
                return Err(format!("quasar: invalid peer entry {item:?}"));
            }
            peer_map.insert(id.to_string(), addr.to_string());
        }
    }

    if advertise_addr.is_empty() {
        if let Some(self_addr) = peer_map.get(&node_id) {
            advertise_addr = self_addr.clone();
        } else {
            advertise_addr = listen_addr.clone();
        }
    }

    if !listen_addr.is_empty() || !peer_map.is_empty() {
        peer_map
            .entry(node_id.clone())
            .or_insert_with(|| advertise_addr.clone());
    }

    let mut peers: Vec<PeerInfo> = peer_map
        .into_iter()
        .map(|(id, addr)| PeerInfo { id, addr })
        .collect();
    peers.sort_by(|a, b| a.id.cmp(&b.id));

    let min_majority = if peers.len() > 1 {
        majority_quorum(peers.len())
    } else {
        1
    };
    let mut quorum = min_majority;
    if let Some(raw_q) = params.get("quorum").filter(|s| !s.is_empty()) {
        if raw_q.eq_ignore_ascii_case("majority") || raw_q.eq_ignore_ascii_case("auto") {
            quorum = min_majority;
        } else {
            let q: usize = raw_q
                .parse()
                .map_err(|_| format!("quasar: invalid quorum {raw_q:?}"))?;
            if q < 1 {
                return Err(format!("quasar: quorum must be >= 1, got {q}"));
            }
            if peers.len() > 1 && q < min_majority {
                return Err(format!(
                    "quasar: quorum {q} is below strict >50% majority ({min_majority}) for cluster size {}",
                    peers.len()
                ));
            }
            quorum = q;
        }
    }
    let max_nodes = peers.len().max(1);
    if quorum > max_nodes {
        return Err(format!(
            "quasar: quorum {quorum} exceeds cluster size {max_nodes}"
        ));
    }

    let raw_heartbeat = match params.get("heartbeat-interval").filter(|s| !s.is_empty()) {
        Some(v) => parse_go_duration(v)?,
        None => Duration::from_millis(500),
    };
    let lease_timeout = match params.get("lease-timeout").filter(|s| !s.is_empty()) {
        Some(v) => parse_go_duration(v)?,
        None => raw_heartbeat.max(IDLE_HEARTBEAT_FLOOR) * 6,
    };
    let heartbeat_interval = effective_heartbeat_interval(raw_heartbeat, lease_timeout);
    let rpc_timeout = match params.get("rpc-timeout").filter(|s| !s.is_empty()) {
        Some(v) => parse_go_duration(v)?,
        None => Duration::from_secs(5),
    };
    let sync_writes = match params.get("sync").filter(|s| !s.is_empty()) {
        Some(v) => matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"),
        None => true,
    };

    if let Some(raw_bft) = params.get("bft").filter(|s| !s.is_empty()) {
        if matches!(raw_bft.to_ascii_lowercase().as_str(), "1" | "true" | "yes") {
            return Err(format!(
                "quasar-bft: bft=true requires QuasarBftConfig with >= {MIN_BFT_COMMITTEE} validated BLS validators (MIN_BFT_COMMITTEE = {MIN_BFT_COMMITTEE})"
            ));
        }
    }

    let tls_enabled = params
        .get("tls")
        .filter(|s| !s.is_empty())
        .is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"));
    let tls_cert = params
        .get("tls-cert")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let tls_key = params
        .get("tls-key")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let tls_ca = params
        .get("tls-ca")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let tls_server_name = params
        .get("tls-server-name")
        .filter(|s| !s.is_empty())
        .cloned();
    let peer_tls = if tls_enabled || tls_cert.is_some() || tls_key.is_some() || tls_ca.is_some() {
        Some(QuasarPeerTlsConfig {
            tls: QuasarZapTlsConfig {
                enabled: true,
                require_client_cert: true,
                cert_path: tls_cert,
                key_path: tls_key,
                ca_path: tls_ca,
                ..Default::default()
            },
            server_name: tls_server_name,
        })
    } else {
        None
    };

    Ok(QuasarConfig {
        data_dir,
        node_id,
        listen_addr,
        advertise_addr,
        peers,
        quorum,
        heartbeat_interval,
        lease_timeout,
        rpc_timeout,
        sync_writes,
        bft: None,
        peer_tls,
    })
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(v) = u8::from_str_radix(hex, 16) {
                    out.push(v);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

// ── Async ZAP TCP Transport ──────────────────────────────────────────────────

/// Binds a TCP listener with `SO_REUSEADDR=1` so rapid restarts after crash or
/// SIGTERM never fail with `EADDRINUSE` due to peer connections in `TIME_WAIT`.
async fn bind_reuseaddr_listener(listen_addr: &str) -> io::Result<TcpListener> {
    let mut addrs = tokio::net::lookup_host(listen_addr).await?;
    let addr = addrs.next().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unresolvable bind address {listen_addr:?}"),
        )
    })?;
    let sock = if addr.is_ipv6() {
        TcpSocket::new_v6()?
    } else {
        TcpSocket::new_v4()?
    };
    sock.set_reuseaddr(true)?;
    sock.bind(addr)?;
    sock.listen(4096)
}

enum PeerStream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl PeerStream {
    fn tcp_ref(&self) -> &TcpStream {
        match self {
            PeerStream::Plain(s) => s,
            PeerStream::Tls(s) => s.get_ref().0,
        }
    }
}

impl AsyncRead for PeerStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            PeerStream::Plain(s) => Pin::new(s).poll_read(cx, buf),
            PeerStream::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for PeerStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            PeerStream::Plain(s) => Pin::new(s).poll_write(cx, buf),
            PeerStream::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            PeerStream::Plain(s) => Pin::new(s).poll_flush(cx),
            PeerStream::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            PeerStream::Plain(s) => Pin::new(s).poll_shutdown(cx),
            PeerStream::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

const MAX_CONN_IN_FLIGHT: usize = 64;

/// All replies on one connection share the same write lock. A partial frame
/// makes the stream unusable. Signal the reader before releasing that lock so
/// queued replies cannot retry the broken stream or each wait a full timeout.
struct Replies<W> {
    stream: W,
    scratch: Vec<u8>,
    failed: Option<oneshot::Sender<()>>,
}

impl<W: AsyncWrite + Unpin> Replies<W> {
    fn new(stream: W) -> (Self, oneshot::Receiver<()>) {
        let (tx, rx) = oneshot::channel();
        let replies = Self {
            stream,
            scratch: Vec::with_capacity(4096),
            failed: Some(tx),
        };
        (replies, rx)
    }

    async fn send(&mut self, frame: &ZapFrame, budget: Duration, node: &str) -> bool {
        if self.failed.is_none() {
            return false;
        }
        let write = async {
            write_frame_async_with_buf(&mut self.stream, frame, &mut self.scratch).await?;
            self.stream.flush().await
        };
        let error = match tokio::time::timeout(budget, write).await {
            Ok(Ok(_)) => return true,
            Ok(Err(e)) => e,
            Err(_) => io::Error::new(io::ErrorKind::TimedOut, format!("timeout after {budget:?}")),
        };
        if let Some(tx) = self.failed.take() {
            let _ = tx.send(());
        }
        eprintln!(
            "quasar[{node}]: write_frame_async failed (msg_type=0x{:02x} payload={}B): {error}",
            frame.msg_type,
            frame.payload.len()
        );
        false
    }
}

struct PooledConn {
    stream: BufReader<PeerStream>,
    write_buf: Vec<u8>,
    last_used: Instant,
}

struct MuxPeerConn {
    writer: AsyncMutex<(tokio::io::WriteHalf<PeerStream>, Vec<u8>)>,
    pending: StdMutex<HashMap<u32, oneshot::Sender<ZapFrame>>>,
    dead: AtomicBool,
    retired: AtomicBool,
    reader_task: StdMutex<Option<JoinHandle<()>>>,
}

impl MuxPeerConn {
    fn from_stream(stream: PeerStream) -> Arc<Self> {
        let (rh, wh) = tokio::io::split(stream);
        let conn = Arc::new(Self {
            writer: AsyncMutex::new((wh, Vec::with_capacity(4096))),
            pending: StdMutex::new(HashMap::with_capacity(64)),
            dead: AtomicBool::new(false),
            retired: AtomicBool::new(false),
            reader_task: StdMutex::new(None),
        });
        // The reader must not keep a retired socket alive after the last caller leaves.
        let reader = Arc::downgrade(&conn);
        let handle = tokio::spawn(async move {
            let mut br = BufReader::with_capacity(32 * 1024, rh);
            while let Ok(Some((resp, _))) = read_frame_async(&mut br).await {
                let Some(reader_conn) = reader.upgrade() else {
                    return;
                };
                let tx = reader_conn.pending.lock().unwrap().remove(&resp.req_id);
                if let Some(tx) = tx {
                    let _ = tx.send(resp);
                }
            }
            if let Some(conn) = reader.upgrade() {
                conn.dead.store(true, Ordering::Release);
                conn.pending.lock().unwrap().clear();
            }
        });
        *conn.reader_task.lock().unwrap() = Some(handle);
        conn
    }

    #[inline]
    fn is_live(&self) -> bool {
        !self.dead.load(Ordering::Acquire)
    }

    fn mark_dead(&self) {
        if !self.dead.swap(true, Ordering::AcqRel) {
            if let Some(h) = self.reader_task.lock().unwrap().take() {
                h.abort();
            }
            self.pending.lock().unwrap().clear();
        }
    }
}

/// Ends a shared connection whose frame was cut short: the bytes after a part
/// of a frame would be read as the rest of it. A write that returns forgets it.
struct Whole<'a>(&'a MuxPeerConn);

impl Drop for Whole<'_> {
    fn drop(&mut self) {
        self.0.mark_dead();
    }
}

// A cancelled reader must not leave a sender in the shared pending map.
struct PendingReply<'a>(&'a MuxPeerConn, u32);

impl Drop for PendingReply<'_> {
    fn drop(&mut self) {
        self.0.pending.lock().unwrap().remove(&self.1);
    }
}

impl Drop for MuxPeerConn {
    fn drop(&mut self) {
        if let Some(h) = self.reader_task.lock().unwrap().take() {
            h.abort();
        }
    }
}

/// How far a failed call got. `NotSent`: no byte of a complete request left this
/// node, so the peer cannot have acted on it. `Unknown`: the whole request was
/// written, so the peer may have acted on it and the reply was lost.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fate {
    NotSent,
    Unknown,
}

// Only a complete acknowledgement or a matching response header earns
// the transfer budget. One byte must not pin a snapshot pull for minutes.
async fn read_reply<R: AsyncRead + Unpin>(
    stream: &mut R,
    request: &ZapFrame,
    start: tokio::time::Instant,
) -> io::Result<Option<(ZapFrame, usize)>> {
    use crate::ha::zap::{compute_frame_crc, parse_header, ZAP_HEADER_SIZE};

    if request.flags != SYNC_WANT_ACK {
        return read_frame_async(stream).await;
    }
    let mut hdr = [0; ZAP_HEADER_SIZE];
    tokio::time::timeout_at(start, stream.read_exact(&mut hdr))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "quasar sync header timed out"))??;
    let (kind, flags, len, id, crc) = parse_header(&hdr)?;
    let response = match request.msg_type {
        MSG_SYNC_REQ => MSG_SYNC_RESP,
        MSG_BFT_SYNC_REQ => MSG_BFT_SYNC_RESP,
        _ => return Err(io::Error::other("unexpected sync request")),
    };
    if id == request.req_id && kind == response && flags == 0 {
        return read_frame_async(&mut hdr.as_slice().chain(stream)).await;
    }
    if id != request.req_id
        || kind != request.msg_type
        || flags != SYNC_ACCEPTED
        || len != 0
        || crc != compute_frame_crc(&hdr, &[])
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid quasar sync acknowledgement",
        ));
    }
    read_frame_async(stream).await
}

async fn write_request<W: AsyncWrite + Unpin>(
    stream: &mut W,
    frame: &ZapFrame,
    scratch: &mut Vec<u8>,
    fate: &mut Fate,
) -> io::Result<()> {
    write_frame_async_with_buf(stream, frame, scratch).await?;
    // TLS may have handed a complete request to the peer before flush fails.
    *fate = Fate::Unknown;
    stream.flush().await
}

struct CallFail {
    fate: Fate,
    err: io::Error,
}

/// The answer to a request, and how far the attempts before the answered one
/// got. The answer says nothing about those: a peer that refuses the second may
/// have acted on the first, or may still be at it.
struct Answer {
    frame: ZapFrame,
    earlier: Fate,
}

/// A pooled connection is reused only if the peer has not closed it since the
/// last exchange: an idle connection holds no bytes, so a read that would block
/// means it is still open. Writing a request into a dead connection is the one
/// way a call can be lost without the caller learning whether it was received.
fn pooled_conn_is_live(pc: &PooledConn) -> bool {
    if !pc.stream.buffer().is_empty() {
        return false;
    }
    let mut probe = [0u8; 1];
    matches!(
        pc.stream.get_ref().tcp_ref().try_read(&mut probe),
        Err(e) if e.kind() == io::ErrorKind::WouldBlock
    )
}

type MuxPeerSlot = Arc<AsyncMutex<Option<Arc<MuxPeerConn>>>>;

struct ZapTransport {
    rpc_timeout: Duration,
    pools: StdMutex<HashMap<String, Vec<PooledConn>>>,
    mux_peers: StdMutex<HashMap<String, MuxPeerSlot>>,
    req_seq: AtomicU32,
    closed: AtomicBool,
    bound_addr: StdMutex<Option<SocketAddr>>,
    accept_task: StdMutex<Option<JoinHandle<()>>>,
    allowed_sources: StdMutex<Option<(Instant, HashSet<IpAddr>)>>,
    tls_acceptor: Option<(TlsAcceptor, QuasarZapTlsConfig)>,
    tls_connector: Option<TlsConnector>,
    tls_server_name: Option<String>,
}

/// Extracts the host from `host:port`, `[v6]:port`, `scheme://host:port`, or a
/// bare host/IP. Wildcard (`0.0.0.0`, `::`) and empty hosts return `None`.
fn peer_addr_host(addr: &str) -> Option<String> {
    let mut s = addr.trim();
    if s.is_empty() {
        return None;
    }
    if let Some((_, rest)) = s.split_once("://") {
        s = rest;
    }
    let host_port = s.split('/').next().unwrap_or(s);
    let host = if let Some(rest) = host_port.strip_prefix('[') {
        rest.split(']').next().unwrap_or(rest)
    } else if host_port.matches(':').count() == 1 {
        host_port.split(':').next().unwrap_or(host_port)
    } else {
        host_port
    };
    let host = host.trim();
    if host.is_empty() || host == "0.0.0.0" || host == "::" || host == "[::]" {
        None
    } else {
        Some(host.to_string())
    }
}

/// `:2380` carries no transport authentication: only loopback and configured
/// Quasar member/local addresses may open peer RPC connections. All peer frames
/// (`MSG_APPEND`, `MSG_SNAPSHOT`, `MSG_FORWARD_WRITE`, `MSG_SYNC`, votes) share
/// this one listener, so gating at connection admission protects every frame
/// without changing the wire protocol during rolling upgrades.
fn is_allowed_peer_source(ip: &IpAddr, allowed: &HashSet<IpAddr>) -> bool {
    ip.is_loopback() || allowed.contains(ip)
}

async fn resolve_peer_source_ips(
    listen_addr: &str,
    advertise_addr: &str,
    peers: &[PeerInfo],
) -> HashSet<IpAddr> {
    let mut hosts = BTreeSet::new();
    for addr in [listen_addr, advertise_addr] {
        if let Some(h) = peer_addr_host(addr) {
            hosts.insert(h);
        }
    }
    for p in peers {
        if let Some(h) = peer_addr_host(&p.addr) {
            hosts.insert(h);
        }
    }
    let mut out = HashSet::new();
    for host in hosts {
        if let Ok(addrs) = tokio::net::lookup_host((host.as_str(), 0)).await {
            for sa in addrs {
                out.insert(sa.ip());
            }
        }
    }
    out
}

impl ZapTransport {
    #[cfg(test)]
    fn new(rpc_timeout: Duration) -> Arc<Self> {
        Self::with_peer_tls(rpc_timeout, None).expect("plaintext transport")
    }

    fn with_peer_tls(
        rpc_timeout: Duration,
        peer_tls: Option<&QuasarPeerTlsConfig>,
    ) -> Result<Arc<Self>, String> {
        let (tls_acceptor, tls_connector, tls_server_name) = match peer_tls {
            Some(pt) if pt.is_enabled() => {
                let mut tls = pt.tls.clone();
                // Mutual authentication is mandatory on `:2380` whenever peer TLS is enabled.
                tls.enabled = true;
                tls.require_client_cert = true;
                if tls.cert_pem.is_none() && tls.cert_path.is_none() {
                    return Err("quasar peer Pure-PQ mTLS requires a certificate".into());
                }
                if tls.key_pem.is_none() && tls.key_path.is_none() {
                    return Err("quasar peer Pure-PQ mTLS requires a private key".into());
                }
                if tls.ca_pem.is_none() && tls.ca_path.is_none() {
                    return Err("quasar peer Pure-PQ mTLS requires a CA bundle".into());
                }
                let acceptor = build_pure_pq_server_acceptor(&tls)?;
                let connector = build_pure_pq_client_connector(&tls)?;
                (
                    Some((acceptor, tls)),
                    Some(connector),
                    pt.server_name.clone(),
                )
            }
            _ => (None, None, None),
        };
        Ok(Arc::new(Self {
            rpc_timeout,
            pools: StdMutex::new(HashMap::new()),
            mux_peers: StdMutex::new(HashMap::new()),
            req_seq: AtomicU32::new(1),
            closed: AtomicBool::new(false),
            bound_addr: StdMutex::new(None),
            accept_task: StdMutex::new(None),
            allowed_sources: StdMutex::new(None),
            tls_acceptor,
            tls_connector,
            tls_server_name,
        }))
    }

    fn tls_enabled(&self) -> bool {
        self.tls_acceptor.is_some() && self.tls_connector.is_some()
    }

    async fn allowed_peer_sources(&self, backend: &QuasarBackend) -> HashSet<IpAddr> {
        {
            let cache = self.allowed_sources.lock().unwrap();
            if let Some((at, ips)) = cache.as_ref() {
                if at.elapsed() < PEER_SOURCE_CACHE_TTL {
                    return ips.clone();
                }
            }
        }
        let peers = backend.peers();
        let resolved = resolve_peer_source_ips(
            &backend.cfg.listen_addr,
            &backend.cfg.advertise_addr,
            &peers,
        )
        .await;
        if resolved.is_empty() {
            // Never replace a non-empty allowlist with an empty set on transient DNS failure.
            let cache = self.allowed_sources.lock().unwrap();
            return cache.as_ref().map(|(_, v)| v.clone()).unwrap_or_default();
        }
        *self.allowed_sources.lock().unwrap() = Some((Instant::now(), resolved.clone()));
        resolved
    }

    async fn start_listener(
        self: &Arc<Self>,
        listen_addr: &str,
        backend: Arc<QuasarBackend>,
    ) -> io::Result<SocketAddr> {
        let ln = bind_reuseaddr_listener(listen_addr).await?;
        let local = ln.local_addr()?;
        *self.bound_addr.lock().unwrap() = Some(local);
        let tr = Arc::clone(self);
        let handle = tokio::spawn(async move {
            let mut err_backoff = Duration::from_millis(50);
            loop {
                if tr.closed.load(Ordering::Acquire) {
                    break;
                }
                match ln.accept().await {
                    Ok((stream, _peer)) => {
                        err_backoff = Duration::from_millis(50);
                        configure_low_latency_tcp(&stream);
                        let tr_conn = Arc::clone(&tr);
                        let b_conn = Arc::clone(&backend);
                        tokio::spawn(async move {
                            tr_conn.serve_conn(stream, b_conn).await;
                        });
                    }
                    Err(_) => {
                        if tr.closed.load(Ordering::Acquire) {
                            break;
                        }
                        tokio::time::sleep(err_backoff).await;
                        err_backoff = (err_backoff * 2).min(Duration::from_millis(500));
                    }
                }
            }
        });
        *self.accept_task.lock().unwrap() = Some(handle);
        Ok(local)
    }

    async fn serve_conn(&self, stream: TcpStream, backend: Arc<QuasarBackend>) {
        let peer_ip = match stream.peer_addr() {
            Ok(addr) => addr.ip(),
            Err(_) => return,
        };
        let allowed = self.allowed_peer_sources(&backend).await;
        if !is_allowed_peer_source(&peer_ip, &allowed) {
            crate::proc::rate_limited_eprintln(
                &format!("quasar.peer.refused.{peer_ip}.source"),
                &format!(
                    "quasar[{}]: refused peer ZAP connection from non-member source {}",
                    backend.cfg.node_id, peer_ip
                ),
            );
            return;
        }
        if let Some((ref acceptor, ref tcfg)) = self.tls_acceptor {
            let tls_stream = match tokio::time::timeout(self.rpc_timeout, acceptor.accept(stream))
                .await
            {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => {
                    crate::proc::rate_limited_eprintln(
                        &format!("quasar.peer.refused.{peer_ip}.tls"),
                        &format!(
                            "quasar[{}]: refused peer connection from {} (Pure-PQ mTLS handshake failed): {e}",
                            backend.cfg.node_id, peer_ip
                        ),
                    );
                    return;
                }
                Err(_) => {
                    crate::proc::rate_limited_eprintln(
                        &format!("quasar.peer.refused.{peer_ip}.timeout"),
                        &format!(
                            "quasar[{}]: refused peer connection from {} (Pure-PQ mTLS handshake timed out)",
                            backend.cfg.node_id, peer_ip
                        ),
                    );
                    return;
                }
            };
            if let Err(why) = verify_negotiated_server_tls(tls_stream.get_ref().1, tcfg) {
                crate::proc::rate_limited_eprintln(
                    &format!("quasar.peer.refused.{peer_ip}.verify"),
                    &format!(
                        "quasar[{}]: refused peer connection from {} ({why})",
                        backend.cfg.node_id, peer_ip
                    ),
                );
                return;
            }
            self.serve_frame_loop(tls_stream, backend).await;
        } else {
            self.serve_frame_loop(stream, backend).await;
        }
    }

    async fn serve_frame_loop<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        &self,
        stream: S,
        backend: Arc<QuasarBackend>,
    ) {
        let (rh, wh) = tokio::io::split(stream);
        let mut br = BufReader::with_capacity(32 * 1024, rh);
        let (replies, mut failed) = Replies::new(wh);
        let writer = Arc::new(AsyncMutex::new(replies));
        let sem = Arc::new(Semaphore::new(MAX_CONN_IN_FLIGHT));

        while !self.closed.load(Ordering::Acquire) {
            let next = async {
                let read = tokio::time::timeout(SERVER_IDLE_TIMEOUT, read_frame_async(&mut br));
                let Ok(Ok(Some((frame, _)))) = read.await else {
                    return None;
                };
                let permit = sem.clone().acquire_owned().await.ok()?;
                Some((frame, permit))
            };
            let Some((req, permit)) = (tokio::select! {
                biased;
                _ = &mut failed => return,
                pair = next => pair,
            }) else {
                return;
            };
            let backend = Arc::clone(&backend);
            let writer = Arc::clone(&writer);
            let rpc_timeout = self.rpc_timeout;
            tokio::spawn(async move {
                let _permit = permit;
                let node = &backend.cfg.node_id;
                if req.flags == SYNC_WANT_ACK
                    && matches!(req.msg_type, MSG_SYNC_REQ | MSG_BFT_SYNC_REQ)
                {
                    let ack = ZapFrame {
                        msg_type: req.msg_type,
                        flags: SYNC_ACCEPTED,
                        req_id: req.req_id,
                        payload: Vec::new(),
                    };
                    if !writer.lock().await.send(&ack, rpc_timeout, node).await {
                        return;
                    }
                }
                // A disconnect cannot cancel or replay an admitted write.
                let req_id = req.req_id;
                let mut resp = backend.handle_frame(req).await;
                resp.req_id = req_id;
                let write_timeout = if matches!(resp.msg_type, MSG_SYNC_RESP | MSG_BFT_SYNC_RESP) {
                    rpc_timeout.max(SNAPSHOT_TRANSFER_TIMEOUT)
                } else {
                    rpc_timeout
                };
                writer.lock().await.send(&resp, write_timeout, node).await;
            });
        }
    }

    fn mux_slot(&self, addr: &str) -> MuxPeerSlot {
        let mut map = self.mux_peers.lock().unwrap();
        Arc::clone(
            map.entry(addr.to_string())
                .or_insert_with(|| Arc::new(AsyncMutex::new(None))),
        )
    }

    async fn get_or_dial_mux(
        &self,
        addr: &str,
        deadline: tokio::time::Instant,
    ) -> io::Result<Arc<MuxPeerConn>> {
        let slot = self.mux_slot(addr);
        let timeout = || {
            io::Error::new(
                io::ErrorKind::TimedOut,
                format!("quasar dial {addr} timed out"),
            )
        };
        let mut guard = tokio::time::timeout_at(deadline, slot.lock())
            .await
            .map_err(|_| timeout())?;
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(timeout());
        }
        if let Some(conn) = guard.as_ref() {
            if conn.is_live() && !conn.retired.load(Ordering::Acquire) {
                return Ok(Arc::clone(conn));
            }
        }
        drop(guard.take());
        let stream = self.dial_peer_stream(addr, remaining).await?;
        let conn = MuxPeerConn::from_stream(stream);
        *guard = Some(Arc::clone(&conn));
        Ok(conn)
    }

    fn take_pooled(&self, addr: &str) -> Option<PooledConn> {
        let mut pools = self.pools.lock().unwrap();
        let mut found = None;
        let mut remove_entry = false;
        if let Some(list) = pools.get_mut(addr) {
            while let Some(pc) = list.pop() {
                if pc.last_used.elapsed() <= MAX_POOL_IDLE && pooled_conn_is_live(&pc) {
                    found = Some(pc);
                    break;
                }
            }
            remove_entry = list.is_empty();
        }
        if remove_entry {
            pools.remove(addr);
        }
        found
    }

    fn put_pooled(&self, addr: &str, mut pc: PooledConn) {
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        pc.last_used = Instant::now();
        let mut pools = self.pools.lock().unwrap();
        let list = pools
            .entry(addr.to_string())
            .or_insert_with(|| Vec::with_capacity(PEER_POOL_SIZE));
        // Prune expired or peer-closed sockets at the bottom of the LIFO pool
        // so steady-state traffic cannot pin stale FDs in CLOSE_WAIT.
        list.retain(|c| c.last_used.elapsed() <= MAX_POOL_IDLE && pooled_conn_is_live(c));
        if list.len() < PEER_POOL_SIZE {
            list.push(pc);
        }
    }

    /// Drops expired or peer-closed idle sockets across all peer pools so burst
    /// sockets release promptly after traffic subsides or a writer handoff occurs.
    fn evict_idle_pools(&self) {
        let mut pools = self.pools.lock().unwrap();
        pools.retain(|_, list| {
            list.retain(|c| c.last_used.elapsed() <= MAX_POOL_IDLE && pooled_conn_is_live(c));
            !list.is_empty()
        });
    }

    async fn dial_peer_stream(&self, addr: &str, timeout: Duration) -> io::Result<PeerStream> {
        let deadline = tokio::time::Instant::now() + timeout;
        let s = match tokio::time::timeout_at(deadline, TcpStream::connect(addr)).await {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("quasar dial {addr} timed out"),
                ))
            }
        };
        configure_low_latency_tcp(&s);
        if let Some(ref connector) = self.tls_connector {
            let sni_host = self
                .tls_server_name
                .clone()
                .or_else(|| peer_addr_host(addr))
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("quasar peer TLS: cannot derive SNI for {addr:?}"),
                    )
                })?;
            let server_name =
                rustls_pki_types::ServerName::try_from(sni_host.clone()).map_err(|e| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("quasar peer TLS: invalid SNI {sni_host:?}: {e}"),
                    )
                })?;
            let tls =
                match tokio::time::timeout_at(deadline, connector.connect(server_name, s)).await {
                    Ok(Ok(tls)) => tls,
                    Ok(Err(e)) => {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            format!("quasar peer Pure-PQ mTLS handshake to {addr} failed: {e}"),
                        ))
                    }
                    Err(_) => {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            format!("quasar peer Pure-PQ mTLS handshake to {addr} timed out"),
                        ))
                    }
                };
            verify_negotiated_client_tls(tls.get_ref().1)
                .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e))?;
            Ok(PeerStream::Tls(Box::new(tls)))
        } else {
            Ok(PeerStream::Plain(s))
        }
    }

    async fn dial(&self, addr: &str, timeout: Duration) -> io::Result<PooledConn> {
        let peer_stream = self.dial_peer_stream(addr, timeout).await?;
        Ok(PooledConn {
            stream: BufReader::with_capacity(16 * 1024, peer_stream),
            write_buf: Vec::new(),
            last_used: Instant::now(),
        })
    }

    /// Request/response exchange that may be repeated: heartbeats, appends,
    /// syncs and read barriers are all idempotent. A failed exchange is tried
    /// once more on a fresh connection.
    async fn call(
        &self,
        addr: &str,
        msg_type: u8,
        payload: Vec<u8>,
        timeout: Duration,
    ) -> io::Result<ZapFrame> {
        self.exchange(
            addr,
            msg_type,
            payload,
            tokio::time::Instant::now() + timeout,
            2,
            None,
        )
        .await
        .map(|a| a.frame)
        .map_err(|f| f.err)
    }

    /// One attempt, never repeated: for requests that are not idempotent. The
    /// failure says whether the request may have reached the peer.
    async fn call_once(
        &self,
        addr: &str,
        msg_type: u8,
        payload: Vec<u8>,
        timeout: Duration,
        admission: Admission,
    ) -> Result<ZapFrame, CallFail> {
        self.exchange(
            addr,
            msg_type,
            payload,
            tokio::time::Instant::now() + timeout,
            1,
            admission,
        )
        .await
        .map(|a| a.frame)
    }

    async fn exchange(
        &self,
        addr: &str,
        msg_type: u8,
        payload: Vec<u8>,
        call_deadline: tokio::time::Instant,
        attempts: usize,
        admission: Admission,
    ) -> Result<Answer, CallFail> {
        let call_started = tokio::time::Instant::now();
        let timeout = call_deadline.saturating_duration_since(call_started);
        if self.closed.load(Ordering::Acquire) {
            return Err(CallFail {
                fate: Fate::NotSent,
                err: io::Error::new(io::ErrorKind::BrokenPipe, "quasar transport closed"),
            });
        }
        let req_id = self.req_seq.fetch_add(1, Ordering::Relaxed);
        let want_ack =
            matches!(msg_type, MSG_SYNC_REQ | MSG_BFT_SYNC_REQ) && timeout > self.rpc_timeout;
        let frame = ZapFrame {
            msg_type,
            flags: if want_ack { SYNC_WANT_ACK } else { 0 },
            req_id,
            payload,
        };

        // Once a whole frame has been written the peer may have acted on it,
        // whatever happens next.
        let mut fate = Fate::NotSent;
        let mut last_err = None;
        // A snapshot may take a minute to transfer. A silent socket must not
        // monopolize pull_mu and block writer recovery for that whole minute.
        let start_budget = match msg_type {
            MSG_SYNC_REQ | MSG_BFT_SYNC_REQ => timeout.min(self.rpc_timeout),
            _ => timeout,
        };
        let call_start_deadline = call_started + start_budget;

        // Heartbeats and read barriers share one writer. All attempts spend
        // the same budget, including time queued behind a concurrent dial.
        if matches!(msg_type, MSG_HEARTBEAT_REQ | MSG_READ_INDEX_REQ) {
            for attempt in 0..attempts.max(2) {
                let earlier = fate;
                let mux = match self.get_or_dial_mux(addr, call_deadline).await {
                    Ok(c) => c,
                    Err(err) => return Err(CallFail { fate, err }),
                };
                let (tx, rx) = oneshot::channel();
                mux.pending.lock().unwrap().insert(req_id, tx);
                let _pending = PendingReply(&mux, req_id);

                let write = async {
                    let mut writer = mux.writer.lock().await;
                    if !mux.is_live() {
                        return Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "quasar: peer closed multiplexed connection",
                        ));
                    }
                    let (stream, scratch) = &mut *writer;
                    let whole = Whole(&mux);
                    write_request(stream, &frame, scratch, &mut fate).await?;
                    std::mem::forget(whole);
                    Ok(())
                };
                match tokio::time::timeout_at(call_deadline, write).await {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => {
                        last_err = Some(e);
                        // One redial is safe for a call_once only if the write
                        // never completed. Never resend after a failed flush.
                        if attempt + 1 >= attempts && fate != Fate::NotSent {
                            break;
                        }
                        continue;
                    }
                    Err(_) => {
                        last_err = Some(io::Error::new(
                            io::ErrorKind::TimedOut,
                            format!("quasar rpc to {addr} timed out writing"),
                        ));
                        break;
                    }
                }

                match tokio::time::timeout_at(call_deadline, rx).await {
                    Ok(Ok(frame)) => return Ok(Answer { frame, earlier }),
                    Ok(Err(_)) => {
                        mux.mark_dead();
                        last_err = Some(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "quasar: peer closed connection",
                        ));
                        if attempt + 1 >= attempts {
                            break;
                        }
                    }
                    Err(_) => {
                        // Retire only this stream. Other readers may still
                        // complete, and a newer connection is never evicted.
                        mux.retired.store(true, Ordering::Release);
                        last_err = Some(io::Error::new(
                            io::ErrorKind::TimedOut,
                            format!("quasar rpc to {addr} timed out"),
                        ));
                        break;
                    }
                }
            }
            return Err(CallFail {
                fate,
                err: last_err.unwrap_or_else(|| io::Error::other("quasar rpc failed")),
            });
        }

        // Admission can cut short a dial. Once the frame starts, the original
        // RPC budget and uncertain-outcome handling own this exchange.
        let dial_until = admission.map_or(call_start_deadline, |at| at.min(call_start_deadline));
        for attempt in 0..attempts {
            let remaining_start = dial_until.saturating_duration_since(tokio::time::Instant::now());
            if remaining_start.is_zero() {
                last_err.get_or_insert_with(|| {
                    io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!("quasar rpc to {addr} timed out"),
                    )
                });
                break;
            }
            let earlier = fate;
            let pooled = if attempt == 0 {
                self.take_pooled(addr)
            } else {
                None
            };
            let mut pc = match pooled {
                Some(c) => c,
                None => match self.dial(addr, remaining_start).await {
                    Ok(c) => c,
                    Err(err) => return Err(CallFail { fate, err }),
                },
            };

            if expired(admission) {
                return Err(CallFail {
                    fate,
                    err: io::Error::new(io::ErrorKind::TimedOut, "write admission expired"),
                });
            }
            let deadline = call_deadline;
            let start_deadline = call_start_deadline;
            match tokio::time::timeout_at(
                start_deadline,
                write_request(pc.stream.get_mut(), &frame, &mut pc.write_buf, &mut fate),
            )
            .await
            {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    last_err = Some(e);
                    continue;
                }
                Err(_) => {
                    last_err = Some(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!("quasar rpc to {addr} timed out writing"),
                    ));
                    break;
                }
            }
            let reply_res = tokio::time::timeout_at(
                deadline,
                read_reply(&mut pc.stream, &frame, start_deadline),
            )
            .await;
            match reply_res {
                Ok(Ok(Some((resp, _)))) => {
                    if resp.req_id != req_id {
                        last_err = Some(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "quasar: mismatched req_id (got {}, want {})",
                                resp.req_id, req_id
                            ),
                        ));
                        continue;
                    }
                    self.put_pooled(addr, pc);
                    return Ok(Answer {
                        frame: resp,
                        earlier,
                    });
                }
                Ok(Ok(None)) => {
                    last_err = Some(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "quasar: peer closed connection",
                    ));
                }
                Ok(Err(e)) => last_err = Some(e),
                Err(_) => {
                    last_err = Some(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!("quasar rpc to {addr} timed out"),
                    ));
                    break;
                }
            }
        }
        Err(CallFail {
            fate,
            err: last_err.unwrap_or_else(|| io::Error::other("quasar rpc failed")),
        })
    }

    async fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        let h = self.accept_task.lock().unwrap().take();
        if let Some(h) = h {
            h.abort();
            let _ = tokio::time::timeout(Duration::from_secs(1), h).await;
        }
        self.pools.lock().unwrap().clear();
        let slots: Vec<MuxPeerSlot> = self
            .mux_peers
            .lock()
            .unwrap()
            .drain()
            .map(|(_, s)| s)
            .collect();
        for slot in slots {
            if let Some(conn) = slot.lock().await.take() {
                conn.mark_dead();
            }
        }
    }
}

// ── Quasar Cluster State & Backend ───────────────────────────────────────────

/// A term the member can have joined: one at or below the ceiling. A term above
/// it came from a damaged or forged record and is not carried into the member's
/// own term.
fn in_range(term: u64) -> u64 {
    if term <= MAX_TERM {
        term
    } else {
        0
    }
}

/// Every record carries the term it was written in or an earlier one, never a
/// later one than the frame that delivers it. Catch-up batches replay history,
/// so earlier terms are expected.
fn records_within(term: u64, records: &[WalRecord]) -> bool {
    records.iter().all(|r| r.term <= term)
}

/// A snapshot's entries and its tail term never exceed its own term.
fn snapshot_within(snap: &SnapshotData) -> bool {
    snap.last_entry_term <= snap.term
        && records_within(snap.term, &snap.floor_entries)
        && records_within(snap.term, &snap.log_entries)
}

/// Reads the persisted promises and reconciles them with the log. The result is
/// on disk when this returns.
fn open_hard_state(dir: &std::path::Path, seen_in_log: u64) -> io::Result<HardState> {
    let hs = match hardstate::load(dir)? {
        Some(hs) if hs.term >= seen_in_log => return Ok(hs),
        // The log has seen a higher term than the file recorded: the vote
        // belonged to an older term.
        Some(_) | None => HardState {
            term: seen_in_log,
            voted_for: String::new(),
        },
    };
    hardstate::save(dir, &hs)?;
    Ok(hs)
}

/// Marks the revisions this node has proposed and not yet committed, and clears
/// the mark however the write ends, including when its future is dropped.
struct InflightClaim<'a>(&'a watch::Sender<Option<(i64, i64)>>);

impl<'a> InflightClaim<'a> {
    fn new(slot: &'a watch::Sender<Option<(i64, i64)>>, range: Option<(i64, i64)>) -> Self {
        slot.send_replace(range);
        Self(slot)
    }
}

impl Drop for InflightClaim<'_> {
    fn drop(&mut self) {
        self.0.send_replace(None);
    }
}

/// A peer-facing refusal: not acknowledged, not stale, nothing applied.
fn refusal(why: &str) -> ZapFrame {
    ZapFrame {
        msg_type: MSG_APPEND_RESP,
        flags: 0,
        req_id: 0,
        payload: encode_append_resp(&AppendResp {
            err_msg: why.to_string(),
            ..Default::default()
        }),
    }
}

/// The answer to a writer asking this member to join its term.
enum Grant {
    Granted(u64),
    Stale(u64),
}

/// Wire bytes for repairing a lagging peer. Send the append only after the
/// peer has acknowledged the snapshot, if one was required.
struct PeerRepair {
    snapshot: Option<Vec<u8>>,
    append: Vec<u8>,
}

/// What a peer said to a replicated write.
#[derive(Debug, Clone, PartialEq, Eq)]
enum PeerReply {
    /// Durably applied the records.
    Accepted,
    /// Refused: it has joined a higher term.
    Stale(u64),
    /// Answered and refused; nothing was applied there.
    Refused,
    /// The request never left this node; nothing was applied there.
    NotSent,
    /// The request may have been applied there.
    Unknown,
}

#[derive(Debug, Clone)]
struct PeerState {
    sample: Option<Stamp>,
    id: String,
    addr: String,
    last_seen: Instant,
    term: u64,
    revision: i64,
    last_entry_term: u64,
    compact_revision: i64,
}

enum Pull<'a> {
    Recovery,
    Heartbeat(&'a PeerState),
    Confirmed {
        deadline: tokio::time::Instant,
        follower: Option<&'a (String, u64)>,
    },
}

struct ClusterState {
    term: u64,
    /// The writer this member follows in `term`; empty until it follows one.
    voted_for: String,
    alive: HashMap<String, PeerState>,
    peer_fail: HashMap<String, Instant>,
    peer_fail_streak: HashMap<String, u32>,
    peer_next_probe: HashMap<String, Instant>,
    peer_probing: HashSet<String>,
    current_writer: String,
    writer_synced_term: u64,
}

pub fn parse_peer_addr_overrides(raw: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for item in raw.split([',', ';', '\n']) {
        let item = item.trim();
        if let Some((id, addr)) = item.split_once('@') {
            let id = id.trim();
            let addr = addr.trim();
            if !id.is_empty() && !addr.is_empty() {
                out.insert(id.to_string(), addr.to_string());
            }
        }
    }
    out
}

fn resolve_peer_addr_overrides_from_env(self_node: &str) -> HashMap<String, String> {
    let mut out: HashMap<String, String> =
        crate::zt::consensus_quasar_overrides_from_env(self_node)
            .into_iter()
            .collect();
    if let Ok(raw) = std::env::var("HANZO_HA_PEER_OVERRIDES") {
        for (id, addr) in parse_peer_addr_overrides(&raw) {
            if id != self_node {
                out.insert(id, addr);
            }
        }
    }
    out
}

pub struct QuasarBackend {
    clock: Clock,
    cfg: QuasarConfig,
    membership: StdRwLock<Membership>,
    membership_rev: AtomicI64,
    peer_addr_overrides: HashMap<String, String>,
    store: Arc<MvccStore>,
    bft: Option<Arc<QuasarBftEngine>>,
    transport: Arc<ZapTransport>,
    state: StdRwLock<ClusterState>,
    write_mu: Arc<AsyncMutex<()>>,
    /// Revisions this node has proposed and not yet committed locally.
    inflight: watch::Sender<Option<(i64, i64)>>,
    /// Writes waiting for the next group commit.
    group: StdMutex<Vec<GroupSlot>>,
    group_seq: AtomicU64,
    group_max: std::sync::atomic::AtomicUsize,
    /// Members that took a write and could not commit it, and until when each
    /// is passed over for the role.
    serving: StdMutex<HashMap<String, Serving>>,
    /// Each member's last seen revision and since when it has been behind the
    /// highest one without moving.
    progress: StdMutex<HashMap<String, (i64, Option<Instant>)>>,
    /// The last reason this node could not become a synced writer.
    sync_error: StdMutex<String>,
    sync_failures: AtomicU64,
    /// Serializes every read-decide-persist-install sequence over the term and
    /// the vote, so a promise is on disk before it is visible or acknowledged.
    promise_mu: Arc<AsyncMutex<()>>,
    /// Serializes changes to the store from peers: appends, pushed snapshots,
    /// certified commits and the apply step of a pull. Never held across a call
    /// to another node.
    sync_mu: AsyncMutex<()>,
    /// Coalesces pulls from peers. Held across the pull's network exchange, so
    /// only other pulls ever wait on it.
    pull_mu: AsyncMutex<()>,
    probe_mu: AsyncMutex<()>,
    /// At most one best-effort pull from heartbeat observations.
    probe_repair: StdMutex<Option<JoinHandle<()>>>,
    peer_limits: StdRwLock<HashMap<String, PeerLimits>>,
    forward_slots: Semaphore,
    closed: AtomicBool,
    /// Set when this member's own storage failed. A halted member sends no
    /// heartbeat, answers no peer, claims no quorum and is nobody's writer;
    /// only a restart clears it.
    halted: AtomicBool,
    /// Set when this member's own storage ran out of room. It stands down as a
    /// halted member does, and `recover` clears it once the disk takes writes.
    stalled: AtomicBool,
    stop_notify: Notify,
    expiry_waiting: AtomicBool,
    expiry_writer: Notify,
    bg_tasks: StdMutex<Vec<JoinHandle<()>>>,
}

impl QuasarBackend {
    pub async fn open(cfg: QuasarConfig) -> Result<Arc<Self>, BackendError> {
        let overrides = resolve_peer_addr_overrides_from_env(&cfg.node_id);
        Self::open_with_overrides(cfg, overrides).await
    }

    pub async fn open_with_overrides(
        mut cfg: QuasarConfig,
        peer_addr_overrides: HashMap<String, String>,
    ) -> Result<Arc<Self>, BackendError> {
        // A member acknowledges a write only after it is on stable storage.
        if cfg.is_clustered() {
            cfg.sync_writes = true;
        }
        let bft: Option<Arc<QuasarBftEngine>> = if let Some(bft_cfg) = cfg.bft.clone() {
            if cfg.peers.len() < MIN_BFT_COMMITTEE {
                return Err(BackendError::Internal(format!(
                    "quasar-bft: peer list size {} is below MIN_BFT_COMMITTEE ({MIN_BFT_COMMITTEE})",
                    cfg.peers.len()
                )));
            }
            // Enforce durable commit before ack under Full Quasar BFT.
            cfg.sync_writes = true;
            let bft_dir = cfg.data_dir.clone();
            let engine =
                tokio::task::spawn_blocking(move || QuasarBftEngine::open(&bft_dir, bft_cfg))
                    .await
                    .map_err(|e| BackendError::Internal(format!("quasar-bft open join: {e}")))??;
            cfg.quorum = engine.quorum_count();
            Some(Arc::new(engine))
        } else {
            None
        };

        let data_dir = cfg.data_dir.clone();
        let sync_writes = cfg.sync_writes;
        let store = tokio::task::spawn_blocking(move || MvccStore::open(&data_dir, sync_writes))
            .await
            .map_err(|e| BackendError::Internal(format!("quasar open store join: {e}")))?
            .map_err(|e| BackendError::Internal(format!("quasar open store: {e}")))?;
        if let Some(ref bft_eng) = bft {
            store.set_term(in_range(bft_eng.persisted_term()));
        }
        let (log_term, rev, last_term, compact_rev) = store.meta();
        let now = Instant::now();

        // The term and the vote are read back from disk. A data directory with
        // no state file was written before they were persisted: it starts at
        // the highest term its log has seen, and the file is written now.
        let hard = {
            let dir = cfg.data_dir.clone();
            let seen = in_range(log_term)
                .max(in_range(last_term))
                .max(in_range(bft.as_ref().map_or(0, |b| b.persisted_term())));
            tokio::task::spawn_blocking(move || open_hard_state(&dir, seen))
                .await
                .map_err(|e| BackendError::Internal(format!("quasar open hard state join: {e}")))?
                .map_err(|e| BackendError::Internal(format!("quasar open hard state: {e}")))?
        };
        let term = hard.term;
        store.set_term(term);

        let mut peer_limits = HashMap::new();
        for p in cfg.remote_peers() {
            peer_limits.insert(p.id, PeerLimits::default());
        }

        let mut alive = HashMap::new();
        alive.insert(
            cfg.node_id.clone(),
            PeerState {
                sample: None,
                id: cfg.node_id.clone(),
                addr: cfg.advertise_addr.clone(),
                last_seen: now,
                term,
                revision: rev,
                last_entry_term: last_term,
                compact_revision: compact_rev,
            },
        );

        let transport = ZapTransport::with_peer_tls(cfg.rpc_timeout, cfg.peer_tls.as_ref())
            .map_err(BackendError::Internal)?;
        let listen_addr = cfg.listen_addr.clone();

        // A certified batch is voted once at its height: a different batch
        // cannot take that height after a vote, so a retry must be the same
        // batch. Under BFT every write is its own batch.
        let group_max = if bft.is_some() { 1 } else { GROUP_MAX };

        let bft_quorum = bft.as_ref().map(|e| e.quorum_count());
        let initial_membership = Membership::from_peers(
            cfg.peers.clone(),
            if bft_quorum.is_some() {
                None
            } else {
                Some(cfg.quorum)
            },
            bft_quorum,
        );

        // Placeholder before listener binds if port 0 was requested.
        let backend = Arc::new(Self {
            clock: Clock::open()?,
            cfg: cfg.clone(),
            membership: StdRwLock::new(initial_membership),
            membership_rev: AtomicI64::new(0),
            peer_addr_overrides,
            store,
            bft,
            transport: Arc::clone(&transport),
            state: StdRwLock::new(ClusterState {
                term,
                voted_for: hard.voted_for,
                alive,
                peer_fail: HashMap::new(),
                peer_fail_streak: HashMap::new(),
                peer_next_probe: HashMap::new(),
                peer_probing: HashSet::new(),
                current_writer: String::new(),
                writer_synced_term: 0,
            }),
            write_mu: Arc::new(AsyncMutex::new(())),
            inflight: watch::Sender::new(None),
            group: StdMutex::new(Vec::new()),
            group_seq: AtomicU64::new(0),
            group_max: std::sync::atomic::AtomicUsize::new(group_max),
            serving: StdMutex::new(HashMap::new()),
            progress: StdMutex::new(HashMap::new()),
            sync_error: StdMutex::new(String::new()),
            sync_failures: AtomicU64::new(0),
            promise_mu: Arc::new(AsyncMutex::new(())),
            sync_mu: AsyncMutex::new(()),
            pull_mu: AsyncMutex::new(()),
            probe_mu: AsyncMutex::new(()),
            probe_repair: StdMutex::new(None),
            peer_limits: StdRwLock::new(peer_limits),
            forward_slots: Semaphore::new(MAX_FORWARD_WRITES),
            closed: AtomicBool::new(false),
            halted: AtomicBool::new(false),
            stalled: AtomicBool::new(false),
            stop_notify: Notify::new(),
            expiry_waiting: AtomicBool::new(false),
            expiry_writer: Notify::new(),
            bg_tasks: StdMutex::new(Vec::new()),
        });
        backend.sync_membership_from_store();

        if cfg.is_clustered() && !listen_addr.is_empty() {
            let local = transport
                .start_listener(&listen_addr, Arc::clone(&backend))
                .await
                .map_err(|e| BackendError::Internal(format!("quasar listen {listen_addr}: {e}")))?;
            if cfg.advertise_addr.is_empty() {
                cfg.advertise_addr = local.to_string();
                let mut st = backend.state.write().unwrap();
                if let Some(me) = st.alive.get_mut(&cfg.node_id) {
                    me.addr = cfg.advertise_addr.clone();
                }
            }
        }

        if backend.cfg.is_clustered() {
            let b_hb = Arc::clone(&backend);
            let h = tokio::spawn(async move {
                b_hb.heartbeat_loop().await;
            });
            backend.bg_tasks.lock().unwrap().push(h);
        } else {
            let h = tokio::spawn(Self::room_loop(
                Arc::downgrade(&backend),
                backend.cfg.heartbeat_interval,
            ));
            backend.bg_tasks.lock().unwrap().push(h);
        }

        Ok(backend)
    }

    pub fn store(&self) -> &Arc<MvccStore> {
        &self.store
    }

    pub fn bft(&self) -> Option<&Arc<QuasarBftEngine>> {
        self.bft.as_ref()
    }

    /// Makes `term` durable in the BFT journal, and judges a failure as the
    /// term file's is judged. A term that did not reach the journal leaves the
    /// journal as it was, so a disk out of room stands the member down until
    /// room returns; any other failure, or a journal already broken by a vote
    /// that may not have reached it, halts the member for good.
    async fn persist_bft_term_if_needed(&self, term: u64) -> Result<(), BackendError> {
        let Some(ref bft) = self.bft else {
            return Ok(());
        };
        let bft = Arc::clone(bft);
        match tokio::task::spawn_blocking(move || bft.persist_term(term)).await {
            Ok(persisted) => self.judge_bft_persist(term, persisted),
            Err(e) => {
                self.halt(&format!("persist bft term {term}: {e}"));
                Err(BackendError::Internal(format!(
                    "quasar-bft persist_term join: {e}"
                )))
            }
        }
    }

    fn judge_bft_persist(
        &self,
        term: u64,
        persisted: Result<(), BftError>,
    ) -> Result<(), BackendError> {
        match persisted {
            Ok(()) => Ok(()),
            Err(BftError::NotDurable(e)) => {
                self.storage_failed(&e, &format!("persist bft term {term}: {e}"));
                Err(BackendError::from(BftError::NotDurable(e)))
            }
            Err(e) => {
                self.halt(&format!("persist bft term {term}: {e}"));
                Err(BackendError::from(e))
            }
        }
    }

    pub fn bound_peer_addr(&self) -> Option<SocketAddr> {
        *self.transport.bound_addr.lock().unwrap()
    }

    pub fn peer_tls_enabled(&self) -> bool {
        self.transport.tls_enabled()
    }

    /// True while this member's own storage has failed: its log, or the file
    /// that holds its term. A broken disk is sticky until restart; one that ran
    /// out of room clears when `recover` finds room again.
    fn halted(&self) -> bool {
        if self.halted.load(Ordering::Acquire) {
            return true;
        }
        match self.store.fault() {
            Some(Fault::Broken) => {
                self.halt("the log could not be written");
                true
            }
            Some(Fault::Full) => true,
            None => self.stalled.load(Ordering::Acquire),
        }
    }

    fn halt(&self, why: &str) {
        if !self.halted.swap(true, Ordering::AcqRel) {
            crate::proc::rate_limited_eprintln(
                "quasar.halted",
                &format!(
                    "quasar[{}]: storage failed, member halted: {why}",
                    self.cfg.node_id
                ),
            );
        }
    }

    /// Stands this member down for a write its own disk refused: out of room
    /// recovers, anything else is a halt.
    fn storage_failed(&self, e: &io::Error, why: &str) {
        match hardstate::fault_of(e) {
            None => {}
            Some(Fault::Broken) => self.halt(why),
            Some(Fault::Full) => {
                if !self.stalled.swap(true, Ordering::AcqRel) {
                    crate::proc::rate_limited_eprintln(
                        "quasar.stalled",
                        &format!(
                            "quasar[{}]: out of room, member stood down: {why}",
                            self.cfg.node_id
                        ),
                    );
                }
            }
        }
    }

    /// True while the member waits for room on its disk.
    fn out_of_room(&self) -> bool {
        self.store.fault() == Some(Fault::Full) || self.stalled.load(Ordering::Acquire)
    }

    /// Rejoins after running out of room, with no restart. The log reopens and
    /// must hold every entry this member acknowledged, and a mebibyte must fit
    /// on the disk. A write that was in flight may have reached some peers, so
    /// the next write catches up before it claims a term. A member whose disk
    /// is broken stays down. This is the only way back: the store refuses every
    /// write until then. As with a promise, the lock goes along to the disk.
    async fn recover(self: &Arc<Self>) {
        if self.halted.load(Ordering::Acquire) {
            return;
        }
        let held = Arc::clone(&self.promise_mu).lock_owned().await;
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        let store = Arc::clone(&self.store);
        let dir = self.cfg.data_dir.clone();
        let outcome = tokio::task::spawn_blocking(move || {
            (store.recover().and_then(|()| hardstate::room(&dir)), held)
        })
        .await;
        match outcome.map(|(done, _held)| done) {
            Ok(Ok(())) => {
                self.stalled.store(false, Ordering::Release);
                self.state.write().unwrap().writer_synced_term = 0;
            }
            Ok(Err(e)) => self.storage_failed(&e, &format!("recovery: {e}")),
            Err(e) => self.halt(&format!("recovery panicked: {e}")),
        }
    }

    /// What a halted member says to a peer: a refusal no peer counts as a
    /// heartbeat, an acknowledgement or a read answer. A forwarded write is
    /// handed back as "no leader" so its sender retries elsewhere.
    fn halted_reply(&self, req: &ZapFrame) -> ZapFrame {
        if req.msg_type == MSG_FORWARD_WRITE_REQ {
            let (code, msg) = error_to_code(Some(&BackendError::NoLeader));
            return ZapFrame {
                msg_type: MSG_FORWARD_WRITE_RESP,
                flags: 0,
                req_id: req.req_id,
                payload: encode_forward_write_resp(&ForwardWriteResp {
                    err_code: code,
                    err_msg: msg,
                    ..Default::default()
                }),
            };
        }
        refusal("quasar: member halted")
    }

    fn resolve_peer_addr(&self, id: &str, configured: &str) -> String {
        if id != self.cfg.node_id {
            if let Some(ov) = self.peer_addr_overrides.get(id) {
                return ov.clone();
            }
        }
        configured.to_string()
    }

    /// Live peer list (reflects runtime `reconfigure_members` scaling and local ZT dial overrides).
    fn peers(&self) -> Vec<PeerInfo> {
        self.membership
            .read()
            .unwrap()
            .peers
            .iter()
            .map(|p| PeerInfo {
                id: p.id.clone(),
                addr: self.resolve_peer_addr(&p.id, &p.addr),
            })
            .collect()
    }

    fn member_ids(&self) -> Vec<String> {
        self.membership
            .read()
            .unwrap()
            .peers
            .iter()
            .map(|p| p.id.clone())
            .collect()
    }

    fn remote_peers(&self) -> Vec<PeerInfo> {
        self.membership
            .read()
            .unwrap()
            .peers
            .iter()
            .filter(|p| p.id != self.cfg.node_id)
            .map(|p| PeerInfo {
                id: p.id.clone(),
                addr: self.resolve_peer_addr(&p.id, &p.addr),
            })
            .collect()
    }

    fn peer_addr(&self, id: &str) -> Option<String> {
        self.membership
            .read()
            .unwrap()
            .peers
            .iter()
            .find(|p| p.id == id)
            .map(|p| self.resolve_peer_addr(&p.id, &p.addr))
    }

    fn quorum(&self) -> usize {
        self.membership.read().unwrap().quorum
    }

    fn is_clustered(&self) -> bool {
        self.membership.read().unwrap().peers.len() > 1 || !self.cfg.listen_addr.is_empty()
    }

    fn apply_membership_local(&self, mut peers: Vec<PeerInfo>, rev: i64) -> (Vec<String>, usize) {
        peers.sort_by(|a, b| a.id.cmp(&b.id));
        let bft_quorum = self.membership.read().unwrap().bft_quorum;
        let next = Membership::from_peers(peers, None, bft_quorum);
        let ids: Vec<String> = next.peers.iter().map(|p| p.id.clone()).collect();
        let quorum = next.quorum;
        let id_set: HashSet<String> = ids.iter().cloned().collect();

        {
            let mut sems = self.peer_limits.write().unwrap();
            for p in &next.peers {
                if p.id != self.cfg.node_id {
                    sems.entry(p.id.clone()).or_default();
                }
            }
            sems.retain(|id, limits| {
                if id_set.contains(id) {
                    return true;
                }
                limits.reads.close();
                false
            });
        }
        {
            let mut st = self.state.write().unwrap();
            st.alive
                .retain(|id, _| id == &self.cfg.node_id || id_set.contains(id));
            st.peer_fail.retain(|id, _| id_set.contains(id));
            st.peer_fail_streak.retain(|id, _| id_set.contains(id));
            st.peer_next_probe.retain(|id, _| id_set.contains(id));
        }
        *self.membership.write().unwrap() = next;
        if rev > 0 {
            self.membership_rev.store(rev, Ordering::Release);
        }
        (ids, quorum)
    }

    /// Adopts consensus-committed dynamic membership (`/hanzo/ha/cluster/members`)
    /// whenever the replicated store has a newer revision.
    fn sync_membership_from_store(&self) {
        let Ok((_, Some(kv))) = self.store.get(HA_CLUSTER_MEMBERS_KEY, 0, false) else {
            return;
        };
        if kv.mod_revision <= self.membership_rev.load(Ordering::Acquire) {
            return;
        }
        let Ok(peers) = serde_json::from_slice::<Vec<PeerInfo>>(&kv.value) else {
            return;
        };
        if peers.is_empty() {
            return;
        }
        let (ids, q) = self.apply_membership_local(peers, kv.mod_revision);
        crate::proc::rate_limited_eprintln(
            "quasar.membership_updated",
            &format!(
                "quasar[{}]: adopted dynamic membership rev={} members={:?} majority_quorum={}",
                self.cfg.node_id, kv.mod_revision, ids, q
            ),
        );
    }

    /// A configured member. Only configured members are heard: a frame naming
    /// anyone else is dropped before it can change liveness, the writer or a
    /// term.
    fn is_member(&self, id: &str) -> bool {
        self.membership
            .read()
            .unwrap()
            .peers
            .iter()
            .any(|p| p.id == id)
    }

    /// A configured member other than this node: the only kind that may write
    /// to it.
    fn is_remote_member(&self, id: &str) -> bool {
        id != self.cfg.node_id && self.is_member(id)
    }

    fn update_self_alive_locked(&self, st: &mut ClusterState) {
        let (term, rev, last_term, compact_rev) = self.store.meta();
        if term > st.term {
            st.term = term;
        }
        st.alive.insert(
            self.cfg.node_id.clone(),
            PeerState {
                sample: None,
                id: self.cfg.node_id.clone(),
                addr: self.cfg.advertise_addr.clone(),
                last_seen: Instant::now(),
                term: st.term,
                revision: rev,
                last_entry_term: last_term,
                compact_revision: compact_rev,
            },
        );
    }

    fn live_ids(&self, st: &ClusterState, now: Instant) -> Vec<String> {
        let mut ids: Vec<String> = st
            .alive
            .iter()
            .filter(|(id, ps)| {
                *id == &self.cfg.node_id
                    || now.duration_since(ps.last_seen) <= self.cfg.lease_timeout
            })
            .map(|(id, _)| id.clone())
            .collect();
        if ids.is_empty() {
            ids.push(self.cfg.node_id.clone());
        }
        ids.sort();
        ids
    }

    pub fn cluster_role(&self) -> (bool, String, String, u64, Vec<String>) {
        if !self.is_clustered() {
            let (t, _, _, _) = self.store.meta();
            return (
                true,
                self.cfg.node_id.clone(),
                String::new(),
                t,
                vec![self.cfg.node_id.clone()],
            );
        }
        if self.halted() {
            let term = self.state.read().unwrap().term;
            return (false, String::new(), String::new(), term, Vec::new());
        }
        let st = self.state.read().unwrap();
        let now = Instant::now();
        let ids = self.live_ids(&st, now);
        let writer_id = self.electable(&st, &ids, now)[0].clone();
        let writer_addr = st
            .alive
            .get(&writer_id)
            .map(|p| p.addr.clone())
            .filter(|a| !a.is_empty())
            .or_else(|| self.peer_addr(&writer_id))
            .unwrap_or_default();
        let has_quorum = ids.len() >= self.quorum();
        (has_quorum, writer_id, writer_addr, st.term, ids)
    }

    /// Records that `writer` spoke at `term`, so reads and catch-up know where
    /// to find it. Liveness only; the promise is made by `follow`.
    fn note_writer(&self, writer: &str, term: u64) {
        if !self.is_remote_member(writer) {
            return;
        }
        let mut st = self.state.write().unwrap();
        let term = if term <= hardstate::reach(st.term) {
            term
        } else {
            0
        };
        let fallback_addr = self.peer_addr(writer).unwrap_or_default();
        let entry = st
            .alive
            .entry(writer.to_string())
            .or_insert_with(|| PeerState {
                sample: None,
                id: writer.to_string(),
                addr: fallback_addr.clone(),
                last_seen: Instant::now(),
                term,
                revision: 0,
                last_entry_term: 0,
                compact_revision: 0,
            });
        if entry.addr.is_empty() {
            entry.addr = fallback_addr;
        }
        entry.last_seen = Instant::now();
        if term > entry.term {
            entry.term = term;
        }
    }

    /// Raises the in-memory term to `term` and forgets the vote. A higher term
    /// heard from a peer is a hint, not a promise: it fences stale writers until
    /// the next restart and is not written to disk. A term is promised, and
    /// written, only where this node acknowledges a writer (`follow`) or claims
    /// the term itself (`claim_term`). Returns whether the term rose.
    fn learn_locked(&self, st: &mut ClusterState, term: u64) -> bool {
        if term <= st.term || term > hardstate::reach(st.term) {
            return false;
        }
        st.term = term;
        st.voted_for.clear();
        self.store.set_term(term);
        true
    }

    /// Writes `(term, voted_for)` to disk and only then makes it visible.
    /// `held` is the lock of `promise_mu`. The write takes it along, so that it stays locked until
    /// the write is over even when the caller has gone away: two writes at once would trip over
    /// each other's file, and a late one would put an older term back. On error nothing has changed.
    async fn install_promise(
        &self,
        held: OwnedMutexGuard<()>,
        term: u64,
        voted_for: &str,
    ) -> Result<(), BackendError> {
        let started = Instant::now();
        let dir = self.cfg.data_dir.clone();
        let hs = HardState {
            term,
            voted_for: voted_for.to_string(),
        };
        let (saved, _held) =
            tokio::task::spawn_blocking(move || (hardstate::save(&dir, &hs), held))
                .await
                .map_err(|e| BackendError::Internal(format!("quasar persist term join: {e}")))?;
        saved.map_err(|e| {
            if e.kind() != io::ErrorKind::InvalidInput {
                self.storage_failed(&e, &format!("persist term {term}: {e}"));
            }
            BackendError::Internal(format!("quasar persist term {term}: {e}"))
        })?;
        self.persist_bft_term_if_needed(term).await?;
        if started.elapsed() > self.cfg.heartbeat_interval {
            crate::proc::rate_limited_eprintln(
                "quasar.slow_promise",
                &format!(
                    "quasar[{}]: durable write is slow: term {term} took {:?}",
                    self.cfg.node_id,
                    started.elapsed()
                ),
            );
        }
        let mut st = self.state.write().unwrap();
        if term >= st.term {
            st.term = term;
            st.voted_for = voted_for.to_string();
        }
        self.store.set_term(term);
        Ok(())
    }

    /// The lock a promise is made under, for a member that may still make one.
    async fn promise(&self) -> Result<OwnedMutexGuard<()>, BackendError> {
        let held = Arc::clone(&self.promise_mu).lock_owned().await;
        if self.closed.load(Ordering::Acquire) {
            return Err(BackendError::Internal("quasar: member stopped".into()));
        }
        if self.halted() {
            return Err(BackendError::Internal("quasar: member halted".into()));
        }
        Ok(held)
    }

    /// Joins `term` behind `writer`, durably, before the caller acknowledges
    /// anything from it. A lower term is refused. At the same term a different
    /// writer moves the vote: terms are partitioned by member (`next_term`), so
    /// two writers do not share one, and a replica that kept the vote of a
    /// writer that lost would otherwise refuse the one that won. What keeps two
    /// writers from both committing a revision is the replica's own log, which
    /// refuses a second entry for a revision it already holds.
    async fn follow(&self, term: u64, writer: Option<&str>) -> Result<Grant, BackendError> {
        let promise = self.promise().await?;
        let (cur, voted) = {
            let st = self.state.read().unwrap();
            (st.term, st.voted_for.clone())
        };
        if term < cur {
            return Ok(Grant::Stale(cur));
        }
        if term > hardstate::reach(cur) {
            return Err(BackendError::Internal(format!(
                "quasar: term {term} is out of reach of term {cur}"
            )));
        }
        let vote = writer.unwrap_or(if term == cur { voted.as_str() } else { "" });
        if term > cur || vote != voted {
            self.install_promise(promise, term, vote).await?;
        }
        Ok(Grant::Granted(term))
    }

    /// Claims `term` for this node as the writer, durably. The term must be
    /// above every term this node has joined; if another term was joined in the
    /// meantime the claim fails and the caller starts over.
    async fn claim_term(&self, term: u64) -> Result<u64, BackendError> {
        let promise = self.promise().await?;
        if term <= self.state.read().unwrap().term {
            return Err(BackendError::NoLeader);
        }
        if term > MAX_TERM {
            return Err(BackendError::Internal(format!(
                "quasar: term {term} is past the ceiling"
            )));
        }
        self.install_promise(promise, term, &self.cfg.node_id)
            .await?;
        Ok(term)
    }

    /// True when a majority of members report the same last entry as `ps`.
    /// At one revision with differing tails, the tail a majority holds is the
    /// committed one. A higher term alone proves nothing: a rival writer's
    /// entry that no majority accepted carries a higher term too, and adopting
    /// it would erase an entry that was acknowledged.
    fn tail_supported(&self, st: &ClusterState, ps: &PeerState, now: Instant) -> bool {
        st.alive
            .values()
            .filter(|q| {
                q.revision == ps.revision
                    && q.last_entry_term == ps.last_entry_term
                    && (q.id == self.cfg.node_id
                        || now.duration_since(q.last_seen) <= self.cfg.lease_timeout)
            })
            .count()
            >= self.quorum()
    }

    /// The members the group will elect writer from. A member is passed over
    /// when it was handed writes and did not commit them (see `depose`), or
    /// when it has stayed behind another member's revision, without its own
    /// moving, for a lease timeout: it cannot serve what it has not applied,
    /// and being alive and lowest-id must not hold the group. A heartbeat that
    /// has not yet reported a commit does not count as staying behind. Both
    /// end when the member moves again. If every member is passed over, all stay electable so the
    /// group is never left leaderless.
    fn electable(&self, st: &ClusterState, ids: &[String], now: Instant) -> Vec<String> {
        let rev = |id: &String| {
            if *id == self.cfg.node_id {
                self.store.current_revision()
            } else {
                st.alive.get(id).map_or(0, |p| p.revision)
            }
        };
        let top = ids.iter().map(rev).max().unwrap_or(0);
        let serving = self.serving.lock().unwrap();
        let mut moved = self.progress.lock().unwrap();
        moved.retain(|id, _| ids.contains(id));
        for id in ids {
            let r = rev(id);
            let e = moved.entry(id.clone()).or_insert((r, None));
            if r >= top || e.0 != r {
                e.1 = None;
            }
            if r < top && e.1.is_none() {
                e.1 = Some(now);
            }
            e.0 = r;
        }
        let ok: Vec<String> = ids
            .iter()
            .filter(|id| {
                serving
                    .get(*id)
                    .and_then(|s| s.until)
                    .is_none_or(|u| now >= u)
            })
            .filter(|id| {
                moved[*id]
                    .1
                    .is_none_or(|t| now.duration_since(t) <= self.cfg.lease_timeout)
            })
            .cloned()
            .collect();
        if ok.is_empty() {
            ids.to_vec()
        } else {
            ok
        }
    }

    /// A write handed to `id` did not commit. A member whose writes keep
    /// failing for a lease timeout is passed over for the role: one that can
    /// be heard but cannot commit (a half-open link, a stalled disk) must not
    /// hold the group by being alive and lowest-id. A shorter run is a change
    /// of writer, which members see at different moments, and is left to
    /// settle. The pause starts at a lease timeout and doubles with each
    /// further failure up to eight, so a member that stays broken is tried
    /// less often. Its next success restores it.
    fn depose(&self, id: &str) {
        let now = Instant::now();
        let mut m = self.serving.lock().unwrap();
        let e = m.entry(id.to_string()).or_insert(Serving {
            failures: 0,
            since: now,
            until: None,
        });
        if e.failures == 0 {
            e.since = now;
        }
        e.failures = e.failures.saturating_add(1);
        if e.failures >= 2
            && now.duration_since(e.since) >= self.cfg.lease_timeout
            && e.until.is_none_or(|u| now >= u)
        {
            let pause = self.cfg.lease_timeout * (1 << (e.failures - 2).min(3));
            e.until = Some(now + pause);
            eprintln!(
                "quasar {}: {id} passed over as writer for {:?}: {} writes in {:?} did not commit",
                self.cfg.node_id,
                pause,
                e.failures,
                now.duration_since(e.since)
            );
        }
    }

    fn served(&self, id: &str) {
        self.serving.lock().unwrap().remove(id);
    }

    /// Records why this node could not become a synced writer, so the reason is
    /// readable from the health endpoint and the metrics.
    fn note_sync(&self, reason: Option<String>) {
        match reason {
            Some(r) => {
                self.sync_failures.fetch_add(1, Ordering::Relaxed);
                let mut cur = self.sync_error.lock().unwrap();
                if *cur != r {
                    crate::proc::rate_limited_eprintln(
                        "quasar.sync_refused",
                        &format!("quasar {}: {r}", self.cfg.node_id),
                    );
                }
                *cur = r;
            }
            None => self.sync_error.lock().unwrap().clear(),
        }
    }

    /// The next term this node may claim above `seen`. Terms are partitioned
    /// by member: a node only ever claims a term congruent to its own index
    /// modulo the member count. Two writers therefore never share a term, so
    /// two entries for one revision always differ in term and a replica keeps
    /// exactly one of them (see `MvccStore::conflicts_with_log`).
    fn next_term(&self, seen: u64) -> u64 {
        let mut ids: Vec<String> = self.member_ids();
        if !ids.iter().any(|i| i == &self.cfg.node_id) {
            ids.push(self.cfg.node_id.clone());
        }
        ids.sort_unstable();
        let n = ids.len() as u64;
        let idx = ids.iter().position(|i| i == &self.cfg.node_id).unwrap_or(0) as u64;
        let t = seen.saturating_add(1);
        t.checked_add((idx + n - t % n) % n).unwrap_or(u64::MAX)
    }

    fn is_peer_alive(&self, id: &str) -> bool {
        let st = self.state.read().unwrap();
        st.alive
            .get(id)
            .is_some_and(|ps| ps.last_seen.elapsed() <= self.cfg.lease_timeout)
    }

    fn mark_peer_failed(&self, id: &str) {
        let now = Instant::now();
        let mut st = self.state.write().unwrap();
        st.peer_fail.insert(id.to_string(), now);
        let streak = {
            let e = st.peer_fail_streak.entry(id.to_string()).or_insert(0);
            *e = e.saturating_add(1);
            *e
        };
        let shift = (streak.saturating_sub(1)).min(5);
        let base_ms = self.cfg.heartbeat_interval.as_millis().max(50) as u64;
        let cap_ms = self
            .cfg
            .lease_timeout
            .min(Duration::from_secs(10))
            .as_millis()
            .max(base_ms as u128) as u64;
        let exp_ms = base_ms.saturating_mul(1u64 << shift).min(cap_ms);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos() as u64)
            .unwrap_or(0);
        let hash = id.bytes().fold(
            nanos ^ (streak as u64).wrapping_mul(0x9e3779b9),
            |acc, b| acc.wrapping_mul(31).wrapping_add(b as u64),
        );
        let jitter_range = (exp_ms / 5).max(1);
        let jittered = exp_ms
            .saturating_sub(jitter_range / 2)
            .saturating_add(hash % jitter_range);
        st.peer_next_probe
            .insert(id.to_string(), now + Duration::from_millis(jittered));
    }

    fn clear_peer_failed(&self, id: &str) {
        let mut st = self.state.write().unwrap();
        st.peer_fail.remove(id);
        st.peer_fail_streak.remove(id);
        st.peer_next_probe.remove(id);
    }

    fn is_peer_failing(&self, id: &str) -> bool {
        let st = self.state.read().unwrap();
        let Some(&fail_at) = st.peer_fail.get(id) else {
            return false;
        };
        match st.alive.get(id) {
            None => true,
            Some(ps) => ps.last_seen <= fail_at,
        }
    }

    fn peer_probe_due(&self, id: &str, now: Instant) -> bool {
        let st = self.state.read().unwrap();
        st.peer_next_probe.get(id).is_none_or(|&next| now >= next)
    }

    async fn ingest_heartbeat(&self, msg: HeartbeatMsg) {
        if !self.is_remote_member(&msg.node_id) {
            return;
        }
        // A member is found where the configuration puts it, never where a
        // frame says it is.
        let addr = self.peer_addr(&msg.node_id).unwrap_or_default();
        let raised_term = {
            let mut st = self.state.write().unwrap();
            // A term out of reach of ours is not believed: it is neither
            // learned nor counted when a writer picks the term it will claim.
            let msg_term = if msg.term <= hardstate::reach(st.term) {
                msg.term
            } else {
                0
            };
            let raised = self.learn_locked(&mut st, msg_term).then_some(msg_term);
            st.alive.insert(
                msg.node_id.clone(),
                PeerState {
                    sample: msg.clock,
                    id: msg.node_id.clone(),
                    addr,
                    last_seen: Instant::now(),
                    term: msg_term,
                    revision: msg.revision,
                    last_entry_term: msg.last_entry_term,
                    compact_revision: msg.compact_revision,
                },
            );
            st.peer_fail.remove(&msg.node_id);
            st.peer_fail_streak.remove(&msg.node_id);
            st.peer_next_probe.remove(&msg.node_id);
            raised
        };
        if let Some(t) = raised_term {
            let _ = self.persist_bft_term_if_needed(t).await;
        }
    }

    /// A member alone sends no heartbeats. This is what it needs of that loop,
    /// for as long as somebody holds the member.
    async fn room_loop(member: Weak<Self>, every: Duration) {
        let period = every.max(IDLE_HEARTBEAT_FLOOR);
        loop {
            tokio::time::sleep(period).await;
            let Some(me) = member.upgrade() else { return };
            if me.closed.load(Ordering::Acquire) {
                return;
            }
            if me.out_of_room() {
                me.recover().await;
            }
        }
    }

    async fn heartbeat_loop(self: Arc<Self>) {
        self.probe_peers().await;
        let hb_period =
            effective_heartbeat_interval(self.cfg.heartbeat_interval, self.cfg.lease_timeout);
        let mut interval = tokio::time::interval(hb_period);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        const AUTO_COMPACT_RETAIN_REVS: i64 = 8_192;
        let compact_in_flight = Arc::new(AtomicBool::new(false));
        let mut last_compact_check = Instant::now();
        let mut last_pool_evict = Instant::now();
        loop {
            tokio::select! {
                _ = self.stop_notify.notified() => return,
                _ = interval.tick() => {
                    if self.closed.load(Ordering::Acquire) {
                        return;
                    }
                    if self.out_of_room() {
                        self.recover().await;
                    }
                    self.sync_membership_from_store();
                    self.probe_peers().await;
                    if last_pool_evict.elapsed() >= POOL_EVICT_INTERVAL {
                        last_pool_evict = Instant::now();
                        self.transport.evict_idle_pools();
                    }
                    if last_compact_check.elapsed() >= Duration::from_secs(30) {
                        last_compact_check = Instant::now();
                        let target_rev = {
                            let st = self.state.read().unwrap();
                            let is_writer = !self.is_clustered()
                                || st.current_writer == self.cfg.node_id;
                            let (_, local_rev, _, local_compact) = self.store.meta();
                            if is_writer
                                && local_rev - local_compact > AUTO_COMPACT_RETAIN_REVS * 2
                            {
                                Some(local_rev - AUTO_COMPACT_RETAIN_REVS)
                            } else {
                                None
                            }
                        };
                        if let Some(target) = target_rev {
                            if !compact_in_flight.swap(true, Ordering::AcqRel) {
                                let me = Arc::clone(&self);
                                let flag = Arc::clone(&compact_in_flight);
                                tokio::spawn(async move {
                                    let _ = me.compact_inner(target, false).await;
                                    flag.store(false, Ordering::Release);
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    pub async fn probe_peers(self: &Arc<Self>) {
        self.probe_before(None).await;
    }

    async fn probe_before(self: &Arc<Self>, deadline: Admission) {
        // Only the wait to start is cancellable. A probe may persist a promise.
        let Ok(_probe_guard) = acquire_before(deadline, self.probe_mu.lock()).await else {
            return;
        };
        if self.closed.load(Ordering::Acquire) || self.halted() {
            return;
        }

        let payload = {
            let mut st = self.state.write().unwrap();
            self.update_self_alive_locked(&mut st);
            let (_, local_rev, local_last_term, local_compact) = self.store.meta();
            encode_heartbeat(&HeartbeatMsg {
                node_id: self.cfg.node_id.clone(),
                clock: Some(self.clock.stamp()),
                addr: self.cfg.advertise_addr.clone(),
                term: st.term,
                revision: local_rev,
                last_entry_term: local_last_term,
                compact_revision: local_compact,
                writer_id: st.current_writer.clone(),
                alive_count: st.alive.len() as u32,
            })
        };

        let remotes = self.remote_peers();
        let mut probe_timeout = self.cfg.heartbeat_interval * 4;
        let max_probe = self.cfg.lease_timeout / 3;
        if !max_probe.is_zero() && probe_timeout > max_probe {
            probe_timeout = max_probe;
        }
        if probe_timeout > self.cfg.rpc_timeout {
            probe_timeout = self.cfg.rpc_timeout;
        }
        if probe_timeout < Duration::from_millis(100) {
            probe_timeout = Duration::from_millis(100).min(self.cfg.lease_timeout);
        }
        let bg_fail_timeout = probe_timeout.min(Duration::from_millis(500));

        let now_probe = Instant::now();
        let mut sync_peers = Vec::new();
        let mut bg_peers = Vec::new();
        for p in &remotes {
            if self.is_peer_failing(&p.id) {
                if self.peer_probe_due(&p.id, now_probe) {
                    bg_peers.push(p.clone());
                }
            } else {
                sync_peers.push(p.clone());
            }
        }
        let quorum_needed = self.quorum();
        if sync_peers.len() + 1 < quorum_needed {
            sync_peers.extend(bg_peers.drain(..));
        }

        for peer in bg_peers {
            let should_spawn = {
                let mut st = self.state.write().unwrap();
                st.peer_probing.insert(peer.id.clone())
            };
            if should_spawn {
                let this = Arc::clone(self);
                let pl = payload.clone();
                tokio::spawn(async move {
                    this.probe_one(&peer, pl, bg_fail_timeout).await;
                    let mut st = this.state.write().unwrap();
                    st.peer_probing.remove(&peer.id);
                });
            }
        }

        let mut handles = Vec::with_capacity(sync_peers.len());
        for peer in sync_peers {
            let this = Arc::clone(self);
            let pl = payload.clone();
            handles.push(tokio::spawn(async move {
                this.probe_one(&peer, pl, probe_timeout).await;
            }));
        }
        for h in handles {
            let _ = h.await;
        }

        let (best_peer, raised_term): (Option<(PeerState, bool)>, Option<u64>) = {
            let mut st = self.state.write().unwrap();
            self.update_self_alive_locked(&mut st);
            let now = Instant::now();
            let (_, cur_rev, cur_last_term, _) = self.store.meta();
            let mut alive_ids = Vec::new();
            let mut max_term = st.term;
            let mut best: Option<PeerState> = None;

            for (id, ps) in &st.alive {
                if id != &self.cfg.node_id
                    && now.duration_since(ps.last_seen) > self.cfg.lease_timeout
                {
                    continue;
                }
                alive_ids.push(id.clone());
                if ps.term > max_term {
                    max_term = ps.term;
                }
                if id != &self.cfg.node_id {
                    let ahead = ps.revision > cur_rev
                        || (ps.revision == cur_rev
                            && ps.term > st.term
                            && ps.last_entry_term != cur_last_term
                            && self.tail_supported(&st, ps, now));
                    if ahead
                        && best.as_ref().is_none_or(|b| {
                            ps.revision > b.revision
                                || (ps.revision == b.revision && ps.term > b.term)
                        })
                    {
                        best = Some(ps.clone());
                    }
                }
            }
            alive_ids.sort();
            let new_writer = alive_ids
                .first()
                .cloned()
                .unwrap_or_else(|| self.cfg.node_id.clone());
            let quorum_needed = self.quorum();
            let raised = if new_writer != st.current_writer {
                crate::proc::rate_limited_eprintln(
                    "quasar.writer_changed",
                    &format!(
                        "quasar[{}]: writer changed {:?} -> {:?} (alive={:?} quorum={})",
                        self.cfg.node_id, st.current_writer, new_writer, alive_ids, quorum_needed
                    ),
                );
                st.current_writer = new_writer.clone();
                (new_writer == self.cfg.node_id && alive_ids.len() >= quorum_needed)
                    .then(|| self.next_term(max_term))
            } else {
                None
            };
            (
                best.map(|bp| {
                    let force_snap = bp.revision == cur_rev && bp.last_entry_term != cur_last_term;
                    (bp, force_snap)
                }),
                raised,
            )
        };

        if let Some(t) = raised_term {
            // The claim is on disk before any append carries the term. If it
            // fails, `ensure_writer_synced` claims again before the next write.
            if self.claim_term(t).await.is_ok() {
                self.state.write().unwrap().writer_synced_term = 0;
            }
        }

        if let Some((bp, force_snap)) = best_peer {
            if !self.writing(bp.revision) {
                self.schedule_repair(bp, force_snap);
            }
        }
        // A follower with overdue leases sleeps until the existing consensus
        // round reports this replica as a writer with quorum.
        if self.expiry_waiting.load(Ordering::Acquire) {
            let (quorum, writer, ..) = self.cluster_role();
            if quorum && writer == self.cfg.node_id {
                self.expiry_waiting.store(false, Ordering::Release);
                self.expiry_writer.notify_one();
            }
        }
    }

    // A snapshot can outlast the peer lease. Neither the heartbeat loop nor
    // another caller of probe_peers should wait for it. The writer and read
    // barriers still await their own required catch-up under pull_mu.
    fn schedule_repair(self: &Arc<Self>, peer: PeerState, force_snapshot: bool) {
        let mut slot = self.probe_repair.lock().unwrap();
        if self.closed.load(Ordering::Acquire) || slot.as_ref().is_some_and(|t| !t.is_finished()) {
            return;
        }
        let this = Arc::clone(self);
        *slot = Some(tokio::spawn(async move {
            let _ = this.catch_up_peer(&peer, force_snapshot).await;
        }));
    }

    async fn probe_one(&self, peer: &PeerInfo, payload: Vec<u8>, timeout: Duration) {
        match self
            .transport
            .call(&peer.addr, MSG_HEARTBEAT_REQ, payload, timeout)
            .await
        {
            Ok(resp_frame) if resp_frame.msg_type == MSG_HEARTBEAT_RESP => {
                // The member dialed is the member that answers.
                if let Ok(resp) = decode_heartbeat(&resp_frame.payload) {
                    if resp.node_id == peer.id {
                        self.ingest_heartbeat(resp).await;
                        return;
                    }
                }
            }
            _ => {}
        }
        self.mark_peer_failed(&peer.id);
    }

    fn check_peer(&self, peer: &PeerState) -> Result<(), BackendError> {
        if self.closed.load(Ordering::Acquire)
            || self.halted()
            || peer.addr.is_empty()
            || self.peer_addr(&peer.id).as_deref() != Some(peer.addr.as_str())
        {
            return Err(BackendError::NoLeader);
        }
        Ok(())
    }

    // Only a lock wait or a network exchange may be cancelled. Register
    // before checking closed so shutdown cannot miss a waiter. Revalidate
    // the heartbeat's peer after each wait, including entry to sync_mu.
    async fn peer_wait<T>(
        &self,
        peer: Option<&PeerState>,
        wait: impl std::future::Future<Output = T>,
    ) -> Result<T, BackendError> {
        let Some(peer) = peer else {
            return Ok(wait.await);
        };
        let stopped = self.stop_notify.notified();
        self.check_peer(peer)?;
        let result = tokio::select! {
            _ = stopped => return Err(BackendError::NoLeader),
            result = wait => result,
        };
        self.check_peer(peer)?;
        Ok(result)
    }

    async fn catch_up_peer(
        &self,
        peer: &PeerState,
        force_snapshot: bool,
    ) -> Result<(), BackendError> {
        let guard = self.peer_wait(Some(peer), self.pull_mu.lock()).await?;
        self.pull_locked(
            guard,
            &peer.addr,
            peer.revision,
            force_snapshot,
            Pull::Heartbeat(peer),
        )
        .await
    }

    /// Pulls what this node lacks from `peer_addr`. The exchange with the peer
    /// holds no lock that incoming appends need: only the apply step takes
    /// `sync_mu`, so a peer that stops answering stalls this pull and nothing
    /// else.
    async fn catch_up_from(
        &self,
        peer_addr: &str,
        min_rev: i64,
        force_snapshot: bool,
    ) -> Result<(), BackendError> {
        if peer_addr.is_empty() {
            return Ok(());
        }
        self.pull_locked(
            self.pull_mu.lock().await,
            peer_addr,
            min_rev,
            force_snapshot,
            Pull::Recovery,
        )
        .await
    }

    // A read-index response can come from any member. The writer we must
    // still be following is the local durable vote, not necessarily that peer.
    fn read_follower(&self) -> Option<(String, u64)> {
        let (quorum, writer, _, term, _) = self.cluster_role();
        let st = self.state.read().unwrap();
        (quorum
            && !self.closed.load(Ordering::Acquire)
            && writer != self.cfg.node_id
            && !writer.is_empty()
            && st.term == term
            && st.voted_for == writer
            && (st.current_writer.is_empty() || st.current_writer == writer))
            .then_some((writer, term))
    }

    async fn catch_up_read(&self, peer_addr: &str, target: i64) -> Result<(), BackendError> {
        self.catch_up_confirmed(peer_addr, target, "read").await
    }

    /// Whether this node is writing `rev` now. Replicas hold a batch before
    /// its writer commits it, so a peer can report a revision that is this
    /// node's own.
    fn writing(&self, rev: i64) -> bool {
        self.inflight
            .borrow()
            .is_some_and(|(lo, hi)| (lo..=hi).contains(&rev))
    }

    /// Upper bound on how long a confirmed read-index or forwarded-write
    /// catch-up waits for `pull_mu` / follower progress or executes its own
    /// catch-up sync before failing with retryable `NoLeader`.
    fn catch_up_wait_budget(&self) -> Duration {
        self.cfg.rpc_timeout.min(CATCH_UP_MAX_WAIT)
    }

    fn log_pull_wait_timeout(
        &self,
        source: &'static str,
        start: Instant,
        budget: Duration,
        target: i64,
    ) {
        crate::proc::rate_limited_eprintln(
            &format!("quasar.{source}.pull_wait_timeout"),
            &format!(
                "quasar {source} pull_wait_timeout_ms={} budget_ms={} target={} applied={}",
                start.elapsed().as_millis(),
                budget.as_millis(),
                target,
                self.store.current_revision(),
            ),
        );
    }

    /// Waits until this node's own write of `target` has ended (up to
    /// `deadline`), and tells whether the store then reaches it. False at once
    /// when there is none.
    async fn own_write_until(
        &self,
        target: i64,
        deadline: tokio::time::Instant,
    ) -> Result<bool, BackendError> {
        let mut claim = self.inflight.subscribe();
        while self.writing(target) {
            match tokio::time::timeout_at(deadline, claim.changed()).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) => return Ok(false),
                Err(_) => return Err(BackendError::NoLeader),
            }
        }
        Ok(self.store.current_revision() >= target)
    }

    // Subscribe before checking the durable revision. A notification can
    // coalesce several appends or arrive for only a prefix of the target.
    async fn applied(&self, target: i64) -> Result<(), BackendError> {
        let stopped = self.stop_notify.notified();
        let mut changes = self.store.subscribe_rev();
        if self.closed.load(Ordering::Acquire) || self.halted() {
            return Err(BackendError::NoLeader);
        }
        tokio::select! {
            _ = stopped => Err(BackendError::NoLeader),
            result = async {
                while self.store.current_revision() < target {
                    changes.changed().await.map_err(|_| BackendError::NoLeader)?;
                }
                Ok(())
            } => result,
        }
    }

    // Only a quorum read or an answered writer handoff supplies a confirmed
    // target. An append can satisfy it while waiting for either the lock or
    // the initial sync reply. Snapshot installation and writes always finish.
    async fn catch_up_confirmed(
        &self,
        peer_addr: &str,
        target: i64,
        source: &'static str,
    ) -> Result<(), BackendError> {
        let wait_budget = self.catch_up_wait_budget();
        let deadline = tokio::time::Instant::now() + wait_budget;
        if !self.own_write_until(target, deadline).await? && !peer_addr.is_empty() {
            let expected = if self.bft.is_none() {
                self.read_follower()
            } else {
                None
            };
            let start = Instant::now();
            let guard = tokio::select! {
                result = self.applied(target), if expected.is_some() => {
                    result?;
                    None
                }
                lock = tokio::time::timeout_at(deadline, self.pull_mu.lock()) => match lock {
                    Ok(guard) => Some(guard),
                    Err(_) => {
                        self.log_pull_wait_timeout(source, start, wait_budget, target);
                        return Err(BackendError::NoLeader);
                    }
                }
            };
            if start.elapsed() >= Duration::from_secs(1) {
                crate::proc::rate_limited_eprintln(
                    &format!("quasar.{source}.pull_wait"),
                    &format!(
                        "quasar {source} pull_wait_ms={} target={} applied={} acquired={}",
                        start.elapsed().as_millis(),
                        target,
                        self.store.current_revision(),
                        guard.is_some()
                    ),
                );
            }
            if expected.is_some() && self.read_follower() != expected {
                return Err(BackendError::NoLeader);
            }
            if let Some(guard) = guard {
                self.pull_locked(
                    guard,
                    peer_addr,
                    target,
                    false,
                    Pull::Confirmed {
                        deadline,
                        follower: expected.as_ref(),
                    },
                )
                .await?;
                // A complete response can itself advance the term. Apply it
                // first, then reject a barrier obtained under the old vote.
                if expected.is_some() && self.read_follower() != expected {
                    return Err(BackendError::NoLeader);
                }
            }
        }
        // A valid sync response may contain only a prefix of the requested log.
        if self.store.current_revision() < target
            || self.halted()
            || self.closed.load(Ordering::Acquire)
        {
            return Err(BackendError::NoLeader);
        }
        Ok(())
    }

    fn sync_timeout_for(&self, peer_addr: &str, from_rev: i64, force_snapshot: bool) -> Duration {
        if force_snapshot || from_rev < 0 {
            return self.cfg.rpc_timeout.max(SNAPSHOT_TRANSFER_TIMEOUT);
        }
        let peer_compacted_past = self
            .state
            .read()
            .unwrap()
            .alive
            .values()
            .find(|p| p.addr == peer_addr)
            .is_some_and(|p| p.compact_revision > 0 && from_rev < p.compact_revision);
        if peer_compacted_past {
            self.cfg.rpc_timeout.max(SNAPSHOT_TRANSFER_TIMEOUT)
        } else {
            self.cfg.rpc_timeout
        }
    }

    async fn pull_locked(
        &self,
        _pull: tokio::sync::MutexGuard<'_, ()>,
        peer_addr: &str,
        min_rev: i64,
        force_snapshot: bool,
        mode: Pull<'_>,
    ) -> Result<(), BackendError> {
        let (peer, sync_deadline, confirmed) = match mode {
            Pull::Recovery => (None, None, None),
            Pull::Heartbeat(peer) => (Some(peer), None, None),
            Pull::Confirmed { deadline, follower } => (None, Some(deadline), follower),
        };
        if let Some(ref bft) = self.bft {
            return self
                .catch_up_bft_from(bft, peer_addr, min_rev, peer, sync_deadline)
                .await;
        }
        let (_, local_rev, local_last_term, local_compact) = self.store.meta();
        if !force_snapshot && min_rev > 0 && local_rev >= min_rev {
            return Ok(());
        }
        // Include our tip so the peer can expose a fork. Compaction is judged
        // against that same request cursor in Store::sync_payload.
        let from_rev = local_rev.saturating_sub(1);
        let sync_timeout = match sync_deadline {
            Some(d) => {
                let remaining = d.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() {
                    return Err(BackendError::NoLeader);
                }
                remaining
            }
            None => self.sync_timeout_for(peer_addr, from_rev, force_snapshot),
        };
        // What the decision to pull was made on. A snapshot at this very
        // revision is installed only while the log still ends this way.
        let decided = (local_rev, local_last_term);

        let rpc = self.sync_rpc(peer_addr, from_rev, force_snapshot, sync_timeout);
        let resp = if let Some(expected) = confirmed {
            // A complete reply wins ties so term and log checks still run.
            // Dropping this read discards its socket, never a durable apply.
            tokio::select! {
                biased;
                reply = rpc => match reply {
                    Err(BackendError::NoLeader)
                        if self.store.current_revision() >= min_rev
                            && self.read_follower().as_ref() == Some(expected) =>
                    {
                        return Ok(());
                    }
                    reply => reply?,
                },
                result = self.applied(min_rev) => {
                    result?;
                    if self.read_follower().as_ref() != Some(expected) {
                        return Err(BackendError::NoLeader);
                    }
                    return Ok(());
                }
            }
        } else {
            self.peer_wait(peer, rpc).await??
        };
        let reach = hardstate::reach(self.state.read().unwrap().term);
        let in_bounds = resp.term <= reach
            && records_within(resp.term, &resp.entries)
            && records_fit(&resp.entries)
            && resp
                .snapshot
                .as_ref()
                .is_none_or(|s| snapshot_within(s) && snapshot_fits(s));
        if !in_bounds {
            return Err(BackendError::Internal(
                "quasar: a peer's log carries a term out of range".into(),
            ));
        }
        if resp.term > 0 {
            let mut st = self.state.write().unwrap();
            self.learn_locked(&mut st, resp.term);
        }

        if resp.is_snapshot {
            if let Some(snap) = resp.snapshot {
                self.install_pulled_snapshot(snap, decided, peer_addr, peer)
                    .await?;
                return Ok(());
            }
        }

        if !resp.entries.is_empty() {
            let committed = {
                let _apply = self.peer_wait(peer, self.sync_mu.lock()).await?;
                match self.store.check_log(&resp.entries) {
                    LogCheck::Ok => self.store.commit_records_async(resp.entries).await,
                    LogCheck::CompactedPast { compact_rev } => {
                        Err(BackendError::Compacted { compact_rev })
                    }
                    LogCheck::Conflict {
                        reason,
                        rev,
                        local_rev,
                        compact_rev,
                        log_len,
                        local_term,
                        peer_term,
                    } => Err(BackendError::Internal(format!(
                        "quasar: a peer's log forks from this node's ({reason}: rev={rev} local_rev={local_rev} compact_rev={compact_rev} log_len={log_len} local_term={local_term} peer_term={peer_term})"
                    ))),
                }
            };
            if let Err(commit_err) = committed {
                // Replacing the whole state with a peer's is only safe when a
                // majority holds that peer's tail.
                if !self.tail_backed(peer_addr) {
                    return Err(commit_err);
                }
                let snap_timeout = match sync_deadline {
                    Some(d) => {
                        let remaining = d.saturating_duration_since(tokio::time::Instant::now());
                        if remaining.is_zero() {
                            return Err(BackendError::NoLeader);
                        }
                        remaining
                    }
                    None => self.sync_timeout_for(peer_addr, local_rev, true),
                };
                // The entries do not extend this log: ask for the peer's
                // snapshot instead.
                let rpc = self.sync_rpc(peer_addr, local_rev, true, snap_timeout);
                let snap_resp = match self.peer_wait(peer, rpc).await? {
                    Ok(r) => r,
                    Err(_) => return Err(commit_err),
                };
                return match snap_resp.snapshot {
                    Some(snap)
                        if snapshot_within(&snap) && snapshot_fits(&snap) && snap.term <= reach =>
                    {
                        match self
                            .install_pulled_snapshot(snap, decided, peer_addr, peer)
                            .await
                        {
                            Ok(true) => Ok(()),
                            Ok(false) | Err(_) => Err(commit_err),
                        }
                    }
                    _ => Err(commit_err),
                };
            }
        }

        let cur_rev = self.store.current_revision();
        if resp.compact_revision > local_compact && resp.compact_revision <= cur_rev {
            let _apply = self.peer_wait(peer, self.sync_mu.lock()).await?;
            let _ = self
                .store
                .commit_records_async(vec![WalRecord {
                    rec_type: MSG_COMPACT,
                    term: resp.term,
                    compact_revision: resp.compact_revision,
                    revision: cur_rev,
                    ..Default::default()
                }])
                .await;
        }
        Ok(())
    }

    /// True when a majority of members hold the same tail as the member at
    /// `peer_addr`.
    fn tail_backed(&self, peer_addr: &str) -> bool {
        let st = self.state.read().unwrap();
        st.alive
            .values()
            .find(|q| q.addr == peer_addr)
            .is_some_and(|q| self.tail_supported(&st, q, Instant::now()))
    }

    /// Installs a snapshot pulled from a peer. A snapshot below this node's
    /// height is refused by the store. One at exactly this node's height
    /// replaces its tail, so it is installed only while the log still ends the
    /// way it did when the pull was decided (an append acknowledged in between
    /// is never erased) and only when a majority holds the peer's tail.
    /// Returns whether the snapshot was installed.
    async fn install_pulled_snapshot(
        &self,
        snap: SnapshotData,
        decided: (i64, u64),
        peer_addr: &str,
        peer: Option<&PeerState>,
    ) -> Result<bool, BackendError> {
        let _apply = self.peer_wait(peer, self.sync_mu.lock()).await?;
        let (_, held_rev, held_term, _) = self.store.meta();
        if snap.current_revision == held_rev {
            // One term has one writer, so the same last entry at the same
            // revision is the same state: nothing to replace.
            if snap.last_entry_term == held_term {
                return Ok(false);
            }
            if (held_rev, held_term) != decided {
                return Err(BackendError::Internal(
                    "quasar: the log moved while its replacement was pulled".into(),
                ));
            }
            if !self.tail_backed(peer_addr) {
                return Err(BackendError::Internal(
                    "quasar: no majority holds the tail of the peer's snapshot".into(),
                ));
            }
        }
        self.store.install_snapshot_async(snap).await
    }

    async fn sync_rpc(
        &self,
        peer_addr: &str,
        from_rev: i64,
        force_snapshot: bool,
        timeout: Duration,
    ) -> Result<SyncResp, BackendError> {
        let resp_frame = self
            .transport
            .call(
                peer_addr,
                MSG_SYNC_REQ,
                encode_sync_req(&SyncReq {
                    from_rev,
                    force_snapshot,
                }),
                timeout,
            )
            .await
            .map_err(|e| {
                if e.kind() == io::ErrorKind::TimedOut {
                    BackendError::NoLeader
                } else {
                    BackendError::Internal(format!("quasar sync rpc: {e}"))
                }
            })?;
        if resp_frame.msg_type != MSG_SYNC_RESP {
            return Err(BackendError::Internal(
                "quasar: unexpected sync response frame type".into(),
            ));
        }
        decode_sync_resp(&resp_frame.payload)
            .map_err(|e| BackendError::Internal(format!("quasar decode sync resp: {e}")))
    }

    // Election allows a lagging member one lease to catch up. A writer
    // cannot use that grace to extend a log behind a live member's tip.
    fn ready_to_claim(&self, st: &ClusterState) -> bool {
        if self.closed.load(Ordering::Acquire) || self.halted() {
            return false;
        }
        let now = Instant::now();
        let ids = self.live_ids(st, now);
        let rev = self.store.current_revision();
        ids.len() >= self.quorum()
            && ids
                .iter()
                .all(|id| *id == self.cfg.node_id || st.alive[id].revision <= rev)
            && self.electable(st, &ids, now)[0] == self.cfg.node_id
    }

    fn finish_writer_sync(&self, term: u64) -> Result<u64, BackendError> {
        // A heartbeat can supersede a promise while it is being persisted.
        // Publish readiness only against the same state we just checked.
        let mut st = self.state.write().unwrap();
        if st.term != term || st.voted_for != self.cfg.node_id || !self.ready_to_claim(&st) {
            return Err(BackendError::NoLeader);
        }
        st.writer_synced_term = term;
        Ok(term)
    }

    async fn ensure_writer_synced(self: &Arc<Self>) -> Result<u64, BackendError> {
        {
            let st = self.state.read().unwrap();
            if st.writer_synced_term != 0
                && st.writer_synced_term == st.term
                && st.voted_for == self.cfg.node_id
            {
                return Ok(st.term);
            }
        }

        self.probe_peers().await;

        let (alive_count, max_term, best_peer) = {
            let st = self.state.read().unwrap();
            let now = Instant::now();
            let (_, local_rev, local_last_term, _) = self.store.meta();
            let mut alive_count = 0usize;
            let mut max_term = st.term;
            let mut best: Option<(PeerState, bool)> = None;
            for (id, ps) in &st.alive {
                if id != &self.cfg.node_id
                    && now.duration_since(ps.last_seen) > self.cfg.lease_timeout
                {
                    continue;
                }
                alive_count += 1;
                if ps.term > max_term {
                    max_term = ps.term;
                }
                if id != &self.cfg.node_id {
                    let ahead = ps.revision > local_rev
                        || (ps.revision == local_rev
                            && ps.term > st.term
                            && ps.last_entry_term != local_last_term
                            && self.tail_supported(&st, ps, now));
                    if ahead
                        && best.as_ref().is_none_or(|(b, _)| {
                            ps.revision > b.revision
                                || (ps.revision == b.revision && ps.term > b.term)
                        })
                    {
                        let force_snap =
                            ps.revision == local_rev && ps.last_entry_term != local_last_term;
                        best = Some((ps.clone(), force_snap));
                    }
                }
            }
            (alive_count, max_term, best)
        };

        let quorum_needed = self.quorum();
        let cluster_size = self.peers().len().max(quorum_needed);
        if alive_count < quorum_needed {
            self.note_sync(Some(format!(
                "cannot become writer: {alive_count} of {cluster_size} members seen alive, {quorum_needed} needed"
            )));
            return Err(BackendError::NoLeader);
        }

        if let Some((bp, force_snap)) = best_peer {
            let synced = self.catch_up_peer(&bp, force_snap).await.and_then(|()| {
                self.check_peer(&bp)?;
                if self.store.current_revision() < bp.revision {
                    return Err(BackendError::NoLeader);
                }
                Ok(())
            });
            if let Err(e) = synced {
                self.note_sync(Some(format!(
                    "cannot become writer: catch-up from {} (revision {}, local {}) failed: {e}",
                    bp.id,
                    bp.revision,
                    self.store.current_revision()
                )));
                return Err(e);
            }
        }
        if !self.ready_to_claim(&self.state.read().unwrap()) {
            return Err(BackendError::NoLeader);
        }
        // A term claim is local. After a replication failure the writer also
        // needs a confirmed batch before it can advertise readiness again.
        let new_term = self
            .claim_term(self.next_term(max_term))
            .await
            .inspect_err(|e| {
                self.note_sync(Some(format!("cannot become writer: term claim failed: {e}")));
            })?;
        self.finish_writer_sync(new_term)?;
        if self.bft.is_some() {
            self.note_sync(None);
        }
        Ok(new_term)
    }

    async fn catch_up_bft_from(
        &self,
        bft: &Arc<QuasarBftEngine>,
        peer_addr: &str,
        min_rev: i64,
        peer: Option<&PeerState>,
        sync_deadline: Option<tokio::time::Instant>,
    ) -> Result<(), BackendError> {
        let local_rev = self.store.current_revision();
        if min_rev > 0 && local_rev >= min_rev {
            return Ok(());
        }
        let rpc_timeout = match sync_deadline {
            Some(d) => {
                let remaining = d.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() {
                    return Err(BackendError::NoLeader);
                }
                remaining
            }
            None => self.cfg.rpc_timeout,
        };
        let from_height = bft.committed_tip().0;
        let rpc = self.transport.call(
            peer_addr,
            MSG_BFT_SYNC_REQ,
            encode_bft_sync_req(&BftSyncReq { from_height }),
            rpc_timeout,
        );
        let resp_frame = self.peer_wait(peer, rpc).await?.map_err(|e| {
            if e.kind() == io::ErrorKind::TimedOut {
                BackendError::NoLeader
            } else {
                BackendError::Internal(format!("quasar-bft sync rpc: {e}"))
            }
        })?;
        if resp_frame.msg_type != MSG_BFT_SYNC_RESP {
            return Err(BackendError::Internal(
                "quasar-bft: unexpected sync response frame type".into(),
            ));
        }
        let resp = decode_bft_sync_resp(&resp_frame.payload)
            .map_err(|e| BackendError::Internal(format!("quasar-bft decode sync resp: {e}")))?;
        if resp.term > 0 {
            let raised = {
                let mut st = self.state.write().unwrap();
                let t = resp.term;
                self.learn_locked(&mut st, t).then_some(t)
            };
            if let Some(t) = raised {
                self.persist_bft_term_if_needed(t).await?;
            }
        }
        let _apply = self.peer_wait(peer, self.sync_mu.lock()).await?;
        // While the sync RPC was in flight a pushed commit can have met
        // this read barrier. Discard the obsolete response under the same
        // lock as push delivery. Never resubmit its already committed tip.
        if min_rev > 0 && self.store.current_revision() >= min_rev {
            return Ok(());
        }
        for (cert_bytes, rec_bytes) in resp.bundles {
            let cert = decode_quorum_cert(&cert_bytes).map_err(BackendError::from)?;
            let records = decode_records_bundle(&rec_bytes)
                .map_err(|e| BackendError::Internal(format!("quasar-bft decode bundle: {e}")))?;
            if compute_records_digest(&records) != cert.position.payload_root {
                return Err(BackendError::Internal(
                    "quasar-bft sync bundle payload_root mismatch".into(),
                ));
            }
            let bft_clone = Arc::clone(bft);
            let rec_bytes_clone = rec_bytes.clone();
            // Once persistence begins the certificate and records must finish
            // together, even if shutdown starts in the middle.
            if let Some(peer) = peer {
                self.check_peer(peer)?;
            }
            tokio::task::spawn_blocking(move || {
                bft_clone.admit_and_persist_cert_with_bundle(&cert, Some(&rec_bytes_clone))
            })
            .await
            .map_err(|e| BackendError::Internal(format!("quasar-bft admit join: {e}")))?
            .map_err(BackendError::from)?;
            self.store.commit_records_async(records).await?;
        }
        Ok(())
    }

    /// Commits a batch this node proposed once a quorum holds it. A replica holds
    /// the batch before this node does, and a read or a heartbeat in between can
    /// have pulled it back into this log. Those entries are this batch when
    /// revision, term, key and value are the same, because no two members write
    /// under one term; what is missing of it is added. Anything else at these
    /// revisions is another writer's: the batch is refused, because
    /// acknowledging it would acknowledge two writers for one revision.
    async fn commit_own(
        &self,
        prev_rev: i64,
        mut records: Vec<WalRecord>,
    ) -> Result<(), BackendError> {
        let _apply = self.sync_mu.lock().await;
        let held = self.store.current_revision();
        if held != prev_rev {
            let entries = records
                .iter()
                .all(|r| r.rec_type == crate::ha::zap::MSG_LOG_ENTRY);
            if held < prev_rev || !entries || self.store.conflicts_with_log(&records) {
                crate::proc::rate_limited_eprintln(
                    "quasar.taken",
                    &format!(
                        "quasar[{}]: revision {held} holds what another writer put after {prev_rev}: the batch is refused",
                        self.cfg.node_id
                    ),
                );
                return Err(BackendError::NoLeader);
            }
            records.retain(|r| r.revision > held);
        }
        self.store.commit_records_async(records).await
    }

    /// Commits a batch here that another member holds already. It can end up in
    /// the log of the next writer whatever becomes of it here, so a batch that
    /// is refused, or that the disk does not take, is an unknown outcome and
    /// never one that was applied nowhere.
    async fn commit_replicated(
        &self,
        prev_rev: i64,
        records: Vec<WalRecord>,
    ) -> Result<(), BackendError> {
        self.commit_own(prev_rev, records)
            .await
            .map_err(|e| BackendError::OutcomeUnknown(format!("local commit after quorum: {e}")))
    }

    async fn replicate_batch_to_quorum(
        self: &Arc<Self>,
        term: u64,
        prev_rev: i64,
        prev_term: u64,
        records: Vec<WalRecord>,
    ) -> Result<(), BackendError> {
        if let Some(ref bft) = self.bft {
            return self
                .replicate_and_certify_bft(bft, term, prev_rev, prev_term, records)
                .await;
        }
        // Claim the revisions before any replica can acknowledge them. Until
        // this node has committed them locally, an append from another writer
        // for the same revisions is refused (see `handle_append`): otherwise
        // this node could acknowledge a rival's entry, and then count its own
        // entry toward a quorum it no longer holds, so that two writers are
        // each acknowledged for one revision.
        let range = records
            .iter()
            .filter(|r| r.rec_type == crate::ha::zap::MSG_LOG_ENTRY)
            .fold(None, |acc: Option<(i64, i64)>, r| match acc {
                None => Some((r.revision, r.revision)),
                Some((lo, hi)) => Some((lo.min(r.revision), hi.max(r.revision))),
            });
        let _claim = InflightClaim::new(&self.inflight, range);
        let written = match self
            .replicate_cft_records(term, prev_rev, prev_term, records.clone())
            .await
        {
            Ok(()) => self.commit_replicated(prev_rev, records).await,
            Err(e) => Err(e),
        };
        if written.is_err() {
            // Some replica may hold records this node does not. The next write
            // claims a new term and catches up first, so a revision is never
            // written again under a term that may already hold a different
            // entry for it.
            self.state.write().unwrap().writer_synced_term = 0;
            self.note_sync(Some("writer could not confirm a replicated commit".into()));
        } else {
            self.note_sync(None);
        }
        written
    }

    async fn replicate_and_certify_bft(
        self: &Arc<Self>,
        bft: &Arc<QuasarBftEngine>,
        term: u64,
        prev_rev: i64,
        prev_term: u64,
        records: Vec<WalRecord>,
    ) -> Result<(), BackendError> {
        let remotes = self.remote_peers();
        let quorum_count = bft.quorum_count();
        if remotes.len() + 1 < quorum_count || remotes.len() + 1 < MIN_BFT_COMMITTEE {
            return Err(BackendError::NoLeader);
        }

        let height = bft.committed_tip().0 + 1;
        let round = bft.next_round_for_height(height, u32::try_from(term).unwrap_or(u32::MAX));
        let pos = bft.build_next_position(height, round, term, &records);

        // Durable vote persistence (PersistMode::SyncAll) BEFORE BLS signing.
        let bft_sign = Arc::clone(bft);
        let pos_for_sign = pos.clone();
        let local_vote =
            tokio::task::spawn_blocking(move || bft_sign.reserve_and_sign(&pos_for_sign, true))
                .await
                .map_err(|e| BackendError::Internal(format!("quasar-bft sign join: {e}")))?
                .map_err(BackendError::from)?;

        let mut tally = bft
            .new_tally(pos.clone())
            .map_err(|e| BackendError::Internal(format!("quasar-bft tally: {e}")))?;
        bft.record_vote(&mut tally, &local_vote)
            .map_err(|e| BackendError::Internal(format!("quasar-bft record self vote: {e}")))?;

        let pos_bytes = encode_position_bytes(&pos);
        let vote_req_payload = encode_bft_vote_req(&BftVoteReq {
            writer_id: self.cfg.node_id.clone(),
            term,
            epoch_height: bft.config().epoch_height,
            prev_rev,
            prev_term,
            position_bytes: pos_bytes,
            records: records.clone(),
        });

        let (tx, mut rx) = mpsc::channel::<Result<SignedVote, (bool, u64)>>(remotes.len());
        for peer in remotes.iter().cloned() {
            let this = Arc::clone(self);
            let payload = vote_req_payload.clone();
            let tx_clone = tx.clone();
            tokio::spawn(async move {
                let timeout = this.cfg.rpc_timeout.min(Duration::from_secs(2));
                let res = this.bft_vote_one_peer(&peer, payload, timeout).await;
                let _ = tx_clone.send(res).await;
            });
        }
        drop(tx);

        let mut cert_opt = bft.finalize_tally(&tally).ok();
        if cert_opt.is_none() {
            while let Some(res) = rx.recv().await {
                match res {
                    Ok(vote) => {
                        if let Ok(true) = bft.record_vote(&mut tally, &vote) {
                            if let Ok(cert) = bft.finalize_tally(&tally) {
                                cert_opt = Some(cert);
                                break;
                            }
                        }
                    }
                    Err((true, stale_term)) => {
                        let raised = {
                            let mut st = self.state.write().unwrap();
                            let t = stale_term;
                            let r = self.learn_locked(&mut st, t).then_some(t);
                            st.writer_synced_term = 0;
                            r
                        };
                        if let Some(t) = raised {
                            let _ = self.persist_bft_term_if_needed(t).await;
                        }
                        return Err(BackendError::NoLeader);
                    }
                    Err((false, _)) => {}
                }
            }
        }

        let Some(cert) = cert_opt else {
            self.state.write().unwrap().writer_synced_term = 0;
            return Err(BackendError::NoLeader);
        };

        // Verify weighted cert, persist cert+bundle (SyncData), and commit local store (SyncData) BEFORE ack.
        let cert_bytes = encode_quorum_cert(&cert);
        let bundle_bytes = encode_records_bundle(&records);
        let bft_commit = Arc::clone(bft);
        let cert_clone = cert.clone();
        let bundle_clone = bundle_bytes.clone();
        tokio::task::spawn_blocking(move || {
            bft_commit.admit_and_persist_cert_with_bundle(&cert_clone, Some(&bundle_clone))
        })
        .await
        .map_err(|e| BackendError::Internal(format!("quasar-bft admit cert join: {e}")))?
        .map_err(BackendError::from)?;

        self.commit_replicated(prev_rev, records.clone()).await?;

        // Replicate certified commit to peers and require >= quorum_count - 1 durable peer acks.
        let commit_payload = encode_bft_commit_req(&BftCommitReq {
            writer_id: self.cfg.node_id.clone(),
            term,
            cert_bytes,
            records,
        });
        let needed_remote = quorum_count.saturating_sub(1);
        if needed_remote > 0 {
            let (ctx, mut crx) = mpsc::channel::<bool>(remotes.len());
            for peer in remotes {
                let this = Arc::clone(self);
                let pl = commit_payload.clone();
                let ctx_clone = ctx.clone();
                tokio::spawn(async move {
                    let timeout = this.cfg.rpc_timeout.min(Duration::from_secs(2));
                    let ok = matches!(
                        this.transport
                            .call(&peer.addr, MSG_BFT_COMMIT_REQ, pl, timeout)
                            .await,
                        Ok(f) if f.msg_type == MSG_BFT_COMMIT_RESP
                            && decode_append_resp(&f.payload).is_ok_and(|r| r.ok)
                    );
                    let _ = ctx_clone.send(ok).await;
                });
            }
            drop(ctx);
            let mut commit_acks = 0usize;
            while let Some(ok) = crx.recv().await {
                if ok {
                    commit_acks += 1;
                    if commit_acks >= needed_remote {
                        break;
                    }
                }
            }
            if commit_acks < needed_remote {
                // The certificate exists and is committed here: the write is
                // final even though too few peers confirmed it in time.
                return Err(BackendError::OutcomeUnknown(format!(
                    "certified at height {height}, {commit_acks}/{needed_remote} peer commits confirmed"
                )));
            }
        }
        Ok(())
    }

    async fn bft_vote_one_peer(
        &self,
        peer: &PeerInfo,
        payload: Vec<u8>,
        timeout: Duration,
    ) -> Result<SignedVote, (bool, u64)> {
        let resp_frame = match self
            .transport
            .call(&peer.addr, MSG_BFT_VOTE_REQ, payload, timeout)
            .await
        {
            Ok(f) if f.msg_type == MSG_BFT_VOTE_RESP => f,
            _ => {
                self.mark_peer_failed(&peer.id);
                return Err((false, 0));
            }
        };
        let Ok(resp) = decode_bft_vote_resp(&resp_frame.payload) else {
            self.mark_peer_failed(&peer.id);
            return Err((false, 0));
        };
        self.clear_peer_failed(&peer.id);
        if resp.stale_term {
            return Err((true, resp.term));
        }
        if !resp.ok {
            return Err((false, 0));
        }
        SignedVote::decode(&resp.vote_bytes).map_err(|_| (false, 0))
    }

    async fn replicate_cft_records(
        self: &Arc<Self>,
        term: u64,
        prev_rev: i64,
        prev_term: u64,
        records: Vec<WalRecord>,
    ) -> Result<(), BackendError> {
        let needed_remote = self.quorum().saturating_sub(1);
        if needed_remote == 0 || !self.is_clustered() {
            return Ok(());
        }
        let remotes = self.remote_peers();
        if remotes.len() < needed_remote {
            return Err(BackendError::NoLeader);
        }

        let (tx, mut rx) = mpsc::channel::<PeerReply>(remotes.len());
        for peer in remotes.iter().cloned() {
            let this = Arc::clone(self);
            let recs_clone = records.clone();
            let tx_clone = tx.clone();
            tokio::spawn(async move {
                let timeout = this.cfg.rpc_timeout.min(Duration::from_secs(2));
                let res = this
                    .replicate_one_peer_records(
                        &peer, term, prev_rev, prev_term, recs_clone, timeout,
                    )
                    .await;
                let _ = tx_clone.send(res).await;
            });
        }
        drop(tx);

        let mut acks = 0usize;
        let mut unknown = 0usize;
        let mut stale = 0u64;
        while let Some(reply) = rx.recv().await {
            match reply {
                PeerReply::Accepted => {
                    acks += 1;
                    if acks >= needed_remote {
                        return Ok(());
                    }
                }
                PeerReply::Stale(t) => stale = stale.max(t),
                PeerReply::Unknown => unknown += 1,
                PeerReply::Refused | PeerReply::NotSent => {}
            }
        }

        if stale > 0 {
            let mut st = self.state.write().unwrap();
            self.learn_locked(&mut st, stale);
            st.writer_synced_term = 0;
        }
        if acks == 0 && unknown == 0 {
            // Every peer refused or was never asked: nothing was applied.
            return Err(BackendError::NoLeader);
        }
        // Some peer may hold the records and a later leader may commit them.
        Err(BackendError::OutcomeUnknown(format!(
            "{acks}/{needed_remote} replicas acknowledged, {unknown} did not answer"
        )))
    }

    async fn replicate_one_peer_records(
        &self,
        peer: &PeerInfo,
        term: u64,
        prev_rev: i64,
        prev_term: u64,
        records: Vec<WalRecord>,
        timeout: Duration,
    ) -> PeerReply {
        let sem_opt = self
            .peer_limits
            .read()
            .unwrap()
            .get(&peer.id)
            .map(|p| p.append.clone());
        let _permit = if let Some(ref sem) = sem_opt {
            if self.is_peer_alive(&peer.id) && !self.is_peer_failing(&peer.id) {
                match tokio::time::timeout(timeout, sem.acquire()).await {
                    Ok(Ok(p)) => Some(p),
                    _ => return PeerReply::NotSent,
                }
            } else {
                match sem.try_acquire() {
                    Ok(p) => Some(p),
                    Err(_) => return PeerReply::NotSent,
                }
            }
        } else {
            None
        };

        let req = AppendReq {
            writer_id: self.cfg.node_id.clone(),
            term,
            prev_rev,
            prev_term,
            records,
        };
        let (resp, earlier) = match self
            .transport
            .exchange(
                &peer.addr,
                MSG_APPEND_REQ,
                encode_append_req(&req),
                tokio::time::Instant::now() + timeout,
                2,
                None,
            )
            .await
        {
            Ok(a) if a.frame.msg_type == MSG_APPEND_RESP => {
                match decode_append_resp(&a.frame.payload) {
                    Ok(r) => (r, a.earlier),
                    Err(_) => {
                        self.mark_peer_failed(&peer.id);
                        return PeerReply::Unknown;
                    }
                }
            }
            Ok(_) => {
                self.mark_peer_failed(&peer.id);
                return PeerReply::Unknown;
            }
            Err(fail) => {
                self.mark_peer_failed(&peer.id);
                return match fail.fate {
                    Fate::NotSent => PeerReply::NotSent,
                    Fate::Unknown => PeerReply::Unknown,
                };
            }
        };
        self.clear_peer_failed(&peer.id);
        // A peer that asks for a sync because its own write failed cannot say
        // what of the records is on its disk.
        let applied = earlier == Fate::Unknown || (resp.need_sync && !resp.err_msg.is_empty());
        let reply = self.settle_append(peer, req, resp, timeout).await;
        if !applied || reply == PeerReply::Accepted {
            return reply;
        }
        // The records may be there already, whatever became of them this time.
        if let PeerReply::Stale(t) = reply {
            self.learn_locked(&mut self.state.write().unwrap(), t);
        }
        PeerReply::Unknown
    }

    /// The caller holds the per-peer replication permit. Keep disk hydration
    /// and encoding of potentially the whole store off the heartbeat runtime.
    async fn prepare_peer_repair(&self, revision: i64, mut req: AppendReq) -> Option<PeerRepair> {
        let store = Arc::clone(&self.store);
        tokio::task::spawn_blocking(move || {
            let sync = store.sync_payload(revision, false).ok()?;
            let snapshot = if sync.is_snapshot {
                Some(encode_snapshot_payload(&sync.snapshot?))
            } else {
                let mut batch = sync.entries;
                batch.append(&mut req.records);
                req.records = batch;
                req.prev_rev = revision;
                req.prev_term = 0;
                None
            };
            Some(PeerRepair {
                snapshot,
                append: encode_append_req(&req),
            })
        })
        .await
        .unwrap_or_default()
    }

    /// Goes by a peer's answer to `req`: a peer that lags is brought up to date
    /// and gets the records again. The result speaks for the answered append and
    /// for what is sent from here on, not for an earlier attempt.
    async fn settle_append(
        &self,
        peer: &PeerInfo,
        req: AppendReq,
        resp: AppendResp,
        timeout: Duration,
    ) -> PeerReply {
        if resp.stale_term {
            return PeerReply::Stale(resp.term);
        }
        if resp.ok {
            return PeerReply::Accepted;
        }
        if !resp.need_sync {
            return PeerReply::Refused;
        }

        // The peer lags: bring it up to date, then send the records again. Until
        // the second append leaves, the records are applied nowhere new.
        let stopped = self.stop_notify.notified();
        if self.closed.load(Ordering::Acquire) {
            return PeerReply::Refused;
        }
        let Some(repair) = self.prepare_peer_repair(resp.revision, req).await else {
            return PeerReply::Refused;
        };
        if let Some(snapshot) = repair.snapshot {
            // Only the committed prefix is in this snapshot. Before the retry
            // there is no new proposal in flight. Earlier uncertainty stays
            // with the caller in replicate_one_peer_records.
            let snap_timeout = timeout.max(SNAPSHOT_TRANSFER_TIMEOUT);
            let reply = tokio::select! {
                biased;
                _ = stopped => return PeerReply::Refused,
                reply = self.transport.call(&peer.addr, MSG_SNAPSHOT, snapshot, snap_timeout) => reply,
            };
            let snap_resp = match reply {
                Ok(f) if f.msg_type == MSG_APPEND_RESP => f,
                _ => return PeerReply::Refused,
            };
            let Ok(sr) = decode_append_resp(&snap_resp.payload) else {
                return PeerReply::Refused;
            };
            if !sr.ok {
                return if sr.stale_term {
                    PeerReply::Stale(sr.term)
                } else {
                    PeerReply::Refused
                };
            }
        }
        if self.closed.load(Ordering::Acquire) {
            return PeerReply::Refused;
        }
        match self
            .transport
            .exchange(
                &peer.addr,
                MSG_APPEND_REQ,
                repair.append,
                tokio::time::Instant::now() + timeout,
                1,
                None,
            )
            .await
        {
            Ok(a) if a.frame.msg_type == MSG_APPEND_RESP => {
                match decode_append_resp(&a.frame.payload) {
                    Ok(rr) if rr.stale_term => PeerReply::Stale(rr.term),
                    Ok(rr) if rr.ok => PeerReply::Accepted,
                    Ok(rr) if rr.need_sync => PeerReply::Unknown,
                    Ok(_) => PeerReply::Refused,
                    Err(_) => PeerReply::Unknown,
                }
            }
            Ok(_) => PeerReply::Unknown,
            Err(fail) => match fail.fate {
                Fate::NotSent => PeerReply::NotSent,
                Fate::Unknown => PeerReply::Unknown,
            },
        }
    }

    /// Wait in the caller, in FIFO order at each peer. Losing quorum races
    /// drops queued admissions without spawning a task. Once admitted, let
    /// the bounded RPC finish even if the caller goes away: aborting after
    /// TCP connect can strand a half-handshake on the other member.
    async fn read_index_peer(
        self: &Arc<Self>,
        peer: &PeerInfo,
        deadline: tokio::time::Instant,
    ) -> Option<(String, i64, u64)> {
        let slots = self
            .peer_limits
            .read()
            .unwrap()
            .get(&peer.id)?
            .reads
            .clone();
        let permit = tokio::time::timeout_at(deadline, slots.acquire_owned())
            .await
            .ok()?
            .ok()?;
        let transport = Arc::clone(&self.transport);
        let addr = peer.addr.clone();
        tokio::spawn(async move {
            let _permit = permit;
            // Admission, dial and response share one deadline. Let the transport
            // retire a stalled connection before the read returns.
            let frame = transport
                .exchange(&addr, MSG_READ_INDEX_REQ, Vec::new(), deadline, 2, None)
                .await
                .ok()?
                .frame;
            if frame.msg_type != MSG_READ_INDEX_RESP {
                return None;
            }
            let resp = decode_read_index_resp(&frame.payload).ok()?;
            resp.ok.then_some((addr, resp.revision, resp.term))
        })
        .await
        .ok()?
    }

    /// Majority read barrier. A read is served only after a quorum (this node
    /// plus `quorum - 1` peers) has answered, and only once the local store has
    /// caught up to the highest revision any of them holds. Every acknowledged
    /// write reached a quorum, so any quorum intersects it: a deposed or
    /// partitioned writer cannot gather the answers and fails closed, and a
    /// reader on any node sees every write acknowledged before the read began.
    async fn ensure_linearizable_read(self: &Arc<Self>) -> Result<(), BackendError> {
        if !self.is_clustered() {
            return Ok(());
        }
        if self.halted() {
            return Err(BackendError::NoLeader);
        }
        let needed = self.quorum().saturating_sub(1);
        if needed == 0 {
            return Ok(());
        }
        let remotes = self.remote_peers();
        if remotes.len() < needed {
            return Err(BackendError::NoLeader);
        }
        let timeout = self.cfg.rpc_timeout.min(Duration::from_secs(2));
        for _ in 0..4 {
            let mut acks = 0usize;
            let mut best: Option<(String, i64)> = None;
            let mut max_term = 0u64;
            let deadline = tokio::time::Instant::now() + timeout;
            let mut replies = FuturesUnordered::new();
            for peer in &remotes {
                replies.push(self.read_index_peer(peer, deadline));
            }
            while let Some(ans) = replies.next().await {
                if let Some((addr, rev, term)) = ans {
                    acks += 1;
                    max_term = max_term.max(term);
                    if best.as_ref().is_none_or(|(_, r)| rev > *r) {
                        best = Some((addr, rev));
                    }
                    if acks >= needed {
                        break;
                    }
                }
            }
            // Release queued permits before persisting a term or catching up.
            drop(replies);
            if acks >= needed {
                if max_term > 0 {
                    let raised = {
                        let mut st = self.state.write().unwrap();
                        let raised = self.learn_locked(&mut st, max_term);
                        if raised {
                            st.writer_synced_term = 0;
                        }
                        raised
                    };
                    if raised {
                        let _ = self.persist_bft_term_if_needed(max_term).await;
                    }
                }
                if let Some((addr, rev)) = best {
                    if rev > self.store.current_revision() {
                        self.catch_up_read(&addr, rev).await?;
                    }
                }
                return Ok(());
            }
            // A missed deadline is backpressure, not evidence that a peer
            // failed. Do not queue a synchronous probe per saturated reader.
            if tokio::time::Instant::now() >= deadline {
                return Err(BackendError::NoLeader);
            }
            tokio::time::sleep(self.cfg.heartbeat_interval / 2).await;
            self.probe_peers().await;
        }
        Err(BackendError::NoLeader)
    }

    async fn ensure_revision(&self, min_rev: i64) -> Result<(), BackendError> {
        if !self.cfg.is_clustered() || min_rev <= 0 || self.store.current_revision() >= min_rev {
            return Ok(());
        }
        let (has_quorum, writer_id, writer_addr, _, _) = self.cluster_role();
        if !has_quorum || writer_id == self.cfg.node_id || writer_addr.is_empty() {
            return Ok(());
        }
        self.catch_up_from(&writer_addr, min_rev, false).await
    }

    /// Hands a client write to the writer, once. `Ok(None)` means the write
    /// was not taken and nothing was applied: the request never left this node,
    /// or the peer was not the writer. Once the request may have reached the
    /// writer every failure is `OutcomeUnknown`: the writer may commit it, and
    /// sending it again would apply it twice.
    async fn forward_write(
        &self,
        writer_addr: &str,
        req: ForwardWriteReq,
    ) -> Result<Option<ForwardWriteResp>, BackendError> {
        self.forward_before(writer_addr, req, None).await
    }

    async fn forward_before(
        &self,
        writer_addr: &str,
        req: ForwardWriteReq,
        timed: Option<(&str, tokio::time::Instant)>,
    ) -> Result<Option<ForwardWriteResp>, BackendError> {
        let deadline = timed.map(|(_, at)| at);
        // There is one elected writer. Bound all handoffs together, even
        // across a change of writer, without borrowing a replication slot.
        // Local contention is not evidence against a peer: fail before the
        // deposing/retry path, while the request is still certainly unsent.
        let budget = self.cfg.rpc_timeout;
        let (permit, remaining) = match self.forward_slots.try_acquire() {
            Ok(permit) => (permit, budget),
            Err(_) => {
                let started = tokio::time::Instant::now();
                let (quorum, writer, addr, term, _) = self.cluster_role();
                if !quorum || writer == self.cfg.node_id || addr != writer_addr {
                    return Err(BackendError::NoLeader);
                }
                let wait = (budget / 4).min(Duration::from_millis(250));
                let until = deadline.map_or(started + wait, |at| at.min(started + wait));
                let permit = tokio::time::timeout_at(until, self.forward_slots.acquire())
                    .await
                    .map_err(|_| BackendError::NoLeader)?
                    .map_err(|_| BackendError::NoLeader)?;
                let (quorum, current, addr, current_term, _) = self.cluster_role();
                let elapsed = started.elapsed();
                if !quorum
                    || current != writer
                    || addr != writer_addr
                    || current_term != term
                    || elapsed >= wait
                {
                    return Err(BackendError::NoLeader);
                }
                (permit, budget.saturating_sub(elapsed))
            }
        };
        // An expired proposal is still unsent. Once handed off the peer
        // may commit it, so its normal response and recovery rules apply.
        if expired(deadline) {
            return Err(BackendError::NoLeader);
        }
        let limit = if let Some((id, at)) = timed {
            let sample = self
                .state
                .read()
                .unwrap()
                .alive
                .get(id)
                .filter(|peer| peer.addr == writer_addr)
                .and_then(|peer| peer.sample)
                .ok_or(BackendError::NoLeader)?;
            Some(sample.until(at)?)
        } else {
            None
        };
        let payload = encode_forward_write_req(&req, limit);
        let handed = self
            .hand_to_writer(writer_addr, payload, permit, remaining, deadline)
            .await;
        if matches!(&handed, Err(BackendError::NoLeader))
            || (matches!(&handed, Ok(None)) && expired(deadline))
        {
            return Err(BackendError::NoLeader);
        }
        if let Some(writer) = self.peers().into_iter().find(|p| p.addr == writer_addr) {
            match &handed {
                Ok(Some(_)) => self.served(&writer.id),
                _ => self.depose(&writer.id),
            }
        }
        handed
    }

    async fn hand_to_writer(
        &self,
        writer_addr: &str,
        payload: Vec<u8>,
        permit: tokio::sync::SemaphorePermit<'_>,
        timeout: Duration,
        deadline: Admission,
    ) -> Result<Option<ForwardWriteResp>, BackendError> {
        let result = self
            .transport
            .call_once(
                writer_addr,
                MSG_FORWARD_WRITE_REQ,
                payload,
                timeout,
                deadline,
            )
            .await;
        // Catch-up can wait on a snapshot. It owns a separate gate.
        drop(permit);
        let frame = match result {
            Ok(f) => f,
            Err(CallFail {
                fate: Fate::NotSent,
                ..
            }) => return Ok(None),
            Err(CallFail { err, .. }) => {
                return Err(BackendError::OutcomeUnknown(format!(
                    "forwarded write to {writer_addr}: {err}"
                )))
            }
        };
        let resp = match decode_forward_write_resp(&frame.payload) {
            Ok(r) if frame.msg_type == MSG_FORWARD_WRITE_RESP => r,
            _ => {
                return Err(BackendError::OutcomeUnknown(format!(
                    "forwarded write to {writer_addr}: unreadable reply"
                )))
            }
        };
        // A refused window never implicates the peer's leadership.
        if resp.err_code == ERR_CODE_EXPIRED {
            return Err(BackendError::NoLeader);
        }
        if resp.err_code == ERR_CODE_NO_LEADER {
            return Ok(None);
        }
        if resp.err_code == ERR_CODE_NONE && resp.rev > self.store.current_revision() {
            // A push may apply the entire acknowledged revision while a slow
            // unrelated snapshot owns pull_mu. Catch-up remains best effort:
            // only the original writer reply determines the CAS result.
            let _ = self
                .catch_up_confirmed(writer_addr, resp.rev, "forward")
                .await;
        }
        Ok(Some(resp))
    }

    async fn wait_retry(self: &Arc<Self>) -> Result<(), BackendError> {
        self.retry_before(None).await
    }

    async fn retry_before(self: &Arc<Self>, deadline: Admission) -> Result<(), BackendError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(BackendError::NoLeader);
        }
        let base_ms = self
            .cfg
            .heartbeat_interval
            .min(IDLE_HEARTBEAT_FLOOR)
            .as_millis()
            .max(20) as u64;
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos() as u64)
            .unwrap_or(0);
        let jitter = (base_ms / 2).max(1);
        let delay = Duration::from_millis(
            base_ms
                .saturating_sub(jitter / 2)
                .saturating_add(nanos % jitter),
        );
        if deadline.is_some_and(|at| tokio::time::Instant::now() + delay >= at) {
            return Err(BackendError::NoLeader);
        }
        tokio::time::sleep(delay).await;
        if expired(deadline) {
            return Err(BackendError::NoLeader);
        }
        self.probe_before(deadline).await;
        Ok(())
    }

    // ── Write Implementations (local or forwarded) ───────────────────────────

    /// Writes that arrive while another batch is replicating wait on the write
    /// lock; the first to get it takes every queued write and commits them
    /// together, so a burst costs one quorum round and one fsync per member.
    /// An idle writer commits at once: there is no batching delay. A write is
    /// answered only by the batch that took it, and a caller that goes away
    /// before then takes its write back.
    async fn grouped(self: &Arc<Self>, op: GroupOp) -> GroupResult {
        self.grouped_before(op, None).await
    }

    async fn grouped_before(self: &Arc<Self>, op: GroupOp, deadline: Admission) -> GroupResult {
        if self.closed.load(Ordering::Acquire) || expired(deadline) {
            return Err(BackendError::NoLeader);
        }
        let (tx, mut rx) = oneshot::channel();
        let id = self.group_seq.fetch_add(1, Ordering::Relaxed);
        self.group.lock().unwrap().push(GroupSlot {
            id,
            op,
            deadline,
            tx,
        });
        let mut queued = Queued {
            queue: Some(&self.group),
            id,
        };
        let answer = loop {
            // A batch that took this write can reply before it releases
            // the mutex. Never wait behind a later writer for that result.
            let guard = tokio::select! {
                biased;
                answer = &mut rx => break answer.ok(),
                lock = acquire_before(deadline, Arc::clone(&self.write_mu).lock_owned()) => match lock {
                    Ok(guard) => guard,
                    Err(e) if queued.withdraw() => return Err(e),
                    Err(_) => break rx.await.ok(),
                },
            };
            // The previous owner may have replied between the two polls.
            match rx.try_recv() {
                Ok(done) => break Some(done),
                Err(oneshot::error::TryRecvError::Closed) => break None,
                Err(oneshot::error::TryRecvError::Empty) => {}
            }
            if self.closed.load(Ordering::Acquire) {
                return Err(BackendError::NoLeader);
            }
            // One owner drains synchronization and then any writes it takes.
            // Callers can still withdraw from the queue while it synchronizes.
            let writer = Arc::clone(self);
            tokio::spawn(async move {
                let _guard = guard;
                writer.commit_group().await;
            });
        };
        // A replied or abandoned slot is already out of the queue.
        queued.queue = None;
        answer.unwrap_or_else(|| {
            Err(BackendError::OutcomeUnknown(
                "group commit abandoned".into(),
            ))
        })
    }

    #[cfg(test)]
    pub(crate) fn set_group_max(&self, n: usize) {
        self.group_max.store(n, Ordering::Relaxed);
    }

    async fn commit_group(self: &Arc<Self>) {
        if self.closed.load(Ordering::Acquire) || self.group.lock().unwrap().is_empty() {
            return;
        }
        let synced = self.ensure_writer_synced().await;
        // Taking a slot and withdrawing it are mutually exclusive. Once
        // taken, a caller's deadline cannot interrupt replication or commit.
        let mut batch = {
            let mut q = self.group.lock().unwrap();
            let n = q.len().min(self.group_max.load(Ordering::Relaxed).max(1));
            q.drain(..n).collect::<Vec<_>>()
        };
        let fail_all = |batch: Vec<GroupSlot>, e: BackendError| {
            for slot in batch {
                let _ = slot.tx.send(Err(e.clone()));
            }
        };
        let term = match synced {
            Ok(_) if self.closed.load(Ordering::Acquire) => {
                return fail_all(batch, BackendError::NoLeader)
            }
            Ok(t) => t,
            Err(e) => return fail_all(batch, e),
        };
        // Synchronization may have consumed the remaining admission window.
        // Drop only unsent proposals, never cancel replication or local commit.
        for slot in batch.extract_if(.., |slot| expired(slot.deadline)) {
            let _ = slot.tx.send(Err(BackendError::NoLeader));
        }
        if batch.is_empty() {
            return;
        }
        let ops: Vec<GroupOp> = batch.iter().map(|s| s.op.clone()).collect();
        let (records, prev_rev, prev_term, results) = self.store.prepare_group(term, &ops);
        if !records.is_empty() {
            let sent = self
                .replicate_batch_to_quorum(term, prev_rev, prev_term, records)
                .await;
            // Every answer in the batch was computed against the state the
            // batch would have made, writes that changed nothing and writes
            // that were refused included. A batch that did not commit made no
            // such state, so none of its answers stand.
            if let Err(e) = sent {
                return fail_all(batch, e);
            }
            self.served(&self.cfg.node_id);
        }
        for (slot, result) in batch.into_iter().zip(results) {
            let _ = slot.tx.send(result);
        }
    }

    async fn create_inner(
        self: &Arc<Self>,
        key: &str,
        value: Vec<u8>,
        lease: i64,
        allow_forward: bool,
        deadline: Admission,
    ) -> Result<i64, BackendError> {
        if !self.cfg.is_clustered() {
            let _wg = acquire_before(deadline, self.write_mu.lock()).await?;
            let term = self.store.meta().0.max(1);
            let (rec, _, _) = self
                .store
                .prepare_create(term, key, value, lease)
                .map_err(|(_, e)| e)?;
            let rev = rec.revision;
            self.store.commit_records_async(vec![rec]).await?;
            return Ok(rev);
        }

        let max_attempts = if allow_forward { 6 } else { 1 };
        for _ in 0..max_attempts {
            if expired(deadline) {
                return Err(BackendError::NoLeader);
            }
            let (mut has_quorum, mut writer_id, mut writer_addr, _, _) = self.cluster_role();
            if !has_quorum {
                self.probe_before(deadline).await;
                let r = self.cluster_role();
                has_quorum = r.0;
                writer_id = r.1;
                writer_addr = r.2;
                if !has_quorum {
                    return Err(BackendError::NoLeader);
                }
            }
            if writer_id != self.cfg.node_id {
                if !allow_forward {
                    return Err(BackendError::NoLeader);
                }
                match self
                    .forward_before(
                        &writer_addr,
                        ForwardWriteReq {
                            op: WRITE_OP_CREATE,
                            key: key.to_string(),
                            value: Some(value.clone()),
                            revision: 0,
                            lease,
                        },
                        deadline.map(|at| (writer_id.as_str(), at)),
                    )
                    .await?
                {
                    Some(resp) => {
                        if let Some(err) = code_to_error(resp.err_code, &resp.err_msg) {
                            return Err(err);
                        }
                        return Ok(resp.rev);
                    }
                    None => {
                        self.retry_before(deadline).await?;
                        continue;
                    }
                }
            }

            match self
                .grouped_before(
                    GroupOp::Create {
                        key: key.to_string(),
                        value: value.clone(),
                        lease,
                    },
                    deadline,
                )
                .await
            {
                Ok(GroupOut::Created(rev)) => return Ok(rev),
                Ok(_) => {
                    return Err(BackendError::Internal(
                        "group commit: unexpected result".into(),
                    ))
                }
                Err(BackendError::NoLeader) if allow_forward => {
                    self.retry_before(deadline).await?;
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
        Err(BackendError::NoLeader)
    }

    async fn update_inner(
        self: &Arc<Self>,
        key: &str,
        value: Vec<u8>,
        revision: i64,
        lease: i64,
        allow_forward: bool,
        deadline: Admission,
    ) -> Result<(i64, Option<KeyValue>, bool), BackendError> {
        if !self.cfg.is_clustered() {
            let _wg = acquire_before(deadline, self.write_mu.lock()).await?;
            let term = self.store.meta().0.max(1);
            let (rec_opt, cur_rev, _, kv, ok) =
                self.store.prepare_update(term, key, value, revision, lease);
            if !ok {
                return Ok((cur_rev, kv, false));
            }
            let rec = rec_opt.unwrap();
            let rev = rec.revision;
            self.store.commit_records_async(vec![rec]).await?;
            return Ok((rev, kv, true));
        }

        let max_attempts = if allow_forward { 6 } else { 1 };
        for _ in 0..max_attempts {
            if expired(deadline) {
                return Err(BackendError::NoLeader);
            }
            let (mut has_quorum, mut writer_id, mut writer_addr, _, _) = self.cluster_role();
            if !has_quorum {
                self.probe_before(deadline).await;
                let r = self.cluster_role();
                has_quorum = r.0;
                writer_id = r.1;
                writer_addr = r.2;
                if !has_quorum {
                    return Err(BackendError::NoLeader);
                }
            }
            if writer_id != self.cfg.node_id {
                if !allow_forward {
                    return Err(BackendError::NoLeader);
                }
                match self
                    .forward_before(
                        &writer_addr,
                        ForwardWriteReq {
                            op: WRITE_OP_UPDATE,
                            key: key.to_string(),
                            value: Some(value.clone()),
                            revision,
                            lease,
                        },
                        deadline.map(|at| (writer_id.as_str(), at)),
                    )
                    .await?
                {
                    Some(resp) => {
                        if let Some(err) = code_to_error(resp.err_code, &resp.err_msg) {
                            return Err(err);
                        }
                        return Ok((resp.rev, resp.kv, resp.ok));
                    }
                    None => {
                        self.retry_before(deadline).await?;
                        continue;
                    }
                }
            }

            match self
                .grouped_before(
                    GroupOp::Update {
                        key: key.to_string(),
                        value: value.clone(),
                        revision,
                        lease,
                    },
                    deadline,
                )
                .await
            {
                Ok(GroupOut::Changed(rev, kv, ok)) => return Ok((rev, kv, ok)),
                Ok(_) => {
                    return Err(BackendError::Internal(
                        "group commit: unexpected result".into(),
                    ))
                }
                Err(BackendError::NoLeader) if allow_forward => {
                    self.retry_before(deadline).await?;
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
        Err(BackendError::NoLeader)
    }

    async fn delete_inner(
        self: &Arc<Self>,
        key: &str,
        revision: i64,
        allow_forward: bool,
    ) -> Result<(i64, Option<KeyValue>, bool), BackendError> {
        if !self.cfg.is_clustered() {
            let _wg = self.write_mu.lock().await;
            let term = self.store.meta().0.max(1);
            let (rec_opt, cur_rev, _, kv, ok) = self.store.prepare_delete(term, key, revision);
            if !ok {
                return Ok((cur_rev, kv, false));
            }
            let rec = rec_opt.unwrap();
            let rev = rec.revision;
            self.store.commit_records_async(vec![rec]).await?;
            return Ok((rev, kv, true));
        }

        let max_attempts = if allow_forward { 6 } else { 1 };
        for _ in 0..max_attempts {
            let (mut has_quorum, mut writer_id, mut writer_addr, _, _) = self.cluster_role();
            if !has_quorum {
                self.probe_peers().await;
                let r = self.cluster_role();
                has_quorum = r.0;
                writer_id = r.1;
                writer_addr = r.2;
                if !has_quorum {
                    return Err(BackendError::NoLeader);
                }
            }
            if writer_id != self.cfg.node_id {
                if !allow_forward {
                    return Err(BackendError::NoLeader);
                }
                match self
                    .forward_write(
                        &writer_addr,
                        ForwardWriteReq {
                            op: WRITE_OP_DELETE,
                            key: key.to_string(),
                            value: None,
                            revision,
                            lease: 0,
                        },
                    )
                    .await?
                {
                    Some(resp) => {
                        if let Some(err) = code_to_error(resp.err_code, &resp.err_msg) {
                            return Err(err);
                        }
                        return Ok((resp.rev, resp.kv, resp.ok));
                    }
                    None => {
                        self.wait_retry().await?;
                        continue;
                    }
                }
            }

            match self
                .grouped(GroupOp::Delete {
                    key: key.to_string(),
                    revision,
                })
                .await
            {
                Ok(GroupOut::Changed(rev, kv, ok)) => return Ok((rev, kv, ok)),
                Ok(_) => {
                    return Err(BackendError::Internal(
                        "group commit: unexpected result".into(),
                    ))
                }
                Err(BackendError::NoLeader) if allow_forward => {
                    self.wait_retry().await?;
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
        Err(BackendError::NoLeader)
    }

    async fn compact_inner(
        self: &Arc<Self>,
        revision: i64,
        allow_forward: bool,
    ) -> Result<i64, BackendError> {
        if !self.cfg.is_clustered() {
            let _wg = self.write_mu.lock().await;
            let term = self.store.meta().0.max(1);
            let (rec, cur_rev, _) = self.store.prepare_compact(term, revision)?;
            self.store.commit_records_async(vec![rec]).await?;
            return Ok(cur_rev);
        }

        let max_attempts = if allow_forward { 6 } else { 1 };
        for _ in 0..max_attempts {
            let (mut has_quorum, mut writer_id, mut writer_addr, _, _) = self.cluster_role();
            if !has_quorum {
                self.probe_peers().await;
                let r = self.cluster_role();
                has_quorum = r.0;
                writer_id = r.1;
                writer_addr = r.2;
                if !has_quorum {
                    return Err(BackendError::NoLeader);
                }
            }
            if writer_id != self.cfg.node_id {
                if !allow_forward {
                    return Err(BackendError::NoLeader);
                }
                match self
                    .forward_write(
                        &writer_addr,
                        ForwardWriteReq {
                            op: WRITE_OP_COMPACT,
                            key: String::new(),
                            value: None,
                            revision,
                            lease: 0,
                        },
                    )
                    .await?
                {
                    Some(resp) => {
                        if let Some(err) = code_to_error(resp.err_code, &resp.err_msg) {
                            return Err(err);
                        }
                        return Ok(resp.rev);
                    }
                    None => {
                        self.wait_retry().await?;
                        continue;
                    }
                }
            }

            let _wg = self.write_mu.lock().await;
            let term = match self.ensure_writer_synced().await {
                Ok(t) => t,
                Err(BackendError::NoLeader) if allow_forward => {
                    drop(_wg);
                    self.wait_retry().await?;
                    continue;
                }
                Err(e) => return Err(e),
            };
            let (rec, cur_rev, prev_term) = self.store.prepare_compact(term, revision)?;
            match self
                .replicate_batch_to_quorum(term, cur_rev, prev_term, vec![rec])
                .await
            {
                Ok(()) => return Ok(cur_rev),
                Err(BackendError::NoLeader) if allow_forward => {
                    drop(_wg);
                    self.wait_retry().await?;
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
        Err(BackendError::NoLeader)
    }

    async fn commit_batch_inner(
        self: &Arc<Self>,
        ops: Vec<BatchOp>,
        allow_forward: bool,
    ) -> Result<(i64, bool), BackendError> {
        if !self.cfg.is_clustered() {
            let _wg = self.write_mu.lock().await;
            let term = self.store.meta().0.max(1);
            let (records, _, _, ok) = self.store.prepare_batch(term, &ops)?;
            if !ok {
                return Ok((self.store.current_revision(), false));
            }
            if records.is_empty() {
                return Ok((self.store.current_revision(), true));
            }
            let rev = records
                .last()
                .map_or(self.store.current_revision(), |r| r.revision);
            self.store.commit_records_async(records).await?;
            return Ok((rev, true));
        }

        let max_attempts = if allow_forward { 6 } else { 1 };
        let encoded_ops = encode_batch_ops(&ops);
        for _ in 0..max_attempts {
            let (mut has_quorum, mut writer_id, mut writer_addr, _, _) = self.cluster_role();
            if !has_quorum {
                self.probe_peers().await;
                let r = self.cluster_role();
                has_quorum = r.0;
                writer_id = r.1;
                writer_addr = r.2;
                if !has_quorum {
                    return Err(BackendError::NoLeader);
                }
            }
            if writer_id != self.cfg.node_id {
                if !allow_forward {
                    return Err(BackendError::NoLeader);
                }
                match self
                    .forward_write(
                        &writer_addr,
                        ForwardWriteReq {
                            op: WRITE_OP_BATCH,
                            key: String::new(),
                            value: Some(encoded_ops.clone()),
                            revision: 0,
                            lease: 0,
                        },
                    )
                    .await?
                {
                    Some(resp) => {
                        if let Some(err) = code_to_error(resp.err_code, &resp.err_msg) {
                            return Err(err);
                        }
                        return Ok((resp.rev, resp.ok));
                    }
                    None => {
                        self.wait_retry().await?;
                        continue;
                    }
                }
            }

            let _wg = self.write_mu.lock().await;
            let term = match self.ensure_writer_synced().await {
                Ok(t) => t,
                Err(BackendError::NoLeader) if allow_forward => {
                    drop(_wg);
                    self.wait_retry().await?;
                    continue;
                }
                Err(e) => return Err(e),
            };
            let (records, prev_rev, prev_term, ok) = self.store.prepare_batch(term, &ops)?;
            if !ok {
                return Ok((prev_rev, false));
            }
            if records.is_empty() {
                return Ok((prev_rev, true));
            }
            let rev = records.last().map_or(prev_rev, |r| r.revision);
            match self
                .replicate_batch_to_quorum(term, prev_rev, prev_term, records)
                .await
            {
                Ok(()) => return Ok((rev, true)),
                Err(BackendError::NoLeader) if allow_forward => {
                    drop(_wg);
                    self.wait_retry().await?;
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
        Err(BackendError::NoLeader)
    }

    // ── Inbound ZAP Peer RPC Handlers ────────────────────────────────────────

    async fn handle_frame(self: &Arc<Self>, req: ZapFrame) -> ZapFrame {
        if self.halted() {
            return self.halted_reply(&req);
        }
        match req.msg_type {
            MSG_HEARTBEAT_REQ => self.handle_heartbeat(&req.payload).await,
            MSG_APPEND_REQ => self.handle_append(&req.payload).await,
            MSG_SNAPSHOT => self.handle_install_snapshot(&req.payload).await,
            MSG_SYNC_REQ => self.handle_sync(&req.payload).await,
            MSG_FORWARD_WRITE_REQ => self.handle_forward_write(&req.payload).await,
            MSG_READ_INDEX_REQ => self.handle_read_index(),
            MSG_BFT_VOTE_REQ => self.handle_bft_vote_req(&req.payload).await,
            MSG_BFT_COMMIT_REQ => self.handle_bft_commit_req(&req.payload).await,
            MSG_BFT_SYNC_REQ => self.handle_bft_sync(&req.payload),
            _ => ZapFrame {
                msg_type: MSG_APPEND_RESP,
                flags: 0,
                req_id: req.req_id,
                payload: encode_append_resp(&AppendResp {
                    err_msg: format!("quasar: unsupported msg type 0x{:02x}", req.msg_type),
                    ..Default::default()
                }),
            },
        }
    }

    async fn handle_heartbeat(&self, payload: &[u8]) -> ZapFrame {
        if let Ok(msg) = decode_heartbeat(payload) {
            self.ingest_heartbeat(msg).await;
        }
        let (_, writer_id, _, term, alive) = self.cluster_role();
        let (_, rev, last_term, compact_rev) = self.store.meta();
        ZapFrame {
            msg_type: MSG_HEARTBEAT_RESP,
            flags: 0,
            req_id: 0,
            payload: encode_heartbeat(&HeartbeatMsg {
                node_id: self.cfg.node_id.clone(),
                clock: Some(self.clock.stamp()),
                addr: self.cfg.advertise_addr.clone(),
                term,
                revision: rev,
                last_entry_term: last_term,
                compact_revision: compact_rev,
                writer_id,
                alive_count: alive.len() as u32,
            }),
        }
    }

    async fn handle_bft_vote_req(&self, payload: &[u8]) -> ZapFrame {
        let fail = |stale_term: bool, need_sync: bool, term: u64, rev: i64, msg: String| ZapFrame {
            msg_type: MSG_BFT_VOTE_RESP,
            flags: 0,
            req_id: 0,
            payload: encode_bft_vote_resp(&BftVoteResp {
                ok: false,
                stale_term,
                need_sync,
                term,
                revision: rev,
                vote_bytes: Vec::new(),
                err_msg: msg,
            }),
        };

        let Some(ref bft) = self.bft else {
            return fail(
                false,
                false,
                0,
                0,
                "quasar-bft: node is not configured for BFT voting".into(),
            );
        };
        let req = match decode_bft_vote_req(payload) {
            Ok(r) => r,
            Err(e) => return fail(false, false, 0, 0, e.to_string()),
        };
        let pos = match decode_position_bytes(&req.position_bytes) {
            Ok(p) => p,
            Err(e) => return fail(false, false, 0, 0, e.to_string()),
        };

        if !self.is_remote_member(&req.writer_id) {
            return fail(
                false,
                false,
                0,
                0,
                "quasar-bft: vote request from a writer that is not a configured member".into(),
            );
        }
        if !records_within(req.term, &req.records) {
            return fail(
                false,
                false,
                0,
                0,
                "quasar-bft: vote request carries a record from a later term than its own".into(),
            );
        }
        if !records_fit(&req.records) {
            return fail(
                false,
                false,
                0,
                0,
                "quasar-bft: vote request carries a key the log cannot hold".into(),
            );
        }
        self.note_writer(&req.writer_id, req.term);
        // The term is on disk before this member signs for it.
        let local_term = match self.follow(req.term, Some(&req.writer_id)).await {
            Ok(Grant::Granted(t)) => t,
            Ok(Grant::Stale(t)) => {
                return fail(
                    true,
                    false,
                    t,
                    self.store.current_revision(),
                    "stale term".into(),
                )
            }
            Err(e) => {
                return fail(
                    false,
                    false,
                    self.state.read().unwrap().term,
                    self.store.current_revision(),
                    e.to_string(),
                )
            }
        };

        if req.epoch_height != bft.config().epoch_height
            || pos.chain_id != bft.config().chain_id
            || pos.validator_set_root != bft.validator_set_root()
        {
            return fail(
                false,
                false,
                local_term,
                self.store.current_revision(),
                "quasar-bft: epoch/chain/validator_set_root mismatch".into(),
            );
        }
        if compute_records_digest(&req.records) != pos.payload_root {
            return fail(
                false,
                false,
                local_term,
                self.store.current_revision(),
                "quasar-bft: payload_root does not match records".into(),
            );
        }

        let local_rev = self.store.current_revision();
        if req.prev_rev > local_rev {
            return fail(
                false,
                true,
                local_term,
                local_rev,
                "follower behind; sync required".into(),
            );
        }

        let bft_clone = Arc::clone(bft);
        let vote_res = tokio::task::spawn_blocking(move || bft_clone.reserve_and_sign(&pos, true))
            .await
            .map_err(|e| format!("quasar-bft sign join: {e}"));
        match vote_res {
            Ok(Ok(vote)) => ZapFrame {
                msg_type: MSG_BFT_VOTE_RESP,
                flags: 0,
                req_id: 0,
                payload: encode_bft_vote_resp(&BftVoteResp {
                    ok: true,
                    stale_term: false,
                    need_sync: false,
                    term: local_term,
                    revision: local_rev,
                    vote_bytes: vote.encode(),
                    err_msg: String::new(),
                }),
            },
            Ok(Err(e)) => fail(false, false, local_term, local_rev, e.to_string()),
            Err(e) => fail(false, false, local_term, local_rev, e),
        }
    }

    async fn handle_bft_commit_req(&self, payload: &[u8]) -> ZapFrame {
        let resp_err = |stale_term: bool, term: u64, rev: i64, msg: String| ZapFrame {
            msg_type: MSG_BFT_COMMIT_RESP,
            flags: 0,
            req_id: 0,
            payload: encode_append_resp(&AppendResp {
                ok: false,
                need_sync: false,
                stale_term,
                term,
                revision: rev,
                err_msg: msg,
            }),
        };

        let Some(ref bft) = self.bft else {
            return resp_err(
                false,
                0,
                0,
                "quasar-bft: node is not configured for BFT commit".into(),
            );
        };
        let req = match decode_bft_commit_req(payload) {
            Ok(r) => r,
            Err(e) => return resp_err(false, 0, 0, e.to_string()),
        };
        if !self.is_remote_member(&req.writer_id) {
            return resp_err(
                false,
                0,
                0,
                "quasar-bft: commit from a writer that is not a configured member".into(),
            );
        }
        if !records_within(req.term, &req.records) {
            return resp_err(
                false,
                0,
                0,
                "quasar-bft: commit carries a record from a later term than its own".into(),
            );
        }
        if !records_fit(&req.records) {
            return resp_err(
                false,
                0,
                0,
                "quasar-bft: commit carries a key the log cannot hold".into(),
            );
        }
        let local_term = match self.follow(req.term, Some(&req.writer_id)).await {
            Ok(Grant::Granted(t)) => t,
            Ok(Grant::Stale(t)) => {
                return resp_err(true, t, self.store.current_revision(), "stale term".into())
            }
            Err(e) => {
                return resp_err(
                    false,
                    self.state.read().unwrap().term,
                    self.store.current_revision(),
                    e.to_string(),
                )
            }
        };

        let cert = match decode_quorum_cert(&req.cert_bytes) {
            Ok(c) => c,
            Err(e) => {
                return resp_err(
                    false,
                    local_term,
                    self.store.current_revision(),
                    e.to_string(),
                )
            }
        };
        if compute_records_digest(&req.records) != cert.position.payload_root {
            return resp_err(
                false,
                local_term,
                self.store.current_revision(),
                "quasar-bft: commit payload_root mismatch".into(),
            );
        }

        let _sync_guard = self.sync_mu.lock().await;
        let bundle_bytes = encode_records_bundle(&req.records);
        let bft_clone = Arc::clone(bft);
        let admit_res = tokio::task::spawn_blocking(move || {
            bft_clone.admit_and_persist_cert_with_bundle(&cert, Some(&bundle_bytes))
        })
        .await
        .map_err(|e| format!("quasar-bft admit join: {e}"));
        match admit_res {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                return resp_err(
                    false,
                    local_term,
                    self.store.current_revision(),
                    e.to_string(),
                )
            }
            Err(e) => return resp_err(false, local_term, self.store.current_revision(), e),
        }

        if let Err(e) = self.store.commit_records_async(req.records).await {
            return resp_err(
                false,
                local_term,
                self.store.current_revision(),
                e.to_string(),
            );
        }

        ZapFrame {
            msg_type: MSG_BFT_COMMIT_RESP,
            flags: 0,
            req_id: 0,
            payload: encode_append_resp(&AppendResp {
                ok: true,
                term: local_term,
                revision: self.store.current_revision(),
                ..Default::default()
            }),
        }
    }

    fn handle_bft_sync(&self, payload: &[u8]) -> ZapFrame {
        let Some(ref bft) = self.bft else {
            return ZapFrame {
                msg_type: MSG_BFT_SYNC_RESP,
                flags: 0,
                req_id: 0,
                payload: encode_bft_sync_resp(&BftSyncResp::default()),
            };
        };
        let from_height = decode_bft_sync_req(payload)
            .map(|r| r.from_height)
            .unwrap_or(0);
        let bundles = bft.certified_bundles_after(from_height);
        let term = self.state.read().unwrap().term;
        ZapFrame {
            msg_type: MSG_BFT_SYNC_RESP,
            flags: 0,
            req_id: 0,
            payload: encode_bft_sync_resp(&BftSyncResp { term, bundles }),
        }
    }

    async fn handle_append(&self, payload: &[u8]) -> ZapFrame {
        if self.bft.is_some() {
            return ZapFrame {
                msg_type: MSG_APPEND_RESP,
                flags: 0,
                req_id: 0,
                payload: encode_append_resp(&AppendResp {
                    err_msg: "quasar-bft: uncertified append forbidden; QuorumCert required".into(),
                    ..Default::default()
                }),
            };
        }
        let req = match decode_append_req(payload) {
            Ok(r) => r,
            Err(e) => {
                return ZapFrame {
                    msg_type: MSG_APPEND_RESP,
                    flags: 0,
                    req_id: 0,
                    payload: encode_append_resp(&AppendResp {
                        err_msg: e.to_string(),
                        ..Default::default()
                    }),
                };
            }
        };

        if !self.is_remote_member(&req.writer_id) {
            return refusal("quasar: append from a writer that is not a configured member");
        }
        if !records_within(req.term, &req.records) {
            return refusal("quasar: append carries a record from a later term than its own");
        }
        if !records_fit(&req.records) {
            return refusal("quasar: append carries a key the log cannot hold");
        }
        self.note_writer(&req.writer_id, req.term);
        // The term and the writer are on disk before anything below can be
        // acknowledged.
        let local_term = match self.follow(req.term, Some(&req.writer_id)).await {
            Ok(Grant::Granted(t)) => t,
            Ok(Grant::Stale(t)) => {
                return ZapFrame {
                    msg_type: MSG_APPEND_RESP,
                    flags: 0,
                    req_id: 0,
                    payload: encode_append_resp(&AppendResp {
                        stale_term: true,
                        term: t,
                        revision: self.store.current_revision(),
                        ..Default::default()
                    }),
                }
            }
            Err(e) => {
                return ZapFrame {
                    msg_type: MSG_APPEND_RESP,
                    flags: 0,
                    req_id: 0,
                    payload: encode_append_resp(&AppendResp {
                        term: self.state.read().unwrap().term,
                        revision: self.store.current_revision(),
                        err_msg: e.to_string(),
                        ..Default::default()
                    }),
                }
            }
        };

        let _sync_guard = self.sync_mu.lock().await;
        let (_, local_rev, local_last_term, _) = self.store.meta();
        if req.prev_rev > local_rev {
            return ZapFrame {
                msg_type: MSG_APPEND_RESP,
                flags: 0,
                req_id: 0,
                payload: encode_append_resp(&AppendResp {
                    need_sync: true,
                    term: local_term,
                    revision: local_rev,
                    ..Default::default()
                }),
            };
        }
        if req.prev_rev == local_rev
            && local_rev > 0
            && req.prev_term != 0
            && req.prev_term != local_last_term
        {
            return ZapFrame {
                msg_type: MSG_APPEND_RESP,
                flags: 0,
                req_id: 0,
                payload: encode_append_resp(&AppendResp {
                    need_sync: true,
                    term: local_term,
                    revision: 0,
                    ..Default::default()
                }),
            };
        }

        let rival = match *self.inflight.borrow() {
            Some((lo, hi)) => {
                req.writer_id != self.cfg.node_id
                    && req.records.iter().any(|r| {
                        r.rec_type == crate::ha::zap::MSG_LOG_ENTRY
                            && r.revision >= lo
                            && r.revision <= hi
                    })
            }
            None => false,
        };
        if rival || self.store.conflicts_with_log(&req.records) {
            return ZapFrame {
                msg_type: MSG_APPEND_RESP,
                flags: 0,
                req_id: 0,
                payload: encode_append_resp(&AppendResp {
                    term: local_term,
                    revision: local_rev,
                    err_msg: "append conflicts with a committed entry".into(),
                    ..Default::default()
                }),
            };
        }

        if let Err(e) = self.store.commit_records_async(req.records).await {
            return ZapFrame {
                msg_type: MSG_APPEND_RESP,
                flags: 0,
                req_id: 0,
                payload: encode_append_resp(&AppendResp {
                    need_sync: true,
                    term: local_term,
                    revision: self.store.current_revision(),
                    err_msg: e.to_string(),
                    ..Default::default()
                }),
            };
        }

        ZapFrame {
            msg_type: MSG_APPEND_RESP,
            flags: 0,
            req_id: 0,
            payload: encode_append_resp(&AppendResp {
                ok: true,
                term: local_term,
                revision: self.store.current_revision(),
                ..Default::default()
            }),
        }
    }

    async fn handle_install_snapshot(&self, payload: &[u8]) -> ZapFrame {
        if self.bft.is_some() {
            return ZapFrame {
                msg_type: MSG_APPEND_RESP,
                flags: 0,
                req_id: 0,
                payload: encode_append_resp(&AppendResp {
                    err_msg: "quasar-bft: uncertified snapshot forbidden; QuorumCert required"
                        .into(),
                    ..Default::default()
                }),
            };
        }
        let snap = match decode_snapshot_payload(payload) {
            Ok(s) => s,
            Err(e) => {
                return ZapFrame {
                    msg_type: MSG_APPEND_RESP,
                    flags: 0,
                    req_id: 0,
                    payload: encode_append_resp(&AppendResp {
                        err_msg: e.to_string(),
                        ..Default::default()
                    }),
                };
            }
        };

        if !snapshot_within(&snap) {
            return refusal("quasar: snapshot carries a record from a later term than its own");
        }
        if !snapshot_fits(&snap) {
            return refusal("quasar: invalid snapshot key or log revision");
        }
        let local_term = match self.follow(snap.term, None).await {
            Ok(Grant::Granted(t)) => t,
            Ok(Grant::Stale(t)) => {
                return ZapFrame {
                    msg_type: MSG_APPEND_RESP,
                    flags: 0,
                    req_id: 0,
                    payload: encode_append_resp(&AppendResp {
                        stale_term: true,
                        term: t,
                        revision: self.store.current_revision(),
                        ..Default::default()
                    }),
                }
            }
            Err(e) => {
                return ZapFrame {
                    msg_type: MSG_APPEND_RESP,
                    flags: 0,
                    req_id: 0,
                    payload: encode_append_resp(&AppendResp {
                        term: self.state.read().unwrap().term,
                        revision: self.store.current_revision(),
                        err_msg: e.to_string(),
                        ..Default::default()
                    }),
                }
            }
        };

        let _sync_guard = self.sync_mu.lock().await;
        // A pushed snapshot may only move this replica forward. One that is
        // behind, or that forks at the same revision, comes from a writer that
        // lacks entries this replica holds; installing it would erase them.
        let (_, held_rev, held_term, _) = self.store.meta();
        if snap.current_revision < held_rev
            || (snap.current_revision == held_rev
                && held_rev > 0
                && snap.last_entry_term != held_term)
        {
            return ZapFrame {
                msg_type: MSG_APPEND_RESP,
                flags: 0,
                req_id: 0,
                payload: encode_append_resp(&AppendResp {
                    term: local_term,
                    revision: held_rev,
                    err_msg: "snapshot would erase committed entries".into(),
                    ..Default::default()
                }),
            };
        }
        match self.store.install_snapshot_async(snap).await {
            Ok(true) => {}
            // A commit landed between the check above and the install.
            Ok(false) => {
                return ZapFrame {
                    msg_type: MSG_APPEND_RESP,
                    flags: 0,
                    req_id: 0,
                    payload: encode_append_resp(&AppendResp {
                        term: local_term,
                        revision: self.store.current_revision(),
                        err_msg: "snapshot would erase committed entries".into(),
                        ..Default::default()
                    }),
                };
            }
            Err(e) => {
                return ZapFrame {
                    msg_type: MSG_APPEND_RESP,
                    flags: 0,
                    req_id: 0,
                    payload: encode_append_resp(&AppendResp {
                        err_msg: e.to_string(),
                        ..Default::default()
                    }),
                };
            }
        }

        ZapFrame {
            msg_type: MSG_APPEND_RESP,
            flags: 0,
            req_id: 0,
            payload: encode_append_resp(&AppendResp {
                ok: true,
                term: local_term,
                revision: self.store.current_revision(),
                ..Default::default()
            }),
        }
    }

    async fn handle_sync(self: &Arc<Self>, payload: &[u8]) -> ZapFrame {
        let req = match decode_sync_req(payload) {
            Ok(r) => r,
            Err(_) => {
                return ZapFrame {
                    msg_type: MSG_SYNC_RESP,
                    flags: 0,
                    req_id: 0,
                    payload: encode_sync_resp(&SyncResp::default()),
                };
            }
        };
        let store = Arc::clone(&self.store);
        let Ok(Ok(mut resp)) = tokio::task::spawn_blocking(move || {
            store.sync_payload(req.from_rev, req.force_snapshot)
        })
        .await
        else {
            return refusal("quasar: synchronization data unavailable");
        };
        let term = self.state.read().unwrap().term;
        if term > resp.term {
            resp.term = term;
        }
        ZapFrame {
            msg_type: MSG_SYNC_RESP,
            flags: 0,
            req_id: 0,
            payload: encode_sync_resp(&resp),
        }
    }

    /// Answers a read barrier with this node's term and revision. Any member
    /// answers; the asker needs a quorum of answers, not a particular writer.
    fn handle_read_index(&self) -> ZapFrame {
        let (_, writer_id, _, term, _) = self.cluster_role();
        ZapFrame {
            msg_type: MSG_READ_INDEX_RESP,
            flags: 0,
            req_id: 0,
            payload: encode_read_index_resp(&ReadIndexResp {
                ok: true,
                term,
                revision: self.store.current_revision(),
                writer_id,
            }),
        }
    }

    async fn handle_forward_write(self: &Arc<Self>, payload: &[u8]) -> ZapFrame {
        let (req, limit) = match decode_forward_write_req(payload) {
            Ok(r) => r,
            Err(e) => {
                let err = BackendError::Internal(e.to_string());
                let (code, msg) = error_to_code(Some(&err));
                return ZapFrame {
                    msg_type: MSG_FORWARD_WRITE_RESP,
                    flags: 0,
                    req_id: 0,
                    payload: encode_forward_write_resp(&ForwardWriteResp {
                        err_code: code,
                        err_msg: msg,
                        ..Default::default()
                    }),
                };
            }
        };

        let deadline = limit.map(|d| self.clock.receive(d));
        let mut resp = ForwardWriteResp::default();
        let op_err: Option<BackendError> = match req.op {
            WRITE_OP_CREATE => {
                match self
                    .create_inner(
                        &req.key,
                        req.value.unwrap_or_default(),
                        req.lease,
                        false,
                        deadline,
                    )
                    .await
                {
                    Ok(rev) => {
                        resp.rev = rev;
                        resp.ok = true;
                        None
                    }
                    Err(e) => Some(e),
                }
            }
            WRITE_OP_UPDATE => {
                match self
                    .update_inner(
                        &req.key,
                        req.value.unwrap_or_default(),
                        req.revision,
                        req.lease,
                        false,
                        deadline,
                    )
                    .await
                {
                    Ok((rev, kv, ok)) => {
                        resp.rev = rev;
                        resp.kv = kv;
                        resp.ok = ok;
                        None
                    }
                    Err(e) => Some(e),
                }
            }
            WRITE_OP_DELETE => match self.delete_inner(&req.key, req.revision, false).await {
                Ok((rev, kv, ok)) => {
                    resp.rev = rev;
                    resp.kv = kv;
                    resp.ok = ok;
                    None
                }
                Err(e) => Some(e),
            },
            WRITE_OP_COMPACT => match self.compact_inner(req.revision, false).await {
                Ok(rev) => {
                    resp.rev = rev;
                    resp.ok = true;
                    None
                }
                Err(e) => Some(e),
            },
            WRITE_OP_BATCH => match decode_batch_ops(&req.value.unwrap_or_default()) {
                Ok(ops) => match self.commit_batch_inner(ops, false).await {
                    Ok((rev, ok)) => {
                        resp.rev = rev;
                        resp.ok = ok;
                        None
                    }
                    Err(e) => Some(e),
                },
                Err(e) => Some(BackendError::Internal(format!(
                    "quasar decode batch ops: {e}"
                ))),
            },
            _ => Some(BackendError::Internal(
                "quasar: unknown forwarded write op".into(),
            )),
        };

        let (code, msg) = error_to_code(op_err.as_ref());
        resp.err_code = if code == ERR_CODE_NO_LEADER && expired(deadline) {
            ERR_CODE_EXPIRED
        } else {
            code
        };
        resp.err_msg = msg;
        ZapFrame {
            msg_type: MSG_FORWARD_WRITE_RESP,
            flags: 0,
            req_id: 0,
            payload: encode_forward_write_resp(&resp),
        }
    }

    // The committed log drives this index. Only the elected writer may submit
    // an expiry, through the same revision-checked quorum path as a client.
    fn spawn_lease_expiry(self: &Arc<Self>) {
        let this = Arc::clone(self);
        let h = tokio::spawn(async move {
            let mut changes = this.store.subscribe_rev();
            let mut cursor = None;
            let mut leases: HashMap<String, (i64, Instant, u32)> = HashMap::new();
            let mut deadlines = BTreeSet::new();
            let mut refresh = true;
            while !this.closed.load(Ordering::Acquire) {
                if refresh {
                    let (next_cursor, reset, entries) = this.store.lease_changes(cursor);
                    let replaced = cursor.is_some_and(|c| c.generation != next_cursor.generation);
                    cursor = Some(next_cursor);
                    let now = Instant::now();
                    let mut previous = if reset {
                        deadlines.clear();
                        // A replacement can reuse both the key and its revision.
                        // Preserve existing timers only across ordinary compaction.
                        if replaced {
                            leases.clear();
                        }
                        std::mem::take(&mut leases)
                    } else {
                        HashMap::new()
                    };
                    for e in entries {
                        if let Some((_, at, _)) = leases.remove(&e.key) {
                            deadlines.remove(&(at, e.key.clone()));
                        }
                        if e.deleted || e.lease <= 0 {
                            continue;
                        }
                        // An unrepresentable deadline must never panic the
                        // expiry task or cause an early delete.
                        let Some(at) = now.checked_add(Duration::from_secs(e.lease as u64)) else {
                            continue;
                        };
                        let lease = previous
                            .remove(&e.key)
                            .filter(|(revision, ..)| *revision == e.revision)
                            .unwrap_or((e.revision, at, 0));
                        deadlines.insert((lease.1, e.key.clone()));
                        leases.insert(e.key.clone(), lease);
                    }
                    refresh = false;
                }

                let next = deadlines.first().map(|(at, _)| *at);
                let waiting = this.expiry_waiting.load(Ordering::Acquire);
                tokio::select! {
                    _ = this.stop_notify.notified() => return,
                    changed = changes.changed() => {
                        if changed.is_err() {
                            return;
                        }
                        refresh = true;
                        continue;
                    }
                    _ = this.expiry_writer.notified() => {}
                    _ = async {
                        if let Some(at) = next {
                            tokio::time::sleep_until(at.into()).await;
                        }
                    }, if next.is_some() && !waiting => {}
                }
                let Some((at, key)) = deadlines.first() else {
                    continue;
                };
                if *at > Instant::now() {
                    continue;
                }
                let (quorum, writer, ..) = this.cluster_role();
                if !quorum || writer != this.cfg.node_id {
                    this.expiry_waiting.store(true, Ordering::Release);
                    continue;
                }
                let key = key.clone();
                deadlines.pop_first();
                let (revision, _, failures) = leases.remove(&key).unwrap();
                // Never forward stale expiry work after a leadership change.
                let failed = if this.cfg.is_clustered() {
                    let generation = cursor.expect("deadline requires a lease index").generation;
                    this.grouped(GroupOp::Expire {
                        key: key.clone(),
                        revision,
                        generation,
                    })
                    .await
                    .is_err()
                } else {
                    this.delete_inner(&key, revision, false).await.is_err()
                };
                if failed {
                    let delay = (1u64 << failures.min(4)).min(15);
                    let at = Instant::now() + Duration::from_secs(delay);
                    deadlines.insert((at, key.clone()));
                    leases.insert(key, (revision, at, failures.saturating_add(1)));
                }
            }
        });
        self.bg_tasks.lock().unwrap().push(h);
    }
}

#[async_trait::async_trait]
impl StorageBackend for Arc<QuasarBackend> {
    async fn start(&self) -> Result<(), BackendError> {
        if self.is_clustered() {
            let deadline = Instant::now() + Duration::from_secs(60);
            loop {
                self.probe_peers().await;
                if self.cluster_role().0 {
                    break;
                }
                if Instant::now() >= deadline {
                    return Err(BackendError::Internal(format!(
                        "quasar[{}]: quorum ({}) not reached within 60s",
                        self.cfg.node_id,
                        self.quorum()
                    )));
                }
                if self.closed.load(Ordering::Acquire) {
                    return Err(BackendError::Internal("quasar: backend closed".into()));
                }
                tokio::time::sleep(self.cfg.heartbeat_interval).await;
            }
        }

        // Seed /registry/health on brand-new datastores (matching Kine rev=2 convention).
        if self.store.current_revision() == 0 {
            match self
                .create_inner(HEALTH_KEY, HEALTH_VAL.to_vec(), 0, true, None)
                .await
            {
                Ok(rev) if rev == 1 => {
                    let _ = self
                        .update_inner(HEALTH_KEY, HEALTH_VAL.to_vec(), rev, 0, true, None)
                        .await;
                }
                Ok(_) | Err(BackendError::KeyExists) => {}
                Err(e) => {
                    eprintln!(
                        "quasar[{}]: failed to seed health check key: {e}",
                        self.cfg.node_id
                    );
                }
            }
        }

        self.spawn_lease_expiry();
        Ok(())
    }

    async fn stop(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.stop_notify.notify_waiters();
        let tasks = std::mem::take(&mut *self.bg_tasks.lock().unwrap());
        for t in tasks {
            t.abort();
        }
        let repair = self.probe_repair.lock().unwrap().take();
        if let Some(task) = repair {
            // stop_notify interrupts waits; an apply in progress must drain.
            let _ = task.await;
        }
        // A caller can disconnect while its batch is still replicating.
        // Let its owner finish before closing transport or storage.
        drop(self.write_mu.lock().await);
        self.transport.close().await;
        // A promise on its way to the disk ends before the folder is given up.
        drop(self.promise_mu.lock().await);
        let _ = self.store.close_async().await;
        if let Some(ref bft) = self.bft {
            bft.close_async().await;
        }
    }

    async fn current_revision(&self) -> Result<i64, BackendError> {
        self.ensure_linearizable_read().await?;
        Ok(self.store.current_revision())
    }

    async fn get(
        &self,
        key: &str,
        revision: i64,
        keys_only: bool,
    ) -> Result<(i64, Option<KeyValue>), BackendError> {
        if revision == 0 {
            self.ensure_linearizable_read().await?;
        } else {
            self.ensure_revision(revision).await?;
        }
        match self.store.get_in_memory(key, revision, keys_only)? {
            (rev, None) => Ok((rev, None)),
            (rev, Some(Ok(kv))) => Ok((rev, Some(kv))),
            (rev, Some(Err(entry))) => {
                let store = Arc::clone(&self.store);
                let kv = tokio::task::spawn_blocking(move || store.hydrate_entry(&entry))
                    .await
                    .map_err(|e| BackendError::Internal(format!("quasar get join: {e}")))?;
                Ok((rev, Some(kv)))
            }
        }
    }

    async fn list(
        &self,
        key: &str,
        end: &str,
        limit: i64,
        revision: i64,
        keys_only: bool,
    ) -> Result<(i64, Vec<KeyValue>), BackendError> {
        if revision == 0 {
            self.ensure_linearizable_read().await?;
        } else {
            self.ensure_revision(revision).await?;
        }
        match self
            .store
            .list_in_memory(key, end, limit, revision, keys_only)?
        {
            (rev, Ok(kvs)) => Ok((rev, kvs)),
            (rev, Err(entries)) => {
                let store = Arc::clone(&self.store);
                let kvs = tokio::task::spawn_blocking(move || store.hydrate_list(&entries))
                    .await
                    .map_err(|e| BackendError::Internal(format!("quasar list join: {e}")))?;
                Ok((rev, kvs))
            }
        }
    }

    async fn children(
        &self,
        prefix: &str,
        revision: i64,
        keys_only: bool,
    ) -> Result<(i64, Vec<KeyValue>), BackendError> {
        if revision == 0 {
            self.ensure_linearizable_read().await?;
        } else {
            self.ensure_revision(revision).await?;
        }
        let store = Arc::clone(&self.store);
        let prefix = prefix.to_string();
        tokio::task::spawn_blocking(move || store.children(&prefix, revision, keys_only))
            .await
            .map_err(|e| BackendError::Internal(format!("quasar children join: {e}")))?
    }

    async fn count(&self, key: &str, end: &str, revision: i64) -> Result<(i64, i64), BackendError> {
        if revision == 0 {
            self.ensure_linearizable_read().await?;
        } else {
            self.ensure_revision(revision).await?;
        }
        self.store.count(key, end, revision)
    }

    async fn create(&self, key: &str, value: Vec<u8>, lease: i64) -> Result<i64, BackendError> {
        self.create_inner(key, value, lease, true, None).await
    }

    async fn update(
        &self,
        key: &str,
        value: Vec<u8>,
        revision: i64,
        lease: i64,
    ) -> Result<(i64, Option<KeyValue>, bool), BackendError> {
        self.update_inner(key, value, revision, lease, true, None)
            .await
    }

    async fn compare_before(
        &self,
        key: &str,
        value: Vec<u8>,
        revision: Option<i64>,
        deadline: tokio::time::Instant,
    ) -> Result<Option<i64>, BackendError> {
        match revision {
            None => match self.create_inner(key, value, 0, true, Some(deadline)).await {
                Ok(rev) => Ok(Some(rev)),
                Err(BackendError::KeyExists) => Ok(None),
                Err(e) => Err(e),
            },
            Some(rev) => self
                .update_inner(key, value, rev, 0, true, Some(deadline))
                .await
                .map(|(n, _, ok)| ok.then_some(n)),
        }
    }

    async fn delete(
        &self,
        key: &str,
        revision: i64,
    ) -> Result<(i64, Option<KeyValue>, bool), BackendError> {
        self.delete_inner(key, revision, true).await
    }

    async fn compact(&self, revision: i64) -> Result<i64, BackendError> {
        self.compact_inner(revision, true).await
    }

    async fn commit_batch(&self, ops: Vec<BatchOp>) -> Result<(i64, bool), BackendError> {
        self.commit_batch_inner(ops, true).await
    }

    async fn watch(&self, revision: i64) -> WatchResult {
        self.watch_with_range(revision, "", "").await
    }

    async fn watch_with_range(&self, revision: i64, key: &str, end: &str) -> WatchResult {
        if self.cfg.is_clustered() && (revision == 0 || revision > self.store.current_revision()) {
            let _ = self.ensure_linearizable_read().await;
        }

        let (tx, rx) = mpsc::channel::<EventBatch>(100);
        let (init_batch, current_rev, compact_rev, init_err) = if revision == 0 {
            let cur = self.store.current_revision();
            (
                EventBatch {
                    events: Vec::new(),
                    current_rev: cur,
                },
                cur,
                0,
                None,
            )
        } else {
            match self.store.after_range(revision - 1, key, end) {
                Ok((batch, _)) => {
                    let cur = batch.current_rev;
                    (batch, cur, 0, None)
                }
                Err((batch, crev, err)) => {
                    let cur = batch.current_rev;
                    let is_compacted = matches!(err, BackendError::Compacted { .. });
                    (batch, cur, if is_compacted { crev } else { 0 }, Some(err))
                }
            }
        };

        let _ = tx.try_send(init_batch);
        if init_err.is_none() {
            let store = Arc::clone(&self.store);
            let mut rev_rx = store.subscribe_rev();
            let mut polled_rev = current_rev;
            let (key, end) = (key.to_owned(), end.to_owned());
            tokio::spawn(async move {
                loop {
                    if store.current_revision() <= polled_rev {
                        tokio::select! {
                            res = rev_rx.changed() => {
                                if res.is_err() {
                                    return;
                                }
                            }
                            _ = tx.closed() => return,
                        }
                    }
                    match store.after_range(polled_rev, &key, &end) {
                        Ok((batch, _)) => {
                            if batch.current_rev > polled_rev {
                                polled_rev = batch.current_rev;
                                if tx.send(batch).await.is_err() {
                                    return;
                                }
                            }
                        }
                        // Compaction overtook this watcher: changes it has not seen
                        // are gone. The end of the stream makes it list again.
                        Err(_) => return,
                    }
                }
            });
        }

        WatchResult {
            current_revision: current_rev,
            compact_revision: compact_rev,
            events: rx,
            error: init_err,
        }
    }

    async fn db_size(&self) -> Result<i64, BackendError> {
        let store = Arc::clone(&self.store);
        tokio::task::spawn_blocking(move || store.db_size())
            .await
            .map_err(|e| BackendError::Internal(format!("quasar db_size join: {e}")))
    }

    async fn step_down(&self) -> Result<bool, BackendError> {
        if !self.cfg.is_clustered() {
            return Ok(false);
        }
        let pause = self.cfg.lease_timeout.max(Duration::from_secs(15));
        let now = Instant::now();
        {
            let mut m = self.serving.lock().unwrap();
            let e = m.entry(self.cfg.node_id.clone()).or_insert(Serving {
                failures: 0,
                since: now,
                until: None,
            });
            e.until = Some(now + pause);
        }
        {
            let mut st = self.state.write().unwrap();
            if st.current_writer == self.cfg.node_id {
                st.current_writer.clear();
            }
        }
        // Broadcast a fresh probe round so healthy peers observe our latest revision
        // and immediately assume writer duties before this node reloads.
        self.probe_peers().await;
        Ok(true)
    }

    async fn reconfigure_members(
        &self,
        raw_peers: Vec<(String, String)>,
    ) -> Result<(Vec<String>, usize), BackendError> {
        if raw_peers.is_empty() {
            return Err(BackendError::Internal(
                "quasar: membership cannot be empty".into(),
            ));
        }
        let mut seen = HashSet::new();
        let mut new_peers = Vec::with_capacity(raw_peers.len());
        for (raw_id, raw_addr) in raw_peers {
            let id = raw_id.trim().to_string();
            let addr = raw_addr.trim().to_string();
            if id.is_empty() || addr.is_empty() {
                return Err(BackendError::Internal(
                    "quasar: every member requires non-empty id and addr".into(),
                ));
            }
            if !seen.insert(id.clone()) {
                return Err(BackendError::Internal(format!(
                    "quasar: duplicate member id {id:?}"
                )));
            }
            new_peers.push(PeerInfo { id, addr });
        }
        new_peers.sort_by(|a, b| a.id.cmp(&b.id));
        if self.bft.is_some() && new_peers.len() < MIN_BFT_COMMITTEE {
            return Err(BackendError::Internal(format!(
                "quasar-bft: cannot shrink below MIN_BFT_COMMITTEE ({MIN_BFT_COMMITTEE})"
            )));
        }
        let (has_quorum, _, _, _, _) = self.cluster_role();
        if self.is_clustered() && !has_quorum {
            return Err(BackendError::NoLeader);
        }
        let payload = serde_json::to_vec(&new_peers)
            .map_err(|e| BackendError::Internal(format!("encode members: {e}")))?;
        let rev = match self.get(HA_CLUSTER_MEMBERS_KEY, 0, false).await? {
            (_, None) => self.create(HA_CLUSTER_MEMBERS_KEY, payload, 0).await?,
            (_, Some(existing)) => {
                let (r, _, ok) = self
                    .update(HA_CLUSTER_MEMBERS_KEY, payload, existing.mod_revision, 0)
                    .await?;
                if !ok {
                    return Err(BackendError::Internal(
                        "quasar: concurrent membership update; retry".into(),
                    ));
                }
                r
            }
        };
        Ok(self.apply_membership_local(new_peers, rev))
    }

    fn has_quorum(&self) -> bool {
        // status() also measures db_size under the journal writer mutex. Health
        // checks run on async workers and need only the same live quorum view.
        self.cluster_role().0
    }

    fn members(&self) -> Vec<String> {
        self.member_ids()
    }

    fn ledger_position(&self) -> (u64, i64) {
        // Use the same term as status() without measuring journal disk space
        // on the async worker before a fence or keepalive.
        (self.cluster_role().3, self.store.current_revision())
    }

    fn status(&self) -> BackendStatus {
        let mut status = self.role_status();
        status.db_size = self.store.db_size();
        status
    }

    fn role_status(&self) -> BackendStatus {
        let (has_quorum, writer_id, _, term, alive_peers) = self.cluster_role();
        let (_, current_revision, _, compact_revision) = self.store.meta();
        BackendStatus {
            backend: "quasar".to_string(),
            storage_engine: "zapdb-3".to_string(),
            node_id: self.cfg.node_id.clone(),
            writer_id,
            has_quorum,
            term,
            current_revision,
            compact_revision,
            alive_peers,
            members: self.member_ids(),
            quorum: self.quorum(),
            db_size: 0,
            last_sync_error: self.sync_error.lock().unwrap().clone(),
            sync_failures: self.sync_failures.load(Ordering::Relaxed),
        }
    }
}

#[cfg(test)]
mod tests;

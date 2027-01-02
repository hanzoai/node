// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Pure native Rust Quasar+ZAP peer consensus (`:9999` Pure-PQ mTLS 1.3) and `QuasarBackend`.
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
    verify_negotiated_server_tls, QuasarZapTlsConfig, DEFAULT_QUASAR_ZAP_PORT,
};
use crate::ha::store::{
    position, records_fit, snapshot_fits, GroupOp, GroupOut, GroupResult, LogCheck, MvccStore,
    SYNC_PIECE,
};
use crate::ha::zap::{
    code_to_error, configure_low_latency_tcp, decode_append_req, decode_append_resp,
    decode_batch_ops, decode_bft_commit_req, decode_bft_sync_req, decode_bft_sync_resp,
    decode_bft_vote_req, decode_bft_vote_resp, decode_forward_write_req, decode_forward_write_resp,
    decode_heartbeat, decode_position_bytes, decode_read_index_resp, decode_records_bundle,
    decode_snapshot_payload, decode_snapshot_piece, decode_sync_req, decode_sync_resp,
    encode_append_req, encode_append_resp, encode_batch_ops, encode_bft_commit_req,
    encode_bft_sync_req, encode_bft_sync_resp, encode_bft_vote_req, encode_bft_vote_resp,
    encode_forward_write_req, encode_forward_write_resp, encode_heartbeat_confirmed,
    encode_position_bytes, encode_read_index_resp_at, encode_records_bundle,
    encode_snapshot_payload, encode_snapshot_piece, encode_sync_req_at, encode_sync_resp,
    error_to_code, heartbeat_confirmed, read_frame_async, read_index_last_term, sync_req_at,
    write_frame_async_with_buf, AppendReq, AppendResp, BftCommitReq, BftSyncReq, BftSyncResp,
    BftVoteReq, BftVoteResp, ForwardWriteReq, ForwardWriteResp, HeartbeatMsg, ReadIndexResp,
    SnapshotData, SnapshotPiece, SyncReq, SyncResp, WalRecord, ZapFrame, ERR_CODE_NONE,
    ERR_CODE_NO_LEADER, MSG_APPEND_REQ, MSG_APPEND_RESP, MSG_BFT_COMMIT_REQ, MSG_BFT_COMMIT_RESP,
    MSG_BFT_SYNC_REQ, MSG_BFT_SYNC_RESP, MSG_BFT_VOTE_REQ, MSG_BFT_VOTE_RESP, MSG_COMPACT,
    MSG_FORWARD_WRITE_REQ, MSG_FORWARD_WRITE_RESP, MSG_HEARTBEAT_REQ, MSG_HEARTBEAT_RESP,
    MSG_READ_INDEX_REQ, MSG_READ_INDEX_RESP, MSG_SNAPSHOT, MSG_SYNC_REQ, MSG_SYNC_RESP,
    WRITE_OP_BATCH, WRITE_OP_COMPACT, WRITE_OP_CREATE, WRITE_OP_DELETE, WRITE_OP_UPDATE,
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
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, Interest, ReadBuf};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::{mpsc, oneshot, watch, Mutex as AsyncMutex, Notify, OwnedMutexGuard, Semaphore};
use tokio::task::{JoinHandle, JoinSet};
use tokio_rustls::{TlsAcceptor, TlsConnector};

mod pull_mode;
use pull_mode::PullMode;
mod read_latency;
use read_latency::ReadLatency;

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
/// A forwarded write has its answer already. Bound only the local catch-up.
const CATCH_UP_MAX_WAIT: Duration = Duration::from_secs(10);

struct GroupSlot {
    id: u64,
    op: GroupOp,
    tx: oneshot::Sender<GroupResult>,
}

/// Local writer selection only. Count backoff by completed failure windows,
/// never by the number of callers that failed together.
#[derive(Default)]
enum Serving {
    #[default]
    Ready,
    Failing {
        since: Instant,
        last: Instant,
        count: u32,
        level: u32,
    },
    PassedOver {
        since: Instant,
        until: Instant,
        level: u32,
        revision: i64,
    },
    SteppedDown {
        until: Instant,
    },
}

impl Serving {
    fn until(&self) -> Option<Instant> {
        match *self {
            Self::PassedOver { until, .. } | Self::SteppedDown { until } => Some(until),
            _ => None,
        }
    }

    fn step_down_until(&mut self, deadline: Instant) {
        let until = self.until().map_or(deadline, |existing| existing.max(deadline));
        *self = Self::SteppedDown { until };
    }

    fn failed(&mut self, now: Instant, lease: Duration, revision: i64) -> Option<(Duration, u32, Duration)> {
        // Allow a writer a full lease plus scheduling/transport slack between
        // observations. Time spent deliberately paused isn't idle time.
        let gap = lease.saturating_mul(2);
        let (since, count, level) = match *self {
            Self::PassedOver { until, .. } | Self::SteppedDown { until } if now < until => return None,
            Self::PassedOver { until, level, .. } if now.duration_since(until) <= gap => (now, 1, level),
            Self::Failing { since, last, count, level } if now.duration_since(last) <= gap => {
                (since, count.saturating_add(1), level)
            }
            _ => (now, 1, 0),
        };
        let elapsed = now.duration_since(since);
        if count < 2 || elapsed < lease {
            *self = Self::Failing { since, last: now, count, level };
            return None;
        }
        let pause = lease * (1 << level);
        *self = Self::PassedOver {
            since: now,
            until: now + pause,
            level: (level + 1).min(3),
            revision,
        };
        Some((pause, count, elapsed))
    }
}

/// Takes a write back out of the queue if its caller goes away before a batch
/// has taken it: a write nobody waits for is never applied.
struct Queued<'a> {
    queue: &'a StdMutex<Vec<GroupSlot>>,
    id: u64,
}

impl Drop for Queued<'_> {
    fn drop(&mut self) {
        if let Ok(mut q) = self.queue.lock() {
            q.retain(|s| s.id != self.id);
        }
    }
}

const SERVER_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
// Opt-in so older requesters still receive a single ordinary response.
const SYNC_WANT_ACK: u16 = 0x4000;
const SYNC_ACCEPTED: u16 = 0x8000;
const MAX_POOL_IDLE: Duration = Duration::from_secs(300);
// Bound idle pooled `:9999` peer sockets to 4 per peer for multi-MB snapshot /
// sync transfers (`MSG_SYNC_REQ`, `MSG_BFT_SYNC_REQ`, `MSG_SNAPSHOT`).
// Memory-answered control/read RPCs (`MSG_HEARTBEAT_REQ`, `MSG_READ_INDEX_REQ`)
// share one persistent `MuxPeerConn` per peer (`MuxLane::Control`), and write /
// BFT consensus RPCs (`MSG_APPEND_REQ`, `MSG_FORWARD_WRITE_REQ`,
// `MSG_BFT_VOTE_REQ`, `MSG_BFT_COMMIT_REQ`) share a second persistent
// `MuxPeerConn` per peer (`MuxLane::Write`) so write bursts never thrash the
// socket pool or head-of-line block heartbeats.
const PEER_POOL_SIZE: usize = 4;
/// A dial runs on its own task with the rpc timeout, and no less than this,
/// however long its callers wait.
const DIAL_TIMEOUT_MIN: Duration = Duration::from_secs(2);
/// The wait before dialing again after a failed dial, doubled for each further
/// failure up to `DIAL_WAIT_MAX`.
const DIAL_WAIT: Duration = Duration::from_millis(50);
const DIAL_WAIT_MAX: Duration = Duration::from_secs(1);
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

/// Refresh interval for the peer source-IP allowlist (loopback is always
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
/// for the `:9999` Quasar consensus peer mesh. When enabled, BOTH inbound
/// listeners and outbound peer dials enforce Pure-PQ mTLS 1.3 with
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
    /// Optional fail-closed Pure-PQ mTLS 1.3 transport configuration for `:9999`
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

/// Normalizes a Quasar peer address (`host`, `host.zt`, `host:port`, `[v6]`,
/// or `zap+pq://host`) by defaulting bare hosts without an explicit port to
/// canonical Pure-PQ ZAP port `:9999` (`DEFAULT_QUASAR_ZAP_PORT`).
pub fn normalize_quasar_peer_addr(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let tail = crate::zap_ws::strip_zap_scheme(trimmed).unwrap_or(trimmed);
    let authority = tail.split(['/', '?', '#']).next().unwrap_or("").trim();
    if authority.is_empty() {
        return String::new();
    }
    if authority.parse::<SocketAddr>().is_ok() {
        return authority.to_string();
    }
    if let Some(inner) = authority.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return format!("[{inner}]:{DEFAULT_QUASAR_ZAP_PORT}");
    }
    if let Ok(ip) = authority.parse::<IpAddr>() {
        return SocketAddr::new(ip, DEFAULT_QUASAR_ZAP_PORT).to_string();
    }
    if let Some((host, port_str)) = authority.rsplit_once(':') {
        if !host.is_empty() && !host.contains(':') && port_str.parse::<u16>().is_ok() {
            return authority.to_string();
        }
    }
    format!("{authority}:{DEFAULT_QUASAR_ZAP_PORT}")
}

pub(crate) fn is_retired_peer_port_2380(addr: &str) -> bool {
    let trimmed = addr.trim();
    if trimmed.is_empty() {
        return false;
    }
    trimmed
        .parse::<SocketAddr>()
        .ok()
        .map(|sa| sa.port() == 2380)
        .unwrap_or_else(|| trimmed.ends_with(":2380"))
}

fn is_loopback_peer_addr(addr: &str) -> bool {
    let Some(host) = peer_addr_host(addr) else {
        return false;
    };
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Parses a `quasar:///path/to/dir?node-id=...&listen=...&advertise=...&peers=...` DSN.
pub fn parse_quasar_dsn(dsn: &str) -> Result<QuasarConfig, String> {
    parse_quasar_dsn_with_compat(dsn, false)
}

/// Parses a `quasar:///path/to/dir?...` DSN, optionally allowing retired `:2380`
/// peer listen addresses when `compat_2380` (`HANZO_QUASAR_COMPAT_2380=1`) is
/// enabled during zero-downtime Phase A rolling upgrades.
pub fn parse_quasar_dsn_with_compat(dsn: &str, compat_2380: bool) -> Result<QuasarConfig, String> {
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
    if !compat_2380 && is_retired_peer_port_2380(&listen_addr) {
        return Err(
            "quasar: retired plaintext peer port :2380 is forbidden; multiplex peer consensus on canonical Pure-PQ mTLS 1.3 port :9999"
                .into(),
        );
    }
    let mut advertise_addr = params
        .get("advertise")
        .map(|a| normalize_quasar_peer_addr(a))
        .unwrap_or_default();

    let mut peer_map: HashMap<String, String> = HashMap::new();
    if let Some(raw_peers) = params.get("peers") {
        for item in raw_peers.split(',') {
            let item = item.trim();
            if item.is_empty() {
                continue;
            }
            let Some((id, addr)) = item.split_once('@') else {
                return Err(format!(
                    "quasar: invalid peer entry {item:?} (expected id@host or id@host:port)"
                ));
            };
            let id = id.trim();
            let addr = normalize_quasar_peer_addr(addr);
            if id.is_empty() || addr.is_empty() {
                return Err(format!("quasar: invalid peer entry {item:?}"));
            }
            peer_map.insert(id.to_string(), addr);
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
    /// Whether a request has gone over it since it was dialed.
    used: bool,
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
                let (tx, empty_after) = {
                    let mut pending = reader_conn.pending.lock().unwrap();
                    let tx = pending.remove(&resp.req_id);
                    (tx, pending.is_empty())
                };
                if empty_after && !br.buffer().is_empty() {
                    // Unsolicited trailing bytes with no other in-flight requests
                    // spoil the stream framing; mark dead before waking the caller
                    // so subsequent calls never write into a doomed socket.
                    reader_conn.dead.store(true, Ordering::Release);
                    if let Some(tx) = tx {
                        let _ = tx.send(resp);
                    }
                    break;
                }
                if let Some(tx) = tx {
                    let _ = tx.send(resp);
                }
            }
            if let Some(reader_conn) = reader.upgrade() {
                reader_conn.dead.store(true, Ordering::Release);
                reader_conn.pending.lock().unwrap().clear();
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

impl CallFail {
    fn sync_error(self, protocol: &str) -> BackendError {
        if self.err.kind() == io::ErrorKind::TimedOut {
            BackendError::NoLeader
        } else {
            BackendError::Internal(format!("{protocol} sync rpc: {}", self.err))
        }
    }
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
    if !pc.used {
        let tcp = pc.stream.get_ref().tcp_ref();
        // A close behind unread handshake bytes shows only in the readiness.
        let ready = futures_util::FutureExt::now_or_never(tcp.ready(Interest::READABLE));
        if ready.is_some_and(|r| r.map_or(true, |r| r.is_read_closed())) {
            return false;
        }
        // Bytes of the handshake may still wait here: look, do not take.
        let mut byte = [0u8; 1];
        let mut buf = ReadBuf::new(&mut byte);
        let mut cx = Context::from_waker(futures_util::task::noop_waker_ref());
        return match tcp.poll_peek(&mut cx, &mut buf) {
            Poll::Pending => true,
            Poll::Ready(Ok(n)) => n > 0,
            Poll::Ready(Err(_)) => false,
        };
    }
    if !pc.stream.buffer().is_empty() {
        return false;
    }
    let mut probe = [0u8; 1];
    matches!(
        pc.stream.get_ref().tcp_ref().try_read(&mut probe),
        Err(e) if e.kind() == io::ErrorKind::WouldBlock
    )
}

/// How a dial ended, for every caller that waited for it.
type Dialed = Result<(), (io::ErrorKind, String)>;

/// The dials to one peer for one kind of connection: a multiplexed lane, or
/// the pool (`None`).
#[derive(Default)]
struct Dial {
    /// The dial under way.
    running: Option<watch::Receiver<Option<Dialed>>>,
    failures: u32,
    /// The next dial starts no sooner than this.
    next: Option<tokio::time::Instant>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum MuxLane {
    /// Memory-answered control/read RPCs (`MSG_HEARTBEAT_REQ`, `MSG_READ_INDEX_REQ`).
    Control,
    /// Write and BFT consensus RPCs (`MSG_APPEND_REQ`, `MSG_FORWARD_WRITE_REQ`,
    /// `MSG_BFT_VOTE_REQ`, `MSG_BFT_COMMIT_REQ`), isolated from `Control` so
    /// large appends never head-of-line block heartbeats.
    Write,
}

fn mux_lane_for(msg_type: u8) -> Option<MuxLane> {
    match msg_type {
        MSG_HEARTBEAT_REQ | MSG_READ_INDEX_REQ => Some(MuxLane::Control),
        MSG_APPEND_REQ | MSG_FORWARD_WRITE_REQ | MSG_BFT_VOTE_REQ | MSG_BFT_COMMIT_REQ => {
            Some(MuxLane::Write)
        }
        _ => None,
    }
}

struct ZapTransport {
    rpc_timeout: Duration,
    pools: StdMutex<HashMap<String, Vec<PooledConn>>>,
    mux_peers: StdMutex<HashMap<String, Arc<MuxPeerConn>>>,
    write_mux_peers: StdMutex<HashMap<String, Arc<MuxPeerConn>>>,
    dials: StdMutex<HashMap<(Option<MuxLane>, String), Dial>>,
    dialing: StdMutex<JoinSet<()>>,
    req_seq: AtomicU32,
    closed: AtomicBool,
    bound_addr: StdMutex<Option<SocketAddr>>,
    compat_bound_addr: StdMutex<Option<SocketAddr>>,
    accept_task: StdMutex<Option<JoinHandle<()>>>,
    inbound: StdMutex<JoinSet<()>>,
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

/// Defense-in-depth source-IP allowlist for standalone loopback peer listeners:
/// only loopback and configured Quasar member/local addresses may open peer RPC
/// connections. Production `:9999` peer consensus enforces Pure-PQ mTLS 1.3.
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
                // Mutual authentication is mandatory on `:9999` whenever peer TLS is enabled.
                tls.enabled = true;
                tls.require_client_cert = true;
                if tls.cert_pem.is_none() && tls.cert_path.is_none() {
                    return Err("quasar peer Pure-PQ mTLS requires a certificate".into());
                }
                if tls.key_pem.is_none() && tls.key_path.is_none() {
                    return Err("quasar peer Pure-PQ mTLS requires a private key".into());
                }
                if tls.ca_pem.is_none() && tls.ca_path.is_none() && !tls.has_federated_cas() {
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
            write_mux_peers: StdMutex::new(HashMap::new()),
            dials: StdMutex::new(HashMap::new()),
            dialing: StdMutex::new(JoinSet::new()),
            req_seq: AtomicU32::new(1),
            closed: AtomicBool::new(false),
            bound_addr: StdMutex::new(None),
            compat_bound_addr: StdMutex::new(None),
            accept_task: StdMutex::new(None),
            inbound: StdMutex::new(JoinSet::new()),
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

    // The listener, sessions and multiplexed handlers belong to one member
    // generation. An idle session can be blocked in read_frame_async when
    // stop runs. Dropping the listener alone leaves a final vote available
    // on every established connection. Serialize admission with shutdown,
    // but never hold the registry lock while polling a handler or doing I/O.
    fn spawn_inbound(&self, task: impl std::future::Future<Output = ()> + Send + 'static) {
        let mut inbound = self.inbound.lock().unwrap();
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        while inbound.try_join_next().is_some() {}
        inbound.spawn(task);
    }

    async fn start_listener(
        self: &Arc<Self>,
        listen_addr: &str,
        backend: Arc<QuasarBackend>,
    ) -> io::Result<SocketAddr> {
        self.start_listener_inner(listen_addr, backend, false).await
    }

    async fn start_listener_inner(
        self: &Arc<Self>,
        listen_addr: &str,
        backend: Arc<QuasarBackend>,
        compat_2380: bool,
    ) -> io::Result<SocketAddr> {
        if !compat_2380 && is_retired_peer_port_2380(listen_addr) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "quasar: refusing retired plaintext peer port :2380; multiplex peer consensus on canonical Pure-PQ mTLS 1.3 port :9999",
            ));
        }
        let ln = bind_reuseaddr_listener(listen_addr).await?;
        let local = ln.local_addr()?;
        if !compat_2380 && local.port() == 2380 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "quasar: refusing retired plaintext peer port :2380; multiplex peer consensus on canonical Pure-PQ mTLS 1.3 port :9999",
            ));
        }
        if !local.ip().is_loopback() && !self.tls_enabled() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "quasar: refusing plaintext peer listener on non-loopback {local}; Pure-PQ mTLS 1.3 (ML-KEM-1024 + ML-DSA-65/87) is mandatory"
                ),
            ));
        }
        *self.bound_addr.lock().unwrap() = Some(local);
        if compat_2380 && local.port() == 2380 {
            *self.compat_bound_addr.lock().unwrap() = Some(local);
        }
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
                        tr.spawn_inbound(async move {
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
        self.serve_frame_loop_parts(rh, wh, backend, None).await;
    }

    async fn serve_frame_loop_parts<R, W>(
        &self,
        rh: R,
        wh: W,
        backend: Arc<QuasarBackend>,
        ext_shutdown: Option<(Arc<AtomicBool>, Arc<Notify>)>,
    ) where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let mut br = BufReader::with_capacity(32 * 1024, rh);
        let (replies, mut failed) = Replies::new(wh);
        let writer = Arc::new(AsyncMutex::new(replies));
        let sem = Arc::new(Semaphore::new(MAX_CONN_IN_FLIGHT));

        while !self.closed.load(Ordering::Acquire) {
            if ext_shutdown
                .as_ref()
                .is_some_and(|(s, _)| s.load(Ordering::Acquire))
            {
                return;
            }
            let next = async {
                let read = tokio::time::timeout(SERVER_IDLE_TIMEOUT, read_frame_async(&mut br));
                let Ok(Ok(Some((frame, _)))) = read.await else {
                    return None;
                };
                let permit = sem.clone().acquire_owned().await.ok()?;
                Some((frame, permit))
            };
            let ext_notify = async {
                match &ext_shutdown {
                    Some((_, n)) => n.notified().await,
                    None => std::future::pending().await,
                }
            };
            let Some((req, permit)) = (tokio::select! {
                biased;
                _ = &mut failed => return,
                _ = ext_notify => return,
                pair = next => pair,
            }) else {
                return;
            };
            if self.closed.load(Ordering::Acquire)
                || ext_shutdown
                    .as_ref()
                    .is_some_and(|(s, _)| s.load(Ordering::Acquire))
            {
                return;
            }
            let backend = Arc::clone(&backend);
            let writer = Arc::clone(&writer);
            let rpc_timeout = self.rpc_timeout;
            self.spawn_inbound(async move {
                let _permit = permit;
                if backend.closed.load(Ordering::Acquire) {
                    return;
                }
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
                    let mut replies = writer.lock().await;
                    if backend.closed.load(Ordering::Acquire)
                        || !replies.send(&ack, rpc_timeout, node).await
                    {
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
                let mut replies = writer.lock().await;
                if !backend.closed.load(Ordering::Acquire) {
                    replies.send(&resp, write_timeout, node).await;
                }
            });
        }
    }

    fn mux_map(&self, lane: MuxLane) -> &StdMutex<HashMap<String, Arc<MuxPeerConn>>> {
        match lane {
            MuxLane::Control => &self.mux_peers,
            MuxLane::Write => &self.write_mux_peers,
        }
    }

    fn live_mux(&self, lane: MuxLane, addr: &str) -> Option<Arc<MuxPeerConn>> {
        self.mux_map(lane)
            .lock()
            .unwrap()
            .get(addr)
            .filter(|c| c.is_live() && !c.retired.load(Ordering::Acquire))
            .cloned()
    }

    async fn get_or_dial_mux(
        self: &Arc<Self>,
        lane: MuxLane,
        addr: &str,
        deadline: tokio::time::Instant,
    ) -> io::Result<Arc<MuxPeerConn>> {
        if let Some(conn) = self.live_mux(lane, addr) {
            return Ok(conn);
        }
        self.dialed(Some(lane), addr, deadline).await?;
        self.mux_map(lane)
            .lock()
            .unwrap()
            .get(addr)
            .cloned()
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "quasar transport closed"))
    }

    /// Waits until `deadline` for the dial to `addr` of this kind, starting one
    /// if none is under way. A caller that gives up leaves the dial running.
    async fn dialed(
        self: &Arc<Self>,
        lane: Option<MuxLane>,
        addr: &str,
        deadline: tokio::time::Instant,
    ) -> io::Result<()> {
        let mut outcome = self.start_dial(lane, addr);
        let done = tokio::time::timeout_at(deadline, async {
            outcome.wait_for(Option::is_some).await.map(|o| o.clone())
        })
        .await;
        match done {
            Ok(Ok(Some(Err((kind, why))))) => Err(io::Error::new(kind, why)),
            Ok(Ok(_)) => Ok(()),
            Ok(Err(_)) => Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "quasar transport closed",
            )),
            Err(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("quasar dial {addr} timed out"),
            )),
        }
    }

    fn start_dial(
        self: &Arc<Self>,
        lane: Option<MuxLane>,
        addr: &str,
    ) -> watch::Receiver<Option<Dialed>> {
        let key = (lane, addr.to_string());
        let mut dials = self.dials.lock().unwrap();
        // A dial can have ended since the caller looked for a connection.
        if lane.is_some_and(|l| self.live_mux(l, addr).is_some()) {
            return watch::channel(Some(Ok(()))).1;
        }
        let dial = dials.entry(key.clone()).or_default();
        if let Some(running) = &dial.running {
            if running.has_changed().is_ok() {
                return running.clone();
            }
        }
        let (tx, rx) = watch::channel(None);
        dial.running = Some(rx.clone());
        let next = dial.next;
        let mut dialing = self.dialing.lock().unwrap();
        if !self.closed.load(Ordering::Acquire) {
            while dialing.try_join_next().is_some() {}
            dialing.spawn(Arc::clone(self).run_dial(key, next, tx));
        }
        rx
    }

    async fn run_dial(
        self: Arc<Self>,
        key: (Option<MuxLane>, String),
        next: Option<tokio::time::Instant>,
        tx: watch::Sender<Option<Dialed>>,
    ) {
        if let Some(at) = next {
            tokio::time::sleep_until(at).await;
        }
        let timeout = self.rpc_timeout.max(DIAL_TIMEOUT_MIN);
        let made = self.dial_peer_stream(&key.1, timeout).await;
        let outcome = {
            let mut dials = self.dials.lock().unwrap();
            let dial = dials.entry(key.clone()).or_default();
            dial.running = None;
            match made {
                Ok(stream) => {
                    dial.failures = 0;
                    dial.next = None;
                    self.keep(key.0, &key.1, stream);
                    Ok(())
                }
                Err(e) => {
                    let wait = DIAL_WAIT
                        .saturating_mul(1 << dial.failures.min(5))
                        .min(DIAL_WAIT_MAX);
                    dial.failures = dial.failures.saturating_add(1);
                    dial.next = Some(tokio::time::Instant::now() + wait);
                    Err((e.kind(), e.to_string()))
                }
            }
        };
        let _ = tx.send(Some(outcome));
    }

    /// Puts a new connection where callers of its kind look for one.
    fn keep(&self, lane: Option<MuxLane>, addr: &str, stream: PeerStream) {
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        match lane {
            Some(lane) => {
                let conn = MuxPeerConn::from_stream(stream);
                self.mux_map(lane)
                    .lock()
                    .unwrap()
                    .insert(addr.to_string(), conn);
            }
            None => self.put_pooled(
                addr,
                PooledConn {
                    stream: BufReader::with_capacity(16 * 1024, stream),
                    write_buf: Vec::new(),
                    last_used: Instant::now(),
                    used: false,
                },
            ),
        }
    }

    /// `unused` takes only a connection no request has gone over.
    fn take_pooled(&self, addr: &str, unused: bool) -> Option<PooledConn> {
        let mut pools = self.pools.lock().unwrap();
        let list = pools.get_mut(addr)?;
        list.retain(|c| {
            // The server closes a connection that stays silent.
            let idle = if c.used {
                MAX_POOL_IDLE
            } else {
                SERVER_IDLE_TIMEOUT / 2
            };
            c.last_used.elapsed() <= idle && pooled_conn_is_live(c)
        });
        let found = list
            .iter()
            .rposition(|c| !unused || !c.used)
            .map(|i| list.remove(i));
        if list.is_empty() {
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
        // A new connection has a caller waiting for it: a used one makes room.
        if list.len() >= PEER_POOL_SIZE && !pc.used {
            if let Some(i) = list.iter().position(|c| c.used) {
                list.remove(i);
            }
        }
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
        if self.tls_connector.is_none() && !is_loopback_peer_addr(addr) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "quasar peer dial to non-loopback {addr} refused without Pure-PQ mTLS 1.3 (ML-KEM-1024 + ML-DSA-65/87)"
                ),
            ));
        }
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

    /// Request/response exchange that may be repeated: heartbeats, appends,
    /// syncs and read barriers are all idempotent. A failed exchange is tried
    /// once more on a fresh connection.
    async fn call(
        self: &Arc<Self>,
        addr: &str,
        msg_type: u8,
        payload: Vec<u8>,
        timeout: Duration,
    ) -> io::Result<ZapFrame> {
        self.exchange_inner(
            addr,
            msg_type,
            payload,
            tokio::time::Instant::now() + timeout,
            Some(timeout),
            2,
            false,
        )
        .await
        .map(|a| a.frame)
        .map_err(|f| f.err)
    }

    /// One attempt, never repeated: for requests that are not idempotent. The
    /// failure says whether the request may have reached the peer.
    async fn call_once(
        self: &Arc<Self>,
        addr: &str,
        msg_type: u8,
        payload: Vec<u8>,
        timeout: Duration,
    ) -> Result<ZapFrame, CallFail> {
        self.exchange_inner(
            addr,
            msg_type,
            payload,
            tokio::time::Instant::now() + timeout,
            Some(timeout),
            1,
            false,
        )
        .await
        .map(|a| a.frame)
    }

    async fn exchange(
        self: &Arc<Self>,
        addr: &str,
        msg_type: u8,
        payload: Vec<u8>,
        call_deadline: tokio::time::Instant,
        attempts: usize,
    ) -> Result<Answer, CallFail> {
        self.exchange_inner(addr, msg_type, payload, call_deadline, None, attempts, false)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn exchange_inner(
        self: &Arc<Self>,
        addr: &str,
        msg_type: u8,
        payload: Vec<u8>,
        call_deadline: tokio::time::Instant,
        per_attempt: Option<Duration>,
        attempts: usize,
        _owned_sync: bool,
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
        // Control/read RPCs share `MuxLane::Control` and write/BFT RPCs share a
        // separate `MuxLane::Write` so write bursts never thrash the `:9999`
        // pool or head-of-line block heartbeats. Multi-MB snapshot/sync RPCs
        // stay on dedicated pooled connections below.
        if let Some(lane) = mux_lane_for(msg_type) {
            for attempt in 0..attempts {
                let earlier = fate;
                let started = tokio::time::Instant::now();
                let deadline = match per_attempt {
                    Some(d) => {
                        if attempt == 0 {
                            call_deadline
                        } else {
                            started + d
                        }
                    }
                    None => call_deadline,
                };
                let start_deadline = deadline;

                let mux = match self.get_or_dial_mux(lane, addr, deadline).await {
                    Ok(c) => c,
                    Err(err) => return Err(CallFail { fate, err }),
                };

                let (tx, rx) = oneshot::channel();
                mux.pending.lock().unwrap().insert(req_id, tx);
                let _pending = PendingReply(&mux, req_id);

                let write_res = tokio::time::timeout_at(start_deadline, async {
                    let mut wguard = mux.writer.lock().await;
                    if !mux.is_live() || mux.retired.load(Ordering::Acquire) {
                        return Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "quasar: peer closed multiplexed connection",
                        ));
                    }
                    let (wh, buf) = &mut *wguard;
                    let whole = Whole(&mux);
                    write_request(wh, &frame, buf, &mut fate).await?;
                    std::mem::forget(whole);
                    Ok(())
                })
                .await;

                match write_res {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => {
                        // A write cut short has already ended the connection.
                        // One that was only retired still owes other replies.
                        // If the cached connection died before our write completed and
                        // we haven't redialed yet, redial once even for `attempts == 1`
                        // (`Fate` is still `NotSent`).
                        if fate == Fate::NotSent && attempt + 1 == attempts {
                            if let Ok(fresh) = self.get_or_dial_mux(lane, addr, deadline).await {
                                let (tx2, rx2) = oneshot::channel();
                                fresh.pending.lock().unwrap().insert(req_id, tx2);
                                let _pending2 = PendingReply(&fresh, req_id);
                                let wr2 = tokio::time::timeout_at(start_deadline, async {
                                    let mut wg = fresh.writer.lock().await;
                                    let (wh, buf) = &mut *wg;
                                    let whole = Whole(&fresh);
                                    write_request(wh, &frame, buf, &mut fate).await?;
                                    std::mem::forget(whole);
                                    Ok::<_, io::Error>(())
                                })
                                .await;
                                if let Ok(Ok(())) = wr2 {
                                    match tokio::time::timeout_at(deadline, rx2).await {
                                        Ok(Ok(resp)) => {
                                            return Ok(Answer {
                                                frame: resp,
                                                earlier,
                                            })
                                        }
                                        Ok(Err(_)) => {
                                            fresh.mark_dead();
                                            last_err = Some(io::Error::new(
                                                io::ErrorKind::UnexpectedEof,
                                                "quasar: peer closed connection",
                                            ));
                                        }
                                        Err(_) => {
                                            fresh.retired.store(true, Ordering::Release);
                                            last_err = Some(io::Error::new(
                                                io::ErrorKind::TimedOut,
                                                format!("quasar rpc to {addr} timed out"),
                                            ));
                                        }
                                    }
                                    break;
                                }
                            }
                        }
                        last_err = Some(e);
                        if per_attempt.is_none() && tokio::time::Instant::now() >= deadline {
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

                match tokio::time::timeout_at(deadline, rx).await {
                    Ok(Ok(resp)) => {
                        return Ok(Answer {
                            frame: resp,
                            earlier,
                        })
                    }
                    Ok(Err(_)) => {
                        mux.mark_dead();
                        last_err = Some(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "quasar: peer closed connection",
                        ));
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

        let call_start_deadline = call_started + start_budget;
        for attempt in 0..attempts {
            let remaining_start =
                call_start_deadline.saturating_duration_since(tokio::time::Instant::now());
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
            // A retry takes no connection that has carried a request before.
            let mut pc = loop {
                if let Some(c) = self.take_pooled(addr, attempt > 0) {
                    break c;
                }
                if let Err(err) = self.dialed(None, addr, call_start_deadline).await {
                    return Err(CallFail { fate, err });
                }
            };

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
                    pc.used = true;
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
            let _ = h.await;
        }
        let mut inbound = std::mem::take(&mut *self.inbound.lock().unwrap());
        inbound.shutdown().await;
        let mut dialing = std::mem::take(&mut *self.dialing.lock().unwrap());
        dialing.shutdown().await;
        self.pools.lock().unwrap().clear();
        for lane in [MuxLane::Control, MuxLane::Write] {
            for (_, conn) in self.mux_map(lane).lock().unwrap().drain() {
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
    /// Where the append ends when it is only a piece of what the peer lacks:
    /// it carries none of the new records, and the next piece starts here.
    through: Option<i64>,
}

/// A snapshot being received in pieces. It outlives the call that started it,
/// so that the next one goes on where it stopped.
struct Partial {
    addr: String,
    id: u64,
    bytes: Vec<u8>,
}

/// An encoded snapshot being sent in pieces.
#[derive(Clone)]
struct Image {
    id: u64,
    used: Instant,
    term: u64,
    compact_revision: i64,
    current_revision: i64,
    bytes: Arc<Vec<u8>>,
}

impl Image {
    fn piece(&self, offset: u64, term: u64) -> ZapFrame {
        let from = usize::try_from(offset).map_or(self.bytes.len(), |o| o.min(self.bytes.len()));
        let to = from.saturating_add(SYNC_PIECE).min(self.bytes.len());
        ZapFrame {
            msg_type: MSG_SYNC_RESP,
            flags: 0,
            req_id: 0,
            payload: encode_snapshot_piece(&SnapshotPiece {
                term: term.max(self.term),
                compact_revision: self.compact_revision,
                current_revision: self.current_revision,
                id: self.id,
                total: self.bytes.len() as u64,
                bytes: self.bytes[from..to].to_vec(),
            }),
        }
    }
}

/// Snapshots held for sending: one for each of two members catching up.
const IMAGES: usize = 2;
const IMAGE_IDLE: Duration = Duration::from_secs(60);
const PAUSE_MAX: Duration = Duration::from_secs(4);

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
    id: String,
    addr: String,
    last_seen: Instant,
    term: u64,
    revision: i64,
    last_entry_term: u64,
    compact_revision: i64,
    /// The member it follows as writer, as its last heartbeat says.
    writer: String,
}

// The single handoff carries the pull permit itself. There can be no
// buffered work behind a busy transfer, even across membership changes.
struct AdvisoryPull<'a> {
    guard: tokio::sync::MutexGuard<'a, ()>,
    peer: PeerState,
    membership: i64,
    term: u64,
    /// The peer's log forks from this one: only its snapshot will do.
    force: bool,
}

#[derive(Clone, Copy)]
struct AdvisoryView<'a> {
    peer: &'a PeerState,
    membership: i64,
    term: u64,
    periodic: bool,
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
    /// Writes of this node that failed to replicate. A catch-up that one of
    /// them overlaps does not count.
    failed_writes: u64,
    /// The highest term a majority is known to hold an entry of.
    confirmed_term: u64,
    /// The members whose heartbeats say they send a snapshot in pieces.
    in_pieces: HashSet<String>,
    /// Batches in a row that did not commit, and until when no term is claimed
    /// because of them.
    failures: u32,
    paused_until: Option<Instant>,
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
    cfg: QuasarConfig,
    membership: StdRwLock<Membership>,
    membership_rev: AtomicI64,
    peer_addr_overrides: HashMap<String, String>,
    store: Arc<MvccStore>,
    bft: Option<Arc<QuasarBftEngine>>,
    transport: Arc<ZapTransport>,
    state: StdRwLock<ClusterState>,
    write_mu: AsyncMutex<()>,
    /// One writer catch-up at a time. Taken before `write_mu`, never after.
    catch_up_mu: AsyncMutex<()>,
    /// Revisions this node has proposed and not yet committed locally.
    inflight: watch::Sender<Option<(i64, i64)>>,
    /// Writes waiting for the next group commit.
    group: StdMutex<Vec<GroupSlot>>,
    group_seq: AtomicU64,
    group_max: std::sync::atomic::AtomicUsize,
    /// Members that took a write and could not commit it, and until when each
    /// is passed over for the role.
    serving: StdMutex<HashMap<String, Serving>>,
    partial: StdMutex<Option<Partial>>,
    /// The member whose log a read found this one forks from, and where this
    /// log ended then (revision, last entry term).
    forked: StdMutex<Option<(String, (i64, u64))>>,
    images: StdMutex<Vec<Image>>,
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
        Self::open_with_compat(cfg, false).await
    }

    pub async fn open_with_compat(
        cfg: QuasarConfig,
        compat_2380: bool,
    ) -> Result<Arc<Self>, BackendError> {
        let overrides = resolve_peer_addr_overrides_from_env(&cfg.node_id);
        Self::open_with_overrides_compat(cfg, overrides, compat_2380).await
    }

    pub async fn open_with_overrides(
        cfg: QuasarConfig,
        peer_addr_overrides: HashMap<String, String>,
    ) -> Result<Arc<Self>, BackendError> {
        Self::open_with_overrides_compat(cfg, peer_addr_overrides, false).await
    }

    pub(crate) async fn open_with_overrides_compat(
        mut cfg: QuasarConfig,
        peer_addr_overrides: HashMap<String, String>,
        compat_2380: bool,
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
                id: cfg.node_id.clone(),
                addr: cfg.advertise_addr.clone(),
                last_seen: now,
                term,
                revision: rev,
                last_entry_term: last_term,
                compact_revision: compact_rev,
                writer: String::new(),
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
                failed_writes: 0,
                confirmed_term: 0,
                in_pieces: HashSet::new(),
                failures: 0,
                paused_until: None,
            }),
            write_mu: AsyncMutex::new(()),
            catch_up_mu: AsyncMutex::new(()),
            inflight: watch::Sender::new(None),
            group: StdMutex::new(Vec::new()),
            group_seq: AtomicU64::new(0),
            group_max: std::sync::atomic::AtomicUsize::new(group_max),
            serving: StdMutex::new(HashMap::new()),
            partial: StdMutex::new(None),
            forked: StdMutex::new(None),
            images: StdMutex::new(Vec::new()),
            sync_error: StdMutex::new(String::new()),
            sync_failures: AtomicU64::new(0),
            promise_mu: Arc::new(AsyncMutex::new(())),
            sync_mu: AsyncMutex::new(()),
            pull_mu: AsyncMutex::new(()),
            probe_mu: AsyncMutex::new(()),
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
                .start_listener_inner(&listen_addr, Arc::clone(&backend), compat_2380)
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

    pub fn bound_compat_peer_addr(&self) -> Option<SocketAddr> {
        *self.transport.compat_bound_addr.lock().unwrap()
    }

    pub(crate) fn set_bound_peer_addr(&self, addr: SocketAddr) {
        *self.transport.bound_addr.lock().unwrap() = Some(addr);
        let mut st = self.state.write().unwrap();
        if let Some(me) = st.alive.get_mut(&self.cfg.node_id) {
            if me.addr.is_empty() {
                me.addr = addr.to_string();
            }
        }
    }

    pub(crate) async fn handle_peer_frame(self: &Arc<Self>, req: ZapFrame) -> ZapFrame {
        self.handle_frame(req).await
    }

    /// Serves a `ZAP1` Quasar peer consensus stream multiplexed onto the unified
    /// `:9999` Pure-PQ mTLS 1.3 ZAP listener, prepending the already-read 4-byte
    /// `ZAP1` magic prefix.
    pub(crate) async fn serve_multiplexed_peer_stream<R, W>(
        self: &Arc<Self>,
        prefix: [u8; 4],
        reader: R,
        writer: W,
        shutdown: Arc<AtomicBool>,
        shutdown_notify: Arc<Notify>,
    ) where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let prefixed = AsyncReadExt::chain(std::io::Cursor::new(prefix), reader);
        self.transport
            .serve_frame_loop_parts(
                prefixed,
                writer,
                Arc::clone(self),
                Some((shutdown, shutdown_notify)),
            )
            .await;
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
            // Publish the view and invalidate the writer's synchronization
            // together. A probe in the old membership cannot certify this one.
            *self.membership.write().unwrap() = next;
            if rev > 0 {
                self.membership_rev.store(rev, Ordering::Release);
            }
            st.writer_synced_term = 0;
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
                id: self.cfg.node_id.clone(),
                addr: self.cfg.advertise_addr.clone(),
                last_seen: Instant::now(),
                term: st.term,
                revision: rev,
                last_entry_term: last_term,
                compact_revision: compact_rev,
                writer: st.current_writer.clone(),
            },
        );
    }

    pub fn cluster_role(&self) -> (bool, String, String, u64, Vec<String>) {
        if self.closed.load(Ordering::Acquire) {
            return (
                false,
                String::new(),
                String::new(),
                self.store.meta().0,
                Vec::new(),
            );
        }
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
        let writer_id = self.elect(&st, &ids, now);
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
                id: writer.to_string(),
                addr: fallback_addr.clone(),
                last_seen: Instant::now(),
                term,
                revision: 0,
                last_entry_term: 0,
                compact_revision: 0,
                writer: String::new(),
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
        self.claim_locked(promise, term).await
    }

    fn selected_writer(&self, membership: i64) -> bool {
        let (quorum, writer, ..) = self.cluster_role();
        quorum
            && writer == self.cfg.node_id
            && self.is_member(&self.cfg.node_id)
            && membership == self.membership_rev.load(Ordering::Acquire)
    }

    async fn claim_selected_term(&self, term: u64, membership: i64) -> Result<u64, BackendError> {
        if self.bft.is_some() {
            return self.claim_term(term).await;
        }
        // A queued request can outlive the writer selection that admitted it.
        // Check again after waiting behind any previous durable promise.
        let promise = self.promise().await?;
        if !self.selected_writer(membership) {
            return Err(BackendError::NoLeader);
        }
        self.claim_locked(promise, term).await
    }

    async fn claim_locked(
        &self,
        promise: OwnedMutexGuard<()>,
        term: u64,
    ) -> Result<u64, BackendError> {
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

    /// True when a majority is known to hold an entry of `term`, by a batch
    /// its writer confirmed or by what the members report. One term has one
    /// writer, so a log that ends in such a term holds every write confirmed
    /// before it, and a tail that contradicts it was never confirmed.
    fn backed(&self, term: u64) -> bool {
        let st = self.state.read().unwrap();
        let reported = st
            .alive
            .values()
            .filter(|p| {
                p.last_entry_term == term && p.last_seen.elapsed() <= self.cfg.lease_timeout
            })
            .count();
        term != 0 && (st.confirmed_term == term || reported >= self.quorum())
    }

    fn note_confirmed(&self, from: &str, term: Option<u64>) {
        if !self.is_remote_member(from) {
            return;
        }
        let mut st = self.state.write().unwrap();
        match term {
            Some(term) => {
                st.confirmed_term = st.confirmed_term.max(term);
                st.in_pieces.insert(from.to_string());
            }
            None => {
                st.in_pieces.remove(from);
            }
        }
    }

    /// The term of the last entry of the member at `addr`, as its last
    /// heartbeat says.
    fn last_term_at(&self, addr: &str) -> u64 {
        self.state
            .read()
            .unwrap()
            .alive
            .values()
            .find(|p| p.addr == addr)
            .map_or(0, |p| p.last_entry_term)
    }

    fn position_of(&self, st: &ClusterState, id: &str) -> (u64, i64) {
        if id == self.cfg.node_id {
            let (_, revision, term, _) = self.store.meta();
            position(term, revision)
        } else {
            st.alive
                .get(id)
                .map_or((0, 0), |p| position(p.last_entry_term, p.revision))
        }
    }

    /// The quorum-th lowest of the members in `ids` by where its log ends. A
    /// confirmed write is on a majority, so no log below this one can be
    /// trusted to hold them all, and none has to be newer than this one: what
    /// only a minority holds past it was never confirmed.
    fn floor<'a>(&self, st: &ClusterState, ids: &'a [String]) -> &'a String {
        let mut by: Vec<&String> = ids.iter().collect();
        by.sort_by_key(|id| self.position_of(st, id));
        by[self.quorum().clamp(1, by.len()) - 1]
    }

    /// The member to pull from, and whether only its snapshot will do: the
    /// writer this member follows, or for a member that is to be writer the
    /// floor. None when its log does not end after this member's.
    fn source(&self, st: &ClusterState, ids: &[String], writer: &str) -> Option<(PeerState, bool)> {
        let id = if writer != self.cfg.node_id && ids.iter().any(|i| i == writer) {
            writer
        } else {
            self.floor(st, ids)
        };
        let peer = st.alive.get(id)?;
        let (_, revision, term, _) = self.store.meta();
        (id != self.cfg.node_id
            && position(peer.last_entry_term, peer.revision) > position(term, revision))
        // A later term that ends no higher than this log has forked from it.
        .then(|| (peer.clone(), peer.revision <= revision))
    }

    fn passed_over(&self, id: &str, now: Instant) -> bool {
        self.serving
            .lock()
            .unwrap()
            .get(id)
            .and_then(Serving::until)
            .is_some_and(|until| now < until)
    }

    /// The writer this member follows. One that a majority names keeps the
    /// role, so that a member that restarts or lags does not take it; otherwise
    /// the first electable member. Who is passed over is known only to the
    /// member that saw the writes fail (`depose`), never to the one passed over.
    fn elect(&self, st: &ClusterState, ids: &[String], now: Instant) -> String {
        let follows = |by: &str, id: &str| {
            if by == self.cfg.node_id {
                st.current_writer == id || st.voted_for == id
            } else {
                st.alive.get(by).is_some_and(|p| p.writer == id)
            }
        };
        ids.iter()
            .filter(|id| !self.passed_over(id, now))
            .find(|id| ids.iter().filter(|by| follows(by, id)).count() >= self.quorum())
            .cloned()
            .unwrap_or_else(|| self.electable(st, ids, now).remove(0))
    }

    /// The members a new writer is elected from: those not passed over for
    /// writes they did not commit (see `depose`) whose log does not end before
    /// the floor. The writer this member last followed is not judged by where
    /// its log ends: its heartbeat can be older than what it sent here, and a
    /// writer catches up before it claims a term. If there is none, every
    /// member not passed over, and then every member, so the group is never
    /// left leaderless.
    fn electable(&self, st: &ClusterState, ids: &[String], now: Instant) -> Vec<String> {
        let floor = self.position_of(st, self.floor(st, ids));
        let up: Vec<String> = ids
            .iter()
            .filter(|id| !self.passed_over(id, now))
            .cloned()
            .collect();
        let fit: Vec<String> = up
            .iter()
            .filter(|id| **id == st.voted_for || self.position_of(st, id) >= floor)
            .cloned()
            .collect();
        if !fit.is_empty() {
            fit
        } else if !up.is_empty() {
            up
        } else {
            ids.to_vec()
        }
    }

    /// A write handed to `id` did not commit. A member whose writes keep
    /// failing for a lease timeout is passed over for the role: one that can
    /// be heard but cannot commit (a half-open link, a stalled disk) must not
    /// hold the group by being alive and lowest-id. A shorter run is a change
    /// of writer, which members see at different moments, and is left to
    /// settle. Consecutive sustained runs pause the member for one, two,
    /// four, then at most eight lease timeouts. Success resets the run.
    fn depose(&self, id: &str) {
        let event = {
            let st = self.state.read().unwrap();
            let mut serving = self.serving.lock().unwrap();
            let revision = self
                .store
                .current_revision()
                .max(st.alive.get(id).map_or(0, |p| p.revision));
            serving
                .entry(id.to_string())
                .or_default()
                .failed(Instant::now(), self.cfg.lease_timeout, revision)
        };
        if let Some((pause, count, elapsed)) = event {
            eprintln!(
                "quasar {}: {id} passed over as writer for {:?}: {} writes in {:?} did not commit",
                self.cfg.node_id, pause, count, elapsed
            );
        }
    }

    // A passed-over member receives no forwarded writes, so the ordinary
    // success path can never clear its pause while we compete for its term.
    // Restore only a lower-ID writer that we durably followed
    // and that has since advanced the same tail on a fresh majority. This
    // changes local routing only. No vote, write or read is certified here.
    fn reconsider_writer(&self, membership: i64, started: Instant, replies: &[HeartbeatMsg]) {
        if self.bft.is_some() || replies.is_empty() {
            return;
        }
        // Never wait behind an apply, nor sample a half-installed local tip.
        let Ok(_apply) = self.sync_mu.try_lock() else {
            return;
        };
        let st = self.state.read().unwrap();
        let writer = &st.voted_for;
        if writer.is_empty()
            || writer >= &self.cfg.node_id
            || membership != self.membership_rev.load(Ordering::Acquire)
            || !self.is_member(&self.cfg.node_id)
        {
            return;
        }
        let mut serving = self.serving.lock().unwrap();
        let Some(Serving::PassedOver {
            since, revision, ..
        }) = serving.get(writer)
        else {
            return;
        };
        let (term, rev, last, _) = self.store.meta();
        if started < *since
            || started.elapsed() > self.cfg.lease_timeout
            || rev <= *revision
            || term != st.term
            || term != last
            || term == 0
        {
            return;
        }
        let quorum = self.quorum();
        let mut confirmed = HashSet::new();
        let mut direct = false;
        for r in replies {
            if r.term != term
                || r.revision != rev
                || r.last_entry_term != term
                || !self.is_remote_member(&r.node_id)
            {
                continue;
            }
            confirmed.insert(&r.node_id);
            if &r.node_id == writer && &r.writer_id == writer && r.alive_count as usize >= quorum {
                direct = true;
            }
        }
        if direct && confirmed.len() + 1 >= quorum {
            serving.remove(writer);
        }
    }

    fn served(&self, id: &str) {
        let mut serving = self.serving.lock().unwrap();
        // A late commit restores health, but cannot undo an explicit handoff.
        if !matches!(serving.get(id), Some(Serving::SteppedDown { until }) if *until > Instant::now())
        {
            serving.remove(id);
        }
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
        self.observe_heartbeat(&msg).await;
    }

    async fn observe_heartbeat(&self, msg: &HeartbeatMsg) {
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
                    id: msg.node_id.clone(),
                    addr,
                    last_seen: Instant::now(),
                    term: msg_term,
                    revision: msg.revision,
                    last_entry_term: msg.last_entry_term,
                    compact_revision: msg.compact_revision,
                    writer: msg.writer_id.clone(),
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
        // Poll both halves in this one tracked voter task. A conflicting or
        // mandatory pull can wait for pull_mu without starving its owner.
        let (tx, mut rx) = mpsc::channel::<AdvisoryPull<'_>>(1);
        tokio::select! {
            _ = self.heartbeat_ticks(&tx) => {}
            _ = async {
                while let Some(pull) = rx.recv().await {
                    self.advisory_pull(pull, true).await;
                }
            } => {}
        }
    }

    async fn heartbeat_ticks<'a>(self: &'a Arc<Self>, tx: &mpsc::Sender<AdvisoryPull<'a>>) {
        self.probe_round(false, Some(tx)).await;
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
                    self.probe_round(false, Some(tx)).await;
                    if last_pool_evict.elapsed() >= POOL_EVICT_INTERVAL {
                        last_pool_evict = Instant::now();
                        self.transport.evict_idle_pools();
                        self.images
                            .lock()
                            .unwrap()
                            .retain(|i| i.used.elapsed() < IMAGE_IDLE);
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
        self.probe_round(false, None).await;
    }

    // A writer runs its own mandatory catch-up against the refreshed view.
    async fn probe_round<'a>(
        self: &'a Arc<Self>,
        writer_sync: bool,
        periodic: Option<&mpsc::Sender<AdvisoryPull<'a>>>,
    ) {
        let probe_guard = self.probe_mu.lock().await;
        let membership = self.membership_rev.load(Ordering::Acquire);
        if self.closed.load(Ordering::Acquire) || self.halted() {
            return;
        }

        let payload = {
            let mut st = self.state.write().unwrap();
            self.update_self_alive_locked(&mut st);
            let (_, local_rev, local_last_term, _) = self.store.meta();
            let beat = HeartbeatMsg {
                node_id: self.cfg.node_id.clone(),
                addr: self.cfg.advertise_addr.clone(),
                term: st.term,
                revision: local_rev,
                last_entry_term: local_last_term,
                compact_revision: self.store.serves_from(),
                writer_id: st.current_writer.clone(),
                alive_count: st.alive.len() as u32,
            };
            encode_heartbeat_confirmed(&beat, st.confirmed_term)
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
                    let _ = this.probe_one(&peer, pl, bg_fail_timeout).await;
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
                this.probe_one(&peer, pl, probe_timeout).await
            }));
        }
        // Collect only replies from the configured peers dialed this round.
        // Delayed background probes and inbound claims cannot restore a writer.
        let contested = self.bft.is_none()
            && self
                .serving
                .lock()
                .unwrap()
                .values()
                .any(|s| matches!(s, Serving::PassedOver { .. }));
        let mut replies = Vec::new();
        for h in handles {
            if let Ok(Some(reply)) = h.await {
                if contested {
                    replies.push(reply);
                }
            }
        }
        self.reconsider_writer(membership, now_probe, &replies);

        let (best_peer, raised_term): (Option<(PeerState, bool)>, Option<u64>) = {
            let mut st = self.state.write().unwrap();
            self.update_self_alive_locked(&mut st);
            let now = Instant::now();
            let mut alive_ids = Vec::new();
            let mut max_term = st.term;

            for (id, ps) in &st.alive {
                if id != &self.cfg.node_id
                    && now.duration_since(ps.last_seen) > self.cfg.lease_timeout
                {
                    continue;
                }
                alive_ids.push(id.clone());
                max_term = max_term.max(ps.term);
            }
            alive_ids.sort();
            let new_writer = self.elect(&st, &alive_ids, now);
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
                // A term is claimed by the first write, which catches up first.
                // A writer under BFT claims on taking the role.
                st.writer_synced_term = 0;
                (self.bft.is_some()
                    && new_writer == self.cfg.node_id
                    && alive_ids.len() >= quorum_needed)
                    .then(|| self.next_term(max_term))
            } else {
                None
            };
            (self.source(&st, &alive_ids, &new_writer), raised)
        };

        if let Some(t) = raised_term {
            // The claim is on disk before any append carries the term. If it
            // fails, `ensure_writer_synced` claims again before the next write.
            if self.claim_selected_term(t, membership).await.is_ok() {
                self.state.write().unwrap().writer_synced_term = 0;
            }
        }

        if let Some((bp, force)) = best_peer {
            if self.writing(bp.revision) {
                // This peer is holding our uncommitted batch. Let the writer
                // finish before considering any reconciliation on a later tick.
            } else if self.bft.is_some() {
                // Keep certified reconciliation serialized.
                let _ = self.catch_up_from(&bp.addr, bp.revision, force).await;
            } else if !writer_sync && !bp.addr.is_empty() {
                // Term processing is complete. A transfer may still take
                // minutes. Do not block fresh heartbeat rounds or queue another
                // advisory transfer behind an existing pull.
                drop(probe_guard);
                if let Ok(guard) = self.pull_mu.try_lock() {
                    let pull = AdvisoryPull {
                        guard,
                        peer: bp,
                        membership,
                        term: self.state.read().unwrap().term,
                        force,
                    };
                    if let Some(tx) = periodic {
                        let _ = tx.try_send(pull);
                    } else {
                        self.advisory_pull(pull, false).await;
                    }
                }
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

    async fn advisory_pull(&self, pull: AdvisoryPull<'_>, periodic: bool) {
        let AdvisoryPull {
            guard,
            peer,
            membership,
            term,
            force,
        } = pull;
        let started = Instant::now();
        let result = self
            .pull_checked(
                guard,
                &peer.addr,
                peer.revision,
                force,
                PullMode::Advisory(AdvisoryView {
                    peer: &peer,
                    membership,
                    term,
                    periodic,
                }),
            )
            .await;
        if started.elapsed() >= Duration::from_secs(1) {
            crate::proc::rate_limited_eprintln(
                "quasar.probe.pull",
                &format!(
                    "quasar phase=probe-pull elapsed_ms={} target={} applied={} ok={}",
                    started.elapsed().as_millis(),
                    peer.revision,
                    self.store.current_revision(),
                    result.is_ok()
                ),
            );
        }
    }

    async fn probe_one(
        &self,
        peer: &PeerInfo,
        payload: Vec<u8>,
        timeout: Duration,
    ) -> Option<HeartbeatMsg> {
        match self
            .transport
            .call(&peer.addr, MSG_HEARTBEAT_REQ, payload, timeout)
            .await
        {
            Ok(resp_frame) if resp_frame.msg_type == MSG_HEARTBEAT_RESP => {
                // The member dialed is the member that answers.
                if let Ok(resp) = decode_heartbeat(&resp_frame.payload) {
                    if resp.node_id == peer.id {
                        self.note_confirmed(&peer.id, heartbeat_confirmed(&resp_frame.payload));
                        self.observe_heartbeat(&resp).await;
                        return Some(resp);
                    }
                }
            }
            _ => {}
        }
        self.mark_peer_failed(&peer.id);
        None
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
        if let Some(ref bft) = self.bft {
            return self
                .catch_up_bft_from(bft, peer_addr, min_rev, PullMode::Required)
                .await;
        }
        self.pull_locked(
            self.pull_mu.lock().await,
            peer_addr,
            min_rev,
            force_snapshot,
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

    /// Whether this node is writing `rev` now. Replicas hold a batch before
    /// its writer commits it, so a peer can report a revision that is this
    /// node's own.
    fn writing(&self, rev: i64) -> bool {
        self.inflight
            .borrow()
            .is_some_and(|(lo, hi)| (lo..=hi).contains(&rev))
    }

    /// Waits until this node's own write of `target` has ended, and tells
    /// whether the store then reaches it. False at once when there is none.
    async fn own_write(&self, target: i64) -> bool {
        let mut claim = self.inflight.subscribe();
        while self.writing(target) {
            if claim.changed().await.is_err() {
                return false;
            }
        }
        self.store.current_revision() >= target
    }

    // Only a quorum read or an answered writer handoff supplies a confirmed
    // target. A pushed revision can satisfy it while another pull owns the
    // gate, provided we still follow the same durable vote.
    async fn catch_up_confirmed(
        &self,
        peer_addr: &str,
        target: i64,
        mode: PullMode<'_>,
    ) -> Result<(), BackendError> {
        mode.check(self)?;
        if peer_addr.is_empty() {
            return Err(BackendError::NoLeader);
        }
        // Only the wait for the claim is cancellable. Do not cancel the
        // durable write or refresh the quorum round's original deadline.
        if mode.wait(self, self.own_write(target)).await? {
            // The commit reached the store. Recheck the read below.
        } else if let Some(bft) = &self.bft {
            self.catch_up_bft_from(bft, peer_addr, target, mode).await?;
        } else if self.needs_snapshot(peer_addr) {
            // A snapshot takes longer than a read has. The heartbeat's pull,
            // which has no limit, brings it.
            let mut revisions = self.store.subscribe_rev();
            mode.wait(self, async {
                while self.store.current_revision() < target {
                    if revisions.changed().await.is_err() {
                        break;
                    }
                }
            })
            .await?;
        } else {
            let start = Instant::now();
            let waiting = mode.wait(self, self.confirmed_gate(target, mode)).await;
            if waiting.is_err() && mode.expired() {
                let source = if mode.read_index() { "read" } else { "forward" };
                crate::proc::rate_limited_eprintln(
                    &format!("quasar.{source}.pull_wait_timeout"),
                    &format!(
                        "quasar {source} pull_wait_timeout_ms={} target={} applied={}",
                        start.elapsed().as_millis(),
                        target,
                        self.store.current_revision(),
                    ),
                );
            }
            let guard = waiting??;
            if let Some(guard) = guard {
                self.pull_checked(guard, peer_addr, target, false, mode)
                    .await?;
            }
        }
        mode.check(self)?;
        // A valid sync response may contain only a prefix of the requested log.
        if self.store.current_revision() < target
            || self.halted()
            || self.closed.load(Ordering::Acquire)
        {
            return Err(BackendError::NoLeader);
        }
        Ok(())
    }

    async fn confirmed_gate(
        &self,
        target: i64,
        mode: PullMode<'_>,
    ) -> Result<Option<tokio::sync::MutexGuard<'_, ()>>, BackendError> {
        if let Ok(guard) = self.pull_mu.try_lock() {
            return Ok(Some(guard));
        }
        let Some(expected) = self.read_follower() else {
            return Ok(Some(self.pull_mu.lock().await));
        };
        let start = Instant::now();
        // Subscribe before sampling the applied revision. Notifications
        // can coalesce and are only hints, never evidence of freshness.
        let mut revisions = self.store.subscribe_rev();
        let guard = tokio::select! {
            biased;
            result = async {
                while self.store.current_revision() < target {
                    revisions.changed().await.map_err(|_| BackendError::NoLeader)?;
                }
                Ok::<_, BackendError>(())
            } => {
                result?;
                None
            },
            guard = self.pull_mu.lock() => Some(guard),
        };
        if start.elapsed() >= Duration::from_secs(1) {
            let source = if mode.read_index() { "read" } else { "forward" };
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
        if self.read_follower().as_ref() != Some(&expected) {
            return Err(BackendError::NoLeader);
        }
        Ok(guard)
    }

    /// Whether the member `id` no longer holds the entry at `rev`.
    fn compacted_past(&self, id: &str, rev: i64) -> bool {
        self.state
            .read()
            .unwrap()
            .alive
            .get(id)
            .is_some_and(|p| p.compact_revision > rev.max(0))
    }

    /// Whether catching up from `addr` takes its snapshot: part of it is here,
    /// a read found this log forked from the one there, or `addr` no longer
    /// holds the entry a pull starts from.
    fn needs_snapshot(&self, addr: &str) -> bool {
        let (_, revision, last_term, _) = self.store.meta();
        if self
            .forked
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|(from, at)| from == addr && *at == (revision, last_term))
        {
            return true;
        }
        if self
            .partial
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|p| p.addr == addr)
        {
            return true;
        }
        let id = self
            .state
            .read()
            .unwrap()
            .alive
            .values()
            .find(|p| p.addr == addr)
            .map(|p| p.id.clone());
        id.is_some_and(|id| self.compacted_past(&id, self.store.current_revision() - 1))
    }

    /// Whether this member is to pull from `id` what follows `rev`: `id` no
    /// longer holds it and sends a snapshot in pieces. One that does not pushes
    /// its snapshot instead.
    fn pulls_from(&self, id: &str, rev: i64) -> bool {
        self.state.read().unwrap().in_pieces.contains(id) && self.compacted_past(id, rev)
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
        pull: tokio::sync::MutexGuard<'_, ()>,
        peer_addr: &str,
        min_rev: i64,
        force_snapshot: bool,
    ) -> Result<(), BackendError> {
        self.pull_checked(pull, peer_addr, min_rev, force_snapshot, PullMode::Required)
            .await
    }

    /// Reject an obsolete view at every boundary. A new term ends it unless
    /// it is the peer's own: a writer claims one after a batch that did not
    /// commit, and its log is still the one to pull. Only the original periodic
    /// network wait may also finish early when a push has supplied this tip.
    fn check_advisory(
        &self,
        view: AdvisoryView<'_>,
        may_retire: bool,
    ) -> Result<bool, BackendError> {
        let peer = view.peer;
        if self.closed.load(Ordering::Acquire) || self.halted() {
            return Err(BackendError::NoLeader);
        }
        let st = self.state.read().unwrap();
        let Some(current) = st.alive.get(&peer.id) else {
            return Err(BackendError::NoLeader);
        };
        let peers_term =
            st.voted_for == peer.id || st.voted_for.is_empty() && current.writer == peer.id;
        if self.membership_rev.load(Ordering::Acquire) != view.membership
            || (st.term != view.term && !peers_term)
            || self.peer_addr(&peer.id).as_deref() != Some(peer.addr.as_str())
            || current.addr != peer.addr
            || current.last_seen.elapsed() > self.cfg.lease_timeout
            || current.revision < peer.revision
            || (current.revision == peer.revision
                && current.last_entry_term != peer.last_entry_term)
        {
            return Err(BackendError::NoLeader);
        }
        // A revision alone says nothing about a divergent tail. Require the
        // same live writer, its durable promise and the exact advertised tip
        // in this term. Keep waiting on any uncertainty or pending compaction.
        Ok(may_retire
            && view.periodic
            && self.bft.is_none()
            && !self.halted()
            && view.term != 0
            && st.term == view.term
            && peer.term == view.term
            && peer.last_entry_term == view.term
            && current.term == view.term
            && st.voted_for == peer.id
            && (st.current_writer.is_empty() || st.current_writer == peer.id)
            && peer.revision > 0
            && current.revision == peer.revision
            && peer.compact_revision >= 0
            && current.compact_revision >= 0
            && self.store.matches_durable_tip(
                peer.revision,
                view.term,
                current.compact_revision.max(peer.compact_revision),
            ))
    }

    /// Pulls piece by piece until the log reaches `min_rev` or a piece adds
    /// nothing. Each piece is committed, so a pull that ends early is taken up
    /// where it stopped.
    async fn pull_checked(
        &self,
        _pull: tokio::sync::MutexGuard<'_, ()>,
        peer_addr: &str,
        min_rev: i64,
        force_snapshot: bool,
        mode: PullMode<'_>,
    ) -> Result<(), BackendError> {
        loop {
            let before = self.store.current_revision();
            self.pull_piece(peer_addr, min_rev, force_snapshot, mode)
                .await?;
            let after = self.store.current_revision();
            if force_snapshot || after <= before || after >= min_rev {
                return Ok(());
            }
        }
    }

    async fn pull_piece(
        &self,
        peer_addr: &str,
        min_rev: i64,
        force_snapshot: bool,
        mode: PullMode<'_>,
    ) -> Result<(), BackendError> {
        // A new round can change the view while the peer or application
        // lock is pending. Discard out-of-date advisory work at each boundary.
        let check = || {
            mode.check(self)?;
            if let PullMode::Advisory(view) = mode {
                if view.peer.addr != peer_addr || view.peer.revision != min_rev {
                    return Err(BackendError::NoLeader);
                }
                self.check_advisory(view, false)?;
            }
            Ok(())
        };
        check()?;
        let (_, local_rev, local_last_term, local_compact) = self.store.meta();
        if !force_snapshot && min_rev > 0 && local_rev >= min_rev {
            return Ok(());
        }

        // What the decision to pull was made on. A snapshot that cuts entries
        // back is installed only while the log still ends this way.
        let decided = (local_rev, local_last_term);

        // Ask from one revision back: the entry this node holds at its own tip
        // comes back with the rest, so a peer whose log forked from this one is
        // seen before anything is applied.
        let from_rev = local_rev.saturating_sub(1);
        let sync_timeout = if force_snapshot || local_rev <= 0 {
            self.cfg.rpc_timeout.max(SNAPSHOT_TRANSFER_TIMEOUT)
        } else {
            self.sync_timeout_for(peer_addr, from_rev, force_snapshot)
        };
        let Some(resp) = self
            .sync_rpc(peer_addr, from_rev, force_snapshot, sync_timeout, mode)
            .await?
        else {
            return Ok(());
        };
        check()?;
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
                self.install_pulled_snapshot(snap, decided, mode, check)
                    .await?;
                return Ok(());
            }
        }

        if !resp.entries.is_empty() {
            let committed = {
                let _apply = mode.wait(self, self.sync_mu.lock()).await?;
                check()?;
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
                check()?;
                if !self.tail_backed(peer_addr) {
                    return Err(commit_err);
                }
                // A snapshot takes longer than a read or a forward has: later
                // ones wait, and the heartbeat's pull brings it.
                if mode.deadline().is_some() {
                    *self.forked.lock().unwrap() = Some((peer_addr.to_string(), decided));
                    return Err(BackendError::NoLeader);
                }
                // The entries do not extend this log: ask for the peer's
                // snapshot instead.
                let snap_resp = match self
                    .sync_rpc(
                        peer_addr,
                        local_rev,
                        true,
                        self.sync_timeout_for(peer_addr, local_rev, true),
                        mode,
                    )
                    .await
                {
                    Ok(Some(r)) => r,
                    Err(BackendError::NoLeader) => return Err(BackendError::NoLeader),
                    _ => return Err(commit_err),
                };
                return match snap_resp.snapshot {
                    Some(snap)
                        if snapshot_within(&snap) && snapshot_fits(&snap) && snap.term <= reach =>
                    {
                        match self
                            .install_pulled_snapshot(snap, decided, mode, check)
                            .await
                        {
                            Ok(true) => Ok(()),
                            Err(BackendError::NoLeader) => Err(BackendError::NoLeader),
                            Ok(false) | Err(_) => Err(commit_err),
                        }
                    }
                    _ => Err(commit_err),
                };
            }
        }

        let cur_rev = self.store.current_revision();
        if resp.compact_revision > local_compact && resp.compact_revision <= cur_rev {
            let _apply = mode.wait(self, self.sync_mu.lock()).await?;
            check()?;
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

    /// True when a majority holds the term the log of the member at
    /// `peer_addr` ends in.
    fn tail_backed(&self, peer_addr: &str) -> bool {
        self.backed(self.last_term_at(peer_addr))
    }

    /// Installs a snapshot pulled from a peer, if its log ends after this
    /// one's. One that ends at this node's revision or below cuts back entries
    /// held here, so it is installed only while the log still ends the way it
    /// did when the pull was decided (an append acknowledged in between is
    /// never erased) and only when a majority holds the snapshot's term.
    /// Returns whether the snapshot was installed.
    async fn install_pulled_snapshot(
        &self,
        snap: SnapshotData,
        decided: (i64, u64),
        mode: PullMode<'_>,
        check: impl FnOnce() -> Result<(), BackendError>,
    ) -> Result<bool, BackendError> {
        let _apply = mode.wait(self, self.sync_mu.lock()).await?;
        check()?;
        let (_, held_rev, held_term, _) = self.store.meta();
        if position(snap.last_entry_term, snap.current_revision) <= position(held_term, held_rev) {
            return Ok(false);
        }
        if snap.current_revision <= held_rev {
            if (held_rev, held_term) != decided {
                return Err(BackendError::Internal(
                    "quasar: the log moved while its replacement was pulled".into(),
                ));
            }
            if !self.backed(snap.last_entry_term) {
                return Err(BackendError::Internal(
                    "quasar: no majority holds the tail of the peer's snapshot".into(),
                ));
            }
        }
        self.store.install_snapshot_async(snap).await
    }

    /// None is only possible when an ordinary periodic fetch became
    /// redundant during the wait. No response or term is synthesized.
    async fn sync_rpc(
        &self,
        peer_addr: &str,
        from_rev: i64,
        force_snapshot: bool,
        timeout: Duration,
        mode: PullMode<'_>,
    ) -> Result<Option<SyncResp>, BackendError> {
        let req = SyncReq {
            from_rev,
            force_snapshot,
        };
        loop {
            let (id, offset) = self
                .partial
                .lock()
                .unwrap()
                .as_ref()
                .filter(|p| p.addr == peer_addr)
                .map_or((0, 0), |p| (p.id, p.bytes.len() as u64));
            let payload = encode_sync_req_at(&req, id, offset);
            let Some(frame) = self
                .sync_frame(peer_addr, payload, force_snapshot, timeout, mode)
                .await?
            else {
                return Ok(None);
            };
            let decode =
                |e: io::Error| BackendError::Internal(format!("quasar decode sync resp: {e}"));
            let Some(mut piece) = decode_snapshot_piece(&frame.payload) else {
                // Entries from another member leave this one's part in place.
                let mut held = self.partial.lock().unwrap();
                if held.as_ref().is_some_and(|p| p.addr == peer_addr) {
                    *held = None;
                }
                drop(held);
                return decode_sync_resp(&frame.payload).map(Some).map_err(decode);
            };
            let bytes = {
                let mut held = self.partial.lock().unwrap();
                let mut part = held
                    .take()
                    .filter(|p| p.addr == peer_addr && p.id == piece.id)
                    .unwrap_or_else(|| Partial {
                        addr: peer_addr.to_string(),
                        id: piece.id,
                        bytes: Vec::new(),
                    });
                if piece.bytes.is_empty() {
                    return Err(BackendError::Internal(
                        "quasar: a peer sent an empty piece of a snapshot".into(),
                    ));
                }
                part.bytes.append(&mut piece.bytes);
                if (part.bytes.len() as u64) < piece.total {
                    *held = Some(part);
                    None
                } else {
                    Some(part.bytes)
                }
            };
            if let Some(bytes) = bytes {
                return Ok(Some(SyncResp {
                    term: piece.term,
                    compact_revision: piece.compact_revision,
                    current_revision: piece.current_revision,
                    is_snapshot: true,
                    snapshot: Some(decode_snapshot_payload(&bytes).map_err(decode)?),
                    entries: Vec::new(),
                }));
            }
            mode.check(self)?;
        }
    }

    async fn sync_frame(
        &self,
        peer_addr: &str,
        payload: Vec<u8>,
        force_snapshot: bool,
        timeout: Duration,
        mode: PullMode<'_>,
    ) -> Result<Option<ZapFrame>, BackendError> {
        let periodic = match mode {
            PullMode::Advisory(view) if view.periodic => Some(view),
            _ => None,
        };
        let rpc = self.transport.exchange_inner(
            peer_addr,
            MSG_SYNC_REQ,
            payload,
            tokio::time::Instant::now() + timeout,
            None,
            2,
            periodic.is_some() || mode.deadline().is_some(),
        );
        // Revalidate only during a periodic read. A removed peer or an
        // obsolete term must not occupy pull_mu for the snapshot timeout.
        // Pin one RPC across all checks. Never restart it on a tick, race
        // mandatory catch-up, or cancel any promise or durable apply.
        let result = if let Some(view) = periodic {
            let admission = self.cfg.rpc_timeout.min(Duration::from_secs(2));
            let every = self
                .cfg
                .heartbeat_interval
                .min(admission / 2)
                .max(Duration::from_millis(1));
            tokio::pin!(rpc);
            loop {
                tokio::select! {
                    response = &mut rpc => break response,
                    _ = tokio::time::sleep(every) => {
                        // A known fork still needs its force-snapshot repair.
                        if self.check_advisory(view, !force_snapshot)? {
                            return Ok(None);
                        }
                    }
                }
            }
        } else {
            mode.wait(self, rpc).await?
        };
        let resp_frame = result.map_err(|e| e.sync_error("quasar"))?.frame;
        if resp_frame.msg_type != MSG_SYNC_RESP {
            return Err(BackendError::Internal(
                "quasar: unexpected sync response frame type".into(),
            ));
        }
        Ok(Some(resp_frame))
    }

    /// The term this node writes under, while it is the caught up writer.
    fn synced_term(&self) -> Option<u64> {
        let membership = self.membership_rev.load(Ordering::Acquire);
        if self.bft.is_none() && !self.selected_writer(membership) {
            return None;
        }
        let st = self.state.read().unwrap();
        (st.writer_synced_term != 0
            && st.writer_synced_term == st.term
            && (self.bft.is_some() || st.voted_for == self.cfg.node_id))
            .then_some(st.term)
    }

    async fn ensure_writer_synced(self: &Arc<Self>) -> Result<u64, BackendError> {
        if let Some(term) = self.synced_term() {
            return Ok(term);
        }
        let _one = self.catch_up_mu.lock().await;
        self.catch_up_writer().await
    }

    /// The write lock, held by the caught up writer. The catch-up runs before
    /// the lock is taken; term and synced state are checked again under it.
    async fn lock_writer(
        self: &Arc<Self>,
    ) -> Result<(tokio::sync::MutexGuard<'_, ()>, u64), BackendError> {
        for _ in 0..3 {
            let term = self.ensure_writer_synced().await?;
            let guard = self.write_mu.lock().await;
            if self.synced_term() == Some(term) {
                return Ok((guard, term));
            }
        }
        Err(BackendError::NoLeader)
    }

    /// The caller holds `catch_up_mu`.
    async fn catch_up_writer(self: &Arc<Self>) -> Result<u64, BackendError> {
        let membership = self.membership_rev.load(Ordering::Acquire);
        if self.bft.is_none() && !self.selected_writer(membership) {
            return Err(BackendError::NoLeader);
        }
        if let Some(term) = self.synced_term() {
            return Ok(term);
        }
        let failed_writes = {
            let st = self.state.read().unwrap();
            // A claim right after batches that did not commit would only raise
            // the term again.
            if st.paused_until.is_some_and(|until| Instant::now() < until) {
                return Err(BackendError::NoLeader);
            }
            st.failed_writes
        };

        self.probe_round(true, None).await;
        if self.bft.is_none() && !self.selected_writer(membership) {
            return Err(BackendError::NoLeader);
        }

        let (alive_count, max_term, best_peer) = {
            let st = self.state.read().unwrap();
            let mut ids = Vec::new();
            let mut max_term = st.term;
            for (id, ps) in &st.alive {
                if id != &self.cfg.node_id && ps.last_seen.elapsed() > self.cfg.lease_timeout {
                    continue;
                }
                ids.push(id.clone());
                max_term = max_term.max(ps.term);
            }
            ids.sort();
            let best = (!ids.is_empty())
                .then(|| self.source(&st, &ids, &self.cfg.node_id))
                .flatten();
            (ids.len(), max_term, best)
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
            // A batch still being written is not pulled back from a replica.
            if self.writing(bp.revision) {
                self.own_write(bp.revision).await;
            }
            if let Err(e) = self.sync_writer_tail(&bp, force_snap).await {
                self.note_sync(Some(format!(
                    "cannot become writer: catch-up from {} (revision {}, local {}) failed: {e}",
                    bp.id,
                    bp.revision,
                    self.store.current_revision()
                )));
                return Err(e);
            }
        }
        // A transfer can span a membership change or a new promise. Do not
        // cache the old round's result for a different view.
        // A term claim is local. After a replication failure the writer also
        // needs a confirmed batch before it can advertise readiness again.
        // A batch in flight ends before the claim: a newer term would fail it.
        let _writes = self.write_mu.lock().await;
        let new_term = self
            .claim_selected_term(self.next_term(max_term), membership)
            .await
            .inspect_err(|e| {
                self.note_sync(Some(format!("cannot become writer: term claim failed: {e}")));
            })?;
        if self.bft.is_none() && !self.selected_writer(membership) {
            return Err(BackendError::NoLeader);
        }
        {
            let mut st = self.state.write().unwrap();
            if st.term != new_term
                || st.voted_for != self.cfg.node_id
                || membership != self.membership_rev.load(Ordering::Acquire)
                || failed_writes != st.failed_writes
            {
                return Err(BackendError::NoLeader);
            }
            st.writer_synced_term = new_term;
        }
        if self.bft.is_some() {
            self.note_sync(None);
        }
        Ok(new_term)
    }

    async fn sync_writer_tail(&self, peer: &PeerState, force: bool) -> Result<(), BackendError> {
        if self.bft.is_some() {
            return self.catch_up_from(&peer.addr, peer.revision, force).await;
        }
        // Only bound admission, never cancel a started pull or durable apply.
        // On contention a new round must re-evaluate the tail and quorum before
        // any record is prepared.
        let budget = self.cfg.rpc_timeout.min(Duration::from_secs(2));
        let guard = tokio::time::timeout(budget, self.pull_mu.lock())
            .await
            .map_err(|_| BackendError::NoLeader)?;
        if self.peer_addr(&peer.id).as_deref() != Some(peer.addr.as_str()) {
            return Err(BackendError::NoLeader);
        }
        self.pull_locked(guard, &peer.addr, peer.revision, force)
            .await?;
        let (_, applied, term, _) = self.store.meta();
        // A well-formed reply can still contain only a prefix.
        if applied < peer.revision || (applied == peer.revision && term != peer.last_entry_term) {
            return Err(BackendError::NoLeader);
        }
        Ok(())
    }

    async fn catch_up_bft_from(
        &self,
        bft: &Arc<QuasarBftEngine>,
        peer_addr: &str,
        min_rev: i64,
        mode: PullMode<'_>,
    ) -> Result<(), BackendError> {
        let _pull = mode.wait(self, self.pull_mu.lock()).await?;
        let local_rev = self.store.current_revision();
        if min_rev > 0 && local_rev >= min_rev {
            return Ok(());
        }
        let from_height = bft.committed_tip().0;
        let rpc = self.transport.exchange_inner(
            peer_addr,
            MSG_BFT_SYNC_REQ,
            encode_bft_sync_req(&BftSyncReq { from_height }),
            tokio::time::Instant::now() + self.cfg.rpc_timeout,
            None,
            2,
            mode.deadline().is_some(),
        );
        let resp_frame = mode
            .wait(self, rpc)
            .await?
            .map_err(|e| e.sync_error("quasar-bft"))?
            .frame;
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
        let _apply = mode.wait(self, self.sync_mu.lock()).await?;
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
            let written = self
                .replicate_and_certify_bft(bft, term, prev_rev, prev_term, records)
                .await;
            if written.is_err() {
                self.state.write().unwrap().failed_writes += 1;
            }
            return written;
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
            {
                let mut st = self.state.write().unwrap();
                st.writer_synced_term = 0;
                st.failed_writes += 1;
                st.failures = st.failures.saturating_add(1);
                if st.failures > 1 {
                    let wait = self
                        .cfg
                        .heartbeat_interval
                        .saturating_mul(1 << (st.failures - 2).min(6))
                        .min(self.cfg.lease_timeout.min(PAUSE_MAX));
                    st.paused_until = Some(Instant::now() + wait);
                }
            }
            self.note_sync(Some("writer could not confirm a replicated commit".into()));
        } else {
            {
                let mut st = self.state.write().unwrap();
                st.failures = 0;
                st.paused_until = None;
                if range.is_some() {
                    st.confirmed_term = st.confirmed_term.max(term);
                }
            }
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
            let mut sync = store.sync_payload(revision, false);
            // Without the term of the entry the piece follows, a forked log
            // would take it.
            let prev_term = store.term_at(revision);
            if !sync.is_snapshot && revision > 0 && prev_term == 0 {
                sync = store.sync_payload(revision, true);
            }
            let mut through = None;
            let snapshot = if sync.is_snapshot {
                Some(encode_snapshot_payload(&sync.snapshot?))
            } else {
                let last = sync.entries.last().map_or(revision, |r| r.revision);
                let mut batch = sync.entries;
                if last < req.prev_rev {
                    through = Some(last);
                } else {
                    batch.append(&mut req.records);
                }
                req.records = batch;
                req.prev_rev = revision;
                req.prev_term = prev_term;
                None
            };
            Some(PeerRepair {
                snapshot,
                append: encode_append_req(&req),
                through,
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

        // The peer lags: bring it up to date, a piece at a time, then send the
        // records again. Until the last append leaves, the records are applied
        // nowhere new.
        let mut from = resp.revision;
        loop {
            let Some(repair) = self.prepare_peer_repair(from, req.clone()).await else {
                return PeerReply::Refused;
            };
            if let Some(snapshot) = repair.snapshot {
                let snap_timeout = timeout.max(SNAPSHOT_TRANSFER_TIMEOUT);
                let snap_resp = match self
                    .transport
                    .call(&peer.addr, MSG_SNAPSHOT, snapshot, snap_timeout)
                    .await
                {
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
            let sent = self
                .transport
                .exchange(
                    &peer.addr,
                    MSG_APPEND_REQ,
                    repair.append,
                    tokio::time::Instant::now() + timeout,
                    1,
                )
                .await;
            if let Some(through) = repair.through {
                // Nothing of the new records was in this piece.
                let answer = match sent {
                    Ok(a) if a.frame.msg_type == MSG_APPEND_RESP => {
                        decode_append_resp(&a.frame.payload).ok()
                    }
                    _ => None,
                };
                match answer {
                    Some(rr) if rr.stale_term => return PeerReply::Stale(rr.term),
                    Some(rr) if rr.ok && through > from => from = through,
                    _ => return PeerReply::Refused,
                }
                continue;
            }
            return match sent {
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
            };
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
        timing: &ReadLatency,
    ) -> Option<(String, i64, u64, Option<u64>)> {
        let slots = self
            .peer_limits
            .read()
            .unwrap()
            .get(&peer.id)?
            .reads
            .clone();
        let permit = tokio::time::timeout_at(deadline, slots.acquire_owned())
            .await
            .inspect_err(|_| timing.admission_expired())
            .ok()?
            .ok()?;
        let transport = Arc::clone(&self.transport);
        let addr = peer.addr.clone();
        tokio::spawn(async move {
            let _permit = permit;
            // Admission, dial and response share one deadline. Let the transport
            // retire a stalled connection before the read returns.
            let frame = transport
                .exchange(&addr, MSG_READ_INDEX_REQ, Vec::new(), deadline, 2)
                .await
                .ok()?
                .frame;
            if frame.msg_type != MSG_READ_INDEX_RESP {
                return None;
            }
            let resp = decode_read_index_resp(&frame.payload).ok()?;
            let last = read_index_last_term(&frame.payload);
            resp.ok.then_some((addr, resp.revision, resp.term, last))
        })
        .await
        .ok()?
    }

    /// Majority read barrier. A read is served only after a quorum (this node
    /// plus `quorum - 1` peers) has answered, and only once the local store has
    /// caught up to the log among them that ends last. Every acknowledged write
    /// reached a quorum, so any quorum intersects it: a deposed or partitioned
    /// writer cannot gather the answers and fails closed, and a reader on any
    /// node sees every write acknowledged before the read began.
    ///
    /// A replica holds a batch before its writer has confirmed it. So when no
    /// answer is ahead, `quorum - 1` peers must also hold this log's last entry,
    /// or it could still be cut back. A log that forked from one that ends later
    /// serves nothing until it is replaced.
    async fn ensure_linearizable_read(self: &Arc<Self>) -> Result<(), BackendError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(BackendError::NoLeader);
        }
        if !self.is_clustered() {
            return Ok(());
        }
        if self.halted() {
            return Err(BackendError::NoLeader);
        }
        let membership = self.membership_rev.load(Ordering::Acquire);
        let needed = self.quorum().saturating_sub(1);
        if needed == 0 {
            return Ok(());
        }
        let remotes = self.remote_peers();
        if remotes.len() < needed {
            return Err(BackendError::NoLeader);
        }
        let timeout = self.cfg.rpc_timeout.min(Duration::from_secs(2));
        let mut timing = ReadLatency::new(tokio::time::Instant::now(), timeout, needed);
        // What this read sees if no peer is ahead.
        let (_, tip, tip_term, _) = self.store.meta();
        for _ in 0..4 {
            let mut acks = 0usize;
            let mut holders = 0usize;
            let mut best: Option<(String, (u64, i64))> = None;
            let mut max_term = 0u64;
            let started = tokio::time::Instant::now();
            let deadline = started + timeout;
            let mut replies = FuturesUnordered::new();
            for peer in &remotes {
                replies.push(self.read_index_peer(peer, deadline, &timing));
            }
            // Set once a quorum has answered that does not yet hold the tip.
            let mut settle: Option<tokio::time::Instant> = None;
            loop {
                let ans = tokio::select! {
                    ans = replies.next() => ans,
                    _ = tokio::time::sleep_until(settle.unwrap_or(deadline)),
                        if settle.is_some() => None,
                };
                let Some(ans) = ans else { break };
                if let Some((addr, rev, term, last)) = ans {
                    acks += 1;
                    max_term = max_term.max(term);
                    // An older member does not say where its log ends: its
                    // heartbeat does.
                    let last = last.unwrap_or_else(|| self.last_term_at(&addr));
                    if tip == 0 || (last == tip_term && rev >= tip) {
                        holders += 1;
                    }
                    let at = position(last, rev);
                    let (_, mine, mine_term, _) = self.store.meta();
                    if at > position(mine_term, mine) && best.as_ref().is_none_or(|(_, b)| at > *b)
                    {
                        best = Some((addr, at));
                    }
                    if acks >= needed {
                        if best.is_some() || holders >= needed {
                            break;
                        }
                        settle.get_or_insert_with(|| {
                            tokio::time::Instant::now() + self.cfg.heartbeat_interval / 2
                        });
                    }
                }
            }
            // Release queued permits before persisting a term or catching up.
            drop(replies);
            timing.round(started, timeout, acks);
            if self.closed.load(Ordering::Acquire) {
                timing.report(false);
                return Err(BackendError::NoLeader);
            }
            if acks >= needed && (best.is_some() || holders >= needed) {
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
                let mode = PullMode::ReadIndex {
                    deadline,
                    term: self.state.read().unwrap().term,
                    membership,
                };
                if let Some((addr, at)) = best {
                    let (_, mine, mine_term, _) = self.store.meta();
                    if at > position(mine_term, mine) {
                        let rev = at.1;
                        // A later term that ends no higher: this log forked.
                        if rev <= mine {
                            timing.report(false);
                            return Err(BackendError::NoLeader);
                        }
                        let pulling = tokio::time::Instant::now();
                        let result = self.catch_up_confirmed(&addr, rev, mode).await;
                        timing.caught_up(pulling);
                        timing.report(result.is_ok());
                        return result;
                    }
                }
                let result = mode.check(self);
                timing.report(result.is_ok());
                return result;
            }
            // A missed deadline is backpressure, not evidence that a peer
            // failed. Do not queue a synchronous probe per saturated reader.
            if tokio::time::Instant::now() >= deadline {
                timing.report(false);
                return Err(BackendError::NoLeader);
            }
            tokio::time::sleep(self.cfg.heartbeat_interval / 2).await;
            if acks >= needed {
                // The writer has yet to confirm the tip: ask again.
                continue;
            }
            let probing = tokio::time::Instant::now();
            self.probe_peers().await;
            timing.probed(probing);
        }
        timing.report(false);
        Err(BackendError::NoLeader)
    }

    async fn ensure_revision(&self, min_rev: i64) -> Result<(), BackendError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(BackendError::NoLeader);
        }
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
                let permit = tokio::time::timeout_at(started + wait, self.forward_slots.acquire())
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
        let handed = self
            .hand_to_writer(writer_addr, req, permit, remaining)
            .await;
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
        req: ForwardWriteReq,
        permit: tokio::sync::SemaphorePermit<'_>,
        timeout: Duration,
    ) -> Result<Option<ForwardWriteResp>, BackendError> {
        let result = self
            .transport
            .call_once(
                writer_addr,
                MSG_FORWARD_WRITE_REQ,
                encode_forward_write_req(&req),
                timeout,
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
        if resp.err_code == ERR_CODE_NO_LEADER {
            return Ok(None);
        }
        if resp.err_code == ERR_CODE_NONE && resp.rev > self.store.current_revision() {
            // A push may apply the entire acknowledged revision while a slow
            // unrelated snapshot owns pull_mu. Catch-up remains best effort:
            // only the original writer reply determines the CAS result.
            let deadline = tokio::time::Instant::now() + self.cfg.rpc_timeout.min(CATCH_UP_MAX_WAIT);
            let _ = self
                .catch_up_confirmed(writer_addr, resp.rev, PullMode::Forward(deadline))
                .await;
        }
        Ok(Some(resp))
    }

    async fn wait_retry(self: &Arc<Self>) -> Result<(), BackendError> {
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
        tokio::time::sleep(delay).await;
        self.probe_peers().await;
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
        let (tx, mut rx) = oneshot::channel();
        let id = self.group_seq.fetch_add(1, Ordering::Relaxed);
        self.group.lock().unwrap().push(GroupSlot { id, op, tx });
        let queued = Queued {
            queue: &self.group,
            id,
        };
        // Another batch can take this operation while we wait. Its reply is
        // final; waiting for unrelated writes to release the mutex can time
        // out an already committed lease renewal. `queued` takes the operation
        // back if the caller is cancelled before it is taken.
        let abandoned = || {
            Err(BackendError::OutcomeUnknown(
                "group commit abandoned".into(),
            ))
        };
        loop {
            // Catch up before taking the write lock. Once started it is not
            // cut short by this write's answer.
            let turn = tokio::select! {
                biased;
                answer = &mut rx => return answer.unwrap_or_else(|_| abandoned()),
                turn = self.catch_up_mu.lock() => turn,
            };
            let term = match self.catch_up_writer().await {
                Ok(term) => term,
                Err(e) => {
                    // Nothing is written, so no write lock is needed. Every
                    // write queued now fails with this catch-up; one another
                    // batch holds is answered by that batch.
                    let failed = std::mem::take(&mut *self.group.lock().unwrap());
                    for slot in failed {
                        let _ = slot.tx.send(Err(e.clone()));
                    }
                    drop(turn);
                    return rx.await.unwrap_or_else(|_| abandoned());
                }
            };
            drop(turn);
            let _wg = tokio::select! {
                biased;
                answer = &mut rx => return answer.unwrap_or_else(|_| abandoned()),
                guard = self.write_mu.lock() => guard,
            };
            match rx.try_recv() {
                Ok(done) => return done,
                // The batch that took this write was abandoned part-way.
                Err(oneshot::error::TryRecvError::Closed) => return abandoned(),
                Err(oneshot::error::TryRecvError::Empty) => {}
            }
            // The term or the writer moved between the catch-up and the lock.
            if self.synced_term() != Some(term) {
                continue;
            }
            let batch = {
                let mut q = self.group.lock().unwrap();
                let n = q.len().min(self.group_max.load(Ordering::Relaxed).max(1));
                q.drain(..n).collect::<Vec<_>>()
            };
            if batch.is_empty() {
                // This write is not queued and has no answer: it was never
                // taken, so it was never applied.
                drop(queued);
                return Err(BackendError::NoLeader);
            }
            self.commit_group(batch, term).await;
        }
    }

    #[cfg(test)]
    pub(crate) fn set_group_max(&self, n: usize) {
        self.group_max.store(n, Ordering::Relaxed);
    }

    /// The caller holds `write_mu` as the writer synced under `term`.
    async fn commit_group(self: &Arc<Self>, batch: Vec<GroupSlot>, term: u64) {
        if batch.is_empty() {
            return;
        }
        let fail_all = |batch: Vec<GroupSlot>, e: BackendError| {
            for slot in batch {
                let _ = slot.tx.send(Err(e.clone()));
            }
        };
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
    ) -> Result<i64, BackendError> {
        if !self.cfg.is_clustered() {
            let _wg = self.write_mu.lock().await;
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
                            op: WRITE_OP_CREATE,
                            key: key.to_string(),
                            value: Some(value.clone()),
                            revision: 0,
                            lease,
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

            match self
                .grouped(GroupOp::Create {
                    key: key.to_string(),
                    value: value.clone(),
                    lease,
                })
                .await
            {
                Ok(GroupOut::Created(rev)) => return Ok(rev),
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

    async fn update_inner(
        self: &Arc<Self>,
        key: &str,
        value: Vec<u8>,
        revision: i64,
        lease: i64,
        allow_forward: bool,
    ) -> Result<(i64, Option<KeyValue>, bool), BackendError> {
        if !self.cfg.is_clustered() {
            let _wg = self.write_mu.lock().await;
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
                            op: WRITE_OP_UPDATE,
                            key: key.to_string(),
                            value: Some(value.clone()),
                            revision,
                            lease,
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
                .grouped(GroupOp::Update {
                    key: key.to_string(),
                    value: value.clone(),
                    revision,
                    lease,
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

            let (_wg, term) = match self.lock_writer().await {
                Ok(locked) => locked,
                Err(BackendError::NoLeader) if allow_forward => {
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

            let (_wg, term) = match self.lock_writer().await {
                Ok(locked) => locked,
                Err(BackendError::NoLeader) if allow_forward => {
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
        if self.closed.load(Ordering::Acquire) || self.halted() {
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
            self.note_confirmed(&msg.node_id, heartbeat_confirmed(payload));
            self.ingest_heartbeat(msg).await;
        }
        let (_, writer_id, _, term, alive) = self.cluster_role();
        let (_, rev, last_term, _) = self.store.meta();
        let beat = HeartbeatMsg {
            node_id: self.cfg.node_id.clone(),
            addr: self.cfg.advertise_addr.clone(),
            term,
            revision: rev,
            last_entry_term: last_term,
            compact_revision: self.store.serves_from(),
            writer_id,
            alive_count: alive.len() as u32,
        };
        let confirmed = self.state.read().unwrap().confirmed_term;
        ZapFrame {
            msg_type: MSG_HEARTBEAT_RESP,
            flags: 0,
            req_id: 0,
            payload: encode_heartbeat_confirmed(&beat, confirmed),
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
        // A higher term may have been joined while this append waited.
        let joined = self.state.read().unwrap().term;
        if joined > local_term {
            return ZapFrame {
                msg_type: MSG_APPEND_RESP,
                flags: 0,
                req_id: 0,
                payload: encode_append_resp(&AppendResp {
                    stale_term: true,
                    term: joined,
                    revision: self.store.current_revision(),
                    ..Default::default()
                }),
            };
        }
        let (_, local_rev, local_last_term, _) = self.store.meta();
        if req.prev_rev > local_rev {
            // A writer that no longer holds what follows would push its whole
            // store in one message. This member pulls it in pieces instead.
            if self.pulls_from(&req.writer_id, local_rev - 1) {
                return refusal("quasar: behind the writer's log: pulling");
            }
            // The repair starts one entry back, so that it repeats the last one
            // held here: a log that forked from the writer's is then refused
            // and not extended.
            return ZapFrame {
                msg_type: MSG_APPEND_RESP,
                flags: 0,
                req_id: 0,
                payload: encode_append_resp(&AppendResp {
                    need_sync: true,
                    term: local_term,
                    revision: (local_rev - 1).max(0),
                    ..Default::default()
                }),
            };
        }
        if req.prev_rev == local_rev
            && local_rev > 0
            && req.prev_term != 0
            && req.prev_term != local_last_term
        {
            if self.pulls_from(&req.writer_id, 0) {
                return refusal("quasar: forked from the writer's log: pulling");
            }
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
            return refusal("quasar: snapshot carries a key the log cannot hold");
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
        let term = self.state.read().unwrap().term;
        let at = sync_req_at(payload);
        if let Some((id, offset)) = at {
            let mut images = self.images.lock().unwrap();
            if let Some(image) = images.iter_mut().find(|i| i.id == id) {
                image.used = Instant::now();
                return image.piece(offset, term);
            }
        }
        let store = Arc::clone(&self.store);
        let (mut resp, encoded) = tokio::task::spawn_blocking(move || {
            let resp = store.sync_payload(req.from_rev, req.force_snapshot);
            let encoded = at
                .and(resp.snapshot.as_ref())
                .map(encode_snapshot_payload)
                .filter(|bytes| bytes.len() > SYNC_PIECE);
            (resp, encoded)
        })
        .await
        .unwrap_or_default();
        resp.term = resp.term.max(term);
        if let Some(bytes) = encoded {
            // Never 0, which asks for a new one, nor one sent before a restart.
            let id = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(1, |d| (d.as_nanos() as u64).max(1));
            let image = Image {
                id,
                used: Instant::now(),
                term: resp.term,
                compact_revision: resp.compact_revision,
                current_revision: resp.current_revision,
                bytes: Arc::new(bytes),
            };
            let mut images = self.images.lock().unwrap();
            if images.len() >= IMAGES {
                images.remove(0);
            }
            images.push(image.clone());
            return image.piece(0, term);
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
        let (_, revision, last_term, _) = self.store.meta();
        let resp = ReadIndexResp {
            ok: true,
            term,
            revision,
            writer_id,
        };
        ZapFrame {
            msg_type: MSG_READ_INDEX_RESP,
            flags: 0,
            req_id: 0,
            payload: encode_read_index_resp_at(&resp, last_term),
        }
    }

    async fn handle_forward_write(self: &Arc<Self>, payload: &[u8]) -> ZapFrame {
        let req = match decode_forward_write_req(payload) {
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

        let mut resp = ForwardWriteResp::default();
        let op_err: Option<BackendError> = match req.op {
            WRITE_OP_CREATE => {
                match self
                    .create_inner(&req.key, req.value.unwrap_or_default(), req.lease, false)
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
        resp.err_code = code;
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
                .create_inner(HEALTH_KEY, HEALTH_VAL.to_vec(), 0, true)
                .await
            {
                Ok(rev) if rev == 1 => {
                    let _ = self
                        .update_inner(HEALTH_KEY, HEALTH_VAL.to_vec(), rev, 0, true)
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
        for t in &tasks {
            t.abort();
        }
        // Drop any in-flight periodic pull before releasing the voter.
        for t in tasks {
            let _ = t.await;
        }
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
        self.create_inner(key, value, lease, true).await
    }

    async fn update(
        &self,
        key: &str,
        value: Vec<u8>,
        revision: i64,
        lease: i64,
    ) -> Result<(i64, Option<KeyValue>, bool), BackendError> {
        self.update_inner(key, value, revision, lease, true).await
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
            let generation = store.generation();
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
                    // Its revisions may have gone back: the watcher lists again.
                    if store.generation() != generation {
                        return;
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
            m.entry(self.cfg.node_id.clone())
                .or_default()
                .step_down_until(now + pause);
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
            let addr = normalize_quasar_peer_addr(&raw_addr);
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

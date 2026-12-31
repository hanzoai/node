// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Pluggable 1x per-node Unified ZapDB Storage Plane (HIP-1516).
//!
//! Unifies all five vertical data workloads on each node behind ONE shared
//! [`StorageEngine`] (embedded Quasar-replicated ZapDB OR external pluggable
//! ZapDB daemon via `HANZOD_ZAPDB_ENDPOINT`), ONE bounded [`GroupCommitQueue`]
//! write coalescer, and ONE Quasar Pure-PQ ZAP replication stream:
//!
//! - `0x01` Embedded KV (`hanzo-kv`)
//! - `0x02` Hanzo SQL MVCC tuples & indexes (`contrib/zap_tam`)
//! - `0x03` Hanzo Datastore OLAP columnar stripes & S3 tier manifests
//! - `0x04` Quasar consensus & chain ledger state
//! - `0x05` PubSub durable ordered streams & consumer groups
//!
//! Wire surface (opcodes `304..=308` KV/batch/scan and `310..=315` PubSub
//! streams, pure little-endian binary ZAP, zero JSON):
//! - Local Unix Domain Socket listener (`HANZOD_ZAPDB_SOCK`, default `/run/hanzo/zapdb.sock`
//!   when enabled) for zero-TLS-overhead co-located SQL, Datastore, and PubSub processes.
//! - Existing Pure-PQ mTLS 1.3 ZAP multiplexer on `:9182` (`quasar_zap.rs`) for
//!   remote/cross-node Pure-PQ ZAP access (direct `ZAP\0`, `[be32 len][ZAP\0]`,
//!   and correlated ZAP v2 multiplexed streams).

use crate::ha::backend::{BackendError, BatchOp, StorageBackend};
use crate::ha::quasar_zap::{
    build_pure_pq_client_connector, verify_negotiated_client_tls, wrap_zap_correlated,
    OutboundSender, QuasarZapTlsConfig, ZAP_REQ_FLAG_RESP,
};
use rustls_pki_types::ServerName;
use std::collections::HashMap;
use std::fmt;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::{broadcast, mpsc, oneshot, Mutex as AsyncMutex, Notify};
use tokio::time::Instant;

#[cfg(unix)]
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
#[cfg(unix)]
use std::sync::atomic::AtomicUsize;
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};
#[cfg(unix)]
use tokio::task::JoinHandle;

// ── Binary ZAP Unified Storage Opcodes & Wire Constants (304..=308) ──────────

pub const ZAP_STORE_MAGIC: &[u8; 4] = b"ZAP\0";
pub const ZAP_STORE_VERSION: u16 = 1;
pub const ZAP_STORE_HEADER_SIZE: usize = 16;
pub const ZAP_STORE_MAX_FRAME: usize = 32 * 1024 * 1024;

pub const ZAP_MSG_STORE_GET: u16 = 304;
pub const ZAP_MSG_STORE_PUT: u16 = 305;
pub const ZAP_MSG_STORE_DEL: u16 = 306;
pub const ZAP_MSG_STORE_BATCH: u16 = 307;
pub const ZAP_MSG_STORE_SCAN: u16 = 308;

pub const ZAP_MSG_STREAM_APPEND: u16 = 310;
pub const ZAP_MSG_STREAM_READ: u16 = 311;
pub const ZAP_MSG_STREAM_ACK: u16 = 312;
pub const ZAP_MSG_STREAM_TRIM: u16 = 313;
pub const ZAP_MSG_STREAM_INFO: u16 = 314;
pub const ZAP_MSG_STREAM_WAIT: u16 = 315;
#[allow(dead_code)]
pub const ZAP_MSG_STREAM_SUBSCRIBE: u16 = ZAP_MSG_STREAM_WAIT;

pub const PUBSUB_SUBTAG_META: u8 = 0x00;
pub const PUBSUB_SUBTAG_MSG: u8 = 0x01;
pub const PUBSUB_SUBTAG_CONSUMER_ACK: u8 = 0x02;

/// Maximum byte length of a single PubSub stream message payload (`4 MiB`).
pub const MAX_STREAM_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;
/// Maximum messages returned by a single `STREAM_READ` or `STREAM_WAIT` request.
pub const MAX_STREAM_READ: u32 = 1_024;
/// Maximum bounded long-poll wait timeout in milliseconds (`30s`).
pub const MAX_STREAM_WAIT_TIMEOUT_MS: u32 = 30_000;

const MIN_STREAM_MSG_WIRE_LEN: usize = 8 + 8 + 4; // seq + timestamp_ns + payload_len
const STREAM_NOTIFY_BROADCAST_CAP: usize = 4_096;

pub const STORE_STATUS_OK: u32 = 0;
pub const STORE_STATUS_NOT_FOUND: u32 = 1;
pub const STORE_STATUS_BAD_REQUEST: u32 = 400;
pub const STORE_STATUS_FORBIDDEN: u32 = 403;
pub const STORE_STATUS_INTERNAL: u32 = 500;
pub const STORE_STATUS_UNAVAILABLE: u32 = 503;

pub const STORE_BATCH_OP_PUT: u8 = 1;
pub const STORE_BATCH_OP_DEL: u8 = 2;

pub const STORE_FLAG_FLUSH: u8 = 0x01;

pub const STORE_SCAN_MODE_PREFIX: u8 = 0;
pub const STORE_SCAN_MODE_RANGE: u8 = 1;

pub const DEFAULT_ZAPDB_SOCK_PATH: &str = "/run/hanzo/zapdb.sock";
pub const DEFAULT_ZAPDB_SERVER_NAME: &str = "hanzo-pq-zap.internal";

/// Maximum raw binary key length (16 KiB -> 32 KiB hex + 13B prefix, safely under 65535B).
pub const MAX_STORE_KEY_LEN: usize = 16 * 1024;
/// Maximum value length per entry (16 MiB).
pub const MAX_STORE_VALUE_LEN: usize = 16 * 1024 * 1024;
/// Maximum operations in a single wire batch request.
pub const MAX_STORE_BATCH_OPS: usize = 4_096;
/// Maximum entries returned by a single scan request.
pub const MAX_STORE_SCAN_LIMIT: u32 = 16_384;
/// Default scan limit when caller supplies `0`.
pub const DEFAULT_STORE_SCAN_LIMIT: u32 = 1_024;

const UNIFIED_NS_ROOT: &str = "/zapdb/ns/";
const DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_MAX_UNIX_CONNS: usize = 256;
const MIN_BATCH_ITEM_WIRE_LEN: usize = 1 + 1 + 4 + 4; // kind + ns + klen + vlen
const MIN_SCAN_ENTRY_WIRE_LEN: usize = 4 + 4; // klen + vlen
const MAX_BATCH_DELETE_RETRIES: usize = 3;

// ── Vertical Namespaces (0x01..=0x05) & ACLs ─────────────────────────────────

/// Canonical 1-byte vertical storage namespace prefixes (HIP-1516 §2.1).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StorageNamespace {
    /// Embedded KV (`hanzo-kv`, `"EKV1"`).
    Kv = 0x01,
    /// Hanzo SQL MVCC tuples & secondary indexes (`contrib/zap_tam`, `"ZPT2"`).
    Sql = 0x02,
    /// Hanzo Datastore OLAP columnar stripes, 64B zone maps & `"ZTM1"` S3 manifests.
    Datastore = 0x03,
    /// Quasar consensus & chain ledger state.
    Ledger = 0x04,
    /// PubSub durable ordered streams & consumer groups (`0x05`).
    PubSub = 0x05,
}

impl StorageNamespace {
    #[inline]
    pub const fn as_byte(self) -> u8 {
        self as u8
    }

    #[inline]
    pub const fn from_byte(b: u8) -> Option<Self> {
        match b {
            0x01 => Some(Self::Kv),
            0x02 => Some(Self::Sql),
            0x03 => Some(Self::Datastore),
            0x04 => Some(Self::Ledger),
            0x05 => Some(Self::PubSub),
            _ => None,
        }
    }

    #[allow(dead_code)]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Kv => "kv",
            Self::Sql => "sql",
            Self::Datastore => "datastore",
            Self::Ledger => "ledger",
            Self::PubSub => "pubsub",
        }
    }

    #[allow(dead_code)]
    pub const fn all() -> [Self; 5] {
        [
            Self::Kv,
            Self::Sql,
            Self::Datastore,
            Self::Ledger,
            Self::PubSub,
        ]
    }

    #[inline]
    const fn bit(self) -> u8 {
        1u8 << (self as u8 - 1)
    }
}

/// Bitmask controlling which vertical namespaces a listener/session may access.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NamespaceAcl(u8);

impl NamespaceAcl {
    pub const fn allow_all() -> Self {
        Self(0x1F)
    }

    #[allow(dead_code)]
    pub const fn only(ns: StorageNamespace) -> Self {
        Self(ns.bit())
    }

    #[allow(dead_code)]
    pub const fn with(self, ns: StorageNamespace) -> Self {
        Self(self.0 | ns.bit())
    }

    #[inline]
    pub const fn allows(self, ns: StorageNamespace) -> bool {
        (self.0 & ns.bit()) != 0
    }
}

impl Default for NamespaceAcl {
    fn default() -> Self {
        Self::allow_all()
    }
}

// ── Error & Data Types ───────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StorageError {
    InvalidNamespace(u8),
    Forbidden(String),
    InvalidArgument(String),
    NotLeader(String),
    Unavailable(String),
    Protocol(String),
    Io(String),
    Internal(String),
}

impl StorageError {
    pub fn to_status_code(&self) -> u32 {
        match self {
            Self::InvalidNamespace(_) | Self::InvalidArgument(_) | Self::Protocol(_) => {
                STORE_STATUS_BAD_REQUEST
            }
            Self::Forbidden(_) => STORE_STATUS_FORBIDDEN,
            Self::NotLeader(_) | Self::Unavailable(_) => STORE_STATUS_UNAVAILABLE,
            Self::Io(_) | Self::Internal(_) => STORE_STATUS_INTERNAL,
        }
    }

    fn from_status_code(status: u32, msg: String) -> Self {
        match status {
            STORE_STATUS_BAD_REQUEST => Self::InvalidArgument(msg),
            STORE_STATUS_FORBIDDEN => Self::Forbidden(msg),
            STORE_STATUS_UNAVAILABLE => Self::Unavailable(msg),
            _ => Self::Internal(msg),
        }
    }
}

impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidNamespace(b) => write!(f, "invalid storage namespace 0x{b:02x}"),
            Self::Forbidden(m) => write!(f, "forbidden: {m}"),
            Self::InvalidArgument(m) => write!(f, "invalid argument: {m}"),
            Self::NotLeader(m) => write!(f, "not leader: {m}"),
            Self::Unavailable(m) => write!(f, "unavailable: {m}"),
            Self::Protocol(m) => write!(f, "protocol error: {m}"),
            Self::Io(m) => write!(f, "io error: {m}"),
            Self::Internal(m) => write!(f, "internal error: {m}"),
        }
    }
}

impl std::error::Error for StorageError {}

impl From<BackendError> for StorageError {
    fn from(err: BackendError) -> Self {
        match err {
            BackendError::NoLeader => Self::NotLeader(err.to_string()),
            BackendError::OutcomeUnknown(m) => Self::Unavailable(m),
            BackendError::Unsupported(m) => Self::InvalidArgument(m),
            other => Self::Internal(other.to_string()),
        }
    }
}

impl From<io::Error> for StorageError {
    fn from(err: io::Error) -> Self {
        Self::Io(err.to_string())
    }
}

/// Atomic mutation inside [`StorageEngine::write_batch`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WriteOp {
    Put {
        ns: StorageNamespace,
        key: Vec<u8>,
        value: Vec<u8>,
    },
    Delete {
        ns: StorageNamespace,
        key: Vec<u8>,
    },
}

impl WriteOp {
    #[inline]
    pub fn namespace(&self) -> StorageNamespace {
        match self {
            Self::Put { ns, .. } | Self::Delete { ns, .. } => *ns,
        }
    }

    #[inline]
    pub fn approx_bytes(&self) -> usize {
        match self {
            Self::Put { key, value, .. } => {
                key.len().saturating_add(value.len()).saturating_add(16)
            }
            Self::Delete { key, .. } => key.len().saturating_add(16),
        }
    }
}

/// Key/value pair returned by prefix or range scans (with namespace prefix stripped).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreEntry {
    pub key: Vec<u8>,
    pub value: Vec<u8>,
}

// ── Workload 0x05 PubSub Key/Value Codecs & Live Broadcast Hub ───────────────

/// Ordered stream message returned by `STREAM_READ` (`311`) and `STREAM_WAIT` (`315`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamMessage {
    pub seq: u64,
    pub timestamp_ns: u64,
    pub payload: Vec<u8>,
}

/// Result of `STREAM_APPEND` (`310`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamAppendResult {
    pub lsn: u64,
    pub seq: u64,
    pub timestamp_ns: u64,
}

/// Result of `STREAM_ACK` (`312`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamAckResult {
    pub lsn: u64,
    pub ack_seq: u64,
}

/// Result of `STREAM_TRIM` (`313`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamTrimResult {
    pub lsn: u64,
    pub deleted_count: u64,
    pub min_seq: u64,
}

/// Stream bounds & consumer checkpoint returned by `STREAM_INFO` (`314`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StreamInfo {
    pub min_seq: u64,
    pub max_seq: u64,
    pub msg_count: u64,
    pub ack_seq: u64,
}

/// Portable 16-byte LE metadata value stored under `StreamMetaKey`
/// (`latest_seq_le64 || min_seq_le64`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StreamMeta {
    pub latest_seq: u64,
    pub min_seq: u64,
}

impl StreamMeta {
    #[inline]
    pub const fn msg_count(self) -> u64 {
        if self.latest_seq == 0 {
            return 0;
        }
        let first = if self.min_seq == 0 { 1 } else { self.min_seq };
        if first > self.latest_seq {
            0
        } else {
            self.latest_seq - first + 1
        }
    }

    #[inline]
    pub fn encode_le(self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[0..8].copy_from_slice(&self.latest_seq.to_le_bytes());
        out[8..16].copy_from_slice(&self.min_seq.to_le_bytes());
        out
    }

    pub fn decode_le(raw: &[u8]) -> Result<Self, StorageError> {
        if raw.len() != 16 {
            return Err(StorageError::Internal(format!(
                "corrupt StreamMeta length {}, expected 16",
                raw.len()
            )));
        }
        Ok(Self {
            latest_seq: u64::from_le_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ]),
            min_seq: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
        })
    }
}

/// Canonical 18-byte `StreamMetaKey`: `0x05 || 0x00 || stream_id(16B)`.
#[inline]
pub fn encode_stream_meta_key(stream_id: [u8; 16]) -> [u8; 18] {
    let mut out = [0u8; 18];
    out[0] = StorageNamespace::PubSub.as_byte();
    out[1] = PUBSUB_SUBTAG_META;
    out[2..18].copy_from_slice(&stream_id);
    out
}

/// Canonical 26-byte BE-sortable `StreamMsgKey`:
/// `0x05 || 0x01 || stream_id(16B) || seq_be64(8B)`.
#[inline]
pub fn encode_stream_msg_key(stream_id: [u8; 16], seq: u64) -> [u8; 26] {
    let mut out = [0u8; 26];
    out[0] = StorageNamespace::PubSub.as_byte();
    out[1] = PUBSUB_SUBTAG_MSG;
    out[2..18].copy_from_slice(&stream_id);
    out[18..26].copy_from_slice(&seq.to_be_bytes());
    out
}

/// Exclusive 18-byte upper bound immediately after all messages for `stream_id`.
#[inline]
pub fn encode_stream_msg_upper_bound(stream_id: [u8; 16]) -> [u8; 18] {
    let mut upper = [0u8; 18];
    upper[0] = StorageNamespace::PubSub.as_byte();
    upper[1] = PUBSUB_SUBTAG_MSG;
    upper[2..18].copy_from_slice(&stream_id);
    for b in upper.iter_mut().rev() {
        if *b < 0xFF {
            *b += 1;
            break;
        }
        *b = 0;
    }
    upper
}

/// Decodes a 26-byte `StreamMsgKey` into `(stream_id, seq)`.
pub fn decode_stream_msg_key(raw: &[u8]) -> Result<([u8; 16], u64), StorageError> {
    if raw.len() != 26
        || raw[0] != StorageNamespace::PubSub.as_byte()
        || raw[1] != PUBSUB_SUBTAG_MSG
    {
        return Err(StorageError::Internal(format!(
            "corrupt StreamMsgKey (len={})",
            raw.len()
        )));
    }
    let mut sid = [0u8; 16];
    sid.copy_from_slice(&raw[2..18]);
    let seq = u64::from_be_bytes([
        raw[18], raw[19], raw[20], raw[21], raw[22], raw[23], raw[24], raw[25],
    ]);
    Ok((sid, seq))
}

/// Canonical 34-byte `ConsumerAckKey`: `0x05 || 0x02 || stream_id(16B) || consumer_id(16B)`.
#[inline]
pub fn encode_consumer_ack_key(stream_id: [u8; 16], consumer_id: [u8; 16]) -> [u8; 34] {
    let mut out = [0u8; 34];
    out[0] = StorageNamespace::PubSub.as_byte();
    out[1] = PUBSUB_SUBTAG_CONSUMER_ACK;
    out[2..18].copy_from_slice(&stream_id);
    out[18..34].copy_from_slice(&consumer_id);
    out
}

#[inline]
fn encode_stream_msg_value(timestamp_ns: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + payload.len());
    out.extend_from_slice(&timestamp_ns.to_le_bytes());
    out.extend_from_slice(payload);
    out
}

fn decode_stream_msg_value(raw: &[u8]) -> Result<(u64, Vec<u8>), StorageError> {
    if raw.len() < 8 {
        return Err(StorageError::Internal(format!(
            "corrupt stream message value length {}",
            raw.len()
        )));
    }
    let ts = u64::from_le_bytes([
        raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
    ]);
    Ok((ts, raw[8..].to_vec()))
}

fn decode_consumer_ack_value(raw: &[u8]) -> Result<u64, StorageError> {
    if raw.len() != 8 {
        return Err(StorageError::Internal(format!(
            "corrupt consumer ack length {}, expected 8",
            raw.len()
        )));
    }
    Ok(u64::from_le_bytes([
        raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
    ]))
}

#[inline]
fn now_unix_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
}

#[inline]
fn normalize_stream_read_limit(limit: u32) -> u32 {
    if limit == 0 {
        MAX_STREAM_READ
    } else {
        limit.min(MAX_STREAM_READ)
    }
}

fn validate_stream_payload(payload: &[u8]) -> Result<(), StorageError> {
    if payload.len() > MAX_STREAM_PAYLOAD_BYTES {
        return Err(StorageError::InvalidArgument(format!(
            "stream payload length {} exceeds maximum {MAX_STREAM_PAYLOAD_BYTES}",
            payload.len()
        )));
    }
    Ok(())
}

/// In-process real-time broadcast hub woken by both local `STREAM_APPEND` commits
/// and Quasar `HZQ2` follower apply events so `STREAM_WAIT` subscribers on ANY node
/// wake in `<1ms` with zero polling.
pub struct StreamNotifyHub {
    tx: broadcast::Sender<([u8; 16], u64)>,
}

impl StreamNotifyHub {
    pub fn new() -> Self {
        let (tx, _rx) = broadcast::channel(STREAM_NOTIFY_BROADCAST_CAP);
        Self { tx }
    }

    #[inline]
    pub fn notify(&self, stream_id: [u8; 16], seq: u64) {
        let _ = self.tx.send((stream_id, seq));
    }

    #[inline]
    pub fn subscribe(&self) -> broadcast::Receiver<([u8; 16], u64)> {
        self.tx.subscribe()
    }
}

impl Default for StreamNotifyHub {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for StreamNotifyHub {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamNotifyHub")
            .field("receivers", &self.tx.receiver_count())
            .finish()
    }
}

// ── Order-Preserving Namespace Key Codec ─────────────────────────────────────

/// Encodes `(ns, raw_key)` into a strictly sort-preserving UTF-8 key under
/// `/zapdb/ns/{ns:02x}/{lowercase_hex(raw_key)}`.
///
/// Lowercase hex (`'0'..'9' < 'a'..'f'`) is a strict order isomorphism from
/// unsigned byte slices `&[u8]` to UTF-8 strings, guaranteeing identical
/// big-endian lexicographical ordering across ARM64 and x86_64.
pub fn encode_namespaced_key(ns: StorageNamespace, key: &[u8]) -> Result<String, StorageError> {
    if key.is_empty() {
        return Err(StorageError::InvalidArgument(
            "storage key must not be empty".into(),
        ));
    }
    if key.len() > MAX_STORE_KEY_LEN {
        return Err(StorageError::InvalidArgument(format!(
            "storage key length {} exceeds maximum {MAX_STORE_KEY_LEN}",
            key.len()
        )));
    }
    let mut out = String::with_capacity(UNIFIED_NS_ROOT.len() + 3 + key.len() * 2);
    out.push_str(UNIFIED_NS_ROOT);
    let b = ns.as_byte();
    out.push(hex_nibble(b >> 4));
    out.push(hex_nibble(b & 0x0F));
    out.push('/');
    out.push_str(&hex::encode(key));
    Ok(out)
}

/// Decodes a `StorageBackend` key back to its raw binary key bytes, failing
/// closed if the key does not belong to `ns`.
pub fn decode_namespaced_key(ns: StorageNamespace, full: &str) -> Result<Vec<u8>, StorageError> {
    let prefix = namespace_prefix_str(ns);
    let Some(rest) = full.strip_prefix(&prefix) else {
        return Err(StorageError::Forbidden(format!(
            "key outside namespace 0x{:02x}",
            ns.as_byte()
        )));
    };
    hex::decode(rest).map_err(|e| StorageError::Internal(format!("corrupt hex key: {e}")))
}

#[inline]
fn hex_nibble(n: u8) -> char {
    match n {
        0..=9 => (b'0' + n) as char,
        10..=15 => (b'a' + (n - 10)) as char,
        _ => unreachable!(),
    }
}

#[inline]
fn namespace_prefix_str(ns: StorageNamespace) -> String {
    format!("{UNIFIED_NS_ROOT}{:02x}/", ns.as_byte())
}

#[inline]
fn namespace_end_str(ns: StorageNamespace) -> String {
    // `'/'` (0x2f) < `'0'` (0x30), so every key starting with `"/zapdb/ns/{ns:02x}/"`
    // is strictly less than `"/zapdb/ns/{ns:02x}0"` and isolated from every other namespace.
    format!("{UNIFIED_NS_ROOT}{:02x}0", ns.as_byte())
}

fn prefix_upper_bound(prefix: &[u8]) -> Option<Vec<u8>> {
    let mut upper = prefix.to_vec();
    while let Some(last) = upper.last_mut() {
        if *last < 0xFF {
            *last += 1;
            return Some(upper);
        }
        upper.pop();
    }
    None
}

/// Computes half-open `[start, end)` `StorageBackend` range bounds for scanning
/// all keys matching `prefix` inside `ns` with strict namespace isolation.
pub fn encode_prefix_bounds(
    ns: StorageNamespace,
    prefix: &[u8],
) -> Result<(String, String), StorageError> {
    if prefix.len() > MAX_STORE_KEY_LEN {
        return Err(StorageError::InvalidArgument(format!(
            "scan prefix length {} exceeds maximum {MAX_STORE_KEY_LEN}",
            prefix.len()
        )));
    }
    let ns_prefix = namespace_prefix_str(ns);
    let start = format!("{ns_prefix}{}", hex::encode(prefix));
    let end = match prefix_upper_bound(prefix) {
        Some(upper) => format!("{ns_prefix}{}", hex::encode(upper)),
        None => namespace_end_str(ns),
    };
    Ok((start, end))
}

/// Computes half-open `[start, end)` `StorageBackend` range bounds inside `ns`.
/// Empty `end` scans to the end of `ns` (never crossing into the next namespace).
pub fn encode_range_bounds(
    ns: StorageNamespace,
    start: &[u8],
    end: &[u8],
) -> Result<(String, String), StorageError> {
    if start.len() > MAX_STORE_KEY_LEN || end.len() > MAX_STORE_KEY_LEN {
        return Err(StorageError::InvalidArgument(format!(
            "scan bound exceeds maximum {MAX_STORE_KEY_LEN}"
        )));
    }
    let ns_prefix = namespace_prefix_str(ns);
    let enc_start = format!("{ns_prefix}{}", hex::encode(start));
    let enc_end = if end.is_empty() {
        namespace_end_str(ns)
    } else {
        format!("{ns_prefix}{}", hex::encode(end))
    };
    Ok((enc_start, enc_end))
}

#[inline]
fn normalize_scan_limit(limit: u32) -> u32 {
    if limit == 0 {
        DEFAULT_STORE_SCAN_LIMIT
    } else {
        limit.min(MAX_STORE_SCAN_LIMIT)
    }
}

// ── Pluggable StorageEngine Trait ────────────────────────────────────────────

/// Pluggable 1x per-node unified storage engine contract (HIP-1516 §1.2).
///
/// Implemented by:
/// - [`EmbeddedZapDbEngine`] (shared in-process Quasar-replicated ZapDB store)
/// - [`ExternalZapDbClient`] (external ZapDB engine over UDS or Pure-PQ mTLS ZAP)
/// - [`GroupCommitQueue`] (bounded write coalescer decorating any [`StorageEngine`])
#[async_trait::async_trait]
pub trait StorageEngine: Send + Sync {
    async fn get(&self, ns: StorageNamespace, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError>;

    async fn put(
        &self,
        ns: StorageNamespace,
        key: &[u8],
        value: Vec<u8>,
    ) -> Result<u64, StorageError>;

    async fn delete(&self, ns: StorageNamespace, key: &[u8]) -> Result<u64, StorageError>;

    async fn write_batch(&self, ops: Vec<WriteOp>) -> Result<u64, StorageError>;

    async fn scan_prefix(
        &self,
        ns: StorageNamespace,
        prefix: &[u8],
        limit: u32,
    ) -> Result<Vec<StoreEntry>, StorageError>;

    async fn scan_range(
        &self,
        ns: StorageNamespace,
        start: &[u8],
        end: &[u8],
        limit: u32,
    ) -> Result<Vec<StoreEntry>, StorageError>;

    async fn flush(&self) -> Result<u64, StorageError>;

    /// Optionally attaches a background watcher that forwards replicated Quasar `HZQ2`
    /// `0x05 PubSub` message commits into `hub` so follower `STREAM_WAIT` subscribers
    /// wake in `<1ms`.
    fn spawn_pubsub_watcher(&self, _hub: Weak<StreamNotifyHub>) {}
}

// ── EmbeddedZapDbEngine (wraps hanzod's shared Quasar ZapDB StorageBackend) ──

/// Embedded ZapDB engine backed directly by `hanzod`'s shared Quasar-replicated
/// [`StorageBackend`], preserving single-WAL durability and single-stream replication.
pub struct EmbeddedZapDbEngine {
    backend: Arc<dyn StorageBackend>,
}

impl EmbeddedZapDbEngine {
    pub fn new(backend: Arc<dyn StorageBackend>) -> Self {
        Self { backend }
    }

    #[allow(dead_code)]
    pub fn backend(&self) -> &Arc<dyn StorageBackend> {
        &self.backend
    }
}

impl fmt::Debug for EmbeddedZapDbEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EmbeddedZapDbEngine")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EncodedOp<'a> {
    Put(&'a str, &'a [u8]),
    Delete(&'a str),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BatchKeyState {
    Present,
    Absent,
}

#[async_trait::async_trait]
impl StorageEngine for EmbeddedZapDbEngine {
    async fn get(&self, ns: StorageNamespace, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        let enc = encode_namespaced_key(ns, key)?;
        let (_, kv) = self.backend.get(&enc, 0, false).await?;
        Ok(kv.map(|item| item.value))
    }

    async fn put(
        &self,
        ns: StorageNamespace,
        key: &[u8],
        value: Vec<u8>,
    ) -> Result<u64, StorageError> {
        self.write_batch(vec![WriteOp::Put {
            ns,
            key: key.to_vec(),
            value,
        }])
        .await
    }

    async fn delete(&self, ns: StorageNamespace, key: &[u8]) -> Result<u64, StorageError> {
        self.write_batch(vec![WriteOp::Delete {
            ns,
            key: key.to_vec(),
        }])
        .await
    }

    async fn write_batch(&self, ops: Vec<WriteOp>) -> Result<u64, StorageError> {
        if ops.is_empty() {
            let rev = self.backend.current_revision().await?;
            return Ok(rev.max(0) as u64);
        }

        let mut encoded: Vec<(String, Option<Vec<u8>>)> = Vec::with_capacity(ops.len());
        for op in ops {
            match op {
                WriteOp::Put { ns, key, value } => {
                    if value.len() > MAX_STORE_VALUE_LEN {
                        return Err(StorageError::InvalidArgument(format!(
                            "storage value length {} exceeds maximum {MAX_STORE_VALUE_LEN}",
                            value.len()
                        )));
                    }
                    let enc = encode_namespaced_key(ns, &key)?;
                    encoded.push((enc, Some(value)));
                }
                WriteOp::Delete { ns, key } => {
                    let enc = encode_namespaced_key(ns, &key)?;
                    encoded.push((enc, None));
                }
            }
        }

        // `MvccStore::prepare_batch` aborts a batch if `BatchOp::Delete` targets a key
        // that does not exist. Resolve prior existence cleanly so idempotent deletes
        // never abort unrelated coalesced puts from other namespaces.
        for _attempt in 0..MAX_BATCH_DELETE_RETRIES {
            let mut key_state: HashMap<&str, BatchKeyState> = HashMap::with_capacity(encoded.len());
            let mut batch_ops: Vec<BatchOp> = Vec::with_capacity(encoded.len());

            for (enc_key, val_opt) in &encoded {
                let op = match val_opt {
                    Some(v) => EncodedOp::Put(enc_key.as_str(), v.as_slice()),
                    None => EncodedOp::Delete(enc_key.as_str()),
                };
                match op {
                    EncodedOp::Put(k, v) => {
                        key_state.insert(k, BatchKeyState::Present);
                        batch_ops.push(BatchOp::PutOrUpdate {
                            key: k.to_string(),
                            value: v.to_vec(),
                            expected_rev: None,
                            lease: 0,
                        });
                    }
                    EncodedOp::Delete(k) => match key_state.get(k).copied() {
                        Some(BatchKeyState::Present) => {
                            key_state.insert(k, BatchKeyState::Absent);
                            batch_ops.push(BatchOp::Delete {
                                key: k.to_string(),
                                expected_rev: None,
                            });
                        }
                        Some(BatchKeyState::Absent) => {}
                        None => {
                            let (_, existing) = self.backend.get(k, 0, true).await?;
                            key_state.insert(k, BatchKeyState::Absent);
                            if existing.is_some() {
                                batch_ops.push(BatchOp::Delete {
                                    key: k.to_string(),
                                    expected_rev: None,
                                });
                            }
                        }
                    },
                }
            }

            if batch_ops.is_empty() {
                let rev = self.backend.current_revision().await?;
                return Ok(rev.max(0) as u64);
            }

            let (rev, committed) = self.backend.commit_batch(batch_ops).await?;
            if committed {
                return Ok(rev.max(0) as u64);
            }
        }

        Err(StorageError::Unavailable(
            "zapdb batch commit conflicted with concurrent delete".into(),
        ))
    }

    async fn scan_prefix(
        &self,
        ns: StorageNamespace,
        prefix: &[u8],
        limit: u32,
    ) -> Result<Vec<StoreEntry>, StorageError> {
        let (start, end) = encode_prefix_bounds(ns, prefix)?;
        let eff_limit = normalize_scan_limit(limit);
        let (_, kvs) = self
            .backend
            .list(&start, &end, i64::from(eff_limit), 0, false)
            .await?;
        let mut out = Vec::with_capacity(kvs.len());
        for kv in kvs {
            let key = decode_namespaced_key(ns, &kv.key)?;
            out.push(StoreEntry {
                key,
                value: kv.value,
            });
        }
        Ok(out)
    }

    async fn scan_range(
        &self,
        ns: StorageNamespace,
        start: &[u8],
        end: &[u8],
        limit: u32,
    ) -> Result<Vec<StoreEntry>, StorageError> {
        let (enc_start, enc_end) = encode_range_bounds(ns, start, end)?;
        if enc_end <= enc_start {
            return Ok(Vec::new());
        }
        let eff_limit = normalize_scan_limit(limit);
        let (_, kvs) = self
            .backend
            .list(&enc_start, &enc_end, i64::from(eff_limit), 0, false)
            .await?;
        let mut out = Vec::with_capacity(kvs.len());
        for kv in kvs {
            let key = decode_namespaced_key(ns, &kv.key)?;
            out.push(StoreEntry {
                key,
                value: kv.value,
            });
        }
        Ok(out)
    }

    async fn flush(&self) -> Result<u64, StorageError> {
        let rev = self.backend.current_revision().await?;
        Ok(rev.max(0) as u64)
    }

    fn spawn_pubsub_watcher(&self, hub: Weak<StreamNotifyHub>) {
        let backend = Arc::clone(&self.backend);
        tokio::spawn(async move {
            let start = namespace_prefix_str(StorageNamespace::PubSub);
            let end = namespace_end_str(StorageNamespace::PubSub);
            loop {
                if hub.upgrade().is_none() {
                    return;
                }
                let watch = backend.watch_with_range(0, &start, &end).await;
                if watch.error.is_some() {
                    return;
                }
                let mut rx = watch.events;
                let mut saw_any = false;
                while let Some(batch) = rx.recv().await {
                    saw_any = true;
                    let Some(live_hub) = hub.upgrade() else {
                        return;
                    };
                    for ev in batch.events {
                        if ev.delete {
                            continue;
                        }
                        if let Ok(raw_key) =
                            decode_namespaced_key(StorageNamespace::PubSub, &ev.kv.key)
                        {
                            if let Ok((stream_id, seq)) = decode_stream_msg_key(&raw_key) {
                                live_hub.notify(stream_id, seq);
                            }
                        }
                    }
                }
                if !saw_any || hub.upgrade().is_none() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        });
    }
}

// ── Bounded Group-Commit Write Coalescer (GroupCommitQueue) ──────────────────

/// Configuration for [`GroupCommitQueue`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GroupCommitConfig {
    /// Maximum pending write requests queued before applying backpressure.
    pub max_queue_depth: usize,
    /// Maximum total [`WriteOp`] items coalesced into one atomic batch commit.
    pub max_batch_ops: usize,
    /// Maximum approximate payload bytes coalesced into one atomic batch commit.
    pub max_batch_bytes: usize,
    /// Coalescing linger window after the first write arrives (`0` = drain already-queued only).
    pub linger: Duration,
}

impl Default for GroupCommitConfig {
    fn default() -> Self {
        Self {
            max_queue_depth: 1_024,
            max_batch_ops: 512,
            max_batch_bytes: 4 * 1024 * 1024,
            linger: Duration::from_micros(500),
        }
    }
}

#[derive(Debug, Default)]
struct GroupCommitStats {
    submitted_requests: AtomicU64,
    submitted_ops: AtomicU64,
    committed_batches: AtomicU64,
    committed_ops: AtomicU64,
    coalesced_requests: AtomicU64,
    failed_batches: AtomicU64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GroupCommitStatsSnapshot {
    pub submitted_requests: u64,
    pub submitted_ops: u64,
    pub committed_batches: u64,
    pub committed_ops: u64,
    pub coalesced_requests: u64,
    pub failed_batches: u64,
}

struct PendingCommit {
    ops: Vec<WriteOp>,
    approx_bytes: usize,
    reply: oneshot::Sender<Result<u64, StorageError>>,
}

enum CommitMsg {
    Write(PendingCommit),
    StreamAppend {
        stream_id: [u8; 16],
        payload: Vec<u8>,
        reply: oneshot::Sender<Result<StreamAppendResult, StorageError>>,
    },
    StreamAck {
        stream_id: [u8; 16],
        consumer_id: [u8; 16],
        seq: u64,
        reply: oneshot::Sender<Result<StreamAckResult, StorageError>>,
    },
    StreamTrim {
        stream_id: [u8; 16],
        min_seq: u64,
        reply: oneshot::Sender<Result<StreamTrimResult, StorageError>>,
    },
    Flush(oneshot::Sender<Result<u64, StorageError>>),
}

enum BatchItem {
    Write(PendingCommit),
    StreamAppend {
        stream_id: [u8; 16],
        payload: Vec<u8>,
        reply: oneshot::Sender<Result<StreamAppendResult, StorageError>>,
    },
    StreamAck {
        stream_id: [u8; 16],
        consumer_id: [u8; 16],
        seq: u64,
        reply: oneshot::Sender<Result<StreamAckResult, StorageError>>,
    },
}

impl BatchItem {
    fn op_count(&self) -> usize {
        match self {
            Self::Write(w) => w.ops.len(),
            Self::StreamAppend { .. } => 2,
            Self::StreamAck { .. } => 1,
        }
    }

    fn approx_bytes(&self) -> usize {
        match self {
            Self::Write(w) => w.approx_bytes,
            Self::StreamAppend { payload, .. } => payload.len().saturating_add(64),
            Self::StreamAck { .. } => 64,
        }
    }
}

enum BatchWaiter {
    Write(oneshot::Sender<Result<u64, StorageError>>),
    StreamAppend {
        seq: u64,
        timestamp_ns: u64,
        reply: oneshot::Sender<Result<StreamAppendResult, StorageError>>,
    },
    StreamAck {
        ack_seq: u64,
        reply: oneshot::Sender<Result<StreamAckResult, StorageError>>,
    },
}

/// Bounded group-commit write coalescer unifying concurrent writes across all five
/// namespaces (`0x01` KV, `0x02` SQL, `0x03` Datastore, `0x04` Ledger, `0x05` PubSub)
/// into single atomic batch commits with one durability & Quasar `HZQ2` replication
/// barrier per batch window.
pub struct GroupCommitQueue {
    engine: Arc<dyn StorageEngine>,
    tx: mpsc::Sender<CommitMsg>,
    stats: Arc<GroupCommitStats>,
    hub: Arc<StreamNotifyHub>,
}

impl GroupCommitQueue {
    /// Spawns the bounded group-commit worker on the active Tokio runtime.
    pub fn spawn(engine: Arc<dyn StorageEngine>, cfg: GroupCommitConfig) -> Self {
        let depth = cfg.max_queue_depth.max(1);
        let max_batch_ops = cfg.max_batch_ops.max(1);
        let max_batch_bytes = cfg.max_batch_bytes.max(1024);
        let linger = cfg.linger;
        let (tx, rx) = mpsc::channel::<CommitMsg>(depth);
        let stats = Arc::new(GroupCommitStats::default());
        let hub = Arc::new(StreamNotifyHub::new());
        engine.spawn_pubsub_watcher(Arc::downgrade(&hub));

        let worker_engine = Arc::clone(&engine);
        let worker_stats = Arc::clone(&stats);
        let worker_hub = Arc::clone(&hub);
        tokio::spawn(async move {
            run_group_commit_worker(
                worker_engine,
                rx,
                worker_stats,
                worker_hub,
                max_batch_ops,
                max_batch_bytes,
                linger,
            )
            .await;
        });

        Self {
            engine,
            tx,
            stats,
            hub,
        }
    }

    pub fn stats(&self) -> GroupCommitStatsSnapshot {
        GroupCommitStatsSnapshot {
            submitted_requests: self.stats.submitted_requests.load(Ordering::Acquire),
            submitted_ops: self.stats.submitted_ops.load(Ordering::Acquire),
            committed_batches: self.stats.committed_batches.load(Ordering::Acquire),
            committed_ops: self.stats.committed_ops.load(Ordering::Acquire),
            coalesced_requests: self.stats.coalesced_requests.load(Ordering::Acquire),
            failed_batches: self.stats.failed_batches.load(Ordering::Acquire),
        }
    }

    #[allow(dead_code)]
    pub fn inner(&self) -> &Arc<dyn StorageEngine> {
        &self.engine
    }

    #[allow(dead_code)]
    pub fn stream_hub(&self) -> &Arc<StreamNotifyHub> {
        &self.hub
    }

    /// Atomically appends `payload` to durable ordered stream `stream_id` through the
    /// bounded group-commit & Quasar `HZQ2` replication pipeline.
    pub async fn stream_append(
        &self,
        stream_id: [u8; 16],
        payload: Vec<u8>,
    ) -> Result<StreamAppendResult, StorageError> {
        validate_stream_payload(&payload)?;
        self.stats
            .submitted_requests
            .fetch_add(1, Ordering::Relaxed);
        self.stats.submitted_ops.fetch_add(2, Ordering::Relaxed);
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(CommitMsg::StreamAppend {
                stream_id,
                payload,
                reply: reply_tx,
            })
            .await
            .map_err(|_| StorageError::Unavailable("group-commit queue closed".into()))?;
        reply_rx
            .await
            .map_err(|_| StorageError::Unavailable("group-commit worker stopped".into()))?
    }

    /// Reads ordered messages with `seq > after_seq`, bounded by `MAX_STREAM_READ = 1024`.
    pub async fn stream_read(
        &self,
        stream_id: [u8; 16],
        after_seq: u64,
        limit: u32,
    ) -> Result<Vec<StreamMessage>, StorageError> {
        let Some(start_seq) = after_seq.checked_add(1) else {
            return Ok(Vec::new());
        };
        let eff_limit = normalize_stream_read_limit(limit);
        let start = encode_stream_msg_key(stream_id, start_seq);
        let end = encode_stream_msg_upper_bound(stream_id);
        let entries = self
            .engine
            .scan_range(StorageNamespace::PubSub, &start, &end, eff_limit)
            .await?;
        let mut out = Vec::with_capacity(entries.len());
        for entry in entries {
            let (_, seq) = decode_stream_msg_key(&entry.key)?;
            let (timestamp_ns, payload) = decode_stream_msg_value(&entry.value)?;
            out.push(StreamMessage {
                seq,
                timestamp_ns,
                payload,
            });
        }
        Ok(out)
    }

    /// Monotonically advances consumer ACK checkpoint to `max(existing, seq)`.
    pub async fn stream_ack(
        &self,
        stream_id: [u8; 16],
        consumer_id: [u8; 16],
        seq: u64,
    ) -> Result<StreamAckResult, StorageError> {
        self.stats
            .submitted_requests
            .fetch_add(1, Ordering::Relaxed);
        self.stats.submitted_ops.fetch_add(1, Ordering::Relaxed);
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(CommitMsg::StreamAck {
                stream_id,
                consumer_id,
                seq,
                reply: reply_tx,
            })
            .await
            .map_err(|_| StorageError::Unavailable("group-commit queue closed".into()))?;
        reply_rx
            .await
            .map_err(|_| StorageError::Unavailable("group-commit worker stopped".into()))?
    }

    /// Deletes all messages `< min_seq` and updates `StreamMetaKey` monotonically.
    pub async fn stream_trim(
        &self,
        stream_id: [u8; 16],
        min_seq: u64,
    ) -> Result<StreamTrimResult, StorageError> {
        self.stats
            .submitted_requests
            .fetch_add(1, Ordering::Relaxed);
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(CommitMsg::StreamTrim {
                stream_id,
                min_seq,
                reply: reply_tx,
            })
            .await
            .map_err(|_| StorageError::Unavailable("group-commit queue closed".into()))?;
        reply_rx
            .await
            .map_err(|_| StorageError::Unavailable("group-commit worker stopped".into()))?
    }

    /// Returns stream bounds (`min_seq`, `max_seq`, `msg_count`) and optional consumer `ack_seq`.
    pub async fn stream_info(
        &self,
        stream_id: [u8; 16],
        consumer_id: Option<[u8; 16]>,
    ) -> Result<StreamInfo, StorageError> {
        let mk = encode_stream_meta_key(stream_id);
        let meta = match self.engine.get(StorageNamespace::PubSub, &mk).await? {
            Some(raw) => StreamMeta::decode_le(&raw)?,
            None => StreamMeta::default(),
        };
        let ack_seq = match consumer_id {
            Some(cid) => {
                let ak = encode_consumer_ack_key(stream_id, cid);
                match self.engine.get(StorageNamespace::PubSub, &ak).await? {
                    Some(raw) => decode_consumer_ack_value(&raw)?,
                    None => 0,
                }
            }
            None => 0,
        };
        Ok(StreamInfo {
            min_seq: meta.min_seq,
            max_seq: meta.latest_seq,
            msg_count: meta.msg_count(),
            ack_seq,
        })
    }

    /// Bounded long-poll subscribe/wait (up to `MAX_STREAM_WAIT_TIMEOUT_MS = 30_000`)
    /// waking in `<1ms` on local `STREAM_APPEND` OR Quasar `HZQ2` follower apply.
    pub async fn stream_wait(
        &self,
        stream_id: [u8; 16],
        after_seq: u64,
        limit: u32,
        timeout_ms: u32,
    ) -> Result<Vec<StreamMessage>, StorageError> {
        if after_seq == u64::MAX {
            return Ok(Vec::new());
        }
        let clamped_ms = timeout_ms.min(MAX_STREAM_WAIT_TIMEOUT_MS);
        // Subscribe BEFORE initial read so no append can slip between check and sleep.
        let mut rx = self.hub.subscribe();
        let initial = self.stream_read(stream_id, after_seq, limit).await?;
        if !initial.is_empty() || clamped_ms == 0 {
            return Ok(initial);
        }

        let deadline = Instant::now() + Duration::from_millis(u64::from(clamped_ms));
        loop {
            match tokio::time::timeout_at(deadline, rx.recv()).await {
                Ok(Ok((sid, seq))) => {
                    if sid != stream_id || seq <= after_seq {
                        continue;
                    }
                    let msgs = self.stream_read(stream_id, after_seq, limit).await?;
                    if !msgs.is_empty() {
                        return Ok(msgs);
                    }
                }
                Ok(Err(broadcast::error::RecvError::Lagged(_))) => {
                    let msgs = self.stream_read(stream_id, after_seq, limit).await?;
                    if !msgs.is_empty() {
                        return Ok(msgs);
                    }
                }
                Ok(Err(broadcast::error::RecvError::Closed)) | Err(_) => {
                    return self.stream_read(stream_id, after_seq, limit).await;
                }
            }
        }
    }
}

impl fmt::Debug for GroupCommitQueue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GroupCommitQueue")
            .field("stats", &self.stats())
            .finish_non_exhaustive()
    }
}

async fn execute_stream_trim(
    engine: &Arc<dyn StorageEngine>,
    stream_id: [u8; 16],
    min_seq: u64,
) -> Result<StreamTrimResult, StorageError> {
    let mk = encode_stream_meta_key(stream_id);
    let Some(raw_meta) = engine.get(StorageNamespace::PubSub, &mk).await? else {
        return Ok(StreamTrimResult {
            lsn: engine.flush().await?,
            deleted_count: 0,
            min_seq: 0,
        });
    };
    let mut meta = StreamMeta::decode_le(&raw_meta)?;
    if meta.latest_seq == 0 {
        return Ok(StreamTrimResult {
            lsn: engine.flush().await?,
            deleted_count: 0,
            min_seq: 0,
        });
    }

    let effective_min = meta
        .min_seq
        .max(min_seq.min(meta.latest_seq.saturating_add(1)));

    let mut total_deleted = 0u64;
    let mut last_lsn = 0u64;
    if min_seq > 0 {
        let mut cursor_start = encode_stream_msg_key(stream_id, 0);
        let range_end = encode_stream_msg_key(stream_id, min_seq);
        let chunk_limit =
            (MAX_STORE_BATCH_OPS.saturating_sub(1)).min(MAX_STORE_SCAN_LIMIT as usize) as u32;
        loop {
            let entries = engine
                .scan_range(
                    StorageNamespace::PubSub,
                    &cursor_start,
                    &range_end,
                    chunk_limit,
                )
                .await?;
            if entries.is_empty() {
                break;
            }
            let fetched = entries.len();
            let last_seq = decode_stream_msg_key(&entries[fetched - 1].key)?.1;
            let mut del_ops = Vec::with_capacity(fetched + 1);
            for entry in entries {
                del_ops.push(WriteOp::Delete {
                    ns: StorageNamespace::PubSub,
                    key: entry.key,
                });
            }
            let is_final = fetched < chunk_limit as usize;
            if is_final {
                meta.min_seq = effective_min;
                del_ops.push(WriteOp::Put {
                    ns: StorageNamespace::PubSub,
                    key: mk.to_vec(),
                    value: meta.encode_le().to_vec(),
                });
            }
            last_lsn = engine.write_batch(del_ops).await?;
            total_deleted = total_deleted.saturating_add(fetched as u64);
            if is_final {
                return Ok(StreamTrimResult {
                    lsn: last_lsn,
                    deleted_count: total_deleted,
                    min_seq: effective_min,
                });
            }
            let Some(next_seq) = last_seq.checked_add(1) else {
                break;
            };
            cursor_start = encode_stream_msg_key(stream_id, next_seq);
        }
    }

    if effective_min != meta.min_seq {
        meta.min_seq = effective_min;
        last_lsn = engine
            .write_batch(vec![WriteOp::Put {
                ns: StorageNamespace::PubSub,
                key: mk.to_vec(),
                value: meta.encode_le().to_vec(),
            }])
            .await?;
    } else if last_lsn == 0 {
        last_lsn = engine.flush().await?;
    }

    Ok(StreamTrimResult {
        lsn: last_lsn,
        deleted_count: total_deleted,
        min_seq: effective_min,
    })
}

async fn run_group_commit_worker(
    engine: Arc<dyn StorageEngine>,
    mut rx: mpsc::Receiver<CommitMsg>,
    stats: Arc<GroupCommitStats>,
    hub: Arc<StreamNotifyHub>,
    max_batch_ops: usize,
    max_batch_bytes: usize,
    linger: Duration,
) {
    let mut carry: Option<CommitMsg> = None;

    loop {
        let first = match carry.take() {
            Some(msg) => msg,
            None => match rx.recv().await {
                Some(msg) => msg,
                None => return,
            },
        };

        let first_item = match first {
            CommitMsg::Flush(reply) => {
                let res = engine.flush().await;
                let _ = reply.send(res);
                continue;
            }
            CommitMsg::StreamTrim {
                stream_id,
                min_seq,
                reply,
            } => {
                let res = execute_stream_trim(&engine, stream_id, min_seq).await;
                stats.committed_batches.fetch_add(1, Ordering::AcqRel);
                if let Ok(r) = &res {
                    stats
                        .committed_ops
                        .fetch_add(r.deleted_count.saturating_add(1), Ordering::AcqRel);
                } else {
                    stats.failed_batches.fetch_add(1, Ordering::AcqRel);
                }
                let _ = reply.send(res);
                continue;
            }
            CommitMsg::Write(w) => BatchItem::Write(w),
            CommitMsg::StreamAppend {
                stream_id,
                payload,
                reply,
            } => BatchItem::StreamAppend {
                stream_id,
                payload,
                reply,
            },
            CommitMsg::StreamAck {
                stream_id,
                consumer_id,
                seq,
                reply,
            } => BatchItem::StreamAck {
                stream_id,
                consumer_id,
                seq,
                reply,
            },
        };

        let mut total_ops = first_item.op_count();
        let mut total_bytes = first_item.approx_bytes();
        let mut items = vec![first_item];
        let mut trailing_flushes: Vec<oneshot::Sender<Result<u64, StorageError>>> = Vec::new();

        // 1. Synchronously drain any already-queued concurrent writes up to batch limits.
        while total_ops < max_batch_ops && total_bytes < max_batch_bytes {
            match rx.try_recv() {
                Ok(CommitMsg::Flush(reply)) => {
                    trailing_flushes.push(reply);
                    break;
                }
                Ok(trim @ CommitMsg::StreamTrim { .. }) => {
                    carry = Some(trim);
                    break;
                }
                Ok(msg) => {
                    let next = match msg {
                        CommitMsg::Write(w) => BatchItem::Write(w),
                        CommitMsg::StreamAppend {
                            stream_id,
                            payload,
                            reply,
                        } => BatchItem::StreamAppend {
                            stream_id,
                            payload,
                            reply,
                        },
                        CommitMsg::StreamAck {
                            stream_id,
                            consumer_id,
                            seq,
                            reply,
                        } => BatchItem::StreamAck {
                            stream_id,
                            consumer_id,
                            seq,
                            reply,
                        },
                        CommitMsg::Flush(_) | CommitMsg::StreamTrim { .. } => unreachable!(),
                    };
                    if !items.is_empty()
                        && (total_ops.saturating_add(next.op_count()) > max_batch_ops
                            || total_bytes.saturating_add(next.approx_bytes()) > max_batch_bytes)
                    {
                        carry = Some(match next {
                            BatchItem::Write(w) => CommitMsg::Write(w),
                            BatchItem::StreamAppend {
                                stream_id,
                                payload,
                                reply,
                            } => CommitMsg::StreamAppend {
                                stream_id,
                                payload,
                                reply,
                            },
                            BatchItem::StreamAck {
                                stream_id,
                                consumer_id,
                                seq,
                                reply,
                            } => CommitMsg::StreamAck {
                                stream_id,
                                consumer_id,
                                seq,
                                reply,
                            },
                        });
                        break;
                    }
                    total_ops = total_ops.saturating_add(next.op_count());
                    total_bytes = total_bytes.saturating_add(next.approx_bytes());
                    items.push(next);
                }
                Err(_) => break,
            }
        }

        // 2. If the batch has room and no barrier arrived, linger briefly so concurrent
        //    writers across KV/SQL/Datastore/Ledger/PubSub coalesce into one atomic commit.
        if carry.is_none()
            && trailing_flushes.is_empty()
            && !linger.is_zero()
            && total_ops < max_batch_ops
            && total_bytes < max_batch_bytes
        {
            let deadline = Instant::now() + linger;
            while total_ops < max_batch_ops && total_bytes < max_batch_bytes {
                match tokio::time::timeout_at(deadline, rx.recv()).await {
                    Ok(Some(CommitMsg::Flush(reply))) => {
                        trailing_flushes.push(reply);
                        break;
                    }
                    Ok(Some(trim @ CommitMsg::StreamTrim { .. })) => {
                        carry = Some(trim);
                        break;
                    }
                    Ok(Some(msg)) => {
                        let next = match msg {
                            CommitMsg::Write(w) => BatchItem::Write(w),
                            CommitMsg::StreamAppend {
                                stream_id,
                                payload,
                                reply,
                            } => BatchItem::StreamAppend {
                                stream_id,
                                payload,
                                reply,
                            },
                            CommitMsg::StreamAck {
                                stream_id,
                                consumer_id,
                                seq,
                                reply,
                            } => BatchItem::StreamAck {
                                stream_id,
                                consumer_id,
                                seq,
                                reply,
                            },
                            CommitMsg::Flush(_) | CommitMsg::StreamTrim { .. } => unreachable!(),
                        };
                        if !items.is_empty()
                            && (total_ops.saturating_add(next.op_count()) > max_batch_ops
                                || total_bytes.saturating_add(next.approx_bytes())
                                    > max_batch_bytes)
                        {
                            carry = Some(match next {
                                BatchItem::Write(w) => CommitMsg::Write(w),
                                BatchItem::StreamAppend {
                                    stream_id,
                                    payload,
                                    reply,
                                } => CommitMsg::StreamAppend {
                                    stream_id,
                                    payload,
                                    reply,
                                },
                                BatchItem::StreamAck {
                                    stream_id,
                                    consumer_id,
                                    seq,
                                    reply,
                                } => CommitMsg::StreamAck {
                                    stream_id,
                                    consumer_id,
                                    seq,
                                    reply,
                                },
                            });
                            break;
                        }
                        total_ops = total_ops.saturating_add(next.op_count());
                        total_bytes = total_bytes.saturating_add(next.approx_bytes());
                        items.push(next);
                    }
                    Ok(None) | Err(_) => break,
                }
            }
        }

        // Materialize all coalesced items (including atomic per-stream seq assignment)
        // into one `Vec<WriteOp>` committed as a single Quasar `HZQ2` batch.
        let mut ops: Vec<WriteOp> = Vec::with_capacity(total_ops);
        let mut waiters: Vec<BatchWaiter> = Vec::with_capacity(items.len());
        let mut dirty_metas: HashMap<[u8; 16], StreamMeta> = HashMap::new();
        let mut dirty_acks: HashMap<([u8; 16], [u8; 16]), u64> = HashMap::new();
        let mut wakeups: HashMap<[u8; 16], u64> = HashMap::new();

        for item in items {
            match item {
                BatchItem::Write(w) => {
                    ops.extend(w.ops);
                    waiters.push(BatchWaiter::Write(w.reply));
                }
                BatchItem::StreamAppend {
                    stream_id,
                    payload,
                    reply,
                } => {
                    let loaded_meta = if let Some(&m) = dirty_metas.get(&stream_id) {
                        Ok(m)
                    } else {
                        let mk = encode_stream_meta_key(stream_id);
                        match engine.get(StorageNamespace::PubSub, &mk).await {
                            Ok(Some(raw)) => StreamMeta::decode_le(&raw),
                            Ok(None) => Ok(StreamMeta::default()),
                            Err(e) => Err(e),
                        }
                    };
                    let mut meta = match loaded_meta {
                        Ok(m) => m,
                        Err(e) => {
                            let _ = reply.send(Err(e));
                            continue;
                        }
                    };
                    let Some(next_seq) = meta.latest_seq.checked_add(1) else {
                        let _ = reply.send(Err(StorageError::Internal(
                            "stream sequence overflow".into(),
                        )));
                        continue;
                    };
                    meta.latest_seq = next_seq;
                    if meta.min_seq == 0 {
                        meta.min_seq = 1;
                    }
                    dirty_metas.insert(stream_id, meta);
                    let timestamp_ns = now_unix_ns();
                    ops.push(WriteOp::Put {
                        ns: StorageNamespace::PubSub,
                        key: encode_stream_msg_key(stream_id, next_seq).to_vec(),
                        value: encode_stream_msg_value(timestamp_ns, &payload),
                    });
                    let entry = wakeups.entry(stream_id).or_insert(0);
                    if next_seq > *entry {
                        *entry = next_seq;
                    }
                    waiters.push(BatchWaiter::StreamAppend {
                        seq: next_seq,
                        timestamp_ns,
                        reply,
                    });
                }
                BatchItem::StreamAck {
                    stream_id,
                    consumer_id,
                    seq,
                    reply,
                } => {
                    let pair = (stream_id, consumer_id);
                    let loaded_ack = if let Some(&cur) = dirty_acks.get(&pair) {
                        Ok(cur)
                    } else {
                        let ak = encode_consumer_ack_key(stream_id, consumer_id);
                        match engine.get(StorageNamespace::PubSub, &ak).await {
                            Ok(Some(raw)) => decode_consumer_ack_value(&raw),
                            Ok(None) => Ok(0),
                            Err(e) => Err(e),
                        }
                    };
                    let cur = match loaded_ack {
                        Ok(v) => v,
                        Err(e) => {
                            let _ = reply.send(Err(e));
                            continue;
                        }
                    };
                    let effective = cur.max(seq);
                    if effective > cur {
                        dirty_acks.insert(pair, effective);
                    }
                    waiters.push(BatchWaiter::StreamAck {
                        ack_seq: effective,
                        reply,
                    });
                }
            }
        }

        for (stream_id, meta) in dirty_metas {
            ops.push(WriteOp::Put {
                ns: StorageNamespace::PubSub,
                key: encode_stream_meta_key(stream_id).to_vec(),
                value: meta.encode_le().to_vec(),
            });
        }
        for ((stream_id, consumer_id), ack_seq) in dirty_acks {
            ops.push(WriteOp::Put {
                ns: StorageNamespace::PubSub,
                key: encode_consumer_ack_key(stream_id, consumer_id).to_vec(),
                value: ack_seq.to_le_bytes().to_vec(),
            });
        }

        if waiters.is_empty() {
            if !trailing_flushes.is_empty() {
                let flush_res = engine.flush().await;
                for reply in trailing_flushes {
                    let _ = reply.send(flush_res.clone());
                }
            }
            continue;
        }

        let op_count = ops.len() as u64;
        let waiter_count = waiters.len() as u64;
        let res = if ops.is_empty() {
            engine.flush().await
        } else {
            engine.write_batch(ops).await
        };

        stats.committed_batches.fetch_add(1, Ordering::AcqRel);
        if res.is_ok() {
            stats.committed_ops.fetch_add(op_count, Ordering::AcqRel);
            if waiter_count > 1 {
                stats
                    .coalesced_requests
                    .fetch_add(waiter_count, Ordering::AcqRel);
            }
            for (stream_id, seq) in wakeups {
                hub.notify(stream_id, seq);
            }
        } else {
            stats.failed_batches.fetch_add(1, Ordering::AcqRel);
        }

        match &res {
            Ok(lsn) => {
                for waiter in waiters {
                    match waiter {
                        BatchWaiter::Write(reply) => {
                            let _ = reply.send(Ok(*lsn));
                        }
                        BatchWaiter::StreamAppend {
                            seq,
                            timestamp_ns,
                            reply,
                        } => {
                            let _ = reply.send(Ok(StreamAppendResult {
                                lsn: *lsn,
                                seq,
                                timestamp_ns,
                            }));
                        }
                        BatchWaiter::StreamAck { ack_seq, reply } => {
                            let _ = reply.send(Ok(StreamAckResult { lsn: *lsn, ack_seq }));
                        }
                    }
                }
            }
            Err(err) => {
                for waiter in waiters {
                    match waiter {
                        BatchWaiter::Write(reply) => {
                            let _ = reply.send(Err(err.clone()));
                        }
                        BatchWaiter::StreamAppend { reply, .. } => {
                            let _ = reply.send(Err(err.clone()));
                        }
                        BatchWaiter::StreamAck { reply, .. } => {
                            let _ = reply.send(Err(err.clone()));
                        }
                    }
                }
            }
        }

        if !trailing_flushes.is_empty() {
            let flush_res = match &res {
                Ok(_) => engine.flush().await,
                Err(e) => Err(e.clone()),
            };
            for reply in trailing_flushes {
                let _ = reply.send(flush_res.clone());
            }
        }
    }
}

#[async_trait::async_trait]
impl StorageEngine for GroupCommitQueue {
    async fn get(&self, ns: StorageNamespace, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        self.engine.get(ns, key).await
    }

    async fn put(
        &self,
        ns: StorageNamespace,
        key: &[u8],
        value: Vec<u8>,
    ) -> Result<u64, StorageError> {
        self.write_batch(vec![WriteOp::Put {
            ns,
            key: key.to_vec(),
            value,
        }])
        .await
    }

    async fn delete(&self, ns: StorageNamespace, key: &[u8]) -> Result<u64, StorageError> {
        self.write_batch(vec![WriteOp::Delete {
            ns,
            key: key.to_vec(),
        }])
        .await
    }

    async fn write_batch(&self, ops: Vec<WriteOp>) -> Result<u64, StorageError> {
        if ops.is_empty() {
            return self.engine.flush().await;
        }
        let approx_bytes: usize = ops
            .iter()
            .fold(0usize, |acc, op| acc.saturating_add(op.approx_bytes()));
        self.stats
            .submitted_requests
            .fetch_add(1, Ordering::Relaxed);
        self.stats
            .submitted_ops
            .fetch_add(ops.len() as u64, Ordering::Relaxed);
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(CommitMsg::Write(PendingCommit {
                ops,
                approx_bytes,
                reply: reply_tx,
            }))
            .await
            .map_err(|_| StorageError::Unavailable("group-commit queue closed".into()))?;
        reply_rx
            .await
            .map_err(|_| StorageError::Unavailable("group-commit worker stopped".into()))?
    }

    async fn scan_prefix(
        &self,
        ns: StorageNamespace,
        prefix: &[u8],
        limit: u32,
    ) -> Result<Vec<StoreEntry>, StorageError> {
        self.engine.scan_prefix(ns, prefix, limit).await
    }

    async fn scan_range(
        &self,
        ns: StorageNamespace,
        start: &[u8],
        end: &[u8],
        limit: u32,
    ) -> Result<Vec<StoreEntry>, StorageError> {
        self.engine.scan_range(ns, start, end, limit).await
    }

    async fn flush(&self) -> Result<u64, StorageError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(CommitMsg::Flush(reply_tx))
            .await
            .map_err(|_| StorageError::Unavailable("group-commit queue closed".into()))?;
        reply_rx
            .await
            .map_err(|_| StorageError::Unavailable("group-commit worker stopped".into()))?
    }
}

// ── Endpoint Configuration & Pluggable ExternalZapDbClient ───────────────────

/// Parsed `HANZOD_ZAPDB_ENDPOINT` attachment target (HIP-1516 §1.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZapDbEndpoint {
    /// Embedded in-process Quasar-replicated ZapDB store (`""`, `"embedded"`, `"inproc://..."`).
    Embedded,
    /// External co-located ZapDB engine over Unix Domain Socket (`unix://...` or `zap+unix://...`).
    Unix(PathBuf),
    /// External networked ZapDB engine over fail-closed Pure-PQ mTLS 1.3 (`zap+pq://host:port`).
    PurePqZap { addr: String, server_name: String },
}

impl ZapDbEndpoint {
    pub fn parse(raw: &str) -> Result<Self, StorageError> {
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed.eq_ignore_ascii_case("embedded")
            || trimmed.starts_with("inproc://")
        {
            return Ok(Self::Embedded);
        }
        if let Some(rest) = trimmed
            .strip_prefix("unix://")
            .or_else(|| trimmed.strip_prefix("zap+unix://"))
        {
            let path = rest.trim();
            if path.is_empty() {
                return Err(StorageError::InvalidArgument(
                    "zapdb unix endpoint requires a non-empty socket path".into(),
                ));
            }
            return Ok(Self::Unix(PathBuf::from(path)));
        }
        if let Some(rest) = crate::zap_ws::strip_zap_scheme(trimmed) {
            let authority = rest.trim().trim_end_matches('/');
            if authority.is_empty()
                || authority
                    .bytes()
                    .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
            {
                return Err(StorageError::InvalidArgument(format!(
                    "zap endpoint must be host[:port], got {raw:?}"
                )));
            }
            let (host, addr) = if let Some(after_open) = authority.strip_prefix('[') {
                let Some((h, tail)) = after_open.split_once(']') else {
                    return Err(StorageError::InvalidArgument(format!(
                        "zap endpoint has unterminated IPv6 host: {raw:?}"
                    )));
                };
                if h.is_empty() {
                    return Err(StorageError::InvalidArgument(format!(
                        "zap endpoint has empty host: {raw:?}"
                    )));
                }
                if tail.is_empty() {
                    (h, format!("[{h}]:{}", crate::zap_ws::ZAP_DEFAULT_PORT))
                } else if let Some(port_s) = tail.strip_prefix(':') {
                    let port: u16 = port_s.parse().ok().filter(|&p| p > 0).ok_or_else(|| {
                        StorageError::InvalidArgument(format!(
                            "zap endpoint has invalid port: {raw:?}"
                        ))
                    })?;
                    (h, format!("[{h}]:{port}"))
                } else {
                    return Err(StorageError::InvalidArgument(format!(
                        "zap endpoint must be host[:port], got {raw:?}"
                    )));
                }
            } else if let Some((h, port_s)) = authority.rsplit_once(':') {
                if h.is_empty() || h.contains(':') {
                    return Err(StorageError::InvalidArgument(format!(
                        "zap endpoint must be host[:port], got {raw:?}"
                    )));
                }
                let port: u16 = port_s.parse().ok().filter(|&p| p > 0).ok_or_else(|| {
                    StorageError::InvalidArgument(format!(
                        "zap endpoint has invalid port: {raw:?}"
                    ))
                })?;
                (h, format!("{h}:{port}"))
            } else {
                (
                    authority,
                    format!("{authority}:{}", crate::zap_ws::ZAP_DEFAULT_PORT),
                )
            };
            let server_name = if host.parse::<std::net::IpAddr>().is_ok() {
                DEFAULT_ZAPDB_SERVER_NAME.to_string()
            } else {
                host.to_string()
            };
            return Ok(Self::PurePqZap { addr, server_name });
        }
        Err(StorageError::InvalidArgument(format!(
            "unsupported HANZOD_ZAPDB_ENDPOINT scheme: {raw:?} (expected embedded, inproc://, unix://, zap+unix://, or zap://)"
        )))
    }
}

enum ClientTransport {
    #[cfg(unix)]
    Unix(PathBuf),
    PurePqZap {
        addr: String,
        server_name: String,
        tls: QuasarZapTlsConfig,
    },
}

enum ClientConn {
    #[cfg(unix)]
    Unix(UnixStream),
    PqTls(tokio_rustls::client::TlsStream<TcpStream>),
}

/// Pluggable binary ZAP client (`304..=308`) connecting to an external ZapDB
/// process over UDS (`unix:///run/hanzo/zapdb.sock`) or Pure-PQ mTLS 1.3 (`zap+pq://`).
pub struct ExternalZapDbClient {
    transport: ClientTransport,
    io_timeout: Duration,
    conn: AsyncMutex<Option<ClientConn>>,
}

impl fmt::Debug for ExternalZapDbClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExternalZapDbClient")
            .field("io_timeout", &self.io_timeout)
            .finish_non_exhaustive()
    }
}

impl ExternalZapDbClient {
    #[cfg(unix)]
    pub fn unix(path: PathBuf) -> Self {
        Self {
            transport: ClientTransport::Unix(path),
            io_timeout: DEFAULT_IO_TIMEOUT,
            conn: AsyncMutex::new(None),
        }
    }

    pub fn pure_pq(
        addr: String,
        server_name: String,
        tls: QuasarZapTlsConfig,
    ) -> Result<Self, StorageError> {
        let has_client_cert = (tls.cert_pem.is_some() || tls.cert_path.is_some())
            && (tls.key_pem.is_some() || tls.key_path.is_some());
        let has_ca = tls.ca_pem.is_some() || tls.ca_path.is_some() || tls.has_federated_cas();
        if !tls.is_enabled() || !has_client_cert || !has_ca {
            return Err(StorageError::InvalidArgument(
                "zap+pq:// external ZapDB client requires full Pure-PQ mTLS 1.3 credentials (client cert/key + CA)".into(),
            ));
        }
        ServerName::try_from(server_name.clone()).map_err(|e| {
            StorageError::InvalidArgument(format!(
                "invalid zap+pq server_name {server_name:?}: {e}"
            ))
        })?;
        Ok(Self {
            transport: ClientTransport::PurePqZap {
                addr,
                server_name,
                tls,
            },
            io_timeout: DEFAULT_IO_TIMEOUT,
            conn: AsyncMutex::new(None),
        })
    }

    pub fn from_endpoint(
        endpoint: &ZapDbEndpoint,
        tls: Option<QuasarZapTlsConfig>,
    ) -> Result<Self, StorageError> {
        match endpoint {
            ZapDbEndpoint::Embedded => Err(StorageError::InvalidArgument(
                "embedded endpoint does not use ExternalZapDbClient".into(),
            )),
            #[cfg(unix)]
            ZapDbEndpoint::Unix(path) => Ok(Self::unix(path.clone())),
            #[cfg(not(unix))]
            ZapDbEndpoint::Unix(_) => Err(StorageError::InvalidArgument(
                "unix socket ZapDB endpoint is unsupported on this platform".into(),
            )),
            ZapDbEndpoint::PurePqZap { addr, server_name } => {
                let tls_cfg = tls.ok_or_else(|| {
                    StorageError::InvalidArgument(
                        "zap+pq:// external ZapDB endpoint requires Pure-PQ TLS config".into(),
                    )
                })?;
                Self::pure_pq(addr.clone(), server_name.clone(), tls_cfg)
            }
        }
    }

    async fn connect(&self) -> Result<ClientConn, StorageError> {
        match &self.transport {
            #[cfg(unix)]
            ClientTransport::Unix(path) => {
                let stream = tokio::time::timeout(self.io_timeout, UnixStream::connect(path))
                    .await
                    .map_err(|_| {
                        StorageError::Unavailable(format!(
                            "zapdb unix connect {} timed out",
                            path.display()
                        ))
                    })?
                    .map_err(|e| {
                        StorageError::Unavailable(format!(
                            "zapdb unix connect {}: {e}",
                            path.display()
                        ))
                    })?;
                Ok(ClientConn::Unix(stream))
            }
            ClientTransport::PurePqZap {
                addr,
                server_name,
                tls,
            } => {
                let tls_cfg = tls.clone();
                let connector =
                    tokio::task::spawn_blocking(move || build_pure_pq_client_connector(&tls_cfg))
                        .await
                        .map_err(|e| {
                            StorageError::Internal(format!("zapdb tls builder join: {e}"))
                        })?
                        .map_err(StorageError::Unavailable)?;
                let sn = ServerName::try_from(server_name.clone()).map_err(|e| {
                    StorageError::InvalidArgument(format!("zapdb server_name: {e}"))
                })?;
                let addr_clone = addr.clone();
                let tls_stream = tokio::time::timeout(self.io_timeout, async {
                    let tcp = TcpStream::connect(&addr_clone).await.map_err(|e| {
                        StorageError::Unavailable(format!("zapdb connect {addr_clone}: {e}"))
                    })?;
                    let _ = tcp.set_nodelay(true);
                    let s = connector.connect(sn, tcp).await.map_err(|e| {
                        StorageError::Unavailable(format!(
                            "zapdb pure-pq handshake {addr_clone}: {e}"
                        ))
                    })?;
                    verify_negotiated_client_tls(s.get_ref().1).map_err(StorageError::Protocol)?;
                    Ok::<_, StorageError>(s)
                })
                .await
                .map_err(|_| {
                    StorageError::Unavailable(format!("zapdb connect {addr} timed out"))
                })??;
                Ok(ClientConn::PqTls(tls_stream))
            }
        }
    }

    async fn round_trip(&self, req_frame: &[u8]) -> Result<StoreResponse, StorageError> {
        self.round_trip_with_timeout(req_frame, self.io_timeout)
            .await
    }

    async fn round_trip_with_timeout(
        &self,
        req_frame: &[u8],
        timeout: Duration,
    ) -> Result<StoreResponse, StorageError> {
        let mut guard = self.conn.lock().await;
        for attempt in 0..2 {
            if guard.is_none() {
                *guard = Some(self.connect().await?);
            }
            let conn = guard.as_mut().expect("connection established");
            let io_res = tokio::time::timeout(timeout, async {
                match conn {
                    #[cfg(unix)]
                    ClientConn::Unix(s) => exchange_direct_frame(s, req_frame).await,
                    ClientConn::PqTls(s) => exchange_direct_frame(s, req_frame).await,
                }
            })
            .await;

            match io_res {
                Ok(Ok(raw_resp)) => return decode_store_response(&raw_resp),
                Ok(Err(e)) => {
                    *guard = None;
                    if attempt == 0 {
                        continue;
                    }
                    return Err(StorageError::Unavailable(format!("zapdb rpc failed: {e}")));
                }
                Err(_) => {
                    *guard = None;
                    return Err(StorageError::Unavailable("zapdb rpc timed out".into()));
                }
            }
        }
        Err(StorageError::Unavailable(
            "zapdb rpc failed after reconnect".into(),
        ))
    }

    #[allow(dead_code)]
    pub async fn stream_append(
        &self,
        stream_id: [u8; 16],
        payload: &[u8],
    ) -> Result<StreamAppendResult, StorageError> {
        let frame = encode_stream_append_req(stream_id, payload)?;
        let resp = self.round_trip(&frame).await?;
        if resp.status == STORE_STATUS_OK {
            let (seq, timestamp_ns) = decode_stream_append_body(&resp.body)?;
            Ok(StreamAppendResult {
                lsn: resp.lsn,
                seq,
                timestamp_ns,
            })
        } else {
            Err(StorageError::from_status_code(
                resp.status,
                String::from_utf8_lossy(&resp.body).into_owned(),
            ))
        }
    }

    #[allow(dead_code)]
    pub async fn stream_read(
        &self,
        stream_id: [u8; 16],
        after_seq: u64,
        limit: u32,
    ) -> Result<Vec<StreamMessage>, StorageError> {
        let frame = encode_stream_read_req(stream_id, after_seq, limit)?;
        let resp = self.round_trip(&frame).await?;
        if resp.status == STORE_STATUS_OK {
            decode_stream_messages(&resp.body)
        } else {
            Err(StorageError::from_status_code(
                resp.status,
                String::from_utf8_lossy(&resp.body).into_owned(),
            ))
        }
    }

    #[allow(dead_code)]
    pub async fn stream_ack(
        &self,
        stream_id: [u8; 16],
        consumer_id: [u8; 16],
        seq: u64,
    ) -> Result<StreamAckResult, StorageError> {
        let frame = encode_stream_ack_req(stream_id, consumer_id, seq)?;
        let resp = self.round_trip(&frame).await?;
        if resp.status == STORE_STATUS_OK {
            let ack_seq = decode_stream_ack_body(&resp.body)?;
            Ok(StreamAckResult {
                lsn: resp.lsn,
                ack_seq,
            })
        } else {
            Err(StorageError::from_status_code(
                resp.status,
                String::from_utf8_lossy(&resp.body).into_owned(),
            ))
        }
    }

    #[allow(dead_code)]
    pub async fn stream_trim(
        &self,
        stream_id: [u8; 16],
        min_seq: u64,
    ) -> Result<StreamTrimResult, StorageError> {
        let frame = encode_stream_trim_req(stream_id, min_seq)?;
        let resp = self.round_trip(&frame).await?;
        if resp.status == STORE_STATUS_OK {
            let (deleted_count, eff_min) = decode_stream_trim_body(&resp.body)?;
            Ok(StreamTrimResult {
                lsn: resp.lsn,
                deleted_count,
                min_seq: eff_min,
            })
        } else {
            Err(StorageError::from_status_code(
                resp.status,
                String::from_utf8_lossy(&resp.body).into_owned(),
            ))
        }
    }

    #[allow(dead_code)]
    pub async fn stream_info(
        &self,
        stream_id: [u8; 16],
        consumer_id: Option<[u8; 16]>,
    ) -> Result<StreamInfo, StorageError> {
        let frame = encode_stream_info_req(stream_id, consumer_id)?;
        let resp = self.round_trip(&frame).await?;
        if resp.status == STORE_STATUS_OK {
            decode_stream_info_body(&resp.body)
        } else {
            Err(StorageError::from_status_code(
                resp.status,
                String::from_utf8_lossy(&resp.body).into_owned(),
            ))
        }
    }

    #[allow(dead_code)]
    pub async fn stream_wait(
        &self,
        stream_id: [u8; 16],
        after_seq: u64,
        limit: u32,
        timeout_ms: u32,
    ) -> Result<Vec<StreamMessage>, StorageError> {
        let clamped_ms = timeout_ms.min(MAX_STREAM_WAIT_TIMEOUT_MS);
        let frame = encode_stream_wait_req(stream_id, after_seq, limit, clamped_ms)?;
        let wait_timeout = self
            .io_timeout
            .max(Duration::from_millis(u64::from(clamped_ms)) + Duration::from_secs(5));
        let resp = self.round_trip_with_timeout(&frame, wait_timeout).await?;
        if resp.status == STORE_STATUS_OK {
            decode_stream_messages(&resp.body)
        } else {
            Err(StorageError::from_status_code(
                resp.status,
                String::from_utf8_lossy(&resp.body).into_owned(),
            ))
        }
    }
}

async fn exchange_direct_frame<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    req_frame: &[u8],
) -> io::Result<Vec<u8>> {
    stream.write_all(req_frame).await?;
    stream.flush().await?;
    read_direct_store_frame(stream).await
}

#[async_trait::async_trait]
impl StorageEngine for ExternalZapDbClient {
    async fn get(&self, ns: StorageNamespace, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        let frame = encode_store_get_req(ns, key)?;
        let resp = self.round_trip(&frame).await?;
        match resp.status {
            STORE_STATUS_OK => Ok(Some(resp.body)),
            STORE_STATUS_NOT_FOUND => Ok(None),
            other => Err(StorageError::from_status_code(
                other,
                String::from_utf8_lossy(&resp.body).into_owned(),
            )),
        }
    }

    async fn put(
        &self,
        ns: StorageNamespace,
        key: &[u8],
        value: Vec<u8>,
    ) -> Result<u64, StorageError> {
        let frame = encode_store_put_req(ns, key, &value)?;
        let resp = self.round_trip(&frame).await?;
        if resp.status == STORE_STATUS_OK {
            Ok(resp.lsn)
        } else {
            Err(StorageError::from_status_code(
                resp.status,
                String::from_utf8_lossy(&resp.body).into_owned(),
            ))
        }
    }

    async fn delete(&self, ns: StorageNamespace, key: &[u8]) -> Result<u64, StorageError> {
        let frame = encode_store_del_req(ns, key)?;
        let resp = self.round_trip(&frame).await?;
        if resp.status == STORE_STATUS_OK {
            Ok(resp.lsn)
        } else {
            Err(StorageError::from_status_code(
                resp.status,
                String::from_utf8_lossy(&resp.body).into_owned(),
            ))
        }
    }

    async fn write_batch(&self, ops: Vec<WriteOp>) -> Result<u64, StorageError> {
        let frame = encode_store_batch_req(&ops, 0)?;
        let resp = self.round_trip(&frame).await?;
        if resp.status == STORE_STATUS_OK {
            Ok(resp.lsn)
        } else {
            Err(StorageError::from_status_code(
                resp.status,
                String::from_utf8_lossy(&resp.body).into_owned(),
            ))
        }
    }

    async fn scan_prefix(
        &self,
        ns: StorageNamespace,
        prefix: &[u8],
        limit: u32,
    ) -> Result<Vec<StoreEntry>, StorageError> {
        let frame = encode_store_scan_prefix_req(ns, prefix, limit)?;
        let resp = self.round_trip(&frame).await?;
        if resp.status == STORE_STATUS_OK {
            decode_scan_entries(&resp.body)
        } else {
            Err(StorageError::from_status_code(
                resp.status,
                String::from_utf8_lossy(&resp.body).into_owned(),
            ))
        }
    }

    async fn scan_range(
        &self,
        ns: StorageNamespace,
        start: &[u8],
        end: &[u8],
        limit: u32,
    ) -> Result<Vec<StoreEntry>, StorageError> {
        let frame = encode_store_scan_range_req(ns, start, end, limit)?;
        let resp = self.round_trip(&frame).await?;
        if resp.status == STORE_STATUS_OK {
            decode_scan_entries(&resp.body)
        } else {
            Err(StorageError::from_status_code(
                resp.status,
                String::from_utf8_lossy(&resp.body).into_owned(),
            ))
        }
    }

    async fn flush(&self) -> Result<u64, StorageError> {
        let frame = encode_store_batch_req(&[], STORE_FLAG_FLUSH)?;
        let resp = self.round_trip(&frame).await?;
        if resp.status == STORE_STATUS_OK {
            Ok(resp.lsn)
        } else {
            Err(StorageError::from_status_code(
                resp.status,
                String::from_utf8_lossy(&resp.body).into_owned(),
            ))
        }
    }
}

// ── Binary ZAP 304..=308 & 310..=315 Codec (Zero JSON, Strict Bounds/DoS Checks)

#[inline]
pub const fn is_unified_store_op(op: u16) -> bool {
    matches!(
        op,
        ZAP_MSG_STORE_GET..=ZAP_MSG_STORE_SCAN | ZAP_MSG_STREAM_APPEND..=ZAP_MSG_STREAM_WAIT
    )
}

/// Returns `true` when `raw` begins with a valid binary ZAP storage frame (`304..=308`, `310..=315`).
#[inline]
pub fn is_unified_store_frame(raw: &[u8]) -> bool {
    if raw.len() < ZAP_STORE_HEADER_SIZE || &raw[0..4] != ZAP_STORE_MAGIC {
        return false;
    }
    let ver = u16::from_le_bytes([raw[4], raw[5]]);
    let msg_type = u16::from_le_bytes([raw[6], raw[7]]);
    (ver == ZAP_STORE_VERSION || ver == 2) && is_unified_store_op(msg_type)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreRequest {
    Get {
        ns: StorageNamespace,
        key: Vec<u8>,
    },
    Put {
        ns: StorageNamespace,
        key: Vec<u8>,
        value: Vec<u8>,
    },
    Delete {
        ns: StorageNamespace,
        key: Vec<u8>,
    },
    Batch {
        flags: u8,
        ops: Vec<WriteOp>,
    },
    ScanPrefix {
        ns: StorageNamespace,
        prefix: Vec<u8>,
        limit: u32,
    },
    ScanRange {
        ns: StorageNamespace,
        start: Vec<u8>,
        end: Vec<u8>,
        limit: u32,
    },
    StreamAppend {
        stream_id: [u8; 16],
        payload: Vec<u8>,
    },
    StreamRead {
        stream_id: [u8; 16],
        after_seq: u64,
        limit: u32,
    },
    StreamAck {
        stream_id: [u8; 16],
        consumer_id: [u8; 16],
        seq: u64,
    },
    StreamTrim {
        stream_id: [u8; 16],
        min_seq: u64,
    },
    StreamInfo {
        stream_id: [u8; 16],
        consumer_id: Option<[u8; 16]>,
    },
    StreamWait {
        stream_id: [u8; 16],
        after_seq: u64,
        limit: u32,
        timeout_ms: u32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreResponse {
    pub msg_type: u16,
    pub status: u32,
    pub lsn: u64,
    pub body: Vec<u8>,
}

fn write_store_header(
    out: &mut Vec<u8>,
    msg_type: u16,
    total_len: usize,
) -> Result<(), StorageError> {
    if !(ZAP_STORE_HEADER_SIZE..=ZAP_STORE_MAX_FRAME).contains(&total_len) {
        return Err(StorageError::Protocol(format!(
            "storage frame length {total_len} out of bounds"
        )));
    }
    out.extend_from_slice(ZAP_STORE_MAGIC);
    out.extend_from_slice(&ZAP_STORE_VERSION.to_le_bytes());
    out.extend_from_slice(&msg_type.to_le_bytes());
    out.extend_from_slice(&(ZAP_STORE_HEADER_SIZE as u32).to_le_bytes());
    out.extend_from_slice(&(total_len as u32).to_le_bytes());
    Ok(())
}

fn parse_store_header(hdr: &[u8]) -> Result<(u16, usize), StorageError> {
    if hdr.len() < ZAP_STORE_HEADER_SIZE {
        return Err(StorageError::Protocol(
            "truncated storage ZAP header".into(),
        ));
    }
    if &hdr[0..4] != ZAP_STORE_MAGIC {
        return Err(StorageError::Protocol("invalid storage ZAP magic".into()));
    }
    let ver = u16::from_le_bytes([hdr[4], hdr[5]]);
    if ver != ZAP_STORE_VERSION && ver != 2 {
        return Err(StorageError::Protocol(format!(
            "unsupported storage ZAP version {ver}"
        )));
    }
    let msg_type = u16::from_le_bytes([hdr[6], hdr[7]]);
    if !is_unified_store_op(msg_type) {
        return Err(StorageError::Protocol(format!(
            "unsupported storage ZAP msg_type {msg_type}"
        )));
    }
    let root_off = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) as usize;
    let total = u32::from_le_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]) as usize;
    if root_off != ZAP_STORE_HEADER_SIZE {
        return Err(StorageError::Protocol(format!(
            "invalid storage ZAP root_off {root_off}"
        )));
    }
    if !(ZAP_STORE_HEADER_SIZE..=ZAP_STORE_MAX_FRAME).contains(&total) {
        return Err(StorageError::Protocol(format!(
            "storage ZAP frame size {total} exceeds limit {ZAP_STORE_MAX_FRAME}"
        )));
    }
    Ok((msg_type, total))
}

fn parse_ns(b: u8) -> Result<StorageNamespace, StorageError> {
    StorageNamespace::from_byte(b).ok_or(StorageError::InvalidNamespace(b))
}

fn validate_key(key: &[u8]) -> Result<(), StorageError> {
    if key.is_empty() {
        return Err(StorageError::InvalidArgument(
            "storage key must not be empty".into(),
        ));
    }
    if key.len() > MAX_STORE_KEY_LEN {
        return Err(StorageError::InvalidArgument(format!(
            "storage key length {} exceeds {MAX_STORE_KEY_LEN}",
            key.len()
        )));
    }
    Ok(())
}

fn validate_value(val: &[u8]) -> Result<(), StorageError> {
    if val.len() > MAX_STORE_VALUE_LEN {
        return Err(StorageError::InvalidArgument(format!(
            "storage value length {} exceeds {MAX_STORE_VALUE_LEN}",
            val.len()
        )));
    }
    Ok(())
}

pub fn encode_store_get_req(ns: StorageNamespace, key: &[u8]) -> Result<Vec<u8>, StorageError> {
    validate_key(key)?;
    let total = ZAP_STORE_HEADER_SIZE
        .checked_add(8)
        .and_then(|n| n.checked_add(key.len()))
        .ok_or_else(|| StorageError::Protocol("get frame overflow".into()))?;
    let mut out = Vec::with_capacity(total);
    write_store_header(&mut out, ZAP_MSG_STORE_GET, total)?;
    out.push(ns.as_byte());
    out.push(0u8); // flags
    out.extend_from_slice(&0u16.to_le_bytes()); // reserved
    out.extend_from_slice(&(key.len() as u32).to_le_bytes());
    out.extend_from_slice(key);
    Ok(out)
}

pub fn encode_store_put_req(
    ns: StorageNamespace,
    key: &[u8],
    value: &[u8],
) -> Result<Vec<u8>, StorageError> {
    validate_key(key)?;
    validate_value(value)?;
    let total = ZAP_STORE_HEADER_SIZE
        .checked_add(12)
        .and_then(|n| n.checked_add(key.len()))
        .and_then(|n| n.checked_add(value.len()))
        .ok_or_else(|| StorageError::Protocol("put frame overflow".into()))?;
    let mut out = Vec::with_capacity(total);
    write_store_header(&mut out, ZAP_MSG_STORE_PUT, total)?;
    out.push(ns.as_byte());
    out.push(0u8); // flags
    out.extend_from_slice(&0u16.to_le_bytes()); // reserved
    out.extend_from_slice(&(key.len() as u32).to_le_bytes());
    out.extend_from_slice(&(value.len() as u32).to_le_bytes());
    out.extend_from_slice(key);
    out.extend_from_slice(value);
    Ok(out)
}

pub fn encode_store_del_req(ns: StorageNamespace, key: &[u8]) -> Result<Vec<u8>, StorageError> {
    validate_key(key)?;
    let total = ZAP_STORE_HEADER_SIZE
        .checked_add(8)
        .and_then(|n| n.checked_add(key.len()))
        .ok_or_else(|| StorageError::Protocol("del frame overflow".into()))?;
    let mut out = Vec::with_capacity(total);
    write_store_header(&mut out, ZAP_MSG_STORE_DEL, total)?;
    out.push(ns.as_byte());
    out.push(0u8); // flags
    out.extend_from_slice(&0u16.to_le_bytes()); // reserved
    out.extend_from_slice(&(key.len() as u32).to_le_bytes());
    out.extend_from_slice(key);
    Ok(out)
}

pub fn encode_store_batch_req(ops: &[WriteOp], flags: u8) -> Result<Vec<u8>, StorageError> {
    if ops.len() > MAX_STORE_BATCH_OPS {
        return Err(StorageError::InvalidArgument(format!(
            "batch op count {} exceeds maximum {MAX_STORE_BATCH_OPS}",
            ops.len()
        )));
    }
    let mut body_len: usize = 8; // flags(1) + reserved(3) + count(4)
    for op in ops {
        match op {
            WriteOp::Put { key, value, .. } => {
                validate_key(key)?;
                validate_value(value)?;
                body_len = body_len
                    .checked_add(MIN_BATCH_ITEM_WIRE_LEN)
                    .and_then(|n| n.checked_add(key.len()))
                    .and_then(|n| n.checked_add(value.len()))
                    .ok_or_else(|| StorageError::Protocol("batch frame overflow".into()))?;
            }
            WriteOp::Delete { key, .. } => {
                validate_key(key)?;
                body_len = body_len
                    .checked_add(MIN_BATCH_ITEM_WIRE_LEN)
                    .and_then(|n| n.checked_add(key.len()))
                    .ok_or_else(|| StorageError::Protocol("batch frame overflow".into()))?;
            }
        }
    }
    let total = ZAP_STORE_HEADER_SIZE
        .checked_add(body_len)
        .ok_or_else(|| StorageError::Protocol("batch frame overflow".into()))?;
    let mut out = Vec::with_capacity(total);
    write_store_header(&mut out, ZAP_MSG_STORE_BATCH, total)?;
    out.push(flags);
    out.extend_from_slice(&[0u8; 3]); // reserved
    out.extend_from_slice(&(ops.len() as u32).to_le_bytes());
    for op in ops {
        match op {
            WriteOp::Put { ns, key, value } => {
                out.push(STORE_BATCH_OP_PUT);
                out.push(ns.as_byte());
                out.extend_from_slice(&(key.len() as u32).to_le_bytes());
                out.extend_from_slice(&(value.len() as u32).to_le_bytes());
                out.extend_from_slice(key);
                out.extend_from_slice(value);
            }
            WriteOp::Delete { ns, key } => {
                out.push(STORE_BATCH_OP_DEL);
                out.push(ns.as_byte());
                out.extend_from_slice(&(key.len() as u32).to_le_bytes());
                out.extend_from_slice(&0u32.to_le_bytes());
                out.extend_from_slice(key);
            }
        }
    }
    Ok(out)
}

pub fn encode_store_scan_prefix_req(
    ns: StorageNamespace,
    prefix: &[u8],
    limit: u32,
) -> Result<Vec<u8>, StorageError> {
    if prefix.len() > MAX_STORE_KEY_LEN {
        return Err(StorageError::InvalidArgument(format!(
            "scan prefix length {} exceeds {MAX_STORE_KEY_LEN}",
            prefix.len()
        )));
    }
    let total = ZAP_STORE_HEADER_SIZE
        .checked_add(16)
        .and_then(|n| n.checked_add(prefix.len()))
        .ok_or_else(|| StorageError::Protocol("scan frame overflow".into()))?;
    let mut out = Vec::with_capacity(total);
    write_store_header(&mut out, ZAP_MSG_STORE_SCAN, total)?;
    out.push(ns.as_byte());
    out.push(STORE_SCAN_MODE_PREFIX);
    out.extend_from_slice(&0u16.to_le_bytes()); // reserved
    out.extend_from_slice(&limit.to_le_bytes());
    out.extend_from_slice(&(prefix.len() as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(prefix);
    Ok(out)
}

pub fn encode_store_scan_range_req(
    ns: StorageNamespace,
    start: &[u8],
    end: &[u8],
    limit: u32,
) -> Result<Vec<u8>, StorageError> {
    if start.len() > MAX_STORE_KEY_LEN || end.len() > MAX_STORE_KEY_LEN {
        return Err(StorageError::InvalidArgument(format!(
            "scan bound exceeds {MAX_STORE_KEY_LEN}"
        )));
    }
    let total = ZAP_STORE_HEADER_SIZE
        .checked_add(16)
        .and_then(|n| n.checked_add(start.len()))
        .and_then(|n| n.checked_add(end.len()))
        .ok_or_else(|| StorageError::Protocol("scan frame overflow".into()))?;
    let mut out = Vec::with_capacity(total);
    write_store_header(&mut out, ZAP_MSG_STORE_SCAN, total)?;
    out.push(ns.as_byte());
    out.push(STORE_SCAN_MODE_RANGE);
    out.extend_from_slice(&0u16.to_le_bytes()); // reserved
    out.extend_from_slice(&limit.to_le_bytes());
    out.extend_from_slice(&(start.len() as u32).to_le_bytes());
    out.extend_from_slice(&(end.len() as u32).to_le_bytes());
    out.extend_from_slice(start);
    out.extend_from_slice(end);
    Ok(out)
}

pub fn encode_stream_append_req(
    stream_id: [u8; 16],
    payload: &[u8],
) -> Result<Vec<u8>, StorageError> {
    validate_stream_payload(payload)?;
    let total = ZAP_STORE_HEADER_SIZE
        .checked_add(20)
        .and_then(|n| n.checked_add(payload.len()))
        .ok_or_else(|| StorageError::Protocol("stream_append frame overflow".into()))?;
    let mut out = Vec::with_capacity(total);
    write_store_header(&mut out, ZAP_MSG_STREAM_APPEND, total)?;
    out.extend_from_slice(&stream_id);
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

pub fn encode_stream_read_req(
    stream_id: [u8; 16],
    after_seq: u64,
    limit: u32,
) -> Result<Vec<u8>, StorageError> {
    let total = ZAP_STORE_HEADER_SIZE + 28;
    let mut out = Vec::with_capacity(total);
    write_store_header(&mut out, ZAP_MSG_STREAM_READ, total)?;
    out.extend_from_slice(&stream_id);
    out.extend_from_slice(&after_seq.to_le_bytes());
    out.extend_from_slice(&limit.to_le_bytes());
    Ok(out)
}

pub fn encode_stream_ack_req(
    stream_id: [u8; 16],
    consumer_id: [u8; 16],
    seq: u64,
) -> Result<Vec<u8>, StorageError> {
    let total = ZAP_STORE_HEADER_SIZE + 40;
    let mut out = Vec::with_capacity(total);
    write_store_header(&mut out, ZAP_MSG_STREAM_ACK, total)?;
    out.extend_from_slice(&stream_id);
    out.extend_from_slice(&consumer_id);
    out.extend_from_slice(&seq.to_le_bytes());
    Ok(out)
}

pub fn encode_stream_trim_req(stream_id: [u8; 16], min_seq: u64) -> Result<Vec<u8>, StorageError> {
    let total = ZAP_STORE_HEADER_SIZE + 24;
    let mut out = Vec::with_capacity(total);
    write_store_header(&mut out, ZAP_MSG_STREAM_TRIM, total)?;
    out.extend_from_slice(&stream_id);
    out.extend_from_slice(&min_seq.to_le_bytes());
    Ok(out)
}

pub fn encode_stream_info_req(
    stream_id: [u8; 16],
    consumer_id: Option<[u8; 16]>,
) -> Result<Vec<u8>, StorageError> {
    let total = ZAP_STORE_HEADER_SIZE + 36;
    let mut out = Vec::with_capacity(total);
    write_store_header(&mut out, ZAP_MSG_STREAM_INFO, total)?;
    out.extend_from_slice(&stream_id);
    match consumer_id {
        Some(cid) => {
            out.push(1u8);
            out.extend_from_slice(&[0u8; 3]);
            out.extend_from_slice(&cid);
        }
        None => {
            out.push(0u8);
            out.extend_from_slice(&[0u8; 3]);
            out.extend_from_slice(&[0u8; 16]);
        }
    }
    Ok(out)
}

pub fn encode_stream_wait_req(
    stream_id: [u8; 16],
    after_seq: u64,
    limit: u32,
    timeout_ms: u32,
) -> Result<Vec<u8>, StorageError> {
    let total = ZAP_STORE_HEADER_SIZE + 32;
    let mut out = Vec::with_capacity(total);
    write_store_header(&mut out, ZAP_MSG_STREAM_WAIT, total)?;
    out.extend_from_slice(&stream_id);
    out.extend_from_slice(&after_seq.to_le_bytes());
    out.extend_from_slice(&limit.to_le_bytes());
    out.extend_from_slice(&timeout_ms.min(MAX_STREAM_WAIT_TIMEOUT_MS).to_le_bytes());
    Ok(out)
}

pub fn decode_store_request(frame: &[u8]) -> Result<StoreRequest, StorageError> {
    let (msg_type, total) = parse_store_header(frame)?;
    if frame.len() != total {
        return Err(StorageError::Protocol(format!(
            "storage frame length mismatch (buf={}, hdr={total})",
            frame.len()
        )));
    }
    let body = &frame[ZAP_STORE_HEADER_SIZE..total];

    match msg_type {
        ZAP_MSG_STORE_GET | ZAP_MSG_STORE_DEL => {
            if body.len() < 8 {
                return Err(StorageError::Protocol("truncated get/del body".into()));
            }
            let ns = parse_ns(body[0])?;
            let reserved = u16::from_le_bytes([body[2], body[3]]);
            if reserved != 0 {
                return Err(StorageError::Protocol(
                    "non-zero reserved bits in get/del request".into(),
                ));
            }
            let klen = u32::from_le_bytes([body[4], body[5], body[6], body[7]]) as usize;
            if 8usize.checked_add(klen) != Some(body.len()) {
                return Err(StorageError::Protocol(
                    "get/del key length does not match frame body".into(),
                ));
            }
            let key = &body[8..8 + klen];
            validate_key(key)?;
            if msg_type == ZAP_MSG_STORE_GET {
                Ok(StoreRequest::Get {
                    ns,
                    key: key.to_vec(),
                })
            } else {
                Ok(StoreRequest::Delete {
                    ns,
                    key: key.to_vec(),
                })
            }
        }
        ZAP_MSG_STORE_PUT => {
            if body.len() < 12 {
                return Err(StorageError::Protocol("truncated put body".into()));
            }
            let ns = parse_ns(body[0])?;
            let reserved = u16::from_le_bytes([body[2], body[3]]);
            if reserved != 0 {
                return Err(StorageError::Protocol(
                    "non-zero reserved bits in put request".into(),
                ));
            }
            let klen = u32::from_le_bytes([body[4], body[5], body[6], body[7]]) as usize;
            let vlen = u32::from_le_bytes([body[8], body[9], body[10], body[11]]) as usize;
            let expected = 12usize.checked_add(klen).and_then(|n| n.checked_add(vlen));
            if expected != Some(body.len()) {
                return Err(StorageError::Protocol(
                    "put key/value lengths do not match frame body".into(),
                ));
            }
            let key = &body[12..12 + klen];
            let val = &body[12 + klen..12 + klen + vlen];
            validate_key(key)?;
            validate_value(val)?;
            Ok(StoreRequest::Put {
                ns,
                key: key.to_vec(),
                value: val.to_vec(),
            })
        }
        ZAP_MSG_STORE_BATCH => {
            if body.len() < 8 {
                return Err(StorageError::Protocol("truncated batch body".into()));
            }
            let flags = body[0];
            if flags & !STORE_FLAG_FLUSH != 0 {
                return Err(StorageError::Protocol(format!(
                    "unsupported batch flags 0x{flags:02x}"
                )));
            }
            if body[1..4] != [0, 0, 0] {
                return Err(StorageError::Protocol(
                    "non-zero reserved bytes in batch request".into(),
                ));
            }
            let count = u32::from_le_bytes([body[4], body[5], body[6], body[7]]) as usize;
            if count > MAX_STORE_BATCH_OPS {
                return Err(StorageError::InvalidArgument(format!(
                    "batch op count {count} exceeds {MAX_STORE_BATCH_OPS}"
                )));
            }
            let rem = body.len() - 8;
            if count > rem / MIN_BATCH_ITEM_WIRE_LEN {
                return Err(StorageError::Protocol(
                    "batch op count exceeds remaining frame bytes".into(),
                ));
            }
            let mut off = 8usize;
            let mut ops = Vec::with_capacity(count);
            for _ in 0..count {
                if off + MIN_BATCH_ITEM_WIRE_LEN > body.len() {
                    return Err(StorageError::Protocol("truncated batch item header".into()));
                }
                let kind = body[off];
                let ns = parse_ns(body[off + 1])?;
                let klen = u32::from_le_bytes([
                    body[off + 2],
                    body[off + 3],
                    body[off + 4],
                    body[off + 5],
                ]) as usize;
                let vlen = u32::from_le_bytes([
                    body[off + 6],
                    body[off + 7],
                    body[off + 8],
                    body[off + 9],
                ]) as usize;
                off += MIN_BATCH_ITEM_WIRE_LEN;
                let key_end = off
                    .checked_add(klen)
                    .filter(|&e| e <= body.len())
                    .ok_or_else(|| StorageError::Protocol("truncated batch key".into()))?;
                let key = &body[off..key_end];
                validate_key(key)?;
                off = key_end;
                let val_end = off
                    .checked_add(vlen)
                    .filter(|&e| e <= body.len())
                    .ok_or_else(|| StorageError::Protocol("truncated batch value".into()))?;
                let val = &body[off..val_end];
                off = val_end;
                match kind {
                    STORE_BATCH_OP_PUT => {
                        validate_value(val)?;
                        ops.push(WriteOp::Put {
                            ns,
                            key: key.to_vec(),
                            value: val.to_vec(),
                        });
                    }
                    STORE_BATCH_OP_DEL => {
                        if !val.is_empty() {
                            return Err(StorageError::Protocol(
                                "delete batch item must have zero value length".into(),
                            ));
                        }
                        ops.push(WriteOp::Delete {
                            ns,
                            key: key.to_vec(),
                        });
                    }
                    other => {
                        return Err(StorageError::Protocol(format!(
                            "unknown batch op kind {other}"
                        )));
                    }
                }
            }
            if off != body.len() {
                return Err(StorageError::Protocol(format!(
                    "trailing {} bytes in batch request",
                    body.len() - off
                )));
            }
            Ok(StoreRequest::Batch { flags, ops })
        }
        ZAP_MSG_STORE_SCAN => {
            if body.len() < 16 {
                return Err(StorageError::Protocol("truncated scan body".into()));
            }
            let ns = parse_ns(body[0])?;
            let mode = body[1];
            let reserved = u16::from_le_bytes([body[2], body[3]]);
            if reserved != 0 {
                return Err(StorageError::Protocol(
                    "non-zero reserved bits in scan request".into(),
                ));
            }
            let limit = u32::from_le_bytes([body[4], body[5], body[6], body[7]]);
            let start_len = u32::from_le_bytes([body[8], body[9], body[10], body[11]]) as usize;
            let end_len = u32::from_le_bytes([body[12], body[13], body[14], body[15]]) as usize;
            if start_len > MAX_STORE_KEY_LEN || end_len > MAX_STORE_KEY_LEN {
                return Err(StorageError::InvalidArgument(format!(
                    "scan bound exceeds {MAX_STORE_KEY_LEN}"
                )));
            }
            let expected = 16usize
                .checked_add(start_len)
                .and_then(|n| n.checked_add(end_len));
            if expected != Some(body.len()) {
                return Err(StorageError::Protocol(
                    "scan bound lengths do not match frame body".into(),
                ));
            }
            let start = body[16..16 + start_len].to_vec();
            let end = body[16 + start_len..16 + start_len + end_len].to_vec();
            match mode {
                STORE_SCAN_MODE_PREFIX => {
                    if !end.is_empty() {
                        return Err(StorageError::Protocol(
                            "prefix scan must have zero end length".into(),
                        ));
                    }
                    Ok(StoreRequest::ScanPrefix {
                        ns,
                        prefix: start,
                        limit,
                    })
                }
                STORE_SCAN_MODE_RANGE => Ok(StoreRequest::ScanRange {
                    ns,
                    start,
                    end,
                    limit,
                }),
                other => Err(StorageError::Protocol(format!(
                    "unsupported scan mode {other}"
                ))),
            }
        }
        ZAP_MSG_STREAM_APPEND => {
            if body.len() < 20 {
                return Err(StorageError::Protocol(
                    "truncated stream_append body".into(),
                ));
            }
            let mut stream_id = [0u8; 16];
            stream_id.copy_from_slice(&body[0..16]);
            let plen = u32::from_le_bytes([body[16], body[17], body[18], body[19]]) as usize;
            if 20usize.checked_add(plen) != Some(body.len()) {
                return Err(StorageError::Protocol(
                    "stream_append payload length does not match frame body".into(),
                ));
            }
            let payload = &body[20..20 + plen];
            validate_stream_payload(payload)?;
            Ok(StoreRequest::StreamAppend {
                stream_id,
                payload: payload.to_vec(),
            })
        }
        ZAP_MSG_STREAM_READ => {
            if body.len() != 28 {
                return Err(StorageError::Protocol(format!(
                    "invalid stream_read body length {}, expected 28",
                    body.len()
                )));
            }
            let mut stream_id = [0u8; 16];
            stream_id.copy_from_slice(&body[0..16]);
            let after_seq = u64::from_le_bytes([
                body[16], body[17], body[18], body[19], body[20], body[21], body[22], body[23],
            ]);
            let limit = u32::from_le_bytes([body[24], body[25], body[26], body[27]]);
            Ok(StoreRequest::StreamRead {
                stream_id,
                after_seq,
                limit,
            })
        }
        ZAP_MSG_STREAM_ACK => {
            if body.len() != 40 {
                return Err(StorageError::Protocol(format!(
                    "invalid stream_ack body length {}, expected 40",
                    body.len()
                )));
            }
            let mut stream_id = [0u8; 16];
            stream_id.copy_from_slice(&body[0..16]);
            let mut consumer_id = [0u8; 16];
            consumer_id.copy_from_slice(&body[16..32]);
            let seq = u64::from_le_bytes([
                body[32], body[33], body[34], body[35], body[36], body[37], body[38], body[39],
            ]);
            Ok(StoreRequest::StreamAck {
                stream_id,
                consumer_id,
                seq,
            })
        }
        ZAP_MSG_STREAM_TRIM => {
            if body.len() != 24 {
                return Err(StorageError::Protocol(format!(
                    "invalid stream_trim body length {}, expected 24",
                    body.len()
                )));
            }
            let mut stream_id = [0u8; 16];
            stream_id.copy_from_slice(&body[0..16]);
            let min_seq = u64::from_le_bytes([
                body[16], body[17], body[18], body[19], body[20], body[21], body[22], body[23],
            ]);
            Ok(StoreRequest::StreamTrim { stream_id, min_seq })
        }
        ZAP_MSG_STREAM_INFO => {
            if body.len() != 36 {
                return Err(StorageError::Protocol(format!(
                    "invalid stream_info body length {}, expected 36",
                    body.len()
                )));
            }
            let mut stream_id = [0u8; 16];
            stream_id.copy_from_slice(&body[0..16]);
            let has_consumer = body[16];
            if body[17..20] != [0, 0, 0] {
                return Err(StorageError::Protocol(
                    "non-zero reserved bytes in stream_info request".into(),
                ));
            }
            let consumer_id = match has_consumer {
                0 => None,
                1 => {
                    let mut cid = [0u8; 16];
                    cid.copy_from_slice(&body[20..36]);
                    Some(cid)
                }
                other => {
                    return Err(StorageError::Protocol(format!(
                        "invalid stream_info has_consumer flag {other}"
                    )));
                }
            };
            Ok(StoreRequest::StreamInfo {
                stream_id,
                consumer_id,
            })
        }
        ZAP_MSG_STREAM_WAIT => {
            if body.len() != 32 {
                return Err(StorageError::Protocol(format!(
                    "invalid stream_wait body length {}, expected 32",
                    body.len()
                )));
            }
            let mut stream_id = [0u8; 16];
            stream_id.copy_from_slice(&body[0..16]);
            let after_seq = u64::from_le_bytes([
                body[16], body[17], body[18], body[19], body[20], body[21], body[22], body[23],
            ]);
            let limit = u32::from_le_bytes([body[24], body[25], body[26], body[27]]);
            let timeout_ms = u32::from_le_bytes([body[28], body[29], body[30], body[31]]);
            Ok(StoreRequest::StreamWait {
                stream_id,
                after_seq,
                limit,
                timeout_ms: timeout_ms.min(MAX_STREAM_WAIT_TIMEOUT_MS),
            })
        }
        other => Err(StorageError::Protocol(format!(
            "unsupported storage opcode {other}"
        ))),
    }
}

pub fn encode_store_response(
    msg_type: u16,
    status: u32,
    lsn: u64,
    body: &[u8],
) -> Result<Vec<u8>, StorageError> {
    if !is_unified_store_op(msg_type) {
        return Err(StorageError::Protocol(format!(
            "invalid storage response opcode {msg_type}"
        )));
    }
    let total = ZAP_STORE_HEADER_SIZE
        .checked_add(16)
        .and_then(|n| n.checked_add(body.len()))
        .ok_or_else(|| StorageError::Protocol("response frame overflow".into()))?;
    let mut out = Vec::with_capacity(total);
    write_store_header(&mut out, msg_type, total)?;
    out.extend_from_slice(&status.to_le_bytes());
    out.extend_from_slice(&lsn.to_le_bytes());
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(body);
    Ok(out)
}

pub fn decode_store_response(frame: &[u8]) -> Result<StoreResponse, StorageError> {
    let (msg_type, total) = parse_store_header(frame)?;
    if frame.len() != total {
        return Err(StorageError::Protocol(format!(
            "storage response length mismatch (buf={}, hdr={total})",
            frame.len()
        )));
    }
    let payload = &frame[ZAP_STORE_HEADER_SIZE..total];
    if payload.len() < 16 {
        return Err(StorageError::Protocol("truncated storage response".into()));
    }
    let status = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
    let lsn = u64::from_le_bytes([
        payload[4],
        payload[5],
        payload[6],
        payload[7],
        payload[8],
        payload[9],
        payload[10],
        payload[11],
    ]);
    let body_len =
        u32::from_le_bytes([payload[12], payload[13], payload[14], payload[15]]) as usize;
    if 16usize.checked_add(body_len) != Some(payload.len()) {
        return Err(StorageError::Protocol(
            "storage response body length mismatch".into(),
        ));
    }
    Ok(StoreResponse {
        msg_type,
        status,
        lsn,
        body: payload[16..16 + body_len].to_vec(),
    })
}

pub fn encode_scan_entries(entries: &[StoreEntry]) -> Result<Vec<u8>, StorageError> {
    let mut size: usize = 4;
    for entry in entries {
        size = size
            .checked_add(MIN_SCAN_ENTRY_WIRE_LEN)
            .and_then(|n| n.checked_add(entry.key.len()))
            .and_then(|n| n.checked_add(entry.value.len()))
            .ok_or_else(|| StorageError::Protocol("scan response overflow".into()))?;
    }
    let mut out = Vec::with_capacity(size);
    out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    for entry in entries {
        out.extend_from_slice(&(entry.key.len() as u32).to_le_bytes());
        out.extend_from_slice(&entry.key);
        out.extend_from_slice(&(entry.value.len() as u32).to_le_bytes());
        out.extend_from_slice(&entry.value);
    }
    Ok(out)
}

pub fn decode_scan_entries(buf: &[u8]) -> Result<Vec<StoreEntry>, StorageError> {
    if buf.len() < 4 {
        return Err(StorageError::Protocol(
            "truncated scan response body".into(),
        ));
    }
    let count = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if count > MAX_STORE_SCAN_LIMIT as usize {
        return Err(StorageError::Protocol(format!(
            "scan entry count {count} exceeds {MAX_STORE_SCAN_LIMIT}"
        )));
    }
    let rem = buf.len() - 4;
    if count > rem / MIN_SCAN_ENTRY_WIRE_LEN {
        return Err(StorageError::Protocol(
            "scan entry count exceeds remaining bytes".into(),
        ));
    }
    let mut off = 4usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        if off + 4 > buf.len() {
            return Err(StorageError::Protocol("truncated scan key length".into()));
        }
        let klen =
            u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]) as usize;
        off += 4;
        let kend = off
            .checked_add(klen)
            .filter(|&e| e <= buf.len())
            .ok_or_else(|| StorageError::Protocol("truncated scan key bytes".into()))?;
        let key = buf[off..kend].to_vec();
        off = kend;

        if off + 4 > buf.len() {
            return Err(StorageError::Protocol("truncated scan value length".into()));
        }
        let vlen =
            u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]) as usize;
        off += 4;
        let vend = off
            .checked_add(vlen)
            .filter(|&e| e <= buf.len())
            .ok_or_else(|| StorageError::Protocol("truncated scan value bytes".into()))?;
        let value = buf[off..vend].to_vec();
        off = vend;
        out.push(StoreEntry { key, value });
    }
    if off != buf.len() {
        return Err(StorageError::Protocol(format!(
            "trailing {} bytes in scan response",
            buf.len() - off
        )));
    }
    Ok(out)
}

pub fn encode_stream_append_body(seq: u64, timestamp_ns: u64) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[0..8].copy_from_slice(&seq.to_le_bytes());
    out[8..16].copy_from_slice(&timestamp_ns.to_le_bytes());
    out
}

pub fn decode_stream_append_body(buf: &[u8]) -> Result<(u64, u64), StorageError> {
    if buf.len() != 16 {
        return Err(StorageError::Protocol(format!(
            "invalid stream_append response length {}, expected 16",
            buf.len()
        )));
    }
    let seq = u64::from_le_bytes([
        buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
    ]);
    let ts = u64::from_le_bytes([
        buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
    ]);
    Ok((seq, ts))
}

pub fn decode_stream_ack_body(buf: &[u8]) -> Result<u64, StorageError> {
    if buf.len() != 8 {
        return Err(StorageError::Protocol(format!(
            "invalid stream_ack response length {}, expected 8",
            buf.len()
        )));
    }
    Ok(u64::from_le_bytes([
        buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
    ]))
}

pub fn encode_stream_trim_body(deleted_count: u64, min_seq: u64) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[0..8].copy_from_slice(&deleted_count.to_le_bytes());
    out[8..16].copy_from_slice(&min_seq.to_le_bytes());
    out
}

pub fn decode_stream_trim_body(buf: &[u8]) -> Result<(u64, u64), StorageError> {
    if buf.len() != 16 {
        return Err(StorageError::Protocol(format!(
            "invalid stream_trim response length {}, expected 16",
            buf.len()
        )));
    }
    let deleted = u64::from_le_bytes([
        buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
    ]);
    let min_seq = u64::from_le_bytes([
        buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
    ]);
    Ok((deleted, min_seq))
}

pub fn encode_stream_info_body(info: StreamInfo) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0..8].copy_from_slice(&info.min_seq.to_le_bytes());
    out[8..16].copy_from_slice(&info.max_seq.to_le_bytes());
    out[16..24].copy_from_slice(&info.msg_count.to_le_bytes());
    out[24..32].copy_from_slice(&info.ack_seq.to_le_bytes());
    out
}

pub fn decode_stream_info_body(buf: &[u8]) -> Result<StreamInfo, StorageError> {
    if buf.len() != 32 {
        return Err(StorageError::Protocol(format!(
            "invalid stream_info response length {}, expected 32",
            buf.len()
        )));
    }
    Ok(StreamInfo {
        min_seq: u64::from_le_bytes([
            buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
        ]),
        max_seq: u64::from_le_bytes([
            buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
        ]),
        msg_count: u64::from_le_bytes([
            buf[16], buf[17], buf[18], buf[19], buf[20], buf[21], buf[22], buf[23],
        ]),
        ack_seq: u64::from_le_bytes([
            buf[24], buf[25], buf[26], buf[27], buf[28], buf[29], buf[30], buf[31],
        ]),
    })
}

pub fn encode_stream_messages(messages: &[StreamMessage]) -> Result<Vec<u8>, StorageError> {
    if messages.len() > MAX_STREAM_READ as usize {
        return Err(StorageError::Protocol(format!(
            "stream message count {} exceeds {MAX_STREAM_READ}",
            messages.len()
        )));
    }
    let mut size: usize = 4;
    for msg in messages {
        size = size
            .checked_add(MIN_STREAM_MSG_WIRE_LEN)
            .and_then(|n| n.checked_add(msg.payload.len()))
            .ok_or_else(|| StorageError::Protocol("stream messages response overflow".into()))?;
    }
    let mut out = Vec::with_capacity(size);
    out.extend_from_slice(&(messages.len() as u32).to_le_bytes());
    for msg in messages {
        out.extend_from_slice(&msg.seq.to_le_bytes());
        out.extend_from_slice(&msg.timestamp_ns.to_le_bytes());
        out.extend_from_slice(&(msg.payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&msg.payload);
    }
    Ok(out)
}

pub fn decode_stream_messages(buf: &[u8]) -> Result<Vec<StreamMessage>, StorageError> {
    if buf.len() < 4 {
        return Err(StorageError::Protocol(
            "truncated stream messages response".into(),
        ));
    }
    let count = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if count > MAX_STREAM_READ as usize {
        return Err(StorageError::Protocol(format!(
            "stream message count {count} exceeds {MAX_STREAM_READ}"
        )));
    }
    let rem = buf.len() - 4;
    if count > rem / MIN_STREAM_MSG_WIRE_LEN {
        return Err(StorageError::Protocol(
            "stream message count exceeds remaining bytes".into(),
        ));
    }
    let mut off = 4usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        if off + MIN_STREAM_MSG_WIRE_LEN > buf.len() {
            return Err(StorageError::Protocol(
                "truncated stream message header".into(),
            ));
        }
        let seq = u64::from_le_bytes([
            buf[off],
            buf[off + 1],
            buf[off + 2],
            buf[off + 3],
            buf[off + 4],
            buf[off + 5],
            buf[off + 6],
            buf[off + 7],
        ]);
        let timestamp_ns = u64::from_le_bytes([
            buf[off + 8],
            buf[off + 9],
            buf[off + 10],
            buf[off + 11],
            buf[off + 12],
            buf[off + 13],
            buf[off + 14],
            buf[off + 15],
        ]);
        let plen = u32::from_le_bytes([buf[off + 16], buf[off + 17], buf[off + 18], buf[off + 19]])
            as usize;
        off += MIN_STREAM_MSG_WIRE_LEN;
        if plen > MAX_STREAM_PAYLOAD_BYTES {
            return Err(StorageError::InvalidArgument(format!(
                "stream payload length {plen} exceeds {MAX_STREAM_PAYLOAD_BYTES}"
            )));
        }
        let pend = off
            .checked_add(plen)
            .filter(|&e| e <= buf.len())
            .ok_or_else(|| StorageError::Protocol("truncated stream payload".into()))?;
        let payload = buf[off..pend].to_vec();
        off = pend;
        out.push(StreamMessage {
            seq,
            timestamp_ns,
            payload,
        });
    }
    if off != buf.len() {
        return Err(StorageError::Protocol(format!(
            "trailing {} bytes in stream messages response",
            buf.len() - off
        )));
    }
    Ok(out)
}

fn encode_error_frame(msg_type: u16, err: &StorageError) -> Vec<u8> {
    let op = if is_unified_store_op(msg_type) {
        msg_type
    } else {
        ZAP_MSG_STORE_GET
    };
    let msg = err.to_string();
    encode_store_response(op, err.to_status_code(), 0, msg.as_bytes()).unwrap_or_default()
}

// ── UnifiedStorageService (Shared Node Storage Plane) ────────────────────────

/// Node-wide unified ZapDB storage service wrapping a pluggable [`StorageEngine`]
/// behind one bounded [`GroupCommitQueue`].
pub struct UnifiedStorageService {
    queue: Arc<GroupCommitQueue>,
    endpoint_label: String,
}

impl fmt::Debug for UnifiedStorageService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnifiedStorageService")
            .field("endpoint", &self.endpoint_label)
            .field("stats", &self.queue.stats())
            .finish()
    }
}

impl UnifiedStorageService {
    /// Builds the unified storage service over an embedded Quasar-replicated
    /// [`StorageBackend`] with default bounded group-commit coalescing.
    pub fn from_backend(backend: Arc<dyn StorageBackend>) -> Self {
        Self::new(
            Arc::new(EmbeddedZapDbEngine::new(backend)),
            GroupCommitConfig::default(),
            "embedded".to_string(),
        )
    }

    /// Builds the unified storage service over any pluggable [`StorageEngine`]
    /// (embedded ZapDB or external [`ExternalZapDbClient`]).
    pub fn new(
        engine: Arc<dyn StorageEngine>,
        cfg: GroupCommitConfig,
        endpoint_label: String,
    ) -> Self {
        Self {
            queue: Arc::new(GroupCommitQueue::spawn(engine, cfg)),
            endpoint_label,
        }
    }

    #[allow(dead_code)]
    pub fn engine(&self) -> Arc<dyn StorageEngine> {
        Arc::clone(&self.queue) as Arc<dyn StorageEngine>
    }

    #[allow(dead_code)]
    pub fn queue(&self) -> &Arc<GroupCommitQueue> {
        &self.queue
    }

    #[allow(dead_code)]
    pub fn endpoint_label(&self) -> &str {
        &self.endpoint_label
    }

    /// Executes one decoded binary ZAP storage frame (`304..=308`) with strict
    /// namespace ACL enforcement and returns the encoded binary ZAP response frame.
    pub async fn execute_frame(&self, raw: &[u8], acl: NamespaceAcl) -> Vec<u8> {
        let msg_type = if raw.len() >= 8 {
            u16::from_le_bytes([raw[6], raw[7]])
        } else {
            ZAP_MSG_STORE_GET
        };
        let req = match decode_store_request(raw) {
            Ok(r) => r,
            Err(e) => return encode_error_frame(msg_type, &e),
        };
        match req {
            StoreRequest::Get { ns, key } => {
                if !acl.allows(ns) {
                    return encode_error_frame(
                        ZAP_MSG_STORE_GET,
                        &StorageError::Forbidden(format!(
                            "namespace 0x{:02x} not permitted",
                            ns.as_byte()
                        )),
                    );
                }
                match self.queue.get(ns, &key).await {
                    Ok(Some(val)) => {
                        encode_store_response(ZAP_MSG_STORE_GET, STORE_STATUS_OK, 0, &val)
                            .unwrap_or_else(|e| encode_error_frame(ZAP_MSG_STORE_GET, &e))
                    }
                    Ok(None) => {
                        encode_store_response(ZAP_MSG_STORE_GET, STORE_STATUS_NOT_FOUND, 0, &[])
                            .unwrap_or_else(|e| encode_error_frame(ZAP_MSG_STORE_GET, &e))
                    }
                    Err(e) => encode_error_frame(ZAP_MSG_STORE_GET, &e),
                }
            }
            StoreRequest::Put { ns, key, value } => {
                if !acl.allows(ns) {
                    return encode_error_frame(
                        ZAP_MSG_STORE_PUT,
                        &StorageError::Forbidden(format!(
                            "namespace 0x{:02x} not permitted",
                            ns.as_byte()
                        )),
                    );
                }
                match self.queue.put(ns, &key, value).await {
                    Ok(lsn) => encode_store_response(ZAP_MSG_STORE_PUT, STORE_STATUS_OK, lsn, &[])
                        .unwrap_or_else(|e| encode_error_frame(ZAP_MSG_STORE_PUT, &e)),
                    Err(e) => encode_error_frame(ZAP_MSG_STORE_PUT, &e),
                }
            }
            StoreRequest::Delete { ns, key } => {
                if !acl.allows(ns) {
                    return encode_error_frame(
                        ZAP_MSG_STORE_DEL,
                        &StorageError::Forbidden(format!(
                            "namespace 0x{:02x} not permitted",
                            ns.as_byte()
                        )),
                    );
                }
                match self.queue.delete(ns, &key).await {
                    Ok(lsn) => encode_store_response(ZAP_MSG_STORE_DEL, STORE_STATUS_OK, lsn, &[])
                        .unwrap_or_else(|e| encode_error_frame(ZAP_MSG_STORE_DEL, &e)),
                    Err(e) => encode_error_frame(ZAP_MSG_STORE_DEL, &e),
                }
            }
            StoreRequest::Batch { flags, ops } => {
                for op in &ops {
                    let ns = op.namespace();
                    if !acl.allows(ns) {
                        return encode_error_frame(
                            ZAP_MSG_STORE_BATCH,
                            &StorageError::Forbidden(format!(
                                "namespace 0x{:02x} not permitted",
                                ns.as_byte()
                            )),
                        );
                    }
                }
                let mut lsn = if !ops.is_empty() {
                    match self.queue.write_batch(ops).await {
                        Ok(l) => l,
                        Err(e) => return encode_error_frame(ZAP_MSG_STORE_BATCH, &e),
                    }
                } else {
                    0
                };
                if (flags & STORE_FLAG_FLUSH) != 0 || lsn == 0 {
                    match self.queue.flush().await {
                        Ok(flushed_lsn) => lsn = lsn.max(flushed_lsn),
                        Err(e) => return encode_error_frame(ZAP_MSG_STORE_BATCH, &e),
                    }
                }
                encode_store_response(ZAP_MSG_STORE_BATCH, STORE_STATUS_OK, lsn, &[])
                    .unwrap_or_else(|e| encode_error_frame(ZAP_MSG_STORE_BATCH, &e))
            }
            StoreRequest::ScanPrefix { ns, prefix, limit } => {
                if !acl.allows(ns) {
                    return encode_error_frame(
                        ZAP_MSG_STORE_SCAN,
                        &StorageError::Forbidden(format!(
                            "namespace 0x{:02x} not permitted",
                            ns.as_byte()
                        )),
                    );
                }
                match self.queue.scan_prefix(ns, &prefix, limit).await {
                    Ok(entries) => match encode_scan_entries(&entries) {
                        Ok(body) => {
                            encode_store_response(ZAP_MSG_STORE_SCAN, STORE_STATUS_OK, 0, &body)
                                .unwrap_or_else(|e| encode_error_frame(ZAP_MSG_STORE_SCAN, &e))
                        }
                        Err(e) => encode_error_frame(ZAP_MSG_STORE_SCAN, &e),
                    },
                    Err(e) => encode_error_frame(ZAP_MSG_STORE_SCAN, &e),
                }
            }
            StoreRequest::ScanRange {
                ns,
                start,
                end,
                limit,
            } => {
                if !acl.allows(ns) {
                    return encode_error_frame(
                        ZAP_MSG_STORE_SCAN,
                        &StorageError::Forbidden(format!(
                            "namespace 0x{:02x} not permitted",
                            ns.as_byte()
                        )),
                    );
                }
                match self.queue.scan_range(ns, &start, &end, limit).await {
                    Ok(entries) => match encode_scan_entries(&entries) {
                        Ok(body) => {
                            encode_store_response(ZAP_MSG_STORE_SCAN, STORE_STATUS_OK, 0, &body)
                                .unwrap_or_else(|e| encode_error_frame(ZAP_MSG_STORE_SCAN, &e))
                        }
                        Err(e) => encode_error_frame(ZAP_MSG_STORE_SCAN, &e),
                    },
                    Err(e) => encode_error_frame(ZAP_MSG_STORE_SCAN, &e),
                }
            }
            StoreRequest::StreamAppend { stream_id, payload } => {
                if !acl.allows(StorageNamespace::PubSub) {
                    return encode_error_frame(
                        ZAP_MSG_STREAM_APPEND,
                        &StorageError::Forbidden("namespace 0x05 not permitted".into()),
                    );
                }
                match self.queue.stream_append(stream_id, payload).await {
                    Ok(res) => {
                        let body = encode_stream_append_body(res.seq, res.timestamp_ns);
                        encode_store_response(
                            ZAP_MSG_STREAM_APPEND,
                            STORE_STATUS_OK,
                            res.lsn,
                            &body,
                        )
                        .unwrap_or_else(|e| encode_error_frame(ZAP_MSG_STREAM_APPEND, &e))
                    }
                    Err(e) => encode_error_frame(ZAP_MSG_STREAM_APPEND, &e),
                }
            }
            StoreRequest::StreamRead {
                stream_id,
                after_seq,
                limit,
            } => {
                if !acl.allows(StorageNamespace::PubSub) {
                    return encode_error_frame(
                        ZAP_MSG_STREAM_READ,
                        &StorageError::Forbidden("namespace 0x05 not permitted".into()),
                    );
                }
                match self.queue.stream_read(stream_id, after_seq, limit).await {
                    Ok(msgs) => match encode_stream_messages(&msgs) {
                        Ok(body) => {
                            encode_store_response(ZAP_MSG_STREAM_READ, STORE_STATUS_OK, 0, &body)
                                .unwrap_or_else(|e| encode_error_frame(ZAP_MSG_STREAM_READ, &e))
                        }
                        Err(e) => encode_error_frame(ZAP_MSG_STREAM_READ, &e),
                    },
                    Err(e) => encode_error_frame(ZAP_MSG_STREAM_READ, &e),
                }
            }
            StoreRequest::StreamAck {
                stream_id,
                consumer_id,
                seq,
            } => {
                if !acl.allows(StorageNamespace::PubSub) {
                    return encode_error_frame(
                        ZAP_MSG_STREAM_ACK,
                        &StorageError::Forbidden("namespace 0x05 not permitted".into()),
                    );
                }
                match self.queue.stream_ack(stream_id, consumer_id, seq).await {
                    Ok(res) => encode_store_response(
                        ZAP_MSG_STREAM_ACK,
                        STORE_STATUS_OK,
                        res.lsn,
                        &res.ack_seq.to_le_bytes(),
                    )
                    .unwrap_or_else(|e| encode_error_frame(ZAP_MSG_STREAM_ACK, &e)),
                    Err(e) => encode_error_frame(ZAP_MSG_STREAM_ACK, &e),
                }
            }
            StoreRequest::StreamTrim { stream_id, min_seq } => {
                if !acl.allows(StorageNamespace::PubSub) {
                    return encode_error_frame(
                        ZAP_MSG_STREAM_TRIM,
                        &StorageError::Forbidden("namespace 0x05 not permitted".into()),
                    );
                }
                match self.queue.stream_trim(stream_id, min_seq).await {
                    Ok(res) => {
                        let body = encode_stream_trim_body(res.deleted_count, res.min_seq);
                        encode_store_response(ZAP_MSG_STREAM_TRIM, STORE_STATUS_OK, res.lsn, &body)
                            .unwrap_or_else(|e| encode_error_frame(ZAP_MSG_STREAM_TRIM, &e))
                    }
                    Err(e) => encode_error_frame(ZAP_MSG_STREAM_TRIM, &e),
                }
            }
            StoreRequest::StreamInfo {
                stream_id,
                consumer_id,
            } => {
                if !acl.allows(StorageNamespace::PubSub) {
                    return encode_error_frame(
                        ZAP_MSG_STREAM_INFO,
                        &StorageError::Forbidden("namespace 0x05 not permitted".into()),
                    );
                }
                match self.queue.stream_info(stream_id, consumer_id).await {
                    Ok(info) => {
                        let body = encode_stream_info_body(info);
                        encode_store_response(ZAP_MSG_STREAM_INFO, STORE_STATUS_OK, 0, &body)
                            .unwrap_or_else(|e| encode_error_frame(ZAP_MSG_STREAM_INFO, &e))
                    }
                    Err(e) => encode_error_frame(ZAP_MSG_STREAM_INFO, &e),
                }
            }
            StoreRequest::StreamWait {
                stream_id,
                after_seq,
                limit,
                timeout_ms,
            } => {
                if !acl.allows(StorageNamespace::PubSub) {
                    return encode_error_frame(
                        ZAP_MSG_STREAM_WAIT,
                        &StorageError::Forbidden("namespace 0x05 not permitted".into()),
                    );
                }
                match self
                    .queue
                    .stream_wait(stream_id, after_seq, limit, timeout_ms)
                    .await
                {
                    Ok(msgs) => match encode_stream_messages(&msgs) {
                        Ok(body) => {
                            encode_store_response(ZAP_MSG_STREAM_WAIT, STORE_STATUS_OK, 0, &body)
                                .unwrap_or_else(|e| encode_error_frame(ZAP_MSG_STREAM_WAIT, &e))
                        }
                        Err(e) => encode_error_frame(ZAP_MSG_STREAM_WAIT, &e),
                    },
                    Err(e) => encode_error_frame(ZAP_MSG_STREAM_WAIT, &e),
                }
            }
        }
    }
}

// ── Streaming Transport Adapters (:9182 Pure-PQ ZAP & Local UDS) ─────────────

async fn read_direct_store_frame<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<Vec<u8>> {
    let mut hdr = [0u8; ZAP_STORE_HEADER_SIZE];
    r.read_exact(&mut hdr).await?;
    let (_, total) = parse_store_header(&hdr)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    let mut frame = vec![0u8; total];
    frame[..ZAP_STORE_HEADER_SIZE].copy_from_slice(&hdr);
    if total > ZAP_STORE_HEADER_SIZE {
        r.read_exact(&mut frame[ZAP_STORE_HEADER_SIZE..]).await?;
    }
    Ok(frame)
}

async fn read_be_store_frame<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    r.read_exact(&mut len_buf).await?;
    let total = u32::from_be_bytes(len_buf) as usize;
    if !(ZAP_STORE_HEADER_SIZE..=ZAP_STORE_MAX_FRAME).contains(&total) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("zapdb be32 frame length {total} out of bounds"),
        ));
    }
    let mut frame = vec![0u8; total];
    r.read_exact(&mut frame).await?;
    Ok(frame)
}

async fn write_frame_with_timeout<W: AsyncWrite + Unpin>(
    w: &mut W,
    data: &[u8],
    write_timeout: Duration,
) -> io::Result<()> {
    tokio::time::timeout(write_timeout, async {
        w.write_all(data).await?;
        w.flush().await
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "zapdb write timed out"))?
}

async fn write_be_frame_with_timeout<W: AsyncWrite + Unpin>(
    w: &mut W,
    data: &[u8],
    write_timeout: Duration,
) -> io::Result<()> {
    let len = (data.len() as u32).to_be_bytes();
    tokio::time::timeout(write_timeout, async {
        w.write_all(&len).await?;
        w.write_all(data).await?;
        w.flush().await
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "zapdb write timed out"))?
}

/// Dispatches a correlated Quasar ZAP v2 multiplexed storage/PubSub frame (`304..=308`, `310..=315`)
/// on `:9182` without blocking the connection read loop.
pub(crate) fn dispatch_correlated_store_frame(
    corr_id: u32,
    frame: Vec<u8>,
    service: Arc<UnifiedStorageService>,
    out_tx: OutboundSender,
) {
    tokio::spawn(async move {
        let resp_frame = service
            .execute_frame(&frame, NamespaceAcl::allow_all())
            .await;
        let wrapped = wrap_zap_correlated(corr_id, ZAP_REQ_FLAG_RESP, &resp_frame);
        let _ = out_tx.send(wrapped);
    });
}

/// Serves a direct `ZAP\0` storage/PubSub stream (`304..=308`, `310..=315`) on `:9182` (or UDS) after
/// the 16-byte header of the first frame has already been read during auto-detection.
pub(crate) async fn serve_direct_store_from_header<R, W>(
    first_hdr: [u8; ZAP_STORE_HEADER_SIZE],
    mut reader: BufReader<R>,
    mut writer: W,
    service: Arc<UnifiedStorageService>,
    acl: NamespaceAcl,
    write_timeout: Duration,
    shutdown: Arc<AtomicBool>,
    shutdown_notify: Arc<Notify>,
) where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let Ok((_, total)) = parse_store_header(&first_hdr) else {
        return;
    };
    let mut first_frame = vec![0u8; total];
    first_frame[..ZAP_STORE_HEADER_SIZE].copy_from_slice(&first_hdr);
    if total > ZAP_STORE_HEADER_SIZE
        && !matches!(
            tokio::time::timeout(
                Duration::from_secs(10),
                reader.read_exact(&mut first_frame[ZAP_STORE_HEADER_SIZE..]),
            )
            .await,
            Ok(Ok(_))
        )
    {
        return;
    }

    let first_resp = tokio::select! {
        _ = shutdown_notify.notified() => {
            let _ = tokio::time::timeout(Duration::from_secs(2), writer.shutdown()).await;
            return;
        }
        r = service.execute_frame(&first_frame, acl) => r,
    };
    if write_frame_with_timeout(&mut writer, &first_resp, write_timeout)
        .await
        .is_err()
    {
        let _ = writer.shutdown().await;
        return;
    }

    loop {
        if shutdown.load(Ordering::Acquire) {
            break;
        }
        let frame = tokio::select! {
            _ = shutdown_notify.notified() => break,
            res = read_direct_store_frame(&mut reader) => match res {
                Ok(f) => f,
                Err(_) => break,
            }
        };
        let resp = tokio::select! {
            _ = shutdown_notify.notified() => break,
            r = service.execute_frame(&frame, acl) => r,
        };
        if write_frame_with_timeout(&mut writer, &resp, write_timeout)
            .await
            .is_err()
        {
            break;
        }
    }
    let _ = tokio::time::timeout(Duration::from_secs(2), writer.shutdown()).await;
}

/// Serves a `[be32 len][ZAP\0 304..=308 | 310..=315]` stream on `:9182` (or UDS) after the first
/// frame has already been read during framing auto-detection.
pub(crate) async fn serve_direct_be_store<R, W>(
    mut reader: BufReader<R>,
    mut writer: W,
    first_frame: Vec<u8>,
    service: Arc<UnifiedStorageService>,
    acl: NamespaceAcl,
    write_timeout: Duration,
    shutdown: Arc<AtomicBool>,
    shutdown_notify: Arc<Notify>,
) where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let first_resp = tokio::select! {
        _ = shutdown_notify.notified() => {
            let _ = tokio::time::timeout(Duration::from_secs(2), writer.shutdown()).await;
            return;
        }
        r = service.execute_frame(&first_frame, acl) => r,
    };
    if write_be_frame_with_timeout(&mut writer, &first_resp, write_timeout)
        .await
        .is_err()
    {
        let _ = writer.shutdown().await;
        return;
    }

    loop {
        if shutdown.load(Ordering::Acquire) {
            break;
        }
        let frame = tokio::select! {
            _ = shutdown_notify.notified() => break,
            res = read_be_store_frame(&mut reader) => match res {
                Ok(f) => f,
                Err(_) => break,
            }
        };
        let resp = tokio::select! {
            _ = shutdown_notify.notified() => break,
            r = service.execute_frame(&frame, acl) => r,
        };
        if write_be_frame_with_timeout(&mut writer, &resp, write_timeout)
            .await
            .is_err()
        {
            break;
        }
    }
    let _ = tokio::time::timeout(Duration::from_secs(2), writer.shutdown()).await;
}

// ── Local UDS Listener (HANZOD_ZAPDB_SOCK, default /run/hanzo/zapdb.sock) ────

#[cfg(unix)]
pub struct UnifiedStorageUnixHandle {
    pub socket_path: PathBuf,
    inode: u64,
    shutdown: Arc<AtomicBool>,
    shutdown_notify: Arc<Notify>,
    accept_task: JoinHandle<()>,
}

#[cfg(unix)]
impl UnifiedStorageUnixHandle {
    /// Binds a local Unix Domain Socket serving binary ZAP storage opcodes `304..=308`
    /// with zero TLS overhead for co-located `hanzo-sql` (`zap_tam`) and `hanzo-datastore`.
    pub async fn serve(
        service: Arc<UnifiedStorageService>,
        socket_path: PathBuf,
        acl: NamespaceAcl,
    ) -> Result<Self, String> {
        if !socket_path.is_absolute() {
            return Err(format!(
                "unified zapdb UDS path must be absolute, got {}",
                socket_path.display()
            ));
        }
        if let Some(parent) = socket_path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| {
                format!("unified zapdb UDS create parent {}: {e}", parent.display())
            })?;
        }
        if let Ok(meta) = std::fs::symlink_metadata(&socket_path) {
            if !meta.file_type().is_socket() {
                return Err(format!(
                    "unified zapdb UDS path {} exists and is not a socket",
                    socket_path.display()
                ));
            }
            match UnixStream::connect(&socket_path).await {
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
                    ) =>
                {
                    std::fs::remove_file(&socket_path).map_err(|rm_err| {
                        format!(
                            "unified zapdb UDS remove stale socket {}: {rm_err}",
                            socket_path.display()
                        )
                    })?;
                }
                Ok(_) => {
                    return Err(format!(
                        "unified zapdb UDS {} is already active",
                        socket_path.display()
                    ));
                }
                Err(e) => {
                    return Err(format!(
                        "unified zapdb UDS probe {}: {e}",
                        socket_path.display()
                    ));
                }
            }
        }

        let listener = UnixListener::bind(&socket_path)
            .map_err(|e| format!("unified zapdb UDS bind {}: {e}", socket_path.display()))?;
        std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("unified zapdb UDS chmod {}: {e}", socket_path.display()))?;
        let inode = std::fs::symlink_metadata(&socket_path)
            .map_err(|e| format!("unified zapdb UDS stat {}: {e}", socket_path.display()))?
            .ino();

        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_notify = Arc::new(Notify::new());
        let active_conns = Arc::new(AtomicUsize::new(0));

        let accept_shutdown = Arc::clone(&shutdown);
        let accept_notify = Arc::clone(&shutdown_notify);
        let accept_task = tokio::spawn(async move {
            loop {
                if accept_shutdown.load(Ordering::Acquire) {
                    return;
                }
                let accepted = tokio::select! {
                    _ = accept_notify.notified() => return,
                    res = listener.accept() => res,
                };
                let Ok((stream, _)) = accepted else {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                };
                if active_conns.load(Ordering::Acquire) >= DEFAULT_MAX_UNIX_CONNS {
                    drop(stream);
                    continue;
                }
                active_conns.fetch_add(1, Ordering::AcqRel);
                let svc = Arc::clone(&service);
                let shut = Arc::clone(&accept_shutdown);
                let notify = Arc::clone(&accept_notify);
                let conns = Arc::clone(&active_conns);
                tokio::spawn(async move {
                    struct UnixConnGuard(Arc<AtomicUsize>);
                    impl Drop for UnixConnGuard {
                        fn drop(&mut self) {
                            self.0.fetch_sub(1, Ordering::AcqRel);
                        }
                    }
                    let _guard = UnixConnGuard(conns);
                    serve_unix_connection(stream, svc, acl, DEFAULT_IO_TIMEOUT, shut, notify).await;
                });
            }
        });

        Ok(Self {
            socket_path,
            inode,
            shutdown,
            shutdown_notify,
            accept_task,
        })
    }

    pub async fn stop(mut self) {
        self.shutdown.store(true, Ordering::Release);
        self.shutdown_notify.notify_waiters();
        self.accept_task.abort();
        let _ = (&mut self.accept_task).await;
        cleanup_socket_if_owned(&self.socket_path, self.inode);
    }
}

#[cfg(unix)]
impl Drop for UnifiedStorageUnixHandle {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        self.shutdown_notify.notify_waiters();
        self.accept_task.abort();
        cleanup_socket_if_owned(&self.socket_path, self.inode);
    }
}

#[cfg(unix)]
fn cleanup_socket_if_owned(path: &std::path::Path, inode: u64) {
    if std::fs::symlink_metadata(path).is_ok_and(|m| m.ino() == inode && m.file_type().is_socket())
    {
        let _ = std::fs::remove_file(path);
    }
}

#[cfg(unix)]
async fn serve_unix_connection(
    stream: UnixStream,
    service: Arc<UnifiedStorageService>,
    acl: NamespaceAcl,
    write_timeout: Duration,
    shutdown: Arc<AtomicBool>,
    shutdown_notify: Arc<Notify>,
) {
    let (raw_reader, writer) = stream.into_split();
    let mut reader = BufReader::with_capacity(16 * 1024, raw_reader);
    let mut first4 = [0u8; 4];
    if !matches!(
        tokio::time::timeout(Duration::from_secs(10), reader.read_exact(&mut first4)).await,
        Ok(Ok(_))
    ) {
        return;
    }
    if &first4 == ZAP_STORE_MAGIC {
        let mut hdr = [0u8; ZAP_STORE_HEADER_SIZE];
        hdr[0..4].copy_from_slice(&first4);
        if !matches!(
            tokio::time::timeout(
                Duration::from_secs(10),
                reader.read_exact(&mut hdr[4..ZAP_STORE_HEADER_SIZE]),
            )
            .await,
            Ok(Ok(_))
        ) {
            return;
        }
        serve_direct_store_from_header(
            hdr,
            reader,
            writer,
            service,
            acl,
            write_timeout,
            shutdown,
            shutdown_notify,
        )
        .await;
    } else {
        let len_be = u32::from_be_bytes(first4) as usize;
        if !(ZAP_STORE_HEADER_SIZE..=ZAP_STORE_MAX_FRAME).contains(&len_be) {
            return;
        }
        let mut first_frame = vec![0u8; len_be];
        if !matches!(
            tokio::time::timeout(Duration::from_secs(10), reader.read_exact(&mut first_frame))
                .await,
            Ok(Ok(_))
        ) {
            return;
        }
        serve_direct_be_store(
            reader,
            writer,
            first_frame,
            service,
            acl,
            write_timeout,
            shutdown,
            shutdown_notify,
        )
        .await;
    }
}

/// Resolves `HANZOD_ZAPDB_SOCK` / `ha.zapdb_sock` values:
/// - `1` / `true` / `on` / `yes` / `default` -> `Some(DEFAULT_ZAPDB_SOCK_PATH)`
/// - `0` / `false` / `off` / `no` / `none` / `""` -> `None`
/// - Any other non-empty string -> `Some(value)` (explicit path)
pub fn parse_zapdb_sock_setting(raw: Option<String>) -> Option<String> {
    let val = raw?.trim().to_string();
    if val.is_empty() {
        return None;
    }
    match val.to_ascii_lowercase().as_str() {
        "0" | "false" | "off" | "no" | "none" => None,
        "1" | "true" | "on" | "yes" | "default" => Some(DEFAULT_ZAPDB_SOCK_PATH.to_string()),
        _ => Some(val),
    }
}

// ── Unit Tests ───────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ha::backend::{BackendStatus, Event, EventBatch, KeyValue, WatchResult};
    use std::collections::BTreeMap;
    use std::sync::Mutex as StdMutex;
    use tokio::sync::mpsc as tokio_mpsc;

    #[derive(Default)]
    struct MemState {
        rev: i64,
        data: BTreeMap<String, KeyValue>,
        watchers: Vec<tokio_mpsc::Sender<EventBatch>>,
    }

    struct CountingMemBackend {
        state: StdMutex<MemState>,
        commit_batch_calls: AtomicU64,
        batch_delay: Duration,
        watch_enabled: bool,
    }

    impl CountingMemBackend {
        fn new(batch_delay: Duration) -> Self {
            Self {
                state: StdMutex::new(MemState::default()),
                commit_batch_calls: AtomicU64::new(0),
                batch_delay,
                watch_enabled: false,
            }
        }

        fn with_watch() -> Self {
            Self {
                state: StdMutex::new(MemState::default()),
                commit_batch_calls: AtomicU64::new(0),
                batch_delay: Duration::ZERO,
                watch_enabled: true,
            }
        }

        fn batch_calls(&self) -> u64 {
            self.commit_batch_calls.load(Ordering::Acquire)
        }
    }

    #[async_trait::async_trait]
    impl StorageBackend for CountingMemBackend {
        async fn start(&self) -> Result<(), BackendError> {
            Ok(())
        }

        async fn stop(&self) {}

        async fn current_revision(&self) -> Result<i64, BackendError> {
            Ok(self.state.lock().unwrap().rev)
        }

        async fn get(
            &self,
            key: &str,
            _revision: i64,
            keys_only: bool,
        ) -> Result<(i64, Option<KeyValue>), BackendError> {
            let st = self.state.lock().unwrap();
            let kv = st.data.get(key).cloned().map(|mut v| {
                if keys_only {
                    v.value.clear();
                }
                v
            });
            Ok((st.rev, kv))
        }

        async fn list(
            &self,
            key: &str,
            end: &str,
            limit: i64,
            _revision: i64,
            keys_only: bool,
        ) -> Result<(i64, Vec<KeyValue>), BackendError> {
            let st = self.state.lock().unwrap();
            let mut out = Vec::new();
            for (k, v) in &st.data {
                let in_range = if key.is_empty() {
                    true
                } else if !end.is_empty() {
                    k.as_str() >= key && k.as_str() < end
                } else {
                    k.as_str() == key
                };
                if in_range {
                    let mut kv = v.clone();
                    if keys_only {
                        kv.value.clear();
                    }
                    out.push(kv);
                    if limit > 0 && out.len() >= limit as usize {
                        break;
                    }
                }
            }
            Ok((st.rev, out))
        }

        async fn count(
            &self,
            key: &str,
            end: &str,
            revision: i64,
        ) -> Result<(i64, i64), BackendError> {
            let (rev, kvs) = self.list(key, end, 0, revision, true).await?;
            Ok((rev, kvs.len() as i64))
        }

        async fn create(&self, key: &str, value: Vec<u8>, lease: i64) -> Result<i64, BackendError> {
            let mut st = self.state.lock().unwrap();
            if st.data.contains_key(key) {
                return Err(BackendError::KeyExists);
            }
            st.rev += 1;
            let rev = st.rev;
            st.data.insert(
                key.to_string(),
                KeyValue {
                    key: key.to_string(),
                    value,
                    create_revision: rev,
                    mod_revision: rev,
                    version: 1,
                    lease,
                },
            );
            Ok(rev)
        }

        async fn update(
            &self,
            key: &str,
            value: Vec<u8>,
            revision: i64,
            lease: i64,
        ) -> Result<(i64, Option<KeyValue>, bool), BackendError> {
            let mut st = self.state.lock().unwrap();
            let Some(cur) = st.data.get(key).cloned() else {
                return Ok((st.rev, None, false));
            };
            if cur.mod_revision != revision {
                return Ok((st.rev, Some(cur), false));
            }
            st.rev += 1;
            let rev = st.rev;
            let next = KeyValue {
                key: key.to_string(),
                value,
                create_revision: cur.create_revision,
                mod_revision: rev,
                version: cur.version + 1,
                lease,
            };
            st.data.insert(key.to_string(), next.clone());
            Ok((rev, Some(next), true))
        }

        async fn delete(
            &self,
            key: &str,
            revision: i64,
        ) -> Result<(i64, Option<KeyValue>, bool), BackendError> {
            let mut st = self.state.lock().unwrap();
            let Some(cur) = st.data.get(key).cloned() else {
                return Ok((st.rev, None, false));
            };
            if revision != 0 && cur.mod_revision != revision {
                return Ok((st.rev, Some(cur), false));
            }
            st.rev += 1;
            let rev = st.rev;
            st.data.remove(key);
            Ok((rev, Some(cur), true))
        }

        async fn compact(&self, revision: i64) -> Result<i64, BackendError> {
            Ok(revision)
        }

        async fn commit_batch(&self, ops: Vec<BatchOp>) -> Result<(i64, bool), BackendError> {
            if !self.batch_delay.is_zero() {
                tokio::time::sleep(self.batch_delay).await;
            }
            self.commit_batch_calls.fetch_add(1, Ordering::AcqRel);
            let mut st = self.state.lock().unwrap();
            let mut staged = st.data.clone();
            let mut next_rev = st.rev;
            let mut events: Vec<Event> = Vec::new();
            for op in ops {
                match op {
                    BatchOp::CheckRev { key, expected_rev } => {
                        let live_rev = staged.get(&key).map_or(0, |kv| kv.mod_revision);
                        if live_rev != expected_rev {
                            return Ok((st.rev, false));
                        }
                    }
                    BatchOp::Create { key, value, lease } => {
                        if staged.contains_key(&key) {
                            return Err(BackendError::KeyExists);
                        }
                        next_rev += 1;
                        let kv = KeyValue {
                            key: key.clone(),
                            value,
                            create_revision: next_rev,
                            mod_revision: next_rev,
                            version: 1,
                            lease,
                        };
                        staged.insert(key, kv.clone());
                        events.push(Event {
                            create: true,
                            delete: false,
                            kv,
                            prev_kv: None,
                        });
                    }
                    BatchOp::PutOrUpdate {
                        key,
                        value,
                        expected_rev,
                        lease,
                    } => {
                        let cur = staged.get(&key).cloned();
                        if let Some(exp) = expected_rev {
                            let cur_rev = cur.as_ref().map_or(0, |kv| kv.mod_revision);
                            if cur_rev != exp {
                                return Ok((st.rev, false));
                            }
                        }
                        next_rev += 1;
                        let is_create = cur.is_none();
                        let (create_rev, version) = match &cur {
                            Some(prev) => (prev.create_revision, prev.version + 1),
                            None => (next_rev, 1),
                        };
                        let kv = KeyValue {
                            key: key.clone(),
                            value,
                            create_revision: create_rev,
                            mod_revision: next_rev,
                            version,
                            lease,
                        };
                        staged.insert(key, kv.clone());
                        events.push(Event {
                            create: is_create,
                            delete: false,
                            kv,
                            prev_kv: cur,
                        });
                    }
                    BatchOp::Delete { key, expected_rev } => {
                        let Some(cur) = staged.get(&key).cloned() else {
                            return Ok((st.rev, false));
                        };
                        if let Some(exp) = expected_rev {
                            if exp != 0 && cur.mod_revision != exp {
                                return Ok((st.rev, false));
                            }
                        }
                        next_rev += 1;
                        staged.remove(&key);
                        events.push(Event {
                            create: false,
                            delete: true,
                            kv: cur.clone(),
                            prev_kv: Some(cur),
                        });
                    }
                }
            }
            st.data = staged;
            st.rev = next_rev;
            if self.watch_enabled && !events.is_empty() {
                let batch = EventBatch {
                    events,
                    current_rev: st.rev,
                };
                st.watchers.retain(|tx| tx.try_send(batch.clone()).is_ok());
            }
            Ok((st.rev, true))
        }

        async fn watch(&self, _revision: i64) -> WatchResult {
            let mut st = self.state.lock().unwrap();
            let (tx, rx) = tokio_mpsc::channel::<EventBatch>(64);
            if self.watch_enabled {
                st.watchers.push(tx);
            }
            WatchResult {
                current_revision: st.rev,
                compact_revision: 0,
                events: rx,
                error: None,
            }
        }

        async fn db_size(&self) -> Result<i64, BackendError> {
            Ok(self.state.lock().unwrap().data.len() as i64)
        }

        fn status(&self) -> BackendStatus {
            BackendStatus {
                backend: "quasar".into(),
                storage_engine: "zapdb-3".into(),
                node_id: "test-node".into(),
                has_quorum: true,
                current_revision: self.state.lock().unwrap().rev,
                ..Default::default()
            }
        }
    }

    #[tokio::test]
    async fn namespace_prefix_isolation_and_binary_order_preservation() {
        let backend: Arc<dyn StorageBackend> = Arc::new(CountingMemBackend::new(Duration::ZERO));
        let engine = EmbeddedZapDbEngine::new(backend);

        // Same binary key written into all 4 namespaces must remain completely isolated.
        let shared_key = vec![0x00, 0xFF, 0x10, 0x80];
        engine
            .put(StorageNamespace::Kv, &shared_key, b"kv-val".to_vec())
            .await
            .unwrap();
        engine
            .put(StorageNamespace::Sql, &shared_key, b"sql-tuple".to_vec())
            .await
            .unwrap();
        engine
            .put(
                StorageNamespace::Datastore,
                &shared_key,
                b"olap-stripe".to_vec(),
            )
            .await
            .unwrap();
        engine
            .put(
                StorageNamespace::Ledger,
                &shared_key,
                b"quasar-blk".to_vec(),
            )
            .await
            .unwrap();

        assert_eq!(
            engine.get(StorageNamespace::Kv, &shared_key).await.unwrap(),
            Some(b"kv-val".to_vec())
        );
        assert_eq!(
            engine
                .get(StorageNamespace::Sql, &shared_key)
                .await
                .unwrap(),
            Some(b"sql-tuple".to_vec())
        );
        assert_eq!(
            engine
                .get(StorageNamespace::Datastore, &shared_key)
                .await
                .unwrap(),
            Some(b"olap-stripe".to_vec())
        );
        assert_eq!(
            engine
                .get(StorageNamespace::Ledger, &shared_key)
                .await
                .unwrap(),
            Some(b"quasar-blk".to_vec())
        );

        // Deleting in KV must not touch SQL, Datastore, or Ledger.
        engine
            .delete(StorageNamespace::Kv, &shared_key)
            .await
            .unwrap();
        assert_eq!(
            engine.get(StorageNamespace::Kv, &shared_key).await.unwrap(),
            None
        );
        assert_eq!(
            engine
                .get(StorageNamespace::Sql, &shared_key)
                .await
                .unwrap(),
            Some(b"sql-tuple".to_vec())
        );

        // Verify strict unsigned big-endian lexicographical ordering + 0xFF edge prefix bound.
        let ordered_keys: Vec<Vec<u8>> = vec![
            vec![0x00, 0x01],
            vec![0x00, 0xFF],
            vec![0x7F, 0xFF],
            vec![0x80, 0x00],
            vec![0xFF, 0x00],
            vec![0xFF, 0xFF],
        ];
        for (idx, k) in ordered_keys.iter().enumerate() {
            engine
                .put(StorageNamespace::Sql, k, vec![idx as u8])
                .await
                .unwrap();
        }
        // Prefix `[0xFF]` must include `[0xFF, 0x00]` and `[0xFF, 0xFF]` without leaking into 0x03.
        let ff_scan = engine
            .scan_prefix(StorageNamespace::Sql, &[0xFF], 100)
            .await
            .unwrap();
        assert_eq!(
            ff_scan.iter().map(|e| e.key.clone()).collect::<Vec<_>>(),
            vec![vec![0xFF, 0x00], vec![0xFF, 0xFF]]
        );

        // Half-open range `[0x00, 0xFF]` .. `[0x80, 0x01]` must preserve exact unsigned byte order.
        let range = engine
            .scan_range(StorageNamespace::Sql, &[0x00, 0xFF], &[0x80, 0x01], 100)
            .await
            .unwrap();
        assert_eq!(
            range.iter().map(|e| e.key.clone()).collect::<Vec<_>>(),
            vec![
                vec![0x00, 0xFF],
                vec![0x00, 0xFF, 0x10, 0x80],
                vec![0x7F, 0xFF],
                vec![0x80, 0x00],
            ]
        );

        // Empty prefix scan returns only keys from the target namespace.
        let ds_all = engine
            .scan_prefix(StorageNamespace::Datastore, &[], 100)
            .await
            .unwrap();
        assert_eq!(ds_all.len(), 1);
        assert_eq!(ds_all[0].value, b"olap-stripe");

        // Deleting a missing key alongside a live put in a single batch must succeed cleanly.
        let rev = engine
            .write_batch(vec![
                WriteOp::Delete {
                    ns: StorageNamespace::Kv,
                    key: b"nonexistent-key".to_vec(),
                },
                WriteOp::Put {
                    ns: StorageNamespace::Kv,
                    key: b"live-after-missing-del".to_vec(),
                    value: b"ok".to_vec(),
                },
            ])
            .await
            .unwrap();
        assert!(rev > 0);
        assert_eq!(
            engine
                .get(StorageNamespace::Kv, b"live-after-missing-del")
                .await
                .unwrap(),
            Some(b"ok".to_vec())
        );
    }

    #[tokio::test]
    async fn group_commit_queue_coalesces_concurrent_four_namespace_writes() {
        let mem = Arc::new(CountingMemBackend::new(Duration::from_millis(2)));
        let backend: Arc<dyn StorageBackend> = Arc::clone(&mem) as Arc<dyn StorageBackend>;
        let embedded: Arc<dyn StorageEngine> = Arc::new(EmbeddedZapDbEngine::new(backend));
        let queue = Arc::new(GroupCommitQueue::spawn(
            embedded,
            GroupCommitConfig {
                max_queue_depth: 128,
                max_batch_ops: 64,
                max_batch_bytes: 1024 * 1024,
                linger: Duration::from_millis(15),
            },
        ));

        let namespaces = StorageNamespace::all();
        let mut tasks = Vec::new();
        for i in 0..32u32 {
            let q = Arc::clone(&queue);
            let ns = namespaces[(i as usize) % namespaces.len()];
            tasks.push(tokio::spawn(async move {
                let k = format!("k-{i:03}").into_bytes();
                let v = format!("v-{i:03}").into_bytes();
                q.put(ns, &k, v).await
            }));
        }

        for t in tasks {
            let lsn = t.await.unwrap().expect("coalesced put succeeded");
            assert!(lsn > 0);
        }

        let flushed_lsn = queue.flush().await.unwrap();
        assert!(flushed_lsn >= 32);

        let stats = queue.stats();
        assert_eq!(stats.submitted_requests, 32);
        assert_eq!(stats.submitted_ops, 32);
        assert_eq!(stats.committed_ops, 32);
        assert_eq!(stats.failed_batches, 0);
        assert!(
            stats.committed_batches < 16,
            "expected concurrent writes to coalesce into far fewer batches, got {} batches for 32 requests",
            stats.committed_batches
        );
        assert!(
            mem.batch_calls() == stats.committed_batches,
            "backend commit_batch count {} must match queue batches {}",
            mem.batch_calls(),
            stats.committed_batches
        );
        assert!(
            stats.coalesced_requests > 0,
            "expected coalesced_requests > 0"
        );

        // Verify every single key across all 4 namespaces persisted accurately.
        for i in 0..32u32 {
            let ns = namespaces[(i as usize) % namespaces.len()];
            let k = format!("k-{i:03}").into_bytes();
            let v = format!("v-{i:03}").into_bytes();
            assert_eq!(queue.get(ns, &k).await.unwrap(), Some(v));
        }
    }

    #[test]
    fn binary_zap_304_308_codec_roundtrip_and_dos_bounds() {
        // 1. Round-trip GET (304), PUT (305), DEL (306), BATCH (307), SCAN (308).
        let get_f = encode_store_get_req(StorageNamespace::Kv, b"alpha").unwrap();
        assert!(is_unified_store_frame(&get_f));
        assert_eq!(
            decode_store_request(&get_f).unwrap(),
            StoreRequest::Get {
                ns: StorageNamespace::Kv,
                key: b"alpha".to_vec(),
            }
        );

        let put_f =
            encode_store_put_req(StorageNamespace::Sql, b"\x00\x01row", b"ZPT2val").unwrap();
        assert!(is_unified_store_frame(&put_f));
        assert_eq!(
            decode_store_request(&put_f).unwrap(),
            StoreRequest::Put {
                ns: StorageNamespace::Sql,
                key: b"\x00\x01row".to_vec(),
                value: b"ZPT2val".to_vec(),
            }
        );

        let del_f = encode_store_del_req(StorageNamespace::Datastore, b"stripe-7").unwrap();
        assert!(is_unified_store_frame(&del_f));
        assert_eq!(
            decode_store_request(&del_f).unwrap(),
            StoreRequest::Delete {
                ns: StorageNamespace::Datastore,
                key: b"stripe-7".to_vec(),
            }
        );

        let ops = vec![
            WriteOp::Put {
                ns: StorageNamespace::Kv,
                key: b"k1".to_vec(),
                value: b"v1".to_vec(),
            },
            WriteOp::Delete {
                ns: StorageNamespace::Ledger,
                key: b"old".to_vec(),
            },
        ];
        let batch_f = encode_store_batch_req(&ops, STORE_FLAG_FLUSH).unwrap();
        assert!(is_unified_store_frame(&batch_f));
        assert_eq!(
            decode_store_request(&batch_f).unwrap(),
            StoreRequest::Batch {
                flags: STORE_FLAG_FLUSH,
                ops,
            }
        );

        let scan_p = encode_store_scan_prefix_req(StorageNamespace::Sql, b"tbl/", 128).unwrap();
        assert_eq!(
            decode_store_request(&scan_p).unwrap(),
            StoreRequest::ScanPrefix {
                ns: StorageNamespace::Sql,
                prefix: b"tbl/".to_vec(),
                limit: 128,
            }
        );

        let scan_r =
            encode_store_scan_range_req(StorageNamespace::Datastore, b"a", b"z", 64).unwrap();
        assert_eq!(
            decode_store_request(&scan_r).unwrap(),
            StoreRequest::ScanRange {
                ns: StorageNamespace::Datastore,
                start: b"a".to_vec(),
                end: b"z".to_vec(),
                limit: 64,
            }
        );

        let entries = vec![
            StoreEntry {
                key: b"k1".to_vec(),
                value: b"v1".to_vec(),
            },
            StoreEntry {
                key: b"k2".to_vec(),
                value: Vec::new(),
            },
        ];
        let scan_body = encode_scan_entries(&entries).unwrap();
        let resp_f =
            encode_store_response(ZAP_MSG_STORE_SCAN, STORE_STATUS_OK, 42, &scan_body).unwrap();
        let decoded_resp = decode_store_response(&resp_f).unwrap();
        assert_eq!(decoded_resp.msg_type, ZAP_MSG_STORE_SCAN);
        assert_eq!(decoded_resp.status, STORE_STATUS_OK);
        assert_eq!(decoded_resp.lsn, 42);
        assert_eq!(decode_scan_entries(&decoded_resp.body).unwrap(), entries);

        // 2. Bounds & DoS rejection tests.
        assert!(decode_store_request(&[]).is_err());
        assert!(decode_store_request(&get_f[..get_f.len() - 1]).is_err());

        // Bad magic
        let mut bad_magic = get_f.clone();
        bad_magic[0] = b'X';
        assert!(!is_unified_store_frame(&bad_magic));
        assert!(decode_store_request(&bad_magic).is_err());

        // Invalid namespace 0x00 and 0x06 (0x05 is valid Workload::PubSub)
        let mut bad_ns0 = get_f.clone();
        bad_ns0[ZAP_STORE_HEADER_SIZE] = 0x00;
        assert!(matches!(
            decode_store_request(&bad_ns0),
            Err(StorageError::InvalidNamespace(0x00))
        ));
        let mut valid_ns5 = get_f.clone();
        valid_ns5[ZAP_STORE_HEADER_SIZE] = 0x05;
        assert_eq!(
            decode_store_request(&valid_ns5).unwrap(),
            StoreRequest::Get {
                ns: StorageNamespace::PubSub,
                key: b"alpha".to_vec(),
            }
        );
        let mut bad_ns6 = get_f.clone();
        bad_ns6[ZAP_STORE_HEADER_SIZE] = 0x06;
        assert!(matches!(
            decode_store_request(&bad_ns6),
            Err(StorageError::InvalidNamespace(0x06))
        ));

        // Non-zero reserved bits rejected fail-closed
        let mut bad_res = get_f.clone();
        bad_res[ZAP_STORE_HEADER_SIZE + 2] = 0x01;
        assert!(decode_store_request(&bad_res).is_err());

        // Trailing garbage rejected
        let mut trailing = get_f.clone();
        trailing.push(0xAA);
        assert!(decode_store_request(&trailing).is_err());

        // OOM guard: batch claiming u32::MAX ops in a tiny buffer
        let mut oom_batch = encode_store_batch_req(&[], 0).unwrap();
        oom_batch[ZAP_STORE_HEADER_SIZE + 4..ZAP_STORE_HEADER_SIZE + 8]
            .copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(decode_store_request(&oom_batch).is_err());

        // OOM guard: scan response claiming u32::MAX entries in a tiny buffer
        let mut oom_scan = vec![0u8; 8];
        oom_scan[0..4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(decode_scan_entries(&oom_scan).is_err());

        // Delete item with non-zero value length rejected
        let mut bad_del_batch = encode_store_batch_req(
            &[WriteOp::Put {
                ns: StorageNamespace::Kv,
                key: b"k".to_vec(),
                value: b"v".to_vec(),
            }],
            0,
        )
        .unwrap();
        bad_del_batch[ZAP_STORE_HEADER_SIZE + 8] = STORE_BATCH_OP_DEL;
        assert!(decode_store_request(&bad_del_batch).is_err());

        // Empty key rejected
        assert!(encode_store_get_req(StorageNamespace::Kv, &[]).is_err());
        assert!(encode_store_put_req(
            StorageNamespace::Kv,
            &vec![b'a'; MAX_STORE_KEY_LEN + 1],
            b"v"
        )
        .is_err());

        // Endpoint URI parsing & fail-closed checks
        assert_eq!(ZapDbEndpoint::parse("").unwrap(), ZapDbEndpoint::Embedded);
        assert_eq!(
            ZapDbEndpoint::parse("embedded").unwrap(),
            ZapDbEndpoint::Embedded
        );
        assert_eq!(
            ZapDbEndpoint::parse("inproc:///var/lib/hanzo/zapdb").unwrap(),
            ZapDbEndpoint::Embedded
        );
        assert_eq!(
            ZapDbEndpoint::parse("unix:///run/hanzo/zapdb.sock").unwrap(),
            ZapDbEndpoint::Unix(PathBuf::from("/run/hanzo/zapdb.sock"))
        );
        assert_eq!(
            ZapDbEndpoint::parse("zap+unix:///run/hanzo/zapdb.sock").unwrap(),
            ZapDbEndpoint::Unix(PathBuf::from("/run/hanzo/zapdb.sock"))
        );
        assert_eq!(
            ZapDbEndpoint::parse("zap+pq://10.0.0.5:9182").unwrap(),
            ZapDbEndpoint::PurePqZap {
                addr: "10.0.0.5:9182".into(),
                server_name: DEFAULT_ZAPDB_SERVER_NAME.into(),
            }
        );
        assert_eq!(
            ZapDbEndpoint::parse("zap://dgx.zt").unwrap(),
            ZapDbEndpoint::PurePqZap {
                addr: "dgx.zt:9999".into(),
                server_name: "dgx.zt".into(),
            }
        );
        assert_eq!(
            ZapDbEndpoint::parse("zap+pq://10.0.0.5").unwrap(),
            ZapDbEndpoint::PurePqZap {
                addr: "10.0.0.5:9999".into(),
                server_name: DEFAULT_ZAPDB_SERVER_NAME.into(),
            }
        );
        assert_eq!(
            ZapDbEndpoint::parse("zap://[::1]").unwrap(),
            ZapDbEndpoint::PurePqZap {
                addr: "[::1]:9999".into(),
                server_name: DEFAULT_ZAPDB_SERVER_NAME.into(),
            }
        );
        assert_eq!(
            ZapDbEndpoint::parse("zap://dgx.zt:9182").unwrap(),
            ZapDbEndpoint::PurePqZap {
                addr: "dgx.zt:9182".into(),
                server_name: "dgx.zt".into(),
            }
        );
        assert!(ZapDbEndpoint::parse("http://127.0.0.1:9182").is_err());
        assert!(ZapDbEndpoint::parse("unix://").is_err());
        assert!(ZapDbEndpoint::parse("zap://").is_err());
        assert!(ZapDbEndpoint::parse("zap+pq://10.0.0.5:notaport").is_err());
        assert!(ZapDbEndpoint::parse("zap+pq://:9182").is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn embedded_engine_and_external_client_roundtrip_over_unix_socket() {
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("zapdb.sock");

        let backend: Arc<dyn StorageBackend> = Arc::new(CountingMemBackend::new(Duration::ZERO));
        let service = Arc::new(UnifiedStorageService::from_backend(backend));
        let handle = UnifiedStorageUnixHandle::serve(
            Arc::clone(&service),
            sock_path.clone(),
            NamespaceAcl::allow_all(),
        )
        .await
        .expect("bind temp zapdb unix socket");

        let client: Arc<dyn StorageEngine> = Arc::new(ExternalZapDbClient::unix(sock_path.clone()));

        // PUT + GET across namespaces via pluggable ExternalZapDbClient
        let lsn1 = client
            .put(StorageNamespace::Kv, b"session/1", b"EKV1-payload".to_vec())
            .await
            .unwrap();
        let lsn2 = client
            .put(
                StorageNamespace::Sql,
                b"\x00\x00\x00\x01\x00\x00\x00\x02",
                b"ZPT2-row".to_vec(),
            )
            .await
            .unwrap();
        assert!(lsn2 > lsn1);

        assert_eq!(
            client
                .get(StorageNamespace::Kv, b"session/1")
                .await
                .unwrap(),
            Some(b"EKV1-payload".to_vec())
        );
        assert_eq!(
            client
                .get(StorageNamespace::Sql, b"session/1")
                .await
                .unwrap(),
            None
        );

        // Multi-namespace atomic BATCH + SCAN_PREFIX + SCAN_RANGE + DELETE + FLUSH
        let batch_lsn = client
            .write_batch(vec![
                WriteOp::Put {
                    ns: StorageNamespace::Datastore,
                    key: b"part/001".to_vec(),
                    value: b"stripe-a".to_vec(),
                },
                WriteOp::Put {
                    ns: StorageNamespace::Datastore,
                    key: b"part/002".to_vec(),
                    value: b"stripe-b".to_vec(),
                },
                WriteOp::Put {
                    ns: StorageNamespace::Ledger,
                    key: b"blk/001".to_vec(),
                    value: b"cert-1".to_vec(),
                },
            ])
            .await
            .unwrap();
        assert!(batch_lsn > lsn2);

        let prefix_entries = client
            .scan_prefix(StorageNamespace::Datastore, b"part/", 10)
            .await
            .unwrap();
        assert_eq!(prefix_entries.len(), 2);
        assert_eq!(prefix_entries[0].key, b"part/001");
        assert_eq!(prefix_entries[0].value, b"stripe-a");
        assert_eq!(prefix_entries[1].key, b"part/002");
        assert_eq!(prefix_entries[1].value, b"stripe-b");

        let range_entries = client
            .scan_range(StorageNamespace::Datastore, b"part/001", b"part/002", 10)
            .await
            .unwrap();
        assert_eq!(range_entries.len(), 1);
        assert_eq!(range_entries[0].key, b"part/001");

        client
            .delete(StorageNamespace::Datastore, b"part/001")
            .await
            .unwrap();
        assert_eq!(
            client
                .get(StorageNamespace::Datastore, b"part/001")
                .await
                .unwrap(),
            None
        );

        let flushed = client.flush().await.unwrap();
        assert!(flushed >= batch_lsn);

        // Also verify `[be32 len][ZAP\0]` framing auto-detection over the same UDS listener.
        let mut be_stream = UnixStream::connect(&sock_path).await.unwrap();
        let req = encode_store_get_req(StorageNamespace::Ledger, b"blk/001").unwrap();
        be_stream
            .write_all(&(req.len() as u32).to_be_bytes())
            .await
            .unwrap();
        be_stream.write_all(&req).await.unwrap();
        be_stream.flush().await.unwrap();
        let raw_resp = read_be_store_frame(&mut be_stream).await.unwrap();
        let parsed = decode_store_response(&raw_resp).unwrap();
        assert_eq!(parsed.status, STORE_STATUS_OK);
        assert_eq!(parsed.body, b"cert-1");

        // Verify restricted NamespaceAcl fails closed on cross-namespace access.
        let sql_only_sock = dir.path().join("sql-only.sock");
        let sql_handle = UnifiedStorageUnixHandle::serve(
            Arc::clone(&service),
            sql_only_sock.clone(),
            NamespaceAcl::only(StorageNamespace::Sql),
        )
        .await
        .unwrap();
        let sql_client = ExternalZapDbClient::unix(sql_only_sock);
        assert!(matches!(
            sql_client.get(StorageNamespace::Ledger, b"blk/001").await,
            Err(StorageError::Forbidden(_))
        ));
        assert_eq!(
            sql_client
                .get(StorageNamespace::Sql, b"\x00\x00\x00\x01\x00\x00\x00\x02")
                .await
                .unwrap(),
            Some(b"ZPT2-row".to_vec())
        );

        sql_handle.stop().await;
        handle.stop().await;
        assert!(!sock_path.exists());
    }

    #[test]
    fn pubsub_opcodes_310_315_codec_and_bounds() {
        let sid = [0x12u8; 16];
        let cid = [0x34u8; 16];

        // 310 STREAM_APPEND
        let f_append = encode_stream_append_req(sid, b"event-payload").unwrap();
        assert!(is_unified_store_frame(&f_append));
        assert_eq!(
            decode_store_request(&f_append).unwrap(),
            StoreRequest::StreamAppend {
                stream_id: sid,
                payload: b"event-payload".to_vec(),
            }
        );

        // 311 STREAM_READ
        let f_read = encode_stream_read_req(sid, 42, 100).unwrap();
        assert!(is_unified_store_frame(&f_read));
        assert_eq!(
            decode_store_request(&f_read).unwrap(),
            StoreRequest::StreamRead {
                stream_id: sid,
                after_seq: 42,
                limit: 100,
            }
        );

        // 312 STREAM_ACK
        let f_ack = encode_stream_ack_req(sid, cid, 99).unwrap();
        assert!(is_unified_store_frame(&f_ack));
        assert_eq!(
            decode_store_request(&f_ack).unwrap(),
            StoreRequest::StreamAck {
                stream_id: sid,
                consumer_id: cid,
                seq: 99,
            }
        );

        // 313 STREAM_TRIM
        let f_trim = encode_stream_trim_req(sid, 50).unwrap();
        assert!(is_unified_store_frame(&f_trim));
        assert_eq!(
            decode_store_request(&f_trim).unwrap(),
            StoreRequest::StreamTrim {
                stream_id: sid,
                min_seq: 50,
            }
        );

        // 314 STREAM_INFO (with & without consumer_id)
        let f_info_none = encode_stream_info_req(sid, None).unwrap();
        assert_eq!(
            decode_store_request(&f_info_none).unwrap(),
            StoreRequest::StreamInfo {
                stream_id: sid,
                consumer_id: None,
            }
        );
        let f_info_some = encode_stream_info_req(sid, Some(cid)).unwrap();
        assert_eq!(
            decode_store_request(&f_info_some).unwrap(),
            StoreRequest::StreamInfo {
                stream_id: sid,
                consumer_id: Some(cid),
            }
        );

        // 315 STREAM_WAIT clamps timeout_ms at MAX_STREAM_WAIT_TIMEOUT_MS (30_000)
        let f_wait = encode_stream_wait_req(sid, 7, 16, 999_999).unwrap();
        assert!(is_unified_store_frame(&f_wait));
        assert_eq!(
            decode_store_request(&f_wait).unwrap(),
            StoreRequest::StreamWait {
                stream_id: sid,
                after_seq: 7,
                limit: 16,
                timeout_ms: MAX_STREAM_WAIT_TIMEOUT_MS,
            }
        );

        // Oversized payload rejected fail-closed
        let oversized = vec![0u8; MAX_STREAM_PAYLOAD_BYTES + 1];
        assert!(matches!(
            encode_stream_append_req(sid, &oversized),
            Err(StorageError::InvalidArgument(_))
        ));

        // Bad reserved bytes & bad has_consumer flag in STREAM_INFO rejected
        let mut bad_res = f_info_none.clone();
        bad_res[ZAP_STORE_HEADER_SIZE + 17] = 1;
        assert!(decode_store_request(&bad_res).is_err());

        let mut bad_flag = f_info_none.clone();
        bad_flag[ZAP_STORE_HEADER_SIZE + 16] = 2;
        assert!(decode_store_request(&bad_flag).is_err());

        // OOM guard on stream messages response
        let mut oom = vec![0u8; 8];
        oom[0..4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(decode_stream_messages(&oom).is_err());
    }

    #[tokio::test]
    async fn pubsub_group_commit_monotonic_seq_ack_trim_info_and_wait() {
        let mem = Arc::new(CountingMemBackend::new(Duration::from_millis(1)));
        let backend: Arc<dyn StorageBackend> = Arc::clone(&mem) as Arc<dyn StorageBackend>;
        let svc = Arc::new(UnifiedStorageService::new(
            Arc::new(EmbeddedZapDbEngine::new(backend)),
            GroupCommitConfig {
                max_queue_depth: 128,
                max_batch_ops: 64,
                max_batch_bytes: 1024 * 1024,
                linger: Duration::from_millis(10),
            },
            "embedded-test".into(),
        ));

        let sid = [0xAAu8; 16];
        let cid = [0xBBu8; 16];

        // Concurrent STREAM_APPENDs coalesce through GroupCommitQueue with strictly unique monotonic seqs
        let mut tasks = Vec::new();
        for i in 0..16u32 {
            let s = Arc::clone(&svc);
            tasks.push(tokio::spawn(async move {
                s.queue()
                    .stream_append(sid, format!("msg-{i:02}").into_bytes())
                    .await
            }));
        }
        let mut seqs = Vec::new();
        for t in tasks {
            let res = t.await.unwrap().expect("stream_append succeeded");
            assert!(res.lsn > 0);
            assert!(res.timestamp_ns > 0);
            seqs.push(res.seq);
        }
        seqs.sort_unstable();
        assert_eq!(seqs, (1u64..=16).collect::<Vec<_>>());

        // Bounded STREAM_READ
        let page = svc.queue().stream_read(sid, 0, 5).await.unwrap();
        assert_eq!(page.len(), 5);
        assert_eq!(
            page.iter().map(|m| m.seq).collect::<Vec<_>>(),
            vec![1, 2, 3, 4, 5]
        );

        // Monotonic STREAM_ACK (stale ACKs never regress)
        let a1 = svc.queue().stream_ack(sid, cid, 10).await.unwrap();
        assert_eq!(a1.ack_seq, 10);
        let a2 = svc.queue().stream_ack(sid, cid, 4).await.unwrap();
        assert_eq!(a2.ack_seq, 10);
        let a3 = svc.queue().stream_ack(sid, cid, 14).await.unwrap();
        assert_eq!(a3.ack_seq, 14);

        // STREAM_INFO
        let info = svc.queue().stream_info(sid, Some(cid)).await.unwrap();
        assert_eq!(
            info,
            StreamInfo {
                min_seq: 1,
                max_seq: 16,
                msg_count: 16,
                ack_seq: 14,
            }
        );

        // STREAM_TRIM deletes `< 12` and updates StreamMetaKey
        let trim = svc.queue().stream_trim(sid, 12).await.unwrap();
        assert_eq!(trim.deleted_count, 11);
        assert_eq!(trim.min_seq, 12);

        let info_after = svc.queue().stream_info(sid, Some(cid)).await.unwrap();
        assert_eq!(info_after.min_seq, 12);
        assert_eq!(info_after.max_seq, 16);
        assert_eq!(info_after.msg_count, 5);
        assert_eq!(info_after.ack_seq, 14);

        let remaining = svc.queue().stream_read(sid, 0, 100).await.unwrap();
        assert_eq!(
            remaining.iter().map(|m| m.seq).collect::<Vec<_>>(),
            vec![12, 13, 14, 15, 16]
        );

        // STREAM_WAIT wakes immediately when a concurrent STREAM_APPEND commits
        let writer_svc = Arc::clone(&svc);
        let writer = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(15)).await;
            writer_svc
                .queue()
                .stream_append(sid, b"live-wake".to_vec())
                .await
                .unwrap()
        });
        let waited = svc.queue().stream_wait(sid, 16, 10, 2_000).await.unwrap();
        assert_eq!(waited.len(), 1);
        assert_eq!(waited[0].seq, 17);
        assert_eq!(waited[0].payload, b"live-wake");
        assert_eq!(writer.await.unwrap().seq, 17);

        // Bounded timeout returns empty when no new message arrives
        let empty = svc.queue().stream_wait(sid, 17, 10, 20).await.unwrap();
        assert!(empty.is_empty());
    }

    #[tokio::test]
    async fn pubsub_follower_hzq2_watch_wakes_stream_wait() {
        let mem = Arc::new(CountingMemBackend::with_watch());
        let backend: Arc<dyn StorageBackend> = Arc::clone(&mem) as Arc<dyn StorageBackend>;
        let follower_svc = Arc::new(UnifiedStorageService::from_backend(Arc::clone(&backend)));

        // Give the spawned pubsub watcher task a tick to register on `backend.watch_with_range`.
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_millis(10)).await;

        let sid = [0x55u8; 16];
        let wait_svc = Arc::clone(&follower_svc);
        let waiter =
            tokio::spawn(async move { wait_svc.queue().stream_wait(sid, 0, 10, 2_000).await });

        tokio::time::sleep(Duration::from_millis(15)).await;

        // Simulate Quasar HZQ2 follower apply writing a replicated 0x05 StreamMsgKey
        // directly to the StorageBackend (bypassing follower's local GroupCommitQueue).
        let msg_key =
            encode_namespaced_key(StorageNamespace::PubSub, &encode_stream_msg_key(sid, 1))
                .unwrap();
        let meta_key =
            encode_namespaced_key(StorageNamespace::PubSub, &encode_stream_meta_key(sid)).unwrap();
        let (_, committed) = backend
            .commit_batch(vec![
                BatchOp::PutOrUpdate {
                    key: msg_key,
                    value: encode_stream_msg_value(now_unix_ns(), b"replicated-hzq2"),
                    expected_rev: None,
                    lease: 0,
                },
                BatchOp::PutOrUpdate {
                    key: meta_key,
                    value: StreamMeta {
                        latest_seq: 1,
                        min_seq: 1,
                    }
                    .encode_le()
                    .to_vec(),
                    expected_rev: None,
                    lease: 0,
                },
            ])
            .await
            .unwrap();
        assert!(committed);

        let msgs = waiter.await.unwrap().expect("follower stream_wait woke");
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].seq, 1);
        assert_eq!(msgs[0].payload, b"replicated-hzq2");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn pubsub_unix_socket_opcodes_310_315_and_acl() {
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("pubsub.sock");

        let backend: Arc<dyn StorageBackend> = Arc::new(CountingMemBackend::new(Duration::ZERO));
        let service = Arc::new(UnifiedStorageService::from_backend(backend));
        let handle = UnifiedStorageUnixHandle::serve(
            Arc::clone(&service),
            sock_path.clone(),
            NamespaceAcl::allow_all(),
        )
        .await
        .expect("bind pubsub unix socket");

        let client = ExternalZapDbClient::unix(sock_path.clone());
        let sid = [0x99u8; 16];
        let cid = [0x77u8; 16];

        let r1 = client.stream_append(sid, b"alpha").await.unwrap();
        let r2 = client.stream_append(sid, b"beta").await.unwrap();
        assert_eq!((r1.seq, r2.seq), (1, 2));

        let msgs = client.stream_read(sid, 0, 10).await.unwrap();
        assert_eq!(msgs.len(), 2);
        assert_eq!(msgs[0].payload, b"alpha");
        assert_eq!(msgs[1].payload, b"beta");

        let ack = client.stream_ack(sid, cid, 2).await.unwrap();
        assert_eq!(ack.ack_seq, 2);
        let stale_ack = client.stream_ack(sid, cid, 1).await.unwrap();
        assert_eq!(stale_ack.ack_seq, 2);

        let info = client.stream_info(sid, Some(cid)).await.unwrap();
        assert_eq!(info.min_seq, 1);
        assert_eq!(info.max_seq, 2);
        assert_eq!(info.msg_count, 2);
        assert_eq!(info.ack_seq, 2);

        let trim = client.stream_trim(sid, 2).await.unwrap();
        assert_eq!(trim.deleted_count, 1);
        assert_eq!(trim.min_seq, 2);

        let waited = client.stream_wait(sid, 1, 10, 100).await.unwrap();
        assert_eq!(waited.len(), 1);
        assert_eq!(waited[0].seq, 2);

        // Restricted ACL without PubSub fails closed on 310..=315
        let kv_only_sock = dir.path().join("kv-only.sock");
        let kv_handle = UnifiedStorageUnixHandle::serve(
            Arc::clone(&service),
            kv_only_sock.clone(),
            NamespaceAcl::only(StorageNamespace::Kv),
        )
        .await
        .unwrap();
        let kv_client = ExternalZapDbClient::unix(kv_only_sock);
        assert!(matches!(
            kv_client.stream_append(sid, b"blocked").await,
            Err(StorageError::Forbidden(_))
        ));
        assert!(matches!(
            kv_client.stream_read(sid, 0, 10).await,
            Err(StorageError::Forbidden(_))
        ));
        assert!(matches!(
            kv_client.stream_info(sid, None).await,
            Err(StorageError::Forbidden(_))
        ));

        kv_handle.stop().await;
        handle.stop().await;
    }
}

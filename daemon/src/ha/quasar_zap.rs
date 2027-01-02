// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Native Pure-PQ ZAP Quasar Coordination Service (`0x39`–`0x3D`) inside `hanzod`.
//!
//! Speaks the exact byte-for-byte binary wire contract of:
//! - Hanzo Datastore C++ `Coordination::QuasarClient` (`src/Common/QuasarWire.{h,cpp}`)
//! - `hanzoai/ha/quasar/client_zap.go` (`lux.network/zap` v1.2.14 framing)
//!
//! Backed directly by `hanzod`'s shared `QuasarBackend` + `QuasarTree` state machine
//! over fail-closed Pure-PQ mTLS 1.3 (`MLKEM1024` + FIPS 204 `ML-DSA-65`).

use crate::ha::backend::BackendError;
use crate::ha::quasar_tree::{
    Acl, CreateMode, QuasarTree, QuasarTreeError, QuasarTreeOp, QuasarTreeOpResult, WatchEventType,
    QuasarTreeStat, SESSION_PASSWORD_LEN,
};
use crate::ha::zap::configure_low_latency_tcp;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use blst::min_pk::SecretKey as BlsSecretKey;
use bytes::Bytes;
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65, Seed, Signature, SigningKey, VerifyingKey};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::server::WebPkiClientVerifier;
use rustls::{NamedGroup, ProtocolVersion, RootCertStore, ServerConfig, SignatureScheme};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock, RwLock as StdRwLock};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpSocket};
use tokio::sync::{mpsc, Mutex as AsyncMutex, Notify, Semaphore};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;

// ── Native Pipelined Pure-PQ ZAP Wire Constants (QuasarWire.h / client_zap.go) ──

pub const ZAP_OP_CLIENT_APPLY_BATCH: u16 = 0x39;
pub const ZAP_OP_CLIENT_READ_LINEARIZABLE: u16 = 0x3A;
pub const ZAP_OP_CLIENT_WATCH_SUBSCRIBE: u16 = 0x3B;
pub const ZAP_OP_CLIENT_WATCH_EVENT: u16 = 0x3C;
pub const ZAP_OP_CLIENT_APPLY_REPLY: u16 = 0x3D;

// Native binary Pure-PQ ZAP writer-lease RPCs (replaces legacy HTTP/JSON :9183 /v1/ha/leases).
pub const ZAP_OP_LEASE_GET: u16 = 0x40;
pub const ZAP_OP_LEASE_GET_RESP: u16 = 0x41;
pub const ZAP_OP_LEASE_CREATE: u16 = 0x42;
pub const ZAP_OP_LEASE_CREATE_RESP: u16 = 0x43;
pub const ZAP_OP_LEASE_CAS: u16 = 0x44;
pub const ZAP_OP_LEASE_CAS_RESP: u16 = 0x45;

// Quasar peer-to-peer consensus RPCs multiplexed onto `:9999` Pure-PQ mTLS 1.3
// (replaces retired `:2380` plaintext peer listener; direct `ZAP1` streams also demux here).
pub const ZAP_OP_QUASAR_PEER_RPC: u16 = 0x50;
pub const ZAP_OP_QUASAR_PEER_RPC_RESP: u16 = 0x51;

// RNS-inspired Pure-PQ cryptographic discovery & `.zt` / `.rns.zt` resolution (`0x55`–`0x56`).
pub const ZAP_OP_MESH_ANNOUNCE: u16 = 0x55;
pub const ZAP_OP_MESH_RESOLVE: u16 = 0x56;

pub const LEASE_ERR_OK: u8 = 0;
pub const LEASE_ERR_CONFLICT: u8 = 1;
pub const LEASE_ERR_STALE_EPOCH: u8 = 2;
pub const LEASE_ERR_INVALID_KEY: u8 = 3;
pub const LEASE_ERR_UNAVAILABLE: u8 = 4;
pub const LEASE_ERR_MALFORMED: u8 = 5;

pub const ZAP_WIRE_VERSION_2: u16 = 2;
pub const ZAP_HEADER_SIZE: usize = 16;
pub const ZAP_MAX_NODE_ID_LEN: usize = 60;
pub const ZAP_CORRELATED_HDR_SIZE: usize = 8;
pub const ZAP_REQ_FLAG_REQ: u32 = 1;
pub const ZAP_REQ_FLAG_RESP: u32 = 2;
pub const ZAP_MAX_FRAME_SIZE: usize = 64 * 1024 * 1024;
/// Chunk size for streaming framed writes over `tokio::io::split(TlsStream)` so
/// multi-MB `getChildren` responses never starve concurrent `ReadHalf` draining
/// or emit tiny 4-byte length-prefix TLS records.
pub const ZAP_WRITE_CHUNK_SIZE: usize = 64 * 1024;
/// Default per-chunk write-progress timeout before disconnecting a stalled peer.
pub const ZAP_DEFAULT_WRITE_TIMEOUT: Duration = Duration::from_secs(30);
/// Default per-connection outbound queue byte cap (128 MiB) before slow-consumer eviction.
pub const ZAP_DEFAULT_MAX_OUTBOUND_BYTES: usize = 128 * 1024 * 1024;
/// Default per-connection outbound queue frame cap before slow-consumer eviction.
pub const ZAP_DEFAULT_MAX_OUTBOUND_FRAMES: usize = 16_384;

/// Default Hanzo Network chain ID (`hanzo.network`).
pub const HANZO_NETWORK_CHAIN_ID: u32 = 36963;

/// Canonical TCP port for Pure-PQ ZAP Quasar (`:9999`, matching `ZAP_DEFAULT_PORT`).
pub const DEFAULT_QUASAR_ZAP_PORT: u16 = crate::zap_ws::ZAP_DEFAULT_PORT;

/// Default local Unix Domain Socket path for co-located Quasar ZAP clients
/// (`HANZO_QUASAR_UDS_PATH`). Bound automatically when its parent directory
/// (`/run/hanzo`) already exists and is writable by the current effective user.
pub const DEFAULT_QUASAR_ZAP_UDS_PATH: &str = "/run/hanzo/quasar.zap.sock";

/// Canonical Pure-PQ internal crypto suite identifier (`ML-KEM-1024 + ML-DSA-65`).
pub const CANONICAL_PQ_CRYPTO_SUITE: &str = "mlkem1024-mldsa65";
/// Canonical Pure-PQ key encapsulation mechanism.
pub const CANONICAL_PQ_KEM: &str = "ML-KEM-1024";
/// Canonical Pure-PQ certificate & quorum signature algorithm.
pub const CANONICAL_PQ_SIG: &str = "ML-DSA-65";

/// Canonical FIPS 204 ML-DSA-65 context string matching `PurePQTLS.h::QUASAR_FIPS_MLDSA_CONTEXT`
/// and `hanzoai/ha/quasar/quasar.go::quasarFIPSContext`.
pub const QUASAR_FIPS_MLDSA_CONTEXT: &[u8] = b"Hanzo/HA/Quasar/v1";

const BLS_QUASAR_DST: &[u8] = b"HANZO_HA_QUASAR_BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";

// LP-0400 / QuasarTree OpNum values (Coordination::OpNum)
pub const OP_CLOSE: i32 = -11;
pub const OP_ERROR: i32 = -1;
pub const OP_CREATE: i32 = 1;
pub const OP_REMOVE: i32 = 2;
pub const OP_EXISTS: i32 = 3;
pub const OP_GET: i32 = 4;
pub const OP_SET: i32 = 5;
pub const OP_GET_ACL: i32 = 6;
pub const OP_SET_ACL: i32 = 7;
pub const OP_SIMPLE_LIST: i32 = 8;
pub const OP_SYNC: i32 = 9;
pub const OP_LIST: i32 = 12;
pub const OP_CHECK: i32 = 13;
pub const OP_MULTI: i32 = 14;
pub const OP_CREATE2: i32 = 15;
pub const OP_CREATE_CONTAINER: i32 = 19;
pub const OP_CREATE_TTL: i32 = 21;
pub const OP_MULTI_READ: i32 = 22;
pub const OP_FILTERED_LIST: i32 = 500;
pub const OP_CHECK_NOT_EXISTS: i32 = 501;
pub const OP_CREATE_IF_NOT_EXISTS: i32 = 502;
pub const OP_REMOVE_RECURSIVE: i32 = 503;
pub const OP_CHECK_STAT: i32 = 504;
pub const OP_TRY_REMOVE: i32 = 505;
pub const OP_FILTERED_LIST_WITH_STATS_AND_DATA: i32 = 506;
pub const OP_LIST_RECURSIVE: i32 = 507;
pub const OP_LIST_WITH_OPTIONS: i32 = 508;

// LP-0400 / QuasarTree Error codes (Coordination::Error)
pub const ZOK: i32 = 0;
pub const ZSYSTEMERROR: i32 = -1;
pub const ZRUNTIMEINCONSISTENCY: i32 = -2;
pub const ZCONNECTIONLOSS: i32 = -4;
pub const ZMARSHALLINGERROR: i32 = -5;
pub const ZUNIMPLEMENTED: i32 = -6;
pub const ZBADARGUMENTS: i32 = -8;
pub const ZNONODE: i32 = -101;
pub const ZNOAUTH: i32 = -102;
pub const ZBADVERSION: i32 = -103;
pub const ZNOCHILDRENFOREPHEMERALS: i32 = -108;
pub const ZNODEEXISTS: i32 = -110;
pub const ZNOTEMPTY: i32 = -111;
pub const ZSESSIONEXPIRED: i32 = -112;
pub const ZINVALIDACL: i32 = -114;
pub const ZAUTHFAILED: i32 = -115;

// ── Wire Data Types (1-to-1 with QuasarWire.h & client_zap.go) ──────────────────

/// Dual-layer post-quantum finality certificate matching `Coordination::QuasarCert`
/// and `quasar.QuasarCert`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuasarCert {
    pub chain_id: u32,
    pub epoch: u64,
    pub height: u64,
    pub prev_hash: [u8; 32],
    pub value_hash: [u8; 32],
    pub finality_digest: Vec<u8>,
    pub aggregate_bls: Vec<u8>,
    /// Deterministic lexicographically sorted map: validator `node_id` -> FIPS 204 ML-DSA-65 sig.
    pub mldsa_sigs: BTreeMap<String, Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuasarResult {
    pub data: Vec<u8>,
    pub err: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuasarFinalizedAck {
    pub ok: bool,
    pub height: u64,
    pub err: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuasarApplyResponse {
    pub req_id: u64,
    pub ok: bool,
    pub err: String,
    pub epoch: u64,
    pub height: u64,
    pub state_hash: [u8; 32],
    pub results: Vec<QuasarResult>,
    pub cert: Option<QuasarCert>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuasarReadResponse {
    pub ok: bool,
    pub err: String,
    pub epoch: u64,
    pub height: u64,
    pub state_hash: [u8; 32],
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuasarWatchEvent {
    pub epoch: u64,
    pub height: u64,
    pub state_hash: [u8; 32],
    pub payload: Vec<u8>,
}

// ── lux.network/zap v1.2.14 Little-Endian Binary Framing Codecs ──────────────────

pub fn encode_zap_node_id_handshake(node_id: &str) -> Vec<u8> {
    let bytes = node_id.as_bytes();
    let n = bytes.len().min(ZAP_MAX_NODE_ID_LEN);
    let mut buf = vec![0u8; ZAP_HEADER_SIZE + 64];
    buf[0..4].copy_from_slice(b"ZAP\0");
    buf[4..6].copy_from_slice(&ZAP_WIRE_VERSION_2.to_le_bytes());
    buf[6..8].copy_from_slice(&0u16.to_le_bytes());
    let total_len = buf.len() as u32;
    buf[8..12].copy_from_slice(&(ZAP_HEADER_SIZE as u32).to_le_bytes());
    buf[12..16].copy_from_slice(&total_len.to_le_bytes());
    if n > 0 {
        buf[ZAP_HEADER_SIZE..ZAP_HEADER_SIZE + n].copy_from_slice(&bytes[..n]);
    }
    buf[ZAP_HEADER_SIZE + ZAP_MAX_NODE_ID_LEN..ZAP_HEADER_SIZE + 64]
        .copy_from_slice(&(n as u32).to_le_bytes());
    buf
}

pub fn decode_zap_node_id_handshake(raw: &[u8]) -> Option<String> {
    if raw.len() < ZAP_HEADER_SIZE + 64 {
        return None;
    }
    if &raw[0..4] != b"ZAP\0" {
        return None;
    }
    let ver = u16::from_le_bytes([raw[4], raw[5]]);
    if ver != 1 && ver != ZAP_WIRE_VERSION_2 {
        return None;
    }
    let root_off = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]) as usize;
    let total_sz = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]) as usize;
    if total_sz < ZAP_HEADER_SIZE || total_sz > raw.len() || root_off.saturating_add(64) > total_sz {
        return None;
    }
    let len_off = root_off + ZAP_MAX_NODE_ID_LEN;
    let id_len = u32::from_le_bytes([
        raw[len_off],
        raw[len_off + 1],
        raw[len_off + 2],
        raw[len_off + 3],
    ]) as usize;
    if id_len == 0 || id_len > ZAP_MAX_NODE_ID_LEN {
        return None;
    }
    Some(String::from_utf8_lossy(&raw[root_off..root_off + id_len]).into_owned())
}

pub fn encode_zap_raw(op: u16, payload: &[u8]) -> Vec<u8> {
    let total = ZAP_HEADER_SIZE + 8 + payload.len();
    let mut buf = vec![0u8; total];
    buf[0..4].copy_from_slice(b"ZAP\0");
    buf[4..6].copy_from_slice(&ZAP_WIRE_VERSION_2.to_le_bytes());
    buf[6..8].copy_from_slice(&(op << 8).to_le_bytes());
    buf[8..12].copy_from_slice(&(ZAP_HEADER_SIZE as u32).to_le_bytes());
    buf[12..16].copy_from_slice(&(total as u32).to_le_bytes());
    if !payload.is_empty() {
        buf[ZAP_HEADER_SIZE..ZAP_HEADER_SIZE + 4].copy_from_slice(&8u32.to_le_bytes());
        buf[ZAP_HEADER_SIZE + 4..ZAP_HEADER_SIZE + 8]
            .copy_from_slice(&(payload.len() as u32).to_le_bytes());
        buf[ZAP_HEADER_SIZE + 8..].copy_from_slice(payload);
    }
    buf
}

/// Encodes a `lux.network/zap` v2 frame directly into ONE allocation by letting
/// `write_payload` append payload bytes in-place and then patching total size and root slot.
pub(crate) fn encode_zap_raw_with(
    op: u16,
    payload_cap: usize,
    write_payload: impl FnOnce(&mut Vec<u8>),
) -> Vec<u8> {
    let hdr_len = ZAP_HEADER_SIZE + 8;
    let mut out = Vec::with_capacity(hdr_len + payload_cap);
    out.extend_from_slice(b"ZAP\0");
    out.extend_from_slice(&ZAP_WIRE_VERSION_2.to_le_bytes());
    out.extend_from_slice(&(op << 8).to_le_bytes());
    out.extend_from_slice(&(ZAP_HEADER_SIZE as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // total patched below
    out.extend_from_slice(&[0u8; 8]); // root slot patched below
    write_payload(&mut out);
    let payload_len = out.len() - hdr_len;
    let total = (ZAP_HEADER_SIZE + 8 + payload_len) as u32;
    out[12..16].copy_from_slice(&total.to_le_bytes());
    if payload_len > 0 {
        out[ZAP_HEADER_SIZE..ZAP_HEADER_SIZE + 4].copy_from_slice(&8u32.to_le_bytes());
        out[ZAP_HEADER_SIZE + 4..ZAP_HEADER_SIZE + 8]
            .copy_from_slice(&(payload_len as u32).to_le_bytes());
    }
    out
}

/// Zero-copy decode of a `lux.network/zap` v1/v2 frame into `(op, payload_slice)`.
pub fn decode_zap_raw_view(raw: &[u8]) -> Option<(u16, &[u8])> {
    if raw.len() < ZAP_HEADER_SIZE + 8 {
        return None;
    }
    if &raw[0..4] != b"ZAP\0" {
        return None;
    }
    let ver = u16::from_le_bytes([raw[4], raw[5]]);
    if ver != 1 && ver != ZAP_WIRE_VERSION_2 {
        return None;
    }
    let flags = u16::from_le_bytes([raw[6], raw[7]]);
    let root_off = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]) as usize;
    let total_sz = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]) as usize;
    if total_sz < ZAP_HEADER_SIZE + 8
        || total_sz > raw.len()
        || root_off.saturating_add(8) > total_sz
    {
        return None;
    }
    let op = flags >> 8;
    let rel_off = i32::from_le_bytes([
        raw[root_off],
        raw[root_off + 1],
        raw[root_off + 2],
        raw[root_off + 3],
    ]) as i64;
    let len = u32::from_le_bytes([
        raw[root_off + 4],
        raw[root_off + 5],
        raw[root_off + 6],
        raw[root_off + 7],
    ]) as usize;
    if len == 0 {
        return Some((op, &[]));
    }
    let data_pos = (root_off as i64).checked_add(rel_off)?;
    if data_pos < ZAP_HEADER_SIZE as i64 {
        return None;
    }
    let start = data_pos as usize;
    let end = start.checked_add(len)?;
    if end > total_sz {
        return None;
    }
    Some((op, &raw[start..end]))
}

#[allow(dead_code)]
pub fn decode_zap_raw(raw: &[u8]) -> Option<(u16, Vec<u8>)> {
    let (op, slice) = decode_zap_raw_view(raw)?;
    Some((op, slice.to_vec()))
}

/// Encodes `[corr_id:4][flag:4][ZAP hdr:16][root slot:8][payload]` in ONE single
/// heap allocation (eliminating two intermediate Vec allocations + payload copies).
pub fn encode_correlated_zap_raw(corr_id: u32, flag: u32, op: u16, payload: &[u8]) -> Vec<u8> {
    let zap_total = ZAP_HEADER_SIZE + 8 + payload.len();
    let mut out = Vec::with_capacity(ZAP_CORRELATED_HDR_SIZE + zap_total);
    out.extend_from_slice(&corr_id.to_le_bytes());
    out.extend_from_slice(&flag.to_le_bytes());
    out.extend_from_slice(b"ZAP\0");
    out.extend_from_slice(&ZAP_WIRE_VERSION_2.to_le_bytes());
    out.extend_from_slice(&(op << 8).to_le_bytes());
    out.extend_from_slice(&(ZAP_HEADER_SIZE as u32).to_le_bytes());
    out.extend_from_slice(&(zap_total as u32).to_le_bytes());
    if !payload.is_empty() {
        out.extend_from_slice(&8u32.to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(payload);
    } else {
        out.extend_from_slice(&[0u8; 8]);
    }
    out
}

/// Encodes a correlated ZAP v2 frame directly into ONE buffer by letting `write_payload`
/// append payload bytes in-place and then patching the ZAP total size and root slot.
pub(crate) fn encode_correlated_zap_raw_with(
    corr_id: u32,
    flag: u32,
    op: u16,
    payload_cap: usize,
    write_payload: impl FnOnce(&mut Vec<u8>),
) -> Vec<u8> {
    let hdr_len = ZAP_CORRELATED_HDR_SIZE + ZAP_HEADER_SIZE + 8;
    let mut out = Vec::with_capacity(hdr_len + payload_cap);
    out.extend_from_slice(&corr_id.to_le_bytes());
    out.extend_from_slice(&flag.to_le_bytes());
    out.extend_from_slice(b"ZAP\0");
    out.extend_from_slice(&ZAP_WIRE_VERSION_2.to_le_bytes());
    out.extend_from_slice(&(op << 8).to_le_bytes());
    out.extend_from_slice(&(ZAP_HEADER_SIZE as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // patched below
    out.extend_from_slice(&[0u8; 8]); // root slot patched below
    write_payload(&mut out);
    let payload_len = out.len() - hdr_len;
    let zap_total = (ZAP_HEADER_SIZE + 8 + payload_len) as u32;
    let zap_off = ZAP_CORRELATED_HDR_SIZE;
    out[zap_off + 12..zap_off + 16].copy_from_slice(&zap_total.to_le_bytes());
    if payload_len > 0 {
        out[zap_off + ZAP_HEADER_SIZE..zap_off + ZAP_HEADER_SIZE + 4]
            .copy_from_slice(&8u32.to_le_bytes());
        out[zap_off + ZAP_HEADER_SIZE + 4..zap_off + ZAP_HEADER_SIZE + 8]
            .copy_from_slice(&(payload_len as u32).to_le_bytes());
    }
    out
}

pub fn wrap_zap_correlated(corr_id: u32, flag: u32, zap_msg: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(ZAP_CORRELATED_HDR_SIZE + zap_msg.len());
    out.extend_from_slice(&corr_id.to_le_bytes());
    out.extend_from_slice(&flag.to_le_bytes());
    out.extend_from_slice(zap_msg);
    out
}

pub fn unwrap_zap_correlated(frame: &[u8]) -> Option<(u32, u32, &[u8])> {
    if frame.len() < ZAP_CORRELATED_HDR_SIZE + ZAP_HEADER_SIZE {
        return None;
    }
    let flag = u32::from_le_bytes([frame[4], frame[5], frame[6], frame[7]]);
    if flag != ZAP_REQ_FLAG_REQ && flag != ZAP_REQ_FLAG_RESP {
        return None;
    }
    if &frame[8..12] != b"ZAP\0" {
        return None;
    }
    let corr_id = u32::from_le_bytes([frame[0], frame[1], frame[2], frame[3]]);
    Some((corr_id, flag, &frame[ZAP_CORRELATED_HDR_SIZE..]))
}

// ── Big-Endian Quasar RPC Payload Codecs (1-to-1 with QuasarWire.cpp) ───────────

struct BinReaderBe<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> BinReaderBe<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn read_u8(&mut self) -> Option<u8> {
        let v = *self.buf.get(self.pos)?;
        self.pos += 1;
        Some(v)
    }

    fn read_bool(&mut self) -> Option<bool> {
        Some(self.read_u8()? != 0)
    }

    fn read_u32(&mut self) -> Option<u32> {
        let slice = self.buf.get(self.pos..self.pos + 4)?;
        self.pos += 4;
        Some(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
    }

    fn read_u64(&mut self) -> Option<u64> {
        let slice = self.buf.get(self.pos..self.pos + 8)?;
        self.pos += 8;
        Some(u64::from_be_bytes([
            slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
        ]))
    }

    fn read_hash32(&mut self) -> Option<[u8; 32]> {
        let slice = self.buf.get(self.pos..self.pos + 32)?;
        self.pos += 32;
        let mut out = [0u8; 32];
        out.copy_from_slice(slice);
        Some(out)
    }

    fn read_bytes(&mut self) -> Option<Vec<u8>> {
        let n = self.read_u32()? as usize;
        if n > ZAP_MAX_FRAME_SIZE {
            return None;
        }
        let slice = self.buf.get(self.pos..self.pos.checked_add(n)?)?;
        self.pos += n;
        Some(slice.to_vec())
    }

    fn read_string(&mut self) -> Option<String> {
        let b = self.read_bytes()?;
        Some(String::from_utf8_lossy(&b).into_owned())
    }
}

fn append_bytes_be(dst: &mut Vec<u8>, b: &[u8]) {
    dst.extend_from_slice(&(b.len() as u32).to_be_bytes());
    dst.extend_from_slice(b);
}

fn append_string_be(dst: &mut Vec<u8>, s: &str) {
    append_bytes_be(dst, s.as_bytes());
}

pub fn append_quasar_cert(dst: &mut Vec<u8>, cert: &QuasarCert) {
    dst.extend_from_slice(&cert.chain_id.to_be_bytes());
    dst.extend_from_slice(&cert.epoch.to_be_bytes());
    dst.extend_from_slice(&cert.height.to_be_bytes());
    dst.extend_from_slice(&cert.prev_hash);
    dst.extend_from_slice(&cert.value_hash);
    append_bytes_be(dst, &cert.finality_digest);
    append_bytes_be(dst, &cert.aggregate_bls);
    dst.extend_from_slice(&(cert.mldsa_sigs.len() as u32).to_be_bytes());
    // BTreeMap iterates in ascending lexicographical order (matches Go sort.Strings & C++ std::map).
    for (id, sig) in &cert.mldsa_sigs {
        append_string_be(dst, id);
        append_bytes_be(dst, sig);
    }
}

fn read_quasar_cert_from(r: &mut BinReaderBe<'_>) -> Option<QuasarCert> {
    let chain_id = r.read_u32()?;
    let epoch = r.read_u64()?;
    let height = r.read_u64()?;
    let prev_hash = r.read_hash32()?;
    let value_hash = r.read_hash32()?;
    let finality_digest = r.read_bytes()?;
    let aggregate_bls = r.read_bytes()?;
    let n = r.read_u32()?;
    if n > 1024 {
        return None;
    }
    let mut mldsa_sigs = BTreeMap::new();
    for _ in 0..n {
        let id = r.read_string()?;
        let sig = r.read_bytes()?;
        mldsa_sigs.insert(id, sig);
    }
    Some(QuasarCert {
        chain_id,
        epoch,
        height,
        prev_hash,
        value_hash,
        finality_digest,
        aggregate_bls,
        mldsa_sigs,
    })
}

pub fn decode_quasar_cert(raw: &[u8]) -> Option<QuasarCert> {
    let mut r = BinReaderBe::new(raw);
    read_quasar_cert_from(&mut r)
}

pub fn encode_quasar_apply_req(req_id: u64, include_cert: bool, payloads: &[Vec<u8>]) -> Vec<u8> {
    let total: usize = 16 + payloads.iter().map(|p| 4 + p.len()).sum::<usize>();
    let mut dst = Vec::with_capacity(total);
    dst.extend_from_slice(&req_id.to_be_bytes());
    dst.push(u8::from(include_cert));
    dst.extend_from_slice(&(payloads.len() as u32).to_be_bytes());
    for p in payloads {
        append_bytes_be(&mut dst, p);
    }
    dst
}

pub fn decode_quasar_apply_req(raw: &[u8]) -> Option<(u64, bool, Vec<Vec<u8>>)> {
    let mut r = BinReaderBe::new(raw);
    let req_id = r.read_u64()?;
    let include_cert = r.read_bool()?;
    let n = r.read_u32()?;
    if n > 65536 {
        return None;
    }
    let mut payloads = Vec::with_capacity(n as usize);
    for _ in 0..n {
        payloads.push(r.read_bytes()?);
    }
    Some((req_id, include_cert, payloads))
}

fn quasar_apply_resp_est_len(resp: &QuasarApplyResponse) -> usize {
    let mut cap = 68 + resp.err.len();
    for res in &resp.results {
        cap += 8 + res.data.len() + res.err.len();
    }
    if let Some(cert) = &resp.cert {
        cap += 96
            + cert.finality_digest.len()
            + cert.aggregate_bls.len()
            + cert
                .mldsa_sigs
                .iter()
                .map(|(k, v)| 8 + k.len() + v.len())
                .sum::<usize>();
    }
    cap
}

fn append_quasar_apply_resp(dst: &mut Vec<u8>, resp: &QuasarApplyResponse) {
    dst.extend_from_slice(&resp.req_id.to_be_bytes());
    dst.push(u8::from(resp.ok));
    append_string_be(dst, &resp.err);
    dst.extend_from_slice(&resp.epoch.to_be_bytes());
    dst.extend_from_slice(&resp.height.to_be_bytes());
    dst.extend_from_slice(&resp.state_hash);
    dst.extend_from_slice(&(resp.results.len() as u32).to_be_bytes());
    for res in &resp.results {
        append_bytes_be(dst, &res.data);
        append_string_be(dst, &res.err);
    }
    dst.push(u8::from(resp.cert.is_some()));
    if let Some(cert) = &resp.cert {
        append_quasar_cert(dst, cert);
    }
}

pub fn encode_quasar_apply_resp(resp: &QuasarApplyResponse) -> Vec<u8> {
    let mut dst = Vec::with_capacity(quasar_apply_resp_est_len(resp));
    append_quasar_apply_resp(&mut dst, resp);
    dst
}

pub fn decode_quasar_apply_resp(raw: &[u8]) -> Option<QuasarApplyResponse> {
    let mut r = BinReaderBe::new(raw);
    let req_id = r.read_u64()?;
    let ok = r.read_bool()?;
    let err = r.read_string()?;
    let epoch = r.read_u64()?;
    let height = r.read_u64()?;
    let state_hash = r.read_hash32()?;
    let rn = r.read_u32()?;
    if rn > 65536 {
        return None;
    }
    let mut results = Vec::with_capacity(rn as usize);
    for _ in 0..rn {
        let data = r.read_bytes()?;
        let rerr = r.read_string()?;
        results.push(QuasarResult { data, err: rerr });
    }
    let has_cert = r.read_bool()?;
    let cert = if has_cert {
        Some(read_quasar_cert_from(&mut r)?)
    } else {
        None
    };
    Some(QuasarApplyResponse {
        req_id,
        ok,
        err,
        epoch,
        height,
        state_hash,
        results,
        cert,
    })
}

fn append_quasar_read_resp(dst: &mut Vec<u8>, resp: &QuasarReadResponse) {
    dst.push(u8::from(resp.ok));
    append_string_be(dst, &resp.err);
    dst.extend_from_slice(&resp.epoch.to_be_bytes());
    dst.extend_from_slice(&resp.height.to_be_bytes());
    dst.extend_from_slice(&resp.state_hash);
    append_bytes_be(dst, &resp.data);
}

pub fn encode_quasar_read_resp(resp: &QuasarReadResponse) -> Vec<u8> {
    let mut dst = Vec::with_capacity(64 + resp.err.len() + resp.data.len());
    append_quasar_read_resp(&mut dst, resp);
    dst
}

pub fn decode_quasar_read_resp(raw: &[u8]) -> Option<QuasarReadResponse> {
    let mut r = BinReaderBe::new(raw);
    Some(QuasarReadResponse {
        ok: r.read_bool()?,
        err: r.read_string()?,
        epoch: r.read_u64()?,
        height: r.read_u64()?,
        state_hash: r.read_hash32()?,
        data: r.read_bytes()?,
    })
}

/// Byte offset of `[epoch:8][height:8][state_hash:32]` inside a correlated `0x3A`
/// `QuasarReadResponse` frame where `ok == true` and `err == ""`.
/// Layout: `[corr_id:4][flag:4][ZAP hdr:16][root_rel:4][payload_len:4][ok:1][err_len:4]`.
const READ_RESP_OK_STAMP_OFFSET: usize = ZAP_CORRELATED_HDR_SIZE + ZAP_HEADER_SIZE + 8 + 1 + 4;

/// Builds a correlated `0x3A` `ok=true` `QuasarReadResponse` frame with placeholder
/// `(epoch=0, height=0, state_hash=[0; 32])` in ONE single allocation BEFORE acquiring
/// `QuasarChainTracker`'s mutex so multi-megabyte responses (e.g. listing 10k+ parts)
/// never copy bytes under the lock or perform 3x intermediate copies.
/// Call [`patch_read_resp_stamp`] under the tracker lock right before send.
fn build_ok_read_resp_frame(corr_id: u32, data: Vec<u8>) -> Vec<u8> {
    encode_correlated_zap_raw_with(
        corr_id,
        ZAP_REQ_FLAG_RESP,
        ZAP_OP_CLIENT_READ_LINEARIZABLE,
        1 + 4 + 8 + 8 + 32 + 4 + data.len(),
        |dst| {
            dst.push(1u8); // ok = true
            dst.extend_from_slice(&0u32.to_be_bytes()); // err = ""
            dst.extend_from_slice(&[0u8; 48]); // epoch(8) + height(8) + state_hash(32)
            append_bytes_be(dst, &data);
        },
    )
}

fn patch_read_resp_stamp(frame: &mut [u8], epoch: u64, height: u64, state_hash: &[u8; 32]) {
    let off = READ_RESP_OK_STAMP_OFFSET;
    debug_assert!(frame.len() >= off + 48);
    frame[off..off + 8].copy_from_slice(&epoch.to_be_bytes());
    frame[off + 8..off + 16].copy_from_slice(&height.to_be_bytes());
    frame[off + 16..off + 48].copy_from_slice(state_hash);
}

fn append_quasar_finalized_ack(dst: &mut Vec<u8>, ack: &QuasarFinalizedAck) {
    dst.push(u8::from(ack.ok));
    dst.extend_from_slice(&ack.height.to_be_bytes());
    append_string_be(dst, &ack.err);
}

pub fn encode_quasar_finalized_ack(ack: &QuasarFinalizedAck) -> Vec<u8> {
    let mut dst = Vec::with_capacity(16 + ack.err.len());
    append_quasar_finalized_ack(&mut dst, ack);
    dst
}

pub fn decode_quasar_finalized_ack(raw: &[u8]) -> Option<QuasarFinalizedAck> {
    let mut r = BinReaderBe::new(raw);
    Some(QuasarFinalizedAck {
        ok: r.read_bool()?,
        height: r.read_u64()?,
        err: r.read_string()?,
    })
}

pub fn encode_quasar_watch_event(ev: &QuasarWatchEvent) -> Vec<u8> {
    let mut dst = Vec::with_capacity(56 + ev.payload.len());
    dst.extend_from_slice(&ev.epoch.to_be_bytes());
    dst.extend_from_slice(&ev.height.to_be_bytes());
    dst.extend_from_slice(&ev.state_hash);
    append_bytes_be(&mut dst, &ev.payload);
    dst
}

pub fn decode_quasar_watch_event(raw: &[u8]) -> Option<QuasarWatchEvent> {
    let mut r = BinReaderBe::new(raw);
    Some(QuasarWatchEvent {
        epoch: r.read_u64()?,
        height: r.read_u64()?,
        state_hash: r.read_hash32()?,
        payload: r.read_bytes()?,
    })
}

// ── FIPS 204 ML-DSA-65 + BLS12-381 QuasarCert Signing & Verification ────────────

/// Validator cryptographic signer producing dual-layer BLS12-381 + FIPS 204 ML-DSA-65
/// signatures for `QuasarCert`. Caches pre-expanded ML-DSA-65 and BLS12-381 signing keys
/// so every certified commit avoids repeated SHAKE256 + NTT matrix expansion.
#[derive(Clone)]
pub struct QuasarValidatorSigner {
    pub node_id: String,
    bls_sk: Arc<BlsSecretKey>,
    mldsa_sk: Arc<SigningKey<MlDsa65>>,
    mldsa_pub_raw: Vec<u8>,
}

impl std::fmt::Debug for QuasarValidatorSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuasarValidatorSigner")
            .field("node_id", &self.node_id)
            .field("mldsa_pub_len", &self.mldsa_pub_raw.len())
            .finish()
    }
}

impl QuasarValidatorSigner {
    /// Deterministically derives a BLS12-381 + FIPS 204 ML-DSA-65 validator signer from
    /// `(cluster_seed, node_id)` with domain separation.
    pub fn derive(cluster_seed: &[u8], node_id: &str) -> Result<Self, String> {
        if cluster_seed.is_empty() || node_id.is_empty() {
            return Err("quasar-zap: cluster_seed and node_id must be non-empty".into());
        }
        let mut bls_h = Sha256::new();
        bls_h.update(b"hanzo/quasar/bls/v1:");
        bls_h.update(node_id.as_bytes());
        bls_h.update(b":");
        bls_h.update(cluster_seed);
        let bls_ikm: [u8; 32] = bls_h.finalize().into();
        let bls_sk = BlsSecretKey::key_gen(&bls_ikm, &[])
            .map_err(|e| format!("quasar-zap: BLS key_gen failed: {e:?}"))?;

        let mut ml_h = Sha256::new();
        ml_h.update(b"hanzo/quasar/mldsa65/v1:");
        ml_h.update(node_id.as_bytes());
        ml_h.update(b":");
        ml_h.update(cluster_seed);
        let mldsa_seed: [u8; 32] = ml_h.finalize().into();
        let sk = SigningKey::<MlDsa65>::from_seed(&Seed::from(mldsa_seed));
        let vk = sk.expanded_key().verifying_key();
        let mldsa_pub_raw = vk.encode().as_slice().to_vec();

        Ok(Self {
            node_id: node_id.to_string(),
            bls_sk: Arc::new(bls_sk),
            mldsa_sk: Arc::new(sk),
            mldsa_pub_raw,
        })
    }

    pub fn mldsa_public_key_raw(&self) -> &[u8] {
        &self.mldsa_pub_raw
    }

    pub fn mldsa_public_key_hex(&self) -> String {
        hex::encode(&self.mldsa_pub_raw)
    }

    pub fn mldsa_signing_key(&self) -> Arc<SigningKey<MlDsa65>> {
        Arc::clone(&self.mldsa_sk)
    }

    pub fn sign_mldsa65(&self, message: &[u8]) -> Result<Vec<u8>, String> {
        let sig = self
            .mldsa_sk
            .expanded_key()
            .sign_deterministic(message, QUASAR_FIPS_MLDSA_CONTEXT)
            .map_err(|_| "quasar-zap: ML-DSA-65 signing failed".to_string())?;
        Ok(sig.encode().as_slice().to_vec())
    }

    pub fn sign_bls(&self, message: &[u8]) -> Result<Vec<u8>, String> {
        Ok(self.sign_bls_raw(message).compress().to_vec())
    }

    #[inline]
    pub(crate) fn sign_bls_raw(&self, message: &[u8]) -> blst::min_pk::Signature {
        self.bls_sk.sign(message, BLS_QUASAR_DST, &[])
    }
}

/// Bounded process-wide cache of expanded FIPS 204 ML-DSA-65 `VerifyingKey`s keyed by
/// `SHA-256(pubkey_raw)`. Avoids repeating the 6x5 SHAKE128 `A_hat` matrix expansion +
/// `tr` hash on every certificate verification for steady-state validator sets.
fn cached_mldsa65_verifying_key(pubkey_raw: &[u8]) -> Option<Arc<VerifyingKey<MlDsa65>>> {
    static CACHE: OnceLock<StdMutex<HashMap<[u8; 32], Arc<VerifyingKey<MlDsa65>>>>> =
        OnceLock::new();
    let cache = CACHE.get_or_init(|| StdMutex::new(HashMap::with_capacity(16)));
    let digest: [u8; 32] = Sha256::digest(pubkey_raw).into();
    if let Some(vk) = cache.lock().unwrap().get(&digest) {
        return Some(Arc::clone(vk));
    }
    let vk_enc = EncodedVerifyingKey::<MlDsa65>::try_from(pubkey_raw).ok()?;
    let vk = Arc::new(VerifyingKey::<MlDsa65>::decode(&vk_enc));
    let mut g = cache.lock().unwrap();
    if g.len() >= 64 {
        g.clear();
    }
    g.insert(digest, Arc::clone(&vk));
    Some(vk)
}

/// Verifies a raw 1952-byte FIPS 204 ML-DSA-65 public key & 3309-byte signature with context.
pub fn verify_mldsa65_signature(
    pubkey_raw: &[u8],
    message: &[u8],
    signature_raw: &[u8],
    fips_context: &[u8],
) -> bool {
    let Some(vk) = cached_mldsa65_verifying_key(pubkey_raw) else {
        return false;
    };
    let Ok(sig_enc) = EncodedSignature::<MlDsa65>::try_from(signature_raw) else {
        return false;
    };
    let Some(sig) = Signature::<MlDsa65>::decode(&sig_enc) else {
        return false;
    };
    vk.verify_with_context(message, fips_context, &sig)
}

/// Verifies a `QuasarCert`'s epoch/height binding, finality digest, quorum threshold, and
/// FIPS 204 ML-DSA-65 validator signatures (matching `QuasarWire.cpp::verifyQuasarCert`).
pub fn verify_quasar_cert(
    cert: &QuasarCert,
    expected_epoch: u64,
    expected_height: u64,
    quorum_threshold: u32,
    validator_mldsa_pubkeys: &BTreeMap<String, Vec<u8>>,
) -> Result<(), String> {
    if cert.epoch != expected_epoch {
        return Err("QuasarCert epoch mismatch".into());
    }
    if cert.height != expected_height {
        return Err("QuasarCert height mismatch".into());
    }
    if cert.finality_digest.is_empty() {
        return Err("QuasarCert missing finality_digest".into());
    }
    let required = quorum_threshold.max(1) as usize;
    if cert.mldsa_sigs.len() < required {
        return Err("QuasarCert insufficient ML-DSA-65 signer count".into());
    }
    if !validator_mldsa_pubkeys.is_empty() {
        let mut verified = 0usize;
        for (validator_id, sig) in &cert.mldsa_sigs {
            let Some(pk) = validator_mldsa_pubkeys.get(validator_id) else {
                return Err(format!(
                    "QuasarCert contains signature from unknown validator: {validator_id}"
                ));
            };
            if !verify_mldsa65_signature(pk, &cert.finality_digest, sig, QUASAR_FIPS_MLDSA_CONTEXT) {
                return Err(format!(
                    "QuasarCert FIPS 204 ML-DSA-65 signature verification failed for validator: {validator_id}"
                ));
            }
            verified += 1;
        }
        if verified < required {
            return Err("QuasarCert verified ML-DSA-65 signatures below quorum threshold".into());
        }
    }
    Ok(())
}

// ── Fail-Closed Pure-PQ mTLS 1.3 Configuration (MLKEM1024 + ML-DSA-65) ──────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuasarZapTlsConfig {
    pub enabled: bool,
    /// Require and verify a client certificate (mTLS). Default: true.
    pub require_client_cert: bool,
    pub cert_path: Option<PathBuf>,
    pub key_path: Option<PathBuf>,
    pub ca_path: Option<PathBuf>,
    /// Inline PEM overrides (for tests & KMS in-memory credentials).
    pub cert_pem: Option<String>,
    pub key_pem: Option<String>,
    pub ca_pem: Option<String>,
    /// Optional directory containing per-org federated Pure-PQ root CAs
    /// (`hanzo.pem`, `lux.pem`, `zoo.pem`, via `HANZO_PQ_FEDERATED_CA_DIR`).
    pub federated_ca_dir: Option<PathBuf>,
    /// Optional inline per-org federated Pure-PQ root CA PEMs (for tests & KMS).
    pub federated_ca_bundle: Vec<crate::mesh_rns::FederatedCaPem>,
}

impl Default for QuasarZapTlsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            require_client_cert: true,
            cert_path: None,
            key_path: None,
            ca_path: None,
            cert_pem: None,
            key_pem: None,
            ca_pem: None,
            federated_ca_dir: None,
            federated_ca_bundle: Vec::new(),
        }
    }
}

impl QuasarZapTlsConfig {
    pub fn has_federated_cas(&self) -> bool {
        self.federated_ca_dir.is_some() || !self.federated_ca_bundle.is_empty()
    }

    pub fn has_any_material(&self) -> bool {
        self.cert_path.is_some()
            || self.key_path.is_some()
            || self.ca_path.is_some()
            || self.cert_pem.is_some()
            || self.key_pem.is_some()
            || self.ca_pem.is_some()
            || !self.federated_ca_bundle.is_empty()
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled || self.has_any_material()
    }
}

fn pure_pq_mldsa_sig_algs() -> WebPkiSupportedAlgorithms {
    static CACHED: OnceLock<WebPkiSupportedAlgorithms> = OnceLock::new();
    *CACHED.get_or_init(|| {
        let base = rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms;
        let pq_mapping: Vec<_> = base
            .mapping
            .iter()
            .copied()
            .filter(|(scheme, _)| {
                matches!(*scheme, SignatureScheme::ML_DSA_65 | SignatureScheme::ML_DSA_87)
            })
            .collect();
        let mut pq_all = Vec::new();
        for (_, algs) in &pq_mapping {
            for alg in *algs {
                pq_all.push(*alg);
            }
        }
        WebPkiSupportedAlgorithms {
            all: Box::leak(pq_all.into_boxed_slice()),
            mapping: Box::leak(pq_mapping.into_boxed_slice()),
        }
    })
}

/// Pure-PQ ML-DSA signature verification algorithms admitting both `ML-DSA-65`
/// (node leaf certs) and `ML-DSA-87` (federated per-org root CAs); classical/hybrid forbidden.
pub(crate) fn pure_pq_federated_mldsa_sig_algs() -> WebPkiSupportedAlgorithms {
    static CACHED: OnceLock<WebPkiSupportedAlgorithms> = OnceLock::new();
    *CACHED.get_or_init(|| {
        let base = rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms;
        let pq_mapping: Vec<_> = base
            .mapping
            .iter()
            .copied()
            .filter(|(scheme, _)| {
                matches!(*scheme, SignatureScheme::ML_DSA_65 | SignatureScheme::ML_DSA_87)
            })
            .collect();
        let mut pq_all = Vec::new();
        for (_, algs) in &pq_mapping {
            for alg in *algs {
                pq_all.push(*alg);
            }
        }
        WebPkiSupportedAlgorithms {
            all: Box::leak(pq_all.into_boxed_slice()),
            mapping: Box::leak(pq_mapping.into_boxed_slice()),
        }
    })
}

/// The aws-lc-rs provider narrowed to the one key exchange group this daemon offers or
/// accepts: ML-KEM-1024. No hybrid and no classical group is reachable through it.
pub fn mlkem1024_provider() -> CryptoProvider {
    CryptoProvider {
        cipher_suites: vec![
            rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384,
            rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256,
            rustls::crypto::aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        ],
        kx_groups: vec![rustls::crypto::aws_lc_rs::kx_group::MLKEM1024],
        ..rustls::crypto::aws_lc_rs::default_provider()
    }
}

/// ML-KEM-1024 key exchange and ML-DSA peer signatures only.
pub fn build_pure_pq_crypto_provider() -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        signature_verification_algorithms: pure_pq_mldsa_sig_algs(),
        ..mlkem1024_provider()
    })
}

/// ML-KEM-1024 key exchange with `ML-DSA-65` + `ML-DSA-87` for Per-Org Name-Constrained PQ CA federation.
pub fn build_pure_pq_federated_crypto_provider() -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        signature_verification_algorithms: pure_pq_federated_mldsa_sig_algs(),
        ..mlkem1024_provider()
    })
}

fn load_pem_bytes(
    inline: &Option<String>,
    path: &Option<PathBuf>,
    label: &str,
) -> Result<Vec<u8>, String> {
    if let Some(pem) = inline {
        if !pem.trim().is_empty() {
            return Ok(pem.as_bytes().to_vec());
        }
    }
    let Some(p) = path else {
        return Err(format!("quasar-zap TLS: missing {label}"));
    };
    std::fs::read(p).map_err(|e| format!("quasar-zap TLS: read {label} {}: {e}", p.display()))
}

fn parse_certs_from_pem(pem_bytes: &[u8], label: &str) -> Result<Vec<CertificateDer<'static>>, String> {
    let mut out = Vec::new();
    for item in CertificateDer::pem_slice_iter(pem_bytes) {
        let cert = item.map_err(|e| format!("quasar-zap TLS: parse {label} cert: {e}"))?;
        out.push(cert);
    }
    if out.is_empty() {
        return Err(format!("quasar-zap TLS: no certificates found in {label}"));
    }
    Ok(out)
}

fn parse_key_from_pem(pem_bytes: &[u8], label: &str) -> Result<PrivateKeyDer<'static>, String> {
    PrivateKeyDer::from_pem_slice(pem_bytes)
        .map_err(|e| format!("quasar-zap TLS: parse {label} private key: {e}"))
}

pub(crate) fn verify_local_key_is_mldsa(
    provider: &CryptoProvider,
    key: &PrivateKeyDer<'_>,
) -> Result<(), String> {
    let signing = provider
        .key_provider
        .load_private_key(key.clone_key())
        .map_err(|e| format!("quasar-zap TLS: load private key: {e}"))?;
    let pq_schemes = [SignatureScheme::ML_DSA_65, SignatureScheme::ML_DSA_87];
    if signing.choose_scheme(&pq_schemes).is_none() {
        return Err(
            "quasar-zap pure-PQ TLS requires a FIPS 204 ML-DSA-65/87 private key (classical and non-ML-DSA keys are forbidden)"
                .into(),
        );
    }
    Ok(())
}

/// Builds a fail-closed Pure-PQ mTLS 1.3 `TlsAcceptor` (`MLKEM1024` + `ML-DSA-65`, plus
/// `ML-DSA-87` domain-scoped org root CAs when Per-Org PQ CA Federation is configured).
pub fn build_pure_pq_server_acceptor(cfg: &QuasarZapTlsConfig) -> Result<TlsAcceptor, String> {
    let federated = cfg.has_federated_cas();
    let provider = if federated {
        build_pure_pq_federated_crypto_provider()
    } else {
        build_pure_pq_crypto_provider()
    };
    let cert_bytes = load_pem_bytes(&cfg.cert_pem, &cfg.cert_path, "server certificate")?;
    let key_bytes = load_pem_bytes(&cfg.key_pem, &cfg.key_path, "server private key")?;
    let certs = parse_certs_from_pem(&cert_bytes, "server")?;
    let key = parse_key_from_pem(&key_bytes, "server")?;

    verify_local_key_is_mldsa(&provider, &key)?;

    let builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("quasar-zap TLS: TLS 1.3 config failed: {e}"))?;

    let server_cfg = if cfg.require_client_cert {
        if federated {
            let store = crate::mesh_rns::FederatedPqTrustStore::from_tls_config(cfg)
                .map_err(|e| format!("quasar-zap TLS: {e}"))?;
            let verifier = store
                .build_client_verifier()
                .map_err(|e| format!("quasar-zap TLS: {e}"))?;
            builder
                .with_client_cert_verifier(verifier)
                .with_single_cert(certs, key)
                .map_err(|e| format!("quasar-zap TLS: server cert/key rejected: {e}"))?
        } else {
            let ca_bytes = load_pem_bytes(&cfg.ca_pem, &cfg.ca_path, "client CA bundle")?;
            let ca_certs = parse_certs_from_pem(&ca_bytes, "CA")?;
            let mut roots = RootCertStore::empty();
            for c in ca_certs {
                roots
                    .add(c)
                    .map_err(|e| format!("quasar-zap TLS: add CA cert: {e}"))?;
            }
            let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
                .build()
                .map_err(|e| format!("quasar-zap TLS: build client verifier: {e}"))?;
            builder
                .with_client_cert_verifier(verifier)
                .with_single_cert(certs, key)
                .map_err(|e| format!("quasar-zap TLS: server cert/key rejected: {e}"))?
        }
    } else {
        builder
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|e| format!("quasar-zap TLS: server cert/key rejected: {e}"))?
    };

    Ok(TlsAcceptor::from(Arc::new(server_cfg)))
}

/// Builds a fail-closed Pure-PQ TLS 1.3 `TlsConnector`: the Quasar ZAP clients and the Postgres client (`pg_tls`).
pub fn build_pure_pq_client_connector(
    cfg: &QuasarZapTlsConfig,
) -> Result<tokio_rustls::TlsConnector, String> {
    let federated = cfg.has_federated_cas();
    let provider = if federated {
        build_pure_pq_federated_crypto_provider()
    } else {
        build_pure_pq_crypto_provider()
    };

    let builder = if federated {
        let store = crate::mesh_rns::FederatedPqTrustStore::from_tls_config(cfg)
            .map_err(|e| format!("quasar-zap client TLS: {e}"))?;
        let verifier = store
            .build_server_verifier()
            .map_err(|e| format!("quasar-zap client TLS: {e}"))?;
        rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| format!("quasar-zap client TLS: TLS 1.3 config failed: {e}"))?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
    } else {
        let ca_bytes = load_pem_bytes(&cfg.ca_pem, &cfg.ca_path, "CA bundle")?;
        let ca_certs = parse_certs_from_pem(&ca_bytes, "CA")?;
        let mut roots = RootCertStore::empty();
        for c in ca_certs {
            roots
                .add(c)
                .map_err(|e| format!("quasar-zap client TLS: add CA cert: {e}"))?;
        }
        rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| format!("quasar-zap client TLS: TLS 1.3 config failed: {e}"))?
            .with_root_certificates(roots)
    };

    let mut client_cfg = if cfg.cert_pem.is_some() || cfg.cert_path.is_some() {
        let cert_bytes = load_pem_bytes(&cfg.cert_pem, &cfg.cert_path, "client certificate")?;
        let key_bytes = load_pem_bytes(&cfg.key_pem, &cfg.key_path, "client private key")?;
        let certs = parse_certs_from_pem(&cert_bytes, "client")?;
        let key = parse_key_from_pem(&key_bytes, "client")?;
        verify_local_key_is_mldsa(&provider, &key)?;
        builder
            .with_client_auth_cert(certs, key)
            .map_err(|e| format!("quasar-zap client TLS: client cert/key rejected: {e}"))?
    } else {
        builder.with_no_client_auth()
    };
    client_cfg.resumption = rustls::client::Resumption::in_memory_sessions(64);

    Ok(tokio_rustls::TlsConnector::from(Arc::new(client_cfg)))
}

pub(crate) fn verify_negotiated_server_tls(
    conn: &rustls::ServerConnection,
    cfg: &QuasarZapTlsConfig,
) -> Result<(), String> {
    if conn.protocol_version() != Some(ProtocolVersion::TLSv1_3) {
        return Err("quasar-zap TLS: peer did not negotiate TLS 1.3".into());
    }
    let kx = conn
        .negotiated_key_exchange_group()
        .map(|g| g.name())
        .ok_or_else(|| "quasar-zap TLS: missing negotiated key exchange group".to_string())?;
    if kx != NamedGroup::MLKEM1024 {
        return Err(format!("quasar-zap TLS: forbidden key exchange group {kx:?}"));
    }
    if cfg.require_client_cert && conn.peer_certificates().is_none_or(|c| c.is_empty()) {
        return Err("quasar-zap TLS: missing verified client certificate".into());
    }
    Ok(())
}

pub(crate) fn verify_negotiated_client_tls(conn: &rustls::ClientConnection) -> Result<(), String> {
    if conn.protocol_version() != Some(ProtocolVersion::TLSv1_3) {
        return Err("quasar-zap client TLS: peer did not negotiate TLS 1.3".into());
    }
    let kx = conn
        .negotiated_key_exchange_group()
        .map(|g| g.name())
        .ok_or_else(|| "quasar-zap client TLS: missing negotiated key exchange group".to_string())?;
    if kx != NamedGroup::MLKEM1024 {
        return Err(format!(
            "quasar-zap client TLS: forbidden key exchange group {kx:?}"
        ));
    }
    if conn.peer_certificates().is_none_or(|c| c.is_empty()) {
        return Err("quasar-zap client TLS: missing verified ML-DSA server certificate".into());
    }
    Ok(())
}

// ── QuasarTree JSON Wire Schema (1-to-1 with Datastore QuasarClient) ────────────

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct WireAcl {
    permissions: i32,
    scheme: String,
    id: String,
}

impl From<WireAcl> for Acl {
    fn from(w: WireAcl) -> Self {
        Self {
            perms: w.permissions,
            scheme: w.scheme,
            id: w.id,
        }
    }
}

impl From<Acl> for WireAcl {
    fn from(a: Acl) -> Self {
        Self {
            permissions: a.perms,
            scheme: a.scheme,
            id: a.id,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct WireStat {
    #[serde(default)]
    czxid: i64,
    #[serde(default)]
    mzxid: i64,
    #[serde(default)]
    ctime: i64,
    #[serde(default)]
    mtime: i64,
    #[serde(default)]
    version: i32,
    #[serde(default)]
    cversion: i32,
    #[serde(default)]
    aversion: i32,
    #[serde(default)]
    ephemeral_owner: i64,
    #[serde(default)]
    data_length: i32,
    #[serde(default)]
    num_children: i32,
    #[serde(default)]
    pzxid: i64,
}

impl From<QuasarTreeStat> for WireStat {
    fn from(s: QuasarTreeStat) -> Self {
        Self {
            czxid: s.czxid,
            mzxid: s.mzxid,
            ctime: s.ctime,
            mtime: s.mtime,
            version: s.version,
            cversion: s.cversion,
            aversion: s.aversion,
            ephemeral_owner: s.ephemeral_owner,
            data_length: s.data_length,
            num_children: s.num_children,
            pzxid: s.pzxid,
        }
    }
}

impl From<WireStat> for QuasarTreeStat {
    fn from(w: WireStat) -> Self {
        Self {
            czxid: w.czxid,
            mzxid: w.mzxid,
            ctime: w.ctime,
            mtime: w.mtime,
            pzxid: w.pzxid,
            version: w.version,
            cversion: w.cversion,
            aversion: w.aversion,
            ephemeral_owner: w.ephemeral_owner,
            data_length: w.data_length,
            num_children: w.num_children,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct WireTreeReq {
    #[serde(default)]
    xid: i64,
    #[serde(default)]
    op: i32,
    #[serde(default)]
    path: String,
    #[serde(default)]
    data: Option<String>,
    #[serde(default)]
    acls: Vec<WireAcl>,
    #[serde(default)]
    flags: i32,
    #[serde(default)]
    version: i32,
    #[serde(default)]
    watch: bool,
    #[serde(default)]
    list_filter: u8,
    #[serde(default)]
    with_stat: bool,
    #[serde(default)]
    with_data: bool,
    #[serde(default)]
    remove_limit: u32,
    #[serde(default)]
    stat_to_check: Option<WireStat>,
    #[serde(default)]
    sub_requests: Vec<WireTreeReq>,
}

impl WireTreeReq {
    fn decoded_data(&self) -> Result<Vec<u8>, String> {
        match &self.data {
            None => Ok(Vec::new()),
            Some(s) if s.is_empty() => Ok(Vec::new()),
            Some(s) => B64
                .decode(s)
                .map_err(|e| format!("invalid base64 data field: {e}")),
        }
    }

    fn create_mode(&self) -> CreateMode {
        let ephem = (self.flags & 1) != 0;
        let seq = (self.flags & 2) != 0;
        match (ephem, seq) {
            (false, false) => CreateMode::Persistent,
            (true, false) => CreateMode::Ephemeral,
            (false, true) => CreateMode::PersistentSequential,
            (true, true) => CreateMode::EphemeralSequential,
        }
    }

    fn resolved_acls(&self) -> Vec<Acl> {
        if self.acls.is_empty() {
            vec![Acl::world_anyone_all()]
        } else {
            self.acls.iter().cloned().map(Acl::from).collect()
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct WireMutation {
    kind: u8,
    #[serde(default)]
    session_id: i64,
    #[serde(default)]
    timeout_ms: i32,
    #[serde(default)]
    password: Vec<u8>,
    #[serde(default)]
    request: Option<WireTreeReq>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[allow(non_snake_case)]
struct WireTreeResp {
    XID: i64,
    Zxid: i64,
    Err: i32,
    Op: i32,
    PathCreated: String,
    Data: Option<String>,
    Stat: WireStat,
    Children: Vec<String>,
    ChildStats: Vec<WireStat>,
    ChildData: Vec<String>,
    ACLs: Vec<WireAcl>,
    SyncPath: String,
    SubResps: Vec<WireTreeResp>,
    MultiFailed: bool,
}

/// The text a client matches to tell a batch that was not applied from one that
/// may have been (`quasar.ErrOutcomeUnknown`).
pub const OUTCOME_UNKNOWN: &str = "quasar: commit outcome unknown";

fn batch_failure(applied: usize, total: usize, err: &str) -> String {
    if applied > 0 || err.contains(OUTCOME_UNKNOWN) {
        format!("{OUTCOME_UNKNOWN}: batch applied {applied} of {total} items: {err}")
    } else {
        err.to_string()
    }
}

fn tree_err_to_code(err: &QuasarTreeError) -> i32 {
    match err {
        QuasarTreeError::NoNode(_) => ZNONODE,
        QuasarTreeError::NoAuth(_) => ZNOAUTH,
        QuasarTreeError::NodeExists(_) => ZNODEEXISTS,
        QuasarTreeError::NotEmpty(_) => ZNOTEMPTY,
        QuasarTreeError::BadVersion { .. } => ZBADVERSION,
        QuasarTreeError::NoChildrenForEphemerals(_) => ZNOCHILDRENFOREPHEMERALS,
        QuasarTreeError::SessionExpired(_) => ZSESSIONEXPIRED,
        QuasarTreeError::InvalidAcl(_) => ZINVALIDACL,
        QuasarTreeError::AuthFailed(_) => ZAUTHFAILED,
        QuasarTreeError::BadArguments(_) => ZBADARGUMENTS,
        QuasarTreeError::Backend(BackendError::NoLeader | BackendError::OutcomeUnknown(_)) => ZCONNECTIONLOSS,
        QuasarTreeError::Backend(_) => ZSYSTEMERROR,
    }
}

fn req_to_tree_op(req: &WireTreeReq) -> Result<QuasarTreeOp, i32> {
    match req.op {
        OP_CREATE | OP_CREATE2 | OP_CREATE_CONTAINER | OP_CREATE_TTL => {
            let data = req.decoded_data().map_err(|_| ZMARSHALLINGERROR)?;
            Ok(QuasarTreeOp::Create {
                path: req.path.clone(),
                data,
                mode: req.create_mode(),
                acls: req.resolved_acls(),
            })
        }
        OP_CREATE_IF_NOT_EXISTS => {
            let data = req.decoded_data().map_err(|_| ZMARSHALLINGERROR)?;
            Ok(QuasarTreeOp::CreateIfNotExists {
                path: req.path.clone(),
                data,
                mode: req.create_mode(),
                acls: req.resolved_acls(),
            })
        }
        OP_SET => {
            let data = req.decoded_data().map_err(|_| ZMARSHALLINGERROR)?;
            Ok(QuasarTreeOp::Set {
                path: req.path.clone(),
                data,
                version: req.version,
            })
        }
        OP_SET_ACL => Ok(QuasarTreeOp::SetAcl {
            path: req.path.clone(),
            acls: req.resolved_acls(),
            version: req.version,
        }),
        OP_REMOVE => Ok(QuasarTreeOp::Delete {
            path: req.path.clone(),
            version: req.version,
        }),
        OP_TRY_REMOVE => Ok(QuasarTreeOp::TryDelete {
            path: req.path.clone(),
            version: req.version,
        }),
        OP_REMOVE_RECURSIVE => Ok(QuasarTreeOp::RemoveRecursive {
            path: req.path.clone(),
            limit: req.remove_limit,
        }),
        OP_CHECK => Ok(QuasarTreeOp::CheckVersion {
            path: req.path.clone(),
            version: req.version,
        }),
        OP_CHECK_NOT_EXISTS => Ok(QuasarTreeOp::CheckNotExists {
            path: req.path.clone(),
        }),
        OP_CHECK_STAT => {
            let stat = req
                .stat_to_check
                .clone()
                .map(QuasarTreeStat::from)
                .unwrap_or(QuasarTreeStat {
                    czxid: -1,
                    mzxid: -1,
                    ctime: -1,
                    mtime: -1,
                    pzxid: -1,
                    version: req.version,
                    cversion: -1,
                    aversion: -1,
                    ephemeral_owner: -1,
                    data_length: -1,
                    num_children: -1,
                });
            Ok(QuasarTreeOp::CheckStat {
                path: req.path.clone(),
                stat,
            })
        }
        _ => Err(ZUNIMPLEMENTED),
    }
}

fn op_result_to_wire_resp(op: i32, zxid: i64, res: QuasarTreeOpResult) -> WireTreeResp {
    let mut r = WireTreeResp {
        Zxid: zxid,
        Err: ZOK,
        Op: op,
        ..Default::default()
    };
    match res {
        QuasarTreeOpResult::Create { path, stat } => {
            r.PathCreated = path;
            r.Stat = WireStat::from(stat);
        }
        QuasarTreeOpResult::Set { stat } => {
            r.Stat = WireStat::from(stat);
        }
        QuasarTreeOpResult::Delete | QuasarTreeOpResult::Check => {}
    }
    r
}

fn encode_synthetic_mutation_json(op: i32, path: &str) -> Vec<u8> {
    serde_json::json!({
        "kind": 1,
        "request": {
            "op": op,
            "path": path,
        }
    })
    .to_string()
    .into_bytes()
}

// ── Monotonic Chain State & QuasarCert Tracker ──────────────────────────────────

struct ChainStateInner {
    epoch: u64,
    height: u64,
    prev_hash: [u8; 32],
    state_hash: [u8; 32],
    last_cert: Option<QuasarCert>,
    /// Cache of `(epoch, height) -> (state_hash, Option<QuasarCert>)` so concurrent reads
    /// at identical `(epoch, height)` always return the exact same `StateHash`.
    history: BTreeMap<(u64, u64), ([u8; 32], Option<QuasarCert>)>,
}

type CertSignResult = (String, Option<Vec<u8>>, blst::min_pk::Signature);
type CertSignJob = (
    QuasarValidatorSigner,
    [u8; 32],
    std::sync::mpsc::SyncSender<CertSignResult>,
);

/// Persistent 2-thread worker pool for parallel multi-validator ML-DSA-65 + BLS12-381
/// certificate signing. Avoids per-commit OS thread creation/teardown overhead while
/// remaining lazily initialized (0 threads spawned on single-validator nodes).
fn cert_sign_pool_tx() -> &'static std::sync::mpsc::Sender<CertSignJob> {
    static POOL: OnceLock<std::sync::mpsc::Sender<CertSignJob>> = OnceLock::new();
    POOL.get_or_init(|| {
        let (tx, rx) = std::sync::mpsc::channel::<CertSignJob>();
        let rx = Arc::new(StdMutex::new(rx));
        for idx in 0..2 {
            let rx_c = Arc::clone(&rx);
            let _ = std::thread::Builder::new()
                .name(format!("quasar-cert-sign-{idx}"))
                .spawn(move || loop {
                    let job = match rx_c.lock().unwrap().recv() {
                        Ok(j) => j,
                        Err(_) => return,
                    };
                    let (signer, digest, reply_tx) = job;
                    let mldsa = signer.sign_mldsa65(&digest).ok();
                    let bls = signer.sign_bls_raw(&digest);
                    let _ = reply_tx.send((signer.node_id, mldsa, bls));
                });
        }
        tx
    })
}

struct QuasarChainTracker {
    chain_id: u32,
    signers: Vec<QuasarValidatorSigner>,
    inner: StdMutex<ChainStateInner>,
}

impl QuasarChainTracker {
    fn new(chain_id: u32, signers: Vec<QuasarValidatorSigner>) -> Self {
        Self {
            chain_id,
            signers,
            inner: StdMutex::new(ChainStateInner {
                epoch: 1,
                height: 0,
                prev_hash: [0u8; 32],
                state_hash: [0u8; 32],
                last_cert: None,
                history: BTreeMap::new(),
            }),
        }
    }

    fn compute_value_hash(chain_id: u32, epoch: u64, height: u64, payloads: &[Vec<u8>]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"Hanzo/HA/Quasar/Value/v1:");
        h.update(chain_id.to_be_bytes());
        h.update(epoch.to_be_bytes());
        h.update(height.to_be_bytes());
        h.update((payloads.len() as u32).to_be_bytes());
        for p in payloads {
            h.update((p.len() as u32).to_be_bytes());
            h.update(p);
        }
        h.finalize().into()
    }

    fn compute_state_hash(
        prev_hash: &[u8; 32],
        value_hash: &[u8; 32],
        epoch: u64,
        height: u64,
    ) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"Hanzo/HA/Quasar/State/v1:");
        h.update(prev_hash);
        h.update(value_hash);
        h.update(epoch.to_be_bytes());
        h.update(height.to_be_bytes());
        let mut out: [u8; 32] = h.finalize().into();
        if out.iter().all(|&b| b == 0) {
            out[0] = 0xA5;
        }
        out
    }

    fn compute_finality_digest_arr(
        chain_id: u32,
        epoch: u64,
        height: u64,
        prev_hash: &[u8; 32],
        value_hash: &[u8; 32],
        state_hash: &[u8; 32],
    ) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"Hanzo/HA/Quasar/Finality/v1:");
        h.update(chain_id.to_be_bytes());
        h.update(epoch.to_be_bytes());
        h.update(height.to_be_bytes());
        h.update(prev_hash);
        h.update(value_hash);
        h.update(state_hash);
        h.finalize().into()
    }

    fn sign_cert(
        &self,
        epoch: u64,
        height: u64,
        prev_hash: [u8; 32],
        value_hash: [u8; 32],
        state_hash: [u8; 32],
    ) -> QuasarCert {
        let digest_arr = Self::compute_finality_digest_arr(
            self.chain_id,
            epoch,
            height,
            &prev_hash,
            &value_hash,
            &state_hash,
        );
        let finality_digest = digest_arr.to_vec();
        let mut mldsa_sigs = BTreeMap::new();
        let mut agg_bls: Option<blst::min_pk::AggregateSignature> = None;

        if self.signers.len() >= 2 {
            // Dispatch validators 1.. onto the persistent 2-worker signing pool while
            // signing validator 0 on the calling thread (zero per-cert thread spawn).
            let pool_tx = cert_sign_pool_tx();
            let remote_count = self.signers.len() - 1;
            let (reply_tx, reply_rx) = std::sync::mpsc::sync_channel::<CertSignResult>(remote_count);
            for signer in &self.signers[1..] {
                let _ = pool_tx.send((signer.clone(), digest_arr, reply_tx.clone()));
            }
            drop(reply_tx);

            let s0 = &self.signers[0];
            if let Ok(sig) = s0.sign_mldsa65(&digest_arr) {
                mldsa_sigs.insert(s0.node_id.clone(), sig);
            }
            let bls0 = s0.sign_bls_raw(&digest_arr);
            agg_bls = Some(blst::min_pk::AggregateSignature::from_signature(&bls0));

            for _ in 0..remote_count {
                if let Ok((node_id, mldsa_opt, bls_sig)) = reply_rx.recv() {
                    if let Some(sig) = mldsa_opt {
                        mldsa_sigs.insert(node_id, sig);
                    }
                    match &mut agg_bls {
                        None => {
                            agg_bls = Some(blst::min_pk::AggregateSignature::from_signature(&bls_sig));
                        }
                        Some(agg) => {
                            let _ = agg.add_signature(&bls_sig, false);
                        }
                    }
                }
            }
        } else if let Some(signer) = self.signers.first() {
            if let Ok(sig) = signer.sign_mldsa65(&digest_arr) {
                mldsa_sigs.insert(signer.node_id.clone(), sig);
            }
            let bls_sig = signer.sign_bls_raw(&digest_arr);
            agg_bls = Some(blst::min_pk::AggregateSignature::from_signature(&bls_sig));
        }

        let aggregate_bls = agg_bls
            .map(|a| a.to_signature().compress().to_vec())
            .unwrap_or_default();

        QuasarCert {
            chain_id: self.chain_id,
            epoch,
            height,
            prev_hash,
            value_hash,
            finality_digest,
            aggregate_bls,
            mldsa_sigs,
        }
    }

    fn record_commit_locked(
        &self,
        st: &mut ChainStateInner,
        backend_term: u64,
        committed_zxid: i64,
        payloads: &[Vec<u8>],
        want_cert: bool,
    ) -> (u64, u64, [u8; 32], Option<QuasarCert>) {
        let epoch = backend_term.max(1).max(st.epoch);
        let candidate_h = (committed_zxid.max(0) as u64).max(1);
        let height = candidate_h.max(st.height + 1);
        let prev_hash = st.state_hash;
        let value_hash = Self::compute_value_hash(self.chain_id, epoch, height, payloads);
        let state_hash = Self::compute_state_hash(&prev_hash, &value_hash, epoch, height);
        let cert = if want_cert {
            Some(self.sign_cert(epoch, height, prev_hash, value_hash, state_hash))
        } else {
            None
        };
        st.epoch = epoch;
        st.height = height;
        st.prev_hash = prev_hash;
        st.state_hash = state_hash;
        if cert.is_some() {
            st.last_cert = cert.clone();
        }
        st.history.insert((epoch, height), (state_hash, cert.clone()));
        while st.history.len() > 256 {
            if let Some(first_key) = st.history.keys().next().copied() {
                st.history.remove(&first_key);
            }
        }
        (epoch, height, state_hash, cert)
    }

    fn snapshot_at_locked(
        &self,
        st: &mut ChainStateInner,
        backend_term: u64,
        zxid: i64,
    ) -> (u64, u64, [u8; 32]) {
        let epoch = backend_term.max(1).max(st.epoch);
        let obs_h = zxid.max(0) as u64;
        if epoch == st.epoch && obs_h <= st.height {
            if st.height > 0 {
                return (st.epoch, st.height, st.state_hash);
            }
            return (st.epoch, 0, st.state_hash);
        }
        let height = obs_h.max(st.height);
        if let Some((h_hash, _)) = st.history.get(&(epoch, height)) {
            return (epoch, height, *h_hash);
        }
        let prev_hash = st.state_hash;
        let value_hash = Self::compute_value_hash(self.chain_id, epoch, height, &[]);
        let state_hash = Self::compute_state_hash(&prev_hash, &value_hash, epoch, height);
        st.epoch = epoch;
        st.height = height;
        st.prev_hash = prev_hash;
        st.state_hash = state_hash;
        st.history.insert((epoch, height), (state_hash, None));
        while st.history.len() > 256 {
            if let Some(first_key) = st.history.keys().next().copied() {
                st.history.remove(&first_key);
            }
        }
        (epoch, height, state_hash)
    }

    #[cfg(test)]
    fn record_commit(
        &self,
        backend_term: u64,
        committed_zxid: i64,
        payloads: &[Vec<u8>],
        want_cert: bool,
    ) -> (u64, u64, [u8; 32], Option<QuasarCert>) {
        let mut st = self.inner.lock().unwrap();
        self.record_commit_locked(&mut st, backend_term, committed_zxid, payloads, want_cert)
    }

    /// Returns a monotonic `(epoch, height, state_hash)` snapshot for initialization.
    fn snapshot_at(&self, backend_term: u64, zxid: i64) -> (u64, u64, [u8; 32]) {
        let mut st = self.inner.lock().unwrap();
        self.snapshot_at_locked(&mut st, backend_term, zxid)
    }

    /// Atomically stamps a pre-built `0x3A` `QuasarReadResponse` frame with the current
    /// monotonic `(epoch, height, state_hash)` and enqueues it onto `out_tx` while holding
    /// the tracker lock, so concurrent `0x3C WatchEvent` broadcasts from other connections,
    /// the session reaper, or the cross-node watch bridge can NEVER overtake the read reply
    /// on the wire and trigger `ZDATAINCONSISTENCY` (`height < prev_h`).
    fn snapshot_and_send_read(
        &self,
        backend_term: u64,
        zxid: i64,
        mut frame: Vec<u8>,
        out_tx: &OutboundSender,
    ) {
        let mut st = self.inner.lock().unwrap();
        let (epoch, height, state_hash) = self.snapshot_at_locked(&mut st, backend_term, zxid);
        patch_read_resp_stamp(&mut frame, epoch, height, &state_hash);
        let _ = out_tx.send(frame);
    }

    /// Atomically advances `(epoch, height, state_hash)` for a committed `0x39 ApplyBatch`,
    /// enqueues the `0x3D ApplyReply` on `out_tx`, and broadcasts all `0x3C WatchEvent`s
    /// under the same tracker lock so every connection receives strictly non-decreasing
    /// `(epoch, height)` frames in wire order.
    #[allow(clippy::too_many_arguments)]
    fn commit_and_dispatch(
        &self,
        backend_term: u64,
        committed_zxid: i64,
        payloads: &[Vec<u8>],
        want_cert: bool,
        req_id: u64,
        results: Vec<QuasarResult>,
        out_tx: &OutboundSender,
        watch_payloads: Vec<Vec<u8>>,
        watch_subs: &Arc<StdMutex<HashMap<u64, OutboundSender>>>,
    ) {
        let mut st = self.inner.lock().unwrap();
        let (epoch, height, state_hash, cert) =
            self.record_commit_locked(&mut st, backend_term, committed_zxid, payloads, want_cert);
        let reply = QuasarApplyResponse {
            req_id,
            ok: true,
            err: String::new(),
            epoch,
            height,
            state_hash,
            results,
            cert,
        };
        let reply_zap = encode_zap_raw_with(
            ZAP_OP_CLIENT_APPLY_REPLY,
            quasar_apply_resp_est_len(&reply),
            |dst| append_quasar_apply_resp(dst, &reply),
        );
        let _ = out_tx.send(reply_zap);
        for wp in watch_payloads {
            broadcast_watch_event(watch_subs, epoch, height, state_hash, wp);
        }
    }

    /// Atomically advances `(epoch, height, state_hash)` and broadcasts a `0x3C WatchEvent`
    /// (used by the background session reaper for expired ephemeral deletions).
    fn commit_and_broadcast_watch(
        &self,
        backend_term: u64,
        committed_zxid: i64,
        payload: Vec<u8>,
        watch_subs: &Arc<StdMutex<HashMap<u64, OutboundSender>>>,
    ) {
        let mut st = self.inner.lock().unwrap();
        let (ep, h, sh, _) = self.record_commit_locked(
            &mut st,
            backend_term,
            committed_zxid,
            std::slice::from_ref(&payload),
            false,
        );
        broadcast_watch_event(watch_subs, ep, h, sh, payload);
    }

    /// Atomically snapshots `(epoch, height, state_hash)` and broadcasts a `0x3C WatchEvent`
    /// (used by the cross-node finalized watch bridge).
    fn snapshot_and_broadcast_watch(
        &self,
        backend_term: u64,
        zxid: i64,
        payload: Vec<u8>,
        watch_subs: &Arc<StdMutex<HashMap<u64, OutboundSender>>>,
    ) {
        let mut st = self.inner.lock().unwrap();
        let (ep, h, sh) = self.snapshot_at_locked(&mut st, backend_term, zxid);
        broadcast_watch_event(watch_subs, ep, h, sh, payload);
    }

    fn last_height(&self) -> u64 {
        self.inner.lock().unwrap().height
    }
}

// ── Server Configuration & Handle ───────────────────────────────────────────────

/// Dynamic slot holding the optional in-process Chain RPC dispatcher multiplexed
/// onto the unified Pure-PQ ZAP listener (`:9999`, opcode `0x82` -> `0x83`).
#[derive(Clone, Default)]
pub struct ChainRpcSlot(Arc<StdRwLock<Option<crate::chain_native_zap::ChainRpcDispatch>>>);

impl ChainRpcSlot {
    pub fn new(dispatch: Option<crate::chain_native_zap::ChainRpcDispatch>) -> Self {
        Self(Arc::new(StdRwLock::new(dispatch)))
    }

    pub fn set(&self, dispatch: crate::chain_native_zap::ChainRpcDispatch) {
        if let Ok(mut w) = self.0.write() {
            *w = Some(dispatch);
        }
    }

    pub fn get(&self) -> Option<crate::chain_native_zap::ChainRpcDispatch> {
        self.0.read().ok().and_then(|g| g.clone())
    }

    pub fn is_attached(&self) -> bool {
        self.0.read().ok().is_some_and(|g| g.is_some())
    }
}

impl std::fmt::Debug for ChainRpcSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChainRpcSlot")
            .field("attached", &self.is_attached())
            .finish()
    }
}

/// Dynamic slot holding the node's shared [`crate::mesh_rns::RnsRouter`] multiplexed
/// onto the unified Pure-PQ ZAP listener (`:9999`, opcodes `0x55` / `0x56`).
#[derive(Clone, Default)]
pub struct RnsRouterSlot(Arc<StdRwLock<Option<Arc<crate::mesh_rns::RnsRouter>>>>);

impl RnsRouterSlot {
    pub fn new(router: Option<Arc<crate::mesh_rns::RnsRouter>>) -> Self {
        Self(Arc::new(StdRwLock::new(router)))
    }

    pub fn set(&self, router: Arc<crate::mesh_rns::RnsRouter>) {
        if let Ok(mut w) = self.0.write() {
            *w = Some(router);
        }
    }

    pub fn get(&self) -> Option<Arc<crate::mesh_rns::RnsRouter>> {
        self.0.read().ok().and_then(|g| g.clone())
    }

    pub fn is_attached(&self) -> bool {
        self.0.read().ok().is_some_and(|g| g.is_some())
    }
}

impl std::fmt::Debug for RnsRouterSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RnsRouterSlot")
            .field("attached", &self.is_attached())
            .finish()
    }
}

/// Async dispatcher for `/v1/sandbox` requests multiplexed onto the unified
/// Pure-PQ ZAP listener (`:9999`, opcode `0x82` -> `0x83`).
pub type SandboxRpcDispatch = Arc<
    dyn Fn(
            crate::zap::Request,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = crate::zap::Response> + Send>>
        + Send
        + Sync,
>;

/// Dynamic slot holding the optional in-process `/v1/sandbox` dispatcher multiplexed
/// onto the unified Pure-PQ ZAP listener (`:9999`, opcode `0x82` -> `0x83`).
#[derive(Clone, Default)]
pub struct SandboxRpcSlot(Arc<StdRwLock<Option<SandboxRpcDispatch>>>);

impl SandboxRpcSlot {
    pub fn new(dispatch: Option<SandboxRpcDispatch>) -> Self {
        Self(Arc::new(StdRwLock::new(dispatch)))
    }

    pub fn set(&self, dispatch: SandboxRpcDispatch) {
        if let Ok(mut w) = self.0.write() {
            *w = Some(dispatch);
        }
    }

    pub fn get(&self) -> Option<SandboxRpcDispatch> {
        self.0.read().ok().and_then(|g| g.clone())
    }

    pub fn is_attached(&self) -> bool {
        self.0.read().ok().is_some_and(|g| g.is_some())
    }
}

impl std::fmt::Debug for SandboxRpcSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SandboxRpcSlot")
            .field("attached", &self.is_attached())
            .finish()
    }
}

/// Dynamic slot holding the node's [`crate::ha::cluster::QuasarBackend`] multiplexed
/// onto the unified Pure-PQ ZAP listener (`:9999`, direct `ZAP1` peer streams and
/// correlated opcodes `0x50` -> `0x51`).
#[derive(Clone, Default)]
pub struct QuasarPeerRpcSlot(Arc<StdRwLock<Option<Arc<crate::ha::cluster::QuasarBackend>>>>);

impl QuasarPeerRpcSlot {
    pub fn new(backend: Option<Arc<crate::ha::cluster::QuasarBackend>>) -> Self {
        Self(Arc::new(StdRwLock::new(backend)))
    }

    pub fn set(&self, backend: Arc<crate::ha::cluster::QuasarBackend>) {
        if let Ok(mut w) = self.0.write() {
            *w = Some(backend);
        }
    }

    pub fn clear(&self) {
        if let Ok(mut w) = self.0.write() {
            *w = None;
        }
    }

    pub fn get(&self) -> Option<Arc<crate::ha::cluster::QuasarBackend>> {
        self.0.read().ok().and_then(|g| g.clone())
    }

    pub fn is_attached(&self) -> bool {
        self.0.read().ok().is_some_and(|g| g.is_some())
    }
}

impl std::fmt::Debug for QuasarPeerRpcSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuasarPeerRpcSlot")
            .field("attached", &self.is_attached())
            .finish()
    }
}

#[derive(Debug, Clone)]
pub struct QuasarZapServerConfig {
    pub node_id: String,
    pub chain_id: u32,
    pub tls: QuasarZapTlsConfig,
    /// When `None`, derives a deterministic ML-DSA-65 + BLS12-381 signer from
    /// `cluster_seed` (or `node_id` if unset).
    pub cluster_seed: Option<Vec<u8>>,
    /// Optional explicit validator signers (e.g. for multi-validator quorum tests).
    pub signers: Vec<QuasarValidatorSigner>,
    pub session_reaper_interval: Duration,
    pub max_connections: usize,
    /// Per-chunk write-progress timeout before disconnecting a stalled peer.
    pub write_timeout: Duration,
    /// Per-connection outbound queue byte cap before slow-consumer eviction.
    pub max_outbound_bytes: usize,
    /// Per-connection outbound queue frame cap before slow-consumer eviction.
    pub max_outbound_frames: usize,
    /// Optional in-process Chain RPC dispatcher multiplexed onto `:9999` (`0x82`/`0x83`).
    pub chain_rpc: ChainRpcSlot,
    /// Optional in-process `/v1/sandbox` microVM dispatcher multiplexed onto `:9999` (`0x82`/`0x83`).
    pub sandbox_rpc: SandboxRpcSlot,
    /// Optional shared RNS cryptographic discovery router multiplexed onto `:9999` (`0x55`/`0x56`).
    pub rns_router: RnsRouterSlot,
    /// Optional in-process Quasar consensus backend multiplexed onto `:9999` (`ZAP1` + `0x50`/`0x51`).
    pub peer_rpc: QuasarPeerRpcSlot,
    /// Periodic background TTL sweep interval for multi-tenant `zapdb` KV (`0x60`–`0x6F`).
    pub kv_ttl_sweep_interval: Duration,
    /// Optional password enforced by the embedded unified ZapDB KV (`ZAP_MSG_KV_BIN = 302`).
    pub embedded_kv_password: Option<String>,
    /// Optional shared embedded ZapDB KV engine (`ZAP_MSG_KV_BIN = 302`). When `None`,
    /// `QuasarZapServer::serve` creates one over `adapter.backend()` automatically.
    pub embedded_kv: Option<Arc<crate::ha::embedded_kv::EmbeddedKvEngine>>,
    /// Optional shared 1x per-node Unified ZapDB Storage Plane (`304..=308`). When `None`,
    /// `QuasarZapServer::serve` creates one over `adapter.backend()` automatically.
    pub unified_storage: Option<Arc<crate::ha::unified_storage::UnifiedStorageService>>,
    /// Optional local Unix Domain Socket listener path (e.g. `/run/hanzo/quasar.zap.sock`)
    /// dispatching same-UID co-located ZAP clients straight into `serve_connection`
    /// while keeping `:9999` Pure-PQ mTLS intact for cross-node `.zt` traffic.
    pub uds_path: Option<PathBuf>,
    /// Optional extra TCP listen addresses (e.g. opt-in transition `0.0.0.0:9182` via
    /// `HANZO_QUASAR_COMPAT_9182=1` alongside canonical `:9999`) feeding the exact same
    /// `QuasarZapServer` handler (`QuasarTree`, watches, TLS, KV, RNS/Chain RPC).
    pub extra_listen_addrs: Vec<String>,
}

impl Default for QuasarZapServerConfig {
    fn default() -> Self {
        Self {
            node_id: "hanzod-quasar-0".to_string(),
            chain_id: HANZO_NETWORK_CHAIN_ID,
            tls: QuasarZapTlsConfig::default(),
            cluster_seed: None,
            signers: Vec::new(),
            session_reaper_interval: Duration::from_millis(250),
            max_connections: 1024,
            write_timeout: ZAP_DEFAULT_WRITE_TIMEOUT,
            max_outbound_bytes: ZAP_DEFAULT_MAX_OUTBOUND_BYTES,
            max_outbound_frames: ZAP_DEFAULT_MAX_OUTBOUND_FRAMES,
            chain_rpc: ChainRpcSlot::default(),
            sandbox_rpc: SandboxRpcSlot::default(),
            rns_router: RnsRouterSlot::default(),
            peer_rpc: QuasarPeerRpcSlot::default(),
            kv_ttl_sweep_interval: crate::ha::zapdb_kv::DEFAULT_KV_TTL_SWEEP_INTERVAL,
            embedded_kv_password: None,
            embedded_kv: None,
            unified_storage: None,
            uds_path: None,
            extra_listen_addrs: Vec::new(),
        }
    }
}

/// Resolves `HANZO_QUASAR_UDS_PATH` / `ha.quasar_zap_uds_path`:
/// - `"0" | "false" | "off" | "no" | "none"` -> `None` (disabled)
/// - `"1" | "true" | "on" | "yes" | "default"` -> `Some(DEFAULT_QUASAR_ZAP_UDS_PATH)`
/// - Any other non-empty string -> `Some(PathBuf::from(value))`
/// - `None` (unset) -> `Some(DEFAULT_QUASAR_ZAP_UDS_PATH)` when its parent dir
///   (`/run/hanzo`) already exists and is writable by the current user on Unix;
///   otherwise `None`.
pub fn resolve_quasar_zap_uds_path(raw: Option<&str>) -> Option<PathBuf> {
    if let Some(v) = raw.map(str::trim).filter(|s| !s.is_empty()) {
        return match v.to_ascii_lowercase().as_str() {
            "0" | "false" | "off" | "no" | "none" => None,
            "1" | "true" | "on" | "yes" | "default" => {
                Some(PathBuf::from(DEFAULT_QUASAR_ZAP_UDS_PATH))
            }
            _ => Some(PathBuf::from(v)),
        };
    }
    #[cfg(unix)]
    {
        let default_path = PathBuf::from(DEFAULT_QUASAR_ZAP_UDS_PATH);
        if default_path
            .parent()
            .is_some_and(uds_parent_dir_writable)
        {
            return Some(default_path);
        }
    }
    None
}

#[cfg(unix)]
pub(crate) fn uds_parent_dir_writable(dir: &std::path::Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(meta) = std::fs::metadata(dir) else {
        return false;
    };
    if !meta.is_dir() {
        return false;
    }
    let Ok(c_path) = std::ffi::CString::new(dir.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: `c_path` is a valid NUL-terminated path string.
    unsafe { libc::access(c_path.as_ptr(), libc::W_OK | libc::X_OK) == 0 }
}

#[cfg(unix)]
pub(crate) fn peer_cred_matches_uid(
    stream: &tokio::net::UnixStream,
    expected_uid: libc::uid_t,
) -> bool {
    stream
        .peer_cred()
        .is_ok_and(|cred| cred.uid() == expected_uid)
}

#[cfg(unix)]
struct UdsSocketGuard {
    path: PathBuf,
    inode: u64,
}

#[cfg(unix)]
impl Drop for UdsSocketGuard {
    fn drop(&mut self) {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        if std::fs::symlink_metadata(&self.path)
            .is_ok_and(|m| m.ino() == self.inode && m.file_type().is_socket())
        {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

#[cfg(unix)]
async fn bind_quasar_uds_listener(
    path: &std::path::Path,
) -> Result<(tokio::net::UnixListener, u64, libc::uid_t), String> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    if !path.is_absolute() {
        return Err(format!(
            "quasar-zap UDS: path must be absolute, got {}",
            path.display()
        ));
    }
    let parent = path
        .parent()
        .ok_or_else(|| format!("quasar-zap UDS: invalid path {}", path.display()))?;
    if !parent.exists() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("quasar-zap UDS: create parent {}: {e}", parent.display()))?;
    }
    let parent_meta = std::fs::symlink_metadata(parent)
        .map_err(|e| format!("quasar-zap UDS: stat parent {}: {e}", parent.display()))?;
    if !parent_meta.is_dir() {
        return Err(format!(
            "quasar-zap UDS: parent {} is not a directory",
            parent.display()
        ));
    }
    // SAFETY: geteuid takes no arguments and cannot fail.
    let owner_uid = unsafe { libc::geteuid() };
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if !meta.file_type().is_socket() || meta.uid() != owner_uid {
            return Err(format!(
                "quasar-zap UDS: refusing to replace non-socket or foreign-owned {}",
                path.display()
            ));
        }
        match tokio::net::UnixStream::connect(path).await {
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
                ) =>
            {
                std::fs::remove_file(path).map_err(|rm_err| {
                    format!(
                        "quasar-zap UDS: remove stale socket {}: {rm_err}",
                        path.display()
                    )
                })?;
            }
            Ok(_) => {
                return Err(format!(
                    "quasar-zap UDS: {} is already active",
                    path.display()
                ));
            }
            Err(e) => {
                return Err(format!("quasar-zap UDS: probe {}: {e}", path.display()));
            }
        }
    }
    let listener = tokio::net::UnixListener::bind(path)
        .map_err(|e| format!("quasar-zap UDS: bind {}: {e}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("quasar-zap UDS: chmod 0600 {}: {e}", path.display()))?;
    let inode = std::fs::symlink_metadata(path)
        .map_err(|e| format!("quasar-zap UDS: stat {}: {e}", path.display()))?
        .ino();
    Ok((listener, inode, owner_uid))
}

pub struct QuasarZapServerHandle {
    pub listen_addr: SocketAddr,
    pub extra_listen_addrs: Vec<SocketAddr>,
    pub uds_path: Option<PathBuf>,
    pub tls_enabled: bool,
    pub chain_id: u32,
    pub validator_mldsa_pub_key_hex: String,
    tree: Arc<QuasarTree>,
    chain: Arc<QuasarChainTracker>,
    rns_router: RnsRouterSlot,
    kv_engine: Arc<crate::ha::zapdb_kv::ZapdbKvEngine>,
    embedded_kv: Arc<crate::ha::embedded_kv::EmbeddedKvEngine>,
    unified_storage: Arc<crate::ha::unified_storage::UnifiedStorageService>,
    watch_subs: Arc<StdMutex<HashMap<u64, OutboundSender>>>,
    active_connections: Arc<AtomicUsize>,
    shutdown: Arc<AtomicBool>,
    shutdown_notify: Arc<Notify>,
    accept_task: JoinHandle<()>,
    extra_accept_tasks: Vec<JoinHandle<()>>,
    #[cfg(unix)]
    uds_accept_task: Option<JoinHandle<()>>,
    #[cfg(unix)]
    _uds_guard: Option<UdsSocketGuard>,
    reaper_task: JoinHandle<()>,
    watch_bridge_task: JoinHandle<()>,
    kv_sweeper_task: JoinHandle<()>,
    system_nodes_task: Option<JoinHandle<()>>,
}

impl QuasarZapServerHandle {
    pub fn tree(&self) -> &Arc<QuasarTree> {
        &self.tree
    }

    pub fn rns_router(&self) -> Option<Arc<crate::mesh_rns::RnsRouter>> {
        self.rns_router.get()
    }

    pub fn kv_engine(&self) -> &Arc<crate::ha::zapdb_kv::ZapdbKvEngine> {
        &self.kv_engine
    }

    pub fn embedded_kv(&self) -> &Arc<crate::ha::embedded_kv::EmbeddedKvEngine> {
        &self.embedded_kv
    }

    #[allow(dead_code)]
    pub fn unified_storage(&self) -> &Arc<crate::ha::unified_storage::UnifiedStorageService> {
        &self.unified_storage
    }

    pub fn last_height(&self) -> u64 {
        self.chain.last_height()
    }

    pub fn active_watch_subscribers(&self) -> usize {
        self.watch_subs.lock().unwrap().len()
    }

    pub fn active_connections(&self) -> usize {
        self.active_connections.load(Ordering::Acquire)
    }

    pub fn metrics_fn(&self) -> Arc<dyn Fn() -> (u64, usize, usize) + Send + Sync> {
        let chain = Arc::clone(&self.chain);
        let subs = Arc::clone(&self.watch_subs);
        let conns = Arc::clone(&self.active_connections);
        Arc::new(move || {
            (
                chain.last_height(),
                subs.lock().unwrap().len(),
                conns.load(Ordering::Acquire),
            )
        })
    }

    pub async fn stop(self) {
        self.shutdown.store(true, Ordering::Release);
        self.shutdown_notify.notify_waiters();
        self.accept_task.abort();
        for h in &self.extra_accept_tasks {
            h.abort();
        }
        #[cfg(unix)]
        if let Some(ref h) = self.uds_accept_task {
            h.abort();
        }
        self.reaper_task.abort();
        self.watch_bridge_task.abort();
        self.kv_sweeper_task.abort();
        if let Some(ref h) = self.system_nodes_task {
            h.abort();
        }
        let _ = self.accept_task.await;
        for h in self.extra_accept_tasks {
            let _ = h.await;
        }
        #[cfg(unix)]
        if let Some(h) = self.uds_accept_task {
            let _ = h.await;
        }
        let _ = self.reaper_task.await;
        let _ = self.watch_bridge_task.await;
        let _ = self.kv_sweeper_task.await;
        if let Some(h) = self.system_nodes_task {
            let _ = h.await;
        }
    }
}

fn bind_quasar_tcp_listener(sock_addr: SocketAddr) -> Result<(TcpListener, SocketAddr), String> {
    let socket = if sock_addr.is_ipv4() {
        TcpSocket::new_v4()
    } else {
        TcpSocket::new_v6()
    }
    .map_err(|e| format!("quasar-zap: socket: {e}"))?;
    let _ = socket.set_reuseaddr(true);
    socket
        .bind(sock_addr)
        .map_err(|e| format!("quasar-zap: bind {sock_addr}: {e}"))?;
    let listener = socket
        .listen(256)
        .map_err(|e| format!("quasar-zap: listen {sock_addr}: {e}"))?;
    let bound_addr = listener
        .local_addr()
        .map_err(|e| format!("quasar-zap: local_addr: {e}"))?;
    Ok((listener, bound_addr))
}

fn validate_quasar_listen_tls(
    sock_addr: SocketAddr,
    tls_enabled: bool,
    require_client_cert: bool,
) -> Result<(), String> {
    if !sock_addr.ip().is_loopback() && (!tls_enabled || !require_client_cert) {
        return Err(format!(
            "quasar-zap: refusing plaintext or unauthenticated listener on non-loopback {sock_addr}; \
             Pure-PQ mTLS 1.3 (ML-KEM-1024 + ML-DSA-65/87) is mandatory"
        ));
    }
    Ok(())
}

/// Native Pure-PQ ZAP Quasar server embedded directly in `hanzod`.
pub struct QuasarZapServer;

impl QuasarZapServer {
    pub async fn serve(
        adapter: Arc<QuasarTree>,
        listen_addr: &str,
        cfg: QuasarZapServerConfig,
    ) -> Result<QuasarZapServerHandle, String> {
        let initial_has_quorum = adapter.backend_status().has_quorum;
        if initial_has_quorum {
            adapter
                .ensure_root_initialized()
                .await
                .map_err(|e| format!("quasar-zap: ensure root znode: {e}"))?;
            adapter
                .ensure_system_nodes()
                .await
                .map_err(|e| format!("quasar-zap: seed /keeper system nodes: {e}"))?;
        }

        let sock_addr: SocketAddr = listen_addr
            .parse()
            .map_err(|e| format!("quasar-zap: invalid listen addr {listen_addr:?}: {e}"))?;

        if matches!(sock_addr.port(), 9181 | 9182 | 2379 | 2380) {
            return Err(format!(
                "quasar-zap: refusing retired port :{} on {sock_addr}; use canonical Pure-PQ ZAP port :{DEFAULT_QUASAR_ZAP_PORT}",
                sock_addr.port()
            ));
        }

        let tls_enabled = cfg.tls.is_enabled();
        validate_quasar_listen_tls(sock_addr, tls_enabled, cfg.tls.require_client_cert)?;
        let mut extra_sock_addrs: Vec<SocketAddr> = Vec::new();
        for raw_extra in &cfg.extra_listen_addrs {
            let extra_sa: SocketAddr = raw_extra
                .parse()
                .map_err(|e| format!("quasar-zap: invalid extra listen addr {raw_extra:?}: {e}"))?;
            if matches!(extra_sa.port(), 9181 | 2379 | 2380) {
                return Err(format!(
                    "quasar-zap: refusing retired port :{} on extra listener {extra_sa}; use :{DEFAULT_QUASAR_ZAP_PORT}",
                    extra_sa.port()
                ));
            }
            validate_quasar_listen_tls(extra_sa, tls_enabled, cfg.tls.require_client_cert)?;
            if extra_sa != sock_addr && !extra_sock_addrs.contains(&extra_sa) {
                extra_sock_addrs.push(extra_sa);
            }
        }
        let tls_acceptor = if tls_enabled {
            Some(build_pure_pq_server_acceptor(&cfg.tls)?)
        } else {
            None
        };

        let signers = if !cfg.signers.is_empty() {
            cfg.signers.clone()
        } else {
            let seed = cfg
                .cluster_seed
                .clone()
                .unwrap_or_else(|| format!("hanzo-hanzod-quasar-default-seed:{}", cfg.node_id).into_bytes());
            vec![QuasarValidatorSigner::derive(&seed, &cfg.node_id)?]
        };
        let validator_mldsa_pub_key_hex = signers
            .first()
            .map(QuasarValidatorSigner::mldsa_public_key_hex)
            .unwrap_or_default();

        let (listener, bound_addr) = bind_quasar_tcp_listener(sock_addr)?;
        let mut extra_bound: Vec<(TcpListener, SocketAddr)> =
            Vec::with_capacity(extra_sock_addrs.len());
        for extra_sa in extra_sock_addrs {
            if extra_sa == bound_addr {
                continue;
            }
            extra_bound.push(bind_quasar_tcp_listener(extra_sa)?);
        }

        #[cfg(not(unix))]
        if cfg.uds_path.is_some() {
            return Err(
                "quasar-zap UDS: Unix domain sockets are only supported on Unix platforms".into(),
            );
        }
        #[cfg(unix)]
        let bound_uds = match cfg.uds_path.as_ref() {
            Some(path) => {
                let (uds_listener, inode, owner_uid) = bind_quasar_uds_listener(path).await?;
                Some((
                    uds_listener,
                    owner_uid,
                    UdsSocketGuard {
                        path: path.clone(),
                        inode,
                    },
                ))
            }
            None => None,
        };

        let rns_router = cfg.rns_router.clone();
        if !rns_router.is_attached() {
            if let Ok(id) = crate::mesh_rns::RnsIdentity::from_tls_or_validator(
                &cfg.node_id,
                &cfg.tls,
                signers.first(),
                cfg.cluster_seed.as_deref(),
            ) {
                let mut svcs = vec!["quasar".to_string()];
                if cfg.chain_rpc.is_attached() {
                    svcs.push("chain".to_string());
                }
                if cfg.sandbox_rpc.is_attached() {
                    svcs.push("sandbox".to_string());
                }
                rns_router.set(Arc::new(crate::mesh_rns::RnsRouter::new(
                    id,
                    vec![format!("zap+pq://{bound_addr}")],
                    svcs,
                )));
            }
        }

        let chain = Arc::new(QuasarChainTracker::new(cfg.chain_id, signers));
        // Initialize tracker height from current backend revision so initial reads are monotonic.
        let init_rev = adapter.last_committed_index();
        let init_term = adapter.backend_status().term;
        let _ = chain.snapshot_at(init_term, init_rev);

        let watch_subs: Arc<StdMutex<HashMap<u64, OutboundSender>>> =
            Arc::new(StdMutex::new(HashMap::new()));
        let local_emitted_zxids: Arc<StdMutex<BTreeMap<i64, ()>>> =
            Arc::new(StdMutex::new(BTreeMap::new()));
        let active_connections = Arc::new(AtomicUsize::new(0));
        let next_conn_id = Arc::new(AtomicU64::new(1));
        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_notify = Arc::new(Notify::new());
        let apply_gate = Arc::new(AsyncMutex::new(()));

        // 1. Background session reaper -> deletes expired ephemeral znodes & pushes 0x3C WatchEvent.
        // Event-driven via `session_notify` with a 5s safety fallback when idle (zero active sessions).
        let reaper_adapter = Arc::clone(&adapter);
        let reaper_chain = Arc::clone(&chain);
        let reaper_subs = Arc::clone(&watch_subs);
        let reaper_emitted = Arc::clone(&local_emitted_zxids);
        let reaper_shutdown = Arc::clone(&shutdown);
        let reaper_notify = Arc::clone(&shutdown_notify);
        let reaper_session_notify = reaper_adapter.session_notify();
        let reaper_interval = cfg.session_reaper_interval.max(Duration::from_millis(50));
        let reaper_idle_fallback = reaper_interval.max(Duration::from_secs(5));
        let reaper_task = tokio::spawn(async move {
            loop {
                if reaper_shutdown.load(Ordering::Acquire) {
                    return;
                }
                let wait = if reaper_adapter.has_tracked_sessions().await {
                    reaper_interval
                } else {
                    reaper_idle_fallback
                };
                tokio::select! {
                    _ = reaper_notify.notified() => return,
                    _ = reaper_session_notify.notified() => {}
                    _ = tokio::time::sleep(wait) => {}
                }
                if reaper_shutdown.load(Ordering::Acquire) {
                    return;
                }
                let st = reaper_adapter.backend_status();
                if !st.has_quorum
                    || (st.members.len() > 1
                        && !st.writer_id.is_empty()
                        && st.writer_id != st.node_id)
                {
                    continue;
                }
                if let Ok(reaped) = reaper_adapter.reap_expired_sessions_with_paths().await {
                    for (_sid, deleted_paths) in reaped {
                        if deleted_paths.is_empty() {
                            continue;
                        }
                        let zxid = reaper_adapter.last_committed_index();
                        let term = reaper_adapter.backend_status().term;
                        record_local_zxid(&reaper_emitted, zxid);
                        for path in deleted_paths {
                            let payload = encode_synthetic_mutation_json(OP_REMOVE, &path);
                            reaper_chain.commit_and_broadcast_watch(
                                term,
                                zxid,
                                payload,
                                &reaper_subs,
                            );
                        }
                    }
                }
            }
        });

        // 2. Cross-node finalized watch bridge -> pushes 0x3C WatchEvent for writes originated
        //    on peer nodes via cluster replication.
        let mut ev_rx = adapter.subscribe_finalized_events();
        let bridge_adapter = Arc::clone(&adapter);
        let bridge_chain = Arc::clone(&chain);
        let bridge_subs = Arc::clone(&watch_subs);
        let bridge_emitted = Arc::clone(&local_emitted_zxids);
        let bridge_shutdown = Arc::clone(&shutdown);
        let bridge_notify = Arc::clone(&shutdown_notify);
        let watch_bridge_task = tokio::spawn(async move {
            loop {
                let ev = tokio::select! {
                    _ = bridge_notify.notified() => return,
                    res = ev_rx.recv() => match res {
                        Ok(ev) => ev,
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => return,
                    }
                };
                if bridge_shutdown.load(Ordering::Acquire) {
                    return;
                }
                if was_locally_emitted(&bridge_emitted, ev.zxid) {
                    continue;
                }
                let op = match ev.event_type {
                    WatchEventType::NodeCreated => OP_CREATE,
                    WatchEventType::NodeDeleted => OP_REMOVE,
                    WatchEventType::NodeDataChanged => OP_SET,
                    WatchEventType::NodeChildrenChanged => continue,
                };
                let payload = encode_synthetic_mutation_json(op, &ev.path);
                let term = bridge_adapter.backend_status().term;
                bridge_chain.snapshot_and_broadcast_watch(term, ev.zxid, payload, &bridge_subs);
            }
        });

        // 3. Periodic background TTL sweeper for multi-tenant `zapdb` KV (`0x60`–`0x6F`).
        let kv_engine = Arc::new(crate::ha::zapdb_kv::ZapdbKvEngine::new(Arc::clone(
            adapter.backend(),
        )));
        let sweeper_kv = Arc::clone(&kv_engine);
        let sweeper_adapter = Arc::clone(&adapter);
        let sweeper_shutdown = Arc::clone(&shutdown);
        let sweeper_notify = Arc::clone(&shutdown_notify);
        let sweep_interval = cfg.kv_ttl_sweep_interval.max(Duration::from_millis(50));
        let kv_sweeper_task = tokio::spawn(async move {
            loop {
                if sweeper_shutdown.load(Ordering::Acquire) {
                    return;
                }
                tokio::select! {
                    _ = sweeper_notify.notified() => return,
                    _ = tokio::time::sleep(sweep_interval) => {}
                }
                if sweeper_shutdown.load(Ordering::Acquire) {
                    return;
                }
                let st = sweeper_adapter.backend_status();
                if !st.has_quorum
                    || (st.members.len() > 1
                        && !st.writer_id.is_empty()
                        && st.writer_id != st.node_id)
                {
                    continue;
                }
                let _ = sweeper_kv.sweep_expired_once().await;
            }
        });

        // 3b. Unified embedded ZapDB KV engine (`ZAP_MSG_KV_BIN = 302`) over shared Quasar backend.
        let embedded_kv = cfg.embedded_kv.clone().unwrap_or_else(|| {
            Arc::new(crate::ha::embedded_kv::EmbeddedKvEngine::with_password(
                Arc::clone(adapter.backend()),
                cfg.embedded_kv_password.clone(),
            ))
        });

        // 3c. Unified 1x per-node ZapDB Storage Plane (`304..=308`) over shared Quasar backend.
        let unified_storage = cfg.unified_storage.clone().unwrap_or_else(|| {
            Arc::new(crate::ha::unified_storage::UnifiedStorageService::from_backend(
                Arc::clone(adapter.backend()),
            ))
        });

        // 4. TCP + Pure-PQ mTLS 1.3 accept loop.
        let accept_adapter = Arc::clone(&adapter);
        let accept_chain = Arc::clone(&chain);
        let accept_subs = Arc::clone(&watch_subs);
        let accept_emitted = Arc::clone(&local_emitted_zxids);
        let accept_conns = Arc::clone(&active_connections);
        let accept_shutdown = Arc::clone(&shutdown);
        let accept_notify = Arc::clone(&shutdown_notify);
        let server_node_id = cfg.node_id.clone();
        let tls_cfg = cfg.tls.clone();
        let chain_rpc = cfg.chain_rpc.clone();
        let sandbox_rpc = cfg.sandbox_rpc.clone();
        let accept_rns = rns_router.clone();
        let peer_rpc = cfg.peer_rpc.clone();
        let accept_kv = Arc::clone(&kv_engine);
        let accept_embedded_kv = Arc::clone(&embedded_kv);
        let accept_unified_storage = Arc::clone(&unified_storage);
        let max_conns = cfg.max_connections.max(1);
        let conn_limits = ConnIoLimits {
            write_timeout: cfg.write_timeout.max(Duration::from_millis(50)),
            max_outbound_bytes: cfg.max_outbound_bytes.max(1024),
            max_outbound_frames: cfg.max_outbound_frames.max(4),
        };

        #[cfg(unix)]
        let (uds_accept_task, uds_guard) = match bound_uds {
            Some((uds_listener, owner_uid, guard)) => {
                let uds_node_id = server_node_id.clone();
                let uds_adapter = Arc::clone(&adapter);
                let uds_chain = Arc::clone(&chain);
                let uds_subs = Arc::clone(&watch_subs);
                let uds_emitted = Arc::clone(&local_emitted_zxids);
                let uds_gate = Arc::clone(&apply_gate);
                let uds_chain_rpc = chain_rpc.clone();
                let uds_sandbox_rpc = sandbox_rpc.clone();
                let uds_rns = rns_router.clone();
                let uds_peer_rpc = peer_rpc.clone();
                let uds_kv = Arc::clone(&kv_engine);
                let uds_embedded_kv = Arc::clone(&embedded_kv);
                let uds_unified_storage = Arc::clone(&unified_storage);
                let uds_conns = Arc::clone(&active_connections);
                let uds_next_id = Arc::clone(&next_conn_id);
                let uds_shutdown = Arc::clone(&shutdown);
                let uds_notify = Arc::clone(&shutdown_notify);
                let handle = tokio::spawn(async move {
                    uds_accept_loop(
                        uds_listener,
                        owner_uid,
                        uds_node_id,
                        uds_adapter,
                        uds_chain,
                        uds_subs,
                        uds_emitted,
                        uds_gate,
                        uds_chain_rpc,
                        uds_sandbox_rpc,
                        uds_rns,
                        uds_peer_rpc,
                        uds_kv,
                        uds_embedded_kv,
                        uds_unified_storage,
                        uds_conns,
                        uds_next_id,
                        max_conns,
                        conn_limits,
                        uds_shutdown,
                        uds_notify,
                    )
                    .await;
                });
                (Some(handle), Some(guard))
            }
            None => (None, None),
        };

        let spawn_tcp_accept = |tcp_listener: TcpListener| {
            let tls_acceptor = tls_acceptor.clone();
            let tls_cfg = tls_cfg.clone();
            let server_node_id = server_node_id.clone();
            let accept_adapter = Arc::clone(&accept_adapter);
            let accept_chain = Arc::clone(&accept_chain);
            let accept_subs = Arc::clone(&accept_subs);
            let accept_emitted = Arc::clone(&accept_emitted);
            let apply_gate = Arc::clone(&apply_gate);
            let chain_rpc = chain_rpc.clone();
            let sandbox_rpc = sandbox_rpc.clone();
            let accept_rns = accept_rns.clone();
            let peer_rpc = peer_rpc.clone();
            let accept_kv = Arc::clone(&accept_kv);
            let accept_embedded_kv = Arc::clone(&accept_embedded_kv);
            let accept_unified_storage = Arc::clone(&accept_unified_storage);
            let accept_conns = Arc::clone(&accept_conns);
            let next_conn_id = Arc::clone(&next_conn_id);
            let accept_shutdown = Arc::clone(&accept_shutdown);
            let accept_notify = Arc::clone(&accept_notify);
            tokio::spawn(async move {
                accept_loop(
                    tcp_listener,
                    tls_acceptor,
                    tls_cfg,
                    server_node_id,
                    accept_adapter,
                    accept_chain,
                    accept_subs,
                    accept_emitted,
                    apply_gate,
                    chain_rpc,
                    sandbox_rpc,
                    accept_rns,
                    peer_rpc,
                    accept_kv,
                    accept_embedded_kv,
                    accept_unified_storage,
                    accept_conns,
                    next_conn_id,
                    max_conns,
                    conn_limits,
                    accept_shutdown,
                    accept_notify,
                )
                .await;
            })
        };

        let accept_task = spawn_tcp_accept(listener);
        let mut extra_listen_addrs = Vec::with_capacity(extra_bound.len());
        let mut extra_accept_tasks = Vec::with_capacity(extra_bound.len());
        for (extra_listener, extra_addr) in extra_bound {
            extra_listen_addrs.push(extra_addr);
            extra_accept_tasks.push(spawn_tcp_accept(extra_listener));
        }

        let system_nodes_task = if !initial_has_quorum {
            let sys_adapter = Arc::clone(&adapter);
            let sys_shutdown = Arc::clone(&shutdown);
            let sys_notify = Arc::clone(&shutdown_notify);
            Some(tokio::spawn(async move {
                loop {
                    if sys_shutdown.load(Ordering::Acquire) {
                        return;
                    }
                    if sys_adapter.backend_status().has_quorum
                        && sys_adapter.ensure_root_initialized().await.is_ok()
                        && sys_adapter.ensure_system_nodes().await.is_ok()
                    {
                        return;
                    }
                    tokio::select! {
                        _ = sys_notify.notified() => return,
                        _ = tokio::time::sleep(Duration::from_millis(100)) => {}
                    }
                }
            }))
        } else {
            None
        };

        Ok(QuasarZapServerHandle {
            listen_addr: bound_addr,
            extra_listen_addrs,
            uds_path: cfg.uds_path,
            tls_enabled,
            chain_id: cfg.chain_id,
            validator_mldsa_pub_key_hex,
            tree: adapter,
            chain,
            rns_router,
            kv_engine,
            embedded_kv,
            unified_storage,
            watch_subs,
            active_connections,
            shutdown,
            shutdown_notify,
            accept_task,
            extra_accept_tasks,
            #[cfg(unix)]
            uds_accept_task,
            #[cfg(unix)]
            _uds_guard: uds_guard,
            reaper_task,
            watch_bridge_task,
            kv_sweeper_task,
            system_nodes_task,
        })
    }
}

fn record_local_zxid(map: &Arc<StdMutex<BTreeMap<i64, ()>>>, zxid: i64) {
    let mut g = map.lock().unwrap();
    g.insert(zxid, ());
    while g.len() > 1024 {
        if let Some(first) = g.keys().next().copied() {
            g.remove(&first);
        }
    }
}

fn was_locally_emitted(map: &Arc<StdMutex<BTreeMap<i64, ()>>>, zxid: i64) -> bool {
    map.lock().unwrap().contains_key(&zxid)
}

#[derive(Debug, Clone, Copy)]
struct ConnIoLimits {
    write_timeout: Duration,
    max_outbound_bytes: usize,
    max_outbound_frames: usize,
}

/// Non-blocking byte- and frame-bounded per-connection outbound queue sender.
///
/// Safe to invoke under `QuasarChainTracker`'s global mutex (never blocks or awaits).
/// If a slow or stalled consumer exceeds its byte/frame cap, marks the connection
/// closed and notifies both the read loop and writer task so the zombie socket is
/// evicted cleanly instead of growing unboundedly in RAM.
#[derive(Clone)]
pub(crate) struct OutboundSender {
    tx: mpsc::UnboundedSender<Bytes>,
    queued_bytes: Arc<AtomicUsize>,
    queued_frames: Arc<AtomicUsize>,
    max_bytes: usize,
    max_frames: usize,
    closed: Arc<AtomicBool>,
    dead_notify: Arc<Notify>,
    writer_abort: Arc<AtomicBool>,
    writer_abort_notify: Arc<Notify>,
}

struct OutboundReceiver {
    rx: mpsc::UnboundedReceiver<Bytes>,
    queued_bytes: Arc<AtomicUsize>,
    queued_frames: Arc<AtomicUsize>,
}

impl OutboundSender {
    fn channel(
        limits: ConnIoLimits,
        closed: Arc<AtomicBool>,
        dead_notify: Arc<Notify>,
        writer_abort: Arc<AtomicBool>,
        writer_abort_notify: Arc<Notify>,
    ) -> (Self, OutboundReceiver) {
        let (tx, rx) = mpsc::unbounded_channel();
        let queued_bytes = Arc::new(AtomicUsize::new(0));
        let queued_frames = Arc::new(AtomicUsize::new(0));
        (
            Self {
                tx,
                queued_bytes: Arc::clone(&queued_bytes),
                queued_frames: Arc::clone(&queued_frames),
                max_bytes: limits.max_outbound_bytes,
                max_frames: limits.max_outbound_frames,
                closed,
                dead_notify,
                writer_abort,
                writer_abort_notify,
            },
            OutboundReceiver {
                rx,
                queued_bytes,
                queued_frames,
            },
        )
    }

    pub(crate) fn send(&self, frame: impl Into<Bytes>) -> bool {
        if self.closed.load(Ordering::Acquire) {
            return false;
        }
        let frame = frame.into();
        let len = frame.len();
        let prev_bytes = self.queued_bytes.fetch_add(len, Ordering::AcqRel);
        let prev_frames = self.queued_frames.fetch_add(1, Ordering::AcqRel);
        // Always permit a single valid frame on an empty queue (`prev_bytes == 0`) so
        // large `getChildren` replies up to `ZAP_MAX_FRAME_SIZE` are never falsely evicted.
        if (prev_bytes > 0 && prev_bytes.saturating_add(len) > self.max_bytes)
            || prev_frames >= self.max_frames
        {
            self.queued_bytes.fetch_sub(len, Ordering::AcqRel);
            self.queued_frames.fetch_sub(1, Ordering::AcqRel);
            self.closed.store(true, Ordering::Release);
            self.writer_abort.store(true, Ordering::Release);
            self.dead_notify.notify_waiters();
            self.writer_abort_notify.notify_waiters();
            return false;
        }
        if self.tx.send(frame).is_err() {
            self.queued_bytes.fetch_sub(len, Ordering::AcqRel);
            self.queued_frames.fetch_sub(1, Ordering::AcqRel);
            self.closed.store(true, Ordering::Release);
            self.dead_notify.notify_waiters();
            return false;
        }
        true
    }
}

impl OutboundReceiver {
    async fn recv(&mut self) -> Option<Bytes> {
        let frame = self.rx.recv().await?;
        self.queued_bytes.fetch_sub(frame.len(), Ordering::AcqRel);
        self.queued_frames.fetch_sub(1, Ordering::AcqRel);
        Some(frame)
    }

    fn try_recv(&mut self) -> Option<Bytes> {
        let frame = self.rx.try_recv().ok()?;
        self.queued_bytes.fetch_sub(frame.len(), Ordering::AcqRel);
        self.queued_frames.fetch_sub(1, Ordering::AcqRel);
        Some(frame)
    }
}

fn broadcast_watch_event(
    watch_subs: &Arc<StdMutex<HashMap<u64, OutboundSender>>>,
    epoch: u64,
    height: u64,
    state_hash: [u8; 32],
    payload: Vec<u8>,
) {
    let senders: Vec<(u64, OutboundSender)> = {
        let g = watch_subs.lock().unwrap();
        if g.is_empty() {
            return;
        }
        g.iter().map(|(&id, tx)| (id, tx.clone())).collect()
    };
    let frame = Bytes::from(encode_zap_raw_with(
        ZAP_OP_CLIENT_WATCH_EVENT,
        52 + payload.len(),
        |dst| {
            dst.extend_from_slice(&epoch.to_be_bytes());
            dst.extend_from_slice(&height.to_be_bytes());
            dst.extend_from_slice(&state_hash);
            append_bytes_be(dst, &payload);
        },
    ));
    let mut dead_ids = Vec::new();
    for (id, tx) in senders {
        if !tx.send(frame.clone()) {
            dead_ids.push(id);
        }
    }
    if !dead_ids.is_empty() {
        let mut g = watch_subs.lock().unwrap();
        for id in dead_ids {
            g.remove(&id);
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn accept_loop(
    listener: TcpListener,
    tls_acceptor: Option<TlsAcceptor>,
    tls_cfg: QuasarZapTlsConfig,
    server_node_id: String,
    adapter: Arc<QuasarTree>,
    chain: Arc<QuasarChainTracker>,
    watch_subs: Arc<StdMutex<HashMap<u64, OutboundSender>>>,
    local_emitted_zxids: Arc<StdMutex<BTreeMap<i64, ()>>>,
    apply_gate: Arc<AsyncMutex<()>>,
    chain_rpc: ChainRpcSlot,
    sandbox_rpc: SandboxRpcSlot,
    rns_router: RnsRouterSlot,
    peer_rpc: QuasarPeerRpcSlot,
    kv_engine: Arc<crate::ha::zapdb_kv::ZapdbKvEngine>,
    embedded_kv: Arc<crate::ha::embedded_kv::EmbeddedKvEngine>,
    unified_storage: Arc<crate::ha::unified_storage::UnifiedStorageService>,
    active_connections: Arc<AtomicUsize>,
    next_conn_id: Arc<AtomicU64>,
    max_conns: usize,
    conn_limits: ConnIoLimits,
    shutdown: Arc<AtomicBool>,
    shutdown_notify: Arc<Notify>,
) {
    let mut err_backoff = Duration::from_millis(50);
    loop {
        if shutdown.load(Ordering::Acquire) {
            return;
        }
        let accepted = tokio::select! {
            _ = shutdown_notify.notified() => return,
            res = listener.accept() => res,
        };
        let (stream, _peer) = match accepted {
            Ok(v) => {
                err_backoff = Duration::from_millis(50);
                v
            }
            Err(_) => {
                tokio::select! {
                    _ = shutdown_notify.notified() => return,
                    _ = tokio::time::sleep(err_backoff) => {}
                }
                err_backoff = (err_backoff * 2).min(Duration::from_millis(500));
                continue;
            }
        };
        configure_low_latency_tcp(&stream);
        if active_connections.load(Ordering::Acquire) >= max_conns {
            drop(stream);
            continue;
        }

        let conn_id = next_conn_id.fetch_add(1, Ordering::Relaxed);
        let acceptor = tls_acceptor.clone();
        let tcfg = tls_cfg.clone();
        let node_id = server_node_id.clone();
        let adapter = Arc::clone(&adapter);
        let chain = Arc::clone(&chain);
        let subs = Arc::clone(&watch_subs);
        let emitted = Arc::clone(&local_emitted_zxids);
        let gate = Arc::clone(&apply_gate);
        let chain_rpc_conn = chain_rpc.clone();
        let sandbox_rpc_conn = sandbox_rpc.clone();
        let rns_router_conn = rns_router.clone();
        let peer_rpc_conn = peer_rpc.clone();
        let kv_engine_conn = Arc::clone(&kv_engine);
        let embedded_kv_conn = Arc::clone(&embedded_kv);
        let unified_storage_conn = Arc::clone(&unified_storage);
        let conns = Arc::clone(&active_connections);
        let shut = Arc::clone(&shutdown);
        let shut_notify = Arc::clone(&shutdown_notify);

        conns.fetch_add(1, Ordering::AcqRel);
        tokio::spawn(async move {
            let _guard = ConnGuard {
                conn_id,
                conns,
                subs: Arc::clone(&subs),
            };
            if let Some(acc) = acceptor {
                let tls_stream = match tokio::time::timeout(
                    Duration::from_secs(10),
                    acc.accept(stream),
                )
                .await
                {
                    Ok(Ok(s)) => s,
                    _ => return,
                };
                if verify_negotiated_server_tls(tls_stream.get_ref().1, &tcfg).is_err() {
                    return;
                }
                let peer_identity =
                    crate::ha::zapdb_kv::PeerTenantIdentity::from_server_conn(tls_stream.get_ref().1);
                let (raw_reader, writer) = tokio::io::split(tls_stream);
                serve_connection(
                    conn_id,
                    raw_reader,
                    writer,
                    &node_id,
                    peer_identity,
                    adapter,
                    chain,
                    subs,
                    emitted,
                    gate,
                    chain_rpc_conn,
                    sandbox_rpc_conn,
                    rns_router_conn,
                    peer_rpc_conn,
                    kv_engine_conn,
                    embedded_kv_conn,
                    unified_storage_conn,
                    conn_limits,
                    shut,
                    shut_notify,
                )
                .await;
            } else {
                // Plain TCP uses lock-free `into_split()` instead of `BiLock`-mutexed `split()`.
                let peer_identity = crate::ha::zapdb_kv::PeerTenantIdentity::unauthenticated();
                let (raw_reader, writer) = stream.into_split();
                serve_connection(
                    conn_id,
                    raw_reader,
                    writer,
                    &node_id,
                    peer_identity,
                    adapter,
                    chain,
                    subs,
                    emitted,
                    gate,
                    chain_rpc_conn,
                    sandbox_rpc_conn,
                    rns_router_conn,
                    peer_rpc_conn,
                    kv_engine_conn,
                    embedded_kv_conn,
                    unified_storage_conn,
                    conn_limits,
                    shut,
                    shut_notify,
                )
                .await;
            }
        });
    }
}

struct ConnGuard {
    conn_id: u64,
    conns: Arc<AtomicUsize>,
    subs: Arc<StdMutex<HashMap<u64, OutboundSender>>>,
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
async fn uds_accept_loop(
    listener: tokio::net::UnixListener,
    owner_uid: libc::uid_t,
    server_node_id: String,
    adapter: Arc<QuasarTree>,
    chain: Arc<QuasarChainTracker>,
    watch_subs: Arc<StdMutex<HashMap<u64, OutboundSender>>>,
    local_emitted_zxids: Arc<StdMutex<BTreeMap<i64, ()>>>,
    apply_gate: Arc<AsyncMutex<()>>,
    chain_rpc: ChainRpcSlot,
    sandbox_rpc: SandboxRpcSlot,
    rns_router: RnsRouterSlot,
    peer_rpc: QuasarPeerRpcSlot,
    kv_engine: Arc<crate::ha::zapdb_kv::ZapdbKvEngine>,
    embedded_kv: Arc<crate::ha::embedded_kv::EmbeddedKvEngine>,
    unified_storage: Arc<crate::ha::unified_storage::UnifiedStorageService>,
    active_connections: Arc<AtomicUsize>,
    next_conn_id: Arc<AtomicU64>,
    max_conns: usize,
    conn_limits: ConnIoLimits,
    shutdown: Arc<AtomicBool>,
    shutdown_notify: Arc<Notify>,
) {
    let mut err_backoff = Duration::from_millis(50);
    loop {
        if shutdown.load(Ordering::Acquire) {
            return;
        }
        let accepted = tokio::select! {
            _ = shutdown_notify.notified() => return,
            res = listener.accept() => res,
        };
        let (stream, _peer) = match accepted {
            Ok(v) => {
                err_backoff = Duration::from_millis(50);
                v
            }
            Err(_) => {
                tokio::select! {
                    _ = shutdown_notify.notified() => return,
                    _ = tokio::time::sleep(err_backoff) => {}
                }
                err_backoff = (err_backoff * 2).min(Duration::from_millis(500));
                continue;
            }
        };
        if !peer_cred_matches_uid(&stream, owner_uid) {
            drop(stream);
            continue;
        }
        if active_connections.load(Ordering::Acquire) >= max_conns {
            drop(stream);
            continue;
        }

        let conn_id = next_conn_id.fetch_add(1, Ordering::Relaxed);
        let node_id = server_node_id.clone();
        let adapter = Arc::clone(&adapter);
        let chain = Arc::clone(&chain);
        let subs = Arc::clone(&watch_subs);
        let emitted = Arc::clone(&local_emitted_zxids);
        let gate = Arc::clone(&apply_gate);
        let chain_rpc_conn = chain_rpc.clone();
        let sandbox_rpc_conn = sandbox_rpc.clone();
        let rns_router_conn = rns_router.clone();
        let peer_rpc_conn = peer_rpc.clone();
        let kv_engine_conn = Arc::clone(&kv_engine);
        let embedded_kv_conn = Arc::clone(&embedded_kv);
        let unified_storage_conn = Arc::clone(&unified_storage);
        let conns = Arc::clone(&active_connections);
        let shut = Arc::clone(&shutdown);
        let shut_notify = Arc::clone(&shutdown_notify);

        conns.fetch_add(1, Ordering::AcqRel);
        tokio::spawn(async move {
            let _guard = ConnGuard {
                conn_id,
                conns,
                subs: Arc::clone(&subs),
            };
            let peer_identity = crate::ha::zapdb_kv::PeerTenantIdentity::unauthenticated();
            let (raw_reader, writer) = stream.into_split();
            serve_connection(
                conn_id,
                raw_reader,
                writer,
                &node_id,
                peer_identity,
                adapter,
                chain,
                subs,
                emitted,
                gate,
                chain_rpc_conn,
                sandbox_rpc_conn,
                rns_router_conn,
                peer_rpc_conn,
                kv_engine_conn,
                embedded_kv_conn,
                unified_storage_conn,
                conn_limits,
                shut,
                shut_notify,
            )
            .await;
        });
    }
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.subs.lock().unwrap().remove(&self.conn_id);
        self.conns.fetch_sub(1, Ordering::AcqRel);
    }
}

async fn read_le_frame_into<R: AsyncRead + Unpin>(
    r: &mut R,
    buf: &mut Vec<u8>,
) -> io::Result<bool> {
    let mut len_buf = [0u8; 4];
    let mut got = 0usize;
    while got < 4 {
        let n = r.read(&mut len_buf[got..]).await?;
        if n == 0 {
            if got == 0 {
                return Ok(false);
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "quasar-zap: truncated frame length",
            ));
        }
        got += n;
    }
    let flen = u32::from_le_bytes(len_buf) as usize;
    if flen == 0 || flen > ZAP_MAX_FRAME_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("quasar-zap: invalid frame length {flen}"),
        ));
    }
    buf.resize(flen, 0);
    r.read_exact(buf).await?;
    Ok(true)
}

#[cfg(test)]
pub(crate) async fn read_le_frame<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut payload = Vec::new();
    if read_le_frame_into(r, &mut payload).await? {
        Ok(Some(payload))
    } else {
        Ok(None)
    }
}

pub(crate) async fn write_le_frame<W: AsyncWrite + Unpin>(w: &mut W, frame: &[u8]) -> io::Result<()> {
    let len = frame.len() as u32;
    let len_bytes = len.to_le_bytes();
    if 4 + frame.len() <= ZAP_WRITE_CHUNK_SIZE {
        let mut buf = Vec::with_capacity(4 + frame.len());
        buf.extend_from_slice(&len_bytes);
        buf.extend_from_slice(frame);
        w.write_all(&buf).await?;
    } else {
        let first_take = ZAP_WRITE_CHUNK_SIZE - 4;
        let mut head = Vec::with_capacity(ZAP_WRITE_CHUNK_SIZE);
        head.extend_from_slice(&len_bytes);
        head.extend_from_slice(&frame[..first_take]);
        w.write_all(&head).await?;
        for chunk in frame[first_take..].chunks(ZAP_WRITE_CHUNK_SIZE) {
            tokio::task::yield_now().await;
            w.write_all(chunk).await?;
        }
    }
    w.flush().await
}

/// Writes a single chunk (<= `ZAP_WRITE_CHUNK_SIZE`) and flushes under ONE timeout +
/// abort guard, cutting per-frame `Instant::now()` / `Sleep` / `Notify` overhead in half.
async fn write_chunk_and_flush_with_timeout<W: AsyncWrite + Unpin>(
    w: &mut W,
    data: &[u8],
    write_timeout: Duration,
    writer_abort: &AtomicBool,
    writer_abort_notify: &Notify,
) -> io::Result<()> {
    let abort_fut = writer_abort_notify.notified();
    tokio::pin!(abort_fut);
    if writer_abort.load(Ordering::Acquire) {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "quasar-zap: writer aborted",
        ));
    }
    let io_fut = async {
        w.write_all(data).await?;
        w.flush().await
    };
    tokio::select! {
        biased;
        _ = &mut abort_fut => Err(io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "quasar-zap: writer aborted",
        )),
        res = tokio::time::timeout(write_timeout, io_fut) => match res {
            Ok(inner) => inner,
            Err(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "quasar-zap: write progress timeout",
            )),
        }
    }
}

async fn write_slice_with_timeout<W: AsyncWrite + Unpin>(
    w: &mut W,
    data: &[u8],
    write_timeout: Duration,
    writer_abort: &AtomicBool,
    writer_abort_notify: &Notify,
) -> io::Result<()> {
    let mut offset = 0usize;
    while offset < data.len() {
        let abort_fut = writer_abort_notify.notified();
        tokio::pin!(abort_fut);
        if writer_abort.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "quasar-zap: writer aborted",
            ));
        }
        let end = (offset + ZAP_WRITE_CHUNK_SIZE).min(data.len());
        let chunk = &data[offset..end];
        tokio::select! {
            biased;
            _ = &mut abort_fut => {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "quasar-zap: writer aborted",
                ));
            }
            res = tokio::time::timeout(write_timeout, w.write_all(chunk)) => {
                match res {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => return Err(e),
                    Err(_) => {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "quasar-zap: write progress timeout",
                        ));
                    }
                }
            }
        }
        offset = end;
        if offset < data.len() {
            // Yield between 64 KiB chunks so ReadHalf on tokio::io::split(TlsStream)
            // gets fair mutex access and keeps draining pipelined Recv-Q concurrently.
            tokio::task::yield_now().await;
        }
    }
    Ok(())
}

async fn flush_with_timeout<W: AsyncWrite + Unpin>(
    w: &mut W,
    write_timeout: Duration,
    writer_abort: &AtomicBool,
    writer_abort_notify: &Notify,
) -> io::Result<()> {
    let abort_fut = writer_abort_notify.notified();
    tokio::pin!(abort_fut);
    if writer_abort.load(Ordering::Acquire) {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "quasar-zap: writer aborted",
        ));
    }
    tokio::select! {
        biased;
        _ = &mut abort_fut => Err(io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "quasar-zap: writer aborted",
        )),
        res = tokio::time::timeout(write_timeout, w.flush()) => match res {
            Ok(inner) => inner,
            Err(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "quasar-zap: flush timeout",
            )),
        }
    }
}

#[inline]
fn zap_header_op(raw: &[u8]) -> Option<u16> {
    if raw.len() < ZAP_HEADER_SIZE || &raw[0..4] != b"ZAP\0" {
        return None;
    }
    let ver = u16::from_le_bytes([raw[4], raw[5]]);
    if ver != 1 && ver != ZAP_WIRE_VERSION_2 {
        return None;
    }
    let flags = u16::from_le_bytes([raw[6], raw[7]]);
    Some(flags >> 8)
}

/// Serves direct `:19653`-compatible `[be32 frame_len][ZAP\0 0x82 OpRequest]`
/// Chain RPC frames multiplexed onto the unified Pure-PQ ZAP listener (`:9999`).
async fn serve_direct_chain_zap<R, W>(
    mut reader: BufReader<R>,
    mut writer: W,
    mut read_buf: Vec<u8>,
    chain_rpc: ChainRpcSlot,
    sandbox_rpc: SandboxRpcSlot,
    write_timeout: Duration,
    shutdown: Arc<AtomicBool>,
    shutdown_notify: Arc<Notify>,
) where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    const DIRECT_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
    let mut resp_msg = Vec::with_capacity(4096);
    let mut wbuf = Vec::with_capacity(4096);
    let mut have_first = true;

    loop {
        if shutdown.load(Ordering::Acquire) {
            break;
        }
        if !have_first {
            let shut_fut = shutdown_notify.notified();
            tokio::pin!(shut_fut);
            if shutdown.load(Ordering::Acquire) {
                break;
            }
            let got = tokio::select! {
                _ = &mut shut_fut => break,
                res = tokio::time::timeout(
                    DIRECT_IDLE_TIMEOUT,
                    crate::chain_native_zap::read_zap_frame(&mut reader, &mut read_buf),
                ) => matches!(res, Ok(Ok(true))),
            };
            if !got {
                break;
            }
        }
        have_first = false;

        if crate::chain_native_zap::dispatch_op_request_with_sandbox_into(
            &read_buf,
            chain_rpc.get(),
            sandbox_rpc.get(),
            &mut resp_msg,
        )
        .await
        .is_err()
        {
            break;
        }
        if !matches!(
            tokio::time::timeout(
                write_timeout,
                crate::chain_native_zap::write_zap_frame(&mut writer, &mut wbuf, &resp_msg),
            )
            .await,
            Ok(Ok(()))
        ) {
            break;
        }
    }
    let _ = tokio::time::timeout(Duration::from_secs(2), writer.shutdown()).await;
}

#[allow(clippy::too_many_arguments)]
async fn serve_connection<R, W>(
    conn_id: u64,
    raw_reader: R,
    mut writer: W,
    server_node_id: &str,
    peer_identity: crate::ha::zapdb_kv::PeerTenantIdentity,
    adapter: Arc<QuasarTree>,
    chain: Arc<QuasarChainTracker>,
    watch_subs: Arc<StdMutex<HashMap<u64, OutboundSender>>>,
    local_emitted_zxids: Arc<StdMutex<BTreeMap<i64, ()>>>,
    apply_gate: Arc<AsyncMutex<()>>,
    chain_rpc: ChainRpcSlot,
    sandbox_rpc: SandboxRpcSlot,
    rns_router: RnsRouterSlot,
    peer_rpc: QuasarPeerRpcSlot,
    kv_engine: Arc<crate::ha::zapdb_kv::ZapdbKvEngine>,
    embedded_kv: Arc<crate::ha::embedded_kv::EmbeddedKvEngine>,
    unified_storage: Arc<crate::ha::unified_storage::UnifiedStorageService>,
    conn_limits: ConnIoLimits,
    shutdown: Arc<AtomicBool>,
    shutdown_notify: Arc<Notify>,
) where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    // Buffer incoming TCP/TLS reads so each frame header + payload (and pipelined bursts)
    // drain in one syscall instead of two separate reads per frame.
    let mut reader = BufReader::with_capacity(16 * 1024, raw_reader);
    let mut read_buf = Vec::<u8>::with_capacity(4096);

    // 1. Auto-detect framing on the first 4-byte length prefix / magic:
    //    - Direct Quasar Peer consensus ZAP1 (`b"ZAP1"`),
    //    - Direct binary ZAP KV / Unified Storage (`b"ZAP\0"`),
    //    - Standard Quasar ZAP v2 NodeID Handshake (`[4B LE len=80][80B ZAP handshake]`), or
    //    - Direct Chain Native ZAP / ZapDB KV (`[4B BE len][ZAP\0 ...]`).
    let mut len_buf = [0u8; 4];
    let first_hdr = tokio::time::timeout(Duration::from_secs(10), async {
        let mut got = 0usize;
        while got < 4 {
            let n = reader.read(&mut len_buf[got..]).await?;
            if n == 0 {
                return Ok::<bool, io::Error>(false);
            }
            got += n;
        }
        Ok(true)
    })
    .await;
    if !matches!(first_hdr, Ok(Ok(true))) {
        return;
    }
    if len_buf == crate::ha::zap::ZAP_MAGIC {
        if let Some(peer_backend) = peer_rpc.get() {
            peer_backend
                .serve_multiplexed_peer_stream(
                    len_buf,
                    reader,
                    writer,
                    shutdown,
                    shutdown_notify,
                )
                .await;
        }
        return;
    }
    if &len_buf == crate::ha::kv_zap::ZAP_KV_MAGIC {
        let mut hdr = [0u8; crate::ha::kv_zap::ZAP_KV_HEADER_SIZE];
        hdr[0..4].copy_from_slice(&len_buf);
        if !matches!(
            tokio::time::timeout(
                Duration::from_secs(10),
                reader.read_exact(&mut hdr[4..crate::ha::kv_zap::ZAP_KV_HEADER_SIZE]),
            )
            .await,
            Ok(Ok(_))
        ) {
            return;
        }
        let msg_type = u16::from_le_bytes([hdr[6], hdr[7]]);
        if msg_type == crate::ha::kv_zap::ZAP_MSG_KV_BIN {
            crate::ha::embedded_kv::serve_direct_zap_kv_from_header(
                hdr,
                reader,
                writer,
                embedded_kv,
                conn_limits.write_timeout,
                shutdown,
                shutdown_notify,
            )
            .await;
        } else if crate::ha::unified_storage::is_unified_store_op(msg_type) {
            crate::ha::unified_storage::serve_direct_store_from_header(
                hdr,
                reader,
                writer,
                unified_storage,
                crate::ha::unified_storage::NamespaceAcl::allow_all(),
                conn_limits.write_timeout,
                shutdown,
                shutdown_notify,
            )
            .await;
        }
        return;
    }
    let len_le = u32::from_le_bytes(len_buf) as usize;
    let len_be = u32::from_be_bytes(len_buf) as usize;
    let is_quasar_handshake = len_le == ZAP_HEADER_SIZE + 64
        || (len_le >= ZAP_HEADER_SIZE + 64 && len_le <= 1024 && len_be > ZAP_MAX_FRAME_SIZE);
    if !is_quasar_handshake {
        if !(crate::chain_native_zap::ZAP_HEADER_SIZE..=crate::chain_native_zap::MAX_FRAME_SIZE)
            .contains(&len_be)
        {
            return;
        }
        read_buf.resize(len_be, 0);
        if !matches!(
            tokio::time::timeout(Duration::from_secs(10), reader.read_exact(&mut read_buf)).await,
            Ok(Ok(_))
        ) {
            return;
        }
        if crate::ha::unified_storage::is_unified_store_frame(&read_buf) {
            crate::ha::unified_storage::serve_direct_be_store(
                reader,
                writer,
                read_buf,
                unified_storage,
                crate::ha::unified_storage::NamespaceAcl::allow_all(),
                conn_limits.write_timeout,
                shutdown,
                shutdown_notify,
            )
            .await;
            return;
        }
        match zap_header_op(&read_buf) {
            Some(crate::chain_native_zap::MSG_TYPE_OP_REQUEST) => {
                serve_direct_chain_zap(
                    reader,
                    writer,
                    read_buf,
                    chain_rpc,
                    sandbox_rpc,
                    conn_limits.write_timeout,
                    shutdown,
                    shutdown_notify,
                )
                .await;
            }
            Some(op) if crate::ha::zapdb_kv::is_zapdb_kv_op(op) => {
                crate::ha::zapdb_kv::serve_direct_zapdb_kv(
                    reader,
                    writer,
                    read_buf,
                    conn_id,
                    peer_identity,
                    kv_engine,
                    conn_limits.write_timeout,
                    shutdown,
                    shutdown_notify,
                )
                .await;
            }
            _ => {}
        }
        return;
    }

    read_buf.resize(len_le, 0);
    if !matches!(
        tokio::time::timeout(Duration::from_secs(10), reader.read_exact(&mut read_buf)).await,
        Ok(Ok(_))
    ) {
        return;
    }
    let Some(peer_node_id) = decode_zap_node_id_handshake(&read_buf) else {
        return;
    };
    let srv_hs = encode_zap_node_id_handshake(server_node_id);
    if tokio::time::timeout(
        conn_limits.write_timeout.min(Duration::from_secs(10)),
        write_le_frame(&mut writer, &srv_hs),
    )
    .await
    .map_or(true, |r| r.is_err())
    {
        return;
    }

    // Per-connection session & full-duplex lifecycle state.
    let conn_session_id = Arc::new(AtomicU64::new(0));
    let conn_session_ttl_ms = Arc::new(AtomicU64::new(30_000));
    let conn_last_hb_ms = Arc::new(AtomicU64::new(0));
    let conn_closed = Arc::new(AtomicBool::new(false));
    let conn_session_expired = Arc::new(AtomicBool::new(false));
    let conn_dead_notify = Arc::new(Notify::new());
    let writer_abort = Arc::new(AtomicBool::new(false));
    let writer_abort_notify = Arc::new(Notify::new());
    let kv_state = Arc::new(crate::ha::quasar_zap_kv::KvConnState::new());
    let embedded_kv_session = Arc::new(AsyncMutex::new(
        crate::ha::embedded_kv::KvSessionState::new(embedded_kv.requires_auth()),
    ));
    let chain_rpc_sem = Arc::new(Semaphore::new(64));

    // 2. Dedicated outbound writer task so concurrent 0x39 acks, 0x3A reads, 0x3D apply
    //    replies, and 0x3C watch pushes multiplex on ONE TCP/TLS stream with zero HOL blocking,
    //    chunked full-duplex fairness, per-chunk write-progress timeout, and bounded backlog.
    let (out_tx, mut out_rx) = OutboundSender::channel(
        conn_limits,
        Arc::clone(&conn_closed),
        Arc::clone(&conn_dead_notify),
        Arc::clone(&writer_abort),
        Arc::clone(&writer_abort_notify),
    );
    let zapdb_kv_conn = Arc::new(crate::ha::zapdb_kv::KvPubSubConn::new(
        conn_id,
        Arc::clone(&kv_engine),
        crate::ha::zapdb_kv::PubSubSink::CorrelatedLe32(out_tx.clone()),
    ));
    let mut writer_task = {
        let subs_w = Arc::clone(&watch_subs);
        let closed_w = Arc::clone(&conn_closed);
        let dead_notify_w = Arc::clone(&conn_dead_notify);
        let abort_w = Arc::clone(&writer_abort);
        let abort_notify_w = Arc::clone(&writer_abort_notify);
        let write_timeout = conn_limits.write_timeout;

        tokio::spawn(async move {
            let mut batch_buf = Vec::<u8>::with_capacity(4096);
            let mut pending_frame: Option<Bytes> = None;
            let mut write_failed = false;

            loop {
                if abort_w.load(Ordering::Acquire) {
                    write_failed = true;
                    break;
                }
                let first_frame = match pending_frame.take() {
                    Some(f) => f,
                    None => {
                        let abort_fut = abort_notify_w.notified();
                        tokio::pin!(abort_fut);
                        if abort_w.load(Ordering::Acquire) {
                            write_failed = true;
                            break;
                        }
                        tokio::select! {
                            biased;
                            _ = &mut abort_fut => {
                                write_failed = true;
                                break;
                            }
                            maybe_frame = out_rx.recv() => match maybe_frame {
                                Some(f) => f,
                                None => break,
                            }
                        }
                    }
                };
                if abort_w.load(Ordering::Acquire) {
                    write_failed = true;
                    break;
                }

                batch_buf.clear();
                let len_bytes = (first_frame.len() as u32).to_le_bytes();

                if 4 + first_frame.len() <= ZAP_WRITE_CHUNK_SIZE {
                    batch_buf.extend_from_slice(&len_bytes);
                    batch_buf.extend_from_slice(&first_frame);
                    while let Some(next) = out_rx.try_recv() {
                        if batch_buf.len() + 4 + next.len() <= ZAP_WRITE_CHUNK_SIZE {
                            batch_buf.extend_from_slice(&(next.len() as u32).to_le_bytes());
                            batch_buf.extend_from_slice(&next);
                        } else {
                            pending_frame = Some(next);
                            break;
                        }
                    }
                    if write_chunk_and_flush_with_timeout(
                        &mut writer,
                        &batch_buf,
                        write_timeout,
                        &abort_w,
                        &abort_notify_w,
                    )
                    .await
                    .is_err()
                    {
                        write_failed = true;
                        break;
                    }
                } else {
                    let first_take = (ZAP_WRITE_CHUNK_SIZE - 4).min(first_frame.len());
                    batch_buf.extend_from_slice(&len_bytes);
                    batch_buf.extend_from_slice(&first_frame[..first_take]);
                    if write_slice_with_timeout(
                        &mut writer,
                        &batch_buf,
                        write_timeout,
                        &abort_w,
                        &abort_notify_w,
                    )
                    .await
                    .is_err()
                    {
                        write_failed = true;
                        break;
                    }
                    if first_take < first_frame.len() {
                        tokio::task::yield_now().await;
                        if write_slice_with_timeout(
                            &mut writer,
                            &first_frame[first_take..],
                            write_timeout,
                            &abort_w,
                            &abort_notify_w,
                        )
                        .await
                        .is_err()
                        {
                            write_failed = true;
                            break;
                        }
                    }
                    if flush_with_timeout(&mut writer, write_timeout, &abort_w, &abort_notify_w)
                        .await
                        .is_err()
                    {
                        write_failed = true;
                        break;
                    }
                }
            }

            // Always remove from `watch_subs` on writer exit; on write failure/timeout also
            // wake the reader/worker immediately so the dead connection never lingers.
            subs_w.lock().unwrap().remove(&conn_id);
            if write_failed {
                closed_w.store(true, Ordering::Release);
                dead_notify_w.notify_waiters();
            } else {
                let _ = tokio::time::timeout(Duration::from_secs(2), writer.shutdown()).await;
            }
        })
    };

    // Per-connection FIFO worker: QuasarTree strictly requires
    // pipelined requests on one session/connection (e.g. parent->child creates and
    // write-then-read) to execute in exact arrival order. Spawning a task per frame
    // violates FIFO under Tokio's LIFO scheduling slot. Immediate 0x39 correlated
    // ACKs still fire in the read loop below so TCP pipelining stays non-blocking,
    // while cross-connection concurrency remains full.
    enum ConnWork {
        ApplyBatch {
            req_id: u64,
            include_cert: bool,
            items: Vec<Vec<u8>>,
        },
        ReadLinearizable {
            corr_id: u32,
            payload: Vec<u8>,
        },
        LeaseOp {
            corr_id: u32,
            op: u16,
            payload: Vec<u8>,
        },
    }

    let (work_tx, mut work_rx) = mpsc::unbounded_channel::<ConnWork>();
    let pending_work = Arc::new(AtomicUsize::new(0));
    let mut worker_task = {
        let adapter_c = Arc::clone(&adapter);
        let chain_c = Arc::clone(&chain);
        let subs_c = Arc::clone(&watch_subs);
        let emitted_c = Arc::clone(&local_emitted_zxids);
        let gate_c = Arc::clone(&apply_gate);
        let out_tx_c = out_tx.clone();
        let sess_c = Arc::clone(&conn_session_id);
        let sess_ttl_c = Arc::clone(&conn_session_ttl_ms);
        let last_hb_c = Arc::clone(&conn_last_hb_ms);
        let closed_c = Arc::clone(&conn_closed);
        let sess_expired_c = Arc::clone(&conn_session_expired);
        let dead_notify_c = Arc::clone(&conn_dead_notify);
        let pending_c = Arc::clone(&pending_work);

        struct PendingGuard<'a>(&'a AtomicUsize);
        impl Drop for PendingGuard<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::AcqRel);
            }
        }

        tokio::spawn(async move {
            while let Some(work) = work_rx.recv().await {
                let _pending_guard = PendingGuard(&pending_c);
                if closed_c.load(Ordering::Acquire) {
                    break;
                }
                match work {
                    ConnWork::ApplyBatch {
                        req_id,
                        include_cert,
                        items,
                    } => {
                        // Serialize batch commit + monotonic (epoch, height, StateHash) emission so
                        // pipelined replies across connections NEVER regress in height.
                        let _guard = gate_c.lock().await;
                        let mut results = Vec::with_capacity(items.len());
                        let mut watch_payloads = Vec::<Vec<u8>>::new();
                        let mut last_zxid = adapter_c.last_committed_index();
                        let mut batch_err: Option<String> = None;
                        let mut close_session = false;

                        for raw_item in &items {
                            match execute_mutation(
                                &adapter_c,
                                raw_item,
                                &sess_c,
                                &sess_ttl_c,
                                &last_hb_c,
                                &mut watch_payloads,
                            )
                            .await
                            {
                                Ok((resp_bytes, zxid, terminal)) => {
                                    last_zxid = last_zxid.max(zxid);
                                    record_local_zxid(&emitted_c, zxid);
                                    results.push(QuasarResult {
                                        data: resp_bytes,
                                        err: String::new(),
                                    });
                                    if terminal {
                                        close_session = true;
                                        if results.len() < items.len() {
                                            batch_err = Some("session ended during batch".into());
                                        }
                                        break;
                                    }
                                }
                                Err(e) => {
                                    batch_err = Some(e);
                                    break;
                                }
                            }
                        }

                        if let Some(err) = batch_err {
                            // Items before the failure are already committed. The
                            // reply carries their results and says so; a bare
                            // failure would read as "nothing applied".
                            let reply = QuasarApplyResponse {
                                req_id,
                                ok: false,
                                err: batch_failure(results.len(), items.len(), &err),
                                epoch: 0,
                                height: 0,
                                state_hash: [0u8; 32],
                                results,
                                cert: None,
                            };
                            let reply_zap = encode_zap_raw_with(
                                ZAP_OP_CLIENT_APPLY_REPLY,
                                quasar_apply_resp_est_len(&reply),
                                |dst| append_quasar_apply_resp(dst, &reply),
                            );
                            if !out_tx_c.send(reply_zap) {
                                break;
                            }
                        } else {
                            let term = adapter_c.backend_status().term;
                            chain_c.commit_and_dispatch(
                                term,
                                last_zxid,
                                &items,
                                include_cert,
                                req_id,
                                results,
                                &out_tx_c,
                                watch_payloads,
                                &subs_c,
                            );
                        }
                        if close_session {
                            // Deliver the terminal result before the client reconnects.
                            sess_expired_c.store(true, Ordering::Release);
                            closed_c.store(true, Ordering::Release);
                            dead_notify_c.notify_waiters();
                            break;
                        }
                    }
                    ConnWork::ReadLinearizable { corr_id, payload } => {
                        let sid = sess_c.load(Ordering::Acquire) as i64;
                        let session_opt = if sid > 0 { Some(sid) } else { None };
                        if let Some(s) = session_opt {
                            let ttl_ms = sess_ttl_c.load(Ordering::Acquire).max(100);
                            maybe_heartbeat_session(&adapter_c, s, ttl_ms, &last_hb_c).await;
                        }
                        let mut saw_expired = false;
                        match execute_read_query(&adapter_c, &payload, session_opt).await {
                            Ok((data, zxid, is_expired)) => {
                                if is_expired {
                                    saw_expired = true;
                                }
                                let term = adapter_c.backend_status().term;
                                let frame = build_ok_read_resp_frame(corr_id, data);
                                chain_c.snapshot_and_send_read(term, zxid, frame, &out_tx_c);
                            }
                            Err(err) => {
                                let resp = QuasarReadResponse {
                                    ok: false,
                                    err,
                                    epoch: 0,
                                    height: 0,
                                    state_hash: [0u8; 32],
                                    data: Vec::new(),
                                };
                                let frame = encode_correlated_zap_raw_with(
                                    corr_id,
                                    ZAP_REQ_FLAG_RESP,
                                    ZAP_OP_CLIENT_READ_LINEARIZABLE,
                                    64 + resp.err.len(),
                                    |dst| append_quasar_read_resp(dst, &resp),
                                );
                                if !out_tx_c.send(frame) {
                                    break;
                                }
                            }
                        }
                        if saw_expired {
                            sess_expired_c.store(true, Ordering::Release);
                            closed_c.store(true, Ordering::Release);
                            dead_notify_c.notify_waiters();
                            break;
                        }
                    }
                    ConnWork::LeaseOp {
                        corr_id,
                        op,
                        payload,
                    } => {
                        let (resp_op, resp) = match op {
                            ZAP_OP_LEASE_GET => (
                                ZAP_OP_LEASE_GET_RESP,
                                execute_lease_get(&adapter_c, &payload).await,
                            ),
                            ZAP_OP_LEASE_CREATE => {
                                let _guard = gate_c.lock().await;
                                (
                                    ZAP_OP_LEASE_CREATE_RESP,
                                    execute_lease_create(&adapter_c, &payload).await,
                                )
                            }
                            ZAP_OP_LEASE_CAS => {
                                let _guard = gate_c.lock().await;
                                (
                                    ZAP_OP_LEASE_CAS_RESP,
                                    execute_lease_cas(&adapter_c, &payload).await,
                                )
                            }
                            _ => (
                                op,
                                LeaseZapResp::err(
                                    LEASE_ERR_MALFORMED,
                                    format!("unsupported lease opcode 0x{op:02x}"),
                                ),
                            ),
                        };
                        let frame = encode_correlated_lease_resp(corr_id, resp_op, &resp);
                        if !out_tx_c.send(frame) {
                            break;
                        }
                    }
                }
            }
        })
    };

    // 3. Main frame dispatch loop.
    enum ReadExit {
        /// Client half-closed cleanly (`Ok(None)`) or worker signaled clean `ZSESSIONEXPIRED`.
        CleanDrain,
        /// Transport error, writer failure/overflow, or server shutdown — abort immediately.
        Abort,
    }
    let read_exit = loop {
        if read_buf.capacity() > 64 * 1024 {
            read_buf.clear();
            read_buf.shrink_to(16 * 1024);
        }
        let dead_fut = conn_dead_notify.notified();
        tokio::pin!(dead_fut);
        let shut_fut = shutdown_notify.notified();
        tokio::pin!(shut_fut);
        if shutdown.load(Ordering::Acquire) {
            break ReadExit::Abort;
        }
        if conn_closed.load(Ordering::Acquire) {
            break if conn_session_expired.load(Ordering::Acquire)
                && !writer_abort.load(Ordering::Acquire)
            {
                ReadExit::CleanDrain
            } else {
                ReadExit::Abort
            };
        }
        tokio::select! {
            _ = &mut shut_fut => {
                break ReadExit::Abort;
            }
            _ = &mut dead_fut => {
                break if conn_session_expired.load(Ordering::Acquire)
                    && !writer_abort.load(Ordering::Acquire)
                {
                    ReadExit::CleanDrain
                } else {
                    ReadExit::Abort
                };
            }
            res = read_le_frame_into(&mut reader, &mut read_buf) => match res {
                Ok(true) => {}
                Ok(false) => {
                    break ReadExit::CleanDrain;
                }
                Err(_) => {
                    break ReadExit::Abort;
                }
            }
        }

        let Some((corr_id, flag, inner_zap)) = unwrap_zap_correlated(&read_buf) else {
            continue;
        };
        if flag != ZAP_REQ_FLAG_REQ {
            continue;
        }
        // Check `MsgTypeOpRequest (0x82)` BEFORE `decode_zap_raw_view`, because
        // `edge.OpRequest` uses a 64-byte structured root object instead of a
        // single root bytes slot (`0x39`–`0x4F`).
        if zap_header_op(inner_zap) == Some(crate::chain_native_zap::MSG_TYPE_OP_REQUEST) {
            let raw_op_req = inner_zap.to_vec();
            let dispatch = chain_rpc.get();
            let sb_dispatch = sandbox_rpc.get();
            let out_tx_rpc = out_tx.clone();
            let chain_sem = Arc::clone(&chain_rpc_sem);
            tokio::spawn(async move {
                let Ok(_permit) = chain_sem.acquire_owned().await else {
                    return;
                };
                let resp_msg = match crate::chain_native_zap::dispatch_op_request_frame_with_sandbox(
                    &raw_op_req,
                    dispatch,
                    sb_dispatch,
                )
                .await
                {
                    Ok(bytes) => bytes,
                    Err(err) => {
                        let body = serde_json::json!({ "error": err }).to_string();
                        crate::chain_native_zap::encode_op_response(
                            400,
                            0,
                            &[("Content-Type", "application/json")],
                            body.as_bytes(),
                        )
                    }
                };
                let frame = wrap_zap_correlated(corr_id, ZAP_REQ_FLAG_RESP, &resp_msg);
                let _ = out_tx_rpc.send(frame);
            });
            continue;
        }
        // Route pure binary ZAP v1 KV (`ZAP_MSG_KV_BIN = 302`) directly to `EmbeddedKvEngine`
        // BEFORE `decode_zap_raw_view`, because ZAP v1 carries unshifted `msg_type = 302`
        // with a 20-byte root object matching `kv_zap.rs`.
        if crate::ha::embedded_kv::is_zap_kv_bin_frame(inner_zap) {
            crate::ha::embedded_kv::dispatch_correlated_zap_kv_frame(
                corr_id,
                inner_zap.to_vec(),
                Arc::clone(&embedded_kv),
                Arc::clone(&embedded_kv_session),
                out_tx.clone(),
            );
            continue;
        }
        // Route pure binary ZAP Unified ZapDB Storage (`304..=308`) directly to
        // `UnifiedStorageService` BEFORE `decode_zap_raw_view` (unshifted `u16` opcode).
        if crate::ha::unified_storage::is_unified_store_frame(inner_zap) {
            crate::ha::unified_storage::dispatch_correlated_store_frame(
                corr_id,
                inner_zap.to_vec(),
                Arc::clone(&unified_storage),
                out_tx.clone(),
            );
            continue;
        }
        let Some((op, payload)) = decode_zap_raw_view(inner_zap) else {
            continue;
        };

        match op {
            ZAP_OP_CLIENT_APPLY_BATCH => {
                let parsed = decode_quasar_apply_req(payload);
                let Some((req_id, include_cert, items)) = parsed else {
                    let ack = QuasarFinalizedAck {
                        ok: false,
                        height: chain.last_height(),
                        err: "malformed ApplyBatch request".into(),
                    };
                    if !out_tx.send(encode_correlated_zap_raw_with(
                        corr_id,
                        ZAP_REQ_FLAG_RESP,
                        ZAP_OP_CLIENT_APPLY_BATCH,
                        16 + ack.err.len(),
                        |dst| append_quasar_finalized_ack(dst, &ack),
                    )) {
                        break ReadExit::Abort;
                    }
                    continue;
                };

                // Immediate correlated ACK on 0x39 so subsequent pipelined writes enter
                // without head-of-line blocking, while the per-connection FIFO worker
                // preserves strict FIFO arrival ordering.
                let ack = QuasarFinalizedAck {
                    ok: true,
                    height: chain.last_height(),
                    err: String::new(),
                };
                if !out_tx.send(encode_correlated_zap_raw_with(
                    corr_id,
                    ZAP_REQ_FLAG_RESP,
                    ZAP_OP_CLIENT_APPLY_BATCH,
                    16,
                    |dst| append_quasar_finalized_ack(dst, &ack),
                )) {
                    break ReadExit::Abort;
                }

                pending_work.fetch_add(1, Ordering::AcqRel);
                if work_tx
                    .send(ConnWork::ApplyBatch {
                        req_id,
                        include_cert,
                        items,
                    })
                    .is_err()
                {
                    pending_work.fetch_sub(1, Ordering::AcqRel);
                    break if conn_session_expired.load(Ordering::Acquire) {
                        ReadExit::CleanDrain
                    } else {
                        ReadExit::Abort
                    };
                }
            }
            ZAP_OP_CLIENT_READ_LINEARIZABLE if pending_work.load(Ordering::Acquire) == 0 => {
                // Fast path: no prior in-flight work on this connection, so executing the
                // linearizable read inline preserves strict FIFO while eliminating payload
                // copy, mpsc hop, and worker wakeup. `out_tx.send` is non-blocking so the
                // read loop resumes draining Recv-Q immediately while `writer_task` streams.
                let sid = conn_session_id.load(Ordering::Acquire) as i64;
                let session_opt = if sid > 0 { Some(sid) } else { None };
                if let Some(s) = session_opt {
                    let ttl_ms = conn_session_ttl_ms.load(Ordering::Acquire).max(100);
                    maybe_heartbeat_session(&adapter, s, ttl_ms, &conn_last_hb_ms).await;
                }
                let mut saw_expired = false;
                match execute_read_query(&adapter, payload, session_opt).await {
                    Ok((data, zxid, is_expired)) => {
                        if is_expired {
                            saw_expired = true;
                        }
                        let term = adapter.backend_status().term;
                        let frame = build_ok_read_resp_frame(corr_id, data);
                        chain.snapshot_and_send_read(term, zxid, frame, &out_tx);
                    }
                    Err(err) => {
                        let resp = QuasarReadResponse {
                            ok: false,
                            err,
                            epoch: 0,
                            height: 0,
                            state_hash: [0u8; 32],
                            data: Vec::new(),
                        };
                        let frame = encode_correlated_zap_raw_with(
                            corr_id,
                            ZAP_REQ_FLAG_RESP,
                            ZAP_OP_CLIENT_READ_LINEARIZABLE,
                            64 + resp.err.len(),
                            |dst| append_quasar_read_resp(dst, &resp),
                        );
                        if !out_tx.send(frame) {
                            break ReadExit::Abort;
                        }
                    }
                }
                if saw_expired {
                    conn_session_expired.store(true, Ordering::Release);
                    conn_closed.store(true, Ordering::Release);
                    conn_dead_notify.notify_waiters();
                    break ReadExit::CleanDrain;
                }
            }
            ZAP_OP_CLIENT_READ_LINEARIZABLE => {
                pending_work.fetch_add(1, Ordering::AcqRel);
                if work_tx
                    .send(ConnWork::ReadLinearizable {
                        corr_id,
                        payload: payload.to_vec(),
                    })
                    .is_err()
                {
                    pending_work.fetch_sub(1, Ordering::AcqRel);
                    break if conn_session_expired.load(Ordering::Acquire) {
                        ReadExit::CleanDrain
                    } else {
                        ReadExit::Abort
                    };
                }
            }
            ZAP_OP_CLIENT_WATCH_SUBSCRIBE => {
                let subscribe = payload.first().is_some_and(|&b| b != 0);
                if !conn_closed.load(Ordering::Acquire) {
                    let mut g = watch_subs.lock().unwrap();
                    if subscribe {
                        g.insert(conn_id, out_tx.clone());
                    } else {
                        g.remove(&conn_id);
                    }
                }
                let ack = QuasarFinalizedAck {
                    ok: true,
                    height: chain.last_height(),
                    err: String::new(),
                };
                if !out_tx.send(encode_correlated_zap_raw_with(
                    corr_id,
                    ZAP_REQ_FLAG_RESP,
                    ZAP_OP_CLIENT_WATCH_SUBSCRIBE,
                    16,
                    |dst| append_quasar_finalized_ack(dst, &ack),
                )) {
                    break ReadExit::Abort;
                }
            }
            ZAP_OP_LEASE_GET if pending_work.load(Ordering::Acquire) == 0 => {
                // Fast path: no prior in-flight work on this connection, so executing
                // the small read-only LEASE_GET inline preserves strict FIFO while
                // eliminating payload copy, mpsc hop, and worker task wakeup.
                let resp = execute_lease_get(&adapter, payload).await;
                let frame = encode_correlated_lease_resp(corr_id, ZAP_OP_LEASE_GET_RESP, &resp);
                if !out_tx.send(frame) {
                    break ReadExit::Abort;
                }
            }
            ZAP_OP_LEASE_GET | ZAP_OP_LEASE_CREATE | ZAP_OP_LEASE_CAS => {
                pending_work.fetch_add(1, Ordering::AcqRel);
                if work_tx
                    .send(ConnWork::LeaseOp {
                        corr_id,
                        op,
                        payload: payload.to_vec(),
                    })
                    .is_err()
                {
                    pending_work.fetch_sub(1, Ordering::AcqRel);
                    break ReadExit::Abort;
                }
            }
            crate::ha::quasar_zap_kv::ZAP_OP_KV_GET
            | crate::ha::quasar_zap_kv::ZAP_OP_KV_RANGE
            | crate::ha::quasar_zap_kv::ZAP_OP_KV_CREATE
            | crate::ha::quasar_zap_kv::ZAP_OP_KV_UPDATE_CAS
            | crate::ha::quasar_zap_kv::ZAP_OP_KV_DELETE
            | crate::ha::quasar_zap_kv::ZAP_OP_KV_COMPACT
            | crate::ha::quasar_zap_kv::ZAP_OP_KV_WATCH
            | crate::ha::quasar_zap_kv::ZAP_OP_KV_WATCH_CANCEL
            | crate::ha::quasar_zap_kv::ZAP_OP_KV_STATUS => {
                crate::ha::quasar_zap_kv::dispatch_kv_frame(
                    op,
                    corr_id,
                    payload.to_vec(),
                    Arc::clone(adapter.backend()),
                    out_tx.clone(),
                    Arc::clone(&kv_state),
                );
            }
            ZAP_OP_QUASAR_PEER_RPC => {
                let raw_peer_frame = payload.to_vec();
                let peer_backend = peer_rpc.get();
                let out_tx_peer = out_tx.clone();
                let peer_sem = Arc::clone(&chain_rpc_sem);
                tokio::spawn(async move {
                    let Ok(_permit) = peer_sem.acquire_owned().await else {
                        return;
                    };
                    let resp_bytes = match peer_backend {
                        Some(backend) => {
                            let mut cursor = std::io::Cursor::new(&raw_peer_frame[..]);
                            match crate::ha::zap::read_frame(&mut cursor) {
                                Ok(Some((req_frame, _))) => {
                                    let req_id = req_frame.req_id;
                                    let mut resp_frame = backend.handle_peer_frame(req_frame).await;
                                    resp_frame.req_id = req_id;
                                    crate::ha::zap::encode_frame(&resp_frame).unwrap_or_default()
                                }
                                _ => Vec::new(),
                            }
                        }
                        None => Vec::new(),
                    };
                    let frame = encode_correlated_zap_raw(
                        corr_id,
                        ZAP_REQ_FLAG_RESP,
                        ZAP_OP_QUASAR_PEER_RPC_RESP,
                        &resp_bytes,
                    );
                    let _ = out_tx_peer.send(frame);
                });
            }
            ZAP_OP_MESH_ANNOUNCE => {
                let ack = match rns_router.get() {
                    Some(router) => match crate::mesh_rns::RnsAnnounce::decode_wire(payload) {
                        Ok(ann) => match router.ingest_announce(ann, Some(peer_node_id.clone()), None)
                        {
                            Ok(res) => crate::mesh_rns::RnsAnnounceAck {
                                ok: true,
                                accepted: res.accepted,
                                dest_hash: res.dest_hash.to_hex(),
                                hops: res.hops,
                                should_rebroadcast: res.should_rebroadcast,
                                err: String::new(),
                            },
                            Err(e) => crate::mesh_rns::RnsAnnounceAck {
                                ok: false,
                                accepted: false,
                                dest_hash: String::new(),
                                hops: 0,
                                should_rebroadcast: false,
                                err: e.to_string(),
                            },
                        },
                        Err(e) => crate::mesh_rns::RnsAnnounceAck {
                            ok: false,
                            accepted: false,
                            dest_hash: String::new(),
                            hops: 0,
                            should_rebroadcast: false,
                            err: e.to_string(),
                        },
                    },
                    None => crate::mesh_rns::RnsAnnounceAck {
                        ok: false,
                        accepted: false,
                        dest_hash: String::new(),
                        hops: 0,
                        should_rebroadcast: false,
                        err: "RNS router not attached on this node".into(),
                    },
                };
                let body = serde_json::to_vec(&ack).unwrap_or_default();
                if !out_tx.send(encode_correlated_zap_raw(
                    corr_id,
                    ZAP_REQ_FLAG_RESP,
                    ZAP_OP_MESH_ANNOUNCE,
                    &body,
                )) {
                    break ReadExit::Abort;
                }
            }
            ZAP_OP_MESH_RESOLVE => {
                let resp = match (
                    rns_router.get(),
                    crate::mesh_rns::decode_rns_resolve_req_with_caller(payload),
                ) {
                    (Some(router), Some((qname, caller))) => crate::mesh_rns::RnsResolveResponse {
                        ok: true,
                        qname: qname.to_string(),
                        records: router.resolve_zt_for_caller(qname, caller.as_ref()),
                        err: String::new(),
                    },
                    (None, Some((qname, _))) => crate::mesh_rns::RnsResolveResponse {
                        ok: false,
                        qname: qname.to_string(),
                        records: Vec::new(),
                        err: "RNS router not attached on this node".into(),
                    },
                    (_, None) => crate::mesh_rns::RnsResolveResponse {
                        ok: false,
                        qname: String::new(),
                        records: Vec::new(),
                        err: "malformed MESH_RESOLVE query payload".into(),
                    },
                };
                let body = serde_json::to_vec(&resp).unwrap_or_default();
                if !out_tx.send(encode_correlated_zap_raw(
                    corr_id,
                    ZAP_REQ_FLAG_RESP,
                    ZAP_OP_MESH_RESOLVE,
                    &body,
                )) {
                    break ReadExit::Abort;
                }
            }
            op if crate::ha::zapdb_kv::is_zapdb_kv_op(op) => {
                crate::ha::zapdb_kv::dispatch_correlated_zapdb_kv(
                    op,
                    corr_id,
                    payload.to_vec(),
                    peer_identity.clone(),
                    Arc::clone(&kv_engine),
                    Arc::clone(&zapdb_kv_conn),
                    out_tx.clone(),
                );
            }
            _ => {
                let ack = QuasarFinalizedAck {
                    ok: false,
                    height: chain.last_height(),
                    err: format!("unsupported Quasar ZAP opcode 0x{op:02x}"),
                };
                if !out_tx.send(encode_correlated_zap_raw_with(
                    corr_id,
                    ZAP_REQ_FLAG_RESP,
                    op,
                    16 + ack.err.len(),
                    |dst| append_quasar_finalized_ack(dst, &ack),
                )) {
                    break ReadExit::Abort;
                }
            }
        }
    };

    // 4. Deterministic teardown: unregister from `watch_subs` and cancel all KV watches
    //    BEFORE dropping `out_tx` and awaiting `writer_task`, so no watch task can pin
    //    `out_tx` open and turn the connection into a zombie ESTAB socket with frozen Recv-Q.
    kv_state.cancel_all();
    zapdb_kv_conn.unsubscribe_all();
    drop(zapdb_kv_conn);
    watch_subs.lock().unwrap().remove(&conn_id);
    drop(reader);
    drop(work_tx);

    match read_exit {
        ReadExit::CleanDrain => {
            if tokio::time::timeout(conn_limits.write_timeout, &mut worker_task)
                .await
                .is_err()
            {
                worker_task.abort();
                let _ = worker_task.await;
            }
            drop(out_tx);
            let drain_cap = conn_limits.write_timeout.min(Duration::from_secs(5));
            if tokio::time::timeout(drain_cap, &mut writer_task)
                .await
                .is_err()
            {
                writer_abort.store(true, Ordering::Release);
                writer_abort_notify.notify_waiters();
                writer_task.abort();
                let _ = writer_task.await;
            }
        }
        ReadExit::Abort => {
            conn_closed.store(true, Ordering::Release);
            writer_abort.store(true, Ordering::Release);
            writer_abort_notify.notify_waiters();
            worker_task.abort();
            let _ = worker_task.await;
            drop(out_tx);
            if tokio::time::timeout(Duration::from_secs(1), &mut writer_task)
                .await
                .is_err()
            {
                writer_task.abort();
                let _ = writer_task.await;
            }
        }
    }
}

// ── Native Binary Pure-PQ ZAP Lease Codec & Execution (0x40–0x45) ──────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseZapResp {
    pub ok: bool,
    pub exists: bool,
    pub err_code: u8,
    pub mod_rev: i64,
    pub value: Vec<u8>,
    pub err: String,
}

impl LeaseZapResp {
    fn err(code: u8, msg: impl Into<String>) -> Self {
        Self {
            ok: false,
            exists: false,
            err_code: code,
            mod_rev: 0,
            value: Vec::new(),
            err: msg.into(),
        }
    }
}

pub fn encode_lease_get_req(key: &str) -> Vec<u8> {
    let kb = key.as_bytes();
    let mut out = Vec::with_capacity(2 + kb.len());
    out.extend_from_slice(&(kb.len() as u16).to_le_bytes());
    out.extend_from_slice(kb);
    out
}

#[inline]
fn decode_lease_get_req_str(raw: &[u8]) -> Option<&str> {
    if raw.len() < 2 {
        return None;
    }
    let klen = u16::from_le_bytes([raw[0], raw[1]]) as usize;
    if raw.len() < 2 + klen {
        return None;
    }
    std::str::from_utf8(&raw[2..2 + klen]).ok()
}

#[allow(dead_code)]
pub fn decode_lease_get_req(raw: &[u8]) -> Option<String> {
    decode_lease_get_req_str(raw).map(str::to_owned)
}

pub fn encode_lease_create_req(key: &str, service: &str, value: &[u8]) -> Vec<u8> {
    let kb = key.as_bytes();
    let sb = service.as_bytes();
    let mut out = Vec::with_capacity(2 + kb.len() + 2 + sb.len() + 4 + value.len());
    out.extend_from_slice(&(kb.len() as u16).to_le_bytes());
    out.extend_from_slice(kb);
    out.extend_from_slice(&(sb.len() as u16).to_le_bytes());
    out.extend_from_slice(sb);
    out.extend_from_slice(&(value.len() as u32).to_le_bytes());
    out.extend_from_slice(value);
    out
}

pub fn decode_lease_create_req(raw: &[u8]) -> Option<(String, String, Vec<u8>)> {
    let mut pos = 0usize;
    if raw.len() < pos + 2 {
        return None;
    }
    let klen = u16::from_le_bytes([raw[pos], raw[pos + 1]]) as usize;
    pos += 2;
    if raw.len() < pos + klen {
        return None;
    }
    let key = String::from_utf8(raw[pos..pos + klen].to_vec()).ok()?;
    pos += klen;
    if raw.len() < pos + 2 {
        return None;
    }
    let slen = u16::from_le_bytes([raw[pos], raw[pos + 1]]) as usize;
    pos += 2;
    if raw.len() < pos + slen {
        return None;
    }
    let svc = String::from_utf8(raw[pos..pos + slen].to_vec()).ok()?;
    pos += slen;
    if raw.len() < pos + 4 {
        return None;
    }
    let vlen = u32::from_le_bytes([raw[pos], raw[pos + 1], raw[pos + 2], raw[pos + 3]]) as usize;
    pos += 4;
    if raw.len() < pos + vlen {
        return None;
    }
    let val = raw[pos..pos + vlen].to_vec();
    Some((key, svc, val))
}

pub fn encode_lease_cas_req(
    key: &str,
    expected_mod_rev: i64,
    service: &str,
    value: &[u8],
) -> Vec<u8> {
    let kb = key.as_bytes();
    let sb = service.as_bytes();
    let mut out = Vec::with_capacity(2 + kb.len() + 8 + 2 + sb.len() + 4 + value.len());
    out.extend_from_slice(&(kb.len() as u16).to_le_bytes());
    out.extend_from_slice(kb);
    out.extend_from_slice(&expected_mod_rev.to_le_bytes());
    out.extend_from_slice(&(sb.len() as u16).to_le_bytes());
    out.extend_from_slice(sb);
    out.extend_from_slice(&(value.len() as u32).to_le_bytes());
    out.extend_from_slice(value);
    out
}

pub fn decode_lease_cas_req(raw: &[u8]) -> Option<(String, i64, String, Vec<u8>)> {
    let mut pos = 0usize;
    if raw.len() < pos + 2 {
        return None;
    }
    let klen = u16::from_le_bytes([raw[pos], raw[pos + 1]]) as usize;
    pos += 2;
    if raw.len() < pos + klen {
        return None;
    }
    let key = String::from_utf8(raw[pos..pos + klen].to_vec()).ok()?;
    pos += klen;
    if raw.len() < pos + 8 {
        return None;
    }
    let expected_mod_rev = i64::from_le_bytes(raw[pos..pos + 8].try_into().ok()?);
    pos += 8;
    if raw.len() < pos + 2 {
        return None;
    }
    let slen = u16::from_le_bytes([raw[pos], raw[pos + 1]]) as usize;
    pos += 2;
    if raw.len() < pos + slen {
        return None;
    }
    let svc = String::from_utf8(raw[pos..pos + slen].to_vec()).ok()?;
    pos += slen;
    if raw.len() < pos + 4 {
        return None;
    }
    let vlen = u32::from_le_bytes([raw[pos], raw[pos + 1], raw[pos + 2], raw[pos + 3]]) as usize;
    pos += 4;
    if raw.len() < pos + vlen {
        return None;
    }
    let val = raw[pos..pos + vlen].to_vec();
    Some((key, expected_mod_rev, svc, val))
}

fn append_lease_resp(out: &mut Vec<u8>, resp: &LeaseZapResp) {
    let eb = resp.err.as_bytes();
    let elen = eb.len().min(u16::MAX as usize);
    out.push(if resp.ok { 1 } else { 0 });
    out.push(if resp.exists { 1 } else { 0 });
    out.push(resp.err_code);
    out.extend_from_slice(&resp.mod_rev.to_le_bytes());
    out.extend_from_slice(&(resp.value.len() as u32).to_le_bytes());
    out.extend_from_slice(&resp.value);
    out.extend_from_slice(&(elen as u16).to_le_bytes());
    out.extend_from_slice(&eb[..elen]);
}

#[allow(dead_code)]
pub fn encode_lease_resp(resp: &LeaseZapResp) -> Vec<u8> {
    let elen = resp.err.len().min(u16::MAX as usize);
    let mut out = Vec::with_capacity(1 + 1 + 1 + 8 + 4 + resp.value.len() + 2 + elen);
    append_lease_resp(&mut out, resp);
    out
}

/// Encodes a correlated lease response frame directly into ONE allocation.
fn encode_correlated_lease_resp(corr_id: u32, resp_op: u16, resp: &LeaseZapResp) -> Vec<u8> {
    let elen = resp.err.len().min(u16::MAX as usize);
    let cap = 17 + resp.value.len() + elen;
    encode_correlated_zap_raw_with(corr_id, ZAP_REQ_FLAG_RESP, resp_op, cap, |dst| {
        append_lease_resp(dst, resp);
    })
}

pub fn decode_lease_resp(raw: &[u8]) -> Option<LeaseZapResp> {
    if raw.len() < 15 {
        return None;
    }
    let ok = raw[0] != 0;
    let exists = raw[1] != 0;
    let err_code = raw[2];
    let mod_rev = i64::from_le_bytes(raw[3..11].try_into().ok()?);
    let vlen = u32::from_le_bytes(raw[11..15].try_into().ok()?) as usize;
    let mut pos = 15usize;
    if raw.len() < pos + vlen + 2 {
        return None;
    }
    let value = raw[pos..pos + vlen].to_vec();
    pos += vlen;
    let elen = u16::from_le_bytes([raw[pos], raw[pos + 1]]) as usize;
    pos += 2;
    if raw.len() < pos + elen {
        return None;
    }
    let err = String::from_utf8_lossy(&raw[pos..pos + elen]).into_owned();
    Some(LeaseZapResp {
        ok,
        exists,
        err_code,
        mod_rev,
        value,
        err,
    })
}

fn validate_zap_lease_key(key: &str) -> Result<(), String> {
    if !key.starts_with("/hanzo/ha/") || key.len() > 256 || key.contains("..") {
        return Err(format!("invalid HA lease key {key:?}: must start with /hanzo/ha/"));
    }
    Ok(())
}

fn extract_lease_epoch(raw: &[u8]) -> Option<u64> {
    let v: serde_json::Value = serde_json::from_slice(raw).ok()?;
    v.get("epoch").and_then(|e| e.as_u64())
}

async fn execute_lease_get(adapter: &Arc<QuasarTree>, payload: &[u8]) -> LeaseZapResp {
    let Some(key) = decode_lease_get_req_str(payload) else {
        return LeaseZapResp::err(LEASE_ERR_MALFORMED, "malformed LEASE_GET request");
    };
    if let Err(e) = validate_zap_lease_key(key) {
        return LeaseZapResp::err(LEASE_ERR_INVALID_KEY, e);
    }
    match adapter.backend().get(key, 0, false).await {
        Ok((_, None)) => LeaseZapResp {
            ok: true,
            exists: false,
            err_code: LEASE_ERR_OK,
            mod_rev: 0,
            value: Vec::new(),
            err: String::new(),
        },
        Ok((_, Some(kv))) => LeaseZapResp {
            ok: true,
            exists: true,
            err_code: LEASE_ERR_OK,
            mod_rev: kv.mod_revision,
            value: kv.value,
            err: String::new(),
        },
        Err(e) => LeaseZapResp::err(LEASE_ERR_UNAVAILABLE, e.to_string()),
    }
}

async fn execute_lease_create(adapter: &Arc<QuasarTree>, payload: &[u8]) -> LeaseZapResp {
    let Some((key, _service, value)) = decode_lease_create_req(payload) else {
        return LeaseZapResp::err(LEASE_ERR_MALFORMED, "malformed LEASE_CREATE request");
    };
    if let Err(e) = validate_zap_lease_key(&key) {
        return LeaseZapResp::err(LEASE_ERR_INVALID_KEY, e);
    }
    match adapter.backend().create(&key, value.clone(), 0).await {
        Ok(new_rev) => LeaseZapResp {
            ok: true,
            exists: true,
            err_code: LEASE_ERR_OK,
            mod_rev: new_rev,
            value,
            err: String::new(),
        },
        Err(BackendError::KeyExists) => {
            let (exists, mod_rev, cur_val) = match adapter.backend().get(&key, 0, false).await {
                Ok((_, Some(kv))) => (true, kv.mod_revision, kv.value),
                _ => (false, 0, Vec::new()),
            };
            LeaseZapResp {
                ok: false,
                exists,
                err_code: LEASE_ERR_CONFLICT,
                mod_rev,
                value: cur_val,
                err: "lease already exists".into(),
            }
        }
        Err(e) => LeaseZapResp::err(LEASE_ERR_UNAVAILABLE, e.to_string()),
    }
}

async fn execute_lease_cas(adapter: &Arc<QuasarTree>, payload: &[u8]) -> LeaseZapResp {
    let Some((key, expected_mod_rev, _service, value)) = decode_lease_cas_req(payload) else {
        return LeaseZapResp::err(LEASE_ERR_MALFORMED, "malformed LEASE_CAS request");
    };
    if let Err(e) = validate_zap_lease_key(&key) {
        return LeaseZapResp::err(LEASE_ERR_INVALID_KEY, e);
    }
    let next_epoch = extract_lease_epoch(&value);
    if !key.ends_with("/state") {
        match adapter.backend().get(&key, 0, false).await {
            Ok((_, Some(kv))) => {
                if let (Some(prev), Some(next)) = (extract_lease_epoch(&kv.value), next_epoch) {
                    if next < prev {
                        return LeaseZapResp {
                            ok: false,
                            exists: true,
                            err_code: LEASE_ERR_STALE_EPOCH,
                            mod_rev: kv.mod_revision,
                            value: kv.value,
                            err: "stale or regressive epoch".into(),
                        };
                    }
                }
            }
            Ok((_, None)) => {}
            Err(e) => return LeaseZapResp::err(LEASE_ERR_UNAVAILABLE, e.to_string()),
        }
    }
    match adapter
        .backend()
        .update(&key, value.clone(), expected_mod_rev, 0)
        .await
    {
        Ok((new_rev, _, true)) => LeaseZapResp {
            ok: true,
            exists: true,
            err_code: LEASE_ERR_OK,
            mod_rev: new_rev,
            value,
            err: String::new(),
        },
        Ok((_, cur_opt, false)) => {
            let (exists, mod_rev, cur_val) = match cur_opt {
                Some(kv) => (true, kv.mod_revision, kv.value),
                None => (false, 0, Vec::new()),
            };
            LeaseZapResp {
                ok: false,
                exists,
                err_code: LEASE_ERR_CONFLICT,
                mod_rev,
                value: cur_val,
                err: "lease CAS revision mismatch".into(),
            }
        }
        Err(e) => LeaseZapResp::err(LEASE_ERR_UNAVAILABLE, e.to_string()),
    }
}

// ── QuasarTree Mutation & Read Execution ────────────────────────────────────────

// Creation charges the session TTL before replication and the read barrier.
// A duplicate create may refresh it later, so check the committed session if
// the entire interval elapsed. The ordinary path needs no additional read.
async fn record_session_start(
    tree: &QuasarTree,
    session_id: i64,
    ttl_ms: u64,
    started_ms: u64,
    last_hb_ms: &AtomicU64,
) -> i32 {
    if now_epoch_ms().saturating_sub(started_ms) >= ttl_ms {
        // The create already committed. Keep its zxid in the reply even
        // if the subsequent read cannot confirm the session.
        match tree.is_session_alive(session_id).await {
            Ok(true) => {}
            Ok(false) => return ZSESSIONEXPIRED,
            Err(err) => return tree_err_to_code(&err),
        }
    }
    last_hb_ms.store(started_ms, Ordering::Release);
    ZOK
}

fn now_epoch_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// Throttle session lease heartbeats to at most once per `ttl_ms / 4` (clamped to
/// `>= 1000ms`), refreshed on BOTH reads and writes. Avoids 2x Quasar write
/// amplification on every QuasarTree mutation while preventing read-only connections
/// from being reaped mid-session.
async fn maybe_heartbeat_session(
    adapter: &Arc<QuasarTree>,
    session_id: i64,
    ttl_ms: u64,
    last_hb_ms: &Arc<AtomicU64>,
) {
    let min_interval = (ttl_ms / 4).max(1_000);
    let now = now_epoch_ms();
    let prev = last_hb_ms.load(Ordering::Acquire);
    if now.saturating_sub(prev) < min_interval {
        return;
    }
    if last_hb_ms
        .compare_exchange(prev, now, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
    {
        let _ = adapter
            .heartbeat_session(session_id, Duration::from_millis(ttl_ms))
            .await;
    }
}

async fn execute_mutation(
    adapter: &Arc<QuasarTree>,
    raw_payload: &[u8],
    conn_session_id: &Arc<AtomicU64>,
    conn_session_ttl_ms: &Arc<AtomicU64>,
    conn_last_hb_ms: &Arc<AtomicU64>,
    watch_payloads: &mut Vec<Vec<u8>>,
) -> Result<(Vec<u8>, i64, bool), String> {
    let mut_req: WireMutation = serde_json::from_slice(raw_payload)
        .map_err(|e| format!("decode Quasar Mutation JSON: {e}"))?;

    match mut_req.kind {
        // Kind 2: MutSessionCreate
        2 => {
            let mut pass = [0u8; SESSION_PASSWORD_LEN];
            let copy_len = mut_req.password.len().min(SESSION_PASSWORD_LEN);
            pass[..copy_len].copy_from_slice(&mut_req.password[..copy_len]);
            let ttl_ms = if mut_req.timeout_ms > 0 {
                mut_req.timeout_ms as u64
            } else {
                30_000
            };
            let started_ms = now_epoch_ms();
            let zxid = adapter
                .create_session_with_id(mut_req.session_id, pass, Duration::from_millis(ttl_ms))
                .await
                .map_err(|e| e.to_string())?;
            let code = record_session_start(
                adapter,
                mut_req.session_id,
                ttl_ms,
                started_ms,
                conn_last_hb_ms,
            )
            .await;
            if code == ZOK {
                conn_session_ttl_ms.store(ttl_ms, Ordering::Release);
                conn_session_id.store(mut_req.session_id as u64, Ordering::Release);
            }
            let resp = WireTreeResp {
                Zxid: zxid,
                Err: code,
                ..Default::default()
            };
            let raw = serde_json::to_vec(&resp).map_err(|e| e.to_string())?;
            Ok((raw, zxid, code != ZOK))
        }
        // Kind 3: MutSessionExpire
        3 => {
            let (zxid, deleted_paths) = adapter
                .close_session_with_paths(mut_req.session_id)
                .await
                .map_err(|e| e.to_string())?;
            for p in deleted_paths {
                watch_payloads.push(encode_synthetic_mutation_json(OP_REMOVE, &p));
            }
            let resp = WireTreeResp {
                Zxid: zxid,
                Err: ZOK,
                Op: OP_CLOSE,
                ..Default::default()
            };
            let raw = serde_json::to_vec(&resp).map_err(|e| e.to_string())?;
            Ok((raw, zxid, false))
        }
        // Kind 1: MutRequest
        1 => {
            let Some(req) = mut_req.request else {
                let zxid = adapter.last_committed_index();
                let resp = WireTreeResp {
                    Zxid: zxid,
                    Err: ZBADARGUMENTS,
                    ..Default::default()
                };
                let raw = serde_json::to_vec(&resp).map_err(|e| e.to_string())?;
                return Ok((raw, zxid, false));
            };
            let sid = if mut_req.session_id > 0 {
                Some(mut_req.session_id)
            } else {
                let s = conn_session_id.load(Ordering::Acquire) as i64;
                if s > 0 { Some(s) } else { None }
            };
            if let Some(s) = sid {
                let ttl_ms = conn_session_ttl_ms.load(Ordering::Acquire).max(100);
                maybe_heartbeat_session(adapter, s, ttl_ms, conn_last_hb_ms).await;
            }

            if req.op == OP_CLOSE {
                let (zxid, deleted_paths) = if let Some(s) = sid {
                    adapter
                        .close_session_with_paths(s)
                        .await
                        .map_err(|e| e.to_string())?
                } else {
                    (adapter.last_committed_index(), Vec::new())
                };
                for p in deleted_paths {
                    watch_payloads.push(encode_synthetic_mutation_json(OP_REMOVE, &p));
                }
                let resp = WireTreeResp {
                    XID: req.xid,
                    Zxid: zxid,
                    Err: ZOK,
                    Op: OP_CLOSE,
                    ..Default::default()
                };
                let raw = serde_json::to_vec(&resp).map_err(|e| e.to_string())?;
                return Ok((raw, zxid, false));
            }

            if req.op == OP_MULTI {
                let mut ops = Vec::with_capacity(req.sub_requests.len());
                let mut sub_op_nums = Vec::with_capacity(req.sub_requests.len());
                for sub in &req.sub_requests {
                    match req_to_tree_op(sub) {
                        Ok(op) => {
                            ops.push(op);
                            sub_op_nums.push(sub.op);
                        }
                        Err(code) => {
                            let zxid = adapter.last_committed_index();
                            let resp = WireTreeResp {
                                XID: req.xid,
                                Zxid: zxid,
                                Err: code,
                                Op: OP_MULTI,
                                MultiFailed: true,
                                ..Default::default()
                            };
                            let raw = serde_json::to_vec(&resp).map_err(|e| e.to_string())?;
                            return Ok((raw, zxid, code == ZSESSIONEXPIRED));
                        }
                    }
                }
                let n = ops.len();
                match adapter.multi_indexed(ops, sid).await {
                    Ok((results, zxid)) => {
                        let mut sub_resps = Vec::with_capacity(results.len());
                        let mut synth_subs = Vec::new();
                        for (sub_op, res) in sub_op_nums.into_iter().zip(results.into_iter()) {
                            if let QuasarTreeOpResult::Create { ref path, .. } = res {
                                synth_subs.push(serde_json::json!({"op": sub_op, "path": path}));
                            }
                            sub_resps.push(op_result_to_wire_resp(sub_op, zxid, res));
                        }
                        // Push original Multi mutation payload (or rewritten with sequential created paths).
                        if synth_subs.is_empty() {
                            watch_payloads.push(raw_payload.to_vec());
                        } else {
                            // Include both original payload and any generated sequential paths.
                            watch_payloads.push(raw_payload.to_vec());
                            let seq_mut = serde_json::json!({
                                "kind": 1,
                                "request": {
                                    "op": OP_MULTI,
                                    "sub_requests": synth_subs,
                                }
                            });
                            watch_payloads.push(seq_mut.to_string().into_bytes());
                        }
                        let resp = WireTreeResp {
                            XID: req.xid,
                            Zxid: zxid,
                            Err: ZOK,
                            Op: OP_MULTI,
                            SubResps: sub_resps,
                            MultiFailed: false,
                            ..Default::default()
                        };
                        let raw = serde_json::to_vec(&resp).map_err(|e| e.to_string())?;
                        return Ok((raw, zxid, false));
                    }
                    Err((failed_idx, kerr)) => {
                        let zxid = adapter.last_committed_index();
                        let fail_code = tree_err_to_code(&kerr);
                        let mut err_resps = Vec::with_capacity(n);
                        for j in 0..n {
                            let c = if j < failed_idx {
                                ZOK
                            } else if j == failed_idx {
                                fail_code
                            } else {
                                ZRUNTIMEINCONSISTENCY
                            };
                            err_resps.push(WireTreeResp {
                                Zxid: zxid,
                                Err: c,
                                Op: OP_ERROR,
                                ..Default::default()
                            });
                        }
                        let resp = WireTreeResp {
                            XID: req.xid,
                            Zxid: zxid,
                            Err: fail_code,
                            Op: OP_MULTI,
                            SubResps: err_resps,
                            MultiFailed: true,
                            ..Default::default()
                        };
                        let raw = serde_json::to_vec(&resp).map_err(|e| e.to_string())?;
                        return Ok((raw, zxid, fail_code == ZSESSIONEXPIRED));
                    }
                }
            }

            // Single write op.
            let kop = match req_to_tree_op(&req) {
                Ok(o) => o,
                Err(code) => {
                    let zxid = adapter.last_committed_index();
                    let resp = WireTreeResp {
                        XID: req.xid,
                        Zxid: zxid,
                        Err: code,
                        Op: req.op,
                        ..Default::default()
                    };
                    let raw = serde_json::to_vec(&resp).map_err(|e| e.to_string())?;
                    return Ok((raw, zxid, code == ZSESSIONEXPIRED));
                }
            };
            match adapter.multi_indexed(vec![kop], sid).await {
                Ok((results, zxid)) => {
                    let first = results.into_iter().next().unwrap_or(QuasarTreeOpResult::Check);
                    // For sequential creates, emit watch trigger for the actual created path!
                    match &first {
                        QuasarTreeOpResult::Create { path, .. } if path != &req.path => {
                            watch_payloads.push(encode_synthetic_mutation_json(req.op, path));
                        }
                        _ => {
                            watch_payloads.push(raw_payload.to_vec());
                        }
                    }
                    let mut resp = op_result_to_wire_resp(req.op, zxid, first);
                    resp.XID = req.xid;
                    let is_expired = resp.Err == ZSESSIONEXPIRED;
                    let raw = serde_json::to_vec(&resp).map_err(|e| e.to_string())?;
                    Ok((raw, zxid, is_expired))
                }
                Err((_, kerr)) => {
                    let zxid = adapter.last_committed_index();
                    let err_code = tree_err_to_code(&kerr);
                    let resp = WireTreeResp {
                        XID: req.xid,
                        Zxid: zxid,
                        Err: err_code,
                        Op: req.op,
                        ..Default::default()
                    };
                    let raw = serde_json::to_vec(&resp).map_err(|e| e.to_string())?;
                    Ok((raw, zxid, err_code == ZSESSIONEXPIRED))
                }
            }
        }
        other => Err(format!("unknown Quasar Mutation kind {other}")),
    }
}

async fn execute_read_query(
    adapter: &Arc<QuasarTree>,
    raw_query: &[u8],
    session_id: Option<i64>,
) -> Result<(Vec<u8>, i64, bool), String> {
    let req: WireTreeReq = serde_json::from_slice(raw_query)
        .map_err(|e| format!("decode Quasar read query JSON: {e}"))?;
    let (resp, zxid) = execute_single_read(adapter, &req, session_id).await;
    let is_expired = resp.Err == ZSESSIONEXPIRED;
    let raw = serde_json::to_vec(&resp).map_err(|e| e.to_string())?;
    Ok((raw, zxid, is_expired))
}

async fn execute_single_read(
    adapter: &Arc<QuasarTree>,
    req: &WireTreeReq,
    session_id: Option<i64>,
) -> (WireTreeResp, i64) {
    let cur_zxid = adapter.last_committed_index();
    match req.op {
        OP_GET => match adapter
            .get_with_watch_tx_for_session(&req.path, session_id, None)
            .await
        {
            Ok((data, stat, zxid)) => (
                WireTreeResp {
                    XID: req.xid,
                    Zxid: zxid,
                    Err: ZOK,
                    Op: req.op,
                    Data: Some(B64.encode(&data)),
                    Stat: WireStat::from(stat),
                    ..Default::default()
                },
                zxid,
            ),
            Err(e) => (
                WireTreeResp {
                    XID: req.xid,
                    Zxid: cur_zxid,
                    Err: tree_err_to_code(&e),
                    Op: req.op,
                    ..Default::default()
                },
                cur_zxid,
            ),
        },
        OP_EXISTS => match adapter
            .exists_with_watch_tx_for_session(&req.path, session_id, None)
            .await
        {
            Ok((Some(stat), zxid)) => (
                WireTreeResp {
                    XID: req.xid,
                    Zxid: zxid,
                    Err: ZOK,
                    Op: req.op,
                    Stat: WireStat::from(stat),
                    ..Default::default()
                },
                zxid,
            ),
            Ok((None, zxid)) => (
                WireTreeResp {
                    XID: req.xid,
                    Zxid: zxid,
                    Err: ZNONODE,
                    Op: req.op,
                    ..Default::default()
                },
                zxid,
            ),
            Err(e) => (
                WireTreeResp {
                    XID: req.xid,
                    Zxid: cur_zxid,
                    Err: tree_err_to_code(&e),
                    Op: req.op,
                    ..Default::default()
                },
                cur_zxid,
            ),
        },
        OP_LIST
        | OP_SIMPLE_LIST
        | OP_FILTERED_LIST
        | OP_FILTERED_LIST_WITH_STATS_AND_DATA
        | OP_LIST_WITH_OPTIONS => match adapter
            .list_children_detailed(
                &req.path,
                req.list_filter,
                req.with_stat,
                req.with_data,
                session_id,
            )
            .await
        {
            Ok((names, stats, datas, stat, zxid)) => (
                WireTreeResp {
                    XID: req.xid,
                    Zxid: zxid,
                    Err: ZOK,
                    Op: req.op,
                    Stat: WireStat::from(stat),
                    Children: names,
                    ChildStats: stats.into_iter().map(WireStat::from).collect(),
                    ChildData: datas.into_iter().map(|d| B64.encode(&d)).collect(),
                    ..Default::default()
                },
                zxid,
            ),
            Err(e) => (
                WireTreeResp {
                    XID: req.xid,
                    Zxid: cur_zxid,
                    Err: tree_err_to_code(&e),
                    Op: req.op,
                    ..Default::default()
                },
                cur_zxid,
            ),
        },
        OP_LIST_RECURSIVE => match adapter
            .list_recursive(&req.path, req.remove_limit, session_id)
            .await
        {
            Ok((children, zxid)) => (
                WireTreeResp {
                    XID: req.xid,
                    Zxid: zxid,
                    Err: ZOK,
                    Op: req.op,
                    Children: children,
                    ..Default::default()
                },
                zxid,
            ),
            Err(e) => (
                WireTreeResp {
                    XID: req.xid,
                    Zxid: cur_zxid,
                    Err: tree_err_to_code(&e),
                    Op: req.op,
                    ..Default::default()
                },
                cur_zxid,
            ),
        },
        OP_GET_ACL => match adapter.get_acl(&req.path, session_id).await {
            Ok((acls, stat, zxid)) => (
                WireTreeResp {
                    XID: req.xid,
                    Zxid: zxid,
                    Err: ZOK,
                    Op: req.op,
                    Stat: WireStat::from(stat),
                    ACLs: acls.into_iter().map(WireAcl::from).collect(),
                    ..Default::default()
                },
                zxid,
            ),
            Err(e) => (
                WireTreeResp {
                    XID: req.xid,
                    Zxid: cur_zxid,
                    Err: tree_err_to_code(&e),
                    Op: req.op,
                    ..Default::default()
                },
                cur_zxid,
            ),
        },
        OP_SYNC => match adapter.sync_for_session(&req.path, session_id).await {
            Ok(zxid) => (
                WireTreeResp {
                    XID: req.xid,
                    Zxid: zxid,
                    Err: ZOK,
                    Op: req.op,
                    SyncPath: req.path.clone(),
                    ..Default::default()
                },
                zxid,
            ),
            Err(e) => (
                WireTreeResp {
                    XID: req.xid,
                    Zxid: cur_zxid,
                    Err: tree_err_to_code(&e),
                    Op: req.op,
                    ..Default::default()
                },
                cur_zxid,
            ),
        },
        OP_CHECK => match adapter
            .check_version(&req.path, req.version, session_id)
            .await
        {
            Ok(zxid) => (
                WireTreeResp {
                    XID: req.xid,
                    Zxid: zxid,
                    Err: ZOK,
                    Op: req.op,
                    ..Default::default()
                },
                zxid,
            ),
            Err(e) => (
                WireTreeResp {
                    XID: req.xid,
                    Zxid: cur_zxid,
                    Err: tree_err_to_code(&e),
                    Op: req.op,
                    ..Default::default()
                },
                cur_zxid,
            ),
        },
        OP_CHECK_NOT_EXISTS => match adapter.check_not_exists(&req.path, session_id).await {
            Ok(zxid) => (
                WireTreeResp {
                    XID: req.xid,
                    Zxid: zxid,
                    Err: ZOK,
                    Op: req.op,
                    ..Default::default()
                },
                zxid,
            ),
            Err(e) => (
                WireTreeResp {
                    XID: req.xid,
                    Zxid: cur_zxid,
                    Err: tree_err_to_code(&e),
                    Op: req.op,
                    ..Default::default()
                },
                cur_zxid,
            ),
        },
        OP_CHECK_STAT => {
            let want = req
                .stat_to_check
                .clone()
                .map(QuasarTreeStat::from)
                .unwrap_or(QuasarTreeStat {
                    czxid: -1,
                    mzxid: -1,
                    ctime: -1,
                    mtime: -1,
                    pzxid: -1,
                    version: req.version,
                    cversion: -1,
                    aversion: -1,
                    ephemeral_owner: -1,
                    data_length: -1,
                    num_children: -1,
                });
            match adapter.check_stat(&req.path, &want, session_id).await {
                Ok(zxid) => (
                    WireTreeResp {
                        XID: req.xid,
                        Zxid: zxid,
                        Err: ZOK,
                        Op: req.op,
                        ..Default::default()
                    },
                    zxid,
                ),
                Err(e) => (
                    WireTreeResp {
                        XID: req.xid,
                        Zxid: cur_zxid,
                        Err: tree_err_to_code(&e),
                        Op: req.op,
                        ..Default::default()
                    },
                    cur_zxid,
                ),
            }
        }
        OP_MULTI_READ => {
            let mut max_zxid = cur_zxid;
            let mut sub_resps = Vec::with_capacity(req.sub_requests.len());
            for sub in &req.sub_requests {
                let (sr, z) = Box::pin(execute_single_read(adapter, sub, session_id)).await;
                max_zxid = max_zxid.max(z);
                sub_resps.push(sr);
            }
            (
                WireTreeResp {
                    XID: req.xid,
                    Zxid: max_zxid,
                    Err: ZOK,
                    Op: OP_MULTI_READ,
                    SubResps: sub_resps,
                    ..Default::default()
                },
                max_zxid,
            )
        }
        _ => (
            WireTreeResp {
                XID: req.xid,
                Zxid: cur_zxid,
                Err: ZUNIMPLEMENTED,
                Op: req.op,
                ..Default::default()
            },
            cur_zxid,
        ),
    }
}

// ── Comprehensive Unit & Integration Tests ──────────────────────────────────────

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::ha::backend::StorageBackend;
    use crate::ha::cluster::{PeerInfo, QuasarBackend, QuasarConfig};
    use rustls_pki_types::ServerName;
    use tempfile::TempDir;
    use tokio::net::TcpStream;

    // ── Pure-Rust ML-DSA-65 X.509 v3 + PKCS#8 PKI Builder for Pure-PQ mTLS Tests ──

    fn der_len(len: usize) -> Vec<u8> {
        if len < 0x80 {
            vec![len as u8]
        } else if len <= 0xFF {
            vec![0x81, len as u8]
        } else if len <= 0xFFFF {
            vec![0x82, (len >> 8) as u8, (len & 0xFF) as u8]
        } else {
            vec![
                0x83,
                ((len >> 16) & 0xFF) as u8,
                ((len >> 8) & 0xFF) as u8,
                (len & 0xFF) as u8,
            ]
        }
    }

    fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + 4 + content.len());
        out.push(tag);
        out.extend_from_slice(&der_len(content.len()));
        out.extend_from_slice(content);
        out
    }

    fn der_seq(parts: &[Vec<u8>]) -> Vec<u8> {
        let mut inner = Vec::new();
        for p in parts {
            inner.extend_from_slice(p);
        }
        der_tlv(0x30, &inner)
    }

    fn der_set(parts: &[Vec<u8>]) -> Vec<u8> {
        let mut inner = Vec::new();
        for p in parts {
            inner.extend_from_slice(p);
        }
        der_tlv(0x31, &inner)
    }

    fn der_int(v: u64) -> Vec<u8> {
        let bytes = v.to_be_bytes();
        let mut start = 0;
        while start < 7 && bytes[start] == 0 {
            start += 1;
        }
        let mut slice = bytes[start..].to_vec();
        if slice[0] & 0x80 != 0 {
            slice.insert(0, 0);
        }
        der_tlv(0x02, &slice)
    }

    fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
        let mut content = Vec::with_capacity(1 + bytes.len());
        content.push(0);
        content.extend_from_slice(bytes);
        der_tlv(0x03, &content)
    }

    /// OID 2.16.840.1.101.3.4.3.18 (id-ml-dsa-65) AlgorithmIdentifier SEQUENCE { OID }.
    fn der_mldsa65_alg_id() -> Vec<u8> {
        let oid = der_tlv(0x06, &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12]);
        der_seq(&[oid])
    }

    fn der_cn_name(cn: &str) -> Vec<u8> {
        let oid_cn = der_tlv(0x06, &[0x55, 0x04, 0x03]);
        let val = der_tlv(0x0C, cn.as_bytes());
        der_seq(&[der_set(&[der_seq(&[oid_cn, val])])])
    }

    fn der_validity() -> Vec<u8> {
        let nb = der_tlv(0x17, b"250101000000Z");
        let na = der_tlv(0x17, b"350101000000Z");
        der_seq(&[nb, na])
    }

    fn der_ext(oid_bytes: &[u8], critical: bool, ext_val: &[u8]) -> Vec<u8> {
        let mut parts = vec![der_tlv(0x06, oid_bytes)];
        if critical {
            parts.push(der_tlv(0x01, &[0xFF]));
        }
        parts.push(der_tlv(0x04, ext_val));
        der_seq(&parts)
    }

    fn pem_encode(label: &str, der: &[u8]) -> String {
        let b64 = B64.encode(der);
        let mut out = format!("-----BEGIN {label}-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(chunk).unwrap());
            out.push('\n');
        }
        out.push_str(&format!("-----END {label}-----\n"));
        out
    }

    fn mldsa65_pkcs8_pem(seed: &[u8; 32]) -> String {
        // RFC 9881 ML-DSA PrivateKey seed choice: [0] IMPLICIT OCTET STRING (32 bytes)
        // wrapped in OneAsymmetricKey PrivateKeyInfo OCTET STRING.
        let seed_choice = der_tlv(0x80, seed);
        let pkcs8 = der_seq(&[
            der_int(0),
            der_mldsa65_alg_id(),
            der_tlv(0x04, &seed_choice),
        ]);
        pem_encode("PRIVATE KEY", &pkcs8)
    }

    fn mldsa65_x509_pem(
        serial: u64,
        issuer_cn: &str,
        subject_cn: &str,
        subject_pub_raw: &[u8],
        signer_seed: &[u8; 32],
        is_ca: bool,
        san_dns: &[&str],
    ) -> String {
        let spki = der_seq(&[der_mldsa65_alg_id(), der_bit_string(subject_pub_raw)]);

        let mut exts = Vec::new();
        if is_ca {
            // BasicConstraints (2.5.29.19): SEQUENCE { BOOLEAN TRUE }
            let bc = der_seq(&[der_tlv(0x01, &[0xFF])]);
            exts.push(der_ext(&[0x55, 0x1D, 0x13], true, &bc));
            // KeyUsage (2.5.29.15): keyCertSign (bit 5) | cRLSign (bit 6) => 0x06 with 1 unused bit
            let ku = der_tlv(0x03, &[0x01, 0x06]);
            exts.push(der_ext(&[0x55, 0x1D, 0x0F], true, &ku));
        } else {
            // BasicConstraints: SEQUENCE {}
            let bc = der_seq(&[]);
            exts.push(der_ext(&[0x55, 0x1D, 0x13], true, &bc));
            // KeyUsage: digitalSignature (bit 0) => 0x80 with 7 unused bits
            let ku = der_tlv(0x03, &[0x07, 0x80]);
            exts.push(der_ext(&[0x55, 0x1D, 0x0F], true, &ku));
            // ExtendedKeyUsage (2.5.29.37): serverAuth + clientAuth
            let eku = der_seq(&[
                der_tlv(0x06, &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]),
                der_tlv(0x06, &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02]),
            ]);
            exts.push(der_ext(&[0x55, 0x1D, 0x25], false, &eku));
            if !san_dns.is_empty() {
                let mut names = Vec::new();
                for dns in san_dns {
                    names.push(der_tlv(0x82, dns.as_bytes()));
                }
                // Also include 127.0.0.1 IP SAN (tag 0x87).
                names.push(der_tlv(0x87, &[127, 0, 0, 1]));
                let san = der_seq(&names);
                exts.push(der_ext(&[0x55, 0x1D, 0x11], false, &san));
            }
        }

        let tbs = der_seq(&[
            der_tlv(0xA0, &der_int(2)), // v3
            der_int(serial),
            der_mldsa65_alg_id(),
            der_cn_name(issuer_cn),
            der_validity(),
            der_cn_name(subject_cn),
            spki,
            der_tlv(0xA3, &der_seq(&exts)),
        ]);

        let sk = SigningKey::<MlDsa65>::from_seed(&Seed::from(*signer_seed));
        let sig = sk.expanded_key().sign_deterministic(&tbs, &[]).unwrap();
        let cert_der = der_seq(&[
            tbs,
            der_mldsa65_alg_id(),
            der_bit_string(sig.encode().as_slice()),
        ]);
        pem_encode("CERTIFICATE", &cert_der)
    }

    pub(crate) struct EphemeralPurePqPki {
        pub(crate) ca_cert_pem: String,
        pub(crate) server_cert_pem: String,
        pub(crate) server_key_pem: String,
        pub(crate) client_cert_pem: String,
        pub(crate) client_key_pem: String,
    }

    /// A CA and the server and client it issued, all ML-DSA-65; a different `tag` is a different CA.
    pub(crate) fn generate_ephemeral_pure_pq_pki(tag: &str) -> EphemeralPurePqPki {
        generate_named_pure_pq_pki(tag, &["localhost", "hanzod-quasar.hanzo.internal"])
    }

    pub(crate) fn generate_named_pure_pq_pki(tag: &str, server_names: &[&str]) -> EphemeralPurePqPki {
        let ca_seed: [u8; 32] = Sha256::digest(format!("test-quasar-pq-ca-{tag}").as_bytes()).into();
        let srv_seed: [u8; 32] = Sha256::digest(format!("test-quasar-pq-server-{tag}").as_bytes()).into();
        let cli_seed: [u8; 32] = Sha256::digest(format!("test-quasar-pq-client-{tag}").as_bytes()).into();
        let ca_cn = format!("hanzo-quasar-test-ca-{tag}");

        let ca_pub = SigningKey::<MlDsa65>::from_seed(&Seed::from(ca_seed))
            .expanded_key()
            .verifying_key()
            .encode()
            .as_slice()
            .to_vec();
        let srv_pub = SigningKey::<MlDsa65>::from_seed(&Seed::from(srv_seed))
            .expanded_key()
            .verifying_key()
            .encode()
            .as_slice()
            .to_vec();
        let cli_pub = SigningKey::<MlDsa65>::from_seed(&Seed::from(cli_seed))
            .expanded_key()
            .verifying_key()
            .encode()
            .as_slice()
            .to_vec();

        let ca_cert_pem = mldsa65_x509_pem(
            1,
            &ca_cn,
            &ca_cn,
            &ca_pub,
            &ca_seed,
            true,
            &[],
        );
        let server_cert_pem = mldsa65_x509_pem(
            2,
            &ca_cn,
            "localhost",
            &srv_pub,
            &ca_seed,
            false,
            server_names,
        );
        let client_cert_pem = mldsa65_x509_pem(
            3,
            &ca_cn,
            "datastore-quasar-client",
            &cli_pub,
            &ca_seed,
            false,
            &["datastore-quasar-client", "localhost"],
        );

        EphemeralPurePqPki {
            ca_cert_pem,
            server_cert_pem,
            server_key_pem: mldsa65_pkcs8_pem(&srv_seed),
            client_cert_pem,
            client_key_pem: mldsa65_pkcs8_pem(&cli_seed),
        }
    }

    // ── Helper Test Client matching QuasarClient.cpp ──

    struct TestQuasarClient<S> {
        stream: S,
        peer_id: String,
        next_corr: u32,
        next_req: u64,
        session_id: i64,
        last_epoch: u64,
        last_height: u64,
        last_state_hash: [u8; 32],
        has_state_hash: bool,
        buffered_events: Vec<QuasarWatchEvent>,
        buffered_replies: HashMap<u64, QuasarApplyResponse>,
    }

    impl<S: AsyncRead + AsyncWrite + Unpin> TestQuasarClient<S> {
        async fn handshake(mut stream: S, client_id: &str) -> Self {
            write_le_frame(&mut stream, &encode_zap_node_id_handshake(client_id))
                .await
                .expect("send ZAP handshake");
            let peer_raw = read_le_frame(&mut stream)
                .await
                .expect("read peer handshake")
                .expect("peer handshake frame");
            let peer_id =
                decode_zap_node_id_handshake(&peer_raw).expect("decode peer handshake");
            Self {
                stream,
                peer_id,
                next_corr: 1,
                next_req: 1,
                session_id: 0,
                last_epoch: 0,
                last_height: 0,
                last_state_hash: [0u8; 32],
                has_state_hash: false,
                buffered_events: Vec::new(),
                buffered_replies: HashMap::new(),
            }
        }

        fn verify_monotonic(&mut self, epoch: u64, height: u64, state_hash: [u8; 32]) {
            if height > 0 {
                assert!(
                    state_hash.iter().any(|&b| b != 0),
                    "zero state_hash at height={height}"
                );
            }
            assert!(
                epoch >= self.last_epoch,
                "epoch regression: {epoch} < {}",
                self.last_epoch
            );
            if epoch == self.last_epoch {
                assert!(
                    height >= self.last_height,
                    "height regression: {height} < {}",
                    self.last_height
                );
                if height == self.last_height && self.has_state_hash {
                    assert_eq!(
                        state_hash, self.last_state_hash,
                        "StateHash equivocation at (epoch={epoch}, height={height})"
                    );
                }
            }
            self.last_epoch = epoch;
            self.last_height = height;
            self.last_state_hash = state_hash;
            self.has_state_hash = true;
        }

        async fn read_next_frame_dispatch(&mut self) -> Option<(u32, u16, Vec<u8>)> {
            let frame = read_le_frame(&mut self.stream).await.ok()??;
            if let Some((cid, flag, inner)) = unwrap_zap_correlated(&frame) {
                assert_eq!(flag, ZAP_REQ_FLAG_RESP);
                let (op, payload) = decode_zap_raw(inner).expect("decode correlated ZAP");
                return Some((cid, op, payload));
            }
            let (op, payload) = decode_zap_raw(&frame).expect("decode push ZAP");
            match op {
                ZAP_OP_CLIENT_APPLY_REPLY => {
                    let resp = decode_quasar_apply_resp(&payload).expect("decode ApplyReply");
                    if resp.ok {
                        self.verify_monotonic(resp.epoch, resp.height, resp.state_hash);
                    }
                    self.buffered_replies.insert(resp.req_id, resp);
                }
                ZAP_OP_CLIENT_WATCH_EVENT => {
                    let ev = decode_quasar_watch_event(&payload).expect("decode WatchEvent");
                    self.verify_monotonic(ev.epoch, ev.height, ev.state_hash);
                    self.buffered_events.push(ev);
                }
                other => panic!("unexpected push op 0x{other:02x}"),
            }
            None
        }

        async fn wait_correlated(&mut self, want_corr: u32) -> (u16, Vec<u8>) {
            loop {
                if let Some((cid, op, payload)) = self.read_next_frame_dispatch().await {
                    if cid == want_corr {
                        return (op, payload);
                    }
                }
            }
        }

        async fn wait_apply_reply(&mut self, req_id: u64) -> QuasarApplyResponse {
            loop {
                if let Some(r) = self.buffered_replies.remove(&req_id) {
                    return r;
                }
                self.read_next_frame_dispatch().await;
            }
        }

        async fn wait_watch_event(&mut self) -> QuasarWatchEvent {
            loop {
                if !self.buffered_events.is_empty() {
                    return self.buffered_events.remove(0);
                }
                self.read_next_frame_dispatch().await;
            }
        }

        async fn subscribe_watches(&mut self) -> QuasarFinalizedAck {
            let cid = self.next_corr;
            self.next_corr += 1;
            let frame = wrap_zap_correlated(
                cid,
                ZAP_REQ_FLAG_REQ,
                &encode_zap_raw(ZAP_OP_CLIENT_WATCH_SUBSCRIBE, &[1]),
            );
            write_le_frame(&mut self.stream, &frame).await.unwrap();
            let (op, payload) = self.wait_correlated(cid).await;
            assert_eq!(op, ZAP_OP_CLIENT_WATCH_SUBSCRIBE);
            decode_quasar_finalized_ack(&payload).unwrap()
        }

        async fn apply_batch(
            &mut self,
            payloads: Vec<Vec<u8>>,
            include_cert: bool,
        ) -> QuasarApplyResponse {
            let req_id = self.next_req;
            self.next_req += 1;
            let cid = self.next_corr;
            self.next_corr += 1;
            let req = encode_quasar_apply_req(req_id, include_cert, &payloads);
            let frame = wrap_zap_correlated(
                cid,
                ZAP_REQ_FLAG_REQ,
                &encode_zap_raw(ZAP_OP_CLIENT_APPLY_BATCH, &req),
            );
            write_le_frame(&mut self.stream, &frame).await.unwrap();
            let (op, ack_raw) = self.wait_correlated(cid).await;
            assert_eq!(op, ZAP_OP_CLIENT_APPLY_BATCH);
            let ack = decode_quasar_finalized_ack(&ack_raw).unwrap();
            assert!(ack.ok, "apply ack failed: {}", ack.err);
            self.wait_apply_reply(req_id).await
        }

        async fn create_session(&mut self, sid: i64, timeout_ms: i32) -> QuasarApplyResponse {
            self.session_id = sid;
            let mut_json = serde_json::json!({
                "kind": 2,
                "session_id": sid,
                "timeout_ms": timeout_ms,
                "password": [1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16],
            })
            .to_string()
            .into_bytes();
            self.apply_batch(vec![mut_json], true).await
        }

        async fn read_query(&mut self, query: serde_json::Value) -> (QuasarReadResponse, WireTreeResp) {
            let cid = self.next_corr;
            self.next_corr += 1;
            let raw = query.to_string().into_bytes();
            let frame = wrap_zap_correlated(
                cid,
                ZAP_REQ_FLAG_REQ,
                &encode_zap_raw(ZAP_OP_CLIENT_READ_LINEARIZABLE, &raw),
            );
            write_le_frame(&mut self.stream, &frame).await.unwrap();
            let (op, payload) = self.wait_correlated(cid).await;
            assert_eq!(op, ZAP_OP_CLIENT_READ_LINEARIZABLE);
            let rresp = decode_quasar_read_resp(&payload).unwrap();
            assert!(rresp.ok, "read failed: {}", rresp.err);
            self.verify_monotonic(rresp.epoch, rresp.height, rresp.state_hash);
            let kr: WireTreeResp = serde_json::from_slice(&rresp.data).unwrap();
            (rresp, kr)
        }
    }

    async fn start_local_server(
        cfg: QuasarZapServerConfig,
    ) -> (TempDir, Arc<dyn StorageBackend>, QuasarZapServerHandle) {
        let dir = TempDir::new().unwrap();
        let qcfg = QuasarConfig {
            data_dir: dir.path().to_path_buf(),
            node_id: cfg.node_id.clone(),
            listen_addr: String::new(),
            advertise_addr: String::new(),
            peers: Vec::new(),
            quorum: 1,
            heartbeat_interval: Duration::from_millis(200),
            lease_timeout: Duration::from_secs(5),
            rpc_timeout: Duration::from_secs(2),
            sync_writes: false,
            bft: None,
            peer_tls: None,
        };
        let qb = QuasarBackend::open(qcfg).await.unwrap();
        let backend: Arc<dyn StorageBackend> = Arc::new(qb);
        backend.start().await.unwrap();
        let adapter = QuasarTree::start(Arc::clone(&backend))
            .await
            .unwrap();
        let handle = QuasarZapServer::serve(adapter, "127.0.0.1:0", cfg)
            .await
            .unwrap();
        (dir, backend, handle)
    }

    // ── Test 1: Byte-exact Wire Round-Trip Parity with QuasarWire.h / client_zap.go ──

    #[test]
    fn wire_round_trip_matches_quasar_wire_h_byte_for_byte() {
        // 1. ZAP NodeID Handshake exact layout (80 bytes, LE header + 60B padded ID + 4B LE len).
        let hs = encode_zap_node_id_handshake("datastore-node-0");
        assert_eq!(hs.len(), ZAP_HEADER_SIZE + 64);
        assert_eq!(&hs[0..4], b"ZAP\0");
        assert_eq!(u16::from_le_bytes([hs[4], hs[5]]), 2);
        assert_eq!(u16::from_le_bytes([hs[6], hs[7]]), 0);
        assert_eq!(u32::from_le_bytes([hs[8], hs[9], hs[10], hs[11]]), 16);
        assert_eq!(u32::from_le_bytes([hs[12], hs[13], hs[14], hs[15]]), 80);
        assert_eq!(&hs[16..32], b"datastore-node-0");
        assert_eq!(u32::from_le_bytes([hs[76], hs[77], hs[78], hs[79]]), 16);
        assert_eq!(
            decode_zap_node_id_handshake(&hs).as_deref(),
            Some("datastore-node-0")
        );

        // 2. ZAP Raw & Correlated frames across all 5 opcodes 0x39-0x3D.
        let sample = [0xDEu8, 0xAD, 0xBE, 0xEF];
        for op in [
            ZAP_OP_CLIENT_APPLY_BATCH,
            ZAP_OP_CLIENT_READ_LINEARIZABLE,
            ZAP_OP_CLIENT_WATCH_SUBSCRIBE,
            ZAP_OP_CLIENT_WATCH_EVENT,
            ZAP_OP_CLIENT_APPLY_REPLY,
        ] {
            let raw = encode_zap_raw(op, &sample);
            assert_eq!(&raw[0..4], b"ZAP\0");
            assert_eq!(u16::from_le_bytes([raw[4], raw[5]]), 2);
            assert_eq!(u16::from_le_bytes([raw[6], raw[7]]), op << 8);
            assert_eq!(u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]), 8);
            assert_eq!(u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]), 4);
            assert_eq!(&raw[24..28], &sample);

            let (dec_op, dec_payload) = decode_zap_raw(&raw).unwrap();
            assert_eq!(dec_op, op);
            assert_eq!(dec_payload, sample);

            let corr = wrap_zap_correlated(42, ZAP_REQ_FLAG_REQ, &raw);
            let (out_corr, out_flag, inner) = unwrap_zap_correlated(&corr).unwrap();
            assert_eq!(out_corr, 42);
            assert_eq!(out_flag, ZAP_REQ_FLAG_REQ);
            assert_eq!(inner, raw.as_slice());

            // Uncorrelated push frame must NEVER be misclassified as correlated.
            assert!(unwrap_zap_correlated(&raw).is_none());
        }

        // 3. ApplyReq / ApplyResp / ReadResp / FinalizedAck / WatchEvent / QuasarCert BE round-trip.
        let req_bytes = encode_quasar_apply_req(77, true, &[b"p1".to_vec(), b"p2".to_vec()]);
        assert_eq!(&req_bytes[0..8], &77u64.to_be_bytes());
        assert_eq!(req_bytes[8], 1);
        assert_eq!(&req_bytes[9..13], &2u32.to_be_bytes());
        let (rid, inc, items) = decode_quasar_apply_req(&req_bytes).unwrap();
        assert_eq!((rid, inc, items), (77, true, vec![b"p1".to_vec(), b"p2".to_vec()]));

        let mut sigs = BTreeMap::new();
        sigs.insert("val-b".to_string(), vec![0x02, 0x03]);
        sigs.insert("val-a".to_string(), vec![0x01, 0x04]);
        let cert = QuasarCert {
            chain_id: HANZO_NETWORK_CHAIN_ID,
            epoch: 7,
            height: 12345,
            prev_hash: [0x11; 32],
            value_hash: [0x22; 32],
            finality_digest: vec![1, 2, 3, 4, 5, 6, 7, 8],
            aggregate_bls: vec![0xAA, 0xBB, 0xCC],
            mldsa_sigs: sigs,
        };
        let mut cert_bytes = Vec::new();
        append_quasar_cert(&mut cert_bytes, &cert);
        // Verify deterministic lexicographical order ("val-a" encoded before "val-b").
        let pos_a = cert_bytes.windows(5).position(|w| w == b"val-a").unwrap();
        let pos_b = cert_bytes.windows(5).position(|w| w == b"val-b").unwrap();
        assert!(pos_a < pos_b);
        assert_eq!(decode_quasar_cert(&cert_bytes).unwrap(), cert);

        let aresp = QuasarApplyResponse {
            req_id: 999,
            ok: true,
            err: String::new(),
            epoch: 7,
            height: 12345,
            state_hash: [0x33; 32],
            results: vec![QuasarResult {
                data: b"ok".to_vec(),
                err: String::new(),
            }],
            cert: Some(cert),
        };
        assert_eq!(
            decode_quasar_apply_resp(&encode_quasar_apply_resp(&aresp)).unwrap(),
            aresp
        );

        let rresp = QuasarReadResponse {
            ok: true,
            err: String::new(),
            epoch: 7,
            height: 12345,
            state_hash: [0x44; 32],
            data: b"val".to_vec(),
        };
        assert_eq!(
            decode_quasar_read_resp(&encode_quasar_read_resp(&rresp)).unwrap(),
            rresp
        );

        let ack = QuasarFinalizedAck {
            ok: true,
            height: 12345,
            err: String::new(),
        };
        assert_eq!(
            decode_quasar_finalized_ack(&encode_quasar_finalized_ack(&ack)).unwrap(),
            ack
        );

        let ev = QuasarWatchEvent {
            epoch: 7,
            height: 12346,
            state_hash: [0x55; 32],
            payload: b"ev".to_vec(),
        };
        assert_eq!(
            decode_quasar_watch_event(&encode_quasar_watch_event(&ev)).unwrap(),
            ev
        );
    }

    // ── Test 2: Real FIPS 204 ML-DSA-65 QuasarCert Quorum Verification & Tamper Rejection ──

    #[test]
    fn quasar_cert_mldsa65_quorum_verification_and_tamper_rejection() {
        let s0 = QuasarValidatorSigner::derive(b"cluster-seed-1", "hanzod-0").unwrap();
        let s1 = QuasarValidatorSigner::derive(b"cluster-seed-1", "hanzod-1").unwrap();
        let s2 = QuasarValidatorSigner::derive(b"cluster-seed-1", "hanzod-2").unwrap();
        assert_eq!(s0.mldsa_public_key_raw().len(), 1952);

        let mut pubkeys = BTreeMap::new();
        pubkeys.insert(s0.node_id.clone(), s0.mldsa_public_key_raw().to_vec());
        pubkeys.insert(s1.node_id.clone(), s1.mldsa_public_key_raw().to_vec());
        pubkeys.insert(s2.node_id.clone(), s2.mldsa_public_key_raw().to_vec());

        let tracker = QuasarChainTracker::new(HANZO_NETWORK_CHAIN_ID, vec![s0, s1, s2]);
        let (ep, h, _sh, cert_opt) =
            tracker.record_commit(2, 10, &[b"tx-1".to_vec()], true);
        let cert = cert_opt.expect("cert");
        assert_eq!(cert.mldsa_sigs.len(), 3);
        for sig in cert.mldsa_sigs.values() {
            assert_eq!(sig.len(), 3309);
        }
        assert!(verify_quasar_cert(&cert, ep, h, 3, &pubkeys).is_ok());

        // Tampered ML-DSA-65 signature MUST fail closed.
        let mut bad_sig = cert.clone();
        bad_sig.mldsa_sigs.get_mut("hanzod-1").unwrap()[0] ^= 0xFF;
        assert!(verify_quasar_cert(&bad_sig, ep, h, 3, &pubkeys).is_err());

        // Insufficient quorum MUST fail closed.
        assert!(verify_quasar_cert(&cert, ep, h, 4, &pubkeys).is_err());

        // Wrong epoch / height MUST fail closed.
        assert!(verify_quasar_cert(&cert, ep + 1, h, 3, &pubkeys).is_err());
        assert!(verify_quasar_cert(&cert, ep, h + 1, 3, &pubkeys).is_err());

        // Unknown validator signer MUST fail closed.
        let mut unknown = cert.clone();
        unknown.mldsa_sigs.insert("rogue-node".into(), vec![0u8; 3309]);
        assert!(verify_quasar_cert(&unknown, ep, h, 3, &pubkeys).is_err());
    }

    // ── Test 3: Real Pure-PQ mTLS 1.3 (MLKEM1024 + ML-DSA-65) + Fail-Closed Classical Rejection ──

    #[tokio::test]
    async fn pure_pq_mtls_1_3_mlkem1024_mldsa65_and_fail_closed_p256_rejection() {
        let pki = generate_ephemeral_pure_pq_pki("v1");

        // A classical P-256 cert MUST be rejected fail-closed.
        let p256_rcgen = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let bad_cfg = QuasarZapTlsConfig {
            enabled: true,
            require_client_cert: false,
            cert_pem: Some(p256_rcgen.cert.pem()),
            key_pem: Some(p256_rcgen.key_pair.serialize_pem()),
            ..Default::default()
        };
        let err = build_pure_pq_server_acceptor(&bad_cfg)
            .err()
            .expect("expected fail-closed ML-DSA rejection");
        assert!(
            err.contains("ML-DSA"),
            "expected fail-closed ML-DSA rejection, got: {err}"
        );

        // Real Pure-PQ mTLS 1.3 server with 2 ML-DSA-65 validators.
        let s0 = QuasarValidatorSigner::derive(b"pq-mtls-seed", "hanzod-0").unwrap();
        let s1 = QuasarValidatorSigner::derive(b"pq-mtls-seed", "hanzod-1").unwrap();
        let mut pubkeys = BTreeMap::new();
        pubkeys.insert(s0.node_id.clone(), s0.mldsa_public_key_raw().to_vec());
        pubkeys.insert(s1.node_id.clone(), s1.mldsa_public_key_raw().to_vec());

        let srv_tls = QuasarZapTlsConfig {
            enabled: true,
            require_client_cert: true,
            cert_pem: Some(pki.server_cert_pem.clone()),
            key_pem: Some(pki.server_key_pem.clone()),
            ca_pem: Some(pki.ca_cert_pem.clone()),
            ..Default::default()
        };
        let cfg = QuasarZapServerConfig {
            node_id: "hanzod-0".into(),
            chain_id: HANZO_NETWORK_CHAIN_ID,
            tls: srv_tls,
            signers: vec![s0, s1],
            ..Default::default()
        };
        let (_dir, backend, handle) = start_local_server(cfg).await;
        assert!(handle.tls_enabled);

        // Dial with Pure-PQ mTLS 1.3 client (MLKEM1024 + ML-DSA-65 client cert).
        let cli_tls = QuasarZapTlsConfig {
            enabled: true,
            require_client_cert: true,
            cert_pem: Some(pki.client_cert_pem.clone()),
            key_pem: Some(pki.client_key_pem.clone()),
            ca_pem: Some(pki.ca_cert_pem.clone()),
            ..Default::default()
        };
        let connector = build_pure_pq_client_connector(&cli_tls).unwrap();
        let tcp = TcpStream::connect(handle.listen_addr).await.unwrap();
        let tls_stream = connector
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .expect("Pure-PQ mTLS 1.3 handshake must succeed");

        // Verify negotiated TLS 1.3 + MLKEM1024 key exchange!
        let (_, conn) = tls_stream.get_ref();
        assert_eq!(conn.protocol_version(), Some(ProtocolVersion::TLSv1_3));
        assert_eq!(
            conn.negotiated_key_exchange_group().unwrap().name(),
            NamedGroup::MLKEM1024
        );

        let mut client = TestQuasarClient::handshake(tls_stream, "datastore-0").await;
        assert_eq!(client.peer_id, "hanzod-0");

        // Verify /keeper/feature_flags over Pure-PQ mTLS 0x3A ReadLinearizable.
        let (_, ff) = client
            .read_query(serde_json::json!({"op": OP_GET, "path": "/keeper/feature_flags"}))
            .await;
        assert_eq!(ff.Err, ZOK);
        assert_eq!(
            B64.decode(ff.Data.unwrap()).unwrap(),
            vec![0xFF, 0xE0]
        );

        // Verify 0x39 ApplyBatch + 0x3D ApplyReply + 2-of-2 ML-DSA-65 QuasarCert verification.
        let sess = client.create_session(1001, 30_000).await;
        assert!(sess.ok);
        verify_quasar_cert(sess.cert.as_ref().unwrap(), sess.epoch, sess.height, 2, &pubkeys)
            .expect("QuasarCert ML-DSA-65 quorum verification");

        let create_mut = serde_json::json!({
            "kind": 1,
            "session_id": 1001,
            "request": {
                "op": OP_CREATE,
                "xid": 1,
                "path": "/pq-test",
                "data": B64.encode(b"pure-pq-value"),
            }
        })
        .to_string()
        .into_bytes();
        let aresp = client.apply_batch(vec![create_mut], true).await;
        assert!(aresp.ok);
        verify_quasar_cert(aresp.cert.as_ref().unwrap(), aresp.epoch, aresp.height, 2, &pubkeys)
            .expect("create QuasarCert valid");
        let kr: WireTreeResp = serde_json::from_slice(&aresp.results[0].data).unwrap();
        assert_eq!(kr.Err, ZOK);
        assert_eq!(kr.PathCreated, "/pq-test");

        // Negative: a client that cannot offer MLKEM1024 (classical X25519, or the
        // X25519MLKEM768 hybrid) MUST be rejected fail-closed.
        for group in [
            rustls::crypto::aws_lc_rs::kx_group::X25519,
            rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
        ] {
            let mut roots = RootCertStore::empty();
            for c in parse_certs_from_pem(pki.ca_cert_pem.as_bytes(), "ca").unwrap() {
                roots.add(c).unwrap();
            }
            let provider = Arc::new(CryptoProvider {
                kx_groups: vec![group],
                ..rustls::crypto::aws_lc_rs::default_provider()
            });
            let cfg = rustls::ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
            let tcp = TcpStream::connect(handle.listen_addr).await.unwrap();
            let res = tokio_rustls::TlsConnector::from(Arc::new(cfg))
                .connect(ServerName::try_from("localhost").unwrap(), tcp)
                .await;
            assert!(
                res.is_err(),
                "a client offering only {:?} must be rejected fail-closed",
                group.name()
            );
        }

        handle.stop().await;
        backend.stop().await;
    }

    // ── Test 4: Pipelined ApplyBatch, Atomic Multi, Watches, FilteredList & Ephemeral Expiry ──

    #[tokio::test]
    async fn pipelined_apply_atomic_multi_watches_and_ephemeral_expiry() {
        let cfg = QuasarZapServerConfig {
            node_id: "hanzod-local".into(),
            session_reaper_interval: Duration::from_millis(60),
            ..Default::default()
        };
        let (_dir, backend, handle) = start_local_server(cfg).await;

        let mut c1 = TestQuasarClient::handshake(
            TcpStream::connect(handle.listen_addr).await.unwrap(),
            "cli-writer",
        )
        .await;
        let mut c2 = TestQuasarClient::handshake(
            TcpStream::connect(handle.listen_addr).await.unwrap(),
            "cli-watcher",
        )
        .await;

        // Subscribe c2 to 0x3B WatchSubscribe.
        let wack = c2.subscribe_watches().await;
        assert!(wack.ok);
        assert_eq!(handle.active_watch_subscribers(), 1);

        // Create session on c1 (short 180ms TTL for ephemeral expiry test later).
        let sresp = c1.create_session(4242, 30_000).await;
        assert!(sresp.ok);

        // 1. Pipelined writes: fire 24 concurrent 0x39 ApplyBatch frames on ONE socket
        //    without waiting for prior replies, verify all 24 ACKs + 24 0x3D replies arrive
        //    with monotonic (epoch, height, StateHash)!
        let n = 24u64;
        let mut expected_req_ids = Vec::new();
        for i in 0..n {
            let req_id = c1.next_req;
            c1.next_req += 1;
            let cid = c1.next_corr;
            c1.next_corr += 1;
            expected_req_ids.push((cid, req_id));
            let m = serde_json::json!({
                "kind": 1,
                "session_id": 4242,
                "request": {
                    "op": OP_CREATE,
                    "xid": (i + 1) as i64,
                    "path": format!("/pipe-{i:02}"),
                    "data": B64.encode(format!("v-{i}")),
                }
            })
            .to_string()
            .into_bytes();
            let raw_req = encode_quasar_apply_req(req_id, true, &[m]);
            let frame = wrap_zap_correlated(
                cid,
                ZAP_REQ_FLAG_REQ,
                &encode_zap_raw(ZAP_OP_CLIENT_APPLY_BATCH, &raw_req),
            );
            write_le_frame(&mut c1.stream, &frame).await.unwrap();
        }
        for (cid, _req_id) in &expected_req_ids {
            let (op, ack_raw) = c1.wait_correlated(*cid).await;
            assert_eq!(op, ZAP_OP_CLIENT_APPLY_BATCH);
            assert!(decode_quasar_finalized_ack(&ack_raw).unwrap().ok);
        }
        for (_cid, req_id) in &expected_req_ids {
            let reply = c1.wait_apply_reply(*req_id).await;
            assert!(reply.ok);
            assert!(reply.cert.is_some());
            let kr: WireTreeResp = serde_json::from_slice(&reply.results[0].data).unwrap();
            assert_eq!(kr.Err, ZOK);
        }
        // Watcher c2 must receive all 24 0x3C WatchEvents with monotonic state hashes!
        for _ in 0..n {
            let ev = tokio::time::timeout(Duration::from_secs(3), c2.wait_watch_event())
                .await
                .expect("watch event timeout");
            assert!(!ev.payload.is_empty());
        }

        // 2. Atomic Multi: commit + rollback atomicity!
        let multi_ok = serde_json::json!({
            "kind": 1,
            "session_id": 4242,
            "request": {
                "op": OP_MULTI,
                "xid": 100,
                "sub_requests": [
                    {"op": OP_CREATE, "path": "/m", "data": B64.encode(b"root")},
                    {"op": OP_CREATE, "path": "/m/a", "data": B64.encode(b"va")},
                    {"op": OP_SET, "path": "/m/a", "data": B64.encode(b"va2"), "version": 0},
                    {"op": OP_CHECK, "path": "/m/a", "version": 1},
                ]
            }
        })
        .to_string()
        .into_bytes();
        let mresp = c1.apply_batch(vec![multi_ok], true).await;
        assert!(mresp.ok);
        let mkr: WireTreeResp = serde_json::from_slice(&mresp.results[0].data).unwrap();
        assert_eq!(mkr.Err, ZOK);
        assert!(!mkr.MultiFailed);
        assert_eq!(mkr.SubResps.len(), 4);

        // Failing Multi MUST roll back earlier sub-ops atomically!
        let multi_fail = serde_json::json!({
            "kind": 1,
            "session_id": 4242,
            "request": {
                "op": OP_MULTI,
                "xid": 101,
                "sub_requests": [
                    {"op": OP_CREATE, "path": "/m/rolled_back", "data": B64.encode(b"nope")},
                    {"op": OP_CHECK, "path": "/m/a", "version": 999},
                    {"op": OP_CREATE, "path": "/m/never", "data": B64.encode(b"nope")},
                ]
            }
        })
        .to_string()
        .into_bytes();
        let mf_resp = c1.apply_batch(vec![multi_fail], false).await;
        assert!(mf_resp.ok);
        let mf_kr: WireTreeResp = serde_json::from_slice(&mf_resp.results[0].data).unwrap();
        assert!(mf_kr.MultiFailed);
        assert_eq!(mf_kr.Err, ZBADVERSION);
        assert_eq!(mf_kr.SubResps.len(), 3);
        assert_eq!(mf_kr.SubResps[0].Err, ZOK);
        assert_eq!(mf_kr.SubResps[1].Err, ZBADVERSION);
        assert_eq!(mf_kr.SubResps[2].Err, ZRUNTIMEINCONSISTENCY);

        // Confirm /m/rolled_back does NOT exist.
        let (_, ex) = c1
            .read_query(serde_json::json!({"op": OP_EXISTS, "path": "/m/rolled_back"}))
            .await;
        assert_eq!(ex.Err, ZNONODE);

        // 3. Sequential + Ephemeral + FilteredListWithStatsAndData + MultiRead.
        let seq_create = serde_json::json!({
            "kind": 1,
            "session_id": 4242,
            "request": {
                "op": OP_CREATE,
                "path": "/m/seq-",
                "flags": 2,
                "data": B64.encode(b"s0"),
            }
        })
        .to_string()
        .into_bytes();
        let seq_r = c1.apply_batch(vec![seq_create], false).await;
        let seq_kr: WireTreeResp = serde_json::from_slice(&seq_r.results[0].data).unwrap();
        assert_eq!(seq_kr.Err, ZOK);
        assert!(seq_kr.PathCreated.starts_with("/m/seq-0000000000"));

        // Drain watch events on c2 from /m operations.
        tokio::time::sleep(Duration::from_millis(50)).await;
        while tokio::time::timeout(Duration::from_millis(30), c2.wait_watch_event())
            .await
            .is_ok()
        {}

        // 4. Short-lived session creates ephemeral znode -> expires -> reaper deletes it ->
        //    c2 receives 0x3C WatchEvent(OP_REMOVE, "/m/ephem-lock") AND Exists returns ZNONODE!
        let mut c3 = TestQuasarClient::handshake(
            TcpStream::connect(handle.listen_addr).await.unwrap(),
            "cli-ephem",
        )
        .await;
        assert!(c3.create_session(9009, 400).await.ok);
        let ephem_mut = serde_json::json!({
            "kind": 1,
            "session_id": 9009,
            "request": {
                "op": OP_CREATE,
                "path": "/m/ephem-lock",
                "flags": 1,
                "data": B64.encode(b"holder-9009"),
            }
        })
        .to_string()
        .into_bytes();
        let er = c3.apply_batch(vec![ephem_mut], false).await;
        assert!(er.ok);

        // FilteredListWithStatsAndData: filter=2 (EPHEMERAL_ONLY) returns ONLY ephem-lock!
        let (_, fl) = c1
            .read_query(serde_json::json!({
                "op": OP_FILTERED_LIST_WITH_STATS_AND_DATA,
                "path": "/m",
                "list_filter": 2,
                "with_stat": true,
                "with_data": true,
            }))
            .await;
        assert_eq!(fl.Err, ZOK);
        assert_eq!(fl.Children, vec!["ephem-lock".to_string()]);
        assert_eq!(fl.ChildStats.len(), 1);
        assert_eq!(fl.ChildStats[0].ephemeral_owner, 9009);
        assert_eq!(B64.decode(&fl.ChildData[0]).unwrap(), b"holder-9009");

        // Wait for session 9009 to expire and reaper to delete /m/ephem-lock!
        let mut saw_delete_watch = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < deadline {
            if let Ok(ev) = tokio::time::timeout(Duration::from_millis(200), c2.wait_watch_event()).await {
                let s = String::from_utf8_lossy(&ev.payload);
                if s.contains("\"/m/ephem-lock\"") && s.contains(&format!("\"op\":{OP_REMOVE}")) {
                    saw_delete_watch = true;
                    break;
                }
            }
        }
        assert!(
            saw_delete_watch,
            "watcher must receive 0x3C WatchEvent on ephemeral session expiry"
        );
        let (_, after_exp) = c1
            .read_query(serde_json::json!({"op": OP_EXISTS, "path": "/m/ephem-lock"}))
            .await;
        assert_eq!(after_exp.Err, ZNONODE);

        handle.stop().await;
        backend.stop().await;
    }

    // ── Test 5: 3-Node Quasar Cluster Quorum, Replication & Leader Failover ──

    /// A batch that fails after some of its items committed must say so: the
    /// reply carries the results of the items that were applied and marks the
    /// failure as one the client cannot retry as a fresh write.
    #[tokio::test]
    async fn a_batch_that_fails_midway_reports_what_was_applied() {
        let cfg = QuasarZapServerConfig {
            node_id: "hanzod-local".into(),
            ..Default::default()
        };
        let (_dir, _backend, handle) = start_local_server(cfg).await;
        let mut c = TestQuasarClient::handshake(
            TcpStream::connect(handle.listen_addr).await.unwrap(),
            "cli-writer",
        )
        .await;

        let create = serde_json::json!({
            "kind": 2,
            "session_id": 777,
            "timeout_ms": 30_000,
            "password": [1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16],
        })
        .to_string()
        .into_bytes();
        let reply = c.apply_batch(vec![create, b"not json".to_vec()], false).await;
        assert!(!reply.ok);
        assert_eq!(reply.results.len(), 1, "the committed item's result is returned");
        assert!(
            reply.err.contains(OUTCOME_UNKNOWN),
            "a partly applied batch is not a clean failure: {}",
            reply.err
        );

        let nothing = c.apply_batch(vec![b"not json".to_vec()], false).await;
        assert!(!nothing.ok);
        assert!(nothing.results.is_empty());
        assert!(
            !nothing.err.contains(OUTCOME_UNKNOWN),
            "a batch that applied nothing is a clean failure: {}",
            nothing.err
        );

        assert_eq!(
            tree_err_to_code(&QuasarTreeError::Backend(BackendError::OutcomeUnknown(
                "x".into()
            ))),
            ZCONNECTIONLOSS
        );
    }

    #[tokio::test]
    async fn a_terminal_session_result_stops_the_batch() {
        let (_dir, backend, handle) = start_local_server(QuasarZapServerConfig {
            node_id: "session-end".into(),
            ..Default::default()
        })
        .await;
        let mut c = TestQuasarClient::handshake(
            TcpStream::connect(handle.listen_addr).await.unwrap(),
            "session-writer",
        )
        .await;
        assert!(c.create_session(777, 30_000).await.ok);
        handle.tree().close_session(777).await.unwrap();

        let expired = serde_json::json!({
            "kind": 1, "session_id": 777,
            "request": {"op": OP_CREATE, "xid": 1, "path": "/expired"}
        })
        .to_string()
        .into_bytes();
        let next = serde_json::json!({
            "kind": 2, "session_id": 778, "timeout_ms": 30_000
        })
        .to_string()
        .into_bytes();
        let reply = c.apply_batch(vec![expired, next], false).await;
        assert!(!reply.ok);
        assert!(reply.err.contains(OUTCOME_UNKNOWN));
        assert_eq!(reply.results.len(), 1);
        let item: WireTreeResp = serde_json::from_slice(&reply.results[0].data).unwrap();
        assert_eq!(item.Err, ZSESSIONEXPIRED);
        assert!(!handle.tree().is_session_alive(778).await.unwrap());

        handle.stop().await;
        backend.stop().await;
    }

    #[tokio::test]
    async fn three_node_quasar_quorum_and_failover() {
        let mut ports = Vec::new();
        for _ in 0..3 {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            ports.push(l.local_addr().unwrap().port());
        }
        let peers: Vec<PeerInfo> = (0..3)
            .map(|i| PeerInfo {
                id: format!("n{}", i + 1),
                addr: format!("127.0.0.1:{}", ports[i]),
            })
            .collect();

        let mut dirs = Vec::new();
        let mut backends = Vec::new();
        for i in 0..3 {
            let dir = TempDir::new().unwrap();
            let qcfg = QuasarConfig {
                data_dir: dir.path().to_path_buf(),
                node_id: peers[i].id.clone(),
                listen_addr: peers[i].addr.clone(),
                advertise_addr: peers[i].addr.clone(),
                peers: peers.clone(),
                quorum: 2,
                heartbeat_interval: Duration::from_millis(80),
                lease_timeout: Duration::from_millis(400),
                rpc_timeout: Duration::from_secs(2),
                sync_writes: false,
                bft: None,
                peer_tls: None,
            };
            let qb = QuasarBackend::open(qcfg).await.unwrap();
            let backend: Arc<dyn StorageBackend> = Arc::new(qb);
            dirs.push(dir);
            backends.push(backend);
        }

        // Start all 3 Quasar nodes concurrently so they form quorum together.
        let mut start_tasks = Vec::new();
        for b in &backends {
            let b_c = Arc::clone(b);
            start_tasks.push(tokio::spawn(async move { b_c.start().await }));
        }
        for t in start_tasks {
            t.await.unwrap().unwrap();
        }

        // Wait for 3-node Quasar quorum & leader election BEFORE initializing QuasarTree.
        let mut leader_idx = None;
        for _ in 0..80 {
            for (i, b) in backends.iter().enumerate() {
                let st = b.status();
                if st.has_quorum && st.writer_id == peers[i].id {
                    leader_idx = Some(i);
                    break;
                }
            }
            if leader_idx.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let lid = leader_idx.expect("3-node Quasar must elect leader");

        let mut handles = Vec::new();
        for i in 0..3 {
            let adapter = QuasarTree::start(Arc::clone(&backends[i]))
                .await
                .unwrap();
            let zcfg = QuasarZapServerConfig {
                node_id: peers[i].id.clone(),
                cluster_seed: Some(b"three-node-cluster-seed".to_vec()),
                ..Default::default()
            };
            let zh = QuasarZapServer::serve(adapter, "127.0.0.1:0", zcfg)
                .await
                .unwrap();
            handles.push(zh);
        }
        let follower_idx = (lid + 1) % 3;

        // Write via leader's Quasar ZAP listener, read linearizably via follower!
        let mut cli_leader = TestQuasarClient::handshake(
            TcpStream::connect(handles[lid].listen_addr).await.unwrap(),
            "ds-0",
        )
        .await;
        assert!(cli_leader.create_session(777, 30_000).await.ok);
        let create_m = serde_json::json!({
            "kind": 1,
            "session_id": 777,
            "request": {
                "op": OP_CREATE,
                "path": "/replicated-key",
                "data": B64.encode(b"quorum-committed"),
            }
        })
        .to_string()
        .into_bytes();
        let aresp = cli_leader.apply_batch(vec![create_m], true).await;
        assert!(aresp.ok);

        let mut cli_follower = TestQuasarClient::handshake(
            TcpStream::connect(handles[follower_idx].listen_addr)
                .await
                .unwrap(),
            "ds-1",
        )
        .await;
        let (_, get_kr) = cli_follower
            .read_query(serde_json::json!({"op": OP_GET, "path": "/replicated-key"}))
            .await;
        assert_eq!(get_kr.Err, ZOK);
        assert_eq!(B64.decode(get_kr.Data.unwrap()).unwrap(), b"quorum-committed");

        // Failover: stop current leader, verify surviving 2-node quorum elects a new leader
        // and continues serving 0x39 ApplyBatch + 0x3A ReadLinearizable cleanly!
        let old_handle = handles.remove(lid);
        let old_backend = backends.remove(lid);
        let _old_peer = peers[lid].clone();
        old_handle.stop().await;
        old_backend.stop().await;

        let mut new_leader = None;
        for _ in 0..100 {
            for (i, b) in backends.iter().enumerate() {
                let st = b.status();
                if st.has_quorum && !st.writer_id.is_empty() && st.writer_id == st.node_id {
                    new_leader = Some(i);
                    break;
                }
            }
            if new_leader.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let nlid = new_leader.expect("surviving 2-node quorum must elect new leader");

        let mut cli_after = TestQuasarClient::handshake(
            TcpStream::connect(handles[nlid].listen_addr).await.unwrap(),
            "ds-2",
        )
        .await;
        let set_m = serde_json::json!({
            "kind": 1,
            "session_id": 777,
            "request": {
                "op": OP_SET,
                "path": "/replicated-key",
                "data": B64.encode(b"post-failover"),
                "version": -1,
            }
        })
        .to_string()
        .into_bytes();
        let fresp = cli_after.apply_batch(vec![set_m], true).await;
        assert!(fresp.ok);
        let (_, after_get) = cli_after
            .read_query(serde_json::json!({"op": OP_GET, "path": "/replicated-key"}))
            .await;
        assert_eq!(after_get.Err, ZOK);
        assert_eq!(B64.decode(after_get.Data.unwrap()).unwrap(), b"post-failover");

        for h in handles {
            h.stop().await;
        }
        for b in backends {
            b.stop().await;
        }
    }

    // ── Test 7: Strict Per-Connection FIFO for Pipelined Parent->Child Writes & Read-Your-Own-Writes ──

    #[tokio::test]
    async fn pipelined_fifo_parent_child_and_read_your_own_writes() {
        let cfg = QuasarZapServerConfig {
            node_id: "hanzod-fifo".into(),
            ..Default::default()
        };
        let (_dir, backend, handle) = start_local_server(cfg).await;

        let mut cli = TestQuasarClient::handshake(
            TcpStream::connect(handle.listen_addr).await.unwrap(),
            "ds-fifo-client",
        )
        .await;
        assert!(cli.create_session(9090, 30_000).await.ok);

        // Fire 20 rounds of dependent parent -> child -> grandchild 0x39 ApplyBatch
        // writes interleaved with 0x3A ReadLinearizable GETs on ONE socket without
        // waiting for intermediate replies (mirrors ClickHouse ReplicatedMergeTree
        // asyncTryCreateNoThrow("/lightweight_updates") + ("/lightweight_updates/in_progress")).
        let rounds = 20usize;
        let mut expected_writes: Vec<(u32, u64, String)> = Vec::new();
        let mut expected_reads: Vec<(u32, String)> = Vec::new();

        for i in 0..rounds {
            let p1 = format!("/fifo-{i:02}");
            let p2 = format!("{p1}/lightweight_updates");
            let p3 = format!("{p2}/in_progress");
            let v1 = format!("v1-{i}");
            let v2 = format!("v2-{i}");

            for (op, path, data, version) in [
                (OP_CREATE, p1.clone(), String::new(), 0i32),
                (OP_CREATE, p2.clone(), String::new(), 0i32),
                (OP_CREATE, p3.clone(), v1.clone(), 0i32),
            ] {
                let req_id = cli.next_req;
                cli.next_req += 1;
                let cid = cli.next_corr;
                cli.next_corr += 1;
                let mut_json = serde_json::json!({
                    "kind": 1,
                    "session_id": 9090,
                    "request": {
                        "op": op,
                        "xid": req_id as i64,
                        "path": path,
                        "data": B64.encode(data.as_bytes()),
                        "version": version,
                    }
                })
                .to_string()
                .into_bytes();
                let raw_req = encode_quasar_apply_req(req_id, false, &[mut_json]);
                let frame = wrap_zap_correlated(
                    cid,
                    ZAP_REQ_FLAG_REQ,
                    &encode_zap_raw(ZAP_OP_CLIENT_APPLY_BATCH, &raw_req),
                );
                write_le_frame(&mut cli.stream, &frame).await.unwrap();
                expected_writes.push((cid, req_id, path));
            }

            // Pipelined 0x3A ReadLinearizable immediately after creating p3 (must see v1!).
            let rcid1 = cli.next_corr;
            cli.next_corr += 1;
            let q1 = serde_json::json!({"op": OP_GET, "path": p3})
                .to_string()
                .into_bytes();
            let rframe1 = wrap_zap_correlated(
                rcid1,
                ZAP_REQ_FLAG_REQ,
                &encode_zap_raw(ZAP_OP_CLIENT_READ_LINEARIZABLE, &q1),
            );
            write_le_frame(&mut cli.stream, &rframe1).await.unwrap();
            expected_reads.push((rcid1, v1));

            // Pipelined 0x39 SET p3 version=0 -> v2 (must observe version 0 created above!).
            let sreq_id = cli.next_req;
            cli.next_req += 1;
            let scid = cli.next_corr;
            cli.next_corr += 1;
            let set_json = serde_json::json!({
                "kind": 1,
                "session_id": 9090,
                "request": {
                    "op": OP_SET,
                    "xid": sreq_id as i64,
                    "path": p3,
                    "data": B64.encode(v2.as_bytes()),
                    "version": 0,
                }
            })
            .to_string()
            .into_bytes();
            let sraw = encode_quasar_apply_req(sreq_id, false, &[set_json]);
            let sframe = wrap_zap_correlated(
                scid,
                ZAP_REQ_FLAG_REQ,
                &encode_zap_raw(ZAP_OP_CLIENT_APPLY_BATCH, &sraw),
            );
            write_le_frame(&mut cli.stream, &sframe).await.unwrap();
            expected_writes.push((scid, sreq_id, format!("{p3} (SET)")));

            // Pipelined 0x3A ReadLinearizable immediately after SET (must see v2!).
            let rcid2 = cli.next_corr;
            cli.next_corr += 1;
            let q2 = serde_json::json!({"op": OP_GET, "path": p3})
                .to_string()
                .into_bytes();
            let rframe2 = wrap_zap_correlated(
                rcid2,
                ZAP_REQ_FLAG_REQ,
                &encode_zap_raw(ZAP_OP_CLIENT_READ_LINEARIZABLE, &q2),
            );
            write_le_frame(&mut cli.stream, &rframe2).await.unwrap();
            expected_reads.push((rcid2, v2));
        }

        // Drain all correlated responses (80 0x39 ACKs + 40 0x3A reads) and all 80 0x3D ApplyReplies.
        let total_corr = expected_writes.len() + expected_reads.len();
        let mut corr_map: HashMap<u32, (u16, Vec<u8>)> = HashMap::with_capacity(total_corr);
        tokio::time::timeout(Duration::from_secs(10), async {
            while corr_map.len() < total_corr || cli.buffered_replies.len() < expected_writes.len()
            {
                if let Some((cid, op, payload)) = cli.read_next_frame_dispatch().await {
                    corr_map.insert(cid, (op, payload));
                }
            }
        })
        .await
        .expect("timed out draining pipelined FIFO responses");

        // Verify ALL 80 pipelined writes succeeded in strict FIFO order (zero ZNONODE/ZBADVERSION).
        for (cid, req_id, label) in &expected_writes {
            let (op, ack_raw) = corr_map.get(cid).expect("missing 0x39 ACK");
            assert_eq!(*op, ZAP_OP_CLIENT_APPLY_BATCH);
            assert!(decode_quasar_finalized_ack(ack_raw).unwrap().ok);
            let reply = cli.buffered_replies.remove(req_id).expect("missing 0x3D ApplyReply");
            assert!(reply.ok, "write {label} reply failed: {}", reply.err);
            let kr: WireTreeResp = serde_json::from_slice(&reply.results[0].data).unwrap();
            assert_eq!(kr.Err, ZOK, "write {label} returned zk err {}", kr.Err);
        }

        // Verify ALL 40 pipelined reads saw exact prior writes (read-your-own-writes FIFO).
        for (rcid, want) in &expected_reads {
            let (op, payload) = corr_map.get(rcid).expect("missing 0x3A ReadLinearizable response");
            assert_eq!(*op, ZAP_OP_CLIENT_READ_LINEARIZABLE);
            let rresp = decode_quasar_read_resp(payload).unwrap();
            assert!(rresp.ok, "read failed: {}", rresp.err);
            let kr: WireTreeResp = serde_json::from_slice(&rresp.data).unwrap();
            assert_eq!(kr.Err, ZOK, "read expected {want} got zk err {}", kr.Err);
            let got = String::from_utf8(B64.decode(kr.Data.unwrap()).unwrap()).unwrap();
            assert_eq!(&got, want);
        }

        handle.stop().await;
        backend.stop().await;
    }

    // ── Test 9: In-place ReadResp stamp matches full encode byte-for-byte ──

    #[test]
    fn read_resp_in_place_stamp_matches_encode_byte_for_byte() {
        let data = br#"{"Err":0,"Children":["part_1","part_2"]}"#.to_vec();
        let epoch = 25740u64;
        let height = 5814526u64;
        let state_hash = [0xABu8; 32];

        let mut patched = build_ok_read_resp_frame(42, data.clone());
        patch_read_resp_stamp(&mut patched, epoch, height, &state_hash);

        let expected_resp = QuasarReadResponse {
            ok: true,
            err: String::new(),
            epoch,
            height,
            state_hash,
            data,
        };
        let expected = wrap_zap_correlated(
            42,
            ZAP_REQ_FLAG_RESP,
            &encode_zap_raw(
                ZAP_OP_CLIENT_READ_LINEARIZABLE,
                &encode_quasar_read_resp(&expected_resp),
            ),
        );
        assert_eq!(patched, expected);

        let (cid, flag, inner) = unwrap_zap_correlated(&patched).unwrap();
        assert_eq!(cid, 42);
        assert_eq!(flag, ZAP_REQ_FLAG_RESP);
        let (op, raw) = decode_zap_raw(inner).unwrap();
        assert_eq!(op, ZAP_OP_CLIENT_READ_LINEARIZABLE);
        let decoded = decode_quasar_read_resp(&raw).unwrap();
        assert!(decoded.ok);
        assert_eq!(decoded.epoch, epoch);
        assert_eq!(decoded.height, height);
        assert_eq!(decoded.state_hash, state_hash);
    }

    // ── Test 10: Concurrent heavy reads + cross-connection WatchEvent broadcasts
    //    MUST preserve strict monotonic (epoch, height, StateHash) on the wire
    //    (regression test for ZDATAINCONSISTENCY / -3 on large `parts` listings) ──

    #[tokio::test]
    async fn concurrent_reads_and_watch_broadcasts_preserve_monotonic_height() {
        let cfg = QuasarZapServerConfig {
            node_id: "hanzod-monotonic".into(),
            ..Default::default()
        };
        let (_dir, backend, handle) = start_local_server(cfg).await;
        let addr = handle.listen_addr;

        // Seed a large directory (/parts with 250 children carrying data) so 0x3A
        // ReadLinearizable produces multi-KB payloads while concurrent writers
        // broadcast 0x3C WatchEvents to the same reader socket.
        let adapter = handle.tree();
        adapter
            .create("/parts", Vec::new(), CreateMode::Persistent, None)
            .await
            .unwrap();
        for chunk_start in (0..250).step_by(50) {
            let mut ops = Vec::with_capacity(50);
            for i in chunk_start..(chunk_start + 50) {
                ops.push(QuasarTreeOp::Create {
                    path: format!("/parts/all_{i:06}_{i:06}_0"),
                    data: vec![b'p'; 256],
                    mode: CreateMode::Persistent,
                    acls: vec![Acl::world_anyone_all()],
                });
            }
            adapter.multi(ops, None).await.unwrap();
        }
        adapter
            .create("/writes", Vec::new(), CreateMode::Persistent, None)
            .await
            .unwrap();

        let mut reader = TestQuasarClient::handshake(
            TcpStream::connect(addr).await.unwrap(),
            "datastore-reader",
        )
        .await;
        assert!(reader.create_session(7001, 30_000).await.ok);
        assert!(reader.subscribe_watches().await.ok);

        // Spawn 3 concurrent writer connections continuously committing mutations that
        // advance (epoch, height) and broadcast 0x3C WatchEvents to `reader`.
        let stop_writers = Arc::new(AtomicBool::new(false));
        let mut writer_tasks = Vec::new();
        for w in 0..3usize {
            let stop_c = Arc::clone(&stop_writers);
            writer_tasks.push(tokio::spawn(async move {
                let mut cli = TestQuasarClient::handshake(
                    TcpStream::connect(addr).await.unwrap(),
                    &format!("datastore-writer-{w}"),
                )
                .await;
                let sid = 7100 + w as i64;
                assert!(cli.create_session(sid, 30_000).await.ok);
                let mut seq = 0u32;
                while !stop_c.load(Ordering::Acquire) && seq < 40 {
                    let mut_json = serde_json::json!({
                        "kind": 1,
                        "session_id": sid,
                        "request": {
                            "op": OP_CREATE,
                            "xid": (seq + 1) as i64,
                            "path": "/writes/log-",
                            "flags": 2,
                            "data": B64.encode(format!("w{w}-{seq}").as_bytes()),
                        }
                    })
                    .to_string()
                    .into_bytes();
                    let aresp = cli.apply_batch(vec![mut_json], true).await;
                    assert!(aresp.ok, "apply failed: {}", aresp.err);
                    let kr: WireTreeResp =
                        serde_json::from_slice(&aresp.results[0].data).unwrap();
                    assert_eq!(kr.Err, ZOK, "sequential write failed: {}", kr.Err);
                    seq += 1;
                }
            }));
        }

        // Concurrently execute 40 heavy OP_FILTERED_LIST_WITH_STATS_AND_DATA reads on /parts.
        // TestQuasarClient::read_query & read_next_frame_dispatch enforce verify_monotonic() on
        // EVERY 0x3A ReadResp, 0x3D ApplyReply, and 0x3C WatchEvent — ANY height regression
        // or StateHash equivocation panics immediately!
        for _ in 0..40 {
            let (_rresp, kr) = reader
                .read_query(serde_json::json!({
                    "op": OP_FILTERED_LIST_WITH_STATS_AND_DATA,
                    "path": "/parts",
                    "list_filter": 0,
                    "with_stat": true,
                    "with_data": true,
                }))
                .await;
            assert_eq!(kr.Err, ZOK);
            assert_eq!(kr.Children.len(), 250);
        }

        stop_writers.store(true, Ordering::Release);
        for wt in writer_tasks {
            wt.await.unwrap();
        }
        assert!(
            !reader.buffered_events.is_empty(),
            "reader must have received concurrent 0x3C WatchEvent broadcasts during reads"
        );

        handle.stop().await;
        backend.stop().await;
    }

    #[tokio::test]
    async fn quasar_zap_binary_lease_get_create_cas_and_monotonic_epoch() {
        let dir = tempfile::tempdir().unwrap();
        let dsn = format!(
            "quasar://{}?node-id=lease-zap-test&sync=false",
            dir.path().display()
        );
        let qcfg = crate::ha::parse_quasar_dsn(&dsn).unwrap();
        let backend = Arc::new(crate::ha::cluster::QuasarBackend::open(qcfg).await.unwrap());
        let adapter = QuasarTree::start(Arc::clone(&backend) as Arc<dyn crate::ha::backend::StorageBackend>)
            .await
            .unwrap();
        let cfg = QuasarZapServerConfig {
            node_id: "lease-zap-srv".into(),
            ..Default::default()
        };
        let handle = QuasarZapServer::serve(Arc::clone(&adapter), "127.0.0.1:0", cfg)
            .await
            .unwrap();
        let addr = handle.listen_addr;

        let mut stream = TcpStream::connect(addr).await.unwrap();
        let hs = encode_zap_node_id_handshake("lease-client");
        write_le_frame(&mut stream, &hs).await.unwrap();
        let _srv_hs = read_le_frame(&mut stream).await.unwrap().unwrap();

        async fn rpc(stream: &mut TcpStream, corr_id: u32, op: u16, payload: &[u8]) -> (u16, LeaseZapResp) {
            let z = encode_zap_raw(op, payload);
            write_le_frame(stream, &wrap_zap_correlated(corr_id, ZAP_REQ_FLAG_REQ, &z))
                .await
                .unwrap();
            let raw = read_le_frame(stream).await.unwrap().unwrap();
            let (rcid, rflag, inner) = unwrap_zap_correlated(&raw).unwrap();
            assert_eq!(rcid, corr_id);
            assert_eq!(rflag, ZAP_REQ_FLAG_RESP);
            let (rop, rpay) = decode_zap_raw(inner).unwrap();
            (rop, decode_lease_resp(&rpay).unwrap())
        }

        // 1. Invalid key rejected fail-closed.
        let (rop, r) = rpc(&mut stream, 1, ZAP_OP_LEASE_GET, &encode_lease_get_req("/etc/passwd")).await;
        assert_eq!(rop, ZAP_OP_LEASE_GET_RESP);
        assert!(!r.ok);
        assert_eq!(r.err_code, LEASE_ERR_INVALID_KEY);

        // 2. Absent lease returns ok=true, exists=false.
        let key = "/hanzo/ha/git/writer";
        let (rop, r) = rpc(&mut stream, 2, ZAP_OP_LEASE_GET, &encode_lease_get_req(key)).await;
        assert_eq!(rop, ZAP_OP_LEASE_GET_RESP);
        assert!(r.ok && !r.exists && r.mod_rev == 0);

        // 3. Create epoch 1 succeeds; duplicate create conflicts with current record.
        let v1 = br#"{"key":"/hanzo/ha/git/writer","node":"evo","addr":"10.42.1.39:3030","epoch":1}"#;
        let (rop, r) = rpc(&mut stream, 3, ZAP_OP_LEASE_CREATE, &encode_lease_create_req(key, "git", v1)).await;
        assert_eq!(rop, ZAP_OP_LEASE_CREATE_RESP);
        assert!(r.ok && r.exists && r.mod_rev > 0);
        let rev1 = r.mod_rev;

        let (rop, r) = rpc(&mut stream, 4, ZAP_OP_LEASE_CREATE, &encode_lease_create_req(key, "git", v1)).await;
        assert_eq!(rop, ZAP_OP_LEASE_CREATE_RESP);
        assert!(!r.ok && r.exists && r.err_code == LEASE_ERR_CONFLICT && r.mod_rev == rev1);

        // 4. CAS to epoch 2 succeeds; stale rev fails with conflict; regressive epoch fails with STALE_EPOCH.
        let v2 = br#"{"key":"/hanzo/ha/git/writer","node":"dgx","addr":"10.42.2.203:3030","epoch":2}"#;
        let (rop, r) = rpc(&mut stream, 5, ZAP_OP_LEASE_CAS, &encode_lease_cas_req(key, rev1, "git", v2)).await;
        assert_eq!(rop, ZAP_OP_LEASE_CAS_RESP);
        assert!(r.ok && r.mod_rev > rev1);
        let rev2 = r.mod_rev;

        let (rop, r) = rpc(&mut stream, 6, ZAP_OP_LEASE_CAS, &encode_lease_cas_req(key, rev1, "git", v2)).await;
        assert_eq!(rop, ZAP_OP_LEASE_CAS_RESP);
        assert!(!r.ok && r.err_code == LEASE_ERR_CONFLICT && r.mod_rev == rev2);

        let (rop, r) = rpc(&mut stream, 7, ZAP_OP_LEASE_CAS, &encode_lease_cas_req(key, rev2, "git", v1)).await;
        assert_eq!(rop, ZAP_OP_LEASE_CAS_RESP);
        assert!(!r.ok && r.err_code == LEASE_ERR_STALE_EPOCH && r.mod_rev == rev2);

        // 5. GET sees epoch 2 cleanly.
        let (rop, r) = rpc(&mut stream, 8, ZAP_OP_LEASE_GET, &encode_lease_get_req(key)).await;
        assert_eq!(rop, ZAP_OP_LEASE_GET_RESP);
        assert!(r.ok && r.exists && r.mod_rev == rev2 && r.value == v2);

        handle.stop().await;
        backend.stop().await;
    }

    // ── Test 12: Full-duplex pipelined >= 2 MB getChildren + concurrent ApplyBatch over Pure-PQ mTLS ──

    #[tokio::test]
    async fn pipelined_full_duplex_large_get_children_over_pure_pq_mtls_no_deadlock() {
        let pki = generate_ephemeral_pure_pq_pki("fullduplex-2mb");
        let srv_tls = QuasarZapTlsConfig {
            enabled: true,
            require_client_cert: true,
            cert_pem: Some(pki.server_cert_pem.clone()),
            key_pem: Some(pki.server_key_pem.clone()),
            ca_pem: Some(pki.ca_cert_pem.clone()),
            ..Default::default()
        };
        let cfg = QuasarZapServerConfig {
            node_id: "hanzod-fullduplex".into(),
            tls: srv_tls,
            ..Default::default()
        };
        let (_dir, backend, handle) = start_local_server(cfg).await;
        let addr = handle.listen_addr;

        // Seed /parts with 2,500 children carrying 768B payloads so each
        // OP_FILTERED_LIST_WITH_STATS_AND_DATA response exceeds 2.5 MB on the wire.
        let adapter = handle.tree();
        adapter
            .create("/parts", Vec::new(), CreateMode::Persistent, None)
            .await
            .unwrap();
        let part_payload = vec![b'P'; 768];
        let total_parts = 2_500usize;
        for chunk_start in (0..total_parts).step_by(250) {
            let mut ops = Vec::with_capacity(250);
            for i in chunk_start..(chunk_start + 250).min(total_parts) {
                ops.push(QuasarTreeOp::Create {
                    path: format!("/parts/all_{i:06}_{i:06}_0"),
                    data: part_payload.clone(),
                    mode: CreateMode::Persistent,
                    acls: vec![Acl::world_anyone_all()],
                });
            }
            adapter.multi(ops, None).await.unwrap();
        }
        adapter
            .create("/commits", Vec::new(), CreateMode::Persistent, None)
            .await
            .unwrap();

        let cli_tls = QuasarZapTlsConfig {
            enabled: true,
            require_client_cert: true,
            cert_pem: Some(pki.client_cert_pem.clone()),
            key_pem: Some(pki.client_key_pem.clone()),
            ca_pem: Some(pki.ca_cert_pem.clone()),
            ..Default::default()
        };
        let connector = build_pure_pq_client_connector(&cli_tls).unwrap();

        // Connect main full-duplex pipelined client over Pure-PQ mTLS 1.3.
        let tcp = TcpStream::connect(addr).await.unwrap();
        let _ = tcp.set_nodelay(true);
        let tls = connector
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .expect("Pure-PQ mTLS connect");
        let (mut rd, mut wr) = tokio::io::split(tls);

        // ZAP NodeID handshake.
        write_le_frame(&mut wr, &encode_zap_node_id_handshake("datastore-pipelined"))
            .await
            .unwrap();
        let peer_hs = read_le_frame(&mut rd).await.unwrap().unwrap();
        assert_eq!(
            decode_zap_node_id_handshake(&peer_hs).as_deref(),
            Some("hanzod-fullduplex")
        );

        // Create session + subscribe to watches before pipelining.
        let sess_mut = serde_json::json!({
            "kind": 2,
            "session_id": 8801,
            "timeout_ms": 30_000,
            "password": [1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16],
        })
        .to_string()
        .into_bytes();
        write_le_frame(
            &mut wr,
            &wrap_zap_correlated(
                1,
                ZAP_REQ_FLAG_REQ,
                &encode_zap_raw(
                    ZAP_OP_CLIENT_APPLY_BATCH,
                    &encode_quasar_apply_req(1, false, &[sess_mut]),
                ),
            ),
        )
        .await
        .unwrap();
        write_le_frame(
            &mut wr,
            &wrap_zap_correlated(
                2,
                ZAP_REQ_FLAG_REQ,
                &encode_zap_raw(ZAP_OP_CLIENT_WATCH_SUBSCRIBE, &[1]),
            ),
        )
        .await
        .unwrap();

        // Spawn a background writer connection continuously broadcasting 0x3C watch events.
        let stop_bg = Arc::new(AtomicBool::new(false));
        let bg_stop_c = Arc::clone(&stop_bg);
        let bg_connector = connector.clone();
        let bg_writer = tokio::spawn(async move {
            let tcp2 = TcpStream::connect(addr).await.unwrap();
            let tls2 = bg_connector
                .connect(ServerName::try_from("localhost").unwrap(), tcp2)
                .await
                .unwrap();
            let mut cli2 = TestQuasarClient::handshake(tls2, "datastore-bg-writer").await;
            assert!(cli2.create_session(8802, 30_000).await.ok);
            for i in 0..25u32 {
                if bg_stop_c.load(Ordering::Acquire) {
                    break;
                }
                let m = serde_json::json!({
                    "kind": 1,
                    "session_id": 8802,
                    "request": {
                        "op": OP_CREATE,
                        "xid": (i + 1) as i64,
                        "path": "/commits/bg-",
                        "flags": 2,
                        "data": B64.encode(format!("bg-{i}").as_bytes()),
                    }
                })
                .to_string()
                .into_bytes();
                let resp = cli2.apply_batch(vec![m], false).await;
                assert!(resp.ok);
            }
        });

        let num_large_reads = 4usize;
        let num_pipelined_writes = 60usize;
        let big_list_corr_start = 100u32;
        let write_corr_start = 200u32;
        let write_req_start = 200u64;

        // Client writer task: blasts 4 >=2.5 MB getChildren requests interleaved with 60
        // pipelined 0x39 ApplyBatch commits WITHOUT waiting for replies (classic bidirectional
        // TCP/TLS deadlock reproducer if server stalls writes or starves ReadHalf).
        let send_task = tokio::spawn(async move {
            let list_q = serde_json::json!({
                "op": OP_FILTERED_LIST_WITH_STATS_AND_DATA,
                "path": "/parts",
                "list_filter": 0,
                "with_stat": true,
                "with_data": true,
            })
            .to_string()
            .into_bytes();
            let list_zap = encode_zap_raw(ZAP_OP_CLIENT_READ_LINEARIZABLE, &list_q);

            for r in 0..num_large_reads {
                let lcid = big_list_corr_start + r as u32;
                write_le_frame(&mut wr, &wrap_zap_correlated(lcid, ZAP_REQ_FLAG_REQ, &list_zap))
                    .await
                    .unwrap();

                let batch_slice = num_pipelined_writes / num_large_reads;
                for j in 0..batch_slice {
                    let idx = r * batch_slice + j;
                    let cid = write_corr_start + idx as u32;
                    let req_id = write_req_start + idx as u64;
                    let m = serde_json::json!({
                        "kind": 1,
                        "session_id": 8801,
                        "request": {
                            "op": OP_CREATE,
                            "xid": (idx + 1) as i64,
                            "path": format!("/commits/pipe-{idx:03}"),
                            "data": B64.encode(vec![b'w'; 4096]),
                        }
                    })
                    .to_string()
                    .into_bytes();
                    let raw = encode_quasar_apply_req(req_id, false, &[m]);
                    let frame = wrap_zap_correlated(
                        cid,
                        ZAP_REQ_FLAG_REQ,
                        &encode_zap_raw(ZAP_OP_CLIENT_APPLY_BATCH, &raw),
                    );
                    write_le_frame(&mut wr, &frame).await.unwrap();
                }
            }
            wr
        });

        // Client reader task: concurrently drains EVERY correlated ACK, >= 2.5 MB getChildren
        // reply, 0x3D ApplyReply, and 0x3C WatchEvent and enforces strict monotonic height!
        let recv_result = tokio::time::timeout(Duration::from_secs(20), async move {
            let mut got_large_reads = 0usize;
            let mut got_write_acks = 0usize;
            let mut got_write_replies = 0usize;
            let mut got_watches = 0usize;
            let mut got_sess_reply = false;
            let mut got_watch_ack = false;
            let mut last_epoch = 0u64;
            let mut last_height = 0u64;
            let mut last_hash = [0u8; 32];
            let mut has_hash = false;

            let mut check_mono = |ep: u64, h: u64, sh: [u8; 32]| {
                assert!(ep >= last_epoch, "epoch regression {ep} < {last_epoch}");
                if ep == last_epoch {
                    assert!(h >= last_height, "height regression {h} < {last_height}");
                    if h == last_height && has_hash {
                        assert_eq!(sh, last_hash, "StateHash equivocation at ({ep}, {h})");
                    }
                }
                last_epoch = ep;
                last_height = h;
                last_hash = sh;
                has_hash = true;
            };

            while got_large_reads < num_large_reads
                || got_write_acks < num_pipelined_writes
                || got_write_replies < num_pipelined_writes
                || !got_sess_reply
                || !got_watch_ack
            {
                let frame = read_le_frame(&mut rd)
                    .await
                    .expect("TLS read error")
                    .expect("unexpected EOF before draining pipelined responses");
                if let Some((cid, flag, inner)) = unwrap_zap_correlated(&frame) {
                    assert_eq!(flag, ZAP_REQ_FLAG_RESP);
                    let (op, payload) = decode_zap_raw(inner).unwrap();
                    match op {
                        ZAP_OP_CLIENT_WATCH_SUBSCRIBE => {
                            assert_eq!(cid, 2);
                            assert!(decode_quasar_finalized_ack(&payload).unwrap().ok);
                            got_watch_ack = true;
                        }
                        ZAP_OP_CLIENT_APPLY_BATCH => {
                            assert!(decode_quasar_finalized_ack(&payload).unwrap().ok);
                            if cid >= write_corr_start {
                                got_write_acks += 1;
                            }
                        }
                        ZAP_OP_CLIENT_READ_LINEARIZABLE => {
                            assert!(frame.len() >= 2 * 1024 * 1024,
                                "expected >= 2 MB getChildren frame, got {} B",
                                frame.len());
                            let rresp = decode_quasar_read_resp(&payload).unwrap();
                            assert!(rresp.ok, "large getChildren failed: {}", rresp.err);
                            check_mono(rresp.epoch, rresp.height, rresp.state_hash);
                            let kr: WireTreeResp = serde_json::from_slice(&rresp.data).unwrap();
                            assert_eq!(kr.Err, ZOK);
                            assert_eq!(kr.Children.len(), total_parts);
                            got_large_reads += 1;
                        }
                        other => panic!("unexpected correlated op 0x{other:02x}"),
                    }
                } else {
                    let (op, payload) = decode_zap_raw(&frame).unwrap();
                    match op {
                        ZAP_OP_CLIENT_APPLY_REPLY => {
                            let resp = decode_quasar_apply_resp(&payload).unwrap();
                            assert!(resp.ok, "apply reply failed: {}", resp.err);
                            check_mono(resp.epoch, resp.height, resp.state_hash);
                            if resp.req_id == 1 {
                                got_sess_reply = true;
                            } else {
                                let kr: WireTreeResp =
                                    serde_json::from_slice(&resp.results[0].data).unwrap();
                                assert_eq!(kr.Err, ZOK);
                                got_write_replies += 1;
                            }
                        }
                        ZAP_OP_CLIENT_WATCH_EVENT => {
                            let ev = decode_quasar_watch_event(&payload).unwrap();
                            check_mono(ev.epoch, ev.height, ev.state_hash);
                            got_watches += 1;
                        }
                        other => panic!("unexpected push op 0x{other:02x}"),
                    }
                }
            }
            (got_large_reads, got_write_replies, got_watches)
        })
        .await
        .expect("timed out draining pipelined >= 2 MB getChildren + writes (full-duplex deadlock!)");

        let wr = send_task.await.unwrap();
        drop(wr);
        stop_bg.store(true, Ordering::Release);
        bg_writer.await.unwrap();

        assert_eq!(recv_result.0, num_large_reads);
        assert_eq!(recv_result.1, num_pipelined_writes);
        assert!(recv_result.2 > 0, "expected concurrent 0x3C WatchEvents");

        handle.stop().await;
        backend.stop().await;
    }

    // ── Test 13: Watch-subscribed ZSESSIONEXPIRED MUST close socket (no zombie Recv-Q deadlock) ──

    #[tokio::test]
    async fn watch_subscribed_session_expiry_closes_socket_without_zombie_deadlock() {
        let cfg = QuasarZapServerConfig {
            node_id: "hanzod-zombie-check".into(),
            session_reaper_interval: Duration::from_millis(50),
            ..Default::default()
        };
        let (_dir, backend, handle) = start_local_server(cfg).await;
        let addr = handle.listen_addr;

        // Client 1 subscribes to 0x3B watches and creates a short-lived session (200ms TTL).
        let mut c1 = TestQuasarClient::handshake(
            TcpStream::connect(addr).await.unwrap(),
            "datastore-expiring",
        )
        .await;
        assert!(c1.subscribe_watches().await.ok);
        assert!(c1.create_session(6161, 200).await.ok);
        assert_eq!(handle.active_watch_subscribers(), 1);
        assert_eq!(handle.active_connections(), 1);

        // Client 2 creates a healthy session and continuously emits mutations (0x3C watches).
        let mut c2 = TestQuasarClient::handshake(
            TcpStream::connect(addr).await.unwrap(),
            "datastore-healthy",
        )
        .await;
        assert!(c2.create_session(6262, 30_000).await.ok);

        // Let c1's session expire and be reaped by reaper_task.
        tokio::time::sleep(Duration::from_millis(450)).await;

        // c1 sends a read on its now-expired session -> must receive ZSESSIONEXPIRED (-112),
        // followed IMMEDIATELY by clean TCP EOF (NOT a zombie ESTAB socket kept alive by
        // watch_subs retaining out_tx!).
        let q = serde_json::json!({"op": OP_EXISTS, "path": "/"})
            .to_string()
            .into_bytes();
        let req_frame = wrap_zap_correlated(
            c1.next_corr,
            ZAP_REQ_FLAG_REQ,
            &encode_zap_raw(ZAP_OP_CLIENT_READ_LINEARIZABLE, &q),
        );
        c1.next_corr += 1;
        write_le_frame(&mut c1.stream, &req_frame).await.unwrap();

        // Trigger additional mutations from c2 while c1 drains — previously these kept
        // watch_subs pumping 0x3C frames onto c1 forever while c1's Recv-Q stayed frozen!
        let m = serde_json::json!({
            "kind": 1,
            "session_id": 6262,
            "request": {
                "op": OP_CREATE,
                "xid": 1,
                "path": "/after-expire",
                "data": B64.encode(b"ok"),
            }
        })
        .to_string()
        .into_bytes();
        assert!(c2.apply_batch(vec![m], false).await.ok);

        let mut saw_session_expired = false;
        let mut saw_eof = false;
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                match read_le_frame(&mut c1.stream).await {
                    Ok(None) | Err(_) => {
                        saw_eof = true;
                        break;
                    }
                    Ok(Some(frame)) => {
                        if let Some((_cid, _flag, inner)) = unwrap_zap_correlated(&frame) {
                            if let Some((ZAP_OP_CLIENT_READ_LINEARIZABLE, payload)) =
                                decode_zap_raw(inner)
                            {
                                let rresp = decode_quasar_read_resp(&payload).unwrap();
                                let kr: WireTreeResp =
                                    serde_json::from_slice(&rresp.data).unwrap();
                                if kr.Err == ZSESSIONEXPIRED {
                                    saw_session_expired = true;
                                }
                            }
                        }
                    }
                }
            }
        })
        .await
        .expect("server failed to close watch-subscribed socket after ZSESSIONEXPIRED (zombie deadlock!)");

        assert!(saw_session_expired, "must deliver ZSESSIONEXPIRED before EOF");
        assert!(saw_eof, "server must close socket after ZSESSIONEXPIRED");

        // Verify watch_subs and active_connections dropped c1 immediately (only c2 remains).
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < deadline {
            if handle.active_watch_subscribers() == 0 && handle.active_connections() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(handle.active_watch_subscribers(), 0);
        assert_eq!(handle.active_connections(), 1);

        drop(c1);
        drop(c2);
        handle.stop().await;
        backend.stop().await;
    }

    // ── Test 14: Stalled zero-window peer evicted via write_timeout / outbound cap ──

    #[tokio::test]
    async fn stalled_peer_evicted_cleanly_without_blocking_healthy_clients() {
        let cfg = QuasarZapServerConfig {
            node_id: "hanzod-evict".into(),
            write_timeout: Duration::from_millis(300),
            max_outbound_bytes: 512 * 1024,
            max_outbound_frames: 64,
            ..Default::default()
        };
        let (_dir, backend, handle) = start_local_server(cfg).await;
        let addr = handle.listen_addr;

        // Seed /big with ~1.5 MB payload so pipelined unread getChildren requests quickly
        // trigger slow-consumer eviction or write_timeout on a non-reading peer.
        let adapter = handle.tree();
        adapter
            .create("/big", Vec::new(), CreateMode::Persistent, None)
            .await
            .unwrap();
        let mut ops = Vec::with_capacity(1200);
        for i in 0..1200 {
            ops.push(QuasarTreeOp::Create {
                path: format!("/big/item_{i:04}"),
                data: vec![b'X'; 768],
                mode: CreateMode::Persistent,
                acls: vec![Acl::world_anyone_all()],
            });
        }
        adapter.multi(ops, None).await.unwrap();

        // Stalled client: completes handshake, subscribes to watches, fires 8 huge getChildren
        // requests, and NEVER reads a single response byte.
        let mut stalled = TcpStream::connect(addr).await.unwrap();
        write_le_frame(&mut stalled, &encode_zap_node_id_handshake("stalled-peer"))
            .await
            .unwrap();
        let _hs = read_le_frame(&mut stalled).await.unwrap().unwrap();
        write_le_frame(
            &mut stalled,
            &wrap_zap_correlated(
                1,
                ZAP_REQ_FLAG_REQ,
                &encode_zap_raw(ZAP_OP_CLIENT_WATCH_SUBSCRIBE, &[1]),
            ),
        )
        .await
        .unwrap();
        let big_q = serde_json::json!({
            "op": OP_FILTERED_LIST_WITH_STATS_AND_DATA,
            "path": "/big",
            "list_filter": 0,
            "with_stat": true,
            "with_data": true,
        })
        .to_string()
        .into_bytes();
        let big_zap = encode_zap_raw(ZAP_OP_CLIENT_READ_LINEARIZABLE, &big_q);
        for cid in 2..=10u32 {
            let _ = write_le_frame(
                &mut stalled,
                &wrap_zap_correlated(cid, ZAP_REQ_FLAG_REQ, &big_zap),
            )
            .await;
        }

        // Healthy client keeps committing writes & reading concurrently while stalled peer
        // is backpressured and evicted.
        let mut healthy = TestQuasarClient::handshake(
            TcpStream::connect(addr).await.unwrap(),
            "healthy-peer",
        )
        .await;
        assert!(healthy.create_session(7373, 30_000).await.ok);
        for i in 0..10u32 {
            let m = serde_json::json!({
                "kind": 1,
                "session_id": 7373,
                "request": {
                    "op": OP_CREATE,
                    "xid": (i + 1) as i64,
                    "path": format!("/healthy-{i}"),
                    "data": B64.encode(b"alive"),
                }
            })
            .to_string()
            .into_bytes();
            assert!(healthy.apply_batch(vec![m], false).await.ok);
        }

        // Server MUST evict `stalled` cleanly (watch_subs == 0, active_connections == 1).
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while tokio::time::Instant::now() < deadline {
            if handle.active_watch_subscribers() == 0 && handle.active_connections() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(
            handle.active_watch_subscribers(),
            0,
            "stalled peer must be evicted from watch_subs"
        );
        assert_eq!(
            handle.active_connections(),
            1,
            "only healthy peer should remain active after stalled peer eviction"
        );

        drop(stalled);
        drop(healthy);
        handle.stop().await;
        backend.stop().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn bench_quasar_zap_server_crypto_and_reaper() {
        use std::time::Instant;

        fn summarize_us(samples_ns: &mut [u64]) -> (f64, f64, f64) {
            samples_ns.sort_unstable();
            let pct = |p: f64| -> f64 {
                let idx = (((samples_ns.len() as f64) * p) as usize)
                    .min(samples_ns.len().saturating_sub(1));
                samples_ns[idx] as f64 / 1000.0
            };
            (pct(0.50), pct(0.95), pct(0.99))
        }

        // 1. ML-DSA-65 + BLS12-381 QuasarCert signing benchmark
        let signer = QuasarValidatorSigner::derive(b"bench-cluster-seed", "dgx").unwrap();
        let digest = [0x42u8; 32];
        // Warmup
        for _ in 0..3 {
            let _ = signer.sign_mldsa65(&digest).unwrap();
            let _ = signer.sign_bls(&digest).unwrap();
        }
        let sig_iters = 40usize;
        let mut sig_ns = Vec::with_capacity(sig_iters);
        let t_sig = Instant::now();
        for _ in 0..sig_iters {
            let t0 = Instant::now();
            let _ = signer.sign_mldsa65(&digest).unwrap();
            let _ = signer.sign_bls(&digest).unwrap();
            sig_ns.push(t0.elapsed().as_nanos() as u64);
        }
        let (p50, p95, p99) = summarize_us(&mut sig_ns);
        eprintln!(
            "BENCH_QUASAR_CERT_SIGN iters={} p50={:.1}us p95={:.1}us p99={:.1}us throughput={:.0} sigs/s",
            sig_iters,
            p50,
            p95,
            p99,
            sig_iters as f64 / t_sig.elapsed().as_secs_f64()
        );

        // 2. QuasarZapServer :9999 binary LEASE_GET roundtrip + idle reaper benchmark
        let dir = tempfile::tempdir().unwrap();
        let dsn = format!("quasar://{}?node-id=bench-qz&sync=false", dir.path().display());
        let backend: Arc<dyn StorageBackend> = Arc::new(
            QuasarBackend::open(crate::ha::cluster::parse_quasar_dsn(&dsn).unwrap())
                .await
                .unwrap(),
        );
        backend.start().await.unwrap();
        let adapter = QuasarTree::start(Arc::clone(&backend)).await.unwrap();

        // Populate 200 persistent znodes + 1 lease key so reaper benchmark reflects real fleet state
        for i in 0..200u32 {
            let _ = adapter
                .create(
                    &format!("/bench_z_{i:04}"),
                    vec![0x33u8; 128],
                    CreateMode::Persistent,
                    None,
                )
                .await;
        }
        let lease_val = br#"{"service":"postgres","holder":"dgx","epoch":7}"#;
        let _ = backend
            .create("/hanzo/ha/leases/postgres", lease_val.to_vec(), 0)
            .await
            .unwrap();

        // Idle reaper benchmark: 50 ticks with 200 znodes and no expired sessions
        let _ = adapter.reap_expired_sessions_with_paths().await.unwrap(); // initial sweep
        let reap_iters = 50usize;
        let mut reap_ns = Vec::with_capacity(reap_iters);
        let t_reap = Instant::now();
        for _ in 0..reap_iters {
            let t0 = Instant::now();
            let reaped = adapter.reap_expired_sessions_with_paths().await.unwrap();
            reap_ns.push(t0.elapsed().as_nanos() as u64);
            assert!(reaped.is_empty());
        }
        let (p50, p95, p99) = summarize_us(&mut reap_ns);
        eprintln!(
            "BENCH_QUASAR_TREE_IDLE_REAP znodes=200 iters={} p50={:.1}us p95={:.1}us p99={:.1}us total={:.1}ms",
            reap_iters,
            p50,
            p95,
            p99,
            t_reap.elapsed().as_secs_f64() * 1000.0
        );

        let handle = QuasarZapServer::serve(
            Arc::clone(&adapter),
            "127.0.0.1:0",
            QuasarZapServerConfig {
                node_id: "bench-qz".into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();

        let mut stream = TcpStream::connect(handle.listen_addr).await.unwrap();
        let _ = stream.set_nodelay(true);
        write_le_frame(&mut stream, &encode_zap_node_id_handshake("bench-cli"))
            .await
            .unwrap();
        let _ = read_le_frame(&mut stream).await.unwrap().unwrap();

        let req_payload = encode_lease_get_req("/hanzo/ha/leases/postgres");
        let req_zap = encode_zap_raw(ZAP_OP_LEASE_GET, &req_payload);

        // Warmup
        for cid in 1..=20u32 {
            let frame = wrap_zap_correlated(cid, ZAP_REQ_FLAG_REQ, &req_zap);
            write_le_frame(&mut stream, &frame).await.unwrap();
            let raw = read_le_frame(&mut stream).await.unwrap().unwrap();
            let (rcid, flag, inner) = unwrap_zap_correlated(&raw).unwrap();
            assert_eq!((rcid, flag), (cid, ZAP_REQ_FLAG_RESP));
            let (op, body) = decode_zap_raw(inner).unwrap();
            assert_eq!(op, ZAP_OP_LEASE_GET_RESP);
            assert!(decode_lease_resp(&body).unwrap().ok);
        }

        let rtt_iters = 500usize;
        let mut rtt_ns = Vec::with_capacity(rtt_iters);
        let t_rtt = Instant::now();
        for cid in 100..(100 + rtt_iters as u32) {
            let t0 = Instant::now();
            let frame = wrap_zap_correlated(cid, ZAP_REQ_FLAG_REQ, &req_zap);
            write_le_frame(&mut stream, &frame).await.unwrap();
            let raw = read_le_frame(&mut stream).await.unwrap().unwrap();
            let (rcid, flag, inner) = unwrap_zap_correlated(&raw).unwrap();
            let (op, body) = decode_zap_raw(inner).unwrap();
            let resp = decode_lease_resp(&body).unwrap();
            rtt_ns.push(t0.elapsed().as_nanos() as u64);
            assert_eq!((rcid, flag, op, resp.ok), (cid, ZAP_REQ_FLAG_RESP, ZAP_OP_LEASE_GET_RESP, true));
        }
        let (p50, p95, p99) = summarize_us(&mut rtt_ns);
        eprintln!(
            "BENCH_QUASAR_ZAP_9999_LEASE_GET iters={} p50={:.1}us p95={:.1}us p99={:.1}us throughput={:.0} rps",
            rtt_iters,
            p50,
            p95,
            p99,
            rtt_iters as f64 / t_rtt.elapsed().as_secs_f64()
        );

        drop(stream);
        handle.stop().await;
        backend.stop().await;
    }

    #[test]
    fn single_alloc_correlated_and_read_frames_match_reference_wire_bytes() {
        for payload in [&b""[..], &b"hello-quasar"[..], &vec![0x5Au8; 8192][..]] {
            let ref_bytes = wrap_zap_correlated(
                42,
                ZAP_REQ_FLAG_RESP,
                &encode_zap_raw(ZAP_OP_LEASE_GET_RESP, payload),
            );
            let fast_bytes =
                encode_correlated_zap_raw(42, ZAP_REQ_FLAG_RESP, ZAP_OP_LEASE_GET_RESP, payload);
            assert_eq!(fast_bytes, ref_bytes);

            let (cid, flag, inner) = unwrap_zap_correlated(&fast_bytes).unwrap();
            assert_eq!((cid, flag), (42, ZAP_REQ_FLAG_RESP));
            assert_eq!(
                decode_zap_raw_view(inner),
                Some((ZAP_OP_LEASE_GET_RESP, payload))
            );
        }

        let hash = [0xABu8; 32];
        let data = b"read-response-payload".to_vec();
        let ref_read = wrap_zap_correlated(
            99,
            ZAP_REQ_FLAG_RESP,
            &encode_zap_raw(
                ZAP_OP_CLIENT_READ_LINEARIZABLE,
                &encode_quasar_read_resp(&QuasarReadResponse {
                    ok: true,
                    err: String::new(),
                    epoch: 11,
                    height: 222,
                    state_hash: hash,
                    data: data.clone(),
                }),
            ),
        );
        let mut fast_read = build_ok_read_resp_frame(99, data);
        patch_read_resp_stamp(&mut fast_read, 11, 222, &hash);
        assert_eq!(fast_read, ref_read);

        let lease_resp = LeaseZapResp {
            ok: true,
            exists: true,
            err_code: LEASE_ERR_OK,
            mod_rev: 12345,
            value: b"{\"holder\":\"dgx\",\"epoch\":7}".to_vec(),
            err: String::new(),
        };
        let ref_lease = wrap_zap_correlated(
            77,
            ZAP_REQ_FLAG_RESP,
            &encode_zap_raw(ZAP_OP_LEASE_GET_RESP, &encode_lease_resp(&lease_resp)),
        );
        let fast_lease = encode_correlated_lease_resp(77, ZAP_OP_LEASE_GET_RESP, &lease_resp);
        assert_eq!(fast_lease, ref_lease);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn bench_quasar_zap_pipelined_and_cert() {
        use std::time::Instant;

        fn summarize_us(samples_ns: &mut [u64]) -> (f64, f64, f64) {
            samples_ns.sort_unstable();
            let pct = |p: f64| -> f64 {
                let idx = (((samples_ns.len() as f64) * p) as usize)
                    .min(samples_ns.len().saturating_sub(1));
                samples_ns[idx] as f64 / 1000.0
            };
            (pct(0.50), pct(0.95), pct(0.99))
        }

        // 1. 3-validator QuasarCert sign + verify benchmark
        let signers: Vec<QuasarValidatorSigner> = ["dgx", "evo", "van"]
            .iter()
            .map(|id| QuasarValidatorSigner::derive(b"bench-cluster-seed-3val", id).unwrap())
            .collect();
        let pubkeys: BTreeMap<String, Vec<u8>> = signers
            .iter()
            .map(|s| (s.node_id.clone(), s.mldsa_public_key_raw().to_vec()))
            .collect();
        let tracker = QuasarChainTracker::new(HANZO_NETWORK_CHAIN_ID, signers);
        let prev_hash = [0x11u8; 32];
        let val_hash = [0x22u8; 32];
        let state_hash = [0x33u8; 32];
        // Warmup
        let sample_cert = tracker.sign_cert(1, 1, prev_hash, val_hash, state_hash);
        verify_quasar_cert(&sample_cert, 1, 1, 2, &pubkeys).unwrap();

        let cert_iters = 30usize;
        let mut sign_ns = Vec::with_capacity(cert_iters);
        let mut verify_ns = Vec::with_capacity(cert_iters);
        let t_sign = Instant::now();
        let mut certs = Vec::with_capacity(cert_iters);
        for i in 0..cert_iters {
            let t0 = Instant::now();
            let c = tracker.sign_cert(1, (i + 1) as u64, prev_hash, val_hash, state_hash);
            sign_ns.push(t0.elapsed().as_nanos() as u64);
            certs.push(c);
        }
        let sign_s = t_sign.elapsed().as_secs_f64();
        let (sp50, sp95, sp99) = summarize_us(&mut sign_ns);
        eprintln!(
            "BENCH_QUASAR_CERT_SIGN_3VAL iters={} p50={:.1}us p95={:.1}us p99={:.1}us throughput={:.0} certs/s",
            cert_iters,
            sp50,
            sp95,
            sp99,
            cert_iters as f64 / sign_s
        );

        let t_ver = Instant::now();
        for (i, c) in certs.iter().enumerate() {
            let t0 = Instant::now();
            verify_quasar_cert(c, 1, (i + 1) as u64, 2, &pubkeys).unwrap();
            verify_ns.push(t0.elapsed().as_nanos() as u64);
        }
        let ver_s = t_ver.elapsed().as_secs_f64();
        let (vp50, vp95, vp99) = summarize_us(&mut verify_ns);
        eprintln!(
            "BENCH_QUASAR_CERT_VERIFY_3VAL iters={} p50={:.1}us p95={:.1}us p99={:.1}us throughput={:.0} certs/s",
            cert_iters,
            vp50,
            vp95,
            vp99,
            cert_iters as f64 / ver_s
        );

        // 2. Start QuasarZapServer :9999 for concurrent pipelined LEASE_GET + GET + PUT
        let (_dir, backend, handle) = start_local_server(QuasarZapServerConfig {
            node_id: "bench-qz-pipe".into(),
            ..Default::default()
        })
        .await;
        let lease_val = br#"{"service":"postgres","holder":"dgx","epoch":7}"#;
        let _ = backend
            .create("/hanzo/ha/leases/postgres", lease_val.to_vec(), 0)
            .await
            .unwrap();
        let _ = handle
            .tree()
            .create("/bench_node", vec![0x42u8; 256], CreateMode::Persistent, None)
            .await
            .unwrap();

        // 2a. Concurrent pipelined LEASE_GET (4 clients x 250 ops, pipeline window=16)
        let clients = 4usize;
        let ops_per_client = 250usize;
        let pipe_depth = 16usize;
        let addr = handle.listen_addr;
        let req_payload = Arc::new(encode_lease_get_req("/hanzo/ha/leases/postgres"));
        let t_pipe = Instant::now();
        let mut join_set = Vec::with_capacity(clients);
        for cidx in 0..clients {
            let rp = Arc::clone(&req_payload);
            join_set.push(tokio::spawn(async move {
                let mut stream = TcpStream::connect(addr).await.unwrap();
                let _ = stream.set_nodelay(true);
                write_le_frame(&mut stream, &encode_zap_node_id_handshake(&format!("pipe-{cidx}")))
                    .await
                    .unwrap();
                let _ = read_le_frame(&mut stream).await.unwrap().unwrap();
                let (rd_raw, mut wr) = stream.into_split();
                let mut rd = BufReader::with_capacity(16 * 1024, rd_raw);

                let mut lat_ns = Vec::with_capacity(ops_per_client);
                let mut sent = 0usize;
                let mut recvd = 0usize;
                let mut send_times = std::collections::VecDeque::with_capacity(pipe_depth);

                while recvd < ops_per_client {
                    while sent < ops_per_client && (sent - recvd) < pipe_depth {
                        let cid = ((cidx * 10000) + sent + 1) as u32;
                        let frame = encode_correlated_zap_raw(cid, ZAP_REQ_FLAG_REQ, ZAP_OP_LEASE_GET, &rp);
                        send_times.push_back(Instant::now());
                        write_le_frame(&mut wr, &frame).await.unwrap();
                        sent += 1;
                    }
                    let raw = read_le_frame(&mut rd).await.unwrap().unwrap();
                    let t0 = send_times.pop_front().unwrap();
                    lat_ns.push(t0.elapsed().as_nanos() as u64);
                    let (_rcid, flag, inner) = unwrap_zap_correlated(&raw).unwrap();
                    let (op, body) = decode_zap_raw_view(inner).unwrap();
                    assert_eq!((flag, op), (ZAP_REQ_FLAG_RESP, ZAP_OP_LEASE_GET_RESP));
                    assert!(decode_lease_resp(body).unwrap().ok);
                    recvd += 1;
                }
                lat_ns
            }));
        }
        let mut all_pipe_ns = Vec::with_capacity(clients * ops_per_client);
        for j in join_set {
            all_pipe_ns.extend(j.await.unwrap());
        }
        let pipe_s = t_pipe.elapsed().as_secs_f64();
        let (pp50, pp95, pp99) = summarize_us(&mut all_pipe_ns);
        eprintln!(
            "BENCH_QUASAR_ZAP_9999_PIPELINED_LEASE_GET clients={} total={} p50={:.1}us p95={:.1}us p99={:.1}us throughput={:.0} rps",
            clients,
            clients * ops_per_client,
            pp50,
            pp95,
            pp99,
            (clients * ops_per_client) as f64 / pipe_s
        );

        // 2b. QuasarZap :9999 READ_LINEARIZABLE (OP_GET) & APPLY_BATCH (OP_SET)
        let cli_stream = TcpStream::connect(addr).await.unwrap();
        let _ = cli_stream.set_nodelay(true);
        let mut cli = TestQuasarClient::handshake(cli_stream, "bench-kv").await;
        let _ = cli.create_session(777, 30_000).await;
        let get_query = serde_json::json!({
            "op": OP_GET,
            "path": "/bench_node",
            "watch": false,
        });
        for _ in 0..20 {
            let (_, kr) = cli.read_query(get_query.clone()).await;
            assert_eq!(kr.Err, ZOK);
        }
        let get_iters = 500usize;
        let mut get_ns = Vec::with_capacity(get_iters);
        let t_get = Instant::now();
        for _ in 0..get_iters {
            let t0 = Instant::now();
            let (_, kr) = cli.read_query(get_query.clone()).await;
            get_ns.push(t0.elapsed().as_nanos() as u64);
            assert_eq!(kr.Err, ZOK);
        }
        let (gp50, gp95, gp99) = summarize_us(&mut get_ns);
        eprintln!(
            "BENCH_QUASAR_ZAP_9999_GET iters={} p50={:.1}us p95={:.1}us p99={:.1}us throughput={:.0} rps",
            get_iters,
            gp50,
            gp95,
            gp99,
            get_iters as f64 / t_get.elapsed().as_secs_f64()
        );

        let put_iters = 200usize;
        let mut put_ns = Vec::with_capacity(put_iters);
        let put_data = B64.encode(vec![0x77u8; 256]);
        let t_put = Instant::now();
        for _ in 0..put_iters {
            let req_json = serde_json::json!({
                "kind": 1,
                "session_id": 777,
                "request": {
                    "op": OP_SET,
                    "path": "/bench_node",
                    "data_b64": put_data,
                    "version": -1,
                }
            })
            .to_string()
            .into_bytes();
            let t0 = Instant::now();
            let resp = cli.apply_batch(vec![req_json], false).await;
            put_ns.push(t0.elapsed().as_nanos() as u64);
            assert!(resp.ok, "apply failed: {}", resp.err);
        }
        let (wp50, wp95, wp99) = summarize_us(&mut put_ns);
        eprintln!(
            "BENCH_QUASAR_ZAP_9999_PUT iters={} p50={:.1}us p95={:.1}us p99={:.1}us throughput={:.0} rps",
            put_iters,
            wp50,
            wp95,
            wp99,
            put_iters as f64 / t_put.elapsed().as_secs_f64()
        );

        drop(cli);
        handle.stop().await;
        backend.stop().await;
    }

    #[test]
    fn pure_pq_provider_restricts_to_mlkem1024_and_mldsa65_only() {
        let provider = build_pure_pq_crypto_provider();
        let groups: Vec<NamedGroup> = provider.kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(groups, vec![NamedGroup::MLKEM1024]);
        assert!(provider
            .cipher_suites
            .iter()
            .all(|s| s.version() == &rustls::version::TLS13));
        assert!(!provider.signature_verification_algorithms.mapping.is_empty());
        for (scheme, _) in provider.signature_verification_algorithms.mapping {
            assert!(
                matches!(*scheme, SignatureScheme::ML_DSA_65 | SignatureScheme::ML_DSA_87),
                "Pure-PQ provider must admit only ML-DSA-65/87, found {scheme:?}"
            );
        }

        // Classical P-256 key MUST be refused fail-closed.
        let p256 = rcgen::KeyPair::generate().unwrap();
        let p256_der = PrivateKeyDer::try_from(p256.serialize_der()).unwrap();
        assert!(
            verify_local_key_is_mldsa(&provider, &p256_der).is_err(),
            "classical P-256 private key must be refused"
        );

        // Canonical ML-DSA-65 key MUST be accepted.
        let pki = generate_ephemeral_pure_pq_pki("provider-check");
        let pq_key = PrivateKeyDer::from_pem_slice(pki.server_key_pem.as_bytes()).unwrap();
        assert!(verify_local_key_is_mldsa(&provider, &pq_key).is_ok());
    }

    #[tokio::test]
    async fn a_slow_session_create_allows_the_first_request_to_renew() {
        let (_dir, backend, handle) = start_local_server(QuasarZapServerConfig {
            node_id: "session-start".into(),
            ..Default::default()
        })
        .await;
        let tree = handle.tree();
        let sid = 7712;
        tree.create_session_with_id(sid, [1; SESSION_PASSWORD_LEN], Duration::from_secs(30))
            .await
            .unwrap();

        // Model 24s spent waiting for a 30s session to commit. Only 6s
        // remain, less than a fresh heartbeat interval of 7.5s.
        let last = Arc::new(AtomicU64::new(0));
        let start = now_epoch_ms() - 24_000;
        assert_eq!(
            record_session_start(tree, sid, 30_000, start, &last).await,
            ZOK
        );
        assert_eq!(last.load(Ordering::Acquire), start);
        let before = tree.last_committed_index();
        maybe_heartbeat_session(tree, sid, 30_000, &last).await;
        assert!(tree.last_committed_index() > before);

        // A late refresh can still be live. A reaped session cannot be
        // accepted or replace the connection's heartbeat.
        let late = now_epoch_ms() - 31_000;
        assert_eq!(
            record_session_start(tree, sid, 30_000, late, &last).await,
            ZOK
        );
        tree.close_session(sid).await.unwrap();
        assert_eq!(
            record_session_start(tree, sid, 30_000, late - 1, &last).await,
            ZSESSIONEXPIRED
        );
        assert_eq!(last.load(Ordering::Acquire), late);

        handle.stop().await;
        backend.stop().await;
    }

    #[tokio::test]
    async fn read_linearizable_exists_root_refreshes_session_heartbeat_without_side_effects() {
        let cfg = QuasarZapServerConfig {
            node_id: "hanzod-hb-exists-root".into(),
            session_reaper_interval: Duration::from_secs(60),
            ..Default::default()
        };
        let (_dir, backend, handle) = start_local_server(cfg).await;
        let addr = handle.listen_addr;

        let mut cli = TestQuasarClient::handshake(
            TcpStream::connect(addr).await.unwrap(),
            "datastore-hb-client",
        )
        .await;
        let sid = 7711i64;
        assert!(cli.create_session(sid, 2_500).await.ok);

        let before_exp = handle
            .tree()
            .session_expires_at_ms(sid)
            .await
            .unwrap()
            .expect("session must exist after create_session");
        let (_, root_before) = cli
            .read_query(serde_json::json!({"op": OP_EXISTS, "path": "/", "watch": false}))
            .await;
        assert_eq!(root_before.Err, ZOK);
        assert_eq!(root_before.Op, OP_EXISTS);

        // Wait past maybe_heartbeat_session min_interval = (2500 / 4).max(1000) = 1000ms.
        tokio::time::sleep(Duration::from_millis(1_150)).await;

        let (rresp, kr) = cli
            .read_query(serde_json::json!({"op": OP_EXISTS, "path": "/", "watch": false}))
            .await;
        assert!(rresp.ok, "OP_EXISTS('/') must return ok=true: {}", rresp.err);
        assert_eq!(kr.Err, ZOK, "OP_EXISTS('/') must return ZOK");
        assert_eq!(kr.Op, OP_EXISTS);
        assert_eq!(
            kr.Stat.version, root_before.Stat.version,
            "OP_EXISTS('/') must not mutate root version"
        );
        assert_eq!(
            handle.tree().watch_count(),
            0,
            "OP_EXISTS('/', watch=false) must not register watches"
        );

        let after_exp = handle
            .tree()
            .session_expires_at_ms(sid)
            .await
            .unwrap()
            .expect("session must remain alive after heartbeat");
        assert!(
            after_exp > before_exp,
            "OP_EXISTS('/') over 0x3A must refresh session expires_at_ms (before={before_exp}, after={after_exp})"
        );

        drop(cli);
        handle.stop().await;
        backend.stop().await;
    }

    #[tokio::test]
    async fn unified_9999_multiplexes_chain_rpc_0x82_correlated_and_direct_over_pure_pq_mtls() {
        let pki = generate_ephemeral_pure_pq_pki("unified-9999");
        let srv_tls = QuasarZapTlsConfig {
            enabled: true,
            require_client_cert: true,
            cert_pem: Some(pki.server_cert_pem.clone()),
            key_pem: Some(pki.server_key_pem.clone()),
            ca_pem: Some(pki.ca_cert_pem.clone()),
            ..Default::default()
        };
        let cli_tls = QuasarZapTlsConfig {
            enabled: true,
            require_client_cert: true,
            cert_pem: Some(pki.client_cert_pem.clone()),
            key_pem: Some(pki.client_key_pem.clone()),
            ca_pem: Some(pki.ca_cert_pem.clone()),
            ..Default::default()
        };

        let dispatch: crate::chain_native_zap::ChainRpcDispatch = Arc::new(
            |method: &str, path: &str, _host: Option<&str>, body: &[u8]| match (method, path) {
                ("GET", "/v1/health") => {
                    hanzo_chain::RpcResponse::json(200, br#"{"healthy":true,"mux":"9999"}"#.to_vec())
                }
                ("POST", "/v1/chain/hanzo/rpc") => {
                    let v: serde_json::Value =
                        serde_json::from_slice(body).unwrap_or_else(|_| serde_json::json!({}));
                    let id = v.get("id").cloned().unwrap_or(serde_json::json!(1));
                    hanzo_chain::RpcResponse::json(
                        200,
                        serde_json::json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": "0x9063"
                        })
                        .to_string()
                        .into_bytes(),
                    )
                }
                _ => hanzo_chain::RpcResponse::json(404, br#"{"error":"not found"}"#.to_vec()),
            },
        );

        let cfg = QuasarZapServerConfig {
            node_id: "hanzod-unified-9999".into(),
            tls: srv_tls,
            chain_rpc: ChainRpcSlot::new(Some(dispatch)),
            ..Default::default()
        };
        let (_dir, backend, handle) = start_local_server(cfg).await;
        let addr = handle.listen_addr;
        let connector = build_pure_pq_client_connector(&cli_tls).expect("pq client connector");

        // 1. Correlated multiplexed mode: Quasar 0x3A read AND Chain 0x82 OpRequest on ONE
        //    Pure-PQ mTLS 1.3 connection after standard NodeID handshake.
        {
            let tcp = TcpStream::connect(addr).await.unwrap();
            let sni = rustls_pki_types::ServerName::try_from("localhost").unwrap();
            let mut tls = connector.connect(sni, tcp).await.expect("pure-pq mtls");
            verify_negotiated_client_tls(tls.get_ref().1).expect("ML-KEM-1024 negotiated");

            write_le_frame(&mut tls, &encode_zap_node_id_handshake("unified-cli"))
                .await
                .unwrap();
            let srv_hs = read_le_frame(&mut tls).await.unwrap().unwrap();
            assert_eq!(
                decode_zap_node_id_handshake(&srv_hs).as_deref(),
                Some("hanzod-unified-9999")
            );

            // Send correlated 0x82 Chain RPC frame over :9999.
            let op_req = crate::chain_native_zap::encode_op_request(
                false,
                0,
                0,
                "POST /v1/chain/hanzo/rpc",
                "hanzo",
                "ingress-0",
                "",
                &[("Content-Type", "application/json")],
                br#"{"jsonrpc":"2.0","id":7,"method":"eth_chainId","params":[]}"#,
            );
            let corr_frame = wrap_zap_correlated(42, ZAP_REQ_FLAG_REQ, &op_req);
            write_le_frame(&mut tls, &corr_frame).await.unwrap();

            let resp_raw = read_le_frame(&mut tls).await.unwrap().unwrap();
            let (corr_id, flag, inner) =
                unwrap_zap_correlated(&resp_raw).expect("correlated 0x83 frame");
            assert_eq!(corr_id, 42);
            assert_eq!(flag, ZAP_REQ_FLAG_RESP);
            let op_resp = crate::chain_native_zap::decode_op_response(inner)
                .expect("valid 0x83 OpResponse");
            assert_eq!(op_resp.status, 200);
            let body: serde_json::Value = serde_json::from_slice(op_resp.payload).unwrap();
            assert_eq!(body["id"], 7);
            assert_eq!(body["result"], "0x9063");

            // Continue using the exact same Pure-PQ mTLS connection for Quasar 0x40 LeaseGet.
            let lease_frame = encode_correlated_zap_raw(
                43,
                ZAP_REQ_FLAG_REQ,
                ZAP_OP_LEASE_GET,
                &encode_lease_get_req("/hanzo/ha/leases/sql"),
            );
            write_le_frame(&mut tls, &lease_frame).await.unwrap();
            let lease_raw = read_le_frame(&mut tls).await.unwrap().unwrap();
            let (l_corr, l_flag, l_inner) =
                unwrap_zap_correlated(&lease_raw).expect("correlated lease frame");
            assert_eq!(l_corr, 43);
            assert_eq!(l_flag, ZAP_REQ_FLAG_RESP);
            let (l_op, _) = decode_zap_raw_view(l_inner).expect("lease resp op");
            assert_eq!(l_op, ZAP_OP_LEASE_GET_RESP);
        }

        // 2. Direct `:19653`-compatible mode on `:9999`: `[be32 len][0x82 OpRequest]` with
        //    no NodeID handshake so existing ingress clients work unchanged on `:9999`.
        {
            let tcp = TcpStream::connect(addr).await.unwrap();
            let sni = rustls_pki_types::ServerName::try_from("localhost").unwrap();
            let mut tls = connector.connect(sni, tcp).await.expect("pure-pq mtls");
            let mut wbuf = Vec::new();
            let mut rbuf = Vec::new();

            let health_req = crate::chain_native_zap::encode_op_request(
                false,
                0,
                0,
                "GET /v1/health",
                "",
                "",
                "",
                &[],
                &[],
            );
            crate::chain_native_zap::write_zap_frame(&mut tls, &mut wbuf, &health_req)
                .await
                .unwrap();
            assert!(
                crate::chain_native_zap::read_zap_frame(&mut tls, &mut rbuf)
                    .await
                    .unwrap()
            );
            let resp = crate::chain_native_zap::decode_op_response(&rbuf).unwrap();
            assert_eq!(resp.status, 200);
            let v: serde_json::Value = serde_json::from_slice(resp.payload).unwrap();
            assert_eq!(v["healthy"], true);
            assert_eq!(v["mux"], "9999");

            // Persistent reuse: second request on the same direct stream.
            let rpc_req = crate::chain_native_zap::encode_op_request(
                false,
                0,
                0,
                "POST /v1/chain/hanzo/rpc",
                "",
                "",
                "",
                &[],
                br#"{"jsonrpc":"2.0","id":9,"method":"eth_chainId","params":[]}"#,
            );
            crate::chain_native_zap::write_zap_frame(&mut tls, &mut wbuf, &rpc_req)
                .await
                .unwrap();
            assert!(
                crate::chain_native_zap::read_zap_frame(&mut tls, &mut rbuf)
                    .await
                    .unwrap()
            );
            let resp2 = crate::chain_native_zap::decode_op_response(&rbuf).unwrap();
            assert_eq!(resp2.status, 200);
            let v2: serde_json::Value = serde_json::from_slice(resp2.payload).unwrap();
            assert_eq!(v2["id"], 9);
            assert_eq!(v2["result"], "0x9063");
        }

        handle.stop().await;
        backend.stop().await;
    }

    #[tokio::test]
    async fn unified_9999_returns_503_op_response_when_chain_rpc_not_attached() {
        let cfg = QuasarZapServerConfig {
            node_id: "hanzod-no-chain".into(),
            ..Default::default()
        };
        let (_dir, backend, handle) = start_local_server(cfg).await;

        let mut stream = TcpStream::connect(handle.listen_addr).await.unwrap();
        write_le_frame(&mut stream, &encode_zap_node_id_handshake("no-chain-cli"))
            .await
            .unwrap();
        let _ = read_le_frame(&mut stream).await.unwrap().unwrap();

        let op_req = crate::chain_native_zap::encode_op_request(
            false,
            0,
            0,
            "GET /v1/health",
            "",
            "",
            "",
            &[],
            &[],
        );
        write_le_frame(&mut stream, &wrap_zap_correlated(1, ZAP_REQ_FLAG_REQ, &op_req))
            .await
            .unwrap();
        let raw = read_le_frame(&mut stream).await.unwrap().unwrap();
        let (corr_id, flag, inner) = unwrap_zap_correlated(&raw).unwrap();
        assert_eq!(corr_id, 1);
        assert_eq!(flag, ZAP_REQ_FLAG_RESP);
        let resp = crate::chain_native_zap::decode_op_response(inner).unwrap();
        assert_eq!(resp.status, 503);

        handle.stop().await;
        backend.stop().await;
    }

    #[tokio::test]
    async fn unified_9999_multiplexes_sandbox_rpc_0x82_direct_and_correlated_over_pure_pq_mtls() {
        let pki = generate_ephemeral_pure_pq_pki("unified-sandbox-9999");
        let srv_tls = QuasarZapTlsConfig {
            enabled: true,
            require_client_cert: true,
            cert_pem: Some(pki.server_cert_pem.clone()),
            key_pem: Some(pki.server_key_pem.clone()),
            ca_pem: Some(pki.ca_cert_pem.clone()),
            ..Default::default()
        };
        let cli_tls = QuasarZapTlsConfig {
            enabled: true,
            require_client_cert: true,
            cert_pem: Some(pki.client_cert_pem.clone()),
            key_pem: Some(pki.client_key_pem.clone()),
            ca_pem: Some(pki.ca_cert_pem.clone()),
            ..Default::default()
        };

        let sb_dispatch: SandboxRpcDispatch = Arc::new(|req: crate::zap::Request| {
            Box::pin(async move {
                if req.bearer() != Some("cloud-sandbox-secret") {
                    return crate::zap::Response::error(401, "unauthorized");
                }
                match (req.method.as_str(), req.path()) {
                    ("POST", "/v1/sandbox/create") => {
                        let v: serde_json::Value =
                            serde_json::from_slice(&req.body).unwrap_or_default();
                        let id = v["id"].as_str().unwrap_or("sb-default");
                        crate::zap::Response::json(
                            201,
                            &serde_json::json!({
                                "ok": true,
                                "sandbox": { "id": id, "state": "running", "transport": "zap+pq" }
                            }),
                        )
                    }
                    ("GET", "/v1/sandbox/sb-test-1") => crate::zap::Response::json(
                        200,
                        &serde_json::json!({
                            "ok": true,
                            "sandbox": { "id": "sb-test-1", "state": "running" }
                        }),
                    ),
                    _ => crate::zap::Response::error(404, "not found"),
                }
            })
        });

        let cfg = QuasarZapServerConfig {
            node_id: "hanzod-sandbox-9999".into(),
            tls: srv_tls,
            sandbox_rpc: SandboxRpcSlot::new(Some(sb_dispatch)),
            ..Default::default()
        };
        let (_dir, backend, handle) = start_local_server(cfg).await;
        let addr = handle.listen_addr;
        let connector = build_pure_pq_client_connector(&cli_tls).expect("pq client connector");

        // 1. Direct Pure-PQ mTLS 1.3 binary ZAP (`[be32 len][0x82 OpRequest]`):
        //    matches `hanzoai/cloud` `sdk/zt.PurePQZAPTransport` on `zap://hanzod.zt`.
        {
            let tcp = TcpStream::connect(addr).await.unwrap();
            let sni = rustls_pki_types::ServerName::try_from("localhost").unwrap();
            let mut tls = connector.connect(sni, tcp).await.expect("pure-pq mtls");
            verify_negotiated_client_tls(tls.get_ref().1).expect("ML-KEM-1024 negotiated");
            let mut wbuf = Vec::new();
            let mut rbuf = Vec::new();

            // Missing bearer must fail closed with 401.
            let unauth_req = crate::chain_native_zap::encode_op_request(
                false,
                0,
                0,
                "POST /v1/sandbox/create",
                "",
                "",
                "",
                &[("Content-Type", "application/json")],
                br#"{"id":"sb-test-1","tenant_id":"acme"}"#,
            );
            crate::chain_native_zap::write_zap_frame(&mut tls, &mut wbuf, &unauth_req)
                .await
                .unwrap();
            assert!(
                crate::chain_native_zap::read_zap_frame(&mut tls, &mut rbuf)
                    .await
                    .unwrap()
            );
            let unauth_resp = crate::chain_native_zap::decode_op_response(&rbuf).unwrap();
            assert_eq!(unauth_resp.status, 401);

            // Authorized POST /v1/sandbox/create succeeds on the same persistent Pure-PQ stream.
            let create_req = crate::chain_native_zap::encode_op_request(
                false,
                0,
                0,
                "POST /v1/sandbox/create",
                "acme",
                "hanzo-cloud",
                "",
                &[
                    ("Content-Type", "application/json"),
                    ("Authorization", "Bearer cloud-sandbox-secret"),
                ],
                br#"{"id":"sb-test-1","tenant_id":"acme","persistent":false,"allow_net":false}"#,
            );
            crate::chain_native_zap::write_zap_frame(&mut tls, &mut wbuf, &create_req)
                .await
                .unwrap();
            assert!(
                crate::chain_native_zap::read_zap_frame(&mut tls, &mut rbuf)
                    .await
                    .unwrap()
            );
            let create_resp = crate::chain_native_zap::decode_op_response(&rbuf).unwrap();
            assert_eq!(create_resp.status, 201);
            let body: serde_json::Value = serde_json::from_slice(create_resp.payload).unwrap();
            assert_eq!(body["ok"], true);
            assert_eq!(body["sandbox"]["id"], "sb-test-1");
        }

        // 2. Correlated multiplexed mode on `:9999` also routes `/v1/sandbox/*` to SandboxRpcSlot.
        {
            let tcp = TcpStream::connect(addr).await.unwrap();
            let sni = rustls_pki_types::ServerName::try_from("localhost").unwrap();
            let mut tls = connector.connect(sni, tcp).await.expect("pure-pq mtls");
            write_le_frame(&mut tls, &encode_zap_node_id_handshake("sb-cli"))
                .await
                .unwrap();
            let _ = read_le_frame(&mut tls).await.unwrap().unwrap();

            let get_req = crate::chain_native_zap::encode_op_request(
                false,
                0,
                0,
                "GET /v1/sandbox/sb-test-1",
                "",
                "",
                "",
                &[("Authorization", "Bearer cloud-sandbox-secret")],
                &[],
            );
            write_le_frame(
                &mut tls,
                &wrap_zap_correlated(99, ZAP_REQ_FLAG_REQ, &get_req),
            )
            .await
            .unwrap();
            let raw = read_le_frame(&mut tls).await.unwrap().unwrap();
            let (corr_id, flag, inner) = unwrap_zap_correlated(&raw).unwrap();
            assert_eq!((corr_id, flag), (99, ZAP_REQ_FLAG_RESP));
            let resp = crate::chain_native_zap::decode_op_response(inner).unwrap();
            assert_eq!(resp.status, 200);
            let body: serde_json::Value = serde_json::from_slice(resp.payload).unwrap();
            assert_eq!(body["sandbox"]["state"], "running");
        }

        handle.stop().await;
        backend.stop().await;
    }

    #[tokio::test]
    async fn unified_9999_returns_503_op_response_when_sandbox_rpc_not_attached() {
        let cfg = QuasarZapServerConfig {
            node_id: "hanzod-no-sandbox".into(),
            ..Default::default()
        };
        let (_dir, backend, handle) = start_local_server(cfg).await;

        let mut stream = TcpStream::connect(handle.listen_addr).await.unwrap();
        let mut wbuf = Vec::new();
        let mut rbuf = Vec::new();
        let op_req = crate::chain_native_zap::encode_op_request(
            false,
            0,
            0,
            "POST /v1/sandbox/create",
            "",
            "",
            "",
            &[],
            br#"{"id":"sb-unattached"}"#,
        );
        crate::chain_native_zap::write_zap_frame(&mut stream, &mut wbuf, &op_req)
            .await
            .unwrap();
        assert!(
            crate::chain_native_zap::read_zap_frame(&mut stream, &mut rbuf)
                .await
                .unwrap()
        );
        let resp = crate::chain_native_zap::decode_op_response(&rbuf).unwrap();
        assert_eq!(resp.status, 503);

        handle.stop().await;
        backend.stop().await;
    }

    #[test]
    fn quasar_zap_uds_path_resolution_respects_overrides() {
        assert_eq!(resolve_quasar_zap_uds_path(Some("0")), None);
        assert_eq!(resolve_quasar_zap_uds_path(Some("false")), None);
        assert_eq!(resolve_quasar_zap_uds_path(Some("off")), None);
        assert_eq!(resolve_quasar_zap_uds_path(Some("none")), None);
        assert_eq!(
            resolve_quasar_zap_uds_path(Some("default")),
            Some(PathBuf::from(DEFAULT_QUASAR_ZAP_UDS_PATH))
        );
        assert_eq!(
            resolve_quasar_zap_uds_path(Some("true")),
            Some(PathBuf::from(DEFAULT_QUASAR_ZAP_UDS_PATH))
        );
        assert_eq!(
            resolve_quasar_zap_uds_path(Some("/tmp/custom-quasar.zap.sock")),
            Some(PathBuf::from("/tmp/custom-quasar.zap.sock"))
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn quasar_zap_uds_listener_serves_zap_with_0600_perms_and_peer_cred_check() {
        use std::os::unix::fs::PermissionsExt;
        let uds_dir = tempfile::tempdir().unwrap();
        assert!(uds_parent_dir_writable(uds_dir.path()));
        let uds_path = uds_dir.path().join("quasar.zap.sock");

        let cfg = QuasarZapServerConfig {
            node_id: "hanzod-uds-0".into(),
            uds_path: Some(uds_path.clone()),
            ..Default::default()
        };
        let (_dir, backend, handle) = start_local_server(cfg).await;
        assert_eq!(handle.uds_path.as_deref(), Some(uds_path.as_path()));

        // Verify 0600 socket permissions on disk.
        let mode = std::fs::symlink_metadata(&uds_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "quasar UDS socket must be chmod 0600");

        // Verify peer_cred_matches_uid accepts our euid and rejects a mismatched UID.
        let (a, _b) = tokio::net::UnixStream::pair().unwrap();
        // SAFETY: geteuid takes no arguments and cannot fail.
        let my_uid = unsafe { libc::geteuid() };
        assert!(peer_cred_matches_uid(&a, my_uid));
        assert!(!peer_cred_matches_uid(&a, my_uid.wrapping_add(1)));

        // Connect over local UDS and complete a live ZAP v2 NodeID handshake + linearizable read.
        let uds = tokio::net::UnixStream::connect(&uds_path).await.unwrap();
        let mut client = TestQuasarClient::handshake(uds, "local-uds-client").await;
        assert_eq!(client.peer_id, "hanzod-uds-0");
        let (_, ff) = client
            .read_query(serde_json::json!({"op": OP_GET, "path": "/keeper/feature_flags"}))
            .await;
        assert_eq!(ff.Err, ZOK);
        assert_eq!(B64.decode(ff.Data.unwrap()).unwrap(), vec![0xFF, 0xE0]);

        // TCP listener remains simultaneously active alongside UDS.
        let tcp = TcpStream::connect(handle.listen_addr).await.unwrap();
        let tcp_client = TestQuasarClient::handshake(tcp, "tcp-client").await;
        assert_eq!(tcp_client.peer_id, "hanzod-uds-0");

        drop(client);
        drop(tcp_client);
        handle.stop().await;
        assert!(
            !uds_path.exists(),
            "stopping QuasarZapServerHandle must unlink its owned UDS socket"
        );
        backend.stop().await;
    }

    #[tokio::test]
    async fn canonical_port_is_9999_and_retired_9182_fails_closed() {
        assert_eq!(DEFAULT_QUASAR_ZAP_PORT, 9999);

        let cfg = QuasarZapServerConfig {
            node_id: "hanzod-canon-9999".into(),
            ..Default::default()
        };
        let (_dir, backend, handle) = start_local_server(cfg).await;

        // Retired ports (:9181, :9182, :2379, :2380) MUST fail closed directly in QuasarZapServer::serve.
        for retired_addr in [
            "127.0.0.1:9181",
            "127.0.0.1:9182",
            "127.0.0.1:2379",
            "127.0.0.1:2380",
        ] {
            let err = QuasarZapServer::serve(
                Arc::clone(handle.tree()),
                retired_addr,
                QuasarZapServerConfig {
                    node_id: "retired-fail-closed".into(),
                    ..Default::default()
                },
            )
            .await
            .err()
            .unwrap_or_else(|| panic!("{retired_addr} must fail closed"));
            assert!(err.contains(":9999"), "err={err}");
        }

        // Non-loopback plaintext on canonical :9999 MUST fail closed.
        let bad_res = QuasarZapServer::serve(
            Arc::clone(handle.tree()),
            "0.0.0.0:9999",
            QuasarZapServerConfig {
                node_id: "plaintext-fail-closed".into(),
                ..Default::default()
            },
        )
        .await;
        assert!(
            bad_res.is_err(),
            "non-loopback plaintext listener must fail closed"
        );

        let mut cli = TestQuasarClient::handshake(
            TcpStream::connect(handle.listen_addr).await.unwrap(),
            "canon-9999-cli",
        )
        .await;
        assert_eq!(cli.peer_id, "hanzod-canon-9999");
        assert!(cli.create_session(9999, 30_000).await.ok);
        let create_payload = serde_json::json!({
            "kind": 1,
            "session_id": 9999,
            "request": {
                "op": OP_CREATE,
                "xid": 1,
                "path": "/canon-9999",
                "data": B64.encode(b"canonical-9999"),
            }
        })
        .to_string()
        .into_bytes();
        let apply_resp = cli.apply_batch(vec![create_payload], true).await;
        assert!(apply_resp.ok);
        assert!(apply_resp.cert.is_some());

        let (_, read_resp) = cli
            .read_query(serde_json::json!({"op": OP_GET, "path": "/canon-9999"}))
            .await;
        assert_eq!(read_resp.Err, ZOK);
        assert_eq!(
            B64.decode(read_resp.Data.unwrap()).unwrap(),
            b"canonical-9999"
        );

        drop(cli);
        handle.stop().await;
        backend.stop().await;
    }

    #[tokio::test]
    async fn pure_pq_mtls_canonical_9999_serves_all_zap_opcodes_and_watches_across_clients() {
        let pki = generate_ephemeral_pure_pq_pki("canon-pq-9999");
        let srv_tls = QuasarZapTlsConfig {
            enabled: true,
            require_client_cert: true,
            cert_pem: Some(pki.server_cert_pem.clone()),
            key_pem: Some(pki.server_key_pem.clone()),
            ca_pem: Some(pki.ca_cert_pem.clone()),
            ..Default::default()
        };
        let cli_tls = QuasarZapTlsConfig {
            enabled: true,
            require_client_cert: true,
            cert_pem: Some(pki.client_cert_pem.clone()),
            key_pem: Some(pki.client_key_pem.clone()),
            ca_pem: Some(pki.ca_cert_pem.clone()),
            ..Default::default()
        };
        let dispatch: crate::chain_native_zap::ChainRpcDispatch = Arc::new(
            |method: &str, path: &str, _host: Option<&str>, _body: &[u8]| match (method, path) {
                ("GET", "/v1/health") => {
                    hanzo_chain::RpcResponse::json(200, br#"{"healthy":true,"mux":"9999"}"#.to_vec())
                }
                _ => hanzo_chain::RpcResponse::json(404, br#"{"error":"not found"}"#.to_vec()),
            },
        );

        let cfg = QuasarZapServerConfig {
            node_id: "hanzod-canon-pq-9999".into(),
            tls: srv_tls,
            chain_rpc: ChainRpcSlot::new(Some(dispatch)),
            ..Default::default()
        };
        let (_dir, backend, handle) = start_local_server(cfg).await;
        let addr = handle.listen_addr;

        let connector = build_pure_pq_client_connector(&cli_tls).expect("pq client connector");

        // Concurrent Pure-PQ mTLS 1.3 (ML-KEM-1024 + ML-DSA-65) clients share state and watches.
        let sni_a = rustls_pki_types::ServerName::try_from("localhost").unwrap();
        let tls_a = connector
            .connect(sni_a, TcpStream::connect(addr).await.unwrap())
            .await
            .expect("client A pure-pq mtls");
        verify_negotiated_client_tls(tls_a.get_ref().1).expect("client A ML-KEM-1024");
        let mut client_a = TestQuasarClient::handshake(tls_a, "pq-cli-a").await;
        assert_eq!(client_a.peer_id, "hanzod-canon-pq-9999");

        let sni_b = rustls_pki_types::ServerName::try_from("localhost").unwrap();
        let tls_b = connector
            .connect(sni_b, TcpStream::connect(addr).await.unwrap())
            .await
            .expect("client B pure-pq mtls");
        verify_negotiated_client_tls(tls_b.get_ref().1).expect("client B ML-KEM-1024");
        let mut client_b = TestQuasarClient::handshake(tls_b, "pq-cli-b").await;
        assert_eq!(client_b.peer_id, "hanzod-canon-pq-9999");

        assert!(client_a.create_session(7777, 30_000).await.ok);
        assert!(client_b.subscribe_watches().await.ok);
        let create_mut = serde_json::json!({
            "kind": 1,
            "session_id": 7777,
            "request": {
                "op": OP_CREATE,
                "xid": 1,
                "path": "/canon-pq-key",
                "data": B64.encode(b"pure-pq-9999"),
            }
        })
        .to_string()
        .into_bytes();
        let apply_resp = client_a.apply_batch(vec![create_mut], true).await;
        assert!(apply_resp.ok);
        let kr: WireTreeResp = serde_json::from_slice(&apply_resp.results[0].data).unwrap();
        assert_eq!(kr.Err, ZOK);

        let watch_ev = wait_watch_at_or_after(&mut client_b, apply_resp.height, "/canon-pq-key").await;
        assert!(watch_ev.height >= apply_resp.height);

        let (_, read_b) = client_b
            .read_query(serde_json::json!({"op": OP_GET, "path": "/canon-pq-key"}))
            .await;
        assert_eq!(read_b.Err, ZOK);
        assert_eq!(B64.decode(read_b.Data.unwrap()).unwrap(), b"pure-pq-9999");

        // LeaseGet (0x40 -> 0x41) and Chain RPC (0x82 -> 0x83) multiplex cleanly over Pure-PQ mTLS.
        let sni = rustls_pki_types::ServerName::try_from("localhost").unwrap();
        let mut tls = connector
            .connect(sni, TcpStream::connect(addr).await.unwrap())
            .await
            .expect("pure-pq mtls");
        write_le_frame(&mut tls, &encode_zap_node_id_handshake("pq-op-probe"))
            .await
            .unwrap();
        let _ = read_le_frame(&mut tls).await.unwrap().unwrap();

        let lease_req = encode_correlated_zap_raw(
            11,
            ZAP_REQ_FLAG_REQ,
            ZAP_OP_LEASE_GET,
            &encode_lease_get_req("/hanzo/ha/leases/sql"),
        );
        write_le_frame(&mut tls, &lease_req).await.unwrap();
        let lease_raw = read_le_frame(&mut tls).await.unwrap().unwrap();
        let (cid, flag, inner) = unwrap_zap_correlated(&lease_raw).unwrap();
        assert_eq!((cid, flag), (11, ZAP_REQ_FLAG_RESP));
        assert_eq!(decode_zap_raw_view(inner).unwrap().0, ZAP_OP_LEASE_GET_RESP);

        let op_req = crate::chain_native_zap::encode_op_request(
            false,
            0,
            0,
            "GET /v1/health",
            "hanzo",
            "probe",
            "",
            &[],
            &[],
        );
        write_le_frame(&mut tls, &wrap_zap_correlated(12, ZAP_REQ_FLAG_REQ, &op_req))
            .await
            .unwrap();
        let resp_raw = read_le_frame(&mut tls).await.unwrap().unwrap();
        let (rcid, rflag, rinner) = unwrap_zap_correlated(&resp_raw).unwrap();
        assert_eq!((rcid, rflag), (12, ZAP_REQ_FLAG_RESP));
        let op_resp = crate::chain_native_zap::decode_op_response(rinner).unwrap();
        assert_eq!(op_resp.status, 200);
        assert_eq!(op_resp.payload, br#"{"healthy":true,"mux":"9999"}"#);

        drop(client_a);
        drop(client_b);
        handle.stop().await;
        backend.stop().await;
    }

    #[tokio::test]
    async fn two_node_quasar_peer_consensus_multiplexed_on_9999_pure_pq_mtls_and_rejects_plaintext()
    {
        use crate::ha::cluster::{PeerInfo, QuasarBackend, QuasarConfig, QuasarPeerTlsConfig};
        use crate::ha::zap::{
            encode_frame, read_frame, read_frame_async, write_frame_async, ZapFrame,
            MSG_READ_INDEX_REQ, MSG_READ_INDEX_RESP,
        };
        use tokio::net::TcpStream;

        let pki = generate_ephemeral_pure_pq_pki("peer-mux-9999");
        let tls_cfg = QuasarZapTlsConfig {
            enabled: true,
            require_client_cert: true,
            cert_pem: Some(pki.server_cert_pem.clone()),
            key_pem: Some(pki.server_key_pem.clone()),
            ca_pem: Some(pki.ca_cert_pem.clone()),
            ..Default::default()
        };
        let peer_tls = QuasarPeerTlsConfig {
            tls: tls_cfg.clone(),
            server_name: Some("localhost".into()),
        };

        // Reserve two ephemeral loopback addresses representing each node's sole `:9999` ZAP listener.
        let p1 = crate::proc::free_port().unwrap();
        let p2 = crate::proc::free_port().unwrap();
        let addr1 = format!("127.0.0.1:{p1}");
        let addr2 = format!("127.0.0.1:{p2}");
        let peers = vec![
            PeerInfo {
                id: "n1".into(),
                addr: addr1.clone(),
            },
            PeerInfo {
                id: "n2".into(),
                addr: addr2.clone(),
            },
        ];

        let dir1 = tempfile::tempdir().unwrap();
        let dir2 = tempfile::tempdir().unwrap();

        // Both nodes set `listen_addr = ""` (ZERO legacy `:2380` peer listener).
        let qcfg = |dir: &std::path::Path, id: &str, adv: &str| QuasarConfig {
            data_dir: dir.to_path_buf(),
            node_id: id.into(),
            listen_addr: String::new(),
            advertise_addr: adv.into(),
            peers: peers.clone(),
            quorum: 2,
            heartbeat_interval: Duration::from_millis(80),
            lease_timeout: Duration::from_millis(800),
            rpc_timeout: Duration::from_secs(3),
            sync_writes: false,
            bft: None,
            peer_tls: Some(peer_tls.clone()),
        };

        let b1 = QuasarBackend::open(qcfg(dir1.path(), "n1", &addr1))
            .await
            .expect("open n1 without legacy :2380 listener");
        let b2 = QuasarBackend::open(qcfg(dir2.path(), "n2", &addr2))
            .await
            .expect("open n2 without legacy :2380 listener");
        assert!(
            b1.bound_peer_addr().is_none() && b2.bound_peer_addr().is_none(),
            "QuasarBackend must not bind a separate :2380 listener when multiplexed on :9999"
        );
        assert!(b1.peer_tls_enabled() && b2.peer_tls_enabled());

        let sb1: Arc<dyn crate::ha::backend::StorageBackend> = Arc::new(Arc::clone(&b1));
        let sb2: Arc<dyn crate::ha::backend::StorageBackend> = Arc::new(Arc::clone(&b2));
        let tree1 = QuasarTree::start(Arc::clone(&sb1)).await.unwrap();
        let tree2 = QuasarTree::start(Arc::clone(&sb2)).await.unwrap();

        let h1 = QuasarZapServer::serve(
            tree1,
            &addr1,
            QuasarZapServerConfig {
                node_id: "n1".into(),
                tls: tls_cfg.clone(),
                peer_rpc: QuasarPeerRpcSlot::new(Some(Arc::clone(&b1))),
                ..Default::default()
            },
        )
        .await
        .expect("serve unified Pure-PQ mTLS ZAP on n1");
        b1.set_bound_peer_addr(h1.listen_addr);

        let h2 = QuasarZapServer::serve(
            tree2,
            &addr2,
            QuasarZapServerConfig {
                node_id: "n2".into(),
                tls: tls_cfg.clone(),
                peer_rpc: QuasarPeerRpcSlot::new(Some(Arc::clone(&b2))),
                ..Default::default()
            },
        )
        .await
        .expect("serve unified Pure-PQ mTLS ZAP on n2");
        b2.set_bound_peer_addr(h2.listen_addr);

        // Wait for 2-node quorum purely over the unified Pure-PQ mTLS `:9999` ZAP listener.
        let deadline = std::time::Instant::now() + Duration::from_secs(8);
        while std::time::Instant::now() < deadline {
            if sb1.status().has_quorum && sb2.status().has_quorum {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            sb1.status().has_quorum && sb2.status().has_quorum,
            "2-node cluster must reach quorum over multiplexed Pure-PQ mTLS :9999"
        );

        // Replicate a write through multiplexed Pure-PQ mTLS `:9999` peer RPCs.
        let rev = sb1
            .create("/pq/mux-9999/key", b"unified-9999-mtls".to_vec(), 0)
            .await
            .expect("replicated create over unified Pure-PQ mTLS :9999");
        assert!(rev > 0);
        for sb in [&sb1, &sb2] {
            let (_, kv) = sb.get("/pq/mux-9999/key", 0, false).await.unwrap();
            assert_eq!(kv.expect("replicated kv").value, b"unified-9999-mtls");
        }

        // Correlated ZAP_OP_QUASAR_PEER_RPC (0x50 -> 0x51) AND LeaseGet (0x40 -> 0x41)
        // multiplex concurrently on the same Pure-PQ mTLS `:9999` listener.
        let connector = build_pure_pq_client_connector(&tls_cfg).expect("pq client connector");
        let sni = rustls_pki_types::ServerName::try_from("localhost").unwrap();
        let mut tls = connector
            .connect(sni, TcpStream::connect(h1.listen_addr).await.unwrap())
            .await
            .expect("pure-pq mtls connect to unified :9999");
        verify_negotiated_client_tls(tls.get_ref().1).expect("ML-KEM-1024 negotiated");
        write_le_frame(&mut tls, &encode_zap_node_id_handshake("peer-rpc-probe"))
            .await
            .unwrap();
        let _ = read_le_frame(&mut tls).await.unwrap().unwrap();

        let peer_req = encode_frame(&ZapFrame {
            msg_type: MSG_READ_INDEX_REQ,
            flags: 0,
            req_id: 777,
            payload: Vec::new(),
        })
        .unwrap();
        write_le_frame(
            &mut tls,
            &encode_correlated_zap_raw(50, ZAP_REQ_FLAG_REQ, ZAP_OP_QUASAR_PEER_RPC, &peer_req),
        )
        .await
        .unwrap();
        let peer_raw = read_le_frame(&mut tls).await.unwrap().unwrap();
        let (cid, flag, inner) = unwrap_zap_correlated(&peer_raw).unwrap();
        assert_eq!((cid, flag), (50, ZAP_REQ_FLAG_RESP));
        let (op, resp_payload) = decode_zap_raw_view(inner).unwrap();
        assert_eq!(op, ZAP_OP_QUASAR_PEER_RPC_RESP);
        let mut cur = std::io::Cursor::new(resp_payload);
        let (zresp, _) = read_frame(&mut cur).unwrap().unwrap();
        assert_eq!(zresp.msg_type, MSG_READ_INDEX_RESP);
        assert_eq!(zresp.req_id, 777);

        // Plaintext TCP peer ZAP1 connection MUST be rejected fail-closed.
        let mut plain = TcpStream::connect(h1.listen_addr).await.unwrap();
        let _ = write_frame_async(
            &mut plain,
            &ZapFrame {
                msg_type: MSG_READ_INDEX_REQ,
                flags: 0,
                req_id: 999,
                payload: Vec::new(),
            },
        )
        .await;
        let plain_resp =
            tokio::time::timeout(Duration::from_secs(3), read_frame_async(&mut plain)).await;
        assert!(
            !matches!(plain_resp, Ok(Ok(Some(_)))),
            "plaintext TCP peer ZAP1 frame must be rejected fail-closed on Pure-PQ mTLS :9999"
        );

        drop(tls);
        h1.stop().await;
        h2.stop().await;
        sb1.stop().await;
        sb2.stop().await;
    }

    #[tokio::test]
    async fn compat_9182_opt_in_dual_binds_pure_pq_mtls_with_shared_handler() {
        // Default config (`extra_listen_addrs` empty) binds only the primary listener.
        let default_cfg = QuasarZapServerConfig {
            node_id: "hanzod-default-single".into(),
            ..Default::default()
        };
        assert!(default_cfg.extra_listen_addrs.is_empty());
        let (_def_dir, def_backend, def_handle) = start_local_server(default_cfg).await;
        assert!(def_handle.extra_listen_addrs.is_empty());
        def_handle.stop().await;
        def_backend.stop().await;

        // Opt-in compat :9182 alongside primary shares Pure-PQ mTLS, tree state, and watches.
        let pki = generate_ephemeral_pure_pq_pki("compat-pq-9182");
        let srv_tls = QuasarZapTlsConfig {
            enabled: true,
            require_client_cert: true,
            cert_pem: Some(pki.server_cert_pem.clone()),
            key_pem: Some(pki.server_key_pem.clone()),
            ca_pem: Some(pki.ca_cert_pem.clone()),
            ..Default::default()
        };
        let cli_tls = QuasarZapTlsConfig {
            enabled: true,
            require_client_cert: true,
            cert_pem: Some(pki.client_cert_pem.clone()),
            key_pem: Some(pki.client_key_pem.clone()),
            ca_pem: Some(pki.ca_cert_pem.clone()),
            ..Default::default()
        };
        let compat_addr = format!("127.0.0.1:{}", crate::proc::free_port().unwrap());
        let dual_cfg = QuasarZapServerConfig {
            node_id: "hanzod-compat-9182".into(),
            tls: srv_tls,
            extra_listen_addrs: vec![compat_addr.clone()],
            ..Default::default()
        };
        let (_dir, backend, handle) = start_local_server(dual_cfg).await;
        assert_eq!(handle.extra_listen_addrs.len(), 1);
        let primary = handle.listen_addr;
        let compat = handle.extra_listen_addrs[0];
        assert_ne!(primary, compat);

        let connector = build_pure_pq_client_connector(&cli_tls).expect("pq client connector");
        let tls_primary = connector
            .connect(
                rustls_pki_types::ServerName::try_from("localhost").unwrap(),
                TcpStream::connect(primary).await.unwrap(),
            )
            .await
            .expect("primary pure-pq mtls");
        verify_negotiated_client_tls(tls_primary.get_ref().1).expect("primary ML-KEM-1024");
        let mut client_primary = TestQuasarClient::handshake(tls_primary, "cli-primary").await;

        let tls_compat = connector
            .connect(
                rustls_pki_types::ServerName::try_from("localhost").unwrap(),
                TcpStream::connect(compat).await.unwrap(),
            )
            .await
            .expect("compat pure-pq mtls");
        verify_negotiated_client_tls(tls_compat.get_ref().1).expect("compat ML-KEM-1024");
        let mut client_compat = TestQuasarClient::handshake(tls_compat, "cli-compat").await;
        assert_eq!(client_primary.peer_id, "hanzod-compat-9182");
        assert_eq!(client_compat.peer_id, "hanzod-compat-9182");

        assert!(client_primary.create_session(9182, 30_000).await.ok);
        assert!(client_compat.subscribe_watches().await.ok);
        let mut_payload = serde_json::json!({
            "kind": 1,
            "session_id": 9182,
            "request": {
                "op": OP_CREATE,
                "xid": 1,
                "path": "/compat-9182",
                "data": B64.encode(b"dual-bind-ok"),
            }
        })
        .to_string()
        .into_bytes();
        let apply = client_primary.apply_batch(vec![mut_payload], true).await;
        assert!(apply.ok);

        let watch_ev =
            wait_watch_at_or_after(&mut client_compat, apply.height, "/compat-9182").await;
        assert!(watch_ev.height >= apply.height);

        let (_, read_compat) = client_compat
            .read_query(serde_json::json!({"op": OP_GET, "path": "/compat-9182"}))
            .await;
        assert_eq!(read_compat.Err, ZOK);
        assert_eq!(B64.decode(read_compat.Data.unwrap()).unwrap(), b"dual-bind-ok");

        drop(client_primary);
        drop(client_compat);
        handle.stop().await;
        backend.stop().await;
    }

    /// Consume synthetic watch-bridge catchup events at `< target_height` for `expected_path`
    /// until the committed watch event at `>= target_height` arrives.
    async fn wait_watch_at_or_after<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
        client: &mut TestQuasarClient<S>,
        target_height: u64,
        expected_path: &str,
    ) -> QuasarWatchEvent {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        loop {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            let ev = tokio::time::timeout(rem, client.wait_watch_event())
                .await
                .expect("committed watch event delivered");
            if ev.height >= target_height {
                return ev;
            }
            assert!(
                String::from_utf8_lossy(&ev.payload).contains(expected_path),
                "unexpected prior watch event (expected {expected_path}): {}",
                String::from_utf8_lossy(&ev.payload),
            );
        }
    }
}

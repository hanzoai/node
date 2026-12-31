// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! 100% Pure Native Zero-Copy Binary Post-Quantum ZAP Chain RPC Listener (`:19653`).
//!
//! Wire protocol is byte-for-byte identical to:
//! - `lux.network/zap` binary message format (`zap.go` / `builder.go`),
//! - `github.com/hanzoai/gateway/v2/edge` (`zapbridge.go`: `MsgTypeOpRequest = 0x82`,
//!   `MsgTypeOpResponse = 0x83`, binary KV headers), and
//! - `hanzoai/ingress` (`pkg/server/service/zap_native_pq.go`: `[be32 frame_len][ZAP msg]`
//!   over persistent pooled Pure-PQ mTLS 1.3 connections).
//!
//! Security & transport invariants:
//! - Strict Pure-PQ TLS 1.3 (`NamedGroup::MLKEM1024` key exchange ONLY + FIPS 204
//!   `ML-DSA-44/65/87` server & mTLS client certificates).
//! - NIST P-256 (`SECP256R1`), classical `X25519`, hybrid `X25519MLKEM768`, unauthenticated
//!   clients, and classical server keys are rejected fail-closed.
//! - ZERO HTTP on the wire, ZERO `ZAP-HTTP`, ZERO `zap-stream/1`, ZERO ALPN negotiation.
//! - Direct in-process dispatch into `hanzo_chain::Rpc::dispatch` (zero loopback HTTP hop).

use crate::ha::quasar_zap::{
    build_pure_pq_server_acceptor, mlkem1024_provider, QuasarZapTlsConfig,
};
use rustls::{NamedGroup, ProtocolVersion};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;

/// Default TCP port for the Pure-PQ native binary ZAP chain RPC listener.
pub const DEFAULT_CHAIN_ZAP_PORT: u16 = 19653;

/// Default bind address when `HANZO_CHAIN_MULTI=1` and Pure-PQ mTLS certs are present.
pub const DEFAULT_CHAIN_ZAP_LISTEN: &str = "0.0.0.0:19653";

/// ZAP binary message magic (`"ZAP\0"`).
pub const ZAP_MAGIC: [u8; 4] = *b"ZAP\0";

/// ZAP binary header length in bytes.
pub const ZAP_HEADER_SIZE: usize = 16;

/// Supported ZAP wire format versions (`Version1` accepted for read, `Version2` emitted).
pub const ZAP_VERSION_1: u16 = 1;
pub const ZAP_VERSION_2: u16 = 2;

/// Typed binary ZAP operation message types (upper byte of 16-bit ZAP header flags).
pub const MSG_TYPE_OP_REQUEST: u16 = 0x82;
pub const MSG_TYPE_OP_RESPONSE: u16 = 0x83;

/// Maximum framed ZAP message length (64 MiB, matching `edge.DefaultMaxBodyBytes`).
pub const MAX_FRAME_SIZE: usize = 64 << 20;

/// Maximum concurrent client connections accepted on the chain ZAP listener.
const MAX_CONCURRENT_CONNS: usize = 512;

/// Per-connection idle timeout waiting for the next request frame on a persistent TLS stream.
const IDLE_READ_TIMEOUT: Duration = Duration::from_secs(120);

/// TLS handshake timeout for new connections.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

// Fixed aligned offsets for `edge.OpRequest` root object (64 bytes).
const OP_REQ_IS_ADMIN: usize = 0; // bool   (1)
const OP_REQ_EDGE_FLAGS: usize = 4; // uint32 (4)
const OP_REQ_PERMISSIONS: usize = 8; // int64  (8)
const OP_REQ_OP_ID: usize = 16; // text   (8: relOffset u32 + len u32)
const OP_REQ_TENANT_ID: usize = 24; // text   (8)
const OP_REQ_USER_ID: usize = 32; // text   (8)
const OP_REQ_STREAM_ID: usize = 40; // text   (8)
const OP_REQ_HEADERS: usize = 48; // bytes  (8: binary KV list)
const OP_REQ_PAYLOAD: usize = 56; // bytes  (8)
const OP_REQ_SLOT_SIZE: usize = 64;

// Fixed aligned offsets for `edge.OpResponse` root object (24 bytes).
const OP_RESP_STATUS: usize = 0; // uint32 (4)
const OP_RESP_EDGE_FLAGS: usize = 4; // uint32 (4)
const OP_RESP_HEADERS: usize = 8; // bytes  (8: binary KV list)
const OP_RESP_PAYLOAD: usize = 16; // bytes  (8)
const OP_RESP_SLOT_SIZE: usize = 24;

// ── Zero-Copy `lux.network/zap` Binary Wire Codec ───────────────────────────────

/// Zero-copy view into a validated `lux.network/zap` binary message.
#[derive(Debug, Clone, Copy)]
pub struct ZapMessageView<'a> {
    data: &'a [u8],
    version: u16,
    flags: u16,
    root_offset: usize,
}

impl<'a> ZapMessageView<'a> {
    /// Validate header magic, version, size, and root offset without copying.
    pub fn parse(raw: &'a [u8]) -> Result<Self, String> {
        if raw.len() < ZAP_HEADER_SIZE {
            return Err(format!("zap: buffer too small ({} < {ZAP_HEADER_SIZE})", raw.len()));
        }
        if raw[0..4] != ZAP_MAGIC {
            return Err("zap: invalid magic bytes".into());
        }
        let version = u16::from_le_bytes([raw[4], raw[5]]);
        if version != ZAP_VERSION_1 && version != ZAP_VERSION_2 {
            return Err(format!("zap: unsupported version {version}"));
        }
        let flags = u16::from_le_bytes([raw[6], raw[7]]);
        let root_offset = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]) as usize;
        let size = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]) as usize;
        if size < ZAP_HEADER_SIZE || size > raw.len() {
            return Err(format!(
                "zap: invalid declared size {size} for buffer len {}",
                raw.len()
            ));
        }
        if root_offset < ZAP_HEADER_SIZE || root_offset > size {
            return Err(format!(
                "zap: root offset {root_offset} out of bounds (size={size})"
            ));
        }
        Ok(Self {
            data: &raw[..size],
            version,
            flags,
            root_offset,
        })
    }

    pub fn version(&self) -> u16 {
        self.version
    }

    pub fn flags(&self) -> u16 {
        self.flags
    }

    /// Upper byte of flags carries the typed message kind (`0x82` / `0x83`).
    pub fn msg_type(&self) -> u16 {
        self.flags >> 8
    }

    pub fn root(&self) -> ZapObjectView<'a> {
        ZapObjectView {
            data: self.data,
            offset: self.root_offset,
        }
    }
}

/// Zero-copy view into a ZAP struct at `offset`.
#[derive(Debug, Clone, Copy)]
pub struct ZapObjectView<'a> {
    data: &'a [u8],
    offset: usize,
}

impl<'a> ZapObjectView<'a> {
    pub fn bool_at(&self, field_offset: usize) -> bool {
        self.u8_at(field_offset) != 0
    }

    pub fn u8_at(&self, field_offset: usize) -> u8 {
        self.offset
            .checked_add(field_offset)
            .and_then(|p| self.data.get(p).copied())
            .unwrap_or(0)
    }

    pub fn u32_at(&self, field_offset: usize) -> u32 {
        let Some(pos) = self.offset.checked_add(field_offset) else {
            return 0;
        };
        let Some(slice) = self.data.get(pos..pos + 4) else {
            return 0;
        };
        u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]])
    }

    pub fn i64_at(&self, field_offset: usize) -> i64 {
        let Some(pos) = self.offset.checked_add(field_offset) else {
            return 0;
        };
        let Some(slice) = self.data.get(pos..pos + 8) else {
            return 0;
        };
        i64::from_le_bytes([
            slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
        ])
    }

    /// Zero-copy unsigned forward-pointer byte slice matching `lux.network/zap::Object.Bytes`.
    pub fn bytes_at(&self, field_offset: usize) -> Result<&'a [u8], String> {
        let pos = self
            .offset
            .checked_add(field_offset)
            .ok_or_else(|| "zap: field offset overflow".to_string())?;
        let slot = self
            .data
            .get(pos..pos + 8)
            .ok_or_else(|| format!("zap: bytes slot at {field_offset} out of bounds"))?;
        let rel_offset = u32::from_le_bytes([slot[0], slot[1], slot[2], slot[3]]);
        if rel_offset == 0 {
            return Ok(&[]);
        }
        let length = u32::from_le_bytes([slot[4], slot[5], slot[6], slot[7]]) as usize;
        let abs_pos = pos
            .checked_add(rel_offset as usize)
            .ok_or_else(|| "zap: bytes pointer overflow".to_string())?;
        if abs_pos < ZAP_HEADER_SIZE {
            return Err("zap: bytes target aliases wire header".into());
        }
        let end = abs_pos
            .checked_add(length)
            .ok_or_else(|| "zap: bytes length overflow".to_string())?;
        self.data
            .get(abs_pos..end)
            .ok_or_else(|| format!("zap: bytes slice {abs_pos}..{end} exceeds message size {}", self.data.len()))
    }

    /// Zero-copy UTF-8 text view matching `lux.network/zap::Object.Text`.
    pub fn text_at(&self, field_offset: usize) -> Result<&'a str, String> {
        let raw = self.bytes_at(field_offset)?;
        if raw.is_empty() {
            return Ok("");
        }
        std::str::from_utf8(raw).map_err(|e| format!("zap: invalid utf-8 text field: {e}"))
    }
}

/// Zero-copy decoded view of `edge.OpRequest` (`MsgTypeOpRequest = 0x82`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpRequestView<'a> {
    pub is_admin: bool,
    pub edge_flags: u32,
    pub permissions: i64,
    pub op_id: &'a str,
    pub tenant_id: &'a str,
    pub user_id: &'a str,
    pub stream_id: &'a str,
    pub headers_raw: &'a [u8],
    pub payload: &'a [u8],
}

impl<'a> OpRequestView<'a> {
    pub fn headers(&self) -> Result<Vec<(&'a str, &'a str)>, String> {
        decode_headers_binary(self.headers_raw)
    }
}

/// Zero-copy decoded view of `edge.OpResponse` (`MsgTypeOpResponse = 0x83`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpResponseView<'a> {
    pub status: u32,
    pub edge_flags: u32,
    pub headers_raw: &'a [u8],
    pub payload: &'a [u8],
}

impl<'a> OpResponseView<'a> {
    pub fn headers(&self) -> Result<Vec<(&'a str, &'a str)>, String> {
        decode_headers_binary(self.headers_raw)
    }
}

/// Packs header key/value pairs into the compact binary KV format of `edge.EncodeHeadersBinary`:
/// `[u16 LE count][u16 LE klen][key][u16 LE vlen][val]...`.
pub fn encode_headers_binary(dst: &mut Vec<u8>, pairs: &[(&str, &str)]) {
    let n = pairs.len().min(u16::MAX as usize);
    dst.extend_from_slice(&(n as u16).to_le_bytes());
    for &(k, v) in &pairs[..n] {
        let kb = k.as_bytes();
        let vb = v.as_bytes();
        let kl = kb.len().min(u16::MAX as usize);
        let vl = vb.len().min(u16::MAX as usize);
        dst.extend_from_slice(&(kl as u16).to_le_bytes());
        dst.extend_from_slice(&kb[..kl]);
        dst.extend_from_slice(&(vl as u16).to_le_bytes());
        dst.extend_from_slice(&vb[..vl]);
    }
}

/// Zero-copy unpacker matching `edge.DecodeHeadersBinary`.
pub fn decode_headers_binary(src: &[u8]) -> Result<Vec<(&str, &str)>, String> {
    if src.is_empty() {
        return Ok(Vec::new());
    }
    if src.len() < 2 {
        return Err("zap: truncated binary headers count".into());
    }
    let count = u16::from_le_bytes([src[0], src[1]]) as usize;
    let mut off = 2usize;
    let mut out = Vec::with_capacity(count.min(64));
    for _ in 0..count {
        if off + 2 > src.len() {
            return Err("zap: truncated header key length".into());
        }
        let kl = u16::from_le_bytes([src[off], src[off + 1]]) as usize;
        off += 2;
        if off + kl + 2 > src.len() {
            return Err("zap: truncated header key".into());
        }
        let k = std::str::from_utf8(&src[off..off + kl])
            .map_err(|e| format!("zap: non-utf8 header key: {e}"))?;
        off += kl;
        let vl = u16::from_le_bytes([src[off], src[off + 1]]) as usize;
        off += 2;
        if off + vl > src.len() {
            return Err("zap: truncated header value".into());
        }
        let v = std::str::from_utf8(&src[off..off + vl])
            .map_err(|e| format!("zap: non-utf8 header value: {e}"))?;
        off += vl;
        out.push((k, v));
    }
    Ok(out)
}

#[inline]
fn write_var_field(buf: &mut Vec<u8>, start_pos: usize, field_offset: usize, bytes: &[u8]) {
    let field_abs = start_pos + field_offset;
    if bytes.is_empty() {
        buf[field_abs..field_abs + 4].copy_from_slice(&0u32.to_le_bytes());
        buf[field_abs + 4..field_abs + 8].copy_from_slice(&0u32.to_le_bytes());
        return;
    }
    let data_pos = buf.len();
    buf.extend_from_slice(bytes);
    let rel_offset = (data_pos - field_abs) as u32;
    buf[field_abs..field_abs + 4].copy_from_slice(&rel_offset.to_le_bytes());
    buf[field_abs + 4..field_abs + 8].copy_from_slice(&(bytes.len() as u32).to_le_bytes());
}

#[inline]
fn finish_zap_header(buf: &mut [u8], flags: u16, root_offset: usize) {
    buf[0..4].copy_from_slice(&ZAP_MAGIC);
    buf[4..6].copy_from_slice(&ZAP_VERSION_2.to_le_bytes());
    buf[6..8].copy_from_slice(&flags.to_le_bytes());
    buf[8..12].copy_from_slice(&(root_offset as u32).to_le_bytes());
    let total_len = buf.len() as u32;
    buf[12..16].copy_from_slice(&total_len.to_le_bytes());
}

/// Encodes an `OpRequest` byte-for-byte identically to `edge.BuildOpRequest` (`0x82 << 8`).
#[allow(clippy::too_many_arguments)]
pub fn encode_op_request(
    is_admin: bool,
    edge_flags: u32,
    permissions: i64,
    op_id: &str,
    tenant_id: &str,
    user_id: &str,
    stream_id: &str,
    headers: &[(&str, &str)],
    payload: &[u8],
) -> Vec<u8> {
    let mut hdr_bytes = Vec::with_capacity(headers.len() * 32 + 2);
    encode_headers_binary(&mut hdr_bytes, headers);

    let total_est = ZAP_HEADER_SIZE
        + OP_REQ_SLOT_SIZE
        + op_id.len()
        + tenant_id.len()
        + user_id.len()
        + stream_id.len()
        + hdr_bytes.len()
        + payload.len();
    let mut buf = Vec::with_capacity(total_est);
    buf.resize(ZAP_HEADER_SIZE + OP_REQ_SLOT_SIZE, 0);

    let root = ZAP_HEADER_SIZE;
    buf[root + OP_REQ_IS_ADMIN] = u8::from(is_admin);
    buf[root + OP_REQ_EDGE_FLAGS..root + OP_REQ_EDGE_FLAGS + 4]
        .copy_from_slice(&edge_flags.to_le_bytes());
    buf[root + OP_REQ_PERMISSIONS..root + OP_REQ_PERMISSIONS + 8]
        .copy_from_slice(&permissions.to_le_bytes());

    write_var_field(&mut buf, root, OP_REQ_OP_ID, op_id.as_bytes());
    write_var_field(&mut buf, root, OP_REQ_TENANT_ID, tenant_id.as_bytes());
    write_var_field(&mut buf, root, OP_REQ_USER_ID, user_id.as_bytes());
    write_var_field(&mut buf, root, OP_REQ_STREAM_ID, stream_id.as_bytes());
    write_var_field(&mut buf, root, OP_REQ_HEADERS, &hdr_bytes);
    write_var_field(&mut buf, root, OP_REQ_PAYLOAD, payload);

    finish_zap_header(&mut buf, MSG_TYPE_OP_REQUEST << 8, root);
    buf
}

/// Zero-copy decoder for `MsgTypeOpRequest (0x82)`.
pub fn decode_op_request(raw: &[u8]) -> Result<OpRequestView<'_>, String> {
    let msg = ZapMessageView::parse(raw)?;
    if msg.msg_type() != MSG_TYPE_OP_REQUEST {
        return Err(format!(
            "zap: expected MsgTypeOpRequest (0x{MSG_TYPE_OP_REQUEST:02x}), got 0x{:02x}",
            msg.msg_type()
        ));
    }
    let root = msg.root();
    let headers_raw = root.bytes_at(OP_REQ_HEADERS)?;
    // Validate binary KV header framing up front so malformed frames are rejected immediately.
    let _ = decode_headers_binary(headers_raw)?;
    Ok(OpRequestView {
        is_admin: root.bool_at(OP_REQ_IS_ADMIN),
        edge_flags: root.u32_at(OP_REQ_EDGE_FLAGS),
        permissions: root.i64_at(OP_REQ_PERMISSIONS),
        op_id: root.text_at(OP_REQ_OP_ID)?,
        tenant_id: root.text_at(OP_REQ_TENANT_ID)?,
        user_id: root.text_at(OP_REQ_USER_ID)?,
        stream_id: root.text_at(OP_REQ_STREAM_ID)?,
        headers_raw,
        payload: root.bytes_at(OP_REQ_PAYLOAD)?,
    })
}

/// Encodes an `OpResponse` byte-for-byte identically to `edge.BuildOpResponse` (`0x83 << 8`).
pub fn encode_op_response(
    status: u32,
    edge_flags: u32,
    headers: &[(&str, &str)],
    payload: &[u8],
) -> Vec<u8> {
    let mut out = Vec::new();
    encode_op_response_into(&mut out, status, edge_flags, headers, payload);
    out
}

/// Appends an encoded `OpResponse` directly into `buf` (cleared first) for pooled zero-churn writes.
pub fn encode_op_response_into(
    buf: &mut Vec<u8>,
    status: u32,
    edge_flags: u32,
    headers: &[(&str, &str)],
    payload: &[u8],
) {
    let status = if status == 0 { 200 } else { status };
    let mut hdr_bytes = Vec::with_capacity(headers.len() * 32 + 2);
    encode_headers_binary(&mut hdr_bytes, headers);

    buf.clear();
    buf.reserve(ZAP_HEADER_SIZE + OP_RESP_SLOT_SIZE + hdr_bytes.len() + payload.len());
    buf.resize(ZAP_HEADER_SIZE + OP_RESP_SLOT_SIZE, 0);

    let root = ZAP_HEADER_SIZE;
    buf[root + OP_RESP_STATUS..root + OP_RESP_STATUS + 4].copy_from_slice(&status.to_le_bytes());
    buf[root + OP_RESP_EDGE_FLAGS..root + OP_RESP_EDGE_FLAGS + 4]
        .copy_from_slice(&edge_flags.to_le_bytes());

    write_var_field(buf, root, OP_RESP_HEADERS, &hdr_bytes);
    write_var_field(buf, root, OP_RESP_PAYLOAD, payload);

    finish_zap_header(buf, MSG_TYPE_OP_RESPONSE << 8, root);
}

/// Zero-copy decoder for `MsgTypeOpResponse (0x83)`.
pub fn decode_op_response(raw: &[u8]) -> Result<OpResponseView<'_>, String> {
    let msg = ZapMessageView::parse(raw)?;
    if msg.msg_type() != MSG_TYPE_OP_RESPONSE {
        return Err(format!(
            "zap: expected MsgTypeOpResponse (0x{MSG_TYPE_OP_RESPONSE:02x}), got 0x{:02x}",
            msg.msg_type()
        ));
    }
    let root = msg.root();
    let headers_raw = root.bytes_at(OP_RESP_HEADERS)?;
    let _ = decode_headers_binary(headers_raw)?;
    Ok(OpResponseView {
        status: root.u32_at(OP_RESP_STATUS),
        edge_flags: root.u32_at(OP_RESP_EDGE_FLAGS),
        headers_raw,
        payload: root.bytes_at(OP_RESP_PAYLOAD)?,
    })
}

// ── Length-Prefixed Framing (`[be32 frame_len][ZAP message]`) ───────────────────

/// Reads one `[4-byte big-endian length][ZAP message]` frame into `buf`.
///
/// Returns `Ok(false)` on clean EOF at the frame boundary, `Ok(true)` when a full
/// frame was read into `buf`, or `Err` on malformed/truncated/oversized frames.
pub async fn read_zap_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
) -> Result<bool, String> {
    let mut len_hdr = [0u8; 4];
    match reader.read_exact(&mut len_hdr[..1]).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(false),
        Err(e) => return Err(format!("zap frame header read: {e}")),
    }
    reader
        .read_exact(&mut len_hdr[1..])
        .await
        .map_err(|e| format!("zap truncated frame length: {e}"))?;

    let frame_len = u32::from_be_bytes(len_hdr) as usize;
    if frame_len == 0 {
        return Err("zap: zero-length frame".into());
    }
    if frame_len > MAX_FRAME_SIZE {
        return Err(format!(
            "zap: frame size {frame_len} exceeds MAX_FRAME_SIZE ({MAX_FRAME_SIZE})"
        ));
    }

    buf.resize(frame_len, 0);
    reader
        .read_exact(buf)
        .await
        .map_err(|e| format!("zap short frame ({frame_len} bytes): {e}"))?;
    Ok(true)
}

/// Writes one `[4-byte big-endian length][ZAP message]` frame coalesced into `wbuf`
/// so a single TLS record carries both header and payload.
pub async fn write_zap_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    wbuf: &mut Vec<u8>,
    msg: &[u8],
) -> Result<(), String> {
    if msg.is_empty() || msg.len() > MAX_FRAME_SIZE {
        return Err(format!("zap: invalid outbound frame length {}", msg.len()));
    }
    wbuf.clear();
    wbuf.reserve(4 + msg.len());
    wbuf.extend_from_slice(&(msg.len() as u32).to_be_bytes());
    wbuf.extend_from_slice(msg);
    writer
        .write_all(wbuf)
        .await
        .map_err(|e| format!("zap frame write: {e}"))?;
    writer
        .flush()
        .await
        .map_err(|e| format!("zap frame flush: {e}"))
}

// ── Configuration & Fail-Closed Pure-PQ mTLS 1.3 Setup ──────────────────────────

/// Configuration for the embedded chain Pure-PQ native binary ZAP listener.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainNativeZapConfig {
    pub listen: SocketAddr,
    pub tls: QuasarZapTlsConfig,
}

fn find_first_existing(dir: &Path, names: &[&str]) -> Option<PathBuf> {
    names.iter().map(|n| dir.join(n)).find(|p| p.is_file())
}

fn discover_pq_tls_bundle(
    env: &HashMap<String, String>,
    home: Option<&Path>,
) -> Option<QuasarZapTlsConfig> {
    let get = |k: &str| -> Option<String> {
        env.get(k)
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    };
    let first_env = |keys: &[&str]| -> Option<PathBuf> {
        keys.iter().find_map(|k| get(k)).map(PathBuf::from)
    };

    let mut dirs_to_check: Vec<PathBuf> = Vec::new();
    if let Some(d) = get("HANZO_PQ_TLS_DIR") {
        dirs_to_check.push(PathBuf::from(d));
    }
    if let Some(d) = get("ZAP_TLS_DIR") {
        dirs_to_check.push(PathBuf::from(d));
    }
    if let Some(h) = home {
        dirs_to_check.push(h.join("local-prod").join("pq-zap-tls"));
    }
    dirs_to_check.push(PathBuf::from("/etc/hanzo/pq-tls"));

    let cert_path = first_env(&[
        "HANZO_CHAIN_ZAP_TLS_CERT",
        "HANZO_HA_QUASAR_ZAP_TLS_CERT",
        "HANZO_QUASAR_ZAP_TLS_CERT",
        "HANZO_ZAP_TLS_CERT",
        "ZAP_TLS_CERT",
    ])
    .or_else(|| {
        dirs_to_check
            .iter()
            .find_map(|d| find_first_existing(d, &["tls.crt", "server.crt", "cert.pem"]))
    })?;

    let key_path = first_env(&[
        "HANZO_CHAIN_ZAP_TLS_KEY",
        "HANZO_HA_QUASAR_ZAP_TLS_KEY",
        "HANZO_QUASAR_ZAP_TLS_KEY",
        "HANZO_ZAP_TLS_KEY",
        "ZAP_TLS_KEY",
    ])
    .or_else(|| {
        dirs_to_check
            .iter()
            .find_map(|d| find_first_existing(d, &["tls.key", "server.key", "key.pem"]))
    })?;

    let ca_path = first_env(&[
        "HANZO_CHAIN_ZAP_TLS_CA",
        "HANZO_HA_QUASAR_ZAP_TLS_CA",
        "HANZO_QUASAR_ZAP_TLS_CA",
        "HANZO_ZAP_TLS_CA",
        "ZAP_TLS_CA",
    ])
    .or_else(|| {
        dirs_to_check
            .iter()
            .find_map(|d| find_first_existing(d, &["ca.crt", "ca.pem"]))
    })
    .filter(|p| p.is_file());

    let federated_ca_dir = first_env(&["HANZO_PQ_FEDERATED_CA_DIR"]).filter(|p| p.is_dir());

    if cert_path.is_file() && key_path.is_file() && (ca_path.is_some() || federated_ca_dir.is_some()) {
        Some(QuasarZapTlsConfig {
            enabled: true,
            require_client_cert: true,
            cert_path: Some(cert_path),
            key_path: Some(key_path),
            ca_path,
            federated_ca_dir,
            ..Default::default()
        })
    } else {
        None
    }
}

impl ChainNativeZapConfig {
    /// Parses `HANZO_CHAIN_ZAP_LISTEN` and discovers Pure-PQ mTLS credentials from the environment.
    pub fn from_env() -> Result<Option<Self>, String> {
        let map: HashMap<String, String> = std::env::vars().collect();
        let home = dirs::home_dir();
        Self::from_map(&map, home.as_deref())
    }

    /// Pure parser for deterministic unit testing without mutating process env.
    ///
    /// Behaviour:
    /// - `HANZO_CHAIN_ZAP_LISTEN=0|false|off|none`: explicitly disabled (`Ok(None)`).
    /// - Explicit `HANZO_CHAIN_ZAP_LISTEN=<addr>`: binds `<addr>` and fails closed if
    ///   Pure-PQ mTLS certs are missing.
    /// - Unset `HANZO_CHAIN_ZAP_LISTEN`: defaults to `0.0.0.0:19653` when Pure-PQ mTLS
    ///   certs are present, otherwise returns `Ok(None)` (never falls back to plaintext).
    pub fn from_map(
        env: &HashMap<String, String>,
        home: Option<&Path>,
    ) -> Result<Option<Self>, String> {
        let raw_listen = env
            .get("HANZO_CHAIN_ZAP_LISTEN")
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());

        let (listen, explicit) = match raw_listen {
            Some(ref v)
                if matches!(
                    v.to_ascii_lowercase().as_str(),
                    "0" | "false" | "no" | "off" | "none"
                ) =>
            {
                return Ok(None);
            }
            Some(v) => (
                v.parse::<SocketAddr>()
                    .map_err(|e| format!("invalid HANZO_CHAIN_ZAP_LISTEN {v:?}: {e}"))?,
                true,
            ),
            None => (
                DEFAULT_CHAIN_ZAP_LISTEN
                    .parse::<SocketAddr>()
                    .expect("valid default chain zap listen addr"),
                false,
            ),
        };

        let Some(tls) = discover_pq_tls_bundle(env, home) else {
            if explicit {
                return Err(
                    "HANZO_CHAIN_ZAP_LISTEN requires Pure-PQ mTLS certificates (set HANZO_PQ_TLS_DIR or HANZO_HA_QUASAR_ZAP_TLS_{CERT,KEY,CA})"
                        .into(),
                );
            }
            return Ok(None);
        };

        Ok(Some(Self { listen, tls }))
    }
}

/// Builds a fail-closed Pure-PQ mTLS 1.3 `TlsAcceptor` (`ML-KEM-1024` + FIPS 204 `ML-DSA`,
/// zero ALPN, NIST P-256 strictly forbidden).
pub fn build_chain_native_zap_acceptor(cfg: &QuasarZapTlsConfig) -> Result<TlsAcceptor, String> {
    // Belt-and-suspenders assertion that the shared provider admits ONLY ML-KEM-1024.
    let provider = mlkem1024_provider();
    if provider.kx_groups.len() != 1 || provider.kx_groups[0].name() != NamedGroup::MLKEM1024 {
        return Err("chain-native-zap: provider must offer ML-KEM-1024 exclusively".into());
    }
    if !cfg.require_client_cert {
        return Err("chain-native-zap: Pure-PQ mTLS requires client certificate verification".into());
    }
    let mut strict = cfg.clone();
    strict.enabled = true;
    strict.require_client_cert = true;
    build_pure_pq_server_acceptor(&strict)
}

fn verify_accepted_pure_pq_tls(conn: &rustls::ServerConnection) -> Result<(), String> {
    if conn.protocol_version() != Some(ProtocolVersion::TLSv1_3) {
        return Err("chain-native-zap: peer did not negotiate TLS 1.3".into());
    }
    let kx = conn
        .negotiated_key_exchange_group()
        .map(|g| g.name())
        .ok_or_else(|| "chain-native-zap: missing negotiated key exchange group".to_string())?;
    if kx != NamedGroup::MLKEM1024 {
        return Err(format!(
            "chain-native-zap: forbidden key exchange group {kx:?} (only ML-KEM-1024 permitted)"
        ));
    }
    if let Some(alpn) = conn.alpn_protocol() {
        return Err(format!(
            "chain-native-zap: unexpected ALPN {:?} (zero-HTTP native binary ZAP uses no ALPN)",
            String::from_utf8_lossy(alpn)
        ));
    }
    if conn.peer_certificates().is_none_or(|c| c.is_empty()) {
        return Err("chain-native-zap: missing verified mTLS client certificate".into());
    }
    Ok(())
}

// ── In-Process Chain RPC Dispatch & Persistent Pure-PQ Server ───────────────────

/// Synchronous in-process chain RPC dispatcher:
/// `(method, path, host, body) -> hanzo_chain::RpcResponse`.
pub type ChainRpcDispatch =
    Arc<dyn Fn(&str, &str, Option<&str>, &[u8]) -> hanzo_chain::RpcResponse + Send + Sync>;

/// Adapts the live embedded `hanzo_chain::Rpc` slot into a zero-HTTP in-process dispatcher.
pub fn dispatch_from_rpc_slot(
    rpc_slot: Arc<RwLock<Option<Arc<hanzo_chain::Rpc>>>>,
) -> ChainRpcDispatch {
    Arc::new(move |method: &str, path: &str, host: Option<&str>, body: &[u8]| {
        let maybe_rpc = rpc_slot.read().ok().and_then(|g| g.clone());
        match maybe_rpc {
            Some(rpc) => crate::native_rpc_compat::dispatch_http_with_native_compat(
                &rpc, method, path, host, body,
            ),
            None => hanzo_chain::RpcResponse::json(
                503,
                br#"{"healthy":false,"error":"embedded chain validator starting"}"#.to_vec(),
            ),
        }
    })
}

/// Executes a single raw `MsgTypeOpRequest (0x82)` ZAP frame against an optional
/// in-process chain RPC dispatcher and writes the encoded `MsgTypeOpResponse (0x83)`
/// bytes directly into `resp_msg` (cleared first).
pub async fn dispatch_op_request_into(
    raw_op_req: &[u8],
    dispatch: Option<ChainRpcDispatch>,
    resp_msg: &mut Vec<u8>,
) -> Result<(), String> {
    let req = decode_op_request(raw_op_req)?;
    let req_headers = req.headers()?;
    let host = req_headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("x-forwarded-host"))
        .or_else(|| req_headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("host")))
        .map(|(_, v)| (*v).to_string());
    let resp = match dispatch {
        Some(d) => match parse_op_id(req.op_id, req.payload) {
            Some((method, path)) => {
                let method = method.to_string();
                let path = path.to_string();
                let body = req.payload.to_vec();
                tokio::task::spawn_blocking(move || d(&method, &path, host.as_deref(), &body))
                    .await
                    .map_err(|e| format!("chain-native-zap: dispatch join error: {e}"))?
            }
            None => hanzo_chain::RpcResponse::json(
                400,
                br#"{"error":"invalid or missing op_id"}"#.to_vec(),
            ),
        },
        None => hanzo_chain::RpcResponse::json(
            503,
            br#"{"healthy":false,"error":"chain RPC not attached on this node"}"#.to_vec(),
        ),
    };

    let mut resp_headers: Vec<(&str, &str)> = Vec::with_capacity(4);
    if !resp.body.is_empty() {
        resp_headers.push(("Content-Type", resp.content_type));
        if resp.is_html() {
            resp_headers.push(("X-Content-Type-Options", "nosniff"));
            resp_headers.push(("Content-Security-Policy", hanzo_chain::explorer::HTML_CSP));
            resp_headers.push(("Referrer-Policy", "no-referrer"));
        }
    }
    encode_op_response_into(
        resp_msg,
        u32::from(resp.status),
        0,
        &resp_headers,
        &resp.body,
    );
    Ok(())
}

/// Reports whether `path` targets the `/v1/sandbox` microVM control plane.
pub fn is_sandbox_op_path(path: &str) -> bool {
    let base = path.split('?').next().unwrap_or(path);
    base == "/v1/sandbox" || base.starts_with("/v1/sandbox/")
}

/// Executes a single raw `MsgTypeOpRequest (0x82)` ZAP frame against either the
/// in-process `/v1/sandbox` dispatcher or the in-process chain RPC dispatcher,
/// writing the encoded `MsgTypeOpResponse (0x83)` directly into `resp_msg`.
pub async fn dispatch_op_request_with_sandbox_into(
    raw_op_req: &[u8],
    dispatch: Option<ChainRpcDispatch>,
    sandbox: Option<crate::ha::quasar_zap::SandboxRpcDispatch>,
    resp_msg: &mut Vec<u8>,
) -> Result<(), String> {
    let req = decode_op_request(raw_op_req)?;
    if let Some((method, path)) = parse_op_id(req.op_id, req.payload) {
        if is_sandbox_op_path(path) {
            let req_headers = req.headers()?;
            let resp = match sandbox {
                Some(sb) => {
                    let zap_req = crate::zap::Request {
                        method: method.to_string(),
                        target: path.to_string(),
                        headers: req_headers
                            .into_iter()
                            .map(|(k, v)| (k.to_string(), v.to_string()))
                            .collect(),
                        body: req.payload.to_vec(),
                    };
                    sb(zap_req).await
                }
                None => crate::zap::Response::error(
                    503,
                    "sandbox subsystem not attached on this node",
                ),
            };
            let mut resp_headers: Vec<(&str, &str)> = resp
                .headers
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            if !resp.body.is_empty()
                && !resp_headers
                    .iter()
                    .any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            {
                resp_headers.push(("Content-Type", "application/json"));
            }
            encode_op_response_into(
                resp_msg,
                u32::from(resp.status),
                0,
                &resp_headers,
                &resp.body,
            );
            return Ok(());
        }
    }
    dispatch_op_request_into(raw_op_req, dispatch, resp_msg).await
}

/// Executes a single raw `MsgTypeOpRequest (0x82)` ZAP frame against either the
/// in-process `/v1/sandbox` dispatcher or the in-process chain RPC dispatcher,
/// returning the encoded `MsgTypeOpResponse (0x83)` bytes.
pub async fn dispatch_op_request_frame_with_sandbox(
    raw_op_req: &[u8],
    dispatch: Option<ChainRpcDispatch>,
    sandbox: Option<crate::ha::quasar_zap::SandboxRpcDispatch>,
) -> Result<Vec<u8>, String> {
    let mut resp_msg = Vec::with_capacity(512);
    dispatch_op_request_with_sandbox_into(raw_op_req, dispatch, sandbox, &mut resp_msg).await?;
    Ok(resp_msg)
}

/// Executes a single raw `MsgTypeOpRequest (0x82)` ZAP frame against an optional
/// in-process chain RPC dispatcher and returns the encoded `MsgTypeOpResponse (0x83)` bytes.
pub async fn dispatch_op_request_frame(
    raw_op_req: &[u8],
    dispatch: Option<ChainRpcDispatch>,
) -> Result<Vec<u8>, String> {
    let mut resp_msg = Vec::with_capacity(512);
    dispatch_op_request_into(raw_op_req, dispatch, &mut resp_msg).await?;
    Ok(resp_msg)
}

/// Parses `OpRequest.op_id` (`"GET /v1/health"`, `"POST /v1/chain/C/rpc"`, or bare `"/v1/health"`).
pub fn parse_op_id<'a>(op_id: &'a str, payload: &[u8]) -> Option<(&'a str, &'a str)> {
    let trimmed = op_id.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some((method, rest)) = trimmed.split_once(char::is_whitespace) {
        let method = method.trim();
        let path = rest.trim();
        if method.is_empty() || path.is_empty() {
            return None;
        }
        Some((method, path))
    } else if trimmed.starts_with('/') {
        let method = if payload.is_empty() { "GET" } else { "POST" };
        Some((method, trimmed))
    } else {
        None
    }
}

/// Handle to a running Pure-PQ native binary ZAP chain RPC server.
pub struct ChainNativeZapHandle {
    listen_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    active_conns: Arc<AtomicUsize>,
    requests_served: Arc<AtomicU64>,
    bg_thread: Option<std::thread::JoinHandle<()>>,
}

impl ChainNativeZapHandle {
    pub fn listen_addr(&self) -> SocketAddr {
        self.listen_addr
    }

    pub fn active_connections(&self) -> usize {
        self.active_conns.load(Ordering::Relaxed)
    }

    pub fn requests_served(&self) -> u64 {
        self.requests_served.load(Ordering::Relaxed)
    }

    pub fn stop(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(t) = self.bg_thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for ChainNativeZapHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

/// Native Pure-PQ binary ZAP chain RPC server (`:19653`).
pub struct ChainNativeZapServer;

impl ChainNativeZapServer {
    /// Starts the Pure-PQ mTLS 1.3 binary ZAP listener on the current Tokio runtime.
    pub async fn serve(
        cfg: ChainNativeZapConfig,
        dispatch: ChainRpcDispatch,
    ) -> Result<ChainNativeZapHandle, String> {
        let acceptor = build_chain_native_zap_acceptor(&cfg.tls)?;
        let listener = TcpListener::bind(cfg.listen)
            .await
            .map_err(|e| format!("chain-native-zap: bind {}: {e}", cfg.listen))?;
        let listen_addr = listener
            .local_addr()
            .map_err(|e| format!("chain-native-zap: local_addr: {e}"))?;

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let active_conns = Arc::new(AtomicUsize::new(0));
        let requests_served = Arc::new(AtomicU64::new(0));

        tokio::spawn(accept_loop(
            listener,
            acceptor,
            dispatch,
            shutdown_rx,
            None,
            active_conns.clone(),
            requests_served.clone(),
        ));

        Ok(ChainNativeZapHandle {
            listen_addr,
            shutdown_tx,
            active_conns,
            requests_served,
            bg_thread: None,
        })
    }

    /// Starts the listener synchronously from either an active Tokio runtime or a
    /// non-Tokio thread (spawning a dedicated Tokio runtime thread if needed).
    pub fn spawn_background(
        cfg: ChainNativeZapConfig,
        dispatch: ChainRpcDispatch,
        running: Arc<AtomicBool>,
    ) -> Result<ChainNativeZapHandle, String> {
        let acceptor = build_chain_native_zap_acceptor(&cfg.tls)?;
        let std_listener = std::net::TcpListener::bind(cfg.listen)
            .map_err(|e| format!("chain-native-zap: bind {}: {e}", cfg.listen))?;
        std_listener
            .set_nonblocking(true)
            .map_err(|e| format!("chain-native-zap: set_nonblocking: {e}"))?;
        let listen_addr = std_listener
            .local_addr()
            .map_err(|e| format!("chain-native-zap: local_addr: {e}"))?;

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let active_conns = Arc::new(AtomicUsize::new(0));
        let requests_served = Arc::new(AtomicU64::new(0));

        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            let _guard = rt.enter();
            let listener = TcpListener::from_std(std_listener)
                .map_err(|e| format!("chain-native-zap: tokio listener: {e}"))?;
            rt.spawn(accept_loop(
                listener,
                acceptor,
                dispatch,
                shutdown_rx,
                Some(running),
                active_conns.clone(),
                requests_served.clone(),
            ));
            Ok(ChainNativeZapHandle {
                listen_addr,
                shutdown_tx,
                active_conns,
                requests_served,
                bg_thread: None,
            })
        } else {
            let ac = active_conns.clone();
            let rs = requests_served.clone();
            let thread = std::thread::Builder::new()
                .name("chain-native-zap".into())
                .spawn(move || {
                    let rt = match tokio::runtime::Builder::new_multi_thread()
                        .worker_threads(2)
                        .enable_all()
                        .build()
                    {
                        Ok(r) => r,
                        Err(e) => {
                            eprintln!("hanzod: chain-native-zap tokio runtime error: {e}");
                            return;
                        }
                    };
                    rt.block_on(async move {
                        let listener = match TcpListener::from_std(std_listener) {
                            Ok(l) => l,
                            Err(e) => {
                                eprintln!("hanzod: chain-native-zap listener error: {e}");
                                return;
                            }
                        };
                        accept_loop(listener, acceptor, dispatch, shutdown_rx, Some(running), ac, rs)
                            .await;
                    });
                })
                .map_err(|e| format!("chain-native-zap: spawn thread: {e}"))?;
            Ok(ChainNativeZapHandle {
                listen_addr,
                shutdown_tx,
                active_conns,
                requests_served,
                bg_thread: Some(thread),
            })
        }
    }
}

async fn accept_loop(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    dispatch: ChainRpcDispatch,
    mut shutdown_rx: watch::Receiver<bool>,
    running: Option<Arc<AtomicBool>>,
    active_conns: Arc<AtomicUsize>,
    requests_served: Arc<AtomicU64>,
) {
    let mut poll_tick = tokio::time::interval(Duration::from_millis(250));
    poll_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        if *shutdown_rx.borrow()
            || running.as_ref().is_some_and(|r| !r.load(Ordering::Acquire))
        {
            break;
        }

        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            _ = poll_tick.tick(), if running.is_some() => {
                if running.as_ref().is_some_and(|r| !r.load(Ordering::Acquire)) {
                    break;
                }
            }
            accepted = listener.accept() => {
                let (tcp, _peer) = match accepted {
                    Ok(pair) => pair,
                    Err(_) => continue,
                };
                if active_conns.load(Ordering::Relaxed) >= MAX_CONCURRENT_CONNS {
                    drop(tcp);
                    continue;
                }
                let _ = tcp.set_nodelay(true);
                let acceptor = acceptor.clone();
                let dispatch = dispatch.clone();
                let shutdown = shutdown_rx.clone();
                let active = active_conns.clone();
                let served = requests_served.clone();
                active.fetch_add(1, Ordering::Relaxed);
                tokio::spawn(async move {
                    let _ = handle_connection(tcp, acceptor, dispatch, shutdown, served).await;
                    active.fetch_sub(1, Ordering::Relaxed);
                });
            }
        }
    }
}

async fn handle_connection(
    tcp: TcpStream,
    acceptor: TlsAcceptor,
    dispatch: ChainRpcDispatch,
    mut shutdown_rx: watch::Receiver<bool>,
    requests_served: Arc<AtomicU64>,
) -> Result<(), String> {
    let mut tls = tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp))
        .await
        .map_err(|_| "chain-native-zap: TLS handshake timed out".to_string())?
        .map_err(|e| format!("chain-native-zap: TLS handshake rejected: {e}"))?;

    verify_accepted_pure_pq_tls(tls.get_ref().1)?;

    let mut rbuf = Vec::with_capacity(4096);
    let mut resp_msg = Vec::with_capacity(4096);
    let mut wbuf = Vec::with_capacity(4096);

    loop {
        if *shutdown_rx.borrow() {
            break;
        }

        let got_frame = tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
            res = tokio::time::timeout(IDLE_READ_TIMEOUT, read_zap_frame(&mut tls, &mut rbuf)) => {
                match res {
                    Ok(Ok(true)) => true,
                    Ok(Ok(false)) => false,
                    Ok(Err(e)) => return Err(e),
                    Err(_) => return Ok(()),
                }
            }
        };
        if !got_frame {
            break;
        }

        dispatch_op_request_into(&rbuf, Some(dispatch.clone()), &mut resp_msg).await?;
        write_zap_frame(&mut tls, &mut wbuf, &resp_msg).await?;
        requests_served.fetch_add(1, Ordering::Relaxed);
    }

    let _ = tls.shutdown().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ha::quasar_zap::build_pure_pq_client_connector;
    use crate::ha::quasar_zap::tests::generate_ephemeral_pure_pq_pki;
    use rustls::crypto::CryptoProvider;
    use rustls::RootCertStore;
    use rustls_pki_types::pem::PemObject;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};
    use serde_json::{json, Value};

    // Exact golden wire bytes emitted by Go `github.com/hanzoai/gateway/v2/edge`
    // (`BuildOpRequest` / `BuildOpResponse`) over `lux.network/zap` v1.2.15.
    const GOLDEN_OP_REQ_HEX: &str = "5a4150000200008210000000e400000001000000030000002a0000000000000030000000140000003c00000005000000390000000900000000000000000000003200000037000000610000003b000000504f5354202f76312f636861696e2f432f72706368616e7a6f696e67726573732d3002000c00436f6e74656e742d5479706510006170706c69636174696f6e2f6a736f6e0c00582d526571756573742d496405007265712d317b226a736f6e727063223a22322e30222c226964223a312c226d6574686f64223a226574685f636861696e4964222c22706172616d73223a5b5d7d";
    const GOLDEN_OP_REQ_EMPTY_HEX: &str = "5a41500002000082100000006000000000000000000000000000000000000000300000000e0000000000000000000000000000000000000000000000000000001e000000020000000000000000000000474554202f76312f6865616c74680000";
    const GOLDEN_OP_RESP_HEX: &str = "5a415000020000831000000075000000c80000000000000010000000220000002a0000002b00000001000c00436f6e74656e742d5479706510006170706c69636174696f6e2f6a736f6e7b226a736f6e727063223a22322e30222c226964223a312c22726573756c74223a2230783137383731227d";
    const GOLDEN_OP_RESP_EMPTY_HEX: &str = "5a41500002000083100000002a000000cc00000000000000100000000200000000000000000000000000";

    #[test]
    fn golden_wire_bytes_match_go_lux_zap_op_request_and_response() {
        let req_bytes = encode_op_request(
            true,
            0x3,
            42,
            "POST /v1/chain/C/rpc",
            "hanzo",
            "ingress-0",
            "",
            &[
                ("Content-Type", "application/json"),
                ("X-Request-Id", "req-1"),
            ],
            br#"{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}"#,
        );
        assert_eq!(
            hex::encode(&req_bytes),
            GOLDEN_OP_REQ_HEX,
            "OpRequest wire bytes must match Go lux.network/zap + edge.BuildOpRequest byte-for-byte"
        );

        let golden_req = hex::decode(GOLDEN_OP_REQ_HEX).unwrap();
        let req_view = decode_op_request(&golden_req).expect("decode golden OpRequest");
        assert!(req_view.is_admin);
        assert_eq!(req_view.edge_flags, 0x3);
        assert_eq!(req_view.permissions, 42);
        assert_eq!(req_view.op_id, "POST /v1/chain/C/rpc");
        assert_eq!(req_view.tenant_id, "hanzo");
        assert_eq!(req_view.user_id, "ingress-0");
        assert_eq!(req_view.stream_id, "");
        assert_eq!(
            req_view.headers().unwrap(),
            vec![
                ("Content-Type", "application/json"),
                ("X-Request-Id", "req-1"),
            ]
        );
        assert_eq!(
            req_view.payload,
            br#"{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}"#
        );

        let req_empty = encode_op_request(false, 0, 0, "GET /v1/health", "", "", "", &[], &[]);
        assert_eq!(
            hex::encode(&req_empty),
            GOLDEN_OP_REQ_EMPTY_HEX,
            "Empty-header OpRequest must match Go byte-for-byte"
        );
        let req_empty_view = decode_op_request(&req_empty).unwrap();
        assert_eq!(req_empty_view.op_id, "GET /v1/health");
        assert!(req_empty_view.headers().unwrap().is_empty());
        assert!(req_empty_view.payload.is_empty());

        let resp_bytes = encode_op_response(
            200,
            0,
            &[("Content-Type", "application/json")],
            br#"{"jsonrpc":"2.0","id":1,"result":"0x17871"}"#,
        );
        assert_eq!(
            hex::encode(&resp_bytes),
            GOLDEN_OP_RESP_HEX,
            "OpResponse wire bytes must match Go lux.network/zap + edge.BuildOpResponse byte-for-byte"
        );
        let golden_resp = hex::decode(GOLDEN_OP_RESP_HEX).unwrap();
        let resp_view = decode_op_response(&golden_resp).unwrap();
        assert_eq!(resp_view.status, 200);
        assert_eq!(resp_view.edge_flags, 0);
        assert_eq!(
            resp_view.headers().unwrap(),
            vec![("Content-Type", "application/json")]
        );
        assert_eq!(
            resp_view.payload,
            br#"{"jsonrpc":"2.0","id":1,"result":"0x17871"}"#
        );

        let resp_empty = encode_op_response(204, 0, &[], &[]);
        assert_eq!(
            hex::encode(&resp_empty),
            GOLDEN_OP_RESP_EMPTY_HEX,
            "Empty-payload 204 OpResponse must match Go byte-for-byte"
        );
    }

    #[test]
    fn rejects_malformed_zap_messages_and_wrong_msg_type() {
        assert!(decode_op_request(&[]).is_err());
        assert!(decode_op_request(b"HTTP/1.1 200 OK\r\n").is_err());

        // OpResponse fed to OpRequest decoder must fail on msg_type check.
        let resp = encode_op_response(200, 0, &[], b"{}");
        assert!(decode_op_request(&resp).is_err());

        // Unsupported version (3) rejected.
        let mut bad_ver = encode_op_request(false, 0, 0, "GET /v1/health", "", "", "", &[], &[]);
        bad_ver[4..6].copy_from_slice(&3u16.to_le_bytes());
        assert!(decode_op_request(&bad_ver).is_err());

        // Out-of-bounds relOffset rejected.
        let mut bad_ptr = encode_op_request(false, 0, 0, "GET /v1/health", "", "", "", &[], &[]);
        let op_slot = ZAP_HEADER_SIZE + OP_REQ_OP_ID;
        bad_ptr[op_slot..op_slot + 4].copy_from_slice(&99999u32.to_le_bytes());
        assert!(decode_op_request(&bad_ptr).is_err());
    }

    #[test]
    fn config_discovery_defaults_to_19653_with_pq_tls_dir_and_fails_closed_when_explicit() {
        let dir = tempfile::tempdir().unwrap();
        let tls_dir = dir.path().join("pq-tls");
        std::fs::create_dir_all(&tls_dir).unwrap();

        // No certs & unset HANZO_CHAIN_ZAP_LISTEN -> skipped cleanly (no plaintext fallback).
        let empty_env = HashMap::new();
        assert_eq!(
            ChainNativeZapConfig::from_map(&empty_env, Some(dir.path())).unwrap(),
            None
        );

        // Explicit HANZO_CHAIN_ZAP_LISTEN without certs -> fail closed.
        let mut explicit_no_certs = HashMap::new();
        explicit_no_certs.insert("HANZO_CHAIN_ZAP_LISTEN".into(), "127.0.0.1:19653".into());
        assert!(ChainNativeZapConfig::from_map(&explicit_no_certs, Some(dir.path())).is_err());

        // Populate certs in HANZO_PQ_TLS_DIR -> auto-enables default 0.0.0.0:19653.
        std::fs::write(tls_dir.join("tls.crt"), "dummy-cert").unwrap();
        std::fs::write(tls_dir.join("tls.key"), "dummy-key").unwrap();
        std::fs::write(tls_dir.join("ca.crt"), "dummy-ca").unwrap();

        let mut env_dir = HashMap::new();
        env_dir.insert(
            "HANZO_PQ_TLS_DIR".into(),
            tls_dir.to_string_lossy().into_owned(),
        );
        let cfg = ChainNativeZapConfig::from_map(&env_dir, Some(dir.path()))
            .unwrap()
            .expect("enabled with HANZO_PQ_TLS_DIR");
        assert_eq!(cfg.listen, "0.0.0.0:19653".parse::<SocketAddr>().unwrap());
        assert!(cfg.tls.require_client_cert);
        assert_eq!(cfg.tls.cert_path, Some(tls_dir.join("tls.crt")));
        assert_eq!(cfg.tls.key_path, Some(tls_dir.join("tls.key")));
        assert_eq!(cfg.tls.ca_path, Some(tls_dir.join("ca.crt")));

        // Explicit disable overrides present certs.
        env_dir.insert("HANZO_CHAIN_ZAP_LISTEN".into(), "off".into());
        assert_eq!(
            ChainNativeZapConfig::from_map(&env_dir, Some(dir.path())).unwrap(),
            None
        );
    }

    #[test]
    fn refuses_classical_p256_server_key_at_acceptor_build_time() {
        let mut params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = params.self_signed(&kp).unwrap();
        let p256_tls = QuasarZapTlsConfig {
            enabled: true,
            require_client_cert: true,
            cert_pem: Some(cert.pem()),
            key_pem: Some(kp.serialize_pem()),
            ca_pem: Some(cert.pem()),
            ..Default::default()
        };
        let err = build_chain_native_zap_acceptor(&p256_tls)
            .err()
            .expect("NIST P-256 server key MUST be rejected");
        assert!(
            err.contains("ML-DSA") || err.contains("forbidden"),
            "unexpected error: {err}"
        );
    }

    fn load_ca_store(ca_pem: &str) -> RootCertStore {
        let mut roots = RootCertStore::empty();
        for item in CertificateDer::pem_slice_iter(ca_pem.as_bytes()) {
            roots.add(item.unwrap()).unwrap();
        }
        roots
    }

    fn load_cert_key(cert_pem: &str, key_pem: &str) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
        let certs: Vec<_> = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
            .map(|r| r.unwrap())
            .collect();
        let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).unwrap();
        (certs, key)
    }

    #[tokio::test]
    async fn pure_pq_mtls_persistent_rpc_dispatch_and_fail_closed_rejections() {
        let pki = generate_ephemeral_pure_pq_pki("chain-native-zap-v1");
        let untrusted_pki = generate_ephemeral_pure_pq_pki("chain-native-zap-untrusted");

        // Build a real in-process `hanzo_chain::Rpc` instance (zero HTTP listener!).
        let rpc = Arc::new(hanzo_chain::Rpc::new(36963, "hanzod-test/0.6"));
        let rpc_slot = Arc::new(RwLock::new(Some(rpc)));
        let dispatch = dispatch_from_rpc_slot(rpc_slot);

        let srv_cfg = ChainNativeZapConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            tls: QuasarZapTlsConfig {
                enabled: true,
                require_client_cert: true,
                cert_pem: Some(pki.server_cert_pem.clone()),
                key_pem: Some(pki.server_key_pem.clone()),
                ca_pem: Some(pki.ca_cert_pem.clone()),
                ..Default::default()
            },
        };
        let handle = ChainNativeZapServer::serve(srv_cfg, dispatch)
            .await
            .expect("start Pure-PQ chain native ZAP server");
        let addr = handle.listen_addr();

        // 1. Valid Pure-PQ mTLS 1.3 client (ML-KEM-1024 + ML-DSA-65 client cert, zero ALPN).
        let cli_tls = QuasarZapTlsConfig {
            enabled: true,
            require_client_cert: true,
            cert_pem: Some(pki.client_cert_pem.clone()),
            key_pem: Some(pki.client_key_pem.clone()),
            ca_pem: Some(pki.ca_cert_pem.clone()),
            ..Default::default()
        };
        let connector = build_pure_pq_client_connector(&cli_tls).unwrap();
        let tcp = TcpStream::connect(addr).await.unwrap();
        let mut tls_stream = connector
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .expect("Pure-PQ ML-KEM-1024 + ML-DSA-65 mTLS handshake must succeed");

        let (_, conn) = tls_stream.get_ref();
        assert_eq!(conn.protocol_version(), Some(ProtocolVersion::TLSv1_3));
        assert_eq!(
            conn.negotiated_key_exchange_group().unwrap().name(),
            NamedGroup::MLKEM1024
        );
        assert_eq!(conn.alpn_protocol(), None, "native PQ ZAP must not negotiate HTTP ALPN");

        // Send multiple requests over ONE persistent pooled TLS connection.
        let mut wbuf = Vec::new();
        let mut rbuf = Vec::new();

        // 1a. GET /v1/health
        let req1 = encode_op_request(false, 0, 0, "GET /v1/health", "hanzo", "", "", &[], &[]);
        write_zap_frame(&mut tls_stream, &mut wbuf, &req1).await.unwrap();
        assert!(read_zap_frame(&mut tls_stream, &mut rbuf).await.unwrap());
        let resp1 = decode_op_response(&rbuf).unwrap();
        assert_eq!(resp1.status, 200);
        assert_eq!(resp1.headers().unwrap(), vec![("Content-Type", "application/json")]);
        let body1: Value = serde_json::from_slice(resp1.payload).unwrap();
        assert_eq!(body1["healthy"], json!(true));

        // 1b. GET /v1/chains (reusing same TLS connection)
        let req2 = encode_op_request(false, 0, 0, "GET /v1/chains", "hanzo", "", "", &[], &[]);
        write_zap_frame(&mut tls_stream, &mut wbuf, &req2).await.unwrap();
        assert!(read_zap_frame(&mut tls_stream, &mut rbuf).await.unwrap());
        let resp2 = decode_op_response(&rbuf).unwrap();
        assert_eq!(resp2.status, 200);
        let body2: Value = serde_json::from_slice(resp2.payload).unwrap();
        assert_eq!(body2["networkId"], json!(36963));

        // 1c. POST /v1/info JSON-RPC info.getNodeVersion (in-process Rpc::dispatch)
        let rpc_req = br#"{"jsonrpc":"2.0","id":7,"method":"info.getNodeVersion","params":[]}"#;
        let req3 = encode_op_request(
            false,
            0,
            0,
            "POST /v1/info",
            "hanzo",
            "",
            "",
            &[("Content-Type", "application/json")],
            rpc_req,
        );
        write_zap_frame(&mut tls_stream, &mut wbuf, &req3).await.unwrap();
        assert!(read_zap_frame(&mut tls_stream, &mut rbuf).await.unwrap());
        let resp3 = decode_op_response(&rbuf).unwrap();
        assert_eq!(resp3.status, 200);
        let body3: Value = serde_json::from_slice(resp3.payload).unwrap();
        assert_eq!(body3["id"], json!(7));
        assert_eq!(body3["result"]["version"], json!("hanzod-test/0.6"));

        // 1d. GET on POST-only /v1/chain/C/rpc -> 405
        let req4 = encode_op_request(false, 0, 0, "GET /v1/chain/C/rpc", "", "", "", &[], &[]);
        write_zap_frame(&mut tls_stream, &mut wbuf, &req4).await.unwrap();
        assert!(read_zap_frame(&mut tls_stream, &mut rbuf).await.unwrap());
        let resp4 = decode_op_response(&rbuf).unwrap();
        assert_eq!(resp4.status, 405);

        // 1e. GET / with Host: explore.hanzo.ai -> SSR HTML explorer with zero JS over Pure-PQ ZAP
        let req5 = encode_op_request(
            false,
            0,
            0,
            "GET /",
            "hanzo",
            "",
            "",
            &[("Host", "explore.hanzo.ai")],
            &[],
        );
        write_zap_frame(&mut tls_stream, &mut wbuf, &req5).await.unwrap();
        assert!(read_zap_frame(&mut tls_stream, &mut rbuf).await.unwrap());
        let resp5 = decode_op_response(&rbuf).unwrap();
        assert_eq!(resp5.status, 200);
        let resp5_hdrs = resp5.headers().unwrap();
        assert!(resp5_hdrs.contains(&("Content-Type", "text/html; charset=utf-8")));
        assert!(resp5_hdrs.contains(&("X-Content-Type-Options", "nosniff")));
        let html5 = String::from_utf8(resp5.payload.to_vec()).unwrap();
        assert!(html5.contains("Hanzo Explorer"));
        assert!(!html5.to_ascii_lowercase().contains("<script"));
        assert!(!html5.to_ascii_lowercase().contains("lux"));

        // 1f. GET /v1/explore/chains with Host: explore.lux.network -> JSON brand-scoped list
        let req6 = encode_op_request(
            false,
            0,
            0,
            "GET /v1/explore/chains",
            "lux",
            "",
            "",
            &[("Host", "explore.lux.network")],
            &[],
        );
        write_zap_frame(&mut tls_stream, &mut wbuf, &req6).await.unwrap();
        assert!(read_zap_frame(&mut tls_stream, &mut rbuf).await.unwrap());
        let resp6 = decode_op_response(&rbuf).unwrap();
        assert_eq!(resp6.status, 200);
        assert_eq!(resp6.headers().unwrap(), vec![("Content-Type", "application/json")]);
        let body6: Value = serde_json::from_slice(resp6.payload).unwrap();
        assert_eq!(body6["brand"], json!("lux"));

        // Close persistent connection cleanly.
        drop(tls_stream);
        assert_eq!(handle.requests_served(), 6);

        // 2. Negative: NIST P-256 (SECP256R1), classical X25519, and hybrid X25519MLKEM768
        //    MUST ALL BE REJECTED fail-closed!
        let (cli_certs, cli_key) = load_cert_key(&pki.client_cert_pem, &pki.client_key_pem);
        for (label, kx_group) in [
            ("SECP256R1 (NIST P-256)", rustls::crypto::aws_lc_rs::kx_group::SECP256R1),
            ("X25519", rustls::crypto::aws_lc_rs::kx_group::X25519),
            ("X25519MLKEM768", rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768),
        ] {
            let provider = Arc::new(CryptoProvider {
                kx_groups: vec![kx_group],
                ..rustls::crypto::aws_lc_rs::default_provider()
            });
            let ccfg = rustls::ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(load_ca_store(&pki.ca_cert_pem))
                .with_client_auth_cert(cli_certs.clone(), cli_key.clone_key())
                .unwrap();
            let bad_conn = tokio_rustls::TlsConnector::from(Arc::new(ccfg));
            let tcp = TcpStream::connect(addr).await.unwrap();
            assert!(
                bad_conn
                    .connect(ServerName::try_from("localhost").unwrap(), tcp)
                    .await
                    .is_err(),
                "server MUST reject non-ML-KEM-1024 client offering {label}"
            );
        }

        // 3. Negative: Unauthenticated client (offers ML-KEM-1024, NO client cert) MUST fail!
        let no_auth_tls = QuasarZapTlsConfig {
            enabled: true,
            require_client_cert: false,
            ca_pem: Some(pki.ca_cert_pem.clone()),
            ..Default::default()
        };
        let no_auth_connector = build_pure_pq_client_connector(&no_auth_tls).unwrap();
        let tcp = TcpStream::connect(addr).await.unwrap();
        let unauth_res: Result<(), String> = async {
            let mut s = no_auth_connector
                .connect(ServerName::try_from("localhost").unwrap(), tcp)
                .await
                .map_err(|e| e.to_string())?;
            let req = encode_op_request(false, 0, 0, "GET /v1/health", "", "", "", &[], &[]);
            let mut wb = Vec::new();
            let mut rb = Vec::new();
            write_zap_frame(&mut s, &mut wb, &req).await?;
            let ok = read_zap_frame(&mut s, &mut rb).await?;
            if ok {
                Ok(())
            } else {
                Err("closed by server".into())
            }
        }
        .await;
        assert!(
            unauth_res.is_err(),
            "unauthenticated client without mTLS client cert MUST be rejected"
        );

        // 4. Negative: ML-DSA-65 client cert signed by an UNTRUSTED CA MUST fail!
        let wrong_ca_tls = QuasarZapTlsConfig {
            enabled: true,
            require_client_cert: true,
            cert_pem: Some(untrusted_pki.client_cert_pem.clone()),
            key_pem: Some(untrusted_pki.client_key_pem.clone()),
            ca_pem: Some(pki.ca_cert_pem.clone()),
            ..Default::default()
        };
        let wrong_ca_connector = build_pure_pq_client_connector(&wrong_ca_tls).unwrap();
        let tcp = TcpStream::connect(addr).await.unwrap();
        let untrusted_res: Result<(), String> = async {
            let mut s = wrong_ca_connector
                .connect(ServerName::try_from("localhost").unwrap(), tcp)
                .await
                .map_err(|e| e.to_string())?;
            let req = encode_op_request(false, 0, 0, "GET /v1/health", "", "", "", &[], &[]);
            let mut wb = Vec::new();
            let mut rb = Vec::new();
            write_zap_frame(&mut s, &mut wb, &req).await?;
            let ok = read_zap_frame(&mut s, &mut rb).await?;
            if ok {
                Ok(())
            } else {
                Err("closed by server".into())
            }
        }
        .await;
        assert!(
            untrusted_res.is_err(),
            "client with cert from untrusted CA MUST be rejected"
        );

        handle.stop();
    }

    #[tokio::test]
    async fn zap_dispatch_supports_canonical_and_cross_node_native_chain_rpcs() {
        let qchain = Arc::new(hanzo_chain::QChainVm::new_in_memory([0u8; 32]));
        let committee = Arc::new(|| hanzo_chain::MpcCommitteeSnapshot {
            epoch: 1,
            threshold: 2,
            members: Vec::new(),
        });
        let suite = hanzo_chain::NativeChainSuite::new_in_memory(qchain, committee);
        let rpc = suite.register_on_rpc(hanzo_chain::Rpc::new(
            36963,
            "hanzod/zap-native-conformance",
        ));

        let rpc_slot = Arc::new(RwLock::new(Some(Arc::new(rpc))));
        let dispatch = dispatch_from_rpc_slot(rpc_slot);

        let probes = [
            ("POST /v1/chain/Q/rpc", "qvm.getStatus", "Q"),
            ("POST /v1/chain/Q/rpc", "quantumvm.getStatus", "Q"),
            ("POST /v1/chain/B/rpc", "bvm.getStatus", "B"),
            ("POST /v1/chain/B/rpc", "bridge_health", "B"),
            ("POST /v1/chain/M/rpc", "mvm.getStatus", "M"),
            ("POST /v1/chain/M/rpc", "threshold_getInfo", "M"),
            ("POST /v1/chain/F/rpc", "fvm.getStatus", "F"),
            ("POST /v1/chain/F/rpc", "fchain.health", "F"),
            ("POST /v1/chain/Z/rpc", "zvm.getStatus", "Z"),
            ("POST /v1/chain/Z/rpc", "zkvm.getStatus", "Z"),
            ("POST /v1/chain/A/rpc", "avm.getStatus", "A"),
            ("POST /v1/chain/A/rpc", "aivm.getStatus", "A"),
        ];

        for (op_id, method, expected_chain) in probes {
            let payload = serde_json::to_vec(&serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": method,
                "params": [],
            }))
            .unwrap();
            let raw_req = encode_op_request(false, 0, 0, op_id, "", "", "", &[], &payload);
            let raw_resp = dispatch_op_request_frame(&raw_req, Some(Arc::clone(&dispatch)))
                .await
                .unwrap();
            let resp = decode_op_response(&raw_resp).unwrap();
            assert_eq!(resp.status, 200, "{op_id} {method}");
            let env: serde_json::Value = serde_json::from_slice(resp.payload).unwrap();
            assert!(env.get("error").is_none(), "{op_id} {method}: {env}");
            assert_eq!(env["result"]["chain"], expected_chain, "{op_id} {method}");
            assert_eq!(env["result"]["status"], "healthy", "{op_id} {method}");
            assert!(env["result"]["height"].is_u64(), "{op_id} {method}");
            assert!(
                env["result"]["tip"]
                    .as_str()
                    .is_some_and(|s| s.starts_with("0x")),
                "{op_id} {method}"
            );
        }
    }
}

// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Native Pure-PQ mTLS 1.3 `zap-stream/1` Chain RPC Ingress Listener (`:19631`).
//!
//! Enables `hanzo-ingress` to dial `zap+pq://{dgx,evo,van}.zt:19631` instead of
//! plaintext internal `http://{dgx,evo,van}.zt:19630`.
//!
//! Wire protocol is byte-for-byte identical to:
//! - `hanzoai/ingress` (`pkg/server/service/zap_stream.go` + `zap_backend.go`),
//! - `zap-proto.io/go/transport` striped multiplexed stream framing on ALPN
//!   `"zap-stream/1"` (`[u32 LE len][u8 dir][body]`, `dirStreamOpen=3`,
//!   `dirStreamMsg=4`, `dirStreamEnd=5`),
//! - `zap-proto.io/go/rpc` Call envelope (`MsgTypeRouterBase=200`, `Method=1`,
//!   `PromiseID=streamID`, `Payload=FrameRequest`), and
//! - `zap-proto.io/http` (`FrameRequest=0x01`, `FrameResponse=0x02`, length-prefixed
//!   `u32 LE` header pairs).
//!
//! Security & transport invariants:
//! - Strict Pure-PQ TLS 1.3 (`NamedGroup::MLKEM1024` ONLY + FIPS 204 `ML-DSA-65`
//!   server & mTLS client certificates + required ALPN `"zap-stream/1"`).
//! - Classical TLS (`SECP256R1`, `X25519`), hybrid `X25519MLKEM768`, wrong/missing
//!   ALPN, unauthenticated clients, and plaintext are rejected fail-closed.
//! - Direct in-process dispatch into `hanzo_chain::Rpc::dispatch` (zero internal
//!   loopback HTTP socket).

use crate::chain_native_zap::{discover_pq_tls_bundle, ChainRpcDispatch};
use crate::ha::quasar_zap::{
    build_pure_pq_server_acceptor_with_alpn, mlkem1024_provider, QuasarZapTlsConfig,
};
use rustls::{NamedGroup, ProtocolVersion};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch, Semaphore};
use tokio_rustls::TlsAcceptor;

/// Default TCP port for the Pure-PQ `zap-stream/1` chain RPC listener.
pub const DEFAULT_CHAIN_ZAP_STREAM_PORT: u16 = 19631;

/// Default bind address when Pure-PQ mTLS certs are present.
pub const DEFAULT_CHAIN_ZAP_STREAM_LISTEN: &str = "0.0.0.0:19631";

/// Required TLS ALPN token matching `hanzo-ingress` `ZapStreamALPN`.
pub const ZAP_STREAM_ALPN: &[u8] = b"zap-stream/1";

/// RPC stream method ordinal carrying `zap-proto.io/http` frames (`zapStreamMethodHTTP = 1`).
pub const ZAP_STREAM_METHOD_HTTP: u32 = 1;

/// ZAP binary message magic (`"ZAP\0"`).
pub const ZAP_MAGIC: [u8; 4] = *b"ZAP\0";

/// ZAP binary message header length in bytes.
pub const ZAP_HEADER_SIZE: usize = 16;

/// Supported ZAP wire format versions (`zap-proto.io/http` emits v1; `rpc` emits v2; both accepted).
pub const ZAP_VERSION_1: u16 = 1;
pub const ZAP_VERSION_2: u16 = 2;

/// `zap-proto.io/go/rpc` router message-type slot (`flags >> 8`).
pub const MSG_TYPE_ROUTER_BASE: u16 = 200;

/// `zap-proto.io/go/transport` frame direction tags.
pub const DIR_REQUEST: u8 = 1;
pub const DIR_RESPONSE: u8 = 2;
pub const DIR_STREAM_OPEN: u8 = 3;
pub const DIR_STREAM_MSG: u8 = 4;
pub const DIR_STREAM_END: u8 = 5;

/// `zap-proto.io/http` frame type IDs (`flags >> 8`).
pub const FRAME_REQUEST: u16 = 0x01;
pub const FRAME_RESPONSE: u16 = 0x02;
pub const FRAME_RESPONSE_HEAD: u16 = 0x03;
pub const FRAME_DATA: u16 = 0x04;
pub const FRAME_END: u16 = 0x05;

/// Fallback protocol label matching `zap-proto.io/http` `defaultProto`.
pub const DEFAULT_HTTP_PROTO: &str = "ZAP-HTTP/1.0";

/// Maximum frame length (64 MiB, matching `transport.maxFrame` and `zaphttp.MaxFrameSize`).
pub const MAX_FRAME_SIZE: usize = 64 << 20;

/// Maximum concurrent client TLS connections accepted on `:19631`.
const MAX_CONCURRENT_CONNS: usize = 512;

/// Maximum concurrent in-flight multiplexed streams per TLS lane (`transport.maxInFlight`).
const MAX_IN_FLIGHT_STREAMS: usize = 256;

/// Outbound coalesced frame channel capacity per TLS lane.
const OUTBOUND_QUEUE_CAP: usize = 256;

/// Idle read timeout for persistent striped mux lanes.
const IDLE_READ_TIMEOUT: Duration = Duration::from_secs(300);

/// TLS handshake timeout for new connections.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

// Fixed offsets for `zap-proto.io/go/rpc` Call root object (28 bytes).
const RPC_REQ_METHOD: usize = 0; // u32 LE (4)
const RPC_REQ_PROMISE_ID: usize = 4; // u32 LE (4)
const RPC_REQ_TARGET: usize = 8; // u32 LE (4)
const RPC_REQ_CAP: usize = 12; // bytes  (8: relOffset u32 + len u32)
const RPC_REQ_PAYLOAD: usize = 20; // bytes  (8: relOffset u32 + len u32)
const RPC_REQ_FIXED_SIZE: usize = 28;

// Fixed offsets for `zap-proto.io/http` Request root object (48 bytes).
const HTTP_REQ_METHOD: usize = 0; // text  (8)
const HTTP_REQ_TARGET: usize = 8; // text  (8)
const HTTP_REQ_PROTO: usize = 16; // text  (8)
const HTTP_REQ_HEADERS: usize = 24; // bytes (8)
const HTTP_REQ_BODY: usize = 32; // bytes (8)
const HTTP_REQ_TRAILER: usize = 40; // bytes (8)
const HTTP_REQ_SLOT_SIZE: usize = 48;

// Fixed offsets for `zap-proto.io/http` Response root object (48 bytes).
const HTTP_RESP_STATUS: usize = 0; // u16 LE (2, padded to 8)
const HTTP_RESP_REASON: usize = 8; // text   (8)
const HTTP_RESP_PROTO: usize = 16; // text   (8)
const HTTP_RESP_HEADERS: usize = 24; // bytes  (8)
const HTTP_RESP_BODY: usize = 32; // bytes  (8)
const HTTP_RESP_TRAILER: usize = 40; // bytes  (8)
const HTTP_RESP_SLOT_SIZE: usize = 48;

// ── Shared ZAP v1/v2 Frame Helpers ──────────────────────────────────────────────

fn parse_zap_envelope(raw: &[u8]) -> Result<(u16, usize, usize), String> {
    if raw.len() < ZAP_HEADER_SIZE {
        return Err(format!(
            "zap-stream: buffer too small ({} < {ZAP_HEADER_SIZE})",
            raw.len()
        ));
    }
    if raw[0..4] != ZAP_MAGIC {
        return Err("zap-stream: invalid magic bytes".into());
    }
    let version = u16::from_le_bytes([raw[4], raw[5]]);
    if version != ZAP_VERSION_1 && version != ZAP_VERSION_2 {
        return Err(format!("zap-stream: unsupported version {version}"));
    }
    let flags = u16::from_le_bytes([raw[6], raw[7]]);
    let root = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]) as usize;
    let size = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]) as usize;
    if size < ZAP_HEADER_SIZE || size > raw.len() {
        return Err(format!(
            "zap-stream: invalid declared size {size} for buffer len {}",
            raw.len()
        ));
    }
    if root < ZAP_HEADER_SIZE || root > size {
        return Err(format!(
            "zap-stream: root offset {root} out of bounds (size={size})"
        ));
    }
    Ok((flags >> 8, root, size))
}

#[inline]
fn read_u16_at(frame: &[u8], size: usize, root: usize, field_off: usize) -> Result<u16, String> {
    let pos = root
        .checked_add(field_off)
        .ok_or_else(|| "zap-stream: u16 field offset overflow".to_string())?;
    let end = pos
        .checked_add(2)
        .ok_or_else(|| "zap-stream: u16 field end overflow".to_string())?;
    if end > size {
        return Err(format!("zap-stream: u16 field at {field_off} out of bounds"));
    }
    Ok(u16::from_le_bytes([frame[pos], frame[pos + 1]]))
}

#[inline]
fn read_u32_at(frame: &[u8], size: usize, root: usize, field_off: usize) -> Result<u32, String> {
    let pos = root
        .checked_add(field_off)
        .ok_or_else(|| "zap-stream: u32 field offset overflow".to_string())?;
    let end = pos
        .checked_add(4)
        .ok_or_else(|| "zap-stream: u32 field end overflow".to_string())?;
    if end > size {
        return Err(format!("zap-stream: u32 field at {field_off} out of bounds"));
    }
    Ok(u32::from_le_bytes([
        frame[pos],
        frame[pos + 1],
        frame[pos + 2],
        frame[pos + 3],
    ]))
}

#[inline]
fn read_var_bytes<'a>(
    frame: &'a [u8],
    size: usize,
    root: usize,
    field_off: usize,
) -> Result<&'a [u8], String> {
    let slot = root
        .checked_add(field_off)
        .ok_or_else(|| "zap-stream: var slot offset overflow".to_string())?;
    let slot_end = slot
        .checked_add(8)
        .ok_or_else(|| "zap-stream: var slot end overflow".to_string())?;
    if slot_end > size {
        return Err(format!("zap-stream: var slot at {field_off} out of bounds"));
    }
    let rel = u32::from_le_bytes([
        frame[slot],
        frame[slot + 1],
        frame[slot + 2],
        frame[slot + 3],
    ]) as usize;
    if rel == 0 {
        return Ok(&[]);
    }
    let len = u32::from_le_bytes([
        frame[slot + 4],
        frame[slot + 5],
        frame[slot + 6],
        frame[slot + 7],
    ]) as usize;
    let abs = slot
        .checked_add(rel)
        .ok_or_else(|| "zap-stream: var pointer overflow".to_string())?;
    if abs < ZAP_HEADER_SIZE {
        return Err("zap-stream: var target aliases wire header".into());
    }
    let end = abs
        .checked_add(len)
        .ok_or_else(|| "zap-stream: var slice end overflow".to_string())?;
    if end > size {
        return Err(format!(
            "zap-stream: var slice {abs}..{end} exceeds message size {size}"
        ));
    }
    Ok(&frame[abs..end])
}

#[inline]
fn read_var_text<'a>(
    frame: &'a [u8],
    size: usize,
    root: usize,
    field_off: usize,
) -> Result<&'a str, String> {
    let bytes = read_var_bytes(frame, size, root, field_off)?;
    if bytes.is_empty() {
        return Ok("");
    }
    std::str::from_utf8(bytes).map_err(|e| format!("zap-stream: invalid utf-8 text field: {e}"))
}

#[inline]
fn patch_var_slot(buf: &mut [u8], root: usize, field_off: usize, data_start: usize) {
    let n = buf.len() - data_start;
    if n == 0 {
        return;
    }
    let slot = root + field_off;
    let rel = (data_start - slot) as u32;
    buf[slot..slot + 4].copy_from_slice(&rel.to_le_bytes());
    buf[slot + 4..slot + 8].copy_from_slice(&(n as u32).to_le_bytes());
}

#[inline]
fn put_var_bytes(buf: &mut Vec<u8>, root: usize, field_off: usize, data: &[u8]) {
    if data.is_empty() {
        return;
    }
    let start = buf.len();
    buf.extend_from_slice(data);
    patch_var_slot(buf, root, field_off, start);
}

#[inline]
fn write_zap_header(buf: &mut [u8], version: u16, msg_type: u16, root: usize) {
    buf[0..4].copy_from_slice(&ZAP_MAGIC);
    buf[4..6].copy_from_slice(&version.to_le_bytes());
    buf[6..8].copy_from_slice(&(msg_type << 8).to_le_bytes());
    buf[8..12].copy_from_slice(&(root as u32).to_le_bytes());
    buf[12..16].copy_from_slice(&(buf.len() as u32).to_le_bytes());
}

// ── `zap-proto.io/go/rpc` Call Envelope Codec (`dirStreamOpen`) ─────────────────

/// Zero-copy view of a `zap-proto.io/go/rpc` `Call` envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RpcCallView<'a> {
    pub method: u32,
    pub promise_id: u32,
    pub target: u32,
    pub cap: &'a [u8],
    pub payload: &'a [u8],
}

/// Decodes a `zap-proto.io/go/rpc` Call envelope (`rpc.ParseRequest`).
pub fn decode_rpc_call(raw: &[u8]) -> Result<RpcCallView<'_>, String> {
    let (msg_type, root, size) = parse_zap_envelope(raw)?;
    if msg_type != MSG_TYPE_ROUTER_BASE {
        return Err(format!(
            "zap-stream: expected rpc MsgTypeRouterBase ({MSG_TYPE_ROUTER_BASE}), got {msg_type}"
        ));
    }
    if root.saturating_add(RPC_REQ_FIXED_SIZE) > size {
        return Err("zap-stream: truncated rpc Call root object".into());
    }
    Ok(RpcCallView {
        method: read_u32_at(raw, size, root, RPC_REQ_METHOD)?,
        promise_id: read_u32_at(raw, size, root, RPC_REQ_PROMISE_ID)?,
        target: read_u32_at(raw, size, root, RPC_REQ_TARGET)?,
        cap: read_var_bytes(raw, size, root, RPC_REQ_CAP)?,
        payload: read_var_bytes(raw, size, root, RPC_REQ_PAYLOAD)?,
    })
}

/// Encodes a `zap-proto.io/go/rpc` Call envelope byte-for-byte identically to `rpc.BuildRequest`.
pub fn encode_rpc_call(
    method: u32,
    promise_id: u32,
    target: u32,
    cap: &[u8],
    payload: &[u8],
) -> Vec<u8> {
    let root = ZAP_HEADER_SIZE;
    let fixed_end = root + RPC_REQ_FIXED_SIZE;
    let mut buf = Vec::with_capacity(fixed_end + cap.len() + payload.len());
    buf.resize(fixed_end, 0);
    buf[root + RPC_REQ_METHOD..root + RPC_REQ_METHOD + 4].copy_from_slice(&method.to_le_bytes());
    buf[root + RPC_REQ_PROMISE_ID..root + RPC_REQ_PROMISE_ID + 4]
        .copy_from_slice(&promise_id.to_le_bytes());
    buf[root + RPC_REQ_TARGET..root + RPC_REQ_TARGET + 4].copy_from_slice(&target.to_le_bytes());
    put_var_bytes(&mut buf, root, RPC_REQ_CAP, cap);
    put_var_bytes(&mut buf, root, RPC_REQ_PAYLOAD, payload);
    write_zap_header(&mut buf, ZAP_VERSION_2, MSG_TYPE_ROUTER_BASE, root);
    buf
}

// ── `zap-proto.io/http` Binary Wire Codec (`FrameRequest` / `FrameResponse`) ────

fn is_frame_owned_header(key: &str) -> bool {
    key.eq_ignore_ascii_case("Content-Length") || key.eq_ignore_ascii_case("Trailer")
}

/// Encodes HTTP headers/trailers into the `zap-proto.io/http` length-prefixed pair block:
/// `[u32 LE count][u32 LE klen][key][u32 LE vlen][val]...`.
///
/// Empty pairs write nothing, leaving a null `{0, 0}` slot (byte-identical to `emitHeaders`).
pub fn encode_http_headers(dst: &mut Vec<u8>, pairs: &[(&str, &str)], skip_frame_owned: bool) {
    let count = pairs
        .iter()
        .filter(|(k, _)| !skip_frame_owned || !is_frame_owned_header(k))
        .count();
    if count == 0 {
        return;
    }
    dst.extend_from_slice(&(count as u32).to_le_bytes());
    for &(k, v) in pairs {
        if skip_frame_owned && is_frame_owned_header(k) {
            continue;
        }
        let kb = k.as_bytes();
        let vb = v.as_bytes();
        dst.extend_from_slice(&(kb.len() as u32).to_le_bytes());
        dst.extend_from_slice(kb);
        dst.extend_from_slice(&(vb.len() as u32).to_le_bytes());
        dst.extend_from_slice(vb);
    }
}

/// Zero-copy decoder matching `zap-proto.io/http` `forEachHeader`.
pub fn decode_http_headers(raw: &[u8]) -> Result<Vec<(&str, &str)>, String> {
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    if raw.len() < 4 {
        return Err("zap-http: truncated header block".into());
    }
    let count = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
    let mut off = 4usize;
    let mut out = Vec::with_capacity(count.min(64));
    for _ in 0..count {
        if off.checked_add(4).is_none_or(|e| e > raw.len()) {
            return Err("zap-http: truncated header key length".into());
        }
        let kl = u32::from_le_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]]) as usize;
        off += 4;
        let k_end = off
            .checked_add(kl)
            .filter(|&e| e <= raw.len())
            .ok_or_else(|| "zap-http: truncated header key".to_string())?;
        let key = std::str::from_utf8(&raw[off..k_end])
            .map_err(|e| format!("zap-http: non-utf8 header key: {e}"))?;
        off = k_end;

        if off.checked_add(4).is_none_or(|e| e > raw.len()) {
            return Err("zap-http: truncated header value length".into());
        }
        let vl = u32::from_le_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]]) as usize;
        off += 4;
        let v_end = off
            .checked_add(vl)
            .filter(|&e| e <= raw.len())
            .ok_or_else(|| "zap-http: truncated header value".to_string())?;
        let val = std::str::from_utf8(&raw[off..v_end])
            .map_err(|e| format!("zap-http: non-utf8 header value: {e}"))?;
        off = v_end;

        out.push((key, val));
    }
    Ok(out)
}

/// Zero-copy view of a decoded `zap-proto.io/http` `FrameRequest (0x01)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZapHttpRequestView<'a> {
    pub method: &'a str,
    pub target: &'a str,
    pub proto: &'a str,
    pub headers_raw: &'a [u8],
    pub body: &'a [u8],
    pub trailer_raw: &'a [u8],
}

impl<'a> ZapHttpRequestView<'a> {
    pub fn headers(&self) -> Result<Vec<(&'a str, &'a str)>, String> {
        decode_http_headers(self.headers_raw)
    }

    pub fn trailers(&self) -> Result<Vec<(&'a str, &'a str)>, String> {
        decode_http_headers(self.trailer_raw)
    }
}

/// Zero-copy view of a decoded `zap-proto.io/http` `FrameResponse (0x02)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZapHttpResponseView<'a> {
    pub status: u16,
    pub reason: &'a str,
    pub proto: &'a str,
    pub headers_raw: &'a [u8],
    pub body: &'a [u8],
    pub trailer_raw: &'a [u8],
}

impl<'a> ZapHttpResponseView<'a> {
    pub fn headers(&self) -> Result<Vec<(&'a str, &'a str)>, String> {
        decode_http_headers(self.headers_raw)
    }

    pub fn trailers(&self) -> Result<Vec<(&'a str, &'a str)>, String> {
        decode_http_headers(self.trailer_raw)
    }
}

/// Decodes a `zap-proto.io/http` `FrameRequest (0x01)` zero-copy.
pub fn decode_http_request(frame: &[u8]) -> Result<ZapHttpRequestView<'_>, String> {
    let (ft, root, size) = parse_zap_envelope(frame)?;
    if ft != FRAME_REQUEST {
        return Err(format!(
            "zap-http: frame type 0x{ft:02x}, want FrameRequest (0x{FRAME_REQUEST:02x})"
        ));
    }
    if root.saturating_add(HTTP_REQ_SLOT_SIZE) > size {
        return Err("zap-http: truncated FrameRequest root object".into());
    }
    let raw_method = read_var_text(frame, size, root, HTTP_REQ_METHOD)?;
    let method = if raw_method.is_empty() {
        "GET"
    } else {
        raw_method
    };
    let target = read_var_text(frame, size, root, HTTP_REQ_TARGET)?;
    let proto = read_var_text(frame, size, root, HTTP_REQ_PROTO)?;
    let headers_raw = read_var_bytes(frame, size, root, HTTP_REQ_HEADERS)?;
    let body = read_var_bytes(frame, size, root, HTTP_REQ_BODY)?;
    let trailer_raw = read_var_bytes(frame, size, root, HTTP_REQ_TRAILER)?;
    let _ = decode_http_headers(headers_raw)?;
    let _ = decode_http_headers(trailer_raw)?;
    Ok(ZapHttpRequestView {
        method,
        target,
        proto,
        headers_raw,
        body,
        trailer_raw,
    })
}

/// Encodes a `zap-proto.io/http` `FrameRequest (0x01)` byte-for-byte identically to `AppendRequest`.
pub fn encode_http_request(
    method: &str,
    target: &str,
    proto: Option<&str>,
    headers: &[(&str, &str)],
    body: &[u8],
    trailers: &[(&str, &str)],
) -> Vec<u8> {
    let method = if method.is_empty() { "GET" } else { method };
    let proto = proto.filter(|p| !p.is_empty()).unwrap_or(DEFAULT_HTTP_PROTO);
    let root = ZAP_HEADER_SIZE;
    let mut buf = Vec::with_capacity(
        root + HTTP_REQ_SLOT_SIZE + method.len() + target.len() + proto.len() + body.len() + 64,
    );
    buf.resize(root + HTTP_REQ_SLOT_SIZE, 0);

    put_var_bytes(&mut buf, root, HTTP_REQ_METHOD, method.as_bytes());
    put_var_bytes(&mut buf, root, HTTP_REQ_TARGET, target.as_bytes());
    put_var_bytes(&mut buf, root, HTTP_REQ_PROTO, proto.as_bytes());

    let h_start = buf.len();
    encode_http_headers(&mut buf, headers, true);
    patch_var_slot(&mut buf, root, HTTP_REQ_HEADERS, h_start);

    put_var_bytes(&mut buf, root, HTTP_REQ_BODY, body);

    let t_start = buf.len();
    encode_http_headers(&mut buf, trailers, false);
    patch_var_slot(&mut buf, root, HTTP_REQ_TRAILER, t_start);

    write_zap_header(&mut buf, ZAP_VERSION_1, FRAME_REQUEST, root);
    buf
}

/// Standard HTTP status reason phrase matching Go's `fasthttp.StatusMessage`.
pub fn http_reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        413 => "Request Entity Too Large",
        415 => "Unsupported Media Type",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Unknown Status Code",
    }
}

/// Encodes a `zap-proto.io/http` `FrameResponse (0x02)` directly into `buf` (cleared first),
/// byte-for-byte identically to `zap-proto.io/http` `AppendResponse`.
pub fn encode_http_response_into(
    buf: &mut Vec<u8>,
    status: u16,
    reason: Option<&str>,
    proto: Option<&str>,
    headers: &[(&str, &str)],
    body: &[u8],
    trailers: &[(&str, &str)],
) {
    let status = if status == 0 { 200 } else { status };
    let reason = reason
        .filter(|r| !r.is_empty())
        .unwrap_or_else(|| http_reason_phrase(status));
    let proto = proto
        .filter(|p| !p.is_empty())
        .unwrap_or(DEFAULT_HTTP_PROTO);

    let root = ZAP_HEADER_SIZE;
    buf.clear();
    buf.reserve(root + HTTP_RESP_SLOT_SIZE + reason.len() + proto.len() + body.len() + 64);
    buf.resize(root + HTTP_RESP_SLOT_SIZE, 0);

    buf[root + HTTP_RESP_STATUS..root + HTTP_RESP_STATUS + 2]
        .copy_from_slice(&status.to_le_bytes());

    put_var_bytes(buf, root, HTTP_RESP_REASON, reason.as_bytes());
    put_var_bytes(buf, root, HTTP_RESP_PROTO, proto.as_bytes());

    let h_start = buf.len();
    encode_http_headers(buf, headers, true);
    patch_var_slot(buf, root, HTTP_RESP_HEADERS, h_start);

    put_var_bytes(buf, root, HTTP_RESP_BODY, body);

    let t_start = buf.len();
    encode_http_headers(buf, trailers, false);
    patch_var_slot(buf, root, HTTP_RESP_TRAILER, t_start);

    write_zap_header(buf, ZAP_VERSION_1, FRAME_RESPONSE, root);
}

/// Convenience allocator around [`encode_http_response_into`].
pub fn encode_http_response(
    status: u16,
    reason: Option<&str>,
    proto: Option<&str>,
    headers: &[(&str, &str)],
    body: &[u8],
    trailers: &[(&str, &str)],
) -> Vec<u8> {
    let mut out = Vec::new();
    encode_http_response_into(&mut out, status, reason, proto, headers, body, trailers);
    out
}

/// Decodes a `zap-proto.io/http` `FrameResponse (0x02)` zero-copy.
pub fn decode_http_response(frame: &[u8]) -> Result<ZapHttpResponseView<'_>, String> {
    let (ft, root, size) = parse_zap_envelope(frame)?;
    if ft != FRAME_RESPONSE {
        return Err(format!(
            "zap-http: frame type 0x{ft:02x}, want FrameResponse (0x{FRAME_RESPONSE:02x})"
        ));
    }
    if root.saturating_add(HTTP_RESP_SLOT_SIZE) > size {
        return Err("zap-http: truncated FrameResponse root object".into());
    }
    let status = read_u16_at(frame, size, root, HTTP_RESP_STATUS)?;
    let reason = read_var_text(frame, size, root, HTTP_RESP_REASON)?;
    let proto = read_var_text(frame, size, root, HTTP_RESP_PROTO)?;
    let headers_raw = read_var_bytes(frame, size, root, HTTP_RESP_HEADERS)?;
    let body = read_var_bytes(frame, size, root, HTTP_RESP_BODY)?;
    let trailer_raw = read_var_bytes(frame, size, root, HTTP_RESP_TRAILER)?;
    let _ = decode_http_headers(headers_raw)?;
    let _ = decode_http_headers(trailer_raw)?;
    Ok(ZapHttpResponseView {
        status,
        reason,
        proto,
        headers_raw,
        body,
        trailer_raw,
    })
}

// ── `zap-proto.io/go/transport` Stream Wire Framing ─────────────────────────────

/// Reads one `[u32 LE len][u8 dir][body]` transport frame into `buf`.
///
/// Returns `Ok(None)` on clean EOF at the frame boundary, or `Ok(Some(dir))` with
/// `buf` filled with the `len - 1` body bytes.
pub async fn read_transport_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
) -> Result<Option<u8>, String> {
    let mut hdr = [0u8; 5];
    match reader.read_exact(&mut hdr[..1]).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(format!("zap-stream: read frame header: {e}")),
    }
    reader
        .read_exact(&mut hdr[1..])
        .await
        .map_err(|e| format!("zap-stream: truncated frame header: {e}"))?;

    let frame_len = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
    if !(1..=MAX_FRAME_SIZE).contains(&frame_len) {
        return Err(format!(
            "zap-stream: invalid transport frame length {frame_len}"
        ));
    }
    let dir = hdr[4];
    let body_len = frame_len - 1;
    buf.resize(body_len, 0);
    if body_len > 0 {
        reader
            .read_exact(buf)
            .await
            .map_err(|e| format!("zap-stream: short frame body ({body_len} bytes): {e}"))?;
    }
    Ok(Some(dir))
}

/// Appends one `[u32 LE (1+4+payload.len())][u8 dir][u32 LE stream_id][payload]` frame to `dst`.
pub fn append_stream_frame(
    dst: &mut Vec<u8>,
    dir: u8,
    stream_id: u32,
    payload: &[u8],
) -> Result<(), String> {
    let total = 1usize
        .checked_add(4)
        .and_then(|n| n.checked_add(payload.len()))
        .ok_or_else(|| "zap-stream: outbound frame length overflow".to_string())?;
    if total > MAX_FRAME_SIZE {
        return Err(format!(
            "zap-stream: outbound stream frame size {total} exceeds MAX_FRAME_SIZE"
        ));
    }
    dst.reserve(4 + total);
    dst.extend_from_slice(&(total as u32).to_le_bytes());
    dst.push(dir);
    dst.extend_from_slice(&stream_id.to_le_bytes());
    dst.extend_from_slice(payload);
    Ok(())
}

/// Encodes a client `dirStreamOpen` transport frame (`conn.OpenStream(method, init)`).
pub fn encode_stream_open_frame(
    method: u32,
    stream_id: u32,
    init: &[u8],
) -> Result<Vec<u8>, String> {
    let env = encode_rpc_call(method, stream_id, 0, &[], init);
    let total = 1usize
        .checked_add(env.len())
        .ok_or_else(|| "zap-stream: open frame length overflow".to_string())?;
    if total > MAX_FRAME_SIZE {
        return Err(format!(
            "zap-stream: open frame size {total} exceeds MAX_FRAME_SIZE"
        ));
    }
    let mut out = Vec::with_capacity(4 + total);
    out.extend_from_slice(&(total as u32).to_le_bytes());
    out.push(DIR_STREAM_OPEN);
    out.extend_from_slice(&env);
    Ok(out)
}

/// Normalizes an HTTP request-target (origin-form or absolute-form) into a path for `Rpc::dispatch`.
pub fn normalize_target_path(target: &str) -> &str {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return "/";
    }
    if trimmed.starts_with('/') {
        return trimmed;
    }
    if let Some(after_scheme) = trimmed.split_once("://").map(|(_, rest)| rest) {
        if let Some(idx) = after_scheme.find('/') {
            return &after_scheme[idx..];
        }
        return "/";
    }
    trimmed
}

// ── Configuration & Fail-Closed Pure-PQ mTLS 1.3 (`zap-stream/1`) Setup ─────────

/// Configuration for the embedded chain Pure-PQ `zap-stream/1` listener (`:19631`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainZapStreamConfig {
    pub listen: SocketAddr,
    pub tls: QuasarZapTlsConfig,
}

impl ChainZapStreamConfig {
    /// Parses `HANZO_CHAIN_ZAP_STREAM_LISTEN` and discovers Pure-PQ mTLS credentials.
    pub fn from_env() -> Result<Option<Self>, String> {
        let map: HashMap<String, String> = std::env::vars().collect();
        let home = dirs::home_dir();
        Self::from_map(&map, home.as_deref())
    }

    /// Pure parser for deterministic unit testing without mutating process env.
    ///
    /// Behaviour:
    /// - `HANZO_CHAIN_ZAP_STREAM_LISTEN=0|false|no|off|none`: explicitly disabled (`Ok(None)`).
    /// - Explicit `HANZO_CHAIN_ZAP_STREAM_LISTEN=<addr>`: binds `<addr>` and fails closed if
    ///   Pure-PQ mTLS certs are missing.
    /// - Unset `HANZO_CHAIN_ZAP_STREAM_LISTEN`: defaults to `0.0.0.0:19631` when Pure-PQ mTLS
    ///   certs are present, otherwise returns `Ok(None)` (never falls back to plaintext).
    pub fn from_map(
        env: &HashMap<String, String>,
        home: Option<&Path>,
    ) -> Result<Option<Self>, String> {
        let raw_listen = env
            .get("HANZO_CHAIN_ZAP_STREAM_LISTEN")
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
                    .map_err(|e| format!("invalid HANZO_CHAIN_ZAP_STREAM_LISTEN {v:?}: {e}"))?,
                true,
            ),
            None => (
                DEFAULT_CHAIN_ZAP_STREAM_LISTEN
                    .parse::<SocketAddr>()
                    .expect("valid default chain zap stream listen addr"),
                false,
            ),
        };

        let Some(tls) = discover_pq_tls_bundle(env, home) else {
            if explicit {
                return Err(
                    "HANZO_CHAIN_ZAP_STREAM_LISTEN requires Pure-PQ mTLS certificates (set HANZO_PQ_TLS_DIR or HANZO_HA_QUASAR_ZAP_TLS_{CERT,KEY,CA})"
                        .into(),
                );
            }
            return Ok(None);
        };

        Ok(Some(Self { listen, tls }))
    }
}

/// Builds a fail-closed Pure-PQ mTLS 1.3 `TlsAcceptor` (`ML-KEM-1024` + FIPS 204 `ML-DSA-65`,
/// ALPN `"zap-stream/1"`, NIST P-256 / X25519 / hybrid strictly forbidden).
pub fn build_chain_zap_stream_acceptor(cfg: &QuasarZapTlsConfig) -> Result<TlsAcceptor, String> {
    let provider = mlkem1024_provider();
    if provider.kx_groups.len() != 1 || provider.kx_groups[0].name() != NamedGroup::MLKEM1024 {
        return Err("chain-zap-stream: provider must offer ML-KEM-1024 exclusively".into());
    }
    if !cfg.require_client_cert {
        return Err("chain-zap-stream: Pure-PQ mTLS requires client certificate verification".into());
    }
    let mut strict = cfg.clone();
    strict.enabled = true;
    strict.require_client_cert = true;
    build_pure_pq_server_acceptor_with_alpn(&strict, &[ZAP_STREAM_ALPN])
}

fn verify_accepted_pure_pq_stream_tls(conn: &rustls::ServerConnection) -> Result<(), String> {
    if conn.protocol_version() != Some(ProtocolVersion::TLSv1_3) {
        return Err("chain-zap-stream: peer did not negotiate TLS 1.3".into());
    }
    let kx = conn
        .negotiated_key_exchange_group()
        .map(|g| g.name())
        .ok_or_else(|| "chain-zap-stream: missing negotiated key exchange group".to_string())?;
    if kx != NamedGroup::MLKEM1024 {
        return Err(format!(
            "chain-zap-stream: forbidden key exchange group {kx:?} (only ML-KEM-1024 permitted)"
        ));
    }
    if conn.alpn_protocol() != Some(ZAP_STREAM_ALPN) {
        return Err(format!(
            "chain-zap-stream: negotiated ALPN {:?}, want {:?}",
            conn.alpn_protocol().map(|b| String::from_utf8_lossy(b).into_owned()),
            String::from_utf8_lossy(ZAP_STREAM_ALPN)
        ));
    }
    if conn.peer_certificates().is_none_or(|c| c.is_empty()) {
        return Err("chain-zap-stream: missing verified mTLS client certificate".into());
    }
    Ok(())
}

// ── Multiplexed Pure-PQ `zap-stream/1` Server ───────────────────────────────────

/// Handle to a running Pure-PQ `zap-stream/1` chain RPC server.
pub struct ChainZapStreamHandle {
    listen_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    active_conns: Arc<AtomicUsize>,
    requests_served: Arc<AtomicU64>,
    bg_thread: Option<std::thread::JoinHandle<()>>,
}

impl ChainZapStreamHandle {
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

impl Drop for ChainZapStreamHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

/// Pure-PQ mTLS 1.3 `zap-stream/1` chain RPC server (`:19631`).
pub struct ChainZapStreamServer;

impl ChainZapStreamServer {
    /// Starts the Pure-PQ mTLS 1.3 `zap-stream/1` listener on the current Tokio runtime.
    pub async fn serve(
        cfg: ChainZapStreamConfig,
        dispatch: ChainRpcDispatch,
    ) -> Result<ChainZapStreamHandle, String> {
        let acceptor = build_chain_zap_stream_acceptor(&cfg.tls)?;
        let listener = TcpListener::bind(cfg.listen)
            .await
            .map_err(|e| format!("chain-zap-stream: bind {}: {e}", cfg.listen))?;
        let listen_addr = listener
            .local_addr()
            .map_err(|e| format!("chain-zap-stream: local_addr: {e}"))?;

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

        Ok(ChainZapStreamHandle {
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
        cfg: ChainZapStreamConfig,
        dispatch: ChainRpcDispatch,
        running: Arc<AtomicBool>,
    ) -> Result<ChainZapStreamHandle, String> {
        let acceptor = build_chain_zap_stream_acceptor(&cfg.tls)?;
        let std_listener = std::net::TcpListener::bind(cfg.listen)
            .map_err(|e| format!("chain-zap-stream: bind {}: {e}", cfg.listen))?;
        std_listener
            .set_nonblocking(true)
            .map_err(|e| format!("chain-zap-stream: set_nonblocking: {e}"))?;
        let listen_addr = std_listener
            .local_addr()
            .map_err(|e| format!("chain-zap-stream: local_addr: {e}"))?;

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let active_conns = Arc::new(AtomicUsize::new(0));
        let requests_served = Arc::new(AtomicU64::new(0));

        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            let _guard = rt.enter();
            let listener = TcpListener::from_std(std_listener)
                .map_err(|e| format!("chain-zap-stream: tokio listener: {e}"))?;
            rt.spawn(accept_loop(
                listener,
                acceptor,
                dispatch,
                shutdown_rx,
                Some(running),
                active_conns.clone(),
                requests_served.clone(),
            ));
            Ok(ChainZapStreamHandle {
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
                .name("chain-zap-stream".into())
                .spawn(move || {
                    let rt = match tokio::runtime::Builder::new_multi_thread()
                        .worker_threads(2)
                        .enable_all()
                        .build()
                    {
                        Ok(r) => r,
                        Err(e) => {
                            eprintln!("hanzod: chain-zap-stream tokio runtime error: {e}");
                            return;
                        }
                    };
                    rt.block_on(async move {
                        let listener = match TcpListener::from_std(std_listener) {
                            Ok(l) => l,
                            Err(e) => {
                                eprintln!("hanzod: chain-zap-stream listener error: {e}");
                                return;
                            }
                        };
                        accept_loop(listener, acceptor, dispatch, shutdown_rx, Some(running), ac, rs)
                            .await;
                    });
                })
                .map_err(|e| format!("chain-zap-stream: spawn thread: {e}"))?;
            Ok(ChainZapStreamHandle {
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

fn pack_stream_reply(stream_id: u32, status: u16, headers: &[(&str, &str)], body: &[u8]) -> Result<Vec<u8>, String> {
    let mut resp_frame = Vec::with_capacity(body.len() + 128);
    encode_http_response_into(&mut resp_frame, status, None, None, headers, body, &[]);
    let mut wire = Vec::with_capacity(9 + resp_frame.len() + 9);
    append_stream_frame(&mut wire, DIR_STREAM_MSG, stream_id, &resp_frame)?;
    append_stream_frame(&mut wire, DIR_STREAM_END, stream_id, &[])?;
    Ok(wire)
}

async fn handle_connection(
    tcp: TcpStream,
    acceptor: TlsAcceptor,
    dispatch: ChainRpcDispatch,
    mut shutdown_rx: watch::Receiver<bool>,
    requests_served: Arc<AtomicU64>,
) -> Result<(), String> {
    let tls = tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp))
        .await
        .map_err(|_| "chain-zap-stream: TLS handshake timed out".to_string())?
        .map_err(|e| format!("chain-zap-stream: TLS handshake rejected: {e}"))?;

    verify_accepted_pure_pq_stream_tls(tls.get_ref().1)?;

    let (mut reader, mut writer) = tokio::io::split(tls);
    let (write_tx, mut write_rx) = mpsc::channel::<Vec<u8>>(OUTBOUND_QUEUE_CAP);

    // Single serialized writer task: coalesced `[dirStreamMsg][dirStreamEnd]` buffers
    // flush cleanly without interleaving across concurrent multiplexed streams.
    let writer_task = tokio::spawn(async move {
        while let Some(buf) = write_rx.recv().await {
            if writer.write_all(&buf).await.is_err() {
                break;
            }
            // Opportunistically drain any already-queued frames before flushing so
            // bursts across multiplexed streams share fewer TLS/TCP flushes.
            while let Ok(more) = write_rx.try_recv() {
                if writer.write_all(&more).await.is_err() {
                    let _ = writer.shutdown().await;
                    return;
                }
            }
            if writer.flush().await.is_err() {
                break;
            }
        }
        let _ = writer.shutdown().await;
    });

    let sem = Arc::new(Semaphore::new(MAX_IN_FLIGHT_STREAMS));
    let mut rbuf = Vec::with_capacity(4096);
    let mut loop_err: Option<String> = None;

    loop {
        if *shutdown_rx.borrow() {
            break;
        }

        let dir = tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
            res = tokio::time::timeout(IDLE_READ_TIMEOUT, read_transport_frame(&mut reader, &mut rbuf)) => {
                match res {
                    Ok(Ok(Some(d))) => d,
                    Ok(Ok(None)) => break,
                    Ok(Err(e)) => {
                        loop_err = Some(e);
                        break;
                    }
                    Err(_) => break,
                }
            }
        };

        match dir {
            DIR_STREAM_OPEN => {
                let call = match decode_rpc_call(&rbuf) {
                    Ok(c) => c,
                    Err(_) => continue,
                };
                let stream_id = call.promise_id;
                if call.method != ZAP_STREAM_METHOD_HTTP {
                    let mut end_buf = Vec::with_capacity(9);
                    if append_stream_frame(&mut end_buf, DIR_STREAM_END, stream_id, &[]).is_ok() {
                        let _ = write_tx.send(end_buf).await;
                    }
                    continue;
                }

                let req = match decode_http_request(call.payload) {
                    Ok(r) => r,
                    Err(e) => {
                        let msg = format!("malformed request frame: {e}");
                        if let Ok(wire) = pack_stream_reply(
                            stream_id,
                            400,
                            &[("Content-Type", "text/plain; charset=utf-8")],
                            msg.as_bytes(),
                        ) {
                            let _ = write_tx.send(wire).await;
                        }
                        continue;
                    }
                };

                let method = req.method.to_string();
                let path = normalize_target_path(req.target).to_string();
                let body = req.body.to_vec();

                let permit = match sem.clone().acquire_owned().await {
                    Ok(p) => p,
                    Err(_) => break,
                };
                let d = dispatch.clone();
                let tx = write_tx.clone();
                let served = requests_served.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let (status, resp_body) = match tokio::task::spawn_blocking(move || {
                        d(&method, &path, &body)
                    })
                    .await
                    {
                        Ok(res) => res,
                        Err(_) => (500u16, br#"{"error":"internal dispatch error"}"#.to_vec()),
                    };

                    let headers: &[(&str, &str)] = if resp_body.is_empty() {
                        &[]
                    } else {
                        &[("Content-Type", "application/json")]
                    };
                    if let Ok(wire) = pack_stream_reply(stream_id, status, headers, &resp_body) {
                        served.fetch_add(1, Ordering::Relaxed);
                        let _ = tx.send(wire).await;
                    }
                });
            }
            // Client half-close (`CloseSend`) or trailing stream chunks on completed unary
            // streams: already drained from the socket; keep the mux lane alive.
            DIR_STREAM_MSG | DIR_STREAM_END | DIR_REQUEST | DIR_RESPONSE => {}
            _ => {}
        }
    }

    drop(write_tx);
    let _ = writer_task.await;
    match loop_err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain_native_zap::dispatch_from_rpc_slot;
    use crate::ha::quasar_zap::build_pure_pq_client_connector_with_alpn;
    use crate::ha::quasar_zap::tests::generate_ephemeral_pure_pq_pki;
    use rustls::crypto::CryptoProvider;
    use rustls::RootCertStore;
    use rustls_pki_types::pem::PemObject;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};
    use serde_json::{json, Value};
    use std::sync::RwLock;

    // Exact official golden wire bytes from `zap-proto.io/http@v0.3.14/http_test.go`.
    const GOLDEN_HTTP_REQUEST_HEX: &str = "5a4150000100000110000000cd00000030000000040000002c0000001400000038000000080000003800000041000000710000002c0000000000000000000000504f53542f76312f626c6f636b733f6865696768743d3432485454502f312e31020000000c000000436f6e74656e742d54797065100000006170706c69636174696f6e2f6a736f6e0a000000582d54726163652d4964070000006162632d3132337b226a736f6e727063223a22322e30222c226d6574686f64223a226574685f626c6f636b4e756d626572227d";
    const GOLDEN_HTTP_RESPONSE_HEX: &str = "5a41500001000002100000009c000000c8000000000000002800000002000000220000000800000022000000410000005b0000001100000000000000000000004f4b485454502f312e31020000000c000000436f6e74656e742d54797065100000006170706c69636174696f6e2f6a736f6e0a000000582d54726163652d4964070000006162632d3132337b22726573756c74223a2230783261227d";
    const GOLDEN_EMPTY_REQUEST_HEX: &str = "5a41500001000001100000005200000030000000030000002b000000070000002a000000080000000000000000000000000000000000000000000000000000004745542f6865616c7468485454502f312e31";
    const GOLDEN_TRAILER_RESPONSE_HEX: &str = "5a4150000100000210000000a0000000c8000000000000002800000002000000220000000800000022000000300000004a000000080000004a0000001e0000004f4b485454502f312e31010000000c000000436f6e74656e742d54797065180000006170706c69636174696f6e2f6f637465742d73747265616d73747265616d6564010000000a000000582d436865636b73756d080000006465616462656566";

    #[test]
    fn golden_wire_bytes_match_zap_proto_http_v0_3_14_byte_for_byte() {
        // 1. FrameRequest with headers + JSON-RPC body.
        let req_bytes = encode_http_request(
            "POST",
            "/v1/blocks?height=42",
            Some("HTTP/1.1"),
            &[
                ("Content-Type", "application/json"),
                ("X-Trace-Id", "abc-123"),
            ],
            br#"{"jsonrpc":"2.0","method":"eth_blockNumber"}"#,
            &[],
        );
        assert_eq!(
            hex::encode(&req_bytes),
            GOLDEN_HTTP_REQUEST_HEX,
            "FrameRequest must match zap-proto.io/http goldenRequest byte-for-byte"
        );
        let golden_req = hex::decode(GOLDEN_HTTP_REQUEST_HEX).unwrap();
        let req_view = decode_http_request(&golden_req).expect("decode goldenRequest");
        assert_eq!(req_view.method, "POST");
        assert_eq!(req_view.target, "/v1/blocks?height=42");
        assert_eq!(req_view.proto, "HTTP/1.1");
        assert_eq!(
            req_view.headers().unwrap(),
            vec![
                ("Content-Type", "application/json"),
                ("X-Trace-Id", "abc-123"),
            ]
        );
        assert_eq!(
            req_view.body,
            br#"{"jsonrpc":"2.0","method":"eth_blockNumber"}"#
        );
        assert!(req_view.trailers().unwrap().is_empty());

        // 2. Empty-header GET FrameRequest.
        let empty_req = encode_http_request("GET", "/health", Some("HTTP/1.1"), &[], &[], &[]);
        assert_eq!(
            hex::encode(&empty_req),
            GOLDEN_EMPTY_REQUEST_HEX,
            "Empty FrameRequest must match zap-proto.io/http goldenEmptyRequest byte-for-byte"
        );
        let empty_view = decode_http_request(&empty_req).unwrap();
        assert_eq!(empty_view.method, "GET");
        assert_eq!(empty_view.target, "/health");
        assert!(empty_view.headers().unwrap().is_empty());
        assert!(empty_view.body.is_empty());

        // 3. FrameResponse with headers + JSON body.
        let resp_bytes = encode_http_response(
            200,
            Some("OK"),
            Some("HTTP/1.1"),
            &[
                ("Content-Type", "application/json"),
                ("X-Trace-Id", "abc-123"),
            ],
            br#"{"result":"0x2a"}"#,
            &[],
        );
        assert_eq!(
            hex::encode(&resp_bytes),
            GOLDEN_HTTP_RESPONSE_HEX,
            "FrameResponse must match zap-proto.io/http goldenResponse byte-for-byte"
        );
        let golden_resp = hex::decode(GOLDEN_HTTP_RESPONSE_HEX).unwrap();
        let resp_view = decode_http_response(&golden_resp).expect("decode goldenResponse");
        assert_eq!(resp_view.status, 200);
        assert_eq!(resp_view.reason, "OK");
        assert_eq!(resp_view.proto, "HTTP/1.1");
        assert_eq!(
            resp_view.headers().unwrap(),
            vec![
                ("Content-Type", "application/json"),
                ("X-Trace-Id", "abc-123"),
            ]
        );
        assert_eq!(resp_view.body, br#"{"result":"0x2a"}"#);

        // 4. FrameResponse with trailers.
        let trailer_resp = encode_http_response(
            200,
            Some("OK"),
            Some("HTTP/1.1"),
            &[("Content-Type", "application/octet-stream")],
            b"streamed",
            &[("X-Checksum", "deadbeef")],
        );
        assert_eq!(
            hex::encode(&trailer_resp),
            GOLDEN_TRAILER_RESPONSE_HEX,
            "Trailer FrameResponse must match zap-proto.io/http goldenTrailerResponse byte-for-byte"
        );
        let trailer_view = decode_http_response(&trailer_resp).unwrap();
        assert_eq!(
            trailer_view.trailers().unwrap(),
            vec![("X-Checksum", "deadbeef")]
        );
    }

    #[test]
    fn rpc_call_envelope_and_malformed_frame_validation() {
        let http_req = encode_http_request(
            "POST",
            "/v1/chain/hanzo/rpc",
            Some("HTTP/1.1"),
            &[("Content-Type", "application/json")],
            br#"{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}"#,
            &[],
        );
        let call_env = encode_rpc_call(ZAP_STREAM_METHOD_HTTP, 42, 0, &[], &http_req);
        assert_eq!(&call_env[0..4], b"ZAP\0");
        assert_eq!(u16::from_le_bytes([call_env[4], call_env[5]]), ZAP_VERSION_2);
        assert_eq!(
            u16::from_le_bytes([call_env[6], call_env[7]]) >> 8,
            MSG_TYPE_ROUTER_BASE
        );
        let call = decode_rpc_call(&call_env).expect("decode rpc Call");
        assert_eq!(call.method, ZAP_STREAM_METHOD_HTTP);
        assert_eq!(call.promise_id, 42);
        assert_eq!(call.target, 0);
        assert!(call.cap.is_empty());
        assert_eq!(call.payload, http_req.as_slice());

        // Malformed frames rejected cleanly.
        assert!(decode_http_request(&[]).is_err());
        assert!(decode_http_request(b"GET /v1/health HTTP/1.1\r\n\r\n").is_err());
        let resp = encode_http_response(200, None, None, &[], b"{}", &[]);
        assert!(decode_http_request(&resp).is_err());
        assert!(decode_rpc_call(&resp).is_err());

        // Target path normalization covers origin-form and absolute-form URIs.
        assert_eq!(normalize_target_path("/v1/chain/hanzo/rpc"), "/v1/chain/hanzo/rpc");
        assert_eq!(
            normalize_target_path("zap+pq://dgx.zt:19631/v1/chain/hanzo/rpc?k=v"),
            "/v1/chain/hanzo/rpc?k=v"
        );
        assert_eq!(normalize_target_path("http://127.0.0.1:19630"), "/");
        assert_eq!(normalize_target_path(""), "/");
    }

    #[test]
    fn config_discovery_defaults_to_19631_and_fails_closed_when_explicit_without_certs() {
        let dir = tempfile::tempdir().unwrap();
        let tls_dir = dir.path().join("pq-tls");
        std::fs::create_dir_all(&tls_dir).unwrap();

        let empty_env = HashMap::new();
        assert_eq!(
            ChainZapStreamConfig::from_map(&empty_env, Some(dir.path())).unwrap(),
            None
        );

        let mut explicit_no_certs = HashMap::new();
        explicit_no_certs.insert(
            "HANZO_CHAIN_ZAP_STREAM_LISTEN".into(),
            "127.0.0.1:19631".into(),
        );
        assert!(ChainZapStreamConfig::from_map(&explicit_no_certs, Some(dir.path())).is_err());

        std::fs::write(tls_dir.join("tls.crt"), "dummy-cert").unwrap();
        std::fs::write(tls_dir.join("tls.key"), "dummy-key").unwrap();
        std::fs::write(tls_dir.join("ca.crt"), "dummy-ca").unwrap();

        let mut env_dir = HashMap::new();
        env_dir.insert(
            "HANZO_PQ_TLS_DIR".into(),
            tls_dir.to_string_lossy().into_owned(),
        );
        let cfg = ChainZapStreamConfig::from_map(&env_dir, Some(dir.path()))
            .unwrap()
            .expect("enabled with HANZO_PQ_TLS_DIR");
        assert_eq!(cfg.listen, "0.0.0.0:19631".parse::<SocketAddr>().unwrap());
        assert!(cfg.tls.require_client_cert);

        env_dir.insert("HANZO_CHAIN_ZAP_STREAM_LISTEN".into(), "off".into());
        assert_eq!(
            ChainZapStreamConfig::from_map(&env_dir, Some(dir.path())).unwrap(),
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
        let err = build_chain_zap_stream_acceptor(&p256_tls)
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

    fn load_cert_key(
        cert_pem: &str,
        key_pem: &str,
    ) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
        let certs: Vec<_> = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
            .map(|r| r.unwrap())
            .collect();
        let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).unwrap();
        (certs, key)
    }

    async fn read_stream_response<R: AsyncRead + Unpin>(
        stream: &mut R,
    ) -> Result<(u32, u16, Vec<u8>), String> {
        let mut buf = Vec::new();
        let dir = read_transport_frame(stream, &mut buf)
            .await?
            .ok_or_else(|| "unexpected EOF reading DIR_STREAM_MSG".to_string())?;
        if dir != DIR_STREAM_MSG {
            return Err(format!("expected DIR_STREAM_MSG (4), got {dir}"));
        }
        if buf.len() < 4 {
            return Err("short DIR_STREAM_MSG body".into());
        }
        let sid = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        let resp = decode_http_response(&buf[4..])?;
        let status = resp.status;
        let body = resp.body.to_vec();

        // Trailing DIR_STREAM_END must immediately close the server send half for this stream.
        let mut end_buf = Vec::new();
        let end_dir = read_transport_frame(stream, &mut end_buf)
            .await?
            .ok_or_else(|| "unexpected EOF reading DIR_STREAM_END".to_string())?;
        if end_dir != DIR_STREAM_END {
            return Err(format!("expected DIR_STREAM_END (5), got {end_dir}"));
        }
        if end_buf.len() < 4 {
            return Err("short DIR_STREAM_END body".into());
        }
        let end_sid = u32::from_le_bytes([end_buf[0], end_buf[1], end_buf[2], end_buf[3]]);
        if end_sid != sid {
            return Err(format!("stream id mismatch: msg={sid} end={end_sid}"));
        }
        Ok((sid, status, body))
    }

    #[tokio::test]
    async fn pure_pq_zap_stream_round_trip_multiplex_and_fail_closed_rejections() {
        let pki = generate_ephemeral_pure_pq_pki("chain-zap-stream-v1");
        let untrusted_pki = generate_ephemeral_pure_pq_pki("chain-zap-stream-untrusted");

        // Real in-process `hanzo_chain::Rpc` (zero loopback HTTP socket!), plus an inline
        // override for `POST /v1/chain/hanzo/rpc` verifying JSON-RPC `eth_chainId` -> `0x9063`.
        let rpc = Arc::new(hanzo_chain::Rpc::new(36963, "hanzod-test/0.6"));
        let rpc_slot = Arc::new(RwLock::new(Some(rpc)));
        let base_dispatch = dispatch_from_rpc_slot(rpc_slot);
        let dispatch: ChainRpcDispatch = Arc::new(move |method: &str, path: &str, body: &[u8]| {
            if method.eq_ignore_ascii_case("POST") && path == "/v1/chain/hanzo/rpc" {
                let id = serde_json::from_slice::<Value>(body)
                    .ok()
                    .and_then(|v| v.get("id").cloned())
                    .unwrap_or(json!(1));
                let out = json!({"jsonrpc": "2.0", "id": id, "result": "0x9063"});
                return (200, serde_json::to_vec(&out).unwrap());
            }
            base_dispatch(method, path, body)
        });

        let srv_cfg = ChainZapStreamConfig {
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
        let handle = ChainZapStreamServer::serve(srv_cfg, dispatch)
            .await
            .expect("start Pure-PQ chain zap-stream/1 server");
        let addr = handle.listen_addr();

        // 1. Valid Pure-PQ mTLS 1.3 client negotiating ALPN "zap-stream/1".
        let cli_tls = QuasarZapTlsConfig {
            enabled: true,
            require_client_cert: true,
            cert_pem: Some(pki.client_cert_pem.clone()),
            key_pem: Some(pki.client_key_pem.clone()),
            ca_pem: Some(pki.ca_cert_pem.clone()),
            ..Default::default()
        };
        let connector = build_pure_pq_client_connector_with_alpn(&cli_tls, &[ZAP_STREAM_ALPN])
            .expect("build Pure-PQ client connector");
        let tcp = TcpStream::connect(addr).await.unwrap();
        let mut tls_stream = connector
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .expect("Pure-PQ ML-KEM-1024 + ML-DSA-65 + zap-stream/1 handshake must succeed");

        let (_, conn) = tls_stream.get_ref();
        assert_eq!(conn.protocol_version(), Some(ProtocolVersion::TLSv1_3));
        assert_eq!(
            conn.negotiated_key_exchange_group().unwrap().name(),
            NamedGroup::MLKEM1024
        );
        assert_eq!(conn.alpn_protocol(), Some(ZAP_STREAM_ALPN));

        // 1a. GET /v1/health via zap-stream/1.
        let health_req = encode_http_request("GET", "/v1/health", Some("HTTP/1.1"), &[], &[], &[]);
        let open1 = encode_stream_open_frame(ZAP_STREAM_METHOD_HTTP, 1, &health_req).unwrap();
        tls_stream.write_all(&open1).await.unwrap();
        tls_stream.flush().await.unwrap();
        let (sid1, status1, body1) = read_stream_response(&mut tls_stream).await.unwrap();
        assert_eq!(sid1, 1);
        assert_eq!(status1, 200);
        let j1: Value = serde_json::from_slice(&body1).unwrap();
        assert_eq!(j1["healthy"], json!(true));

        // Client sends DIR_STREAM_END (matching hanzo-ingress `pump.cancel()` -> `CloseSend`)
        // and verifies the mux lane remains healthy for subsequent streams.
        let mut cli_end = Vec::new();
        append_stream_frame(&mut cli_end, DIR_STREAM_END, 1, &[]).unwrap();
        tls_stream.write_all(&cli_end).await.unwrap();
        tls_stream.flush().await.unwrap();

        // 1b. POST /v1/chain/hanzo/rpc JSON-RPC eth_chainId -> 0x9063.
        let rpc_body = br#"{"jsonrpc":"2.0","id":99,"method":"eth_chainId","params":[]}"#;
        let rpc_req = encode_http_request(
            "POST",
            "/v1/chain/hanzo/rpc",
            Some("HTTP/1.1"),
            &[("Content-Type", "application/json")],
            rpc_body,
            &[],
        );
        let open2 = encode_stream_open_frame(ZAP_STREAM_METHOD_HTTP, 2, &rpc_req).unwrap();
        tls_stream.write_all(&open2).await.unwrap();
        tls_stream.flush().await.unwrap();
        let (sid2, status2, body2) = read_stream_response(&mut tls_stream).await.unwrap();
        assert_eq!(sid2, 2);
        assert_eq!(status2, 200);
        let j2: Value = serde_json::from_slice(&body2).unwrap();
        assert_eq!(j2["id"], json!(99));
        assert_eq!(j2["result"], json!("0x9063"));

        // 1c. Pipeline two concurrent streams (stream_id 3 = POST /v1/info, stream_id 4 = GET /v1/chain/C/rpc -> 405).
        let info_req = encode_http_request(
            "POST",
            "/v1/info",
            Some("HTTP/1.1"),
            &[("Content-Type", "application/json")],
            br#"{"jsonrpc":"2.0","id":7,"method":"info.getNodeVersion","params":[]}"#,
            &[],
        );
        let bad_method_req =
            encode_http_request("GET", "/v1/chain/C/rpc", Some("HTTP/1.1"), &[], &[], &[]);
        let mut batch = encode_stream_open_frame(ZAP_STREAM_METHOD_HTTP, 3, &info_req).unwrap();
        batch.extend_from_slice(
            &encode_stream_open_frame(ZAP_STREAM_METHOD_HTTP, 4, &bad_method_req).unwrap(),
        );
        tls_stream.write_all(&batch).await.unwrap();
        tls_stream.flush().await.unwrap();

        let mut replies = HashMap::new();
        for _ in 0..2 {
            let (sid, st, b) = read_stream_response(&mut tls_stream).await.unwrap();
            replies.insert(sid, (st, b));
        }
        let (st3, b3) = replies.get(&3).expect("stream 3 reply");
        assert_eq!(*st3, 200);
        let j3: Value = serde_json::from_slice(b3).unwrap();
        assert_eq!(j3["result"]["version"], json!("hanzod-test/0.6"));

        let (st4, _) = replies.get(&4).expect("stream 4 reply");
        assert_eq!(*st4, 405);

        drop(tls_stream);
        assert_eq!(handle.requests_served(), 4);

        // 2. Negative: classical SECP256R1, X25519, and hybrid X25519MLKEM768 MUST be rejected.
        let (cli_certs, cli_key) = load_cert_key(&pki.client_cert_pem, &pki.client_key_pem);
        for (label, kx_group) in [
            ("SECP256R1", rustls::crypto::aws_lc_rs::kx_group::SECP256R1),
            ("X25519", rustls::crypto::aws_lc_rs::kx_group::X25519),
            ("X25519MLKEM768", rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768),
        ] {
            let provider = Arc::new(CryptoProvider {
                kx_groups: vec![kx_group],
                ..rustls::crypto::aws_lc_rs::default_provider()
            });
            let mut ccfg = rustls::ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(load_ca_store(&pki.ca_cert_pem))
                .with_client_auth_cert(cli_certs.clone(), cli_key.clone_key())
                .unwrap();
            ccfg.alpn_protocols = vec![ZAP_STREAM_ALPN.to_vec()];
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

        // 3. Negative: wrong ALPN ("h2") and empty ALPN MUST be rejected fail-closed.
        let wrong_alpn = build_pure_pq_client_connector_with_alpn(&cli_tls, &[b"h2"]).unwrap();
        let tcp = TcpStream::connect(addr).await.unwrap();
        assert!(
            wrong_alpn
                .connect(ServerName::try_from("localhost").unwrap(), tcp)
                .await
                .is_err(),
            "server MUST reject wrong ALPN h2"
        );

        let no_alpn = build_pure_pq_client_connector_with_alpn(&cli_tls, &[]).unwrap();
        let tcp = TcpStream::connect(addr).await.unwrap();
        let no_alpn_res: Result<(), String> = async {
            let mut s = no_alpn
                .connect(ServerName::try_from("localhost").unwrap(), tcp)
                .await
                .map_err(|e| e.to_string())?;
            s.write_all(&open1).await.map_err(|e| e.to_string())?;
            s.flush().await.map_err(|e| e.to_string())?;
            let _ = read_stream_response(&mut s).await?;
            Ok(())
        }
        .await;
        assert!(
            no_alpn_res.is_err(),
            "server MUST reject Pure-PQ client that did not negotiate ALPN zap-stream/1"
        );

        // 4. Negative: untrusted CA client cert MUST be rejected.
        let wrong_ca_tls = QuasarZapTlsConfig {
            enabled: true,
            require_client_cert: true,
            cert_pem: Some(untrusted_pki.client_cert_pem.clone()),
            key_pem: Some(untrusted_pki.client_key_pem.clone()),
            ca_pem: Some(pki.ca_cert_pem.clone()),
            ..Default::default()
        };
        let wrong_ca_conn =
            build_pure_pq_client_connector_with_alpn(&wrong_ca_tls, &[ZAP_STREAM_ALPN]).unwrap();
        let tcp = TcpStream::connect(addr).await.unwrap();
        let wrong_ca_res: Result<(), String> = async {
            let mut s = wrong_ca_conn
                .connect(ServerName::try_from("localhost").unwrap(), tcp)
                .await
                .map_err(|e| e.to_string())?;
            s.write_all(&open1).await.map_err(|e| e.to_string())?;
            s.flush().await.map_err(|e| e.to_string())?;
            let _ = read_stream_response(&mut s).await?;
            Ok(())
        }
        .await;
        assert!(
            wrong_ca_res.is_err(),
            "client with cert from untrusted CA MUST be rejected"
        );

        handle.stop();
    }
}

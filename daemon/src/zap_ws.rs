// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Zero-JSON native bidirectional ZAP transport (`ZapTransport`: QUIC WebTransport
//! ML-KEM-1024 primary → raw binary WebSocket fallback) plus compact little-endian
//! binary ZAP wire codecs (`v1`) shared bit-for-bit with `hanzoai/cloud`
//! (`apps/network/zap.go` and `apps/workflow/zap.go`).
//!
//! ZERO `serde_json`, ZERO UTF-8 text scanning, ZERO base64 bloat, ZERO polling.

use crate::ha::zap::configure_low_latency_tcp;
use base64::Engine as _;
use ring::digest;
use ring::rand::{SecureRandom, SystemRandom};
use std::io;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_ZAP_FRAME: usize = 16 << 20;

const OP_CONT: u8 = 0x0;
const OP_TEXT: u8 = 0x1;
const OP_BIN: u8 = 0x2;
const OP_CLOSE: u8 = 0x8;
const OP_PING: u8 = 0x9;
const OP_PONG: u8 = 0xA;

pub const ZAP_WIRE_V1: u8 = 1;

// ---- Workflow Worker Binary ZAP Methods (0x0300..0x0302) ----
pub const METHOD_WF_ATTACH: u32 = 0x0300;
pub const METHOD_WF_READY: u32 = 0x0301;
pub const METHOD_WF_WAKE_PUSH: u32 = 0x0302;

// ---- Community Network Worker Binary ZAP Methods (0x0200..0x0204) ----
pub const METHOD_NET_ATTACH: u32 = 0x0200;
pub const METHOD_NET_STATE: u32 = 0x0201;
pub const METHOD_NET_TASK_PUSH: u32 = 0x0202;
pub const METHOD_NET_SUBMIT: u32 = 0x0203;
pub const METHOD_NET_SETTLE_PUSH: u32 = 0x0204;

// ---- Little-Endian Binary ZAP Primitive Codec (Zero JSON) ----

pub struct BinWriter(Vec<u8>);

impl BinWriter {
    pub fn with_capacity(cap: usize) -> Self {
        Self(Vec::with_capacity(cap))
    }
    pub fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    pub fn u16(&mut self, v: u16) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    pub fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    pub fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    pub fn i64(&mut self, v: i64) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    pub fn f64(&mut self, v: f64) {
        self.0.extend_from_slice(&v.to_bits().to_le_bytes());
    }
    pub fn str(&mut self, s: &str) {
        let bytes = s.as_bytes();
        let n = bytes.len().min(u16::MAX as usize);
        self.u16(n as u16);
        self.0.extend_from_slice(&bytes[..n]);
    }
    pub fn str_list(&mut self, xs: &[String]) {
        let n = xs.len().min(u16::MAX as usize);
        self.u16(n as u16);
        for s in &xs[..n] {
            self.str(s);
        }
    }
    pub fn finish(self) -> Vec<u8> {
        self.0
    }
}

pub struct BinReader<'a> {
    b: &'a [u8],
    off: usize,
}

impl<'a> BinReader<'a> {
    pub fn new(b: &'a [u8]) -> Self {
        Self { b, off: 0 }
    }
    pub fn u8(&mut self) -> io::Result<u8> {
        if self.off + 1 > self.b.len() {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "truncated u8"));
        }
        let v = self.b[self.off];
        self.off += 1;
        Ok(v)
    }
    pub fn u16(&mut self) -> io::Result<u16> {
        if self.off + 2 > self.b.len() {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "truncated u16"));
        }
        let v = u16::from_le_bytes(self.b[self.off..self.off + 2].try_into().unwrap());
        self.off += 2;
        Ok(v)
    }
    pub fn u64(&mut self) -> io::Result<u64> {
        if self.off + 8 > self.b.len() {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "truncated u64"));
        }
        let v = u64::from_le_bytes(self.b[self.off..self.off + 8].try_into().unwrap());
        self.off += 8;
        Ok(v)
    }
    pub fn i64(&mut self) -> io::Result<i64> {
        Ok(self.u64()? as i64)
    }
    pub fn f64(&mut self) -> io::Result<f64> {
        Ok(f64::from_bits(self.u64()?))
    }
    pub fn str(&mut self) -> io::Result<String> {
        Ok(self.str_ref()?.to_owned())
    }
    /// Zero-copy borrowed UTF-8 slice directly into the wire buffer.
    pub fn str_ref(&mut self) -> io::Result<&'a str> {
        let n = self.u16()? as usize;
        if self.off + n > self.b.len() {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "truncated str"));
        }
        let s = std::str::from_utf8(&self.b[self.off..self.off + n])
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        self.off += n;
        Ok(s)
    }
    /// Zero-copy borrowed length-prefixed (`u32 LE`) byte slice directly into the wire buffer.
    pub fn bytes32_ref(&mut self) -> io::Result<&'a [u8]> {
        if self.off + 4 > self.b.len() {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "truncated u32"));
        }
        let n = u32::from_le_bytes(self.b[self.off..self.off + 4].try_into().unwrap()) as usize;
        self.off += 4;
        if self.off + n > self.b.len() {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "truncated bytes"));
        }
        let slice = &self.b[self.off..self.off + n];
        self.off += n;
        Ok(slice)
    }
}

// ---- Core /v1/zap Multiplexer & Event Bus Methods (0x0001..0x0021) ----
pub const METHOD_ZAP_AUTH: u32 = 0x0001;
pub const METHOD_ZAP_PING: u32 = 0x0002;
pub const METHOD_ZAP_TICKET: u32 = 0x0003;
pub const METHOD_ZAP_SUBSCRIBE: u32 = 0x0010;
pub const METHOD_ZAP_UNSUBSCRIBE: u32 = 0x0011;
pub const METHOD_ZAP_ACK: u32 = 0x0012;
pub const METHOD_ZAP_EVENT_PUSH: u32 = 0x0013;
pub const METHOD_ZAP_GRAPHQL: u32 = 0x0020;
pub const METHOD_ZAP_MCP: u32 = 0x0021;

/// Canonical media type for binary HTTP/2 `POST /v1/zap` envelopes.
pub const ZAP_CONTENT_TYPE: &str = "application/x-zap";
/// 4-byte ASCII magic prefix for stateless cross-pod AES-256-GCM ZAP session tickets.
pub const ZAP_TICKET_MAGIC: &[u8; 4] = b"ZPT1";
/// Minimum valid binary ticket size: 4B magic + 12B GCM nonce + 16B GCM tag.
pub const ZAP_TICKET_MIN_BYTES: usize = 32;
/// Default server-side ticket TTL (`zapmux.DefaultTicketTTL = 5 * time.Minute`).
pub const ZAP_TICKET_DEFAULT_TTL: Duration = Duration::from_secs(300);
/// Proactive refresh margin before ticket expiry (60s prior to 5m TTL).
pub const ZAP_TICKET_REFRESH_MARGIN: Duration = Duration::from_secs(60);

/// Returns true if `raw` is a well-formed `"ZPT1"` stateless binary session ticket.
pub fn is_session_ticket(raw: &[u8]) -> bool {
    raw.len() >= ZAP_TICKET_MIN_BYTES && raw.starts_with(ZAP_TICKET_MAGIC)
}

/// Encodes a `METHOD_ZAP_TICKET (0x0003)` request payload (empty per HIP-1501 / `zapmux.go`).
pub fn encode_ticket_req_bin() -> Vec<u8> {
    Vec::new()
}

/// Zero-copy validation of a `"ZPT1"` binary ticket returned by `METHOD_ZAP_TICKET (0x0003)`.
pub fn decode_ticket_resp_view(raw: &[u8]) -> io::Result<&[u8]> {
    if !is_session_ticket(raw) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid ZPT1 session ticket",
        ));
    }
    Ok(raw)
}

pub fn encode_subscribe_bin(sub_id: u32, cursor_seq: u64, topic: &str) -> Vec<u8> {
    let mut w = BinWriter::with_capacity(16 + topic.len());
    w.u8(ZAP_WIRE_V1);
    w.u32(sub_id);
    w.u64(cursor_seq);
    w.str(topic);
    w.finish()
}

/// Zero-copy borrowed decode of `METHOD_ZAP_EVENT_PUSH` (after stripping 4-byte opcode).
pub fn decode_event_push_view<'a>(raw: &'a [u8]) -> io::Result<(u64, u32, &'a str, &'a [u8])> {
    let mut r = BinReader::new(raw);
    if r.u8()? != ZAP_WIRE_V1 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "bad event push version"));
    }
    let seq = r.u64()?;
    let sub_id = {
        if r.off + 4 > r.b.len() {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "truncated sub_id"));
        }
        let v = u32::from_le_bytes(r.b[r.off..r.off + 4].try_into().unwrap());
        r.off += 4;
        v
    };
    let topic = r.str_ref()?;
    let payload = r.bytes32_ref()?;
    Ok((seq, sub_id, topic, payload))
}

/// Zero-copy borrowed decode of `METHOD_WF_WAKE_PUSH` (after stripping 4-byte opcode).
pub fn decode_wf_wake_push_view<'a>(payload: &'a [u8]) -> io::Result<(u8, &'a str, &'a str, &'a str)> {
    let mut r = BinReader::new(payload);
    if r.u8()? != ZAP_WIRE_V1 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "bad wake version"));
    }
    let reason = r.u8()?;
    let ns = r.str_ref()?;
    let queue = r.str_ref()?;
    let wf_id = r.str_ref()?;
    Ok((reason, ns, queue, wf_id))
}

/// Zero-copy borrowed decode of `METHOD_NET_SUBMIT` ACK.
pub fn decode_net_submit_ack_view<'a>(raw: &'a [u8]) -> io::Result<(bool, bool, bool, &'a str, &'a str, &'a str)> {
    let mut r = BinReader::new(raw);
    if r.u8()? != ZAP_WIRE_V1 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "bad submit ack version"));
    }
    let flags = r.u8()?;
    let _si_weight = r.f64()?;
    let _credit = r.f64()?;
    let _stake_mult = r.f64()?;
    let receipt_id = r.str_ref()?;
    let receipt_sha = r.str_ref()?;
    let state = r.str_ref()?;
    Ok(((flags & 1) != 0, (flags & 2) != 0, (flags & 4) != 0, receipt_id, receipt_sha, state))
}

pub fn now_unix_nanos() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos().min(i64::MAX as u128) as i64)
        .unwrap_or(0)
}

pub fn format_unix_nanos_rfc3339(ns: i64) -> String {
    let secs = (ns / 1_000_000_000).max(0) as u64;
    let rem_ns = (ns % 1_000_000_000).max(0) as u32;
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let ss = rem % 60;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    if rem_ns == 0 {
        format!("{year:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
    } else {
        format!("{year:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}.{rem_ns:09}Z")
    }
}

// ---- Workflow Worker Binary ZAP Codecs ----

pub fn encode_wf_attach_bin(worker_id: &str, queues: &[String], idle: bool) -> Vec<u8> {
    let mut w = BinWriter::with_capacity(64);
    w.u8(ZAP_WIRE_V1);
    w.u8(u8::from(idle));
    w.str(worker_id);
    w.str_list(queues);
    w.finish()
}

pub fn encode_wf_ready_bin(queues: &[String], idle: bool) -> Vec<u8> {
    let mut w = BinWriter::with_capacity(48);
    w.u8(ZAP_WIRE_V1);
    w.u8(u8::from(idle));
    w.str_list(queues);
    w.finish()
}

pub fn decode_wf_wake_push_bin(payload: &[u8]) -> io::Result<(u8, String, String, String)> {
    let mut r = BinReader::new(payload);
    let ver = r.u8()?;
    if ver != ZAP_WIRE_V1 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "bad wake version"));
    }
    let reason = r.u8()?;
    let ns = r.str()?;
    let queue = r.str()?;
    let wf_id = r.str()?;
    Ok((reason, ns, queue, wf_id))
}

// ---- Community Network Worker Binary ZAP Codecs ----

pub fn backend_to_code(backend: &str) -> u8 {
    match backend.trim().to_ascii_lowercase().as_str() {
        "metal" => 0,
        "cuda" => 1,
        "rocm" => 2,
        "wgpu" => 3,
        "ios-metal" => 4,
        "cpu" => 5,
        _ => 255,
    }
}

pub fn code_to_backend(code: u8) -> &'static str {
    match code {
        0 => "metal",
        1 => "cuda",
        2 => "rocm",
        3 => "wgpu",
        4 => "ios-metal",
        5 => "cpu",
        _ => "",
    }
}

pub fn code_to_tier(code: u8) -> &'static str {
    match code {
        0 => "tier0_edge",
        1 => "tier1_cpu",
        2 => "tier2_gpu",
        3 => "tier3_high_vram",
        _ => "",
    }
}

pub fn task_kind_to_code(kind: &str) -> u8 {
    match kind.trim().to_ascii_lowercase().as_str() {
        "inference_shard" => 0,
        "verifier_eval" => 1,
        "lora_step" => 2,
        "data_synthesis" => 3,
        "hmem_embed" => 4,
        _ => 255,
    }
}

pub fn code_to_task_kind(code: u8) -> &'static str {
    match code {
        0 => "inference_shard",
        1 => "verifier_eval",
        2 => "lora_step",
        3 => "data_synthesis",
        4 => "hmem_embed",
        _ => "",
    }
}

#[allow(clippy::too_many_arguments)]
pub fn encode_net_attach_bin(
    device_id: &str,
    share_scope: &str,
    public_key: &str,
    backend: &str,
    memory_gb: u32,
    chain_id: u64,
    opted_in: bool,
    consent_signed: bool,
    idle: bool,
    unix_ns: i64,
) -> Vec<u8> {
    let mut w = BinWriter::with_capacity(160);
    w.u8(ZAP_WIRE_V1);
    let mut flags = 0u8;
    if opted_in {
        flags |= 1 << 0;
    }
    if consent_signed {
        flags |= 1 << 1;
    }
    w.u8(flags);
    w.u8(backend_to_code(backend));
    w.u32(memory_gb);
    w.u64(chain_id);
    w.f64(0.0); // base_compute_score
    w.f64(0.0); // stake_amount
    w.str(device_id);
    w.str(""); // org_id (derived from validated IAM bearer)
    w.str(""); // owner_subject (derived from validated IAM bearer)
    w.str(share_scope);
    w.str(public_key);
    // 1 initial signed heartbeat sample
    w.u16(1);
    w.i64(unix_ns);
    let mut hf = 0u8;
    if opted_in {
        hf |= 1 << 0;
    }
    if idle {
        hf |= 1 << 1;
    }
    hf |= 1 << 2; // signed
    w.u8(hf);
    w.finish()
}

pub fn encode_net_state_bin(device_id: &str, opted_in: bool, idle: bool, signed: bool, unix_ns: i64) -> Vec<u8> {
    let mut w = BinWriter::with_capacity(32 + device_id.len());
    w.u8(ZAP_WIRE_V1);
    let mut flags = 0u8;
    if opted_in {
        flags |= 1 << 0;
    }
    if idle {
        flags |= 1 << 1;
    }
    if signed {
        flags |= 1 << 2;
    }
    w.u8(flags);
    w.i64(unix_ns);
    w.str(device_id);
    w.finish()
}

/// Optional trailing binary TLV tag carrying hardware TEE / Confidential Compute
/// telemetry in `METHOD_NET_ATTACH (0x0200)` and `METHOD_NET_STATE (0x0201)`.
/// Appended strictly after the v1 wire prefix so older Cloud v1 decoders continue
/// parsing all v1 fields untouched while newer decoders read trailing TLVs.
pub const ZAP_TLV_TEE_CAPABILITIES: u8 = 0x01;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedTeeCapabilities {
    pub tier: String,
    pub attestation_ready: bool,
    pub workload_classes: Vec<String>,
}

pub fn tee_tier_to_code(tier: &str) -> u8 {
    match tier.trim().to_ascii_lowercase().as_str() {
        "public" => 0,
        "confidential-cpu" => 1,
        "confidential-cc" => 2,
        "confidential-tee-io" => 3,
        "unattested" => 4,
        _ => 255,
    }
}

pub fn code_to_tee_tier(code: u8) -> &'static str {
    match code {
        0 => "public",
        1 => "confidential-cpu",
        2 => "confidential-cc",
        3 => "confidential-tee-io",
        4 => "unattested",
        _ => "",
    }
}

pub fn encode_tee_tlv(
    tee_tier: &str,
    attestation_ready: bool,
    workload_classes: &[&str],
) -> Vec<u8> {
    let mut val = BinWriter::with_capacity(32 + tee_tier.len() + workload_classes.len() * 12);
    val.u8(tee_tier_to_code(tee_tier));
    val.u8(u8::from(attestation_ready));
    val.str(tee_tier);
    let count = workload_classes.len().min(u16::MAX as usize);
    val.u16(count as u16);
    for wc in &workload_classes[..count] {
        val.str(wc);
    }
    let body = val.finish();
    let mut out = BinWriter::with_capacity(3 + body.len());
    out.u8(ZAP_TLV_TEE_CAPABILITIES);
    out.u16(body.len().min(u16::MAX as usize) as u16);
    out.0.extend_from_slice(&body[..body.len().min(u16::MAX as usize)]);
    out.finish()
}

pub fn decode_tee_tlv(tail: &[u8]) -> io::Result<Option<DecodedTeeCapabilities>> {
    let mut r = BinReader::new(tail);
    while r.off < r.b.len() {
        let tag = r.u8()?;
        let len = r.u16()? as usize;
        if r.off + len > r.b.len() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated ZAP TLV",
            ));
        }
        let val_slice = &r.b[r.off..r.off + len];
        r.off += len;
        if tag == ZAP_TLV_TEE_CAPABILITIES {
            let mut vr = BinReader::new(val_slice);
            let tier_code = vr.u8()?;
            let attestation_ready = vr.u8()? != 0;
            let tier_str = vr.str()?;
            let tier = if tier_str.is_empty() {
                code_to_tee_tier(tier_code).to_string()
            } else {
                tier_str
            };
            let wc_count = vr.u16()? as usize;
            let mut workload_classes = Vec::with_capacity(wc_count);
            for _ in 0..wc_count {
                workload_classes.push(vr.str()?);
            }
            return Ok(Some(DecodedTeeCapabilities {
                tier,
                attestation_ready,
                workload_classes,
            }));
        }
    }
    Ok(None)
}

#[allow(clippy::too_many_arguments)]
pub fn encode_net_attach_with_tee_bin(
    device_id: &str,
    share_scope: &str,
    public_key: &str,
    backend: &str,
    memory_gb: u32,
    chain_id: u64,
    opted_in: bool,
    consent_signed: bool,
    idle: bool,
    unix_ns: i64,
    tee_tier: &str,
    attestation_ready: bool,
    workload_classes: &[&str],
) -> Vec<u8> {
    let mut out = encode_net_attach_bin(
        device_id,
        share_scope,
        public_key,
        backend,
        memory_gb,
        chain_id,
        opted_in,
        consent_signed,
        idle,
        unix_ns,
    );
    out.extend_from_slice(&encode_tee_tlv(
        tee_tier,
        attestation_ready,
        workload_classes,
    ));
    out
}

#[allow(clippy::too_many_arguments)]
pub fn encode_net_state_with_tee_bin(
    device_id: &str,
    opted_in: bool,
    idle: bool,
    signed: bool,
    unix_ns: i64,
    tee_tier: &str,
    attestation_ready: bool,
    workload_classes: &[&str],
) -> Vec<u8> {
    let mut out = encode_net_state_bin(device_id, opted_in, idle, signed, unix_ns);
    out.extend_from_slice(&encode_tee_tlv(
        tee_tier,
        attestation_ready,
        workload_classes,
    ));
    out
}

/// Decodes the optional trailing TEE capabilities TLV from a `0x0200` attach frame.
pub fn decode_net_attach_tee_bin(payload: &[u8]) -> io::Result<Option<DecodedTeeCapabilities>> {
    let mut r = BinReader::new(payload);
    if r.u8()? != ZAP_WIRE_V1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "bad net attach version",
        ));
    }
    let _flags = r.u8()?;
    let _backend = r.u8()?;
    if r.off + 4 > r.b.len() {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "truncated u32"));
    }
    r.off += 4; // memory_gb
    let _chain_id = r.u64()?;
    let _score = r.f64()?;
    let _stake = r.f64()?;
    let _device_id = r.str_ref()?;
    let _org_id = r.str_ref()?;
    let _owner = r.str_ref()?;
    let _scope = r.str_ref()?;
    let _pk = r.str_ref()?;
    let hb_count = r.u16()? as usize;
    for _ in 0..hb_count {
        let _ts = r.i64()?;
        let _hf = r.u8()?;
    }
    decode_tee_tlv(&r.b[r.off..])
}

/// Decodes the optional trailing TEE capabilities TLV from a `0x0201` state frame.
pub fn decode_net_state_tee_bin(payload: &[u8]) -> io::Result<Option<DecodedTeeCapabilities>> {
    let mut r = BinReader::new(payload);
    if r.u8()? != ZAP_WIRE_V1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "bad net state version",
        ));
    }
    let _flags = r.u8()?;
    let _unix_ns = r.i64()?;
    let _device_id = r.str_ref()?;
    decode_tee_tlv(&r.b[r.off..])
}

pub struct DecodedNetTaskPush {
    pub lease_id: String,
    pub task_id: String,
    pub task_kind: String,
    pub device_id: String,
    pub epoch_date: String,
    pub tier: String,
    pub backend: String,
    pub model_id: String,
    pub model_params_b: f64,
    pub payload_hash: String,
    pub requires_full_precision: bool,
    pub consolidation_shard: bool,
    pub orthogonal_composition: bool,
    pub nonce: String,
    pub issued_at: String,
    pub expires_at: String,
}

pub fn decode_net_task_push_bin(payload: &[u8]) -> io::Result<DecodedNetTaskPush> {
    let mut r = BinReader::new(payload);
    let ver = r.u8()?;
    if ver != ZAP_WIRE_V1 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "bad task push version"));
    }
    let kind_code = r.u8()?;
    let tier_code = r.u8()?;
    let be_code = r.u8()?;
    let flags = r.u8()?;
    let model_params_b = r.f64()?;
    let issued_ns = r.i64()?;
    let expires_ns = r.i64()?;
    let lease_id = r.str()?;
    let task_id = r.str()?;
    let device_id = r.str()?;
    let epoch_date = r.str()?;
    let model_id = r.str()?;
    let payload_hash = r.str()?;
    let nonce = r.str()?;
    Ok(DecodedNetTaskPush {
        lease_id,
        task_id,
        task_kind: code_to_task_kind(kind_code).to_string(),
        device_id,
        epoch_date,
        tier: code_to_tier(tier_code).to_string(),
        backend: code_to_backend(be_code).to_string(),
        model_id,
        model_params_b,
        payload_hash,
        requires_full_precision: (flags & (1 << 0)) != 0,
        consolidation_shard: (flags & (1 << 1)) != 0,
        orthogonal_composition: (flags & (1 << 2)) != 0,
        nonce,
        issued_at: format_unix_nanos_rfc3339(issued_ns),
        expires_at: format_unix_nanos_rfc3339(expires_ns),
    })
}

#[allow(clippy::too_many_arguments)]
pub fn encode_net_submit_bin(
    receipt_id: &str,
    lease_id: &str,
    task_id: &str,
    task_kind: &str,
    device_id: &str,
    epoch_date: &str,
    nonce: &str,
    output_digest: &str,
    verifier_passed: bool,
    verifier_pass_rate: f64,
    frobenius_norm: f64,
    cosine_similarity: f64,
    issued_ns: i64,
    signature: &str,
    chain_id: u64,
) -> Vec<u8> {
    let mut w = BinWriter::with_capacity(256);
    w.u8(ZAP_WIRE_V1);
    w.u8(task_kind_to_code(task_kind));
    w.u8(u8::from(verifier_passed));
    w.u64(chain_id);
    w.f64(verifier_pass_rate);
    w.f64(frobenius_norm);
    w.f64(cosine_similarity);
    w.f64(0.0); // observed_frobenius_norm (absent)
    w.i64(issued_ns);
    w.str(receipt_id);
    w.str(lease_id);
    w.str(task_id);
    w.str(device_id);
    w.str(epoch_date);
    w.str(nonce);
    w.str(output_digest);
    w.str(signature);
    w.finish()
}

// ---- Transport Layer: QUIC WebTransport (ML-KEM-1024) Primary -> Binary ZAP WS Fallback ----

/// Converts an HTTP(S), WS(S), or Pure-PQ `zap+pq://` base URL + path into a WS(S) URL.
/// Rejects plaintext `zap://` fail-closed.
pub fn ws_url_for(api_base: &str, path: &str) -> Result<String, String> {
    let raw = api_base.trim();
    let lower = raw.to_ascii_lowercase();
    if lower.starts_with("zap://") {
        return Err(format!(
            "fail-closed: plain zap:// is forbidden ({raw}); use zap+pq://"
        ));
    }
    let base = raw.trim_end_matches('/');
    let rest = if lower.starts_with("zap+pq://") {
        let h = raw["zap+pq://".len()..].trim_end_matches('/');
        if h.is_empty() {
            return Err("empty zap+pq:// host".to_string());
        }
        format!("wss://{h}")
    } else if let Some(h) = base.strip_prefix("https://") {
        format!("wss://{h}")
    } else if let Some(h) = base.strip_prefix("http://") {
        format!("ws://{h}")
    } else if base.starts_with("wss://") || base.starts_with("ws://") {
        base.to_string()
    } else {
        return Err(format!("unsupported scheme for ZAP WS URL: {base}"));
    };
    if path.starts_with('/') {
        Ok(format!("{rest}{path}"))
    } else {
        Ok(format!("{rest}/{path}"))
    }
}

/// Derives the `https://zap.<apex><path>` WebTransport QUIC URL for an `https://api.<apex>`
/// or `zap+pq://<host>` base. Rejects plaintext `zap://` fail-closed.
pub fn quic_url_for(api_base: &str, path: &str) -> Option<String> {
    let base = api_base.trim().trim_end_matches('/');
    let lower = base.to_ascii_lowercase();
    if lower.starts_with("zap://") {
        return None;
    }
    let (explicit_pq, host) = if let Some(h) = base.strip_prefix("zap+pq://") {
        if h.is_empty() {
            return None;
        }
        (true, h)
    } else if let Some(h) = base.strip_prefix("https://") {
        (false, h)
    } else {
        return None;
    };
    let zap_host = if let Some(apex) = host.strip_prefix("api.") {
        format!("zap.{apex}")
    } else if host.starts_with("zap.") || explicit_pq {
        host.to_string()
    } else {
        return None;
    };
    if path.starts_with('/') {
        Some(format!("https://{zap_host}{path}"))
    } else {
        Some(format!("https://{zap_host}/{path}"))
    }
}

/// Builds a cached TLS 1.3 client config pinned to ML-KEM-1024 (`mlkem1024_provider`)
/// for outbound WebTransport / ZAP-over-TLS connections to Hanzo Cloud. Caching preserves
/// the native root CA store (avoiding repeated `/etc/ssl/certs` disk parses) AND keeps
/// rustls's TLS 1.3 session ticket resumption cache warm across reconnects.
fn pq_tls_client_config(alpn: Option<&[u8]>) -> io::Result<Arc<rustls::ClientConfig>> {
    fn build(alpn: Option<&[u8]>) -> io::Result<Arc<rustls::ClientConfig>> {
        let roots = wtransport::tls::build_native_cert_store();
        let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            crate::ha::quasar_zap::mlkem1024_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(io::Error::other)?
        .with_root_certificates(roots)
        .with_no_client_auth();
        if let Some(proto) = alpn {
            cfg.alpn_protocols = vec![proto.to_vec()];
        }
        Ok(Arc::new(cfg))
    }

    if alpn.is_none() {
        static WSS_CFG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
        if let Some(cfg) = WSS_CFG.get() {
            return Ok(Arc::clone(cfg));
        }
        let cfg = build(None)?;
        let _ = WSS_CFG.set(Arc::clone(&cfg));
        return Ok(cfg);
    }
    if alpn == Some(wtransport::tls::WEBTRANSPORT_ALPN) {
        static WT_CFG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
        if let Some(cfg) = WT_CFG.get() {
            return Ok(Arc::clone(cfg));
        }
        let cfg = build(alpn)?;
        let _ = WT_CFG.set(Arc::clone(&cfg));
        return Ok(cfg);
    }
    build(alpn)
}

/// Unified bidirectional binary ZAP transport: prefers native QUIC WebTransport
/// (ML-KEM-1024 TLS 1.3) when reachable, seamlessly falling back to raw binary
/// ZAP over WebSocket when UDP/443 QUIC is unavailable.
pub enum ZapTransport {
    Quic {
        _endpoint: wtransport::Endpoint<wtransport::endpoint::endpoint_side::Client>,
        _conn: wtransport::Connection,
        send: wtransport::SendStream,
        recv: wtransport::RecvStream,
        write_buf: Vec<u8>,
    },
    Ws(ZapWsStream),
}

impl ZapTransport {
    /// Connects over native QUIC WebTransport primary (`/v1/zap`, 2s connect budget)
    /// when a `zap.<apex>` endpoint is derivable, falling back strictly to the one
    /// canonical binary ZAP WebSocket endpoint (`/v1/ws`).
    pub async fn connect_auto(api_base: &str) -> io::Result<Self> {
        if let Some(wt_url) = quic_url_for(api_base, "/v1/zap") {
            if let Ok(Ok(stream)) =
                tokio::time::timeout(Duration::from_secs(2), Self::connect_quic(&wt_url)).await
            {
                return Ok(stream);
            }
        }
        let ws_url = ws_url_for(api_base, "/v1/ws")
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        Ok(Self::Ws(ZapWsStream::connect(&ws_url).await?))
    }

    pub async fn connect_quic(url: &str) -> io::Result<Self> {
        let other = |e: &dyn std::fmt::Display| io::Error::other(e.to_string());
        let tls_cfg = (*pq_tls_client_config(Some(wtransport::tls::WEBTRANSPORT_ALPN))?).clone();
        let config = wtransport::ClientConfig::builder()
            .with_bind_default()
            .with_custom_tls(tls_cfg)
            .keep_alive_interval(Some(Duration::from_secs(15)))
            .build();
        let endpoint = wtransport::Endpoint::client(config).map_err(|e| other(&e))?;
        let conn = endpoint.connect(url).await.map_err(|e| other(&e))?;
        let (send, recv) = conn
            .open_bi()
            .await
            .map_err(|e| other(&e))?
            .await
            .map_err(|e| other(&e))?;
        Ok(Self::Quic {
            _endpoint: endpoint,
            _conn: conn,
            send,
            recv,
            write_buf: Vec::with_capacity(4096),
        })
    }

    pub async fn send_binary(&mut self, env: &[u8]) -> io::Result<()> {
        match self {
            Self::Quic {
                send, write_buf, ..
            } => {
                write_buf.clear();
                write_buf.reserve(4 + env.len());
                write_buf.extend_from_slice(&(env.len() as u32).to_le_bytes());
                write_buf.extend_from_slice(env);
                let res = send
                    .write_all(write_buf)
                    .await
                    .map_err(|e| io::Error::other(e.to_string()));
                if write_buf.capacity() > 64 * 1024 {
                    write_buf.clear();
                    write_buf.shrink_to(16 * 1024);
                }
                res
            }
            Self::Ws(ws) => ws.send_binary(env).await,
        }
    }

    pub async fn recv_binary(&mut self) -> io::Result<Option<Vec<u8>>> {
        match self {
            Self::Quic { recv, .. } => {
                let mut head = [0u8; 4];
                match recv.read_exact(&mut head).await {
                    Ok(_) => {}
                    Err(wtransport::error::StreamReadExactError::FinishedEarly(_)) => {
                        return Ok(None)
                    }
                    Err(e) => return Err(io::Error::other(e.to_string())),
                }
                let n = u32::from_le_bytes(head) as usize;
                if n > MAX_ZAP_FRAME {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "ZAP frame too large"));
                }
                let mut buf = vec![0u8; n];
                recv.read_exact(&mut buf)
                    .await
                    .map_err(|e| io::Error::other(e.to_string()))?;
                Ok(Some(buf))
            }
            Self::Ws(ws) => ws.recv_binary().await,
        }
    }
}

trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}

/// Bidirectional binary ZAP stream over WebSocket with buffered reads and
/// zero-allocation coalesced single-syscall frame writes.
pub struct ZapWsStream {
    io: BufReader<Box<dyn AsyncStream>>,
    write_buf: Vec<u8>,
    rng: SystemRandom,
}

#[inline]
fn xor_mask_in_place(data: &mut [u8], mask: [u8; 4]) {
    let mask_u32 = u32::from_ne_bytes(mask);
    let mut chunks = data.chunks_exact_mut(4);
    for chunk in &mut chunks {
        let v = u32::from_ne_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]) ^ mask_u32;
        chunk.copy_from_slice(&v.to_ne_bytes());
    }
    for (i, b) in chunks.into_remainder().iter_mut().enumerate() {
        *b ^= mask[i];
    }
}

impl ZapWsStream {
    pub async fn connect(url: &str) -> io::Result<Self> {
        let (tls, rest) = if let Some(r) = url.strip_prefix("wss://") {
            (true, r)
        } else if let Some(r) = url.strip_prefix("ws://") {
            (false, r)
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("zap_ws: expected ws:// or wss:// URL, got {url}"),
            ));
        };

        let (authority, path) = match rest.split_once('/') {
            Some((a, p)) => (a, format!("/{p}")),
            None => (rest, "/".to_string()),
        };
        let (host, port) = parse_host_port(authority, if tls { 443 } else { 80 })?;
        let tcp = TcpStream::connect((host.as_str(), port)).await?;
        configure_low_latency_tcp(&tcp);

        let raw_io: Box<dyn AsyncStream> = if tls {
            let cfg = pq_tls_client_config(None)?;
            let connector = TlsConnector::from(cfg);
            let server_name = rustls_pki_types::ServerName::try_from(host.clone())
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
            let tls_stream = connector.connect(server_name, tcp).await?;
            Box::new(tls_stream)
        } else {
            Box::new(tcp)
        };
        let mut io_box = BufReader::with_capacity(16 * 1024, raw_io);

        let rng = SystemRandom::new();
        let mut nonce = [0u8; 16];
        rng.fill(&mut nonce)
            .map_err(|_| io::Error::other("zap_ws: RNG failure"))?;
        let key = base64::engine::general_purpose::STANDARD.encode(nonce);

        let host_header = if (tls && port == 443) || (!tls && port == 80) {
            host.clone()
        } else {
            format!("{host}:{port}")
        };
        let req = format!(
            "GET {path} HTTP/1.1\r\n\
             Host: {host_header}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: {key}\r\n\
             Sec-WebSocket-Version: 13\r\n\r\n"
        );
        io_box.write_all(req.as_bytes()).await?;
        io_box.flush().await?;

        let mut hdr = Vec::with_capacity(512);
        let mut b = [0u8; 1];
        loop {
            io_box.read_exact(&mut b).await?;
            hdr.push(b[0]);
            if hdr.len() > 16 * 1024 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "zap_ws: upgrade header too large",
                ));
            }
            if hdr.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        let hdr_str = String::from_utf8_lossy(&hdr);
        let status_line = hdr_str.lines().next().unwrap_or("");
        if !status_line.contains(" 101 ") {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                format!("zap_ws: server refused upgrade ({status_line})"),
            ));
        }

        let mut ctx = digest::Context::new(&digest::SHA1_FOR_LEGACY_USE_ONLY);
        ctx.update(key.as_bytes());
        ctx.update(WS_GUID.as_bytes());
        let expected_accept = base64::engine::general_purpose::STANDARD.encode(ctx.finish().as_ref());
        let accept_ok = hdr_str.lines().any(|line| {
            let Some((k, v)) = line.split_once(':') else {
                return false;
            };
            k.trim().eq_ignore_ascii_case("sec-websocket-accept") && v.trim() == expected_accept
        });
        if !accept_ok {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "zap_ws: invalid Sec-WebSocket-Accept header",
            ));
        }

        Ok(Self {
            io: io_box,
            write_buf: Vec::with_capacity(4096),
            rng,
        })
    }

    pub async fn send_binary(&mut self, payload: &[u8]) -> io::Result<()> {
        self.write_frame(OP_BIN, payload).await
    }

    pub async fn recv_binary(&mut self) -> io::Result<Option<Vec<u8>>> {
        let mut assembled: Option<Vec<u8>> = None;
        loop {
            let Some((fin, opcode, payload)) = self.read_frame().await? else {
                return Ok(None);
            };
            match opcode {
                OP_PING => {
                    self.write_frame(OP_PONG, &payload).await?;
                }
                OP_PONG => {}
                OP_CLOSE => {
                    let _ = self.write_frame(OP_CLOSE, &[]).await;
                    return Ok(None);
                }
                OP_BIN => {
                    if fin && assembled.is_none() {
                        return Ok(Some(payload));
                    }
                    let buf = assembled.get_or_insert_with(Vec::new);
                    if buf.len() + payload.len() > MAX_ZAP_FRAME {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "zap_ws: fragmented frame exceeds limit",
                        ));
                    }
                    buf.extend_from_slice(&payload);
                    if fin {
                        return Ok(assembled.take());
                    }
                }
                OP_CONT => {
                    if let Some(buf) = assembled.as_mut() {
                        if buf.len() + payload.len() > MAX_ZAP_FRAME {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "zap_ws: fragmented frame exceeds limit",
                            ));
                        }
                        buf.extend_from_slice(&payload);
                        if fin {
                            return Ok(assembled.take());
                        }
                    }
                }
                OP_TEXT => {}
                _ => {}
            }
        }
    }

    async fn write_frame(&mut self, opcode: u8, payload: &[u8]) -> io::Result<()> {
        let mut mask = [0u8; 4];
        self.rng
            .fill(&mut mask)
            .map_err(|_| io::Error::other("zap_ws: mask RNG failure"))?;

        let len = payload.len();
        self.write_buf.clear();
        self.write_buf.reserve(14 + len);
        self.write_buf.push(0x80 | (opcode & 0x0F));
        if len < 126 {
            self.write_buf.push(0x80 | (len as u8));
        } else if len <= 65535 {
            self.write_buf.push(0x80 | 126);
            self.write_buf.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            self.write_buf.push(0x80 | 127);
            self.write_buf.extend_from_slice(&(len as u64).to_be_bytes());
        }
        self.write_buf.extend_from_slice(&mask);
        let payload_start = self.write_buf.len();
        self.write_buf.extend_from_slice(payload);
        xor_mask_in_place(&mut self.write_buf[payload_start..], mask);

        let res = self.io.get_mut().write_all(&self.write_buf).await;
        if self.write_buf.capacity() > 64 * 1024 {
            self.write_buf.clear();
            self.write_buf.shrink_to(16 * 1024);
        }
        res?;
        self.io.get_mut().flush().await
    }

    async fn read_frame(&mut self) -> io::Result<Option<(bool, u8, Vec<u8>)>> {
        let mut head = [0u8; 2];
        match self.io.read_exact(&mut head).await {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(e),
        }
        let fin = (head[0] & 0x80) != 0;
        let opcode = head[0] & 0x0F;
        let masked = (head[1] & 0x80) != 0;
        let mut len = (head[1] & 0x7F) as usize;
        if len == 126 {
            let mut ext = [0u8; 2];
            self.io.read_exact(&mut ext).await?;
            len = u16::from_be_bytes(ext) as usize;
        } else if len == 127 {
            let mut ext = [0u8; 8];
            self.io.read_exact(&mut ext).await?;
            len = u64::from_be_bytes(ext) as usize;
        }
        if len > MAX_ZAP_FRAME {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "zap_ws: frame exceeds limit",
            ));
        }
        let mut mask = [0u8; 4];
        if masked {
            self.io.read_exact(&mut mask).await?;
        }
        let mut payload = vec![0u8; len];
        if len > 0 {
            self.io.read_exact(&mut payload).await?;
        }
        if masked {
            xor_mask_in_place(&mut payload, mask);
        }
        Ok(Some((fin, opcode, payload)))
    }
}

fn parse_host_port(authority: &str, default_port: u16) -> io::Result<(String, u16)> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid IPv6 host"))?;
        let port = if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid port"))?
        } else {
            default_port
        };
        return Ok((host.to_string(), port));
    }
    if let Some((host, p)) = authority.rsplit_once(':') {
        let port = p
            .parse::<u16>()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid port"))?;
        return Ok((host.to_string(), port));
    }
    Ok((authority.to_string(), default_port))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;
    use zaphttp::{router_request, router_request_parts, router_response, router_response_parts};

    #[test]
    fn url_helpers_derive_quic_and_ws_endpoints() {
        assert_eq!(
            ws_url_for("https://api.hanzo.ai", "/v1/network/zap/dev_1").unwrap(),
            "wss://api.hanzo.ai/v1/network/zap/dev_1"
        );
        assert_eq!(
            quic_url_for("https://api.hanzo.ai", "/v1/workflow/zap/w1").as_deref(),
            Some("https://zap.hanzo.ai/v1/workflow/zap/w1")
        );
        assert_eq!(
            quic_url_for("http://127.0.0.1:8080", "/v1/workflow/zap/w1"),
            None
        );
        // Pure-PQ zap+pq:// derives both QUIC WebTransport and WSS endpoints.
        assert_eq!(
            quic_url_for("zap+pq://api.hanzo.ai", "/v1/zap").as_deref(),
            Some("https://zap.hanzo.ai/v1/zap")
        );
        assert_eq!(
            quic_url_for("zap+pq://zap.hanzo.ai:443", "/v1/zap").as_deref(),
            Some("https://zap.hanzo.ai:443/v1/zap")
        );
        assert_eq!(
            ws_url_for("zap+pq://zap.hanzo.ai", "/v1/ws").unwrap(),
            "wss://zap.hanzo.ai/v1/ws"
        );
        // Plaintext zap:// is rejected fail-closed.
        assert!(ws_url_for("zap://api.hanzo.ai", "/v1/ws").is_err());
        assert_eq!(quic_url_for("zap://api.hanzo.ai", "/v1/zap"), None);
    }

    #[test]
    fn binary_zap_codecs_roundtrip_without_json() {
        let attach = encode_wf_attach_bin("isis-hanzod", &["gpu:dev_isis".into(), "gpu-jobs".into()], true);
        assert_eq!(attach[0], ZAP_WIRE_V1);
        assert_eq!(attach[1], 1);
        assert!(!attach.contains(&b'{'));

        let mut wake = BinWriter::with_capacity(48);
        wake.u8(ZAP_WIRE_V1);
        wake.u8(1);
        wake.str("gpu-jobs");
        wake.str("gpu:dev_isis");
        wake.str("wf-zen8-v7");
        let (reason, ns, q, wf) = decode_wf_wake_push_bin(&wake.finish()).unwrap();
        assert_eq!((reason, ns.as_str(), q.as_str(), wf.as_str()), (1, "gpu-jobs", "gpu:dev_isis", "wf-zen8-v7"));

        let state = encode_net_state_bin("dev_1", true, true, true, 1_700_000_000_000_000_000);
        assert_eq!(state.len(), 1 + 1 + 8 + 2 + 5);
        assert!(!state.contains(&b'{'));

        let mut tp = BinWriter::with_capacity(128);
        tp.u8(ZAP_WIRE_V1);
        tp.u8(1); // verifier_eval
        tp.u8(2); // tier2_gpu
        tp.u8(0); // metal
        tp.u8(0b001); // requires_full_precision
        tp.f64(35.0);
        tp.i64(1_766_534_400_000_000_000);
        tp.i64(1_766_535_000_000_000_000);
        tp.str("clse_1");
        tp.str("task_1");
        tp.str("dev_1");
        tp.str("2026-12-25");
        tp.str("zen7-35b-a3b");
        tp.str("sha256:abc");
        tp.str("nonce123");
        let dec = decode_net_task_push_bin(&tp.finish()).unwrap();
        assert_eq!(dec.task_id, "task_1");
        assert_eq!(dec.task_kind, "verifier_eval");
        assert_eq!(dec.tier, "tier2_gpu");
        assert_eq!(dec.backend, "metal");
        assert_eq!(dec.model_params_b, 35.0);
        assert!(dec.requires_full_precision);
        assert!(!dec.consolidation_shard);

        // MethodTicket (0x0003) & "ZPT1" stateless ticket validation
        assert_eq!(METHOD_ZAP_TICKET, 0x0003);
        assert!(encode_ticket_req_bin().is_empty());
        let mut fake_ticket = vec![0x42u8; 64];
        fake_ticket[0..4].copy_from_slice(ZAP_TICKET_MAGIC);
        assert!(is_session_ticket(&fake_ticket));
        assert_eq!(decode_ticket_resp_view(&fake_ticket).unwrap(), fake_ticket.as_slice());
        assert!(!is_session_ticket(b"ZPT1"));
        assert!(decode_ticket_resp_view(&[0u8; 64]).is_err());
    }

    #[tokio::test]
    async fn bidirectional_zap_envelope_roundtrip_and_ping_pong() {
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
            let req_str = String::from_utf8_lossy(&req);
            let key = req_str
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
                "HTTP/1.1 101 Switching Protocols\r\n\
                 Upgrade: websocket\r\n\
                 Connection: Upgrade\r\n\
                 Sec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            sock.write_all(resp.as_bytes()).await.unwrap();

            let mut h = [0u8; 2];
            sock.read_exact(&mut h).await.unwrap();
            let len = (h[1] & 0x7F) as usize;
            let mut mask = [0u8; 4];
            sock.read_exact(&mut mask).await.unwrap();
            let mut payload = vec![0u8; len];
            sock.read_exact(&mut payload).await.unwrap();
            for (i, byte) in payload.iter_mut().enumerate() {
                *byte ^= mask[i & 3];
            }
            let (method, promise, cap, body) = router_request_parts(&payload).unwrap();
            assert_eq!(method, METHOD_NET_ATTACH);
            assert_eq!(promise, 1);
            assert_eq!(cap, b"tok");
            assert_eq!(body[0], ZAP_WIRE_V1);

            sock.write_all(&[0x80 | OP_PING, 2, b'h', b'i']).await.unwrap();
            let ack = router_response(200, 1, &[ZAP_WIRE_V1, 1]);
            let mut out = vec![0x80 | OP_BIN, ack.len() as u8];
            out.extend_from_slice(&ack);
            sock.write_all(&out).await.unwrap();

            let mut ph = [0u8; 2];
            sock.read_exact(&mut ph).await.unwrap();
            assert_eq!(ph[0] & 0x0F, OP_PONG);
        });

        let mut client = ZapTransport::connect_auto(&format!("http://{addr}"))
            .await
            .unwrap();
        let attach = encode_wf_attach_bin("dev_1", &["gpu:dev_1".into()], true);
        client
            .send_binary(&router_request(METHOD_NET_ATTACH, 1, b"tok", &attach))
            .await
            .unwrap();
        let raw = client.recv_binary().await.unwrap().unwrap();
        let (status, promise, body) = router_response_parts(&raw).unwrap();
        assert_eq!((status, promise, body), (200, 1, &[ZAP_WIRE_V1, 1][..]));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn a_secure_connect_that_is_cut_off_is_an_error_not_a_crash() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { drop(listener.accept().await) });
        assert!(ZapWsStream::connect(&format!("wss://{addr}/v1/ws"))
            .await
            .is_err());
    }

    #[tokio::test]
    async fn bench_zap_ws_binary_roundtrip() {
        use std::time::Instant;
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut sock, _) = ln.accept().await.unwrap();
            let _ = sock.set_nodelay(true);
            let mut req = Vec::new();
            let mut b = [0u8; 1];
            while !req.ends_with(b"\r\n\r\n") {
                sock.read_exact(&mut b).await.unwrap();
                req.push(b[0]);
            }
            let req_str = String::from_utf8_lossy(&req);
            let key = req_str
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
                "HTTP/1.1 101 Switching Protocols\r\n\
                 Upgrade: websocket\r\n\
                 Connection: Upgrade\r\n\
                 Sec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            sock.write_all(resp.as_bytes()).await.unwrap();

            let mut out = Vec::with_capacity(512);
            loop {
                let mut h = [0u8; 2];
                if sock.read_exact(&mut h).await.is_err() {
                    break;
                }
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
                for (i, byte) in payload.iter_mut().enumerate() {
                    *byte ^= mask[i & 3];
                }
                let (_, promise, _, _) = router_request_parts(&payload).unwrap();
                let ack = router_response(200, promise, &[ZAP_WIRE_V1, 1]);
                out.clear();
                out.push(0x80 | OP_BIN);
                out.push(ack.len() as u8);
                out.extend_from_slice(&ack);
                if sock.write_all(&out).await.is_err() {
                    break;
                }
            }
        });

        let mut client = ZapTransport::connect_auto(&format!("http://{addr}"))
            .await
            .unwrap();
        let payload = vec![0x42u8; 256];
        for p in 1..=20u32 {
            let env = router_request(METHOD_NET_STATE, p, &[], &payload);
            client.send_binary(&env).await.unwrap();
            let raw = client.recv_binary().await.unwrap().unwrap();
            let (_, rp, _) = router_response_parts(&raw).unwrap();
            assert_eq!(rp, p);
        }

        let iters = 500usize;
        let mut lat_ns = Vec::with_capacity(iters);
        let t_all = Instant::now();
        for p in 100..(100 + iters as u32) {
            let env = router_request(METHOD_NET_STATE, p, &[], &payload);
            let t0 = Instant::now();
            client.send_binary(&env).await.unwrap();
            let raw = client.recv_binary().await.unwrap().unwrap();
            lat_ns.push(t0.elapsed().as_nanos() as u64);
            let (_, rp, _) = router_response_parts(&raw).unwrap();
            assert_eq!(rp, p);
        }
        lat_ns.sort_unstable();
        let pct = |q: f64| lat_ns[(((iters as f64) * q) as usize).min(iters - 1)] as f64 / 1000.0;
        eprintln!(
            "BENCH_ZAP_WS_RTT payload=256B iters={} p50={:.1}us p95={:.1}us p99={:.1}us throughput={:.0} rps",
            iters,
            pct(0.50),
            pct(0.95),
            pct(0.99),
            iters as f64 / t_all.elapsed().as_secs_f64()
        );
        drop(client);
        server.await.unwrap();
    }
}

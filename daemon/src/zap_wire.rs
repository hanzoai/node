// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Compact little-endian binary ZAP wire codecs (`v1`) and TEE capability TLVs
//! shared bit-for-bit with `hanzoai/cloud` (`apps/network/zap.go` and `apps/workflow/zap.go`).

use std::io;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const ZAP_WIRE_V1: u8 = 1;

// ---- Workflow Worker Binary ZAP Methods (0x0300..0x0302) ----
pub const METHOD_WF_ATTACH: u32 = 0x0300;
pub const METHOD_WF_READY: u32 = 0x0301;
pub const METHOD_WF_WAKE_PUSH: u32 = 0x0302;

// ---- Community Network Worker Binary ZAP Methods (0x0200..0x0207) ----
pub const METHOD_NET_ATTACH: u32 = 0x0200;
pub const METHOD_NET_STATE: u32 = 0x0201;
pub const METHOD_NET_TASK_PUSH: u32 = 0x0202;
pub const METHOD_NET_SUBMIT: u32 = 0x0203;
pub const METHOD_NET_SETTLE_PUSH: u32 = 0x0204;
pub const METHOD_NET_SETTLE_LIST: u32 = 0x0205;
pub const METHOD_NET_SETTLE_ACK: u32 = 0x0206;
pub const METHOD_NET_CHAIN_RPC: u32 = 0x0207;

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
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated u16",
            ));
        }
        let v = u16::from_le_bytes(self.b[self.off..self.off + 2].try_into().unwrap());
        self.off += 2;
        Ok(v)
    }
    pub fn u64(&mut self) -> io::Result<u64> {
        if self.off + 8 > self.b.len() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated u64",
            ));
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
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated str",
            ));
        }
        let s = std::str::from_utf8(&self.b[self.off..self.off + n])
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        self.off += n;
        Ok(s)
    }
    /// Zero-copy borrowed length-prefixed (`u32 LE`) byte slice directly into the wire buffer.
    pub fn bytes32_ref(&mut self) -> io::Result<&'a [u8]> {
        if self.off + 4 > self.b.len() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated u32",
            ));
        }
        let n = u32::from_le_bytes(self.b[self.off..self.off + 4].try_into().unwrap()) as usize;
        self.off += 4;
        if self.off + n > self.b.len() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated bytes",
            ));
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
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "bad event push version",
        ));
    }
    let seq = r.u64()?;
    let sub_id = {
        if r.off + 4 > r.b.len() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated sub_id",
            ));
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
pub fn decode_wf_wake_push_view<'a>(
    payload: &'a [u8],
) -> io::Result<(u8, &'a str, &'a str, &'a str)> {
    let mut r = BinReader::new(payload);
    if r.u8()? != ZAP_WIRE_V1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "bad wake version",
        ));
    }
    let reason = r.u8()?;
    let ns = r.str_ref()?;
    let queue = r.str_ref()?;
    let wf_id = r.str_ref()?;
    Ok((reason, ns, queue, wf_id))
}

/// Zero-copy borrowed decode of `METHOD_NET_SUBMIT` ACK.
pub fn decode_net_submit_ack_view<'a>(
    raw: &'a [u8],
) -> io::Result<(bool, bool, bool, &'a str, &'a str, &'a str)> {
    let mut r = BinReader::new(raw);
    if r.u8()? != ZAP_WIRE_V1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "bad submit ack version",
        ));
    }
    let flags = r.u8()?;
    let _si_weight = r.f64()?;
    let _credit = r.f64()?;
    let _stake_mult = r.f64()?;
    let receipt_id = r.str_ref()?;
    let receipt_sha = r.str_ref()?;
    let state = r.str_ref()?;
    Ok((
        (flags & 1) != 0,
        (flags & 2) != 0,
        (flags & 4) != 0,
        receipt_id,
        receipt_sha,
        state,
    ))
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
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "bad wake version",
        ));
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

pub fn encode_net_state_bin(
    device_id: &str,
    opted_in: bool,
    idle: bool,
    signed: bool,
    unix_ns: i64,
) -> Vec<u8> {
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
    out.0
        .extend_from_slice(&body[..body.len().min(u16::MAX as usize)]);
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
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated u32",
        ));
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
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "bad task push version",
        ));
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

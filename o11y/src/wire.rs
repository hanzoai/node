// Copyright (C) 2025-2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

//! Native `lux.network/zap` v1.2.14 binary wire framing and JSON batch schemas
//! for Hanzo O11y ingest (`:4317` spans, `:4318` logs, `:4319` metrics).

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Canonical ZAP MsgType for trace span batches (`pkg/zapreceiver.MsgSpanBatch`).
pub const MSG_SPAN_BATCH: u16 = 1;
/// Canonical ZAP MsgType for metric batches (`pkg/zapmetricreceiver.MsgMetricBatch`).
pub const MSG_METRIC_BATCH: u16 = 2;
/// Canonical ZAP MsgType for log batches (`pkg/zaplogreceiver.MsgLogBatch`).
pub const MSG_LOG_BATCH: u16 = 3;

pub const ZAP_WIRE_VERSION_2: u16 = 2;
pub const ZAP_HEADER_SIZE: usize = 16;
pub const ZAP_MAX_NODE_ID_LEN: usize = 60;
pub const ZAP_MAX_FRAME_SIZE: usize = 64 * 1024 * 1024;

// ── Wire Schemas (1:1 with hanzo.ai/o11y/pkg/zap{,log,metric}receiver) ───────

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct SpanBatch {
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub app_name: String,
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub version: String,
    #[serde(skip_serializing_if = "BTreeMap::is_empty", default)]
    pub resource: BTreeMap<String, String>,
    pub spans: Vec<Span>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Span {
    pub trace_id: String,
    pub span_id: String,
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub parent_span_id: String,
    pub name: String,
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub kind: String,
    pub start_unix_ns: i64,
    pub end_unix_ns: i64,
    #[serde(skip_serializing_if = "BTreeMap::is_empty", default)]
    pub attributes: BTreeMap<String, serde_json::Value>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub events: Vec<SpanEvent>,
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub status_code: String,
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub status_message: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct SpanEvent {
    pub name: String,
    pub time_unix_ns: i64,
    #[serde(skip_serializing_if = "BTreeMap::is_empty", default)]
    pub attributes: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct LogBatch {
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub app_name: String,
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub version: String,
    #[serde(skip_serializing_if = "BTreeMap::is_empty", default)]
    pub resource: BTreeMap<String, String>,
    pub records: Vec<LogRecord>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct LogRecord {
    pub time_unix_ns: i64,
    #[serde(skip_serializing_if = "is_zero_i64", default)]
    pub observed_time_unix_ns: i64,
    #[serde(skip_serializing_if = "is_zero_i32", default)]
    pub severity: i32,
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub severity_text: String,
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub body: String,
    #[serde(skip_serializing_if = "BTreeMap::is_empty", default)]
    pub attributes: BTreeMap<String, serde_json::Value>,
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub trace_id: String,
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub span_id: String,
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub event_name: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct MetricBatch {
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub app_name: String,
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub version: String,
    #[serde(skip_serializing_if = "BTreeMap::is_empty", default)]
    pub resource: BTreeMap<String, String>,
    pub timestamp_ns: i64,
    pub families: Vec<MetricFamily>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct MetricFamily {
    pub name: String,
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub help: String,
    /// One of `"counter"`, `"gauge"`, `"histogram"`, `"summary"`.
    #[serde(rename = "type")]
    pub metric_type: String,
    pub metrics: Vec<Metric>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Metric {
    #[serde(skip_serializing_if = "BTreeMap::is_empty", default)]
    pub labels: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub value: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub sample_count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub sample_sum: Option<f64>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub buckets: Vec<Bucket>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub quantiles: Vec<Quantile>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Bucket {
    pub upper_bound: f64,
    pub cumulative_count: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Quantile {
    pub quantile: f64,
    pub value: f64,
}

fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}

fn is_zero_i32(v: &i32) -> bool {
    *v == 0
}

// ── ZAP v2 Binary Envelope Framing ───────────────────────────────────────────

/// Encodes the 80-byte ZAP NodeID handshake frame (`lux.network/zap.EncodeNodeIDHandshake`).
pub fn encode_node_id_handshake(node_id: &str) -> Vec<u8> {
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

/// Decodes the 80-byte ZAP NodeID handshake frame (`lux.network/zap.DecodeNodeIDHandshake`).
pub fn decode_node_id_handshake(raw: &[u8]) -> Option<String> {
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

/// Encodes a ZAP v2 message whose root object field 0 is a `Bytes` slice (`msg.Root().Bytes(0)`).
///
/// Matches `lux.network/zap` `Builder.StartObject(16); root.SetBytes(0, payload); FinishWithFlags(msgType << 8)`.
pub fn encode_batch_frame(msg_type: u16, payload: &[u8]) -> Vec<u8> {
    let root_size: usize = 16;
    let total = ZAP_HEADER_SIZE + root_size + payload.len();
    let mut buf = vec![0u8; total];
    buf[0..4].copy_from_slice(b"ZAP\0");
    buf[4..6].copy_from_slice(&ZAP_WIRE_VERSION_2.to_le_bytes());
    buf[6..8].copy_from_slice(&(msg_type << 8).to_le_bytes());
    buf[8..12].copy_from_slice(&(ZAP_HEADER_SIZE as u32).to_le_bytes());
    buf[12..16].copy_from_slice(&(total as u32).to_le_bytes());
    if !payload.is_empty() {
        // Relative offset from root field 0 (byte 16) to payload start (byte 32) = 16.
        buf[ZAP_HEADER_SIZE..ZAP_HEADER_SIZE + 4].copy_from_slice(&(root_size as u32).to_le_bytes());
        buf[ZAP_HEADER_SIZE + 4..ZAP_HEADER_SIZE + 8]
            .copy_from_slice(&(payload.len() as u32).to_le_bytes());
        buf[ZAP_HEADER_SIZE + root_size..].copy_from_slice(payload);
    }
    buf
}

/// Decodes a ZAP v2 message created by `encode_batch_frame` or `lux.network/zap.Builder`.
pub fn decode_batch_frame(raw: &[u8]) -> Option<(u16, Vec<u8>)> {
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
    let msg_type = flags >> 8;
    let rel_off = u32::from_le_bytes([
        raw[root_off],
        raw[root_off + 1],
        raw[root_off + 2],
        raw[root_off + 3],
    ]) as usize;
    let len = u32::from_le_bytes([
        raw[root_off + 4],
        raw[root_off + 5],
        raw[root_off + 6],
        raw[root_off + 7],
    ]) as usize;
    if rel_off == 0 || len == 0 {
        return Some((msg_type, Vec::new()));
    }
    let start = root_off.checked_add(rel_off)?;
    if start < ZAP_HEADER_SIZE {
        return None;
    }
    let end = start.checked_add(len)?;
    if end > total_sz {
        return None;
    }
    Some((msg_type, raw[start..end].to_vec()))
}

/// Writes a length-prefixed ZAP frame (`[4B LE len][frame]`) in one coalesced TLS write
/// using a caller-owned scratch buffer (capped at 64 KiB to prevent RSS bloat).
pub async fn write_le_frame_with_buf<W: AsyncWrite + Unpin>(
    writer: &mut W,
    data: &[u8],
    scratch: &mut Vec<u8>,
) -> io::Result<()> {
    if data.len() > ZAP_MAX_FRAME_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("zap frame too large: {} bytes", data.len()),
        ));
    }
    scratch.clear();
    scratch.reserve(4 + data.len());
    scratch.extend_from_slice(&(data.len() as u32).to_le_bytes());
    scratch.extend_from_slice(data);
    let res = writer.write_all(scratch).await;
    if scratch.capacity() > 64 * 1024 {
        scratch.clear();
        scratch.shrink_to(16 * 1024);
    }
    res?;
    writer.flush().await
}

/// Writes a length-prefixed ZAP frame (`[4B LE len][frame]`) in one coalesced TLS write.
pub async fn write_le_frame<W: AsyncWrite + Unpin>(writer: &mut W, data: &[u8]) -> io::Result<()> {
    let mut buf = Vec::with_capacity(4 + data.len());
    write_le_frame_with_buf(writer, data, &mut buf).await
}

/// Reads a length-prefixed ZAP frame (`[4B LE len][frame]`). Returns `Ok(None)` on clean EOF.
pub async fn read_le_frame<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut hdr = [0u8; 4];
    match reader.read_exact(&mut hdr).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_le_bytes(hdr) as usize;
    if len == 0 || len > ZAP_MAX_FRAME_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid zap frame length: {len}"),
        ));
    }
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body).await?;
    Ok(Some(body))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handshake_roundtrip() {
        let raw = encode_node_id_handshake("hanzod-o11y-logs-node-a");
        assert_eq!(raw.len(), 80);
        assert_eq!(
            decode_node_id_handshake(&raw).as_deref(),
            Some("hanzod-o11y-logs-node-a")
        );
    }

    #[test]
    fn batch_frame_roundtrip_matches_zap_bytes0() {
        let batch = LogBatch {
            app_name: "hanzod".into(),
            version: "0.6.14".into(),
            resource: BTreeMap::from([("k8s.node.name".into(), "node-a".into())]),
            records: vec![LogRecord {
                time_unix_ns: 1_700_000_000_000_000_000,
                observed_time_unix_ns: 1_700_000_000_000_000_100,
                severity: 9,
                severity_text: "INFO".into(),
                body: "hello pure-pq zap".into(),
                ..Default::default()
            }],
        };
        let payload = serde_json::to_vec(&batch).unwrap();
        let frame = encode_batch_frame(MSG_LOG_BATCH, &payload);
        let (msg_type, decoded) = decode_batch_frame(&frame).unwrap();
        assert_eq!(msg_type, MSG_LOG_BATCH);
        assert_eq!(decoded, payload);
        let roundtrip: LogBatch = serde_json::from_slice(&decoded).unwrap();
        assert_eq!(roundtrip, batch);
    }
}

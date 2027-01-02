// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Native Pure-PQ mTLS 1.3 binary ZAP KV client (`ZAP_MSG_KV_BIN = 302`).
//!
//! Speaks the exact byte-for-byte wire protocol of `hanzoai/kv/modules/zap/zap_protocol.h`
//! and `zap_module.c` over fail-closed Pure-PQ mTLS 1.3 (`MLKEM1024` + FIPS 204 `ML-DSA`),
//! eliminating plaintext RESP (`:6380`), HTTP, and JSON from host `hanzod` KV probing and
//! HA hooks (`AUTH`, `ROLE`, `INFO`, `CONFIG`, `SET`, `DEL`, `CLIENT`, `REPLICAOF`).

use crate::ha::quasar_zap::{
    build_pure_pq_client_connector, verify_negotiated_client_tls, QuasarZapTlsConfig,
};
use rustls_pki_types::ServerName;
use sha2::{Digest, Sha256};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Mutex as AsyncMutex;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

pub const ZAP_KV_MAGIC: &[u8; 4] = b"ZAP\0";
pub const ZAP_KV_VERSION: u16 = 1;
pub const ZAP_KV_HEADER_SIZE: usize = 16;
pub const ZAP_KV_ROOT_SIZE: usize = 20;
pub const ZAP_MSG_KV_BIN: u16 = 302;
pub const ZAP_KV_MAX_FRAME: usize = 16 * 1024 * 1024;
pub const ZAP_KV_MAX_ARGS: usize = 4096;
pub const ZAP_KV_MAX_CMD_LEN: usize = 64;
pub const ZAP_KV_DEFAULT_PORT: u16 = crate::zap_ws::ZAP_DEFAULT_PORT;
pub const DEFAULT_KV_ZAP_SERVER_NAME: &str = "hanzo-pq-zap.internal";

const ZAP_REQ_DB: usize = 0;
const ZAP_REQ_OP: usize = 4;
const ZAP_REQ_ARGS: usize = 12;

const ZAP_RESP_STATUS: usize = 0;
const ZAP_RESP_BODY: usize = 4;

pub const ZAP_VAL_NULL: u8 = 0x00;
pub const ZAP_VAL_STRING: u8 = 0x01;
pub const ZAP_VAL_INT64: u8 = 0x02;
pub const ZAP_VAL_ERROR: u8 = 0x03;
pub const ZAP_VAL_ARRAY: u8 = 0x04;
pub const ZAP_VAL_BOOL: u8 = 0x05;
pub const ZAP_VAL_DOUBLE: u8 = 0x06;

const MAX_TLV_DEPTH: usize = 32;

/// Binary TLV value matching `ZAP_VAL_*` in `hanzoai/kv/modules/zap/zap_protocol.h`.
#[derive(Debug, Clone, PartialEq)]
pub enum ZapKvValue {
    Null,
    String(Vec<u8>),
    Int64(i64),
    Error(String),
    Array(Vec<ZapKvValue>),
    Bool(bool),
    Double(f64),
}

impl ZapKvValue {
    /// Encode a value as binary TLV bytes (zero JSON).
    pub fn encode_tlv(&self) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        self.append_tlv(&mut out, 0)?;
        Ok(out)
    }

    fn append_tlv(&self, out: &mut Vec<u8>, depth: usize) -> Result<(), String> {
        if depth > MAX_TLV_DEPTH {
            return Err("kv zap: TLV nesting depth exceeded".into());
        }
        match self {
            Self::Null => out.push(ZAP_VAL_NULL),
            Self::String(bytes) => {
                let len = u32::try_from(bytes.len())
                    .map_err(|_| "kv zap: TLV string too large".to_string())?;
                out.push(ZAP_VAL_STRING);
                out.extend_from_slice(&len.to_le_bytes());
                out.extend_from_slice(bytes);
            }
            Self::Int64(v) => {
                out.push(ZAP_VAL_INT64);
                out.extend_from_slice(&v.to_le_bytes());
            }
            Self::Error(msg) => {
                let bytes = msg.as_bytes();
                let len = u32::try_from(bytes.len())
                    .map_err(|_| "kv zap: TLV error too large".to_string())?;
                out.push(ZAP_VAL_ERROR);
                out.extend_from_slice(&len.to_le_bytes());
                out.extend_from_slice(bytes);
            }
            Self::Array(items) => {
                let count = u32::try_from(items.len())
                    .map_err(|_| "kv zap: TLV array too large".to_string())?;
                out.push(ZAP_VAL_ARRAY);
                out.extend_from_slice(&count.to_le_bytes());
                for item in items {
                    item.append_tlv(out, depth + 1)?;
                }
            }
            Self::Bool(b) => {
                out.push(ZAP_VAL_BOOL);
                out.push(u8::from(*b));
            }
            Self::Double(d) => {
                out.push(ZAP_VAL_DOUBLE);
                out.extend_from_slice(&d.to_le_bytes());
            }
        }
        Ok(())
    }

    /// Decode a binary TLV payload emitted by `zap_module.c`.
    pub fn decode_tlv(bytes: &[u8]) -> Result<Self, String> {
        if bytes.is_empty() {
            return Ok(Self::Null);
        }
        let (val, rest) = Self::decode_depth(bytes, 0)?;
        if !rest.is_empty() {
            return Err(format!("kv zap: trailing {} bytes in TLV reply", rest.len()));
        }
        Ok(val)
    }

    fn decode_depth(bytes: &[u8], depth: usize) -> Result<(Self, &[u8]), String> {
        if depth > MAX_TLV_DEPTH {
            return Err("kv zap: TLV nesting depth exceeded".into());
        }
        let (&tag, rest) = bytes
            .split_first()
            .ok_or_else(|| "kv zap: truncated TLV tag".to_string())?;
        match tag {
            ZAP_VAL_NULL => Ok((Self::Null, rest)),
            ZAP_VAL_STRING | ZAP_VAL_ERROR => {
                if rest.len() < 4 {
                    return Err("kv zap: truncated TLV string length".into());
                }
                let len = u32::from_le_bytes(rest[..4].try_into().unwrap()) as usize;
                let rest = &rest[4..];
                if len > rest.len() {
                    return Err(format!(
                        "kv zap: truncated TLV string payload ({len} > {})",
                        rest.len()
                    ));
                }
                let (payload, tail) = rest.split_at(len);
                if tag == ZAP_VAL_STRING {
                    Ok((Self::String(payload.to_vec()), tail))
                } else {
                    Ok((Self::Error(String::from_utf8_lossy(payload).into_owned()), tail))
                }
            }
            ZAP_VAL_INT64 => {
                if rest.len() < 8 {
                    return Err("kv zap: truncated TLV int64".into());
                }
                let v = i64::from_le_bytes(rest[..8].try_into().unwrap());
                Ok((Self::Int64(v), &rest[8..]))
            }
            ZAP_VAL_BOOL => {
                let (&b, tail) = rest
                    .split_first()
                    .ok_or_else(|| "kv zap: truncated TLV bool".to_string())?;
                Ok((Self::Bool(b != 0), tail))
            }
            ZAP_VAL_DOUBLE => {
                if rest.len() < 8 {
                    return Err("kv zap: truncated TLV double".into());
                }
                let d = f64::from_le_bytes(rest[..8].try_into().unwrap());
                Ok((Self::Double(d), &rest[8..]))
            }
            ZAP_VAL_ARRAY => {
                if rest.len() < 4 {
                    return Err("kv zap: truncated TLV array length".into());
                }
                let count = u32::from_le_bytes(rest[..4].try_into().unwrap()) as usize;
                let mut cur = &rest[4..];
                if count > cur.len() {
                    return Err(format!("kv zap: invalid TLV array count {count}"));
                }
                let mut items = Vec::with_capacity(count);
                for _ in 0..count {
                    let (item, next) = Self::decode_depth(cur, depth + 1)?;
                    items.push(item);
                    cur = next;
                }
                Ok((Self::Array(items), cur))
            }
            other => Err(format!("kv zap: unknown TLV tag 0x{other:02x}")),
        }
    }
}

/// Encode binary argv payload: `u32 argc LE + argc * (u32 len LE + raw bytes)`.
pub fn encode_binary_argv(args: &[&[u8]]) -> Result<Vec<u8>, String> {
    if args.is_empty() {
        return Ok(Vec::new());
    }
    if args.len() > ZAP_KV_MAX_ARGS {
        return Err(format!("kv zap: too many args ({} > {ZAP_KV_MAX_ARGS})", args.len()));
    }
    let mut size: usize = 4;
    for a in args {
        size = size
            .checked_add(4)
            .and_then(|s| s.checked_add(a.len()))
            .ok_or_else(|| "kv zap: args overflow".to_string())?;
    }
    let mut out = Vec::with_capacity(size);
    out.extend_from_slice(&(args.len() as u32).to_le_bytes());
    for a in args {
        let len = u32::try_from(a.len()).map_err(|_| "kv zap: arg too large".to_string())?;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(a);
    }
    Ok(out)
}

/// Decode binary argv payload into owned argument byte vectors.
pub fn decode_binary_argv(buf: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    if buf.is_empty() {
        return Ok(Vec::new());
    }
    if buf.len() < 4 {
        return Err("kv zap: truncated binary argv".into());
    }
    let argc = u32::from_le_bytes(buf[..4].try_into().unwrap()) as usize;
    if argc > ZAP_KV_MAX_ARGS {
        return Err(format!("kv zap: too many args ({argc} > {ZAP_KV_MAX_ARGS})"));
    }
    let mut off = 4usize;
    let mut out = Vec::with_capacity(argc);
    for _ in 0..argc {
        if off + 4 > buf.len() {
            return Err("kv zap: truncated arg length".into());
        }
        let alen = u32::from_le_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
        off += 4;
        if alen > buf.len() - off {
            return Err("kv zap: truncated arg bytes".into());
        }
        out.push(buf[off..off + alen].to_vec());
        off += alen;
    }
    if off != buf.len() {
        return Err(format!("kv zap: trailing {} bytes in binary argv", buf.len() - off));
    }
    Ok(out)
}

/// Encode a pure binary ZAP v1 KV request frame (`ZAP_MSG_KV_BIN = 302`) directly
/// into `buf` without allocating an intermediate binary argv buffer.
pub fn encode_kv_request_into(
    buf: &mut Vec<u8>,
    db: u32,
    op: &str,
    args: &[&[u8]],
) -> Result<(), String> {
    let op_bytes = op.as_bytes();
    if op_bytes.is_empty() || op_bytes.len() > ZAP_KV_MAX_CMD_LEN {
        return Err(format!("kv zap: invalid command opcode length {}", op_bytes.len()));
    }
    if op_bytes
        .iter()
        .any(|&ch| !(0x21..=0x7E).contains(&ch) || ch == b'/' || ch == b'{')
    {
        return Err("kv zap: invalid command opcode characters".into());
    }
    let args_blob_len = if args.is_empty() {
        0usize
    } else {
        if args.len() > ZAP_KV_MAX_ARGS {
            return Err(format!(
                "kv zap: too many args ({} > {ZAP_KV_MAX_ARGS})",
                args.len()
            ));
        }
        let mut size: usize = 4;
        for a in args {
            size = size
                .checked_add(4)
                .and_then(|s| s.checked_add(a.len()))
                .ok_or_else(|| "kv zap: args overflow".to_string())?;
        }
        size
    };
    let root_off = ZAP_KV_HEADER_SIZE;
    let op_off = root_off + ZAP_KV_ROOT_SIZE;
    let args_off = op_off + op_bytes.len();
    let raw = args_off
        .checked_add(args_blob_len)
        .ok_or_else(|| "kv zap: frame size overflow".to_string())?;
    let total = (raw + 7) & !7;
    if total > ZAP_KV_MAX_FRAME {
        return Err(format!("kv zap: request frame too large ({total} > {ZAP_KV_MAX_FRAME})"));
    }

    buf.clear();
    buf.resize(total, 0);
    buf[0..4].copy_from_slice(ZAP_KV_MAGIC);
    buf[4..6].copy_from_slice(&ZAP_KV_VERSION.to_le_bytes());
    buf[6..8].copy_from_slice(&ZAP_MSG_KV_BIN.to_le_bytes());
    buf[8..12].copy_from_slice(&(root_off as u32).to_le_bytes());
    buf[12..16].copy_from_slice(&(total as u32).to_le_bytes());

    buf[root_off + ZAP_REQ_DB..root_off + ZAP_REQ_DB + 4].copy_from_slice(&db.to_le_bytes());

    let op_pos = root_off + ZAP_REQ_OP;
    let op_rel = i32::try_from(op_off - op_pos).map_err(|_| "kv zap: op offset overflow")?;
    buf[op_pos..op_pos + 4].copy_from_slice(&op_rel.to_le_bytes());
    buf[op_pos + 4..op_pos + 8].copy_from_slice(&(op_bytes.len() as u32).to_le_bytes());
    buf[op_off..op_off + op_bytes.len()].copy_from_slice(op_bytes);

    if args_blob_len > 0 {
        let args_pos = root_off + ZAP_REQ_ARGS;
        let args_rel =
            i32::try_from(args_off - args_pos).map_err(|_| "kv zap: args offset overflow")?;
        buf[args_pos..args_pos + 4].copy_from_slice(&args_rel.to_le_bytes());
        buf[args_pos + 4..args_pos + 8].copy_from_slice(&(args_blob_len as u32).to_le_bytes());
        let mut off = args_off;
        buf[off..off + 4].copy_from_slice(&(args.len() as u32).to_le_bytes());
        off += 4;
        for a in args {
            let len = u32::try_from(a.len()).map_err(|_| "kv zap: arg too large".to_string())?;
            buf[off..off + 4].copy_from_slice(&len.to_le_bytes());
            off += 4;
            buf[off..off + a.len()].copy_from_slice(a);
            off += a.len();
        }
    }

    Ok(())
}

/// Encode a pure binary ZAP v1 KV request frame (`ZAP_MSG_KV_BIN = 302`).
pub fn encode_kv_request(db: u32, op: &str, args: &[&[u8]]) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    encode_kv_request_into(&mut buf, db, op, args)?;
    Ok(buf)
}

fn read_slice<'a>(
    frame: &'a [u8],
    total: usize,
    obj_off: usize,
    field_off: usize,
) -> Result<Option<&'a [u8]>, String> {
    let pos = obj_off + field_off;
    if pos + 8 > total {
        return Err("kv zap: slice header out of bounds".into());
    }
    let rel = i32::from_le_bytes(frame[pos..pos + 4].try_into().unwrap());
    let len = u32::from_le_bytes(frame[pos + 4..pos + 8].try_into().unwrap()) as usize;
    if rel == 0 || len == 0 {
        return Ok(None);
    }
    let abs = (pos as i64) + (rel as i64);
    if abs < 0 || (abs as usize) > total || len > total - (abs as usize) {
        return Err(format!(
            "kv zap: slice out of bounds (abs={abs}, len={len}, total={total})"
        ));
    }
    let abs = abs as usize;
    Ok(Some(&frame[abs..abs + len]))
}

fn parse_frame_header(hdr: &[u8]) -> Result<(u16, usize, usize), String> {
    if hdr.len() < ZAP_KV_HEADER_SIZE {
        return Err("kv zap: truncated header".into());
    }
    if &hdr[0..4] != ZAP_KV_MAGIC {
        return Err("kv zap: invalid magic".into());
    }
    let version = u16::from_le_bytes(hdr[4..6].try_into().unwrap());
    if version != ZAP_KV_VERSION {
        return Err(format!("kv zap: unsupported version {version}"));
    }
    let msg_type = u16::from_le_bytes(hdr[6..8].try_into().unwrap());
    let root_off = u32::from_le_bytes(hdr[8..12].try_into().unwrap()) as usize;
    let total = u32::from_le_bytes(hdr[12..16].try_into().unwrap()) as usize;
    if total < ZAP_KV_HEADER_SIZE + ZAP_KV_ROOT_SIZE || total > ZAP_KV_MAX_FRAME {
        return Err(format!("kv zap: invalid frame size {total}"));
    }
    if root_off < ZAP_KV_HEADER_SIZE || root_off > total - ZAP_KV_ROOT_SIZE {
        return Err(format!(
            "kv zap: malformed root offset (root={root_off}, size={total})"
        ));
    }
    Ok((msg_type, root_off, total))
}

/// Decode a pure binary ZAP v1 KV request frame (`ZAP_MSG_KV_BIN = 302`).
#[allow(dead_code)]
pub fn decode_kv_request(frame: &[u8]) -> Result<(u32, String, Vec<Vec<u8>>), String> {
    let (msg_type, root_off, total) = parse_frame_header(frame)?;
    if total > frame.len() {
        return Err(format!("kv zap: truncated frame ({} < {total})", frame.len()));
    }
    if msg_type != ZAP_MSG_KV_BIN {
        return Err(format!(
            "kv zap: unsupported request msg_type {msg_type} (want {ZAP_MSG_KV_BIN})"
        ));
    }
    let db = u32::from_le_bytes(frame[root_off + ZAP_REQ_DB..root_off + ZAP_REQ_DB + 4].try_into().unwrap());
    let op_bytes = read_slice(frame, total, root_off, ZAP_REQ_OP)?
        .ok_or_else(|| "kv zap: missing command opcode".to_string())?;
    let op = std::str::from_utf8(op_bytes)
        .map_err(|_| "kv zap: non-utf8 command opcode".to_string())?
        .to_string();
    let args = match read_slice(frame, total, root_off, ZAP_REQ_ARGS)? {
        Some(blob) => decode_binary_argv(blob)?,
        None => Vec::new(),
    };
    Ok((db, op, args))
}

/// Append a pure binary ZAP v1 KV response frame (`ZAP_MSG_KV_BIN = 302`) directly
/// to the end of `buf` without allocating an intermediate TLV buffer.
pub fn append_kv_response_frame(
    buf: &mut Vec<u8>,
    status: u32,
    value: &ZapKvValue,
) -> Result<(), String> {
    let start = buf.len();
    let root_off = ZAP_KV_HEADER_SIZE;
    let body_off = root_off + ZAP_KV_ROOT_SIZE;

    buf.resize(start + body_off, 0);
    if let Err(e) = value.append_tlv(buf, 0) {
        buf.truncate(start);
        return Err(e);
    }
    let body_len = buf.len() - (start + body_off);
    let raw = body_off
        .checked_add(body_len)
        .ok_or_else(|| {
            buf.truncate(start);
            "kv zap: response frame overflow".to_string()
        })?;
    let total = (raw + 7) & !7;
    if total > ZAP_KV_MAX_FRAME {
        buf.truncate(start);
        return Err(format!("kv zap: response frame too large ({total} > {ZAP_KV_MAX_FRAME})"));
    }
    buf.resize(start + total, 0);

    let frame = &mut buf[start..start + total];
    frame[0..4].copy_from_slice(ZAP_KV_MAGIC);
    frame[4..6].copy_from_slice(&ZAP_KV_VERSION.to_le_bytes());
    frame[6..8].copy_from_slice(&ZAP_MSG_KV_BIN.to_le_bytes());
    frame[8..12].copy_from_slice(&(root_off as u32).to_le_bytes());
    frame[12..16].copy_from_slice(&(total as u32).to_le_bytes());

    frame[root_off + ZAP_RESP_STATUS..root_off + ZAP_RESP_STATUS + 4]
        .copy_from_slice(&status.to_le_bytes());
    if body_len > 0 {
        let pos = root_off + ZAP_RESP_BODY;
        let rel = (ZAP_KV_ROOT_SIZE - ZAP_RESP_BODY) as i32;
        frame[pos..pos + 4].copy_from_slice(&rel.to_le_bytes());
        frame[pos + 4..pos + 8].copy_from_slice(&(body_len as u32).to_le_bytes());
    }
    Ok(())
}

/// Encode a pure binary ZAP v1 KV response frame (`ZAP_MSG_KV_BIN = 302`) into `buf`.
pub fn encode_kv_response_into(
    buf: &mut Vec<u8>,
    status: u32,
    value: &ZapKvValue,
) -> Result<(), String> {
    buf.clear();
    append_kv_response_frame(buf, status, value)
}

/// Encode a pure binary ZAP v1 KV response frame (`ZAP_MSG_KV_BIN = 302`).
#[allow(dead_code)]
pub fn encode_kv_response(status: u32, value: &ZapKvValue) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    encode_kv_response_into(&mut buf, status, value)?;
    Ok(buf)
}

/// Decode a pure binary ZAP v1 KV response frame (`ZAP_MSG_KV_BIN = 302`).
pub fn decode_kv_response(frame: &[u8]) -> Result<(u32, ZapKvValue), String> {
    let (msg_type, root_off, total) = parse_frame_header(frame)?;
    if total > frame.len() {
        return Err(format!("kv zap: truncated frame ({} < {total})", frame.len()));
    }
    if msg_type != ZAP_MSG_KV_BIN {
        return Err(format!(
            "kv zap: unsupported response msg_type {msg_type} (want {ZAP_MSG_KV_BIN})"
        ));
    }
    let status = u32::from_le_bytes(
        frame[root_off + ZAP_RESP_STATUS..root_off + ZAP_RESP_STATUS + 4]
            .try_into()
            .unwrap(),
    );
    let value = match read_slice(frame, total, root_off, ZAP_RESP_BODY)? {
        Some(body) => ZapKvValue::decode_tlv(body)?,
        None => ZapKvValue::Null,
    };
    Ok((status, value))
}

/// Read a single bounded binary ZAP v1 KV frame from an async stream into `buf`.
/// Returns `Ok(false)` on clean EOF at a frame boundary.
pub async fn read_kv_frame_into<R: AsyncRead + Unpin>(
    r: &mut R,
    buf: &mut Vec<u8>,
) -> io::Result<bool> {
    let mut hdr = [0u8; ZAP_KV_HEADER_SIZE];
    let mut got = 0usize;
    while got < ZAP_KV_HEADER_SIZE {
        let n = r.read(&mut hdr[got..]).await?;
        if n == 0 {
            if got == 0 {
                return Ok(false);
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "kv zap: truncated frame header",
            ));
        }
        got += n;
    }
    let (msg_type, _, total) = parse_frame_header(&hdr)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    if msg_type != ZAP_MSG_KV_BIN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("kv zap: unsupported msg_type {msg_type} (want {ZAP_MSG_KV_BIN})"),
        ));
    }
    buf.resize(total, 0);
    buf[..ZAP_KV_HEADER_SIZE].copy_from_slice(&hdr);
    if total > ZAP_KV_HEADER_SIZE {
        r.read_exact(&mut buf[ZAP_KV_HEADER_SIZE..]).await?;
    }
    Ok(true)
}

/// Read a single bounded binary ZAP v1 KV frame from an async stream.
pub async fn read_kv_frame<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<Vec<u8>> {
    let mut frame = Vec::new();
    if !read_kv_frame_into(r, &mut frame).await? {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "kv zap: unexpected EOF",
        ));
    }
    Ok(frame)
}

// ── URL & Pure-PQ mTLS 1.3 Configuration Resolution ──────────────────────────

/// True when `raw` names a Pure-PQ ZAP KV URL (`zap+pq://`, `zap+purepq://`, `zap://`).
pub fn is_zap_kv_url(raw: &str) -> bool {
    let s = raw.trim().to_ascii_lowercase();
    s.starts_with("zap+pq://") || s.starts_with("zap+purepq://") || s.starts_with("zap://")
}

/// True when an environment flag is explicitly enabled (`1`, `true`, `yes`, `on`).
pub fn env_flag(v: Option<&str>) -> bool {
    matches!(
        v.map(|s| s.trim().to_ascii_lowercase()).as_deref(),
        Some("1" | "true" | "yes" | "on")
    )
}

/// True when `HANZO_ZAP_REQUIRE_PQ` is set in the process environment.
pub fn process_require_pq() -> bool {
    env_flag(std::env::var("HANZO_ZAP_REQUIRE_PQ").ok().as_deref())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedKvAddr {
    pub host_port: String,
    pub is_zap: bool,
    pub db: u32,
    pub server_name: Option<String>,
}

fn validate_host_port(name: &str, raw: &str, default_port: Option<u16>) -> Result<String, String> {
    let v = raw.trim();
    if v.is_empty() || v.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control()) {
        return Err(format!("{name}={raw:?} is not host:port"));
    }
    // IPv6 bracketed form: `[::1]:9999` or `[::1]`
    if let Some(after_open) = v.strip_prefix('[') {
        let Some((host, rest)) = after_open.split_once(']') else {
            return Err(format!("{name}={raw:?} has unterminated IPv6 host"));
        };
        if host.is_empty() {
            return Err(format!("{name}={raw:?} has empty host"));
        }
        if rest.is_empty() {
            return match default_port {
                Some(p) => Ok(format!("[{host}]:{p}")),
                None => Err(format!("{name}={raw:?} is not host:port")),
            };
        }
        let Some(port_s) = rest.strip_prefix(':') else {
            return Err(format!("{name}={raw:?} is not host:port"));
        };
        let port: u16 = port_s
            .parse()
            .ok()
            .filter(|&p| p > 0)
            .ok_or_else(|| format!("{name}={raw:?} is not host:port"))?;
        return Ok(format!("[{host}]:{port}"));
    }

    match v.rsplit_once(':') {
        Some((h, p)) => {
            if h.is_empty() || h.contains(':') {
                return Err(format!("{name}={raw:?} is not host:port"));
            }
            let port: u16 = p
                .parse()
                .ok()
                .filter(|&p| p > 0)
                .ok_or_else(|| format!("{name}={raw:?} is not host:port"))?;
            Ok(format!("{h}:{port}"))
        }
        None => match default_port {
            Some(p) => Ok(format!("{v}:{p}")),
            None => Err(format!("{name}={raw:?} is not host:port")),
        },
    }
}

/// Parse a KV address (`host:port` or `zap+pq://host[:port][/db][?server_name=...]`).
pub fn parse_kv_addr(name: &str, raw: &str) -> Result<ParsedKvAddr, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(format!("{name}={raw:?} is empty or contains whitespace"));
    }
    let lower = trimmed.to_ascii_lowercase();
    let rest = if lower.starts_with("zap+purepq://") {
        Some(&trimmed["zap+purepq://".len()..])
    } else if lower.starts_with("zap+pq://") {
        Some(&trimmed["zap+pq://".len()..])
    } else if lower.starts_with("zap://") {
        Some(&trimmed["zap://".len()..])
    } else {
        None
    };

    let Some(rest) = rest else {
        let hp = validate_host_port(name, trimmed, None)?;
        return Ok(ParsedKvAddr {
            host_port: hp,
            is_zap: false,
            db: 0,
            server_name: None,
        });
    };

    let (before_query, query) = match rest.split_once('?') {
        Some((a, b)) => (a, Some(b)),
        None => (rest, None),
    };
    let (authority, path) = match before_query.split_once('/') {
        Some((a, b)) => (a, Some(b)),
        None => (before_query, None),
    };
    let host_port = validate_host_port(name, authority, Some(ZAP_KV_DEFAULT_PORT))?;
    let db = match path.map(str::trim).filter(|p| !p.is_empty()) {
        Some(p) => p
            .parse::<u32>()
            .map_err(|_| format!("{name}={raw:?} has invalid db index {p:?}"))?,
        None => 0,
    };
    let mut server_name = None;
    if let Some(q) = query {
        for pair in q.split('&').filter(|p| !p.is_empty()) {
            if let Some((k, v)) = pair.split_once('=') {
                if k == "server_name" && !v.trim().is_empty() {
                    server_name = Some(v.trim().to_string());
                }
            }
        }
    }
    Ok(ParsedKvAddr {
        host_port,
        is_zap: true,
        db,
        server_name,
    })
}

/// Strip any `zap*://` scheme and path/query from a follow target so `REPLICAOF <host> <port>`
/// always receives a clean `(host, port)` pair.
pub fn split_follow_host_port(raw: &str) -> Result<(String, String), String> {
    let parsed = parse_kv_addr("follow", raw)?;
    if let Some(rest) = parsed.host_port.strip_prefix('[') {
        let (h, p) = rest
            .split_once("]:")
            .ok_or_else(|| format!("follow {raw:?}: want host:port"))?;
        Ok((h.to_string(), p.to_string()))
    } else {
        let (h, p) = parsed
            .host_port
            .rsplit_once(':')
            .ok_or_else(|| format!("follow {raw:?}: want host:port"))?;
        Ok((h.to_string(), p.to_string()))
    }
}

/// Resolved Pure-PQ mTLS 1.3 binary ZAP KV client configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KvZapClientConfig {
    pub addr: String,
    pub server_name: String,
    pub tls: QuasarZapTlsConfig,
    pub db: u32,
}

impl KvZapClientConfig {
    /// Validate that all mandatory Pure-PQ mTLS 1.3 inputs are present (fail-closed).
    pub fn validate(&self) -> Result<(), String> {
        let has_cert = self.tls.cert_path.is_some() || self.tls.cert_pem.is_some();
        let has_key = self.tls.key_path.is_some() || self.tls.key_pem.is_some();
        let has_ca = self.tls.ca_path.is_some() || self.tls.ca_pem.is_some();
        if !has_cert || !has_key || !has_ca {
            return Err(
                "kv Pure-PQ ZAP mTLS requires HANZO_HA_KV_ZAP_TLS_DIR, HANZO_HA_KV_ZAP_TLS_{CERT,KEY,CA}, or HANZO_HA_QUASAR_ZAP_TLS_{CERT,KEY,CA}"
                    .into(),
            );
        }
        ServerName::try_from(self.server_name.clone()).map_err(|e| {
            format!("kv Pure-PQ ZAP invalid server_name {:?}: {e}", self.server_name)
        })?;
        Ok(())
    }
}

fn dir_candidate(dir: &Path, primary: &str, fallback: Option<&str>) -> PathBuf {
    let p = dir.join(primary);
    if p.exists() {
        return p;
    }
    if let Some(fb) = fallback {
        let f = dir.join(fb);
        if f.exists() {
            return f;
        }
    }
    p
}

/// Resolve optional Pure-PQ binary ZAP KV client settings from `raw_addr` and `env`.
///
/// Returns:
/// - `Ok(None)` ONLY when `raw_addr` is NOT a `zap*://` URL, `force_pq` is false,
///   `HANZO_ZAP_REQUIRE_PQ` is not set, and no `HANZO_HA_KV_ZAP_TLS_*` env var is set.
/// - `Ok(Some(cfg))` when Pure-PQ ZAP is selected and all mTLS credentials resolve cleanly.
/// - `Err(msg)` fail-closed when Pure-PQ ZAP is selected/required but credentials or URL are invalid.
pub fn resolve_kv_zap_config(
    name: &str,
    raw_addr: &str,
    force_pq: bool,
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Option<KvZapClientConfig>, String> {
    let get = |k: &str| env(k).map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
    let parsed = parse_kv_addr(name, raw_addr)?;

    let require_pq = force_pq || env_flag(get("HANZO_ZAP_REQUIRE_PQ").as_deref());
    let kv_tls_dir = get("HANZO_HA_KV_ZAP_TLS_DIR").map(PathBuf::from);
    let has_explicit_kv_tls = kv_tls_dir.is_some()
        || get("HANZO_HA_KV_ZAP_TLS_CERT").is_some()
        || get("HANZO_HA_KV_ZAP_TLS_KEY").is_some()
        || get("HANZO_HA_KV_ZAP_TLS_CA").is_some();

    if !parsed.is_zap && !require_pq && !has_explicit_kv_tls {
        return Ok(None);
    }

    let generic_pq_dir = get("HANZO_PQ_TLS_DIR").map(PathBuf::from);

    let cert_path = get("HANZO_HA_KV_ZAP_TLS_CERT")
        .or_else(|| get("KV_ZAP_TLS_CERT"))
        .map(PathBuf::from)
        .or_else(|| kv_tls_dir.as_deref().map(|d| dir_candidate(d, "tls.crt", Some("client.crt"))))
        .or_else(|| {
            get("HANZO_HA_QUASAR_ZAP_TLS_CERT")
                .or_else(|| get("HANZO_QUASAR_ZAP_TLS_CERT"))
                .or_else(|| get("HANZO_ZAP_TLS_CERT"))
                .map(PathBuf::from)
        })
        .or_else(|| {
            generic_pq_dir
                .as_deref()
                .map(|d| dir_candidate(d, "tls.crt", Some("client.crt")))
        });

    let key_path = get("HANZO_HA_KV_ZAP_TLS_KEY")
        .or_else(|| get("KV_ZAP_TLS_KEY"))
        .map(PathBuf::from)
        .or_else(|| kv_tls_dir.as_deref().map(|d| dir_candidate(d, "tls.key", Some("client.key"))))
        .or_else(|| {
            get("HANZO_HA_QUASAR_ZAP_TLS_KEY")
                .or_else(|| get("HANZO_QUASAR_ZAP_TLS_KEY"))
                .or_else(|| get("HANZO_ZAP_TLS_KEY"))
                .map(PathBuf::from)
        })
        .or_else(|| {
            generic_pq_dir
                .as_deref()
                .map(|d| dir_candidate(d, "tls.key", Some("client.key")))
        });

    let ca_path = get("HANZO_HA_KV_ZAP_TLS_CA")
        .or_else(|| get("KV_ZAP_TLS_CA"))
        .map(PathBuf::from)
        .or_else(|| kv_tls_dir.as_deref().map(|d| dir_candidate(d, "ca.crt", None)))
        .or_else(|| {
            get("HANZO_HA_QUASAR_ZAP_TLS_CA")
                .or_else(|| get("HANZO_QUASAR_ZAP_TLS_CA"))
                .or_else(|| get("HANZO_ZAP_TLS_CA"))
                .map(PathBuf::from)
        })
        .or_else(|| generic_pq_dir.as_deref().map(|d| dir_candidate(d, "ca.crt", None)));

    let server_name = parsed
        .server_name
        .or_else(|| get("HANZO_HA_KV_ZAP_SERVER_NAME"))
        .or_else(|| get("KV_ZAP_TLS_SERVER_NAME"))
        .or_else(|| get("HANZO_ZAP_TLS_SERVER_NAME"))
        .unwrap_or_else(|| DEFAULT_KV_ZAP_SERVER_NAME.to_string());

    let cfg = KvZapClientConfig {
        addr: parsed.host_port,
        server_name,
        tls: QuasarZapTlsConfig {
            enabled: true,
            require_client_cert: true,
            cert_path,
            key_path,
            ca_path,
            ..Default::default()
        },
        db: parsed.db,
    };
    cfg.validate()?;
    Ok(Some(cfg))
}

// ── Async Pure-PQ mTLS 1.3 Binary ZAP KV Client Session ──────────────────────

#[derive(Debug)]
pub enum KvZapError {
    /// Local TLS configuration, certificate, or key error (never treat as server down).
    Misconfigured(String),
    /// Network, handshake, protocol, or server error.
    Transport(String),
}

impl std::fmt::Display for KvZapError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Misconfigured(m) | Self::Transport(m) => f.write_str(m),
        }
    }
}

const MAX_CACHED_CONNECTORS: usize = 16;
const MAX_CACHED_PROBE_SESSIONS: usize = 16;
const MAX_CACHED_PASSWORDS: usize = 16;
const MAX_PROBE_SESSION_IDLE: Duration = Duration::from_secs(300);

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileStamp {
    modified: Option<SystemTime>,
    len: u64,
}

fn sample_file_stamp(path: &Path) -> Option<FileStamp> {
    let meta = std::fs::metadata(path).ok()?;
    Some(FileStamp {
        modified: meta.modified().ok(),
        len: meta.len(),
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TlsFileStamp {
    cert: Option<FileStamp>,
    key: Option<FileStamp>,
    ca: Option<FileStamp>,
    federated_dir: Option<FileStamp>,
}

impl TlsFileStamp {
    fn sample(tls: &QuasarZapTlsConfig) -> Self {
        Self {
            cert: tls.cert_path.as_deref().and_then(sample_file_stamp),
            key: tls.key_path.as_deref().and_then(sample_file_stamp),
            ca: tls.ca_path.as_deref().and_then(sample_file_stamp),
            federated_dir: tls.federated_ca_dir.as_deref().and_then(sample_file_stamp),
        }
    }
}

struct CachedConnector {
    tls: QuasarZapTlsConfig,
    stamp: TlsFileStamp,
    connector: TlsConnector,
    #[allow(dead_code)]
    builds: u64,
}

static CONNECTOR_CACHE: OnceLock<StdMutex<Vec<CachedConnector>>> = OnceLock::new();

fn connector_cache() -> &'static StdMutex<Vec<CachedConnector>> {
    CONNECTOR_CACHE.get_or_init(|| StdMutex::new(Vec::new()))
}

#[cfg(test)]
fn cached_connector_builds(tls: &QuasarZapTlsConfig) -> u64 {
    connector_cache()
        .lock()
        .unwrap()
        .iter()
        .find(|entry| entry.tls == *tls)
        .map_or(0, |entry| entry.builds)
}

fn invalidate_cached_connector(tls: &QuasarZapTlsConfig) {
    if let Ok(mut cache) = connector_cache().lock() {
        cache.retain(|entry| entry.tls != *tls);
    }
}

async fn cached_pure_pq_client_connector(
    tls: &QuasarZapTlsConfig,
) -> Result<(TlsConnector, TlsFileStamp), KvZapError> {
    let stamp = TlsFileStamp::sample(tls);
    {
        let cache = connector_cache().lock().unwrap();
        if let Some(entry) = cache
            .iter()
            .find(|entry| entry.tls == *tls && entry.stamp == stamp)
        {
            return Ok((entry.connector.clone(), stamp));
        }
    }

    let tls_cfg = tls.clone();
    let connector = tokio::task::spawn_blocking(move || build_pure_pq_client_connector(&tls_cfg))
        .await
        .map_err(|e| KvZapError::Misconfigured(format!("kv zap tls builder join: {e}")))?
        .map_err(KvZapError::Misconfigured)?;

    let mut cache = connector_cache().lock().unwrap();
    if let Some(existing) = cache.iter_mut().find(|entry| entry.tls == *tls) {
        existing.stamp = stamp.clone();
        existing.connector = connector.clone();
        existing.builds += 1;
    } else {
        if cache.len() >= MAX_CACHED_CONNECTORS {
            cache.remove(0);
        }
        cache.push(CachedConnector {
            tls: tls.clone(),
            stamp: stamp.clone(),
            connector: connector.clone(),
            builds: 1,
        });
    }
    Ok((connector, stamp))
}

struct CachedPassword {
    path: PathBuf,
    stamp: FileStamp,
    value: String,
}

static PASSWORD_CACHE: OnceLock<StdMutex<Vec<CachedPassword>>> = OnceLock::new();

fn password_cache() -> &'static StdMutex<Vec<CachedPassword>> {
    PASSWORD_CACHE.get_or_init(|| StdMutex::new(Vec::new()))
}

async fn read_cached_password_file(path: &Path) -> Option<String> {
    let stamp = sample_file_stamp(path)?;
    {
        let cache = password_cache().lock().unwrap();
        if let Some(entry) = cache
            .iter()
            .find(|entry| entry.path == path && entry.stamp == stamp)
        {
            return Some(entry.value.clone());
        }
    }
    let pw_path = path.to_path_buf();
    let pw = tokio::task::spawn_blocking(move || std::fs::read_to_string(&pw_path))
        .await
        .ok()?
        .ok()?;
    let trimmed = pw.trim().to_string();
    let mut cache = password_cache().lock().unwrap();
    if let Some(existing) = cache.iter_mut().find(|entry| entry.path == path) {
        existing.stamp = stamp;
        existing.value = trimmed.clone();
    } else {
        if cache.len() >= MAX_CACHED_PASSWORDS {
            cache.remove(0);
        }
        cache.push(CachedPassword {
            path: path.to_path_buf(),
            stamp,
            value: trimmed.clone(),
        });
    }
    Some(trimmed)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ProbeSessionKey {
    cfg: KvZapClientConfig,
    user: Option<String>,
    password_digest: Option<[u8; 32]>,
}

struct CachedProbeSession {
    session: KvZapSession,
    tls_stamp: TlsFileStamp,
    last_used: Instant,
}

type ProbeSessionSlot = Arc<AsyncMutex<Option<CachedProbeSession>>>;

static PROBE_SESSIONS: OnceLock<StdMutex<Vec<(ProbeSessionKey, ProbeSessionSlot)>>> =
    OnceLock::new();

fn probe_session_slot(key: ProbeSessionKey) -> ProbeSessionSlot {
    let store = PROBE_SESSIONS.get_or_init(|| StdMutex::new(Vec::new()));
    let mut map = store.lock().unwrap();
    if let Some((_, slot)) = map.iter().find(|(k, _)| *k == key) {
        return Arc::clone(slot);
    }
    if map.len() >= MAX_CACHED_PROBE_SESSIONS {
        map.remove(0);
    }
    let slot = Arc::new(AsyncMutex::new(None));
    map.push((key, Arc::clone(&slot)));
    slot
}

fn sha256_bytes(input: &str) -> [u8; 32] {
    Sha256::digest(input.as_bytes()).into()
}

/// Active Pure-PQ mTLS 1.3 binary ZAP KV connection (TLS 1.3 + MLKEM1024 + ML-DSA).
pub struct KvZapSession {
    stream: TlsStream<TcpStream>,
    db: u32,
}

impl KvZapSession {
    /// Establish a verified Pure-PQ mTLS 1.3 connection to a Hanzo KV ZAP listener,
    /// reusing a cached `TlsConnector` unless certificate files changed on disk or
    /// a previous handshake failed.
    pub async fn connect(cfg: &KvZapClientConfig, timeout: Duration) -> Result<Self, KvZapError> {
        cfg.validate().map_err(KvZapError::Misconfigured)?;
        let (connector, _stamp) = cached_pure_pq_client_connector(&cfg.tls).await?;
        let server_name = ServerName::try_from(cfg.server_name.clone())
            .map_err(|e| KvZapError::Misconfigured(format!("kv zap server_name: {e}")))?;

        let fut = async {
            let tcp = TcpStream::connect(&cfg.addr)
                .await
                .map_err(|e| KvZapError::Transport(format!("kv zap connect {}: {e}", cfg.addr)))?;
            let _ = tcp.set_nodelay(true);
            let tls = match connector.connect(server_name, tcp).await {
                Ok(tls) => tls,
                Err(e) => {
                    invalidate_cached_connector(&cfg.tls);
                    return Err(KvZapError::Transport(format!(
                        "kv zap pure-pq handshake {}: {e}",
                        cfg.addr
                    )));
                }
            };
            if let Err(e) = verify_negotiated_client_tls(tls.get_ref().1) {
                invalidate_cached_connector(&cfg.tls);
                return Err(KvZapError::Transport(e));
            }
            Ok::<_, KvZapError>(tls)
        };

        let stream = tokio::time::timeout(timeout, fut)
            .await
            .map_err(|_| KvZapError::Transport(format!("kv zap connect {} timed out", cfg.addr)))??;
        Ok(Self { stream, db: cfg.db })
    }

    /// Execute one binary ZAP KV command (`ZAP_MSG_KV_BIN = 302`) on this Pure-PQ stream.
    pub async fn command(&mut self, op: &str, args: &[&[u8]]) -> Result<(u32, ZapKvValue), KvZapError> {
        send_and_recv(&mut self.stream, self.db, op, args)
            .await
            .map_err(KvZapError::Transport)
    }

    /// Authenticate this session via binary ZAP `AUTH <pass>` or `AUTH <user> <pass>`.
    pub async fn auth(&mut self, user: Option<&str>, password: &str) -> Result<(), KvZapError> {
        let (status, val) = match user {
            Some("") => return Err(KvZapError::Transport("kv zap: empty ACL username".into())),
            Some(_) if password.is_empty() => {
                return Err(KvZapError::Transport("kv zap: empty ACL password".into()));
            }
            Some(u) => self.command("AUTH", &[u.as_bytes(), password.as_bytes()]).await?,
            None => self.command("AUTH", &[password.as_bytes()]).await?,
        };
        if status == 200
            && matches!(val, ZapKvValue::String(ref b) if b.eq_ignore_ascii_case(b"OK"))
        {
            Ok(())
        } else {
            Err(KvZapError::Transport(format!(
                "kv zap: AUTH refused (status={status}, reply={val:?})"
            )))
        }
    }
}

/// Transport-generic round-trip for one `ZAP_MSG_KV_BIN` frame (used by `KvZapSession` & unit tests).
pub async fn send_and_recv<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    db: u32,
    op: &str,
    args: &[&[u8]],
) -> Result<(u32, ZapKvValue), String> {
    let req = encode_kv_request(db, op, args)?;
    stream
        .write_all(&req)
        .await
        .map_err(|e| format!("kv zap write {op}: {e}"))?;
    stream
        .flush()
        .await
        .map_err(|e| format!("kv zap flush {op}: {e}"))?;
    let resp = read_kv_frame(stream)
        .await
        .map_err(|e| format!("kv zap read {op}: {e}"))?;
    decode_kv_response(&resp)
}

/// Interpret a binary ZAP `ROLE` response (`["master", ...]` / `["slave", ...]`) as a lease verdict.
pub fn parse_role_response(status: u32, val: &ZapKvValue) -> crate::ha::lease_coordinator::Verdict {
    use crate::ha::lease_coordinator::Verdict;
    if status != 200 {
        return Verdict::Unreachable;
    }
    let ZapKvValue::Array(items) = val else {
        return Verdict::Unreachable;
    };
    let Some(ZapKvValue::String(role_bytes)) = items.first() else {
        return Verdict::Unreachable;
    };
    match std::str::from_utf8(role_bytes).map(str::trim) {
        Ok("master") => Verdict::Primary,
        Ok("slave" | "replica" | "sentinel") => Verdict::NotPrimary,
        _ => Verdict::Unreachable,
    }
}

/// Verify local KV role over Pure-PQ mTLS 1.3 binary ZAP (`AUTH` + `ROLE`),
/// reusing a persistent authenticated [`KvZapSession`] with automatic
/// reconnect-on-error and mtime-validated `TlsConnector` caching.
pub async fn verify_kv_zap(
    cfg: &KvZapClientConfig,
    password_file: Option<&Path>,
    user: Option<&str>,
    timeout: Duration,
) -> crate::ha::lease_coordinator::Verdict {
    use crate::ha::lease_coordinator::Verdict;
    if user.is_some() && password_file.is_none() {
        return Verdict::Unreachable;
    }
    let password = if let Some(path) = password_file {
        let Some(pw) = read_cached_password_file(path).await else {
            return Verdict::Unreachable;
        };
        if user.is_some() && pw.is_empty() {
            return Verdict::Unreachable;
        }
        Some(pw)
    } else {
        None
    };

    if let Err(why) = cfg.validate() {
        crate::proc::rate_limited_eprintln(
            "ha.kv.zap.probe",
            &format!("hanzod ha kv zap probe misconfigured: {why}"),
        );
        return Verdict::Misconfigured;
    }

    let deadline = tokio::time::Instant::now() + timeout;
    let tls_stamp = TlsFileStamp::sample(&cfg.tls);
    let key = ProbeSessionKey {
        cfg: cfg.clone(),
        user: user.map(ToOwned::to_owned),
        password_digest: password.as_deref().map(sha256_bytes),
    };
    let slot = probe_session_slot(key);
    let mut guard = match tokio::time::timeout_at(deadline, slot.lock()).await {
        Ok(g) => g,
        Err(_) => return Verdict::Unreachable,
    };

    // Fast path: reuse persistent authenticated session if cert mtime and idle TTL match.
    if let Some(mut cached) = guard.take() {
        let fresh_enough = cached.tls_stamp == tls_stamp
            && cached.last_used.elapsed() <= MAX_PROBE_SESSION_IDLE;
        if fresh_enough {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            let reuse_budget = (timeout / 2)
                .max(Duration::from_millis(250))
                .min(remaining);
            if !reuse_budget.is_zero() {
                match tokio::time::timeout(reuse_budget, cached.session.command("ROLE", &[])).await
                {
                    Ok(Ok((status, val))) => {
                        if status == 200 {
                            cached.last_used = Instant::now();
                            *guard = Some(cached);
                        }
                        return parse_role_response(status, &val);
                    }
                    Ok(Err(_)) | Err(_) => {
                        // Peer dropped or stalled the cached session; reconnect once below.
                    }
                }
            }
        }
    }

    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    if remaining.is_zero() {
        return Verdict::Unreachable;
    }
    let mut session = match KvZapSession::connect(cfg, remaining).await {
        Ok(s) => s,
        Err(KvZapError::Misconfigured(why)) => {
            crate::proc::rate_limited_eprintln(
                "ha.kv.zap.probe",
                &format!("hanzod ha kv zap probe misconfigured: {why}"),
            );
            return Verdict::Misconfigured;
        }
        Err(KvZapError::Transport(_)) => return Verdict::Unreachable,
    };

    if let Some(pw) = password.as_deref() {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Verdict::Unreachable;
        }
        match tokio::time::timeout(remaining, session.auth(user, pw)).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) | Err(_) => return Verdict::Unreachable,
        }
    }

    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    if remaining.is_zero() {
        return Verdict::Unreachable;
    }
    match tokio::time::timeout(remaining, session.command("ROLE", &[])).await {
        Ok(Ok((status, val))) => {
            if status == 200 {
                *guard = Some(CachedProbeSession {
                    session,
                    tls_stamp,
                    last_used: Instant::now(),
                });
            }
            parse_role_response(status, &val)
        }
        Ok(Err(_)) | Err(_) => Verdict::Unreachable,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::ha::lease_coordinator::Verdict;
    use crate::ha::quasar_zap::tests::generate_ephemeral_pure_pq_pki;
    use crate::ha::quasar_zap::{build_pure_pq_server_acceptor, verify_negotiated_server_tls};
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};
    use tokio::net::TcpListener;

    /// Interoperability with the shipping C module, including the actual ACL
    /// and role probes. This test only binds inside the loopback interface and
    /// generates isolated ML-DSA identities. No deployed KV or PKI is used.
    #[tokio::test]
    #[ignore = "set HANZO_TEST_KV_SERVER and HANZO_TEST_KV_MODULE to local binaries"]
    async fn native_kv_role_and_position() {
        use std::process::{Child, Command};
        struct Service(Child);
        impl Drop for Service {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let pki = generate_ephemeral_pure_pq_pki("native-kv-role");
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        std::fs::write(root.join("ca.crt"), &pki.ca_cert_pem).unwrap();
        std::fs::write(root.join("tls.crt"), &pki.server_cert_pem).unwrap();
        std::fs::write(root.join("tls.key"), &pki.server_key_pem).unwrap();
        std::fs::write(
            root.join("users.acl"),
            "user default off\nuser probe on >local-test-only ~hanzo:* +auth +info +role +ping +config|get +config|set +replicaof +client|kill +set +del\n",
        )
        .unwrap();
        let bind = || {
            std::net::TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
        };
        let addr = bind();
        let mut server = Service(
            Command::new(std::env::var("HANZO_TEST_KV_SERVER").unwrap())
                .env_clear()
                .env("HANZO_PQ_TLS_DIR", root)
                .env("HANZO_ZAP_REQUIRE_PQ", "true")
                .current_dir(root)
                .args([
                    "--port",
                    "0",
                    "--unixsocket",
                    "test.sock",
                    "--save",
                    "",
                    "--appendonly",
                    "no",
                    "--aclfile",
                    "users.acl",
                    "--loadmodule",
                ])
                .arg(std::env::var("HANZO_TEST_KV_MODULE").unwrap())
                .args(["BIND", "127.0.0.1", "PORT", &addr.port().to_string()])
                .spawn()
                .unwrap(),
        );
        let mut _gateway = None;
        let target = match std::env::var("HANZO_TEST_KV_GATEWAY") {
            Ok(path) => {
                let front = bind();
                _gateway = Some(Service(
                    Command::new(path)
                        .arg("--zap-gateway")
                        .env_clear()
                        .env("HANZO_PQ_TLS_DIR", root)
                        .env("GODEBUG", "tlsauth=pq")
                        .env("KV_ZAP_PQ_LISTEN", front.to_string())
                        .env("KV_ZAP_BACKEND_ADDR", addr.to_string())
                        .current_dir(root)
                        .spawn()
                        .unwrap(),
                ));
                front
            }
            Err(_) => addr,
        };
        let cfg = KvZapClientConfig {
            addr: target.to_string(),
            server_name: "localhost".into(),
            tls: QuasarZapTlsConfig {
                enabled: true,
                require_client_cert: true,
                ca_pem: Some(pki.ca_cert_pem),
                cert_pem: Some(pki.client_cert_pem),
                key_pem: Some(pki.client_key_pem),
                ..Default::default()
            },
            db: 0,
        };
        for _ in 0..100 {
            assert!(
                server.0.try_wait().unwrap().is_none(),
                "KV exited at startup"
            );
            if root.join("test.sock").exists() && std::net::TcpStream::connect(target).is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        tokio::time::timeout(Duration::from_secs(6), async {
            let mut session = KvZapSession::connect(&cfg, Duration::from_secs(3)).await.unwrap();
            session.auth(Some("probe"), "local-test-only").await.expect("KV ACL rejected valid local probe");
            let (status, role) = session.command("ROLE", &[]).await.unwrap();
            assert_eq!(parse_role_response(status, &role), Verdict::Primary);
            let (status, info) = session.command("INFO", &[b"replication"]).await.unwrap();
            assert_eq!(status, 200);
            assert!(matches!(info, ZapKvValue::String(s) if String::from_utf8_lossy(&s).contains("master_repl_offset:")));
            use crate::ha::hooks::{Backend, Call, KvBackend, Role};
            std::fs::write(root.join("probe.pass"), "local-test-only\n").unwrap();
            let backend = KvBackend::new(cfg.addr.clone(), Some(root.join("probe.pass")), 1)
                .with_user(Some("probe".to_string()))
                .with_zap(cfg.clone());
            assert_eq!(backend.role_position().await.expect("position").0, Role::Primary);
            backend.fence_writes().await.expect("fencing");
            let call = Call {
                service: "kv".into(),
                epoch: 77,
                holder: "loopback".into(),
                key: "/hanzo/ha/kv/master".into(),
                ttl_ms: Some(5000),
                deadline_unix_ms: None,
                follow: None,
                arch: None,
            };
            backend.make_writable(&call).await.expect("promotion");
            backend.fence_writes().await.expect("fencing after promotion");
        }).await.unwrap();
    }

    #[derive(Default)]
    pub struct MockZapKvState {
        pub master: bool,
        pub min_replicas: u32,
        pub offset: u64,
        pub require_auth: Option<(Option<String>, String)>,
        pub data: HashMap<String, String>,
        pub following: Option<String>,
        pub seen_ops: Vec<(String, Vec<String>)>,
        pub force_role_error: Option<String>,
        pub accepts: u64,
    }

    /// Spawn an in-process Pure-PQ mTLS 1.3 (`MLKEM1024` + `ML-DSA-65`) mock Hanzo KV ZAP server
    /// speaking `ZAP_MSG_KV_BIN = 302` with binary argv + TLV.
    pub async fn spawn_mock_pq_zap_kv(
        server_tls: QuasarZapTlsConfig,
        initial: MockZapKvState,
    ) -> (String, Arc<Mutex<MockZapKvState>>) {
        let acceptor = build_pure_pq_server_acceptor(&server_tls).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let state = Arc::new(Mutex::new(initial));
        let st_clone = Arc::clone(&state);

        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else { return };
                st_clone.lock().unwrap().accepts += 1;
                let acc = acceptor.clone();
                let st = Arc::clone(&st_clone);
                let tls_cfg = server_tls.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acc.accept(tcp).await else { return };
                    if verify_negotiated_server_tls(tls.get_ref().1, &tls_cfg).is_err() {
                        return;
                    }
                    let mut authed = st.lock().unwrap().require_auth.is_none();
                    while let Ok(frame) = read_kv_frame(&mut tls).await {
                        let Ok((_db, op, args)) = decode_kv_request(&frame) else {
                            let resp = encode_kv_response(
                                400,
                                &ZapKvValue::Error("malformed request".into()),
                            )
                            .unwrap();
                            let _ = tls.write_all(&resp).await;
                            return;
                        };
                        let arg_strs: Vec<String> = args
                            .iter()
                            .map(|a| String::from_utf8_lossy(a).into_owned())
                            .collect();
                        let up = op.to_ascii_uppercase();
                        let (status, reply) = {
                            let mut s = st.lock().unwrap();
                            s.seen_ops.push((up.clone(), arg_strs.clone()));
                            if up == "AUTH" {
                                match &s.require_auth {
                                    None => {
                                        authed = true;
                                        (200, ZapKvValue::String(b"OK".to_vec()))
                                    }
                                    Some((None, want_pw)) => {
                                        if arg_strs.len() == 1 && &arg_strs[0] == want_pw {
                                            authed = true;
                                            (200, ZapKvValue::String(b"OK".to_vec()))
                                        } else {
                                            (400, ZapKvValue::Error("WRONGPASS invalid password".into()))
                                        }
                                    }
                                    Some((Some(want_u), want_pw)) => {
                                        if arg_strs.len() == 2
                                            && &arg_strs[0] == want_u
                                            && &arg_strs[1] == want_pw
                                        {
                                            authed = true;
                                            (200, ZapKvValue::String(b"OK".to_vec()))
                                        } else {
                                            (400, ZapKvValue::Error("WRONGPASS invalid username-password pair".into()))
                                        }
                                    }
                                }
                            } else if !authed {
                                (400, ZapKvValue::Error("NOAUTH Authentication required.".into()))
                            } else {
                                match up.as_str() {
                                    "ROLE" => {
                                        if let Some(err) = &s.force_role_error {
                                            (400, ZapKvValue::Error(err.clone()))
                                        } else if s.master {
                                            (
                                                200,
                                                ZapKvValue::Array(vec![
                                                    ZapKvValue::String(b"master".to_vec()),
                                                    ZapKvValue::Int64(s.offset as i64),
                                                    ZapKvValue::Array(vec![]),
                                                ]),
                                            )
                                        } else {
                                            (
                                                200,
                                                ZapKvValue::Array(vec![
                                                    ZapKvValue::String(b"slave".to_vec()),
                                                    ZapKvValue::String(b"127.0.0.1".to_vec()),
                                                    ZapKvValue::Int64(9653),
                                                    ZapKvValue::String(b"connected".to_vec()),
                                                    ZapKvValue::Int64(s.offset as i64),
                                                ]),
                                            )
                                        }
                                    }
                                    "INFO" => {
                                        let body = if s.master {
                                            format!("role:master\r\nmaster_repl_offset:{}\r\n", s.offset)
                                        } else {
                                            format!("role:slave\r\nslave_repl_offset:{}\r\n", s.offset)
                                        };
                                        (200, ZapKvValue::String(body.into_bytes()))
                                    }
                                    "CONFIG" => {
                                        let sub = arg_strs.first().map(|x| x.to_ascii_uppercase()).unwrap_or_default();
                                        if sub == "SET" && arg_strs.len() >= 3 {
                                            s.min_replicas = arg_strs[2].parse().unwrap_or(0);
                                            (200, ZapKvValue::String(b"OK".to_vec()))
                                        } else if sub == "GET" {
                                            let v = s.min_replicas.to_string();
                                            (
                                                200,
                                                ZapKvValue::Array(vec![
                                                    ZapKvValue::String(b"min-replicas-to-write".to_vec()),
                                                    ZapKvValue::String(v.into_bytes()),
                                                ]),
                                            )
                                        } else {
                                            (400, ZapKvValue::Error("ERR bad CONFIG".into()))
                                        }
                                    }
                                    "SET" => {
                                        if !s.master {
                                            (400, ZapKvValue::Error("READONLY You can't write against a read only replica.".into()))
                                        } else if s.min_replicas > 1 {
                                            (400, ZapKvValue::Error("NOREPLICAS Not enough good replicas to write.".into()))
                                        } else if arg_strs.len() >= 2 {
                                            s.data.insert(arg_strs[0].clone(), arg_strs[1].clone());
                                            (200, ZapKvValue::String(b"OK".to_vec()))
                                        } else {
                                            (400, ZapKvValue::Error("ERR wrong number of arguments".into()))
                                        }
                                    }
                                    "DEL" => {
                                        let removed = arg_strs
                                            .first()
                                            .and_then(|k| s.data.remove(k))
                                            .is_some();
                                        (200, ZapKvValue::Int64(i64::from(removed)))
                                    }
                                    "CLIENT" => (200, ZapKvValue::Int64(0)),
                                    "REPLICAOF" => {
                                        if arg_strs.len() == 2
                                            && arg_strs[0].eq_ignore_ascii_case("NO")
                                            && arg_strs[1].eq_ignore_ascii_case("ONE")
                                        {
                                            s.master = true;
                                            s.following = None;
                                            (200, ZapKvValue::String(b"OK".to_vec()))
                                        } else if arg_strs.len() == 2 {
                                            s.master = false;
                                            s.following = Some(format!("{}:{}", arg_strs[0], arg_strs[1]));
                                            (200, ZapKvValue::String(b"OK".to_vec()))
                                        } else {
                                            (400, ZapKvValue::Error("ERR bad REPLICAOF".into()))
                                        }
                                    }
                                    _ => (400, ZapKvValue::Error(format!("ERR unknown command '{op}'"))),
                                }
                            }
                        };
                        let resp = encode_kv_response(status, &reply).unwrap();
                        if tls.write_all(&resp).await.is_err() || tls.flush().await.is_err() {
                            return;
                        }
                    }
                });
            }
        });

        (addr, state)
    }

    #[test]
    fn binary_zap_kv_frame_encode_decode_auth_role_replicaof_and_errors() {
        // 1. AUTH <user> <pass> and AUTH <pass>
        let f_auth_acl = encode_kv_request(0, "AUTH", &[b"ha-probe", b"s3cret-pass"]).unwrap();
        assert_eq!(&f_auth_acl[0..4], b"ZAP\0");
        assert_eq!(u16::from_le_bytes(f_auth_acl[4..6].try_into().unwrap()), 1);
        assert_eq!(u16::from_le_bytes(f_auth_acl[6..8].try_into().unwrap()), 302);
        assert_eq!(f_auth_acl.len() % 8, 0);
        let (db, op, args) = decode_kv_request(&f_auth_acl).unwrap();
        assert_eq!((db, op.as_str()), (0, "AUTH"));
        assert_eq!(args, vec![b"ha-probe".to_vec(), b"s3cret-pass".to_vec()]);

        let f_auth_single = encode_kv_request(0, "AUTH", &[b"legacy-pass"]).unwrap();
        let (_, op, args) = decode_kv_request(&f_auth_single).unwrap();
        assert_eq!(op, "AUTH");
        assert_eq!(args, vec![b"legacy-pass".to_vec()]);

        // 2. ROLE (0 args) + master / slave TLV verdicts
        let f_role = encode_kv_request(0, "ROLE", &[]).unwrap();
        assert_eq!(f_role.len() % 8, 0);
        let (_, op, args) = decode_kv_request(&f_role).unwrap();
        assert_eq!(op, "ROLE");
        assert!(args.is_empty());

        let master_frame = encode_kv_response(
            200,
            &ZapKvValue::Array(vec![
                ZapKvValue::String(b"master".to_vec()),
                ZapKvValue::Int64(128),
                ZapKvValue::Array(vec![]),
            ]),
        )
        .unwrap();
        let (st, val) = decode_kv_response(&master_frame).unwrap();
        assert_eq!(parse_role_response(st, &val), Verdict::Primary);

        let slave_frame = encode_kv_response(
            200,
            &ZapKvValue::Array(vec![
                ZapKvValue::String(b"slave".to_vec()),
                ZapKvValue::String(b"10.0.0.1".to_vec()),
                ZapKvValue::Int64(9653),
                ZapKvValue::String(b"connected".to_vec()),
                ZapKvValue::Int64(120),
            ]),
        )
        .unwrap();
        let (st, val) = decode_kv_response(&slave_frame).unwrap();
        assert_eq!(parse_role_response(st, &val), Verdict::NotPrimary);

        // 3. REPLICAOF NO ONE and REPLICAOF <host> <port>
        let f_promote = encode_kv_request(0, "REPLICAOF", &[b"NO", b"ONE"]).unwrap();
        let (_, op, args) = decode_kv_request(&f_promote).unwrap();
        assert_eq!(op, "REPLICAOF");
        assert_eq!(args, vec![b"NO".to_vec(), b"ONE".to_vec()]);

        let f_follow = encode_kv_request(0, "REPLICAOF", &[b"192.0.2.10", b"9653"]).unwrap();
        let (_, op, args) = decode_kv_request(&f_follow).unwrap();
        assert_eq!(op, "REPLICAOF");
        assert_eq!(args, vec![b"192.0.2.10".to_vec(), b"9653".to_vec()]);

        // 4. Error / refusal / bad msg_type fail closed
        let err_frame = encode_kv_response(400, &ZapKvValue::Error("NOAUTH".into())).unwrap();
        let (st, val) = decode_kv_response(&err_frame).unwrap();
        assert_eq!(st, 400);
        assert_eq!(val, ZapKvValue::Error("NOAUTH".into()));
        assert_eq!(parse_role_response(st, &val), Verdict::Unreachable);

        let mut bad_msg_type = master_frame.clone();
        bad_msg_type[6..8].copy_from_slice(&301u16.to_le_bytes()); // legacy JSON msg_type rejected
        assert!(decode_kv_response(&bad_msg_type).is_err());

        let mut bad_magic = master_frame;
        bad_magic[0..4].copy_from_slice(b"HTTP");
        assert!(decode_kv_response(&bad_magic).is_err());
    }

    #[test]
    fn parse_kv_addr_defaults_portless_zap_to_9999_and_honors_explicit_ports() {
        for raw in ["zap://dgx.zt", "zap+pq://dgx.zt", "zap+purepq://dgx.zt"] {
            let parsed = parse_kv_addr("HANZO_HA_KV_ADDR", raw).unwrap();
            assert_eq!(parsed.host_port, "dgx.zt:9999", "raw={raw}");
            assert!(parsed.is_zap);
        }
        let ipv6 =
            parse_kv_addr("HANZO_HA_KV_ADDR", "zap+purepq://[::1]/2?server_name=kv.zt").unwrap();
        assert_eq!(ipv6.host_port, "[::1]:9999");
        assert_eq!(ipv6.db, 2);
        assert_eq!(ipv6.server_name.as_deref(), Some("kv.zt"));

        for (raw, want) in [
            ("zap://dgx.zt:9653", "dgx.zt:9653"),
            ("zap://dgx.zt:9999", "dgx.zt:9999"),
            ("zap+pq://[::1]:9653", "[::1]:9653"),
        ] {
            let parsed = parse_kv_addr("HANZO_HA_KV_ADDR", raw).unwrap();
            assert_eq!(parsed.host_port, want, "raw={raw}");
            assert!(parsed.is_zap);
        }
        assert_eq!(
            split_follow_host_port("zap://dgx.zt").unwrap(),
            ("dgx.zt".into(), "9999".into())
        );
        assert_eq!(
            split_follow_host_port("zap://dgx.zt:9653").unwrap(),
            ("dgx.zt".into(), "9653".into())
        );
        assert_eq!(
            split_follow_host_port("zap://dgx.zt:9999").unwrap(),
            ("dgx.zt".into(), "9999".into())
        );
    }

    #[test]
    fn resolve_kv_zap_config_supports_schemes_tls_dir_inheritance_and_fail_closed() {
        let env_of = |pairs: &'static [(&str, &str)]| {
            move |k: &str| pairs.iter().find(|(n, _)| *n == k).map(|(_, v)| v.to_string())
        };

        // Plain host:port without HANZO_ZAP_REQUIRE_PQ stays on legacy RESP (Ok(None)).
        assert!(
            resolve_kv_zap_config("HANZO_HA_KV_PROBE_ADDR", "127.0.0.1:6380", false, &env_of(&[]))
                .unwrap()
                .is_none()
        );

        // zap+pq:// without TLS credentials fails closed.
        assert!(
            resolve_kv_zap_config(
                "HANZO_HA_KV_PROBE_ADDR",
                "zap+pq://127.0.0.1:9653",
                false,
                &env_of(&[]),
            )
            .is_err()
        );

        // Plain host:port with HANZO_ZAP_REQUIRE_PQ=true without TLS credentials fails closed.
        assert!(
            resolve_kv_zap_config(
                "HANZO_HA_KV_PROBE_ADDR",
                "127.0.0.1:9653",
                false,
                &env_of(&[("HANZO_ZAP_REQUIRE_PQ", "true")]),
            )
            .is_err()
        );

        // Inherits HANZO_HA_QUASAR_ZAP_TLS_{CERT,KEY,CA} and defaults server_name to hanzo-pq-zap.internal.
        let inherited = resolve_kv_zap_config(
            "HANZO_HA_KV_PROBE_ADDR",
            "zap+purepq://127.0.0.1:9653",
            false,
            &env_of(&[
                ("HANZO_HA_QUASAR_ZAP_TLS_CERT", "/etc/q/tls.crt"),
                ("HANZO_HA_QUASAR_ZAP_TLS_KEY", "/etc/q/tls.key"),
                ("HANZO_HA_QUASAR_ZAP_TLS_CA", "/etc/q/ca.crt"),
            ]),
        )
        .unwrap()
        .unwrap();
        assert_eq!(inherited.addr, "127.0.0.1:9653");
        assert_eq!(inherited.server_name, DEFAULT_KV_ZAP_SERVER_NAME);
        assert_eq!(inherited.tls.cert_path, Some(PathBuf::from("/etc/q/tls.crt")));
        assert_eq!(inherited.tls.key_path, Some(PathBuf::from("/etc/q/tls.key")));
        assert_eq!(inherited.tls.ca_path, Some(PathBuf::from("/etc/q/ca.crt")));

        // HANZO_HA_KV_ZAP_TLS_DIR + explicit HANZO_HA_KV_ZAP_SERVER_NAME override inheritance.
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("tls.crt"), "c").unwrap();
        std::fs::write(dir.path().join("tls.key"), "k").unwrap();
        std::fs::write(dir.path().join("ca.crt"), "a").unwrap();
        let dir_str = dir.path().display().to_string();
        let custom = resolve_kv_zap_config(
            "HANZO_HA_KV_PROBE_ADDR",
            "zap+pq://127.0.0.1:9653",
            false,
            &|k| match k {
                "HANZO_HA_KV_ZAP_TLS_DIR" => Some(dir_str.clone()),
                "HANZO_HA_KV_ZAP_SERVER_NAME" => Some("kv.custom.internal".into()),
                "HANZO_HA_QUASAR_ZAP_TLS_CERT" => Some("/ignored/tls.crt".into()),
                _ => None,
            },
        )
        .unwrap()
        .unwrap();
        assert_eq!(custom.server_name, "kv.custom.internal");
        assert_eq!(custom.tls.cert_path, Some(dir.path().join("tls.crt")));
        assert_eq!(custom.tls.key_path, Some(dir.path().join("tls.key")));
        assert_eq!(custom.tls.ca_path, Some(dir.path().join("ca.crt")));
    }

    #[tokio::test]
    async fn pure_pq_mtls_loopback_handshake_and_probe_kv_verdicts() {
        let pki = generate_ephemeral_pure_pq_pki("kv-zap-probe");
        let dir = tempfile::tempdir().unwrap();
        let ca_path = dir.path().join("ca.crt");
        let cert_path = dir.path().join("tls.crt");
        let key_path = dir.path().join("tls.key");
        let pw_path = dir.path().join("kv.pass");
        std::fs::write(&ca_path, &pki.ca_cert_pem).unwrap();
        std::fs::write(&cert_path, &pki.client_cert_pem).unwrap();
        std::fs::write(&key_path, &pki.client_key_pem).unwrap();
        std::fs::write(&pw_path, "pq-probe-secret\n").unwrap();

        let server_tls = QuasarZapTlsConfig {
            enabled: true,
            require_client_cert: true,
            cert_pem: Some(pki.server_cert_pem),
            key_pem: Some(pki.server_key_pem),
            ca_pem: Some(pki.ca_cert_pem),
            ..Default::default()
        };
        let (addr, st) = spawn_mock_pq_zap_kv(
            server_tls,
            MockZapKvState {
                master: true,
                offset: 77,
                require_auth: Some((Some("probe".into()), "pq-probe-secret".into())),
                ..Default::default()
            },
        )
        .await;

        let client_cfg = KvZapClientConfig {
            addr: addr.clone(),
            server_name: "localhost".into(),
            tls: QuasarZapTlsConfig {
                enabled: true,
                require_client_cert: true,
                cert_path: Some(cert_path.clone()),
                key_path: Some(key_path.clone()),
                ca_path: Some(ca_path.clone()),
                ..Default::default()
            },
            db: 0,
        };

        // 1. Valid ACL AUTH + ROLE(master) -> Primary
        let probe = crate::ha::lease_coordinator::Probe::KvZap {
            client: client_cfg.clone(),
            user: Some("probe".into()),
            password_file: Some(pw_path.clone()),
        };
        assert_eq!(probe.verify().await, Verdict::Primary);

        // 2. ROLE(slave) -> NotPrimary
        st.lock().unwrap().master = false;
        assert_eq!(probe.verify().await, Verdict::NotPrimary);

        // 3. Server error on ROLE -> fail closed (Unreachable)
        st.lock().unwrap().force_role_error = Some("ERR simulated failure".into());
        assert_eq!(probe.verify().await, Verdict::Unreachable);
        st.lock().unwrap().force_role_error = None;
        st.lock().unwrap().master = true;

        // 4. Wrong password -> AUTH refused -> fail closed (Unreachable)
        let bad_pw = dir.path().join("bad.pass");
        std::fs::write(&bad_pw, "wrong-pass\n").unwrap();
        let bad_auth_probe = crate::ha::lease_coordinator::Probe::KvZap {
            client: client_cfg.clone(),
            user: Some("probe".into()),
            password_file: Some(bad_pw),
        };
        assert_eq!(bad_auth_probe.verify().await, Verdict::Unreachable);

        // 5. Wrong SNI / server_name -> fail closed (Unreachable, never Primary)
        let mut wrong_sni = client_cfg.clone();
        wrong_sni.server_name = DEFAULT_KV_ZAP_SERVER_NAME.into();
        let wrong_sni_probe = crate::ha::lease_coordinator::Probe::KvZap {
            client: wrong_sni,
            user: Some("probe".into()),
            password_file: Some(pw_path.clone()),
        };
        assert_eq!(wrong_sni_probe.verify().await, Verdict::Unreachable);

        // 6. Plaintext TCP server cannot fool Pure-PQ ZAP probe -> fail closed
        let plain_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let plain_addr = plain_ln.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = plain_ln.accept().await {
                let _ = s.write_all(b"*3\r\n$6\r\nmaster\r\n:0\r\n*0\r\n").await;
            }
        });
        let mut plain_cfg = client_cfg;
        plain_cfg.addr = plain_addr;
        let plain_probe = crate::ha::lease_coordinator::Probe::KvZap {
            client: plain_cfg,
            user: None,
            password_file: None,
        };
        assert_eq!(plain_probe.verify().await, Verdict::Unreachable);
    }

    #[tokio::test]
    async fn kv_zap_caches_connector_and_reuses_persistent_probe_session() {
        let pki = generate_ephemeral_pure_pq_pki("kv-zap-cache");
        let dir = tempfile::tempdir().unwrap();
        let ca_path = dir.path().join("ca.crt");
        let cert_path = dir.path().join("tls.crt");
        let key_path = dir.path().join("tls.key");
        let pw_path = dir.path().join("kv.pass");
        std::fs::write(&ca_path, &pki.ca_cert_pem).unwrap();
        std::fs::write(&cert_path, &pki.client_cert_pem).unwrap();
        std::fs::write(&key_path, &pki.client_key_pem).unwrap();
        std::fs::write(&pw_path, "cache-secret\n").unwrap();

        let server_tls = QuasarZapTlsConfig {
            enabled: true,
            require_client_cert: true,
            cert_pem: Some(pki.server_cert_pem),
            key_pem: Some(pki.server_key_pem),
            ca_pem: Some(pki.ca_cert_pem),
            ..Default::default()
        };
        let (addr, st) = spawn_mock_pq_zap_kv(
            server_tls.clone(),
            MockZapKvState {
                master: true,
                offset: 11,
                require_auth: Some((Some("probe".into()), "cache-secret".into())),
                ..Default::default()
            },
        )
        .await;

        let cfg = KvZapClientConfig {
            addr,
            server_name: "localhost".into(),
            tls: QuasarZapTlsConfig {
                enabled: true,
                require_client_cert: true,
                cert_path: Some(cert_path.clone()),
                key_path: Some(key_path),
                ca_path: Some(ca_path),
                ..Default::default()
            },
            db: 0,
        };

        // 3 back-to-back probes must reuse the single cached TlsConnector and persistent session.
        for _ in 0..3 {
            assert_eq!(
                verify_kv_zap(&cfg, Some(&pw_path), Some("probe"), Duration::from_secs(3)).await,
                Verdict::Primary
            );
        }
        assert_eq!(
            cached_connector_builds(&cfg.tls),
            1,
            "TlsConnector must be built once and cached across probes"
        );
        {
            let s = st.lock().unwrap();
            assert_eq!(
                s.accepts, 1,
                "verify_kv_zap must reuse one persistent Pure-PQ mTLS session"
            );
            let auth_count = s.seen_ops.iter().filter(|(op, _)| op == "AUTH").count();
            let role_count = s.seen_ops.iter().filter(|(op, _)| op == "ROLE").count();
            assert_eq!(auth_count, 1, "AUTH must run only once on persistent session");
            assert_eq!(role_count, 3, "all 3 ROLE probes must execute");
        }

        // Updating cert file size/content invalidates cached TlsConnector + probe session.
        let mut padded_cert = pki.client_cert_pem.clone();
        padded_cert.push_str("\n# rotated-marker\n");
        std::fs::write(&cert_path, &padded_cert).unwrap();

        assert_eq!(
            verify_kv_zap(&cfg, Some(&pw_path), Some("probe"), Duration::from_secs(3)).await,
            Verdict::Primary
        );
        assert_eq!(
            cached_connector_builds(&cfg.tls),
            2,
            "cert file change must trigger TlsConnector reload"
        );
        assert_eq!(
            st.lock().unwrap().accepts,
            2,
            "cert file change must establish a fresh KvZapSession"
        );
    }

    #[tokio::test]
    async fn verify_kv_zap_reconnects_automatically_after_peer_disconnect() {
        use std::sync::atomic::{AtomicU64, Ordering};
        let pki = generate_ephemeral_pure_pq_pki("kv-zap-reconnect");
        let server_tls = QuasarZapTlsConfig {
            enabled: true,
            require_client_cert: true,
            cert_pem: Some(pki.server_cert_pem),
            key_pem: Some(pki.server_key_pem),
            ca_pem: Some(pki.ca_cert_pem.clone()),
            ..Default::default()
        };
        let acceptor = build_pure_pq_server_acceptor(&server_tls).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let accepts = Arc::new(AtomicU64::new(0));
        let accepts_srv = Arc::clone(&accepts);

        let srv = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                let conn_num = accepts_srv.fetch_add(1, Ordering::SeqCst) + 1;
                let acc = acceptor.clone();
                let tls_cfg = server_tls.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acc.accept(tcp).await else {
                        return;
                    };
                    if verify_negotiated_server_tls(tls.get_ref().1, &tls_cfg).is_err() {
                        return;
                    }
                    // Connection 1 answers one ROLE then closes; connection 2 stays open.
                    let mut handled = 0u32;
                    while let Ok(frame) = read_kv_frame(&mut tls).await {
                        let Ok((_db, op, _args)) = decode_kv_request(&frame) else {
                            return;
                        };
                        if op.eq_ignore_ascii_case("ROLE") {
                            let resp = encode_kv_response(
                                200,
                                &ZapKvValue::Array(vec![
                                    ZapKvValue::String(b"master".to_vec()),
                                    ZapKvValue::Int64(1),
                                    ZapKvValue::Array(vec![]),
                                ]),
                            )
                            .unwrap();
                            if tls.write_all(&resp).await.is_err() {
                                return;
                            }
                            handled += 1;
                            if conn_num == 1 && handled == 1 {
                                return;
                            }
                        }
                    }
                });
            }
        });

        let cfg = KvZapClientConfig {
            addr,
            server_name: "localhost".into(),
            tls: QuasarZapTlsConfig {
                enabled: true,
                require_client_cert: true,
                cert_pem: Some(pki.client_cert_pem),
                key_pem: Some(pki.client_key_pem),
                ca_pem: Some(pki.ca_cert_pem),
                ..Default::default()
            },
            db: 0,
        };

        assert_eq!(
            verify_kv_zap(&cfg, None, None, Duration::from_secs(3)).await,
            Verdict::Primary
        );
        // Brief pause so the server's FIN from connection 1 reaches the client socket.
        tokio::time::sleep(Duration::from_millis(25)).await;
        // Second probe hits dead connection 1 and transparently reconnects on connection 2.
        assert_eq!(
            verify_kv_zap(&cfg, None, None, Duration::from_secs(3)).await,
            Verdict::Primary
        );
        // Third probe reuses live connection 2 without opening a third socket.
        assert_eq!(
            verify_kv_zap(&cfg, None, None, Duration::from_secs(3)).await,
            Verdict::Primary
        );
        assert_eq!(accepts.load(Ordering::SeqCst), 2);
        srv.abort();
    }

    #[tokio::test]
    async fn kv_frame_into_and_append_helpers_preserve_wire_parity() {
        let mut req_buf = vec![0xAA; 128];
        encode_kv_request_into(&mut req_buf, 2, "SET", &[b"k", b"payload-value"]).unwrap();
        let req_alloc = encode_kv_request(2, "SET", &[b"k", b"payload-value"]).unwrap();
        assert_eq!(req_buf, req_alloc);

        encode_kv_request_into(&mut req_buf, 0, "PING", &[]).unwrap();
        assert_eq!(req_buf, encode_kv_request(0, "PING", &[]).unwrap());

        let val = ZapKvValue::Array(vec![
            ZapKvValue::String(b"hello".to_vec()),
            ZapKvValue::Int64(42),
            ZapKvValue::Null,
        ]);
        let resp_alloc = encode_kv_response(200, &val).unwrap();
        let mut prefixed = vec![1u8, 2, 3, 4, 5, 6, 7, 8];
        append_kv_response_frame(&mut prefixed, 200, &val).unwrap();
        assert_eq!(&prefixed[..8], &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(&prefixed[8..], resp_alloc.as_slice());

        let mut cursor = std::io::Cursor::new(resp_alloc.clone());
        let mut read_buf = vec![0xCC; 256];
        assert!(read_kv_frame_into(&mut cursor, &mut read_buf).await.unwrap());
        assert_eq!(read_buf, resp_alloc);
        assert!(!read_kv_frame_into(&mut cursor, &mut read_buf).await.unwrap());
    }
}

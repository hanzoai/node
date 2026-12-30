// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Canonical Zero-Copy Native ZAP (`ZAP\0` v2) VM control client & wire views over
//! RFC 6455 Binary WebSocket (`ws+unix://`, `OP_BIN = 0x2`).
//!
//! Byte-for-byte wire-compatible with `lux/zap` (`zap.go` & `builder.go`) and
//! `hanzo/vm` (`vm_proto::zap` & `ZapControlServer`):
//! - Upgrades `HANZO_VM_ZAP_SOCKET` once to a persistent Binary WebSocket (`Sec-WebSocket-Protocol: zap`).
//! - 16-byte header inside each `OP_BIN` frame: `[b"ZAP\0"][version: u16 LE = 2][flags: u16 LE][root_offset: u32 LE][size: u32 LE]`
//! - 8-byte aligned fixed root struct slots with inline scalars and relative
//!   `{rel_offset: u32 LE, len: u32 LE}` variable pointers into the same contiguous slab.
//! - Zero `ZAP-HTTP`, zero JSON, zero base64 payloads, and zero intermediate struct serialization.

#![forbid(unsafe_code)]

use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};

pub const MAGIC: [u8; 4] = *b"ZAP\0";
pub const HEADER_SIZE: usize = 16;
pub const VERSION_2: u16 = 2;
pub const ALIGNMENT: usize = 8;

pub const KIND_NATIVE_RPC: u8 = 0x80;
pub const FLAGS_NATIVE_RPC: u16 = (KIND_NATIVE_RPC as u16) << 8;
pub const MAX_CONTROL_SIZE: usize = 64 << 20;

// --- Native zero-copy ZAP VM control opcodes (`root + 0` discriminator) ---

pub const OP_PING_REQ: u8 = 0x01;
pub const OP_PING_RESP: u8 = 0x02;
pub const OP_EXEC_REQ: u8 = 0x03;
pub const OP_EXEC_RESP: u8 = 0x04;
pub const OP_SPAWN_REQ: u8 = 0x05;
pub const OP_SPAWN_RESP: u8 = 0x06;
pub const OP_WAIT_REQ: u8 = 0x07;
pub const OP_WAIT_RESP: u8 = 0x08;
pub const OP_KILL_REQ: u8 = 0x09;
pub const OP_KILL_RESP: u8 = 0x0A;
pub const OP_ERR_RESP: u8 = 0x0D;
pub const OP_SHUTDOWN_REQ: u8 = 0x0E;
pub const OP_SHUTDOWN_RESP: u8 = 0x0F;
pub const OP_PAUSE_REQ: u8 = 0x10;
pub const OP_RESUME_REQ: u8 = 0x11;
pub const OP_SNAPSHOT_REQ: u8 = 0x12;
pub const OP_CHECKPOINT_REQ: u8 = 0x13;
pub const OP_ACK_RESP: u8 = 0x1F;

pub const VM_STATE_RUNNING: u8 = 1;
pub const VM_CAP_HEALTHY: u16 = 1 << 0;

#[inline]
fn invalid(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

#[inline]
const fn align8(n: usize) -> usize {
    (n + (ALIGNMENT - 1)) & !(ALIGNMENT - 1)
}

/// Zero-copy view over a validated `ZAP\0` v2 message buffer (`0` allocations).
#[derive(Debug, Clone, Copy)]
pub struct ZapMessage<'a> {
    data: &'a [u8],
    root_off: usize,
}

impl<'a> ZapMessage<'a> {
    #[inline]
    pub fn parse(buf: &'a [u8]) -> io::Result<Self> {
        if buf.len() < HEADER_SIZE {
            return Err(invalid("zap: buffer smaller than 16-byte header"));
        }
        if buf[0..4] != MAGIC {
            return Err(invalid("zap: invalid magic (expected ZAP\\0)"));
        }
        let version = u16::from_le_bytes([buf[4], buf[5]]);
        if version != VERSION_2 {
            return Err(invalid("zap: unsupported wire version (expected v2)"));
        }
        let flags = u16::from_le_bytes([buf[6], buf[7]]);
        if (flags >> 8) as u8 != KIND_NATIVE_RPC {
            return Err(invalid("zap: non-native frame kind rejected"));
        }
        let root_off = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]) as usize;
        let size = u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]) as usize;
        if size < HEADER_SIZE + 8 || size > buf.len() {
            return Err(invalid("zap: invalid declared message size"));
        }
        if root_off < HEADER_SIZE || (root_off & 7) != 0 || root_off + 8 > size {
            return Err(invalid("zap: invalid root object offset"));
        }
        Ok(Self {
            data: &buf[..size],
            root_off,
        })
    }

    #[inline]
    pub fn root(&self) -> ZapObject<'a> {
        ZapObject {
            data: self.data,
            off: self.root_off,
        }
    }

    #[inline]
    pub fn op(&self) -> u8 {
        self.root().u8_at(0)
    }

    #[inline]
    pub fn sub(&self) -> u8 {
        self.root().u8_at(1)
    }

    #[inline]
    pub fn code(&self) -> u16 {
        self.root().u16_at(2)
    }

    #[inline]
    pub fn req_id(&self) -> u32 {
        self.root().u32_at(4)
    }
}

/// Zero-copy view into an 8-byte aligned ZAP struct (`lux/zap.Object`).
#[derive(Debug, Clone, Copy)]
pub struct ZapObject<'a> {
    data: &'a [u8],
    off: usize,
}

impl<'a> ZapObject<'a> {
    #[inline]
    pub fn u8_at(&self, field_off: usize) -> u8 {
        let pos = self.off.saturating_add(field_off);
        self.data.get(pos).copied().unwrap_or(0)
    }

    #[inline]
    pub fn u16_at(&self, field_off: usize) -> u16 {
        let pos = self.off.saturating_add(field_off);
        let Some(s) = self.data.get(pos..pos + 2) else {
            return 0;
        };
        u16::from_le_bytes([s[0], s[1]])
    }

    #[inline]
    pub fn u32_at(&self, field_off: usize) -> u32 {
        let pos = self.off.saturating_add(field_off);
        let Some(s) = self.data.get(pos..pos + 4) else {
            return 0;
        };
        u32::from_le_bytes([s[0], s[1], s[2], s[3]])
    }

    #[inline]
    pub fn i32_at(&self, field_off: usize) -> i32 {
        self.u32_at(field_off) as i32
    }

    #[inline]
    pub fn bytes_at(&self, field_off: usize) -> io::Result<&'a [u8]> {
        let pos = self
            .off
            .checked_add(field_off)
            .ok_or_else(|| invalid("zap: field offset overflow"))?;
        let slot = self
            .data
            .get(pos..pos + 8)
            .ok_or_else(|| invalid("zap: bytes slot out of bounds"))?;
        let rel = u32::from_le_bytes([slot[0], slot[1], slot[2], slot[3]]) as usize;
        let len = u32::from_le_bytes([slot[4], slot[5], slot[6], slot[7]]) as usize;
        if rel == 0 {
            if len != 0 {
                return Err(invalid("zap: null pointer with non-zero length"));
            }
            return Ok(&[]);
        }
        let abs = pos
            .checked_add(rel)
            .ok_or_else(|| invalid("zap: bytes pointer overflow"))?;
        let end = abs
            .checked_add(len)
            .ok_or_else(|| invalid("zap: bytes length overflow"))?;
        if abs < HEADER_SIZE || end > self.data.len() {
            return Err(invalid("zap: bytes slice out of bounds"));
        }
        Ok(&self.data[abs..end])
    }

    #[inline]
    pub fn text_at(&self, field_off: usize) -> io::Result<&'a str> {
        std::str::from_utf8(self.bytes_at(field_off)?)
            .map_err(|_| invalid("zap: invalid UTF-8 in text slot"))
    }

    #[inline]
    pub fn text_list_at(&self, field_off: usize) -> io::Result<ZapTextList<'a>> {
        let pos = self
            .off
            .checked_add(field_off)
            .ok_or_else(|| invalid("zap: list slot overflow"))?;
        let slot = self
            .data
            .get(pos..pos + 8)
            .ok_or_else(|| invalid("zap: list slot out of bounds"))?;
        let rel = u32::from_le_bytes([slot[0], slot[1], slot[2], slot[3]]) as usize;
        let count = u32::from_le_bytes([slot[4], slot[5], slot[6], slot[7]]) as usize;
        if rel == 0 {
            if count != 0 {
                return Err(invalid("zap: null list with non-zero count"));
            }
            return Ok(ZapTextList {
                data: self.data,
                table_off: HEADER_SIZE,
                count: 0,
            });
        }
        let table_off = pos
            .checked_add(rel)
            .ok_or_else(|| invalid("zap: list offset overflow"))?;
        let table_bytes = count
            .checked_mul(8)
            .ok_or_else(|| invalid("zap: list stride overflow"))?;
        let table_end = table_off
            .checked_add(table_bytes)
            .ok_or_else(|| invalid("zap: list table end overflow"))?;
        if table_off < HEADER_SIZE || (table_off & 7) != 0 || table_end > self.data.len() {
            return Err(invalid("zap: list descriptor table out of bounds"));
        }
        Ok(ZapTextList {
            data: self.data,
            table_off,
            count,
        })
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ZapTextList<'a> {
    data: &'a [u8],
    table_off: usize,
    count: usize,
}

impl<'a> ZapTextList<'a> {
    #[inline]
    pub fn len(&self) -> usize {
        self.count
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    #[inline]
    pub fn get(&self, index: usize) -> io::Result<&'a str> {
        if index >= self.count {
            return Err(invalid("zap: list index out of bounds"));
        }
        let desc_pos = self.table_off + index * 8;
        let desc = &self.data[desc_pos..desc_pos + 8];
        let rel = u32::from_le_bytes([desc[0], desc[1], desc[2], desc[3]]) as usize;
        let len = u32::from_le_bytes([desc[4], desc[5], desc[6], desc[7]]) as usize;
        if rel == 0 {
            if len != 0 {
                return Err(invalid("zap: null list element with non-zero len"));
            }
            return Ok("");
        }
        let abs = desc_pos
            .checked_add(rel)
            .ok_or_else(|| invalid("zap: list element offset overflow"))?;
        let end = abs
            .checked_add(len)
            .ok_or_else(|| invalid("zap: list element length overflow"))?;
        if abs < HEADER_SIZE || end > self.data.len() {
            return Err(invalid("zap: list element out of bounds"));
        }
        std::str::from_utf8(&self.data[abs..end])
            .map_err(|_| invalid("zap: invalid UTF-8 in list element"))
    }
}

// --- Zero-allocation stack & reusable-slab builders ---

#[inline]
pub fn encode_fixed_24(op: u8, sub: u8, code: u16, req_id: u32) -> [u8; 24] {
    let mut b = [0u8; 24];
    b[0..4].copy_from_slice(&MAGIC);
    b[4..6].copy_from_slice(&VERSION_2.to_le_bytes());
    b[6..8].copy_from_slice(&FLAGS_NATIVE_RPC.to_le_bytes());
    b[8..12].copy_from_slice(&(HEADER_SIZE as u32).to_le_bytes());
    b[12..16].copy_from_slice(&24u32.to_le_bytes());
    b[16] = op;
    b[17] = sub;
    b[18..20].copy_from_slice(&code.to_le_bytes());
    b[20..24].copy_from_slice(&req_id.to_le_bytes());
    b
}

#[inline]
pub fn encode_fixed_32(op: u8, sub: u8, code: u16, req_id: u32, w0: u32, w1: u32) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[0..4].copy_from_slice(&MAGIC);
    b[4..6].copy_from_slice(&VERSION_2.to_le_bytes());
    b[6..8].copy_from_slice(&FLAGS_NATIVE_RPC.to_le_bytes());
    b[8..12].copy_from_slice(&(HEADER_SIZE as u32).to_le_bytes());
    b[12..16].copy_from_slice(&32u32.to_le_bytes());
    b[16] = op;
    b[17] = sub;
    b[18..20].copy_from_slice(&code.to_le_bytes());
    b[20..24].copy_from_slice(&req_id.to_le_bytes());
    b[24..28].copy_from_slice(&w0.to_le_bytes());
    b[28..32].copy_from_slice(&w1.to_le_bytes());
    b
}

#[inline]
pub fn encode_ping_req(req_id: u32) -> [u8; 24] {
    encode_fixed_24(OP_PING_REQ, 0, 0, req_id)
}

#[inline]
pub fn encode_ping_resp(req_id: u32, state: u8, cap_flags: u16) -> [u8; 24] {
    encode_fixed_24(OP_PING_RESP, state, cap_flags, req_id)
}

#[inline]
pub fn encode_shutdown_req(req_id: u32) -> [u8; 24] {
    encode_fixed_24(OP_SHUTDOWN_REQ, 0, 0, req_id)
}

#[inline]
pub fn encode_shutdown_resp(req_id: u32) -> [u8; 24] {
    encode_fixed_24(OP_SHUTDOWN_RESP, 1, 0, req_id)
}

#[inline]
pub fn encode_simple_req(op: u8, req_id: u32) -> [u8; 24] {
    encode_fixed_24(op, 0, 0, req_id)
}

#[inline]
pub fn encode_ack_resp(req_id: u32) -> [u8; 24] {
    encode_fixed_24(OP_ACK_RESP, 1, 0, req_id)
}

#[inline]
pub fn encode_spawn_resp(req_id: u32, pid: u32) -> [u8; 32] {
    encode_fixed_32(OP_SPAWN_RESP, 1, 0, req_id, pid, 0)
}

#[inline]
pub fn encode_wait_req(req_id: u32, pid: u32, nonblocking: bool, timeout_ms: u32) -> [u8; 32] {
    encode_fixed_32(
        OP_WAIT_REQ,
        u8::from(nonblocking),
        0,
        req_id,
        pid,
        timeout_ms,
    )
}

#[inline]
pub fn encode_wait_resp(req_id: u32, pid: u32, exited: bool, exit_code: i32) -> [u8; 32] {
    encode_fixed_32(
        OP_WAIT_RESP,
        u8::from(exited),
        0,
        req_id,
        pid,
        exit_code as u32,
    )
}

#[inline]
pub fn encode_kill_req(req_id: u32, pid: u32) -> [u8; 32] {
    encode_fixed_32(OP_KILL_REQ, 0, 0, req_id, pid, 0)
}

#[inline]
pub fn encode_kill_resp(req_id: u32, pid: u32, ok: bool) -> [u8; 32] {
    encode_fixed_32(OP_KILL_RESP, u8::from(ok), 0, req_id, pid, 0)
}

fn init_header_and_root(
    buf: &mut Vec<u8>,
    root_size: usize,
    op: u8,
    sub: u8,
    code: u16,
    req_id: u32,
) {
    let fixed = HEADER_SIZE + align8(root_size);
    buf.clear();
    buf.resize(fixed, 0);
    buf[0..4].copy_from_slice(&MAGIC);
    buf[4..6].copy_from_slice(&VERSION_2.to_le_bytes());
    buf[6..8].copy_from_slice(&FLAGS_NATIVE_RPC.to_le_bytes());
    buf[8..12].copy_from_slice(&(HEADER_SIZE as u32).to_le_bytes());
    buf[16] = op;
    buf[17] = sub;
    buf[18..20].copy_from_slice(&code.to_le_bytes());
    buf[20..24].copy_from_slice(&req_id.to_le_bytes());
}

#[inline]
fn patch_total_size(buf: &mut [u8]) {
    let total = buf.len() as u32;
    buf[12..16].copy_from_slice(&total.to_le_bytes());
}

#[inline]
fn patch_slot(buf: &mut [u8], slot_abs: usize, target_abs: usize, len: usize) {
    if len == 0 {
        buf[slot_abs..slot_abs + 8].fill(0);
        return;
    }
    let rel = (target_abs - slot_abs) as u32;
    let l = len as u32;
    buf[slot_abs..slot_abs + 4].copy_from_slice(&rel.to_le_bytes());
    buf[slot_abs + 4..slot_abs + 8].copy_from_slice(&l.to_le_bytes());
}

pub fn encode_argv_req_into<'a, I>(op: u8, req_id: u32, argv: I, buf: &mut Vec<u8>)
where
    I: IntoIterator<Item = &'a str>,
    I::IntoIter: ExactSizeIterator,
{
    let iter = argv.into_iter();
    let count = iter.len();
    init_header_and_root(buf, 16, op, 0, 0, req_id);
    if count > 0 {
        let table_off = buf.len();
        buf.resize(table_off + count * 8, 0);
        patch_slot(buf, HEADER_SIZE + 8, table_off, count);
        for (idx, arg) in iter.enumerate() {
            let bytes = arg.as_bytes();
            if !bytes.is_empty() {
                let start = buf.len();
                buf.extend_from_slice(bytes);
                patch_slot(buf, table_off + idx * 8, start, bytes.len());
            }
        }
    }
    let padded = align8(buf.len());
    buf.resize(padded, 0);
    patch_total_size(buf);
}

pub fn encode_text_req_into(op: u8, req_id: u32, text: &str, buf: &mut Vec<u8>) {
    init_header_and_root(buf, 16, op, 0, 0, req_id);
    let bytes = text.as_bytes();
    if !bytes.is_empty() {
        let start = buf.len();
        buf.extend_from_slice(bytes);
        patch_slot(buf, HEADER_SIZE + 8, start, bytes.len());
    }
    let padded = align8(buf.len());
    buf.resize(padded, 0);
    patch_total_size(buf);
}

pub fn encode_exec_resp_into(
    req_id: u32,
    ok: bool,
    exit_code: i32,
    stdout: &[u8],
    stderr: &[u8],
    buf: &mut Vec<u8>,
) {
    init_header_and_root(buf, 32, OP_EXEC_RESP, u8::from(ok), 0, req_id);
    buf[HEADER_SIZE + 8..HEADER_SIZE + 12].copy_from_slice(&exit_code.to_le_bytes());
    if !stdout.is_empty() {
        let start = buf.len();
        buf.extend_from_slice(stdout);
        patch_slot(buf, HEADER_SIZE + 16, start, stdout.len());
    }
    if !stderr.is_empty() {
        let start = buf.len();
        buf.extend_from_slice(stderr);
        patch_slot(buf, HEADER_SIZE + 24, start, stderr.len());
    }
    let padded = align8(buf.len());
    buf.resize(padded, 0);
    patch_total_size(buf);
}

/// Read one unmasked Binary WebSocket (`OP_BIN = 0x2`) message into `buf` and
/// validate its `ZAP\0` v2 header/geometry.
pub async fn ws_read_zap_async_into<R, W>(
    reader: &mut R,
    writer: &mut W,
    client_side: bool,
    max_size: usize,
    buf: &mut Vec<u8>,
) -> io::Result<bool>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    if !crate::zap::ws_read_bin_into(reader, writer, client_side, buf).await? {
        buf.clear();
        return Ok(false);
    }
    if buf.len() > max_size {
        return Err(invalid("zap: message size out of bounds"));
    }
    let _ = ZapMessage::parse(buf)?;
    Ok(true)
}

/// Write a `ZAP\0` v2 server response frame inside an RFC 6455 `OP_BIN` message.
pub async fn ws_write_server_zap_async<W: AsyncWrite + Unpin>(
    w: &mut W,
    frame: &[u8],
) -> io::Result<()> {
    crate::zap::ws_write_server_bin(w, frame).await
}

fn decode_error(msg: ZapMessage<'_>) -> String {
    let code = msg.code();
    match msg.root().text_at(8) {
        Ok(s) if !s.is_empty() => s.to_string(),
        _ => format!("native ZAP error ({code})"),
    }
}

#[cfg(unix)]
struct VmWsConn {
    reader: tokio::io::BufReader<tokio::net::unix::OwnedReadHalf>,
    writer: tokio::net::unix::OwnedWriteHalf,
    ws_scratch: Vec<u8>,
}

#[cfg(unix)]
impl VmWsConn {
    async fn connect(sock_path: &Path) -> io::Result<Self> {
        let stream = tokio::net::UnixStream::connect(sock_path).await?;
        let (rh, mut writer) = stream.into_split();
        let mut reader = tokio::io::BufReader::with_capacity(64 * 1024, rh);
        crate::zap::ws_client_handshake(
            &mut reader,
            &mut writer,
            "localhost",
            "/v1/ws",
            *b"hanzo-vm-zap-ws!",
        )
        .await?;
        Ok(Self {
            reader,
            writer,
            ws_scratch: Vec::with_capacity(256),
        })
    }
}

/// Persistent Zero-Copy Native ZAP (`ZAP\0` v2) client over Binary WebSocket (`ws+unix://`)
/// with reusable request/response slabs (`0` steady-state allocations, auto-reconnect on idle EOF).
#[cfg(unix)]
pub struct VmZapClient {
    sock_path: PathBuf,
    conn: Option<VmWsConn>,
    req_slab: Vec<u8>,
    resp_slab: Vec<u8>,
    next_id: u32,
}

#[cfg(unix)]
impl VmZapClient {
    pub fn new(sock_path: PathBuf) -> Self {
        Self {
            sock_path,
            conn: None,
            req_slab: Vec::with_capacity(256),
            resp_slab: Vec::with_capacity(4096),
            next_id: 1,
        }
    }

    pub fn is_available(&self) -> bool {
        self.conn.is_some() || self.sock_path.exists()
    }

    #[inline]
    fn alloc_id(&mut self) -> u32 {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        id
    }

    /// Poll `sock_path` until `OP_PING_REQ` reports `VM_CAP_HEALTHY`, keeping the
    /// live persistent Binary WebSocket open inside the returned `VmZapClient`.
    pub async fn wait_until_healthy(sock_path: PathBuf) -> Self {
        let mut client = Self::new(sock_path);
        loop {
            if client.sock_path.exists()
                && matches!(client.ping(Duration::from_millis(250)).await, Ok(true))
            {
                return client;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    }

    async fn roundtrip_bytes(
        conn: &mut VmWsConn,
        req_bytes: &[u8],
        want_id: u32,
        resp_slab: &mut Vec<u8>,
    ) -> io::Result<()> {
        let mask = [
            0x5A,
            0x41,
            (want_id & 0xFF) as u8,
            ((want_id >> 8) & 0xFF) as u8,
        ];
        crate::zap::ws_write_client_bin(&mut conn.writer, req_bytes, mask, &mut conn.ws_scratch)
            .await?;
        loop {
            if !ws_read_zap_async_into(
                &mut conn.reader,
                &mut conn.writer,
                true,
                MAX_CONTROL_SIZE,
                resp_slab,
            )
            .await?
            {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "native ZAP Binary WebSocket closed",
                ));
            }
            let view = ZapMessage::parse(resp_slab)?;
            if view.req_id() == want_id || view.req_id() == 0 {
                return Ok(());
            }
        }
    }

    async fn exchange_fixed(
        &mut self,
        frame: &[u8],
        req_id: u32,
        timeout: Duration,
    ) -> Result<(), String> {
        let sock_path = self.sock_path.clone();
        let conn_slot = &mut self.conn;
        let resp_slab = &mut self.resp_slab;

        let fut = async {
            if conn_slot.is_none() {
                let s = VmWsConn::connect(&sock_path)
                    .await
                    .map_err(|e| format!("connect native ZAP Binary WebSocket: {e}"))?;
                *conn_slot = Some(s);
            }
            let first = {
                let s = conn_slot.as_mut().expect("conn initialized");
                Self::roundtrip_bytes(s, frame, req_id, resp_slab).await
            };
            match first {
                Ok(()) => Ok(()),
                Err(_) => {
                    *conn_slot = None;
                    let mut fresh = VmWsConn::connect(&sock_path)
                        .await
                        .map_err(|e| format!("reconnect native ZAP Binary WebSocket: {e}"))?;
                    Self::roundtrip_bytes(&mut fresh, frame, req_id, resp_slab)
                        .await
                        .map_err(|e| format!("native ZAP exchange: {e}"))?;
                    *conn_slot = Some(fresh);
                    Ok(())
                }
            }
        };

        tokio::time::timeout(timeout, fut).await.map_err(|_| {
            self.conn = None;
            "native ZAP request timed out".to_string()
        })?
    }

    async fn exchange_req_slab(&mut self, req_id: u32, timeout: Duration) -> Result<(), String> {
        let sock_path = self.sock_path.clone();
        let conn_slot = &mut self.conn;
        let req_slab = &self.req_slab;
        let resp_slab = &mut self.resp_slab;

        let fut = async {
            if conn_slot.is_none() {
                let s = VmWsConn::connect(&sock_path)
                    .await
                    .map_err(|e| format!("connect native ZAP Binary WebSocket: {e}"))?;
                *conn_slot = Some(s);
            }
            let first = {
                let s = conn_slot.as_mut().expect("conn initialized");
                Self::roundtrip_bytes(s, req_slab, req_id, resp_slab).await
            };
            match first {
                Ok(()) => Ok(()),
                Err(_) => {
                    *conn_slot = None;
                    let mut fresh = VmWsConn::connect(&sock_path)
                        .await
                        .map_err(|e| format!("reconnect native ZAP Binary WebSocket: {e}"))?;
                    Self::roundtrip_bytes(&mut fresh, req_slab, req_id, resp_slab)
                        .await
                        .map_err(|e| format!("native ZAP exchange: {e}"))?;
                    *conn_slot = Some(fresh);
                    Ok(())
                }
            }
        };

        tokio::time::timeout(timeout, fut).await.map_err(|_| {
            self.conn = None;
            "native ZAP request timed out".to_string()
        })?
    }

    /// Zero-allocation 24-byte `OP_PING_REQ` -> `OP_PING_RESP`.
    pub async fn ping(&mut self, timeout: Duration) -> Result<bool, String> {
        let id = self.alloc_id();
        let req = encode_ping_req(id);
        self.exchange_fixed(&req, id, timeout).await?;
        let msg = ZapMessage::parse(&self.resp_slab).map_err(|e| e.to_string())?;
        match msg.op() {
            OP_PING_RESP => Ok((msg.code() & VM_CAP_HEALTHY) != 0),
            OP_ERR_RESP => Err(decode_error(msg)),
            other => Err(format!("unexpected ZAP ping response 0x{other:02x}")),
        }
    }

    /// Zero-copy `OP_EXEC_REQ` -> `OP_EXEC_RESP`: calls `f(exit_code, stdout_slice, stderr_slice)`
    /// directly over `&self.resp_slab` without allocating intermediate wire buffers.
    pub async fn exec_with<'a, I, R, F>(
        &mut self,
        argv: I,
        timeout: Duration,
        f: F,
    ) -> Result<R, String>
    where
        I: IntoIterator<Item = &'a str>,
        I::IntoIter: ExactSizeIterator,
        F: FnOnce(i32, &[u8], &[u8]) -> R,
    {
        let id = self.alloc_id();
        encode_argv_req_into(OP_EXEC_REQ, id, argv, &mut self.req_slab);
        self.exchange_req_slab(id, timeout).await?;
        let msg = ZapMessage::parse(&self.resp_slab).map_err(|e| e.to_string())?;
        match msg.op() {
            OP_EXEC_RESP => {
                if msg.sub() == 0 {
                    let err_text = msg.root().text_at(24).unwrap_or("exec failed");
                    return Err(err_text.to_string());
                }
                let exit_code = msg.root().i32_at(8);
                let stdout = msg.root().bytes_at(16).map_err(|e| e.to_string())?;
                let stderr = msg.root().bytes_at(24).map_err(|e| e.to_string())?;
                Ok(f(exit_code, stdout, stderr))
            }
            OP_ERR_RESP => Err(decode_error(msg)),
            other => Err(format!("unexpected ZAP exec response 0x{other:02x}")),
        }
    }

    /// Spawn a background guest process via `OP_SPAWN_REQ`, returning its `pid: u32`.
    pub async fn spawn<'a, I>(&mut self, argv: I, timeout: Duration) -> Result<u32, String>
    where
        I: IntoIterator<Item = &'a str>,
        I::IntoIter: ExactSizeIterator,
    {
        let id = self.alloc_id();
        encode_argv_req_into(OP_SPAWN_REQ, id, argv, &mut self.req_slab);
        self.exchange_req_slab(id, timeout).await?;
        let msg = ZapMessage::parse(&self.resp_slab).map_err(|e| e.to_string())?;
        match msg.op() {
            OP_SPAWN_RESP if msg.sub() != 0 => Ok(msg.root().u32_at(8)),
            OP_ERR_RESP => Err(decode_error(msg)),
            other => Err(format!("unexpected ZAP spawn response 0x{other:02x}")),
        }
    }

    /// Poll or wait up to `wait_ms` for background `pid` via `OP_WAIT_REQ`.
    /// Returns `Ok(Some(exit_code))` if exited, `Ok(None)` if still running.
    pub async fn wait_pid(
        &mut self,
        pid: u32,
        nonblocking: bool,
        wait_ms: u32,
        timeout: Duration,
    ) -> Result<Option<i32>, String> {
        let id = self.alloc_id();
        let req = encode_wait_req(id, pid, nonblocking, wait_ms);
        self.exchange_fixed(&req, id, timeout).await?;
        let msg = ZapMessage::parse(&self.resp_slab).map_err(|e| e.to_string())?;
        match msg.op() {
            OP_WAIT_RESP => {
                if msg.sub() != 0 {
                    Ok(Some(msg.root().i32_at(12)))
                } else {
                    Ok(None)
                }
            }
            OP_ERR_RESP => Err(decode_error(msg)),
            other => Err(format!("unexpected ZAP wait response 0x{other:02x}")),
        }
    }

    /// Kill a background guest process via `OP_KILL_REQ`.
    pub async fn kill_pid(&mut self, pid: u32, timeout: Duration) -> Result<(), String> {
        let id = self.alloc_id();
        let req = encode_kill_req(id, pid);
        self.exchange_fixed(&req, id, timeout).await?;
        let msg = ZapMessage::parse(&self.resp_slab).map_err(|e| e.to_string())?;
        match msg.op() {
            OP_KILL_RESP => Ok(()),
            OP_ERR_RESP => Err(decode_error(msg)),
            other => Err(format!("unexpected ZAP kill response 0x{other:02x}")),
        }
    }

    pub async fn pause(&mut self, timeout: Duration) -> Result<(), String> {
        let id = self.alloc_id();
        let req = encode_simple_req(OP_PAUSE_REQ, id);
        self.exchange_fixed(&req, id, timeout).await?;
        let msg = ZapMessage::parse(&self.resp_slab).map_err(|e| e.to_string())?;
        match msg.op() {
            OP_ACK_RESP => Ok(()),
            OP_ERR_RESP => Err(decode_error(msg)),
            other => Err(format!("unexpected ZAP pause response 0x{other:02x}")),
        }
    }

    pub async fn resume(&mut self, timeout: Duration) -> Result<(), String> {
        let id = self.alloc_id();
        let req = encode_simple_req(OP_RESUME_REQ, id);
        self.exchange_fixed(&req, id, timeout).await?;
        let msg = ZapMessage::parse(&self.resp_slab).map_err(|e| e.to_string())?;
        match msg.op() {
            OP_ACK_RESP => Ok(()),
            OP_ERR_RESP => Err(decode_error(msg)),
            other => Err(format!("unexpected ZAP resume response 0x{other:02x}")),
        }
    }

    pub async fn snapshot(&mut self, dir: &str, timeout: Duration) -> Result<(), String> {
        let id = self.alloc_id();
        encode_text_req_into(OP_SNAPSHOT_REQ, id, dir, &mut self.req_slab);
        self.exchange_req_slab(id, timeout).await?;
        let msg = ZapMessage::parse(&self.resp_slab).map_err(|e| e.to_string())?;
        match msg.op() {
            OP_ACK_RESP => Ok(()),
            OP_ERR_RESP => Err(decode_error(msg)),
            other => Err(format!("unexpected ZAP snapshot response 0x{other:02x}")),
        }
    }

    pub async fn checkpoint(&mut self, name: &str, timeout: Duration) -> Result<(), String> {
        let id = self.alloc_id();
        encode_text_req_into(OP_CHECKPOINT_REQ, id, name, &mut self.req_slab);
        self.exchange_req_slab(id, timeout).await?;
        let msg = ZapMessage::parse(&self.resp_slab).map_err(|e| e.to_string())?;
        match msg.op() {
            OP_ACK_RESP => Ok(()),
            OP_ERR_RESP => Err(decode_error(msg)),
            other => Err(format!("unexpected ZAP checkpoint response 0x{other:02x}")),
        }
    }

    pub async fn shutdown(&mut self, timeout: Duration) -> Result<(), String> {
        let id = self.alloc_id();
        let req = encode_shutdown_req(id);
        let res = self.exchange_fixed(&req, id, timeout).await;
        self.conn = None;
        let () = res?;
        let msg = ZapMessage::parse(&self.resp_slab).map_err(|e| e.to_string())?;
        match msg.op() {
            OP_SHUTDOWN_RESP => Ok(()),
            OP_ERR_RESP => Err(decode_error(msg)),
            other => Err(format!("unexpected ZAP shutdown response 0x{other:02x}")),
        }
    }
}

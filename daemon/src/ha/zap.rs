// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Byte-for-byte wire-compatible ZAP1 binary framing and Quasar RPC codecs.
//! Matches `pkg/drivers/quasar/zap.go`.

use crate::ha::backend::{BackendError, BatchOp, KeyValue};
use std::io::{self, Read, Write};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const ZAP_HEADER_SIZE: usize = 20;
pub const ZAP_VERSION: u8 = 1;
pub const MAX_FRAME_SIZE: usize = 64 * 1024 * 1024; // 64 MiB
pub const ZAP_MAGIC: [u8; 4] = *b"ZAP1";

// Persistent WAL / replication record types.
pub const MSG_LOG_ENTRY: u8 = 0x01;
pub const MSG_COMPACT: u8 = 0x02;
pub const MSG_SNAPSHOT: u8 = 0x03;

// Peer-to-peer Quasar TCP RPC types.
pub const MSG_HEARTBEAT_REQ: u8 = 0x10;
pub const MSG_HEARTBEAT_RESP: u8 = 0x11;
pub const MSG_APPEND_REQ: u8 = 0x12;
pub const MSG_APPEND_RESP: u8 = 0x13;
pub const MSG_SYNC_REQ: u8 = 0x14;
pub const MSG_SYNC_RESP: u8 = 0x15;
pub const MSG_FORWARD_WRITE_REQ: u8 = 0x16;
pub const MSG_FORWARD_WRITE_RESP: u8 = 0x17;
pub const MSG_READ_INDEX_REQ: u8 = 0x18;
pub const MSG_READ_INDEX_RESP: u8 = 0x19;
pub const MSG_BFT_VOTE_REQ: u8 = 0x20;
pub const MSG_BFT_VOTE_RESP: u8 = 0x21;
pub const MSG_BFT_COMMIT_REQ: u8 = 0x22;
pub const MSG_BFT_COMMIT_RESP: u8 = 0x23;
pub const MSG_BFT_SYNC_REQ: u8 = 0x24;
pub const MSG_BFT_SYNC_RESP: u8 = 0x25;

// Entry flags encoded inside WalRecord.
pub const ENTRY_FLAG_CREATED: u8 = 1 << 0;
pub const ENTRY_FLAG_DELETED: u8 = 1 << 1;

// Forwarded write operation codes.
pub const WRITE_OP_CREATE: u8 = 1;
pub const WRITE_OP_UPDATE: u8 = 2;
pub const WRITE_OP_DELETE: u8 = 3;
pub const WRITE_OP_COMPACT: u8 = 4;
pub const WRITE_OP_BATCH: u8 = 5;

// Compact error codes sent across ZAP peer RPCs.
pub const ERR_CODE_NONE: u8 = 0;
pub const ERR_CODE_KEY_EXISTS: u8 = 1;
pub const ERR_CODE_COMPACTED: u8 = 2;
pub const ERR_CODE_FUTURE_REV: u8 = 3;
pub const ERR_CODE_NO_LEADER: u8 = 4;
pub const ERR_CODE_INTERNAL: u8 = 5;
pub const ERR_CODE_OUTCOME_UNKNOWN: u8 = 6;

#[derive(Debug, Clone)]
pub struct ZapFrame {
    pub msg_type: u8,
    pub flags: u16,
    pub req_id: u32,
    pub payload: Vec<u8>,
}

pub fn compute_frame_crc(hdr: &[u8], payload: &[u8]) -> u32 {
    let mut h = crc32fast::Hasher::new();
    h.update(&hdr[4..16]);
    h.update(payload);
    h.finalize()
}

pub fn encode_frame(f: &ZapFrame) -> io::Result<Vec<u8>> {
    if f.payload.len() > MAX_FRAME_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "zap: frame payload exceeds limit",
        ));
    }
    let mut buf = vec![0u8; ZAP_HEADER_SIZE + f.payload.len()];
    buf[0..4].copy_from_slice(&ZAP_MAGIC);
    buf[4] = ZAP_VERSION;
    buf[5] = f.msg_type;
    buf[6..8].copy_from_slice(&f.flags.to_le_bytes());
    buf[8..12].copy_from_slice(&(f.payload.len() as u32).to_le_bytes());
    buf[12..16].copy_from_slice(&f.req_id.to_le_bytes());
    buf[ZAP_HEADER_SIZE..].copy_from_slice(&f.payload);
    let crc = compute_frame_crc(&buf[..ZAP_HEADER_SIZE], &f.payload);
    buf[16..20].copy_from_slice(&crc.to_le_bytes());
    Ok(buf)
}

pub fn write_frame<W: Write>(w: &mut W, f: &ZapFrame) -> io::Result<usize> {
    let buf = encode_frame(f)?;
    w.write_all(&buf)?;
    Ok(buf.len())
}

pub async fn write_frame_async<W: AsyncWrite + Unpin>(
    w: &mut W,
    f: &ZapFrame,
) -> io::Result<usize> {
    let buf = encode_frame(f)?;
    w.write_all(&buf).await?;
    // A TLS stream holds back encrypted bytes until it is flushed.
    w.flush().await?;
    Ok(buf.len())
}

/// Reads a single CRC-verified ZAP1 frame. Returns `Ok(None)` on clean EOF at frame boundary.
pub fn read_frame<R: Read>(r: &mut R) -> io::Result<Option<(ZapFrame, usize)>> {
    let mut hdr = [0u8; ZAP_HEADER_SIZE];
    let mut read_so_far = 0;
    while read_so_far < ZAP_HEADER_SIZE {
        match r.read(&mut hdr[read_so_far..]) {
            Ok(0) => {
                if read_so_far == 0 {
                    return Ok(None);
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "zap: truncated frame header",
                ));
            }
            Ok(n) => read_so_far += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    let (msg_type, flags, plen, req_id, want_crc) = parse_header(&hdr)?;
    let mut payload = vec![0u8; plen];
    if plen > 0 {
        r.read_exact(&mut payload)?;
    }
    let got_crc = compute_frame_crc(&hdr, &payload);
    if got_crc != want_crc {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("zap: frame CRC32 mismatch: want {want_crc:08x} got {got_crc:08x}"),
        ));
    }
    Ok(Some((
        ZapFrame {
            msg_type,
            flags,
            req_id,
            payload,
        },
        ZAP_HEADER_SIZE + plen,
    )))
}

pub async fn read_frame_async<R: AsyncRead + Unpin>(
    r: &mut R,
) -> io::Result<Option<(ZapFrame, usize)>> {
    let mut hdr = [0u8; ZAP_HEADER_SIZE];
    let mut read_so_far = 0;
    while read_so_far < ZAP_HEADER_SIZE {
        let n = r.read(&mut hdr[read_so_far..]).await?;
        if n == 0 {
            if read_so_far == 0 {
                return Ok(None);
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "zap: truncated frame header",
            ));
        }
        read_so_far += n;
    }
    let (msg_type, flags, plen, req_id, want_crc) = parse_header(&hdr)?;
    let mut payload = vec![0u8; plen];
    if plen > 0 {
        r.read_exact(&mut payload).await?;
    }
    let got_crc = compute_frame_crc(&hdr, &payload);
    if got_crc != want_crc {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("zap: frame CRC32 mismatch: want {want_crc:08x} got {got_crc:08x}"),
        ));
    }
    Ok(Some((
        ZapFrame {
            msg_type,
            flags,
            req_id,
            payload,
        },
        ZAP_HEADER_SIZE + plen,
    )))
}

fn parse_header(hdr: &[u8; ZAP_HEADER_SIZE]) -> io::Result<(u8, u16, usize, u32, u32)> {
    if hdr[0..4] != ZAP_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "zap: invalid frame magic",
        ));
    }
    if hdr[4] != ZAP_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("zap: unsupported frame version: {}", hdr[4]),
        ));
    }
    let msg_type = hdr[5];
    let flags = u16::from_le_bytes([hdr[6], hdr[7]]);
    let plen = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) as usize;
    if plen > MAX_FRAME_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("zap: frame payload exceeds limit: {plen}"),
        ));
    }
    let req_id = u32::from_le_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]);
    let want_crc = u32::from_le_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]);
    Ok((msg_type, flags, plen, req_id, want_crc))
}

// ── Binary encoder / decoder helpers ─────────────────────────────────────────

pub struct BinWriter {
    pub buf: Vec<u8>,
}

impl BinWriter {
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap),
        }
    }

    pub fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    pub fn bool(&mut self, v: bool) {
        self.u8(if v { 1 } else { 0 });
    }

    pub fn u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn i64(&mut self, v: i64) {
        self.u64(v as u64);
    }

    pub fn str(&mut self, s: &str) {
        self.u32(s.len() as u32);
        self.buf.extend_from_slice(s.as_bytes());
    }

    pub fn opt_bytes(&mut self, b: Option<&[u8]>) {
        match b {
            None => self.u32(0xffff_ffff),
            Some(slice) => {
                self.u32(slice.len() as u32);
                self.buf.extend_from_slice(slice);
            }
        }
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

    fn short() -> io::Error {
        io::Error::new(io::ErrorKind::UnexpectedEof, "zap: truncated payload")
    }

    pub fn u8(&mut self) -> io::Result<u8> {
        if self.off + 1 > self.b.len() {
            return Err(Self::short());
        }
        let v = self.b[self.off];
        self.off += 1;
        Ok(v)
    }

    pub fn bool(&mut self) -> io::Result<bool> {
        Ok(self.u8()? != 0)
    }

    pub fn u32(&mut self) -> io::Result<u32> {
        if self.off + 4 > self.b.len() {
            return Err(Self::short());
        }
        let v = u32::from_le_bytes([
            self.b[self.off],
            self.b[self.off + 1],
            self.b[self.off + 2],
            self.b[self.off + 3],
        ]);
        self.off += 4;
        Ok(v)
    }

    pub fn u64(&mut self) -> io::Result<u64> {
        if self.off + 8 > self.b.len() {
            return Err(Self::short());
        }
        let mut arr = [0u8; 8];
        arr.copy_from_slice(&self.b[self.off..self.off + 8]);
        self.off += 8;
        Ok(u64::from_le_bytes(arr))
    }

    pub fn i64(&mut self) -> io::Result<i64> {
        Ok(self.u64()? as i64)
    }

    pub fn str(&mut self) -> io::Result<String> {
        let n = self.u32()? as usize;
        if self.off.saturating_add(n) > self.b.len() {
            return Err(Self::short());
        }
        let s = String::from_utf8_lossy(&self.b[self.off..self.off + n]).into_owned();
        self.off += n;
        Ok(s)
    }

    pub fn opt_bytes(&mut self) -> io::Result<Option<Vec<u8>>> {
        let n = self.u32()?;
        if n == 0xffff_ffff {
            return Ok(None);
        }
        let n = n as usize;
        if self.off.saturating_add(n) > self.b.len() {
            return Err(Self::short());
        }
        let out = self.b[self.off..self.off + n].to_vec();
        self.off += n;
        Ok(Some(out))
    }
}

// ── WAL & Snapshot Record Payloads ───────────────────────────────────────────

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WalRecord {
    pub rec_type: u8,
    pub term: u64,
    pub revision: i64,
    pub create_revision: i64,
    pub version: i64,
    pub lease: i64,
    pub created: bool,
    pub deleted: bool,
    pub key: String,
    pub value: Option<Vec<u8>>,
    pub compact_revision: i64,
}

pub fn write_entry_payload(w: &mut BinWriter, rec: &WalRecord) {
    w.u64(rec.term);
    w.i64(rec.revision);
    w.i64(rec.create_revision);
    w.i64(rec.version);
    w.i64(rec.lease);
    let mut flags = 0u8;
    if rec.created {
        flags |= ENTRY_FLAG_CREATED;
    }
    if rec.deleted {
        flags |= ENTRY_FLAG_DELETED;
    }
    w.u8(flags);
    w.str(&rec.key);
    w.opt_bytes(rec.value.as_deref());
}

pub fn read_entry_payload(r: &mut BinReader<'_>) -> io::Result<WalRecord> {
    let term = r.u64()?;
    let revision = r.i64()?;
    let create_revision = r.i64()?;
    let version = r.i64()?;
    let lease = r.i64()?;
    let flags = r.u8()?;
    let key = r.str()?;
    let value = r.opt_bytes()?;
    Ok(WalRecord {
        rec_type: MSG_LOG_ENTRY,
        term,
        revision,
        create_revision,
        version,
        lease,
        created: (flags & ENTRY_FLAG_CREATED) != 0,
        deleted: (flags & ENTRY_FLAG_DELETED) != 0,
        key,
        value,
        compact_revision: 0,
    })
}

pub fn encode_wal_record(rec: &WalRecord) -> ZapFrame {
    if rec.rec_type == MSG_COMPACT {
        let mut w = BinWriter::with_capacity(24);
        w.u64(rec.term);
        w.i64(rec.compact_revision);
        w.i64(rec.revision);
        ZapFrame {
            msg_type: MSG_COMPACT,
            flags: 0,
            req_id: 0,
            payload: w.buf,
        }
    } else {
        let val_len = rec.value.as_ref().map_or(0, Vec::len);
        let mut w = BinWriter::with_capacity(64 + rec.key.len() + val_len);
        write_entry_payload(&mut w, rec);
        ZapFrame {
            msg_type: MSG_LOG_ENTRY,
            flags: 0,
            req_id: 0,
            payload: w.buf,
        }
    }
}

pub fn decode_wal_record(f: &ZapFrame) -> io::Result<WalRecord> {
    let mut r = BinReader::new(&f.payload);
    match f.msg_type {
        MSG_LOG_ENTRY => read_entry_payload(&mut r),
        MSG_COMPACT => {
            let term = r.u64()?;
            let compact_revision = r.i64()?;
            let revision = r.i64()?;
            Ok(WalRecord {
                rec_type: MSG_COMPACT,
                term,
                revision,
                compact_revision,
                ..Default::default()
            })
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("zap: unexpected WAL record type 0x{other:02x}"),
        )),
    }
}

#[derive(Debug, Clone, Default)]
pub struct SnapshotData {
    pub term: u64,
    pub compact_revision: i64,
    pub current_revision: i64,
    pub last_entry_term: u64,
    pub floor_entries: Vec<WalRecord>,
    pub log_entries: Vec<WalRecord>,
}

pub fn encode_snapshot_payload(snap: &SnapshotData) -> Vec<u8> {
    let mut w =
        BinWriter::with_capacity(64 + (snap.floor_entries.len() + snap.log_entries.len()) * 64);
    w.u64(snap.term);
    w.i64(snap.compact_revision);
    w.i64(snap.current_revision);
    w.u64(snap.last_entry_term);
    w.u32(snap.floor_entries.len() as u32);
    for rec in &snap.floor_entries {
        write_entry_payload(&mut w, rec);
    }
    w.u32(snap.log_entries.len() as u32);
    for rec in &snap.log_entries {
        write_entry_payload(&mut w, rec);
    }
    w.buf
}

pub fn decode_snapshot_payload(payload: &[u8]) -> io::Result<SnapshotData> {
    let mut r = BinReader::new(payload);
    let term = r.u64()?;
    let compact_revision = r.i64()?;
    let current_revision = r.i64()?;
    let last_entry_term = r.u64()?;
    let floor_count = r.u32()? as usize;
    let mut floor_entries = Vec::with_capacity(floor_count.min(1 << 20));
    for _ in 0..floor_count {
        floor_entries.push(read_entry_payload(&mut r)?);
    }
    let log_count = r.u32()? as usize;
    let mut log_entries = Vec::with_capacity(log_count.min(1 << 20));
    for _ in 0..log_count {
        log_entries.push(read_entry_payload(&mut r)?);
    }
    Ok(SnapshotData {
        term,
        compact_revision,
        current_revision,
        last_entry_term,
        floor_entries,
        log_entries,
    })
}

// ── Peer RPC Payloads ────────────────────────────────────────────────────────

/// The member a peer RPC says it comes from: the first field of a heartbeat,
/// an append, a BFT vote request and a BFT commit. `None` for the frames that
/// name no sender.
pub fn frame_sender(msg_type: u8, payload: &[u8]) -> io::Result<Option<String>> {
    match msg_type {
        MSG_HEARTBEAT_REQ | MSG_APPEND_REQ | MSG_BFT_VOTE_REQ | MSG_BFT_COMMIT_REQ => {
            BinReader::new(payload).str().map(Some)
        }
        _ => Ok(None),
    }
}

#[derive(Debug, Clone, Default)]
pub struct HeartbeatMsg {
    pub node_id: String,
    pub addr: String,
    pub term: u64,
    pub revision: i64,
    pub last_entry_term: u64,
    pub compact_revision: i64,
    pub writer_id: String,
    pub alive_count: u32,
}

pub fn encode_heartbeat(m: &HeartbeatMsg) -> Vec<u8> {
    let mut w = BinWriter::with_capacity(64 + m.node_id.len() + m.addr.len() + m.writer_id.len());
    w.str(&m.node_id);
    w.str(&m.addr);
    w.u64(m.term);
    w.i64(m.revision);
    w.u64(m.last_entry_term);
    w.i64(m.compact_revision);
    w.str(&m.writer_id);
    w.u32(m.alive_count);
    w.buf
}

pub fn decode_heartbeat(b: &[u8]) -> io::Result<HeartbeatMsg> {
    let mut r = BinReader::new(b);
    Ok(HeartbeatMsg {
        node_id: r.str()?,
        addr: r.str()?,
        term: r.u64()?,
        revision: r.i64()?,
        last_entry_term: r.u64()?,
        compact_revision: r.i64()?,
        writer_id: r.str()?,
        alive_count: r.u32()?,
    })
}

#[derive(Debug, Clone, Default)]
pub struct AppendReq {
    pub writer_id: String,
    pub term: u64,
    pub prev_rev: i64,
    pub prev_term: u64,
    pub records: Vec<WalRecord>,
}

pub fn encode_append_req(req: &AppendReq) -> Vec<u8> {
    let mut w = BinWriter::with_capacity(64 + req.writer_id.len() + req.records.len() * 64);
    w.str(&req.writer_id);
    w.u64(req.term);
    w.i64(req.prev_rev);
    w.u64(req.prev_term);
    w.u32(req.records.len() as u32);
    for rec in &req.records {
        w.u8(rec.rec_type);
        if rec.rec_type == MSG_COMPACT {
            w.u64(rec.term);
            w.i64(rec.compact_revision);
            w.i64(rec.revision);
        } else {
            write_entry_payload(&mut w, rec);
        }
    }
    w.buf
}

pub fn decode_append_req(b: &[u8]) -> io::Result<AppendReq> {
    let mut r = BinReader::new(b);
    let writer_id = r.str()?;
    let term = r.u64()?;
    let prev_rev = r.i64()?;
    let prev_term = r.u64()?;
    let cnt = r.u32()? as usize;
    let mut records = Vec::with_capacity(cnt.min(1 << 20));
    for _ in 0..cnt {
        let typ = r.u8()?;
        if typ == MSG_COMPACT {
            let term = r.u64()?;
            let compact_revision = r.i64()?;
            let revision = r.i64()?;
            records.push(WalRecord {
                rec_type: MSG_COMPACT,
                term,
                revision,
                compact_revision,
                ..Default::default()
            });
        } else {
            records.push(read_entry_payload(&mut r)?);
        }
    }
    Ok(AppendReq {
        writer_id,
        term,
        prev_rev,
        prev_term,
        records,
    })
}

#[derive(Debug, Clone, Default)]
pub struct AppendResp {
    pub ok: bool,
    pub need_sync: bool,
    pub stale_term: bool,
    pub term: u64,
    pub revision: i64,
    pub err_msg: String,
}

pub fn encode_append_resp(resp: &AppendResp) -> Vec<u8> {
    let mut w = BinWriter::with_capacity(32 + resp.err_msg.len());
    w.bool(resp.ok);
    w.bool(resp.need_sync);
    w.bool(resp.stale_term);
    w.u64(resp.term);
    w.i64(resp.revision);
    w.str(&resp.err_msg);
    w.buf
}

pub fn decode_append_resp(b: &[u8]) -> io::Result<AppendResp> {
    let mut r = BinReader::new(b);
    Ok(AppendResp {
        ok: r.bool()?,
        need_sync: r.bool()?,
        stale_term: r.bool()?,
        term: r.u64()?,
        revision: r.i64()?,
        err_msg: r.str()?,
    })
}

#[derive(Debug, Clone, Default)]
pub struct SyncReq {
    pub from_rev: i64,
    pub force_snapshot: bool,
}

pub fn encode_sync_req(req: &SyncReq) -> Vec<u8> {
    let mut w = BinWriter::with_capacity(16);
    w.i64(req.from_rev);
    w.bool(req.force_snapshot);
    w.buf
}

pub fn decode_sync_req(b: &[u8]) -> io::Result<SyncReq> {
    let mut r = BinReader::new(b);
    Ok(SyncReq {
        from_rev: r.i64()?,
        force_snapshot: r.bool()?,
    })
}

#[derive(Debug, Clone, Default)]
pub struct SyncResp {
    pub term: u64,
    pub compact_revision: i64,
    pub current_revision: i64,
    pub is_snapshot: bool,
    pub snapshot: Option<SnapshotData>,
    pub entries: Vec<WalRecord>,
}

pub fn encode_sync_resp(resp: &SyncResp) -> Vec<u8> {
    if resp.is_snapshot {
        if let Some(snap) = &resp.snapshot {
            let snap_bytes = encode_snapshot_payload(snap);
            let mut w = BinWriter::with_capacity(32 + snap_bytes.len());
            w.u64(resp.term);
            w.i64(resp.compact_revision);
            w.i64(resp.current_revision);
            w.bool(true);
            w.opt_bytes(Some(&snap_bytes));
            return w.buf;
        }
    }
    let mut w = BinWriter::with_capacity(32 + resp.entries.len() * 64);
    w.u64(resp.term);
    w.i64(resp.compact_revision);
    w.i64(resp.current_revision);
    w.bool(false);
    w.u32(resp.entries.len() as u32);
    for rec in &resp.entries {
        write_entry_payload(&mut w, rec);
    }
    w.buf
}

pub fn decode_sync_resp(b: &[u8]) -> io::Result<SyncResp> {
    let mut r = BinReader::new(b);
    let term = r.u64()?;
    let compact_revision = r.i64()?;
    let current_revision = r.i64()?;
    let is_snapshot = r.bool()?;
    if is_snapshot {
        let snap_bytes = r.opt_bytes()?.unwrap_or_default();
        let snap = decode_snapshot_payload(&snap_bytes)?;
        return Ok(SyncResp {
            term,
            compact_revision,
            current_revision,
            is_snapshot: true,
            snapshot: Some(snap),
            entries: Vec::new(),
        });
    }
    let cnt = r.u32()? as usize;
    let mut entries = Vec::with_capacity(cnt.min(1 << 20));
    for _ in 0..cnt {
        entries.push(read_entry_payload(&mut r)?);
    }
    Ok(SyncResp {
        term,
        compact_revision,
        current_revision,
        is_snapshot: false,
        snapshot: None,
        entries,
    })
}

#[derive(Debug, Clone, Default)]
pub struct ForwardWriteReq {
    pub op: u8,
    pub key: String,
    pub value: Option<Vec<u8>>,
    pub revision: i64,
    pub lease: i64,
}

pub fn encode_forward_write_req(req: &ForwardWriteReq) -> Vec<u8> {
    let val_len = req.value.as_ref().map_or(0, Vec::len);
    let mut w = BinWriter::with_capacity(32 + req.key.len() + val_len);
    w.u8(req.op);
    w.str(&req.key);
    w.opt_bytes(req.value.as_deref());
    w.i64(req.revision);
    w.i64(req.lease);
    w.buf
}

pub fn decode_forward_write_req(b: &[u8]) -> io::Result<ForwardWriteReq> {
    let mut r = BinReader::new(b);
    Ok(ForwardWriteReq {
        op: r.u8()?,
        key: r.str()?,
        value: r.opt_bytes()?,
        revision: r.i64()?,
        lease: r.i64()?,
    })
}

#[derive(Debug, Clone, Default)]
pub struct ForwardWriteResp {
    pub rev: i64,
    pub ok: bool,
    pub kv: Option<KeyValue>,
    pub err_code: u8,
    pub err_msg: String,
}

pub fn encode_forward_write_resp(resp: &ForwardWriteResp) -> Vec<u8> {
    let mut w = BinWriter::with_capacity(64 + resp.err_msg.len());
    w.i64(resp.rev);
    w.bool(resp.ok);
    w.bool(resp.kv.is_some());
    if let Some(kv) = &resp.kv {
        w.str(&kv.key);
        w.opt_bytes(Some(&kv.value));
        w.i64(kv.version);
        w.i64(kv.create_revision);
        w.i64(kv.mod_revision);
        w.i64(kv.lease);
    }
    w.u8(resp.err_code);
    w.str(&resp.err_msg);
    w.buf
}

pub fn decode_forward_write_resp(b: &[u8]) -> io::Result<ForwardWriteResp> {
    let mut r = BinReader::new(b);
    let rev = r.i64()?;
    let ok = r.bool()?;
    let has_kv = r.bool()?;
    let kv = if has_kv {
        let key = r.str()?;
        let value = r.opt_bytes()?.unwrap_or_default();
        let version = r.i64()?;
        let create_revision = r.i64()?;
        let mod_revision = r.i64()?;
        let lease = r.i64()?;
        Some(KeyValue {
            key,
            value,
            version,
            create_revision,
            mod_revision,
            lease,
        })
    } else {
        None
    };
    let err_code = r.u8()?;
    let err_msg = r.str()?;
    Ok(ForwardWriteResp {
        rev,
        ok,
        kv,
        err_code,
        err_msg,
    })
}

#[derive(Debug, Clone, Default)]
pub struct ReadIndexResp {
    pub ok: bool,
    pub term: u64,
    pub revision: i64,
    pub writer_id: String,
}

pub fn encode_read_index_resp(resp: &ReadIndexResp) -> Vec<u8> {
    let mut w = BinWriter::with_capacity(32 + resp.writer_id.len());
    w.bool(resp.ok);
    w.u64(resp.term);
    w.i64(resp.revision);
    w.str(&resp.writer_id);
    w.buf
}

pub fn decode_read_index_resp(b: &[u8]) -> io::Result<ReadIndexResp> {
    let mut r = BinReader::new(b);
    Ok(ReadIndexResp {
        ok: r.bool()?,
        term: r.u64()?,
        revision: r.i64()?,
        writer_id: r.str()?,
    })
}

pub fn error_to_code(err: Option<&BackendError>) -> (u8, String) {
    match err {
        None => (ERR_CODE_NONE, String::new()),
        Some(BackendError::KeyExists) => (ERR_CODE_KEY_EXISTS, String::new()),
        Some(BackendError::Compacted { .. }) => (ERR_CODE_COMPACTED, String::new()),
        Some(BackendError::FutureRev) => (ERR_CODE_FUTURE_REV, String::new()),
        Some(BackendError::NoLeader) => (ERR_CODE_NO_LEADER, String::new()),
        Some(BackendError::OutcomeUnknown(m)) => (ERR_CODE_OUTCOME_UNKNOWN, m.clone()),
        Some(other) => (ERR_CODE_INTERNAL, other.to_string()),
    }
}

pub fn code_to_error(code: u8, msg: &str) -> Option<BackendError> {
    match code {
        ERR_CODE_NONE => None,
        ERR_CODE_KEY_EXISTS => Some(BackendError::KeyExists),
        ERR_CODE_COMPACTED => Some(BackendError::Compacted { compact_rev: 0 }),
        ERR_CODE_FUTURE_REV => Some(BackendError::FutureRev),
        ERR_CODE_NO_LEADER => Some(BackendError::NoLeader),
        ERR_CODE_OUTCOME_UNKNOWN => Some(BackendError::OutcomeUnknown(msg.to_string())),
        _ => Some(BackendError::Internal(if msg.is_empty() {
            "quasar: remote internal error".to_string()
        } else {
            msg.to_string()
        })),
    }
}

// ── BFT & Batch Wire Codecs ──────────────────────────────────────────────────

pub fn encode_batch_ops(ops: &[BatchOp]) -> Vec<u8> {
    let mut w = BinWriter::with_capacity(64 * ops.len());
    w.u32(ops.len() as u32);
    for op in ops {
        match op {
            BatchOp::Create { key, value, lease } => {
                w.u8(1);
                w.str(key);
                w.opt_bytes(Some(value));
                w.i64(*lease);
            }
            BatchOp::PutOrUpdate {
                key,
                value,
                expected_rev,
                lease,
            } => {
                w.u8(2);
                w.str(key);
                w.opt_bytes(Some(value));
                w.bool(expected_rev.is_some());
                w.i64(expected_rev.unwrap_or(0));
                w.i64(*lease);
            }
            BatchOp::Delete { key, expected_rev } => {
                w.u8(3);
                w.str(key);
                w.bool(expected_rev.is_some());
                w.i64(expected_rev.unwrap_or(0));
            }
            BatchOp::CheckRev { key, expected_rev } => {
                w.u8(4);
                w.str(key);
                w.i64(*expected_rev);
            }
        }
    }
    w.buf
}

pub fn decode_batch_ops(b: &[u8]) -> io::Result<Vec<BatchOp>> {
    let mut r = BinReader::new(b);
    let cnt = r.u32()? as usize;
    let mut ops = Vec::with_capacity(cnt.min(1 << 16));
    for _ in 0..cnt {
        match r.u8()? {
            1 => {
                let key = r.str()?;
                let value = r.opt_bytes()?.unwrap_or_default();
                let lease = r.i64()?;
                ops.push(BatchOp::Create { key, value, lease });
            }
            2 => {
                let key = r.str()?;
                let value = r.opt_bytes()?.unwrap_or_default();
                let has_rev = r.bool()?;
                let rev = r.i64()?;
                let lease = r.i64()?;
                ops.push(BatchOp::PutOrUpdate {
                    key,
                    value,
                    expected_rev: if has_rev { Some(rev) } else { None },
                    lease,
                });
            }
            3 => {
                let key = r.str()?;
                let has_rev = r.bool()?;
                let rev = r.i64()?;
                ops.push(BatchOp::Delete {
                    key,
                    expected_rev: if has_rev { Some(rev) } else { None },
                });
            }
            4 => {
                let key = r.str()?;
                let expected_rev = r.i64()?;
                ops.push(BatchOp::CheckRev { key, expected_rev });
            }
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("zap: unknown batch op tag {other}"),
                ));
            }
        }
    }
    Ok(ops)
}

#[derive(Debug, Clone)]
pub struct BftVoteReq {
    pub writer_id: String,
    pub term: u64,
    pub epoch_height: u64,
    pub prev_rev: i64,
    pub prev_term: u64,
    pub position_bytes: Vec<u8>,
    pub records: Vec<WalRecord>,
}

pub fn encode_position_bytes(pos: &lux_consensus::finality::Position) -> Vec<u8> {
    let mut buf = Vec::with_capacity(32 * 8 + 12);
    buf.extend_from_slice(&pos.chain_id);
    buf.extend_from_slice(&pos.height.to_be_bytes());
    buf.extend_from_slice(&pos.round.to_be_bytes());
    buf.extend_from_slice(&pos.block_id);
    buf.extend_from_slice(&pos.parent_id);
    buf.extend_from_slice(&pos.canonical_id);
    buf.extend_from_slice(&pos.parent_canonical_id);
    buf.extend_from_slice(&pos.execution_state_root);
    buf.extend_from_slice(&pos.payload_root);
    buf.extend_from_slice(&pos.validator_set_root);
    buf
}

pub fn decode_position_bytes(b: &[u8]) -> io::Result<lux_consensus::finality::Position> {
    if b.len() != 32 * 8 + 12 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "zap: invalid BFT position length",
        ));
    }
    let id = |off: usize| -> [u8; 32] { b[off..off + 32].try_into().unwrap() };
    Ok(lux_consensus::finality::Position {
        chain_id: id(0),
        height: u64::from_be_bytes(b[32..40].try_into().unwrap()),
        round: u32::from_be_bytes(b[40..44].try_into().unwrap()),
        block_id: id(44),
        parent_id: id(76),
        canonical_id: id(108),
        parent_canonical_id: id(140),
        execution_state_root: id(172),
        payload_root: id(204),
        validator_set_root: id(236),
    })
}

pub fn encode_bft_vote_req(req: &BftVoteReq) -> Vec<u8> {
    let mut w = BinWriter::with_capacity(
        64 + req.writer_id.len() + req.position_bytes.len() + req.records.len() * 64,
    );
    w.str(&req.writer_id);
    w.u64(req.term);
    w.u64(req.epoch_height);
    w.i64(req.prev_rev);
    w.u64(req.prev_term);
    w.opt_bytes(Some(&req.position_bytes));
    w.u32(req.records.len() as u32);
    for rec in &req.records {
        w.u8(rec.rec_type);
        if rec.rec_type == MSG_COMPACT {
            w.u64(rec.term);
            w.i64(rec.compact_revision);
            w.i64(rec.revision);
        } else {
            write_entry_payload(&mut w, rec);
        }
    }
    w.buf
}

pub fn decode_bft_vote_req(b: &[u8]) -> io::Result<BftVoteReq> {
    let mut r = BinReader::new(b);
    let writer_id = r.str()?;
    let term = r.u64()?;
    let epoch_height = r.u64()?;
    let prev_rev = r.i64()?;
    let prev_term = r.u64()?;
    let position_bytes = r.opt_bytes()?.unwrap_or_default();
    let cnt = r.u32()? as usize;
    let mut records = Vec::with_capacity(cnt.min(1 << 16));
    for _ in 0..cnt {
        let typ = r.u8()?;
        if typ == MSG_COMPACT {
            let term = r.u64()?;
            let compact_revision = r.i64()?;
            let revision = r.i64()?;
            records.push(WalRecord {
                rec_type: MSG_COMPACT,
                term,
                revision,
                compact_revision,
                ..Default::default()
            });
        } else {
            records.push(read_entry_payload(&mut r)?);
        }
    }
    Ok(BftVoteReq {
        writer_id,
        term,
        epoch_height,
        prev_rev,
        prev_term,
        position_bytes,
        records,
    })
}

#[derive(Debug, Clone, Default)]
pub struct BftVoteResp {
    pub ok: bool,
    pub stale_term: bool,
    pub need_sync: bool,
    pub term: u64,
    pub revision: i64,
    pub vote_bytes: Vec<u8>,
    pub err_msg: String,
}

pub fn encode_bft_vote_resp(resp: &BftVoteResp) -> Vec<u8> {
    let mut w = BinWriter::with_capacity(48 + resp.vote_bytes.len() + resp.err_msg.len());
    w.bool(resp.ok);
    w.bool(resp.stale_term);
    w.bool(resp.need_sync);
    w.u64(resp.term);
    w.i64(resp.revision);
    w.opt_bytes(Some(&resp.vote_bytes));
    w.str(&resp.err_msg);
    w.buf
}

pub fn decode_bft_vote_resp(b: &[u8]) -> io::Result<BftVoteResp> {
    let mut r = BinReader::new(b);
    Ok(BftVoteResp {
        ok: r.bool()?,
        stale_term: r.bool()?,
        need_sync: r.bool()?,
        term: r.u64()?,
        revision: r.i64()?,
        vote_bytes: r.opt_bytes()?.unwrap_or_default(),
        err_msg: r.str()?,
    })
}

#[derive(Debug, Clone, Default)]
pub struct BftCommitReq {
    pub writer_id: String,
    pub term: u64,
    pub cert_bytes: Vec<u8>,
    pub records: Vec<WalRecord>,
}

pub fn encode_bft_commit_req(req: &BftCommitReq) -> Vec<u8> {
    let mut w = BinWriter::with_capacity(
        64 + req.writer_id.len() + req.cert_bytes.len() + req.records.len() * 64,
    );
    w.str(&req.writer_id);
    w.u64(req.term);
    w.opt_bytes(Some(&req.cert_bytes));
    w.u32(req.records.len() as u32);
    for rec in &req.records {
        w.u8(rec.rec_type);
        if rec.rec_type == MSG_COMPACT {
            w.u64(rec.term);
            w.i64(rec.compact_revision);
            w.i64(rec.revision);
        } else {
            write_entry_payload(&mut w, rec);
        }
    }
    w.buf
}

pub fn decode_bft_commit_req(b: &[u8]) -> io::Result<BftCommitReq> {
    let mut r = BinReader::new(b);
    let writer_id = r.str()?;
    let term = r.u64()?;
    let cert_bytes = r.opt_bytes()?.unwrap_or_default();
    let cnt = r.u32()? as usize;
    let mut records = Vec::with_capacity(cnt.min(1 << 16));
    for _ in 0..cnt {
        let typ = r.u8()?;
        if typ == MSG_COMPACT {
            let term = r.u64()?;
            let compact_revision = r.i64()?;
            let revision = r.i64()?;
            records.push(WalRecord {
                rec_type: MSG_COMPACT,
                term,
                revision,
                compact_revision,
                ..Default::default()
            });
        } else {
            records.push(read_entry_payload(&mut r)?);
        }
    }
    Ok(BftCommitReq {
        writer_id,
        term,
        cert_bytes,
        records,
    })
}

pub fn encode_records_bundle(records: &[WalRecord]) -> Vec<u8> {
    let mut w = BinWriter::with_capacity(16 + records.len() * 64);
    w.u32(records.len() as u32);
    for rec in records {
        w.u8(rec.rec_type);
        if rec.rec_type == MSG_COMPACT {
            w.u64(rec.term);
            w.i64(rec.compact_revision);
            w.i64(rec.revision);
        } else {
            write_entry_payload(&mut w, rec);
        }
    }
    w.buf
}

pub fn decode_records_bundle(b: &[u8]) -> io::Result<Vec<WalRecord>> {
    let mut r = BinReader::new(b);
    let cnt = r.u32()? as usize;
    let mut records = Vec::with_capacity(cnt.min(1 << 16));
    for _ in 0..cnt {
        let typ = r.u8()?;
        if typ == MSG_COMPACT {
            let term = r.u64()?;
            let compact_revision = r.i64()?;
            let revision = r.i64()?;
            records.push(WalRecord {
                rec_type: MSG_COMPACT,
                term,
                revision,
                compact_revision,
                ..Default::default()
            });
        } else {
            records.push(read_entry_payload(&mut r)?);
        }
    }
    Ok(records)
}

#[derive(Debug, Clone, Default)]
pub struct BftSyncReq {
    pub from_height: u64,
}

pub fn encode_bft_sync_req(req: &BftSyncReq) -> Vec<u8> {
    let mut w = BinWriter::with_capacity(8);
    w.u64(req.from_height);
    w.buf
}

pub fn decode_bft_sync_req(b: &[u8]) -> io::Result<BftSyncReq> {
    let mut r = BinReader::new(b);
    Ok(BftSyncReq {
        from_height: r.u64()?,
    })
}

#[derive(Debug, Clone, Default)]
pub struct BftSyncResp {
    pub term: u64,
    pub bundles: Vec<(Vec<u8>, Vec<u8>)>,
}

pub fn encode_bft_sync_resp(resp: &BftSyncResp) -> Vec<u8> {
    let mut w = BinWriter::with_capacity(16 + resp.bundles.len() * 512);
    w.u64(resp.term);
    w.u32(resp.bundles.len() as u32);
    for (cert_bytes, rec_bytes) in &resp.bundles {
        w.opt_bytes(Some(cert_bytes));
        w.opt_bytes(Some(rec_bytes));
    }
    w.buf
}

pub fn decode_bft_sync_resp(b: &[u8]) -> io::Result<BftSyncResp> {
    let mut r = BinReader::new(b);
    let term = r.u64()?;
    let cnt = r.u32()? as usize;
    let mut bundles = Vec::with_capacity(cnt.min(1 << 16));
    for _ in 0..cnt {
        let cert_bytes = r.opt_bytes()?.unwrap_or_default();
        let rec_bytes = r.opt_bytes()?.unwrap_or_default();
        bundles.push((cert_bytes, rec_bytes));
    }
    Ok(BftSyncResp { term, bundles })
}

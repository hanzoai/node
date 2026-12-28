// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Pure Binary ZAP Push UDS Server (`~/.hanzo/hanzod.zap.sock`, mode `0600`).
//!
//! ZERO `serde_json`, ZERO HTTP/1.1, ZERO polling timers.
//!
//! ## Wire Framing (Little-Endian)
//!
//! Every frame on the wire is:
//! ```text
//! [u32 LE len][u8 opcode][payload (len - 1 bytes)]
//! ```
//! where `len = 1 + payload.len()`, `1 <= len <= MAX_FRAME_LEN (4 MiB)`.
//!
//! ## Opcodes (`0x60..=0x65`)
//!
//! - `0x60` `OP_SUB_NODE_STATE` (client -> daemon, 0-byte payload):
//!   Subscribes this connection to push-driven node state updates. The daemon
//!   immediately pushes an `0x61` `OP_NODE_STATE_PUSH` frame and thereafter
//!   pushes a new `0x61` frame ONLY when `StateBus` publishes a state change
//!   (via `tokio::sync::watch::Receiver::changed()` — zero polling timers).
//!
//! - `0x61` `OP_NODE_STATE_PUSH` (daemon -> client, binary payload):
//!   All integers little-endian; all `str` fields are `[u16 LE byte_len][utf8_bytes]`:
//!   1. `version: str`
//!   2. `flags: u8` (`bit 0 = engine_running`, `bit 1 = gpu_available`, `bit 2 = chain_running`)
//!   3. `chain_count: u16`
//!   4. `peers_connected: u16`
//!   5. `peers_expected: u16`
//!   6. `engine_rss_bytes: u64`
//!   7. `avg_tps_milli: u32`
//!   8. `cache_hit_bps: u16`
//!   9. `hostname: str`
//!   10. `cpu_model: str`
//!   11. `active_model: str`
//!   12. `ci_labels: [u16 LE count][str...]`
//!   13. `peers: [u16 LE count][(hostname: str, os: str, arch: str, gpu_model: str)...]`
//!   14. `active_models: [u16 LE count][(id: str, runtime: str)...]`
//!
//! - `0x62` `OP_TOGGLE_GPU_CAPACITY` (client -> daemon, 0-byte payload):
//!   Toggles `crate::capacity::toggle_gpu()`, notifies `StateBus` immediately
//!   (triggering `0x61` push to all connected subscribers), and replies with
//!   `0x63` `OP_CAPACITY_ACK`.
//!
//! - `0x63` `OP_CAPACITY_ACK` (daemon -> client, 1-byte payload):
//!   `[u8 gpu_available]` (`0` = offline, `1` = available).
//!
//! - `0x64` `OP_PING` (client -> daemon, 0-byte payload):
//!   Replies immediately with `0x65` `OP_PONG`.
//!
//! - `0x65` `OP_PONG` (daemon -> client, 8-byte payload):
//!   `[u64 LE unix_ms]`.

#![deny(warnings)]

use crate::events::{NodeEventSnapshot, StateBus, SubscriberGuard};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::watch;

/// Client -> daemon: subscribe to push-driven node state updates (0-byte payload).
pub const OP_SUB_NODE_STATE: u8 = 0x60;
/// Daemon -> client: binary node state snapshot push.
pub const OP_NODE_STATE_PUSH: u8 = 0x61;
/// Client -> daemon: toggle GPU capacity policy (0-byte payload).
pub const OP_TOGGLE_GPU_CAPACITY: u8 = 0x62;
/// Daemon -> client: GPU capacity toggle ack (`[u8 gpu_available]`).
pub const OP_CAPACITY_ACK: u8 = 0x63;
/// Client -> daemon: liveness ping (0-byte payload).
pub const OP_PING: u8 = 0x64;
/// Daemon -> client: liveness pong (`[u64 LE unix_ms]`).
pub const OP_PONG: u8 = 0x65;

/// `flags` bit 0: local inference engine is running.
pub const FLAG_ENGINE_RUNNING: u8 = 1 << 0;
/// `flags` bit 1: local GPU capacity is available for scheduling.
pub const FLAG_GPU_AVAILABLE: u8 = 1 << 1;
/// `flags` bit 2: embedded chain validator is running.
pub const FLAG_CHAIN_RUNNING: u8 = 1 << 2;

/// Maximum permitted frame body length (`opcode + payload`), 4 MiB.
pub const MAX_FRAME_LEN: u32 = 4 * 1024 * 1024;

/// Default local binary ZAP push UDS path: `~/.hanzo/hanzod.zap.sock`
/// (overridable via `HANZOD_LOCAL_ZAP_SOCK`).
pub fn socket_path() -> PathBuf {
    if let Ok(override_path) = std::env::var("HANZOD_LOCAL_ZAP_SOCK") {
        let trimmed = override_path.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".hanzo")
        .join("hanzod.zap.sock")
}

/// One mesh peer summary encoded in `OP_NODE_STATE_PUSH`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PeerSummary {
    pub hostname: String,
    pub os: String,
    pub arch: String,
    pub gpu_model: String,
}

/// One active local model summary encoded in `OP_NODE_STATE_PUSH`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ActiveModelSummary {
    pub id: String,
    pub runtime: String,
}

/// Structured binary payload for `0x61` `OP_NODE_STATE_PUSH`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NodeStatePayload {
    pub version: String,
    pub flags: u8,
    pub chain_count: u16,
    pub peers_connected: u16,
    pub peers_expected: u16,
    pub engine_rss_bytes: u64,
    pub avg_tps_milli: u32,
    pub cache_hit_bps: u16,
    pub hostname: String,
    pub cpu_model: String,
    pub active_model: String,
    pub ci_labels: Vec<String>,
    pub peers: Vec<PeerSummary>,
    pub active_models: Vec<ActiveModelSummary>,
}

impl NodeStatePayload {
    /// Builds a binary payload from an in-process `NodeEventSnapshot` with zero JSON.
    pub fn from_snapshot(snap: &NodeEventSnapshot) -> Self {
        let mut flags = 0u8;
        if snap.engine_running {
            flags |= FLAG_ENGINE_RUNNING;
        }
        if snap.gpu_available {
            flags |= FLAG_GPU_AVAILABLE;
        }
        if snap.chain_running {
            flags |= FLAG_CHAIN_RUNNING;
        }
        let peers = snap
            .binary_peers
            .iter()
            .map(|(hostname, os, arch, gpu_model)| PeerSummary {
                hostname: hostname.clone(),
                os: os.clone(),
                arch: arch.clone(),
                gpu_model: gpu_model.clone(),
            })
            .collect();
        let active_models: Vec<ActiveModelSummary> = if !snap.binary_active_models.is_empty() {
            snap.binary_active_models
                .iter()
                .map(|(id, runtime)| ActiveModelSummary {
                    id: id.clone(),
                    runtime: runtime.clone(),
                })
                .collect()
        } else {
            snap.loaded
                .iter()
                .map(|m| ActiveModelSummary {
                    id: m.id.clone(),
                    runtime: m.source.clone(),
                })
                .collect()
        };
        let active_model = if !snap.active_model.is_empty() {
            snap.active_model.clone()
        } else {
            active_models
                .first()
                .map(|m| m.id.clone())
                .unwrap_or_default()
        };
        Self {
            version: snap.version.clone(),
            flags,
            chain_count: snap.chain_count,
            peers_connected: snap.peers_connected,
            peers_expected: snap.peers_expected,
            engine_rss_bytes: snap.engine_rss_bytes,
            avg_tps_milli: snap.avg_tps_milli,
            cache_hit_bps: snap.cache_hit_bps,
            hostname: snap.node.clone(),
            cpu_model: snap.cpu_model.clone(),
            active_model,
            ci_labels: snap.ci_labels.clone(),
            peers,
            active_models,
        }
    }

    #[inline]
    pub fn engine_running(&self) -> bool {
        self.flags & FLAG_ENGINE_RUNNING != 0
    }

    #[inline]
    pub fn gpu_available(&self) -> bool {
        self.flags & FLAG_GPU_AVAILABLE != 0
    }

    #[inline]
    pub fn chain_running(&self) -> bool {
        self.flags & FLAG_CHAIN_RUNNING != 0
    }

    /// Encodes the payload into pure little-endian binary (zero JSON).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        write_str(&mut out, &self.version);
        out.push(self.flags);
        out.extend_from_slice(&self.chain_count.to_le_bytes());
        out.extend_from_slice(&self.peers_connected.to_le_bytes());
        out.extend_from_slice(&self.peers_expected.to_le_bytes());
        out.extend_from_slice(&self.engine_rss_bytes.to_le_bytes());
        out.extend_from_slice(&self.avg_tps_milli.to_le_bytes());
        out.extend_from_slice(&self.cache_hit_bps.to_le_bytes());
        write_str(&mut out, &self.hostname);
        write_str(&mut out, &self.cpu_model);
        write_str(&mut out, &self.active_model);

        let ci_count = self.ci_labels.len().min(u16::MAX as usize);
        out.extend_from_slice(&(ci_count as u16).to_le_bytes());
        for label in self.ci_labels.iter().take(ci_count) {
            write_str(&mut out, label);
        }

        let peer_count = self.peers.len().min(u16::MAX as usize);
        out.extend_from_slice(&(peer_count as u16).to_le_bytes());
        for peer in self.peers.iter().take(peer_count) {
            write_str(&mut out, &peer.hostname);
            write_str(&mut out, &peer.os);
            write_str(&mut out, &peer.arch);
            write_str(&mut out, &peer.gpu_model);
        }

        let model_count = self.active_models.len().min(u16::MAX as usize);
        out.extend_from_slice(&(model_count as u16).to_le_bytes());
        for model in self.active_models.iter().take(model_count) {
            write_str(&mut out, &model.id);
            write_str(&mut out, &model.runtime);
        }
        out
    }

    /// Decodes a pure little-endian binary `OP_NODE_STATE_PUSH` payload.
    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        let mut cur = Cursor::new(bytes);
        let version = cur.read_str()?;
        let flags = cur.read_u8()?;
        let chain_count = cur.read_u16()?;
        let peers_connected = cur.read_u16()?;
        let peers_expected = cur.read_u16()?;
        let engine_rss_bytes = cur.read_u64()?;
        let avg_tps_milli = cur.read_u32()?;
        let cache_hit_bps = cur.read_u16()?;
        let hostname = cur.read_str()?;
        let cpu_model = cur.read_str()?;
        let active_model = cur.read_str()?;

        let ci_count = cur.read_u16()? as usize;
        let mut ci_labels = Vec::with_capacity(ci_count.min(256));
        for _ in 0..ci_count {
            ci_labels.push(cur.read_str()?);
        }

        let peer_count = cur.read_u16()? as usize;
        let mut peers = Vec::with_capacity(peer_count.min(256));
        for _ in 0..peer_count {
            peers.push(PeerSummary {
                hostname: cur.read_str()?,
                os: cur.read_str()?,
                arch: cur.read_str()?,
                gpu_model: cur.read_str()?,
            });
        }

        let model_count = cur.read_u16()? as usize;
        let mut active_models = Vec::with_capacity(model_count.min(256));
        for _ in 0..model_count {
            active_models.push(ActiveModelSummary {
                id: cur.read_str()?,
                runtime: cur.read_str()?,
            });
        }

        if cur.remaining() != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("trailing bytes in OP_NODE_STATE_PUSH: {}", cur.remaining()),
            ));
        }

        Ok(Self {
            version,
            flags,
            chain_count,
            peers_connected,
            peers_expected,
            engine_rss_bytes,
            avg_tps_milli,
            cache_hit_bps,
            hostname,
            cpu_model,
            active_model,
            ci_labels,
            peers,
            active_models,
        })
    }
}

/// Encodes an `OP_CAPACITY_ACK` (`0x63`) payload.
#[inline]
pub fn encode_capacity_ack(gpu_available: bool) -> [u8; 1] {
    [u8::from(gpu_available)]
}

/// Decodes an `OP_CAPACITY_ACK` (`0x63`) payload.
pub fn decode_capacity_ack(payload: &[u8]) -> io::Result<bool> {
    if payload.len() != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("expected 1-byte OP_CAPACITY_ACK payload, got {}", payload.len()),
        ));
    }
    Ok(payload[0] != 0)
}

/// Encodes an `OP_PONG` (`0x65`) payload (`[u64 LE unix_ms]`).
#[inline]
pub fn encode_pong(unix_ms: u64) -> [u8; 8] {
    unix_ms.to_le_bytes()
}

/// Decodes an `OP_PONG` (`0x65`) payload (`[u64 LE unix_ms]`).
pub fn decode_pong(payload: &[u8]) -> io::Result<u64> {
    if payload.len() != 8 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("expected 8-byte OP_PONG payload, got {}", payload.len()),
        ));
    }
    Ok(u64::from_le_bytes(payload.try_into().unwrap()))
}

/// Encodes a complete binary wire frame: `[u32 LE len][u8 opcode][payload]`.
pub fn encode_frame(opcode: u8, payload: &[u8]) -> io::Result<Vec<u8>> {
    let body_len = 1usize.checked_add(payload.len()).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "frame payload length overflow")
    })?;
    if body_len > MAX_FRAME_LEN as usize {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("frame length {body_len} exceeds MAX_FRAME_LEN ({MAX_FRAME_LEN})"),
        ));
    }
    let mut frame = Vec::with_capacity(4 + body_len);
    frame.extend_from_slice(&(body_len as u32).to_le_bytes());
    frame.push(opcode);
    frame.extend_from_slice(payload);
    Ok(frame)
}

/// Decodes a complete binary wire frame slice into `(opcode, payload)`.
pub fn decode_frame(frame: &[u8]) -> io::Result<(u8, &[u8])> {
    if frame.len() < 5 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "local ZAP frame shorter than 5 bytes",
        ));
    }
    let len = u32::from_le_bytes(frame[0..4].try_into().unwrap());
    if len == 0 || len > MAX_FRAME_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid local ZAP frame length: {len}"),
        ));
    }
    let total = 4usize + len as usize;
    if frame.len() != total {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("local ZAP frame size mismatch: header says {total}, buffer has {}", frame.len()),
        ));
    }
    Ok((frame[4], &frame[5..]))
}

/// Writes one binary wire frame and flushes the stream.
pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    opcode: u8,
    payload: &[u8],
) -> io::Result<()> {
    let bytes = encode_frame(opcode, payload)?;
    writer.write_all(&bytes).await?;
    writer.flush().await
}

/// Reads one binary wire frame from an async stream. Returns `Ok(None)` on clean EOF.
pub async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Option<(u8, Vec<u8>)>> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_le_bytes(len_buf);
    if len == 0 || len > MAX_FRAME_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid local ZAP frame length: {len}"),
        ));
    }
    let mut body = vec![0u8; len as usize];
    reader.read_exact(&mut body).await?;
    let op = body[0];
    let payload = body[1..].to_vec();
    Ok(Some((op, payload)))
}

fn write_str(out: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    let max_len = if bytes.len() <= u16::MAX as usize {
        bytes.len()
    } else {
        let mut end = u16::MAX as usize;
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        end
    };
    out.extend_from_slice(&(max_len as u16).to_le_bytes());
    out.extend_from_slice(&bytes[..max_len]);
}

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn take(&mut self, n: usize) -> io::Result<&'a [u8]> {
        if self.remaining() < n {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated binary ZAP payload",
            ));
        }
        let slice = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(slice)
    }

    fn read_u8(&mut self) -> io::Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn read_u16(&mut self) -> io::Result<u16> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }

    fn read_u32(&mut self) -> io::Result<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }

    fn read_u64(&mut self) -> io::Result<u64> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }

    fn read_str(&mut self) -> io::Result<String> {
        let len = self.read_u16()? as usize;
        let raw = self.take(len)?;
        std::str::from_utf8(raw)
            .map(str::to_owned)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("invalid utf-8: {e}")))
    }
}

/// Cancel-safe frame reader for `tokio::select!` without losing buffered bytes.
struct FrameReader<R> {
    reader: R,
    buf: Vec<u8>,
}

impl<R: AsyncRead + Unpin> FrameReader<R> {
    fn new(reader: R) -> Self {
        Self {
            reader,
            buf: Vec::with_capacity(256),
        }
    }

    async fn next_frame(&mut self) -> io::Result<Option<(u8, Vec<u8>)>> {
        loop {
            if self.buf.len() >= 4 {
                let len = u32::from_le_bytes(self.buf[0..4].try_into().unwrap());
                if len == 0 || len > MAX_FRAME_LEN {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("invalid local ZAP frame length: {len}"),
                    ));
                }
                let total = 4usize + len as usize;
                if self.buf.len() >= total {
                    let op = self.buf[4];
                    let payload = self.buf[5..total].to_vec();
                    self.buf.drain(..total);
                    return Ok(Some((op, payload)));
                }
            }
            let mut tmp = [0u8; 4096];
            let n = self.reader.read(&mut tmp).await?;
            if n == 0 {
                if self.buf.is_empty() {
                    return Ok(None);
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated local ZAP frame",
                ));
            }
            self.buf.extend_from_slice(&tmp[..n]);
        }
    }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Serves one connected client stream using production `crate::capacity::toggle_gpu`.
/// Pure push-driven via `tokio::sync::watch` — zero polling timers.
pub async fn handle_stream<S>(stream: S, events: Arc<StateBus>) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    handle_stream_with_toggle(stream, events, crate::capacity::toggle_gpu).await
}

/// Serves one connected client stream with an injectable GPU-toggle callback (for tests).
pub async fn handle_stream_with_toggle<S, F>(
    stream: S,
    events: Arc<StateBus>,
    mut toggle_gpu: F,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: FnMut() -> Result<bool, String>,
{
    let (reader, mut writer) = tokio::io::split(stream);
    let mut frames = FrameReader::new(reader);
    let mut sub: Option<(watch::Receiver<Arc<NodeEventSnapshot>>, SubscriberGuard)> = None;

    loop {
        if let Some((ref mut rx, _)) = sub {
            tokio::select! {
                res = frames.next_frame() => {
                    match res? {
                        Some((op, payload)) => {
                            dispatch_op(op, &payload, &events, &mut writer, &mut sub, &mut toggle_gpu).await?;
                        }
                        None => return Ok(()),
                    }
                }
                changed = rx.changed() => {
                    match changed {
                        Ok(()) => {
                            let snap = rx.borrow_and_update().clone();
                            let body = NodeStatePayload::from_snapshot(&snap).encode();
                            write_frame(&mut writer, OP_NODE_STATE_PUSH, &body).await?;
                        }
                        Err(_) => return Ok(()),
                    }
                }
            }
        } else {
            match frames.next_frame().await? {
                Some((op, payload)) => {
                    dispatch_op(op, &payload, &events, &mut writer, &mut sub, &mut toggle_gpu)
                        .await?;
                }
                None => return Ok(()),
            }
        }
    }
}

async fn dispatch_op<W, F>(
    op: u8,
    payload: &[u8],
    events: &Arc<StateBus>,
    writer: &mut W,
    sub: &mut Option<(watch::Receiver<Arc<NodeEventSnapshot>>, SubscriberGuard)>,
    toggle_gpu: &mut F,
) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
    F: FnMut() -> Result<bool, String>,
{
    match op {
        OP_SUB_NODE_STATE => {
            if !payload.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "OP_SUB_NODE_STATE requires 0-byte payload",
                ));
            }
            let (mut rx, guard) = events.subscribe();
            let snap = rx.borrow_and_update().clone();
            let body = NodeStatePayload::from_snapshot(&snap).encode();
            write_frame(writer, OP_NODE_STATE_PUSH, &body).await?;
            *sub = Some((rx, guard));
            Ok(())
        }
        OP_TOGGLE_GPU_CAPACITY => {
            if !payload.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "OP_TOGGLE_GPU_CAPACITY requires 0-byte payload",
                ));
            }
            let gpu_available = match toggle_gpu() {
                Ok(on) => on,
                Err(_) => events.snapshot().gpu_available,
            };
            events.set_gpu_available(gpu_available);
            let ack = encode_capacity_ack(gpu_available);
            write_frame(writer, OP_CAPACITY_ACK, &ack).await
        }
        OP_PING => {
            let pong = encode_pong(now_unix_ms());
            write_frame(writer, OP_PONG, &pong).await
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unknown local ZAP opcode: 0x{other:02x}"),
        )),
    }
}

/// Binds the local pure binary ZAP push socket at `~/.hanzo/hanzod.zap.sock`
/// (mode `0600`), cleaning any stale socket file first.
#[cfg(unix)]
#[allow(dead_code)]
pub async fn bind() -> io::Result<tokio::net::UnixListener> {
    bind_at(&socket_path()).await
}

/// Binds the local pure binary ZAP push socket at `path` (mode `0600`),
/// refusing if another live server already answers on `path` and removing stale files.
#[cfg(unix)]
pub async fn bind_at(path: &Path) -> io::Result<tokio::net::UnixListener> {
    use std::os::unix::fs::PermissionsExt;

    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    if tokio::net::UnixStream::connect(path).await.is_ok() {
        return Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            format!("another hanzod is already serving {}", path.display()),
        ));
    }
    let _ = std::fs::remove_file(path);
    let old = unsafe { libc::umask(0o177) };
    let res = tokio::net::UnixListener::bind(path);
    unsafe { libc::umask(old) };
    let listener = res?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

/// Accepts local same-UID Unix socket clients and serves push-driven binary ZAP frames.
#[cfg(unix)]
pub async fn serve(listener: tokio::net::UnixListener, events: Arc<StateBus>) {
    let me = unsafe { libc::geteuid() };
    loop {
        let (conn, _) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                crate::proc::rate_limited_eprintln(
                    "local_zap.accept",
                    &format!("hanzod local ZAP socket accept error: {e}"),
                );
                continue;
            }
        };
        if conn.peer_cred().map(|c| c.uid() != me).unwrap_or(true) {
            continue;
        }
        let bus = Arc::clone(&events);
        tokio::spawn(async move {
            let _ = handle_stream(conn, bus).await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    fn sample_payload() -> NodeStatePayload {
        NodeStatePayload {
            version: "0.6.22".into(),
            flags: FLAG_ENGINE_RUNNING | FLAG_GPU_AVAILABLE | FLAG_CHAIN_RUNNING,
            chain_count: 9,
            peers_connected: 4,
            peers_expected: 5,
            engine_rss_bytes: 28_991_029_248,
            avg_tps_milli: 48_750,
            cache_hit_bps: 8_425,
            hostname: "evo".into(),
            cpu_model: "AMD Ryzen AI Max+ 395".into(),
            active_model: "zen-7-mini".into(),
            ci_labels: vec!["linux".into(), "amd64".into(), "rocm".into()],
            peers: vec![
                PeerSummary {
                    hostname: "dgx".into(),
                    os: "linux".into(),
                    arch: "arm64".into(),
                    gpu_model: "NVIDIA GB10".into(),
                },
                PeerSummary {
                    hostname: "ra".into(),
                    os: "darwin".into(),
                    arch: "arm64".into(),
                    gpu_model: "Apple M4 Max".into(),
                },
            ],
            active_models: vec![
                ActiveModelSummary {
                    id: "zen-7-mini".into(),
                    runtime: "hanzo-engine".into(),
                },
                ActiveModelSummary {
                    id: "zen-6-nano".into(),
                    runtime: "omlx".into(),
                },
            ],
        }
    }

    #[test]
    fn binary_node_state_round_trip_and_zero_json_bytes() {
        let orig = sample_payload();
        let encoded_payload = orig.encode();
        let frame = encode_frame(OP_NODE_STATE_PUSH, &encoded_payload).unwrap();

        // Wire framing check: little-endian u32 len = 1 + payload.len(), opcode = 0x61.
        let len = u32::from_le_bytes(frame[0..4].try_into().unwrap());
        assert_eq!(len as usize, 1 + encoded_payload.len());
        assert_eq!(frame[4], OP_NODE_STATE_PUSH);

        // Zero JSON punctuation anywhere in the wire frame.
        assert!(
            !frame.contains(&b'{') && !frame.contains(&b'}') && !frame.contains(&b'"'),
            "binary ZAP frame must contain zero JSON bytes"
        );

        let (op, raw_payload) = decode_frame(&frame).unwrap();
        assert_eq!(op, OP_NODE_STATE_PUSH);
        let decoded = NodeStatePayload::decode(raw_payload).unwrap();
        assert_eq!(decoded, orig);
        assert!(decoded.engine_running());
        assert!(decoded.gpu_available());
        assert!(decoded.chain_running());
    }

    #[test]
    fn ping_pong_and_capacity_ack_binary_round_trip() {
        let ping_frame = encode_frame(OP_PING, &[]).unwrap();
        assert_eq!(ping_frame, vec![1, 0, 0, 0, OP_PING]);
        assert_eq!(decode_frame(&ping_frame).unwrap(), (OP_PING, &[][..]));

        let ts = 1_766_611_640_123u64;
        let pong_frame = encode_frame(OP_PONG, &encode_pong(ts)).unwrap();
        assert_eq!(pong_frame.len(), 4 + 1 + 8);
        let (op, payload) = decode_frame(&pong_frame).unwrap();
        assert_eq!(op, OP_PONG);
        assert_eq!(decode_pong(payload).unwrap(), ts);

        let ack_frame = encode_frame(OP_CAPACITY_ACK, &encode_capacity_ack(false)).unwrap();
        assert_eq!(ack_frame, vec![2, 0, 0, 0, OP_CAPACITY_ACK, 0]);
        let (op, payload) = decode_frame(&ack_frame).unwrap();
        assert_eq!(op, OP_CAPACITY_ACK);
        assert!(!decode_capacity_ack(payload).unwrap());
    }

    #[test]
    fn decode_rejects_truncated_and_trailing_garbage() {
        let mut payload = sample_payload().encode();
        payload.push(0xFF);
        assert!(NodeStatePayload::decode(&payload).is_err());
        assert!(NodeStatePayload::decode(&payload[..10]).is_err());
        assert!(decode_frame(&[0, 0, 0, 0, OP_PING]).is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn push_on_change_over_real_unix_socket_with_zero_polling() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("hanzod.zap.sock");
        // Seed a stale socket file to verify bind_at cleans it automatically.
        std::fs::write(&sock_path, b"stale").unwrap();

        let listener = bind_at(&sock_path).await.unwrap();
        let mode = std::fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "local ZAP socket must have 0600 permissions");

        let bus = StateBus::detached();
        let gpu_state = Arc::new(AtomicBool::new(true));

        let server_bus = Arc::clone(&bus);
        let server_gpu = Arc::clone(&gpu_state);
        let server_task = tokio::spawn(async move {
            loop {
                let Ok((conn, _)) = listener.accept().await else {
                    break;
                };
                let b = Arc::clone(&server_bus);
                let g = Arc::clone(&server_gpu);
                tokio::spawn(async move {
                    let _ = handle_stream_with_toggle(conn, b, move || {
                        let prev = g.fetch_xor(true, Ordering::SeqCst);
                        Ok(!prev)
                    })
                    .await;
                });
            }
        });

        // Client 1 subscribes once via OP_SUB_NODE_STATE (0x60) and never polls.
        let mut sub_client = tokio::net::UnixStream::connect(&sock_path).await.unwrap();
        write_frame(&mut sub_client, OP_SUB_NODE_STATE, &[])
            .await
            .unwrap();

        // Immediate initial 0x61 push.
        let (op, raw) = tokio::time::timeout(Duration::from_secs(2), read_frame(&mut sub_client))
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(op, OP_NODE_STATE_PUSH);
        assert!(!raw.contains(&b'{') && !raw.contains(&b'"'));
        let snap1 = NodeStatePayload::decode(&raw).unwrap();
        assert_eq!(snap1.hostname, "test-node");
        assert!(snap1.gpu_available());
        assert!(!snap1.engine_running());

        // Silence check: no spurious pushes when StateBus has not changed (zero polling!).
        assert!(
            tokio::time::timeout(Duration::from_millis(120), read_frame(&mut sub_client))
                .await
                .is_err(),
            "must NOT push without a StateBus change"
        );

        // Client 2 sends OP_PING (0x64) -> receives OP_PONG (0x65).
        let mut ctl_client = tokio::net::UnixStream::connect(&sock_path).await.unwrap();
        write_frame(&mut ctl_client, OP_PING, &[]).await.unwrap();
        let (op, pong_raw) =
            tokio::time::timeout(Duration::from_secs(2), read_frame(&mut ctl_client))
                .await
                .unwrap()
                .unwrap()
                .unwrap();
        assert_eq!(op, OP_PONG);
        assert!(decode_pong(&pong_raw).unwrap() > 1_700_000_000_000);

        // Client 2 toggles GPU capacity (0x62) -> receives 0x63 ACK AND Client 1 receives immediate 0x61 push!
        write_frame(&mut ctl_client, OP_TOGGLE_GPU_CAPACITY, &[])
            .await
            .unwrap();
        let (op, ack_raw) =
            tokio::time::timeout(Duration::from_secs(2), read_frame(&mut ctl_client))
                .await
                .unwrap()
                .unwrap()
                .unwrap();
        assert_eq!(op, OP_CAPACITY_ACK);
        assert!(!decode_capacity_ack(&ack_raw).unwrap());

        let (op, pushed_raw) =
            tokio::time::timeout(Duration::from_secs(2), read_frame(&mut sub_client))
                .await
                .unwrap()
                .unwrap()
                .unwrap();
        assert_eq!(op, OP_NODE_STATE_PUSH);
        let snap2 = NodeStatePayload::decode(&pushed_raw).unwrap();
        assert!(!snap2.gpu_available(), "toggle must push flipped GPU flag immediately");

        // Publish a rich StateBus change (engine started + model + peer) -> Client 1 receives 0x61 push.
        let mut next = (*bus.snapshot()).clone();
        next.engine_running = true;
        next.chain_running = true;
        next.chain_count = 9;
        next.peers_connected = 3;
        next.peers_expected = 4;
        next.engine_rss_bytes = 12_345_678_900;
        next.avg_tps_milli = 61_250;
        next.cache_hit_bps = 9_100;
        next.cpu_model = "Apple M4 Max".into();
        next.active_model = "zen-7".into();
        next.ci_labels = vec!["macos".into(), "apple-silicon".into()];
        next.binary_peers = vec![(
            "dgx".into(),
            "linux".into(),
            "arm64".into(),
            "NVIDIA GB10".into(),
        )];
        next.binary_active_models = vec![("zen-7".into(), "hanzo-engine".into())];
        assert!(bus.publish_if_changed(next));

        let (op, pushed_raw2) =
            tokio::time::timeout(Duration::from_secs(2), read_frame(&mut sub_client))
                .await
                .unwrap()
                .unwrap()
                .unwrap();
        assert_eq!(op, OP_NODE_STATE_PUSH);
        let snap3 = NodeStatePayload::decode(&pushed_raw2).unwrap();
        assert!(snap3.engine_running());
        assert!(!snap3.gpu_available());
        assert!(snap3.chain_running());
        assert_eq!(snap3.chain_count, 9);
        assert_eq!(snap3.peers_connected, 3);
        assert_eq!(snap3.peers_expected, 4);
        assert_eq!(snap3.engine_rss_bytes, 12_345_678_900);
        assert_eq!(snap3.avg_tps_milli, 61_250);
        assert_eq!(snap3.cache_hit_bps, 9_100);
        assert_eq!(snap3.cpu_model, "Apple M4 Max");
        assert_eq!(snap3.active_model, "zen-7");
        assert_eq!(snap3.ci_labels, vec!["macos", "apple-silicon"]);
        assert_eq!(snap3.peers.len(), 1);
        assert_eq!(snap3.peers[0].hostname, "dgx");
        assert_eq!(snap3.active_models.len(), 1);
        assert_eq!(snap3.active_models[0].id, "zen-7");

        server_task.abort();
    }
}

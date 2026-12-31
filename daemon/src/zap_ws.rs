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
use std::time::Duration;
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

#[path = "zap_codec.rs"]
mod codec;
pub use codec::*;

// ---- Transport Layer: QUIC WebTransport (ML-KEM-1024) Primary -> Binary ZAP WS Fallback ----

/// Canonical default TCP port for port-less `zap://<host>` endpoints (mirroring `:443` for `https://`).
pub const ZAP_DEFAULT_PORT: u16 = 9999;

/// Strips any canonical Pure-PQ ZAP URL scheme (`zap://`, or backward-compatible aliases
/// `zap+pq://` and `zap+purepq://`) case-insensitively and returns the host/authority tail.
/// Plaintext downgrade schemes (`zap+plain://`, `zap+insecure://`) return `None`.
pub fn strip_zap_scheme(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    for prefix in ["zap://", "zap+pq://", "zap+purepq://"] {
        if lower.starts_with(prefix) {
            return Some(&trimmed[prefix.len()..]);
        }
    }
    None
}

/// Returns `true` when `raw` uses a ZAP scheme (`zap://`, `zap+pq://`, or `zap+purepq://`),
/// all of which unconditionally enforce Pure-PQ strict (`ML-KEM-1024`).
pub fn is_zap_scheme(raw: &str) -> bool {
    strip_zap_scheme(raw).is_some()
}

/// Converts a Pure-PQ ZAP (`zap://`, or aliases `zap+pq://`, `zap+purepq://`), HTTP(S), or
/// WS(S) base URL + path into a WS(S) URL. All ZAP schemes unconditionally map to TLS `wss://`
/// with strict `ML-KEM-1024`.
pub fn ws_url_for(api_base: &str, path: &str) -> Result<String, String> {
    let raw = api_base.trim();
    let lower = raw.to_ascii_lowercase();
    if lower.contains(".svc.cluster.local") {
        return Err(format!(
            "fail-closed: .svc.cluster.local is forbidden ({raw}); use native Zero-Trust .zt over zap://"
        ));
    }
    if lower.starts_with("zap+plain://") || lower.starts_with("zap+insecure://") {
        return Err(format!(
            "fail-closed: plaintext ZAP scheme is forbidden ({raw}); use zap:// (Pure-PQ strict ML-KEM-1024)"
        ));
    }
    let base = raw.trim_end_matches('/');
    let rest = if let Some(tail) = strip_zap_scheme(raw) {
        let h = tail.trim_end_matches('/');
        if h.is_empty() {
            return Err("empty zap:// host".to_string());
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

/// Derives the `https://zap.<apex><path>` WebTransport QUIC URL for a Pure-PQ ZAP
/// (`zap://`, `zap+pq://`, `zap+purepq://`) or Tier-2 `https://api.<apex>` base.
pub fn quic_url_for(api_base: &str, path: &str) -> Option<String> {
    let base = api_base.trim().trim_end_matches('/');
    if base.to_ascii_lowercase().contains(".svc.cluster.local") {
        return None;
    }
    let (explicit_pq, host) = if let Some(h) = strip_zap_scheme(base) {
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

/// Key exchange for an outbound ZAP connection. Any ZAP scheme (`zap://`, `zap+pq://`,
/// `zap+purepq://`) is unconditionally Pure-PQ strict `ML-KEM-1024` alone. A Tier-2 public
/// `https://` endpoint offers `[X25519MLKEM768, MLKEM1024]` (zero classical-only curves).
pub(crate) fn tls_provider(strict: bool) -> rustls::crypto::CryptoProvider {
    let mut provider = crate::ha::quasar_zap::mlkem1024_provider();
    if !strict {
        provider
            .kx_groups
            .insert(0, rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768);
    }
    provider
}

/// Builds a cached TLS 1.3 client config for outbound WebTransport / ZAP-over-TLS
/// connections to Hanzo Cloud. Caching preserves the native root CA store (avoiding
/// repeated `/etc/ssl/certs` disk parses) AND keeps rustls's TLS 1.3 session ticket
/// resumption cache warm across reconnects.
fn pq_tls_client_config(
    strict: bool,
    alpn: Option<&[u8]>,
) -> io::Result<Arc<rustls::ClientConfig>> {
    static CACHE: [OnceLock<Arc<rustls::ClientConfig>>; 4] = [const { OnceLock::new() }; 4];
    let slot = &CACHE[usize::from(strict) * 2 + usize::from(alpn.is_some())];
    if let Some(cfg) = slot.get() {
        return Ok(Arc::clone(cfg));
    }
    let roots = wtransport::tls::build_native_cert_store();
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(tls_provider(strict)))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(io::Error::other)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    if let Some(proto) = alpn {
        cfg.alpn_protocols = vec![proto.to_vec()];
    }
    Ok(Arc::clone(slot.get_or_init(|| Arc::new(cfg))))
}

/// One inbound event from a live bidirectional `ZapTransport` stream.
#[derive(Debug, PartialEq, Eq)]
pub enum ZapRecv {
    /// One complete binary ZAP envelope.
    Binary(Vec<u8>),
    /// A WebSocket `PONG` liveness response proving the TCP/TLS path is alive.
    Pong,
    /// Clean EOF or WebSocket `CLOSE`.
    Closed,
}

/// Bounded timeout covering TCP connect + TLS handshake + WebSocket HTTP 101 upgrade.
const WS_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Unified bidirectional binary ZAP transport: prefers native QUIC WebTransport
/// (ML-KEM-1024 TLS 1.3) when reachable, seamlessly falling back to raw binary
/// ZAP over WebSocket when UDP/443 QUIC is unavailable.
pub enum ZapTransport {
    Quic {
        _endpoint: wtransport::Endpoint<wtransport::endpoint::endpoint_side::Client>,
        _conn: wtransport::Connection,
        send: wtransport::SendStream,
        recv: wtransport::RecvStream,
        /// The frame being read, so far.
        rx: Vec<u8>,
        write_buf: Vec<u8>,
    },
    Ws(ZapWsStream),
}

impl ZapTransport {
    /// Connects over native QUIC WebTransport primary (`/v1/zap`, 2s connect budget)
    /// when a `zap.<apex>` endpoint is derivable, falling back strictly to the one
    /// canonical binary ZAP WebSocket endpoint (`/v1/ws`).
    pub async fn connect_auto(api_base: &str) -> io::Result<Self> {
        let strict = is_zap_scheme(api_base);
        if let Some(wt_url) = quic_url_for(api_base, "/v1/zap") {
            if let Ok(Ok(stream)) =
                tokio::time::timeout(Duration::from_secs(2), Self::connect_quic(&wt_url, strict)).await
            {
                return Ok(stream);
            }
        }
        let ws_url = ws_url_for(api_base, "/v1/ws")
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        Ok(Self::Ws(ZapWsStream::connect(&ws_url, strict).await?))
    }

    pub async fn connect_quic(url: &str, strict: bool) -> io::Result<Self> {
        let other = |e: &dyn std::fmt::Display| io::Error::other(e.to_string());
        let tls_cfg = (*pq_tls_client_config(strict, Some(wtransport::tls::WEBTRANSPORT_ALPN))?).clone();
        let config = wtransport::ClientConfig::builder()
            .with_bind_default()
            .with_custom_tls(tls_cfg)
            .keep_alive_interval(Some(Duration::from_secs(15)))
            .max_idle_timeout(Some(Duration::from_secs(45)))
            .map_err(|e| other(&e))?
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
            rx: Vec::new(),
            write_buf: Vec::with_capacity(4096),
        })
    }

    pub fn is_ws(&self) -> bool {
        matches!(self, Self::Ws(_))
    }

    pub async fn send_ping(&mut self, payload: &[u8]) -> io::Result<()> {
        match self {
            Self::Quic { .. } => Ok(()),
            Self::Ws(ws) => ws.send_ping(payload).await,
        }
    }

    /// Cancel-safe: dropping the future loses no bytes; the next call resumes.
    pub async fn recv_event(&mut self) -> io::Result<ZapRecv> {
        match self {
            Self::Quic { .. } => match self.recv_binary().await? {
                Some(buf) => Ok(ZapRecv::Binary(buf)),
                None => Ok(ZapRecv::Closed),
            },
            Self::Ws(ws) => ws.recv_event().await,
        }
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

    /// Cancel-safe, as [`Self::recv_event`].
    pub async fn recv_binary(&mut self) -> io::Result<Option<Vec<u8>>> {
        match self {
            Self::Quic { recv, rx, .. } => read_prefixed(recv, rx).await,
            Self::Ws(ws) => ws.recv_binary().await,
        }
    }
}

/// Grows `rx` to `n` bytes. What has been taken from `r` is in `rx` at every
/// await, so dropping this future loses nothing. `false`: the stream ended
/// before the frame began; an end inside a frame is an error.
async fn fill<R: AsyncRead + Unpin>(r: &mut R, rx: &mut Vec<u8>, n: usize) -> io::Result<bool> {
    while rx.len() < n {
        let want = n - rx.len();
        rx.reserve(want);
        let got = match (&mut *r).take(want as u64).read_buf(rx).await {
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => 0,
            got => got?,
        };
        if got == 0 {
            if rx.is_empty() {
                return Ok(false);
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "zap: stream ended inside a frame",
            ));
        }
    }
    Ok(true)
}

/// One `[u32 LE length][envelope]` frame of the QUIC stream; `rx` holds it
/// while it is incomplete.
async fn read_prefixed<R: AsyncRead + Unpin>(
    r: &mut R,
    rx: &mut Vec<u8>,
) -> io::Result<Option<Vec<u8>>> {
    if !fill(r, rx, 4).await? {
        return Ok(None);
    }
    let n = u32::from_le_bytes([rx[0], rx[1], rx[2], rx[3]]) as usize;
    if n > MAX_ZAP_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ZAP frame too large",
        ));
    }
    fill(r, rx, 4 + n).await?;
    let mut frame = std::mem::take(rx);
    frame.drain(..4);
    Ok(Some(frame))
}

trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}

/// Bidirectional binary ZAP stream over WebSocket with buffered reads and
/// zero-allocation coalesced single-syscall frame writes.
pub struct ZapWsStream {
    io: BufReader<Box<dyn AsyncStream>>,
    /// The WebSocket frame being read, so far.
    rx: Vec<u8>,
    /// The fragments of the message being read, so far.
    assembled: Option<Vec<u8>>,
    /// Frames not yet written out; the first `sent` bytes of them are.
    write_buf: Vec<u8>,
    sent: usize,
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
    pub async fn connect(url: &str, strict: bool) -> io::Result<Self> {
        tokio::time::timeout(WS_CONNECT_TIMEOUT, Self::connect_inner(url, strict))
            .await
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    "zap_ws: connect/TLS/upgrade timed out",
                )
            })?
    }

    async fn connect_inner(url: &str, strict: bool) -> io::Result<Self> {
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
            let cfg = pq_tls_client_config(strict, None)?;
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
        let expected_accept =
            base64::engine::general_purpose::STANDARD.encode(ctx.finish().as_ref());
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

        Ok(Self::over(io_box, rng))
    }

    /// A stream whose upgrade is done.
    fn over(io: BufReader<Box<dyn AsyncStream>>, rng: SystemRandom) -> Self {
        Self {
            io,
            rx: Vec::new(),
            assembled: None,
            write_buf: Vec::with_capacity(4096),
            sent: 0,
            rng,
        }
    }

    pub async fn send_binary(&mut self, payload: &[u8]) -> io::Result<()> {
        self.write_frame(OP_BIN, payload).await
    }

    pub async fn send_ping(&mut self, payload: &[u8]) -> io::Result<()> {
        self.write_frame(OP_PING, payload).await
    }

    pub async fn recv_binary(&mut self) -> io::Result<Option<Vec<u8>>> {
        loop {
            match self.recv_event().await? {
                ZapRecv::Binary(payload) => return Ok(Some(payload)),
                ZapRecv::Pong => continue,
                ZapRecv::Closed => return Ok(None),
            }
        }
    }

    /// Cancel-safe: a partial frame, a partial message and an unsent `PONG`
    /// stay in `self` for the next call.
    pub async fn recv_event(&mut self) -> io::Result<ZapRecv> {
        self.flush_out().await?;
        loop {
            let Some((fin, opcode, payload)) = self.read_frame().await? else {
                if self.assembled.is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "zap_ws: stream ended inside a message",
                    ));
                }
                return Ok(ZapRecv::Closed);
            };
            match opcode {
                OP_PING => {
                    self.write_frame(OP_PONG, &payload).await?;
                }
                OP_PONG => {
                    if self.assembled.is_none() {
                        return Ok(ZapRecv::Pong);
                    }
                }
                OP_CLOSE => {
                    let _ = self.write_frame(OP_CLOSE, &[]).await;
                    return Ok(ZapRecv::Closed);
                }
                OP_BIN => {
                    if fin && self.assembled.is_none() {
                        return Ok(ZapRecv::Binary(payload));
                    }
                    let buf = self.assembled.get_or_insert_with(Vec::new);
                    if buf.len() + payload.len() > MAX_ZAP_FRAME {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "zap_ws: fragmented frame exceeds limit",
                        ));
                    }
                    buf.extend_from_slice(&payload);
                    if fin {
                        return Ok(ZapRecv::Binary(self.assembled.take().unwrap_or_default()));
                    }
                }
                OP_CONT => {
                    if let Some(buf) = self.assembled.as_mut() {
                        if buf.len() + payload.len() > MAX_ZAP_FRAME {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "zap_ws: fragmented frame exceeds limit",
                            ));
                        }
                        buf.extend_from_slice(&payload);
                        if fin {
                            return Ok(ZapRecv::Binary(self.assembled.take().unwrap_or_default()));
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
        self.write_buf.reserve(14 + len);
        self.write_buf.push(0x80 | (opcode & 0x0F));
        if len < 126 {
            self.write_buf.push(0x80 | (len as u8));
        } else if len <= 65535 {
            self.write_buf.push(0x80 | 126);
            self.write_buf
                .extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            self.write_buf.push(0x80 | 127);
            self.write_buf
                .extend_from_slice(&(len as u64).to_be_bytes());
        }
        self.write_buf.extend_from_slice(&mask);
        let payload_start = self.write_buf.len();
        self.write_buf.extend_from_slice(payload);
        xor_mask_in_place(&mut self.write_buf[payload_start..], mask);

        self.flush_out().await
    }

    /// Writes what is queued. Cancel-safe: `sent` records how far it got, so a
    /// dropped write is finished, not restarted or cut off.
    async fn flush_out(&mut self) -> io::Result<()> {
        if self.write_buf.is_empty() {
            return Ok(());
        }
        while self.sent < self.write_buf.len() {
            let n = self
                .io
                .get_mut()
                .write(&self.write_buf[self.sent..])
                .await?;
            if n == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            self.sent += n;
        }
        self.io.get_mut().flush().await?;
        self.write_buf.clear();
        self.write_buf.shrink_to(64 * 1024);
        self.sent = 0;
        Ok(())
    }

    async fn read_frame(&mut self) -> io::Result<Option<(bool, u8, Vec<u8>)>> {
        if !fill(&mut self.io, &mut self.rx, 2).await? {
            return Ok(None);
        }
        let fin = (self.rx[0] & 0x80) != 0;
        let opcode = self.rx[0] & 0x0F;
        let masked = (self.rx[1] & 0x80) != 0;
        let short = self.rx[1] & 0x7F;
        let ext = match short {
            126 => 2,
            127 => 8,
            _ => 0,
        };
        let head = 2 + ext + if masked { 4 } else { 0 };
        fill(&mut self.io, &mut self.rx, head).await?;
        let len = if ext == 0 {
            usize::from(short)
        } else {
            self.rx[2..2 + ext]
                .iter()
                .fold(0u64, |n, b| (n << 8) | u64::from(*b)) as usize
        };
        if len > MAX_ZAP_FRAME {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "zap_ws: frame exceeds limit",
            ));
        }
        fill(&mut self.io, &mut self.rx, head + len).await?;
        let mut payload = std::mem::take(&mut self.rx);
        if masked {
            let mut mask = [0u8; 4];
            mask.copy_from_slice(&payload[head - 4..head]);
            xor_mask_in_place(&mut payload[head..], mask);
        }
        payload.drain(..head);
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
#[path = "zap_ws_tests.rs"]
mod tests;

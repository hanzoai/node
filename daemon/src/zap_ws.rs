// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Zero-JSON native bidirectional ZAP transport (`ZapTransport`: Pure-PQ TLS 1.3 TCP
//! `:9999` / QUIC WebTransport ML-KEM-1024 primary → native binary `POST /v1/zap`
//! over HTTP/2 fallback, with explicit `ws://`/`wss://` binary WebSocket support) plus
//! compact little-endian binary ZAP wire codecs (`v1`) shared bit-for-bit with
//! `hanzoai/cloud` (`apps/network/zap.go` and `apps/workflow/zap.go`).
//!
//! ZERO `serde_json`, ZERO UTF-8 text scanning, ZERO base64 bloat, ZERO polling.

use crate::ha::zap::configure_low_latency_tcp;
use base64::Engine as _;
use ring::digest;
use ring::rand::{SecureRandom, SystemRandom};
use std::collections::VecDeque;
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

fn is_loopback_http_base(raw: &str) -> bool {
    let lower = raw.trim().to_ascii_lowercase();
    let Some(rest) = lower.strip_prefix("http://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    if let Some(after_bracket) = authority.strip_prefix('[') {
        let Some((host, tail)) = after_bracket.split_once(']') else {
            return false;
        };
        if !tail.is_empty() && !tail.starts_with(':') {
            return false;
        }
        return host == "::1";
    }
    let host = authority.split(':').next().unwrap_or("");
    matches!(host, "127.0.0.1" | "localhost")
}

/// Parses a Pure-PQ ZAP endpoint (`zap://`, `zap+pq://`, `zap+purepq://`) into
/// `(host, port)`, defaulting port-less endpoints to canonical `ZAP_DEFAULT_PORT` (`9999`).
pub fn pq_tcp_addr_for(api_base: &str) -> Option<(String, u16)> {
    let raw = api_base.trim();
    if raw.to_ascii_lowercase().contains(".svc.cluster.local") {
        return None;
    }
    let tail = strip_zap_scheme(raw)?;
    let authority = tail.split(['/', '?', '#']).next().unwrap_or("").trim();
    if authority.is_empty() {
        return None;
    }
    parse_host_port(authority, ZAP_DEFAULT_PORT).ok()
}

/// Derives the native HTTP/2 binary ZAP endpoint (`https://<host><path>`, or loopback
/// `http://<host><path>` for local tests) for `POST /v1/zap`. Rejects `.svc.cluster.local`,
/// plaintext ZAP downgrades, and non-loopback `http://` fail-closed.
pub fn http_zap_url_for(api_base: &str, path: &str) -> Result<String, String> {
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
        format!("https://{h}")
    } else if let Some(h) = base.strip_prefix("https://") {
        if h.is_empty() {
            return Err("empty https:// host".to_string());
        }
        format!("https://{h}")
    } else if is_loopback_http_base(base) {
        base.to_string()
    } else {
        return Err(format!("unsupported scheme for HTTP ZAP URL: {base}"));
    };
    if path.starts_with('/') {
        Ok(format!("{rest}{path}"))
    } else {
        Ok(format!("{rest}/{path}"))
    }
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
/// Bounded timeout for fast QUIC / direct `:9999` Pure-PQ TCP probes in `connect_auto`.
const FAST_CONNECT_TIMEOUT: Duration = Duration::from_millis(1500);

/// Decodes a `POST /v1/zap` response body containing either one or more raw `ZAP\0`
/// envelopes or `[u32 LE len][envelope]` length-prefixed frames.
pub fn decode_http_zap_frames(body: &[u8]) -> io::Result<Vec<Vec<u8>>> {
    if body.is_empty() {
        return Ok(Vec::new());
    }
    if body.starts_with(hanzo_zap::MAGIC) {
        let mut frames = Vec::new();
        let mut off = 0usize;
        while off < body.len() {
            let slice = &body[off..];
            if slice.len() >= hanzo_zap::HEADER && slice.starts_with(hanzo_zap::MAGIC) {
                let sz = u32::from_le_bytes([slice[12], slice[13], slice[14], slice[15]]) as usize;
                if sz >= hanzo_zap::HEADER && sz <= slice.len() {
                    frames.push(slice[..sz].to_vec());
                    off += sz;
                    continue;
                }
            }
            frames.push(slice.to_vec());
            break;
        }
        return Ok(frames);
    }
    let mut frames = Vec::new();
    let mut off = 0usize;
    while off < body.len() {
        if off + 4 > body.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "http_zap: truncated frame length prefix",
            ));
        }
        let n = u32::from_le_bytes([body[off], body[off + 1], body[off + 2], body[off + 3]])
            as usize;
        if n == 0 || n > MAX_ZAP_FRAME || off + 4 + n > body.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "http_zap: invalid frame length",
            ));
        }
        frames.push(body[off + 4..off + 4 + n].to_vec());
        off += 4 + n;
    }
    Ok(frames)
}

/// Framed binary ZAP stream (`[u32 LE len][envelope]`) over Pure-PQ TLS 1.3 (`ML-KEM-1024`) TCP.
pub struct ZapPqTcpStream {
    io: BufReader<Box<dyn AsyncStream>>,
    rx: Vec<u8>,
    write_buf: Vec<u8>,
}

/// Unified native binary ZAP transport:
/// - `PqTcp`: direct Pure-PQ TLS 1.3 (`ML-KEM-1024`) framed binary ZAP over TCP (`:9999`).
/// - `Quic`: native QUIC WebTransport (`ML-KEM-1024` / hybrid TLS 1.3) on `/v1/zap`.
/// - `HttpZap`: native binary ZAP over HTTP/2 (`POST {api_base}/v1/zap`,
///   `Content-Type: application/x-zap`), working cleanly through Cloudflare & Hanzo Edge
///   with zero `/v1/ws` WebSocket upgrade.
/// - `Ws`: raw binary ZAP over WebSocket when `ws://`/`wss://` (or loopback mock WS) is used.
pub enum ZapTransport {
    PqTcp(ZapPqTcpStream),
    Quic {
        _endpoint: wtransport::Endpoint<wtransport::endpoint::endpoint_side::Client>,
        _conn: wtransport::Connection,
        send: wtransport::SendStream,
        recv: wtransport::RecvStream,
        /// The frame being read, so far.
        rx: Vec<u8>,
        write_buf: Vec<u8>,
    },
    HttpZap {
        url: String,
        agent: ureq::Agent,
        auth_bearer: Option<String>,
        zap_ticket: Option<Vec<u8>>,
        pending_rx: VecDeque<Vec<u8>>,
        closed: bool,
    },
    Ws(ZapWsStream),
}

impl ZapTransport {
    /// Connects using canonical ZAP transport preference:
    /// 1. `zap://` (`zap+pq://`, `zap+purepq://`): direct Pure-PQ TLS 1.3 TCP on `:9999`
    ///    (or explicit port), then QUIC WebTransport `/v1/zap`, then strict TLS `POST /v1/zap`.
    /// 2. `https://`: QUIC WebTransport `https://zap.<apex>/v1/zap` (1.5s budget), then
    ///    immediately native `POST {api_base}/v1/zap` (`HttpZap`, zero `/v1/ws` upgrade).
    /// 3. Explicit `ws://`/`wss://` (or loopback `http://127.0.0.1` test harnesses): `ZapWsStream`.
    pub async fn connect_auto(api_base: &str) -> io::Result<Self> {
        let raw = api_base.trim();
        let lower = raw.to_ascii_lowercase();
        if lower.contains(".svc.cluster.local") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "fail-closed: .svc.cluster.local is forbidden ({raw}); use native Zero-Trust .zt over zap://"
                ),
            ));
        }
        if lower.starts_with("zap+plain://") || lower.starts_with("zap+insecure://") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "fail-closed: plaintext ZAP scheme is forbidden ({raw}); use zap:// (Pure-PQ strict ML-KEM-1024)"
                ),
            ));
        }

        if is_zap_scheme(raw) {
            if let Some((host, port)) = pq_tcp_addr_for(raw) {
                if let Ok(Ok(stream)) =
                    tokio::time::timeout(FAST_CONNECT_TIMEOUT, Self::connect_pq_tcp(&host, port))
                        .await
                {
                    return Ok(stream);
                }
            }
            if let Some(wt_url) = quic_url_for(raw, "/v1/zap") {
                if let Ok(Ok(stream)) =
                    tokio::time::timeout(FAST_CONNECT_TIMEOUT, Self::connect_quic(&wt_url, true))
                        .await
                {
                    return Ok(stream);
                }
            }
            let http_url = http_zap_url_for(raw, "/v1/zap")
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            return Self::connect_http_zap(&http_url, true);
        }

        if lower.starts_with("https://") {
            if let Some(wt_url) = quic_url_for(raw, "/v1/zap") {
                if let Ok(Ok(stream)) =
                    tokio::time::timeout(FAST_CONNECT_TIMEOUT, Self::connect_quic(&wt_url, false))
                        .await
                {
                    return Ok(stream);
                }
            }
            let http_url = http_zap_url_for(raw, "/v1/zap")
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            return Self::connect_http_zap(&http_url, false);
        }

        if lower.starts_with("ws://")
            || lower.starts_with("wss://")
            || is_loopback_http_base(raw)
        {
            let ws_url = ws_url_for(raw, "/v1/ws")
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            return Ok(Self::Ws(ZapWsStream::connect(&ws_url, false).await?));
        }

        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("fail-closed: unsupported ZAP transport URL: {raw}"),
        ))
    }

    /// Connects directly over Pure-PQ TLS 1.3 (`ML-KEM-1024`) framed binary ZAP TCP
    /// (`[u32 LE len][envelope]`), defaulting to canonical `:9999`.
    pub async fn connect_pq_tcp(host: &str, port: u16) -> io::Result<Self> {
        let cfg = pq_tls_client_config(true, None)?;
        Self::connect_pq_tcp_with_config(host, port, cfg).await
    }

    /// Connects directly over framed binary ZAP TCP using a caller-supplied TLS 1.3 config.
    pub async fn connect_pq_tcp_with_config(
        host: &str,
        port: u16,
        tls_cfg: Arc<rustls::ClientConfig>,
    ) -> io::Result<Self> {
        let tcp = TcpStream::connect((host, port)).await?;
        configure_low_latency_tcp(&tcp);
        let connector = TlsConnector::from(tls_cfg);
        let server_name = rustls_pki_types::ServerName::try_from(host.to_string())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        let tls = connector.connect(server_name, tcp).await?;
        Ok(Self::PqTcp(ZapPqTcpStream {
            io: BufReader::with_capacity(16 * 1024, Box::new(tls) as Box<dyn AsyncStream>),
            rx: Vec::new(),
            write_buf: Vec::with_capacity(4096),
        }))
    }

    /// Creates a native binary ZAP-over-HTTP/2 transport targeting `POST {url}`
    /// (`Content-Type: application/x-zap`).
    pub fn connect_http_zap(url: &str, strict: bool) -> io::Result<Self> {
        let trimmed = url.trim();
        if trimmed.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "http_zap: empty URL",
            ));
        }
        let tls_cfg = pq_tls_client_config(strict, None)?;
        let agent = ureq::AgentBuilder::new()
            .tls_config(tls_cfg)
            .max_idle_connections(8)
            .max_idle_connections_per_host(4)
            .timeout_connect(Duration::from_secs(10))
            .timeout(Duration::from_secs(20))
            .build();
        Ok(Self::HttpZap {
            url: trimmed.to_string(),
            agent,
            auth_bearer: None,
            zap_ticket: None,
            pending_rx: VecDeque::new(),
            closed: false,
        })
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

    pub fn is_http_zap(&self) -> bool {
        matches!(self, Self::HttpZap { .. })
    }

    pub fn is_pq_tcp(&self) -> bool {
        matches!(self, Self::PqTcp(_))
    }

    pub fn set_auth_bearer(&mut self, bearer: impl Into<String>) {
        if let Self::HttpZap {
            auth_bearer,
            zap_ticket,
            ..
        } = self
        {
            *auth_bearer = Some(bearer.into());
            *zap_ticket = None;
        }
    }

    pub fn set_zap_ticket(&mut self, ticket: Vec<u8>) {
        if let Self::HttpZap { zap_ticket, .. } = self {
            *zap_ticket = Some(ticket);
        }
    }

    pub async fn send_ping(&mut self, payload: &[u8]) -> io::Result<()> {
        match self {
            Self::PqTcp(_) | Self::Quic { .. } | Self::HttpZap { .. } => Ok(()),
            Self::Ws(ws) => ws.send_ping(payload).await,
        }
    }

    /// Cancel-safe: dropping the future loses no bytes; the next call resumes.
    pub async fn recv_event(&mut self) -> io::Result<ZapRecv> {
        match self {
            Self::PqTcp(_) | Self::Quic { .. } => match self.recv_binary().await? {
                Some(buf) => Ok(ZapRecv::Binary(buf)),
                None => Ok(ZapRecv::Closed),
            },
            Self::HttpZap {
                pending_rx, closed, ..
            } => {
                if let Some(buf) = pending_rx.pop_front() {
                    return Ok(ZapRecv::Binary(buf));
                }
                if *closed {
                    return Ok(ZapRecv::Closed);
                }
                std::future::pending().await
            }
            Self::Ws(ws) => ws.recv_event().await,
        }
    }

    pub async fn send_binary(&mut self, env: &[u8]) -> io::Result<()> {
        match self {
            Self::PqTcp(ZapPqTcpStream { io, write_buf, .. }) => {
                write_buf.clear();
                write_buf.reserve(4 + env.len());
                write_buf.extend_from_slice(&(env.len() as u32).to_le_bytes());
                write_buf.extend_from_slice(env);
                let res = async {
                    io.get_mut().write_all(write_buf).await?;
                    io.get_mut().flush().await
                }
                .await;
                if write_buf.capacity() > 64 * 1024 {
                    write_buf.clear();
                    write_buf.shrink_to(16 * 1024);
                }
                res
            }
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
            Self::HttpZap {
                url,
                agent,
                auth_bearer,
                zap_ticket,
                pending_rx,
                closed,
            } => {
                let mut req_method = 0u32;
                let mut req_promise = 0u32;
                let mut inline_bearer: Option<String> = None;
                let mut inline_ticket: Option<Vec<u8>> = None;
                if let Ok((method, promise, cap, _)) = hanzo_zap::router_request_parts(env) {
                    req_method = method;
                    req_promise = promise;
                    if !cap.is_empty() {
                        if is_session_ticket(cap) {
                            if method == METHOD_ZAP_AUTH {
                                *zap_ticket = Some(cap.to_vec());
                            } else {
                                inline_ticket = Some(cap.to_vec());
                            }
                        } else if let Ok(s) = std::str::from_utf8(cap) {
                            if method == METHOD_ZAP_AUTH {
                                *auth_bearer = Some(s.to_owned());
                                *zap_ticket = None;
                            } else {
                                inline_bearer = Some(s.to_owned());
                            }
                        }
                    }
                }
                let post_url = url.clone();
                let post_agent = agent.clone();
                let post_bearer = inline_bearer.or_else(|| auth_bearer.clone());
                let post_ticket = inline_ticket.or_else(|| zap_ticket.clone());
                let payload = env.to_vec();

                let (http_status, resp_bytes) = tokio::task::spawn_blocking(move || {
                    let mut req = post_agent
                        .post(&post_url)
                        .set("Content-Type", "application/x-zap");
                    if let Some(ref ticket) = post_ticket {
                        req = req.set(
                            "X-Zap-Ticket",
                            &base64::engine::general_purpose::STANDARD.encode(ticket),
                        );
                    }
                    if let Some(ref bearer) = post_bearer {
                        req = req.set("Authorization", &format!("Bearer {bearer}"));
                    }
                    match req.send_bytes(&payload) {
                        Ok(resp) => {
                            let status = resp.status();
                            let mut out = Vec::new();
                            let mut limited =
                                std::io::Read::take(resp.into_reader(), (MAX_ZAP_FRAME + 1) as u64);
                            let _ = std::io::Read::read_to_end(&mut limited, &mut out);
                            Ok((status, out))
                        }
                        Err(ureq::Error::Status(code, resp)) => {
                            let mut out = Vec::new();
                            let mut limited =
                                std::io::Read::take(resp.into_reader(), (MAX_ZAP_FRAME + 1) as u64);
                            let _ = std::io::Read::read_to_end(&mut limited, &mut out);
                            Ok((code, out))
                        }
                        Err(ureq::Error::Transport(e)) => Err(io::Error::new(
                            io::ErrorKind::ConnectionReset,
                            format!("http_zap transport error: {e}"),
                        )),
                    }
                })
                .await
                .map_err(|e| io::Error::other(format!("http_zap task failed: {e}")))??;

                if matches!(http_status, 500 | 502 | 503 | 504)
                    && !resp_bytes.starts_with(hanzo_zap::MAGIC)
                {
                    *closed = true;
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        format!("http_zap HTTP {http_status}"),
                    ));
                }

                if !resp_bytes.is_empty()
                    && (http_status == 200
                        || resp_bytes.starts_with(hanzo_zap::MAGIC))
                {
                    match decode_http_zap_frames(&resp_bytes) {
                        Ok(frames) if !frames.is_empty() => {
                            for frame in frames {
                                if req_method == METHOD_ZAP_TICKET {
                                    if let Ok((200, _, body)) =
                                        hanzo_zap::router_response_parts(&frame)
                                    {
                                        if is_session_ticket(body) {
                                            *zap_ticket = Some(body.to_vec());
                                        }
                                    }
                                }
                                pending_rx.push_back(frame);
                            }
                        }
                        _ => {
                            pending_rx.push_back(hanzo_zap::router_response(
                                u32::from(http_status),
                                req_promise,
                                &resp_bytes,
                            ));
                        }
                    }
                } else if http_status == 200 || http_status == 204 {
                    pending_rx.push_back(hanzo_zap::router_response(200, req_promise, &[]));
                } else {
                    pending_rx.push_back(hanzo_zap::router_response(
                        u32::from(http_status),
                        req_promise,
                        &resp_bytes,
                    ));
                }
                Ok(())
            }
            Self::Ws(ws) => ws.send_binary(env).await,
        }
    }

    /// Cancel-safe, as [`Self::recv_event`].
    pub async fn recv_binary(&mut self) -> io::Result<Option<Vec<u8>>> {
        match self {
            Self::PqTcp(ZapPqTcpStream { io, rx, .. }) => read_prefixed(io, rx).await,
            Self::Quic { recv, rx, .. } => read_prefixed(recv, rx).await,
            Self::HttpZap { pending_rx, .. } => Ok(pending_rx.pop_front()),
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

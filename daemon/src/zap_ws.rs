// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Native Rust bidirectional ZAP-over-WebSocket client (`zap_ws`).
//!
//! Speaks the exact binary ZAP RPC envelope format (`zaphttp::router_request` /
//! `router_response_parts` == Go `zap-proto.io/go/rpc`) over one persistent
//! full-duplex RFC 6455 binary WebSocket connection (`wss://` TLS 1.3 via
//! `tokio-rustls` + native root certs, or `ws://127.0.0.1` for local tests).
//!
//! Zero external crates beyond existing `tokio-rustls`, `ring`, `base64`, and
//! `zaphttp`. Automatically answers Ping frames with Pong and streams both
//! RPC replies and server-initiated ZAP pushes with ZERO polling timers.

use base64::Engine as _;
use ring::digest;
use ring::rand::{SecureRandom, SystemRandom};
use std::io;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_WS_FRAME: usize = 16 << 20;

const OP_CONT: u8 = 0x0;
const OP_TEXT: u8 = 0x1;
const OP_BIN: u8 = 0x2;
const OP_CLOSE: u8 = 0x8;
const OP_PING: u8 = 0x9;
const OP_PONG: u8 = 0xA;

/// Converts an HTTP(S) base URL + path into a WS(S) URL.
pub fn ws_url_for(api_base: &str, path: &str) -> Result<String, String> {
    let base = api_base.trim().trim_end_matches('/');
    let rest = if let Some(h) = base.strip_prefix("https://") {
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

trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}

/// Bidirectional binary ZAP stream over WebSocket.
pub struct ZapWsStream {
    io: Box<dyn AsyncStream>,
    rng: SystemRandom,
}

impl ZapWsStream {
    /// Connects to `ws://host[:port]/path` or `wss://host[:port]/path` and
    /// completes the RFC 6455 HTTP/1.1 Upgrade handshake.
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
        let _ = tcp.set_nodelay(true);

        let mut io_box: Box<dyn AsyncStream> = if tls {
            let roots = wtransport::tls::build_native_cert_store();
            let cfg = rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth();
            let connector = TlsConnector::from(Arc::new(cfg));
            let server_name = rustls_pki_types::ServerName::try_from(host.clone())
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
            let tls_stream = connector.connect(server_name, tcp).await?;
            Box::new(tls_stream)
        } else {
            Box::new(tcp)
        };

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

        // Read HTTP response header up to \r\n\r\n.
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

        // Verify Sec-WebSocket-Accept per RFC 6455 §4.1.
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

        Ok(Self { io: io_box, rng })
    }

    /// Sends one raw ZAP RPC binary envelope as a masked RFC 6455 binary frame.
    pub async fn send_binary(&mut self, payload: &[u8]) -> io::Result<()> {
        self.write_frame(OP_BIN, payload).await
    }

    /// Reads the next raw binary ZAP RPC envelope. Automatically answers Ping
    /// frames with Pong and reassembles fragmented frames. Returns `Ok(None)`
    /// cleanly on Close/EOF.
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
                    if buf.len() + payload.len() > MAX_WS_FRAME {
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
                        if buf.len() + payload.len() > MAX_WS_FRAME {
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
                OP_TEXT => {
                    // Ignore unexpected text frames on binary ZAP wire.
                }
                _ => {}
            }
        }
    }

    async fn write_frame(&mut self, opcode: u8, payload: &[u8]) -> io::Result<()> {
        let mut mask = [0u8; 4];
        self.rng
            .fill(&mut mask)
            .map_err(|_| io::Error::other("zap_ws: mask RNG failure"))?;

        let mut header = Vec::with_capacity(14);
        header.push(0x80 | (opcode & 0x0F));
        let len = payload.len();
        if len < 126 {
            header.push(0x80 | (len as u8));
        } else if len <= 65535 {
            header.push(0x80 | 126);
            header.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            header.push(0x80 | 127);
            header.extend_from_slice(&(len as u64).to_be_bytes());
        }
        header.extend_from_slice(&mask);

        let mut masked = payload.to_vec();
        for (i, byte) in masked.iter_mut().enumerate() {
            *byte ^= mask[i & 3];
        }

        self.io.write_all(&header).await?;
        self.io.write_all(&masked).await?;
        self.io.flush().await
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
        if len > MAX_WS_FRAME {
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
            for (i, byte) in payload.iter_mut().enumerate() {
                *byte ^= mask[i & 3];
            }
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
    fn ws_url_conversion_handles_http_and_https() {
        assert_eq!(
            ws_url_for("https://api.hanzo.ai", "/v1/network/zap/dev_1").unwrap(),
            "wss://api.hanzo.ai/v1/network/zap/dev_1"
        );
        assert_eq!(
            ws_url_for("http://127.0.0.1:8080/", "/v1/workflow/zap/w1").unwrap(),
            "ws://127.0.0.1:8080/v1/workflow/zap/w1"
        );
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

            // Read masked client ZAP request.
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
            assert_eq!(method, 0x0200);
            assert_eq!(promise, 1);
            assert_eq!(cap, b"tok");
            assert_eq!(body, b"attach");

            // Send Ping first (client must auto-reply Pong), then send ZAP push response.
            sock.write_all(&[0x80 | OP_PING, 2, b'h', b'i']).await.unwrap();
            let ack = router_response(200, 1, b"pushed-task");
            let mut out = vec![0x80 | OP_BIN, ack.len() as u8];
            out.extend_from_slice(&ack);
            sock.write_all(&out).await.unwrap();

            // Verify client answered with masked Pong.
            let mut ph = [0u8; 2];
            sock.read_exact(&mut ph).await.unwrap();
            assert_eq!(ph[0] & 0x0F, OP_PONG);
        });

        let mut client = ZapWsStream::connect(&format!("ws://{addr}/v1/network/zap/dev_1"))
            .await
            .unwrap();
        client
            .send_binary(&router_request(0x0200, 1, b"tok", b"attach"))
            .await
            .unwrap();
        let raw = client.recv_binary().await.unwrap().unwrap();
        let (status, promise, body) = router_response_parts(&raw).unwrap();
        assert_eq!((status, promise, body), (200, 1, &b"pushed-task"[..]));
        server.await.unwrap();
    }
}

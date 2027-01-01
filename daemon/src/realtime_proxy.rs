// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Full-duplex bidirectional RFC 6455 WebSocket upgrade proxy for `/v1/realtime`
//! and `/v1/voice` (plus `/v1/ai/{realtime,voice}` and `/v1/engine/{realtime,voice}`),
//! relaying directly to the live local `hanzo-engine` with `TCP_NODELAY`.

use crate::daemon::Daemon;
use crate::http::{local_origin, loopback_host, respond};
use crate::runtimes;
use crate::zap::Response;
use std::io;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const MAX_UPGRADE_HEAD: usize = 16 * 1024;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn header_has_token(headers: &[(String, String)], name: &str, token: &str) -> bool {
    headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case(name))
        .flat_map(|(_, v)| v.split(','))
        .any(|part| part.trim().eq_ignore_ascii_case(token))
}

fn extract_bearer(headers: &[(String, String)]) -> Option<&str> {
    let val = header(headers, "authorization")?.trim();
    let (scheme, rest) = val.split_once(' ')?;
    if scheme.eq_ignore_ascii_case("bearer") {
        let tok = rest.trim();
        if !tok.is_empty() {
            return Some(tok);
        }
    }
    None
}

/// Whether `path` (query stripped) is a realtime/voice WebSocket endpoint handled by `hanzo-engine`.
pub fn is_realtime_ws_path(path: &str) -> bool {
    matches!(
        path,
        "/v1/realtime"
            | "/v1/voice"
            | "/v1/ai/realtime"
            | "/v1/ai/voice"
            | "/v1/engine/realtime"
            | "/v1/engine/voice"
    )
}

/// Whether an HTTP request on `path` is a WebSocket upgrade targeting realtime or voice inference.
pub fn is_realtime_ws_upgrade(method: &str, path: &str, headers: &[(String, String)]) -> bool {
    method.eq_ignore_ascii_case("GET")
        && is_realtime_ws_path(path)
        && header_has_token(headers, "upgrade", "websocket")
        && header_has_token(headers, "connection", "upgrade")
}

/// Rewrite `/v1/ai/{realtime,voice}*` and `/v1/engine/{realtime,voice}*` to `/v1/{realtime,voice}*`,
/// preserving the full query string verbatim.
pub fn rewrite_realtime_target(target: &str) -> String {
    crate::engine::upstream(target)
}

/// Enforce the local-inference Host/Origin/loopback/bearer security gate for WebSocket upgrades:
/// - Browser `Origin`, when present, must satisfy `local_origin`.
/// - Loopback peers are exempt from bearer auth only when `Host` satisfies `loopback_host` and `Origin` passes.
/// - Non-loopback remote peers must present a verified bearer token (`daemon.who`).
async fn authorize_upgrade(
    peer_is_loopback: bool,
    headers: &[(String, String)],
    daemon: &Daemon,
) -> Result<(), (u16, String)> {
    if let Some(origin) = header(headers, "origin") {
        if !local_origin(origin) {
            return Err((403, "cross-origin websocket requests are refused".into()));
        }
    }
    let host_ok = header(headers, "host").is_some_and(loopback_host);
    if peer_is_loopback {
        if host_ok {
            return Ok(());
        }
        return Err((
            403,
            "non-loopback host refused for realtime websocket".into(),
        ));
    }
    let Some(token) = extract_bearer(headers) else {
        return Err((
            401,
            "a bearer token is required for remote realtime websocket".into(),
        ));
    };
    daemon.who(token).await.map(|_| ())
}

fn parse_status_code(head: &[u8]) -> u16 {
    std::str::from_utf8(head)
        .ok()
        .and_then(|s| s.lines().next())
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .unwrap_or(0)
}

fn build_upstream_upgrade_request(
    upstream_target: &str,
    port: u16,
    headers: &[(String, String)],
    upstream_auth: Option<&str>,
) -> Vec<u8> {
    let mut out = String::with_capacity(512);
    out.push_str(&format!(
        "GET {upstream_target} HTTP/1.1\r\n\
         Host: 127.0.0.1:{port}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n"
    ));
    if let Some(auth) = upstream_auth {
        if !auth.contains(['\r', '\n']) {
            out.push_str(&format!("Authorization: {auth}\r\n"));
        }
    }
    let mut has_ws_version = false;
    for (k, v) in headers {
        if k.contains(['\r', '\n']) || v.contains(['\r', '\n']) {
            continue;
        }
        if k.eq_ignore_ascii_case("sec-websocket-version") {
            has_ws_version = true;
        }
        if !matches!(
            k.to_ascii_lowercase().as_str(),
            "host"
                | "connection"
                | "upgrade"
                | "authorization"
                | "origin"
                | "content-length"
                | "transfer-encoding"
        ) {
            out.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    if !has_ws_version {
        out.push_str("Sec-WebSocket-Version: 13\r\n");
    }
    out.push_str("\r\n");
    out.into_bytes()
}

/// Upgrade an incoming `/v1/realtime` or `/v1/voice` WebSocket connection and relay
/// full-duplex binary + text frames to the live local `hanzo-engine` with `TCP_NODELAY`.
pub async fn proxy_upgrade(
    mut client: TcpStream,
    peer_is_loopback: bool,
    target: &str,
    headers: &[(String, String)],
    pipelined: &[u8],
    daemon: &Daemon,
) -> io::Result<()> {
    let origin = header(headers, "origin");

    if let Err((status, why)) = authorize_upgrade(peer_is_loopback, headers, daemon).await {
        return respond(&mut client, &Response::error(status, &why), origin).await;
    }

    let key_ok = header(headers, "sec-websocket-key")
        .is_some_and(|k| !k.trim().is_empty() && !k.contains(['\r', '\n']));
    if !key_ok {
        return respond(
            &mut client,
            &Response::error(400, "missing Sec-WebSocket-Key header"),
            origin,
        )
        .await;
    }

    let upstream_target = rewrite_realtime_target(target);
    if upstream_target.contains(['\r', '\n', ' ']) {
        return respond(
            &mut client,
            &Response::error(400, "invalid realtime websocket target"),
            origin,
        )
        .await;
    }

    if daemon.engine.port().is_none() {
        return respond(
            &mut client,
            &Response::error(503, "hanzo-engine is not running"),
            origin,
        )
        .await;
    }
    let Some((port, _flight)) = daemon.engine.serving() else {
        let mut resp = Response::error(503, "hanzo-engine is changing; retry shortly");
        resp.headers.push(("Retry-After".into(), "30".into()));
        return respond(&mut client, &resp, origin).await;
    };
    daemon.engine.touch();

    let _ = client.set_nodelay(true);
    let mut upstream = match TcpStream::connect(("127.0.0.1", port)).await {
        Ok(s) => s,
        Err(e) => {
            return respond(
                &mut client,
                &Response::error(503, &format!("hanzo-engine unreachable: {e}")),
                origin,
            )
            .await;
        }
    };
    let _ = upstream.set_nodelay(true);

    let auth = runtimes::upstream_auth_header("hanzo-engine");
    let req_bytes = build_upstream_upgrade_request(&upstream_target, port, headers, auth.as_deref());
    upstream.write_all(&req_bytes).await?;
    upstream.flush().await?;

    let mut resp_buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 2048];
    let head_end = match tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        loop {
            if let Some(pos) = resp_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                return Ok(Some(pos));
            }
            if resp_buf.len() >= MAX_UPGRADE_HEAD {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "upstream websocket handshake header too large",
                ));
            }
            let n = upstream.read(&mut chunk).await?;
            if n == 0 {
                return Ok(None);
            }
            resp_buf.extend_from_slice(&chunk[..n]);
        }
    })
    .await
    {
        Ok(Ok(end)) => end,
        Ok(Err(e)) => {
            return respond(&mut client, &Response::error(502, &e.to_string()), origin).await;
        }
        Err(_) => {
            return respond(
                &mut client,
                &Response::error(504, "hanzo-engine websocket handshake timed out"),
                origin,
            )
            .await;
        }
    };

    let Some(end) = head_end else {
        return respond(
            &mut client,
            &Response::error(502, "hanzo-engine closed connection before handshake"),
            origin,
        )
        .await;
    };

    let status = parse_status_code(&resp_buf[..end]);
    client.write_all(&resp_buf).await?;
    client.flush().await?;

    if status != 101 {
        let _ = tokio::io::copy(&mut upstream, &mut client).await;
        let _ = client.flush().await;
        return Ok(());
    }

    if !pipelined.is_empty() {
        upstream.write_all(pipelined).await?;
        upstream.flush().await?;
    }

    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    daemon.engine.touch();
    Ok(())
}

#[cfg(test)]
#[path = "realtime_proxy_tests.rs"]
mod tests;

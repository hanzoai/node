//! The loopback view on `127.0.0.1:3690`: the same routes for callers that
//! cannot speak ZAP. It is reachable by any local process and by a web page, so
//! it checks `Host` (against DNS rebinding) and `Origin` (against cross-site
//! requests) before anything else, and `daemon` demands a verified bearer on
//! non-inference routes.

use crate::daemon::{Daemon, Via};
use crate::runtimes;
use crate::table::Reply;
use crate::zap::{self, Request, Response};
use std::io;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const MAX_HEAD: usize = 64 * 1024;
const MAX_BODY: usize = 32 << 20;

const TRUSTED_HANZO_DOMAINS: &[&str] = &[
    "hanzo.app",
    "hanzo.dev",
    "hanzo.bot",
    "hanzo.team",
    "hanzo.ide",
    "hanzo.ai",
];

pub async fn serve(l: TcpListener, d: Arc<Daemon>) {
    loop {
        let (conn, peer) = match l.accept().await {
            Ok(v) => v,
            Err(e) => {
                crate::proc::rate_limited_eprintln(
                    "http.accept",
                    &format!("hanzod http accept error: {e}"),
                );
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                continue;
            }
        };
        if !peer.ip().is_loopback() {
            continue;
        }
        let d = d.clone();
        tokio::spawn(async move {
            let _ = connection(conn, d).await;
        });
    }
}

struct Head {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    /// Bytes read past the head.
    rest: Vec<u8>,
}

async fn read_head(c: &mut TcpStream) -> io::Result<Option<Head>> {
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 4096];
    let end = loop {
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break p;
        }
        if buf.len() > MAX_HEAD {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "head too large"));
        }
        let n = c.read(&mut chunk).await?;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let text = std::str::from_utf8(&buf[..end]).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "head"))?;
    let mut lines = text.split("\r\n");
    let mut first = lines.next().unwrap_or("").split(' ');
    let (method, target) = (first.next().unwrap_or("").to_string(), first.next().unwrap_or("").to_string());
    let headers = lines.filter_map(|l| l.split_once(':')).map(|(k, v)| (k.trim().to_string(), v.trim().to_string())).collect();
    Ok(Some(Head { method, target, headers, rest: buf[end + 4..].to_vec() }))
}

fn header<'a>(h: &'a [(String, String)], name: &str) -> Option<&'a str> {
    h.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
}

fn strip_optional_port(h: &str) -> Option<&str> {
    if h.is_empty() || h.contains(['/', '?', '#', '@', '\\']) || h.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace()) {
        return None;
    }
    if h.starts_with('[') {
        if let Some(close) = h.find(']') {
            let host = &h[..=close];
            let tail = &h[close + 1..];
            if tail.is_empty() || tail.strip_prefix(':').is_some_and(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit())) {
                return Some(host);
            }
            return None;
        }
        return None;
    }
    match h.rsplit_once(':') {
        Some((host, port)) if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) => Some(host),
        Some(_) => None,
        None => Some(h),
    }
}

/// A host that is this machine's loopback, with or without the port.
pub fn loopback_host(h: &str) -> bool {
    strip_optional_port(h).is_some_and(|host| matches!(host, "127.0.0.1" | "localhost" | "[::1]"))
}

fn is_trusted_hanzo_host(h: &str) -> bool {
    let Some(host) = strip_optional_port(h) else {
        return false;
    };
    let low = host.to_ascii_lowercase();
    TRUSTED_HANZO_DOMAINS
        .iter()
        .any(|d| low == *d || low.ends_with(&format!(".{d}")))
}

/// An origin that is a local page, one of the desktop/IDE webviews (`tauri://localhost`,
/// `vscode-webview://*`), or a trusted Hanzo surface (`hanzo.app`, `hanzo.dev`,
/// `hanzo.bot`, `hanzo.team`, `hanzo.ide`, `hanzo.ai`).
pub fn local_origin(o: &str) -> bool {
    if o.is_empty() || o.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace()) {
        return false;
    }
    if let Some(rest) = o.strip_prefix("vscode-webview://") {
        return !rest.is_empty() && !rest.contains(['/', '?', '#', '@', '\\']);
    }
    if let Some(rest) = o.strip_prefix("tauri://").or_else(|| o.strip_prefix("app://")).or_else(|| o.strip_prefix("capacitor://")) {
        return strip_optional_port(rest).is_some_and(|h| matches!(h, "127.0.0.1" | "localhost" | "[::1]" | "tauri.localhost"));
    }
    if let Some(rest) = o.strip_prefix("https://") {
        return strip_optional_port(rest).is_some_and(|h| matches!(h, "127.0.0.1" | "localhost" | "[::1]" | "tauri.localhost"))
            || is_trusted_hanzo_host(rest);
    }
    if let Some(rest) = o.strip_prefix("http://") {
        return strip_optional_port(rest).is_some_and(|h| matches!(h, "127.0.0.1" | "localhost" | "[::1]" | "tauri.localhost"));
    }
    false
}

fn status_line(s: u16) -> &'static str {
    match s {
        200 => "200 OK",
        201 => "201 Created",
        202 => "202 Accepted",
        204 => "204 No Content",
        400 => "400 Bad Request",
        401 => "401 Unauthorized",
        403 => "403 Forbidden",
        404 => "404 Not Found",
        405 => "405 Method Not Allowed",
        409 => "409 Conflict",
        421 => "421 Misdirected Request",
        502 => "502 Bad Gateway",
        503 => "503 Service Unavailable",
        _ => "500 Internal Server Error",
    }
}

async fn respond(c: &mut TcpStream, r: &Response, origin: Option<&str>) -> io::Result<()> {
    let mut out = format!("HTTP/1.1 {}\r\nConnection: close\r\nContent-Length: {}\r\n", status_line(r.status), r.body.len());
    let mut has_cors = false;
    let mut has_pna = false;
    let mut has_vary = false;
    for (k, v) in &r.headers {
        if k.eq_ignore_ascii_case("access-control-allow-origin") {
            has_cors = true;
        } else if k.eq_ignore_ascii_case("access-control-allow-private-network") {
            has_pna = true;
        } else if k.eq_ignore_ascii_case("vary") {
            has_vary = true;
        }
        if !k.eq_ignore_ascii_case("content-length") && !k.eq_ignore_ascii_case("connection") && !k.contains(['\r', '\n']) && !v.contains(['\r', '\n']) {
            out.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    if !has_cors {
        match origin {
            Some(o) if local_origin(o) => {
                out.push_str(&format!("Access-Control-Allow-Origin: {o}\r\nAccess-Control-Allow-Credentials: true\r\n"));
                if !has_vary {
                    out.push_str("Vary: Origin\r\n");
                }
            }
            _ => {
                out.push_str("Access-Control-Allow-Origin: *\r\n");
            }
        }
    }
    if !has_pna {
        out.push_str("Access-Control-Allow-Private-Network: true\r\n");
    }
    out.push_str("\r\n");
    c.write_all(out.as_bytes()).await?;
    c.write_all(&r.body).await?;
    c.flush().await
}

fn cors_preflight_for(origin: Option<&str>) -> Response {
    let mut headers = Vec::with_capacity(6);
    match origin {
        Some(o) if local_origin(o) => {
            headers.push(("Access-Control-Allow-Origin".into(), o.into()));
            headers.push(("Access-Control-Allow-Credentials".into(), "true".into()));
            headers.push(("Vary".into(), "Origin".into()));
        }
        _ => {
            headers.push(("Access-Control-Allow-Origin".into(), "*".into()));
        }
    }
    headers.push(("Access-Control-Allow-Methods".into(), "GET, POST, PUT, DELETE, OPTIONS".into()));
    headers.push((
        "Access-Control-Allow-Headers".into(),
        "Content-Type, Authorization, X-API-Key, Anthropic-Version, Anthropic-Beta, Accept, Cache-Control".into(),
    ));
    headers.push(("Access-Control-Allow-Private-Network".into(), "true".into()));
    headers.push(("Access-Control-Max-Age".into(), "86400".into()));
    Response { status: 204, headers, body: Vec::new() }
}

#[allow(dead_code)]
fn cors_preflight_response() -> Response {
    cors_preflight_for(None)
}

fn ensure_cors_in_response_head_for(head: &[u8], origin: Option<&str>) -> Vec<u8> {
    let text = String::from_utf8_lossy(head);
    let has_cors = text
        .lines()
        .skip(1)
        .any(|line| line.split_once(':').is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case("access-control-allow-origin")));
    if has_cors {
        let mut out = Vec::with_capacity(head.len() + 4);
        out.extend_from_slice(head);
        out.extend_from_slice(b"\r\n\r\n");
        out
    } else {
        let extra = match origin {
            Some(o) if local_origin(o) => format!(
                "\r\nAccess-Control-Allow-Origin: {o}\r\nAccess-Control-Allow-Credentials: true\r\nAccess-Control-Allow-Private-Network: true\r\nVary: Origin\r\n\r\n"
            ),
            _ => "\r\nAccess-Control-Allow-Origin: *\r\n\r\n".into(),
        };
        let mut out = Vec::with_capacity(head.len() + extra.len());
        out.extend_from_slice(head);
        out.extend_from_slice(extra.as_bytes());
        out
    }
}

#[allow(dead_code)]
fn ensure_cors_in_response_head(head: &[u8]) -> Vec<u8> {
    ensure_cors_in_response_head_for(head, None)
}

async fn connection(mut c: TcpStream, d: Arc<Daemon>) -> io::Result<()> {
    let Some(head) = read_head(&mut c).await? else { return Ok(()) };
    if !header(&head.headers, "host").is_some_and(loopback_host) {
        return respond(&mut c, &Response::error(421, "this daemon answers on loopback only"), None).await;
    }
    let origin = header(&head.headers, "origin").map(str::to_owned);
    if origin.as_deref().is_some_and(|o| !local_origin(o)) {
        return respond(&mut c, &Response::error(403, "cross-origin requests are refused"), None).await;
    }
    if head.method.eq_ignore_ascii_case("OPTIONS") {
        return respond(&mut c, &cors_preflight_for(origin.as_deref()), origin.as_deref()).await;
    }
    if header(&head.headers, "transfer-encoding").is_some() {
        return respond(&mut c, &Response::error(400, "send a Content-Length body"), origin.as_deref()).await;
    }
    let want: usize = header(&head.headers, "content-length").and_then(|v| v.parse().ok()).unwrap_or(0);
    if want > MAX_BODY {
        return respond(&mut c, &Response::error(400, "body too large"), origin.as_deref()).await;
    }

    // Read the request body (bounded by MAX_BODY) before routing or streaming proxy.
    let mut body = head.rest;
    while body.len() < want {
        let mut chunk = vec![0u8; (want - body.len()).min(64 * 1024)];
        let n = c.read(&mut chunk).await?;
        if n == 0 {
            return Ok(());
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(want);

    // Streamed inference endpoints (OpenAI chat/completions, completions, responses,
    // Anthropic /v1/messages, and their /v1/engine/* equivalents) are proxied byte-for-byte
    // so SSE streaming stays live with zero buffering.
    let path = head.target.split('?').next().unwrap_or("");
    if crate::engine::is_streamed_inference(&head.method, path) {
        let model_hint = crate::engine::extract_model_from_body(&body);
        return match d.engine.resolve_inference_target(model_hint.as_deref()).await {
            Ok((port, runtime)) => {
                let auth = runtimes::upstream_auth_header(&runtime);
                let out_body = if runtime == "hanzo-engine" {
                    d.engine.normalize_body_for_active(body)
                } else {
                    body
                };
                proxy(c, head.method, head.target, head.headers, out_body, port, auth.as_deref(), origin.as_deref()).await
            }
            Err(r) => respond(&mut c, &r, origin.as_deref()).await,
        };
    }

    let req = Request { method: head.method, target: head.target, headers: head.headers, body };
    let (reply, _busy) = d.handle(Via::Http, req).await;
    let r = match reply {
        Reply::Whole(r) => r,
        Reply::Frames(mut rx) => collect(&mut rx).await,
    };
    respond(&mut c, &r, origin.as_deref()).await
}

/// Gather a streamed ZAP-HTTP reply (head, data, end) into one response.
async fn collect(rx: &mut tokio::sync::mpsc::Receiver<Vec<u8>>) -> Response {
    let mut out = Response { status: 502, headers: vec![], body: vec![] };
    while let Some(f) = rx.recv().await {
        match zap::frame_type(&f) {
            Some(zap::FRAME_RESPONSE) => return zap::decode_response(&f).unwrap_or(out),
            Some(zap::FRAME_HEAD) => {
                if let Ok(h) = zap::decode_head(&f) {
                    out = h;
                }
            }
            Some(0x04) => {
                if let Ok(b) = zap::data_chunk(&f) {
                    out.body.extend_from_slice(b);
                }
            }
            Some(zap::FRAME_END) => break,
            _ => {}
        }
    }
    out
}

/// Forward the request to an upstream HTTP server and relay both directions.
/// `Connection: close` is forced so a second request on the socket cannot skip
/// the checks made on the first.
#[allow(clippy::too_many_arguments)]
async fn proxy(
    mut c: TcpStream,
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    port: u16,
    upstream_auth: Option<&str>,
    origin: Option<&str>,
) -> io::Result<()> {
    let mut up = TcpStream::connect(("127.0.0.1", port)).await?;
    let mut out = format!(
        "{method} {} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\nContent-Length: {}\r\n",
        crate::engine::upstream(&target),
        body.len()
    );
    if let Some(auth) = upstream_auth {
        if !auth.contains(['\r', '\n']) {
            out.push_str(&format!("Authorization: {auth}\r\n"));
        }
    }
    for (k, v) in &headers {
        if !matches!(
            k.to_ascii_lowercase().as_str(),
            "host" | "content-length" | "connection" | "authorization" | "origin"
        ) {
            out.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    out.push_str("\r\n");
    up.write_all(out.as_bytes()).await?;
    up.write_all(&body).await?;
    up.flush().await?;

    // Guarantee CORS headers on streamed SSE responses without duplicating when upstream already emits them.
    let mut head_buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(p) = head_buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break Some(p);
        }
        if head_buf.len() >= MAX_HEAD {
            break None;
        }
        let n = up.read(&mut chunk).await?;
        if n == 0 {
            break None;
        }
        head_buf.extend_from_slice(&chunk[..n]);
    };
    if let Some(end) = head_end {
        let rewritten = ensure_cors_in_response_head_for(&head_buf[..end], origin);
        c.write_all(&rewritten).await?;
        if end + 4 < head_buf.len() {
            c.write_all(&head_buf[end + 4..]).await?;
        }
        c.flush().await?;
    } else if !head_buf.is_empty() {
        c.write_all(&head_buf).await?;
        c.flush().await?;
    }
    tokio::io::copy(&mut up, &mut c).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_loopback_hosts_and_local_origins_pass() {
        assert!(loopback_host("127.0.0.1:3690"));
        assert!(loopback_host("localhost"));
        assert!(!loopback_host("evil.example:3690"));
        assert!(!loopback_host("127.0.0.1.evil.example"));

        // Localhost, Tauri, and VS Code webviews.
        assert!(local_origin("http://localhost:1420"));
        assert!(local_origin("http://127.0.0.1:3000"));
        assert!(local_origin("tauri://localhost"));
        assert!(local_origin("http://tauri.localhost"));
        assert!(local_origin("vscode-webview://1a2b3c4d5e"));

        // Trusted Hanzo surfaces.
        assert!(local_origin("https://hanzo.app"));
        assert!(local_origin("https://hanzo.dev"));
        assert!(local_origin("https://hanzo.bot"));
        assert!(local_origin("https://hanzo.team"));
        assert!(local_origin("https://hanzo.ide"));
        assert!(local_origin("https://chat.hanzo.app"));
        assert!(local_origin("https://cloud.hanzo.dev"));

        // Untrusted / spoofed origins must be refused.
        assert!(!local_origin("https://evil.example"));
        assert!(!local_origin("http://localhost.evil.example"));
        assert!(!local_origin("https://evil-hanzo.app"));
        assert!(!local_origin("https://hanzo.app.evil.example"));
        assert!(!local_origin("http://hanzo.app"));
        assert!(!local_origin("vscode-webview://"));
    }

    #[test]
    fn cors_injected_once_on_streamed_response_head() {
        let without = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream";
        let injected = ensure_cors_in_response_head(without);
        assert_eq!(
            String::from_utf8_lossy(&injected),
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nAccess-Control-Allow-Origin: *\r\n\r\n"
        );

        let with = b"HTTP/1.1 200 OK\r\naccess-control-allow-origin: *\r\nContent-Type: text/event-stream";
        let kept = ensure_cors_in_response_head(with);
        let text = String::from_utf8_lossy(&kept);
        assert_eq!(text.to_ascii_lowercase().matches("access-control-allow-origin").count(), 1);
    }

    #[test]
    fn cors_preflight_sets_wildcard_origin_and_methods() {
        let r = cors_preflight_response();
        assert_eq!(r.status, 204);
        assert!(r.headers.iter().any(|(k, v)| k == "Access-Control-Allow-Origin" && v == "*"));
        assert!(r.headers.iter().any(|(k, v)| k == "Access-Control-Allow-Methods" && v.contains("POST") && v.contains("DELETE") && v.contains("OPTIONS")));
        assert!(r.headers.iter().any(|(k, v)| k == "Access-Control-Allow-Private-Network" && v == "true"));

        let r_app = cors_preflight_for(Some("https://hanzo.app"));
        assert!(r_app.headers.iter().any(|(k, v)| k == "Access-Control-Allow-Origin" && v == "https://hanzo.app"));
        assert!(r_app.headers.iter().any(|(k, v)| k == "Access-Control-Allow-Credentials" && v == "true"));
    }
}

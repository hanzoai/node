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
        302 => "302 Found",
        304 => "304 Not Modified",
        400 => "400 Bad Request",
        401 => "401 Unauthorized",
        402 => "402 Payment Required",
        403 => "403 Forbidden",
        404 => "404 Not Found",
        405 => "405 Method Not Allowed",
        408 => "408 Request Timeout",
        409 => "409 Conflict",
        410 => "410 Gone",
        413 => "413 Payload Too Large",
        421 => "421 Misdirected Request",
        422 => "422 Unprocessable Entity",
        429 => "429 Too Many Requests",
        501 => "501 Not Implemented",
        502 => "502 Bad Gateway",
        503 => "503 Service Unavailable",
        504 => "504 Gateway Timeout",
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
        "Content-Type, Authorization, X-API-Key, Anthropic-Version, Anthropic-Beta, Accept, Cache-Control, Last-Event-ID, X-Hanzo-Guard, X-Hanzo-Guard-Mode, X-Hanzo-Approval-Token".into(),
    ));
    headers.push(("Access-Control-Allow-Private-Network".into(), "true".into()));
    headers.push(("Access-Control-Max-Age".into(), "86400".into()));
    Response { status: 204, headers, body: Vec::new() }
}

#[allow(dead_code)]
fn cors_preflight_response() -> Response {
    cors_preflight_for(None)
}

fn ensure_cors_and_extra_in_response_head(
    head: &[u8],
    origin: Option<&str>,
    extra_headers: &[(String, String)],
) -> Vec<u8> {
    let text = String::from_utf8_lossy(head);
    let has_cors = text
        .lines()
        .skip(1)
        .any(|line| line.split_once(':').is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case("access-control-allow-origin")));
    let mut out = Vec::with_capacity(head.len() + 256);
    out.extend_from_slice(head);
    for (k, v) in extra_headers {
        if !k.contains(['\r', '\n']) && !v.contains(['\r', '\n']) {
            out.extend_from_slice(format!("\r\n{k}: {v}").as_bytes());
        }
    }
    if !has_cors {
        match origin {
            Some(o) if local_origin(o) => out.extend_from_slice(
                format!(
                    "\r\nAccess-Control-Allow-Origin: {o}\r\nAccess-Control-Allow-Credentials: true\r\nAccess-Control-Allow-Private-Network: true\r\nVary: Origin"
                )
                .as_bytes(),
            ),
            _ => out.extend_from_slice(b"\r\nAccess-Control-Allow-Origin: *"),
        }
    }
    out.extend_from_slice(b"\r\n\r\n");
    out
}

fn ensure_cors_in_response_head_for(head: &[u8], origin: Option<&str>) -> Vec<u8> {
    ensure_cors_and_extra_in_response_head(head, origin, &[])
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

    let path = head.target.split('?').next().unwrap_or("");
    if head.method.eq_ignore_ascii_case("GET") && path == "/v1/events" {
        let last_event_id = header(&head.headers, "last-event-id")
            .and_then(|v| v.trim().parse::<u64>().ok());
        return serve_sse(c, d.events.clone(), origin.as_deref(), last_event_id).await;
    }
    if path == "/v1/decisions" || path.starts_with("/v1/decisions/") {
        let r = crate::kai_guard::proxy_decisions(&head.method, &head.target, &body).await;
        return respond(&mut c, &r, origin.as_deref()).await;
    }

    // Streamed inference endpoints (OpenAI chat/completions, completions, responses,
    // Anthropic /v1/messages, and their /v1/engine/* equivalents).
    if crate::engine::is_streamed_inference(&head.method, path) {
        if let Some(guard_ctx) = crate::kai_guard::detect_guard_request(&head.headers, &body) {
            let pre = match crate::kai_guard::evaluate_preflight(
                &guard_ctx.req_json,
                guard_ctx.mode,
                guard_ctx.client_policy.as_ref(),
                guard_ctx.approval_token.as_deref(),
            )
            .await
            {
                Ok(a) => a,
                Err(r) => return respond(&mut c, &r, origin.as_deref()).await,
            };
            if pre.should_block() {
                let denied =
                    crate::kai_guard::build_denied_completion_response(&guard_ctx.req_json, &pre);
                return respond(&mut c, &denied, origin.as_deref()).await;
            }
            let is_stream = guard_ctx
                .req_json
                .get("stream")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let rewritten =
                crate::kai_guard::rewrite_zen7_request_body(guard_ctx.req_json.clone(), &pre);
            let model_hint = crate::engine::extract_model_from_body(&rewritten);
            return match d.engine.resolve_inference_target(model_hint.as_deref()).await {
                Ok((port, runtime)) => {
                    let auth = runtimes::upstream_auth_header(&runtime);
                    let out_body = if runtime == "hanzo-engine" {
                        d.engine.normalize_body_for_active(rewritten)
                    } else {
                        rewritten
                    };
                    if is_stream {
                        let extra = pre.response_headers();
                        proxy(
                            c,
                            head.method,
                            head.target,
                            head.headers,
                            out_body,
                            port,
                            auth.as_deref(),
                            origin.as_deref(),
                            &extra,
                        )
                        .await
                    } else {
                        let r = proxy_guarded_json(
                            &head.method,
                            &head.target,
                            &head.headers,
                            &out_body,
                            port,
                            auth.as_deref(),
                            &guard_ctx,
                            &pre,
                        )
                        .await;
                        respond(&mut c, &r, origin.as_deref()).await
                    }
                }
                Err(r) => respond(&mut c, &r, origin.as_deref()).await,
            };
        }

        let model_hint = crate::engine::extract_model_from_body(&body);
        return match d.engine.resolve_inference_target(model_hint.as_deref()).await {
            Ok((port, runtime)) => {
                let auth = runtimes::upstream_auth_header(&runtime);
                let out_body = if runtime == "hanzo-engine" {
                    d.engine.normalize_body_for_active(body)
                } else {
                    body
                };
                proxy(c, head.method, head.target, head.headers, out_body, port, auth.as_deref(), origin.as_deref(), &[]).await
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

#[allow(clippy::too_many_arguments)]
async fn proxy_guarded_json(
    method: &str,
    target: &str,
    headers: &[(String, String)],
    body: &[u8],
    port: u16,
    upstream_auth: Option<&str>,
    guard_ctx: &crate::kai_guard::GuardContext,
    pre: &crate::kai_guard::Kai2Assessment,
) -> Response {
    let Ok(mut up) = TcpStream::connect(("127.0.0.1", port)).await else {
        return Response::error(502, "upstream inference engine unreachable");
    };
    let mut out = format!(
        "{method} {} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\nContent-Length: {}\r\n",
        crate::engine::upstream(target),
        body.len()
    );
    if let Some(auth) = upstream_auth {
        if !auth.contains(['\r', '\n']) {
            out.push_str(&format!("Authorization: {auth}\r\n"));
        }
    }
    for (k, v) in headers {
        if !matches!(
            k.to_ascii_lowercase().as_str(),
            "host" | "content-length" | "connection" | "authorization" | "origin" | "accept-encoding"
        ) {
            out.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    out.push_str("\r\n");
    if up.write_all(out.as_bytes()).await.is_err()
        || up.write_all(body).await.is_err()
        || up.flush().await.is_err()
    {
        return Response::error(502, "failed writing request to upstream engine");
    }
    let mut raw = Vec::with_capacity(4096);
    if up.read_to_end(&mut raw).await.is_err() {
        return Response::error(502, "failed reading response from upstream engine");
    }
    let Some(split) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Response::error(502, "malformed HTTP response from upstream engine");
    };
    let head_str = String::from_utf8_lossy(&raw[..split]);
    let status = head_str
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(502);
    let resp_body = &raw[split + 4..];

    let mut resp_headers = pre.response_headers();
    resp_headers.push(("Content-Type".into(), "application/json".into()));

    if status == 200 {
        if let Ok(mut resp_json) = serde_json::from_slice::<serde_json::Value>(resp_body) {
            let post = crate::kai_guard::evaluate_postflight(
                &resp_json,
                guard_ctx.mode,
                guard_ctx.client_policy.as_ref(),
                guard_ctx.approval_token.as_deref(),
            )
            .await;
            if let Some(ref post_a) = post {
                if post_a.should_block() {
                    return crate::kai_guard::build_denied_completion_response(
                        &guard_ctx.req_json,
                        post_a,
                    );
                }
            }
            if let Some(obj) = resp_json.as_object_mut() {
                if let Some(req_m) = guard_ctx.req_json.get("model").and_then(|v| v.as_str()) {
                    obj.insert("model".into(), serde_json::json!(req_m));
                }
                let mut guard_meta = serde_json::json!({ "pre": pre.to_json() });
                let mut nio_meta = serde_json::json!({
                    "verdict": pre.nio_verdict.as_str(),
                    "action": pre.nio_action,
                    "gate": pre.nio_gate_status(),
                    "authorized": pre.nio_blocked.is_none(),
                    "pre": pre.nio_to_json(),
                });
                if let Some(post_a) = post {
                    let final_verdict = pre.verdict.max(post_a.verdict);
                    resp_headers.retain(|(k, _)| {
                        !k.eq_ignore_ascii_case("x-hanzo-kai2-verdict")
                            && !k.eq_ignore_ascii_case("x-hanzo-nio-verdict")
                            && !k.eq_ignore_ascii_case("x-hanzo-nio-action")
                            && !k.eq_ignore_ascii_case("x-hanzo-nio-gate")
                    });
                    resp_headers.push(("X-Hanzo-Kai2-Verdict".into(), final_verdict.as_str().into()));
                    let gov = if post_a.nio_blocked.is_some()
                        || !post_a.tool_gates.is_empty()
                        || post_a.approval_used
                    {
                        &post_a
                    } else {
                        pre
                    };
                    resp_headers.push(("X-Hanzo-Nio-Verdict".into(), gov.nio_verdict.as_str().into()));
                    resp_headers.push(("X-Hanzo-Nio-Action".into(), gov.nio_action.clone()));
                    resp_headers.push(("X-Hanzo-Nio-Gate".into(), gov.nio_gate_status().into()));
                    guard_meta["post"] = post_a.to_json();
                    guard_meta["verdict"] = serde_json::json!(final_verdict.as_str());
                    nio_meta["post"] = post_a.nio_to_json();
                    nio_meta["verdict"] = serde_json::json!(gov.nio_verdict.as_str());
                    nio_meta["action"] = serde_json::json!(gov.nio_action);
                    nio_meta["gate"] = serde_json::json!(gov.nio_gate_status());
                    nio_meta["authorized"] =
                        serde_json::json!(pre.nio_blocked.is_none() && post_a.nio_blocked.is_none());
                    nio_meta["tool_gates"] = serde_json::json!(post_a.tool_gates);
                } else {
                    guard_meta["verdict"] = serde_json::json!(pre.verdict.as_str());
                }
                obj.insert("kai2_guard".into(), guard_meta);
                obj.insert("nio".into(), nio_meta);
            }
            if let Ok(encoded) = serde_json::to_vec(&resp_json) {
                return Response {
                    status: 200,
                    headers: resp_headers,
                    body: encoded,
                };
            }
        }
    }

    Response {
        status,
        headers: resp_headers,
        body: resp_body.to_vec(),
    }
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
    extra_resp_headers: &[(String, String)],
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
        let rewritten = ensure_cors_and_extra_in_response_head(&head_buf[..end], origin, extra_resp_headers);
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

/// Streams coalesced daemon state updates as Server-Sent Events (`GET /v1/events`).
///
/// Honors `Last-Event-ID` on reconnect, pushes `event: snapshot` only when state
/// materially changes, and emits lightweight `: keepalive\n\n` comments every 25s.
async fn serve_sse(
    mut c: TcpStream,
    bus: Arc<crate::events::StateBus>,
    origin: Option<&str>,
    last_event_id: Option<u64>,
) -> io::Result<()> {
    let mut head = String::from(
        "HTTP/1.1 200 OK\r\n\
         Content-Type: text/event-stream; charset=utf-8\r\n\
         Cache-Control: no-cache, no-store, must-revalidate\r\n\
         Connection: keep-alive\r\n\
         X-Accel-Buffering: no\r\n",
    );
    match origin {
        Some(o) if local_origin(o) => {
            head.push_str(&format!(
                "Access-Control-Allow-Origin: {o}\r\n\
                 Access-Control-Allow-Credentials: true\r\n\
                 Access-Control-Allow-Private-Network: true\r\n\
                 Vary: Origin\r\n"
            ));
        }
        _ => {
            head.push_str("Access-Control-Allow-Origin: *\r\nAccess-Control-Allow-Private-Network: true\r\n");
        }
    }
    head.push_str("\r\n");
    c.write_all(head.as_bytes()).await?;
    c.flush().await?;

    let (mut rx, _guard) = bus.subscribe();

    // Send initial snapshot immediately unless the client already holds this seq.
    {
        let snap = rx.borrow_and_update().clone();
        if last_event_id != Some(snap.seq) {
            let frame = snap.to_sse_frame();
            c.write_all(frame.as_bytes()).await?;
            c.flush().await?;
        }
    }

    let mut keepalive = tokio::time::interval(std::time::Duration::from_secs(25));
    keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    keepalive.tick().await; // consume immediate first tick

    loop {
        tokio::select! {
            changed = rx.changed() => {
                if changed.is_err() {
                    break;
                }
                let snap = rx.borrow_and_update().clone();
                let frame = snap.to_sse_frame();
                if c.write_all(frame.as_bytes()).await.is_err() || c.flush().await.is_err() {
                    break;
                }
            }
            _ = keepalive.tick() => {
                if c.write_all(b": keepalive\n\n").await.is_err() || c.flush().await.is_err() {
                    break;
                }
            }
        }
    }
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
    fn status_line_preserves_all_known_codes() {
        assert_eq!(status_line(200), "200 OK");
        assert_eq!(status_line(201), "201 Created");
        assert_eq!(status_line(202), "202 Accepted");
        assert_eq!(status_line(204), "204 No Content");
        assert_eq!(status_line(304), "304 Not Modified");
        assert_eq!(status_line(400), "400 Bad Request");
        assert_eq!(status_line(401), "401 Unauthorized");
        assert_eq!(status_line(403), "403 Forbidden");
        assert_eq!(status_line(404), "404 Not Found");
        assert_eq!(status_line(405), "405 Method Not Allowed");
        assert_eq!(status_line(408), "408 Request Timeout");
        assert_eq!(status_line(409), "409 Conflict");
        assert_eq!(status_line(410), "410 Gone");
        assert_eq!(status_line(413), "413 Payload Too Large");
        assert_eq!(status_line(421), "421 Misdirected Request");
        assert_eq!(status_line(422), "422 Unprocessable Entity");
        assert_eq!(status_line(429), "429 Too Many Requests");
        assert_eq!(status_line(501), "501 Not Implemented");
        assert_eq!(status_line(502), "502 Bad Gateway");
        assert_eq!(status_line(503), "503 Service Unavailable");
        assert_eq!(status_line(504), "504 Gateway Timeout");
        assert_eq!(status_line(599), "500 Internal Server Error");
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

    #[tokio::test]
    async fn loopback_http_serves_share_policy_and_harnesses_and_gates_writes() {
        use crate::app_services::AppServices;
        use crate::auth::Verifier;
        use crate::bot::Bot;
        use crate::cluster::ClusterCore;
        use crate::dev::Dev;
        use crate::engine::Engine;
        use crate::ledger::Ledger;
        use crate::mesh::{MeshConfig, MeshFabric};
        use crate::pins::Pins;
        use crate::research::Research;
        use crate::routes::{Hanzod, Iam};
        use crate::sync::SyncCore;
        use crate::table::{Subsystem, Table};
        use crate::tasks_worker::TasksWorker;
        use crate::team::Team;
        use std::sync::OnceLock;
        use tokio::sync::Notify;

        let dir = tempfile::tempdir().unwrap();
        let ledger = Arc::new(Ledger::open(dir.path().join("ledger")));
        let pins = Arc::new(Pins::load(&dir.path().join("pins.json")));
        let engine = Arc::new(Engine::new(pins));
        let idle = Arc::new(Notify::new());
        let dev_sub = Arc::new(Dev::with_notify(ledger.clone(), Some(engine.clone()), idle.clone()));
        let research_sub = Arc::new(Research::with_paths(
            dir.path().join("runs.sqlite"),
            dir.path().join("hanzod-share-policy.json"),
            ledger.clone(),
        ));
        let bot_sub = Arc::new(Bot::new(ledger.clone(), engine.clone()));
        let upstream = Arc::new(std::sync::Mutex::new(None));
        let team_sub = Arc::new(Team::new(ledger.clone(), upstream.clone()));
        let cluster_core = ClusterCore::new(ledger.clone(), upstream.clone());
        let tasks_worker = TasksWorker::new(
            dev_sub,
            research_sub.clone(),
            bot_sub,
            team_sub,
            engine.clone(),
            cluster_core,
            idle,
        );
        let mesh = MeshFabric::new(MeshConfig::from_env_and_disk(), ledger.clone());
        let sync = SyncCore::new(mesh.clone(), ledger.clone());
        let table_cell: Arc<OnceLock<Arc<Table>>> = Arc::new(OnceLock::new());
        let node: Arc<dyn Subsystem> = Arc::new(Hanzod {
            table: table_cell.clone(),
            upstream,
            ledger,
            tasks_worker,
            engine: Some(engine.clone()),
            mesh,
            sync,
            ha: None,
            research: research_sub.clone(),
        });
        let table = Arc::new(Table::new(vec![
            node,
            Arc::new(Iam) as Arc<dyn Subsystem>,
            research_sub,
        ]));
        let _ = table_cell.set(table.clone());
        let daemon = Arc::new(Daemon {
            table,
            verifier: Arc::new(Verifier::new("https://hanzo.ai".into())),
            engine,
            apps: Arc::new(AppServices::new()),
            events: crate::events::StateBus::detached(),
        });

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(serve(listener, daemon.clone()));

        async fn send(addr: std::net::SocketAddr, req_raw: &str) -> String {
            let mut s = TcpStream::connect(addr).await.unwrap();
            s.write_all(req_raw.as_bytes()).await.unwrap();
            let mut buf = Vec::new();
            s.read_to_end(&mut buf).await.unwrap();
            String::from_utf8(buf).unwrap()
        }

        // Canonical GET /v1/node and Wave-1 alias GET /v1/hanzod both return 200 status.
        for path in ["/v1/node", "/v1/hanzod"] {
            let raw = send(addr, &format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")).await;
            assert!(raw.starts_with("HTTP/1.1 200 OK\r\n"), "{path}: got {raw}");
            let body = raw.split_once("\r\n\r\n").unwrap().1;
            let doc: serde_json::Value = serde_json::from_str(body).unwrap();
            assert_eq!(doc["name"], "hanzod");
            assert_eq!(doc["share_policy"]["enabled"], false);
        }

        // Canonical read-only local probes succeed without bearer on loopback HTTP.
        let policy_raw = send(addr, "GET /v1/node/share-policy HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").await;
        assert!(policy_raw.starts_with("HTTP/1.1 200 OK\r\n"), "got {policy_raw}");
        let policy_body = policy_raw.split_once("\r\n\r\n").unwrap().1;
        let policy_json: serde_json::Value = serde_json::from_str(policy_body).unwrap();
        assert_eq!(policy_json["enabled"], false);
        assert_eq!(policy_json["tier"], "public");

        let harnesses_raw = send(addr, "GET /v1/research/harnesses HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").await;
        assert!(harnesses_raw.starts_with("HTTP/1.1 200 OK\r\n"), "got {harnesses_raw}");
        let harnesses_body = harnesses_raw.split_once("\r\n\r\n").unwrap().1;
        let harnesses_json: serde_json::Value = serde_json::from_str(harnesses_body).unwrap();
        assert_eq!(harnesses_json["orchestrator"]["id"], "hanzo-gen");
        assert!(harnesses_json["harnesses"].is_array());

        // Write/execution routes remain bearer-authenticated on loopback HTTP.
        let put_unauth = send(addr, "PUT /v1/node/share-policy HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\n\r\n{}").await;
        assert!(put_unauth.starts_with("HTTP/1.1 401 Unauthorized\r\n"), "got {put_unauth}");

        let post_unauth = send(addr, "POST /v1/research/bench HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\n\r\n{}").await;
        assert!(post_unauth.starts_with("HTTP/1.1 401 Unauthorized\r\n"), "got {post_unauth}");

        // Removed non-canonical /v1/{hanzod,node}/research/* routes return 404.
        for removed in [
            "/v1/hanzod/research/harnesses",
            "/v1/hanzod/research/bench",
            "/v1/node/research/harnesses",
            "/v1/node/research/bench",
        ] {
            let (reply, _) = daemon
                .handle(
                    Via::Socket,
                    Request {
                        method: "GET".into(),
                        target: removed.into(),
                        headers: vec![],
                        body: vec![],
                    },
                )
                .await;
            let Reply::Whole(resp) = reply else { panic!("expected whole reply for {removed}") };
            assert_eq!(resp.status, 404, "removed route {removed} must return 404");
        }

        srv.abort();
    }

    #[tokio::test]
    async fn loopback_http_and_unix_socket_end_to_end_auth_and_routes() {
        use crate::app_services::AppServices;
        use crate::auth::Verifier;
        use crate::bot::Bot;
        use crate::cluster::ClusterCore;
        use crate::daemon::test_oidc::MockOidc;
        use crate::dev::Dev;
        use crate::engine::Engine;
        use crate::ledger::Ledger;
        use crate::me;
        use crate::mesh::{MeshConfig, MeshFabric};
        use crate::pins::Pins;
        use crate::research::Research;
        use crate::routes::{Hanzod, Iam};
        use crate::sync::SyncCore;
        use crate::table::{Subsystem, Table};
        use crate::tasks_worker::TasksWorker;
        use crate::team::Team;
        use std::sync::OnceLock;
        use tokio::net::{UnixListener, UnixStream};
        use tokio::sync::Notify;

        struct ScopedEnv {
            key: &'static str,
            prev: Option<std::ffi::OsString>,
        }
        impl ScopedEnv {
            fn set(key: &'static str, val: &std::path::Path) -> Self {
                let prev = std::env::var_os(key);
                unsafe { std::env::set_var(key, val) };
                Self { key, prev }
            }
        }
        impl Drop for ScopedEnv {
            fn drop(&mut self) {
                match &self.prev {
                    Some(v) => unsafe { std::env::set_var(self.key, v) },
                    None => unsafe { std::env::remove_var(self.key) },
                }
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let mock_mcp = dir.path().join("mock-hanzo-mcp.sh");
        std::fs::write(
            &mock_mcp,
            r#"#!/bin/sh
OUT=""
DRY=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --out) OUT="$2"; shift 2 ;;
    --dry-run) DRY="$2"; shift 2 ;;
    *) shift ;;
  esac
done
printf '{"benchmark_id":"hanzo.mcp.ablation.1to19","pareto_winner":"T1","scrub_verified":true,"tiers":[]}\n' > "$OUT"
if [ -n "$DRY" ]; then
  printf '{"benchmark_id":"hanzo.mcp.ablation.1to19","report_sha256":"feedface"}\n' > "$DRY"
fi
echo "ok"
"#,
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&mock_mcp, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let _mcp_env = ScopedEnv::set("HANZO_MCP_BIN", &mock_mcp);

        let oidc = MockOidc::start().await;
        let ledger = Arc::new(Ledger::open(dir.path().join("ledger")));
        let pins = Arc::new(Pins::load(&dir.path().join("pins.json")));
        let engine = Arc::new(Engine::new(pins));
        let idle = Arc::new(Notify::new());
        let dev_sub = Arc::new(Dev::with_notify(ledger.clone(), Some(engine.clone()), idle.clone()));
        let research_sub = Arc::new(Research::with_paths(
            dir.path().join("runs.sqlite"),
            dir.path().join("hanzod-share-policy.json"),
            ledger.clone(),
        ));
        let bot_sub = Arc::new(Bot::new(ledger.clone(), engine.clone()));
        let upstream = Arc::new(std::sync::Mutex::new(None));
        let team_sub = Arc::new(Team::new(ledger.clone(), upstream.clone()));
        let cluster_core = ClusterCore::new(ledger.clone(), upstream.clone());
        let tasks_worker = TasksWorker::new(
            dev_sub,
            research_sub.clone(),
            bot_sub,
            team_sub,
            engine.clone(),
            cluster_core,
            idle,
        );
        let mesh = MeshFabric::new(MeshConfig::from_env_and_disk(), ledger.clone());
        let sync = SyncCore::new(mesh.clone(), ledger.clone());
        let table_cell: Arc<OnceLock<Arc<Table>>> = Arc::new(OnceLock::new());
        let node: Arc<dyn Subsystem> = Arc::new(Hanzod {
            table: table_cell.clone(),
            upstream,
            ledger,
            tasks_worker,
            engine: Some(engine.clone()),
            mesh,
            sync,
            ha: None,
            research: research_sub.clone(),
        });
        let table = Arc::new(Table::new(vec![
            node,
            Arc::new(Iam) as Arc<dyn Subsystem>,
            research_sub,
        ]));
        let _ = table_cell.set(table.clone());
        let daemon = Arc::new(Daemon {
            table,
            verifier: Arc::new(Verifier::new(oidc.origin.clone())),
            engine,
            apps: Arc::new(AppServices::new()),
            events: crate::events::StateBus::detached(),
        });

        // Start BOTH real loopback TCP HTTP server AND real Unix domain socket server.
        let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tcp_listener.local_addr().unwrap();
        let http_srv = tokio::spawn(serve(tcp_listener, daemon.clone()));

        let sock_path = dir.path().join("hanzod.zap.sock");
        let unix_listener = UnixListener::bind(&sock_path).unwrap();
        let sock_srv = tokio::spawn(crate::socket::serve(unix_listener, daemon.clone()));

        async fn http_send(addr: std::net::SocketAddr, req_raw: &str) -> (u16, String) {
            let mut s = TcpStream::connect(addr).await.unwrap();
            s.write_all(req_raw.as_bytes()).await.unwrap();
            let mut buf = Vec::new();
            s.read_to_end(&mut buf).await.unwrap();
            let raw = String::from_utf8(buf).unwrap();
            let status: u16 = raw
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|c| c.parse().ok())
                .unwrap_or(0);
            let body = raw.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap_or_default();
            (status, body)
        }

        async fn sock_call(sock_path: &std::path::Path, req: Request) -> Response {
            let mut s = UnixStream::connect(sock_path).await.unwrap();
            zap::write_frame(&mut s, &zap::encode_request(&req)).await.unwrap();
            let frame = zap::read_frame(&mut s).await.unwrap().expect("response frame");
            zap::decode_response(&frame).unwrap()
        }

        // 1. Open loopback probes work without bearer on HTTP and on Unix socket.
        for path in ["/v1/node", "/v1/node/share-policy", "/v1/research/harnesses", "/v1/hanzod", "/v1/hanzod/worker"] {
            let (st, _) = http_send(addr, &format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")).await;
            assert_eq!(st, 200, "HTTP GET {path}");
            let r = sock_call(
                &sock_path,
                Request { method: "GET".into(), target: path.into(), headers: vec![], body: vec![] },
            )
            .await;
            assert_eq!(r.status, 200, "Unix socket GET {path}");
        }

        // 2. Non-canonical /v1/{hanzod,node}/research/* -> 404 on real Unix socket, 401 on unauth HTTP.
        for retired in [
            "/v1/hanzod/research/harnesses",
            "/v1/hanzod/research/bench",
            "/v1/node/research/harnesses",
            "/v1/node/research/bench",
        ] {
            let r_sock = sock_call(
                &sock_path,
                Request { method: "GET".into(), target: retired.into(), headers: vec![], body: vec![] },
            )
            .await;
            assert_eq!(r_sock.status, 404, "socket {retired} must be 404");

            let (st_http, _) = http_send(addr, &format!("GET {retired} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")).await;
            assert_eq!(st_http, 401, "unauth HTTP {retired} must be 401");
        }

        // 3. PUT /v1/node/share-policy & POST /v1/research/bench:
        //    - HTTP without bearer -> 401
        //    - HTTP with wrong bearer -> 401
        //    - HTTP with valid bearer -> 200
        //    - Unix socket without bearer -> 200
        let policy_body = r#"{"enabled":true,"user_confirmed":true,"pools":["open-research"],"max_cpu_pct":50,"max_gpu_pct":50}"#;
        let bench_body = r#"{"tiers":"T1","dry_run":true}"#;
        let wrong_jwt = oidc.sign("wrong-org", "wrong-user");

        for (method, path, body) in [
            ("PUT", "/v1/node/share-policy", policy_body),
            ("POST", "/v1/research/bench", bench_body),
        ] {
            let (st_noauth, _) = http_send(
                addr,
                &format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\n\r\n{body}", body.len()),
            )
            .await;
            assert_eq!(st_noauth, 401, "{method} {path} without bearer");

            let (st_wrong, _) = http_send(
                addr,
                &format!(
                    "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {wrong_jwt}\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                ),
            )
            .await;
            assert_eq!(st_wrong, 401, "{method} {path} with wrong bearer");

            if let Some(active) = me::effective_identity() {
                let good_jwt = oidc.sign(&active.owner, &active.name);
                let (st_ok, resp_body) = http_send(
                    addr,
                    &format!(
                        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {good_jwt}\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    ),
                )
                .await;
                assert_eq!(st_ok, 200, "{method} {path} with valid bearer got {resp_body}");
            }

            let sock_r = sock_call(
                &sock_path,
                Request {
                    method: method.into(),
                    target: path.into(),
                    headers: vec![],
                    body: body.as_bytes().to_vec(),
                },
            )
            .await;
            assert_eq!(sock_r.status, 200, "Unix socket {method} {path}");
        }

        // Canonical /v1/node/upstream and Wave-1 /v1/hanzod/upstream preserved on Unix socket.
        for upstream_path in ["/v1/node/upstream", "/v1/hanzod/upstream"] {
            let up_set = sock_call(
                &sock_path,
                Request {
                    method: "PUT".into(),
                    target: upstream_path.into(),
                    headers: vec![],
                    body: br#"{"addr":"127.0.0.1:19999"}"#.to_vec(),
                },
            )
            .await;
            assert_eq!(up_set.status, 200);
            let up_del = sock_call(
                &sock_path,
                Request {
                    method: "DELETE".into(),
                    target: upstream_path.into(),
                    headers: vec![],
                    body: vec![],
                },
            )
            .await;
            assert_eq!(up_del.status, 200);
        }

        // 4. Canonical /v1/iam (+ Wave-1 /v1/identity alias) over Unix socket & HTTP.
        for path in ["/v1/iam", "/v1/iam/me", "/v1/identity"] {
            let r = sock_call(
                &sock_path,
                Request { method: "GET".into(), target: path.into(), headers: vec![], body: vec![] },
            )
            .await;
            assert!(matches!(r.status, 200 | 404), "socket GET {path} got {}", r.status);
        }
        for list_path in ["/v1/iam/list", "/v1/identity/list"] {
            let r = sock_call(
                &sock_path,
                Request { method: "GET".into(), target: list_path.into(), headers: vec![], body: vec![] },
            )
            .await;
            assert_eq!(r.status, 200, "socket GET {list_path}");
            let doc: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
            assert!(doc["identities"].is_array(), "socket GET {list_path} missing identities");
        }
        for tok_path in ["/v1/iam/token", "/v1/identity/token"] {
            let r = sock_call(
                &sock_path,
                Request { method: "GET".into(), target: tok_path.into(), headers: vec![], body: vec![] },
            )
            .await;
            assert!(matches!(r.status, 200 | 401 | 404), "socket GET {tok_path} got {}", r.status);

            let (st_noauth, _) = http_send(addr, &format!("GET {tok_path} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")).await;
            assert_eq!(st_noauth, 401, "unauth HTTP GET {tok_path}");
            if let Some(active) = me::effective_identity() {
                let good_jwt = oidc.sign(&active.owner, &active.name);
                let (st_forbidden, _) = http_send(
                    addr,
                    &format!("GET {tok_path} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {good_jwt}\r\n\r\n"),
                )
                .await;
                assert_eq!(st_forbidden, 403, "HTTP GET {tok_path} must be 403 socket-only");
            }
        }
        for iam_http in ["/v1/iam", "/v1/iam/list"] {
            let (st_noauth, _) = http_send(addr, &format!("GET {iam_http} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")).await;
            assert_eq!(st_noauth, 401, "unauth HTTP GET {iam_http}");
        }

        http_srv.abort();
        sock_srv.abort();
    }

    #[tokio::test]
    async fn loopback_http_enforces_host_origin_length_streaming_and_engine_proxy() {
        use crate::app_services::AppServices;
        use crate::auth::Verifier;
        use crate::engine::Engine;
        use crate::pins::Pins;
        use crate::table::{Fut, Subsystem, Table};

        // 1. Mock upstream HTTP server for streaming `proxy()` verification.
        let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_port = up_listener.local_addr().unwrap().port();
        let up_srv = tokio::spawn(async move {
            let (mut s, _) = up_listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let n = s.read(&mut buf).await.unwrap();
            let req_text = String::from_utf8_lossy(&buf[..n]).to_string();
            // Confirm proxy stripped Authorization and Origin headers.
            assert!(!req_text.to_ascii_lowercase().contains("authorization:"));
            assert!(!req_text.to_ascii_lowercase().contains("origin:"));
            let body = r#"{"proxied":true}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            s.write_all(resp.as_bytes()).await.unwrap();
        });

        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let proxy_srv = tokio::spawn(async move {
            let (c, _) = proxy_listener.accept().await.unwrap();
            proxy(
                c,
                "GET".into(),
                "/v1/ai/models".into(),
                vec![
                    ("Origin".into(), "http://localhost:1420".into()),
                    ("Authorization".into(), "Bearer secret".into()),
                ],
                vec![],
                up_port,
                None,
                Some("http://localhost:1420"),
                &[],
            )
            .await
            .unwrap();
        });

        {
            let mut s = TcpStream::connect(proxy_addr).await.unwrap();
            let mut buf = Vec::new();
            s.read_to_end(&mut buf).await.unwrap();
            let proxied = String::from_utf8(buf).unwrap();
            assert!(proxied.starts_with("HTTP/1.1 200 OK\r\n"), "got {proxied}");
            assert!(proxied.contains(r#"{"proxied":true}"#));
        }
        up_srv.await.unwrap();
        proxy_srv.await.unwrap();

        fn make_head_frame(status: u16) -> Vec<u8> {
            let mut f = zap::encode_response(&Response {
                status,
                headers: vec![("Content-Type".into(), "text/plain".into())],
                body: vec![],
            });
            f[6..8].copy_from_slice(&(zap::FRAME_HEAD << 8).to_le_bytes());
            f
        }

        fn make_data_frame(chunk: &[u8]) -> Vec<u8> {
            let mut f = Vec::with_capacity(zap::HEADER + 48 + chunk.len());
            f.extend_from_slice(zap::MAGIC);
            f.extend_from_slice(&1u16.to_le_bytes());
            f.extend_from_slice(&(0x04u16 << 8).to_le_bytes());
            f.extend_from_slice(&(zap::HEADER as u32).to_le_bytes());
            f.extend_from_slice(&0u32.to_le_bytes());
            f.resize(zap::HEADER + 48, 0);
            let start = f.len();
            f.extend_from_slice(chunk);
            let rel = (start - zap::HEADER) as u32;
            let len = chunk.len() as u32;
            f[zap::HEADER..zap::HEADER + 4].copy_from_slice(&rel.to_le_bytes());
            f[zap::HEADER + 4..zap::HEADER + 8].copy_from_slice(&len.to_le_bytes());
            let total = f.len() as u32;
            f[12..16].copy_from_slice(&total.to_le_bytes());
            f
        }

        fn make_end_frame() -> Vec<u8> {
            let mut f = Vec::with_capacity(zap::HEADER + 48);
            f.extend_from_slice(zap::MAGIC);
            f.extend_from_slice(&1u16.to_le_bytes());
            f.extend_from_slice(&(zap::FRAME_END << 8).to_le_bytes());
            f.extend_from_slice(&(zap::HEADER as u32).to_le_bytes());
            let total = (zap::HEADER + 48) as u32;
            f.extend_from_slice(&total.to_le_bytes());
            f.resize(zap::HEADER + 48, 0);
            f
        }

        struct StreamSub;
        impl Subsystem for StreamSub {
            fn name(&self) -> &'static str { "bot" }
            fn prefix(&self) -> &'static str { "/v1/bot" }
            fn resident(&self) -> bool { true }
            fn start(&self) -> Fut<'_, io::Result<()>> { Box::pin(async { Ok(()) }) }
            fn frame<'a>(&'a self, _: &'a str, req: Request) -> Fut<'a, io::Result<Reply>> {
                Box::pin(async move {
                    let (tx, rx) = tokio::sync::mpsc::channel(8);
                    if req.target.contains("whole") {
                        let _ = tx.send(zap::encode_response(&Response::json(201, &serde_json::json!({"mode":"whole"})))).await;
                    } else {
                        let _ = tx.send(make_head_frame(200)).await;
                        let _ = tx.send(make_data_frame(b"chunk1-")).await;
                        let _ = tx.send(make_data_frame(b"chunk2")).await;
                        let _ = tx.send(make_end_frame()).await;
                    }
                    Ok(Reply::Frames(rx))
                })
            }
            fn stop(&self) -> Fut<'_, ()> { Box::pin(async {}) }
        }

        let table = Arc::new(Table::new(vec![
            Arc::new(StreamSub) as Arc<dyn Subsystem>,
        ]));
        let daemon = Arc::new(Daemon {
            table,
            verifier: Arc::new(Verifier::new("https://hanzo.ai".into())),
            engine: Arc::new(Engine::new(Arc::new(Pins::of("{}", "{}")))),
            apps: Arc::new(AppServices::new()),
            events: crate::events::StateBus::detached(),
        });
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let srv = tokio::spawn(serve(l, daemon.clone()));

        async fn raw_send(addr: std::net::SocketAddr, req: &[u8]) -> String {
            let mut s = TcpStream::connect(addr).await.unwrap();
            s.write_all(req).await.unwrap();
            let mut buf = Vec::new();
            s.read_to_end(&mut buf).await.unwrap();
            String::from_utf8(buf).unwrap()
        }

        // Guardrails: bad Host -> 421, bad Origin -> 403, Transfer-Encoding -> 400, huge Content-Length -> 400
        assert!(raw_send(addr, b"GET /healthz HTTP/1.1\r\nHost: evil.example\r\n\r\n").await.starts_with("HTTP/1.1 421"));
        assert!(raw_send(addr, b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: https://evil.example\r\n\r\n").await.starts_with("HTTP/1.1 403"));
        assert!(raw_send(addr, b"POST /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n").await.starts_with("HTTP/1.1 400"));
        assert!(raw_send(addr, b"POST /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 99999999\r\n\r\n").await.starts_with("HTTP/1.1 400"));

        // Immediate EOF and oversized header (> 64 KiB) close cleanly without panicking.
        {
            let s = TcpStream::connect(addr).await.unwrap();
            drop(s);
        }
        {
            let mut s = TcpStream::connect(addr).await.unwrap();
            let big = vec![b'A'; MAX_HEAD + 1024];
            let _ = s.write_all(&big).await;
            let mut out = Vec::new();
            let _ = s.read_to_end(&mut out).await;
            assert!(out.is_empty());
        }

        // Split header + delayed body exercises the chunked body read loop.
        {
            let mut s = TcpStream::connect(addr).await.unwrap();
            s.write_all(b"POST /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 5\r\n\r\n").await.unwrap();
            s.flush().await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(15)).await;
            s.write_all(b"hello").await.unwrap();
            let mut buf = Vec::new();
            s.read_to_end(&mut buf).await.unwrap();
            assert!(String::from_utf8(buf).unwrap().starts_with("HTTP/1.1 200 OK\r\n"));
        }

        // Streamed Reply::Frames over real loopback HTTP exercises `collect()` for both chunked and whole frames.
        let streamed_chunks = raw_send(addr, b"GET /v1/bot/health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").await;
        assert!(streamed_chunks.starts_with("HTTP/1.1 200 OK\r\n"), "got {streamed_chunks}");
        assert!(streamed_chunks.ends_with("chunk1-chunk2"), "got {streamed_chunks}");

        let streamed_whole = raw_send(addr, b"GET /v1/bot/health?mode=whole HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").await;
        assert!(streamed_whole.starts_with("HTTP/1.1 201 Created\r\n"), "got {streamed_whole}");
        assert!(streamed_whole.contains(r#"{"mode":"whole"}"#));

        // GET /v1/events streams initial SSE snapshot and pushes live deltas with CORS for hanzo.app.
        {
            let mut sse = TcpStream::connect(addr).await.unwrap();
            sse.write_all(
                b"GET /v1/events HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: https://hanzo.app\r\nAccept: text/event-stream\r\n\r\n",
            )
            .await
            .unwrap();
            sse.flush().await.unwrap();

            let mut buf = vec![0u8; 4096];
            let n = tokio::time::timeout(std::time::Duration::from_secs(2), sse.read(&mut buf))
                .await
                .expect("initial SSE frame")
                .unwrap();
            let first = String::from_utf8_lossy(&buf[..n]).to_string();
            assert!(first.starts_with("HTTP/1.1 200 OK\r\n"), "got {first}");
            assert!(first.contains("Content-Type: text/event-stream"), "got {first}");
            assert!(first.contains("Access-Control-Allow-Origin: https://hanzo.app"), "got {first}");
            assert!(first.contains("event: snapshot\n"), "got {first}");

            // Publishing a real change pushes a second SSE frame immediately (zero polling).
            let mut next = (*daemon.events.snapshot()).clone();
            next.loaded.push(crate::events::LoadedModelInfo {
                id: "zen-7".into(),
                port: 36900,
                source: "engine".into(),
                managed: false,
            });
            assert!(daemon.events.publish_if_changed(next));

            let mut acc = String::new();
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
            while !acc.contains("\"zen-7\"") && tokio::time::Instant::now() < deadline {
                let mut chunk = vec![0u8; 4096];
                let got = tokio::time::timeout(
                    std::time::Duration::from_millis(500),
                    sse.read(&mut chunk),
                )
                .await
                .expect("delta SSE frame")
                .unwrap();
                if got == 0 {
                    break;
                }
                acc.push_str(&String::from_utf8_lossy(&chunk[..got]));
            }
            assert!(acc.contains("id: 2\nevent: snapshot\n"), "got {acc}");
            assert!(acc.contains("\"zen-7\""), "got {acc}");
        }

        srv.abort();
    }
}

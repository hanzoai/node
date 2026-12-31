// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Dedicated Pure-PQ mTLS 1.3 HTTPS lease-only listener (`0.0.0.0:9183`) for
//! non-`hostNetwork` cluster pods (`s3`, `git`, `edge`, `zt`).
//!
//! Security boundary:
//!   - Fail-closed Pure-PQ mTLS 1.3 (`MLKEM1024` + FIPS 204 `ML-DSA-65/87/44`),
//!     client certificate mandatory (`require_client_cert = true`).
//!   - Serves ONLY `/v1/ha/health`, `GET /v1/ha/leases`, `POST /v1/ha/leases/create`,
//!     and `POST /v1/ha/leases/cas` scoped strictly to `/hanzo/ha/*` keys.
//!   - Writes additionally require constant-time Bearer match against
//!     `HANZO_HA_LEASE_TOKEN_FILE` (fail-closed 401 when unset or mismatched).
//!   - Zero access to `/registry/*`, `/v1/lifecycle/*`, `/v1/tasks/*`, `/v1/ha/config/*`,
//!     `/v1/ha/grant`, or raw Kine `:2379`.

use crate::ha::backend::{BackendError, StorageBackend};
use crate::ha::lease_coordinator::HaWriterLease;
use crate::ha::quasar_zap::{
    build_pure_pq_server_acceptor, QuasarZapTlsConfig, CANONICAL_PQ_CRYPTO_SUITE, CANONICAL_PQ_KEM,
    CANONICAL_PQ_SIG,
};
use crate::ha::zap::configure_low_latency_tcp;
use crate::ha::state_ledger::{now_timestamp_ms, StateLedger, StateLedgerEntry};
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpSocket;
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;

const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 256 * 1024;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const IO_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone)]
pub struct LeaseTlsConfig {
    pub node_id: String,
    pub tls: QuasarZapTlsConfig,
    pub token_file: Option<PathBuf>,
}

pub struct LeaseTlsServerHandle {
    pub listen_addr: SocketAddr,
    pub pure_pq: bool,
    pub mtls: bool,
    active_connections: Arc<AtomicUsize>,
    shutdown: Arc<AtomicBool>,
    shutdown_notify: Arc<Notify>,
    accept_task: JoinHandle<()>,
}

impl LeaseTlsServerHandle {
    pub fn active_connections(&self) -> usize {
        self.active_connections.load(Ordering::Relaxed)
    }

    pub async fn stop(self) {
        self.shutdown.store(true, Ordering::Release);
        self.shutdown_notify.notify_waiters();
        let _ = tokio::time::timeout(Duration::from_secs(2), self.accept_task).await;
    }
}

pub struct LeaseTlsServer;

impl LeaseTlsServer {
    /// Starts the dedicated Pure-PQ mTLS 1.3 HTTPS lease-only listener.
    /// Always enforces `pure_pq = true` and `require_client_cert = true` (fail-closed).
    pub async fn serve(
        backend: Arc<dyn StorageBackend>,
        listen_addr: &str,
        cfg: LeaseTlsConfig,
    ) -> Result<LeaseTlsServerHandle, String> {
        let mut tls = cfg.tls.clone();
        tls.enabled = true;
        tls.require_client_cert = true;

        let acceptor = build_pure_pq_server_acceptor(&tls)
            .map_err(|e| format!("lease-tls: {e}"))?;

        let sock_addr: SocketAddr = listen_addr
            .parse()
            .map_err(|e| format!("lease-tls: invalid listen addr {listen_addr:?}: {e}"))?;
        let socket = if sock_addr.is_ipv4() {
            TcpSocket::new_v4()
        } else {
            TcpSocket::new_v6()
        }
        .map_err(|e| format!("lease-tls: socket: {e}"))?;
        let _ = socket.set_reuseaddr(true);
        socket
            .bind(sock_addr)
            .map_err(|e| format!("lease-tls: bind {sock_addr}: {e}"))?;
        let listener = socket
            .listen(256)
            .map_err(|e| format!("lease-tls: listen {sock_addr}: {e}"))?;
        let bound_addr = listener
            .local_addr()
            .map_err(|e| format!("lease-tls: local_addr: {e}"))?;

        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_notify = Arc::new(Notify::new());
        let active_connections = Arc::new(AtomicUsize::new(0));
        let state = Arc::new(ServerState {
            backend,
            node_id: cfg.node_id,
            token_file: cfg.token_file,
        });

        let accept_shutdown = Arc::clone(&shutdown);
        let accept_notify = Arc::clone(&shutdown_notify);
        let accept_active = Arc::clone(&active_connections);
        let accept_task = tokio::spawn(async move {
            loop {
                if accept_shutdown.load(Ordering::Acquire) {
                    return;
                }
                let accepted = tokio::select! {
                    _ = accept_notify.notified() => return,
                    res = listener.accept() => res,
                };
                let Ok((tcp, _peer)) = accepted else {
                    continue;
                };
                configure_low_latency_tcp(&tcp);
                let acceptor = acceptor.clone();
                let state = Arc::clone(&state);
                let active = Arc::clone(&accept_active);
                let conn_shutdown = Arc::clone(&accept_shutdown);
                tokio::spawn(async move {
                    active.fetch_add(1, Ordering::Relaxed);
                    handle_tls_conn(tcp, acceptor, state, conn_shutdown).await;
                    active.fetch_sub(1, Ordering::Relaxed);
                });
            }
        });

        Ok(LeaseTlsServerHandle {
            listen_addr: bound_addr,
            pure_pq: true,
            mtls: true,
            active_connections,
            shutdown,
            shutdown_notify,
            accept_task,
        })
    }
}

struct ServerState {
    backend: Arc<dyn StorageBackend>,
    node_id: String,
    token_file: Option<PathBuf>,
}

async fn handle_tls_conn(
    tcp: tokio::net::TcpStream,
    acceptor: TlsAcceptor,
    state: Arc<ServerState>,
    shutdown: Arc<AtomicBool>,
) {
    let Ok(Ok(mut tls)) = tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await
    else {
        return;
    };

    let mut buf = Vec::with_capacity(4096);
    loop {
        if shutdown.load(Ordering::Acquire) {
            break;
        }
        let Some(req) = read_http_request(&mut tls, &mut buf).await else {
            break;
        };
        let keep_alive = !req.connection_close;
        let (status, body) = dispatch(&state, &req).await;
        if write_http_response(&mut tls, status, &body, keep_alive)
            .await
            .is_err()
        {
            break;
        }
        if !keep_alive {
            break;
        }
    }
}

struct HttpRequest {
    method: String,
    target: String,
    bearer: Option<String>,
    body: Vec<u8>,
    connection_close: bool,
}

async fn read_http_request<S: AsyncRead + Unpin>(
    stream: &mut S,
    buf: &mut Vec<u8>,
) -> Option<HttpRequest> {
    let header_end = loop {
        if let Some(pos) = find_header_end(buf) {
            break pos;
        }
        if buf.len() >= MAX_HEADER_BYTES {
            return None;
        }
        let mut chunk = [0u8; 2048];
        let n = tokio::time::timeout(IO_TIMEOUT, stream.read(&mut chunk))
            .await
            .ok()?
            .ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    let header_bytes = &buf[..header_end];
    let header_str = std::str::from_utf8(header_bytes).ok()?;
    let mut lines = header_str.split("\r\n");
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let version = parts.next().unwrap_or("HTTP/1.1");

    let mut content_length: usize = 0;
    let mut bearer: Option<String> = None;
    let mut connection_close = version.eq_ignore_ascii_case("HTTP/1.0");

    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, val)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        let val = val.trim();
        if name.eq_ignore_ascii_case("content-length") {
            content_length = val.parse::<usize>().ok()?;
            if content_length > MAX_BODY_BYTES {
                return None;
            }
        } else if name.eq_ignore_ascii_case("authorization") {
            if let Some(tok) = val
                .strip_prefix("Bearer ")
                .or_else(|| val.strip_prefix("bearer "))
            {
                bearer = Some(tok.trim().to_string());
            }
        } else if name.eq_ignore_ascii_case("connection") {
            if val.eq_ignore_ascii_case("close") {
                connection_close = true;
            } else if val.eq_ignore_ascii_case("keep-alive") {
                connection_close = false;
            }
        }
    }

    let body_start = header_end + 4;
    let total_needed = body_start + content_length;
    while buf.len() < total_needed {
        let mut chunk = [0u8; 4096];
        let n = tokio::time::timeout(IO_TIMEOUT, stream.read(&mut chunk))
            .await
            .ok()?
            .ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    }

    let body = buf[body_start..total_needed].to_vec();
    buf.drain(..total_needed);

    Some(HttpRequest {
        method,
        target,
        bearer,
        body,
        connection_close,
    })
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

async fn write_http_response<S: AsyncWrite + Unpin>(
    stream: &mut S,
    status: u16,
    body: &Value,
    keep_alive: bool,
) -> std::io::Result<()> {
    let payload = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        503 => "Service Unavailable",
        _ => "Internal Server Error",
    };
    let conn = if keep_alive { "keep-alive" } else { "close" };
    let mut frame = Vec::with_capacity(128 + payload.len());
    use std::io::Write as _;
    let _ = write!(
        frame,
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: {conn}\r\n\r\n",
        payload.len()
    );
    frame.extend_from_slice(&payload);
    tokio::time::timeout(IO_TIMEOUT, stream.write_all(&frame))
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "write timeout"))??;
    tokio::time::timeout(IO_TIMEOUT, stream.flush())
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "flush timeout"))??;
    Ok(())
}

fn token_matches(token_file: Option<&Path>, bearer: Option<&str>) -> bool {
    let Some(path) = token_file else {
        return false;
    };
    let Some(got) = bearer.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    let Ok(expected_raw) = std::fs::read_to_string(path) else {
        return false;
    };
    let expected = expected_raw.trim().as_bytes();
    let got = got.as_bytes();
    if expected.is_empty() || expected.len() != got.len() {
        return false;
    }
    bool::from(expected.ct_eq(got))
}

fn validate_lease_key(key: &str) -> Result<(), (u16, Value)> {
    if !key.starts_with("/hanzo/ha/")
        || key.len() <= "/hanzo/ha/".len()
        || key.len() > 256
        || key.contains("..")
        || key
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err((
            400,
            json!({"error": "lease key must be a valid path under /hanzo/ha/"}),
        ));
    }
    Ok(())
}

fn parse_query_str(target: &str, name: &str) -> Option<String> {
    let query = target.split_once('?')?.1;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == name {
                return Some(percent_decode(v));
            }
        }
    }
    None
}

fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).ok();
            if let Some(b) = hex.and_then(|h| u8::from_str_radix(h, 16).ok()) {
                out.push(b);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn normalize_service_name(service_hint: Option<&str>, key: &str) -> String {
    if let Some(s) = service_hint.map(str::trim).filter(|s| !s.is_empty()) {
        let stripped = s
            .strip_prefix("data.")
            .or_else(|| s.strip_prefix("service."))
            .unwrap_or(s);
        return stripped.to_ascii_lowercase();
    }
    key.strip_prefix("/hanzo/ha/")
        .and_then(|rest| rest.split('/').next())
        .unwrap_or("unknown")
        .to_ascii_lowercase()
}

async fn maybe_record_transition(
    state: &ServerState,
    key: &str,
    service_hint: Option<&str>,
    prev: Option<&HaWriterLease>,
    next: &HaWriterLease,
    committed_rev: i64,
) {
    if key.ends_with("/state") || next.node.trim().is_empty() || next.epoch == 0 {
        return;
    }
    let action = match prev {
        None => "grant",
        Some(p) if next.epoch > p.epoch && next.node == p.node => "reacquire",
        Some(p) if next.epoch > p.epoch || next.node != p.node => "takeover",
        Some(_) => return,
    };
    let bstat = state.backend.role_status();
    let entry = StateLedgerEntry {
        timestamp_ms: now_timestamp_ms(),
        node_id: if bstat.node_id.is_empty() {
            state.node_id.clone()
        } else {
            bstat.node_id
        },
        service: normalize_service_name(service_hint, key),
        key: key.to_string(),
        action: action.to_string(),
        epoch: next.epoch,
        owner: next.node.clone(),
        addr: next.addr.clone(),
        quorum_term: bstat.term,
        quorum_revision: if committed_rev > 0 {
            committed_rev
        } else {
            bstat.current_revision
        },
        detail: "via ha/lease-tls".to_string(),
    };
    let _ = StateLedger::append(&state.backend, entry).await;
}

async fn dispatch(state: &ServerState, req: &HttpRequest) -> (u16, Value) {
    let path = req.target.split('?').next().unwrap_or(&req.target);
    match (req.method.as_str(), path) {
        ("GET", "/v1/ha/health") => {
            let bstat = state.backend.role_status();
            let ready = bstat.ready();
            (
                if ready { 200 } else { 503 },
                json!({
                    "ok": ready,
                    "listener": "lease-tls",
                    "writer_id": bstat.writer_id,
                    "last_sync_error": bstat.last_sync_error,
                    "sync_failures": bstat.sync_failures,
                    "pure_pq": true,
                    "mtls": true,
                    "crypto_suite": CANONICAL_PQ_CRYPTO_SUITE,
                    "kem": CANONICAL_PQ_KEM,
                    "sig": CANONICAL_PQ_SIG,
                    "node_id": if bstat.node_id.is_empty() { state.node_id.clone() } else { bstat.node_id },
                    "has_quorum": bstat.has_quorum,
                    "term": bstat.term,
                    "current_revision": bstat.current_revision,
                }),
            )
        }
        ("GET", "/v1/ha/leases") => handle_get(state, &req.target).await,
        ("POST", "/v1/ha/leases/create") => {
            if !token_matches(state.token_file.as_deref(), req.bearer.as_deref()) {
                return (401, json!({"error": "invalid or missing lease bearer token"}));
            }
            handle_create(state, &req.body).await
        }
        ("POST", "/v1/ha/leases/cas") => {
            if !token_matches(state.token_file.as_deref(), req.bearer.as_deref()) {
                return (401, json!({"error": "invalid or missing lease bearer token"}));
            }
            handle_cas(state, &req.body).await
        }
        _ => (404, json!({"error": "not found"})),
    }
}

async fn handle_get(state: &ServerState, target: &str) -> (u16, Value) {
    let Some(key) = parse_query_str(target, "key") else {
        return (400, json!({"error": "missing required query parameter 'key'"}));
    };
    if let Err(err) = validate_lease_key(&key) {
        return err;
    }
    match state.backend.get(&key, 0, false).await {
        Ok((_, None)) => (200, json!({"exists": false, "mod_rev": 0, "key": key})),
        Ok((_, Some(kv))) => {
            let value: Value = serde_json::from_slice(&kv.value).unwrap_or(Value::Null);
            (
                200,
                json!({
                    "exists": true,
                    "mod_rev": kv.mod_revision,
                    "key": key,
                    "value": value,
                }),
            )
        }
        Err(e) => (503, json!({"error": e.to_string()})),
    }
}

async fn handle_create(state: &ServerState, body: &[u8]) -> (u16, Value) {
    let Ok(req_json) = serde_json::from_slice::<Value>(body) else {
        return (400, json!({"error": "invalid JSON body"}));
    };
    let Some(key) = req_json.get("key").and_then(|v| v.as_str()) else {
        return (400, json!({"error": "body must include string 'key'"}));
    };
    if let Err(err) = validate_lease_key(key) {
        return err;
    }
    let Some(val) = req_json.get("value") else {
        return (400, json!({"error": "body must include 'value'"}));
    };
    let service_hint = req_json.get("service").and_then(|v| v.as_str());
    let Ok(encoded) = serde_json::to_vec(val) else {
        return (400, json!({"error": "failed to encode 'value'"}));
    };
    match state.backend.create(key, encoded, 0).await {
        Ok(new_rev) => {
            if let Ok(lease) = serde_json::from_value::<HaWriterLease>(val.clone()) {
                maybe_record_transition(state, key, service_hint, None, &lease, new_rev).await;
            }
            (
                200,
                json!({
                    "ok": true,
                    "exists": true,
                    "mod_rev": new_rev,
                    "key": key,
                    "value": val,
                }),
            )
        }
        Err(BackendError::KeyExists) => {
            let (exists, mod_rev, cur_val) = match state.backend.get(key, 0, false).await {
                Ok((_, Some(kv))) => (
                    true,
                    kv.mod_revision,
                    serde_json::from_slice::<Value>(&kv.value).unwrap_or(Value::Null),
                ),
                _ => (false, 0, Value::Null),
            };
            (
                409,
                json!({
                    "ok": false,
                    "exists": exists,
                    "mod_rev": mod_rev,
                    "key": key,
                    "value": cur_val,
                }),
            )
        }
        Err(e) => (503, json!({"error": e.to_string()})),
    }
}

async fn handle_cas(state: &ServerState, body: &[u8]) -> (u16, Value) {
    let Ok(req_json) = serde_json::from_slice::<Value>(body) else {
        return (400, json!({"error": "invalid JSON body"}));
    };
    let Some(key) = req_json.get("key").and_then(|v| v.as_str()) else {
        return (400, json!({"error": "body must include string 'key'"}));
    };
    if let Err(err) = validate_lease_key(key) {
        return err;
    }
    let Some(expected_mod_rev) = req_json.get("expected_mod_rev").and_then(|v| v.as_i64()) else {
        return (400, json!({"error": "body must include integer 'expected_mod_rev'"}));
    };
    let Some(val) = req_json.get("value") else {
        return (400, json!({"error": "body must include 'value'"}));
    };
    let service_hint = req_json.get("service").and_then(|v| v.as_str());
    let Ok(encoded) = serde_json::to_vec(val) else {
        return (400, json!({"error": "failed to encode 'value'"}));
    };

    let next_lease = serde_json::from_value::<HaWriterLease>(val.clone()).ok();
    let prev_lease = match state.backend.get(key, 0, false).await {
        Ok((_, Some(kv))) => {
            let parsed = serde_json::from_slice::<HaWriterLease>(&kv.value).ok();
            if let (Some(prev), Some(next)) = (&parsed, &next_lease) {
                if !key.ends_with("/state") && next.epoch < prev.epoch {
                    return (
                        409,
                        json!({
                            "ok": false,
                            "exists": true,
                            "mod_rev": kv.mod_revision,
                            "key": key,
                            "error": "stale or regressive epoch",
                            "value": serde_json::from_slice::<Value>(&kv.value).unwrap_or(Value::Null),
                        }),
                    );
                }
            }
            parsed
        }
        Ok((_, None)) => None,
        Err(e) => return (503, json!({"error": e.to_string()})),
    };

    match state.backend.update(key, encoded, expected_mod_rev, 0).await {
        Ok((new_rev, _, true)) => {
            if let Some(next) = &next_lease {
                maybe_record_transition(
                    state,
                    key,
                    service_hint,
                    prev_lease.as_ref(),
                    next,
                    new_rev,
                )
                .await;
            }
            (
                200,
                json!({
                    "ok": true,
                    "exists": true,
                    "mod_rev": new_rev,
                    "key": key,
                    "value": val,
                }),
            )
        }
        Ok((_, cur_opt, false)) => {
            let (exists, mod_rev, cur_val) = match cur_opt {
                Some(kv) => (
                    true,
                    kv.mod_revision,
                    serde_json::from_slice::<Value>(&kv.value).unwrap_or(Value::Null),
                ),
                None => (false, 0, Value::Null),
            };
            (
                409,
                json!({
                    "ok": false,
                    "exists": exists,
                    "mod_rev": mod_rev,
                    "key": key,
                    "value": cur_val,
                }),
            )
        }
        Err(e) => (503, json!({"error": e.to_string()})),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ha::cluster::{parse_quasar_dsn, QuasarBackend};
    use crate::ha::quasar_zap::tests::generate_ephemeral_pure_pq_pki;
    use crate::ha::quasar_zap::build_pure_pq_client_connector;
    use rustls::{NamedGroup, ProtocolVersion};
    use rustls_pki_types::ServerName;
    use tokio::net::TcpStream;

    async fn http_roundtrip<S: AsyncRead + AsyncWrite + Unpin>(
        stream: &mut S,
        method: &str,
        target: &str,
        bearer: Option<&str>,
        body: Option<&str>,
    ) -> (u16, Value) {
        let payload = body.unwrap_or("");
        let mut req = format!(
            "{method} {target} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n",
            payload.len()
        );
        if let Some(tok) = bearer {
            req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
        }
        req.push_str("\r\n");
        req.push_str(payload);
        stream.write_all(req.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();

        let mut raw = Vec::new();
        let header_end = loop {
            if let Some(pos) = find_header_end(&raw) {
                break pos;
            }
            let mut tmp = [0u8; 1024];
            let n = stream.read(&mut tmp).await.unwrap();
            assert!(n > 0, "unexpected EOF reading response headers");
            raw.extend_from_slice(&tmp[..n]);
        };
        let head = std::str::from_utf8(&raw[..header_end]).unwrap();
        let mut lines = head.split("\r\n");
        let status_line = lines.next().unwrap();
        let status: u16 = status_line.split_whitespace().nth(1).unwrap().parse().unwrap();
        let mut content_len: usize = 0;
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("content-length") {
                    content_len = v.trim().parse().unwrap();
                }
            }
        }
        let body_start = header_end + 4;
        while raw.len() < body_start + content_len {
            let mut tmp = [0u8; 1024];
            let n = stream.read(&mut tmp).await.unwrap();
            assert!(n > 0, "unexpected EOF reading response body");
            raw.extend_from_slice(&tmp[..n]);
        }
        let json_val: Value =
            serde_json::from_slice(&raw[body_start..body_start + content_len]).unwrap();
        (status, json_val)
    }

    #[tokio::test]
    async fn pure_pq_mtls_lease_tls_lifecycle_and_isolation() {
        let dir = tempfile::tempdir().unwrap();
        let tok_path = dir.path().join("ha-lease.token");
        std::fs::write(&tok_path, "test-pure-pq-lease-secret\n").unwrap();

        let dsn = format!("quasar://{}?node-id=test-0", dir.path().join("q").display());
        let qcfg = parse_quasar_dsn(&dsn).unwrap();
        let backend: Arc<dyn StorageBackend> = Arc::new(QuasarBackend::open(qcfg).await.unwrap());
        backend.start().await.unwrap();

        let pki = generate_ephemeral_pure_pq_pki("lease-tls");
        let srv_cfg = LeaseTlsConfig {
            node_id: "test-0".into(),
            tls: QuasarZapTlsConfig {
                enabled: true,
                require_client_cert: true,
                cert_pem: Some(pki.server_cert_pem.clone()),
                key_pem: Some(pki.server_key_pem.clone()),
                ca_pem: Some(pki.ca_cert_pem.clone()),
                ..Default::default()
            },
            token_file: Some(tok_path),
        };
        let handle = LeaseTlsServer::serve(Arc::clone(&backend), "127.0.0.1:0", srv_cfg)
            .await
            .expect("lease-tls serve");

        // 1. Client without mTLS client cert MUST fail handshake.
        let no_cert_tls = QuasarZapTlsConfig {
            enabled: true,
            require_client_cert: false,
            ca_pem: Some(pki.ca_cert_pem.clone()),
            ..Default::default()
        };
        let no_cert_conn = build_pure_pq_client_connector(&no_cert_tls).unwrap();
        let tcp_no_cert = TcpStream::connect(handle.listen_addr).await.unwrap();
        let mut bad_stream = no_cert_conn
            .connect(ServerName::try_from("localhost").unwrap(), tcp_no_cert)
            .await;
        if let Ok(ref mut s) = bad_stream {
            // TLS 1.3 delivers post-handshake CertificateRequired alert on first read.
            let _ = s.write_all(b"GET /v1/ha/health HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
            let mut probe = [0u8; 64];
            let res = s.read(&mut probe).await;
            assert!(res.is_err() || matches!(res, Ok(0)), "client without cert must be rejected");
        }

        // 2. Valid Pure-PQ mTLS 1.3 client (MLKEM1024 + ML-DSA-65).
        let cli_tls = QuasarZapTlsConfig {
            enabled: true,
            require_client_cert: true,
            cert_pem: Some(pki.client_cert_pem.clone()),
            key_pem: Some(pki.client_key_pem.clone()),
            ca_pem: Some(pki.ca_cert_pem.clone()),
            ..Default::default()
        };
        let connector = build_pure_pq_client_connector(&cli_tls).unwrap();
        let tcp = TcpStream::connect(handle.listen_addr).await.unwrap();
        let mut s = connector
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .expect("Pure-PQ mTLS handshake");
        let (_, conn) = s.get_ref();
        assert_eq!(conn.protocol_version(), Some(ProtocolVersion::TLSv1_3));
        assert_eq!(
            conn.negotiated_key_exchange_group().unwrap().name(),
            NamedGroup::MLKEM1024
        );

        // 3. Health & non-lease route isolation.
        let (st, j) = http_roundtrip(&mut s, "GET", "/v1/ha/health", None, None).await;
        assert_eq!(st, 200);
        assert_eq!(j["pure_pq"], json!(true));
        assert_eq!(j["mtls"], json!(true));
        assert_eq!(j["ok"], json!(true));
        assert_eq!(j["writer_id"], j["node_id"]);
        assert_eq!(j["sync_failures"], json!(0));

        for forbidden in ["/v1/lifecycle/status", "/v1/ha/config", "/v1/node", "/v1/tasks"] {
            let (st, _) = http_roundtrip(&mut s, "GET", forbidden, Some("test-pure-pq-lease-secret"), None).await;
            assert_eq!(st, 404, "route {forbidden} must not be exposed on lease-tls");
        }

        // 4. /registry/* key MUST be rejected.
        let (st, _) = http_roundtrip(
            &mut s,
            "GET",
            "/v1/ha/leases?key=%2Fregistry%2Fsecrets%2Fdefault%2Ffoo",
            None,
            None,
        )
        .await;
        assert_eq!(st, 400);

        // 5. Write without Bearer token MUST fail 401.
        let create_body = json!({
            "key": "/hanzo/ha/git/writer",
            "service": "git",
            "value": {
                "key": "/hanzo/ha/git/writer",
                "node": "dgx",
                "addr": "10.42.2.50:3030",
                "epoch": 1,
                "ttl_seconds": 30,
                "expires_at": "2099-01-01T00:00:00Z",
                "updated_at": "2026-12-23T00:00:00Z"
            }
        })
        .to_string();
        let (st, _) = http_roundtrip(&mut s, "POST", "/v1/ha/leases/create", None, Some(&create_body)).await;
        assert_eq!(st, 401);

        // 6. Create with valid Bearer token succeeds, duplicate returns 409.
        let (st, created) = http_roundtrip(
            &mut s,
            "POST",
            "/v1/ha/leases/create",
            Some("test-pure-pq-lease-secret"),
            Some(&create_body),
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(created["ok"], json!(true));
        let mod_rev = created["mod_rev"].as_i64().unwrap();
        assert!(mod_rev > 0);

        let (st, dup) = http_roundtrip(
            &mut s,
            "POST",
            "/v1/ha/leases/create",
            Some("test-pure-pq-lease-secret"),
            Some(&create_body),
        )
        .await;
        assert_eq!(st, 409);
        assert_eq!(dup["ok"], json!(false));

        // 7. GET returns created lease on the SAME keep-alive connection.
        let (st, got) = http_roundtrip(
            &mut s,
            "GET",
            "/v1/ha/leases?key=%2Fhanzo%2Fha%2Fgit%2Fwriter",
            None,
            None,
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(got["exists"], json!(true));
        assert_eq!(got["value"]["addr"], json!("10.42.2.50:3030"));

        // 8. CAS succeeds on matching mod_rev and rejects stale mod_rev with 409.
        let cas_body = json!({
            "key": "/hanzo/ha/git/writer",
            "service": "git",
            "expected_mod_rev": mod_rev,
            "value": {
                "key": "/hanzo/ha/git/writer",
                "node": "evo",
                "addr": "10.42.1.60:3030",
                "epoch": 2,
                "ttl_seconds": 30,
                "expires_at": "2099-01-01T00:01:00Z",
                "updated_at": "2026-12-23T00:00:30Z"
            }
        })
        .to_string();
        let (st, cas_ok) = http_roundtrip(
            &mut s,
            "POST",
            "/v1/ha/leases/cas",
            Some("test-pure-pq-lease-secret"),
            Some(&cas_body),
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(cas_ok["ok"], json!(true));
        assert_eq!(cas_ok["value"]["node"], json!("evo"));

        let (st, cas_stale) = http_roundtrip(
            &mut s,
            "POST",
            "/v1/ha/leases/cas",
            Some("test-pure-pq-lease-secret"),
            Some(&cas_body),
        )
        .await;
        assert_eq!(st, 409);
        assert_eq!(cas_stale["ok"], json!(false));

        handle.stop().await;
        backend.stop().await;
    }
}

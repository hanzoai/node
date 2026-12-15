//! The loopback view on `127.0.0.1:3690`: the same routes for callers that
//! cannot speak ZAP. It is reachable by any local process and by a web page, so
//! it checks `Host` (against DNS rebinding) and `Origin` (against cross-site
//! requests) before anything else, and `daemon` demands a verified bearer.

use crate::daemon::{Daemon, Via};
use crate::table::Reply;
use crate::zap::{self, Request, Response};
use std::io;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const MAX_HEAD: usize = 64 * 1024;
const MAX_BODY: usize = 32 << 20;

pub async fn serve(l: TcpListener, d: Arc<Daemon>) {
    loop {
        let Ok((conn, peer)) = l.accept().await else { continue };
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

/// A host that is this machine's loopback, with or without the port.
pub fn loopback_host(h: &str) -> bool {
    let host = h.rsplit_once(':').filter(|(_, p)| p.chars().all(|c| c.is_ascii_digit())).map(|(a, _)| a).unwrap_or(h);
    matches!(host, "127.0.0.1" | "localhost" | "[::1]")
}

/// An origin that is a local page or one of the apps' own webviews.
pub fn local_origin(o: &str) -> bool {
    let rest = o.strip_prefix("http://").or_else(|| o.strip_prefix("https://")).or_else(|| o.strip_prefix("tauri://"));
    rest.is_some_and(loopback_host)
}

fn status_line(s: u16) -> &'static str {
    match s {
        200 => "200 OK",
        201 => "201 Created",
        202 => "202 Accepted",
        204 => "204 No Content",
        304 => "304 Not Modified",
        400 => "400 Bad Request",
        401 => "401 Unauthorized",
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

async fn respond(c: &mut TcpStream, r: &Response) -> io::Result<()> {
    let mut out = format!("HTTP/1.1 {}\r\nConnection: close\r\nContent-Length: {}\r\n", status_line(r.status), r.body.len());
    for (k, v) in &r.headers {
        if !k.eq_ignore_ascii_case("content-length") && !k.eq_ignore_ascii_case("connection") && !k.contains(['\r', '\n']) && !v.contains(['\r', '\n']) {
            out.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    out.push_str("\r\n");
    c.write_all(out.as_bytes()).await?;
    c.write_all(&r.body).await?;
    c.flush().await
}

async fn connection(mut c: TcpStream, d: Arc<Daemon>) -> io::Result<()> {
    let Some(head) = read_head(&mut c).await? else { return Ok(()) };
    if !header(&head.headers, "host").is_some_and(loopback_host) {
        return respond(&mut c, &Response::error(421, "this daemon answers on loopback only")).await;
    }
    if header(&head.headers, "origin").is_some_and(|o| !local_origin(o)) {
        return respond(&mut c, &Response::error(403, "cross-origin requests are refused")).await;
    }
    if header(&head.headers, "transfer-encoding").is_some() {
        return respond(&mut c, &Response::error(400, "send a Content-Length body")).await;
    }
    let want: usize = header(&head.headers, "content-length").and_then(|v| v.parse().ok()).unwrap_or(0);
    if want > MAX_BODY {
        return respond(&mut c, &Response::error(400, "body too large")).await;
    }

    // A streamed upstream (the engine) is proxied byte for byte, once the same
    // checks have passed.
    let path = head.target.split('?').next().unwrap_or("");
    if crate::engine::proxied(path) {
        // The probe only admits the caller and starts the engine; the caller's own request is the
        // one proxied below, so the probe is a harmless GET, never a bodiless copy of a POST.
        let probe = Request { method: "GET".into(), target: "/v1/engine/health".into(), headers: vec![], body: vec![] };
        let (reply, busy) = d.handle(Via::Http, probe).await;
        // handle() has started the engine; route again for its port.
        let _hold = busy;
        if let Reply::Whole(r) = &reply {
            if r.status >= 400 && r.status != 404 {
                return respond(&mut c, r).await;
            }
        }
        if let Ok((sub, _b)) = d.table.route(path).await {
            if let Some(port) = sub.http_port() {
                return proxy(c, head, port).await;
            }
        }
        return match reply {
            Reply::Whole(r) => respond(&mut c, &r).await,
            Reply::Frames(_) => respond(&mut c, &Response::error(502, "no stream")).await,
        };
    }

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
    let req = Request { method: head.method, target: head.target, headers: head.headers, body };
    let (reply, _busy) = d.handle(Via::Http, req).await;
    let r = match reply {
        Reply::Whole(r) => r,
        Reply::Frames(mut rx) => collect(&mut rx).await,
    };
    respond(&mut c, &r).await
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
async fn proxy(mut c: TcpStream, head: Head, port: u16) -> io::Result<()> {
    let mut up = TcpStream::connect(("127.0.0.1", port)).await?;
    let mut out = format!("{} {} HTTP/1.1\r\nConnection: close\r\n", head.method, crate::engine::upstream(&head.target));
    for (k, v) in &head.headers {
        if !k.eq_ignore_ascii_case("connection") && !k.eq_ignore_ascii_case("authorization") && !k.eq_ignore_ascii_case("origin") {
            out.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    out.push_str("\r\n");
    up.write_all(out.as_bytes()).await?;
    up.write_all(&head.rest).await?;
    tokio::io::copy_bidirectional(&mut c, &mut up).await?;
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
        assert!(local_origin("http://localhost:1420"));
        assert!(local_origin("tauri://localhost"));
        assert!(!local_origin("https://evil.example"));
        assert!(!local_origin("http://localhost.evil.example"));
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

    #[tokio::test]
    async fn respond_writes_201_created_and_409_conflict_wire_lines() {
        for (code, want_prefix) in [(201u16, "HTTP/1.1 201 Created\r\n"), (409u16, "HTTP/1.1 409 Conflict\r\n")] {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let a = l.local_addr().unwrap();
            let srv = tokio::spawn(async move {
                let (mut s, _) = l.accept().await.unwrap();
                respond(&mut s, &Response::json(code, &serde_json::json!({ "ok": code < 400 }))).await.unwrap();
            });
            let mut client = TcpStream::connect(a).await.unwrap();
            let mut buf = Vec::new();
            client.read_to_end(&mut buf).await.unwrap();
            srv.await.unwrap();
            let raw = String::from_utf8(buf).unwrap();
            assert!(raw.starts_with(want_prefix), "got {raw:?}, want prefix {want_prefix:?}");
        }
    }

    #[tokio::test]
    async fn loopback_http_serves_share_policy_and_harnesses_and_gates_writes() {
        use crate::auth::Verifier;
        use crate::bot::Bot;
        use crate::cluster::ClusterCore;
        use crate::dev::Dev;
        use crate::engine::Engine;
        use crate::ledger::Ledger;
        use crate::pins::Pins;
        use crate::research::Research;
        use crate::routes::{Hanzod, Iam, Identity, Node};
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
            engine,
            cluster_core,
            idle,
        );
        let table_cell: Arc<OnceLock<Arc<Table>>> = Arc::new(OnceLock::new());
        let hanzod: Arc<dyn Subsystem> = Arc::new(Hanzod {
            table: table_cell.clone(),
            upstream,
            ledger,
            tasks_worker: tasks_worker.clone(),
            research: research_sub.clone(),
        });
        let node: Arc<dyn Subsystem> = Arc::new(Node {
            table: table_cell.clone(),
            tasks_worker,
            research: research_sub.clone(),
        });
        let table = Arc::new(Table::new(vec![
            hanzod,
            node,
            Arc::new(Iam) as Arc<dyn Subsystem>,
            Arc::new(Identity) as Arc<dyn Subsystem>,
            research_sub,
        ]));
        let _ = table_cell.set(table.clone());
        let daemon = Arc::new(Daemon {
            table,
            verifier: Arc::new(Verifier::new("https://hanzo.ai".into())),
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

        // Canonical GET /v1/node and pre-existing GET /v1/hanzod both return 200 status.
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

        // Removed non-canonical /v1/hanzod/{share-policy,research/*} routes are gone.
        for removed in [
            "/v1/hanzod/share-policy",
            "/v1/hanzod/research/harnesses",
            "/v1/hanzod/research/bench",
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
        use crate::auth::Verifier;
        use crate::bot::Bot;
        use crate::cluster::ClusterCore;
        use crate::daemon::test_oidc::MockOidc;
        use crate::dev::Dev;
        use crate::engine::Engine;
        use crate::ledger::Ledger;
        use crate::me;
        use crate::pins::Pins;
        use crate::research::Research;
        use crate::routes::{Hanzod, Iam, Identity, Node};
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
            engine,
            cluster_core,
            idle,
        );
        let table_cell: Arc<OnceLock<Arc<Table>>> = Arc::new(OnceLock::new());
        let hanzod: Arc<dyn Subsystem> = Arc::new(Hanzod {
            table: table_cell.clone(),
            upstream,
            ledger,
            tasks_worker: tasks_worker.clone(),
            research: research_sub.clone(),
        });
        let node: Arc<dyn Subsystem> = Arc::new(Node {
            table: table_cell.clone(),
            tasks_worker,
            research: research_sub.clone(),
        });
        let table = Arc::new(Table::new(vec![
            hanzod,
            node,
            Arc::new(Iam) as Arc<dyn Subsystem>,
            Arc::new(Identity) as Arc<dyn Subsystem>,
            research_sub,
        ]));
        let _ = table_cell.set(table.clone());
        let daemon = Arc::new(Daemon {
            table,
            verifier: Arc::new(Verifier::new(oidc.origin.clone())),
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

        // 2. Retired /v1/hanzod/{share-policy,research/*} -> 404 on real Unix socket, 401 on unauth HTTP.
        for retired in [
            "/v1/hanzod/share-policy",
            "/v1/hanzod/research/harnesses",
            "/v1/hanzod/research/bench",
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

            if let Some(active) = me::active() {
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

        // Legacy PUT/DELETE /v1/hanzod/upstream preserved on Unix socket.
        let up_set = sock_call(
            &sock_path,
            Request {
                method: "PUT".into(),
                target: "/v1/hanzod/upstream".into(),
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
                target: "/v1/hanzod/upstream".into(),
                headers: vec![],
                body: vec![],
            },
        )
        .await;
        assert_eq!(up_del.status, 200);

        // 4. Canonical /v1/iam (+ deprecated /v1/identity compat forwarder) over Unix socket & HTTP.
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
            if let Some(active) = me::active() {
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
        use crate::auth::Verifier;
        use crate::table::{Fut, Subsystem, Table};

        // 1. Mock upstream HTTP server for `/v1/engine` reverse-proxy testing.
        let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_port = up_listener.local_addr().unwrap().port();
        let up_srv = tokio::spawn(async move {
            let (mut s, _) = up_listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let n = s.read(&mut buf).await.unwrap();
            let req_text = String::from_utf8_lossy(&buf[..n]).to_string();
            // Confirm proxy stripped Authorization and Origin headers and rewrote path.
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

        struct MockEngine {
            port: Option<u16>,
            fail_probe: bool,
        }
        impl Subsystem for MockEngine {
            fn name(&self) -> &'static str { "engine" }
            fn prefix(&self) -> &'static str { "/v1/engine" }
            fn resident(&self) -> bool { true }
            fn http_port(&self) -> Option<u16> { self.port }
            fn start(&self) -> Fut<'_, io::Result<()>> { Box::pin(async { Ok(()) }) }
            fn frame<'a>(&'a self, _: &'a str, _: Request) -> Fut<'a, io::Result<Reply>> {
                let fail = self.fail_probe;
                Box::pin(async move {
                    if fail {
                        Ok(Reply::Whole(Response::error(503, "engine cold")))
                    } else {
                        Ok(Reply::Whole(Response::json(200, &serde_json::json!({ "ok": true }))))
                    }
                })
            }
            fn stop(&self) -> Fut<'_, ()> { Box::pin(async {}) }
        }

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
            Arc::new(MockEngine { port: Some(up_port), fail_probe: false }) as Arc<dyn Subsystem>,
            Arc::new(StreamSub) as Arc<dyn Subsystem>,
        ]));
        let daemon = Arc::new(Daemon {
            table,
            verifier: Arc::new(Verifier::new("https://hanzo.ai".into())),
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

        // Split header + delayed body exercises the chunked body read loop (lines 161-168).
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

        // Proxied `/v1/engine/v1/models` hits `proxy()` and returns upstream payload.
        let proxied = raw_send(
            addr,
            b"GET /v1/engine/v1/models HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://localhost:1420\r\nAuthorization: Bearer secret\r\n\r\n",
        )
        .await;
        assert!(proxied.starts_with("HTTP/1.1 200 OK\r\n"), "got {proxied}");
        assert!(proxied.contains(r#"{"proxied":true}"#));
        up_srv.await.unwrap();

        // Streamed Reply::Frames over real loopback HTTP exercises `collect()` for both chunked and whole frames.
        let streamed_chunks = raw_send(addr, b"GET /v1/bot/health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").await;
        assert!(streamed_chunks.starts_with("HTTP/1.1 200 OK\r\n"), "got {streamed_chunks}");
        assert!(streamed_chunks.ends_with("chunk1-chunk2"), "got {streamed_chunks}");

        let streamed_whole = raw_send(addr, b"GET /v1/bot/health?mode=whole HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").await;
        assert!(streamed_whole.starts_with("HTTP/1.1 201 Created\r\n"), "got {streamed_whole}");
        assert!(streamed_whole.contains(r#"{"mode":"whole"}"#));

        // Engine proxy fallback when engine probe returns 503.
        let table_err = Arc::new(Table::new(vec![
            Arc::new(MockEngine { port: None, fail_probe: true }) as Arc<dyn Subsystem>,
        ]));
        let d_err = Arc::new(Daemon {
            table: table_err,
            verifier: Arc::new(Verifier::new("https://hanzo.ai".into())),
        });
        let l2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = l2.local_addr().unwrap();
        let srv2 = tokio::spawn(serve(l2, d_err));
        let r503 = raw_send(addr2, b"GET /v1/engine/v1/models HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").await;
        assert!(r503.starts_with("HTTP/1.1 503"), "got {r503}");

        srv.abort();
        srv2.abort();
    }
}

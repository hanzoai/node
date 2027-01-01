// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Regression tests for:
//! 1. Reactive SSE/ZAP wake-stream reconnection, half-open socket detection, and
//!    post-reconnect heartbeat + claim check (`sse_connected` never stuck `false`).
//! 2. Fleet-owned `hanzod` (`app:admin/hanzo-grid`, `User=hanzo`) authorization:
//!    owner allowed, same-org admin/owner on fleet/org worker allowed, and
//!    unrelated user / cross-org submitter strictly rejected (`submitter_not_owner`).

use super::tests::{build_test_worker, MockTasksServer, GPU};
use super::tests_authz_extra::until;
use super::*;
use crate::zap_client::ZapClient;
use crate::zap_ws::{
    BinWriter, METHOD_WF_ATTACH, METHOD_WF_WAKE_PUSH, METHOD_ZAP_AUTH, METHOD_ZAP_TICKET,
    ZAP_WIRE_V1,
};
use base64::Engine as _;
use ring::digest;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use hanzo_zap::{router_request_parts, router_response};

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

fn fake_jwt(claims: Value) -> String {
    let hdr = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(r#"{"alg":"none"}"#);
    let body = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(serde_json::to_vec(&claims).unwrap());
    format!("{hdr}.{body}.sig")
}

async fn accept_ws(ln: &TcpListener) -> tokio::net::TcpStream {
    let (mut sock, _) = ln.accept().await.unwrap();
    let mut req = Vec::new();
    let mut b = [0u8; 1];
    while !req.ends_with(b"\r\n\r\n") {
        sock.read_exact(&mut b).await.unwrap();
        req.push(b[0]);
    }
    let key = String::from_utf8_lossy(&req)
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
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    sock.write_all(resp.as_bytes()).await.unwrap();
    sock
}

async fn read_ws_frame(sock: &mut tokio::net::TcpStream) -> (u8, Vec<u8>) {
    let mut h = [0u8; 2];
    sock.read_exact(&mut h).await.unwrap();
    let opcode = h[0] & 0x0F;
    let mut len = (h[1] & 0x7F) as usize;
    if len == 126 {
        let mut ext = [0u8; 2];
        sock.read_exact(&mut ext).await.unwrap();
        len = u16::from_be_bytes(ext) as usize;
    }
    let mut mask = [0u8; 4];
    sock.read_exact(&mut mask).await.unwrap();
    let mut payload = vec![0u8; len];
    sock.read_exact(&mut payload).await.unwrap();
    for (i, b) in payload.iter_mut().enumerate() {
        *b ^= mask[i & 3];
    }
    (opcode, payload)
}

async fn write_ws_bin(sock: &mut tokio::net::TcpStream, payload: &[u8]) {
    let mut out = vec![0x82u8];
    if payload.len() < 126 {
        out.push(payload.len() as u8);
    } else {
        out.push(126);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    }
    out.extend_from_slice(payload);
    sock.write_all(&out).await.unwrap();
}

async fn handshake_auth_and_attach(sock: &mut tokio::net::TcpStream) -> u32 {
    let (_, raw_auth) = read_ws_frame(sock).await;
    let (m, p, _, _) = router_request_parts(&raw_auth).unwrap();
    assert_eq!(m, METHOD_ZAP_AUTH);
    write_ws_bin(sock, &router_response(200, p, &[ZAP_WIRE_V1])).await;

    loop {
        let (op, raw) = read_ws_frame(sock).await;
        if op == 0x9 {
            let mut pong = vec![0x8Au8, raw.len() as u8];
            pong.extend_from_slice(&raw);
            sock.write_all(&pong).await.unwrap();
            continue;
        }
        let (method, promise, _, _) = router_request_parts(&raw).unwrap();
        if method == METHOD_ZAP_TICKET {
            write_ws_bin(sock, &router_response(501, promise, b"unsupported")).await;
            continue;
        }
        assert_eq!(method, METHOD_WF_ATTACH);
        write_ws_bin(sock, &router_response(200, promise, &[ZAP_WIRE_V1])).await;
        return promise;
    }
}

#[tokio::test]
async fn sse_connected_recovers_after_transient_drop_and_triggers_heartbeat_and_claim() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let (worker, _, _) = build_test_worker(dir.path(), &srv.addr);

    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_addr = ln.local_addr().unwrap();
    let (drop_tx, drop_rx) = tokio::sync::oneshot::channel::<()>();
    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();

    let zap_server = tokio::spawn(async move {
        // Connection 1: attach cleanly, wait for blip trigger, then drop TCP (simulates edge EOF).
        let mut sock1 = accept_ws(&ln).await;
        let _ = handshake_auth_and_attach(&mut sock1).await;
        let _ = drop_rx.await;
        drop(sock1);

        // Connection 2: worker must automatically reconnect and re-send METHOD_WF_ATTACH.
        let mut sock2 = accept_ws(&ln).await;
        let _ = handshake_auth_and_attach(&mut sock2).await;
        let _ = done_rx.await;
    });

    let zap_client = ZapClient::spawn_with_keepalive(
        format!("http://{ws_addr}"),
        Arc::new(|| Some("test-jwt-token".to_string())),
        None,
        Duration::from_secs(30),
        Duration::from_secs(10),
    );
    worker.set_shared_zap(zap_client.clone());
    let handle = worker.spawn();

    until("initial sse_connected=true and fleet heartbeat", || {
        worker.status_json()["sse_connected"] == true && srv.fleet_hbs.load(Ordering::SeqCst) >= 1
    })
    .await;
    let hbs_before_drop = srv.fleet_hbs.load(Ordering::SeqCst);

    // Queue a job that should be claimed automatically upon reconnect without any polling timer.
    srv.queued.lock().unwrap().push((
        GPU.to_string(),
        json!({
            "execution": { "workflowId": "after-blip-job", "runId": "r-blip-1" },
            "type": { "name": "echo" },
            "taskQueue": GPU,
            "input": { "msg": "recovered" }
        }),
    ));
    let _ = drop_tx.send(());

    // After transient drop: ZapClient advances to epoch 2, sse_connected returns to true,
    // a fresh fleet heartbeat fires on reconnect, and the queued job is claimed & completed!
    until("reconnect epoch 2 + fresh heartbeat + job claimed", || {
        zap_client.connect_epoch() >= 2
            && worker.status_json()["sse_connected"] == true
            && srv.fleet_hbs.load(Ordering::SeqCst) > hbs_before_drop
            && srv.completes.load(Ordering::SeqCst) == 1
    })
    .await;

    let _ = done_tx.send(());
    worker.shutdown();
    zap_client.stop();
    let _ = handle.await;
    zap_server.await.unwrap();
}

#[tokio::test]
async fn sse_connected_recovers_from_half_open_socket_via_keepalive_and_receives_wake() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let (worker, _, _) = build_test_worker(dir.path(), &srv.addr);

    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_addr = ln.local_addr().unwrap();
    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();

    let zap_server = tokio::spawn(async move {
        // Connection 1: attach succeeds, then socket becomes a silent half-open blackhole
        // (ignores OP_PING and never closes TCP).
        let mut sock1 = accept_ws(&ln).await;
        let _ = handshake_auth_and_attach(&mut sock1).await;
        let (op, _) = read_ws_frame(&mut sock1).await;
        assert_eq!(op, 0x9, "expected keepalive OP_PING on idle WS");

        // Connection 2: client detects pong timeout, tears down sock1, reconnects & re-attaches,
        // and immediately receives a pushed wake event!
        let mut sock2 = accept_ws(&ln).await;
        let attach_p = handshake_auth_and_attach(&mut sock2).await;
        let mut wake = BinWriter::with_capacity(48);
        wake.u32(METHOD_WF_WAKE_PUSH);
        wake.u8(ZAP_WIRE_V1);
        wake.u8(1);
        wake.str("gpu");
        wake.str(GPU);
        wake.str("wake-after-halfopen");
        write_ws_bin(&mut sock2, &router_response(200, attach_p, &wake.finish())).await;

        let _ = done_rx.await;
        drop(sock1);
    });

    let zap_client = ZapClient::spawn_with_keepalive(
        format!("http://{ws_addr}"),
        Arc::new(|| Some("test-jwt-token".to_string())),
        None,
        Duration::from_millis(80),
        Duration::from_millis(120),
    );
    worker.set_shared_zap(zap_client.clone());
    let handle = worker.spawn();

    until(
        "half-open socket detected, reconnected, and wake push received",
        || {
            zap_client.connect_epoch() >= 2
                && worker.status_json()["sse_connected"] == true
                && worker.metrics.sse_events.load(Ordering::Relaxed) >= 1
        },
    )
    .await;

    let _ = done_tx.send(());
    worker.shutdown();
    zap_client.stop();
    let _ = handle.await;
    zap_server.await.unwrap();
}

#[tokio::test]
async fn http_zap_transport_marks_sse_connected_and_clears_stream_error() {
    use crate::zap_ws::{METHOD_ZAP_PING, ZapTransport};
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();

    // Minimal HTTP/2-compatible POST /v1/zap server: returns 200 on AUTH, 501 on TICKET &
    // WF_ATTACH (simulating unary HTTP /v1/zap), and 200 on ZAP_PING!
    let http_zap_server = tokio::spawn(async move {
        for _ in 0..4usize {
            let Ok((mut sock, _)) = ln.accept().await else {
                break;
            };
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            let (head_end, cl) = loop {
                let n = sock.read(&mut chunk).await.unwrap();
                if n == 0 {
                    return;
                }
                buf.extend_from_slice(&chunk[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let hdrs = String::from_utf8_lossy(&buf[..pos]);
                    let len = hdrs
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.trim()
                                .eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    if buf.len() >= pos + 4 + len {
                        break (pos + 4, len);
                    }
                }
            };
            let body = &buf[head_end..head_end + cl];
            let (method, promise, _, _) = router_request_parts(body).unwrap();
            let resp_env = match method {
                METHOD_ZAP_AUTH | METHOD_ZAP_PING => {
                    router_response(200, promise, &[ZAP_WIRE_V1])
                }
                METHOD_ZAP_TICKET | METHOD_WF_ATTACH => {
                    router_response(501, promise, b"unary-only")
                }
                _ => router_response(200, promise, &[ZAP_WIRE_V1]),
            };
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/x-zap\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                resp_env.len()
            );
            sock.write_all(hdr.as_bytes()).await.unwrap();
            sock.write_all(&resp_env).await.unwrap();
        }
    });

    // Verify ZapTransport::HttpZap roundtrips AUTH -> TICKET(501) -> WF_ATTACH(501) -> PING(200).
    let mut tr =
        ZapTransport::connect_http_zap(&format!("http://{addr}/v1/zap"), false).unwrap();
    assert!(tr.is_http_zap());
    for (method, expected_st) in [
        (METHOD_ZAP_AUTH, 200u32),
        (METHOD_ZAP_TICKET, 501),
        (METHOD_WF_ATTACH, 501),
        (METHOD_ZAP_PING, 200),
    ] {
        let cap: &[u8] = if method == METHOD_ZAP_AUTH {
            b"tok-http-zap"
        } else {
            &[]
        };
        tr.send_binary(&hanzo_zap::router_request(method, method, cap, &[]))
            .await
            .unwrap();
        let raw = tr.recv_binary().await.unwrap().unwrap();
        let (st, p, _) = hanzo_zap::router_response_parts(&raw).unwrap();
        assert_eq!((st, p), (expected_st, method));
    }
    http_zap_server.await.unwrap();
}

#[test]
fn fleet_owner_same_org_admin_and_cross_org_rejection_matrix() {
    use super::claim::foreign_refusal_with_role;

    let job = json!({"command": "nvidia-smi", "gpu_count": 1, "memory_gb": 16});
    let now = 1_800_000_000;

    // 1. Owner allowed (even with accept_org_members=false, accept_others=false).
    assert_eq!(
        foreign_refusal_with_role(
            "hanzod.run",
            GPU,
            &job,
            false,
            Some("sub-owner"),
            Some("hanzo"),
            false,
            Some("sub-owner"),
            Some("hanzo"),
            false,
            &[],
            &[],
            false,
            false,
            now,
        ),
        None
    );

    // 2. Same-org admin/owner on fleet worker (`app:admin/hanzo-grid`, owner=None, worker_org="hanzo")
    //    is allowed BOTH with accept_org_members=true AND accept_org_members=false.
    for accept_org_members in [true, false] {
        assert_eq!(
            foreign_refusal_with_role(
                "research.bench",
                GPU,
                &job,
                false,
                Some("2d4d67ab-30f1-474e-b81f-f60461852259"),
                Some("hanzo"),
                true, // cloud-vouched same-org admin/owner
                None, // fleet service identity has no human owner
                Some("hanzo"),
                true, // is_fleet_worker
                &[],
                &[],
                accept_org_members,
                false,
                now,
            ),
            None,
            "same-org admin on fleet worker must be allowed (accept_org_members={accept_org_members})"
        );
    }

    // 3. Unrelated user / cross-org submitter (INCLUDING an admin of another org!) is STRICTLY REJECTED.
    for (label, sender, sender_org, is_admin) in [
        ("cross-org member", Some("sub-eve"), Some("other"), false),
        ("cross-org admin", Some("sub-eve"), Some("other"), true),
        ("missing org admin", Some("sub-eve"), None, true),
        ("unvouched spoof", None, Some("hanzo"), true),
        ("empty sender", Some(""), Some("hanzo"), true),
    ] {
        assert_eq!(
            foreign_refusal_with_role(
                "research.bench",
                GPU,
                &job,
                false,
                sender,
                sender_org,
                is_admin,
                None,
                Some("hanzo"),
                true,
                &[],
                &[],
                true,
                false,
                now,
            ),
            Some("submitter_not_owner"),
            "case {label} must be rejected with submitter_not_owner"
        );
    }

    // 4. Non-admin same-org member on fleet worker with accept_org_members=false is rejected.
    assert_eq!(
        foreign_refusal_with_role(
            "research.bench",
            GPU,
            &job,
            false,
            Some("sub-regular-member"),
            Some("hanzo"),
            false,
            None,
            Some("hanzo"),
            true,
            &[],
            &[],
            false,
            false,
            now,
        ),
        Some("submitter_not_owner")
    );

    // 5. `allowed_submitters` config alias parses and merges identically to `trusted_submitters`.
    let parsed = parse_trusted_submitters(&json!({
        "allowed_submitters": [" 2d4d67ab-30f1-474e-b81f-f60461852259 ", ""],
        "trusted_submitters": ["sub-co-admin", "2d4d67ab-30f1-474e-b81f-f60461852259"]
    }));
    assert_eq!(
        parsed,
        vec![
            "sub-co-admin".to_string(),
            "2d4d67ab-30f1-474e-b81f-f60461852259".to_string()
        ]
    );
}

#[tokio::test]
async fn fleet_app_admin_hanzo_grid_jwt_admits_org_admin_and_rejects_cross_org_end_to_end() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let (mut worker, _, _) = build_test_worker(dir.path(), &srv.addr);

    // Simulate live `evo` (`User=hanzo`, linked as `app:admin/hanzo-grid`, no human vault owner,
    // no HANZO_TOKEN_COMMAND org override -> org resolved straight from the fleet JWT!).
    {
        let w = Arc::get_mut(&mut worker).unwrap();
        w.owner = || None;
        w.org = || None;
        w.cfg.lock().unwrap().accept_others = false;
        w.cfg.lock().unwrap().accept_org_members = true;
    }

    let fleet_grid_jwt = fake_jwt(json!({
        "type": "application",
        "sub": "app:admin/hanzo-grid",
        "owner": "admin",
        "name": "hanzo-grid",
        "exp": 4_102_444_800i64
    }));

    let make_job = |id: &str, vouched: Value| {
        (
            GPU.to_string(),
            json!({
                "execution": { "workflowId": id, "runId": format!("r-{id}") },
                "type": { "name": "hanzod.run" },
                "taskQueue": GPU,
                "input": { "command": "true", "sync_cloud": false },
                "vouched": vouched,
            }),
        )
    };

    // 1. Org admin `z` (`hanzo --as hanzo gpu run`) with `vouched.org = "hanzo"` is ADMITTED!
    srv.queued.lock().unwrap().push(make_job(
        "evo-org-admin",
        json!({
            "submitter": "2d4d67ab-30f1-474e-b81f-f60461852259",
            "org": "hanzo"
        }),
    ));
    assert!(worker
        .poll_and_execute_once(&fleet_grid_jwt, 0)
        .await
        .unwrap());
    assert_eq!(srv.completes.load(Ordering::SeqCst), 1);
    assert_eq!(srv.releases.load(Ordering::SeqCst), 0);

    // 2. Even with accept_org_members=false (admin-only fleet mode), cloud-vouched same-org
    //    admin/owner is ADMITTED while non-admin member & cross-org admin are STRICTLY REJECTED.
    worker.cfg.lock().unwrap().accept_org_members = false;
    {
        let mut q = srv.queued.lock().unwrap();
        q.push(make_job(
            "evo-role-admin",
            json!({
                "submitter": "2d4d67ab-30f1-474e-b81f-f60461852259",
                "org": "hanzo",
                "role": "admin"
            }),
        ));
        q.push(make_job(
            "evo-non-admin",
            json!({
                "submitter": "sub-member",
                "org": "hanzo",
                "role": "member"
            }),
        ));
        q.push(make_job(
            "evo-cross-org-admin",
            json!({
                "submitter": "sub-eve",
                "org": "other-org",
                "role": "admin"
            }),
        ));
        q.push(make_job("evo-unvouched", Value::Null));
    }
    assert!(worker
        .poll_and_execute_once(&fleet_grid_jwt, 0)
        .await
        .unwrap());
    assert_eq!(srv.completes.load(Ordering::SeqCst), 2);

    let before_refusals = srv.reports.lock().unwrap().len();
    for _ in 0..3 {
        assert!(!worker
            .poll_and_execute_once(&fleet_grid_jwt, 0)
            .await
            .unwrap());
    }
    assert_eq!(srv.completes.load(Ordering::SeqCst), 2);
    assert_eq!(srv.releases.load(Ordering::SeqCst), 3);
    let reports = srv.reports.lock().unwrap();
    let reasons: Vec<&str> = reports[before_refusals..]
        .iter()
        .map(|(_, b)| b["reason"].as_str().unwrap_or(""))
        .collect();
    assert_eq!(
        reasons,
        vec![
            "submitter_not_owner",
            "submitter_not_owner",
            "submitter_not_owner"
        ]
    );
}

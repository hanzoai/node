// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

use super::*;
use crate::zap_ws::{BinWriter, ZAP_WIRE_V1};
use base64::Engine as _;
use ring::digest;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use zaphttp::{router_request_parts, router_response};

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

async fn read_ws_bin(sock: &mut tokio::net::TcpStream) -> Vec<u8> {
    let mut h = [0u8; 2];
    sock.read_exact(&mut h).await.unwrap();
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
    payload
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

#[tokio::test]
async fn shared_zap_client_correlates_ack_and_routes_bus_push() {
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

        // 1. Auth frame
        let auth_raw = read_ws_bin(&mut sock).await;
        let (method, auth_p, cap, _) = router_request_parts(&auth_raw).unwrap();
        assert_eq!(method, METHOD_ZAP_AUTH);
        assert_eq!(cap, b"shared-tok");
        write_ws_bin(&mut sock, &router_response(200, auth_p, &[ZAP_WIRE_V1])).await;

        // 1b. Automatic MethodTicket (0x0003) mint after auth
        let ticket_raw = read_ws_bin(&mut sock).await;
        let (tm, ticket_p, _, _) = router_request_parts(&ticket_raw).unwrap();
        assert_eq!(tm, METHOD_ZAP_TICKET);
        let mut fake_ticket = vec![0x11u8; 64];
        fake_ticket[0..4].copy_from_slice(b"ZPT1");
        write_ws_bin(&mut sock, &router_response(200, ticket_p, &fake_ticket)).await;

        // 2. Subscribe frame
        let sub_raw = read_ws_bin(&mut sock).await;
        let (m2, sub_p, _, _) = router_request_parts(&sub_raw).unwrap();
        assert_eq!(m2, METHOD_ZAP_SUBSCRIBE);
        write_ws_bin(&mut sock, &router_response(200, sub_p, &[ZAP_WIRE_V1])).await;

        // 3. Push a binary bus event (seq=7, sub_id=1)
        let mut ev = BinWriter::with_capacity(48);
        ev.u32(METHOD_ZAP_EVENT_PUSH);
        ev.u8(ZAP_WIRE_V1);
        ev.u64(7);
        ev.u32(1);
        ev.str("workflow.gpu");
        ev.u32(5);
        let mut ev_bytes = ev.finish();
        ev_bytes.extend_from_slice(b"job-7");
        write_ws_bin(&mut sock, &router_response(200, sub_p, &ev_bytes)).await;

        // 4. Multiplexed ACK-confirmed RPC on the exact same connection
        let rpc_raw = read_ws_bin(&mut sock).await;
        let (m3, rpc_p, _, body) = router_request_parts(&rpc_raw).unwrap();
        assert_eq!(m3, 0x0203);
        assert_eq!(body, b"rcpt-bin");
        write_ws_bin(&mut sock, &router_response(200, rpc_p, b"ack-ok")).await;
    });

    let client = ZapClient::spawn(
        format!("http://{addr}"),
        Arc::new(|| Some("shared-tok".to_string())),
    );
    for _ in 0..50 {
        if client.is_connected() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(client.is_connected());

    let mut ev_rx = client.subscribe_topic("workflow.gpu").await.unwrap();
    let ev = tokio::time::timeout(Duration::from_secs(3), ev_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (ev.seq, ev.topic.as_str(), ev.payload.as_slice()),
        (7, "workflow.gpu", &b"job-7"[..])
    );

    let (status, ack) = client
        .call_ack(0x0203, b"rcpt-bin", Duration::from_secs(3))
        .await
        .unwrap();
    assert_eq!((status, ack.as_slice()), (200, &b"ack-ok"[..]));

    client.stop();
    server.await.unwrap();
}

#[tokio::test]
async fn shared_zap_client_multiplexes_tasks_and_network_on_single_connection() {
    use crate::zap_ws::{
        encode_net_attach_bin, encode_wf_attach_bin, METHOD_NET_ATTACH, METHOD_NET_SUBMIT,
        METHOD_NET_TASK_PUSH, METHOD_WF_ATTACH, METHOD_WF_WAKE_PUSH,
    };
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    let accepts = Arc::new(AtomicU32::new(0));
    let accepts_srv = Arc::clone(&accepts);

    let server = tokio::spawn(async move {
        let (mut sock, _) = ln.accept().await.unwrap();
        accepts_srv.fetch_add(1, Ordering::SeqCst);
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

        let mut seen_promises = Vec::new();
        for _ in 0..5 {
            let raw = read_ws_bin(&mut sock).await;
            let (method, promise, _, _) = router_request_parts(&raw).unwrap();
            seen_promises.push(promise);
            match method {
                METHOD_ZAP_AUTH => {
                    write_ws_bin(&mut sock, &router_response(200, promise, &[ZAP_WIRE_V1])).await;
                }
                METHOD_ZAP_TICKET => {
                    let mut fake_ticket = vec![0x22u8; 64];
                    fake_ticket[0..4].copy_from_slice(b"ZPT1");
                    write_ws_bin(&mut sock, &router_response(200, promise, &fake_ticket)).await;
                }
                METHOD_WF_ATTACH => {
                    write_ws_bin(&mut sock, &router_response(200, promise, &[ZAP_WIRE_V1])).await;
                    let mut wake = BinWriter::with_capacity(32);
                    wake.u32(METHOD_WF_WAKE_PUSH);
                    wake.u8(ZAP_WIRE_V1);
                    wake.u8(1);
                    wake.str("hanzo");
                    wake.str("gpu");
                    wake.str("wf-99");
                    write_ws_bin(&mut sock, &router_response(200, promise, &wake.finish())).await;
                }
                METHOD_NET_ATTACH => {
                    write_ws_bin(&mut sock, &router_response(200, promise, &[ZAP_WIRE_V1])).await;
                    let mut push = BinWriter::with_capacity(32);
                    push.u32(METHOD_NET_TASK_PUSH);
                    push.u8(ZAP_WIRE_V1);
                    push.str("task-1");
                    write_ws_bin(&mut sock, &router_response(200, promise, &push.finish())).await;
                }
                METHOD_NET_SUBMIT => {
                    write_ws_bin(&mut sock, &router_response(200, promise, &[ZAP_WIRE_V1, 1]))
                        .await;
                }
                other => panic!("unexpected method {other:#x}"),
            }
        }
        // All 5 promises on the single connection must be strictly unique & monotonic.
        assert_eq!(seen_promises.len(), 5);
        for w in seen_promises.windows(2) {
            assert!(w[1] > w[0], "promises not monotonic: {seen_promises:?}");
        }
    });

    let client = ZapClient::spawn(
        format!("http://{addr}"),
        Arc::new(|| Some("shared-tok".to_string())),
    );
    assert!(client.wait_connected().await.is_some());

    let mut wake_rx = client.subscribe_opcode(METHOD_WF_WAKE_PUSH);
    let mut task_rx = client.subscribe_opcode(METHOD_NET_TASK_PUSH);

    let wf_body = encode_wf_attach_bin("dgx-1", &["gpu".to_string()], true);
    let (wf_st, _) = client
        .call_ack(METHOD_WF_ATTACH, &wf_body, Duration::from_secs(3))
        .await
        .unwrap();
    assert_eq!(wf_st, 200);

    let net_body = encode_net_attach_bin(
        "dev_11111111111111111111111111111111",
        "community",
        "pk",
        "cuda",
        128,
        36963,
        true,
        true,
        true,
        1,
    );
    let (net_st, _) = client
        .call_ack(METHOD_NET_ATTACH, &net_body, Duration::from_secs(3))
        .await
        .unwrap();
    assert_eq!(net_st, 200);

    let wake = tokio::time::timeout(Duration::from_secs(3), wake_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(!wake.is_empty());
    let task = tokio::time::timeout(Duration::from_secs(3), task_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(!task.is_empty());

    let (sub_st, sub_ack) = client
        .call_ack(METHOD_NET_SUBMIT, b"rcpt", Duration::from_secs(3))
        .await
        .unwrap();
    assert_eq!((sub_st, sub_ack.as_slice()), (200, &[ZAP_WIRE_V1, 1][..]));

    // Proves BOTH workers multiplexed over ONE single connection!
    assert_eq!(accepts.load(Ordering::SeqCst), 1);

    client.stop();
    server.await.unwrap();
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

fn make_zpt1_ticket(tag: u8) -> Vec<u8> {
    let mut out = vec![tag; 64];
    out[0..4].copy_from_slice(b"ZPT1");
    out
}

#[tokio::test]
async fn shared_zap_client_mints_refreshes_and_presents_zpt1_ticket_on_reconnect() {
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();

    let server = tokio::spawn(async move {
        // Connection 1: bearer auth -> mint ticket #1 -> proactive refresh mints ticket #2 -> drop socket.
        let mut sock1 = accept_ws(&ln).await;
        let raw1 = read_ws_bin(&mut sock1).await;
        let (m1, p1, cap1, _) = router_request_parts(&raw1).unwrap();
        assert_eq!(m1, METHOD_ZAP_AUTH);
        assert_eq!(cap1, b"iam-jwt-1");
        write_ws_bin(&mut sock1, &router_response(200, p1, &[ZAP_WIRE_V1])).await;

        let raw_t1 = read_ws_bin(&mut sock1).await;
        let (mt1, pt1, _, _) = router_request_parts(&raw_t1).unwrap();
        assert_eq!(mt1, METHOD_ZAP_TICKET);
        write_ws_bin(&mut sock1, &router_response(200, pt1, &make_zpt1_ticket(1))).await;

        // Proactive refresh fires before expiry on the live connection!
        let raw_t2 = read_ws_bin(&mut sock1).await;
        let (mt2, pt2, _, _) = router_request_parts(&raw_t2).unwrap();
        assert_eq!(mt2, METHOD_ZAP_TICKET);
        write_ws_bin(&mut sock1, &router_response(200, pt2, &make_zpt1_ticket(2))).await;
        // Drop socket 1 to force reconnect.
        drop(sock1);

        // Connection 2: reconnect MUST present refreshed ZPT1 ticket #2 (NOT bearer)!
        let mut sock2 = accept_ws(&ln).await;
        let raw2 = read_ws_bin(&mut sock2).await;
        let (m2, p2, cap2, _) = router_request_parts(&raw2).unwrap();
        assert_eq!(m2, METHOD_ZAP_AUTH);
        assert!(
            is_session_ticket(cap2),
            "expected ZPT1 ticket on reconnect, got {cap2:?}"
        );
        assert_eq!(cap2[4], 2);
        write_ws_bin(&mut sock2, &router_response(200, p2, &[ZAP_WIRE_V1])).await;
    });

    let client = ZapClient::spawn_with_ticket_config(
        format!("http://{addr}"),
        Arc::new(|| Some("iam-jwt-1".to_string())),
        Duration::from_millis(1200),
        Duration::from_millis(900),
    );
    let ep1 = client.wait_connected().await.unwrap();
    assert_eq!(client.cached_ticket().unwrap()[4], 1);

    // Wait for reconnect after proactive refresh + server socket drop.
    let deadline = Instant::now() + Duration::from_secs(5);
    while client.connect_epoch() <= ep1 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(client.connect_epoch() > ep1);
    assert_eq!(client.cached_ticket().unwrap()[4], 2);

    client.stop();
    server.await.unwrap();
}

#[tokio::test]
async fn shared_zap_client_falls_back_to_bearer_when_zpt1_ticket_rejected_401() {
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    let (drop_tx, drop_rx) = oneshot::channel::<()>();

    let server = tokio::spawn(async move {
        // Connection 1: bearer auth -> mint ticket #1 -> wait until client observes epoch 1 -> drop socket.
        let mut sock1 = accept_ws(&ln).await;
        let raw1 = read_ws_bin(&mut sock1).await;
        let (m1, p1, cap1, _) = router_request_parts(&raw1).unwrap();
        assert_eq!(m1, METHOD_ZAP_AUTH);
        assert_eq!(cap1, b"iam-jwt-fallback");
        write_ws_bin(&mut sock1, &router_response(200, p1, &[ZAP_WIRE_V1])).await;

        let raw_t1 = read_ws_bin(&mut sock1).await;
        let (mt1, pt1, _, _) = router_request_parts(&raw_t1).unwrap();
        assert_eq!(mt1, METHOD_ZAP_TICKET);
        write_ws_bin(&mut sock1, &router_response(200, pt1, &make_zpt1_ticket(1))).await;
        let _ = drop_rx.await;
        drop(sock1);

        // Connection 2: client presents ticket #1 -> server rejects 401 and closes socket.
        let mut sock2 = accept_ws(&ln).await;
        let raw2 = read_ws_bin(&mut sock2).await;
        let (m2, p2, cap2, _) = router_request_parts(&raw2).unwrap();
        assert_eq!(m2, METHOD_ZAP_AUTH);
        assert!(is_session_ticket(cap2));
        assert_eq!(cap2[4], 1);
        write_ws_bin(&mut sock2, &router_response(401, p2, b"expired ticket")).await;
        drop(sock2);

        // Connection 3: client immediately falls back to IAM bearer and mints fresh ticket #2!
        let mut sock3 = accept_ws(&ln).await;
        let raw3 = read_ws_bin(&mut sock3).await;
        let (m3, p3, cap3, _) = router_request_parts(&raw3).unwrap();
        assert_eq!(m3, METHOD_ZAP_AUTH);
        assert_eq!(cap3, b"iam-jwt-fallback");
        write_ws_bin(&mut sock3, &router_response(200, p3, &[ZAP_WIRE_V1])).await;

        let raw_t2 = read_ws_bin(&mut sock3).await;
        let (mt2, pt2, _, _) = router_request_parts(&raw_t2).unwrap();
        assert_eq!(mt2, METHOD_ZAP_TICKET);
        write_ws_bin(&mut sock3, &router_response(200, pt2, &make_zpt1_ticket(2))).await;
    });

    let client = ZapClient::spawn(
        format!("http://{addr}"),
        Arc::new(|| Some("iam-jwt-fallback".to_string())),
    );
    let ep1 = client.wait_connected().await.unwrap();
    assert_eq!(client.cached_ticket().unwrap()[4], 1);
    let _ = drop_tx.send(());

    let deadline = Instant::now() + Duration::from_secs(5);
    while client.connect_epoch() <= ep1 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(client.connect_epoch() > ep1);
    assert_eq!(client.cached_ticket().unwrap()[4], 2);

    client.stop();
    server.await.unwrap();
}

#[tokio::test]
async fn shared_zap_client_call_http_uses_cached_ticket_and_retries_401_with_bearer() {
    use crate::zap_ws::METHOD_ZAP_PING;

    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    let active_tag = Arc::new(AtomicU32::new(7));
    let active_tag_srv = Arc::clone(&active_tag);

    let server = tokio::spawn(async move {
        // Serve 4 HTTP POST /v1/zap requests:
        // 1. Auto-mint METHOD_ZAP_TICKET (cap=bearer) -> returns ZPT1 tag=7
        // 2. METHOD_ZAP_PING (cap=ZPT1 tag=7) -> 200
        // 3. METHOD_ZAP_PING after key rotation (cap=ZPT1 tag=7 != 99) -> 401
        // 4. Transparent retry METHOD_ZAP_PING (cap=bearer) -> 200
        let mut seen_caps: Vec<(u32, bool)> = Vec::new();
        for _ in 0..4 {
            let (mut sock, _) = ln.accept().await.unwrap();
            let mut hdr = Vec::new();
            let mut b = [0u8; 1];
            while !hdr.ends_with(b"\r\n\r\n") {
                sock.read_exact(&mut b).await.unwrap();
                hdr.push(b[0]);
            }
            let hdr_str = String::from_utf8_lossy(&hdr);
            assert!(hdr_str.starts_with("POST /v1/zap "));
            let content_len: usize = hdr_str
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.trim()
                        .eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse().ok())?
                })
                .unwrap();
            let mut body = vec![0u8; content_len];
            sock.read_exact(&mut body).await.unwrap();
            let (method, promise, cap, _) = router_request_parts(&body).unwrap();
            seen_caps.push((method, is_session_ticket(cap)));

            let resp_env = if method == METHOD_ZAP_TICKET {
                assert_eq!(cap, b"http-bearer");
                router_response(
                    200,
                    promise,
                    &make_zpt1_ticket(active_tag_srv.load(Ordering::SeqCst) as u8),
                )
            } else if is_session_ticket(cap) {
                if cap[4] as u32 != active_tag_srv.load(Ordering::SeqCst) {
                    router_response(401, promise, b"stale ticket")
                } else {
                    router_response(200, promise, &[ZAP_WIRE_V1, 0, 0, 0, 0, 0, 0, 0, 1])
                }
            } else {
                assert_eq!(cap, b"http-bearer");
                router_response(200, promise, &[ZAP_WIRE_V1, 0, 0, 0, 0, 0, 0, 0, 2])
            };

            let http_resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {ZAP_CONTENT_TYPE}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                resp_env.len()
            );
            sock.write_all(http_resp.as_bytes()).await.unwrap();
            sock.write_all(&resp_env).await.unwrap();
        }
        assert_eq!(
            seen_caps,
            vec![
                (METHOD_ZAP_TICKET, false),
                (METHOD_ZAP_PING, true),
                (METHOD_ZAP_PING, true),
                (METHOD_ZAP_PING, false),
            ]
        );
    });

    // Use a stopped ZapClient (or directly constructed) so the WS loop doesn't race the HTTP mock.
    let (out_tx, _out_rx) = mpsc::channel::<OutboundFrame>(4);
    let client = ZapClient {
        api_base: Mutex::new(format!("http://{addr}")),
        token_fn: Arc::new(|| Some("http-bearer".to_string())),
        refresh_token_fn: None,
        next_promise: AtomicU32::new(1),
        next_sub: AtomicU32::new(1),
        connected: AtomicBool::new(false),
        connect_epoch: AtomicU64::new(0),
        connect_notify: Arc::new(Notify::new()),
        reconnect_epoch: AtomicU64::new(0),
        reconnect_notify: Arc::new(Notify::new()),
        stopped: AtomicBool::new(true),
        error: Mutex::new(None),
        out_tx,
        opcode_subs: Arc::new(Mutex::new(HashMap::new())),
        topic_subs: Arc::new(Mutex::new(HashMap::new())),
        ticket: Mutex::new(None),
        ticket_unsupported: AtomicBool::new(false),
        ticket_ttl: ZAP_TICKET_DEFAULT_TTL,
        ticket_refresh_margin: ZAP_TICKET_REFRESH_MARGIN,
        keepalive_idle: DEFAULT_WS_KEEPALIVE_IDLE,
        pong_timeout: DEFAULT_WS_PONG_TIMEOUT,
    };

    let (st1, _) = client.call_http(METHOD_ZAP_PING, &[]).await.unwrap();
    assert_eq!(st1, 200);
    assert_eq!(client.cached_ticket().unwrap()[4], 7);

    // Rotate server ticket key -> stale cached ticket returns 401 -> transparent retry with bearer -> 200!
    active_tag.store(99, Ordering::SeqCst);
    let (st2, _) = client.call_http(METHOD_ZAP_PING, &[]).await.unwrap();
    assert_eq!(st2, 200);
    assert!(client.cached_ticket().is_none());

    server.await.unwrap();
}

#[test]
fn http_base_for_accepts_pure_pq_zap_schemes_and_rejects_plaintext_downgrade() {
    for url in [
        "zap://api.hanzo.ai/",
        "zap+pq://api.hanzo.ai/",
        "zap+purepq://api.hanzo.ai/",
        "https://api.hanzo.ai/",
    ] {
        assert_eq!(http_base_for(url).unwrap(), "https://api.hanzo.ai", "{url}");
    }
    for bad in [
        "zap://",
        "zap+pq://",
        "zap+purepq://",
        "zap+plain://api.hanzo.ai",
        "zap+insecure://api.hanzo.ai",
    ] {
        assert!(http_base_for(bad).is_err(), "{bad}");
    }
}

#[tokio::test]
async fn call_unary_prefers_live_duplex_zap_stream_over_http() {
    use crate::zap_ws::METHOD_ZAP_PING;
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

        // Auth
        let auth_raw = read_ws_bin(&mut sock).await;
        let (m, p, _, _) = router_request_parts(&auth_raw).unwrap();
        assert_eq!(m, METHOD_ZAP_AUTH);
        write_ws_bin(&mut sock, &router_response(200, p, &[ZAP_WIRE_V1])).await;

        // Automatic ticket mint
        let tk_raw = read_ws_bin(&mut sock).await;
        let (tm, tp, _, _) = router_request_parts(&tk_raw).unwrap();
        assert_eq!(tm, METHOD_ZAP_TICKET);
        write_ws_bin(&mut sock, &router_response(501, tp, b"unsupported")).await;

        // Expect unary call delivered right over the live duplex stream (zero HTTP!)
        let call_raw = read_ws_bin(&mut sock).await;
        let (cm, cp, _, cbody) = router_request_parts(&call_raw).unwrap();
        assert_eq!(cm, METHOD_ZAP_PING);
        assert_eq!(cbody, b"hi");
        write_ws_bin(&mut sock, &router_response(200, cp, b"pong-duplex")).await;
    });

    let client = ZapClient::spawn(
        format!("http://{addr}"),
        Arc::new(|| Some("duplex-tok".to_string())),
    );
    assert!(client.wait_connected().await.is_some());
    let (st, body) = client
        .call_unary(METHOD_ZAP_PING, b"hi", Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(st, 200);
    assert_eq!(body, b"pong-duplex");
    client.stop();
    server.await.unwrap();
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

#[tokio::test]
async fn half_open_ws_socket_detected_by_ping_timeout_and_reconnects_reactively() {
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    let (ponged_tx, ponged_rx) = oneshot::channel::<()>();
    let (done_tx, done_rx) = oneshot::channel::<()>();

    let server = tokio::spawn(async move {
        // Connection 1: auth + ticket(501), then swallow client's OP_PING without replying
        // while keeping TCP open (simulates silent dmz/NAT blackhole!).
        let mut sock1 = accept_ws(&ln).await;
        let raw1 = read_ws_bin(&mut sock1).await;
        let (m1, p1, _, _) = router_request_parts(&raw1).unwrap();
        assert_eq!(m1, METHOD_ZAP_AUTH);
        write_ws_bin(&mut sock1, &router_response(200, p1, &[ZAP_WIRE_V1])).await;

        let tk1 = read_ws_bin(&mut sock1).await;
        let (_, tp1, _, _) = router_request_parts(&tk1).unwrap();
        write_ws_bin(&mut sock1, &router_response(501, tp1, b"unsupported")).await;

        let (op, _) = read_ws_frame(&mut sock1).await;
        assert_eq!(op, 0x9, "expected client RFC 6455 OP_PING keepalive probe");
        // Intentionally do NOT reply with OP_PONG and keep sock1 alive until reconnect completes!

        // Connection 2: client detects pong timeout, closes sock1, and reconnects cleanly!
        let mut sock2 = accept_ws(&ln).await;
        let raw2 = read_ws_bin(&mut sock2).await;
        let (m2, p2, _, _) = router_request_parts(&raw2).unwrap();
        assert_eq!(m2, METHOD_ZAP_AUTH);
        write_ws_bin(&mut sock2, &router_response(200, p2, &[ZAP_WIRE_V1])).await;

        // Reply to ping with pong on sock2 so it stays healthy on epoch 2.
        let (op2, ping_payload) = read_ws_frame(&mut sock2).await;
        assert_eq!(op2, 0x9);
        let mut pong = vec![0x8Au8, ping_payload.len() as u8];
        pong.extend_from_slice(&ping_payload);
        sock2.write_all(&pong).await.unwrap();
        let _ = ponged_tx.send(());
        let _ = done_rx.await;
        drop(sock1);
    });

    let client = ZapClient::spawn_with_keepalive(
        format!("http://{addr}"),
        Arc::new(|| Some("keepalive-tok".to_string())),
        None,
        Duration::from_millis(80),
        Duration::from_millis(120),
    );
    let ep1 = client.wait_connected().await.unwrap();
    assert_eq!(ep1, 1);

    // Must detect silent half-open sock1, reconnect to epoch 2, and stay alive across ping/pong.
    tokio::time::timeout(Duration::from_secs(4), ponged_rx)
        .await
        .expect("timed out waiting for reconnect + keepalive pong on epoch 2")
        .unwrap();
    assert_eq!(client.connect_epoch(), 2);
    assert!(client.is_connected());

    let _ = done_tx.send(());
    client.stop();
    server.await.unwrap();
}

#[tokio::test]
async fn reactive_401_token_refresh_recovers_zap_session_immediately() {
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    let (done_tx, done_rx) = oneshot::channel::<()>();

    let server = tokio::spawn(async move {
        // Connection 1: stale expired token -> server returns 401.
        let mut sock1 = accept_ws(&ln).await;
        let raw1 = read_ws_bin(&mut sock1).await;
        let (m1, p1, cap1, _) = router_request_parts(&raw1).unwrap();
        assert_eq!(m1, METHOD_ZAP_AUTH);
        assert_eq!(cap1, b"stale-jwt");
        write_ws_bin(&mut sock1, &router_response(401, p1, b"expired")).await;
        drop(sock1);

        // Connection 2: client force-refreshes token and immediately reconnects with fresh-jwt!
        let mut sock2 = accept_ws(&ln).await;
        let raw2 = read_ws_bin(&mut sock2).await;
        let (m2, p2, cap2, _) = router_request_parts(&raw2).unwrap();
        assert_eq!(m2, METHOD_ZAP_AUTH);
        assert_eq!(cap2, b"fresh-jwt");
        write_ws_bin(&mut sock2, &router_response(200, p2, &[ZAP_WIRE_V1])).await;

        let tk = read_ws_bin(&mut sock2).await;
        let (_, tp, _, _) = router_request_parts(&tk).unwrap();
        write_ws_bin(&mut sock2, &router_response(501, tp, b"unsupported")).await;
        let _ = done_rx.await;
    });

    let current = Arc::new(Mutex::new("stale-jwt".to_string()));
    let c_get = Arc::clone(&current);
    let c_ref = Arc::clone(&current);
    let client = ZapClient::spawn_with_keepalive(
        format!("http://{addr}"),
        Arc::new(move || Some(c_get.lock().unwrap().clone())),
        Some(Arc::new(move || {
            let mut g = c_ref.lock().unwrap();
            *g = "fresh-jwt".to_string();
            Some(g.clone())
        })),
        DEFAULT_WS_KEEPALIVE_IDLE,
        DEFAULT_WS_PONG_TIMEOUT,
    );
    let ep = tokio::time::timeout(Duration::from_secs(3), client.wait_connected())
        .await
        .expect("timed out waiting for 401 refresh recovery")
        .unwrap();
    assert_eq!(ep, 1);
    assert!(client.is_connected());

    let _ = done_tx.send(());
    client.stop();
    server.await.unwrap();
}

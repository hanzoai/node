// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

use super::*;
use hanzo_zap::{router_request, router_request_parts, router_response, router_response_parts};
use tokio::net::TcpListener;

#[test]
fn url_helpers_derive_quic_and_ws_endpoints() {
    assert_eq!(
        ws_url_for("https://api.hanzo.ai", "/v1/network/zap/dev_1").unwrap(),
        "wss://api.hanzo.ai/v1/network/zap/dev_1"
    );
    assert_eq!(
        quic_url_for("https://api.hanzo.ai", "/v1/workflow/zap/w1").as_deref(),
        Some("https://zap.hanzo.ai/v1/workflow/zap/w1")
    );
    assert_eq!(
        quic_url_for("http://127.0.0.1:8080", "/v1/workflow/zap/w1"),
        None
    );
    // Canonical Pure-PQ zap:// (no -pq suffix required) plus backward-compatible
    // aliases zap+pq:// and zap+purepq:// all derive QUIC WebTransport & WSS endpoints
    // and enforce strict ML-KEM-1024.
    for scheme in ["zap://", "zap+pq://", "zap+purepq://", "ZAP://"] {
        assert!(is_zap_scheme(&format!("{scheme}api.hanzo.ai")));
        assert_eq!(
            quic_url_for(&format!("{scheme}api.hanzo.ai"), "/v1/zap").as_deref(),
            Some("https://zap.hanzo.ai/v1/zap")
        );
        assert_eq!(
            quic_url_for(&format!("{scheme}zap.hanzo.ai:443"), "/v1/zap").as_deref(),
            Some("https://zap.hanzo.ai:443/v1/zap")
        );
        assert_eq!(
            ws_url_for(&format!("{scheme}zap.hanzo.ai"), "/v1/ws").unwrap(),
            "wss://zap.hanzo.ai/v1/ws"
        );
        assert!(ws_url_for(scheme, "/v1/ws").is_err(), "empty host {scheme}");
        assert_eq!(quic_url_for(scheme, "/v1/zap"), None, "empty host {scheme}");
    }
    // Explicit plaintext ZAP downgrade and .svc.cluster.local schemes are rejected fail-closed.
    assert!(!is_zap_scheme("zap+plain://api.hanzo.ai"));
    assert!(ws_url_for("zap+plain://api.hanzo.ai", "/v1/ws").is_err());
    assert_eq!(quic_url_for("zap+plain://api.hanzo.ai", "/v1/zap"), None);
    assert!(ws_url_for("zap://cloud.hanzo.svc.cluster.local", "/v1/ws").is_err());
    assert_eq!(quic_url_for("zap://cloud.hanzo.svc.cluster.local", "/v1/zap"), None);
    // Native Zero-Trust .zt fabric endpoints work unconditionally over zap://.
    assert_eq!(
        ws_url_for("zap://cloud.hanzo.zt", "/v1/ws").unwrap(),
        "wss://cloud.hanzo.zt/v1/ws"
    );
    assert_eq!(
        quic_url_for("zap://cloud.hanzo.zt", "/v1/zap").as_deref(),
        Some("https://cloud.hanzo.zt/v1/zap")
    );

    // Strict ZAP TLS provider offers ML-KEM-1024 ONLY (zero hybrid or classical curves).
    let strict_groups: Vec<rustls::NamedGroup> = tls_provider(true)
        .kx_groups
        .iter()
        .map(|g| g.name())
        .collect();
    assert_eq!(strict_groups, vec![rustls::NamedGroup::MLKEM1024]);

    // Tier-2 external https:// provider offers [X25519MLKEM768, MLKEM1024] with zero classical-only curves.
    let tier2_groups: Vec<rustls::NamedGroup> = tls_provider(false)
        .kx_groups
        .iter()
        .map(|g| g.name())
        .collect();
    assert_eq!(
        tier2_groups,
        vec![
            rustls::NamedGroup::X25519MLKEM768,
            rustls::NamedGroup::MLKEM1024,
        ]
    );
}

#[test]
fn binary_zap_codecs_roundtrip_without_json() {
    let attach = encode_wf_attach_bin(
        "isis-hanzod",
        &["gpu:dev_isis".into(), "gpu".into()],
        true,
    );
    assert_eq!(attach[0], ZAP_WIRE_V1);
    assert_eq!(attach[1], 1);
    assert!(!attach.contains(&b'{'));

    let mut wake = BinWriter::with_capacity(48);
    wake.u8(ZAP_WIRE_V1);
    wake.u8(1);
    wake.str("gpu");
    wake.str("gpu:dev_isis");
    wake.str("wf-zen8-v7");
    let (reason, ns, q, wf) = decode_wf_wake_push_bin(&wake.finish()).unwrap();
    assert_eq!(
        (reason, ns.as_str(), q.as_str(), wf.as_str()),
        (1, "gpu", "gpu:dev_isis", "wf-zen8-v7")
    );

    let state = encode_net_state_bin("dev_1", true, true, true, 1_700_000_000_000_000_000);
    assert_eq!(state.len(), 1 + 1 + 8 + 2 + 5);
    assert!(!state.contains(&b'{'));

    let mut tp = BinWriter::with_capacity(128);
    tp.u8(ZAP_WIRE_V1);
    tp.u8(1); // verifier_eval
    tp.u8(2); // tier2_gpu
    tp.u8(0); // metal
    tp.u8(0b001); // requires_full_precision
    tp.f64(35.0);
    tp.i64(1_766_534_400_000_000_000);
    tp.i64(1_766_535_000_000_000_000);
    tp.str("clse_1");
    tp.str("task_1");
    tp.str("dev_1");
    tp.str("2026-12-25");
    tp.str("zen7-35b-a3b");
    tp.str("sha256:abc");
    tp.str("nonce123");
    let dec = decode_net_task_push_bin(&tp.finish()).unwrap();
    assert_eq!(dec.task_id, "task_1");
    assert_eq!(dec.task_kind, "verifier_eval");
    assert_eq!(dec.tier, "tier2_gpu");
    assert_eq!(dec.backend, "metal");
    assert_eq!(dec.model_params_b, 35.0);
    assert!(dec.requires_full_precision);
    assert!(!dec.consolidation_shard);

    // MethodTicket (0x0003) & "ZPT1" stateless ticket validation
    assert_eq!(METHOD_ZAP_TICKET, 0x0003);
    assert!(encode_ticket_req_bin().is_empty());
    let mut fake_ticket = vec![0x42u8; 64];
    fake_ticket[0..4].copy_from_slice(ZAP_TICKET_MAGIC);
    assert!(is_session_ticket(&fake_ticket));
    assert_eq!(
        decode_ticket_resp_view(&fake_ticket).unwrap(),
        fake_ticket.as_slice()
    );
    assert!(!is_session_ticket(b"ZPT1"));
    assert!(decode_ticket_resp_view(&[0u8; 64]).is_err());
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
        assert_eq!(method, METHOD_NET_ATTACH);
        assert_eq!(promise, 1);
        assert_eq!(cap, b"tok");
        assert_eq!(body[0], ZAP_WIRE_V1);

        sock.write_all(&[0x80 | OP_PING, 2, b'h', b'i'])
            .await
            .unwrap();
        let ack = router_response(200, 1, &[ZAP_WIRE_V1, 1]);
        let mut out = vec![0x80 | OP_BIN, ack.len() as u8];
        out.extend_from_slice(&ack);
        sock.write_all(&out).await.unwrap();

        let mut ph = [0u8; 2];
        sock.read_exact(&mut ph).await.unwrap();
        assert_eq!(ph[0] & 0x0F, OP_PONG);
    });

    let mut client = ZapTransport::connect_auto(&format!("http://{addr}"))
        .await
        .unwrap();
    let attach = encode_wf_attach_bin("dev_1", &["gpu:dev_1".into()], true);
    client
        .send_binary(&router_request(METHOD_NET_ATTACH, 1, b"tok", &attach))
        .await
        .unwrap();
    let raw = client.recv_binary().await.unwrap().unwrap();
    let (status, promise, body) = router_response_parts(&raw).unwrap();
    assert_eq!((status, promise, body), (200, 1, &[ZAP_WIRE_V1, 1][..]));
    server.await.unwrap();
}

#[tokio::test]
async fn bench_zap_ws_binary_roundtrip() {
    use std::time::Instant;
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();

    let server = tokio::spawn(async move {
        let (mut sock, _) = ln.accept().await.unwrap();
        let _ = sock.set_nodelay(true);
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

        let mut out = Vec::with_capacity(512);
        loop {
            let mut h = [0u8; 2];
            if sock.read_exact(&mut h).await.is_err() {
                break;
            }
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
            for (i, byte) in payload.iter_mut().enumerate() {
                *byte ^= mask[i & 3];
            }
            let (_, promise, _, _) = router_request_parts(&payload).unwrap();
            let ack = router_response(200, promise, &[ZAP_WIRE_V1, 1]);
            out.clear();
            out.push(0x80 | OP_BIN);
            out.push(ack.len() as u8);
            out.extend_from_slice(&ack);
            if sock.write_all(&out).await.is_err() {
                break;
            }
        }
    });

    let mut client = ZapTransport::connect_auto(&format!("http://{addr}"))
        .await
        .unwrap();
    let payload = vec![0x42u8; 256];
    for p in 1..=20u32 {
        let env = router_request(METHOD_NET_STATE, p, &[], &payload);
        client.send_binary(&env).await.unwrap();
        let raw = client.recv_binary().await.unwrap().unwrap();
        let (_, rp, _) = router_response_parts(&raw).unwrap();
        assert_eq!(rp, p);
    }

    let iters = 500usize;
    let mut lat_ns = Vec::with_capacity(iters);
    let t_all = Instant::now();
    for p in 100..(100 + iters as u32) {
        let env = router_request(METHOD_NET_STATE, p, &[], &payload);
        let t0 = Instant::now();
        client.send_binary(&env).await.unwrap();
        let raw = client.recv_binary().await.unwrap().unwrap();
        lat_ns.push(t0.elapsed().as_nanos() as u64);
        let (_, rp, _) = router_response_parts(&raw).unwrap();
        assert_eq!(rp, p);
    }
    lat_ns.sort_unstable();
    let pct = |q: f64| lat_ns[(((iters as f64) * q) as usize).min(iters - 1)] as f64 / 1000.0;
    eprintln!(
        "BENCH_ZAP_WS_RTT payload=256B iters={} p50={:.1}us p95={:.1}us p99={:.1}us throughput={:.0} rps",
        iters,
        pct(0.50),
        pct(0.95),
        pct(0.99),
        iters as f64 / t_all.elapsed().as_secs_f64()
    );
    drop(client);
    server.await.unwrap();
}

#[test]
fn the_public_edge_is_offered_its_hybrid_group_and_zap_pq_is_not() {
    let groups = |strict| {
        tls_provider(strict)
            .kx_groups
            .iter()
            .map(|g| g.name())
            .collect::<Vec<_>>()
    };
    use rustls::NamedGroup::{MLKEM1024, X25519MLKEM768};
    assert_eq!(groups(false), [X25519MLKEM768, MLKEM1024]);
    assert_eq!(groups(true), [MLKEM1024]);
}

// ---- A read that another event interrupts ----

use tokio::io::DuplexStream;

/// A client stream and the server's end of it.
fn duplex(capacity: usize) -> (ZapWsStream, DuplexStream) {
    let (near, far) = tokio::io::duplex(capacity);
    let io = BufReader::with_capacity(16 * 1024, Box::new(near) as Box<dyn AsyncStream>);
    (ZapWsStream::over(io, SystemRandom::new()), far)
}

/// One turn of a `select!` loop in which another event is ready: the read takes
/// what has arrived and, unless that completes an event, is dropped.
async fn turn(ws: &mut ZapWsStream) -> Option<ZapRecv> {
    tokio::select! {
        biased;
        got = ws.recv_event() => Some(got.expect("read")),
        _ = std::future::ready(()) => None,
    }
}

/// One unmasked server frame.
fn frame(fin: bool, opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![opcode | if fin { 0x80 } else { 0 }];
    match payload.len() {
        n @ 0..=125 => out.push(n as u8),
        n @ 126..=65535 => {
            out.push(126);
            out.extend_from_slice(&(n as u16).to_be_bytes());
        }
        n => {
            out.push(127);
            out.extend_from_slice(&(n as u64).to_be_bytes());
        }
    }
    out.extend_from_slice(payload);
    out
}

fn body(tag: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| tag.wrapping_add(i as u8)).collect()
}

/// Delivers two frames with the first cut at `cut`, another event firing in the pause.
async fn interrupted_at(cut: usize, len: usize) {
    let (mut ws, mut far) = duplex(1 << 20);
    let (first, second) = (body(1, len), body(2, 40));
    let wire = frame(true, OP_BIN, &first);
    far.write_all(&wire[..cut]).await.unwrap();
    assert_eq!(turn(&mut ws).await, None);
    far.write_all(&wire[cut..]).await.unwrap();
    far.write_all(&frame(true, OP_BIN, &second)).await.unwrap();
    drop(far);
    assert_eq!(ws.recv_event().await.unwrap(), ZapRecv::Binary(first));
    assert_eq!(ws.recv_event().await.unwrap(), ZapRecv::Binary(second));
    assert_eq!(ws.recv_event().await.unwrap(), ZapRecv::Closed);
}

#[tokio::test]
async fn an_interrupted_read_keeps_the_frame() {
    interrupted_at(150, 300).await;
}

#[tokio::test]
async fn an_event_inside_or_after_the_length_keeps_the_frame() {
    // Inside the two fixed bytes, inside the extended length, between length and body.
    for cut in [1, 3, 4] {
        interrupted_at(cut, 300).await;
    }
}

#[tokio::test]
async fn a_frame_larger_than_the_read_buffer_survives_interruption() {
    let (mut ws, mut far) = duplex(1 << 20);
    let big = body(7, 100_000);
    let wire = frame(true, OP_BIN, &big);
    let mut got = None;
    for chunk in wire.chunks(7_000) {
        assert_eq!(got, None);
        far.write_all(chunk).await.unwrap();
        got = turn(&mut ws).await;
    }
    drop(far);
    let got = match got {
        Some(event) => event,
        None => ws.recv_event().await.unwrap(),
    };
    assert_eq!(got, ZapRecv::Binary(big));
}

#[tokio::test]
async fn end_of_stream_inside_a_frame_is_an_error() {
    let whole = frame(true, OP_BIN, &body(3, 300));
    let opening = frame(false, OP_BIN, b"first half of a message");
    for cut in [
        &whole[..1],
        &whole[..3],
        &whole[..4],
        &whole[..200],
        &opening[..],
    ] {
        let (mut ws, mut far) = duplex(1 << 20);
        far.write_all(cut).await.unwrap();
        drop(far);
        let err = ws.recv_event().await.expect_err("a short frame");
        assert_eq!(
            err.kind(),
            io::ErrorKind::UnexpectedEof,
            "{} bytes",
            cut.len()
        );
    }
}

#[tokio::test]
async fn an_interrupted_pong_is_sent_whole() {
    let (mut ws, mut far) = duplex(16);
    let ping = body(9, 100);
    let wire = frame(true, OP_PING, &ping);
    let feed = async {
        far.write_all(&wire).await.unwrap();
        far
    };
    // The server does not drain the pong yet, so the read blocks while writing it.
    let (mut far, _) = tokio::join!(feed, async {
        for _ in 0..16 {
            assert_eq!(turn(&mut ws).await, None);
            tokio::task::yield_now().await;
        }
    });
    let client = async {
        ws.send_binary(b"next").await.unwrap();
    };
    let server = async {
        for (opcode, expected) in [(OP_PONG, &ping[..]), (OP_BIN, b"next")] {
            let mut head = [0u8; 6];
            far.read_exact(&mut head).await.unwrap();
            assert_eq!(head[0], 0x80 | opcode);
            assert_eq!(usize::from(head[1] & 0x7F), expected.len());
            let mut payload = vec![0u8; expected.len()];
            far.read_exact(&mut payload).await.unwrap();
            xor_mask_in_place(&mut payload, [head[2], head[3], head[4], head[5]]);
            assert_eq!(payload, expected);
        }
    };
    tokio::join!(client, server);
}

#[tokio::test]
async fn many_frames_arrive_whole_with_events_at_random_points() {
    // xorshift64 from a fixed seed: the same cuts on every run.
    let mut state = 0x9E37_79B9_7F4A_7C15_u64;
    let mut next = move |below: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state % below as u64) as usize
    };
    let (mut ws, mut far) = duplex(4 << 20);
    let mut wire = Vec::new();
    let mut sent = Vec::new();
    for i in 0..200u32 {
        let len = if i % 41 == 0 { 70_000 } else { next(600) };
        let message = body(i as u8, len);
        if i % 5 == 0 {
            let (a, b) = message.split_at(len / 2);
            wire.extend(frame(false, OP_BIN, a));
            wire.extend(frame(true, OP_PONG, b"between fragments"));
            wire.extend(frame(true, OP_CONT, b));
        } else {
            wire.extend(frame(true, OP_BIN, &message));
        }
        sent.push(message);
    }
    let mut got = Vec::new();
    let mut at = 0;
    while at < wire.len() {
        let end = (at + 1 + next(900)).min(wire.len());
        far.write_all(&wire[at..end]).await.unwrap();
        at = end;
        // Zero or more events complete per chunk; the last turn is always interrupted.
        while let Some(event) = turn(&mut ws).await {
            got.push(event);
        }
    }
    drop(far);
    loop {
        match ws.recv_event().await.expect("read") {
            ZapRecv::Closed => break,
            event => got.push(event),
        }
    }
    let got: Vec<Vec<u8>> = got
        .into_iter()
        .map(|event| match event {
            ZapRecv::Binary(message) => message,
            other => panic!("not a message: {other:?}"),
        })
        .collect();
    assert_eq!(got.len(), sent.len());
    assert!(got == sent, "a message was changed or reordered");
}

#[tokio::test]
async fn an_interrupted_quic_frame_is_kept() {
    let (mut near, mut far) = tokio::io::duplex(1 << 20);
    let message = body(5, 300);
    let mut wire = (message.len() as u32).to_le_bytes().to_vec();
    wire.extend_from_slice(&message);
    let mut rx = Vec::new();
    // Inside the length, between length and body, inside the body.
    let mut from = 0;
    for to in [2, 4, 100] {
        far.write_all(&wire[from..to]).await.unwrap();
        from = to;
        tokio::select! {
            biased;
            got = read_prefixed(&mut near, &mut rx) => panic!("finished early: {got:?}"),
            _ = std::future::ready(()) => {}
        }
    }
    far.write_all(&wire[from..]).await.unwrap();
    far.write_all(&wire[..50]).await.unwrap();
    drop(far);
    let got = read_prefixed(&mut near, &mut rx).await.unwrap();
    assert_eq!(got, Some(message));
    let err = read_prefixed(&mut near, &mut rx)
        .await
        .expect_err("a short frame");
    assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
}

#[test]
fn pq_tcp_defaults_to_canonical_9999_and_http_zap_url_fails_closed() {
    assert_eq!(ZAP_DEFAULT_PORT, 9999);
    assert_eq!(
        pq_tcp_addr_for("zap://10.0.0.19"),
        Some(("10.0.0.19".to_string(), 9999))
    );
    assert_eq!(
        pq_tcp_addr_for("zap+pq://cloud.hanzo.zt"),
        Some(("cloud.hanzo.zt".to_string(), 9999))
    );
    assert_eq!(
        pq_tcp_addr_for("zap+purepq://10.0.0.19:19999"),
        Some(("10.0.0.19".to_string(), 19999))
    );
    assert_eq!(pq_tcp_addr_for("zap://cloud.hanzo.svc.cluster.local"), None);
    assert_eq!(pq_tcp_addr_for("zap+plain://10.0.0.19:9999"), None);
    assert_eq!(pq_tcp_addr_for("https://api.hanzo.ai"), None);

    assert_eq!(
        http_zap_url_for("https://api.hanzo.ai", "/v1/zap").unwrap(),
        "https://api.hanzo.ai/v1/zap"
    );
    assert_eq!(
        http_zap_url_for("zap://cloud.hanzo.zt", "/v1/zap").unwrap(),
        "https://cloud.hanzo.zt/v1/zap"
    );
    assert_eq!(
        http_zap_url_for("http://127.0.0.1:8080", "/v1/zap").unwrap(),
        "http://127.0.0.1:8080/v1/zap"
    );
    assert!(http_zap_url_for("http://api.hanzo.ai", "/v1/zap").is_err());
    assert!(http_zap_url_for("zap+plain://api.hanzo.ai", "/v1/zap").is_err());
    assert!(http_zap_url_for("zap://cloud.hanzo.svc.cluster.local", "/v1/zap").is_err());
}

#[tokio::test]
async fn pq_tcp_mlkem1024_framed_binary_zap_roundtrip() {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_der = rustls_pki_types::CertificateDer::from(cert.cert.der().to_vec());
    let key_der = rustls_pki_types::PrivateKeyDer::Pkcs8(
        rustls_pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()),
    );

    let srv_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(tls_provider(true)))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], key_der)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(srv_cfg));

    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert_der).unwrap();
    let cli_cfg = Arc::new(
        rustls::ClientConfig::builder_with_provider(Arc::new(tls_provider(true)))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );

    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = ln.local_addr().unwrap().port();

    let server = tokio::spawn(async move {
        let (tcp, _) = ln.accept().await.unwrap();
        let mut tls = acceptor.accept(tcp).await.unwrap();
        let mut rx = Vec::new();
        let req = read_prefixed(&mut tls, &mut rx).await.unwrap().unwrap();
        let (method, promise, cap, body) = router_request_parts(&req).unwrap();
        assert_eq!(method, METHOD_ZAP_PING);
        assert_eq!(promise, 7);
        assert_eq!(cap, b"pq-cap");
        assert_eq!(body, b"hello-pq-9999");

        let resp = router_response(200, promise, b"pong-pq-9999");
        let mut wire = (resp.len() as u32).to_le_bytes().to_vec();
        wire.extend_from_slice(&resp);
        tls.write_all(&wire).await.unwrap();
        tls.flush().await.unwrap();
    });

    let mut client = ZapTransport::connect_pq_tcp_with_config("localhost", port, cli_cfg)
        .await
        .unwrap();
    assert!(client.is_pq_tcp());
    assert!(!client.is_ws());

    let env = router_request(METHOD_ZAP_PING, 7, b"pq-cap", b"hello-pq-9999");
    client.send_binary(&env).await.unwrap();
    let raw = client.recv_binary().await.unwrap().unwrap();
    let (status, promise, body) = router_response_parts(&raw).unwrap();
    assert_eq!((status, promise, body), (200, 7, &b"pong-pq-9999"[..]));
    server.await.unwrap();
}

#[tokio::test]
async fn http_zap_sends_binary_post_v1_zap_and_decodes_single_and_framed_responses() {
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();

    let server = tokio::spawn(async move {
        for req_idx in 0..3usize {
            let (mut sock, _) = ln.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            let (head_end, content_len) = loop {
                let n = sock.read(&mut chunk).await.unwrap();
                assert!(n > 0);
                buf.extend_from_slice(&chunk[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let hdrs = String::from_utf8_lossy(&buf[..pos]);
                    let cl = hdrs
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.trim()
                                .eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    if buf.len() >= pos + 4 + cl {
                        break (pos + 4, cl);
                    }
                }
            };
            let hdr_text = String::from_utf8_lossy(&buf[..head_end]);
            let first_line = hdr_text.lines().next().unwrap();
            assert!(
                first_line.starts_with("POST /v1/zap HTTP/1.1"),
                "expected POST /v1/zap, got {first_line}"
            );
            assert!(
                hdr_text
                    .to_ascii_lowercase()
                    .contains("content-type: application/x-zap"),
                "missing application/x-zap header: {hdr_text}"
            );
            assert!(
                hdr_text.contains("Authorization: Bearer test-http-zap-tok"),
                "missing Authorization header on req #{req_idx}: {hdr_text}"
            );
            let body = &buf[head_end..head_end + content_len];
            let (method, promise, _, payload) = router_request_parts(body).unwrap();

            let resp_body = match req_idx {
                0 => {
                    assert_eq!(method, METHOD_ZAP_AUTH);
                    // Single raw ZAP envelope response
                    router_response(200, promise, &[ZAP_WIRE_V1])
                }
                1 => {
                    assert_eq!(method, METHOD_ZAP_TICKET);
                    let mut tk = vec![0x33u8; 48];
                    tk[0..4].copy_from_slice(ZAP_TICKET_MAGIC);
                    // Length-prefixed [u32 LE len][envelope] response
                    let env = router_response(200, promise, &tk);
                    let mut framed = (env.len() as u32).to_le_bytes().to_vec();
                    framed.extend_from_slice(&env);
                    framed
                }
                _ => {
                    assert_eq!(method, METHOD_ZAP_PING);
                    assert_eq!(payload, b"ping-http2");
                    assert!(
                        hdr_text.contains("X-Zap-Ticket:"),
                        "expected X-Zap-Ticket after ticket mint: {hdr_text}"
                    );
                    router_response(200, promise, b"pong-http2")
                }
            };
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/x-zap\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                resp_body.len()
            );
            sock.write_all(hdr.as_bytes()).await.unwrap();
            sock.write_all(&resp_body).await.unwrap();
        }
    });

    let mut client =
        ZapTransport::connect_http_zap(&format!("http://{addr}/v1/zap"), false).unwrap();
    assert!(client.is_http_zap());
    assert!(!client.is_ws());

    // 1. Auth (single raw ZAP envelope)
    client
        .send_binary(&router_request(
            METHOD_ZAP_AUTH,
            1,
            b"test-http-zap-tok",
            &[],
        ))
        .await
        .unwrap();
    let r1 = client.recv_binary().await.unwrap().unwrap();
    assert_eq!(router_response_parts(&r1).unwrap(), (200, 1, &[ZAP_WIRE_V1][..]));

    // 2. Ticket mint ([u32 LE len][envelope] response)
    client
        .send_binary(&router_request(
            METHOD_ZAP_TICKET,
            2,
            &[],
            &encode_ticket_req_bin(),
        ))
        .await
        .unwrap();
    let r2 = client.recv_binary().await.unwrap().unwrap();
    let (st2, p2, tk) = router_response_parts(&r2).unwrap();
    assert_eq!((st2, p2), (200, 2));
    assert!(is_session_ticket(tk));

    // 3. Ping carries both Bearer and X-Zap-Ticket
    client
        .send_binary(&router_request(METHOD_ZAP_PING, 3, &[], b"ping-http2"))
        .await
        .unwrap();
    let r3 = client.recv_event().await.unwrap();
    let ZapRecv::Binary(raw3) = r3 else {
        panic!("expected Binary frame, got {r3:?}");
    };
    assert_eq!(
        router_response_parts(&raw3).unwrap(),
        (200, 3, &b"pong-http2"[..])
    );

    server.await.unwrap();
}

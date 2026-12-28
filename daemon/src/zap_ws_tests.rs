// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

use super::*;
use tokio::net::TcpListener;
use zaphttp::{router_request, router_request_parts, router_response, router_response_parts};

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
    // Pure-PQ zap+pq:// derives both QUIC WebTransport and WSS endpoints.
    assert_eq!(
        quic_url_for("zap+pq://api.hanzo.ai", "/v1/zap").as_deref(),
        Some("https://zap.hanzo.ai/v1/zap")
    );
    assert_eq!(
        quic_url_for("zap+pq://zap.hanzo.ai:443", "/v1/zap").as_deref(),
        Some("https://zap.hanzo.ai:443/v1/zap")
    );
    assert_eq!(
        ws_url_for("zap+pq://zap.hanzo.ai", "/v1/ws").unwrap(),
        "wss://zap.hanzo.ai/v1/ws"
    );
    // Plaintext zap:// is rejected fail-closed.
    assert!(ws_url_for("zap://api.hanzo.ai", "/v1/ws").is_err());
    assert_eq!(quic_url_for("zap://api.hanzo.ai", "/v1/zap"), None);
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

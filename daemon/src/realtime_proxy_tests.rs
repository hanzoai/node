// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

use super::*;
use crate::app_services::AppServices;
use crate::auth::Verifier;
use crate::engine::Engine;
use crate::pins::Pins;
use crate::table::Table;
use base64::Engine as _;
use ring::digest;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tokio::net::TcpListener;

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const OP_TEXT: u8 = 0x1;
const OP_BIN: u8 = 0x2;
const OP_CLOSE: u8 = 0x8;
const OP_PING: u8 = 0x9;
const OP_PONG: u8 = 0xA;

#[derive(Debug, Clone)]
struct CapturedUpgrade {
    target: String,
    headers: HashMap<String, String>,
}

fn ws_accept(key: &str) -> String {
    let mut ctx = digest::Context::new(&digest::SHA1_FOR_LEGACY_USE_ONLY);
    ctx.update(key.as_bytes());
    ctx.update(WS_GUID.as_bytes());
    base64::engine::general_purpose::STANDARD.encode(ctx.finish().as_ref())
}

async fn write_ws_frame(
    s: &mut TcpStream,
    opcode: u8,
    payload: &[u8],
    mask: Option<[u8; 4]>,
) -> io::Result<()> {
    let mut out = Vec::with_capacity(14 + payload.len());
    out.push(0x80 | (opcode & 0x0F));
    let mask_bit = if mask.is_some() { 0x80 } else { 0x00 };
    let len = payload.len();
    if len < 126 {
        out.push(mask_bit | (len as u8));
    } else if len <= 65535 {
        out.push(mask_bit | 126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(mask_bit | 127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
    if let Some(m) = mask {
        out.extend_from_slice(&m);
        for (i, &b) in payload.iter().enumerate() {
            out.push(b ^ m[i & 3]);
        }
    } else {
        out.extend_from_slice(payload);
    }
    s.write_all(&out).await?;
    s.flush().await
}

async fn read_ws_frame(s: &mut TcpStream) -> io::Result<Option<(u8, Vec<u8>)>> {
    let mut hdr = [0u8; 2];
    match s.read_exact(&mut hdr).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let opcode = hdr[0] & 0x0F;
    let masked = (hdr[1] & 0x80) != 0;
    let mut len = (hdr[1] & 0x7F) as usize;
    if len == 126 {
        let mut ext = [0u8; 2];
        s.read_exact(&mut ext).await?;
        len = u16::from_be_bytes(ext) as usize;
    } else if len == 127 {
        let mut ext = [0u8; 8];
        s.read_exact(&mut ext).await?;
        len = u64::from_be_bytes(ext) as usize;
    }
    let mut mask = [0u8; 4];
    if masked {
        s.read_exact(&mut mask).await?;
    }
    let mut payload = vec![0u8; len];
    if len > 0 {
        s.read_exact(&mut payload).await?;
    }
    if masked {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask[i & 3];
        }
    }
    Ok(Some((opcode, payload)))
}

async fn read_http_head(s: &mut TcpStream) -> io::Result<String> {
    let mut buf = Vec::with_capacity(512);
    let mut b = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        s.read_exact(&mut b).await?;
        buf.push(b[0]);
        assert!(buf.len() < 16 * 1024);
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// Spins up an in-process mock `hanzo-engine` RFC 6455 WebSocket server on `127.0.0.1:0`.
async fn spawn_mock_engine() -> (
    u16,
    Arc<Mutex<Vec<CapturedUpgrade>>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let captured_srv = Arc::clone(&captured);

    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            let _ = s.set_nodelay(true);
            let cap = Arc::clone(&captured_srv);
            tokio::spawn(async move {
                let Ok(head) = read_http_head(&mut s).await else {
                    return;
                };
                let mut lines = head.split("\r\n");
                let first = lines.next().unwrap_or("");
                let target = first.split_whitespace().nth(1).unwrap_or("").to_string();
                let mut headers = HashMap::new();
                for line in lines {
                    if let Some((k, v)) = line.split_once(':') {
                        headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                    }
                }
                let key = headers.get("sec-websocket-key").cloned().unwrap_or_default();
                let proto = headers.get("sec-websocket-protocol").cloned();
                cap.lock().unwrap().push(CapturedUpgrade { target, headers });

                let accept = ws_accept(&key);
                let mut resp = format!(
                    "HTTP/1.1 101 Switching Protocols\r\n\
                     Upgrade: websocket\r\n\
                     Connection: Upgrade\r\n\
                     Sec-WebSocket-Accept: {accept}\r\n"
                );
                if let Some(p) = proto {
                    resp.push_str(&format!("Sec-WebSocket-Protocol: {p}\r\n"));
                }
                resp.push_str("\r\n");
                if s.write_all(resp.as_bytes()).await.is_err() {
                    return;
                }
                let _ = s.flush().await;

                while let Ok(Some((opcode, payload))) = read_ws_frame(&mut s).await {
                    match opcode {
                        OP_TEXT | OP_BIN => {
                            if write_ws_frame(&mut s, opcode, &payload, None).await.is_err() {
                                break;
                            }
                        }
                        OP_PING => {
                            if write_ws_frame(&mut s, OP_PONG, &payload, None).await.is_err() {
                                break;
                            }
                        }
                        OP_CLOSE => {
                            let _ = write_ws_frame(&mut s, OP_CLOSE, &payload, None).await;
                            break;
                        }
                        _ => {}
                    }
                }
            });
        }
    });

    (port, captured, handle)
}

fn make_test_daemon(engine_port: Option<u16>) -> Arc<Daemon> {
    let engine = Arc::new(Engine::new(Arc::new(Pins::of("{}", "{}"))));
    engine.set_port_for_test(engine_port);
    Arc::new(Daemon {
        table: Arc::new(Table::new(vec![])),
        verifier: Arc::new(Verifier::new("https://hanzo.ai".into())),
        engine,
        apps: Arc::new(AppServices::new()),
        events: crate::events::StateBus::detached(),
        si_at_home: None,
    })
}

async fn connect_ws(
    addr: std::net::SocketAddr,
    target: &str,
    extra_headers: &[(&str, &str)],
) -> (TcpStream, String, String) {
    let mut s = TcpStream::connect(addr).await.unwrap();
    let _ = s.set_nodelay(true);
    let key = "dGhlIHNhbXBsZSBub25jZQ==";
    let mut req = format!(
        "GET {target} HTTP/1.1\r\n\
         Host: 127.0.0.1:{}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: {key}\r\n\
         Sec-WebSocket-Version: 13\r\n",
        addr.port()
    );
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).await.unwrap();
    s.flush().await.unwrap();
    let resp = read_http_head(&mut s).await.unwrap();
    (s, resp, ws_accept(key))
}

fn percentile_us(sorted: &[f64], pct: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() as f64 * pct).ceil() as usize)
        .saturating_sub(1)
        .min(sorted.len() - 1);
    sorted[idx]
}

async fn run_direct_proxy_call(
    peer_is_loopback: bool,
    target: &str,
    headers: Vec<(String, String)>,
    daemon: Arc<Daemon>,
) -> (u16, String) {
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    let target_owned = target.to_string();
    let srv = tokio::spawn(async move {
        let (c, _) = ln.accept().await.unwrap();
        let _ = proxy_upgrade(c, peer_is_loopback, &target_owned, &headers, &[], &daemon).await;
    });
    let mut client = TcpStream::connect(addr).await.unwrap();
    let mut buf = Vec::new();
    client.read_to_end(&mut buf).await.unwrap();
    srv.await.unwrap();
    let raw = String::from_utf8_lossy(&buf).into_owned();
    let status = parse_status_code(raw.as_bytes());
    (status, raw)
}

#[tokio::test]
async fn realtime_proxy_e2e_full_duplex_benchmark() {
    let (mock_port, captured, mock_handle) = spawn_mock_engine().await;
    let daemon = make_test_daemon(Some(mock_port));

    let http_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = http_ln.local_addr().unwrap();
    let http_srv = tokio::spawn(crate::http::serve(http_ln, daemon.clone()));

    // 1. Verify /v1/realtime, /v1/voice, /v1/ai/realtime (+ /v1/ai/voice, /v1/engine/*)
    //    rewrite cleanly with query string and WS + OpenAI-Beta headers intact.
    let cases = [
        (
            "/v1/realtime?model=zen7&voice=clone:abc",
            "/v1/realtime?model=zen7&voice=clone:abc",
        ),
        (
            "/v1/voice?model=zen7&voice=clone:abc",
            "/v1/voice?model=zen7&voice=clone:abc",
        ),
        (
            "/v1/ai/realtime?model=zen7&voice=clone:abc",
            "/v1/realtime?model=zen7&voice=clone:abc",
        ),
        (
            "/v1/ai/voice?model=zen7&voice=clone:abc",
            "/v1/voice?model=zen7&voice=clone:abc",
        ),
        (
            "/v1/engine/realtime?model=zen7&voice=clone:abc",
            "/v1/realtime?model=zen7&voice=clone:abc",
        ),
        (
            "/v1/engine/voice?model=zen7&voice=clone:abc",
            "/v1/voice?model=zen7&voice=clone:abc",
        ),
    ];

    for (req_target, expected_upstream) in cases {
        let (mut ws, resp, expected_accept) = connect_ws(
            http_addr,
            req_target,
            &[
                ("OpenAI-Beta", "realtime=v1"),
                ("Sec-WebSocket-Protocol", "realtime"),
                ("Sec-WebSocket-Extensions", "permessage-deflate"),
                ("Origin", "https://hanzo.app"),
                ("Authorization", "Bearer sk-local-strip-me"),
            ],
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 101 Switching Protocols\r\n"),
            "{req_target} expected 101, got: {resp}"
        );
        assert!(
            resp.contains(&format!("Sec-WebSocket-Accept: {expected_accept}\r\n")),
            "RFC 6455 Sec-WebSocket-Accept mismatch for {req_target}"
        );

        // Verify mock engine received exact rewritten path + query + WS headers, with Origin/Authorization stripped.
        let last = captured.lock().unwrap().last().cloned().unwrap();
        assert_eq!(last.target, expected_upstream);
        assert_eq!(
            last.headers.get("openai-beta").map(String::as_str),
            Some("realtime=v1")
        );
        assert_eq!(
            last.headers.get("sec-websocket-protocol").map(String::as_str),
            Some("realtime")
        );
        assert_eq!(
            last.headers.get("sec-websocket-extensions").map(String::as_str),
            Some("permessage-deflate")
        );
        assert!(!last.headers.contains_key("authorization"));
        assert!(!last.headers.contains_key("origin"));

        // Verify JSON text frames (barge-in `response.cancel` + `input_video_frame.delta`) & binary PCM16 roundtrip.
        let cancel_msg = br#"{"type":"response.cancel"}"#;
        write_ws_frame(&mut ws, OP_TEXT, cancel_msg, Some([0x12, 0x34, 0x56, 0x78]))
            .await
            .unwrap();
        let (op, echoed) = read_ws_frame(&mut ws).await.unwrap().unwrap();
        assert_eq!((op, echoed.as_slice()), (OP_TEXT, cancel_msg.as_slice()));

        let video_msg = br#"{"type":"input_video_frame.delta","seq":1,"mime":"image/jpeg"}"#;
        write_ws_frame(&mut ws, OP_TEXT, video_msg, Some([0x9A, 0xBC, 0xDE, 0xF0]))
            .await
            .unwrap();
        let (op, echoed) = read_ws_frame(&mut ws).await.unwrap().unwrap();
        assert_eq!((op, echoed.as_slice()), (OP_TEXT, video_msg.as_slice()));

        // Clean Close frame propagation.
        write_ws_frame(&mut ws, OP_CLOSE, &1000u16.to_be_bytes(), Some([1, 2, 3, 4]))
            .await
            .unwrap();
        let (op, _) = read_ws_frame(&mut ws).await.unwrap().unwrap();
        assert_eq!(op, OP_CLOSE);
    }

    // 2. Security gates: bad Origin -> 403, non-loopback without/invalid bearer -> 401, missing engine -> 503.
    let (_, bad_origin_resp, _) = connect_ws(
        http_addr,
        "/v1/realtime?model=zen7",
        &[("Origin", "https://evil.example")],
    )
    .await;
    assert!(
        bad_origin_resp.starts_with("HTTP/1.1 403 Forbidden\r\n"),
        "expected 403 on bad Origin, got: {bad_origin_resp}"
    );

    let base_headers = vec![
        ("Host".into(), "127.0.0.1:3690".into()),
        ("Upgrade".into(), "websocket".into()),
        ("Connection".into(), "Upgrade".into()),
        ("Sec-WebSocket-Key".into(), "dGhlIHNhbXBsZSBub25jZQ==".into()),
        ("Sec-WebSocket-Version".into(), "13".into()),
    ];
    let (st_remote_noauth, _) =
        run_direct_proxy_call(false, "/v1/realtime", base_headers.clone(), daemon.clone()).await;
    assert_eq!(st_remote_noauth, 401, "non-loopback without bearer must return 401");

    let mut bad_bearer_headers = base_headers.clone();
    bad_bearer_headers.push(("Authorization".into(), "Bearer not-a-valid-jwt".into()));
    let (st_remote_badauth, _) =
        run_direct_proxy_call(false, "/v1/realtime", bad_bearer_headers, daemon.clone()).await;
    assert_eq!(st_remote_badauth, 401, "non-loopback with invalid bearer must return 401");

    let mut evil_host_headers = base_headers.clone();
    evil_host_headers[0] = ("Host".into(), "evil.example:3690".into());
    let (st_evil_host, _) =
        run_direct_proxy_call(true, "/v1/realtime", evil_host_headers, daemon.clone()).await;
    assert_eq!(st_evil_host, 403, "loopback with non-loopback Host must return 403");

    let no_engine_daemon = make_test_daemon(None);
    let (st_503, raw_503) =
        run_direct_proxy_call(true, "/v1/realtime?model=zen7", base_headers, no_engine_daemon)
            .await;
    assert_eq!(st_503, 503, "missing engine must return 503, got: {raw_503}");
    assert!(raw_503.contains("application/json"));
    assert!(raw_503.contains("hanzo-engine is not running"));

    // 3. Full-duplex latency benchmark: 100 x 20ms PCM16 WebSocket frames (640 B each).
    const FRAMES: usize = 100;
    const WARMUP: usize = 10;
    let pcm16_frame: Vec<u8> = (0..640).map(|i| ((i * 37) & 0xFF) as u8).collect();
    let mask = [0x37, 0xFA, 0x21, 0x3D];

    // Direct baseline (client <-> mock engine, no proxy)
    let mock_addr: std::net::SocketAddr = ([127, 0, 0, 1], mock_port).into();
    let (mut direct_ws, direct_resp, _) = connect_ws(mock_addr, "/v1/realtime?model=zen7", &[]).await;
    assert!(direct_resp.starts_with("HTTP/1.1 101"));
    for _ in 0..WARMUP {
        write_ws_frame(&mut direct_ws, OP_BIN, &pcm16_frame, Some(mask))
            .await
            .unwrap();
        let _ = read_ws_frame(&mut direct_ws).await.unwrap().unwrap();
    }
    let mut direct_rtt_us = Vec::with_capacity(FRAMES);
    for _ in 0..FRAMES {
        let t0 = Instant::now();
        write_ws_frame(&mut direct_ws, OP_BIN, &pcm16_frame, Some(mask))
            .await
            .unwrap();
        let (op, echoed) = read_ws_frame(&mut direct_ws).await.unwrap().unwrap();
        let elapsed_us = t0.elapsed().as_secs_f64() * 1_000_000.0;
        assert_eq!((op, echoed.len()), (OP_BIN, 640));
        direct_rtt_us.push(elapsed_us);
    }
    let _ = write_ws_frame(&mut direct_ws, OP_CLOSE, &1000u16.to_be_bytes(), Some(mask)).await;

    // Proxied path (client <-> hanzod realtime_proxy <-> mock engine)
    let (mut proxied_ws, proxied_resp, _) = connect_ws(
        http_addr,
        "/v1/realtime?model=zen7&voice=clone:abc",
        &[("OpenAI-Beta", "realtime=v1")],
    )
    .await;
    assert!(proxied_resp.starts_with("HTTP/1.1 101"));
    for _ in 0..WARMUP {
        write_ws_frame(&mut proxied_ws, OP_BIN, &pcm16_frame, Some(mask))
            .await
            .unwrap();
        let _ = read_ws_frame(&mut proxied_ws).await.unwrap().unwrap();
    }
    let mut proxied_rtt_us = Vec::with_capacity(FRAMES);
    for _ in 0..FRAMES {
        let t0 = Instant::now();
        write_ws_frame(&mut proxied_ws, OP_BIN, &pcm16_frame, Some(mask))
            .await
            .unwrap();
        let (op, echoed) = read_ws_frame(&mut proxied_ws).await.unwrap().unwrap();
        let elapsed_us = t0.elapsed().as_secs_f64() * 1_000_000.0;
        assert_eq!((op, echoed.as_slice()), (OP_BIN, pcm16_frame.as_slice()));
        proxied_rtt_us.push(elapsed_us);
    }
    let _ = write_ws_frame(&mut proxied_ws, OP_CLOSE, &1000u16.to_be_bytes(), Some(mask)).await;

    direct_rtt_us.sort_by(|a, b| a.total_cmp(b));
    proxied_rtt_us.sort_by(|a, b| a.total_cmp(b));

    let direct_p50 = percentile_us(&direct_rtt_us, 0.50);
    let direct_p95 = percentile_us(&direct_rtt_us, 0.95);
    let proxied_p50 = percentile_us(&proxied_rtt_us, 0.50);
    let proxied_p95 = percentile_us(&proxied_rtt_us, 0.95);
    let hop_p50 = ((proxied_p50 - direct_p50).max(0.0)) / 2.0;
    let hop_p95 = ((proxied_p95 - direct_p95).max(0.0)) / 2.0;

    println!();
    println!("+----------------------------------+------------+------------+");
    println!("| Realtime WS Proxy Benchmark      |  p50 (µs)  |  p95 (µs)  |");
    println!("+----------------------------------+------------+------------+");
    println!(
        "| Direct 640B PCM16 RTT (n=100)    | {:>10.1} | {:>10.1} |",
        direct_p50, direct_p95
    );
    println!(
        "| Proxied 640B PCM16 RTT (n=100)   | {:>10.1} | {:>10.1} |",
        proxied_p50, proxied_p95
    );
    println!(
        "| Single Proxy Hop Overhead        | {:>10.1} | {:>10.1} |",
        hop_p50, hop_p95
    );
    println!("+----------------------------------+------------+------------+");

    assert!(
        hop_p50 < 250.0,
        "expected p50 proxy hop latency < 250 µs, got {hop_p50:.1} µs"
    );

    http_srv.abort();
    mock_handle.abort();
}

#[tokio::test]
async fn audio_speech_streams_raw_pcm16_bytes_with_target_rewrite() {
    let up_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_port = up_ln.local_addr().unwrap().port();
    let pcm_chunk0: Vec<u8> = (0..640).map(|i| ((i * 19 + 7) & 0xFF) as u8).collect();
    let pcm_chunk1: Vec<u8> = (0..640).map(|i| ((i * 53 + 3) & 0xFF) as u8).collect();
    let expected_pcm = [pcm_chunk0.as_slice(), pcm_chunk1.as_slice()].concat();

    let c0 = pcm_chunk0.clone();
    let c1 = pcm_chunk1.clone();
    let up_srv = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = up_ln.accept().await else { break };
            let _ = s.set_nodelay(true);
            let c0 = c0.clone();
            let c1 = c1.clone();
            tokio::spawn(async move {
                let head = read_http_head(&mut s).await.unwrap();
                let first = head.lines().next().unwrap_or("");
                assert!(
                    first.starts_with("POST /v1/audio/speech HTTP/1.1"),
                    "expected rewritten /v1/audio/speech, got {first}"
                );
                let cl: usize = head
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.trim().eq_ignore_ascii_case("content-length").then(|| v.trim().parse().ok()).flatten()
                    })
                    .unwrap_or(0);
                let mut req_body = vec![0u8; cl];
                if cl > 0 {
                    s.read_exact(&mut req_body).await.unwrap();
                }
                let parsed: serde_json::Value = serde_json::from_slice(&req_body).unwrap();
                assert_eq!(parsed["model"], "kokoro-82m", "TTS model must not be rewritten to LLM");

                s.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: audio/pcm\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();
                s.write_all(&c0).await.unwrap();
                s.flush().await.unwrap();
                s.write_all(&c1).await.unwrap();
                s.flush().await.unwrap();
            });
        }
    });

    let daemon = make_test_daemon(Some(up_port));
    let http_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = http_ln.local_addr().unwrap();
    let http_srv = tokio::spawn(crate::http::serve(http_ln, daemon));

    let req_body = br#"{"model":"kokoro-82m","voice":"af_heart","input":"hello","response_format":"pcm"}"#;
    for path in ["/v1/audio/speech", "/v1/ai/audio/speech", "/v1/engine/audio/speech"] {
        let mut s = TcpStream::connect(http_addr).await.unwrap();
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            http_addr.port(),
            req_body.len()
        );
        s.write_all(req.as_bytes()).await.unwrap();
        s.write_all(req_body).await.unwrap();
        s.flush().await.unwrap();
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).await.unwrap();
        let split = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let head_str = String::from_utf8_lossy(&resp[..split]);
        assert!(head_str.starts_with("HTTP/1.1 200 OK\r\n"), "{path}: {head_str}");
        assert!(head_str.contains("Content-Type: audio/pcm"), "{path}: {head_str}");
        assert_eq!(
            &resp[split + 4..],
            expected_pcm.as_slice(),
            "{path}: raw PCM16 chunks must stream byte-for-byte"
        );
    }

    http_srv.abort();
    up_srv.abort();
}

// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Unit and in-process mock-EVM/Native-RPC integration tests for `/v1/bridge/*`.

use super::logs::{decode_bridge_logs, event_topic0, normalize_tx_hash};
use super::registry::{build_routes, find_network, BRIDGE_NETWORKS};
use super::{query_param, BridgePlugin, BridgePluginConfig};
use crate::app_services::AppServices;
use crate::auth::Verifier;
use crate::daemon::{Daemon, Via};
use crate::engine::Engine;
use crate::pins::Pins;
use crate::safe_plugin::{
    CACHE_CONTROL_FRESH, CACHE_CONTROL_IMMUTABLE, CACHE_CONTROL_SHORT_STATE,
    CDN_CACHE_CONTROL_IMMUTABLE, CDN_CACHE_CONTROL_SHORT_STATE,
};
use crate::table::{Reply, Subsystem, Table};
use crate::zap::{Request, Response};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const BURN_TX_HASH: &str =
    "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const LOCK_TX_HASH: &str =
    "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const PENDING_TX_HASH: &str =
    "0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
const MISSING_TX_HASH: &str =
    "0xdddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
const BRIDGE_ADDR: &str = "0x1111111111111111111111111111111111111111";
const SENDER_ADDR: &str = "0x2222222222222222222222222222222222222222";
const TOKEN_ADDR: &str = "0x3333333333333333333333333333333333333333";
const RECIPIENT_ADDR: &str = "0x4444444444444444444444444444444444444444";

struct MockBridgeRpc {
    base_url: String,
    fail_bchain: Arc<AtomicBool>,
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for MockBridgeRpc {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

async fn read_http_request(stream: &mut TcpStream) -> Option<(String, String)> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let path = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .unwrap_or("/")
        .to_string();
    let content_len = head
        .lines()
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            if k.eq_ignore_ascii_case("content-length") {
                v.trim().parse::<usize>().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);
    while buf.len() < header_end + content_len {
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let body_end = (header_end + content_len).min(buf.len());
    let body = String::from_utf8_lossy(&buf[header_end..body_end]).into_owned();
    Some((path, body))
}

fn pad_addr(addr: &str) -> String {
    let raw = addr.strip_prefix("0x").unwrap_or(addr);
    format!("0x{:0>64}", raw.to_ascii_lowercase())
}

fn pad_u64(v: u64) -> String {
    format!("{v:064x}")
}

impl MockBridgeRpc {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let fail_bchain = Arc::new(AtomicBool::new(false));
        let fail_flag = fail_bchain.clone();

        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let fail_b = fail_flag.clone();
                tokio::spawn(async move {
                    let Some((path, body)) = read_http_request(&mut stream).await else {
                        return;
                    };
                    let parsed: Value = serde_json::from_str(&body).unwrap_or_default();
                    let id = parsed.get("id").cloned().unwrap_or(json!(1));
                    let method = parsed.get("method").and_then(|v| v.as_str()).unwrap_or("");
                    let params = parsed
                        .get("params")
                        .and_then(|v| v.as_array())
                        .cloned()
                        .unwrap_or_default();

                    let resp_body = handle_mock_rpc(&path, method, &params, &id, &fail_b);
                    let payload = serde_json::to_vec(&resp_body).unwrap();
                    let header = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        payload.len()
                    );
                    let _ = stream.write_all(header.as_bytes()).await;
                    let _ = stream.write_all(&payload).await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        Self {
            base_url: format!("http://{addr}"),
            fail_bchain,
            handle,
        }
    }

    fn config(&self) -> BridgePluginConfig {
        let mut cfg = BridgePluginConfig::default();
        cfg.native_base_url = self.base_url.clone();
        for net in BRIDGE_NETWORKS {
            cfg.rpc_overrides.insert(
                net.chain_id.to_string(),
                format!("{}/evm/{}", self.base_url, net.chain_id),
            );
        }
        cfg
    }
}

fn handle_mock_rpc(
    path: &str,
    method: &str,
    params: &[Value],
    id: &Value,
    fail_bchain: &AtomicBool,
) -> Value {
    match method {
        "eth_blockNumber" => {
            let h = match path {
                "/evm/96369" => "0x10a0b0",
                "/evm/200200" => "0x320",
                "/evm/36963" => "0x5500",
                "/evm/494949" => "0x42",
                _ => "0x10",
            };
            json!({ "jsonrpc": "2.0", "id": id, "result": h })
        }
        "qvm.getHeight" => {
            json!({ "jsonrpc": "2.0", "id": id, "result": { "height": 9001, "epoch": 12 } })
        }
        "bvm.getHeight" => {
            if fail_bchain.load(Ordering::SeqCst) {
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": { "code": -32601, "message": "no such chain: B" }
                })
            } else {
                json!({ "jsonrpc": "2.0", "id": id, "result": { "height": 420 } })
            }
        }
        "mvm.getCommittee" => {
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "epoch": 7,
                    "threshold": 3,
                    "members": [
                        { "nodeId": "NodeID-1" },
                        { "nodeId": "NodeID-2" },
                        { "nodeId": "NodeID-3" }
                    ]
                }
            })
        }
        "eth_getTransactionReceipt" => {
            let hash = params
                .first()
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if hash == BURN_TX_HASH && path == "/evm/96369" {
                let topic0 = event_topic0(
                    "BridgeBurned(bytes32,address,address,uint256,uint256,address,bool,uint256)",
                );
                let data = format!(
                    "0x{}{}{}{}{}",
                    pad_u64(5_000_000_000),
                    pad_u64(36963),
                    &pad_addr(RECIPIENT_ADDR)[2..],
                    pad_u64(0),
                    pad_u64(9)
                );
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "transactionHash": BURN_TX_HASH,
                        "blockNumber": "0x100",
                        "blockHash": "0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
                        "status": "0x1",
                        "from": SENDER_ADDR,
                        "to": BRIDGE_ADDR,
                        "logs": [{
                            "address": BRIDGE_ADDR,
                            "logIndex": "0x0",
                            "topics": [
                                topic0,
                                "0x9999999999999999999999999999999999999999999999999999999999999999",
                                pad_addr(TOKEN_ADDR),
                                pad_addr(SENDER_ADDR)
                            ],
                            "data": data
                        }]
                    }
                })
            } else if hash == LOCK_TX_HASH && path == "/evm/36963" {
                let topic0 = event_topic0("VaultDeposit(address,uint256,address)");
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "transactionHash": LOCK_TX_HASH,
                        "blockNumber": "0x200",
                        "blockHash": "0xabcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890",
                        "status": "0x1",
                        "from": SENDER_ADDR,
                        "to": BRIDGE_ADDR,
                        "logs": [{
                            "address": BRIDGE_ADDR,
                            "logIndex": "0x1",
                            "topics": [topic0, pad_addr(SENDER_ADDR), pad_addr(TOKEN_ADDR)],
                            "data": format!("0x{}", pad_u64(1_000_000))
                        }]
                    }
                })
            } else {
                json!({ "jsonrpc": "2.0", "id": id, "result": Value::Null })
            }
        }
        "eth_getTransactionByHash" => {
            let hash = params
                .first()
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if hash == PENDING_TX_HASH && path == "/evm/96369" {
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "hash": PENDING_TX_HASH,
                        "from": SENDER_ADDR,
                        "to": BRIDGE_ADDR,
                        "value": "0xde0b6b3a7640000"
                    }
                })
            } else {
                json!({ "jsonrpc": "2.0", "id": id, "result": Value::Null })
            }
        }
        _ => json!({ "jsonrpc": "2.0", "id": id, "result": Value::Null }),
    }
}

fn header_val<'a>(r: &'a Response, key: &str) -> Option<&'a str> {
    r.headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v.as_str())
}

fn assert_fresh(r: &Response, label: &str) {
    assert_eq!(header_val(r, "Cache-Control"), Some(CACHE_CONTROL_FRESH), "{label}");
    assert!(header_val(r, "CDN-Cache-Control").is_none(), "{label}");
}

fn assert_short_state(r: &Response, label: &str) {
    assert_eq!(
        header_val(r, "Cache-Control"),
        Some(CACHE_CONTROL_SHORT_STATE),
        "{label}"
    );
    assert_eq!(
        header_val(r, "CDN-Cache-Control"),
        Some(CDN_CACHE_CONTROL_SHORT_STATE),
        "{label}"
    );
}

fn assert_immutable(r: &Response, label: &str) {
    assert_eq!(
        header_val(r, "Cache-Control"),
        Some(CACHE_CONTROL_IMMUTABLE),
        "{label}"
    );
    assert_eq!(
        header_val(r, "CDN-Cache-Control"),
        Some(CDN_CACHE_CONTROL_IMMUTABLE),
        "{label}"
    );
}

async fn call_bridge(plugin: &BridgePlugin, method: &str, target: &str) -> Response {
    let req = Request {
        method: method.into(),
        target: target.into(),
        headers: vec![],
        body: vec![],
    };
    let Reply::Whole(resp) = plugin.frame("", req).await.unwrap() else {
        panic!("expected whole reply");
    };
    resp
}

#[test]
fn unit_registry_routes_and_log_decoder() {
    assert!(find_network("96369").is_some());
    assert!(find_network("LUX_MAINNET").is_some());
    assert!(find_network("494949").is_some());
    assert!(find_network("unknown").is_none());

    assert_eq!(
        query_param("/v1/bridge/swaps/0x1?chain_id=96369&foo=bar", "chain_id"),
        Some("96369")
    );
    assert!(normalize_tx_hash(BURN_TX_HASH).is_some());
    assert!(normalize_tx_hash("0x1234").is_none());

    let routes = build_routes();
    assert!(routes.iter().any(|r| {
        r.source_chain_id == "96369"
            && r.destination_chain_id == "36963"
            && r.mechanism == "lock_mint"
    }));
    assert!(routes.iter().any(|r| {
        r.source_chain_id == "36963"
            && r.destination_chain_id == "96369"
            && r.mechanism == "burn_unlock"
    }));
    assert!(routes.iter().any(|r| {
        r.source_chain_id == "96369"
            && r.destination_chain_id == "494949"
            && r.mechanism == "lock_mint"
    }));
    assert!(routes.iter().all(|r| r.settlement == "native-bmq-mpc"));

    // Verify decode_bridge_logs ignores unknown topics cleanly.
    let empty = decode_bridge_logs(&json!({
        "logs": [{ "address": BRIDGE_ADDR, "topics": ["0x0000000000000000000000000000000000000000000000000000000000000000"], "data": "0x" }]
    }));
    assert!(empty.is_empty());
}

#[tokio::test]
async fn all_bridge_routes_cache_tiers_and_swap_decoding_verified() {
    let mock = MockBridgeRpc::start().await;
    let plugin = BridgePlugin::new(mock.config());

    // 1. GET /v1/bridge/health [Fresh]
    let r = call_bridge(&plugin, "GET", "/v1/bridge/health").await;
    assert_eq!(r.status, 200);
    assert_fresh(&r, "bridge health");
    let v: Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(v["stateless"], true);
    assert_eq!(v["dbFree"], true);
    assert_eq!(v["centralizedSigning"], false);

    // 2. GET /v1/bridge/networks [ShortState]
    let r = call_bridge(&plugin, "GET", "/v1/bridge/networks").await;
    assert_eq!(r.status, 200);
    assert_short_state(&r, "bridge networks");
    let v: Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["count"], 7);
    let ids: Vec<&str> = v["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n["chain_id"].as_str().unwrap())
        .collect();
    for expected in ["96369", "96368", "200200", "200201", "36963", "36962", "494949"] {
        assert!(ids.contains(&expected), "missing bridge network {expected}");
    }
    let r_main = call_bridge(&plugin, "GET", "/v1/bridge/networks?version=mainnet").await;
    let vm: Value = serde_json::from_slice(&r_main.body).unwrap();
    assert_eq!(vm["count"], 4);

    // 3. GET /v1/bridge/tokens [Immutable]
    let r = call_bridge(&plugin, "GET", "/v1/bridge/tokens").await;
    assert_eq!(r.status, 200);
    assert_immutable(&r, "bridge tokens");
    let v: Value = serde_json::from_slice(&r.body).unwrap();
    assert!(v["count"].as_u64().unwrap() >= 10);

    let r_hanzo = call_bridge(&plugin, "GET", "/v1/bridge/tokens?chain_id=36963").await;
    assert_immutable(&r_hanzo, "bridge tokens filtered");
    let vh: Value = serde_json::from_slice(&r_hanzo.body).unwrap();
    assert!(vh["data"]
        .as_array()
        .unwrap()
        .iter()
        .all(|t| t["chain_id"] == "36963"));

    // 4. GET /v1/bridge/routes [Immutable]
    let r = call_bridge(&plugin, "GET", "/v1/bridge/routes?source_chain_id=96369").await;
    assert_eq!(r.status, 200);
    assert_immutable(&r, "bridge routes");
    let v: Value = serde_json::from_slice(&r.body).unwrap();
    assert!(v["count"].as_u64().unwrap() >= 6);
    assert!(v["data"]
        .as_array()
        .unwrap()
        .iter()
        .all(|rt| rt["source_chain_id"] == "96369"));

    // 5. GET /v1/bridge/native-status [ShortState] — all RPCs responding
    let r = call_bridge(&plugin, "GET", "/v1/bridge/native-status").await;
    assert_eq!(r.status, 200);
    assert_short_state(&r, "bridge native-status");
    let v: Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["driver"], "native-bmq");
    assert_eq!(v["signing_enabled"], false);
    assert_eq!(v["rpcs_available"], true);
    assert_eq!(v["fully_native_ready"], false);
    assert_eq!(v["deposits_enabled"], false);
    assert_eq!(v["healthy_native_chains"], 3);
    assert_eq!(v["healthy_evm_chains"], 7);
    assert_eq!(v["native_chains"]["Q"]["height"], 9001);
    assert_eq!(v["native_chains"]["B"]["height"], 420);
    assert_eq!(v["native_chains"]["M"]["committee_size"], 3);

    // Graceful degradation when B-Chain returns RPC error
    mock.fail_bchain.store(true, Ordering::SeqCst);
    let r_deg = call_bridge(&plugin, "GET", "/v1/bridge/native-status").await;
    assert_eq!(r_deg.status, 200);
    assert_short_state(&r_deg, "bridge native-status degraded");
    let vd: Value = serde_json::from_slice(&r_deg.body).unwrap();
    assert_eq!(vd["rpcs_available"], false);
    assert_eq!(vd["signing_enabled"], false);
    assert_eq!(vd["deposits_enabled"], false);
    assert_eq!(vd["fully_native_ready"], false);
    assert_eq!(vd["healthy_native_chains"], 2);
    assert_eq!(vd["native_chains"]["B"]["ok"], false);
    assert_eq!(vd["native_chains"]["Q"]["ok"], true);

    // 6. GET /v1/bridge/swaps/:tx_hash
    // Finalized BridgeBurned receipt → Immutable
    let r = call_bridge(&plugin, "GET", &format!("/v1/bridge/swaps/{BURN_TX_HASH}")).await;
    assert_eq!(r.status, 200);
    assert_immutable(&r, "bridge swap finalized burn");
    let v: Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["data"]["chain_id"], "96369");
    assert_eq!(v["data"]["status"], "burned");
    assert_eq!(v["data"]["action"], "burn_unlock");
    assert_eq!(v["data"]["finalized"], true);
    assert_eq!(v["data"]["events"][0]["event"], "BridgeBurned");
    assert_eq!(v["data"]["events"][0]["amount"], "5000000000");
    assert_eq!(v["data"]["events"][0]["destination_chain_id"], "36963");
    assert_eq!(v["data"]["events"][0]["recipient"], RECIPIENT_ADDR);

    // Finalized VaultDeposit receipt with explicit ?chain_id=36963 → Immutable
    let r = call_bridge(
        &plugin,
        "GET",
        &format!("/v1/bridge/swaps/{LOCK_TX_HASH}?chain_id=36963"),
    )
    .await;
    assert_eq!(r.status, 200);
    assert_immutable(&r, "bridge swap finalized lock");
    let v: Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["data"]["status"], "locked");
    assert_eq!(v["data"]["action"], "lock_mint");
    assert_eq!(v["data"]["events"][0]["event"], "VaultDeposit");
    assert_eq!(v["data"]["events"][0]["amount"], "1000000");

    // Pending mempool tx → ShortState
    let r = call_bridge(&plugin, "GET", &format!("/v1/bridge/swaps/{PENDING_TX_HASH}")).await;
    assert_eq!(r.status, 200);
    assert_short_state(&r, "bridge swap pending");
    let v: Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["data"]["status"], "pending");
    assert_eq!(v["data"]["finalized"], false);

    // Validation & error guards
    let r_miss = call_bridge(&plugin, "GET", &format!("/v1/bridge/swaps/{MISSING_TX_HASH}")).await;
    assert_eq!(r_miss.status, 404);
    assert_fresh(&r_miss, "bridge swap 404");

    let r_bad_chain = call_bridge(
        &plugin,
        "GET",
        &format!("/v1/bridge/swaps/{BURN_TX_HASH}?chain_id=999999"),
    )
    .await;
    assert_eq!(r_bad_chain.status, 404);

    assert_eq!(
        call_bridge(&plugin, "GET", "/v1/bridge/swaps/not-a-hash")
            .await
            .status,
        400
    );
    assert_eq!(
        call_bridge(&plugin, "POST", "/v1/bridge/networks")
            .await
            .status,
        405
    );
    let legacy_about = format!("/v1/bridge/{}/networks", "about");
    assert_eq!(call_bridge(&plugin, "GET", &legacy_about).await.status, 404);
}

#[tokio::test]
async fn permissionless_http_access_via_daemon_and_listener() {
    let mock = MockBridgeRpc::start().await;
    let sub: Arc<dyn Subsystem> = Arc::new(BridgePlugin::new(mock.config()));
    let table = Arc::new(Table::new(vec![sub]));
    assert!(table.validate_canonical_prefixes().is_ok());

    let daemon = Arc::new(Daemon {
        table,
        verifier: Arc::new(Verifier::new("https://hanzo.ai".into())),
        engine: Arc::new(Engine::new(Arc::new(Pins::of("{}", "{}")))),
        apps: Arc::new(AppServices::new()),
        events: crate::events::StateBus::detached(),
        si_at_home: None,
    });

    let (Reply::Whole(resp), _) = daemon
        .handle(
            Via::Http,
            Request {
                method: "GET".into(),
                target: "/v1/bridge/routes".into(),
                headers: vec![],
                body: vec![],
            },
        )
        .await
    else {
        panic!("expected whole reply");
    };
    assert_eq!(resp.status, 200);
    assert_immutable(&resp, "daemon http bridge routes");

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(crate::http::serve(listener, daemon));

    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(b"GET /v1/bridge/health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        .await
        .unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.unwrap();
    let text = String::from_utf8_lossy(&out);
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text}");
    assert!(text.contains("Cache-Control: no-store\r\n"), "{text}");
    assert!(text.contains("\"service\":\"hanzod-bridge-plugin\""), "{text}");

    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(b"GET /v1/bridge/native-status HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        .await
        .unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.unwrap();
    let text = std::str::from_utf8(&out).unwrap();
    let (headers, body) = text.split_once("\r\n\r\n").unwrap();
    assert!(headers.starts_with("HTTP/1.1 200 OK\r\n"));
    let status: Value = serde_json::from_str(body).unwrap();
    assert_eq!(status["rpcs_available"], true);
    assert_eq!(status["fully_native_ready"], false);
    assert_eq!(status["signing_enabled"], false);
    assert_eq!(status["deposits_enabled"], false);

    srv.abort();
}

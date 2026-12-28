// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Unit tests and shared mock EVM/Native JSON-RPC test harness for `/v1/explorer/*`.

use super::cache::{PositiveContractCache, StatsCoalescer};
use super::chains::{find_chain, ChainKind};
use super::handlers::{parse_block_ref, BlockRef};
use super::{ExplorerPlugin, ExplorerPluginConfig};
use crate::safe_plugin::{
    CACHE_CONTROL_FRESH, CACHE_CONTROL_IMMUTABLE, CACHE_CONTROL_SHORT_STATE,
    CDN_CACHE_CONTROL_IMMUTABLE, CDN_CACHE_CONTROL_SHORT_STATE,
};
use crate::table::{Reply, Subsystem};
use crate::zap::{Request, Response};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

pub const BLOCK_HASH_100: &str =
    "0x1111111111111111111111111111111111111111111111111111111111111111";
pub const CONFIRMED_TX_HASH: &str =
    "0x2222222222222222222222222222222222222222222222222222222222222222";
pub const PENDING_TX_HASH: &str =
    "0x3333333333333333333333333333333333333333333333333333333333333333";
pub const MISSING_TX_HASH: &str =
    "0x4444444444444444444444444444444444444444444444444444444444444444";
pub const CONTRACT_ADDR: &str = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
pub const EOA_ADDR: &str = "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
pub const CREATE2_ADDR: &str = "0xcccccccccccccccccccccccccccccccccccccccc";
const MINER_ADDR: &str = "0xdddddddddddddddddddddddddddddddddddddddd";

pub struct MockExplorerRpc {
    pub base_url: String,
    pub block_num_calls: Arc<AtomicUsize>,
    pub get_code_calls: Arc<AtomicUsize>,
    pub flake_get_code: Arc<AtomicBool>,
    pub deploy_create2: Arc<AtomicBool>,
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for MockExplorerRpc {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

impl MockExplorerRpc {
    pub async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let block_num_calls = Arc::new(AtomicUsize::new(0));
        let get_code_calls = Arc::new(AtomicUsize::new(0));
        let flake_get_code = Arc::new(AtomicBool::new(false));
        let deploy_create2 = Arc::new(AtomicBool::new(false));

        let bn = block_num_calls.clone();
        let gc = get_code_calls.clone();
        let fk = flake_get_code.clone();
        let c2 = deploy_create2.clone();

        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let bn = bn.clone();
                let gc = gc.clone();
                let fk = fk.clone();
                let c2 = c2.clone();
                tokio::spawn(async move {
                    let Some((_, body)) = read_http_request(&mut stream).await else {
                        return;
                    };
                    let parsed: Value = serde_json::from_str(&body).unwrap_or_default();
                    let id = parsed.get("id").cloned().unwrap_or(json!(1));
                    let method = parsed.get("method").and_then(|v| v.as_str()).unwrap_or("");
                    let params = parsed.get("params").cloned().unwrap_or(Value::Null);

                    if method == "eth_blockNumber" {
                        tokio::time::sleep(Duration::from_millis(25)).await;
                        bn.fetch_add(1, Ordering::SeqCst);
                    }
                    let resp_body = handle_mock_rpc(method, &params, &id, &gc, &fk, &c2);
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
            block_num_calls,
            get_code_calls,
            flake_get_code,
            deploy_create2,
            handle,
        }
    }

    pub fn config(&self) -> ExplorerPluginConfig {
        let mut cfg = ExplorerPluginConfig::default();
        cfg.default_evm_rpc_override = Some(format!("{}/evm", self.base_url));
        cfg.native_base_url = self.base_url.clone();
        cfg
    }
}

async fn read_http_request(stream: &mut tokio::net::TcpStream) -> Option<(String, String)> {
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

fn mock_block_json(num_hex: &str, hash: &str) -> Value {
    json!({
        "number": num_hex,
        "hash": hash,
        "parentHash": "0x0000000000000000000000000000000000000000000000000000000000000099",
        "miner": MINER_ADDR,
        "timestamp": "0x67700000",
        "gasLimit": "0x1c9c380",
        "gasUsed": "0x5208",
        "baseFeePerGas": "0x5d21dba00",
        "transactions": [CONFIRMED_TX_HASH]
    })
}

fn handle_mock_rpc(
    method: &str,
    params: &Value,
    id: &Value,
    get_code_calls: &AtomicUsize,
    flake_get_code: &AtomicBool,
    deploy_create2: &AtomicBool,
) -> Value {
    let arr = params.as_array().cloned().unwrap_or_default();
    match method {
        "eth_blockNumber" => json!({ "jsonrpc": "2.0", "id": id, "result": "0x64" }),
        "eth_gasPrice" => json!({ "jsonrpc": "2.0", "id": id, "result": "0x5d21dba00" }),
        "eth_chainId" => json!({ "jsonrpc": "2.0", "id": id, "result": "0x17871" }),
        "eth_getBlockByNumber" => {
            let tag = arr.first().and_then(|v| v.as_str()).unwrap_or("");
            match tag {
                "latest" | "pending" | "0x64" => {
                    json!({ "jsonrpc": "2.0", "id": id, "result": mock_block_json("0x64", BLOCK_HASH_100) })
                }
                _ => json!({ "jsonrpc": "2.0", "id": id, "result": Value::Null }),
            }
        }
        "eth_getBlockByHash" => {
            let h = arr
                .first()
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if h == BLOCK_HASH_100 {
                json!({ "jsonrpc": "2.0", "id": id, "result": mock_block_json("0x64", BLOCK_HASH_100) })
            } else {
                json!({ "jsonrpc": "2.0", "id": id, "result": Value::Null })
            }
        }
        "eth_getTransactionByHash" => {
            let h = arr
                .first()
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if h == CONFIRMED_TX_HASH {
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "hash": CONFIRMED_TX_HASH,
                        "from": EOA_ADDR,
                        "to": CONTRACT_ADDR,
                        "value": "0xde0b6b3a7640000",
                        "nonce": "0x5",
                        "gas": "0x5208",
                        "gasPrice": "0x5d21dba00",
                        "input": "0x"
                    }
                })
            } else if h == PENDING_TX_HASH {
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "hash": PENDING_TX_HASH,
                        "from": EOA_ADDR,
                        "to": CONTRACT_ADDR,
                        "value": "0x1",
                        "nonce": "0x6",
                        "gas": "0x5208",
                        "gasPrice": "0x5d21dba00",
                        "input": "0x"
                    }
                })
            } else {
                json!({ "jsonrpc": "2.0", "id": id, "result": Value::Null })
            }
        }
        "eth_getTransactionReceipt" => {
            let h = arr
                .first()
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if h == CONFIRMED_TX_HASH {
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "transactionHash": CONFIRMED_TX_HASH,
                        "blockNumber": "0x64",
                        "blockHash": BLOCK_HASH_100,
                        "transactionIndex": "0x0",
                        "gasUsed": "0x5208",
                        "status": "0x1",
                        "logs": []
                    }
                })
            } else {
                json!({ "jsonrpc": "2.0", "id": id, "result": Value::Null })
            }
        }
        "eth_getBalance" => {
            json!({ "jsonrpc": "2.0", "id": id, "result": "0x1bc16d674ec80000" })
        }
        "eth_getTransactionCount" => {
            json!({ "jsonrpc": "2.0", "id": id, "result": "0xc" })
        }
        "eth_getCode" => {
            get_code_calls.fetch_add(1, Ordering::SeqCst);
            let addr = arr
                .first()
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if flake_get_code.load(Ordering::SeqCst) {
                return json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": { "code": -32000, "message": "simulated rpc timeout" }
                });
            }
            if addr == CONTRACT_ADDR
                || (addr == CREATE2_ADDR && deploy_create2.load(Ordering::SeqCst))
            {
                json!({ "jsonrpc": "2.0", "id": id, "result": "0x6080604052" })
            } else {
                json!({ "jsonrpc": "2.0", "id": id, "result": "0x" })
            }
        }
        "qvm.getHeight" => json!({ "jsonrpc": "2.0", "id": id, "result": { "height": 555 } }),
        "qvm.getBlockByHeight" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": { "height": 555, "qblockHash": BLOCK_HASH_100 }
        }),
        _ => json!({ "jsonrpc": "2.0", "id": id, "result": Value::Null }),
    }
}

fn header_val<'a>(r: &'a Response, key: &str) -> Option<&'a str> {
    r.headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v.as_str())
}

pub fn assert_fresh(r: &Response, label: &str) {
    assert_eq!(header_val(r, "Cache-Control"), Some(CACHE_CONTROL_FRESH), "{label}");
    assert!(header_val(r, "CDN-Cache-Control").is_none(), "{label}");
}

pub fn assert_short_state(r: &Response, label: &str) {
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

pub fn assert_immutable(r: &Response, label: &str) {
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

pub async fn call_explorer(plugin: &ExplorerPlugin, method: &str, target: &str) -> Response {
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
fn unit_chain_lookup_block_ref_and_bounded_positive_cache() {
    assert_eq!(find_chain("96369").unwrap().slug, "cchain");
    assert_eq!(find_chain("lux").unwrap().chain_id, "96369");
    assert_eq!(find_chain("Q").unwrap().kind, ChainKind::Native);
    assert_eq!(find_chain("qchain").unwrap().chain_id, "Q");
    for native in ["Q", "B", "M", "F", "Z", "A"] {
        assert_eq!(find_chain(native).unwrap().kind, ChainKind::Native);
    }
    assert!(find_chain("nonexistent").is_none());

    assert_eq!(parse_block_ref("latest"), Some(BlockRef::Tag("latest")));
    assert_eq!(parse_block_ref("pending"), Some(BlockRef::Tag("pending")));
    assert_eq!(parse_block_ref("100"), Some(BlockRef::Number(100)));
    assert_eq!(parse_block_ref("0x64"), Some(BlockRef::Number(100)));
    assert_eq!(
        parse_block_ref(BLOCK_HASH_100),
        Some(BlockRef::Hash(BLOCK_HASH_100.to_string()))
    );
    assert_eq!(parse_block_ref("not-a-ref"), None);

    let cache = PositiveContractCache::new(2, Duration::from_secs(60));
    cache.record_contract("96369", "0x0000000000000000000000000000000000000001");
    cache.record_contract("96369", "0x0000000000000000000000000000000000000002");
    cache.record_contract("96369", "0x0000000000000000000000000000000000000003");
    assert_eq!(cache.len(), 2);
    assert!(cache.is_confirmed_contract("96369", "0x0000000000000000000000000000000000000003"));
    assert_eq!(cache.hit_count(), 1);
}

#[tokio::test]
async fn stats_coalescer_single_flights_concurrent_burst() {
    let coalescer = Arc::new(StatsCoalescer::new(Duration::from_secs(2)));
    let loads = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::new();
    for _ in 0..8 {
        let c = coalescer.clone();
        let l = loads.clone();
        handles.push(tokio::spawn(async move {
            c.get_or_load("96369", || async move {
                tokio::time::sleep(Duration::from_millis(30)).await;
                l.fetch_add(1, Ordering::SeqCst);
                Ok(json!({ "block_number": 100 }))
            })
            .await
        }));
    }
    for h in handles {
        let (val, _) = h.await.unwrap().unwrap();
        assert_eq!(val["block_number"], 100);
    }
    assert_eq!(
        loads.load(Ordering::SeqCst),
        1,
        "burst must coalesce to 1 RPC load"
    );
}

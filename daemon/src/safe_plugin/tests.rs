// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Unit tests for pure-Rust ABI encoding/decoding and mock EVM JSON-RPC server harness.

use super::abi::{
    decode_address_array, decode_address_word, decode_calldata, decode_string,
    decode_token_uri_metadata, decode_u256_decimal, decode_u64, encode_address_word,
    encode_balance_of, encode_get_modules_paginated, encode_token_of_owner_by_index,
    encode_u64_word, extract_tx_hash, normalize_address, SEL_DECIMALS, SEL_GET_OWNERS,
    SEL_GET_THRESHOLD, SEL_NAME, SEL_NONCE, SEL_PQ_MODE, SEL_PQ_PUBKEY_HASH, SEL_PQ_SCHEME,
    SEL_SYMBOL, SEL_TOKEN_URI, SEL_VERSION, SLOT_FALLBACK_HANDLER, SLOT_GUARD, SLOT_SINGLETON,
};
use super::chains::{find_chain, ZERO_ADDR};
use super::handlers::unix_secs_to_rfc3339;
use super::{
    SafePlugin, SafePluginConfig, CACHE_CONTROL_FRESH, CACHE_CONTROL_IMMUTABLE,
    CACHE_CONTROL_SHORT_STATE, CDN_CACHE_CONTROL_IMMUTABLE, CDN_CACHE_CONTROL_SHORT_STATE,
};
use crate::table::{Reply, Subsystem};
use crate::zap::{Request, Response};
use base64::Engine as _;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

pub(super) const SAFE_ADDR: &str = "0x1111111111111111111111111111111111111111";
pub(super) const OWNER_EOA: &str = "0x2222222222222222222222222222222222222222";
pub(super) const OWNER_PQ: &str = "0x3333333333333333333333333333333333333333";
pub(super) const MODULE_ADDR: &str = "0x4444444444444444444444444444444444444444";
pub(super) const ERC20_ADDR: &str = "0x5555555555555555555555555555555555555555";
pub(super) const NFT_ADDR: &str = "0x6666666666666666666666666666666666666666";
pub(super) const CUSTOM_CONTRACT: &str = "0x7777777777777777777777777777777777777777";
pub(super) const EMPTY_EOA: &str = "0x8888888888888888888888888888888888888888";
pub(super) const SAMPLE_TX_HASH: &str =
    "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
pub(super) const MISSING_TX_HASH: &str =
    "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

pub(super) fn encode_abi_string(s: &str) -> String {
    let bytes = s.as_bytes();
    let pad = (32 - (bytes.len() % 32)) % 32;
    format!(
        "0x{}{}{}{}",
        encode_u64_word(32),
        encode_u64_word(bytes.len() as u64),
        hex::encode(bytes),
        "00".repeat(pad)
    )
}

pub(super) fn encode_abi_address_array(addrs: &[&str]) -> String {
    let mut out = format!(
        "0x{}{}",
        encode_u64_word(32),
        encode_u64_word(addrs.len() as u64)
    );
    for a in addrs {
        out.push_str(&encode_address_word(a).unwrap());
    }
    out
}

pub(super) fn encode_abi_modules_paginated(modules: &[&str]) -> String {
    let mut out = format!(
        "0x{}{}{}",
        encode_u64_word(64),
        encode_u64_word(1),
        encode_u64_word(modules.len() as u64)
    );
    for m in modules {
        out.push_str(&encode_address_word(m).unwrap());
    }
    out
}

pub(super) struct MockEvmRpc {
    pub url: String,
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for MockEvmRpc {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

impl MockEvmRpc {
    pub(super) async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("http://{addr}");
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    let head_end = loop {
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos;
                        }
                        match s.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                    };
                    let head_str = String::from_utf8_lossy(&buf[..head_end]);
                    let content_len: usize = head_str
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    let mut body = buf[head_end + 4..].to_vec();
                    while body.len() < content_len {
                        match s.read(&mut chunk).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => body.extend_from_slice(&chunk[..n]),
                        }
                    }
                    body.truncate(content_len);
                    let req: Value = serde_json::from_slice(&body).unwrap_or_default();
                    let result = mock_rpc_result(&req);
                    let resp_body = serde_json::to_vec(&json!({
                        "jsonrpc": "2.0",
                        "id": req.get("id").cloned().unwrap_or(json!(1)),
                        "result": result,
                    }))
                    .unwrap();
                    let resp_head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        resp_body.len()
                    );
                    let _ = s.write_all(resp_head.as_bytes()).await;
                    let _ = s.write_all(&resp_body).await;
                    let _ = s.flush().await;
                });
            }
        });
        Self { url, handle }
    }
}

fn mock_rpc_result(req: &Value) -> Value {
    let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
    let params = req.get("params").and_then(|v| v.as_array());
    let lux_contracts = find_chain("96369").unwrap().contracts;

    match method {
        "eth_blockNumber" => json!("0x10a0b0"),
        "eth_getBalance" => json!("0xde0b6b3a7640000"),
        "eth_getCode" => {
            let addr = params
                .and_then(|p| p.first())
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if addr.eq_ignore_ascii_case(OWNER_PQ) || addr.eq_ignore_ascii_case(CUSTOM_CONTRACT) {
                json!("0x6080604052")
            } else {
                json!("0x")
            }
        }
        "eth_getStorageAt" => {
            let slot = params
                .and_then(|p| p.get(1))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if slot == SLOT_SINGLETON {
                json!(format!(
                    "0x{}",
                    encode_address_word(lux_contracts.safe_l2).unwrap()
                ))
            } else if slot == SLOT_FALLBACK_HANDLER {
                json!(format!(
                    "0x{}",
                    encode_address_word(lux_contracts.compatibility_fallback_handler.unwrap())
                        .unwrap()
                ))
            } else if slot == SLOT_GUARD {
                json!(format!("0x{}", encode_address_word(ZERO_ADDR).unwrap()))
            } else {
                json!("0x")
            }
        }
        "eth_call" => mock_eth_call(params),
        "eth_getTransactionByHash" => {
            let h = params
                .and_then(|p| p.first())
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if h.eq_ignore_ascii_case(SAMPLE_TX_HASH) {
                let transfer_data = format!(
                    "0xa9059cbb{}{}",
                    encode_address_word(OWNER_EOA).unwrap(),
                    encode_u64_word(500)
                );
                json!({
                    "hash": SAMPLE_TX_HASH,
                    "from": OWNER_EOA,
                    "to": ERC20_ADDR,
                    "value": "0x0",
                    "input": transfer_data
                })
            } else {
                Value::Null
            }
        }
        "eth_getTransactionReceipt" => {
            let h = params
                .and_then(|p| p.first())
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if h.eq_ignore_ascii_case(SAMPLE_TX_HASH) {
                json!({ "status": "0x1", "blockNumber": "0x10a0b0" })
            } else {
                Value::Null
            }
        }
        _ => Value::Null,
    }
}

fn mock_eth_call(params: Option<&Vec<Value>>) -> Value {
    let call = params.and_then(|p| p.first());
    let to = call
        .and_then(|c| c.get("to"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let data = call
        .and_then(|c| c.get("data"))
        .and_then(|v| v.as_str())
        .unwrap_or("");

    if to.eq_ignore_ascii_case(SAFE_ADDR) {
        if data == SEL_GET_THRESHOLD {
            return json!(format!("0x{}", encode_u64_word(2)));
        }
        if data == SEL_NONCE {
            return json!(format!("0x{}", encode_u64_word(7)));
        }
        if data == SEL_GET_OWNERS {
            return json!(encode_abi_address_array(&[OWNER_EOA, OWNER_PQ]));
        }
        if data == SEL_VERSION {
            return json!(encode_abi_string("1.5.0"));
        }
        if data.starts_with("0xcc2f8452") {
            return json!(encode_abi_modules_paginated(&[MODULE_ADDR]));
        }
    }
    if to.eq_ignore_ascii_case(OWNER_PQ) {
        if data == SEL_PQ_PUBKEY_HASH {
            return json!("0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc");
        }
        if data == SEL_PQ_SCHEME {
            return json!(format!("0x{}", encode_u64_word(0)));
        }
        if data == SEL_PQ_MODE {
            return json!(format!("0x{}", encode_u64_word(0x65)));
        }
    }
    if to.eq_ignore_ascii_case(ERC20_ADDR) {
        if data == encode_balance_of(SAFE_ADDR).unwrap() {
            return json!(format!("0x{}", encode_u64_word(250_000_000)));
        }
        if data == SEL_SYMBOL {
            return json!(encode_abi_string("USDC"));
        }
        if data == SEL_NAME {
            return json!(encode_abi_string("USD Coin"));
        }
        if data == SEL_DECIMALS {
            return json!(format!("0x{}", encode_u64_word(6)));
        }
    }
    if to.eq_ignore_ascii_case(NFT_ADDR) {
        if data == encode_balance_of(SAFE_ADDR).unwrap() {
            return json!(format!("0x{}", encode_u64_word(1)));
        }
        if data == SEL_NAME {
            return json!(encode_abi_string("Lux LP Positions"));
        }
        if data == SEL_SYMBOL {
            return json!(encode_abi_string("LUX-LP"));
        }
        if data == encode_token_of_owner_by_index(SAFE_ADDR, 0).unwrap() {
            return json!(format!("0x{}", encode_u64_word(42)));
        }
        if data.starts_with(SEL_TOKEN_URI) {
            let meta = json!({
                "name": "LUX/ZOO 0.3%",
                "description": "Concentrated LP position",
                "image": "data:image/svg+xml;base64,PHN2Zz48L3N2Zz4="
            });
            let b64 =
                base64::engine::general_purpose::STANDARD.encode(meta.to_string().as_bytes());
            return json!(encode_abi_string(&format!(
                "data:application/json;base64,{b64}"
            )));
        }
    }
    if to.eq_ignore_ascii_case(CUSTOM_CONTRACT) && data == SEL_NAME {
        return json!(encode_abi_string("CustomVault"));
    }
    json!("0x")
}

pub(super) fn header_val<'a>(resp: &'a Response, name: &str) -> Option<&'a str> {
    resp.headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

pub(super) fn assert_immutable_cache(resp: &Response, label: &str) {
    assert_eq!(
        header_val(resp, "Cache-Control"),
        Some(CACHE_CONTROL_IMMUTABLE),
        "{label}: Cache-Control"
    );
    assert_eq!(
        header_val(resp, "CDN-Cache-Control"),
        Some(CDN_CACHE_CONTROL_IMMUTABLE),
        "{label}: CDN-Cache-Control"
    );
}

pub(super) fn assert_short_state_cache(resp: &Response, label: &str) {
    assert_eq!(
        header_val(resp, "Cache-Control"),
        Some(CACHE_CONTROL_SHORT_STATE),
        "{label}: Cache-Control"
    );
    assert_eq!(
        header_val(resp, "CDN-Cache-Control"),
        Some(CDN_CACHE_CONTROL_SHORT_STATE),
        "{label}: CDN-Cache-Control"
    );
}

pub(super) fn assert_fresh_cache(resp: &Response, label: &str) {
    assert_eq!(
        header_val(resp, "Cache-Control"),
        Some(CACHE_CONTROL_FRESH),
        "{label}: Cache-Control"
    );
    assert_eq!(
        header_val(resp, "CDN-Cache-Control"),
        None,
        "{label}: CDN-Cache-Control should be absent on fresh responses"
    );
}

pub(super) fn test_config(rpc_url: &str) -> SafePluginConfig {
    let mut cfg = SafePluginConfig {
        default_rpc_override: Some(rpc_url.to_string()),
        ..SafePluginConfig::default()
    };
    cfg.tokens_by_chain
        .insert("96369".to_string(), vec![ERC20_ADDR.to_string()]);
    cfg.safes_by_chain
        .insert("96369".to_string(), vec![SAFE_ADDR.to_string()]);
    cfg.collections_by_chain
        .insert("96369".to_string(), vec![NFT_ADDR.to_string()]);
    cfg
}

pub(super) async fn call_plugin(
    plugin: &SafePlugin,
    method: &str,
    target: &str,
    body: Vec<u8>,
) -> Response {
    let Reply::Whole(r) = plugin
        .frame(
            "",
            Request {
                method: method.into(),
                target: target.into(),
                headers: vec![],
                body,
            },
        )
        .await
        .unwrap()
    else {
        panic!("expected whole reply");
    };
    r
}

#[test]
fn abi_encode_decode_safe_and_erc20_primitives() {
    assert_eq!(
        normalize_address("0xAbCdEf0123456789aBcDeF0123456789AbCdEf01").as_deref(),
        Some("0xabcdef0123456789abcdef0123456789abcdef01")
    );
    assert!(normalize_address("0x1234").is_none());
    assert!(normalize_address("not-an-address").is_none());

    assert_eq!(
        extract_tx_hash(SAMPLE_TX_HASH).as_deref(),
        Some(SAMPLE_TX_HASH)
    );
    assert_eq!(
        extract_tx_hash(&format!("multisig_{SAFE_ADDR}_{SAMPLE_TX_HASH}")).as_deref(),
        Some(SAMPLE_TX_HASH)
    );
    assert!(extract_tx_hash("bad-id").is_none());

    let owners_hex = encode_abi_address_array(&[OWNER_EOA, OWNER_PQ]);
    assert_eq!(
        decode_address_array(&owners_hex, 0),
        vec![OWNER_EOA.to_string(), OWNER_PQ.to_string()]
    );

    assert_eq!(decode_u64(&format!("0x{}", encode_u64_word(3))), Some(3));
    assert_eq!(
        decode_u256_decimal("0x152d02c7e14af6800000"),
        "100000000000000000000000"
    );

    assert_eq!(decode_string(&encode_abi_string("1.5.0")), "1.5.0");
    let fixed_sym = format!("0x4c5558{}", "00".repeat(29));
    assert_eq!(decode_string(&fixed_sym), "LUX");

    let mod_call = encode_get_modules_paginated(100);
    assert!(mod_call.starts_with("0xcc2f8452"));
    assert_eq!(mod_call.len(), 10 + 128);
    assert_eq!(
        decode_address_array(&encode_abi_modules_paginated(&[MODULE_ADDR]), 0),
        vec![MODULE_ADDR.to_string()]
    );
    assert_eq!(
        decode_address_word(&format!("0x{}", encode_address_word(OWNER_EOA).unwrap())),
        OWNER_EOA
    );

    let transfer = format!(
        "0xa9059cbb{}{}",
        encode_address_word(OWNER_EOA).unwrap(),
        encode_u64_word(1_000_000)
    );
    let dec = decode_calldata(&transfer).unwrap();
    assert_eq!(dec["method"], "transfer");
    assert_eq!(dec["parameters"][0]["value"], OWNER_EOA);
    assert_eq!(dec["parameters"][1]["value"], "1000000");

    let add_owner = format!(
        "0x0d582f13{}{}",
        encode_address_word(OWNER_PQ).unwrap(),
        encode_u64_word(2)
    );
    let dec_owner = decode_calldata(&add_owner).unwrap();
    assert_eq!(dec_owner["method"], "addOwnerWithThreshold");
    assert_eq!(dec_owner["parameters"][1]["value"], "2");

    let unknown = decode_calldata("0xdeadbeef").unwrap();
    assert_eq!(unknown["method"], "0xdeadbeef");
    assert_eq!(unknown["parameters"], json!([]));
    assert!(decode_calldata("0x12").is_err());

    let meta = decode_token_uri_metadata("data:application/json,%7B%22name%22%3A%22LP%22%7D");
    assert_eq!(meta.get("name").and_then(|v| v.as_str()), Some("LP"));
    assert_eq!(unix_secs_to_rfc3339(0), "1970-01-01T00:00:00Z");
    assert_eq!(unix_secs_to_rfc3339(1_735_689_600), "2025-01-01T00:00:00Z");
}

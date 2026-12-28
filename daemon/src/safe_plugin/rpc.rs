// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Stateless async EVM JSON-RPC client for the `/v1/safe` plugin.
//! Uses `hanzod`'s shared pooled HTTP agent inside `spawn_blocking` with zero
//! background loops, zero databases, and zero gRPC dependencies.

use super::abi::{
    decode_address_word, decode_u64, has_hex_value, hex_to_bytes, SEL_PQ_MODE, SEL_PQ_PUBKEY_HASH,
    SEL_PQ_SCHEME,
};
use super::chains::pq_scheme_meta;
use serde_json::{json, Value};

/// On-chain ERC-1271 PQSigner contract metadata.
#[derive(Clone, Debug)]
pub struct PqSignerInfo {
    pub address: String,
    pub scheme: &'static str,
    pub scheme_id: u8,
    pub mode: u8,
    pub mode_hex: String,
    pub mode_name: &'static str,
    pub pub_key_hash: String,
    pub precompile: &'static str,
    pub context: &'static str,
}

impl PqSignerInfo {
    pub fn to_json(&self) -> Value {
        json!({
            "address": self.address,
            "scheme": self.scheme,
            "schemeId": self.scheme_id,
            "mode": self.mode,
            "modeHex": self.mode_hex,
            "modeName": self.mode_name,
            "pubKeyHash": self.pub_key_hash,
            "precompile": self.precompile,
            "context": self.context,
            "erc1271": true,
        })
    }
}

/// Issue a raw JSON-RPC 2.0 call with an explicit per-request timeout and return
/// its `result` JSON value.
pub async fn rpc_call_value_with_timeout(
    rpc_url: &str,
    method: &str,
    params: Value,
    timeout: std::time::Duration,
) -> Result<Value, String> {
    let url = rpc_url.to_string();
    let payload = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params,
    });
    let body_bytes = serde_json::to_vec(&payload).map_err(|e| e.to_string())?;
    tokio::task::spawn_blocking(move || {
        let resp = crate::zap_client::shared_http_agent()
            .post(&url)
            .timeout(timeout)
            .set("Content-Type", "application/json")
            .send_bytes(&body_bytes)
            .map_err(|e| format!("rpc transport error: {e}"))?;
        let text = resp
            .into_string()
            .map_err(|e| format!("rpc read error: {e}"))?;
        let parsed: Value =
            serde_json::from_str(&text).map_err(|e| format!("rpc json error: {e}"))?;
        if let Some(err) = parsed.get("error").filter(|v| !v.is_null()) {
            return Err(format!("rpc error: {err}"));
        }
        Ok(parsed.get("result").cloned().unwrap_or(Value::Null))
    })
    .await
    .map_err(|e| format!("rpc task join error: {e}"))?
}

/// Issue a raw JSON-RPC 2.0 call and return its `result` JSON value.
pub async fn rpc_call_value(rpc_url: &str, method: &str, params: Value) -> Result<Value, String> {
    rpc_call_value_with_timeout(rpc_url, method, params, std::time::Duration::from_secs(15)).await
}

/// Issue a JSON-RPC call with an explicit timeout expecting a hex string result.
pub async fn rpc_call_hex_with_timeout(
    rpc_url: &str,
    method: &str,
    params: Value,
    timeout: std::time::Duration,
) -> Result<String, String> {
    let val = rpc_call_value_with_timeout(rpc_url, method, params, timeout).await?;
    val.as_str()
        .map(str::to_string)
        .ok_or_else(|| "rpc result is not a string".to_string())
}

/// Issue a JSON-RPC call expecting a hex string result.
pub async fn rpc_call_hex(rpc_url: &str, method: &str, params: Value) -> Result<String, String> {
    let val = rpc_call_value(rpc_url, method, params).await?;
    val.as_str()
        .map(str::to_string)
        .ok_or_else(|| "rpc result is not a string".to_string())
}

pub async fn eth_call(rpc_url: &str, to: &str, data: &str) -> Result<String, String> {
    rpc_call_hex(
        rpc_url,
        "eth_call",
        json!([{ "to": to, "data": data }, "latest"]),
    )
    .await
}

pub async fn eth_get_storage_address(rpc_url: &str, addr: &str, slot: &str) -> String {
    match rpc_call_hex(rpc_url, "eth_getStorageAt", json!([addr, slot, "latest"])).await {
        Ok(hex) => decode_address_word(&hex),
        Err(_) => String::new(),
    }
}

pub async fn eth_get_balance(rpc_url: &str, addr: &str) -> Result<String, String> {
    rpc_call_hex(rpc_url, "eth_getBalance", json!([addr, "latest"])).await
}

pub async fn eth_get_code(rpc_url: &str, addr: &str) -> Result<String, String> {
    rpc_call_hex(rpc_url, "eth_getCode", json!([addr, "latest"])).await
}

pub async fn eth_block_number(rpc_url: &str) -> Result<u64, String> {
    let hex = rpc_call_hex(rpc_url, "eth_blockNumber", json!([])).await?;
    decode_u64(&hex).ok_or_else(|| "invalid block number hex".to_string())
}

pub async fn eth_get_transaction_by_hash(rpc_url: &str, hash: &str) -> Result<Value, String> {
    rpc_call_value(rpc_url, "eth_getTransactionByHash", json!([hash])).await
}

pub async fn eth_get_transaction_receipt(rpc_url: &str, hash: &str) -> Result<Value, String> {
    rpc_call_value(rpc_url, "eth_getTransactionReceipt", json!([hash])).await
}

/// Probe whether `addr` is a deployed ERC-1271 PQSigner contract.
/// EOAs (empty `eth_getCode`) return `None` immediately with a single read.
pub async fn inspect_pq_signer(rpc_url: &str, addr: &str) -> Option<PqSignerInfo> {
    let code = eth_get_code(rpc_url, addr).await.ok()?;
    if !has_hex_value(&code) {
        return None;
    }
    let pk_hash_hex = eth_call(rpc_url, addr, SEL_PQ_PUBKEY_HASH).await.ok()?;
    let pk_hash_bytes = hex_to_bytes(&pk_hash_hex)?;
    if pk_hash_bytes.len() != 32 || pk_hash_bytes.iter().all(|&b| b == 0) {
        return None;
    }
    let scheme_hex = eth_call(rpc_url, addr, SEL_PQ_SCHEME).await.ok()?;
    let mode_hex = eth_call(rpc_url, addr, SEL_PQ_MODE).await.ok()?;
    let scheme = u8::try_from(decode_u64(&scheme_hex)?).ok()?;
    let mode = u8::try_from(decode_u64(&mode_hex)?).ok()?;
    let meta = pq_scheme_meta(scheme, mode)?;
    Some(PqSignerInfo {
        address: addr.to_ascii_lowercase(),
        scheme: meta.scheme_name,
        scheme_id: scheme,
        mode,
        mode_hex: format!("0x{mode:02x}"),
        mode_name: meta.mode_name,
        pub_key_hash: format!("0x{}", hex::encode(pk_hash_bytes)),
        precompile: meta.precompile,
        context: meta.context,
    })
}

// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Transaction, collectibles, owner-discovery, and data-decoder handlers for `/v1/safe/*`.

use super::abi::{
    decode_address_array, decode_calldata, decode_string, decode_token_uri_metadata, decode_u256,
    decode_u256_decimal, decode_u64, encode_balance_of, encode_token_of_owner_by_index,
    encode_token_uri, extract_tx_hash, has_hex_value, hex_to_bytes, normalize_address,
    SEL_GET_OWNERS, SEL_NAME, SEL_NONCE, SEL_SYMBOL,
};
use super::chains::{contract_label, ZERO_ADDR};
use super::handlers::{
    addr_info, empty_page, error_response, json_response, require_address, require_chain,
};
use super::rpc::{eth_call, eth_get_transaction_by_hash, eth_get_transaction_receipt};
use super::{CacheTier, SafePluginConfig};
use crate::zap::{Request, Response};
use serde_json::{json, Value};

const MAX_TOKENS_PER_COLLECTION: usize = 200;

/// Stateless empty page for `multisig-transactions`, `transactions/history`,
/// `transactions/queued`, and `messages`.
pub fn handle_empty_safe_page(chain_id: &str, raw_addr: &str) -> Response {
    if let Err(r) = require_chain(chain_id) {
        return r;
    }
    if let Err(r) = require_address(raw_addr) {
        return r;
    }
    json_response(200, CacheTier::ShortState, &empty_page())
}

/// `GET /v1/safe/chains/:chain_id/safes/:address/transactions/summary`
pub async fn handle_tx_summary(cfg: &SafePluginConfig, chain_id: &str, raw_addr: &str) -> Response {
    let chain = match require_chain(chain_id) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let address = match require_address(raw_addr) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let rpc_url = cfg.rpc_url_for(chain);
    let current_nonce = eth_call(&rpc_url, &address, SEL_NONCE)
        .await
        .ok()
        .and_then(|h| decode_u64(&h))
        .unwrap_or(0);
    json_response(
        200,
        CacheTier::ShortState,
        &json!({
            "count": 0,
            "next": Value::Null,
            "previous": Value::Null,
            "results": [],
            "currentNonce": current_nonce,
            "queued": 0,
            "history": 0,
        }),
    )
}

/// `GET /v1/safe/chains/:chain_id/safes/:address/collectibles`
pub async fn handle_collectibles(
    cfg: &SafePluginConfig,
    chain_id: &str,
    raw_addr: &str,
) -> Response {
    let chain = match require_chain(chain_id) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let safe = match require_address(raw_addr) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let rpc_url = cfg.rpc_url_for(chain);
    let Some(bal_call) = encode_balance_of(&safe) else {
        return error_response(400, "invalid address");
    };

    let mut results = Vec::new();
    for coll in cfg.collections_for(chain) {
        let Ok(bal_hex) = eth_call(&rpc_url, &coll, &bal_call).await else {
            continue;
        };
        if !has_hex_value(&bal_hex) {
            continue;
        }
        let n = (decode_u64(&bal_hex).unwrap_or(0) as usize).min(MAX_TOKENS_PER_COLLECTION);
        if n == 0 {
            continue;
        }
        let name = eth_call(&rpc_url, &coll, SEL_NAME)
            .await
            .ok()
            .map(|h| decode_string(&h))
            .unwrap_or_default();
        let symbol = eth_call(&rpc_url, &coll, SEL_SYMBOL)
            .await
            .ok()
            .map(|h| decode_string(&h))
            .unwrap_or_default();

        for i in 0..n {
            let Some(idx_call) = encode_token_of_owner_by_index(&safe, i as u64) else {
                continue;
            };
            let Ok(id_hex) = eth_call(&rpc_url, &coll, &idx_call).await else {
                continue;
            };
            let Some(id_u256) = decode_u256(&id_hex) else {
                continue;
            };
            let id_str = id_u256.to_string();
            let uri = eth_call(&rpc_url, &coll, &encode_token_uri(id_u256))
                .await
                .ok()
                .map(|h| decode_string(&h))
                .unwrap_or_default();
            let meta = decode_token_uri_metadata(&uri);
            let display = meta
                .get("name")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| format!("{name} #{id_str}"));
            let image = meta
                .get("image")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(|s| Value::String(s.to_string()))
                .unwrap_or(Value::Null);
            let desc = meta
                .get("description")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(|s| Value::String(s.to_string()))
                .unwrap_or(Value::Null);

            results.push(json!({
                "address": coll,
                "tokenName": name,
                "tokenSymbol": symbol,
                "logoUri": image,
                "id": id_str,
                "uri": uri,
                "name": display,
                "description": desc,
                "imageUri": image,
                "metadata": Value::Object(meta),
            }));
        }
    }

    json_response(
        200,
        CacheTier::ShortState,
        &json!({
            "count": results.len(),
            "next": Value::Null,
            "previous": Value::Null,
            "results": results,
        }),
    )
}

/// `GET /v1/safe/chains/:chain_id/transactions/:id`
pub async fn handle_transaction(cfg: &SafePluginConfig, chain_id: &str, tx_id: &str) -> Response {
    let chain = match require_chain(chain_id) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let Some(tx_hash) = extract_tx_hash(tx_id) else {
        return error_response(400, "invalid transaction id");
    };
    let rpc_url = cfg.rpc_url_for(chain);
    let Ok(tx) = eth_get_transaction_by_hash(&rpc_url, &tx_hash).await else {
        return error_response(404, "transaction not found");
    };
    if tx.is_null() || !tx.is_object() {
        return error_response(404, "transaction not found");
    }

    let receipt = eth_get_transaction_receipt(&rpc_url, &tx_hash)
        .await
        .ok()
        .filter(|v| v.is_object());

    let tx_status = match receipt
        .as_ref()
        .and_then(|r| r.get("status"))
        .and_then(|s| s.as_str())
    {
        Some(s) if decode_u64(s) == Some(1) => "SUCCESS",
        Some(s) if decode_u64(s) == Some(0) => "FAILED",
        _ => "PENDING",
    };

    let from = tx
        .get("from")
        .and_then(|v| v.as_str())
        .and_then(normalize_address)
        .unwrap_or_else(|| ZERO_ADDR.to_string());
    let to = tx
        .get("to")
        .and_then(|v| v.as_str())
        .and_then(normalize_address)
        .unwrap_or_else(|| ZERO_ADDR.to_string());
    let value_wei = tx
        .get("value")
        .and_then(|v| v.as_str())
        .map(decode_u256_decimal)
        .unwrap_or_else(|| "0".to_string());
    let hex_data = tx
        .get("input")
        .or_else(|| tx.get("data"))
        .and_then(|v| v.as_str())
        .unwrap_or("0x");
    let data_len = hex_to_bytes(hex_data).map(|b| b.len()).unwrap_or(0);
    let data_decoded = decode_calldata(hex_data).ok();
    let method_name = data_decoded
        .as_ref()
        .and_then(|d| d.get("method"))
        .and_then(|m| m.as_str())
        .map(|s| Value::String(s.to_string()))
        .unwrap_or(Value::Null);

    json_response(
        200,
        CacheTier::ShortState,
        &json!({
            "safeAddress": to,
            "txId": tx_id,
            "executedAt": Value::Null,
            "txStatus": tx_status,
            "txHash": tx_hash,
            "txInfo": {
                "type": "Custom",
                "to": addr_info(&to, contract_label(chain, &to)),
                "dataSize": data_len.to_string(),
                "value": value_wei,
                "methodName": method_name,
                "isCancellation": false,
            },
            "txData": {
                "hexData": hex_data,
                "dataDecoded": data_decoded,
                "to": addr_info(&to, contract_label(chain, &to)),
                "value": value_wei,
                "operation": 0,
                "trustedDelegateCallTarget": Value::Null,
                "addressInfoIndex": Value::Null,
            },
            "detailedExecutionInfo": {
                "type": "MODULE",
                "address": addr_info(&from, contract_label(chain, &from)),
            },
        }),
    )
}

/// `GET /v1/safe/chains/:chain_id/owners/:address/safes`
pub async fn handle_owner_safes(
    cfg: &SafePluginConfig,
    chain_id: &str,
    raw_owner: &str,
) -> Response {
    let chain = match require_chain(chain_id) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let owner = match require_address(raw_owner) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let rpc_url = cfg.rpc_url_for(chain);
    let mut safes = Vec::new();
    for candidate in cfg.safes_for(chain) {
        let Ok(owners_hex) = eth_call(&rpc_url, &candidate, SEL_GET_OWNERS).await else {
            continue;
        };
        if decode_address_array(&owners_hex, 0)
            .iter()
            .any(|o| o.eq_ignore_ascii_case(&owner))
        {
            safes.push(candidate);
        }
    }
    json_response(200, CacheTier::ShortState, &json!({ "safes": safes }))
}

/// `POST /v1/safe/chains/:chain_id/data-decoder`
pub fn handle_data_decoder(chain_id: &str, req: &Request) -> Response {
    if let Err(r) = require_chain(chain_id) {
        return r;
    }
    let body: Value = match serde_json::from_slice(&req.body) {
        Ok(v) => v,
        Err(_) => return error_response(400, "invalid JSON body"),
    };
    if let Some(to_val) = body
        .get("to")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    {
        if normalize_address(to_val).is_none() {
            return error_response(400, "invalid target address");
        }
    }
    let Some(data_hex) = body.get("data").and_then(|v| v.as_str()) else {
        return error_response(400, "missing required 'data' hex field");
    };
    match decode_calldata(data_hex) {
        Ok(decoded) => json_response(200, CacheTier::Fresh, &decoded),
        Err(msg) => error_response(400, msg),
    }
}

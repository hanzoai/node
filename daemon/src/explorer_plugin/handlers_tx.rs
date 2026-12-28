// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Transaction and address handlers for `/v1/explorer/*`, including bounded
//! positive-only `is_contract` caching.

use super::chains::ChainKind;
use super::handlers::require_chain;
use super::{ExplorerPluginConfig, ExplorerState};
use crate::safe_plugin::abi::{
    decode_u256_decimal, decode_u64, has_hex_value, hex_to_bytes, normalize_address,
};
use crate::safe_plugin::handlers::{error_response, json_response};
use crate::safe_plugin::rpc::{rpc_call_hex_with_timeout, rpc_call_value_with_timeout};
use crate::safe_plugin::CacheTier;
use crate::zap::Response;
use serde_json::{json, Value};

fn normalize_tx_hash(raw: &str) -> Option<String> {
    let hex_body = raw
        .strip_prefix("0x")
        .or_else(|| raw.strip_prefix("0X"))?;
    if hex_body.len() != 64 || !hex_body.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(format!("0x{}", hex_body.to_ascii_lowercase()))
}

/// `GET /v1/explorer/chains/:chain_id/txs/:hash`
/// - Confirmed receipt found → Immutable
/// - Pending tx (no receipt yet) → ShortState
pub async fn handle_tx(cfg: &ExplorerPluginConfig, chain_id: &str, raw_hash: &str) -> Response {
    let chain = match require_chain(chain_id) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if chain.kind != ChainKind::Evm {
        return error_response(400, "evm transaction lookup requires an evm chain");
    }
    let Some(tx_hash) = normalize_tx_hash(raw_hash) else {
        return error_response(400, "invalid transaction hash");
    };
    let rpc_url = cfg.rpc_url_for(chain);
    let timeout = cfg.rpc_timeout;

    let (tx_res, rcpt_res) = tokio::join!(
        rpc_call_value_with_timeout(&rpc_url, "eth_getTransactionByHash", json!([tx_hash]), timeout),
        rpc_call_value_with_timeout(
            &rpc_url,
            "eth_getTransactionReceipt",
            json!([tx_hash]),
            timeout
        ),
    );

    let tx = match tx_res {
        Ok(v) if v.is_object() => v,
        Ok(_) => return error_response(404, "transaction not found"),
        Err(e) => return error_response(502, &format!("rpc unavailable: {e}")),
    };
    let receipt = rcpt_res.ok().filter(|v| v.is_object());

    let from = tx
        .get("from")
        .and_then(|v| v.as_str())
        .and_then(normalize_address)
        .unwrap_or_default();
    let to = tx
        .get("to")
        .and_then(|v| v.as_str())
        .and_then(normalize_address)
        .map(|a| json!({ "hash": a }))
        .unwrap_or(Value::Null);
    let value = tx
        .get("value")
        .and_then(|v| v.as_str())
        .map(decode_u256_decimal)
        .unwrap_or_else(|| "0".to_string());
    let nonce = tx
        .get("nonce")
        .and_then(|v| v.as_str())
        .and_then(decode_u64)
        .unwrap_or(0);
    let gas_limit = tx
        .get("gas")
        .and_then(|v| v.as_str())
        .map(decode_u256_decimal)
        .unwrap_or_else(|| "0".to_string());
    let gas_price = tx
        .get("gasPrice")
        .and_then(|v| v.as_str())
        .map(decode_u256_decimal)
        .unwrap_or_else(|| "0".to_string());
    let input = tx
        .get("input")
        .or_else(|| tx.get("data"))
        .and_then(|v| v.as_str())
        .unwrap_or("0x");

    let (
        confirmed,
        block_number,
        block_hash,
        tx_index,
        gas_used,
        status_num,
        result_str,
        contract_addr,
        logs,
    ) = if let Some(rcpt) = receipt {
        let blk = rcpt
            .get("blockNumber")
            .and_then(|v| v.as_str())
            .and_then(decode_u64);
        let bhash = rcpt
            .get("blockHash")
            .and_then(|v| v.as_str())
            .map(str::to_ascii_lowercase);
        let idx = rcpt
            .get("transactionIndex")
            .and_then(|v| v.as_str())
            .and_then(decode_u64);
        let gu = rcpt
            .get("gasUsed")
            .and_then(|v| v.as_str())
            .map(decode_u256_decimal);
        let st = rcpt
            .get("status")
            .and_then(|v| v.as_str())
            .and_then(decode_u64);
        let res_label = match st {
            Some(0) => "error",
            Some(_) => "success",
            None => "confirmed",
        };
        let created = rcpt
            .get("contractAddress")
            .and_then(|v| v.as_str())
            .and_then(normalize_address);
        let log_arr = rcpt
            .get("logs")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        (
            blk.is_some(),
            blk,
            bhash,
            idx,
            gu,
            st,
            res_label,
            created,
            log_arr,
        )
    } else {
        (
            false,
            None,
            None,
            None,
            None,
            None,
            "pending",
            None,
            Vec::new(),
        )
    };

    let tier = if confirmed {
        CacheTier::Immutable
    } else {
        CacheTier::ShortState
    };

    json_response(
        200,
        tier,
        &json!({
            "chain_id": chain.chain_id,
            "slug": chain.slug,
            "hash": tx_hash,
            "confirmed": confirmed,
            "block": block_number,
            "block_number": block_number,
            "block_hash": block_hash,
            "transaction_index": tx_index,
            "from": { "hash": from },
            "to": to,
            "value": value,
            "nonce": nonce,
            "gas_limit": gas_limit,
            "gas_price": gas_price,
            "gas_used": gas_used,
            "input": input,
            "status": status_num,
            "result": result_str,
            "contract_address": contract_addr,
            "logs_count": logs.len(),
            "logs": logs,
        }),
    )
}

/// `GET /v1/explorer/chains/:chain_id/addresses/:address` → ShortState
///
/// Queries `eth_getBalance`, `eth_getTransactionCount`, and `eth_getCode` on
/// demand while honoring [`super::cache::PositiveContractCache`] keyed by
/// `(chain_id, address)` so confirmed contracts never flake `is_contract: false`.
pub async fn handle_address(
    cfg: &ExplorerPluginConfig,
    state: &ExplorerState,
    chain_id: &str,
    raw_addr: &str,
) -> Response {
    let chain = match require_chain(chain_id) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if chain.kind != ChainKind::Evm {
        return error_response(400, "evm address lookup requires an evm chain");
    }
    let Some(address) = normalize_address(raw_addr) else {
        return error_response(400, "invalid address");
    };
    let rpc_url = cfg.rpc_url_for(chain);
    let timeout = cfg.rpc_timeout;

    let cached_contract = state.contracts.is_confirmed_contract(chain.chain_id, &address);

    let (bal_res, nonce_res, code_res) = if cached_contract {
        let (b, n) = tokio::join!(
            rpc_call_hex_with_timeout(&rpc_url, "eth_getBalance", json!([address, "latest"]), timeout),
            rpc_call_hex_with_timeout(
                &rpc_url,
                "eth_getTransactionCount",
                json!([address, "latest"]),
                timeout
            ),
        );
        (b, n, None)
    } else {
        let (b, n, c) = tokio::join!(
            rpc_call_hex_with_timeout(&rpc_url, "eth_getBalance", json!([address, "latest"]), timeout),
            rpc_call_hex_with_timeout(
                &rpc_url,
                "eth_getTransactionCount",
                json!([address, "latest"]),
                timeout
            ),
            rpc_call_hex_with_timeout(&rpc_url, "eth_getCode", json!([address, "latest"]), timeout),
        );
        (b, n, Some(c))
    };

    if bal_res.is_err() && nonce_res.is_err() {
        let err = bal_res
            .err()
            .or_else(|| nonce_res.err())
            .unwrap_or_else(|| "rpc error".to_string());
        return error_response(502, &format!("rpc unavailable: {err}"));
    }

    let bal_hex = bal_res.unwrap_or_else(|_| "0x0".to_string());
    let coin_balance = decode_u256_decimal(&bal_hex);
    let nonce = nonce_res
        .ok()
        .and_then(|h| decode_u64(&h))
        .unwrap_or(0);

    let (is_contract, code_size) = if cached_contract {
        (true, Value::Null)
    } else if let Some(Ok(code_hex)) = code_res {
        let is_c = has_hex_value(&code_hex);
        if is_c {
            state.contracts.record_contract(chain.chain_id, &address);
        }
        let sz = hex_to_bytes(&code_hex).map(|b| b.len()).unwrap_or(0);
        (is_c, json!(sz))
    } else {
        (false, Value::Null)
    };

    json_response(
        200,
        CacheTier::ShortState,
        &json!({
            "chain_id": chain.chain_id,
            "slug": chain.slug,
            "coin_symbol": chain.coin_symbol,
            "hash": address,
            "coin_balance": coin_balance,
            "coin_balance_hex": bal_hex,
            "nonce": nonce,
            "transactions_count": nonce.to_string(),
            "is_contract": is_contract,
            "contract_cache_hit": cached_contract,
            "code_size": code_size,
        }),
    )
}

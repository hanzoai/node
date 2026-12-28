// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Chain metadata, Safe state, nonce, and balance route handlers for `/v1/safe/*`.

use super::abi::{
    decode_address_array, decode_address_word, decode_string, decode_u256, decode_u256_decimal,
    decode_u64, encode_balance_of, encode_get_modules_paginated, has_hex_value, normalize_address,
    SEL_DECIMALS, SEL_GET_OWNERS, SEL_GET_THRESHOLD, SEL_MASTER_COPY, SEL_NAME, SEL_NONCE,
    SEL_SYMBOL, SEL_VERSION, SLOT_FALLBACK_HANDLER, SLOT_GUARD, SLOT_SINGLETON,
};
use super::chains::{
    chain_to_json, contract_label, find_chain, lookup_known_contract, pq_info_json, ChainSpec,
    CHAINS, ZERO_ADDR,
};
use super::rpc::{
    eth_block_number, eth_call, eth_get_balance, eth_get_code, eth_get_storage_address,
    inspect_pq_signer,
};
use super::{CacheTier, SafePluginConfig};
use crate::zap::Response;
use alloy_primitives::U256;
use serde_json::{json, Value};
use std::time::{SystemTime, UNIX_EPOCH};

pub fn json_response(status: u16, tier: CacheTier, body: &Value) -> Response {
    let mut resp = Response::json(status, body);
    tier.apply(&mut resp.headers);
    resp
}

pub fn error_response(status: u16, message: &str) -> Response {
    json_response(
        status,
        CacheTier::Fresh,
        &json!({ "code": status, "message": message }),
    )
}

pub(super) fn require_chain(chain_id: &str) -> Result<&'static ChainSpec, Response> {
    find_chain(chain_id).ok_or_else(|| error_response(404, "chain not found"))
}

pub(super) fn require_address(raw: &str) -> Result<String, Response> {
    normalize_address(raw).ok_or_else(|| error_response(400, "invalid address"))
}

pub(super) fn addr_info(addr: &str, name: Option<String>) -> Value {
    json!({
        "value": addr,
        "name": name,
        "logoUri": Value::Null,
    })
}

fn addr_info_or_null(addr: &str, name: Option<String>) -> Value {
    if addr.is_empty() || addr.eq_ignore_ascii_case(ZERO_ADDR) {
        Value::Null
    } else {
        addr_info(addr, name)
    }
}

pub(super) fn empty_page() -> Value {
    json!({
        "count": 0,
        "next": Value::Null,
        "previous": Value::Null,
        "results": [],
    })
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Pure-Rust UTC RFC-3339 formatter (Howard Hinnant civil-from-days).
pub fn unix_secs_to_rfc3339(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// `GET /v1/safe/health`
pub fn handle_health() -> Response {
    let ids: Vec<&str> = CHAINS.iter().map(|c| c.chain_id).collect();
    json_response(
        200,
        CacheTier::Fresh,
        &json!({
            "ok": true,
            "service": "hanzod-safe-plugin",
            "version": env!("CARGO_PKG_VERSION"),
            "stateless": true,
            "dbFree": true,
            "chains": ids,
        }),
    )
}

/// `GET /v1/safe/chains`
pub fn handle_chains(cfg: &SafePluginConfig) -> Response {
    let results: Vec<Value> = CHAINS
        .iter()
        .map(|c| chain_to_json(c, &cfg.rpc_url_for(c), &cfg.transaction_service_base))
        .collect();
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

/// `GET /v1/safe/chains/:chain_id`
pub fn handle_chain(cfg: &SafePluginConfig, chain_id: &str) -> Response {
    let chain = match require_chain(chain_id) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let body = chain_to_json(chain, &cfg.rpc_url_for(chain), &cfg.transaction_service_base);
    json_response(200, CacheTier::ShortState, &body)
}

/// `GET /v1/safe/chains/:chain_id/master-copies`
pub fn handle_master_copies(chain_id: &str) -> Response {
    let chain = match require_chain(chain_id) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let body = json!([{
        "address": chain.contracts.safe_l2,
        "version": chain.contracts.version,
    }]);
    json_response(200, CacheTier::Immutable, &body)
}

/// `GET /v1/safe/chains/:chain_id/contracts/:address`
pub async fn handle_contract(cfg: &SafePluginConfig, chain_id: &str, raw_addr: &str) -> Response {
    let chain = match require_chain(chain_id) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let addr = match require_address(raw_addr) {
        Ok(a) => a,
        Err(r) => return r,
    };
    if let Some(known) = lookup_known_contract(chain, &addr) {
        return json_response(
            200,
            CacheTier::Immutable,
            &json!({
                "address": known.address,
                "name": known.name,
                "displayName": known.display_name,
                "logoUri": Value::Null,
                "contractAbi": Value::Null,
                "trustedForDelegateCall": known.trusted_for_delegate_call,
            }),
        );
    }

    let rpc_url = cfg.rpc_url_for(chain);
    let Ok(code) = eth_get_code(&rpc_url, &addr).await else {
        return error_response(404, "contract not found");
    };
    if !has_hex_value(&code) {
        return error_response(404, "contract not found");
    }
    let name_str = eth_call(&rpc_url, &addr, SEL_NAME)
        .await
        .ok()
        .map(|h| decode_string(&h))
        .filter(|s| !s.is_empty());
    let display = name_str.clone().unwrap_or_else(|| "Contract".to_string());
    json_response(
        200,
        CacheTier::Immutable,
        &json!({
            "address": addr,
            "name": name_str.unwrap_or_default(),
            "displayName": display,
            "logoUri": Value::Null,
            "contractAbi": Value::Null,
            "trustedForDelegateCall": false,
        }),
    )
}

/// `GET /v1/safe/chains/:chain_id/indexing`
pub async fn handle_indexing(cfg: &SafePluginConfig, chain_id: &str) -> Response {
    let chain = match require_chain(chain_id) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let rpc_url = cfg.rpc_url_for(chain);
    let block = eth_block_number(&rpc_url).await.unwrap_or(0);
    let now_iso = unix_secs_to_rfc3339(now_unix_secs());
    let last_sync = now_unix_ms();
    json_response(
        200,
        CacheTier::ShortState,
        &json!({
            "currentBlockNumber": block,
            "currentBlockTimestamp": now_iso,
            "erc20BlockNumber": block,
            "erc20BlockTimestamp": now_iso,
            "erc20Synced": true,
            "masterCopiesBlockNumber": block,
            "masterCopiesBlockTimestamp": now_iso,
            "masterCopiesSynced": true,
            "synced": true,
            "lastSync": last_sync,
        }),
    )
}

/// `GET /v1/safe/chains/:chain_id/pq`
pub fn handle_pq(chain_id: &str) -> Response {
    let chain = match require_chain(chain_id) {
        Ok(c) => c,
        Err(r) => return r,
    };
    json_response(200, CacheTier::Immutable, &pq_info_json(chain))
}

/// `GET /v1/safe/chains/:chain_id/safes/:address`
pub async fn handle_safe(cfg: &SafePluginConfig, chain_id: &str, raw_addr: &str) -> Response {
    let chain = match require_chain(chain_id) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let address = match require_address(raw_addr) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let rpc_url = cfg.rpc_url_for(chain);

    let Ok(threshold_hex) = eth_call(&rpc_url, &address, SEL_GET_THRESHOLD).await else {
        return error_response(404, "Safe not found");
    };
    if !has_hex_value(&threshold_hex) {
        return error_response(404, "Safe not found");
    }
    let threshold = decode_u64(&threshold_hex).unwrap_or(0);
    if threshold == 0 {
        return error_response(404, "Safe not found");
    }

    let owners_hex = eth_call(&rpc_url, &address, SEL_GET_OWNERS)
        .await
        .unwrap_or_default();
    let owners = decode_address_array(&owners_hex, 0);

    let nonce_hex = eth_call(&rpc_url, &address, SEL_NONCE)
        .await
        .unwrap_or_default();
    let nonce = decode_u64(&nonce_hex).unwrap_or(0);

    let version_hex = eth_call(&rpc_url, &address, SEL_VERSION)
        .await
        .unwrap_or_default();
    let mut version = decode_string(&version_hex);
    if version.is_empty() {
        version = "1.5.0".to_string();
    }

    let modules_hex = eth_call(&rpc_url, &address, &encode_get_modules_paginated(100))
        .await
        .unwrap_or_default();
    let modules = decode_address_array(&modules_hex, 0);

    let mut implementation = eth_get_storage_address(&rpc_url, &address, SLOT_SINGLETON).await;
    if implementation.is_empty() || implementation.eq_ignore_ascii_case(ZERO_ADDR) {
        if let Ok(mc_hex) = eth_call(&rpc_url, &address, SEL_MASTER_COPY).await {
            if has_hex_value(&mc_hex) {
                implementation = decode_address_word(&mc_hex);
            }
        }
    }
    if implementation.is_empty() {
        implementation = ZERO_ADDR.to_string();
    }
    let fallback_handler = eth_get_storage_address(&rpc_url, &address, SLOT_FALLBACK_HANDLER).await;
    let guard = eth_get_storage_address(&rpc_url, &address, SLOT_GUARD).await;

    let mut owner_infos = Vec::with_capacity(owners.len());
    let mut pq_signers = Vec::new();
    for owner in &owners {
        let mut label = contract_label(chain, owner);
        if let Some(pq) = inspect_pq_signer(&rpc_url, owner).await {
            if label.is_none() {
                label = Some(format!("PQSigner ({})", pq.mode_name));
            }
            pq_signers.push(pq.to_json());
        }
        owner_infos.push(addr_info(owner, label));
    }

    let modules_val = if modules.is_empty() {
        Value::Null
    } else {
        Value::Array(modules.iter().map(|m| addr_info(m, None)).collect())
    };
    let version_state = if version == chain.recommended_master_copy_version {
        "UP_TO_DATE"
    } else {
        "UNKNOWN"
    };
    let tag = now_unix_secs().to_string();

    let mut out = json!({
        "address": addr_info(&address, contract_label(chain, &address)),
        "chainId": chain.chain_id,
        "nonce": nonce,
        "threshold": threshold,
        "owners": owner_infos,
        "implementation": addr_info(&implementation, contract_label(chain, &implementation)),
        "implementationVersionState": version_state,
        "modules": modules_val,
        "fallbackHandler": addr_info_or_null(&fallback_handler, contract_label(chain, &fallback_handler)),
        "guard": addr_info_or_null(&guard, None),
        "version": version,
        "collectiblesTag": tag,
        "txQueuedTag": tag,
        "txHistoryTag": tag,
        "messagesTag": tag,
    });
    if !pq_signers.is_empty() {
        out["pqSigners"] = Value::Array(pq_signers);
    }
    json_response(200, CacheTier::ShortState, &out)
}

/// `GET /v1/safe/chains/:chain_id/safes/:address/nonces`
pub async fn handle_nonces(cfg: &SafePluginConfig, chain_id: &str, raw_addr: &str) -> Response {
    let chain = match require_chain(chain_id) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let address = match require_address(raw_addr) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let rpc_url = cfg.rpc_url_for(chain);
    let Ok(nonce_hex) = eth_call(&rpc_url, &address, SEL_NONCE).await else {
        return error_response(404, "Safe not found");
    };
    if !has_hex_value(&nonce_hex) {
        return error_response(404, "Safe not found");
    }
    let n = decode_u64(&nonce_hex).unwrap_or(0);
    json_response(
        200,
        CacheTier::Fresh,
        &json!({ "currentNonce": n, "recommendedNonce": n }),
    )
}

/// `GET /v1/safe/chains/:chain_id/safes/:address/balances/:currency`
pub async fn handle_balances(
    cfg: &SafePluginConfig,
    chain_id: &str,
    raw_addr: &str,
    currency: &str,
) -> Response {
    let chain = match require_chain(chain_id) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let address = match require_address(raw_addr) {
        Ok(a) => a,
        Err(r) => return r,
    };
    if currency.is_empty()
        || currency.len() > 8
        || !currency.bytes().all(|b| b.is_ascii_alphabetic())
    {
        return error_response(400, "invalid currency");
    }

    let rpc_url = cfg.rpc_url_for(chain);
    let mut items = Vec::new();
    if let Ok(bal_hex) = eth_get_balance(&rpc_url, &address).await {
        items.push(json!({
            "tokenInfo": {
                "type": "NATIVE_TOKEN",
                "address": ZERO_ADDR,
                "decimals": chain.native_currency.decimals,
                "symbol": chain.native_currency.symbol,
                "name": chain.native_currency.name,
                "logoUri": chain.native_currency.logo_uri,
            },
            "balance": decode_u256_decimal(&bal_hex),
            "fiatBalance": "0",
            "fiatConversion": "0",
        }));
    }

    if let Some(bal_call) = encode_balance_of(&address) {
        for token_addr in cfg.tokens_for(chain) {
            let Ok(tok_bal_hex) = eth_call(&rpc_url, &token_addr, &bal_call).await else {
                continue;
            };
            let Some(bal) = decode_u256(&tok_bal_hex) else {
                continue;
            };
            if bal == U256::ZERO {
                continue;
            }
            let symbol = eth_call(&rpc_url, &token_addr, SEL_SYMBOL)
                .await
                .ok()
                .map(|h| decode_string(&h))
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "ERC20".to_string());
            let name = eth_call(&rpc_url, &token_addr, SEL_NAME)
                .await
                .ok()
                .map(|h| decode_string(&h))
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| symbol.clone());
            let decimals = eth_call(&rpc_url, &token_addr, SEL_DECIMALS)
                .await
                .ok()
                .and_then(|h| decode_u64(&h))
                .map(|d| d.min(255) as u8)
                .unwrap_or(18);
            items.push(json!({
                "tokenInfo": {
                    "type": "ERC20",
                    "address": token_addr,
                    "decimals": decimals,
                    "symbol": symbol,
                    "name": name,
                    "logoUri": Value::Null,
                },
                "balance": bal.to_string(),
                "fiatBalance": "0",
                "fiatConversion": "0",
            }));
        }
    }

    json_response(
        200,
        CacheTier::ShortState,
        &json!({ "fiatTotal": "0", "items": items }),
    )
}

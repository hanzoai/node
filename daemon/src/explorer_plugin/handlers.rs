// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Chain list, stats, and block handlers for `/v1/explorer/*`.

use super::chains::{chain_to_json, find_chain, ChainKind, ExplorerChainSpec, EXPLORER_CHAINS};
use super::{ExplorerPluginConfig, ExplorerState};
use crate::safe_plugin::abi::{decode_u256_decimal, decode_u64, normalize_address};
use crate::safe_plugin::handlers::{error_response, json_response, unix_secs_to_rfc3339};
use crate::safe_plugin::rpc::{rpc_call_hex_with_timeout, rpc_call_value_with_timeout};
use crate::safe_plugin::CacheTier;
use crate::zap::Response;
use serde_json::{json, Value};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BlockRef {
    Tag(&'static str),
    Number(u64),
    Hash(String),
}

/// Parse `:ref` in `/v1/explorer/chains/:chain_id/blocks/:ref`.
pub fn parse_block_ref(raw: &str) -> Option<BlockRef> {
    let lower = raw.to_ascii_lowercase();
    match lower.as_str() {
        "latest" => return Some(BlockRef::Tag("latest")),
        "pending" => return Some(BlockRef::Tag("pending")),
        "safe" => return Some(BlockRef::Tag("safe")),
        "finalized" => return Some(BlockRef::Tag("finalized")),
        "earliest" => return Some(BlockRef::Tag("earliest")),
        _ => {}
    }
    if let Some(hex_body) = raw
        .strip_prefix("0x")
        .or_else(|| raw.strip_prefix("0X"))
    {
        if hex_body.len() == 64 && hex_body.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Some(BlockRef::Hash(format!("0x{}", hex_body.to_ascii_lowercase())));
        }
        if !hex_body.is_empty()
            && hex_body.len() <= 16
            && hex_body.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return u64::from_str_radix(hex_body, 16).ok().map(BlockRef::Number);
        }
        return None;
    }
    if !raw.is_empty() && raw.bytes().all(|b| b.is_ascii_digit()) {
        return raw.parse::<u64>().ok().map(BlockRef::Number);
    }
    None
}

pub(super) fn require_chain(chain_id: &str) -> Result<&'static ExplorerChainSpec, Response> {
    find_chain(chain_id).ok_or_else(|| error_response(404, "chain not found"))
}

fn now_rfc3339() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    unix_secs_to_rfc3339(secs)
}

fn extract_native_height(val: &Value) -> Option<u64> {
    if let Some(n) = val.as_u64() {
        return Some(n);
    }
    if let Some(s) = val.as_str() {
        return s.parse::<u64>().ok().or_else(|| decode_u64(s));
    }
    let obj = val.as_object()?;
    for key in ["height", "blockHeight", "lastAcceptedHeight"] {
        if let Some(v) = obj.get(key) {
            if let Some(n) = v.as_u64() {
                return Some(n);
            }
            if let Some(s) = v.as_str() {
                if let Ok(n) = s.parse::<u64>() {
                    return Some(n);
                }
                if let Some(n) = decode_u64(s) {
                    return Some(n);
                }
            }
        }
    }
    None
}

/// `GET /v1/explorer/health` → Fresh (`Cache-Control: no-store`)
pub fn handle_health() -> Response {
    let evm_ids: Vec<&str> = EXPLORER_CHAINS
        .iter()
        .filter(|c| c.kind == ChainKind::Evm)
        .map(|c| c.chain_id)
        .collect();
    let native_ids: Vec<&str> = EXPLORER_CHAINS
        .iter()
        .filter(|c| c.kind == ChainKind::Native)
        .map(|c| c.chain_id)
        .collect();
    json_response(
        200,
        CacheTier::Fresh,
        &json!({
            "ok": true,
            "service": "hanzod-explorer-plugin",
            "version": env!("CARGO_PKG_VERSION"),
            "stateless": true,
            "dbFree": true,
            "evmChains": evm_ids,
            "nativeChains": native_ids,
        }),
    )
}

/// `GET /v1/explorer/chains` → ShortState
pub fn handle_chains(cfg: &ExplorerPluginConfig) -> Response {
    let chains: Vec<Value> = EXPLORER_CHAINS
        .iter()
        .map(|c| chain_to_json(cfg, c))
        .collect();
    let evm_count = EXPLORER_CHAINS
        .iter()
        .filter(|c| c.kind == ChainKind::Evm)
        .count();
    let native_count = EXPLORER_CHAINS.len() - evm_count;
    json_response(
        200,
        CacheTier::ShortState,
        &json!({
            "chains": chains,
            "count": chains.len(),
            "evm_count": evm_count,
            "native_count": native_count,
        }),
    )
}

/// `GET /v1/explorer/chains/:chain_id/stats` → ShortState (with 2s in-memory coalescing)
pub async fn handle_stats(
    cfg: &ExplorerPluginConfig,
    state: &ExplorerState,
    chain_id: &str,
) -> Response {
    let chain = match require_chain(chain_id) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let rpc_url = cfg.rpc_url_for(chain);
    let timeout = cfg.rpc_timeout;

    let res = state
        .stats
        .get_or_load(chain.chain_id, || async move {
            match chain.kind {
                ChainKind::Evm => {
                    let (blk_res, gas_res, cid_res) = tokio::join!(
                        rpc_call_hex_with_timeout(&rpc_url, "eth_blockNumber", json!([]), timeout),
                        rpc_call_hex_with_timeout(&rpc_url, "eth_gasPrice", json!([]), timeout),
                        rpc_call_hex_with_timeout(&rpc_url, "eth_chainId", json!([]), timeout),
                    );
                    let blk_hex = blk_res?;
                    let block_number = decode_u64(&blk_hex)
                        .ok_or_else(|| "invalid eth_blockNumber hex".to_string())?;
                    let gas_hex = gas_res.unwrap_or_else(|_| "0x0".to_string());
                    let gas_wei = decode_u256_decimal(&gas_hex);
                    let rpc_chain_id = cid_res
                        .ok()
                        .and_then(|h| decode_u64(&h))
                        .or_else(|| chain.chain_id.parse::<u64>().ok());
                    Ok(json!({
                        "chain_id": chain.chain_id,
                        "rpc_chain_id": rpc_chain_id,
                        "slug": chain.slug,
                        "name": chain.name,
                        "coin_symbol": chain.coin_symbol,
                        "kind": chain.kind.as_str(),
                        "block_number": block_number,
                        "block_number_hex": blk_hex,
                        "total_blocks": block_number.to_string(),
                        "gas_price_wei": gas_wei,
                        "gas_price_hex": gas_hex,
                        "fetched_at": now_rfc3339(),
                    }))
                }
                ChainKind::Native => {
                    let ns = chain.native_rpc_prefix.unwrap_or("qvm");
                    let method = format!("{ns}.getHeight");
                    let raw =
                        rpc_call_value_with_timeout(&rpc_url, &method, json!({}), timeout).await?;
                    let height = extract_native_height(&raw).unwrap_or(0);
                    Ok(json!({
                        "chain_id": chain.chain_id,
                        "slug": chain.slug,
                        "name": chain.name,
                        "coin_symbol": chain.coin_symbol,
                        "kind": chain.kind.as_str(),
                        "height": height,
                        "total_blocks": height.to_string(),
                        "fetched_at": now_rfc3339(),
                    }))
                }
            }
        })
        .await;

    match res {
        Ok((mut body, cached)) => {
            if let Some(obj) = body.as_object_mut() {
                obj.insert("cached".to_string(), Value::Bool(cached));
            }
            json_response(200, CacheTier::ShortState, &body)
        }
        Err(err) => error_response(502, &format!("rpc unavailable: {err}")),
    }
}

/// `GET /v1/explorer/chains/:chain_id/blocks/:ref`
/// - `latest` / `pending` / tags → ShortState
/// - numeric height or `0x` 32-byte block hash → Immutable
pub async fn handle_block(
    cfg: &ExplorerPluginConfig,
    chain_id: &str,
    raw_ref: &str,
) -> Response {
    let chain = match require_chain(chain_id) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let Some(block_ref) = parse_block_ref(raw_ref) else {
        return error_response(400, "invalid block reference");
    };
    let rpc_url = cfg.rpc_url_for(chain);
    let timeout = cfg.rpc_timeout;

    if chain.kind == ChainKind::Native {
        let ns = chain.native_rpc_prefix.unwrap_or("qvm");
        let (height, tier) = match block_ref {
            BlockRef::Tag("earliest") => (0, CacheTier::ShortState),
            BlockRef::Tag(_) => {
                let raw = match rpc_call_value_with_timeout(
                    &rpc_url,
                    &format!("{ns}.getHeight"),
                    json!({}),
                    timeout,
                )
                .await
                {
                    Ok(v) => v,
                    Err(e) => return error_response(502, &format!("rpc unavailable: {e}")),
                };
                (extract_native_height(&raw).unwrap_or(0), CacheTier::ShortState)
            }
            BlockRef::Number(n) => (n, CacheTier::Immutable),
            BlockRef::Hash(_) => {
                return error_response(400, "native chains require numeric height or tag");
            }
        };
        let raw = match rpc_call_value_with_timeout(
            &rpc_url,
            &format!("{ns}.getBlockByHeight"),
            json!({ "height": height }),
            timeout,
        )
        .await
        {
            Ok(v) if v.is_object() => v,
            Ok(_) => return error_response(404, "block not found"),
            Err(e) => return error_response(502, &format!("rpc unavailable: {e}")),
        };
        return json_response(
            200,
            tier,
            &json!({
                "chain_id": chain.chain_id,
                "slug": chain.slug,
                "kind": "native",
                "height": height,
                "number": height,
                "block": raw,
            }),
        );
    }

    let (tier, rpc_res) = match block_ref {
        BlockRef::Tag(tag) => (
            CacheTier::ShortState,
            rpc_call_value_with_timeout(
                &rpc_url,
                "eth_getBlockByNumber",
                json!([tag, false]),
                timeout,
            )
            .await,
        ),
        BlockRef::Number(n) => (
            CacheTier::Immutable,
            rpc_call_value_with_timeout(
                &rpc_url,
                "eth_getBlockByNumber",
                json!([format!("0x{n:x}"), false]),
                timeout,
            )
            .await,
        ),
        BlockRef::Hash(hash) => (
            CacheTier::Immutable,
            rpc_call_value_with_timeout(
                &rpc_url,
                "eth_getBlockByHash",
                json!([hash, false]),
                timeout,
            )
            .await,
        ),
    };

    let block = match rpc_res {
        Ok(v) if v.is_object() => v,
        Ok(_) => return error_response(404, "block not found"),
        Err(e) => return error_response(502, &format!("rpc unavailable: {e}")),
    };

    let number = block
        .get("number")
        .and_then(|v| v.as_str())
        .and_then(decode_u64);
    let hash = block
        .get("hash")
        .and_then(|v| v.as_str())
        .map(str::to_ascii_lowercase);
    let parent_hash = block
        .get("parentHash")
        .and_then(|v| v.as_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    let miner = block
        .get("miner")
        .and_then(|v| v.as_str())
        .and_then(normalize_address)
        .unwrap_or_default();
    let ts_unix = block
        .get("timestamp")
        .and_then(|v| v.as_str())
        .and_then(decode_u64)
        .unwrap_or(0);
    let timestamp = if ts_unix > 0 {
        unix_secs_to_rfc3339(ts_unix)
    } else {
        String::new()
    };
    let gas_limit = block
        .get("gasLimit")
        .and_then(|v| v.as_str())
        .map(decode_u256_decimal)
        .unwrap_or_else(|| "0".to_string());
    let gas_used = block
        .get("gasUsed")
        .and_then(|v| v.as_str())
        .map(decode_u256_decimal)
        .unwrap_or_else(|| "0".to_string());
    let base_fee = block
        .get("baseFeePerGas")
        .and_then(|v| v.as_str())
        .map(decode_u256_decimal);
    let txs = block
        .get("transactions")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let tx_count = txs.len();

    json_response(
        200,
        tier,
        &json!({
            "chain_id": chain.chain_id,
            "slug": chain.slug,
            "type": "block",
            "height": number,
            "number": number,
            "hash": hash,
            "parent_hash": parent_hash,
            "miner": { "hash": miner },
            "timestamp": timestamp,
            "timestamp_unix": ts_unix,
            "gas_limit": gas_limit,
            "gas_used": gas_used,
            "base_fee_per_gas": base_fee,
            "tx_count": tx_count,
            "transactions_count": tx_count,
            "transactions": txs,
        }),
    )
}

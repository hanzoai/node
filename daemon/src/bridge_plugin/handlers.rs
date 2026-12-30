// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Route handlers for `/v1/bridge/*` (health, networks, tokens, routes,
//! native-status, and stateless receipt-based swap decoding).

use super::logs::{decode_bridge_logs, normalize_tx_hash};
use super::registry::{
    build_routes, find_network, network_to_json, route_to_json, token_to_json, BridgeNetworkSpec,
    BRIDGE_NETWORKS, BRIDGE_TOKENS, NATIVE_CHAINS,
};
use super::{query_param, BridgePluginConfig};
use crate::safe_plugin::abi::{decode_u256_decimal, decode_u64, normalize_address};
use crate::safe_plugin::handlers::{error_response, json_response};
use crate::safe_plugin::rpc::{rpc_call_hex_with_timeout, rpc_call_value_with_timeout};
use crate::safe_plugin::CacheTier;
use crate::zap::{Request, Response};
use serde_json::{json, Value};
use std::time::Duration;
use tokio::task::JoinSet;

/// `GET /v1/bridge/health` → Fresh (`Cache-Control: no-store`)
pub fn handle_health() -> Response {
    let network_ids: Vec<&str> = BRIDGE_NETWORKS.iter().map(|n| n.chain_id).collect();
    let native_ids: Vec<&str> = NATIVE_CHAINS.iter().map(|n| n.id).collect();
    json_response(
        200,
        CacheTier::Fresh,
        &json!({
            "ok": true,
            "service": "hanzod-bridge-plugin",
            "version": env!("CARGO_PKG_VERSION"),
            "stateless": true,
            "dbFree": true,
            "custody": "decentralized-mpc",
            "centralizedSigning": false,
            "networks": network_ids,
            "nativeChains": native_ids,
        }),
    )
}

/// `GET /v1/bridge/networks` → ShortState
pub fn handle_networks(cfg: &BridgePluginConfig, req: &Request) -> Response {
    let version = query_param(&req.target, "version").map(str::to_ascii_lowercase);
    let data: Vec<Value> = BRIDGE_NETWORKS
        .iter()
        .filter(|net| match version.as_deref() {
            Some("testnet") | Some("devnet") => net.is_testnet,
            Some("mainnet") => !net.is_testnet,
            _ => true,
        })
        .map(|net| network_to_json(cfg, net))
        .collect();
    json_response(
        200,
        CacheTier::ShortState,
        &json!({
            "data": data,
            "count": data.len(),
        }),
    )
}

/// `GET /v1/bridge/tokens` → Immutable
pub fn handle_tokens(req: &Request) -> Response {
    let network_filter = query_param(&req.target, "network");
    let chain_filter = query_param(&req.target, "chain_id");
    let data: Vec<Value> = BRIDGE_TOKENS
        .iter()
        .filter(|t| {
            let net_ok = network_filter
                .map(|n| t.network.eq_ignore_ascii_case(n))
                .unwrap_or(true);
            let chain_ok = chain_filter.map(|c| t.chain_id == c).unwrap_or(true);
            net_ok && chain_ok
        })
        .map(token_to_json)
        .collect();
    json_response(
        200,
        CacheTier::Immutable,
        &json!({
            "data": data,
            "count": data.len(),
        }),
    )
}

/// `GET /v1/bridge/routes` → Immutable
pub fn handle_routes(req: &Request) -> Response {
    let src_filter = query_param(&req.target, "source_chain_id");
    let dst_filter = query_param(&req.target, "destination_chain_id");
    let asset_filter = query_param(&req.target, "asset");
    let version = query_param(&req.target, "version").map(str::to_ascii_lowercase);

    let data: Vec<Value> = build_routes()
        .into_iter()
        .filter(|r| {
            let src_ok = src_filter.map(|s| r.source_chain_id == s).unwrap_or(true);
            let dst_ok = dst_filter
                .map(|d| r.destination_chain_id == d)
                .unwrap_or(true);
            let asset_ok = asset_filter
                .map(|a| {
                    r.source_asset.eq_ignore_ascii_case(a)
                        || r.destination_asset.eq_ignore_ascii_case(a)
                })
                .unwrap_or(true);
            let ver_ok = match version.as_deref() {
                Some("testnet") | Some("devnet") => r.is_testnet,
                Some("mainnet") => !r.is_testnet,
                _ => true,
            };
            src_ok && dst_ok && asset_ok && ver_ok
        })
        .map(|r| route_to_json(&r))
        .collect();

    json_response(
        200,
        CacheTier::Immutable,
        &json!({
            "data": data,
            "count": data.len(),
        }),
    )
}

fn extract_native_height(val: &Value) -> Option<u64> {
    if let Some(n) = val.as_u64() {
        return Some(n);
    }
    if let Some(s) = val.as_str() {
        return s.parse::<u64>().ok().or_else(|| decode_u64(s));
    }
    let obj = val.as_object()?;
    for key in ["height", "blockHeight", "lastAcceptedHeight", "epoch"] {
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

async fn probe_evm_chain(
    net: &'static BridgeNetworkSpec,
    rpc_url: String,
    timeout: Duration,
) -> Value {
    match rpc_call_hex_with_timeout(&rpc_url, "eth_blockNumber", json!([]), timeout).await {
        Ok(hex_num) => {
            let height = decode_u64(&hex_num).unwrap_or(0);
            json!({
                "chain_id": net.chain_id,
                "internal_name": net.internal_name,
                "display_name": net.display_name,
                "is_testnet": net.is_testnet,
                "ok": true,
                "height": height,
                "height_hex": hex_num,
            })
        }
        Err(err) => json!({
            "chain_id": net.chain_id,
            "internal_name": net.internal_name,
            "display_name": net.display_name,
            "is_testnet": net.is_testnet,
            "ok": false,
            "height": Value::Null,
            "error": err,
        }),
    }
}

async fn probe_native_chain(
    chain: &'static super::registry::NativeChainSpec,
    rpc_url: String,
    timeout: Duration,
) -> (&'static str, Value) {
    let mut res =
        rpc_call_value_with_timeout(&rpc_url, chain.primary_method, json!({}), timeout).await;
    if res.is_err() {
        if let Some(fallback) = chain.fallback_method {
            res = rpc_call_value_with_timeout(&rpc_url, fallback, json!({}), timeout).await;
        }
    }
    match res {
        Ok(val) => {
            let height = extract_native_height(&val);
            let committee_size = val
                .get("members")
                .and_then(|v| v.as_array())
                .map(|a| a.len())
                .or_else(|| {
                    val.get("threshold")
                        .and_then(|v| v.as_u64())
                        .map(|n| n as usize)
                });
            (
                chain.id,
                json!({
                    "chain": chain.id,
                    "slug": chain.slug,
                    "name": chain.name,
                    "role": chain.role,
                    "ok": true,
                    "height": height,
                    "committee_size": committee_size,
                }),
            )
        }
        Err(err) => (
            chain.id,
            json!({
                "chain": chain.id,
                "slug": chain.slug,
                "name": chain.name,
                "role": chain.role,
                "ok": false,
                "height": Value::Null,
                "error": err,
            }),
        ),
    }
}

/// `GET /v1/bridge/native-status` → ShortState
pub async fn handle_native_status(cfg: &BridgePluginConfig) -> Response {
    let timeout = cfg.rpc_timeout;

    let mut evm_set = JoinSet::new();
    for (idx, net) in BRIDGE_NETWORKS.iter().enumerate() {
        let url = cfg.rpc_url_for(net);
        evm_set.spawn(async move { (idx, probe_evm_chain(net, url, timeout).await) });
    }

    let mut native_set = JoinSet::new();
    for chain in NATIVE_CHAINS {
        let url = cfg.native_rpc_url_for(chain);
        native_set.spawn(async move { probe_native_chain(chain, url, timeout).await });
    }

    let mut evm_indexed: Vec<(usize, Value)> = Vec::with_capacity(BRIDGE_NETWORKS.len());
    while let Some(res) = evm_set.join_next().await {
        if let Ok(item) = res {
            evm_indexed.push(item);
        }
    }
    evm_indexed.sort_by_key(|(i, _)| *i);
    let evm_chains: Vec<Value> = evm_indexed.into_iter().map(|(_, v)| v).collect();

    let mut native_map = serde_json::Map::new();
    let mut healthy_native = 0usize;
    while let Some(res) = native_set.join_next().await {
        if let Ok((id, val)) = res {
            if val.get("ok").and_then(|v| v.as_bool()) == Some(true) {
                healthy_native += 1;
            }
            native_map.insert(id.to_string(), val);
        }
    }

    let healthy_evm = evm_chains
        .iter()
        .filter(|v| v.get("ok").and_then(|b| b.as_bool()) == Some(true))
        .count();
    // These probes report RPC reachability only. The plugin cannot independently
    // attest validator agreement on B/M history or authorize native execution.
    let rpcs_available = healthy_native == NATIVE_CHAINS.len();

    json_response(
        200,
        CacheTier::ShortState,
        &json!({
            "driver": "native-bmq",
            "rpcs_available": rpcs_available,
            "fully_native_ready": false,
            "signing_enabled": false,
            "deposits_enabled": false,
            "custody": "decentralized-mpc",
            "healthy_native_chains": healthy_native,
            "total_native_chains": NATIVE_CHAINS.len(),
            "healthy_evm_chains": healthy_evm,
            "total_evm_chains": BRIDGE_NETWORKS.len(),
            "native_chains": Value::Object(native_map),
            "evm_chains": evm_chains,
        }),
    )
}

async fn lookup_swap_on_chain(
    net: &'static BridgeNetworkSpec,
    rpc_url: String,
    tx_hash: String,
    timeout: Duration,
) -> Option<(CacheTier, Value)> {
    let receipt = rpc_call_value_with_timeout(
        &rpc_url,
        "eth_getTransactionReceipt",
        json!([tx_hash]),
        timeout,
    )
    .await
    .ok()
    .filter(|v| v.is_object());

    if let Some(rcpt) = receipt {
        let block_number = rcpt
            .get("blockNumber")
            .and_then(|v| v.as_str())
            .and_then(decode_u64);
        let block_hash = rcpt
            .get("blockHash")
            .and_then(|v| v.as_str())
            .map(str::to_ascii_lowercase);
        let rcpt_ok = rcpt
            .get("status")
            .and_then(|v| v.as_str())
            .and_then(decode_u64)
            .map(|s| s == 1)
            .unwrap_or(true);
        let finalized = block_number.is_some();
        let events = decode_bridge_logs(&rcpt);
        let primary_action = events
            .first()
            .and_then(|e| e.get("action"))
            .and_then(|v| v.as_str())
            .unwrap_or("transfer");
        let status = if !rcpt_ok {
            "failed"
        } else if finalized {
            match primary_action {
                "lock_mint" => "locked",
                "burn_unlock" => "burned",
                "mint" => "minted",
                "unlock" => "unlocked",
                _ => "confirmed",
            }
        } else {
            "pending"
        };
        let from = rcpt
            .get("from")
            .and_then(|v| v.as_str())
            .and_then(normalize_address);
        let to = rcpt
            .get("to")
            .and_then(|v| v.as_str())
            .and_then(normalize_address);
        let tier = if finalized {
            CacheTier::Immutable
        } else {
            CacheTier::ShortState
        };
        let payload = json!({
            "data": {
                "id": tx_hash,
                "tx_hash": tx_hash,
                "source_tx_hash": tx_hash,
                "chain_id": net.chain_id,
                "source_network": net.internal_name,
                "status": status,
                "action": primary_action,
                "finalized": finalized,
                "receipt_success": rcpt_ok,
                "block_number": block_number,
                "block_hash": block_hash,
                "from": from,
                "to": to,
                "events": events,
            }
        });
        return Some((tier, payload));
    }

    // Fallback: check mempool (`eth_getTransactionByHash`) so pending txs return ShortState.
    let tx = rpc_call_value_with_timeout(
        &rpc_url,
        "eth_getTransactionByHash",
        json!([tx_hash]),
        timeout,
    )
    .await
    .ok()
    .filter(|v| v.is_object())?;

    let from = tx
        .get("from")
        .and_then(|v| v.as_str())
        .and_then(normalize_address);
    let to = tx
        .get("to")
        .and_then(|v| v.as_str())
        .and_then(normalize_address);
    let value = tx
        .get("value")
        .and_then(|v| v.as_str())
        .map(decode_u256_decimal)
        .unwrap_or_else(|| "0".to_string());

    Some((
        CacheTier::ShortState,
        json!({
            "data": {
                "id": tx_hash,
                "tx_hash": tx_hash,
                "source_tx_hash": tx_hash,
                "chain_id": net.chain_id,
                "source_network": net.internal_name,
                "status": "pending",
                "action": "pending",
                "finalized": false,
                "receipt_success": Value::Null,
                "block_number": Value::Null,
                "block_hash": Value::Null,
                "from": from,
                "to": to,
                "value": value,
                "events": [],
            }
        }),
    ))
}

/// `GET /v1/bridge/swaps/:tx_hash` → Immutable (finalized receipt) or ShortState (pending)
pub async fn handle_swap(cfg: &BridgePluginConfig, raw_hash: &str, req: &Request) -> Response {
    let Some(tx_hash) = normalize_tx_hash(raw_hash) else {
        return error_response(400, "invalid transaction hash");
    };
    let timeout = cfg.rpc_timeout;

    if let Some(chain_id) = query_param(&req.target, "chain_id") {
        let Some(net) = find_network(chain_id) else {
            return error_response(404, "chain not found");
        };
        let url = cfg.rpc_url_for(net);
        return match lookup_swap_on_chain(net, url, tx_hash, timeout).await {
            Some((tier, body)) => json_response(200, tier, &body),
            None => error_response(404, "swap transaction not found"),
        };
    }

    // No chain_id supplied: concurrently probe configured EVM chains and return
    // the first matching receipt/transaction in deterministic registry order.
    let mut set = JoinSet::new();
    for (idx, net) in BRIDGE_NETWORKS.iter().enumerate() {
        let url = cfg.rpc_url_for(net);
        let h = tx_hash.clone();
        set.spawn(async move { (idx, lookup_swap_on_chain(net, url, h, timeout).await) });
    }
    let mut hits: Vec<(usize, (CacheTier, Value))> = Vec::new();
    while let Some(res) = set.join_next().await {
        if let Ok((idx, Some(found))) = res {
            hits.push((idx, found));
        }
    }
    hits.sort_by_key(|(idx, _)| *idx);
    match hits.into_iter().next() {
        Some((_, (tier, body))) => json_response(200, tier, &body),
        None => error_response(404, "swap transaction not found"),
    }
}

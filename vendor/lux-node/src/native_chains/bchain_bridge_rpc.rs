// Copyright (C) 2025-2026, Lux Industries Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Native B-Chain `bridge_*` JSON-RPC compatibility handlers (`bridge_getInfo`,
//! `bridge_estimateFee` and dot-form aliases `bridge.getInfo`, `bridge.estimateFee`).
//!
//! Keeps `lux-bridge` (`GET /v1/bridge/info`, `GET /v1/bridge/quote`) and
//! downstream SDK callers talking directly to embedded `BChainVm` (`bchain/warp-v1`)
//! without `-32601 Method not found` errors.

use serde_json::{json, Map, Value};

use crate::qchain::QChainVm;
use crate::vm::Error;

use super::{hex_encode, opt_str};

/// Default bridge slippage tolerance (2.5%), matching `chains/bridgevm/quote.go`.
const DEFAULT_SLIPPAGE: f64 = 0.025;

/// Default estimated completion time for external-chain bridges (seconds).
const EXTERNAL_ESTIMATED_TIME_SECS: u64 = 180;

/// Estimated completion time for native Lux-ecosystem Warp transfers (seconds).
const WARP_ESTIMATED_TIME_SECS: u64 = 15;

/// Protocol fee on Lux-family exits: 100 bps (1.00%), matching `DefaultBridgeFeeRate`.
const EXIT_PROTOCOL_FEE_BPS: u64 = 100;

/// Protocol fee on inbound / cross-ecosystem routes: 10 bps (0.10%).
const STANDARD_PROTOCOL_FEE_BPS: u64 = 10;

/// Deterministic relay gas fee component: 5 bps (0.05%).
const BASE_GAS_FEE_BPS: u64 = 5;

/// Additional gas fee when `refuel` is requested: 5 bps (0.05%).
const REFUEL_GAS_FEE_BPS: u64 = 5;

/// Canonical supported chain identifiers reported by `bridge_getInfo`.
pub(crate) const SUPPORTED_CHAINS: &[(&str, u64)] = &[
    ("LUX_MAINNET", 96369),
    ("HANZO_MAINNET", 36963),
    ("ZOO_MAINNET", 200200),
    ("PARS_MAINNET", 18071),
    ("SPC_MAINNET", 36911),
    ("ETHEREUM_MAINNET", 1),
    ("BASE_MAINNET", 8453),
    ("ARBITRUM_MAINNET", 42161),
    ("SOLANA_MAINNET", 0),
    ("BITCOIN_MAINNET", 0),
    ("XRPL_MAINNET", 0),
];

/// Snapshot inputs passed from `BChainVm` to build `bridge_getInfo`.
pub(crate) struct BridgeInfoInput<'a> {
    pub vm_version: &'a str,
    pub qchain: &'a QChainVm,
    pub height: u64,
    pub tip_hash: [u8; 32],
    pub genesis_hash: [u8; 32],
    pub state_root: [u8; 32],
    pub threshold: usize,
    pub total_transfers: usize,
    pub locked_transfers: usize,
    pub attested_transfers: usize,
    pub minted_transfers: usize,
    pub total_bridged: u128,
}

/// Build the `bvm.getStatus` JSON-RPC response payload.
pub(crate) fn rpc_bvm_get_status(input: BridgeInfoInput<'_>) -> Value {
    let (qh, qtip, qepoch, _) = input.qchain.tip_snapshot();
    json!({
        "chain": "B",
        "vm": input.vm_version,
        "healthy": true,
        "height": input.height,
        "tipHash": format!("0x{}", hex_encode(&input.tip_hash)),
        "genesisHash": format!("0x{}", hex_encode(&input.genesis_hash)),
        "stateRoot": format!("0x{}", hex_encode(&input.state_root)),
        "qchainHeight": qh,
        "qchainTipHash": format!("0x{}", hex_encode(&qtip)),
        "qchainEpoch": qepoch,
        "totalTransfers": input.total_transfers,
        "lockedTransfers": input.locked_transfers,
        "attestedTransfers": input.attested_transfers,
        "mintedTransfers": input.minted_transfers,
        "threshold": input.threshold,
    })
}

/// Build the `bridge_getInfo` / `bridge.getInfo` JSON-RPC response payload.
pub(crate) fn rpc_bridge_get_info(input: BridgeInfoInput<'_>) -> Value {
    let (qh, qtip, qepoch, _) = input.qchain.tip_snapshot();
    let epoch_key = input
        .qchain
        .latest_epoch_commitment()
        .map(|ec| ec.group_public_key)
        .filter(|pk| !pk.is_empty());
    let mpc_ready = epoch_key.is_some();
    let mpc_public_key = epoch_key
        .as_deref()
        .map(|pk| format!("0x{}", hex_encode(pk)))
        .unwrap_or_default();

    let supported_chains: Vec<&str> = SUPPORTED_CHAINS.iter().map(|(name, _)| *name).collect();
    let supported_routes: Vec<Value> = [
        ("LUX_MAINNET", 96369u64, "HANZO_MAINNET", 36963u64, &["LUX", "AI", "USDC"][..]),
        ("HANZO_MAINNET", 36963, "LUX_MAINNET", 96369, &["AI", "LUX", "USDC"]),
        ("LUX_MAINNET", 96369, "ZOO_MAINNET", 200200, &["LUX", "ZOO", "USDC"]),
        ("LUX_MAINNET", 96369, "PARS_MAINNET", 18071, &["LUX", "PARS", "USDC"]),
        ("ETHEREUM_MAINNET", 1, "LUX_MAINNET", 96369, &["ETH", "USDC", "USDT", "WBTC"]),
        ("LUX_MAINNET", 96369, "ETHEREUM_MAINNET", 1, &["LETH", "LUSDC", "LUSDT", "LBTC", "LUX"]),
        ("BASE_MAINNET", 8453, "LUX_MAINNET", 96369, &["ETH", "USDC"]),
        ("ARBITRUM_MAINNET", 42161, "LUX_MAINNET", 96369, &["ETH", "USDC"]),
        ("BITCOIN_MAINNET", 0, "LUX_MAINNET", 96369, &["BTC"]),
        ("SOLANA_MAINNET", 0, "LUX_MAINNET", 96369, &["SOL", "USDC"]),
        ("XRPL_MAINNET", 0, "LUX_MAINNET", 96369, &["XRP"]),
    ]
    .iter()
    .map(|(src, src_id, dst, dst_id, assets)| {
        json!({
            "sourceChain": src,
            "sourceChainId": src_id,
            "destChain": dst,
            "destChainId": dst_id,
            "assets": assets,
        })
    })
    .collect();

    json!({
        "version": input.vm_version,
        "nodeId": "bchain-native",
        "chain": "B",
        "chainId": "B",
        "vm": input.vm_version,
        "healthy": true,
        "mpcReady": mpc_ready,
        "mpcPublicKey": mpc_public_key,
        "threshold": input.threshold,
        "totalParties": input.threshold.max(1),
        "height": input.height,
        "tipHash": format!("0x{}", hex_encode(&input.tip_hash)),
        "genesisHash": format!("0x{}", hex_encode(&input.genesis_hash)),
        "stateRoot": format!("0x{}", hex_encode(&input.state_root)),
        "qchainHeight": qh,
        "qchainTipHash": format!("0x{}", hex_encode(&qtip)),
        "qchainEpoch": qepoch,
        "supportedChains": supported_chains,
        "supportedRoutes": supported_routes,
        "totalTransfers": input.total_transfers,
        "lockedTransfers": input.locked_transfers,
        "attestedTransfers": input.attested_transfers,
        "mintedTransfers": input.minted_transfers,
        "totalBridged": input.total_bridged.to_string(),
        "totalFees": "0",
    })
}

/// Answer `bridge_estimateFee` / `bridge.estimateFee` with deterministic fee and
/// net receive math compatible with `lux-bridge` (`bchain.FeeEstimate`).
pub(crate) fn rpc_bridge_estimate_fee(params: &Value) -> Result<Value, Error> {
    let obj = extract_object(params)?;
    let src_raw = req_chain_field(
        obj,
        &[
            "sourceChain",
            "source_chain",
            "sourceNetwork",
            "source_network",
            "sourceChainId",
            "source_chain_id",
        ],
    )?;
    let dst_raw = req_chain_field(
        obj,
        &[
            "destChain",
            "dest_chain",
            "destinationChain",
            "destination_chain",
            "destinationNetwork",
            "destination_network",
            "destChainId",
            "dest_chain_id",
        ],
    )?;
    let src_chain = normalize_chain(&src_raw)?;
    let dst_chain = normalize_chain(&dst_raw)?;
    if src_chain == dst_chain {
        return Err(Error::BadRequest(
            "sourceChain and destChain must be distinct".into(),
        ));
    }

    let src_asset = opt_str(
        obj,
        &["sourceAsset", "source_asset", "sourceToken", "source_token", "token", "asset"],
        64,
    )?
    .ok_or_else(|| Error::BadRequest("missing required field: sourceAsset".into()))?;
    let dst_asset = opt_str(
        obj,
        &["destAsset", "dest_asset", "destinationAsset", "destination_asset", "destinationToken", "destination_token"],
        64,
    )?
    .unwrap_or_else(|| src_asset.clone());

    let amount = req_positive_amount(obj)?;
    let refuel = obj
        .get("refuel")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let ratio = asset_exchange_ratio(&src_asset, &dst_asset)?;
    let gross = amount * ratio;
    if !gross.is_finite() || gross <= 0.0 {
        return Err(Error::BadRequest("computed gross amount is invalid".into()));
    }

    let src_is_lux = is_lux_family(&src_chain);
    let dst_is_lux = is_lux_family(&dst_chain);
    let protocol_bps = if src_is_lux && !dst_is_lux {
        EXIT_PROTOCOL_FEE_BPS
    } else {
        STANDARD_PROTOCOL_FEE_BPS
    };
    let gas_bps = BASE_GAS_FEE_BPS + if refuel { REFUEL_GAS_FEE_BPS } else { 0 };
    let total_bps = protocol_bps + gas_bps;

    let protocol_fee = gross * (protocol_bps as f64) / 10_000.0;
    let gas_fee = gross * (gas_bps as f64) / 10_000.0;
    let total_fee = protocol_fee + gas_fee;
    let net_amount = (gross - total_fee).max(0.0);
    let min_receive = net_amount * (1.0 - DEFAULT_SLIPPAGE);
    let estimated_time = if src_is_lux && dst_is_lux {
        WARP_ESTIMATED_TIME_SECS
    } else {
        EXTERNAL_ESTIMATED_TIME_SECS
    };

    Ok(json!({
        "feeAmount": format_decimal(total_fee),
        "netAmount": format_decimal(net_amount),
        "estimatedTime": estimated_time,
        "protocolFee": format_decimal(protocol_fee),
        "gasFee": format_decimal(gas_fee),
        "feeBps": total_bps,
        "minReceiveAmount": format_decimal(min_receive),
        "slippage": DEFAULT_SLIPPAGE,
        "sourceChain": src_chain,
        "destChain": dst_chain,
        "sourceAsset": src_asset.to_ascii_uppercase(),
        "destAsset": dst_asset.to_ascii_uppercase(),
        "inputAmount": format_decimal(amount),
        "refuel": refuel,
    }))
}

fn extract_object(params: &Value) -> Result<&Map<String, Value>, Error> {
    match params {
        Value::Object(m) => Ok(m),
        Value::Array(arr) => arr
            .first()
            .and_then(Value::as_object)
            .ok_or_else(|| Error::BadRequest("expected params object".into())),
        _ => Err(Error::BadRequest("expected params object".into())),
    }
}

fn req_chain_field(obj: &Map<String, Value>, keys: &[&str]) -> Result<String, Error> {
    for &k in keys {
        if let Some(v) = obj.get(k) {
            if let Some(s) = v.as_str() {
                let t = s.trim();
                if !t.is_empty() && t.len() <= 64 {
                    return Ok(t.to_string());
                }
            } else if let Some(n) = v.as_u64() {
                if n > 0 {
                    return Ok(n.to_string());
                }
            }
        }
    }
    Err(Error::BadRequest(format!("missing required field: {}", keys[0])))
}

fn req_positive_amount(obj: &Map<String, Value>) -> Result<f64, Error> {
    let raw = obj
        .get("amount")
        .or_else(|| obj.get("value"))
        .ok_or_else(|| Error::BadRequest("missing required field: amount".into()))?;
    let amt = match raw {
        Value::String(s) => s
            .trim()
            .parse::<f64>()
            .map_err(|_| Error::BadRequest(format!("invalid amount {s:?}")))?,
        Value::Number(n) => n
            .as_f64()
            .ok_or_else(|| Error::BadRequest("invalid numeric amount".into()))?,
        _ => return Err(Error::BadRequest("amount must be a positive number".into())),
    };
    if !amt.is_finite() || amt <= 0.0 {
        return Err(Error::BadRequest("amount must be a positive number".into()));
    }
    Ok(amt)
}

fn normalize_chain(raw: &str) -> Result<String, Error> {
    let up = raw.trim().to_ascii_uppercase().replace('-', "_");
    let mapped = match up.as_str() {
        "LUX" | "LUX_MAINNET" | "LUX_C" | "96369" => "LUX_MAINNET",
        "LUX_TESTNET" | "96368" | "96300" => "LUX_TESTNET",
        "LUX_DEVNET" | "31337" => "LUX_DEVNET",
        "HANZO" | "HANZO_MAINNET" | "36963" => "HANZO_MAINNET",
        "HANZO_TESTNET" | "36962" => "HANZO_TESTNET",
        "HANZO_DEVNET" | "36961" => "HANZO_DEVNET",
        "ZOO" | "ZOO_MAINNET" | "200200" => "ZOO_MAINNET",
        "ZOO_TESTNET" | "200201" => "ZOO_TESTNET",
        "ZOO_DEVNET" | "200202" => "ZOO_DEVNET",
        "PARS" | "PARS_MAINNET" | "18071" => "PARS_MAINNET",
        "PARS_TESTNET" | "18072" => "PARS_TESTNET",
        "SPC" | "SPC_MAINNET" | "36911" => "SPC_MAINNET",
        "ETH" | "ETHEREUM" | "ETHEREUM_MAINNET" | "1" => "ETHEREUM_MAINNET",
        "SEPOLIA" | "ETHEREUM_SEPOLIA" | "11155111" => "ETHEREUM_SEPOLIA",
        "BASE" | "BASE_MAINNET" | "8453" => "BASE_MAINNET",
        "ARB" | "ARBITRUM" | "ARBITRUM_MAINNET" | "42161" => "ARBITRUM_MAINNET",
        "OP" | "OPTIMISM" | "OPTIMISM_MAINNET" | "10" => "OPTIMISM_MAINNET",
        "POLY" | "POLYGON" | "POLYGON_MAINNET" | "137" => "POLYGON_MAINNET",
        "BSC" | "BNB" | "BSC_MAINNET" | "56" => "BSC_MAINNET",
        "AVAX" | "AVALANCHE" | "AVALANCHE_MAINNET" | "43114" => "AVALANCHE_MAINNET",
        "SOL" | "SOLANA" | "SOLANA_MAINNET" => "SOLANA_MAINNET",
        "BTC" | "BITCOIN" | "BITCOIN_MAINNET" => "BITCOIN_MAINNET",
        "XRP" | "XRPL" | "XRPL_MAINNET" => "XRPL_MAINNET",
        "TON" | "TON_MAINNET" => "TON_MAINNET",
        "SUI" | "SUI_MAINNET" => "SUI_MAINNET",
        other => {
            if other.chars().all(|c| c.is_ascii_digit()) && !other.is_empty() && other != "0" {
                return Ok(format!("CHAIN_{other}"));
            }
            return Err(Error::BadRequest(format!("unsupported bridge chain: {raw:?}")));
        }
    };
    Ok(mapped.to_string())
}

fn is_lux_family(chain: &str) -> bool {
    chain.starts_with("LUX_")
        || chain.starts_with("HANZO_")
        || chain.starts_with("ZOO_")
        || chain.starts_with("PARS_")
        || chain.starts_with("SPC_")
}

fn canonical_asset(raw: &str) -> String {
    let up = raw.trim().to_ascii_uppercase();
    match up.as_str() {
        "WETH" | "LETH" | "ZETH" => "ETH".to_string(),
        "WBTC" | "LBTC" | "ZBTC" => "BTC".to_string(),
        "WLUX" => "LUX".to_string(),
        "LUSDC" | "ZUSDC" => "USDC".to_string(),
        "LUSDT" | "ZUSDT" => "USDT".to_string(),
        "LUSD" => "USDC".to_string(),
        "LSOL" | "WSOL" => "SOL".to_string(),
        "LXRP" => "XRP".to_string(),
        "HANZO" | "WHANZO" => "AI".to_string(),
        "MATIC" => "POL".to_string(),
        _ => up,
    }
}

fn reference_usd_price(canonical: &str) -> Option<f64> {
    match canonical {
        "ETH" => Some(3500.0),
        "BTC" => Some(65000.0),
        "LUX" => Some(2.50),
        "AI" => Some(1.00),
        "ZOO" => Some(0.05),
        "PARS" => Some(0.10),
        "SOL" => Some(150.0),
        "TON" => Some(6.00),
        "XRP" => Some(2.00),
        "XLM" => Some(0.40),
        "BNB" => Some(600.0),
        "AVAX" => Some(35.0),
        "POL" => Some(0.50),
        "SUI" => Some(3.00),
        "USDC" | "USDT" | "DAI" => Some(1.00),
        _ => None,
    }
}

fn asset_exchange_ratio(src_asset: &str, dst_asset: &str) -> Result<f64, Error> {
    let src = canonical_asset(src_asset);
    let dst = canonical_asset(dst_asset);
    if src == dst {
        return Ok(1.0);
    }
    let src_usd = reference_usd_price(&src)
        .ok_or_else(|| Error::BadRequest(format!("unknown source asset: {src_asset:?}")))?;
    let dst_usd = reference_usd_price(&dst)
        .ok_or_else(|| Error::BadRequest(format!("unknown destination asset: {dst_asset:?}")))?;
    Ok(src_usd / dst_usd)
}

fn format_decimal(v: f64) -> String {
    if v == 0.0 || v.abs() < 1e-12 {
        return "0".to_string();
    }
    let s = format!("{v:.8}");
    let trimmed = s.trim_end_matches('0').trim_end_matches('.');
    if trimmed.is_empty() || trimmed == "-0" {
        "0".to_string()
    } else {
        trimmed.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn estimate_fee_returns_deterministic_net_and_fee_for_lux_exit_and_warp() {
        let exit = rpc_bridge_estimate_fee(&json!({
            "sourceChain": "LUX_MAINNET",
            "destChain": "ETHEREUM_MAINNET",
            "sourceAsset": "LUSDC",
            "destAsset": "USDC",
            "amount": "100",
        }))
        .expect("exit quote");
        assert_eq!(exit["feeBps"], 105);
        assert_eq!(exit["protocolFee"], "1");
        assert_eq!(exit["gasFee"], "0.05");
        assert_eq!(exit["feeAmount"], "1.05");
        assert_eq!(exit["netAmount"], "98.95");
        assert_eq!(exit["estimatedTime"], 180);

        let warp = rpc_bridge_estimate_fee(&json!([{
            "sourceChainId": 96369,
            "destChainId": 36963,
            "sourceAsset": "LUX",
            "destAsset": "LUX",
            "amount": "200",
            "refuel": true,
        }]))
        .expect("warp quote");
        assert_eq!(warp["feeBps"], 20);
        assert_eq!(warp["feeAmount"], "0.4");
        assert_eq!(warp["netAmount"], "199.6");
        assert_eq!(warp["estimatedTime"], 15);
    }

    #[test]
    fn estimate_fee_rejects_same_chain_and_non_positive_amount() {
        assert!(rpc_bridge_estimate_fee(&json!({
            "sourceChain": "LUX_MAINNET",
            "destChain": "96369",
            "sourceAsset": "LUX",
            "amount": "10",
        }))
        .is_err());
        assert!(rpc_bridge_estimate_fee(&json!({
            "sourceChain": "LUX_MAINNET",
            "destChain": "ETHEREUM_MAINNET",
            "sourceAsset": "LUX",
            "amount": "0",
        }))
        .is_err());
        assert!(rpc_bridge_estimate_fee(&json!({
            "sourceChain": "UNKNOWN_CHAIN",
            "destChain": "ETHEREUM_MAINNET",
            "sourceAsset": "LUX",
            "amount": "10",
        }))
        .is_err());
    }
}

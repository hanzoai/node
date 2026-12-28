// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Pure-Rust Keccak-256 event log decoding for Lux Bridge (`Bridge.sol`,
//! `XChainVault.sol`, `ERC20B.sol`, `ETHVault.sol`) transaction receipts.

use crate::safe_plugin::abi::{decode_u256_decimal, decode_u64, normalize_address};
use serde_json::{json, Value};
use sha3::{Digest, Keccak256};

/// Canonical Lux Bridge / XChainVault / ERC20B Solidity event signatures.
struct BridgeEventSig {
    name: &'static str,
    action: &'static str,
    signature: &'static str,
}

const BRIDGE_EVENT_SIGS: &[BridgeEventSig] = &[
    BridgeEventSig {
        name: "BridgeBurned",
        action: "burn_unlock",
        signature: "BridgeBurned(bytes32,address,address,uint256,uint256,address,bool,uint256)",
    },
    BridgeEventSig {
        name: "VaultDeposit",
        action: "lock_mint",
        signature: "VaultDeposit(address,uint256,address)",
    },
    BridgeEventSig {
        name: "TokenVaulted",
        action: "lock_mint",
        signature: "TokenVaulted(bytes32,address,uint32,uint8,address,uint256,uint256)",
    },
    BridgeEventSig {
        name: "BridgeMinted",
        action: "mint",
        signature: "BridgeMinted(bytes32,address,address,uint256)",
    },
    BridgeEventSig {
        name: "BridgeWithdrawn",
        action: "unlock",
        signature: "BridgeWithdrawn(bytes32,address,address,uint256)",
    },
    BridgeEventSig {
        name: "VaultWithdraw",
        action: "unlock",
        signature: "VaultWithdraw(address,uint256,address)",
    },
    BridgeEventSig {
        name: "BridgeBurn",
        action: "burn_unlock",
        signature: "BridgeBurn(address,uint256)",
    },
    BridgeEventSig {
        name: "BridgeMint",
        action: "mint",
        signature: "BridgeMint(address,uint256)",
    },
    BridgeEventSig {
        name: "Deposit",
        action: "lock_mint",
        signature: "Deposit(address,uint256)",
    },
];

pub fn event_topic0(signature: &str) -> String {
    let mut hasher = Keccak256::new();
    hasher.update(signature.as_bytes());
    format!("0x{}", hex::encode(hasher.finalize()))
}

pub fn normalize_tx_hash(raw: &str) -> Option<String> {
    let hex_part = raw
        .strip_prefix("0x")
        .or_else(|| raw.strip_prefix("0X"))?;
    if hex_part.len() != 64 || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(format!("0x{}", hex_part.to_ascii_lowercase()))
}

fn topic_to_address(topic: &str) -> Option<String> {
    let raw = topic
        .strip_prefix("0x")
        .or_else(|| topic.strip_prefix("0X"))?;
    if raw.len() != 64 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(format!("0x{}", raw[24..].to_ascii_lowercase()))
}

fn data_word_hex(data: &str, word_idx: usize) -> Option<String> {
    let raw = data
        .strip_prefix("0x")
        .or_else(|| data.strip_prefix("0X"))?;
    let start = word_idx * 64;
    let end = start + 64;
    if raw.len() < end {
        return None;
    }
    Some(format!("0x{}", &raw[start..end]))
}

/// Decode Lux Bridge lock/burn/mint/unlock events from an EVM transaction receipt.
pub fn decode_bridge_logs(receipt: &Value) -> Vec<Value> {
    let Some(logs) = receipt.get("logs").and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for log in logs {
        let Some(topics) = log.get("topics").and_then(|v| v.as_array()) else {
            continue;
        };
        let Some(topic0) = topics.first().and_then(|t| t.as_str()) else {
            continue;
        };
        let Some(sig) = BRIDGE_EVENT_SIGS
            .iter()
            .find(|s| event_topic0(s.signature).eq_ignore_ascii_case(topic0))
        else {
            continue;
        };

        let contract = log
            .get("address")
            .and_then(|v| v.as_str())
            .and_then(normalize_address)
            .unwrap_or_default();
        let data = log.get("data").and_then(|v| v.as_str()).unwrap_or("0x");
        let log_index = log
            .get("logIndex")
            .and_then(|v| v.as_str())
            .and_then(decode_u64)
            .unwrap_or(0);

        let mut ev = json!({
            "event": sig.name,
            "action": sig.action,
            "contract": contract,
            "topic0": topic0.to_ascii_lowercase(),
            "log_index": log_index,
        });

        match sig.name {
            "BridgeBurned" => {
                if let Some(id) = topics.get(1).and_then(|v| v.as_str()) {
                    ev["burn_id"] = json!(id.to_ascii_lowercase());
                }
                if let Some(tok) = topics.get(2).and_then(|v| v.as_str()).and_then(topic_to_address) {
                    ev["token"] = json!(tok);
                }
                if let Some(sender) = topics.get(3).and_then(|v| v.as_str()).and_then(topic_to_address) {
                    ev["sender"] = json!(sender);
                }
                if let Some(amt) = data_word_hex(data, 0) {
                    ev["amount"] = json!(decode_u256_decimal(&amt));
                }
                if let Some(to_chain) = data_word_hex(data, 1).and_then(|w| decode_u64(&w)) {
                    ev["destination_chain_id"] = json!(to_chain.to_string());
                }
                if let Some(rcpt) = data_word_hex(data, 2).and_then(|w| topic_to_address(&w)) {
                    ev["recipient"] = json!(rcpt);
                }
            }
            "VaultDeposit" | "VaultWithdraw" => {
                if let Some(acct) = topics.get(1).and_then(|v| v.as_str()).and_then(topic_to_address) {
                    ev["account"] = json!(acct);
                }
                if let Some(tok) = topics.get(2).and_then(|v| v.as_str()).and_then(topic_to_address) {
                    ev["token"] = json!(tok);
                }
                if let Some(amt) = data_word_hex(data, 0) {
                    ev["amount"] = json!(decode_u256_decimal(&amt));
                }
            }
            "BridgeMinted" | "BridgeWithdrawn" => {
                if let Some(cid) = topics.get(1).and_then(|v| v.as_str()) {
                    ev["claim_id"] = json!(cid.to_ascii_lowercase());
                }
                if let Some(rcpt) = topics.get(2).and_then(|v| v.as_str()).and_then(topic_to_address) {
                    ev["recipient"] = json!(rcpt);
                }
                if let Some(tok) = topics.get(3).and_then(|v| v.as_str()).and_then(topic_to_address) {
                    ev["token"] = json!(tok);
                }
                if let Some(amt) = data_word_hex(data, 0) {
                    ev["amount"] = json!(decode_u256_decimal(&amt));
                }
            }
            "BridgeBurn" | "BridgeMint" | "Deposit" => {
                if let Some(acct) = topics.get(1).and_then(|v| v.as_str()).and_then(topic_to_address) {
                    ev["account"] = json!(acct);
                }
                if let Some(amt) = data_word_hex(data, 0) {
                    ev["amount"] = json!(decode_u256_decimal(&amt));
                }
            }
            "TokenVaulted" => {
                if let Some(vid) = topics.get(1).and_then(|v| v.as_str()) {
                    ev["vault_id"] = json!(vid.to_ascii_lowercase());
                }
                if let Some(tok) = topics.get(2).and_then(|v| v.as_str()).and_then(topic_to_address) {
                    ev["token"] = json!(tok);
                }
                if let Some(dep) = topics.get(3).and_then(|v| v.as_str()).and_then(topic_to_address) {
                    ev["depositor"] = json!(dep);
                }
            }
            _ => {}
        }
        out.push(ev);
    }
    out
}

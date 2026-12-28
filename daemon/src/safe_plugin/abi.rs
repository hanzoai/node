// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Pure-Rust Ethereum ABI encoding/decoding for Safe v1.5.0, ERC-20, ERC-721,
//! PQSigner ERC-1271, and calldata decoding.

use super::chains::ZERO_ADDR;
use alloy_primitives::U256;
use base64::Engine as _;
use serde_json::{json, Map, Value};

/// Safe storage slots (keccak256 of manager namespace strings).
pub const SLOT_SINGLETON: &str =
    "0x0000000000000000000000000000000000000000000000000000000000000000";
pub const SLOT_FALLBACK_HANDLER: &str =
    "0x6c9a6c4a39284e37ed1cf53d337577d14212a4870fb976a4366c693b939918d5";
pub const SLOT_GUARD: &str =
    "0x4a204f620c8c5ccdca3fd54d003badd85ba500436a431f0cbda4f558c93c34c8";

/// Safe & ERC-20 / ERC-721 / PQSigner 4-byte selectors.
pub const SEL_GET_OWNERS: &str = "0xa0e67e2b";
pub const SEL_GET_THRESHOLD: &str = "0xe75235b8";
pub const SEL_NONCE: &str = "0xaffed0e0";
pub const SEL_VERSION: &str = "0xffa1ad74";
pub const SEL_MASTER_COPY: &str = "0xa619486e";
pub const SEL_GET_MODULES_PAGINATED: &str = "0xcc2f8452";
pub const SEL_BALANCE_OF: &str = "0x70a08231";
pub const SEL_TOKEN_OF_OWNER_BY_INDEX: &str = "0x2f745c59";
pub const SEL_TOKEN_URI: &str = "0xc87b56dd";
pub const SEL_NAME: &str = "0x06fdde03";
pub const SEL_SYMBOL: &str = "0x95d89b41";
pub const SEL_DECIMALS: &str = "0x313ce567";

pub const SEL_PQ_SCHEME: &str = "0x8518b0ad";
pub const SEL_PQ_MODE: &str = "0x295a5212";
pub const SEL_PQ_PUBKEY_HASH: &str = "0x77a4cfd8";

/// Validate and normalize a 20-byte `0x`-prefixed Ethereum address to lowercase.
pub fn normalize_address(addr: &str) -> Option<String> {
    let raw = addr
        .strip_prefix("0x")
        .or_else(|| addr.strip_prefix("0X"))?;
    if raw.len() != 40 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(format!("0x{}", raw.to_ascii_lowercase()))
}

/// Extract a 32-byte `0x`-prefixed transaction hash from either a raw hash or a
/// Safe CGW composite ID (`multisig_<safe>_<hash>`, `ethereum_<safe>_<hash>`, `module_<safe>_<hash>`).
pub fn extract_tx_hash(id: &str) -> Option<String> {
    let candidate = if id.starts_with("0x") || id.starts_with("0X") {
        id
    } else {
        let mut parts = id.split('_');
        let kind = parts.next()?;
        if !matches!(kind, "multisig" | "ethereum" | "module") {
            return None;
        }
        let safe = parts.next()?;
        normalize_address(safe)?;
        let hash = parts.next()?;
        if parts.next().is_some() {
            return None;
        }
        hash
    };
    let raw = candidate
        .strip_prefix("0x")
        .or_else(|| candidate.strip_prefix("0X"))?;
    if raw.len() != 64 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(format!("0x{}", raw.to_ascii_lowercase()))
}

pub fn has_hex_value(hex_str: &str) -> bool {
    let trimmed = hex_str
        .strip_prefix("0x")
        .or_else(|| hex_str.strip_prefix("0X"))
        .unwrap_or(hex_str);
    trimmed.len() >= 2 && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn hex_to_bytes(s: &str) -> Option<Vec<u8>> {
    let raw = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    if raw.is_empty() {
        return Some(Vec::new());
    }
    if !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    if raw.len() % 2 == 1 {
        let padded = format!("0{raw}");
        hex::decode(padded).ok()
    } else {
        hex::decode(raw).ok()
    }
}

pub fn encode_address_word(addr: &str) -> Option<String> {
    let norm = normalize_address(addr)?;
    Some(format!("{:0>64}", &norm[2..]))
}

pub fn encode_u64_word(val: u64) -> String {
    format!("{val:064x}")
}

pub fn encode_u256_word(val: U256) -> String {
    format!("{val:064x}")
}

pub fn encode_get_modules_paginated(page_size: u64) -> String {
    // start = SENTINEL_MODULES (0x1), pageSize
    format!(
        "{SEL_GET_MODULES_PAGINATED}{}{}",
        encode_u64_word(1),
        encode_u64_word(page_size)
    )
}

pub fn encode_balance_of(owner: &str) -> Option<String> {
    Some(format!("{SEL_BALANCE_OF}{}", encode_address_word(owner)?))
}

pub fn encode_token_of_owner_by_index(owner: &str, index: u64) -> Option<String> {
    Some(format!(
        "{SEL_TOKEN_OF_OWNER_BY_INDEX}{}{}",
        encode_address_word(owner)?,
        encode_u64_word(index)
    ))
}

pub fn encode_token_uri(token_id: U256) -> String {
    format!("{SEL_TOKEN_URI}{}", encode_u256_word(token_id))
}

pub fn decode_u256(hex_str: &str) -> Option<U256> {
    let raw = hex_str
        .strip_prefix("0x")
        .or_else(|| hex_str.strip_prefix("0X"))
        .unwrap_or(hex_str);
    if raw.is_empty() {
        return Some(U256::ZERO);
    }
    if raw.len() > 64 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    U256::from_str_radix(raw, 16).ok()
}

pub fn decode_u64(hex_str: &str) -> Option<u64> {
    let v = decode_u256(hex_str)?;
    u64::try_from(v).ok()
}

pub fn decode_u256_decimal(hex_str: &str) -> String {
    decode_u256(hex_str).unwrap_or(U256::ZERO).to_string()
}

pub fn decode_address_word(hex_str: &str) -> String {
    let Some(bytes) = hex_to_bytes(hex_str) else {
        return ZERO_ADDR.to_string();
    };
    if bytes.len() < 20 {
        return ZERO_ADDR.to_string();
    }
    format!("0x{}", hex::encode(&bytes[bytes.len() - 20..]))
}

fn word_to_usize(word: &[u8]) -> Option<usize> {
    if word.len() != 32 {
        return None;
    }
    let val = U256::from_be_slice(word);
    usize::try_from(val).ok()
}

/// Decode a dynamic `address[]` whose head offset word is at `head_word`.
pub fn decode_address_array(hex_str: &str, head_word: usize) -> Vec<String> {
    let Some(bytes) = hex_to_bytes(hex_str) else {
        return Vec::new();
    };
    let Some(hoff) = head_word.checked_mul(32) else {
        return Vec::new();
    };
    let Some(off) = bytes.get(hoff..hoff + 32).and_then(word_to_usize) else {
        return Vec::new();
    };
    let Some(count) = bytes.get(off..off + 32).and_then(word_to_usize) else {
        return Vec::new();
    };
    let capped = count.min(1024);
    let mut out = Vec::with_capacity(capped);
    for i in 0..capped {
        let Some(start) = off.checked_add(32).and_then(|v| v.checked_add(i * 32)) else {
            break;
        };
        let Some(slot) = bytes.get(start..start + 32) else {
            break;
        };
        out.push(format!("0x{}", hex::encode(&slot[12..32])));
    }
    out
}

/// Decode an ABI `string` (dynamic offset+len+bytes) or fixed `bytes32` fallback.
pub fn decode_string(hex_str: &str) -> String {
    let Some(bytes) = hex_to_bytes(hex_str) else {
        return String::new();
    };
    if bytes.len() >= 64 {
        if let Some(off) = bytes.get(0..32).and_then(word_to_usize) {
            if let Some(len) = bytes.get(off..off + 32).and_then(word_to_usize) {
                if let Some(end) = off.checked_add(32).and_then(|v| v.checked_add(len)) {
                    if end <= bytes.len() {
                        let slice = &bytes[off + 32..end];
                        let trimmed = slice
                            .iter()
                            .copied()
                            .rev()
                            .skip_while(|&b| b == 0)
                            .collect::<Vec<_>>();
                        let forward: Vec<u8> = trimmed.into_iter().rev().collect();
                        return String::from_utf8_lossy(&forward).into_owned();
                    }
                }
            }
        }
    }
    // Fixed bytes32 fallback (legacy ERC-20 name/symbol contracts).
    if bytes.len() == 32 {
        let end = bytes.iter().position(|&b| b == 0).unwrap_or(32);
        if let Ok(s) = std::str::from_utf8(&bytes[..end]) {
            if !s.is_empty() && s.chars().all(|c| !c.is_control()) {
                return s.to_string();
            }
        }
    }
    String::new()
}

fn read_word_address(args: &[u8], word: usize) -> Option<String> {
    let start = word.checked_mul(32)?;
    let slice = args.get(start..start + 32)?;
    Some(format!("0x{}", hex::encode(&slice[12..32])))
}

fn read_word_u256_decimal(args: &[u8], word: usize) -> Option<String> {
    let start = word.checked_mul(32)?;
    let slice = args.get(start..start + 32)?;
    Some(U256::from_be_slice(slice).to_string())
}

fn read_word_bytes32(args: &[u8], word: usize) -> Option<String> {
    let start = word.checked_mul(32)?;
    let slice = args.get(start..start + 32)?;
    Some(format!("0x{}", hex::encode(slice)))
}

fn read_dynamic_bytes_hex(args: &[u8], head_word: usize) -> Option<String> {
    let hoff = head_word.checked_mul(32)?;
    let off = args.get(hoff..hoff + 32).and_then(word_to_usize)?;
    let len = args.get(off..off + 32).and_then(word_to_usize)?;
    let end = off.checked_add(32)?.checked_add(len)?;
    let slice = args.get(off + 32..end)?;
    Some(format!("0x{}", hex::encode(slice)))
}

fn param(name: &str, ty: &str, value: String) -> Value {
    json!({ "name": name, "type": ty, "value": value })
}

/// Pure-Rust ABI calldata decoder for common ERC-20 and Safe v1.5.0 calls.
/// Returns `Err` if `hex_data` is not valid `0x`-prefixed hex of at least 4 bytes.
pub fn decode_calldata(hex_data: &str) -> Result<Value, &'static str> {
    let raw = hex_data
        .strip_prefix("0x")
        .or_else(|| hex_data.strip_prefix("0X"))
        .ok_or("data must be 0x-prefixed hex")?;
    if raw.len() < 8 || raw.len() % 2 != 0 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("data must be valid even-length hex with at least a 4-byte selector");
    }
    let bytes = hex::decode(raw).map_err(|_| "invalid hex in data")?;
    let selector = format!("0x{}", hex::encode(&bytes[..4]));
    let args = &bytes[4..];

    let decoded = match selector.as_str() {
        "0xa9059cbb" => {
            if let (Some(to), Some(val)) =
                (read_word_address(args, 0), read_word_u256_decimal(args, 1))
            {
                Some((
                    "transfer",
                    vec![param("to", "address", to), param("value", "uint256", val)],
                ))
            } else {
                None
            }
        }
        "0x095ea7b3" => {
            if let (Some(spender), Some(val)) =
                (read_word_address(args, 0), read_word_u256_decimal(args, 1))
            {
                Some((
                    "approve",
                    vec![
                        param("spender", "address", spender),
                        param("value", "uint256", val),
                    ],
                ))
            } else {
                None
            }
        }
        "0x23b872dd" => {
            if let (Some(from), Some(to), Some(val)) = (
                read_word_address(args, 0),
                read_word_address(args, 1),
                read_word_u256_decimal(args, 2),
            ) {
                Some((
                    "transferFrom",
                    vec![
                        param("from", "address", from),
                        param("to", "address", to),
                        param("value", "uint256", val),
                    ],
                ))
            } else {
                None
            }
        }
        "0x8d80ff0a" => read_dynamic_bytes_hex(args, 0)
            .map(|txs| ("multiSend", vec![param("transactions", "bytes", txs)])),
        "0x0d582f13" => {
            if let (Some(owner), Some(thresh)) =
                (read_word_address(args, 0), read_word_u256_decimal(args, 1))
            {
                Some((
                    "addOwnerWithThreshold",
                    vec![
                        param("owner", "address", owner),
                        param("_threshold", "uint256", thresh),
                    ],
                ))
            } else {
                None
            }
        }
        "0xf8dc5dd9" => {
            if let (Some(prev), Some(owner), Some(thresh)) = (
                read_word_address(args, 0),
                read_word_address(args, 1),
                read_word_u256_decimal(args, 2),
            ) {
                Some((
                    "removeOwner",
                    vec![
                        param("prevOwner", "address", prev),
                        param("owner", "address", owner),
                        param("_threshold", "uint256", thresh),
                    ],
                ))
            } else {
                None
            }
        }
        "0xe318b52b" => {
            if let (Some(prev), Some(old_o), Some(new_o)) = (
                read_word_address(args, 0),
                read_word_address(args, 1),
                read_word_address(args, 2),
            ) {
                Some((
                    "swapOwner",
                    vec![
                        param("prevOwner", "address", prev),
                        param("oldOwner", "address", old_o),
                        param("newOwner", "address", new_o),
                    ],
                ))
            } else {
                None
            }
        }
        "0x694e80c3" => read_word_u256_decimal(args, 0)
            .map(|t| ("changeThreshold", vec![param("_threshold", "uint256", t)])),
        "0x610b5925" => read_word_address(args, 0)
            .map(|m| ("enableModule", vec![param("module", "address", m)])),
        "0xe009cfde" => {
            if let (Some(prev), Some(module)) =
                (read_word_address(args, 0), read_word_address(args, 1))
            {
                Some((
                    "disableModule",
                    vec![
                        param("prevModule", "address", prev),
                        param("module", "address", module),
                    ],
                ))
            } else {
                None
            }
        }
        "0xf08a0323" => read_word_address(args, 0)
            .map(|h| ("setFallbackHandler", vec![param("handler", "address", h)])),
        "0xe19a9dd9" => read_word_address(args, 0)
            .map(|g| ("setGuard", vec![param("guard", "address", g)])),
        "0xd4d9bdcd" => read_word_bytes32(args, 0)
            .map(|h| ("approveHash", vec![param("hashToApprove", "bytes32", h)])),
        "0x6a761202" => {
            if let (
                Some(to),
                Some(value),
                Some(data),
                Some(operation),
                Some(safe_tx_gas),
                Some(base_gas),
                Some(gas_price),
                Some(gas_token),
                Some(refund_receiver),
                Some(signatures),
            ) = (
                read_word_address(args, 0),
                read_word_u256_decimal(args, 1),
                read_dynamic_bytes_hex(args, 2),
                read_word_u256_decimal(args, 3),
                read_word_u256_decimal(args, 4),
                read_word_u256_decimal(args, 5),
                read_word_u256_decimal(args, 6),
                read_word_address(args, 7),
                read_word_address(args, 8),
                read_dynamic_bytes_hex(args, 9),
            ) {
                Some((
                    "execTransaction",
                    vec![
                        param("to", "address", to),
                        param("value", "uint256", value),
                        param("data", "bytes", data),
                        param("operation", "uint8", operation),
                        param("safeTxGas", "uint256", safe_tx_gas),
                        param("baseGas", "uint256", base_gas),
                        param("gasPrice", "uint256", gas_price),
                        param("gasToken", "address", gas_token),
                        param("refundReceiver", "address", refund_receiver),
                        param("signatures", "bytes", signatures),
                    ],
                ))
            } else {
                None
            }
        }
        _ => None,
    };

    match decoded {
        Some((method, parameters)) => Ok(json!({
            "method": method,
            "parameters": parameters,
        })),
        None => Ok(json!({
            "method": selector,
            "parameters": [],
        })),
    }
}

/// Unwrap an inline `data:application/json` ERC-721 `tokenURI` (base64 or percent-encoded).
pub fn decode_token_uri_metadata(uri: &str) -> Map<String, Value> {
    const PREFIX: &str = "data:application/json";
    let Some(rest) = uri.strip_prefix(PREFIX) else {
        return Map::new();
    };
    let json_bytes = if let Some(b64) = rest.strip_prefix(";base64,") {
        match base64::engine::general_purpose::STANDARD.decode(b64.trim()) {
            Ok(b) => b,
            Err(_) => return Map::new(),
        }
    } else if let Some(plain) = rest.strip_prefix(',') {
        percent_decode(plain)
    } else {
        return Map::new();
    };
    match serde_json::from_slice::<Value>(&json_bytes) {
        Ok(Value::Object(map)) => map,
        _ => Map::new(),
    }
}

fn percent_decode(input: &str) -> Vec<u8> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            ) {
                out.push(((hi << 4) | lo) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

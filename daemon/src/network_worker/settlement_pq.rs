// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Canonical EIP-2718 `0x50` Post-Quantum transaction encoder, PQ Safe payout
//! guard (`pqOnlyTimestamp: 0`), and canonical finalized-block RPC verification
//! for Hanzo L1 (`36963`) PoAI precompile `0x0300000000000000000000000000000000000000`.

use super::policy::{hex_decode, hex_lower};
use alloy_primitives::{Bytes, U256};
use lux_evm::poai::{selector as poai_selector, ADDRESS as POAI_ADDRESS};
use lux_evm::pq_tx::{
    PqSigScheme, TxPq, PQ_TX_CONTEXT as LUX_PQ_TX_CONTEXT, PQ_TX_TYPE as LUX_PQ_TX_TYPE,
};
use ml_dsa::{MlDsa65, Seed, SigningKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::time::Duration;

/// Canonical PoAI precompile address (`0x0300...0000`) matching `lux_evm::poai::ADDRESS`.
pub const POAI_PRECOMPILE_ADDRESS: &str = "0x0300000000000000000000000000000000000000";
/// Canonical PoAI `mint(envelope)` selector (`0x0700_0000`).
pub const POAI_SELECTOR_MINT: u32 = poai_selector::MINT;
/// Canonical PoAI `applyAnchor(envelope)` selector (`0x0c00_0000`).
pub const POAI_SELECTOR_APPLY_ANCHOR: u32 = poai_selector::APPLY_ANCHOR;
/// Canonical EIP-2718 Post-Quantum transaction type byte (`0x50` = `'P'`).
pub const PQ_TX_TYPE: u8 = LUX_PQ_TX_TYPE;
/// Canonical FIPS 204 §5.3 domain separation context (`b"lux-evm-pq-tx-v1"`).
#[allow(dead_code)]
pub const PQ_TX_CONTEXT: &[u8] = LUX_PQ_TX_CONTEXT;
/// Fail-closed error code returned when a payout recipient is a bare classical EOA (`eth_getCode == "0x"`).
pub const BARE_CLASSICAL_EOA_FROZEN_ERR: &str = "BareClassicalEOAFrozenUnderPQOnly";

pub const DEFAULT_PQ_POAI_GAS_LIMIT: u64 = 500_000;
pub const DEFAULT_PQ_MAX_FEE_PER_GAS: u128 = 25_000_000_000;
pub const DEFAULT_PQ_MAX_PRIORITY_FEE_PER_GAS: u128 = 1_000_000_000;

/// Canonical `0x0300...0000` PoAI precompile invocation.
#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PoaiPrecompileCall {
    Mint { envelope: Vec<u8> },
    ApplyAnchor { envelope: Vec<u8> },
}

impl PoaiPrecompileCall {
    pub fn selector(&self) -> u32 {
        match self {
            Self::Mint { .. } => POAI_SELECTOR_MINT,
            Self::ApplyAnchor { .. } => POAI_SELECTOR_APPLY_ANCHOR,
        }
    }

    pub fn envelope(&self) -> &[u8] {
        match self {
            Self::Mint { envelope } | Self::ApplyAnchor { envelope } => envelope,
        }
    }

    #[allow(dead_code)]
    pub fn encode_calldata(&self) -> Result<Vec<u8>, String> {
        encode_poai_calldata(self.selector(), self.envelope())
    }
}

/// Canonical signed EIP-2718 `0x50` Post-Quantum transaction targeting `0x0300...0000`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncodedPqPoaiTx {
    pub chain_id: u64,
    pub tx_type: u8,
    pub to: String,
    pub sender: String,
    pub selector: u32,
    pub nonce: u64,
    pub gas_limit: u64,
    pub max_fee_per_gas: u128,
    pub max_priority_fee_per_gas: u128,
    pub calldata_hex: String,
    pub raw_tx: Vec<u8>,
    pub raw_tx_hex: String,
    pub tx_hash: String,
    pub jsonrpc_body: Value,
}

/// Verified on-chain finality status returned by [`verify_tx_finality_rpc`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TxFinalityStatus {
    Pending {
        block_number: Option<u64>,
        finalized_block: u64,
        confirmations: u64,
    },
    Finalized {
        block_number: u64,
        block_hash: String,
        finalized_block: u64,
        confirmations: u64,
    },
    Reverted {
        block_number: u64,
    },
}

pub(super) fn validate_evm_address(addr: &str) -> Result<[u8; 20], String> {
    let trimmed = addr.trim();
    let hex_part = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .ok_or_else(|| format!("EVM address must start with 0x: {trimmed:?}"))?;
    if hex_part.len() != 40 {
        return Err(format!(
            "EVM address must be 20 bytes (40 hex chars): {trimmed:?}"
        ));
    }
    let decoded = hex_decode(hex_part)?;
    let mut out = [0u8; 20];
    out.copy_from_slice(&decoded);
    Ok(out)
}

pub(super) fn validate_bytes32_hex(raw: &str, label: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let hex_part = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .ok_or_else(|| format!("{label} must be 0x-prefixed: {trimmed:?}"))?;
    if hex_part.len() != 64 || hex_decode(hex_part).is_err() {
        return Err(format!("{label} must be 32-byte hex: {trimmed:?}"));
    }
    Ok(format!("0x{}", hex_part.to_ascii_lowercase()))
}

pub(super) fn parse_hex_u64(raw: &str) -> Result<u64, String> {
    let s = raw
        .trim()
        .strip_prefix("0x")
        .or_else(|| raw.trim().strip_prefix("0X"))
        .unwrap_or(raw.trim());
    u64::from_str_radix(s, 16).map_err(|e| format!("invalid hex u64 {raw:?}: {e}"))
}

/// External Hanzo Network L1 (chain 36963) EVM JSON-RPC call over the daemon's
/// shared pooled HTTP agent (`shared_http_agent()`).
pub(super) fn jsonrpc_call(rpc_url: &str, method: &str, params: Value) -> Result<Value, String> {
    let body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params,
    });
    let resp = crate::zap_client::shared_http_agent()
        .post(rpc_url)
        .timeout(Duration::from_secs(15))
        .set("Content-Type", "application/json")
        .send_string(&body.to_string())
        .map_err(|e| format!("chain RPC {method} on {rpc_url}: {e}"))?;
    let val: Value = serde_json::from_reader(resp.into_reader())
        .map_err(|e| format!("chain RPC {method} decode: {e}"))?;
    if let Some(err) = val.get("error").filter(|v| !v.is_null()) {
        return Err(format!("chain RPC {method} error: {err}"));
    }
    Ok(val.get("result").cloned().unwrap_or(Value::Null))
}

/// Encodes calldata for the canonical `0x0300000000000000000000000000000000000000`
/// PoAI precompile: `selector_be4 || envelope`.
/// Only `POAI_SELECTOR_MINT (0x0700_0000)` and `POAI_SELECTOR_APPLY_ANCHOR (0x0c00_0000)`
/// are accepted; any legacy/unknown selector fails closed.
pub fn encode_poai_calldata(selector: u32, envelope: &[u8]) -> Result<Vec<u8>, String> {
    if selector != POAI_SELECTOR_MINT && selector != POAI_SELECTOR_APPLY_ANCHOR {
        return Err(format!(
            "unsupported PoAI precompile selector 0x{selector:08x}; only MINT (0x{POAI_SELECTOR_MINT:08x}) and APPLY_ANCHOR (0x{POAI_SELECTOR_APPLY_ANCHOR:08x}) are permitted"
        ));
    }
    if envelope.is_empty() {
        return Err("PoAI precompile attestation envelope must not be empty".to_string());
    }
    let mut out = Vec::with_capacity(4 + envelope.len());
    out.extend_from_slice(&selector.to_be_bytes());
    out.extend_from_slice(envelope);
    Ok(out)
}

/// Encodes and signs a canonical EIP-2718 `0x50` Post-Quantum transaction targeting
/// `0x0300000000000000000000000000000000000000` using FIPS 204 ML-DSA-65 under
/// `PQ_TX_CONTEXT = b"lux-evm-pq-tx-v1"` (exact byte-for-byte parity with
/// `vendor/lux-evm/src/pq_tx.rs`).
#[allow(clippy::too_many_arguments)]
pub fn encode_signed_pq_poai_tx(
    chain_id: u64,
    nonce: u64,
    max_priority_fee_per_gas: u128,
    max_fee_per_gas: u128,
    gas_limit: u64,
    selector: u32,
    envelope: &[u8],
    signer_seed: &[u8; 32],
) -> Result<EncodedPqPoaiTx, String> {
    if chain_id == 0 {
        return Err("chain_id must be non-zero for 0x50 PQ transaction".to_string());
    }
    if gas_limit == 0 {
        return Err("gas_limit must be non-zero for 0x50 PQ transaction".to_string());
    }
    if max_fee_per_gas < max_priority_fee_per_gas {
        return Err("max_fee_per_gas must be >= max_priority_fee_per_gas".to_string());
    }
    let calldata = encode_poai_calldata(selector, envelope)?;
    let unsigned = TxPq {
        chain_id,
        nonce,
        max_priority_fee_per_gas,
        max_fee_per_gas,
        gas_limit,
        to: Some(POAI_ADDRESS),
        value: U256::ZERO,
        data: Bytes::from(calldata.clone()),
        access_list: Default::default(),
        sig_scheme: PqSigScheme::MlDsa65,
        public_key: Bytes::new(),
    };
    let sk = SigningKey::<MlDsa65>::from_seed(&Seed::from(*signer_seed));
    let signed = unsigned.sign_mldsa65(&sk);
    let sender_addr = signed
        .verify_and_recover()
        .map_err(|e| format!("self-verify signed 0x50 PQ tx failed: {e}"))?;
    let raw_tx = signed.encoded_2718();
    let raw_tx_hex = format!("0x{}", hex_lower(&raw_tx));
    let tx_hash = format!("0x{}", hex_lower(signed.tx_hash().as_slice()));
    let sender = format!("0x{}", hex_lower(sender_addr.as_slice()));
    let to = format!("0x{}", hex_lower(POAI_ADDRESS.as_slice()));
    let calldata_hex = format!("0x{}", hex_lower(&calldata));
    let jsonrpc_body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "eth_sendRawTransaction",
        "params": [raw_tx_hex],
    });
    Ok(EncodedPqPoaiTx {
        chain_id,
        tx_type: PQ_TX_TYPE,
        to,
        sender,
        selector,
        nonce,
        gas_limit,
        max_fee_per_gas,
        max_priority_fee_per_gas,
        calldata_hex,
        raw_tx,
        raw_tx_hex,
        tx_hash,
        jsonrpc_body,
    })
}

/// **PQ Safe Payout Guard (`pqOnlyTimestamp: 0`):**
/// Verifies via `eth_getCode(recipient, "latest")` that a payout recipient on Hanzo L1
/// (`36963`) has deployed contract bytecode (e.g. a PQ Safe proxy with `SafeMLDSASigner`),
/// NOT a bare classical EOA (`"0x"`). Fails closed with `BareClassicalEOAFrozenUnderPQOnly`
/// if bytecode is empty.
pub fn verify_pq_safe_payout_recipient_rpc(
    rpc_url: &str,
    recipient: &str,
) -> Result<Vec<u8>, String> {
    let addr_bytes = validate_evm_address(recipient)?;
    if addr_bytes == [0u8; 20] {
        return Err(format!(
            "{BARE_CLASSICAL_EOA_FROZEN_ERR}: zero address is not a valid PQ Safe payout recipient"
        ));
    }
    let addr_norm = format!("0x{}", hex_lower(&addr_bytes));
    let code_val = jsonrpc_call(rpc_url, "eth_getCode", json!([addr_norm, "latest"]))?;
    let code_str = code_val.as_str().map(str::trim).ok_or_else(|| {
        format!("{BARE_CLASSICAL_EOA_FROZEN_ERR}: eth_getCode returned non-string for {addr_norm}")
    })?;
    let hex_part = code_str
        .strip_prefix("0x")
        .or_else(|| code_str.strip_prefix("0X"))
        .unwrap_or(code_str);
    if hex_part.is_empty() || hex_part.chars().all(|c| c == '0') {
        return Err(format!(
            "{BARE_CLASSICAL_EOA_FROZEN_ERR}: payout recipient {addr_norm} has empty bytecode (eth_getCode returned {code_str:?}); deploy a PQ Safe (e.g. Safe proxy with SafeMLDSASigner) under pqOnlyTimestamp=0"
        ));
    }
    let bytecode = hex_decode(hex_part).map_err(|e| {
        format!("{BARE_CLASSICAL_EOA_FROZEN_ERR}: invalid bytecode hex for {addr_norm}: {e}")
    })?;
    if bytecode.is_empty() {
        return Err(format!(
            "{BARE_CLASSICAL_EOA_FROZEN_ERR}: payout recipient {addr_norm} has zero-length bytecode"
        ));
    }
    Ok(bytecode)
}

/// Submits a signed `0x50` PQ raw transaction via `eth_sendRawTransaction` on the
/// daemon's pooled `shared_http_agent()` after verifying:
/// 1. `eth_chainId` matches `expected_chain_id`.
/// 2. `raw_tx_hex` begins with `0x50`.
/// 3. Every recipient in `payout_recipients` passes [`verify_pq_safe_payout_recipient_rpc`].
///
/// Never marks the transaction confirmed; callers must verify finality via
/// [`verify_tx_finality_rpc`].
pub fn submit_pq_poai_tx_rpc(
    rpc_url: &str,
    expected_chain_id: u64,
    raw_tx_hex: &str,
    payout_recipients: &[&str],
) -> Result<String, String> {
    let trimmed = raw_tx_hex.trim();
    let hex_body = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .ok_or_else(|| "raw PQ transaction must be 0x-prefixed".to_string())?;
    let raw_bytes = hex_decode(hex_body)?;
    if raw_bytes.first() != Some(&PQ_TX_TYPE) {
        return Err(format!(
            "refusing non-0x50 transaction (first byte={:?}); only canonical 0x50 PQ lane is permitted",
            raw_bytes.first()
        ));
    }

    let chain_hex = jsonrpc_call(rpc_url, "eth_chainId", json!([]))?
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| "eth_chainId returned non-string result".to_string())?;
    let actual_chain_id = parse_hex_u64(&chain_hex)?;
    if actual_chain_id != expected_chain_id {
        return Err(format!(
            "chain_id mismatch: RPC returned {actual_chain_id}, expected {expected_chain_id}"
        ));
    }

    for recipient in payout_recipients {
        verify_pq_safe_payout_recipient_rpc(rpc_url, recipient)?;
    }

    let res = jsonrpc_call(rpc_url, "eth_sendRawTransaction", json!([trimmed]))?;
    let tx_hash = res
        .as_str()
        .ok_or_else(|| "eth_sendRawTransaction response missing tx hash string".to_string())?;
    validate_bytes32_hex(tx_hash, "eth_sendRawTransaction tx_hash")
}

pub(super) fn fetch_pending_nonce_rpc(rpc_url: &str, sender: &str) -> Result<u64, String> {
    let res = jsonrpc_call(rpc_url, "eth_getTransactionCount", json!([sender, "pending"]))?;
    let hex_str = res
        .as_str()
        .ok_or_else(|| "eth_getTransactionCount returned non-string result".to_string())?;
    parse_hex_u64(hex_str)
}

/// Verifies canonical finalized on-chain confirmation on Hanzo Network (`36963`) / EVM:
/// 1. `eth_chainId` matches `expected_chain_id`.
/// 2. `eth_getTransactionReceipt(tx_hash)` is present with `status == 0x1`, valid
///    `blockNumber`, and valid 32-byte `blockHash`.
/// 3. `eth_getBlockByNumber("finalized", false)` confirms `finalized_block >= tx_block`
///    and `confirmations >= min_confirmations.max(1)` (NEVER falls back to unfinalized
///    `eth_blockNumber`).
/// 4. Canonical block hash at `tx_block` matches `receipt.blockHash` (directly via
///    the finalized block when `finalized_block == tx_block`, or via
///    `eth_getBlockByNumber(format!("0x{:x}", tx_block), false)` when `finalized_block > tx_block`).
pub fn verify_tx_finality_rpc(
    rpc_url: &str,
    tx_hash: &str,
    expected_chain_id: u64,
    min_confirmations: u64,
) -> Result<TxFinalityStatus, String> {
    let chain_hex = jsonrpc_call(rpc_url, "eth_chainId", json!([]))?
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| "eth_chainId returned non-string result".to_string())?;
    let actual_chain_id = parse_hex_u64(&chain_hex)?;
    if actual_chain_id != expected_chain_id {
        return Err(format!(
            "chain_id mismatch: RPC returned {actual_chain_id}, expected {expected_chain_id}"
        ));
    }

    let receipt = jsonrpc_call(rpc_url, "eth_getTransactionReceipt", json!([tx_hash]))?;
    if receipt.is_null() {
        return Ok(TxFinalityStatus::Pending {
            block_number: None,
            finalized_block: 0,
            confirmations: 0,
        });
    }

    let block_hex = receipt
        .get("blockNumber")
        .and_then(Value::as_str)
        .ok_or_else(|| "transaction receipt missing blockNumber".to_string())?;
    let tx_block = parse_hex_u64(block_hex)?;

    let status_hex = receipt
        .get("status")
        .and_then(Value::as_str)
        .ok_or_else(|| "transaction receipt missing status".to_string())?;
    let status = parse_hex_u64(status_hex)?;
    if status == 0 {
        return Ok(TxFinalityStatus::Reverted {
            block_number: tx_block,
        });
    }
    if status != 1 {
        return Err(format!("unexpected transaction receipt status {status_hex:?}"));
    }

    let receipt_block_hash_raw = receipt
        .get("blockHash")
        .and_then(Value::as_str)
        .ok_or_else(|| "transaction receipt missing canonical blockHash".to_string())?;
    let block_hash = validate_bytes32_hex(receipt_block_hash_raw, "receipt blockHash")?;

    let fin_block_val =
        jsonrpc_call(rpc_url, "eth_getBlockByNumber", json!(["finalized", false]))?;
    if fin_block_val.is_null() {
        return Ok(TxFinalityStatus::Pending {
            block_number: Some(tx_block),
            finalized_block: 0,
            confirmations: 0,
        });
    }
    let fin_hex = fin_block_val
        .get("number")
        .and_then(Value::as_str)
        .ok_or_else(|| "finalized block missing number".to_string())?;
    let finalized_block = parse_hex_u64(fin_hex)?;
    let fin_hash_raw = fin_block_val
        .get("hash")
        .and_then(Value::as_str)
        .ok_or_else(|| "finalized block missing canonical hash".to_string())?;
    let finalized_hash = validate_bytes32_hex(fin_hash_raw, "finalized block hash")?;

    if finalized_block < tx_block {
        return Ok(TxFinalityStatus::Pending {
            block_number: Some(tx_block),
            finalized_block,
            confirmations: 0,
        });
    }

    let canonical_hash = if finalized_block == tx_block {
        finalized_hash
    } else {
        let tx_block_tag = format!("0x{tx_block:x}");
        let canon_block_val = jsonrpc_call(
            rpc_url,
            "eth_getBlockByNumber",
            json!([tx_block_tag, false]),
        )?;
        if canon_block_val.is_null() {
            return Err(format!(
                "canonical block {tx_block} unavailable while finalized head is {finalized_block}"
            ));
        }
        let canon_hash_raw = canon_block_val
            .get("hash")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("canonical block {tx_block} missing hash"))?;
        validate_bytes32_hex(canon_hash_raw, "canonical block hash")?
    };
    if canonical_hash != block_hash {
        return Err(format!(
            "canonical block hash mismatch at block {tx_block}: receipt={block_hash}, canonical={canonical_hash}"
        ));
    }

    let confirmations = finalized_block.saturating_sub(tx_block) + 1;
    if confirmations < min_confirmations.max(1) {
        return Ok(TxFinalityStatus::Pending {
            block_number: Some(tx_block),
            finalized_block,
            confirmations,
        });
    }
    Ok(TxFinalityStatus::Finalized {
        block_number: tx_block,
        block_hash,
        finalized_block,
        confirmations,
    })
}

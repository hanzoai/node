// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Canonical EIP-2718 `0x50` Post-Quantum transaction encoder, PQ Safe payout
//! guard (`pqOnlyTimestamp: 0`), and canonical finalized-block RPC verification
//! for Hanzo L1 (`36963`) PoAI precompile `0x0300000000000000000000000000000000000000`.

use super::policy::{hex_decode, hex_lower};
use super::transport::run_zap_unary_sync;
use crate::zap_client::ZapClient;
use crate::zap_ws::METHOD_NET_CHAIN_RPC;
use alloy_primitives::{Bytes, U256};
use lux_evm::poai::{selector as poai_selector, ADDRESS as POAI_ADDRESS};
use lux_evm::pq_tx::{
    PqSigScheme, TxPq, PQ_TX_CONTEXT as LUX_PQ_TX_CONTEXT, PQ_TX_TYPE as LUX_PQ_TX_TYPE,
};
use ml_dsa::{MlDsa65, Seed, SigningKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::Arc;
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

/// Verified on-chain finality status returned by [`verify_tx_finality_rpc`] and
/// [`verify_settlement_tx_finality_rpc`].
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

/// Canonical on-chain settlement transaction parameters verified before any
/// submitted settlement is recorded as `Finalized` / `confirmed`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpectedSettlementTx<'a> {
    pub tx_hash: &'a str,
    pub chain_id: u64,
    /// Canonical target and emitting contract address (e.g. `0x0300...0000`).
    pub contract: &'a str,
    /// Optional expected relayer sender EVM address (`0x...`).
    pub sender: Option<&'a str>,
    /// Optional exact expected `0x`-prefixed calldata (`selector || envelope`).
    pub expected_calldata: Option<&'a str>,
    /// Require at least one non-removed execution log emitted by `contract`.
    pub require_contract_log: bool,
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
    if hex_part.len() != 64 {
        return Err(format!("{label} must be 32-byte hex: {trimmed:?}"));
    }
    let decoded = hex_decode(hex_part).map_err(|_| format!("{label} must be 32-byte hex: {trimmed:?}"))?;
    if decoded.iter().all(|&b| b == 0) {
        return Err(format!("{label} must not be all-zero: {trimmed:?}"));
    }
    Ok(format!("0x{}", hex_part.to_ascii_lowercase()))
}

fn normalize_hex_bytes(raw: &str, label: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let hex_part = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .ok_or_else(|| format!("{label} must be 0x-prefixed"))?;
    if hex_part.is_empty() {
        return Ok("0x".to_string());
    }
    let decoded = hex_decode(hex_part).map_err(|e| format!("{label}: {e}"))?;
    Ok(format!("0x{}", hex_lower(&decoded)))
}

pub(super) fn parse_hex_u64(raw: &str) -> Result<u64, String> {
    let s = raw
        .trim()
        .strip_prefix("0x")
        .or_else(|| raw.trim().strip_prefix("0X"))
        .unwrap_or(raw.trim());
    u64::from_str_radix(s, 16).map_err(|e| format!("invalid hex u64 {raw:?}: {e}"))
}

/// External Hanzo Network L1 (chain 36963) EVM JSON-RPC call preferring Pure-PQ
/// ZAP (`zap+pq://` via `METHOD_NET_CHAIN_RPC = 0x0207`) when configured and
/// falling back to the daemon's shared pooled HTTP agent (`shared_http_agent()`).
/// Rejects plaintext `zap://` fail-closed.
pub(super) fn jsonrpc_call_with_zap(
    rpc_url: &str,
    zap: Option<&Arc<ZapClient>>,
    method: &str,
    params: Value,
) -> Result<Value, String> {
    let trimmed = rpc_url.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("zap://") {
        return Err(format!(
            "fail-closed: plain zap:// chain RPC is forbidden ({trimmed}); use zap+pq://"
        ));
    }
    let body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params,
    });
    if lower.starts_with("zap+pq://") {
        let zap_client = zap.ok_or_else(|| {
            format!(
                "Pure-PQ ZAP chain RPC {trimmed} requires an attached ZapClient (fail-closed)"
            )
        })?;
        let payload = serde_json::to_vec(&body)
            .map_err(|e| format!("chain RPC {method} ZAP encode: {e}"))?;
        let (status, resp_bytes) =
            run_zap_unary_sync(zap_client, METHOD_NET_CHAIN_RPC, &payload, Duration::from_secs(15))
                .map_err(|e| format!("chain RPC {method} over Pure-PQ ZAP ({trimmed}): {e}"))?;
        if status != 200 {
            return Err(format!(
                "chain RPC {method} over Pure-PQ ZAP returned status {status}: {}",
                String::from_utf8_lossy(&resp_bytes)
            ));
        }
        let val: Value = serde_json::from_slice(&resp_bytes)
            .map_err(|e| format!("chain RPC {method} ZAP decode: {e}"))?;
        if let Some(err) = val.get("error").filter(|v| !v.is_null()) {
            return Err(format!("chain RPC {method} error: {err}"));
        }
        return Ok(val.get("result").cloned().unwrap_or(Value::Null));
    }
    let resp = crate::zap_client::shared_http_agent()
        .post(trimmed)
        .timeout(Duration::from_secs(15))
        .set("Content-Type", "application/json")
        .send_string(&body.to_string())
        .map_err(|e| format!("chain RPC {method} on {trimmed}: {e}"))?;
    let val: Value = serde_json::from_reader(resp.into_reader())
        .map_err(|e| format!("chain RPC {method} decode: {e}"))?;
    if let Some(err) = val.get("error").filter(|v| !v.is_null()) {
        return Err(format!("chain RPC {method} error: {err}"));
    }
    Ok(val.get("result").cloned().unwrap_or(Value::Null))
}

pub(super) fn jsonrpc_call(rpc_url: &str, method: &str, params: Value) -> Result<Value, String> {
    jsonrpc_call_with_zap(rpc_url, None, method, params)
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
    verify_pq_safe_payout_recipient_with_zap(rpc_url, None, recipient)
}

pub(super) fn verify_pq_safe_payout_recipient_with_zap(
    rpc_url: &str,
    zap: Option<&Arc<ZapClient>>,
    recipient: &str,
) -> Result<Vec<u8>, String> {
    let addr_bytes = validate_evm_address(recipient)?;
    if addr_bytes == [0u8; 20] {
        return Err(format!(
            "{BARE_CLASSICAL_EOA_FROZEN_ERR}: zero address is not a valid PQ Safe payout recipient"
        ));
    }
    let addr_norm = format!("0x{}", hex_lower(&addr_bytes));
    let code_val =
        jsonrpc_call_with_zap(rpc_url, zap, "eth_getCode", json!([addr_norm, "latest"]))?;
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
/// daemon's pooled `shared_http_agent()` (or Pure-PQ ZAP when `zap+pq://` is configured)
/// after verifying:
/// 1. `eth_chainId` matches `expected_chain_id`.
/// 2. `raw_tx_hex` begins with `0x50`.
/// 3. Every recipient in `payout_recipients` passes [`verify_pq_safe_payout_recipient_rpc`].
///
/// Never marks the transaction confirmed; callers must verify finality via
/// [`verify_settlement_tx_finality_rpc`].
pub fn submit_pq_poai_tx_rpc(
    rpc_url: &str,
    expected_chain_id: u64,
    raw_tx_hex: &str,
    payout_recipients: &[&str],
) -> Result<String, String> {
    submit_pq_poai_tx_with_zap(rpc_url, None, expected_chain_id, raw_tx_hex, payout_recipients)
}

pub(super) fn submit_pq_poai_tx_with_zap(
    rpc_url: &str,
    zap: Option<&Arc<ZapClient>>,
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

    let chain_hex = jsonrpc_call_with_zap(rpc_url, zap, "eth_chainId", json!([]))?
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
        verify_pq_safe_payout_recipient_with_zap(rpc_url, zap, recipient)?;
    }

    let res = jsonrpc_call_with_zap(rpc_url, zap, "eth_sendRawTransaction", json!([trimmed]))?;
    let tx_hash = res
        .as_str()
        .ok_or_else(|| "eth_sendRawTransaction response missing tx hash string".to_string())?;
    validate_bytes32_hex(tx_hash, "eth_sendRawTransaction tx_hash")
}

pub(super) fn fetch_pending_nonce_with_zap(
    rpc_url: &str,
    zap: Option<&Arc<ZapClient>>,
    sender: &str,
) -> Result<u64, String> {
    let res = jsonrpc_call_with_zap(
        rpc_url,
        zap,
        "eth_getTransactionCount",
        json!([sender, "pending"]),
    )?;
    let hex_str = res
        .as_str()
        .ok_or_else(|| "eth_getTransactionCount returned non-string result".to_string())?;
    parse_hex_u64(hex_str)
}

#[allow(dead_code)]
pub(super) fn fetch_pending_nonce_rpc(rpc_url: &str, sender: &str) -> Result<u64, String> {
    fetch_pending_nonce_with_zap(rpc_url, None, sender)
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
    let tx_hash_norm = validate_bytes32_hex(tx_hash, "tx_hash")?;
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

    let receipt = jsonrpc_call(rpc_url, "eth_getTransactionReceipt", json!([tx_hash_norm]))?;
    if receipt.is_null() {
        return Ok(TxFinalityStatus::Pending {
            block_number: None,
            finalized_block: 0,
            confirmations: 0,
        });
    }

    if let Some(got_hash) = receipt.get("transactionHash").and_then(Value::as_str) {
        let norm_got = validate_bytes32_hex(got_hash, "receipt transactionHash")?;
        if norm_got != tx_hash_norm {
            return Err(format!(
                "receipt transactionHash mismatch: got {norm_got}, expected {tx_hash_norm}"
            ));
        }
    }

    let block_hex = receipt
        .get("blockNumber")
        .and_then(Value::as_str)
        .ok_or_else(|| "transaction receipt missing blockNumber".to_string())?;
    let tx_block = parse_hex_u64(block_hex)?;
    if tx_block == 0 {
        return Err("transaction receipt blockNumber must be > 0".to_string());
    }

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

/// Strictly verifies canonical on-chain settlement finality before recording `confirmed`:
/// 1. `eth_chainId` matches `expected.chain_id`.
/// 2. `eth_getTransactionReceipt(tx_hash)` has `status == 0x1`, matching `transactionHash`,
///    matching target `to == expected.contract`, `blockNumber > 0`, non-zero `blockHash`,
///    and (when `require_contract_log` is set) a non-removed log emitted by `expected.contract`
///    whose tx/block metadata matches the receipt.
/// 3. `eth_getTransactionByHash(tx_hash)` matches `hash`, `to`, optional `from`/`sender`,
///    `chainId`, `value == 0`, `blockNumber`, `blockHash`, `transactionIndex`, and **exact**
///    `input` calldata when `expected.expected_calldata` is set.
/// 4. `eth_getBlockByNumber("finalized", false)` confirms `finalized_block >= tx_block`
///    (NEVER falls back to unfinalized `eth_blockNumber`) and canonical block hash &
///    transaction membership at `tx_block` match `receipt.blockHash` and `tx_hash`.
pub fn verify_settlement_tx_finality_rpc(
    rpc_url: &str,
    expected: &ExpectedSettlementTx<'_>,
    min_confirmations: u64,
) -> Result<TxFinalityStatus, String> {
    verify_settlement_tx_finality_with_zap(rpc_url, None, expected, min_confirmations)
}

pub(super) fn verify_settlement_tx_finality_with_zap(
    rpc_url: &str,
    zap: Option<&Arc<ZapClient>>,
    expected: &ExpectedSettlementTx<'_>,
    min_confirmations: u64,
) -> Result<TxFinalityStatus, String> {
    let tx_hash_norm = validate_bytes32_hex(expected.tx_hash, "tx_hash")?;
    let contract_bytes = validate_evm_address(expected.contract)?;
    let contract_norm = format!("0x{}", hex_lower(&contract_bytes));
    let expected_sender_norm = match expected.sender.map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => Some(format!("0x{}", hex_lower(&validate_evm_address(s)?))),
        None => None,
    };
    let expected_input_norm = match expected
        .expected_calldata
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(c) => Some(normalize_hex_bytes(c, "expected_calldata")?),
        None => None,
    };

    let chain_hex = jsonrpc_call_with_zap(rpc_url, zap, "eth_chainId", json!([]))?
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| "eth_chainId returned non-string result".to_string())?;
    let actual_chain_id = parse_hex_u64(&chain_hex)?;
    if actual_chain_id != expected.chain_id {
        return Err(format!(
            "chain_id mismatch: RPC returned {actual_chain_id}, expected {}",
            expected.chain_id
        ));
    }

    let receipt =
        jsonrpc_call_with_zap(rpc_url, zap, "eth_getTransactionReceipt", json!([tx_hash_norm]))?;
    if receipt.is_null() {
        return Ok(TxFinalityStatus::Pending {
            block_number: None,
            finalized_block: 0,
            confirmations: 0,
        });
    }

    let rcpt_hash = receipt
        .get("transactionHash")
        .and_then(Value::as_str)
        .ok_or_else(|| "transaction receipt missing transactionHash".to_string())?;
    if validate_bytes32_hex(rcpt_hash, "receipt transactionHash")? != tx_hash_norm {
        return Err(format!(
            "receipt transactionHash mismatch: got {rcpt_hash}, expected {tx_hash_norm}"
        ));
    }

    let rcpt_to = receipt
        .get("to")
        .and_then(Value::as_str)
        .ok_or_else(|| "transaction receipt missing destination contract `to`".to_string())?;
    if validate_evm_address(rcpt_to)? != contract_bytes {
        return Err(format!(
            "receipt destination contract mismatch: got {rcpt_to}, expected {contract_norm}"
        ));
    }

    let block_hex = receipt
        .get("blockNumber")
        .and_then(Value::as_str)
        .ok_or_else(|| "transaction receipt missing blockNumber".to_string())?;
    let tx_block = parse_hex_u64(block_hex)?;
    if tx_block == 0 {
        return Err("transaction cannot be finalized in genesis block 0".to_string());
    }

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

    let block_hash = validate_bytes32_hex(
        receipt
            .get("blockHash")
            .and_then(Value::as_str)
            .ok_or_else(|| "transaction receipt missing canonical blockHash".to_string())?,
        "receipt blockHash",
    )?;
    let rcpt_tx_index = match receipt.get("transactionIndex").and_then(Value::as_str) {
        Some(idx) => Some(parse_hex_u64(idx)?),
        None => None,
    };
    let rcpt_from = match receipt.get("from").and_then(Value::as_str) {
        Some(f) => Some(validate_evm_address(f)?),
        None => None,
    };

    // Verify receipt logs: reject removed/inconsistent logs and require an emitting
    // contract execution log when `require_contract_log` is enabled.
    let mut emitted_by_contract = false;
    if let Some(logs) = receipt.get("logs").and_then(Value::as_array) {
        for log in logs {
            if log.get("removed").and_then(Value::as_bool).unwrap_or(false) {
                return Err("receipt contains a removed log".to_string());
            }
            if let Some(lh) = log.get("transactionHash").and_then(Value::as_str) {
                if validate_bytes32_hex(lh, "log transactionHash")? != tx_hash_norm {
                    return Err("receipt log transactionHash mismatch".to_string());
                }
            }
            if let Some(lb) = log.get("blockNumber").and_then(Value::as_str) {
                if parse_hex_u64(lb)? != tx_block {
                    return Err("receipt log blockNumber mismatch".to_string());
                }
            }
            if let Some(lbh) = log.get("blockHash").and_then(Value::as_str) {
                if validate_bytes32_hex(lbh, "log blockHash")? != block_hash {
                    return Err("receipt log blockHash mismatch".to_string());
                }
            }
            if let (Some(want_idx), Some(li)) = (
                rcpt_tx_index,
                log.get("transactionIndex").and_then(Value::as_str),
            ) {
                if parse_hex_u64(li)? != want_idx {
                    return Err("receipt log transactionIndex mismatch".to_string());
                }
            }
            if let Some(addr) = log.get("address").and_then(Value::as_str) {
                if validate_evm_address(addr)? == contract_bytes {
                    emitted_by_contract = true;
                }
            }
        }
    }
    if expected.require_contract_log && !emitted_by_contract {
        return Err(format!(
            "receipt lacks an execution log from emitting contract {contract_norm}"
        ));
    }

    // Verify canonical transaction body (`eth_getTransactionByHash`), including exact calldata/input.
    let tx_val =
        jsonrpc_call_with_zap(rpc_url, zap, "eth_getTransactionByHash", json!([tx_hash_norm]))?;
    if !tx_val.is_object() {
        return Err(format!(
            "eth_getTransactionByHash returned null/non-object for {tx_hash_norm}"
        ));
    }
    let tx_obj_hash = tx_val
        .get("hash")
        .and_then(Value::as_str)
        .ok_or_else(|| "transaction object missing hash".to_string())?;
    if validate_bytes32_hex(tx_obj_hash, "transaction hash")? != tx_hash_norm {
        return Err("transaction object hash mismatch".to_string());
    }
    let tx_to = tx_val
        .get("to")
        .and_then(Value::as_str)
        .ok_or_else(|| "transaction object missing destination `to`".to_string())?;
    if validate_evm_address(tx_to)? != contract_bytes {
        return Err(format!(
            "transaction destination contract mismatch: got {tx_to}, expected {contract_norm}"
        ));
    }
    if let Some(tx_from_raw) = tx_val.get("from").and_then(Value::as_str) {
        let tx_from_bytes = validate_evm_address(tx_from_raw)?;
        if let Some(rf) = rcpt_from {
            if tx_from_bytes != rf {
                return Err("transaction `from` does not match receipt `from`".to_string());
            }
        }
        if let Some(ref want_sender) = expected_sender_norm {
            if format!("0x{}", hex_lower(&tx_from_bytes)) != *want_sender {
                return Err(format!(
                    "transaction sender mismatch: got 0x{}, expected {want_sender}",
                    hex_lower(&tx_from_bytes)
                ));
            }
        }
    }
    if let Some(tx_cid) = tx_val.get("chainId").and_then(Value::as_str) {
        if parse_hex_u64(tx_cid)? != expected.chain_id {
            return Err("transaction chainId mismatch".to_string());
        }
    }
    if let Some(tx_val_hex) = tx_val.get("value").and_then(Value::as_str) {
        if parse_hex_u64(tx_val_hex)? != 0 {
            return Err("settlement transaction value must be 0".to_string());
        }
    }
    let tx_obj_block = tx_val
        .get("blockNumber")
        .and_then(Value::as_str)
        .ok_or_else(|| "transaction object missing blockNumber".to_string())?;
    if parse_hex_u64(tx_obj_block)? != tx_block {
        return Err("transaction object blockNumber mismatch".to_string());
    }
    let tx_obj_bhash = tx_val
        .get("blockHash")
        .and_then(Value::as_str)
        .ok_or_else(|| "transaction object missing blockHash".to_string())?;
    if validate_bytes32_hex(tx_obj_bhash, "transaction blockHash")? != block_hash {
        return Err("transaction object blockHash mismatch".to_string());
    }
    if let (Some(want_idx), Some(ti)) = (
        rcpt_tx_index,
        tx_val.get("transactionIndex").and_then(Value::as_str),
    ) {
        if parse_hex_u64(ti)? != want_idx {
            return Err("transaction object transactionIndex mismatch".to_string());
        }
    }
    if let Some(ref want_input) = expected_input_norm {
        let got_input_raw = tx_val
            .get("input")
            .or_else(|| tx_val.get("data"))
            .and_then(Value::as_str)
            .ok_or_else(|| "transaction object missing `input` calldata".to_string())?;
        let got_input = normalize_hex_bytes(got_input_raw, "transaction input")?;
        if got_input != *want_input {
            return Err(format!(
                "transaction calldata/input mismatch for {tx_hash_norm}: on-chain input does not match signed settlement calldata"
            ));
        }
    }

    // Verify explicit finalized block head (NEVER substitute unfinalized `latest`/`eth_blockNumber`).
    let fin_block_val = jsonrpc_call_with_zap(
        rpc_url,
        zap,
        "eth_getBlockByNumber",
        json!(["finalized", false]),
    )?;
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
    let finalized_hash = validate_bytes32_hex(
        fin_block_val
            .get("hash")
            .and_then(Value::as_str)
            .ok_or_else(|| "finalized block missing canonical hash".to_string())?,
        "finalized block hash",
    )?;
    if finalized_block < tx_block {
        return Ok(TxFinalityStatus::Pending {
            block_number: Some(tx_block),
            finalized_block,
            confirmations: 0,
        });
    }

    let canon_block_val = if finalized_block == tx_block {
        fin_block_val
    } else {
        let tx_block_tag = format!("0x{tx_block:x}");
        let v = jsonrpc_call_with_zap(
            rpc_url,
            zap,
            "eth_getBlockByNumber",
            json!([tx_block_tag, false]),
        )?;
        if v.is_null() {
            return Err(format!(
                "canonical block {tx_block} unavailable while finalized head is {finalized_block}"
            ));
        }
        v
    };
    let canonical_hash = if finalized_block == tx_block {
        finalized_hash
    } else {
        validate_bytes32_hex(
            canon_block_val
                .get("hash")
                .and_then(Value::as_str)
                .ok_or_else(|| format!("canonical block {tx_block} missing hash"))?,
            "canonical block hash",
        )?
    };
    if canonical_hash != block_hash {
        return Err(format!(
            "canonical block hash mismatch at block {tx_block}: receipt={block_hash}, canonical={canonical_hash}"
        ));
    }

    // If the canonical block carries its transaction hash list, verify exact inclusion.
    if let Some(txs) = canon_block_val
        .get("transactions")
        .and_then(Value::as_array)
    {
        let matches: Vec<usize> = txs
            .iter()
            .enumerate()
            .filter_map(|(idx, v)| {
                v.as_str()
                    .and_then(|s| validate_bytes32_hex(s, "block tx hash").ok())
                    .filter(|h| h == &tx_hash_norm)
                    .map(|_| idx)
            })
            .collect();
        if matches.len() != 1 {
            return Err(format!(
                "canonical block {tx_block} does not uniquely contain transaction {tx_hash_norm}"
            ));
        }
        if let Some(want_idx) = rcpt_tx_index {
            if matches[0] as u64 != want_idx {
                return Err(format!(
                    "canonical block {tx_block} transactionIndex mismatch: block has {}, receipt has {want_idx}",
                    matches[0]
                ));
            }
        }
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

// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Strictly opt-in, fail-closed on-chain Stake-for-SI & Byzantine slashing settlement
//! relay client targeting Hanzo L1 (`36963`) and Lux (`96369`) EVM JSON-RPC endpoints.
//!
//! Safety & HIP-1482 finality invariants:
//! - Submitting a transaction to RPC NEVER marks a settlement `Confirmed` or `Finalized`.
//!   It durably records `SettlementState::Submitted { tx_hash, idempotency_key, .. }`.
//! - A settlement transitions to `SettlementState::Finalized` ONLY via reactive on-chain
//!   receipt/block finality events proving `status == 1`, `block_number.is_some()`, matching
//!   `chain_id`, and `block_number <= finalized_head` (zero polling or sleep loops).
//! - Settlement records are deduplicated by deterministic `idempotency_key` (derived from
//!   receipt commitment, kind, epoch, and owner) persisted durably across restarts.
//! - Byzantine slashing REQUIRES verifiable cryptographic `FaultEvidence` (ML-DSA-65
//!   equivocation or invalid signed receipt proof). Network partitions, timeouts, or
//!   missing evidence unconditionally fail closed with zero slashing.

use super::poai_receipt::{decode_b64_any, mldsa65_verify, MLDSA65_PUBKEY_BYTES};
use super::policy::{hex_decode, hex_lower, NodeKeypair};
use super::settlement_state::{
    verify_fault_evidence, ChainFinalityEvent, DurableSettlementStore, FaultEvidence,
    FinalityTransition, OnChainTxReceipt, SettlementState,
};
use super::{
    http_get_json, http_post_json, DEFAULT_CLOUD_API, HANZO_L1_MAINNET_CHAIN_ID,
    LUX_MAINNET_CHAIN_ID, SETTLEMENT_SIG_DOMAIN, ZEN8_SLASH_BPS_MAX, ZEN8_SLASH_BPS_MIN,
};
use crate::paths;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sha3::Keccak256;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SettlementKind {
    #[serde(rename = "si_credit")]
    SiCredit,
    #[serde(rename = "byzantine_slash")]
    ByzantineSlash,
}

impl SettlementKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::SiCredit => "si_credit",
            Self::ByzantineSlash => "byzantine_slash",
        }
    }
}

/// Signed settlement record returned by Cloud `GET /v1/network/settlements`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SettlementRecord {
    pub settlement_id: String,
    pub kind: SettlementKind,
    pub device_id: String,
    pub owner_address: String,
    pub epoch_date: String,
    pub receipt_id: String,
    #[serde(default)]
    pub si_credit_units: u128,
    #[serde(default)]
    pub stake_amount_units: u128,
    #[serde(default)]
    pub slash_bps: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slash_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fault_evidence: Option<FaultEvidence>,
    pub nonce: String,
    pub payload_sha256: String,
    pub signature_b64: String,
}

impl SettlementRecord {
    /// Deterministic canonical preimage (`hanzo-network-settlement/1`) covered by
    /// both `payload_sha256` and the Cloud authority ML-DSA-65 signature.
    pub fn canonical_preimage(&self) -> String {
        let ev_hash = self
            .fault_evidence
            .as_ref()
            .map(FaultEvidence::commitment_sha256)
            .unwrap_or_default();
        if ev_hash.is_empty() {
            format!(
                "{SETTLEMENT_SIG_DOMAIN}\nsettlement_id={}\nkind={}\ndevice_id={}\nowner_address={}\nepoch_date={}\nreceipt_id={}\nsi_credit_units={}\nstake_amount_units={}\nslash_bps={}\nslash_reason={}\nnonce={}\n",
                self.settlement_id.trim(),
                self.kind.as_str(),
                self.device_id.trim(),
                self.owner_address.trim().to_ascii_lowercase(),
                self.epoch_date.trim(),
                self.receipt_id.trim(),
                self.si_credit_units,
                self.stake_amount_units,
                self.slash_bps,
                self.slash_reason.as_deref().unwrap_or("").trim(),
                self.nonce.trim(),
            )
        } else {
            format!(
                "{SETTLEMENT_SIG_DOMAIN}\nsettlement_id={}\nkind={}\ndevice_id={}\nowner_address={}\nepoch_date={}\nreceipt_id={}\nsi_credit_units={}\nstake_amount_units={}\nslash_bps={}\nslash_reason={}\nfault_evidence_sha256={ev_hash}\nnonce={}\n",
                self.settlement_id.trim(),
                self.kind.as_str(),
                self.device_id.trim(),
                self.owner_address.trim().to_ascii_lowercase(),
                self.epoch_date.trim(),
                self.receipt_id.trim(),
                self.si_credit_units,
                self.stake_amount_units,
                self.slash_bps,
                self.slash_reason.as_deref().unwrap_or("").trim(),
                self.nonce.trim(),
            )
        }
    }

    /// Deterministic idempotency key bound to receipt commitment, kind, epoch, and owner
    /// so replaying a durable outbox entry or duplicate record NEVER double-settles.
    pub fn idempotency_key(&self) -> String {
        let material = format!(
            "hanzo-settlement-idempotency/1\n{}\n{}\n{}\n{}\n",
            self.receipt_id.trim(),
            self.kind.as_str(),
            self.epoch_date.trim(),
            self.owner_address.trim().to_ascii_lowercase(),
        );
        hex_lower(&Sha256::digest(material.as_bytes()))
    }
}

/// Strictly opt-in configuration for the on-chain Stake-for-SI & Slashing settlement relay.
/// Fail-closed whenever `enabled == false` or any required RPC / contract / key field is missing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SettlementConfig {
    pub enabled: bool,
    pub cloud_api: String,
    pub chain_rpc_url: Option<String>,
    pub chain_id: u64,
    pub settlement_contract: Option<String>,
    pub signer_key_hex: Option<String>,
    /// 1952-byte FIPS 204 ML-DSA-65 authority public key (Base64 or Base64URL).
    pub trusted_authority_pubkey_b64: Option<String>,
    #[serde(default)]
    pub admin_token: Option<String>,
    /// Optional durable state file path for crash-safe Submitted/Finalized persistence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_path: Option<PathBuf>,
}

impl Default for SettlementConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            cloud_api: DEFAULT_CLOUD_API.to_string(),
            chain_rpc_url: None,
            chain_id: HANZO_L1_MAINNET_CHAIN_ID,
            settlement_contract: None,
            signer_key_hex: None,
            trusted_authority_pubkey_b64: None,
            admin_token: None,
            state_path: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SettlementRpcPayload {
    pub chain_id: u64,
    pub to: String,
    pub function_signature: String,
    pub calldata: String,
    pub settlement_id: String,
    pub idempotency_key: String,
    pub kind: SettlementKind,
    pub payload_sha256: String,
    pub relayer_pubkey_hex: String,
    pub relayer_signature_b64: String,
    pub jsonrpc_body: Value,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SettlementCycleReport {
    pub polled: usize,
    pub validated: usize,
    pub submitted: usize,
    pub finalized: usize,
    pub acknowledged: usize,
    pub skipped_duplicate: usize,
    pub rejected: usize,
}

fn validate_evm_address(addr: &str) -> Result<[u8; 20], String> {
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

fn abi_selector(signature: &str) -> [u8; 4] {
    let hash = Keccak256::digest(signature.as_bytes());
    [hash[0], hash[1], hash[2], hash[3]]
}

fn abi_word_bytes32(bytes: &[u8; 32]) -> [u8; 32] {
    *bytes
}

fn abi_word_address(addr: &[u8; 20]) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[12..32].copy_from_slice(addr);
    word
}

fn abi_word_u128(v: u128) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[16..32].copy_from_slice(&v.to_be_bytes());
    word
}

fn abi_word_u64(v: u64) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[24..32].copy_from_slice(&v.to_be_bytes());
    word
}

fn settlement_chain_label(chain_id: u64) -> &'static str {
    match chain_id {
        HANZO_L1_MAINNET_CHAIN_ID => "hanzo-mainnet",
        LUX_MAINNET_CHAIN_ID => "lux-mainnet",
        36962 => "hanzo-testnet",
        36964 => "hanzo-devnet",
        _ => "custom-evm",
    }
}

pub(super) fn load_settlement_config_from_hanzod_json() -> Option<SettlementConfig> {
    let file_cfg: Value = std::fs::read(paths::data().join("hanzod.json"))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())?;
    let raw = file_cfg
        .get("network_worker")
        .and_then(|nw| nw.get("settlement"))?;
    serde_json::from_value::<SettlementConfig>(raw.clone()).ok()
}

type FinalityListener = Arc<dyn Fn(&FinalityTransition) + Send + Sync>;

/// On-chain Stake-for-SI & Byzantine slashing settlement relay client with
/// durable idempotent state tracking and event-driven finality verification.
pub struct SettlementClient {
    cfg: SettlementConfig,
    store: Mutex<DurableSettlementStore>,
    listener: Mutex<Option<FinalityListener>>,
    finalized_heads: Mutex<HashMap<u64, u64>>,
}

impl SettlementClient {
    pub fn new(cfg: SettlementConfig) -> Self {
        let store = DurableSettlementStore::load(cfg.state_path.as_ref());
        Self {
            cfg,
            store: Mutex::new(store),
            listener: Mutex::new(None),
            finalized_heads: Mutex::new(HashMap::new()),
        }
    }

    /// Registers a reactive listener invoked on every finality state transition.
    pub fn set_finality_listener(&self, listener: FinalityListener) {
        *self.listener.lock().unwrap() = Some(listener);
    }

    /// Strict fail-closed readiness check: refuses to operate unless explicitly enabled
    /// and configured with chain RPC URL, contract address, signer key, and trusted
    /// 1952-byte FIPS 204 ML-DSA-65 authority public key.
    pub fn check_ready(&self) -> Result<(String, String, NodeKeypair, Vec<u8>), String> {
        if !self.cfg.enabled {
            return Err("settlement relay is disabled (strict opt-in)".to_string());
        }
        let rpc = self
            .cfg
            .chain_rpc_url
            .as_deref()
            .map(str::trim)
            .filter(|s| s.starts_with("http://") || s.starts_with("https://"))
            .ok_or_else(|| "settlement relay requires a valid http(s) chain_rpc_url".to_string())?
            .to_string();
        if self.cfg.chain_id == 0 {
            return Err(
                "settlement relay requires non-zero chain_id (e.g. 36963 or 96369)".to_string(),
            );
        }
        let contract = self
            .cfg
            .settlement_contract
            .as_deref()
            .map(str::trim)
            .ok_or_else(|| "settlement relay requires settlement_contract address".to_string())?;
        validate_evm_address(contract)?;

        let signer_hex = self
            .cfg
            .signer_key_hex
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "settlement relay requires signer_key_hex".to_string())?;
        let signer_bytes = hex_decode(signer_hex)?;
        if signer_bytes.len() != 32 {
            return Err("settlement signer_key_hex must decode to 32 bytes".to_string());
        }
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&signer_bytes);
        let relayer_kp = NodeKeypair::from_seed(&seed)?;

        let auth_b64 = self
            .cfg
            .trusted_authority_pubkey_b64
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "settlement relay requires trusted_authority_pubkey_b64".to_string())?;
        let auth_raw = decode_b64_any(auth_b64)
            .map_err(|e| format!("invalid trusted_authority_pubkey_b64: {e}"))?;
        if auth_raw.len() != MLDSA65_PUBKEY_BYTES {
            return Err(format!(
                "trusted_authority_pubkey_b64 must decode to {MLDSA65_PUBKEY_BYTES} bytes (FIPS 204 ML-DSA-65)"
            ));
        }

        Ok((rpc, contract.to_ascii_lowercase(), relayer_kp, auth_raw))
    }

    /// Validates a settlement record's bounds, cryptographic fault evidence (for slashes),
    /// SHA-256 canonical digest, and FIPS 204 ML-DSA-65 authority signature.
    pub fn validate_settlement_record(
        &self,
        rec: &SettlementRecord,
        authority_pubkey: &[u8],
    ) -> Result<(), String> {
        if rec.settlement_id.trim().is_empty()
            || rec.device_id.trim().is_empty()
            || rec.epoch_date.trim().is_empty()
            || rec.receipt_id.trim().is_empty()
            || rec.nonce.trim().is_empty()
        {
            return Err("settlement record missing required identifiers".to_string());
        }
        validate_evm_address(&rec.owner_address)?;
        match rec.kind {
            SettlementKind::SiCredit => {
                if rec.si_credit_units == 0 {
                    return Err("si_credit settlement must have si_credit_units > 0".to_string());
                }
                if rec.slash_bps != 0 {
                    return Err("si_credit settlement must have slash_bps == 0".to_string());
                }
            }
            SettlementKind::ByzantineSlash => {
                if !(ZEN8_SLASH_BPS_MIN..=ZEN8_SLASH_BPS_MAX).contains(&rec.slash_bps) {
                    return Err(format!(
                        "byzantine_slash slash_bps={} outside deterministic [{}..={}] range",
                        rec.slash_bps, ZEN8_SLASH_BPS_MIN, ZEN8_SLASH_BPS_MAX
                    ));
                }
                if rec.stake_amount_units == 0 {
                    return Err(
                        "byzantine_slash settlement must have stake_amount_units > 0".to_string(),
                    );
                }
                let Some(ref evidence) = rec.fault_evidence else {
                    return Err(
                        "byzantine_slash requires verifiable cryptographic fault_evidence; never slash on partition/timeout alone"
                            .to_string(),
                    );
                };
                verify_fault_evidence(rec, evidence)?;
            }
        }

        let canonical = rec.canonical_preimage();
        let expected_sha = hex_lower(&Sha256::digest(canonical.as_bytes()));
        if !expected_sha.eq_ignore_ascii_case(rec.payload_sha256.trim()) {
            return Err("settlement payload_sha256 mismatch".to_string());
        }
        let sig_raw = decode_b64_any(&rec.signature_b64)
            .map_err(|e| format!("invalid settlement signature encoding: {e}"))?;
        mldsa65_verify(authority_pubkey, canonical.as_bytes(), &sig_raw)
            .map_err(|e| format!("invalid ML-DSA-65 signature on settlement record: {e}"))
    }

    /// Builds canonical EVM ABI calldata (Keccak-256 4-byte selector + 32-byte words)
    /// and a signed JSON-RPC 2.0 settlement payload for Hanzo L1 (`36963`) / Lux (`96369`).
    pub fn build_settlement_rpc_payload(
        &self,
        rec: &SettlementRecord,
        contract: &str,
        relayer_kp: &NodeKeypair,
    ) -> Result<SettlementRpcPayload, String> {
        let owner_addr = validate_evm_address(&rec.owner_address)?;
        let idempotency_key = rec.idempotency_key();
        let sid_hash: [u8; 32] = Keccak256::digest(rec.settlement_id.as_bytes()).into();
        let rcpt_hash: [u8; 32] = Keccak256::digest(rec.receipt_id.as_bytes()).into();

        let (fn_sig, mut calldata_bytes) = match rec.kind {
            SettlementKind::SiCredit => {
                let sig = "creditSI(bytes32,address,uint256,bytes32,uint64)";
                let mut buf = Vec::with_capacity(4 + 32 * 5);
                buf.extend_from_slice(&abi_selector(sig));
                buf.extend_from_slice(&abi_word_bytes32(&sid_hash));
                buf.extend_from_slice(&abi_word_address(&owner_addr));
                buf.extend_from_slice(&abi_word_u128(rec.si_credit_units));
                buf.extend_from_slice(&abi_word_bytes32(&rcpt_hash));
                buf.extend_from_slice(&abi_word_u64(self.cfg.chain_id));
                (sig.to_string(), buf)
            }
            SettlementKind::ByzantineSlash => {
                let sig = "slashStake(bytes32,address,uint16,uint256,bytes32,uint64)";
                let mut buf = Vec::with_capacity(4 + 32 * 6);
                buf.extend_from_slice(&abi_selector(sig));
                buf.extend_from_slice(&abi_word_bytes32(&sid_hash));
                buf.extend_from_slice(&abi_word_address(&owner_addr));
                buf.extend_from_slice(&abi_word_u64(rec.slash_bps as u64));
                buf.extend_from_slice(&abi_word_u128(rec.stake_amount_units));
                buf.extend_from_slice(&abi_word_bytes32(&rcpt_hash));
                buf.extend_from_slice(&abi_word_u64(self.cfg.chain_id));
                (sig.to_string(), buf)
            }
        };
        let calldata = format!("0x{}", hex_lower(&calldata_bytes));
        calldata_bytes.clear();

        let relayer_msg = format!(
            "hanzo-settlement-relay/1\nchain_id={}\nto={}\nidempotency_key={}\ncalldata={}\npayload_sha256={}\n",
            self.cfg.chain_id,
            contract,
            idempotency_key,
            calldata,
            rec.payload_sha256.trim().to_ascii_lowercase()
        );
        let relayer_sig = relayer_kp.sign_b64(relayer_msg.as_bytes());
        let relayer_pub_hex = relayer_kp.public_key_hex();

        let jsonrpc_body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "hanzo_submitSettlement",
            "params": [{
                "chainId": format!("0x{:x}", self.cfg.chain_id),
                "to": contract,
                "data": calldata,
                "settlementId": rec.settlement_id,
                "idempotencyKey": idempotency_key,
                "kind": rec.kind.as_str(),
                "payloadSha256": rec.payload_sha256,
                "relayerSigAlg": "ml-dsa-65",
                "relayerPublicKey": relayer_pub_hex,
                "relayerSignature": relayer_sig,
            }]
        });

        Ok(SettlementRpcPayload {
            chain_id: self.cfg.chain_id,
            to: contract.to_string(),
            function_signature: fn_sig,
            calldata,
            settlement_id: rec.settlement_id.clone(),
            idempotency_key,
            kind: rec.kind,
            payload_sha256: rec.payload_sha256.clone(),
            relayer_pubkey_hex: relayer_pub_hex,
            relayer_signature_b64: relayer_sig,
            jsonrpc_body,
        })
    }

    /// Fetches pending settlements, validates each record (including cryptographic
    /// fault evidence for any slashing record), and submits new idempotent entries
    /// to the L1 RPC.
    ///
    /// Returning a `tx_hash` records `SettlementState::Submitted` durably and NEVER
    /// marks the settlement `Confirmed`/`Finalized`. Finalization occurs exclusively
    /// upon verified on-chain receipt + finalized head events.
    pub fn poll_and_settle_once(&self) -> Result<SettlementCycleReport, String> {
        let (rpc_url, contract, relayer_kp, authority_pub) = self.check_ready()?;
        let api = self.cfg.cloud_api.trim_end_matches('/');
        let token = self.cfg.admin_token.as_deref();

        let list_val = http_get_json(api, token, "/v1/network/settlements")?;
        let records: Vec<SettlementRecord> = if let Some(arr) = list_val.get("settlements") {
            serde_json::from_value(arr.clone())
                .map_err(|e| format!("decode settlements list: {e}"))?
        } else if list_val.is_array() {
            serde_json::from_value(list_val)
                .map_err(|e| format!("decode settlements array: {e}"))?
        } else {
            Vec::new()
        };

        let mut report = SettlementCycleReport {
            polled: records.len(),
            ..Default::default()
        };

        for rec in records {
            let idem_key = rec.idempotency_key();
            {
                let store = self.store.lock().unwrap();
                if matches!(
                    store.by_idempotency_key(&idem_key),
                    Some(SettlementState::Submitted { .. } | SettlementState::Finalized { .. })
                ) || matches!(
                    store.by_settlement_id(&rec.settlement_id),
                    Some(SettlementState::Submitted { .. } | SettlementState::Finalized { .. })
                ) {
                    report.skipped_duplicate += 1;
                    continue;
                }
            }
            if self
                .validate_settlement_record(&rec, &authority_pub)
                .is_err()
            {
                report.rejected += 1;
                continue;
            }
            report.validated += 1;

            let rpc_payload = self.build_settlement_rpc_payload(&rec, &contract, &relayer_kp)?;
            let tx_hash = submit_settlement_rpc(&rpc_url, &rpc_payload.jsonrpc_body)?;

            let submitted_state = SettlementState::Submitted {
                settlement_id: rec.settlement_id.clone(),
                idempotency_key: idem_key,
                receipt_id: rec.receipt_id.clone(),
                tx_hash,
                chain_id: self.cfg.chain_id,
                kind: rec.kind,
                payload_sha256: rec.payload_sha256.clone(),
                included_block: None,
            };
            {
                let mut store = self.store.lock().unwrap();
                store.upsert(submitted_state);
                store.persist(self.cfg.state_path.as_ref())?;
            }
            report.submitted += 1;
        }

        Ok(report)
    }

    /// Event-driven finality callback invoked when an on-chain receipt arrives for
    /// a submitted transaction alongside the chain's current `finalized_head`.
    pub fn on_chain_receipt(
        &self,
        receipt: OnChainTxReceipt,
        finalized_head: u64,
    ) -> Result<FinalityTransition, String> {
        if receipt.chain_id != self.cfg.chain_id {
            return Err(format!(
                "receipt chain_id={} does not match configured settlement chain_id={}",
                receipt.chain_id, self.cfg.chain_id
            ));
        }
        let effective_head = {
            let mut heads = self.finalized_heads.lock().unwrap();
            let entry = heads.entry(receipt.chain_id).or_insert(0);
            if finalized_head > *entry {
                *entry = finalized_head;
            }
            *entry
        };

        let tx_norm = receipt.tx_hash.trim().to_ascii_lowercase();
        let (transition, ack_needed) = {
            let mut store = self.store.lock().unwrap();
            let Some(key) = store.key_by_tx_hash(&tx_norm) else {
                return Ok(FinalityTransition::UnknownTx(tx_norm));
            };
            let current = store.entries.get(&key).cloned().unwrap();
            match current {
                SettlementState::Finalized {
                    settlement_id,
                    tx_hash,
                    block_number,
                    ..
                } => (
                    FinalityTransition::AlreadyFinalized {
                        settlement_id,
                        tx_hash,
                        block_number,
                    },
                    None,
                ),
                SettlementState::Reverted {
                    settlement_id,
                    tx_hash,
                    block_number,
                    ..
                } => (
                    FinalityTransition::Reverted {
                        settlement_id,
                        tx_hash,
                        block_number,
                    },
                    None,
                ),
                SettlementState::Submitted {
                    settlement_id,
                    idempotency_key,
                    receipt_id,
                    tx_hash,
                    chain_id,
                    kind,
                    payload_sha256,
                    ..
                } => {
                    let Some(bn) = receipt.block_number else {
                        return Ok(FinalityTransition::Pending {
                            settlement_id,
                            tx_hash,
                            included_block: None,
                            finalized_head: effective_head,
                        });
                    };
                    if receipt.status == 0 {
                        store.upsert(SettlementState::Reverted {
                            settlement_id: settlement_id.clone(),
                            idempotency_key,
                            receipt_id,
                            tx_hash: tx_hash.clone(),
                            chain_id,
                            block_number: bn,
                            reason: "evm_execution_reverted".to_string(),
                        });
                        store.persist(self.cfg.state_path.as_ref())?;
                        (
                            FinalityTransition::Reverted {
                                settlement_id,
                                tx_hash,
                                block_number: bn,
                            },
                            None,
                        )
                    } else if receipt.status != 1 {
                        return Err(format!(
                            "unexpected EVM receipt status={} for tx {tx_hash}",
                            receipt.status
                        ));
                    } else if bn > effective_head {
                        store.upsert(SettlementState::Submitted {
                            settlement_id: settlement_id.clone(),
                            idempotency_key,
                            receipt_id,
                            tx_hash: tx_hash.clone(),
                            chain_id,
                            kind,
                            payload_sha256,
                            included_block: Some(bn),
                        });
                        store.persist(self.cfg.state_path.as_ref())?;
                        (
                            FinalityTransition::Pending {
                                settlement_id,
                                tx_hash,
                                included_block: Some(bn),
                                finalized_head: effective_head,
                            },
                            None,
                        )
                    } else {
                        let ack_body = json!({
                            "settlement_id": settlement_id,
                            "idempotency_key": idempotency_key,
                            "tx_hash": tx_hash,
                            "chain_id": chain_id,
                            "network": settlement_chain_label(chain_id),
                            "block_number": bn,
                            "finalized_head": effective_head,
                            "kind": kind.as_str(),
                            "payload_sha256": payload_sha256,
                            "status": "finalized",
                        });
                        store.upsert(SettlementState::Finalized {
                            settlement_id: settlement_id.clone(),
                            idempotency_key: idempotency_key.clone(),
                            receipt_id,
                            tx_hash: tx_hash.clone(),
                            chain_id,
                            block_number: bn,
                            finalized_head: effective_head,
                            kind,
                            payload_sha256,
                            acknowledged: false,
                        });
                        store.persist(self.cfg.state_path.as_ref())?;
                        (
                            FinalityTransition::Finalized {
                                settlement_id,
                                tx_hash,
                                block_number: bn,
                                finalized_head: effective_head,
                            },
                            Some((idempotency_key, ack_body)),
                        )
                    }
                }
            }
        };

        if let Some((idem_key, ack_body)) = ack_needed {
            self.send_finalized_ack(&idem_key, &ack_body)?;
        }
        if let Some(ref cb) = *self.listener.lock().unwrap() {
            cb(&transition);
        }
        Ok(transition)
    }

    /// Reactive callback invoked when the L1 chain advances its finalized head.
    pub fn on_finalized_head(
        &self,
        chain_id: u64,
        finalized_head: u64,
    ) -> Result<Vec<FinalityTransition>, String> {
        if chain_id != self.cfg.chain_id {
            return Err(format!(
                "finalized head chain_id={chain_id} does not match configured chain_id={}",
                self.cfg.chain_id
            ));
        }
        let ready_receipts: Vec<OnChainTxReceipt> = {
            let mut heads = self.finalized_heads.lock().unwrap();
            let entry = heads.entry(chain_id).or_insert(0);
            if finalized_head > *entry {
                *entry = finalized_head;
            }
            let head = *entry;
            let store = self.store.lock().unwrap();
            store
                .entries
                .values()
                .filter_map(|st| match st {
                    SettlementState::Submitted {
                        tx_hash,
                        chain_id: cid,
                        included_block: Some(bn),
                        ..
                    } if *cid == chain_id && *bn <= head => Some(OnChainTxReceipt {
                        tx_hash: tx_hash.clone(),
                        chain_id: *cid,
                        status: 1,
                        block_number: Some(*bn),
                    }),
                    _ => None,
                })
                .collect()
        };

        let mut transitions = Vec::with_capacity(ready_receipts.len());
        for rcpt in ready_receipts {
            transitions.push(self.on_chain_receipt(rcpt, finalized_head)?);
        }
        Ok(transitions)
    }

    /// Processes a combined reactive chain finality event (receipts + finalized head).
    pub fn on_chain_event(
        &self,
        event: ChainFinalityEvent,
    ) -> Result<Vec<FinalityTransition>, String> {
        let mut out = Vec::with_capacity(event.receipts.len());
        for rcpt in event.receipts {
            out.push(self.on_chain_receipt(rcpt, event.finalized_head)?);
        }
        let advanced = self.on_finalized_head(event.chain_id, event.finalized_head)?;
        out.extend(advanced);
        Ok(out)
    }

    fn send_finalized_ack(&self, idempotency_key: &str, ack_body: &Value) -> Result<(), String> {
        let api = self.cfg.cloud_api.trim_end_matches('/');
        if api.starts_with("http://") || api.starts_with("https://") {
            let token = self.cfg.admin_token.as_deref();
            http_post_json(
                api,
                token,
                "/v1/admin/network/settlements/ack",
                ack_body,
                &[],
            )?;
        }
        let mut store = self.store.lock().unwrap();
        if let Some(SettlementState::Finalized { acknowledged, .. }) =
            store.entries.get_mut(idempotency_key)
        {
            *acknowledged = true;
            store.persist(self.cfg.state_path.as_ref())?;
        }
        Ok(())
    }

    /// Returns the finalized tx hash ONLY after verified on-chain finality (`Finalized`).
    pub fn confirmed_tx_hash(&self, settlement_id: &str) -> Option<String> {
        self.finalized_tx_hash(settlement_id)
    }

    /// Returns the finalized tx hash ONLY when in `SettlementState::Finalized`.
    pub fn finalized_tx_hash(&self, settlement_id: &str) -> Option<String> {
        let store = self.store.lock().unwrap();
        match store.by_settlement_id(settlement_id)? {
            SettlementState::Finalized { tx_hash, .. } => Some(tx_hash.clone()),
            _ => None,
        }
    }

    /// Returns the submitted tx hash for a `Submitted` or `Finalized` settlement.
    pub fn submitted_tx_hash(&self, settlement_id: &str) -> Option<String> {
        let store = self.store.lock().unwrap();
        match store.by_settlement_id(settlement_id)? {
            SettlementState::Submitted { tx_hash, .. }
            | SettlementState::Finalized { tx_hash, .. } => Some(tx_hash.clone()),
            SettlementState::Reverted { .. } => None,
        }
    }

    /// Returns the full durable [`SettlementState`] for `settlement_id`.
    pub fn settlement_state(&self, settlement_id: &str) -> Option<SettlementState> {
        self.store
            .lock()
            .unwrap()
            .by_settlement_id(settlement_id)
            .cloned()
    }

    /// Verifies on-chain receipt + finality over JSON-RPC (`eth_chainId` == configured
    /// `chain_id`, `eth_getTransactionReceipt`, `eth_getBlockByNumber("finalized", false)`)
    /// for all `Submitted` settlements and drives the reactive finality state machine.
    pub fn verify_and_finalize_submitted_rpc(
        &self,
        min_confirmations: u64,
    ) -> Result<Vec<FinalityTransition>, String> {
        let (rpc_url, _, _, _) = self.check_ready()?;
        let pending_txs: Vec<(String, u64)> = {
            let store = self.store.lock().unwrap();
            store
                .entries
                .values()
                .filter_map(|st| match st {
                    SettlementState::Submitted {
                        tx_hash, chain_id, ..
                    } => Some((tx_hash.clone(), *chain_id)),
                    _ => None,
                })
                .collect()
        };
        let mut transitions = Vec::with_capacity(pending_txs.len());
        for (tx_hash, chain_id) in pending_txs {
            match verify_tx_finality_rpc(&rpc_url, &tx_hash, chain_id, min_confirmations)? {
                TxFinalityStatus::Finalized {
                    block_number,
                    finalized_block,
                    ..
                } => {
                    transitions.push(self.on_chain_receipt(
                        OnChainTxReceipt {
                            tx_hash,
                            chain_id,
                            status: 1,
                            block_number: Some(block_number),
                        },
                        finalized_block,
                    )?);
                }
                TxFinalityStatus::Pending {
                    block_number,
                    finalized_block,
                    ..
                } => {
                    transitions.push(self.on_chain_receipt(
                        OnChainTxReceipt {
                            tx_hash,
                            chain_id,
                            status: 1,
                            block_number,
                        },
                        finalized_block,
                    )?);
                }
                TxFinalityStatus::Reverted { block_number } => {
                    transitions.push(self.on_chain_receipt(
                        OnChainTxReceipt {
                            tx_hash,
                            chain_id,
                            status: 0,
                            block_number: Some(block_number),
                        },
                        block_number,
                    )?);
                }
            }
        }
        Ok(transitions)
    }

    /// Returns the full durable [`SettlementState`] keyed by `idempotency_key`.
    pub fn settlement_state_by_key(&self, idempotency_key: &str) -> Option<SettlementState> {
        self.store
            .lock()
            .unwrap()
            .by_idempotency_key(idempotency_key)
            .cloned()
    }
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

/// External Hanzo Network L1 (chain 36963) EVM JSON-RPC call over the daemon's
/// shared pooled HTTP agent. Hanzo L1 exposes Ethereum JSON-RPC (`eth_chainId`,
/// `eth_getTransactionReceipt`, `eth_getBlockByNumber`, `eth_blockNumber`) rather
/// than ZAP, so this external boundary stays JSON-RPC while reusing pooled connections.
fn jsonrpc_call(rpc_url: &str, method: &str, params: Value) -> Result<Value, String> {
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

fn parse_hex_u64(raw: &str) -> Result<u64, String> {
    let s = raw
        .trim()
        .strip_prefix("0x")
        .or_else(|| raw.trim().strip_prefix("0X"))
        .unwrap_or(raw.trim());
    u64::from_str_radix(s, 16).map_err(|e| format!("invalid hex u64 {raw:?}: {e}"))
}

/// Verifies on-chain transaction finality on Hanzo Network (`chainId 36963`) / EVM:
/// 1. `eth_chainId` matches `expected_chain_id`.
/// 2. `eth_getTransactionReceipt(tx_hash)` is present and has `status == 0x1`.
/// 3. `eth_getBlockByNumber("finalized", false)` has `finalized_block >= tx_block`
///    and `confirmations >= min_confirmations` (or fallback `eth_blockNumber` meets
///    strict confirmation depth).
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

    let block_hash = receipt
        .get("blockHash")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();

    if let Ok(fin_block_val) =
        jsonrpc_call(rpc_url, "eth_getBlockByNumber", json!(["finalized", false]))
    {
        if let Some(fin_hex) = fin_block_val.get("number").and_then(Value::as_str) {
            let finalized_block = parse_hex_u64(fin_hex)?;
            if finalized_block < tx_block {
                return Ok(TxFinalityStatus::Pending {
                    block_number: Some(tx_block),
                    finalized_block,
                    confirmations: 0,
                });
            }
            let confirmations = finalized_block.saturating_sub(tx_block) + 1;
            if confirmations < min_confirmations.max(1) {
                return Ok(TxFinalityStatus::Pending {
                    block_number: Some(tx_block),
                    finalized_block,
                    confirmations,
                });
            }
            return Ok(TxFinalityStatus::Finalized {
                block_number: tx_block,
                block_hash,
                finalized_block,
                confirmations,
            });
        }
    }

    let head_hex = jsonrpc_call(rpc_url, "eth_blockNumber", json!([]))?
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| "eth_blockNumber returned non-string result".to_string())?;
    let head_block = parse_hex_u64(&head_hex)?;
    let required_depth = min_confirmations.max(2);
    if head_block < tx_block {
        return Ok(TxFinalityStatus::Pending {
            block_number: Some(tx_block),
            finalized_block: head_block,
            confirmations: 0,
        });
    }
    let confirmations = head_block.saturating_sub(tx_block) + 1;
    if confirmations < required_depth {
        return Ok(TxFinalityStatus::Pending {
            block_number: Some(tx_block),
            finalized_block: head_block,
            confirmations,
        });
    }
    Ok(TxFinalityStatus::Finalized {
        block_number: tx_block,
        block_hash,
        finalized_block: head_block,
        confirmations,
    })
}

fn submit_settlement_rpc(rpc_url: &str, body: &Value) -> Result<String, String> {
    let resp = crate::zap_client::shared_http_agent()
        .post(rpc_url)
        .timeout(Duration::from_secs(15))
        .set("Content-Type", "application/json")
        .send_string(&body.to_string())
        .map_err(|e| format!("chain RPC {rpc_url}: {e}"))?;
    let val: Value = serde_json::from_reader(resp.into_reader())
        .map_err(|e| format!("chain RPC decode: {e}"))?;
    if let Some(err) = val.get("error").filter(|v| !v.is_null()) {
        return Err(format!("chain RPC error: {err}"));
    }
    let tx_hash = val
        .get("result")
        .and_then(|r| {
            r.as_str()
                .or_else(|| r.get("tx_hash").and_then(Value::as_str))
                .or_else(|| r.get("txHash").and_then(Value::as_str))
        })
        .map(str::trim)
        .ok_or_else(|| "chain RPC response missing result tx_hash".to_string())?;
    let hex_part = tx_hash
        .strip_prefix("0x")
        .or_else(|| tx_hash.strip_prefix("0X"))
        .ok_or_else(|| format!("chain RPC tx_hash must be 0x-prefixed: {tx_hash:?}"))?;
    if hex_part.len() != 64 || hex_decode(hex_part).is_err() {
        return Err(format!(
            "chain RPC tx_hash must be 32-byte hex: {tx_hash:?}"
        ));
    }
    Ok(format!("0x{}", hex_part.to_ascii_lowercase()))
}

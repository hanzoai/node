// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Strictly opt-in, fail-closed on-chain Proof-of-AI settlement relay client
//! targeting the live Hanzo L1 (`36963`) `0x50` PQ transaction lane and canonical
//! PoAI precompile `0x0300000000000000000000000000000000000000` (`MINT = 0x0700_0000`,
//! `APPLY_ANCHOR = 0x0c00_0000`).
//!
//! Legacy `hanzo_submitSettlement` / Ed25519 `creditSI` / `slashStake` paths are
//! permanently retired and fail closed.

use super::poai_receipt::{decode_b64_any, mldsa65_verify, MLDSA65_PUBKEY_BYTES};
use super::policy::{hex_decode, hex_lower, NodeKeypair};
pub use super::settlement_pq::{
    encode_poai_calldata, encode_signed_pq_poai_tx, submit_pq_poai_tx_rpc,
    verify_pq_safe_payout_recipient_rpc, verify_tx_finality_rpc, EncodedPqPoaiTx,
    PoaiPrecompileCall, TxFinalityStatus, BARE_CLASSICAL_EOA_FROZEN_ERR,
    DEFAULT_PQ_MAX_FEE_PER_GAS, DEFAULT_PQ_MAX_PRIORITY_FEE_PER_GAS, DEFAULT_PQ_POAI_GAS_LIMIT,
    POAI_PRECOMPILE_ADDRESS, POAI_SELECTOR_APPLY_ANCHOR, POAI_SELECTOR_MINT, PQ_TX_CONTEXT,
    PQ_TX_TYPE,
};
use super::settlement_pq::{fetch_pending_nonce_rpc, validate_evm_address};
use super::settlement_state::{
    verify_fault_evidence, ChainFinalityEvent, DurableSettlementStore, FaultEvidence,
    FinalityTransition, OnChainTxReceipt, SettlementState,
};
use super::{
    http_get_json, http_post_json, DEFAULT_CLOUD_API, HANZO_L1_MAINNET_CHAIN_ID,
    LUX_MAINNET_CHAIN_ID, SETTLEMENT_SIG_DOMAIN, ZEN8_SLASH_BPS_MAX, ZEN8_SLASH_BPS_MIN,
};
use crate::paths;
use lux_evm::poai::{
    envelope::Envelope as PoaiEnvelope, value::Record as PoaiRecord, ADDRESS as POAI_ADDRESS,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SettlementKind {
    #[serde(rename = "si_credit", alias = "mint", alias = "poai_mint")]
    SiCredit,
    #[serde(rename = "apply_anchor", alias = "poai_anchor")]
    ApplyAnchor,
    #[serde(rename = "byzantine_slash")]
    ByzantineSlash,
}

impl SettlementKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::SiCredit => "si_credit",
            Self::ApplyAnchor => "apply_anchor",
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
    /// Base64/Base64URL A-chain warp attestation envelope forwarded to `0x0300...0000`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub poai_envelope_b64: Option<String>,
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
        let env_hash = self
            .poai_envelope_b64
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| hex_lower(&Sha256::digest(s.as_bytes())))
            .unwrap_or_default();
        let mut out = format!(
            "{SETTLEMENT_SIG_DOMAIN}\nsettlement_id={}\nkind={}\ndevice_id={}\nowner_address={}\nepoch_date={}\nreceipt_id={}\nsi_credit_units={}\nstake_amount_units={}\nslash_bps={}\nslash_reason={}\n",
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
        );
        if !ev_hash.is_empty() {
            out.push_str(&format!("fault_evidence_sha256={ev_hash}\n"));
        }
        if !env_hash.is_empty() {
            out.push_str(&format!("poai_envelope_sha256={env_hash}\n"));
        }
        out.push_str(&format!("nonce={}\n", self.nonce.trim()));
        out
    }

    /// Deterministic idempotency key bound to receipt commitment, kind, epoch, and owner.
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

/// Strictly opt-in configuration for the on-chain `0x50` PQ PoAI settlement relay.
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rpc_method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig_alg: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gas_limit: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_fee_per_gas: Option<u128>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_priority_fee_per_gas: Option<u128>,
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
            rpc_method: None,
            sig_alg: None,
            gas_limit: None,
            max_fee_per_gas: None,
            max_priority_fee_per_gas: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SettlementRpcPayload {
    pub chain_id: u64,
    pub tx_type: u8,
    pub to: String,
    pub sender: String,
    pub selector: u32,
    pub nonce: u64,
    pub calldata: String,
    pub raw_tx_hex: String,
    pub tx_hash: String,
    pub settlement_id: String,
    pub idempotency_key: String,
    pub kind: SettlementKind,
    pub payload_sha256: String,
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

fn settlement_chain_label(chain_id: u64) -> &'static str {
    match chain_id {
        HANZO_L1_MAINNET_CHAIN_ID => "hanzo-mainnet",
        LUX_MAINNET_CHAIN_ID => "lux-mainnet",
        36962 => "hanzo-testnet",
        36964 => "hanzo-devnet",
        _ => "custom-evm",
    }
}

fn extract_payout_recipients(rec: &SettlementRecord, envelope_bytes: &[u8]) -> Vec<String> {
    let mut unique = BTreeSet::new();
    if let Ok(addr) = validate_evm_address(&rec.owner_address) {
        unique.insert(format!("0x{}", hex_lower(&addr)));
    }
    if let Ok(env) = PoaiEnvelope::parse(envelope_bytes) {
        if let Ok(poai_rec) = PoaiRecord::unmarshal(&env.message.payload) {
            if poai_rec.user != [0u8; 20] {
                unique.insert(format!("0x{}", hex_lower(&poai_rec.user)));
            }
            if poai_rec.provider != [0u8; 20] {
                unique.insert(format!("0x{}", hex_lower(&poai_rec.provider)));
            }
        }
    }
    unique.into_iter().collect()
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

/// On-chain `0x50` PQ PoAI settlement relay client with PQ Safe payout guard,
/// durable idempotent state tracking, and verified finalized-block confirmation.
pub struct SettlementClient {
    cfg: SettlementConfig,
    store: Mutex<DurableSettlementStore>,
    listener: Mutex<Option<FinalityListener>>,
    finalized_heads: Mutex<HashMap<u64, u64>>,
}

#[allow(dead_code)]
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

    pub fn set_finality_listener(&self, listener: FinalityListener) {
        *self.listener.lock().unwrap() = Some(listener);
    }

    /// Strict fail-closed readiness check: rejects disabled configs and any retired
    /// legacy `hanzo_submitSettlement` / Ed25519 / non-`0x0300...0000` contract settings.
    pub fn check_ready(&self) -> Result<(String, String, NodeKeypair, Vec<u8>), String> {
        if !self.cfg.enabled {
            return Err("settlement relay is disabled (strict opt-in)".to_string());
        }
        if let Some(method) = self
            .cfg
            .rpc_method
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if !method.eq_ignore_ascii_case("eth_sendRawTransaction") {
                return Err(format!(
                    "legacy settlement rpc_method {method:?} is retired; only canonical eth_sendRawTransaction on the 0x50 PQ lane is allowed"
                ));
            }
        }
        if let Some(alg) = self
            .cfg
            .sig_alg
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if !alg.eq_ignore_ascii_case("ml-dsa-65") {
                return Err(format!(
                    "legacy settlement sig_alg {alg:?} is retired; FIPS 204 ml-dsa-65 is required on the 0x50 PQ lane"
                ));
            }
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
            .ok_or_else(|| {
                format!("settlement relay requires canonical PoAI precompile {POAI_PRECOMPILE_ADDRESS}")
            })?;
        let contract_bytes = validate_evm_address(contract)?;
        if contract_bytes != *POAI_ADDRESS.as_slice() {
            return Err(format!(
                "legacy settlement_contract {contract} is retired; only canonical PoAI precompile {POAI_PRECOMPILE_ADDRESS} (0x0300...0000) is permitted on the 0x50 PQ lane"
            ));
        }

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

        Ok((rpc, POAI_PRECOMPILE_ADDRESS.to_string(), relayer_kp, auth_raw))
    }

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
            SettlementKind::ApplyAnchor => {
                if rec.slash_bps != 0 {
                    return Err("apply_anchor settlement must have slash_bps == 0".to_string());
                }
                let env = rec
                    .poai_envelope_b64
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        "apply_anchor settlement requires poai_envelope_b64".to_string()
                    })?;
                if decode_b64_any(env)?.is_empty() {
                    return Err("apply_anchor settlement poai_envelope_b64 decoded empty".to_string());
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

    pub fn verify_pq_safe_payout_recipient(&self, recipient: &str) -> Result<Vec<u8>, String> {
        let (rpc_url, _, _, _) = self.check_ready()?;
        verify_pq_safe_payout_recipient_rpc(&rpc_url, recipient)
    }

    pub fn build_settlement_rpc_payload(
        &self,
        rec: &SettlementRecord,
        contract: &str,
        relayer_kp: &NodeKeypair,
        nonce: u64,
    ) -> Result<SettlementRpcPayload, String> {
        let contract_bytes = validate_evm_address(contract)?;
        if contract_bytes != *POAI_ADDRESS.as_slice() {
            return Err(format!(
                "legacy contract {contract} retired; only canonical PoAI precompile {POAI_PRECOMPILE_ADDRESS} is allowed"
            ));
        }
        let selector = match rec.kind {
            SettlementKind::SiCredit => POAI_SELECTOR_MINT,
            SettlementKind::ApplyAnchor => POAI_SELECTOR_APPLY_ANCHOR,
            SettlementKind::ByzantineSlash => {
                return Err(format!(
                    "legacy slashStake path is retired; PoAI precompile {POAI_PRECOMPILE_ADDRESS} supports only MINT (0x{POAI_SELECTOR_MINT:08x}) and APPLY_ANCHOR (0x{POAI_SELECTOR_APPLY_ANCHOR:08x})"
                ));
            }
        };
        let env_b64 = rec
            .poai_envelope_b64
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                format!(
                    "settlement {} requires poai_envelope_b64 for 0x0300...0000 selector 0x{selector:08x}; legacy creditSI/hanzo_submitSettlement path is retired",
                    rec.settlement_id
                )
            })?;
        let envelope = decode_b64_any(env_b64)?;
        let encoded = encode_signed_pq_poai_tx(
            self.cfg.chain_id,
            nonce,
            self.cfg
                .max_priority_fee_per_gas
                .unwrap_or(DEFAULT_PQ_MAX_PRIORITY_FEE_PER_GAS),
            self.cfg
                .max_fee_per_gas
                .unwrap_or(DEFAULT_PQ_MAX_FEE_PER_GAS),
            self.cfg.gas_limit.unwrap_or(DEFAULT_PQ_POAI_GAS_LIMIT),
            selector,
            &envelope,
            relayer_kp.seed_bytes(),
        )?;

        Ok(SettlementRpcPayload {
            chain_id: encoded.chain_id,
            tx_type: encoded.tx_type,
            to: encoded.to,
            sender: encoded.sender,
            selector: encoded.selector,
            nonce: encoded.nonce,
            calldata: encoded.calldata_hex,
            raw_tx_hex: encoded.raw_tx_hex,
            tx_hash: encoded.tx_hash,
            settlement_id: rec.settlement_id.clone(),
            idempotency_key: rec.idempotency_key(),
            kind: rec.kind,
            payload_sha256: rec.payload_sha256.clone(),
            jsonrpc_body: encoded.jsonrpc_body,
        })
    }

    pub fn submit_poai_call(
        &self,
        call: PoaiPrecompileCall,
        payout_recipients: &[&str],
    ) -> Result<EncodedPqPoaiTx, String> {
        let (rpc_url, _, relayer_kp, _) = self.check_ready()?;
        if matches!(call, PoaiPrecompileCall::Mint { .. }) && payout_recipients.is_empty() {
            return Err(format!(
                "{BARE_CLASSICAL_EOA_FROZEN_ERR}: MINT submission requires explicit payout recipient(s) for PQ Safe bytecode verification"
            ));
        }
        let sender = relayer_kp.pq_evm_address();
        let nonce = fetch_pending_nonce_rpc(&rpc_url, &sender)?;
        let encoded = encode_signed_pq_poai_tx(
            self.cfg.chain_id,
            nonce,
            self.cfg
                .max_priority_fee_per_gas
                .unwrap_or(DEFAULT_PQ_MAX_PRIORITY_FEE_PER_GAS),
            self.cfg
                .max_fee_per_gas
                .unwrap_or(DEFAULT_PQ_MAX_FEE_PER_GAS),
            self.cfg.gas_limit.unwrap_or(DEFAULT_PQ_POAI_GAS_LIMIT),
            call.selector(),
            call.envelope(),
            relayer_kp.seed_bytes(),
        )?;
        let submitted_hash = submit_pq_poai_tx_rpc(
            &rpc_url,
            self.cfg.chain_id,
            &encoded.raw_tx_hex,
            payout_recipients,
        )?;
        let mut out = encoded;
        out.tx_hash = submitted_hash;
        Ok(out)
    }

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
        let mut next_nonce: Option<u64> = None;
        let relayer_sender = relayer_kp.pq_evm_address();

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
            if rec.kind == SettlementKind::ByzantineSlash {
                report.rejected += 1;
                continue;
            }
            let Some(env_b64) = rec
                .poai_envelope_b64
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                report.rejected += 1;
                continue;
            };
            let Ok(envelope_bytes) = decode_b64_any(env_b64) else {
                report.rejected += 1;
                continue;
            };
            if envelope_bytes.is_empty() {
                report.rejected += 1;
                continue;
            }
            report.validated += 1;

            let recipients_owned = if rec.kind == SettlementKind::SiCredit {
                extract_payout_recipients(&rec, &envelope_bytes)
            } else {
                Vec::new()
            };
            let recipient_refs: Vec<&str> = recipients_owned.iter().map(String::as_str).collect();

            for recipient in &recipient_refs {
                verify_pq_safe_payout_recipient_rpc(&rpc_url, recipient)?;
            }

            let nonce = match next_nonce {
                Some(n) => n,
                None => fetch_pending_nonce_rpc(&rpc_url, &relayer_sender)?,
            };
            let rpc_payload =
                self.build_settlement_rpc_payload(&rec, &contract, &relayer_kp, nonce)?;
            let tx_hash = submit_pq_poai_tx_rpc(
                &rpc_url,
                self.cfg.chain_id,
                &rpc_payload.raw_tx_hex,
                &recipient_refs,
            )?;
            next_nonce = Some(nonce.saturating_add(1));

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

    pub fn confirmed_tx_hash(&self, settlement_id: &str) -> Option<String> {
        self.finalized_tx_hash(settlement_id)
    }

    pub fn finalized_tx_hash(&self, settlement_id: &str) -> Option<String> {
        let store = self.store.lock().unwrap();
        match store.by_settlement_id(settlement_id)? {
            SettlementState::Finalized { tx_hash, .. } => Some(tx_hash.clone()),
            _ => None,
        }
    }

    pub fn submitted_tx_hash(&self, settlement_id: &str) -> Option<String> {
        let store = self.store.lock().unwrap();
        match store.by_settlement_id(settlement_id)? {
            SettlementState::Submitted { tx_hash, .. }
            | SettlementState::Finalized { tx_hash, .. } => Some(tx_hash.clone()),
            SettlementState::Reverted { .. } => None,
        }
    }

    pub fn settlement_state(&self, settlement_id: &str) -> Option<SettlementState> {
        self.store
            .lock()
            .unwrap()
            .by_settlement_id(settlement_id)
            .cloned()
    }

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

    pub fn settlement_state_by_key(&self, idempotency_key: &str) -> Option<SettlementState> {
        self.store
            .lock()
            .unwrap()
            .by_idempotency_key(idempotency_key)
            .cloned()
    }
}

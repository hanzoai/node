// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Strictly opt-in, fail-closed on-chain Stake-for-SI & Byzantine slashing settlement
//! relay client targeting Hanzo L1 (`36963`) and Lux (`96369`) EVM JSON-RPC endpoints.

use super::policy::{hex_decode, hex_lower, NodeKeypair};
use super::{
    http_get_json, http_post_json, DEFAULT_CLOUD_API, HANZO_L1_MAINNET_CHAIN_ID,
    LUX_MAINNET_CHAIN_ID, SETTLEMENT_SIG_DOMAIN, ZEN8_SLASH_BPS_MAX, ZEN8_SLASH_BPS_MIN,
};
use crate::paths;
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use base64::Engine as _;
use ring::signature::{UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sha3::Keccak256;
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

// ---------------------------------------------------------------------------
// On-Chain Stake-for-SI & Byzantine Slashing Settlement Relay Client
// ---------------------------------------------------------------------------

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
    pub nonce: String,
    pub payload_sha256: String,
    pub signature_b64: String,
}

impl SettlementRecord {
    /// Deterministic canonical preimage (`hanzo-network-settlement/1`) covered by
    /// both `payload_sha256` and the Cloud authority Ed25519 signature.
    pub fn canonical_preimage(&self) -> String {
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
    pub trusted_authority_pubkey_b64: Option<String>,
    #[serde(default)]
    pub admin_token: Option<String>,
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

/// On-chain Stake-for-SI & Byzantine slashing settlement relay client.
pub struct SettlementClient {
    cfg: SettlementConfig,
    settled_txs: Mutex<HashMap<String, String>>,
}

impl SettlementClient {
    pub fn new(cfg: SettlementConfig) -> Self {
        Self {
            cfg,
            settled_txs: Mutex::new(HashMap::new()),
        }
    }

    /// Strict fail-closed readiness check: refuses to operate unless explicitly enabled
    /// and configured with chain RPC URL, contract address, signer key, and trusted authority key.
    pub fn check_ready(&self) -> Result<(String, String, NodeKeypair, [u8; 32]), String> {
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
        let auth_raw = B64_URL
            .decode(auth_b64)
            .or_else(|_| B64_STD.decode(auth_b64))
            .map_err(|e| format!("invalid trusted_authority_pubkey_b64: {e}"))?;
        if auth_raw.len() != 32 {
            return Err("trusted_authority_pubkey_b64 must decode to 32 bytes".to_string());
        }
        let mut auth_pub = [0u8; 32];
        auth_pub.copy_from_slice(&auth_raw);

        Ok((rpc, contract.to_ascii_lowercase(), relayer_kp, auth_pub))
    }

    /// Validates a settlement record's bounds, SHA-256 canonical digest, and Ed25519 signature.
    pub fn validate_settlement_record(
        &self,
        rec: &SettlementRecord,
        authority_pubkey: &[u8; 32],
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
            }
        }

        let canonical = rec.canonical_preimage();
        let expected_sha = hex_lower(&Sha256::digest(canonical.as_bytes()));
        if !expected_sha.eq_ignore_ascii_case(rec.payload_sha256.trim()) {
            return Err("settlement payload_sha256 mismatch".to_string());
        }
        let sig_raw = B64_URL
            .decode(rec.signature_b64.trim())
            .or_else(|_| B64_STD.decode(rec.signature_b64.trim()))
            .map_err(|e| format!("invalid settlement signature encoding: {e}"))?;
        if sig_raw.len() != 64 {
            return Err("settlement signature must be 64 bytes".to_string());
        }
        UnparsedPublicKey::new(&ED25519, authority_pubkey)
            .verify(canonical.as_bytes(), &sig_raw)
            .map_err(|_| "invalid Ed25519 signature on settlement record".to_string())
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
            "hanzo-settlement-relay/1\nchain_id={}\nto={}\ncalldata={}\npayload_sha256={}\n",
            self.cfg.chain_id,
            contract,
            calldata,
            rec.payload_sha256.trim().to_ascii_lowercase()
        );
        let relayer_sig = relayer_kp.sign_base64url(relayer_msg.as_bytes());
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
                "kind": rec.kind.as_str(),
                "payloadSha256": rec.payload_sha256,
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
            kind: rec.kind,
            payload_sha256: rec.payload_sha256.clone(),
            relayer_pubkey_hex: relayer_pub_hex,
            relayer_signature_b64: relayer_sig,
            jsonrpc_body,
        })
    }

    /// Polls `GET /v1/network/settlements`, validates each record, submits valid new
    /// records to the configured chain RPC, and acknowledges confirmed tx hashes via
    /// `POST /v1/admin/network/settlements/ack` (idempotent across re-polls).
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
            if self.confirmed_tx_hash(&rec.settlement_id).is_some() {
                report.skipped_duplicate += 1;
                continue;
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
            report.submitted += 1;

            let ack_body = json!({
                "settlement_id": rec.settlement_id,
                "tx_hash": tx_hash,
                "chain_id": self.cfg.chain_id,
                "network": settlement_chain_label(self.cfg.chain_id),
                "kind": rec.kind.as_str(),
                "payload_sha256": rec.payload_sha256,
                "status": "confirmed",
            });
            http_post_json(
                api,
                token,
                "/v1/admin/network/settlements/ack",
                &ack_body,
                &[],
            )?;
            self.settled_txs
                .lock()
                .unwrap()
                .insert(rec.settlement_id, tx_hash);
            report.acknowledged += 1;
        }

        Ok(report)
    }

    pub fn confirmed_tx_hash(&self, settlement_id: &str) -> Option<String> {
        self.settled_txs.lock().unwrap().get(settlement_id).cloned()
    }
}

fn submit_settlement_rpc(rpc_url: &str, body: &Value) -> Result<String, String> {
    let resp = ureq::post(rpc_url)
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

// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Durable settlement state machine, reactive on-chain finality event types,
//! and verifiable FIPS 204 ML-DSA-65 cryptographic fault-evidence verification
//! for `network_worker::settlement`.

use super::poai_receipt::{
    decode_b64_any, derive_mldsa65_node_id, mldsa65_verify, normalize_hash32, MLDSA65_PUBKEY_BYTES,
    POAI_DOMAIN_RECEIPT_PREFIX,
};
use super::policy::hex_lower;
use super::settlement::{SettlementKind, SettlementRecord};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::PathBuf;

/// Cryptographic proof of operator Byzantine fault required for any slashing action.
/// Network partition, timeout, or transient unavailability is NEVER valid fault evidence.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FaultEvidence {
    /// Two conflicting payloads signed by the same operator's FIPS 204 ML-DSA-65 key
    /// for the same nonce/slot (cryptographic double-signing / equivocation proof).
    Equivocation {
        operator_pubkey_b64: String,
        nonce: String,
        receipt_a_id: String,
        payload_a_sha256: String,
        signature_a_b64: String,
        receipt_b_id: String,
        payload_b_sha256: String,
        signature_b_b64: String,
    },
    /// Cryptographic proof that an operator submitted a receipt with a forged ML-DSA-65
    /// signature or tampered payload commitment.
    InvalidSignedReceipt {
        operator_pubkey_b64: String,
        receipt_id: String,
        claimed_payload_sha256: String,
        computed_payload_sha256: String,
        signature_b64: String,
    },
}

impl FaultEvidence {
    /// Deterministic SHA-256 commitment over the fault evidence fields.
    pub fn commitment_sha256(&self) -> String {
        let canonical = match self {
            Self::Equivocation {
                operator_pubkey_b64,
                nonce,
                receipt_a_id,
                payload_a_sha256,
                signature_a_b64,
                receipt_b_id,
                payload_b_sha256,
                signature_b_b64,
            } => format!(
                "equivocation\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n",
                operator_pubkey_b64.trim(),
                nonce.trim(),
                receipt_a_id.trim(),
                payload_a_sha256.trim().to_ascii_lowercase(),
                signature_a_b64.trim(),
                receipt_b_id.trim(),
                payload_b_sha256.trim().to_ascii_lowercase(),
                signature_b_b64.trim(),
            ),
            Self::InvalidSignedReceipt {
                operator_pubkey_b64,
                receipt_id,
                claimed_payload_sha256,
                computed_payload_sha256,
                signature_b64,
            } => format!(
                "invalid_signed_receipt\n{}\n{}\n{}\n{}\n{}\n",
                operator_pubkey_b64.trim(),
                receipt_id.trim(),
                claimed_payload_sha256.trim().to_ascii_lowercase(),
                computed_payload_sha256.trim().to_ascii_lowercase(),
                signature_b64.trim(),
            ),
        };
        hex_lower(&Sha256::digest(canonical.as_bytes()))
    }
}

/// Durable settlement lifecycle state persisted across restarts.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum SettlementState {
    /// RPC accepted the transaction and returned `tx_hash`; NOT confirmed or finalized.
    Submitted {
        settlement_id: String,
        idempotency_key: String,
        receipt_id: String,
        tx_hash: String,
        chain_id: u64,
        kind: SettlementKind,
        payload_sha256: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        included_block: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        to: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sender: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_calldata: Option<String>,
    },
    /// Verified on-chain finality: receipt `status == 1`, `block_number <= finalized_head`.
    Finalized {
        settlement_id: String,
        idempotency_key: String,
        receipt_id: String,
        tx_hash: String,
        chain_id: u64,
        block_number: u64,
        finalized_head: u64,
        kind: SettlementKind,
        payload_sha256: String,
        acknowledged: bool,
    },
    /// Transaction reverted on-chain (`status == 0`); never marked finalized.
    Reverted {
        settlement_id: String,
        idempotency_key: String,
        receipt_id: String,
        tx_hash: String,
        chain_id: u64,
        block_number: u64,
        reason: String,
    },
}

impl SettlementState {
    pub fn settlement_id(&self) -> &str {
        match self {
            Self::Submitted { settlement_id, .. }
            | Self::Finalized { settlement_id, .. }
            | Self::Reverted { settlement_id, .. } => settlement_id,
        }
    }

    pub fn idempotency_key(&self) -> &str {
        match self {
            Self::Submitted {
                idempotency_key, ..
            }
            | Self::Finalized {
                idempotency_key, ..
            }
            | Self::Reverted {
                idempotency_key, ..
            } => idempotency_key,
        }
    }

    pub fn tx_hash(&self) -> &str {
        match self {
            Self::Submitted { tx_hash, .. }
            | Self::Finalized { tx_hash, .. }
            | Self::Reverted { tx_hash, .. } => tx_hash,
        }
    }
}

/// On-chain EVM transaction receipt delivered reactively by a block/receipt listener.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OnChainTxReceipt {
    pub tx_hash: String,
    pub chain_id: u64,
    /// EVM execution status: `1` = success, `0` = reverted.
    pub status: u8,
    /// Block height containing the transaction (`None` = pending / unmined).
    pub block_number: Option<u64>,
}

/// Reactive chain finality event carrying the finalized head and optional receipts.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChainFinalityEvent {
    pub chain_id: u64,
    pub finalized_head: u64,
    #[serde(default)]
    pub receipts: Vec<OnChainTxReceipt>,
}

/// Result of processing an on-chain receipt or finalized-head event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FinalityTransition {
    Pending {
        settlement_id: String,
        tx_hash: String,
        included_block: Option<u64>,
        finalized_head: u64,
    },
    Finalized {
        settlement_id: String,
        tx_hash: String,
        block_number: u64,
        finalized_head: u64,
    },
    AlreadyFinalized {
        settlement_id: String,
        tx_hash: String,
        block_number: u64,
    },
    Reverted {
        settlement_id: String,
        tx_hash: String,
        block_number: u64,
    },
    UnknownTx(String),
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub(super) struct DurableSettlementStore {
    pub(super) entries: BTreeMap<String, SettlementState>,
    pub(super) settlement_to_key: BTreeMap<String, String>,
    pub(super) tx_to_key: BTreeMap<String, String>,
    #[serde(default)]
    pub(super) finalized_heads: BTreeMap<u64, u64>,
}

impl DurableSettlementStore {
    pub(super) fn load(path: Option<&PathBuf>) -> Self {
        let Some(p) = path else {
            return Self::default();
        };
        if !p.exists() {
            return Self::default();
        }
        match std::fs::read(p) {
            Ok(bytes) => match serde_json::from_slice(&bytes) {
                Ok(store) => store,
                Err(e) => {
                    eprintln!(
                        "[network_worker::settlement] failed to parse durable settlement store {}: {e}",
                        p.display()
                    );
                    Self::default()
                }
            },
            Err(e) => {
                eprintln!(
                    "[network_worker::settlement] failed to read durable settlement store {}: {e}",
                    p.display()
                );
                Self::default()
            }
        }
    }

    pub(super) fn advance_finalized_head(&mut self, chain_id: u64, finalized_head: u64) -> u64 {
        let entry = self.finalized_heads.entry(chain_id).or_insert(0);
        if finalized_head > *entry {
            *entry = finalized_head;
        }
        *entry
    }

    pub(super) fn persist(&self, path: Option<&PathBuf>) -> Result<(), String> {
        let Some(p) = path else {
            return Ok(());
        };
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("create settlement state dir: {e}"))?;
        }
        let encoded =
            serde_json::to_vec_pretty(self).map_err(|e| format!("encode settlement state: {e}"))?;
        let tmp = p.with_extension("json.tmp");
        use std::io::Write as _;
        #[cfg(unix)]
        let mut f = {
            use std::os::unix::fs::OpenOptionsExt as _;
            std::fs::OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .mode(0o600)
                .open(&tmp)
                .map_err(|e| format!("open {}: {e}", tmp.display()))?
        };
        #[cfg(not(unix))]
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&tmp)
            .map_err(|e| format!("open {}: {e}", tmp.display()))?;
        f.write_all(&encoded)
            .map_err(|e| format!("write {}: {e}", tmp.display()))?;
        f.sync_all()
            .map_err(|e| format!("fsync {}: {e}", tmp.display()))?;
        drop(f);
        std::fs::rename(&tmp, p)
            .map_err(|e| format!("rename {} -> {}: {e}", tmp.display(), p.display()))
    }

    pub(super) fn upsert(&mut self, state: SettlementState) {
        let key = state.idempotency_key().to_string();
        let sid = state.settlement_id().to_string();
        let tx = state.tx_hash().to_ascii_lowercase();
        self.settlement_to_key.insert(sid, key.clone());
        self.tx_to_key.insert(tx, key.clone());
        self.entries.insert(key, state);
    }

    pub(super) fn by_settlement_id(&self, settlement_id: &str) -> Option<&SettlementState> {
        let key = self.settlement_to_key.get(settlement_id)?;
        self.entries.get(key)
    }

    pub(super) fn by_idempotency_key(&self, key: &str) -> Option<&SettlementState> {
        self.entries.get(key)
    }

    pub(super) fn key_by_tx_hash(&self, tx_hash: &str) -> Option<String> {
        self.tx_to_key
            .get(&tx_hash.trim().to_ascii_lowercase())
            .cloned()
    }
}

fn is_non_fault_slash_reason(reason: &str) -> bool {
    let lower = reason.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "" | "timeout"
            | "rpc_timeout"
            | "network_timeout"
            | "partition"
            | "network_partition"
            | "unreachable"
            | "offline"
            | "disconnect"
            | "dropped_connection"
            | "latency"
            | "liveness_miss"
    ) || lower.contains("timeout")
        || lower.contains("partition")
        || lower.contains("unreachable")
        || lower.contains("offline")
}

/// Cryptographically verifies `FaultEvidence` before allowing any slashing settlement.
pub fn verify_fault_evidence(
    rec: &SettlementRecord,
    evidence: &FaultEvidence,
) -> Result<(), String> {
    if let Some(reason) = rec.slash_reason.as_deref() {
        if is_non_fault_slash_reason(reason) {
            return Err(format!(
                "slashing forbidden for non-fault network/liveness reason {reason:?}"
            ));
        }
    }
    match evidence {
        FaultEvidence::Equivocation {
            operator_pubkey_b64,
            nonce,
            receipt_a_id,
            payload_a_sha256,
            signature_a_b64,
            receipt_b_id,
            payload_b_sha256,
            signature_b_b64,
        } => {
            if nonce.trim().is_empty()
                || receipt_a_id.trim().is_empty()
                || receipt_b_id.trim().is_empty()
            {
                return Err("equivocation evidence missing nonce or receipt IDs".to_string());
            }
            let pub_raw = decode_b64_any(operator_pubkey_b64)
                .map_err(|e| format!("equivocation operator_pubkey_b64: {e}"))?;
            if pub_raw.len() != MLDSA65_PUBKEY_BYTES {
                return Err("equivocation operator_pubkey_b64 must be 1952-byte ML-DSA-65".into());
            }
            let derived_id = derive_mldsa65_node_id(&pub_raw);
            if derived_id != rec.device_id.trim() {
                return Err(format!(
                    "equivocation operator pubkey derives {derived_id}, does not match device_id {}",
                    rec.device_id
                ));
            }
            let sha_a = normalize_hash32(payload_a_sha256)
                .map_err(|e| format!("equivocation payload_a_sha256: {e}"))?;
            let sha_b = normalize_hash32(payload_b_sha256)
                .map_err(|e| format!("equivocation payload_b_sha256: {e}"))?;
            if sha_a == sha_b {
                return Err("equivocation evidence requires two distinct payload digests".into());
            }
            let sig_a = decode_b64_any(signature_a_b64)
                .map_err(|e| format!("equivocation signature_a_b64: {e}"))?;
            let sig_b = decode_b64_any(signature_b_b64)
                .map_err(|e| format!("equivocation signature_b_b64: {e}"))?;
            let msg_a = format!("{POAI_DOMAIN_RECEIPT_PREFIX}{sha_a}");
            let msg_b = format!("{POAI_DOMAIN_RECEIPT_PREFIX}{sha_b}");
            mldsa65_verify(&pub_raw, msg_a.as_bytes(), &sig_a)
                .map_err(|e| format!("equivocation signature_a invalid: {e}"))?;
            mldsa65_verify(&pub_raw, msg_b.as_bytes(), &sig_b)
                .map_err(|e| format!("equivocation signature_b invalid: {e}"))?;
            Ok(())
        }
        FaultEvidence::InvalidSignedReceipt {
            operator_pubkey_b64,
            receipt_id,
            claimed_payload_sha256,
            computed_payload_sha256,
            signature_b64,
        } => {
            if receipt_id.trim() != rec.receipt_id.trim() {
                return Err(
                    "invalid_signed_receipt evidence receipt_id does not match settlement".into(),
                );
            }
            let pub_raw = decode_b64_any(operator_pubkey_b64)
                .map_err(|e| format!("invalid_signed_receipt operator_pubkey_b64: {e}"))?;
            if pub_raw.len() != MLDSA65_PUBKEY_BYTES {
                return Err("invalid_signed_receipt pubkey must be 1952-byte ML-DSA-65".into());
            }
            let derived_id = derive_mldsa65_node_id(&pub_raw);
            if derived_id != rec.device_id.trim() {
                return Err(format!(
                    "invalid_signed_receipt pubkey derives {derived_id}, does not match device_id {}",
                    rec.device_id
                ));
            }
            let claimed = normalize_hash32(claimed_payload_sha256)
                .map_err(|e| format!("claimed_payload_sha256: {e}"))?;
            let computed = normalize_hash32(computed_payload_sha256)
                .map_err(|e| format!("computed_payload_sha256: {e}"))?;
            if signature_b64.trim().is_empty() && claimed == computed {
                return Err("invalid_signed_receipt missing signature or digest mismatch".into());
            }
            let sig_raw = decode_b64_any(signature_b64)
                .map_err(|e| format!("invalid_signed_receipt signature_b64: {e}"))?;
            let digest_mismatch = claimed != computed;
            let sig_invalid = mldsa65_verify(
                &pub_raw,
                format!("{POAI_DOMAIN_RECEIPT_PREFIX}{claimed}").as_bytes(),
                &sig_raw,
            )
            .is_err();
            if !digest_mismatch && !sig_invalid {
                return Err(
                    "invalid_signed_receipt evidence failed: receipt actually verified cleanly"
                        .into(),
                );
            }
            Ok(())
        }
    }
}

// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Durable settlement state machine, reactive on-chain finality event types,
//! and verifiable FIPS 204 ML-DSA-65 cryptographic fault-evidence verification
//! for `network_worker::settlement`.

use super::poai_receipt::{
    decode_b64_any, derive_mldsa65_node_id, mldsa65_verify, normalize_hash32, MLDSA65_PUBKEY_BYTES,
    POAI_DOMAIN_RECEIPT_PREFIX, POAI_SIG_ALG_MLDSA65,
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
        /// Canonical `hanzo-receipt-v1` preimage (`PoAIComputeReceipt::canonical_preimage()`)
        /// of receipt A. Signed nonce and node_id inside this preimage must match.
        #[serde(default)]
        preimage_a: String,
        /// Canonical `hanzo-receipt-v1` preimage of receipt B.
        #[serde(default)]
        preimage_b: String,
    },
    /// Cryptographic proof that an operator validly signed one payload commitment
    /// (`claimed_payload_sha256`) while the submitted canonical preimage hashes to a
    /// different `computed_payload_sha256` (`claimed != computed`).
    InvalidSignedReceipt {
        operator_pubkey_b64: String,
        receipt_id: String,
        claimed_payload_sha256: String,
        computed_payload_sha256: String,
        signature_b64: String,
        /// Canonical `hanzo-receipt-v1` preimage of the submitted payload, whose
        /// SHA-256 must equal `computed_payload_sha256` and whose `rcpt-` id must
        /// equal `receipt_id`. Binds `computed` to actual preimage bytes so a
        /// signature lifted from an honest receipt cannot be transplanted.
        #[serde(default)]
        payload_preimage: String,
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
                preimage_a,
                preimage_b,
            } => format!(
                "equivocation\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n",
                operator_pubkey_b64.trim(),
                nonce.trim(),
                receipt_a_id.trim(),
                payload_a_sha256.trim().to_ascii_lowercase(),
                signature_a_b64.trim(),
                receipt_b_id.trim(),
                payload_b_sha256.trim().to_ascii_lowercase(),
                signature_b_b64.trim(),
                hex_lower(&Sha256::digest(preimage_a.as_bytes())),
                hex_lower(&Sha256::digest(preimage_b.as_bytes())),
            ),
            Self::InvalidSignedReceipt {
                operator_pubkey_b64,
                receipt_id,
                claimed_payload_sha256,
                computed_payload_sha256,
                signature_b64,
                payload_preimage,
            } => format!(
                "invalid_signed_receipt\n{}\n{}\n{}\n{}\n{}\n{}\n",
                operator_pubkey_b64.trim(),
                receipt_id.trim(),
                claimed_payload_sha256.trim().to_ascii_lowercase(),
                computed_payload_sha256.trim().to_ascii_lowercase(),
                signature_b64.trim(),
                hex_lower(&Sha256::digest(payload_preimage.as_bytes())),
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
        /// EVM relayer nonce of the persisted signed transaction.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        relayer_nonce: Option<u64>,
        /// Claim / settlement reference bound to this outbox entry.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        claim_id: Option<String>,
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
    /// Loads durable settlement state. Only a genuinely absent file (`None` path
    /// or `ErrorKind::NotFound`) yields a fresh default store. An existing file
    /// that cannot be read, parsed, or has inconsistent keys fails closed with
    /// `Err` — NEVER silently reset to empty state with `finalized_heads = 0`.
    pub(super) fn load(path: Option<&PathBuf>) -> Result<Self, String> {
        let Some(p) = path else {
            return Ok(Self::default());
        };
        let bytes = match std::fs::read(p) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => {
                return Err(format!(
                    "failed to read durable settlement store {}: {e} (failing closed)",
                    p.display()
                ));
            }
        };
        let mut store: Self = serde_json::from_slice(&bytes).map_err(|e| {
            format!(
                "corrupt durable settlement store {}: {e} (failing closed; refusing to reset to empty state)",
                p.display()
            )
        })?;
        // Rebuild and cross-check indexes from canonical entries so a missing or
        // tampered index can never orphan a durable Submitted outbox entry.
        let mut settlement_to_key = BTreeMap::new();
        let mut tx_to_key = BTreeMap::new();
        for (key, st) in &store.entries {
            if key != st.idempotency_key() {
                return Err(format!(
                    "corrupt durable settlement store {}: entry key does not match idempotency_key (failing closed)",
                    p.display()
                ));
            }
            if settlement_to_key
                .insert(st.settlement_id().to_string(), key.clone())
                .is_some()
            {
                return Err(format!(
                    "corrupt durable settlement store {}: duplicate settlement_id (failing closed)",
                    p.display()
                ));
            }
            if tx_to_key
                .insert(st.tx_hash().to_ascii_lowercase(), key.clone())
                .is_some()
            {
                return Err(format!(
                    "corrupt durable settlement store {}: duplicate tx_hash (failing closed)",
                    p.display()
                ));
            }
        }
        store.settlement_to_key = settlement_to_key;
        store.tx_to_key = tx_to_key;
        Ok(store)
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
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            f.set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("chmod 0600 {}: {e}", tmp.display()))?;
        }
        drop(f);
        std::fs::rename(&tmp, p)
            .map_err(|e| format!("rename {} -> {}: {e}", tmp.display(), p.display()))?;
        // fsync parent directory after atomic rename so the directory entry itself
        // is durable across power loss / crash.
        if let Some(dir) = p.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::File::open(dir)
                .and_then(|d| d.sync_all())
                .map_err(|e| format!("fsync settlement dir {}: {e}", dir.display()))?;
        }
        Ok(())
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

/// Parses a canonical `PoAIComputeReceipt::canonical_preimage()` string and
/// returns `(node_id, nonce, sha256_hex, receipt_id)`. Refuses non-canonical
/// field encodings (leading zeros, extra lines, embedded newlines) so hashes and
/// receipts bind unambiguously to the signed fields.
fn parse_canonical_poai_preimage(preimage: &str) -> Result<(String, String, String, String), String> {
    if preimage.is_empty() || preimage.contains('\r') {
        return Err("receipt preimage is empty or contains CR".to_string());
    }
    let lines: Vec<&str> = preimage.split('\n').collect();
    // 13 fields joined by '\n' with no trailing newline (poai_receipt.rs canonical_preimage).
    if lines.len() != 13 || lines[0] != "hanzo-receipt-v1" || lines[1] != POAI_SIG_ALG_MLDSA65 {
        return Err("receipt preimage is not canonical hanzo-receipt-v1 format".to_string());
    }
    for idx in [7usize, 8, 9, 10, 11] {
        let n: u64 = lines[idx]
            .parse()
            .map_err(|_| format!("receipt preimage numeric field {idx} is not u64"))?;
        if n.to_string() != lines[idx] {
            return Err(format!("receipt preimage numeric field {idx} is not canonical"));
        }
    }
    let epoch_n: u32 = lines[10]
        .parse()
        .map_err(|_| "receipt preimage epoch is not u32".to_string())?;
    if epoch_n.to_string() != lines[10] {
        return Err("receipt preimage epoch is not canonical".to_string());
    }
    normalize_hash32(lines[6]).map_err(|_| "receipt preimage model_hash is not 32-byte hex".to_string())?;
    let node_id = lines[2];
    let nonce = lines[12];
    if node_id.trim().is_empty() || node_id != node_id.trim() {
        return Err("receipt preimage node_id is empty or padded".to_string());
    }
    if nonce.is_empty() || nonce != nonce.trim() {
        return Err("receipt preimage nonce is empty or padded".to_string());
    }
    let sha = hex_lower(&Sha256::digest(preimage.as_bytes()));
    let receipt_id = format!("rcpt-{}", &sha[..16]);
    Ok((node_id.to_string(), nonce.to_string(), sha, receipt_id))
}

/// Cryptographically verifies `FaultEvidence` before allowing any slashing settlement.
/// Only fault cryptographically attributable to the operator's ML-DSA-65 key passes.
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
            preimage_a,
            preimage_b,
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
            if preimage_a.is_empty() || preimage_b.is_empty() {
                return Err(
                    "equivocation evidence requires signed preimages preimage_a and preimage_b; unsigned hashes and an outer nonce are not attributable"
                        .into(),
                );
            }
            let (node_a, nonce_a, sha_a_recomputed, rcpt_a_recomputed) =
                parse_canonical_poai_preimage(preimage_a)
                    .map_err(|e| format!("equivocation preimage_a: {e}"))?;
            let (node_b, nonce_b, sha_b_recomputed, rcpt_b_recomputed) =
                parse_canonical_poai_preimage(preimage_b)
                    .map_err(|e| format!("equivocation preimage_b: {e}"))?;
            // Bind node_id, nonce, payload hash and receipt id to signed preimages:
            // an attacker-chosen outer `nonce` cannot relabel unrelated signatures.
            if node_a != derived_id || node_b != derived_id {
                return Err("equivocation preimage node_id does not match operator pubkey".into());
            }
            if nonce_a != nonce_b || nonce_a != nonce.trim() {
                return Err(
                    "equivocation preimages do not share the signed nonce (outer nonce is not bound to preimages)"
                        .into(),
                );
            }
            if sha_a_recomputed != sha_a || sha_b_recomputed != sha_b {
                return Err(
                    "equivocation payload sha does not equal sha256(preimage containing nonce)"
                        .into(),
                );
            }
            if rcpt_a_recomputed != receipt_a_id.trim() || rcpt_b_recomputed != receipt_b_id.trim()
            {
                return Err("equivocation receipt_id does not match signed preimage digest".into());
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
            payload_preimage,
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
            if signature_b64.trim().is_empty() {
                return Err("invalid_signed_receipt missing operator signature".into());
            }
            let sig_raw = decode_b64_any(signature_b64)
                .map_err(|e| format!("invalid_signed_receipt signature_b64: {e}"))?;
            // A signature that does NOT verify under the operator key is NEVER a
            // fault of the operator — anyone can craft garbage bytes for a pubkey.
            mldsa65_verify(
                &pub_raw,
                format!("{POAI_DOMAIN_RECEIPT_PREFIX}{claimed}").as_bytes(),
                &sig_raw,
            )
            .map_err(|e| {
                format!(
                    "invalid_signed_receipt signature is not valid under operator key (never attributable): {e}"
                )
            })?;
            if claimed == computed {
                return Err(
                    "invalid_signed_receipt evidence failed: signed commitment matches preimage hash (honest receipt)"
                        .into(),
                );
            }
            // Bind `computed` and `receipt_id` to the actual submitted preimage so a
            // valid signature lifted from an unrelated honest receipt cannot be paired
            // with an attacker-chosen `computed_payload_sha256` (receipt_id is 64-bit
            // rcpt-<sha256[:16]> of the preimage, and must equal the settlement's id).
            if payload_preimage.is_empty() {
                return Err(
                    "invalid_signed_receipt evidence requires payload_preimage binding computed_payload_sha256 and receipt_id"
                        .into(),
                );
            }
            let (node_p, _nonce_p, sha_p, rcpt_p) =
                parse_canonical_poai_preimage(payload_preimage)
                    .map_err(|e| format!("invalid_signed_receipt payload_preimage: {e}"))?;
            if node_p != derived_id {
                return Err("invalid_signed_receipt preimage node_id does not match operator pubkey".into());
            }
            if sha_p != computed {
                return Err(
                    "invalid_signed_receipt computed_payload_sha256 != sha256(payload_preimage)"
                        .into(),
                );
            }
            if rcpt_p != receipt_id.trim() {
                return Err(
                    "invalid_signed_receipt receipt_id != rcpt-<sha256(payload_preimage)[:16]>"
                        .into(),
                );
            }
            Ok(())
        }
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::network_worker::poai_receipt::PoAIComputeReceipt;
    use crate::network_worker::policy::NodeKeypair;
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as B64_STD;

    fn op_receipt(kp: &NodeKeypair, nonce: &str, tag: &str) -> PoAIComputeReceipt {
        let mut r = PoAIComputeReceipt {
            version: 1,
            sig_alg: "ml-dsa-65".into(),
            receipt_id: String::new(),
            node_id: String::new(),
            public_key_b64: String::new(),
            network: "mainnet".into(),
            workload_id: format!("wk-{tag}"),
            model: "zen-4b".into(),
            model_hash: "ab".repeat(32),
            input_tokens: 10,
            output_tokens: 20,
            compute_ms: 30,
            epoch: 1,
            issued_at_unix: 1_797_500_000,
            nonce: nonce.into(),
            payload_sha256: String::new(),
            signature_b64: String::new(),
        };
        r.sign(kp).unwrap();
        r
    }

    fn base_slash_rec(pub_kp: &NodeKeypair, receipt_id: &str, reason: &str) -> SettlementRecord {
        SettlementRecord {
            settlement_id: "stl-fault-test".into(),
            kind: SettlementKind::ByzantineSlash,
            device_id: pub_kp.node_id(),
            owner_address: "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
            epoch_date: "2026-12-26".into(),
            receipt_id: receipt_id.into(),
            si_credit_units: 0,
            stake_amount_units: 1_000_000,
            slash_bps: 2500,
            slash_reason: Some(reason.into()),
            fault_evidence: None,
            poai_envelope_b64: None,
            nonce: "n-fault".into(),
            payload_sha256: "ab".repeat(32),
            signature_b64: "cd".repeat(3309),
        }
    }

    fn equiv_a_b(op: &NodeKeypair, a: &PoAIComputeReceipt, b: &PoAIComputeReceipt, nonce: &str) -> FaultEvidence {
        FaultEvidence::Equivocation {
            operator_pubkey_b64: op.public_key_b64(),
            nonce: nonce.into(),
            receipt_a_id: a.receipt_id.clone(),
            payload_a_sha256: a.payload_sha256.clone(),
            signature_a_b64: a.signature_b64.clone(),
            receipt_b_id: b.receipt_id.clone(),
            payload_b_sha256: b.payload_sha256.clone(),
            signature_b_b64: b.signature_b64.clone(),
            preimage_a: a.canonical_preimage(),
            preimage_b: b.canonical_preimage(),
        }
    }

    fn invalid_evidence(
        op: &NodeKeypair,
        receipt_id: &str,
        claimed: &str,
        computed: &str,
        sig: String,
        preimage: &str,
    ) -> FaultEvidence {
        FaultEvidence::InvalidSignedReceipt {
            operator_pubkey_b64: op.public_key_b64(),
            receipt_id: receipt_id.into(),
            claimed_payload_sha256: claimed.into(),
            computed_payload_sha256: computed.into(),
            signature_b64: sig,
            payload_preimage: preimage.into(),
        }
    }

    #[test]
    fn fault_evidence_equivocation_requires_bound_nonce_preimage_and_valid_sigs() {
        let op = NodeKeypair::from_seed(&[1u8; 32]).unwrap();
        let other = NodeKeypair::from_seed(&[2u8; 32]).unwrap();
        let a = op_receipt(&op, "nonce-9", "a");
        let b = op_receipt(&op, "nonce-9", "b");
        let rec = base_slash_rec(&op, &a.receipt_id, "equivocation");

        let good = equiv_a_b(&op, &a, &b, "nonce-9");
        verify_fault_evidence(&rec, &good).expect("genuine same-nonce signed conflict accepted");

        let c = op_receipt(&op, "nonce-10", "c");
        let cross = equiv_a_b(&op, &a, &c, "nonce-9");
        assert!(verify_fault_evidence(&rec, &cross).is_err(), "different nonces must never pass");

        let wrong_outer = equiv_a_b(&op, &a, &b, "attacker-nonce");
        assert!(verify_fault_evidence(&rec, &wrong_outer).is_err());

        let mut no_pre = equiv_a_b(&op, &a, &b, "nonce-9");
        if let FaultEvidence::Equivocation { preimage_a, preimage_b, .. } = &mut no_pre {
            preimage_a.clear();
            preimage_b.clear();
        }
        assert!(verify_fault_evidence(&rec, &no_pre).is_err());

        let mut bad_sig = equiv_a_b(&op, &a, &b, "nonce-9");
        if let FaultEvidence::Equivocation { signature_a_b64, .. } = &mut bad_sig {
            *signature_a_b64 = B64_STD.encode([7u8; 3309]);
        }
        assert!(verify_fault_evidence(&rec, &bad_sig).is_err());

        let mut other_sig = equiv_a_b(&op, &a, &b, "nonce-9");
        if let FaultEvidence::Equivocation { signature_a_b64, .. } = &mut other_sig {
            *signature_a_b64 = other.sign_b64(&a.signing_message());
        }
        assert!(verify_fault_evidence(&rec, &other_sig).is_err());

        // Mismatched hashes and swapped receipt ids refused.
        let mut bad_sha = equiv_a_b(&op, &a, &b, "nonce-9");
        if let FaultEvidence::Equivocation { payload_a_sha256, .. } = &mut bad_sha {
            *payload_a_sha256 = b.payload_sha256.clone();
        }
        assert!(verify_fault_evidence(&rec, &bad_sha).is_err());

        let rec_timeout = base_slash_rec(&op, &a.receipt_id, "network_partition");
        assert!(verify_fault_evidence(&rec_timeout, &good).is_err());
    }

    #[test]
    fn fault_evidence_invalid_signed_receipt_never_attributes_bad_sig_or_honest_receipt() {
        let op = NodeKeypair::from_seed(&[3u8; 32]).unwrap();
        let other = NodeKeypair::from_seed(&[4u8; 32]).unwrap();
        let a = op_receipt(&op, "nonce-m", "m");
        let b = op_receipt(&op, "nonce-m", "n");
        let rec = base_slash_rec(&op, &b.receipt_id, "signed_commitment_mismatch");

        let genuine = invalid_evidence(
            &op, &b.receipt_id, &a.payload_sha256, &b.payload_sha256, a.signature_b64.clone(), &b.canonical_preimage(),
        );
        verify_fault_evidence(&rec, &genuine).expect("operator-signed commitment mismatch attributable");

        let garbage = invalid_evidence(
            &op, &b.receipt_id, &a.payload_sha256, &b.payload_sha256, B64_STD.encode([0x99u8; 3309]), &b.canonical_preimage(),
        );
        assert!(verify_fault_evidence(&rec, &garbage).is_err(), "garbage sig must never be attributable");

        let wrong_key = invalid_evidence(
            &op,
            &b.receipt_id,
            &a.payload_sha256,
            &b.payload_sha256,
            other.sign_b64(format!("{POAI_DOMAIN_RECEIPT_PREFIX}{}", a.payload_sha256).as_bytes()),
            &b.canonical_preimage(),
        );
        assert!(verify_fault_evidence(&rec, &wrong_key).is_err(), "third-party sig must never be attributable");

        let honest = invalid_evidence(
            &op, &b.receipt_id, &b.payload_sha256, &b.payload_sha256, b.signature_b64.clone(), &b.canonical_preimage(),
        );
        assert!(verify_fault_evidence(&rec, &honest).is_err());

        let unbound = invalid_evidence(
            &op, &b.receipt_id, &a.payload_sha256, &b.payload_sha256, a.signature_b64.clone(), &a.canonical_preimage(),
        );
        assert!(verify_fault_evidence(&rec, &unbound).is_err());

        // Legacy JSON without preimage fields deserializes (serde default) and fails closed on verify.
        let legacy_json = serde_json::json!({
            "kind": "invalid_signed_receipt",
            "operator_pubkey_b64": op.public_key_b64(),
            "receipt_id": b.receipt_id,
            "claimed_payload_sha256": a.payload_sha256,
            "computed_payload_sha256": b.payload_sha256,
            "signature_b64": a.signature_b64,
        });
        let legacy_ev: FaultEvidence = serde_json::from_value(legacy_json).unwrap();
        assert!(verify_fault_evidence(&rec, &legacy_ev).is_err());
    }

    #[test]
    fn durable_store_load_corrupt_fails_closed_missing_fresh_and_indexes_healed() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("state.json");
        assert!(DurableSettlementStore::load(None).unwrap().entries.is_empty());
        assert!(DurableSettlementStore::load(Some(&p)).unwrap().entries.is_empty());

        let mut st = DurableSettlementStore::load(Some(&p)).unwrap();
        let h = "11".repeat(32);
        st.upsert(SettlementState::Submitted {
            settlement_id: "s1".into(),
            idempotency_key: "k1".into(),
            receipt_id: "r1".into(),
            tx_hash: format!("0x{h}"),
            chain_id: 36963,
            kind: SettlementKind::SiCredit,
            payload_sha256: h.clone(),
            included_block: None,
            to: None,
            sender: None,
            expected_calldata: None,
            relayer_nonce: Some(3),
            claim_id: Some("s1".into()),
        });
        st.advance_finalized_head(36963, 500);
        st.persist(Some(&p)).unwrap();
        let r1 = DurableSettlementStore::load(Some(&p)).unwrap();
        assert_eq!(r1.by_settlement_id("s1").unwrap().tx_hash(), format!("0x{h}"));
        assert_eq!(r1.finalized_heads.get(&36963), Some(&500));

        let mut v: serde_json::Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
        v["settlement_to_key"] = serde_json::json!({});
        std::fs::write(&p, serde_json::to_vec(&v).unwrap()).unwrap();
        let healed = DurableSettlementStore::load(Some(&p)).unwrap();
        assert!(healed.by_settlement_id("s1").is_some());

        let corrupt = b"{broken";
        std::fs::write(&p, corrupt).unwrap();
        assert!(DurableSettlementStore::load(Some(&p)).is_err());
        assert_eq!(std::fs::read(&p).unwrap(), corrupt);
    }
}

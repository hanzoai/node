// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Unified FIPS 204 ML-DSA-65 Proof-of-AI (PoAI) compute receipt signing and
//! verification with byte-for-byte wire parity to Cloud `apps/o11y/poai_ingest.go`
//! (`hanzo.ai/o11y/pkg/poaireceipt`) and HIP-1482 §4.
//!
//! Strict post-quantum invariants:
//! - Only NIST FIPS 204 `ml-dsa-65` keys (1952 bytes) and signatures (3309 bytes)
//!   are accepted; unsigned receipts and classical Ed25519/ECDSA/RSA keys are
//!   unconditionally rejected.
//! - Canonical v2 preimage (`hanzo-receipt-v2\n...`) and domain-separated signing
//!   message (`"hanzo-receipt-v2:" || payload_sha256`) match `poaireceipt.SignV2`
//!   and `poaireceipt.VerifyV2` byte-for-byte with empty FIPS 204 context (`&[]`).

use super::policy::{hex_decode, hex_lower, NodeKeypair};
use super::protocol::{TaskExecutionOutput, TaskLease};
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use base64::Engine as _;
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, MlDsa65, Seed, Signature, SigningKey, VerifyingKey,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Canonical PoAI receipt schema version matching `poaireceipt.ReceiptVersionV2`.
pub const POAI_RECEIPT_VERSION_V2: u32 = 2;

/// Canonical PoAI signature algorithm identifier matching `poaireceipt.SigAlgMLDSA65`.
pub const POAI_SIG_ALG_MLDSA65: &str = "ml-dsa-65";

/// Domain separation prefix signed by ML-DSA-65 matching `poaireceipt.domainReceiptV2Prefix`.
pub const POAI_DOMAIN_RECEIPT_V2_PREFIX: &str = "hanzo-receipt-v2:";

/// Unified O11y event plane database name matching `poaireceipt.DBName`.
pub const POAI_EVENT_DB: &str = "event";

/// Unified O11y compute receipt table matching `poaireceipt.TableComputeReceipt`.
pub const POAI_TABLE_COMPUTE_RECEIPT: &str = "compute_receipt";

/// NIST FIPS 204 ML-DSA-65 public key length in bytes.
pub const MLDSA65_PUBKEY_BYTES: usize = 1952;

/// NIST FIPS 204 ML-DSA-65 signature length in bytes.
pub const MLDSA65_SIG_BYTES: usize = 3309;

/// Maximum allowed future clock skew in seconds matching `poaireceipt.maxFutureSkewSec`.
pub const POAI_MAX_FUTURE_SKEW_SEC: i64 = 60;

/// Derives the canonical node identifier `node-<sha256(pubkey)[:8] hex>` matching
/// Go `poaireceipt.deriveNodeID(pub)` byte-for-byte.
pub fn derive_mldsa65_node_id(pubkey_raw: &[u8]) -> String {
    let digest = Sha256::digest(pubkey_raw);
    format!("node-{}", hex_lower(&digest[..8]))
}

/// Derives the 1952-byte FIPS 204 ML-DSA-65 verifying key from a 32-byte seed (`ξ`).
pub fn mldsa65_public_key_from_seed(seed: &[u8; 32]) -> [u8; MLDSA65_PUBKEY_BYTES] {
    let sk = SigningKey::<MlDsa65>::from_seed(&Seed::from(*seed));
    let enc = sk.expanded_key().verifying_key().encode();
    let mut out = [0u8; MLDSA65_PUBKEY_BYTES];
    out.copy_from_slice(enc.as_slice());
    out
}

/// Signs `message` deterministically with NIST FIPS 204 ML-DSA-65 using empty
/// context `&[]` (matching `circl/sign/mldsa/mldsa65.SignTo(..., nil, false, sig)`).
pub fn mldsa65_sign_deterministic(
    seed: &[u8; 32],
    message: &[u8],
) -> Result<[u8; MLDSA65_SIG_BYTES], String> {
    let sk = SigningKey::<MlDsa65>::from_seed(&Seed::from(*seed));
    let sig = sk
        .expanded_key()
        .sign_deterministic(message, &[])
        .map_err(|_| "ml-dsa-65 deterministic signing failed".to_string())?;
    let enc = sig.encode();
    let mut out = [0u8; MLDSA65_SIG_BYTES];
    out.copy_from_slice(enc.as_slice());
    Ok(out)
}

/// Verifies a raw 1952-byte FIPS 204 ML-DSA-65 public key and 3309-byte signature
/// over `message` with empty context `&[]`.
///
/// Explicitly rejects empty/unsigned inputs and legacy 32-byte Ed25519 keys / 64-byte
/// Ed25519 signatures.
pub fn mldsa65_verify(pubkey_raw: &[u8], message: &[u8], sig_raw: &[u8]) -> Result<(), String> {
    if pubkey_raw.len() == 32 {
        return Err(
            "legacy Ed25519 public key (32 bytes) rejected: FIPS 204 ML-DSA-65 (1952 bytes) required"
                .to_string(),
        );
    }
    if pubkey_raw.len() != MLDSA65_PUBKEY_BYTES {
        return Err(format!(
            "invalid ML-DSA-65 public key length: got {} bytes, expected {MLDSA65_PUBKEY_BYTES}",
            pubkey_raw.len()
        ));
    }
    if sig_raw.is_empty() {
        return Err("unsigned payload rejected: FIPS 204 ML-DSA-65 signature required".to_string());
    }
    if sig_raw.len() == 64 {
        return Err(
            "legacy Ed25519 signature (64 bytes) rejected: FIPS 204 ML-DSA-65 (3309 bytes) required"
                .to_string(),
        );
    }
    if sig_raw.len() != MLDSA65_SIG_BYTES {
        return Err(format!(
            "invalid ML-DSA-65 signature length: got {} bytes, expected {MLDSA65_SIG_BYTES}",
            sig_raw.len()
        ));
    }
    let vk_enc = EncodedVerifyingKey::<MlDsa65>::try_from(pubkey_raw)
        .map_err(|_| "malformed ML-DSA-65 public key encoding".to_string())?;
    let sig_enc = EncodedSignature::<MlDsa65>::try_from(sig_raw)
        .map_err(|_| "malformed ML-DSA-65 signature encoding".to_string())?;
    let sig = Signature::<MlDsa65>::decode(&sig_enc)
        .ok_or_else(|| "invalid ML-DSA-65 signature structure".to_string())?;
    let vk = VerifyingKey::<MlDsa65>::decode(&vk_enc);
    if !vk.verify_with_context(message, &[], &sig) {
        return Err("invalid ML-DSA-65 signature".to_string());
    }
    Ok(())
}

/// Decodes standard Base64 or unpadded Base64URL bytes cleanly.
pub fn decode_b64_any(raw: &str) -> Result<Vec<u8>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    B64_STD
        .decode(trimmed)
        .or_else(|_| B64_URL.decode(trimmed))
        .map_err(|e| format!("invalid base64 encoding: {e}"))
}

/// Normalizes a 32-byte hex digest (optional `0x` prefix) to 64 lowercase hex chars,
/// matching `poaireceipt.normalizeHash32`.
pub fn normalize_hash32(raw: &str) -> Result<String, String> {
    let clean = raw
        .trim()
        .strip_prefix("0x")
        .or_else(|| raw.trim().strip_prefix("0X"))
        .unwrap_or_else(|| raw.trim())
        .to_ascii_lowercase();
    if clean.len() != 64 {
        return Err("hash must be 64 hex chars".to_string());
    }
    hex_decode(&clean)?;
    Ok(clean)
}

/// Canonical protocol-versioned v2 ML-DSA-65 compute receipt wire format shared
/// byte-for-byte with Cloud `apps/o11y/poai_ingest.go` (`hanzo.ai/o11y/pkg/poaireceipt`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PoAIComputeReceipt {
    pub version: u32,
    pub sig_alg: String,
    pub receipt_id: String,
    pub node_id: String,
    pub public_key_b64: String,
    pub network: String,
    pub workload_id: String,
    pub model: String,
    pub model_hash: String,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub compute_ms: u64,
    pub epoch: u32,
    pub issued_at_unix: i64,
    pub nonce: String,
    pub payload_sha256: String,
    pub signature_b64: String,
}

/// Canonical `event.compute_receipt` row matching `poaireceipt.ComputeReceiptRow`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PoAIComputeReceiptRow {
    pub ingested_at_unix: i64,
    pub network: String,
    pub epoch: u32,
    pub claim_id: String,
    pub receipt_leaf: String,
    pub verified: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub rejection_reason: String,
    pub user: String,
    pub provider: String,
    pub requests: u32,
    pub paid_usd_micros: u64,
    pub receipt: PoAIComputeReceipt,
}

/// Canonical JSON frame accepted by Cloud `POST /v1/o11y/poai/ingest`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PoAIIngestFrame {
    pub table: String,
    pub row: PoAIComputeReceiptRow,
}

impl PoAIComputeReceipt {
    /// Exact `hanzo-receipt-v2` canonical preimage matching Go
    /// `poaireceipt.(*ComputeReceipt).preimageV2()` byte-for-byte (no trailing newline).
    pub fn canonical_preimage_v2(&self) -> String {
        let model_hash_norm = self
            .model_hash
            .trim()
            .strip_prefix("0x")
            .or_else(|| self.model_hash.trim().strip_prefix("0X"))
            .unwrap_or_else(|| self.model_hash.trim())
            .to_ascii_lowercase();
        [
            "hanzo-receipt-v2".to_string(),
            self.sig_alg.clone(),
            self.node_id.clone(),
            self.network.clone(),
            self.workload_id.clone(),
            self.model.clone(),
            model_hash_norm,
            self.input_tokens.to_string(),
            self.output_tokens.to_string(),
            self.compute_ms.to_string(),
            self.epoch.to_string(),
            self.issued_at_unix.to_string(),
            self.nonce.clone(),
        ]
        .join("\n")
    }

    /// Exact domain-separated byte payload signed by ML-DSA-65:
    /// `"hanzo-receipt-v2:" || payload_sha256`.
    pub fn signing_message(&self) -> Vec<u8> {
        format!("{POAI_DOMAIN_RECEIPT_V2_PREFIX}{}", self.payload_sha256).into_bytes()
    }

    /// Validates required schema fields matching `poaireceipt.validateSchema`.
    pub fn validate_schema(&self) -> Result<(), String> {
        if self.workload_id.is_empty() || self.workload_id.len() > 128 {
            return Err("poaireceipt: invalid schema: workload_id".to_string());
        }
        if self.model.trim().is_empty() || self.model.len() > 256 {
            return Err("poaireceipt: invalid schema: model".to_string());
        }
        normalize_hash32(&self.model_hash)
            .map_err(|_| "poaireceipt: invalid schema: model_hash".to_string())?;
        if self.nonce.is_empty() || self.nonce.len() > 128 {
            return Err("poaireceipt: invalid schema: nonce".to_string());
        }
        if self.compute_ms == 0 || (self.input_tokens == 0 && self.output_tokens == 0) {
            return Err(
                "poaireceipt: invalid schema: compute_ms and tokens must be positive".to_string(),
            );
        }
        Ok(())
    }

    /// Signs this receipt in place with FIPS 204 ML-DSA-65, populating `version`,
    /// `sig_alg`, `model_hash`, `public_key_b64`, `node_id`, `payload_sha256`,
    /// `receipt_id`, and `signature_b64` identically to Go `poaireceipt.SignV2`.
    pub fn sign_v2(&mut self, keypair: &NodeKeypair) -> Result<(), String> {
        let hash_clean = normalize_hash32(&self.model_hash)
            .map_err(|e| format!("poaireceipt: invalid schema: model_hash: {e}"))?;
        self.version = POAI_RECEIPT_VERSION_V2;
        self.sig_alg = POAI_SIG_ALG_MLDSA65.to_string();
        self.model_hash = hash_clean;
        self.public_key_b64 = keypair.public_key_b64();
        self.node_id = keypair.node_id();
        self.validate_schema()?;

        let preimage = self.canonical_preimage_v2();
        let digest = Sha256::digest(preimage.as_bytes());
        self.payload_sha256 = hex_lower(&digest);
        self.receipt_id = format!("rcpt-{}", &self.payload_sha256[..16]);

        let sig_msg = self.signing_message();
        self.signature_b64 = keypair.sign_b64(&sig_msg);
        Ok(())
    }

    /// Independently verifies this v2 ML-DSA-65 compute receipt matching Go
    /// `poaireceipt.VerifyV2` byte-for-byte.
    pub fn verify_v2(
        &self,
        expected_network: Option<&str>,
        now_unix: i64,
        max_age_sec: i64,
        allowed_nodes: Option<&BTreeMap<String, String>>,
        approved_models: Option<&BTreeMap<String, String>>,
    ) -> Result<(), String> {
        if self.version != POAI_RECEIPT_VERSION_V2 || self.sig_alg != POAI_SIG_ALG_MLDSA65 {
            return Err(format!(
                "poaireceipt: invalid schema: require version={POAI_RECEIPT_VERSION_V2} sig_alg=\"{POAI_SIG_ALG_MLDSA65}\""
            ));
        }
        if let Some(net) = expected_network.filter(|n| !n.is_empty()) {
            if self.network != net {
                return Err("poaireceipt: network mismatch".to_string());
            }
        }
        self.validate_schema()?;

        if self.public_key_b64.trim().is_empty() {
            return Err("poaireceipt: invalid schema: empty public_key_b64".to_string());
        }
        let pub_raw = B64_STD
            .decode(self.public_key_b64.trim())
            .map_err(|_| "poaireceipt: invalid schema: bad ml-dsa-65 public key".to_string())?;
        if pub_raw.len() != MLDSA65_PUBKEY_BYTES {
            return Err("poaireceipt: invalid schema: bad ml-dsa-65 public key".to_string());
        }
        if derive_mldsa65_node_id(&pub_raw) != self.node_id {
            return Err("poaireceipt: payload digest mismatch (node_id)".to_string());
        }
        if let Some(nodes) = allowed_nodes {
            match nodes.get(&self.node_id) {
                Some(want_pub) if want_pub == &self.public_key_b64 => {}
                _ => return Err("poaireceipt: unauthorized node identity".to_string()),
            }
        }
        if let Some(models) = approved_models {
            let Some(want_hash) = models.get(&self.model) else {
                return Err("poaireceipt: unapproved model".to_string());
            };
            let norm_want = normalize_hash32(want_hash)
                .map_err(|_| "poaireceipt: model hash mismatch".to_string())?;
            let norm_got = normalize_hash32(&self.model_hash)
                .map_err(|_| "poaireceipt: model hash mismatch".to_string())?;
            if norm_want != norm_got {
                return Err("poaireceipt: model hash mismatch".to_string());
            }
        }

        let preimage = self.canonical_preimage_v2();
        let expected_sha = hex_lower(&Sha256::digest(preimage.as_bytes()));
        if expected_sha != self.payload_sha256
            || format!("rcpt-{}", &self.payload_sha256[..16]) != self.receipt_id
        {
            return Err("poaireceipt: payload digest mismatch".to_string());
        }

        if self.signature_b64.trim().is_empty() {
            return Err(
                "poaireceipt: unsigned receipt rejected: invalid ml-dsa-65 signature".to_string(),
            );
        }
        let sig_raw = B64_STD
            .decode(self.signature_b64.trim())
            .map_err(|_| "poaireceipt: invalid ml-dsa-65 signature".to_string())?;
        mldsa65_verify(&pub_raw, &self.signing_message(), &sig_raw)
            .map_err(|e| format!("poaireceipt: invalid ml-dsa-65 signature: {e}"))?;

        if now_unix > 0 {
            if self.issued_at_unix > now_unix + POAI_MAX_FUTURE_SKEW_SEC {
                return Err("poaireceipt: future receipt".to_string());
            }
            if max_age_sec > 0 && now_unix - self.issued_at_unix > max_age_sec {
                return Err("poaireceipt: stale receipt".to_string());
            }
        }
        Ok(())
    }

    /// Wraps this signed receipt in a Cloud `/v1/o11y/poai/ingest` JSON frame.
    pub fn into_ingest_frame(
        self,
        ingested_at_unix: i64,
        claim_id: String,
        receipt_leaf: String,
        user: String,
        provider: String,
        requests: u32,
        paid_usd_micros: u64,
    ) -> PoAIIngestFrame {
        PoAIIngestFrame {
            table: format!("{POAI_EVENT_DB}.{POAI_TABLE_COMPUTE_RECEIPT}"),
            row: PoAIComputeReceiptRow {
                ingested_at_unix,
                network: self.network.clone(),
                epoch: self.epoch,
                claim_id,
                receipt_leaf,
                verified: true,
                rejection_reason: String::new(),
                user,
                provider,
                requests,
                paid_usd_micros,
                receipt: self,
            },
        }
    }
}

/// Builds a canonical signed `PoAIComputeReceipt` (`version = 2`, `sig_alg = "ml-dsa-65"`)
/// matching `cloud/apps/o11y/poai_ingest.go` for a completed typed task.
pub fn build_signed_poai_receipt_for_task(
    keypair: &NodeKeypair,
    network: &str,
    lease: &TaskLease,
    output: &TaskExecutionOutput,
    issued_at_unix: i64,
) -> Result<PoAIComputeReceipt, String> {
    let model = if lease.model_id.trim().is_empty() {
        "hanzo-community-typed".to_string()
    } else {
        lease.model_id.trim().to_string()
    };
    let model_hash = hex_lower(&Sha256::digest(
        format!("model:{model}:{}", lease.payload_hash.trim()).as_bytes(),
    ));
    let mut rcpt = PoAIComputeReceipt {
        version: POAI_RECEIPT_VERSION_V2,
        sig_alg: POAI_SIG_ALG_MLDSA65.to_string(),
        receipt_id: String::new(),
        node_id: String::new(),
        public_key_b64: String::new(),
        network: if network.trim().is_empty() {
            "mainnet".to_string()
        } else {
            network.trim().to_string()
        },
        workload_id: lease.task_id.clone(),
        model,
        model_hash,
        input_tokens: 1,
        output_tokens: u64::from(output.verifier_passed),
        compute_ms: 1,
        epoch: 0,
        issued_at_unix,
        nonce: lease.nonce.clone(),
        payload_sha256: String::new(),
        signature_b64: String::new(),
    };
    rcpt.sign_v2(keypair)?;
    Ok(rcpt)
}

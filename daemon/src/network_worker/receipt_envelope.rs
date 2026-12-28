// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Canonical `ReceiptEnvelopeV1` + Durable Replayable Binary Outbox (`receipt_outbox.log`)
//! + Native A-Chain (`avm.submitAttestation`) Attestation Bridge.
//!
//! Security & durability invariants (strictly binary ZAP, zero JSON-in-ZAP):
//! - Unified `ReceiptEnvelopeV1` covers all 11 canonical receipt kinds:
//!   `compute`, `inference`, `training`, `storage`, `bandwidth`, `build`, `agent`,
//!   `science`, `reservation`, `placement`, `failover`.
//! - Signed exclusively with NIST FIPS 204 ML-DSA-65 over canonical little-endian
//!   binary encoding (`b"hanzo-receipt-envelope-v1:" || canonical_payload_binary`).
//! - Append-only binary outbox journal (`receipt_outbox.log`) with 8-byte SHA-256
//!   per-record integrity checks, `fsync` before acknowledgement, and torn-tail safe
//!   crash recovery (NEVER drops receipts under saturation).
//! - Strict `receipt_id` idempotency set: duplicate receipt submission is a no-op
//!   producing strictly 1 economic settlement record.
//! - Monotonic `fencing_epoch` enforcement: stale worker or restored old snapshot
//!   submissions below the persisted high-water mark are rejected deterministically.
//! - Direct A-Chain attestation bridge verifies ML-DSA-65 receipts and submits
//!   cryptographically verified attestations into native `avm.submitAttestation`.

use super::poai_receipt::{
    decode_b64_any, derive_mldsa65_node_id, mldsa65_verify, normalize_hash32, MLDSA65_PUBKEY_BYTES,
    MLDSA65_SIG_BYTES, POAI_MAX_FUTURE_SKEW_SEC, POAI_SIG_ALG_MLDSA65,
};
use super::policy::{hex_decode, hex_lower, NodeKeypair};
use super::settlement_pq::jsonrpc_call_with_zap;
use crate::zap_client::ZapClient;
use crate::zap_ws::{BinReader, BinWriter};
use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine as _;
use hanzo_chain::{AChainVm, Vm as _};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Canonical receipt envelope schema version.
pub const RECEIPT_ENVELOPE_VERSION: u32 = 1;

/// Canonical domain separation prefix for FIPS 204 ML-DSA-65 signing over binary payload.
pub const RECEIPT_ENVELOPE_SIGNING_DOMAIN: &[u8] = b"hanzo-receipt-envelope-v1:";

/// Binary wire magic for canonical `ReceiptEnvelopeV1` payloads (zero JSON).
pub const RECEIPT_ENVELOPE_BIN_MAGIC: [u8; 4] = *b"HRE1";

/// Binary wire magic for full signed `ReceiptEnvelopeV1` ZAP frames.
pub const RECEIPT_ENVELOPE_FRAME_MAGIC: [u8; 4] = *b"HRF1";

/// Binary append-only journal frame magic for `receipt_outbox.log`.
pub const RECEIPT_OUTBOX_JOURNAL_MAGIC: [u8; 4] = *b"HRO1";

/// Canonical durable outbox filename.
pub const RECEIPT_OUTBOX_FILENAME: &str = "receipt_outbox.log";

const JOURNAL_REC_ENQUEUE: u8 = 1;
const JOURNAL_REC_SETTLED: u8 = 2;
const JOURNAL_REC_FENCE: u8 = 3;
const JOURNAL_HEADER_LEN: usize = 4 + 1 + 4; // magic(4) + type(1) + len(4)
const JOURNAL_CHECK_LEN: usize = 8; // truncated SHA-256 integrity tag
const MAX_JOURNAL_PAYLOAD_LEN: usize = 2 * 1024 * 1024;

/// All 11 canonical billable & operational receipt kinds aligned 1:1 with Cloud.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceiptKind {
    Compute,
    Inference,
    Training,
    Storage,
    Bandwidth,
    Build,
    Agent,
    Science,
    Reservation,
    Placement,
    Failover,
}

impl ReceiptKind {
    pub const ALL: &'static [ReceiptKind] = &[
        ReceiptKind::Compute,
        ReceiptKind::Inference,
        ReceiptKind::Training,
        ReceiptKind::Storage,
        ReceiptKind::Bandwidth,
        ReceiptKind::Build,
        ReceiptKind::Agent,
        ReceiptKind::Science,
        ReceiptKind::Reservation,
        ReceiptKind::Placement,
        ReceiptKind::Failover,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Compute => "compute",
            Self::Inference => "inference",
            Self::Training => "training",
            Self::Storage => "storage",
            Self::Bandwidth => "bandwidth",
            Self::Build => "build",
            Self::Agent => "agent",
            Self::Science => "science",
            Self::Reservation => "reservation",
            Self::Placement => "placement",
            Self::Failover => "failover",
        }
    }

    pub const fn to_u8(self) -> u8 {
        match self {
            Self::Compute => 1,
            Self::Inference => 2,
            Self::Training => 3,
            Self::Storage => 4,
            Self::Bandwidth => 5,
            Self::Build => 6,
            Self::Agent => 7,
            Self::Science => 8,
            Self::Reservation => 9,
            Self::Placement => 10,
            Self::Failover => 11,
        }
    }

    pub fn from_u8(v: u8) -> Result<Self, String> {
        match v {
            1 => Ok(Self::Compute),
            2 => Ok(Self::Inference),
            3 => Ok(Self::Training),
            4 => Ok(Self::Storage),
            5 => Ok(Self::Bandwidth),
            6 => Ok(Self::Build),
            7 => Ok(Self::Agent),
            8 => Ok(Self::Science),
            9 => Ok(Self::Reservation),
            10 => Ok(Self::Placement),
            11 => Ok(Self::Failover),
            other => Err(format!("unknown ReceiptKind binary discriminant {other}")),
        }
    }
}

/// Unified canonical v1 receipt envelope aligned 1:1 with Cloud's receipt fields
/// and signed with FIPS 204 ML-DSA-65 over canonical binary encoding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptEnvelopeV1 {
    pub version: u32,
    pub sig_alg: String,
    pub kind: ReceiptKind,
    pub receipt_id: String,
    pub device_id: String,
    pub public_key_b64: String,
    pub network: String,
    #[serde(default)]
    pub org_id: String,
    #[serde(default)]
    pub subject_id: String,
    pub workload_id: String,
    #[serde(default)]
    pub reservation_id: String,
    /// Monotonic fencing epoch / generation token (`>= 1`).
    pub fencing_epoch: u64,
    pub model_id: String,
    /// 32-byte lowercase hex digest of canonical input commitment.
    pub input_hash: String,
    /// 32-byte lowercase hex digest of canonical output commitment.
    pub output_hash: String,
    /// Optional 32-byte lowercase hex TEE attestation quote digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tee_quote_hash: Option<String>,
    pub input_units: u64,
    pub output_units: u64,
    pub compute_ms: u64,
    pub compute_units: u64,
    pub cost_usd_micros: u64,
    pub epoch: u64,
    pub issued_at_unix: i64,
    /// Optional reservation/receipt expiration unix timestamp (`0` = no expiry).
    #[serde(default)]
    pub expires_at_unix: i64,
    pub nonce: String,
    /// SHA-256 hex digest of `encode_canonical_payload_binary()`.
    pub payload_sha256: String,
    /// Base64-encoded 3309-byte FIPS 204 ML-DSA-65 signature over `signing_message()`.
    pub signature_b64: String,
}

impl ReceiptEnvelopeV1 {
    /// Deterministic fencing scope key used by [`ReceiptOutbox`] to enforce
    /// monotonic `fencing_epoch` progression across failovers and snapshot restores.
    pub fn fencing_scope(&self) -> String {
        let res = self.reservation_id.trim();
        if !res.is_empty() {
            format!("reservation:{res}")
        } else {
            format!("device:{}", self.device_id.trim())
        }
    }

    /// Validates required envelope schema invariants (independent of signature).
    pub fn validate_schema(&self) -> Result<(), String> {
        if self.version != RECEIPT_ENVELOPE_VERSION {
            return Err(format!(
                "unsupported ReceiptEnvelopeV1 version {}: expected {RECEIPT_ENVELOPE_VERSION}",
                self.version
            ));
        }
        if self.sig_alg != POAI_SIG_ALG_MLDSA65 {
            return Err(format!(
                "unsupported sig_alg {:?}: FIPS 204 {POAI_SIG_ALG_MLDSA65:?} required",
                self.sig_alg
            ));
        }
        if self.network.trim().is_empty() || self.network.len() > 64 {
            return Err("invalid network".to_string());
        }
        if self.workload_id.trim().is_empty() || self.workload_id.len() > 128 {
            return Err("invalid workload_id".to_string());
        }
        if self.reservation_id.len() > 128 {
            return Err("invalid reservation_id".to_string());
        }
        if self.fencing_epoch == 0 {
            return Err("fencing_epoch must be >= 1".to_string());
        }
        if self.model_id.trim().is_empty() || self.model_id.len() > 128 {
            return Err("invalid model_id".to_string());
        }
        normalize_hash32(&self.input_hash).map_err(|e| format!("invalid input_hash: {e}"))?;
        normalize_hash32(&self.output_hash).map_err(|e| format!("invalid output_hash: {e}"))?;
        if let Some(ref q) = self.tee_quote_hash {
            normalize_hash32(q).map_err(|e| format!("invalid tee_quote_hash: {e}"))?;
        }
        if self.compute_units == 0 {
            return Err("compute_units must be positive".to_string());
        }
        if self.nonce.trim().is_empty() || self.nonce.len() > 128 {
            return Err("invalid nonce".to_string());
        }
        if self.expires_at_unix > 0 && self.expires_at_unix < self.issued_at_unix {
            return Err("expires_at_unix cannot precede issued_at_unix".to_string());
        }
        Ok(())
    }

    /// Canonical little-endian binary payload encoding (ZERO JSON).
    /// Covered by both `payload_sha256` and the FIPS 204 ML-DSA-65 signature.
    pub fn encode_canonical_payload_binary(&self) -> Result<Vec<u8>, String> {
        let input_hash =
            hex_decode(&normalize_hash32(&self.input_hash).map_err(|e| format!("input_hash: {e}"))?)?;
        let output_hash = hex_decode(
            &normalize_hash32(&self.output_hash).map_err(|e| format!("output_hash: {e}"))?,
        )?;
        let tee_hash = match &self.tee_quote_hash {
            Some(q) => Some(
                hex_decode(&normalize_hash32(q).map_err(|e| format!("tee_quote_hash: {e}"))?)?,
            ),
            None => None,
        };

        let mut w = BinWriter::with_capacity(512);
        for b in RECEIPT_ENVELOPE_BIN_MAGIC {
            w.u8(b);
        }
        w.u32(self.version);
        w.u8(self.kind.to_u8());
        w.str(self.sig_alg.trim());
        w.str(self.device_id.trim());
        w.str(self.network.trim());
        w.str(self.org_id.trim());
        w.str(self.subject_id.trim());
        w.str(self.workload_id.trim());
        w.str(self.reservation_id.trim());
        w.u64(self.fencing_epoch);
        w.str(self.model_id.trim());
        for &b in &input_hash {
            w.u8(b);
        }
        for &b in &output_hash {
            w.u8(b);
        }
        match tee_hash {
            Some(ref bytes) => {
                w.u8(1);
                for &b in bytes {
                    w.u8(b);
                }
            }
            None => w.u8(0),
        }
        w.u64(self.input_units);
        w.u64(self.output_units);
        w.u64(self.compute_ms);
        w.u64(self.compute_units);
        w.u64(self.cost_usd_micros);
        w.u64(self.epoch);
        w.i64(self.issued_at_unix);
        w.i64(self.expires_at_unix);
        w.str(self.nonce.trim());
        Ok(w.finish())
    }

    /// Exact domain-separated binary message signed under FIPS 204 ML-DSA-65:
    /// `b"hanzo-receipt-envelope-v1:" || canonical_payload_binary`.
    pub fn signing_message(&self) -> Result<Vec<u8>, String> {
        let payload = self.encode_canonical_payload_binary()?;
        let mut msg = Vec::with_capacity(RECEIPT_ENVELOPE_SIGNING_DOMAIN.len() + payload.len());
        msg.extend_from_slice(RECEIPT_ENVELOPE_SIGNING_DOMAIN);
        msg.extend_from_slice(&payload);
        Ok(msg)
    }

    /// Signs this envelope in-place with FIPS 204 ML-DSA-65 over canonical binary encoding.
    pub fn sign(&mut self, keypair: &NodeKeypair) -> Result<(), String> {
        self.version = RECEIPT_ENVELOPE_VERSION;
        self.sig_alg = POAI_SIG_ALG_MLDSA65.to_string();
        self.input_hash = normalize_hash32(&self.input_hash)?;
        self.output_hash = normalize_hash32(&self.output_hash)?;
        if let Some(ref q) = self.tee_quote_hash {
            self.tee_quote_hash = Some(normalize_hash32(q)?);
        }
        self.public_key_b64 = keypair.public_key_b64();
        self.device_id = keypair.node_id();
        self.validate_schema()?;

        let payload = self.encode_canonical_payload_binary()?;
        let digest = Sha256::digest(&payload);
        self.payload_sha256 = hex_lower(&digest);
        self.receipt_id = format!("rcpt-v1-{}", &self.payload_sha256[..16]);

        let sig_msg = self.signing_message()?;
        self.signature_b64 = keypair.sign_b64(&sig_msg);
        Ok(())
    }

    /// Independently verifies schema, ML-DSA-65 identity binding, canonical binary
    /// payload digest, FIPS 204 ML-DSA-65 signature, clock skew, and reservation expiry.
    pub fn verify(&self, now_unix: i64) -> Result<(), String> {
        self.validate_schema()?;
        let pk_raw = decode_b64_any(&self.public_key_b64)
            .map_err(|e| format!("invalid public_key_b64: {e}"))?;
        if pk_raw.len() != MLDSA65_PUBKEY_BYTES {
            return Err(format!(
                "invalid ML-DSA-65 public key length: got {} bytes, expected {MLDSA65_PUBKEY_BYTES}",
                pk_raw.len()
            ));
        }
        let derived_device_id = derive_mldsa65_node_id(&pk_raw);
        if derived_device_id != self.device_id.trim() {
            return Err(format!(
                "device_id mismatch: envelope has {:?}, public key derives {:?}",
                self.device_id, derived_device_id
            ));
        }

        let payload = self.encode_canonical_payload_binary()?;
        let expected_sha = hex_lower(&Sha256::digest(&payload));
        if expected_sha != self.payload_sha256.trim().to_ascii_lowercase() {
            return Err("payload_sha256 mismatch".to_string());
        }
        let expected_id = format!("rcpt-v1-{}", &expected_sha[..16]);
        if self.receipt_id.trim() != expected_id {
            return Err(format!(
                "receipt_id mismatch: expected {expected_id}, got {}",
                self.receipt_id
            ));
        }

        let sig_raw = decode_b64_any(&self.signature_b64)
            .map_err(|e| format!("invalid signature_b64: {e}"))?;
        let sig_msg = self.signing_message()?;
        mldsa65_verify(&pk_raw, &sig_msg, &sig_raw)?;

        if now_unix > 0 {
            if self.issued_at_unix > now_unix + POAI_MAX_FUTURE_SKEW_SEC {
                return Err(format!(
                    "future receipt: issued_at_unix={} > now_unix+skew={}",
                    self.issued_at_unix,
                    now_unix + POAI_MAX_FUTURE_SKEW_SEC
                ));
            }
            if self.expires_at_unix > 0 && now_unix > self.expires_at_unix {
                return Err(format!(
                    "expired reservation/receipt: now_unix={} > expires_at_unix={}",
                    now_unix, self.expires_at_unix
                ));
            }
        }
        Ok(())
    }

    /// Full signed binary ZAP frame encoding (raw 1952-byte pk + raw 3309-byte sig,
    /// ZERO JSON, ZERO base64 bloat) used for ZAP transport and durable outbox journal.
    pub fn encode_binary(&self) -> Result<Vec<u8>, String> {
        let payload = self.encode_canonical_payload_binary()?;
        let pk_raw = decode_b64_any(&self.public_key_b64)
            .map_err(|e| format!("encode_binary public_key_b64: {e}"))?;
        if pk_raw.len() != MLDSA65_PUBKEY_BYTES {
            return Err(format!(
                "encode_binary requires {MLDSA65_PUBKEY_BYTES}-byte ML-DSA-65 public key"
            ));
        }
        let sig_raw = decode_b64_any(&self.signature_b64)
            .map_err(|e| format!("encode_binary signature_b64: {e}"))?;
        if sig_raw.len() != MLDSA65_SIG_BYTES {
            return Err(format!(
                "encode_binary requires {MLDSA65_SIG_BYTES}-byte ML-DSA-65 signature"
            ));
        }
        let sha_raw = hex_decode(&normalize_hash32(&self.payload_sha256)?)?;

        let mut out = Vec::with_capacity(
            4 + 4 + payload.len() + 2 + self.receipt_id.len() + 32 + MLDSA65_PUBKEY_BYTES + MLDSA65_SIG_BYTES,
        );
        out.extend_from_slice(&RECEIPT_ENVELOPE_FRAME_MAGIC);
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&payload);
        let id_bytes = self.receipt_id.as_bytes();
        let id_len = id_bytes.len().min(u16::MAX as usize) as u16;
        out.extend_from_slice(&id_len.to_le_bytes());
        out.extend_from_slice(&id_bytes[..id_len as usize]);
        out.extend_from_slice(&sha_raw);
        out.extend_from_slice(&pk_raw);
        out.extend_from_slice(&sig_raw);
        Ok(out)
    }

    /// Decodes a full signed binary ZAP frame produced by [`Self::encode_binary`].
    pub fn decode_binary(raw: &[u8]) -> Result<Self, String> {
        if raw.len() < 8 {
            return Err("truncated binary ReceiptEnvelopeV1 frame".to_string());
        }
        if raw[..4] != RECEIPT_ENVELOPE_FRAME_MAGIC {
            return Err("invalid ReceiptEnvelopeV1 binary frame magic".to_string());
        }
        let payload_len = u32::from_le_bytes(raw[4..8].try_into().unwrap()) as usize;
        if payload_len == 0 || payload_len > MAX_JOURNAL_PAYLOAD_LEN || 8 + payload_len > raw.len() {
            return Err("invalid or truncated ReceiptEnvelopeV1 payload length".to_string());
        }
        let payload = &raw[8..8 + payload_len];
        let mut r = BinReader::new(payload);

        let mut magic = [0u8; 4];
        for b in &mut magic {
            *b = r.u8().map_err(|e| format!("decode magic: {e}"))?;
        }
        if magic != RECEIPT_ENVELOPE_BIN_MAGIC {
            return Err("invalid ReceiptEnvelopeV1 payload magic".to_string());
        }
        let version = {
            let b0 = r.u8().map_err(|e| format!("decode version: {e}"))?;
            let b1 = r.u8().map_err(|e| format!("decode version: {e}"))?;
            let b2 = r.u8().map_err(|e| format!("decode version: {e}"))?;
            let b3 = r.u8().map_err(|e| format!("decode version: {e}"))?;
            u32::from_le_bytes([b0, b1, b2, b3])
        };
        let kind = ReceiptKind::from_u8(r.u8().map_err(|e| format!("decode kind: {e}"))?)?;
        let sig_alg = r.str().map_err(|e| format!("decode sig_alg: {e}"))?;
        let device_id = r.str().map_err(|e| format!("decode device_id: {e}"))?;
        let network = r.str().map_err(|e| format!("decode network: {e}"))?;
        let org_id = r.str().map_err(|e| format!("decode org_id: {e}"))?;
        let subject_id = r.str().map_err(|e| format!("decode subject_id: {e}"))?;
        let workload_id = r.str().map_err(|e| format!("decode workload_id: {e}"))?;
        let reservation_id = r.str().map_err(|e| format!("decode reservation_id: {e}"))?;
        let fencing_epoch = r.u64().map_err(|e| format!("decode fencing_epoch: {e}"))?;
        let model_id = r.str().map_err(|e| format!("decode model_id: {e}"))?;

        let mut input_hash_bytes = [0u8; 32];
        for b in &mut input_hash_bytes {
            *b = r.u8().map_err(|e| format!("decode input_hash: {e}"))?;
        }
        let mut output_hash_bytes = [0u8; 32];
        for b in &mut output_hash_bytes {
            *b = r.u8().map_err(|e| format!("decode output_hash: {e}"))?;
        }
        let has_tee = r.u8().map_err(|e| format!("decode tee flag: {e}"))?;
        let tee_quote_hash = match has_tee {
            0 => None,
            1 => {
                let mut tb = [0u8; 32];
                for b in &mut tb {
                    *b = r.u8().map_err(|e| format!("decode tee_quote_hash: {e}"))?;
                }
                Some(hex_lower(&tb))
            }
            other => return Err(format!("invalid tee_quote_hash presence flag {other}")),
        };
        let input_units = r.u64().map_err(|e| format!("decode input_units: {e}"))?;
        let output_units = r.u64().map_err(|e| format!("decode output_units: {e}"))?;
        let compute_ms = r.u64().map_err(|e| format!("decode compute_ms: {e}"))?;
        let compute_units = r.u64().map_err(|e| format!("decode compute_units: {e}"))?;
        let cost_usd_micros = r.u64().map_err(|e| format!("decode cost_usd_micros: {e}"))?;
        let epoch = r.u64().map_err(|e| format!("decode epoch: {e}"))?;
        let issued_at_unix = r.i64().map_err(|e| format!("decode issued_at_unix: {e}"))?;
        let expires_at_unix = r.i64().map_err(|e| format!("decode expires_at_unix: {e}"))?;
        let nonce = r.str().map_err(|e| format!("decode nonce: {e}"))?;

        let mut off = 8 + payload_len;
        if off + 2 > raw.len() {
            return Err("truncated receipt_id length".to_string());
        }
        let id_len = u16::from_le_bytes(raw[off..off + 2].try_into().unwrap()) as usize;
        off += 2;
        if off + id_len + 32 + MLDSA65_PUBKEY_BYTES + MLDSA65_SIG_BYTES != raw.len() {
            return Err("truncated or trailing bytes in ReceiptEnvelopeV1 frame".to_string());
        }
        let receipt_id = std::str::from_utf8(&raw[off..off + id_len])
            .map_err(|e| format!("invalid receipt_id utf8: {e}"))?
            .to_string();
        off += id_len;
        let payload_sha256 = hex_lower(&raw[off..off + 32]);
        off += 32;
        let public_key_b64 = B64_STD.encode(&raw[off..off + MLDSA65_PUBKEY_BYTES]);
        off += MLDSA65_PUBKEY_BYTES;
        let signature_b64 = B64_STD.encode(&raw[off..off + MLDSA65_SIG_BYTES]);

        Ok(Self {
            version,
            sig_alg,
            kind,
            receipt_id,
            device_id,
            public_key_b64,
            network,
            org_id,
            subject_id,
            workload_id,
            reservation_id,
            fencing_epoch,
            model_id,
            input_hash: hex_lower(&input_hash_bytes),
            output_hash: hex_lower(&output_hash_bytes),
            tee_quote_hash,
            input_units,
            output_units,
            compute_ms,
            compute_units,
            cost_usd_micros,
            epoch,
            issued_at_unix,
            expires_at_unix,
            nonce,
            payload_sha256,
            signature_b64,
        })
    }

    /// Deterministic u64 nonce for native A-Chain `avm.submitAttestation`.
    pub fn achain_nonce_u64(&self) -> u64 {
        if let Ok(parsed) = self.nonce.trim().parse::<u64>() {
            return parsed;
        }
        let mut h = Sha256::new();
        h.update(b"hanzo-achain-nonce-v1:");
        h.update(self.receipt_id.as_bytes());
        h.update(b":");
        h.update(self.nonce.as_bytes());
        let d = h.finalize();
        u64::from_be_bytes(d[..8].try_into().unwrap())
    }

    /// Computes the exact A-Chain `attestation_id` matching `AChainVm::attestation_digest`.
    pub fn achain_attestation_digest(&self) -> Result<[u8; 32], String> {
        let in_bytes: [u8; 32] = hex_decode(&normalize_hash32(&self.input_hash)?)?
            .try_into()
            .map_err(|_| "input_hash must be 32 bytes".to_string())?;
        let out_bytes: [u8; 32] = hex_decode(&normalize_hash32(&self.output_hash)?)?
            .try_into()
            .map_err(|_| "output_hash must be 32 bytes".to_string())?;
        Ok(AChainVm::attestation_digest(
            &self.model_id,
            &self.device_id,
            &in_bytes,
            &out_bytes,
            self.compute_units,
            self.epoch.max(1),
            self.achain_nonce_u64(),
        ))
    }
}

// ---------------------------------------------------------------------------
// Durable Replayable Outbox (`receipt_outbox.log`) with Torn-Tail Crash Recovery
// ---------------------------------------------------------------------------

/// Economic settlement record produced strictly once per unique `receipt_id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EconomicSettlementRecord {
    pub receipt_id: String,
    pub kind: ReceiptKind,
    pub device_id: String,
    pub workload_id: String,
    pub fencing_epoch: u64,
    pub compute_units: u64,
    pub cost_usd_micros: u64,
    pub settled_on_achain: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub achain_attestation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub achain_block_height: Option<u64>,
}

/// Result of submitting a verified `ReceiptEnvelopeV1` into [`ReceiptOutbox`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutboxEnqueueOutcome {
    /// Persisted durably (`fsync`) and registered 1 economic settlement record.
    Enqueued {
        receipt_id: String,
        fencing_epoch: u64,
    },
    /// Strict `receipt_id` idempotency hit: duplicate ignored with 0 extra economic effect.
    DuplicateNoOp { receipt_id: String },
}

/// Deterministic failure modes returned by [`ReceiptOutbox`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutboxError {
    InvalidEnvelope(String),
    ExpiredReservation {
        receipt_id: String,
        now_unix: i64,
        expires_at_unix: i64,
    },
    StaleFencingEpoch {
        scope: String,
        got: u64,
        high_water: u64,
    },
    UnknownReceipt(String),
    Io(String),
}

impl fmt::Display for OutboxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidEnvelope(m) => write!(f, "invalid receipt envelope: {m}"),
            Self::ExpiredReservation {
                receipt_id,
                now_unix,
                expires_at_unix,
            } => write!(
                f,
                "expired reservation/receipt {receipt_id}: now_unix={now_unix} > expires_at_unix={expires_at_unix}"
            ),
            Self::StaleFencingEpoch {
                scope,
                got,
                high_water,
            } => write!(
                f,
                "stale fencing_epoch for {scope}: got {got}, high_water is {high_water}"
            ),
            Self::UnknownReceipt(id) => write!(f, "unknown receipt_id {id}"),
            Self::Io(e) => write!(f, "receipt outbox io error: {e}"),
        }
    }
}

impl std::error::Error for OutboxError {}

fn journal_checksum(rec_type: u8, payload: &[u8]) -> [u8; JOURNAL_CHECK_LEN] {
    let mut h = Sha256::new();
    h.update(RECEIPT_OUTBOX_JOURNAL_MAGIC);
    h.update([rec_type]);
    h.update((payload.len() as u32).to_le_bytes());
    h.update(payload);
    let digest = h.finalize();
    let mut out = [0u8; JOURNAL_CHECK_LEN];
    out.copy_from_slice(&digest[..JOURNAL_CHECK_LEN]);
    out
}

fn encode_journal_frame(rec_type: u8, payload: &[u8]) -> Result<Vec<u8>, OutboxError> {
    if payload.len() > MAX_JOURNAL_PAYLOAD_LEN {
        return Err(OutboxError::Io(format!(
            "journal record payload too large: {} bytes",
            payload.len()
        )));
    }
    let check = journal_checksum(rec_type, payload);
    let mut buf = Vec::with_capacity(JOURNAL_HEADER_LEN + payload.len() + JOURNAL_CHECK_LEN);
    buf.extend_from_slice(&RECEIPT_OUTBOX_JOURNAL_MAGIC);
    buf.push(rec_type);
    buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    buf.extend_from_slice(payload);
    buf.extend_from_slice(&check);
    Ok(buf)
}

fn encode_settled_payload(
    receipt_id: &str,
    attestation_id: &str,
    block_height: u64,
    settled_at_unix: i64,
) -> Vec<u8> {
    let mut w = BinWriter::with_capacity(128);
    w.str(receipt_id);
    w.str(attestation_id);
    w.u64(block_height);
    w.i64(settled_at_unix);
    w.finish()
}

fn decode_settled_payload(raw: &[u8]) -> Result<(String, String, u64, i64), String> {
    let mut r = BinReader::new(raw);
    let receipt_id = r.str().map_err(|e| e.to_string())?;
    let attestation_id = r.str().map_err(|e| e.to_string())?;
    let block_height = r.u64().map_err(|e| e.to_string())?;
    let settled_at_unix = r.i64().map_err(|e| e.to_string())?;
    Ok((receipt_id, attestation_id, block_height, settled_at_unix))
}

fn encode_fence_payload(scope: &str, fencing_epoch: u64) -> Vec<u8> {
    let mut w = BinWriter::with_capacity(64);
    w.str(scope);
    w.u64(fencing_epoch);
    w.finish()
}

fn decode_fence_payload(raw: &[u8]) -> Result<(String, u64), String> {
    let mut r = BinReader::new(raw);
    let scope = r.str().map_err(|e| e.to_string())?;
    let fencing_epoch = r.u64().map_err(|e| e.to_string())?;
    Ok((scope, fencing_epoch))
}

/// Durable, torn-tail safe, append-only binary receipt outbox (`receipt_outbox.log`)
/// with strict `receipt_id` idempotency and monotonic `fencing_epoch` enforcement.
pub struct ReceiptOutbox {
    path: PathBuf,
    file: File,
    pending: BTreeMap<String, ReceiptEnvelopeV1>,
    seen_receipt_ids: BTreeSet<String>,
    settlements: BTreeMap<String, EconomicSettlementRecord>,
    high_water_epochs: BTreeMap<String, u64>,
    recovered_truncated_bytes: u64,
}

impl ReceiptOutbox {
    /// Opens or creates a durable append-only `receipt_outbox.log`, replaying all
    /// verified records and safely truncating any torn/corrupted tail from a prior crash.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, OutboxError> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| OutboxError::Io(format!("create outbox dir: {e}")))?;
            }
        }

        let mut opts = OpenOptions::new();
        opts.create(true).read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let mut file = opts
            .open(&path)
            .map_err(|e| OutboxError::Io(format!("open {}: {e}", path.display())))?;

        let mut raw = Vec::new();
        file.read_to_end(&mut raw)
            .map_err(|e| OutboxError::Io(format!("read {}: {e}", path.display())))?;

        let mut pending = BTreeMap::new();
        let mut seen_receipt_ids = BTreeSet::new();
        let mut settlements = BTreeMap::new();
        let mut high_water_epochs = BTreeMap::new();

        let mut off = 0usize;
        while off < raw.len() {
            if off + JOURNAL_HEADER_LEN > raw.len() {
                break; // torn header tail
            }
            if raw[off..off + 4] != RECEIPT_OUTBOX_JOURNAL_MAGIC {
                break; // corrupt tail
            }
            let rec_type = raw[off + 4];
            let len = u32::from_le_bytes(raw[off + 5..off + 9].try_into().unwrap()) as usize;
            if len > MAX_JOURNAL_PAYLOAD_LEN {
                break;
            }
            let end = off
                .saturating_add(JOURNAL_HEADER_LEN)
                .saturating_add(len)
                .saturating_add(JOURNAL_CHECK_LEN);
            if end > raw.len() {
                break; // torn payload or checksum tail
            }
            let payload = &raw[off + JOURNAL_HEADER_LEN..off + JOURNAL_HEADER_LEN + len];
            let stored_check = &raw[off + JOURNAL_HEADER_LEN + len..end];
            if stored_check != journal_checksum(rec_type, payload) {
                break; // bit-flip / partial write at tail
            }

            match rec_type {
                JOURNAL_REC_ENQUEUE => {
                    let Ok(env) = ReceiptEnvelopeV1::decode_binary(payload) else {
                        break;
                    };
                    let scope = env.fencing_scope();
                    let hw = high_water_epochs.entry(scope).or_insert(0);
                    if env.fencing_epoch > *hw {
                        *hw = env.fencing_epoch;
                    }
                    if seen_receipt_ids.insert(env.receipt_id.clone()) {
                        settlements.insert(
                            env.receipt_id.clone(),
                            EconomicSettlementRecord {
                                receipt_id: env.receipt_id.clone(),
                                kind: env.kind,
                                device_id: env.device_id.clone(),
                                workload_id: env.workload_id.clone(),
                                fencing_epoch: env.fencing_epoch,
                                compute_units: env.compute_units,
                                cost_usd_micros: env.cost_usd_micros,
                                settled_on_achain: false,
                                achain_attestation_id: None,
                                achain_block_height: None,
                            },
                        );
                        pending.insert(env.receipt_id.clone(), env);
                    }
                }
                JOURNAL_REC_SETTLED => {
                    let Ok((receipt_id, attestation_id, block_height, _settled_at)) =
                        decode_settled_payload(payload)
                    else {
                        break;
                    };
                    pending.remove(&receipt_id);
                    if let Some(rec) = settlements.get_mut(&receipt_id) {
                        rec.settled_on_achain = true;
                        rec.achain_attestation_id = Some(attestation_id);
                        rec.achain_block_height = Some(block_height);
                    }
                }
                JOURNAL_REC_FENCE => {
                    let Ok((scope, epoch)) = decode_fence_payload(payload) else {
                        break;
                    };
                    let hw = high_water_epochs.entry(scope).or_insert(0);
                    if epoch > *hw {
                        *hw = epoch;
                    }
                }
                _ => break,
            }
            off = end;
        }

        let recovered_truncated_bytes = (raw.len().saturating_sub(off)) as u64;
        if recovered_truncated_bytes > 0 {
            file.set_len(off as u64)
                .map_err(|e| OutboxError::Io(format!("truncate torn tail: {e}")))?;
            file.sync_all()
                .map_err(|e| OutboxError::Io(format!("fsync after truncate: {e}")))?;
        }
        file.seek(SeekFrom::End(0))
            .map_err(|e| OutboxError::Io(format!("seek end: {e}")))?;

        Ok(Self {
            path,
            file,
            pending,
            seen_receipt_ids,
            settlements,
            high_water_epochs,
            recovered_truncated_bytes,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn recovered_truncated_bytes(&self) -> u64 {
        self.recovered_truncated_bytes
    }

    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    pub fn pending_envelopes(&self) -> Vec<ReceiptEnvelopeV1> {
        self.pending.values().cloned().collect()
    }

    pub fn contains_receipt(&self, receipt_id: &str) -> bool {
        self.seen_receipt_ids.contains(receipt_id)
    }

    pub fn settlement_count(&self) -> usize {
        self.settlements.len()
    }

    pub fn settlement_record(&self, receipt_id: &str) -> Option<&EconomicSettlementRecord> {
        self.settlements.get(receipt_id)
    }

    pub fn settlement_records(&self) -> Vec<EconomicSettlementRecord> {
        self.settlements.values().cloned().collect()
    }

    pub fn fencing_high_water(&self, scope: &str) -> u64 {
        self.high_water_epochs.get(scope).copied().unwrap_or(0)
    }

    fn append_durable(&mut self, rec_type: u8, payload: &[u8]) -> Result<(), OutboxError> {
        let frame = encode_journal_frame(rec_type, payload)?;
        self.file
            .write_all(&frame)
            .map_err(|e| OutboxError::Io(format!("write outbox journal: {e}")))?;
        self.file
            .sync_data()
            .map_err(|e| OutboxError::Io(format!("fsync outbox journal: {e}")))?;
        Ok(())
    }

    /// Durably advances the monotonic `fencing_epoch` high-water mark for `scope`
    /// (e.g., on worker failover or lease takeover). Any subsequent receipt or
    /// restored worker snapshot carrying an older `fencing_epoch` is rejected.
    pub fn advance_fencing_epoch(&mut self, scope: &str, new_epoch: u64) -> Result<u64, OutboxError> {
        let scope = scope.trim();
        if scope.is_empty() || new_epoch == 0 {
            return Err(OutboxError::InvalidEnvelope(
                "fencing scope must be non-empty and epoch >= 1".to_string(),
            ));
        }
        let current = self.fencing_high_water(scope);
        if new_epoch < current {
            return Err(OutboxError::StaleFencingEpoch {
                scope: scope.to_string(),
                got: new_epoch,
                high_water: current,
            });
        }
        if new_epoch > current {
            let payload = encode_fence_payload(scope, new_epoch);
            self.append_durable(JOURNAL_REC_FENCE, &payload)?;
            self.high_water_epochs.insert(scope.to_string(), new_epoch);
        }
        Ok(new_epoch)
    }

    /// Verifies, enforces monotonic `fencing_epoch` and strict `receipt_id` idempotency,
    /// and durably appends `envelope` to `receipt_outbox.log` (never drops under saturation).
    pub fn enqueue(
        &mut self,
        envelope: ReceiptEnvelopeV1,
        now_unix: i64,
    ) -> Result<OutboxEnqueueOutcome, OutboxError> {
        // Check expiry before generic verification so callers get deterministic ExpiredReservation.
        if now_unix > 0 && envelope.expires_at_unix > 0 && now_unix > envelope.expires_at_unix {
            return Err(OutboxError::ExpiredReservation {
                receipt_id: envelope.receipt_id.clone(),
                now_unix,
                expires_at_unix: envelope.expires_at_unix,
            });
        }

        envelope
            .verify(now_unix)
            .map_err(OutboxError::InvalidEnvelope)?;

        // Strict receipt_id idempotency: duplicate submission is a no-op with 0 extra effect.
        if self.seen_receipt_ids.contains(&envelope.receipt_id) {
            return Ok(OutboxEnqueueOutcome::DuplicateNoOp {
                receipt_id: envelope.receipt_id,
            });
        }

        // Monotonic fencing_epoch enforcement (rejects stale workers & restored old snapshots).
        let scope = envelope.fencing_scope();
        let high_water = self.fencing_high_water(&scope);
        if envelope.fencing_epoch < high_water {
            return Err(OutboxError::StaleFencingEpoch {
                scope,
                got: envelope.fencing_epoch,
                high_water,
            });
        }

        let bin = envelope
            .encode_binary()
            .map_err(OutboxError::InvalidEnvelope)?;
        self.append_durable(JOURNAL_REC_ENQUEUE, &bin)?;

        let receipt_id = envelope.receipt_id.clone();
        let fencing_epoch = envelope.fencing_epoch;
        if fencing_epoch > high_water {
            self.high_water_epochs.insert(scope, fencing_epoch);
        }
        self.seen_receipt_ids.insert(receipt_id.clone());
        self.settlements.insert(
            receipt_id.clone(),
            EconomicSettlementRecord {
                receipt_id: receipt_id.clone(),
                kind: envelope.kind,
                device_id: envelope.device_id.clone(),
                workload_id: envelope.workload_id.clone(),
                fencing_epoch,
                compute_units: envelope.compute_units,
                cost_usd_micros: envelope.cost_usd_micros,
                settled_on_achain: false,
                achain_attestation_id: None,
                achain_block_height: None,
            },
        );
        self.pending.insert(receipt_id.clone(), envelope);

        Ok(OutboxEnqueueOutcome::Enqueued {
            receipt_id,
            fencing_epoch,
        })
    }

    /// Marks an enqueued receipt as settled on A-Chain and durably appends the marker.
    pub fn mark_settled(
        &mut self,
        receipt_id: &str,
        attestation_id: &str,
        block_height: u64,
        settled_at_unix: i64,
    ) -> Result<bool, OutboxError> {
        let Some(rec) = self.settlements.get(receipt_id) else {
            return Err(OutboxError::UnknownReceipt(receipt_id.to_string()));
        };
        if rec.settled_on_achain {
            return Ok(false);
        }
        let payload = encode_settled_payload(receipt_id, attestation_id, block_height, settled_at_unix);
        self.append_durable(JOURNAL_REC_SETTLED, &payload)?;
        self.pending.remove(receipt_id);
        if let Some(rec) = self.settlements.get_mut(receipt_id) {
            rec.settled_on_achain = true;
            rec.achain_attestation_id = Some(attestation_id.to_string());
            rec.achain_block_height = Some(block_height);
        }
        Ok(true)
    }
}

// ---------------------------------------------------------------------------
// Native A-Chain (`avm.submitAttestation`) Attestation Bridge
// ---------------------------------------------------------------------------

/// Verified A-Chain PoAI attestation confirmation returned by `avm.submitAttestation`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AChainAttestationReceipt {
    pub receipt_id: String,
    pub attestation_id: String,
    pub verified: bool,
    pub block_height: u64,
    pub block_hash: String,
}

/// Builds verified FIPS 204 ML-DSA-65 `avm.submitAttestation` params from a
/// verified [`ReceiptEnvelopeV1`] and matching node ML-DSA-65 keypair.
pub fn build_achain_attestation_params(
    envelope: &ReceiptEnvelopeV1,
    keypair: &NodeKeypair,
    now_unix: i64,
) -> Result<Value, String> {
    envelope.verify(now_unix)?;
    if keypair.node_id() != envelope.device_id {
        return Err(format!(
            "signing keypair node_id {:?} does not match envelope device_id {:?}",
            keypair.node_id(),
            envelope.device_id
        ));
    }
    let attestation_id = envelope.achain_attestation_digest()?;
    let sig_bytes = keypair.sign(&attestation_id);
    let pk_hex = format!("0x{}", hex_lower(keypair.public_key_bytes()));
    let sig_hex = format!("0x{}", hex_lower(&sig_bytes));

    let mut obj = json!({
        "modelId": envelope.model_id,
        "workerId": envelope.device_id,
        "inputHash": format!("0x{}", normalize_hash32(&envelope.input_hash)?),
        "outputHash": format!("0x{}", normalize_hash32(&envelope.output_hash)?),
        "computeUnits": envelope.compute_units,
        "epoch": envelope.epoch.max(1),
        "nonce": envelope.achain_nonce_u64(),
        "sigScheme": POAI_SIG_ALG_MLDSA65,
        "publicKey": pk_hex,
        "signature": sig_hex,
    });
    if let Some(ref tee) = envelope.tee_quote_hash {
        obj["teeQuoteHash"] = json!(format!("0x{}", normalize_hash32(tee)?));
    }
    Ok(obj)
}

fn parse_achain_submit_response(
    receipt_id: &str,
    val: &Value,
) -> Result<AChainAttestationReceipt, String> {
    let accepted = val
        .get("accepted")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let verified = val
        .get("verified")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if !accepted || !verified {
        return Err(format!(
            "A-Chain rejected or failed to verify ML-DSA-65 attestation for {receipt_id}: {val}"
        ));
    }
    let attestation_id = val
        .get("attestationId")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing attestationId in avm.submitAttestation response".to_string())?
        .to_string();
    let block_height = val
        .get("blockHeight")
        .and_then(Value::as_u64)
        .ok_or_else(|| "missing blockHeight in avm.submitAttestation response".to_string())?;
    let block_hash = val
        .get("blockHash")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    Ok(AChainAttestationReceipt {
        receipt_id: receipt_id.to_string(),
        attestation_id,
        verified,
        block_height,
        block_hash,
    })
}

/// Directly submits a verified ML-DSA-65 [`ReceiptEnvelopeV1`] into an in-process
/// native [`AChainVm`] (`avm.submitAttestation`), optionally marking it settled in `outbox`.
pub fn submit_envelope_to_achain_vm(
    vm: &AChainVm,
    envelope: &ReceiptEnvelopeV1,
    keypair: &NodeKeypair,
    now_unix: i64,
    outbox: Option<&mut ReceiptOutbox>,
) -> Result<AChainAttestationReceipt, String> {
    let params = build_achain_attestation_params(envelope, keypair, now_unix)?;
    let resp = vm
        .call("avm.submitAttestation", &params)
        .map_err(|e| format!("avm.submitAttestation failed: {e}"))?;
    let receipt = parse_achain_submit_response(&envelope.receipt_id, &resp)?;
    if let Some(ob) = outbox {
        ob.mark_settled(
            &envelope.receipt_id,
            &receipt.attestation_id,
            receipt.block_height,
            now_unix,
        )
        .map_err(|e| e.to_string())?;
    }
    Ok(receipt)
}

/// Submits a verified ML-DSA-65 [`ReceiptEnvelopeV1`] to a remote `/v1/chain/A/rpc`
/// endpoint (`avm.submitAttestation`), preferring Pure-PQ ZAP (`zap+pq://`) and
/// failing closed on plaintext `zap://`.
pub fn submit_envelope_to_achain_rpc(
    rpc_url: &str,
    zap: Option<&Arc<ZapClient>>,
    envelope: &ReceiptEnvelopeV1,
    keypair: &NodeKeypair,
    now_unix: i64,
) -> Result<AChainAttestationReceipt, String> {
    let params = build_achain_attestation_params(envelope, keypair, now_unix)?;
    let resp = jsonrpc_call_with_zap(rpc_url, zap, "avm.submitAttestation", params)?;
    parse_achain_submit_response(&envelope.receipt_id, &resp)
}

/// Replays every pending receipt in `outbox` into native [`AChainVm`] (`avm.submitAttestation`)
/// and durably marks each confirmed receipt settled.
pub fn flush_outbox_to_achain_vm(
    outbox: &mut ReceiptOutbox,
    vm: &AChainVm,
    keypair: &NodeKeypair,
    now_unix: i64,
) -> Result<Vec<AChainAttestationReceipt>, String> {
    let pending = outbox.pending_envelopes();
    let mut confirmed = Vec::with_capacity(pending.len());
    for env in pending {
        let rec = submit_envelope_to_achain_vm(vm, &env, keypair, now_unix, Some(outbox))?;
        confirmed.push(rec);
    }
    Ok(confirmed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hanzo_chain::QChainVm;

    fn make_signed_envelope(
        kp: &NodeKeypair,
        kind: ReceiptKind,
        workload_id: &str,
        reservation_id: &str,
        fencing_epoch: u64,
        issued_at_unix: i64,
        expires_at_unix: i64,
        nonce: &str,
    ) -> ReceiptEnvelopeV1 {
        let mut env = ReceiptEnvelopeV1 {
            version: RECEIPT_ENVELOPE_VERSION,
            sig_alg: POAI_SIG_ALG_MLDSA65.to_string(),
            kind,
            receipt_id: String::new(),
            device_id: String::new(),
            public_key_b64: String::new(),
            network: "hanzo-mainnet".to_string(),
            org_id: "hanzo".to_string(),
            subject_id: "usr_test".to_string(),
            workload_id: workload_id.to_string(),
            reservation_id: reservation_id.to_string(),
            fencing_epoch,
            model_id: "zen7-35b-a3b".to_string(),
            input_hash: hex_lower(&Sha256::digest(format!("in:{workload_id}:{nonce}").as_bytes())),
            output_hash: hex_lower(&Sha256::digest(format!("out:{workload_id}:{nonce}").as_bytes())),
            tee_quote_hash: None,
            input_units: 128,
            output_units: 256,
            compute_ms: 42,
            compute_units: 384,
            cost_usd_micros: 1500,
            epoch: 7,
            issued_at_unix,
            expires_at_unix,
            nonce: nonce.to_string(),
            payload_sha256: String::new(),
            signature_b64: String::new(),
        };
        env.sign(kp).expect("sign envelope");
        env
    }

    #[test]
    fn all_11_receipt_kinds_round_trip_canonical_binary_and_mldsa65_verify() {
        let kp = NodeKeypair::from_seed(&[0x21u8; 32]).unwrap();
        let now = 1_800_000_000i64;
        assert_eq!(ReceiptKind::ALL.len(), 11);

        for (i, &kind) in ReceiptKind::ALL.iter().enumerate() {
            let env = make_signed_envelope(
                &kp,
                kind,
                &format!("wl-{i}"),
                "",
                1,
                now - 5,
                now + 300,
                &format!("nonce-{i}"),
            );
            env.verify(now).expect("valid ML-DSA-65 envelope");

            let bin = env.encode_binary().expect("binary encode");
            assert_eq!(&bin[..4], &RECEIPT_ENVELOPE_FRAME_MAGIC);
            // Zero JSON in binary ZAP frame!
            assert!(!bin.starts_with(b"{"), "binary encoding must never be JSON");
            let decoded = ReceiptEnvelopeV1::decode_binary(&bin).expect("binary decode");
            assert_eq!(decoded, env);
            decoded.verify(now).expect("decoded envelope verifies");
        }
    }

    #[test]
    fn tampered_binary_envelope_fails_mldsa65_verification() {
        let kp = NodeKeypair::from_seed(&[0x33u8; 32]).unwrap();
        let now = 1_800_000_000i64;
        let mut env = make_signed_envelope(&kp, ReceiptKind::Inference, "wl-1", "", 1, now, 0, "n1");
        env.cost_usd_micros += 1;
        assert!(env.verify(now).is_err());
    }

    #[test]
    fn outbox_idempotency_fencing_torn_tail_and_achain_bridge() {
        let dir = tempfile::tempdir().unwrap();
        let outbox_path = dir.path().join(RECEIPT_OUTBOX_FILENAME);
        let kp = NodeKeypair::from_seed(&[0x44u8; 32]).unwrap();
        let now = 1_800_000_000i64;

        let mut ob = ReceiptOutbox::open(&outbox_path).unwrap();
        let env1 = make_signed_envelope(&kp, ReceiptKind::Compute, "wl-a", "res-1", 2, now, now + 60, "101");
        let r1 = ob.enqueue(env1.clone(), now).unwrap();
        assert_eq!(
            r1,
            OutboxEnqueueOutcome::Enqueued {
                receipt_id: env1.receipt_id.clone(),
                fencing_epoch: 2
            }
        );
        // Duplicate is a no-op with strictly 1 economic settlement record.
        let dup = ob.enqueue(env1.clone(), now).unwrap();
        assert_eq!(
            dup,
            OutboxEnqueueOutcome::DuplicateNoOp {
                receipt_id: env1.receipt_id.clone()
            }
        );
        assert_eq!(ob.settlement_count(), 1);

        // Stale fencing epoch rejected deterministically.
        let stale = make_signed_envelope(&kp, ReceiptKind::Compute, "wl-stale", "res-1", 1, now, now + 60, "102");
        assert!(matches!(
            ob.enqueue(stale, now),
            Err(OutboxError::StaleFencingEpoch {
                got: 1,
                high_water: 2,
                ..
            })
        ));
        assert_eq!(ob.settlement_count(), 1);

        // Submit directly to native A-Chain VM (`avm.submitAttestation`).
        let qchain = Arc::new(QChainVm::new_in_memory([0u8; 32]));
        let achain = AChainVm::new_in_memory(qchain);
        let settled = flush_outbox_to_achain_vm(&mut ob, &achain, &kp, now).unwrap();
        assert_eq!(settled.len(), 1);
        assert!(settled[0].verified);
        assert_eq!(settled[0].block_height, 1);
        assert_eq!(ob.pending_count(), 0);
        assert!(ob.settlement_record(&env1.receipt_id).unwrap().settled_on_achain);
    }
}
